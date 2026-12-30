//! Atomdrift OpenHash: the service a scan may ask before analyzing.
//!
//! A scan asks OpenHash for verdicts it already holds and analyzes locally
//! whatever it does not know. It never asks under `--local` (or `--offline`),
//! the reproducible mode, nor when its rules are a git checkout: a rule
//! author's edits are not in the service's verdicts. The asking goes through
//! [`crate::corpus_precheck`] — the same batched `/v1/lookup` negotiation, the
//! same circuit breaker, the same fail-open rule hopper lookups use — armed
//! against OpenHash.
//!
//! A scan with no subscription asks `api.atomdrift.org` and sends no
//! credential. A subscriber's scan asks `api.atomdrift.com`, the one host its
//! token is sent to.
//!
//! What may leave the machine is decided here and nowhere else:
//!
//! - the SHA-256 of a local file of at least
//!   [`crate::analysis::SMALL_JOB_MAX_BYTES`] (1 MiB) that this machine's
//!   known-good filters do not vouch for — below that, analyzing is cheaper
//!   than asking, and such files are mostly source nobody else has;
//! - the SHA-256 of a local file of any size that the bloom filters mark
//!   known-bad or sighted, that this run grades suspicious or hostile, or on
//!   which a suspicious or hostile rule fired: every file whose card prints;
//! - the SHA-256 of a fetched artifact;
//! - for `atomscan serve`, the same of the files it is sent, and the SHA-256
//!   a caller looks up;
//! - a PURL only when `public_purl` says it names a package on a mainstream
//!   public registry.
//!
//! Never a URL, a path or a file name, and never a file's contents.
//!
//! An answer asked for before analysis stands in for it under the same or
//! newer rules (`adopts`), reported as a `"source": "openhash"` record. Any
//! other answer is a juror after floor, ML and the LLM (`weigh`), shown beside
//! the local analysis. OpenHash's known-good filters vouch as this machine's
//! own do: a walked file is passed over, and a named one is analyzed, with
//! the vouch a juror that clears what the rules do not contest. A file this
//! machine's own filters vouch for is neither analyzed nor asked about. An analysis of OpenHash's lowers a verdict only under newer rules,
//! or where nothing here names a reason for it: no suspicious or hostile rule
//! fired, so the verdict is a model's number and OpenHash's reading of the same
//! bytes is worth as much. A run that files to a hopper never lets an answer
//! stand in, and uploads only its own verdict: hopper is where OpenHash's
//! answers come from.

use std::collections::HashMap;
use std::num::NonZeroUsize;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock, PoisonError};
use std::time::{Duration, Instant};

use anyhow::Result;
use rayon::prelude::*;
use sha2::{Digest, Sha256};

use crate::corpus_precheck::{InstalledTraits, Standing, Verdict};
use crate::hopper::ReviewLabel;
use crate::model::{Classification, Level};

/// OpenHash's API for a subscriber. Fixed: an override would let any step of a
/// CI job send the subscription token, and every file it is shown, somewhere
/// else.
pub(crate) const API_URL: &str = "https://api.atomdrift.com";

/// OpenHash's API for everyone else: lookups, with no credential.
pub(crate) const OPEN_API_URL: &str = "https://api.atomdrift.org";

/// Connect budget: an unreachable API costs one of these per run, then the
/// breaker opens.
pub(crate) const CONNECT_TIMEOUT: Duration = Duration::from_secs(4);
/// Whole-request ceiling for a lookup.
pub(crate) const LOOKUP_TIMEOUT: Duration = Duration::from_secs(15);
/// Whether this run asks OpenHash. Process-wide: [`resolve`] sets it once,
/// before any scan starts, and the scan paths read it through [`asking`]
/// rather than being handed it.
static ASKING: OnceLock<bool> = OnceLock::new();

/// The verdicts OpenHash answered with in this process, by digest, so a file
/// asked about before analysis is not asked again after it. Each is dropped
/// [`ANSWERED_TTL`] after it was given, and the oldest past
/// [`ANSWERED_CAPACITY`], since a server runs for months.
static ANSWERED: Mutex<Option<lru::LruCache<String, (Instant, Verdict)>>> = Mutex::new(None);

/// How many answers [`ANSWERED`] holds: more than a large scan is given.
pub(crate) const ANSWERED_CAPACITY: NonZeroUsize = match NonZeroUsize::new(1 << 16) {
    Some(n) => n,
    None => NonZeroUsize::MIN,
};

/// How long an answer in [`ANSWERED`] is given again: as long as one kept on
/// disk that does not date its sample.
pub(crate) const ANSWERED_TTL: Duration =
    Duration::from_secs(crate::corpus_precheck::ANSWER_TTL_SECS);

/// Whether a run asks OpenHash: never under `--local`, nor when its rules are
/// a git checkout (or a link to one). The service judged under published
/// rules, so its verdicts would hide whatever the checkout changes.
fn asks(local: bool, rules: Option<&Path>) -> bool {
    !local && !rules.is_some_and(|dir| dir.join(".git").exists())
}

/// Decide, once and before any scan starts, whether this run asks OpenHash:
/// with the subscription token when it is on a paid plan (a paid rule feed
/// in use), with no credential otherwise.
///
/// # Errors
/// A paid run whose saved token cannot be read.
pub fn resolve(local: bool, paid: bool, rules: Option<&Path>) -> Result<()> {
    let ask = asks(local, rules);
    if ask {
        let token = if paid {
            cleave::feed::token()?.map(|(token, _)| token)
        } else {
            None
        };
        crate::corpus_precheck::configure_openhash(token);
    }
    tracing::info!(
        event = "remote.mode",
        asking = ask,
        local,
        paid,
        rules = %rules.map(Path::display).map(|d| d.to_string()).unwrap_or_default(),
    );
    // Once per process. A second resolve keeps the first answer, which every
    // scan already started has acted on.
    if ASKING.set(ask).is_err() {
        tracing::warn!(
            kept = asking(),
            ignored = ask,
            "OpenHash resolved twice in one process; keeping the first"
        );
    }
    Ok(())
}

/// Whether this run asks OpenHash; `false` until [`resolve`] runs.
pub(crate) fn asking() -> bool {
    ASKING.get().copied().unwrap_or(false)
}

/// What OpenHash said of a file this run analyzed, and where its juror moved
/// the local verdict, when it did ([`weigh`]).
#[derive(Debug, Clone)]
pub(crate) struct Opinion {
    pub(crate) verdict: Verdict,
    /// The class this run's own analysis reached, before the juror.
    pub(crate) local: Classification,
    pub(crate) moved_to: Option<(Classification, Level)>,
}

impl Opinion {
    /// What OpenHash's word did to the verdict now `shown`: moved it from the
    /// local one, or, where a review or the filters' vouch says the same,
    /// confirmed it. `None` when an analysis of OpenHash's merely agrees: the
    /// model's own confidence still stands.
    pub(crate) fn settled(&self, shown: Classification) -> Option<Settled> {
        match shown.cmp(&self.local) {
            std::cmp::Ordering::Greater => Some(Settled::Raised),
            std::cmp::Ordering::Less => Some(Settled::Lowered),
            std::cmp::Ordering::Equal => (self.verdict.reviewed.is_some()
                || self.verdict.vouches())
            .then_some(Settled::Confirmed),
        }
    }
}

/// How OpenHash left a verdict, marked on a card's stamp where the model's
/// confidence would stand: once OpenHash has the last word, that number is no
/// longer the verdict's.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Settled {
    /// A review or the known-good filters say what the analysis here said: ✓.
    Confirmed,
    /// OpenHash raised the verdict above the analysis here: ↑.
    Raised,
    /// OpenHash lowered it: ↓.
    Lowered,
}

/// Findings no local rule produces: threat-feed and corpus citations.
pub(crate) const INTEL_PREFIX: &str = "intel/";

/// The kind a finding that says what an artifact points at or holds names
/// (`dep` for `intel/ref/dep`), or `None` for any other finding. Verdicts an
/// older server or cache holds spell it `intel/reference/dependency`.
pub(crate) fn reference_kind(id: &str) -> Option<&str> {
    id.strip_prefix("intel/ref/")
        .or_else(|| id.strip_prefix("intel/reference/"))
}

/// A citation at this criticality is a strong one: the corpus marks one
/// that rests on a single weak voice at 4.
const STRONG_INTEL_CRIT: u8 = 5;

/// How the rules behind an answer compare with this run's.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Rules {
    /// This run's: the same rules reach the same verdict.
    Same,
    /// Committed later, and no poorer: what these rules become on update.
    Newer,
    /// Older, poorer, or not named well enough to tell.
    Other,
}

/// The rules behind `verdict` against this run's installed traits. Newer needs
/// the revision and a later commit time, so an answer missing either — every
/// older server's — is never newer. Every feed dates a ruleset by when its
/// rules were written (the open-source roll-up by the commit it promotes), so
/// commit times compare across feeds.
fn rules_of(verdict: &Verdict, ours: Option<&InstalledTraits>) -> Rules {
    let (Some(theirs), Some(ours)) = (verdict.traits_version.as_deref(), ours) else {
        return Rules::Other;
    };
    if theirs == ours.commit {
        return Rules::Same;
    }
    let later = verdict
        .traits_at
        .as_deref()
        .and_then(crate::corpus_precheck::parse_rfc3339_epoch)
        .zip(ours.committed)
        .is_some_and(|(theirs, ours)| theirs > ours);
    if later { Rules::Newer } else { Rules::Other }
}

/// Whether OpenHash's answer may stand in for analyzing a file here. Never in a
/// run that files to a hopper, which owes it its own analysis, and only for an
/// answer that explains itself. Then: a review, a person's ruling on the bytes,
/// whatever rules it met; an answer reached under the same or newer rules; or,
/// from a server that names no rules, one that flags the file. Such an answer
/// never clears one: unchecked rules may only raise, so a clean answer is
/// weighed after a local analysis instead.
fn adopts(verdict: &Verdict, ours: Option<&InstalledTraits>, uploading: bool) -> bool {
    if uploading || !explained(verdict) {
        return false;
    }
    verdict.reviewed.is_some()
        || match rules_of(verdict, ours) {
            Rules::Same | Rules::Newer => true,
            Rules::Other => {
                verdict.traits_version.is_none() && matches!(verdict.fires_at, Level::At(_))
            }
        }
}

/// Whether an answer may stand in for analyzing a file on this machine, as
/// far as its card goes: a file it flags is shown, and the card shows where
/// its rules matched, read from the file here. An answer that names no place
/// for them (an older analysis, or a corpus that keeps none) is weighed after
/// an analysis here instead, whose evidence the card can show. A clean
/// answer shows no card, and a flag on outside evidence alone has no place
/// to name.
fn placed(verdict: &Verdict) -> bool {
    let rules = || {
        verdict
            .findings
            .iter()
            .filter(|f| !f.id.starts_with(INTEL_PREFIX))
    };
    verdict.fires_at == Level::Clean || rules().next().is_none() || rules().any(|f| f.off.is_some())
}

/// The first answer schema that lists outside evidence as `intel/` findings
/// rather than folding it into the level unannounced.
const SCHEMA_NAMING_EVIDENCE: u16 = 2;

/// How many distinct hostile rules contest a review that cleared a file. One
/// may be a rule's mistake, and the review outranks it; two that agree are
/// evidence a ruling does not erase.
pub(crate) const CONTESTING_HOSTILE_RULES: usize = 2;

/// The class a review's `label` gives a file measured as `class`, on which
/// `hostile` distinct hostile rules fired. A file is called what it was
/// labelled: convicted is hostile, cleared is benign, and dual-use, which no
/// analysis grades, is held where suspicious is: shown, and never a block.
/// A cleared file that [`CONTESTING_HOSTILE_RULES`] or more contest is held at
/// suspicious at worst: the review and the rules disagree, and neither is
/// dropped.
pub(crate) fn reviewed_class(
    label: ReviewLabel,
    class: Classification,
    hostile: usize,
) -> Classification {
    match label {
        ReviewLabel::Bad => Classification::Hostile,
        ReviewLabel::DualUse => Classification::Suspicious,
        ReviewLabel::Good if hostile < CONTESTING_HOSTILE_RULES => Classification::Benign,
        ReviewLabel::Good => class.min(Classification::Suspicious),
        ReviewLabel::Unknown => class,
    }
}

/// The class OpenHash's answer gives a file nothing analyzed here: its level
/// graded at `level`, then settled by its review, when it has one, against
/// the hostile rules the answer names. `None` for an answer with no level.
pub(crate) fn adopted_class(verdict: &Verdict, level: Option<u16>) -> Option<Classification> {
    let mut class = verdict.assigned_class.or_else(|| match verdict.fires_at {
        Level::At(n) => Some(crate::model::verdict_for_level(
            n,
            level
                .or(verdict.default_fpr)
                .unwrap_or(crate::model::DEFAULT_SEVERITY_LEVEL),
            crate::model::MAX_FPR,
        )),
        Level::Clean => Some(Classification::Benign),
        Level::Manual => verdict
            .uncorroborated_sighting
            .then_some(Classification::Suspicious),
    })?;
    if verdict.uncorroborated_sighting {
        class = class.max(Classification::Suspicious);
    }
    let Some(label) = verdict.reviewed.filter(|l| *l != ReviewLabel::Unknown) else {
        return Some(class);
    };
    // The level a review set says nothing of what was measured; the hostile
    // rules the answer names do, and only they can contest a clearing.
    Some(reviewed_class(
        label,
        Classification::Hostile,
        hostile_rules(&verdict.findings),
    ))
}

/// How many distinct hostile rules `findings` name: what a review that
/// cleared the bytes has to answer to. An `intel/` finding is outside
/// evidence, not a rule, and one rule named twice is one rule.
pub(crate) fn hostile_rules(findings: &[crate::hopper::Finding]) -> usize {
    distinct_hostile(findings.iter().map(|f| (f.id.as_str(), f.crit)))
}

/// [`hostile_rules`] over the `(id, criticality)` of findings of any shape.
pub(crate) fn distinct_hostile<'a>(findings: impl Iterator<Item = (&'a str, u8)>) -> usize {
    let mut ids: Vec<&str> = findings
        .filter(|(id, crit)| *crit >= STRONG_INTEL_CRIT && !id.starts_with(INTEL_PREFIX))
        .map(|(id, _)| id)
        .collect();
    ids.sort_unstable();
    ids.dedup();
    ids.len()
}

/// The local verdict `local` after a review labelled these bytes `label`, or
/// `None` when it stays: a person's ruling on the bytes outranks both
/// analyses, so it settles the verdict where the juror only weighs
/// ([`reviewed_class`], against the `hostile` distinct hostile rules that
/// fired here). The level is the reached class's: convicted and cleared as
/// hopper spells them, and the weakest suspicious one.
pub(crate) fn settle(
    local: (Classification, Level),
    label: ReviewLabel,
    hostile: usize,
    ml: crate::interpret::LevelContext,
) -> Option<(Classification, Level)> {
    let class = reviewed_class(label, local.0, hostile);
    let level = match class {
        Classification::Hostile => Level::At(0),
        Classification::Benign => Level::Clean,
        Classification::Suspicious => ml.active.map_or(local.1, |active| {
            Level::At(crate::model::suspicious_ceiling(active, ml.grid_max))
        }),
    };
    (class != local.0).then_some((class, level))
}

/// The local verdict `local` after the OpenHash juror, or `None` when it stays.
/// A reviewed answer is not weighed but settled ([`settle`]), and so is the
/// filters' vouch: a clearing with nobody's name on it, which the hostile
/// rules that fired here contest as they contest a review's.
///
/// First OpenHash's rules verdict: the answer's level, when no outside evidence
/// (an `intel/` finding: a threat-feed citation, or a hostile thing it points
/// at or holds) folded into it. Under the same rules it adds nothing; under
/// newer ones it stands, lower included; under any other it raises one step.
/// Then outside evidence raises toward the answer's level one step, or two
/// when one is strong and ML fired near the hostile cutoff (`ml`). A lowering
/// stops at suspicious when `hostile` local rules contest it.
///
/// `named` is whether anything here can say why the local verdict is what it
/// is: a suspicious or hostile rule fired, or an LLM raised it. A verdict
/// nothing names is the model's number alone, and a lower answer stands
/// against it whatever rules it met: rules that fired nothing severe had
/// nothing to add to OpenHash's, so the two analyses differ only in how a model
/// weighed hints, and a conviction no one can explain is the weaker reading.
pub(crate) fn weigh(
    local: (Classification, Level),
    verdict: &Verdict,
    ours: Option<&InstalledTraits>,
    hostile: usize,
    named: bool,
    ml: crate::interpret::LevelContext,
) -> Option<(Classification, Level)> {
    if verdict.vouches() {
        return settle(local, ReviewLabel::Good, hostile, ml);
    }
    let intel = |f: &&crate::hopper::Finding| f.id.starts_with(INTEL_PREFIX);
    let cited = verdict.findings.iter().any(|f| intel(&f));
    let graded = |level: Level| classification(level, ml.active).map(|class| (class, level));
    let own = (!cited).then_some(verdict.fires_at).and_then(graded);
    let mut moved = local;
    match (rules_of(verdict, ours), own) {
        (Rules::Newer, Some(own)) if own.0 > local.0 => moved = own,
        // Newer rules may lower a verdict, but not past what the rules that
        // fired here still say: two hostile rules that agree hold it at
        // suspicious, as they hold a review's clearing.
        // Only an answer that names its outside evidence lowers: before
        // schema 2 a citation could sit in `fires_at` unannounced, and its
        // level is not the rules' alone.
        (rules, Some(own))
            if own.0 < local.0
                && verdict.schema >= SCHEMA_NAMING_EVIDENCE
                && (rules == Rules::Newer || !named) =>
        {
            moved = if hostile >= CONTESTING_HOSTILE_RULES && own.0 < Classification::Suspicious {
                let weakest = ml.active.map_or(local.1, |active| {
                    Level::At(crate::model::suspicious_ceiling(active, ml.grid_max))
                });
                (Classification::Suspicious, weakest)
            } else {
                own
            };
        }
        (Rules::Other, Some(own)) if own.0 > local.0 => moved = toward(local, own, 1, ml),
        _ => {}
    }
    if cited && let Some(answer) = graded(verdict.fires_at).filter(|a| a.0 > moved.0) {
        let strong = verdict
            .findings
            .iter()
            .filter(intel)
            .any(|f| f.crit >= STRONG_INTEL_CRIT);
        let steps = if strong && ml.near_hostile_boundary() {
            2
        } else {
            1
        };
        moved = toward(moved, answer, steps, ml);
    }
    (moved != local).then_some(moved)
}

/// `from` raised `steps` toward the graver `to`, no further: to `to`'s level
/// where it reaches `to`'s class, the worse of the two, else to the weakest
/// level of the class it reaches.
fn toward(
    from: (Classification, Level),
    to: (Classification, Level),
    steps: u8,
    ml: crate::interpret::LevelContext,
) -> (Classification, Level) {
    let reached = if from.0 == Classification::Benign && steps < 2 {
        Classification::Suspicious
    } else {
        Classification::Hostile
    }
    .min(to.0);
    if reached == to.0 {
        (reached, worse_level(from.1, to.1))
    } else {
        let weakest = ml.active.map_or(from.1, |active| {
            Level::At(crate::model::suspicious_ceiling(active, ml.grid_max))
        });
        (reached, weakest)
    }
}

/// The worse of two levels: the lower one where both fire, the one that fires
/// where only one does.
const fn worse_level(a: Level, b: Level) -> Level {
    match (a, b) {
        (Level::At(x), Level::At(y)) => Level::At(if x < y { x } else { y }),
        (Level::At(_), _) | (Level::Clean | Level::Manual, Level::Clean | Level::Manual) => a,
        (_, Level::At(_)) => b,
    }
}

/// Remember that OpenHash answered `sha` with `verdict`.
fn remember(sha: &str, verdict: &Verdict) {
    ANSWERED
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .get_or_insert_with(|| lru::LruCache::new(ANSWERED_CAPACITY))
        .put(sha.to_owned(), (Instant::now(), verdict.clone()));
}

/// What OpenHash answered about `sha` earlier in this process. Asks nobody: a
/// file this run neither flagged nor sent is judged only by what it already
/// learned.
pub(crate) fn remembered(sha: &str) -> Option<Verdict> {
    ANSWERED
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .as_mut()?
        .get(sha)
        .filter(|(at, _)| at.elapsed() < ANSWERED_TTL)
        .map(|(_, verdict)| verdict.clone())
}

/// What a response says when OpenHash was asked about `name`, a digest or a
/// package as it was asked, and could not answer: `None` when it answered, or
/// was not asked. The words are for people, and may be reworded.
pub(crate) fn warning(name: &str) -> Option<String> {
    let outage = crate::corpus_precheck::openhash()?.unanswered(name)?;
    Some(format!("OpenHash not consulted: {outage}"))
}

/// OpenHash's verdict on a local file this run flagged (known-bad or sighted by
/// the bloom filters, or graded suspicious or hostile), when asking and it holds one.
/// Any size: a flagged file is worth the question.
pub(crate) fn second_opinion(sha: &str) -> Option<Verdict> {
    let precheck = crate::corpus_precheck::openhash()?;
    if let Some(verdict) = remembered(sha) {
        return Some(verdict);
    }
    let mut known = precheck.shas(&[sha.to_string()]);
    let Some(Standing::Adopt(verdict)) = known.remove(&sha.to_ascii_lowercase()) else {
        return None;
    };
    remember(sha, &verdict);
    Some(verdict)
}

/// The process's client for OpenHash: TLS only, and no redirects, so a
/// request, and the token it may carry, reaches no host but the one named.
pub(crate) fn http() -> Option<&'static reqwest::blocking::Client> {
    static HTTP: OnceLock<Option<reqwest::blocking::Client>> = OnceLock::new();
    HTTP.get_or_init(|| {
        reqwest::blocking::Client::builder()
            .https_only(true)
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(CONNECT_TIMEOUT)
            .user_agent(concat!("atomdrift-scan/", env!("CARGO_PKG_VERSION")))
            .build()
            .map_err(|e| tracing::error!(error = %e, "cannot build the OpenHash HTTP client; remote analysis disabled"))
            .ok()
    })
    .as_ref()
}

/// Whether `purl` may be sent: a package on one of the mainstream public
/// registries.
///
/// The type names the registry, and these are the ones whose default is a
/// single public registry anyone can read: npm, PyPI, crates.io, RubyGems,
/// NuGet, the Go module proxy, Maven Central, Packagist, Hex, pub.dev,
/// CocoaPods, conda, CRAN, and Hackage. A `repository_url` qualifier names a
/// registry other than that default — a private mirror — and is never sent.
/// Anything else (`github`, `generic`, a type we do not know) is judged by
/// digest or here.
#[must_use]
pub(crate) fn public_purl(purl: &str) -> bool {
    const MAINSTREAM: &[&str] = &[
        "npm",
        "pypi",
        "cargo",
        "gem",
        "nuget",
        "golang",
        "maven",
        "composer",
        "hex",
        "pub",
        "cocoapods",
        "conda",
        "cran",
        "hackage",
    ];
    let Some(rest) = purl.strip_prefix("pkg:") else {
        return false;
    };
    let Some((kind, path)) = rest.split_once('/') else {
        return false;
    };
    let qualifiers = path.split_once('?').map_or("", |(_, q)| q);
    // Each names bytes other than the public registry's under this coordinate.
    if qualifiers.split('&').any(|q| {
        ["repository_url=", "download_url=", "vcs_url="]
            .iter()
            .any(|key| {
                q.get(..key.len())
                    .is_some_and(|k| k.eq_ignore_ascii_case(key))
            })
    }) {
        return false;
    }
    if kind.eq_ignore_ascii_case("deb") {
        let distro = path.split('/').next().unwrap_or("");
        return distro.eq_ignore_ascii_case("debian") || distro.eq_ignore_ascii_case("ubuntu");
    }
    MAINSTREAM.iter().any(|m| m.eq_ignore_ascii_case(kind))
}

/// How a remote level grades at this run's operating level — the same rule a
/// local verdict is graded by. `None` for a verdict with no level.
#[must_use]
pub(crate) fn classification(fires_at: Level, level: Option<u16>) -> Option<Classification> {
    match fires_at {
        Level::Manual => None,
        Level::Clean => Some(Classification::Benign),
        Level::At(n) => Some(crate::model::verdict_for_level(
            n,
            level.unwrap_or(crate::model::DEFAULT_SEVERITY_LEVEL),
            crate::model::MAX_FPR,
        )),
    }
}

/// Whether `verdict` says something a reader can use: it clears the file, or
/// it carries a review, a reason or a finding. One that flags a file and says
/// none of that is weighed against an analysis here, which has findings to
/// show, rather than shown alone.
fn explained(verdict: &Verdict) -> bool {
    verdict.fires_at == Level::Clean
        || verdict.assigned_class.is_some()
        || verdict.reviewed.is_some()
        || verdict
            .reason
            .as_deref()
            .is_some_and(|r| !r.trim().is_empty())
        || !verdict.findings.is_empty()
}

/// Whether a local file of `size` bytes is one OpenHash is asked about before
/// it is analyzed: of at least [`crate::analysis::SMALL_JOB_MAX_BYTES`], where
/// an answer saves more than asking costs, or one the bloom filters convict
/// (`convicted`), never one shorter than
/// [`crate::analysis::MIN_MEANINGFUL_BYTES`], and, when `limit` is not zero,
/// of at most `limit` bytes: a file the scan will not analyze is not worth a
/// question.
pub(crate) fn worth_asking(size: u64, limit: u64, convicted: bool) -> bool {
    size >= crate::analysis::MIN_MEANINGFUL_BYTES
        && (limit == 0 || size <= limit)
        && (size >= crate::analysis::SMALL_JOB_MAX_BYTES || convicted)
}

/// The digest OpenHash is asked about for each of `paths`, in their order:
/// `None` for a file that is not [`worth_asking`] about, that cannot be read,
/// or that `passed_over` says this machine's filters already vouch for (by
/// digest), which is asked about by nobody. A digest in `known` is used as
/// it is; any other is hashed by streaming the file — bounded memory, never
/// a second resident copy — and only when the file's size makes it worth
/// asking about: a small file is convicted only by a digest already in hand.
pub(crate) fn digests_to_ask(
    paths: &[PathBuf],
    known: &HashMap<PathBuf, String>,
    limit: u64,
    passed_over: impl Fn(&str) -> bool + Sync,
    known_bad: impl Fn(&str) -> bool + Sync,
) -> Vec<Option<String>> {
    paths
        .par_iter()
        .map(|path| {
            let size = std::fs::metadata(path)
                .ok()
                .filter(std::fs::Metadata::is_file)?
                .len();
            let sizable = worth_asking(size, limit, false);
            let sha = known.get(path).cloned().or_else(|| {
                sizable
                    .then(|| crate::digest::sha256_file(path).ok())
                    .flatten()
            })?;
            (sizable || worth_asking(size, limit, known_bad(&sha)))
                .then_some(sha)
                .filter(|sha| !passed_over(sha))
        })
        .collect()
}

/// The local files OpenHash already judges, by path, and the files left to
/// analyze here, in their original order.
///
/// Only the files [`digests_to_ask`] names a digest for are asked about, and
/// the digests go out in batches. A file whose answer stands in for its
/// analysis is answered: one [`adopts`] accepts, or the filters' vouch for a
/// file this machine's own filters would pass over (`vouchable`: a walked
/// one). Everything else, including every file when lookups are off or the
/// API is unreachable, is analyzed, and every answer is remembered for the
/// juror that weighs it after.
pub(crate) fn answer_known(
    paths: Vec<PathBuf>,
    known: &HashMap<PathBuf, String>,
    limit: u64,
    passed_over: impl Fn(&str) -> bool + Sync,
    known_bad: impl Fn(&str) -> bool + Sync,
    vouchable: bool,
) -> (Vec<(PathBuf, String, Verdict)>, Vec<PathBuf>) {
    let Some(precheck) = crate::corpus_precheck::openhash() else {
        return (Vec::new(), paths);
    };
    let uploading = crate::corpus_precheck::hopper().is_some();
    let ours = crate::corpus_precheck::installed_traits();
    let digests = digests_to_ask(&paths, known, limit, passed_over, known_bad);
    let mut asked: Vec<String> = digests.iter().flatten().cloned().collect();
    asked.sort_unstable();
    asked.dedup();
    if asked.is_empty() {
        return (Vec::new(), paths);
    }
    // What OpenHash answered a little while ago, known or not, it is not
    // asked again (the precheck keeps its answers): a scan whose every file
    // is saved, judged or answered makes no request.
    let known = precheck.shas(&asked);
    let mut answered = Vec::new();
    let mut rest = Vec::with_capacity(paths.len());
    for (path, digest) in paths.into_iter().zip(digests) {
        // Cloned rather than removed: two paths may hold the same bytes.
        if let Some(sha) = digest
            && let Some(Standing::Adopt(verdict)) = known.get(&sha)
        {
            remember(&sha, verdict);
            if (adopts(verdict, ours.as_ref(), uploading) && placed(verdict))
                || (!uploading && verdict.vouches() && vouchable)
            {
                answered.push((path, sha, verdict.clone()));
            } else {
                tracing::debug!(
                    path = %path.display(),
                    sha,
                    uploading,
                    explained = explained(verdict),
                    theirs = verdict.traits_version.as_deref().unwrap_or_default(),
                    mine = ours.as_ref().map_or("", |ours| ours.commit.as_str()),
                    analyzed_at = verdict.analyzed_at.as_deref().unwrap_or_default(),
                    placed = placed(verdict),
                    "OpenHash's answer does not stand in; analyzing here and weighing it after"
                );
                rest.push(path);
            }
        } else {
            rest.push(path);
        }
    }
    (answered, rest)
}

/// What OpenHash holds for the artifacts the first `limit` references among
/// `findings` point at, keyed by the digest or package each names: what a
/// card nesting them says each one does. One request for the digests and one
/// for the packages; nothing when this run asks nobody, and whatever could
/// not be answered is simply absent. What is asked came from OpenHash's own
/// answer, so asking tells it nothing new.
pub(crate) fn referenced(
    findings: &[crate::hopper::Finding],
    limit: usize,
) -> HashMap<String, Verdict> {
    let mut out = HashMap::new();
    let Some(precheck) = crate::corpus_precheck::openhash() else {
        return out;
    };
    let references = findings
        .iter()
        .filter(|f| reference_kind(&f.id).is_some())
        .take(limit);
    let (mut digests, mut packages) = (Vec::new(), Vec::new());
    for finding in references {
        match (finding.digest(), finding.locator()) {
            (Some(digest), _) => digests.push(digest.to_ascii_lowercase()),
            (None, Some(purl)) if purl.starts_with("pkg:") => packages.push(purl.to_owned()),
            _ => {}
        }
    }
    if !digests.is_empty() {
        for (sha, standing) in precheck.shas(&digests) {
            if let Standing::Adopt(verdict) = standing {
                out.insert(sha, verdict);
            }
        }
    }
    if !packages.is_empty() {
        for (purl, hit) in precheck.purls(&packages) {
            if let Standing::Adopt(verdict) = hit.standing {
                out.insert(purl, verdict);
            }
        }
    }
    tracing::debug!(
        digests = digests.len(),
        packages = packages.len(),
        answered = out.len(),
        "looked up what an answer's references point at"
    );
    out
}

/// The traits this run analyzes with, which an answer must match or follow
/// to stand in for an analysis.
fn installed() -> Option<InstalledTraits> {
    crate::corpus_precheck::installed_traits()
}

/// The verdict OpenHash holds for a fetched artifact's bytes, when asking.
///
/// Never in a run that files to a hopper, which owes it its own analysis.
pub(crate) fn known_bytes(bytes: &[u8]) -> Option<(String, Verdict)> {
    if !asking() || crate::corpus_precheck::hopper().is_some() {
        return None;
    }
    let sha = crate::digest::hex(&Sha256::digest(bytes));
    known_sha(&sha).map(|verdict| (sha, verdict))
}

/// [`known_bytes`] for bytes already hashed.
pub(crate) fn known_sha(sha: &str) -> Option<Verdict> {
    if crate::corpus_precheck::hopper().is_some() {
        return None;
    }
    match crate::corpus_precheck::openhash()?.standing(sha) {
        Standing::Adopt(verdict)
            if adopts(&verdict, installed().as_ref(), false) && placed(&verdict) =>
        {
            Some(verdict)
        }
        _ => None,
    }
}

/// What OpenHash holds for the digests and packages a lookup names, by the key
/// asked, each package's answer with the digest it is about. Whatever its
/// rules: a lookup reports what is known and analyzes nothing, so an answer
/// here need not stand in for an analysis. A package that is not on a public
/// registry is not sent.
pub(crate) fn lookup(
    shas: &[String],
    purls: &[String],
) -> (HashMap<String, Verdict>, HashMap<String, (String, Verdict)>) {
    let Some(precheck) = crate::corpus_precheck::openhash() else {
        return Default::default();
    };
    let public: Vec<String> = purls.iter().filter(|p| public_purl(p)).cloned().collect();
    let by_sha = precheck
        .shas(shas)
        .into_iter()
        .filter_map(|(sha, standing)| match standing {
            Standing::Adopt(verdict) => Some((sha, verdict)),
            _ => None,
        })
        .collect();
    let by_purl = precheck
        .purls(&public)
        .into_iter()
        .filter_map(|(purl, hit)| match hit.standing {
            Standing::Adopt(verdict) => Some((purl, (hit.sha, verdict))),
            _ => None,
        })
        .collect();
    (by_sha, by_purl)
}

/// The verdict OpenHash holds for a package coordinate, when asking, without
/// fetching it.
///
/// Never in a run that files to a hopper, which owes it its own analysis.
pub(crate) fn known_purl(purl: &str) -> Option<(String, Verdict)> {
    if crate::corpus_precheck::hopper().is_some() {
        return None;
    }
    let precheck = crate::corpus_precheck::openhash()?;
    if !public_purl(purl) {
        tracing::debug!(
            event = "remote.withheld",
            kind = "purl",
            reason = "not_public",
            purl
        );
        return None;
    }
    // A verdict stored against a coordinate stands in for a fetch only when
    // the coordinate can name no other bytes: not a version-less or ranged
    // PURL (whatever is latest now), not a gem or a young PyPI release. The
    // rest are fetched, and asked about again by digest.
    if !crate::fetch::immutable_coordinate(purl, None) {
        tracing::debug!(
            event = "remote.withheld",
            kind = "purl",
            reason = "mutable",
            purl
        );
        return None;
    }
    let mut hits = precheck.purls(&[purl.to_string()]);
    let hit = hits.remove(purl)?;
    match hit.standing {
        Standing::Adopt(verdict) if adopts(&verdict, installed().as_ref(), false) => {
            Some((hit.sha, verdict))
        }
        _ => None,
    }
}

/// Fetch a stored version 8 full result for `purl`, for `--drift=fast`/`balanced`.
///
/// Prefers the configured `--hopper` (if any), then asks OpenHash (`?full=1`)
/// when asking is active and `purl` names a package on a mainstream public
/// registry. Never sends private or non-public PURLs to OpenHash.
pub(crate) fn full_purl(purl: &str) -> Option<Vec<u8>> {
    if let Some(hopper) = crate::corpus_precheck::hopper()
        && let Some(body) = hopper.full_purl(purl)
    {
        return Some(body);
    }
    if !asking() {
        return None;
    }
    if !public_purl(purl) {
        tracing::debug!(
            event = "remote.withheld",
            kind = "purl_full",
            reason = "not_public",
            purl
        );
        return None;
    }
    crate::corpus_precheck::openhash()?.full_purl(purl)
}

#[cfg(test)]
mod openhash_cases;

#[cfg(test)]
mod tests {
    use super::*;

    /// A cached verdict or an older server names references the long way.
    #[test]
    fn reference_kinds_read_either_prefix() {
        assert_eq!(reference_kind("intel/ref/dep"), Some("dep"));
        assert_eq!(
            reference_kind("intel/reference/dependency"),
            Some("dependency")
        );
        assert_eq!(reference_kind("intel/feed/malicious"), None);
        assert_eq!(reference_kind("objectives/a::x"), None);
    }

    #[test]
    fn only_mainstream_registry_coordinates_may_be_sent() {
        for purl in [
            "pkg:npm/left-pad@1.3.0",
            "pkg:npm/%40babel/core@7.24.0",
            "pkg:pypi/requests@2.31.0",
            "pkg:cargo/serde@1.0.0",
            "pkg:gem/rails@7.1.0",
            "pkg:nuget/Newtonsoft.Json@13.0.3",
            "pkg:golang/github.com/spf13/cobra@v1.8.0",
            "pkg:maven/org.apache.commons/commons-lang3@3.14.0",
            "pkg:composer/laravel/framework@11.0.0",
            "pkg:NPM/left-pad@1.3.0",
        ] {
            assert!(public_purl(purl), "{purl}");
        }
        for purl in [
            // A registry that is not the public default.
            "pkg:pypi/requests@2.31.0?repository_url=https://pypi.acme.internal/simple",
            "pkg:npm/left-pad@1.3.0?Repository_URL=https://npm.acme.internal",
            "pkg:maven/com.acme/core@1.0?repository_url=https://nexus.acme.internal/repo",
            // Not a registry, or one we do not know.
            "pkg:github/acme/private@v1",
            "pkg:generic/thing@1",
            "pkg:bitbucket/acme/thing@1",
            // Not a coordinate at all.
            "npm/left-pad@1.3.0",
            "https://registry.npmjs.org/left-pad/-/left-pad-1.3.0.tgz",
        ] {
            assert!(!public_purl(purl), "{purl}");
        }
    }

    /// A run asks OpenHash unless it is `--local`, or its rules are a git
    /// checkout, a worktree, or a link to one: the service's verdicts know
    /// nothing of local rule edits.
    #[test]
    fn a_local_run_or_one_on_checked_out_rules_does_not_ask() {
        let tmp = tempfile::tempdir().expect("tmp");
        let installed = tmp.path().join("installed");
        let checkout = tmp.path().join("checkout");
        let worktree = tmp.path().join("worktree");
        for dir in [&installed, &worktree] {
            std::fs::create_dir_all(dir).expect("mkdir");
        }
        std::fs::create_dir_all(checkout.join(".git")).expect("mkdir");
        std::fs::write(worktree.join(".git"), "gitdir: elsewhere\n").expect("write");

        assert!(asks(false, None));
        assert!(asks(false, Some(&installed)));
        assert!(!asks(true, None));
        assert!(!asks(true, Some(&installed)));
        assert!(!asks(false, Some(&checkout)));
        assert!(!asks(false, Some(&worktree)));
        #[cfg(unix)]
        {
            let link = tmp.path().join("link");
            std::os::unix::fs::symlink(&checkout, &link).expect("symlink");
            assert!(!asks(false, Some(&link)));
        }
    }

    #[test]
    fn a_remote_level_grades_like_a_local_one() {
        assert_eq!(classification(Level::Manual, Some(25)), None);
        assert_eq!(
            classification(Level::Clean, Some(25)),
            Some(Classification::Benign)
        );
        assert_eq!(
            classification(Level::At(3), Some(25)),
            Some(Classification::Hostile)
        );
        assert_eq!(
            classification(Level::At(25), Some(25)),
            Some(Classification::Hostile)
        );
        assert_eq!(
            classification(Level::At(500), Some(25)),
            Some(Classification::Suspicious)
        );
        assert_eq!(
            classification(Level::At(5000), Some(25)),
            Some(Classification::Benign)
        );
        // The caller's operating level moves the grade, as it does locally.
        assert_eq!(
            classification(Level::At(500), Some(1000)),
            Some(Classification::Hostile)
        );
    }

    #[test]
    fn hashing_streams_the_file() {
        let tmp = tempfile::NamedTempFile::new().expect("tmp");
        std::fs::write(tmp.path(), b"abc").expect("write");
        assert_eq!(
            crate::digest::sha256_file(tmp.path()).expect("hash"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn nothing_is_asked_when_lookups_are_off() {
        let tmp = tempfile::tempdir().expect("tmp");
        let path = tmp.path().join("big.bin");
        std::fs::write(&path, vec![0u8; 2 << 20]).expect("write");
        let (answered, rest) = answer_known(
            vec![path.clone()],
            &Default::default(),
            0,
            |_| false,
            |_| false,
            true,
        );
        assert!(answered.is_empty());
        assert_eq!(rest, vec![path]);
    }

    /// An analysis's answer: it names the engine that measured it, which is
    /// what tells a clean one from the filters' vouch.
    fn answer(fires_at: Level, traits: Option<&str>, citations: &[u8]) -> Verdict {
        Verdict {
            fires_at,
            engine_version: Some("3.0.0".into()),
            findings: citations
                .iter()
                .map(|&crit| crate::hopper::Finding {
                    id: "intel/feed/malicious".into(),
                    crit,
                    ..Default::default()
                })
                .collect(),
            traits_version: traits.map(str::to_owned),
            schema: SCHEMA_NAMING_EVIDENCE,
            ..Verdict::default()
        }
    }

    /// `verdict` reached under rules committed at `date`.
    fn dated(mut verdict: Verdict, date: &str) -> Verdict {
        verdict.traits_at = Some(date.to_owned());
        verdict
    }

    /// This run: traits `e9489`, committed 2026-11-23.
    static OURS: std::sync::LazyLock<InstalledTraits> =
        std::sync::LazyLock::new(|| InstalledTraits {
            commit: "e9489".into(),
            committed: Some(1_795_392_000),
            feed: cleave::feed::Feed::ZeroDay,
        });
    const LATER: &str = "2026-11-28T00:00:00Z";
    const EARLIER: &str = "2026-11-01T00:00:00Z";

    /// Newer rules need a later commit, whichever feed published them; an
    /// answer missing the time or the revision, as every older server's does,
    /// is never newer.
    #[test]
    fn newer_rules_need_a_later_commit() {
        let other = || answer(Level::At(25), Some("d16ff"), &[]);
        assert_eq!(
            rules_of(&answer(Level::At(25), Some("e9489"), &[]), Some(&*OURS)),
            Rules::Same
        );
        assert_eq!(rules_of(&dated(other(), LATER), Some(&*OURS)), Rules::Newer);
        assert_eq!(
            rules_of(&dated(other(), EARLIER), Some(&*OURS)),
            Rules::Other,
            "older"
        );
        assert_eq!(rules_of(&other(), Some(&*OURS)), Rules::Other, "no date");
        assert_eq!(
            rules_of(&dated(other(), LATER), None),
            Rules::Other,
            "a run with no installed traits"
        );
        let untimed = InstalledTraits {
            committed: None,
            ..OURS.clone()
        };
        assert_eq!(
            rules_of(&dated(other(), LATER), Some(&untimed)),
            Rules::Other
        );
        assert_eq!(
            rules_of(
                &dated(answer(Level::At(25), None, &[]), LATER),
                Some(&*OURS)
            ),
            Rules::Other,
            "no revision"
        );
    }

    /// An answer stands in for an analysis only when it explains itself and
    /// the run files to no hopper: a review always, the same or newer rules,
    /// and unnamed rules only to flag.
    #[test]
    fn an_answer_stands_in_only_for_the_same_or_newer_rules() {
        let same = answer(Level::At(25), Some("e9489"), &[4]);
        let newer = dated(answer(Level::At(25), Some("d16ff"), &[4]), LATER);
        let other = answer(Level::At(25), Some("d16ff"), &[4]);
        let unnamed = answer(Level::At(25), None, &[4]);
        let unnamed_clean = answer(Level::Clean, None, &[]);
        let silent = answer(Level::At(25), Some("e9489"), &[]);
        let reviewed = Verdict {
            reviewed: Some(ReviewLabel::Good),
            ..answer(Level::Clean, Some("d16ff"), &[])
        };

        assert!(adopts(&same, Some(&*OURS), false));
        assert!(adopts(&newer, Some(&*OURS), false));
        assert!(
            adopts(&reviewed, Some(&*OURS), false),
            "a review outranks rules"
        );
        assert!(
            adopts(&unnamed, Some(&*OURS), false),
            "unnamed rules may raise"
        );
        assert!(
            !adopts(&same, Some(&*OURS), true),
            "an uploading run analyzes"
        );
        assert!(
            !adopts(&other, Some(&*OURS), false),
            "other rules are weighed"
        );
        assert!(
            !adopts(&unnamed_clean, Some(&*OURS), false),
            "unnamed rules never clear"
        );
        assert!(
            !adopts(&silent, Some(&*OURS), false),
            "an unexplained flag is weighed"
        );
    }

    /// A flagging answer stands in for a file here only when it says where
    /// its rules matched: the card reads those places from the file. One
    /// that names none is weighed after an analysis here.
    #[test]
    fn a_flag_stands_in_only_where_it_names_its_places() {
        let rule = |off: Option<u64>| crate::hopper::Finding {
            id: "objectives/exfiltration/stealer/keychain::html-keychain-dump".into(),
            crit: 5,
            off,
            ..Default::default()
        };
        let flag = |findings| Verdict {
            reviewed: Some(ReviewLabel::Bad),
            fires_at: Level::At(0),
            findings,
            ..Verdict::default()
        };
        assert!(!placed(&flag(vec![rule(None)])), "the darksword answer");
        assert!(placed(&flag(vec![rule(None), rule(Some(5304))])));
        assert!(placed(&flag(Vec::new())), "a label alone has no place");
        let feed = crate::hopper::Finding {
            id: "intel/feed/malicious".into(),
            crit: 5,
            ..Default::default()
        };
        assert!(placed(&flag(vec![feed])), "nor has a citation");
        assert!(placed(&answer(Level::Clean, Some("e9489"), &[])));
    }

    /// An answer from before outside evidence was named never lowers: its
    /// level may hold a citation, not the rules alone.
    #[test]
    fn an_answer_that_hides_its_evidence_does_not_lower() {
        let ml = crate::interpret::LevelContext {
            fired: Level::At(5),
            active: Some(25),
            grid_max: 25000,
        };
        let hostile = (Classification::Hostile, Level::At(5));
        let mut clean = dated(answer(Level::Clean, Some("d16ff"), &[]), LATER);
        clean.schema = 1;
        assert_eq!(weigh(hostile, &clean, Some(&*OURS), 0, true, ml), None);
    }

    /// Newer rules may lower a verdict, but two local hostile rules that agree
    /// hold it at suspicious.
    #[test]
    fn newer_rules_lower_no_further_than_contesting_rules_allow() {
        let ml = crate::interpret::LevelContext {
            fired: Level::At(5),
            active: Some(25),
            grid_max: 25000,
        };
        let hostile = (Classification::Hostile, Level::At(5));
        let clean = dated(answer(Level::Clean, Some("d16ff"), &[]), LATER);
        assert_eq!(
            weigh(hostile, &clean, Some(&*OURS), 1, true, ml),
            Some((Classification::Benign, Level::Clean))
        );
        assert_eq!(
            weigh(
                hostile,
                &clean,
                Some(&*OURS),
                CONTESTING_HOSTILE_RULES,
                true,
                ml
            ),
            Some((
                Classification::Suspicious,
                Level::At(crate::model::suspicious_ceiling(25, 25000))
            ))
        );
    }

    /// The juror raises within its bounds; same rules add nothing; other or
    /// unnamed rules move one step; a strong citation moves two only near the
    /// cutoff; only newer rules lower.
    #[test]
    fn the_openhash_juror_moves_within_its_bounds() {
        const L25: Option<u16> = Some(25);
        let near = crate::interpret::LevelContext {
            fired: Level::At(30),
            active: L25,
            grid_max: 25000,
        };
        let far = crate::interpret::LevelContext {
            fired: Level::Clean,
            ..near
        };
        let benign = (Classification::Benign, Level::Clean);
        let hostile = (Classification::Hostile, Level::At(5));
        let weakest_suspicious = Level::At(crate::model::suspicious_ceiling(25, 25000));
        let newer = |fires_at, cited: &[u8]| dated(answer(fires_at, Some("d16ff"), cited), LATER);
        // Every local verdict here has a rule behind it.
        let weighed =
            |local, verdict: &Verdict, ml| weigh(local, verdict, Some(&*OURS), 0, true, ml);

        // Only newer rules lower, and an equal verdict moves nothing.
        assert_eq!(
            weighed(hostile, &answer(Level::Clean, None, &[]), near),
            None
        );
        assert_eq!(
            weighed(hostile, &answer(Level::Clean, Some("d16ff"), &[]), near),
            None
        );
        let local = (Classification::Suspicious, Level::At(100));
        assert_eq!(
            weighed(local, &answer(Level::At(200), None, &[5]), near),
            None
        );

        // Newer rules stand either way: lower, or higher in full.
        assert_eq!(
            weighed(hostile, &newer(Level::Clean, &[]), near),
            Some((Classification::Benign, Level::Clean))
        );
        assert_eq!(
            weighed(benign, &newer(Level::At(3), &[]), far),
            Some((Classification::Hostile, Level::At(3)))
        );
        assert_eq!(
            weighed(hostile, &newer(Level::At(2), &[]), far),
            None,
            "same class"
        );
        // Outside evidence folded into a newer answer: the analysis cannot be
        // told from it, so only the evidence counts, and it only raises.
        assert_eq!(weighed(hostile, &newer(Level::At(100), &[4]), far), None);
        assert_eq!(
            weighed(benign, &newer(Level::At(25), &[5]), far),
            Some((Classification::Suspicious, weakest_suspicious))
        );
        // Other rules raise a step, and so does a citation; an answer that
        // folds a citation in counts as the citation alone, since its analysis
        // cannot be told from it.
        let cited = answer(Level::At(0), Some("d16ff"), &[4]);
        assert_eq!(
            weighed(benign, &cited, far),
            Some((Classification::Suspicious, weakest_suspicious))
        );
        let uncited = answer(Level::At(0), Some("d16ff"), &[]);
        assert_eq!(
            weighed(benign, &uncited, far),
            Some((Classification::Suspicious, weakest_suspicious))
        );

        // The same rules reached the same verdict; only a citation adds to it.
        let same = |fires_at, cited: &[u8]| answer(fires_at, Some("e9489"), cited);
        assert_eq!(weighed(benign, &same(Level::At(10), &[]), near), None);
        assert_eq!(weighed(hostile, &same(Level::Clean, &[]), near), None);
        assert_eq!(
            weighed(benign, &same(Level::At(10), &[4]), far),
            Some((Classification::Suspicious, weakest_suspicious))
        );

        // Other or unnamed rules: one step, to the weakest level of the class
        // it reaches, or the worse level when it reaches OpenHash's.
        for theirs in [Some("d16ff"), None] {
            assert_eq!(
                weighed(benign, &answer(Level::At(0), theirs, &[]), near),
                Some((Classification::Suspicious, weakest_suspicious)),
                "{theirs:?}"
            );
            let local = (Classification::Suspicious, Level::At(100));
            assert_eq!(
                weighed(local, &answer(Level::At(10), theirs, &[]), near),
                Some((Classification::Hostile, Level::At(10))),
                "{theirs:?}"
            );
        }

        // A strong citation carries two steps only where ML is near the cutoff.
        let cited = answer(Level::At(25), None, &[5]);
        assert_eq!(
            weighed(benign, &cited, near),
            Some((Classification::Hostile, Level::At(25)))
        );
        assert_eq!(
            weighed(benign, &cited, far),
            Some((Classification::Suspicious, weakest_suspicious))
        );
        assert_eq!(
            weighed(benign, &answer(Level::At(25), None, &[4]), near),
            Some((Classification::Suspicious, weakest_suspicious)),
            "a weak citation is one step"
        );

        // An answer with no level says nothing.
        assert_eq!(
            weighed(benign, &answer(Level::Manual, None, &[5]), near),
            None
        );
    }

    /// A review settles what the juror only weighs: a file is called what it
    /// was labelled, and a cleared one that two hostile rules contest is held
    /// at suspicious, where neither the review nor the rules is dropped.
    #[test]
    fn a_review_settles_the_verdict_by_its_label() {
        use ReviewLabel::{Bad, DualUse, Good};
        let ml = crate::interpret::LevelContext {
            fired: Level::At(30),
            active: Some(25),
            grid_max: 25000,
        };
        let benign = (Classification::Benign, Level::Clean);
        let hostile = (Classification::Hostile, Level::At(5));
        let convicted = Some((Classification::Hostile, Level::At(0)));
        let cleared = Some((Classification::Benign, Level::Clean));
        let held = Some((
            Classification::Suspicious,
            Level::At(crate::model::suspicious_ceiling(25, 25000)),
        ));

        assert_eq!(settle(benign, Bad, 0, ml), convicted);
        assert_eq!(settle(hostile, Bad, 3, ml), None, "already hostile");

        assert_eq!(settle(hostile, Good, 0, ml), cleared);
        assert_eq!(settle(hostile, Good, 1, ml), cleared, "one rule may err");
        assert_eq!(settle(hostile, Good, 2, ml), held, "two contest it");
        assert_eq!(settle(benign, Good, 2, ml), None, "never raised by a clear");

        assert_eq!(settle(hostile, DualUse, 5, ml), held);
        assert_eq!(settle(benign, DualUse, 0, ml), held);
    }

    /// The filters' vouch is clean and names no engine. It clears a verdict
    /// the rules do not contest, as a review does, whatever rules it met; a
    /// clean analysis under unknown rules clears nothing.
    #[test]
    fn a_known_good_vouch_clears_what_the_rules_do_not_contest() {
        let ml = crate::interpret::LevelContext {
            fired: Level::At(2),
            active: Some(25),
            grid_max: 25000,
        };
        let hostile = (Classification::Hostile, Level::At(2));
        let vouch = Verdict {
            fires_at: Level::Clean,
            schema: SCHEMA_NAMING_EVIDENCE,
            ..Verdict::default()
        };
        assert!(vouch.vouches());
        assert!(!adopts(&vouch, Some(&*OURS), false), "stands in by rules");
        let cleared = Some((Classification::Benign, Level::Clean));
        assert_eq!(weigh(hostile, &vouch, Some(&*OURS), 0, true, ml), cleared);
        assert_eq!(weigh(hostile, &vouch, Some(&*OURS), 1, true, ml), cleared);
        let held = weigh(hostile, &vouch, Some(&*OURS), 2, true, ml);
        assert_eq!(
            held.map(|(class, _)| class),
            Some(Classification::Suspicious)
        );
        let benign = (Classification::Benign, Level::Clean);
        assert_eq!(weigh(benign, &vouch, Some(&*OURS), 2, true, ml), None);

        for not_a_vouch in [
            answer(Level::Clean, None, &[]),
            Verdict {
                reviewed: Some(ReviewLabel::Good),
                ..vouch.clone()
            },
            Verdict {
                fires_at: Level::At(3),
                ..vouch.clone()
            },
        ] {
            assert!(!not_a_vouch.vouches(), "{not_a_vouch:?}");
        }
        let analysis = answer(Level::Clean, None, &[]);
        assert_eq!(weigh(hostile, &analysis, Some(&*OURS), 0, true, ml), None);
    }

    /// A clean analysis under rules that are not newer leaves a verdict a
    /// rule or an LLM stands behind, and overturns one nothing names: there
    /// the model's number is all this run has, against OpenHash's reading of
    /// the same bytes.
    #[test]
    fn a_clean_analysis_overturns_only_a_verdict_nothing_names() {
        let ml = crate::interpret::LevelContext {
            fired: Level::At(1),
            active: Some(25),
            grid_max: 25000,
        };
        let hostile = (Classification::Hostile, Level::At(1));
        let suspicious = (Classification::Suspicious, Level::At(400));
        let cleared = Some((Classification::Benign, Level::Clean));
        for clean in [
            answer(Level::Clean, Some("d16ff"), &[]),
            answer(Level::Clean, Some(OURS.commit.as_str()), &[]),
        ] {
            assert_eq!(weigh(hostile, &clean, Some(&*OURS), 0, false, ml), cleared);
            assert_eq!(
                weigh(suspicious, &clean, Some(&*OURS), 0, false, ml),
                cleared
            );
            assert_eq!(weigh(hostile, &clean, Some(&*OURS), 0, true, ml), None);
        }
        // A lower answer that still flags the file is as far as it goes.
        let flagged = answer(Level::At(400), Some("d16ff"), &[]);
        assert_eq!(
            weigh(hostile, &flagged, Some(&*OURS), 0, false, ml),
            Some((Classification::Suspicious, Level::At(400)))
        );
        // One that hides its evidence, or cites any, lowers nothing.
        let mut hidden = answer(Level::Clean, Some("d16ff"), &[]);
        hidden.schema = 1;
        assert_eq!(weigh(hostile, &hidden, Some(&*OURS), 0, false, ml), None);
        let cited = answer(Level::At(400), Some("d16ff"), &[5]);
        assert_eq!(weigh(hostile, &cited, Some(&*OURS), 0, false, ml), None);
    }

    /// The stamp's mark: an arrow wherever OpenHash moved the verdict, whoever
    /// moved it; a check only where a review or the filters say what the
    /// analysis here said; nothing for an analysis that merely agrees.
    #[test]
    fn a_verdict_is_marked_by_what_openhash_did_to_it() {
        use Classification::{Benign, Hostile, Suspicious};
        let opinion = |verdict: Verdict, local| Opinion {
            verdict,
            local,
            moved_to: None,
        };
        let reviewed = |label| Verdict {
            reviewed: Some(label),
            ..answer(Level::At(0), None, &[])
        };
        let vouch = Verdict {
            fires_at: Level::Clean,
            ..Verdict::default()
        };
        let analysis = answer(Level::At(0), Some("d16ff"), &[]);

        let bad = opinion(reviewed(ReviewLabel::Bad), Hostile);
        assert_eq!(bad.settled(Hostile), Some(Settled::Confirmed));
        let missed = opinion(reviewed(ReviewLabel::Bad), Benign);
        assert_eq!(missed.settled(Hostile), Some(Settled::Raised));
        let cleared = opinion(reviewed(ReviewLabel::Good), Hostile);
        assert_eq!(cleared.settled(Benign), Some(Settled::Lowered));
        assert_eq!(cleared.settled(Suspicious), Some(Settled::Lowered));

        let vouched = opinion(vouch.clone(), Hostile);
        assert_eq!(vouched.settled(Benign), Some(Settled::Lowered));
        assert_eq!(
            opinion(vouch, Benign).settled(Benign),
            Some(Settled::Confirmed)
        );

        let agrees = opinion(analysis.clone(), Hostile);
        assert_eq!(agrees.settled(Hostile), None, "the model's number stands");
        assert_eq!(
            opinion(analysis, Benign).settled(Suspicious),
            Some(Settled::Raised)
        );
    }

    /// An answer nothing here analyzed is graded by its own level, then by its
    /// review against the hostile rules it names; a citation is not a rule.
    #[test]
    fn an_adopted_answer_is_graded_by_its_review() {
        let rule = |id: &str| crate::hopper::Finding {
            id: id.into(),
            crit: 5,
            ..Default::default()
        };
        let reviewed = |label, fires_at, findings: Vec<crate::hopper::Finding>| Verdict {
            fires_at,
            findings,
            reviewed: Some(label),
            ..Verdict::default()
        };
        let class = |verdict: &Verdict| adopted_class(verdict, Some(25));

        assert_eq!(
            class(&answer(Level::At(0), None, &[])),
            Some(Classification::Hostile),
            "no review: the level's class"
        );
        assert_eq!(
            class(&reviewed(ReviewLabel::DualUse, Level::At(0), vec![])),
            Some(Classification::Suspicious)
        );
        assert_eq!(
            class(&reviewed(ReviewLabel::Bad, Level::At(0), vec![])),
            Some(Classification::Hostile)
        );
        let two = || vec![rule("objectives/a::x"), rule("objectives/b::y")];
        assert_eq!(
            class(&reviewed(ReviewLabel::Good, Level::Clean, two())),
            Some(Classification::Suspicious),
            "cleared, and two rules contest it"
        );
        assert_eq!(
            class(&reviewed(
                ReviewLabel::Good,
                Level::Clean,
                vec![rule("objectives/a::x"), rule("intel/feed/malicious")]
            )),
            Some(Classification::Benign),
            "one rule and a citation do not"
        );
        assert_eq!(
            class(&reviewed(
                ReviewLabel::Good,
                Level::Clean,
                vec![rule("objectives/a::x"), rule("objectives/a::x")]
            )),
            Some(Classification::Benign),
            "one rule named twice is one rule"
        );
        assert_eq!(
            class(&reviewed(ReviewLabel::Good, Level::Manual, two())),
            None,
            "no level, no class"
        );
    }
}
