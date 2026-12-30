//! Verdict index: what we already know about a sha256, a PURL or a URL, in the
//! compact form the lookup routes answer with.
//!
//! The expensive artifact of an analysis is the cleave report, and that is
//! already cached twice over: cleave memoizes the top-level report by content
//! sha (`toplevel_report_cache`), and `crate::analysis_cache` memoizes the
//! grafted sub-report of every fetched dependency. Neither can answer "what is
//! the verdict for this sha" on its own — cleave's key folds in the file type
//! and an options hash a caller holding only a digest cannot reconstruct, and
//! rebuilding `lvl` from a report costs feature extraction plus model
//! inference, which a lookup must not wait on.
//!
//! So this stores the *answer*, not the analysis: a kilobyte of verdict per
//! artifact, written through as each analysis finishes and served without the
//! model, cleave, or an analyze slot. A miss is a normal answer — the routes
//! report "unknown sample" and the caller asks for a real analysis.
//!
//! Namespaced by the same ruleset-version token the analysis cache uses, so a
//! rules, model, or engine change lands in a fresh namespace rather than
//! serving a verdict the current detector would no longer give. Disabled by
//! `SCAN_NO_ANALYSIS_CACHE=1`, which
//! degrades every lookup to "unknown" rather than to an error.
//!
//! A digest names its bytes forever. A name does only when it cannot come to
//! mean other bytes — `crate::fetch::immutable_coordinate` — and a URL is
//! judged by the PURL it parses into, when it parses into one. Every other
//! name (a gem, a young PyPI release, a git tag, any other URL) answers from
//! here for `MUTABLE_ALIAS_TTL` after it was last resolved, and is resolved
//! again after that.

use std::num::NonZeroUsize;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard, OnceLock, PoisonError};
use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::model::Level;

/// Findings kept per verdict. The wire view serves the worst few; the rest are
/// headroom so the projection can widen without re-analyzing everything.
const MAX_STORED_HITS: usize = 10;

/// How long a mutable name — one whose bytes can change under it — answers
/// from the index after the analysis that last resolved it. Immutable names
/// keep their alias for the life of the ruleset namespace.
pub(crate) const MUTABLE_ALIAS_TTL: Duration = Duration::from_secs(30 * 60);

/// Criticality floor for a stored finding: 3 notable, 4 suspicious, 5 hostile.
/// Anything below is baseline noise that no consumer gates on.
const MIN_HIT_CRIT: u8 = 3;

/// Verdicts memoized in process, ahead of the on-disk read.
const MEMO_CAPACITY: NonZeroUsize = match NonZeroUsize::new(1024) {
    Some(n) => n,
    None => NonZeroUsize::MIN,
};

/// One finding, flattened to what a consumer gates on.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Hit {
    /// Stable trait identifier (`objectives/execution/shell/bash`).
    pub id: String,
    /// Criticality ordinal: 3 notable, 4 suspicious, 5 hostile.
    pub crit: u8,
    /// Path inside the artifact the finding fired on.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub file: String,
    /// The component it is about — a dependency's locator when the finding
    /// came from one, else the artifact's own PURL.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub pkg: String,
    /// One-line description.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub desc: String,
    /// Byte offset of the match inside `file`, when the finding recorded one.
    /// Taken from the first evidence span cleave attached, or from the single
    /// contributing member of an inherited finding.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub off: Option<u64>,
    /// 1-based source line of the match, when known. Only text-shaped matches
    /// carry one; a byte-oriented finding has `off` and no `line`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub line: Option<u64>,
}

/// The stored answer for one artifact.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Verdict {
    /// Content digest of the artifact this verdict is about.
    pub sha256: String,
    /// `ml.lvl`: the tightest pool-adjusted false-positive level at which
    /// this artifact grades hostile. Callers gate on this.
    pub lvl: Level,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fpr_policy: Option<crate::engine::FprPolicy>,
    /// Explicit class when the merged level cannot be re-thresholded.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub assigned_class: Option<crate::model::Classification>,
    /// Scan build that produced the verdict.
    pub eng: String,
    /// RFC 3339 timestamp of the analysis.
    pub at: String,
    /// The PURL this artifact was fetched as, when it was.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub purl: Option<String>,
    /// The LLM's one-sentence account of the artifact, when `--llm` ran, in
    /// its own words whether or not the verdict followed it.
    /// Where OpenHash was asked, its sentence instead for a file a person
    /// reviewed, or one this machine's model said nothing of.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub why: Option<String>,
    /// What a person's review ruled these bytes to be, when OpenHash said one
    /// did.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<crate::hopper::ReviewLabel>,
    /// Worst findings, most critical first, at most `MAX_STORED_HITS`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub hits: Vec<Hit>,
    /// The traits revision the verdict was reached under. Absent from entries
    /// written before it was recorded, which then name no analyzer: a reader
    /// must treat them as reached under rules it cannot identify.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub traits: Option<String>,
    /// When those traits were committed (RFC 3339), when the install said.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub traits_at: Option<String>,
    /// Inline release-drift outcome when `--drift` ran on this artifact.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub drift: Option<crate::drift::ScanDrift>,
}

impl Verdict {
    /// Project a finished scan into the stored answer. `purl` is the locator
    /// the artifact was requested by, when the request named one.
    pub fn from_scan(result: &crate::engine::ScanResult, purl: Option<&str>) -> Self {
        let report = result.cleave.as_ref();
        let installed = report.and_then(|report| report.installed());
        let why = match &result.interpretation {
            Some(crate::interpret::Interpretation::Graded(graded)) => {
                Some(graded.interpretation.trim())
                    .filter(|why| !why.is_empty())
                    .map(str::to_owned)
            }
            Some(crate::interpret::Interpretation::Failed(_)) | None => None,
        };
        let label = result.review();
        // A review's account outranks this machine's model; otherwise the
        // local interpretation leads and OpenHash's stands in for none.
        let openhash = result.openhash_reason.clone();
        let drift_reason = result
            .drift
            .as_ref()
            .filter(|d| d.steered)
            .and_then(|d| d.reason.clone());
        let why = if label.is_some() {
            openhash.or(why).or(drift_reason)
        } else {
            why.or(drift_reason).or(openhash)
        };
        let fpr_policy = result.fpr_policy;
        Self {
            sha256: result.sha256.clone(),
            lvl: result.level,
            fpr_policy,
            assigned_class: (result.level == Level::Manual
                || result.level != result.model.level
                || result.classification != result.model.class
                || result
                    .upload
                    .as_ref()
                    .is_some_and(crate::engine::UploadDoc::has_assigned_class))
            .then_some(result.classification),
            eng: crate::engine::ENGINE_VERSION.to_string(),
            at: result.analyzed_at.clone(),
            purl: purl.map(str::to_owned),
            why,
            label,
            hits: report.map(|report| report.hits(purl)).unwrap_or_default(),
            traits: report
                .and_then(|report| report.traits_version())
                .map(str::to_owned),
            traits_at: installed
                .and_then(|traits| traits.committed)
                .map(crate::civil::rfc3339),
            drift: result.drift.clone(),
        }
    }
}

/// The worst findings across every file in a report, most critical first.
///
/// One selection rule, shared by everything that reports findings, so two
/// consumers never disagree about which ones matter. Notable and above
/// ([`MIN_HIT_CRIT`]), including cross-file composites, deduplicated, capped at
/// [`MAX_STORED_HITS`]. A finding from a dependency names it in `pkg`; any
/// other leaves `pkg` empty for the caller to attribute.
#[must_use]
pub(crate) fn collect_hits(report: &cleave::types::CompactReport) -> Vec<Hit> {
    let mut hits: Vec<Hit> = Vec::new();
    let mut seen = std::collections::HashSet::new();
    let files_by_id: std::collections::HashMap<_, _> =
        report.files.iter().map(|file| (file.id, file)).collect();
    for file in &report.files {
        for finding in &file.findings {
            if finding.criticality < MIN_HIT_CRIT {
                continue;
            }
            // Skip an inherited duplicate only when a contributor actually
            // carries this same finding. A container composite's contributors
            // can carry only its component traits; dropping that composite
            // would erase the only suspicious/hostile finding from JSON.
            if finding.from.iter().any(|source| {
                source.file != file.id
                    && files_by_id.get(&source.file).is_some_and(|member| {
                        member.findings.iter().any(|candidate| {
                            candidate.id == finding.id
                                && candidate.criticality >= MIN_HIT_CRIT
                                && candidate.dep.as_ref().map(|d| &d.locator)
                                    == finding.dep.as_ref().map(|d| &d.locator)
                        })
                    })
            }) {
                continue;
            }
            let pkg = finding.dep.as_ref().map_or("", |d| d.locator.as_str());
            // One row per (trait, file, component): the same trait firing on a
            // dozen members of one archive is one fact, not a dozen.
            if !seen.insert((finding.id.as_str(), file.path.as_str(), pkg)) {
                continue;
            }
            let (path, off, line) = locate(report, file, finding);
            hits.push(Hit {
                id: finding.id.clone(),
                crit: finding.criticality,
                file: path,
                pkg: pkg.to_owned(),
                desc: finding.description.clone(),
                off,
                line,
            });
        }
    }
    // Worst first, then by id — the order every layer ranks hits in, so one
    // artifact reads the same whichever layer answered.
    hits.sort_by(|a, b| b.crit.cmp(&a.crit).then_with(|| a.id.cmp(&b.id)));
    hits.truncate(MAX_STORED_HITS);
    hits
}

/// The finding id on a bloom-derived answer, mirroring hopper's `feedTraitID`.
///
/// Namespaced apart from the analyzer's taxonomy (`objectives/…`, `metadata/…`)
/// for the reason hopper gives: those ids say what an artifact DOES, and this
/// one says where a claim about it CAME FROM. A consumer resolving trait ids to
/// documentation would otherwise look this up and find nothing.
const FEED_TRAIT_ID: &str = "intel/feed/malicious";

/// The finding id when our own catalogue is the source rather than an outside
/// feed. Same namespace, different claim: the corpus convicted this artifact at
/// some earlier point, and the filter remembers only that it did.
const CORPUS_TRAIT_ID: &str = "intel/corpus/known-bad";

/// Synthesize the answer a bloom match justifies on its own, for an artifact no
/// stored verdict covers.
///
/// This is scan's mirror of hopper's `fromLedger`: rather than answering
/// "unknown" about a digest several operators call malware, answer with what
/// they say, marked as what it is. It lets the server answer without a round
/// trip to hopper, and without holding a verdict of its own.
///
/// # The levels
///
/// A filter is membership, not a measurement — the tier survives, the level does
/// not. So each tier reports the LOOSEST level its band can justify, because
/// claiming a tighter one would assert evidence we cannot see:
///
/// * `sighted-hostile` covers hopper's `Conclusive`/`Corroborated`/`Strong`
///   (floors 1/10/25). We cannot tell which, so we report 25 — enough to
///   convict at the default budget, and no more.
/// * `sighted-suspicious` covers `Moderate`/`Weak` (floors 50/100), reported as
///   100. Above the default budget on purpose: a lone unadjudicated citation
///   allows, and blocks only for a caller who has widened past it.
/// * `known-bad` is our own prior conviction, reported at the operating level.
///
/// Never 0, and never below the default budget, for hopper's reason: a derived
/// level should be able to convict without outranking measurement.
///
/// # The empty engine
///
/// `eng` is deliberately empty. Downstream branches on it to tell a measured
/// verdict from a citation: a caller's view may omit an empty `eng` entirely,
/// and a cache treats an engine-less body as short-lived and refuses to let it
/// stand in for an analysis. Stamping a build here would make a filter
/// hit read as a scan we never ran, which is the one thing this must not do.
#[derive(Debug)]
pub struct BloomClaim {
    /// The level this claim justifies on its own: [`Level::Clean`] for a skip.
    pub lvl: Level,
    /// The synthesized finding naming why; `None` for a skip, which is an
    /// answer even though it names no evidence.
    pub finding: Option<BloomFinding>,
}

/// The finding a filter hit is reported as.
#[derive(Debug)]
pub struct BloomFinding {
    /// Criticality: 5 hostile, 4 suspicious.
    pub crit: u8,
    /// Which taxonomy made the claim.
    pub id: &'static str,
    /// One sentence a person reads.
    pub desc: &'static str,
}

/// What a bloom decision alone justifies saying, or `None` when it justifies
/// nothing.
///
/// `Skip` maps to a clean claim with no finding: the filters say we looked at
/// this and found nothing. `Unknown` maps to `None` — no filter had an
/// opinion, so there is nothing to report and the caller's own policy decides.
///
/// One definition, read by both the native lookup route and the `/v1` decision,
/// so the two cannot drift into answering the same filter hit differently.
#[must_use]
pub fn bloom_claim(decision: crate::bloom_repo::Decision) -> Option<BloomClaim> {
    use crate::bloom_repo::Decision;
    let convicted = |lvl, crit, id, desc| BloomClaim {
        lvl,
        finding: Some(BloomFinding { crit, id, desc }),
    };
    let default_level = Level::At(CONVICTED_LEVEL);
    Some(match decision {
        Decision::Skip => BloomClaim {
            lvl: Level::Clean,
            finding: None,
        },
        // Conflicted is a bless standing beside a conviction. Worst wins, so it
        // answers as the conviction — but says so, because the disagreement is
        // the operator's problem to see.
        Decision::KnownBad | Decision::Conflicted => convicted(
            default_level,
            5,
            CORPUS_TRAIT_ID,
            "Catalogued as malicious by a previous analysis in our corpus.",
        ),
        Decision::SightedHostile => convicted(
            default_level,
            5,
            FEED_TRAIT_ID,
            "Cited as malicious by corroborated threat intelligence.",
        ),
        Decision::SightedSuspicious => convicted(
            Level::At(SIGHTED_SUSPICIOUS_LEVEL),
            4,
            FEED_TRAIT_ID,
            "Cited as malicious by one unadjudicated threat intelligence source.",
        ),
        // No filter had an opinion, or one that might have could not be read.
        Decision::Unknown | Decision::Unavailable => return None,
    })
}

/// The level a catalogued or corroborated conviction justifies — hopper's
/// `CriticalLevel` (and `Floor(Strong)`). A contract with hopper, not the
/// model's default level; keep the pair in sync.
pub(crate) const CONVICTED_LEVEL: u16 = 25;

/// The level a lone, unadjudicated outside citation justifies — hopper's
/// `Floor(Weak)`. Above the default budget deliberately, so it does not convict
/// by itself. Mirrors hopper's corroboration.go; keep the pair in sync.
const SIGHTED_SUSPICIOUS_LEVEL: u16 = 100;

/// Where a finding fired, as a reader holding the artifact can open it:
/// the file inside the artifact (empty for the artifact itself, the members
/// of a nested archive joined by `!!`), the byte offset in that file, and
/// the 1-based line.
///
/// The offset is the finding's first evidence span. A finding that fired in
/// a region decoded out of a file (`file##base64@0x28`) is placed where the
/// region was decoded from, since the decoded bytes exist in no file.
fn locate(
    report: &cleave::types::CompactReport,
    file: &cleave::types::CompactFile,
    finding: &cleave::types::CompactTrait,
) -> (String, Option<u64>, Option<u64>) {
    use cleave::types::{ARCHIVE_DELIMITER, ENCODING_DELIMITER};
    let inside = |path: &str| {
        path.split_once(ARCHIVE_DELIMITER)
            .map_or(String::new(), |(_, inside)| inside.to_owned())
    };
    let Some((holder, region)) = file.path.rsplit_once(ENCODING_DELIMITER) else {
        let off = finding.ev.first().map(|&[off, _len]| off);
        let line = off.and_then(|off| line_at(file, off));
        return (inside(&file.path), off, line);
    };
    // cleave repeats the member around the delimiter: `a.js!!a.js##base64@0x28`.
    let holder = holder
        .rsplit_once(ARCHIVE_DELIMITER)
        .filter(|(before, member)| {
            before == member || before.ends_with(&format!("{ARCHIVE_DELIMITER}{member}"))
        })
        .map_or(holder, |(before, _)| before);
    let off = cleave::types::leaf_step(region).map(|(_, off)| off);
    let line = off.and_then(|off| {
        let holder = report.files.iter().find(|f| f.path == holder)?;
        line_at(holder, off)
    });
    (inside(holder), off, line)
}

/// The 1-based line holding byte `off` of `file`. A text context window
/// holding that byte names it: the window's own `line` labels its first
/// byte, so the match's line is that plus the newlines before it. A byte in
/// a binary window, or in none, has no line.
fn line_at(file: &cleave::types::CompactFile, off: u64) -> Option<u64> {
    file.context.iter().find_map(|window| {
        let start = window.line?;
        let at = usize::try_from(off.checked_sub(window.loc)?)
            .ok()
            .filter(|&at| at < window.data.len())?;
        let newlines = window.data[..at].iter().filter(|&&b| b == b'\n').count();
        Some(start + newlines as u64)
    })
}

/// Handle to the index directory for the current ruleset version.
#[derive(Debug)]
pub struct Index {
    dir: PathBuf,
    /// Recently served verdicts, keyed by content sha. A PURL hit resolves to a
    /// sha first, so both key kinds share one memo.
    memo: Mutex<lru::LruCache<String, Verdict>>,
}

/// Root of the verdict index (`…/atomdrift/scan/lookup`), above the
/// per-ruleset-version subdirectory. Entries live at `lookup/<version>/…`, two
/// levels below this root — the shape [`crate::cache_cleanup`] reclaims.
#[must_use]
pub(crate) fn index_base() -> Option<PathBuf> {
    Some(crate::cache_dir()?.join("lookup"))
}

/// The process-wide index, opened once. `None` when disabled or unusable, in
/// which case every lookup answers "unknown". Opened once because the ruleset
/// it is namespaced by changes only between processes: rules, models and
/// filters are refreshed before a scan or a server starts, never during one.
pub fn global() -> Option<&'static Index> {
    static GLOBAL: OnceLock<Option<Index>> = OnceLock::new();
    GLOBAL
        .get_or_init(|| {
            if crate::env::flag(crate::env::SCAN_NO_ANALYSIS_CACHE) {
                return None;
            }
            let base = index_base()?;
            let version = crate::analysis_cache::ruleset_version();
            crate::analysis_cache::prune_stale_versions(&base, &version);
            Index::open(base.join(version))
        })
        .as_ref()
}

impl Index {
    /// Open (creating on first use) the index in `dir`. A failure degrades to
    /// `None` — "we know nothing" — and is said once, here.
    fn open(dir: PathBuf) -> Option<Self> {
        if let Err(e) = std::fs::create_dir_all(&dir) {
            tracing::warn!(dir = %dir.display(), error = %e, "verdict index unavailable; lookups answer unknown");
            return None;
        }
        Some(Self {
            dir,
            memo: Mutex::new(lru::LruCache::new(MEMO_CAPACITY)),
        })
    }

    /// The memo, even after a panicking holder: an LRU of finished answers has
    /// no invariant a panic can break, and giving up on it would disable the
    /// memo for the life of the process.
    fn memo(&self) -> MutexGuard<'_, lru::LruCache<String, Verdict>> {
        self.memo.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The verdict for a content digest, or `None` when we hold none.
    pub fn sha(&self, sha256: &str) -> Option<Verdict> {
        let sha = normalize_sha(sha256)?;
        if let Some(hit) = self.memo().get(&sha) {
            return Some(hit.clone());
        }
        // A missing entry is the ordinary miss; an unreadable one is a miss
        // too, but worth a line.
        let found = match std::fs::read(self.verdict_path(&sha)) {
            Ok(bytes) => serde_json::from_slice::<Verdict>(&bytes)
                .map_err(|e| tracing::debug!(sha256 = %sha, error = %e, "unreadable verdict index entry"))
                .ok(),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
            Err(e) => {
                tracing::debug!(sha256 = %sha, error = %e, "unreadable verdict index entry");
                None
            }
        };
        // Only hits are memoized: a miss must see a verdict another process
        // writes to the shared index later.
        if let Some(verdict) = &found {
            self.memo().put(sha, verdict.clone());
        }
        found
    }

    /// The verdict for a PURL, resolved through the alias index. `None` when
    /// the PURL is unparseable, unseen, mutable and last resolved more than
    /// [`MUTABLE_ALIAS_TTL`] ago, or its artifact has since been pruned.
    pub fn purl(&self, purl: &str) -> Option<Verdict> {
        self.purl_at(purl, crate::civil::now_secs())
    }

    fn purl_at(&self, purl: &str, now: u64) -> Option<Verdict> {
        let key = purl_key(purl)?;
        let immutable = crate::fetch::immutable_coordinate(purl, None);
        self.resolve_alias(&self.alias_path(&key), immutable, now)
    }

    /// The verdict for the bytes last analyzed from `url`. A URL that parses
    /// into an immutable PURL (a registry tarball) keeps its alias; any other
    /// answers for [`MUTABLE_ALIAS_TTL`] after it was last fetched.
    pub fn url(&self, url: &str) -> Option<Verdict> {
        self.url_at(url, crate::civil::now_secs())
    }

    fn url_at(&self, url: &str, now: u64) -> Option<Verdict> {
        // A URL's bytes can never change only when it parses into a PURL
        // naming an immutable file, such as a registry's tarball for a
        // published version or a PyPI file. The alias is keyed by the URL, so
        // it is that exact file, which is what lets a PyPI file count where its
        // release would not. `url_to_purl` recognizes registry hosts only, so a
        // look-alike path elsewhere stays an ordinary, mutable URL.
        let immutable = fletch::purl::url_to_purl(url.trim())
            .is_some_and(|purl| crate::fetch::immutable_file(&purl));
        self.resolve_alias(&self.url_alias_path(url), immutable, now)
    }

    /// Record that `url` served the bytes `sha256` names, now.
    pub fn alias_url(&self, url: &str, sha256: &str) {
        let Some(sha) = normalize_sha(sha256) else {
            return;
        };
        let line = alias_line(&sha, crate::civil::now_secs());
        if let Err(e) = crate::write_atomic(&self.url_alias_path(url), line.as_bytes(), true) {
            tracing::debug!(sha256 = %sha, error = %e, "verdict index url alias write failed");
        }
    }

    /// Follow the alias at `path` to its verdict. A mutable name's alias
    /// stands only within [`MUTABLE_ALIAS_TTL`] of when it was written; one
    /// written before aliases carried a time has none, and so has expired.
    fn resolve_alias(&self, path: &Path, immutable: bool, now: u64) -> Option<Verdict> {
        let alias = std::fs::read_to_string(path).ok()?;
        let mut fields = alias.split_whitespace();
        let sha = fields.next()?;
        let resolved_at = fields.next().and_then(|at| at.parse::<u64>().ok());
        let fresh = resolved_at
            .is_some_and(|at| crate::civil::fresh_at(at, MUTABLE_ALIAS_TTL.as_secs(), now));
        if !immutable && !fresh {
            tracing::debug!(
                alias = %path.display(),
                resolved_at,
                ttl_s = MUTABLE_ALIAS_TTL.as_secs(),
                "mutable name's alias has expired; it must be resolved again",
            );
            return None;
        }
        // An alias outliving its verdict (evicted by the cache sweeper) reads
        // as a miss, which is the honest answer.
        self.sha(sha)
    }

    /// Store a verdict, plus a PURL alias when the artifact was fetched as one.
    ///
    /// First write wins: the bytes are the identity, so a second analysis of
    /// them within one ruleset namespace has nothing new to say. Best-effort —
    /// the caller already holds the answer, so any failure here is silent.
    pub fn put(&self, verdict: &Verdict) {
        self.store(verdict, false);
    }

    /// Replace a verdict during an explicit refresh. The digest remains the
    /// identity, but the caller has deliberately asked to renew the judgment
    /// and the in-process index must not keep serving the pre-refresh value.
    pub fn replace(&self, verdict: &Verdict) {
        self.store(verdict, true);
    }

    fn store(&self, verdict: &Verdict, overwrite: bool) {
        let Some(sha) = normalize_sha(&verdict.sha256) else {
            return;
        };
        if overwrite || self.sha(&sha).is_none() {
            let Ok(json) = serde_json::to_vec(verdict) else {
                return;
            };
            // Without `overwrite` the first verdict filed stands, even against
            // a concurrent writer that also found none.
            if let Err(e) = crate::write_atomic(&self.verdict_path(&sha), &json, overwrite) {
                tracing::debug!(sha256 = %sha, error = %e, "verdict index write failed");
                return;
            }
            self.memo().put(sha.clone(), verdict.clone());
        }
        // The alias is rewritten even when the verdict stood: this analysis
        // resolved the name again, which restarts a mutable name's
        // MUTABLE_ALIAS_TTL. It is written after the verdict it points at, so
        // a PURL never resolves to a sha whose record is not yet readable. And
        // only for a
        // PURL that names the whole release: one whose `file_name`, `kind` or
        // subpath selected a single artifact of it is a verdict about that
        // artifact, and filed under the bare coordinate it would answer for
        // every other artifact the release ships.
        if let Some(purl) = verdict.purl.as_deref().map(str::trim)
            && fletch::purl::normalize(purl)
                .is_some_and(|full| fletch::purl::identity(purl).is_some_and(|bare| bare == full))
            && let Some(key) = purl_key(purl)
            && let Err(e) = crate::write_atomic(
                &self.alias_path(&key),
                alias_line(&sha, crate::civil::now_secs()).as_bytes(),
                true,
            )
        {
            tracing::debug!(sha256 = %sha, error = %e, "verdict index alias write failed");
        }
    }

    fn verdict_path(&self, sha256: &str) -> PathBuf {
        self.dir.join(format!("{sha256}.json"))
    }

    /// PURL aliases sit beside the verdicts rather than in a subdirectory, so
    /// every entry in the namespace is one file at one depth — the shape the
    /// cache sweeper reclaims (see [`crate::cache_cleanup`]).
    fn alias_path(&self, key: &str) -> PathBuf {
        self.dir.join(format!("{key}.purl"))
    }

    /// A URL's alias, named by the digest of the URL so no caller text becomes
    /// a path component.
    fn url_alias_path(&self, url: &str) -> PathBuf {
        use sha2::{Digest, Sha256};
        self.dir.join(format!(
            "{}.url",
            crate::digest::hex(&Sha256::digest(url.trim().as_bytes()))
        ))
    }
}

/// An alias file's contents: the digest it resolves to, and when (Unix
/// seconds, UTC) the name was resolved to it.
fn alias_line(sha: &str, now: u64) -> String {
    format!("{sha} {now}")
}

/// Lowercased digest, or `None` when the input is not 64 hex characters.
fn normalize_sha(raw: &str) -> Option<String> {
    let sha = raw.trim().to_ascii_lowercase();
    crate::digest::is_sha256(&sha).then_some(sha)
}

/// Filename for a PURL's alias: the digest of its identity form, so scoped
/// names, qualifiers, and case folding cannot produce a path component.
/// Keyed through `fletch::purl::identity` — the same canonicalization the
/// bloom filters use, so a PURL that hits one hits the other.
fn purl_key(purl: &str) -> Option<String> {
    use sha2::{Digest, Sha256};
    let identity = fletch::purl::identity(purl.trim())?;
    Some(crate::digest::hex(&Sha256::digest(identity.as_bytes())))
}

/// Digest first, because a digest names exact bytes and a verdict filed under
/// it is about those bytes and nothing else. The PURL is consulted only when
/// the digest is unknown — lazily, so an exact hit costs no index lookup at all
/// — and its verdict is accepted only if it resolved to the same digest.
///
/// That last condition is the whole point of holding both keys. A release whose
/// artifact has changed under it still has a perfectly good verdict; it is just
/// a verdict about a different artifact than the caller asked about, and
/// serving it would answer a question nobody posed.
pub(crate) fn pick_verdict(
    by_sha: Option<Verdict>,
    by_purl: impl FnOnce() -> Option<Verdict>,
    sha: &str,
) -> Option<Verdict> {
    by_sha.or_else(|| by_purl().filter(|v| v.sha256.eq_ignore_ascii_case(sha)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bloom_repo::Decision;

    #[test]
    fn collect_hits_preserves_cross_file_composite_and_deduplicates_inheritance() {
        use cleave::types::{CompactFile, CompactReport, CompactTrait};
        let source = |file| serde_json::from_value(serde_json::json!({"file":file})).unwrap();
        let composite = CompactTrait {
            id: "objectives/test::cross-file-clock".into(),
            criticality: 4,
            from: vec![source(1), source(2)],
            ..Default::default()
        };
        let native = CompactTrait {
            id: "objectives/test::native-payload".into(),
            criticality: 5,
            ev: vec![[12, 3]],
            ..Default::default()
        };
        let mut inherited = native.clone();
        inherited.from = vec![source(1)];
        inherited.ev.clear();
        let report = CompactReport {
            files: vec![
                CompactFile {
                    id: 0,
                    path: "extension.vsix".into(),
                    findings: vec![composite, inherited],
                    ..Default::default()
                },
                CompactFile {
                    id: 1,
                    path: "extension.vsix!!extension.js".into(),
                    findings: vec![native],
                    ..Default::default()
                },
                CompactFile {
                    id: 2,
                    path: "extension.vsix!!package.json".into(),
                    ..Default::default()
                },
            ],
            ..Default::default()
        };
        let hits = collect_hits(&report);
        assert_eq!(hits.len(), 2);
        assert_eq!(hits[0].file, "extension.js", "the path inside the artifact");
        assert_eq!(hits[0].off, Some(12));
        assert_eq!(hits[1].id, "objectives/test::cross-file-clock");
        assert_eq!(hits[1].file, "", "the artifact itself");
        assert_eq!((hits[1].off, hits[1].line), (None, None));
    }

    /// No filter had an opinion, so there is nothing to say — this must stay a
    /// miss rather than becoming a fabricated `allow`.
    #[test]
    fn an_unknown_decision_synthesizes_nothing() {
        assert!(bloom_claim(Decision::Unknown).is_none());
    }

    /// A bless answers benign and names no evidence: the filters say we looked
    /// and found nothing, which is an answer, but not a finding.
    #[test]
    fn a_bless_answers_benign_with_no_findings() {
        let claim = bloom_claim(Decision::Skip).expect("a bless is answerable");
        assert_eq!(claim.lvl, Level::Clean);
        assert!(claim.finding.is_none(), "a bless names no evidence");
    }

    /// Levels follow hopper's floors: the loosest its band can justify, never
    /// tighter than the evidence a filter can carry.
    #[test]
    fn derived_levels_are_the_loosest_of_their_band() {
        let default_level = CONVICTED_LEVEL;
        let level = |d: Decision| match bloom_claim(d).map(|c| c.lvl) {
            Some(Level::At(n)) => n,
            other => panic!("{d:?}: expected a level, got {other:?}"),
        };
        assert_eq!(level(Decision::SightedHostile), default_level);
        assert_eq!(level(Decision::KnownBad), default_level);
        assert_eq!(
            level(Decision::SightedSuspicious),
            SIGHTED_SUSPICIOUS_LEVEL,
            "a lone unadjudicated citation must not convict at the default budget"
        );
        assert!(
            SIGHTED_SUSPICIOUS_LEVEL > default_level,
            "suspicious must sit above the default budget, or it blocks by itself"
        );
    }

    /// Hostile cites the feed taxonomy, our own catalogue does not — the point
    /// of the split is that they are different claims.
    #[test]
    fn derived_findings_name_their_source() {
        let id = |d: Decision| {
            bloom_claim(d)
                .and_then(|c| c.finding)
                .expect("a finding")
                .id
        };
        assert_eq!(id(Decision::SightedHostile), FEED_TRAIT_ID);
        assert_eq!(id(Decision::SightedSuspicious), FEED_TRAIT_ID);
        assert_eq!(id(Decision::KnownBad), CORPUS_TRAIT_ID);
        assert_eq!(id(Decision::Conflicted), CORPUS_TRAIT_ID);
    }

    fn verdict(sha: &str) -> Verdict {
        Verdict {
            sha256: sha.to_string(),
            lvl: Level::Clean,
            fpr_policy: None,
            assigned_class: None,
            eng: "test".to_string(),
            at: "2026-08-20T00:00:00Z".to_string(),
            purl: None,
            why: None,
            label: None,
            traits: None,
            traits_at: None,
            hits: Vec::new(),
            drift: None,
        }
    }

    /// The index outlives builds: entries written while `lvl` was an
    /// `Option<i32>` still read, and write back byte for byte.
    #[test]
    fn stored_levels_keep_their_bytes() {
        for (json, lvl) in [
            (
                r#"{"sha256":"ab","lvl":-1,"eng":"2.11.0","at":"2026-08-20T00:00:00Z"}"#,
                Level::Clean,
            ),
            (
                r#"{"sha256":"ab","lvl":25,"eng":"2.11.0","at":"2026-08-20T00:00:00Z"}"#,
                Level::At(25),
            ),
            (
                r#"{"sha256":"ab","lvl":null,"eng":"2.11.0","at":"2026-08-20T00:00:00Z"}"#,
                Level::Manual,
            ),
        ] {
            let v: Verdict = serde_json::from_str(json).expect("an old entry reads");
            assert_eq!(v.lvl, lvl);
            assert_eq!(serde_json::to_string(&v).expect("serialize"), json);
        }
    }

    /// An entry written before the traits revision was recorded names no
    /// analyzer, and one written after keeps the revision it was reached under.
    #[test]
    fn stored_traits_revision_is_kept_or_absent() {
        let old = r#"{"sha256":"ab","lvl":25,"eng":"2.11.0","at":"2026-08-20T00:00:00Z"}"#;
        let v: Verdict = serde_json::from_str(old).expect("an old entry reads");
        assert_eq!(v.traits, None, "an old entry names no analyzer");

        let new = r#"{"sha256":"ab","lvl":25,"eng":"3.0.0","at":"2026-11-29T00:00:00Z","traits":"e9489"}"#;
        let v: Verdict = serde_json::from_str(new).expect("a new entry reads");
        assert_eq!(v.traits.as_deref(), Some("e9489"));
        assert_eq!(serde_json::to_string(&v).expect("serialize"), new);
    }

    /// An index in a fresh directory, kept alive by the returned guard.
    fn temp_index() -> (tempfile::TempDir, Index) {
        let dir = tempfile::tempdir().expect("tempdir");
        let index = Index::open(dir.path().join("v")).expect("open index");
        (dir, index)
    }

    #[test]
    fn round_trips_by_sha() {
        let (_dir, idx) = temp_index();
        let sha = "a".repeat(64);
        assert!(idx.sha(&sha).is_none(), "empty index is a miss");
        idx.put(&verdict(&sha));
        assert_eq!(idx.sha(&sha).expect("stored").lvl, Level::Clean);
        // Uppercase and surrounding whitespace name the same artifact.
        assert!(idx.sha(&format!(" {} ", sha.to_uppercase())).is_some());
    }

    #[test]
    fn resolves_purl_through_alias() {
        let (_dir, idx) = temp_index();
        let sha = "b".repeat(64);
        let mut v = verdict(&sha);
        v.purl = Some("pkg:npm/left-pad@1.3.0".to_string());
        idx.put(&v);
        let hit = idx.purl("pkg:npm/left-pad@1.3.0").expect("purl hit");
        assert_eq!(hit.sha256, sha);
        // Identity folding is the bloom filters' own, so the `pkg:` scheme and
        // case variations resolve to the same artifact.
        assert!(idx.purl("PKG:NPM/left-pad@1.3.0").is_some());
        assert!(idx.purl("pkg:npm/right-pad@1.3.0").is_none());
    }

    /// When a mutable name has expired: one second past the TTL from now.
    fn past_ttl() -> u64 {
        crate::civil::now_secs() + MUTABLE_ALIAS_TTL.as_secs() + 1
    }

    /// Store `sha` and alias it under `purl`.
    fn put_as(idx: &Index, sha: &str, purl: &str) {
        let mut v = verdict(sha);
        v.purl = Some(purl.to_string());
        idx.put(&v);
    }

    /// A published npm version can never name other bytes, so its alias
    /// answers however long ago it was resolved.
    #[test]
    fn an_immutable_purl_alias_never_expires() {
        let (_dir, idx) = temp_index();
        let sha = "1".repeat(64);
        put_as(&idx, &sha, "pkg:npm/left-pad@1.3.0");
        let hit = idx.purl_at("pkg:npm/left-pad@1.3.0", past_ttl());
        assert_eq!(hit.map(|v| v.sha256), Some(sha));
    }

    /// A gem version can be yanked and pushed again, so its alias answers only
    /// within the TTL of the analysis that resolved it — including the very
    /// edge of it — and is resolved again after.
    #[test]
    fn a_mutable_purl_alias_answers_within_the_ttl_only() {
        let (_dir, idx) = temp_index();
        let sha = "2".repeat(64);
        let purl = "pkg:gem/rails@7.1.0";
        put_as(&idx, &sha, purl);
        assert!(idx.purl(purl).is_some(), "fresh: answered");
        let edge = crate::civil::now_secs() + MUTABLE_ALIAS_TTL.as_secs() - 5;
        assert!(
            idx.purl_at(purl, edge).is_some(),
            "inside the TTL: answered"
        );
        assert!(
            idx.purl_at(purl, past_ttl()).is_none(),
            "past the TTL: resolved again"
        );
        // A young PyPI release can still gain files, and an index has no age
        // for it, so it is mutable too.
        let pypi = "pkg:pypi/requests@2.32.3";
        put_as(&idx, &"3".repeat(64), pypi);
        assert!(idx.purl_at(pypi, past_ttl()).is_none());
        // Written by a clock an hour ahead: not a time, so not fresh either.
        let behind = crate::civil::now_secs() - 3600;
        assert!(
            idx.purl_at(purl, behind).is_none(),
            "a future alias expired"
        );
    }

    /// A miss is not remembered: a verdict another process files later is
    /// served on the next ask.
    #[test]
    fn a_miss_sees_a_verdict_written_later() {
        let (dir, idx) = temp_index();
        let sha = "4".repeat(64);
        assert!(idx.sha(&sha).is_none());
        let other = Index::open(dir.path().join("v")).expect("open index");
        other.put(&verdict(&sha));
        assert!(idx.sha(&sha).is_some(), "the miss was not memoized");
    }

    /// Analyzing a mutable name again re-resolves it, restarting its TTL, even
    /// though the verdict for the same bytes stands as first written.
    #[test]
    fn reanalysis_restarts_a_mutable_alias() {
        let (_dir, idx) = temp_index();
        let sha = "4".repeat(64);
        let purl = "pkg:gem/rails@7.1.1";
        // An alias from before aliases carried a time: mutable, so expired.
        std::fs::write(idx.alias_path(&purl_key(purl).expect("key")), &sha).expect("write");
        assert!(
            idx.purl(purl).is_none(),
            "an untimed mutable alias has expired"
        );
        put_as(&idx, &sha, purl);
        assert!(idx.purl(purl).is_some(), "re-resolved: answered again");
    }

    /// An untimed alias for an immutable name still answers: nothing it could
    /// point at has changed.
    #[test]
    fn an_untimed_immutable_alias_still_answers() {
        let (_dir, idx) = temp_index();
        let sha = "5".repeat(64);
        idx.put(&verdict(&sha));
        let purl = "pkg:cargo/serde@1.0.200";
        std::fs::write(idx.alias_path(&purl_key(purl).expect("key")), &sha).expect("write");
        assert!(idx.purl_at(purl, past_ttl()).is_some());
    }

    /// A URL that parses into an immutable PURL is judged as that PURL: a
    /// registry tarball keeps its alias. One that parses into a mutable PURL,
    /// or into none, expires like any mutable name.
    #[test]
    fn a_url_is_judged_by_the_purl_it_parses_into() {
        let (_dir, idx) = temp_index();
        let sha = "6".repeat(64);
        idx.put(&verdict(&sha));
        for (url, immutable) in [
            // npm and crates.io never replace a published version.
            (
                "https://registry.npmjs.org/left-pad/-/left-pad-1.3.0.tgz",
                true,
            ),
            (
                "https://registry.npmjs.org/@scope/pkg/-/pkg-2.0.0.tgz",
                true,
            ),
            (
                "https://static.crates.io/crates/serde/serde-1.0.200.crate",
                true,
            ),
            // A commit pins a GitHub archive; a tag does not.
            (
                "https://codeload.github.com/o/r/tar.gz/0123456789abcdef0123456789abcdef01234567",
                true,
            ),
            ("https://codeload.github.com/o/r/tar.gz/v1.0.0", false),
            // A PyPI file can never be replaced or its name reused, so its
            // URL keeps its alias, wheel or sdist, though its release can
            // still gain other files.
            (
                "https://files.pythonhosted.org/packages/ab/cd/requests-2.32.3-py3-none-any.whl",
                true,
            ),
            (
                "https://files.pythonhosted.org/packages/ab/cd/requests-2.32.3.tar.gz",
                true,
            ),
            // A gem version can be yanked and pushed again.
            ("https://rubygems.org/downloads/rails-7.1.0.gem", false),
            // A registry-shaped path on another host is not that registry.
            ("https://evil.example/left-pad/-/left-pad-1.3.0.tgz", false),
            // And an ordinary URL names whatever its server sends now.
            ("https://example.com/app.tgz", false),
        ] {
            idx.alias_url(url, &sha);
            assert!(idx.url(url).is_some(), "{url}: fresh, answered");
            assert_eq!(
                idx.url_at(url, past_ttl()).is_some(),
                immutable,
                "{url}: past the TTL"
            );
        }
        assert!(idx.url("https://example.com/never-seen.tgz").is_none());
    }

    /// A URL alias names its file by digest: no caller text becomes a path.
    #[test]
    fn a_url_alias_cannot_escape_the_index() {
        let (dir, idx) = temp_index();
        let sha = "7".repeat(64);
        idx.put(&verdict(&sha));
        let url = "https://example.com/../../../../etc/passwd";
        idx.alias_url(url, &sha);
        assert!(idx.url(url).is_some());
        let alias = idx.url_alias_path(url);
        assert_eq!(alias.parent(), Some(dir.path().join("v").as_path()));
    }

    #[test]
    fn the_first_verdict_for_an_artifact_stands() {
        let (_dir, idx) = temp_index();
        let sha = "c".repeat(64);
        let mut rich = verdict(&sha);
        rich.why = Some("Postinstall launches a reverse shell.".to_string());
        rich.purl = Some("pkg:npm/evil@1.0.0".to_string());
        rich.hits = vec![Hit {
            id: "objectives/execution/shell/bash".to_string(),
            crit: 5,
            file: "lib/install.js".to_string(),
            pkg: "pkg:npm/evil@1.0.0".to_string(),
            desc: "Spawns bash from a npm postinstall hook".to_string(),
            off: Some(2048),
            line: Some(42),
        }];
        idx.put(&rich);

        // The same bytes seen again, this time with no interpretation and no
        // findings — a later write never displaces the stored answer.
        idx.put(&verdict(&sha));

        let kept = idx.sha(&sha).expect("stored");
        assert_eq!(kept.hits.len(), 1, "findings are not overwritten");
        assert!(kept.why.is_some(), "interpretation is not overwritten");
        assert_eq!(kept.purl.as_deref(), Some("pkg:npm/evil@1.0.0"));
    }

    #[test]
    fn an_explicit_refresh_replaces_the_local_verdict() {
        let (_dir, idx) = temp_index();
        let sha = "d".repeat(64);
        idx.put(&verdict(&sha));
        let mut refreshed = verdict(&sha);
        refreshed.why = Some("updated".to_string());
        idx.replace(&refreshed);
        assert_eq!(
            idx.sha(&sha).and_then(|v| v.why),
            Some("updated".to_string())
        );
    }

    /// A match reports the byte its first evidence span starts at, and the
    /// line that byte falls on — the window's own line advanced by the
    /// newlines before it. A window without line structure (a binary), or no
    /// window at all, leaves only the offset.
    #[test]
    fn a_finding_reports_the_byte_and_line_it_fired_on() {
        let mut finding = cleave::types::CompactTrait {
            id: "objectives/execution/shell/bash".to_string(),
            criticality: 5,
            description: String::new(),
            confidence: 1.0,
            mbc: None,
            attack: None,
            from: Vec::new(),
            ev: vec![[109, 4], [2048, 16]],
            uses: Vec::new(),
            dep: None,
        };
        let mut file = cleave::types::CompactFile {
            path: "pkg.tgz!!lib/install.js".to_string(),
            findings: vec![finding.clone()],
            ..Default::default()
        };
        let placed = |file: &cleave::types::CompactFile, finding: &cleave::types::CompactTrait| {
            let report = cleave::types::CompactReport {
                files: vec![file.clone()],
                ..Default::default()
            };
            let (path, off, line) = locate(&report, file, finding);
            assert_eq!(path, "lib/install.js", "the path inside the artifact");
            (off, line)
        };

        // Two lines of context before the match, so it sits on line 12.
        file.context = vec![cleave::types::ContextLine {
            loc: 100,
            line: Some(10),
            col: Some(1),
            data: b"one\ntwo\nspawn('bash')".to_vec(),
        }];
        assert_eq!(placed(&file, &finding), (Some(109), Some(12)));

        // A byte past the window's end is not in it.
        finding.ev = vec![[122, 4]];
        assert_eq!(placed(&file, &finding), (Some(122), None));
        finding.ev = vec![[109, 4]];

        // A binary window carries no line structure: the offset stands alone.
        file.context[0].line = None;
        assert_eq!(placed(&file, &finding), (Some(109), None));

        // Context trimmed away: the offset still locates it.
        file.context.clear();
        assert_eq!(placed(&file, &finding), (Some(109), None));

        // No evidence span: nowhere to point.
        finding.ev.clear();
        assert_eq!(placed(&file, &finding), (None, None));

        // A finding in a region decoded out of a file is placed where the
        // region was decoded from: bytes a reader can open.
        file.context = vec![cleave::types::ContextLine {
            loc: 100,
            line: Some(10),
            col: Some(1),
            data: b"one\ntwo\nspawn('bash')".to_vec(),
        }];
        let region = cleave::types::CompactFile {
            id: 1,
            path: "pkg.tgz!!lib/install.js!!lib/install.js##base64@0x6d".to_string(),
            ..Default::default()
        };
        let report = cleave::types::CompactReport {
            files: vec![file, region.clone()],
            ..Default::default()
        };
        finding.ev = vec![[3, 4]];
        assert_eq!(
            locate(&report, &region, &finding),
            ("lib/install.js".to_owned(), Some(109), Some(12))
        );
        // The artifact itself has no path inside itself.
        let root = cleave::types::CompactFile {
            path: "drop.sh".to_string(),
            ..Default::default()
        };
        assert_eq!(locate(&report, &root, &finding).0, "");
    }

    /// A panic while the memo was held must not switch the memo off for the
    /// life of the process: the verdict keeps coming from memory.
    #[test]
    fn a_poisoned_memo_keeps_serving() {
        let (_dir, idx) = temp_index();
        let sha = "e".repeat(64);
        idx.put(&verdict(&sha));
        let poisoned = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _held = idx.memo.lock();
            panic!("poison the memo");
        }));
        assert!(poisoned.is_err() && idx.memo.is_poisoned());
        std::fs::remove_file(idx.verdict_path(&sha)).expect("remove the stored copy");
        assert!(idx.sha(&sha).is_some(), "served from the memo");
    }

    /// Writes land whole and leave nothing behind: no temp file outlives the
    /// rename that publishes it.
    #[test]
    fn writes_leave_only_entries_behind() {
        let (_dir, idx) = temp_index();
        let mut v = verdict(&"f".repeat(64));
        v.purl = Some("pkg:npm/left-pad@1.3.0".to_string());
        idx.put(&v);
        let mut names: Vec<String> = std::fs::read_dir(&idx.dir)
            .expect("read index dir")
            .map(|e| e.expect("entry").file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        assert_eq!(names.len(), 2, "{names:?}");
        assert!(
            names
                .iter()
                .any(|n| n == &format!("{}.json", "f".repeat(64)))
        );
        assert!(names.iter().any(|n| n.ends_with(".purl")), "{names:?}");
    }

    #[test]
    fn rejects_keys_that_are_not_digests() {
        let (_dir, idx) = temp_index();
        assert!(idx.sha("not-a-sha").is_none());
        assert!(idx.sha(&"g".repeat(64)).is_none(), "not hex");
        // A verdict with a malformed digest is dropped rather than written to
        // an attacker-chosen path.
        idx.put(&verdict("../../etc/passwd"));
        assert!(!idx.dir.join("../../etc/passwd.json").exists());
    }
}

#[cfg(test)]
mod pick_verdict_tests {
    use super::pick_verdict;
    use crate::lookup::Verdict;

    fn verdict(sha: &str, eng: &str) -> Verdict {
        Verdict {
            sha256: sha.to_owned(),
            lvl: crate::model::Level::Clean,
            fpr_policy: None,
            assigned_class: None,
            eng: eng.to_owned(),
            at: "2026-01-01T00:00:00Z".to_owned(),
            purl: None,
            why: None,
            label: None,
            traits: None,
            traits_at: None,
            hits: Vec::new(),
            drift: None,
        }
    }

    const SHA: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const OTHER: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

    #[test]
    fn a_digest_hit_wins_and_costs_no_purl_lookup() {
        let mut asked = false;
        let got = pick_verdict(
            Some(verdict(SHA, "by-sha")),
            || {
                asked = true;
                Some(verdict(SHA, "by-purl"))
            },
            SHA,
        );
        assert_eq!(got.expect("verdict").eng, "by-sha");
        assert!(!asked, "an exact hit must not cost a second index lookup");
    }

    // The second chance: the index knows the release even though these exact
    // bytes are new to it, and the digests agree.
    #[test]
    fn the_purl_answers_when_the_digest_is_unknown() {
        let got = pick_verdict(None, || Some(verdict(SHA, "by-purl")), SHA);
        assert_eq!(got.expect("verdict").eng, "by-purl");
    }

    // The guard the pair exists for: the release resolved to other bytes.
    #[test]
    fn a_purl_verdict_for_other_bytes_is_refused() {
        let got = pick_verdict(None, || Some(verdict(OTHER, "different-artifact")), SHA);
        assert!(
            got.is_none(),
            "served a verdict about bytes nobody asked about"
        );
    }

    #[test]
    fn digest_comparison_is_case_insensitive() {
        let got = pick_verdict(None, || Some(verdict(&SHA.to_uppercase(), "by-purl")), SHA);
        assert!(got.is_some(), "hex case must not decide identity");
    }

    #[test]
    fn neither_key_known_is_no_verdict() {
        assert!(pick_verdict(None, || None, SHA).is_none());
    }
}
