//! A shared skip for fetched-dependency analysis, backed by hopper's corpus.
//!
//! `crate::analysis_cache` memoizes dependency analyses per host, keyed by
//! ruleset version, so a ruleset change invalidates every host's cache at
//! once and each host re-analyzes the same dependencies. Hopper holds the one
//! cache every scanner shares, so this module asks it first, before analyzing
//! a fetched payload or resolving a package coordinate:
//!
//!   1. SAME ANALYZER: the stored verdict was produced under this process's
//!      traits (`traits_version` equals our 5-char traits commit). Analyzing
//!      the same bytes under the same rules reaches the same verdict, so this
//!      adopts any verdict, hostile included.
//!   2. OK, FROM ANYONE: the stored verdict is clean — benign, and not an
//!      uncorroborated sighting — whatever analyzer produced it, however long
//!      ago. Hopper keeps its verdicts current itself: it re-analyzes a row a
//!      threat feed cites, and every row after 30 days. A scanner that judged
//!      the bytes again would only spend the analysis and upload an answer
//!      hopper already holds, and scanners meet millions of dependencies a
//!      day, nearly all of them benign. Before fetching, an OK package
//!      coordinate is not downloaded at all; downloaded bytes adopt the
//!      answer as theirs.
//!
//! Anything neither rule covers — not found, flagged under a different
//! analyzer, unreachable — falls through to a normal analysis: fail-open,
//! never fail-closed.
//!
//! An answer is kept on this machine for as long as the service had known
//! its sample when it answered (`ingested_at`), up to 30 days: a sample first
//! seen minutes ago, when a supply-chain attack is likeliest still to be
//! found out, is asked about again minutes later; one known for months, after
//! a month. An answer that does not say is kept two hours from OpenHash, and
//! not at all from hopper.
//!
//! Armed whenever `--hopper` is: `configure` runs wherever an uploader is
//! built, so the hopper a process files to is the hopper it asks, with no
//! second setting to keep in sync. No `--hopper`, no precheck. Requests carry
//! the process's hopper bearer token ([`crate::hopper::token`]).
//!
//! # Atomdrift OpenHash
//!
//! A scan that asks OpenHash (any but `--local`) arms a second precheck, against
//! OpenHash's API (`configure_openhash`): with the subscription token on a paid
//! plan, with no credential otherwise. The wire is the same `/v1/lookup`; what
//! changes is whose judgment it is. Hopper is a corpus of other runs, so only
//! the same analyzer's flag is ours, while an OK answer is anyone's. OpenHash
//! is the service the scan asked to judge for it, so an analyzed verdict
//! stands whatever produced it, except a flag older than 90 days
//! (`MAX_FLAG_AGE_DAYS`), which is analyzed again rather than trusted. How
//! much an OpenHash answer counts for against a local analysis is
//! [`crate::remote`]'s policy, not this module's.
//!
//! The two are armed side by side, so a run that files to a hopper can still
//! ask OpenHash. Fetching dependencies asks the hopper when there is one, whose
//! same-analyzer reuse is lossless, and OpenHash otherwise.
//!
//! OpenHash not answering is never a scan's problem: local analysis is always a
//! complete answer. An unreachable or failing service is left alone for five
//! minutes at a time, and nothing is said of it. A spent quota (`429`) is
//! said once, and OpenHash is left alone until the `Retry-After` it gave has
//! passed, in this run and in later ones.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError, RwLock};
use std::time::{Duration, Instant};

use sha2::{Digest, Sha256};

use crate::hopper::{Finding, Record, ReviewLabel, Status};
use crate::model::Level;

/// Lookups attempted (a hit or a miss, but the wire was asked).
static CHECKS: AtomicU64 = AtomicU64::new(0);
/// Analyses skipped because the corpus held a matching-analyzer verdict.
static SKIPS: AtomicU64 = AtomicU64::new(0);
/// PURLs asked of hopper by the pre-fetch batch negotiation.
static PURL_CHECKS: AtomicU64 = AtomicU64::new(0);
/// PURLs whose fetch+analysis were skipped on hopper's standing verdict.
static PURL_SKIPS: AtomicU64 = AtomicU64::new(0);

const BREAKER_LIMIT: u32 = 5;
const BREAKER_COOLDOWN_SECS: u64 = 300;

/// The longest a `Retry-After` may hold OpenHash lookups off. Its quotas turn
/// over at midnight UTC, but one may be raised before that, so a spent one is
/// tried again this often.
const QUOTA_HOLD_MAX_SECS: u64 = 3600;

/// Per-request ceiling on a lookup. It sits on the analysis path, so a slow
/// replica must cost seconds, not the pipeline.
const LOOKUP_TIMEOUT: Duration = Duration::from_secs(2);

/// Ceiling on a `?full=1` baseline lookup, matching beamline's `FULL_LOOKUP_TIMEOUT_MS`.
const FULL_LOOKUP_TIMEOUT: Duration = Duration::from_secs(12);

/// PURLs per `/v1/lookup` request: hopper's documented cap.
const PURL_BATCH: usize = 50;
/// Lookups in flight at once ([`Precheck::ask`]).
const LOOKUPS_AT_ONCE: usize = 8;

/// How long an OpenHash answer that does not say when its bytes were first
/// received is given again before OpenHash is asked again: as long as a saved
/// result that rests on OpenHash, so a repeat scan asks no more than it replays.
pub(crate) const ANSWER_TTL_SECS: u64 = 2 * 3600;

/// The longest an answer is given again, however long the service has known
/// its sample (see [`Precheck::keep_secs`]).
const MAX_ANSWER_TTL_SECS: u64 = 30 * 24 * 3600;

/// What a lookup asks by.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Key {
    Sha256,
    Purl,
}

impl Key {
    /// The query parameter that names one.
    const fn param(self) -> &'static str {
        match self {
            Self::Sha256 => "sha256",
            Self::Purl => "purl",
        }
    }
}

/// An OpenHash answer kept on this machine: when it was given, and the item as
/// OpenHash sent it, or none when it had nothing for the key.
#[derive(serde::Serialize, serde::Deserialize)]
struct Saved {
    at: u64,
    item: Option<Box<serde_json::value::RawValue>>,
}

/// Oldest an OpenHash analysis that flags the bytes may be and still stand.
/// Rules move fast: an analysis made months ago judged with rules no build
/// ships any more, and one of them flagging an Apple-signed framework is how
/// this limit came about. Past it the bytes are analyzed here. A review, and
/// a filter's vouch, carry no date and are always respected.
const MAX_FLAG_AGE_DAYS: u64 = 90;

/// Consecutive transport failures, kept as a half-open circuit breaker. At
/// [`BREAKER_LIMIT`] it opens: a dead replica must cost one log line, not a
/// per-dependency connect timeout inside the analysis pipeline. After
/// [`BREAKER_COOLDOWN_SECS`] one caller probes again; a success closes it, a
/// failure restarts the cooldown.
#[derive(Debug, Default)]
struct Breaker {
    failures: AtomicU32,
    /// When the breaker last opened or probed, in Unix seconds.
    opened_at: AtomicU64,
}

impl Breaker {
    /// Whether a lookup may go on the wire at `now`: the breaker is closed, or
    /// it has been open a full cooldown and this caller won the one probe.
    fn allows(&self, now: u64) -> bool {
        if self.failures.load(Ordering::Relaxed) < BREAKER_LIMIT {
            return true;
        }
        let opened = self.opened_at.load(Ordering::Relaxed);
        now >= opened.saturating_add(BREAKER_COOLDOWN_SECS)
            && self
                .opened_at
                .compare_exchange(opened, now, Ordering::Relaxed, Ordering::Relaxed)
                .is_ok()
    }

    /// Open the breaker until `until`, in Unix seconds, whatever the count:
    /// the backend said no, or is not there, and every ask before then would
    /// hear the same. Returns whether this call opened it, so the reason is
    /// said once.
    fn hold(&self, until: u64) -> bool {
        self.opened_at.store(
            until.saturating_sub(BREAKER_COOLDOWN_SECS),
            Ordering::Relaxed,
        );
        self.failures.swap(BREAKER_LIMIT, Ordering::Relaxed) < BREAKER_LIMIT
    }

    /// The wire answered: close the breaker.
    fn succeeded(&self) {
        self.failures.store(0, Ordering::Relaxed);
    }

    /// Count a transport failure at `now`; returns whether the breaker is open.
    fn failed(&self, now: u64, what: &str, error: &dyn std::fmt::Display) -> bool {
        let n = self
            .failures
            .fetch_add(1, Ordering::Relaxed)
            .saturating_add(1);
        if n < BREAKER_LIMIT {
            return false;
        }
        self.opened_at.store(now, Ordering::Relaxed);
        if n == BREAKER_LIMIT {
            tracing::warn!(
                what,
                %error,
                failures = BREAKER_LIMIT,
                cooldown_secs = BREAKER_COOLDOWN_SECS,
                "consecutive transport failures; pausing lookups"
            );
        }
        true
    }
}

/// Why OpenHash left a key unanswered, in the words a response carries.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Outage {
    /// The daily quota is spent: this network address's when `anonymous`, else
    /// the signed-in organization's.
    Quota {
        anonymous: bool,
        /// When it turns over, in Unix seconds, when the refusal said.
        resets: Option<u64>,
    },
    /// Any other status that is not an answer.
    Status(reqwest::StatusCode),
    /// No connection to it, TLS included, in the time allowed.
    ConnectTimedOut,
    /// Connected, but no answer in the time allowed.
    TimedOut,
    /// No connection to it, and what stopped it.
    Unreachable(Arc<str>),
    /// The connection failed under the request, and how.
    Broken(Arc<str>),
    /// It answered with something this build cannot read, and why.
    Unreadable(Arc<str>),
    /// It answered, but could not say anything of this key just now.
    Unavailable,
}

impl Outage {
    /// Why a request got no response. The cause is the error's own account
    /// below its outermost layers, which name the URL, and so the artifact,
    /// and say only that a client failed.
    fn of(error: &reqwest::Error) -> Self {
        use std::error::Error as _;
        match (error.is_connect(), error.is_timeout()) {
            (true, true) => Self::ConnectTimedOut,
            (false, true) => Self::TimedOut,
            (connect, false) => {
                let outer = error.source();
                let cause = outer
                    .and_then(std::error::Error::source)
                    .or(outer)
                    .map_or_else(|| "unknown cause".into(), crate::hopper::error_chain)
                    .into();
                if connect {
                    Self::Unreachable(cause)
                } else {
                    Self::Broken(cause)
                }
            }
        }
    }
}

impl std::fmt::Display for Outage {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        use crate::remote::{CONNECT_TIMEOUT, LOOKUP_TIMEOUT};
        match self {
            Self::Quota { anonymous, resets } => {
                if *anonymous {
                    f.write_str("anonymous ")?;
                }
                f.write_str("quota exceeded; ")?;
                if let Some(at) = resets {
                    // To the nearest minute: a countdown in whole seconds lands
                    // a second either side of the midnight it counts to.
                    let at = crate::civil::rfc3339(at.saturating_add(30) / 60 * 60);
                    write!(f, "wait until {at} or ")?;
                }
                write!(f, "upgrade your account at {}", cleave::feed::CONSOLE_COM)
            }
            Self::Status(status) => write!(f, "HTTP {status}"),
            Self::ConnectTimedOut => {
                write!(f, "connection timed out after {CONNECT_TIMEOUT:?}")
            }
            Self::TimedOut => write!(f, "no response within {LOOKUP_TIMEOUT:?}"),
            Self::Unreachable(cause) => write!(f, "connection failed: {cause}"),
            Self::Broken(cause) => write!(f, "request failed: {cause}"),
            Self::Unreadable(cause) => write!(f, "unreadable response: {cause}"),
            Self::Unavailable => f.write_str("it had no answer for this artifact just now"),
        }
    }
}

/// The hopper this process asks, and how it weighs the answers.
#[derive(Debug)]
pub(crate) struct Precheck {
    /// The service's address, under which its routes live.
    base: String,
    /// Its `/v1/lookup`, with any query every lookup carries.
    lookup_url: String,
    breaker: Breaker,
    backend: Backend,
    /// Where a spent quota's end is remembered between runs, so the next run
    /// does not ask only to be refused again. `None` remembers nothing.
    quota_file: Option<std::path::PathBuf>,
    /// Where answers are kept between runs, each for as long as
    /// [`Self::keep_secs`] says. `None` keeps nothing.
    answers: Option<&'static crate::analysis_cache::AnalysisCache>,
    /// Why the breaker was last held open: what a key not asked meanwhile
    /// went unanswered for.
    outage: Mutex<Option<Outage>>,
    /// The keys OpenHash was wanted for and has not answered since, and why.
    /// Bounded and aged as [`crate::remote::remembered`]'s answers are.
    unanswered: Mutex<Option<lru::LruCache<String, (Instant, Outage)>>>,
}

/// Who answers, which decides how it is authenticated and whose judgment an
/// answer is.
#[derive(Debug)]
enum Backend {
    /// The hopper this process submits to: a same-analyzer verdict, or an OK
    /// one from anyone, stands.
    Hopper,
    /// OpenHash's API, with a subscriber's token or with no credential. Its
    /// analyzed verdicts are the answer.
    OpenHash(Option<cleave::feed::Token>),
}

/// The armed prechecks: this process's hopper, and Atomdrift OpenHash.
///
/// Process-wide on purpose: every fetch path in the process consults them,
/// and none of them is handed configuration. Written only by [`configure`]
/// and [`configure_openhash`], which run at startup before any scan, each to its
/// own slot. Read only through [`armed`], [`hopper`] and [`openhash`], which hand
/// out a snapshot: a precheck in use is never mutated, only replaced.
static HOPPER: RwLock<Option<Arc<Precheck>>> = RwLock::new(None);
static OPENHASH: RwLock<Option<Arc<Precheck>>> = RwLock::new(None);

/// Arm the precheck against OpenHash's API, for a scan that asks it:
/// the subscribers' host with `token`, the open one without.
pub(crate) fn configure_openhash(token: Option<cleave::feed::Token>) {
    let precheck = Precheck::openhash(token);
    let now = crate::civil::now_secs();
    if let Some(until) = precheck.remembered_quota_hold(now) {
        let resets = precheck.remembered_quota_reset(now);
        precheck.stop(until, precheck.quota_outage(resets, now));
        tracing::debug!(
            event = "remote.disabled",
            reason = "quota",
            until,
            "OpenHash's quota was spent by an earlier run; analyzing locally until it turns over"
        );
    }
    tracing::info!(
        event = "remote.armed",
        url = %precheck.lookup_url,
        tid = %precheck.tid(),
        "OpenHash lookups enabled"
    );
    *OPENHASH.write().unwrap_or_else(PoisonError::into_inner) = Some(Arc::new(precheck));
}

/// Arm the precheck against the hopper this process already talks to. Called
/// where the uploader is built — the one place every `--hopper` mode passes
/// through — so enablement follows `--hopper` with no second setting.
pub(crate) fn configure(hopper_base_url: &str) {
    let precheck = Precheck::new(hopper_base_url).map(|precheck| Precheck {
        answers: crate::analysis_cache::AnalysisCache::answers(),
        ..precheck
    });
    let mut armed = HOPPER.write().unwrap_or_else(PoisonError::into_inner);
    if let Some(p) = &precheck
        && armed
            .as_ref()
            .is_none_or(|old| old.lookup_url != p.lookup_url)
    {
        tracing::info!(
            url = %p.lookup_url,
            "corpus precheck enabled: matching-analyzer verdicts, and OK ones from any analyzer, stand in for analysis"
        );
    }
    *armed = precheck.map(Arc::new);
}

/// The precheck fetching asks: this process's hopper when it has one, whose
/// same-analyzer reuse costs no accuracy, and OpenHash otherwise. `None` when
/// neither is armed.
pub(crate) fn armed() -> Option<Arc<Precheck>> {
    hopper().or_else(openhash)
}

/// The hopper this process files to and asks, when it has one.
pub(crate) fn hopper() -> Option<Arc<Precheck>> {
    HOPPER
        .read()
        .unwrap_or_else(PoisonError::into_inner)
        .clone()
}

/// OpenHash, when this run asks it.
pub(crate) fn openhash() -> Option<Arc<Precheck>> {
    OPENHASH
        .read()
        .unwrap_or_else(PoisonError::into_inner)
        .clone()
}

/// What a lookup is about: a package coordinate, before any download, or
/// bytes in hand. An OK answer skips the download of the one, and is carried
/// as the other's verdict.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Lookup {
    DownloadedBytes,
    PackageCoordinate,
}

/// A verdict that stands in for an analysis: produced under the analyzer we
/// are running, so re-deriving it locally would reach the same answer, or OK
/// under any, which hopper keeps current itself. `fires_at` is the tightest false-positive budget at which the
/// artifact grades hostile; grading it against a caller's budget is the
/// caller's job, never this module's.
#[derive(Debug, Clone, Default)]
pub struct Verdict {
    pub fires_at: Level,
    pub default_fpr: Option<u16>,
    pub assigned_class: Option<crate::model::Classification>,
    pub uncorroborated_sighting: bool,
    pub reason: Option<String>,
    pub findings: Vec<Finding>,
    /// When it was analyzed (RFC 3339), when the answer said.
    pub analyzed_at: Option<String>,
    /// When the service first received the bytes (RFC 3339), when the answer
    /// said: how long it has known them.
    pub ingested_at: Option<String>,
    /// The scanner build that produced it, when the answer said.
    pub engine_version: Option<String>,
    /// The traits revision it was reached under, when the answer said. Absent
    /// (an older answer, or one built from threat feeds alone) means rules
    /// this build cannot identify, never its own.
    pub traits_version: Option<String>,
    /// When those traits were committed (RFC 3339), when the answer said:
    /// whether they are newer than ours.
    pub traits_at: Option<String>,
    /// What a review ruled these bytes to be, when one settled them.
    pub reviewed: Option<ReviewLabel>,
    /// The answer's shape; see [`Record::schema`]. Before 2, outside evidence
    /// could be folded into `fires_at` with no `intel/` finding to say so.
    pub schema: u16,
}

impl Verdict {
    /// Whether this is the known-good filters' word rather than an analysis:
    /// clean, with no engine that measured it and no review that ruled on it.
    /// OpenHash answers so for bytes its filters hold and nothing has analyzed,
    /// which is what this machine's own filters say of them after an update.
    pub(crate) fn vouches(&self) -> bool {
        self.fires_at == Level::Clean
            && self.assigned_class.is_none()
            && !self.uncorroborated_sighting
            && self.engine_version.is_none()
            && self.reviewed.is_none()
    }
}

impl From<Record> for Verdict {
    fn from(rec: Record) -> Self {
        // An older server spells the ruling as its reason; that sentence is
        // the label, not an account of the artifact, so it is read and dropped.
        let legacy = rec
            .reason
            .as_deref()
            .and_then(ReviewLabel::from_legacy_reason);
        let reviewed = rec.review_label().or(legacy);
        let findings = rec.findings_and_raisers();
        let fires_at = rec.decision_marker();
        Self {
            reviewed,
            fires_at,
            default_fpr: rec.default_fpr,
            assigned_class: rec.assigned_class(fires_at),
            uncorroborated_sighting: rec.lone_sighting(),
            reason: rec.reason.filter(|_| legacy.is_none()),
            findings,
            analyzed_at: rec.analyzed_at,
            ingested_at: rec.ingested_at,
            engine_version: rec.engine_version,
            traits_version: rec.traits_version.filter(|v| !v.is_empty()),
            traits_at: rec.traits_at,
            schema: rec.schema.unwrap_or(1),
        }
    }
}

/// What the corpus lets us skip, and whether it also hands us an answer.
///
/// A flag is only ours to report when the analyzer we are running raised it;
/// an OK answer is anyone's, since hopper keeps it current. Either spares the
/// analysis; only an adopted verdict is carried into the report.
#[derive(Debug, Clone)]
pub enum Standing {
    /// The corpus's verdict stands for these bytes: the same analyzer's (rule
    /// 1), or an OK one for bytes already downloaded (rule 2).
    Adopt(Verdict),
    /// Rule 2 for a package coordinate: OK under some analyzer. Skip the
    /// download and the analysis; there is nothing to report, which for a
    /// benign artifact is the whole verdict.
    SkipBenign,
    /// Neither rule applies. Analyze.
    Analyze,
}

impl Standing {
    /// Whether this standing spares us the analysis at all.
    #[must_use]
    pub(crate) const fn skips_analysis(&self) -> bool {
        !matches!(self, Self::Analyze)
    }
}

/// A dependency the batch PURL negotiation answered for: the content sha that
/// records the fetch edge, and what the corpus lets us skip for it — never
/// [`Standing::Analyze`].
#[derive(Debug, Clone)]
pub(crate) struct PurlHit {
    pub(crate) sha: String,
    pub(crate) standing: Standing,
}

/// The installed traits as uploads and lookups name them: the full commit,
/// when it was made, and the feed it came from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InstalledTraits {
    /// The commit hash, in full.
    pub commit: String,
    /// When it was committed, Unix seconds. Absent from install manifests
    /// written before the time was kept, which recorded only the day.
    pub committed: Option<u64>,
    /// The feed it came from, which an upload names.
    pub feed: cleave::feed::Feed,
}

/// The installed traits, read from the install's manifest on every call so a
/// long-running process names the rules it runs now. `None` for a git
/// checkout, which has no manifest.
#[must_use]
pub fn installed_traits() -> Option<InstalledTraits> {
    let dir = cleave::traits_repo::try_resolve().ok()?;
    let installed = cleave::rule_update::installed(&dir)?;
    Some(InstalledTraits {
        commit: installed.commit,
        committed: installed.committed,
        feed: cleave::feed::current(),
    })
}

/// This process's traits revision, as hopper names it: the installed commit
/// in full, or for a git checkout cleave's own revision. String equality
/// against a record's `traits_version` means "same rules".
#[must_use]
pub fn local_traits() -> Option<String> {
    installed_traits()
        .map(|traits| traits.commit)
        .or_else(cleave::traits_repo::version)
}

impl Precheck {
    /// A precheck against the primary `hopper_base_url` names, or `None` when
    /// it names none. Not a replica: a lagging one would report a fresh
    /// verdict absent and cost an analysis the precheck exists to save.
    fn new(hopper_base_url: &str) -> Option<Self> {
        let base = crate::hopper::primary(hopper_base_url)?;
        Some(Self {
            lookup_url: format!("{base}/v1/lookup"),
            base,
            breaker: Breaker::default(),
            backend: Backend::Hopper,
            quota_file: None,
            answers: None,
            outage: Mutex::default(),
            unanswered: Mutex::default(),
        })
    }

    /// A precheck against OpenHash: the subscribers' host with `token`, the
    /// open one without. The host follows the credential, so a token is sent
    /// to [`crate::remote::API_URL`] and nowhere else.
    fn openhash(token: Option<cleave::feed::Token>) -> Self {
        // The two are counted apart: by organization, and by address.
        let (api, quota) = if token.is_some() {
            (crate::remote::API_URL, "openhash-quota")
        } else {
            (crate::remote::OPEN_API_URL, "openhash-quota-anonymous")
        };
        // Every lookup asks for answers in the shape this build reads, so a
        // cache in front of OpenHash does not serve one it stored earlier.
        let schema = crate::server::decision::SCHEMA;
        Self {
            base: api.to_owned(),
            lookup_url: format!("{api}/v1/lookup?min_schema={schema}"),
            breaker: Breaker::default(),
            backend: Backend::OpenHash(token),
            quota_file: crate::cache_dir().map(|dir| dir.join(quota)),
            answers: crate::analysis_cache::AnalysisCache::answers(),
            outage: Mutex::default(),
            unanswered: Mutex::default(),
        }
    }

    /// Hold the breaker open until `until` because of `outage`. Returns
    /// whether this call opened it ([`Breaker::hold`]).
    fn stop(&self, until: u64, outage: Outage) -> bool {
        *self.outage.lock().unwrap_or_else(PoisonError::into_inner) = Some(outage);
        self.breaker.hold(until)
    }

    /// Why nothing is asked while the breaker is open.
    fn outage(&self) -> Outage {
        self.outage
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
            .unwrap_or_else(|| Outage::Unreachable("lookups are paused".into()))
    }

    /// The outage a spent quota is, which `resets` then. A time more than a
    /// day ahead of `now` is no daily quota's, and is not repeated.
    fn quota_outage(&self, resets: Option<u64>, now: u64) -> Outage {
        let latest = now.saturating_add(crate::civil::SECS_PER_DAY.unsigned_abs());
        Outage::Quota {
            anonymous: !matches!(self.backend, Backend::OpenHash(Some(_))),
            resets: resets.filter(|&resets| resets <= latest),
        }
    }

    /// Record that OpenHash left `keys` unanswered because of `outage`, or
    /// with `None` that it has now answered them.
    fn note<'a>(&self, keys: impl IntoIterator<Item = &'a String>, outage: Option<&Outage>) {
        if !self.is_openhash() {
            return;
        }
        let mut unanswered = self
            .unanswered
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        for key in keys {
            if let Some(outage) = outage {
                unanswered
                    .get_or_insert_with(|| lru::LruCache::new(crate::remote::ANSWERED_CAPACITY))
                    .put(key.clone(), (Instant::now(), outage.clone()));
            } else if let Some(unanswered) = unanswered.as_mut() {
                unanswered.pop(key);
            }
        }
        drop(unanswered);
    }

    /// Why OpenHash has not answered `key`, when it was wanted for it.
    pub(crate) fn unanswered(&self, key: &str) -> Option<Outage> {
        self.unanswered
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .as_mut()?
            .get(key)
            .filter(|(at, _)| at.elapsed() < crate::remote::ANSWERED_TTL)
            .map(|(_, outage)| outage.clone())
    }

    /// When the quota an earlier run spent turns over, if that is still ahead
    /// of `now`.
    fn remembered_quota_reset(&self, now: u64) -> Option<u64> {
        let text = std::fs::read_to_string(self.quota_file.as_ref()?).ok()?;
        text.trim().parse().ok().filter(|&resets| resets > now)
    }

    /// How long to leave a quota an earlier run spent alone. Bounded like a
    /// fresh `Retry-After`, so a damaged or planted file can cost an hour of
    /// lookups and no more.
    fn remembered_quota_hold(&self, now: u64) -> Option<u64> {
        self.remembered_quota_reset(now)
            .map(|resets| resets.min(now.saturating_add(QUOTA_HOLD_MAX_SECS)))
    }

    /// Whether this precheck asks OpenHash rather than hopper.
    pub(crate) fn is_openhash(&self) -> bool {
        matches!(self.backend, Backend::OpenHash(_))
    }

    /// Per-request ceiling: tight for a hopper on the operator's own network,
    /// roomier for a public API across the internet.
    fn timeout(&self) -> Duration {
        match self.backend {
            Backend::Hopper => LOOKUP_TIMEOUT,
            Backend::OpenHash(_) => crate::remote::LOOKUP_TIMEOUT,
        }
    }

    /// The token's fingerprint, for logs; empty for hopper, whose credential
    /// is logged where it is loaded.
    fn tid(&self) -> String {
        match &self.backend {
            Backend::Hopper => String::new(),
            Backend::OpenHash(None) => "anonymous".to_string(),
            Backend::OpenHash(Some(token)) => token.fingerprint(),
        }
    }

    fn http(&self) -> Option<&'static reqwest::blocking::Client> {
        match self.backend {
            Backend::Hopper => crate::hopper::http(),
            // Unit tests exercise OpenHash against a loopback TcpListener;
            // production OpenHash bases are fixed HTTPS URLs and always use
            // the https-only client.
            #[cfg(test)]
            Backend::OpenHash(_) if self.base.starts_with("http://127.0.0.1:") => {
                crate::hopper::http()
            }
            Backend::OpenHash(_) => crate::remote::http(),
        }
    }

    /// Send `request`, authenticated, and feed the outcome to the breaker.
    fn send(
        &self,
        request: reqwest::blocking::RequestBuilder,
        what: &str,
    ) -> Option<reqwest::blocking::Response> {
        match crate::http_debug::send(self.authed(request)) {
            // An unwell hopper (5xx, 408, 429) answered nothing about the
            // artifact: it counts toward opening the breaker like a dropped
            // connection, so a failing corpus stops costing every file a
            // round trip. OpenHash reads its own statuses (`answered`).
            Ok(r)
                if matches!(self.backend, Backend::Hopper)
                    && crate::retry::is_transient(r.status()) =>
            {
                let status = r.status();
                self.breaker.failed(
                    crate::civil::now_secs(),
                    what,
                    &format_args!("HTTP {status}"),
                );
                Some(r)
            }
            Ok(r) => {
                self.breaker.succeeded();
                Some(r)
            }
            Err(e) => {
                match self.backend {
                    Backend::Hopper => {
                        self.breaker.failed(crate::civil::now_secs(), what, &e);
                    }
                    // Not there for one ask is not there for a while.
                    Backend::OpenHash(_) => {
                        let outage = Outage::of(&e);
                        if self.stop(cooled_down(), outage.clone()) {
                            tracing::debug!(
                                event = "remote.disabled",
                                reason = "unreachable",
                                error = %outage,
                                what,
                                "OpenHash did not answer; analyzing locally for now"
                            );
                            say(&outage);
                        }
                    }
                }
                None
            }
        }
    }

    fn authed(
        &self,
        request: reqwest::blocking::RequestBuilder,
    ) -> reqwest::blocking::RequestBuilder {
        match &self.backend {
            Backend::Hopper => crate::hopper::bearer(request, crate::hopper::token()),
            Backend::OpenHash(None) => request,
            Backend::OpenHash(Some(token)) => request.bearer_auth(token.secret()),
        }
    }

    /// Read the acquisition coordinate stored for these exact bytes in Hopper.
    pub(crate) fn artifact_purl(&self, sha: &str) -> Option<fletch::purl::Purl> {
        let base = &self.base;
        if self.is_openhash() || !self.breaker.allows(crate::civil::now_secs()) {
            return None;
        }
        let request = self
            .http()?
            .get(format!("{base}/v1/files/{sha}/provenance"))
            .timeout(self.timeout());
        let response = self
            .send(request, "artifact provenance")?
            .error_for_status()
            .ok()?;
        let body = crate::body::blocking(response, crate::body::LOOKUP_MAX).ok()?;
        crate::provenance::artifact_purl(&body, sha)
    }

    /// Fetch the stored version 8 NDJSON full result for `purl`, when this
    /// backend holds one.
    ///
    /// Against OpenHash/beamline, asks `GET /v1/lookup?purl=...&full=1`; a
    /// plain JSON decision reply means no full result is held (clean miss).
    /// Against Hopper, resolves the PURL to its SHA-256 and reads
    /// `/v1/files/{sha}/result`.
    pub(crate) fn full_purl(&self, purl: &str) -> Option<Vec<u8>> {
        if !self.breaker.allows(crate::civil::now_secs()) {
            return None;
        }
        match self.backend {
            Backend::OpenHash(_) => {
                let mut query = form_urlencoded::Serializer::new(String::new());
                query.append_pair("purl", purl);
                query.append_pair("full", "1");
                let url = format!("{}/v1/lookup?{}", self.base, query.finish());
                let request = self.http()?.get(url).timeout(FULL_LOOKUP_TIMEOUT);
                let resp = self.send(request, "full baseline lookup")?;
                let status = resp.status();
                if !self.answered(status, retry_after(&resp), "full baseline lookup") {
                    return None;
                }
                let body = crate::body::blocking(resp, crate::body::FULL_RESULT_MAX).ok()?;
                is_v8_ndjson(&body).then_some(body)
            }
            Backend::Hopper => {
                let sha = self.purls(&[purl.to_owned()]).remove(purl)?.sha;
                if sha.is_empty() || !self.breaker.allows(crate::civil::now_secs()) {
                    return None;
                }
                let url = format!("{}/v1/files/{sha}/result", self.base);
                let request = self.http()?.get(url).timeout(FULL_LOOKUP_TIMEOUT);
                let resp = self.send(request, "hopper full baseline")?;
                if resp.status() != reqwest::StatusCode::OK {
                    return None;
                }
                let body = crate::body::blocking(resp, crate::body::FULL_RESULT_MAX).ok()?;
                is_v8_ndjson(&body).then_some(body)
            }
        }
    }

    /// Whether to read this answer at all. Every non-200 means "analyze it".
    /// From OpenHash it also means "stop asking": a spent quota until the
    /// `retry_after` seconds it named have passed, a refusal or a failing
    /// service for a cooldown, because the next lookup would hear the same.
    fn answered(&self, status: reqwest::StatusCode, retry_after: Option<u64>, what: &str) -> bool {
        if status == reqwest::StatusCode::OK {
            return true;
        }
        if !self.is_openhash() {
            return false;
        }
        let (code, status, tid) = (status, status.as_u16(), self.tid());
        match status {
            429 => {
                let now = crate::civil::now_secs();
                let resets = retry_after.map(|secs| now.saturating_add(secs));
                let outage = self.quota_outage(resets, now);
                let until = now.saturating_add(
                    retry_after
                        .unwrap_or(BREAKER_COOLDOWN_SECS)
                        .min(QUOTA_HOLD_MAX_SECS),
                );
                if self.stop(until, outage.clone()) {
                    tracing::info!(
                        event = "remote.disabled",
                        reason = "quota",
                        until,
                        resets,
                        %tid,
                        what,
                        "OpenHash's quota is spent; analyzing locally until it turns over"
                    );
                    if let Some(resets) = resets {
                        self.quota_spent(resets);
                    }
                    say(&outage);
                }
            }
            401 | 403 if self.stop(cooled_down(), Outage::Status(code)) => {
                tracing::info!(
                    event = "remote.disabled",
                    reason = "refused",
                    status,
                    %tid,
                    what,
                    "OpenHash refused the lookup; analyzing locally"
                );
                say(&Outage::Status(code));
            }
            500..=599 if self.stop(cooled_down(), Outage::Status(code)) => {
                tracing::debug!(
                    event = "remote.disabled",
                    reason = "unavailable",
                    status,
                    what,
                    "OpenHash is failing; analyzing locally for now"
                );
                say(&Outage::Status(code));
            }
            _ => {}
        }
        false
    }

    /// Remember that the quota is spent until `resets`, for a later run.
    fn quota_spent(&self, resets: u64) {
        if let Some(path) = &self.quota_file
            && let Err(error) = std::fs::write(path, resets.to_string())
        {
            tracing::debug!(path = %path.display(), %error, "cannot remember OpenHash's quota hold");
        }
    }

    /// The policy for this backend's answers. A pending record — bytes held,
    /// never analyzed — has no verdict to stand on.
    fn judge(&self, rec: Record, lookup: Lookup) -> Standing {
        if rec.is_pending() {
            return Standing::Analyze;
        }
        match self.backend {
            Backend::Hopper => standing_of(rec, local_traits().as_deref(), lookup),
            Backend::OpenHash(_) => service_standing(rec, crate::civil::now_secs()),
        }
    }

    /// What hopper's corpus already holds for these downloaded bytes: a verdict
    /// that stands in for an analysis (the same analyzer's, or OK under any),
    /// or [`Standing::Analyze`]. Any failure — unreachable, non-200, unparseable, or an answer about bytes
    /// other than `content_sha` — also means analyze.
    pub(crate) fn standing(&self, content_sha: &str) -> Standing {
        if content_sha.len() != 64 {
            return Standing::Analyze;
        }
        let asked = [content_sha.to_owned()];
        let Some((_, Some(rec))) = self.ask(Key::Sha256, &asked, "corpus precheck").pop() else {
            return Standing::Analyze;
        };
        let standing = self.judge(rec, Lookup::DownloadedBytes);
        if standing.skips_analysis() {
            SKIPS.fetch_add(1, Ordering::Relaxed);
        }
        standing
    }

    /// Batch digest negotiation: which of these artifacts — local files, named
    /// by their content — does the backend already judge? Returns
    /// `sha256 → standing` for every one it answers with a standing verdict,
    /// under the same policy as [`Self::standing`]. Fail-open everywhere; an
    /// open breaker stops the batch.
    pub(crate) fn shas(&self, shas: &[String]) -> HashMap<String, Standing> {
        self.standings(self.ask(Key::Sha256, shas, "sha precheck"))
    }

    /// The digests among `answers` whose verdict stands, keyed in lower case.
    fn standings(&self, answers: Vec<(String, Option<Record>)>) -> HashMap<String, Standing> {
        let mut out = HashMap::new();
        for (sha, answer) in answers {
            let Some(rec) = answer else {
                continue;
            };
            let standing = self.judge(rec, Lookup::DownloadedBytes);
            if standing.skips_analysis() {
                SKIPS.fetch_add(1, Ordering::Relaxed);
                out.insert(sha.to_ascii_lowercase(), standing);
            }
        }
        out
    }

    /// Batch PURL negotiation: which of these dependency PURLs does hopper hold a
    /// standing verdict for? Returns `purl → hit` for every entry that satisfies
    /// the same two rules as [`Self::standing`] — the caller skips the FETCH as
    /// well as the analysis for those, which the per-sha precheck cannot (a
    /// registry PURL's content sha is only learned by downloading it). An answer
    /// with no usable sha is dropped — the fetch edge (`source → content sha`)
    /// must stay recordable — so the dependency falls through to a normal fetch.
    /// Fail-open everywhere; an open breaker stops the batch.
    pub(crate) fn purls(&self, purls: &[String]) -> HashMap<String, PurlHit> {
        self.purl_hits(self.ask(Key::Purl, purls, "purl precheck"))
    }

    /// The packages among `answers` whose verdict stands and names its bytes.
    fn purl_hits(&self, answers: Vec<(String, Option<Record>)>) -> HashMap<String, PurlHit> {
        let mut out = HashMap::new();
        for (purl, answer) in answers {
            let Some(mut rec) = answer else {
                continue;
            };
            let sha = rec.sha256.take();
            let standing = self.judge(rec, Lookup::PackageCoordinate);
            let Some(sha) = sha.filter(|d| crate::digest::is_sha256(d)) else {
                continue;
            };
            if standing.skips_analysis() {
                PURL_SKIPS.fetch_add(1, Ordering::Relaxed);
                let sha = sha.to_ascii_lowercase();
                out.insert(purl, PurlHit { sha, standing });
            }
        }
        out
    }

    /// The backend's answer for each of `keys`, asked by `by` a batch at a
    /// time. A key it could not answer — unreachable, refused, `unavailable`,
    /// an unreadable reply — is left out; one it answered with nothing is
    /// `None`. An answer pairs with the key it names, which must
    /// be one asked; a lone package's answer is about it whatever spelling
    /// comes back (hopper canonicalizes).
    ///
    /// An answer is kept on this machine and given again instead of asking
    /// for as long as [`Self::keep_secs`] says, unless it may change sooner:
    /// bytes held but not yet analyzed.
    fn ask(&self, by: Key, keys: &[String], what: &str) -> Vec<(String, Option<Record>)> {
        let now = crate::civil::now_secs();
        let (mut out, mut rest) = (Vec::new(), Vec::new());
        for key in keys {
            match self.saved(by, key, now) {
                Some(answer) => out.push((key.clone(), answer)),
                None => rest.push(key.clone()),
            }
        }
        if !out.is_empty() {
            tracing::debug!(
                what,
                kind = by.param(),
                saved = out.len(),
                asking = rest.len(),
                "lookup answers reused from this machine"
            );
        }
        self.note(out.iter().map(|(key, _)| key), None);
        if rest.is_empty() {
            return out;
        }
        let Some(http) = self.http() else {
            self.note(&rest, Some(&Outage::Unreachable("no HTTP client".into())));
            return out;
        };
        // OpenHash answers a repeated `sha256` as a batch; hopper's lookup
        // reads only the first, so every further digest in a chunk would go
        // unanswered and be fetched and analyzed for nothing.
        let batch = if by == Key::Sha256 && !self.is_openhash() {
            1
        } else {
            PURL_BATCH
        };
        let chunks: Vec<&[String]> = rest.chunks(batch).collect();
        // The backend looks a batch's keys up one after another, so a request
        // takes seconds and the requests of a large scan, sent in turn, took
        // minutes. It answers several at once as fast as one.
        let next = AtomicUsize::new(0);
        let asker = || {
            let mut out = Vec::new();
            while let Some(chunk) = chunks.get(next.fetch_add(1, Ordering::Relaxed)) {
                // Re-checked per chunk: a trip here or on another thread stops
                // the rest, which would only time out too.
                if !self.breaker.allows(crate::civil::now_secs()) {
                    self.note(*chunk, Some(&self.outage()));
                    continue;
                }
                out.extend(self.ask_chunk(http, by, chunk, what));
            }
            out
        };
        let askers = chunks.len().min(LOOKUPS_AT_ONCE);
        if askers <= 1 {
            out.extend(asker());
            return out;
        }
        std::thread::scope(|scope| {
            let spawned: Vec<_> = (1..askers)
                .filter_map(|_| {
                    std::thread::Builder::new()
                        .name("openhash-lookup".into())
                        .spawn_scoped(scope, asker)
                        .ok()
                })
                .collect();
            // This thread asks too, so the batch is answered even when no
            // thread could be started.
            out.extend(asker());
            for answers in spawned.into_iter().filter_map(|asker| asker.join().ok()) {
                out.extend(answers);
            }
        });
        out
    }

    /// One request of [`Self::ask`]: the backend's answer for each key of
    /// `chunk` it could answer.
    fn ask_chunk(
        &self,
        http: &reqwest::blocking::Client,
        by: Key,
        chunk: &[String],
        what: &str,
    ) -> Vec<(String, Option<Record>)> {
        let counter = match by {
            Key::Sha256 => &CHECKS,
            Key::Purl => &PURL_CHECKS,
        };
        counter.fetch_add(chunk.len() as u64, Ordering::Relaxed);
        let mut lookup = http.get(&self.lookup_url).timeout(self.timeout());
        if matches!((&self.backend, by), (Backend::Hopper, Key::Purl)) {
            lookup = lookup.query(&[("files", "0")]);
        }
        let request = chunk
            .iter()
            .fold(lookup, |req, key| req.query(&[(by.param(), key.as_str())]));
        let started = std::time::Instant::now();
        let Some(resp) = self.send(request, what) else {
            self.note(chunk, Some(&self.outage()));
            return Vec::new();
        };
        let status = resp.status();
        if !self.answered(status, retry_after(&resp), what) {
            tracing::debug!(
                what,
                keys = chunk.len(),
                status = status.as_u16(),
                "no answer"
            );
            let outage = match status.as_u16() {
                429 => self.outage(),
                _ => Outage::Status(status),
            };
            self.note(chunk, Some(&outage));
            return Vec::new();
        }
        let body = match crate::body::blocking(resp, crate::body::LOOKUP_MAX) {
            Ok(body) => body,
            Err(e) => {
                tracing::debug!(what, error = %e, "unreadable lookup answer");
                self.note(chunk, Some(&Outage::Unreadable(format!("{e:#}").into())));
                return Vec::new();
            }
        };
        let Some(answers) = self.answers_in(by, chunk, &body) else {
            tracing::debug!(what, "unreadable lookup answer");
            self.note(
                chunk,
                Some(&Outage::Unreadable("not a lookup answer".into())),
            );
            return Vec::new();
        };
        let (heard, unheard): (Vec<_>, Vec<_>) = chunk
            .iter()
            .partition(|key| answers.iter().any(|(answered, _)| answered == *key));
        self.note(heard, None);
        self.note(unheard, Some(&Outage::Unavailable));
        let answered = answers.len();
        tracing::info!(
            event = "remote.lookup",
            kind = by.param(),
            keys = chunk.len(),
            answered,
            status = status.as_u16(),
            ms = crate::duration_ms(started.elapsed()),
        );
        answers
    }

    /// The answer in `body` for each key `asked`, kept as [`Self::ask`] says.
    /// Each item is parsed on its own, so one malformed answer costs only its
    /// key; an item names its key by its own digest or package, which must be
    /// one asked, and an `unavailable` one leaves its key out — an outage is
    /// never remembered as ignorance. `None` when the body is no answer.
    fn answers_in(
        &self,
        by: Key,
        asked: &[String],
        body: &[u8],
    ) -> Option<Vec<(String, Option<Record>)>> {
        let mut out = Vec::new();
        let mut named = Vec::new();
        for item in answer_items(body)? {
            let Ok(rec) = serde_json::from_str::<Record>(item.get()) else {
                continue;
            };
            let key = match (by, asked) {
                (Key::Purl, [only]) => Some(only),
                (Key::Purl, _) => rec
                    .purl
                    .as_ref()
                    .and_then(|p| asked.iter().find(|k| *k == p)),
                (Key::Sha256, _) => rec
                    .sha256
                    .as_ref()
                    .and_then(|d| asked.iter().find(|k| k.eq_ignore_ascii_case(d))),
            };
            let Some(key) = key else {
                tracing::warn!(
                    event = "remote.lookup",
                    named = rec.sha256.as_deref().or(rec.purl.as_deref()).unwrap_or(""),
                    "answer names a key that was not asked; ignored"
                );
                continue;
            };
            named.push(key);
            if rec.status == Some(Status::Unavailable) {
                continue;
            }
            if rec.status != Some(Status::Unanalyzed) && !rec.is_pending() {
                self.save(by, key, Some(item));
            }
            out.push((key.clone(), Some(rec)));
        }
        for key in asked.iter().filter(|key| !named.contains(key)) {
            self.save(by, key, None);
            out.push((key.clone(), None));
        }
        Some(out)
    }

    /// The answer kept for `key` from an earlier ask, while it is fresh at
    /// `now` (see [`Self::keep_secs`]).
    fn saved(&self, by: Key, key: &str, now: u64) -> Option<Option<Record>> {
        let saved: Saved = self.answers?.read(&self.answer_key(by, key))?;
        let answer = match saved.item {
            None => None,
            Some(item) => Some(serde_json::from_str::<Record>(item.get()).ok()?),
        };
        // A stamp from the future is a clock that moved, and is not believed.
        let age = now.checked_sub(saved.at)?;
        (age <= self.keep_secs(answer.as_ref(), saved.at)).then_some(answer)
    }

    /// Keep the answer to `key`, as sent, or that there was none, when it is
    /// worth keeping at all.
    fn save(&self, by: Key, key: &str, item: Option<&serde_json::value::RawValue>) {
        let Some(store) = self.answers else {
            return;
        };
        let at = crate::civil::now_secs();
        let answer = item.and_then(|item| serde_json::from_str::<Record>(item.get()).ok());
        // An item that does not parse would not be read back.
        if (item.is_some() && answer.is_none()) || self.keep_secs(answer.as_ref(), at) == 0 {
            return;
        }
        let saved = Saved {
            at,
            item: item.map(serde_json::value::RawValue::to_owned),
        };
        store.write(&self.answer_key(by, key), &saved);
    }

    /// How long `answer`, given at `at`, is given again: as long as the
    /// service had known its bytes by then, up to [`MAX_ANSWER_TTL_SECS`]. A
    /// sample first seen minutes ago may yet be found out, so its answer is
    /// asked for again minutes later; one known for months has had its
    /// chances. An answer that does not say when its bytes were first
    /// received is kept for [`ANSWER_TTL_SECS`] from OpenHash and not at all
    /// from hopper, which also asks again about anything it did not know.
    fn keep_secs(&self, answer: Option<&Record>, at: u64) -> u64 {
        let known = answer
            .and_then(|rec| rec.ingested_at.as_deref())
            .and_then(parse_rfc3339_epoch)
            .map(|first| at.saturating_sub(first));
        match known {
            Some(known) => known.min(MAX_ANSWER_TTL_SECS),
            None if self.is_openhash() => ANSWER_TTL_SECS,
            None => 0,
        }
    }

    /// Where the answer to `key` is kept: per service and answer shape (both
    /// in the lookup URL), so the open and the subscribers' hosts never answer
    /// for each other.
    fn answer_key(&self, by: Key, key: &str) -> String {
        let key = match by {
            Key::Sha256 => key.to_ascii_lowercase(),
            Key::Purl => key.to_owned(),
        };
        let digest = Sha256::digest(format!("{}\n{}={key}", self.lookup_url, by.param()));
        format!("openhash-answer-{}", crate::digest::hex(&digest[..16]))
    }
}

/// One answer as a list of items: several keys answer with a list (hopper's
/// wrapped as `{"records": [...]}`), one with an object. `None` when the body
/// is not JSON of any of those shapes.
fn answer_items(body: &[u8]) -> Option<Vec<&serde_json::value::RawValue>> {
    #[derive(serde::Deserialize)]
    struct Batch<'a> {
        #[serde(borrow)]
        records: Vec<&'a serde_json::value::RawValue>,
    }
    if body.trim_ascii_start().starts_with(b"[") {
        return serde_json::from_slice(body).ok();
    }
    let one: &serde_json::value::RawValue = serde_json::from_slice(body).ok()?;
    match serde_json::from_str::<Batch<'_>>(one.get()) {
        Ok(batch) => Some(batch.records),
        Err(_) => Some(vec![one]),
    }
}

/// Tell a person at the terminal that OpenHash is not being asked, and why:
/// the first time in this process, and not in a later run that remembers a
/// spent quota.
fn say(outage: &Outage) {
    static SAID: std::sync::Once = std::sync::Once::new();
    SAID.call_once(|| {
        let hint = match outage {
            Outage::Quota {
                anonymous: true, ..
            } => " For faster scans, sign in with 'atomscan login'.",
            _ => "",
        };
        crate::engine::print_above_bar(|| {
            eprintln!("* OpenHash not consulted: {outage}. Analyzing locally.{hint}");
        });
    });
}

/// When a breaker opened now lets the next probe out, in Unix seconds. A
/// server outlives an outage, so no failure turns lookups off for good.
fn cooled_down() -> u64 {
    crate::civil::now_secs().saturating_add(BREAKER_COOLDOWN_SECS)
}

/// The whole seconds a refusal asks the caller to wait, when it says.
fn retry_after(resp: &reqwest::blocking::Response) -> Option<u64> {
    resp.headers()
        .get(reqwest::header::RETRY_AFTER)?
        .to_str()
        .ok()?
        .trim()
        .parse()
        .ok()
}

/// Whether `body` begins with a version 8 result header line (`{"v":8,…}`).
pub(crate) fn is_v8_ndjson(body: &[u8]) -> bool {
    #[derive(serde::Deserialize)]
    struct Header {
        v: u32,
    }
    let Some(first) = body.split(|&b| b == b'\n').next() else {
        return false;
    };
    serde_json::from_slice::<Header>(first).is_ok_and(|h| h.v == 8)
}

/// OpenHash's policy, pure for the same reason as [`standing_of`]: an
/// analyzed verdict is adopted — the service's judgment is what a paid
/// scan asked for — however old an OK one is, since the corpus behind it
/// keeps it current. A flag older than [`MAX_FLAG_AGE_DAYS`] is analyzed
/// again rather than trusted. A review and a filter's vouch
/// ([`Verdict::vouches`]) carry no date. Anything not `analyzed`, or with no
/// level, is analyzed here.
pub(crate) fn service_standing(rec: Record, now: u64) -> Standing {
    const MAX_FLAG_AGE_S: u64 = MAX_FLAG_AGE_DAYS * crate::civil::SECS_PER_DAY.unsigned_abs();
    if rec.status != Some(Status::Analyzed) {
        return Standing::Analyze;
    }
    let verdict = Verdict::from(rec);
    if verdict.fires_at == Level::Manual
        && verdict.assigned_class.is_none()
        && !verdict.uncorroborated_sighting
    {
        return Standing::Analyze;
    }
    // A review rules on the bytes, and a vouch is membership the filters
    // revoke by rebuilding: neither ages. An analysis does.
    if verdict.reviewed.is_some() || verdict.vouches() {
        return Standing::Adopt(verdict);
    }
    let analyzed_at = verdict.analyzed_at.as_deref().and_then(parse_rfc3339_epoch);
    let clean = match verdict.assigned_class {
        Some(class) => class == crate::model::Classification::Benign,
        None => verdict.fires_at == Level::Clean,
    } && !verdict.uncorroborated_sighting;
    // An OK answer stands at any age; a flag ages only by a date it gives.
    let stale =
        !clean && analyzed_at.is_some_and(|at| !crate::civil::fresh_at(at, MAX_FLAG_AGE_S, now));
    if stale {
        tracing::debug!(
            fires_at = ?verdict.fires_at,
            analyzed_at = verdict.analyzed_at.as_deref().unwrap_or_default(),
            "OpenHash's analysis is past its age; analyzing here instead"
        );
        return Standing::Analyze;
    }
    Standing::Adopt(verdict)
}

/// Rule 1: whether this analyzer — traits version `mine` — already judged the
/// bytes `rec` describes, so its verdict may stand in for an analysis.
///
/// A verdict is only a dedupe key when it EXISTS: `fires_at` is null for a
/// record that was never classified, and traits equality on an unclassified
/// record would skip an analysis that never happened. An unknown local
/// version matches nothing.
///
/// The model bundle is deliberately not part of the key: traits change every
/// few hours and models about weekly, so a model fix reaches reused verdicts
/// with the next traits change.
///
/// Records written before revisions were stored in full name their commit by
/// its first five characters, and match the commit they abbreviate. Remove
/// once uploads carry full revisions everywhere: a legacy row then costs only
/// a re-analysis.
#[must_use]
pub fn same_analyzer(rec: &Record, mine: Option<&str>) -> bool {
    let Some(theirs) = rec.traits_version.as_deref() else {
        return false;
    };
    (rec.fires_at != Level::Manual || rec.assigned_class(rec.decision_marker()).is_some())
        && mine.is_some_and(|mine| {
            !mine.is_empty()
                && (theirs == mine
                    || (theirs.len() == LEGACY_TRAITS_LEN && mine.starts_with(theirs)))
        })
}

/// How many characters of a commit records stored before revisions were kept
/// in full.
const LEGACY_TRAITS_LEN: usize = 5;

/// The policy, pure so the tests can hold it still: rule 1 (same analyzer,
/// any verdict adopted) or rule 2 (OK under any analyzer, at any age).
fn standing_of(rec: Record, my_traits: Option<&str>, lookup: Lookup) -> Standing {
    // A good label settles the bytes even if the raw scan still fires under
    // a different ruleset. Do not substitute a local scan for that ruling.
    if rec.review_label() == Some(ReviewLabel::Good) || same_analyzer(&rec, my_traits) {
        return Standing::Adopt(rec.into());
    }
    // Rule 2: clean, benign if anyone assigned a class, and corroborated. A
    // flag under another analyzer is not this scan's finding, and is judged
    // here.
    if rec.decision_marker() != Level::Clean
        || rec.lone_sighting()
        || rec
            .assigned_class(Level::Clean)
            .is_some_and(|c| c != crate::model::Classification::Benign)
    {
        return Standing::Analyze;
    }
    match lookup {
        // Not downloaded at all: a clean answer carries nothing to report.
        Lookup::PackageCoordinate => Standing::SkipBenign,
        // The bytes are in hand, so the answer is carried as theirs: a skip
        // would read as "analysis unavailable" for a fetch that succeeded.
        Lookup::DownloadedBytes => Standing::Adopt(rec.into()),
    }
}

/// `(lookups attempted, analyses skipped)` since process start, for a caller's
/// summary line.
pub fn counters() -> (u64, u64) {
    (
        CHECKS.load(Ordering::Relaxed),
        SKIPS.load(Ordering::Relaxed),
    )
}

/// `(purl_checks, purl_skips)` lifetime counters for the batch negotiation.
pub fn purl_counters() -> (u64, u64) {
    (
        PURL_CHECKS.load(Ordering::Relaxed),
        PURL_SKIPS.load(Ordering::Relaxed),
    )
}

/// Parse an RFC 3339 UTC timestamp — `2026-08-23T23:00:44Z`, optionally with
/// fractional seconds, which are ignored — to a Unix epoch. Offsets other than
/// `Z` are rejected: hopper emits UTC, and a wrong-but-plausible parse here
/// would silently misjudge freshness.
#[must_use]
pub fn parse_rfc3339_epoch(s: &str) -> Option<u64> {
    let s = s.strip_suffix('Z')?;
    let (whole, fraction) = s.split_once('.').unwrap_or((s, "0"));
    if fraction.is_empty() || !fraction.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let b = whole.as_bytes();
    if b.len() != 19
        || b[4] != b'-'
        || b[7] != b'-'
        || b[10] != b'T'
        || b[13] != b':'
        || b[16] != b':'
    {
        return None;
    }
    let num = |r: std::ops::Range<usize>| -> Option<u32> {
        let field = whole.get(r)?;
        // Digits only: `str::parse` would also take a sign.
        if !field.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        field.parse().ok()
    };
    crate::civil::utc_epoch(
        num(0..4)?,
        num(5..7)?,
        num(8..10)?,
        num(11..13)?,
        num(14..16)?,
        num(17..19)?,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_fixed_points_and_what_the_engine_writes() {
        for (s, want) in [
            ("1970-01-01T00:00:00Z", 0),
            ("2000-02-29T12:00:00Z", 951_825_600),
            ("2026-08-23T23:00:44Z", 1_787_526_044),
            ("2026-08-23T23:00:44.123456Z", 1_787_526_044),
            ("2026-12-31T23:59:59Z", 1_798_761_599),
            ("2100-03-01T00:00:00Z", 4_107_542_400),
        ] {
            assert_eq!(parse_rfc3339_epoch(s), Some(want), "{s}");
        }
        // The writer this parser inverts, not a copy of it.
        let before = crate::civil::now_secs();
        let parsed = parse_rfc3339_epoch(&crate::engine::now_rfc3339()).expect("parses");
        assert!(
            (before..=crate::civil::now_secs()).contains(&parsed),
            "{parsed} vs {before}"
        );
    }

    #[test]
    fn rejects_offsets_and_garbage() {
        for s in [
            "2026-08-23T23:00:44+02:00", // non-UTC offset: refuse, don't misjudge
            "2026-08-23 23:00:44Z",      // space separator
            "not-a-time",
            "",
            "2026-13-01T00:00:00Z",        // month 13
            "2026-08-23T23:00:44junkZ",    // junk between seconds and Z
            "2026-08-23T23:00:44.Z",       // empty fraction
            "2026-08-23T23:00:44.12x4Z",   // non-digit fraction
            "2026-+8-23T23:00:44Z",        // a sign is not a digit
            "2026-08-23T23:00:44.123+00Z", // offset hidden in the fraction
        ] {
            assert_eq!(parse_rfc3339_epoch(s), None, "{s}");
        }
    }

    /// Closed, open after the limit, half-open after the cooldown: exactly one
    /// probe goes out, a success closes the breaker, a failure re-arms the wait.
    #[test]
    fn the_breaker_opens_probes_once_and_closes_on_success() {
        let breaker = Breaker::default();
        let t0 = 1_000_000;
        for i in 1..BREAKER_LIMIT {
            assert!(breaker.allows(t0));
            assert!(!breaker.failed(t0, "test", &"refused"), "open after {i}");
        }
        assert!(breaker.failed(t0, "test", &"refused"), "the limit opens it");
        assert!(!breaker.allows(t0 + 1), "open: nothing goes out");
        let later = t0 + BREAKER_COOLDOWN_SECS;
        assert!(breaker.allows(later), "cooled down: one probe");
        assert!(!breaker.allows(later), "and only one");
        // The probe failed: the cooldown starts over from the probe.
        assert!(breaker.failed(later, "test", &"refused"));
        assert!(!breaker.allows(later + BREAKER_COOLDOWN_SECS - 1));
        assert!(breaker.allows(later + BREAKER_COOLDOWN_SECS));
        // That probe succeeded: closed again, for everyone.
        breaker.succeeded();
        assert!(breaker.allows(later + BREAKER_COOLDOWN_SECS));
        assert!(breaker.allows(later + BREAKER_COOLDOWN_SECS));
    }

    /// A breaker another caller opened stops the batch before its first chunk.
    #[test]
    fn an_open_breaker_sends_no_purl_lookups() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        listener.set_nonblocking(true).expect("nonblocking");
        let precheck = Precheck::new(&format!("http://{}", listener.local_addr().expect("addr")))
            .expect("a hopper");
        for _ in 0..BREAKER_LIMIT {
            precheck
                .breaker
                .failed(crate::civil::now_secs(), "test", &"refused");
        }
        let purls: Vec<String> = (0..120).map(|i| format!("pkg:npm/p{i}@1")).collect();
        assert!(precheck.purls(&purls).is_empty());
        assert!(
            matches!(listener.accept(), Err(e) if e.kind() == std::io::ErrorKind::WouldBlock),
            "an open breaker must keep the batch off the wire"
        );
    }

    #[test]
    fn a_batch_answer_pairs_by_purl_and_drops_unusable_items() {
        let precheck = Precheck::new("http://unused").expect("a hopper");
        let fresh = crate::engine::now_rfc3339();
        let sha = "AB".repeat(32);
        let body = format!(
            r#"{{"records":[{{"purl":"pkg:npm/b@1","sha256":"{sha}","fires_at":-1,"analyzed_at":"{fresh}"}},
                {{"sha256":"{sha}","fires_at":-1,"analyzed_at":"{fresh}"}},
                {{"purl":"pkg:npm/c@1","sha256":"short","fires_at":-1,"analyzed_at":"{fresh}"}},
                {{"purl":"pkg:npm/d@1","findings":[{{"id":"no-crit"}}]}}]}}"#
        );
        let asked: Vec<String> = ["pkg:npm/a@1", "pkg:npm/x@1", "pkg:npm/c@1", "pkg:npm/d@1"]
            .map(String::from)
            .to_vec();
        let out = precheck.purl_hits(
            precheck
                .answers_in(Key::Purl, &asked, body.as_bytes())
                .expect("an answer"),
        );
        // Hopper omits unknown purls from a batch, so position names nothing:
        // an answer about a purl nobody asked, or naming none, pairs with no
        // one. An unusable sha and a malformed item each drop only themselves.
        assert!(out.is_empty(), "{:?}", out.keys().collect::<Vec<_>>());
    }

    #[test]
    fn an_answer_is_keyed_by_the_purl_as_asked() {
        let precheck = Precheck::new("http://unused").expect("a hopper");
        let fresh = crate::engine::now_rfc3339();
        let sha = "ab".repeat(32);
        let answer = |purl: &str| {
            format!(r#"{{"purl":"{purl}","sha256":"{sha}","fires_at":-1,"analyzed_at":"{fresh}"}}"#)
        };
        // A batch echoes each purl as the caller spelled it.
        let asked = ["pkg:npm/a@1", "pkg:npm/b@1"].map(String::from).to_vec();
        let hits = |asked: &[String], body: &str| {
            precheck.purl_hits(
                precheck
                    .answers_in(Key::Purl, asked, body.as_bytes())
                    .expect("an answer"),
            )
        };
        let body = format!(r#"{{"records":[{}]}}"#, answer("pkg:npm/b@1"));
        let out = hits(&asked, &body);
        assert_eq!(out.keys().collect::<Vec<_>>(), ["pkg:npm/b@1"]);
        // A lone purl comes back canonicalized; it still answers what was asked.
        let asked = vec!["npm/c@1".to_string()];
        let out = hits(&asked, &answer("pkg:npm/c@1"));
        assert_eq!(out.keys().collect::<Vec<_>>(), ["npm/c@1"]);
        // Bytes held but never analyzed are no verdict, whatever else it says.
        let pending = answer("pkg:npm/c@1").replacen('{', r#"{"state":"pending","#, 1);
        let out = hits(&asked, &pending);
        assert!(out.is_empty(), "a pending record was taken as a verdict");
    }

    #[test]
    fn a_good_label_survives_a_ruleset_change_and_a_raw_alarm() {
        for lookup in [Lookup::PackageCoordinate, Lookup::DownloadedBytes] {
            let record = Record {
                fires_at: Level::At(185),
                label: Some(ReviewLabel::Good),
                traits_version: Some("older".into()),
                ..Record::default()
            };
            assert!(matches!(
                standing_of(record, Some("newer"), lookup),
                Standing::Adopt(v) if v.reviewed == Some(ReviewLabel::Good)
            ));
        }
    }

    #[test]
    fn policy_two_rules() {
        let rec = |fires: Level, tv: Option<&str>, at: Option<&str>| Record {
            fires_at: fires,
            analyzed_at: at.map(String::from),
            traits_version: tv.map(String::from),
            reason: None,
            findings: Vec::new(),
            ..Record::default()
        };
        let fresh = Some("2026-08-23T00:00:00Z");
        let stale = Some("2025-08-01T00:00:00Z"); // a year old
        let standing =
            |r: Record, mine: Option<&str>| standing_of(r, mine, Lookup::PackageCoordinate);

        // Rule 1: the same analyzer's verdict is adopted, hostile included, at
        // any age — it is the verdict this build would have computed.
        let adopted = standing(rec(Level::At(3), Some("b8c1c"), stale), Some("b8c1c"));
        assert!(
            matches!(&adopted, Standing::Adopt(v) if v.fires_at == Level::At(3)),
            "expected the stored verdict, got {adopted:?}"
        );
        // ...but never on a record with no verdict at all.
        assert!(matches!(
            standing(rec(Level::Manual, Some("b8c1c"), fresh), Some("b8c1c")),
            Standing::Analyze
        ));
        // A non-benign verdict from a DIFFERENT analyzer is neither adopted nor
        // skipped: it is not ours to report, and rule 2 does not cover it.
        assert!(matches!(
            standing(rec(Level::At(3), Some("f6eaa"), fresh), Some("b8c1c")),
            Standing::Analyze
        ));
        // Empty-string traits (the member-row gap) must not match anything.
        assert!(matches!(
            standing(rec(Level::At(3), Some(""), fresh), Some("")),
            Standing::Analyze
        ));

        // Rule 2: OK skips the work across analyzers, and adopts nothing —
        // there is no finding to carry.
        assert!(matches!(
            standing(rec(Level::Clean, Some("f6eaa"), fresh), Some("b8c1c")),
            Standing::SkipBenign
        ));
        // ...including when the stored row has no traits at all.
        assert!(matches!(
            standing(rec(Level::Clean, None, fresh), Some("b8c1c")),
            Standing::SkipBenign
        ));
        // ...at any age, and without a timestamp: hopper keeps its own
        // verdicts current, so a scanner re-deriving them only adds churn.
        assert!(matches!(
            standing(rec(Level::Clean, None, stale), Some("b8c1c")),
            Standing::SkipBenign
        ));
        assert!(matches!(
            standing(rec(Level::Clean, None, None), Some("b8c1c")),
            Standing::SkipBenign
        ));
        // A benign verdict from our own analyzer is adopted, not merely skipped:
        // "clean, and we can say so" outranks "clean enough not to re-run".
        assert!(matches!(
            standing(rec(Level::Clean, Some("b8c1c"), fresh), Some("b8c1c")),
            Standing::Adopt(_)
        ));
    }

    /// The adopted verdict carries what a reader needs: the level, the sentence,
    /// and the findings behind it.
    #[test]
    fn an_adopted_verdict_keeps_the_findings() {
        let rec: Record = serde_json::from_str(
            r#"{"sha256":"ab","fires_at":2,"traits_version":"b8c1c",
                "analyzed_at":"2026-08-23T23:00:44Z","reason":"steals credentials",
                "findings":[{"id":"objectives/exfil::env","crit":5},
                            {"id":"feed/osv","desc":"cited by OSV","crit":4}]}"#,
        )
        .expect("parse");
        let v = match standing_of(rec, Some("b8c1c"), Lookup::DownloadedBytes) {
            Standing::Adopt(v) => Some(v),
            _ => None,
        }
        .expect("the same analyzer must adopt");
        assert_eq!(v.fires_at, Level::At(2));
        assert_eq!(v.reason.as_deref(), Some("steals credentials"));
        assert_eq!(v.findings.len(), 2);
        assert_eq!(v.findings[0].crit, 5);
        assert_eq!(v.findings[1].desc.as_deref(), Some("cited by OSV"));
    }

    /// A review reaches the verdict as its label, and the reason stays the
    /// analysis's. An older server spelled the ruling as the reason: that
    /// sentence is read as the label and not kept as an account of the file.
    /// A label this build does not know settles nothing.
    #[test]
    fn a_review_arrives_as_its_label() {
        let verdict =
            |json: &str| -> Verdict { serde_json::from_str::<Record>(json).expect("parse").into() };
        let labelled = verdict(
            r#"{"fires_at":0,"reason":"Exfiltrates credentials",
                "reviewed":{"label":"bad","source":"triage/batch-1"}}"#,
        );
        assert_eq!(labelled.reviewed, Some(ReviewLabel::Bad));
        assert_eq!(labelled.reason.as_deref(), Some("Exfiltrates credentials"));

        let dual = verdict(r#"{"fires_at":0,"reviewed":{"label":"dual-use"}}"#);
        assert_eq!(dual.reviewed, Some(ReviewLabel::DualUse));

        for (sentence, label) in [
            ("Cleared by review: not malicious.", ReviewLabel::Good),
            ("Confirmed malicious by review.", ReviewLabel::Bad),
            (
                "Reviewed as dual-use: legitimate, but capable of misuse.",
                ReviewLabel::DualUse,
            ),
        ] {
            let legacy = verdict(&format!(r#"{{"fires_at":0,"reason":"{sentence}"}}"#));
            assert_eq!(legacy.reviewed, Some(label), "{sentence}");
            assert_eq!(legacy.reason, None, "{sentence}");
        }

        let unknown = verdict(r#"{"fires_at":0,"reason":"why","reviewed":{"label":"novel"}}"#);
        assert_eq!(unknown.reviewed, None);
        assert_eq!(unknown.reason.as_deref(), Some("why"));
    }

    /// Bytes already downloaded take an OK answer from any analyzer, at any
    /// age, as their verdict: judging them again would only re-upload what
    /// hopper holds. A flag under another analyzer is judged here.
    #[test]
    fn downloaded_bytes_take_an_ok_answer_from_any_analyzer() {
        let record = |fires_at: Level, traits: Option<&str>| Record {
            fires_at,
            analyzed_at: Some("2025-10-15T00:00:00Z".to_string()),
            traits_version: traits.map(String::from),
            reason: None,
            findings: Vec::new(),
            ..Record::default()
        };
        for traits in [Some("older"), Some(""), None] {
            assert!(matches!(
                standing_of(record(Level::Clean, traits), Some("local"), Lookup::DownloadedBytes),
                Standing::Adopt(v) if v.fires_at == Level::Clean
            ));
            assert!(matches!(
                standing_of(
                    record(Level::Clean, traits),
                    Some("local"),
                    Lookup::PackageCoordinate
                ),
                Standing::SkipBenign
            ));
            assert!(matches!(
                standing_of(
                    record(Level::At(3), traits),
                    Some("local"),
                    Lookup::DownloadedBytes
                ),
                Standing::Analyze
            ));
        }
        let sighted = Record {
            uncorroborated_sighting: true,
            ..record(Level::Clean, Some("older"))
        };
        assert!(matches!(
            standing_of(sighted, Some("local"), Lookup::DownloadedBytes),
            Standing::Analyze
        ));
        assert!(matches!(
            standing_of(record(Level::At(3), Some("local")), Some("local"), Lookup::DownloadedBytes),
            Standing::Adopt(v) if v.fires_at == Level::At(3)
        ));
    }

    fn openhash() -> Precheck {
        Precheck {
            base: "https://unused.invalid".into(),
            lookup_url: "https://unused.invalid/v1/lookup".into(),
            breaker: Breaker::default(),
            backend: Backend::OpenHash(Some(
                cleave::feed::Token::parse("i13_test_token").expect("a token"),
            )),
            quota_file: None,
            answers: None,
            outage: Mutex::default(),
            unanswered: Mutex::default(),
        }
    }

    /// The host follows the credential: a token is sent to the subscribers'
    /// host and no other, and a scan without one asks the open host and sends
    /// nothing that identifies it.
    #[test]
    fn only_a_subscriber_sends_a_credential() {
        let http = crate::remote::http().expect("a client");
        let sent = |precheck: &Precheck| {
            precheck
                .authed(http.get(&precheck.lookup_url))
                .build()
                .expect("a request")
        };
        let open = Precheck::openhash(None);
        assert!(open.is_openhash());
        assert_eq!(open.tid(), "anonymous");
        let request = sent(&open);
        assert_eq!(
            request.url().as_str(),
            "https://api.atomdrift.org/v1/lookup?min_schema=4"
        );
        assert!(
            request
                .headers()
                .get(reqwest::header::AUTHORIZATION)
                .is_none()
        );
        assert!(request.headers().get(reqwest::header::COOKIE).is_none());

        let token = cleave::feed::Token::parse("i13_test_token").expect("a token");
        let paid = Precheck::openhash(Some(token));
        let request = sent(&paid);
        assert_eq!(
            request.url().as_str(),
            "https://api.atomdrift.com/v1/lookup?min_schema=4"
        );
        assert_eq!(
            request.headers().get(reqwest::header::AUTHORIZATION),
            Some(&reqwest::header::HeaderValue::from_static(
                "Bearer i13_test_token"
            ))
        );
        assert_ne!(paid.tid(), "anonymous");
    }

    /// OpenHash is the judge the scan asked for: an analyzed verdict
    /// stands whatever produced it, an OK one at any age, but a flag past
    /// three months, an unanalyzed one, or one with no level is analyzed here.
    #[test]
    fn openhash_adopts_analyzed_verdicts_but_not_stale_flags() {
        let now = parse_rfc3339_epoch("2026-10-22T00:00:00Z").unwrap();
        let rec = |status: &str, fires: Level, at: &str| Record {
            fires_at: fires,
            analyzed_at: Some(at.to_string()),
            status: serde_json::from_value(status.into()).unwrap(),
            ..Record::default()
        };
        let fresh = "2026-10-21T00:00:00Z";
        let stale = "2026-08-01T00:00:00Z";
        assert!(matches!(
            service_standing(rec("analyzed", Level::At(3), stale), now),
            Standing::Adopt(v) if v.fires_at == Level::At(3)
        ));
        // A flag older than three months judged with rules no build ships:
        // the bytes are analyzed here, unless a review labelled them.
        let ancient = "2026-06-28T07:45:36Z";
        assert!(matches!(
            service_standing(rec("analyzed", Level::At(3), ancient), now),
            Standing::Analyze
        ));
        let labelled = Record {
            label: Some(ReviewLabel::Bad),
            ..rec("analyzed", Level::At(3), ancient)
        };
        assert!(matches!(
            service_standing(labelled, now),
            Standing::Adopt(v) if v.reviewed == Some(ReviewLabel::Bad)
        ));
        // A flag that gives no date has nothing to age by.
        let undated = Record {
            analyzed_at: None,
            ..rec("analyzed", Level::At(3), ancient)
        };
        assert!(matches!(
            service_standing(undated, now),
            Standing::Adopt(v) if v.fires_at == Level::At(3)
        ));
        assert!(matches!(
            service_standing(rec("analyzed", Level::Clean, fresh), now),
            Standing::Adopt(v) if v.fires_at == Level::Clean
        ));
        // A review and a filter's vouch do not age as a clean analysis does.
        let reviewed = Record {
            label: Some(ReviewLabel::Good),
            engine_version: Some("3.0.0".into()),
            ..rec("analyzed", Level::Clean, stale)
        };
        assert!(matches!(
            service_standing(reviewed, now),
            Standing::Adopt(v) if v.reviewed == Some(ReviewLabel::Good)
        ));
        let vouch = Record {
            analyzed_at: None,
            ..rec("analyzed", Level::Clean, stale)
        };
        assert!(matches!(
            service_standing(vouch, now),
            Standing::Adopt(v) if v.vouches()
        ));
        let measured = |fires, at| Record {
            engine_version: Some("3.0.0".into()),
            ..rec("analyzed", fires, at)
        };
        // An OK analysis stands however old: the corpus behind OpenHash keeps
        // its verdicts current.
        assert!(matches!(
            service_standing(measured(Level::Clean, stale), now),
            Standing::Adopt(v) if v.fires_at == Level::Clean
        ));
        for analyze in [
            rec("analyzed", Level::Manual, fresh),
            rec("unanalyzed", Level::At(3), fresh),
            rec("unavailable", Level::Clean, fresh),
            Record {
                fires_at: Level::At(3),
                ..Record::default()
            },
        ] {
            assert!(matches!(service_standing(analyze, now), Standing::Analyze));
        }
    }

    /// An answer is paired by its own digest, which must be one that was asked:
    /// a verdict about other bytes can never stand in for a file.
    #[test]
    fn a_digest_answer_must_name_a_digest_that_was_asked() {
        let precheck = openhash();
        let fresh = crate::engine::now_rfc3339();
        let (a, b, other) = ("a".repeat(64), "b".repeat(64), "c".repeat(64));
        let body = format!(
            r#"[{{"status":"analyzed","sha256":"{}","fires_at":3,"analyzed_at":"{fresh}"}},
                {{"status":"unanalyzed","sha256":"{b}"}},
                {{"status":"analyzed","sha256":"{other}","fires_at":3,"analyzed_at":"{fresh}"}}]"#,
            a.to_uppercase()
        );
        let answers = precheck
            .answers_in(Key::Sha256, &[a.clone(), b.clone()], body.as_bytes())
            .expect("an answer");
        assert!(
            answers
                .iter()
                .any(|(key, answer)| *key == b && answer.is_some()),
            "unanalyzed is an answer"
        );
        let out = precheck.standings(answers);
        assert_eq!(out.keys().collect::<Vec<_>>(), vec![&a]);
        assert!(matches!(&out[&a], Standing::Adopt(v) if v.fires_at == Level::At(3)));
    }

    /// A digest the backend could not answer for is told apart from one it
    /// does not know, so an outage is never remembered as ignorance.
    #[test]
    fn an_unavailable_answer_is_not_an_unknown_digest() {
        let precheck = openhash();
        let (a, b) = ("a".repeat(64), "b".repeat(64));
        let body = format!(
            r#"[{{"status":"unavailable","sha256":"{a}","severity":"unknown","findings":[]}},
                {{"status":"unanalyzed","sha256":"{b}"}}]"#
        );
        let answers = precheck
            .answers_in(Key::Sha256, &[a.clone(), b.clone()], body.as_bytes())
            .expect("an answer");
        assert!(answers.iter().all(|(key, _)| *key != a), "{answers:?}");
        assert!(answers.iter().any(|(key, _)| *key == b));
        assert!(precheck.standings(answers).is_empty());
    }

    /// A held breaker lets nothing out before its time, and one probe after it.
    #[test]
    fn a_held_breaker_stays_shut_until_its_time() {
        let t0 = 1_000_000;
        let breaker = Breaker::default();
        assert!(breaker.hold(t0 + 600), "the first hold opens it");
        assert!(!breaker.hold(t0 + 600), "and is the only one to say so");
        assert!(!breaker.allows(t0));
        assert!(!breaker.allows(t0 + 599));
        assert!(breaker.allows(t0 + 600), "its time has come: one probe");
        assert!(!breaker.allows(t0 + 600), "and only one");
        breaker.succeeded();
        assert!(breaker.allows(t0 + 601));
    }

    /// OpenHash saying no, or failing, stops the asking for a cooldown, so a
    /// server asks again once an outage is over; an answer that is merely not
    /// a verdict does not.
    #[test]
    fn a_refusal_or_a_failure_from_openhash_stops_the_asking() {
        for status in [401, 403, 500, 502, 503, 504] {
            let precheck = openhash();
            let code = reqwest::StatusCode::from_u16(status).unwrap();
            let now = crate::civil::now_secs();
            assert!(!precheck.answered(code, None, "test"));
            assert!(
                !precheck.breaker.allows(now + BREAKER_COOLDOWN_SECS - 1),
                "{status} stops the asking"
            );
            assert!(
                precheck.breaker.allows(now + BREAKER_COOLDOWN_SECS + 10),
                "{status} is not forever"
            );
        }
        for status in [400, 404, 413] {
            let precheck = openhash();
            let code = reqwest::StatusCode::from_u16(status).unwrap();
            assert!(!precheck.answered(code, None, "test"));
            assert!(
                precheck.breaker.allows(crate::civil::now_secs()),
                "{status} is one unanswered batch"
            );
        }
        assert!(openhash().answered(reqwest::StatusCode::OK, None, "test"));

        // Hopper's refusals keep their old meaning: analyze, keep asking.
        let hopper = Precheck::new("http://unused").unwrap();
        for status in [401, 429, 503] {
            let code = reqwest::StatusCode::from_u16(status).unwrap();
            assert!(!hopper.answered(code, Some(600), "test"));
            assert!(hopper.breaker.allows(crate::civil::now_secs()), "{status}");
        }
    }

    /// A spent quota holds lookups off for the `Retry-After` it came with: no
    /// longer than an hour whatever it says, and a cooldown when it says
    /// nothing.
    #[test]
    fn a_spent_quota_is_left_alone_until_retry_after() {
        let too_many = reqwest::StatusCode::TOO_MANY_REQUESTS;
        for (retry_after, held, free) in [
            (Some(600), 590, 610),
            (
                Some(86_400),
                QUOTA_HOLD_MAX_SECS - 10,
                QUOTA_HOLD_MAX_SECS + 10,
            ),
            (None, BREAKER_COOLDOWN_SECS - 10, BREAKER_COOLDOWN_SECS + 10),
        ] {
            let precheck = openhash();
            let now = crate::civil::now_secs();
            assert!(!precheck.answered(too_many, retry_after, "test"));
            assert!(!precheck.breaker.allows(now), "{retry_after:?}");
            assert!(!precheck.breaker.allows(now + held), "{retry_after:?}");
            assert!(precheck.breaker.allows(now + free), "{retry_after:?}");
        }
    }

    /// A spent quota says when it turns over, however soon it is tried again:
    /// the time its `Retry-After` counts down to, now and in a later run. One
    /// more than a day off is no daily quota's, and is left out.
    #[test]
    fn a_spent_quota_says_when_it_turns_over() {
        let dir = tempfile::tempdir().expect("tmp");
        let precheck = Precheck {
            quota_file: Some(dir.path().join("quota")),
            backend: Backend::OpenHash(None),
            ..openhash()
        };
        // 2026-12-23T00:00:00Z, and a second either side of it.
        let midnight = 1_797_984_000;
        let day = crate::civil::SECS_PER_DAY.unsigned_abs();
        for resets in [midnight - 1, midnight, midnight + 1] {
            assert_eq!(
                precheck
                    .quota_outage(Some(resets), midnight - day / 2)
                    .to_string(),
                "anonymous quota exceeded; wait until 2026-12-23T00:00:00Z or \
                 upgrade your account at https://console.atomdrift.com/"
            );
        }
        let never = precheck.quota_outage(Some(midnight), midnight - 2 * day);
        assert!(!never.to_string().contains("wait"), "{never}");

        let hours = 7 * 3600;
        let now = crate::civil::now_secs();
        let too_many = reqwest::StatusCode::TOO_MANY_REQUESTS;
        assert!(!precheck.answered(too_many, Some(hours), "test"));
        let resets = precheck.remembered_quota_reset(now).expect("remembered");
        assert!((now + hours..=now + hours + 5).contains(&resets));
        assert_eq!(precheck.outage(), precheck.quota_outage(Some(resets), now));
        let hold = precheck.remembered_quota_hold(now).expect("held");
        assert_eq!(hold, now + QUOTA_HOLD_MAX_SECS, "tried again sooner");
    }

    /// The end of a spent quota outlives the run that spent it, so the next
    /// run does not ask only to be refused; a file that says more than a
    /// quota could, or nothing readable, is not believed.
    #[test]
    fn a_spent_quota_is_remembered_by_the_next_run() {
        let dir = tempfile::tempdir().expect("tmp");
        let quota_file = dir.path().join("openhash-quota-anonymous");
        let fresh = || Precheck {
            quota_file: Some(quota_file.clone()),
            backend: Backend::OpenHash(None),
            ..openhash()
        };
        let now = crate::civil::now_secs();
        assert_eq!(fresh().remembered_quota_hold(now), None, "nothing spent");

        assert!(!fresh().answered(reqwest::StatusCode::TOO_MANY_REQUESTS, Some(600), "test"));
        let until = fresh().remembered_quota_hold(now).expect("remembered");
        assert!((now + 600..=now + 605).contains(&until), "{until} vs {now}");
        assert_eq!(fresh().remembered_quota_hold(until), None, "turned over");

        std::fs::write(&quota_file, (now + 30 * 86_400).to_string()).expect("write");
        assert_eq!(
            fresh().remembered_quota_hold(now),
            Some(now + QUOTA_HOLD_MAX_SECS),
            "no quota holds for longer than an hour"
        );
        for junk in ["", "soon", "-5", "18446744073709551616"] {
            std::fs::write(&quota_file, junk).expect("write");
            assert_eq!(fresh().remembered_quota_hold(now), None, "{junk:?}");
        }
    }

    /// OpenHash is asked about a key once in two hours: its answer, or that it
    /// had none, is kept and given again until then, and never from a clock
    /// that moved back. Answers are kept per service and per kind of key. A
    /// key nothing was kept for is asked, and one that cannot be answered is
    /// left out rather than called unknown.
    #[test]
    fn openhash_answers_are_kept_for_two_hours() {
        let dir = tempfile::tempdir().expect("tempdir");
        let store = Box::leak(Box::new(crate::analysis_cache::AnalysisCache::at(
            dir.path().to_owned(),
        )));
        let precheck = Precheck {
            // Nothing listens on a reserved port of this machine.
            base: "https://127.0.0.1:1".into(),
            lookup_url: "https://127.0.0.1:1/v1/lookup".into(),
            answers: Some(store),
            ..openhash()
        };
        let (known, unknown, never) = ("a".repeat(64), "b".repeat(64), "c".repeat(64));
        let item = serde_json::value::RawValue::from_string(format!(
            r#"{{"sha256":"{known}","status":"analyzed","fires_at":-1,"analyzed_at":"2026-12-01T00:00:00Z"}}"#
        ))
        .expect("an item");
        precheck.save(Key::Sha256, &known, Some(&item));
        precheck.save(Key::Sha256, &unknown, None);

        let now = crate::civil::now_secs();
        let saved = |key: &str, at| precheck.saved(Key::Sha256, key, at);
        assert!(matches!(
            saved(&known.to_ascii_uppercase(), now),
            Some(Some(_))
        ));
        // The edges are measured from the stamp, which may be a second
        // behind `now` when the clock ticked between saving and reading it.
        let stamped = store
            .read::<Saved>(&precheck.answer_key(Key::Sha256, &unknown))
            .expect("kept")
            .at;
        assert!(matches!(
            saved(&unknown, stamped + ANSWER_TTL_SECS),
            Some(None)
        ));
        assert!(
            saved(&unknown, stamped + ANSWER_TTL_SECS + 1).is_none(),
            "stale"
        );
        assert!(saved(&unknown, now - 60).is_none(), "from the future");
        assert!(precheck.saved(Key::Purl, &known, now).is_none(), "per kind");
        let other = Precheck {
            lookup_url: "https://api.atomdrift.org/v1/lookup?min_schema=4".into(),
            answers: Some(store),
            ..openhash()
        };
        assert!(
            other.saved(Key::Sha256, &known, now).is_none(),
            "per service"
        );

        let keys = [known.clone(), unknown.clone(), never];
        let answers = precheck.ask(Key::Sha256, &keys, "test");
        assert_eq!(answers.len(), 2, "{answers:?}");
        assert!(matches!(&answers[0], (key, Some(_)) if *key == known));
        assert!(matches!(&answers[1], (key, None) if *key == unknown));
        assert!(
            precheck.shas(&keys).contains_key(&known),
            "a kept verdict stands"
        );
    }

    /// An answer is kept as long as the service had known its sample: a
    /// sample first seen fifteen minutes ago is asked about again in fifteen
    /// minutes, one known for a season after a month at most. Hopper's answer
    /// that does not say when it first saw the bytes, or that it knew nothing,
    /// is not kept: hopper is asked again.
    #[test]
    fn answers_are_kept_as_long_as_their_sample_was_known() {
        let dir = tempfile::tempdir().expect("tempdir");
        let store = Box::leak(Box::new(crate::analysis_cache::AnalysisCache::at(
            dir.path().to_owned(),
        )));
        let hopper = Precheck {
            answers: Some(store),
            ..Precheck::new("http://unused").expect("a hopper")
        };
        let now = crate::civil::now_secs();
        let answer = |sha: &str, ingested: Option<u64>| {
            let ingested = ingested.map_or(String::new(), |at| {
                format!(r#","ingested_at":"{}""#, crate::civil::rfc3339(at))
            });
            serde_json::value::RawValue::from_string(format!(
                r#"{{"sha256":"{sha}","status":"analyzed","fires_at":-1{ingested}}}"#
            ))
            .expect("an item")
        };
        let (new, old, undated, unknown, ahead) = (
            "a".repeat(64),
            "b".repeat(64),
            "c".repeat(64),
            "d".repeat(64),
            "e".repeat(64),
        );
        hopper.save(Key::Sha256, &new, Some(&answer(&new, Some(now - 900))));
        hopper.save(
            Key::Sha256,
            &old,
            Some(&answer(&old, Some(now - 90 * 86_400))),
        );
        hopper.save(Key::Sha256, &undated, Some(&answer(&undated, None)));
        hopper.save(Key::Sha256, &unknown, None);
        hopper.save(Key::Sha256, &ahead, Some(&answer(&ahead, Some(now + 3600))));

        let at = |key: &str| {
            store
                .read::<Saved>(&hopper.answer_key(Key::Sha256, key))
                .map(|saved| saved.at)
        };
        let saved = |key: &str, when| hopper.saved(Key::Sha256, key, when);
        // The edges are measured from the stamp, which may be a second ahead of
        // `now` when the clock ticked between the two.
        let new_at = at(&new).expect("kept");
        let known = new_at - (now - 900);
        assert!(matches!(saved(&new, new_at + known), Some(Some(_))));
        assert!(saved(&new, new_at + known + 1).is_none(), "past its age");
        let old_at = at(&old).expect("kept");
        assert!(matches!(
            saved(&old, old_at + MAX_ANSWER_TTL_SECS),
            Some(Some(_))
        ));
        assert!(
            saved(&old, old_at + MAX_ANSWER_TTL_SECS + 1).is_none(),
            "capped"
        );
        for never in [&undated, &unknown, &ahead] {
            assert!(
                at(never).is_none(),
                "kept an answer hopper must be asked for again"
            );
        }
    }
    /// An OpenHash that cannot be reached costs one failed ask: nothing more
    /// goes out for a cooldown, and every artifact is analyzed here.
    #[test]
    fn an_unreachable_openhash_is_not_asked_again() {
        let precheck = Precheck {
            // Nothing listens on a reserved port of this machine.
            base: "https://127.0.0.1:1".into(),
            lookup_url: "https://127.0.0.1:1/v1/lookup".into(),
            ..openhash()
        };
        let sha = "a".repeat(64);
        assert!(matches!(precheck.standing(&sha), Standing::Analyze));
        assert!(
            !precheck.breaker.allows(crate::civil::now_secs()),
            "left alone"
        );
        assert!(precheck.shas(std::slice::from_ref(&sha)).is_empty());
        assert!(
            precheck
                .purls(&["pkg:npm/left-pad@1.3.0".to_string()])
                .is_empty()
        );
    }

    /// A key OpenHash was wanted for keeps why it went unanswered until it is
    /// answered, whether it was asked or left unasked while the breaker is
    /// open. A key nobody asked about, or an answered one, has nothing to say.
    #[test]
    fn an_unanswered_key_says_why() {
        let sha = "a".repeat(64);
        let anonymous = || Precheck {
            backend: Backend::OpenHash(None),
            ..openhash()
        };
        for (precheck, status, why) in [
            (
                anonymous(),
                429,
                "anonymous quota exceeded; upgrade your account at https://console.atomdrift.com/",
            ),
            (
                openhash(),
                429,
                "quota exceeded; upgrade your account at https://console.atomdrift.com/",
            ),
            (openhash(), 401, "HTTP 401 Unauthorized"),
            (openhash(), 503, "HTTP 503 Service Unavailable"),
        ] {
            let status = reqwest::StatusCode::from_u16(status).unwrap();
            assert!(!precheck.answered(status, None, "test"));
            assert_eq!(precheck.unanswered(&sha), None, "not wanted yet");
            assert!(precheck.shas(std::slice::from_ref(&sha)).is_empty());
            let outage = precheck.unanswered(&sha).expect("unanswered");
            assert_eq!(outage.to_string(), why);
            assert_eq!(precheck.unanswered("pkg:npm/left-pad@1.3.0"), None);
            precheck.note([&sha], None);
            assert_eq!(precheck.unanswered(&sha), None, "answered since");
        }

        let unreachable = Precheck {
            // Nothing listens on a reserved port of this machine.
            lookup_url: "https://127.0.0.1:1/v1/lookup".into(),
            ..openhash()
        };
        assert!(unreachable.shas(std::slice::from_ref(&sha)).is_empty());
        let why = unreachable
            .unanswered(&sha)
            .expect("unanswered")
            .to_string();
        assert!(why.starts_with("connection failed: "), "{why}");
        assert!(why.contains("onnection refused"), "{why}");
        assert!(!why.contains(&sha), "names no artifact: {why}");

        // Hopper is the operator's own, and is reported where it is asked.
        let hopper = Precheck::new("http://127.0.0.1:1").expect("a hopper");
        assert!(hopper.shas(std::slice::from_ref(&sha)).is_empty());
        assert_eq!(hopper.unanswered(&sha), None);
    }

    #[test]
    fn policy_reads_only_the_two_fields() {
        // The response may carry fields we have never heard of.
        let rec: Record = serde_json::from_str(
            r#"{"sha256":"ab","fires_at":-1,"engine_version":"2.8.0",
                "traits_version":"b8c1c","analyzed_at":"2026-08-23T23:00:44Z",
                "findings":[],"brand_new_field":true}"#,
        )
        .expect("parse");
        assert_eq!(rec.fires_at, Level::Clean);
        assert!(rec.analyzed_at.is_some());
        assert_eq!(rec.findings, []);
    }

    /// A record names its analyzer by the full commit, or — written before
    /// revisions were kept in full — by its first five characters, which match
    /// the commit they abbreviate and nothing longer or shorter.
    #[test]
    fn same_analyzer_matches_a_full_or_legacy_revision() {
        let rec = |traits: &str| Record {
            fires_at: Level::At(25),
            traits_version: Some(traits.to_owned()),
            ..Record::default()
        };
        let mine = Some("d16ff354d6f1b0e4c5a2f8e7d9c3b1a0f6e5d4c3");
        assert!(same_analyzer(
            &rec("d16ff354d6f1b0e4c5a2f8e7d9c3b1a0f6e5d4c3"),
            mine
        ));
        assert!(same_analyzer(&rec("d16ff"), mine), "a legacy abbreviation");
        assert!(!same_analyzer(&rec("e9489"), mine));
        assert!(
            !same_analyzer(&rec("d16ff354d"), mine),
            "only the legacy length"
        );
        assert!(!same_analyzer(&rec("d16f"), mine));
        assert!(!same_analyzer(&rec("d16ff"), None));
    }

    /// A verdict keeps the analyzer the answer named, and an answer that names
    /// none — absent, as from an older server or a cache, or empty — keeps
    /// none, so nothing downstream can mistake it for this build's own.
    #[test]
    fn verdict_keeps_only_a_named_traits_revision() {
        let traits = |json: &str| {
            let rec: Record = serde_json::from_str(json).expect("parse");
            Verdict::from(rec).traits_version
        };
        assert_eq!(
            traits(r#"{"fires_at":25,"traits_version":"e9489"}"#).as_deref(),
            Some("e9489")
        );
        assert_eq!(traits(r#"{"fires_at":25}"#), None);
        assert_eq!(traits(r#"{"fires_at":25,"traits_version":""}"#), None);
    }

    #[test]
    fn full_purl_accepts_v8_ndjson_and_treats_plain_decision_as_miss() {
        use std::io::{Read as _, Write as _};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let addr = listener.local_addr().expect("addr");
        let server = std::thread::spawn(move || {
            for body in [
                "{\"v\":8,\"files\":1}\n{\"sha256\":\"aa\"}\n",
                "{\"decision\":\"allow\",\"severity\":\"benign\",\"fires_at\":-1}\n",
            ] {
                let (mut stream, _) = listener.accept().expect("accept");
                let mut req = [0u8; 1024];
                let n = stream.read(&mut req).expect("read");
                let head = std::str::from_utf8(&req[..n]).expect("utf8");
                assert!(
                    head.contains("GET /v1/lookup?purl=pkg%3Anpm%2Ffoo%401.0.0&full=1 "),
                    "unexpected request: {head}"
                );
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                stream.write_all(resp.as_bytes()).expect("write");
            }
        });
        let base = format!("http://{addr}");
        let precheck = Precheck {
            lookup_url: format!("{base}/v1/lookup"),
            base,
            breaker: Breaker::default(),
            backend: Backend::OpenHash(None),
            quota_file: None,
            answers: None,
            outage: Mutex::default(),
            unanswered: Mutex::default(),
        };
        let hit = precheck
            .full_purl("pkg:npm/foo@1.0.0")
            .expect("v8 ndjson should be accepted");
        assert!(is_v8_ndjson(&hit));
        assert!(
            precheck.full_purl("pkg:npm/foo@1.0.0").is_none(),
            "plain decision reply must be a clean miss"
        );
        assert!(
            precheck.breaker.allows(crate::civil::now_secs()),
            "a plain decision miss must not open the breaker"
        );
        server.join().expect("server");
    }
}
