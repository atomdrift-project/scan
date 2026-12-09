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
//!   2. BENIGN AND FRESH: `fires_at` is `-1` (clean) and the record was
//!      analyzed within `DEFAULT_MAX_AGE_DAYS`, whatever analyzer produced
//!      it. This applies only to package coordinates, before fetching: once
//!      bytes are in hand, another analyzer's clean verdict cannot stand in
//!      for analysis under the current rules. It keeps working while
//!      scanners run different trait versions, because dependency universes
//!      are overwhelmingly benign.
//!
//! Anything neither rule covers — not found, not fresh, hostile under a
//! different analyzer, unreachable — falls through to a normal analysis:
//! fail-open, never fail-closed.
//!
//! Armed whenever `--hopper` is: `configure` runs wherever an uploader is
//! built, so the hopper a process files to is the hopper it asks, with no
//! second setting to keep in sync. No `--hopper`, no precheck. Requests carry
//! the process's hopper bearer token ([`crate::hopper::token`]).
//!
//! # Atomdrift Uplink
//!
//! A scan that asks Uplink (any but `--local`) arms a second precheck, against
//! Uplink's API (`configure_uplink`): with the subscription token on a paid
//! plan, with no credential otherwise. The wire is the same `/v1/lookup`; what
//! changes is whose judgment it is. Hopper is a corpus of other runs, so only
//! the same analyzer's verdict is ours. Uplink is the service the scan asked
//! to judge for it, so an analyzed verdict stands whatever produced it — with
//! one bound kept from rule 2: a clean verdict older than the max age is
//! analyzed again rather than trusted. How much an Uplink answer counts for
//! against a local analysis is [`crate::remote`]'s policy, not this module's.
//!
//! The two are armed side by side, so a run that files to a hopper can still
//! ask Uplink. Fetching dependencies asks the hopper when there is one, whose
//! same-analyzer reuse is lossless, and Uplink otherwise.
//!
//! Uplink not answering is never a scan's problem: local analysis is always a
//! complete answer. An unreachable or failing service is not asked again for
//! the rest of the run, and nothing is said of it. A spent quota (`429`) is
//! said once, and Uplink is left alone until the `Retry-After` it gave has
//! passed, in this run and in later ones.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, PoisonError, RwLock};
use std::time::Duration;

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

/// The longest a `Retry-After` may hold Uplink lookups off: its quotas turn
/// over on the clock hour, so nothing honest asks for longer.
const QUOTA_HOLD_MAX_SECS: u64 = 3600;

/// Per-request ceiling on a lookup. It sits on the analysis path, so a slow
/// replica must cost seconds, not the pipeline.
const LOOKUP_TIMEOUT: Duration = Duration::from_secs(2);

/// PURLs per `/v1/lookup` request: hopper's documented cap.
const PURL_BATCH: usize = 50;
/// Lookups in flight at once ([`Precheck::ask`]).
const LOOKUPS_AT_ONCE: usize = 8;

/// How long an answer from Uplink is given again before Uplink is asked
/// again: as long as a saved result that rests on Uplink, so a repeat scan
/// asks no more than it replays.
const ANSWER_TTL_SECS: u64 = 2 * 3600;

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

/// An Uplink answer kept on this machine: when it was given, and the item as
/// Uplink sent it, or none when it had nothing for the key.
#[derive(serde::Serialize, serde::Deserialize)]
struct Saved {
    at: u64,
    item: Option<Box<serde_json::value::RawValue>>,
}

/// How fresh a benign verdict must be to stand in for a re-analysis.
///
/// This window is not the safety net against a benign verdict going bad:
/// hopper re-analyzes a dependency a threat feed cites whatever this cache
/// holds, and makes every row re-analysis-eligible after the same 30 days,
/// resetting `analyzed_at` when it does. A verdict reaches this age only if
/// every refresh left it alone, so the remaining exposure is a detector
/// improvement on an uncited dependency, which the periodic re-analysis
/// catches up with. A package whose dependency records change is not
/// refreshed by anything here.
const DEFAULT_MAX_AGE_DAYS: u64 = 30;

/// Oldest an Uplink analysis that flags the bytes may be and still stand.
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
    /// hear the same. `u64::MAX` is the rest of the run. Returns whether this
    /// call opened it, so the reason is said once.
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

/// The hopper this process asks, and how it weighs the answers.
#[derive(Debug)]
pub(crate) struct Precheck {
    /// The service's address, under which its routes live.
    base: String,
    /// Its `/v1/lookup`, with any query every lookup carries.
    lookup_url: String,
    max_age: Duration,
    breaker: Breaker,
    backend: Backend,
    /// Where a spent quota's end is remembered between runs, so the next run
    /// does not ask only to be refused again. `None` remembers nothing.
    quota_file: Option<std::path::PathBuf>,
    /// Where answers are kept between runs ([`ANSWER_TTL_SECS`]): Uplink's
    /// only. A hopper is the operator's own and is asked every time.
    answers: Option<&'static crate::analysis_cache::AnalysisCache>,
}

/// Who answers, which decides how it is authenticated and whose judgment an
/// answer is.
#[derive(Debug)]
enum Backend {
    /// The hopper this process submits to. Only a same-analyzer verdict is ours.
    Hopper,
    /// Uplink's API, with a subscriber's token or with no credential. Its
    /// analyzed verdicts are the answer.
    Uplink(Option<cleave::feed::Token>),
}

/// The armed prechecks: this process's hopper, and Atomdrift Uplink.
///
/// Process-wide on purpose: every fetch path in the process consults them,
/// and none of them is handed configuration. Written only by [`configure`]
/// and [`configure_uplink`], which run at startup before any scan, each to its
/// own slot. Read only through [`armed`], [`hopper`] and [`uplink`], which hand
/// out a snapshot: a precheck in use is never mutated, only replaced.
static HOPPER: RwLock<Option<Arc<Precheck>>> = RwLock::new(None);
static UPLINK: RwLock<Option<Arc<Precheck>>> = RwLock::new(None);

/// [`DEFAULT_MAX_AGE_DAYS`] as a duration.
pub(crate) const DEFAULT_MAX_AGE: Duration =
    Duration::from_secs(DEFAULT_MAX_AGE_DAYS * crate::civil::SECS_PER_DAY.unsigned_abs());

/// Arm the precheck against Uplink's API, for a scan that asks it:
/// the subscribers' host with `token`, the open one without.
pub(crate) fn configure_uplink(token: Option<cleave::feed::Token>) {
    let precheck = Precheck::uplink(token);
    let now = crate::civil::now_secs();
    if let Some(until) = precheck.remembered_quota_hold(now) {
        precheck.breaker.hold(until);
        tracing::debug!(
            event = "remote.disabled",
            reason = "quota",
            until,
            "Uplink's quota was spent by an earlier run; analyzing locally until it turns over"
        );
    }
    tracing::info!(
        event = "remote.armed",
        url = %precheck.lookup_url,
        tid = %precheck.tid(),
        max_age_days = DEFAULT_MAX_AGE_DAYS,
        "Uplink lookups enabled"
    );
    *UPLINK.write().unwrap_or_else(PoisonError::into_inner) = Some(Arc::new(precheck));
}

/// Arm the precheck against the hopper this process already talks to. Called
/// where the uploader is built — the one place every `--hopper` mode passes
/// through — so enablement follows `--hopper` with no second setting.
pub(crate) fn configure(hopper_base_url: &str) {
    let precheck = Precheck::new(hopper_base_url, DEFAULT_MAX_AGE);
    let mut armed = HOPPER.write().unwrap_or_else(PoisonError::into_inner);
    if let Some(p) = &precheck
        && armed
            .as_ref()
            .is_none_or(|old| old.lookup_url != p.lookup_url)
    {
        tracing::info!(
            url = %p.lookup_url,
            max_age_days = DEFAULT_MAX_AGE_DAYS,
            "corpus precheck enabled: matching-analyzer verdicts may be reused; fresh benign package coordinates may skip fetching"
        );
    }
    *armed = precheck.map(Arc::new);
}

/// The precheck fetching asks: this process's hopper when it has one, whose
/// same-analyzer reuse costs no accuracy, and Uplink otherwise. `None` when
/// neither is armed.
pub(crate) fn armed() -> Option<Arc<Precheck>> {
    hopper().or_else(uplink)
}

/// The hopper this process files to and asks, when it has one.
pub(crate) fn hopper() -> Option<Arc<Precheck>> {
    HOPPER
        .read()
        .unwrap_or_else(PoisonError::into_inner)
        .clone()
}

/// Uplink, when this run asks it.
pub(crate) fn uplink() -> Option<Arc<Precheck>> {
    UPLINK
        .read()
        .unwrap_or_else(PoisonError::into_inner)
        .clone()
}

/// Downloaded bytes require current-analyzer coverage; package coordinates
/// may use the bounded fresh-benign shortcut before any download takes place.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Lookup {
    DownloadedBytes,
    PackageCoordinate,
}

/// A verdict this build may adopt as its own: the corpus produced it under the
/// analyzer we are running, so re-deriving it locally would reach the same
/// answer. `fires_at` is the tightest false-positive budget at which the
/// artifact grades hostile; grading it against a caller's budget is the
/// caller's job, never this module's.
#[derive(Debug, Clone, Default)]
pub struct Verdict {
    pub fires_at: Level,
    pub default_fpr: Option<u16>,
    pub max_fpr: Option<u16>,
    pub fires_at_fpr: Option<Level>,
    pub assigned_class: Option<crate::model::Classification>,
    pub uncorroborated_sighting: bool,
    pub sighting_fpr: Option<u16>,
    pub reason: Option<String>,
    pub findings: Vec<Finding>,
    /// When it was analyzed (RFC 3339), when the answer said.
    pub analyzed_at: Option<String>,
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
    /// Uplink answers so for bytes its filters hold and nothing has analyzed,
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
            max_fpr: rec.max_fpr,
            fires_at_fpr: rec.fires_at_fpr,
            assigned_class: rec.assigned_class(fires_at),
            uncorroborated_sighting: rec.lone_sighting(),
            sighting_fpr: rec.sighting_fpr,
            reason: rec.reason.filter(|_| legacy.is_none()),
            findings,
            analyzed_at: rec.analyzed_at,
            engine_version: rec.engine_version,
            traits_version: rec.traits_version.filter(|v| !v.is_empty()),
            traits_at: rec.traits_at,
            schema: rec.schema.unwrap_or(1),
        }
    }
}

/// What the corpus lets us skip, and whether it also hands us an answer.
///
/// The distinction is the whole point: a verdict is only ours to report when it
/// was produced by the analyzer we are running. Anything else is evidence about
/// someone else's judgment — usable for a package-coordinate fetch shortcut,
/// not a substitute for analyzing bytes already downloaded by this scan.
#[derive(Debug, Clone)]
pub enum Standing {
    /// Rule 1: the same analyzer already judged these bytes. Adopt its verdict.
    Adopt(Verdict),
    /// Rule 2: benign under some other analyzer, and fresh. Skip the work; there
    /// is nothing to report, which for a benign artifact is the whole verdict.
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
    fn new(hopper_base_url: &str, max_age: Duration) -> Option<Self> {
        let base = crate::hopper::primary(hopper_base_url)?;
        Some(Self {
            lookup_url: format!("{base}/v1/lookup"),
            base,
            max_age,
            breaker: Breaker::default(),
            backend: Backend::Hopper,
            quota_file: None,
            answers: None,
        })
    }

    /// A precheck against Uplink: the subscribers' host with `token`, the
    /// open one without. The host follows the credential, so a token is sent
    /// to [`crate::remote::API_URL`] and nowhere else.
    fn uplink(token: Option<cleave::feed::Token>) -> Self {
        // The two are counted apart: by organization, and by address.
        let (api, quota) = if token.is_some() {
            (crate::remote::API_URL, "uplink-quota")
        } else {
            (crate::remote::OPEN_API_URL, "uplink-quota-anonymous")
        };
        // Every lookup asks for answers in the shape this build reads, so a
        // cache in front of Uplink does not serve one it stored earlier.
        let schema = crate::server::decision::SCHEMA;
        Self {
            base: api.to_owned(),
            lookup_url: format!("{api}/v1/lookup?min_schema={schema}"),
            max_age: DEFAULT_MAX_AGE,
            breaker: Breaker::default(),
            backend: Backend::Uplink(token),
            quota_file: crate::cache_dir().map(|dir| dir.join(quota)),
            answers: crate::analysis_cache::AnalysisCache::shared(),
        }
    }

    /// When the quota an earlier run spent turns over, if that is still ahead
    /// of `now`. Bounded like a fresh `Retry-After`, so a damaged or planted
    /// file can cost an hour of lookups and no more.
    fn remembered_quota_hold(&self, now: u64) -> Option<u64> {
        let text = std::fs::read_to_string(self.quota_file.as_ref()?).ok()?;
        let until: u64 = text.trim().parse().ok()?;
        (until > now).then(|| until.min(now.saturating_add(QUOTA_HOLD_MAX_SECS)))
    }

    /// Whether this precheck asks Uplink rather than hopper.
    pub(crate) fn is_uplink(&self) -> bool {
        matches!(self.backend, Backend::Uplink(_))
    }

    /// Per-request ceiling: tight for a hopper on the operator's own network,
    /// roomier for a public API across the internet.
    fn timeout(&self) -> Duration {
        match self.backend {
            Backend::Hopper => LOOKUP_TIMEOUT,
            Backend::Uplink(_) => crate::remote::LOOKUP_TIMEOUT,
        }
    }

    /// The token's fingerprint, for logs; empty for hopper, whose credential
    /// is logged where it is loaded.
    fn tid(&self) -> String {
        match &self.backend {
            Backend::Hopper => String::new(),
            Backend::Uplink(None) => "anonymous".to_string(),
            Backend::Uplink(Some(token)) => token.fingerprint(),
        }
    }

    fn http(&self) -> Option<&'static reqwest::blocking::Client> {
        match self.backend {
            Backend::Hopper => crate::hopper::http(),
            Backend::Uplink(_) => crate::remote::http(),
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
            // round trip. Uplink reads its own statuses (`answered`).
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
                    // Not there for one ask is not there for the run, and the
                    // scan says nothing of it.
                    Backend::Uplink(_) => {
                        if self.breaker.hold(u64::MAX) {
                            tracing::debug!(
                                event = "remote.disabled",
                                reason = "unreachable",
                                error = %e,
                                what,
                                "Uplink did not answer; analyzing locally for the rest of the run"
                            );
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
            Backend::Uplink(None) => request,
            Backend::Uplink(Some(token)) => request.bearer_auth(token.secret()),
        }
    }

    /// Read the acquisition coordinate stored for these exact bytes in Hopper.
    pub(crate) fn artifact_purl(&self, sha: &str) -> Option<fletch::purl::Purl> {
        let base = &self.base;
        if self.is_uplink() || !self.breaker.allows(crate::civil::now_secs()) {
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

    /// Whether to read this answer at all. Every non-200 means "analyze it".
    /// From Uplink it also means "stop asking": a spent quota until the
    /// `retry_after` seconds it named have passed, a refusal or a failing
    /// service for the rest of the run, because every later lookup would hear
    /// the same.
    fn answered(&self, status: reqwest::StatusCode, retry_after: Option<u64>, what: &str) -> bool {
        if status == reqwest::StatusCode::OK {
            return true;
        }
        if !self.is_uplink() {
            return false;
        }
        let (status, tid) = (status.as_u16(), self.tid());
        match status {
            429 => {
                let until = crate::civil::now_secs().saturating_add(
                    retry_after
                        .unwrap_or(BREAKER_COOLDOWN_SECS)
                        .min(QUOTA_HOLD_MAX_SECS),
                );
                if self.breaker.hold(until) {
                    tracing::info!(
                        event = "remote.disabled",
                        reason = "quota",
                        until,
                        %tid,
                        what,
                        "Uplink's quota is spent; analyzing locally until it turns over"
                    );
                    self.quota_spent(until);
                }
            }
            401 | 403 if self.breaker.hold(u64::MAX) => {
                tracing::warn!(
                    event = "remote.disabled",
                    reason = "refused",
                    status,
                    %tid,
                    what,
                    "Uplink refused the lookup; analyzing locally"
                );
            }
            500..=599 if self.breaker.hold(u64::MAX) => {
                tracing::debug!(
                    event = "remote.disabled",
                    reason = "unavailable",
                    status,
                    what,
                    "Uplink is failing; analyzing locally for the rest of the run"
                );
            }
            _ => {}
        }
        false
    }

    /// Remember that the quota is spent until `until`, and say so: once in
    /// this process, and not again in a later run that reads the file.
    fn quota_spent(&self, until: u64) {
        if let Some(path) = &self.quota_file
            && let Err(error) = std::fs::write(path, until.to_string())
        {
            tracing::debug!(path = %path.display(), %error, "cannot remember Uplink's quota hold");
        }
        static SAID: std::sync::Once = std::sync::Once::new();
        let notice = match self.backend {
            Backend::Uplink(Some(_)) => {
                "* Uplink lookup quota exceeded; falling back to offline mode."
            }
            _ => {
                "* Anonymous lookup quota exceeded; falling back to offline mode. For faster scans, sign in with 'atomscan login'."
            }
        };
        SAID.call_once(|| crate::engine::print_above_bar(|| eprintln!("{notice}")));
    }

    /// The policy for this backend's answers. A pending record — bytes held,
    /// never analyzed — has no verdict to stand on.
    fn judge(&self, rec: Record, lookup: Lookup) -> Standing {
        if rec.is_pending() {
            return Standing::Analyze;
        }
        match self.backend {
            Backend::Hopper => standing_of(
                rec,
                local_traits().as_deref(),
                self.max_age.as_secs(),
                crate::civil::now_secs(),
                lookup,
            ),
            Backend::Uplink(_) => {
                service_standing(rec, self.max_age.as_secs(), crate::civil::now_secs())
            }
        }
    }

    /// What hopper's corpus already holds for these downloaded bytes: a verdict
    /// this build may adopt (same analyzer), or [`Standing::Analyze`]. A clean
    /// verdict from another analyzer does not cover the current rules. Any
    /// failure — unreachable, non-200, unparseable, or an answer about bytes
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
    /// An Uplink answer is kept on this machine and given again for
    /// [`ANSWER_TTL_SECS`] instead of asking, unless it may change sooner:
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
                "Uplink answers reused from this machine"
            );
        }
        let Some(http) = self.http().filter(|_| !rest.is_empty()) else {
            return out;
        };
        // Uplink answers a repeated `sha256` as a batch; hopper's lookup
        // reads only the first, so every further digest in a chunk would go
        // unanswered and be fetched and analyzed for nothing.
        let batch = if by == Key::Sha256 && !self.is_uplink() {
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
                    break;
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
                        .name("uplink-lookup".into())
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
        let lookup = http.get(&self.lookup_url).timeout(self.timeout());
        let request = chunk
            .iter()
            .fold(lookup, |req, key| req.query(&[(by.param(), key.as_str())]));
        let started = std::time::Instant::now();
        let Some(resp) = self.send(request, what) else {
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
            return Vec::new();
        }
        let body = match crate::body::blocking(resp, crate::body::LOOKUP_MAX) {
            Ok(body) => body,
            Err(e) => {
                tracing::debug!(what, error = %e, "unreadable lookup answer");
                return Vec::new();
            }
        };
        let Some(answers) = self.answers_in(by, chunk, &body) else {
            tracing::debug!(what, "unreadable lookup answer");
            return Vec::new();
        };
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
    /// `now`. Only an Uplink precheck keeps any.
    fn saved(&self, by: Key, key: &str, now: u64) -> Option<Option<Record>> {
        let saved: Saved = self.answers?.read(&self.answer_key(by, key))?;
        // A stamp from the future is a clock that moved, and is not believed.
        if now
            .checked_sub(saved.at)
            .is_none_or(|age| age > ANSWER_TTL_SECS)
        {
            return None;
        }
        match saved.item {
            None => Some(None),
            Some(item) => serde_json::from_str(item.get()).ok().map(Some),
        }
    }

    /// Keep the answer to `key`, as sent, or that there was none.
    fn save(&self, by: Key, key: &str, item: Option<&serde_json::value::RawValue>) {
        if let Some(store) = self.answers {
            let saved = Saved {
                at: crate::civil::now_secs(),
                item: item.map(serde_json::value::RawValue::to_owned),
            };
            store.write(&self.answer_key(by, key), &saved);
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
        format!("uplink-answer-{}", crate::digest::hex(&digest[..16]))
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

/// Uplink's policy, pure for the same reason as [`standing_of`]: an
/// analyzed verdict is adopted — the service's judgment is what a paid
/// scan asked for — except one past its age, which is analyzed again rather
/// than trusted: a clean analysis older than `max_age_s`, or one that flags
/// the bytes older than [`MAX_FLAG_AGE_DAYS`]. A review and a filter's vouch
/// ([`Verdict::vouches`]) carry no such date. Anything not `analyzed`, or
/// with no level, is analyzed here.
pub(crate) fn service_standing(rec: Record, max_age_s: u64, now: u64) -> Standing {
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
    let stale = if clean {
        // A clean answer must show it is fresh.
        analyzed_at.is_none_or(|at| !crate::civil::fresh_at(at, max_age_s, now))
    } else {
        // A flag ages only by a date it gives.
        analyzed_at.is_some_and(|at| !crate::civil::fresh_at(at, MAX_FLAG_AGE_S, now))
    };
    if stale {
        tracing::debug!(
            fires_at = ?verdict.fires_at,
            analyzed_at = verdict.analyzed_at.as_deref().unwrap_or_default(),
            "Uplink's analysis is past its age; analyzing here instead"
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
/// verdict adopted) or, for package coordinates only, rule 2 (benign and fresh).
fn standing_of(
    rec: Record,
    my_traits: Option<&str>,
    max_age_s: u64,
    now: u64,
    lookup: Lookup,
) -> Standing {
    if same_analyzer(&rec, my_traits) {
        return Standing::Adopt(rec.into());
    }
    // Downloaded bytes need current-analyzer coverage. Returning SkipBenign
    // here would discard the payload report, lose its next-hop references,
    // and make the caller report "analysis unavailable" for a successful fetch.
    if lookup == Lookup::DownloadedBytes {
        return Standing::Analyze;
    }

    // Rule 2: benign, and fresh enough that staleness is bounded. Deliberately
    // NOT adopted: a different analyzer's judgment is not this scan's finding.
    // It can hide nothing — the rule requires a clean record.
    if rec.decision_marker() != Level::Clean
        || rec.lone_sighting()
        || rec
            .assigned_class(Level::Clean)
            .is_some_and(|c| c != crate::model::Classification::Benign)
    {
        return Standing::Analyze;
    }
    let Some(at) = rec.analyzed_at.as_deref().and_then(parse_rfc3339_epoch) else {
        return Standing::Analyze;
    };
    if crate::civil::fresh_at(at, max_age_s, now) {
        Standing::SkipBenign
    } else {
        Standing::Analyze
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
pub(crate) fn parse_rfc3339_epoch(s: &str) -> Option<u64> {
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

    const DAY: u64 = crate::civil::SECS_PER_DAY.unsigned_abs();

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
        let precheck = Precheck::new(
            &format!("http://{}", listener.local_addr().expect("addr")),
            Duration::from_secs(DAY),
        )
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
        let precheck = Precheck::new("http://unused", Duration::from_secs(DAY)).expect("a hopper");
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
        let precheck = Precheck::new("http://unused", Duration::from_secs(DAY)).expect("a hopper");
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
    fn policy_two_rules() {
        let rec = |fires: Level, tv: Option<&str>, at: Option<&str>| Record {
            fires_at: fires,
            analyzed_at: at.map(String::from),
            traits_version: tv.map(String::from),
            reason: None,
            findings: Vec::new(),
            ..Record::default()
        };
        let now = parse_rfc3339_epoch("2026-08-24T00:00:00Z").unwrap();
        let week = 7 * DAY;
        let fresh = Some("2026-08-23T00:00:00Z"); // 1 day old
        let stale = Some("2026-08-01T00:00:00Z"); // 23 days old
        let standing = |r: Record, mine: Option<&str>| {
            standing_of(r, mine, week, now, Lookup::PackageCoordinate)
        };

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

        // Rule 2: benign and fresh skips the work across analyzers, and adopts
        // nothing — there is no finding to carry.
        assert!(matches!(
            standing(rec(Level::Clean, Some("f6eaa"), fresh), Some("b8c1c")),
            Standing::SkipBenign
        ));
        // ...including when the stored row has no traits at all.
        assert!(matches!(
            standing(rec(Level::Clean, None, fresh), Some("b8c1c")),
            Standing::SkipBenign
        ));
        // ...but not stale, and not without a timestamp.
        assert!(matches!(
            standing(rec(Level::Clean, None, stale), Some("b8c1c")),
            Standing::Analyze
        ));
        assert!(matches!(
            standing(rec(Level::Clean, None, None), Some("b8c1c")),
            Standing::Analyze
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
        let now = parse_rfc3339_epoch("2026-08-24T00:00:00Z").unwrap();
        let v = match standing_of(rec, Some("b8c1c"), 7 * DAY, now, Lookup::DownloadedBytes) {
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

    #[test]
    fn downloaded_bytes_require_current_analyzer_even_when_corpus_is_fresh_and_clean() {
        let now = parse_rfc3339_epoch("2026-10-16T00:00:00Z").unwrap();
        let record = |traits: Option<&str>| Record {
            fires_at: Level::Clean,
            analyzed_at: Some("2026-10-15T00:00:00Z".to_string()),
            traits_version: traits.map(String::from),
            reason: None,
            findings: Vec::new(),
            ..Record::default()
        };
        for traits in [Some("older"), Some(""), None] {
            assert!(matches!(
                standing_of(
                    record(traits),
                    Some("local"),
                    30 * DAY,
                    now,
                    Lookup::DownloadedBytes
                ),
                Standing::Analyze
            ));
            assert!(matches!(
                standing_of(
                    record(traits),
                    Some("local"),
                    30 * DAY,
                    now,
                    Lookup::PackageCoordinate
                ),
                Standing::SkipBenign
            ));
        }
        assert!(matches!(
            standing_of(
                record(Some("local")),
                Some("local"),
                30 * DAY,
                now,
                Lookup::DownloadedBytes
            ),
            Standing::Adopt(_)
        ));
    }

    fn uplink() -> Precheck {
        Precheck {
            base: "https://unused.invalid".into(),
            lookup_url: "https://unused.invalid/v1/lookup".into(),
            max_age: Duration::from_secs(30 * DAY),
            breaker: Breaker::default(),
            backend: Backend::Uplink(Some(
                cleave::feed::Token::parse("i13_test_token").expect("a token"),
            )),
            quota_file: None,
            answers: None,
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
        let open = Precheck::uplink(None);
        assert!(open.is_uplink());
        assert_eq!(open.tid(), "anonymous");
        let request = sent(&open);
        assert_eq!(
            request.url().as_str(),
            "https://api.atomdrift.org/v1/lookup?min_schema=3"
        );
        assert!(
            request
                .headers()
                .get(reqwest::header::AUTHORIZATION)
                .is_none()
        );
        assert!(request.headers().get(reqwest::header::COOKIE).is_none());

        let token = cleave::feed::Token::parse("i13_test_token").expect("a token");
        let paid = Precheck::uplink(Some(token));
        let request = sent(&paid);
        assert_eq!(
            request.url().as_str(),
            "https://api.atomdrift.com/v1/lookup?min_schema=3"
        );
        assert_eq!(
            request.headers().get(reqwest::header::AUTHORIZATION),
            Some(&reqwest::header::HeaderValue::from_static(
                "Bearer i13_test_token"
            ))
        );
        assert_ne!(paid.tid(), "anonymous");
    }

    /// Uplink is the judge the scan asked for: an analyzed verdict
    /// stands whatever produced it, but a stale clean one, a flag past three
    /// months, an unanalyzed one, or one with no level is analyzed here.
    #[test]
    fn uplink_adopts_analyzed_verdicts_but_not_stale_clean_ones() {
        let now = parse_rfc3339_epoch("2026-10-22T00:00:00Z").unwrap();
        let month = 30 * DAY;
        let rec = |status: &str, fires: Level, at: &str| Record {
            fires_at: fires,
            analyzed_at: Some(at.to_string()),
            status: serde_json::from_value(status.into()).unwrap(),
            ..Record::default()
        };
        let fresh = "2026-10-21T00:00:00Z";
        let stale = "2026-08-01T00:00:00Z";
        assert!(matches!(
            service_standing(rec("analyzed", Level::At(3), stale), month, now),
            Standing::Adopt(v) if v.fires_at == Level::At(3)
        ));
        // A flag older than three months judged with rules no build ships:
        // the bytes are analyzed here, unless a review labelled them.
        let ancient = "2026-06-28T07:45:36Z";
        assert!(matches!(
            service_standing(rec("analyzed", Level::At(3), ancient), month, now),
            Standing::Analyze
        ));
        let labelled = Record {
            label: Some(ReviewLabel::Bad),
            ..rec("analyzed", Level::At(3), ancient)
        };
        assert!(matches!(
            service_standing(labelled, month, now),
            Standing::Adopt(v) if v.reviewed == Some(ReviewLabel::Bad)
        ));
        // A flag that gives no date has nothing to age by.
        let undated = Record {
            analyzed_at: None,
            ..rec("analyzed", Level::At(3), ancient)
        };
        assert!(matches!(
            service_standing(undated, month, now),
            Standing::Adopt(v) if v.fires_at == Level::At(3)
        ));
        assert!(matches!(
            service_standing(rec("analyzed", Level::Clean, fresh), month, now),
            Standing::Adopt(v) if v.fires_at == Level::Clean
        ));
        // A review and a filter's vouch do not age as a clean analysis does.
        let reviewed = Record {
            label: Some(ReviewLabel::Good),
            engine_version: Some("3.0.0".into()),
            ..rec("analyzed", Level::Clean, stale)
        };
        assert!(matches!(
            service_standing(reviewed, month, now),
            Standing::Adopt(v) if v.reviewed == Some(ReviewLabel::Good)
        ));
        let vouch = Record {
            analyzed_at: None,
            ..rec("analyzed", Level::Clean, stale)
        };
        assert!(matches!(
            service_standing(vouch, month, now),
            Standing::Adopt(v) if v.vouches()
        ));
        let measured = |fires, at| Record {
            engine_version: Some("3.0.0".into()),
            ..rec("analyzed", fires, at)
        };
        for analyze in [
            measured(Level::Clean, stale),
            rec("analyzed", Level::Manual, fresh),
            rec("unanalyzed", Level::At(3), fresh),
            rec("unavailable", Level::Clean, fresh),
            Record {
                fires_at: Level::At(3),
                ..Record::default()
            },
        ] {
            assert!(matches!(
                service_standing(analyze, month, now),
                Standing::Analyze
            ));
        }
    }

    /// An answer is paired by its own digest, which must be one that was asked:
    /// a verdict about other bytes can never stand in for a file.
    #[test]
    fn a_digest_answer_must_name_a_digest_that_was_asked() {
        let precheck = uplink();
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
        let precheck = uplink();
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

    /// A held breaker lets nothing out before its time, one probe after it,
    /// and nothing at all when held for the run.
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

        let breaker = Breaker::default();
        assert!(breaker.hold(u64::MAX));
        assert!(!breaker.allows(t0));
        assert!(!breaker.allows(u64::MAX - 1), "held for the run");
    }

    /// Uplink saying no, or failing, stops the asking for the rest of the
    /// run; an answer that is merely not a verdict does not.
    #[test]
    fn a_refusal_or_a_failure_from_uplink_stops_the_asking() {
        let far = crate::civil::now_secs() + 100 * BREAKER_COOLDOWN_SECS;
        for status in [401, 403, 500, 502, 503, 504] {
            let precheck = uplink();
            let code = reqwest::StatusCode::from_u16(status).unwrap();
            assert!(!precheck.answered(code, None, "test"));
            assert!(
                !precheck.breaker.allows(far),
                "{status} ends the asking for the run"
            );
        }
        for status in [400, 404, 413] {
            let precheck = uplink();
            let code = reqwest::StatusCode::from_u16(status).unwrap();
            assert!(!precheck.answered(code, None, "test"));
            assert!(
                precheck.breaker.allows(crate::civil::now_secs()),
                "{status} is one unanswered batch"
            );
        }
        assert!(uplink().answered(reqwest::StatusCode::OK, None, "test"));

        // Hopper's refusals keep their old meaning: analyze, keep asking.
        let hopper = Precheck::new("http://unused", Duration::from_secs(1)).unwrap();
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
            let precheck = uplink();
            let now = crate::civil::now_secs();
            assert!(!precheck.answered(too_many, retry_after, "test"));
            assert!(!precheck.breaker.allows(now), "{retry_after:?}");
            assert!(!precheck.breaker.allows(now + held), "{retry_after:?}");
            assert!(precheck.breaker.allows(now + free), "{retry_after:?}");
        }
    }

    /// The end of a spent quota outlives the run that spent it, so the next
    /// run does not ask only to be refused; a file that says more than a
    /// quota could, or nothing readable, is not believed.
    #[test]
    fn a_spent_quota_is_remembered_by_the_next_run() {
        let dir = tempfile::tempdir().expect("tmp");
        let quota_file = dir.path().join("uplink-quota-anonymous");
        let fresh = || Precheck {
            quota_file: Some(quota_file.clone()),
            backend: Backend::Uplink(None),
            ..uplink()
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

    /// Uplink is asked about a key once in two hours: its answer, or that it
    /// had none, is kept and given again until then, and never from a clock
    /// that moved back. Answers are kept per service and per kind of key. A
    /// key nothing was kept for is asked, and one that cannot be answered is
    /// left out rather than called unknown.
    #[test]
    fn uplink_answers_are_kept_for_two_hours() {
        let dir = tempfile::tempdir().expect("tempdir");
        let store = Box::leak(Box::new(crate::analysis_cache::AnalysisCache::at(
            dir.path().to_owned(),
        )));
        let precheck = Precheck {
            // Nothing listens on a reserved port of this machine.
            base: "https://127.0.0.1:1".into(),
            lookup_url: "https://127.0.0.1:1/v1/lookup".into(),
            answers: Some(store),
            ..uplink()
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
            lookup_url: "https://api.atomdrift.org/v1/lookup?min_schema=3".into(),
            answers: Some(store),
            ..uplink()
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

    /// An Uplink that cannot be reached costs one failed ask: nothing more
    /// goes out for the rest of the run, and every artifact is analyzed here.
    #[test]
    fn an_unreachable_uplink_is_not_asked_again() {
        let precheck = Precheck {
            // Nothing listens on a reserved port of this machine.
            base: "https://127.0.0.1:1".into(),
            lookup_url: "https://127.0.0.1:1/v1/lookup".into(),
            ..uplink()
        };
        let sha = "a".repeat(64);
        assert!(matches!(precheck.standing(&sha), Standing::Analyze));
        let far = crate::civil::now_secs() + 100 * BREAKER_COOLDOWN_SECS;
        assert!(!precheck.breaker.allows(far), "held for the run");
        assert!(precheck.shas(std::slice::from_ref(&sha)).is_empty());
        assert!(
            precheck
                .purls(&["pkg:npm/left-pad@1.3.0".to_string()])
                .is_empty()
        );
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
}
