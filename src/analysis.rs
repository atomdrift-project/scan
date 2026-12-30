//! One analysis of a file or byte buffer against a loaded model bundle: the
//! pipeline every long-running analysis daemon shares, `atomscan serve`
//! included.
//!
//! [`classify_file`] and [`classify_bytes`] run cleave and then the model, and
//! return the wire [`ScanResult`]. [`ModelResources`] is the loaded bundle,
//! [`RequestPhase`] the per-request stage tracker, and the whale lanes decide
//! which rayon pool an analysis runs on.

use std::fmt::Write as _;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use anyhow::{Context as _, Result};

use crate::engine::{ClassifyRequest, CpuLease, OutputNeeds, ScanResult};
use crate::explain::ShapImportance;
use crate::fetch::FetchPolicy;
use crate::model::Model;
use crate::provenance::RegistryProvenance;

/// One analysis: what to label it, which bundle to run, and the per-request
/// context the caller tracks it with. Build with [`Analysis::new`] and set the
/// rest with struct update syntax.
pub struct Analysis<'a> {
    /// The result's `path`: the upload's name, not a temp file path.
    pub label: &'a str,
    pub resources: &'a ModelResources,
    pub slow_rule_ms: u64,
    pub cancellation: Option<&'a Arc<AtomicBool>>,
    pub phase: Option<&'a RequestPhase>,
    /// Registry facts collected at fetch time (a queue job's provenance or a
    /// caller's registry map), so the scan reasons over them without refetching.
    pub root_registry: Option<&'a RegistryProvenance>,
    /// Fetch provenance when the artifact was acquired from a PURL or URL.
    pub root_fetch: Option<&'a fletch::fetch::FetchRecord>,
    /// Reference-following policy; [`Analysis::new`] takes the bundle's.
    pub follow: FetchPolicy,
    /// Release-drift analysis mode; [`Analysis::new`] takes the bundle's.
    pub drift: crate::DriftMode,
    /// Capture each fetched dependency's standalone report, for callers that
    /// renew results on hopper.
    pub deps_for_upload: bool,
    /// Build the version 8 body a hopper renewal sends.
    pub upload: bool,
    pub cpu_lease: Option<CpuLease>,
    /// Keep the fields a release comparison needs from the raw analysis.
    pub retain_diff: Option<&'a mut Option<cleave::diff::DiffInput>>,
    /// Queue work nobody is waiting on: it takes no big-whale slot, so it is
    /// never refused with [`WhaleSlotBusy`]. A server leaves this unset, and
    /// its router answers a refusal by trying another host. Nothing reroutes
    /// a queue worker's job, so the worker bounds its own concurrency and
    /// sets this.
    pub background: bool,
}

impl std::fmt::Debug for Analysis<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Analysis")
            .field("label", &self.label)
            .field("follow", &self.follow)
            .finish_non_exhaustive()
    }
}

impl<'a> Analysis<'a> {
    #[must_use]
    pub fn new(label: &'a str, resources: &'a ModelResources, slow_rule_ms: u64) -> Self {
        Self {
            label,
            resources,
            slow_rule_ms,
            cancellation: None,
            phase: None,
            root_registry: None,
            root_fetch: None,
            follow: resources.fetch,
            drift: resources.drift,
            deps_for_upload: false,
            upload: false,
            cpu_lease: None,
            retain_diff: None,
            background: false,
        }
    }

    fn mark(&self, phase: &str) {
        if let Some(p) = self.phase {
            p.set(phase);
        }
    }

    pub fn options(&self) -> cleave::AnalysisOptions {
        // Part of cleave's analysis cache key, not only a retention setting:
        // every daemon analysis must set it the same way, or the first one
        // caches under a different key than the rest.
        let mut opts = cleave::AnalysisOptions {
            compact_members: true,
            slow_rule_ms: self.slow_rule_ms,
            cancellation: self.cancellation.cloned(),
            phase: self.phase.map(RequestPhase::tracker).cloned(),
            ..Default::default()
        };
        crate::engine::add_zip_passwords(&mut opts, self.resources.zip_passwords.as_slice());
        opts
    }
}

/// The context an analysis failure is wrapped in, ahead of the artifact's
/// label. The label is caller-chosen text (an upload's filename, a package
/// name), so whoever classifies the failure skips this layer.
pub(crate) const ANALYSIS_CONTEXT: &str = "cleave analysis of ";

/// Analyze the file at `path`. Runs on a blocking thread.
///
/// An upload is staged to disk and analyzed from there, so it takes the same
/// whale lane its size would take in memory.
pub fn classify_file(path: &Path, analysis: Analysis<'_>) -> Result<ScanResult> {
    let report = analyze_file(path, &analysis)?;
    classify_analyzed_file(path, report, analysis)
}

/// Run the normal file analysis without classifying the resulting report.
///
/// # Errors
/// When the file cannot be read or analyzed.
pub fn analyze_file(path: &Path, analysis: &Analysis<'_>) -> Result<cleave::AnalysisReport> {
    analysis.mark("cleave:init");
    let len = std::fs::metadata(path)
        .with_context(|| format!("{ANALYSIS_CONTEXT}{}", analysis.label))?
        .len();
    on_lane(len, analysis, |opts| cleave::analyze_file(path, opts))
}

/// Classify a report produced by [analyze_file] for the same input.
///
/// # Errors
/// When model inference fails or the analysis is cancelled.
pub fn classify_analyzed_file(
    path: &Path,
    report: cleave::AnalysisReport,
    analysis: Analysis<'_>,
) -> Result<ScanResult> {
    finish(report, analysis, Some(path), None)
}

/// Analyze `data` in memory. cleave adopts the refcounted buffer, so a
/// downloaded sample is never copied.
pub fn classify_bytes(data: bytes::Bytes, analysis: Analysis<'_>) -> Result<ScanResult> {
    analysis.mark("cleave:init");
    let label = analysis.label;
    let retained = data.clone();
    let report = on_lane(data.len() as u64, &analysis, move |opts| {
        cleave::analyze_bytes_shared(data, label, opts)
    })?;
    finish(report, analysis, None, Some(retained))
}

/// Run one cleave analysis of an artifact `len` bytes long on the lane its size
/// calls for.
///
/// A whale analyzes on its own bounded pool so its members never fill the
/// global pool's deques and starve the small analyses that arrive while it
/// runs (see [`whale_lane_for`]); on that pool it is exempt from cleave's
/// shared-pool throttles (`AnalysisOptions::dedicated_pool`). `install` blocks
/// this thread until the analysis returns, exactly as an inline call would.
fn on_lane(
    len: u64,
    analysis: &Analysis<'_>,
    analyze: impl FnOnce(&cleave::AnalysisOptions) -> Result<cleave::AnalysisReport> + Send,
) -> Result<cleave::AnalysisReport> {
    let mut opts = analysis.options();
    analysis.mark("whale:lane");
    let lane = whale_lane_for(len, analysis.background)?;
    let pool = lane
        .as_ref()
        .and_then(|lane| lane.pool.as_ref().map(|(_, pool)| pool))
        .or_else(|| background_pool(len, analysis.background));
    opts.dedicated_pool = pool.is_some();
    analysis.mark("cleave:analyze");
    let run = move || analyze(&opts);
    match pool {
        Some(pool) => pool.install(run),
        None => run(),
    }
    .with_context(|| format!("{ANALYSIS_CONTEXT}{}", analysis.label))
}

/// Queue workers run many jobs on blocking threads. A multi-GiB scan
/// can spend minutes running serially behind those jobs. Give such inputs
/// a bounded pool of their own, shared across the process. Never take a
/// server slot or refuse queue work when the pool is busy.
fn background_pool(bytes: u64, background: bool) -> Option<&'static rayon::ThreadPool> {
    if !background || bytes < 1 << 30 {
        return None;
    }
    let cfg = whale_config();
    if cfg.physical < 32 || rayon::current_num_threads() < 16 {
        return None;
    }
    static POOL: OnceLock<Option<rayon::ThreadPool>> = OnceLock::new();
    POOL.get_or_init(|| {
        rayon::ThreadPoolBuilder::new()
            .num_threads(cfg.threads)
            .stack_size(crate::RAYON_STACK_MB * 1024 * 1024)
            .thread_name(|i| format!("rayon-large-{i}"))
            .start_handler(|_| {
                crate::thread_dump::register_self();
                crate::thread_priority::demote_current_thread();
            })
            .build()
            .map_err(|e| tracing::warn!(error = %e, "large queue jobs will share the global pool"))
            .ok()
    })
    .as_ref()
}

/// Shared tail: honor a late cancellation, then classify and build the result.
fn finish(
    report: cleave::AnalysisReport,
    analysis: Analysis<'_>,
    path: Option<&Path>,
    bytes: Option<bytes::Bytes>,
) -> Result<ScanResult> {
    // A timeout that fired while cleave ran: skip featurization and inference
    // for a result nobody is waiting for.
    if analysis
        .cancellation
        .is_some_and(|c| c.load(Ordering::Relaxed))
    {
        anyhow::bail!("analysis cancelled");
    }
    analysis.mark("classify:report");
    if let Some(retained) = analysis.retain_diff {
        *retained = Some(cleave::diff::DiffInput::from_report(&report));
    }
    let r = analysis.resources;
    let cr = crate::engine::classify_report(
        report,
        ClassifyRequest {
            shap: r.shap.as_ref(),
            cancellation: analysis.cancellation,
            interpret: r.interpret.as_ref(),
            fetch: analysis.follow,
            zip_passwords: r.zip_passwords.as_slice(),
            // The JSON envelope only: no renders, fetch log, or manifest.
            needs: OutputNeeds {
                deps_for_upload: analysis.deps_for_upload,
                upload: analysis.upload,
                ..OutputNeeds::default()
            },
            root_registry: analysis.root_registry,
            root_fetch: analysis.root_fetch,
            drift: analysis.drift,
            phase: analysis.phase.map(RequestPhase::tracker),
            cpu_lease: analysis.cpu_lease,
            root_bytes: bytes,
            ..ClassifyRequest::new(
                analysis.label,
                path.unwrap_or_else(|| Path::new("")),
                &r.model,
            )
        },
    )?;
    if let Some(p) = analysis.phase {
        for (part, spent) in cr.phase.parts() {
            p.add_part(part, spent);
        }
    }
    Ok(cr.into_scan_result(analysis.label.to_string(), &r.model, true))
}

#[derive(Debug)]
/// A request's phase marker plus the timeline it leaves behind.
///
/// Wraps the [`cleave::PhaseTracker`] that streamed progress and the
/// watchdog read, and records when each phase began so the completion log can say
/// where a request's wall time went (`phases="purl:fetch=812 cleave:init=1930 …"`,
/// milliseconds per phase, repeats summed). That is what turns a latency
/// percentile into an attribution: fetch-bound, registry-bound or
/// analysis-bound, per request, without a profiler attached.
///
/// A phase can also be broken into parts ([`RequestPhase::add_part`]):
/// `classify:report` lists where its time went inside the report pipeline.
#[derive(Clone)]
pub struct RequestPhase(Arc<RequestPhaseInner>);

#[derive(Debug)]
struct RequestPhaseInner {
    tracker: cleave::PhaseTracker,
    started: Instant,
    /// `(phase, offset from `started`)` in the order the phases were entered.
    marks: Mutex<Vec<(String, Duration)>>,
    /// `(index into marks, part, time spent)`: what a phase's time went to.
    parts: Mutex<Vec<(usize, &'static str, Duration)>>,
}

/// More marks than this and the request is looping, not progressing; keep the
/// head so the timeline still shows how it started.
const PHASE_MARKS_MAX: usize = 64;

impl RequestPhase {
    pub fn with_label(label: impl Into<String>) -> Self {
        Self(Arc::new(RequestPhaseInner {
            tracker: cleave::PhaseTracker::with_label(label),
            started: Instant::now(),
            marks: Mutex::new(Vec::new()),
            parts: Mutex::new(Vec::new()),
        }))
    }

    /// Enter `phase`: updates the shared tracker and stamps the timeline.
    pub fn set(&self, phase: &str) {
        self.0.tracker.set(phase);
        let at = self.0.started.elapsed();
        let mut marks = self
            .0
            .marks
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if marks.len() < PHASE_MARKS_MAX && marks.last().is_none_or(|(last, _)| last != phase) {
            marks.push((phase.to_owned(), at));
        }
    }

    /// The current phase name, as the tracker reports it.
    #[must_use]
    pub fn current(&self) -> String {
        self.0.tracker.get()
    }

    /// The underlying tracker, for cleave's own phase reporting.
    #[must_use]
    pub fn tracker(&self) -> &cleave::PhaseTracker {
        &self.0.tracker
    }

    /// Attribute `spent` of the phase entered last to `part`, which the
    /// timeline lists right after that phase. Parts are named in code, so the
    /// set of names stays fixed. Ignored before any phase is entered.
    pub fn add_part(&self, part: &'static str, spent: Duration) {
        let Some(phase) = self
            .0
            .marks
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .len()
            .checked_sub(1)
        else {
            return;
        };
        let mut parts = self
            .0
            .parts
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if parts.len() < PHASE_MARKS_MAX {
            parts.push((phase, part, spent));
        }
    }

    /// Milliseconds spent in each phase, first-entered order. Time before
    /// the first mark is `pre`, so the phases sum to the request's elapsed
    /// time. A phase with parts is followed by them and by `other`, the rest
    /// of its time, so its parts sum to it exactly.
    #[must_use]
    pub fn timeline(&self) -> Timeline {
        let now = self.0.started.elapsed();
        let marks = self
            .0
            .marks
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let parts = self
            .0
            .parts
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let pre = marks
            .first()
            .map(|&(_, first)| ("pre", first))
            .filter(|(_, first)| !first.is_zero());
        let ends = marks.iter().skip(1).map(|&(_, at)| at).chain([now]);
        let phases = marks
            .iter()
            .zip(ends)
            .map(|((name, at), end)| (name.as_str(), end.saturating_sub(*at)));
        // At most PHASE_MARKS_MAX + 1 names: a linear scan beats hashing.
        let mut spent: Vec<(&str, u64)> = Vec::new();
        for (name, dur) in pre.into_iter().chain(phases) {
            match spent.iter_mut().find(|(n, _)| *n == name) {
                Some((_, ms)) => *ms += crate::duration_ms(dur),
                None => spent.push((name, crate::duration_ms(dur))),
            }
        }
        let mut line = Vec::with_capacity(spent.len() + parts.len() + 1);
        for (name, ms) in spent {
            line.push((name.to_owned(), ms));
            // Summed as durations and floored once, so the parts never
            // exceed the phase they divide.
            let mut split: Vec<(&str, Duration)> = Vec::new();
            for &(_, part, dur) in parts
                .iter()
                .filter(|(i, _, _)| marks.get(*i).is_some_and(|(n, _)| n == name))
            {
                match split.iter_mut().find(|(n, _)| *n == part) {
                    Some((_, d)) => *d += dur,
                    None => split.push((part, dur)),
                }
            }
            if split.is_empty() {
                continue;
            }
            let mut rest = ms;
            for (part, dur) in split {
                let part_ms = crate::duration_ms(dur);
                rest = rest.saturating_sub(part_ms);
                line.push((part.to_owned(), part_ms));
            }
            line.push(("other".to_owned(), rest));
        }
        drop(parts);
        drop(marks);
        Timeline(line)
    }
}

/// Where a request's wall time went: milliseconds per phase, in the order
/// [`RequestPhase::timeline`] lists them. Displays as `name=ms name=ms …`, the
/// completion log's `phases` field.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Timeline(Vec<(String, u64)>);

impl Timeline {
    /// Each phase (and part) with its milliseconds.
    pub fn phases(&self) -> impl Iterator<Item = (&str, u64)> {
        self.0.iter().map(|(name, ms)| (name.as_str(), *ms))
    }
}

impl std::fmt::Display for Timeline {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        for (i, (name, ms)) in self.0.iter().enumerate() {
            if i > 0 {
                f.write_char(' ')?;
            }
            write!(f, "{name}={ms}")?;
        }
        Ok(())
    }
}

#[derive(Debug)]
/// The loaded model bundle an analysis runs against: thresholds, the ML
/// ensemble, and the optional LLM and fetch policies attached to it.
///
/// A daemon holds one behind an `Arc` and swaps it on reload.
pub struct ModelResources {
    pub model: Model,
    pub shap: Option<ShapImportance>,
    /// LLM interpretation config (`--llm`); `None` disables the pass.
    pub interpret: Option<crate::interpret::InterpretConfig>,
    /// External-reference fetch policy; default (empty) disables fetching.
    pub fetch: crate::fetch::FetchPolicy,
    /// Additional passwords to try for encrypted archives.
    pub zip_passwords: crate::ArchivePasswords,
    /// Release-drift analysis mode (`--drift`).
    pub drift: crate::DriftMode,
}

/// Files shorter than this say nothing: an empty `__init__.py`, a newline, a
/// two-byte `{}`. Countless unrelated files share each such digest, so no
/// hash reputation (bloom filters, intel feeds, OpenHash) can speak for one,
/// and a directory walk passes them over. Named on the command line, one is
/// still analyzed, by its rules alone.
pub(crate) const MIN_MEANINGFUL_BYTES: u64 = 8;

/// Payloads at or below this many bytes count as small, for
/// `whale_lane_for` and for the daemons' admission lanes alike.
pub const SMALL_JOB_MAX_BYTES: u64 = 1024 * 1024;

/// Threads for one whale's private pool on a host with this many physical
/// cores: a quarter of them, never fewer than two (one thread cannot pipeline
/// a member window against its own producer) and never more than sixteen.
/// 4 cores → 2, 64 → 16, 128 → 16. Several whales in flight each get their
/// own; the global pool keeps every core for everything else.
#[must_use]
fn whale_pool_threads(physical_cores: usize) -> usize {
    (physical_cores / 4).clamp(2, 16)
}

/// Threads for a small payload's private pool on a host with this many
/// physical cores: an eighth of them, 2–8. 4 cores → 2, 64 → 8, 128 → 8. A
/// package under the small cap has few members, so a wider pool mostly idles,
/// and eight threads give a lower p50 than sixteen.
#[must_use]
fn small_pool_threads(physical_cores: usize) -> usize {
    (physical_cores / 8).clamp(2, 8)
}

/// How many *big* whales analyze at once on a host with this many physical
/// cores; the rest wait their turn. An eighth of the cores, at least one: 4 cores → 1,
/// 64 → 8, 128 → 16. With [`whale_pool_threads`] that bounds whale threads at
/// about two per physical core, oversubscribed enough to keep every core busy
/// while a whale is in a serial phase, not so much that the global pool's
/// small work loses its cores.
#[must_use]
fn whale_slots(physical_cores: usize) -> usize {
    (physical_cores / 8).max(1)
}

/// Payloads above this many bytes are *big* whales, the ones that take a
/// slot from [`whale_slots`]. Between [`SMALL_JOB_MAX_BYTES`] and this a
/// payload still gets a private pool, but never waits: a 2 MiB package
/// finishes in seconds, and making it queue behind a 250 MiB one is the
/// starvation this whole arrangement exists to prevent.
const BIG_JOB_MIN_BYTES: u64 = 8 * 1024 * 1024;

/// Analyses admitted and not yet finished, process-wide — what a new lane
/// shares the cores with. Counted only through [`ActiveRequest`], so a count
/// cannot leak past the analysis it stands for.
static ACTIVE_REQUESTS: AtomicUsize = AtomicUsize::new(0);

/// One admitted analysis, counted in the share of cores `whale_lane_for`
/// hands each lane for as long as it is held. A daemon takes one per request
/// it admits; a one-shot scan takes none and always gets the global pool.
#[derive(Debug)]
#[must_use = "the analysis is counted only while this is held"]
pub struct ActiveRequest(());

impl ActiveRequest {
    /// Count an analysis in until the returned value is dropped.
    pub fn begin() -> Self {
        ACTIVE_REQUESTS.fetch_add(1, Ordering::AcqRel);
        Self(())
    }
}

impl Drop for ActiveRequest {
    fn drop(&mut self) {
        ACTIVE_REQUESTS.fetch_sub(1, Ordering::AcqRel);
    }
}

/// Threads a private lane of tier minimum `floor` gets when `active`
/// requests (this one included) are in flight on a host with `physical`
/// cores: an even share of the cores, never below the tier's floor and never
/// above the cores. Alone (`active <= 1`) the answer is `None`: the global
/// pool, every thread of it.
///
/// The tier floors (8 for small, 16 for whales) suit a full box, where 8
/// threads beat 16 for small payloads on p50. On a quiet box a fixed width
/// leaves most cores idle and the global pool finishes sooner. The share
/// covers both ends: 64 physical cores / 8 in flight = 8 (the small floor),
/// / 4 = 16, / 2 = 32, alone = everything.
#[must_use]
fn lane_threads(floor: usize, usable: usize, active: usize) -> Option<usize> {
    if active <= 1 {
        return None;
    }
    Some(usable.div_ceil(active).clamp(floor, usable.max(floor)))
}

struct WhaleConfig {
    /// Threads per whale pool.
    threads: usize,
    /// Threads per small payload's pool.
    small_threads: usize,
    /// Physical cores, for wide-host background pool thresholds.
    physical: usize,
    /// Usable CPU threads, the numerator of the per-request share.
    usable_threads: usize,
    /// Big whales in flight at once.
    slots: usize,
}

static WHALE_CONFIG: OnceLock<WhaleConfig> = OnceLock::new();

fn whale_config() -> &'static WhaleConfig {
    WHALE_CONFIG.get_or_init(|| {
        let physical = cleave::memory_tracker::physical_cpu_count()
            .or_else(|| {
                std::thread::available_parallelism()
                    .ok()
                    .map(|n| n.get() / 2)
            })
            .unwrap_or(4);
        let usable_threads = rayon::current_num_threads().max(physical);
        let config = WhaleConfig {
            threads: whale_pool_threads(physical),
            small_threads: small_pool_threads(physical),
            physical,
            usable_threads,
            slots: whale_slots(physical),
        };
        tracing::info!(
            threads_per_whale = config.threads,
            threads_per_small = config.small_threads,
            usable_threads = config.usable_threads,
            big_whale_slots = config.slots,
            "analysis lanes ready: every payload runs on a private rayon pool sized to it"
        );
        config
    })
}

/// Big whales in flight.
static WHALE_SLOTS_IN_USE: AtomicUsize = AtomicUsize::new(0);

/// One of [`whale_slots`], released on drop.
#[derive(Debug)]
struct WhaleSlot;

/// Every big-whale slot is taken. Surfaced as 429 so the router places the
/// analysis on a host with a free slot instead of queueing it here.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WhaleSlotBusy {
    slots: usize,
}

impl std::fmt::Display for WhaleSlotBusy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "whale lane at capacity ({0}/{0} big analyses in flight)",
            self.slots
        )
    }
}

impl std::error::Error for WhaleSlotBusy {}

impl WhaleSlot {
    /// Take a slot now or refuse. This never waits: a request that reaches
    /// here is already streaming, so a queue is invisible to the router and
    /// the request sits behind whatever holds the slot for that whale's
    /// whole run, which on a small host can outlast the request's budget
    /// while other hosts have room. A refusal ends the stream in
    /// milliseconds and the router tries the next host.
    fn try_acquire(slots: usize) -> Result<Self, WhaleSlotBusy> {
        WHALE_SLOTS_IN_USE
            .try_update(Ordering::AcqRel, Ordering::Acquire, |in_use| {
                (in_use < slots).then_some(in_use + 1)
            })
            .map(|_| Self)
            .map_err(|_full| WhaleSlotBusy { slots })
    }

    /// Slots in use right now, for a host's stats endpoint.
    fn in_use() -> usize {
        WHALE_SLOTS_IN_USE.load(Ordering::Acquire)
    }
}

impl Drop for WhaleSlot {
    fn drop(&mut self) {
        WHALE_SLOTS_IN_USE.fetch_sub(1, Ordering::AcqRel);
    }
}

/// A whale's private rayon pool for the life of one analysis: the bulkhead
/// that keeps a 40 MB package from stalling every 300-byte one that arrives
/// while it runs, and every 2 MB one from stalling behind it.
///
/// Every server analysis runs on a tokio blocking thread, so each inner
/// `par_iter` it issues — string extraction in stng, a member-window flush in
/// cleave — is *injected* into a rayon pool from outside, and rayon workers
/// take injected work only once their own deques are empty. While a whale's
/// thousands of member tasks sit in those deques they never are, so a
/// package that analyzes in a fraction of a second alone can wait many
/// seconds in `Registry::in_worker_cold` for a global-pool thread.
///
/// A single pool *shared* by all whales would only move that starvation into
/// the whale pool, where several large wheels hold a mid-sized package and
/// each other far past their solo times. So each whale gets
/// its own pool ([`whale_pool_threads`] wide, dropped when the analysis
/// returns); nothing shares an injector with a whale. Big ones
/// (over `BIG_JOB_MIN_BYTES`) also take one of [`whale_slots`]; a burst of them is
/// refused past that count ([`WhaleSlotBusy`]) so a router spreads it over
/// other hosts instead of oversubscribing this one; the threads are cheap, the
/// cores are the budget.
/// Maximum idle private rayon pools retained for reuse across requests.
/// Reusing pools avoids per-request OS thread spawn/teardown and keeps
/// cleave's thread-local regex, YARA, and tree-sitter caches warm without
/// retaining excess per-thread scratch memory across many widths.
const MAX_WARM_LANE_POOLS: usize = 4;

static WARM_LANE_POOLS: std::sync::Mutex<Vec<(usize, rayon::ThreadPool)>> =
    std::sync::Mutex::new(Vec::new());

fn take_warm_lane_pool(threads: usize) -> Option<rayon::ThreadPool> {
    let mut pools = WARM_LANE_POOLS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let pos = pools.iter().rposition(|(n, _)| *n == threads)?;
    Some(pools.swap_remove(pos).1)
}

fn return_warm_lane_pool(threads: usize, pool: rayon::ThreadPool) {
    let mut pools = WARM_LANE_POOLS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if pools.len() >= MAX_WARM_LANE_POOLS {
        // Evict the oldest parked pool so the retained set tracks current
        // concurrency widths.
        let evicted = pools.remove(0);
        pools.push((threads, pool));
        drop(pools);
        drop(evicted);
        return;
    }
    pools.push((threads, pool));
}

#[derive(Debug)]
struct WhaleLane {
    /// The private pool and its width, or `None` for the global one.
    pool: Option<(usize, rayon::ThreadPool)>,
    /// Held for the lane's life when the payload is a big whale.
    _slot: Option<WhaleSlot>,
}

impl Drop for WhaleLane {
    fn drop(&mut self) {
        if let Some((threads, pool)) = self.pool.take() {
            return_warm_lane_pool(threads, pool);
        }
    }
}

impl WhaleLane {
    /// The global pool, holding a big whale's `slot`.
    fn global(slot: WhaleSlot) -> Self {
        Self {
            pool: None,
            _slot: Some(slot),
        }
    }
}

/// Big-whale slots in use and available, for a host's stats endpoint: a
/// router reads them to keep a big payload off a host that would refuse it.
#[must_use]
pub fn whale_slot_usage() -> (usize, usize) {
    (WhaleSlot::in_use(), whale_config().slots)
}

/// The lane a payload of `bytes` analyzes on: a private pool sized to it —
/// [`small_pool_threads`] wide at or below the small cap, [`whale_pool_threads`]
/// above it — or the global pool when the request is alone on the box, where
/// it is the widest lane there is, or when a private pool fails to build. A
/// big payload holds a slot on either unless it is `background` work; `None`
/// is the global pool without one.
///
/// Built per analysis and dropped after it: parking idle pools for reuse
/// (warm thread-local caches) gains nothing measurable on latency or
/// throughput, so the simpler form stays.
///
/// Small payloads get private pools too: on the global pool they compete for
/// cleave's bounded inner-parallel owner slots and many analyze serially
/// under load; on a pool of their own each is parallel and exempt
/// (`dedicated_pool`).
///
/// A big whale with every slot taken is refused ([`WhaleSlotBusy`]) rather
/// than queued; the handler turns that into a retry-later response.
///
/// `background` queue work takes no slot and so is never refused. A refusal
/// only helps a caller with another host to try; a queue worker has none, and
/// reported each one as a failed job (2026-12-03: 581 of 1,419 jobs on one
/// worker in fifteen minutes, every payload downloaded and then discarded).
/// It would also hold one of the few slots for a whole slow run, turning
/// interactive whales away. The worker's own gates bound what it runs.
/// Very large archives (>= 32 MiB) routinely outlive any short/medium requests
/// that happened to be active when they entered `whale_lane_for`. Give them a
/// wider floor so they do not stay stranded on a narrow lane once the box goes
/// quiet, while keeping 8–32 MiB packages on fair lanes so they do not
/// oversubscribe concurrent medium requests.
const WIDE_WHALE_MIN_BYTES: u64 = 32 * 1024 * 1024;

fn whale_lane_for(bytes: u64, background: bool) -> Result<Option<WhaleLane>, WhaleSlotBusy> {
    let cfg = whale_config();
    let floor = if bytes <= SMALL_JOB_MAX_BYTES {
        cfg.small_threads
    } else if bytes >= WIDE_WHALE_MIN_BYTES && !background {
        (cfg.physical / cfg.slots).max(cfg.threads)
    } else {
        cfg.threads
    };
    // A big payload holds a slot on whichever lane it takes, the global pool
    // included: otherwise a whale alone on the box would run beside the full
    // count of slotted ones.
    let slot = if bytes > BIG_JOB_MIN_BYTES && !background {
        Some(WhaleSlot::try_acquire(cfg.slots)?)
    } else {
        None
    };
    // Alone on the box, the global pool is the widest lane there is.
    let Some(threads) = lane_threads(
        floor,
        cfg.usable_threads,
        ACTIVE_REQUESTS.load(Ordering::Acquire),
    ) else {
        return Ok(slot.map(WhaleLane::global));
    };
    if let Some(pool) = take_warm_lane_pool(threads) {
        return Ok(Some(WhaleLane {
            pool: Some((threads, pool)),
            _slot: slot,
        }));
    }
    match rayon::ThreadPoolBuilder::new()
        .num_threads(threads)
        .stack_size(crate::RAYON_STACK_MB * 1024 * 1024)
        .thread_name(move |i| format!("rayon-lane{threads}-{i}"))
        .build()
    {
        Ok(pool) => Ok(Some(WhaleLane {
            pool: Some((threads, pool)),
            _slot: slot,
        })),
        Err(e) => {
            tracing::warn!(error = %e, bytes, "failed to build a private analysis pool; this payload shares the global pool");
            Ok(slot.map(WhaleLane::global))
        }
    }
}

#[cfg(test)]
mod request_phase_tests {
    /// Each phase is listed once, in first-entered order, with re-entries
    /// summed into it.
    #[test]
    fn timeline_lists_each_phase_once_in_entry_order() {
        let phase = super::RequestPhase::with_label("t");
        for name in ["fetch", "analyze", "fetch", "classify"] {
            phase.set(name);
        }
        let timeline = phase.timeline().to_string();
        let names: Vec<&str> = timeline
            .split(' ')
            .filter_map(|field| field.split_once('=').map(|(name, _)| name))
            .filter(|&name| name != "pre")
            .collect();
        assert_eq!(names, ["fetch", "analyze", "classify"], "{timeline}");
    }

    /// A phase's parts follow it, and with `other` they sum to it exactly:
    /// the breakdown of `classify:report` reconciles with its total.
    #[test]
    fn parts_follow_their_phase_and_reconcile() {
        use std::time::Duration;
        let phase = super::RequestPhase::with_label("t");
        phase.add_part("ignored", Duration::from_secs(1));
        phase.set("cleave:analyze");
        phase.set("classify:report");
        std::thread::sleep(Duration::from_millis(30));
        phase.add_part("fetch+graft", Duration::from_micros(10_900));
        phase.add_part("interpret", Duration::from_micros(4_600));
        phase.add_part("fetch+graft", Duration::from_micros(100));
        let timeline = phase.timeline();
        let names: Vec<&str> = timeline
            .phases()
            .map(|(name, _)| name)
            .filter(|&name| name != "pre")
            .collect();
        assert_eq!(
            names,
            [
                "cleave:analyze",
                "classify:report",
                "fetch+graft",
                "interpret",
                "other"
            ],
            "{timeline}"
        );
        let ms = |want: &str| {
            timeline
                .phases()
                .find_map(|(name, ms)| (name == want).then_some(ms))
                .unwrap_or_default()
        };
        assert!(ms("classify:report") >= 30, "{timeline}");
        assert_eq!(ms("fetch+graft"), 11, "repeats are summed: {timeline}");
        assert_eq!(ms("interpret"), 4, "{timeline}");
        assert_eq!(
            ms("fetch+graft") + ms("interpret") + ms("other"),
            ms("classify:report"),
            "{timeline}"
        );
        assert!(
            timeline.to_string().contains(" classify:report="),
            "{timeline}"
        );
    }
}

#[cfg(test)]
mod whale_pool_tests {
    #[test]
    fn only_large_queue_jobs_share_the_extra_pool() {
        let gib = 1 << 30;
        assert!(super::background_pool(gib, false).is_none());
        assert!(super::background_pool(gib - 1, true).is_none());
        let pool = super::background_pool(gib, true);
        if super::whale_config().physical < 32 || rayon::current_num_threads() < 16 {
            assert!(pool.is_none());
        } else {
            let pool = pool.expect("large queue pool");
            assert_eq!(pool.current_num_threads(), super::whale_config().threads);
            assert!(std::ptr::eq(
                pool,
                super::background_pool(2 * gib, true).expect("same pool")
            ));
        }
    }

    /// Per-whale pools scale with the host: a quarter of the cores, floor
    /// two, ceiling sixteen — the global pool keeps every core regardless.
    #[test]
    fn whale_pool_threads_scale_from_laptop_to_workstation() {
        assert_eq!(super::whale_pool_threads(1), 2);
        assert_eq!(super::whale_pool_threads(4), 2);
        assert_eq!(super::whale_pool_threads(8), 2);
        assert_eq!(super::whale_pool_threads(16), 4);
        assert_eq!(super::whale_pool_threads(64), 16);
        assert_eq!(super::whale_pool_threads(128), 16);
        assert_eq!(super::whale_pool_threads(256), 16);
    }

    /// Small-payload pools: an eighth of the cores, 2–8.
    #[test]
    fn small_pool_threads_scale_with_cores() {
        assert_eq!(super::small_pool_threads(1), 2);
        assert_eq!(super::small_pool_threads(4), 2);
        assert_eq!(super::small_pool_threads(16), 2);
        assert_eq!(super::small_pool_threads(32), 4);
        assert_eq!(super::small_pool_threads(64), 8);
        assert_eq!(super::small_pool_threads(256), 8);
    }

    /// Lane width follows the load: alone means the global pool, otherwise an
    /// even share of the cores floored at the tier width.
    #[test]
    fn lane_threads_share_cores_by_load() {
        assert_eq!(super::lane_threads(8, 64, 0), None);
        assert_eq!(super::lane_threads(8, 64, 1), None);
        assert_eq!(super::lane_threads(8, 64, 2), Some(32));
        assert_eq!(super::lane_threads(8, 64, 4), Some(16));
        assert_eq!(super::lane_threads(8, 64, 8), Some(8));
        assert_eq!(
            super::lane_threads(8, 64, 16),
            Some(8),
            "never below the floor"
        );
        assert_eq!(super::lane_threads(16, 64, 8), Some(16), "whale floor");
        assert_eq!(super::lane_threads(2, 4, 2), Some(2));
        assert_eq!(
            super::lane_threads(16, 4, 2),
            Some(16),
            "floor above the cores stays the floor"
        );
    }

    /// Big-whale slots: an eighth of the cores, at least one, so slots × threads stays
    /// near two whale threads per core.
    #[test]
    fn whale_slots_scale_with_cores() {
        assert_eq!(super::whale_slots(1), 1);
        assert_eq!(super::whale_slots(4), 1);
        assert_eq!(super::whale_slots(8), 1);
        assert_eq!(super::whale_slots(16), 2);
        assert_eq!(super::whale_slots(64), 8);
        assert_eq!(super::whale_slots(128), 16);
        assert_eq!(super::whale_slots(256), 32);
        for cores in [4, 16, 64, 128] {
            assert!(
                super::whale_slots(cores) * super::whale_pool_threads(cores) <= 2 * cores.max(4)
            );
        }
    }

    /// A full slot table refuses instead of waiting, and a dropped slot is
    /// available again. Queue work is admitted past a full table, slotless.
    #[test]
    fn whale_slot_refuses_when_full_and_frees_on_drop() {
        let held = super::WhaleSlot::try_acquire(1).expect("first slot");
        assert_eq!(super::WhaleSlot::in_use(), 1);
        assert_eq!(
            super::WhaleSlot::try_acquire(1).err(),
            Some(super::WhaleSlotBusy { slots: 1 }),
            "a full table refuses at once"
        );
        drop(held);
        assert_eq!(super::WhaleSlot::in_use(), 0);
        let again = super::WhaleSlot::try_acquire(1);
        assert!(again.is_ok(), "the slot is free again after drop");
        drop(again);
        assert_eq!(super::WhaleSlot::in_use(), 0);

        // Here rather than in a test of its own: the slot table is one
        // process-wide counter, and a second test holding slots would race
        // the exact counts above.
        let slots = super::whale_config().slots;
        let big = super::BIG_JOB_MIN_BYTES + 1;
        let held: Vec<_> = (0..slots)
            .map(|_| super::WhaleSlot::try_acquire(slots).expect("a free slot"))
            .collect();
        assert_eq!(
            super::whale_lane_for(big, false).err(),
            Some(super::WhaleSlotBusy { slots }),
            "a served whale is refused by a full table"
        );
        let lane = super::whale_lane_for(big, true).expect("queue work is never refused");
        assert!(
            lane.is_none_or(|lane| lane._slot.is_none()),
            "queue work holds no slot"
        );
        assert_eq!(super::WhaleSlot::in_use(), slots);
        drop(held);
        assert_eq!(super::WhaleSlot::in_use(), 0);
    }
}
