//! Scanning and classification: the CLI scan drivers ([`run`], [`run_paths`],
//! `run_bytes`), the pipeline every front end classifies through
//! (`classify_report`), and the result and JSON envelope it produces.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use anyhow::Result;

use crate::OutputFormat;
use crate::bloom_repo::Lookup;
use crate::model::{Classification, Thresholds};

pub use crate::explain::Reason;
pub use crate::lookup::Hit;

mod envelope;
#[cfg(feature = "local-gui-canary")]
mod gui_canary;
mod hopper;
mod juror;
mod llm;
mod llm_input;
mod pipeline;
mod progress;
mod render_cards;
mod render_context;
mod replay;
mod retention;
mod run;
mod score_memo;
mod stall;
mod turns;
mod v8;
pub use v8::FprPolicy;
mod verdict;

pub use self::envelope::{
    DepResult, EmbeddedFile, HopperRoute, MemberEvals, ScanResult, StoredReport, TopFinding,
};
pub use self::llm_input::{LLM_INPUT_FORMAT, LLM_INPUT_MAX_BYTES, LlmInput, LlmInputError};
pub use self::pipeline::PendingLlm;
pub(crate) use self::run::{
    Fetched, FetchedKind, analysis_options, report_remote, run_bytes, run_with,
};
pub use self::run::{run, run_paths};
pub use self::v8::Stamp as UploadStamp;
#[cfg(test)]
pub(crate) use self::v8::fixture_result;
pub use self::v8::{Juror, OpinionError, Scanner, UploadDoc};
pub(crate) use self::verdict::trait_floor;
pub use self::verdict::{
    FloorArm, FloorDecision, level_confidence, level_confidence_for, synthesized_level,
};

pub(crate) use self::hopper::{artifact_filename, collect_leaf_artifacts};
#[doc(hidden)]
pub use self::hopper::{
    collect_upload_artifacts, collect_upload_artifacts_with_source_url, registry_backfill,
    registry_fallback_artifact, upload_collector,
};
pub(crate) use self::pipeline::{
    ClassifiedReport, ClassifyRequest, FollowedReference, OutputNeeds, classify_report,
    follow_and_grade,
};
#[doc(hidden)]
pub use self::pipeline::{CpuLease, apply_pending_interpretation};
pub use self::progress::LogWriter;
/// Only the `--tui` browser (unix) shows the fetch note outside a bar.
#[cfg(unix)]
pub(crate) use self::progress::external_fetch_note;
pub(crate) use self::progress::{
    PROGRESS_TICK, Progress, SPINNER, bar_active, external_fetch_finished, external_fetch_started,
    format_eta, print_above_bar,
};
pub(crate) use self::render_cards::LocalBytes;
pub(crate) use self::render_context::{interpret_user_message, split_annotation};
pub(crate) use self::run::{
    DetectionCounts, bloom_gate, detection_counts, detection_counts_from, emit_result,
    git_object_store, scan_bytes, scan_file, wants_terminal_card,
};

/// Terminal display policy for scan verdicts and severe static findings.
///
/// This affects human-readable output only. JSON output still emits every
/// scanned file so downstream consumers receive a complete event stream.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DisplayFilter {
    /// Show hostile verdicts or static findings.
    pub hostile: bool,
    /// Show suspicious verdicts or static findings.
    pub suspicious: bool,
    /// Show benign files.
    pub benign: bool,
}

impl DisplayFilter {
    /// Include only hostile and suspicious files.
    #[must_use]
    pub(crate) const fn alerts_only() -> Self {
        Self {
            hostile: true,
            suspicious: true,
            benign: false,
        }
    }

    /// Include every classification.
    #[must_use]
    pub const fn all() -> Self {
        Self {
            hostile: true,
            suspicious: true,
            benign: true,
        }
    }

    /// Returns true if the filter includes the given classification.
    #[must_use]
    pub fn shows(&self, c: Classification) -> bool {
        match c {
            Classification::Hostile => self.hostile,
            Classification::Suspicious => self.suspicious,
            Classification::Benign => self.benign,
        }
    }
}

impl Default for DisplayFilter {
    fn default() -> Self {
        Self::alerts_only()
    }
}

/// Immutable configuration for file-system and process scans.
///
/// Use [`ScanConfig::new`] so threshold invariants are validated before work
/// begins. After construction the value is read-only and can be shared freely.
#[derive(Debug)]
pub struct ScanConfig {
    model_dir: PathBuf,
    format: OutputFormat,
    thresholds: Option<Thresholds>,
    filter: DisplayFilter,
    slow_rule_ms: u64,
    extra: bool,
    level: Option<u16>,
    lookup_policy: Option<crate::model::FprSelection>,
    interpret: Option<crate::interpret::InterpretConfig>,
    fetch: crate::fetch::FetchPolicy,
    hopper: Option<String>,
    /// `SCAN_NO_UPLOAD`, read once: hopper is consulted but never written.
    no_upload: bool,
    zip_passwords: crate::ArchivePasswords,
    mode: crate::Mode,
    bloom: Option<Arc<Lookup>>,
    sidecars: bool,
    members: Members,
    /// `--tui`: show the scan in the results browser; see [`Self::with_tui`].
    tui: bool,
}

/// Which archive members a full result names.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Members {
    /// The ones an upload keeps: those that carry a verdict worth filing.
    #[default]
    Kept,
    /// Every member, kept or not (`--all-members`), for a coverage reader.
    /// An upload never names them.
    All,
}

pub(crate) fn add_zip_passwords(options: &mut cleave::AnalysisOptions, passwords: &[String]) {
    for password in passwords {
        if !options
            .zip_passwords
            .iter()
            .any(|existing| existing == password)
        {
            options.zip_passwords.push(password.clone());
        }
    }
}

impl ScanConfig {
    /// Every setting, written out, for a key that must change whenever a
    /// result or its rendering could. Destructured so that a setting added
    /// later cannot be left out. The text holds archive passwords: hash it,
    /// never store or log it.
    pub(crate) fn fingerprint(&self) -> String {
        let Self {
            model_dir,
            format,
            thresholds,
            filter,
            slow_rule_ms,
            extra,
            level,
            lookup_policy,
            interpret,
            fetch,
            hopper,
            no_upload,
            zip_passwords,
            mode,
            bloom,
            sidecars,
            members,
            // Where results are shown, never what they are: the browser shows
            // the same cards, so a replay kept by either run serves both.
            tui: _,
        } = self;
        format!(
            "{model_dir:?}|{format:?}|{thresholds:?}|{filter:?}|{slow_rule_ms}|{extra}|{level:?}|{lookup_policy:?}|\
             {interpret:?}|{fetch:?}|{hopper:?}|{no_upload}|{:?}|{mode:?}|{}|{sidecars}|{members:?}",
            zip_passwords.as_slice(),
            bloom.is_some(),
        )
    }

    /// Create a scan configuration that shows alerts only, with the default
    /// slow-rule warning and no extra diagnostics; the `with_*` methods
    /// change the rest.
    ///
    /// `thresholds` may be `None` to use the thresholds the model's severity
    /// level selects, or `Some(t)` to override them with explicit values.
    ///
    /// # Example
    /// ```
    /// use scan::{Classification, OutputFormat, ScanConfig};
    ///
    /// let config = ScanConfig::new("/path/to/models", OutputFormat::Terminal, None)?;
    ///
    /// assert_eq!(config.format(), OutputFormat::Terminal);
    /// assert!(config.filter().shows(Classification::Hostile));
    /// # Ok::<(), anyhow::Error>(())
    /// ```
    pub fn new(
        model_dir: impl Into<PathBuf>,
        format: OutputFormat,
        thresholds: Option<Thresholds>,
    ) -> Result<Self> {
        if let Some(ref t) = thresholds {
            t.validate()
                .map_err(|error| anyhow::anyhow!("invalid thresholds: {error}"))?;
        }
        Ok(Self {
            model_dir: model_dir.into(),
            format,
            thresholds,
            filter: DisplayFilter::alerts_only(),
            slow_rule_ms: crate::cli::DEFAULT_SLOW_RULE_MS,
            extra: false,
            level: None,
            lookup_policy: None,
            interpret: None,
            fetch: crate::fetch::FetchPolicy::default(),
            hopper: None,
            no_upload: crate::env::flag(crate::env::SCAN_NO_UPLOAD),
            zip_passwords: crate::ArchivePasswords::default(),
            // Bloom short-circuiting is opt-in via `with_bloom`; an unconfigured
            // config runs a full scan (slow mode), so server/fs paths are unaffected.
            mode: crate::Mode::Slow,
            bloom: None,
            sidecars: false,
            members: Members::Kept,
            tui: false,
        })
    }

    /// Which classifications terminal output shows (`--show`).
    #[must_use]
    pub const fn with_filter(mut self, filter: DisplayFilter) -> Self {
        self.filter = filter;
        self
    }

    /// Warn about any single cleave rule slower than `ms`. Advisory logging
    /// only; it does not cancel analysis.
    #[must_use]
    pub const fn with_slow_rule_ms(mut self, ms: u64) -> Self {
        self.slow_rule_ms = ms;
        self
    }

    /// Print extra per-file diagnostics (`--extra`).
    #[must_use]
    pub const fn with_extra(mut self, extra: bool) -> Self {
        self.extra = extra;
        self
    }

    /// Upload (renew) each scan result on the hopper instance at `url` by POSTing
    /// its envelope to `/v1/work/result`. `None` (default) disables uploading. Used by
    /// `scan path --hopper`; failures are reported as errors but never affect the
    /// scan's outcome.
    #[must_use]
    pub fn with_hopper(mut self, url: Option<String>) -> Self {
        self.hopper = url;
        self
    }

    /// Give every archive member a line in `--format json-full` output, not
    /// only the ones an upload keeps (`--all-members`). An upload is the same
    /// with or without it.
    ///
    /// # Errors
    /// The format is not `json-full`.
    pub fn with_all_members(mut self, all: bool) -> Result<Self> {
        if all && self.format != OutputFormat::JsonFull {
            anyhow::bail!("--all-members needs --format json-full");
        }
        self.members = if all { Members::All } else { Members::Kept };
        Ok(self)
    }

    /// Which archive members `--format json-full` output names.
    #[must_use]
    pub const fn members(&self) -> Members {
        self.members
    }

    /// Add passwords to try when cleave encounters encrypted archives.
    /// Cleave's built-in common sample passwords remain enabled.
    #[must_use]
    pub fn with_zip_passwords(mut self, passwords: impl Into<crate::ArchivePasswords>) -> Self {
        self.zip_passwords = passwords.into();
        self
    }

    /// Additional archive passwords supplied by the caller.
    #[must_use]
    pub(crate) fn zip_passwords(&self) -> &[String] {
        self.zip_passwords.as_slice()
    }

    /// Hopper base URL for corpus lookups and optional result renewal.
    #[must_use]
    pub(crate) fn hopper(&self) -> Option<&str> {
        self.hopper.as_deref()
    }

    /// The hopper results are renewed on: [`Self::hopper`], unless
    /// `SCAN_NO_UPLOAD` makes this a read-only scan that still consults hopper
    /// but never prepares upload work.
    pub(crate) fn upload_hopper(&self) -> Option<&str> {
        self.hopper().filter(|_| !self.no_upload)
    }

    /// What each result must be classified with to be written in this
    /// format and renewed on hopper.
    pub(crate) fn output_needs(&self) -> OutputNeeds {
        let format = self.format;
        OutputNeeds {
            llm_view: format == OutputFormat::Interpret,
            // The live fetch log renders only on the interactive terminal;
            // the machine formats stay clean (the edges ride along in the JSON
            // `fetched` array regardless).
            fetch_progress: format == OutputFormat::Terminal,
            render_context: !format.is_json(),
            deps_for_upload: self.upload_hopper().is_some(),
            // The full JSON format is the upload body, written to stdout.
            upload: self.upload_hopper().is_some() || format == OutputFormat::JsonFull,
            members: self.members,
        }
    }

    /// Whether results keep cleave's report: JSON output reads its findings,
    /// and a hopper renewal sends them; the terminal never reads it.
    pub(crate) fn keeps_report(&self) -> bool {
        self.format.is_json() || self.upload_hopper().is_some()
    }

    /// Set the external-reference fetch policy: which kinds of reference
    /// (registry packages, bare URLs) discovered in analyzed files to fetch,
    /// re-analyze, and graft into the report. The default [`FetchPolicy`](crate::fetch::FetchPolicy)
    /// selects nothing and disables fetching.
    #[must_use]
    pub const fn with_fetch(mut self, policy: crate::fetch::FetchPolicy) -> Self {
        self.fetch = policy;
        self
    }

    /// The external-reference fetch policy (off by default).
    #[must_use]
    pub(crate) const fn fetch_policy(&self) -> crate::fetch::FetchPolicy {
        self.fetch
    }

    /// Attach the severity level that produced the resolved thresholds.
    ///
    /// `None` indicates manual thresholds (no level applies); `Some(n)` is the
    /// 0..=25000 level that was used to pick `thresholds` from the model's
    /// `severity_levels[]` table. It moves the hostile/suspicious cutoffs only:
    /// the envelope's `ml.lvl` is each file's own fired level, independent of it.
    #[must_use]
    pub const fn with_level(mut self, level: Option<u16>) -> Self {
        self.level = level;
        self.lookup_policy = match level {
            Some(fpr) => Some(crate::model::FprSelection::Exact(fpr)),
            None => None,
        };
        self
    }

    /// Preserve the user's unresolved selector for reusing a stored verdict.
    /// Its bundle can differ from the one used for local analysis.
    #[must_use]
    pub fn with_lookup_fpr(mut self, exact: Option<u16>, preset: Option<u8>) -> Self {
        self.lookup_policy = exact
            .map(crate::model::FprSelection::Exact)
            .or_else(|| preset.map(crate::model::FprSelection::Preset));
        self
    }

    pub(crate) fn response_fpr(&self, model: &crate::model::Model) -> Option<u16> {
        self.lookup_policy
            .zip(model.fpr_policy())
            .map(|(selection, policy)| selection.resolve(Some(policy.default_fpr)))
    }

    fn lookup_fpr(&self, verdict: &crate::corpus_precheck::Verdict) -> u16 {
        self.lookup_policy
            .unwrap_or(crate::model::FprSelection::Preset(5))
            .resolve(verdict.default_fpr)
    }

    /// Attach an LLM interpretation config (`--llm`). `None` disables the
    /// pass; callers like `validate` always leave it unset.
    #[must_use]
    pub fn with_interpret(mut self, interpret: Option<crate::interpret::InterpretConfig>) -> Self {
        self.interpret = interpret;
        self
    }

    /// LLM interpretation config, or `None` when `--llm` was not set.
    #[must_use]
    pub fn interpret(&self) -> Option<&crate::interpret::InterpretConfig> {
        self.interpret.as_ref()
    }

    /// Directory containing `model.json` and `feature_spec.json`.
    #[must_use]
    pub fn model_dir(&self) -> &Path {
        &self.model_dir
    }

    /// Output format for emitted results.
    #[must_use]
    pub const fn format(&self) -> OutputFormat {
        self.format
    }

    /// Explicit threshold overrides, if any. `None` means use model defaults.
    #[must_use]
    pub const fn thresholds(&self) -> Option<Thresholds> {
        self.thresholds
    }

    /// Filter controlling terminal verdicts and severe static findings.
    #[must_use]
    pub const fn filter(&self) -> DisplayFilter {
        self.filter
    }

    /// Warn when a single rule exceeds this duration in milliseconds.
    #[must_use]
    pub const fn slow_rule_ms(&self) -> u64 {
        self.slow_rule_ms
    }

    /// Whether to show extra debug info (raw probability, SHAP values) in terminal output.
    #[must_use]
    pub const fn extra(&self) -> bool {
        self.extra
    }

    /// Severity level (0..=25000) used to pick thresholds, or `None` when manual
    /// thresholds were supplied via `--suspicious-threshold` / `--hostile-threshold`.
    #[must_use]
    pub const fn level(&self) -> Option<u16> {
        self.level
    }

    /// Enable bloom-filter short-circuiting: `mode` selects how aggressively the
    /// local known-good/known-bad filters are consulted, and `lookup` carries the
    /// loaded filters. Unset, a config stays in [`crate::Mode::Slow`] (full scan).
    #[must_use]
    pub fn with_bloom(mut self, mode: crate::Mode, lookup: Arc<Lookup>) -> Self {
        self.mode = mode;
        self.bloom = Some(lookup);
        self
    }

    /// Treat a collector's capture record (`<file>.forage.json` beside
    /// `<file>`) found by a directory walk as bookkeeping (`--enable-sidecar`):
    /// still analyzed, but shown only when it raises something and filed on
    /// hopper only when hostile. Off, such a record is an ordinary file.
    #[must_use]
    pub const fn with_sidecars(mut self, enabled: bool) -> Self {
        self.sidecars = enabled;
        self
    }

    /// Whether capture records are treated as bookkeeping; see
    /// [`Self::with_sidecars`].
    #[must_use]
    pub const fn sidecars(&self) -> bool {
        self.sidecars
    }

    /// Whether OpenHash's answer may stand in for analyzing a file here. Never
    /// for the full result, which only an analysis, or a kept one, can give:
    /// OpenHash is then asked for its second opinion alone.
    pub(crate) fn takes_remote_answers(&self) -> bool {
        crate::remote::asking() && self.format() != crate::OutputFormat::JsonFull
    }

    /// Show a multi-file terminal scan in the interactive results browser
    /// (`--tui`) instead of the streaming output. The caller has already
    /// checked that the browser can open here.
    #[must_use]
    pub const fn with_tui(mut self, on: bool) -> Self {
        self.tui = on;
        self
    }

    /// Whether the results browser was asked for; see [`Self::with_tui`].
    #[must_use]
    pub const fn tui(&self) -> bool {
        self.tui
    }

    /// The scan execution mode (defaults to [`crate::Mode::Slow`]).
    #[must_use]
    pub const fn mode(&self) -> crate::Mode {
        self.mode
    }

    /// The loaded bloom filters, or `None` in slow mode / when none are synced.
    #[must_use]
    pub(crate) fn bloom(&self) -> Option<&Lookup> {
        self.bloom.as_deref()
    }
}

/// Dependency warnings, independent of the model's file grades. Coverage
/// gaps — references that could not be fetched or analyzed — are not counted:
/// they stay on the fetch records for machine output, but say nothing about
/// whether the file is safe, so the terminal does not report them.
#[derive(Debug, Clone, Copy, Default, serde::Serialize)]
pub struct DependencyAttention {
    /// Unverified provider candidates with suspicious or hostile static findings.
    pub flagged_candidates: u32,
}

impl DependencyAttention {
    pub(crate) fn add(&mut self, other: Self) {
        self.flagged_candidates = self
            .flagged_candidates
            .saturating_add(other.flagged_candidates);
    }
}

/// Aggregate counters for a completed scan.
#[derive(Debug, Clone, Default, serde::Serialize)]
pub struct ScanSummary {
    /// Total number of files analyzed.
    pub total_files: u32,
    /// Number of hostile files.
    pub hostile: u32,
    /// Number of suspicious files.
    pub suspicious: u32,
    /// Number of files a review ruled dual-use: legitimate, but capable of
    /// misuse. Counted apart from the suspicious ones no person ruled on.
    pub dual_use: u32,
    /// Number of benign files.
    pub benign: u32,
    /// Number of files that could not be analyzed.
    pub errors: u32,
    /// Analyzed inputs with suspicious/hostile static findings, irrespective of grade.
    pub static_flags: u32,
    /// Dependency coverage and candidate findings, separate from file verdicts.
    pub dependency_attention: DependencyAttention,
    /// Wall-clock duration of the scan in milliseconds.
    pub duration_ms: u64,
}

/// Finding counts by criticality level from cleave.
#[derive(Debug, Clone, Default, serde::Serialize, PartialEq)]
pub struct FindingCounts {
    /// Hostile-criticality findings.
    pub hostile: u32,
    /// Suspicious-criticality findings.
    pub suspicious: u32,
    /// Notable-criticality findings.
    pub notable: u32,
    /// Baseline-criticality findings.
    pub baseline: u32,
}

/// Warm cleave's process-global YARA engine once on a dedicated non-rayon
/// thread before any rayon worker can reach it.
///
/// Cold YARA initialization computes `rules_source_tag` using `rayon::par_iter`
/// while holding a `OnceLock`. If the first caller to win that `OnceLock` is a
/// rayon worker, peer workers park on the `OnceLock` and the winner can
/// work-steal a task waiting on those peers, deadlocking the global rayon pool.
/// Once initialized, subsequent calls take only `Once`'s atomic fast path.
pub(crate) fn ensure_yara_engine_warmed(enable_third_party: bool) {
    static WITH_THIRD_PARTY: std::sync::Once = std::sync::Once::new();
    static BUILTIN_ONLY: std::sync::Once = std::sync::Once::new();
    let once = if enable_third_party {
        &WITH_THIRD_PARTY
    } else {
        &BUILTIN_ONLY
    };
    once.call_once(|| cleave::prefetch_yara_engine(enable_third_party));
}

/// Warm cleave's YARA engine and capability mapper from a non-rayon thread,
/// so the first analysis cannot race a rayon worker into the one-time init.
/// Every scan entry point calls this before its first analysis.
///
/// It never asks cleave for its regex prewarm. That compiles every pattern in
/// cleave's warm memo, the union of everything any scan sharing the cache has
/// ever compiled (tens of thousands of programs), when a scan only needs the
/// few its file types reach, compiled lazily on first use. The prewarm costs a
/// one-shot scan gigabytes of peak RSS and tens of seconds of CPU, and gives a
/// long-lived server no first-request or throughput gain, only more peak RSS.
pub fn prefetch_cleave_resources() {
    match crate::traits_repo::load_mapper() {
        Ok(mapper) => {
            ensure_yara_engine_warmed(true);
            mapper.warm_indexes();
            // Both are built, so nothing reads the rule text again.
            cleave::release_rule_sources();
        }
        Err(error) => {
            tracing::warn!(error = format!("{error:#}"), "failed to load traits");
            ensure_yara_engine_warmed(true);
        }
    }
}

/// The most named files a scan may have and still warm lazily (see
/// [`prefetch_cleave_resources_for`]). Past a handful, enough workers meet
/// the same file types at once that building each index once up front wins.
const FEW_FILES: usize = 4;

/// Whether a scan of `paths` is of a few named files.
pub(crate) fn few_files(paths: &[std::path::PathBuf]) -> bool {
    paths.len() <= FEW_FILES && paths.iter().all(|path| path.is_file())
}

/// [`prefetch_cleave_resources`] for a scan of `paths`. A scan of a few
/// named files leaves cleave's fan-out indexes to their first use: such a
/// scan meets one or two file types, and an index over just their traits
/// builds faster than the one over every trait that a fan-out's workers
/// share. Anything else (a directory, a large batch) builds the shared ones.
pub fn prefetch_cleave_resources_for(paths: &[std::path::PathBuf]) {
    if few_files(paths) {
        prefetch_cleave_resources_for_few_files();
    } else {
        prefetch_cleave_resources();
    }
}

/// [`prefetch_cleave_resources`] for a small batch or library caller: loads
/// the capability mapper (quietly auto-updating on failure when enabled) and
/// YARA, warming only the few-file indexes.
pub(crate) fn prefetch_cleave_resources_for_few_files() {
    match crate::traits_repo::load_mapper() {
        Ok(mapper) => {
            ensure_yara_engine_warmed(true);
            mapper.warm_indexes_for_few_files();
            cleave::release_rule_sources();
        }
        Err(error) => {
            tracing::warn!(error = format!("{error:#}"), "failed to load traits");
            ensure_yara_engine_warmed(true);
        }
    }
}

/// The current time as an RFC 3339 string in UTC (`2026-10-01T13:02:22Z`).
pub(crate) fn now_rfc3339() -> String {
    crate::civil::rfc3339(crate::civil::now_secs())
}

/// The analysis time a version 8 body is stamped with: `at`, or now when a
/// result carries none, since hopper requires one.
pub(crate) fn analyzed_at(at: &str) -> std::borrow::Cow<'_, str> {
    if at.is_empty() {
        std::borrow::Cow::Owned(now_rfc3339())
    } else {
        std::borrow::Cow::Borrowed(at)
    }
}

/// This scan build, stamped into every `ml` envelope (`eng`) so a stored result
/// records which engine produced it. Distinct from `version` (the ML model) and
/// `raw.tv` (the traits-repo commit); together they pin the build behind a report.
pub(crate) const ENGINE_VERSION: &str = env!("CARGO_PKG_VERSION");

/// The criticality a [`cleave::Criticality::rank`] encodes, or `None` for a
/// byte no rank produces. Decoded through `rank` itself, so the two cannot
/// disagree; `Exception` shares rank 0 with `Filtered` and reads back as it.
pub(crate) fn crit_from_rank(rank: u8) -> Option<cleave::Criticality> {
    use cleave::Criticality;
    [
        Criticality::Filtered,
        Criticality::Component,
        Criticality::Baseline,
        Criticality::Notable,
        Criticality::Suspicious,
        Criticality::Hostile,
    ]
    .into_iter()
    .find(|crit| crit.rank() == rank)
}

/// A compact finding's criticality. The compact form stores
/// [`cleave::Criticality::rank`]; a byte outside that range — a corrupt stored
/// report — carries no signal, so it reads as `Filtered`, never as a verdict.
fn compact_crit(finding: &cleave::types::CompactTrait) -> cleave::Criticality {
    crit_from_rank(finding.criticality).unwrap_or(cleave::Criticality::Filtered)
}

/// The `count` strongest of `findings` at `floor` or above: gravest first,
/// report order breaking ties, one per base rule id (keeping the strongest of
/// a rule's siblings). Every "top findings" list a result shows is chosen
/// here, so a card, a member's `--show` filter and a stored verdict agree.
pub(crate) fn ranked_findings<'a>(
    findings: impl IntoIterator<Item = &'a cleave::types::CompactTrait>,
    floor: cleave::Criticality,
    count: usize,
) -> Vec<&'a cleave::types::CompactTrait> {
    let mut relevant: Vec<_> = findings
        .into_iter()
        .filter(|f| compact_crit(f) >= floor)
        .collect();
    relevant.sort_by_key(|f| std::cmp::Reverse(compact_crit(f)));
    let mut seen = std::collections::HashSet::new();
    relevant.retain(|f| seen.insert(crate::features::trait_path(&f.id)));
    relevant.truncate(count);
    relevant
}

use cleave::types::ARCHIVE_DELIMITER;

/// The innermost layer of a report path: a member's path inside its own
/// container (`root.zip!!member.tgz!!inner/file` gives `inner/file`), or, for
/// an anonymous leaf of the artifact itself, the leaf's own step
/// (`/tmp/drop.elf##elf@0xb0a0` gives `##elf@0xb0a0`), never the local path the
/// artifact was read from. A path with no layers is returned whole.
fn archive_leaf(path: &str) -> &str {
    match path.rsplit_once(ARCHIVE_DELIMITER) {
        Some((_, leaf)) => leaf,
        None => path
            .find(cleave::types::ENCODING_DELIMITER)
            .and_then(|at| path.get(at..))
            .unwrap_or(path),
    }
}

/// Whether `path` lies inside the archive at `container`, at any depth.
fn is_inside(path: &str, container: &str) -> bool {
    path.strip_prefix(container)
        .is_some_and(|rest| rest.starts_with(ARCHIVE_DELIMITER))
}

/// Render a saved report through the live presentation functions without models.
pub fn render_saved_report(
    loaded: &cleave::report_input::LoadedReport,
    format: crate::OutputFormat,
) -> anyhow::Result<String> {
    use cleave::output::{TinyOpts, format_context};
    match format {
        crate::OutputFormat::Terminal => Ok(format_context(&loaded.report, &TinyOpts::terminal())),
        crate::OutputFormat::Tiny => Ok(crate::interpret::payload::render(&loaded.report)),
        crate::OutputFormat::Interpret => render_context::render_saved_interpret(loaded),
        crate::OutputFormat::Json | crate::OutputFormat::JsonFull => {
            anyhow::bail!("render supports --format terminal, tiny, or interpret")
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `--tui` reaches the scan through the config; off unless asked for.
    #[test]
    fn scan_config_carries_tui() {
        let config = ScanConfig::new("/tmp/models", OutputFormat::Terminal, None).expect("config");
        assert!(!config.tui());
        assert!(config.with_tui(true).tui());
    }

    /// A member is named by its path inside its container; an anonymous leaf
    /// of the artifact itself by its own step, never the local path the
    /// artifact was read from.
    #[test]
    fn archive_leaf_never_names_the_local_path() {
        assert_eq!(archive_leaf("/tmp/a.zip!!b.tgz!!c/d.js"), "c/d.js");
        assert_eq!(
            archive_leaf("/tmp/a.zip!!x.elf##elf@0xb0a0"),
            "x.elf##elf@0xb0a0"
        );
        assert_eq!(
            archive_leaf("/Users/me/drop.elf##elf@0xb0a0"),
            "##elf@0xb0a0"
        );
        assert_eq!(archive_leaf("drop.elf"), "drop.elf");
    }

    /// Every rank cleave can write reads back as the criticality that wrote it,
    /// and a byte outside the ladder is no criticality at all — least of all
    /// `Hostile`, which a fall-through arm used to make it.
    #[test]
    fn ranks_round_trip_and_out_of_range_is_none() {
        use cleave::Criticality;
        for crit in [
            Criticality::Filtered,
            Criticality::Component,
            Criticality::Baseline,
            Criticality::Notable,
            Criticality::Suspicious,
            Criticality::Hostile,
        ] {
            assert_eq!(crit_from_rank(crit.rank()), Some(crit));
        }
        assert_eq!(
            crit_from_rank(Criticality::Exception.rank()),
            Some(Criticality::Filtered)
        );
        assert_eq!(crit_from_rank(6), None);
        assert_eq!(crit_from_rank(u8::MAX), None);
    }

    /// A full member listing is the full JSON format's alone.
    #[test]
    fn all_members_needs_the_full_json_format() {
        let config = |format| ScanConfig::new("/tmp/models", format, None).unwrap();
        assert!(config(OutputFormat::Json).with_all_members(true).is_err());
        assert!(
            config(OutputFormat::JsonFull)
                .with_all_members(true)
                .is_ok()
        );
        assert!(
            config(OutputFormat::Terminal)
                .with_all_members(false)
                .is_ok()
        );
    }

    #[test]
    fn scan_config_rejects_invalid_thresholds() {
        let result = ScanConfig::new(
            "/tmp/models",
            OutputFormat::Terminal,
            Some(Thresholds {
                suspicious: 0.99,
                hostile: 0.50,
            }),
        );

        assert!(result.is_err());
    }

    #[test]
    fn scan_config_level_defaults_to_none() {
        let config =
            ScanConfig::new("/tmp/models", OutputFormat::Terminal, None).expect("valid config");
        assert!(config.level().is_none());
    }

    #[test]
    fn adopted_verdict_resolves_selection_against_its_own_policy() {
        let config = ScanConfig::new("/tmp/models", OutputFormat::Terminal, None)
            .unwrap()
            .with_level(Some(70))
            .with_lookup_fpr(None, None);
        let record: crate::hopper::Record =
            serde_json::from_str(r#"{"fires_at":2500,"cutoff":3000}"#).unwrap();
        let verdict = crate::corpus_precheck::Verdict::from(record);
        assert_ne!(
            config.fingerprint(),
            ScanConfig::new("/tmp/models", OutputFormat::Terminal, None)
                .unwrap()
                .with_level(Some(70))
                .fingerprint(),
            "an unresolved selection cannot share a rendered replay with an exact pin"
        );
        assert_eq!(config.lookup_fpr(&verdict), 3000);
        assert_eq!(
            crate::remote::adopted_class(&verdict, Some(3000)),
            Some(crate::model::Classification::Hostile)
        );
        let config = config.with_lookup_fpr(None, Some(4));
        assert_eq!(config.lookup_fpr(&verdict), 1500);
        assert_eq!(
            crate::remote::adopted_class(&verdict, Some(1500)),
            Some(crate::model::Classification::Suspicious)
        );
        assert_eq!(
            config.with_lookup_fpr(Some(0), None).lookup_fpr(&verdict),
            0
        );
    }

    #[test]
    fn scan_config_with_level_persists() {
        let config = ScanConfig::new("/tmp/models", OutputFormat::Terminal, None)
            .expect("valid config")
            .with_level(Some(7));
        assert_eq!(config.level(), Some(7));
    }

    #[test]
    fn archive_passwords_extend_defaults_without_duplicates() {
        let mut options = cleave::AnalysisOptions::default();
        let default_password = options.zip_passwords[0].clone();

        add_zip_passwords(
            &mut options,
            &[default_password.clone(), "private".into(), "private".into()],
        );

        assert_eq!(
            options
                .zip_passwords
                .iter()
                .filter(|password| *password == &default_password)
                .count(),
            1
        );
        assert_eq!(
            options
                .zip_passwords
                .iter()
                .filter(|password| password.as_str() == "private")
                .count(),
            1
        );
    }
}
