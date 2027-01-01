//! The classification pipeline: one analyzed report in, one verdict out.
//!
//! `classify_report` runs its stages in order, each reading what the last
//! left: `prepare` (finalize, fetch and graft references, compact), `score`
//! (the model on the root and every member) beside `grade_dependencies`,
//! `interpret` (the LLM's second opinion, in [`super::llm`]), the OpenHash juror
//! ([`super::juror`]), `render`, and `store` (what the result and its upload
//! keep). [`PhaseTimings`] times each.

use std::borrow::Cow;
use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use anyhow::{Result, bail};
use cleave::types::{CompactFile, CompactReport, CompactTrait, Facts};
use cleave::{AnalysisReport, Criticality, FileAnalysis};
use fletch::fetch::FetchRecord;

use super::render_cards::{CardHead, CardProvenance, dependency_cards, terminal_card};
use super::render_context::{
    Fetched, ReportIndex, interpret_user_message, render_dependency_context,
};
use super::retention::{apply_report_retention, fixture_subtree, kept_members, own_nodes, parents};
use super::score_memo::{ScoreTable, Stored};
use super::v8::{Inputs as UploadInputs, Listed, OwnReading, UploadDoc};
use super::verdict::{
    apply_trait_floor, decision_outranks, graver, worst_member, worst_member_floor,
    worst_member_model,
};
use super::{
    ARCHIVE_DELIMITER, DepResult, EmbeddedFile, FindingCounts, FloorDecision, HopperRoute,
    MemberEvals, Members, Reason, ScanResult, StoredReport, TopFinding, archive_leaf, compact_crit,
    now_rfc3339, ranked_findings,
};
use crate::drift::{EX_SOFTWARE, Inline, Standing};
use crate::explain::ShapImportance;
use crate::features::{ParsedReport, RawNeeds};
use crate::interpret::Interpretation;
use crate::model::{Classification, Decision, Level, Model, RouteScore, SkippedRoute};

use super::juror::{Jury, jury};
pub use super::llm::{CpuLease, PendingLlm, apply_pending_interpretation};
use super::llm::{ScanDecisions, blend_upload, interpret};

/// What `classify_report` needs besides the report itself. Build one with
/// [`ClassifyRequest::new`] and override the optional context with struct
/// update syntax.
pub(crate) struct ClassifyRequest<'a> {
    /// Display label; becomes the result's path.
    pub label: &'a str,
    /// The artifact on disk, for reference discovery when root_bytes is absent.
    pub root_path: &'a std::path::Path,
    /// Original in-memory artifact, retained through reference discovery.
    pub root_bytes: Option<bytes::Bytes>,
    #[cfg(feature = "local-gui-canary")]
    pub gui_canary: bool,
    pub model: &'a Model,
    pub response_fpr: Option<u16>,
    pub drift_traits: ::drift::Traits,
    pub shap: Option<&'a ShapImportance>,
    pub cancellation: Option<&'a Arc<AtomicBool>>,
    /// Render the terminal card rather than the plain payload view.
    pub terminal_card: bool,
    pub interpret: Option<&'a crate::interpret::InterpretConfig>,
    pub fetch: crate::fetch::FetchPolicy,
    pub drift: crate::DriftMode,
    pub zip_passwords: &'a [String],
    pub needs: OutputNeeds,
    /// The root artifact's own registry metadata (one-shot `pkg:`/`url` path,
    /// or provenance a collector supplied). Grafted as a child `registry`
    /// node and correlated with the artifact, as `fetch::orchestrate` does
    /// for each fetched dependency.
    pub root_registry: Option<&'a crate::provenance::RegistryProvenance>,
    /// How a one-shot `pkg:`/`url` root was acquired. Local scans have none.
    pub root_fetch: Option<&'a FetchRecord>,
    /// Bloom flag (🚩 known-bad / 🏴 conflicted) for the terminal header.
    pub bloom_mark: Option<crate::output::BloomMark>,
    /// Stage tracker for the in-flight census (streamed progress, the watchdog), so
    /// dependency fetch and analysis are not misattributed to featurization.
    pub phase: Option<&'a cleave::PhaseTracker>,
    /// Called once everything the artifact follows is fetched and analyzed,
    /// and so kept for another scan that follows the same things.
    pub fetched: Option<&'a (dyn Fn() + Sync)>,
    pub cpu_lease: Option<CpuLease>,
}

impl<'a> ClassifyRequest<'a> {
    /// A request with every optional input absent: no SHAP, LLM, fetching,
    /// renders, or tracking.
    pub(crate) fn new(label: &'a str, root_path: &'a std::path::Path, model: &'a Model) -> Self {
        Self {
            label,
            root_path,
            root_bytes: None,
            #[cfg(feature = "local-gui-canary")]
            gui_canary: false,
            model,
            response_fpr: None,
            drift_traits: ::drift::Traits::Kept,
            shap: None,
            cancellation: None,
            terminal_card: false,
            interpret: None,
            fetch: crate::fetch::FetchPolicy::default(),
            drift: crate::DriftMode::Off,
            zip_passwords: &[],
            needs: OutputNeeds::default(),
            root_registry: None,
            root_fetch: None,
            bloom_mark: None,
            phase: None,
            fetched: None,
            cpu_lease: None,
        }
    }
}

/// Which optional output surfaces the caller will read. `classify_report`
/// skips building anything no consumer looks at. The default is none of them —
/// the bare JSON-verdict shape (server and validation).
#[derive(Clone, Copy, Default)]
pub(crate) struct OutputNeeds {
    /// Render `rendered_context` as the LLM query payload (`--format
    /// interpret`): byte-for-byte the user message a live `--llm` query
    /// sends (the sanitized payload render), without the system prompt.
    /// Independent of `interpret`, which controls actually querying.
    pub llm_view: bool,
    /// Show the live fetch log / dependency tree (interactive terminal only).
    pub fetch_progress: bool,
    /// Build the rendered terminal/tiny context body.
    pub render_context: bool,
    /// Capture and grade each fetched dependency's standalone report
    /// (`dependency_results`) for hopper renewal. A dependency appendix also
    /// needs these. Otherwise skip the capture and per-dependency model pass.
    pub deps_for_upload: bool,
    /// Build the version 8 body a hopper renewal sends
    /// ([`ScanResult::upload`]), and one for each dependency graded.
    pub upload: bool,
    /// Which archive members that body names (`--all-members`). Only the
    /// CLI's output names them all; an upload never does.
    pub members: Members,
}

/// Wall-clock of each post-analysis phase inside `classify_report`. Static
/// analysis (cleave/filefacts) runs *before* this and is not included —
/// subtract `total` from the caller's whole-invocation elapsed to isolate it.
/// Logged per root file on the CLI path so a slow scan is self-diagnosing:
/// usually the LLM `interpret` time when an endpoint is contended, or `fetch`
/// on a wide `--follow`.
///
/// Measured between consecutive checkpoints, so the phases sum to `total`
/// exactly: nothing `classify_report` does goes unattributed.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct PhaseTimings {
    /// cleave's finalize and what is read before it clears the report.
    pub finalize: Duration,
    /// Reference fetching, payload analysis and grafting.
    pub fetch: Duration,
    /// Compaction, featurization, the model, dependency grading, and the LLM
    /// context render.
    pub features: Duration,
    /// The LLM round trip and blending its grade in.
    pub interpret: Duration,
    /// The openhash second opinion on a flagged verdict.
    pub openhash: Duration,
    /// Inline release-drift comparison (`--drift`).
    pub drift: Duration,
    /// The terminal/tiny context render.
    pub render: Duration,
    /// Building the hopper body and the retained report.
    pub store: Duration,
    pub total: Duration,
}

impl PhaseTimings {
    /// Each phase under its stable name, in the order they run. They sum to
    /// `total`. `fetch+graft`, `features+model` and `interpret` are the names
    /// the phase tracker shows while each runs.
    pub(crate) fn parts(&self) -> [(&'static str, Duration); 8] {
        [
            ("finalize", self.finalize),
            ("fetch+graft", self.fetch),
            ("features+model", self.features),
            ("interpret", self.interpret),
            ("openhash", self.openhash),
            ("drift", self.drift),
            ("render", self.render),
            ("store", self.store),
        ]
    }
}

/// What `classify_report` produced: the result, and where its time went.
pub(crate) struct ClassifiedReport {
    pub phase: PhaseTimings,
    /// What the fetch phase left on stderr, when the result is settled:
    /// another run over the same bytes and the same resolved dependencies
    /// would reach it, with no analysis cut short, no fetch that failed by
    /// accident and no LLM opinion still owed. `None` when it is not.
    pub settled: Option<String>,
    /// The verdict, with `path` set to the request label and the build fields
    /// (`version`, `analyzed_at`) left for [`Self::into_scan_result`].
    pub result: ScanResult,
}

impl ClassifiedReport {
    /// The wire result for this classification of `path` under `bundle`.
    /// `keep_report` retains the raw cleave report, which JSON output and
    /// hopper renewals need and terminal output does not.
    pub(crate) fn into_scan_result(
        self,
        path: String,
        bundle: &Model,
        keep_report: bool,
    ) -> ScanResult {
        let mut result = self.result;
        result.path = path;
        // The model version recorded on every result: `v{spec}.{abi}`.
        let info = bundle.info();
        result.version = format!("v{}.{}", info.version, info.abi_version);
        result.analyzed_at = now_rfc3339();
        if !keep_report {
            result.cleave = None;
        }
        result
    }
}

/// Run the full cleave-finalize + model inference pipeline on a report.
/// This is the single authoritative inference path used by scan, ps, and the server.
pub(crate) fn classify_report(
    report: AnalysisReport,
    mut req: ClassifyRequest<'_>,
) -> Result<ClassifiedReport> {
    let started = Instant::now();
    let mut prepared = prepare(report, &req);
    let cpu_lease = req.cpu_lease.take();
    if req.cancellation.is_some_and(|c| c.load(Ordering::Relaxed)) {
        bail!("analysis cancelled during reference fetching");
    }
    // Fetch discovery is finished; release the retained input before inference
    // and the potentially slow LLM round trip unless inline `--drift` may need
    // the raw bytes to stage a local comparison.
    #[cfg(feature = "local-gui-canary")]
    let gui_launcher = req
        .gui_canary
        .then(|| super::gui_canary::verified(&prepared.compact, &req))
        .flatten();
    // Only a comparison reads the bytes again.
    let root_bytes = req.root_bytes.take();
    let drift_bytes = root_bytes.filter(|_| req.drift.is_enabled());
    let (mut scored, dependency_results) = score_and_grade(&mut prepared, &req)?;
    apply_dependency_drift(&mut scored, &dependency_results, &prepared.fetch.records);
    let initial = scored.decisions.combined();
    // Pinned only now, after featurization: a backref is a conclusion about
    // *another* artifact, and fed as a feature of this one it would teach the
    // model that declaring dependencies is itself malicious.
    inject_dependency_backrefs(&mut prepared.compact, &std::mem::take(&mut scored.backrefs));
    let top_findings = extract_top_findings(root_findings(&prepared.compact), initial.class);

    let root = prepared.compact.files.first();
    let sha256 = root.map_or_else(String::new, |f| f.sha.clone());
    let interpret_started = Instant::now();
    let llm = interpret(
        &prepared.typed,
        &scored.external,
        &sha256,
        scored.decisions,
        &req,
        cpu_lease,
    );
    let decision = match &llm.interpretation {
        Some(Interpretation::Graded(graded)) => {
            scored.decisions.interpreted(req.label, req.model, graded)
        }
        _ => initial,
    };

    #[cfg(feature = "local-gui-canary")]
    let (decision, gui_cap) = {
        let mut decision = decision;
        let cap = gui_cap(gui_launcher, &scored, &prepared, &llm, &mut decision, &req);
        (decision, cap)
    };

    // The rules this analysis ran under, read once so the juror, the upload
    // and the stored report name the same ones.
    let installed = crate::corpus_precheck::installed_traits();
    let openhash_started = Instant::now();
    let jury = jury(
        &prepared.compact,
        &decision,
        &initial,
        installed.as_ref(),
        &req,
    );
    let (mut shown, review) = (jury.shown, jury.review);

    let store_started = Instant::now();
    let mut stored = store(
        std::mem::take(&mut prepared.compact),
        &prepared.fetch.records,
        &prepared.listed,
        &scored,
        &llm,
        installed.as_ref(),
        &req,
    );
    let store_elapsed = store_started.elapsed();

    #[cfg(feature = "local-gui-canary")]
    if let (Some(doc), Some(level)) = (&mut stored.upload, gui_cap) {
        doc.decide(
            Classification::Suspicious,
            level,
            super::Juror::PackageContext,
        );
    }

    let drift_started = Instant::now();
    let (drift, undrifted) = run_root_drift(
        &mut stored,
        &mut shown,
        review,
        &dependency_results,
        &scored,
        &llm,
        &jury,
        &sha256,
        drift_bytes.as_deref(),
        &req,
    );
    drop(drift_bytes);
    if !req.needs.upload {
        stored.upload = None;
    }
    let drift_elapsed = drift_started.elapsed();

    let response_grade = if drift.as_ref().is_some_and(|d| d.steered) && review.is_none() {
        req.response_fpr.map(|budget| (shown.class, budget))
    } else {
        response_grade(&scored, &decision, &jury, &req)
    };
    let shown_response = Decision {
        class: response_grade.map_or(shown.class, |(class, _)| class),
        ..shown
    };
    let render_started = Instant::now();
    let rendered_context = render_if_needed(
        &prepared,
        &dependency_results,
        &scored,
        &llm,
        &jury,
        &shown_response,
        response_grade,
        review,
        drift.as_ref(),
        &sha256,
        &req,
    );
    let render_elapsed = render_started.elapsed();

    let ended = Instant::now();
    let phase = PhaseTimings {
        finalize: prepared.fetch_started.duration_since(started),
        fetch: prepared.fetch_ended.duration_since(prepared.fetch_started),
        features: interpret_started.duration_since(prepared.fetch_ended),
        interpret: openhash_started.duration_since(interpret_started),
        openhash: store_started.duration_since(openhash_started),
        drift: drift_elapsed,
        render: render_elapsed,
        store: store_elapsed,
        total: ended.duration_since(started),
    };
    Ok(ClassifiedReport {
        phase,
        settled: stored
            .settled
            .then(|| std::mem::take(&mut prepared.fetch.shown)),
        result: ScanResult {
            classification: shown.class,
            dependency_attention: crate::fetch::dependency_attention(&prepared.fetch.records),
            probability: decision.probability,
            threshold: decision.threshold,
            level: shown.level,
            fpr_policy: req.model.fpr_policy(),
            effective_fpr: req.model.active_level(),
            response_grade,
            version: String::new(),
            analyzed_at: String::new(),
            cleave: Some(stored.report),
            pids: None,
            deleted: None,
            path: req.label.to_string(),
            finding_counts: scored.finding_counts,
            formula: stored.formula,
            reasons: scored.reasons,
            top_findings,
            file_type: stored.file_type,
            size_bytes: stored.size_bytes,
            sha256,
            embedded_files: scored.members,
            model_scores: scored.model_scores,
            skipped_models: scored.skipped_models,
            rendered_context,
            interpretation: llm.interpretation,
            pending_llm: llm.pending,
            analysis_cached: prepared.analysis_cached,
            interpret_ms: crate::duration_ms(llm.elapsed),
            dependency_results,
            bloom_mark: jury.bloom_mark,
            openhash: jury.openhash,
            openhash_reason: jury.reason,
            warning: jury.warning,
            hopper_route: HopperRoute::Normal,
            model: scored.model,
            floor: scored.floor,
            upload: stored.upload,
            drift,
            undrifted,
        },
    })
}

/// What a classification keeps of its complete report: the stored report and
/// the hopper body, both reduced only after everything above consumed the
/// whole, and whether another run would reach the same result.
struct Kept {
    file_type: String,
    size_bytes: u64,
    formula: String,
    root_name: Option<String>,
    root_purl: Option<String>,
    upload: Option<UploadDoc>,
    settled: bool,
    report: StoredReport,
}

/// Build what is kept from `compact`, the complete report every earlier
/// stage read.
fn store(
    compact: CompactReport,
    records: &[FetchRecord],
    listed: &[Listed],
    scored: &Scored,
    llm: &super::llm::Interpreted,
    installed: Option<&crate::corpus_precheck::InstalledTraits>,
    req: &ClassifyRequest<'_>,
) -> Kept {
    let mut compact = compact;
    let root = compact.files.first();
    let sha256 = root.map_or_else(String::new, |f| f.sha.clone());
    let file_type = root.map_or_else(|| "unknown".to_string(), |f| f.file_type.clone());
    let size_bytes = root.map_or(0, |f| f.size);
    let formula = root.and_then(|f| f.formula.clone()).unwrap_or_default();
    let root_name = root.map(|f| f.path.clone()).filter(|p| !p.is_empty());
    // Retention rubric: everything above — featurization, the model, the
    // embedded pass, renders — consumed the complete report; what remains is
    // what gets stored (hopper bodies, JSON output). Sub-signal member nodes
    // are the bulk of that weight and nobody reads them again, so they are
    // dropped here (see `apply_report_retention`).
    // The members the stored report and the upload keep, chosen from the
    // complete report. Every member is already folded into the verdict.
    let kept = kept_members(&compact, |id| {
        scored.members.get(&u64::from(id)).map(|m| m.classification)
    });
    // The upload reads the complete report too: every member's reading is
    // folded into its containers before retention drops any of them.
    let build_upload = req.needs.upload || req.drift.is_enabled();
    let root_purl = build_upload
        .then(|| root_purl(req, &compact, &sha256))
        .flatten();
    let mut upload = if build_upload {
        UploadDoc::new(&UploadInputs {
            report: &compact,
            root: scored.root,
            root_mods: &scored.model_scores,
            root_skip: &scored.skipped_models,
            members: &scored.members,
            kept: &kept,
            listing: req.needs.members,
            listed,
            records,
            root_purl: root_purl.as_ref(),
            level: req.model.active_level(),
            grid_max: req.model.grid_max(),
            fpr_policy: req.model.fpr_policy(),
            traits: installed,
        })
    } else {
        None
    };
    if let (Some(doc), Some(gate)) = (&mut upload, llm.gate) {
        doc.set_llm_gate(gate);
    }
    if let (Some(doc), Some(Interpretation::Graded(graded))) = (&mut upload, &llm.interpretation) {
        blend_upload(doc, req.model, graded);
    }
    // Read before retention drops the files it does not keep.
    let settled = is_settled(
        req.label,
        records,
        &compact,
        llm.pending.is_some() || any_unscored(&scored.members),
    );
    apply_report_retention(&mut compact, &kept);
    // The model has read every fact it featurizes from; what is stored keeps
    // only those, named by the report's `fp`.
    compact.retain_model_facts();
    let report = StoredReport::new(&compact, installed);
    if let Some(doc) = &mut upload {
        doc.attach_reports(&compact);
    }
    Kept {
        file_type,
        size_bytes,
        formula,
        root_name,
        root_purl: root_purl.map(|p| p.to_string()),
        upload,
        settled,
        report,
    }
}

fn response_class(decision: Decision, assigned: bool, fpr: u16, max_fpr: u16) -> Classification {
    if !assigned && let Level::At(marker) = decision.level {
        crate::model::verdict_for_level(marker, fpr, max_fpr)
    } else {
        decision.class
    }
}

/// Score the root and grade its fetched dependencies, concurrently: each is
/// read from its own report, neither reads the other, and each has a serial
/// stretch (a large report's parse, a route's first load) the other fills.
fn score_and_grade(
    prepared: &mut Prepared,
    req: &ClassifyRequest<'_>,
) -> Result<(Scored, Vec<DepResult>)> {
    let dependencies = std::mem::take(&mut prepared.fetch.dependencies);
    if dependencies.is_empty() {
        return Ok((score(prepared, req)?, Vec::new()));
    }
    let prepared = &*prepared;
    let (scored, graded) = std::thread::scope(|scope| {
        let (registries, model, cancellation, upload) = (
            &prepared.fetch.registries,
            req.model,
            req.cancellation,
            req.needs.upload,
        );
        let drift_traits = req.drift_traits;
        let drift = req.drift;
        let interpret = req.interpret;
        let follow = req.fetch;
        let zip_passwords = req.zip_passwords;
        let grading = scope.spawn(move || {
            grade_dependencies(
                dependencies,
                registries,
                model,
                cancellation,
                upload,
                drift_traits,
                drift,
                interpret,
                follow,
                zip_passwords,
            )
        });
        let scored = score(prepared, req);
        let graded = grading
            .join()
            .unwrap_or_else(|panic| std::panic::resume_unwind(panic));
        (scored, graded)
    });
    Ok((scored?, graded?))
}

/// The root artifact's package URL for its hopper body: from how it was
/// fetched, else its registry record, else what hopper knows of its digest.
fn root_purl(
    req: &ClassifyRequest<'_>,
    compact: &CompactReport,
    sha256: &str,
) -> Option<fletch::purl::Purl> {
    super::hopper::artifact_purl(req.root_fetch)
        .and_then(|locator| fletch::purl::Purl::parse(&locator).ok())
        .or_else(|| req.root_registry?.artifact_purl(sha256))
        .or_else(|| {
            // A local source archive can contain an absolute GitHub Actions
            // reference to itself. Its on-disk filename does not establish
            // its origin; Hopper may have the acquisition record by digest.
            let has_github_dependency = compact.files.iter().any(|file| {
                file.refs.iter().any(|reference| {
                    matches!(reference.kind.as_str(), "dep" | "dependency")
                        && reference.locator.starts_with("pkg:github/")
                })
            });
            if has_github_dependency {
                crate::corpus_precheck::armed()?.artifact_purl(sha256)
            } else {
                None
            }
        })
}

/// Whether another run over the same bytes and the same resolved
/// dependencies would reach this result: every fetch settled, every file
/// analyzed in full, and no model or LLM opinion still owed (`owed`).
fn is_settled(label: &str, records: &[FetchRecord], compact: &CompactReport, owed: bool) -> bool {
    let fetches_settled = crate::fetch::settled(records);
    let unfinished_files = compact
        .files
        .iter()
        .filter(|file| crate::analysis_cache::unfinished(&file.analysis_gaps))
        .count();
    // A YARA engine that failed this process misses findings in every scan it
    // ran, whichever file's gaps record it.
    let yara_degraded = cleave::yara_engine::yara_degradation().is_some();
    let settled = fetches_settled && !owed && unfinished_files == 0 && !yara_degraded;
    tracing::debug!(
        path = label,
        settled,
        fetches_settled,
        unfinished_files,
        owed,
        yara_degraded,
        "whether another run would reach this result"
    );
    settled
}

/// The report after cleave's finalize, reference fetching and grafting: what
/// featurization and every later stage read.
struct Prepared {
    /// The typed report: kept whole only when a later stage renders it.
    typed: AnalysisReport,
    compact: CompactReport,
    fetch: crate::fetch::FetchOutcome,
    /// Per fetch edge, the length of the reference it cites — the span a
    /// dependency backref pins.
    ref_lengths: Vec<u64>,
    /// `--all-members`: every member cleave listed, analyzed or not.
    listed: Vec<Listed>,
    /// When reference fetching began and ended: the `fetch+graft` phase.
    fetch_started: Instant,
    fetch_ended: Instant,
    /// Whether cleave replayed this analysis from its cache.
    analysis_cached: bool,
}

fn prepare(mut report: AnalysisReport, req: &ClassifyRequest<'_>) -> Prepared {
    let needs = req.needs;
    // Text and LLM renders consume the typed report; plain JSON does not.
    let keep_typed = needs.render_context
        || needs.llm_view
        || req.interpret.is_some()
        || req.cpu_lease.is_some();
    // Read before the pipeline consumes `report`: whether cleave produced this
    // analysis or replayed it from its cache is the difference between a
    // request that did the work and one that did not.
    let analysis_cached = report.cache_hit;
    // Captured before `finalize()` clears `archive_contents`.
    let listed: Vec<Listed> = if needs.members == Members::All {
        report
            .archive_contents
            .iter()
            .map(|e| Listed {
                path: e.path.clone(),
                file_type: e.file_type.clone(),
                sha256: e.sha256.clone(),
                size: e.size_bytes,
            })
            .collect()
    } else {
        Vec::new()
    };
    report.finalize_moving_filefacts();
    // Fetch the external references the analysis surfaced and graft each payload
    // into report.files as a uniform node — after finalize() (which populates
    // files[] and the per-file declared references) and before featurization, so
    // fetched content feeds the verdict like any other file. Off unless the
    // policy selects a kind.
    //
    // Standalone per-dependency captures (and their grading) exist for hopper
    // uploads and the dependency appendix. File interpretation needs neither.
    let capture_deps = needs.deps_for_upload
        || req.drift.is_enabled()
        || (needs.render_context && !needs.llm_view);
    if let Some(p) = req.phase {
        p.set("fetch+graft");
    }
    let fetch_started = Instant::now();
    let fetch = crate::fetch::orchestrate(
        &mut report,
        req.root_path,
        req.root_bytes.as_deref(),
        req.root_fetch.and_then(crate::fetch::fetched_url),
        crate::fetch::Follow {
            policy: req.fetch,
            progress: needs.fetch_progress,
            capture_deps,
            zip_passwords: req.zip_passwords,
            cancellation: req.cancellation,
            known: None,
        },
    );
    let fetch_ended = Instant::now();
    if let Some(fetched) = req.fetched {
        fetched();
    }
    if let Some(p) = req.phase {
        p.set("features+model");
    }
    // One-shot `pkg:`/`url`: graft the root artifact's own registry metadata as a
    // child `registry` node and correlate the two with a `scope: package`
    // composite. The `--follow` path does the equivalent per fetched dependency
    // inside `orchestrate`; here the registry record is the root's own. Runs
    // after `orchestrate` and before `strip` so package composites keep their
    // building-block traits.
    // A metadata-only `pkg` fallback analyzes the `*.registry.json` document as
    // the root itself; it keeps its provenance for interpret but gets no
    // duplicate graft.
    if let Some(reg) = req.root_registry
        && root_needs_registry_graft(&report)
    {
        crate::fetch::graft_root_registry(&mut report, &reg.record);
    }
    // Drop component/baseline traits no composite fired on before the report is
    // summarized, featurized, and posted. finalize() has already inherited and
    // re-evaluated composites up the whole archive/embedding chain, so stripping
    // here never starves a parent composite of its building blocks. This shrinks
    // the raw report posted to hopper (large archive reports otherwise blow past
    // its body limit) and is the report the model is now featurized from.
    report.strip_unmatched_traits();
    let ref_lengths = reference_lengths(&fetch.records, &report);
    // Release the wide typed graph *during* compact conversion when nothing
    // renders it: the consuming variant drops each `FileAnalysis` as its compact
    // projection is built, so the typed graph and the compact copy never
    // co-reside (on a member-heavy sample the typed graph is the single largest
    // live allocation in the process). Every fact is kept: the model was
    // trained on the full set, and what is stored is reduced only after it ran.
    let mut compact = if keep_typed {
        cleave::types::compact::compact_from_files(&report.files, Facts::Full)
    } else {
        let compact = cleave::types::compact::compact_from_files_consuming(
            std::mem::take(&mut report.files),
            Facts::Full,
        );
        report = AnalysisReport::new(std::mem::take(&mut report.target));
        compact
    };
    apply_drift_trait_test(&mut compact, req.drift_traits);
    validate_report_references(req.label, &compact);
    // Attach the fetch edge log at report level (`source_sha256 → content_sha256`
    // per reference). Report-level, not per-file: a fetch is a per-event
    // observation, so it never falsely dedups when content is exploded by hash.
    if !fetch.records.is_empty() {
        compact.fetched = fetch
            .records
            .iter()
            .filter_map(|edge| {
                serde_json::to_value(edge)
                    .map_err(|error| {
                        tracing::error!(locator = %edge.locator, %error, "fetch edge not recorded");
                    })
                    .ok()
            })
            .collect();
    }
    Prepared {
        typed: report,
        compact,
        fetch,
        ref_lengths,
        listed,
        fetch_started,
        fetch_ended,
        analysis_cached,
    }
}

/// Per fetch edge, the byte length of the reference it cites — the span a
/// dependency backref pins (1 when unknown). Read before compaction, which may
/// release the typed graph that knows it.
fn reference_lengths(edges: &[FetchRecord], report: &AnalysisReport) -> Vec<u64> {
    if edges.is_empty() {
        return Vec::new();
    }
    // Indexed once, (declaring sha, offset) → length: a payload can declare
    // and cite tens of thousands of references, and a search per edge would be
    // quadratic in them. The first file and first reference win, as before.
    let mut lengths: HashMap<(&str, u64), u64> = HashMap::new();
    let mut seen_sha = HashSet::new();
    for file in &report.files {
        if !seen_sha.insert(file.sha256.as_str()) {
            continue;
        }
        for r in file.filefacts.iter().flat_map(|facts| &facts.references) {
            if let Some(offset) = r.offset {
                lengths
                    .entry((file.sha256.as_str(), offset))
                    .or_insert_with(|| u64::try_from(r.evidence.len()).unwrap_or(u64::MAX));
            }
        }
    }
    edges
        .iter()
        .map(|edge| {
            edge.source_offset
                .zip(edge.source_sha256.as_deref())
                .and_then(|(offset, sha)| lengths.get(&(sha, offset)).copied())
                .unwrap_or(1)
        })
        .collect()
}

/// The model's reading of the root's own files.
struct RootRead {
    decision: Decision,
    model_scores: Vec<RouteScore>,
    skipped_models: Vec<SkippedRoute>,
    reasons: Vec<Reason>,
    /// How many of the general route's features are set, for the log.
    nonzero: usize,
}

/// Read `parsed`, the root's own files, with every route its type reaches.
///
/// # Errors
/// The general feature vector is not the model's length, or a route failed.
fn read_root(
    parsed: &ParsedReport,
    req: &ClassifyRequest<'_>,
    file_type: &str,
) -> Result<RootRead> {
    let model = req.model;
    let (mut nonzero, mut reasons) = (0, Vec::new());
    let general = || {
        let mut features = model.ctx().extract_from_parsed(parsed);
        nonzero = features.iter().filter(|&&v| v != 0.0).count();
        let expected = model.spec().total_features();
        if features.len() != expected {
            bail!(
                "feature vector length mismatch: got {} expected {} — model/feature_spec out of sync",
                features.len(),
                expected,
            );
        }
        // SHAP explanations use raw (unstandardized) values, so explain
        // first, then standardize in place for the prediction.
        reasons = req.shap.map(|s| s.explain(&features)).unwrap_or_default();
        model.spec().standardize(&mut features);
        Ok(features)
    };
    let (decision, model_scores, skipped_models) =
        model.predict_for_report_beside(file_type, general, parsed)?;
    Ok(RootRead {
        decision,
        model_scores,
        skipped_models,
        reasons,
        nonzero,
    })
}

/// The model's verdict on the root and on every member, and what follows from
/// them: the elevated decision, and the dependency verdicts to pin back onto
/// the files that declared them.
struct Scored {
    /// The file and the external evidence stay independent through LLM review.
    decisions: ScanDecisions,
    /// Node IDs outside the artifact's upload tree.
    external: HashSet<u32>,
    /// What the model alone concluded; see [`ScanResult::model`].
    model: Decision,
    /// The gravest trait-floor firing anywhere; see [`ScanResult::floor`].
    floor: Option<FloorDecision>,
    /// The root's own reading, before any member or dependency raised it.
    root: OwnReading,
    members: MemberEvals,
    reasons: Vec<Reason>,
    model_scores: Vec<RouteScore>,
    skipped_models: Vec<SkippedRoute>,
    finding_counts: FindingCounts,
    backrefs: Vec<DepBackref>,
}

fn score(prepared: &Prepared, req: &ClassifyRequest<'_>) -> Result<Scored> {
    let (label, model) = (req.label, req.model);
    let compact = &prepared.compact;
    // Parse the report once with every optional raw input any route scoring
    // it reads, then share it across the root and embedded-file passes.
    let needs = model.raw_needs(compact.files.iter().map(|f| f.file_type.as_str()));
    // The sample's own decision featurizes its own files only. With nothing
    // fetched this is the whole report; otherwise drop the grafted payloads so
    // they can't dilute the aggregate (they still classify individually via the
    // embedded pass over the full report, where a hostile one elevates).
    let parents = parents(&compact.files);
    let external = external_ids(&compact.files, &parents);
    let fixture_ids = fixture_subtree(&compact.files, &parents);
    drop(parents);
    let root_for_scoring = scoring_root(compact, &fixture_ids);
    let parsed = parent_features(
        compact,
        needs,
        &external,
        &fixture_ids,
        root_for_scoring.as_deref(),
        model.trait_path_depth(),
    );
    // The cleave file_type drives ensemble routing.
    let root = compact.files.first();
    let file_type = root.map_or("unknown", |f| f.file_type.as_str());
    let cancelled = req.cancellation.map(Arc::as_ref);
    let embedded = || {
        score_embedded_files(
            compact,
            label,
            needs,
            &parsed,
            model,
            cancelled,
            &prepared.fetch.adopted,
        )
    };
    // Neither the root's reading nor its members' waits on the other, and
    // over a report of many files each is long: one after the other they
    // were 0.65 s of a 9,600-file APK's verdict. The members are read from
    // a thread of their own, which waits on the pool and takes nothing
    // from it.
    let beside = parsed.file_count() >= Model::ROUTES_APART_FILES;
    let (read, embedded) = if beside {
        let (read, embedded) = std::thread::scope(|scope| {
            let embedded = scope.spawn(embedded);
            let read = read_root(&parsed, req, file_type);
            let embedded = embedded
                .join()
                .unwrap_or_else(|panic| std::panic::resume_unwind(panic));
            (read, embedded)
        });
        (read?, embedded)
    } else {
        (read_root(&parsed, req, file_type)?, embedded())
    };
    // Nothing reads the parse again, and freeing a summary of every file at
    // each depth took 0.2 s of the thread carrying a 10,400-member report
    // to its verdict; a pool thread frees them.
    if beside {
        rayon::spawn(move || drop(parsed));
    }
    let RootRead {
        mut decision,
        model_scores,
        skipped_models,
        reasons,
        nonzero,
    } = read;
    let finding_counts = count_findings(compact);
    tracing::debug!(
        path = %label,
        file_type = %file_type,
        classification = ?decision.class,
        probability = format!("{:.4}", decision.probability),
        threshold = format!("{:.4}", decision.threshold),
        features_nonzero = nonzero,
        features_total = model.spec().total_features(),
        findings_hostile = finding_counts.hostile,
        findings_suspicious = finding_counts.suspicious,
        findings_notable = finding_counts.notable,
        findings_baseline = finding_counts.baseline,
        formula = %root.and_then(|f| f.formula.as_deref()).unwrap_or_default(),
        "classified file",
    );

    // Trait floor on the root's own findings. The pre-floor decision is kept so
    // the result can report the model and the floor as separate opinions.
    let root_model = decision;
    let root_floor = apply_trait_floor(
        &mut decision,
        root_for_scoring
            .as_ref()
            .map_or(&[], |file| file.findings.as_slice()),
        model.active_level(),
        model.grid_max(),
        model.cutoff(),
        root_for_scoring.as_ref().map_or(0, |file| file.size),
        label,
    );
    let root = OwnReading {
        verdict: decision,
        model: root_model,
        floor: Some(root_floor),
    };

    // Every embedded file (depth > 0) is scored on its own and may elevate the
    // parent. A count cap here would make the result depend on archive ordering
    // and permit a hostile tail member to evade elevation.
    let mut members = MemberEvals::new();
    for ef in embedded? {
        tracing::debug!(
            parent = %label,
            embedded_path = %ef.path,
            probability = format!("{:.4}", ef.probability),
            classification = ?ef.classification,
            "classified embedded file",
        );
        members.insert(ef.id, ef);
    }

    let (backrefs, adopted) = dependency_verdicts(prepared, &members, model);

    // The same fold, over the model's own readings: a member the floor raised
    // contributes its pre-floor decision, as the root's does for the root. Adopted corpus verdicts count
    // as model evidence — they are another scan's verdict, not this artifact's
    // traits. Purely observational; the verdict below does not read it.
    let elevating_members = || {
        members
            .values()
            .filter(|member| u32::try_from(member.id).map_or(true, |id| !fixture_ids.contains(&id)))
    };
    let model_decision = worst_member_model(elevating_members())
        .into_iter()
        .chain(adopted.iter().copied())
        .filter(|candidate| decision_outranks(candidate, &root_model))
        .reduce(graver)
        .unwrap_or(root_model);
    let floor = match (
        root.floor.filter(FloorDecision::raises_model),
        worst_member_floor(elevating_members()),
    ) {
        (Some(root), Some(member)) => Some(root.worse_of(member)),
        (floor, None) | (None, floor) => floor,
    };

    let mut decisions = ScanDecisions {
        artifact: root.verdict,
        dependency: adopted.into_iter().reduce(graver),
    };
    for member in elevating_members() {
        decisions.include(
            member.decision(),
            u32::try_from(member.id).is_ok_and(|id| external.contains(&id)),
        );
    }
    let worst = decisions.combined();
    if decision_outranks(&worst, &decision) {
        tracing::info!(
            path = %label,
            original_probability = format!("{:.4}", decision.probability),
            elevated_probability = format!("{:.4}", worst.probability),
            elevated_classification = ?worst.class,
            elevated_threshold = format!("{:.4}", worst.threshold),
            "elevated archive classification due to embedded file",
        );
    }

    Ok(Scored {
        decisions,
        external,
        model: model_decision,
        floor,
        root,
        members,
        reasons,
        model_scores,
        skipped_models,
        finding_counts,
        backrefs,
    })
}

/// What the fetched dependencies say about the root: a backref for each
/// flagged dependency, to pin onto the file that declared it, and the decisions
/// adopted from hopper's corpus for dependencies this scan never analyzed.
fn dependency_verdicts(
    prepared: &Prepared,
    members: &MemberEvals,
    model: &Model,
) -> (Vec<DepBackref>, Vec<Decision>) {
    // A fetched dependency that classifies hostile/suspicious is pinned back
    // onto the file that declared it, at the reference byte. Keyed by the
    // content sha of the retrieved payload.
    let declared: HashMap<&str, Declaration<'_>> = prepared
        .fetch
        .records
        .iter()
        .zip(&prepared.ref_lengths)
        .filter_map(|(edge, &len)| {
            let content = edge.content_sha256.as_deref()?;
            Some((
                content,
                Declaration {
                    source_sha: edge.source_sha256.as_deref(),
                    source_offset: edge.source_offset,
                    source_len: len,
                    locator: &edge.locator,
                },
            ))
        })
        .collect();
    let mut backrefs: Vec<DepBackref> = members
        .values()
        .filter(|ef| ef.classification >= Classification::Suspicious)
        .filter_map(|ef| {
            let declaration = declared.get(ef.sha256.as_str())?;
            Some(declaration.backref(&ef.sha256, &ef.file_type, ef.classification, None))
        })
        .collect();

    // Dependencies whose verdict came from hopper's corpus never reached the
    // embedded pass — nothing was analyzed — so they have no eval to be filtered
    // above. They are still this scan's answer for those bytes (the corpus
    // produced them under the analyzer this build runs), and a hostile one is
    // precisely what the backref exists to surface, so they are pinned the same
    // way and counted in the same elevation.
    let adopted: Vec<(Decision, &str, &crate::corpus_precheck::Verdict)> = prepared
        .fetch
        .adopted
        .iter()
        .filter_map(|(sha, v)| Some((settled_decision(v, model)?, sha.as_str(), v)))
        .collect();
    if !adopted.is_empty() {
        let mut type_of: HashMap<&str, &str> = HashMap::new();
        for file in &prepared.compact.files {
            type_of.entry(file.sha.as_str()).or_insert(&file.file_type);
        }
        backrefs.extend(adopted.iter().filter_map(|(d, sha, v)| {
            if d.class < Classification::Suspicious {
                return None;
            }
            let declaration = declared.get(sha)?;
            let file_type = type_of.get(sha).copied().unwrap_or_default();
            Some(declaration.backref(sha, file_type, d.class, adopted_detail(v)))
        }));
    }
    (backrefs, adopted.into_iter().map(|(d, ..)| d).collect())
}

/// Where a fetched payload was declared: the file and byte that named it.
struct Declaration<'a> {
    source_sha: Option<&'a str>,
    source_offset: Option<u64>,
    source_len: u64,
    locator: &'a str,
}

impl Declaration<'_> {
    fn backref(
        &self,
        dep_sha: &str,
        dep_type: &str,
        class: Classification,
        detail: Option<String>,
    ) -> DepBackref {
        DepBackref {
            source_sha: self.source_sha.map(str::to_owned),
            source_offset: self.source_offset,
            source_len: self.source_len,
            locator: self.locator.to_string(),
            dep_sha: dep_sha.to_string(),
            dep_type: dep_type.to_string(),
            class,
            detail,
        }
    }
}

/// Grade each fetched dependency on its own report, for hopper and the renders.
///
/// Each report is parsed once: graded, then trimmed by the retention rubric,
/// then kept as text (see `FetchedDependency::raw` for why text).
/// Mask the model input after Cleave has folded container findings, so
/// inherited findings and cached molecular formulas obey the same cap.
fn apply_drift_trait_test(report: &mut CompactReport, traits: ::drift::Traits) {
    use ::drift::Traits;
    if traits == Traits::Kept {
        return;
    }
    let notable = cleave::Criticality::Notable;
    let mut projection = AnalysisReport::new(cleave::TargetInfo::default());
    for file in &mut report.files {
        if traits == Traits::Dropped {
            file.findings.clear();
            file.suppressions.clear();
            file.formula = None;
            continue;
        }
        for suppression in &mut file.suppressions {
            suppression.crit = suppression.crit.min(notable);
        }
        let mut changed = false;
        for finding in &mut file.findings {
            if finding.criticality > notable.rank() {
                finding.criticality = notable.rank();
                changed = true;
            }
        }
        if changed {
            projection.findings.clear();
            projection.findings.extend(
                file.findings
                    .iter()
                    .filter(|finding| finding.criticality == notable.rank())
                    .map(|finding| cleave::Finding {
                        id: finding.id.as_str().into(),
                        conf: finding.confidence,
                        crit: notable,
                        ..cleave::Finding::default()
                    }),
            );
            let formula = cleave::formula_from_report(&projection);
            file.formula = (!formula.is_empty()).then_some(formula);
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn render_if_needed(
    prepared: &Prepared,
    dependency_results: &[DepResult],
    scored: &Scored,
    llm: &super::llm::Interpreted,
    jury: &Jury,
    shown_response: &Decision,
    response_grade: Option<(Classification, u16)>,
    review: Option<crate::hopper::ReviewLabel>,
    drift: Option<&crate::drift::ScanDrift>,
    sha256: &str,
    req: &ClassifyRequest<'_>,
) -> String {
    if !req.needs.render_context {
        return String::new();
    }
    let known = if jury.citations.is_empty() {
        HashMap::new()
    } else {
        crate::remote::referenced(&jury.citations, crate::output::card::MAX_NESTED)
    };
    let card = CardHead {
        decision: shown_response,
        own: response_grade.map_or(scored.root.verdict.class, |(_, budget)| {
            response_class(
                scored.root.verdict,
                scored.root.floor.is_some_and(|f| f.raises_model()),
                budget,
                req.model.grid_max(),
            )
        }),
        settled: jury.settled,
        review,
        interpretation: llm.interpretation.as_ref(),
        openhash_reason: jury.reason.as_deref(),
        drift,
        known: &known,
        citations: &jury.citations,
        sha256,
        label: req.label,
        bloom_mark: jury.bloom_mark,
        default_fpr: req.model.fpr_policy().map(|p| p.default_fpr),
        provenance: CardProvenance::default(),
    };
    render(
        prepared,
        dependency_results,
        card,
        scored,
        llm.context.as_deref(),
        req,
    )
}

/// Compare the artifact itself with the release before it. Also gives the
/// exit status for a comparison that was called for and could not be made.
#[allow(clippy::too_many_arguments)]
fn run_root_drift(
    stored: &mut Kept,
    shown: &mut Decision,
    review: Option<crate::hopper::ReviewLabel>,
    dependencies: &[DepResult],
    scored: &Scored,
    llm: &super::llm::Interpreted,
    jury: &Jury,
    sha256: &str,
    drift_bytes: Option<&[u8]>,
    req: &ClassifyRequest<'_>,
) -> (Option<crate::drift::ScanDrift>, Option<u8>) {
    if !req.drift.is_enabled() {
        return (None, None);
    }
    let (Some(doc), Some(purl)) = (&mut stored.upload, stored.root_purl.as_deref()) else {
        return (None, None);
    };
    if let Some(p) = req.phase {
        p.set("drift");
    }
    let signals = crate::drift::FallbackSignals {
        verdict: *shown,
        ml: scored.model,
        floor: scored.floor.map(|f| f.class),
        file_llm: match &llm.interpretation {
            Some(Interpretation::Graded(g)) => Some(g.grade.classification()),
            _ => None,
        },
        openhash: jury.openhash.as_ref().map(|o| {
            o.moved_to.map_or_else(
                || {
                    let active = req
                        .model
                        .active_level()
                        .unwrap_or(crate::model::DEFAULT_SEVERITY_LEVEL);
                    match o.verdict.fires_at {
                        Level::At(lvl) => {
                            crate::model::verdict_for_level(lvl, active, req.model.grid_max())
                        }
                        _ => Classification::Benign,
                    }
                },
                |(class, _)| class,
            )
        }),
    };
    let compared = crate::drift::run_inline(
        &crate::drift::InlineDrift {
            mode: req.drift,
            response_fpr: req.response_fpr,
            purl,
            sha256,
            size_bytes: stored.size_bytes,
            label: stored.root_name.as_deref().unwrap_or(req.label),
            new_path: req.root_path,
            new_bytes: drift_bytes,
            model: req.model,
            interpret: req.interpret,
            file_llm: llm.interpretation.as_ref(),
            follow: req.fetch,
            zip_passwords: req.zip_passwords,
            cancellation: req.cancellation,
            signals,
        },
        doc,
    );
    let mut outcome = match compared {
        Inline::Compared(outcome) => *outcome,
        Inline::First => {
            tracing::warn!(purl, "--drift: no earlier release to compare with");
            return (None, None);
        }
        Inline::Skipped => return (None, None),
        Inline::Failed(code) => {
            tracing::warn!(purl, "--drift: not compared with the release before it");
            return (None, Some(code));
        }
    };
    if outcome.referenced {
        outcome.dependencies = dependencies
            .iter()
            .filter_map(|dep| {
                Some(Standing::of_scan(
                    dep.verdict?.class,
                    false,
                    dep.drift.as_ref(),
                ))
            })
            .max()
            .unwrap_or_default();
    }
    if outcome.steered
        && review.is_none()
        && let Some((steered_verdict, _, _)) = doc.artifact_verdict()
        && decision_outranks(&steered_verdict, shown)
    {
        *shown = steered_verdict;
    }
    let unjudged = outcome.verdict.is_none().then_some(EX_SOFTWARE);
    (Some(outcome), unjudged)
}

fn apply_dependency_drift(scored: &mut Scored, deps: &[DepResult], edges: &[FetchRecord]) {
    for dep in deps {
        let Some(scan_drift) = dep.drift.as_ref().filter(|d| d.steered) else {
            continue;
        };
        let Some(verdict) = dep.verdict else {
            continue;
        };
        scored.decisions.include(verdict, true);
        if verdict.class == Classification::Benign {
            continue;
        }
        let mut updated = false;
        for backref in &mut scored.backrefs {
            if backref.dep_sha == dep.sha256 {
                if verdict.class > backref.class {
                    backref.class = verdict.class;
                }
                if backref.detail.is_none() {
                    backref.detail = scan_drift.reason.clone();
                }
                updated = true;
            }
        }
        if !updated {
            for edge in edges
                .iter()
                .filter(|e| e.content_sha256.as_deref() == Some(dep.sha256.as_str()))
            {
                scored.backrefs.push(DepBackref {
                    source_sha: edge.source_sha256.clone(),
                    source_offset: edge.source_offset,
                    source_len: 1,
                    locator: edge.locator.clone(),
                    dep_sha: dep.sha256.clone(),
                    dep_type: "package".to_owned(),
                    class: verdict.class,
                    detail: scan_drift.reason.clone(),
                });
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn grade_dependencies(
    dependencies: Vec<crate::fetch::FetchedDependency>,
    registries: &[crate::fetch::DependencyRegistry],
    model: &Model,
    cancellation: Option<&Arc<AtomicBool>>,
    keep_upload: bool,
    drift_traits: ::drift::Traits,
    drift: crate::DriftMode,
    interpret: Option<&crate::interpret::InterpretConfig>,
    follow: crate::fetch::FetchPolicy,
    zip_passwords: &[String],
) -> Result<Vec<DepResult>> {
    use rayon::prelude::*;
    let build_upload = keep_upload || drift.is_enabled();
    let installed = build_upload
        .then(crate::corpus_precheck::installed_traits)
        .flatten();
    let provenance_by_locator: HashMap<&str, &crate::provenance::RegistryProvenance> = registries
        .iter()
        .map(|registry| (registry.locator.as_str(), &registry.provenance))
        .collect();
    // Each dependency is parsed, graded and trimmed on its own, and a large
    // one costs as much as the root.
    dependencies
        .into_par_iter()
        .map(|dep| {
            let (graded, doc, mut dep_drift) =
                match serde_json::from_str::<CompactReport>(&dep.raw) {
                    Ok(mut report) => {
                        apply_drift_trait_test(&mut report, drift_traits);
                        let graded =
                            classify_dependency(&report, &dep.locator, model, cancellation)?;
                        let kept = kept_members(&report, |id| {
                            graded
                                .as_ref()
                                .and_then(|g| g.members.get(&u64::from(id)))
                                .map(|m| m.classification)
                        });
                        let root_purl = fletch::purl::Purl::parse(&dep.locator)
                            .ok()
                            .or_else(|| fletch::purl::Purl::from_url(&dep.locator));
                        // Its own upload, read like the root's: from the complete
                        // report, before retention.
                        let mut doc = graded
                            .as_ref()
                            .filter(|_| build_upload)
                            .and_then(|g| {
                                UploadDoc::new(&UploadInputs {
                                    report: &report,
                                    root: g.root,
                                    root_mods: &g.mods,
                                    root_skip: &g.skip,
                                    members: &g.members,
                                    kept: &kept,
                                    listing: Members::Kept,
                                    listed: &[],
                                    records: &[],
                                    root_purl: root_purl.as_ref(),
                                    level: model.active_level(),
                                    grid_max: model.grid_max(),
                                    fpr_policy: model.fpr_policy(),
                                    traits: installed.as_ref(),
                                })
                            });
                        // Same retention rubric as the root report: grading consumed
                        // the complete report; the stored body keeps only the nodes
                        // and facts someone will read again.
                        apply_report_retention(&mut report, &kept);
                        report.retain_model_facts();
                        if let Some(doc) = &mut doc {
                            doc.attach_reports(&report);
                        }
                        let mut dep_drift = None;
                        if drift.is_enabled()
                            && let (Some(g), Some(doc), Some(purl)) =
                                (graded.as_ref(), &mut doc, root_purl.as_ref())
                        {
                            let dep_bytes = crate::fetch::open_blob_cache()
                                .ok()
                                .and_then(|cache| cache.load(&dep.locator));
                            let purl_str = purl.to_string();
                            let compared = crate::drift::run_inline(
                                &crate::drift::InlineDrift {
                                    mode: drift,
                                    response_fpr: None,
                                    purl: &purl_str,
                                    sha256: &dep.content_sha,
                                    size_bytes: dep.size,
                                    label: &dep.locator,
                                    new_path: std::path::Path::new(""),
                                    new_bytes: dep_bytes.as_deref(),
                                    model,
                                    interpret,
                                    file_llm: None,
                                    follow,
                                    zip_passwords,
                                    cancellation,
                                    signals: crate::drift::FallbackSignals {
                                        verdict: g.decision,
                                        ml: g.root.model,
                                        floor: g.root.floor.map(|f| f.class),
                                        file_llm: None,
                                        openhash: None,
                                    },
                                },
                                doc,
                            );
                            if let Inline::Compared(compared) = compared {
                                dep_drift = Some(*compared);
                            }
                        }
                        (graded, doc, dep_drift)
                    }
                    Err(error) => {
                        // No verdict rather than an invented one; its bytes and
                        // provenance still go to hopper, which can analyze them.
                        tracing::warn!(locator = %dep.locator, %error, "dependency report does not parse; not graded");
                        (None, None, None)
                    }
                };
            let (mut verdict, members) = graded.map_or((None, MemberEvals::new()), |g| {
                (Some(g.decision), g.members)
            });
            if dep_drift.as_ref().is_some_and(|d| d.steered)
                && let Some((steered_verdict, _, _)) =
                    doc.as_ref().and_then(UploadDoc::artifact_verdict)
                && verdict.is_none_or(|v| decision_outranks(&steered_verdict, &v))
            {
                verdict = Some(steered_verdict);
            }
            Ok(DepResult {
                verdict,
                members,
                sha256: dep.content_sha,
                provenance: provenance_by_locator
                    .get(dep.locator.as_str())
                    .map(|provenance| (**provenance).clone()),
                locator: dep.locator,
                url: dep.url,
                size: dep.size,
                upload: keep_upload.then_some(doc).flatten(),
                drift: dep_drift.take(),
            })
        })
        .collect()
}

/// What came of following one artifact's references, short of folding it into
/// a verdict on the artifact.
pub(crate) struct Followed {
    /// The references whose payload has a verdict.
    pub graded: Vec<FollowedReference>,
    /// Every edge met, fetched or not.
    pub records: Vec<FetchRecord>,
}

/// One reference and the verdict on what it leads to.
#[derive(Debug, Clone)]
pub(crate) struct FollowedReference {
    pub locator: String,
    pub decision: Decision,
    /// What the corpus says of it, when the verdict is the corpus's.
    pub reason: Option<String>,
}

/// Follow what a finalized `report` refers to, and grade each payload by
/// itself, as a scan does.
pub(crate) fn follow_and_grade(
    report: &mut AnalysisReport,
    root_path: &std::path::Path,
    follow: crate::fetch::Follow<'_>,
    model: &Model,
    drift_traits: ::drift::Traits,
) -> Result<Followed> {
    let fetched = crate::fetch::orchestrate(report, root_path, None, None, follow);
    let analyzed = grade_dependencies(
        fetched.dependencies,
        &fetched.registries,
        model,
        follow.cancellation,
        false,
        drift_traits,
        crate::DriftMode::Off,
        None,
        follow.policy,
        follow.zip_passwords,
    )?;
    let analyzed = analyzed.into_iter().filter_map(|dep| {
        Some(FollowedReference {
            locator: dep.locator,
            decision: dep.verdict?,
            reason: None,
        })
    });
    let adopted = fetched
        .adopted
        .iter()
        .filter(|_| drift_traits == ::drift::Traits::Kept)
        .filter_map(|(sha, verdict)| {
            let edge = fetched
                .records
                .iter()
                .find(|edge| edge.content_sha256.as_ref() == Some(sha))?;
            Some(FollowedReference {
                locator: edge.locator.clone(),
                decision: settled_decision(verdict, model)?,
                reason: adopted_detail(verdict),
            })
        });
    Ok(Followed {
        graded: analyzed.chain(adopted).collect(),
        records: fetched.records,
    })
}

/// A fetched dependency graded on its own report.
struct DependencyGrade {
    /// Its verdict: its own reading, elevated by its worst member.
    decision: Decision,
    /// Its own reading, before its members.
    root: OwnReading,
    /// Its route scores and skipped routes.
    mods: Vec<RouteScore>,
    skip: Vec<SkippedRoute>,
    members: MemberEvals,
}

/// Grade a fetched dependency on its own standalone report: the container's own
/// verdict, elevated by its worst member. That is exactly how a first-hand scan
/// of the same bytes resolves, which is the point — a dependency is an artifact
/// someone else's manifest happened to name, not a region of the report it was
/// grafted into.
///
/// `Ok(None)` when the feature vector does not match the model or the model
/// fails on it; the caller reports no verdict rather than inventing one.
///
/// # Errors
/// The analysis was cancelled.
fn classify_dependency(
    report: &CompactReport,
    label: &str,
    model: &Model,
    cancellation: Option<&Arc<AtomicBool>>,
) -> Result<Option<DependencyGrade>> {
    let ctx = model.ctx();
    let needs = model.raw_needs(report.files.iter().map(|f| f.file_type.as_str()));

    // The container's own verdict. No external files here: this report is the one
    // cleave produced for the dependency's bytes alone, before anything was
    // grafted onto it, so every file in it is the dependency's own.
    let fixture_ids = fixture_ids(report);
    let root_for_scoring = scoring_root(report, &fixture_ids);
    let parsed = parent_features(
        report,
        needs,
        &HashSet::new(),
        &fixture_ids,
        root_for_scoring.as_deref(),
        model.trait_path_depth(),
    );
    let mut features = ctx.extract_from_parsed(&parsed);
    if features.len() != model.spec().total_features() {
        tracing::warn!(
            dependency = label,
            got = features.len(),
            expected = model.spec().total_features(),
            "dependency not graded: feature vector length mismatch"
        );
        return Ok(None);
    }
    model.spec().standardize(&mut features);
    let file_type = report
        .files
        .first()
        .map_or("unknown", |f| f.file_type.as_str());
    let (mut decision, mods, skip) =
        match model.predict_for_report_detailed(file_type, &features, &parsed) {
            Ok(scored) => scored,
            Err(error) => {
                tracing::warn!(
                    dependency = label,
                    error = format!("{error:#}"),
                    "dependency not graded"
                );
                return Ok(None);
            }
        };
    let model_reading = decision;
    let floor = apply_trait_floor(
        &mut decision,
        root_for_scoring
            .as_ref()
            .map_or(&[], |file| file.findings.as_slice()),
        model.active_level(),
        model.grid_max(),
        model.cutoff(),
        root_for_scoring.as_ref().map_or(0, |file| file.size),
        label,
    );
    let root = OwnReading {
        verdict: decision,
        model: model_reading,
        floor: Some(floor),
    };

    // Every member elevates the dependency as it would in a first-hand scan.
    let members: MemberEvals = score_embedded_files(
        report,
        label,
        needs,
        &parsed,
        model,
        cancellation.map(Arc::as_ref),
        &HashMap::new(),
    )?
    .into_iter()
    .map(|ef| (ef.id, ef))
    .collect();
    let decision =
        worst_member(members.values().filter(|member| {
            u32::try_from(member.id).map_or(true, |id| !fixture_ids.contains(&id))
        }))
        .map_or(decision, |member| graver(decision, member));
    Ok(Some(DependencyGrade {
        decision,
        root,
        mods,
        skip,
        members,
    }))
}

/// Use the same containment boundary as UploadDoc. A digest can occur both
/// in the artifact and in a separately fetched package.
pub(super) fn external_ids(nodes: &[CompactFile], parents: &[Option<usize>]) -> HashSet<u32> {
    nodes
        .iter()
        .zip(own_nodes(nodes, parents))
        .filter_map(|(file, own)| (!own).then_some(file.id))
        .collect()
}

fn fixture_ids(report: &CompactReport) -> HashSet<u32> {
    fixture_subtree(&report.files, &parents(&report.files))
}

/// The parent's scoring input omits findings attributed solely to its fixture.
/// Its full report still shows the findings and their evidence.
fn scoring_root<'a>(
    report: &'a CompactReport,
    fixture_ids: &HashSet<u32>,
) -> Option<Cow<'a, CompactFile>> {
    let root = report.files.first()?;
    if fixture_ids.is_empty() {
        return Some(Cow::Borrowed(root));
    }
    let mut root = root.clone();
    let mut excluded: Vec<bool> = root
        .findings
        .iter()
        .map(|finding| {
            !finding.from.is_empty()
                && finding
                    .from
                    .iter()
                    .all(|source| fixture_ids.contains(&source.file))
        })
        .collect();
    // Some container composites carry their provenance on their component
    // links. Keep composites with located evidence outside the fixture.
    loop {
        let mut changed = false;
        for (index, finding) in root.findings.iter().enumerate() {
            if excluded[index] || !finding.from.is_empty() || !finding.ev.is_empty() {
                continue;
            }
            let legs = finding.uses.iter().filter_map(|&index| {
                let index = index as usize;
                root.findings.get(index).map(|leg| (leg, excluded[index]))
            });
            if legs.clone().any(|(_, excluded)| excluded)
                && legs
                    .filter(|(_, excluded)| !excluded)
                    .all(|(leg, _)| leg.from.is_empty() && leg.ev.is_empty())
            {
                excluded[index] = true;
                changed = true;
            }
        }
        if !changed {
            break;
        }
    }
    let mut excluded = excluded.into_iter();
    root.findings.retain(|_| !excluded.next().unwrap_or(false));
    Some(Cow::Owned(root))
}

fn parent_features(
    report: &CompactReport,
    needs: RawNeeds,
    external: &HashSet<u32>,
    fixture_ids: &HashSet<u32>,
    root: Option<&CompactFile>,
    depth: usize,
) -> ParsedReport {
    if fixture_ids.is_empty() && external.is_empty() {
        return ParsedReport::from_compact_report_at_depth(report, needs, None, depth);
    }
    let files: Vec<_> = root
        .into_iter()
        .chain(
            report
                .files
                .iter()
                .skip(1)
                .filter(|file| !fixture_ids.contains(&file.id) && !external.contains(&file.id)),
        )
        .collect();
    ParsedReport::from_compact_files_at_depth(&files, needs, depth)
}

/// Every analyzed embedded node receives an individual model verdict.
///
/// This deliberately has no count limit: selecting only an archive prefix makes
/// malware detection depend on member ordering and lets a hostile tail member,
/// fetched dependency, or registry security sidecar evade container elevation.
fn embedded_entries(report: &CompactReport) -> impl Iterator<Item = &CompactFile> {
    report.files.iter().filter(|file| file.depth > 0)
}

/// Single-stream compression: a layer around one file, not a place to put
/// files. A wrapper has no verdict of its own and takes its contents'.
/// Training leaves the same types out (collimator's `PASS_THROUGH_FILETYPES`).
const COMPRESSION_WRAPPERS: &[&str] = &["gz", "bz2", "xz", "lzma", "zst", "zlib", "deflate"];

/// The files of a report with nothing but compression between them and the
/// bytes submitted: `payload.js` in `payload.js.gz`, however many times over.
///
/// A file in an archive is not one of them, compressed though the archive may
/// be. That includes the archive reported under its compression alone, with
/// its members listed directly beneath (a `.tgz` that is really a `tar.xz`):
/// a compressed stream holds one file, so a wrapper of several is an archive.
fn only_compressed(report: &CompactReport) -> HashSet<u32> {
    use cleave::types::Rel;
    let mut found = HashSet::new();
    let Some(mut outer) = report.files.first() else {
        return found;
    };
    while COMPRESSION_WRAPPERS.contains(&outer.file_type.as_str()) {
        let mut contents = embedded_entries(report).filter(|file| {
            file.parent == Some(outer.id) && matches!(file.rel, Rel::Member | Rel::Unpacked)
        });
        let (Some(inner), None) = (contents.next(), contents.next()) else {
            break;
        };
        if !found.insert(inner.id) {
            break;
        }
        outer = inner;
    }
    found
}

/// Feature-extract and model-score a report's embedded files — the archive
/// members at depth > 0 — returning one evaluation per member the model could
/// score.
///
/// A member the model fails on is logged and left out: a gap in the table, not
/// a verdict. Nothing downstream may read an absent member as clean.
///
/// Per-member work is pure and runs in parallel: on reports with thousands of
/// embedded files (nested npm tarballs, fetched dependency trees), a serial pass
/// on one rayon worker — not cleave's analysis — would be the scan's wall-clock
/// tail. A member whose record is unchanged since the last scan of the report
/// rooted at `root_sha` reuses the model's reading from then (see
/// [`ScoreTable`]).
///
/// # Errors
/// The analysis was cancelled; the partial table is discarded.
fn score_embedded_files(
    report: &CompactReport,
    label: &str,
    needs: RawNeeds,
    parent: &ParsedReport,
    model: &Model,
    cancelled: Option<&AtomicBool>,
    adopted: &HashMap<String, crate::corpus_precheck::Verdict>,
) -> Result<Vec<EmbeddedFile>> {
    use rayon::prelude::*;
    let is_cancelled = || cancelled.is_some_and(|c| c.load(Ordering::Relaxed));
    let root_sha = report.files.first().map_or("", |f| f.sha.as_str());
    let table = ScoreTable::open(root_sha, model, needs);
    let scored_anew = AtomicBool::new(false);
    let only_compressed = only_compressed(report);
    let (scored, remembered): (Vec<EmbeddedFile>, Vec<_>) = parent
        // An adopted node is an identity placeholder. Its bytes were never
        // analyzed here, and the corpus already supplied its verdict.
        .member_inputs(
            embedded_entries(report)
                .filter(|f| f.rel != cleave::types::Rel::Fetched || !adopted.contains_key(&f.sha)),
        )
        .into_par_iter()
        .filter_map(|input| {
            let ef = input.file;
            if is_cancelled() {
                return None;
            }
            let key = table.as_ref().and_then(|t| t.key(ef));
            let known = key.and_then(|k| table.as_ref()?.get(k));
            let (entry, (mut decision, model_scores, skipped_models)) = match known {
                Some((stored, reading)) => (key.map(|k| (k, stored.clone())), reading),
                None => {
                    let parsed = input.parse(needs);
                    match read_member(model, ef, &parsed, only_compressed.contains(&ef.id)) {
                        Ok(reading) => {
                            scored_anew.store(true, Ordering::Relaxed);
                            (key.map(|k| (k, Stored::new(&reading))), reading)
                        }
                        // Not left out: the member keeps its place, unanalyzed
                        // by the model, so the trait floor below still reads
                        // its findings and the result is not settled. Never
                        // remembered, so the next scan tries again.
                        Err(error) => {
                            tracing::warn!(
                                container = label,
                                member = %ef.path,
                                error = format!("{error:#}"),
                                "member not scored by the model; graded on its findings alone"
                            );
                            (None, unscored_reading())
                        }
                    }
                }
            };
            // Trait floor on the member's own findings — a sparse, severe
            // dropper (the npm install-hook beacon lives in the embedded
            // package.json) is caught even when the container's findings
            // dilute it; the floored member then elevates the container.
            let floor = apply_trait_floor(
                &mut decision,
                &ef.findings,
                model.active_level(),
                model.grid_max(),
                model.cutoff(),
                ef.size,
                if ef.path.is_empty() { label } else { &ef.path },
            );
            let file = EmbeddedFile {
                id: u64::from(ef.id),
                sha256: ef.sha.clone(),
                path: archive_leaf(&ef.path).to_string(),
                file_type: ef.file_type.clone(),
                classification: decision.class,
                probability: decision.probability,
                threshold: decision.threshold,
                level: decision.level,
                model_scores,
                skipped_models,
                formula: ef.formula.clone().unwrap_or_default(),
                top_findings: ranked_findings(&ef.findings, Criticality::Suspicious, 3)
                    .into_iter()
                    .map(TopFinding::from)
                    .collect(),
                floor: Some(floor),
            };
            Some((file, entry))
        })
        .unzip();
    if is_cancelled() {
        bail!("analysis cancelled during embedded file processing");
    }
    let remembered: Vec<_> = remembered.into_iter().flatten().collect();
    tracing::debug!(
        container = label,
        members = scored.len(),
        remembered = remembered.len(),
        scored_anew = scored_anew.load(Ordering::Relaxed),
        "members scored"
    );
    // Rewritten only when a member was scored: an unchanged report leaves its
    // table as it is.
    if let Some(table) = table.filter(|_| scored_anew.load(Ordering::Relaxed)) {
        table.store(&remembered);
    }
    Ok(scored)
}

/// The model's reading of one archive member.
///
/// Models take how deep a file sits as evidence about it (those of feature ABI
/// 20 and before), and learned that a nested one is likelier benign: a script
/// convicted when it arrives alone could pass inside a tarball. Wrapping a file
/// is its sender's choice, so where a rule found something severe the member is
/// also read as if it had arrived alone, and the graver reading stands. A
/// member with no such finding keeps its one reading: with nothing but
/// placement to go on, the second only doubted images and web pages.
///
/// A file that is `only_compressed` (see [`only_compressed`]) was not placed
/// anywhere: it is always read as if it had arrived alone too, so compressing
/// a file does not clear it.
fn read_member(
    model: &Model,
    file: &CompactFile,
    parsed: &ParsedReport,
    only_compressed: bool,
) -> Result<(Decision, Vec<RouteScore>, Vec<SkippedRoute>)> {
    let read = |parsed: &ParsedReport| {
        let mut features = model.ctx().extract_from_parsed(parsed);
        model.spec().standardize(&mut features);
        model.predict_for_report_detailed(&file.file_type, &features, parsed)
    };
    let placed = read(parsed)?;
    if !only_compressed && ranked_findings(&file.findings, Criticality::Suspicious, 1).is_empty() {
        return Ok(placed);
    }
    let Some(alone) = parsed.unplaced() else {
        return Ok(placed);
    };
    let alone = read(&alone)?;
    Ok(if decision_outranks(&alone.0, &placed.0) {
        alone
    } else {
        placed
    })
}

/// Why a member carries no model reading: the model failed on it. Marks the
/// member so the result is not settled ([`is_settled`]).
const MODEL_FAILED: &str = "model failed";

/// The reading of a member the model failed on: unanalyzed, not clean.
fn unscored_reading() -> (Decision, Vec<RouteScore>, Vec<SkippedRoute>) {
    let decision = Decision {
        class: Classification::Benign,
        probability: 0.0,
        threshold: 0.0,
        level: Level::Manual,
    };
    let skipped = SkippedRoute {
        model: "all".to_string(),
        reason: MODEL_FAILED,
    };
    (decision, Vec::new(), vec![skipped])
}

/// Whether the model failed on any member, so its verdict rests on findings
/// alone.
fn any_unscored(members: &MemberEvals) -> bool {
    members
        .values()
        .any(|m| m.skipped_models.iter().any(|s| s.reason == MODEL_FAILED))
}

/// The response grade a caller's own false-positive budget asks for: the
/// class `shown` takes under it, beside the budget. Gates, report retention
/// and the upload all use the original analysis; only a measured model
/// marker can be re-thresholded for the caller.
fn response_grade(
    scored: &Scored,
    decision: &Decision,
    jury: &Jury,
    req: &ClassifyRequest<'_>,
) -> Option<(Classification, u16)> {
    let shown = jury.shown;
    let initial = scored.decisions.combined();
    let assigned = jury.review.is_some()
        || jury.openhash.as_ref().is_some_and(|o| o.moved_to.is_some())
        || *decision != initial
        || initial != scored.model
        || scored
            .floor
            .is_some_and(|f| f.class == shown.class && f.level == shown.level);
    req.response_fpr.map(|budget| {
        (
            response_class(shown, assigned, budget, req.model.grid_max()),
            budget,
        )
    })
}

/// Cap a hostile package verdict at suspicious when an explicit GUI launcher
/// is its only hostile member and nothing else is uncertain about it.
/// Returns the level it was capped to.
#[cfg(feature = "local-gui-canary")]
fn gui_cap(
    launcher: Option<u32>,
    scored: &Scored,
    prepared: &Prepared,
    llm: &super::llm::Interpreted,
    decision: &mut Decision,
    req: &ClassifyRequest<'_>,
) -> Option<Level> {
    let cap = (launcher.is_some_and(|id| {
        scored.members.iter().all(|(member_id, m)| {
            *member_id == u64::from(id) || m.classification != Classification::Hostile
        })
    }) && decision.class == Classification::Hostile
        && !any_unscored(&scored.members)
        && scored.floor.is_none()
        && prepared.fetch.records.is_empty()
        && cleave::yara_engine::yara_degradation().is_none()
        && llm.pending.is_none())
    .then(|| super::verdict::synthesized_level(req.model, Classification::Suspicious, true));
    if let Some(level) = cap {
        decision.class = Classification::Suspicious;
        decision.level = level;
        tracing::info!(
            path = req.label,
            sha256 = prepared
                .compact
                .files
                .first()
                .map_or("", |f| f.sha.as_str()),
            "package verdict capped for an explicit GUI launcher"
        );
    }
    cap
}

/// What the card's provenance rows say about the root. A fetched root has
/// none: `pkg`/`url` already printed the registry banner before the fetch.
fn card_provenance(req: &ClassifyRequest<'_>) -> CardProvenance {
    if req.root_fetch.is_some() {
        return CardProvenance::default();
    }
    CardProvenance {
        registry: req
            .root_registry
            .map(|provenance| crate::fetch::registry_summary(&provenance.record))
            .filter(|parts| !parts.is_empty())
            .map(|parts| parts.join(" \u{00b7} ")),
    }
}

/// The text render the caller's format asks for: the terminal card, the LLM
/// payload (`--format interpret`), or its unsanitized form (`--format tiny`).
fn render(
    prepared: &Prepared,
    deps: &[DepResult],
    mut card: CardHead<'_>,
    scored: &Scored,
    llm_context: Option<&str>,
    req: &ClassifyRequest<'_>,
) -> String {
    if req.needs.llm_view {
        // `--format interpret`: byte-for-byte the user message the live
        // `--llm` query sends — the sanitized render with its annotations
        // recategorized, without the system prompt.
        return interpret_user_message(llm_context.unwrap_or_default()).0;
    }
    let typed = &prepared.typed;
    let fetched = Fetched {
        edges: &prepared.fetch.records,
        deps,
        registries: &prepared.fetch.registries,
    };
    let index = &ReportIndex::new(typed);
    if req.terminal_card {
        // The terminal card covers the sample's own files; fetched payloads and
        // registry sidecars get their own account below it.
        let own: Vec<&FileAnalysis> = typed
            .files
            .iter()
            .filter(|file| !scored.external.contains(&file.id))
            .collect();
        card.provenance = card_provenance(req);
        let dependencies = dependency_cards(fetched, typed, index, card.cleared());
        return terminal_card(&own, &card, &scored.members, dependencies);
    }
    // The tiny format gives external findings their own appendix.
    let mut rendered = crate::interpret::payload::render(typed);
    if let Some(appendix) = render_dependency_context(fetched, typed, index) {
        rendered.push_str(&appendix);
    }
    rendered
}

/// The findings of a report's root file — the ones that describe the artifact
/// scan was asked about, as opposed to its members.
pub(super) fn root_findings(report: &CompactReport) -> &[CompactTrait] {
    report.files.first().map_or(&[], |f| &f.findings)
}

/// Whether registry metadata is external context that needs grafting beneath
/// the root. A metadata-only package fallback already analyzes the registry
/// document as its root and must not receive a duplicate sidecar node.
pub(super) fn root_needs_registry_graft(report: &cleave::AnalysisReport) -> bool {
    report
        .files
        .first()
        .is_none_or(|file| file.file_type != "registry")
}

/// One confirmed hostile/suspicious fetched dependency, ready to pin back onto
/// the file that declared it: the declaring file and reference byte, plus the
/// dependency's identity — locator (PURL/URL), content sha, sniffed file type,
/// and class.
struct DepBackref {
    source_sha: Option<String>,
    source_offset: Option<u64>,
    source_len: u64,
    locator: String,
    dep_sha: String,
    dep_type: String,
    class: Classification,
    /// Why, in the corpus's own words, when this verdict was adopted rather than
    /// computed here — the stored reason, else its strongest finding. `None` for
    /// a dependency this scan analyzed itself: its traits are already in the
    /// report, a `!!`-path away, and repeating one in the backref prose would be
    /// the same fact twice.
    detail: Option<String>,
}

/// Pin a fetched dependency's verdict onto the file that declared it — a synthetic
/// trait at the reference's byte span naming the dependency (purl), its content sha,
/// and its class — then roll that trait up every containing archive to the depth-0
/// root, exactly as cleave propagates a member's own traits.
///
/// Without the roll-up the verdict lands only on the manifest (depth > 0), so
/// depth-0-scoped consumers — a triage query's `max_crit`, a caller's `Detected()`
/// heuristic — miss a package whose malice lives entirely in a fetched dependency
/// (a benign wrapper around a hostile transitive dep). The declaring file cites the
/// reference byte span; rolled-up ancestors carry the verdict without a cross-file
/// span. Compact paths nest with `!!`, so an ancestor is any file whose path is a
/// `!!`-boundary prefix of the declaring file's.
///
/// `declaring` indexes the files whose content is the declaring file's;
/// `by_path` indexes every file by its compact path. A backref whose declaring
/// file is unknown or absent from the report still names a flagged dependency
/// of this artifact, so it is pinned to the root (without a span) and logged,
/// never dropped.
///
/// The description names the dependency for readers. The structured
/// `dep` field carries its locator, digest and type for attribution.
/// Neither belongs in the file LLM's input.
fn inject_dependency_backref(
    report: &mut CompactReport,
    backref: &DepBackref,
    declaring: &[usize],
    by_path: &HashMap<String, Vec<usize>>,
) {
    // Only suspicious-or-worse dependencies are backreffed.
    let (crit, sev) = match backref.class {
        Classification::Hostile => (Criticality::Hostile.rank(), "Malicious"),
        Classification::Suspicious | Classification::Benign => {
            (Criticality::Suspicious.rank(), "Suspicious")
        }
    };
    let mut desc = format!(
        "{sev} dependency: {} | {}",
        backref.locator, backref.dep_sha
    );
    if let Some(detail) = &backref.detail {
        desc.push_str(" — ");
        desc.push_str(detail);
    }
    let finding = |ev: Vec<[u64; 2]>| cleave::types::CompactTrait {
        id: DEP_VERDICT_TRAIT_ID.to_string(),
        criticality: crit,
        description: desc.clone(),
        dep: Some(cleave::types::CompactDep {
            locator: backref.locator.clone(),
            sha: backref.dep_sha.clone(),
            file_type: backref.dep_type.clone(),
        }),
        ev,
        ..cleave::types::CompactTrait::default()
    };

    let Some(&first) = declaring.first() else {
        tracing::warn!(
            dependency = %backref.locator,
            dependency_sha256 = %backref.dep_sha,
            declared_in = backref.source_sha.as_deref().unwrap_or_default(),
            "declaring file of a flagged dependency is not in the report; pinned to the root",
        );
        if let Some(root) = report.files.first_mut() {
            root.findings.push(finding(Vec::new()));
        }
        return;
    };
    // The precise declaring file cites the reference byte span; a rolled-up
    // ancestor carries the verdict without a (meaningless) cross-file span.
    let span = [backref.source_offset.unwrap_or(0), backref.source_len];
    let decl_path = report.files[first].path.clone();
    let ancestors = decl_path
        .char_indices()
        .filter_map(|(cut, _)| {
            let (container, rest) = decl_path.split_at_checked(cut)?;
            rest.starts_with(ARCHIVE_DELIMITER)
                .then(|| by_path.get(container))
                .flatten()
        })
        .flatten()
        .copied();
    let mut targets: Vec<usize> = declaring.iter().copied().chain(ancestors).collect();
    targets.sort_unstable();
    targets.dedup();
    for i in targets {
        let ev = if declaring.contains(&i) {
            vec![span]
        } else {
            Vec::new()
        };
        report.files[i].findings.push(finding(ev));
    }
}

/// Pin every backref onto `report` (see [`inject_dependency_backref`]). The
/// report is indexed once, not searched per backref: an archive declaring many
/// flagged dependencies would otherwise cost backrefs × files.
fn inject_dependency_backrefs(report: &mut CompactReport, backrefs: &[DepBackref]) {
    if backrefs.is_empty() {
        return;
    }
    let mut by_sha: HashMap<String, Vec<usize>> = HashMap::new();
    let mut by_path: HashMap<String, Vec<usize>> = HashMap::new();
    for (i, file) in report.files.iter().enumerate() {
        by_sha.entry(file.sha.clone()).or_default().push(i);
        by_path.entry(file.path.clone()).or_default().push(i);
    }
    for backref in backrefs {
        let declaring = backref
            .source_sha
            .as_deref()
            .and_then(|sha| by_sha.get(sha))
            .map_or(&[][..], Vec::as_slice);
        inject_dependency_backref(report, backref, declaring, &by_path);
    }
}

/// Trait id for the synthetic finding [`inject_dependency_backref`] pins onto a
/// manifest that declared a hostile or suspicious dependency.
const DEP_VERDICT_TRAIT_ID: &str = "fetch/dependency-verdict";

/// The decision an adopted corpus verdict carries at this deploy's level.
///
/// `fires_at` is the same measured quantity [`Decision::level`] holds — the
/// tightest false-positive budget at which these bytes grade hostile — so the
/// rule that turns it into a class is the model's own [`verdict_for_level`],
/// never a second implementation of it. There is no probability: no model ran
/// here. `class` is what elevation and the backref read, and `level` is what
/// travels onward, so the missing score costs nothing but a tie-break, which
/// an adopted verdict should lose anyway.
///
/// `None` in manual-threshold mode, where no level table applies and no honest
/// class can be derived — the same answer `decide` gives for that case.
fn adopted_decision(fires_at: Level, active_level: Option<u16>, grid_max: u16) -> Option<Decision> {
    let class = match fires_at {
        Level::Clean => Classification::Benign,
        Level::At(fired) => crate::model::verdict_for_level(fired, active_level?, grid_max),
        Level::Manual => return None,
    };
    Some(Decision {
        class,
        probability: 0.0,
        threshold: 0.0,
        level: fires_at,
    })
}

/// An adopted verdict's decision, with any review of it applied.
///
/// A review's ruling holds for a dependency as for the file itself, settled
/// against the hostile rules its answer names: a dual-use one is held at
/// suspicious, never passed up as hostile.
fn settled_decision(verdict: &crate::corpus_precheck::Verdict, model: &Model) -> Option<Decision> {
    if verdict.reviewed == Some(crate::hopper::ReviewLabel::Good) {
        return adopted_decision(Level::Clean, model.active_level(), model.grid_max());
    }
    let mut decision = adopted_decision(verdict.fires_at, model.active_level(), model.grid_max())?;
    let levels = crate::interpret::LevelContext {
        fired: decision.level,
        active: model.active_level(),
        grid_max: model.grid_max(),
    };
    let hostile = crate::remote::hostile_rules(&verdict.findings);
    if let Some(label) = verdict.reviewed
        && let Some(moved) =
            crate::remote::settle((decision.class, decision.level), label, hostile, levels)
    {
        (decision.class, decision.level) = moved;
    }
    Some(decision)
}

/// What an adopted verdict says for itself: the corpus's own sentence, else the
/// id of its strongest finding. A dependency skipped on the corpus's word has no
/// traits in this report to point at, so without this the backref would name a
/// malicious package and offer nothing behind the claim.
fn adopted_detail(v: &crate::corpus_precheck::Verdict) -> Option<String> {
    if let Some(reason) = v.reason.as_deref().map(str::trim).filter(|r| !r.is_empty()) {
        return Some(reason.to_string());
    }
    v.findings.iter().max_by_key(|f| f.crit).map(|f| {
        f.desc
            .as_deref()
            .filter(|desc| !desc.is_empty())
            .unwrap_or(&f.id)
            .to_owned()
    })
}

/// Count a report's findings by criticality — the root file's own findings,
/// which are the ones that describe the artifact scan was asked about.
#[must_use]
fn count_findings(report: &CompactReport) -> FindingCounts {
    let mut counts = FindingCounts::default();
    for f in root_findings(report) {
        match compact_crit(f) {
            Criticality::Hostile => counts.hostile += 1,
            Criticality::Suspicious => counts.suspicious += 1,
            Criticality::Notable => counts.notable += 1,
            _ => counts.baseline += 1,
        }
    }
    counts
}

/// Up to five findings that explain `classification`: hostile ones for a
/// hostile verdict, suspicious ones otherwise or when none is hostile.
#[must_use]
fn extract_top_findings(
    findings: &[CompactTrait],
    classification: Classification,
) -> Vec<TopFinding> {
    const SHOWN: usize = 5;
    let mut relevant = Vec::new();
    if classification == Classification::Hostile {
        relevant = ranked_findings(findings, Criticality::Hostile, SHOWN);
    }
    if relevant.is_empty() {
        relevant = ranked_findings(findings, Criticality::Suspicious, SHOWN);
    }
    relevant.into_iter().map(TopFinding::from).collect()
}

/// Structural-integrity counts for a compact report. All zero on a well-formed
/// report; each non-zero field is logged once (not per finding) as a
/// producer-side signal. One HashSet scan over findings — negligible beside
/// model inference.
#[derive(Debug, Default, PartialEq, Eq)]
struct ReportIntegrity {
    /// `from[].file` entries that don't resolve to an emitted file id — the
    /// trait then renders downstream (hopper and its front ends) with no file context.
    dangling_refs: usize,
    /// `role:sidecar` files with no `pid`. A sidecar is metadata *about* a
    /// parent node, so an absent parent means it describes nothing.
    orphan_sidecars: usize,
}

/// Verify the compact report's structural invariants and return the counts so
/// callers and tests can assert on them. A finding's `from[].file` entries index
/// into `files[]`; if a member is dropped or renumbered without remapping these,
/// the index dangles and the trait renders downstream (hopper and its front ends) with no file
/// context. A `role:sidecar` must also name a parent (see [`ReportIntegrity`]).
/// We can't repair these here, but a producer-side log turns each into a visible
/// signal instead of a mystery on the rendering side.
fn validate_report_references(label: &str, report: &CompactReport) -> ReportIntegrity {
    let ids: HashSet<u32> = report.files.iter().map(|f| f.id).collect();

    let mut integ = ReportIntegrity::default();
    let mut ref_sample: Vec<String> = Vec::new();
    for file in &report.files {
        // Invariant 3: a sidecar must describe a parent node.
        if matches!(file.role, cleave::types::Role::Sidecar) && file.parent.is_none() {
            integ.orphan_sidecars += 1;
        }
        for finding in &file.findings {
            // `from` holds both the inherited source and cross-file composite
            // members, so every entry must name a file in this report.
            for s in &finding.from {
                if !ids.contains(&s.file) {
                    integ.dangling_refs += 1;
                    if ref_sample.len() < 3 {
                        ref_sample.push(format!("{}->#{}", finding.id, s.file));
                    }
                }
            }
        }
    }

    if integ.dangling_refs > 0 {
        tracing::error!(
            label,
            dangling = integ.dangling_refs,
            files = report.files.len(),
            examples = %ref_sample.join(", "),
            "compact report integrity: cross-file references point at file ids not in files[]; \
             affected traits will render without file context downstream"
        );
    }
    if integ.orphan_sidecars > 0 {
        tracing::error!(
            label,
            orphan_sidecars = integ.orphan_sidecars,
            "compact report integrity: role:sidecar files without a pid; a sidecar must \
             describe a parent node"
        );
    }
    integ
}

#[cfg(test)]
mod tests;
