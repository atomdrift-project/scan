//! The classification pipeline: one analyzed report in, one verdict out.
//!
//! `classify_report` runs five stages, each returning what the next reads:
//! `prepare` (finalize, fetch and graft references, compact), `score` (the
//! model on the root and every member), `grade_dependencies`, `interpret` (the
//! LLM's second opinion), and `render`.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use anyhow::{Result, bail};
use cleave::types::{CompactFile, CompactReport, CompactTrait, Facts};
use cleave::{AnalysisReport, Criticality, FileAnalysis};
use fletch::fetch::FetchRecord;

use super::render_cards::{
    CardHead, CardProvenance, raised_by, render_terminal_context, render_terminal_fetch_context,
};
use super::render_context::{
    Fetched, Primary, ReportIndex, interpret_user_message, render_dependency_context,
    render_interpret_context,
};
use super::retention::{apply_report_retention, kept_members};
use super::score_memo::{ScoreTable, Stored};
use super::v8::{Inputs as UploadInputs, Listed, LlmGate, OwnReading, UploadDoc};
use super::verdict::{
    apply_trait_floor, cleared_level, decision_outranks, graver, interpreted_level, softened_level,
    worst_member, worst_member_floor, worst_member_model,
};
use super::{
    ARCHIVE_DELIMITER, DepResult, EmbeddedFile, FindingCounts, FloorDecision, HopperRoute,
    MemberEvals, Reason, ScanResult, StoredReport, TopFinding, archive_leaf, compact_crit,
    now_rfc3339,
};
use crate::explain::ShapImportance;
use crate::features::{ExtractContext, ParsedReport, RawNeeds};
use crate::hopper::ReviewLabel;
use crate::interpret::{Admitted, Graded, Interpretation, LlmGrade};
use crate::model::{Classification, Decision, Level, Model, RouteScore, SkippedRoute};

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
    pub model: &'a Model,
    pub shap: Option<&'a ShapImportance>,
    pub cancellation: Option<&'a Arc<AtomicBool>>,
    /// Render the terminal card rather than the plain payload view.
    pub terminal_card: bool,
    pub interpret: Option<&'a crate::interpret::InterpretConfig>,
    pub fetch: crate::fetch::FetchPolicy,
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
            model,
            shap: None,
            cancellation: None,
            terminal_card: false,
            interpret: None,
            fetch: crate::fetch::FetchPolicy::default(),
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
    /// (`dependency_results`) for hopper renewal. Without this — or one of the
    /// render/LLM surfaces above — a scan drops them unread, so the capture
    /// and the per-dependency model pass are skipped entirely.
    pub deps_for_upload: bool,
    /// Build the version 8 body a hopper renewal sends
    /// ([`ScanResult::upload`]), and one for each dependency graded.
    pub upload: bool,
    /// Name every archive member, analyzed or not, in that body
    /// (`--all-members`). Only the CLI's output writes them; an upload never
    /// does.
    pub all_members: bool,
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
    /// The uplink second opinion on a flagged verdict.
    pub uplink: Duration,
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
    pub(crate) fn parts(&self) -> [(&'static str, Duration); 7] {
        [
            ("finalize", self.finalize),
            ("fetch+graft", self.fetch),
            ("features+model", self.features),
            ("interpret", self.interpret),
            ("uplink", self.uplink),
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
    let cpu_lease = req.cpu_lease.take();
    let needs = req.needs;

    let mut prepared = prepare(report, &req);
    if req.cancellation.is_some_and(|c| c.load(Ordering::Relaxed)) {
        bail!("analysis cancelled during reference fetching");
    }
    // Fetch discovery is finished; release the retained input before inference
    // and the potentially slow LLM round trip.
    drop(req.root_bytes.take());
    let (mut scored, dependency_results) = score_and_grade(&mut prepared, &req)?;
    let index = ReportIndex::new(&prepared.typed);
    // Pinned only now, after featurization: a backref is a conclusion about
    // *another* artifact, and fed as a feature of this one it would teach the
    // model that declaring dependencies is itself malicious.
    inject_dependency_backrefs(&mut prepared.compact, &std::mem::take(&mut scored.backrefs));
    let top_findings =
        extract_top_findings(root_findings(&prepared.compact), scored.decision.class);

    let root = prepared.compact.files.first();
    let sha256 = root.map_or_else(String::new, |f| f.sha.clone());
    let fetched = Fetched {
        edges: &prepared.fetch.records,
        deps: &dependency_results,
        registries: &prepared.fetch.registries,
    };
    let mut decision = scored.decision;
    let interpret_started = Instant::now();
    let llm = interpret(
        &prepared.typed,
        &index,
        fetched,
        &sha256,
        decision,
        &req,
        cpu_lease,
    );
    if let Some(Interpretation::Graded(graded)) = &llm.interpretation {
        blend_interpretation(
            req.label,
            req.model,
            graded,
            &mut decision.class,
            &mut decision.probability,
            &mut decision.level,
        );
    }

    // The rules this analysis ran under, read once so the juror, the upload
    // and the stored report name the same ones.
    let installed = crate::corpus_precheck::installed_traits();
    let uplink_started = Instant::now();
    let (ml, hostile) = (scored.decision.level, hostile_rules(&prepared.typed));
    let (uplink, uplink_reason, shown) =
        uplink_opinion(&sha256, &decision, ml, hostile, installed.as_ref(), &req);
    let review = uplink.as_ref().and_then(|opinion| opinion.verdict.reviewed);

    let render_started = Instant::now();
    let rendered_context = if needs.render_context {
        let card = CardHead {
            decision: &shown,
            own: scored.root.verdict.class,
            raised_by: uplink_note(review, shown.class, decision.class),
            review,
            reasons: &scored.reasons,
            interpretation: llm.interpretation.as_ref(),
            uplink_reason: uplink_reason.as_deref(),
            sha256: &sha256,
            label: req.label,
            bloom_mark: req.bloom_mark,
            provenance: CardProvenance::default(),
        };
        render(
            &prepared.typed,
            &index,
            fetched,
            card,
            &scored.members,
            llm.context.as_deref(),
            &req,
        )
    } else {
        String::new()
    };
    let store_started = Instant::now();

    let root = prepared.compact.files.first();
    let file_type = root.map_or_else(|| "unknown".to_string(), |f| f.file_type.clone());
    let size_bytes = root.map_or(0, |f| f.size);
    let formula = root.and_then(|f| f.formula.clone()).unwrap_or_default();
    // Retention rubric: everything above — featurization, the model, the
    // embedded pass, renders — consumed the complete report; what remains is
    // what gets stored (hopper bodies, JSON output). Sub-signal member nodes
    // are the bulk of that weight and nobody reads them again, so they are
    // dropped here (see `apply_report_retention`).
    let mut compact = prepared.compact;
    // The members the stored report and the upload keep, chosen from the
    // complete report. Every member is already folded into the verdict.
    let kept = kept_members(&compact, |id| {
        scored.members.get(&u64::from(id)).map(|m| m.classification)
    });
    // The upload reads the complete report too: every member's reading is
    // folded into its containers before retention drops any of them.
    let mut upload = if needs.upload {
        let root_purl = root_purl(&req, &compact, &sha256);
        UploadDoc::new(&UploadInputs {
            report: &compact,
            root: scored.root,
            root_mods: &scored.model_scores,
            root_skip: &scored.skipped_models,
            members: &scored.members,
            kept: &kept,
            every: needs.all_members,
            listed: &prepared.listed,
            records: &prepared.fetch.records,
            root_purl: root_purl.as_ref(),
            level: req.model.active_level(),
            traits: installed.as_ref(),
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
        &prepared.fetch.records,
        &compact,
        llm.pending.is_some(),
    );
    apply_report_retention(&mut compact, &kept);
    // The model has read every fact it featurizes from; what is stored keeps
    // only those, named by the report's `fp`.
    compact.retain_model_facts();
    let cleave = StoredReport::new(&compact, installed.as_ref());
    if let Some(doc) = &mut upload {
        doc.attach_reports(&compact);
    }
    drop(compact);

    let ended = Instant::now();
    let phase = PhaseTimings {
        finalize: prepared.fetch_started.duration_since(started),
        fetch: prepared.fetch_ended.duration_since(prepared.fetch_started),
        features: interpret_started.duration_since(prepared.fetch_ended),
        interpret: uplink_started.duration_since(interpret_started),
        uplink: render_started.duration_since(uplink_started),
        render: store_started.duration_since(render_started),
        store: ended.duration_since(store_started),
        total: ended.duration_since(started),
    };
    Ok(ClassifiedReport {
        phase,
        settled: settled.then(|| std::mem::take(&mut prepared.fetch.shown)),
        result: ScanResult {
            classification: shown.class,
            dependency_attention: crate::fetch::dependency_attention(&prepared.fetch.records),
            probability: decision.probability,
            threshold: decision.threshold,
            level: shown.level,
            version: String::new(),
            analyzed_at: String::new(),
            cleave: Some(cleave),
            pids: None,
            deleted: None,
            path: req.label.to_string(),
            finding_counts: scored.finding_counts,
            formula,
            reasons: scored.reasons,
            top_findings,
            file_type,
            size_bytes,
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
            bloom_mark: req.bloom_mark,
            uplink,
            uplink_reason,
            hopper_route: HopperRoute::Normal,
            model: scored.model,
            floor: scored.floor,
            upload,
        },
    })
}

/// Score the root and grade its fetched dependencies, concurrently: each is
/// read from its own report, neither reads the other, and each has a serial
/// stretch (a large report's parse, a route's first load) the other fills.
fn score_and_grade(
    prepared: &mut Prepared,
    req: &ClassifyRequest<'_>,
) -> Result<(Scored, Vec<DepResult>)> {
    let dependencies = std::mem::take(&mut prepared.fetch.dependencies);
    let prepared = &*prepared;
    let (scored, graded) = std::thread::scope(|scope| {
        let (registries, model, cancellation, upload) = (
            &prepared.fetch.registries,
            req.model,
            req.cancellation,
            req.needs.upload,
        );
        let grading = scope.spawn(move || {
            grade_dependencies(dependencies, registries, model, cancellation, upload)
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
                    reference.kind == "dependency" && reference.locator.starts_with("pkg:github/")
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
/// analyzed in full, and no LLM opinion still owed.
fn is_settled(
    label: &str,
    records: &[FetchRecord],
    compact: &CompactReport,
    llm_pending: bool,
) -> bool {
    let fetches_settled = crate::fetch::settled(records);
    let unfinished_files = compact
        .files
        .iter()
        .filter(|file| crate::analysis_cache::unfinished(&file.analysis_gaps))
        .count();
    let settled = fetches_settled && !llm_pending && unfinished_files == 0;
    tracing::debug!(
        path = label,
        settled,
        fetches_settled,
        unfinished_files,
        llm_pending,
        "whether another run would reach this result"
    );
    settled
}

/// How many distinct hostile rules fired anywhere in `report`, members and
/// fetched dependencies included: what a review that cleared the file has to
/// answer to. One rule firing on a dozen members is one rule.
fn hostile_rules(report: &AnalysisReport) -> usize {
    report
        .files
        .iter()
        .flat_map(|file| &file.findings)
        .filter(|finding| finding.crit >= Criticality::Hostile)
        .map(|finding| finding.id.as_str())
        .collect::<HashSet<_>>()
        .len()
}

/// What the card's banner says of Uplink's part in a verdict it moved from
/// `local` to `shown`. A review's mark on the stamp already says who settled
/// it, so only a cleared file the rules still contest is spelled out.
fn uplink_note(
    review: Option<ReviewLabel>,
    shown: Classification,
    local: Classification,
) -> Option<String> {
    match review {
        Some(ReviewLabel::Good) if shown != Classification::Benign => {
            Some("cleared by review".to_string())
        }
        Some(_) => None,
        None => (shown > local).then(|| "via Uplink".to_string()),
    }
}

/// The Uplink juror: what Atomdrift Uplink says of this file, weighed against
/// `decision` under the installed rules `ours` ([`crate::remote::weigh`]).
/// `ml` is where ML alone fired.
///
/// A file this run flags (suspicious or hostile, or marked by the bloom
/// filters) is asked about; any other is weighed only against an answer this
/// run already holds, so its digest is not sent for nothing. Uplink lends the
/// card its reason when it moved the verdict, or when no LLM was asked. An
/// answer a review settled is not weighed: the review's label decides, against
/// the `hostile` distinct hostile rules that fired here
/// ([`crate::remote::settle`], [`hostile_rules`]).
///
/// Also returns the run's verdict: where the juror moved `decision`, beside
/// the model's numbers, which `decision` keeps as the model and the LLM left
/// them.
fn uplink_opinion(
    sha256: &str,
    decision: &Decision,
    ml: Level,
    hostile: usize,
    ours: Option<&crate::corpus_precheck::InstalledTraits>,
    req: &ClassifyRequest<'_>,
) -> (Option<crate::remote::Opinion>, Option<String>, Decision) {
    use crate::output::BloomMark;
    if sha256.is_empty() {
        return (None, None, *decision);
    }
    let marked = req
        .bloom_mark
        .is_some_and(|mark| mark == BloomMark::Sighted || mark.is_known_bad());
    let verdict = if marked || decision.class != Classification::Benign {
        crate::remote::second_opinion(sha256)
    } else {
        crate::remote::remembered(sha256)
    };
    let Some(verdict) = verdict else {
        return (None, None, *decision);
    };
    let levels = crate::interpret::LevelContext {
        fired: ml,
        active: req.model.active_level(),
        grid_max: req.model.grid_max(),
    };
    let local = (decision.class, decision.level);
    let moved_to = match verdict.reviewed {
        Some(label) => crate::remote::settle(local, label, hostile, levels),
        None => crate::remote::weigh(local, &verdict, ours, levels),
    };
    tracing::info!(
        path = req.label,
        sha256,
        local = ?decision.class,
        remote = ?verdict.fires_at,
        reviewed = ?verdict.reviewed,
        hostile_rules = hostile,
        theirs = verdict.traits_version.as_deref().unwrap_or_default(),
        theirs_at = verdict.traits_at.as_deref().unwrap_or_default(),
        theirs_feed = verdict.feed.as_deref().unwrap_or_default(),
        mine = ours.map_or("", |ours| ours.commit.as_str()),
        mark = ?req.bloom_mark,
        moved_to = ?moved_to,
        "Uplink juror weighed its answer"
    );
    let reason = verdict
        .reason
        .clone()
        .or_else(|| verdict.findings.iter().find_map(|f| f.desc.clone()))
        .filter(|reason| {
            (moved_to.is_some() || req.interpret.is_none()) && !reason.trim().is_empty()
        });
    let (class, level) = moved_to.unwrap_or((decision.class, decision.level));
    let shown = Decision {
        class,
        level,
        ..*decision
    };
    (
        Some(crate::remote::Opinion { verdict, moved_to }),
        reason,
        shown,
    )
}

/// The report after cleave's finalize, reference fetching and grafting: what
/// featurization and every later stage read.
struct Prepared {
    /// The typed report: kept whole only when a later stage renders it.
    typed: AnalysisReport,
    compact: CompactReport,
    /// The sample's own files, captured before fetched content was grafted on.
    own_shas: HashSet<String>,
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
    let keep_typed = needs.render_context || needs.llm_view || req.interpret.is_some();
    // Read before the pipeline consumes `report`: whether cleave produced this
    // analysis or replayed it from its cache is the difference between a
    // request that did the work and one that did not.
    let analysis_cached = report.cache_hit;
    // Captured before `finalize()` clears `archive_contents`.
    let listed: Vec<Listed> = if needs.all_members {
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
    report.finalize();
    // The sha256s of the sample's own files, captured before fetching grafts any
    // external payload onto report.files. The sample's own verdict is featurized
    // from these alone: fetched content is external — reached via a reference —
    // and may *escalate* the verdict through the per-file embedded path, but must
    // never dilute the sample's own aggregate (a benign fetched dependency would
    // otherwise mask a hostile manifest).
    let own_shas: HashSet<String> = report.files.iter().map(|f| f.sha256.clone()).collect();
    // Fetch the external references the analysis surfaced and graft each payload
    // into report.files as a uniform node — after finalize() (which populates
    // files[] and the per-file declared references) and before featurization, so
    // fetched content feeds the verdict like any other file. Off unless the
    // policy selects a kind.
    //
    // Standalone per-dependency captures (and their grading) exist for hopper
    // uploads, the LLM query payload, and the rendered dependency appendix. When
    // none of those consumers is active — a plain JSON scan with no upload
    // target — skip the capture up front.
    let capture_deps = needs.deps_for_upload || keep_typed;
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
    // after `orchestrate` (so the registry node sits outside the sample's own
    // `own_shas` aggregate, like other grafted content) and before `strip` (so a
    // package composite's `trait_refs` keep their building-block traits).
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
        own_shas,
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

/// The model's verdict on the root and on every member, and what follows from
/// them: the elevated decision, and the dependency verdicts to pin back onto
/// the files that declared them.
struct Scored {
    /// The verdict: the root's, floored, raised by its worst member or adopted
    /// dependency verdict.
    decision: Decision,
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
    let ctx = model.ctx();
    let compact = &prepared.compact;
    // Parse the report once with every optional raw input any route scoring
    // it reads, then share it across the root and embedded-file passes.
    let needs = model.raw_needs(compact.files.iter().map(|f| f.file_type.as_str()));
    // The sample's own decision featurizes its own files only. With nothing
    // fetched this is the whole report; otherwise drop the grafted payloads so
    // they can't dilute the aggregate (they still classify individually via the
    // embedded pass over the full report, where a hostile one elevates).
    let fetched = !prepared.fetch.records.is_empty();
    let parsed =
        ParsedReport::from_compact_report(compact, needs, fetched.then_some(&prepared.own_shas));
    let mut raw_features = ctx.extract_from_parsed(&parsed);
    let nonzero = raw_features.iter().filter(|&&v| v != 0.0).count();
    let expected = model.spec().total_features();
    if raw_features.len() != expected {
        bail!(
            "feature vector length mismatch: got {} expected {} — model/feature_spec out of sync",
            raw_features.len(),
            expected,
        );
    }
    // SHAP explanations use raw (unstandardized) values, so explain first, then
    // standardize in place for `predict()`.
    let reasons = req
        .shap
        .map(|s| s.explain(&raw_features))
        .unwrap_or_default();
    model.spec().standardize(&mut raw_features);

    // The cleave file_type drives ensemble routing.
    let root = compact.files.first();
    let file_type = root.map_or("unknown", |f| f.file_type.as_str());
    let (mut decision, model_scores, skipped_models) =
        model.predict_for_report_detailed(file_type, &raw_features, &parsed)?;
    let finding_counts = count_findings(compact);
    tracing::debug!(
        path = %label,
        file_type = %file_type,
        classification = ?decision.class,
        probability = format!("{:.4}", decision.probability),
        threshold = format!("{:.4}", decision.threshold),
        features_nonzero = nonzero,
        features_total = expected,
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
        root_findings(compact),
        model.active_level(),
        model.grid_max(),
        label,
    );
    let root = OwnReading {
        verdict: decision,
        model: root_model,
        floor: root_floor,
    };

    // Every embedded file (depth > 0) is scored on its own and may elevate the
    // parent. A count cap here would make the result depend on archive ordering
    // and permit a hostile tail member to evade elevation.
    let entries: Vec<&CompactFile> = embedded_entries(compact).collect();
    let mut members = MemberEvals::new();
    for ef in score_embedded_files(
        &entries,
        compact.files.first().map_or("", |f| f.sha.as_str()),
        label,
        needs,
        ctx,
        model,
        req.cancellation.map(Arc::as_ref),
    )? {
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
    let model_decision = worst_member_model(&members)
        .into_iter()
        .chain(adopted.iter().copied())
        .filter(|candidate| decision_outranks(candidate, &root_model))
        .reduce(graver)
        .unwrap_or(root_model);
    let floor = match (root_floor, worst_member_floor(&members)) {
        (Some(root), Some(member)) => Some(root.worse_of(member)),
        (floor, None) | (None, floor) => floor,
    };

    // Elevate the container by its worst member and by any adopted dependency
    // verdict, so a hostile dependency weighs the same whether this scan
    // computed the verdict or the corpus handed it over.
    let elevated = worst_member(&members)
        .into_iter()
        .chain(adopted)
        .filter(|worst| decision_outranks(worst, &decision))
        .reduce(graver);
    if let Some(worst) = elevated {
        tracing::info!(
            path = %label,
            original_probability = format!("{:.4}", decision.probability),
            elevated_probability = format!("{:.4}", worst.probability),
            elevated_classification = ?worst.class,
            elevated_threshold = format!("{:.4}", worst.threshold),
            "elevated archive classification due to embedded file",
        );
        decision = worst;
    }

    Ok(Scored {
        decision,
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
        .filter_map(|(sha, v)| {
            let mut d = adopted_decision(v.fires_at, model.active_level(), model.grid_max())?;
            // A review's ruling holds for a dependency as for the file itself:
            // a dual-use one is held at suspicious, never passed up as hostile.
            let levels = crate::interpret::LevelContext {
                fired: d.level,
                active: model.active_level(),
                grid_max: model.grid_max(),
            };
            if let Some(label) = v.reviewed
                && let Some(moved) = crate::remote::settle((d.class, d.level), label, 0, levels)
            {
                (d.class, d.level) = moved;
            }
            Some((d, sha.as_str(), v))
        })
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
fn grade_dependencies(
    dependencies: Vec<crate::fetch::FetchedDependency>,
    registries: &[crate::fetch::DependencyRegistry],
    model: &Model,
    cancellation: Option<&Arc<AtomicBool>>,
    upload: bool,
) -> Result<Vec<DepResult>> {
    use rayon::prelude::*;
    let installed = upload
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
            let (graded, upload) = match serde_json::from_str::<CompactReport>(&dep.raw) {
                Ok(mut report) => {
                    let graded = classify_dependency(&report, &dep.locator, model, cancellation)?;
                    let kept = kept_members(&report, |id| {
                        graded
                            .as_ref()
                            .and_then(|g| g.members.get(&u64::from(id)))
                            .map(|m| m.classification)
                    });
                    // Its own upload, read like the root's: from the complete
                    // report, before retention.
                    let mut upload = graded
                        .as_ref()
                        .filter(|_| upload)
                        .and_then(|g| {
                            let root_purl = fletch::purl::Purl::parse(&dep.locator)
                                .ok()
                                .or_else(|| fletch::purl::Purl::from_url(&dep.locator));
                            UploadDoc::new(&UploadInputs {
                                report: &report,
                                root: g.root,
                                root_mods: &g.mods,
                                root_skip: &g.skip,
                                members: &g.members,
                                kept: &kept,
                                every: false,
                                listed: &[],
                                records: &[],
                                root_purl: root_purl.as_ref(),
                                level: model.active_level(),
                                traits: installed.as_ref(),
                            })
                        });
                    // Same retention rubric as the root report: grading consumed
                    // the complete report; the stored body keeps only the nodes
                    // and facts someone will read again.
                    apply_report_retention(&mut report, &kept);
                    report.retain_model_facts();
                    if let Some(doc) = &mut upload {
                        doc.attach_reports(&report);
                    }
                    (graded, upload)
                }
                Err(error) => {
                    // No verdict rather than an invented one; its bytes and
                    // provenance still go to hopper, which can analyze them.
                    tracing::warn!(locator = %dep.locator, %error, "dependency report does not parse; not graded");
                    (None, None)
                }
            };
            let (verdict, members) = graded.map_or((None, MemberEvals::new()), |g| {
                (Some(g.decision), g.members)
            });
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
                upload,
            })
        })
        .collect()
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

    // The container's own verdict. No own_shas filtering: this report is the one
    // cleave produced for the dependency's bytes alone, before anything was
    // grafted onto it, so every file in it is the dependency's own.
    let parsed = ParsedReport::from_compact_report(report, needs, None);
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
        root_findings(report),
        model.active_level(),
        model.grid_max(),
        label,
    );
    let root = OwnReading {
        verdict: decision,
        model: model_reading,
        floor,
    };

    // Every member elevates the dependency as it would in a first-hand scan.
    let entries: Vec<&CompactFile> = embedded_entries(report).collect();
    let members: MemberEvals = score_embedded_files(
        &entries,
        report.files.first().map_or("", |f| f.sha.as_str()),
        label,
        needs,
        ctx,
        model,
        cancellation.map(Arc::as_ref),
    )?
    .into_iter()
    .map(|ef| (ef.id, ef))
    .collect();
    let decision = members
        .values()
        .map(EmbeddedFile::decision)
        .fold(decision, graver);
    Ok(Some(DependencyGrade {
        decision,
        root,
        mods,
        skip,
        members,
    }))
}

/// Every analyzed embedded node receives an individual model verdict.
///
/// This deliberately has no count limit: selecting only an archive prefix makes
/// malware detection depend on member ordering and lets a hostile tail member,
/// fetched dependency, or registry security sidecar evade container elevation.
fn embedded_entries(report: &CompactReport) -> impl Iterator<Item = &CompactFile> {
    report.files.iter().filter(|file| file.depth > 0)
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
    entries: &[&CompactFile],
    root_sha: &str,
    label: &str,
    needs: RawNeeds,
    ctx: &ExtractContext,
    model: &Model,
    cancelled: Option<&AtomicBool>,
) -> Result<Vec<EmbeddedFile>> {
    use rayon::prelude::*;
    let is_cancelled = || cancelled.is_some_and(|c| c.load(Ordering::Relaxed));
    let table = ScoreTable::open(root_sha, model, needs);
    let scored_anew = AtomicBool::new(false);
    let (scored, remembered): (Vec<EmbeddedFile>, Vec<_>) = entries
        .par_iter()
        .filter_map(|&ef| {
            if is_cancelled() {
                return None;
            }
            let key = table.as_ref().and_then(|t| t.key(ef));
            let known = key.and_then(|k| table.as_ref()?.get(k));
            let (entry, (mut decision, model_scores, skipped_models)) = match known {
                Some((stored, reading)) => (key.map(|k| (k, stored.clone())), reading),
                None => {
                    let parsed = ParsedReport::from_compact_file(ef, needs);
                    let mut features = ctx.extract_from_parsed(&parsed);
                    model.spec().standardize(&mut features);
                    let reading = match model.predict_for_report_detailed(
                        &ef.file_type,
                        &features,
                        &parsed,
                    ) {
                        Ok(reading) => reading,
                        Err(error) => {
                            tracing::warn!(
                                container = label,
                                member = %ef.path,
                                error = format!("{error:#}"),
                                "member not scored; left out of the verdict"
                            );
                            return None;
                        }
                    };
                    scored_anew.store(true, Ordering::Relaxed);
                    (key.map(|k| (k, Stored::new(&reading))), reading)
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
                top_findings: ef
                    .findings
                    .iter()
                    .filter(|f| compact_crit(f) >= Criticality::Suspicious)
                    .take(3)
                    .map(TopFinding::from)
                    .collect(),
                floor,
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

/// The LLM's part: the render it reads, and its opinion — run inline, or left
/// for the caller to run once it has posted the ML verdict.
struct Interpreted {
    /// The sanitized render, when anything reads it.
    context: Option<String>,
    interpretation: Option<Interpretation>,
    pending: Option<PendingLlm>,
    /// What the gate decided, whether or not the LLM then ran; `None` when
    /// no gate ran.
    gate: Option<LlmGate>,
    elapsed: Duration,
}

/// Build the LLM render and, when `--llm` is on, get its opinion of the
/// verdict reached so far. Returns the caller's CPU admission before the
/// network round trip.
fn interpret(
    typed: &AnalysisReport,
    index: &ReportIndex<'_>,
    fetched: Fetched<'_>,
    sha256: &str,
    decision: Decision,
    req: &ClassifyRequest<'_>,
    cpu_lease: Option<CpuLease>,
) -> Interpreted {
    let (label, model) = (req.label, req.model);
    // A caller that gave a lease owns the tail: it posts the ML verdict now
    // and runs the LLM step from `pending` afterwards. Without an interpreter
    // of its own it still gets `pending`, gated on the default configuration,
    // so it can hand the step to a host that has one.
    let owner_runs_llm = cpu_lease.is_some();
    let gate = req
        .interpret
        .or_else(|| owner_runs_llm.then(|| &*DEFAULT_GATE));
    let levels = crate::interpret::LevelContext {
        fired: decision.level,
        active: model.active_level(),
        grid_max: model.grid_max(),
    };
    let admitted = gate.and_then(|cfg| {
        // cleave's own verdict, read from the structured report rather than
        // re-parsed out of the render it produced. See `FindingSeverity`.
        let findings = crate::interpret::FindingSeverity::from_report(typed);
        crate::interpret::admit(
            cfg,
            decision.class,
            decision.probability,
            levels,
            findings,
            label,
        )
    });
    let context =
        (req.interpret.is_some() || req.needs.llm_view || admitted.is_some()).then(|| {
            let primary = Primary {
                label,
                sha256,
                fetch: req.root_fetch,
                registry: req.root_registry,
            };
            let rendered = render_interpret_context(&primary, fetched, typed, index);
            crate::interpret::sanitize_context(&rendered)
        });
    // CPU work is done: featurized, scored, dependencies graded. What follows
    // is a network wait (the LLM) and light rendering. Give the admission
    // permit back now so the pool is not idle for the round trip.
    if let Some(release) = cpu_lease {
        release();
    }
    let started = Instant::now();
    let mut pending = None;
    let mut interpretation = None;
    if let (Some(admitted), Some(ctx)) = (admitted, context.as_deref()) {
        if owner_runs_llm {
            pending = Some(PendingLlm {
                ctx: ctx.to_string(),
                admitted,
            });
        } else if let Some(cfg) = req.interpret {
            // Census label for the round trip; without it the wait read as
            // "features+model", hiding that the pool was idle for the network.
            if let Some(p) = req.phase {
                p.set("interpret");
            }
            // Inline means a caller is waiting (a serve request or an
            // interactive scan), so it never queues behind background work.
            interpretation = crate::interpret::interpret_admitted(
                cfg,
                &admitted,
                ctx,
                crate::interpret::LlmCaller::Foreground,
                label,
                sha256,
            );
            if let Some(Interpretation::Graded(graded)) = &interpretation {
                log_interpretation(label, sha256, graded);
            }
        }
    }
    Interpreted {
        context,
        interpretation,
        pending,
        gate: gate.map(|_| LlmGate::from(admitted.map(|a| a.tier))),
        // The LLM round trip (queue wait + generation) against a shared
        // endpoint: the usual suspect for a slow run.
        elapsed: started.elapsed(),
    }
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
    typed: &AnalysisReport,
    index: &ReportIndex<'_>,
    fetched: Fetched<'_>,
    mut card: CardHead<'_>,
    members: &MemberEvals,
    llm_context: Option<&str>,
    req: &ClassifyRequest<'_>,
) -> String {
    if req.needs.llm_view {
        // `--format interpret`: byte-for-byte the user message the live
        // `--llm` query sends — the sanitized render with its annotations
        // recategorized, just without the system prompt. The recategorization is
        // applied here and in `interpret::interpret_admitted`, never in
        // `render_interpret_context` itself: `render_mostly_readable` reads that
        // render back and recognizes annotation lines by the `SEV` letter this
        // transform removes. The dependency appendix is already part of that
        // render.
        return interpret_user_message(llm_context.unwrap_or_default()).0;
    }
    if req.terminal_card {
        // The terminal card covers the sample's own files; fetched payloads and
        // registry sidecars get their own account below it.
        let registry_ids: HashSet<u32> = fetched.registries.iter().map(|r| r.file_id).collect();
        let own: Vec<&FileAnalysis> = typed
            .files
            .iter()
            .filter(|file| !index.is_fetched(file.id) && !registry_ids.contains(&file.id))
            .collect();
        card.provenance = card_provenance(req);
        if card.raised_by.is_none() {
            card.raised_by = raised_by(&card, members, fetched, index);
        }
        let mut rendered = render_terminal_context(&own, &card, members);
        if let Some(account) = render_terminal_fetch_context(fetched, typed, index, card.cleared())
        {
            // The card ends flush; the account opens with its own blank line.
            if !rendered.ends_with('\n') {
                rendered.push('\n');
            }
            rendered.push_str(&account);
        }
        return rendered;
    }
    // The dependency appendix goes to every text format: it is the only place a
    // render states that a verdict was inherited from something the sample
    // merely pointed at — naming each dependency, the locator it came from, its
    // own classification, and its elevated findings.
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

/// Fold an LLM interpretation into the verdict, logging how it moved. Shared
/// by the inline path in `classify_report` and the deferred one in
/// [`apply_pending_interpretation`], so both land on the same answer.
fn blend_interpretation(
    label: &str,
    model: &Model,
    graded: &Graded,
    class: &mut Classification,
    probability: &mut f32,
    lvl: &mut Level,
) {
    // INFO, not WARN: an LLM override of the ML verdict is normal operation,
    // not a fault. (It also kept surfacing as the last stderr line a caller
    // grabbed when a slow run was externally killed, making a benign shift look
    // like a crash cause.)
    match blend(
        model.active_level(),
        model.grid_max(),
        graded,
        class,
        probability,
        lvl,
    ) {
        Some(Blend::Shifted { from }) => tracing::info!(
            path = %label,
            ml = ?from,
            outcome = ?graded.outcome,
            grade = graded.grade.as_str(),
            conf = format!("{:.4}", graded.blended),
            reason = %graded.interpretation,
            "LLM interpretation shifted the verdict",
        ),
        Some(Blend::Held { to }) => tracing::info!(
            path = %label,
            from = 0,
            to = %to,
            reason = %graded.interpretation,
            "benign LLM grade moved an L0 verdict to the weakest hostile level",
        ),
        Some(Blend::Deepened { from, to }) => tracing::info!(
            path = %label,
            from,
            to,
            "both detectors agree hostile — verdict moved deeper into the band",
        ),
        None => {}
    }
}

/// The same blend on the verdict an upload carries, which leaves dependencies
/// out and so can differ from the one the terminal shows. Not logged again:
/// [`blend_interpretation`] has already said what the opinion was.
fn blend_upload(doc: &mut UploadDoc, model: &Model, graded: &Graded) {
    doc.blend(|d| {
        blend(
            model.active_level(),
            model.grid_max(),
            graded,
            &mut d.class,
            &mut d.probability,
            &mut d.level,
        )
        .is_some()
    });
}

/// How an LLM opinion moved a verdict.
#[derive(Debug, Clone, Copy)]
enum Blend {
    /// It changed the class, which was `from`.
    Shifted { from: Classification },
    /// It cleared an L0 hostile cleave flagged hostile, which stays hostile on
    /// rung `to`.
    Held { to: Level },
    /// It agreed hostile, which moved the verdict deeper into the band.
    Deepened { from: u16, to: u16 },
}

/// The three ways a second opinion may move class, probability and level on a
/// deploy at `active_level` over a grid reaching `grid_max`. `None` when it
/// moves nothing.
fn blend(
    active_level: Option<u16>,
    grid_max: u16,
    graded: &Graded,
    class: &mut Classification,
    probability: &mut f32,
    lvl: &mut Level,
) -> Option<Blend> {
    // Adopt the blended verdict as the effective one when the LLM out-read ML
    // (escalating a missed threat, or clearing an ML false positive). The `ml`
    // section reflects scan's final answer; the LLM's raw grade + rationale
    // stay in the `llm` section. A clean clearing lands past the suspicious
    // band by ML's own level (`cleared_level`), a cleared hostile inside it by
    // depth (`softened_level`), and anything else on its band's loosest rung
    // (`interpreted_level`).
    if graded.outcome != *class {
        let from = *class;
        let ml_level = *lvl;
        *class = graded.outcome;
        *probability = graded.blended;
        *lvl = if graded.outcome == Classification::Benign && !graded.suspicious_finding {
            cleared_level(ml_level, active_level, grid_max)
        } else if from == Classification::Hostile && graded.outcome == Classification::Suspicious {
            // A cleared hostile is placed by how deep ML fired, not pinned to the
            // band's edge: the level ML reached is the budget for how far one
            // contrary opinion may move it.
            softened_level(ml_level, active_level, grid_max)
        } else {
            interpreted_level(active_level, grid_max, graded.outcome, graded.corroborated)
        };
        return Some(Blend::Shifted { from });
    }
    if graded.grade == LlmGrade::Benign
        && graded.corroborated
        && graded.readable
        && !graded.analyzer_directed
        && *class == Classification::Hostile
        && *lvl == Level::At(0)
    {
        // A hostile finding keeps a benign read from clearing L0, and that
        // stands, but a credible disagreement is still evidence: the verdict
        // gives up the depth it cannot justify and sits on the weakest hostile
        // rung instead. Still blocked, still reviewed.
        let to = active_level.map_or(Level::Manual, Level::At);
        *lvl = to;
        return Some(Blend::Held { to });
    }
    if graded.grade == LlmGrade::Hostile
        && *class == Classification::Hostile
        && let Level::At(level) = *lvl
        && level > 0
    {
        // Both detectors independently said hostile, so the class does not move —
        // but agreement is still evidence, and leaving the verdict on the rung ML
        // happened to stop at understates it. Halve the level: deeper into the
        // hostile band, bounded at 0, and never out of it.
        //
        // What it refines is usually already an assertion rather than a
        // measurement: a floor-driven hostile is pinned to the *weakest* hostile
        // rung by `interpreted_level`, which is why such a verdict carries a
        // floor probability (0.98/0.99) rather than a model one. On a genuinely
        // swept level it does overwrite measured data, and a
        // stricter deploy than this one will read the halved value as hostile
        // where the sweep alone would have said suspicious.
        let to = level / 2;
        *lvl = Level::At(to);
        return Some(Blend::Deepened { from: level, to });
    }
    None
}

/// The INFO line for a graded second opinion, inline or deferred.
fn log_interpretation(file: &str, sha256: &str, graded: &Graded) {
    tracing::info!(
        file = %file,
        sha256 = %sha256,
        grade = graded.grade.as_str(),
        outcome = %graded.outcome,
        conf = format!("{:.4}", graded.blended),
        cached = graded.cached,
        interpretation = %graded.interpretation,
        "LLM interpretation",
    );
}

/// Hands the caller's CPU admission back before the LLM round trip.
///
/// A caller such as a hosted worker admits an analysis through a gate sized
/// for the Rayon pool and holds that permit on the blocking thread for the
/// whole classify. The LLM second opinion at the end of `classify_report` is
/// a 2-8 s network wait that needs no CPU, and it can be most of a permit's
/// lifetime, leaving cores idle while every permit is held. Calling the lease
/// there lets the next analysis start its CPU work while this one waits on the
/// endpoint. `None` for callers with no gate.
pub type CpuLease = Box<dyn FnOnce() + Send>;

/// The gate a caller that owns the LLM step but has no interpreter admits
/// samples by: the default configuration, the one an interpreter starts from.
static DEFAULT_GATE: std::sync::LazyLock<crate::interpret::InterpretConfig> =
    std::sync::LazyLock::new(crate::interpret::InterpretConfig::default);

/// An LLM second opinion the caller has agreed to run itself, after the
/// analysis has been posted with its ML verdict. Produced by
/// `classify_report` instead of calling the model when a `CpuLease` is
/// given: that caller owns the post-CPU tail and can post the ML result now
/// and the LLM's amendment later (`apply_pending_interpretation`), so the
/// endpoint's latency stops sitting on the completion path. Produced with or
/// without an interpreter: a caller that cannot run the step persists it with
/// [`LlmInput::encode`](super::LlmInput::encode) for a host that can.
#[derive(Debug, Clone)]
pub struct PendingLlm {
    /// The sanitized render the model reads.
    pub ctx: String,
    /// The gate's verdict, and the ML reading it was made on.
    pub admitted: Admitted,
}

/// Run a deferred second opinion and fold it into `result` exactly as
/// `classify_report` would have inline. Returns whether anything changed
/// and therefore needs re-posting: the LLM section itself is new information,
/// so any interpretation counts. `false` when nothing was pending or the
/// render was empty.
pub fn apply_pending_interpretation(
    result: &mut ScanResult,
    cfg: &crate::interpret::InterpretConfig,
    model: &Model,
) -> bool {
    let Some(pending) = result.pending_llm.take() else {
        return false;
    };
    // Deferred means nobody is on the line: the caller has already posted the
    // ML verdict. It takes its permit behind foreground callers.
    let Some(interp) = crate::interpret::interpret_admitted(
        cfg,
        &pending.admitted,
        &pending.ctx,
        crate::interpret::LlmCaller::Background,
        &result.path,
        &result.sha256,
    ) else {
        return false;
    };
    if let Interpretation::Graded(graded) = &interp {
        log_interpretation(&result.path, &result.sha256, graded);
        blend_interpretation(
            &result.path,
            model,
            graded,
            &mut result.classification,
            &mut result.probability,
            &mut result.level,
        );
        if let Some(doc) = &mut result.upload {
            blend_upload(doc, model, graded);
        }
    }
    result.interpretation = Some(interp);
    true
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
/// The trait carries the dependency's identity twice: `desc` is prose for humans
/// and the LLM context; `dep` ({locator, sha, type}) is the machine-readable copy
/// that hopper forwards opaquely so a web front end can render a specific, clickable feed
/// chip ("depends on hostile npm: zaboodle v1.49" → /file/{sha}) without parsing
/// the sentence.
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

/// Extract a small set of human-facing findings relevant to the classification.
#[must_use]
fn extract_top_findings(
    findings: &[CompactTrait],
    classification: Classification,
) -> Vec<TopFinding> {
    let min_crit = match classification {
        Classification::Hostile => Criticality::Hostile,
        Classification::Suspicious | Classification::Benign => Criticality::Suspicious,
    };
    let at_least = |crit: Criticality| -> Vec<&CompactTrait> {
        findings
            .iter()
            .filter(|f| compact_crit(f) >= crit)
            .collect()
    };
    let mut relevant = at_least(min_crit);
    // Fall back to suspicious-level findings if no hostile-level findings.
    if relevant.is_empty() && min_crit == Criticality::Hostile {
        relevant = at_least(Criticality::Suspicious);
    }

    // Strongest first (stable, so report order breaks ties), then one per
    // base ID: deduplicating first could keep a weaker sibling over a
    // stronger one. Only the survivors are copied out.
    relevant.sort_by_key(|f| std::cmp::Reverse(compact_crit(f)));
    let mut seen = HashSet::new();
    relevant
        .into_iter()
        .filter(|f| seen.insert(crate::features::trait_path(&f.id)))
        .take(5)
        .map(TopFinding::from)
        .collect()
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
