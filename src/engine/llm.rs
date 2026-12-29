//! The LLM's part of a classification: the render it reads, its opinion,
//! and how that opinion moves the verdict, inline or deferred to a caller
//! that runs it after posting the ML verdict.

use std::collections::HashSet;
use std::time::{Duration, Instant};

use cleave::AnalysisReport;

use super::ScanResult;
use super::pipeline::ClassifyRequest;
use super::render_context::{Primary, render_interpret_context};
use super::v8::{LlmGate, UploadDoc};
use super::verdict::{cleared_level, graver, interpreted_level, softened_level};
use crate::interpret::{Admitted, Graded, Interpretation, LlmGrade};
use crate::model::{Classification, Decision, Level, Model};

/// The file LLM can change only the artifact's reading. Retain the strongest
/// external verdict even when it starts below the artifact and the LLM clears it.
#[derive(Clone, Copy, Debug, PartialEq)]
pub(super) struct ScanDecisions {
    pub(super) artifact: Decision,
    pub(super) dependency: Option<Decision>,
}

impl ScanDecisions {
    pub(super) fn include(&mut self, member: Decision, external: bool) {
        if external {
            self.dependency = Some(self.dependency.map_or(member, |d| graver(d, member)));
        } else {
            self.artifact = graver(self.artifact, member);
        }
    }

    pub(super) fn combined(self) -> Decision {
        self.dependency
            .map_or(self.artifact, |d| graver(self.artifact, d))
    }

    pub(super) fn interpreted(mut self, label: &str, model: &Model, graded: &Graded) -> Decision {
        blend_interpretation(label, model, graded, &mut self.artifact);
        self.combined()
    }
}

/// The LLM's part: the render it reads, and its opinion — run inline, or left
/// for the caller to run once it has posted the ML verdict.
pub(super) struct Interpreted {
    /// The sanitized render, when anything reads it.
    pub(super) context: Option<String>,
    pub(super) interpretation: Option<Interpretation>,
    pub(super) pending: Option<PendingLlm>,
    /// What the gate decided, whether or not the LLM then ran; `None` when
    /// no gate ran.
    pub(super) gate: Option<LlmGate>,
    pub(super) elapsed: Duration,
}

fn artifact_findings(
    typed: &AnalysisReport,
    external: &HashSet<u32>,
) -> crate::interpret::FindingSeverity {
    crate::interpret::FindingSeverity::from_findings(
        typed
            .files
            .iter()
            .filter(|file| !external.contains(&file.id))
            .flat_map(|file| &file.findings),
    )
}

/// Build the LLM render and, when `--llm` is on, get its opinion of the
/// verdict reached so far. Returns the caller's CPU admission before the
/// network round trip.
pub(super) fn interpret(
    typed: &AnalysisReport,
    external: &HashSet<u32>,
    sha256: &str,
    decisions: ScanDecisions,
    req: &ClassifyRequest<'_>,
    cpu_lease: Option<CpuLease>,
) -> Interpreted {
    let (label, model) = (req.label, req.model);
    // Scoring is over; what follows until the result is stored shows under
    // this name, and under `interpret` once an LLM is asked.
    if let Some(p) = req.phase {
        p.set("interpret+render");
    }
    // A caller that gave a lease owns the tail: it posts the ML verdict now
    // and runs the LLM step from `pending` afterwards. Without an interpreter
    // of its own it still gets `pending`, gated on the default configuration,
    // so it can hand the step to a host that has one.
    let owner_runs_llm = cpu_lease.is_some();
    let gate = req
        .interpret
        .or_else(|| owner_runs_llm.then(|| &*DEFAULT_GATE));
    let decision = decisions.artifact;
    let levels = crate::interpret::LevelContext {
        fired: decision.level,
        active: model.active_level(),
        grid_max: model.grid_max(),
    };
    let admitted = gate.and_then(|cfg| {
        // cleave's own verdict, read from the structured report rather than
        // re-parsed out of the render it produced. See `FindingSeverity`.
        let findings = artifact_findings(typed, external);
        crate::interpret::admit(
            cfg,
            decision.class,
            decision.probability,
            levels,
            findings,
            label,
        )
    });
    let mut context = (req.needs.llm_view || admitted.is_some()).then(|| {
        let primary = Primary {
            label,
            sha256,
            fetch: req.root_fetch,
            registry: req.root_registry,
        };
        let rendered = render_interpret_context(&primary, typed, external);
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
                ctx: if req.needs.llm_view {
                    ctx.to_string()
                } else {
                    context.take().unwrap_or_default()
                },
                admitted,
                decisions,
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

/// Fold an LLM interpretation into the verdict, logging how it moved. Shared
/// by the inline path in `classify_report` and the deferred one in
/// [`apply_pending_interpretation`], so both land on the same answer.
fn blend_interpretation(label: &str, model: &Model, graded: &Graded, decision: &mut Decision) {
    // INFO, not WARN: an LLM override of the ML verdict is normal operation,
    // not a fault.
    match blend(
        model.active_level(),
        model.grid_max(),
        model.cutoff(),
        graded,
        decision,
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
pub(super) fn blend_upload(doc: &mut UploadDoc, model: &Model, graded: &Graded) {
    doc.remember_file_vote(graded);
    doc.blend(|d| {
        blend(
            model.active_level(),
            model.grid_max(),
            model.cutoff(),
            graded,
            d,
        )
        .is_some()
    });
}

/// How an LLM opinion moved a verdict.
#[derive(Debug, Clone, Copy)]
pub(super) enum Blend {
    /// It changed the class, which was `from`.
    Shifted { from: Classification },
    /// It cleared an L0 hostile cleave flagged hostile, which stays hostile on
    /// rung `to`.
    Held { to: Level },
    /// It agreed hostile, which moved the verdict deeper into the band.
    Deepened { from: u16, to: u16 },
}

/// The three ways a second opinion may move a decision's class, probability
/// and level on a deploy at `active_level` over a grid reaching `grid_max`.
/// `None` when it moves nothing.
pub(super) fn blend(
    active_level: Option<u16>,
    grid_max: u16,
    cutoff: Option<u16>,
    graded: &Graded,
    decision: &mut Decision,
) -> Option<Blend> {
    let Decision {
        class,
        probability,
        level: lvl,
        ..
    } = decision;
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
            cleared_level(ml_level, active_level, grid_max, cutoff)
        } else if from == Classification::Hostile && graded.outcome == Classification::Suspicious {
            // A cleared hostile is placed by how deep ML fired, not pinned to the
            // band's edge: the level ML reached is the budget for how far one
            // contrary opinion may move it.
            softened_level(ml_level, active_level, grid_max, cutoff)
        } else {
            interpreted_level(
                active_level,
                grid_max,
                cutoff,
                graded.outcome,
                graded.corroborated,
            )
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

/// An LLM second opinion the caller has agreed to run itself, once the
/// analysis is done. Produced by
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
    pub(super) decisions: ScanDecisions,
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
    // A worker can post its first result before doing the deferred review.
    apply_pending_interpretation_as(result, cfg, model, crate::interpret::LlmCaller::Background)
}

pub(crate) fn apply_pending_interpretation_as(
    result: &mut ScanResult,
    cfg: &crate::interpret::InterpretConfig,
    model: &Model,
    caller: crate::interpret::LlmCaller,
) -> bool {
    let Some(pending) = result.pending_llm.take() else {
        return false;
    };
    let Some(interp) = crate::interpret::interpret_admitted(
        cfg,
        &pending.admitted,
        &pending.ctx,
        caller,
        &result.path,
        &result.sha256,
    ) else {
        return false;
    };
    if let Interpretation::Graded(graded) = &interp {
        log_interpretation(&result.path, &result.sha256, graded);
        let decision = pending.decisions.interpreted(&result.path, model, graded);
        result.classification = decision.class;
        result.probability = decision.probability;
        result.threshold = decision.threshold;
        result.level = decision.level;
        if let Some(doc) = &mut result.upload {
            blend_upload(doc, model, graded);
        }
    }
    result.interpretation = Some(interp);
    true
}

#[cfg(test)]
mod tests;
