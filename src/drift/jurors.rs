//! Drift opinions for the upload of an already-scanned artifact.

use std::collections::HashMap;
use std::path::Path;
use std::sync::atomic::Ordering;

use anyhow::Result;
use cleave::types::CompactTrait;
use cleave::{AnalysisReport, Criticality};
use serde_json::json;
use sha2::{Digest, Sha256};

use ::drift::{Answer, Change};

use super::{Judge, Side, Traits, ask, classification};
use crate::Classification;
use crate::analysis::Analysis;
use crate::engine::{
    ClassifyRequest, TRAIT_FLOOR_MIN_CONFIDENCE, UploadDoc, classify_report, synthesized_level,
    trait_floor,
};
use crate::interpret::{FindingSeverity, LlmCaller};
use crate::model::{Decision, Level, Model};

// Leave room for JSON escaping and the other fields under hopper's byte cap.
const MAX_REASON_BYTES: usize = 96;

/// Compare a staged baseline and artifact, then record the drift opinions in
/// the artifact's upload. The caller supplies two local files and the same
/// analysis settings used for the scan. Grade only the new artifact.
///
/// # Errors
/// When either file cannot be read or compared, or an opinion cannot be encoded.
pub fn record(
    old: Side<'_>,
    new: Side<'_>,
    analysis: Analysis<'_>,
    doc: &mut UploadDoc,
) -> Result<()> {
    if doc.verdict().is_none() {
        return Ok(());
    }
    let options = analysis.options();
    let base = crate::digest::sha256_file(old.path)?;
    let size = std::fs::metadata(new.path)?.len();
    let change = Change::measure(old, new, &options)?;
    record_measured(&change, &base, size, analysis, doc)
}

/// Record an already measured comparison in the current release's upload.
///
/// # Errors
/// When the patch or upload opinion cannot be built.
pub fn record_measured(
    change: &Change<'_>,
    base: &str,
    size: u64,
    mut analysis: Analysis<'_>,
    doc: &mut UploadDoc,
) -> Result<()> {
    let options = analysis.options();
    let cpu_lease = analysis.cpu_lease.take();
    record_measured_with(
        change,
        base,
        size,
        MeasuredContext {
            model: &analysis.resources.model,
            options: &options,
            follow: analysis.follow,
            interpret: analysis.resources.interpret.as_ref(),
            zip_passwords: analysis.resources.zip_passwords.as_slice(),
            cancellation: analysis.cancellation.map(std::sync::Arc::as_ref),
            cpu_lease,
            background: analysis.background,
        },
        doc,
    )?;
    Ok(())
}

/// Inputs for recording a full byte-level drift comparison into an [`UploadDoc`].
pub(super) struct MeasuredContext<'a> {
    pub(super) model: &'a Model,
    pub(super) options: &'a cleave::AnalysisOptions,
    pub(super) follow: crate::fetch::FetchPolicy,
    pub(super) interpret: Option<&'a crate::interpret::InterpretConfig>,
    pub(super) zip_passwords: &'a [String],
    pub(super) cancellation: Option<&'a std::sync::atomic::AtomicBool>,
    pub(super) cpu_lease: Option<crate::engine::CpuLease>,
    pub(super) background: bool,
}

/// What the LLM answered is returned as well, for a caller that weighs it.
pub(super) fn record_measured_with(
    change: &Change<'_>,
    base: &str,
    size: u64,
    mut ctx: MeasuredContext<'_>,
    doc: &mut UploadDoc,
) -> Result<Option<Answer>> {
    if doc.verdict().is_none() {
        return Ok(None);
    }
    let model = ctx.model;
    let interpret = ctx
        .interpret
        .filter(|_| admits_drift_llm(change.compared()));
    let patch = patch_digest(change, interpret.is_some())?;
    record_rules(change, base, &patch, size, model, doc, true)?;
    record_ml(change, base, &patch, model, ctx.options, doc);

    if let Some(cfg) = interpret {
        let judge = Judge {
            model,
            options: ctx.options,
            fetch: ctx.follow,
            response_fpr: None,
            zip_passwords: ctx.zip_passwords,
            uploads: None,
        };
        let findings = change.findings(&judge, Traits::Kept)?;
        drop(ctx.cpu_lease.take());
        if ctx
            .cancellation
            .is_some_and(|cancel| cancel.load(Ordering::Acquire))
        {
            return Ok(None);
        }
        let caller = if ctx.background {
            LlmCaller::Background
        } else {
            LlmCaller::Foreground
        };
        if let Some(answer) = change.consult(&findings, |system, question| {
            ask(cfg, system, question, caller)
        })? && !ctx
            .cancellation
            .is_some_and(|cancel| cancel.load(Ordering::Acquire))
        {
            record_answer(change, &answer, base, &patch, model, doc)?;
            return Ok(Some(answer));
        }
    }
    Ok(None)
}

/// Record rule-based drift opinions from a comparison built without raw
/// baseline bytes (for example against a stored version 8 result from Hopper).
///
/// The drift LLM is skipped because there is no unified text patch to inspect;
/// `patch` carries a deterministic SHA-256 digest of the diff report instead.
///
/// # Errors
/// When the diff digest or upload opinion cannot be encoded.
pub fn record_stored_rules(
    change: &Change<'_>,
    base: &str,
    size: u64,
    model: &Model,
    doc: &mut UploadDoc,
) -> Result<()> {
    if doc.verdict().is_none() {
        return Ok(());
    }
    let patch = stored_diff_digest(change)?;
    record_rules(change, base, &patch, size, model, doc, false)
}

/// Record both rule-based and ML drift opinions for a stored-baseline
/// comparison where the newer artifact's bytes are staged locally.
pub(super) fn record_stored_with_ml(
    change: &Change<'_>,
    base: &str,
    size: u64,
    model: &Model,
    options: &cleave::AnalysisOptions,
    doc: &mut UploadDoc,
) -> Result<()> {
    if doc.verdict().is_none() {
        return Ok(());
    }
    let patch = stored_diff_digest(change)?;
    record_rules(change, base, &patch, size, model, doc, false)?;
    record_ml(change, base, &patch, model, options, doc);
    Ok(())
}

fn stored_diff_digest(change: &Change<'_>) -> Result<String> {
    let mut hash = Sha256::new();
    hash.update(b"stored-v8-diff\0");
    serde_json::to_writer(crate::digest::Hashing(&mut hash), &change.compared().diff)?;
    Ok(crate::digest::hex(&hash.finalize()))
}

pub(super) fn patch_digest(change: &Change<'_>, retain: bool) -> Result<String> {
    let mut hash = Sha256::new();
    let writer = crate::digest::Hashing(&mut hash);
    if retain {
        change.write_patch(writer)?;
    } else {
        change.stream_patch(writer)?;
    }
    Ok(crate::digest::hex(&hash.finalize()))
}

/// Whether one confident rule about the change calls it suspicious.
fn states_a_suspicion(findings: &[CompactTrait]) -> bool {
    findings.iter().any(|finding| {
        finding.criticality == Criticality::Suspicious.rank()
            && finding.confidence >= TRAIT_FLOOR_MIN_CONFIDENCE
    })
}

/// How far an LLM's opinion counts. Strings, symbols and scanner findings can
/// support a suspicion. They cannot show what the code does, or clear it.
fn supported_class(class: Classification, opaque: bool) -> Option<Classification> {
    match class {
        class if !opaque => Some(class),
        Classification::Benign => None,
        _ => Some(Classification::Suspicious),
    }
}

pub(super) fn record_rules(
    change: &Change<'_>,
    base: &str,
    patch: &str,
    size: u64,
    model: &Model,
    doc: &mut UploadDoc,
    has_sources: bool,
) -> Result<()> {
    let Some(decision) = doc.verdict() else {
        return Ok(());
    };
    let findings = diff_findings(change.compared());
    // A single hostile diff rule gives the traits judge H. The artifact still
    // needs another vote to cross the hostile boundary.
    let class = Classification::Hostile;
    let (class, level) = if findings
        .iter()
        .any(|finding| finding.criticality == Criticality::Hostile.rank())
    {
        (class, synthesized_level(model, class, true))
    } else {
        trait_floor(
            &findings,
            Decision {
                class: Classification::Benign,
                ..decision
            },
            model.active_level(),
            model.grid_max(),
            model.cutoff(),
            size,
        )
        .map(|floor| (floor.class, floor.level))
        // The floor asks for several families, and rules about a release
        // mostly share one. Each already states a change worth a review.
        .or_else(|| {
            let class = Classification::Suspicious;
            states_a_suspicion(&findings).then(|| (class, synthesized_level(model, class, true)))
        })
        .unwrap_or((Classification::Benign, Level::Clean))
    };
    let stamp = |level| {
        json!({
            "fires_at": level, "base": base, "patch": patch, "engine": crate::VERSION,
        })
    };
    let mut traits = stamp(level);
    if class != Classification::Benign
        && let Some((path, finding)) = strongest_diff_finding(change.compared())
    {
        traits["reason"] = json!(bounded(&finding.desc, MAX_REASON_BYTES));
        traits["path"] = json!(bounded(path, 512));
        traits["trait_id"] = json!(bounded(&finding.id, 512));
    }

    let vote = change
        .heuristic(has_sources)
        .map(|vote| (classification(vote.verdict), vote))
        .filter(|(class, _)| *class != Classification::Benign);
    let (heuristic_class, heuristic) = match vote {
        Some((class, vote)) => {
            let mut object = stamp(synthesized_level(model, class, true));
            object["reason"] = json!(vote.reason.description());
            object["path"] = json!(bounded(&vote.path, 512));
            if let Some(profile) = &vote.profile {
                object["trait_id"] = json!(bounded(profile, 512));
            }
            (class, object)
        }
        None => (Classification::Benign, stamp(Level::Clean)),
    };
    doc.record_diff_rules(model, (class, traits), (heuristic_class, heuristic))
}

pub(super) fn record_ml(
    change: &Change<'_>,
    base: &str,
    patch: &str,
    model: &Model,
    options: &cleave::AnalysisOptions,
    doc: &mut UploadDoc,
) {
    let score = |path: &Path| {
        let report = cleave::analyze_file(path, options)?;
        let req = ClassifyRequest {
            cancellation: options.cancellation.as_ref(),
            ..ClassifyRequest::new("changed release members", path, model)
        };
        Ok(classify_report(report, req)?.result.model)
    };
    let result = change.with_changed_members(score).and_then(|scored| {
        let info = model.info();
        let (mut class, mut level, prob) = scored
            .map_or((Classification::Benign, Level::Clean, 0.0_f32), |s| {
                (s.class, s.level, s.probability)
            });
        // The model's cuts are for a file met alone. Behind a hostile finding
        // the release gained, or a rule against the change itself, a sharp
        // climb is news at a lower score.
        if class == Classification::Benign
            && change
                .score_climbed(prob, |path| Ok(score(path)?.probability))
                .unwrap_or_else(|error| {
                    tracing::warn!(%error, "old content not scored; keeping the model's class");
                    false
                })
        {
            class = Classification::Suspicious;
            level = synthesized_level(model, class, true);
        }
        doc.record_diff_ml(
            class,
            json!({
                "base": base, "patch": patch, "engine": crate::VERSION,
                "fires_at": level, "prob": prob,
                "model": format!("v{}.{}", info.version, info.abi_version),
            }),
        )
    });
    if let Err(error) = result {
        tracing::warn!(%error, "drift ML unavailable");
    }
}

pub(super) fn record_answer(
    change: &Change<'_>,
    answer: &Answer,
    base: &str,
    patch: &str,
    model: &Model,
    doc: &mut UploadDoc,
) -> Result<()> {
    let Answer::Opinion(opinion) = answer else {
        return Ok(());
    };
    let Some(class) = supported_class(classification(answer.verdict()), opinion.opaque) else {
        tracing::warn!("drift LLM abstained: no readable patch evidence");
        return Ok(());
    };
    let summary = opinion.summary.trim();
    let reason = bounded(summary, MAX_REASON_BYTES);
    // Deletion/sabotage releases (`StrippedDistribution`) have no added
    // malicious file to quote; the deterministic structural heuristic
    // corroborates the drift LLM without opening a prompt-injection vector.
    let structural_sabotage = change
        .heuristic(true)
        .is_some_and(|h| h.reason == ::drift::HeuristicReason::StrippedDistribution);
    let corroborated = opinion.verified_hostile_path.is_some() || structural_sabotage;
    doc.record_diff_llm(
        class,
        corroborated,
        json!({
            "fires_at": synthesized_level(model, class, false),
            "base": base, "patch": patch,
            "corroborated": corroborated,
            "reason": reason,
        }),
    )
}

fn bounded(text: &str, bytes: usize) -> &str {
    text.get(..text.floor_char_boundary(bytes))
        .unwrap_or_default()
}

fn strongest_diff_finding(report: &AnalysisReport) -> Option<(&str, &cleave::Finding)> {
    report
        .diff
        .as_ref()?
        .files
        .iter()
        .flat_map(|file| {
            file.findings
                .iter()
                .map(|finding| (file.path.as_str(), finding))
        })
        .filter(|(_, finding)| finding.crit >= Criticality::Suspicious)
        .max_by(|(path_a, a), (path_b, b)| {
            a.crit
                .cmp(&b.crit)
                .then(a.conf.total_cmp(&b.conf))
                .then_with(|| b.id.cmp(&a.id))
                .then_with(|| path_b.cmp(path_a))
        })
}

/// Use the same evidence gate for interactive and background comparisons.
pub(super) fn admits_drift_llm(compared: &AnalysisReport) -> bool {
    let Some(diff) = &compared.diff else {
        return false;
    };
    let added_behaviors = compared
        .values_tree
        .as_deref()
        .and_then(|values| values.pointer("/delta/behavior_families_added"))
        .and_then(serde_json::Value::as_array)
        .map_or(0, Vec::len);
    let notable_change = diff
        .files
        .iter()
        .flat_map(|file| &file.findings)
        .any(|finding| finding.crit >= Criticality::Notable);
    let gained = diff
        .files
        .iter()
        .filter_map(|file| file.scopes.traits.as_ref())
        .flat_map(|traits| {
            traits.added.iter().chain(
                traits
                    .changed
                    .iter()
                    .filter(|change| change.new.crit > change.old.crit)
                    .map(|change| &change.new),
            )
        });
    let findings = FindingSeverity::from_traits(gained.map(|t| (t.id.as_str(), t.crit)));
    let admitted = added_behaviors > 0
        || notable_change
        || findings.suspicious
        || findings.gate_trait
        || findings.strong_trait;
    tracing::debug!(
        admitted,
        added_behaviors,
        notable_change,
        suspicious_gain = findings.suspicious,
        gate_trait_gain = findings.gate_trait,
        strong_trait_gain = findings.strong_trait,
        "drift LLM gate"
    );
    admitted
}

/// One vote per rule even when it fires on several files of a release.
fn diff_findings(report: &AnalysisReport) -> Vec<CompactTrait> {
    let mut unique = HashMap::new();
    for finding in report
        .diff
        .iter()
        .flat_map(|diff| &diff.files)
        .flat_map(|file| &file.findings)
    {
        if finding.crit >= Criticality::Component {
            let best = unique.entry(finding.id.as_str()).or_insert(finding);
            if (finding.crit, finding.conf) > (best.crit, best.conf) {
                *best = finding;
            }
        }
    }
    unique
        .into_values()
        .map(|finding| CompactTrait {
            id: finding.id.to_string(),
            criticality: finding.crit.rank(),
            confidence: finding.conf,
            ..CompactTrait::default()
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use cleave::types::{
        Changed, DiffReportV1, FileDiffEntry, FileStatus, ScopeDiff, ScopeDiffs, TraitChange,
    };

    use super::*;

    #[test]
    fn an_opinion_without_readable_code_can_only_raise_a_suspicion() {
        use Classification::{Benign, Hostile, Suspicious};
        for class in [Benign, Suspicious, Hostile] {
            assert_eq!(supported_class(class, false), Some(class));
        }
        assert_eq!(supported_class(Benign, true), None);
        assert_eq!(supported_class(Suspicious, true), Some(Suspicious));
        assert_eq!(supported_class(Hostile, true), Some(Suspicious));
    }

    #[test]
    fn one_confident_suspicious_rule_states_a_suspicion() {
        let rule = |crit: Criticality, conf: f32| {
            serde_json::from_value::<CompactTrait>(json!({
                "id": "objectives/example::gains", "crit": crit.rank(), "conf": conf,
            }))
            .unwrap()
        };
        assert!(states_a_suspicion(&[rule(Criticality::Suspicious, 0.85)]));
        assert!(!states_a_suspicion(&[rule(Criticality::Suspicious, 0.5)]));
        assert!(!states_a_suspicion(&[rule(Criticality::Notable, 0.99)]));
        assert!(!states_a_suspicion(&[]));
    }

    #[test]
    fn drift_review_requires_new_evidence() {
        let signal = |id: &str, crit| TraitChange {
            id: id.to_owned(),
            crit,
            ..TraitChange::default()
        };
        let ordinary = signal("metadata/file::example", Criticality::Notable);
        let known = signal(
            "micro-behaviors/communications/email/send::example",
            Criticality::Notable,
        );
        let stronger = signal(&ordinary.id, Criticality::Suspicious);
        let mut file = FileDiffEntry {
            path: "src/example.py".to_owned(),
            file_type: None,
            status: FileStatus::Changed,
            identity: None,
            scopes: ScopeDiffs::default(),
            old_formula: None,
            new_formula: None,
            findings: Vec::new(),
        };
        let comparison = |file: &FileDiffEntry| {
            let mut report = AnalysisReport::new(cleave::types::TargetInfo::default());
            report.diff = Some(DiffReportV1 {
                old_root: "old".to_owned(),
                new_root: "new".to_owned(),
                release: Default::default(),
                summary: Default::default(),
                scopes: ScopeDiffs::default(),
                files: vec![file.clone()],
            });
            report
        };
        assert!(!admits_drift_llm(&comparison(&file)));

        file.scopes.traits = Some(ScopeDiff {
            added: vec![ordinary.clone()],
            removed: vec![known.clone()],
            ..ScopeDiff::default()
        });
        let mut report = comparison(&file);
        assert!(!admits_drift_llm(&report));
        report.values_tree = Some(Box::new(json!({
            "delta": { "behavior_families_added": ["micro-behaviors/communications/http/upload"] }
        })));
        assert!(admits_drift_llm(&report));

        file.scopes.traits = Some(ScopeDiff {
            added: vec![known],
            ..ScopeDiff::default()
        });
        assert!(admits_drift_llm(&comparison(&file)));

        file.scopes.traits = Some(ScopeDiff {
            changed: vec![Changed {
                old: ordinary,
                new: stronger,
            }],
            ..ScopeDiff::default()
        });
        assert!(admits_drift_llm(&comparison(&file)));

        file.scopes.traits = None;
        file.findings.push(cleave::Finding {
            id: "example/drift::behavior-change".into(),
            crit: Criticality::Notable,
            ..cleave::Finding::default()
        });
        assert!(admits_drift_llm(&comparison(&file)));
    }

    #[test]
    fn stored_diff_digest_is_deterministic_and_sensitive_to_changes() -> Result<()> {
        let make = |crit| {
            let mut report = AnalysisReport::new(cleave::types::TargetInfo::default());
            report.diff = Some(DiffReportV1 {
                old_root: "old".to_owned(),
                new_root: "new".to_owned(),
                release: Default::default(),
                summary: Default::default(),
                scopes: ScopeDiffs::default(),
                files: vec![FileDiffEntry {
                    path: "<root>!!index.js".to_owned(),
                    file_type: Some("javascript".to_owned()),
                    status: FileStatus::Changed,
                    identity: None,
                    scopes: ScopeDiffs {
                        traits: Some(ScopeDiff {
                            added: vec![TraitChange {
                                id: "objectives/exfiltration/http/post".to_owned(),
                                crit,
                                ..TraitChange::default()
                            }],
                            ..ScopeDiff::default()
                        }),
                        ..ScopeDiffs::default()
                    },
                    old_formula: None,
                    new_formula: None,
                    findings: Vec::new(),
                }],
            });
            report
        };
        let options = cleave::AnalysisOptions::default();
        let old = Side {
            name: "pkg@1.0.0",
            path: std::path::Path::new("pkg-1.0.0.tgz"),
        };
        let new = Side {
            name: "pkg@1.0.1",
            path: std::path::Path::new("pkg-1.0.1.tgz"),
        };
        let c1 = Change::from_compared(old, new, &options, make(Criticality::Suspicious));
        let c2 = Change::from_compared(old, new, &options, make(Criticality::Suspicious));
        let c3 = Change::from_compared(old, new, &options, make(Criticality::Hostile));
        let d1 = stored_diff_digest(&c1)?;
        let d2 = stored_diff_digest(&c2)?;
        let d3 = stored_diff_digest(&c3)?;
        assert_eq!(d1.len(), 64);
        assert_eq!(d1, d2);
        assert_ne!(d1, d3);
        Ok(())
    }
}
