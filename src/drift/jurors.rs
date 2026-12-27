//! Drift opinions for the upload of an already-scanned artifact.

use std::collections::HashMap;
use std::sync::atomic::Ordering;

use anyhow::Result;
use cleave::Criticality;
use cleave::types::CompactTrait;
use serde_json::json;
use sha2::{Digest, Sha256};

use ::drift::{Answer, Change};

use super::{Judge, Side, Traits, ask};
use crate::Classification;
use crate::analysis::Analysis;
use crate::engine::{Juror, UploadDoc, synthesized_level, trait_floor};
use crate::interpret::LlmCaller;
use crate::model::{Decision, Level};

// Leave room for JSON escaping and the other fields under hopper's byte cap.
const MAX_REASON_BYTES: usize = 96;

/// Compare a staged baseline and artifact, then record the drift opinions in
/// the artifact's upload. The caller supplies two local files and the same
/// analysis settings used for the scan. The upload's verdict stays as it was.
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
    let Some(decision) = doc.verdict() else {
        return Ok(());
    };
    let model = &analysis.resources.model;
    let mut hash = Sha256::new();
    let writer = crate::digest::Hashing(&mut hash);
    if analysis.resources.interpret.is_some() {
        change.write_patch(writer)?;
    } else {
        change.stream_patch(writer)?;
    }
    let patch = crate::digest::hex(&hash.finalize());

    let diff_findings = diff_findings(change.compared());
    let floor = trait_floor(
        &diff_findings,
        Decision {
            class: Classification::Benign,
            ..decision
        },
        model.active_level(),
        model.grid_max(),
        model.cutoff(),
        size,
    );
    let (class, level) = floor.map_or((Classification::Benign, Level::Clean), |f| {
        (f.class, f.level)
    });
    doc.set_juror(
        Juror::DriftHeuristic,
        json!({
            "class": class.as_str(), "fires_at": level,
            "base": base, "patch": patch, "engine": crate::VERSION,
        }),
    )?;

    if let Some(cfg) = &analysis.resources.interpret {
        let judge = Judge {
            model,
            options: &analysis.options(),
            fetch: analysis.follow,
            response_fpr: None,
            zip_passwords: analysis.resources.zip_passwords.as_slice(),
        };
        let findings = change.findings(&judge, Traits::Kept)?;
        drop(analysis.cpu_lease.take());
        if analysis
            .cancellation
            .is_some_and(|cancel| cancel.load(Ordering::Acquire))
        {
            return Ok(());
        }
        let caller = if analysis.background {
            LlmCaller::Background
        } else {
            LlmCaller::Foreground
        };
        if let Some(answer) = change.consult(&findings, |system, question| {
            ask(cfg, system, question, caller)
        })? && !analysis
            .cancellation
            .is_some_and(|cancel| cancel.load(Ordering::Acquire))
            && let Answer::Opinion(opinion) = &answer
        {
            let class = if answer.alarmed() {
                Classification::Suspicious
            } else {
                Classification::Benign
            };
            let summary = opinion.summary.trim();
            let reason = summary
                .get(..summary.floor_char_boundary(MAX_REASON_BYTES))
                .unwrap_or_default();
            doc.set_juror(
                Juror::DriftLlm,
                json!({
                    "class": class.as_str(),
                    "fires_at": synthesized_level(model, class, false),
                    "base": base, "patch": patch, "risk": opinion.malware_risk,
                    "reason": reason,
                }),
            )?;
        }
    }
    Ok(())
}

/// One vote per rule even when it fires on several files of a release.
fn diff_findings(report: &cleave::AnalysisReport) -> Vec<CompactTrait> {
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
