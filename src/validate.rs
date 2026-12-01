//! `atomscan validate`: the model bundle and a benign fixture corpus, as a
//! deploy gate.

use anyhow::{Context, Result};
use rayon::prelude::*;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use crate::engine::{self, ClassifiedReport, ScanConfig};
use crate::model::{Classification, Decision, Model, Thresholds};

const PROGRESS_EVERY: usize = 10;
const SLOW_FIXTURE_THRESHOLD: Duration = Duration::from_secs(15);

/// Run validation: model loading, feature-layout checks, and benign fixture inference.
///
/// The analyzed corpus mirrors the model false-positive gate: common platform
/// utilities plus every file in the cleave traits `testdata/baseline/does-nothing` tree
/// (`testdata/does-nothing` in older rulesets).
/// Full cleave trait-rule validation remains the job of `cleave validate`;
/// running it here as a second uncached pass made this command too slow for a
/// local deploy/pre-commit gate.
///
/// # Errors
/// When the model bundle is unusable or degraded, a fixture cannot be
/// analyzed, or any fixture grades hostile.
pub fn run(config: &ScanConfig) -> Result<()> {
    let model = load_model(config)?;
    check_gate_prefixes();

    let targets = collect_targets()?;
    if targets.is_empty() {
        anyhow::bail!("no benign fixture targets found");
    }
    let results = scan_fixtures(config, &model, targets)?;
    let FixtureTally {
        passed,
        total,
        hostile_fps,
        suspicious_fps,
    } = evaluate(results, model.thresholds())?;

    // Every target is a known-benign file (platform utilities + cleave's
    // does-nothing corpus). A HOSTILE grade on any of them is a hard false
    // positive that must block the deploy. A merely Suspicious grade is a
    // softer signal the operator tolerates on benign input: report it, but do
    // not fail the gate (suspicious is allowed to be suspicious).
    if hostile_fps > 0 {
        anyhow::bail!(
            "{hostile_fps} benign fixture sample(s) graded HOSTILE (false positives); \
             see the warnings above. ({suspicious_fps} graded suspicious — tolerated.)"
        );
    }

    let models_ver = crate::models_repo::version()
        .map(|v| format!("  models: {v}"))
        .unwrap_or_default();
    if suspicious_fps > 0 {
        eprintln!(
            "validate ok (with {suspicious_fps} suspicious — tolerated):{models_ver}  \
             benign fixtures {passed}/{total} clean, {suspicious_fps} suspicious, 0 hostile"
        );
    } else {
        eprintln!(
            "validate ok:{models_ver}  benign fixtures {passed}/{total}  0 suspicious  0 hostile"
        );
    }
    Ok(())
}

/// Load the model and every specialist route, refusing a structurally
/// incompatible or degraded bundle before any trait corpus is touched.
fn load_model(config: &ScanConfig) -> Result<Model> {
    let model = crate::models_repo::load(config.model_dir(), config.thresholds(), config.level())?;
    model
        .validate_all_routes()
        .context("validating specialist model routes")?;

    // A model whose spec declares features this build's extractor cannot
    // produce is a hard failure in validate mode, not a warning: those slots
    // extract to zero, so the deployed model is silently degraded relative to
    // its training. A normal scan only warns here (it degrades gracefully), but
    // a deploy gate must not let a degraded model through. Absent *optional*
    // features — feature groups disabled at training, the normal subset case —
    // never appear in this list, so they stay non-fatal.
    let degraded = model.spec().degraded_feature_names();
    if !degraded.is_empty() {
        let preview: Vec<&str> = degraded.iter().map(String::as_str).take(10).collect();
        anyhow::bail!(
            "model degraded: feature_spec.json declares {} feature(s) this atomscan build's \
             extractor cannot produce, so they extract as zeros (e.g. {preview:?}); the model \
             is out of sync with this build — rebuild atomscan with matching feature \
             extraction before deploying",
            degraded.len(),
        );
    }
    Ok(model)
}

/// Warn when an LLM gate prefix matches nothing in the installed traits.
///
/// The gate names trait families and ids directly, so a taxonomy move breaks
/// it silently: the prefixes still compile, match nothing, and quietly stop
/// escalating the samples they were carrying. A no-op when no traits are
/// installed — there is nothing to compare against.
///
/// A warning, not a failure. A stale prefix costs the coverage of that one
/// prefix; refusing to start costs the whole node, and this compares against
/// whichever traits revision happens to be installed — which the traits
/// auto-update can change under running servers, with no scan release
/// involved. This command is the only place the installed tree is checked:
/// the test suite deliberately asserts nothing about it, since trait
/// definitions are validated in the traits repo, not here.
fn check_gate_prefixes() {
    let Ok(traits_dir) = cleave::traits_repo::try_resolve() else {
        return;
    };
    let problems = crate::interpret::validate_gate_prefixes(&traits_dir);
    if !problems.is_empty() {
        tracing::warn!(
            count = problems.len(),
            traits = %traits_dir.display(),
            prefixes = %problems.join("; "),
            "LLM gate signals match nothing in the installed traits; their coverage is \
             lost until the taxonomy and gate agree (criticality, probability and level \
             admissions still work)",
        );
    }
}

/// Analyze and classify every fixture in parallel, reporting progress and
/// slow fixtures as it goes.
fn scan_fixtures(
    config: &ScanConfig,
    model: &Model,
    targets: Vec<PathBuf>,
) -> Result<Vec<(PathBuf, Result<ClassifiedReport>)>> {
    // Keep model fixture validation cheap and deterministic: no YARA/radare2/UPX,
    // one engine shared by all target analyses, and analysis caching enabled.
    // The cache key includes the traits revision, so current trait edits still
    // invalidate stale reports without forcing every pre-commit run to rescan
    // the whole cleave fixture tree. The cache override is put back when this
    // returns.
    let _cache = CacheOverride::force_enabled();
    let mut options = cleave::AnalysisOptions {
        compact_members: true, // compact projection only
        yara: false,
        upx: false,
        slow_rule_ms: config.slow_rule_ms(),
        ..Default::default()
    };
    crate::engine::add_zip_passwords(&mut options, config.zip_passwords());
    // The engine carries the rules and the compact member folding production
    // scans use, so each fixture's members are folded under the rules it is
    // evaluated with. A process-global mapper would not do: validation never
    // loads one, and member features production keeps would go missing here.
    let engine = cleave::Engine::for_options(&options)?.with_compact_members(true);

    let total_targets = targets.len();
    eprintln!("validate fixtures: scanning {total_targets} benign targets...");
    let completed = AtomicUsize::new(0);
    let slow_fixtures = AtomicUsize::new(0);

    let results = targets
        .into_par_iter()
        .map(|path| {
            let started = Instant::now();
            let result = engine
                .analyze_file(&path, &options)
                .with_context(|| format!("cleave analysis of {}", path.display()))
                .and_then(|report| {
                    let analysis_elapsed = started.elapsed();
                    let classify_started = Instant::now();
                    let label = path.display().to_string();
                    // Validation consumes ML verdicts only: no LLM, renders,
                    // manifest listing, or dependency uploads.
                    let classified = engine::classify_report(
                        report,
                        engine::ClassifyRequest {
                            zip_passwords: config.zip_passwords(),
                            ..engine::ClassifyRequest::new(&label, &path, model)
                        },
                    );
                    let classify_elapsed = classify_started.elapsed();
                    if analysis_elapsed > SLOW_FIXTURE_THRESHOLD
                        || classify_elapsed > SLOW_FIXTURE_THRESHOLD
                    {
                        tracing::warn!(
                            fixture = %path.display(),
                            analysis_secs = analysis_elapsed.as_secs_f64(),
                            classify_secs = classify_elapsed.as_secs_f64(),
                            "slow fixture stage"
                        );
                    }
                    classified
                });
            let elapsed = started.elapsed();
            if elapsed > SLOW_FIXTURE_THRESHOLD {
                tracing::warn!(
                    fixture = %path.display(),
                    secs = elapsed.as_secs_f64(),
                    "slow fixture"
                );
                slow_fixtures.fetch_add(1, Ordering::Relaxed);
            }
            let done = completed.fetch_add(1, Ordering::Relaxed) + 1;
            if done == total_targets || done.is_multiple_of(PROGRESS_EVERY) {
                eprintln!("validate fixtures: {done}/{total_targets} complete");
            }
            (path, result)
        })
        .collect();

    let slow_count = slow_fixtures.load(Ordering::Relaxed);
    if slow_count > 0 {
        eprintln!(
            "validate fixtures: {slow_count} fixture(s) exceeded {}s",
            SLOW_FIXTURE_THRESHOLD.as_secs()
        );
    }
    Ok(results)
}

fn collect_targets() -> Result<Vec<PathBuf>> {
    let mut targets: Vec<PathBuf> = [
        "/bin/ls",
        "/bin/cp",
        "/bin/sh",
        "/usr/bin/curl",
        "/bin/capsh",
        "/bin/sulogin",
        "/bin/gpgconf",
        "/usr/lib/systemd/system/arptables.service",
        // Windows has none of the above; without these a host with no traits
        // checkout would have an empty corpus.
        r"C:\Windows\System32\cmd.exe",
        r"C:\Windows\System32\notepad.exe",
        r"C:\Windows\System32\curl.exe",
        r"C:\Windows\System32\tar.exe",
        r"C:\Windows\System32\whoami.exe",
    ]
    .into_iter()
    .map(PathBuf::from)
    .filter(|path| path.exists())
    .collect();

    if let Ok(traits_dir) = cleave::traits_repo::try_resolve() {
        let testdata = traits_dir.join("testdata");
        // The corpus moved under `baseline/`; older rulesets keep it at the top.
        let dn_dir = [
            testdata.join("baseline").join("does-nothing"),
            testdata.join("does-nothing"),
        ]
        .into_iter()
        .find(|dir| dir.is_dir());
        if let Some(dn_dir) = dn_dir {
            walk_files(&dn_dir, &mut targets)?;
        }
    }

    Ok(targets)
}

fn walk_files(dir: &Path, out: &mut Vec<PathBuf>) -> Result<()> {
    for entry in
        std::fs::read_dir(dir).with_context(|| format!("reading directory {}", dir.display()))?
    {
        let entry = entry?;
        let path = entry.path();
        let file_type = entry.file_type()?;
        if file_type.is_dir() {
            // The walk a scan takes: only a git object store is passed over.
            if crate::engine::git_object_store(&path) {
                continue;
            }
            walk_files(&path, out)?;
        } else if file_type.is_file() {
            out.push(path);
        }
    }
    Ok(())
}

/// What the benign fixture pass found.
#[derive(Debug, Default, PartialEq, Eq)]
struct FixtureTally {
    /// Targets graded benign throughout.
    passed: usize,
    total: usize,
    /// Targets in which something graded hostile: hard false positives.
    hostile_fps: usize,
    /// Targets whose worst grade was suspicious: tolerated.
    suspicious_fps: usize,
}

fn evaluate(
    results: Vec<(PathBuf, Result<ClassifiedReport>)>,
    thresholds: Thresholds,
) -> Result<FixtureTally> {
    let mut tally = FixtureTally::default();
    let mut analysis_failed = 0usize;

    for (path, result) in results {
        tally.total += 1;
        let result = match result {
            Ok(classified) => classified.result,
            Err(error) => {
                analysis_failed += 1;
                tracing::error!(
                    fixture = %path.display(),
                    error = format!("{error:#}"),
                    "fixture analysis failed"
                );
                continue;
            }
        };

        // Worst grade across the sample and any embedded artifact decides the
        // outcome: a benign fixture file is a HARD failure only if something in
        // it grades Hostile. A merely Suspicious top-grade is reported but
        // tolerated — the operator accepts suspicious on benign input.
        let label = path.display().to_string();
        let root = Decision {
            class: result.classification,
            probability: result.probability,
            threshold: result.threshold,
            level: result.level,
        };
        let embedded = result.embedded_files.values().map(|e| {
            let decision = Decision {
                class: e.classification,
                probability: e.probability,
                threshold: e.threshold,
                level: e.level,
            };
            (
                format!("{label}!!{}", e.path),
                decision,
                e.top_findings.as_slice(),
            )
        });
        let mut worst = Classification::Benign;
        for (label, decision, findings) in
            std::iter::once((label.clone(), root, result.top_findings.as_slice())).chain(embedded)
        {
            if decision.class == Classification::Benign {
                continue;
            }
            worst = worst.max(decision.class);
            warn_nonbenign(&label, &decision, thresholds, findings);
        }

        match worst {
            Classification::Hostile => tally.hostile_fps += 1,
            Classification::Suspicious => tally.suspicious_fps += 1,
            Classification::Benign => tally.passed += 1,
        }
    }

    if analysis_failed > 0 {
        anyhow::bail!(
            "{analysis_failed} validation check(s) failed during analysis ({}/{} targets benign, {} hostile FP, {} suspicious)",
            tally.passed,
            tally.total,
            tally.hostile_fps,
            tally.suspicious_fps,
        );
    }
    Ok(tally)
}

/// The warning for one non-benign grade on a benign fixture, with the
/// findings that drove it.
fn warn_nonbenign(
    label: &str,
    decision: &Decision,
    thresholds: Thresholds,
    findings: &[engine::TopFinding],
) {
    let findings: Vec<String> = findings
        .iter()
        .map(|f| format!("l{} {}: {}", f.crit.rank(), f.id, f.desc))
        .collect();
    tracing::warn!(
        fixture = label,
        grade = %decision.class,
        level = %decision.level,
        probability = decision.probability,
        decision_threshold = decision.threshold,
        margin_logit = logit_margin(decision.probability, decision.threshold),
        suspicious_threshold = thresholds.suspicious,
        hostile_threshold = thresholds.hostile,
        findings = %findings.join("; "),
        "benign fixture graded non-benign"
    );
}

/// Forces cleave's analysis cache on for the life of the guard, then restores
/// the setting that was in effect before.
struct CacheOverride {
    previous: bool,
}

impl CacheOverride {
    fn force_enabled() -> Self {
        let previous = cleave::cache::skip_cache();
        cleave::cache::set_skip_cache_override(Some(false));
        Self { previous }
    }
}

impl Drop for CacheOverride {
    fn drop(&mut self) {
        cleave::cache::set_skip_cache_override(Some(self.previous));
    }
}

/// Decision margin in log-odds: `logit(probability) - logit(threshold)`.
/// Positive means the file crossed its threshold and fired.
///
/// Fixed-decimal probabilities cannot express these decisions. Both ends of the
/// range are degenerate under `{:.4}`: a malformed bundle once decided an
/// OpenDocument file at probability 1.031e-05 against a threshold of
/// 8.072e-06, printing `probability=0.0000 decision_threshold=0.0000`, and the
/// far commoner case of a threshold at 0.99954 against a score of 0.99955
/// prints both as `0.9995`. Either way the warning shows a verdict with no
/// visible cause, on the one line an operator has to work from.
///
/// Log-odds is the scale the thresholds are actually built in — training fits
/// the whole per-level threshold curve in logit space — so equal steps
/// here are equal steps of evidence, and one signed number says both which way
/// the decision went and by how much. The raw probability and threshold are
/// still printed alongside, at full precision.
fn logit_margin(probability: f32, threshold: f32) -> f64 {
    // f32 probabilities saturate at both ends; clamp inside the representable
    // open interval so a saturated score yields a large finite margin rather
    // than an infinity.
    fn logit(p: f64) -> f64 {
        let p = p.clamp(1e-45, 1.0 - f64::from(f32::EPSILON));
        (p / (1.0 - p)).ln()
    }
    logit(f64::from(probability)) - logit(f64::from(threshold))
}

#[cfg(test)]
mod logit_margin_tests {
    use super::logit_margin;

    /// An OpenDocument decision at the bottom of the range. Under `{:.4}` the
    /// probability and its threshold both print as `0.0000`; the margin says it
    /// fired, and by how little.
    #[test]
    fn separates_a_decision_at_the_bottom_of_the_range() {
        let margin = logit_margin(1.031_160_4e-5, 8.072_087e-6);
        assert!(margin > 0.0, "file crossed its threshold: {margin}");
        assert!((margin - 0.245).abs() < 0.01, "{margin}");
    }

    /// The commoner case, and the one plain `{:.4}` also loses: a threshold at
    /// 0.99954 against a score just under it, both printing as `0.9995`.
    #[test]
    fn separates_a_decision_at_the_top_of_the_range() {
        let margin = logit_margin(0.999_541_5, 0.999_545_6);
        assert!(margin < 0.0, "file stayed under its threshold: {margin}");
        assert!(
            margin.abs() < 0.05,
            "a near-miss is a small margin: {margin}"
        );
    }

    /// A saturated f32 score must not produce an infinity.
    #[test]
    fn saturated_scores_stay_finite() {
        assert!(logit_margin(1.0, 0.5).is_finite());
        assert!(logit_margin(0.0, 0.5).is_finite());
        assert!(logit_margin(1.0, 1.0).is_finite());
    }
}
