//! Inline release-drift analysis during a normal scan (`--drift`).
//!
//! When scanning a versioned PURL (or a followed PURL dependency), this module
//! compares the analyzed release against its previous version and records the
//! resulting drift opinions on the artifact's [`UploadDoc`], steering its
//! verdict upward per `docs/grading.md`.
//!
//! Three modes trade off latency and depth:
//! - [`DriftMode::Fast`]: compare against a stored version 8 baseline from
//!   OpenHash (`?full=1`) or Hopper, using equal risk-based truncation on both
//!   sides. Under `--local` (no OpenHash), behaves like `Balanced`.
//! - [`DriftMode::Balanced`]: try a stored baseline first; escalate to a local
//!   fetch of the previous release when new top-4-level trait directories (or a
//!   stored drift heuristic) appear. On a baseline miss or `--local`, fetch the
//!   previous release locally only when the artifact lands on the S0–S9
//!   continuum or any judge voted suspicious or hostile.
//! - [`DriftMode::Slow`]: always fetch the previous release locally and run
//!   full byte-level drift analysis (including byte-verified heuristics and
//!   `--llm` when configured).

use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use anyhow::{Context as _, Result};
use cleave::diff::{DiffInput, ScopeMask};
use cleave::{AnalysisOptions, AnalysisReport, Criticality};

use super::jurors::{self, MeasuredContext};
use super::{Change, Fetched, Side};
use crate::DriftMode;
use crate::engine::{UploadDoc, UploadStamp};
use crate::interpret::{InterpretConfig, Interpretation};
use crate::model::{Classification, Decision, Level, Model};

/// Outcome of inline `--drift` analysis on a scanned PURL.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ScanDrift {
    /// Previous release PURL compared against.
    pub previous: String,
    /// How the baseline was obtained: `"stored"` (OpenHash/Hopper `?full=1`)
    /// or `"local"` (fetched and diffed locally).
    pub source: String,
    /// Whether drift steered the artifact's final verdict upward.
    pub steered: bool,
    /// Verdict of `drift_traits`, when recorded.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "opt_class_name"
    )]
    pub traits: Option<Classification>,
    /// Verdict of `drift_heuristic`, when recorded.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "opt_class_name"
    )]
    pub heuristic: Option<Classification>,
    /// Verdict of `drift_ml`, when recorded.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "opt_class_name"
    )]
    pub ml: Option<Classification>,
    /// Verdict of `drift_llm`, when recorded.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "opt_class_name"
    )]
    pub llm: Option<Classification>,
    /// Short explanation from the deciding drift juror, when non-benign.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

mod opt_class_name {
    use crate::model::Classification;
    use serde::{Deserialize, Deserializer, Serializer};

    pub(super) fn serialize<S: Serializer>(
        value: &Option<Classification>,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        match value {
            Some(class) => serializer.serialize_str(class.as_str()),
            None => serializer.serialize_none(),
        }
    }

    pub(super) fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Option<Classification>, D::Error> {
        let raw: Option<String> = Option::deserialize(deserializer)?;
        raw.map(|s| match s.as_str() {
            "benign" => Ok(Classification::Benign),
            "suspicious" => Ok(Classification::Suspicious),
            "hostile" => Ok(Classification::Hostile),
            other => Err(serde::de::Error::custom(format!(
                "unknown classification: {other}"
            ))),
        })
        .transpose()
    }
}

/// File-level judge readings used by [`DriftMode::Balanced`] to decide whether
/// to fetch the previous release locally when no stored baseline is available.
#[derive(Debug, Clone, Copy)]
pub(crate) struct FallbackSignals {
    pub(crate) verdict: Decision,
    pub(crate) ml: Decision,
    pub(crate) floor: Option<Classification>,
    pub(crate) file_llm: Option<Classification>,
    pub(crate) openhash: Option<Classification>,
}

/// Inputs for inline drift analysis of one scanned artifact.
pub(crate) struct InlineDrift<'a> {
    pub(crate) mode: DriftMode,
    pub(crate) purl: &'a str,
    pub(crate) sha256: &'a str,
    pub(crate) size_bytes: u64,
    pub(crate) label: &'a str,
    pub(crate) new_path: &'a Path,
    pub(crate) new_bytes: Option<&'a [u8]>,
    pub(crate) model: &'a Model,
    pub(crate) interpret: Option<&'a InterpretConfig>,
    pub(crate) file_llm: Option<&'a Interpretation>,
    pub(crate) follow: crate::fetch::FetchPolicy,
    pub(crate) zip_passwords: &'a [String],
    pub(crate) cancellation: Option<&'a Arc<AtomicBool>>,
    pub(crate) signals: FallbackSignals,
}

/// Run inline `--drift` for one scanned artifact, recording opinions on `doc`.
///
/// Always fails open: missing previous versions, network/baseline misses, or
/// transient comparison errors are logged and return `None`, leaving the
/// ordinary scan verdict intact.
pub(crate) fn run_inline(req: &InlineDrift<'_>, doc: &mut UploadDoc) -> Option<ScanDrift> {
    if !req.mode.is_enabled() || doc.verdict().is_none() {
        return None;
    }
    if req
        .cancellation
        .is_some_and(|cancel| cancel.load(Ordering::Acquire))
    {
        return None;
    }
    // Only versioned PURLs have a well-defined previous release.
    let parsed = fletch::purl::Purl::parse(req.purl).ok()?;
    parsed.version()?;

    // Under `--local` (or when neither OpenHash nor Hopper is armed), `Fast`
    // behaves like `Balanced` so it gates local fetches on S0–S9 / judges.
    let has_remote = crate::remote::asking() || crate::corpus_precheck::hopper().is_some();
    let mode = req.mode.effective(!has_remote, false);

    let previous = match crate::fetch::previous_version(req.purl) {
        Ok(Some(prev)) => prev,
        Ok(None) => {
            tracing::debug!(purl = req.purl, "inline drift: no earlier release");
            return None;
        }
        Err(error) => {
            tracing::debug!(purl = req.purl, %error, "inline drift: could not resolve previous version");
            return None;
        }
    };

    if req
        .cancellation
        .is_some_and(|cancel| cancel.load(Ordering::Acquire))
    {
        return None;
    }

    let before = doc.verdict()?;
    let options = inline_options(req.zip_passwords, req.cancellation);

    let source = match mode {
        DriftMode::Off => return None,
        DriftMode::Slow => {
            if !run_local(req, &previous, &options, doc) {
                return None;
            }
            "local"
        }
        DriftMode::Fast | DriftMode::Balanced => {
            let stored = crate::remote::full_purl(&previous);
            match stored {
                Some(old_v8) => {
                    match run_stored(req, &previous, &old_v8, &options, doc, mode) {
                        StoredOutcome::Done => "stored",
                        StoredOutcome::Escalate(pending) => {
                            tracing::info!(
                                purl = req.purl,
                                previous = %previous,
                                "inline drift: stored diff warrants a local baseline fetch"
                            );
                            if run_local(req, &previous, &options, doc) {
                                "local"
                            } else if pending.record(req, &previous, &options, doc) {
                                // Fall back to the stored comparison when local fetch fails.
                                "stored"
                            } else {
                                return None;
                            }
                        }
                        StoredOutcome::Unchanged => return None,
                        StoredOutcome::Failed => {
                            if mode == DriftMode::Balanced
                                && qualifies_for_local_fallback(&req.signals, req.model)
                                && run_local(req, &previous, &options, doc)
                            {
                                "local"
                            } else {
                                return None;
                            }
                        }
                    }
                }
                None => {
                    if mode == DriftMode::Balanced
                        && qualifies_for_local_fallback(&req.signals, req.model)
                    {
                        tracing::debug!(
                            purl = req.purl,
                            previous = %previous,
                            "inline drift: no stored baseline; fetching previous release locally (artifact met S0-S9 / judge cutoff)"
                        );
                        if !run_local(req, &previous, &options, doc) {
                            return None;
                        }
                        "local"
                    } else {
                        tracing::debug!(
                            purl = req.purl,
                            previous = %previous,
                            mode = mode.as_str(),
                            "inline drift: no stored baseline available; skipping"
                        );
                        return None;
                    }
                }
            }
        }
    };

    let after = doc.verdict()?;
    let steered = crate::engine::decision_outranks(&after, &before);
    let votes = doc.drift_opinions();
    Some(ScanDrift {
        previous,
        source: source.to_owned(),
        steered,
        traits: votes.traits,
        heuristic: votes.heuristic,
        ml: votes.ml,
        llm: votes.llm,
        reason: votes.reason,
    })
}

/// Deferred stored comparison held when `Balanced` escalates to a local fetch,
/// avoiding a wasted `drift_ml` pass unless the local fetch fails.
struct PendingStored {
    old_sha: String,
    compared: AnalysisReport,
}

impl PendingStored {
    fn record(
        self,
        req: &InlineDrift<'_>,
        previous: &str,
        options: &AnalysisOptions,
        doc: &mut UploadDoc,
    ) -> bool {
        let staged_new = stage_new(req).ok();
        let new_path = staged_new
            .as_ref()
            .map_or_else(|| Path::new(req.purl), |s| s.path.as_path());
        let change = Change::from_compared(
            Side {
                name: previous,
                path: Path::new(previous),
            },
            Side {
                name: req.purl,
                path: new_path,
            },
            options,
            self.compared,
        );
        if let Err(error) = jurors::record_stored_with_ml(
            &change,
            &self.old_sha,
            req.size_bytes,
            req.model,
            options,
            doc,
        ) {
            tracing::warn!(purl = req.purl, previous, %error, "inline drift: recording stored rules failed");
            return false;
        }
        true
    }
}

enum StoredOutcome {
    /// Stored diff recorded on `doc` and no escalation needed.
    Done,
    /// `Balanced` wants a full local byte diff; holds the stored comparison in
    /// case the local fetch fails.
    Escalate(Box<PendingStored>),
    /// Previous release had identical bytes.
    Unchanged,
    /// Stored baseline could not be decoded or diffed.
    Failed,
}

fn run_stored(
    req: &InlineDrift<'_>,
    previous: &str,
    old_v8: &[u8],
    options: &AnalysisOptions,
    doc: &mut UploadDoc,
    mode: DriftMode,
) -> StoredOutcome {
    let info = req.model.info();
    let model_version = format!("v{}.{}", info.version, info.abi_version);
    let stamp = UploadStamp {
        at: "",
        model: &model_version,
        worker: None,
        ms: None,
    };
    // Encode `new` through the exact same v8 retention & serialization path
    // that produced `old_v8` (risk-ordered 256-member cap) so both sides are
    // truncated identically for an equal diff.
    let Some(new_v8) = doc.encode(req.sha256, req.file_llm, &stamp) else {
        tracing::warn!(
            purl = req.purl,
            "inline drift: could not encode v8 document for stored diff"
        );
        return StoredOutcome::Failed;
    };
    let (old_sha, compared) = match stored_diff(previous, old_v8, req.purl, &new_v8) {
        Ok(Some(pair)) => pair,
        Ok(None) => return StoredOutcome::Unchanged,
        Err(error) => {
            tracing::warn!(
                purl = req.purl,
                previous,
                error = %format!("{error:#}"),
                "inline drift: stored v8 diff failed"
            );
            return StoredOutcome::Failed;
        }
    };
    let change = Change::from_compared(
        Side {
            name: previous,
            path: Path::new(previous),
        },
        Side {
            name: req.purl,
            path: Path::new(req.purl),
        },
        options,
        compared,
    );
    if mode == DriftMode::Balanced && should_escalate_stored(&change) {
        return StoredOutcome::Escalate(Box::new(PendingStored {
            old_sha,
            compared: change.into_compared(),
        }));
    }
    let pending = PendingStored {
        old_sha,
        compared: change.into_compared(),
    };
    if pending.record(req, previous, options, doc) {
        StoredOutcome::Done
    } else {
        StoredOutcome::Failed
    }
}

fn run_local(
    req: &InlineDrift<'_>,
    previous: &str,
    options: &AnalysisOptions,
    doc: &mut UploadDoc,
) -> bool {
    let before = match Fetched::resolve(previous, false, false) {
        Ok(fetched) => fetched,
        Err(error) => {
            tracing::warn!(purl = req.purl, previous, %error, "inline drift: could not fetch previous release");
            return false;
        }
    };
    if req
        .cancellation
        .is_some_and(|cancel| cancel.load(Ordering::Acquire))
    {
        return false;
    }
    let base_sha = match sha_for_side(&before.path) {
        Ok(sha) => sha,
        Err(error) => {
            tracing::warn!(purl = req.purl, previous, %error, "inline drift: could not hash previous release");
            return false;
        }
    };
    if base_sha == req.sha256 {
        return false;
    }
    let staged = match stage_new(req) {
        Ok(staged) => staged,
        Err(error) => {
            tracing::warn!(purl = req.purl, %error, "inline drift: could not stage new artifact");
            return false;
        }
    };
    let change = match Change::measure(
        Side {
            name: previous,
            path: &before.path,
        },
        Side {
            name: req.purl,
            path: &staged.path,
        },
        options,
    ) {
        Ok(change) => change,
        Err(error) => {
            tracing::warn!(purl = req.purl, previous, %error, "inline drift: local comparison failed");
            return false;
        }
    };
    if let Err(error) = jurors::record_measured_with(
        &change,
        &base_sha,
        req.size_bytes,
        MeasuredContext {
            model: req.model,
            options,
            follow: req.follow,
            interpret: req.interpret,
            zip_passwords: req.zip_passwords,
            cancellation: req.cancellation.map(Arc::as_ref),
            cpu_lease: None,
            background: false,
        },
        doc,
    ) {
        tracing::warn!(purl = req.purl, previous, %error, "inline drift: recording local opinions failed");
        return false;
    }
    true
}

struct StagedNew {
    path: PathBuf,
    _dir: Option<tempfile::TempDir>,
}

fn stage_new(req: &InlineDrift<'_>) -> Result<StagedNew> {
    if req.new_path.is_file() {
        return Ok(StagedNew {
            path: req.new_path.to_path_buf(),
            _dir: None,
        });
    }
    let bytes = req
        .new_bytes
        .context("new artifact bytes unavailable for local drift")?;
    let dir = tempfile::Builder::new()
        .prefix("atomscan-drift-new-")
        .tempdir()?;
    let filename = Path::new(req.label)
        .file_name()
        .and_then(std::ffi::OsStr::to_str)
        .filter(|s| !s.is_empty() && !s.contains(['/', '\\']))
        .unwrap_or("artifact");
    let path = dir.path().join(filename);
    std::fs::write(&path, bytes)?;
    Ok(StagedNew {
        path,
        _dir: Some(dir),
    })
}

fn sha_for_side(path: &Path) -> Result<String> {
    if path.is_file() {
        return Ok(crate::digest::sha256_file(path)?);
    }
    // For multi-file releases (e.g., Debian directory), compute a deterministic
    // digest over the sorted file hashes.
    use sha2::{Digest, Sha256};
    let mut entries = ::drift::files(path)?;
    entries.sort();
    let mut hasher = Sha256::new();
    for entry in entries {
        let rel = entry.strip_prefix(path).unwrap_or(&entry);
        hasher.update(rel.to_string_lossy().as_bytes());
        hasher.update([0]);
        hasher.update(crate::digest::sha256_file(&entry)?.as_bytes());
        hasher.update([0]);
    }
    Ok(crate::digest::hex(&hasher.finalize()))
}

fn inline_options(
    zip_passwords: &[String],
    cancellation: Option<&Arc<AtomicBool>>,
) -> AnalysisOptions {
    let mut opts = AnalysisOptions {
        compact_members: true,
        slow_rule_ms: crate::cli::DEFAULT_SLOW_RULE_MS,
        cancellation: cancellation.cloned(),
        ..Default::default()
    };
    crate::engine::add_zip_passwords(&mut opts, zip_passwords);
    opts
}

/// Diff two equally-truncated version 8 NDJSON results via `cleave::diff::diff_inputs`.
///
/// Returns `Ok(None)` when both results describe identical root bytes.
///
/// # Errors
/// When either body cannot be decoded as version 8 NDJSON or diff rules fail to load.
pub fn stored_diff(
    old_purl: &str,
    old_v8: &[u8],
    new_purl: &str,
    new_v8: &[u8],
) -> Result<Option<(String, AnalysisReport)>> {
    let old_input =
        DiffInput::from_v8_result(old_v8).context("decoding stored baseline v8 result")?;
    let new_input =
        DiffInput::from_v8_result(new_v8).context("decoding current artifact v8 result")?;
    let old_sha = old_input.sha256().to_owned();
    if old_sha == new_input.sha256() {
        return Ok(None);
    }
    let compared = cleave::diff::diff_inputs(
        (Path::new(old_purl), old_input),
        (Path::new(new_purl), new_input),
        ScopeMask::all(),
        0,
    )?;
    Ok(Some((old_sha, compared)))
}

/// Whether `Balanced` should fetch the previous release locally when no stored
/// baseline is available (or in `--local` mode).
///
/// True when the artifact lands anywhere on the S0–S9 continuum
/// (`Level::At(n)` with `n <= preset_fpr(9)`), or when any judge cast a
/// suspicious or hostile vote.
#[must_use]
pub(crate) fn qualifies_for_local_fallback(signals: &FallbackSignals, model: &Model) -> bool {
    let default_fpr = model
        .fpr_policy()
        .map_or(crate::model::DEFAULT_SEVERITY_LEVEL, |p| p.default_fpr);
    let s9 = crate::model::preset_fpr(9, default_fpr, model.grid_max());
    qualifies_for_local_fallback_at(signals, s9)
}

#[must_use]
fn qualifies_for_local_fallback_at(signals: &FallbackSignals, s9: u16) -> bool {
    let any_judge_flagged = signals.verdict.class >= Classification::Suspicious
        || signals.ml.class >= Classification::Suspicious
        || signals
            .floor
            .is_some_and(|c| c >= Classification::Suspicious)
        || signals
            .file_llm
            .is_some_and(|c| c >= Classification::Suspicious)
        || signals
            .openhash
            .is_some_and(|c| c >= Classification::Suspicious);
    any_judge_flagged
        || matches!(signals.verdict.level, Level::At(n) if n <= s9)
        || matches!(signals.ml.level, Level::At(n) if n <= s9)
}

/// Whether a stored-report diff warrants escalating to a full local byte diff
/// in [`DriftMode::Balanced`]: a new top-4-level behavioral trait directory was
/// added, a stored drift heuristic or severe diff rule fired, or candidate
/// evidence needs source comparison.
#[must_use]
pub fn should_escalate_stored(change: &Change<'_>) -> bool {
    let compared = change.compared();
    if has_new_trait_directory(compared)
        || change.needs_config_sources()
        || change.needs_objective_sources()
    {
        return true;
    }
    if change.heuristic(false).is_some() {
        return true;
    }
    compared
        .diff
        .iter()
        .flat_map(|diff| &diff.files)
        .flat_map(|file| &file.findings)
        .any(|finding| finding.crit >= Criticality::Suspicious)
}

/// Top 4 levels of a trait's directory hierarchy (the rule name after `::`
/// stripped, then at most 4 `/`-separated segments).
#[must_use]
pub(crate) fn trait_dir4(id: &str) -> &str {
    let path = id.split("::").next().unwrap_or(id);
    let mut slashes = 0usize;
    for (idx, byte) in path.bytes().enumerate() {
        if byte == b'/' {
            slashes += 1;
            if slashes == 4 {
                return path.get(..idx).unwrap_or(path);
            }
        }
    }
    path
}

/// Whether a 4-level trait directory represents a behavioral signal rather
/// than routine file/package metadata churn.
fn is_behavioral_dir(dir: &str) -> bool {
    !dir.is_empty()
        && (!dir.starts_with("metadata/") || dir == "metadata/package/scripts/lifecycle")
}

/// Whether `compared` added any behavioral top-4-level trait directory that was
/// absent from the older release.
#[must_use]
pub(crate) fn has_new_trait_directory(compared: &AnalysisReport) -> bool {
    // When cleave populated `/delta/behavior_families_added`, trust it directly:
    // it compares all traits on both sides, including unchanged ones that
    // `ScopeDiff` omits.
    if let Some(added) = compared
        .values_tree
        .as_deref()
        .and_then(|values| values.pointer("/delta/behavior_families_added"))
        .and_then(serde_json::Value::as_array)
    {
        return added
            .iter()
            .filter_map(serde_json::Value::as_str)
            .map(trait_dir4)
            .any(is_behavioral_dir);
    }
    let Some(diff) = &compared.diff else {
        return false;
    };
    let scopes = || {
        std::iter::once(&diff.scopes.traits)
            .chain(diff.files.iter().map(|file| &file.scopes.traits))
            .flatten()
    };
    let mut old_dirs: HashSet<&str> = HashSet::new();
    for scope in scopes() {
        for t in &scope.removed {
            old_dirs.insert(trait_dir4(&t.id));
        }
        for c in &scope.changed {
            old_dirs.insert(trait_dir4(&c.old.id));
        }
    }
    scopes().any(|scope| {
        scope.added.iter().any(|t| {
            let dir = trait_dir4(&t.id);
            is_behavioral_dir(dir) && !old_dirs.contains(dir)
        })
    })
}

#[cfg(test)]
#[allow(clippy::expect_used, clippy::unwrap_used)]
mod tests {
    use super::*;
    use cleave::types::{
        Changed, DiffReportV1, FileDiffEntry, FileStatus, ScopeDiff, ScopeDiffs, TraitChange,
    };

    fn trait_change(id: &str, crit: Criticality) -> TraitChange {
        TraitChange {
            id: id.to_owned(),
            crit,
            ..TraitChange::default()
        }
    }

    fn report_with_traits(
        added: Vec<TraitChange>,
        removed: Vec<TraitChange>,
        changed: Vec<Changed<TraitChange>>,
    ) -> AnalysisReport {
        let mut report = AnalysisReport::new(cleave::types::TargetInfo::default());
        report.diff = Some(DiffReportV1 {
            old_root: "pkg:npm/foo@1.0.0".into(),
            new_root: "pkg:npm/foo@1.0.1".into(),
            release: Default::default(),
            summary: Default::default(),
            scopes: ScopeDiffs::default(),
            files: vec![FileDiffEntry {
                path: "index.js".into(),
                file_type: None,
                status: FileStatus::Changed,
                identity: None,
                scopes: ScopeDiffs {
                    traits: Some(ScopeDiff {
                        added,
                        removed,
                        changed,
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
    }

    #[test]
    fn trait_dir4_caps_at_four_segments_and_strips_rule_name() {
        assert_eq!(
            trait_dir4("objectives/execution/shell/bash/sub::run"),
            "objectives/execution/shell/bash"
        );
        assert_eq!(
            trait_dir4("objectives/execution/shell/bash::run"),
            "objectives/execution/shell/bash"
        );
        assert_eq!(
            trait_dir4("micro-behaviors/process/create::exec"),
            "micro-behaviors/process/create"
        );
        assert_eq!(
            trait_dir4("metadata/package/scripts/lifecycle::postinstall"),
            "metadata/package/scripts/lifecycle"
        );
    }

    #[test]
    fn new_trait_directory_ignores_same_dir_churn_and_routine_metadata() {
        // Same 4-level dir as an existing trait (changed/removed) -> not a new dir.
        let same_dir = report_with_traits(
            vec![trait_change(
                "objectives/execution/shell/bash/v2::new-rule",
                Criticality::Notable,
            )],
            vec![trait_change(
                "objectives/execution/shell/bash/v1::old-rule",
                Criticality::Notable,
            )],
            Vec::new(),
        );
        assert!(!has_new_trait_directory(&same_dir));

        // Routine metadata churn -> ignored.
        let meta_only = report_with_traits(
            vec![trait_change(
                "metadata/file/size::larger",
                Criticality::Notable,
            )],
            Vec::new(),
            Vec::new(),
        );
        assert!(!has_new_trait_directory(&meta_only));

        // Lifecycle hook metadata -> counts as behavioral!
        let hook = report_with_traits(
            vec![trait_change(
                "metadata/package/scripts/lifecycle::postinstall",
                Criticality::Notable,
            )],
            Vec::new(),
            Vec::new(),
        );
        assert!(has_new_trait_directory(&hook));

        // Brand-new behavioral 4-level directory -> triggers escalation.
        let new_dir = report_with_traits(
            vec![trait_change(
                "objectives/credential-access/env/dotenv::read",
                Criticality::Notable,
            )],
            vec![trait_change(
                "objectives/execution/shell/bash::run",
                Criticality::Notable,
            )],
            Vec::new(),
        );
        assert!(has_new_trait_directory(&new_dir));
    }

    #[test]
    fn new_trait_directory_reads_values_tree_behavior_families_added() {
        let mut report = AnalysisReport::new(cleave::types::TargetInfo::default());
        report.values_tree = Some(Box::new(serde_json::json!({
            "delta": {
                "behavior_families_added": ["micro-behaviors/communications/http/upload"]
            }
        })));
        assert!(has_new_trait_directory(&report));

        // Empty behavior_families_added means cleave confirmed no new family was
        // added (even if a new trait appeared inside an unchanged family).
        let mut quiet = report_with_traits(
            vec![trait_change(
                "objectives/execution/shell/bash::brand-new-rule-in-unchanged-dir",
                Criticality::Notable,
            )],
            Vec::new(),
            Vec::new(),
        );
        quiet.values_tree = Some(Box::new(serde_json::json!({
            "delta": { "behavior_families_added": [] }
        })));
        assert!(!has_new_trait_directory(&quiet));
    }

    #[test]
    fn local_fallback_triggers_on_s0_s9_or_any_suspicious_judge() {
        let benign = Decision {
            class: Classification::Benign,
            probability: 0.01,
            threshold: 0.5,
            level: Level::Clean,
        };
        let default_fpr = crate::model::DEFAULT_SEVERITY_LEVEL;
        let max_fpr = crate::model::MAX_FPR;
        let s9 = crate::model::preset_fpr(9, default_fpr, max_fpr);

        let check = |signals: FallbackSignals| qualifies_for_local_fallback_at(&signals, s9);

        let clean = FallbackSignals {
            verdict: benign,
            ml: benign,
            floor: None,
            file_llm: None,
            openhash: None,
        };
        assert!(!check(clean));
        assert!(check(FallbackSignals {
            ml: Decision {
                level: Level::At(s9),
                ..benign
            },
            ..clean
        }));
        assert!(!check(FallbackSignals {
            ml: Decision {
                level: Level::At(s9.saturating_add(1)),
                ..benign
            },
            ..clean
        }));
        assert!(check(FallbackSignals {
            floor: Some(Classification::Suspicious),
            ..clean
        }));
        assert!(check(FallbackSignals {
            file_llm: Some(Classification::Suspicious),
            ..clean
        }));
        assert!(check(FallbackSignals {
            openhash: Some(Classification::Suspicious),
            ..clean
        }));
    }
}
