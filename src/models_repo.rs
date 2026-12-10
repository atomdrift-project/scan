//! Locates the model bundle and installs/updates it from the published bundle.
//!
//! Models are distributed as `.tar.zst` bundles from the update bucket,
//! verified by sha256 against the bucket's own (unsigned) manifest — see
//! [`crate::model_update`], which `atomscan rules update` drives. This module
//! handles *resolution* (where the bundle lives) and the first-run bootstrap
//! install. The bundle root *is* what [`crate::model::Model::load`] reads: a
//! routed ensemble whose `general/` route holds `feature_spec.json` and
//! `model.onnx` (or `models/seed_*.onnx`). No git.
//!
//! On-disk layout: `<data_dir>/atomdrift/scan/models/azoth`.
//!
//! Resolution order:
//! 1. `SCAN_MODELS_DIR` env var (a ready-to-load bundle directory)
//! 2. The default bundle directory (bootstrapped if missing)
//!
//! For development, symlink the bundle path to a local working tree.

use anyhow::{Context, Result};
use std::path::{Path, PathBuf};

/// Resolve the models bundle directory, bootstrap-installing (a download) if
/// nothing is installed yet.
///
/// Returns the path suitable for [`crate::model::Model::load`].
///
/// # Errors
/// Returns an error if `SCAN_MODELS_DIR` names a missing directory, or the
/// first-run install fails.
pub fn ensure_model_dir() -> Result<PathBuf> {
    if let Some(explicit) = crate::env::path(crate::env::SCAN_MODELS_DIR) {
        if explicit.is_dir() {
            tracing::debug!(dir = %explicit.display(), "using models from SCAN_MODELS_DIR");
            return Ok(explicit);
        }
        anyhow::bail!("SCAN_MODELS_DIR={} does not exist", explicit.display());
    }

    let data_dir = default_models_dir()?;
    // `settle`: an update between its swap's two renames is not a first run.
    if has_models(&data_dir) || (crate::bundle::settle(&data_dir) && has_models(&data_dir)) {
        tracing::debug!(dir = %data_dir.display(), "using installed models");
        return Ok(data_dir);
    }

    if crate::settings::current().offline {
        anyhow::bail!(
            "--offline needs models already installed at {}: run once without --offline to install them",
            data_dir.display()
        );
    }
    eprintln!("First run: downloading Atomdrift Scan models...");
    crate::model_update::update(&data_dir, false, false)
        .with_context(|| format!("failed to install models to {}", data_dir.display()))?;
    Ok(data_dir)
}

/// Load the model in `dir`, at `thresholds` or `level`.
///
/// When `dir` is the installed bundle, auto-update is enabled (neither
/// `--offline` nor `--no-update`), and it does not load — partly installed, or
/// built for another release — it is quietly updated once per process and
/// loaded again before reporting an error: nobody should have to repair what
/// the updater put there. Models named by `SCAN_MODELS_DIR` are used as they
/// are, and `--offline`/`--no-update` download nothing, so for those a failure
/// is returned as-is.
///
/// # Errors
/// The model does not load, and either cannot be updated here or still does
/// not load once updated.
pub fn load(
    dir: &Path,
    thresholds: Option<crate::model::Thresholds>,
    level: Option<u16>,
) -> Result<crate::model::Model> {
    use crate::model::Model;
    if crate::env::path(crate::env::SCAN_MODELS_DIR).is_some() {
        return Model::load(dir, thresholds, level).with_context(|| {
            format!(
                "SCAN_MODELS_DIR={} is not a usable model bundle",
                dir.display()
            )
        });
    }
    load_with(
        || Model::load(dir, thresholds, level),
        |error| try_quiet_update(dir, error),
    )
}

/// Whether `dir` is the default installed model bundle and automatic updates
/// are enabled (neither `--offline` nor `--no-update`, nor `SCAN_MODELS_DIR`).
fn can_auto_update(dir: &Path) -> bool {
    crate::env::path(crate::env::SCAN_MODELS_DIR).is_none()
        && crate::settings::current().auto_update_enabled()
        && default_models_dir().is_ok_and(|default| default == dir)
}

/// Quietly try to update the installed model bundle, once per process.
///
/// Returns `None` when `dir` is not eligible for auto-update (explicit
/// `SCAN_MODELS_DIR`, another directory, `--offline`, or `--no-update`),
/// `Some(Ok(true))` when a bundle was installed, `Some(Ok(false))` when the
/// updater left the directory alone (e.g. a git checkout), or `Some(Err(why))`
/// when updating failed.
pub(crate) fn try_quiet_update(
    dir: &Path,
    reason: &anyhow::Error,
) -> Option<std::result::Result<bool, String>> {
    if !can_auto_update(dir) {
        return None;
    }
    // Once per process, and every caller waits for it: a server's threads
    // that all failed to load are answered by one update.
    static UPDATED: std::sync::OnceLock<std::result::Result<bool, String>> =
        std::sync::OnceLock::new();
    Some(
        UPDATED
            .get_or_init(|| {
                tracing::debug!(
                    dir = %dir.display(),
                    error = format!("{reason:#}"),
                    "the installed models do not load; quietly updating them"
                );
                crate::model_update::update(dir, true, true).map_err(|e| format!("{e:#}"))
            })
            .clone(),
    )
}

/// Load a model via `load_once`, quietly trying `try_update` once before
/// surfacing an error.
fn load_with<T>(
    mut load_once: impl FnMut() -> Result<T>,
    try_update: impl FnOnce(&anyhow::Error) -> Option<std::result::Result<bool, String>>,
) -> Result<T> {
    let error = match load_once() {
        Ok(model) => return Ok(model),
        Err(error) => error,
    };
    match try_update(&error) {
        None | Some(Ok(false)) => Err(error),
        Some(Ok(true)) => load_once().context("the models do not load even after updating them"),
        Some(Err(why)) => Err(error.context(format!(
            "the installed models do not load, and updating them failed: {why}"
        ))),
    }
}

/// The installed model commit (short), from the bundle's sidecar.
#[must_use]
pub fn version() -> Option<String> {
    crate::model_update::installed(&install_target().ok()?)
        .map(|i| i.commit.chars().take(12).collect())
}

/// The models directory in use: the `SCAN_MODELS_DIR` override (which the
/// updater leaves alone) or the default bundle path the updater fills. Doesn't
/// bootstrap or require the dir to exist.
///
/// # Errors
/// When there is no override and no data directory; see [`crate::data_dir`].
pub fn install_target() -> Result<PathBuf> {
    crate::env::path(crate::env::SCAN_MODELS_DIR).map_or_else(default_models_dir, Ok)
}

/// Feature dimensionality of the installed model: the number of inputs each
/// classifier consumes, read straight from `feature_spec.json`'s
/// `total_features` without loading any ONNX graph. `None` when no model is
/// installed or the spec is unreadable. Used by `scan version`.
#[must_use]
pub fn feature_dimension() -> Option<usize> {
    #[derive(serde::Deserialize)]
    struct Dim {
        total_features: usize,
    }
    let spec = install_target()
        .ok()?
        .join("general")
        .join("feature_spec.json");
    let text = std::fs::read_to_string(spec).ok()?;
    serde_json::from_str::<Dim>(&text)
        .ok()
        .map(|d| d.total_features)
}

/// Number of ONNX models in the installed bundle — the ensemble's route models
/// (`general` plus the per-filetype and per-filegroup specialists). `None` when
/// no model is installed. Used by `scan version`.
#[must_use]
pub fn model_count() -> Option<usize> {
    let base = install_target().ok()?;
    if !base.is_dir() {
        return None;
    }
    let n = walkdir::WalkDir::new(&base)
        .into_iter()
        .filter_map(Result::ok)
        .filter(|e| e.file_type().is_file())
        .filter(|e| e.path().extension().and_then(|x| x.to_str()) == Some("onnx"))
        .count();
    (n > 0).then_some(n)
}

/// How many route models in the installed bundle use a feature spec older than
/// this build's current one, as `(outdated, total)`. `None` when no bundle is
/// installed. Older specs still load; their models just lack newer features.
#[must_use]
pub fn outdated_spec_count() -> Option<(usize, usize)> {
    #[derive(serde::Deserialize)]
    struct Ver {
        version: u32,
    }
    let base = install_target().ok()?;
    if !base.is_dir() {
        return None;
    }
    let (mut outdated, mut total) = (0, 0);
    for entry in walkdir::WalkDir::new(&base)
        .into_iter()
        .filter_map(Result::ok)
        .filter(|e| e.file_name() == "feature_spec.json")
    {
        let Some(v) = std::fs::read_to_string(entry.path())
            .ok()
            .and_then(|t| serde_json::from_str::<Ver>(&t).ok())
        else {
            continue;
        };
        total += 1;
        if v.version < crate::features::EXPECTED_SPEC_VERSION {
            outdated += 1;
        }
    }
    (total > 0).then_some((outdated, total))
}

/// The parenthetical hint for [`outdated_spec_count`], or `None` when every
/// route model is current.
#[must_use]
pub fn outdated_spec_hint() -> Option<String> {
    let (outdated, total) = outdated_spec_count()?;
    (outdated > 0).then(|| {
        format!(
            "({outdated} of {total} models use an older feature spec than v{}; they lack newer features until retrained)",
            crate::features::EXPECTED_SPEC_VERSION
        )
    })
}

/// Default on-disk path for the model bundle: `<data_dir>/atomdrift/scan/models/azoth`
/// (the directory name is the bundle's, kept so existing installs are found).
fn default_models_dir() -> Result<PathBuf> {
    Ok(crate::data_dir()?.join("models").join("azoth"))
}

/// True if `path` looks like a complete bundle scan can load: a routed
/// ensemble whose `general/` route has its feature spec and an ONNX model,
/// either `model.onnx` or `models/seed_*.onnx`. Scan loads ONNX only; there is
/// no native LightGBM/XGBoost loader.
fn has_models(path: &Path) -> bool {
    let general = path.join("general");
    if !general.join("feature_spec.json").exists() {
        return false;
    }
    if general.join("model.onnx").exists() {
        return true;
    }
    let Ok(entries) = std::fs::read_dir(general.join("models")) else {
        return false;
    };
    entries.filter_map(Result::ok).any(|entry| {
        let path = entry.path();
        path.is_file()
            && path
                .file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|name| name.starts_with("seed_"))
            && path.extension().and_then(|ext| ext.to_str()) == Some("onnx")
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Only the installed bundle is ever updated on load failure: models
    /// anywhere else (`SCAN_MODELS_DIR`, a caller's own directory) fail as they
    /// are.
    #[test]
    fn a_bundle_outside_the_install_is_never_reinstalled() {
        let dir = tempfile::tempdir().expect("tmp");
        let error = format!("{:#}", load(dir.path(), None, None).expect_err("empty dir"));
        assert!(error.contains("model bundle is incomplete"), "{error}");
        assert!(!error.contains("reinstall"), "{error}");
        assert!(!error.contains("updat"), "{error}");
    }

    #[test]
    fn load_with_returns_ok_without_updating_when_first_load_succeeds() {
        let mut updated = false;
        let value = load_with(
            || Ok("loaded"),
            |_| {
                updated = true;
                Some(Ok(true))
            },
        )
        .expect("first load succeeded");
        assert_eq!(value, "loaded");
        assert!(!updated);
    }

    #[test]
    fn load_with_recovers_quietly_when_update_fixes_load() {
        let mut attempts = 0;
        let value = load_with(
            || {
                attempts += 1;
                if attempts == 1 {
                    anyhow::bail!("stale bundle");
                }
                Ok("fresh")
            },
            |_| Some(Ok(true)),
        )
        .expect("second load should succeed");
        assert_eq!(value, "fresh");
        assert_eq!(attempts, 2);
    }

    #[test]
    fn load_with_does_not_retry_when_auto_update_is_disabled_or_skipped() {
        for outcome in [None, Some(Ok(false))] {
            let mut attempts = 0;
            let err = load_with::<()>(
                || {
                    attempts += 1;
                    anyhow::bail!("broken bundle");
                },
                |_| outcome.clone(),
            )
            .expect_err("should keep initial error");
            assert_eq!(attempts, 1);
            assert_eq!(format!("{err:#}"), "broken bundle");
        }
    }

    #[test]
    fn load_with_reports_update_failure() {
        let err = load_with::<()>(
            || anyhow::bail!("old cut_space"),
            |_| Some(Err("staged bundle failed to load".to_owned())),
        )
        .expect_err("update failed");
        let text = format!("{err:#}");
        assert!(
            text.contains("updating them failed: staged bundle failed to load"),
            "{text}"
        );
        assert!(text.contains("old cut_space"), "{text}");
    }

    #[test]
    fn load_with_reports_persistent_load_failure_after_update() {
        let mut attempts = 0;
        let err = load_with::<()>(
            || {
                attempts += 1;
                anyhow::bail!("still incompatible");
            },
            |_| Some(Ok(true)),
        )
        .expect_err("second load still fails");
        assert_eq!(attempts, 2);
        let text = format!("{err:#}");
        assert!(text.contains("even after updating them"), "{text}");
        assert!(text.contains("still incompatible"), "{text}");
    }

    #[test]
    fn has_models_empty_dir() {
        let tmp = tempfile::tempdir().unwrap();
        assert!(!has_models(tmp.path()));
    }

    #[test]
    fn has_models_rejects_the_retired_single_bundle_layout() {
        let tmp = tempfile::tempdir().unwrap();
        std::fs::write(tmp.path().join("model.onnx"), b"").unwrap();
        std::fs::write(tmp.path().join("feature_spec.json"), b"{}").unwrap();
        assert!(!has_models(tmp.path()));
    }

    #[test]
    fn has_models_accepts_ensemble_layout() {
        let tmp = tempfile::tempdir().unwrap();
        let general = tmp.path().join("general");
        std::fs::create_dir_all(&general).unwrap();
        std::fs::write(general.join("model.onnx"), b"").unwrap();
        std::fs::write(general.join("feature_spec.json"), b"{}").unwrap();
        assert!(has_models(tmp.path()));
    }

    #[test]
    fn has_models_accepts_multiseed_ensemble_layout() {
        let tmp = tempfile::tempdir().unwrap();
        let models = tmp.path().join("general").join("models");
        std::fs::create_dir_all(&models).unwrap();
        std::fs::write(tmp.path().join("general").join("feature_spec.json"), b"{}").unwrap();
        std::fs::write(models.join("seed_42.onnx"), b"").unwrap();
        assert!(has_models(tmp.path()));
    }

    #[test]
    fn has_models_rejects_ensemble_with_empty_general() {
        let tmp = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(tmp.path().join("general")).unwrap();
        assert!(!has_models(tmp.path()));
    }

    #[test]
    fn has_models_rejects_native_model_files() {
        for native in ["model.txt", "model.json"] {
            let tmp = tempfile::tempdir().unwrap();
            let general = tmp.path().join("general");
            std::fs::create_dir_all(&general).unwrap();
            std::fs::write(general.join(native), b"").unwrap();
            std::fs::write(general.join("feature_spec.json"), b"{}").unwrap();
            assert!(!has_models(tmp.path()), "{native} should be rejected");
        }
    }

    #[test]
    fn has_models_rejects_missing_model_file() {
        let tmp = tempfile::tempdir().unwrap();
        let general = tmp.path().join("general");
        std::fs::create_dir_all(&general).unwrap();
        std::fs::write(general.join("feature_spec.json"), b"{}").unwrap();
        assert!(!has_models(tmp.path()));
    }
}
