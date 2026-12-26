//! Thin wrapper over cleave's trait updater.
//!
//! cleave traits are distributed as `.tar.zst` bundles from the update bucket
//! (`cleave::rule_update`), verified by sha256 against the bucket's own
//! manifest; that guards against corruption, not a compromised bucket (they
//! are not signed). This module resolves the install dir and delegates, so
//! `atomscan rules update` fetches traits the same way `cleave rules update` does.

use anyhow::{Context, Result};
use std::path::Path;
use std::sync::Arc;

/// Pin cleave to the installed traits tree unless the caller chose one.
///
/// With no explicit directory, cleave prefers a `traits/` in the working
/// directory over the installed tree, so scanning inside an untrusted checkout
/// would let that checkout supply (or hollow out) the rules. `CLEAVE_TRAITS_DIR`
/// still selects a development tree. With nothing installed and no `traits/`
/// here, cleave is left to bootstrap-install into the data directory.
pub fn prepare_runtime_env() {
    let env_set = crate::env::text(crate::env::CLEAVE_TRAITS_DIR).is_some();
    if env_set || cleave::traits_repo::override_dir().is_some() {
        return;
    }
    // The tree of the feed this run uses.
    let installed = cleave::traits_repo::installed_dir(cleave::feed::current());
    let local = looks_like_traits(Path::new("traits"));
    if !local && !looks_like_traits(&installed) {
        return;
    }
    if local {
        tracing::debug!(
            using = %installed.display(),
            "ignoring traits/ in the working directory; set CLEAVE_TRAITS_DIR to use it"
        );
    }
    cleave::traits_repo::set_override_dir(Some(installed));
}

/// The test cleave applies to a candidate traits directory: a tree of rule
/// files, or installed rules (`rules.source` and/or `rules.compiled`).
fn looks_like_traits(path: &Path) -> bool {
    path.is_dir()
        && (path.join("objectives").is_dir()
            || path.join("micro-behaviors").is_dir()
            || path.join("metadata").is_dir()
            || path.join("rules.source").is_file()
            || path.join("rules.compiled").is_file())
}

/// Install or refresh cleave traits from the published bundle, the same path
/// `cleave rules update` uses. Returns `true` when the installed commit changed.
///
/// The target is read again afterwards: a feed that was refused and not named
/// with `--feed` falls the run back to another feed's tree, and it is that
/// tree's commit that then answers.
pub fn update(force: bool, quiet: bool) -> Result<bool> {
    update_with(force, quiet, crate::rules::Prepare::All)
}

/// [`update`], preparing as much as `prepare` asks.
pub(crate) fn update_with(
    force: bool,
    quiet: bool,
    prepare: crate::rules::Prepare,
) -> Result<bool> {
    prepare_runtime_env();
    let commit =
        || cleave::rule_update::installed(&cleave::traits_repo::install_target()).map(|i| i.commit);
    let before = commit();
    let refresh = match prepare {
        crate::rules::Prepare::All => cleave::rule_update::refresh,
        crate::rules::Prepare::ForScan => cleave::rule_update::refresh_for_run,
    };
    // Kept as the source, not flattened into text: auto-update tells a refused
    // feed (an error) from an unreachable bucket (not one) by it.
    refresh(force, quiet).map_err(|e| anyhow::Error::new(e).context("traits update failed"))?;
    Ok(before != commit())
}

/// Why the feed named with `--feed` cannot be had, when that is what `error`
/// says: no token, or one the rules service refused for it. A feed that was
/// not named never gets this far — the run has fallen back to another. Every
/// other update failure — the network, the bucket, the disk — is one a host
/// rides out on the rules it has.
#[must_use]
pub fn feed_refusal(error: &anyhow::Error) -> Option<&str> {
    match error.downcast_ref::<cleave::rule_update::Error>()? {
        cleave::rule_update::Error::Refused(refusal) => Some(&refusal.message),
        cleave::rule_update::Error::Other(_) => None,
    }
}

/// Whether the caller pointed cleave at an explicit traits directory
/// (`CLEAVE_TRAITS_DIR` or an override other than the installed feed tree).
fn is_explicit_override() -> bool {
    if crate::env::text(crate::env::CLEAVE_TRAITS_DIR).is_some() {
        return true;
    }
    let installed = cleave::traits_repo::installed_dir(cleave::feed::current());
    cleave::traits_repo::override_dir().is_some_and(|dir| dir != installed)
}

/// Whether the installed traits bundle is eligible for automatic recovery
/// updates (no explicit override, neither `--offline` nor `--no-update`).
fn can_auto_update() -> bool {
    !is_explicit_override() && crate::settings::current().auto_update_enabled()
}

/// Quietly try to update the installed traits bundle, once per process.
///
/// Returns `None` when traits are not eligible for auto-update, `Some(Ok(()))`
/// when the update succeeded, or `Some(Err(why))` when it failed.
fn try_quiet_update(reason: &anyhow::Error) -> Option<std::result::Result<(), String>> {
    if !can_auto_update() {
        return None;
    }
    // Once per process, and every caller waits for it.
    static UPDATED: std::sync::OnceLock<std::result::Result<(), String>> =
        std::sync::OnceLock::new();
    Some(
        UPDATED
            .get_or_init(|| {
                tracing::debug!(
                    error = format!("{reason:#}"),
                    "the installed traits do not load; quietly updating them"
                );
                let had_override = cleave::traits_repo::override_dir().is_some();
                let result = update_with(true, true, crate::rules::Prepare::ForScan)
                    .map(drop)
                    .map_err(|e| format!("{e:#}"));
                if result.is_ok() && had_override {
                    // Re-pin to the active feed's tree (in case `refresh_for_run`
                    // fell back to another feed) and drop any stale traits cache.
                    let installed = cleave::traits_repo::installed_dir(cleave::feed::current());
                    cleave::traits_repo::set_override_dir(Some(installed));
                }
                result
            })
            .clone(),
    )
}

/// Load traits via `load_once`, quietly trying `try_update` once before
/// surfacing an error.
fn load_with<T>(
    mut load_once: impl FnMut() -> Result<T>,
    try_update: impl FnOnce(&anyhow::Error) -> Option<std::result::Result<(), String>>,
) -> Result<T> {
    let error = match load_once() {
        Ok(loaded) => return Ok(loaded),
        Err(error) => error,
    };
    match try_update(&error) {
        None => Err(error),
        Some(Ok(())) => load_once().context("the traits do not load even after updating them"),
        Some(Err(why)) => Err(error.context(format!(
            "the installed traits do not load, and updating them failed: {why}"
        ))),
    }
}

/// Build a cleave [`Engine`](cleave::Engine) for `options`.
///
/// When the installed traits fail to load and auto-update is enabled (neither
/// `--offline` nor `--no-update`, and no explicit traits override), quietly
/// tries updating them once per process before surfacing an error.
///
/// # Errors
/// Returns an error if the traits still fail to load.
pub(crate) fn load_engine(options: &cleave::AnalysisOptions) -> Result<cleave::Engine> {
    load_with(|| cleave::Engine::for_options(options), try_quiet_update)
}

/// Load cleave's shared [`CapabilityMapper`](cleave::CapabilityMapper) without
/// initializing YARA, quietly trying an auto-update once per process on failure
/// when auto-update is enabled.
///
/// # Errors
/// Returns an error if the traits still fail to load.
pub(crate) fn load_mapper() -> Result<Arc<cleave::CapabilityMapper>> {
    let opts = cleave::AnalysisOptions {
        yara: false,
        ..Default::default()
    };
    load_engine(&opts).map(|engine| Arc::clone(engine.rules()))
}

/// What cleave does about installed traits that do not load, for a scan
/// whose traits load beside its first files: the quiet update a scan that
/// loads them first tries, once per process (see [`load_mapper`]).
pub(crate) fn rules_repair() -> cleave::RulesRepair {
    cleave::RulesRepair(Arc::new(|error: &str| {
        matches!(try_quiet_update(&anyhow::anyhow!("{error}")), Some(Ok(())))
    }))
}

/// After a cleave analysis fails on a path that did not prefetch traits, check
/// whether traits failed to load and can be healed by a quiet auto-update.
///
/// Returns `true` only when traits failed to load, a quiet auto-update ran,
/// and loading traits succeeded afterwards (so the caller should retry once).
pub(crate) fn try_recover_after_failure() -> bool {
    let opts = cleave::AnalysisOptions {
        yara: false,
        ..Default::default()
    };
    let Err(error) = cleave::Engine::for_options(&opts) else {
        return false;
    };
    matches!(try_quiet_update(&error), Some(Ok(()))) && cleave::Engine::for_options(&opts).is_ok()
}

#[cfg(test)]
mod tests {
    use super::{load_with, looks_like_traits};

    #[test]
    fn installed_rules_and_rule_trees_both_look_like_traits() {
        let dir = tempfile::tempdir().unwrap();
        assert!(!looks_like_traits(dir.path()));
        std::fs::write(dir.path().join("rules.compiled"), b"x").unwrap();
        assert!(looks_like_traits(dir.path()), "a compiled-only install");
        let tree = tempfile::tempdir().unwrap();
        std::fs::create_dir(tree.path().join("objectives")).unwrap();
        assert!(looks_like_traits(tree.path()), "a checkout");
    }

    #[test]
    fn load_with_returns_ok_without_updating_when_first_load_succeeds() {
        let mut updated = false;
        let value = load_with(
            || Ok("loaded"),
            |_| {
                updated = true;
                Some(Ok(()))
            },
        )
        .unwrap();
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
                    anyhow::bail!("corrupt traits");
                }
                Ok("fresh")
            },
            |_| Some(Ok(())),
        )
        .unwrap();
        assert_eq!(value, "fresh");
        assert_eq!(attempts, 2);
    }

    #[test]
    fn load_with_does_not_retry_when_auto_update_is_disabled() {
        let mut attempts = 0;
        let err = load_with::<()>(
            || {
                attempts += 1;
                anyhow::bail!("broken traits");
            },
            |_| None,
        )
        .unwrap_err();
        assert_eq!(attempts, 1);
        assert_eq!(format!("{err:#}"), "broken traits");
    }

    #[test]
    fn load_with_reports_update_failure() {
        let err = load_with::<()>(
            || anyhow::bail!("corrupt pack"),
            |_| Some(Err("bucket unreachable".to_owned())),
        )
        .unwrap_err();
        let text = format!("{err:#}");
        assert!(
            text.contains("updating them failed: bucket unreachable"),
            "{text}"
        );
        assert!(text.contains("corrupt pack"), "{text}");
    }

    #[test]
    fn load_with_reports_persistent_load_failure_after_update() {
        let mut attempts = 0;
        let err = load_with::<()>(
            || {
                attempts += 1;
                anyhow::bail!("still unreadable");
            },
            |_| Some(Ok(())),
        )
        .unwrap_err();
        assert_eq!(attempts, 2);
        let text = format!("{err:#}");
        assert!(text.contains("even after updating them"), "{text}");
        assert!(text.contains("still unreadable"), "{text}");
    }
}
