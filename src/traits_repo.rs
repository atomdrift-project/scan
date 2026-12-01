//! Thin wrapper over cleave's trait updater.
//!
//! cleave traits are distributed as `.tar.zst` bundles from the update bucket
//! (`cleave::rule_update`), verified by sha256 against the bucket's own
//! manifest; that guards against corruption, not a compromised bucket (they
//! are not signed). This module resolves the install dir and delegates, so
//! `atomscan rules update` fetches traits the same way `cleave rules update` does.

use anyhow::Result;
use std::path::Path;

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

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::looks_like_traits;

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
}
