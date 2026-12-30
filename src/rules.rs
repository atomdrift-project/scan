//! The rules and model a long-lived server runs with, settled once at startup
//! so every binary serving the API resolves them the same way; and the one
//! refresh that keeps every rule source current.

use std::path::{Path, PathBuf};

use anyhow::Result;

use crate::cli::Refresh;
use crate::model::Thresholds;

/// Where a server's rules and model come from, before resolution.
#[derive(Debug)]
pub struct RulesStartup {
    /// Model bundle. `None` resolves the installed one.
    pub model_dir: Option<PathBuf>,
    /// Pool-adjusted FP level (one FP plus (L-1)/100M above L0). `None` takes the bundle's
    /// own default, then [`crate::model::DEFAULT_SEVERITY_LEVEL`]. Ignored
    /// when `thresholds` is set, which bypasses the level grid entirely.
    pub level: Option<u16>,
    /// A numeric preset resolved against the loaded bundle.
    pub preset: Option<u8>,
    /// Manual probability cutoffs, bypassing the level grid.
    pub thresholds: Option<Thresholds>,
    /// The startup refresh (`-u` / `--no-update`). [`Refresh::Skip`] also
    /// pins the rules for the whole run.
    pub refresh: Refresh,
    /// Per-rule time budget before cleave logs a slow rule.
    pub slow_rule_ms: u64,
    /// The LLM second opinion, when one is configured.
    pub interpret: Option<crate::interpret::InterpretConfig>,
    /// Whether to follow the references a sample declares.
    pub fetch: crate::fetch::FetchPolicy,
    /// Passwords to try against encrypted archives.
    pub zip_passwords: crate::ArchivePasswords,
    /// Release-drift analysis mode (`--drift`).
    pub drift: crate::DriftMode,
}

impl RulesStartup {
    /// Point cleave at the traits, refresh rules and models, and settle the
    /// bundle and operating point.
    ///
    /// # Errors
    ///
    /// Returns an error when no model bundle is named and none can be
    /// installed.
    pub fn resolve(self) -> Result<Rules> {
        refresh_rules_at_startup(self.refresh)?;
        let model_dir = crate::cli::resolve_model_dir(self.model_dir)?;
        let selected = crate::cli::selected_fpr(self.level, self.preset, &model_dir);
        let level = crate::cli::operating_level(selected, self.thresholds.is_some(), &model_dir);
        Ok(Rules {
            model_dir,
            level,
            thresholds: self.thresholds,
            slow_rule_ms: self.slow_rule_ms,
            interpret: self.interpret,
            fetch: self.fetch,
            zip_passwords: self.zip_passwords,
            drift: self.drift,
        })
    }
}

/// The resolved rules and model: everything that must survive every model
/// load unchanged.
#[derive(Debug)]
pub struct Rules {
    /// Model bundle directory.
    pub model_dir: PathBuf,
    /// The operating point that produced the thresholds, or `None` when
    /// manual thresholds were supplied.
    pub level: Option<u16>,
    /// Manual threshold overrides.
    pub thresholds: Option<Thresholds>,
    /// Slow rule warning threshold in ms.
    pub slow_rule_ms: u64,
    /// LLM interpretation; `None` disables the pass.
    pub interpret: Option<crate::interpret::InterpretConfig>,
    /// External-reference fetch policy.
    pub fetch: crate::fetch::FetchPolicy,
    /// Additional passwords to try for encrypted archives.
    pub zip_passwords: crate::ArchivePasswords,
    /// Release-drift analysis mode (`--drift`).
    pub drift: crate::DriftMode,
}

/// How much a refresh prepares beyond installing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Prepare {
    /// Everything, YARA included: for `rules update`, or a server about to
    /// serve any file type.
    All,
    /// What a scan about to start needs; YARA compiles as it meets file
    /// types, a few of ~100 sets rather than all of them.
    ForScan,
}

/// One source of the rules a scan runs with.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Source {
    /// cleave's trait definitions.
    Traits,
    /// The classifier bundle.
    Models,
    /// Scan's known-good and known-bad filters.
    Bloom,
    /// The NSRL allowlist.
    Nsrl,
}

impl Source {
    /// Every source, in the order a report lists them.
    pub const ALL: [Self; 4] = [Self::Traits, Self::Models, Self::Bloom, Self::Nsrl];

    /// The name logs and reports use.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Traits => "traits",
            Self::Models => "models",
            Self::Bloom => "bloom",
            Self::Nsrl => "nsrl",
        }
    }

    /// Whether a scan can go on without this source. The filters only let a
    /// scan skip work; without them every file is analyzed.
    #[must_use]
    pub const fn optional(self) -> bool {
        matches!(self, Self::Bloom | Self::Nsrl)
    }

    fn update(
        self,
        models_dir: Option<&Path>,
        force: bool,
        quiet: bool,
        prepare: Prepare,
    ) -> Result<bool> {
        match self {
            Self::Traits => crate::traits_repo::update_with(force, quiet, prepare),
            Self::Models => match models_dir {
                Some(dir) => crate::model_update::update(dir, force, quiet),
                None => crate::model_update::update(
                    &crate::models_repo::install_target()?,
                    force,
                    quiet,
                ),
            },
            Self::Bloom => {
                crate::bloom_update::update(&crate::bloom_repo::install_dir()?, force, quiet)
            }
            Self::Nsrl => crate::nsrl_repo::update(&crate::nsrl_repo::install_dir()?, force, quiet),
        }
    }
}

/// What one [`refresh`] did: per source, whether it installed anything.
#[derive(Debug)]
pub struct Refreshed(Vec<(Source, Result<bool>)>);

impl Refreshed {
    /// Whether any source installed something new.
    #[must_use]
    pub(crate) fn changed(&self) -> bool {
        self.0.iter().any(|(_, result)| matches!(result, Ok(true)))
    }

    /// The sources that failed to update, with why.
    pub fn failures(&self) -> impl Iterator<Item = (Source, &anyhow::Error)> {
        self.0
            .iter()
            .filter_map(|(source, result)| result.as_ref().err().map(|e| (*source, e)))
    }

    /// Why the feed named with `--feed` cannot be had, when the traits
    /// refresh says so.
    #[must_use]
    pub(crate) fn feed_refusal(&self) -> Option<&str> {
        self.failures()
            .find_map(|(_, e)| crate::traits_repo::feed_refusal(e))
    }
}

/// Bring `sources` up to date, concurrently: the slow path is one network
/// round-trip, not four, and one source failing never blocks the others.
/// `models_dir` overrides the installed model bundle's directory. `quiet` is
/// a background refresh; see `crate::bundle::update`. What a failure
/// means, and how loudly to say so, is the caller's to decide.
#[must_use]
pub fn refresh(
    sources: &[Source],
    models_dir: Option<&Path>,
    force: bool,
    quiet: bool,
) -> Refreshed {
    refresh_with(sources, models_dir, force, quiet, Prepare::All)
}

/// [`refresh`], preparing as much as `prepare` asks.
#[must_use]
pub(crate) fn refresh_with(
    sources: &[Source],
    models_dir: Option<&Path>,
    force: bool,
    quiet: bool,
    prepare: Prepare,
) -> Refreshed {
    let results = std::thread::scope(|s| {
        // Collected so every update is spawned before the first join; a lazy
        // chain would run them one after another.
        let running: Vec<_> = sources
            .iter()
            .map(|&source| {
                (
                    source,
                    s.spawn(move || source.update(models_dir, force, quiet, prepare)),
                )
            })
            .collect();
        running
            .into_iter()
            .map(|(source, handle)| {
                let result = handle
                    .join()
                    .unwrap_or_else(|_| Err(anyhow::anyhow!("{} update panicked", source.name())));
                tracing::debug!(
                    source = source.name(),
                    ok = result.is_ok(),
                    "rules refreshed"
                );
                (source, result)
            })
            .collect()
    });
    Refreshed(results)
}

/// Refresh every rule source as a long-lived process starts, unless
/// [`Refresh::Skip`]; [`Refresh::IfStale`] still fetches, since a daemon only
/// starts on deploy or restart.
///
/// This is also what installs the traits on a fresh deploy; without it a
/// server comes up healthy and fails every analysis.
///
/// # Errors
/// When the traits could not be refreshed, for any reason. A daemon is
/// deployed to analyze with the current rules, and one that cannot fetch them
/// is unhealthy, not quietly stale: it exits, so a rollout sees the host fail
/// and its supervisor keeps retrying. A host meant to run on the rules it
/// already has, a disconnected one, starts with `--no-update`. The models and
/// filters are ridden out on what is installed: they change rarely, and their
/// outage is not a reason to stop analyzing.
pub fn refresh_rules_at_startup(refresh: Refresh) -> Result<()> {
    if refresh == Refresh::Skip {
        tracing::warn!("--no-update: skipping the startup rules refresh");
        return Ok(());
    }
    startup_verdict(&self::refresh(
        &Source::ALL,
        None,
        refresh == Refresh::Force,
        true,
    ))
}

/// Whether a daemon may start after `refreshed`: see
/// [`refresh_rules_at_startup`]. Every failure is logged either way.
fn startup_verdict(refreshed: &Refreshed) -> Result<()> {
    for (source, e) in refreshed.failures() {
        tracing::warn!(
            source = source.name(),
            error = format!("{e:#}"),
            "startup rules refresh failed"
        );
    }
    if let Some(why) = refreshed.feed_refusal() {
        anyhow::bail!("{} unavailable: {why}", cleave::feed::current());
    }
    match refreshed
        .failures()
        .find(|(source, _)| *source == Source::Traits)
    {
        Some((_, e)) => Err(anyhow::anyhow!(
            "the {} rules could not be refreshed; refusing to start on stale rules \
             (--no-update runs on the installed ones): {e:#}",
            cleave::feed::current()
        )),
        None => Ok(()),
    }
}

/// `atomscan rules list`: what each rule source has installed on this host.
/// The traits lines are cleave's own (one per feed, `*` on the one in use);
/// the models and filters follow, one line each.
#[must_use]
pub fn list() -> String {
    let mut out = cleave::commands::rules::list();
    let models = crate::models_repo::install_target()
        .ok()
        .and_then(|dir| crate::model_update::installed(&dir));
    out.push_str(&match (crate::models_repo::version(), models) {
        (Some(version), Some(installed)) => format!("  models     {version} {}\n", installed.date),
        (Some(version), None) => format!("  models     {version}\n"),
        (None, _) => "  models     not installed\n".to_string(),
    });
    out.push_str(&match crate::bloom_repo::installed_manifest() {
        Some(m) => format!(
            "  blooms     {} entries, built {}\n",
            m.filter.values().map(|e| e.n).sum::<u64>(),
            m.built
        ),
        None => "  blooms     not installed\n".to_string(),
    });
    out.push_str(&match crate::nsrl_repo::installed_manifest() {
        Some(m) => format!(
            "  nsrl       {} {} entries, built {}\n",
            crate::nsrl_repo::source_release(&m).unwrap_or_default(),
            m.filter.values().map(|e| e.n).sum::<u64>(),
            m.built
        ),
        None => "  nsrl       not installed\n".to_string(),
    });
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn refreshed(failed: &[Source]) -> Refreshed {
        Refreshed(
            Source::ALL
                .iter()
                .map(|&source| {
                    let result = if failed.contains(&source) {
                        Err(anyhow::anyhow!("GET …/{}: 404 Not Found", source.name()))
                    } else {
                        Ok(false)
                    };
                    (source, result)
                })
                .collect(),
        )
    }

    /// A daemon that cannot fetch the traits does not start on stale ones, and
    /// says which rules and why; any other source's outage is ridden out.
    #[test]
    fn only_the_traits_failing_stops_a_daemon_from_starting() {
        assert!(startup_verdict(&refreshed(&[])).is_ok());
        for source in [Source::Models, Source::Bloom, Source::Nsrl] {
            assert!(
                startup_verdict(&refreshed(&[source])).is_ok(),
                "{} failing stopped the start",
                source.name()
            );
        }
        let error = startup_verdict(&refreshed(&[Source::Traits, Source::Bloom]))
            .expect_err("started on stale traits");
        let error = format!("{error:#}");
        assert!(error.contains("could not be refreshed"), "{error}");
        assert!(error.contains("traits: 404 Not Found"), "{error}");
        assert!(error.contains("--no-update"), "{error}");
    }
}
