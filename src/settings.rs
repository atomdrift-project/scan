//! What a process runs with, settled once.
//!
//! A binary fills [`Settings`] from its flags and calls [`configure`] before
//! anything reads them; a library caller that never does gets the defaults.
//! Whichever comes first settles them for the life of the process, so no two
//! parts of one process can disagree about them.

use std::path::PathBuf;
use std::sync::OnceLock;
use std::time::Duration;

use anyhow::Result;

/// The process's settings.
#[derive(Debug, Clone, Default)]
pub struct Settings {
    /// A ceiling on everything one execution fetches; `None` is unlimited, as
    /// a server's is: each of its jobs is bounded on its own.
    pub fetch_total: Option<FetchTotal>,
    /// How long a followed reference's server may stay silent; `None` is
    /// [`crate::fetch::DEFAULT_REFERENCE_TIMEOUT`].
    pub reference_timeout: Option<Duration>,
    /// Where scan's caches live instead of the platform cache directory.
    pub cache_dir: Option<PathBuf>,
    /// The terminal theme; `None` is dark.
    pub theme: Option<crate::output::Theme>,
    /// `--offline`: nothing is downloaded, not even a missing model bundle.
    pub offline: bool,
    /// `--no-update`: automatic updates of installed rules and models are off.
    pub no_update: bool,
}

impl Settings {
    /// Whether automatic updates of installed rules and models are enabled.
    #[must_use]
    pub const fn auto_update_enabled(&self) -> bool {
        !self.offline && !self.no_update
    }
}

/// A ceiling on what one execution fetches.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FetchTotal {
    /// Live fetches.
    pub fetches: usize,
    /// Bytes fetched.
    pub bytes: u64,
}

static SETTLED: OnceLock<Settings> = OnceLock::new();

/// Settle the process's settings. Call it before anything reads them: the
/// first read settles the defaults.
///
/// # Errors
/// When the settings are already settled.
pub fn configure(settings: Settings) -> Result<()> {
    let total = settings.fetch_total;
    let offline = settings.offline;
    SETTLED
        .set(settings)
        .map_err(|_rejected| anyhow::anyhow!("process settings are already settled"))?;
    if offline {
        // Loading incompatible compiled rules can trigger a download even
        // when Scan skipped its own startup refresh.
        cleave::rule_update::disable_downloads();
    }
    if let Some(total) = total {
        crate::fetch::set_total_budget(total.fetches, total.bytes);
    }
    Ok(())
}

/// The process's settings.
pub(crate) fn current() -> &'static Settings {
    SETTLED.get_or_init(Settings::default)
}

#[cfg(test)]
mod tests {
    use super::Settings;

    #[test]
    fn auto_update_enabled_respects_offline_and_no_update() {
        assert!(Settings::default().auto_update_enabled());
        assert!(
            !(Settings {
                offline: true,
                ..Settings::default()
            })
            .auto_update_enabled()
        );
        assert!(
            !(Settings {
                no_update: true,
                ..Settings::default()
            })
            .auto_update_enabled()
        );
        assert!(
            !(Settings {
                offline: true,
                no_update: true,
                ..Settings::default()
            })
            .auto_update_enabled()
        );
    }
}
