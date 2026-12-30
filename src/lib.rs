//! Atomdrift Scan classifies files as benign, suspicious, or hostile using
//! `cleave` static analysis plus an ensemble of ONNX tree models.
//!
//! Library users want [`Analyzer`], or [`ScanConfig`] with [`engine::run`]:
//! - [`Analyzer`] scans bytes or a file and returns a [`ScanResult`].
//! - [`engine::run`] scans files and directories under a [`ScanConfig`].
//! - [`Classification`] and [`Thresholds`] interpret the model's output.
//!
//! Every other public item exists for the `atomscan` binary, the integration
//! tests and the daemons built on this crate, is hidden from these docs, and
//! changes with them.
//!
//! # Example
//! ```no_run
//! use scan::{DisplayFilter, OutputFormat, ScanConfig, Thresholds};
//!
//! let thresholds = Thresholds { suspicious: 0.9, hostile: 0.99 };
//! let config = ScanConfig::new("/path/to/models", OutputFormat::Json, Some(thresholds))?
//!     .with_filter(DisplayFilter::all());
//!
//! let summary = scan::engine::run(std::path::Path::new("/tmp/sample.exe"), &config)?;
//! println!("scanned {} file(s)", summary.total_files);
//! # Ok::<(), anyhow::Error>(())
//! ```

/// This scan build, for a caller recording which engine produced a result.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

// The supported API: what the crate docs above describe.
pub mod engine;
pub mod model;

pub(crate) mod analysis_cache;
pub(crate) mod analyzer;
mod body;
pub(crate) mod bundle;
mod cache_sweep;
mod civil;
pub(crate) mod deptree;
mod digest;
pub(crate) mod hosts;
mod interrupt;
mod retry;
pub(crate) mod thread_priority;
mod transfer;

// Everything below is public only because the `atomscan` binary, the
// integration tests and the Atomdrift daemons built on this crate link it.
// None of it is a supported API: it changes with them, without notice.
#[doc(hidden)]
pub mod analysis;
#[doc(hidden)]
pub mod auto_update;
#[doc(hidden)]
pub mod bloom_build;
#[doc(hidden)]
pub mod bloom_repo;
#[doc(hidden)]
pub mod bloom_update;
#[doc(hidden)]
pub mod cache_cleanup;
#[doc(hidden)]
pub mod cli;
#[doc(hidden)]
pub mod corpus_precheck;
#[doc(hidden)]
pub mod crash_dump;
#[doc(hidden)]
pub mod drift;
#[doc(hidden)]
pub mod env;
#[doc(hidden)]
pub mod explain;
#[doc(hidden)]
pub mod features;
#[doc(hidden)]
pub mod fetch;
#[doc(hidden)]
pub mod freebsd_malloc;
/// Sampling live-heap profiler for Windows builds. Public only because the
/// binary installs its allocator; not part of the library's interface.
#[cfg(all(windows, feature = "heap-sample"))]
#[doc(hidden)]
pub mod heap_sample;
#[doc(hidden)]
pub mod hopper;
/// `DEBUG_HTTP=1` exchange logging. Public only for the binary's log filter.
#[doc(hidden)]
pub mod http_debug;
#[doc(hidden)]
pub mod interpret;
#[doc(hidden)]
pub mod lookup;
#[doc(hidden)]
pub mod memory;
#[doc(hidden)]
pub mod model_update;
#[doc(hidden)]
pub mod models_repo;
#[doc(hidden)]
pub mod nsrl_repo;
#[doc(hidden)]
pub mod output;
#[doc(hidden)]
pub mod pkg;
#[doc(hidden)]
pub mod provenance;
#[doc(hidden)]
pub mod ps;
#[doc(hidden)]
pub mod remote;
#[doc(hidden)]
pub mod rules;
#[doc(hidden)]
pub mod runtime;
#[doc(hidden)]
pub mod server;
#[doc(hidden)]
pub mod settings;
#[doc(hidden)]
pub mod sys;
#[doc(hidden)]
pub mod thread_dump;
#[doc(hidden)]
pub mod tools;
#[doc(hidden)]
pub mod traits_repo;
#[doc(hidden)]
pub mod update_check;
#[doc(hidden)]
pub mod upload;
#[doc(hidden)]
pub mod validate;

pub use analyzer::Analyzer;
pub use engine::{DisplayFilter, ScanConfig, ScanResult, ScanSummary};
pub use model::Classification;
pub use model::Thresholds;
pub use rules::refresh_rules_at_startup;

/// Archive passwords kept unique and redacted from debug output.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct ArchivePasswords(std::sync::Arc<[String]>);

impl ArchivePasswords {
    /// Borrow the passwords in command-line order.
    #[must_use]
    pub fn as_slice(&self) -> &[String] {
        &self.0
    }
}

impl From<Vec<String>> for ArchivePasswords {
    fn from(passwords: Vec<String>) -> Self {
        let mut unique = Vec::with_capacity(passwords.len());
        for password in passwords {
            if !unique.contains(&password) {
                unique.push(password);
            }
        }
        Self(unique.into())
    }
}

impl AsRef<[String]> for ArchivePasswords {
    fn as_ref(&self) -> &[String] {
        self.as_slice()
    }
}

impl std::fmt::Debug for ArchivePasswords {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ArchivePasswords")
            .field("count", &self.0.len())
            .finish()
    }
}

/// Convert a [`std::time::Duration`] to milliseconds as `u64`, saturating at [`u64::MAX`].
///
/// Avoids the `u128 as u64` truncating cast that `as_millis()` requires.
#[doc(hidden)]
#[must_use]
pub fn duration_ms(d: std::time::Duration) -> u64 {
    d.as_secs()
        .saturating_mul(1_000)
        .saturating_add(u64::from(d.subsec_millis()))
}

/// The 1-minute system load average, or `None` on unsupported platforms.
#[doc(hidden)]
#[must_use]
pub fn system_load_avg() -> Option<f64> {
    #[cfg(any(
        target_os = "linux",
        target_os = "macos",
        target_os = "freebsd",
        target_os = "openbsd"
    ))]
    {
        let mut avg: [libc::c_double; 1] = [0.0];
        // SAFETY: `avg` is a live buffer of exactly the one element requested.
        let ret = unsafe { libc::getloadavg(avg.as_mut_ptr(), 1) };
        if ret == 1 { Some(avg[0]) } else { None }
    }
    #[cfg(not(any(
        target_os = "linux",
        target_os = "macos",
        target_os = "freebsd",
        target_os = "openbsd"
    )))]
    {
        None
    }
}

/// Output format for scan results.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, clap::ValueEnum)]
pub enum OutputFormat {
    /// Human-readable terminal output.
    #[default]
    Terminal,
    /// Newline-delimited JSON, one decision per file: the shape `/v1/analyze`
    /// answers with.
    Json,
    /// The full result per file, exactly as it is uploaded to hopper: version
    /// 8 JSON lines, a header, one line per file and one per report.
    #[value(name = "json-full")]
    JsonFull,
    /// Compact, context-centric text for feeding a local LLM: a scan verdict
    /// line (gate, confidence, matched FP level) followed by the annotated
    /// code context. See `crate::engine::write_tiny`. Every file is analyzed
    /// here: Atomdrift OpenHash is not asked, as under `--local`.
    Tiny,
    /// The LLM payload: byte-for-byte the user message a live `--llm`
    /// query sends — the sanitized payload render, finding annotations
    /// included — without the system prompt (which hedges the descriptions as
    /// fallible interpretations; frame them likewise downstream). Binary
    /// windows carry xxd-style offset gutters for addressing. Emits every
    /// scanned file regardless of `--show`. Rendered locally — no LLM is
    /// contacted, and no verdict line is added. Atomdrift OpenHash is not
    /// asked, as under `--local`, so every file has a payload to render.
    Interpret,
}

/// How aggressively a scan consults the local known-good / known-bad bloom
/// filters before doing expensive work. See [`crate::bloom_repo`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, clap::ValueEnum)]
pub enum Mode {
    /// Bloom matching only: known-good is skipped, known-bad is flagged, and
    /// anything in neither set is left unscanned. Fastest, least thorough.
    Fast,
    /// Bloom filters short-circuit known-good (skip) and known-bad (flag);
    /// everything else gets a full scan. The default.
    #[default]
    Balanced,
    /// No bloom lookups — every artifact is fully scanned. Always used by
    /// `serve`, where each request must be analyzed on its own merits.
    Slow,
}

/// Whether and how a scan runs release-drift analysis on PURLs (`--drift`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, clap::ValueEnum)]
pub enum DriftMode {
    /// Do not run release-drift analysis (default).
    #[default]
    Off,
    /// Compare against a stored baseline from OpenHash (`?full=1`) or Hopper.
    /// Under `--local`, behaves like [`Self::Balanced`].
    Fast,
    /// Try a stored baseline first; escalate to fetching the previous release
    /// locally when new 4-level trait directories (or a drift heuristic) appear.
    /// On a baseline miss (or `--local`), fetch locally only when the artifact
    /// lands on the S0–S9 continuum or any judge votes suspicious or hostile.
    Balanced,
    /// Always fetch the previous release locally and run full byte-level drift
    /// analysis (including byte-verified heuristics and `--llm` when configured).
    Slow,
}

impl DriftMode {
    /// Whether release-drift analysis is active.
    #[must_use]
    pub const fn is_enabled(self) -> bool {
        !matches!(self, Self::Off)
    }

    /// Resolve this mode against `--local` and `--offline`.
    ///
    /// `--offline` forbids all network lookups, disabling drift. `--local`
    /// disables OpenHash lookups, so [`Self::Fast`] becomes [`Self::Balanced`]
    /// (gating local previous-release fetches on the S0–S9 / judge cutoff).
    #[must_use]
    pub const fn effective(self, local: bool, offline: bool) -> Self {
        if offline {
            return Self::Off;
        }
        match self {
            Self::Fast if local => Self::Balanced,
            other => other,
        }
    }

    /// Lowercase wire/display name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::Fast => "fast",
            Self::Balanced => "balanced",
            Self::Slow => "slow",
        }
    }
}

/// `<platform data directory>/atomdrift/scan`, where the models and filters
/// are installed.
///
/// # Errors
/// When the platform reports no data directory: a user with no home. The
/// working directory is no substitute — a scan run inside an untrusted
/// checkout would load whatever models and filters that checkout supplied.
pub fn data_dir() -> anyhow::Result<std::path::PathBuf> {
    use anyhow::Context as _;
    dirs::data_dir()
        .map(|dir| dir.join("atomdrift").join("scan"))
        .context("this user has no data directory (is HOME set?)")
}

/// Where scan's verdict index and analysis caches live:
/// [`settings::Settings::cache_dir`], else `<platform cache
/// directory>/atomdrift/scan`. `None` when the platform has none, and every
/// cache then stays off.
///
/// A unit-test build defaults to a private temporary directory instead: its
/// tests write verdicts, and must never write them into a developer's index.
#[must_use]
pub fn cache_dir() -> Option<std::path::PathBuf> {
    if let Some(dir) = &settings::current().cache_dir {
        return Some(dir.clone());
    }
    #[cfg(test)]
    {
        static DIR: std::sync::OnceLock<std::path::PathBuf> = std::sync::OnceLock::new();
        Some(
            DIR.get_or_init(|| tempfile::tempdir().expect("tempdir").keep())
                .clone(),
        )
    }
    #[cfg(not(test))]
    {
        Some(dirs::cache_dir()?.join("atomdrift").join("scan"))
    }
}

/// Write `bytes` to `path` through a uniquely named temporary file beside it,
/// renamed into place: a reader never sees a half-written file and concurrent
/// writers, in this process or another, never collide. The directory is
/// created when missing, since another process may have pruned it as idle.
/// With `replace` false an existing file is kept, atomically: the first
/// write wins.
///
/// # Errors
/// The file could not be written or moved into place. A kept existing file
/// is not an error.
pub(crate) fn write_atomic(
    path: &std::path::Path,
    bytes: &[u8],
    replace: bool,
) -> std::io::Result<()> {
    use std::io::Write as _;
    let dir = path
        .parent()
        .ok_or_else(|| std::io::Error::other("a path with no directory"))?;
    let mut tmp = tempfile::NamedTempFile::new_in(dir).or_else(|_| {
        std::fs::create_dir_all(dir)?;
        tempfile::NamedTempFile::new_in(dir)
    })?;
    tmp.write_all(bytes)?;
    let placed = if replace {
        tmp.persist(path).map(drop)
    } else {
        tmp.persist_noclobber(path).map(drop)
    };
    match placed {
        Err(e) if !replace && e.error.kind() == std::io::ErrorKind::AlreadyExists => Ok(()),
        other => other.map_err(|e| e.error),
    }
}

/// Stack size for every analysis thread pool, in MiB. cleave's archive
/// analysis is nested-parallel and deep; 256 MB is what the global rayon pool
/// has always used, and every analysis pool must match it or a member that
/// recurses fine on one pool overflows on another.
pub const RAYON_STACK_MB: usize = 256;

/// A test registry record: `name`@`version` in `ecosystem`, every other field
/// unknown.
#[cfg(test)]
pub(crate) fn test_registry(ecosystem: &str, name: &str, version: &str) -> fletch::Registry {
    let mut record = fletch::Registry::new(filefacts::Ecosystem::from_label(ecosystem), name);
    record.version = version.to_string();
    record
}

#[cfg(test)]
mod archive_password_tests {
    use super::ArchivePasswords;

    #[test]
    fn passwords_are_unique_and_debug_is_redacted() {
        let passwords = ArchivePasswords::from(vec![
            "secret".to_string(),
            "second".to_string(),
            "secret".to_string(),
        ]);

        assert_eq!(passwords.as_slice(), ["secret", "second"]);
        let debug = format!("{passwords:?}");
        assert!(debug.contains("count: 2"));
        assert!(!debug.contains("secret"));
        assert!(!debug.contains("second"));
    }
}
