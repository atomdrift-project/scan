//! Atomdrift Scan (`atomscan`) — ML-powered malware classification CLI.

/// Abort-on-exhaustion `malloc`/`calloc`/`realloc` for tree-sitter over one
/// allocator family, and `route_tree_sitter`, which installs them.
///
/// tree-sitter's C core otherwise allocates through the system malloc, outside
/// the process allocator's budgets, decay policy and heap profiles; on macOS
/// the default small-object zone also keeps freed pages resident. The shims go
/// through [`tree_sitter::set_allocator`] rather than raw `ts_set_allocator`:
/// the crate keeps its own free function for C strings it releases, and
/// bypassing the wrapper would free these pointers with libc `free`.
///
/// tree-sitter trusts a custom allocator — its array growth writes through a
/// `realloc` result unchecked — while the allocators here return null on
/// exhaustion. Passing that through would turn memory pressure while parsing a
/// hostile file into a wild write, so the shims abort, as tree-sitter's own
/// defaults do.
///
/// Compiled only where a `mod allocator` below invokes it: the targets on
/// jemalloc or mimalloc. Native-allocator targets leave tree-sitter alone.
#[cfg(any(
    windows,
    all(
        unix,
        not(any(
            target_os = "freebsd",
            target_os = "dragonfly",
            target_os = "netbsd",
            target_os = "openbsd",
            target_os = "illumos",
            target_os = "solaris",
        ))
    )
))]
macro_rules! tree_sitter_allocator {
    ($malloc:path, $calloc:path, $realloc:path, $free:path) => {
        /// Route tree-sitter's C-core allocations through this allocator.
        ///
        /// # Safety
        ///
        /// Inherits [`tree_sitter::set_allocator`]'s contract: no tree-sitter
        /// API may have been called yet, no tree-sitter object may be live, and
        /// no other thread may be in tree-sitter. Call once, first thing in
        /// `main`.
        pub(super) unsafe fn route_tree_sitter() {
            // SAFETY: the four functions are one allocator family and satisfy
            // libc malloc alignment; the ordering and thread-exclusivity
            // clauses are this function's documented precondition.
            unsafe {
                tree_sitter::set_allocator(Some(tree_sitter::Allocator {
                    malloc: ts_malloc,
                    calloc: ts_calloc,
                    realloc: ts_realloc,
                    free: $free,
                }));
            }
        }

        /// # Safety
        ///
        /// The C `malloc` contract.
        unsafe extern "C" fn ts_malloc(size: usize) -> *mut std::ffi::c_void {
            // SAFETY: the allocator's malloc accepts any size.
            let ptr = unsafe { $malloc(size) };
            if ptr.is_null() && size != 0 {
                std::process::abort();
            }
            ptr
        }

        /// # Safety
        ///
        /// The C `calloc` contract.
        unsafe extern "C" fn ts_calloc(count: usize, size: usize) -> *mut std::ffi::c_void {
            // SAFETY: the allocator's calloc accepts any count and size, and
            // returns null on overflow.
            let ptr = unsafe { $calloc(count, size) };
            if ptr.is_null() && count != 0 && size != 0 {
                std::process::abort();
            }
            ptr
        }

        /// # Safety
        ///
        /// The C `realloc` contract: `ptr` is null or came from this allocator.
        unsafe extern "C" fn ts_realloc(
            ptr: *mut std::ffi::c_void,
            size: usize,
        ) -> *mut std::ffi::c_void {
            // SAFETY: forwarded under the caller's contract.
            let grown = unsafe { $realloc(ptr, size) };
            if grown.is_null() && size != 0 {
                std::process::abort();
            }
            grown
        }
    };
}

/// jemalloc, plus the compile-time tuning it reads at initialization.
///
/// Allocator and configuration share one `cfg` so they cannot drift apart: a
/// build that uses the system allocator must not leave a `_rjem_malloc_conf`
/// symbol behind, and one that uses jemalloc must never be left unconfigured.
/// The excluded targets ship a native allocator (see Cargo.toml); FreeBSD's
/// *is* jemalloc, but it reads the unprefixed `MALLOC_CONF` and
/// `/etc/malloc.conf`, so this symbol would not reach it anyway.
///
/// The string lives in cleave (`cleave::JEMALLOC_CONF`) so every binary running
/// cleave's analysis gets the same allocator behaviour; that constant documents
/// each option.
///
/// Runtime configuration still wins: jemalloc applies its compiled-in string
/// first, then `/etc/malloc.conf`, then the environment, later sources
/// overriding earlier ones per key. The variable is `_RJEM_MALLOC_CONF` —
/// `tikv-jemallocator` builds jemalloc with the `_rjem_` prefix, so plain
/// `MALLOC_CONF` is ignored.
#[cfg(all(
    unix,
    not(any(
        target_os = "freebsd",
        target_os = "dragonfly",
        target_os = "netbsd",
        target_os = "openbsd",
        target_os = "illumos",
        target_os = "solaris",
    ))
))]
mod allocator {
    #[global_allocator]
    static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

    /// A `Sync` wrapper so a raw `*const c_char` can live in a static;
    /// jemalloc reads the pointer, it is never written after link time.
    #[repr(transparent)]
    struct SyncPtr(*const std::os::raw::c_char);
    // SAFETY: the pointer targets a NUL-terminated 'static CStr and is never
    // mutated, so sharing it across threads is sound.
    unsafe impl Sync for SyncPtr {}

    #[unsafe(no_mangle)]
    static _rjem_malloc_conf: SyncPtr = SyncPtr(cleave::JEMALLOC_CONF.as_ptr());

    // `tikv-jemalloc-sys` is the crate `tikv-jemallocator` binds, so these
    // signatures and the symbol prefix track the jemalloc actually linked.
    tree_sitter_allocator!(
        tikv_jemalloc_sys::malloc,
        tikv_jemalloc_sys::calloc,
        tikv_jemalloc_sys::realloc,
        tikv_jemalloc_sys::free
    );
}

/// mimalloc, the Windows counterpart of the jemalloc module: the CRT heap
/// convoys under many-way archive-member analysis.
#[cfg(windows)]
mod allocator {
    #[cfg(not(feature = "heap-sample"))]
    #[global_allocator]
    static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

    #[cfg(feature = "heap-sample")]
    #[global_allocator]
    static GLOBAL: scan::heap_sample::Sampling<mimalloc::MiMalloc> =
        scan::heap_sample::Sampling(mimalloc::MiMalloc);

    #[cfg(not(feature = "heap-sample"))]
    tree_sitter_allocator!(
        libmimalloc_sys::mi_malloc,
        libmimalloc_sys::mi_calloc,
        libmimalloc_sys::mi_realloc,
        libmimalloc_sys::mi_free
    );

    #[cfg(feature = "heap-sample")]
    tree_sitter_allocator!(
        scan::heap_sample::c_malloc,
        scan::heap_sample::c_calloc,
        scan::heap_sample::c_realloc,
        scan::heap_sample::c_free
    );
}

/// The platform's own allocator, which tree-sitter already uses.
#[cfg(not(any(
    windows,
    all(
        unix,
        not(any(
            target_os = "freebsd",
            target_os = "dragonfly",
            target_os = "netbsd",
            target_os = "openbsd",
            target_os = "illumos",
            target_os = "solaris",
        ))
    )
)))]
mod allocator {
    /// Nothing to route.
    ///
    /// # Safety
    ///
    /// None; `unsafe` only to match the other allocators' signature.
    pub(super) unsafe fn route_tree_sitter() {}
}

#[path = "main/version.rs"]
mod version;

use anyhow::{Context, Result};
use clap::builder::TypedValueParser as _;
use clap::{CommandFactory, Parser, Subcommand};
use scan::cli::GlobalArgs;
use scan::drift::EX_UNAVAILABLE;
use scan::interpret::InterpretConfig;
use scan::memory::{MaxRssPolicy, log_max_rss_resolution};
use std::ffi::OsString;
use std::net::SocketAddr;
use std::num::NonZeroUsize;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Duration;
use tracing_subscriber::prelude::*;

/// How long a daemon's runtime waits, once it returns, for blocking work —
/// cancelled analyses unwinding, their temp files coming off disk — before the
/// process exits anyway. Dropping the runtime instead waits forever, and one
/// wedged analysis would then hold the process past every drain deadline.
const RUNTIME_SHUTDOWN_GRACE: Duration = Duration::from_secs(5);

#[derive(Parser)]
#[command(name = "atomscan")]
#[command(version)]
#[command(about = "Atomdrift Scan — context-free malware detection (ML + static analysis)")]
#[command(
    after_help = "Bare paths run `path`: `atomscan ~/Downloads` is `atomscan path ~/Downloads`, \
and takes every flag that subcommand accepts."
)]
struct Cli {
    #[command(flatten)]
    global: GlobalArgs,

    #[command(subcommand)]
    command: Option<Commands>,
}

impl Cli {
    /// Whether the command holds a release against an earlier one, and so
    /// exits as a comparison does.
    fn compares(&self) -> bool {
        matches!(&self.command, Some(Commands::Run(command))
            if matches!(command, Run::Drift { .. })
                || (command.is_scan() && self.global.drift.is_enabled()))
    }
}

/// Publish the known-good/known-bad filters process-wide, so
/// `scan::fetch::age_gate` can skip a dependency whose coordinate is already
/// vouched. This is deliberately separate from `ScanConfig::with_bloom`, which
/// additionally lets the bloom short-circuit the *scan target* itself: every
/// mode wants the dependency skip, but only a bulk walk wants its own input
/// answered from a bless.
///
/// `--mode slow` means "consult no filters", so it publishes nothing. Note this
/// reads the operator's `--mode` rather than the effective mode: `serve` forces
/// itself slow so a submitted job is always analyzed on its own merits, and
/// that internal choice must not also switch off its dependency skip — only an
/// explicit `--mode slow` does.
///
/// Returns the loaded filters so `fs`/`ps` can hand the same copy to
/// `ScanConfig::with_bloom` instead of loading a second one.
fn publish_bloom_filters(mode: scan::Mode) -> Option<std::sync::Arc<scan::bloom_repo::Lookup>> {
    (mode != scan::Mode::Slow).then(|| {
        let lookup = std::sync::Arc::new(scan::bloom_repo::Lookup::load());
        scan::bloom_repo::set_global(std::sync::Arc::clone(&lookup));
        lookup
    })
}

/// `config` with the per-file sha256 known-good/known-bad short-circuit, for
/// scans that discover their own files (a walk, the process table). Slow mode
/// consults no filters.
fn with_bloom_filters(config: scan::ScanConfig, mode: scan::Mode) -> scan::ScanConfig {
    match publish_bloom_filters(mode) {
        Some(lookup) => config.with_bloom(mode, lookup),
        None => config,
    }
}

/// The subcommand a bare `atomscan <path>` stands for.
const DEFAULT_SUBCOMMAND: &str = "fs";

/// Rewrite a command line so bare paths run the file scanner with every flag
/// `fs` accepts.
///
/// clap resolves a flag against the command it is typed under, so a flag that
/// belongs to `fs` (`--hopper`) would be refused at the top level. Inserting
/// the subcommand the shorthand stands for makes it a true alias: one parse,
/// one set of flags.
///
/// Declined when the line already names a subcommand, asks for help or version,
/// or carries nothing that could be a path; each of those means the top-level
/// parser, which still owns the globals, should see the line as typed.
fn with_default_subcommand<I, T>(args: I) -> Vec<OsString>
where
    I: IntoIterator<Item = T>,
    T: Into<OsString>,
{
    let mut escaped = false;
    let args: Vec<OsString> = args
        .into_iter()
        .map(Into::into)
        .enumerate()
        .map(|(i, arg): (usize, OsString)| {
            if i > 0 && !escaped {
                if arg == "--" {
                    escaped = true;
                } else if let Some([b'-', digit @ b'0'..=b'9']) = arg.to_str().map(str::as_bytes) {
                    return OsString::from(format!("--preset={}", char::from(*digit)));
                }
            }
            arg
        })
        .collect();
    let Some((program, rest)) = args.split_first() else {
        return args;
    };
    let command = Cli::command();
    // The flags a shorthand line may carry: the globals, and `fs`'s own.
    let flags: Vec<&clap::Arg> = command
        .get_arguments()
        .chain(
            command
                .find_subcommand(DEFAULT_SUBCOMMAND)
                .into_iter()
                .flat_map(clap::Command::get_arguments),
        )
        .collect();
    let mut tokens = rest.iter();
    let mut operand = None;
    // Everything after `--` is a path by definition, never a subcommand.
    let mut escaped_path = false;
    while let Some(arg) = tokens.next() {
        if arg == "--" {
            escaped_path = tokens.next().is_some();
            break;
        }
        let Some(text) = arg.to_str() else {
            // Only a path can be other than UTF-8.
            operand = operand.or(Some(arg));
            continue;
        };
        if matches!(text, "-h" | "--help" | "-V" | "--version") {
            return args;
        }
        if text.len() > 1 && text.starts_with('-') {
            // A flag's value is not an operand, even when it looks like one.
            let next = tokens.as_slice().first().and_then(|next| next.to_str());
            if takes_next_value(&flags, text, next) {
                tokens.next();
            }
        } else if operand.is_none() {
            operand = Some(arg);
        }
    }
    // The first operand is where clap looks for a subcommand. With none there
    // is nothing to scan: the top-level parser answers, which is what prints
    // the help for a bare `atomscan`.
    let is_subcommand = |name: &str| {
        name == "help"
            || command
                .get_subcommands()
                .any(|sub| sub.get_name() == name || sub.get_all_aliases().any(|a| a == name))
    };
    match operand {
        Some(first) if first.to_str().is_some_and(is_subcommand) => return args,
        None if !escaped_path => return args,
        _ => {}
    }
    let mut rewritten = Vec::with_capacity(args.len() + 1);
    rewritten.push(program.clone());
    rewritten.push(OsString::from(DEFAULT_SUBCOMMAND));
    rewritten.extend(rest.iter().cloned());
    rewritten
}

/// Whether clap reads `next`, the token after `flag`, as its value: a long flag
/// that takes one, unless given as `--flag=value` or only with `=`, or a short
/// cluster ending in one with nothing attached (`-f json`, not `-fjson`). A
/// flag whose value is optional (`--llm`) leaves a following flag alone, as
/// clap does.
fn takes_next_value(flags: &[&clap::Arg], flag: &str, next: Option<&str>) -> bool {
    let next_is_flag = next.is_some_and(|next| next.len() > 1 && next.starts_with('-'));
    let takes = |arg: &&clap::Arg| {
        arg.get_action().takes_values()
            && !arg.is_require_equals_set()
            && !(next_is_flag && arg.get_num_args().is_some_and(|n| n.min_values() == 0))
    };
    if let Some(long) = flag.strip_prefix("--") {
        return !long.contains('=')
            && flags
                .iter()
                .any(|arg| arg.get_long() == Some(long) && takes(arg));
    }
    let shorts = flag.strip_prefix('-').unwrap_or(flag);
    for (i, short) in shorts.char_indices() {
        if flags
            .iter()
            .any(|arg| arg.get_short() == Some(short) && takes(arg))
        {
            return i + short.len_utf8() == shorts.len();
        }
    }
    false
}

/// Resolve the hopper destination consistently for every scan mode. Clap fills
/// a subcommand's `--hopper` from `SCAN_HOPPER`; this fallback covers the scan
/// modes that have no such flag of their own.
fn resolve_hopper(hopper: Option<String>) -> Option<String> {
    let hopper = resolve_hopper_value(hopper, hopper_environment());
    if let Some(raw) = hopper.as_deref() {
        scan::hopper::warn_if_cleartext(raw);
    }
    hopper
}

fn hopper_environment() -> Option<String> {
    scan::env::text(scan::env::SCAN_HOPPER).or_else(|| scan::env::text(scan::env::SCAN_UPLOAD))
}

fn resolve_hopper_value(hopper: Option<String>, env: Option<String>) -> Option<String> {
    hopper.or(env).filter(|url| !url.trim().is_empty())
}

/// The primary hopper address list `command` will use, or `None` when it uses
/// none.
///
/// # Errors
/// Refuses an address that cannot be a hopper's, primary or replica.
fn checked_hopper(command: &Run, env: Option<String>) -> Result<Option<String>> {
    let (hopper, replica) = match command {
        Run::Drift {
            test_trait_downgrades,
            test_trait_drops,
            test_trait_masks,
            test_prompt,
            ..
        } if *test_trait_downgrades || *test_trait_drops || *test_trait_masks || *test_prompt => {
            return Ok(None);
        }
        Run::Path { hopper, .. }
        | Run::Url { hopper, .. }
        | Run::Purl { hopper, .. }
        | Run::Drift { hopper, .. } => (hopper.hopper.clone(), None),
        Run::Ps | Run::Sys => (None, None),
        Run::Serve(args) => (args.hopper.clone(), args.hopper_replica.as_deref()),
        Run::Rules { .. } | Run::Login | Run::Validate | Run::Version => return Ok(None),
    };
    let hopper = resolve_hopper_value(hopper, env);
    if let Some(raw) = hopper.as_deref() {
        scan::hopper::check(raw).context("invalid --hopper / SCAN_HOPPER")?;
    }
    if let Some(raw) = replica {
        scan::hopper::check(raw).context("invalid --hopper-replica / SCAN_HOPPER_REPLICA")?;
    }
    Ok(hopper)
}

/// Every subcommand: `render`, which runs before the process is set up, and
/// the rest, which run after.
#[derive(Debug, Subcommand)]
enum Commands {
    /// Render saved JSON locally, without models, updates, or fetching. With
    /// `--llm`, print the LLM's grade of the interpret render as `{grade, model, reason}` JSON.
    Render {
        /// Saved report input.
        #[command(flatten)]
        args: cleave::report_input::RenderArgs,
    },
    /// `rules update` under its pre-`rules` name, kept for existing scripts.
    #[command(hide = true)]
    UpdateRules,
    #[command(flatten)]
    Run(Run),
}

/// The subcommands that run once the process is set up ([`bootstrap`]).
#[derive(Debug, Subcommand)]
enum Run {
    /// Scan files or directories for hostile/suspicious content
    #[command(aliases = ["fs", "scan"])]
    Path {
        /// Paths to files or directories to scan
        #[arg(required = true, num_args = 1..)]
        paths: Vec<PathBuf>,

        #[command(flatten)]
        hopper: HopperArg,

        /// Apply pre-collected registry metadata per scanned file, so an offline
        /// scan reasons over the same registry facts a live `pkg`/`url` scan would
        /// — without refetching, and even when the package has since been pulled.
        /// Takes a JSON object mapping each file's sha256 to its hopper sidecar,
        /// a `{record,sources}` envelope, or a bare registry record. A file
        /// absent from the map scans normally. Also settable via the
        /// `SCAN_REGISTRY_MAP` env var.
        #[arg(long, value_name = "FILE", env = scan::env::SCAN_REGISTRY_MAP.name)]
        registry_map: Option<PathBuf>,

        /// Treat collector capture records (`<file>.forage.json` beside
        /// `<file>`) found while walking a directory as bookkeeping: still
        /// analyzed, but shown only when suspicious or hostile, and uploaded
        /// to hopper only when hostile. Without it they scan like any file.
        #[arg(long)]
        enable_sidecar: bool,
    },

    /// Scan executables of all running processes
    Ps,

    /// Triage this host: running-process executables plus common persistence
    /// and temp locations where malware stages
    #[command(alias = "host")]
    Sys,

    /// Fetch a URL and scan the retrieved bytes
    Url {
        /// URL to fetch and scan (e.g. https://host/path/file)
        url: String,

        #[command(flatten)]
        hopper: HopperArg,
    },

    /// Fetch a package by PURL and scan it (e.g. npm/left-pad@1.3.0)
    #[command(alias = "pkg")]
    Purl {
        /// Package URL to resolve, fetch, and scan. The `pkg:` scheme is
        /// optional (`npm/foo` == `pkg:npm/foo`). A versionless PURL resolves
        /// to the registry's current release.
        purl: String,

        #[command(flatten)]
        hopper: HopperArg,
    },

    /// Experimental: compare two releases and judge what the newer one added
    ///
    /// Each side is a file, a directory, a URL or a package URL. Named alone, a
    /// package is compared with the release before it. With --llm, a model also
    /// looks for changes that the changelog does not mention.
    ///
    /// The terminal shows findings with diff context, the ten largest relative
    /// metric changes across all files, up to ten new symbols and up to ten
    /// new strings. Use -f json-full for the full comparison.
    ///
    /// Exits 0 if there is nothing to report. Otherwise the first digit says
    /// whether it is new and the second how bad it is: 21 dual-use, 22
    /// suspicious or 23 hostile when new, and 11, 12 or 13 when the older
    /// release was the same. 64 and up mean there is no answer: 64 wrong
    /// usage, 66 no such file or release, 69 network or service down, 70
    /// internal error or missing rules.
    Drift {
        /// The older and the newer release (e.g. npm/left-pad@1.2.0
        /// npm/left-pad@1.3.0), or a newer package alone
        #[arg(required = true, num_args = 1..=2, value_names = ["OLD", "NEW"])]
        releases: Vec<String>,

        #[command(flatten)]
        hopper: HopperArg,

        /// Also write the changed text to FILE, as a unified diff
        #[arg(long, value_name = "FILE")]
        patch: Option<PathBuf>,

        /// Count suspicious and hostile findings as notable, to see how the
        /// models and the LLM judge without the rules' verdict
        #[arg(long, help_heading = "Testing", conflicts_with_all = ["test_trait_drops", "test_trait_masks"])]
        test_trait_downgrades: bool,

        /// Leave every finding out, to see how the models and the LLM judge
        /// without the rules' hints
        #[arg(long, help_heading = "Testing")]
        test_trait_drops: bool,

        /// Mask finding names and severity for the LLM, keeping their locations.
        #[arg(long, help_heading = "Testing", conflicts_with = "test_trait_drops")]
        test_trait_masks: bool,

        /// Print what the LLM would be sent, without asking it or judging
        /// the release
        #[arg(long, help_heading = "Testing")]
        test_prompt: bool,
    },

    /// Install, list and inspect rules: cleave's traits, the models, and the
    /// known-file filters, kept current together
    #[command(alias = "feeds")]
    Rules {
        #[command(subcommand)]
        action: RulesAction,
    },

    /// Sign in to Atomdrift, for the zero-day and supporter feeds. Shared
    /// with cleave and hood.
    Login,

    /// Validate the model bundle and benign fixture corpus
    Validate,

    /// Run as an HTTP classification server
    Serve(ServeArgs),

    /// Print version information
    Version,
}

/// `atomscan rules` actions. Rules are every source a scan reads: cleave's
/// traits, the classifier models, and the known-file filters.
#[derive(Debug, Subcommand)]
enum RulesAction {
    /// Bring every rule source up to date
    Update,
    /// List the rules installed on this host; `*` marks the traits in use
    List,
    /// Print the rules in use, source by source
    Version,
    /// Build rules.source (--source) and/or rules.compiled (--compiled) from a traits tree
    Pack {
        /// Traits directory to pack
        traits_dir: PathBuf,
        /// Write rules.source (the rule sources) here
        #[arg(long)]
        source: Option<PathBuf>,
        /// Write rules.compiled (the rules compiled by this build) here
        #[arg(long)]
        compiled: Option<PathBuf>,
        /// Traits commit to record in the compiled rules
        #[arg(long, default_value = "")]
        commit: String,
    },
    /// Write a readable copy of a rules.source or rules.compiled into a new directory
    Unpack {
        /// rules.source or rules.compiled file
        file: PathBuf,
        /// Directory to create
        dir: PathBuf,
    },
}

// A scan's `--hopper`. No doc comment: clap would promote it onto the
// subcommand, replacing the variant's own description in `--help`.
#[derive(Debug, clap::Args)]
struct HopperArg {
    /// Renew each result on a hopper instance: a sample hopper has not seen
    /// is uploaded first, bytes and provenance (with any registry record), so
    /// it lands as its own record; then its verdict. Upload failures are
    /// reported as errors, but never make the scan fatal. Also settable via
    /// the `SCAN_HOPPER` env var. Authenticates with `~/.tok/hopper`; hopper
    /// rejects an unauthenticated request with 401.
    #[arg(long, value_name = "URL", env = scan::env::SCAN_HOPPER.name)]
    hopper: Option<String>,
}

// `serve`'s flags. No doc comment: clap would promote it onto the subcommand,
// replacing the variant's own description in `--help`.
#[derive(Debug, clap::Args)]
struct ServeArgs {
    /// Address to listen on. Defaults to `0.0.0.0:$PORT` when `PORT` is set,
    /// then `SCAN_BIND`, then `127.0.0.1:49999`.
    #[arg(long, value_name = "ADDR")]
    bind: Option<SocketAddr>,

    /// Maximum upload size in megabytes
    #[arg(long, default_value = "100")]
    max_size_mb: usize,

    /// Maximum RSS in gigabytes before rejecting requests.
    /// 0 (default) auto-resolves to the process memory limit; -1 disables
    /// in-process throttling entirely (use when an external supervisor
    /// like systemd `MemoryMax=` already enforces a hard cap).
    #[arg(
        long,
        default_value = "0",
        allow_hyphen_values = true,
        value_parser = clap::value_parser!(i64).map(MaxRssPolicy::from_cli)
    )]
    max_rss_gb: MaxRssPolicy,

    /// Let `POST /v1/analyze?path=` scan files under DIR. Repeatable. Requires
    /// --token-file (or `SCAN_SERVER_TOKEN`), and a loopback --bind or --allow-cidr.
    #[arg(long, value_name = "DIR")]
    allow_local_paths: Vec<PathBuf>,

    /// Maximum concurrent analyses (default: three per physical core, at
    /// least 2). Past it a request is refused with 429, not queued.
    #[arg(long)]
    workers: Option<NonZeroUsize>,

    /// Comma-separated CIDR networks (or `private` for RFC 1918, CGNAT,
    /// link-local, and IPv6 ULA/link-local) allowed to reach the server in
    /// addition to loopback. Pair with --bind 0.0.0.0:PORT to actually accept
    /// remote connections. Also settable via `SCAN_ALLOW_CIDR`.
    #[arg(long, env = scan::env::SCAN_ALLOW_CIDR.name)]
    allow_cidr: Option<String>,

    /// Require `Authorization: Bearer <token>` on every route except
    /// `/healthz`, reading the token from the first non-empty line of PATH. Loopback is not exempt: behind a tunnel or reverse proxy every
    /// request arrives from loopback. A missing, empty, or unreadable
    /// file is a startup error — never a silent drop to unauthenticated.
    /// When omitted, `SCAN_SERVER_TOKEN` enables authentication with the
    /// token from the environment instead.
    #[arg(long, value_name = "PATH")]
    token_file: Option<PathBuf>,

    /// The primary hopper this server reads from and files to.
    ///
    /// Every analyzed result (parent and members) is renewed by POSTing to
    /// `<URL>/v1/work/result` as analyses complete, and a lookup this server's
    /// own index cannot answer is deferred to the same place.
    ///
    /// Several addresses for the primary may be given, comma-separated, in
    /// preference order: the first that answers as the primary at startup is
    /// used. List the most widely reachable last.
    ///
    /// `--hopper http://hopper.lan:8081,https://hopper.example.com`
    ///
    /// Upload failures are reported as errors, but never make the scan
    /// fatal. Also settable via the `SCAN_HOPPER` env var. Authenticates
    /// with `~/.tok/hopper`; hopper rejects an unauthenticated request with
    /// 401.
    #[arg(long, value_name = "URL", env = scan::env::SCAN_HOPPER.name)]
    hopper: Option<String>,

    /// Hopper replicas lookups fall back to when the primary does not answer.
    ///
    /// Comma-separated, in preference order, like `--hopper`; the first that
    /// answers as a replica at startup is used. Never asked first: a replica
    /// lags, and its "not found" may be a verdict the primary already holds.
    #[arg(long, value_name = "URL", env = scan::env::SCAN_HOPPER_REPLICA.name)]
    hopper_replica: Option<String>,

    /// Per-request analysis timeout in seconds; 0 disables. Raise when
    /// `--follow` is on and dependency analysis can exceed the default.
    #[arg(
        long,
        default_value_t = scan::server::DEFAULT_ANALYSIS_TIMEOUT_SECS,
        value_name = "SECS"
    )]
    analysis_timeout: u64,
}

impl Run {
    /// An interactive scan: one target or set of targets, then exit.
    fn is_scan(&self) -> bool {
        matches!(
            self,
            Self::Path { .. }
                | Self::Ps
                | Self::Sys
                | Self::Url { .. }
                | Self::Purl { .. }
                | Self::Drift { .. }
        )
    }

    /// A long-lived role that scans on behalf of other hosts.
    fn is_daemon(&self) -> bool {
        matches!(self, Self::Serve(_))
    }
}

fn main() -> ExitCode {
    // SAFETY: the first statement of `main` — no tree-sitter API has run, no
    // tree-sitter object is live, and no threads have been spawned yet.
    unsafe { allocator::route_tree_sitter() };
    // SAFETY: still the first statements of `main`. No thread has been
    // spawned and nothing has read the environment yet.
    unsafe { scan::runtime::install() };
    // CI supplies a sign-in as `SCAN_TOKEN`, scan's own variable.
    cleave::feed::set_token_env(scan::env::SCAN_TOKEN.name);

    let args = with_default_subcommand(std::env::args_os());
    let cli = match Cli::try_parse_from(&args) {
        Ok(cli) => cli,
        Err(e) if e.use_stderr() && names_drift(&args) => {
            let _ = e.print();
            return ExitCode::from(scan::drift::EX_USAGE);
        }
        Err(e) => e.exit(),
    };
    let drift = cli.compares();
    exit_code(run(cli), drift)
}

/// Whether a command line clap refused asked for a comparison, as far as it
/// can be read.
fn names_drift(args: &[OsString]) -> bool {
    let named = |arg: &OsString| {
        arg == "drift" || arg.to_str().is_some_and(|arg| arg.starts_with("--drift"))
    };
    args.iter().skip(1).any(named)
        || scan::env::text(scan::env::SCAN_DRIFT).is_some_and(|mode| mode != "off")
}

/// The process's exit status for how `run` ended, saying why on stderr when
/// it failed. `drift` is [`Cli::compares`].
fn exit_code(outcome: Result<ExitCode>, drift: bool) -> ExitCode {
    match outcome {
        Ok(code) => code,
        // The reader went away (`atomscan … | head`) before anything was
        // flagged: nothing is listening for an error message, so stop quietly,
        // but not as a clean scan, since the files never reached are in no
        // tally. 141 is what a shell reports for SIGPIPE (128 + 13), so under
        // `pipefail` it reads as the cut-short run it is. (A flagged scan
        // returns its summary instead, and exits on its verdict.)
        Err(e) if caused_by(&e, std::io::ErrorKind::BrokenPipe) => ExitCode::from(CLOSED_PIPE),
        // Ctrl-C stopped the scan: the conventional 128 + SIGINT, so a script
        // never mistakes a partial scan for a clean one.
        Err(e) if caused_by(&e, std::io::ErrorKind::Interrupted) => {
            eprintln!("Error: {e:#}");
            ExitCode::from(130)
        }
        // What `main() -> Result` printed, so scripts see the same text.
        Err(e) => {
            eprintln!("Error: {e:?}");
            if drift {
                return ExitCode::from(scan::drift::failure_status(&e));
            }
            // The LLM endpoint the run was given cannot be used, so nothing was
            // scanned. `ExitCode::FAILURE` is 1, which is also a hostile
            // verdict. Not `EX_TEMPFAIL`: a rejected key or a wrong address
            // fails the same way, and retrying fixes neither.
            if e.is::<scan::cli::LlmUnavailable>() {
                return ExitCode::from(EX_UNAVAILABLE);
            }
            ExitCode::FAILURE
        }
    }
}

/// The exit status of a scan whose reader went away before it finished.
const CLOSED_PIPE: u8 = 141;

/// Whether an I/O error of `kind` appears anywhere in `e`'s cause chain.
fn caused_by(e: &anyhow::Error, kind: std::io::ErrorKind) -> bool {
    e.chain().any(|cause| {
        cause
            .downcast_ref::<std::io::Error>()
            .is_some_and(|io| io.kind() == kind)
    })
}

/// Set up the process for `command`, then run it.
fn run(cli: Cli) -> Result<ExitCode> {
    scan::env::check()?;
    let drift = cli.compares();
    let Cli { global, command } = cli;
    // Bare paths already became `fs` in `with_default_subcommand`, so a missing
    // subcommand here means an empty command line: print the help and stop.
    let Some(command) = command else {
        Cli::command().print_long_help()?;
        return Ok(ExitCode::SUCCESS);
    };
    let command = match command {
        Commands::Render { args } => return render(&global, &args),
        Commands::UpdateRules => Run::Rules {
            action: RulesAction::Update,
        },
        Commands::Run(command) => command,
    };
    if global.offline
        && matches!(
            command,
            Run::Url { .. }
                | Run::Purl { .. }
                | Run::Serve(_)
                | Run::Rules {
                    action: RulesAction::Update
                }
                | Run::Login
        )
    {
        anyhow::bail!(scan::drift::Fault::new(
            EX_UNAVAILABLE,
            "this command needs the network, which --offline forbids"
        ));
    }
    let interpret = bootstrap(&global, &command)?;
    let fetch = fetch_policy(&global, &command);
    match command {
        Run::Path {
            paths,
            hopper,
            registry_map,
            enable_sidecar,
        } => {
            let config = scan_config(&global, interpret, fetch, hopper.hopper)?
                .with_sidecars(enable_sidecar);
            scan_paths(&global, config, &paths, registry_map.as_deref(), drift)
        }
        Run::Ps => {
            let config =
                with_bloom_filters(scan_config(&global, interpret, fetch, None)?, global.mode);
            Ok(finish_scan(&scan::ps::run(&config)?, drift))
        }
        // `sys` is `ps` plus a walk of staging directories; both phases want
        // the filters a plain `ps` or `fs` gets.
        Run::Sys => {
            let config =
                with_bloom_filters(scan_config(&global, interpret, fetch, None)?, global.mode);
            Ok(finish_scan(&scan::sys::run(&config)?, drift))
        }
        // `url` and `purl` name one artifact, so neither gets `with_bloom`: the
        // thing the operator asked about is always fetched and scanned, never
        // answered from a bless. The filters are still published process-wide,
        // which is what `fetch::age_gate` reads to skip the *dependencies* the
        // scan discovers — the bulk case a bloom is actually for. `--mode slow`
        // opts out of consulting them at all.
        Run::Url { url, hopper } => {
            let config = scan_config(&global, interpret, fetch, hopper.hopper)?;
            publish_bloom_filters(global.mode);
            Ok(finish_scan(&scan::pkg::run_url(&url, &config)?, drift))
        }
        Run::Purl { purl, hopper } => {
            let config = scan_config(&global, interpret, fetch, hopper.hopper)?;
            publish_bloom_filters(global.mode);
            Ok(finish_scan(&scan::pkg::run_pkg(&purl, &config)?, drift))
        }
        Run::Drift {
            releases,
            hopper,
            patch,
            test_trait_downgrades,
            test_trait_drops,
            test_trait_masks,
            test_prompt,
        } => {
            let config = scan_config(&global, interpret, fetch, hopper.hopper)?;
            let (new, old) = releases.split_last().context("name a release")?;
            let old = old.first().map(String::as_str);
            let traits = match (test_trait_downgrades, test_trait_drops, test_trait_masks) {
                (_, true, _) => scan::drift::Traits::Dropped,
                (_, _, true) => scan::drift::Traits::Masked,
                (true, false, false) => scan::drift::Traits::Downgraded,
                (false, false, false) => scan::drift::Traits::Kept,
            };
            let testing = scan::drift::Testing {
                traits,
                prompt: test_prompt,
            };
            let patch = patch.as_deref();
            let summary = scan::drift::run(old, new, patch, &testing, global.offline, &config)?;
            Ok(finish_scan(&summary, drift))
        }
        Run::Serve(args) => serve(global, args, interpret, fetch),
        Run::Rules {
            action: RulesAction::Update,
        } => Ok(update_rules()),
        Run::Rules {
            action: RulesAction::List,
        } => {
            print!("{}", scan::rules::list());
            Ok(ExitCode::SUCCESS)
        }
        Run::Rules {
            action:
                RulesAction::Pack {
                    traits_dir,
                    source,
                    compiled,
                    commit,
                },
        } => {
            print!(
                "{}",
                cleave::commands::rules::pack(
                    &traits_dir,
                    source.as_deref(),
                    compiled.as_deref(),
                    &commit
                )?
            );
            Ok(ExitCode::SUCCESS)
        }
        Run::Rules {
            action: RulesAction::Unpack { file, dir },
        } => {
            print!("{}", cleave::commands::rules::unpack(&file, &dir)?);
            Ok(ExitCode::SUCCESS)
        }
        Run::Login => {
            cleave::rule_update::login()?;
            Ok(ExitCode::SUCCESS)
        }
        Run::Validate => {
            let model_dir = scan::cli::resolve_model_dir(None)?;
            let level = scan::cli::operating_level(
                scan::cli::selected_fpr(global.fpr, global.preset, &model_dir),
                false,
                &model_dir,
            );
            let config = scan::ScanConfig::new(model_dir, scan::OutputFormat::Terminal, None)?
                .with_extra(global.extra)
                .with_level(level)
                .with_zip_passwords(global.zip_passwords);
            scan::validate::run(&config)?;
            Ok(ExitCode::SUCCESS)
        }
        Run::Version
        | Run::Rules {
            action: RulesAction::Version,
        } => {
            version::print(global.format)?;
            Ok(ExitCode::SUCCESS)
        }
    }
}

/// `atomscan render`: a saved report, rendered locally with no models,
/// updates or fetching. `--llm` grades what a live query sends, which is the
/// interpret render.
fn render(global: &GlobalArgs, args: &cleave::report_input::RenderArgs) -> Result<ExitCode> {
    use std::io::Write as _;
    let llm = global.interpret_config()?;
    let format = if llm.is_some() {
        scan::OutputFormat::Interpret
    } else {
        global.format
    };
    let rendered = cleave::report_input::run(args, |loaded| {
        scan::engine::render_saved_report(loaded, format)
    })?;
    let out = match &llm {
        Some(cfg) => format!("{}\n", scan::interpret::grade_render(cfg, &rendered)?),
        None => rendered,
    };
    std::io::stdout().lock().write_all(out.as_bytes())?;
    Ok(ExitCode::SUCCESS)
}

/// Everything a command that analyzes needs before it starts: settings and
/// logging, the rules channel, the allocator check, the Rayon pool and
/// diagnostics, and — for interactive commands — the update notice and the
/// stale-rules refresh. Returns the LLM configuration, if any.
fn bootstrap(global: &GlobalArgs, command: &Run) -> Result<Option<InterpretConfig>> {
    configure_process(global, command)?;
    init_logging(global, command.is_daemon());

    // Before any download or analysis: a scan whose results hopper would refuse
    // is not worth starting. A server is only held to a well-formed address; it
    // must come up while hopper is down. `--offline` uses no hopper.
    if !global.offline
        && let Some(hopper) = checked_hopper(command, hopper_environment())?
        && command.is_scan()
    {
        scan::hopper::probe(&hopper).context("--hopper / SCAN_HOPPER is not usable")?;
    }

    // Resolved after logging is up: with no hardcoded default, the model comes
    // from the endpoint's own listing, so which one was picked has to be
    // visible rather than swallowed by an uninitialized subscriber.
    let interpret = global.interpret_config()?;
    if let Some(cfg) = &interpret {
        tracing::info!(
            endpoint = %cfg.base_url,
            model = %cfg.model,
            "LLM interpretation enabled",
        );
    }

    // The rule feed — `--feed`, else the best the login opens — decided
    // before anything resolves a rules tree.
    cleave::feed::resolve(global.feed)?;
    // Stabilize cleave trait discovery before any cleave shared resources are
    // initialized. This avoids clone-into-existing-directory failures when the
    // default traits checkout was installed by cleave or another scan run.
    scan::traits_repo::prepare_runtime_env();

    scan::freebsd_malloc::check_settings();
    scan::runtime::install_rayon_pool();
    scan::runtime::install_diagnostics();
    #[cfg(all(windows, feature = "heap-sample"))]
    scan::heap_sample::start();

    #[cfg(debug_assertions)]
    tracing::warn!(
        "DEBUG binary — scan will be very slow; use `make release` for production builds"
    );

    // Warn about missing analysis tools for commands that will run cleave.
    if command.is_scan() || command.is_daemon() || matches!(command, Run::Validate) {
        scan::tools::warn_missing();
    }
    // Interactive commands get a once-a-day, zero-telemetry update notice. The
    // long-running daemons are excluded — they refresh on restart and shouldn't
    // print transient notices into their logs — and so is `validate`.
    if !command.is_daemon() && !matches!(command, Run::Validate) && !global.offline {
        scan::update_check::maybe_notify();
    }
    // Default-on refresh: bring rules + models (+ bloom) current when the local
    // ruleset is over 24h stale — or immediately with `-u/--update` — unless
    // `--no-update` disables it. Scanning commands only: the daemons refresh on
    // restart, and `version`/`rules` manage updates themselves.
    if command.is_scan() && global.offline {
        // cleave installs a missing rules tree on first use; not here. OpenHash
        // is never resolved, which leaves it off.
        cleave::traits_repo::try_resolve().context(
            "--offline needs rules already installed: run once without --offline to install them",
        )?;
        tracing::info!(
            event = "offline",
            "no network: updates, OpenHash, follows, hopper and the LLM are off"
        );
    } else if command.is_scan() {
        // A paid feed named with `--feed` needs a token before the refresh
        // below would ask for one mid-download; asked here, once. When
        // `--no-update` runs against rules that are already installed (e.g., a
        // pre-baked container image), nothing downloads rules so no sign-in is
        // needed.
        if global.refresh() != scan::cli::Refresh::Skip
            || cleave::traits_repo::try_resolve().is_err()
        {
            cleave::rule_update::sign_in()?;
        }
        scan::auto_update::refresh_if_stale(
            global.refresh(),
            global.mode,
            global.format == scan::OutputFormat::Terminal,
        )?;
        // Where artifacts are judged, settled once the rules are: a paid feed
        // that needed a token has been asked for it by now, and one whose
        // token was refused has fallen back, possibly to open source, which
        // asks nothing. The payload formats render this machine's analysis,
        // which a file OpenHash answers never gets, so they never ask.
        let payload = matches!(
            global.format,
            scan::OutputFormat::Tiny | scan::OutputFormat::Interpret
        );
        resolve_openhash(global.local || payload)?;
    }
    Ok(interpret)
}

/// Decide whether this process asks Atomdrift OpenHash. Called once the rules
/// are settled: which feed they came from, and whether they are a git
/// checkout, is part of the answer.
fn resolve_openhash(local: bool) -> Result<()> {
    scan::remote::resolve(
        local,
        cleave::feed::current().needs_token(),
        cleave::traits_repo::try_resolve().ok().as_deref(),
    )
}

/// Settle the process's settings from its flags, and start the cache sweeper.
fn configure_process(global: &GlobalArgs, command: &Run) -> Result<()> {
    scan::settings::configure(scan::settings::Settings {
        // A hard cap across one invocation. The daemons scan unboundedly many
        // jobs over their lifetime, so each job is bounded by the fetch
        // policy's per-file ceilings instead.
        fetch_total: (!command.is_daemon()).then_some(scan::settings::FetchTotal {
            fetches: scan::fetch::DEFAULT_MAX_TOTAL_FETCHES,
            bytes: scan::fetch::DEFAULT_MAX_TOTAL_SIZE,
        }),
        theme: theme(global, command),
        offline: global.offline,
        no_update: global.no_update,
        ..Default::default()
    })?;
    // Reclaim stale/oversized caches (stng strings, scan analysis+interpret,
    // fletch blobs). One detached, self-gated sweep for a CLI run; a recurring
    // loop for the never-exiting daemons. Non-blocking either way.
    scan::cache_cleanup::start(command.is_daemon());
    Ok(())
}

/// Install the tracing subscriber and quiet the `log` bridge.
fn init_logging(global: &GlobalArgs, daemon: bool) {
    // RUST_LOG (when set) wins over the mode-derived defaults, so profiling
    // runs can surface targeted modules (e.g. `cleave::mem_profile=info`)
    // without paying for full `--verbose` debug output.
    // `atomscan` is this binary's own target: startup diagnostics logged from
    // main.rs (rule refresh, authentication, LLM configuration) are not in the
    // `scan` library and were being filtered out of the daemons' logs.
    let explicit = global.verbose || scan::env::text(scan::env::RUST_LOG).is_some();
    let mut filter = tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| {
        if global.verbose {
            tracing_subscriber::EnvFilter::new("atomscan=debug,scan=debug,cleave=debug")
        } else if daemon {
            tracing_subscriber::EnvFilter::new("atomscan=info,scan=info,cleave=warn")
        } else {
            tracing_subscriber::EnvFilter::new("atomscan=warn,scan=warn,cleave=error")
        }
    });
    // `DEBUG_HTTP=1` adds every HTTP exchange, scan's and fletch's, whatever
    // else the filter lets through.
    if scan::http_debug::requested()
        && let Ok(directive) = format!("{}=info", scan::http_debug::TARGET).parse()
    {
        filter = filter.add_directive(directive);
    }
    let layer = tracing_subscriber::fmt::layer()
        .with_thread_names(true)
        .with_writer(|| scan::engine::LogWriter);
    if daemon {
        tracing_subscriber::registry()
            .with(filter)
            .with(layer)
            .init();
    } else {
        tracing_subscriber::registry()
            .with(filter)
            .with(layer.without_time())
            .init();
    }

    // Silence the `log` -> `tracing` bridge that `init()` just installed.
    //
    // Cargo.toml asks for `tracing-subscriber` without default features exactly
    // so this bridge is never built, but cleave and stng both take it *with*
    // defaults and feature unification wins, so `SubscriberInitExt::init()`
    // installs a `LogTracer` regardless. Every `log!()` in every dependency then
    // pays a tracing dispatcher lookup plus an `EnvFilter` directive walk.
    //
    // That is not a rounding error on hostile input. goblin's permissive PE
    // import walker emits one `warn!` per bad-RVA lookup-table entry, and a
    // forged import directory drives that loop into the millions, until the
    // analysis spends a large share of its time in the bridge rather than the
    // parse. `set_max_level(Off)` makes those call sites no-ops at the macro,
    // which is what the dependency comment intends.
    //
    // An operator who asked for logs still gets them: `--verbose` or an explicit
    // `RUST_LOG` leaves the bridge at its default level, so a dependency's `log`
    // output remains reachable when it is actually wanted.
    if !explicit {
        log::set_max_level(log::LevelFilter::Off);
    }
}

/// The terminal color theme. Detection is only for an interactive scan
/// drawing to a terminal: the OSC color-scheme query blocks on a TTY response
/// and hangs in any environment that doesn't reply (SSH, some tmux configs,
/// daemons).
fn theme(global: &GlobalArgs, command: &Run) -> Option<scan::output::Theme> {
    if global.light {
        Some(scan::output::Theme::Light)
    } else if global.dark {
        Some(scan::output::Theme::Dark)
    } else if global.format == scan::OutputFormat::Terminal && command.is_scan() {
        Some(scan::output::detect_theme())
    } else {
        None
    }
}

/// The follow/fetch policy for `command`.
///
/// A scan and `serve` follow the same references to the same depth: every
/// kind, one level, unless `--follow`/`SCAN_FOLLOW` or `--follow-depth` say
/// otherwise. `serve` answers for other hosts, so it alone also takes the
/// native-binary dependencies of platforms other than this one.
fn fetch_policy(global: &GlobalArgs, command: &Run) -> scan::fetch::FetchPolicy {
    if global.offline {
        return scan::fetch::FetchPolicy::default();
    }
    let policy = global.fetch_policy(
        global
            .follow
            .unwrap_or_else(scan::fetch::default_service_follow_policy),
        scan::fetch::DEFAULT_MAX_DEP_AGE_DAYS,
        false,
    );
    scan::fetch::FetchPolicy {
        host_platform_only: !command.is_daemon(),
        ..policy
    }
}

/// The configuration every interactive scan runs with.
fn scan_config(
    global: &GlobalArgs,
    interpret: Option<InterpretConfig>,
    fetch: scan::fetch::FetchPolicy,
    hopper: Option<String>,
) -> Result<scan::ScanConfig> {
    // Resolved only here: `rules` and `version` don't need it, and
    // resolving triggers the auto-clone.
    let model_dir = scan::cli::resolve_model_dir(None)?;
    // The user selector grades the result, not the work used to get it.
    let level = scan::cli::operating_level(None, false, &model_dir);
    // No hopper under `--offline`, whatever `--hopper` or `SCAN_HOPPER` says.
    let hopper = resolve_hopper(hopper).filter(|_| !global.offline);
    let config = scan::ScanConfig::new(model_dir, global.format, None)?
        .with_filter(global.display_filter())
        .with_extra(global.extra)
        .with_level(level)
        .with_lookup_fpr(global.fpr, global.preset)
        .with_interpret(interpret)
        .with_fetch(fetch)
        .with_zip_passwords(global.zip_passwords.clone())
        .with_hopper(hopper)
        .with_all_members(global.all_members)?
        .with_drift(global.drift.effective(global.local, global.offline));
    Ok(config)
}

/// `atomscan path`: scan files and directories.
fn scan_paths(
    global: &GlobalArgs,
    config: scan::ScanConfig,
    paths: &[PathBuf],
    registry_map: Option<&Path>,
    drift: bool,
) -> Result<ExitCode> {
    // Applies to the files found by walking a directory the operator named; a
    // path named directly on the command line is always analyzed — see
    // `engine::named_target_opts`.
    let config = with_bloom_filters(config, global.mode);
    // `--registry-map <file>`: a JSON object {sha256: provenance}. Preserve each
    // complete value and derive the normalized record beside it, so map-backed
    // scans have the same provider data as live and hopper-backed scans. Entries
    // without a record are skipped — registry provenance is best-effort, never
    // required.
    let registry_map = match registry_map {
        Some(path) => {
            let bytes = std::fs::read(path)
                .with_context(|| format!("reading registry map {}", path.display()))?;
            Some(
                scan::provenance::registry_map(&bytes)
                    .with_context(|| format!("parsing registry map {}", path.display()))?,
            )
        }
        None => None,
    };
    // `run_paths` warms YARA and the capability mapper on this (non-rayon)
    // thread before any analysis spawns rayon work, loading the model
    // alongside. Directory scans run on a dedicated rayon pool; if any of
    // those workers were the first to hit `yara_engine()`, the init's
    // internal par_iter would deadlock against its peers parked on the
    // OnceLock.
    // Explicit files are analyzed as one parallel batch and each directory is
    // streamed; run_paths shares one model load and verdict tally across all.
    let summary = scan::engine::run_paths(paths, &config, registry_map.as_ref())?;
    Ok(finish_scan(&summary, drift))
}

/// Report a degraded YARA engine, then pick the exit status: a comparison's
/// when `drift` ([`Cli::compares`]), else a plain scan's.
fn finish_scan(summary: &scan::ScanSummary, drift: bool) -> ExitCode {
    let degradation = cleave::yara_engine::yara_degradation();
    if let Some(msg) = &degradation {
        eprintln!("\n❌ YARA engine degraded during this run: {msg}");
        eprintln!(
            "   Verdicts above were produced WITHOUT the full rule set; treat them as incomplete."
        );
    }
    let status = if drift { drift_status } else { scan_status };
    ExitCode::from(status(summary, degradation.is_some()))
}

/// The exit status of `drift` and of any scan under `--drift`. Whatever is new
/// stands, however the run went. Otherwise a run that missed something cannot
/// say that there was nothing new, so it has no answer.
fn drift_status(summary: &scan::ScanSummary, degraded: bool) -> u8 {
    if summary.standing.is_new() {
        summary.standing.code()
    } else if degraded {
        scan::drift::EX_SOFTWARE
    } else if summary.errors > 0 {
        scan::drift::EX_NOINPUT
    } else if let Some(code) = summary.undrifted {
        code
    } else {
        summary.standing.code()
    }
}

/// A plain scan's exit status, from its worst outcome: 1 hostile, 4 degraded,
/// 2 suspicious, 3 errors, else 0.
///
/// A degraded engine (panic breaker tripped, or rule sources that failed to
/// compile at runtime) outranks everything but a hostile verdict: the verdicts
/// were made with fewer rules than the trait set defines, so the run must not
/// look like a clean scan. A hostile verdict stands even degraded, since rules
/// only add detections.
fn scan_status(summary: &scan::ScanSummary, degraded: bool) -> u8 {
    if summary.hostile > 0 {
        1
    } else if degraded {
        4
    } else if summary.suspicious > 0 || summary.dual_use > 0 {
        2
    } else if summary.errors > 0 {
        3
    } else {
        0
    }
}

/// Resolve `serve`'s bind address: explicit `--bind`, then `0.0.0.0:$PORT`,
/// then `SCAN_BIND`, then `127.0.0.1:49999`.
fn resolve_bind(
    flag: Option<SocketAddr>,
    port_env: Option<&str>,
    bind_env: Option<&str>,
) -> Result<SocketAddr> {
    if let Some(addr) = flag {
        return Ok(addr);
    }
    if let Some(raw) = port_env {
        let port: std::num::NonZeroU16 = raw
            .trim()
            .parse()
            .with_context(|| format!("PORT={raw:?} must be a port number in 1..=65535"))?;
        return Ok(SocketAddr::from(([0, 0, 0, 0], port.get())));
    }
    if let Some(raw) = bind_env {
        return raw
            .trim()
            .parse()
            .with_context(|| format!("SCAN_BIND={raw:?} is not a valid socket address"));
    }
    Ok(SocketAddr::from(([127, 0, 0, 1], 49999)))
}

/// `atomscan serve`.
fn serve(
    global: GlobalArgs,
    args: ServeArgs,
    interpret: Option<InterpretConfig>,
    fetch: scan::fetch::FetchPolicy,
) -> Result<ExitCode> {
    let bind = resolve_bind(
        args.bind,
        scan::env::text(scan::env::PORT).as_deref(),
        scan::env::text(scan::env::SCAN_BIND).as_deref(),
    )?;
    let token = scan::env::text_present(scan::env::SCAN_SERVER_TOKEN)?;
    let hopper = resolve_hopper(args.hopper);
    let max_rss = args.max_rss_gb;
    log_max_rss_resolution(
        "server",
        max_rss,
        max_rss
            .process_ceiling()
            .map_or(0, std::num::NonZeroU64::get),
    );
    // The token goes to replicas too.
    if let Some(replica) = args.hopper_replica.as_deref() {
        scan::hopper::warn_if_cleartext(replica);
    }
    // `resolve` also refreshes rules on restart. That is the step that
    // installs the traits on a fresh deploy — without it the server starts,
    // reports healthy, and fails every analysis on a tree that never got
    // created.
    let config = scan::server::Startup {
        bind,
        max_size_mb: args.max_size_mb,
        max_rss,
        allow_local_paths: args.allow_local_paths,
        workers: args.workers,
        allow_cidr: args.allow_cidr,
        token_file: args.token_file,
        token,
        hopper,
        hopper_replica: args.hopper_replica,
        analysis_timeout_secs: args.analysis_timeout,
        rules: scan::rules::RulesStartup {
            model_dir: None,
            level: global.fpr,
            preset: global.preset,
            thresholds: None,
            refresh: global.refresh(),
            slow_rule_ms: scan::cli::DEFAULT_SLOW_RULE_MS,
            interpret,
            fetch,
            zip_passwords: global.zip_passwords.into(),
            drift: global.drift.effective(global.local, global.offline),
        },
    }
    .resolve()?;
    resolve_openhash(global.local)?;
    if let Some(url) = config.hopper.as_deref() {
        tracing::info!(
            hopper = url,
            "renewing results on hopper and deferring unknown lookups to it"
        );
    }
    // Serve never bloom-skips an /analyze job (Mode::Slow), but the membership
    // endpoint and the --follow dependency gate read the process-wide handle.
    // Missing files fail closed (no skip).
    publish_bloom_filters(global.mode);
    tracing::info!(bind = %bind, "starting Atomdrift Scan server");
    // The runtime's blocking threads run small analyses inline, so they get
    // the stack every analysis pool has ([`scan::RAYON_STACK_MB`]): a hostile
    // sample that recurses fine on a pool must not overflow tokio's 2 MiB
    // default and abort the whole daemon.
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .thread_stack_size(scan::RAYON_STACK_MB * 1024 * 1024)
        .build()?;
    let served = runtime.block_on(scan::server::run(config));
    runtime.shutdown_timeout(RUNTIME_SHUTDOWN_GRACE);
    served?;
    Ok(ExitCode::SUCCESS)
}

/// `atomscan rules update`: bring every rule source up to date. Traits and
/// models failing is an error; the bloom and NSRL filters only let a scan skip
/// work, so their failure is a warning.
fn update_rules() -> ExitCode {
    let mut code = ExitCode::SUCCESS;
    for (source, e) in
        scan::rules::refresh(&scan::rules::Source::ALL, None, false, false).failures()
    {
        if source.optional() {
            eprintln!(
                "Warning: {} update failed (non-fatal): {e:#}",
                source.name()
            );
        } else {
            eprintln!("Error updating {}: {e:#}", source.name());
            code = ExitCode::FAILURE;
        }
    }
    if let Some(hint) = scan::models_repo::outdated_spec_hint() {
        eprintln!("{hint}");
    }
    code
}

#[cfg(test)]
#[path = "main/tests.rs"]
mod tests;
