//! Process-wide setup a binary running this analysis stack must perform.
//!
//! These are properties of the *process*, not of any one scan: which signals
//! are blocked, how wide the Rayon pool is, which environment variables the
//! downstream crates will read. A second binary that runs the same workload
//! without them does not merely lose a convenience — it loses the behaviour the
//! stack was tuned around, quietly, and only under load.
//!
//! The one thing that cannot live here is the global allocator. A
//! `#[global_allocator]` static has to be declared in the binary crate, so each
//! binary declares its own against [`cleave::JEMALLOC_CONF`], the shared tuning
//! string. Everything else is here so it is written once.

use std::num::NonZeroUsize;

/// `SCAN_NO_ANALYSIS_CACHE=1` — one switch that disables every cache of our
/// own analysis across the stack: filefacts file metadata, stng extracted
/// strings, cleave analysis results, and scan's analysis envelope + LLM
/// verdicts. Download caches (fletch registry metadata) and rule-compilation
/// caches (YARA, trait mapper) stay on — they hold inputs, not analysis.
///
/// Implemented by filling in each layer's own env var, so per-layer semantics
/// stay defined in one place and child processes inherit the policy. Only
/// unset vars are filled in: a per-layer var the operator set explicitly
/// always wins over the umbrella.
fn propagate_no_analysis_cache() {
    if !crate::env::flag(crate::env::SCAN_NO_ANALYSIS_CACHE) {
        return;
    }
    // CLEAVE_SKIP_CACHE=1 also drags cleave's YARA rule-compilation cache with
    // it (legacy behavior); pin that cache back on — recompiling rules costs
    // 4-18s per process and compiles rules, not sample analysis.
    let defaults = [
        ("FILEFACTS_CACHE", "0"),
        ("STNG_STRING_CACHE", "0"),
        ("CLEAVE_SKIP_CACHE", "1"),
        ("CLEAVE_SKIP_YARA_CACHE", "0"),
    ];
    for (key, value) in defaults {
        // Another crate's variable, so read with std rather than declared here.
        #[expect(
            clippy::disallowed_methods,
            reason = "these variables belong to the crates below"
        )]
        let unset = std::env::var_os(key).is_none();
        if unset {
            // SAFETY: the caller's documented precondition is that no thread
            // has been spawned, so no concurrent environment access can race.
            unsafe { std::env::set_var(key, value) };
        }
    }
}

/// Raise the soft open-file limit as far as the hard limit allows.
///
/// systemd starts every service at a soft `RLIMIT_NOFILE` of 1024 (the hard
/// limit is 524288), and unlike Go, Rust's runtime never lifts it. A busy
/// process holds several descriptors per in-flight analysis — the sample, its
/// extracted members and external tool pipes — so 1024 is a ceiling on concurrency that
/// nothing reports. At that ceiling every symptom shows up somewhere else: each
/// file the process tries to open fails, so `traits_repo::version()` reads no
/// sidecar (reports go out without `rev` and hopper cannot skip re-posts),
/// `/proc/self` is unreadable (no RSS), and `TempDir`'s drop, which ignores
/// errors, cannot remove what it extracted — leaked `cleave-archive-*` dirs
/// then exhaust the tmpfs's inodes and turn every new extraction into "No
/// space left on device".
///
/// Tries the hard limit first; where the kernel refuses it (Linux caps at
/// `fs.nr_open` even when the hard limit is unlimited, macOS at
/// `kern.maxfilesperproc`) it falls back to smaller ceilings. Never lowers the
/// limit. Children inherit it.
fn raise_open_file_limit() {
    #[cfg(unix)]
    // SAFETY: getrlimit/setrlimit read and write only the struct passed in.
    unsafe {
        let mut lim: libc::rlimit = std::mem::zeroed();
        if libc::getrlimit(libc::RLIMIT_NOFILE, &raw mut lim) != 0 {
            return;
        }
        for target in [lim.rlim_max, 1 << 20, 10_240] {
            if target <= lim.rlim_cur || target > lim.rlim_max {
                continue;
            }
            let raised = libc::rlimit {
                rlim_cur: target,
                rlim_max: lim.rlim_max,
            };
            if libc::setrlimit(libc::RLIMIT_NOFILE, &raw const raised) == 0 {
                return;
            }
        }
    }
}

/// Whether [`install`] blocked `SIGUSR1`. The dump thread may only `sigwait`
/// for a blocked signal; unblocked, its default disposition kills the process.
#[cfg(unix)]
static SIGUSR1_BLOCKED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// A signal set holding only `SIGUSR1`.
#[cfg(unix)]
fn sigusr1_mask() -> libc::sigset_t {
    // SAFETY: `sigemptyset` initializes the zeroed set before `sigaddset`
    // writes to it, and both touch only this local.
    unsafe {
        let mut mask: libc::sigset_t = std::mem::zeroed();
        libc::sigemptyset(&raw mut mask);
        libc::sigaddset(&raw mut mask, libc::SIGUSR1);
        mask
    }
}

/// Block `SIGUSR1` in the calling thread, so every thread spawned after it
/// inherits the mask and the dump thread can consume the signal by `sigwait`.
#[cfg(unix)]
fn block_sigusr1() {
    let mask = sigusr1_mask();
    // SAFETY: `mask` is initialized and `pthread_sigmask` only reads it; a
    // null old-set pointer is allowed.
    let rc =
        unsafe { libc::pthread_sigmask(libc::SIG_BLOCK, &raw const mask, std::ptr::null_mut()) };
    if rc == 0 {
        SIGUSR1_BLOCKED.store(true, std::sync::atomic::Ordering::Release);
    } else {
        // Logging is not up yet; stderr is all there is.
        eprintln!("warning: cannot block SIGUSR1 (error {rc}); thread dumps are disabled");
    }
}

/// Establish the process-wide state the analysis stack expects.
///
/// Blocks `SIGUSR1` so every later thread inherits the blocked mask and the
/// dedicated thread can consume it by `sigwait` — without this the default
/// disposition kills the process on a thread dump. Lifts the open-file limit
/// (see `raise_open_file_limit`). Then settles the environment the
/// downstream crates read.
///
/// # Safety
///
/// Call once, as the first statement of `main`, before spawning any thread and
/// before reading any of the environment variables involved. This sets
/// environment variables, which is undefined behaviour if another thread is
/// concurrently reading or writing the environment.
pub unsafe fn install() {
    #[cfg(unix)]
    block_sigusr1();
    raise_open_file_limit();
    propagate_no_analysis_cache();
}

/// Install the crash dump, the thread dump and the heap profiler, and start
/// the thread that serves `SIGUSR1` dumps.
///
/// Separate from [`install`] because it spawns a thread and logs: it runs
/// after `install`, whose signal mask that thread must inherit, and after the
/// tracing subscriber is up.
pub fn install_diagnostics() {
    crate::crash_dump::install();
    crate::thread_dump::install();
    crate::freebsd_malloc::install();
    #[cfg(unix)]
    spawn_sigusr1_thread();
}

/// Serve `SIGUSR1` (the Linux stand-in for BSD's `SIGINFO`): an all-thread
/// backtrace, captured in-process, so it works in jails where no debugger can
/// attach.
///
/// The thread lives as long as the process. It parks in `sigwait`, so there is
/// nothing to join, and process exit ends it.
#[cfg(unix)]
fn spawn_sigusr1_thread() {
    if !SIGUSR1_BLOCKED.load(std::sync::atomic::Ordering::Acquire) {
        tracing::warn!("SIGUSR1 is not blocked; not starting the thread-dump listener");
        return;
    }
    let spawned = std::thread::Builder::new()
        .name("sigusr1".into())
        .spawn(|| {
            let mask = sigusr1_mask();
            loop {
                let mut sig: libc::c_int = 0;
                // SAFETY: `mask` is initialized and holds only a signal every
                // thread has blocked; `sig` is a valid out-pointer.
                if unsafe { libc::sigwait(&raw const mask, &raw mut sig) } != 0 {
                    continue;
                }
                crate::thread_dump::dump_all_threads();
            }
        });
    if let Err(error) = spawned {
        tracing::warn!(%error, "cannot start the SIGUSR1 listener; thread dumps are disabled");
    }
}

/// Build the process-wide Rayon pool cleave's analysis fans out on, and say
/// how it was sized.
///
/// Every binary running this stack needs the same pool: the width
/// `pool_cores` picks, stacks deep enough for nested archive analysis, and
/// each worker thread registered for the thread dump and demoted one
/// scheduling notch. A pool built any other way fails quietly, under load.
///
/// `CLEAVE_RAYON_THREADS` overrides the width.
pub fn install_rayon_pool() {
    let override_threads =
        crate::env::number::<usize>(crate::env::CLEAVE_RAYON_THREADS).filter(|&n| n > 0);
    let available = available_cpus();
    let (physical, logical) = clamp_cpus(
        cleave::memory_tracker::physical_cpu_count(),
        cleave::memory_tracker::cpu_count(),
        available,
    );
    let detected_cores = pool_cores(physical, logical, extra_cpus());
    let threads = override_threads.unwrap_or_else(|| {
        detected_cores.unwrap_or_else(|| {
            tracing::warn!(
                fallback = RAYON_FALLBACK_THREADS,
                "CPU count detection failed; rayon pool downgraded to the fallback width. \
                 On a many-core host this throttles throughput and oversubscribes workers — \
                 set CLEAVE_RAYON_THREADS to the core count.",
            );
            RAYON_FALLBACK_THREADS
        })
    });
    // 256 MB stacks: cleave's archive analysis is nested-parallel, and a rayon
    // worker blocked in an inner join steals other pending tasks — including
    // other in-flight analyses' tasks on this shared pool — and runs them on
    // top of its current stack. Frames from independent deep analyses stack
    // up, so the headroom must cover several, not one (64 MB has overflowed
    // with four large archives in flight). Stacks are virtual memory;
    // only pages actually touched are committed, so the cost of the extra
    // headroom is address space, not RSS.
    if let Err(e) = rayon::ThreadPoolBuilder::new()
        .num_threads(threads)
        .stack_size(crate::RAYON_STACK_MB * 1024 * 1024)
        .thread_name(|i| format!("rayon-{i}"))
        // Each worker registers for the SIGUSR1 in-process thread dump (no
        // debugger can attach inside a jail) and steps one
        // scheduling notch below normal (see `demote_current_thread`).
        .start_handler(|_| {
            crate::thread_dump::register_self();
            crate::thread_priority::demote_current_thread();
        })
        .build_global()
    {
        tracing::warn!(error = %e, "failed to install global rayon pool; using default");
    }
    let active_threads = rayon::current_num_threads();
    // A pool smaller than the detected core count is a resource downgrade that
    // oversubscribes the worker slots — surface it loudly so it is diagnosable
    // from a single log line.
    if let Some(cores) = detected_cores
        && active_threads < cores
    {
        tracing::warn!(
            rayon_threads = active_threads,
            detected_cores = cores,
            "rayon pool smaller than detected cores; worker slots may oversubscribe the CPU",
        );
    }
    tracing::info!(
        threads = active_threads,
        detected_cores,
        stack_mb = crate::RAYON_STACK_MB,
        "rayon pool ready"
    );
}

/// Default request slots: three per physical core (clamped to any container
/// cgroup CPU quota or affinity mask).
///
/// A slot spends much of its life on the network — dependency fetches and the
/// LLM second opinion — so one per core leaves the CPU idle. Memory is bounded
/// by the RSS ceiling, not by the slot count.
#[must_use]
pub fn default_workers() -> NonZeroUsize {
    let available = available_cpus();
    let physical = cleave::memory_tracker::physical_cpu_count();
    let logical = cleave::memory_tracker::cpu_count();
    if physical.is_none() && logical.is_none() && available.is_none() {
        tracing::warn!(
            fallback = 4,
            "CPU count detection failed; defaulting slot basis to 4 cores",
        );
    }
    workers_for_cpus(physical, logical, available)
}

/// Logical CPUs available to this process, respecting Linux cgroup v1/v2 CPU
/// quotas and scheduler affinity masks.
fn available_cpus() -> Option<usize> {
    std::thread::available_parallelism()
        .ok()
        .map(NonZeroUsize::get)
}

/// Clamp host CPU counts to what this process may actually use (e.g. a
/// Kubernetes `limits.cpu` or Cloud Run `--cpu` cgroup quota).
fn clamp_cpus(
    physical: Option<usize>,
    logical: Option<usize>,
    available: Option<usize>,
) -> (Option<usize>, Option<usize>) {
    let physical = physical.map(|p| available.map_or(p, |cap| p.min(cap)));
    let logical = logical
        .map(|l| available.map_or(l, |cap| l.min(cap)))
        .or(available);
    (physical, logical)
}

/// Pure core of [`default_workers`], separated for unit testing.
fn workers_for_cpus(
    physical: Option<usize>,
    logical: Option<usize>,
    available: Option<usize>,
) -> NonZeroUsize {
    let (physical, logical_clamped) = clamp_cpus(physical, logical, available);
    if let Some(cores) = physical {
        return NonZeroUsize::new(std::cmp::max(2, cores.saturating_mul(3)))
            .unwrap_or(NonZeroUsize::MIN);
    }
    // When a container caps `available` below host `logical`, the cap is the
    // effective core budget (not hyperthreads to halve).
    if let (Some(cap), Some(host_logical)) = (available, logical)
        && cap < host_logical
    {
        return NonZeroUsize::new(std::cmp::max(2, cap.saturating_mul(3)))
            .unwrap_or(NonZeroUsize::MIN);
    }
    let cores = logical_clamped.unwrap_or(4);
    // A logical count is about twice the physical one.
    NonZeroUsize::new(std::cmp::max(2, cores.saturating_mul(3) / 2)).unwrap_or(NonZeroUsize::MIN)
}

/// How many top-level analyses may execute at once: the rayon `pool` width
/// (at least 2), never more than `slots`.
///
/// Slots bound the requests in flight; this tighter gate bounds the
/// memory-bandwidth-heavy cleave executions among them, held only around the
/// blocking classify.
pub(crate) fn cleave_concurrency(slots: usize, pool: usize) -> usize {
    let slots = slots.max(1);
    pool.max(1).clamp(2.min(slots), slots)
}

/// Pool width when CPU detection fails entirely.
const RAYON_FALLBACK_THREADS: usize = 4;

/// Below this many physical cores an SMT host takes its logical count.
const SMALL_HOST_CORES: usize = 8;

/// The pool width for this host's shape, before any override.
///
/// On a wide SMT host the pool takes the physical cores plus half again
/// (24 on a 16c/32t host). Every logical sibling oversubscribes
/// archive-member analysis and runs it slower than that, while one thread per
/// core leaves the siblings idle during the serial phases of the files in
/// flight. `CLEAVE_RAYON_THREADS` is the override for a host where the
/// midpoint is the wrong choice.
///
/// On a small SMT host the pool is the only parallelism there is, and it
/// idles whenever the one admitted archive is in a serial phase (tar/gzip
/// read), so it takes every logical CPU.
///
/// Efficiency cores are whole cores, only slower, so the pool takes all of
/// them: a wider pool finishes sooner for a little more CPU time and no more
/// peak memory.
///
/// A wider pool is taken only where that class of CPU exists (see
/// [`extra_cpus`]); `CLEAVE_RAYON_THREADS` overrides all of it.
fn pool_cores(physical: Option<usize>, logical: Option<usize>, extra: ExtraCpus) -> Option<usize> {
    match (physical, logical, extra) {
        (Some(p), Some(l), ExtraCpus::Efficiency) => Some(l.max(p)),
        (Some(p), Some(l), ExtraCpus::Smt) if l > p => Some(if p < SMALL_HOST_CORES {
            l
        } else {
            (p + p / 2).min(l)
        }),
        (Some(p), _, _) => Some(p),
        (None, l, _) => l,
    }
}

/// What a host's logical CPUs beyond its physical (performance) cores are.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ExtraCpus {
    /// x86 hyperthreads from AMD or Intel (the same design).
    Smt,
    /// Apple silicon's efficiency cores.
    Efficiency,
    /// Not known, so not counted on.
    Unknown,
}

/// The class of this host's logical CPUs beyond its physical cores.
fn extra_cpus() -> ExtraCpus {
    if cfg!(all(target_vendor = "apple", target_arch = "aarch64")) {
        return ExtraCpus::Efficiency;
    }
    // An Intel Mac's hyperthreads were never counted on, and still are not.
    if cfg!(target_vendor = "apple") || !cfg!(target_arch = "x86_64") {
        return ExtraCpus::Unknown;
    }
    #[cfg(target_os = "linux")]
    {
        if std::fs::read_to_string("/proc/cpuinfo")
            .is_ok_and(|info| info.contains("AuthenticAMD") || info.contains("GenuineIntel"))
        {
            ExtraCpus::Smt
        } else {
            ExtraCpus::Unknown
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        // x86_64 FreeBSD/Windows/illumos hosts: AMD/Intel is the only x86 SMT
        // there is; the arch check above already excludes everything else.
        ExtraCpus::Smt
    }
}

#[cfg(test)]
mod pool_tests {
    use super::{ExtraCpus, clamp_cpus, cleave_concurrency, pool_cores, workers_for_cpus};

    #[test]
    fn container_cpu_quota_clamps_pool_and_workers() {
        // 2-CPU container on a 64c/128t host: Rayon gets 2 threads, serve gets 6 workers.
        let (phys, log) = clamp_cpus(Some(64), Some(128), Some(2));
        assert_eq!((phys, log), (Some(2), Some(2)));
        assert_eq!(pool_cores(phys, log, ExtraCpus::Smt), Some(2));
        assert_eq!(workers_for_cpus(Some(64), Some(128), Some(2)).get(), 6);

        // 1-CPU container still keeps the 2-worker floor.
        assert_eq!(workers_for_cpus(Some(64), Some(128), Some(1)).get(), 3);

        // Bare-metal 16c/32t host is untouched by available_parallelism=32.
        let (phys, log) = clamp_cpus(Some(16), Some(32), Some(32));
        assert_eq!((phys, log), (Some(16), Some(32)));
        assert_eq!(pool_cores(phys, log, ExtraCpus::Smt), Some(24));
        assert_eq!(workers_for_cpus(Some(16), Some(32), Some(32)).get(), 48);

        // Unknown physical count with a container cap uses the cap directly.
        assert_eq!(workers_for_cpus(None, Some(64), Some(2)).get(), 6);
    }

    #[test]
    fn cleave_concurrency_scales_with_pool_and_respects_slot_cap() {
        assert_eq!(cleave_concurrency(16, 32), 16);
        assert_eq!(cleave_concurrency(16, 16), 16);
        assert_eq!(cleave_concurrency(16, 8), 8);
        assert_eq!(cleave_concurrency(2, 64), 2);
        assert_eq!(cleave_concurrency(0, 32), 1);
    }

    #[test]
    fn small_smt_hosts_take_every_sibling_and_wide_hosts_half_of_them() {
        use ExtraCpus::{Smt, Unknown};
        assert_eq!(pool_cores(Some(4), Some(8), Smt), Some(8));
        assert_eq!(pool_cores(Some(4), Some(8), Unknown), Some(4));
        assert_eq!(pool_cores(Some(16), Some(32), Smt), Some(24));
        assert_eq!(pool_cores(Some(16), Some(32), Unknown), Some(16));
        assert_eq!(pool_cores(Some(16), Some(20), Smt), Some(20));
        assert_eq!(pool_cores(Some(8), Some(16), Smt), Some(12));
        assert_eq!(pool_cores(Some(4), Some(4), Smt), Some(4));
        assert_eq!(pool_cores(None, Some(6), Smt), Some(6));
        assert_eq!(pool_cores(None, None, Smt), None);
    }

    #[test]
    fn efficiency_cores_are_all_taken() {
        use ExtraCpus::Efficiency;
        assert_eq!(pool_cores(Some(12), Some(16), Efficiency), Some(16));
        assert_eq!(pool_cores(Some(4), Some(8), Efficiency), Some(8));
        assert_eq!(pool_cores(Some(8), Some(8), Efficiency), Some(8));
        assert_eq!(pool_cores(Some(12), None, Efficiency), Some(12));
        assert_eq!(pool_cores(None, Some(16), Efficiency), Some(16));
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::raise_open_file_limit;

    fn nofile() -> (libc::rlim_t, libc::rlim_t) {
        // SAFETY: getrlimit writes only the struct passed in.
        unsafe {
            let mut lim: libc::rlimit = std::mem::zeroed();
            assert_eq!(libc::getrlimit(libc::RLIMIT_NOFILE, &raw mut lim), 0);
            (lim.rlim_cur, lim.rlim_max)
        }
    }

    #[test]
    fn open_file_limit_is_raised_never_lowered() {
        let (before, hard) = nofile();
        raise_open_file_limit();
        let (after, hard_after) = nofile();
        assert!(after >= before, "soft limit lowered: {before} -> {after}");
        assert_eq!(hard, hard_after, "the hard limit is not ours to change");
        // Where there was headroom, some of it must have been taken: staying at
        // a low soft limit is exactly the failure this exists to prevent.
        if hard > before && before < 10_240 {
            assert!(
                after > before,
                "soft limit left at {before} under a hard limit of {hard}"
            );
        }
    }
}
