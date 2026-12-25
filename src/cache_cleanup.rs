//! Background reclamation of the on-disk caches a scan process populates.
//!
//! scan is the process that most heavily fills these caches, and its long-lived
//! server mode never exits — so a startup-only sweep would never fire
//! again, and cleave only prunes the shared caches on a *directory* scan, not
//! the per-payload analysis a daemon runs. [`start`] therefore picks a one-shot
//! sweep for CLI runs and a recurring loop for daemons.
//!
//! The mechanism is scan's `cache_sweep` module (best-effort, non-blocking): one
//! detached thread that dies with the process. A daemon sweeps scan's caches
//! hourly, since it can fill them many times over in a day; a CLI run sweeps
//! them at most daily. The caches share one budget capped at 30 days, 2 GiB and
//! 262 144 entries, and the leaves kept for upload are dropped after a day.
//! fletch's blob cache and filefacts' own cache are swept by those crates, since
//! only they know their layout and budget.

use std::time::Duration;

use crate::cache_sweep::{self, Budget, Root};

/// Re-sweep interval for daemon modes. It bounds how far scan's caches outgrow
/// their budget, and how soon a filesystem fletch's blob cache must give space
/// back to is seen; fletch otherwise keeps to its own daily marker.
const DAEMON_SWEEP_INTERVAL: Duration = Duration::from_hours(1);
/// How recent a finished sweep makes a daemon skip one: short enough that no
/// hourly wake is skipped, long enough that a daemon restarting in a loop does
/// not walk its caches each time.
const DAEMON_MIN_INTERVAL: Duration = Duration::from_mins(30);
/// How recent a finished sweep makes a CLI run skip one.
const CLI_MIN_INTERVAL: Duration = Duration::from_hours(24);
/// How long a leaf is kept for upload. The upload queue is short and gives up on
/// an artifact within the hour, so a day outlasts any upload that still wants
/// one; a leaf already gone is left out of the upload, and logged.
const LEAF_RETENTION: Duration = Duration::from_hours(24);

/// Start cache reclamation for this process. `daemon` = a long-running mode that
/// never exits (sweep must recur); otherwise a one-shot CLI that sweeps once at
/// startup, racing the real work.
pub fn start(daemon: bool) {
    let interval = if daemon {
        DAEMON_MIN_INTERVAL
    } else {
        CLI_MIN_INTERVAL
    };
    let budgets = vec![budget(interval), leaves_budget(interval)];
    // fletch's blob cache: sharded, a blob and its sidecar evicted together,
    // flat leftovers of an older layout reclaimed, `FLETCH_CACHE_*` overrides.
    let refs = vec![fletch::cache_sweep::refs_budget()];
    if daemon {
        cache_sweep::spawn_periodic(budgets, DAEMON_SWEEP_INTERVAL);
        fletch::cache_sweep::spawn_periodic(refs, DAEMON_SWEEP_INTERVAL);
    } else {
        cache_sweep::spawn(budgets);
        fletch::cache_sweep::spawn(refs);
    }
}

/// The leaves cleave writes out for the uploader. They are a handoff, not a
/// cache, so age alone says when one is done with; with no ceiling to choose
/// among them, the sweep need not list the millions a busy server writes.
fn leaves_budget(interval: Duration) -> Budget {
    Budget {
        label: "leaves",
        roots: crate::upload::leaves_dir()
            .map(|path| Root { path, depth: 1 })
            .into_iter()
            .collect(),
        max_age: LEAF_RETENTION,
        max_bytes: u64::MAX,
        max_entries: usize::MAX,
        interval,
    }
}

/// The caches scan owns, under one budget.
fn budget(interval: Duration) -> Budget {
    // scan's own caches: the analysis snapshot store
    // (`analysis/<version>/<key>.zst`, depth 2), the lookup verdict index
    // (`lookup/<version>/<sha>.json` and its `<key>.purl` aliases, also depth
    // 2) and the LLM verdict cache (`interpret/<hash>.json`, depth 1), sharing
    // one ceiling.
    let mut scan_roots = Vec::new();
    if let Some(path) = crate::analysis_cache::cache_base() {
        scan_roots.push(Root { path, depth: 2 });
    }
    if let Some(path) = crate::lookup::index_base() {
        scan_roots.push(Root { path, depth: 2 });
    }
    if let Some(path) = crate::interpret::cache_base() {
        scan_roots.push(Root { path, depth: 1 });
    }
    Budget {
        label: "scan",
        roots: scan_roots,
        max_age: Duration::from_hours(30 * 24),
        max_bytes: 2 * 1024 * 1024 * 1024,
        // 8 KB an entry at the byte ceiling, about what a server's take up on
        // disk: far fewer would hold it to a fraction of its bytes.
        max_entries: 1 << 18,
        interval,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn leaves_are_swept_from_where_the_uploader_keeps_them() {
        let budget = leaves_budget(CLI_MIN_INTERVAL);
        let roots: Vec<_> = budget.roots.iter().map(|r| r.path.clone()).collect();
        assert_eq!(roots, [crate::cache_dir().unwrap().join("leaves")]);
        assert_eq!(budget.max_age, Duration::from_hours(24));
    }
}
