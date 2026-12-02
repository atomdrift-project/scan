//! Where scan keeps its [`burton`] bundle, and the process-wide state around it.
//!
//! The decision rule itself lives in `burton`. This module owns only the parts
//! that are scan's: where the bundle is installed, the handle decoupled
//! subsystems consult, the end-of-scan tally, and a small memo for the lookup
//! routes.
//!
//! Filters live as `<kind>-<tier>.adbl` files, with a `bloom.toml` manifest, in
//! `<data_dir>/atomdrift/scan/bloom`, which the updater fills. Never the
//! working directory: a `bloom/` there could bless the very files being
//! scanned.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, PoisonError, RwLock};
use std::time::Duration;

pub use burton::{Artifact, Decision};

/// How long a registry release stays too new for a known-good vouch by PURL:
/// inside the window since it was published it is analyzed on its own merits,
/// whatever the filters say; past it the vouch stands.
///
/// It covers the hour right after a release, where a compromise is freshest
/// and the filters are most likely to be wrong about it, and no more: a
/// longer wait re-analyzed every release of the last week. A local file has
/// no such window: a vouch by SHA-256 is for its bytes, whenever they were
/// written, and a window re-analyzed every tree just copied or unpacked.
pub const KNOWN_GOOD_FRESH: Duration = Duration::from_hours(1);

/// The PURL canonicalization scan's keys are in.
///
/// Recorded in every bundle scan publishes and required of every bundle it
/// opens. If this and [`purl_key`] ever drift apart from the producer's, the
/// bundle stops opening — which is the point. A silent total miss is worse.
pub const KEY_SCHEME: &str = "fletch/purl-identity/v1";

/// The lookup key for a PURL, or `None` when the string cannot normalize.
///
/// The single place scan turns a PURL into a bloom key. A string that will not
/// normalize contributes no key at build time, so probing with one could only
/// ever produce a false positive.
#[must_use]
pub fn purl_key(purl: &str) -> Option<String> {
    fletch::purl::identity(purl)
}

/// Process-wide handle to the loaded bundle, published at startup by the
/// binary so decoupled subsystems (the dependency-fetch age gate and reporter,
/// the server's lookup routes) consult the same verdicts.
static GLOBAL: RwLock<Option<Arc<Lookup>>> = RwLock::new(None);

/// Publish the loaded bundle process-wide, replacing any published before.
pub fn set_global(lookup: Arc<Lookup>) {
    *GLOBAL.write().unwrap_or_else(PoisonError::into_inner) = Some(lookup);
}

/// The process-wide bundle, if bloom was enabled this run.
#[must_use]
pub fn global() -> Option<Arc<Lookup>> {
    GLOBAL
        .read()
        .unwrap_or_else(PoisonError::into_inner)
        .clone()
}

/// Scan's view of a [`burton::Lookup`]: the bundle, plus the optional NSRL
/// digest filter that may vouch for a file the bundle does not know.
#[derive(Debug)]
pub struct Lookup {
    inner: burton::Lookup,
    nsrl: Option<burton::Lookup>,
}

impl Default for Lookup {
    fn default() -> Self {
        Self::wrap(burton::Lookup::empty())
    }
}

impl Lookup {
    fn wrap(inner: burton::Lookup) -> Self {
        Self { inner, nsrl: None }
    }

    /// Open the installed bundle, or carry on without one.
    ///
    /// A bundle that will not open in full is not partly used: `burton` refuses
    /// it, and scan runs with no fast path, which is always the safe answer.
    /// That is worth a warning rather than a debug line — it means every file
    /// is about to be analyzed that need not have been.
    #[must_use]
    pub fn load() -> Self {
        let primary = match install_dir() {
            Ok(dir) => dir,
            Err(error) => {
                tracing::warn!(
                    error = format!("{error:#}"),
                    "no bloom filters: every file will be analyzed"
                );
                return Self::default();
            }
        };
        let mut lookup = Self::load_from(&primary);
        match crate::nsrl_repo::install_dir() {
            Ok(nsrl) => lookup.attach_nsrl(&nsrl),
            Err(error) => tracing::warn!(error = format!("{error:#}"), "no NSRL filter"),
        }
        lookup
    }

    fn attach_nsrl(&mut self, nsrl: &Path) {
        // NSRL may bless only while our own SHA-256 revocation slot is loaded.
        // Losing the daily bundle must never leave a standalone stale allowlist.
        // An open bundle always has that slot: burton refuses one without it.
        if !self.inner.is_active() || !nsrl.join(burton::MANIFEST_FILE).is_file() {
            return;
        }
        match crate::nsrl_repo::open(nsrl) {
            Ok(lookup) => self.nsrl = Some(lookup),
            Err(error) => tracing::warn!(%error, "NSRL bundle unusable; scanning without NSRL"),
        }
    }

    /// Open a bundle from a specific directory.
    #[must_use]
    pub(crate) fn load_from(dir: &Path) -> Self {
        use burton::{ManifestError, OpenError};
        use std::io::ErrorKind::NotFound;
        let mut opened = burton::Lookup::open(dir, KEY_SCHEME);
        // A file that isn't there — the manifest or a filter — may be an
        // update between its swap's two renames: let it finish and look again
        // rather than run without filters.
        let missing = |e: &OpenError| {
            matches!(e,
                OpenError::Io { source, .. } | OpenError::Manifest(ManifestError::Io { source, .. })
                    if source.kind() == NotFound)
        };
        if opened.as_ref().is_err_and(missing) && crate::bundle::settle(dir) {
            opened = burton::Lookup::open(dir, KEY_SCHEME);
        }
        match opened {
            Ok(inner) => {
                tracing::debug!(
                    dir = %dir.display(),
                    keys = inner.key_count(),
                    "opened bloom bundle"
                );
                Self::wrap(inner)
            }
            Err(OpenError::Manifest(ManifestError::Io { source, .. }))
                if source.kind() == NotFound =>
            {
                tracing::debug!(dir = %dir.display(), "no bloom bundle installed");
                Self::default()
            }
            Err(e) => {
                tracing::warn!(
                    dir = %dir.display(),
                    error = %e,
                    "bloom bundle unusable; scanning everything"
                );
                Self::default()
            }
        }
    }

    /// The verdict for one artifact. Supply every key you have: a blessing
    /// needs all of them to agree.
    pub(crate) fn decide(&self, artifact: &Artifact<'_>) -> Decision {
        let primary = self.inner.decide(artifact);
        // Every adverse decision, including an outside claim or a conflict,
        // wins outright over NSRL. Existing primary blessings also stand.
        if primary == Decision::Unknown
            && self
                .nsrl
                .as_ref()
                .is_some_and(|nsrl| nsrl.may_skip(artifact))
        {
            Decision::Skip
        } else {
            primary
        }
    }

    /// Whether this artifact may be skipped.
    #[must_use]
    pub(crate) fn may_skip(&self, artifact: &Artifact<'_>) -> bool {
        self.decide(artifact).may_skip()
    }

    /// The verdict for a raw PURL, canonicalized on the way in.
    ///
    /// A string that will not normalize is [`Decision::Unknown`].
    pub(crate) fn decide_purl(&self, purl: &str) -> Decision {
        purl_key(purl).map_or(Decision::Unknown, |key| {
            self.inner.decide(&Artifact::purl(&key))
        })
    }

    /// The verdict for an artifact digest.
    pub(crate) fn decide_sha256(&self, digest: &[u8; 32]) -> Decision {
        self.decide(&Artifact::sha256(digest))
    }

    /// The verdict for an artifact named by a digest, a PURL, or both.
    ///
    /// Naming both is the strongest form of the question and the one that
    /// resists a ground digest: `burton` blesses only when every key given is
    /// blessed. A PURL that will not canonicalize contributes no key, exactly
    /// as it contributed none at build time.
    pub fn decide_any(&self, purl: Option<&str>, digest: Option<&[u8; 32]>) -> Decision {
        let key = purl.and_then(purl_key);
        match (key.as_deref(), digest) {
            // NSRL vouches for digests only, so beside a digest it blesses the
            // PURL must be vouched for by the primary bundle on its own.
            (Some(key), Some(digest)) => {
                match self.inner.decide(&Artifact::purl(key).and_sha256(digest)) {
                    Decision::Unknown
                        if self.inner.may_skip(&Artifact::purl(key))
                            && self.decide_sha256(digest).may_skip() =>
                    {
                        Decision::Skip
                    }
                    primary => primary,
                }
            }
            (Some(key), None) => self.decide(&Artifact::purl(key)),
            (None, Some(digest)) => self.decide_sha256(digest),
            (None, None) => self.decide(&Artifact::default()),
        }
    }

    /// True when a bundle is loaded.
    #[must_use]
    pub fn is_active(&self) -> bool {
        self.inner.is_active()
    }

    /// Total keys across every loaded filter. Summed into the `ps` banner's
    /// rule tally.
    #[must_use]
    pub(crate) fn rule_count(&self) -> u64 {
        self.inner.key_count() + self.nsrl.as_ref().map_or(0, burton::Lookup::key_count)
    }
}

/// Warn, once a process, that a bloom filter could not be read when it was
/// consulted: nothing it covers is skipped until the bundle is fixed. Called
/// from the gate with every decision, so every entry point (file, package,
/// process) is covered.
pub(crate) fn record(decision: Decision) {
    static WARNED: AtomicBool = AtomicBool::new(false);
    if decision == Decision::Unavailable && !WARNED.swap(true, Ordering::Relaxed) {
        tracing::warn!(
            "a bloom filter could not be read; nothing it covers is skipped until the bundle is fixed"
        );
    }
}

/// What an artifact met on its way to being analyzed or not.
///
/// Counted once per decision, process-wide, and logged once a scan by
/// [`log_gates`]: the answer to "which filter fired, and how often". A file
/// the operator named is not counted, because nothing gates it; nor is an
/// archive member, because no filter is consulted for one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Gate {
    /// A walked file skipped on its SHA-256 vouch.
    FileKnownGood,
    /// A walked file nothing vouches for.
    FileUnvouched,
    /// A release not fetched: older than the dependency age limit.
    ReleaseAgedOut,
    /// A release not fetched: its registry withdrew it.
    ReleaseRemoved,
    /// A release not fetched: vouched for by PURL.
    ReleaseKnownGood,
    /// A release kept for fetching: unvouched, or published inside
    /// [`KNOWN_GOOD_FRESH`].
    ReleaseKept,
    /// A fetched payload skipped on its SHA-256 vouch.
    PayloadKnownGood,
    /// A fetched payload answered from the analysis cache.
    PayloadCached,
    /// A fetched payload analyzed.
    PayloadAnalyzed,
}

static GATES: [AtomicU32; 9] = [const { AtomicU32::new(0) }; 9];

/// Count one artifact at `gate`.
pub(crate) fn met(gate: Gate) {
    GATES[gate as usize].fetch_add(1, Ordering::Relaxed);
}

/// How many artifacts have met `gate` in this process.
pub(crate) fn met_count(gate: Gate) -> u32 {
    GATES[gate as usize].load(Ordering::Relaxed)
}

/// Log the [`Gate`] tally. Cumulative, so once a scan.
pub(crate) fn log_gates() {
    tracing::info!(
        files_known_good = met_count(Gate::FileKnownGood),
        files_unvouched = met_count(Gate::FileUnvouched),
        releases_aged_out = met_count(Gate::ReleaseAgedOut),
        releases_removed = met_count(Gate::ReleaseRemoved),
        releases_known_good = met_count(Gate::ReleaseKnownGood),
        releases_kept = met_count(Gate::ReleaseKept),
        payloads_known_good = met_count(Gate::PayloadKnownGood),
        payloads_cached = met_count(Gate::PayloadCached),
        payloads_analyzed = met_count(Gate::PayloadAnalyzed),
        "what each artifact met on its way to analysis"
    );
}

/// The installed manifest — its `built` date, schema, and per-filter key
/// counts — read from the directory filters resolve from. `None` when no
/// bundle is installed. Used by `scan version`.
#[must_use]
pub fn installed_manifest() -> Option<burton::Manifest> {
    burton::read_manifest(&install_dir().ok()?)
        .inspect_err(|error| tracing::warn!(%error, "bloom manifest unreadable"))
        .ok()
        .flatten()
}

/// Where filters are read from: the data path the updater fills.
///
/// # Errors
/// When there is no override and no data directory; see [`crate::data_dir`].
pub fn install_dir() -> anyhow::Result<PathBuf> {
    Ok(crate::data_dir()?.join("bloom"))
}

/// Hooks for embedders' tests, behind the `test-support` feature.
#[cfg(feature = "test-support")]
pub mod test_support {
    use super::Lookup;
    use std::path::Path;

    /// Open a bundle from `dir` rather than [`super::install_dir`], so a test
    /// can query a fixture bundle without touching the installed one.
    #[must_use]
    pub fn load_from(dir: &Path) -> Lookup {
        Lookup::load_from(dir)
    }
}

#[cfg(test)]
impl Lookup {
    /// A lookup whose own bundle vouches for the digests in `good` and whose
    /// NSRL bundle vouches for those in `nsrl`, with the directories that
    /// hold them: for tests elsewhere in the crate.
    pub(crate) fn vouching_for(
        good: &[[u8; 32]],
        nsrl: &[[u8; 32]],
    ) -> (Self, [tempfile::TempDir; 2]) {
        let dirs = [(); 2].map(|()| tempfile::tempdir().expect("tempdir"));
        let rows: Vec<_> = good
            .iter()
            .map(|digest| (burton::Tier::Good, tests::rec(None, Some(*digest))))
            .collect();
        tests::publish(dirs[0].path(), &rows);
        tests::publish_nsrl(dirs[1].path(), nsrl);
        let mut lookup = Self::load_from(dirs[0].path());
        lookup.attach_nsrl(dirs[1].path());
        (lookup, dirs)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use burton::{KeySets, Record, Tier};

    fn digest(tag: u8) -> [u8; 32] {
        let mut d = [0u8; 32];
        d[0] = tag;
        d
    }

    pub(super) fn publish(dir: &Path, rows: &[(Tier, Record)]) {
        let mut sets = KeySets::new();
        for (tier, r) in rows {
            sets.insert(*tier, r.clone());
        }
        burton::write_bundle(dir, &sets.into_filters(1e-9), "2026-08-31", KEY_SCHEME)
            .expect("write bundle");
    }

    pub(super) fn rec(purl: Option<&str>, sha: Option<[u8; 32]>) -> Record {
        Record {
            purl: purl.and_then(purl_key),
            sha256: sha,
        }
    }

    /// An NSRL-shaped bundle: every slot present, only `sha256-good` keyed,
    /// and every file content-addressed, as Pulsar publishes it.
    pub(super) fn publish_nsrl(dir: &Path, digests: &[[u8; 32]]) {
        let mut sets = KeySets::new();
        for digest in digests {
            sets.insert(Tier::Good, rec(None, Some(*digest)));
        }
        let mut manifest = burton::write_bundle(
            dir,
            &sets.into_filters(1e-9),
            "2026-09-01",
            crate::nsrl_repo::KEY_SCHEME,
        )
        .unwrap();
        for (stem, entry) in &mut manifest.filter {
            let name = format!("{stem}-{}.adbl", entry.sha256);
            std::fs::rename(dir.join(&entry.file), dir.join(&name)).unwrap();
            entry.file = name;
        }
        std::fs::write(
            dir.join(burton::MANIFEST_FILE),
            toml::to_string(&manifest).unwrap(),
        )
        .unwrap();
    }

    #[test]
    fn nsrl_blesses_digests_but_every_adverse_tier_wins() {
        let primary = tempfile::tempdir().unwrap();
        let nsrl = tempfile::tempdir().unwrap();
        publish(
            primary.path(),
            &[
                (Tier::Bad, rec(None, Some(digest(2)))),
                (Tier::SightedHostile, rec(None, Some(digest(3)))),
                (Tier::SightedSuspicious, rec(None, Some(digest(4)))),
                (Tier::Good, rec(Some("pkg:npm/ok@1"), None)),
                (Tier::Bad, rec(Some("pkg:npm/bad@1"), None)),
            ],
        );
        publish_nsrl(nsrl.path(), &[digest(1), digest(2), digest(3), digest(4)]);
        let mut lookup = Lookup::load_from(primary.path());
        lookup.attach_nsrl(nsrl.path());
        assert_eq!(lookup.decide_sha256(&digest(1)), Decision::Skip);
        assert!(lookup.may_skip(&Artifact::sha256(&digest(1))));
        assert_eq!(lookup.decide_sha256(&digest(2)), Decision::KnownBad);
        assert_eq!(lookup.decide_sha256(&digest(3)), Decision::SightedHostile);
        assert_eq!(
            lookup.decide_sha256(&digest(4)),
            Decision::SightedSuspicious
        );
        assert_eq!(
            lookup.decide_any(Some("pkg:npm/ok@1"), Some(&digest(1))),
            Decision::Skip
        );
        assert_eq!(
            lookup.decide_any(Some("pkg:npm/unknown@1"), Some(&digest(1))),
            Decision::Unknown
        );
        assert_eq!(
            lookup.decide_any(Some("pkg:npm/bad@1"), Some(&digest(1))),
            Decision::KnownBad
        );
        assert_eq!(lookup.decide_purl("pkg:npm/unknown@1"), Decision::Unknown);
        assert_eq!(lookup.rule_count(), 9);
    }

    #[test]
    fn nsrl_cannot_bless_without_the_primary_revocation_slot() {
        let primary = tempfile::tempdir().unwrap();
        let nsrl = tempfile::tempdir().unwrap();
        publish_nsrl(nsrl.path(), &[digest(1)]);
        let mut lookup = Lookup::load_from(primary.path());
        lookup.attach_nsrl(nsrl.path());
        assert_eq!(lookup.decide_sha256(&digest(1)), Decision::Unknown);
        publish(primary.path(), &[]);
        std::fs::remove_file(primary.path().join("sha256-bad.adbl")).unwrap();
        let mut lookup = Lookup::load_from(primary.path());
        lookup.attach_nsrl(nsrl.path());
        assert_eq!(lookup.decide_sha256(&digest(1)), Decision::Unknown);
    }

    #[test]
    fn no_bundle_means_scan_everything() {
        let tmp = tempfile::tempdir().unwrap();
        let lk = Lookup::load_from(tmp.path());
        assert!(!lk.is_active());
        assert_eq!(lk.rule_count(), 0);
        assert_eq!(lk.decide_sha256(&digest(1)), Decision::Unknown);
        assert_eq!(lk.decide_purl("pkg:npm/left-pad@1.3.0"), Decision::Unknown);
        // Nor does a lookup that never loaded anything.
        let none = Lookup::default();
        assert_eq!(
            none.decide_purl("pkg:npm/left-pad@1.3.0"),
            Decision::Unknown
        );
        assert_eq!(none.decide_sha256(&[7u8; 32]), Decision::Unknown);
    }

    #[test]
    fn purls_are_canonicalized_on_the_way_in() {
        let tmp = tempfile::tempdir().unwrap();
        publish(
            tmp.path(),
            &[
                (Tier::Good, rec(Some("pkg:npm/left-pad@1.3.0"), None)),
                (Tier::Bad, rec(Some("pkg:npm/evil@6.6.6"), None)),
            ],
        );
        let lk = Lookup::load_from(tmp.path());

        assert_eq!(lk.decide_purl("pkg:npm/left-pad@1.3.0"), Decision::Skip);
        // Artifact-selection qualifiers are dropped by the identity form, so an
        // SBOM-stamped spelling collides with the bare coordinate.
        assert_eq!(
            lk.decide_purl("pkg:npm/left-pad@1.3.0?file_name=left-pad-1.3.0.tgz"),
            Decision::Skip
        );
        assert_eq!(lk.decide_purl("pkg:npm/evil@6.6.6"), Decision::KnownBad);
        // A string that cannot normalize is never probed.
        assert_eq!(lk.decide_purl("not a purl"), Decision::Unknown);
    }

    #[test]
    fn a_bundle_from_another_key_scheme_is_not_opened() {
        let tmp = tempfile::tempdir().unwrap();
        let mut sets = KeySets::new();
        sets.insert(Tier::Good, rec(None, Some(digest(2))));
        burton::write_bundle(
            tmp.path(),
            &sets.into_filters(1e-9),
            "2026-08-31",
            "someone-elses-scheme/v1",
        )
        .unwrap();

        let lk = Lookup::load_from(tmp.path());
        assert!(!lk.is_active(), "a mismatched bundle must not be used");
        assert_eq!(lk.decide_sha256(&digest(2)), Decision::Unknown);
    }

    #[test]
    fn both_keys_must_agree_before_anything_is_skipped() {
        let tmp = tempfile::tempdir().unwrap();
        publish(
            tmp.path(),
            &[
                (
                    Tier::Good,
                    rec(Some("pkg:npm/left-pad@1.3.0"), Some(digest(3))),
                ),
                (Tier::Bad, rec(None, Some(digest(4)))),
            ],
        );
        let lk = Lookup::load_from(tmp.path());

        assert_eq!(
            lk.decide_any(Some("pkg:npm/left-pad@1.3.0"), Some(&digest(3))),
            Decision::Skip
        );
        // A blessed digest under a coordinate nobody blessed: the grinding case.
        assert_eq!(
            lk.decide_any(Some("pkg:npm/attacker@1.0.0"), Some(&digest(3))),
            Decision::Unknown
        );
        // Keys that disagree outright.
        assert_eq!(
            lk.decide_any(Some("pkg:npm/left-pad@1.3.0"), Some(&digest(4))),
            Decision::Conflicted
        );
    }

    #[test]
    fn filters_answer_skip_known_bad_and_unknown() {
        let tmp = tempfile::tempdir().expect("tempdir");
        publish(
            tmp.path(),
            &[
                (Tier::Good, rec(Some("pkg:npm/good@1"), Some(digest(1)))),
                (Tier::Bad, rec(Some("pkg:npm/evil@1"), Some(digest(2)))),
            ],
        );

        let lk = Lookup::load_from(tmp.path());
        assert_eq!(lk.decide_purl("pkg:npm/good@1"), Decision::Skip);
        assert_eq!(lk.decide_purl("pkg:npm/evil@1"), Decision::KnownBad);
        assert_eq!(lk.decide_sha256(&digest(1)), Decision::Skip);
        assert_eq!(lk.decide_sha256(&digest(0xab)), Decision::Unknown);
    }
}
