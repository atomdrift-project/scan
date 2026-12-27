//! Fetching one artifact, and what its registry says about it: lookups,
//! the lookup memo, and the registry record grafted beside a package.

use std::collections::{HashMap, HashSet};
use std::sync::{Mutex, OnceLock, PoisonError, RwLock};

use cleave::{AnalysisOptions, AnalysisReport};
use fletch::fetch::{
    BlobCache, CandidateSource, Coverage, Fetch, FetchError, FetchRecord, Fetched, HttpFetch,
    Outcome, RecordedSource, Request, fetch_ref,
};
use fletch::{RefKind, RefLocator, Reference, Registry};

use crate::output::fg;

use super::age_gate::Lookup;
use super::imports::is_package_import;
use super::merge::{Graft, apply_package_composites, merge_registry, payload_name, sub_findings};
use super::render::{
    delivered_bytes, failure_detail, fetch_rows, fetch_target, gone_status, label, live,
};
use super::urls::{AsClient, BROWSER_USER_AGENT};
use super::{
    MAX_ARTIFACT_BYTES, Resources, SECS_PER_DAY, artifact_client, locator, shared_resources,
};

/// The artifact could not be retrieved: the registry refused it, the locator
/// resolved to no URL, the transport failed, or the budget ran out. The typed
/// outcome distinguishes package refusals from retryable infrastructure faults.
///
/// A distinct type rather than a message, because the difference between "this
/// artifact is not available" and "this server is broken" decides an HTTP
/// status, and a status decides what every caller upstream does next. A load
/// balancer reads a 5xx as a sick server: it opens that server's circuit
/// breaker and moves the request to the next one — so a package nobody can
/// download, misreported as a 5xx, ejects healthy servers from the pool and
/// reaches the client as an outage rather than a download failure. A
/// substring of a `Debug`-formatted outcome can be reworded by accident; the
/// type cannot.
#[derive(Debug)]
pub struct Unretrievable {
    /// What was asked for: the resolved URL, or the locator when there was
    /// none to resolve.
    pub target: String,
    /// How the fetch ended. Carried so a caller can tell a refusal apart from
    /// a budget stop without re-parsing the message.
    pub outcome: Outcome,
}

impl Unretrievable {
    /// Whether the artifact is gone: its source answered that there is no
    /// such release, or there is nothing to fetch it from. Only then is the
    /// registry's record all there is to scan.
    pub(crate) fn gone(&self) -> bool {
        match &self.outcome {
            Outcome::Failed(FetchError::Status(status)) => gone_status(*status),
            Outcome::Unresolved(reason) => matches!(
                reason,
                fletch::fetch::Unresolved::NoRelease | fletch::fetch::Unresolved::Unsupported
            ),
            _ => false,
        }
    }

    /// Whether a healthier server may retrieve this artifact. Infrastructure
    /// failures and local budget stops say nothing about the package.
    pub(crate) fn infrastructure_failure(&self) -> bool {
        match &self.outcome {
            Outcome::Failed(error) => fetch_infrastructure_failure(error),
            Outcome::BudgetExceeded => true,
            _ => false,
        }
    }
}

fn fetch_infrastructure_failure(error: &FetchError) -> bool {
    matches!(
        error,
        FetchError::Transport(_)
            | FetchError::Timeout
            | FetchError::Internal(_)
            | FetchError::Status(408 | 429 | 500..=599)
    )
}

// Registry resolution can turn a failed metadata request into NoRelease.
// Keep its typed failure scoped to this fetch, without changing Fletch's
// optional metadata API or mistaking a DNS outage for a missing package.
struct FetchAttempt<'a> {
    net: &'a dyn Fetch,
    failure: Mutex<Option<FetchError>>,
}

impl Fetch for FetchAttempt<'_> {
    fn send(&self, request: &Request<'_>) -> Result<Fetched, FetchError> {
        let result = self.net.send(request);
        if let Err(error) = &result
            && fetch_infrastructure_failure(error)
        {
            *self.failure.lock().unwrap_or_else(PoisonError::into_inner) = Some(error.clone());
        }
        result
    }

    fn allows_oci(&self) -> bool {
        self.net.allows_oci()
    }

    fn has_github_token(&self) -> bool {
        self.net.has_github_token()
    }
}

pub(super) fn fetch_one_record(
    reference: &Reference,
    net: &dyn Fetch,
    cache: &BlobCache,
) -> FetchRecord {
    let attempt = FetchAttempt {
        net,
        failure: Mutex::new(None),
    };
    let mut record = fetch_ref(reference, &attempt, cache);
    if matches!(record.outcome, Outcome::Unresolved(_))
        && let Some(error) = attempt
            .failure
            .into_inner()
            .unwrap_or_else(PoisonError::into_inner)
    {
        record.outcome = Outcome::Failed(error);
    }
    record
}

impl std::fmt::Display for Unretrievable {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let why = match &self.outcome {
            // A refusal's reason is the only clue to what to change.
            Outcome::Failed(error @ FetchError::Refused(_)) => error.to_string(),
            Outcome::Failed(error) if fetch_infrastructure_failure(error) => error.to_string(),
            Outcome::Failed(error) => failure_detail(error),
            Outcome::Unresolved(reason) => format!("unresolved ({reason:?})"),
            Outcome::BudgetExceeded => "fetch budget exhausted".to_string(),
            other => format!("{other:?}"),
        };
        write!(f, "fetch retrieved nothing for {}: {why}", self.target)
    }
}

impl std::error::Error for Unretrievable {}

/// Fetch a single external reference — a `pkg:` PURL or a URL — and return its
/// bytes, a filename for cleave's type detection, and the fetch record. Powers
/// the `pkg`/`url` subcommands: one artifact, pulled and handed to the scanner.
/// On a terminal (`progress`), logs the live/cache outcome and resolved URL,
/// matching `--follow`. Errors if the client/cache is unavailable
/// ([`anyhow::Error`]) or nothing was retrieved ([`Unretrievable`]).
pub fn fetch_one(
    locator: RefLocator,
    progress: bool,
) -> anyhow::Result<(Vec<u8>, String, FetchRecord)> {
    let res = shared_resources().map_err(|why| anyhow::anyhow!("fetch unavailable: {why}"))?;
    let net =
        artifact_client(&res.cache).map_err(|why| anyhow::anyhow!("fetch unavailable: {why}"))?;
    fetch_through(net, &res.cache, locator, progress)
}

/// Fetch an artifact and read its cached body as a stream using the public-only
/// transport. The callback receives its resolved filename and provenance.
/// # Errors
/// When the artifact cannot be fetched, the cached body is invalid, or the
/// callback fails.
pub fn fetch_with<T>(
    locator: RefLocator,
    read: impl FnOnce(&str, &FetchRecord, &mut dyn std::io::Read) -> std::io::Result<T>,
) -> anyhow::Result<T> {
    let res = shared_resources().map_err(|why| anyhow::anyhow!("fetch unavailable: {why}"))?;
    let net =
        artifact_client(&res.cache).map_err(|why| anyhow::anyhow!("fetch unavailable: {why}"))?;
    let record = retrieve(net, &res.cache, locator, false)?;
    let name = payload_name(&record);
    let mut error = None;
    res.cache
        .load_with(&record.locator, |body| {
            read(&name, &record, body).map_err(|err| {
                let why = std::io::Error::new(err.kind(), err.to_string());
                error = Some(err);
                why
            })
        })
        .ok_or_else(|| {
            error.map_or_else(
                || {
                    anyhow::anyhow!(
                        "fetched content for {} missing or invalid in cache",
                        record.locator
                    )
                },
                anyhow::Error::from,
            )
        })
}

/// [`fetch_one`] for a locator the operator typed: the host it names may be at
/// an internal address, as a self-hosted registry is, since asking for it by
/// name is the permission. Every other host is held to public addresses,
/// including those the named one redirects to (see [`HttpFetch::trusting`]).
///
/// Never for a locator out of a scanned file, a server request or a registry
/// response, whose author is not the operator.
pub fn fetch_named(
    locator: RefLocator,
    progress: bool,
) -> anyhow::Result<(Vec<u8>, String, FetchRecord)> {
    let Some(host) = named_host(&locator) else {
        return fetch_one(locator, progress);
    };
    let res = shared_resources().map_err(|why| anyhow::anyhow!("fetch unavailable: {why}"))?;
    // Unlike the shared clients it does not remember a host that never
    // answered: a VPN that was down a minute ago must not fail the next run.
    let net = HttpFetch::trusting(&host)
        .map_err(|why| anyhow::anyhow!("fetch unavailable: {why}"))?
        .with_max_bytes(MAX_ARTIFACT_BYTES);
    tracing::debug!(host, "fetching from the host the operator named");
    fetch_through(&net, &res.cache, locator, progress)
}

/// The host a locator names outright: a URL's own, or the one in the PURL
/// qualifier its bytes are fetched from. `None` for a PURL that leaves the
/// registry to its type.
pub(super) fn named_host(locator: &RefLocator) -> Option<String> {
    let parse = |url: &str| Some(reqwest::Url::parse(url).ok()?.host_str()?.to_owned());
    match locator {
        RefLocator::Url(url) => parse(url),
        RefLocator::Purl(purl) => {
            let purl = fletch::purl::Purl::parse(purl).ok()?;
            let source = purl
                .qualifier("download_url")
                .or_else(|| purl.qualifier("repository_url"))?;
            // A container repository is written without a scheme.
            if source.contains("://") {
                parse(source)
            } else {
                parse(&format!("https://{source}"))
            }
        }
        _ => None,
    }
}

fn fetch_through(
    net: &HttpFetch,
    cache: &BlobCache,
    locator: RefLocator,
    progress: bool,
) -> anyhow::Result<(Vec<u8>, String, FetchRecord)> {
    let rec = retrieve(net, cache, locator, progress)?;
    let bytes = cache
        .load(&rec.locator)
        .ok_or_else(|| anyhow::anyhow!("fetched content for {} not in cache", rec.locator))?;
    let name = payload_name(&rec);
    Ok((bytes, name, rec))
}

fn retrieve(
    net: &HttpFetch,
    cache: &BlobCache,
    locator: RefLocator,
    progress: bool,
) -> anyhow::Result<FetchRecord> {
    let kind = match &locator {
        RefLocator::Purl(_) => RefKind::Dependency,
        RefLocator::Url(_) => RefKind::UrlFetch,
        RefLocator::Path(_) => RefKind::Local,
        _ => RefKind::Undefined,
    };
    let reference = Reference::new(locator, kind, "cli", "");
    let mut rec = fetch_one_record(&reference, net, cache);
    // A kit answers only the device it targets, so a URL that refuses the
    // scanner is asked once more as a browser would.
    if let RefLocator::Url(url) = &reference.locator
        && matches!(
            rec.outcome,
            Outcome::Failed(FetchError::Status(400..=428 | 430..=499))
        )
    {
        let browser = AsClient {
            net,
            agents: HashMap::from([(url.clone(), BROWSER_USER_AGENT)]),
            http_fallback: HashSet::new(),
            malware_blocked: Mutex::default(),
            referer: None,
        };
        rec = fetch_one_record(&reference, &browser, cache);
    }
    if progress {
        eprintln!(
            "\n  {}  {}",
            fg(live(), "\u{2b07}"),
            fg(label(), "fetching")
        );
        eprint!("{}", fetch_rows(&rec));
    }
    if !delivered_bytes(&rec) {
        return Err(Unretrievable {
            target: fetch_target(&rec).to_owned(),
            outcome: rec.outcome,
        }
        .into());
    }
    Ok(rec)
}

/// Every artifact the registry publishes for `purl`'s release, the one
/// [`fetch_one`] retrieves marked [`preferred`]. A caller that judges a whole
/// release fetches the others by their [`artifact_purl`], which selects that
/// exact file and carries its published checksum.
///
/// Asked through the same transport and blob cache as [`fetch_one`], so the
/// listing a fetch of the PURL just read is not requested again.
///
/// [`preferred`]: fletch::fetch::ArtifactCandidate::preferred
/// [`artifact_purl`]: fletch::fetch::ArtifactCandidate::artifact_purl
///
/// # Errors
/// When the client or cache is unavailable, or the registry lists nothing
/// for `purl`.
pub fn release_artifacts(purl: &str) -> anyhow::Result<fletch::fetch::ArtifactMatrix> {
    let res = shared_resources().map_err(|why| anyhow::anyhow!("fetch unavailable: {why}"))?;
    let matrix = fletch::fetch::resolve_artifacts(
        &RefLocator::Purl(purl.to_owned()),
        &*res.net,
        &res.cache,
    )?;
    Ok(matrix)
}

/// The package URL of the release before the one `purl` names, asked of its
/// registry; `None` when it is the first.
///
/// # Errors
/// When the registry cannot be read, or lists no versions fletch can read.
pub fn previous_version(purl: &str) -> anyhow::Result<Option<String>> {
    let res = shared_resources().map_err(|why| anyhow::anyhow!("fetch unavailable: {why}"))?;
    Ok(fletch::fetch::previous_version(
        purl, &*res.net, &res.cache,
    )?)
}

/// Serialize a registry record to its `*.registry.json` document — its synthetic
/// name and bytes — so the one-shot `pkg:`/`url` path can scan the registry
/// metadata directly when the artifact itself can't be fetched (e.g. the version
/// was unpublished). `None` if it can't be serialized.
#[must_use]
pub fn registry_document(reg: &Registry) -> Option<(String, Vec<u8>)> {
    Some((registry_doc_name(reg), serde_json::to_vec(reg).ok()?))
}

/// Look up normalized registry metadata plus the provider documents it came
/// from, with relative age stamped. Used by one-shot packages and memo-hit
/// dependency scans; fletch's blob cache prevents a network refetch.
#[must_use]
pub fn registry_with_sources(locator: &RefLocator) -> (Option<Registry>, Vec<RecordedSource>) {
    let res = match shared_resources() {
        Ok(res) => res,
        Err(why) => {
            tracing::warn!(error = why, "registry lookup skipped: fetch unavailable");
            return (None, Vec::new());
        }
    };
    let (record, sources) = fletch::registry::lookup_recorded(locator, &*res.net, &res.cache);
    let record = match record {
        Ok(reg) => Some(reg.with_age(crate::civil::now_secs())),
        // Logged as `lookup_registries` logs it: an unreachable registry is
        // worth a warning, any other miss is the package simply having none.
        Err(fletch::RegistryError::Unavailable(error)) => {
            tracing::warn!(locator = super::locator_str(locator), %error, "registry unavailable; no registry record");
            None
        }
        Err(error) => {
            tracing::debug!(locator = super::locator_str(locator), %error, "no registry record");
            None
        }
    };
    (record, sources)
}

/// One-shot `pkg:`/`url`: graft the root artifact's own registry metadata into
/// its finalized report as a child node of the root, then run the package pass.
///
/// The registry record is materialized as a `*.registry.json` node — detected as
/// the `registry` filetype, carrying `registry.*` facts — and merged under the
/// root, exactly as the `--follow` path grafts a dependency's registry beside the
/// dependency. So the registry metadata becomes a real layer of the analyzed
/// package: it is trait-matched, featurized, and trained on like any other file,
/// rather than living in a disconnected side report. With both halves now in one
/// tree, `apply_package_composites` correlates the artifact's behavior with the
/// registry's account of it. A no-op if the report has no root or the record
/// can't be analyzed.
pub fn graft_root_registry(report: &mut AnalysisReport, reg: &Registry) {
    let Some(root_sha) = report.files.first().map(|f| f.sha256.clone()) else {
        return;
    };
    let opts = AnalysisOptions::default();
    let Some(sub) = registry_node(reg, &opts) else {
        return;
    };
    // The artifact's own findings (before the registry node joins the tree) and
    // the registry node's findings — the two halves of the package pass.
    let artifact = sub_findings(report);
    let registry = sub_findings(&sub);
    let mut graft = Graft::new(report);
    merge_registry(report, &mut graft, &root_sha, sub);
    apply_package_composites(report, &root_sha, &artifact, &registry, &opts);
}

/// The registry's account of a package as display fields: version, age, author,
/// popularity, rating, license, and any deprecation notice.
///
/// One reader for both places a scan states them — the one-shot `pkg`/`url`
/// banner and the card of a locally collected sample — so the same package
/// reads the same way whichever way it was reached.
#[must_use]
pub fn registry_summary(reg: &Registry) -> Vec<String> {
    let mut parts: Vec<String> = Vec::new();
    if !reg.version.is_empty() {
        parts.push(format!("v{}", reg.version.trim_start_matches('v')));
    }
    if let Some(d) = reg.age_days {
        parts.push(format!("{d}d old"));
    }
    if let Some(a) = &reg.author {
        parts.push(format!("by {a}"));
    }
    if let Some(d) = reg.downloads_recent.or(reg.downloads_total) {
        parts.push(format!("{d} dl"));
    }
    if let Some(r) = reg.rating {
        parts.push(format!("\u{2605}{r:.1}"));
    }
    if let Some(l) = &reg.license {
        parts.push(l.clone());
    }
    if let Some(dep) = &reg.deprecated {
        parts.push(format!("\u{26a0} {dep}"));
    }
    // Registry text is publisher-controlled and lands on a terminal: an author
    // or deprecation notice carrying escapes must not rewrite the verdict.
    parts
        .into_iter()
        .map(|part| crate::output::tty_text(&part).into_owned())
        .collect()
}

/// Most registry requests of each kind (range resolution, record lookup) one
/// manifest may cost. Generous for real lockfiles — a large `Cargo.lock` is
/// ~700 coordinates, a monorepo `package-lock.json` a few thousand — and a hard
/// stop for a crafted one.
pub(super) const MAX_REGISTRY_LOOKUPS: usize = 5_000;

/// Process-wide memo of registry lookups, keyed by locator string. A package
/// named across many scanned files resolves once: the first lookup fills this,
/// and every later file reads the record straight from memory — no repeated disk
/// read, JSON parse, and ecosystem mapping. The *un-aged* record is stored (age
/// is relative to each scan's clock, so [`Registry::with_age`] is applied per
/// read); `None` is memoized too, so an unsupported ecosystem or an unresolved
/// package isn't re-attempted for every file that names it. Lives for the
/// process, fronting the on-disk blob cache, but each entry only for
/// [`REGISTRY_MEMO_TTL_SECS`].
pub(super) fn registry_memo() -> &'static RwLock<lru::LruCache<String, Memoized>> {
    static MEMO: OnceLock<RwLock<lru::LruCache<String, Memoized>>> = OnceLock::new();
    MEMO.get_or_init(|| RwLock::new(lru::LruCache::new(REGISTRY_MEMO_CAPACITY)))
}

/// One registry memo entry: the un-aged record (or the final "none"), and the
/// scan clock when it was looked up. `unavailable` marks a registry that could
/// not be reached or refused (a 403/429 rate limit): no record, held only for
/// [`UNAVAILABLE_MEMO_TTL_SECS`] so the registry is asked again soon.
#[derive(Clone)]
pub(super) struct Memoized {
    pub(super) at: u64,
    pub(super) record: Option<Registry>,
    pub(super) unavailable: bool,
}

impl Memoized {
    /// Whether this entry still stands in for a lookup at `now`.
    fn fresh(&self, now: u64) -> bool {
        let ttl = if self.unavailable {
            UNAVAILABLE_MEMO_TTL_SECS
        } else {
            REGISTRY_MEMO_TTL_SECS
        };
        now.saturating_sub(self.at) <= ttl
    }
}

/// How long an unavailable registry's miss is remembered. Without it every
/// file naming the dependency asks again, and a rate-limited registry is
/// asked for the same locator hundreds of times — each a log line and a round
/// trip. Short, because the answer may come back at any moment: it is a
/// pause, not a verdict.
pub(super) const UNAVAILABLE_MEMO_TTL_SECS: u64 = 5 * 60;

/// How long a memo entry stands in for the blob cache. The memo exists to
/// spare a burst of scans naming the same dependencies the disk read and the
/// JSON parse; held for the life of a server, it would also outlive
/// the registry TTL and keep serving a record whose version has since been
/// yanked or security-held. Past this the blob cache answers again, under its
/// own TTL.
pub(super) const REGISTRY_MEMO_TTL_SECS: u64 = 30 * 60;

/// Entries the registry memo keeps. Unbounded, one entry per distinct
/// dependency locator a long-lived process ever resolved would grow to
/// hundreds of MB of `Registry` records (a big packument's `release_times`
/// alone is 40-80 KB). Dependency sets cluster in time, so an LRU of a few
/// thousand serves the same hit rate; a miss falls through to fletch's blob
/// cache.
const REGISTRY_MEMO_CAPACITY: std::num::NonZeroUsize = match std::num::NonZeroUsize::new(4096) {
    Some(n) => n,
    None => std::num::NonZeroUsize::MIN,
};

/// Release-cadence window `Registry::with_age` looks back over: two days.
const RELEASE_CADENCE_WINDOW_SECS: u64 = 2 * SECS_PER_DAY;

/// Look up the registry record of each declared dependency and each imported
/// package (see [`is_package_import`]), returning one slot per input ref in
/// `selected` order. Any other ref, or one whose record can't be resolved,
/// yields `None`.
///
/// Fresh misses use one `fletch::registry::lookup_recorded`, so the normalized
/// record and provenance come from one lookup. The process memo deliberately
/// retains only the small record; a memo hit leaves the provider documents in fletch's blob
/// cache, read again only for a record that is kept (see [`Gated::sources`](super::age_gate::Gated::sources))
/// rather than pinned in a long-lived daemon's heap or re-read for every hit.
pub(super) fn lookup_registries(
    selected: &[Reference],
    res: &Resources,
    now: u64,
) -> Vec<Option<Lookup>> {
    let mut found: Vec<Option<Lookup>> = selected.iter().map(|_| None).collect();

    // Split the gated refs into memo hits — served from memory, no disk or
    // network — and misses that still need a lookup.
    let mut misses: Vec<usize> = Vec::new();
    {
        // `peek`, not `get`: a read lock cannot bump LRU order, and a memo
        // hit is cheap enough that recency-on-read is not worth a write lock.
        let memo = registry_memo()
            .read()
            .unwrap_or_else(PoisonError::into_inner);
        for (i, r) in selected.iter().enumerate() {
            if r.kind != RefKind::Dependency && !is_package_import(r) {
                continue;
            }
            match memo.peek(locator(r)).filter(|hit| hit.fresh(now)) {
                // Stored un-aged; stamp the age signals from this scan's clock.
                Some(hit) => {
                    found[i] = hit.record.clone().map(|record| Lookup {
                        record: record.with_age(now),
                        sources: None,
                    });
                }
                // Absent, or expired: the blob cache decides, under its TTL.
                None => misses.push(i),
            }
        }
    }

    // On the rayon pool, not fresh OS threads: nearly every lookup is a
    // blob-cache hit that parses JSON, i.e. CPU, and a thread spawned per lookup
    // per scanned root serializes on the address space's mmap lock.
    let fresh: Vec<(usize, Result<Lookup, fletch::RegistryError>)> = {
        use rayon::prelude::*;
        misses
            .par_iter()
            .map(|&i| {
                let (record, sources) =
                    fletch::registry::lookup_recorded(&selected[i].locator, &*res.net, &res.cache);
                let lookup = record.map(|record| Lookup {
                    record,
                    sources: Some(sources),
                });
                (i, lookup)
            })
            .collect()
    };

    let mut writes: Vec<(String, Memoized)> = Vec::with_capacity(fresh.len());
    let entry = |record: Option<Registry>, unavailable: bool| Memoized {
        at: now,
        record,
        unavailable,
    };
    for (i, lookup) in fresh {
        let key = locator(&selected[i]).to_owned();
        let Lookup { record, sources } = match lookup {
            Ok(lookup) => lookup,
            // A registry that could not be reached may answer soon, so the
            // miss is remembered only briefly; every other answer is final.
            Err(fletch::RegistryError::Unavailable(error)) => {
                tracing::warn!(
                    locator = %key,
                    %error,
                    retry_after_secs = UNAVAILABLE_MEMO_TTL_SECS,
                    "registry unavailable; holding the miss briefly"
                );
                writes.push((key, entry(None, true)));
                continue;
            }
            Err(error) => {
                tracing::debug!(locator = %key, %error, "no registry record");
                writes.push((key, entry(None, false)));
                continue;
            }
        };
        // Keep only the release times `with_age` can still count from any later
        // clock: a release older than the cadence window at memo time can never
        // fall inside it again. Bounds the one unbounded field a memoized record
        // carries.
        let mut memoized = record.clone();
        memoized
            .release_times
            .retain(|&t| now.saturating_sub(t) <= RELEASE_CADENCE_WINDOW_SECS);
        writes.push((key, entry(Some(memoized), false)));
        found[i] = Some(Lookup {
            record: record.with_age(now),
            sources,
        });
    }
    // One short critical section: nothing but the batch insert runs under the lock.
    {
        let mut memo = registry_memo()
            .write()
            .unwrap_or_else(PoisonError::into_inner);
        for (key, memoized) in writes {
            memo.put(key, memoized);
        }
    }
    found
}

/// Serialize a registry record to its `*.registry.json` document and analyze it
/// with cleave, so filefacts parses the `registry.*` facts and the trait engine
/// runs over them. The document is named by the package so detection routes it
/// to `FileType::Registry`. `None` if it can't be serialized or analyzed.
pub(super) fn registry_node(reg: &Registry, opts: &AnalysisOptions) -> Option<AnalysisReport> {
    let bytes = serde_json::to_vec(reg).ok()?;
    match cleave::analyze_bytes_owned(bytes, &registry_doc_name(reg), opts) {
        Ok(mut sub) => {
            sub.finalize();
            Some(sub)
        }
        Err(e) => {
            tracing::warn!(package = %reg.name, error = format!("{e:#}"), "registry metadata analysis failed");
            None
        }
    }
}

/// The synthetic filename for a registry document: `<name>@<version>.registry
/// .json`, with path-unsafe characters folded to `_` so a scoped or `vendor/pkg`
/// name can't escape into a directory. The `.registry.json` suffix is what
/// filefacts detects.
fn registry_doc_name(reg: &Registry) -> String {
    let stem = if reg.version.is_empty() {
        reg.name.clone()
    } else {
        format!("{}@{}", reg.name, reg.version)
    };
    let base: String = stem
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_' | '@') {
                c
            } else {
                '_'
            }
        })
        .collect();
    format!("{base}.registry.json")
}

/// A manifest peer range is a candidate, not evidence of an installed version.
pub(super) fn mark_peer_candidate(record: &mut FetchRecord, source: &str) {
    let source = if source == "package.json:peerDependencies" {
        CandidateSource::PeerDependency
    } else if source.starts_with("arch-pkginfo:") {
        CandidateSource::ArchRepository
    } else {
        return;
    };
    record.coverage.push(Coverage::Candidate { source });
}
