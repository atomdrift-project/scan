//! Scan-side orchestration of [`fletch`]: discover the external references in
//! an analysis report, fetch them, and graft each retrieved payload back into
//! the report as a uniform file node — so the ML verdict and every downstream
//! consumer (hopper, prism) treat a fetched payload exactly like any other
//! analyzed file.
//!
//! cleave stays a pure offline analyzer; fletch is a pure find/fetch mechanism.
//! This module is the only place the two meet. For every file (root and archive
//! member) it runs fletch's *facts-based* discovery over the references, values,
//! and symbols cleave retained per file (`FilefactsView`) — declared
//! dependencies, value-driven hunts like npm lifecycle hooks, and module-load
//! calls (`require`/`import`/`__import__`) recovered from the retained AST
//! symbols. For the root sample, where the raw bytes are on disk, it
//! additionally runs the *text-based* hunt (`curl|sh`, `npm install` in a
//! `RUN`). It then retrieves the lot through the SSRF-guarded client and
//! re-analyzes what came back with cleave.
//!
//! The remaining gap: an archive member that is itself a shell script or
//! Dockerfile gets declared/value/symbol-based references only, not the
//! text-based command-stream hunt — that needs the member's bytes, which a
//! prior analysis extracted and discarded. The facts-only import hunt above
//! already covers the module-load vector (a member's `require("undeclared")`)
//! without those bytes.
//!
//! The fetch *edges* (`source_sha256 → content_sha256`) are returned as
//! [`FetchRecord`]s rather than embedded in any file: a fetch is a per-event
//! observation, not an intrinsic property of either file's bytes, so it never
//! falsely dedups when content is exploded by hash in hopper. The caller injects
//! them at report level.
//!
//! Off by default. Enabled, it is an online step performed after the offline
//! analysis; failures degrade gracefully to "no fetches".

use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::sync::OnceLock;

use cleave::AnalysisReport;
use filefacts::FileType;
use fletch::fetch::{BlobCache, Coverage, Fetch, FetchRecord, HttpFetch, Outcome};
use fletch::{RefLocator, Reference, find};

mod age_gate;
mod browser_cache;
mod budget;
mod discover;
mod imports;
mod merge;
mod policy;
mod registry;
mod render;
mod session;
mod urls;

pub use self::budget::payloads_analyzed_total;
pub(crate) use self::budget::set_total_budget;
pub use self::merge::fetched_url;
pub use self::policy::{
    DEFAULT_FETCH_DEPTH, DEFAULT_MAX_DEP_AGE_DAYS, DEFAULT_MAX_FILE_FETCHES,
    DEFAULT_MAX_TOTAL_FETCHES, DEFAULT_MAX_TOTAL_SIZE, DEFAULT_MAX_URL_FETCHES,
    DEFAULT_PAGE_FETCH_DEPTH, DEFAULT_REFERENCE_TIMEOUT, DEFAULT_SERVICE_FETCH_DEPTH, FetchPolicy,
    WORKER_MAX_DEP_AGE_DAYS, default_service_follow_policy,
};
pub use self::registry::{
    Unretrievable, fetch_named, fetch_one, fetch_with, graft_root_registry, previous_version,
    registry_document, registry_summary, registry_with_sources, release_artifacts,
};
pub(crate) use self::render::{dependency_attention, settled};
pub use self::render::{fetch_target, report_registry};

use self::discover::collect_references_from_input;
use self::imports::attribute_undeclared_npm_imports;
use self::session::FetchSession;

/// fletch's blob cache. Everything that reads fetched bytes back opens it
/// here, so it can read whatever a fetch admitted.
///
/// # Errors
/// When there is no OS cache directory.
pub fn open_blob_cache() -> std::io::Result<BlobCache> {
    BlobCache::open()
}

/// A PURL's coordinate, split once the way every reader in this module needs
/// it: `pkg:<type>/<path>[@<version>]`, qualifiers and subpath dropped. The
/// version follows the last `@` that is not part of the path — a scope's `@` is
/// `%40`-encoded or opens a segment, so it never reads as one. A borrowed view;
/// canonicalization is fletch's job ([`fletch::purl::normalize`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Coordinate<'a> {
    /// `pkg:<type>/<path>`: the package, whatever its version.
    key: &'a str,
    /// The package type (`npm`, `golang`, …).
    typ: &'a str,
    /// The package path after the type, still percent-encoded.
    path: &'a str,
    version: Option<&'a str>,
}

impl<'a> Coordinate<'a> {
    fn of(purl: &'a str) -> Option<Self> {
        let body = purl.strip_prefix("pkg:")?;
        let body = body.split(['?', '#']).next().unwrap_or(body);
        let (typ, rest) = body.split_once('/')?;
        let (path, version) = match rest.rsplit_once('@') {
            Some((path, version)) if !version.contains('/') => (path, Some(version)),
            _ => (rest, None),
        };
        let key = purl.get(.."pkg:".len() + typ.len() + 1 + path.len())?;
        Some(Self {
            key,
            typ,
            path,
            version,
        })
    }

    /// The package path with every percent escape decoded
    /// (`%40scope/name` → `@scope/name`); `None` when an escape is malformed
    /// or decodes to something other than UTF-8.
    fn decoded_path(&self) -> Option<String> {
        let mut decoded = Vec::with_capacity(self.path.len());
        let mut bytes = self.path.bytes();
        while let Some(byte) = bytes.next() {
            if byte != b'%' {
                decoded.push(byte);
                continue;
            }
            let digit = |b: Option<u8>| char::from(b?).to_digit(16);
            let (hi, lo) = (digit(bytes.next())?, digit(bytes.next())?);
            decoded.push(u8::try_from(hi << 4 | lo).ok()?);
        }
        String::from_utf8(decoded).ok()
    }
}

/// How many hex digits `s` is, when it is nothing but hex digits: the one
/// test behind every commit-hash and sha256 check here.
fn hex_len(s: &str) -> Option<usize> {
    (!s.is_empty() && s.bytes().all(|b| b.is_ascii_hexdigit())).then_some(s.len())
}

/// Whether a PURL names one immutable release: a concrete version
/// (`1.2.3`, `v0.0.0-2024…`) or a full commit hash. A version-less PURL
/// (`npx foo` → `pkg:npm/foo`), a dist-tag (`@latest`), a range (`^1.0`) or a
/// branch moves under the caller: a corpus answer for it may describe a
/// different, older release than the one a fetch would get, so it must never
/// stand in for that fetch.
pub(crate) fn pins_exact_version(purl: &str) -> bool {
    fletch::purl::Purl::parse(purl).is_ok_and(|p| p.pins_exact_version())
}

/// Seconds in a day.
const SECS_PER_DAY: u64 = crate::civil::SECS_PER_DAY.unsigned_abs();

/// How long after its first file a PyPI release stops accepting new ones:
/// PyPI's 14-day window, plus a day because PyPI does not say where it counts
/// from and our clock is not theirs.
const PYPI_RELEASE_CLOSED_SECS: u64 = 15 * SECS_PER_DAY;

/// Whether a PURL names bytes that can never change: a registry that refuses
/// to replace a published version (npm, crates.io, the Go checksum database,
/// NuGet, Maven Central releases), a PyPI release past
/// [`PYPI_RELEASE_CLOSED_SECS`] (`age_secs` is the release's age, `None` when
/// unknown), or a VCS coordinate whose version is itself a commit hash. Only
/// there is a hex version a commit: a 40-digit PyPI version is an ordinary
/// (still open) release, and a 64-hex container tag is just a tag — a real
/// digest is spelled `sha256:…`. Everywhere else the
/// same coordinate can name new bytes, so nothing stored against it may stand
/// in for a fetch: git tags, gems, container tags, distro packages, a Maven
/// `-SNAPSHOT`, a young PyPI release, anything served from a non-default
/// repository.
pub(crate) fn immutable_coordinate(purl: &str, age_secs: Option<u64>) -> bool {
    let Ok(parsed) = fletch::purl::Purl::parse(purl) else {
        return false;
    };
    let Some(version) = parsed.version() else {
        return false;
    };
    let commit = matches!(parsed.typ(), "github" | "gitlab" | "bitbucket")
        && matches!(hex_len(version), Some(40 | 64));
    let fixed_registry = match parsed.typ() {
        "npm" | "cargo" | "golang" | "nuget" => true,
        "maven" => !version.ends_with("-SNAPSHOT"),
        "pypi" => age_secs.is_some_and(|age| age > PYPI_RELEASE_CLOSED_SECS),
        _ => false,
    };
    default_source(&parsed) && parsed.pins_exact_version() && (commit || fixed_registry)
}

/// Whether `purl` names one file whose bytes can never change: an
/// [`immutable_coordinate`], or a single PyPI file (`file_name`) of an exact
/// version. PyPI never lets a filename be replaced or reused, even after
/// deletion, though a young release can still gain *other* files.
///
/// Only for a cache keyed by that exact file, such as a URL's alias. The
/// corpus, the bloom filters and OpenHash key a PURL by its release and drop
/// `file_name`, so there a young release must stay mutable: one file's verdict
/// must not vouch for a different file added to it later.
pub(crate) fn immutable_file(purl: &str) -> bool {
    if immutable_coordinate(purl, None) {
        return true;
    }
    let Ok(parsed) = fletch::purl::Purl::parse(purl) else {
        return false;
    };
    parsed.typ() == "pypi"
        && parsed
            .qualifier("file_name")
            .is_some_and(|name| !name.is_empty())
        && default_source(&parsed)
        && parsed.pins_exact_version()
}

/// Whether `parsed` is fetched from its type's default registry: no qualifier
/// points it at other bytes or another index.
fn default_source(parsed: &fletch::purl::Purl) -> bool {
    ["download_url", "vcs_url", "repository_url"]
        .iter()
        .all(|q| parsed.qualifier(q).is_none())
}

/// The sha256 a registry lists for the exact file a fetch of `purl` would
/// download — the [`fletch::fetch::ArtifactMatrix::preferred`] candidate the
/// fetch itself picks. `None` when the registry lists no sha256 for it.
fn registry_digest(purl: &str, net: &dyn Fetch, cache: &BlobCache) -> Option<String> {
    let matrix = fletch::fetch::resolve_artifacts(&RefLocator::Purl(purl.to_owned()), net, cache)
        .inspect_err(|error| tracing::debug!(purl, %error, "registry lists no artifacts"))
        .ok()?;
    let sha = matrix.preferred()?.checksums.get("sha256")?;
    (hex_len(sha) == Some(64)).then(|| sha.to_ascii_lowercase())
}

/// The filefacts type a report's `file_type` label names; `unknown` for a
/// label this build does not know.
fn report_file_type(label: &str) -> filefacts::FileType {
    filefacts::FileType::from_label(label).unwrap_or(filefacts::FileType::Unknown)
}

/// The references `discovery` found in `source`, noting when a recognizer
/// stopped at one of its budgets and the list may be incomplete.
///
/// A PyPI requirement declared under a condition (`extra == "all"`,
/// `python_version < "3.11"`) arrives with that condition as an
/// `environment_marker` qualifier. It says when the edge applies, not which
/// package it reaches, and no registry, filter or corpus keys a package by
/// it: left in, the same release is fetched once per condition and misses
/// every known-good and OpenHash lookup. It is dropped here, where every
/// reference enters.
fn found(discovery: find::Discovery, source: &str) -> Vec<Reference> {
    if discovery.truncated {
        tracing::warn!(
            source,
            references = discovery.references.len(),
            "reference discovery stopped at a budget; some references may be missing"
        );
    }
    let mut references = discovery.references;
    for reference in &mut references {
        if let RefLocator::Purl(purl) = &mut reference.locator
            && let Some(unconditional) = without_environment_marker(purl)
        {
            *purl = unconditional;
        }
    }
    references
}

/// `purl` without its `environment_marker` qualifier; `None` when it has
/// none. The marker's value is percent-encoded, so it ends at the next `&`
/// or at the subpath's `#`.
fn without_environment_marker(purl: &str) -> Option<String> {
    const KEY: &str = "environment_marker=";
    // `head` ends with the separator that introduced the marker: kept when
    // another qualifier follows, dropped with it otherwise.
    let (head, marker, bare) = purl.match_indices(KEY).find_map(|(at, _)| {
        let (head, marker) = purl.split_at_checked(at)?;
        Some((head, marker, head.strip_suffix(['?', '&'])?))
    })?;
    let rest = marker
        .find(['&', '#'])
        .and_then(|end| marker.split_at_checked(end))
        .map_or("", |(_, rest)| rest);
    Some(match rest.strip_prefix('&') {
        Some(rest) => format!("{head}{rest}"),
        None => format!("{bare}{rest}"),
    })
}

/// Whether `record`'s bytes matched `reference`'s declared pin; `None` when
/// nothing was pinned or the pin's algorithm could not be checked.
fn pin_verified(reference: &Reference, record: &FetchRecord) -> Option<bool> {
    match record.outcome {
        Outcome::PinMismatch => Some(false),
        Outcome::Ok if reference.pinned_hash.is_some() => Some(true),
        _ => None,
    }
}

/// The transport and blob cache every fetch goes through. A test supplies its
/// own transport; everything else shares [`shared_resources`].
struct Resources {
    net: Box<dyn Fetch + Send>,
    cache: BlobCache,
}

/// The process's HTTP transport and blob cache, built on the first fetching
/// analysis and shared by every file and rayon worker after it. An error
/// saying why when either cannot be built — that scan fetches nothing, and
/// the next one tries again rather than inheriting the failure.
fn shared_resources() -> Result<&'static Resources, String> {
    static RESOURCES: OnceLock<Resources> = OnceLock::new();
    if let Some(res) = RESOURCES.get() {
        return Ok(res);
    }
    let cache = open_blob_cache().map_err(|e| format!("blob cache unavailable: {e}"))?;
    let timeout = crate::settings::current()
        .reference_timeout
        .unwrap_or(DEFAULT_REFERENCE_TIMEOUT);
    let net = HttpFetch::with_timeout(timeout)
        .map_err(|e| format!("http client unavailable: {e:#}"))?
        .pausing_when_offline()
        .remembering_unanswered(cache.clone());
    Ok(RESOURCES.get_or_init(|| Resources {
        net: Box::new(net),
        cache,
    }))
}

/// The largest artifact [`fetch_one`] takes: the one file being judged.
/// Dependencies keep fletch's default ceiling, since up to a pool's width of
/// them are in memory at once; the judged artifact is one at a time, and a
/// release can ship wheels past a gigabyte (PyTorch, TensorFlow).
pub const MAX_ARTIFACT_BYTES: u64 = 2 << 30;

/// The transport [`fetch_one`] downloads the judged artifact through, filling
/// the same blob cache as the shared one: its ceiling is
/// [`MAX_ARTIFACT_BYTES`], and it waits out a slow server for as long as
/// fletch does by default, since without this one file there is no answer.
fn artifact_client(cache: &BlobCache) -> Result<&'static HttpFetch, String> {
    static NET: OnceLock<HttpFetch> = OnceLock::new();
    if let Some(net) = NET.get() {
        return Ok(net);
    }
    let net = HttpFetch::new()
        .map_err(|e| format!("http client unavailable: {e:#}"))?
        .with_max_bytes(MAX_ARTIFACT_BYTES)
        .remembering_unanswered(cache.clone());
    Ok(NET.get_or_init(|| net))
}

/// Whether the blob cache every fetch reads its bytes back from can hold
/// them (see [`fletch::fetch::BlobCache::check`]). A daemon checks this
/// before it serves: through an unhealthy cache every fetch fails, quietly
/// enough to look like a registry that has nothing.
///
/// # Errors
/// When the fetch client or cache cannot be opened, or the cache cannot
/// hold an entry.
pub fn check_blob_cache() -> anyhow::Result<()> {
    let res = shared_resources().map_err(|why| anyhow::anyhow!("fetch unavailable: {why}"))?;
    res.cache.check()?;
    Ok(())
}

/// A fetched dependency captured for upload to hopper as its own sample. Carries
/// the standalone analysis report cleave produced for the dependency's bytes (the
/// same report a first-hand `pkg:`/`url` scan yields, stripped and compacted),
/// plus the shas of every file in it — so the caller can harvest the dependency's
/// aggregate verdict from the embedded-classification pass it already runs over
/// the merged report, without re-running the model.
#[derive(Debug)]
pub struct FetchedDependency {
    /// The reference locator (PURL or URL) the bytes were fetched from.
    pub locator: String,
    /// The URL the bytes are credited to ([`FetchRecord::source_url`]) — drives
    /// the stored filename/type sniff.
    pub url: String,
    /// SHA-256 of the fetched bytes — the dependency's identity in hopper.
    pub content_sha: String,
    /// Size of the fetched bytes, recorded in the provenance sidecar.
    pub size: u64,
    /// The dependency's own compact cleave report as **JSON text** (`raw` for
    /// its `/v1/work/result`). Text form on purpose: a `serde_json::Value` tree
    /// costs 3-6x the text size, and several jobs' dependencies can be
    /// co-resident in one process from graft until their result POST, where
    /// retained `Value` trees reach hundreds of megabytes. The envelope build
    /// parses it back transiently.
    pub raw: String,
}

/// Registry provenance materialized while walking a dependency graph.
///
/// This is separate from [`FetchedDependency`] because a dependency can have
/// notable registry findings even when its artifact is age-gated or removed and
/// therefore never fetched. `file_id` ties the record to the exact sidecar node
/// cleave analyzed, including composite-source attribution.
#[derive(Debug, Clone)]
pub struct DependencyRegistry {
    /// Package or URL locator associated with this registry result.
    pub locator: String,
    /// Normalized provenance collected from the registry.
    pub provenance: crate::provenance::RegistryProvenance,
    /// ID of the cleave report node associated with this result.
    pub file_id: u32,
    /// Why the artifact was not fetched, if it was skipped.
    pub artifact_skip: Option<&'static str>,
}

/// What one fetch phase produced: the edges it recorded, the dependencies it
/// captured for upload, the registry documents it materialized, and the corpus
/// verdicts it adopted in place of analyzing bytes (keyed by content sha).
#[derive(Debug, Default)]
pub struct FetchOutcome {
    /// Fetch edges observed while processing the dependency graph.
    pub records: Vec<FetchRecord>,
    /// Downloaded dependencies to include in the result upload.
    pub dependencies: Vec<FetchedDependency>,
    /// Registry provenance records collected during graph traversal.
    pub registries: Vec<DependencyRegistry>,
    /// Existing corpus verdicts adopted instead of analyzing these bytes.
    pub adopted: HashMap<String, crate::corpus_precheck::Verdict>,
    /// What the phase left on stderr: its fetch rows or its dependency tree.
    pub(crate) shown: String,
}

/// References to fetch, grouped by the sha256 of the file that declared them.
type Group = (String, Vec<Reference>);

/// Payloads a batch gathers before analyzing: enough to keep every core busy
/// across many small groups without holding a whole hop's analyzed reports in
/// memory.
const BATCH_PAYLOAD_TARGET: usize = 256;

/// How [`orchestrate`] follows one artifact's references.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Follow<'a> {
    /// Which references to follow, how far, and within what limits.
    pub policy: FetchPolicy,
    /// Draw fetch progress on the terminal.
    pub progress: bool,
    /// Keep each fetched dependency's standalone report as a
    /// [`FetchedDependency`]. Only hopper uploads, the LLM payload and the
    /// rendered dependency appendix read them; a plain JSON scan skips the
    /// capture and the per-dependency model pass it feeds. Grafting, verdicts
    /// and fetch edges are the same either way.
    pub capture_deps: bool,
    /// Passwords to try on encrypted archives among the payloads.
    pub zip_passwords: &'a [String],
    /// Parent cancellation also stops nested dependency analyses.
    pub cancellation: Option<&'a std::sync::Arc<std::sync::atomic::AtomicBool>>,
    /// What not to follow, as [`referenced`] names it: another artifact's
    /// references, so that only what this one adds is fetched.
    pub known: Option<&'a HashSet<String>>,
}

/// What `report` refers to that `policy` follows, for [`Follow::known`].
///
/// A package is named with its version and without: code that imports what
/// another file declares refers to nothing new.
pub(crate) fn referenced(
    report: &AnalysisReport,
    root_path: &Path,
    policy: FetchPolicy,
) -> HashSet<String> {
    collect_references_from_input(report, root_path, None, policy.ci_refs())
        .iter()
        .flat_map(|(_, refs)| refs)
        .filter(|r| policy.wants(r.kind))
        .flat_map(|r| {
            let package = Coordinate::of(locator(r)).map(|of| format!("{}|None", of.key));
            package.into_iter().chain([fetch_work_key(r)])
        })
        .collect()
}

/// Discover, fetch, and graft, following references up to `policy.depth` hops.
/// Mutates `report.files` in place with one node per fetched payload (and any
/// extracted members) and returns the fetch edge log plus the standalone report
/// captured for each fetched dependency. A disabled policy or zero references
/// yield empty logs. An unavailable cache or client fetches nothing but records
/// every reference it would have followed as unavailable, so the verdict never
/// reads as if the artifact had no dependencies.
pub(crate) fn orchestrate(
    report: &mut AnalysisReport,
    root_path: &Path,
    root_bytes: Option<&[u8]>,
    root_url: Option<&str>,
    mut follow: Follow<'_>,
) -> FetchOutcome {
    if !follow.policy.enabled() {
        return FetchOutcome::default();
    }
    // A root held in memory was downloaded for this scan, not read from a cache.
    if root_bytes.is_none() && browser_cache::is_entry(root_path) {
        tracing::debug!(
            path = %root_path.display(),
            "browser cache entry: its references are downloads already made; none followed"
        );
        return FetchOutcome::default();
    }
    if root_url.is_some()
        && report.files.first().is_some_and(|root| {
            matches!(
                report_file_type(&root.file_type),
                FileType::Html | FileType::JavaScript
            )
        })
    {
        follow.policy = follow.policy.for_page();
    }
    let policy = follow.policy;
    // Hop 0's work-list: declared references from every file in the report plus
    // fletch's imperative discovery over the root sample's bytes. Each later hop
    // works from the references found *inside* the previous hop's payloads.
    let mut worklist =
        collect_references_from_input(report, root_path, root_bytes, policy.ci_refs());
    let res = match shared_resources() {
        Ok(res) => res,
        Err(why) => return unavailable(&worklist, policy, &why),
    };
    let root_documents = root_url.map_or_else(Vec::new, |_| merge::document_shas(&report.files));
    if let Some(base) = root_url {
        for (sha, refs) in &mut worklist {
            if root_documents.contains(sha) {
                urls::resolve_relative_browser_scripts(refs, base, Some(base));
            }
        }
    }
    attribute_undeclared_npm_imports(report, &worklist);
    let precheck = crate::corpus_precheck::armed();
    let mut session = FetchSession::new(report, &worklist, res, follow, precheck);
    if let Some(page) = root_url {
        session.ran_in(root_documents, page);
    }
    session.run(report, worklist);
    session.finish(report)
}

/// What a follow that could not start reports: every reference it would have
/// followed, recorded as unavailable with `why`.
fn unavailable(worklist: &[Group], policy: FetchPolicy, why: &str) -> FetchOutcome {
    tracing::warn!(
        error = why,
        "fetch disabled; references recorded as unavailable"
    );
    let records = worklist
        .iter()
        .flat_map(|(sha, refs)| refs.iter().map(move |r| (sha, r)))
        .filter(|(_, r)| policy.wants(r.kind))
        .map(|(sha, r)| {
            discover::skipped_record(
                sha,
                r,
                Coverage::Unavailable {
                    reason: Some(format!("fetch unavailable ({why})")),
                },
            )
        })
        .collect();
    FetchOutcome {
        records,
        ..FetchOutcome::default()
    }
}

/// `rec`'s coverage facts as one line for people.
fn coverage_text(rec: &FetchRecord) -> String {
    let facts: Vec<String> = rec.coverage.iter().map(ToString::to_string).collect();
    facts.join("; ")
}

/// Canonical URL key for loop-guard deduplication: WHATWG-normalized (lowercased
/// scheme/host, default port elided) with any `#fragment` removed, since
/// fragments never reach the server. Falls back to `raw` when unparseable.
fn normalize_url_key(raw: &str) -> std::borrow::Cow<'_, str> {
    let Ok(mut url) = reqwest::Url::parse(raw) else {
        return std::borrow::Cow::Borrowed(raw);
    };
    url.set_fragment(None);
    std::borrow::Cow::Owned(url.into())
}

fn fetch_work_key(reference: &Reference) -> String {
    let key: std::borrow::Cow<'_, str> = match &reference.locator {
        RefLocator::Url(raw) => normalize_url_key(raw),
        _ => std::borrow::Cow::Borrowed(locator(reference)),
    };
    format!("{key}|{:?}", reference.pinned_hash)
}

fn unpinned_url_work_key(raw: &str) -> String {
    format!("{}|None", normalize_url_key(raw))
}

/// A reference's locator as written — the key dedup, rows, memos, and
/// registry findings pair on.
fn locator(r: &Reference) -> &str {
    locator_str(&r.locator)
}

/// A locator's text: the PURL, URL or path as written. Empty for a locator
/// kind this scan predates, which names nothing it can look up.
#[must_use]
pub fn locator_str(locator: &RefLocator) -> &str {
    match locator {
        RefLocator::Purl(s) | RefLocator::Url(s) | RefLocator::Path(s) => s,
        _ => "",
    }
}

#[cfg(test)]
mod tests;
