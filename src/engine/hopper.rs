//! Handing a scan result and the artifact behind it to hopper.

use std::path::Path;
use std::sync::OnceLock;

use fletch::fetch::FetchRecord;

use super::{HopperRoute, MemberEvals, ScanResult, now_rfc3339};
use crate::provenance::{RegistryProvenance, Upload};
use crate::upload::{ArtifactBytes, UploadArtifact, Uploader};

/// Where a scanned artifact came from: its path (for a fetched root, its
/// display label) and the provenance that travels with it to hopper.
#[derive(Clone, Copy)]
pub(crate) struct Origin<'a> {
    pub path: &'a Path,
    /// Registry metadata for the artifact itself, when a registry or a
    /// collector supplied it.
    pub registry: Option<&'a RegistryProvenance>,
    /// How a fetched root (`scan url|purl`) was acquired.
    pub fetch: Option<&'a FetchRecord>,
}

impl<'a> Origin<'a> {
    /// A file on disk, with no provenance beyond what may sit beside it.
    pub(crate) const fn local(path: &'a Path) -> Self {
        Self {
            path,
            registry: None,
            fetch: None,
        }
    }
}

/// The collector name recorded on every artifact this process files with
/// hopper, so its provenance reads the same whichever path ingested a sample.
pub fn upload_collector() -> &'static str {
    static COLLECTOR: OnceLock<String> = OnceLock::new();
    COLLECTOR.get_or_init(|| format!("scan+{}", crate::upload::default_worker_name()))
}

/// Renew one scan result on hopper: ensure hopper has the scanned file and any
/// fetched dependency archives (with provenance), then renew the verdict. Used
/// by both the CLI `--hopper` path and the serve-mode `--hopper` upload. The
/// artifacts are queued before the result so a never-seen top-level file's row
/// exists before its verdict lands. Blocking (reads sidecars from disk); callers
/// on an async runtime must run it off the executor.
fn upload_scan_result(uploader: &Uploader, origin: Origin<'_>, mut result: ScanResult) {
    // A CLI run is nobody's request: hopper names it by the User-Agent.
    uploader.submit_artifacts(
        collect_upload_artifacts(
            origin.path,
            &result.sha256,
            result.size_bytes,
            upload_collector(),
            origin.registry,
            origin.fetch,
        ),
        None,
    );
    // Each fetched dependency, mirrored into hopper as its own sample: bytes (only
    // if missing) + provenance + the verdict scan computed for it. Queued before
    // the root verdict so a dependency's row exists before its own verdict lands.
    let dependency_results = std::mem::take(&mut result.dependency_results);
    if !dependency_results.is_empty() {
        uploader.submit_dependencies(
            dependency_results,
            &result.version,
            &result.analyzed_at,
            None,
        );
    }
    // `scan purl` names a package outright and a registry URL still identifies
    // one; a local path or an arbitrary URL identifies nothing, and the
    // uploader names those by digest alone.
    let sha256 = std::mem::take(&mut result.sha256);
    uploader.submit(sha256, artifact_purl(origin.fetch), &result);
}

/// Renew a CLI result on hopper, routed by [`HopperRoute`] exactly as the
/// server routes its own. `fallback_purl` marks a registry-metadata document
/// standing in for a package whose artifact could not be fetched.
pub(super) fn renew(
    uploader: &Uploader,
    hopper_url: &str,
    origin: Origin<'_>,
    fallback_purl: Option<&str>,
    result: ScanResult,
) {
    let route = fallback_purl.map_or(HopperRoute::Normal, |purl| {
        registry_fallback_route(uploader, hopper_url, purl, origin)
    });
    // A verdict is only ever posted under the bytes it judged.
    if route == HopperRoute::Normal {
        upload_scan_result(uploader, origin, result);
    }
}

/// Where the verdict on a registry-metadata stand-in for `purl` belongs.
///
/// The stand-in is the registry's JSON record, not an artifact, and it hashes
/// differently on every fetch: posted under its own sha256 it would mint hopper
/// a fresh, never-deduplicating row each time. So only its provenance backs
/// onto the real content hopper already holds for `purl`, or, when hopper
/// holds none, nothing goes anywhere.
fn registry_fallback_route(
    uploader: &Uploader,
    hopper_url: &str,
    purl: &str,
    origin: Origin<'_>,
) -> HopperRoute {
    let name = origin
        .path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("file");
    registry_backfill(
        Some(uploader),
        crate::hopper::sha_for_purl(hopper_url, purl),
        name,
        purl,
        origin.registry,
        None,
    )
}

/// Offer a registry-metadata stand-in's provenance onto `real_sha`, the real
/// content hopper holds for `purl`, when it names a digest: the route both the
/// CLI and the server take. Never the stand-in's verdict.
#[must_use]
pub fn registry_backfill(
    uploader: Option<&Uploader>,
    real_sha: Option<String>,
    name: &str,
    purl: &str,
    registry: Option<&crate::provenance::RegistryProvenance>,
    origin: Option<&crate::upload::Origin>,
) -> HopperRoute {
    let Some(real_sha) = real_sha.filter(|sha| crate::digest::is_sha256(sha)) else {
        return HopperRoute::Suppress;
    };
    if let Some(uploader) = uploader
        && let Some(artifact) = registry_fallback_artifact(name, &real_sha, purl, registry)
    {
        uploader.submit_artifacts(vec![artifact], origin);
    }
    HopperRoute::Backfilled(real_sha)
}

/// The provenance-only artifact a registry-metadata stand-in backfills onto
/// the real content hopper already holds for `purl` under `real_sha`; `None`
/// (logged) when its sidecar cannot be built.
#[must_use]
pub fn registry_fallback_artifact(
    name: &str,
    real_sha: &str,
    purl: &str,
    provenance: Option<&RegistryProvenance>,
) -> Option<UploadArtifact> {
    let now = now_rfc3339();
    let upload = Upload {
        filename: name,
        sha256: real_sha,
        size_bytes: 0,
        collector: upload_collector(),
        at: &now,
        url: "",
        purl: (!purl.is_empty()).then_some(purl),
    };
    let sidecar = match provenance {
        Some(provenance) => upload.sidecar_from_provenance(provenance),
        None => upload.sidecar(None, &[]),
    };
    let sidecar = sidecar
        .inspect_err(|error| {
            tracing::error!(sha256 = real_sha, %error, "registry fallback: sidecar not built; not uploading");
        })
        .ok()?;
    Some(UploadArtifact {
        sha256: real_sha.to_string(),
        size: 0,
        filename: name.to_string(),
        bytes: ArtifactBytes::None,
        sidecar,
        backfill: true,
        origin: None,
    })
}

/// The package locator an artifact was fetched as, when it was fetched by one.
///
/// A fetch record's locator is either a PURL or a plain URL, and only the
/// former is a package identity. Shared by the sidecar's package slot — which
/// hopper projects into its queryable `purl_base` column — and by the verdict
/// handed to the uploader, so the bytes and the verdict can never disagree
/// about what this artifact is.
///
/// Not a PURL whose bytes came from somewhere it names itself: a
/// `download_url` or `vcs_url` fetches from wherever its author pointed it,
/// and claiming the package for those bytes would file them, in hopper, under
/// a coordinate whose registry never served them.
fn fetched_purl(root_fetch: Option<&FetchRecord>) -> Option<&str> {
    root_fetch
        .map(|rec| rec.locator.as_str())
        .filter(|locator| locator.starts_with("pkg:"))
        .filter(|locator| {
            fletch::purl::Purl::parse(locator).is_ok_and(|purl| {
                purl.qualifier("download_url").is_none() && purl.qualifier("vcs_url").is_none()
            })
        })
}

/// The package an artifact *is*, as far as anything here can tell.
///
/// Broader than [`fetched_purl`], which asks only whether the *request* named a
/// package. This also recovers the coordinate from a registry URL, because
/// `scan url https://registry.npmjs.org/left-pad/-/left-pad-1.3.0.tgz` is a
/// request about a package whether or not it was spelled as one — and hopper
/// should store it under that package either way, or the same artifact lands
/// twice depending on which spelling the operator reached for.
///
/// Feeds both the sidecar's package slot — which hopper projects into its
/// queryable `purl_base` column — and the identity the uploader logs.
pub(super) fn artifact_purl(root_fetch: Option<&FetchRecord>) -> Option<String> {
    if let Some(purl) = fetched_purl(root_fetch) {
        return Some(purl.to_string());
    }
    let rec = root_fetch?;
    // A PURL that got here names its own download, so it claims no package.
    if rec.locator.starts_with("pkg:") {
        return None;
    }
    url_package(&rec.locator).or_else(|| url_package(rec.source_url()?))
}

/// The package published at `url`: a registry's, or the GitHub release an
/// asset belongs to.
pub(crate) fn url_package(url: &str) -> Option<String> {
    fletch::purl::Purl::from_url(url)
        .or_else(|| fletch::purl::Purl::from_release_url(url))
        .map(|purl| purl.to_string())
}

/// The scanned file itself, offered to hopper so a `--upload` run can store a
/// locally-analyzed file hopper has never seen. Just the one artifact — fetched
/// dependencies are mirrored separately (bytes, provenance, *and* verdict) by
/// [`crate::upload::Uploader::submit_dependencies`], so they never ride here.
#[must_use]
pub fn collect_upload_artifacts(
    file_path: &Path,
    sha256: &str,
    size_bytes: u64,
    collector: &str,
    root_provenance: Option<&RegistryProvenance>,
    root_fetch: Option<&FetchRecord>,
) -> Vec<UploadArtifact> {
    collect_upload_artifacts_with_source_url(
        file_path,
        sha256,
        size_bytes,
        collector,
        root_provenance,
        root_fetch,
        None,
    )
}

/// Like [`collect_upload_artifacts`], attaching an observed provenance `source_url`
/// to `fetch.url` when the artifact was uploaded as bytes (`root_fetch` is `None`).
pub fn collect_upload_artifacts_with_source_url(
    file_path: &Path,
    sha256: &str,
    size_bytes: u64,
    collector: &str,
    root_provenance: Option<&RegistryProvenance>,
    root_fetch: Option<&FetchRecord>,
    source_url: Option<&str>,
) -> Vec<UploadArtifact> {
    let now = now_rfc3339();

    // For a fetched root (`scan url|purl`), `file_path` is the display locator,
    // not a readable file: it takes its name from the fetch URL, its bytes from
    // fletch's blob cache (where the fetch stored them), that URL for the
    // sidecar's fetch slot, and — when the locator is a PURL — the package slot
    // hopper projects into its queryable purl_base column. A local `scan path`
    // root reads from disk and claims none of the rest (unless a caller-supplied
    // `source_url` records where uploaded bytes were observed).
    let purl = artifact_purl(root_fetch).filter(|purl| !purl.is_empty());
    let (root_name, bytes, url) = match root_fetch {
        Some(rec) => {
            let url = rec.source_url().unwrap_or_default();
            (
                artifact_filename(url, &rec.locator),
                ArtifactBytes::Cached {
                    locator: rec.locator.clone(),
                },
                url,
            )
        }
        None => (
            file_path
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("file")
                .to_string(),
            ArtifactBytes::File(file_path.to_path_buf()),
            source_url.unwrap_or_default(),
        ),
    };
    let upload = Upload {
        filename: &root_name,
        sha256,
        size_bytes,
        collector,
        at: &now,
        url,
        purl: purl.as_deref(),
    };
    // Never a capture record lying beside the file: whoever supplied the file
    // wrote that too, and its `package` would become hopper's identity for
    // these bytes. Collected provenance arrives explicitly or not at all.
    let sidecar = match root_provenance {
        Some(provenance) => upload.sidecar_from_provenance(provenance),
        None => upload.sidecar(None, &[]),
    };
    let sidecar = match sidecar {
        Ok(sidecar) => sidecar,
        Err(error) => {
            tracing::error!(%sha256, %error, "upload: sidecar not built; not uploading the artifact");
            return Vec::new();
        }
    };
    vec![UploadArtifact {
        sha256: sha256.to_string(),
        size: size_bytes,
        filename: root_name,
        bytes,
        sidecar,
        // Registry data, a PURL identity, or an observed source URL is worth
        // backfilling onto a sample hopper already has; a plain local file's
        // thin sidecar is not.
        backfill: root_provenance.is_some()
            || purl.is_some()
            || source_url.is_some_and(|u| !u.is_empty()),
        origin: None,
    }]
}

/// The anonymous leaves of a scan (payloads decoded or carved out of a file
/// it read), offered to hopper from cleave's leaf sink. hopper extracts an
/// archive member from its archive, but no archive reader produces a leaf, so
/// a leaf the result lists and nobody uploads is a file hopper never has.
///
/// Only a leaf in `listed` (the members the result files under a container,
/// [`UploadDoc::listed_members`](super::UploadDoc::listed_members)) is
/// offered: one the result leaves out would land in hopper on its own, with no
/// parent, as if someone had published it. A leaf whose bytes are not in the
/// sink (an analysis served from a cache older than the sink) is left out, and
/// logged. `root` is the scanned file's display path, whose name a leaf of the
/// file itself is named after (see [`leaf_filename`]).
pub(crate) fn collect_leaf_artifacts(
    root: &str,
    members: &MemberEvals,
    listed: &std::collections::HashSet<&str>,
    collector: &str,
) -> Vec<UploadArtifact> {
    let now = now_rfc3339();
    let types: std::collections::HashMap<&str, &str> = members
        .values()
        .map(|m| (m.path.as_str(), m.file_type.as_str()))
        .collect();
    let mut seen = std::collections::HashSet::new();
    members
        .values()
        .filter(|m| m.path.contains(cleave::types::ENCODING_DELIMITER))
        .filter(|m| {
            let named = listed.contains(m.sha256.as_str());
            if !named {
                tracing::debug!(sha256 = %m.sha256, leaf = %m.path, "upload: leaf not listed under a container; not offering it");
            }
            named
        })
        .filter(|m| seen.insert(m.sha256.as_str()))
        .filter_map(|m| {
            let path = cleave::leaves::path(&m.sha256)?;
            let Ok(meta) = std::fs::metadata(&path) else {
                tracing::debug!(sha256 = %m.sha256, leaf = %m.path, "upload: leaf bytes not in the sink");
                return None;
            };
            let filename = leaf_filename(root, &m.path, &types);
            let sidecar = Upload {
                filename: &filename,
                sha256: &m.sha256,
                size_bytes: meta.len(),
                collector,
                at: &now,
                url: "",
                purl: None,
            }
            .sidecar(None, &[])
            .inspect_err(|error| {
                tracing::error!(sha256 = %m.sha256, %error, "upload: leaf sidecar not built; not uploading it");
            })
            .ok()?;
            Some(UploadArtifact {
                sha256: m.sha256.clone(),
                size: meta.len(),
                filename,
                bytes: ArtifactBytes::File(path),
                sidecar,
                backfill: false,
                origin: None,
            })
        })
        .collect()
}

/// The name a leaf is uploaded under: its holder's name, then one
/// `-<how>-<type>.<offset>` per step that produced it. `how` is `embedded` for
/// bytes carried as they are and `decoded` for bytes a transform produced, so
/// an ELF carved out of `kworker` is `kworker-embedded-elf.0xb0a0` and one
/// decoded from text at 0x40 is `kworker-decoded-elf.0x40`; the transform
/// itself is the leaf's `file.encoding`. A name never ends in an executable's
/// extension, and one too long loses its front, never its own step.
///
/// `leaf` is the leaf's path within its holder (`a/x.elf##elf@0xb0a0`, or
/// `##elf@0xb0a0` for a leaf of the scanned file itself, which `root` names);
/// `types` maps each such path in the result to its file type.
fn leaf_filename(root: &str, leaf: &str, types: &std::collections::HashMap<&str, &str>) -> String {
    use cleave::types::ENCODING_DELIMITER;
    use std::fmt::Write as _;
    let (holder, steps) = leaf.split_once(ENCODING_DELIMITER).unwrap_or((leaf, ""));
    let named = if holder.is_empty() { root } else { holder };
    let mut name = named.rsplit(['/', '\\']).next().unwrap_or(named).to_owned();
    let mut prefix = holder.to_owned();
    for step in steps.split(ENCODING_DELIMITER).filter(|s| !s.is_empty()) {
        prefix.push_str(ENCODING_DELIMITER);
        prefix.push_str(step);
        let (kind, offset) = cleave::types::leaf_step(step).unwrap_or((step, 0));
        let file_type = types.get(prefix.as_str()).copied().unwrap_or(kind);
        let how = if kind == file_type {
            "embedded"
        } else {
            "decoded"
        };
        let _ = write!(name, "-{how}-{file_type}.{offset:#x}");
    }
    let excess = name.chars().count().saturating_sub(MAX_ARTIFACT_FILENAME);
    sanitize_artifact_filename(&name.chars().skip(excess).collect::<String>())
}

/// Longest stored filename we will emit. Well under the 255-byte cap every
/// mainstream filesystem imposes, leaving a consumer room for its own prefix.
const MAX_ARTIFACT_FILENAME: usize = 128;

/// A filename for an uploaded artifact: the last path segment of the fetch URL
/// (query/fragment stripped), falling back to the locator's tail with PURL
/// punctuation flattened. A GitHub source archive ends in a bare ref (`main`),
/// so its repository names it. hopper uses it for the stored filename and type
/// sniff.
///
/// Both inputs are hostile. A redirect chooses `url`'s final segment, and a
/// locator can come from references discovered inside the sample, so the result
/// is [sanitized](sanitize_artifact_filename) before it leaves this process.
pub(crate) fn artifact_filename(url: &str, locator: &str) -> String {
    if let Some(name) = source_archive_name(url) {
        return sanitize_artifact_filename(&name);
    }
    // Split on the Windows separator too: a consumer that resolves `a\..\..\b`
    // as a path must not be handed one.
    let from_url = url
        .rsplit(['/', '\\'])
        .next()
        .map(|seg| seg.split(['?', '#']).next().unwrap_or(seg))
        .filter(|seg| !seg.is_empty());
    let raw = match from_url {
        Some(name) => std::borrow::Cow::Borrowed(name),
        None => std::borrow::Cow::Owned(
            locator
                .rsplit(['/', '\\'])
                .next()
                .unwrap_or(locator)
                .replace(['@', ':'], "-"),
        ),
    };
    sanitize_artifact_filename(&raw)
}

/// Renew a file whose bytes the drift command keeps until the uploader drains.
/// Its original registry filename can differ from the name used to align it
/// with its predecessor on disk.
pub(crate) fn upload_staged_result(
    uploader: &Uploader,
    path: &Path,
    filename: &str,
    fetch: Option<&FetchRecord>,
    result: &ScanResult,
) -> anyhow::Result<()> {
    let purl = artifact_purl(fetch);
    let url = fetch.and_then(FetchRecord::source_url).unwrap_or_default();
    let filename = sanitize_artifact_filename(filename);
    let sidecar = Upload {
        filename: &filename,
        sha256: &result.sha256,
        size_bytes: result.size_bytes,
        collector: upload_collector(),
        at: &now_rfc3339(),
        url,
        purl: purl.as_deref(),
    }
    .sidecar(None, &[])?;
    uploader.submit_artifacts(
        vec![UploadArtifact {
            sha256: result.sha256.clone(),
            size: result.size_bytes,
            filename,
            bytes: ArtifactBytes::File(path.to_owned()),
            sidecar,
            backfill: purl.is_some() || !url.is_empty(),
            origin: None,
        }],
        None,
    );
    uploader.submit(result.sha256.clone(), purl, result);
    Ok(())
}

/// `owner-repo-ref.ext` for a GitHub source archive
/// (`codeload.github.com/{owner}/{repo}/{tar.gz|zip}/{ref}`), the name forager
/// gives the same file.
fn source_archive_name(url: &str) -> Option<String> {
    let path = url.strip_prefix("https://codeload.github.com/")?;
    let mut segments = path.split(['?', '#']).next()?.splitn(4, '/');
    let (owner, repo) = (segments.next()?, segments.next()?);
    let kind = segments.next().filter(|k| matches!(*k, "tar.gz" | "zip"))?;
    let reference = segments.next()?;
    let reference = reference
        .strip_prefix("refs/heads/")
        .or_else(|| reference.strip_prefix("refs/tags/"))
        .unwrap_or(reference)
        .replace('/', "-");
    (!reference.is_empty()).then(|| format!("{owner}-{repo}-{reference}.{kind}"))
}

/// Reduce an untrusted path segment to a name that is inert everywhere it
/// lands: hopper's stored filename, a `Content-Disposition` field, a log line,
/// and an analyst's screen.
///
/// An allowlist rather than a denylist, because the interesting attacks are the
/// ones we would forget to enumerate: `%2f` that a consumer later decodes into
/// a separator, a `U+202E` right-to-left override that makes a `.exe` render as
/// a `.png` to the analyst reading the verdict, a control character that forges
/// a log line, a 64 KiB segment. Everything outside `[A-Za-z0-9.-_+~]` → `_`.
///
/// Leading dots and dashes go too: they produce hidden files, the `.`/`..` path
/// components, and flag-like arguments. Registry filenames are ASCII in
/// practice, so this is lossless for real packages.
fn sanitize_artifact_filename(raw: &str) -> String {
    let safe: String = raw
        .chars()
        .take(MAX_ARTIFACT_FILENAME)
        .map(|c| match c {
            'a'..='z' | 'A'..='Z' | '0'..='9' | '.' | '-' | '_' | '+' | '~' => c,
            _ => '_',
        })
        .collect();
    match safe.trim_start_matches(['.', '-']) {
        // Nothing survived: a segment of only dots/dashes, or empty to begin
        // with. Name it rather than emit "" for a consumer to interpret.
        "" => "artifact".to_string(),
        trimmed => trimmed.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::upload::ArtifactBytes;

    /// A leaf the result lists is offered from cleave's leaf sink, once; a
    /// named member (hopper extracts it) and a leaf whose bytes are not in
    /// the sink are not.
    /// A leaf is named after its holder and each step that made it.
    #[test]
    fn leaves_are_named_for_their_holder_and_steps() {
        let types = std::collections::HashMap::from([
            ("##elf@0xb0a0", "elf"),
            ("##base64@0x40", "elf"),
            ("##base64@0x40##elf@0x1f00", "elf"),
            ("##upx@0x0", "elf"),
            ("pkg/run.sh##shell@0x10", "shell"),
        ]);
        let name = |leaf| leaf_filename("/home/u/kworker", leaf, &types);
        assert_eq!(name("##elf@0xb0a0"), "kworker-embedded-elf.0xb0a0");
        assert_eq!(name("##base64@0x40"), "kworker-decoded-elf.0x40");
        assert_eq!(
            name("##base64@0x40##elf@0x1f00"),
            "kworker-decoded-elf.0x40-embedded-elf.0x1f00"
        );
        assert_eq!(name("##upx@0x0"), "kworker-decoded-elf.0x0");
        assert_eq!(name("pkg/run.sh##shell@0x10"), "run.sh-embedded-shell.0x10");
        let long = format!("{}.bin", "a".repeat(200));
        let named = leaf_filename(&long, "##elf@0xb0a0", &types);
        assert!(named.ends_with("-embedded-elf.0xb0a0"), "{named}");
        assert_eq!(named.chars().count(), MAX_ARTIFACT_FILENAME);
    }

    #[test]
    fn leaves_are_offered_from_the_sink() {
        use crate::engine::EmbeddedFile;
        use crate::model::{Classification, Level};
        // The sink is the process's; set it here unless a test already did.
        cleave::leaves::set_sink(crate::cache_dir().unwrap().join("leaves"));
        let digest = |bytes: &[u8]| {
            use sha2::Digest;
            sha2::Sha256::digest(bytes)
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect::<String>()
        };
        let (carved, member, missing) = (digest(b"carved"), digest(b"member"), digest(b"gone"));
        for (sha, bytes) in [(&carved, &b"carved"[..]), (&member, &b"member"[..])] {
            let path = cleave::leaves::path(sha).unwrap();
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, bytes).unwrap();
        }
        let entry = |id: u64, sha: &str, path: &str| EmbeddedFile {
            id,
            sha256: sha.to_owned(),
            path: path.to_owned(),
            file_type: "elf".to_owned(),
            classification: Classification::Benign,
            probability: 0.0,
            threshold: 0.5,
            level: Level::At(25),
            model_scores: Vec::new(),
            skipped_models: Vec::new(),
            formula: String::new(),
            top_findings: Vec::new(),
            floor: None,
        };
        let members: MemberEvals = [
            entry(1, &carved, "##elf@0xb0a0"),
            entry(2, &carved, "x.elf##elf@0xb0a0"),
            entry(3, &member, "pkg/x.so"),
            entry(4, &missing, "##base64@0x40"),
        ]
        .into_iter()
        .map(|m| (m.id, m))
        .collect();
        let listed =
            std::collections::HashSet::from([carved.as_str(), member.as_str(), missing.as_str()]);
        let arts = collect_leaf_artifacts("/home/u/drop/kworker", &members, &listed, "scan+test");
        assert_eq!(arts.len(), 1, "{arts:?}");
        assert_eq!(arts[0].sha256, carved);
        assert_eq!(arts[0].size, 6);
        assert!(matches!(&arts[0].bytes, ArtifactBytes::File(p) if p.ends_with(&carved)));
        assert_eq!(arts[0].filename, "kworker-embedded-elf.0xb0a0");
        // A leaf the result files under no container would reach hopper
        // parentless, so it is not offered at all.
        let unlisted = collect_leaf_artifacts(
            "/home/u/drop/kworker",
            &members,
            &std::collections::HashSet::new(),
            "scan+test",
        );
        assert!(unlisted.is_empty(), "{unlisted:?}");
    }

    /// A fetched package carries its locator to the uploader; a fetched URL and
    /// a local path carry none, because neither names a package. The verdict's
    /// identity and the sidecar's package slot read the same rule.
    #[test]
    fn fetched_purl_is_only_a_package_locator() {
        // Built from JSON rather than a struct literal: FetchRecord has a
        // dozen fields this rule does not read, and listing them here would
        // make the test break on every unrelated field added to it.
        let record = |locator: &str| {
            serde_json::from_value::<fletch::fetch::FetchRecord>(serde_json::json!({
                "locator": locator,
                "outcome": "ok",
            }))
            .expect("FetchRecord from locator alone")
        };
        assert_eq!(
            fetched_purl(Some(&record("pkg:npm/left-pad@1.3.0"))),
            Some("pkg:npm/left-pad@1.3.0"),
        );
        assert_eq!(
            fetched_purl(Some(&record("https://example.com/a.tgz"))),
            None
        );
        assert_eq!(fetched_purl(None), None);

        // The logged identity recovers a package from a registry URL too, so a
        // `scan url` of a tarball reports what a reader recognises. An
        // arbitrary URL still identifies nothing.
        assert_eq!(
            artifact_purl(Some(&record(
                "https://registry.npmjs.org/left-pad/-/left-pad-1.3.0.tgz"
            ))),
            Some("pkg:npm/left-pad@1.3.0".to_string()),
        );
        assert_eq!(
            artifact_purl(Some(&record("pkg:npm/left-pad@1.3.0"))),
            Some("pkg:npm/left-pad@1.3.0".to_string()),
        );
        assert_eq!(
            artifact_purl(Some(&record("https://example.com/a.tgz"))),
            None
        );
        assert_eq!(artifact_purl(None), None);
    }

    /// The sidecar hopper stores binds the package a URL-fetched artifact
    /// belongs to, so `scan url <registry tarball>` and the equivalent `scan
    /// purl` deposit the same identity rather than one bound row and one
    /// anonymous one.
    #[test]
    fn collect_upload_artifacts_binds_a_recovered_package() {
        let fetch = |locator: &str, url: &str| {
            serde_json::from_value::<fletch::fetch::FetchRecord>(serde_json::json!({
                "locator": locator,
                "resolved_url": url,
                "outcome": "ok",
            }))
            .expect("FetchRecord")
        };
        let package_of = |rec: &fletch::fetch::FetchRecord| {
            let arts = collect_upload_artifacts(
                Path::new("ignored"),
                &"a".repeat(64),
                10,
                "t",
                None,
                Some(rec),
            );
            let sidecar: serde_json::Value =
                serde_json::from_slice(&arts[0].sidecar).expect("sidecar json");
            sidecar["package"].clone()
        };

        let url = "https://registry.npmjs.org/left-pad/-/left-pad-1.3.0.tgz";
        assert_eq!(
            package_of(&fetch(url, url))["purl"],
            serde_json::json!("pkg:npm/left-pad@1.3.0"),
            "a registry URL is stored under the package it names",
        );
        assert_eq!(
            package_of(&fetch("pkg:npm/left-pad@1.3.0", url))["purl"],
            serde_json::json!("pkg:npm/left-pad@1.3.0"),
            "and matches what the PURL spelling stores",
        );
        // A URL that names no package must not acquire an invented identity.
        assert!(
            package_of(&fetch(
                "https://example.com/a.tgz",
                "https://example.com/a.tgz"
            ))
            .is_null(),
            "no package slot without a package",
        );
    }

    #[test]
    fn collect_upload_artifacts_offers_root_only() {
        // Fetched dependencies are mirrored separately (bytes + provenance + their
        // own verdict) via the uploader's dependency path, so this offers only the
        // scanned file itself — a local artifact hopper may never have seen.
        let arts = collect_upload_artifacts(
            Path::new("/tmp/proj.tgz"),
            &"a".repeat(64),
            10,
            "scan+test",
            None,
            None,
        );

        assert_eq!(arts.len(), 1, "only the scanned file is offered here");
        assert_eq!(arts[0].sha256, "a".repeat(64));
        assert!(matches!(
            arts[0].bytes,
            crate::upload::ArtifactBytes::File(_)
        ));
        assert!(
            !arts[0].backfill,
            "root file's thin sidecar is not backfilled"
        );
        assert_eq!(arts[0].filename, "proj.tgz", "filename is the file's name");
    }

    #[test]
    fn collect_upload_artifacts_backfills_preserved_root_provenance() {
        let provenance = crate::provenance::RegistryProvenance::from_json(
            br#"{"record":{"ecosystem":"npm","name":"proj","version":"1.0.0"},"sources":[{"url":"https://registry.example/proj","status":200,"body":{"provider_only":42}}]}"#,
        )
        .unwrap();
        let arts = collect_upload_artifacts(
            Path::new("/tmp/proj.tgz"),
            &"a".repeat(64),
            10,
            "scan+test",
            Some(&provenance),
            None,
        );
        let sidecar: serde_json::Value = serde_json::from_slice(&arts[0].sidecar).unwrap();
        assert!(arts[0].backfill);
        assert_eq!(sidecar["registry"]["raw"][0]["body"]["provider_only"], 42);
    }

    fn fetch_record(locator: &str, resolved: &str) -> fletch::fetch::FetchRecord {
        serde_json::from_value(serde_json::json!({
            "locator": locator,
            "resolved_url": resolved,
            "outcome": "ok",
        }))
        .expect("minimal FetchRecord")
    }

    #[test]
    fn fetched_purl_root_carries_package_identity() {
        let rec = fetch_record(
            "pkg:npm/lodash@4.17.21",
            "https://registry.npmjs.org/lodash/-/lodash-4.17.21.tgz",
        );
        let arts = collect_upload_artifacts(
            Path::new("pkg:npm/lodash@4.17.21"),
            "aa11",
            42,
            "scan+test",
            None,
            Some(&rec),
        );
        let art = &arts[0];
        assert!(art.backfill, "a PURL identity is worth backfilling");
        assert_eq!(
            art.filename, "lodash-4.17.21.tgz",
            "named from the fetch URL"
        );
        assert!(
            matches!(&art.bytes, ArtifactBytes::Cached { locator } if locator == "pkg:npm/lodash@4.17.21"),
            "fetched root loads from the blob cache, not the display label"
        );
        let sidecar: serde_json::Value = serde_json::from_slice(&art.sidecar).unwrap();
        assert_eq!(sidecar["package"]["purl"], "pkg:npm/lodash@4.17.21");
        assert_eq!(
            sidecar["fetch"]["url"],
            "https://registry.npmjs.org/lodash/-/lodash-4.17.21.tgz"
        );
        assert_eq!(sidecar["artifact"]["filename"], "lodash-4.17.21.tgz");
    }

    /// A capture record beside a scanned file is written by whoever supplied
    /// the file, so it must not name the package hopper files these bytes under.
    #[test]
    fn local_root_ignores_a_capture_record_beside_it() {
        let dir = tempfile::tempdir().expect("tempdir");
        let artifact = dir.path().join("evil-1.0.0.tgz");
        std::fs::write(&artifact, b"bytes").expect("write artifact");
        std::fs::write(
            dir.path().join("evil-1.0.0.tgz.forage.json"),
            serde_json::json!({
                "schema_version": "1.0",
                "artifact": {"filename": "evil-1.0.0.tgz", "sha256": "CC33", "size_bytes": 5},
                "package": {"purl": "pkg:npm/lodash@4.17.21", "ecosystem": "javascript"},
                "fetch": {
                    "collector": "forager",
                    "category": "submitted",
                    "at": "2026-09-08T10:06:05Z",
                    "url": "https://registry.npmjs.org/lodash/-/lodash-4.17.21.tgz",
                },
            })
            .to_string(),
        )
        .expect("write sidecar");

        let arts = collect_upload_artifacts(&artifact, "cc33", 5, "scan+test", None, None);
        let art = &arts[0];
        assert!(!art.backfill);
        let sidecar: serde_json::Value = serde_json::from_slice(&art.sidecar).unwrap();
        assert_eq!(sidecar["fetch"]["collector"], "scan+test");
        assert!(sidecar.get("package").is_none());
    }

    #[test]
    fn local_root_without_a_sidecar_still_uploads_a_thin_record() {
        let dir = tempfile::tempdir().expect("tempdir");
        let artifact = dir.path().join("plain.bin");
        std::fs::write(&artifact, b"bytes").expect("write artifact");
        let arts = collect_upload_artifacts(&artifact, "dd44", 5, "scan+test", None, None);
        assert!(!arts[0].backfill);
        let sidecar: serde_json::Value = serde_json::from_slice(&arts[0].sidecar).unwrap();
        assert_eq!(sidecar["fetch"]["collector"], "scan+test");
        assert!(sidecar.get("package").is_none());
    }

    /// A release asset is served from a signed link that expires within the
    /// hour and names the file by a UUID. hopper is told the release instead.
    #[test]
    fn github_release_root_is_credited_to_its_release() {
        let asked =
            "https://github.com/xalgord/xalgorix/releases/latest/download/xalgorix-linux-amd64";
        let tagged =
            "https://github.com/xalgorix/xalgorix/releases/download/v4.6.239/xalgorix-linux-amd64";
        let mut rec = fetch_record(asked, asked);
        rec.redirects = vec![asked.to_string(), tagged.to_string()];
        rec.final_url = Some(
            "https://release-assets.githubusercontent.com/github-production-release-asset/1180642359/a0e99ebe-6675-4a33-8552-f9e0e978af7b?sp=r&sig=x%3D&jwt=y".to_string(),
        );
        let arts =
            collect_upload_artifacts(Path::new(asked), "bb22", 7, "scan+test", None, Some(&rec));
        let art = &arts[0];
        assert_eq!(art.filename, "xalgorix-linux-amd64");
        let sidecar: serde_json::Value = serde_json::from_slice(&art.sidecar).unwrap();
        assert_eq!(sidecar["fetch"]["url"], tagged);
        assert_eq!(
            sidecar["package"]["purl"],
            "pkg:github/xalgorix/xalgorix@v4.6.239"
        );
    }

    #[test]
    fn fetched_url_root_has_no_package_slot() {
        let rec = fetch_record(
            "https://example.com/tool.zip",
            "https://example.com/tool.zip",
        );
        let arts = collect_upload_artifacts(
            Path::new("https://example.com/tool.zip"),
            "bb22",
            7,
            "scan+test",
            None,
            Some(&rec),
        );
        let art = &arts[0];
        assert!(
            !art.backfill,
            "a bare URL fetch carries no registry identity"
        );
        assert_eq!(art.filename, "tool.zip");
        let sidecar: serde_json::Value = serde_json::from_slice(&art.sidecar).unwrap();
        assert!(
            sidecar.get("package").is_none(),
            "no PURL, no package claim"
        );
        assert_eq!(sidecar["fetch"]["url"], "https://example.com/tool.zip");
    }

    #[test]
    fn hostile_redirect_targets_cannot_shape_the_stored_filename() {
        use super::{MAX_ARTIFACT_FILENAME, artifact_filename};

        // A redirect picks the final URL, so every one of these is reachable by
        // an attacker who controls (or compromises) the server we fetch from.
        for (url, expect) in [
            // Encoded separators a consumer might decode back into a path.
            (
                "https://e.com/..%2f..%2fetc%2fpasswd",
                "_2f.._2fetc_2fpasswd",
            ),
            // Windows separators in the final segment.
            ("https://e.com/a\\..\\..\\system32\\x.dll", "x.dll"),
            // Bare path components.
            ("https://e.com/..", "artifact"),
            ("https://e.com/.", "artifact"),
            // A right-to-left override disguising the real extension.
            ("https://e.com/invoice\u{202e}gpj.exe", "invoice_gpj.exe"),
            // Control characters that would forge a log line.
            ("https://e.com/a\nb\rc", "a_b_c"),
            // Leading dash reads as a flag; leading dot hides the file.
            ("https://e.com/-rf", "rf"),
            ("https://e.com/.ssh", "ssh"),
            // A source archive is named by its repository and ref.
            (
                "https://codeload.github.com/o/agent-skills/zip/refs/heads/main",
                "o-agent-skills-main.zip",
            ),
            (
                "https://codeload.github.com/o/r/tar.gz/refs/tags/v1.0.5",
                "o-r-v1.0.5.tar.gz",
            ),
            (
                "https://codeload.github.com/o/r/tar.gz/HEAD",
                "o-r-HEAD.tar.gz",
            ),
            // One with no ref is named by its locator, like any URL ending in `/`.
            ("https://codeload.github.com/o/r/zip/refs/heads/", "x-1"),
            // Ordinary names are untouched.
            ("https://e.com/lodash-4.17.21.tgz", "lodash-4.17.21.tgz"),
            ("https://e.com/x_1+2~3.tar.gz", "x_1+2~3.tar.gz"),
        ] {
            assert_eq!(artifact_filename(url, "pkg:npm/x@1"), expect, "url {url:?}");
        }

        // Length is bounded regardless of what the server sends.
        let long = format!("https://e.com/{}", "a".repeat(4096));
        assert_eq!(artifact_filename(&long, "").len(), MAX_ARTIFACT_FILENAME);

        // A hostile locator gets the same treatment when no URL resolved.
        assert_eq!(artifact_filename("", "pkg:npm/../../etc@1"), "etc-1");
    }

    #[test]
    fn local_root_keeps_thin_sidecar_and_disk_bytes() {
        let arts = collect_upload_artifacts(
            Path::new("/tmp/sample.exe"),
            "cc33",
            1,
            "scan+test",
            None,
            None,
        );
        let art = &arts[0];
        assert!(!art.backfill);
        assert_eq!(art.filename, "sample.exe");
        assert!(matches!(&art.bytes, ArtifactBytes::File(p) if p == Path::new("/tmp/sample.exe")));
        let sidecar: serde_json::Value = serde_json::from_slice(&art.sidecar).unwrap();
        assert!(sidecar.get("package").is_none());
        assert_eq!(sidecar["fetch"]["url"], "");
    }

    #[test]
    fn upload_root_with_source_url_sets_fetch_url_and_backfills() {
        let arts = collect_upload_artifacts_with_source_url(
            Path::new("/tmp/i"),
            "dd44",
            42,
            "scan+test",
            None,
            None,
            Some("http://113.94.58.151:7431/i"),
        );
        let art = &arts[0];
        assert!(art.backfill, "an observed source URL is worth backfilling");
        assert_eq!(art.filename, "i");
        let sidecar: serde_json::Value = serde_json::from_slice(&art.sidecar).unwrap();
        assert_eq!(sidecar["fetch"]["url"], "http://113.94.58.151:7431/i");
    }
}
