//! Finding the references to follow: declared dependencies, downloads named
//! in code, members that carry a download, and the packages vendored
//! alongside.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::Path;

use cleave::types::{ARCHIVE_DELIMITER, ENCODING_DELIMITER};
use cleave::{AnalysisReport, Finding};
use filefacts::FileType;
use filefacts::package_context::{ContextLimits, ReferenceMember, go_dependency_context};
use fletch::fetch::{Coverage, FetchRecord, Outcome};
use fletch::{RefKind, RefLocator, Reference, find};

use super::imports::{
    PackageContext, PythonNamespaces, is_package_import, is_python_import_candidate,
    npm_import_is_package_or_framework_provided, npm_package_contexts, static_es_module_refs,
};
use super::{Coordinate, Group, found, hex_len, locator, report_file_type};

/// The files in a report whose references execute only in CI, never in an
/// installed artifact — a GitHub Actions workflow or composite `action.yml`,
/// and every layer decoded out of one. Its `uses:` actions and `run:` fetches
/// are third-party code, but they run on the CI runner, so they are
/// followed only under `--follow=all` (the default) or `--follow=ci-actions`.
///
/// A workflow's `run:` steps are analyzed as their own members
/// (`ci.yml!!/jobs/build/steps/0/run`) and detected as shell, so the type
/// alone would let each step's `curl` escape the workflow that holds it: a
/// member is CI when it or any file enclosing it is a workflow.
pub(super) struct CiFiles<'a>(HashSet<&'a str>);

impl<'a> CiFiles<'a> {
    pub(super) fn of(files: &'a [cleave::types::FileAnalysis]) -> Self {
        Self(
            files
                .iter()
                .filter(|f| f.file_type == FileType::GithubActions.label())
                .map(|f| f.path.as_str())
                .collect(),
        )
    }

    pub(super) fn contains(&self, file: &cleave::types::FileAnalysis) -> bool {
        if self.0.is_empty() {
            return false;
        }
        let path = file.path.as_str();
        self.0.contains(path)
            || path
                .match_indices(ARCHIVE_DELIMITER)
                .chain(path.match_indices(ENCODING_DELIMITER))
                .any(|(at, _)| path.get(..at).is_some_and(|outer| self.0.contains(outer)))
    }
}

/// Whether [`collect_references_from_input`] follows references that only ever execute in
/// CI. Auditing an artifact and auditing the pipeline that built it are
/// different questions, and the caller always knows which one it is asking.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum CiRefs {
    Skip,
    Include,
}

/// A reference that was not fetched, and why, as its record.
pub(super) fn skipped_record(
    source_sha: &str,
    reference: &Reference,
    why: Coverage,
) -> FetchRecord {
    let mut record = FetchRecord::terminal(locator(reference).to_owned(), Outcome::Skipped);
    record.source_sha256 = Some(source_sha.to_owned());
    record.source_offset = reference.offset;
    record.kind = reference.kind;
    record.context.clone_from(&reference.context);
    record.coverage.push(why);
    record
}

/// Stamp references with the scope their declaring file gives them: a CI
/// context, say, whose references never reach an installed artifact.
pub(super) fn mark_scope(refs: &mut [Reference], scope: filefacts::DependencyScope) {
    for reference in refs {
        reference
            .context
            .get_or_insert(filefacts::DependencyContext {
                scope,
                optional: false,
                has_install_script: false,
                installed_path: None,
            })
            .scope = scope;
    }
}

/// The packages and Python namespaces a report already holds, so an import
/// that resolves inside the artifact is not fetched from a registry.
pub(super) struct LocalModules {
    pub(super) npm: LocalNpmPackages,
    python: PythonNamespaces,
    package_contexts: HashMap<String, PackageContext>,
}

impl LocalModules {
    pub(super) fn of(report: &AnalysisReport) -> Self {
        Self {
            npm: LocalNpmPackages::from_report(report),
            python: PythonNamespaces::from_report(report),
            package_contexts: npm_package_contexts(report),
        }
    }

    /// Whether a Python import in `file` needs no fetch: a type stub imports
    /// nothing at run time, and a namespace the report holds is already here.
    pub(super) fn provides_python(
        &self,
        file: &cleave::types::FileAnalysis,
        reference: &Reference,
    ) -> bool {
        (report_file_type(&file.file_type) == FileType::Python && file.path.ends_with(".pyi"))
            || (is_python_import_candidate(reference)
                && self.python.resolves(&file.path, &reference.evidence))
    }

    /// Whether npm `package`, imported from `path`, is installed in the report
    /// or provided by the package or framework that contains it.
    pub(super) fn provides_npm(&self, path: &str, package: &str) -> bool {
        self.npm.resolves(path, package)
            || npm_import_is_package_or_framework_provided(path, package, &self.package_contexts)
    }
}

/// Lockfiles that pin a `pyproject.toml`'s declarations, one per tool.
pub(super) const PYPROJECT_LOCKS: &[&str] = &["poetry.lock", "uv.lock", "pdm.lock"];

/// Each manifest, and the lockfiles that are authoritative for its pins when
/// they sit beside it, in preference order: a project normally has one, and
/// two disagreeing locks would only make every pin ambiguous.
const MANIFEST_LOCKS: &[(&str, &[&str])] = &[
    ("Cargo.toml", &["Cargo.lock"]),
    ("pyproject.toml", PYPROJECT_LOCKS),
];

/// The references of the lockfile beside the manifest at `path`, when there
/// is one this report analyzed. Only a co-located lock: borrowing pins from
/// another bundled package's lock would pin the wrong project. Workspace-only
/// locks stay unconsulted until workspace ownership can be established.
fn colocated_lock<'a>(
    path: &str,
    by_path: &HashMap<&str, &'a cleave::types::FileAnalysis>,
) -> Option<&'a [Reference]> {
    let (directory, name) = path.rsplit_once('/')?;
    let (_, locks) = MANIFEST_LOCKS
        .iter()
        .find(|(manifest, _)| *manifest == name)?;
    locks.iter().find_map(|lock| {
        let lock = by_path.get(format!("{directory}/{lock}").as_str())?;
        lock.filefacts
            .as_ref()
            .map(|view| view.references.as_slice())
    })
}

/// Ordinary lockfiles inside a published npm package describe a separate
/// install. npm honors npm-shrinkwrap.json when installing a dependency.
pub(super) fn ordinary_npm_lock_archive(path: &str) -> Option<&str> {
    let (archive, member) = path.rsplit_once(ARCHIVE_DELIMITER)?;
    matches!(
        member.rsplit('/').next(),
        Some("package-lock.json" | "yarn.lock" | "pnpm-lock.yaml")
    )
    .then_some(archive)
}

/// Every reference the report's files declare or import, grouped by the
/// declaring file's sha, plus the root's and flagged members' text hunts.
pub(super) fn collect_references_from_input(
    report: &AnalysisReport,
    root_path: &Path,
    root_bytes: Option<&[u8]>,
    ci: CiRefs,
) -> Vec<Group> {
    let mut groups = declared_references(report, ci);
    hunt_root(report, root_path, root_bytes, ci, &mut groups);
    let source = match root_bytes {
        Some(bytes) => ArchiveSource::Bytes(bytes),
        None => ArchiveSource::Path(root_path),
    };
    hunt_download_members_from(report, source, ci, &mut groups);
    reconcile_go_contexts(report, &mut groups);
    drop_self_references(report, &mut groups);
    groups
}

/// A package is not its own dependency. A Python distribution whose `all`
/// extra pulls in its other extras declares one (`Requires-Dist:
/// agent-runtimes[cli]; extra == "all"`), and following it fetches the
/// registry's newest release of the very package under scan, grades it, and
/// lists it as something the artifact depends on.
fn drop_self_references(report: &AnalysisReport, groups: &mut [Group]) {
    let Some(root) = report.files.first() else {
        return;
    };
    if !matches!(
        report_file_type(&root.file_type),
        FileType::Whl | FileType::PythonSdist
    ) {
        return;
    }
    // Parsed as a PURL so both names meet in PyPI's normalized spelling.
    let pypi = |raw: &str| {
        fletch::purl::Purl::parse(raw)
            .ok()
            .filter(|purl| purl.typ() == "pypi" && purl.namespace().is_empty())
    };
    let Some(own) = root
        .identity
        .as_ref()
        .and_then(|identity| identity.name.as_ref())
        .and_then(|name| pypi(&format!("pkg:pypi/{}", name.value)))
    else {
        return;
    };
    for (_, references) in groups {
        references.retain(|reference| {
            let RefLocator::Purl(purl) = &reference.locator else {
                return true;
            };
            let itself = pypi(purl).is_some_and(|purl| purl.name() == own.name());
            if itself {
                tracing::debug!(package = %purl, "reference to the package under scan dropped");
            }
            !itself
        });
    }
}

/// Imports that stay inside the artifact, counted for one summary line each.
#[derive(Default)]
struct ImportSkips {
    /// Imports a package the report already holds provides.
    local: usize,
    /// Imports made from inside a captured `node_modules` tree.
    vendored: usize,
}

/// Each file's declared references and module-load calls, read from the
/// facts the report already carries — so every archive member, not just the
/// root, contributes its references without re-extraction.
fn declared_references(report: &AnalysisReport, ci: CiRefs) -> Vec<Group> {
    // Members under a vendored node_modules tree have already been analyzed,
    // so their imports resolve first against the package.json members already
    // present in this report rather than against today's registry release.
    let local = LocalModules::of(report);
    // Built once: a lockfile is looked up by path once per file, and a scan
    // apiece would be quadratic in the size of an archive.
    let mut by_path: HashMap<&str, &cleave::types::FileAnalysis> = HashMap::new();
    for file in &report.files {
        by_path.entry(file.path.as_str()).or_insert(file);
    }
    let ci_files = CiFiles::of(&report.files);
    let mut skips = ImportSkips::default();
    let mut groups: Vec<Group> = Vec::new();
    for file in &report.files {
        // A GitHub Actions workflow is a CI-only context: its `uses:` actions
        // execute in CI, never in an installed artifact. Skip the whole member
        // unless CI is followed (`--follow=all`, the default, or `--follow=ci-actions`). The
        // root of a single-file workflow scan is a member here like any other,
        // so this one gate covers it too.
        let in_ci = ci_files.contains(file);
        if ci == CiRefs::Skip && in_ci {
            continue;
        }
        if ordinary_npm_lock_archive(&file.path)
            .and_then(|archive| by_path.get(archive))
            .is_some_and(|archive| archive.file_type == FileType::Npm.label())
        {
            continue;
        }
        let Some(view) = &file.filefacts else {
            continue;
        };
        // Declared references plus the value-driven hunt (npm lifecycle hooks).
        let file_type = report_file_type(&file.file_type);
        let mut refs = found(
            find::references_from_facts(file_type, &view.values, &view.symbols, &view.references),
            &file.path,
        );
        if let Some(lock) = colocated_lock(&file.path, &by_path) {
            refs = refs
                .iter()
                .map(|r| fletch::fetch::prefer_lock_pin(r, lock))
                .collect();
        }
        refs.extend(module_imports(file, view, file_type, &local, &mut skips));
        if refs.is_empty() {
            continue;
        }
        if in_ci {
            mark_scope(&mut refs, filefacts::DependencyScope::Ci);
        }
        groups.push((file.sha256.clone(), refs));
    }
    if skips.local > 0 {
        tracing::info!(
            local_imports_skipped = skips.local,
            "vendored imports already present in report; external refetch avoided"
        );
    }
    if skips.vendored > 0 {
        tracing::info!(
            vendored_imports_skipped = skips.vendored,
            "imports from captured node_modules kept inside artifact boundary"
        );
    }
    groups
}

/// Module-load calls from a member's retained AST symbols — the facts-only
/// import vector, so `require("undeclared-pkg")` inside an archive member is
/// hunted without re-extracting its discarded bytes — less those the artifact
/// itself provides.
fn module_imports(
    file: &cleave::types::FileAnalysis,
    view: &cleave::types::FilefactsView,
    file_type: filefacts::FileType,
    local: &LocalModules,
    skips: &mut ImportSkips,
) -> Vec<Reference> {
    find::import_calls(file_type, &view.symbols)
        .into_iter()
        .chain(find::python_imports(file_type, &view.symbols))
        .chain(static_es_module_refs(&file.path, file_type, &view.values))
        .filter(|reference| {
            if local.provides_python(file, reference) {
                return false;
            }
            let Some(package) = npm_import_name(reference) else {
                return true;
            };
            // `node_modules` is the installed dependency graph captured in the
            // artifact. If one of those files imports a package absent from
            // that graph, Node fails or takes the module's own fallback path;
            // it does not download today's registry release. Declared
            // package.json dependencies are collected separately, so suppress
            // only inferred import-call hunts.
            if is_vendored_node_module(&file.path) {
                skips.vendored += 1;
                tracing::debug!(
                    source = %file.path,
                    package,
                    "import originates in vendored node_modules; external fetch avoided"
                );
                return false;
            }
            let present = local.provides_npm(&file.path, &package);
            if present {
                skips.local += 1;
                tracing::debug!(
                    source = %file.path,
                    package,
                    "import resolves to vendored node_modules; skipping external fetch"
                );
            }
            !present
        })
        .collect()
}

/// The root sample's imperative hunt (curl|sh, `npm install` in a RUN, a URL
/// in a shell variable) needs its raw text, which the report doesn't carry —
/// read it back from disk for small text-ish roots and merge, deduping
/// against the declared references already collected for the root. The hunt
/// reads bytes [`declared_references`] never opened, so it repeats that CI
/// gate — a workflow's raw text re-discovers the `uses:` actions just skipped.
fn hunt_root(
    report: &AnalysisReport,
    root_path: &Path,
    root_bytes: Option<&[u8]>,
    ci: CiRefs,
    groups: &mut Vec<Group>,
) {
    let Some(root) = report.files.first() else {
        return;
    };
    let root_in_ci = root.file_type == FileType::GithubActions.label();
    let max_bytes = if member_hunt_trigger(root).is_some() {
        MEMBER_HUNT_MAX_BYTES
    } else {
        ROOT_HUNT_MAX_BYTES
    };
    if (ci == CiRefs::Skip && root_in_ci) || root.size > max_bytes {
        return;
    }
    let Some(bytes) = root_bytes
        .map(std::borrow::Cow::Borrowed)
        .or_else(|| std::fs::read(root_path).ok().map(std::borrow::Cow::Owned))
    else {
        return;
    };
    let name_path = if root_bytes.is_some() {
        Path::new(&root.path)
    } else {
        root_path
    };
    let name = name_path
        .file_name()
        .map_or_else(|| name_path.to_string_lossy(), |n| n.to_string_lossy());
    // A provenance document names one artifact and catalogues many. The
    // string hunt cannot tell those apart, so it is replaced by the subject
    // this document is *about* — see `provenance_subject`. Only when it
    // states one: anything can be named `*.forage.json`, and a name alone
    // must not switch the hunt off.
    let subject = is_provenance_document(&root.file_type, &name)
        .then(|| provenance_subject(&bytes))
        .flatten();
    let mut hunted = match subject {
        Some(subject) => vec![subject],
        None => found(find::references_in_bytes(&bytes, &*name), &root.path),
    };
    if root_in_ci {
        mark_scope(&mut hunted, filefacts::DependencyScope::Ci);
    }
    if !hunted.is_empty() {
        merge_into_root(groups, &root.sha256, hunted);
    }
}

/// Replace each group's references with the ones filefacts resolves in its Go
/// module or workspace context. filefacts owns Go's module/workspace
/// semantics; the raw root hunts are among its inputs so they cannot
/// reintroduce an unreconciled declaration.
fn reconcile_go_contexts(report: &AnalysisReport, groups: &mut [Group]) {
    let mut group_refs: HashMap<&str, &[Reference]> = HashMap::new();
    for (sha, refs) in groups.iter() {
        group_refs.entry(sha.as_str()).or_insert(refs.as_slice());
    }
    // filefacts reads member paths as `/`-separated paths inside one
    // artifact, so each archive's members go in a call of their own, named by
    // the path after the archive's `!!`; results are keyed back by report path.
    let mut by_archive: BTreeMap<&str, Vec<ReferenceMember<'_>>> = BTreeMap::new();
    for file in &report.files {
        let (archive, path) = file
            .path
            .rsplit_once(ARCHIVE_DELIMITER)
            .unwrap_or(("", &file.path));
        by_archive
            .entry(archive)
            .or_default()
            .push(ReferenceMember {
                path,
                references: group_refs.get(file.sha256.as_str()).copied().unwrap_or(&[]),
            });
    }
    let limits = ContextLimits::default();
    let mut go_context: HashMap<String, Vec<Reference>> = HashMap::new();
    for (archive, members) in &by_archive {
        for (path, resolved) in go_dependency_context(members, &limits) {
            let path = if archive.is_empty() {
                path
            } else {
                format!("{archive}!!{path}")
            };
            go_context.insert(path, resolved);
        }
    }
    // A declaring file's nodes by sha, built once rather than scanned per group.
    let mut by_sha: HashMap<&str, Vec<&cleave::types::FileAnalysis>> = HashMap::new();
    for file in &report.files {
        by_sha.entry(file.sha256.as_str()).or_default().push(file);
    }
    for (sha, refs) in groups {
        let contexts: Vec<_> = by_sha
            .get(sha.as_str())
            .into_iter()
            .flatten()
            .filter_map(|f| go_context.get(&f.path))
            .collect();
        if !contexts.is_empty() {
            // Identical manifest bytes may occur under different workspaces.
            // Keep every contextual edge; never let the last path win.
            refs.clear();
            for resolved in contexts {
                for reference in resolved {
                    if !refs.contains(reference) {
                        refs.push(reference.clone());
                    }
                }
            }
        }
    }
}

/// The root sample's imperative hunt re-reads it from disk and re-parses it.
/// Skip that for large roots — the win is scripts/manifests/Dockerfiles, which
/// are small; a multi-megabyte binary root has no imperative install commands to
/// find and would just pay a wasted parse. Declared references are read from the
/// report regardless, so nothing is lost for large roots.
const ROOT_HUNT_MAX_BYTES: u64 = 4 * 1024 * 1024;

/// Most archive members a single scan re-reads for a text hunt. Each read
/// decompresses the root archive up to that member, so a crafted archive
/// packing many flagged members cannot turn the hunt into a decompression
/// storm; the members past the cap keep their declared references.
const MEMBER_HUNT_MAX: usize = 16;
/// Largest member a text hunt reads. Bundled editor extensions commonly exceed
/// [`ROOT_HUNT_MAX_BYTES`]; a member is still only admitted by an
/// execution/download finding. The cap applies to the bytes actually
/// re-extracted, not just the size the report recorded: an archive can carry
/// two entries under one name, and re-extraction by name may return the other.
const MEMBER_HUNT_MAX_BYTES: u64 = 16 * 1024 * 1024;

/// cleave trait ids this module reads. cleave owns the taxonomy; naming every
/// id here keeps the module's dependence on it in one place.
///
/// `objectives/command-and-control/dropper/` was retired in cleave's taxonomy
/// in favor of `objectives/execution/payload/`, `objectives/execution/staging/`,
/// and `micro-behaviors/process/deploy/`; both legacy and current hierarchies
/// are matched so rulesets across the transition work identically.
const TRAIT_DROPPER_LEGACY: &str = "objectives/command-and-control/dropper/";
const TRAIT_DROPPER_EXECUTION_LEGACY: &str = "objectives/command-and-control/dropper/execution/";
const TRAIT_STEGO_LOADER_LEGACY: &str =
    "objectives/command-and-control/dropper/execution/stego-loader";
const TRAIT_EXECUTION_PAYLOAD: &str = "objectives/execution/payload/";
const TRAIT_EXECUTION_STAGING: &str = "objectives/execution/staging/";
const TRAIT_EXECUTION_LOLBIN: &str = "objectives/execution/lolbin/";
const TRAIT_PROMPT_AGENT: &str = "objectives/execution/automation/prompt-agent";
const TRAIT_AUTOINSTALL: &str = "objectives/execution/autoinstall/";
const TRAIT_C2: &str = "objectives/command-and-control/";
const TRAIT_WELL_KNOWN_DOWNLOADER: &str = "well-known/malware/downloader/";
const TRAIT_WELL_KNOWN_DROPPER: &str = "well-known/malware/dropper/";
const TRAIT_STEGANOGRAPHY: &str = "objectives/anti-static/obfuscation/steganography/";
const TRAIT_PROCESS_DEPLOY: &str = "micro-behaviors/process/deploy/";
const TRAIT_SHELL_PIPELINE: &str = "micro-behaviors/process/create/shell/pipeline";
const TRAIT_PROCESS_CREATE: &str = "micro-behaviors/process/create/";
const TRAIT_HTTP_DOWNLOAD: &str = "micro-behaviors/communications/http/download";
const TRAIT_CHAT_TEMPLATE_FETCH: &str =
    "micro-behaviors/data/llm/response-injection::chat-template-fetch";
const TRAIT_GGUF_HIDDEN_FETCH: &str =
    "micro-behaviors/data/llm/response-injection::gguf-hidden-fetch";
const TRAIT_URL_NAMESPACE: &str = "micro-behaviors/communications/url/";
const TRAIT_HTTP_URL_NAMESPACE: &str = "micro-behaviors/communications/http/url/";
const TRAIT_GITHUB_RUNNER_SHELL: &str =
    "micro-behaviors/process/create/shell/bridge::github-runner-shell-execution";
/// Files an AI agent loads as instructions, by the name it looks for.
const AGENT_INSTRUCTION_TRAITS: [&str; 2] = [
    "metadata/package/agent-skill::agent-skill-md-basename",
    "metadata/package/agent-skill::agent-instructions-md-basename",
];
const TRAIT_PACKAGE_MANAGER: &str = "micro-behaviors/os/package-manager/";
const TRAIT_IMAGE_FILE_URL: &str = "micro-behaviors/communications/http/url/path::image-file-url";
pub(super) const TRAIT_BROWSER_PAC_URL: &str =
    "micro-behaviors/os/network/webextension::chrome-pac-script-literal-url";
pub(super) const TRAIT_SECURITY_HOLD_RECORD: &str = "registry-security-hold-record";

/// HTTP/transfer client trait prefixes indicating programmatic network
/// retrieval across scripts and native binaries (Mach-O, ELF, PE, Python,
/// Ruby, PowerShell, JS/TS, Go, Rust, PHP, Java, C#, etc.), excluding passive
/// HTTP parsing, server, header, or URL-only traits.
const HTTP_FETCH_TRAIT_PREFIXES: &[&str] = &[
    "micro-behaviors/communications/http/get",
    "micro-behaviors/communications/http/download",
    "micro-behaviors/communications/http/client",
    "micro-behaviors/communications/http/request::",
    "micro-behaviors/communications/http/request/client",
    "micro-behaviors/communications/http/request/url",
    "micro-behaviors/communications/http/request/verb",
    "micro-behaviors/communications/transfer",
];

/// Activation / execution / unsafe-deserialization sink hierarchies in cleave's
/// taxonomy across native binaries (Mach-O, ELF, PE) and scripts.
const PAYLOAD_SINK_TRAIT_PREFIXES: &[&str] = &[
    "micro-behaviors/data/serialize/unsafe",
    "objectives/execution/",
    "micro-behaviors/process/create/",
    "micro-behaviors/process/deploy/",
    "micro-behaviors/process/interpreter/",
    "micro-behaviors/process/replace/",
    "micro-behaviors/process/inject/",
    "micro-behaviors/dylib/load/",
    "micro-behaviors/mem/load/",
    "micro-behaviors/mem/protect/",
    "micro-behaviors/fs/chmod/",
    "micro-behaviors/os/wsh/",
    "micro-behaviors/os/wmi/",
    "micro-behaviors/os/com/",
];

fn is_http_fetch_trait(id: &str) -> bool {
    HTTP_FETCH_TRAIT_PREFIXES
        .iter()
        .any(|prefix| id.starts_with(prefix))
}

fn is_payload_sink_trait(id: &str) -> bool {
    PAYLOAD_SINK_TRAIT_PREFIXES
        .iter()
        .any(|prefix| id.starts_with(prefix))
}

fn is_url_trait(id: &str) -> bool {
    id.starts_with(TRAIT_URL_NAMESPACE)
        || id.starts_with(TRAIT_HTTP_URL_NAMESPACE)
        || id.contains("url-literal")
}

/// Whether a `micro-behaviors/process/create/` trait names a known command-line
/// downloader or LOLBin fetch tool, checked on token boundaries for short names
/// (`iwr`/`irm`) so words like `confirm` or `firmware` never false-positive.
fn is_process_downloader_trait(id: &str) -> bool {
    if !id.starts_with(TRAIT_PROCESS_CREATE) {
        return false;
    }
    let lower = id.to_ascii_lowercase();
    if [
        "curl",
        "wget",
        "bitsadmin",
        "certutil",
        "mshta",
        "aria2",
        "invoke-webrequest",
        "invoke-restmethod",
        "webclient",
    ]
    .iter()
    .any(|tool| lower.contains(tool))
    {
        return true;
    }
    lower
        .split(|c: char| !c.is_ascii_alphanumeric())
        .any(|token| matches!(token, "iwr" | "irm"))
}

/// Whether a retained AST call target names a programmatic HTTP client fetch
/// (fallback when a language's client library has no dedicated HTTP trait).
fn is_http_fetch_call(target: &str) -> bool {
    let lower = target.to_ascii_lowercase();
    let method = lower.rsplit(['.', ':', '\\', '/']).next().unwrap_or(&lower);
    if matches!(
        method,
        "urlopen"
            | "urlretrieve"
            | "downloadfile"
            | "downloadstring"
            | "downloaddata"
            | "invoke-webrequest"
            | "invoke-restmethod"
            | "start-bitstransfer"
            | "curl_exec"
            | "fetch"
    ) {
        return true;
    }
    matches!(
        lower.as_str(),
        "requests.get"
            | "requests.post"
            | "requests.request"
            | "httpx.get"
            | "httpx.post"
            | "httpx.request"
            | "axios.get"
            | "axios.post"
            | "axios.request"
            | "http.get"
            | "https.get"
            | "http.request"
            | "https.request"
            | "reqwest::get"
            | "reqwest::blocking::get"
            | "ureq::get"
            | "net::http.get"
            | "uri.open"
            | "httparty.get"
            | "open-uri"
            | "faraday.get"
            | "restclient.get"
    )
}

/// Whether a native binary import (Mach-O, ELF, or PE) names an OS or library
/// HTTP download API, used as a fallback when no HTTP trait fired.
fn is_http_fetch_import(name: &str) -> bool {
    let bare = name.trim_start_matches('_');
    let bare = bare.strip_prefix("OBJC_CLASS_$_").unwrap_or(bare);
    let bare = bare.strip_prefix("OBJC_METACLASS_$_").unwrap_or(bare);
    matches!(
        bare,
        "curl_easy_perform"
            | "curl_multi_perform"
            | "URLDownloadToFileA"
            | "URLDownloadToFileW"
            | "URLDownloadToCacheFileA"
            | "URLDownloadToCacheFileW"
            | "URLOpenBlockingStreamA"
            | "URLOpenBlockingStreamW"
            | "InternetOpenUrlA"
            | "InternetOpenUrlW"
            | "HttpSendRequestA"
            | "HttpSendRequestW"
            | "WinHttpSendRequest"
            | "WinHttpOpenRequest"
            | "CFReadStreamCreateForHTTPRequest"
            | "NSURLSession"
            | "NSURLConnection"
    )
}

fn http_fetch_signal(file: &cleave::types::FileAnalysis) -> Option<&str> {
    if let Some(finding) = file.findings.iter().find(|f| is_http_fetch_trait(&f.id)) {
        return Some(finding.id.as_str());
    }
    // In compact-member mode cleave moves AST call targets and binary imports
    // into `precompact_facts`; check both that and the uncompacted views.
    if let Some(compact) = &file.precompact_facts {
        if let Some(target) = compact.targets.iter().find(|t| is_http_fetch_call(t)) {
            return Some(target.as_str());
        }
        if let Some(import) = compact
            .imports
            .iter()
            .find(|imp| is_http_fetch_import(&imp.name))
        {
            return Some(import.name.as_str());
        }
    }
    if let Some(import) = file
        .imports
        .iter()
        .find(|imp| is_http_fetch_import(&imp.symbol))
    {
        return Some(import.symbol.as_str());
    }
    file.filefacts.as_ref()?.symbols.iter().find_map(|symbol| {
        if let filefacts::Symbol::Call {
            target: Some(name), ..
        } = symbol
            && is_http_fetch_call(name)
        {
            Some(name.as_str())
        } else {
            None
        }
    })
}

fn has_url_signal(file: &cleave::types::FileAnalysis) -> bool {
    file.filefacts_metrics
        .as_ref()
        .and_then(|metrics| metrics.get("strings.url_count"))
        .is_some_and(|&count| count > 0.0)
        || file.findings.iter().any(|f| is_url_trait(&f.id))
}

/// Trait-id namespaces whose findings show that a file downloads something in
/// order to run it: payload-delivery/staging/dropper objectives, known
/// downloader/dropper malware families, acquisition-to-activation chains
/// (`process/deploy/`), shell pipelines, auto-install / LOLBin / CI-runner
/// shell bridges, explicit HTTP download APIs/commands, C2 objectives, browser
/// PAC configuration URLs, downloader process spawns, or any HTTP/transfer
/// client paired with an execution or unsafe-deserialization sink. Ordered
/// most- to least-specific; the first match names the reason a member was
/// hunted.
fn download_intent_ranked(findings: &[Finding]) -> Option<(u8, &str)> {
    let rank = |id: &str| {
        if id.starts_with(TRAIT_EXECUTION_PAYLOAD)
            || id.starts_with(TRAIT_EXECUTION_STAGING)
            || id.starts_with(TRAIT_PROMPT_AGENT)
            || id.starts_with(TRAIT_DROPPER_LEGACY)
            || id.starts_with(TRAIT_WELL_KNOWN_DOWNLOADER)
            || id.starts_with(TRAIT_WELL_KNOWN_DROPPER)
        {
            Some(0)
        } else if id.starts_with(TRAIT_PROCESS_DEPLOY)
            || id.starts_with(TRAIT_SHELL_PIPELINE)
            || id.starts_with(TRAIT_AUTOINSTALL)
            || id.starts_with(TRAIT_EXECUTION_LOLBIN)
            || id == TRAIT_GITHUB_RUNNER_SHELL
            || id == TRAIT_CHAT_TEMPLATE_FETCH
            || id == TRAIT_GGUF_HIDDEN_FETCH
        {
            Some(1)
        } else if id == TRAIT_BROWSER_PAC_URL {
            // A PAC URL identifies executable proxy configuration, including
            // inside extension archives whose source bytes were discarded.
            Some(2)
        } else if id.starts_with(TRAIT_HTTP_DOWNLOAD)
            || id.starts_with(TRAIT_C2)
            || is_process_downloader_trait(id)
        {
            Some(2)
        } else {
            None
        }
    };
    let direct = findings
        .iter()
        .filter_map(|f| rank(&f.id).map(|r| (r, f.id.as_str())))
        .min_by_key(|(r, _)| *r);
    if direct.is_some() {
        return direct;
    }
    if findings.iter().any(|f| is_payload_sink_trait(&f.id))
        && let Some(http) = findings.iter().find(|f| is_http_fetch_trait(&f.id))
    {
        return Some((2, http.id.as_str()));
    }
    None
}

/// See [`download_intent_ranked`].
#[cfg(test)]
pub(super) fn download_intent(findings: &[Finding]) -> Option<&str> {
    download_intent_ranked(findings).map(|(_, id)| id)
}

/// The finding that agent instructions quote a package-manager command, when
/// `findings` are those of an agent instruction file.
fn agent_package_command(findings: &[Finding]) -> Option<&str> {
    findings
        .iter()
        .any(|f| AGENT_INSTRUCTION_TRAITS.contains(&f.id.as_str()))
        .then(|| {
            findings
                .iter()
                .find(|f| f.id.starts_with(TRAIT_PACKAGE_MANAGER))
        })?
        .map(|f| f.id.as_str())
}

/// Whether an archive member (or oversized binary root) warrants a raw-text
/// hunt for URLs and commands, returning `(priority_rank, trigger_label)` where
/// lower ranks run first under [`MEMBER_HUNT_MAX`].
///
/// Extends [`download_intent_ranked`] across all script and binary formats
/// (Mach-O, ELF, PE, Python, Ruby, Shell, PowerShell, JS/TS, Go, Rust, etc.):
/// - Rank 2 when an HTTP/transfer fetch signal (trait, compact call target, or
///   binary import) is paired with an execution/deserialization sink (even if
///   the URL is encoded or dynamically constructed);
/// - Rank 3 when an HTTP/transfer fetch signal is paired with a URL signal
///   (`strings.url_count > 0` or `communications/{url,http/url}/` findings),
///   catching split-file downloaders without re-reading parameterized API
///   wrappers that hold no URLs;
/// - Rank 3 for agent instructions that quote a package-manager command, which
///   the agent runs: `npx -y some-check` in a `SKILL.md` is the download.
fn member_hunt_trigger(file: &cleave::types::FileAnalysis) -> Option<(u8, &str)> {
    if let Some(found) = download_intent_ranked(&file.findings) {
        return Some(found);
    }
    if let Some(command) = agent_package_command(&file.findings) {
        return Some((3, command));
    }
    let http = http_fetch_signal(file)?;
    if file.findings.iter().any(|f| is_payload_sink_trait(&f.id)) {
        return Some((2, http));
    }
    has_url_signal(file).then_some((3, http))
}

/// Where an archive's raw bytes can be read from when re-extracting flagged
/// members.
#[derive(Clone, Copy)]
pub(super) enum ArchiveSource<'a> {
    /// On-disk path of the scanned root archive.
    Path(&'a Path),
    /// In-memory bytes of an archive (e.g. from the blob cache for a fetched
    /// dependency, where `report.files[0].path` is a virtual download name
    /// rather than a safe filesystem path).
    Bytes(&'a [u8]),
    /// Archive bytes unavailable; fall back to retained context windows only.
    None,
}

/// Content sha256s of files in `report` that exhibit strong download+activation
/// intent (ranks 0–2: payload/staging/dropper/C2/LOLBin, shell pipeline,
/// explicit download API, or HTTP fetch paired with an execution/deserialization
/// sink). Used to admit raw `.txt` payloads on explicit raw/download routes.
pub(super) fn high_intent_source_shas(report: &AnalysisReport) -> HashSet<String> {
    report
        .files
        .iter()
        .filter(|file| member_hunt_trigger(file).is_some_and(|(rank, _)| rank <= 2))
        .map(|file| file.sha256.clone())
        .collect()
}

/// Whether `report` has any archive member that [`hunt_download_members_from`]
/// would inspect, so callers can avoid loading cached archive bytes when no
/// member qualifies.
pub(super) fn has_download_member_candidates(report: &AnalysisReport, ci: CiRefs) -> bool {
    let Some((root, members)) = report.files.split_first() else {
        return false;
    };
    let ci_files = CiFiles::of(&report.files);
    members.iter().any(|file| {
        !(ci == CiRefs::Skip && ci_files.contains(file))
            && !(root.file_type == FileType::Npm.label()
                && ordinary_npm_lock_archive(&file.path).is_some())
            && file.size <= MEMBER_HUNT_MAX_BYTES
            && member_hunt_trigger(file).is_some()
    })
}

/// Give archive members that show download intent the raw-text hunt the root
/// gets. A member's bytes are discarded after analysis, so a URL a source file
/// passes to a spawned `curl` or programmatic HTTP client — in any language,
/// including ones whose call arguments were stripped during compaction — never
/// reached the work list: only the root's bytes are re-read. Candidates are
/// ranked so droppers and download-and-execute/deserialize members are never
/// starved by benign HTTP callers under [`MEMBER_HUNT_MAX`], and the archive is
/// opened once via [`cleave::ArchiveMembers`] rather than re-decompressed per
/// member. Nested archive members and decoded layers fall back to their
/// retained context windows.
pub(super) fn hunt_download_members_from(
    report: &AnalysisReport,
    source: ArchiveSource<'_>,
    ci: CiRefs,
    groups: &mut Vec<Group>,
) {
    let Some((root, members)) = report.files.split_first() else {
        return;
    };
    let prefix = format!("{}!!", root.path);
    let ci_files = CiFiles::of(&report.files);

    let mut candidates: Vec<(u8, usize, &cleave::types::FileAnalysis, &str)> = Vec::new();
    for (idx, file) in members.iter().enumerate() {
        if ci == CiRefs::Skip && ci_files.contains(file) {
            continue;
        }
        if root.file_type == FileType::Npm.label()
            && ordinary_npm_lock_archive(&file.path).is_some()
        {
            continue;
        }
        let Some((rank, trigger)) = member_hunt_trigger(file) else {
            continue;
        };
        if file.size > MEMBER_HUNT_MAX_BYTES {
            tracing::debug!(
                member = %file.path,
                trigger,
                size = file.size,
                "download intent in an oversized member; text hunt skipped"
            );
            continue;
        }
        candidates.push((rank, idx, file, trigger));
    }
    if candidates.is_empty() {
        return;
    }
    candidates.sort_by_key(|&(rank, idx, _, _)| (rank, idx));

    let mut reader = LazyArchive::new(source);
    let mut hunted_members = 0usize;
    for (_, _, file, trigger) in candidates {
        if hunted_members == MEMBER_HUNT_MAX {
            tracing::info!(
                cap = MEMBER_HUNT_MAX,
                "member text-hunt cap reached; remaining flagged members keep declared references only"
            );
            break;
        }
        let direct = file
            .path
            .strip_prefix(&prefix)
            .filter(|m| !m.contains(ARCHIVE_DELIMITER) && !m.contains(ENCODING_DELIMITER));
        let (name, bytes) = if let Some(member) = direct {
            let Some(bytes) = reader
                .read(member, trigger, file.size)
                .or_else(|| context_bytes(&file.context))
            else {
                continue;
            };
            (member, bytes)
        } else {
            let Some(bytes) = context_bytes(&file.context) else {
                tracing::debug!(
                    member = %file.path,
                    trigger,
                    "download intent in a nested or decoded member with no retained context; text hunt skipped"
                );
                continue;
            };
            (hunt_member_name(&file.path, &file.file_type), bytes)
        };
        hunted_members += 1;
        let mut hunted = found(find::references_in_bytes(&bytes, name), name);
        if trigger == TRAIT_BROWSER_PAC_URL {
            // The lightweight trait only gates re-reading. Require the
            // API/mode/binding check before adding a PAC code dependency;
            // generic URL strings in comments or overwritten settings do
            // not become new archive fetches through this gate.
            hunted.retain(|reference| reference.source == "ast-browser-pac-url");
        }
        // The hunt is for what the member's facts do not carry: a URL or a
        // command in its text. Its imports were read from those facts
        // already, less what the artifact itself provides
        // ([`module_imports`]); read again from raw text they would come back
        // unfiltered, the artifact's own modules among them.
        hunted.retain(|reference| !is_package_import(reference));
        tracing::info!(
            member = name,
            trigger,
            references = hunted.len(),
            "member shows download intent; hunted its text for references"
        );
        if !hunted.is_empty() {
            merge_into_root(groups, &file.sha256, hunted);
        }
    }
}

/// Lazily opens an archive once via [`cleave::ArchiveMembers`] so hunting
/// multiple tar members pays one decompression pass instead of one per member.
struct LazyArchive<'a> {
    source: ArchiveSource<'a>,
    staged: Option<tempfile::NamedTempFile>,
    opened: Option<Option<cleave::ArchiveMembers>>,
}

impl<'a> LazyArchive<'a> {
    const fn new(source: ArchiveSource<'a>) -> Self {
        Self {
            source,
            staged: None,
            opened: None,
        }
    }

    fn read(&mut self, member: &str, trigger: &str, recorded: u64) -> Option<Vec<u8>> {
        if self.opened.is_none() {
            let archive_path = match self.source {
                ArchiveSource::Path(path) => Some(path),
                ArchiveSource::Bytes(data) => {
                    match tempfile::NamedTempFile::new().and_then(|mut file| {
                        std::io::Write::write_all(&mut file, data)?;
                        Ok(file)
                    }) {
                        Ok(file) => Some(self.staged.insert(file).path()),
                        Err(error) => {
                            tracing::warn!(
                                member,
                                trigger,
                                %error,
                                "staging archive for member hunt failed"
                            );
                            None
                        }
                    }
                }
                ArchiveSource::None => None,
            };
            let handle = archive_path.and_then(|path| match cleave::ArchiveMembers::open(path) {
                Ok(handle) => handle,
                Err(error) => {
                    tracing::warn!(
                        member,
                        trigger,
                        error = format!("{error:#}"),
                        "opening archive for member hunt failed"
                    );
                    None
                }
            });
            self.opened = Some(handle);
        }
        let archive = self.opened.as_ref().and_then(Option::as_ref)?;
        match archive.member(member) {
            Ok(Some(bytes)) if bytes.len() as u64 <= MEMBER_HUNT_MAX_BYTES => Some(bytes),
            Ok(Some(bytes)) => {
                tracing::warn!(
                    member,
                    trigger,
                    recorded,
                    extracted = bytes.len(),
                    "re-read member exceeds the hunt ceiling (duplicate entry name?); text hunt skipped"
                );
                None
            }
            Ok(None) => {
                tracing::debug!(
                    member,
                    trigger,
                    "flagged member not re-readable from the root archive; text hunt skipped"
                );
                None
            }
            Err(e) => {
                tracing::warn!(
                    member,
                    trigger,
                    error = format!("{e:#}"),
                    "re-reading flagged member failed"
                );
                None
            }
        }
    }
}

/// Reconstruct a member's retained context windows for text hunting when its
/// original bytes cannot be re-extracted from the root archive (a nested
/// archive member or a decoded layer).
fn context_bytes(context: &[cleave::types::ContextLine]) -> Option<Vec<u8>> {
    if context.is_empty() {
        return None;
    }
    let mut bytes = Vec::new();
    for line in context {
        if (bytes.len() + line.data.len() + 1) as u64 > MEMBER_HUNT_MAX_BYTES {
            break;
        }
        if !bytes.is_empty() {
            bytes.push(b'\n');
        }
        bytes.extend_from_slice(&line.data);
    }
    (!bytes.is_empty()).then_some(bytes)
}

/// A filename for hunting a nested archive member or decoded layer's retained
/// context windows, matching its detected file type rather than an enclosing
/// container's extension.
fn hunt_member_name<'a>(path: &'a str, file_type: &str) -> &'a str {
    if path.contains(ENCODING_DELIMITER) {
        return match report_file_type(file_type) {
            FileType::Python => "decoded.py",
            FileType::JavaScript => "decoded.js",
            FileType::TypeScript => "decoded.ts",
            FileType::Shell => "decoded.sh",
            FileType::PowerShell => "decoded.ps1",
            FileType::Batch => "decoded.bat",
            FileType::Ruby => "decoded.rb",
            FileType::Php => "decoded.php",
            FileType::Go => "decoded.go",
            FileType::Rust => "decoded.rs",
            _ => "decoded.txt",
        };
    }
    path.rsplit(ARCHIVE_DELIMITER).next().unwrap_or(path)
}

/// Image extensions a stego loader carves its payload out of.
const IMAGE_CARRIER_EXTENSIONS: &[&str] = &["avif", "bmp", "gif", "jpeg", "jpg", "png", "webp"];

/// Whether a file's findings show it pulls a payload out of an image: a
/// stego-loader or steganography trait, or an image URL alongside a payload
/// execution trait. Returns the trait that says so.
fn image_carrier_evidence(findings: &[Finding]) -> Option<&str> {
    let ids = || findings.iter().map(|f| f.id.as_str());
    ids()
        .find(|id| {
            id.starts_with(TRAIT_STEGO_LOADER_LEGACY)
                || id.starts_with(TRAIT_STEGANOGRAPHY)
                || (id.starts_with(TRAIT_EXECUTION_PAYLOAD) && id.contains("stego"))
        })
        .or_else(|| {
            ids()
                .any(|id| id == TRAIT_IMAGE_FILE_URL)
                .then(|| {
                    ids().find(|id| {
                        id.starts_with(TRAIT_EXECUTION_PAYLOAD)
                            || id.starts_with(TRAIT_DROPPER_EXECUTION_LEGACY)
                    })
                })
                .flatten()
        })
}

/// Image URLs that are payload carriers rather than page assets. An image URL
/// is normally skipped as a site resource (by its extension, in `urls`); it is
/// followed only when the file that names it also carries image-carrier
/// evidence, so a README badge never costs a request but a loader's
/// `screenshot.png` with a PE appended is fetched and analyzed.
pub(super) fn image_carrier_urls(
    report: &AnalysisReport,
    groups: &[(String, Vec<Reference>)],
) -> HashSet<String> {
    let mut evidence_by_sha: HashMap<&str, (&cleave::types::FileAnalysis, &str)> = HashMap::new();
    for file in &report.files {
        if let Some(evidence) = image_carrier_evidence(&file.findings) {
            evidence_by_sha
                .entry(file.sha256.as_str())
                .or_insert((file, evidence));
        }
    }
    let mut carriers = HashSet::new();
    for (sha, refs) in groups {
        let Some(&(file, evidence)) = evidence_by_sha.get(sha.as_str()) else {
            continue;
        };
        for reference in refs {
            let RefLocator::Url(url) = &reference.locator else {
                continue;
            };
            // The URL's path ends in an image extension.
            let image = reqwest::Url::parse(url).is_ok_and(|parsed| {
                parsed.path().rsplit_once('.').is_some_and(|(_, ext)| {
                    IMAGE_CARRIER_EXTENSIONS.contains(&ext.to_ascii_lowercase().as_str())
                })
            });
            if reference.kind != RefKind::UrlFetch || !image {
                continue;
            }
            tracing::info!(
                url = %url,
                source = %file.path,
                evidence,
                "image URL named by a stego loader; following it as a payload carrier"
            );
            carriers.insert(url.clone());
        }
    }
    carriers
}

/// Whether this root is one of our own provenance records rather than a
/// collected artifact: hopper's `*.forage.json` collection sidecar, or the
/// normalized `*.registry.json` a fetch materializes.
pub(super) fn is_provenance_document(file_type: &str, name: &str) -> bool {
    file_type == filefacts::FileType::Registry.label()
        || name
            .rsplit_once(".forage.")
            .is_some_and(|(_, ext)| ext.eq_ignore_ascii_case("json"))
}

/// The single artifact a provenance document is *about*, as a pinned reference.
///
/// These documents embed the provider's verbatim response, and for PyPI that is
/// the project's whole release catalogue: a URL for every file of every version
/// ever published. A string hunt cannot tell the subject from the catalogue,
/// and would spend the URL budget pulling old releases. The document states
/// its subject, so that is read instead of guessing from `strings`.
///
/// Parsed here rather than from filefacts' `values` because a large sidecar
/// exceeds cleave's JSON parse limit (76 KB) while still being small enough to
/// hunt, so the facts view cannot be relied on for exactly the documents that
/// carry the biggest catalogues.
pub(super) fn provenance_subject(bytes: &[u8]) -> Option<Reference> {
    let doc: serde_json::Value = serde_json::from_slice(bytes).ok()?;
    let url = doc
        .pointer("/fetch/url")
        .or_else(|| doc.pointer("/registry/url"))
        .and_then(serde_json::Value::as_str)
        .filter(|u| !u.is_empty())?;
    // The recorded digest pins the fetch: this document exists because those
    // exact bytes were collected, so a mismatch is a substitution worth failing.
    let pinned_hash = doc
        .pointer("/artifact/sha256")
        .and_then(serde_json::Value::as_str)
        .filter(|d| hex_len(d) == Some(64))
        .map(|d| fletch::PinnedHash {
            algo: fletch::HashAlgo::Sha256,
            value: d.to_ascii_lowercase(),
        });
    let content_sha256 = pinned_hash.as_ref().map(|p| p.value.clone());
    let mut reference = Reference::new(
        RefLocator::Url(url.to_string()),
        RefKind::UrlFetch,
        "forage.fetch.url",
        url,
    );
    reference.pinned_hash = pinned_hash;
    reference.content_sha256 = content_sha256;
    Some(reference)
}

pub(super) fn is_vendored_node_module(path: &str) -> bool {
    path.split(['/', '\\'])
        .any(|component| component == "node_modules")
}

/// An npm package's name and version, as its own `package.json` states them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct NpmIdentity {
    pub(super) name: String,
    pub(super) version: String,
}

/// A member of a captured Yarn workspace: who it is, and whether any of its
/// files were analyzed with gaps.
#[derive(Debug, Clone)]
pub(super) struct WorkspaceMember {
    pub(super) identity: NpmIdentity,
    pub(super) incomplete: bool,
}

/// Where a dependency is supplied by a captured workspace: the member paths,
/// joined, and whether any of them was analyzed with gaps.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct WorkspaceCoverage {
    pub(super) paths: String,
    pub(super) incomplete: bool,
}

/// Package roots physically present under `node_modules`, keyed by their full
/// virtual path. Only roots with an analyzed package.json enter the index, so
/// an incidental path component named node_modules is not enough.
#[derive(Default)]
pub(super) struct LocalNpmPackages {
    pub(super) roots: HashSet<String>,
    /// Completely analyzed vendored packages, by package root.
    pub(super) declarations: HashMap<String, NpmIdentity>,
    /// Exact-version members of explicit, captured Yarn workspaces, one map
    /// per workspace root, keyed by member path.
    pub(super) workspaces: Vec<HashMap<String, WorkspaceMember>>,
}

impl LocalNpmPackages {
    pub(super) fn from_report(report: &AnalysisReport) -> Self {
        // Every path whose analysis has gaps.
        let incomplete: HashSet<String> = report
            .files
            .iter()
            .filter(|f| !f.analysis_gaps.is_empty())
            .map(|f| f.path.replace('\\', "/"))
            .collect();
        Self {
            roots: report
                .files
                .iter()
                .filter_map(|file| npm_package_root(&file.path))
                .collect(),
            declarations: vendored_declarations(report, &incomplete),
            workspaces: yarn_workspaces(report, &incomplete),
        }
    }

    /// Find local workspace resolution separately from analysis completeness.
    /// A source member can be present with analysis gaps; that is still not a
    /// registry package, but callers must surface `Coverage::Incomplete`.
    ///
    /// `sources` are the paths of every file carrying the declaring sha (see
    /// [`paths_by_sha`]).
    pub(super) fn workspace_coverage(
        &self,
        sources: &[&str],
        reference: &Reference,
    ) -> Option<WorkspaceCoverage> {
        if reference.kind != RefKind::Dependency || self.workspaces.is_empty() || sources.is_empty()
        {
            return None;
        }
        let coordinate = Coordinate::of(locator(reference)).filter(|c| c.typ == "npm")?;
        let version = coordinate.version?;
        let package = npm_import_name(reference)?;
        let package_dir = format!("node_modules/{package}");
        let mut covered = Vec::new();
        let mut incomplete = false;
        for source in sources {
            let normalized = source.replace('\\', "/");
            let directory = virtual_parent(&normalized)?;
            let shadowed = reference
                .context
                .as_ref()
                .is_some_and(|c| c.installed_path.is_some())
                || ancestors(&normalized).any(|dir| {
                    safe_package_path(&dir, &package_dir)
                        .is_some_and(|candidate| self.roots.contains(&candidate))
                });
            if shadowed {
                return None;
            }
            let local: Vec<_> = self
                .workspaces
                .iter()
                .filter(|members| members.contains_key(&directory))
                .flat_map(|members| members.iter())
                .filter(|(_, member)| {
                    member.identity.name == package && member.identity.version == version
                })
                .collect();
            let [(path, member)] = local.as_slice() else {
                return None;
            };
            covered.push((*path).clone());
            incomplete |= member.incomplete;
        }
        Some(WorkspaceCoverage {
            paths: covered.join(", "),
            incomplete,
        })
    }

    /// As [`Self::workspace_coverage`], for a vendored `node_modules` copy.
    pub(super) fn declared_coverage(
        &self,
        sources: &[&str],
        reference: &Reference,
    ) -> Option<String> {
        // Every match ends in a `declarations` lookup.
        if reference.kind != RefKind::Dependency
            || self.declarations.is_empty()
            || sources.is_empty()
        {
            return None;
        }
        let coordinate = Coordinate::of(locator(reference)).filter(|c| c.typ == "npm")?;
        let version = coordinate.version?;
        let package = npm_import_name(reference)?;
        let package_dir = format!("node_modules/{package}");
        let mut covered = Vec::new();
        for source in sources {
            let normalized = source.replace('\\', "/");
            let directory = virtual_parent(&normalized)?;
            let root = if let Some(installed) = reference
                .context
                .as_ref()
                .and_then(|c| c.installed_path.as_ref())
            {
                safe_package_path(&directory, installed)?
            } else {
                // A nearer installation shadows ancestors, even if it is
                // incomplete or has a different version.
                ancestors(&normalized)
                    .filter_map(|dir| safe_package_path(&dir, &package_dir))
                    .find(|candidate| self.roots.contains(candidate))?
            };
            let supplied = self.declarations.get(&root)?;
            if supplied.name != package || supplied.version != version {
                return None;
            }
            covered.push(root);
        }
        Some(covered.join(", "))
    }

    /// Mirror Node's package-level lookup: walk upward from the importing
    /// file, looking for `node_modules/<package>`. Exports and subpaths do not
    /// matter here because fletch retrieves whole packages.
    ///
    /// The walk stops at an archive's root (see [`virtual_parent`]), which it
    /// does check: a zipped app's `x.zip!!node_modules/` resolves its imports.
    pub(super) fn resolves(&self, source_path: &str, package: &str) -> bool {
        let package_dir = format!("node_modules/{package}");
        ancestors(&source_path.replace('\\', "/")).any(|dir| {
            safe_package_path(&dir, &package_dir).is_some_and(|root| self.roots.contains(&root))
        })
    }
}

/// The paths of `report`'s files, by sha256: built once per hop, so a
/// reference's declaring files are a lookup rather than a scan of the report.
pub(super) fn paths_by_sha(report: &AnalysisReport) -> HashMap<&str, Vec<&str>> {
    let mut by_sha: HashMap<&str, Vec<&str>> = HashMap::new();
    for file in &report.files {
        by_sha
            .entry(file.sha256.as_str())
            .or_default()
            .push(file.path.as_str());
    }
    by_sha
}

/// Vendored packages under `node_modules` whose manifest and every declared
/// entry point were analyzed without gaps, keyed by package root.
fn vendored_declarations(
    report: &AnalysisReport,
    incomplete: &HashSet<String>,
) -> HashMap<String, NpmIdentity> {
    let mut declarations = HashMap::new();
    let analyzed: HashSet<_> = report
        .files
        .iter()
        .filter(|f| f.analysis_gaps.is_empty())
        .map(|f| f.path.replace('\\', "/"))
        .collect();
    // Every directory holding an incomplete path, so "is anything under this
    // package incomplete" is one lookup per package.
    let incomplete_dirs: HashSet<&str> = incomplete
        .iter()
        .flat_map(|path| path.match_indices('/').filter_map(|(at, _)| path.get(..at)))
        .collect();
    for file in &report.files {
        let Some(root) = npm_package_root(&file.path) else {
            continue;
        };
        let Some(view) = &file.filefacts else {
            continue;
        };
        let Some(npm) = view.values.get("npm") else {
            continue;
        };
        let Some(name) = npm.get("name").and_then(serde_json::Value::as_str) else {
            continue;
        };
        let Some(version) = npm.get("version").and_then(serde_json::Value::as_str) else {
            continue;
        };
        let targets: Vec<_> = view
            .references
            .iter()
            .filter_map(|r| match &r.locator {
                RefLocator::Path(path)
                    if r.kind == RefKind::Local && r.source.starts_with("package.json:") =>
                {
                    Some(path)
                }
                _ => None,
            })
            .collect();
        // A manifest/README alone is not supplied executable code. Require
        // a captured entry point and all declared entry points, with no
        // incomplete member under this package. Wildcard-only exports and
        // implicit index.js deliberately remain external until established.
        if targets.is_empty()
            || !file.analysis_gaps.is_empty()
            || incomplete_dirs.contains(root.as_str())
        {
            continue;
        }
        let complete = targets.iter().all(|target| {
            let Some(path) = safe_package_path(&root, target) else {
                return false;
            };
            analyzed.contains(&path)
                || (std::path::Path::new(&path).extension().is_none()
                    && [".js", ".json", "/index.js"]
                        .iter()
                        .any(|ext| analyzed.contains(&format!("{path}{ext}"))))
        });
        if complete {
            declarations.insert(
                root,
                NpmIdentity {
                    name: name.to_owned(),
                    version: version.to_owned(),
                },
            );
        }
    }
    declarations
}

/// Members of explicit, captured Yarn workspaces, one map per workspace root,
/// keyed by member path.
fn yarn_workspaces(
    report: &AnalysisReport,
    incomplete: &HashSet<String>,
) -> Vec<HashMap<String, WorkspaceMember>> {
    // An exact literal Yarn workspace declaration is stronger evidence of
    // local resolution than a same-named registry record. Only use complete
    // members with captured source; ambiguous/globbed workspaces remain
    // unresolved rather than silently suppressing a registry investigation.
    let mut workspaces = Vec::new();
    let archive_incomplete = report
        .files
        .first()
        .is_some_and(|f| !f.analysis_gaps.is_empty());
    let by_path: HashMap<_, _> = report
        .files
        .iter()
        .map(|f| (f.path.replace('\\', "/"), f))
        .collect();
    let mut seen = HashSet::new();
    let duplicates: HashSet<_> = report
        .files
        .iter()
        .filter_map(|f| {
            let path = f.path.replace('\\', "/");
            (!seen.insert(path.clone())).then_some(path)
        })
        .collect();
    for file in &report.files {
        let path = file.path.replace('\\', "/");
        if !(path.ends_with("/package.json") || path.ends_with("!!package.json"))
            || !file.analysis_gaps.is_empty()
            || duplicates.contains(&path)
        {
            continue;
        }
        let Some(view) = &file.filefacts else {
            continue;
        };
        if view
            .values
            .get("private")
            .and_then(serde_json::Value::as_bool)
            != Some(true)
        {
            continue;
        }
        if view
            .values
            .get("packageManager")
            .is_some_and(|v| !v.as_str().is_some_and(|s| s.starts_with("yarn@")))
        {
            continue;
        }
        let Some(entries) = view
            .values
            .get("workspaces")
            .and_then(serde_json::Value::as_array)
        else {
            continue;
        };
        // Do not ignore negative or wildcard patterns: an unsupported
        // pattern could exclude a literal member or introduce ambiguity.
        if entries.iter().any(|entry| {
            entry
                .as_str()
                .is_none_or(|entry| entry.contains(['*', '?', '[', ']', '!', '{', '}']))
        }) {
            continue;
        }
        let Some(root) = virtual_parent(&path) else {
            continue;
        };
        // Yarn config can disable workspaces or replace resolution. The
        // compact report does not yet retain its settings, so do not infer
        // local resolution when such a config is captured in any ancestor.
        let has_yarn_config = ancestors(&path).any(|dir| {
            [".yarnrc", ".yarnrc.yml"]
                .iter()
                .any(|name| safe_package_path(&dir, name).is_some_and(|p| by_path.contains_key(&p)))
        });
        if has_yarn_config {
            continue;
        }
        let Some(lock) = safe_package_path(&root, "yarn.lock") else {
            continue;
        };
        if !by_path
            .get(&lock)
            .is_some_and(|f| f.analysis_gaps.is_empty())
            || duplicates.contains(&lock)
        {
            continue;
        }
        let mut members = HashMap::new();
        for entry in entries {
            let Some(entry) = entry.as_str() else {
                continue;
            };
            let Some(member) = safe_package_path(&root, entry) else {
                continue;
            };
            let manifest_path = format!("{member}/package.json");
            if duplicates.contains(&manifest_path) {
                continue;
            }
            let Some(manifest) = by_path.get(&manifest_path) else {
                continue;
            };
            let Some(info) = manifest
                .filefacts
                .as_ref()
                .and_then(|v| v.values.get("npm"))
            else {
                continue;
            };
            let Some(name) = info.get("name").and_then(serde_json::Value::as_str) else {
                continue;
            };
            let Some(version) = info.get("version").and_then(serde_json::Value::as_str) else {
                continue;
            };
            let prefix = format!("{member}/");
            let present = by_path.iter().any(|(p, _)| {
                p.starts_with(&prefix)
                    && !is_vendored_node_module(p.strip_prefix(&prefix).unwrap_or(p))
                    && *p != manifest_path
                    && [".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx"]
                        .iter()
                        .any(|ext| p.ends_with(ext))
            });
            let gaps = archive_incomplete || incomplete.iter().any(|p| p.starts_with(&prefix));
            if present && manifest.analysis_gaps.is_empty() {
                members.insert(
                    member,
                    WorkspaceMember {
                        identity: NpmIdentity {
                            name: name.to_owned(),
                            version: version.to_owned(),
                        },
                        incomplete: gaps,
                    },
                );
            }
        }
        if !members.is_empty() {
            workspaces.push(members);
        }
    }
    workspaces
}

/// A virtual member's parent stops at its archive boundary.
pub(super) fn virtual_parent(path: &str) -> Option<String> {
    if let Some((archive, member)) = path.rsplit_once(ARCHIVE_DELIMITER) {
        if member.is_empty() {
            return None;
        }
        return Some(match member.rsplit_once('/') {
            Some((parent, _)) => format!("{archive}!!{parent}"),
            None => format!("{archive}!!"),
        });
    }
    path.rsplit_once('/').map(|(parent, _)| parent.to_owned())
}

/// The directories enclosing `path`, nearest first, up to its archive's root
/// (see [`virtual_parent`]).
pub(super) fn ancestors(path: &str) -> impl Iterator<Item = String> {
    std::iter::successors(virtual_parent(path), |dir| virtual_parent(dir))
}

fn safe_package_path(root: &str, target: &str) -> Option<String> {
    let target = target.replace('\\', "/");
    if target.starts_with('/') || target.contains([':', '!', '*']) {
        return None;
    }
    let mut components = Vec::new();
    for part in target.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                components.pop()?;
            }
            other => components.push(other),
        }
    }
    (!components.is_empty()).then(|| {
        let separator = if root.ends_with(ARCHIVE_DELIMITER) {
            ""
        } else {
            "/"
        };
        format!("{root}{separator}{}", components.join("/"))
    })
}

/// Return the virtual package root for an analyzed node_modules/package.json.
fn npm_package_root(path: &str) -> Option<String> {
    let normalized = path.replace('\\', "/");
    let root = normalized.strip_suffix("/package.json")?;
    let (_, package) = root
        .rsplit_once("/node_modules/")
        .or_else(|| root.rsplit_once("!!node_modules/"))?;
    let mut parts = package.split('/');
    let first = parts.next()?;
    let valid = if let Some(scope) = first.strip_prefix('@') {
        let name = parts.next().unwrap_or_default();
        !scope.is_empty() && !name.is_empty() && parts.next().is_none()
    } else {
        !first.is_empty() && parts.next().is_none()
    };
    valid.then(|| root.to_string())
}

/// The npm package name an npm PURL names, percent escapes decoded. Import
/// PURLs from `find::import_calls` are normally versionless; tolerating a
/// version keeps this correct if fletch later learns one from the symbol.
pub(super) fn npm_import_name(reference: &Reference) -> Option<String> {
    let RefLocator::Purl(purl) = &reference.locator else {
        return None;
    };
    Coordinate::of(purl)
        .filter(|c| c.typ == "npm")?
        .decoded_path()
}

/// Merge the root's hunted references into its group (creating it if the root
/// declared none), skipping any locator already present.
pub(super) fn merge_into_root(groups: &mut Vec<Group>, root_sha: &str, hunted: Vec<Reference>) {
    let i = groups
        .iter()
        .position(|(sha, _)| sha == root_sha)
        .unwrap_or_else(|| {
            groups.push((root_sha.to_string(), Vec::new()));
            groups.len() - 1
        });
    let group = &mut groups[i].1;
    let mut seen: HashSet<String> = group.iter().map(|r| locator(r).to_owned()).collect();
    for r in hunted {
        if r.kind == RefKind::Undefined {
            if !group.contains(&r) {
                group.push(r);
            }
            continue;
        }
        if seen.insert(locator(&r).to_owned()) {
            group.push(r);
        }
    }
}

/// Scope follows the edge into a dependency tree: runtime imports of a
/// development tool are still development-only work for the scanned artifact.
pub(super) fn inherit_dependency_context(parent: &Reference, groups: &mut [Group]) {
    use filefacts::DependencyScope;
    let Some(parent) = &parent.context else {
        return;
    };
    for (_, references) in groups {
        for reference in references {
            let context = reference
                .context
                .get_or_insert(filefacts::DependencyContext {
                    scope: DependencyScope::Runtime,
                    optional: false,
                    has_install_script: false,
                    installed_path: None,
                });
            if parent.scope == DependencyScope::Ci
                || (parent.scope == DependencyScope::Development
                    && context.scope != DependencyScope::Ci)
                || (parent.scope == DependencyScope::Build
                    && context.scope == DependencyScope::Runtime)
            {
                context.scope = parent.scope;
            }
            context.optional |= parent.optional;
        }
    }
}
