//! Which discovered URLs are payloads worth fetching, how to ask for them as
//! the client that would have, and where an HTML redirect page points.

use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::{Mutex, PoisonError};

use fletch::fetch::{Fetch, FetchError, Fetched, Method, Request};
use fletch::{RefKind, RefLocator, Reference};
use reqwest::Url;

use crate::hosts::{self, UrlHost};

pub(super) fn is_browser_script_reference(reference: &Reference) -> bool {
    matches!(reference.kind, RefKind::UrlFetch | RefKind::Local)
        && matches!(
            reference.source.as_str(),
            "browser.script.src"
                | "browser.xhr-script"
                | "browser.html-script"
                | "browser.worker"
                | "javascript.dynamic-import"
                | "javascript.module-source"
        )
}

/// Anything a browser loads by opening a page: a script, or a frame with a
/// page of its own.
pub(super) fn is_browser_reference(reference: &Reference) -> bool {
    is_browser_script_reference(reference)
        || matches!(
            reference.source.as_str(),
            "browser.html-frame" | "browser.frame.src"
        )
}

/// Resolve the relative URLs a page or script loads. Markup and modules
/// resolve against `base`, the document or module that names them; a script
/// element built in the DOM resolves against `page`, the document it runs in,
/// and is left alone when that is unknown. So is a worker.
pub(super) fn resolve_relative_browser_scripts(
    references: &mut [Reference],
    base: &str,
    page: Option<&str>,
) {
    let parse = |url: &str| {
        Url::parse(url)
            .ok()
            .filter(|url| matches!(url.scheme(), "http" | "https"))
    };
    let (base, page) = (parse(base), page.and_then(parse));
    for reference in references {
        if reference.kind != RefKind::Local {
            continue;
        }
        let base = match reference.source.as_str() {
            "browser.html-script"
            | "browser.html-frame"
            | "javascript.dynamic-import"
            | "javascript.module-source" => &base,
            "browser.script.src" | "browser.xhr-script" | "browser.frame.src" => &page,
            _ => continue,
        };
        let Some(base) = base else { continue };
        let RefLocator::Path(path) = &reference.locator else {
            continue;
        };
        if let Ok(url) = base.join(path)
            && url.origin() == base.origin()
        {
            reference.locator = RefLocator::Url(url.into());
            reference.kind = RefKind::UrlFetch;
        }
    }
}

/// URL suffixes that are normally pages, API responses, or other site
/// resources rather than a payload a dropper would retrieve.
const NON_PAYLOAD_URL_EXTENSIONS: &[&str] = &[
    "asp",
    "ars",
    "aspx",
    "atom",
    "avif",
    "bmp",
    "cfm",
    "cgi",
    "css",
    "csv",
    "dtd",
    "gif",
    "htm",
    "html",
    "ico",
    "jpeg",
    "jpg",
    "jhtml",
    "json",
    "jsp",
    "log",
    "md",
    "pdf",
    "php",
    "png",
    "rss",
    "shtml",
    "svg",
    "txt",
    "webmanifest",
    "webp",
    "xml",
    "xhtml",
    "yaml",
    "yml",
];

/// Path components that make a URL explicitly file/download-shaped. These
/// allow extensionless payload names and file routes on otherwise API-shaped
/// hosts, while a bare `/download` still fails the basename check.
///
/// Deliberately excludes `blob` and `release`/`releases`: on code hosts
/// `/blob/...` is an HTML viewer and `/releases/latest` or `/releases/tag/...`
/// (and `/repos/.../releases/latest` on API hosts) are release pages/metadata
/// rather than file downloads. Actual release assets still carry `download` or
/// a payload file extension.
const DOWNLOAD_URL_PATH_COMPONENTS: &[&str] = &[
    "archive",
    "archives",
    "attachment",
    "attachments",
    "download",
    "downloads",
    "file",
    "files",
    "raw",
    "resolve",
];

/// Hosts that serve raw text/file bodies directly even without a `/raw/` path
/// segment (e.g. `raw.githubusercontent.com`).
const RAW_CONTENT_HOSTS: &[&str] = &[
    "raw.githubusercontent.com",
    "gist.githubusercontent.com",
    "pastebin.com",
    "paste.ee",
    "rentry.co",
    "rentry.org",
    "dpaste.org",
    "hastebin.com",
];

/// Whether `url` carries `?raw`, `?raw=1`, or `?raw=true`, which turns a
/// code-host `/blob/` viewer into a raw file download.
fn has_raw_query(url: &Url) -> bool {
    url.query_pairs().any(|(k, v)| {
        k.eq_ignore_ascii_case("raw")
            && (v.is_empty() || v == "1" || v.eq_ignore_ascii_case("true"))
    })
}

/// Whether `url` is a GitHub or GitLab HTML web page rather than a raw file,
/// archive, attachment, or release-asset download route.
///
/// Scoped strictly to `github.com` / `gitlab.com` (and `www.`): raw/content
/// hosts (`raw.githubusercontent.com`, `gist.github.com`,
/// `gist.githubusercontent.com`, `codeload.github.com`, paste/dropper hosts,
/// self-hosted forges) are left untouched.
pub(super) fn is_code_host_web_page(url: &Url, components: &[&str]) -> bool {
    let Some(host) = url.host_str() else {
        return false;
    };
    if host.eq_ignore_ascii_case("github.com") || host.eq_ignore_ascii_case("www.github.com") {
        return !is_github_file_route(url, components);
    }
    if host.eq_ignore_ascii_case("gitlab.com") || host.eq_ignore_ascii_case("www.gitlab.com") {
        return !is_gitlab_file_route(url, components);
    }
    false
}

/// String wrapper around [`is_code_host_web_page`] for post-redirect URLs.
pub(super) fn is_code_host_web_page_str(raw: &str) -> bool {
    let Ok(url) = Url::parse(raw) else {
        return false;
    };
    let components: Vec<&str> = url
        .path()
        .split('/')
        .filter(|component| !component.is_empty())
        .collect();
    is_code_host_web_page(&url, &components)
}

fn is_github_file_route(url: &Url, components: &[&str]) -> bool {
    match components {
        // Issue/PR/comment attachments: `/user-attachments/{files|assets}/...`
        [first, second, _, ..]
            if first.eq_ignore_ascii_case("user-attachments")
                && (second.eq_ignore_ascii_case("files")
                    || second.eq_ignore_ascii_case("assets")) =>
        {
            true
        }
        // `/{owner}/{repo}/archive/...`, `/tarball/...`, `/zipball/...`
        [_, _, route, _, ..]
            if route.eq_ignore_ascii_case("archive")
                || route.eq_ignore_ascii_case("tarball")
                || route.eq_ignore_ascii_case("zipball") =>
        {
            true
        }
        // `/{owner}/{repo}/raw/{ref}/{file...}` or `/files/{id}/{file...}`
        [_, _, route, _, _, ..]
            if route.eq_ignore_ascii_case("raw") || route.eq_ignore_ascii_case("files") =>
        {
            true
        }
        // `/{owner}/{repo}/blob/{ref}/{file...}?raw=1|true`
        [_, _, route, _, _, ..] if route.eq_ignore_ascii_case("blob") => has_raw_query(url),
        // `/{owner}/{repo}/releases/download/{tag}/{file...}`
        [_, _, releases, download, _, _, ..]
            if releases.eq_ignore_ascii_case("releases")
                && download.eq_ignore_ascii_case("download") =>
        {
            true
        }
        // `/{owner}/{repo}/releases/latest/download/{file...}`
        [_, _, releases, latest, download, _, ..]
            if releases.eq_ignore_ascii_case("releases")
                && latest.eq_ignore_ascii_case("latest")
                && download.eq_ignore_ascii_case("download") =>
        {
            true
        }
        _ => false,
    }
}

fn is_gitlab_file_route(url: &Url, components: &[&str]) -> bool {
    // GitLab supports nested groups, so file routes sit under `/{ns}/{proj}/...`
    // (at least 4 path components including the filename).
    if components.len() < 4 {
        return false;
    }
    let Some((_, prefix)) = components.split_last() else {
        return false;
    };
    prefix.iter().any(|c| {
        c.eq_ignore_ascii_case("raw")
            || c.eq_ignore_ascii_case("archive")
            || c.eq_ignore_ascii_case("uploads")
            || c.eq_ignore_ascii_case("download")
            || c.eq_ignore_ascii_case("downloads")
            || (c.eq_ignore_ascii_case("blob") && has_raw_query(url))
    })
}

/// Path components that are strong signs of an API or service endpoint.
const API_URL_PATH_COMPONENTS: &[&str] = &[
    "api", "graphql", "health", "lookup", "metrics", "oauth", "query", "rpc", "search", "status",
    "token",
];

/// Whether a path component reads as a version rather than a filename: every
/// dot-separated segment is digits, with at least one dot and an optional
/// leading `v` (`0.40.0`, `v2.1`, `10.0.1`). A bare `v1` or a plain number has
/// no dot and keeps whatever the surrounding rules decide.
///
/// Deliberately strict about the tail. Recognizing a pre-release suffix as part
/// of the version means splitting at `-`, which throws away everything after —
/// including a real extension. A Go module's
/// `v0.0.0-20260823143148-1fb3b878e2fb.zip` then reads as version `0.0.0` and
/// the artifact stops being fetched. Requiring every segment to be numeric can
/// only ever miss a version, never swallow a file: anything ending in an
/// alphabetic extension fails the test by construction.
pub(super) fn is_version_shaped(component: &str) -> bool {
    let core = component.strip_prefix(['v', 'V']).unwrap_or(component);
    core.contains('.')
        && core
            .split('.')
            .all(|part| !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit()))
}

/// Whether a discovered URL has a real network host. URL extraction also sees
/// relative paths, malformed authority strings, and single-label local names
/// such as `wpad`; none can identify a public download host. Public IP literals
/// of either family are valid, while DNS names must have at least two labels.
pub(super) fn valid_discovered_url_host(url: &Url) -> bool {
    if !matches!(url.scheme(), "http" | "https") {
        return false;
    }
    let host = match hosts::url_host(url) {
        Some(UrlHost::Ip(ip)) => return public_ip(ip),
        Some(UrlHost::Domain(host)) => host,
        None => return false,
    };
    let host = host.strip_suffix('.').unwrap_or(host);
    host.len() <= 253
        && host.contains('.')
        && host.split('.').all(|label| {
            let bytes = label.as_bytes();
            !bytes.is_empty()
                && bytes.len() <= 63
                && bytes[0].is_ascii_alphanumeric()
                && bytes[bytes.len() - 1].is_ascii_alphanumeric()
                && bytes
                    .iter()
                    .all(|byte| byte.is_ascii_alphanumeric() || *byte == b'-')
        })
}

/// Whether a discovered URL still contains a source-template placeholder.
/// These appear in documentation and client code as repository and release
/// examples; fetching one can only produce an avoidable 4xx.
///
/// Three spellings, and the argument for the last two is the same: RFC 3986
/// admits neither a bare brace nor a `%` outside a two-hex-digit escape, so an
/// unencoded one is never a literal a server could serve — it is a slot some
/// renderer was supposed to fill. Recognizing only the shell `$` form let a
/// build script's `.../download/v{version}/{}` through to five certain 404s.
pub(super) fn has_unexpanded_url_placeholder(url: &str) -> bool {
    // `$VERSION`, `${this.repositoryId}`
    let shell = url.as_bytes().windows(2).any(|pair| {
        pair[0] == b'$' && (pair[1] == b'{' || pair[1].is_ascii_alphabetic() || pair[1] == b'_')
    });
    // `{version}`, `{}`
    let brace = url.contains(['{', '}']);
    // `%s`, `%d`, Python's `%(version)s`
    let printf = url.split('%').skip(1).any(|after| {
        !after
            .as_bytes()
            .get(..2)
            .is_some_and(|escape| escape.iter().all(u8::is_ascii_hexdigit))
    });
    shell || brace || printf
}

/// Whether an IP literal is publicly routable enough to justify a discovered
/// fetch. This excludes RFC1918/private space and the other special-use ranges
/// that describe the scanner's host, a lab network, or documentation rather
/// than an external payload service.
///
/// Agrees with fletch's SSRF floor, which refuses the same addresses at
/// request time: an address that floor refuses is never worth queueing. That
/// floor is the real guard; this only keeps a doomed reference off the work
/// list. Every IPv6 spelling of an IPv4 host — mapped, compatible, NAT64
/// (`64:ff9b::/96`) and 6to4 (`2002::/16`) — is judged by the IPv4 address it
/// carries.
pub(super) fn public_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => public_ipv4(ip),
        IpAddr::V6(ip) => public_ipv6(ip),
    }
}

fn public_ipv4(ip: Ipv4Addr) -> bool {
    let octets = ip.octets();
    !ip.is_private()
        && !ip.is_loopback()
        && !ip.is_link_local()
        && !ip.is_unspecified()
        && !ip.is_broadcast()
        && !ip.is_multicast()
        && !ip.is_documentation()
        && octets[0] != 0 // 0.0.0.0/8, "this network"
        && !(octets[0] == 100 && (64..=127).contains(&octets[1])) // CGNAT
        && !(octets[0] == 192 && octets[1] == 0 && octets[2] == 0) // IETF protocol assignments
        && !(octets[0] == 198 && (18..=19).contains(&octets[1])) // benchmarking
        && !(octets[0] == 192 && octets[1] == 88 && octets[2] == 99) // 6to4 relay anycast
        && octets[0] < 224
}

fn public_ipv6(ip: Ipv6Addr) -> bool {
    // Both v4-in-v6 forms: `::ffff:a.b.c.d` (mapped) and the deprecated
    // `::a.b.c.d` (compatible). `::1` and `::` unwrap into 0.0.0.0/8.
    if let Some(ipv4) = ip.to_ipv4() {
        return public_ipv4(ipv4);
    }
    let segments = ip.segments();
    let embedded = |hi: u16, lo: u16| Ipv4Addr::from((u32::from(hi) << 16) | u32::from(lo));
    if segments[..6] == [0x0064, 0xff9b, 0, 0, 0, 0] {
        return public_ipv4(embedded(segments[6], segments[7]));
    }
    if segments[0] == 0x2002 {
        return public_ipv4(embedded(segments[1], segments[2]));
    }
    !ip.is_multicast()
        && (segments[0] & 0xfe00) != 0xfc00
        && (segments[0] & 0xffc0) != 0xfe80
        && (segments[0] & 0xffc0) != 0xfec0
        && !(segments[0] == 0x2001 && segments[1] == 0x0db8)
}

/// Parsed path properties of a file-shaped HTTP(S) URL, shared by the
/// download-shape checks so scheme, directory, blob-viewer, version, and route
/// rules live in one place.
struct UrlFileShape<'a> {
    components: Vec<&'a str>,
    filename_lower: String,
    explicit_download_path: bool,
}

fn url_file_shape(url: &Url) -> Option<UrlFileShape<'_>> {
    if !matches!(url.scheme(), "http" | "https") {
        return None;
    }
    let path = url.path();
    // A path ending in `/` names a directory, not a file: whatever a server
    // returns for it is an index or a landing page, never the download itself,
    // even when the last component (`/project/x/0.40.0/`) parses as a filename.
    if path.ends_with('/') {
        return None;
    }
    let components: Vec<&str> = path
        .split('/')
        .filter(|component| !component.is_empty())
        .collect();
    let filename = *components.last()?;
    if is_code_host_web_page(url, &components)
        || filename == "."
        || filename == ".."
        || is_version_shaped(filename)
    {
        return None;
    }
    let filename_lower = filename.to_ascii_lowercase();
    // A download route names the file that follows it, so the route word
    // cannot also be the basename: `/repos/o/r/releases` is the listing API,
    // not the asset, and unauthenticated it only ever answers 403.
    if DOWNLOAD_URL_PATH_COMPONENTS.contains(&filename_lower.as_str()) {
        return None;
    }
    let explicit_download_path = components.iter().any(|component| {
        DOWNLOAD_URL_PATH_COMPONENTS
            .iter()
            .any(|route| component.eq_ignore_ascii_case(route))
    });
    Some(UrlFileShape {
        components,
        filename_lower,
        explicit_download_path,
    })
}

/// Whether a discovered URL looks enough like a dropper download to spend a
/// network request on it.
///
/// This is deliberately a shape check, not a content or reputation check:
/// direct scans still fetch exactly what the operator names, and a URL with a
/// plausible payload basename remains eligible even when its host is unknown.
pub(super) fn looks_like_dropper_download_url(url: &Url) -> bool {
    let Some(shape) = url_file_shape(url) else {
        return false;
    };
    let has_dot = shape.filename_lower.contains('.');
    let extension = shape
        .filename_lower
        .rsplit_once('.')
        .and_then(|(stem, ext)| (!stem.is_empty() && !ext.is_empty()).then_some(ext));
    let has_payload_extension = extension.is_some_and(|ext| {
        ext.len() <= 12
            && ext.bytes().all(|byte| byte.is_ascii_alphanumeric())
            && !NON_PAYLOAD_URL_EXTENSIONS.contains(&ext)
    });
    let extensionless_download =
        !has_dot && shape.explicit_download_path && shape.components.len() >= 2;

    // A basename with a plausible extension is enough; an extensionless name
    // needs an explicit file/download route and at least one component before
    // the basename (`/download` itself is still just an endpoint).
    if !has_payload_extension && !extensionless_download {
        return false;
    }

    // An API host or endpoint with a file-shaped response is still allowed
    // when the URL says it is fetching a file. This keeps routes such as
    // `/releases/download/...`, `/raw/...`, and Telegram-style `/file/...`
    // eligible while dropping `/api/v1/models`, `/graphql`, and similar
    // service calls (which already fail the basename test in most cases).
    let api_host = url
        .host_str()
        .and_then(|host| host.split('.').next())
        .is_some_and(|label| label.eq_ignore_ascii_case("api"));
    let api_path = shape.components.iter().any(|component| {
        API_URL_PATH_COMPONENTS
            .iter()
            .any(|route| component.eq_ignore_ascii_case(route))
    });
    !(api_host || api_path) || shape.explicit_download_path
}

/// Whether `url` is a `.txt` payload hosted on an explicit raw/download route
/// or raw-content host (e.g. `raw.githubusercontent.com/.../stage2.txt`,
/// `.../raw/branch/master/data.txt`). Ordinary scans skip `.txt` as a page/doc
/// asset; files with strong download+sink intent still follow these because
/// staged base64/pickle/script payloads are frequently served as `.txt`.
pub(super) fn looks_like_raw_text_payload_url(url: &Url) -> bool {
    let Some(shape) = url_file_shape(url) else {
        return false;
    };
    let is_txt = shape
        .filename_lower
        .rsplit_once('.')
        .is_some_and(|(stem, ext)| !stem.is_empty() && ext == "txt");
    if !is_txt {
        return false;
    }
    let raw_host = url.host_str().is_some_and(|host| {
        RAW_CONTENT_HOSTS
            .iter()
            .any(|candidate| host.eq_ignore_ascii_case(candidate))
    });
    raw_host || shape.explicit_download_path
}

/// Whether `reference`'s URL is only a directory prefix cut back from a
/// templated URL in `reference.evidence` (for example `http://host/` cut from
/// `http://host/spider.$X`). Fetching the bare directory would spend a URL
/// budget slot on an index page instead of the expanded artifact URLs.
fn is_truncated_url_prefix(reference: &Reference) -> bool {
    let RefLocator::Url(raw) = &reference.locator else {
        return false;
    };
    if !raw.ends_with('/') {
        return false;
    }
    let evidence = reference.evidence.to_ascii_lowercase();
    let needle = raw.to_ascii_lowercase();
    let mut saw_occurrence = false;
    let mut rest = evidence.as_str();
    while let Some((_, after)) = rest.split_once(&needle) {
        saw_occurrence = true;
        let next = after.chars().next();
        if next.is_none_or(|c| {
            c.is_whitespace()
                || matches!(
                    c,
                    '"' | '\'' | '`' | '|' | ';' | ')' | ']' | '>' | '<' | ','
                )
        }) {
            return false;
        }
        rest = after;
    }
    saw_occurrence
}

/// One token of a command line, possibly embedded inside host-language source
/// (`new String[]{"cmd","/c","curl ..."}`, `system("wget ...")`, `((curl ...))`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CommandToken<'a> {
    /// A single pipe (`|`), not logical OR (`||`).
    Pipe,
    /// Another pipeline or statement boundary (`||`, `&&`, `&`, `;`).
    Break,
    /// A command or argument word, with host-language quoting and grouping
    /// punctuation separated.
    Word(&'a str),
}

/// Split command-line evidence into words and control operators so commands
/// embedded in host-language strings (JSP, ASPX, Java, C#, PHP, ...) or shell
/// subshells (`((curl ...))`) tokenize the same as standalone shell lines.
fn command_tokens(mut rest: &str) -> impl Iterator<Item = CommandToken<'_>> {
    let is_delim = |c: char| {
        c.is_whitespace()
            || matches!(
                c,
                '"' | '\''
                    | '`'
                    | '^'
                    | '('
                    | ')'
                    | '{'
                    | '}'
                    | '['
                    | ']'
                    | ','
                    | '\u{2018}'
                    | '\u{2019}'
                    | '\u{201c}'
                    | '\u{201d}'
            )
    };
    let is_escaped_quote = |s: &str| s.starts_with("\\\"") || s.starts_with("\\'");
    std::iter::from_fn(move || {
        loop {
            if is_escaped_quote(rest) {
                rest = rest.get(2..)?;
                continue;
            }
            let first = rest.chars().next()?;
            if is_delim(first) {
                rest = rest.get(first.len_utf8()..)?;
                continue;
            }
            break;
        }
        if let Some(after) = rest.strip_prefix("||").or_else(|| rest.strip_prefix("&&")) {
            rest = after;
            return Some(CommandToken::Break);
        }
        if let Some(after) = rest.strip_prefix('|') {
            rest = after;
            return Some(CommandToken::Pipe);
        }
        if let Some(after) = rest.strip_prefix('&').or_else(|| rest.strip_prefix(';')) {
            rest = after;
            return Some(CommandToken::Break);
        }
        let is_url = rest
            .get(..7)
            .is_some_and(|head| head.eq_ignore_ascii_case("http://"))
            || rest
                .get(..8)
                .is_some_and(|head| head.eq_ignore_ascii_case("https://"));
        let mut end = rest.len();
        for (at, c) in rest.char_indices() {
            let tail = rest.get(at..).unwrap_or_default();
            let stop = if is_delim(c) || matches!(c, '|' | ';') || is_escaped_quote(tail) {
                true
            } else if c == '&' {
                // Keep query separators (`?a=1&b=2`) inside a URL intact while
                // still breaking on `&&` immediately following an unquoted URL.
                !is_url || tail.starts_with("&&")
            } else {
                false
            };
            if stop {
                end = at;
                break;
            }
        }
        let (word, after) = rest.split_at_checked(end)?;
        rest = after;
        Some(CommandToken::Word(word))
    })
}

/// The executable name `word` invokes (bare or rooted path, never a URL),
/// lowercased with any `.exe` suffix stripped.
fn command_name(word: &str) -> Option<String> {
    if word.contains("://") {
        return None;
    }
    let base = if word.starts_with('/') || word.starts_with("./") {
        word.rsplit('/').next()?
    } else if word.contains('\\') {
        word.rsplit('\\').next()?
    } else {
        word
    };
    let lowered = base.to_ascii_lowercase();
    Some(lowered.strip_suffix(".exe").unwrap_or(&lowered).to_owned())
}

/// A command-line HTTP client recognized in evidence.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FetchClient {
    Curl,
    Wget,
    PowerShell,
}

fn fetch_client(word: &str) -> Option<FetchClient> {
    let name = command_name(word)?;
    match name.replace('-', "").as_str() {
        "curl" => Some(FetchClient::Curl),
        "wget" => Some(FetchClient::Wget),
        "iwr" | "irm" | "invokewebrequest" | "invokerestmethod" => Some(FetchClient::PowerShell),
        _ => None,
    }
}

/// A URL fetched directly into `IEX`/`Invoke-Expression` is a dropper edge even
/// when its final path component is opaque (`/abc123`) or extensionless. The
/// response is executable by construction, and these one-line fetch/evaluate
/// forms are uncommon enough that following them is more useful than applying
/// the ordinary download-shape filter. The evidence is the recognizer's full
/// command line, so an unrelated URL elsewhere in a file does not qualify.
pub(super) fn is_eval_pipeline_url(reference: &Reference) -> bool {
    if reference.kind != RefKind::UrlFetch || is_truncated_url_prefix(reference) {
        return false;
    }
    if !reference.evidence.contains('|') {
        return false;
    }
    let mut saw_fetch = false;
    let mut saw_pipe = false;
    for token in command_tokens(&reference.evidence) {
        match token {
            CommandToken::Break => {
                saw_fetch = false;
                saw_pipe = false;
            }
            CommandToken::Pipe => {
                if saw_fetch {
                    saw_pipe = true;
                }
            }
            CommandToken::Word(word) => {
                if saw_pipe
                    && command_name(word).is_some_and(|name| {
                        matches!(
                            name.replace('-', "").as_str(),
                            "iex"
                                | "invokeexpression"
                                | "sh"
                                | "bash"
                                | "zsh"
                                | "ash"
                                | "dash"
                                | "cmd"
                                | "powershell"
                                | "pwsh"
                        )
                    })
                {
                    return true;
                }
                if fetch_client(word).is_some() {
                    saw_fetch = true;
                }
            }
        }
    }
    false
}

/// A URL a fetch command saves to a named file (`curl -o f URL`, `wget -O f
/// URL`, `iwr URL -OutFile f`) is a staged-download edge even when its path is
/// an opaque API route: the command states the response is an artifact to keep,
/// which is exactly the download-then-execute dropper shape. `wget -qO-` and
/// `-o -` write to stdout and do not qualify; a pipe into a shell is
/// [`is_eval_pipeline_url`]'s case. Flags are only read between a fetch command
/// and the end of its pipeline stage, so `unzip -o` after `&&` does not count.
pub(super) fn is_download_to_file_url(reference: &Reference) -> bool {
    if reference.kind != RefKind::UrlFetch || is_truncated_url_prefix(reference) {
        return false;
    }
    let mut tokens = command_tokens(&reference.evidence).peekable();
    let mut client: Option<FetchClient> = None;
    while let Some(token) = tokens.next() {
        let word = match token {
            CommandToken::Pipe | CommandToken::Break => {
                client = None;
                continue;
            }
            CommandToken::Word(word) => word,
        };
        if let Some(found) = fetch_client(word) {
            client = Some(found);
            continue;
        }
        let Some(active) = client else {
            continue;
        };
        let lowered = word.to_ascii_lowercase();
        // `curl -O` / `--remote-name` writes to a file named after the URL
        // and takes no following argument.
        if active == FetchClient::Curl && lowered == "--remote-name" {
            return true;
        }
        // Shell stdout redirection (`> file`, `>> file`, `1> file`, `url>file`)
        // writes the fetched body to disk; ignore stderr (`2>`) and sinks.
        if !lowered.starts_with("2>")
            && !lowered.starts_with("&>")
            && let Some((_, after_gt)) = word.split_once('>')
        {
            let target = after_gt.trim_start_matches('>');
            let target = if target.is_empty() {
                match tokens.peek() {
                    Some(CommandToken::Word(next)) => *next,
                    _ => "",
                }
            } else {
                target
            };
            let target_lower = target.to_ascii_lowercase();
            if !target.is_empty()
                && !matches!(target_lower.as_str(), "-" | "/dev/null" | "nul" | "nul:")
                && !target.starts_with('&')
            {
                return true;
            }
            continue;
        }
        // The value an output flag names: attached (`-ofile`, `--output=f`,
        // `-qO-`, `-OutFile:f`) or the following word.
        let value = if let Some(long) = lowered.strip_prefix("--") {
            match long.split_once('=') {
                Some(("output" | "output-document", value)) => Some(value),
                None if matches!(long, "output" | "output-document") => None,
                _ => continue,
            }
        } else if lowered == "-outfile" {
            None
        } else if let Some(attached) = lowered.strip_prefix("-outfile:") {
            Some(attached)
        } else if let Some(cluster) = word.strip_prefix('-') {
            // A short-flag cluster such as `-sLo` or `-qO-`: find the output
            // flag among leading letters; what follows it is its value.
            let Some((_, flag_and_value)) = cluster
                .find(['o', 'O'])
                .and_then(|at| cluster.split_at_checked(at))
                .filter(|(flags, _)| flags.bytes().all(|b| b.is_ascii_alphabetic()))
            else {
                continue;
            };
            let attached = flag_and_value.get(1..).unwrap_or_default();
            if active == FetchClient::Curl && flag_and_value.starts_with('O') && attached.is_empty()
            {
                return true;
            }
            (!attached.is_empty()).then_some(attached)
        } else {
            continue;
        };
        let value = value.or_else(|| match tokens.peek() {
            Some(CommandToken::Word(next)) => Some(*next),
            _ => None,
        });
        if value.is_some_and(|value| !value.is_empty() && value != "-") {
            return true;
        }
    }
    false
}

/// User-Agents of the command-line clients a staged download names. Pinned to
/// current releases; a staging server gates on the product token, not the
/// exact version.
pub(super) const CURL_USER_AGENT: &str = "curl/8.7.1";
pub(super) const WGET_USER_AGENT: &str = "Wget/1.21.4";
pub(super) const POWERSHELL_USER_AGENT: &str =
    "Mozilla/5.0 (Windows NT; Windows NT 10.0; en-US) WindowsPowerShell/5.1.19041.4648";

/// The browser a page's scripts and frames are fetched as. Drive-by kits serve
/// their stages to the device they target and a 404 to anything else, and
/// those seen in the wild on compromised sites target iPhones.
pub(super) const BROWSER_USER_AGENT: &str = "Mozilla/5.0 (iPhone; CPU iPhone OS 18_5 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.5 Mobile/15E148 Safari/604.1";

/// The same iPhone a few iOS releases back, asked once when the current one is
/// refused: a kit serves only the versions its chain can exploit.
pub(super) const OLDER_BROWSER_USER_AGENT: &str = "Mozilla/5.0 (iPhone; CPU iPhone OS 16_6 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/16.6 Mobile/15E148 Safari/604.1";

/// The `Referer` a browser sends for a cross-origin load from `page` under its
/// default policy: the page's origin. Kits serve their stages only to visitors
/// arriving from the sites they infected.
pub(super) fn page_referer(page: &str) -> Option<String> {
    let origin = Url::parse(page).ok()?.origin();
    origin
        .is_tuple()
        .then(|| format!("{}/", origin.ascii_serialization()))
}

/// Whether `page` is the warning Cloudflare serves in place of a URL it blocks
/// for distributing malware.
fn is_malware_warning(page: &[u8]) -> bool {
    let contains = |needle: &[u8]| page.windows(needle.len()).any(|bytes| bytes == needle);
    contains(b"<title>Suspected Malware | Cloudflare</title>") && contains(b"/cdn-cgi/phish-bypass")
}

/// Most of a refusal read to see whether it is a malware warning.
const WARNING_MAX_BYTES: u64 = 64 * 1024;

/// The User-Agent the command that names a URL reference would send.
///
/// Staging servers routinely answer only the client their one-liner uses: a
/// C2 behind `curl -L … | sh` returns 403 to a browser or a scanner that
/// announces itself, so fetching as `fletch` retrieves nothing. A redirect
/// destination continues a download chain and is fetched as curl, the client
/// such chains overwhelmingly use. What a page loads is fetched as a browser.
/// `None` (no fetch command in the evidence) keeps fletch's own agent.
pub(super) fn client_user_agent(reference: &Reference) -> Option<&'static str> {
    if reference.kind != RefKind::UrlFetch {
        return None;
    }
    if is_redirect_destination(reference) {
        return Some(CURL_USER_AGENT);
    }
    if is_browser_reference(reference) {
        return Some(BROWSER_USER_AGENT);
    }
    command_tokens(&reference.evidence).find_map(|token| match token {
        CommandToken::Word(word) => match fetch_client(word)? {
            FetchClient::Curl => Some(CURL_USER_AGENT),
            FetchClient::Wget => Some(WGET_USER_AGENT),
            FetchClient::PowerShell => Some(POWERSHELL_USER_AGENT),
        },
        CommandToken::Pipe | CommandToken::Break => None,
    })
}

/// A fetch backend that requests each URL with the User-Agent of the client
/// that names it (see [`client_user_agent`]), keyed by locator, and retries
/// synthesized protocol-less `https://` URLs over `http://` on transport/TLS
/// failure. Only a plain GET is dressed so; every other request passes through
/// unchanged.
pub(super) struct AsClient<'a> {
    pub(super) net: &'a dyn Fetch,
    pub(super) agents: HashMap<String, &'static str>,
    pub(super) http_fallback: HashSet<String>,
    /// The URLs Cloudflare answered with its malware warning.
    pub(super) malware_blocked: Mutex<HashSet<String>>,
    /// What the page loading these references sends as `Referer`, on requests
    /// made as a browser (see [`page_referer`]).
    pub(super) referer: Option<String>,
}

impl AsClient<'_> {
    /// `request` sent with `agent` as its User-Agent, and as a browser with the
    /// page's `Referer`.
    fn send_as(&self, request: &Request<'_>, agent: &str) -> Result<Fetched, FetchError> {
        let page = self
            .referer
            .as_deref()
            .filter(|_| matches!(agent, BROWSER_USER_AGENT | OLDER_BROWSER_USER_AGENT));
        let headers = [("User-Agent", agent), ("Referer", page.unwrap_or_default())];
        let mut dressed = *request;
        dressed.headers = if page.is_some() {
            &headers
        } else {
            &headers[..1]
        };
        self.net.send(&dressed)
    }
}

/// Whether `reference` was synthesized from a protocol-less fetch command
/// (`curl 203.0.113.5:8080/a.bin` -> `https://203.0.113.5:8080/a.bin`), making
/// an `http://` fallback appropriate when HTTPS fails at transport/TLS level.
pub(super) fn supports_http_fallback(reference: &Reference) -> bool {
    let RefLocator::Url(url) = &reference.locator else {
        return false;
    };
    reference.kind == RefKind::UrlFetch
        && url.starts_with("https://")
        && !reference.evidence.to_ascii_lowercase().contains("https://")
}

impl Fetch for AsClient<'_> {
    fn send(&self, request: &Request<'_>) -> Result<Fetched, FetchError> {
        let plain =
            request.method == Method::Get && request.headers.is_empty() && !request.any_status;
        let send_one = |req: &Request<'_>| match self.agents.get(request.url) {
            Some(&agent) if plain => self.send_as(req, agent),
            _ => self.net.send(req),
        };
        let result = send_one(request);
        let as_browser = plain && self.agents.get(request.url) == Some(&BROWSER_USER_AGENT);
        if as_browser && matches!(result, Err(FetchError::Status(403))) {
            // The refusal's body says why, and a plain send discards it.
            let mut again = *request;
            again.any_status = true;
            again.spool = None;
            again.max_bytes = Some(WARNING_MAX_BYTES);
            if self
                .send_as(&again, BROWSER_USER_AGENT)
                .is_ok_and(|page| page.status == 403 && is_malware_warning(&page.bytes))
            {
                tracing::warn!(url = ?request.url, "Cloudflare blocks this URL as malware");
                self.malware_blocked
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .insert(request.url.to_owned());
                return result;
            }
        }
        if as_browser && matches!(result, Err(FetchError::Status(400..=428 | 430..=499))) {
            let older = self.send_as(request, OLDER_BROWSER_USER_AGENT);
            if older.is_ok() {
                tracing::info!(url = ?request.url, "served only to an older iOS");
                return older;
            }
        }
        if plain
            && matches!(result, Err(FetchError::Transport(_)))
            && self.http_fallback.contains(request.url)
            && let Some(rest) = request.url.strip_prefix("https://")
        {
            let fallback_url = format!("http://{rest}");
            let mut retry = *request;
            retry.url = &fallback_url;
            return send_one(&retry);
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

/// [`Reference::source`] for a URL that a fetched redirect page names as its
/// destination (see [`redirect_destinations`]). A tag in a text field, because
/// next-hop references are fletch's type and ride the analysis cache as such;
/// [`is_redirect_destination`] is the one place that reads it.
pub(super) const REDIRECT_DESTINATION_SOURCE: &str = "redirect-destination";

/// Whether a fetched redirect page named this reference as its destination.
pub(super) fn is_redirect_destination(r: &Reference) -> bool {
    r.source == REDIRECT_DESTINATION_SOURCE
}

/// Redirect pages larger than this are real sites, not an interstitial.
pub(super) const REDIRECT_PAGE_MAX_BYTES: usize = 1024 * 1024;

/// Most redirect pages a chain may pass through before depth accounting
/// resumes; bounds the extra hops [`orchestrate`](super::orchestrate)'s
/// redirect credit can grant.
pub(super) const MAX_REDIRECT_HOPS: u8 = 3;

/// Destinations an HTML redirect page sends its visitor to: a
/// `<meta http-equiv=refresh content="0; url=…">`, a URL-shortener
/// interstitial's hidden destination field (`<input type=hidden id=long_url
/// value=…>`), or a script's `location = "…"` / `location.replace("…")`.
///
/// A dropper URL behind a shortener (`curl -L https://short.link/x | sh`)
/// answers with such a page whenever the shortener shows a preview or safety
/// warning instead of a 3xx. The page is not the payload; the destination is.
/// Only absolute http(s) URLs are returned.
pub(super) fn redirect_destinations(bytes: &[u8]) -> Vec<String> {
    if bytes.len() > REDIRECT_PAGE_MAX_BYTES {
        return Vec::new();
    }
    // Cheap byte-level precheck on the opening window before allocating a full
    // UTF-8 + lowercased copy: every binary, archive, pickle, or script that
    // does not open with HTML markup exits here with zero allocations.
    let head_bytes = bytes.get(..bytes.len().min(1024)).unwrap_or_default();
    let trimmed = head_bytes
        .strip_prefix(&[0xEF, 0xBB, 0xBF])
        .unwrap_or(head_bytes)
        .trim_ascii_start();
    if !trimmed.starts_with(b"<") {
        return Vec::new();
    }
    let head = String::from_utf8_lossy(trimmed).to_ascii_lowercase();
    if !["<!doctype html", "<html", "<head", "<meta"]
        .iter()
        .any(|marker| head.contains(marker))
    {
        return Vec::new();
    }
    let html = String::from_utf8_lossy(bytes);
    let lower = html.to_ascii_lowercase();
    let (html, lower): (&str, &str) = (&html, &lower);
    // A match inside an earlier same-name tag's body is attribute text, not a
    // tag, and once no `>` remains no later tag can close. Skipping both keeps the scan
    // linear: a hostile page of `<input <input <input …` with one `>` at the
    // end would otherwise re-scan and copy the whole tail per match.
    let tags = |name: &'static str| {
        let mut consumed = 0;
        lower.match_indices(name).filter_map(move |(at, _)| {
            if at < consumed {
                return None;
            }
            let Some(close) = html.get(at..).and_then(|rest| rest.find('>')) else {
                consumed = html.len();
                return None;
            };
            let end = at + close;
            consumed = end;
            html.get(at + name.len()..end)
                .filter(|body| body.starts_with(|c: char| c.is_ascii_whitespace()))
        })
    };

    let mut found = Vec::new();
    for tag in tags("<meta") {
        if html_attr(tag, "http-equiv").is_some_and(|v| v.eq_ignore_ascii_case("refresh"))
            && let Some(content) = html_attr(tag, "content")
            && let Some(at) = content.to_ascii_lowercase().find("url=")
            && let Some(url) = content.get(at + "url=".len()..)
        {
            found.push(url.trim_matches(|c: char| c.is_whitespace() || c == '\''));
        }
    }
    for tag in tags("<input") {
        let names_url = ["id", "name"].iter().any(|attr| {
            html_attr(tag, attr).is_some_and(|v| v.to_ascii_lowercase().contains("url"))
        });
        if names_url
            && html_attr(tag, "type").is_some_and(|v| v.eq_ignore_ascii_case("hidden"))
            && let Some(value) = html_attr(tag, "value")
        {
            found.push(value);
        }
    }
    for (at, keyword) in html.match_indices("location") {
        let Some(rest) = html.get(at + keyword.len()..) else {
            continue;
        };
        let rest = rest.strip_prefix(".href").unwrap_or(rest).trim_start();
        let rest = match rest.strip_prefix('=') {
            Some(assigned) if !assigned.starts_with('=') => assigned,
            Some(_) => continue,
            None => match rest
                .strip_prefix(".replace(")
                .or_else(|| rest.strip_prefix(".assign("))
            {
                Some(argument) => argument,
                None => continue,
            },
        }
        .trim_start();
        let Some(quote @ ('"' | '\'' | '`')) = rest.chars().next() else {
            continue;
        };
        // `rest` opens with the quote, so the literal is the second piece.
        if let Some(value) = rest.split(quote).nth(1) {
            found.push(value);
        }
    }

    // First-seen order, deduplicated through a set: a hostile page can name
    // thousands of destinations, and a linear `contains` makes that quadratic.
    let mut seen = std::collections::HashSet::new();
    let mut urls: Vec<String> = Vec::new();
    for url in found {
        let url = url.replace("\\/", "/").replace("&amp;", "&");
        let lowered = url.to_ascii_lowercase();
        if (lowered.starts_with("https://") || lowered.starts_with("http://"))
            && seen.insert(url.clone())
        {
            urls.push(url);
        }
    }
    urls
}

/// The value of attribute `name` in the body of one HTML start tag, quoted or
/// bare. Attribute names match case-insensitively.
fn html_attr<'a>(tag: &'a str, name: &str) -> Option<&'a str> {
    // ASCII lowercasing keeps every byte offset, so `lower` indexes `tag`.
    let lower = tag.to_ascii_lowercase();
    let mut from = 0;
    while let Some(found) = lower.get(from..)?.find(name) {
        let start = from + found;
        from = start + name.len();
        if !lower
            .get(..start)
            .is_some_and(|before| before.ends_with(|c: char| c.is_ascii_whitespace()))
        {
            continue;
        }
        let Some(value) = tag.get(from..)?.trim_start().strip_prefix('=') else {
            continue;
        };
        let value = value.trim_start();
        return match value.chars().next() {
            Some(quote @ ('"' | '\'')) => value.split(quote).nth(1),
            _ => value.split(|c: char| c.is_ascii_whitespace()).next(),
        };
    }
    None
}

/// Mark the references a fetched redirect page names as its destination, so
/// the fetch gate follows them as the continuation of the edge that reached
/// the page. A destination the byte hunt missed (a script-escaped `https:\/\/`)
/// is added.
pub(super) fn mark_redirect_destinations(bytes: &[u8], refs: &mut Vec<Reference>) {
    let destinations = redirect_destinations(bytes);
    if destinations.is_empty() {
        return;
    }
    // Indexed once: a hostile page can name thousands of destinations, and a
    // search of `refs` per destination would be quadratic in them.
    let mut by_url: HashMap<String, usize> = HashMap::new();
    for (i, r) in refs.iter().enumerate() {
        if let RefLocator::Url(u) = &r.locator {
            by_url.entry(u.clone()).or_insert(i);
        }
    }
    tracing::info!(
        destinations = destinations.len(),
        "fetched page is a redirect; following its destination"
    );
    for url in destinations {
        tracing::debug!(url = ?url, "redirect destination");
        match by_url.get(&url) {
            Some(&i) => {
                let reference = &mut refs[i];
                reference.kind = RefKind::UrlFetch;
                REDIRECT_DESTINATION_SOURCE.clone_into(&mut reference.source);
            }
            None => refs.push(Reference::new(
                RefLocator::Url(url.clone()),
                RefKind::UrlFetch,
                REDIRECT_DESTINATION_SOURCE,
                url,
            )),
        }
    }
}
