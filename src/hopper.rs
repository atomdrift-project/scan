//! The hopper wire: the credential, the HTTP client, and the addresses
//! `--hopper` and `--hopper-replica` name. Retries follow `crate::retry`, as every call out does.
//!
//! Hopper holds the corpus: every result this process files, and every verdict
//! it may reuse instead of analyzing again. [`crate::upload`] files results,
//! [`crate::corpus_precheck`] asks before a dependency is analyzed, and the
//! server's corpus reader answers lookups the local index cannot; all three
//! reach hopper through what is here.

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use anyhow::Context as _;
use reqwest::StatusCode;

/// The process's hopper token, and the file it was (or would have been)
/// read from — resolved once, environment included.
///
/// The first non-empty line of `~/.tok/hopper` — the same convention as
/// `~/.tok/openrouter` and `~/.tok/scan`. A supervised service inherits its
/// account's `HOME`, so it finds the file with no plumbing, and the token
/// stays off argv and out of the environment.
///
/// Resolved once per process: hopper reads its own copy once at startup too,
/// so rotation is a restart on both ends.
fn credentials() -> &'static (Option<String>, Option<PathBuf>) {
    static CREDENTIALS: OnceLock<(Option<String>, Option<PathBuf>)> = OnceLock::new();
    CREDENTIALS.get_or_init(|| {
        let path = crate::interpret::tok_path("hopper");
        (
            path.as_deref().and_then(crate::interpret::read_token_file),
            path,
        )
    })
}

/// Bearer token for hopper's API, or `None` when hopper is unauthenticated.
/// Never the origin, never logged.
#[must_use]
pub fn token() -> Option<&'static str> {
    credentials().0.as_deref()
}

/// The process's blocking HTTP client for hopper, with `REQUEST_TIMEOUT` as
/// its default per-request ceiling.
///
/// Built on first use, on whichever plain thread first needs it — the uploader
/// thread or an analysis thread, never the async runtime `serve` builds its
/// uploader from, where reqwest refuses to build a blocking client and panics
/// dropping the half-built one. A static is never dropped there either. `None`,
/// said once, when it cannot be built: callers then stop rather than fall back
/// to a client without timeouts.
pub fn http() -> Option<&'static reqwest::blocking::Client> {
    static HTTP: OnceLock<Option<reqwest::blocking::Client>> = OnceLock::new();
    HTTP.get_or_init(|| {
        reqwest::blocking::Client::builder()
            .timeout(REQUEST_TIMEOUT)
            // A blackholed address must fail fast so the retry moves on to the
            // next endpoint, rather than spend the transfer ceiling connecting.
            .connect_timeout(CONNECT_TIMEOUT)
            .redirect(same_host_redirects())
            // Hopper refuses a client that does not name itself.
            .user_agent(concat!("atomdrift-scan/", env!("CARGO_PKG_VERSION")))
            .build()
            .map_err(|e| {
                tracing::error!(error = %error_chain(&e), "cannot build the hopper HTTP client; hopper calls disabled");
            })
            .ok()
    })
    .as_ref()
}

/// Split an address list into its addresses, in preference order.
///
/// A list names one hopper reached more than one way, a LAN address ahead of
/// a public one; [`primary`] and [`replica`] each take the first that answers.
/// The primary and its replicas are separate lists (`--hopper` and
/// `--hopper-replica`), so no address's role is inferred from where it sits.
#[must_use]
pub fn endpoints(raw: &str) -> Vec<String> {
    raw.split(',')
        .map(|url| url.trim().trim_end_matches('/').trim().to_string())
        .filter(|url| !url.is_empty())
        .collect()
}

/// Refuse an address list no hopper could be reached at: a bare `host:port`, a
/// flag-like `1` or `true`, an unexpanded `$VARIABLE`, a pasted token. A blank
/// list is valid: it says "no hopper".
///
/// Only the spelling is judged; nothing is contacted, since a hopper that is
/// down is not a misconfiguration.
///
/// # Errors
/// Says which address is wrong and why, without repeating it: a mistaken value
/// may be a credential.
pub fn check(raw: &str) -> anyhow::Result<()> {
    for (i, endpoint) in endpoints(raw).iter().enumerate() {
        if let Some(problem) = address_problem(endpoint) {
            anyhow::bail!(
                "address {} {problem}; expected a URL like http://hopper.lan:8081",
                i + 1
            );
        }
    }
    Ok(())
}

/// Why `endpoint` cannot be a hopper's base URL, or `None` when it can.
fn address_problem(endpoint: &str) -> Option<&'static str> {
    // The URL parser forgives `http:host`, and reads `http://http://host` as
    // a host named "http".
    if endpoint.matches("://").count() != 1 {
        return Some("is not a single http:// or https:// URL");
    }
    let Ok(url) = reqwest::Url::parse(endpoint) else {
        return Some("is not a valid URL");
    };
    if !matches!(url.scheme(), "http" | "https") {
        return Some("is not an http:// or https:// URL");
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Some("holds a credential, which belongs in ~/.tok/hopper");
    }
    // Request paths are appended to the address, so these would swallow them.
    if url.query().is_some() || url.fragment().is_some() {
        return Some("has a query or fragment");
    }
    if url.port() == Some(0) {
        return Some("has port 0");
    }
    let host = url.host_str().unwrap_or_default();
    let ip = host.trim_matches(['[', ']']).parse::<IpAddr>();
    match ip {
        // The parser reads `http://1` as 0.0.0.1.
        Ok(IpAddr::V4(ip)) if ip.octets()[0] == 0 || ip.is_broadcast() || ip.is_multicast() => {
            Some("names an IP address no server can have")
        }
        Ok(IpAddr::V6(ip)) if ip.is_unspecified() || ip.is_multicast() => {
            Some("names an IP address no server can have")
        }
        Err(_)
            if !host
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || "-._".contains(c)) =>
        {
            Some("has a host name with unexpected characters (an unexpanded variable?)")
        }
        Err(_) if is_placeholder(host) => Some("names a placeholder host"),
        _ => None,
    }
}

/// Whether `host` is under a name reserved for documentation (RFC 2606), as a
/// value copied from the `--help` text is.
fn is_placeholder(host: &str) -> bool {
    let host = host.trim_end_matches('.');
    [
        "example.com",
        "example.net",
        "example.org",
        "example",
        "invalid",
    ]
    .iter()
    .any(|name| {
        host.strip_suffix(name)
            .is_some_and(|rest| rest.is_empty() || rest.ends_with('.'))
    })
}

/// Whether a credential sent to `url` crosses the network in cleartext: plain
/// `http://` to anything but loopback. A WireGuard or Tailscale address, which
/// encrypts on its own, cannot be told apart and so still counts.
pub(crate) fn is_cleartext(url: &reqwest::Url) -> bool {
    url.scheme() == "http" && !crate::hosts::is_loopback(url)
}

/// The redirect policy for a client that sends samples, prompts or credentials
/// to an address an operator named: followed on that host only, and never from
/// https to http.
///
/// reqwest drops `Authorization` when a redirect changes host, but a 307 or 308
/// also resends the body, so by default whatever answers for the address could
/// send a private sample anywhere.
pub(crate) fn same_host_redirects() -> reqwest::redirect::Policy {
    const MAX_REDIRECTS: usize = 10;
    reqwest::redirect::Policy::custom(|attempt| {
        if attempt.previous().len() > MAX_REDIRECTS {
            return attempt.error("too many redirects");
        }
        let next = attempt.url();
        let stays = attempt.previous().last().is_some_and(|from| {
            let same_origin = next.scheme() == from.scheme()
                && next.port_or_known_default() == from.port_or_known_default();
            let upgraded = from.scheme() == "http" && next.scheme() == "https";
            next.host_str() == from.host_str() && (same_origin || upgraded)
        });
        if stays {
            attempt.follow()
        } else {
            attempt.error("refused a redirect to another host, port or cleartext http")
        }
    })
}

/// Warn, once per address, when the hopper token would cross the network in
/// cleartext (see `is_cleartext`). The token is write access to the corpus,
/// so it should only travel over TLS or a network that encrypts on its own.
pub fn warn_if_cleartext(raw: &str) {
    if token().is_none() {
        return;
    }
    for endpoint in endpoints(raw) {
        if reqwest::Url::parse(&endpoint).is_ok_and(|url| is_cleartext(&url)) {
            tracing::warn!(
                hopper = %endpoint,
                "the hopper token is sent to this address in cleartext; use https unless the network itself is encrypted"
            );
        }
    }
}

/// The primary address: the first in `raw` that says it is the primary.
///
/// Every write goes here, and every read first. Decided once per list, at the
/// first call: each address is asked `GET /_/replica` in turn, so one that
/// cannot be reached costs a single `ROLE_PROBE_TIMEOUT` at startup rather
/// than a timeout on every call, and the choice holds until the process
/// restarts. An address that says it is a replica is misconfigured: logged,
/// and skipped. When no address answers (hopper is down or still starting),
/// the last is used, so list the most widely reachable address last.
///
/// A single address is used as given, without asking. Returns `None` for an
/// empty or blank list, which is how a deploy says "no hopper".
#[must_use]
pub fn primary(raw: &str) -> Option<String> {
    chosen(raw, &Role::Primary)
}

/// The replica reads fall back to when the primary does not answer: the first
/// in `raw` that says it is a replica, chosen as [`primary`] is.
#[must_use]
pub fn replica(raw: &str) -> Option<String> {
    chosen(raw, &Role::Replica)
}

/// The address of role `want` chosen from `raw`, asking once per list.
fn chosen(raw: &str, want: &Role) -> Option<String> {
    type Choices = BTreeMap<(&'static str, String), Arc<OnceLock<String>>>;
    static CHOSEN: Mutex<Choices> = Mutex::new(BTreeMap::new());
    let endpoints = endpoints(raw);
    match endpoints.as_slice() {
        [] => return None,
        [only] => return Some(only.clone()),
        _ => {}
    }
    // One cell per list and role: concurrent first callers of one list ask
    // once, while the primary and replica lists are asked in parallel.
    let cell = Arc::clone(
        CHOSEN
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .entry((want.name(), raw.to_owned()))
            .or_default(),
    );
    let pick = cell.get_or_init(|| {
        // On a thread of its own: the blocking client panics when it is built
        // or used on an async runtime's thread, and a caller may be on one.
        std::thread::scope(|s| s.spawn(|| choose(&endpoints, want, probe_role)).join())
            .unwrap_or_else(|_| {
                // The choice holds until restart, so a probe that died must
                // not settle it silently.
                let fallback = endpoints.last().cloned().unwrap_or_default();
                tracing::error!(hopper = %fallback, role = want.name(), "hopper address probe panicked; using the last until restart");
                fallback
            })
    });
    Some(pick.clone())
}

/// How long the startup check may spend asking one address what it is.
const ROLE_PROBE_TIMEOUT: Duration = Duration::from_secs(5);

/// What one hopper address said it is.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Role {
    Primary,
    Replica,
    /// No answer that names a role: unreachable, refused, or still starting.
    Unknown(String),
}

impl Role {
    const fn name(&self) -> &'static str {
        match self {
            Self::Primary => "primary",
            Self::Replica => "replica",
            Self::Unknown(_) => "unknown",
        }
    }
}

/// The first of `endpoints` that `role` says is `want`, else the last.
fn choose(endpoints: &[String], want: &Role, role: impl Fn(&str) -> Role) -> String {
    let listed = want.name();
    for endpoint in endpoints {
        match role(endpoint) {
            Role::Unknown(reason) => {
                tracing::warn!(hopper = %endpoint, listed, reason = %reason, "hopper address did not answer; skipped");
            }
            said if said == *want => {
                tracing::info!(hopper = %endpoint, role = listed, "hopper address chosen");
                return endpoint.clone();
            }
            said => {
                tracing::error!(hopper = %endpoint, listed, says = said.name(), "hopper address is listed under the wrong role; skipped");
            }
        }
    }
    let fallback = endpoints.last().cloned().unwrap_or_default();
    tracing::warn!(
        hopper = %fallback,
        role = listed,
        "no hopper address answered; using the last until restart",
    );
    fallback
}

/// Ask `endpoint` whether it is a replica.
fn probe_role(endpoint: &str) -> Role {
    #[derive(serde::Deserialize)]
    struct Status {
        replica: bool,
    }
    let Some(http) = http() else {
        return Role::Unknown("no HTTP client".into());
    };
    let request = http
        .get(format!("{endpoint}/_/replica"))
        .timeout(ROLE_PROBE_TIMEOUT);
    let response = match crate::http_debug::send(bearer(request, token())) {
        Ok(response) => response,
        Err(e) => return Role::Unknown(error_chain(&e)),
    };
    let status = response.status();
    if !status.is_success() {
        return Role::Unknown(format!("HTTP {status}"));
    }
    match crate::body::blocking_json::<Status>(response, crate::body::LOOKUP_MAX) {
        Ok(Status { replica: true }) => Role::Replica,
        Ok(Status { replica: false }) => Role::Primary,
        Err(e) => Role::Unknown(format!("{e:#}")),
    }
}

/// How long [`probe`] retries a hopper that is down: enough for a dropped
/// connection, short enough that a wrong address is refused promptly.
const PROBE_RETRY_BUDGET: Duration = Duration::from_secs(3);

/// Confirm that the primary in `raw` answers as a hopper and accepts this
/// process's token, before work is spent on results it would refuse. Asks
/// `GET /_/replica`, which needs the token and changes nothing. A blank list
/// passes.
///
/// # Errors
/// Says whether the address was unreachable, refused the token, or is not a
/// hopper.
pub fn probe(raw: &str) -> anyhow::Result<()> {
    let Some(base) = primary(raw) else {
        return Ok(());
    };
    probe_as(&base, token())
}

/// [`probe`] one address with `token`.
fn probe_as(base: &str, token: Option<&str>) -> anyhow::Result<()> {
    #[derive(serde::Deserialize)]
    struct Status {
        replica: bool,
    }
    let http = http().context("cannot build the hopper HTTP client")?;
    let response = crate::retry::send("hopper probe", PROBE_RETRY_BUDGET, |_| {
        let request = http
            .get(format!("{base}/_/replica"))
            .timeout(ROLE_PROBE_TIMEOUT);
        bearer(request, token)
    })
    .map_err(|e| anyhow::anyhow!("cannot reach hopper at {base}: {}", error_chain(&e)))?;
    let status = response.status();
    if matches!(status, StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN) {
        let token = if token.is_some() {
            "the token in ~/.tok/hopper"
        } else {
            "a request without a token (install one at ~/.tok/hopper)"
        };
        anyhow::bail!("hopper at {base} refused {token}: HTTP {status}");
    }
    anyhow::ensure!(
        status.is_success(),
        "hopper at {base} answered HTTP {status}"
    );
    let Status { replica } = crate::body::blocking_json(response, crate::body::LOOKUP_MAX)
        .with_context(|| format!("{base} answered, but not as a hopper"))?;
    if replica {
        tracing::warn!(hopper = %base, "this hopper is a read-only replica; results cannot be filed to it");
    } else {
        tracing::info!(hopper = %base, "hopper reachable");
    }
    Ok(())
}

/// Point this process at `hopper_url`: report where the bearer token came
/// from, and arm [`crate::corpus_precheck`] against the same hopper. Every
/// entry point that reaches hopper calls this, so the hopper a process files
/// to is the hopper it asks.
pub fn configure(hopper_url: &str) {
    log_hopper_credential();
    crate::corpus_precheck::configure(hopper_url);
}

/// Log where the hopper credential came from, or warn that there is none.
///
/// Hopper requires `Authorization: Bearer <token>` on every route and does not
/// exempt loopback, so an unauthenticated process is rejected with 401 on
/// every request. Say so once at startup rather than
/// leaving an operator to infer it from a retry loop.
fn log_hopper_credential() {
    let (token, path) = credentials();
    let path = path
        .as_deref()
        .unwrap_or(std::path::Path::new(""))
        .display();
    match token {
        Some(_) => tracing::info!(source = %path, "hopper API token loaded"),
        None => tracing::warn!(
            expected = %path,
            "no hopper API token found; unless hopper runs unauthenticated every \
             request will be rejected with 401 — install the token at \
             ~/.tok/hopper (mode 0600)",
        ),
    }
}

/// Attach a bearer token to a blocking request, if there is one.
pub(crate) fn bearer(
    request: reqwest::blocking::RequestBuilder,
    token: Option<&str>,
) -> reqwest::blocking::RequestBuilder {
    match token {
        Some(token) => request.bearer_auth(token),
        None => request,
    }
}

/// Request timeout per call, the same for every attempt.
///
/// `/v1/work/result` is not a request a client can abandon cheaply. Hopper writes
/// the parent and every archive member in one transaction, on a context
/// detached from the request, so a client that gives up cancels nothing: the
/// first store keeps running and holding one of hopper's reserved renewal
/// slots, and a retry sends a second copy to contend with it on the same rows.
/// A store slower than 15 seconds is ordinary under load, so the ceiling is
/// generous.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(120);

/// How long any hopper call may spend establishing its connection.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

/// Flatten an error and its `source()` chain into one message. reqwest's
/// top-level `Display` is just "error sending request for url (...)"; the real
/// cause (connection refused, DNS failure, timeout) lives one or more links down
/// the chain, so log the whole chain to make a failed upload diagnosable.
pub fn error_chain(err: &dyn std::error::Error) -> String {
    use std::fmt::Write;
    let mut out = err.to_string();
    let mut source = err.source();
    while let Some(cause) = source {
        let _ = write!(out, ": {cause}");
        source = cause.source();
    }
    out
}

/// Whether hopper refused a request for good: any 4xx but 408 and 429, which
/// ask to be retried. Resending a permanent refusal can never succeed.
#[must_use]
pub fn is_permanent(status: StatusCode) -> bool {
    status.is_client_error() && !crate::retry::is_transient(status)
}

/// How long a hopper lookup with a safe fallback retries before giving up:
/// long enough to ride out a restart or a shed, short enough that an outage
/// costs seconds, not minutes, on the path waiting on it.
pub(crate) const LOOKUP_RETRY_BUDGET: Duration = Duration::from_secs(15);

/// The sha256 of the content hopper holds under `purl`, asked of the primary
/// and retrying transient failures within `LOOKUP_RETRY_BUDGET`; `None` on any
/// failure or absence, so a caller posts nothing rather than guess. A pending
/// record (bytes held, never analyzed) counts as absence.
///
/// Never a replica: the answer names the row a result is filed under, and a
/// lagging replica would name a stale one.
#[must_use]
pub(crate) fn sha_for_purl(hopper_url: &str, purl: &str) -> Option<String> {
    #[derive(serde::Deserialize)]
    struct LookupResponse {
        #[serde(default)]
        sha256: Option<String>,
        #[serde(default)]
        state: Option<State>,
    }
    let client = http()?;
    let base = primary(hopper_url)?;
    let _span = tracing::info_span!("purl_lookup", purl).entered();
    let url = format!("{base}/v1/lookup");
    let lookup = crate::retry::send("hopper purl lookup", LOOKUP_RETRY_BUDGET, |_| {
        bearer(client.get(&url).query(&[("purl", purl)]), token())
    });
    match lookup {
        Ok(resp) if resp.status().is_success() => crate::body::blocking_json::<LookupResponse>(resp, crate::body::LOOKUP_MAX)
            .map_err(|e| tracing::warn!(endpoint = %base, error = format!("{e:#}"), "hopper: purl lookup answer unreadable"))
            .ok()
            .filter(|r| r.state != Some(State::Pending))
            .and_then(|r| r.sha256),
        Ok(resp) => {
            tracing::warn!(endpoint = %base, status = %resp.status(), "hopper: purl lookup non-success");
            None
        }
        Err(e) => {
            tracing::warn!(endpoint = %base, error = %error_chain(&e), "hopper: purl lookup failed");
            None
        }
    }
}

/// One artifact as `/v1/lookup` reports it: hopper's corpus, and OpenHash's
/// API, which speaks the same wire.
///
/// Every field is optional because the corpus spans several eras of stored
/// record: `fires_at` in particular is absent for rows written before levels
/// existed, and a missing level must stay missing rather than become a zero.
#[derive(Debug, Clone, Default, PartialEq, serde::Deserialize)]
pub struct Record {
    /// The artifact's digest, lowercase hex.
    #[serde(default)]
    pub sha256: Option<String>,
    /// The package it was looked up as, when it was.
    #[serde(default)]
    pub purl: Option<String>,
    /// Whether the artifact was analyzed. Hopper's own answers carry none.
    #[serde(default)]
    pub status: Option<Status>,
    /// Hopper's own word on the same question; OpenHash's answers carry none.
    #[serde(default)]
    pub state: Option<State>,
    /// The tightest false-positive budget at which it grades hostile.
    #[serde(default)]
    pub fires_at: crate::model::Level,
    #[serde(default, rename = "cutoff", alias = "default_fpr")]
    pub default_fpr: Option<u16>,
    pub own_fires_at: Option<crate::model::Level>,
    /// Assigned or unmeasured original class, before outside evidence.
    pub own_assigned_class: Option<String>,
    /// A Scan or Beamline answer may already carry a fixed class instead.
    #[serde(default)]
    pub severity_is_fixed: bool,
    pub severity: Option<String>,
    #[serde(default)]
    pub verdict_source: Option<String>,
    #[serde(default)]
    pub evidence: Vec<serde_json::Value>,
    #[serde(default)]
    pub evidence_truncated: bool,
    #[serde(default)]
    pub uncorroborated_sighting: bool,
    /// The scanner build that analyzed it.
    #[serde(default)]
    pub engine_version: Option<String>,
    /// The traits commit it was analyzed under, abbreviated.
    #[serde(default)]
    pub traits_version: Option<String>,
    /// When that traits commit was made, RFC 3339: how new the rules were.
    #[serde(default)]
    pub traits_at: Option<String>,
    /// When it was analyzed, RFC 3339.
    #[serde(default)]
    pub analyzed_at: Option<String>,
    /// When the answering service first received the bytes, RFC 3339: how
    /// long it has known them. `None` from a service that does not say.
    #[serde(default)]
    pub ingested_at: Option<String>,
    /// Why, in a sentence, when the verdict was not the analyzer's own.
    #[serde(default)]
    pub reason: Option<String>,
    /// Its strongest traits.
    #[serde(default)]
    pub findings: Vec<Finding>,
    /// The review that settled these bytes, as hopper's lookup spells it.
    #[serde(default)]
    pub reviewed: Option<Review>,
    /// The same, as a `/v1` decision spells it: the label alone.
    #[serde(default)]
    pub label: Option<ReviewLabel>,
    /// The shape of a `/v1` decision ([`crate::server::decision::SCHEMA`]);
    /// absent is 1. Hopper's own answers carry none.
    #[serde(default)]
    pub schema: Option<u16>,
    /// What raised `fires_at` above the artifact's own analysis, as hopper's
    /// lookup lists it. A `/v1` decision carries these as findings instead.
    #[serde(default)]
    pub raised_by: Vec<Raiser>,
}

/// One thing that raised a record: a release or URL the artifact points at,
/// or a file it holds, that is hostile.
#[derive(Debug, Clone, Default, PartialEq, serde::Deserialize)]
pub struct Raiser {
    /// What the artifact's tie to it is.
    #[serde(default)]
    pub kind: RaiserKind,
    /// The reference as declared, or a member's release name.
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub version: String,
    /// Where a member sits inside the artifact: its path in each archive on
    /// the way down, joined by `!!`. Empty for a reference, and from a hopper
    /// older than the field.
    #[serde(default)]
    pub path: String,
    /// The hostile file, when known.
    #[serde(default)]
    pub sha256: Option<String>,
    /// Its own level, when it has one.
    #[serde(default)]
    pub fires_at: crate::model::Level,
    /// Who holds it hostile.
    #[serde(default)]
    pub why: RaiserWhy,
}

/// How a [`Raiser`] is tied to the artifact it raised, as hopper names it.
/// A name this build does not know reads as [`Self::Other`], so a newer
/// hopper cannot fail the whole lookup.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RaiserKind {
    /// A release the artifact declares it depends on.
    #[serde(alias = "dep")]
    Dependency,
    /// A package an install command fetches.
    #[serde(alias = "cmd")]
    Command,
    /// A URL the artifact downloads.
    #[serde(alias = "url")]
    UrlFetch,
    /// A file the artifact holds.
    Member,
    /// Anything else.
    #[default]
    #[serde(other)]
    Other,
}

/// Why a [`Raiser`] is hostile, as hopper names it. Anything but
/// `corroborated` is atomscan's own verdict, which is how it has always read.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RaiserWhy {
    /// Threat intelligence convicts it.
    Corroborated,
    /// Atomscan holds it hostile.
    #[default]
    #[serde(other)]
    Detected,
}

impl Finding {
    /// The bytes a reference points at: its `sha256`, or for an answer older
    /// than that field, the digest its sentence names.
    #[must_use]
    pub fn digest(&self) -> Option<&str> {
        self.sha256.as_deref().or_else(|| {
            self.words()
                .find(|word| word.len() == 64 && word.bytes().all(|b| b.is_ascii_hexdigit()))
        })
    }

    /// The package or URL a reference points at: its `pkg` or `url`, or for
    /// an answer older than those fields, the one its sentence names.
    #[must_use]
    pub fn locator(&self) -> Option<&str> {
        self.pkg.as_deref().or(self.url.as_deref()).or_else(|| {
            self.words().find(|word| {
                ["pkg:", "https://", "http://"]
                    .iter()
                    .any(|scheme| word.starts_with(scheme))
            })
        })
    }

    /// The words of the sentence, trailing punctuation trimmed.
    fn words(&self) -> impl Iterator<Item = &str> {
        self.desc
            .as_deref()
            .unwrap_or_default()
            .split_whitespace()
            .map(|word| word.trim_end_matches([',', '.', ';', ':', ')']))
    }
}

impl Raiser {
    /// The raiser as a finding a person can read:
    /// `intel/ref/dep`, "Depends on hostile pkg:npm/evil@1.0.0".
    /// The verdict comes before the name, so a row cut to fit a card loses
    /// neither. An `intel/` finding is one no local rule produces, which is
    /// how a reader tells evidence from analysis.
    #[must_use]
    pub fn finding(&self) -> Finding {
        let member = self.kind == RaiserKind::Member && !self.path.is_empty();
        let subject = match (self.name.as_str(), self.version.as_str()) {
            // A file inside is named where it sits; its release name, when it
            // has one, says less.
            _ if member => self.path.clone(),
            ("", _) => self.sha256.clone().unwrap_or_else(|| "file".to_owned()),
            (name, "") => name.to_owned(),
            (name, version) => format!("{name}@{version}"),
        };
        let (kind, verb) = match self.kind {
            RaiserKind::Dependency => ("dep", "Depends on"),
            RaiserKind::Command => ("cmd", "Runs a command that fetches"),
            RaiserKind::UrlFetch => ("url", "Downloads"),
            RaiserKind::Member => ("member", "Contains"),
            RaiserKind::Other => ("other", "Points at"),
        };
        let what = match self.why {
            RaiserWhy::Detected => "hostile",
            RaiserWhy::Corroborated => "threat-cited",
        };
        Finding {
            id: format!("intel/ref/{kind}"),
            crit: 5,
            desc: Some(format!("{verb} {what} {subject}")),
            // A file the artifact holds is a place in it, not a package.
            file: member.then(|| self.path.clone()),
            pkg: (!member && !self.name.is_empty()).then_some(subject),
            sha256: self.sha256.clone(),
            fires_at: self.fires_at,
            // Threat feeds convict it; how many, this answer does not say.
            feeds: (self.why == RaiserWhy::Corroborated).then_some(0),
            ..Finding::default()
        }
    }
}

/// A person's ruling on an artifact, as the wire carries it: the label, and
/// nothing a reader has to parse out of a sentence.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Deserialize, serde::Serialize)]
pub struct Review {
    /// What the review ruled.
    pub label: ReviewLabel,
}

/// What a review ruled an artifact to be.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Deserialize, serde::Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum ReviewLabel {
    /// Cleared: not malicious.
    Good,
    /// Confirmed malicious.
    Bad,
    /// Legitimate, but capable of misuse.
    DualUse,
    /// A label this build does not know, which settles nothing here.
    #[serde(other, skip_serializing)]
    Unknown,
}

impl ReviewLabel {
    /// The wire name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Good => "good",
            Self::Bad => "bad",
            Self::DualUse => "dual-use",
            Self::Unknown => "unknown",
        }
    }

    /// The ruling behind one of the sentences a server put in `reason` before
    /// the wire carried `reviewed`. Remove once no answer older than that is
    /// served: OpenHash holds one for at most 72 hours.
    #[must_use]
    pub fn from_legacy_reason(reason: &str) -> Option<Self> {
        match reason.trim().trim_end_matches('.') {
            "Cleared by review: not malicious" => Some(Self::Good),
            "Confirmed malicious by review" => Some(Self::Bad),
            "Reviewed as dual-use: legitimate, but capable of misuse" => Some(Self::DualUse),
            _ => None,
        }
    }
}

impl Record {
    /// Every finding that says why the record is at its level: what raised
    /// it first, since those explain `fires_at` when there are any, then its
    /// own.
    #[must_use]
    pub fn findings_and_raisers(&self) -> Vec<Finding> {
        self.raised_by
            .iter()
            .map(Raiser::finding)
            .chain(self.findings.iter().cloned())
            .collect()
    }

    /// The numeric marker after discarding the legacy placeholder for a lone sighting.
    pub(crate) fn decision_marker(&self) -> crate::model::Level {
        if self.lone_sighting() && self.default_fpr.is_none() {
            self.own_fires_at.unwrap_or(crate::model::Level::Manual)
        } else {
            self.fires_at
        }
    }

    pub(crate) fn lone_sighting(&self) -> bool {
        self.uncorroborated_sighting && self.raised_by.is_empty() && self.review_label().is_none()
    }

    /// A grade for which the numeric marker is not model evidence.
    pub(crate) fn assigned_class(
        &self,
        marker: crate::model::Level,
    ) -> Option<crate::model::Classification> {
        use crate::model::{Classification, Level};
        let name = if self.severity_is_fixed {
            self.severity.as_deref()
        } else if self.raised_by.is_empty() && self.own_fires_at.unwrap_or(Level::Manual) == marker
        {
            self.own_assigned_class.as_deref()
        } else {
            None
        };
        match name {
            Some("benign") => Some(Classification::Benign),
            Some("suspicious") => Some(Classification::Suspicious),
            Some("hostile") => Some(Classification::Hostile),
            _ => None,
        }
    }

    /// The review that settled these bytes, however the answer spells it. A
    /// label this build does not know settles nothing.
    #[must_use]
    pub fn review_label(&self) -> Option<ReviewLabel> {
        self.label
            .or(self.reviewed.map(|review| review.label))
            .filter(|label| *label != ReviewLabel::Unknown)
    }

    /// Whether hopper holds the artifact's bytes but nobody has analyzed
    /// them: an answer from the corpus, but no verdict.
    #[must_use]
    pub fn is_pending(&self) -> bool {
        self.state == Some(State::Pending)
    }
}

/// Hopper's `state` for a looked-up artifact.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum State {
    /// Analyzed; the record carries the verdict.
    Analyzed,
    /// The bytes are held, but nothing has analyzed them yet.
    Pending,
    /// Evidence about exact bytes from outside the sample corpus.
    Reference,
    /// A state this build does not know.
    #[serde(other)]
    Unknown,
}

/// Whether a looked-up artifact was analyzed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Status {
    /// Analyzed; the record carries the verdict.
    Analyzed,
    /// Held, but nobody has analyzed it.
    Unanalyzed,
    /// It could not be fetched or analyzed.
    Unavailable,
    /// A status this build does not know.
    #[serde(other)]
    Unknown,
}

impl Status {
    /// The wire name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Analyzed => "analyzed",
            Self::Unanalyzed => "unanalyzed",
            Self::Unavailable => "unavailable",
            Self::Unknown => "unknown",
        }
    }
}

/// One reason an artifact is at its level: a rule that fired in it, or
/// outside evidence under `intel/`. Every field but the id is there only
/// when the answer has it to give.
#[derive(Debug, Clone, Default, PartialEq, serde::Deserialize)]
pub struct Finding {
    /// The trait id.
    pub id: String,
    /// Criticality rank: 4 suspicious, 5 hostile.
    #[serde(default)]
    pub crit: u8,
    /// A sentence for a person: the rule's own line, or the evidence itself
    /// for a finding the analyzer did not produce.
    #[serde(default)]
    pub desc: Option<String>,
    /// A rule: the file inside the artifact it fired in. Absent for the
    /// artifact's own bytes.
    #[serde(default)]
    pub file: Option<String>,
    /// A rule: the byte in `file` where it first matched.
    #[serde(default)]
    pub off: Option<u64>,
    /// A rule: the 1-based line of that byte, in a text file.
    #[serde(default)]
    pub line: Option<u64>,
    /// A reference (`intel/ref/…`): the package the artifact points at.
    #[serde(default)]
    pub pkg: Option<String>,
    /// A reference: the URL it points at, when that is not a package.
    #[serde(default)]
    pub url: Option<String>,
    /// A reference: the bytes it resolved to.
    #[serde(default)]
    pub sha256: Option<String>,
    /// A reference: the level of what it points at.
    #[serde(default)]
    pub fires_at: crate::model::Level,
    /// How many independent threat feeds hold it hostile: the artifact
    /// itself on a citation (`intel/feed/…`), what it points at on a
    /// reference. Zero when they do and the answer does not count them.
    #[serde(default)]
    pub feeds: Option<u32>,
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::*;

    /// Hopper names a reference's kind either way while it moves to the
    /// short spellings; both read as the same kind.
    #[test]
    fn raiser_kinds_read_either_spelling() {
        for (short, long, kind) in [
            ("dep", "dependency", RaiserKind::Dependency),
            ("cmd", "command", RaiserKind::Command),
            ("url", "url_fetch", RaiserKind::UrlFetch),
        ] {
            for spelling in [short, long] {
                let raiser: Raiser =
                    serde_json::from_value(serde_json::json!({ "kind": spelling }))
                        .expect("parses");
                assert_eq!(raiser.kind, kind, "{spelling}");
            }
        }
    }

    /// A raiser kind or reason this build does not know, or one left out,
    /// still parses: a newer hopper must not fail the whole lookup.
    #[test]
    fn an_unknown_raiser_kind_or_reason_still_parses() {
        let raiser: Raiser =
            serde_json::from_value(serde_json::json!({"kind": "plugin", "why": "rumoured"}))
                .expect("parses");
        assert_eq!(raiser.kind, RaiserKind::Other);
        assert_eq!(raiser.why, RaiserWhy::Detected);
        let finding = Raiser {
            name: "x".into(),
            ..raiser
        }
        .finding();
        assert_eq!(finding.id, "intel/ref/other");
        assert_eq!(finding.desc.as_deref(), Some("Points at hostile x"));
        // A file inside is named by where it sits.
        let member: Raiser = serde_json::from_value(serde_json::json!({
            "kind": "member", "path": "koi_handler/listener.py", "sha256": "05".repeat(32),
            "fires_at": 1, "why": "detected"
        }))
        .expect("parses");
        let finding = member.finding();
        assert_eq!(finding.file.as_deref(), Some("koi_handler/listener.py"));
        assert_eq!(finding.pkg, None);
        assert_eq!(
            finding.desc.as_deref(),
            Some("Contains hostile koi_handler/listener.py")
        );
        let bare: Raiser = serde_json::from_value(serde_json::json!({})).expect("parses");
        assert_eq!(
            (bare.kind, bare.why),
            (RaiserKind::Other, RaiserWhy::Detected)
        );
    }

    /// A list names one hopper several ways, in preference order.
    #[test]
    fn hopper_endpoints_are_a_preference_order() {
        assert_eq!(endpoints("https://rw/"), vec!["https://rw"]);
        assert_eq!(
            endpoints(" http://lan:8081/ , https://rw/ "),
            vec!["http://lan:8081", "https://rw"],
        );
        assert!(endpoints("").is_empty());
        assert!(endpoints(" , , ").is_empty());
    }

    #[test]
    fn check_accepts_reachable_addresses() {
        for raw in [
            "",
            " , , ",
            "http://hopper:8081/",
            "http://my_hopper:8081",
            "http://localhost:8081",
            "http://127.0.0.1:8081",
            "http://[::1]:8081",
            "http://100.64.0.7:8081, https://hopper.atomdrift.org",
            "https://proxy.lan/hopper",
        ] {
            assert!(check(raw).is_ok(), "{raw:?}: {:?}", check(raw));
        }
    }

    #[test]
    fn check_refuses_unlikely_addresses() {
        for raw in [
            "1",
            "true",
            "hopper.lan:8081",
            "localhost:8081",
            "/var/lib/hopper",
            "http:hopper",
            "http://",
            "http://http://hopper",
            "http://a http://b",
            "postgres://hopper/db",
            "http://user:pw@hopper",
            "http://hopper?x=1",
            "http://hopper/#x",
            "http://hopper:0",
            "http://hopper:99999",
            "http://1",
            "http://0.0.0.0:8081",
            "http://[::]:8081",
            "http://$HOPPER_HOST:8081",
            "http://${HOPPER_HOST}",
            "https://hopper.example.com",
            "http://hopper:8081,nope",
        ] {
            assert!(check(raw).is_err(), "{raw:?} was accepted");
        }
    }

    /// A token pasted in the address's place must not reach the terminal.
    #[test]
    fn check_does_not_repeat_the_value() {
        for raw in ["s3cret", "http://user:s3cret@hopper"] {
            let said = check(raw).expect_err("refused").to_string();
            assert!(!said.contains("s3cret"), "{said}");
        }
    }

    /// A one-request hopper on loopback; the thread returns the request head.
    fn answering(
        status: &'static str,
        body: &'static str,
    ) -> (String, std::thread::JoinHandle<String>) {
        use std::io::{Read, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let base = format!("http://{}", listener.local_addr().expect("addr"));
        let served = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().expect("accept");
            let mut head = Vec::new();
            let mut byte = [0];
            while !head.ends_with(b"\r\n\r\n") {
                stream.read_exact(&mut byte).expect("read");
                head.push(byte[0]);
            }
            write!(
                stream,
                "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            )
            .expect("write");
            String::from_utf8(head).expect("utf-8")
        });
        (base, served)
    }

    #[test]
    fn probe_presents_the_token_and_accepts_a_hopper() {
        let (base, served) = answering("200 OK", r#"{"replica":false,"lag_seconds":null}"#);
        probe_as(&base, Some("s3cret")).expect("accepted");
        let head = served.join().expect("served").to_ascii_lowercase();
        assert!(head.starts_with("get /_/replica "), "{head}");
        assert!(head.contains("authorization: bearer s3cret"), "{head}");
    }

    #[test]
    fn probe_refuses_what_would_not_take_results() {
        for (status, body, token, want) in [
            (
                "401 Unauthorized",
                "{}",
                Some("s3cret"),
                "refused the token",
            ),
            ("401 Unauthorized", "{}", None, "without a token"),
            ("404 Not Found", "", None, "404"),
            (
                "200 OK",
                "<html>router login</html>",
                None,
                "not as a hopper",
            ),
        ] {
            let (base, served) = answering(status, body);
            let said = format!("{:#}", probe_as(&base, token).expect_err("refused"));
            assert!(said.contains(want), "{said}");
            assert!(!said.contains("s3cret"), "{said}");
            served.join().expect("served");
        }
    }

    /// One address is used as given, without asking; handing a caller the raw
    /// list would put the commas inside a hostname. An empty list is a valid
    /// deploy that names no hopper, not an address.
    #[test]
    fn a_list_resolves_to_one_address() {
        assert_eq!(primary("https://rw/").as_deref(), Some("https://rw"));
        assert_eq!(replica("https://ro/").as_deref(), Some("https://ro"));
        assert_eq!(primary(""), None);
        assert_eq!(replica(" , , "), None);
    }

    fn roles<'a>(table: &'a [(&'a str, Role)]) -> impl Fn(&str) -> Role + 'a {
        move |endpoint| {
            table
                .iter()
                .find(|(name, _)| *name == endpoint)
                .map_or(Role::Unknown("not in the table".into()), |(_, role)| {
                    role.clone()
                })
        }
    }

    /// The LAN address answers: it is chosen, and the public one never asked.
    #[test]
    fn the_first_address_that_answers_in_its_role_is_chosen() {
        let table = [
            ("http://lan", Role::Primary),
            ("https://rw", Role::Primary),
            ("http://lan-ro", Role::Replica),
            ("https://ro", Role::Replica),
        ];
        assert_eq!(
            choose(
                &endpoints("http://lan,https://rw"),
                &Role::Primary,
                roles(&table)
            ),
            "http://lan",
        );
        assert_eq!(
            choose(
                &endpoints("http://lan-ro,https://ro"),
                &Role::Replica,
                roles(&table)
            ),
            "http://lan-ro",
        );
    }

    /// Off the LAN, the LAN address does not answer: the public one is chosen.
    #[test]
    fn an_unreachable_address_falls_through_to_the_next() {
        let table = [
            ("http://lan", Role::Unknown("connection refused".into())),
            ("https://rw", Role::Primary),
        ];
        assert_eq!(
            choose(
                &endpoints("http://lan,https://rw"),
                &Role::Primary,
                roles(&table)
            ),
            "https://rw",
        );
    }

    /// An address listed under the wrong role is skipped, never used for it:
    /// a replica refuses writes, and a primary is not a fallback for itself.
    #[test]
    fn an_address_in_the_wrong_list_is_skipped() {
        let table = [("https://ro", Role::Replica), ("https://rw", Role::Primary)];
        assert_eq!(
            choose(
                &endpoints("https://ro,https://rw"),
                &Role::Primary,
                roles(&table)
            ),
            "https://rw",
        );
        assert_eq!(
            choose(
                &endpoints("https://rw,https://ro"),
                &Role::Replica,
                roles(&table)
            ),
            "https://ro",
        );
    }

    /// Hopper down or starting: nothing answers, and the last address, the
    /// most widely reachable, is used.
    #[test]
    fn with_no_answer_the_last_address_is_used() {
        assert_eq!(
            choose(
                &endpoints("http://lan,https://rw"),
                &Role::Primary,
                roles(&[])
            ),
            "https://rw",
        );
    }

    /// Answer every connection on `listener` with `body`, counting them.
    fn answer_role(body: &'static str) -> (String, Arc<std::sync::atomic::AtomicUsize>) {
        use std::io::{Read, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let base = format!("http://{}", listener.local_addr().expect("address"));
        let asked = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let count = Arc::clone(&asked);
        std::thread::spawn(move || {
            for mut stream in listener.incoming().map_while(Result::ok) {
                count.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                let mut buf = [0u8; 4096];
                let _ = stream.read(&mut buf);
                let response = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\
                     Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len(),
                );
                let _ = stream.write_all(response.as_bytes());
            }
        });
        (base, asked)
    }

    /// End to end over HTTP: an unreachable address and a misplaced replica are
    /// skipped, each role is chosen, and a second call asks nobody.
    #[test]
    fn each_role_is_found_once_per_process() {
        let (replica, replica_asked) = answer_role(r#"{"replica":true,"lag_seconds":0}"#);
        let (primary, primary_asked) = answer_role(r#"{"replica":false,"lag_seconds":null}"#);
        // Bound then dropped: nothing listens there, so the probe is refused.
        let dead = {
            let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
            format!("http://{}", listener.local_addr().expect("address"))
        };
        let raw = format!("{dead},{replica},{primary}");
        assert_eq!(super::primary(&raw), Some(primary.clone()));
        assert_eq!(super::primary(&raw), Some(primary.clone()));
        assert_eq!(super::replica(&raw), Some(replica.clone()));
        assert_eq!(super::replica(&raw), Some(replica));
        assert_eq!(replica_asked.load(std::sync::atomic::Ordering::SeqCst), 2);
        assert_eq!(primary_asked.load(std::sync::atomic::Ordering::SeqCst), 1);
    }

    /// A body follows a redirect on the same host, and is never resent to
    /// another origin.
    #[test]
    fn a_redirect_never_carries_a_body_to_another_origin() {
        use std::io::{Read, Write};
        // Answers one request with a 307 to `location`, then any with a 200.
        let redirecting = |location: Option<String>| {
            let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
            let base = format!("http://{}", listener.local_addr().expect("address"));
            let location = location.unwrap_or_else(|| format!("{base}/moved"));
            std::thread::spawn(move || {
                for mut stream in listener.incoming().map_while(Result::ok) {
                    let mut buf = [0u8; 4096];
                    let n = stream.read(&mut buf).unwrap_or(0);
                    let answer = if buf[..n].starts_with(b"POST /moved") {
                        "HTTP/1.1 200 OK\r\n".to_owned()
                    } else {
                        format!("HTTP/1.1 307 Temporary Redirect\r\nLocation: {location}\r\n")
                    };
                    let _ = write!(
                        stream,
                        "{answer}Content-Length: 0\r\nConnection: close\r\n\r\n"
                    );
                }
            });
            base
        };
        let post = |base: &str| http().expect("client").post(base).body("sample").send();

        let same = redirecting(None);
        assert_eq!(post(&same).expect("followed").status(), StatusCode::OK);

        let (elsewhere, asked) = answer_role("{}");
        let refused = post(&redirecting(Some(elsewhere))).expect_err("refused");
        assert!(refused.is_redirect(), "{refused:?}");
        assert_eq!(asked.load(std::sync::atomic::Ordering::SeqCst), 0);
    }

    /// 408 and 429 ask to be retried; every other 4xx is final.
    #[test]
    fn only_retryable_refusals_are_retried() {
        assert!(is_permanent(StatusCode::BAD_REQUEST));
        assert!(is_permanent(StatusCode::UNAUTHORIZED));
        assert!(is_permanent(StatusCode::PAYLOAD_TOO_LARGE));
        assert!(!is_permanent(StatusCode::REQUEST_TIMEOUT));
        assert!(!is_permanent(StatusCode::TOO_MANY_REQUESTS));
        assert!(!is_permanent(StatusCode::SERVICE_UNAVAILABLE));
    }
}
