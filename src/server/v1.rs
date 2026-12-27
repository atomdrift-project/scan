//! The `/v1` routes: a decision a firewall can act on, for an artifact named
//! by package URL, exact URL or digest, or sent as bytes.
//!
//! Every error here is the v1 shape, `{"error": {"code", "message"}}` — see
//! [`ApiError::response`] — whichever layer produced it.

use axum::body::HttpBody as _;
use axum::extract::{Extension, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Json, Response};
use sha2::{Digest, Sha256};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

use super::AppState;
use super::access::{RequestId, Subject, with_subject};
use super::analyze::{self, Job, RequestFollow};
use super::decision::{FprSelection, V1Decision};
use super::error::ApiError;
use super::flight::{Artifact, Attachment, FlightKey, Known, Outcome};
use super::input::sanitize_upload_filename;
use super::locate::{
    Ask, Key, Reached, Source, decide, index_query, normalize_pkg_purl, stand_in, valid_http_url,
    valid_upload_source_url,
};
use super::release::{self, LookupAnswer};
use crate::upload::Origin;

/// Query for `GET /v1/lookup` and `POST /v1/analyze`. `purl`, `url` and
/// `sha256` repeat; one `sha256` names one artifact, and only a lookup takes
/// several.
///
/// Parsed from the raw query rather than through `Query<T>`: a repeated key is
/// a sequence, and `serde_urlencoded` — what axum's `Query` is built on —
/// cannot deserialize one. It silently rejects the whole request instead, which
/// would make `?purl=a&purl=b` a 400 with no explanation.
#[derive(Default)]
pub(super) struct V1Query {
    purl: Vec<String>,
    url: Vec<String>,
    sha256: Vec<String>,
    /// The caller's pool-adjusted FP level: L0 allows zero observed calibration
    /// FPs; positive L allows one FP plus an estimated (L-1)/100M benigns.
    /// Chosen by them, unlike `fires_at`, which is measured.
    policy: Option<FprSelection>,
    /// A budget that was sent but is not a number. Held rather than silently
    /// defaulted: a caller who meant to loosen their budget and got the strict
    /// default back would see verdicts they never asked for and never learn why.
    bad_budget: Option<String>,
    /// Whether the caller insists on a fresh run.
    ///
    /// `/v1/analyze` answers from a verdict it already holds, which is what
    /// makes asking twice cheap. Somebody re-checking an artifact under a new
    /// engine needs a way to say so, and without one the only way to force a
    /// re-analysis would be to have no verdict — which is not a state a caller
    /// can arrange. Meaningless to `/v1/lookup`, which never analyzes.
    reanalyze: bool,
    /// Whether the caller wants the authoritative answer rather than the cheap
    /// one.
    ///
    /// Distinct from [`Self::reanalyze`], which is about spending an analysis slot.
    /// This is about which layer may answer: the bloom filters are membership
    /// rebuilt on a schedule, so a caller who needs current truth — reading
    /// after a write, or checking whether a revocation has landed — must be able
    /// to say "not from a filter". It bypasses both bloom paths and applies to
    /// `/v1/lookup` as much as to `/v1/analyze`, because a stale bless is a
    /// lookup problem too.
    ///
    /// Spelled to match hopper's own escape hatch (`?fresh=1`), so one word
    /// means the same thing at both hops.
    fresh: bool,
    /// Bypass outer verdict caches and reconcile a SHA with Hopper. Hopper's
    /// result is reusable only when it was produced by this server's traits;
    /// otherwise the immutable sample bytes are fetched and analyzed here.
    refresh: bool,
    /// A file on this host to analyze (`/v1/analyze` only, and only when the
    /// server was started with `--allow-local-paths`).
    path: Vec<String>,
    /// Which references discovered inside the root artifact the caller wants
    /// followed. Repeated keys and comma-separated values are both accepted.
    /// Empty means use the deployment policy.
    follow: Vec<String>,
    /// Whether the caller wants the full result, the version 8 body that is
    /// uploaded to hopper, rather than the decision. It says how to answer, not
    /// to analyze: a held verdict is answered with the full result hopper holds
    /// for it, and `/v1/analyze` runs only when there is none, where
    /// `/v1/lookup` answers with the decision. [`Self::reanalyze`] is how a caller
    /// asks for a new one.
    full: bool,
}

/// The spellings that opt in to a boolean flag. Anything else — including a
/// bare `=` — leaves the default in place, because the reading that costs
/// something must never be reached by an ambiguous value.
fn affirmative(value: &str) -> bool {
    matches!(value, "1" | "true" | "yes")
}

impl V1Query {
    /// Fold the header alias into the parsed query. Either spelling opts in;
    /// neither can opt back out, so a proxy that adds the header cannot be
    /// defeated by a stale `fresh=0` further down the chain.
    ///
    /// `X-Hopper-Fresh` is named for hopper's own escape hatch rather than for
    /// scan, because it is the same request travelling: a caller sets it once
    /// and every hop that can answer from something cheaper stands down. It
    /// accepts the same spellings the query parameter does — hopper itself
    /// only reads `1`, and accepting a superset here costs nothing and
    /// surprises nobody.
    fn with_fresh_header(mut self, headers: &HeaderMap) -> Self {
        self.fresh = self.fresh
            || headers
                .get("x-hopper-fresh")
                .and_then(|v| v.to_str().ok())
                .is_some_and(affirmative);
        self
    }

    fn parse(raw: Option<&str>) -> Self {
        let mut q = Self::default();
        for (key, value) in form_urlencoded::parse(raw.unwrap_or("").as_bytes()) {
            match key.as_ref() {
                "purl" => q.purl.push(value.into_owned()),
                "url" => q.url.push(value.into_owned()),
                "sha256" => q.sha256.push(value.into_owned()),
                // `level` is the documented selector; `fpr` and the legacy
                // `false_positive_budget` stay for existing callers.
                "false_positive_budget" | "fpr" | "level" => {
                    let budget = || {
                        value
                            .parse::<u16>()
                            .ok()
                            .filter(|&n| n <= crate::model::MAX_FPR)
                    };
                    let parsed = match key.as_ref() {
                        "level" => value
                            .parse::<u8>()
                            .ok()
                            .filter(|&n| n <= 9)
                            .map(FprSelection::Preset),
                        "fpr" => budget().map(FprSelection::Exact),
                        _ => budget().map(FprSelection::Legacy),
                    };
                    if q.policy.is_some() || parsed.is_none() {
                        q.bad_budget = Some(value.into_owned());
                    } else {
                        q.policy = parsed;
                    }
                }
                // Only an affirmative spelling forces a run, because the
                // expensive reading of an ambiguous value is the one that
                // burns an analysis slot. `fresh` follows the same rule, for
                // the same reason: an ambiguous value must not silently change
                // which layer answers.
                // `force` is its older name.
                "reanalyze" | "force" => q.reanalyze = affirmative(value.as_ref()),
                "fresh" => q.fresh = affirmative(value.as_ref()),
                // This is intentionally stricter than the older boolean
                // spellings: `refresh=1` is the one public wire contract.
                "refresh" => q.refresh = value.as_ref() == "1",
                "path" => q.path.push(value.into_owned()),
                "follow" => q.follow.push(value.into_owned()),
                "full" => q.full = affirmative(value.as_ref()),
                // Unknown parameters are ignored, so a caller can carry their
                // own tracing keys through without us rejecting the request.
                _ => {}
            }
        }
        q
    }

    /// The caller's budget, or a 400 naming what they sent instead.
    fn budget(&self) -> Result<FprSelection, ApiError> {
        if let Some(bad) = self.bad_budget.as_deref() {
            return Err(ApiError::bad_request(
                "invalid_false_positive_budget",
                format!("Supply one policy parameter: level, 0 to 9; rejected {bad:?}."),
            ));
        }
        Ok(self.policy.unwrap_or(FprSelection::Preset(5)))
    }
}

/// Resolve a request's follow selection: the configured policy, restricted to
/// what the request names. A request may follow less than the operator allows;
/// asking for more is refused rather than quietly trimmed, so a caller never
/// mistakes a shallower answer for the one it asked for.
fn v1_follow_policy(
    q: &V1Query,
    configured: crate::fetch::FetchPolicy,
) -> Result<crate::fetch::FetchPolicy, ApiError> {
    if q.follow.is_empty() {
        return Ok(configured);
    }
    let selected = crate::fetch::FetchPolicy::parse_follow(&q.follow.join(","))
        .map_err(|message| ApiError::bad_request("invalid_follow_policy", message))?;
    configured.restricted_to(selected).ok_or_else(|| {
        ApiError::bad_request(
            "follow_not_allowed",
            format!(
                "This server follows {}; follow= may only narrow that.",
                configured
                    .follow_name()
                    .unwrap_or_else(|| "a custom selection".to_owned())
            ),
        )
    })
}

/// Longest an upload may go without delivering a byte.
const BODY_IDLE_TIMEOUT: Duration = Duration::from_secs(30);

/// Slowest an upload may average, past its first [`BODY_IDLE_TIMEOUT`]. A large
/// artifact on a slow link still arrives, but a client dripping a byte at a
/// time, never idle, cannot hold its buffer open indefinitely.
const BODY_MIN_BYTES_PER_SEC: u64 = 8 * 1024;

/// How long the ordinary response still applies.
///
/// Only long enough to catch an outcome that needed no work to reach — a
/// refusal, or a run that was already finished when this request joined it.
/// Capacity is refused the instant a slot is asked for, which is what keeps
/// `429 At capacity` a real 429 the router can act on rather than a decision
/// buried in a 200 body.
const V1_ANALYZE_GRACE: Duration = Duration::from_millis(250);

/// `Retry-After` for an upload or refresh refused because too many artifacts are
/// already held in memory: a transfer, not an analysis, so a short wait.
const TRANSFER_RETRY_AFTER_SECS: u32 = 5;

/// When the first progress frame goes out, for an analysis still running.
const V1_PROGRESS_FIRST: Duration = Duration::from_secs(1);

/// How often progress is reported after that.
const V1_PROGRESS_EVERY: Duration = Duration::from_secs(5);

/// One `/v1/analyze` request, its query validated before any body is read.
struct V1Analyze {
    request_id: u64,
    started: Instant,
    q: V1Query,
    budget: FprSelection,
    follow: RequestFollow,
    /// The package as the caller spelled it, and its normalized key.
    purl: Option<(String, String)>,
    /// The exact URL, validated.
    url: Option<String>,
    /// A file on this host, absolute; the server reads it only if it lies
    /// under `--allow-local-paths`.
    path: Option<std::path::PathBuf>,
    /// Who the request is on behalf of: its `Atomdrift-Origin`, or failing
    /// that its User-Agent's product token. Sent with every artifact the
    /// analysis files in hopper.
    origin: Option<Origin>,
}

impl V1Analyze {
    /// Validate everything the query says. A refusal is a finished response:
    /// an unparseable PURL names what the caller sent on the access line.
    fn parse(
        state: &AppState,
        request_id: u64,
        q: V1Query,
        origin: Option<Origin>,
    ) -> Result<Self, Box<Response>> {
        let started = Instant::now();
        let reject =
            |code, message: &'static str| Box::new(ApiError::bad_request(code, message).response());
        let locators = usize::from(!q.purl.is_empty())
            + usize::from(!q.url.is_empty())
            + usize::from(!q.sha256.is_empty())
            + usize::from(!q.path.is_empty());
        if locators > 1 || q.sha256.len() > 1 || q.path.len() > 1 {
            return Err(Box::new(
                ApiError::new(
                    StatusCode::CONFLICT,
                    "multiple_locators",
                    "Use one of ?purl=, ?url=, ?sha256= or ?path=.",
                )
                .response(),
            ));
        }
        // Refused before anything looks at the path, so a server that does not
        // read local files never touches the filesystem on a caller's behalf.
        let path = match q.path.first() {
            None => None,
            Some(_) if state.config.local_paths.is_empty() => {
                return Err(Box::new(
                    ApiError::new(
                        StatusCode::FORBIDDEN,
                        "local_paths_disabled",
                        "This server does not read local files (see --allow-local-paths).",
                    )
                    .response(),
                ));
            }
            Some(raw) => {
                let path = std::path::PathBuf::from(raw);
                if !path.is_absolute() || raw.contains('\0') {
                    return Err(reject(
                        "invalid_path",
                        "path must be an absolute file path.",
                    ));
                }
                Some(path)
            }
        };
        if let Some(raw_sha) = q.sha256.first()
            && burton::parse_sha256_hex(raw_sha).is_none()
        {
            return Err(reject(
                "invalid_sha256",
                "sha256 must be 64 hexadecimal characters.",
            ));
        }
        if !q.sha256.is_empty() && !q.refresh {
            return Err(reject(
                "refresh_required",
                "?sha256= on /v1/analyze requires refresh=1.",
            ));
        }
        if q.refresh && q.sha256.is_empty() {
            return Err(if q.purl.is_empty() && q.url.is_empty() {
                reject("missing_sha256", "refresh=1 requires ?sha256=.")
            } else {
                reject(
                    "multiple_locators",
                    "refresh=1 names exactly one artifact with ?sha256=.",
                )
            });
        }
        // A budget that is not a number is the caller's mistake whichever way
        // they named the artifact, and answering it only after the body has
        // been read would make the same request a 400 or a 503 depending on
        // whether the model happened to be loaded.
        let budget = q.budget().map_err(|e| Box::new(e.response()))?;
        // Everything this server analyzes is filed, whatever policy produced
        // it, and a narrower request may be answered from what a wider one
        // filed: a shallower verdict kept is worth more than none. The cost is
        // that the index and hopper hold one verdict per artifact, whichever
        // policy filed it first; holding one per policy is a data-model
        // change, not a flag.
        let follow = RequestFollow {
            policy: v1_follow_policy(&q, state.config.fetch).map_err(|e| Box::new(e.response()))?,
            refresh: q.refresh,
            // An analysis run for a full result must be one: OpenHash's verdict
            // on the bytes has no reports.
            force: q.reanalyze || q.fresh || q.refresh || q.full,
        };
        let url = match q.url.as_slice() {
            [] => None,
            [url] => {
                let url = url.trim();
                if !valid_upload_source_url(url) {
                    return Err(reject(
                        "invalid_url",
                        "url must be an absolute http, https, ftp, scp, sftp, or tcp URL with no credentials.",
                    ));
                }
                Some(url.to_owned())
            }
            _ => {
                return Err(reject(
                    "too_many_packages",
                    "Only one exact url may be analyzed per request.",
                ));
            }
        };
        // Kept apart on purpose: the normalized key is what everything
        // downstream is stored and looked up by, the caller's spelling is what
        // the answer is spelled with. See `V1Decision::asked_about`.
        let purl = match q.purl.as_slice() {
            [] => None,
            [asked] => match normalize_pkg_purl(asked) {
                Ok(purl) => Some((asked.clone(), purl)),
                Err(message) => {
                    return Err(Box::new(with_subject(
                        ApiError::bad_request("invalid_purl", message).response(),
                        Subject::purl(asked, None),
                    )));
                }
            },
            _ => {
                return Err(reject(
                    "too_many_packages",
                    "Only one package may be analyzed per request.",
                ));
            }
        };
        Ok(Self {
            request_id,
            started,
            q,
            budget,
            follow,
            purl,
            url,
            path,
            origin,
        })
    }

    fn elapsed_ms(&self) -> u64 {
        crate::duration_ms(self.started.elapsed())
    }
}

/// POST /v1/analyze — analyze an artifact and answer with a decision.
///
/// The whole point of this streamed answer is that it survives being
/// slow. A proxy between us and the caller gives up on a silent connection —
/// after as little as 125 seconds — and tears it down, which costs the
/// caller an analysis that in fact completed: the server finishes,
/// files its verdict, and answers the next asker in milliseconds, but the reply
/// to *this* request had nowhere to go.
///
/// So the answer starts before it is known. Nothing is sent for the first
/// [`V1_ANALYZE_GRACE`], because most analyses finish inside it and deserve an
/// ordinary response with an ordinary status code. Past that the response
/// begins — headers, then a progress frame after [`V1_PROGRESS_FIRST`] and
/// every [`V1_PROGRESS_EVERY`] — and the connection stops being idle, so
/// nothing between here and the caller has cause to cut it. The decision
/// follows whenever the analysis lands.
///
/// A locator can name an artifact, and the artifact itself is another way in:
/// a caller holding bytes nobody has published has nothing to locate them by.
/// Which one is meant is decided by what arrived, not by a header the caller
/// has to remember: bytes are an artifact, and no bytes means the package
/// named in the query.
pub(super) async fn v1_analyze(
    State(state): State<Arc<AppState>>,
    Extension(RequestId(request_id)): Extension<RequestId>,
    raw: axum::extract::RawQuery,
    headers: HeaderMap,
    body: axum::body::Body,
) -> Response {
    let q = V1Query::parse(raw.0.as_deref()).with_fresh_header(&headers);
    // A relay's word on whom it relays for is believed only from a caller
    // holding the token; anyone else is named by its own User-Agent.
    let origin = if state.config.auth_digest.is_some() {
        Origin::from_headers(&headers)
    } else {
        Origin::from_caller(&headers)
    };
    let req = match V1Analyze::parse(&state, request_id, q, origin) {
        Ok(req) => req,
        Err(rejected) => return *rejected,
    };
    if let Some(path) = req.path.as_deref() {
        if !body.is_end_stream() {
            return ApiError::bad_request(
                "path_with_body",
                "Use either ?path= or an uploaded artifact, not both.",
            )
            .response();
        }
        return analyze_path(&state, &req, path).await;
    }

    // Memory is checked before the body is read: an artifact of up to
    // `--max-size-mb` is read only by a server with room for it. Full admission
    // waits until it has to analyze, so a verdict already held for these bytes
    // is answered even by a server whose startup failed.
    if !body.is_end_stream()
        && let Err(refusal) = state.check_memory().await
    {
        return refusal.response();
    }
    // `_held` counts the bytes against every upload in memory until they have
    // been answered for or handed to an analysis, which holds a slot.
    let (bytes, sha, _held) =
        match read_body(body, state.config.max_body_size, &state.uploads).await {
            Ok(read) => read,
            Err(refusal) => {
                tracing::warn!(
                    id = request_id,
                    status = refusal.status.as_u16(),
                    "request body refused"
                );
                return refusal.response();
            }
        };
    if !bytes.is_empty() {
        if req.q.refresh {
            return ApiError::bad_request(
                "sha256_with_body",
                "Use either ?sha256=&refresh=1 or an uploaded artifact, not both.",
            )
            .response();
        }
        let filename = headers.get("x-filename").and_then(|v| v.to_str().ok());
        return analyze_bytes(&state, &req, filename, bytes, sha).await;
    }
    if req.q.refresh {
        return refresh(&state, &req).await;
    }
    if let Some(url) = req.url.clone() {
        if !valid_http_url(&url) {
            return ApiError::bad_request(
                "invalid_url",
                "url must be an absolute http or https URL.",
            )
            .response();
        }
        return analyze_url(&state, &req, url).await;
    }
    if let Some((asked, purl)) = req.purl.clone() {
        return analyze_purl(&state, &req, asked, purl).await;
    }
    ApiError::bad_request(
        "missing_package",
        "Name an artifact with ?purl= or ?url=, or send it as the body.",
    )
    .response()
}

/// Read a request body of at most `limit` bytes, hashing it as it arrives so
/// the digest costs no second pass over the bytes, and none of it at once.
///
/// Each byte is claimed from `uploads`, the bound on all bodies held at once,
/// as it arrives; the claim lasts as long as the returned permit.
async fn read_body(
    body: axum::body::Body,
    limit: usize,
    uploads: &Arc<Semaphore>,
) -> Result<(bytes::Bytes, String, OwnedSemaphorePermit), ApiError> {
    let too_large = || {
        ApiError::new(
            StatusCode::PAYLOAD_TOO_LARGE,
            "artifact_too_large",
            format!("The artifact exceeds the {limit} byte limit."),
        )
    };
    let claim = |bytes: usize| {
        u32::try_from(bytes)
            .ok()
            .and_then(|bytes| Arc::clone(uploads).try_acquire_many_owned(bytes).ok())
            .ok_or_else(|| {
                ApiError::at_capacity(
                    "Too many uploads in progress",
                    None,
                    Some(TRANSFER_RETRY_AFTER_SECS),
                )
            })
    };
    // A declared `Content-Length` past the limit is refused before a byte of
    // it is read, rather than after the first `limit` bytes are.
    if body.size_hint().lower() > limit as u64 {
        return Err(too_large());
    }
    let mut stream = body.into_data_stream();
    let mut digest = Sha256::new();
    let mut buf = bytes::BytesMut::new();
    let mut held = claim(0)?;
    let started = Instant::now();
    loop {
        let earned = Duration::from_secs(buf.len() as u64 / BODY_MIN_BYTES_PER_SEC);
        let patience = (BODY_IDLE_TIMEOUT + earned)
            .saturating_sub(started.elapsed())
            .min(BODY_IDLE_TIMEOUT);
        let next = std::future::poll_fn(|cx| {
            futures_core::Stream::poll_next(std::pin::Pin::new(&mut stream), cx)
        });
        let Ok(next) = tokio::time::timeout(patience, next).await else {
            return Err(ApiError::new(
                StatusCode::REQUEST_TIMEOUT,
                "body_timeout",
                "The request body stalled or arrived too slowly.",
            ));
        };
        let Some(chunk) = next else {
            break;
        };
        let chunk = chunk.map_err(|e| {
            tracing::warn!(error = %e, "request body could not be read");
            ApiError::bad_request("unreadable_body", "The request body could not be read.")
        })?;
        if buf.len().saturating_add(chunk.len()) > limit {
            return Err(too_large());
        }
        held.merge(claim(chunk.len())?);
        digest.update(&chunk);
        buf.extend_from_slice(&chunk);
    }
    Ok((buf.freeze(), crate::digest::hex(&digest.finalize()), held))
}

/// What is known of `key` before spending an analysis on it: what a lookup
/// here holds, then what OpenHash holds that may stand in for one. A caller who
/// asks for a `fresh` answer is not given OpenHash's, which may be a kept one.
async fn known(
    state: &AppState,
    req: &V1Analyze,
    key: &Key,
    size: Option<u64>,
) -> (V1Decision, Source) {
    let held = decide(state.corpus.as_deref(), key, req.budget, req.q.fresh).await;
    if req.q.fresh {
        return held;
    }
    stand_in(held, key, size, req.budget).await
}

/// Analyze the bytes a caller sent, rather than a package they named.
///
/// The digest is the identity, so two callers uploading the same artifact share
/// one analysis exactly as two callers naming one PURL do. A `?purl=` sent with
/// the bytes is a claim nobody checked, so the answer never repeats it: not in
/// `purl`, not in `X-Scan-Purl`. Bytes are named by their digest alone, or a
/// caching caller would file an analysis of arbitrary bytes under a reputable
/// package's name.
async fn analyze_bytes(
    state: &Arc<AppState>,
    req: &V1Analyze,
    filename: Option<&str>,
    bytes: bytes::Bytes,
    sha: String,
) -> Response {
    let request_id = req.request_id;
    // The name only decides how cleave types the bytes, so a caller that sends
    // none still gets an analysis — of an artifact typed by content rather than
    // by extension.
    let filename = filename
        .map(sanitize_upload_filename)
        // `""` and `.` name the staging directory itself: staging would fail,
        // and with it every request sharing this flight.
        .filter(|name| !name.is_empty() && name != ".")
        .unwrap_or_else(|| format!("upload-{request_id}"));

    // Already answered? The digest is in hand before any temp file exists, so
    // this costs one index probe against the very artifact the caller sent;
    // without it, re-uploading something this server has already analyzed
    // pays for the whole analysis again.
    //
    // Resolved by digest and by digest ALONE. The PURL must not reach the
    // resolver here, and this is not a style preference — passing it would be
    // a false negative with a CVE's shape. Hopper answers a `?sha256=…&purl=…`
    // query on either key, so an upload of arbitrary bytes carrying `?purl=` of
    // a package the corpus knows would come back with *that package's*
    // verdict: 25 bytes of text sent as `?purl=pkg:npm/chalk@5.3.0` would be
    // answered `allow` under chalk's digest without the bytes ever being
    // looked at. Anything can be laundered through a
    // reputable coordinate that way, which is precisely the attack this route
    // exists to catch. What is asked about is the digest, which is the only
    // thing an upload actually names; the caller's PURL is grafted back on
    // afterwards as provenance, which is all it ever was.
    //
    // Only an answer short-circuits. `unanalyzed` means nobody has analyzed
    // these bytes, which is why the caller sent them, and `unavailable` means
    // we could not find out — turning either into an answer would report on
    // work never done.
    if !req.q.reanalyze
        && !req.q.refresh
        && let Ok(key) = Key::parse(Some(&sha), None, None)
    {
        let (decided, source) = known(state, req, &key, Some(bytes.len() as u64)).await;
        if decided.is_answerable()
            && let Some(mut resp) = held_answer(state, req, &decided, source).await
        {
            tracing::info!(
                id = request_id,
                sha256 = %sha,
                size_bytes = bytes.len(),
                ms = req.elapsed_ms(),
                kind = if decided.is_verdict() { "verdict" } else { "derived" },
                "--> POST /v1/analyze (bytes; answered from what we already knew; no slot spent)"
            );
            // A local verdict is not enough to satisfy a persisted upload: the
            // original analysis may have lost its request-scoped bytes before
            // the asynchronous uploader read them. Re-offer them, so a cached
            // answer can repair a missing hopper row without another analysis.
            repair(state, req, &filename, &sha, bytes);
            resp.extensions_mut().insert(Subject::sha256(&sha));
            return resp;
        }
        tracing::info!(
            id = request_id,
            sha256 = %sha,
            "no verdict held for these bytes; analyzing"
        );
    }

    if let Err(refusal) = state.admit_request(request_id).await {
        return refused(req, &refusal);
    }

    let attachment = state.flights.join(FlightKey::new(
        Artifact::Sha(sha.clone()),
        req.follow.policy.selection_bits(),
        state.config.fetch.selection_bits(),
    ));
    if attachment.leads() {
        tracing::info!(
            id = request_id,
            sha256 = %sha,
            size_bytes = bytes.len(),
            filename = %filename,
            url = req.url.as_deref(),
            origin = req.origin.as_ref().map(Origin::as_str),
            "--> POST /v1/analyze (bytes)"
        );
        analyze::lead(
            state,
            request_id,
            attachment.flight(),
            Job::Bytes {
                filename,
                bytes,
                source_url: req.url.clone(),
            },
            req.follow,
            req.origin.clone(),
        );
    } else {
        tracing::info!(id = request_id, sha256 = %sha, "--> POST /v1/analyze (bytes; joined a run already in flight)");
    }
    answer(req, attachment, Named::Upload { sha256: sha }).await
}

/// Analyze a file on this host, as an upload of the bytes read from it.
async fn analyze_path(state: &Arc<AppState>, req: &V1Analyze, path: &std::path::Path) -> Response {
    if let Err(refusal) = state.check_memory().await {
        return refusal.response();
    }
    let request_id = req.request_id;
    let limit = state.config.max_body_size;
    let owned = path.to_owned();
    let asked = path.to_string_lossy();
    let shared = Arc::clone(state);
    let file = match tokio::task::spawn_blocking(move || {
        super::local::read(&owned, &shared.config.local_paths, limit)
    })
    .await
    {
        Ok(Ok(file)) => file,
        Ok(Err(refusal)) => return with_subject(refusal.response(), Subject::path(&asked, None)),
        Err(error) => {
            tracing::error!(id = request_id, %error, "reading a local path panicked");
            return ApiError::internal().response();
        }
    };
    tracing::info!(id = request_id, path = ?path, sha256 = %file.sha256, size_bytes = file.bytes.len(), "--> POST /v1/analyze (path)");
    let subject = Subject::path(&asked, Some(&file.sha256));
    with_subject(
        analyze_bytes(state, req, Some(&file.filename), file.bytes, file.sha256).await,
        subject,
    )
}

/// Re-offer bytes already analyzed to hopper, off the reactor and at most
/// [`super::MAX_BUFFERED`] at once: each holds the whole upload until it is
/// staged, and a repeat past the bound is skipped — the next repeat of the
/// same artifact repairs it instead.
fn repair(state: &AppState, req: &V1Analyze, filename: &str, sha: &str, bytes: bytes::Bytes) {
    let Some(uploader) = state.uploader.clone() else {
        return;
    };
    let (request_id, origin, source_url) = (req.request_id, req.origin.clone(), req.url.clone());
    let Ok(permit) = Arc::clone(&state.buffered).try_acquire_owned() else {
        tracing::debug!(id = request_id, sha256 = %sha, "repair skipped: enough already in flight");
        return;
    };
    let (filename, sha) = (filename.to_owned(), sha.to_owned());
    state.tasks.spawn(async move {
        let staged = tokio::task::spawn_blocking(move || {
            let _permit = permit;
            let Some(artifact) = crate::engine::collect_upload_artifacts_with_source_url(
                std::path::Path::new(&filename),
                &sha,
                bytes.len() as u64,
                crate::engine::upload_collector(),
                None,
                None,
                source_url.as_deref(),
            )
            .into_iter()
            .next() else {
                return;
            };
            match uploader.submit_artifact_bytes_durable(artifact, &bytes, origin.as_ref()) {
                Ok(()) => {}
                // A repair is opportunistic: with staging full, it waits for
                // the next request.
                Err(crate::upload::StageError::Full) => {
                    tracing::debug!(id = request_id, sha256 = %sha, "repair skipped: staging is full");
                }
                Err(error) => tracing::error!(
                    id = request_id,
                    sha256 = %sha,
                    origin = origin.as_ref().map(Origin::as_str),
                    %error,
                    "upload: could not stage cached artifact for hopper"
                ),
            }
        })
        .await;
        if let Err(error) = staged {
            tracing::error!(id = request_id, %error, "staging a cached artifact panicked");
        }
    });
}

/// `?sha256=…&refresh=1`: reconcile a digest with hopper, analyzing it here
/// when hopper's verdict is missing or from other traits.
async fn refresh(state: &Arc<AppState>, req: &V1Analyze) -> Response {
    let request_id = req.request_id;
    // Trimmed as validation trimmed it, so the digest matches the index and
    // hopper's keys.
    let Some(sha) = req
        .q
        .sha256
        .first()
        .map(|sha| sha.trim().to_ascii_lowercase())
    else {
        return ApiError::bad_request("missing_sha256", "refresh=1 requires ?sha256=.").response();
    };
    // The local index is already namespaced by the currently loaded traits
    // version. It is the cheapest and most reliable answer, and a refresh must
    // not turn a valid Scan-local result into a Hopper dependency merely to
    // prove what Scan already knows. It holds no reports, so a full result
    // comes from Hopper or an analysis.
    let key = sha.clone();
    if !req.q.full
        && let Some(verdict) = index_query(move |index| index.sha(&key)).await.flatten()
    {
        let mut resp = answered(
            &V1Decision::stored_with_policy(&verdict, None, req.budget),
            Source::Index,
            req.elapsed_ms(),
        );
        resp.extensions_mut().insert(Subject::sha256(&sha));
        tracing::info!(id = request_id, sha256 = %sha, "refresh answered from Scan's current local index");
        return resp;
    }

    let Some(corpus) = state.corpus.as_ref() else {
        return ApiError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "hopper_unavailable",
            "refresh requires a configured Hopper corpus.",
        )
        .response();
    };

    let (reached, source) = corpus
        .known_with_source(Some(&sha), None, /* fresh = */ true)
        .await;
    if let Reached::Record(record) = reached {
        // Reads the installed traits' manifest, so off the reactor. Without
        // it hopper's verdict cannot be shown current, so it is analyzed here.
        let local = match tokio::task::spawn_blocking(crate::corpus_precheck::local_traits).await {
            Ok(local) => local,
            Err(error) => {
                tracing::error!(id = request_id, %error, "reading the installed traits panicked");
                None
            }
        };
        if crate::corpus_precheck::same_analyzer(&record, local.as_deref()) {
            let decided = V1Decision::corpus(
                &record,
                Some(&sha),
                None,
                req.budget.resolve(record.default_fpr),
            );
            if let Some(mut resp) = held_answer(state, req, &decided, Source::from(source)).await {
                insert_follow(
                    resp.headers_mut(),
                    req.follow.policy.follow_name().as_deref(),
                );
                resp.extensions_mut().insert(Subject::sha256(&sha));
                tracing::info!(id = request_id, sha256 = %sha, traits_version = ?record.traits_version, "refresh answered from Hopper at the current traits version");
                return resp;
            }
        }
    }

    // The sample is held in memory until the analysis takes it, so the memory
    // check and the bound on buffered artifacts come before the download.
    let Ok(_buffered) = Arc::clone(&state.buffered).try_acquire_owned() else {
        return ApiError::at_capacity(
            "Too many artifacts downloading",
            None,
            Some(TRANSFER_RETRY_AFTER_SECS),
        )
        .response();
    };
    if let Err(refusal) = state.admit_request(request_id).await {
        return refused(req, &refusal);
    }
    let sample = match corpus.sample(&sha, state.config.max_body_size).await {
        Ok(sample) => sample,
        Err(error) => {
            // The detail names internal addresses; it stays in the log.
            tracing::warn!(id = request_id, sha256 = %sha, %error, "refresh could not fetch sample bytes from Hopper");
            return ApiError::new(
                StatusCode::SERVICE_UNAVAILABLE,
                "sample_unavailable",
                "Hopper could not serve the sample.",
            )
            .response();
        }
    };
    if sample.sha256 != sha {
        tracing::error!(id = request_id, sha256 = %sha, fetched_sha256 = %sample.sha256, "Hopper returned bytes with the wrong digest");
        return ApiError::new(
            StatusCode::BAD_GATEWAY,
            "sample_digest_mismatch",
            "Hopper returned bytes that do not match the requested SHA-256.",
        )
        .response();
    }
    let filename = format!("refresh-{}", sha.chars().take(12).collect::<String>());
    tracing::info!(id = request_id, sha256 = %sha, size_bytes = sample.bytes.len(), "Hopper verdict missing or stale; analyzing fetched bytes");
    analyze_bytes(state, req, Some(&filename), sample.bytes, sample.sha256).await
}

/// Analyze an exact URL, fetched verbatim, unless the bytes it last served
/// still answer for it (see `analyze_purl`, whose rule this follows).
async fn analyze_url(state: &Arc<AppState>, req: &V1Analyze, url: String) -> Response {
    let request_id = req.request_id;
    if !req.q.reanalyze
        && !req.q.refresh
        && let Ok(key) = Key::parse(None, None, Some(&url))
    {
        let (decided, source) = known(state, req, &key, None).await;
        let decided = decided.with_url(Some(&url));
        if decided.is_answerable()
            && let Some(mut resp) = held_answer(state, req, &decided, source).await
        {
            tracing::info!(
                id = request_id,
                url = %url,
                ms = req.elapsed_ms(),
                "--> POST /v1/analyze (answered from what we already knew; no slot spent)"
            );
            resp.extensions_mut().insert(Subject::url(&url));
            return resp;
        }
        tracing::info!(id = request_id, url = %url, "no verdict held; analyzing");
    }
    if let Err(refusal) = state.admit_request(request_id).await {
        return refused(req, &refusal);
    }
    let attachment = state.flights.join(
        FlightKey::new(
            Artifact::Url(url.clone()),
            req.follow.policy.selection_bits(),
            state.config.fetch.selection_bits(),
        )
        .forced(req.follow.force && crate::remote::asking()),
    );
    if attachment.leads() {
        tracing::info!(id = request_id, url = %url, origin = req.origin.as_ref().map(Origin::as_str), "--> POST /v1/analyze");
        analyze::lead(
            state,
            request_id,
            attachment.flight(),
            Job::Url(url.clone()),
            req.follow,
            req.origin.clone(),
        );
    } else {
        tracing::info!(id = request_id, url = %url, "--> POST /v1/analyze (joined a run already in flight)");
    }
    let named = Named::Url(url);
    answer(req, attachment, named).await
}

/// Analyze a package named by PURL, unless what we already know answers it.
async fn analyze_purl(
    state: &Arc<AppState>,
    req: &V1Analyze,
    asked: String,
    purl: String,
) -> Response {
    let request_id = req.request_id;

    // Already answered?
    //
    // This is the expensive door into the question `/v1/lookup` answers
    // cheaply. Without asking first, every caller would pay a full download-
    // and-classify — minutes for a large crate — for an artifact this server
    // already holds a verdict for, while `/v1/lookup` answers the same
    // question from the index in a single hop.
    //
    // Resolved exactly the way the lookup resolves it — same normalization,
    // same index-then-corpus order, same budget — because two routes answering
    // one question differently is worse than either answer alone. Only an
    // answer short-circuits: `unanalyzed` is the whole reason the caller is
    // here, and `unavailable` means we could not find out — turning that into
    // a refusal to work would make a corpus outage look like an answer.
    if !req.q.reanalyze
        && !req.q.refresh
        && let Ok(key) = Key::parse(None, Some(&asked), None)
    {
        let (decided, source) = known(state, req, &key, None).await;
        let decided = decided.asked_about(Some(&asked));
        if decided.is_answerable()
            && let Some(mut resp) = held_answer(state, req, &decided, source).await
        {
            tracing::info!(
                id = request_id,
                purl = %purl,
                ms = req.elapsed_ms(),
                kind = if decided.is_verdict() { "verdict" } else { "derived" },
                "--> POST /v1/analyze (answered from what we already knew; no slot spent)"
            );
            resp.extensions_mut().insert(Subject::purl(&purl, None));
            return resp;
        }
        tracing::info!(id = request_id, purl = %purl, "no verdict held; analyzing");
    }

    // Admitted only once it has to analyze: there is no body to protect, and
    // an answer already held costs nothing to serve, even from a server whose
    // startup failed.
    if let Err(refusal) = state.admit_request(request_id).await {
        return refused(req, &refusal);
    }

    let attachment = state.flights.join(
        FlightKey::new(
            Artifact::Purl(purl.clone()),
            req.follow.policy.selection_bits(),
            state.config.fetch.selection_bits(),
        )
        .forced(req.follow.force && crate::remote::asking()),
    );
    if attachment.leads() {
        tracing::info!(id = request_id, purl = %purl, origin = req.origin.as_ref().map(Origin::as_str), "--> POST /v1/analyze");
        analyze::lead(
            state,
            request_id,
            attachment.flight(),
            Job::Purl(purl.clone()),
            req.follow,
            req.origin.clone(),
        );
    } else {
        tracing::info!(id = request_id, purl = %purl, "--> POST /v1/analyze (joined a run already in flight)");
    }
    // Named, not analyzed from bytes, so there is always a coordinate: the
    // normalized one keys everything, and `asked` is what the caller typed.
    let named = Named::Purl { key: purl, asked };
    answer(req, attachment, named).await
}

/// `X-Scan-Follow`: the follow policy this server resolved for the request,
/// the caller's narrowed by its own, so a caller can file the answer and a
/// retry need not infer it. An analysis runs under it; a verdict already held
/// may predate it, and `reanalyze=1` is how a caller rules that out.
fn insert_follow(headers: &mut HeaderMap, follow: Option<&str>) {
    if let Some(value) = follow.and_then(|name| HeaderValue::from_str(name).ok()) {
        headers.insert("X-Scan-Follow", value);
    }
}

/// A request refused admission, named with the follow policy it would have
/// run under — as every other analyze answer is, refusals included.
fn refused(req: &V1Analyze, refusal: &ApiError) -> Response {
    let mut resp = refusal.response();
    insert_follow(
        resp.headers_mut(),
        req.follow.policy.follow_name().as_deref(),
    );
    resp
}

/// A held verdict as the request wants it: the decision, or with `full=1` the
/// full result hopper holds for the bytes it names, `None` when there is none
/// and only an analysis can produce one.
async fn held_answer(
    state: &AppState,
    req: &V1Analyze,
    decided: &V1Decision,
    source: Source,
) -> Option<Response> {
    if !req.q.full {
        return Some(answered(decided, source, req.elapsed_ms()));
    }
    let fresh = req.q.fresh || req.q.refresh;
    let mut resp = held_full(state, decided, fresh).await?;
    resp.headers_mut()
        .insert("X-Total-Ms", req.elapsed_ms().into());
    Some(resp)
}

/// The full result hopper holds for the bytes `decided` is about.
async fn held_full(state: &AppState, decided: &V1Decision, fresh: bool) -> Option<Response> {
    let sha = decided.sha256.as_deref()?;
    let (body, source) = state.corpus.as_ref()?.full_result(sha, fresh).await?;
    let mut resp = body.into_response();
    let headers = resp.headers_mut();
    headers.insert(
        axum::http::header::CONTENT_TYPE,
        HeaderValue::from_static(crate::upload::RESULT_CONTENT_TYPE),
    );
    headers.insert("X-Scan-Source", Source::from(source).into());
    Some(resp)
}

/// A decision answered without an analysis.
fn answered(decided: &V1Decision, source: Source, elapsed_ms: u64) -> Response {
    let mut resp = Json(decided).into_response();
    resp.headers_mut().insert("X-Total-Ms", elapsed_ms.into());
    resp.headers_mut().insert("X-Scan-Source", source.into());
    resp
}

/// The package a request is about, in the three spellings that are not
/// interchangeable.
///
/// Collapsing them into one string is what produced the bug this exists to
/// prevent: `key` is what the index and the corpus are keyed by, `asked` is
/// what the caller typed and what the answer is spelled with, and `subject`
/// labels logs and progress — the digest, when an upload named no coordinate
/// at all.
enum Named {
    /// A package: `key` is the normalized coordinate, `asked` the caller's.
    Purl { key: String, asked: String },
    /// An exact URL, keyed and answered as given.
    Url(String),
    /// Uploaded bytes, labeled by their digest, which is never a locator. A
    /// coordinate sent with them is not echoed (see `analyze_bytes`).
    Upload { sha256: String },
}

impl Named {
    /// What the index and the corpus are keyed by.
    fn key(&self) -> Option<&str> {
        match self {
            Self::Purl { key, .. } => Some(key),
            Self::Url(url) => Some(url),
            Self::Upload { .. } => None,
        }
    }

    /// What logs and progress are labeled with.
    fn subject(&self) -> &str {
        match self {
            Self::Purl { key, .. } => key,
            Self::Url(url) => url,
            Self::Upload { sha256 } => sha256,
        }
    }

    /// The field a frame names the artifact in.
    fn locator_field(&self) -> &'static str {
        match self {
            Self::Purl { .. } => "purl",
            Self::Url(_) => "url",
            Self::Upload { .. } => "sha256",
        }
    }

    /// The artifact as a frame names it: the caller's spelling, or the digest
    /// for an upload with no coordinate.
    fn locator(&self) -> &str {
        match self {
            Self::Purl { asked, .. } => asked,
            Self::Url(url) => url,
            Self::Upload { sha256 } => sha256,
        }
    }

    /// The access-line subject: an upload with no coordinate is named by its
    /// digest, never logged as a `purl`.
    fn access_subject(&self) -> Subject {
        match self {
            Self::Purl { key, .. } => Subject::purl(key, None),
            Self::Url(url) => Subject::url(url),
            Self::Upload { sha256 } => Subject::sha256(sha256),
        }
    }

    /// A finished analysis, as a decision about this artifact.
    ///
    /// An upload has no locator, and the digest is not one: passing it here
    /// would put a sha256 in the `purl` field, where `/v1/lookup` reports null
    /// for the same artifact. The verdict is stored under the normalized key;
    /// only the answer going back out is spelled the caller's way.
    fn decision(&self, result: &crate::engine::ScanResult, budget: FprSelection) -> V1Decision {
        let mut decided = match self {
            Self::Purl { key, asked } => {
                let verdict = crate::lookup::Verdict::from_scan(result, Some(key));
                V1Decision::stored_with_policy(&verdict, Some(key), budget).asked_about(Some(asked))
            }
            Self::Url(url) => {
                let verdict = crate::lookup::Verdict::from_scan(result, None);
                V1Decision::stored_with_policy(&verdict, None, budget).with_url(Some(url))
            }
            Self::Upload { .. } => {
                let verdict = crate::lookup::Verdict::from_scan(result, None);
                V1Decision::stored_with_policy(&verdict, None, budget).asked_about(None)
            }
        };
        decided.warning.clone_from(&result.warning);
        decided
    }

    /// OpenHash's verdict on the bytes this artifact was fetched as.
    fn known(&self, known: &Known, budget: FprSelection) -> V1Decision {
        let purl = match self {
            Self::Purl { asked, .. } => Some(asked.as_str()),
            Self::Url(_) | Self::Upload { .. } => None,
        };
        let url = match self {
            Self::Url(url) => Some(url.as_str()),
            Self::Purl { .. } | Self::Upload { .. } => None,
        };
        V1Decision::openhash(&known.sha256, purl, &known.verdict, budget)
            .map_or_else(|| self.unavailable(), |decided| decided.with_url(url))
    }

    /// No decision about this artifact, spelled as a decision would be.
    fn unavailable(&self) -> V1Decision {
        match self {
            Self::Purl { key, asked } => {
                V1Decision::unavailable(None, Some(key)).asked_about(Some(asked))
            }
            Self::Url(url) => V1Decision::unavailable(None, None).with_url(Some(url)),
            Self::Upload { .. } => V1Decision::unavailable(None, None).asked_about(None),
        }
    }
}

/// The per-request framing an answer renders with: the budget the decision
/// cites, the clock its `elapsed_ms` fields count from, the follow policy
/// named on its headers.
struct V1Framing {
    request_id: u64,
    budget: FprSelection,
    started: Instant,
    follow: Option<String>,
    /// Whether the answer is the full result rather than the decision.
    full: bool,
}

/// Answer within the grace window if the analysis lands inside it, otherwise
/// as a stream.
async fn answer(req: &V1Analyze, attachment: Attachment, named: Named) -> Response {
    let framing = V1Framing {
        request_id: req.request_id,
        budget: req.budget,
        started: req.started,
        follow: req.follow.policy.follow_name(),
        full: req.q.full,
    };
    // Inside the grace window the ordinary response still applies, which is
    // what keeps `429 At capacity` a real 429 the router can act on rather than
    // a decision buried in a 200 body.
    let waited = tokio::time::timeout(V1_ANALYZE_GRACE, attachment.flight().wait()).await;
    match waited {
        Ok(outcome) => outcome_response(&outcome, &named, &framing, !attachment.leads()),
        Err(_) => {
            tracing::info!(id = req.request_id, subject = %named.subject(), "answering as a stream");
            streamed(attachment, named, framing)
        }
    }
}

/// The full result is the canonical version 8 analysis hopper receives,
/// without the worker name. Its evidence and classes use the server's
/// analysis configuration, not the caller's FPR. Only compact decisions
/// are rendered at the caller's budget.
fn full_result(
    result: &crate::engine::ScanResult,
    named: &Named,
    request_id: u64,
) -> Result<Vec<u8>, ApiError> {
    result.full_body(crate::engine::Members::Kept).ok_or_else(|| {
        tracing::error!(id = request_id, subject = %named.subject(), "full result could not be written");
        ApiError::internal()
    })
}

/// A finished analysis, as a decision, or as the full result when that was
/// asked for.
fn outcome_response(
    outcome: &Outcome,
    named: &Named,
    framing: &V1Framing,
    shared: bool,
) -> Response {
    let mut resp = match outcome {
        Outcome::Report(result) => {
            let mut resp = if framing.full {
                full_result(result, named, framing.request_id).map_or_else(
                    |refusal| refusal.response(),
                    |body| {
                        (
                            [(
                                axum::http::header::CONTENT_TYPE,
                                HeaderValue::from_static(crate::upload::RESULT_CONTENT_TYPE),
                            )],
                            body,
                        )
                            .into_response()
                    },
                )
            } else {
                Json(named.decision(result, framing.budget)).into_response()
            };
            resp.headers_mut().insert(
                "X-Total-Ms",
                crate::duration_ms(framing.started.elapsed()).into(),
            );
            // Whether this answer cost an analysis. The route is the same
            // either way, but a run served from the analysis cache did no work
            // and one that reached the pipeline did — and a caller measuring
            // what its analyses cost cannot tell those apart from the route.
            resp.headers_mut().insert(
                "X-Scan-Source",
                if result.analysis_cached {
                    Source::Cached
                } else {
                    Source::Analysis
                }
                .into(),
            );
            resp
        }
        Outcome::Known(known) => answered(
            &named.known(known, framing.budget),
            Source::OpenHash,
            crate::duration_ms(framing.started.elapsed()),
        ),
        // A refusal keeps its status: the caller's router uses it to send the
        // work somewhere that can take it, which a decision in a 200 body
        // cannot be made to do.
        Outcome::Failed(refusal) => refusal.response(),
    };
    // Which question this answer answers. The caller resolved a policy before
    // asking, but only this server knows what it applied on top of its own
    // configuration, and the answer has to be filed under what was applied
    // rather than what was requested. On refusals too: a caller correlating a
    // retry should not have to infer which policy was in play.
    insert_follow(resp.headers_mut(), framing.follow.as_deref());
    // The normalized coordinate, so a caching caller can file one entry per
    // artifact rather than one per spelling.
    //
    // The body is spelled with `asked` on purpose: an answer should come back
    // in the words the question was put in. But a cache keyed on those words
    // holds `v4.4.0+incompatible` and `v4.4.0%2Bincompatible` as two packages
    // and buys the same analysis twice. Only this server knows they are one
    // coordinate, because only this server ran them through the normalizer,
    // so it is this server that has to say so.
    if let Some(key) = named.key()
        && let Ok(value) = HeaderValue::from_str(key)
    {
        resp.headers_mut().insert("X-Scan-Purl", value);
    }
    if shared {
        resp.extensions_mut().insert(super::access::Shared);
    }
    resp.extensions_mut().insert(named.access_subject());
    resp
}

/// The `reason` a streamed failure carries, when the status says the artifact
/// itself could not be obtained rather than that this server fell over.
///
/// 422 is what [`ApiError::from_analysis`] renders for
/// [`crate::fetch::Unretrievable`]; 413 is an artifact past the size limit.
/// Both are facts about the package that will not change if the caller retries
/// against a healthier server, and both belong under a caller's download
/// failures rather than its error rate. Every other status — 500, 504, 429, a
/// server starting up — is about us, and stays an unqualified outage.
fn unretrievable_reason(status: StatusCode) -> Option<&'static str> {
    match status {
        StatusCode::UNPROCESSABLE_ENTITY => Some("unretrievable"),
        StatusCode::PAYLOAD_TOO_LARGE => Some("too_large"),
        _ => None,
    }
}

/// A progress frame for a run still going. The phase is read off the flight,
/// so a follower reports the run it rides however that run is named.
fn progress_frame(attachment: &Attachment, named: &Named, started: Instant) -> serde_json::Value {
    let mut frame = serde_json::json!({
        "state": "analyzing",
        "elapsed_ms": crate::duration_ms(started.elapsed()),
        "phase": attachment.flight().phase(),
    });
    frame[named.locator_field()] = serde_json::Value::String(named.locator().to_owned());
    frame
}

/// The same answer, delivered as a stream that reports progress until the
/// analysis lands.
///
/// Newline-delimited JSON: zero or more progress frames, then the decision —
/// or, with `full=1`, the full result's lines, starting with its `"v":8`
/// header. A caller reads lines until one carries `decision` (or `v`), and
/// that is the answer;
/// an analysis that finishes before the first frame is due emits nothing but
/// the decision, so a fast call still looks like a single JSON object and still
/// parses as one.
///
/// Progress is real rather than a keepalive. The phase a run is in is already
/// tracked for the watchdog, so saying it costs nothing and turns a silent
/// connection into one a caller can watch — which is also what stops anything
/// between here and them from concluding the connection is idle and cutting it.
///
/// Committing to `200` here is the trade: the status goes out before the
/// outcome is known, so a failure past the grace window arrives as a decision
/// of `unavailable` rather than a 5xx. That is the v1 contract either way — a
/// caller reads `decision`, not the status line — and the alternative on this
/// path is not a truthful 504 but a severed connection and no answer at all.
/// The access line marks the response `streamed`, and the stream logs its own
/// outcome under the same id.
fn streamed(attachment: Attachment, named: Named, framing: V1Framing) -> Response {
    let V1Framing {
        request_id,
        budget,
        started,
        follow,
        full,
    } = framing;
    let (tx, rx) = tokio::sync::mpsc::channel::<Result<bytes::Bytes, std::io::Error>>(4);
    let canonical = named.key().map(str::to_owned);
    let access_subject = named.access_subject();
    tokio::spawn(async move {
        let flight = Arc::clone(attachment.flight());
        let mut waiting = std::pin::pin!(flight.wait());
        let mut next = V1_PROGRESS_FIRST;
        let outcome = loop {
            tokio::select! {
                outcome = &mut waiting => break outcome,
                () = tokio::time::sleep(next) => {
                    next = V1_PROGRESS_EVERY;
                    // A caller that has gone away shows up here as a closed
                    // channel, which ends the stream. The analysis keeps going:
                    // it is not this connection's to lose.
                    if !v1_send(&tx, &progress_frame(&attachment, &named, started)).await {
                        tracing::info!(id = request_id, subject = %named.subject(), "stream closed by the caller; the analysis continues");
                        return;
                    }
                }
            }
        };
        // Held to here: an attachment dropped early would tell the flight
        // nobody is waiting on this analysis while somebody is.
        drop(attachment);
        let elapsed = crate::duration_ms(started.elapsed());
        let decided = match outcome.as_ref() {
            Outcome::Report(result) => {
                tracing::info!(id = request_id, subject = %named.subject(), elapsed_ms = elapsed, "streamed analysis answered");
                if full {
                    // The body's lines end the stream, its header first: a
                    // reader takes a line carrying `"v":8` as the start of the
                    // answer and everything after it as the rest of it.
                    match full_result(result, &named, request_id) {
                        Ok(body) => {
                            let _ = tx.send(Ok(bytes::Bytes::from(body))).await;
                            return;
                        }
                        Err(_) => named.unavailable(),
                    }
                } else {
                    named.decision(result, budget)
                }
            }
            Outcome::Known(known) => {
                tracing::info!(id = request_id, subject = %named.subject(), elapsed_ms = elapsed, "streamed request answered by OpenHash");
                named.known(known, budget)
            }
            Outcome::Failed(refusal) if refusal.status == StatusCode::TOO_MANY_REQUESTS => {
                // Refused after the stream began (a big whale found every slot
                // taken). Not a decision: the stream ends without one, which a
                // router reads as "hand this to a server with room". A decision
                // here would be final and wrong — the package was never looked
                // at.
                tracing::warn!(id = request_id, subject = %named.subject(), elapsed_ms = elapsed, "streamed analysis refused; ending without a decision");
                let mut frame = serde_json::json!({
                    "state": "refused",
                    "elapsed_ms": elapsed,
                });
                if let (Some(frame), serde_json::Value::Object(body)) =
                    (frame.as_object_mut(), refusal.body_json())
                {
                    frame.extend(body);
                }
                frame[named.locator_field()] =
                    serde_json::Value::String(named.locator().to_owned());
                v1_send(&tx, &frame).await;
                return;
            }
            Outcome::Failed(refusal) => {
                tracing::warn!(id = request_id, subject = %named.subject(), status = refusal.status.as_u16(), elapsed_ms = elapsed, "streamed analysis failed");
                // An artifact nobody can download is not an outage, and the
                // difference is already drawn on the unstreamed path, where an
                // unretrievable package is a 422. Collapsing every failure into
                // a bare `unavailable` would erase it for every streamed caller:
                // one that asks with `Accept: application/x-ndjson` never sees
                // the 422, and would score a dead package — say, a deleted
                // GitHub repo whose versions proxy.golang.org still lists but
                // cannot serve — as an outage of ours.
                //
                // The decision stays `unavailable`: we still did not answer,
                // and a caller must not read an assessment into it. What
                // changes is that `reason` says whose failure it was.
                let reason = unretrievable_reason(refusal.status);
                named.unavailable().because(reason)
            }
        };
        v1_send(&tx, &decided).await;
    });

    let mut resp = Response::new(axum::body::Body::from_stream(ChannelStream(rx)));
    let headers = resp.headers_mut();
    // NDJSON, because the body is a sequence rather than one document. A caller
    // that only wants the answer reads the last line.
    headers.insert(
        axum::http::header::CONTENT_TYPE,
        HeaderValue::from_static("application/x-ndjson"),
    );
    // Nothing may buffer this: a proxy that holds the bytes back to measure the
    // body defeats the only thing progress frames are for.
    headers.insert(
        axum::http::header::CACHE_CONTROL,
        HeaderValue::from_static("no-store"),
    );
    headers.insert("X-Accel-Buffering", HeaderValue::from_static("no"));
    headers.insert("X-Scan-Source", Source::Analysis.into());
    // See `outcome_response`. These headers go out before the first progress
    // frame, so a caller knows how to file the decision before it arrives.
    insert_follow(headers, follow.as_deref());
    if let Some(key) = canonical.as_deref()
        && let Ok(value) = HeaderValue::from_str(key)
    {
        headers.insert("X-Scan-Purl", value);
    }
    resp.extensions_mut().insert(access_subject);
    resp.extensions_mut().insert(super::access::Streamed);
    resp
}

/// Write one NDJSON line. Reports whether the caller is still there.
async fn v1_send<T: serde::Serialize>(
    tx: &tokio::sync::mpsc::Sender<Result<bytes::Bytes, std::io::Error>>,
    frame: &T,
) -> bool {
    let mut line = match serde_json::to_vec(frame) {
        Ok(line) => line,
        // Not skipped: a caller missing a frame, the decision above all, would
        // wait on an answer that never comes. The stream ends in an error, so
        // the caller sees a cut-short answer rather than a quiet one.
        Err(error) => {
            tracing::error!(%error, "v1 stream frame did not serialize; ending the stream");
            let _ = tx
                .send(Err(std::io::Error::other("frame did not serialize")))
                .await;
            return false;
        }
    };
    line.push(b'\n');
    tx.send(Ok(bytes::Bytes::from(line))).await.is_ok()
}

/// An mpsc receiver as a body stream. Hand-written so the crate takes the
/// `Stream` trait alone rather than all of futures-util for one adapter.
struct ChannelStream(tokio::sync::mpsc::Receiver<Result<bytes::Bytes, std::io::Error>>);

impl futures_core::Stream for ChannelStream {
    type Item = Result<bytes::Bytes, std::io::Error>;

    fn poll_next(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Self::Item>> {
        self.0.poll_recv(cx)
    }
}

/// GET /v1/lookup — what we know, at the caller's threshold. Never analyzes.
///
/// Answers a single object when one package is named and an array when `purl`
/// repeats, so the shape follows the shape of the question rather than the data:
/// a caller that always asks about one always gets one, and a caller that always
/// asks about many always gets many. Neither ever has to branch on what came
/// back.
pub(super) async fn v1_lookup(
    State(state): State<Arc<AppState>>,
    raw: axum::extract::RawQuery,
    headers: HeaderMap,
) -> Response {
    let q = V1Query::parse(raw.0.as_deref()).with_fresh_header(&headers);
    let asked = q
        .budget()
        .and_then(|budget| Ok((Ask::parse(&q.sha256, &q.purl, &q.url)?, budget)));
    match asked {
        Ok((Ask::Many(_), _)) if q.full => ApiError::bad_request(
            "full_takes_one_artifact",
            "full=1 returns one artifact's full result; name one per request.",
        )
        .response(),
        Ok((ask, budget)) => {
            let (answer, source) =
                release::lookup(ask, state.corpus.as_ref(), budget, q.fresh).await;
            if q.full
                && let LookupAnswer::One(decided) = &answer
                && let Some(resp) = held_full(&state, decided.decision(), q.fresh).await
            {
                return resp;
            }
            let mut resp = Json(answer).into_response();
            resp.headers_mut().insert("X-Scan-Source", source.into());
            resp
        }
        Err(refusal) => refusal.response(),
    }
}

#[cfg(test)]
mod tests;
