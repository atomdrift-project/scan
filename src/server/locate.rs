//! What a v1 request names, and what is known about it: this host's verdict
//! index, then the bloom filters, then the corpus, then Atomdrift OpenHash in a
//! process that asks it ([`crate::remote::resolve`]).
//!
//! Every server that answers `/v1/lookup` resolves its request through here:
//! `atomscan serve` and the production workers built on this crate. The rules
//! about which names a request may combine, how each is normalized and which
//! layer may answer for one are security decisions, so they have one home
//! rather than one per server. A server supplies only its [`Corpus`] client.

use std::borrow::Cow;
use std::future::Future;
use std::sync::Arc;

use axum::http::{HeaderValue, StatusCode};

use super::decision::{FprSelection, Severity, V1Decision};
use crate::hopper::{Record, ReviewLabel};
use crate::lookup::{Index, Verdict, pick_verdict};
use crate::model::Level;

/// How many artifacts one request may name.
///
/// A PURL runs about fifty characters encoded, so fifty of them sits well
/// inside every intermediary's URL limit with room to spare. Past this the
/// error says so, rather than leaving it to be discovered by a truncated
/// query string.
pub const MAX_KEYS: usize = 50;

/// Why a request's names cannot be answered: a status, a stable
/// machine-readable code, and a sentence for the caller.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Refusal {
    status: StatusCode,
    code: &'static str,
    message: Cow<'static, str>,
}

impl Refusal {
    fn new(status: StatusCode, code: &'static str, message: impl Into<Cow<'static, str>>) -> Self {
        Self {
            status,
            code,
            message: message.into(),
        }
    }

    fn bad_request(code: &'static str, message: impl Into<Cow<'static, str>>) -> Self {
        Self::new(StatusCode::BAD_REQUEST, code, message)
    }

    /// The status, code and message, for a server's own error type.
    #[must_use]
    pub fn into_parts(self) -> (StatusCode, &'static str, Cow<'static, str>) {
        (self.status, self.code, self.message)
    }
}

/// Canonical `pkg:…` form, or why not. Same prefixing rule as `atomscan purl`.
///
/// A raw control character or bidi override is refused, as [`valid_http_url`]
/// refuses one: a PURL percent-encodes anything outside its grammar, and the
/// normalized form is logged, stored and echoed in a response header.
///
/// # Errors
///
/// A blank or hostile value, or one that does not parse as a package URL.
pub fn normalize_pkg_purl(raw: &str) -> Result<String, &'static str> {
    let raw = raw.trim();
    if raw.is_empty() {
        return Err("missing purl");
    }
    if raw.chars().any(crate::output::tty_hostile) {
        return Err("not a package URL");
    }
    let prefixed: Cow<'_, str> = if raw.starts_with("pkg:") {
        raw.into()
    } else {
        format!("pkg:{raw}").into()
    };
    fletch::purl::normalize(&prefixed).ok_or("not a package URL")
}

/// Whether `raw` is an absolute http(s) URL. Callers keep and log `raw`
/// itself, and `Url::parse` silently drops tab, CR and LF, so a raw control
/// character or bidi override (a forged log line, a terminal escape, text
/// that renders reversed) is refused outright; a real URL percent-encodes
/// them.
///
/// A URL carrying credentials (`https://user:pass@host/`) is refused too: it
/// would be logged and stored in fetch provenance.
#[must_use]
pub fn valid_http_url(raw: &str) -> bool {
    !raw.chars().any(crate::output::tty_hostile)
        && reqwest::Url::parse(raw).is_ok_and(|url| {
            matches!(url.scheme(), "http" | "https")
                && url.username().is_empty()
                && url.password().is_none()
        })
}

/// Whether `raw` is a valid provenance source URL accompanying an uploaded
/// artifact (`http`, `https`, `ftp`, `scp`, `sftp`, or `tcp` for a raw socket
/// such as a netcat stager, with a host, no credentials, no control
/// characters, and within 2048 bytes).
#[must_use]
pub fn valid_upload_source_url(raw: &str) -> bool {
    raw.len() <= 2048
        && !raw.chars().any(crate::output::tty_hostile)
        && reqwest::Url::parse(raw).is_ok_and(|url| {
            matches!(
                url.scheme(),
                "http" | "https" | "ftp" | "scp" | "sftp" | "tcp"
            ) && url.has_host()
                && url.username().is_empty()
                && url.password().is_none()
        })
}

/// One artifact a request names, every key normalized: what the index and
/// the corpus are keyed by. Built only by [`Key::parse`], so no key reaches a
/// lookup unchecked.
#[derive(Clone, Debug)]
pub struct Key {
    sha: Option<String>,
    purl: Option<String>,
    url: Option<String>,
    asked: Option<String>,
}

impl Key {
    /// Check and normalize the names of one artifact.
    ///
    /// # Errors
    ///
    /// `invalid_sha256`, `invalid_purl` or `invalid_url`, naming the first
    /// value that is not what it claims to be.
    pub fn parse(
        sha: Option<&str>,
        purl: Option<&str>,
        url: Option<&str>,
    ) -> Result<Self, Refusal> {
        let sha = match sha.map(str::trim) {
            Some(sha) if burton::parse_sha256_hex(sha).is_none() => {
                return Err(Refusal::bad_request(
                    "invalid_sha256",
                    "sha256 must be 64 hexadecimal characters.",
                ));
            }
            sha => sha.map(str::to_ascii_lowercase),
        };
        let asked = purl.map(|purl| purl.trim().to_owned());
        let purl = purl
            .map(normalize_pkg_purl)
            .transpose()
            .map_err(|message| Refusal::bad_request("invalid_purl", message))?;
        let url = match url.map(str::trim) {
            Some(url) if !valid_http_url(url) => {
                return Err(Refusal::bad_request(
                    "invalid_url",
                    "url must be an absolute http or https URL.",
                ));
            }
            url => url.map(str::to_owned),
        };
        Ok(Self {
            sha,
            purl,
            url,
            asked,
        })
    }

    /// The lowercase hex digest, when the request named one.
    #[must_use]
    pub fn sha(&self) -> Option<&str> {
        self.sha.as_deref()
    }

    /// The normalized PURL, when the request named one.
    #[must_use]
    pub fn purl(&self) -> Option<&str> {
        self.purl.as_deref()
    }

    /// The trimmed URL, when the request named one.
    #[must_use]
    pub fn url(&self) -> Option<&str> {
        self.url.as_deref()
    }

    /// The PURL as the caller spelled it, which an answer echoes so a caller
    /// can match a row to its question. The normalized [`Key::purl`] is what
    /// everything is stored and looked up by.
    #[must_use]
    pub fn asked(&self) -> Option<&str> {
        self.asked.as_deref()
    }

    /// Whether only the corpus may answer. A versioned PURL names every
    /// payload of that release, and only the corpus can choose among every
    /// server's answers; a local alias covers just one artifact.
    #[must_use]
    pub fn needs_corpus(&self, configured: bool) -> bool {
        configured
            && self.sha.is_none()
            && self.purl.as_deref().is_some_and(|purl| {
                fletch::purl::Purl::parse(purl).is_ok_and(|purl| purl.version().is_some())
            })
    }
}

/// What one request asks about: one artifact, answered with one object, or
/// several of one kind, answered with a list in the order asked. The shape
/// follows the question, so a caller that always asks about one always gets
/// one, and neither has to branch on what came back.
#[derive(Debug)]
pub enum Ask {
    /// One artifact.
    One(Key),
    /// Several artifacts, each named the same way.
    Many(Vec<Key>),
}

impl Ask {
    /// Read a request's repeated `sha256`, `purl` and `url` values. Blank
    /// values are ignored.
    ///
    /// One kind of name per request. A digest names bytes, a PURL a release,
    /// a URL whatever its server sends today; answering a pair by one of them
    /// would label the answer with the other, which nothing has checked.
    ///
    /// # Errors
    ///
    /// `multiple_locators` (409) for two kinds of name, `missing_package` for
    /// none, `too_many_packages` (413) past [`MAX_KEYS`] or for a second URL,
    /// and whatever [`Key::parse`] refuses. A key that cannot be parsed stops
    /// the whole request, because answering the rest would hide it.
    pub fn parse(sha256: &[String], purl: &[String], url: &[String]) -> Result<Self, Refusal> {
        let (shas, purls, urls) = (nonblank(sha256), nonblank(purl), nonblank(url));
        let kinds = [&shas, &purls, &urls]
            .iter()
            .filter(|values| !values.is_empty())
            .count();
        if kinds > 1 {
            return Err(Refusal::new(
                StatusCode::CONFLICT,
                "multiple_locators",
                "Name the artifact one way: ?purl=, ?url=, or ?sha256=.",
            ));
        }
        let named = shas.len() + purls.len() + urls.len();
        if named == 0 {
            return Err(Refusal::bad_request(
                "missing_package",
                "Name an artifact with ?purl=, ?url=, or ?sha256=.",
            ));
        }
        if named > MAX_KEYS {
            return Err(Refusal::new(
                StatusCode::PAYLOAD_TOO_LARGE,
                "too_many_packages",
                format!(
                    "{named} packages exceeds the limit of {MAX_KEYS} per request. Use several requests."
                ),
            ));
        }
        // What a URL serves can change between two requests, so a list of
        // them is not a question one answer can be cached for.
        if urls.len() > 1 {
            return Err(Refusal::new(
                StatusCode::PAYLOAD_TOO_LARGE,
                "too_many_packages",
                "Only one exact url may be looked up per request.",
            ));
        }
        // Only one kind is present, so this is that kind's keys, in order.
        let keys = shas
            .iter()
            .map(|sha| Key::parse(Some(sha), None, None))
            .chain(purls.iter().map(|purl| Key::parse(None, Some(purl), None)))
            .chain(urls.iter().map(|url| Key::parse(None, None, Some(url))))
            .collect::<Result<Vec<_>, _>>()?;
        Ok(match <[Key; 1]>::try_from(keys) {
            Ok([key]) => Self::One(key),
            Err(keys) => Self::Many(keys),
        })
    }
}

/// The values given, trimmed, with blanks dropped.
fn nonblank(values: &[String]) -> Vec<&str> {
    values
        .iter()
        .map(|v| v.trim())
        .filter(|v| !v.is_empty())
        .collect()
}

/// The verdict this host holds for `key`, when it may answer for it. The
/// digest is the identity: a PURL's verdict is accepted only when it
/// describes the same bytes, because a release whose digest has moved is an
/// answer about a different artifact than the one asked about. A URL's
/// verdict comes from the bytes it last served, for good when it parses into
/// an immutable PURL, otherwise only within the index's alias lifetime.
///
/// `corpus` says whether a corpus stands behind this host; with one, a
/// versioned PURL is left to it (see [`Key::needs_corpus`]). Blocking: the
/// index is files.
#[must_use]
pub fn held(index: &Index, key: &Key, corpus: bool) -> Option<Verdict> {
    if key.needs_corpus(corpus) {
        return None;
    }
    let by_purl = || key.purl().and_then(|p| index.purl(p));
    match key.sha() {
        Some(sha) => pick_verdict(index.sha(sha), by_purl, sha),
        None => by_purl().or_else(|| key.url().and_then(|u| index.url(u))),
    }
}

/// Where an answer came from, for `X-Scan-Source`.
///
/// Declared in order of what it costs to be answered there, so a batch
/// reports its deepest row: that is what the request cost. `None` reached no
/// layer at all, so it stands only when no row was answered.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Source {
    /// Nothing answered.
    None,
    /// This host's verdict index: held, not produced.
    Index,
    /// The analysis cache: a result already computed for these bytes.
    Cached,
    /// The bloom filters.
    Bloom,
    /// The corpus's read replica.
    Replica,
    /// The corpus's primary.
    Primary,
    /// Atomdrift OpenHash.
    OpenHash,
    /// An analysis run for this request.
    Analysis,
}

impl Source {
    /// The header value.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Index => "scan:index",
            Self::Cached => "scan:cached",
            Self::Bloom => "scan:bloom",
            Self::Replica => "scan:replica",
            Self::Primary => "scan:primary",
            Self::OpenHash => "scan:openhash",
            Self::Analysis => "scan:analysis",
        }
    }
}

impl From<Source> for HeaderValue {
    fn from(source: Source) -> Self {
        Self::from_static(source.as_str())
    }
}

/// What hopper said about an artifact.
#[derive(Debug, Clone, PartialEq)]
pub enum Reached {
    /// The corpus holds a record for it.
    Record(Box<Record>),
    /// The corpus answered and holds nothing, or holds bytes nobody has
    /// analyzed. Either way there is no verdict — and nothing is wrong.
    Nothing,
    /// No endpoint could be reached, or the one that answered sent nothing
    /// readable. Says nothing about the artifact, which is the whole reason it
    /// is distinct from [`Self::Nothing`].
    Unreachable,
}

/// Where a reachable corpus answer was served. Hopper supplies this header so
/// a replica relay can distinguish its local database from the primary it
/// contacted for a `fresh=1` read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CorpusSource {
    /// The replica's own database.
    Replica,
    /// The primary, directly or relayed.
    Primary,
}

impl From<Option<CorpusSource>> for Source {
    fn from(source: Option<CorpusSource>) -> Self {
        match source {
            Some(CorpusSource::Replica) => Self::Replica,
            Some(CorpusSource::Primary) => Self::Primary,
            None => Self::None,
        }
    }
}

/// The corpus behind a server: hopper, asked over the network.
pub trait Corpus: Send + Sync + 'static {
    /// What the corpus holds for one artifact, and which side answered.
    /// `fresh` asks for the primary's answer even through the replica: a
    /// read-after-write, which replication lag would defeat.
    fn known(
        &self,
        sha: Option<&str>,
        purl: Option<&str>,
        fresh: bool,
    ) -> impl Future<Output = (Reached, Option<CorpusSource>)> + Send;
}

/// Query the verdict index on a blocking thread: its getters read files.
/// `None` when this process has no index.
pub async fn index_query<T: Send + 'static>(
    query: impl FnOnce(&Index) -> T + Send + 'static,
) -> Option<T> {
    match tokio::task::spawn_blocking(move || crate::lookup::global().map(query)).await {
        Ok(found) => found,
        Err(e) => {
            tracing::error!(error = %e, "verdict index query panicked");
            None
        }
    }
}

/// How many of one request's artifacts ask the corpus at once.
const LOOKUP_CONCURRENCY: usize = 8;

/// The answer to an [`Ask`]: one decision, or a list in the order asked.
#[derive(Debug, serde::Serialize)]
#[serde(untagged)]
pub enum Answer {
    /// The answer to [`Ask::One`].
    One(Box<V1Decision>),
    /// The answers to [`Ask::Many`], in the order asked.
    Many(Vec<V1Decision>),
}

impl Ask {
    /// What is known about everything asked, each answer spelled the way the
    /// caller asked, and the deepest layer any of them reached: that is what
    /// the request cost. Never analyzes.
    pub async fn answer<C: Corpus>(
        self,
        corpus: Option<&Arc<C>>,
        budget: FprSelection,
        fresh: bool,
    ) -> (Answer, Source) {
        match self {
            Self::One(key) => {
                let mut rows = [decide(corpus.map(Arc::as_ref), &key, budget, fresh).await];
                consult(std::slice::from_ref(&key), &mut rows, budget).await;
                let [(decided, source)] = rows;
                (
                    Answer::One(Box::new(decided.asked_about(key.asked()))),
                    source,
                )
            }
            Self::Many(keys) => {
                let asked: Vec<_> = keys
                    .iter()
                    .map(|key| key.asked().map(str::to_owned))
                    .collect();
                let mut decided = decide_many(corpus, keys.clone(), budget, fresh).await;
                consult(&keys, &mut decided, budget).await;
                let source = decided
                    .iter()
                    .map(|&(_, source)| source)
                    .max()
                    .unwrap_or(Source::None);
                let rows = decided
                    .into_iter()
                    .zip(asked)
                    .map(|((decided, _), asked)| decided.asked_about(asked.as_deref()))
                    .collect();
                (Answer::Many(rows), source)
            }
        }
    }
}

/// The decision for `key` when nothing could be learned about it.
fn unavailable(key: &Key) -> (V1Decision, Source) {
    (
        V1Decision::unavailable(key.sha(), key.purl()).with_url(key.url()),
        Source::None,
    )
}

/// The decision for a verdict this host holds.
fn stored(key: &Key, verdict: &Verdict, budget: FprSelection) -> (V1Decision, Source) {
    (
        V1Decision::stored_with_policy(verdict, key.purl(), budget).with_url(key.url()),
        // Held, not produced. Reporting `scan:analysis` — the value a fresh
        // run reports — would make an instant index hit and a ninety-second
        // analysis indistinguishable to anything counting cache layers.
        Source::Index,
    )
}

/// The decision for one artifact at the caller's `budget`.
///
/// A missing index is not an empty one. Reporting `unanalyzed` then would tell
/// the caller nobody has analyzed this package, when what is true is that we
/// cannot say — and those two carry different policies at the other end. That
/// is the whole reason `unavailable` is a separate value.
pub async fn decide<C: Corpus>(
    corpus: Option<&C>,
    key: &Key,
    budget: FprSelection,
    fresh: bool,
) -> (V1Decision, Source) {
    if key.needs_corpus(corpus.is_some()) {
        return decide_unheld(corpus, key, budget, fresh, false).await;
    }
    let lookup = key.clone();
    match index_query(move |index| held(index, &lookup, false)).await {
        None => unavailable(key),
        Some(Some(verdict)) => stored(key, &verdict, budget),
        Some(None) => decide_unheld(corpus, key, budget, fresh, false).await,
    }
}

/// Decisions for many artifacts: one trip to the blocking pool for every index
/// read, then the corpus asked for the rest, a bounded number at a time.
async fn decide_many<C: Corpus>(
    corpus: Option<&Arc<C>>,
    keys: Vec<Key>,
    budget: FprSelection,
    fresh: bool,
) -> Vec<(V1Decision, Source)> {
    // A row whose task fails stays `unavailable`: we could not find out.
    let mut out: Vec<_> = keys.iter().map(unavailable).collect();
    let lookup = keys.clone();
    let configured = corpus.is_some();
    let verdicts = index_query(move |index| {
        lookup
            .iter()
            .map(|key| held(index, key, configured))
            .collect::<Vec<_>>()
    })
    .await;
    let index_available = verdicts.is_some();
    let verdicts = verdicts.unwrap_or_else(|| vec![None; keys.len()]);
    let mut misses = Vec::new();
    for (i, (key, verdict)) in keys.into_iter().zip(verdicts).enumerate() {
        match verdict {
            Some(verdict) => out[i] = stored(&key, &verdict, budget),
            None if index_available || key.needs_corpus(configured) => misses.push((i, key)),
            None => {} // An unavailable local index cannot answer an exact-artifact lookup.
        }
    }

    let mut pending = misses.into_iter();
    let mut running = tokio::task::JoinSet::new();
    let start = |running: &mut tokio::task::JoinSet<_>, (i, key): (usize, Key)| {
        let corpus = corpus.cloned();
        running.spawn(async move {
            (
                i,
                decide_unheld(corpus.as_deref(), &key, budget, fresh, true).await,
            )
        });
    };
    for job in pending.by_ref().take(LOOKUP_CONCURRENCY) {
        start(&mut running, job);
    }
    while let Some(joined) = running.join_next().await {
        match joined {
            Ok((i, decided)) => out[i] = decided,
            Err(e) => {
                tracing::error!(error = %e, "a v1 lookup row panicked; answering unavailable")
            }
        }
        if let Some(job) = pending.next() {
            start(&mut running, job);
        }
    }
    out
}

/// The digest OpenHash is asked for about an answer already `held`, as an
/// analysis asks after grading: only a review can move a verdict that was
/// measured, and only one that is flagged, or that a review settled before,
/// is worth asking about. A review the corpus holds is the operator's own, and
/// stands.
fn worth_reviewing((held, source): &(V1Decision, Source)) -> Option<&str> {
    let ours = matches!(source, Source::Replica | Source::Primary) && held.label.is_some();
    let flagged = held.severity != Some(Severity::Benign) || held.label.is_some();
    held.sha256.as_deref().filter(|_| flagged && !ours)
}

/// Put what OpenHash holds for `key`, an answer about the bytes `sha`, in place
/// of `held`, or beside it: a measured verdict keeps its evidence and takes
/// only a review's ruling. Anything less, a filter's or a feed's word or
/// nothing at all, gives way unless it is the graver and no review says
/// otherwise.
fn weigh(
    held: &mut (V1Decision, Source),
    key: &Key,
    sha: &str,
    verdict: crate::corpus_precheck::Verdict,
    budget: FprSelection,
) {
    let review = verdict.reviewed.filter(|l| *l != ReviewLabel::Unknown);
    if held.0.is_verdict() {
        if let Some(label) = review {
            held.0 = held.0.clone().reviewed(label, verdict.reason);
        }
        return;
    }
    if let Some(answer) = V1Decision::openhash(sha, key.purl(), &verdict, budget)
        && (review.is_some() || !held.0.outranks(&answer))
    {
        *held = (answer.with_url(key.url()), Source::OpenHash);
    }
}

/// Ask OpenHash about whatever `rows`, the answers to `keys`, leave open: one
/// request for the digests and one for the packages. Does nothing in a process
/// that does not ask it. A URL is never sent.
async fn consult(keys: &[Key], rows: &mut [(V1Decision, Source)], budget: FprSelection) {
    if !crate::remote::asking() {
        return;
    }
    let batch = rows.len() > 1;
    let (mut shas, mut purls) = (Vec::new(), Vec::new());
    // What each row asks by: its digest, or failing that its package.
    let asked: Vec<Option<String>> = keys
        .iter()
        .zip(&*rows)
        .map(|(key, row)| {
            let (held, source) = row;
            let (by, name) = if held.is_verdict() {
                (&mut shas, worth_reviewing(row)?)
            } else if held.label.is_some()
                // A blessed row of a batch is answered already: see
                // `answer_unheld`.
                || (batch && *source == Source::Bloom && held.fires_at == Level::Clean)
            {
                return None;
            } else if let Some(sha) = key.sha() {
                (&mut shas, sha)
            } else {
                (&mut purls, key.purl()?)
            };
            by.push(name.to_owned());
            Some(name.to_owned())
        })
        .collect();
    if shas.is_empty() && purls.is_empty() {
        return;
    }
    let looked_up = tokio::task::spawn_blocking(move || crate::remote::lookup(&shas, &purls)).await;
    let (by_sha, by_purl) = match looked_up {
        Ok(found) => found,
        Err(error) => {
            tracing::error!(%error, "an OpenHash lookup panicked");
            return;
        }
    };
    for ((key, row), name) in keys.iter().zip(rows).zip(asked) {
        let Some(name) = name else { continue };
        if let Some(verdict) = by_sha.get(&name) {
            weigh(row, key, &name, verdict.clone(), budget);
        } else if let Some((sha, verdict)) = by_purl.get(&name) {
            weigh(row, key, sha, verdict.clone(), budget);
        } else {
            row.0.warning = crate::remote::warning(&name);
        }
    }
}

/// [`consult`] for an artifact about to be analyzed, under the CLI's rule for
/// one it was told to scan: only an answer that may stand in for an analysis
/// here spares one. `size` is that of bytes in hand; small ones are quicker to
/// analyze than to ask about.
pub(super) async fn stand_in(
    held: (V1Decision, Source),
    key: &Key,
    size: Option<u64>,
    budget: FprSelection,
) -> (V1Decision, Source) {
    let mut rows = [held];
    if rows[0].0.is_verdict() {
        consult(std::slice::from_ref(key), &mut rows, budget).await;
        let [held] = rows;
        return held;
    }
    let [mut held] = rows;
    let convicted = matches!(held.0.fires_at, Level::At(_));
    if !crate::remote::asking()
        || held.0.label.is_some()
        || size.is_some_and(|size| !crate::remote::worth_asking(size, 0, convicted))
    {
        return held;
    }
    let (sha, purl) = (key.sha().map(str::to_owned), key.purl().map(str::to_owned));
    let found = tokio::task::spawn_blocking(move || match (sha, purl) {
        (Some(sha), _) => crate::remote::known_sha(&sha).map(|verdict| (sha, verdict)),
        (None, Some(purl)) => crate::remote::known_purl(&purl),
        (None, None) => None,
    })
    .await;
    match found {
        Ok(Some((sha, verdict))) => weigh(&mut held, key, &sha, verdict, budget),
        Ok(None) => {
            held.0.warning = key
                .sha()
                .or_else(|| key.purl())
                .and_then(crate::remote::warning);
        }
        Err(error) => tracing::error!(%error, "an OpenHash lookup panicked"),
    }
    held
}

/// The decision for an artifact this host's index does not hold: the
/// filters, then the corpus. `batch` when it is one row of many.
async fn decide_unheld<C: Corpus>(
    corpus: Option<&C>,
    key: &Key,
    budget: FprSelection,
    fresh: bool,
    batch: bool,
) -> (V1Decision, Source) {
    let (sha, purl) = (key.sha(), key.purl());
    // Nothing measured here. Ask the filters before the network: they are the
    // cheapest knowledge in the process, and for a blessed artifact they are
    // the whole answer.
    //
    // Unless the caller asked for the authoritative answer. A filter is
    // membership rebuilt on a schedule, so it is exactly what somebody reading
    // after a write — or checking whether a revocation has landed — needs
    // bypassed. Withholding the decision here disables both bloom paths at
    // once: the fast bless below, and the derived fallback after the corpus.
    //
    // A key names one artifact one way, so `burton` weighs one claim; were
    // there two, the worst would win and a blessing would need both.
    let bloom = match crate::bloom_repo::global() {
        Some(lk) if !fresh => lk.decide_any(purl, sha.and_then(burton::parse_sha256_hex).as_ref()),
        _ => crate::bloom_repo::Decision::Unknown,
    };
    answer_unheld(corpus, key, budget, fresh, batch, bloom).await
}

/// [`decide_unheld`] once the filters have said `bloom`.
async fn answer_unheld<C: Corpus>(
    corpus: Option<&C>,
    key: &Key,
    budget: FprSelection,
    fresh: bool,
    batch: bool,
    bloom: crate::bloom_repo::Decision,
) -> (V1Decision, Source) {
    let (sha, purl, url) = (key.sha(), key.purl(), key.url());
    let blessed = bloom == crate::bloom_repo::Decision::Skip;
    // A bless answers a package or a URL in a batch immediately and does not
    // pay the hopper round trip: a gate over a lockfile, which wants allow or
    // block. The exposure is a bless that has gone stale — but that is
    // bounded by the filter rebuild, because `good` is rebuilt as
    // `good − (bad ∪ sighted)` and the bad channel is the designed revocation
    // path. It is also the bargain the local scan path already takes:
    // `bloom_skip_predicate` skips the download outright on a good hit,
    // without asking anyone.
    //
    // Not one artifact asked about alone, and not bytes. That is a question
    // whose answer a person reads (a card, a page), and a scan asks about
    // bytes its own filters did not pass over: a file it flagged, or one it
    // was told to look at. The corpus holds what such an answer needs: the
    // review, the interpretation, the package the bytes are.
    if blessed
        && batch
        && sha.is_none()
        && !key.needs_corpus(corpus.is_some())
        && let Some(d) = V1Decision::bloom(bloom, sha, purl, budget.resolve(None))
    {
        return (d.with_url(url), Source::Bloom);
    }

    // Not in this host's index. The corpus behind it may still know, and a
    // caller should not have to learn that two services exist in order to get
    // one answer — so ask, rather than reporting an absence that is only ours.
    //
    // Measured beats derived: a filter claim is a floor, and hopper may hold
    // the real level, the real findings and the sentence a person reads. Only
    // when it holds nothing does the filter's own claim stand in.
    let Some(corpus) = corpus else {
        // Credit the filters only when they answered; an `unanalyzed` row
        // was answered by nothing.
        return match V1Decision::bloom(bloom, sha, purl, budget.resolve(None)) {
            Some(decided) => (decided.with_url(url), Source::Bloom),
            None => (
                V1Decision::unanalyzed(sha, purl).with_url(url),
                Source::None,
            ),
        };
    };
    // `fresh` travels on: a replica's lag is as stale as a filter's, and the
    // caller asked for neither.
    let (reached, source) = corpus.known(sha, purl, fresh).await;
    let decided = match reached {
        Reached::Record(record) => {
            V1Decision::corpus(&record, sha, purl, budget.resolve(record.default_fpr)).with_url(url)
        }
        // The corpus holds nothing either. A filter claim is the last thing we
        // know, and answering `unanalyzed` about a digest several operators
        // call malware is a worse answer than saying who says so.
        Reached::Nothing => V1Decision::bloom(bloom, sha, purl, budget.resolve(None))
            .unwrap_or_else(|| V1Decision::unanalyzed(sha, purl))
            .with_url(url),
        // A bless was passed over only for what the corpus adds; without
        // it, the bless still stands.
        Reached::Unreachable if blessed => {
            if let Some(d) = V1Decision::bloom(bloom, sha, purl, budget.resolve(None)) {
                return (d.with_url(url), Source::Bloom);
            }
            V1Decision::unavailable(sha, purl).with_url(url)
        }
        // The corpus could not answer, so neither can we. Emphatically not
        // `unanalyzed`: that would tell the caller nobody has analyzed this
        // package, which is a claim about the package rather than about us, and
        // the one that lets a gate fail open during an outage.
        Reached::Unreachable => V1Decision::unavailable(sha, purl).with_url(url),
    };
    (decided, source.into())
}

#[cfg(test)]
mod tests {
    use super::super::decision::Decision;
    use super::*;

    /// Provenance URLs name the server that sent the bytes, a raw socket
    /// included, and never carry credentials.
    #[test]
    fn upload_source_urls() {
        for ok in [
            "http://113.94.58.151:7431/i",
            "sftp://192.42.116.18/var/tmp/dota3.tar.gz",
            "tcp://185.221.64.112:4545",
        ] {
            assert!(valid_upload_source_url(ok), "{ok} refused");
        }
        for bad in [
            "tcp://root:pw@185.221.64.112:4545",
            "tcp:4545",
            "file:///etc/passwd",
            "udp://185.221.64.112:53",
        ] {
            assert!(!valid_upload_source_url(bad), "{bad} accepted");
        }
    }

    fn openhash(fires_at: Level, review: Option<ReviewLabel>) -> crate::corpus_precheck::Verdict {
        crate::corpus_precheck::Verdict {
            fires_at,
            reviewed: review,
            engine_version: Some("3.0.0".into()),
            reason: Some("OpenHash's account".into()),
            ..Default::default()
        }
    }

    /// `held` after OpenHash answered `verdict` about it.
    fn weighed(
        held: (V1Decision, Source),
        verdict: crate::corpus_precheck::Verdict,
    ) -> (V1Decision, Source) {
        let sha = "a".repeat(64);
        let key = Key::parse(Some(&sha), None, None).expect("a digest");
        let mut held = held;
        weigh(&mut held, &key, &sha, verdict, FprSelection::Exact(25));
        held
    }

    /// A verdict measured here at `fires_at`, on which `rules` hostile rules
    /// fired.
    fn measured(fires_at: Level, rules: usize) -> (V1Decision, Source) {
        let record = Record {
            sha256: Some("a".repeat(64)),
            fires_at,
            engine_version: Some("3.0.0".into()),
            findings: (0..rules)
                .map(|n| crate::hopper::Finding {
                    id: format!("objectives/test::{n}"),
                    crit: 5,
                    ..Default::default()
                })
                .collect(),
            ..Default::default()
        };
        (V1Decision::corpus(&record, None, None, 25), Source::Index)
    }

    /// What nobody here can answer, OpenHash's answer fills, and says so.
    #[test]
    fn openhash_answers_what_nothing_here_does() {
        for held in [
            V1Decision::unanalyzed(None, None),
            V1Decision::unavailable(None, None),
        ] {
            let (decided, source) = weighed((held, Source::None), openhash(Level::At(3), None));
            assert_eq!(decided.decision, Decision::Block);
            assert_eq!(decided.fires_at, Level::At(3));
            assert_eq!(decided.source, Some("openhash"));
            assert_eq!(decided.path, None);
            assert_eq!(source, Source::OpenHash);
        }
    }

    /// A filter's blessing gives way to a measurement, but its warning is
    /// lifted only by a review.
    #[test]
    fn a_filters_word_yields_only_to_something_graver_or_reviewed() {
        let claim = |fires_at| {
            let mut held = V1Decision::unanalyzed(None, None);
            (held.decision, held.severity) = match fires_at {
                Level::Clean => (Decision::Allow, Some(Severity::Benign)),
                _ => (Decision::Block, Some(Severity::Hostile)),
            };
            held.fires_at = fires_at;
            (held, Source::Bloom)
        };
        let (decided, _) = weighed(claim(Level::Clean), openhash(Level::At(3), None));
        assert_eq!(decided.decision, Decision::Block);
        let (decided, source) = weighed(claim(Level::At(10)), openhash(Level::Clean, None));
        assert_eq!(decided.decision, Decision::Block);
        assert_eq!(source, Source::Bloom);
        let (decided, _) = weighed(
            claim(Level::At(10)),
            openhash(Level::Clean, Some(ReviewLabel::Good)),
        );
        assert_eq!(decided.decision, Decision::Allow);
    }

    /// A verdict measured here moves only for a person's review, keeps its
    /// own evidence, and is not cleared outright past two hostile rules.
    #[test]
    fn only_a_review_moves_a_measured_verdict() {
        let (decided, source) = weighed(measured(Level::At(3), 1), openhash(Level::Clean, None));
        assert_eq!((decided.decision, source), (Decision::Block, Source::Index));
        assert_eq!(decided.label, None);

        let good = || openhash(Level::Clean, Some(ReviewLabel::Good));
        let (cleared, _) = weighed(measured(Level::At(3), 1), good());
        assert_eq!(cleared.decision, Decision::Allow);
        assert_eq!(cleared.severity, Some(Severity::Benign));
        assert_eq!(cleared.fires_at, Level::Clean);
        assert_eq!(cleared.label, Some(ReviewLabel::Good));
        assert_eq!(cleared.reason.as_deref(), Some("OpenHash's account"));
        assert_eq!(cleared.findings.len(), 1);

        let (contested, _) = weighed(measured(Level::At(3), 2), good());
        assert_eq!(contested.severity, Some(Severity::Suspicious));

        let bad = openhash(Level::At(0), Some(ReviewLabel::Bad));
        let (convicted, _) = weighed(measured(Level::At(100), 0), bad);
        assert_eq!(convicted.decision, Decision::Block);
        let dual = openhash(Level::At(3), Some(ReviewLabel::DualUse));
        let (dual, _) = weighed(measured(Level::At(3), 1), dual);
        assert_eq!(dual.decision, Decision::Allow);
        assert_eq!(dual.severity, Some(Severity::DualUse));
    }

    /// OpenHash hears of a verdict held here only when it is flagged or was
    /// reviewed, as an analysis asks; the operator's own review is not put to
    /// it.
    #[test]
    fn a_clean_or_locally_reviewed_verdict_is_not_asked_about() {
        assert!(worth_reviewing(&measured(Level::At(3), 0)).is_some());
        assert!(worth_reviewing(&measured(Level::Clean, 0)).is_none());
        let (mut held, _) = measured(Level::At(3), 0);
        held.label = Some(ReviewLabel::Bad);
        assert!(worth_reviewing(&(held.clone(), Source::Index)).is_some());
        assert!(worth_reviewing(&(held, Source::Primary)).is_none());
    }

    /// A process that never resolved OpenHash, as postdoc's does not, asks
    /// nobody and keeps its answers.
    #[tokio::test]
    async fn a_process_that_does_not_ask_keeps_its_answers() {
        let sha = "a".repeat(64);
        let key = Key::parse(Some(&sha), None, None).expect("a digest");
        let held = || (V1Decision::unanalyzed(Some(&sha), None), Source::None);
        let budget = FprSelection::Exact(25);
        let mut rows = [held()];
        consult(std::slice::from_ref(&key), &mut rows, budget).await;
        assert_eq!(rows[0].0.decision, Decision::Unanalyzed);
        let (decided, source) = stand_in(held(), &key, Some(2 << 20), budget).await;
        assert_eq!(decided.decision, Decision::Unanalyzed);
        assert_eq!(source, Source::None);
    }

    /// A corpus that answers every question the same way, and counts them.
    struct Answers(Reached, std::sync::atomic::AtomicUsize);

    impl Corpus for Answers {
        fn known(
            &self,
            _sha: Option<&str>,
            _purl: Option<&str>,
            _fresh: bool,
        ) -> impl Future<Output = (Reached, Option<CorpusSource>)> + Send {
            self.1.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            std::future::ready((self.0.clone(), Some(CorpusSource::Primary)))
        }
    }

    /// A package the filters bless, in a batch, is answered by them alone.
    /// Bytes they bless, or a package asked about alone, are answered by the
    /// corpus, which holds what a reader needs (the review, the
    /// interpretation, the package), and by the bless only when the corpus
    /// cannot answer.
    #[tokio::test]
    async fn a_blessed_digest_is_answered_by_the_corpus() {
        let record: Record = serde_json::from_str(&format!(
            r#"{{"sha256":"{SHA}","purl":"pkg:pypi/axiom-os-lm@0.70.45","fires_at":-1,
                "reason":"Legitimate admin and diagnostic tooling",
                "reviewed":{{"label":"good","source":"triage"}},
                "engine_version":"3.0.0-beta.3","schema":2}}"#
        ))
        .expect("a record");
        let blessed = crate::bloom_repo::Decision::Skip;
        let corpus = Answers(
            Reached::Record(Box::new(record)),
            std::sync::atomic::AtomicUsize::new(0),
        );
        let Ok(Ask::One(digest)) = ask(&[SHA], &[], &[]) else {
            panic!("one digest is one key");
        };
        let (answer, source) = answer_unheld(
            Some(&corpus),
            &digest,
            FprSelection::Exact(25),
            false,
            true,
            blessed,
        )
        .await;
        assert_eq!(
            answer.reason.as_deref(),
            Some("Legitimate admin and diagnostic tooling")
        );
        assert_eq!(answer.purl.as_deref(), Some("pkg:pypi/axiom-os-lm@0.70.45"));
        assert_ne!(source, Source::Bloom);

        let down = Answers(Reached::Unreachable, std::sync::atomic::AtomicUsize::new(0));
        let (answer, source) = answer_unheld(
            Some(&down),
            &digest,
            FprSelection::Exact(25),
            false,
            true,
            blessed,
        )
        .await;
        assert_eq!(
            (answer.fires_at, source),
            (crate::model::Level::Clean, Source::Bloom)
        );

        let Ok(Ask::One(package)) = ask(&[], &["pkg:npm/left-pad"], &[]) else {
            panic!("one purl is one key");
        };
        let (_, source) = answer_unheld(
            Some(&corpus),
            &package,
            FprSelection::Exact(25),
            false,
            true,
            blessed,
        )
        .await;
        assert_eq!(source, Source::Bloom);
        assert_eq!(
            corpus.1.load(std::sync::atomic::Ordering::Relaxed),
            1,
            "a blessed package in a batch costs no round trip"
        );
        // The same package asked about alone is a question somebody reads.
        let (answer, _) = answer_unheld(
            Some(&corpus),
            &package,
            FprSelection::Exact(25),
            false,
            false,
            blessed,
        )
        .await;
        assert_eq!(
            answer.reason.as_deref(),
            Some("Legitimate admin and diagnostic tooling")
        );
    }

    fn ask(sha256: &[&str], purl: &[&str], url: &[&str]) -> Result<Ask, Refusal> {
        let owned = |values: &[&str]| values.iter().map(|&v| v.to_owned()).collect::<Vec<_>>();
        Ask::parse(&owned(sha256), &owned(purl), &owned(url))
    }

    fn refused(asked: Result<Ask, Refusal>) -> (StatusCode, &'static str) {
        let (status, code, _) = asked.expect_err("refused").into_parts();
        (status, code)
    }

    const SHA: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const PURL: &str = "pkg:npm/left-pad@1.3.0";
    const URL: &str = "https://example.com/a.tgz";

    /// A request names an artifact one way. Two kinds of name conflict,
    /// whichever two and however many of each.
    #[test]
    fn naming_two_kinds_of_locator_conflicts() {
        let conflict = (StatusCode::CONFLICT, "multiple_locators");
        assert_eq!(refused(ask(&[SHA], &[PURL], &[])), conflict);
        assert_eq!(refused(ask(&[SHA], &[], &[URL])), conflict);
        assert_eq!(refused(ask(&[], &[PURL], &[URL])), conflict);
        assert_eq!(refused(ask(&[SHA], &[PURL, PURL], &[])), conflict);
        assert_eq!(refused(ask(&[SHA, SHA], &[PURL], &[])), conflict);
        // A conflict is reported before anything is parsed.
        assert_eq!(refused(ask(&["nonsense"], &["nonsense"], &[])), conflict);
    }

    #[test]
    fn a_request_must_name_something() {
        assert_eq!(
            refused(ask(&[" "], &[""], &[])),
            (StatusCode::BAD_REQUEST, "missing_package")
        );
    }

    #[test]
    fn a_request_names_at_most_fifty_artifacts_and_one_url() {
        let purls = vec![PURL; MAX_KEYS + 1];
        let too_many = (StatusCode::PAYLOAD_TOO_LARGE, "too_many_packages");
        assert_eq!(refused(ask(&[], &purls, &[])), too_many);
        assert_eq!(refused(ask(&[], &[], &[URL, URL])), too_many);
        assert!(
            matches!(ask(&[], &purls[..MAX_KEYS], &[]), Ok(Ask::Many(keys)) if keys.len() == MAX_KEYS)
        );
    }

    /// One name is answered with one object; several with a list in the
    /// order asked, each echoing the caller's own spelling.
    #[test]
    fn the_answer_follows_the_shape_of_the_question() {
        let spelled = "pypi/Info.Gianlucacosta.Eos-Core@2.0.2";
        let Ok(Ask::One(key)) = ask(&[], &[&format!(" {spelled} ")], &[]) else {
            panic!("one purl is one key");
        };
        assert_eq!(
            key.purl(),
            Some("pkg:pypi/info-gianlucacosta-eos-core@2.0.2")
        );
        assert_eq!(key.asked(), Some(spelled));

        let Ok(Ask::Many(keys)) = ask(&[&SHA.to_uppercase(), "", &"b".repeat(64)], &[], &[]) else {
            panic!("two digests are two keys");
        };
        let shas: Vec<_> = keys.iter().map(Key::sha).collect();
        assert_eq!(shas, [Some(SHA), Some("b".repeat(64).as_str())]);

        let Ok(Ask::One(key)) = ask(&[], &[], &[URL]) else {
            panic!("one url is one key");
        };
        assert_eq!((key.url(), key.purl(), key.sha()), (Some(URL), None, None));
    }

    /// A key that cannot be parsed stops the whole request, because
    /// answering the rest would hide it.
    #[test]
    fn one_bad_key_refuses_the_batch() {
        assert_eq!(
            refused(ask(&[], &[PURL, "not a purl"], &[])),
            (StatusCode::BAD_REQUEST, "invalid_purl")
        );
        assert_eq!(
            refused(ask(&[SHA, "abc"], &[], &[])),
            (StatusCode::BAD_REQUEST, "invalid_sha256")
        );
        assert_eq!(
            refused(ask(&[], &[], &["file:///etc/passwd"])),
            (StatusCode::BAD_REQUEST, "invalid_url")
        );
    }

    /// Everything a request names is logged: a raw control character or
    /// bidi override must be refused, not normalized away, and a URL's
    /// credentials must never reach a log or fetch provenance.
    #[test]
    fn names_refuse_what_would_forge_a_log_line() {
        assert!(valid_http_url("https://a.example/x?q=%0A"));
        assert!(valid_http_url("https://例え.jp/パス"), "an IRI is a URL");
        for raw in [
            "https://a.example/x\nINFO forged",
            "https://a.example/x\r\n",
            "https://a.example/\tx",
            "https://a.example/\u{1b}[2J",
            "https://a.example/\u{9b}2J",
            "https://a.example/\u{202e}exe.txt",
            "https://user:pass@a.example/x",
            "https://token@a.example/x",
            "file:///etc/passwd",
        ] {
            assert!(!valid_http_url(raw), "{raw:?}");
        }
        for raw in [
            "pkg:npm/a\nINFO forged@1.0.0",
            "pkg:npm/a\u{85}b@1.0.0",
            "pkg:npm/a\u{202e}b@1.0.0",
        ] {
            assert!(normalize_pkg_purl(raw).is_err(), "{raw:?}");
        }
    }

    #[test]
    fn normalize_pkg_purl_accepts_bare_and_full() {
        assert_eq!(normalize_pkg_purl(PURL).as_deref(), Ok(PURL));
        assert_eq!(
            normalize_pkg_purl("npm/left-pad@1.3.0").as_deref(),
            Ok(PURL)
        );
        assert!(normalize_pkg_purl("").is_err());
        assert!(normalize_pkg_purl("not a purl").is_err());
    }

    #[test]
    fn only_versioned_purl_only_keys_require_corpus_selection() {
        for (sha, purl, expected) in [
            (None, Some("pkg:pypi/litellm@1.107.0"), true),
            (None, Some("pkg:npm/%40scope/name@1.0"), true),
            (None, Some("pkg:pypi/litellm"), false),
            (None, Some("pkg:npm/%40scope/name"), false),
            (Some(SHA), Some("pkg:pypi/litellm@1.107.0"), false),
        ] {
            let key = Key::parse(sha, purl, None).expect("valid keys");
            assert_eq!(key.needs_corpus(true), expected, "{key:?}");
            assert!(!key.needs_corpus(false));
        }
    }

    /// A batch reports its most expensive row. A row that reached nothing
    /// must not mask one that was answered, and work is never claimed by
    /// rows that only read a layer.
    #[test]
    fn a_batch_reports_its_deepest_source() {
        let deepest = |rows: &[Source]| rows.iter().copied().max().unwrap_or(Source::None);
        assert_eq!(
            deepest(&[Source::Index, Source::None, Source::Primary, Source::Bloom]),
            Source::Primary
        );
        assert_eq!(deepest(&[Source::None, Source::Index]), Source::Index);
        assert_eq!(deepest(&[Source::None, Source::None]), Source::None);
        assert!(Source::Bloom < Source::Replica && Source::Primary < Source::Analysis);
        assert_eq!(HeaderValue::from(Source::Replica), "scan:replica");
    }
}
