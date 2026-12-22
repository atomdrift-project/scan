//! `DEBUG_HTTP=1`: a console line for every HTTP exchange this process
//! makes — OpenHash and hopper lookups, uploads, LLM calls, rule and model
//! downloads — naming the method and URL, the bytes each way, how long it
//! took and the status it ended with. fletch logs its fetches under the same
//! target, so one switch shows both.
//!
//! An exchange is logged once, when it is finished with: when its response,
//! and every handle to it, is dropped — after the body was read, or unread —
//! or at once when the request failed. The record rides on the response as an
//! extension, so a body read anywhere (`crate::body`) counts its bytes
//! without the caller passing anything along. With the target off, a request
//! is sent exactly as it would be without this module.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

/// The tracing target exchanges are logged under: `DEBUG_HTTP=1` enables it.
pub const TARGET: &str = "http";

/// No body bytes counted yet.
const UNCOUNTED: u64 = u64::MAX;

/// Whether `DEBUG_HTTP` asks for exchanges to be logged.
#[must_use]
pub fn requested() -> bool {
    crate::env::flag(crate::env::DEBUG_HTTP)
}

/// Whether exchanges are being logged.
fn enabled() -> bool {
    tracing::enabled!(target: "http", tracing::Level::INFO)
}

/// Send `request`, logging the exchange when it is finished with.
///
/// # Errors
/// As [`reqwest::blocking::RequestBuilder::send`].
pub(crate) fn send(
    request: reqwest::blocking::RequestBuilder,
) -> reqwest::Result<reqwest::blocking::Response> {
    if !enabled() {
        return request.send();
    }
    let (client, request) = request.build_split();
    let request = request?;
    let sent = request
        .body()
        .and_then(|body| body.as_bytes())
        .map(<[u8]>::len);
    let started = Started::new(request.method(), request.url(), sent);
    match client.execute(request) {
        Ok(mut response) => {
            let exchange = started.answered(response.status(), response.content_length());
            response.extensions_mut().insert(exchange);
            Ok(response)
        }
        Err(error) => {
            started.failed(&error);
            Err(error)
        }
    }
}

/// [`send`] for the async client.
///
/// # Errors
/// As [`reqwest::RequestBuilder::send`].
pub(crate) async fn send_async(
    request: reqwest::RequestBuilder,
) -> reqwest::Result<reqwest::Response> {
    if !enabled() {
        return request.send().await;
    }
    let (client, request) = request.build_split();
    let request = request?;
    let sent = request
        .body()
        .and_then(reqwest::Body::as_bytes)
        .map(<[u8]>::len);
    let started = Started::new(request.method(), request.url(), sent);
    match client.execute(request).await {
        Ok(mut response) => {
            let exchange = started.answered(response.status(), response.content_length());
            response.extensions_mut().insert(exchange);
            Ok(response)
        }
        Err(error) => {
            started.failed(&error);
            Err(error)
        }
    }
}

/// The exchange `response` belongs to, when it is being logged: hold it
/// across a read that consumes the response, and [`Exchange::received`] the
/// bytes read.
pub(crate) fn of(response: &reqwest::blocking::Response) -> Option<Exchange> {
    response.extensions().get::<Exchange>().cloned()
}

/// [`of`] for the async client.
pub(crate) fn of_async(response: &reqwest::Response) -> Option<Exchange> {
    response.extensions().get::<Exchange>().cloned()
}

/// A request on its way: what the log line will name.
struct Started {
    method: reqwest::Method,
    url: String,
    sent: Option<usize>,
    at: Instant,
}

impl Started {
    fn new(method: &reqwest::Method, url: &reqwest::Url, sent: Option<usize>) -> Self {
        // A password in a URL is never written down, nor the name with it.
        let mut url = url.clone();
        if url.password().is_some() || !url.username().is_empty() {
            let _ = url.set_password(None);
            let _ = url.set_username("");
        }
        Self {
            method: method.clone(),
            url: url.into(),
            sent,
            at: Instant::now(),
        }
    }

    fn answered(self, status: reqwest::StatusCode, declared: Option<u64>) -> Exchange {
        Exchange(Arc::new(Record {
            headers_ms: crate::duration_ms(self.at.elapsed()),
            started: self,
            status: status.as_u16(),
            declared,
            received: AtomicU64::new(UNCOUNTED),
        }))
    }

    fn failed(self, error: &reqwest::Error) {
        tracing::info!(
            target: "http",
            method = %self.method,
            url = %self.url,
            sent = self.sent,
            ms = crate::duration_ms(self.at.elapsed()),
            error = %crate::hopper::error_chain(error),
            "HTTP request failed"
        );
    }
}

/// One answered exchange, logged when its last handle is dropped.
#[derive(Clone)]
pub(crate) struct Exchange(Arc<Record>);

impl Exchange {
    /// Count `bytes` of the body as read.
    pub(crate) fn received(&self, bytes: usize) {
        let bytes = u64::try_from(bytes).unwrap_or(UNCOUNTED - 1);
        self.0.received.store(bytes, Ordering::Relaxed);
    }
}

struct Record {
    started: Started,
    status: u16,
    headers_ms: u64,
    /// The body's length as the server declared it.
    declared: Option<u64>,
    /// The body bytes a reader counted, or [`UNCOUNTED`].
    received: AtomicU64,
}

impl Drop for Record {
    fn drop(&mut self) {
        let counted = self.received.load(Ordering::Relaxed);
        let received = (counted != UNCOUNTED).then_some(counted).or(self.declared);
        tracing::info!(
            target: "http",
            method = %self.started.method,
            url = %self.started.url,
            status = self.status,
            sent = self.started.sent,
            received,
            ms = crate::duration_ms(self.started.at.elapsed()),
            headers_ms = self.headers_ms,
            "HTTP"
        );
    }
}
