//! Bounded reads of HTTP response bodies. A hostile or broken endpoint can
//! send without end, and every timeout here is long enough to deliver
//! gigabytes, so no response is read whole on trust.

use std::io::Read as _;

use anyhow::{Result, bail};

/// The most a lookup answer may be: a page of records with their findings.
pub(crate) const LOOKUP_MAX: usize = 1 << 20;

/// Largest stored full result read from OpenHash or Hopper (64 MiB).
pub(crate) const FULL_RESULT_MAX: usize = 64 * 1024 * 1024;

/// How much of an error body is kept for a log line.
pub(crate) const EXCERPT_MAX: usize = 4 << 10;

/// `resp`'s body, refused past `max` bytes.
///
/// # Errors
/// A failed read, or a body longer than `max`.
pub(crate) fn blocking(resp: reqwest::blocking::Response, max: usize) -> Result<Vec<u8>> {
    let exchange = crate::http_debug::of(&resp);
    let mut out = Vec::new();
    resp.take(cap(max)).read_to_end(&mut out)?;
    if let Some(exchange) = exchange {
        exchange.received(out.len());
    }
    if out.len() > max {
        bail!("response body over {max} bytes");
    }
    Ok(out)
}

/// `resp`'s body as JSON, refused past `max` bytes.
///
/// # Errors
/// A failed read, a body longer than `max`, or one that does not parse.
pub(crate) fn blocking_json<T: serde::de::DeserializeOwned>(
    resp: reqwest::blocking::Response,
    max: usize,
) -> Result<T> {
    Ok(serde_json::from_slice(&blocking(resp, max)?)?)
}

/// The start of an error response's body, for a log line; empty when it
/// cannot be read.
pub(crate) fn excerpt(resp: reqwest::blocking::Response) -> String {
    let exchange = crate::http_debug::of(&resp);
    let mut out = Vec::new();
    let _ = resp.take(cap(EXCERPT_MAX)).read_to_end(&mut out);
    if let Some(exchange) = exchange {
        exchange.received(out.len());
    }
    out.truncate(EXCERPT_MAX);
    String::from_utf8_lossy(&out).into_owned()
}

/// `resp`'s body, refused past `max` bytes, read as it arrives.
///
/// # Errors
/// A failed read, or a body longer than `max`.
pub(crate) async fn read(mut resp: reqwest::Response, max: usize) -> Result<Vec<u8>> {
    let exchange = crate::http_debug::of_async(&resp);
    let mut out = Vec::new();
    while let Some(chunk) = resp.chunk().await? {
        if out.len() + chunk.len() > max {
            bail!("response body over {max} bytes");
        }
        out.extend_from_slice(&chunk);
    }
    if let Some(exchange) = exchange {
        exchange.received(out.len());
    }
    Ok(out)
}

/// One byte past `max`, so a body of exactly `max` reads whole and a longer
/// one is seen to be longer.
fn cap(max: usize) -> u64 {
    u64::try_from(max).map_or(u64::MAX, |max| max.saturating_add(1))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// One canned HTTP response with `body`, served to the next connection.
    fn serve(body: Vec<u8>) -> String {
        use std::io::Write as _;
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let addr = listener.local_addr().expect("addr");
        std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().expect("accept");
            let mut buf = [0u8; 1024];
            let _ = std::io::Read::read(&mut stream, &mut buf);
            let head = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            let _ = stream.write_all(head.as_bytes());
            let _ = stream.write_all(&body);
        });
        format!("http://{addr}/")
    }

    #[test]
    fn a_body_at_the_limit_reads_and_one_past_it_is_refused() {
        let get = |url: &str| reqwest::blocking::get(url).expect("get");
        assert_eq!(
            blocking(get(&serve(vec![b'a'; 8])), 8).expect("fits").len(),
            8
        );
        assert!(blocking(get(&serve(vec![b'a'; 9])), 8).is_err());
        assert_eq!(
            excerpt(get(&serve(vec![b'a'; EXCERPT_MAX * 2]))).len(),
            EXCERPT_MAX
        );
    }

    #[tokio::test]
    async fn an_async_body_past_the_limit_is_refused() {
        let url = serve(vec![b'a'; 9]);
        let resp = reqwest::get(&url).await.expect("get");
        assert!(read(resp, 8).await.is_err());
    }
}
