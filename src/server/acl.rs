//! Per-request access control for the HTTP API: a peer-IP ACL, and
//! bearer-token authentication when `--token-file` is set.
//!
//! Two gates run in order on every request:
//!
//! 1. **Peer IP.** Loopback connections pass. Every other peer must match one
//!    of the configured `--allow-cidr` networks.
//! 2. **Bearer token.** When a token is configured, every route except
//!    [`HEALTH_ROUTE`] requires `Authorization: Bearer <token>`. Loopback is
//!    deliberately *not* exempt: the server is meant to sit behind a
//!    Cloudflare tunnel, where `cloudflared` runs on the host and dials the
//!    service over loopback, so every remote request arrives with a loopback
//!    peer address. Exempting loopback would exempt the entire internet.
//!
//! Every response — pass or reject — is tagged with the [`Auth`] decision that
//! produced it, which [`access_log`](super::access::access_log) turns into the
//! `auth=` field of that request's one access line. This module therefore logs
//! nothing itself: a rejection is a normal, expected outcome, and it belongs in
//! the traffic record rather than in a warning of its own.
//!
//! CIDR matching is hand-rolled (no extra crate dependency) and supports
//! both IPv4 and IPv6.

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;

use axum::body::Body;
use axum::extract::{ConnectInfo, State};
use axum::http::{HeaderMap, HeaderValue, Request, StatusCode, header};
use axum::middleware::Next;
use axum::response::Response;
use sha2::{Digest, Sha256};

use super::AppState;
use super::access::{Auth, Fingerprint};
use super::error::ApiError;

/// A single CIDR network parsed from `--allow-cidr`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Cidr {
    network: IpAddr,
    prefix_len: u8,
}

/// Why an `--allow-cidr` entry does not parse.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CidrError {
    /// The entry has no `/prefix`.
    MissingPrefix(String),
    /// The part before the `/` is not an IP address.
    Address(String, std::net::AddrParseError),
    /// The part after the `/` is not a number.
    Prefix(String, std::num::ParseIntError),
    /// The prefix is longer than the address it applies to.
    PrefixTooLong {
        /// The address as written.
        addr: String,
        /// The prefix length given.
        prefix_len: u8,
        /// The longest prefix the address family allows.
        max: u8,
    },
}

impl fmt::Display for CidrError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MissingPrefix(entry) => write!(f, "missing /prefix in {entry:?}"),
            Self::Address(addr, e) => write!(f, "invalid address {addr:?}: {e}"),
            Self::Prefix(prefix, e) => write!(f, "invalid prefix {prefix:?}: {e}"),
            Self::PrefixTooLong {
                addr,
                prefix_len,
                max,
            } => write!(f, "prefix length {prefix_len} exceeds max {max} for {addr}"),
        }
    }
}

impl std::error::Error for CidrError {}

impl Cidr {
    /// Parse `addr/prefix`. Both v4 and v6 are supported.
    ///
    /// # Errors
    /// Returns an error when the entry is not `addr/prefix` with a prefix no
    /// longer than the address.
    pub fn parse(s: &str) -> Result<Self, CidrError> {
        let (addr, prefix) = s
            .split_once('/')
            .ok_or_else(|| CidrError::MissingPrefix(s.to_owned()))?;
        let network: IpAddr = addr
            .parse()
            .map_err(|e| CidrError::Address(addr.to_owned(), e))?;
        let prefix_len: u8 = prefix
            .parse()
            .map_err(|e| CidrError::Prefix(prefix.to_owned(), e))?;
        let max = if network.is_ipv4() { 32 } else { 128 };
        if prefix_len > max {
            return Err(CidrError::PrefixTooLong {
                addr: addr.to_owned(),
                prefix_len,
                max,
            });
        }
        Ok(Self {
            network,
            prefix_len,
        })
    }

    /// Returns true if `ip` lies inside this network.
    #[must_use]
    pub fn contains(&self, ip: IpAddr) -> bool {
        // A /0 shifts by the full width, which `checked_shl` turns into an
        // empty mask: every address of the family matches.
        let prefix_len = u32::from(self.prefix_len);
        match (self.network, ip) {
            (IpAddr::V4(net), IpAddr::V4(ip)) => {
                let mask = u32::MAX.checked_shl(32 - prefix_len).unwrap_or(0);
                (u32::from(net) & mask) == (u32::from(ip) & mask)
            }
            (IpAddr::V6(net), IpAddr::V6(ip)) => {
                let mask = u128::MAX.checked_shl(128 - prefix_len).unwrap_or(0);
                (u128::from(net) & mask) == (u128::from(ip) & mask)
            }
            _ => false,
        }
    }
}

/// Non-routable peer networks expanded by `--allow-cidr=private`:
/// RFC 1918 private, RFC 6598 CGNAT, RFC 3927 IPv4 link-local,
/// RFC 4193 IPv6 ULA, and RFC 4291 IPv6 link-local.
const PRIVATE_CIDRS: [Cidr; 7] = [
    Cidr {
        network: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 0)),
        prefix_len: 8,
    },
    Cidr {
        network: IpAddr::V4(Ipv4Addr::new(172, 16, 0, 0)),
        prefix_len: 12,
    },
    Cidr {
        network: IpAddr::V4(Ipv4Addr::new(192, 168, 0, 0)),
        prefix_len: 16,
    },
    Cidr {
        network: IpAddr::V4(Ipv4Addr::new(100, 64, 0, 0)),
        prefix_len: 10,
    },
    Cidr {
        network: IpAddr::V4(Ipv4Addr::new(169, 254, 0, 0)),
        prefix_len: 16,
    },
    Cidr {
        network: IpAddr::V6(Ipv6Addr::new(0xfc00, 0, 0, 0, 0, 0, 0, 0)),
        prefix_len: 7,
    },
    Cidr {
        network: IpAddr::V6(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 0)),
        prefix_len: 10,
    },
];

/// Parse a comma-separated list of CIDRs (and the `private` shorthand).
/// Whitespace is trimmed; empty entries are skipped.
///
/// # Errors
/// Returns the first entry's parse error.
pub(super) fn parse_cidr_list(s: &str) -> Result<Vec<Cidr>, CidrError> {
    let mut out = Vec::new();
    for entry in s.split(',').map(str::trim).filter(|p| !p.is_empty()) {
        if entry.eq_ignore_ascii_case("private") {
            out.extend_from_slice(&PRIVATE_CIDRS);
        } else {
            out.push(Cidr::parse(entry)?);
        }
    }
    Ok(out)
}

/// Shortest token accepted from `--token-file`. A short secret in front of a
/// public tunnel is brute-forceable; the deploy scripts generate 64 hex
/// characters.
const MIN_TOKEN_LEN: usize = 16;

/// Why a `--token-file` token cannot be used.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TokenError {
    /// Shorter than `MIN_TOKEN_LEN` bytes.
    TooShort(usize),
    /// Nothing but base64 padding.
    AllPadding,
    /// A byte an `Authorization` header cannot carry.
    Unsendable {
        /// The offending byte.
        byte: u8,
        /// Its position in the token.
        index: usize,
    },
}

impl fmt::Display for TokenError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::TooShort(len) => {
                write!(f, "token is {len} bytes; at least {MIN_TOKEN_LEN} required")
            }
            Self::AllPadding => f.write_str("token is entirely base64 padding"),
            // Naming the offending character is what makes this actionable,
            // and it is by definition not part of a usable token.
            Self::Unsendable { byte, index } => write!(
                f,
                "token contains '{}' at position {index}: not sendable in an \
                 Authorization header (allowed: A-Z a-z 0-9 - . _ ~ + / and trailing =)",
                char::from(byte).escape_debug()
            ),
        }
    }
}

impl std::error::Error for TokenError {}

/// SHA-256 of the bearer token the server requires.
///
/// The plaintext token is hashed at construction and never stored, so it
/// cannot surface in a log line, a `Debug` dump, or a core file. `Debug`
/// redacts the digest as well: it is preimage-resistant, but there is no
/// reason to print it either.
#[derive(Clone, Copy)]
pub struct TokenDigest([u8; 32]);

impl TokenDigest {
    /// Hash a token read from `--token-file`.
    ///
    /// The token has already had surrounding whitespace stripped by
    /// [`crate::interpret::read_token_file`], which takes the first non-empty
    /// line and trims it — a trailing newline in the file is not part of the
    /// secret.
    ///
    /// # Errors
    /// Returns an error if the token is shorter than `MIN_TOKEN_LEN` bytes,
    /// or if it contains a character that cannot be sent in an `Authorization`
    /// header (RFC 6750 `token68`).
    pub fn new(token: &str) -> Result<Self, TokenError> {
        if token.len() < MIN_TOKEN_LEN {
            return Err(TokenError::TooShort(token.len()));
        }
        // Trailing `=` is base64 padding, valid only at the end of a token68.
        let body = token.trim_end_matches('=');
        if body.is_empty() {
            return Err(TokenError::AllPadding);
        }
        // Every other byte must be RFC 6750 §2.1 `token68` — the grammar an
        // `Authorization: Bearer` value is actually allowed to carry. It is
        // not a policy choice about what makes a good secret: a token outside
        // this set cannot be *sent*, so a server configured with one would
        // reject every request forever. Checking at startup turns that into a
        // boot failure naming the character, instead of a mystery 401. Every
        // generator in the deploy scripts produces hex, well inside this set;
        // base64 and URL-safe-base64 tokens fit too.
        if let Some((index, byte)) = body.bytes().enumerate().find(|&(_, byte)| {
            !(byte.is_ascii_alphanumeric()
                || matches!(byte, b'-' | b'.' | b'_' | b'~' | b'+' | b'/'))
        }) {
            return Err(TokenError::Unsendable { byte, index });
        }
        Ok(Self(Sha256::digest(token.as_bytes()).into()))
    }

    /// Whether `presented` is the token this digest was built from.
    ///
    /// Both sides are hashed and the digests compared without an early exit,
    /// so neither the expected token's length nor a shared prefix is
    /// observable in the response time.
    fn matches(&self, presented: &[u8]) -> bool {
        let presented: [u8; 32] = Sha256::digest(presented).into();
        let mut diff = 0u8;
        for (expected, actual) in self.0.iter().zip(presented.iter()) {
            diff |= expected ^ actual;
        }
        diff == 0
    }
}

impl fmt::Debug for TokenDigest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("TokenDigest(<redacted>)")
    }
}

/// What the request offered in its `Authorization` header.
///
/// The three cases are kept apart because they fail for different reasons and
/// an operator reading a 401 needs to know which: nothing was sent, something
/// was sent that is not a bearer credential, or a bearer credential was sent
/// and did not match.
#[derive(Debug, PartialEq, Eq)]
enum Presented<'a> {
    /// No `Authorization` header.
    None,
    /// An `Authorization` header that is not a usable bearer credential.
    Malformed,
    /// A bearer credential, verbatim.
    Bearer(&'a [u8]),
}

/// The credential from an `Authorization: Bearer <token>` header.
///
/// The scheme is matched case-insensitively (RFC 9110 §11.1); the credential
/// itself is returned verbatim and compared byte-exactly. Exactly one space
/// may separate the two, as the grammar requires.
fn bearer_credential(headers: &HeaderMap) -> Presented<'_> {
    const SCHEME: &[u8] = b"Bearer";

    let Some(value) = headers.get(header::AUTHORIZATION) else {
        return Presented::None;
    };
    let value = value.as_bytes();
    let credential = value
        .split_at_checked(SCHEME.len())
        .filter(|(scheme, _)| scheme.eq_ignore_ascii_case(SCHEME))
        .and_then(|(_, rest)| rest.strip_prefix(b" "))
        .filter(|credential| !credential.is_empty());
    match credential {
        Some(credential) => Presented::Bearer(credential),
        None => Presented::Malformed,
    }
}

/// A rejected credential's [`Fingerprint`]: the first four bytes of its
/// SHA-256. See [`Fingerprint`] for why a 401 logs one.
fn fingerprint(credential: &[u8]) -> Fingerprint {
    let digest: [u8; 32] = Sha256::digest(credential).into();
    let mut fp = [0u8; 4];
    fp.copy_from_slice(&digest[..4]);
    Fingerprint(fp)
}

fn forbidden(message: &'static str, auth: Auth) -> Response {
    tag(
        ApiError::new(StatusCode::FORBIDDEN, "forbidden", message).response(),
        auth,
    )
}

/// Record the access decision on the response for the access log to report.
fn tag(mut response: Response, auth: Auth) -> Response {
    response.extensions_mut().insert(auth);
    response
}

/// 401 for a missing *or* invalid token. The two are deliberately
/// indistinguishable, so the endpoint cannot be used as an oracle for whether
/// a guessed token exists.
/// The one route reachable without a bearer token, so that a kubelet, load
/// balancer or tunnel health check can probe readiness without holding a
/// credential. It still passes the peer gate, and its answer is the same
/// with or without a token.
pub(super) const HEALTH_ROUTE: &str = "/healthz";

fn unauthorized() -> Response {
    let mut response = ApiError::new(
        StatusCode::UNAUTHORIZED,
        "unauthorized",
        "missing or invalid bearer token",
    )
    .response();
    response
        .headers_mut()
        .insert(header::WWW_AUTHENTICATE, HeaderValue::from_static("Bearer"));
    response
}

/// Per-request access-control middleware: peer-IP ACL, then bearer token.
/// Installed via [`axum::middleware::from_fn_with_state`] in
/// [`super::build_app`], outside the body limit, so a rejected request never
/// gets to upload bytes.
pub(super) async fn acl(
    State(state): State<Arc<AppState>>,
    req: Request<Body>,
    next: Next,
) -> Response {
    let peer = req
        .extensions()
        .get::<ConnectInfo<std::net::SocketAddr>>()
        // An IPv4-mapped IPv6 address (`::ffff:127.0.0.1`) is canonicalized
        // to its IPv4 form, so loopback and CIDR checks behave the same
        // whatever the listening socket's address family.
        .map(|c| c.0.ip().to_canonical());

    // ConnectInfo is inserted per request by the accept loop in `serve`.
    // Tests inject it manually. If it's missing here in production
    // that's a wiring bug — fail closed rather than allow.
    let Some(ip) = peer else {
        return forbidden("peer address unavailable", Auth::NoPeerInfo);
    };

    // Gate 1: peer IP. Loopback passes; anything else needs an --allow-cidr
    // match.
    if !ip.is_loopback() && !state.config.allow_cidrs.iter().any(|c| c.contains(ip)) {
        return forbidden("peer address not in any allow-cidr", Auth::PeerDenied);
    }

    // Gate 2: bearer token. Loopback is not exempt — see the module docs.
    // The match is on the exact path, so nothing beside the probe is opened.
    let auth_exempt = req.uri().path() == HEALTH_ROUTE;
    let auth = match state.config.auth_digest {
        None => Auth::Open,
        Some(digest) => match bearer_credential(req.headers()) {
            Presented::Bearer(credential) if digest.matches(credential) => Auth::Token,
            // A stale or mangled credential must not take monitoring down.
            _ if auth_exempt => Auth::Anonymous,
            // The response is identical in all three cases — only the log
            // distinguishes them, so the endpoint stays useless as an oracle.
            Presented::None => return tag(unauthorized(), Auth::NoCredential),
            Presented::Malformed => return tag(unauthorized(), Auth::MalformedCredential),
            Presented::Bearer(credential) => {
                return tag(
                    unauthorized(),
                    Auth::BadToken {
                        len: credential.len(),
                        fp: fingerprint(credential),
                    },
                );
            }
        },
    };
    tag(next.run(req).await, auth)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn parses_v4_cidr() {
        let c = Cidr::parse("10.0.0.0/8").unwrap();
        assert!(c.contains(ip("10.0.0.1")));
        assert!(c.contains(ip("10.255.255.255")));
        assert!(!c.contains(ip("11.0.0.1")));
        assert!(!c.contains(ip("127.0.0.1")));
    }

    #[test]
    fn parses_v4_host() {
        let c = Cidr::parse("192.168.1.5/32").unwrap();
        assert!(c.contains(ip("192.168.1.5")));
        assert!(!c.contains(ip("192.168.1.6")));
    }

    #[test]
    fn parses_zero_prefix() {
        let c = Cidr::parse("0.0.0.0/0").unwrap();
        assert!(c.contains(ip("1.2.3.4")));
        assert!(c.contains(ip("255.255.255.255")));
    }

    #[test]
    fn rejects_bad_prefix() {
        assert!(Cidr::parse("10.0.0.0/33").is_err());
        assert!(Cidr::parse("10.0.0.0").is_err());
        assert!(Cidr::parse("nope/8").is_err());
        assert!(Cidr::parse("::1/129").is_err());
    }

    #[test]
    fn parses_v6() {
        let c = Cidr::parse("fd00::/8").unwrap();
        assert!(c.contains(ip("fd00::1")));
        assert!(c.contains(ip("fdff::ffff")));
        assert!(!c.contains(ip("fe00::1")));
    }

    #[test]
    fn cross_family_does_not_match() {
        let v4 = Cidr::parse("10.0.0.0/8").unwrap();
        assert!(!v4.contains(ip("::1")));
        let v6 = Cidr::parse("fd00::/8").unwrap();
        assert!(!v6.contains(ip("10.0.0.1")));
    }

    #[test]
    fn parses_list() {
        let list = parse_cidr_list("10.0.0.0/8, 192.168.0.0/16").unwrap();
        assert_eq!(list.len(), 2);
        assert!(list[0].contains(ip("10.1.2.3")));
        assert!(list[1].contains(ip("192.168.5.5")));
    }

    #[test]
    fn parses_empty_list() {
        let list = parse_cidr_list("").unwrap();
        assert!(list.is_empty());
        let list = parse_cidr_list("  ").unwrap();
        assert!(list.is_empty());
    }

    #[test]
    fn list_propagates_error() {
        assert!(parse_cidr_list("10.0.0.0/8,bogus").is_err());
    }

    #[test]
    fn private_shorthand_expands_non_routable_ranges_only() {
        let list = parse_cidr_list("private").unwrap();
        let allowed = |addr: &str| list.iter().any(|c| c.contains(ip(addr)));
        for addr in [
            "10.1.2.3",
            "172.17.0.1",
            "192.168.1.5",
            "100.64.0.1",
            "169.254.169.126",
            "fd00::1",
            "fe80::1",
        ] {
            assert!(allowed(addr), "{addr} should match `private`");
        }
        for addr in ["1.1.1.1", "8.8.8.8", "35.191.0.1", "2001:db8::1"] {
            assert!(!allowed(addr), "{addr} must not match `private`");
        }
        // Composes with explicit CIDRs (e.g. GCP load balancer probe ranges).
        let combined = parse_cidr_list("PRIVATE, 35.191.0.0/16").unwrap();
        assert!(combined.iter().any(|c| c.contains(ip("10.0.0.1"))));
        assert!(combined.iter().any(|c| c.contains(ip("35.191.0.1"))));
    }

    fn auth_header(value: &str) -> HeaderMap {
        let mut headers = HeaderMap::new();
        headers.insert(header::AUTHORIZATION, value.parse().unwrap());
        headers
    }

    const TOKEN: &str = "0123456789abcdef0123";

    #[test]
    fn token_digest_matches_only_the_exact_token() {
        let digest = TokenDigest::new(TOKEN).unwrap();
        assert!(digest.matches(TOKEN.as_bytes()));
        assert!(!digest.matches(b"0123456789abcdef012"), "prefix");
        assert!(!digest.matches(b"0123456789abcdef01234"), "extension");
        assert!(!digest.matches(b"0123456789ABCDEF0123"), "case differs");
        assert!(!digest.matches(b""));
    }

    #[test]
    fn token_digest_rejects_short_tokens() {
        assert!(TokenDigest::new("").is_err());
        assert!(TokenDigest::new(&"a".repeat(MIN_TOKEN_LEN - 1)).is_err());
        assert!(TokenDigest::new(&"a".repeat(MIN_TOKEN_LEN)).is_ok());
    }

    /// The length floor and the charset gate are both startup checks: a token
    /// that cannot be sent in a header would otherwise reject every request
    /// for the life of the process.
    #[test]
    fn token_digest_rejects_unusable_tokens() {
        assert!(TokenDigest::new("x-short-tokens").is_err(), "14 bytes");
        assert!(
            TokenDigest::new("has a space in it and is long enough").is_err(),
            "space",
        );
        assert!(
            TokenDigest::new("Bearer 0123456789abcdef").is_err(),
            "scheme pasted into the file",
        );
        assert!(TokenDigest::new("\"0123456789abcdef\"").is_err(), "quoted");
        assert!(TokenDigest::new("0123456789abcdéf0").is_err(), "non-ascii");
    }

    /// Every shape a generator realistically produces has to pass: hex from
    /// the deploy scripts, base64 with padding, and URL-safe base64.
    #[test]
    fn token_digest_accepts_generated_tokens() {
        assert!(TokenDigest::new(TOKEN).is_ok(), "64 hex");
        assert!(
            TokenDigest::new("dG9rZW4tdmFsdWUtaGVyZQ==").is_ok(),
            "base64"
        );
        assert!(
            TokenDigest::new("dG9rZW4td-mFsdWUtaG_yZQ").is_ok(),
            "url-safe base64",
        );
        assert!(TokenDigest::new("0123456789abcdef").is_ok(), "at the floor");
    }

    /// The token must not be recoverable from a log line or a crash dump.
    #[test]
    fn token_digest_debug_redacts() {
        let rendered = format!("{:?}", TokenDigest::new(TOKEN).unwrap());
        assert_eq!(rendered, "TokenDigest(<redacted>)");
        assert!(!rendered.contains(TOKEN));
    }

    #[test]
    fn parses_bearer_credential() {
        assert_eq!(
            bearer_credential(&auth_header("Bearer abc123")),
            Presented::Bearer(b"abc123")
        );
        // RFC 9110 §11.1: the scheme is case-insensitive.
        assert_eq!(
            bearer_credential(&auth_header("bEaReR abc123")),
            Presented::Bearer(b"abc123")
        );
    }

    /// An absent header and an unusable one are different failures, and the
    /// access log reports them differently.
    #[test]
    fn rejects_malformed_authorization() {
        assert_eq!(bearer_credential(&HeaderMap::new()), Presented::None);
        for header in [
            "Bearer",
            "Bearer ",
            "Basic abc123",
            "Bearerabc123",
            "abc123",
        ] {
            assert_eq!(
                bearer_credential(&auth_header(header)),
                Presented::Malformed,
                "{header:?}"
            );
        }
        // A second space belongs to the credential, not the separator, and so
        // will not match any token the deploy scripts generate.
        assert_eq!(
            bearer_credential(&auth_header("Bearer  abc123")),
            Presented::Bearer(b" abc123")
        );
    }

    /// The logged fingerprint is the first four bytes of the credential's
    /// SHA-256 — the same prefix `shasum -a 256` prints, so an operator can
    /// compare a 401 against the token file they hold.
    #[test]
    fn fingerprint_is_the_sha256_prefix() {
        let rendered = fingerprint(b"x-short-tokens").to_string();
        let expected: String = crate::digest::hex(&Sha256::digest(b"x-short-tokens"))
            .chars()
            .take(8)
            .collect();
        assert_eq!(rendered, expected);
        assert_eq!(rendered.len(), 8);
    }

    /// The peer address `acl` checks is canonicalized, so an IPv4-mapped
    /// loopback peer counts as loopback.
    #[test]
    fn canonical_ipv4_mapped() {
        let mapped = ip("::ffff:127.0.0.1");
        assert!(mapped.to_canonical().is_loopback());
        assert!(ip("::1").to_canonical().is_loopback());
        assert!(ip("127.0.0.1").to_canonical().is_loopback());
    }
}
