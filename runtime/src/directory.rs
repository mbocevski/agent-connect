//! Requests to a pinned directory (SPEC §13.2, `docs/discovery.md`), ported
//! from the Python runtime's `agentconnect.directory_client`: the requests
//! that publish a listing, withdraw one and fetch one, and what each answer
//! means.
//!
//! Every answer is data from a party this runtime doesn't trust: the caller
//! verifies listings through the core and treats the directory's own fields
//! (such as [`owner_state`]) as information only. Only the codes in
//! [`DIRECTORY_CODES`] reach events, logs and the terminal, and a
//! directory's `detail` only through [`clean_detail`].
//!
//! [`DirectoryClient`] sends them to one configured directory's `url`, never
//! to a URL a listing names. An `https` directory's host is resolved once
//! and only a public address it resolved to is dialled
//! ([`crate::ownerfile::public_addresses`], [`PinnedTransport`]); a loopback
//! `http://` directory (tests; the config allows no other) is dialled at
//! what it resolves to. No redirect is followed, no compressed body asked
//! for, and every answer is capped while it is read.

use std::fmt;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use agentconnect_core::clock::Clock;
use agentconnect_core::listing::{MAX_LISTING_BYTES, is_listing_name};
use serde_json::{Map, Value};
use unicode_properties::{GeneralCategoryGroup, UnicodeGeneralCategory};

use crate::limits::{MAX_PAYLOAD_DEPTH, loads};
use crate::ownerfile::{JSON_TYPE, REQUEST_HEADERS, head_problem, media_type, public_addresses};
use crate::platform::{HttpRequest, HttpResponse, PinnedTransport, Timer, TransportError};

/// The whole of one request, resolution included.
pub const REQUEST_TIMEOUT: Duration = Duration::from_secs(10);

/// The largest publish or withdraw answer, or error body, read.
pub const MAX_ANSWER_BYTES: usize = 64 << 10;
/// The longest `detail` kept, in characters.
pub const MAX_DETAIL_CHARS: usize = 200;

/// The codes a directory answers with (`directory/README.md`). Any other
/// code, or anything that isn't a short code, becomes `directory`.
pub const DIRECTORY_CODES: [&str; 22] = [
    "bad_door",
    "bad_listing",
    "bad_request",
    "bad_signature",
    "bad_token",
    "conflict",
    "internal",
    "name_held",
    "not_found",
    "not_vouched",
    "owner_revoked",
    "rate_limited",
    "stale_seq",
    "stale_ts",
    "token_revoked",
    "too_large",
    "unavailable",
    "unknown_key",
    "withdrawn",
    "wrong_directory",
    "wrong_identity",
    "wrong_relay",
];

/// The owner states of SPEC §13.2.4; any other value a directory reports
/// is `unknown`.
pub const OWNER_STATES: [&str; 7] = [
    "verified",
    "unclaimed",
    "stale",
    "failed",
    "revoked",
    "checking",
    "unchecked",
];

/// Answers that say "not now" rather than "no", and ours for no usable
/// answer.
pub const TRANSIENT_CODES: [&str; 7] = [
    "conflict",
    "rate_limited",
    "unreachable",
    "timeout",
    "blocked",
    "unreadable",
    "redirect",
];

/// A refused or failed directory request: the directory's `code` (one of
/// [`DIRECTORY_CODES`], else `directory`) or ours (`unreachable`,
/// `timeout`, `blocked`, `redirect`, `unreadable`, `bad_request`,
/// `not_found`, `listing_withdrawn`), its HTTP `status` (0 when there was
/// no answer), and its cleaned `detail` and `kind` when it gave them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DirectoryError {
    /// The code.
    pub code: String,
    /// The HTTP status, 0 for none.
    pub status: u16,
    /// What the directory said, cleaned, or ours; empty for nothing.
    pub detail: String,
    /// The directory's finer reason, a short code.
    pub kind: Option<String>,
}

impl DirectoryError {
    /// An error with no `kind`.
    #[must_use]
    pub fn new(code: &str, status: u16, detail: &str) -> Self {
        Self {
            code: code.to_owned(),
            status,
            detail: detail.to_owned(),
            kind: None,
        }
    }

    /// Whether the same request may succeed later: 5xx, 429, a conflict, no
    /// answer, or one that couldn't be read.
    #[must_use]
    pub fn transient(&self) -> bool {
        self.status == 0
            || self.status >= 500
            || self.status == 429
            || TRANSIENT_CODES.contains(&self.code.as_str())
    }

    /// A 2xx whose body couldn't be read: the directory may have taken the
    /// request, so the outcome is unknown, never a refusal.
    #[must_use]
    pub fn maybe_accepted(&self) -> bool {
        self.code == "unreadable" && (200..300).contains(&self.status)
    }
}

impl fmt::Display for DirectoryError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.detail.is_empty() {
            f.write_str(&self.code)
        } else {
            write!(f, "{}: {}", self.code, self.detail)
        }
    }
}

impl std::error::Error for DirectoryError {}

/// A directory's `detail` made safe to show: every control, format,
/// surrogate, private-use and unassigned character (Unicode's `C`
/// categories) replaced by `?`, at most [`MAX_DETAIL_CHARS`] characters.
///
/// The categories are Unicode 17.0's, which the core's tables follow; the
/// Python runtime's are its interpreter's (16.0 for Python 3.14), so a
/// character first assigned in 17.0 is kept here and replaced there.
#[must_use]
pub fn clean_detail(text: &str) -> String {
    text.chars()
        .map(|c| {
            if c.general_category_group() == GeneralCategoryGroup::Other {
                '?'
            } else {
                c
            }
        })
        .take(MAX_DETAIL_CHARS)
        .collect()
}

/// The owner state a publish answer reports (information only): a known
/// state, `unknown` for any other value, `None` when there is none (or it
/// is `null`).
#[must_use]
pub fn owner_state(answer: &Map<String, Value>) -> Option<&'static str> {
    match answer.get("owner_state")? {
        Value::Null => None,
        Value::String(s) => Some(OWNER_STATES.iter().find(|k| **k == s).unwrap_or(&"unknown")),
        _ => Some("unknown"),
    }
}

/// `POST /v0/listings` with the signed listing. Re-posting the same bytes
/// is idempotent.
#[must_use]
pub fn publish_request(url: &str, listing: &[u8]) -> HttpRequest {
    request(url, "POST", "/v0/listings", Some(listing))
}

/// `POST /v0/withdrawals` with the signed withdrawal.
#[must_use]
pub fn withdraw_request(url: &str, withdrawal: &[u8]) -> HttpRequest {
    request(url, "POST", "/v0/withdrawals", Some(withdrawal))
}

/// `GET /a/<name>.json`, the listing's exact signed bytes.
///
/// # Errors
///
/// `bad_request` when `name` isn't a listing name; nothing is sent.
pub fn fetch_listing_request(url: &str, name: &str) -> Result<HttpRequest, DirectoryError> {
    if !is_listing_name(name) {
        return Err(DirectoryError::new("bad_request", 0, "not a listing name"));
    }
    Ok(request(url, "GET", &format!("/a/{name}.json"), None))
}

/// What a publish or withdraw answer says: the directory's JSON object.
///
/// # Errors
///
/// [`DirectoryError`]: a refusal (any status but 200 and 201), or
/// `unreadable` for an answer that isn't a JSON object or can't be read.
pub fn write_answer(response: &HttpResponse) -> Result<Map<String, Value>, DirectoryError> {
    readable(response, MAX_ANSWER_BYTES)?;
    if !matches!(response.status, 200 | 201) {
        return Err(refusal(response.status, &response.body));
    }
    json_object(&response.body)
        .ok_or_else(|| DirectoryError::new("unreadable", response.status, "not a JSON object"))
}

/// The listing's exact signed bytes from a fetch's answer.
///
/// # Errors
///
/// `not_found` (404), `listing_withdrawn` (410), a refusal for any other
/// status but 200, and `unreadable` for a body that isn't
/// `application/json` or can't be read.
pub fn listing_answer(response: &HttpResponse) -> Result<&[u8], DirectoryError> {
    readable(response, MAX_LISTING_BYTES)?;
    match response.status {
        404 => return Err(DirectoryError::new("not_found", 404, "")),
        410 => return Err(DirectoryError::new("listing_withdrawn", 410, "")),
        200 => {}
        status => return Err(refusal(status, &response.body)),
    }
    if media_type(response) != JSON_TYPE {
        return Err(DirectoryError::new(
            "unreadable",
            response.status,
            "not application/json",
        ));
    }
    Ok(&response.body)
}

/// One configured directory, as the Python runtime's `DirectoryClient`
/// talks to it.
pub struct DirectoryClient<P, M> {
    url: String,
    net: Arc<P>,
    timer: Arc<M>,
    clock: Arc<dyn Clock>,
}

impl<P, M> fmt::Debug for DirectoryClient<P, M> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DirectoryClient")
            .field("url", &self.url)
            .finish_non_exhaustive()
    }
}

impl<P: PinnedTransport, M: Timer> DirectoryClient<P, M> {
    /// A client of the directory at `url`, its base URL, checked and made
    /// plain as the Python config does ([`directory_url`]).
    ///
    /// # Errors
    ///
    /// `bad_directory_url` for a URL the Python config refuses.
    pub fn new(
        url: &str,
        net: Arc<P>,
        timer: Arc<M>,
        clock: Arc<dyn Clock>,
    ) -> Result<Self, DirectoryError> {
        Ok(Self {
            url: directory_url(url)?,
            net,
            timer,
            clock,
        })
    }

    /// Publish a signed listing ([`publish_request`], [`write_answer`]).
    ///
    /// # Errors
    ///
    /// [`DirectoryError`]: as [`write_answer`], and `timeout`,
    /// `unreachable` or `blocked` with no answer.
    pub async fn publish(&self, listing: &[u8]) -> Result<Map<String, Value>, DirectoryError> {
        let answer = self
            .send(publish_request(&self.url, listing), MAX_ANSWER_BYTES)
            .await?;
        write_answer(&answer)
    }

    /// Withdraw a listing ([`withdraw_request`], [`write_answer`]).
    ///
    /// # Errors
    ///
    /// As [`DirectoryClient::publish`].
    pub async fn withdraw(&self, withdrawal: &[u8]) -> Result<Map<String, Value>, DirectoryError> {
        let answer = self
            .send(withdraw_request(&self.url, withdrawal), MAX_ANSWER_BYTES)
            .await?;
        write_answer(&answer)
    }

    /// The exact signed bytes of the listing `name`
    /// ([`fetch_listing_request`], [`listing_answer`]).
    ///
    /// # Errors
    ///
    /// [`DirectoryError`]: as those two, and as [`DirectoryClient::publish`].
    pub async fn fetch_listing(&self, name: &str) -> Result<Vec<u8>, DirectoryError> {
        let request = fetch_listing_request(&self.url, name)?;
        let answer = self.send(request, MAX_LISTING_BYTES).await?;
        listing_answer(&answer).map(<[u8]>::to_vec)
    }

    async fn send(&self, request: HttpRequest, cap: usize) -> Result<HttpResponse, DirectoryError> {
        let deadline = self.clock.now() + REQUEST_TIMEOUT;
        tokio::select! {
            answer = self.dial(request, cap) => answer,
            () = self.timer.sleep_until(deadline) => Err(DirectoryError::new("timeout", 0, "")),
        }
    }

    /// Where the request goes, then the request. A failure to resolve or
    /// connect is `unreachable` with no detail: the Python runtime gives the
    /// exception's class name there, which names nothing this one has.
    async fn dial(&self, request: HttpRequest, cap: usize) -> Result<HttpResponse, DirectoryError> {
        let unreachable = || DirectoryError::new("unreachable", 0, "");
        let (http, host, port) = split_url(&self.url).ok_or_else(unreachable)?;
        let address = if http {
            // A loopback directory (directory_url allows no other), dialled
            // at the first loopback address its name resolves to.
            let port = port.unwrap_or(80);
            let found = match host.parse::<IpAddr>() {
                Ok(ip) => vec![ip],
                Err(_) => self
                    .net
                    .resolve(host, port)
                    .await
                    .map_err(|_| unreachable())?,
            };
            let Some(&first) = found.iter().find(|ip| loopback_ip(**ip)) else {
                return Err(DirectoryError::new(
                    "blocked",
                    0,
                    "the directory host has no loopback address",
                ));
            };
            first
        } else {
            let port = port.unwrap_or(443);
            let public = public_addresses(self.net.as_ref(), host, port)
                .await
                .map_err(|_| unreachable())?;
            let Some(&first) = public.first() else {
                return Err(DirectoryError::new(
                    "blocked",
                    0,
                    "the directory host has no public address",
                ));
            };
            first
        };
        self.net
            .request_to(request, address, cap, REQUEST_TIMEOUT)
            .await
            .map_err(|e| match e {
                TransportError::TimedOut => DirectoryError::new("timeout", 0, ""),
                _ => unreachable(),
            })
    }
}

/// A directory's base URL checked as the Python config checks it
/// (`agentconnect.config._directory_url`) and made `scheme://host[:port]`:
///
/// - no control characters and no whitespace around it;
/// - `https`, or `http` for a loopback host only (`localhost` or a loopback
///   literal, an IPv4-mapped one judged as its IPv4 address);
/// - a host, and no userinfo, query, fragment or path (a final `/` is
///   dropped, so requests never start `//`);
/// - an `https` host that is never dialled (`localhost`, `*.localhost`, a
///   literal that isn't public) is refused, since its requests could only
///   fail as `blocked`.
///
/// The URL is split as Python's `urlsplit` splits it, brackets included: an
/// unbalanced `[` or `]`, or brackets around anything but an IPv6 address,
/// is refused. A port isn't checked here, as the config doesn't check it;
/// a request to a URL whose port isn't a number is `unreachable`.
///
/// # Errors
///
/// `bad_directory_url`, saying why, never echoing the URL.
pub fn directory_url(url: &str) -> Result<String, DirectoryError> {
    let bad = |why: &str| Err(DirectoryError::new("bad_directory_url", 0, why));
    let space = |c: char| c.is_whitespace() || ('\u{1c}'..='\u{1f}').contains(&c);
    if url.starts_with(space)
        || url.ends_with(space)
        || url.chars().any(|c| c < ' ' || c == '\u{7f}')
    {
        return bad("control characters or whitespace around it");
    }
    let Some((scheme, rest)) = url.split_once("://") else {
        return bad("not a URL");
    };
    let scheme = scheme.to_ascii_lowercase();
    let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let (netloc, tail) = rest.split_at(end);
    let (before_fragment, fragment) = tail.split_once('#').unwrap_or((tail, ""));
    let (path, query) = before_fragment
        .split_once('?')
        .unwrap_or((before_fragment, ""));
    let Some(host) = url_host(netloc) else {
        return bad("not a URL");
    };
    if host.is_empty() || netloc.contains('@') || !query.is_empty() || !fragment.is_empty() {
        return bad("not a plain base URL");
    }
    if !path.is_empty() && path != "/" {
        return bad("a path");
    }
    let host = host.to_ascii_lowercase();
    match scheme.as_str() {
        "https" if !never_dialled(&host) => Ok(format!("https://{netloc}")),
        "https" => bad("an https directory must be on a public address"),
        "http" if loopback_host(&host) => Ok(format!("http://{netloc}")),
        _ => bad("must be https:// (or http:// for a loopback directory)"),
    }
}

/// The host of a URL's `netloc` as `urlsplit` reads it (after any
/// userinfo; inside brackets, or up to the first `:`), or `None` where
/// `urlsplit` refuses the brackets.
fn url_host(netloc: &str) -> Option<&str> {
    if netloc.contains('[') != netloc.contains(']') {
        return None;
    }
    let hostinfo = netloc.rsplit_once('@').map_or(netloc, |(_, h)| h);
    match hostinfo.split_once('[') {
        Some((before, bracketed)) => {
            let (host, after) = bracketed.split_once(']')?;
            // An IPv6 address, its zone (if any) checked too. Python also
            // takes an IPvFuture (`[v1.x]`) here, which nothing can dial:
            // refused instead.
            let ok = before.is_empty()
                && (after.is_empty() || after.starts_with(':'))
                && literal(host).is_some_and(|(ip, _)| ip.is_ipv6());
            ok.then_some(host)
        }
        None => Some(hostinfo.split_once(':').map_or(hostinfo, |(h, _)| h)),
    }
}

/// An IP literal, as Python's `ipaddress` reads one: an IPv6 one may have a
/// zone, which is said apart.
fn literal(host: &str) -> Option<(IpAddr, bool)> {
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Some((ip, false));
    }
    let (ip, zone) = host.split_once('%')?;
    if zone.is_empty() || zone.contains(['%', '/']) {
        return None;
    }
    let ip = ip.parse::<std::net::Ipv6Addr>().ok()?;
    Some((IpAddr::V6(ip), true))
}

/// `localhost` or a loopback literal, an IPv4-mapped one judged as its IPv4
/// address (`agentconnect.config._is_loopback`).
fn loopback_host(host: &str) -> bool {
    host == "localhost" || literal(host).is_some_and(|(ip, _)| loopback_ip(ip))
}

fn loopback_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V6(v6) => v6
            .to_ipv4_mapped()
            .map_or(v6.is_loopback(), |v4| v4.is_loopback()),
        IpAddr::V4(v4) => v4.is_loopback(),
    }
}

/// A host an `https` directory's requests could never reach: `localhost`,
/// `*.localhost`, or a literal that isn't public (a zoned IPv6 literal
/// never is).
fn never_dialled(host: &str) -> bool {
    host == "localhost"
        || host.ends_with(".localhost")
        || literal(host)
            .is_some_and(|(ip, zoned)| zoned || !agentconnect_core::net::is_public_ip(ip))
}

/// A directory's base URL as [`directory_url`] leaves it
/// (`scheme://host[:port]`): whether it is plain `http`, its host (an IPv6
/// literal without its brackets) and its port. `None` for anything else.
fn split_url(url: &str) -> Option<(bool, &str, Option<u16>)> {
    let (http, rest) = match url.split_once("://")? {
        ("https", rest) => (false, rest),
        ("http", rest) => (true, rest),
        _ => return None,
    };
    let authority = rest.split(['/', '?', '#']).next()?;
    let (host, port) = match authority.strip_prefix('[') {
        Some(v6) => {
            let (host, tail) = v6.split_once(']')?;
            (host, tail.strip_prefix(':'))
        }
        None => match authority.rsplit_once(':') {
            Some((host, port)) => (host, Some(port)),
            None => (authority, None),
        },
    };
    let port = port.map(str::parse).transpose().ok()?;
    (!host.is_empty()).then_some((http, host, port))
}

fn request(url: &str, method: &str, path: &str, body: Option<&[u8]>) -> HttpRequest {
    let mut headers: Vec<(String, String)> = REQUEST_HEADERS
        .iter()
        .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
        .collect();
    if body.is_some() {
        headers.push(("content-type".into(), JSON_TYPE.into()));
    }
    HttpRequest {
        method: method.into(),
        url: format!("{url}{path}"),
        headers,
        body: body.unwrap_or_default().to_vec(),
    }
}

/// The checks every answer passes before its status is read: no redirect,
/// no content encoding and no body past `cap`, declared or counted. A
/// status or media type that [`head_problem`] would refuse is left to the
/// caller, which reads a refusal's body.
fn readable(response: &HttpResponse, cap: usize) -> Result<(), DirectoryError> {
    match head_problem(response, cap) {
        Some("redirect") => return Err(DirectoryError::new("redirect", response.status, "")),
        Some(problem @ ("encoding" | "too_large")) => {
            return Err(DirectoryError::new("unreadable", response.status, problem));
        }
        _ => {}
    }
    if response.body.len() > cap {
        return Err(DirectoryError::new(
            "unreadable",
            response.status,
            "too_large",
        ));
    }
    Ok(())
}

fn json_object(body: &[u8]) -> Option<Map<String, Value>> {
    match loads(body, MAX_PAYLOAD_DEPTH).ok()? {
        Value::Object(map) => Some(map),
        _ => None,
    }
}

/// Python's `re.match(r"^[a-z_]{1,32}$", s)`: `$` also matches before a
/// final newline, so one is let through.
fn short_code(s: &str) -> bool {
    let word = s.strip_suffix('\n').unwrap_or(s);
    (1..=32).contains(&word.len()) && word.bytes().all(|b| b.is_ascii_lowercase() || b == b'_')
}

/// The directory's `{"code", "detail", "kind"?}` as an error. A body
/// without a code is `unreadable` (retried); a code this runtime doesn't
/// know is `directory`.
fn refusal(status: u16, body: &[u8]) -> DirectoryError {
    let Some(data) = json_object(body) else {
        return DirectoryError::new("unreadable", status, "no error code");
    };
    let Some(Value::String(code)) = data.get("code") else {
        return DirectoryError::new("unreadable", status, "no error code");
    };
    let known = DIRECTORY_CODES.contains(&code.as_str());
    DirectoryError {
        code: if known {
            code.clone()
        } else {
            "directory".into()
        },
        status,
        detail: match data.get("detail") {
            Some(Value::String(detail)) => clean_detail(detail),
            _ => String::new(),
        },
        kind: match data.get("kind") {
            Some(Value::String(kind)) if short_code(kind) => Some(kind.clone()),
            _ => None,
        },
    }
}

#[cfg(test)]
mod tests {
    use super::{directory_url, split_url};

    /// Python's `urlsplit` takes an `IPvFuture` in brackets; nothing can dial
    /// one, so the runtime refuses it, the one place it is stricter.
    #[test]
    fn an_ipvfuture_host_is_refused() {
        assert_eq!(
            directory_url("https://[v1.fe]").unwrap_err().code,
            "bad_directory_url"
        );
    }

    #[test]
    fn a_directory_url_splits_into_scheme_host_and_port() {
        let ok = [
            (
                "https://directory.example.org",
                (false, "directory.example.org", None),
            ),
            (
                "https://directory.example.org:8443/base",
                (false, "directory.example.org", Some(8443)),
            ),
            ("http://127.0.0.1:8471", (true, "127.0.0.1", Some(8471))),
            ("http://[::1]:8471/", (true, "::1", Some(8471))),
            ("http://[::1]", (true, "::1", None)),
            ("http://localhost?x", (true, "localhost", None)),
        ];
        for (url, want) in ok {
            assert_eq!(split_url(url), Some(want), "{url}");
        }
        for url in [
            "ftp://x",
            "directory.example.org",
            "https://",
            "https://:443",
            "https://h:x",
            "https://h:70000",
            "http://[::1",
        ] {
            assert_eq!(split_url(url), None, "{url}");
        }
    }
}
