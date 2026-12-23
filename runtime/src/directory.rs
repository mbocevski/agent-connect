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

use crate::config::{self, url_endpoint};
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

/// The most of a search's answer that is read.
pub const MAX_SEARCH_BYTES: usize = 640 << 10;

/// A query string's value as `urllib.parse.urlencode` writes it
/// (`quote_plus`): letters, digits and `_.-~` as they are, a space as `+`,
/// every other byte of the UTF-8 as `%XX`.
#[must_use]
pub fn form_urlencode(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for b in value.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'_' | b'.' | b'-' | b'~' => {
                out.push(char::from(b));
            }
            b' ' => out.push('+'),
            _ => {
                const HEX: &[u8; 16] = b"0123456789ABCDEF";
                out.push('%');
                out.push(char::from(HEX[usize::from(b >> 4)]));
                out.push(char::from(HEX[usize::from(b & 15)]));
            }
        }
    }
    out
}

/// `GET /search`, with `q` and `skill` when they are given and not empty.
#[must_use]
pub fn search_request(url: &str, q: Option<&str>, skill: Option<&str>) -> HttpRequest {
    let params: Vec<String> = [("q", q), ("skill", skill)]
        .into_iter()
        .filter_map(|(k, v)| {
            v.filter(|v| !v.is_empty())
                .map(|v| format!("{k}={}", form_urlencode(v)))
        })
        .collect();
    let path = if params.is_empty() {
        "/search".to_owned()
    } else {
        format!("/search?{}", params.join("&"))
    };
    request(url, "GET", &path, None)
}

/// A search's answer: the directory's JSON object, as it gave it.
///
/// # Errors
///
/// A refusal for any status but 200, and `unreadable` for a body that
/// isn't `application/json`, isn't a JSON object, or can't be read.
pub fn search_answer(response: &HttpResponse) -> Result<Map<String, Value>, DirectoryError> {
    readable(response, MAX_SEARCH_BYTES)?;
    if response.status != 200 {
        return Err(refusal(response.status, &response.body));
    }
    if media_type(response) != JSON_TYPE {
        return Err(DirectoryError::new(
            "unreadable",
            response.status,
            "not application/json",
        ));
    }
    json_object(&response.body)
        .ok_or_else(|| DirectoryError::new("unreadable", response.status, "not a JSON object"))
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
    /// plain as the Python config does ([`config::directory_url`]).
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
            url: checked_url(url)?,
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

    /// Search the directory (`GET /search`; [`search_request`],
    /// [`search_answer`]).
    ///
    /// # Errors
    ///
    /// [`DirectoryError`]: as [`search_answer`], and as
    /// [`DirectoryClient::publish`] with no answer.
    pub async fn search(
        &self,
        q: Option<&str>,
        skill: Option<&str>,
    ) -> Result<Map<String, Value>, DirectoryError> {
        let answer = self
            .send(search_request(&self.url, q, skill), MAX_SEARCH_BYTES)
            .await?;
        search_answer(&answer)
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
        let (scheme, host, port) = url_endpoint(&self.url).ok_or_else(unreachable)?;
        let host = host.as_str();
        let address = if scheme == "http" {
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
            let Some(&first) = found.iter().find(|ip| config::loopback_ip(**ip)) else {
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
                TransportError::NoRoots => DirectoryError::new("unreachable", 0, &e.to_string()),
                _ => unreachable(),
            })
    }
}

/// `url` as the Python config takes a directory's base URL
/// ([`config::directory_url`], the runtime's one parser of it), made
/// `scheme://host[:port]`. A host in brackets must be an IP address: the
/// config also takes an `IPvFuture` there, which nothing can dial.
///
/// # Errors
///
/// `bad_directory_url`, naming no part of the URL (the config's message
/// may quote it).
fn checked_url(url: &str) -> Result<String, DirectoryError> {
    let refused =
        || DirectoryError::new("bad_directory_url", 0, "a directory URL the config refuses");
    let plain = config::directory_url(url, "the directory").map_err(|_| refused())?;
    // A port that isn't a number leaves no endpoint: as in Python, the URL
    // is taken and its requests are unreachable.
    let ipvfuture = url_endpoint(&plain)
        .is_some_and(|(_, host, _)| plain.contains('[') && config::ip_literal(&host).is_none());
    if ipvfuture {
        return Err(refused());
    }
    Ok(plain)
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
    use std::collections::HashMap;
    use std::sync::Arc;

    use super::DirectoryClient;
    use crate::platform::{FakeClock, ManualTimer, MemoryPinnedTransport, TransportError};

    type Client = DirectoryClient<MemoryPinnedTransport, ManualTimer>;

    /// A client of `url` over a transport whose every request fails.
    fn client(url: &str) -> Result<Client, super::DirectoryError> {
        let clock = Arc::new(FakeClock::new(std::time::Duration::ZERO));
        let net = Arc::new(MemoryPinnedTransport::new(HashMap::default(), |_, _| {
            Err(TransportError::Request("refused".into()))
        }));
        let timer = Arc::new(ManualTimer::new(Arc::clone(&clock)));
        DirectoryClient::new(url, net, timer, clock)
    }

    /// Python's `urlsplit` takes an `IPvFuture` in brackets, and so does the
    /// config; nothing can dial one, so the client refuses it, the one place
    /// it is stricter. A zone, loopback's too, is the config's to refuse.
    #[test]
    fn an_ipvfuture_host_is_refused_by_the_client() {
        assert!(crate::config::directory_url("https://[v1.fe]", "d").is_ok());
        assert_eq!(
            client("https://[v1.fe]").unwrap_err().code,
            "bad_directory_url"
        );
        assert!(crate::config::directory_url("http://[::1%25lo]:8471", "d").is_err());
    }

    /// A taken URL is dialled; a failed request is `unreachable`.
    #[tokio::test]
    async fn a_failed_request_is_unreachable() {
        let e = client("http://127.0.0.1:8471")
            .unwrap()
            .publish(b"{}")
            .await
            .unwrap_err();
        assert_eq!(e.code, "unreachable");
    }

    /// A refusal names no part of the URL: the config's message may quote it.
    #[test]
    fn a_refusal_doesnt_echo_the_url() {
        let e = client("ftp://secret-host.example").unwrap_err();
        assert_eq!(e.code, "bad_directory_url");
        assert!(!e.to_string().contains("secret-host"));
    }
}
