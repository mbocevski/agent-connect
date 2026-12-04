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
//! These are the rules alone, with no I/O: sending a request to the
//! directory's host (resolved once, to a public address) is the
//! transport's part.

use std::fmt;

use agentconnect_core::listing::{MAX_LISTING_BYTES, is_listing_name};
use serde_json::{Map, Value};
use unicode_properties::{GeneralCategoryGroup, UnicodeGeneralCategory};

use crate::limits::{MAX_PAYLOAD_DEPTH, loads};
use crate::ownerfile::{JSON_TYPE, REQUEST_HEADERS, head_problem, media_type};
use crate::platform::{HttpRequest, HttpResponse};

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
