//! Errors of the runtime's operations, and how each maps to an API answer
//! (the Python runtime's `agentconnect.runtime.errors`). The local API and
//! the embedded SDK both turn a failed operation into the same
//! `(status, code, message)`, so a caller sees the same error whichever host
//! it uses.
//!
//! `error_reply` comes when the runtime's own errors (the Python
//! `DaemonError`) have a Rust home; [`status_for`] is its table.

use std::fmt;

/// The HTTP status of each operation error code (`ERROR_STATUS`); any
/// other code is 409.
const ERROR_STATUS: [(&str, u16); 16] = [
    ("bad_request", 400),
    ("wrong_relay", 400),
    ("forbidden", 403),
    ("not_permitted", 403),
    ("not_found", 404),
    ("unknown_recipient", 404),
    ("group_full", 409),
    ("removal_pending", 409),
    ("expired", 409),
    ("stale_epoch", 409),
    ("invite_not_open", 409),
    ("not_moderated", 409),
    ("human_decides", 409),
    ("too_large", 413),
    ("rate_limited", 429),
    ("relay", 502),
];

/// The HTTP status an operation error with `code` answers with: its entry
/// in the Python runtime's `ERROR_STATUS`, else 409.
#[must_use]
pub fn status_for(code: &str) -> u16 {
    ERROR_STATUS
        .iter()
        .find(|(c, _)| *c == code)
        .map_or(409, |(_, status)| *status)
}

/// A refused request: an HTTP `status`, a short `code`, and a message for a
/// person (the Python runtime's `ApiError`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApiError {
    /// The HTTP status.
    pub status: u16,
    /// The short code.
    pub code: String,
    /// What went wrong, for a person.
    pub message: String,
}

impl ApiError {
    /// An error with `status`, `code` and `message`.
    #[must_use]
    pub fn new(status: u16, code: &str, message: impl Into<String>) -> Self {
        Self {
            status,
            code: code.to_owned(),
            message: message.into(),
        }
    }
}

impl fmt::Display for ApiError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for ApiError {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_api_error_shows_its_message() {
        let e = ApiError::new(409, "listing_exists", "withdraw it first");
        assert_eq!(e.to_string(), "withdraw it first");
        assert_eq!((e.status, e.code.as_str()), (409, "listing_exists"));
        let source: &dyn std::error::Error = &e;
        assert!(source.source().is_none());
    }

    #[test]
    fn an_unknown_code_is_409() {
        assert_eq!(status_for("no_such_code"), 409);
        assert_eq!(status_for(""), 409);
    }
}
