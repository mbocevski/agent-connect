//! A route's parameters and body fields, read as the Python's handlers read
//! them (`_str`, `_int`, `_opt_str`, `_opt_bool`, `_query_int`, and the
//! handler's `p`).
//!
//! The Python hands a handler one dict of parameters: the query's pairs,
//! a repeated name keeping its last value, then the path's, which replace a
//! query parameter of the same name. Values are as the target has them,
//! never percent-decoded. [`Params`] reads them so.
//!
//! Each reader refuses a value of the wrong type with `400 bad_request` and
//! the Python's message. Two refusals are deliberate differences, where the
//! Python takes the value and fails later on it: an integer past an `i64`
//! (the Python's store can't bind it, a 500), in a query or a body.

use crate::errors::ApiError;
use crate::pyjson::Json;

/// A request's path and query parameters.
#[derive(Clone, Copy, Debug)]
pub struct Params<'a> {
    path: &'a [(String, String)],
    query: &'a [(String, String)],
}

impl<'a> Params<'a> {
    /// The parameters of a request: its path's and its query's.
    #[must_use]
    pub fn new(path: &'a [(String, String)], query: &'a [(String, String)]) -> Self {
        Self { path, query }
    }

    /// The parameter `name` (`p.get(name)`): the path's, else the query's
    /// last.
    #[must_use]
    pub fn get(&self, name: &str) -> Option<&'a str> {
        self.path
            .iter()
            .chain(self.query.iter().rev())
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.as_str())
    }

    /// The parameter `name` unless it is missing or empty
    /// (`p.get(name) or None`).
    #[must_use]
    pub fn non_empty(&self, name: &str) -> Option<&'a str> {
        self.get(name).filter(|v| !v.is_empty())
    }

    /// The path parameter `name`, which its route always has; empty if it
    /// doesn't.
    #[must_use]
    pub fn path(&self, name: &str) -> &'a str {
        self.path
            .iter()
            .find(|(k, _)| k == name)
            .map_or("", |(_, v)| v.as_str())
    }
}

fn bad(message: String) -> ApiError {
    ApiError::new(400, "bad_request", message)
}

/// The query parameter `name` as a non-negative integer (`_query_int`):
/// missing or empty is 0, anything but ASCII digits is refused, and so is
/// a number past an `i64`.
///
/// # Errors
///
/// `400 bad_request`, "`name` must be a non-negative integer".
pub fn query_int(params: &Params<'_>, name: &str) -> Result<i64, ApiError> {
    let raw = params.non_empty(name).unwrap_or("0");
    if raw.bytes().all(|b| b.is_ascii_digit())
        && let Ok(n) = raw.parse::<i64>()
    {
        return Ok(n);
    }
    Err(bad(format!("{name} must be a non-negative integer")))
}

/// The body's field `key` as a string, or `default` when it is missing
/// (`_str`). A `null` is not a string.
///
/// # Errors
///
/// `400 bad_request`, "`key` must be a string".
pub fn str_field(body: &Json, key: &str, default: Option<&str>) -> Result<String, ApiError> {
    match (body.get(key), default) {
        (Some(Json::String(s)), _) => Ok(s.clone()),
        (None, Some(d)) => Ok(d.to_owned()),
        _ => Err(bad(format!("{key} must be a string"))),
    }
}

/// The body's field `key` as an integer, or `default` when it is missing
/// (`_int`). A boolean, a float or `null` is not one; an integer past an
/// `i64` is refused too.
///
/// # Errors
///
/// `400 bad_request`, "`key` must be an integer".
pub fn int_field(body: &Json, key: &str, default: i64) -> Result<i64, ApiError> {
    match body.get(key) {
        None => Ok(default),
        Some(Json::Number(n)) if n.is_i64() => n
            .as_i64()
            .ok_or_else(|| bad(format!("{key} must be an integer"))),
        Some(_) => Err(bad(format!("{key} must be an integer"))),
    }
}

/// The body's field `key` as a string, `None` when it is missing or `null`
/// (`_opt_str`).
///
/// # Errors
///
/// `400 bad_request`, "`key` must be a string".
pub fn opt_str(body: &Json, key: &str) -> Result<Option<String>, ApiError> {
    match body.get(key) {
        None | Some(Json::Null) => Ok(None),
        Some(Json::String(s)) => Ok(Some(s.clone())),
        Some(_) => Err(bad(format!("{key} must be a string"))),
    }
}

/// The body's field `key` as a boolean, `None` when it is missing or
/// `null` (`_opt_bool`).
///
/// # Errors
///
/// `400 bad_request`, "`key` must be a boolean".
pub fn opt_bool(body: &Json, key: &str) -> Result<Option<bool>, ApiError> {
    match body.get(key) {
        None | Some(Json::Null) => Ok(None),
        Some(Json::Bool(b)) => Ok(Some(*b)),
        Some(_) => Err(bad(format!("{key} must be a boolean"))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pairs(list: &[(&str, &str)]) -> Vec<(String, String)> {
        list.iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect()
    }

    #[test]
    fn the_path_wins_over_the_query_and_a_repeated_name_keeps_its_last_value() {
        let path = pairs(&[("gid", "g1")]);
        let query = pairs(&[("gid", "q"), ("after", "1"), ("after", ""), ("x", "%41")]);
        let p = Params::new(&path, &query);
        assert_eq!(p.get("gid"), Some("g1"));
        assert_eq!(p.get("after"), Some(""));
        assert_eq!(p.non_empty("after"), None);
        assert_eq!(p.get("x"), Some("%41"));
        assert_eq!(p.get("y"), None);
        assert_eq!(p.path("gid"), "g1");
        assert_eq!(p.path("after"), "");
    }

    #[test]
    fn a_query_integer_is_ascii_digits_within_an_i64() {
        let read = |raw: &str| {
            let query = pairs(&[("after", raw)]);
            query_int(&Params::new(&[], &query), "after")
        };
        assert_eq!(read(""), Ok(0));
        assert_eq!(read("0"), Ok(0));
        assert_eq!(read("0042"), Ok(42));
        assert_eq!(read("9223372036854775807"), Ok(i64::MAX));
        for refused in ["-1", "+1", " 1", "1 ", "x", "1.5", "9223372036854775808"] {
            let e = read(refused).unwrap_err();
            assert_eq!(
                (e.status, e.code.as_str(), e.message.as_str()),
                (400, "bad_request", "after must be a non-negative integer"),
                "{refused:?}"
            );
        }
        assert_eq!(query_int(&Params::new(&[], &[]), "after"), Ok(0));
    }
}
