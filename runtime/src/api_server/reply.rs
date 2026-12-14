//! A reply as the local API's server writes it (`ApiServer._reply`): one
//! per connection, then the connection closes.

use crate::pyjson::{self, Json};

/// A status's reason phrase (`STATUS_TEXT`); `Error` for one it lacks.
#[must_use]
pub fn status_text(status: u16) -> &'static str {
    match status {
        200 => "OK",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        408 => "Request Timeout",
        409 => "Conflict",
        410 => "Gone",
        413 => "Payload Too Large",
        422 => "Unprocessable Content",
        429 => "Too Many Requests",
        500 => "Internal Server Error",
        502 => "Bad Gateway",
        503 => "Service Unavailable",
        _ => "Error",
    }
}

/// The bytes of a reply: the status line, `content-type`,
/// `content-length` and `connection: close`, then `payload` as
/// `json.dumps` writes it.
#[must_use]
pub fn reply(status: u16, payload: &Json) -> Vec<u8> {
    let data = pyjson::dumps(payload);
    let mut out = format!(
        "HTTP/1.1 {status} {}\r\ncontent-type: application/json\r\ncontent-length: {}\r\n\
         connection: close\r\n\r\n",
        status_text(status),
        data.len()
    )
    .into_bytes();
    out.extend_from_slice(data.as_bytes());
    out
}

/// An error's payload: `{"code": ..., "message": ...}`.
#[must_use]
pub fn error(code: &str, message: &str) -> Json {
    Json::Object(vec![
        ("code".into(), Json::String(code.into())),
        ("message".into(), Json::String(message.into())),
    ])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_reply_is_written_as_the_python_writes_it() {
        assert_eq!(
            String::from_utf8(reply(503, &error("busy", "too many unfinished requests"))).unwrap(),
            "HTTP/1.1 503 Service Unavailable\r\ncontent-type: application/json\r\n\
             content-length: 59\r\nconnection: close\r\n\r\n\
             {\"code\": \"busy\", \"message\": \"too many unfinished requests\"}"
        );
        // Its length counts bytes, the JSON escaped as Python escapes it.
        let r = String::from_utf8(reply(299, &Json::String("\u{e9}".into()))).unwrap();
        assert!(r.starts_with("HTTP/1.1 299 Error\r\n"), "{r}");
        assert!(
            r.ends_with("content-length: 8\r\nconnection: close\r\n\r\n\"\\u00e9\""),
            "{r}"
        );
    }

    #[test]
    fn every_status_the_python_names_has_its_text() {
        for (status, text) in [
            (200, "OK"),
            (400, "Bad Request"),
            (401, "Unauthorized"),
            (403, "Forbidden"),
            (404, "Not Found"),
            (405, "Method Not Allowed"),
            (408, "Request Timeout"),
            (409, "Conflict"),
            (410, "Gone"),
            (413, "Payload Too Large"),
            (422, "Unprocessable Content"),
            (429, "Too Many Requests"),
            (500, "Internal Server Error"),
            (502, "Bad Gateway"),
            (503, "Service Unavailable"),
        ] {
            assert_eq!(status_text(status), text);
        }
    }
}
