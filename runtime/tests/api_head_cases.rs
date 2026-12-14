//! Request heads two readers could read differently, each refused, and
//! the head's size limits at their edges: what the local API's reader
//! (`api_server::head`) does with each.
#![cfg(feature = "native")]

use agentconnect_runtime::api_server::head::{MAX_HEADER, end_of_head, parse};

/// What the reader makes of `raw`.
fn verdict(raw: &[u8]) -> String {
    match end_of_head(raw) {
        Err(b) => format!("end:{b:?}"),
        Ok(None) => "incomplete".into(),
        Ok(Some(n)) => match parse(&raw[..n]) {
            Ok(h) => format!(
                "OK method={:?} target={:?} len={}",
                h.method, h.target, h.length
            ),
            Err(b) => format!("{b:?}"),
        },
    }
}

#[test]
fn every_ambiguous_head_is_refused() {
    let cases: Vec<(&str, Vec<u8>, &str)> = vec![
        (
            "dup CL",
            b"POST / HTTP/1.1\r\nContent-Length: 1\r\ncontent-length: 1\r\n\r\n".to_vec(),
            "Malformed",
        ),
        (
            "CL list",
            b"POST / HTTP/1.1\r\nContent-Length: 1, 1\r\n\r\n".to_vec(),
            "Malformed",
        ),
        (
            "CL plus",
            b"POST / HTTP/1.1\r\nContent-Length: +1\r\n\r\n".to_vec(),
            "Malformed",
        ),
        (
            "CL hex",
            b"POST / HTTP/1.1\r\nContent-Length: 0x1\r\n\r\n".to_vec(),
            "Malformed",
        ),
        (
            "CL space inside",
            b"POST / HTTP/1.1\r\nContent-Length: 1 1\r\n\r\n".to_vec(),
            "Malformed",
        ),
        (
            "CL empty",
            b"POST / HTTP/1.1\r\nContent-Length:\r\n\r\n".to_vec(),
            "Malformed",
        ),
        (
            "CL minus zero",
            b"POST / HTTP/1.1\r\nContent-Length: -0\r\n\r\n".to_vec(),
            "BodyTooLarge",
        ),
        (
            "CL huge",
            b"POST / HTTP/1.1\r\nContent-Length: 99999999999999999999999999\r\n\r\n".to_vec(),
            "BodyTooLarge",
        ),
        (
            "space before colon",
            b"POST / HTTP/1.1\r\nContent-Length : 1\r\n\r\n".to_vec(),
            "Malformed",
        ),
        (
            "TE mixed case",
            b"POST / HTTP/1.1\r\nTrAnSfEr-EnCoDiNg: chunked\r\n\r\n".to_vec(),
            "Malformed",
        ),
        (
            "TE empty",
            b"POST / HTTP/1.1\r\nTransfer-Encoding:\r\n\r\n".to_vec(),
            "Malformed",
        ),
        (
            "dup auth",
            b"GET / HTTP/1.1\r\nAuthorization: Bearer a\r\nAUTHORIZATION: Bearer b\r\n\r\n"
                .to_vec(),
            "Malformed",
        ),
        (
            "dup host",
            b"GET / HTTP/1.1\r\nHost: a\r\nhost: b\r\n\r\n".to_vec(),
            "Malformed",
        ),
        (
            "dup origin",
            b"GET / HTTP/1.1\r\nOrigin: a\r\norigin: b\r\n\r\n".to_vec(),
            "Malformed",
        ),
        (
            "obs-fold",
            b"GET / HTTP/1.1\r\nX: a\r\n b\r\n\r\n".to_vec(),
            "Malformed",
        ),
        (
            "bare LF",
            b"GET / HTTP/1.1\nX: a\r\n\r\n".to_vec(),
            "Malformed",
        ),
        (
            "bare CR",
            b"GET / HTTP/1.1\rX: a\r\n\r\n".to_vec(),
            "Malformed",
        ),
        (
            "NUL in value",
            b"GET / HTTP/1.1\r\nX: a\x00b\r\n\r\n".to_vec(),
            "Malformed",
        ),
        (
            "utf8 in value",
            "GET / HTTP/1.1\r\nX: \u{e9}\r\n\r\n".as_bytes().to_vec(),
            "Malformed",
        ),
        (
            "DEL in target",
            b"GET /\x7f HTTP/1.1\r\n\r\n".to_vec(),
            "Malformed",
        ),
        (
            "two spaces",
            b"GET  / HTTP/1.1\r\n\r\n".to_vec(),
            "Malformed",
        ),
        (
            "trailing space",
            b"GET / HTTP/1.1 \r\n\r\n".to_vec(),
            "Malformed",
        ),
        ("tab sep", b"GET\t/ HTTP/1.1\r\n\r\n".to_vec(), "Malformed"),
        ("HTTP/2", b"GET / HTTP/2.0\r\n\r\n".to_vec(), "Malformed"),
        (
            "http lower",
            b"GET / http/1.1\r\n\r\n".to_vec(),
            "Malformed",
        ),
        ("HTTP/0.9", b"GET /\r\n\r\n".to_vec(), "Malformed"),
        (
            "leading CRLF",
            b"\r\nGET / HTTP/1.1\r\n\r\n".to_vec(),
            "Malformed",
        ),
        (
            "no colon",
            b"GET / HTTP/1.1\r\nXfoo\r\n\r\n".to_vec(),
            "Malformed",
        ),
        (
            "empty name",
            b"GET / HTTP/1.1\r\n: v\r\n\r\n".to_vec(),
            "Malformed",
        ),
        (
            "CRLF CR LF",
            b"GET / HTTP/1.1\r\nX: a\r\r\n\r\n".to_vec(),
            "Malformed",
        ),
        (
            "pipelined second request",
            b"GET /a HTTP/1.1\r\n\r\nGET /b HTTP/1.1\r\n\r\n".to_vec(),
            "OK",
        ),
        (
            "absolute target",
            b"GET http://evil/v0/status HTTP/1.1\r\n\r\n".to_vec(),
            "OK",
        ),
        ("star target", b"OPTIONS * HTTP/1.1\r\n\r\n".to_vec(), "OK"),
        (
            "dup non-ONCE header",
            b"GET / HTTP/1.1\r\nX-Token: a\r\nx-token: b\r\n\r\n".to_vec(),
            "OK",
        ),
        (
            "cookie dup",
            b"GET / HTTP/1.1\r\nCookie: a\r\nCookie: b\r\n\r\n".to_vec(),
            "OK",
        ),
    ];
    for (name, raw, want) in &cases {
        let got = verdict(raw);
        assert!(got.starts_with(want), "{name}: want {want}, got {got}");
    }
}

/// The head's size at its edges: up to MAX_HEADER read; up to four bytes
/// more found but too large; beyond, past the reader's reach.
#[test]
fn a_head_is_refused_at_exactly_its_limits() {
    let pad = |n: usize| {
        let mut v = b"GET / HTTP/1.1\r\nX: ".to_vec();
        v.resize(n - 4, b'a');
        v.extend_from_slice(b"\r\n\r\n");
        v
    };
    assert!(verdict(&pad(MAX_HEADER)).starts_with("OK"));
    for n in [MAX_HEADER + 1, MAX_HEADER + 4, MAX_HEADER + 5] {
        assert_eq!(verdict(&pad(n)), "HeadersTooLarge", "{n}");
    }
    assert_eq!(verdict(&pad(MAX_HEADER + 6)), "end:Malformed");
    let mut endless = b"GET / HTTP/1.1\r\nX: ".to_vec();
    endless.resize(MAX_HEADER + 5, b'a');
    assert_eq!(verdict(&endless), "end:Malformed");
}
