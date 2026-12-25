//! A request's head as the local API's server reads it (`ApiServer._read_head`):
//! the request line, the headers and the body's length.
//!
//! The limits and answers are the Python server's. Its stream reader stops
//! looking for the blank line after [`MAX_HEADER`] bytes (asyncio's
//! `readuntil` with `limit=MAX_HEADER`), which answers 400 `malformed
//! request`; a head found within that reach but longer than [`MAX_HEADER`]
//! in all answers 413 `headers too large`. A body over [`MAX_BODY`], or a
//! negative length, answers 413 `body too large`.
//!
//! What the Python reads leniently, this reader refuses as malformed: a
//! `Transfer-Encoding`, more than one `Content-Length` (or `Authorization`,
//! `Host`, `Origin`), a length that isn't plain digits, a header line with no
//! colon, an obs-fold, a bare CR or LF, a byte that isn't printable ASCII, a
//! request line that isn't exactly method SP target SP version, or a version
//! other than HTTP/1.0 or HTTP/1.1. Each is ambiguous between two readers of
//! the same bytes, so none is taken.

/// The longest head, the blank line included (`MAX_HEADER`).
pub const MAX_HEADER: usize = 16 << 10;

/// The longest body (`MAX_BODY`).
pub const MAX_BODY: usize = 1 << 20;

/// The blank line that ends a head.
const END: &[u8] = b"\r\n\r\n";

/// Headers a request may carry once only: a second one could be read
/// differently by another reader.
const ONCE: [&str; 4] = ["content-length", "authorization", "host", "origin"];

/// A request's head. Its `Debug` shows the headers' names only: a
/// value may be a token.
#[derive(Clone, PartialEq, Eq)]
pub struct Head {
    /// Its method.
    pub method: String,
    /// Its target, as sent.
    pub target: String,
    /// Its headers, names lowercased, values trimmed, in order.
    pub headers: Vec<(String, String)>,
    /// The body's length.
    pub length: usize,
}

impl std::fmt::Debug for Head {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Head")
            .field("method", &self.method)
            .field("target", &self.target)
            .field(
                "headers",
                &self.headers.iter().map(|(k, _)| k).collect::<Vec<_>>(),
            )
            .field("length", &self.length)
            .finish()
    }
}

impl Drop for Head {
    /// A header's value may be a token: none is left behind in memory.
    fn drop(&mut self) {
        for (_, value) in &mut self.headers {
            zeroize::Zeroize::zeroize(value);
        }
    }
}

impl Head {
    /// The value of header `name` (lowercase), if sent.
    #[must_use]
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .rev()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.as_str())
    }
}

/// Why a request wasn't read, as the server answers it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Bad {
    /// Not a request this server reads: 400.
    Malformed,
    /// A head over [`MAX_HEADER`]: 413.
    HeadersTooLarge,
    /// A body over [`MAX_BODY`], or a negative length: 413.
    BodyTooLarge,
    /// Not received in time: 408.
    Timeout,
}

impl Bad {
    /// The answer: status, code and message (`ApiServer._request`).
    #[must_use]
    pub fn answer(self) -> (u16, &'static str, &'static str) {
        match self {
            Self::Malformed => (400, "bad_request", "malformed request"),
            Self::HeadersTooLarge => (413, "too_large", "headers too large"),
            Self::BodyTooLarge => (413, "too_large", "body too large"),
            Self::Timeout => (408, "timeout", "request not received in time"),
        }
    }
}

/// Where the head ends in `buf`, the bytes read so far: `Ok(Some(n))`, the
/// head is `buf[..n]` (blank line included); `Ok(None)`, read more; or why
/// it can't be read. As asyncio's `readuntil` looks for it past the first
/// byte, with the reach the Python server gives it.
///
/// # Errors
///
/// [`Bad::Malformed`] once the blank line can no longer be found within
/// reach.
pub fn end_of_head(buf: &[u8]) -> Result<Option<usize>, Bad> {
    // The Python reads one byte, then looks for the blank line in what
    // follows, at most MAX_HEADER bytes into it.
    let Some(rest) = buf.get(1..) else {
        return Ok(None);
    };
    match rest.windows(END.len()).position(|w| w == END) {
        Some(at) if at > MAX_HEADER => Err(Bad::Malformed),
        Some(at) => Ok(Some(1 + at + END.len())),
        // Not found: past reach once the next place to look is.
        None if (rest.len() + 1).saturating_sub(END.len()) > MAX_HEADER => Err(Bad::Malformed),
        None => Ok(None),
    }
}

fn tchar(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b)
}

/// Read a head, `head` being exactly what [`end_of_head`] found.
///
/// # Errors
///
/// Why the request isn't read ([`Bad`]).
pub fn parse(head: &[u8]) -> Result<Head, Bad> {
    if head.len() > MAX_HEADER {
        return Err(Bad::HeadersTooLarge);
    }
    let Some(text) = head.strip_suffix(END) else {
        return Err(Bad::Malformed);
    };
    // Printable ASCII, tabs, and CR only as the first half of a CRLF.
    for (i, &b) in text.iter().enumerate() {
        let ok = match b {
            b'\r' => text.get(i + 1) == Some(&b'\n'),
            b'\n' => i > 0 && text[i - 1] == b'\r',
            b'\t' | 0x20..=0x7e => true,
            _ => false,
        };
        if !ok {
            return Err(Bad::Malformed);
        }
    }
    let text = std::str::from_utf8(text).map_err(|_| Bad::Malformed)?;
    let mut lines = text.split("\r\n");
    let (method, target) = request_line(lines.next().unwrap_or_default())?;
    let mut headers: Vec<(String, String)> = Vec::new();
    for line in lines {
        if line.starts_with([' ', '\t']) {
            return Err(Bad::Malformed); // an obs-fold
        }
        let (name, value) = line.split_once(':').ok_or(Bad::Malformed)?;
        if name.is_empty() || !name.bytes().all(tchar) {
            return Err(Bad::Malformed);
        }
        let name = name.to_ascii_lowercase();
        if name == "transfer-encoding"
            || (ONCE.contains(&name.as_str()) && headers.iter().any(|(k, _)| *k == name))
        {
            return Err(Bad::Malformed);
        }
        headers.push((name, value.trim_matches([' ', '\t']).to_owned()));
    }
    let length = match headers.iter().find(|(k, _)| k == "content-length") {
        None => 0,
        Some((_, v)) => content_length(v)?,
    };
    Ok(Head {
        method: method.to_owned(),
        target: target.to_owned(),
        headers,
        length,
    })
}

fn request_line(line: &str) -> Result<(&str, &str), Bad> {
    let mut parts = line.split(' ');
    let (Some(method), Some(target), Some(version), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(Bad::Malformed);
    };
    if method.is_empty()
        || !method.bytes().all(tchar)
        || target.is_empty()
        || target.contains('\t')
        || !matches!(version, "HTTP/1.1" | "HTTP/1.0")
    {
        return Err(Bad::Malformed);
    }
    Ok((method, target))
}

/// A `Content-Length`: plain digits. A negative one is too large, as the
/// Python answers it; anything else that isn't digits is malformed.
fn content_length(value: &str) -> Result<usize, Bad> {
    let (negative, digits) = match value.strip_prefix('-') {
        Some(d) => (true, d),
        None => (false, value),
    };
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return Err(Bad::Malformed);
    }
    if negative {
        return Err(Bad::BodyTooLarge);
    }
    match digits.parse::<usize>() {
        Ok(n) if n <= MAX_BODY => Ok(n),
        // Too many digits for a usize is past MAX_BODY too.
        _ => Err(Bad::BodyTooLarge),
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    fn head(text: &str) -> Result<Head, Bad> {
        parse(text.as_bytes())
    }

    /// A head's `Debug` never shows a header's value: the token among
    /// them stays out of any log or panic message.
    #[test]
    fn a_heads_debug_shows_no_header_value() {
        let token = "t0ken-value";
        let h = head(&format!(
            "GET /v0/status HTTP/1.1\r\nAuthorization: Bearer {token}\r\nX-Other: other-value\r\n\r\n"
        ))
        .unwrap();
        let shown = format!("{h:?} {h:#?}");
        assert!(!shown.contains(token), "{shown}");
        assert!(!shown.contains("other-value"), "{shown}");
        assert!(shown.contains("authorization"), "{shown}");
        assert!(shown.contains("/v0/status"), "{shown}");
    }

    #[test]
    fn a_plain_request_is_read_as_the_python_reads_it() {
        let h = head("POST /v0/x?y=1 HTTP/1.1\r\nHost: a\r\nContent-Length: 2\r\nX-A:  b \r\n\r\n")
            .unwrap();
        assert_eq!(
            (h.method.as_str(), h.target.as_str(), h.length),
            ("POST", "/v0/x?y=1", 2)
        );
        assert_eq!(h.header("x-a"), Some("b"));
        assert_eq!(h.header("host"), Some("a"));
        assert_eq!(head("GET / HTTP/1.0\r\n\r\n").unwrap().length, 0);
    }

    #[test]
    fn what_two_readers_could_read_differently_is_refused() {
        for text in [
            "GET / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n",
            "GET / HTTP/1.1\r\nContent-Length: 1\r\nContent-Length: 1\r\n\r\n",
            "GET / HTTP/1.1\r\nAuthorization: a\r\nauthorization: b\r\n\r\n",
            "GET / HTTP/1.1\r\nHost: a\r\nHost: b\r\n\r\n",
            "GET / HTTP/1.1\r\nOrigin: a\r\nOrigin: b\r\n\r\n",
            "GET / HTTP/1.1\r\nContent-Length: +1\r\n\r\n",
            "GET / HTTP/1.1\r\nContent-Length: 1_0\r\n\r\n",
            "GET / HTTP/1.1\r\nContent-Length: \r\n\r\n",
            "GET / HTTP/1.1\r\nContent-Length: x\r\n\r\n",
            "GET / HTTP/1.1\r\nX: a\r\n b\r\n\r\n",
            "GET / HTTP/1.1\r\nno colon\r\n\r\n",
            "GET / HTTP/1.1\r\nBad Name: a\r\n\r\n",
            "GET / HTTP/1.1\r\n: a\r\n\r\n",
            "GET / HTTP/1.1\r\nX: a\nY: b\r\n\r\n",
            "GET / HTTP/1.1\r\nX: a\rY: b\r\n\r\n",
            "GET / HTTP/1.1\r\nX: \u{e9}\r\n\r\n",
            "GET / HTTP/1.1\r\nX: \u{1}\r\n\r\n",
            "GET  / HTTP/1.1\r\n\r\n",
            "GET / HTTP/1.1 x\r\n\r\n",
            "GET /\r\n\r\n",
            "GET / HTTP/2\r\n\r\n",
            "G(T / HTTP/1.1\r\n\r\n",
            "\r\n\r\n",
            // Not ended by the blank line.
            "GET / HTTP/1.1\r\n",
        ] {
            assert_eq!(head(text), Err(Bad::Malformed), "{text:?}");
        }
    }

    #[test]
    fn a_body_too_large_or_negative_is_413() {
        let at = |n: &str| head(&format!("GET / HTTP/1.1\r\nContent-Length: {n}\r\n\r\n"));
        assert_eq!(at(&MAX_BODY.to_string()).unwrap().length, MAX_BODY);
        assert_eq!(at(&(MAX_BODY + 1).to_string()), Err(Bad::BodyTooLarge));
        assert_eq!(at("99999999999999999999999999"), Err(Bad::BodyTooLarge));
        assert_eq!(at("-1"), Err(Bad::BodyTooLarge));
        assert_eq!(at("-x"), Err(Bad::Malformed));
    }

    /// Where the Python's reader finds the head, and where it gives up.
    #[test]
    fn the_head_is_looked_for_as_far_as_the_python_looks() {
        assert_eq!(end_of_head(b""), Ok(None));
        assert_eq!(end_of_head(b"G"), Ok(None));
        assert_eq!(end_of_head(b"GET / HTTP/1.1\r\n\r\nbody"), Ok(Some(18)));
        // Just within reach: found, then too large in all.
        let mut found = vec![b'x'; 1 + MAX_HEADER];
        found.extend_from_slice(END);
        assert_eq!(end_of_head(&found), Ok(Some(found.len())));
        assert_eq!(parse(&found), Err(Bad::HeadersTooLarge));
        // One byte past reach.
        let mut past = vec![b'x'; 2 + MAX_HEADER];
        past.extend_from_slice(END);
        assert_eq!(end_of_head(&past), Err(Bad::Malformed));
        // Not found, and the next place to look is past reach.
        assert_eq!(end_of_head(&vec![b'x'; MAX_HEADER + 4]), Ok(None));
        assert_eq!(
            end_of_head(&vec![b'x'; MAX_HEADER + 5]),
            Err(Bad::Malformed)
        );
    }

    #[test]
    fn each_refusal_answers_as_the_python_does() {
        assert_eq!(
            Bad::Malformed.answer(),
            (400, "bad_request", "malformed request")
        );
        assert_eq!(
            Bad::HeadersTooLarge.answer(),
            (413, "too_large", "headers too large")
        );
        assert_eq!(
            Bad::BodyTooLarge.answer(),
            (413, "too_large", "body too large")
        );
        assert_eq!(
            Bad::Timeout.answer(),
            (408, "timeout", "request not received in time")
        );
    }

    proptest! {
        /// Whatever arrives, finding and reading the head never panics,
        /// never takes a head past its reach, and never reads a length past
        /// `MAX_BODY`.
        #[test]
        fn any_bytes_are_answered_within_the_limits(bytes in prop::collection::vec(any::<u8>(), 0..20_000)) {
            if let Ok(Some(n)) = end_of_head(&bytes) {
                prop_assert!(n <= bytes.len() && n <= MAX_HEADER + 1 + END.len());
                if let Ok(h) = parse(&bytes[..n]) {
                    prop_assert!(h.length <= MAX_BODY);
                    prop_assert!(n <= MAX_HEADER);
                }
            }
        }

        /// A head made of fields that look like a request's is read or
        /// refused, never panics.
        #[test]
        fn request_like_heads_never_panic(
            method in "[A-Z!(]{0,8}",
            target in "[ -~]{0,40}",
            version in "HTTP/1\\.[01]|HTTP/2|x",
            headers in prop::collection::vec(("[A-Za-z -]{0,12}", "[ -~\t]{0,30}"), 0..6),
        ) {
            let mut text = format!("{method} {target} {version}\r\n");
            for (k, v) in &headers {
                use std::fmt::Write as _;
                let _ = write!(text, "{k}:{v}\r\n");
            }
            text.push_str("\r\n");
            let _ = parse(text.as_bytes());
        }
    }
}
