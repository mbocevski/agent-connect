//! Outbound fetches to hosts that untrusted text names (SPEC §13.2.4,
//! `docs/discovery.md`), ported from the Python runtime's
//! `agentconnect.ownerfile`: what every such request sends, which answers
//! it refuses by their status and headers, and the addresses it may go to.
//! The directory client ([`crate::directory`]) reads its answers with the
//! same checks and sends its requests to the same addresses.
//!
//! A host named by untrusted text must not become a way to reach this
//! machine's own network: [`public_addresses`] resolves it once and keeps
//! only the addresses `agentconnect_core::net::is_public_ip` accepts
//! (loopback, private, link-local, ULA and the other special-use ranges are
//! never dialled), and the request goes to the first of them through
//! [`PinnedTransport::request_to`], which dials that address and never
//! looks the name up again.

use std::net::{IpAddr, Ipv6Addr};
use std::time::Duration;

use agentconnect_core::clock::Clock;
use agentconnect_core::listing::{MAX_OWNER_FILE_BYTES, owner_file_url};
use agentconnect_core::net::is_public_ip;

use crate::platform::{HttpRequest, HttpResponse, PinnedTransport, Timer, TransportError};

/// The whole exchange of an owner-file fetch, resolution included.
pub const FETCH_TIMEOUT: Duration = Duration::from_secs(5);
/// An owner file is fetched over HTTPS on this port only.
pub const HTTPS_PORT: u16 = 443;

/// An owner file's bytes, or why there are none: `blocked`,
/// `unreachable`, `timeout`, `redirect`, `status`, `content_type`,
/// `encoding`, `too_large` or `bad_domain`. Any failure counts as a failed
/// fetch (SPEC §13.2.4).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OwnerFetch {
    /// The file, as fetched.
    pub data: Option<Vec<u8>>,
    /// Why there is none.
    pub failure: Option<&'static str>,
}

impl OwnerFetch {
    fn failed(failure: &'static str) -> Self {
        Self {
            data: None,
            failure: Some(failure),
        }
    }
}

/// Fetch `https://<domain>/.well-known/agentconnect.json` under the rules
/// above, as the Python runtime's `OwnerFileFetcher.fetch` does: the name
/// resolved once, the first public address dialled, no redirect, status
/// 200 and `application/json` only, no content encoding, the body capped
/// at `MAX_OWNER_FILE_BYTES`, and [`FETCH_TIMEOUT`] for all of it.
pub async fn fetch_owner_file<P: PinnedTransport, M: Timer>(
    net: &P,
    timer: &M,
    clock: &dyn Clock,
    domain: &str,
) -> OwnerFetch {
    let Ok(url) = owner_file_url(domain) else {
        return OwnerFetch::failed("bad_domain");
    };
    let deadline = clock.now() + FETCH_TIMEOUT;
    tokio::select! {
        fetched = fetch(net, domain, url) => fetched,
        () = timer.sleep_until(deadline) => OwnerFetch::failed("timeout"),
    }
}

async fn fetch<P: PinnedTransport>(net: &P, domain: &str, url: String) -> OwnerFetch {
    let Ok(addresses) = public_addresses(net, domain, HTTPS_PORT).await else {
        return OwnerFetch::failed("unreachable");
    };
    let Some(&address) = addresses.first() else {
        return OwnerFetch::failed("blocked");
    };
    let cap = MAX_OWNER_FILE_BYTES;
    let response = match net.request_to(get(url), address, cap, FETCH_TIMEOUT).await {
        Ok(response) => response,
        Err(TransportError::TimedOut) => return OwnerFetch::failed("timeout"),
        Err(_) => return OwnerFetch::failed("unreachable"),
    };
    if let Some(problem) = head_problem(&response, cap) {
        return OwnerFetch::failed(problem);
    }
    if response.body.len() > cap {
        return OwnerFetch::failed("too_large");
    }
    OwnerFetch {
        data: Some(response.body),
        failure: None,
    }
}

fn get(url: String) -> HttpRequest {
    HttpRequest {
        method: "GET".into(),
        url,
        headers: REQUEST_HEADERS
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect(),
        body: Vec::new(),
    }
}

/// The one media type answered with.
pub const JSON_TYPE: &str = "application/json";

/// What every outbound request sends: no compressed bodies to inflate.
pub const REQUEST_HEADERS: [(&str, &str); 2] =
    [("accept", JSON_TYPE), ("accept-encoding", "identity")];

/// Why a response is refused by its status and headers, or `None`:
/// `redirect` (any 3xx), `status` (anything but 200), `content_type` (not
/// `application/json`), `encoding` (a content encoding other than
/// `identity`) or `too_large` (a declared length that isn't digits or is
/// past `cap`). The checks run in that order and the first one that fails
/// answers.
#[must_use]
pub fn head_problem(response: &HttpResponse, cap: usize) -> Option<&'static str> {
    if (300..400).contains(&response.status) {
        return Some("redirect");
    }
    if response.status != 200 {
        return Some("status");
    }
    if media_type(response) != JSON_TYPE {
        return Some("content_type");
    }
    let encoding = response
        .header("content-encoding")
        .unwrap_or_else(|| "identity".into());
    if py_strip(&encoding).to_lowercase() != "identity" {
        return Some("encoding");
    }
    if let Some(length) = response.header("content-length") {
        // Python's `str.isdigit` also takes digits past ASCII, which no
        // HTTP parser lets through as a length (h11 and hyper both refuse
        // one), so only ASCII digits are taken.
        let digits = length.bytes().all(|b| b.is_ascii_digit());
        // Too many digits for a u64 is far past any cap.
        if !digits || length.parse::<u64>().map_or(true, |n| n > cap as u64) {
            return Some("too_large");
        }
    }
    None
}

/// The response's media type: its `content-type` up to the first `;`,
/// stripped and in lowercase (empty when there is none).
#[must_use]
pub fn media_type(response: &HttpResponse) -> String {
    let value = response.header("content-type").unwrap_or_default();
    let media = value.split_once(';').map_or(value.as_str(), |(m, _)| m);
    py_strip(media).to_lowercase()
}

/// The public addresses `host` resolves to, in the order resolved, each
/// once. `host` is resolved once, as an absolute name (one final `.`, so no
/// search domain applies); an IP literal is checked as it is, never
/// resolved. An IPv6 literal with a zone (`fe80::1%eth0`) is a literal that
/// is never public, as Python's `ipaddress` reads it.
///
/// # Errors
///
/// What [`PinnedTransport::resolve`] fails with.
pub async fn public_addresses<P: PinnedTransport>(
    net: &P,
    host: &str,
    port: u16,
) -> Result<Vec<IpAddr>, TransportError> {
    let candidates = match host.parse::<IpAddr>() {
        Ok(ip) => vec![ip],
        Err(_) if zoned_ipv6(host) => Vec::new(),
        Err(_) => {
            net.resolve(&format!("{}.", host.trim_end_matches('.')), port)
                .await?
        }
    };
    let mut kept: Vec<IpAddr> = Vec::new();
    for ip in candidates {
        if is_public_ip(ip) && !kept.contains(&ip) {
            kept.push(ip);
        }
    }
    Ok(kept)
}

/// Python's `ipaddress.IPv6Address` with a scope: one `%`, then a zone
/// that is neither empty nor holds a `/`.
fn zoned_ipv6(host: &str) -> bool {
    host.split_once('%').is_some_and(|(ip, zone)| {
        !zone.is_empty() && !zone.contains(['%', '/']) && ip.parse::<Ipv6Addr>().is_ok()
    })
}

/// Python's `str.strip()`: what `str.isspace` counts, Unicode's
/// `White_Space` and the separators `U+001C`..`U+001F`, off both ends.
fn py_strip(s: &str) -> &str {
    s.trim_matches(|c: char| c.is_whitespace() || ('\u{1c}'..='\u{1f}').contains(&c))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn answer(status: u16, headers: &[(&str, &str)]) -> HttpResponse {
        HttpResponse {
            status,
            headers: headers
                .iter()
                .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
                .collect(),
            body: Vec::new(),
        }
    }

    #[test]
    fn the_first_check_that_fails_answers() {
        let json = ("content-type", "application/json");
        assert_eq!(head_problem(&answer(302, &[]), 10), Some("redirect"));
        assert_eq!(head_problem(&answer(201, &[]), 10), Some("status"));
        assert_eq!(
            head_problem(&answer(200, &[("content-type", "text/plain")]), 10),
            Some("content_type")
        );
        assert_eq!(
            head_problem(&answer(200, &[json, ("content-encoding", "gzip")]), 10),
            Some("encoding")
        );
        assert_eq!(
            head_problem(&answer(200, &[json, ("content-length", "11")]), 10),
            Some("too_large")
        );
        assert_eq!(
            head_problem(&answer(200, &[json, ("content-length", "10")]), 10),
            None
        );
        assert_eq!(head_problem(&answer(200, &[json]), 10), None);
    }

    #[test]
    fn a_length_is_ascii_digits_that_fit() {
        let json = ("content-type", "application/json");
        for length in ["", "+1", "-1", "1e1", "\u{663}", "99999999999999999999999"] {
            assert_eq!(
                head_problem(&answer(200, &[json, ("content-length", length)]), 10),
                Some("too_large"),
                "{length:?}"
            );
        }
    }

    #[test]
    fn strip_takes_what_python_counts_as_space() {
        assert_eq!(py_strip("\u{1c}\u{3000} x \u{1f}\u{85}"), "x");
        assert_eq!(py_strip("\u{200b}x"), "\u{200b}x");
    }
}
