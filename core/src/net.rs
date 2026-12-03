//! Network address rules shared by everything that fetches a URL taken from
//! attacker-controlled text: the directory's owner-file check and the
//! daemon's (SPEC §13.2.4: only public addresses after DNS resolution). And
//! the reading of a forwarded client address, shared by the relay's and the
//! directory's rate limits ([`parse_forwarded_node`], [`forwarded_client`]).

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

fn v4_public(ip: Ipv4Addr) -> bool {
    let [a, b, c, _] = ip.octets();
    !(ip.is_unspecified()
        || ip.is_loopback()
        || ip.is_private()
        || ip.is_link_local()
        || ip.is_broadcast()
        || ip.is_documentation()
        || ip.is_multicast()
        || a == 0
        || a >= 240
        || (a == 100 && (64..128).contains(&b))
        || (a == 192 && b == 0 && c == 0)
        || (a == 192 && b == 88 && c == 99)
        || (a == 198 && (b == 18 || b == 19)))
}

/// The IPv6 special-purpose and non-global blocks, each refused by its own
/// rule (the IANA IPv6 Special-Purpose Address Registry and RFC 9637), so
/// that none of them depends on the `2000::/3` rule below.
fn v6_special(ip: Ipv6Addr) -> bool {
    let s = ip.segments();
    let zero = |n: usize| s[..n].iter().all(|x| *x == 0);
    // ::/96: unspecified, loopback and the deprecated IPv4-compatible form.
    zero(6)
        // ::ffff:0:0:0/96, IPv4-translated (SIIT).
        || (zero(4) && s[4] == 0xffff && s[5] == 0)
        // 64:ff9b::/96 and 64:ff9b:1::/48, NAT64.
        || (s[0] == 0x0064 && s[1] == 0xff9b)
        // 100::/64, discard-only.
        || (s[0] == 0x0100 && s[1] == 0 && s[2] == 0 && s[3] == 0)
        // 2001::/23, IETF protocol assignments: Teredo, benchmarking
        // (2001:2::/48), ORCHIDv2 (2001:20::/28) and the rest.
        || (s[0] == 0x2001 && s[1] < 0x0200)
        // 2001:db8::/32 and 3fff::/20, documentation.
        || (s[0] == 0x2001 && s[1] == 0x0db8)
        || (s[0] == 0x3fff && s[1] < 0x1000)
        // 2002::/16, 6to4.
        || s[0] == 0x2002
        // fc00::/7 unique local, fe80::/10 link-local, fec0::/10
        // site-local, ff00::/8 multicast.
        || (s[0] & 0xfe00) == 0xfc00
        || (s[0] & 0xffc0) == 0xfe80
        || (s[0] & 0xffc0) == 0xfec0
        || (s[0] & 0xff00) == 0xff00
}

fn v6_public(ip: Ipv6Addr) -> bool {
    if let Some(v4) = ip.to_ipv4_mapped() {
        return v4_public(v4);
    }
    // Global unicast only, without the special-purpose blocks.
    !v6_special(ip) && (ip.segments()[0] & 0xe000) == 0x2000
}

/// Whether `ip` may be connected to: public unicast only. Loopback,
/// private, shared (CGNAT), link-local, unique local, multicast,
/// documentation (including `3fff::/20`), benchmarking, 6to4, Teredo, NAT64,
/// `ORCHIDv2`, discard-only, site-local, IPv4-compatible and -translated, and
/// the other IETF special-purpose blocks are refused, and an IPv4-mapped
/// IPv6 address is judged as its IPv4 address.
#[must_use]
pub fn is_public_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4_public(v4),
        IpAddr::V6(v6) => v6_public(v6),
    }
}

/// One node of a client-address header, as proxies write it: `192.0.2.1`,
/// `192.0.2.1:443`, `2001:db8::1`, `[2001:db8::1]` or `[2001:db8::1]:443`,
/// optionally in double quotes (an RFC 7239 `for=` value). A port on an
/// IPv6 address needs the brackets: unbracketed, every colon is the
/// address's. The relay's and the directory's rate limits read forwarded
/// addresses with this, so both bucket a client alike. `None` for anything
/// else (a name, `unknown`, an obfuscated `_node`, a bad port).
#[must_use]
pub fn parse_forwarded_node(s: &str) -> Option<IpAddr> {
    let s = s.trim().trim_matches('"');
    if let Ok(ip) = s.parse::<IpAddr>() {
        return Some(ip);
    }
    if let Some(rest) = s.strip_prefix('[') {
        let (v6, tail) = rest.split_once(']')?;
        if !(tail.is_empty() || tail.strip_prefix(':').is_some_and(is_port)) {
            return None;
        }
        return v6.parse::<Ipv6Addr>().ok().map(IpAddr::V6);
    }
    let (v4, port) = s.rsplit_once(':')?;
    if !is_port(port) {
        return None;
    }
    v4.parse::<Ipv4Addr>().ok().map(IpAddr::V4)
}

/// The client address in a forwarded-address header. Each trusted proxy
/// appends the address it saw, so the walk goes from the right through at
/// most `hops` entries, and the client is the first entry that isn't a trusted
/// proxy's address (`is_trusted`). If every entry in that window is a trusted
/// proxy's, it is the entry `hops` places from the right: a client inside a
/// trusted block can't choose its entry by prepending, and entries to the left
/// of the window are never read. A request that came through fewer proxies
/// than `hops` (an origin reachable another way) still names its client by the
/// first untrusted entry, never a leftmost one the client wrote. `values` are
/// the header's lines in order, each a comma-separated list; together they
/// count as one list. With `rfc7239` each entry is an RFC 7239 `Forwarded`
/// element (its `for=` value); otherwise it is a bare address, as
/// `X-Forwarded-For` has it. `None` when an entry met in the walk isn't an
/// address, or the header is shorter than `hops` and all of it is trusted
/// proxies (a `hops` of 0 counts as 1): the caller falls back to the
/// connecting peer. The relay's and the directory's rate limits both pick the
/// client with this; [`ForwardedClient::short_walk`] tells them when to warn.
#[must_use]
pub fn forwarded_client<'a>(
    values: impl IntoIterator<Item = &'a str>,
    rfc7239: bool,
    hops: usize,
    is_trusted: impl Fn(IpAddr) -> bool,
) -> Option<ForwardedClient> {
    let entries: Vec<&str> = values.into_iter().flat_map(|v| v.split(',')).collect();
    let hops = hops.max(1);
    let mut last = None;
    for (i, entry) in entries.iter().rev().take(hops).enumerate() {
        let node = if rfc7239 {
            forwarded_for(entry)?
        } else {
            entry.trim()
        };
        let ip = parse_forwarded_node(node)?;
        if !is_trusted(ip) {
            return Some(ForwardedClient {
                ip,
                short_walk: (i + 1 < hops).then_some(i + 1),
            });
        }
        last = Some(ip);
    }
    if entries.len() >= hops {
        last.map(|ip| ForwardedClient {
            ip,
            short_walk: None,
        })
    } else {
        None
    }
}

/// The client [`forwarded_client`] picked.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ForwardedClient {
    /// The client's address.
    pub ip: IpAddr,
    /// With more than one hop configured, the walk stopped at an untrusted
    /// entry this many places from the right, before reaching the hop count.
    /// That is how a request that came through fewer proxies than configured
    /// looks, and also how a configuration that lists only some of its hops
    /// does: the inner proxy's address is then taken for the client, and every
    /// client shares its bucket. Callers log it once, without an address.
    pub short_walk: Option<usize>,
}

/// The `for=` value of one RFC 7239 element (`for=192.0.2.1;proto=https`).
fn forwarded_for(element: &str) -> Option<&str> {
    element.split(';').find_map(|pair| {
        let (k, v) = pair.trim().split_once('=')?;
        k.trim().eq_ignore_ascii_case("for").then(|| v.trim())
    })
}

/// A TCP port in decimal: 0 to 65535, digits only.
fn is_port(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()) && s.parse::<u16>().is_ok()
}

#[cfg(test)]
mod tests {
    use serde_json::Value;

    use super::*;

    #[test]
    fn a_forwarded_node_is_an_address_with_or_without_a_port() {
        let v4: IpAddr = "192.0.2.1".parse().unwrap();
        let v6: IpAddr = "2001:db8::1".parse().unwrap();
        let mapped: IpAddr = "::ffff:192.0.2.1".parse().unwrap();
        for (node, want) in [
            ("192.0.2.1", v4),
            ("192.0.2.1:443", v4),
            (" 192.0.2.1:0 ", v4),
            ("192.0.2.1:65535", v4),
            ("2001:db8::1", v6),
            ("[2001:db8::1]", v6),
            ("[2001:db8::1]:443", v6),
            ("\"[2001:db8::1]:443\"", v6),
            ("\"192.0.2.1\"", v4),
            ("::ffff:192.0.2.1", mapped),
            ("[::ffff:192.0.2.1]:80", mapped),
        ] {
            assert_eq!(parse_forwarded_node(node), Some(want), "{node}");
        }
    }

    #[test]
    fn anything_else_is_no_node() {
        for node in [
            "",
            " ",
            "unknown",
            "_hidden",
            "example.org",
            "example.org:443",
            "192.0.2.1:",
            "192.0.2.1:http",
            "192.0.2.1:123456",
            "192.0.2.1:65536",
            "192.0.2.1:+80",
            "[2001:db8::1]:99999",
            "192.0.2.1:1:2",
            "192.0.2",
            "192.0.2.256",
            "2001:db8::1:443:x",
            "[2001:db8::1",
            "2001:db8::1]",
            "[2001:db8::1]443",
            "[2001:db8::1]:",
            "[2001:db8::1]:x",
            "[2001:db8::1]:443:1",
            "[192.0.2.1]",
            "[192.0.2.1]:443",
            "[]",
            "[]:443",
            "[2001:db8::1]]:443",
            "1:2:3:4:5:6:7:8:9",
        ] {
            assert_eq!(parse_forwarded_node(node), None, "{node:?}");
        }
    }

    #[test]
    fn an_unbracketed_v6_with_colons_is_read_as_an_address_not_a_port() {
        // `2001:db8::1:443` is a valid IPv6 address on its own; a port on an
        // IPv6 address needs the brackets (RFC 7239, RFC 3986).
        let ip: IpAddr = "2001:db8::1:443".parse().unwrap();
        assert_eq!(parse_forwarded_node("2001:db8::1:443"), Some(ip));
    }

    /// `testdata/client-entry.json`, which the relay and the directory also run.
    #[test]
    fn the_client_is_picked_from_the_right_past_trusted_proxies() {
        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../testdata/client-entry.json");
        let raw: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
        let trusted: Vec<IpAddr> = raw["trusted"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap().parse().unwrap())
            .collect();
        let cases = raw["cases"].as_array().unwrap();
        assert!(cases.len() > 25);
        for c in cases {
            let values: Vec<&str> = c["values"]
                .as_array()
                .unwrap()
                .iter()
                .map(|v| v.as_str().unwrap())
                .collect();
            let want: Option<IpAddr> = c["client"].as_str().map(|s| s.parse().unwrap());
            let hops = usize::try_from(c["hops"].as_u64().unwrap()).unwrap();
            let got = forwarded_client(
                values.iter().copied(),
                c["forwarded"].as_bool().unwrap(),
                hops,
                |ip| trusted.contains(&ip),
            );
            assert_eq!(got.map(|c| c.ip), want, "{}", c["why"]);
            let short = c["short_walk"]
                .as_u64()
                .map(|n| usize::try_from(n).unwrap());
            assert_eq!(got.and_then(|c| c.short_walk), short, "{}", c["why"]);
        }
    }

    #[test]
    fn zero_hops_counts_as_one() {
        let ip: IpAddr = "198.51.100.1".parse().unwrap();
        let pick = |trusted: bool| {
            forwarded_client(["192.0.2.1, 198.51.100.1"], false, 0, move |_| trusted).map(|c| c.ip)
        };
        assert_eq!(pick(false), Some(ip));
        // Trusting everything, one hop: the last entry.
        assert_eq!(pick(true), Some(ip));
    }

    fn cases(key: &str) -> Vec<(IpAddr, String)> {
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../testdata/public-addresses.json"
        );
        let raw: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
        raw[key]
            .as_array()
            .unwrap()
            .iter()
            .map(|c| {
                (
                    c["ip"].as_str().unwrap().parse().unwrap(),
                    c["why"].as_str().unwrap().to_owned(),
                )
            })
            .collect()
    }

    #[test]
    fn only_public_unicast_is_allowed() {
        let blocked = cases("blocked");
        let allowed = cases("allowed");
        assert!(blocked.len() > 30 && allowed.len() > 5);
        for (ip, why) in blocked {
            assert!(!is_public_ip(ip), "{ip} ({why}) must be blocked");
        }
        for (ip, why) in allowed {
            assert!(is_public_ip(ip), "{ip} ({why}) must be allowed");
        }
    }

    /// Review L5: every blocked IPv6 class is refused by its own rule, not
    /// only because it falls outside `2000::/3`, so narrowing that rule can't
    /// let one through.
    #[test]
    fn every_blocked_ipv6_class_is_named() {
        for (ip, why) in cases("blocked") {
            let IpAddr::V6(v6) = ip else { continue };
            if v6.to_ipv4_mapped().is_some() {
                continue;
            }
            assert!(v6_special(v6), "{ip} ({why}) has no rule of its own");
        }
        for (ip, why) in cases("allowed") {
            if let IpAddr::V6(v6) = ip {
                assert!(!v6_special(v6), "{ip} ({why})");
            }
        }
    }
}
