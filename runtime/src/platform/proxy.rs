//! Which proxy, if any, the relay's two clients take from the environment
//! the host opened the node with, as the Python runtime's do
//! (`runtime-relay-proxy.json`).
//!
//! The Python runtime has two relay clients with rules of their own. The
//! WebSocket ([`ws_proxy`]) is `websockets`' `proxy=True`: `get_proxy`
//! reads `urllib.request.getproxies()` (for `wss://`, the first of `wss`,
//! `socks` and `https`), skips a host `proxy_bypass` names (`NO_PROXY`, by
//! DNS suffix, with or without the port), then `parse_proxy` reads it. The
//! REST client ([`rest_proxy`]) is `httpx` with `trust_env`:
//! `get_environment_proxies` (`https`, then `all`, and `NO_PROXY` as
//! `httpx`'s own URL patterns). Both read the environment through urllib's
//! `getproxies_environment`: a lowercase variable beats its uppercase twin,
//! and `HTTP_PROXY` is forgotten when `REQUEST_METHOD` is set. A relay on
//! loopback is reached directly by both, whatever the environment
//! (`relay.on_loopback`).
//!
//! What a client can't use is a [`Choice::Refused`], never a direct
//! connection: a proxy URL its parser refuses, and a SOCKS proxy (neither
//! Python client has its SOCKS library installed, so both fail on one).

use std::collections::HashMap;
use std::fmt::{self, Write as _};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use base64::Engine as _;
use zeroize::Zeroizing;

/// The environment a choice is made from: those of its variables a choice
/// reads, in order.
#[derive(Clone, Default)]
pub struct Env {
    vars: Vec<(String, String)>,
}

impl fmt::Debug for Env {
    /// The names only: a value may hold a proxy's credentials.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_list()
            .entries(self.vars.iter().map(|(name, _)| name))
            .finish()
    }
}

impl Env {
    /// The environment of `vars`, in order. It keeps the proxy variables and
    /// `REQUEST_METHOD` only: a node holds it while it runs, and a host's
    /// other variables may be secrets.
    #[must_use]
    pub fn of<N: Into<String>, V: Into<String>>(vars: impl IntoIterator<Item = (N, V)>) -> Self {
        Self {
            vars: vars
                .into_iter()
                .map(|(n, v)| (n.into(), v.into()))
                .filter(|(name, _): &(String, String)| {
                    name == "REQUEST_METHOD" || name.to_lowercase().ends_with("_proxy")
                })
                .collect(),
        }
    }

    fn has(&self, name: &str) -> bool {
        self.vars.iter().any(|(n, _)| n == name)
    }
}

/// A proxy a client connects through.
#[derive(Clone, PartialEq, Eq)]
pub struct Proxy {
    /// `http`, `https` (TLS to the proxy itself) or a SOCKS scheme.
    pub scheme: String,
    /// Its host, lowercase; an IPv6 literal without brackets.
    pub host: String,
    /// Its port, the scheme's default when the URL names none.
    pub port: u16,
    /// The `Proxy-Authorization` value the client sends, if the URL holds
    /// credentials (`Basic …`).
    pub auth: Option<Zeroizing<String>>,
}

impl Proxy {
    /// `scheme://host:port`: what a log or an error may say of it, never
    /// its credentials.
    #[must_use]
    pub fn origin(&self) -> String {
        if self.host.contains(':') {
            format!("{}://[{}]:{}", self.scheme, self.host, self.port)
        } else {
            format!("{}://{}:{}", self.scheme, self.host, self.port)
        }
    }

    /// Whether it is a SOCKS proxy, which neither client can use.
    #[must_use]
    pub fn socks(&self) -> bool {
        self.scheme.starts_with("socks")
    }
}

impl fmt::Debug for Proxy {
    /// Its origin, and whether it has credentials: never what they are.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Self {
            scheme: _,
            host: _,
            port: _,
            auth,
        } = self;
        f.debug_struct("Proxy")
            .field("origin", &self.origin())
            .field("auth", &auth.as_ref().map(|_| "<redacted>"))
            .finish()
    }
}

/// What a client does for a relay URL.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Choice {
    /// It connects directly.
    Direct,
    /// It connects through this proxy.
    Proxy(Proxy),
    /// It can't connect: the proxy the environment names is one its parser
    /// refuses. The name of what the Python raises, never the URL.
    Refused(&'static str),
}

/// The relay's WebSocket (`RelayLink`): `websockets`' `get_proxy` and
/// `parse_proxy`, or direct for a loopback relay.
#[must_use]
pub fn ws_proxy(env: &Env, url: &str) -> Choice {
    if on_loopback(url) {
        return Choice::Direct;
    }
    let (host, port, secure) = match ws_uri(url) {
        Ok(target) => target,
        Err(raised) => return Choice::Refused(raised),
    };
    let proxies = getproxies(env);
    if proxy_bypass(&format!("{host}:{port}"), &proxies) {
        return Choice::Direct;
    }
    let order: &[&str] = if secure {
        &["wss", "socks", "https"]
    } else {
        &["ws", "socks", "https", "http"]
    };
    let Some((scheme, value)) = order
        .iter()
        .find_map(|s| proxies.get(*s).map(|v| (*s, v.clone())))
    else {
        return Choice::Direct;
    };
    let value = match value.strip_prefix("http://") {
        Some(rest) if scheme == "socks" => format!("socks5h://{rest}"),
        _ => value,
    };
    parse_proxy(&value).map_or_else(Choice::Refused, Choice::Proxy)
}

/// `websockets.uri.parse_uri`: the host, port and whether it is `wss`, or
/// the name of what it raises (urllib's `ValueError` for a bracket or port
/// it can't read).
fn ws_uri(url: &str) -> Result<(String, u16, bool), &'static str> {
    let parts = split(url).map_err(|()| "ValueError")?;
    let secure = match parts.scheme.as_str() {
        "wss" => true,
        "ws" => false,
        _ => return Err("InvalidURI"),
    };
    let host = parts.hostname().ok_or("InvalidURI")?;
    if parts.fragment.is_some_and(|f| !f.is_empty()) {
        return Err("InvalidURI");
    }
    // `parsed.port or default`: an absent port, or 0, is the default.
    let port = match parts.port().map_err(|()| "ValueError")? {
        Some(p) if p != 0 => p,
        _ => {
            if secure {
                443
            } else {
                80
            }
        }
    };
    if let (Some(_), None) = parts.userinfo() {
        return Err("InvalidURI");
    }
    if !url.is_ascii() {
        // The Python takes such a host through IDNA; none is taken here.
        return Err("InvalidURI");
    }
    Ok((host, port, secure))
}

/// The relay's REST client (`RelayRest`): `httpx`'s environment proxies,
/// or direct for a loopback relay.
#[must_use]
pub fn rest_proxy(env: &Env, url: &str) -> Choice {
    if on_loopback(url) {
        return Choice::Direct;
    }
    let mounts = match environment_proxies(env) {
        Ok(m) => m,
        Err(raised) => return Choice::Refused(raised),
    };
    let Ok(target) = HttpxUrl::parse(url) else {
        return Choice::Refused("InvalidURL");
    };
    for (pattern, proxy) in &mounts {
        if pattern.matches(&target) {
            return match proxy {
                None => Choice::Direct,
                Some(Ok(p)) => Choice::Proxy(p.clone()),
                // A port past 65535: `httpx` fails to connect to it.
                Some(Err(())) => Choice::Refused("InvalidURL"),
            };
        }
    }
    Choice::Direct
}

/// `relay.on_loopback`: `localhost` or a loopback literal, by
/// `urlsplit(url).hostname`.
fn on_loopback(url: &str) -> bool {
    let Ok(parts) = split(url) else {
        return false;
    };
    match parts.hostname() {
        Some(host) => {
            host == "localhost"
                || host.parse::<IpAddr>().is_ok_and(|ip| match ip {
                    IpAddr::V4(v4) => v4.is_loopback(),
                    IpAddr::V6(v6) => {
                        v6.is_loopback() || v6.to_ipv4_mapped().is_some_and(|v4| v4.is_loopback())
                    }
                })
        }
        _ => false,
    }
}

/// `urllib.request.getproxies_environment`.
fn getproxies(env: &Env) -> HashMap<String, String> {
    let mut proxies = HashMap::new();
    let mut seen = Vec::new();
    for (name, value) in &env.vars {
        let chars: Vec<char> = name.chars().collect();
        let n = chars.len();
        if n > 5
            && chars[n - 6] == '_'
            && chars[n - 5..].iter().collect::<String>().to_lowercase() == "proxy"
        {
            let proxy_name = chars[..n - 6].iter().collect::<String>().to_lowercase();
            if !value.is_empty() {
                proxies.insert(proxy_name.clone(), value.clone());
            }
            seen.push((name, value, proxy_name));
        }
    }
    // CVE-2016-1000110: a CGI script's HTTP_PROXY may come from the client.
    if env.has("REQUEST_METHOD") {
        proxies.remove("http");
    }
    for (name, value, proxy_name) in seen {
        if name.ends_with("_proxy") {
            if value.is_empty() {
                proxies.remove(&proxy_name);
            } else {
                proxies.insert(proxy_name, value.clone());
            }
        }
    }
    proxies
}

/// `urllib.request.proxy_bypass_environment(host)`: `NO_PROXY`'s DNS
/// suffixes, each matched with and without `host`'s port.
fn proxy_bypass(host: &str, proxies: &HashMap<String, String>) -> bool {
    let Some(no_proxy) = proxies.get("no") else {
        return false;
    };
    if no_proxy == "*" {
        return true;
    }
    let host = host.to_lowercase();
    let hostonly = split_port(&host);
    for name in no_proxy.split(',') {
        let name = name.trim();
        if name.is_empty() {
            continue;
        }
        let name = name.trim_start_matches('.').to_lowercase();
        if hostonly == name || host == name {
            return true;
        }
        let dotted = format!(".{name}");
        if hostonly.ends_with(&dotted) || host.ends_with(&dotted) {
            return true;
        }
    }
    false
}

/// `urllib.parse._splitport(host)[0]`: `host` without a `:digits` at its
/// end (the last colon, digits after it, at least one).
fn split_port(host: &str) -> &str {
    match host.rsplit_once(':') {
        Some((before, port)) if !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()) => {
            before
        }
        _ => host,
    }
}

/// `urllib.parse.urlsplit`'s scheme, netloc, path, query and fragment.
struct Split<'a> {
    scheme: String,
    netloc: Option<&'a str>,
    path: &'a str,
    query: Option<&'a str>,
    fragment: Option<&'a str>,
}

/// `urllib.parse.urlsplit` (for the URLs here: no control characters).
fn split(url: &str) -> Result<Split<'_>, ()> {
    if url.chars().any(char::is_control) {
        return Err(());
    }
    let mut rest = url.trim_start_matches(|c: char| c <= ' ');
    let mut scheme = String::new();
    if let Some(i) = rest.find(':') {
        let head = &rest[..i];
        if i > 0
            && head.starts_with(|c: char| c.is_ascii_alphabetic())
            && head
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'))
        {
            scheme = head.to_ascii_lowercase();
            rest = &rest[i + 1..];
        }
    }
    let mut netloc = None;
    if let Some(after) = rest.strip_prefix("//") {
        let end = after.find(['/', '?', '#']).unwrap_or(after.len());
        let n = &after[..end];
        if n.contains('[') != n.contains(']') {
            return Err(());
        }
        netloc = Some(n);
        rest = &after[end..];
    }
    let mut fragment = None;
    if let Some((before, frag)) = rest.split_once('#') {
        rest = before;
        fragment = Some(frag);
    }
    let mut query = None;
    if let Some((before, q)) = rest.split_once('?') {
        rest = before;
        query = Some(q);
    }
    Ok(Split {
        scheme,
        netloc,
        path: rest,
        query,
        fragment,
    })
}

impl Split<'_> {
    /// The host and port after the userinfo, as `.hostname` and `.port`
    /// partition them: inside brackets, or up to the first colon.
    fn host_and_port(&self) -> Option<(&str, &str)> {
        let info = self.netloc?;
        let info = info.rsplit_once('@').map_or(info, |(_, h)| h);
        Some(match info.split_once('[') {
            Some((_, bracketed)) => {
                let (host, after) = bracketed.split_once(']').unwrap_or((bracketed, ""));
                (host, after.split_once(':').map_or("", |(_, p)| p))
            }
            None => info.split_once(':').unwrap_or((info, "")),
        })
    }

    /// `.hostname`: lowercase, without brackets or port; `None` when empty.
    fn hostname(&self) -> Option<String> {
        self.host_and_port()
            .map(|(h, _)| h)
            .filter(|h| !h.is_empty())
            .map(str::to_lowercase)
    }

    /// `.port`: `None` when absent or empty, an error unless it is a number
    /// of at most 65535.
    fn port(&self) -> Result<Option<u16>, ()> {
        let Some((_, port)) = self.host_and_port() else {
            return Ok(None);
        };
        if port.is_empty() {
            return Ok(None);
        }
        if !port.bytes().all(|b| b.is_ascii_digit()) {
            return Err(());
        }
        port.parse::<u16>().map(Some).map_err(|_| ())
    }

    /// `.username` and `.password`, as written (not yet unquoted).
    fn userinfo(&self) -> (Option<&str>, Option<&str>) {
        match self.netloc.and_then(|n| n.rsplit_once('@')) {
            Some((info, _)) => match info.split_once(':') {
                Some((u, p)) => (Some(u), Some(p)),
                None => (Some(info), None),
            },
            None => (None, None),
        }
    }
}

/// `websockets.proxy.parse_proxy`: the proxy, or the name of what it
/// raises (`InvalidProxy`, or urllib's `ValueError`).
fn parse_proxy(proxy: &str) -> Result<Proxy, &'static str> {
    const INVALID: &str = "InvalidProxy";
    if !proxy.is_ascii() {
        // The Python takes such a host through IDNA; none is taken here.
        return Err(INVALID);
    }
    // urllib's own `ValueError` for a bracket or a port it can't read.
    let parts = split(proxy).map_err(|()| "ValueError")?;
    let scheme = parts.scheme.as_str();
    if !matches!(
        scheme,
        "socks5h" | "socks5" | "socks4a" | "socks4" | "https" | "http"
    ) {
        return Err(INVALID);
    }
    let host = parts.hostname().ok_or(INVALID)?;
    // `urlparse` moves a `;params` off the path; the path left is checked.
    let path = parts.path.split(';').next().unwrap_or_default();
    if !matches!(path, "" | "/") || parts.query.is_some_and(|q| !q.is_empty()) {
        return Err(INVALID);
    }
    if parts.fragment.is_some_and(|f| !f.is_empty()) {
        return Err(INVALID);
    }
    let port = parts
        .port()
        .map_err(|()| "ValueError")?
        .unwrap_or(if scheme == "https" { 443 } else { 80 });
    let auth = match parts.userinfo() {
        (None, _) => None,
        (Some(_), None) => return Err(INVALID),
        (Some(user), Some(password)) => {
            // `errors="strict"`: a UnicodeDecodeError, a ValueError.
            let user = unquote_strict(user).ok_or("ValueError")?;
            let password = unquote_strict(password).ok_or("ValueError")?;
            Some(basic(&user, &password))
        }
    };
    Ok(Proxy {
        scheme: scheme.to_owned(),
        host,
        port,
        auth,
    })
}

/// `Basic base64(user:password)`.
fn basic(user: &str, password: &str) -> Zeroizing<String> {
    let pair = Zeroizing::new(format!("{user}:{password}"));
    Zeroizing::new(format!(
        "Basic {}",
        base64::engine::general_purpose::STANDARD.encode(pair.as_bytes())
    ))
}

/// `urllib.parse.unquote(s, errors="strict")`: `%XX` decoded, the bytes
/// UTF-8; `None` where that raises.
fn unquote_strict(s: &str) -> Option<Zeroizing<String>> {
    let bytes = percent_decode(s);
    String::from_utf8(bytes.to_vec()).ok().map(Zeroizing::new)
}

/// `%XX` sequences decoded; any other `%` kept as it is.
fn percent_decode(s: &str) -> Zeroizing<Vec<u8>> {
    let b = s.as_bytes();
    let mut out = Zeroizing::new(Vec::with_capacity(b.len()));
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%'
            && i + 2 < b.len()
            && let (Some(h), Some(l)) = (hex(b[i + 1]), hex(b[i + 2]))
        {
            out.push(h << 4 | l);
            i += 3;
            continue;
        }
        out.push(b[i]);
        i += 1;
    }
    out
}

fn hex(b: u8) -> Option<u8> {
    char::from(b)
        .to_digit(16)
        .and_then(|d| u8::try_from(d).ok())
}

/// `httpx._utils.get_environment_proxies`, then the client's mounts: each
/// pattern with its proxy (`None`: direct), most specific first. The name
/// of what building them raises, where it does.
/// A proxy whose port is past 65535 is kept as `Err`: `httpx` takes it, and
/// fails only once a request goes through it.
type Mounted = Option<Result<Proxy, ()>>;

fn environment_proxies(env: &Env) -> Result<Vec<(Pattern, Mounted)>, &'static str> {
    let info = getproxies(env);
    let mut keys: Vec<(String, Option<String>)> = Vec::new();
    for scheme in ["http", "https", "all"] {
        if let Some(value) = info.get(scheme).filter(|v| !v.is_empty()) {
            let url = if value.contains("://") {
                value.clone()
            } else {
                format!("http://{value}")
            };
            keys.push((format!("{scheme}://"), Some(url)));
        }
    }
    for host in info.get("no").map_or("", String::as_str).split(',') {
        let host = host.trim();
        if host == "*" {
            return Ok(Vec::new());
        }
        if host.is_empty() {
            continue;
        }
        let key = if host.contains("://") {
            host.to_owned()
        } else if ipv4_hostname(host) {
            format!("all://{host}")
        } else if ipv6_hostname(host) {
            format!("all://[{host}]")
        } else if host.to_lowercase() == "localhost" {
            format!("all://{host}")
        } else {
            format!("all://*{host}")
        };
        // A later key replaces an earlier one's proxy, in its place.
        match keys.iter_mut().find(|(k, _)| *k == key) {
            Some(slot) => slot.1 = None,
            None => keys.push((key, None)),
        }
    }
    // `_get_proxy_map`: every proxy is read before any pattern.
    let mut proxies = Vec::new();
    for (_, url) in &keys {
        proxies.push(match url {
            Some(url) => Some(httpx_proxy(url)?),
            None => None,
        });
    }
    let mut mounts = Vec::new();
    for ((key, _), proxy) in keys.into_iter().zip(proxies) {
        let pattern = Pattern::parse(&key).map_err(|()| "InvalidURL")?;
        if proxy
            .as_ref()
            .is_some_and(|p| p.as_ref().is_ok_and(Proxy::socks))
        {
            return Err("ImportError");
        }
        mounts.push((pattern, proxy));
    }
    // `dict(sorted(...))`: stable, by priority.
    mounts.sort_by_key(|(p, _)| p.priority());
    Ok(mounts)
}

/// `httpx._utils.is_ipv4_hostname`.
fn ipv4_hostname(host: &str) -> bool {
    host.split('/')
        .next()
        .is_some_and(|h| h.parse::<Ipv4Addr>().is_ok())
}

/// `httpx._utils.is_ipv6_hostname`.
fn ipv6_hostname(host: &str) -> bool {
    host.split('/')
        .next()
        .is_some_and(|h| h.parse::<Ipv6Addr>().is_ok())
}

/// `httpx.Proxy(url)`: the scheme checked, the credentials taken off the
/// URL into the `Proxy-Authorization` it sends.
fn httpx_proxy(url: &str) -> Result<Result<Proxy, ()>, &'static str> {
    let parsed = HttpxUrl::parse(url).map_err(|()| "InvalidURL")?;
    if !matches!(
        parsed.scheme.as_str(),
        "http" | "https" | "socks5" | "socks5h"
    ) {
        return Err("ValueError");
    }
    let (user, password) = parsed
        .userinfo
        .split_once(':')
        .unwrap_or((&parsed.userinfo, ""));
    let user = lossy_unquote(user);
    let password = lossy_unquote(password);
    let auth = (!user.is_empty() || !password.is_empty()).then(|| basic(&user, &password));
    // `httpx` keeps a port past 65535 and fails to connect to it; it is
    // refused here, once chosen, before anything is dialled.
    let port = match parsed.port {
        Some(p) => match u16::try_from(p) {
            Ok(p) => p,
            Err(_) => return Ok(Err(())),
        },
        None => {
            if parsed.scheme == "https" {
                443
            } else {
                80
            }
        }
    };
    Ok(Ok(Proxy {
        scheme: parsed.scheme,
        host: parsed.host,
        port,
        auth,
    }))
}

/// `httpx._urlparse.unquote`: `%XX` decoded, the bytes read as UTF-8.
fn lossy_unquote(s: &str) -> Zeroizing<String> {
    Zeroizing::new(String::from_utf8_lossy(&percent_decode(s)).into_owned())
}

/// What `httpx.URL` keeps of a URL here.
struct HttpxUrl {
    scheme: String,
    userinfo: String,
    host: String,
    /// `None` when absent or the scheme's default; any number, as
    /// `httpx`'s `int(port)` takes it.
    port: Option<u64>,
}

impl HttpxUrl {
    /// `httpx._urlparse.urlparse`, for the URLs and patterns here.
    fn parse(url: &str) -> Result<Self, ()> {
        if url.chars().any(|c| c.is_ascii() && (c.is_ascii_control())) || url.len() > 65_536 {
            return Err(());
        }
        // `(?:(?P<scheme>([a-zA-Z][a-zA-Z0-9+.-]*)?):)?`: the scheme may be
        // empty, its colon still taken.
        let (scheme, rest) = match url.find(':') {
            Some(i)
                if i == 0
                    || (url[..i].starts_with(|c: char| c.is_ascii_alphabetic())
                        && url[..i].chars().all(|c| {
                            c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.')
                        })) =>
            {
                (url[..i].to_ascii_lowercase(), &url[i + 1..])
            }
            _ => (String::new(), url),
        };
        let authority = match rest.strip_prefix("//") {
            Some(after) => &after[..after.find(['/', '?', '#']).unwrap_or(after.len())],
            None => "",
        };
        // `(?:(?P<userinfo>.*)@)?`: up to the last `@`.
        let (userinfo, hostport) = authority.rsplit_once('@').unwrap_or(("", authority));
        // `(\[.*\]|[^:@]*)`, then `:?` and the rest as the port.
        let (host, port) = if hostport.starts_with('[') {
            match hostport.rfind(']') {
                Some(end) => {
                    let after = &hostport[end + 1..];
                    (&hostport[..=end], after.strip_prefix(':').unwrap_or(after))
                }
                None => split_host(hostport),
            }
        } else {
            split_host(hostport)
        };
        let host = encode_host(host)?;
        let port = if port.is_empty() {
            None
        } else {
            if !port.bytes().all(|b| b.is_ascii_digit()) {
                return Err(());
            }
            let n: u64 = port.parse().map_err(|_| ())?;
            let default = match scheme.as_str() {
                "ftp" => Some(21),
                "http" | "ws" => Some(80),
                "https" | "wss" => Some(443),
                _ => None,
            };
            (default != Some(n)).then_some(n)
        };
        Ok(Self {
            scheme,
            userinfo: userinfo.to_owned(),
            host,
            port,
        })
    }
}

/// `[^:@]*`, then `:?` and the rest.
fn split_host(hostport: &str) -> (&str, &str) {
    let end = hostport.find([':', '@']).unwrap_or(hostport.len());
    let after = &hostport[end..];
    (&hostport[..end], after.strip_prefix(':').unwrap_or(after))
}

/// `httpx._urlparse.encode_host`.
fn encode_host(host: &str) -> Result<String, ()> {
    if host.is_empty() {
        return Ok(String::new());
    }
    let ipv4_style = {
        let parts: Vec<&str> = host.split('.').collect();
        parts.len() == 4
            && parts
                .iter()
                .all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))
    };
    if ipv4_style {
        return host
            .parse::<Ipv4Addr>()
            .map(|_| host.to_owned())
            .map_err(|_| ());
    }
    if host.starts_with('[') && host.ends_with(']') && host.len() >= 2 {
        let inner = &host[1..host.len() - 1];
        return inner
            .parse::<Ipv6Addr>()
            .map(|_| inner.to_owned())
            .map_err(|_| ());
    }
    if !host.is_ascii() {
        // The Python takes it through IDNA; none is taken here.
        return Err(());
    }
    let mut out = String::new();
    for c in host.to_ascii_lowercase().chars() {
        if c.is_ascii_alphanumeric() || "-._~!$&'()*+,;=\"`{}%|\\".contains(c) {
            out.push(c);
        } else {
            let _ = write!(out, "%{:02X}", u32::from(c));
        }
    }
    Ok(out)
}

/// `httpx._utils.URLPattern`.
struct Pattern {
    scheme: String,
    host: String,
    port: Option<u64>,
    /// How the host is matched: exactly, a subdomain only (`*.`), or the
    /// domain or a subdomain (`*`).
    matcher: HostMatch,
}

enum HostMatch {
    Any,
    Exact(String),
    SubdomainOf(String),
    DomainOrSubdomainOf(String),
}

impl Pattern {
    fn parse(pattern: &str) -> Result<Self, ()> {
        let url = HttpxUrl::parse(pattern)?;
        let scheme = if url.scheme == "all" {
            String::new()
        } else {
            url.scheme
        };
        let matcher = if url.host.is_empty() || url.host == "*" {
            HostMatch::Any
        } else if let Some(domain) = url.host.strip_prefix("*.") {
            HostMatch::SubdomainOf(domain.to_owned())
        } else if let Some(domain) = url.host.strip_prefix('*') {
            HostMatch::DomainOrSubdomainOf(domain.to_owned())
        } else {
            HostMatch::Exact(url.host.clone())
        };
        let host = if url.host == "*" {
            String::new()
        } else {
            url.host
        };
        Ok(Self {
            scheme,
            host,
            port: url.port,
            matcher,
        })
    }

    fn matches(&self, other: &HttpxUrl) -> bool {
        if !self.scheme.is_empty() && self.scheme != other.scheme {
            return false;
        }
        {
            let host = other.host.as_str();
            let ok = match &self.matcher {
                HostMatch::Any => true,
                HostMatch::Exact(h) => host == h,
                HostMatch::SubdomainOf(d) => {
                    host.len() > d.len() + 1
                        && host.ends_with(d.as_str())
                        && host[..host.len() - d.len()].ends_with('.')
                }
                HostMatch::DomainOrSubdomainOf(d) => {
                    host == d
                        || (host.len() > d.len() + 1
                            && host.ends_with(d.as_str())
                            && host[..host.len() - d.len()].ends_with('.'))
                }
            };
            if !ok {
                return false;
            }
        }
        self.port.is_none() || self.port == other.port
    }

    /// Ports first, then longer hosts, then longer schemes.
    fn priority(&self) -> (u8, isize, isize) {
        (
            u8::from(self.port.is_none()),
            -isize::try_from(self.host.len()).unwrap_or(isize::MAX),
            -isize::try_from(self.scheme.len()).unwrap_or(isize::MAX),
        )
    }
}

#[cfg(test)]
impl Choice {
    /// The proxy chosen, if it is one.
    pub(crate) fn proxy(self) -> Option<Proxy> {
        match self {
            Self::Proxy(p) => Some(p),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{Choice, Env, HttpxUrl, encode_host, rest_proxy, split, split_port, ws_proxy};

    /// The parsers' refusals that no relay URL reaches: a control character,
    /// a URL past `httpx`'s length, a bracket left open, a host that isn't
    /// ASCII (the Python takes it through IDNA, which isn't taken here).
    #[test]
    fn the_parsers_refuse_what_the_python_refuses() {
        assert!(split("wss://relay.example.org/\n").is_err());
        assert!(split("wss://[::1/x").is_err());
        assert!(HttpxUrl::parse("https://relay.example.org/\t").is_err());
        assert!(HttpxUrl::parse(&format!("https://{}", "a".repeat(65_536))).is_err());
        assert!(HttpxUrl::parse("https://[::1/x").is_err());
        assert!(encode_host("relais.example.côte").is_err());
        assert_eq!(encode_host("Relay Example").unwrap(), "relay%20example");
        // No authority: a host of nothing.
        let bare = HttpxUrl::parse("https:relay.example.org").unwrap();
        assert_eq!((bare.scheme.as_str(), bare.host.as_str()), ("https", ""));
        // `_splitport` takes a port only when it is digits.
        assert_eq!(split_port("relay.example.org:443"), "relay.example.org");
        assert_eq!(split_port("relay.example.org:"), "relay.example.org:");
        assert_eq!(split_port("relay.example.org"), "relay.example.org");
        // What `parse_uri` refuses: another scheme, a user name without a
        // password; a plain `ws://` relay off loopback is on port 80.
        let none = Env::default();
        assert_eq!(
            ws_proxy(&none, "https://relay.example.org"),
            Choice::Refused("InvalidURI")
        );
        assert_eq!(
            ws_proxy(&none, "wss://u@relay.example.org"),
            Choice::Refused("InvalidURI")
        );
        let bypassed = Env::of([
            ("WS_PROXY", "http://proxy.example.org:3128"),
            ("NO_PROXY", "relay.example.org:80"),
        ]);
        assert_eq!(ws_proxy(&bypassed, "ws://relay.example.org").proxy(), None);
        // A scheme of characters a scheme can't hold is none; a URL
        // without one has no port either.
        let odd = split("a b:c").unwrap();
        assert_eq!((odd.scheme.as_str(), odd.path), ("", "a b:c"));
        assert_eq!(split("relay").unwrap().port(), Ok(None));
        let plain = HttpxUrl::parse("relay.example.org").unwrap();
        assert_eq!((plain.scheme.as_str(), plain.host.as_str()), ("", ""));
        // A non-ASCII relay URL or proxy isn't taken through IDNA here.
        let env = Env::of([("HTTPS_PROXY", "http://pröxy.example.org:3128")]);
        assert_eq!(
            ws_proxy(&env, "wss://relais.example.côte"),
            Choice::Refused("InvalidURI")
        );
        assert_eq!(
            ws_proxy(&env, "wss://relay.example.org"),
            Choice::Refused("InvalidProxy")
        );
        assert_eq!(
            rest_proxy(&env, "https://relay.example.org"),
            Choice::Refused("InvalidURL")
        );
    }

    /// What a proxy or an environment shows in a log is its origin and
    /// the variables' names: never a credential.
    #[test]
    fn debug_output_names_the_proxy_never_its_credentials() {
        let secret = "s3cr3t-word";
        let env = Env::of([(
            "HTTPS_PROXY",
            format!("http://user:{secret}@[2001:db8::2]:3128"),
        )]);
        let shown = format!("{env:?}");
        assert_eq!(shown, r#"["HTTPS_PROXY"]"#);
        for choice in [
            ws_proxy(&env, "wss://relay.example.org"),
            rest_proxy(&env, "https://relay.example.org"),
        ] {
            let proxy = choice.proxy().expect("a proxy");
            assert_eq!(proxy.origin(), "http://[2001:db8::2]:3128");
            let shown = format!("{proxy:?}");
            assert!(
                !shown.contains(secret) && !shown.contains("user"),
                "{shown}"
            );
            assert!(shown.contains("<redacted>"), "{shown}");
        }
    }

    /// Only what a choice reads is kept: a host's environment holds other
    /// secrets.
    #[test]
    fn only_the_proxy_variables_are_kept() {
        let env = Env::of([
            ("PATH", "/usr/bin"),
            ("HTTPS_PROXY", "http://proxy.example.org"),
            ("API_TOKEN", "x"),
            ("no_proxy", "localhost"),
            ("REQUEST_METHOD", "GET"),
        ]);
        assert_eq!(
            format!("{env:?}"),
            r#"["HTTPS_PROXY", "no_proxy", "REQUEST_METHOD"]"#
        );
    }
}
