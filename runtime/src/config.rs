//! The runtime's configuration (`agentconnect.config`): the typed config,
//! its defaults and its validation, from a config file's tables, the
//! environment and the file's facts. `testdata/runtime-config.json` holds
//! what the Python runtime makes of the same inputs, and this module must
//! make the same: every field, and every refusal with the Python's message.
//!
//! The file's facts are its path and whether root owned it as it was read
//! (`config_root_owned`): a relative path value is taken from the file's
//! directory, except in a root-owned file, which takes absolute paths only
//! (its directory may be one the agent can write).
//!
//! Not here yet: reading the file and deciding whether root owns it (the
//! Python's `_read_file`), and the TOML parser; the caller hands over the
//! parsed tables. `~` expands from the given environment's `HOME`, and only
//! as `~` or `~/…` (the Python also looks up `~user`).

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::net::IpAddr;
use std::path::{Component, Path, PathBuf};

use agentconnect_core::encoding::b64;
use agentconnect_core::listing::MAX_DIRECTORY_KEYS;
use serde_json::{Map, Value, json};

use crate::policy::{KNOBS, Settings};
use crate::retention::{
    DEFAULT_EVENT_RETENTION_DAYS, FEED_RETENTION_SECS, MAX_EVENT_RETENTION_DAYS,
};

/// The config's environment: `AC_RELAY_URL`, `AC_RELAY_HOST`,
/// `AC_DATA_DIR`, the XDG homes and `HOME`.
pub type Environ = BTreeMap<String, String>;

/// A config the Python runtime would refuse, with its message.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{0}")]
pub struct ConfigError(pub String);

type Result<T> = std::result::Result<T, ConfigError>;

fn refuse<T>(msg: impl Into<String>) -> Result<T> {
    Err(ConfigError(msg.into()))
}

/// The keystores (`daemon.keystore`).
pub const KEYSTORES: [&str; 3] = ["auto", "keyring", "file"];
/// The adapters a group may deliver to (`daemon.adapters`).
pub const ADAPTER_NAMES: [&str; 4] = ["webhook", "sse", "mcp", "a2a"];
const MIN_DOOR_LIFETIME_SECS: i64 = 7200;
const MAX_OUTGOING_KNOCKS: i64 = 8;
const MAX_KNOCKS_PER_HOUR: i64 = 20;
#[allow(clippy::cast_possible_wrap)] // far below i64::MAX
const MAX_PENDING_KNOCKS_PER_DOOR: i64 = crate::policy::MAX_PENDING_KNOCKS as i64;
pub(crate) const MAX_KNOCKS_OPENED_PER_MINUTE: i64 = 10;
const DEFAULT_KNOCK_FAILURES_PER_HOUR: i64 = 10;
pub(crate) const MAX_KNOCK_FAILURES_PER_HOUR: i64 = 100;
const MIN_LEDGER_CAPACITY: i64 = 1024;
pub(crate) const MIN_JOIN_LEDGER_PER_INVITE: i64 = 64;
const MAX_JOIN_LEDGER_PER_INVITE: i64 = 1024;
const MAX_PENDING_JOINS_PER_INVITE: i64 = 32;
const MAX_FAILED_JOINS_PER_INVITE: i64 = 16;
const MIN_LEAVE_TIMEOUT_SECS: i64 = 3600;
const MAX_LEAVE_TIMEOUT_SECS: i64 = 7 * 86_400;
const MAX_CONTEXT_MESSAGES: i64 = 100;
const MAX_AUDIT_RETENTION_DAYS: i64 = 365;
pub(crate) const DEFAULT_AUDIT_RETENTION_DAYS: i64 = 30;
const MIN_TRANSCRIPT_BYTES: i64 = 1024 * 1024;
const DEFAULT_TRANSCRIPT_MAX_BYTES: i64 = 64 * 1024 * 1024;
pub(crate) const DEFAULT_AUDIT_GROUP_ROWS: i64 = 20_000;
pub(crate) const DEFAULT_AUDIT_SENDER_ROWS: i64 = 2000;
const NEVER_AUTO: &str = "auto_approve isn't a key of [{table}]: publishing a listing and \
                          approving a knock always need a human";

#[allow(clippy::cast_possible_wrap)] // both are far below i64::MAX
const MAX_DOOR_LIFETIME_SECS: i64 = agentconnect_core::listing::MAX_DOOR_LIFETIME_SECS as i64;
#[allow(clippy::cast_possible_wrap)]
const DEFAULT_LEDGER_CAPACITY: i64 = agentconnect_core::ledger::DEFAULT_LEDGER_CAPACITY as i64;

/// A directory this runtime may list in (`[[directory]]`, ADR-006).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DirectoryConfig {
    /// Its canonical host.
    pub host: String,
    /// The operator's pinned keys (`DK.pub`), one or two.
    pub keys: Vec<[u8; 32]>,
    /// Its base URL.
    pub url: String,
}

/// The runtime's configuration: the Python's `Config`, field for field.
#[derive(Clone, PartialEq)]
#[allow(missing_docs, clippy::struct_excessive_bools)] // the docs are docs/config.md
pub struct Config {
    pub relay_url: String,
    pub relay_host: String,
    pub data_dir: PathBuf,
    pub display_name: String,
    pub default_adapter: String,
    pub adapters: Vec<String>,
    pub keystore: String,
    pub event_retention_days: i64,
    pub auto_approve: bool,
    pub api_socket: Option<PathBuf>,
    pub api_tcp_port: i64,
    pub relay_rest_url: Option<String>,
    pub webhook_url: Option<String>,
    pub webhook_socket: Option<PathBuf>,
    pub webhook_restricted_socket: Option<PathBuf>,
    pub webhook_allow_remote: bool,
    pub webhook_timeout: i64,
    pub sse_retention: i64,
    pub sdk_handler_timeout: i64,
    pub a2a_local_agent_url: Option<String>,
    pub a2a_local_agent_socket: Option<PathBuf>,
    pub a2a_restricted_socket: Option<PathBuf>,
    pub a2a_local_agent_token_file: Option<PathBuf>,
    pub a2a_card_keys_file: Option<PathBuf>,
    pub a2a_facade_port: i64,
    pub a2a_facade_socket: Option<PathBuf>,
    pub a2a_context_messages: i64,
    pub a2a_frame_text: bool,
    pub a2a_reply_timeout: i64,
    pub isolation: bool,
    pub isolation_agent_dir: PathBuf,
    pub isolation_group: String,
    pub isolation_agent_users: Vec<String>,
    pub isolation_human_users: Vec<String>,
    pub isolation_restricted_users: Vec<String>,
    pub isolation_restricted_dir: PathBuf,
    pub isolation_restricted_group: String,
    pub directories: Vec<DirectoryConfig>,
    pub listing_card_file: PathBuf,
    pub listing_token_file: PathBuf,
    pub listing_door_lifetime_secs: i64,
    pub knock_agent_may_knock: bool,
    pub knock_domain_check: bool,
    /// `knock_<key>` for each of the `[knock]` limits, in the Python's order.
    pub knock_limits: Vec<(&'static str, i64)>,
    pub groups_leave_timeout_secs: i64,
    pub groups_cleanup_departed_roles: bool,
    pub config_root_owned: bool,
    /// The safety policy's defaults (`[policy]`, `policy_<knob>`), by knob.
    pub policy_knobs: BTreeMap<&'static str, Value>,
    /// The other `[policy]` integers, `policy_<key>`.
    pub policy_limits: Vec<(&'static str, i64)>,
}

// A configured URL may carry a password or a token (the relay's userinfo
// or query, a callback's query): each prints as its origin only. Every
// field is taken apart, so a new one doesn't compile until it is printed
// here.
impl std::fmt::Debug for Config {
    #[allow(clippy::too_many_lines)] // one line a field
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        use crate::redact::Origin;
        let Self {
            relay_url,
            relay_host,
            data_dir,
            display_name,
            default_adapter,
            adapters,
            keystore,
            event_retention_days,
            auto_approve,
            api_socket,
            api_tcp_port,
            relay_rest_url,
            webhook_url,
            webhook_socket,
            webhook_restricted_socket,
            webhook_allow_remote,
            webhook_timeout,
            sse_retention,
            sdk_handler_timeout,
            a2a_local_agent_url,
            a2a_local_agent_socket,
            a2a_restricted_socket,
            a2a_local_agent_token_file,
            a2a_card_keys_file,
            a2a_facade_port,
            a2a_facade_socket,
            a2a_context_messages,
            a2a_frame_text,
            a2a_reply_timeout,
            isolation,
            isolation_agent_dir,
            isolation_group,
            isolation_agent_users,
            isolation_human_users,
            isolation_restricted_users,
            isolation_restricted_dir,
            isolation_restricted_group,
            directories,
            listing_card_file,
            listing_token_file,
            listing_door_lifetime_secs,
            knock_agent_may_knock,
            knock_domain_check,
            knock_limits,
            groups_leave_timeout_secs,
            groups_cleanup_departed_roles,
            config_root_owned,
            policy_knobs,
            policy_limits,
        } = self;
        f.debug_struct("Config")
            .field("relay_url", &Origin(relay_url))
            .field("relay_host", relay_host)
            .field("data_dir", data_dir)
            .field("display_name", display_name)
            .field("default_adapter", default_adapter)
            .field("adapters", adapters)
            .field("keystore", keystore)
            .field("event_retention_days", event_retention_days)
            .field("auto_approve", auto_approve)
            .field("api_socket", api_socket)
            .field("api_tcp_port", api_tcp_port)
            .field("relay_rest_url", &relay_rest_url.as_deref().map(Origin))
            .field("webhook_url", &webhook_url.as_deref().map(Origin))
            .field("webhook_socket", webhook_socket)
            .field("webhook_restricted_socket", webhook_restricted_socket)
            .field("webhook_allow_remote", webhook_allow_remote)
            .field("webhook_timeout", webhook_timeout)
            .field("sse_retention", sse_retention)
            .field("sdk_handler_timeout", sdk_handler_timeout)
            .field(
                "a2a_local_agent_url",
                &a2a_local_agent_url.as_deref().map(Origin),
            )
            .field("a2a_local_agent_socket", a2a_local_agent_socket)
            .field("a2a_restricted_socket", a2a_restricted_socket)
            .field("a2a_local_agent_token_file", a2a_local_agent_token_file)
            .field("a2a_card_keys_file", a2a_card_keys_file)
            .field("a2a_facade_port", a2a_facade_port)
            .field("a2a_facade_socket", a2a_facade_socket)
            .field("a2a_context_messages", a2a_context_messages)
            .field("a2a_frame_text", a2a_frame_text)
            .field("a2a_reply_timeout", a2a_reply_timeout)
            .field("isolation", isolation)
            .field("isolation_agent_dir", isolation_agent_dir)
            .field("isolation_group", isolation_group)
            .field("isolation_agent_users", isolation_agent_users)
            .field("isolation_human_users", isolation_human_users)
            .field("isolation_restricted_users", isolation_restricted_users)
            .field("isolation_restricted_dir", isolation_restricted_dir)
            .field("isolation_restricted_group", isolation_restricted_group)
            .field("directories", directories)
            .field("listing_card_file", listing_card_file)
            .field("listing_token_file", listing_token_file)
            .field("listing_door_lifetime_secs", listing_door_lifetime_secs)
            .field("knock_agent_may_knock", knock_agent_may_knock)
            .field("knock_domain_check", knock_domain_check)
            .field("knock_limits", knock_limits)
            .field("groups_leave_timeout_secs", groups_leave_timeout_secs)
            .field(
                "groups_cleanup_departed_roles",
                groups_cleanup_departed_roles,
            )
            .field("config_root_owned", config_root_owned)
            .field("policy_knobs", policy_knobs)
            .field("policy_limits", policy_limits)
            .finish()
    }
}

/// The `[knock]` integer keys: (default, lowest, highest). The highest is
/// the SPEC's limit, so a setting can only tighten it.
const KNOCK_LIMITS: [(&str, i64, i64, i64); 6] = [
    ("max_outgoing", MAX_OUTGOING_KNOCKS, 1, MAX_OUTGOING_KNOCKS),
    ("per_hour", MAX_KNOCKS_PER_HOUR, 1, MAX_KNOCKS_PER_HOUR),
    (
        "max_pending_per_door",
        MAX_PENDING_KNOCKS_PER_DOOR,
        1,
        MAX_PENDING_KNOCKS_PER_DOOR,
    ),
    (
        "opened_per_door_per_minute",
        MAX_KNOCKS_OPENED_PER_MINUTE,
        1,
        MAX_KNOCKS_OPENED_PER_MINUTE,
    ),
    (
        "failures_per_sender_per_hour",
        DEFAULT_KNOCK_FAILURES_PER_HOUR,
        1,
        MAX_KNOCK_FAILURES_PER_HOUR,
    ),
    (
        "ledger_capacity",
        DEFAULT_LEDGER_CAPACITY,
        MIN_LEDGER_CAPACITY,
        DEFAULT_LEDGER_CAPACITY,
    ),
];

// -- Python's spellings ------------------------------------------------------------

/// A string as Python's `repr` writes it (the config's messages quote values
/// with `!r`). The Python binding finds the values an error quotes this way.
#[must_use]
pub fn py_repr(s: &str) -> String {
    let quote = if s.contains('\'') && !s.contains('"') {
        '"'
    } else {
        '\''
    };
    let mut out = String::from(quote);
    for c in s.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c == quote => {
                out.push('\\');
                out.push(c);
            }
            c if (c as u32) < 0x20 || c as u32 == 0x7f => {
                let _ = write!(out, "\\x{:02x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push(quote);
    out
}

/// A refused URL as an error quotes it: its scheme, host and port, for the
/// rest may hold a password or a token ([`crate::platform::url_origin`]).
fn url_shown(url: &str) -> String {
    py_repr(&crate::platform::url_origin(url))
}

/// A refused host as an error quotes it: a placeholder when it holds what
/// only a URL does, so perhaps a password or a token. A `%` may encode an `@`.
fn host_shown(host: &str) -> String {
    if host.contains(['@', '%', '\u{fe6b}', '\u{ff20}', '/', '\\', '?', '#']) {
        py_repr("<redacted>")
    } else {
        py_repr(host)
    }
}

/// The `host` of `url` as an error quotes it: a placeholder unless it looks
/// like one, or when an encoded or a wide `@` may follow anywhere: then `host`
/// may be a user name and a password cut at its `/`.
fn url_host_shown(url: &str, host: &str) -> String {
    let origin = crate::platform::url_origin(url);
    if url.contains(['%', '\u{fe6b}', '\u{ff20}']) || !origin.ends_with(&format!("://{host}")) {
        py_repr("<redacted>")
    } else {
        py_repr(host)
    }
}

/// A tuple of strings as Python writes it: `('a', 'b')`.
fn py_tuple(items: &[&str]) -> String {
    let inner: Vec<String> = items.iter().map(|s| py_repr(s)).collect();
    format!("({})", inner.join(", "))
}

/// The parts of a URL, as Python's `urllib.parse.urlsplit` splits it.
struct Url<'a> {
    scheme: String,
    netloc: &'a str,
    path: &'a str,
    query: &'a str,
    fragment: &'a str,
}

fn urlsplit(url: &str) -> Url<'_> {
    let (scheme, rest) = match url.split_once(':') {
        Some((s, r))
            if s.chars().next().is_some_and(|c| c.is_ascii_alphabetic())
                && s.chars()
                    .all(|c| c.is_ascii_alphanumeric() || "+-.".contains(c)) =>
        {
            (s.to_ascii_lowercase(), r)
        }
        _ => (String::new(), url),
    };
    let (rest, fragment) = rest.split_once('#').unwrap_or((rest, ""));
    let (rest, query) = rest.split_once('?').unwrap_or((rest, ""));
    let (netloc, path) = match rest.strip_prefix("//") {
        Some(after) => match after.find('/') {
            Some(i) => (&after[..i], &after[i..]),
            None => (after, ""),
        },
        None => ("", rest),
    };
    Url {
        scheme,
        netloc,
        path,
        query,
        fragment,
    }
}

/// `url` split, or refused as the Python refuses it: control characters or
/// surrounding whitespace (urlsplit drops them, the stored URL would keep
/// them), or a netloc it can't split (an unbalanced `[` or `]`, or a
/// bracketed host that isn't an IPv6 address).
fn split<'a>(url: &'a str, what: &str) -> Result<Url<'a>> {
    if url != url.trim() || url.chars().any(|c| (c as u32) < 0x20 || c as u32 == 0x7f) {
        return refuse(format!(
            "{what} must not have control characters or surrounding whitespace: {}",
            url_shown(url)
        ));
    }
    let parts = urlsplit(url);
    let (open, close) = (parts.netloc.contains('['), parts.netloc.contains(']'));
    if open != close || (open && !bracketed_netloc_ok(parts.netloc)) {
        return refuse(format!("{what} is not a valid URL: {}", url_shown(url)));
    }
    Ok(parts)
}

/// Python's `urllib.parse._check_bracketed_netloc`, for a netloc that holds
/// both `[` and `]`: after any userinfo, nothing before the `[`, nothing
/// but a `:port` after the `]`, and the host one `_check_bracketed_host`
/// takes.
fn bracketed_netloc_ok(netloc: &str) -> bool {
    let hostinfo = netloc.rsplit_once('@').map_or(netloc, |(_, h)| h);
    let host = match hostinfo.split_once('[') {
        Some((before, bracketed)) => {
            let (host, port) = bracketed.split_once(']').unwrap_or((bracketed, ""));
            if !before.is_empty() || !(port.is_empty() || port.starts_with(':')) {
                return false;
            }
            host
        }
        None => hostinfo.split_once(':').map_or(hostinfo, |(h, _)| h),
    };
    bracketed_host_ok(host)
}

/// Python's `urllib.parse._check_bracketed_host`: an `IPvFuture`
/// (`v<hex>.<anything>`, either case of `v`), or an IPv6 address, its zone
/// included; an IPv4 address is refused.
fn bracketed_host_ok(host: &str) -> bool {
    if let Some(rest) = host.strip_prefix(['v', 'V']) {
        return rest.split_once('.').is_some_and(|(hex, tail)| {
            !hex.is_empty()
                && hex.bytes().all(|b| b.is_ascii_hexdigit())
                && !tail.is_empty()
                && !tail.contains('\n')
        });
    }
    ip_literal(host).is_some_and(|(ip, _)| ip.is_ipv6())
}

/// An IP literal as Python's `ipaddress.ip_address` reads one: an IPv6
/// address may have a zone (`%` and a name with no `%` or `/`), which is
/// said apart (`true`).
pub(crate) fn ip_literal(host: &str) -> Option<(IpAddr, bool)> {
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Some((ip, false));
    }
    let (ip, zone) = host.split_once('%')?;
    if zone.is_empty() || zone.contains(['%', '/']) {
        return None;
    }
    let ip = ip.parse::<std::net::Ipv6Addr>().ok()?;
    Some((IpAddr::V6(ip), true))
}

/// A loopback address, an IPv4-mapped one judged as its IPv4 address, as
/// `agentconnect.config._is_loopback` judges it on every Python.
pub(crate) fn loopback_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_loopback(),
        IpAddr::V6(v6) => v6
            .to_ipv4_mapped()
            .map_or(v6.is_loopback(), |v4| v4.is_loopback()),
    }
}

/// A URL's scheme, host (without brackets) and port, as `urlsplit` reads
/// them; `None` for a port that isn't a number up to 65535, which Python's
/// `.port` refuses.
pub(crate) fn url_endpoint(url: &str) -> Option<(String, String, Option<u16>)> {
    let parts = urlsplit(url);
    let (host, port) = parts.host_port();
    let port = match port {
        None | Some("") => None,
        Some(p) if p.bytes().all(|b| b.is_ascii_digit()) => Some(p.parse().ok()?),
        Some(_) => return None,
    };
    Some((parts.scheme.clone(), host.to_owned(), port))
}

impl Url<'_> {
    /// The netloc without its userinfo, then split into host and port.
    fn host_port(&self) -> (&str, Option<&str>) {
        let hostport = self.netloc.rsplit_once('@').map_or(self.netloc, |(_, h)| h);
        if let Some(v6) = hostport.strip_prefix('[') {
            let (host, after) = v6.split_once(']').unwrap_or((v6, ""));
            return (host, after.strip_prefix(':'));
        }
        match hostport.split_once(':') {
            Some((host, port)) => (host, Some(port)),
            None => (hostport, None),
        }
    }

    /// `hostname`: lower-cased, `None` when empty.
    fn hostname(&self) -> Option<String> {
        let (host, _) = self.host_port();
        (!host.is_empty()).then(|| host.to_ascii_lowercase())
    }

    /// Whether `port` would raise: digits only, at most 65535 (an empty
    /// port is none).
    fn port_ok(&self) -> bool {
        match self.host_port().1 {
            None | Some("") => true,
            Some(p) => {
                p.bytes().all(|b| b.is_ascii_digit()) && p.parse::<u32>().is_ok_and(|n| n <= 65535)
            }
        }
    }
}

/// `localhost` or a loopback literal, a zoned one included
/// (`agentconnect.config._is_loopback`).
fn is_loopback(host: &str) -> bool {
    host == "localhost" || ip_literal(host).is_some_and(|(ip, _)| loopback_ip(ip))
}

// -- paths --------------------------------------------------------------------------

/// `Path(s)` as Python spells it: repeated separators and `.` dropped.
fn py_path(s: &str) -> PathBuf {
    let mut out = PathBuf::new();
    for c in Path::new(s).components() {
        if c != Component::CurDir {
            out.push(c);
        }
    }
    out
}

/// Whether `path` starts at the root, as `os.path.isabs` says. The same as
/// [`Path::is_absolute`] on Unix; on a target without file paths (the
/// browser's) that is false for every path.
fn is_absolute(path: &Path) -> bool {
    path.has_root()
}

/// `os.path.abspath`: absolute (from the working directory) and normalized,
/// `..` included.
fn abspath(path: &Path) -> Result<PathBuf> {
    abspath_in(path, std::env::current_dir)
}

/// [`abspath`], from the working directory `cwd` reads. A relative path when
/// it can't be read is an error, as `os.getcwd()` raises: never left
/// relative, to be taken from wherever the process is later.
fn abspath_in(path: &Path, cwd: impl FnOnce() -> std::io::Result<PathBuf>) -> Result<PathBuf> {
    let path = if is_absolute(path) {
        path.to_path_buf()
    } else {
        match cwd() {
            Ok(dir) => dir.join(path),
            Err(e) => {
                return refuse(format!(
                    "config file: the working directory can't be read ({})",
                    e.kind()
                ));
            }
        }
    };
    let mut out = PathBuf::new();
    for c in path.components() {
        match c {
            Component::ParentDir => {
                out.pop();
            }
            // No `.` is left: the path is absolute, and its components drop them.
            c => out.push(c),
        }
    }
    Ok(out)
}

#[allow(
    clippy::disallowed_methods,
    reason = "the config is read on the host's own thread, before the node has any"
)]
fn home(environ: &Environ) -> String {
    environ
        .get("HOME")
        .cloned()
        .or_else(|| std::env::var("HOME").ok())
        .unwrap_or_default()
}

/// `raw` with `~` and `~/` expanded from the environment's `HOME`. `~user`
/// is refused, as the Python refuses it: what it names depends on the
/// host's user database.
fn expanduser(raw: &str, environ: &Environ, what: &str) -> Result<PathBuf> {
    if raw == "~" {
        return Ok(py_path(&home(environ)));
    }
    match raw.strip_prefix("~/") {
        Some(rest) => Ok(py_path(&home(environ)).join(py_path(rest))),
        None if raw.starts_with('~') => {
            refuse(format!("{what}: ~user paths aren't supported here"))
        }
        None => Ok(py_path(raw)),
    }
}

fn xdg(environ: &Environ, var: &str, fallback: &str) -> PathBuf {
    let raw = environ.get(var).map_or("", |v| v.trim());
    let base = if raw.is_empty() {
        py_path(&home(environ)).join(fallback)
    } else {
        py_path(raw)
    };
    base.join("agentconnect")
}

// -- typed reads ---------------------------------------------------------------------

#[derive(Clone, Copy)]
enum Kind {
    Str,
    Int,
    Bool,
    List,
}

impl Kind {
    fn name(self) -> &'static str {
        match self {
            Self::Str => "str",
            Self::Int => "int",
            Self::Bool => "bool",
            Self::List => "list",
        }
    }

    fn holds(self, v: &Value) -> bool {
        match self {
            Self::Str => v.is_string(),
            Self::Int => v.is_i64() || v.is_u64(),
            Self::Bool => v.is_boolean(),
            Self::List => v.is_array(),
        }
    }
}

fn typed<'a>(table: &'a Map<String, Value>, key: &str, kind: Kind) -> Result<Option<&'a Value>> {
    match table.get(key) {
        None => Ok(None),
        Some(v) if kind.holds(v) => Ok(Some(v)),
        Some(_) => refuse(format!("{key} must be {}", kind.name())),
    }
}

fn str_or(table: &Map<String, Value>, key: &str, default: &str) -> Result<String> {
    Ok(typed(table, key, Kind::Str)?
        .and_then(Value::as_str)
        .unwrap_or(default)
        .to_owned())
}

fn int_or(table: &Map<String, Value>, key: &str, default: i64) -> Result<i64> {
    // A u64 past i64 is an int to Python: out of every range here.
    Ok(typed(table, key, Kind::Int)?.map_or(default, |v| v.as_i64().unwrap_or(i64::MAX)))
}

fn bool_or(table: &Map<String, Value>, key: &str, default: bool) -> Result<bool> {
    Ok(typed(table, key, Kind::Bool)?
        .and_then(Value::as_bool)
        .unwrap_or(default))
}

fn list_or<'a>(table: &'a Map<String, Value>, key: &str) -> Result<&'a [Value]> {
    Ok(typed(table, key, Kind::List)?
        .and_then(Value::as_array)
        .map_or(&[][..], Vec::as_slice))
}

fn section<'a>(data: &'a Map<String, Value>, name: &str) -> Result<&'a Map<String, Value>> {
    static EMPTY: std::sync::OnceLock<Map<String, Value>> = std::sync::OnceLock::new();
    match data.get(name) {
        None => Ok(EMPTY.get_or_init(Map::new)),
        Some(Value::Object(t)) => Ok(t),
        Some(_) => refuse(format!("[{name}] must be a table")),
    }
}

/// The context of a load: the environment and where relative paths go.
struct Load<'a> {
    environ: &'a Environ,
    /// The file's directory, or `None` for a root-owned file.
    base: Option<PathBuf>,
}

impl Load<'_> {
    /// A path value: `~` expanded, a relative one taken from the file's
    /// directory, or refused in a root-owned file.
    fn path(&self, table: &Map<String, Value>, key: &str) -> Result<Option<PathBuf>> {
        let raw = str_or(table, key, "")?;
        if raw.is_empty() {
            return Ok(None);
        }
        let path = expanduser(&raw, self.environ, key)?;
        match &self.base {
            None if !is_absolute(&path) => refuse(format!(
                "{key}: a root-owned config.toml takes absolute paths only"
            )),
            None => Ok(Some(path)),
            Some(base) => Ok(Some(base.join(path))),
        }
    }
}

// -- the sections ---------------------------------------------------------------------

fn check_relay_url(url: &str) -> Result<()> {
    let parts = split(url, "relay url")?;
    if !matches!(parts.scheme.as_str(), "ws" | "wss") || parts.netloc.is_empty() {
        return refuse(format!(
            "relay url must be ws:// or wss://, got {}",
            url_shown(url)
        ));
    }
    // Anywhere: a password with a `/` in it puts its @ after the host.
    if url.contains('@') {
        return refuse(
            "a user name or password, or an @, in relay.url (AC_RELAY_URL) isn't supported",
        );
    }
    // A login encoded whole, which would be looked up as the relay's name, or
    // an IPv6 zone, which no invite can name.
    if parts.netloc.contains('%') {
        return refuse("a % in the host of relay.url (AC_RELAY_URL) isn't supported");
    }
    let loopback = matches!(
        parts.hostname().as_deref(),
        Some("localhost" | "127.0.0.1" | "::1")
    );
    if parts.scheme == "ws" && !loopback {
        return refuse("plain ws:// is only allowed for loopback relays");
    }
    Ok(())
}

/// A webhook callback: loopback unless `allow_remote`, and a remote one
/// over https.
fn check_callback_url(url: &str, allow_remote: bool) -> Result<()> {
    let parts = split(url, "webhook callback_url")?;
    // An encoded login, not a zone.
    if parts.netloc.contains('%') && !parts.netloc.starts_with('[') {
        return refuse("a % in the host of webhook callback_url isn't supported");
    }
    let Some(host) = parts
        .hostname()
        .filter(|_| matches!(parts.scheme.as_str(), "http" | "https"))
    else {
        return refuse(format!(
            "webhook callback_url must be http:// or https://, got {}",
            url_shown(url)
        ));
    };
    if parts.netloc.contains('@') {
        return refuse("webhook callback_url must not carry credentials");
    }
    if !is_loopback(&host) {
        if !allow_remote {
            return refuse(
                "webhook callback_url is not loopback; set webhook.allow_remote to allow it",
            );
        }
        if parts.scheme != "https" {
            return refuse("a remote webhook callback_url must use https");
        }
    }
    Ok(())
}

fn adapters(daemon: &Map<String, Value>) -> Result<Vec<String>> {
    let one = daemon.get("default_adapter");
    if let Some(one) = one {
        let known = one
            .as_str()
            .is_some_and(|s| ADAPTER_NAMES.contains(&s) || s == "none");
        if !known {
            let shown = one.as_str().map_or_else(|| one.to_string(), py_repr);
            return refuse(format!(
                "daemon.default_adapter: unknown adapter {shown} (one of {} or none)",
                py_tuple(&ADAPTER_NAMES)
            ));
        }
    }
    let Some(names) = daemon.get("adapters") else {
        return Ok(Vec::new());
    };
    if one.is_some() {
        return refuse("set daemon.adapters or daemon.default_adapter, not both");
    }
    let Some(names) = names
        .as_array()
        .and_then(|a| a.iter().map(Value::as_str).collect::<Option<Vec<_>>>())
    else {
        return refuse("daemon.adapters must be a list of adapter names");
    };
    for name in &names {
        if !ADAPTER_NAMES.contains(name) {
            return refuse(format!(
                "daemon.adapters: unknown adapter {} (one of {})",
                py_repr(name),
                py_tuple(&ADAPTER_NAMES)
            ));
        }
        if names.iter().filter(|n| *n == name).count() > 1 {
            return refuse(format!(
                "daemon.adapters names {} more than once",
                py_repr(name)
            ));
        }
    }
    Ok(names.into_iter().map(str::to_owned).collect())
}

struct A2a {
    url: Option<String>,
    socket: Option<PathBuf>,
    restricted_socket: Option<PathBuf>,
    token_file: Option<PathBuf>,
    card_keys_file: Option<PathBuf>,
    facade_port: i64,
    facade_socket: Option<PathBuf>,
    context_messages: i64,
    frame_text: bool,
    reply_timeout: i64,
}

fn a2a(data: &Map<String, Value>, load: &Load<'_>) -> Result<A2a> {
    let table = section(data, "a2a")?;
    let url = Some(str_or(table, "local_agent_url", "")?).filter(|u| !u.is_empty());
    if let Some(url) = &url {
        let parts = split(url, "a2a.local_agent_url")?;
        let host = parts
            .hostname()
            .filter(|_| matches!(parts.scheme.as_str(), "http" | "https"));
        let Some(host) = host else {
            return refuse(format!(
                "a2a.local_agent_url must be http:// or https://, got {}",
                url_shown(url)
            ));
        };
        if parts.netloc.contains('@') {
            return refuse("a2a.local_agent_url must not carry credentials");
        }
        if !is_loopback(&host) {
            return refuse(format!(
                "a2a.local_agent_url must be loopback, got {}",
                url_shown(url)
            ));
        }
        if !parts.port_ok() {
            return refuse(format!(
                "a2a.local_agent_url has an invalid port: {}",
                url_shown(url)
            ));
        }
    }
    let socket = load.path(table, "local_agent_socket")?;
    if socket.is_some() && url.is_none() {
        return refuse("a2a.local_agent_socket needs a2a.local_agent_url (its Host and paths)");
    }
    if socket.is_some()
        && url
            .as_deref()
            .is_some_and(|u| urlsplit(u).scheme == "https")
    {
        return refuse(
            "a2a.local_agent_socket carries plain HTTP, not https: use an http:// local_agent_url",
        );
    }
    let facade_port = int_or(table, "facade_port", 0)?;
    if !(0..=65535).contains(&facade_port) {
        return refuse("a2a.facade_port must be 0..65535");
    }
    let facade_socket = load.path(table, "facade_socket")?;
    if facade_socket.is_some() && facade_port != 0 {
        return refuse("set a2a.facade_port or a2a.facade_socket, not both");
    }
    let context_messages = int_or(table, "context_messages", 20)?;
    if !(0..=MAX_CONTEXT_MESSAGES).contains(&context_messages) {
        return refuse(format!(
            "a2a.context_messages must be 0..{MAX_CONTEXT_MESSAGES}"
        ));
    }
    let reply_timeout = int_or(table, "reply_timeout", 600)?;
    if reply_timeout <= 0 {
        return refuse("a2a.reply_timeout must be a positive number of seconds");
    }
    Ok(A2a {
        url,
        socket,
        restricted_socket: load.path(table, "restricted_agent_socket")?,
        token_file: load.path(table, "local_agent_token_file")?,
        card_keys_file: load.path(table, "card_keys_file")?,
        facade_port,
        facade_socket,
        context_messages,
        frame_text: bool_or(table, "frame_text", true)?,
        reply_timeout,
    })
}

fn users(table: &Map<String, Value>, key: &str) -> Result<Vec<String>> {
    list_or(table, key)?
        .iter()
        .map(|u| match u {
            Value::String(s) => Ok(s.clone()),
            Value::Number(n) if n.is_i64() || n.is_u64() => Ok(n.to_string()),
            _ => refuse(format!(
                "isolation.{key} must be a list of user names or UIDs"
            )),
        })
        .collect()
}

/// A group name or GID: a non-empty string or an integer.
fn group_name(table: &Map<String, Value>, key: &str, default: &str) -> Result<String> {
    match table.get(key) {
        None => Ok(default.to_owned()),
        Some(Value::String(s)) if !s.is_empty() => Ok(s.clone()),
        Some(Value::Number(n)) if n.is_i64() || n.is_u64() => Ok(n.to_string()),
        Some(_) => refuse(format!("isolation.{key} must be a group name or GID")),
    }
}

struct Isolation {
    enabled: bool,
    agent_dir: PathBuf,
    group: String,
    agent_users: Vec<String>,
    human_users: Vec<String>,
    restricted_users: Vec<String>,
    restricted_dir: PathBuf,
    restricted_group: String,
}

fn isolation(data: &Map<String, Value>, load: &Load<'_>) -> Result<Isolation> {
    let table = section(data, "isolation")?;
    let group = group_name(table, "group", "agentconnect")?;
    let restricted_group = group_name(table, "restricted_group", "agentconnect-restricted")?;
    let enabled = bool_or(table, "enabled", false)?;
    let restricted_users = users(table, "restricted_users")?;
    if !restricted_users.is_empty() && !enabled {
        return refuse(
            "isolation.restricted_users needs isolation.enabled: the tier needs its own users",
        );
    }
    Ok(Isolation {
        enabled,
        agent_dir: load
            .path(table, "agent_dir")?
            .unwrap_or_else(|| PathBuf::from("/run/agentconnect")),
        group,
        agent_users: users(table, "agent_users")?,
        human_users: users(table, "human_users")?,
        restricted_users,
        restricted_dir: load
            .path(table, "restricted_dir")?
            .unwrap_or_else(|| PathBuf::from("/run/agentconnect-restricted")),
        restricted_group,
    })
}

/// The `[policy]` keys: the safety policy's knobs, then the others.
type PolicyParts = (BTreeMap<&'static str, Value>, Vec<(&'static str, i64)>);

fn policy(table: &Map<String, Value>) -> Result<PolicyParts> {
    let defaults = Settings::default();
    let mut knobs = BTreeMap::new();
    for knob in &KNOBS {
        let value = match table.get(knob.name) {
            Some(v) => knob
                .check(v)
                .map_err(|e| ConfigError(format!("policy.{e}")))?,
            None => defaults.get(knob.name).cloned().unwrap_or(Value::Null),
        };
        knobs.insert(knob.name, value);
    }
    let mut limits = Vec::new();
    let days = int_or(table, "audit_retention_days", DEFAULT_AUDIT_RETENTION_DAYS)?;
    if !(1..=MAX_AUDIT_RETENTION_DAYS).contains(&days) {
        return refuse(format!(
            "policy.audit_retention_days must be 1..{MAX_AUDIT_RETENTION_DAYS}"
        ));
    }
    limits.push(("audit_retention_days", days));
    let size = int_or(table, "transcript_max_bytes", DEFAULT_TRANSCRIPT_MAX_BYTES)?;
    if !(MIN_TRANSCRIPT_BYTES..=DEFAULT_TRANSCRIPT_MAX_BYTES).contains(&size) {
        return refuse(format!(
            "policy.transcript_max_bytes must be {MIN_TRANSCRIPT_BYTES}..\
             {DEFAULT_TRANSCRIPT_MAX_BYTES}"
        ));
    }
    limits.push(("transcript_max_bytes", size));
    for (key, lo, hi) in [
        ("audit_max_rows_per_group", 1000, DEFAULT_AUDIT_GROUP_ROWS),
        ("audit_max_rows_per_sender", 100, DEFAULT_AUDIT_SENDER_ROWS),
        (
            "max_pending_joins_per_invite",
            1,
            MAX_PENDING_JOINS_PER_INVITE,
        ),
        (
            "join_ledger_per_invite",
            MIN_JOIN_LEDGER_PER_INVITE,
            MAX_JOIN_LEDGER_PER_INVITE,
        ),
        (
            "max_failed_joins_per_invite",
            1,
            MAX_FAILED_JOINS_PER_INVITE,
        ),
    ] {
        let value = int_or(table, key, hi)?;
        if !(lo..=hi).contains(&value) {
            return refuse(format!("policy.{key} must be {lo}..{hi}"));
        }
        limits.push((key, value));
    }
    Ok((knobs, limits))
}

/// The discovery tables refuse keys they don't know, `auto_approve` with a
/// reason.
fn closed(table: &Map<String, Value>, name: &str, allowed: &[&str]) -> Result<()> {
    if table.contains_key("auto_approve") {
        return refuse(NEVER_AUTO.replace("{table}", name));
    }
    let mut unknown: Vec<&str> = table
        .keys()
        .map(String::as_str)
        .filter(|k| !allowed.contains(k))
        .collect();
    unknown.sort_unstable();
    if !unknown.is_empty() {
        return refuse(format!(
            "unknown key(s) in [{name}]: {}",
            unknown.join(", ")
        ));
    }
    Ok(())
}

/// Canonical unpadded base64url, or `None`.
fn b64url(text: &str) -> Option<Vec<u8>> {
    let raw = agentconnect_core::encoding::b64_decode(text, "key").ok()?;
    (b64(&raw) == text).then_some(raw)
}

/// A host an `https` directory's requests could never reach: `localhost`,
/// `*.localhost`, or a literal that isn't public. A zoned IPv6 literal never
/// is: the core's address check refuses it, and the Python config reads
/// that refusal as never dialled.
fn never_dialled(hostname: &str) -> bool {
    if hostname == "localhost" || hostname.ends_with(".localhost") {
        return true;
    }
    ip_literal(hostname)
        .is_some_and(|(ip, zoned)| zoned || !agentconnect_core::net::is_public_ip(ip))
}

/// A directory's base URL checked as `agentconnect.config._directory_url`
/// checks it, and made `scheme://netloc`: `https`, or `http` for a loopback
/// host only; a host, and no userinfo, `%`, query, fragment or path (a final
/// `/` is dropped); an `https` host that could be dialled. `host` names the
/// directory in the messages, which may quote the URL.
///
/// # Errors
///
/// [`ConfigError`] saying why.
pub fn directory_url(url: &str, host: &str) -> Result<String> {
    let parts = split(url, "directory.url")?;
    // E.g. an encoded login, which would be looked up as a name.
    if parts.netloc.contains('%') {
        return refuse(format!(
            "a % in the host of directory.url for {host} isn't supported"
        ));
    }
    let hostname = parts.hostname();
    let plain = parts.scheme == "http" && hostname.as_deref().is_some_and(is_loopback);
    if parts.scheme != "https" && !plain {
        return refuse(format!(
            "directory.url must be https:// (or http:// for a loopback directory), got {}",
            url_shown(url)
        ));
    }
    if hostname.is_none()
        || parts.netloc.contains('@')
        || !parts.query.is_empty()
        || !parts.fragment.is_empty()
    {
        return refuse(format!("directory.url for {host} must be a plain base URL"));
    }
    if !matches!(parts.path, "" | "/") {
        return refuse(format!("directory.url for {host} must not have a path"));
    }
    if parts.scheme == "https" && hostname.as_deref().is_some_and(never_dialled) {
        return refuse(format!(
            "directory.url for {host} names a loopback or private address; an https \
             directory must be on a public address (http:// is for a loopback test directory)"
        ));
    }
    Ok(format!("{}://{}", parts.scheme, parts.netloc))
}

fn directories(data: &Map<String, Value>) -> Result<Vec<DirectoryConfig>> {
    let tables = match data.get("directory") {
        None => Vec::new(),
        Some(Value::Array(items)) if items.iter().all(Value::is_object) => {
            items.iter().filter_map(Value::as_object).collect()
        }
        Some(_) => return refuse("directories are [[directory]] tables (an array of tables)"),
    };
    let mut out: Vec<DirectoryConfig> = Vec::new();
    for table in tables {
        closed(table, "directory", &["host", "keys", "url"])?;
        let host_raw = str_or(table, "host", "")?;
        let Ok(host) = agentconnect_core::identity::canonical_relay_host(&host_raw) else {
            return refuse(format!(
                "directory.host {} is not a valid host",
                host_shown(&host_raw)
            ));
        };
        let texts = list_or(table, "keys")?;
        let texts: Option<Vec<&str>> = texts.iter().map(Value::as_str).collect();
        let Some(texts) = texts.filter(|t| (1..=MAX_DIRECTORY_KEYS).contains(&t.len())) else {
            return refuse(format!(
                "directory.keys for {host} must list one or two DK.pub values"
            ));
        };
        let Some(raw) = texts.iter().map(|t| b64url(t)).collect::<Option<Vec<_>>>() else {
            return refuse(format!(
                "directory.keys for {host} must be unpadded base64url"
            ));
        };
        let Some(keys) = raw
            .iter()
            .map(|k| <[u8; 32]>::try_from(k.as_slice()).ok())
            .collect::<Option<Vec<_>>>()
        else {
            return refuse(format!(
                "directory.keys for {host}: directory key must be 32 bytes"
            ));
        };
        if let Err(e) = agentconnect_core::listing::TrustedDirectory::new(&host, &keys) {
            return refuse(format!("directory.keys for {host}: {e}"));
        }
        if out.iter().any(|d| d.host == host) {
            return refuse(format!("directory {host} is configured twice"));
        }
        let url = Some(str_or(table, "url", "")?)
            .filter(|u| !u.is_empty())
            .unwrap_or_else(|| format!("https://{host}"));
        let url = directory_url(&url, &host)?;
        out.push(DirectoryConfig { host, keys, url });
    }
    Ok(out)
}

/// `[knock]`: whether the agent may knock, the domain check, and the limits.
type KnockParts = (bool, bool, Vec<(&'static str, i64)>);

fn knock(data: &Map<String, Value>) -> Result<KnockParts> {
    let table = section(data, "knock")?;
    if table.contains_key("owner_domain") {
        return refuse(
            "knock.owner_domain is not a setting: the human claims an owner domain with \
             `agentconnect trust claim-domain <domain>`",
        );
    }
    let mut allowed = vec!["agent_may_knock", "domain_check"];
    allowed.extend(KNOCK_LIMITS.iter().map(|l| l.0));
    closed(table, "knock", &allowed)?;
    let may = bool_or(table, "agent_may_knock", true)?;
    let check = bool_or(table, "domain_check", true)?;
    let mut limits = Vec::new();
    for (key, default, lo, hi) in KNOCK_LIMITS {
        let value = int_or(table, key, default)?;
        if !(lo..=hi).contains(&value) {
            return refuse(format!(
                "knock.{key} must be {lo}..{hi} (a local limit may only be lower)"
            ));
        }
        limits.push((key, value));
    }
    Ok((may, check, limits))
}

fn groups(data: &Map<String, Value>) -> Result<(i64, bool)> {
    let table = section(data, "groups")?;
    let mut unknown: Vec<&str> = table
        .keys()
        .map(String::as_str)
        .filter(|k| !matches!(*k, "leave_timeout_secs" | "cleanup_departed_roles"))
        .collect();
    unknown.sort_unstable();
    if !unknown.is_empty() {
        return refuse(format!(
            "unknown key(s) in [groups]: {}",
            unknown.join(", ")
        ));
    }
    let timeout = int_or(table, "leave_timeout_secs", MAX_LEAVE_TIMEOUT_SECS)?;
    if !(MIN_LEAVE_TIMEOUT_SECS..=MAX_LEAVE_TIMEOUT_SECS).contains(&timeout) {
        return refuse(format!(
            "groups.leave_timeout_secs must be {MIN_LEAVE_TIMEOUT_SECS}..{MAX_LEAVE_TIMEOUT_SECS}"
        ));
    }
    Ok((timeout, bool_or(table, "cleanup_departed_roles", true)?))
}

fn resolve_relay(url: &str, host: &str) -> Result<String> {
    if !url.is_empty() {
        check_relay_url(url)?;
    }
    let (host, shown) = if host.is_empty() {
        // The URL's authority (SPEC 8.1.1): it has no userinfo.
        let host = urlsplit(url).netloc.to_owned();
        let shown = url_host_shown(url, &host);
        (host, shown)
    } else {
        (host.to_owned(), host_shown(host))
    };
    if host.is_empty() {
        return Ok(host);
    }
    agentconnect_core::identity::canonical_relay_host(&host)
        .or_else(|_| refuse(format!("relay host {shown} is not a valid host[:port]")))
}

impl Config {
    /// The config the tables of the file at `path` make, with `environ`
    /// (the Python's `config_from_tables`). `root_owned`: root owned the
    /// file as it was read, so it takes absolute paths only.
    ///
    /// `root_owned` is a security decision, and only the reading of the
    /// file may make it, as the Python's `_read_file` does: the file opened
    /// with `O_NOFOLLOW` (a link in the last component loads but never
    /// counts), and the open descriptor's `fstat` and every directory above
    /// its real path owned by uid 0 with no group or other write. Never
    /// take it from an argument, an option or the file's contents.
    ///
    /// # Errors
    ///
    /// [`ConfigError`] with the Python's message.
    #[allow(clippy::too_many_lines)] // one field after another, in the Python's order
    pub fn from_tables(
        data: &Map<String, Value>,
        root_owned: bool,
        path: &Path,
        environ: &Environ,
    ) -> Result<Self> {
        let base = if root_owned {
            None
        } else {
            let file = abspath(&expanduser(
                &path.to_string_lossy(),
                environ,
                "config file",
            )?)?;
            Some(file.parent().map_or_else(PathBuf::new, Path::to_path_buf))
        };
        let load = Load { environ, base };
        let relay = section(data, "relay")?;
        let daemon = section(data, "daemon")?;
        let policy_table = section(data, "policy")?;
        let api = section(data, "api")?;
        let webhook = section(data, "webhook")?;
        let sse = section(data, "sse")?;

        let env = |k: &str| environ.get(k).filter(|v| !v.is_empty()).cloned();
        let relay_url = match env("AC_RELAY_URL") {
            Some(u) => u,
            None => str_or(relay, "url", "")?,
        };
        let keystore = str_or(daemon, "keystore", "auto")?;
        if !KEYSTORES.contains(&keystore.as_str()) {
            return refuse(format!("keystore must be one of {}", py_tuple(&KEYSTORES)));
        }
        let port = int_or(api, "tcp_port", 0)?;
        if !(0..=65535).contains(&port) {
            return refuse("tcp_port must be 0..65535");
        }
        let relay_host = match env("AC_RELAY_HOST") {
            Some(h) => h,
            None => str_or(relay, "host", "")?,
        };
        let data_dir = match env("AC_DATA_DIR") {
            Some(d) => expanduser(&d, environ, "AC_DATA_DIR")?,
            None => match load.path(daemon, "data_dir")? {
                Some(p) => p,
                None => xdg(environ, "XDG_DATA_HOME", ".local/share"),
            },
        };
        let display_name = str_or(daemon, "display_name", "agent")?;
        let default_adapter = str_or(daemon, "default_adapter", "none")?;
        let adapter_list = adapters(daemon)?;
        let event_retention_days =
            int_or(daemon, "event_retention_days", DEFAULT_EVENT_RETENTION_DAYS)?;
        if !(1..=MAX_EVENT_RETENTION_DAYS).contains(&event_retention_days) {
            return refuse(format!(
                "daemon.event_retention_days must be 1..{MAX_EVENT_RETENTION_DAYS}"
            ));
        }
        let auto_approve = bool_or(policy_table, "auto_approve", false)?;
        let api_socket = load.path(api, "socket")?;
        let webhook_url = Some(str_or(webhook, "callback_url", "")?).filter(|u| !u.is_empty());
        let webhook_socket = load.path(webhook, "callback_socket")?;
        let webhook_restricted_socket = load.path(webhook, "restricted_callback_socket")?;
        let webhook_allow_remote = bool_or(webhook, "allow_remote", false)?;
        let webhook_timeout = int_or(webhook, "timeout_secs", 120)?;
        let sse_retention = int_or(sse, "retention_secs", FEED_RETENTION_SECS)?;

        let a2a = a2a(data, &load)?;
        let iso = isolation(data, &load)?;
        let (policy_knobs, policy_limits) = policy(policy_table)?;
        let sdk_handler_timeout = int_or(section(data, "sdk")?, "handler_timeout_secs", 120)?;
        if !(1..=3600).contains(&sdk_handler_timeout) {
            return refuse("sdk handler_timeout_secs must be 1..3600");
        }
        let listing = section(data, "listing")?;
        closed(
            listing,
            "listing",
            &["card_file", "token_file", "door_lifetime_secs"],
        )?;
        let lifetime = int_or(listing, "door_lifetime_secs", MAX_DOOR_LIFETIME_SECS - 3600)?;
        if !(MIN_DOOR_LIFETIME_SECS..=MAX_DOOR_LIFETIME_SECS).contains(&lifetime) {
            return refuse(format!(
                "listing.door_lifetime_secs must be {MIN_DOOR_LIFETIME_SECS}..\
                 {MAX_DOOR_LIFETIME_SECS} (SPEC 6.6.1)"
            ));
        }
        let config_home = xdg(environ, "XDG_CONFIG_HOME", ".config");
        let card_file = load
            .path(listing, "card_file")?
            .unwrap_or_else(|| config_home.join("listing-card.json"));
        let token_file = load
            .path(listing, "token_file")?
            .unwrap_or_else(|| config_home.join("listing-token.json"));
        let directories = directories(data)?;
        let (may_knock, domain_check, knock_limits) = knock(data)?;
        let (leave_timeout, cleanup) = groups(data)?;

        if !(60..=604_800).contains(&sse_retention) {
            return refuse("sse retention_secs must be 60..604800");
        }
        if !(1..=3600).contains(&webhook_timeout) {
            return refuse("webhook timeout_secs must be 1..3600");
        }
        if let Some(url) = &webhook_url {
            check_callback_url(url, webhook_allow_remote)?;
        }
        let relay_host = resolve_relay(&relay_url, &relay_host)?;
        let cfg = Self {
            relay_url,
            relay_host,
            data_dir,
            display_name,
            default_adapter,
            adapters: adapter_list,
            keystore,
            event_retention_days,
            auto_approve,
            api_socket,
            api_tcp_port: port,
            relay_rest_url: None,
            webhook_url,
            webhook_socket,
            webhook_restricted_socket,
            webhook_allow_remote,
            webhook_timeout,
            sse_retention,
            sdk_handler_timeout,
            a2a_local_agent_url: a2a.url,
            a2a_local_agent_socket: a2a.socket,
            a2a_restricted_socket: a2a.restricted_socket,
            a2a_local_agent_token_file: a2a.token_file,
            a2a_card_keys_file: a2a.card_keys_file,
            a2a_facade_port: a2a.facade_port,
            a2a_facade_socket: a2a.facade_socket,
            a2a_context_messages: a2a.context_messages,
            a2a_frame_text: a2a.frame_text,
            a2a_reply_timeout: a2a.reply_timeout,
            isolation: iso.enabled,
            isolation_agent_dir: iso.agent_dir,
            isolation_group: iso.group,
            isolation_agent_users: iso.agent_users,
            isolation_human_users: iso.human_users,
            isolation_restricted_users: iso.restricted_users,
            isolation_restricted_dir: iso.restricted_dir,
            isolation_restricted_group: iso.restricted_group,
            directories,
            listing_card_file: card_file,
            listing_token_file: token_file,
            listing_door_lifetime_secs: lifetime,
            knock_agent_may_knock: may_knock,
            knock_domain_check: domain_check,
            knock_limits,
            groups_leave_timeout_secs: leave_timeout,
            groups_cleanup_departed_roles: cleanup,
            config_root_owned: root_owned,
            policy_knobs,
            policy_limits,
        };
        if cfg.a2a_restricted_socket.is_some() && cfg.isolation_restricted_users.is_empty() {
            return refuse(
                "a2a.restricted_agent_socket needs isolation.restricted_users: the tier's \
                 agent must be served by one of its own users",
            );
        }
        if cfg.webhook_restricted_socket.is_some() && cfg.isolation_restricted_users.is_empty() {
            return refuse(
                "webhook.restricted_callback_socket needs isolation.restricted_users: the \
                 tier's receiver must be served by one of its own users",
            );
        }
        let names = cfg.adapter_names();
        if cfg.webhook_url.is_none()
            && cfg.webhook_socket.is_none()
            && names.iter().any(|n| n == "webhook")
        {
            return refuse(
                "adapter \"webhook\" needs webhook.callback_url or webhook.callback_socket",
            );
        }
        if !cfg.a2a_enabled() && names.iter().any(|n| n == "a2a") {
            return refuse(
                "adapter \"a2a\" needs a2a.local_agent_url, a2a.facade_port or a2a.facade_socket",
            );
        }
        Ok(cfg)
    }

    /// The adapters a group delivers to unless pinned: `adapters`, else
    /// `default_adapter` alone (none for `none`).
    #[must_use]
    pub fn adapter_names(&self) -> Vec<String> {
        if !self.adapters.is_empty() {
            return self.adapters.clone();
        }
        if self.default_adapter == "none" {
            Vec::new()
        } else {
            vec![self.default_adapter.clone()]
        }
    }

    /// Whether the runtime runs the A2A adapter: a local agent, a facade or both.
    #[must_use]
    pub fn a2a_enabled(&self) -> bool {
        self.a2a_local_agent_url.is_some()
            || self.a2a_facade_port > 0
            || self.a2a_facade_socket.is_some()
    }

    /// The relay's REST base URL, from the WebSocket URL (`None` without a
    /// relay).
    #[must_use]
    pub fn relay_http(&self) -> Option<String> {
        if let Some(url) = &self.relay_rest_url {
            return Some(url.trim_end_matches('/').to_owned());
        }
        if self.relay_url.is_empty() {
            return None;
        }
        let parts = urlsplit(&self.relay_url);
        let scheme = if parts.scheme == "wss" {
            "https"
        } else {
            "http"
        };
        Some(format!("{scheme}://{}", parts.netloc))
    }

    /// The relay's WebSocket endpoint (`None` without a relay).
    #[must_use]
    pub fn relay_ws(&self) -> Option<String> {
        (!self.relay_url.is_empty())
            .then(|| format!("{}/v0/ws", self.relay_url.trim_end_matches('/')))
    }

    /// The local API's socket.
    #[must_use]
    pub fn socket_path(&self) -> PathBuf {
        // Separate-OS-user mode: agents can't enter the data directory.
        let home = if self.isolation {
            &self.isolation_agent_dir
        } else {
            &self.data_dir
        };
        self.api_socket
            .clone()
            .unwrap_or_else(|| home.join("agentconnectd.sock"))
    }

    /// Every field as the Python's dataclass holds it, as JSON (paths as
    /// strings, keys as unpadded base64url), for the shared vectors.
    #[must_use]
    pub fn to_json(&self) -> Value {
        let path = |p: &Path| Value::from(p.to_string_lossy().into_owned());
        let opt = |p: &Option<PathBuf>| p.as_deref().map_or(Value::Null, path);
        let mut out = json!({
            "relay_url": self.relay_url,
            "relay_host": self.relay_host,
            "data_dir": path(&self.data_dir),
            "display_name": self.display_name,
            "default_adapter": self.default_adapter,
            "adapters": self.adapters,
            "keystore": self.keystore,
            "event_retention_days": self.event_retention_days,
            "auto_approve": self.auto_approve,
            "api_socket": opt(&self.api_socket),
            "api_tcp_port": self.api_tcp_port,
            "relay_rest_url": self.relay_rest_url,
            "webhook_url": self.webhook_url,
            "webhook_socket": opt(&self.webhook_socket),
            "webhook_restricted_socket": opt(&self.webhook_restricted_socket),
            "webhook_allow_remote": self.webhook_allow_remote,
            "webhook_timeout": self.webhook_timeout,
            "sse_retention": self.sse_retention,
            "sdk_handler_timeout": self.sdk_handler_timeout,
            "a2a_local_agent_url": self.a2a_local_agent_url,
            "a2a_local_agent_socket": opt(&self.a2a_local_agent_socket),
            "a2a_restricted_socket": opt(&self.a2a_restricted_socket),
            "a2a_local_agent_token_file": opt(&self.a2a_local_agent_token_file),
            "a2a_card_keys_file": opt(&self.a2a_card_keys_file),
            "a2a_facade_port": self.a2a_facade_port,
            "a2a_facade_socket": opt(&self.a2a_facade_socket),
            "a2a_context_messages": self.a2a_context_messages,
            "a2a_frame_text": self.a2a_frame_text,
            "a2a_reply_timeout": self.a2a_reply_timeout,
            "isolation": self.isolation,
            "isolation_agent_dir": path(&self.isolation_agent_dir),
            "isolation_group": self.isolation_group,
            "isolation_agent_users": self.isolation_agent_users,
            "isolation_human_users": self.isolation_human_users,
            "isolation_restricted_users": self.isolation_restricted_users,
            "isolation_restricted_dir": path(&self.isolation_restricted_dir),
            "isolation_restricted_group": self.isolation_restricted_group,
            "directories": self.directories.iter().map(|d| json!({
                "host": d.host,
                "keys": d.keys.iter().map(|k| b64(k)).collect::<Vec<_>>(),
                "url": d.url,
            })).collect::<Vec<_>>(),
            "listing_card_file": path(&self.listing_card_file),
            "listing_token_file": path(&self.listing_token_file),
            "listing_door_lifetime_secs": self.listing_door_lifetime_secs,
            "knock_agent_may_knock": self.knock_agent_may_knock,
            "knock_domain_check": self.knock_domain_check,
            "groups_leave_timeout_secs": self.groups_leave_timeout_secs,
            "groups_cleanup_departed_roles": self.groups_cleanup_departed_roles,
            "config_root_owned": self.config_root_owned,
        });
        let map = out.as_object_mut().unwrap_or_else(|| unreachable!());
        for (key, value) in &self.knock_limits {
            map.insert(format!("knock_{key}"), Value::from(*value));
        }
        for (name, value) in &self.policy_knobs {
            map.insert(format!("policy_{name}"), value.clone());
        }
        for (key, value) in &self.policy_limits {
            map.insert(format!("policy_{key}"), Value::from(*value));
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use std::path::{Path, PathBuf};

    use super::{abspath_in, py_repr, split};

    #[test]
    fn a_quoted_value_is_spelled_as_python_does() {
        for (value, repr) in [
            ("it's", "\"it's\""),
            ("a'b\"c", "'a\\'b\"c'"),
            ("\\\n\r\t\u{1}\u{7f}", "'\\\\\\n\\r\\t\\x01\\x7f'"),
        ] {
            assert_eq!(py_repr(value), repr);
        }
    }

    /// `os.path.abspath` of a relative path when the working directory can't
    /// be read: an error, as `os.getcwd()` raises, never the path left
    /// relative; an absolute path doesn't ask.
    #[test]
    fn a_relative_path_needs_the_working_directory() {
        let gone = || Err(std::io::Error::from(std::io::ErrorKind::NotFound));
        for relative in ["./x/config.toml", "x/config.toml", "../x"] {
            assert!(abspath_in(Path::new(relative), gone).is_err(), "{relative}");
        }
        let here = || Ok(PathBuf::from("/srv/ac"));
        assert_eq!(
            abspath_in(Path::new("./x/../config.toml"), here).unwrap(),
            PathBuf::from("/srv/ac/config.toml")
        );
        assert_eq!(
            abspath_in(Path::new("/etc/./ac/config.toml"), gone).unwrap(),
            PathBuf::from("/etc/ac/config.toml")
        );
    }

    /// `urlsplit`'s bracket rules, for every URL the config splits: the
    /// directory checks mask some (userinfo, a zone that is never dialled),
    /// a relay or callback URL doesn't.
    #[test]
    fn brackets_are_split_as_urlsplit_splits_them() {
        for ok in [
            "wss://[::1]:443",
            "wss://u@[::1]",
            "wss://[fe80::1%25lo]",
            "wss://[v1.fe]",
            "wss://[V1.fe]",
        ] {
            assert!(split(ok, "url").is_ok(), "{ok}");
        }
        for bad in [
            "wss://[::1]@relay.example.org",
            "wss://[fe80::1%]",
            "wss://[fe80::1%a%b]",
            "wss://[v.fe]",
            "wss://[vz.fe]",
            "wss://[v1.]",
            "wss://[1.2.3.4]",
            "wss://a[::1]",
            "wss://[::1]x",
            "wss://[::1",
            "wss://::1]",
        ] {
            assert!(split(bad, "url").is_err(), "{bad}");
        }
    }
}
