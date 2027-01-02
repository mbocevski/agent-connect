//! SPEC §10.2 endpoint limits and the §7.2 kind, part and depth checks
//! (`agentconnect.limits`).
//!
//! The SPEC defaults ([`Limits::default`]):
//!
//! - Messages are at most 256 KiB (the canonical JSON of the inner message).
//! - Each sender instance may send 30 messages per minute, all instances of
//!   one identity together 3 times that, and a group 120.
//! - Updates for a task this instance asked for have their own budget: 300
//!   per minute per task and sender instance, 3 times that for all of one
//!   identity's tasks, and 1200 for the group's. The first update of a task
//!   in the window counts as an ordinary message. Other task updates get the
//!   message rates, in windows of their own.
//! - A2A parts may be `text` or `data`; `file` parts are disabled.
//! - Only the kinds of §7.2/§7.3 are delivered; unknown kinds are ignored.
//!
//! A group, or one sender in it, can have lower values, never higher ones.
//! Rates are counted on the runtime's clock over a sliding 60-second
//! window, separately for what is received and what is queued.
//!
//! JSON from a peer is read with [`loads`]. Rust strings can't hold a lone
//! surrogate, and the parser refuses the escape for one, so the Python
//! module's lone-surrogate check is the parser's here.

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::fmt::Write as _;
use std::sync::Arc;

use agentconnect_core::clock::Clock;
use serde_json::{Map, Value};

/// Largest inner message, bytes of canonical JSON.
pub const MAX_MESSAGE_BYTES: usize = 256 * 1024;
/// Messages per minute from one sender instance.
pub const SENDER_PER_MINUTE: usize = 30;
/// Messages per minute in one group.
pub const GROUP_PER_MINUTE: usize = 120;
/// All instances of an identity: this many times [`SENDER_PER_MINUTE`].
pub const IDENTITY_RATE_MULTIPLE: usize = 3;
/// Updates per minute for one task and sender instance.
pub const TASK_PER_MINUTE: usize = 300;
/// Task updates per minute from the whole group.
pub const GROUP_TASK_PER_MINUTE: usize = 1200;
/// Rate windows tracked at most (the least recently used go first).
pub const MAX_KEYS: usize = 50_000;
/// Emptied windows are swept once more than this many are tracked.
pub const SWEEP_FLOOR: usize = 256;
/// Longer `taskId`s get no task budget.
pub const MAX_TASK_ID: usize = 256;
/// SPEC §7.2: `hop` is a u32.
pub const U32_MAX: u64 = 4_294_967_295;
/// SPEC §7.2: nesting of the inner message, itself the first level.
pub const MAX_DEPTH: usize = 64;
/// What wraps an inner message (a relay frame, an adapter payload) nests a
/// few levels more: JSON read from it is bounded at this.
pub const MAX_PAYLOAD_DEPTH: usize = 2 * MAX_DEPTH;
/// SPEC §7.2: entries in `to` and `addressee`.
pub const MAX_RECIPIENTS: usize = 50;
/// Characters in one `to` or `addressee` entry.
pub const MAX_RECIPIENT_LEN: usize = 128;
/// Largest `file` part, when files are allowed.
pub const DEFAULT_MAX_FILE_BYTES: usize = 64 * 1024;
/// The sliding window, seconds.
pub const WINDOW_SECS: f64 = 60.0;
/// Rate-exempt messages per reconnect drain, all senders.
pub const MAX_DRAIN_EXEMPT: usize = 1000;
/// ...and per identity, this many times its `sender_per_minute`...
pub const DRAIN_RATE_MULTIPLE: usize = 2;
/// ...in any hour, however many drains.
pub const DRAIN_WINDOW_SECS: i64 = 3600;

/// The kinds of SPEC §7.2 and §7.3.
pub const KNOWN_KINDS: [&str; 12] = [
    "a2a.message",
    "a2a.task_status",
    "a2a.task_artifact",
    "a2a.agent_card",
    "a2a.task_cancel",
    "control.leave",
    "control.close",
    "control.floor",
    "control.pause",
    "control.resume",
    "control.capabilities",
    "control.beacon",
];
/// The kinds that update a task.
pub const TASK_UPDATE_KINDS: [&str; 2] = ["a2a.task_status", "a2a.task_artifact"];
const PART_FIELDS: [&str; 5] = ["text", "data", "file", "raw", "url"];
const PART_EXTRAS: [&str; 4] = ["kind", "metadata", "filename", "mediaType"];

/// The §10.2 limits one message is held to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    /// Largest inner message.
    pub max_message_bytes: usize,
    /// Per sender instance, per minute.
    pub sender_per_minute: usize,
    /// Per group, per minute.
    pub group_per_minute: usize,
    /// All of an identity's instances: this many times the sender rate.
    pub identity_rate_multiple: usize,
    /// Per task and sender instance, per minute.
    pub task_per_minute: usize,
    /// All of a group's task updates, per minute.
    pub group_task_per_minute: usize,
    /// Whether `file` parts are allowed.
    pub allow_files: bool,
    /// Largest `file` part.
    pub max_file_bytes: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_message_bytes: MAX_MESSAGE_BYTES,
            sender_per_minute: SENDER_PER_MINUTE,
            group_per_minute: GROUP_PER_MINUTE,
            identity_rate_multiple: IDENTITY_RATE_MULTIPLE,
            task_per_minute: TASK_PER_MINUTE,
            group_task_per_minute: GROUP_TASK_PER_MINUTE,
            allow_files: false,
            max_file_bytes: DEFAULT_MAX_FILE_BYTES,
        }
    }
}

/// What one A2A part is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PartKind {
    /// `text`.
    Text,
    /// `data`.
    Data,
    /// `file`, `raw` or `url`.
    File,
    /// Anything else (testdata/a2a-parts.json).
    Invalid,
}

impl PartKind {
    /// Its name.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            PartKind::Text => "text",
            PartKind::Data => "data",
            PartKind::File => "file",
            PartKind::Invalid => "invalid",
        }
    }
}

/// The kind of one A2A part. A part has exactly one content member (A2A
/// 1.0: `text`, `data`, `raw` or `url`; A2A 0.x: `file`), an optional `kind`
/// (A2A 0.x) that must name it, and otherwise only `metadata`, `filename`
/// and `mediaType`. Anything else is [`PartKind::Invalid`]: a member could
/// otherwise ride along under a kind that is checked and shown as another.
#[must_use]
pub fn part_kind(part: &Value) -> PartKind {
    let Some(part) = part.as_object() else {
        return PartKind::Invalid;
    };
    let keys: Vec<&str> = part.keys().map(String::as_str).collect();
    part_kind_of(
        &keys,
        part.get("text").is_some_and(Value::is_string),
        // A `kind` that is no string names nothing.
        part.get("kind").map(|k| k.as_str().unwrap_or_default()),
    )
}

/// [`part_kind`] of a part held as something else than a [`Value`]: its
/// `keys`, whether its `text` is a string, and its `kind`, if it has one
/// (the empty string for one that isn't a string).
#[must_use]
pub fn part_kind_of(keys: &[&str], text_is_string: bool, kind: Option<&str>) -> PartKind {
    let mut present = PART_FIELDS.iter().filter(|f| keys.contains(f));
    let (Some(member), None) = (present.next(), present.next()) else {
        return PartKind::Invalid;
    };
    if !keys.iter().all(|k| k == member || PART_EXTRAS.contains(k)) {
        return PartKind::Invalid;
    }
    let found = match *member {
        "text" if text_is_string => PartKind::Text,
        "text" => return PartKind::Invalid,
        "data" => PartKind::Data,
        _ => PartKind::File,
    };
    match kind {
        Some(kind) if kind != found.as_str() => PartKind::Invalid,
        _ => found,
    }
}

/// A part list that isn't a list reads as one invalid part (`Null`).
fn part_list(parts: Option<&Value>) -> Vec<&Value> {
    match parts {
        None => Vec::new(),
        Some(Value::Array(list)) => list.iter().collect(),
        Some(_) => vec![&Value::Null],
    }
}

/// Every part list a body of `kind` carries.
fn parts_of<'a>(kind: &str, body: &'a Map<String, Value>) -> Vec<&'a Value> {
    match kind {
        "a2a.message" => part_list(body.get("parts")),
        "a2a.task_artifact" => part_list(
            body.get("artifact")
                .and_then(Value::as_object)
                .and_then(|a| a.get("parts")),
        ),
        "a2a.task_status" => part_list(
            body.get("status")
                .and_then(Value::as_object)
                .and_then(|s| s.get("message"))
                .and_then(Value::as_object)
                .and_then(|m| m.get("parts")),
        ),
        _ => Vec::new(),
    }
}

/// Whether `value` nests objects and arrays more than `limit` levels
/// (`value` itself, if it is one, is the first). Iterative, so it can't
/// run out of stack on what it measures.
#[must_use]
pub fn too_deep(value: &Value, limit: usize) -> bool {
    let mut stack = vec![(value, 1usize)];
    while let Some((node, depth)) = stack.pop() {
        let children: Vec<&Value> = match node {
            Value::Object(map) => map.values().collect(),
            Value::Array(list) => list.iter().collect(),
            _ => continue,
        };
        if depth > limit {
            return true;
        }
        stack.extend(children.into_iter().map(|c| (c, depth + 1)));
    }
    false
}

/// Whether the JSON `text` nests arrays and objects past `limit` levels,
/// read without parsing it: brackets are counted outside strings, in time
/// linear in the text. The same three passes as the Python: escapes go
/// first (a backslash with the character after it), then strings, then
/// everything but brackets. On valid JSON the depth is exact; on anything
/// else it can differ only after the first place a parser refuses.
#[must_use]
pub fn json_too_deep(text: &[u8], limit: usize) -> bool {
    let mut unescaped = Vec::with_capacity(text.len());
    let mut i = 0;
    while i < text.len() {
        if text[i] == b'\\' && i + 1 < text.len() {
            // The character after it may be several bytes; none of them is a
            // quote, a backslash or a bracket.
            i += 2;
        } else {
            unescaped.push(text[i]);
            i += 1;
        }
    }
    let mut brackets = Vec::new();
    let mut i = 0;
    while i < unescaped.len() {
        let c = unescaped[i];
        if c == b'"'
            && let Some(close) = unescaped[i + 1..].iter().position(|&b| b == b'"')
        {
            i += close + 2;
            continue;
        }
        if matches!(c, b'[' | b'{' | b']' | b'}') {
            brackets.push(c);
        }
        i += 1;
    }
    let opening = brackets.iter().filter(|&&b| b == b'[' || b == b'{').count();
    if opening <= limit {
        return false;
    }
    let mut depth: i64 = 0;
    let limit = i64::try_from(limit).unwrap_or(i64::MAX);
    for b in brackets {
        depth += if b == b'[' || b == b'{' { 1 } else { -1 };
        if depth > limit {
            return true;
        }
    }
    false
}

/// Why [`loads`] refused a text.
#[derive(Debug, thiserror::Error)]
pub enum LoadError {
    /// It isn't UTF-8.
    #[error("not UTF-8")]
    NotUtf8,
    /// It nests past the limit; it wasn't parsed.
    #[error("JSON nested too deep")]
    TooDeep,
    /// It holds an integer outside 64 bits (SPEC §7.2), which `serde_json`
    /// would read as a float; the Python runtime refuses it too.
    #[error("integer out of range")]
    IntOutOfRange,
    /// It isn't JSON. That includes `NaN`, `Infinity`, a float past the
    /// largest double and a lone surrogate, which the Python runtime refuses
    /// as well.
    #[error("not JSON: {0}")]
    NotJson(#[from] serde_json::Error),
}

/// Whether `text` (JSON, or something like it) holds an integer, outside a
/// string, that is outside 64 bits (below `-2^63` or above `2^64 - 1`), or
/// is `-0`. One pass; a number with a fraction or an exponent is a float,
/// not checked.
#[must_use]
pub(crate) fn int_out_of_range(text: &[u8]) -> bool {
    let mut i = 0;
    while i < text.len() {
        match text[i] {
            b'"' => {
                i += 1;
                while i < text.len() && text[i] != b'"' {
                    i += if text[i] == b'\\' { 2 } else { 1 };
                }
                i += 1;
            }
            b'-' | b'0'..=b'9' => {
                let start = i;
                while i < text.len()
                    && matches!(text[i], b'-' | b'+' | b'.' | b'e' | b'E' | b'0'..=b'9')
                {
                    i += 1;
                }
                let token = &text[start..i];
                if token.iter().any(|b| matches!(b, b'.' | b'e' | b'E')) {
                    continue;
                }
                let (negative, digits) = match token.split_first() {
                    Some((b'-', rest)) => (true, rest),
                    _ => (false, token),
                };
                // 20 digits hold every 64-bit integer; more never fit.
                let value = (digits.len() <= 20)
                    .then(|| std::str::from_utf8(digits).ok()?.parse::<u128>().ok())
                    .flatten();
                // `-0` too: `serde_json` reads it as the float -0.0, Python as
                // the integer 0, so both refuse it (no encoder writes it).
                let fits = value.is_some_and(|v| {
                    if negative {
                        (1..=1 << 63).contains(&v)
                    } else {
                        v <= u128::from(u64::MAX)
                    }
                });
                if !fits && !digits.is_empty() {
                    return true;
                }
            }
            _ => i += 1,
        }
    }
    false
}

/// Parse JSON a peer or the relay controls: UTF-8 only, nested at most
/// `limit` levels (checked before the parser runs, [`json_too_deep`]), and
/// only what both runtimes hold exactly: no `NaN` or `Infinity`, no float
/// past the largest double, no integer outside 64 bits and no lone
/// surrogate (SPEC §7.2; `agentconnect.limits.loads` refuses the same).
///
/// # Errors
///
/// [`LoadError`].
pub fn loads(text: &[u8], limit: usize) -> Result<Value, LoadError> {
    load_as(text, limit)
}

/// [`loads`], into any type `serde` builds: the same checks, then the
/// value as `T` (as [`crate::pyjson::Json`], which keeps key order).
///
/// # Errors
///
/// [`LoadError`].
pub fn load_as<T: serde::de::DeserializeOwned>(text: &[u8], limit: usize) -> Result<T, LoadError> {
    let text = std::str::from_utf8(text).map_err(|_| LoadError::NotUtf8)?;
    if json_too_deep(text.as_bytes(), limit) {
        return Err(LoadError::TooDeep);
    }
    if int_out_of_range(text.as_bytes()) {
        return Err(LoadError::IntOutOfRange);
    }
    let mut de = serde_json::Deserializer::from_str(text);
    // The depth was checked above, so the parser's own recursion limit is
    // only in the way of [`MAX_PAYLOAD_DEPTH`].
    de.disable_recursion_limit();
    let value = serde::de::Deserialize::deserialize(&mut de)?;
    de.end()?;
    Ok(value)
}

/// A received inner message (SPEC §7.2): a UTF-8 JSON object nested at
/// most [`MAX_DEPTH`] levels, else `None`. JSON deeper than that is
/// refused before it is parsed.
#[must_use]
pub fn parse_inner(plaintext: &[u8]) -> Option<Map<String, Value>> {
    match loads(plaintext, MAX_DEPTH).ok()? {
        Value::Object(inner) if !map_too_deep(&inner) => Some(inner),
        _ => None,
    }
}

/// Whether `value` is a SPEC §7.2 `hop`: an integer from 0 to 2^32 - 1.
#[must_use]
pub fn valid_hop(value: &Value) -> bool {
    value.as_u64().is_some_and(|h| h <= U32_MAX)
}

fn recipients_ok(list: &[Value]) -> bool {
    list.len() <= MAX_RECIPIENTS
}

fn short(s: &str) -> bool {
    s.chars().count() <= MAX_RECIPIENT_LEN
}

/// `malformed` if `inner` breaks the SPEC §7.2 bounds that keep one message
/// from costing the receiver more than its size: nesting past
/// [`MAX_DEPTH`], a `hop` outside a u32, a `to` that isn't a list of at most
/// [`MAX_RECIPIENTS`] strings of at most [`MAX_RECIPIENT_LEN`] characters,
/// an `addressee` list longer than that or with a longer string, or a `kind`
/// that isn't a string. (Any other `addressee` shape triggers nobody, SPEC
/// §9.3.)
#[must_use]
pub fn inner_problem(inner: &Map<String, Value>) -> Option<&'static str> {
    if inner.get("kind").is_some_and(|k| !k.is_string()) {
        return Some("malformed");
    }
    if inner.get("hop").is_some_and(|h| !valid_hop(h)) {
        return Some("malformed");
    }
    match inner.get("to") {
        None => {}
        Some(Value::Array(to))
            if recipients_ok(to) && to.iter().all(|r| r.as_str().is_some_and(short)) => {}
        Some(_) => return Some("malformed"),
    }
    if let Some(Value::Array(addressee)) = inner.get("addressee")
        && (!recipients_ok(addressee)
            || addressee
                .iter()
                .any(|r| r.as_str().is_some_and(|s| !short(s))))
    {
        return Some("malformed");
    }
    if map_too_deep(inner) {
        return Some("malformed");
    }
    None
}

/// [`too_deep`] for an object, with the limit [`MAX_DEPTH`]: its members
/// are its second level.
fn map_too_deep(map: &Map<String, Value>) -> bool {
    map.values().any(|v| too_deep(v, MAX_DEPTH - 1))
}

/// `value` as Python's `json.dumps(value, sort_keys=True,
/// separators=(",", ":"))` writes it: keys sorted, every character outside
/// printable ASCII escaped, floats as Python's `repr`. Only its length is
/// used (a `file` part's size), and that must match the Python's.
fn python_canonical(value: &Value, out: &mut String) {
    match value {
        Value::Null => out.push_str("null"),
        Value::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        // A JSON number is an i64, a u64 or an f64 (serde_json keeps no other).
        Value::Number(n) => match (n.as_i64(), n.as_u64()) {
            (Some(i), _) => {
                let _ = write!(out, "{i}");
            }
            (None, Some(u)) => {
                let _ = write!(out, "{u}");
            }
            (None, None) => out.push_str(&python_float(n.as_f64().unwrap_or_default())),
        },
        Value::String(s) => python_string(s, out),
        Value::Array(list) => {
            out.push('[');
            for (i, v) in list.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                python_canonical(v, out);
            }
            out.push(']');
        }
        Value::Object(map) => {
            let sorted: BTreeMap<&String, &Value> = map.iter().collect();
            out.push('{');
            for (i, (k, v)) in sorted.into_iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                python_string(k, out);
                out.push(':');
                python_canonical(v, out);
            }
            out.push('}');
        }
    }
}

fn python_string(s: &str, out: &mut String) {
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{8}' => out.push_str("\\b"),
            '\u{c}' => out.push_str("\\f"),
            ' '..='~' => out.push(c),
            _ => {
                let mut units = [0u16; 2];
                for unit in c.encode_utf16(&mut units) {
                    let _ = write!(out, "\\u{unit:04x}");
                }
            }
        }
    }
    out.push('"');
}

/// Python's `repr` of a finite float: the shortest digits that read back,
/// positional for exponents from -4 to 15, else `d.ddde+XX`.
fn python_float(f: f64) -> String {
    let sci = format!("{f:e}");
    let (mantissa, exponent) = sci.split_once('e').unwrap_or((&sci, "0"));
    let exponent: i32 = exponent.parse().unwrap_or(0);
    let negative = mantissa.starts_with('-');
    let digits: String = mantissa.chars().filter(char::is_ascii_digit).collect();
    let sign = if negative { "-" } else { "" };
    if (-4..16).contains(&exponent) {
        let point = exponent + 1;
        let len = i32::try_from(digits.len()).unwrap_or(i32::MAX);
        let body = if point <= 0 {
            format!(
                "0.{}{digits}",
                "0".repeat(usize::try_from(-point).unwrap_or(0))
            )
        } else if point >= len {
            format!(
                "{digits}{}.0",
                "0".repeat(usize::try_from(point - len).unwrap_or(0))
            )
        } else {
            let (int, frac) = digits.split_at(usize::try_from(point).unwrap_or(0));
            format!("{int}.{frac}")
        };
        format!("{sign}{body}")
    } else {
        let mantissa = mantissa.trim_start_matches('-');
        let e_sign = if exponent < 0 { '-' } else { '+' };
        format!("{sign}{mantissa}e{e_sign}{:02}", exponent.abs())
    }
}

/// A part's size as [`content_problem`] measures a `file` part: the bytes
/// of Python's canonical JSON of it (sorted keys, everything outside
/// printable ASCII escaped, floats as Python's `repr`), so a limit falls at
/// the same byte in both runtimes.
#[must_use]
pub fn part_size(part: &Value) -> usize {
    canonical_len(part)
}

/// The bytes of Python's canonical JSON of `value` (see [`part_size`]).
pub(crate) fn canonical_len(value: &Value) -> usize {
    let mut out = String::new();
    python_canonical(value, &mut out);
    out.len()
}

/// Why `inner` (`size` bytes of canonical JSON) breaks SPEC §10.2/§7.2
/// under `limits`: `unknown_kind`, `too_large`, `malformed` (past the
/// bounds of [`inner_problem`], a body that isn't an object, or one
/// [`crate::schemas::schema_ok`] refuses: a control, card or cancel outside
/// its strict schema), `part_kind` or `file_too_large`.
#[must_use]
pub fn content_problem(
    inner: &Map<String, Value>,
    size: usize,
    limits: &Limits,
) -> Option<&'static str> {
    let Some(kind) = inner
        .get("kind")
        .and_then(Value::as_str)
        .filter(|k| KNOWN_KINDS.contains(k))
    else {
        return Some("unknown_kind");
    };
    if size > limits.max_message_bytes {
        return Some("too_large");
    }
    if inner_problem(inner).is_some() {
        return Some("malformed");
    }
    let Some(body) = inner.get("body").and_then(Value::as_object) else {
        return Some("malformed");
    };
    if !crate::schemas::schema_ok(kind, body) {
        return Some("malformed");
    }
    for part in parts_of(kind, body) {
        match part_kind(part) {
            PartKind::Invalid => return Some("malformed"),
            PartKind::File if !limits.allow_files => return Some("part_kind"),
            PartKind::File if part_size(part) > limits.max_file_bytes => {
                return Some("file_too_large");
            }
            _ => {}
        }
    }
    None
}

/// Counts each of a window's `times`, oldest first, that is later than `now` as
/// `now`: the clock was ahead then and was put back. So it stays counted, and
/// for no longer than the window from now on.
pub(crate) fn none_later<T: PartialOrd + Copy>(times: &mut VecDeque<T>, now: T) {
    for t in times.iter_mut().rev().take_while(|t| **t > now) {
        *t = now;
    }
}

/// How many messages of a reconnect drain (SPEC §8.2/§10.2) skip the
/// rates: at most `total` per connection, and per sender at most what
/// [`DrainBudget::take`] is given within [`DRAIN_WINDOW_SECS`], across
/// connections. The relay decides when a drain starts and ends, so a relay
/// colluding with a member must not get it a fresh exemption by
/// reconnecting (SR-36).
#[derive(Debug)]
pub struct DrainBudget {
    total: usize,
    used: usize,
    times: HashMap<String, VecDeque<i64>>,
}

impl Default for DrainBudget {
    fn default() -> Self {
        Self::new(MAX_DRAIN_EXEMPT)
    }
}

impl DrainBudget {
    /// A budget of `total` exempt messages per connection.
    #[must_use]
    pub fn new(total: usize) -> Self {
        Self {
            total,
            used: 0,
            times: HashMap::new(),
        }
    }

    /// How many senders are remembered.
    #[must_use]
    pub fn senders(&self) -> usize {
        self.times.len()
    }

    /// Whether `sender` is remembered.
    #[must_use]
    pub fn remembers(&self, sender: &str) -> bool {
        self.times.contains_key(sender)
    }

    /// A new connection: a new total. Each sender's window carries on; with
    /// `now`, a sender whose newest exempt message is older than the window
    /// is forgotten, so one-off senders don't stay in memory.
    pub fn reset(&mut self, now: Option<i64>) {
        self.used = 0;
        if let Some(now) = now {
            let cutoff = now - DRAIN_WINDOW_SECS;
            self.times.retain(|_, times| {
                none_later(times, now);
                times.back().is_some_and(|&t| t > cutoff)
            });
        }
    }

    /// Count one exempt message from `sender` at `now` (Unix seconds);
    /// false when `sender` had `cap` within the window or the connection's
    /// total is spent.
    pub fn take(&mut self, sender: &str, cap: usize, now: i64) -> bool {
        let times = self.times.entry(sender.to_owned()).or_default();
        none_later(times, now);
        while times.front().is_some_and(|&t| t <= now - DRAIN_WINDOW_SECS) {
            times.pop_front();
        }
        if self.used >= self.total || times.len() >= cap {
            if times.is_empty() {
                self.times.remove(sender);
            }
            return false;
        }
        times.push_back(now);
        self.used += 1;
        true
    }

    /// Give back `sender`'s newest exemption: its message's transaction
    /// rolled back, so the message comes again and is counted then.
    pub fn give_back(&mut self, sender: &str) {
        let Some(times) = self.times.get_mut(sender) else {
            return;
        };
        if times.pop_back().is_some() {
            self.used = self.used.saturating_sub(1);
        }
        if times.is_empty() {
            self.times.remove(sender);
        }
    }
}

type Key = (String, String);

/// Sliding-window counts per sender instance, identity, group and task.
///
/// Each direction has its own windows (`in` for what peers send to this
/// member, `out` for what it sends). The state is bounded: windows that
/// emptied are swept away once the map grows, and past `max_keys` the
/// least recently used are evicted.
pub struct RateLimiter {
    clock: Arc<dyn Clock>,
    max_keys: usize,
    seen: HashMap<Key, (VecDeque<f64>, u64)>,
    order: BTreeMap<u64, Key>,
    stamp: u64,
    sweep_at: usize,
    /// What the calls since [`RateLimiter::taken`] last drained counted, so
    /// a caller can give it back ([`RateLimiter::give_back`]); `None`: not
    /// recorded.
    taken: Option<Vec<Taken>>,
}

/// One count a [`RateLimiter`] took: its window and its time.
#[derive(Clone, Debug, PartialEq)]
pub struct Taken {
    key: Key,
    at: f64,
}

impl std::fmt::Debug for RateLimiter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RateLimiter")
            .field("windows", &self.seen.len())
            .finish_non_exhaustive()
    }
}

impl RateLimiter {
    /// A limiter on `clock`, tracking at most `max_keys` windows.
    #[must_use]
    pub fn new(clock: Arc<dyn Clock>, max_keys: usize) -> Self {
        Self {
            clock,
            max_keys,
            seen: HashMap::new(),
            order: BTreeMap::new(),
            stamp: 0,
            sweep_at: SWEEP_FLOOR,
            taken: None,
        }
    }

    /// This limiter, recording what it counts until drained
    /// ([`RateLimiter::taken`]).
    #[must_use]
    pub fn recording(mut self) -> Self {
        self.taken = Some(Vec::new());
        self
    }

    /// What it counted since the last call (none unless recording).
    pub fn taken(&mut self) -> Vec<Taken> {
        self.taken.as_mut().map_or_else(Vec::new, std::mem::take)
    }

    /// Give back counts it took: each comes out of its window, if the
    /// window still holds it. A count is never given back twice: the caller
    /// gives back what [`RateLimiter::taken`] handed it, once.
    pub fn give_back(&mut self, taken: &[Taken]) {
        for Taken { key, at } in taken {
            if let Some((times, _)) = self.seen.get_mut(key)
                // The very value it pushed: compared bit for bit.
                && let Some(i) = times.iter().rposition(|t| t.to_bits() == at.to_bits())
            {
                times.remove(i);
            }
        }
    }

    fn now(&self) -> f64 {
        #[allow(clippy::cast_precision_loss)]
        let ms = self.clock.unix_millis() as f64;
        ms / 1000.0
    }

    /// How many windows are tracked.
    #[must_use]
    pub fn size(&self) -> usize {
        self.seen.len()
    }

    /// The window under `key`, emptied of what slid out, as the most
    /// recently used.
    fn count(&mut self, key: &Key, now: f64) -> usize {
        self.stamp += 1;
        let stamp = self.stamp;
        let (times, old) = self.seen.entry(key.clone()).or_insert((VecDeque::new(), 0));
        self.order.remove(old);
        *old = stamp;
        self.order.insert(stamp, key.clone());
        none_later(times, now);
        while times.front().is_some_and(|&t| t <= now - WINDOW_SECS) {
            times.pop_front();
        }
        times.len()
    }

    fn sweep(&mut self, now: f64) {
        if self.seen.len() <= self.sweep_at {
            return;
        }
        for (times, _) in self.seen.values_mut() {
            none_later(times, now);
        }
        let stale: Vec<Key> = self
            .seen
            .iter()
            .filter(|(_, (t, _))| t.back().is_none_or(|&last| last <= now - WINDOW_SECS))
            .map(|(k, _)| k.clone())
            .collect();
        for key in stale {
            self.forget(&key);
        }
        while self.seen.len() > self.max_keys
            && let Some((_, key)) = self.order.pop_first()
        {
            self.seen.remove(&key);
        }
        self.sweep_at = SWEEP_FLOOR.max(2 * self.seen.len());
    }

    /// Forget every window of `group_id`.
    pub fn forget_group(&mut self, group_id: &str) {
        let keys: Vec<Key> = self
            .seen
            .keys()
            .filter(|(g, _)| g == group_id)
            .cloned()
            .collect();
        for key in keys {
            self.forget(&key);
        }
    }

    /// Drop the window under `key`, if there is one.
    fn forget(&mut self, key: &Key) {
        if let Some((_, stamp)) = self.seen.remove(key) {
            self.order.remove(&stamp);
        }
    }

    fn windows(
        group_id: &str,
        sender: &str,
        identity: Option<&str>,
        limits: &Limits,
        direction: &str,
    ) -> Vec<(Key, usize)> {
        let key = |name: String| (group_id.to_owned(), name);
        let mut windows = vec![
            (
                key(format!("{direction}\0{sender}")),
                limits.sender_per_minute,
            ),
            (key(format!("{direction}\0group")), limits.group_per_minute),
        ];
        if let Some(identity) = identity {
            let cap = limits.sender_per_minute * limits.identity_rate_multiple;
            windows.push((key(format!("{direction}\0id\0{identity}")), cap));
        }
        windows
    }

    /// Count in every window, or in none when one is full. A key listed
    /// twice counts twice, as in the Python.
    fn take(&mut self, windows: &[(Key, usize)], now: f64) -> bool {
        let mut full = false;
        for (key, limit) in windows {
            full |= self.count(key, now) >= *limit;
        }
        if full {
            return false;
        }
        for (key, _) in windows {
            // `count` made the window above.
            self.seen
                .entry(key.clone())
                .or_insert_with(|| (VecDeque::new(), 0))
                .0
                .push_back(now);
            if let Some(taken) = self.taken.as_mut() {
                taken.push(Taken {
                    key: key.clone(),
                    at: now,
                });
            }
        }
        true
    }

    /// Count one message from `sender` (an instance); false if it is over a
    /// limit (and then it doesn't count). With `identity`, all instances of
    /// that identity together are also held to `identity_rate_multiple`
    /// times the per-sender rate.
    pub fn allow(
        &mut self,
        group_id: &str,
        sender: &str,
        limits: &Limits,
        identity: Option<&str>,
        direction: &str,
    ) -> bool {
        let now = self.now();
        let windows = Self::windows(group_id, sender, identity, limits, direction);
        let ok = self.take(&windows, now);
        self.sweep(now);
        ok
    }

    /// How many more messages [`Self::allow`] would count now.
    pub fn room(
        &mut self,
        group_id: &str,
        sender: &str,
        limits: &Limits,
        identity: Option<&str>,
        direction: &str,
    ) -> usize {
        let now = self.now();
        let windows = Self::windows(group_id, sender, identity, limits, direction);
        let room = windows
            .iter()
            .map(|(key, limit)| limit.saturating_sub(self.count(key, now)))
            .min();
        self.sweep(now);
        room.unwrap_or_default()
    }

    /// Count one inner message against its budget (SPEC §10.2). A task
    /// update that isn't `requested` counts against the message rates, in
    /// windows of their own. Any other task update counts against its
    /// task's budget, all of the identity's task updates and the group's;
    /// the first update of a task in the window also counts as an ordinary
    /// message. Anything else counts against the message rates.
    #[allow(clippy::too_many_arguments)]
    pub fn allow_inner(
        &mut self,
        group_id: &str,
        sender: &str,
        kind: Option<&str>,
        body: &Value,
        limits: &Limits,
        identity: Option<&str>,
        direction: &str,
        requested: bool,
    ) -> bool {
        let task_update = kind.is_some_and(|k| TASK_UPDATE_KINDS.contains(&k));
        if task_update && !requested {
            let context = format!("{direction}\0context");
            return self.allow(group_id, sender, limits, identity, &context);
        }
        let task = if task_update {
            body.as_object()
                .and_then(|b| b.get("taskId"))
                .and_then(Value::as_str)
        } else {
            None
        };
        let Some(task) = task.filter(|t| (1..=MAX_TASK_ID).contains(&t.chars().count())) else {
            return self.allow(group_id, sender, limits, identity, direction);
        };
        let now = self.now();
        let key = |name: String| (group_id.to_owned(), name);
        let prefix = format!("{direction}\0task");
        let mut windows = vec![
            (
                key(format!("{prefix}\0{sender}\0{task}")),
                limits.task_per_minute,
            ),
            (
                key(format!("{prefix}\0group")),
                limits.group_task_per_minute,
            ),
        ];
        if let Some(identity) = identity {
            let cap = limits.task_per_minute * limits.identity_rate_multiple;
            windows.push((key(format!("{prefix}\0id\0{identity}")), cap));
        }
        if self.count(&windows[0].0, now) == 0 {
            // A task new in this window opens with an ordinary message.
            windows.extend(Self::windows(group_id, sender, identity, limits, direction));
        }
        let ok = self.take(&windows, now);
        self.sweep(now);
        ok
    }
}

#[cfg(test)]
mod tests;
