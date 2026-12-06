//! The restricted profile (ADR-007 Decision 6), as
//! `agentconnect.runtime.tier` keeps it.
//!
//! A restricted tier's group is held to these limits, whatever its safety
//! policy and group policy say: each value is a default the human may change
//! for a rule with the restricted profile, in its caps' `restricted`, up to
//! its ceiling, and no setting goes past a ceiling. A stored value that isn't
//! valid gives the defaults (they are the low ones). The lifetime holds for
//! every connection in a tier group, whatever rule made it.
//!
//! `testdata/runtime-trust-tier.json` holds the Python's answers
//! (`scripts/gen_trust_vectors.py`); `tests/trust_tier_vectors.rs` checks
//! this module against them.

use std::collections::BTreeMap;
use std::fmt::Write as _;

use serde_json::Value;
use unicode_properties::{GeneralCategoryGroup, UnicodeGeneralCategory};

use crate::policy::Settings;
use crate::pyjson::Json;

const KIB: i64 = 1024;
const MIB: i64 = 1024 * KIB;
const DAY: i64 = 86_400;

/// One limit of the profile: its default and its ceiling.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limit {
    /// The limit's name.
    pub name: &'static str,
    /// Its value unless the rule says otherwise.
    pub default: i64,
    /// The most a rule may set it to.
    pub ceiling: i64,
}

/// A limit's row. (A macro, not a `const fn`: that would be code that only
/// runs at compile time.)
macro_rules! limit {
    ($name:literal, $default:expr, $ceiling:expr) => {
        Limit {
            name: $name,
            default: $default,
            ceiling: $ceiling,
        }
    };
}

/// ADR-007 Decision 6's table: the defaults, and the ceilings.
pub const LIMITS: [Limit; 11] = [
    limit!("max_message_bytes", 16 * KIB, 64 * KIB),
    // Per sender instance, per minute.
    limit!("sender_per_minute", 4, 30),
    limit!("connection_messages_per_day", 100, 1000),
    limit!("rule_messages_per_day", 1000, 10_000),
    limit!("rule_bytes_per_day", 16 * MIB, 256 * MIB),
    // Per task, per minute.
    limit!("task_per_minute", 20, 300),
    limit!("connection_task_updates_per_day", 200, 2000),
    // What the restricted endpoint sends, per connection.
    limit!("endpoint_sends_per_day", 100, 1000),
    limit!("max_agent_turns", 4, 20),
    // The stranger and this instance: no replicas.
    limit!("max_members", 2, 2),
    limit!("lifetime_secs", DAY, 7 * DAY),
];

/// The safety policy's limits a tier group's profile caps, for the group
/// and for every sender's overrides.
const CLAMPED: [&str; 3] = ["max_message_bytes", "sender_per_minute", "task_per_minute"];

/// The profile's values: the defaults, with `raw`'s changes (a rule's caps'
/// `restricted`, read in order). Refused, with the Python's message, for an
/// unknown name or a value that isn't a whole number from 1 to its ceiling;
/// the first change refused is the first in `raw`'s order.
///
/// # Errors
///
/// The message for the first change refused.
pub fn restricted_limits(raw: Option<&Json>) -> Result<BTreeMap<&'static str, i64>, String> {
    let mut out: BTreeMap<&'static str, i64> = LIMITS.iter().map(|l| (l.name, l.default)).collect();
    let Some(Json::Object(changes)) = raw else {
        return Ok(out);
    };
    for (name, value) in changes {
        let Some(limit) = LIMITS.iter().find(|l| l.name == name) else {
            return Err(format!("unknown restricted limit {}", py_repr(name)));
        };
        match value {
            Json::Number(n) if n.as_i64().is_some_and(|v| (1..=limit.ceiling).contains(&v)) => {
                out.insert(limit.name, n.as_i64().unwrap_or_default());
            }
            _ => {
                return Err(format!(
                    "{} must be a whole number from 1 to {}",
                    limit.name, limit.ceiling
                ));
            }
        }
    }
    Ok(out)
}

/// Python's `min` of a setting's value and its limit: any number above the
/// limit becomes the limit, an unsigned one past `i64` too, and a number at
/// or below it is kept as it is. A value that isn't a number is left alone
/// (a stored value always is one).
fn capped(value: Option<&Value>, cap: i64) -> Option<Value> {
    let value = value?;
    // A whole number past `i64` and a float compare as floats: both are
    // above any limit the profile has, or not, as `min` finds.
    let over = if let Some(i) = value.as_i64() {
        i > cap
    } else {
        #[allow(clippy::cast_precision_loss)]
        let cap = cap as f64;
        value.as_f64()? > cap
    };
    Some(if over {
        Value::from(cap)
    } else {
        value.clone()
    })
}

/// A tier group's safety settings: no limit above its profile's, no `file`
/// parts, and the SPEC §10.1 notice always on, for the group and for every
/// sender's overrides.
#[must_use]
pub fn clamp_settings(settings: &Settings, limits: &BTreeMap<&'static str, i64>) -> Settings {
    let mut out = settings.clone();
    // A group's knobs are always set, and always whole numbers.
    let clamped = CLAMPED
        .iter()
        .filter_map(|n| Some((*n, capped(settings.get(n), limits[n])?)));
    for (name, v) in clamped {
        out = out.replaced(name, v);
    }
    out = out
        .replaced("allow_files", Value::Bool(false))
        .replaced("frame_text", Value::Bool(true));
    for values in out.senders.values_mut() {
        values.remove("allow_files");
        values.remove("max_file_bytes");
        for name in CLAMPED {
            if let Some(v) = capped(values.get(name), limits[name]) {
                values.insert(name.to_owned(), v);
            }
        }
    }
    out
}

/// Python's `repr` of a string: quoted with `'` unless it holds a `'` and
/// no `"`, with what `str.isprintable` refuses escaped.
fn py_repr(s: &str) -> String {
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
            c if printable(c) => out.push(c),
            c if (c as u32) < 0x100 => {
                let _ = write!(out, "\\x{:02x}", c as u32);
            }
            c if (c as u32) < 0x1_0000 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => {
                let _ = write!(out, "\\U{:08x}", c as u32);
            }
        }
    }
    out.push(quote);
    out
}

/// `str.isprintable` for one character: not a control, format, surrogate,
/// private-use or unassigned character, and no separator but the ASCII
/// space.
fn printable(c: char) -> bool {
    c == ' '
        || !matches!(
            c.general_category_group(),
            GeneralCategoryGroup::Other | GeneralCategoryGroup::Separator
        )
}
