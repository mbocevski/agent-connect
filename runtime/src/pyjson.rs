//! JSON text as the Python runtime writes it: `json.dumps(value)` with its
//! defaults, which is how the Python store keeps JSON in its TEXT columns
//! (an inbox row's delivery, an event's data). Both runtimes share the
//! database (ADR-011, "no data migration") and the store counts a pending
//! delivery by the bytes of that text (`inbox_pending_bytes`), so the Rust
//! runtime writes the same bytes (`testdata/runtime-json.json`, `dumped`).
//!
//! `json.dumps`' defaults: `", "` between items and `": "` after a key; keys
//! in the order the object holds them, which is the order the received
//! text gave them, as `json.loads` keeps it in a dict; every character
//! outside printable ASCII escaped, as `\u` and four lowercase hex digits,
//! a surrogate pair past the BMP; a float as Python's `repr`.
//!
//! `serde_json::Value` sorts an object's keys, and its `preserve_order`
//! feature would change the core's JSON as well (features are unified across
//! a build), so JSON whose text matters is held as a [`Json`], which keeps
//! keys in order: a key that appears twice keeps its first place and its
//! last value, as a Python dict does. [`loads`] reads one with the checks of
//! [`limits::loads`] (SPEC §7.2), so a value outside what both runtimes hold
//! never gets here.

use std::collections::HashMap;
use std::fmt::{self, Write as _};

use serde::de::{self, Deserialize, Deserializer, MapAccess, SeqAccess, Visitor};
use serde_json::{Number, Value};

use crate::limits::{self, LoadError};

/// A JSON value with its objects' keys in order.
#[derive(Clone, Debug, PartialEq)]
pub enum Json {
    /// `null`.
    Null,
    /// `true` or `false`.
    Bool(bool),
    /// A number: an integer, or a float.
    Number(Number),
    /// A string.
    String(String),
    /// An array.
    Array(Vec<Json>),
    /// An object, its members in order.
    Object(Vec<(String, Json)>),
}

impl Json {
    /// The member `key` of an object, if any.
    #[must_use]
    pub fn get(&self, key: &str) -> Option<&Json> {
        match self {
            Json::Object(members) => members.iter().find(|(k, _)| k == key).map(|(_, v)| v),
            _ => None,
        }
    }
}

impl From<&str> for Json {
    fn from(s: &str) -> Self {
        Json::String(s.to_owned())
    }
}

impl From<String> for Json {
    fn from(s: String) -> Self {
        Json::String(s)
    }
}

impl From<bool> for Json {
    fn from(b: bool) -> Self {
        Json::Bool(b)
    }
}

impl From<i64> for Json {
    fn from(n: i64) -> Self {
        Json::Number(n.into())
    }
}

impl From<u64> for Json {
    fn from(n: u64) -> Self {
        Json::Number(n.into())
    }
}

/// An object with its members in the order written, as a Python dict literal
/// or `dict(a=.., b=..)` holds them: `json_object! { "kind": "x", "n": 1 }`. A value
/// is anything that is `Into<Json>`.
#[macro_export]
macro_rules! json_object {
    ($($key:literal : $value:expr),* $(,)?) => {
        $crate::pyjson::Json::Object(vec![$(($key.to_owned(), $crate::pyjson::Json::from($value))),*])
    };
}

/// Python's truthiness of a JSON value.
#[must_use]
pub fn truthy(value: &Json) -> bool {
    match value {
        Json::Null => false,
        Json::Bool(b) => *b,
        Json::Number(n) => n.as_f64().is_some_and(|f| f != 0.0),
        Json::String(s) => !s.is_empty(),
        Json::Array(a) => !a.is_empty(),
        Json::Object(o) => !o.is_empty(),
    }
}

impl From<&Value> for Json {
    /// The value as this module holds it (an object's keys in `serde_json`'s
    /// order, which is sorted).
    fn from(value: &Value) -> Self {
        match value {
            Value::Null => Json::Null,
            Value::Bool(b) => Json::Bool(*b),
            Value::Number(n) => Json::Number(n.clone()),
            Value::String(s) => Json::String(s.clone()),
            Value::Array(items) => Json::Array(items.iter().map(Json::from).collect()),
            Value::Object(members) => Json::Object(
                members
                    .iter()
                    .map(|(k, v)| (k.clone(), Json::from(v)))
                    .collect(),
            ),
        }
    }
}

impl From<&Json> for Value {
    /// The value as `serde_json` holds it (its keys sorted).
    fn from(json: &Json) -> Self {
        match json {
            Json::Null => Value::Null,
            Json::Bool(b) => Value::Bool(*b),
            Json::Number(n) => Value::Number(n.clone()),
            Json::String(s) => Value::String(s.clone()),
            Json::Array(items) => Value::Array(items.iter().map(Value::from).collect()),
            Json::Object(members) => Value::Object(
                members
                    .iter()
                    .map(|(k, v)| (k.clone(), Value::from(v)))
                    .collect(),
            ),
        }
    }
}

impl<'de> Deserialize<'de> for Json {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_any(JsonVisitor)
    }
}

struct JsonVisitor;

impl<'de> Visitor<'de> for JsonVisitor {
    type Value = Json;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("JSON")
    }

    fn visit_unit<E: de::Error>(self) -> Result<Json, E> {
        Ok(Json::Null)
    }

    fn visit_bool<E: de::Error>(self, b: bool) -> Result<Json, E> {
        Ok(Json::Bool(b))
    }

    fn visit_i64<E: de::Error>(self, n: i64) -> Result<Json, E> {
        Ok(Json::Number(n.into()))
    }

    fn visit_u64<E: de::Error>(self, n: u64) -> Result<Json, E> {
        Ok(Json::Number(n.into()))
    }

    fn visit_f64<E: de::Error>(self, f: f64) -> Result<Json, E> {
        Number::from_f64(f)
            .map(Json::Number)
            .ok_or_else(|| E::custom("not a finite number"))
    }

    fn visit_str<E: de::Error>(self, s: &str) -> Result<Json, E> {
        Ok(Json::String(s.to_owned()))
    }

    fn visit_string<E: de::Error>(self, s: String) -> Result<Json, E> {
        Ok(Json::String(s))
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Json, A::Error> {
        let mut items = Vec::new();
        while let Some(item) = seq.next_element()? {
            items.push(item);
        }
        Ok(Json::Array(items))
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Json, A::Error> {
        let mut members: Vec<(String, Json)> = Vec::new();
        let mut keys = KeyIndex::new();
        while let Some((key, value)) = map.next_entry::<String, Json>()? {
            if let Some(at) = keys.find(&members, &key) {
                members[at].1 = value;
            } else {
                members.push((key, value));
                keys.pushed(&members);
            }
        }
        Ok(Json::Object(members))
    }
}

/// The members an object holds a key at most once, searched while they
/// are few and indexed once they are more: finding a key while building an
/// object stays constant, so building one is linear in its members, however
/// many a peer sends. A repeated key keeps its first place and takes its
/// last value, as a Python dict does.
pub(crate) struct KeyIndex(Option<HashMap<String, usize>>);

/// Past this many members an object's keys are indexed.
const INDEX_FROM: usize = 16;

#[cfg(test)]
thread_local! {
    /// The keys compared by searching, on this thread.
    pub(crate) static COMPARED: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
    /// The keys found through an index, on this thread.
    pub(crate) static LOOKED_UP: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

impl KeyIndex {
    pub(crate) const fn new() -> Self {
        Self(None)
    }

    /// Where `key` is in `members`, if it is.
    pub(crate) fn find<V>(&self, members: &[(String, V)], key: &str) -> Option<usize> {
        match &self.0 {
            Some(index) => {
                #[cfg(test)]
                LOOKED_UP.with(|n| n.set(n.get() + 1));
                index.get(key).copied()
            }
            None => members.iter().position(|(k, _)| {
                #[cfg(test)]
                COMPARED.with(|n| n.set(n.get() + 1));
                k == key
            }),
        }
    }

    /// `members`' last one was just added, under a key it didn't hold.
    pub(crate) fn pushed<V>(&mut self, members: &[(String, V)]) {
        match &mut self.0 {
            Some(index) => {
                let at = members.len() - 1;
                index.insert(members[at].0.clone(), at);
            }
            None if members.len() > INDEX_FROM => {
                let index = members
                    .iter()
                    .enumerate()
                    .map(|(at, (k, _))| (k.clone(), at))
                    .collect();
                self.0 = Some(index);
            }
            None => {}
        }
    }
}

/// JSON text, read as `limits::loads` reads it, keys in order.
///
/// # Errors
///
/// [`LoadError`].
pub fn loads(text: &[u8], limit: usize) -> Result<Json, LoadError> {
    limits::load_as(text, limit)
}

/// `json.dumps(value)`.
#[must_use]
pub fn dumps(value: &Json) -> String {
    let mut out = String::new();
    write(value, &mut out, false);
    out
}

/// `value` with every object's members sorted by key, at every depth: the
/// value `json.dumps(value, sort_keys=True)` writes. The sort is explicit, so
/// it doesn't rest on how a `serde_json` map orders its keys (sorted, unless
/// the `preserve_order` feature is on). Keys compare by code point, which is
/// the order of their UTF-8 bytes.
#[must_use]
pub fn sorted(value: &Json) -> Json {
    match value {
        Json::Array(items) => Json::Array(items.iter().map(sorted).collect()),
        Json::Object(members) => {
            let mut members: Vec<(String, Json)> = members
                .iter()
                .map(|(k, v)| (k.clone(), sorted(v)))
                .collect();
            members.sort_by(|a, b| a.0.cmp(&b.0));
            Json::Object(members)
        }
        other => other.clone(),
    }
}

/// [`sorted`] of a `serde_json` value, whatever order its maps hold.
#[must_use]
pub fn sorted_value(value: &Value) -> Json {
    sorted(&Json::from(value))
}

/// `json.dumps(value, sort_keys=True)`: every object's keys by code point,
/// which is the order of their UTF-8 bytes.
#[must_use]
pub fn dumps_sorted(value: &Json) -> String {
    let mut out = String::new();
    write(value, &mut out, true);
    out
}

fn write(value: &Json, out: &mut String, sort: bool) {
    match value {
        Json::Null => out.push_str("null"),
        Json::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        Json::Number(n) => number(n, out),
        Json::String(s) => string(s, out),
        Json::Array(items) => {
            out.push('[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push_str(", ");
                }
                write(item, out, sort);
            }
            out.push(']');
        }
        Json::Object(members) => {
            out.push('{');
            let mut members: Vec<&(String, Json)> = members.iter().collect();
            if sort {
                members.sort_by(|a, b| a.0.cmp(&b.0));
            }
            for (i, (key, item)) in members.into_iter().enumerate() {
                if i > 0 {
                    out.push_str(", ");
                }
                string(key, out);
                out.push_str(": ");
                write(item, out, sort);
            }
            out.push('}');
        }
    }
}

fn number(n: &Number, out: &mut String) {
    if let Some(i) = n.as_i64() {
        let _ = write!(out, "{i}");
    } else if let Some(u) = n.as_u64() {
        let _ = write!(out, "{u}");
    } else {
        // Not an integer, so a finite float.
        float(n.as_f64().unwrap_or_default(), out);
    }
}

/// Python's `repr` of a finite float: the shortest digits that read back
/// as the same float, written out in full while the decimal point falls
/// from 4 places before the first digit to 16 after it (`0.0001`,
/// `1000000000000000.0`), in exponent form otherwise (`1e-05`, `1e+16`).
fn float(f: f64, out: &mut String) {
    // Rust's `{:e}` gives the same shortest digits: `d.ddde-5`.
    let sci = format!("{f:e}");
    let (mantissa, exp) = sci.split_once('e').unwrap_or((&sci, "0"));
    let exp: i32 = exp.parse().unwrap_or(0);
    let (sign, mantissa) = mantissa
        .strip_prefix('-')
        .map_or(("", mantissa), |m| ("-", m));
    let digits: String = mantissa.chars().filter(char::is_ascii_digit).collect();
    let point = exp + 1; // where the point falls, counted from the first digit
    out.push_str(sign);
    if digits == "0" {
        out.push_str("0.0");
    } else if (-3..=16).contains(&point) {
        let n = digits.len();
        match usize::try_from(point) {
            Ok(p) if p >= n => {
                out.push_str(&digits);
                out.extend(std::iter::repeat_n('0', p - n));
                out.push_str(".0");
            }
            Ok(p) if p > 0 => {
                out.push_str(&digits[..p]);
                out.push('.');
                out.push_str(&digits[p..]);
            }
            _ => {
                out.push_str("0.");
                out.extend(std::iter::repeat_n('0', point.unsigned_abs() as usize));
                out.push_str(&digits);
            }
        }
    } else {
        out.push_str(&digits[..1]);
        if digits.len() > 1 {
            out.push('.');
            out.push_str(&digits[1..]);
        }
        let _ = write!(
            out,
            "e{}{:02}",
            if exp < 0 { '-' } else { '+' },
            exp.unsigned_abs()
        );
    }
}

/// Python's `repr` (and `str`) of a finite float, as [`float`] writes it.
pub(crate) fn float_repr(f: f64) -> String {
    let mut out = String::new();
    float(f, &mut out);
    out
}

/// A string as `json.dumps` writes it with `ensure_ascii`.
fn string(s: &str, out: &mut String) {
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0c}' => out.push_str("\\f"),
            ' '..='~' => out.push(c),
            _ => {
                let mut units = [0_u16; 2];
                for unit in c.encode_utf16(&mut units) {
                    let _ = write!(out, "\\u{unit:04x}");
                }
            }
        }
    }
    out.push('"');
}

#[cfg(test)]
mod tests {
    /// The sort is explicit: an unsorted `Json` comes out sorted at every
    /// depth, whatever order a `serde_json` map would hold its keys in, and a
    /// `serde_json` value goes through the same sort.
    #[test]
    fn sorted_sorts_explicitly_at_every_depth() {
        let unsorted = loads(
            br#"{"b": 1, "a": [{"d": 1, "c": {"z": 0, "y": 1}}, 2]}"#,
            64,
        )
        .unwrap();
        assert_eq!(
            dumps(&sorted(&unsorted)),
            r#"{"a": [{"c": {"y": 1, "z": 0}, "d": 1}, 2], "b": 1}"#
        );
        // The same text `dumps_sorted` writes.
        assert_eq!(dumps(&sorted(&unsorted)), dumps_sorted(&unsorted));
        // Code points, not locale or case: bytes of the UTF-8.
        let mixed = loads(br#"{"b": 1, "B": 2, "\u00e9": 3, "a": 4}"#, 64).unwrap();
        assert_eq!(
            dumps(&sorted(&mixed)),
            r#"{"B": 2, "a": 4, "b": 1, "\u00e9": 3}"#
        );
        let value = serde_json::json!({"b": 1, "a": {"d": 1, "c": 2}});
        assert_eq!(
            dumps(&sorted_value(&value)),
            r#"{"a": {"c": 2, "d": 1}, "b": 1}"#
        );
    }

    use super::*;

    fn dumped(text: &str) -> String {
        dumps(&loads(text.as_bytes(), limits::MAX_DEPTH).unwrap())
    }

    #[test]
    fn floats_are_spelled_as_python_spells_them() {
        for (f, want) in [
            (0.0, "0.0"),
            (-0.0, "-0.0"),
            (1.0, "1.0"),
            (0.5, "0.5"),
            (1e16, "1e+16"),
            (1e15, "1000000000000000.0"),
            (1.5e-7, "1.5e-07"),
            (1e-5, "1e-05"),
            (0.0001, "0.0001"),
            (-0.000_123, "-0.000123"),
            (123_456.789, "123456.789"),
            (1.234_567_890_123_456_8e17, "1.2345678901234568e+17"),
            (1e100, "1e+100"),
            (5e-324, "5e-324"),
        ] {
            assert_eq!(dumped(&format!("{f:e}")), want, "{f}");
        }
    }

    #[test]
    fn separators_and_escapes_are_pythons() {
        assert_eq!(dumped("[]"), "[]");
        assert_eq!(dumped("{}"), "{}");
        assert_eq!(
            dumped(r#"{"a":[1,null,true,false],"é":"\u007f"}"#),
            r#"{"a": [1, null, true, false], "\u00e9": "\u007f"}"#
        );
        assert_eq!(dumped("18446744073709551615"), "18446744073709551615");
        assert_eq!(dumped("-9223372036854775808"), "-9223372036854775808");
    }

    #[test]
    fn json_is_built_from_any_serde_value_and_only_a_value() {
        use serde::de::IntoDeserializer;
        use serde::de::value::{BytesDeserializer, Error, F64Deserializer};

        let owned: Json = serde_json::from_value(serde_json::json!(["x", null, 1.5])).unwrap();
        assert_eq!(dumps(&owned), r#"["x", null, 1.5]"#);
        let s: Result<Json, Error> = Json::deserialize("y".to_owned().into_deserializer());
        assert_eq!(s.unwrap(), Json::String("y".into()));
        let nan = Json::deserialize(F64Deserializer::<Error>::new(f64::NAN));
        assert!(nan.is_err());
        let bytes = Json::deserialize(BytesDeserializer::<Error>::new(b"z")).unwrap_err();
        assert!(bytes.to_string().contains("expected JSON"), "{bytes}");
    }

    /// The keys of `n` members, distinct and short.
    fn wide(n: usize) -> String {
        let members: Vec<String> = (0..n).map(|i| format!("\"k{i}\":{i}")).collect();
        format!("{{{}}}", members.join(","))
    }

    /// An object of 30,000 distinct keys is loaded comparing keys only while
    /// it is small: linear in its members, never one search a key, which made
    /// a peer's message near the size cap cost the node seconds to load.
    #[test]
    fn a_wide_object_loads_in_time_linear_in_its_keys() {
        let text = wide(30_000);
        COMPARED.with(|n| n.set(0));
        LOOKED_UP.with(|n| n.set(0));
        let Json::Object(members) = loads(text.as_bytes(), limits::MAX_PAYLOAD_DEPTH).unwrap()
        else {
            panic!("an object");
        };
        let compared = COMPARED.with(std::cell::Cell::get);
        assert_eq!(members.len(), 30_000);
        assert_eq!(
            members[29_999],
            ("k29999".to_owned(), Json::Number(29_999.into()))
        );
        assert!(compared <= 16 * 17 / 2, "{compared} keys compared");
        let looked_up = LOOKED_UP.with(std::cell::Cell::get);
        assert!(
            looked_up >= 30_000 - 17,
            "{looked_up} keys looked up: a search?"
        );
    }

    /// Past the index's start, a repeated key still keeps its first place
    /// and its last value, whether it was first seen before the index was
    /// built or after.
    #[test]
    fn a_repeated_key_in_a_wide_object_keeps_its_first_place_and_last_value() {
        let mut members: Vec<String> = (0..40).map(|i| format!("\"k{i}\":{i}")).collect();
        members.push(r#""k3":"early""#.into());
        members.push(r#""k30":"late""#.into());
        let text = format!("{{{}}}", members.join(","));
        let Json::Object(got) = loads(text.as_bytes(), limits::MAX_PAYLOAD_DEPTH).unwrap() else {
            panic!("an object");
        };
        assert_eq!(got.len(), 40);
        assert_eq!(got[3], ("k3".to_owned(), Json::from("early")));
        assert_eq!(got[30], ("k30".to_owned(), Json::from("late")));
    }

    /// Python's truthiness: empty, zero, false and null are false, and
    /// anything else is true.
    #[test]
    fn truthiness_is_pythons() {
        for (value, truth) in [
            (Json::Null, false),
            (Json::from(false), false),
            (Json::from(true), true),
            (Json::from(0_i64), false),
            (Json::from(2_i64), true),
            (Json::from(""), false),
            (Json::from("x"), true),
            (Json::Array(Vec::new()), false),
            (Json::Array(vec![Json::Null]), true),
            (Json::Object(Vec::new()), false),
            (Json::Object(vec![("k".into(), Json::Null)]), true),
        ] {
            assert_eq!(truthy(&value), truth, "{value:?}");
        }
    }

    #[test]
    fn keys_keep_their_order_and_a_repeated_key_its_first_place() {
        let json = loads(br#"{"b": 1, "a": {"z": 2, "y": 3}, "b": 4}"#, 8).unwrap();
        assert_eq!(dumps(&json), r#"{"b": 4, "a": {"z": 2, "y": 3}}"#);
        assert_eq!(json.get("b"), Some(&Json::Number(4.into())));
        assert_eq!(json.get("c"), None);
        assert_eq!(Json::Null.get("b"), None);
        assert_eq!(
            Value::from(&json),
            serde_json::json!({"a": {"y": 3, "z": 2}, "b": 4})
        );
        assert!(loads(b"[NaN]", 8).is_err());
    }
}
