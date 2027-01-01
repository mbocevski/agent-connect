//! Schemas for the kinds that carry no content: the controls (SPEC §7.3),
//! Agent Cards (§10.5) and task cancellations (§7.2), ported from
//! `agentconnect.schemas`.
//!
//! Only `a2a.message`, `a2a.task_status` and `a2a.task_artifact` carry A2A
//! parts. Every other kind has a known shape, and [`normalize`] keeps only
//! that shape:
//!
//! - **Unknown fields are stripped** (SPEC §7.2, forward compatibility): a
//!   newer peer's extra field is never shown to the agent, and never counts
//!   against the peer.
//! - **Content is refused.** A `parts` list anywhere in the body, or a
//!   top-level content member (`text`, `data`, `file`, `raw`) that the kind
//!   doesn't define, makes the message `malformed`: a member can't smuggle
//!   text, data or files to an agent (or past `require_approval`) under a
//!   kind that is never held as content and never shown as text. So does a
//!   known field of the wrong type.
//! - **Agent Cards are checked, never rewritten** (the listing limits of
//!   ADR-006, Decision 1): every known A2A v1.0 field is kept exactly as
//!   sent, so a signature over it still verifies; a string, list or object
//!   over its cap makes the card `malformed` instead of being cut. Unknown
//!   fields, which no A2A signature covers, are left out at every level.
//!
//! Lengths are counted in characters (code points), as Python counts them,
//! and an object's size is the bytes of Python's canonical JSON of it.
//!
//! [`normalize`] answers with a `serde_json` map, whose keys are sorted;
//! [`normalize_ordered`] answers with the same members in the order the
//! Python schemas give them, so the text both runtimes store is the same
//! (`pyjson::dumps`). A control's body is built in its schema's own order;
//! everything else keeps the order it was received in, as a Python dict
//! keeps it.

use serde_json::{Map, Value};

use crate::limits::canonical_len;
use crate::pyjson::{Json, KeyIndex};

/// The kinds whose bodies carry A2A parts.
pub const CONTENT_KINDS: [&str; 3] = ["a2a.message", "a2a.task_status", "a2a.task_artifact"];
/// Top-level members that carry content.
pub const CONTENT_MEMBERS: [&str; 5] = ["parts", "text", "data", "file", "raw"];
/// A close reason's characters.
pub const MAX_REASON: usize = 200;
/// An identity's or a task id's characters.
pub const MAX_ID: usize = 256;
/// Floor epochs: what a signed 64-bit SQLite integer holds.
pub const MAX_COUNTER: u64 = (1 << 63) - 1;
/// Floor counters start again at each epoch, so none comes near 2^32
/// (SPEC §9.3).
pub const MAX_FLOOR_COUNTER: u64 = 1 << 32;
/// A beacon's `at`, in unix seconds (SPEC §7.3).
pub const MAX_BEACON_AT: u64 = (1 << 53) - 1;
/// A pause reason, an adapter name, an accepted part kind.
pub const MAX_WORD: usize = 64;
/// Adapters (and accepted kinds) a capabilities control keeps.
pub const MAX_ADAPTERS: usize = 16;
/// How deep a body is searched for `parts`.
pub const MAX_DEPTH: usize = 32;
/// ADR-006, Decision 1: the listing caps, applied to every card.
pub const MAX_CARD_NAME: usize = 80;
/// A card's or a skill's description.
pub const MAX_CARD_DESCRIPTION: usize = 500;
/// A card's version.
pub const MAX_CARD_VERSION: usize = 32;
/// Skills per card.
pub const MAX_SKILLS: usize = 16;
/// A skill's id and name.
pub const MAX_SKILL_NAME: usize = 80;
/// Tags per skill.
pub const MAX_TAGS: usize = 8;
/// A tag.
pub const MAX_TAG: usize = 32;
/// Examples per skill.
pub const MAX_EXAMPLES: usize = 4;
/// An example.
pub const MAX_EXAMPLE: usize = 200;
/// Input or output modes per list.
pub const MAX_MODES: usize = 8;
/// A mode.
pub const MAX_MODE: usize = 128;
/// Extensions per card.
pub const MAX_EXTENSIONS: usize = 8;
/// A URI, and every interface and provider field.
pub const MAX_URI: usize = 512;
/// An extension's params, in bytes.
pub const MAX_PARAMS_BYTES: usize = 4096;
/// A whole card, in bytes.
pub const MAX_CARD_BYTES: usize = 32 * 1024;
/// `securitySchemes`, `securityRequirements`, one signature, in bytes.
pub const MAX_OBJECT_BYTES: usize = 4096;
/// Interfaces per card.
pub const MAX_INTERFACES: usize = 8;
/// Signatures per card.
pub const MAX_SIGNATURES: usize = 4;
/// A cancel's metadata, in bytes.
pub const MAX_METADATA_BYTES: usize = 4096;

/// The A2A v1.0 `AgentCard` fields (JSON names).
pub const CARD_FIELDS: [&str; 14] = [
    "name",
    "description",
    "supportedInterfaces",
    "provider",
    "version",
    "documentationUrl",
    "capabilities",
    "securitySchemes",
    "securityRequirements",
    "defaultInputModes",
    "defaultOutputModes",
    "skills",
    "signatures",
    "iconUrl",
];
/// The A2A v1.0 `AgentSkill` fields.
pub const SKILL_FIELDS: [&str; 8] = [
    "id",
    "name",
    "description",
    "tags",
    "examples",
    "inputModes",
    "outputModes",
    "securityRequirements",
];
/// The A2A v1.0 `AgentCapabilities` fields.
pub const CAPABILITY_FIELDS: [&str; 4] = [
    "streaming",
    "pushNotifications",
    "extensions",
    "extendedAgentCard",
];
/// The A2A v1.0 `AgentExtension` fields.
pub const EXTENSION_FIELDS: [&str; 4] = ["uri", "description", "required", "params"];
/// The A2A v1.0 `AgentProvider` fields.
pub const PROVIDER_FIELDS: [&str; 2] = ["organization", "url"];
/// The A2A v1.0 `AgentInterface` fields.
pub const INTERFACE_FIELDS: [&str; 4] = ["url", "protocolBinding", "protocolVersion", "tenant"];
/// The A2A v1.0 `AgentCardSignature` fields.
pub const SIGNATURE_FIELDS: [&str; 3] = ["protected", "signature", "header"];
/// The A2A v1.0 `CancelTaskRequest` fields.
pub const CANCEL_FIELDS: [&str; 3] = ["id", "metadata", "tenant"];

/// The kinds with a schema here.
pub const SCHEMA_KINDS: [&str; 9] = [
    "control.leave",
    "control.resume",
    "control.close",
    "control.floor",
    "control.pause",
    "control.capabilities",
    "control.beacon",
    "a2a.agent_card",
    "a2a.task_cancel",
];

/// One limit an Agent Card exceeded: a fixed name, the card's value, and
/// the maximum allowed (never any text from the card).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CardLimit {
    /// Fixed limit name (`skills`, `skill.tags`, `name`, `card`, …).
    pub limit: &'static str,
    /// What the card had.
    pub value: usize,
    /// The maximum allowed.
    pub max: usize,
    /// What `value` and `max` are in: `characters`, `bytes`, or empty for a
    /// count of the limit's own items.
    pub unit: &'static str,
}

impl CardLimit {
    /// Short summary (`skills: 30, at most 16`, or with the unit,
    /// `name: 81 characters, at most 80`).
    #[must_use]
    pub fn summary(self) -> String {
        let space = if self.unit.is_empty() { "" } else { " " };
        format!(
            "{}: {}{space}{}, at most {}",
            self.limit, self.value, self.unit, self.max
        )
    }
}

/// The body doesn't fit its kind's schema.
enum Bad {
    Malformed,
    Limit(CardLimit),
}
use Bad::Malformed;

type Shaped<T> = Result<T, Bad>;
type Object = Map<String, Value>;

/// Whether a `parts` key appears anywhere (or the body nests too deep).
fn has_parts(value: &Value, depth: usize) -> bool {
    if depth > MAX_DEPTH {
        return true;
    }
    match value {
        Value::Object(map) => {
            map.contains_key("parts") || map.values().any(|v| has_parts(v, depth + 1))
        }
        Value::Array(list) => list.iter().any(|v| has_parts(v, depth + 1)),
        _ => false,
    }
}

fn chars(s: &str) -> usize {
    s.chars().count()
}

/// Python's `str.isspace`: Unicode's `White_Space`, and the four
/// separators `U+001C`..`U+001F` Python also counts.
fn py_space(c: char) -> bool {
    c.is_whitespace() || ('\u{1c}'..='\u{1f}').contains(&c)
}

/// A string field: control characters become spaces, cut to `longest`.
fn text(value: Option<&Value>, longest: usize) -> Shaped<Value> {
    let s = value.and_then(Value::as_str).ok_or(Malformed)?;
    Ok(Value::String(
        s.chars()
            .map(|c| if c.is_control() { ' ' } else { c })
            .take(longest)
            .collect(),
    ))
}

fn word(value: Option<&Value>, longest: usize) -> Shaped<Value> {
    match value {
        Some(Value::String(s)) if (1..=longest).contains(&chars(s)) => Ok(Value::String(s.clone())),
        _ => Err(Malformed),
    }
}

/// Whether `s` is a control word (a pause reason, an adapter name or an
/// accepted part kind): `[a-z0-9._/-]{1,64}`, as the Python runtime's
/// `CONTROL_WORD`.
#[must_use]
pub fn is_control_word(s: &str) -> bool {
    (1..=MAX_WORD).contains(&s.len())
        && s.bytes().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'/' | b'-')
        })
}

/// A control word ([`is_control_word`]); any other makes the body
/// malformed, and receivers drop it.
fn control_word(value: Option<&Value>) -> Shaped<Value> {
    match value {
        Some(Value::String(s)) if is_control_word(s) => Ok(Value::String(s.clone())),
        _ => Err(Malformed),
    }
}

/// A JSON value of at most `most` bytes, kept as it is.
fn small(value: Value, most: usize) -> Shaped<Value> {
    if canonical_len(&value) > most {
        return Err(Malformed);
    }
    Ok(value)
}

fn identity(value: Option<&Value>) -> Shaped<Value> {
    match value {
        Some(Value::String(s)) if s.starts_with("ac:v0:") && chars(s) <= MAX_ID => {
            Ok(Value::String(s.clone()))
        }
        _ => Err(Malformed),
    }
}

/// A floor counter (at most [`MAX_FLOOR_COUNTER`]) or epoch (SPEC §9.3).
fn counter(value: Option<&Value>, most: u64) -> Shaped<u64> {
    value
        .and_then(Value::as_u64)
        .filter(|n| *n <= most)
        .ok_or(Malformed)
}

fn object(value: Option<&Value>) -> Shaped<&Object> {
    value.and_then(Value::as_object).ok_or(Malformed)
}

fn instance_id(s: &str) -> bool {
    s.len() == 16
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// The key a copy names: a grant's (an identity and its instance) or a
/// commit's reset (`""`, `""`) or drop (`""`, the identity dropped), which
/// have counter 0.
fn copy_key(copy: Option<&Value>, count: u64) -> Shaped<Value> {
    let copy = object(copy)?;
    let (sender, instance) = (copy.get("sender"), copy.get("instance"));
    if sender.and_then(Value::as_str) == Some("") {
        if count != 0 {
            return Err(Malformed);
        }
        if instance.and_then(Value::as_str) != Some("") {
            identity(instance)?;
        }
    } else {
        identity(sender)?;
        if !instance.and_then(Value::as_str).is_some_and(instance_id) {
            return Err(Malformed);
        }
    }
    let mut out = Object::new();
    out.insert(
        "epoch".into(),
        counter(copy.get("epoch"), MAX_COUNTER)?.into(),
    );
    out.insert("sender".into(), sender.cloned().unwrap_or(Value::Null));
    out.insert("instance".into(), instance.cloned().unwrap_or(Value::Null));
    out.insert(
        "join".into(),
        counter(copy.get("join"), MAX_COUNTER)?.into(),
    );
    out.insert(
        "seq".into(),
        counter(copy.get("seq"), MAX_FLOOR_COUNTER)?.into(),
    );
    Ok(Value::Object(out))
}

// Every shape has this signature, so it can stand in the table of shapes.
#[allow(clippy::unnecessary_wraps)]
fn empty(_body: &Object) -> Shaped<Object> {
    Ok(Object::new())
}

fn close(body: &Object) -> Shaped<Object> {
    let mut out = Object::new();
    if body.contains_key("reason") {
        out.insert("reason".into(), text(body.get("reason"), MAX_REASON)?);
    }
    Ok(out)
}

/// `{holder, counter}`, and for the copy of the floor sent to members that
/// join, `copy: {epoch, sender, instance, join, seq}` (SPEC §9.3).
fn floor(body: &Object) -> Shaped<Object> {
    let holder = match body.get("holder") {
        Some(Value::Null) => Value::Null,
        other => identity(other)?,
    };
    let count = counter(body.get("counter"), MAX_FLOOR_COUNTER)?;
    let mut out = Object::new();
    out.insert("holder".into(), holder);
    out.insert("counter".into(), count.into());
    if body.contains_key("copy") {
        out.insert("copy".into(), copy_key(body.get("copy"), count)?);
    }
    Ok(out)
}

/// Any reason is kept (a newer peer may have new ones); it is a control word.
fn pause(body: &Object) -> Shaped<Object> {
    Ok(Object::from_iter([(
        "reason".to_owned(),
        control_word(body.get("reason"))?,
    )]))
}

fn capabilities(body: &Object) -> Shaped<Object> {
    let words = |key: &str| -> Shaped<Value> {
        let list = body.get(key).and_then(Value::as_array).ok_or(Malformed)?;
        Ok(Value::Array(
            list.iter()
                .take(MAX_ADAPTERS)
                .map(|a| control_word(Some(a)))
                .collect::<Shaped<_>>()?,
        ))
    };
    let (adapters, accepts) = (words("adapters"), words("accepts"));
    Ok(Object::from_iter([
        ("adapters".to_owned(), adapters?),
        ("accepts".to_owned(), accepts?),
    ]))
}

/// `{epoch, at}` (SPEC §7.3, §9.5): the epoch it was sent in and the
/// sender's clock then, in unix seconds.
fn beacon(body: &Object) -> Shaped<Object> {
    let epoch = counter(body.get("epoch"), MAX_COUNTER)?;
    let at = counter(body.get("at"), MAX_BEACON_AT)?;
    Ok(Object::from_iter([
        ("epoch".to_owned(), epoch.into()),
        ("at".to_owned(), at.into()),
    ]))
}

/// A card string, kept exactly as sent (a signature covers it): over the
/// cap it is refused, never cut.
fn capped(value: Option<&Value>, longest: usize, limit: &'static str) -> Shaped<Value> {
    match value {
        Some(Value::String(s)) => {
            let len = chars(s);
            if len > longest {
                return Err(Bad::Limit(CardLimit {
                    limit,
                    value: len,
                    max: longest,
                    unit: "characters",
                }));
            }
            Ok(Value::String(s.clone()))
        }
        _ => Err(Malformed),
    }
}

fn capped_list(
    value: Option<&Value>,
    most: usize,
    longest: usize,
    list_limit: &'static str,
    item_limit: &'static str,
) -> Shaped<Value> {
    let Some(Value::Array(list)) = value else {
        return Err(Malformed);
    };
    if list.len() > most {
        return Err(Bad::Limit(CardLimit {
            limit: list_limit,
            value: list.len(),
            max: most,
            unit: "",
        }));
    }
    Ok(Value::Array(
        list.iter()
            .map(|v| capped(Some(v), longest, item_limit))
            .collect::<Shaped<_>>()?,
    ))
}

fn small_card(value: Value, most: usize, limit: &'static str) -> Shaped<Value> {
    let len = canonical_len(&value);
    if len > most {
        return Err(Bad::Limit(CardLimit {
            limit,
            value: len,
            max: most,
            unit: "bytes",
        }));
    }
    Ok(value)
}

/// An object with its known fields only: an unknown field is no field of
/// the A2A object, so no signature covers it, and no free-text channel.
fn known(value: Option<&Value>, fields: &[&str]) -> Shaped<Object> {
    Ok(object(value)?
        .iter()
        .filter(|(k, _)| fields.contains(&k.as_str()))
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect())
}

/// Replace `out[key]`, if it is there, with what `f` makes of it.
fn reshape(
    out: &mut Object,
    key: &str,
    f: impl FnOnce(Option<&Value>) -> Shaped<Value>,
) -> Shaped<()> {
    if out.contains_key(key) {
        let shaped = f(out.get(key))?;
        out.insert(key.to_owned(), shaped);
    }
    Ok(())
}

fn list_of(
    value: Option<&Value>,
    most: usize,
    limit: &'static str,
    each: impl Fn(&Value) -> Shaped<Value>,
) -> Shaped<Value> {
    let Some(Value::Array(list)) = value else {
        return Err(Malformed);
    };
    if list.len() > most {
        return Err(Bad::Limit(CardLimit {
            limit,
            value: list.len(),
            max: most,
            unit: "",
        }));
    }
    Ok(Value::Array(list.iter().map(each).collect::<Shaped<_>>()?))
}

fn skill(skill: &Value) -> Shaped<Value> {
    let mut out = known(Some(skill), &SKILL_FIELDS)?;
    let id = capped(out.get("id"), MAX_SKILL_NAME, "skill.id")?;
    out.insert("id".into(), id);
    reshape(&mut out, "name", |v| {
        capped(v, MAX_SKILL_NAME, "skill.name")
    })?;
    reshape(&mut out, "description", |v| {
        capped(v, MAX_CARD_DESCRIPTION, "skill.description")
    })?;
    reshape(&mut out, "tags", |v| {
        capped_list(v, MAX_TAGS, MAX_TAG, "skill.tags", "skill.tag")
    })?;
    reshape(&mut out, "examples", |v| {
        capped_list(
            v,
            MAX_EXAMPLES,
            MAX_EXAMPLE,
            "skill.examples",
            "skill.example",
        )
    })?;
    reshape(&mut out, "inputModes", |v| {
        capped_list(
            v,
            MAX_MODES,
            MAX_MODE,
            "skill.inputModes",
            "skill.inputMode",
        )
    })?;
    reshape(&mut out, "outputModes", |v| {
        capped_list(
            v,
            MAX_MODES,
            MAX_MODE,
            "skill.outputModes",
            "skill.outputMode",
        )
    })?;
    reshape(&mut out, "securityRequirements", |v| {
        small_card(
            v.cloned().unwrap_or(Value::Null),
            MAX_OBJECT_BYTES,
            "skill.securityRequirements",
        )
    })?;
    Ok(Value::Object(out))
}

fn boolean(value: Option<&Value>) -> Shaped<Value> {
    match value {
        Some(b @ Value::Bool(_)) => Ok(b.clone()),
        _ => Err(Malformed),
    }
}

fn extension(ext: &Value) -> Shaped<Value> {
    let mut out = known(Some(ext), &EXTENSION_FIELDS)?;
    let uri = capped(out.get("uri"), MAX_URI, "extension.uri")?;
    out.insert("uri".into(), uri);
    reshape(&mut out, "description", |v| {
        capped(v, MAX_CARD_DESCRIPTION, "extension.description")
    })?;
    reshape(&mut out, "required", boolean)?;
    reshape(&mut out, "params", |v| {
        small_card(
            Value::Object(object(v)?.clone()),
            MAX_PARAMS_BYTES,
            "extension.params",
        )
    })?;
    Ok(Value::Object(out))
}

fn card_capabilities(caps: Option<&Value>) -> Shaped<Value> {
    let mut out = known(caps, &CAPABILITY_FIELDS)?;
    for key in ["streaming", "pushNotifications", "extendedAgentCard"] {
        reshape(&mut out, key, boolean)?;
    }
    reshape(&mut out, "extensions", |v| {
        list_of(v, MAX_EXTENSIONS, "extensions", extension)
    })?;
    Ok(Value::Object(out))
}

fn interface(interface: &Value) -> Shaped<Value> {
    let mut out = known(Some(interface), &INTERFACE_FIELDS)?;
    for (key, limit) in [
        ("url", "interface.url"),
        ("protocolBinding", "interface.protocolBinding"),
        ("protocolVersion", "interface.protocolVersion"),
        ("tenant", "interface.tenant"),
    ] {
        reshape(&mut out, key, |v| capped(v, MAX_URI, limit))?;
    }
    Ok(Value::Object(out))
}

/// A card in its A2A v1.0 shape, every known field as sent, or refused.
fn card(body: &Object) -> Shaped<Object> {
    let mut out = known(Some(&Value::Object(body.clone())), &CARD_FIELDS)?;
    let name = capped(out.get("name"), MAX_CARD_NAME, "name")?;
    if name.as_str().is_none_or(|n| n.chars().all(py_space)) {
        return Err(Malformed);
    }
    out.insert("name".into(), name);
    for (key, longest, limit) in [
        ("description", MAX_CARD_DESCRIPTION, "description"),
        ("version", MAX_CARD_VERSION, "version"),
        ("documentationUrl", MAX_URI, "documentationUrl"),
        ("iconUrl", MAX_URI, "iconUrl"),
    ] {
        reshape(&mut out, key, |v| capped(v, longest, limit))?;
    }
    reshape(&mut out, "skills", |v| {
        list_of(v, MAX_SKILLS, "skills", skill)
    })?;
    reshape(&mut out, "defaultInputModes", |v| {
        capped_list(
            v,
            MAX_MODES,
            MAX_MODE,
            "defaultInputModes",
            "defaultInputMode",
        )
    })?;
    reshape(&mut out, "defaultOutputModes", |v| {
        capped_list(
            v,
            MAX_MODES,
            MAX_MODE,
            "defaultOutputModes",
            "defaultOutputMode",
        )
    })?;
    reshape(&mut out, "capabilities", card_capabilities)?;
    reshape(&mut out, "provider", |v| {
        Ok(Value::Object(
            known(v, &PROVIDER_FIELDS)?
                .into_iter()
                .map(|(k, v)| {
                    let limit = if k == "organization" {
                        "provider.organization"
                    } else {
                        "provider.url"
                    };
                    Ok((k, capped(Some(&v), MAX_URI, limit)?))
                })
                .collect::<Shaped<_>>()?,
        ))
    })?;
    reshape(&mut out, "supportedInterfaces", |v| {
        list_of(v, MAX_INTERFACES, "supportedInterfaces", interface)
    })?;
    reshape(&mut out, "signatures", |v| {
        list_of(v, MAX_SIGNATURES, "signatures", |s| {
            small_card(
                Value::Object(known(Some(s), &SIGNATURE_FIELDS)?),
                MAX_OBJECT_BYTES,
                "signature",
            )
        })
    })?;
    for (key, limit) in [
        ("securitySchemes", "securitySchemes"),
        ("securityRequirements", "securityRequirements"),
    ] {
        reshape(&mut out, key, |v| {
            small_card(v.cloned().unwrap_or(Value::Null), MAX_OBJECT_BYTES, limit)
        })?;
    }
    let total = canonical_len(&Value::Object(out.clone()));
    if total > MAX_CARD_BYTES {
        return Err(Bad::Limit(CardLimit {
            limit: "card",
            value: total,
            max: MAX_CARD_BYTES,
            unit: "bytes",
        }));
    }
    Ok(out)
}

/// The first ADR-006 card limit `body` exceeds, if `body` is a card object
/// over a cap; `None` when it fits (or isn't a card object).
#[must_use]
pub fn card_limit(body: &Json) -> Option<CardLimit> {
    let Value::Object(map) = Value::from(body) else {
        return None;
    };
    match card(&map) {
        Err(Bad::Limit(over)) => Some(over),
        _ => None,
    }
}

fn cancel(body: &Object) -> Shaped<Object> {
    let mut out = Object::new();
    out.insert("id".into(), word(body.get("id"), MAX_ID)?);
    if body.contains_key("tenant") {
        out.insert("tenant".into(), word(body.get("tenant"), MAX_ID)?);
    }
    if body.contains_key("metadata") {
        let metadata = object(body.get("metadata"))?.clone();
        out.insert(
            "metadata".into(),
            small(Value::Object(metadata), MAX_METADATA_BYTES)?,
        );
    }
    Ok(out)
}

fn shape(kind: &str) -> Option<fn(&Object) -> Shaped<Object>> {
    Some(match kind {
        "control.leave" | "control.resume" => empty,
        "control.close" => close,
        "control.floor" => floor,
        "control.pause" => pause,
        "control.capabilities" => capabilities,
        "control.beacon" => beacon,
        "a2a.agent_card" => card,
        "a2a.task_cancel" => cancel,
        _ => return None,
    })
}

/// `body` as its kind's schema keeps it (unknown fields stripped, close
/// reasons cleaned and cut, card fields as sent), or `None` when it is
/// malformed: it carries content, or a known field has the wrong type or
/// is over its cap. Other kinds come back unchanged (the content kinds'
/// parts are checked by [`crate::limits::content_problem`]).
#[must_use]
pub fn normalize(kind: &str, body: &Map<String, Value>) -> Option<Map<String, Value>> {
    let Some(shape) = shape(kind) else {
        return Some(body.clone());
    };
    let carries_content = body.contains_key("parts")
        || body.values().any(|v| has_parts(v, 1))
        || CONTENT_MEMBERS.iter().any(|m| body.contains_key(*m));
    if carries_content {
        return None;
    }
    shape(body).ok()
}

/// [`normalize`], with the result's keys in the order the Python schemas
/// give them: a control's body (and a floor copy's key) in its schema's
/// order, everything else in the order `body` holds it. `body` is the
/// received body with its keys in order.
#[must_use]
pub fn normalize_ordered(kind: &str, body: &Json) -> Option<Json> {
    let Value::Object(map) = Value::from(body) else {
        return None;
    };
    let normalized = normalize(kind, &map)?;
    Some(match built_order(kind) {
        Some(order) => Json::Object(
            order
                .iter()
                .filter_map(|key| {
                    let value = normalized.get(*key)?;
                    let laid = if kind == "control.floor" && *key == "copy" {
                        in_order(value, COPY_ORDER)
                    } else {
                        received_order(body.get(key), value)
                    };
                    Some(((*key).to_owned(), laid))
                })
                .collect(),
        ),
        None => received_order(Some(body), &Value::Object(normalized)),
    })
}

/// The order a control's schema builds its body in (`agentconnect.schemas`),
/// or `None` for a kind whose body keeps the order it was received in.
fn built_order(kind: &str) -> Option<&'static [&'static str]> {
    Some(match kind {
        "control.leave" | "control.resume" => &[],
        "control.close" | "control.pause" => &["reason"],
        "control.floor" => &["holder", "counter", "copy"],
        "control.capabilities" => &["adapters", "accepts"],
        "a2a.task_cancel" => &["id", "tenant", "metadata"],
        _ => return None,
    })
}

/// A floor copy's key, as `_copy_key` builds it.
const COPY_ORDER: &[&str] = &["epoch", "sender", "instance", "join", "seq"];

/// `value` (an object) with its members in `order`.
fn in_order(value: &Value, order: &[&str]) -> Json {
    match value {
        Value::Object(map) => Json::Object(
            order
                .iter()
                .filter_map(|key| Some(((*key).to_owned(), sorted(map.get(*key)?))))
                .collect(),
        ),
        other => sorted(other),
    }
}

/// `normalized` laid out as `received` holds it: an object's members in
/// the order received (a member the schema dropped is left out), a list's
/// items each by its place (a list the schema cut keeps its first items),
/// anything else as normalized. A member the received value doesn't have
/// comes last, in key order: the schemas add none.
fn received_order(received: Option<&Json>, normalized: &Value) -> Json {
    match (received, normalized) {
        (Some(Json::Object(members)), Value::Object(map)) => {
            let mut out: Vec<(String, Json)> = Vec::with_capacity(map.len());
            // A received object holds each key once when `pyjson` read it
            // (a repeated key keeps its first place and last value, as a
            // Python dict); a hand-built one may repeat a key, which is
            // laid out once, in its first place.
            let mut keys = KeyIndex::new();
            for (key, item) in members {
                if let Some(value) = map.get(key)
                    && keys.find(&out, key).is_none()
                {
                    out.push((key.clone(), received_order(Some(item), value)));
                    keys.pushed(&out);
                }
            }
            let mut rest: Vec<(&String, &Value)> = map
                .iter()
                .filter(|(key, _)| keys.find(&out, key).is_none())
                .collect();
            rest.sort_by(|a, b| a.0.cmp(b.0));
            for (key, value) in rest {
                out.push((key.clone(), sorted(value)));
            }
            Json::Object(out)
        }
        (Some(Json::Array(items)), Value::Array(values)) => Json::Array(
            values
                .iter()
                .enumerate()
                .map(|(i, value)| received_order(items.get(i), value))
                .collect(),
        ),
        (_, value) => sorted(value),
    }
}

/// `value` as a [`Json`], its objects' keys sorted (explicitly: not as a
/// `serde_json` map happens to hold them): for values the schema made, not
/// received.
fn sorted(value: &Value) -> Json {
    crate::pyjson::sorted_value(value)
}

/// Whether `kind` has a schema: a control, an Agent Card or a task
/// cancellation, whose body [`normalize`] reshapes (the content kinds and
/// unknown ones come back as they were).
#[must_use]
pub fn has_schema(kind: &str) -> bool {
    shape(kind).is_some()
}

/// Whether `body` fits `kind`'s schema (see [`normalize`]).
#[must_use]
pub fn schema_ok(kind: &str, body: &Map<String, Value>) -> bool {
    normalize(kind, body).is_some()
}

#[cfg(test)]
mod tests;
