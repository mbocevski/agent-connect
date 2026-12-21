//! A received Agent Card's form, as the Python runtime reads it
//! (`convert.parse_card` and `a2a.utils.signing._canonicalize_agent_card`):
//! whether its body is a card at all, and the text its signatures cover
//! (SPEC §10.5).
//!
//! [`parse_card`] is protobuf's `json_format.ParseDict(body, AgentCard(),
//! ignore_unknown_fields=True)` for the A2A v1.0 `AgentCard` and the
//! messages it holds, with the parser's own quirks, so the same body gets
//! the same answer: a field is found by its JSON name or its proto name; a
//! `null` clears it; a proto3 `optional` field or a oneof's member given
//! twice (under both names) fails; a key in brackets (`[x.y]`) fails, as an
//! extension of a message that has none; a message given as a string, or
//! as a list of strings that name none of its fields, is read as an empty
//! message, as Python's `for name in js` reads it; a message nested more
//! than 100 deep fails. A body it can't read is `malformed`: its
//! signatures couldn't be checked, so it is never used.
//!
//! [`Card::canonical`] is the canonical form: the card as `MessageToDict`
//! writes it (JSON names, a field without presence left out at its
//! default, a `Struct` as an object), its `signatures` left out, every
//! empty string, list and object dropped (`_clean_empty`), then RFC 8785 as
//! `a2a.utils._jcs` writes it: keys sorted by UTF-16 code unit, text as
//! UTF-8 with only `"`, `\` and the C0 controls escaped, numbers as
//! ECMAScript writes them. Nesting past 128 has no canonical form; a card
//! the parser read doesn't reach it (the parser stops at 100 messages, two
//! to a level of a `Struct`), and the limit stays, as the Python's does.
//!
//! The body is read in the order its text gives its keys
//! ([`crate::pyjson::Json`]): when a field comes under both its names, the
//! later one is what the card holds, as in a Python dict.
//! `testdata/runtime-agent-card.json` pins both against the Python.

use std::fmt::Write as _;

use crate::pyjson::{Json, float_repr};

/// `ParseDict`'s `max_recursion_depth`: messages nested deeper fail.
const PARSE_DEPTH: usize = 100;
/// `a2a.utils._jcs.MAX_DEPTH`: containers nested deeper have no canonical
/// form.
const CANONICAL_DEPTH: usize = 128;

/// The messages of an `AgentCard`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Msg {
    AgentCard,
    AgentInterface,
    AgentProvider,
    AgentCapabilities,
    AgentExtension,
    SecurityScheme,
    ApiKeySecurityScheme,
    HttpAuthSecurityScheme,
    OAuth2SecurityScheme,
    OAuthFlows,
    AuthorizationCodeOAuthFlow,
    ClientCredentialsOAuthFlow,
    ImplicitOAuthFlow,
    PasswordOAuthFlow,
    DeviceCodeOAuthFlow,
    OpenIdConnectSecurityScheme,
    MutualTlsSecurityScheme,
    SecurityRequirement,
    StringList,
    AgentSkill,
    AgentCardSignature,
}

/// A field's type.
#[derive(Clone, Copy, Debug)]
enum Kind {
    Str,
    Bool,
    Strs,
    Message(Msg),
    Messages(Msg),
    MapStr,
    MapMessage(Msg),
    Struct,
}

/// A field: its JSON and proto names, its type, and its oneof (a proto3
/// `optional` field's is the synthetic `_<name>`).
#[derive(Clone, Copy, Debug)]
struct Field {
    json: &'static str,
    proto: &'static str,
    kind: Kind,
    oneof: Option<&'static str>,
}

/// A field outside any oneof.
macro_rules! f {
    ($json:expr, $proto:expr, $kind:expr $(,)?) => {
        Field {
            json: $json,
            proto: $proto,
            kind: $kind,
            oneof: None,
        }
    };
}

/// A field in a oneof.
macro_rules! o {
    ($json:expr, $proto:expr, $kind:expr, $oneof:expr $(,)?) => {
        Field {
            json: $json,
            proto: $proto,
            kind: $kind,
            oneof: Some($oneof),
        }
    };
}

use Kind::{Bool, MapMessage, MapStr, Message, Messages, Str, Strs, Struct};

/// A message's fields, as the A2A v1.0 protobuf descriptors give them
/// (`a2a.types`, `lf.a2a.v1`).
#[allow(clippy::too_many_lines)] // the descriptors, one field a line
fn fields(m: Msg) -> &'static [Field] {
    match m {
        Msg::AgentCard => {
            const T: &[Field] = &[
                f!("name", "name", Str),
                f!("description", "description", Str),
                f!(
                    "supportedInterfaces",
                    "supported_interfaces",
                    Messages(Msg::AgentInterface),
                ),
                f!("provider", "provider", Message(Msg::AgentProvider)),
                f!("version", "version", Str),
                o!(
                    "documentationUrl",
                    "documentation_url",
                    Str,
                    "_documentation_url",
                ),
                f!(
                    "capabilities",
                    "capabilities",
                    Message(Msg::AgentCapabilities),
                ),
                f!(
                    "securitySchemes",
                    "security_schemes",
                    MapMessage(Msg::SecurityScheme),
                ),
                f!(
                    "securityRequirements",
                    "security_requirements",
                    Messages(Msg::SecurityRequirement),
                ),
                f!("defaultInputModes", "default_input_modes", Strs),
                f!("defaultOutputModes", "default_output_modes", Strs),
                f!("skills", "skills", Messages(Msg::AgentSkill)),
                f!(
                    "signatures",
                    "signatures",
                    Messages(Msg::AgentCardSignature),
                ),
                o!("iconUrl", "icon_url", Str, "_icon_url"),
            ];
            T
        }
        Msg::AgentInterface => {
            const T: &[Field] = &[
                f!("url", "url", Str),
                f!("protocolBinding", "protocol_binding", Str),
                f!("tenant", "tenant", Str),
                f!("protocolVersion", "protocol_version", Str),
            ];
            T
        }
        Msg::AgentProvider => {
            const T: &[Field] = &[
                f!("url", "url", Str),
                f!("organization", "organization", Str),
            ];
            T
        }
        Msg::AgentCapabilities => {
            const T: &[Field] = &[
                o!("streaming", "streaming", Bool, "_streaming"),
                o!(
                    "pushNotifications",
                    "push_notifications",
                    Bool,
                    "_push_notifications",
                ),
                f!("extensions", "extensions", Messages(Msg::AgentExtension)),
                o!(
                    "extendedAgentCard",
                    "extended_agent_card",
                    Bool,
                    "_extended_agent_card",
                ),
            ];
            T
        }
        Msg::AgentExtension => {
            const T: &[Field] = &[
                f!("uri", "uri", Str),
                f!("description", "description", Str),
                f!("required", "required", Bool),
                f!("params", "params", Struct),
            ];
            T
        }
        Msg::SecurityScheme => {
            const T: &[Field] = &[
                o!(
                    "apiKeySecurityScheme",
                    "api_key_security_scheme",
                    Message(Msg::ApiKeySecurityScheme),
                    "scheme",
                ),
                o!(
                    "httpAuthSecurityScheme",
                    "http_auth_security_scheme",
                    Message(Msg::HttpAuthSecurityScheme),
                    "scheme",
                ),
                o!(
                    "oauth2SecurityScheme",
                    "oauth2_security_scheme",
                    Message(Msg::OAuth2SecurityScheme),
                    "scheme",
                ),
                o!(
                    "openIdConnectSecurityScheme",
                    "open_id_connect_security_scheme",
                    Message(Msg::OpenIdConnectSecurityScheme),
                    "scheme",
                ),
                o!(
                    "mtlsSecurityScheme",
                    "mtls_security_scheme",
                    Message(Msg::MutualTlsSecurityScheme),
                    "scheme",
                ),
            ];
            T
        }
        Msg::ApiKeySecurityScheme => {
            const T: &[Field] = &[
                f!("description", "description", Str),
                f!("location", "location", Str),
                f!("name", "name", Str),
            ];
            T
        }
        Msg::HttpAuthSecurityScheme => {
            const T: &[Field] = &[
                f!("description", "description", Str),
                f!("scheme", "scheme", Str),
                f!("bearerFormat", "bearer_format", Str),
            ];
            T
        }
        Msg::OAuth2SecurityScheme => {
            const T: &[Field] = &[
                f!("description", "description", Str),
                f!("flows", "flows", Message(Msg::OAuthFlows)),
                f!("oauth2MetadataUrl", "oauth2_metadata_url", Str),
            ];
            T
        }
        Msg::OAuthFlows => {
            const T: &[Field] = &[
                o!(
                    "authorizationCode",
                    "authorization_code",
                    Message(Msg::AuthorizationCodeOAuthFlow),
                    "flow",
                ),
                o!(
                    "clientCredentials",
                    "client_credentials",
                    Message(Msg::ClientCredentialsOAuthFlow),
                    "flow",
                ),
                o!(
                    "implicit",
                    "implicit",
                    Message(Msg::ImplicitOAuthFlow),
                    "flow",
                ),
                o!(
                    "password",
                    "password",
                    Message(Msg::PasswordOAuthFlow),
                    "flow",
                ),
                o!(
                    "deviceCode",
                    "device_code",
                    Message(Msg::DeviceCodeOAuthFlow),
                    "flow",
                ),
            ];
            T
        }
        Msg::AuthorizationCodeOAuthFlow => {
            const T: &[Field] = &[
                f!("authorizationUrl", "authorization_url", Str),
                f!("tokenUrl", "token_url", Str),
                f!("refreshUrl", "refresh_url", Str),
                f!("scopes", "scopes", MapStr),
                f!("pkceRequired", "pkce_required", Bool),
            ];
            T
        }
        Msg::ClientCredentialsOAuthFlow | Msg::PasswordOAuthFlow => {
            const T: &[Field] = &[
                f!("tokenUrl", "token_url", Str),
                f!("refreshUrl", "refresh_url", Str),
                f!("scopes", "scopes", MapStr),
            ];
            T
        }
        Msg::ImplicitOAuthFlow => {
            const T: &[Field] = &[
                f!("authorizationUrl", "authorization_url", Str),
                f!("refreshUrl", "refresh_url", Str),
                f!("scopes", "scopes", MapStr),
            ];
            T
        }
        Msg::DeviceCodeOAuthFlow => {
            const T: &[Field] = &[
                f!("deviceAuthorizationUrl", "device_authorization_url", Str),
                f!("tokenUrl", "token_url", Str),
                f!("refreshUrl", "refresh_url", Str),
                f!("scopes", "scopes", MapStr),
            ];
            T
        }
        Msg::OpenIdConnectSecurityScheme => {
            const T: &[Field] = &[
                f!("description", "description", Str),
                f!("openIdConnectUrl", "open_id_connect_url", Str),
            ];
            T
        }
        Msg::MutualTlsSecurityScheme => {
            const T: &[Field] = &[f!("description", "description", Str)];
            T
        }
        Msg::SecurityRequirement => {
            const T: &[Field] = &[f!("schemes", "schemes", MapMessage(Msg::StringList))];
            T
        }
        Msg::StringList => {
            const T: &[Field] = &[f!("list", "list", Strs)];
            T
        }
        Msg::AgentSkill => {
            const T: &[Field] = &[
                f!("id", "id", Str),
                f!("name", "name", Str),
                f!("description", "description", Str),
                f!("tags", "tags", Strs),
                f!("examples", "examples", Strs),
                f!("inputModes", "input_modes", Strs),
                f!("outputModes", "output_modes", Strs),
                f!(
                    "securityRequirements",
                    "security_requirements",
                    Messages(Msg::SecurityRequirement),
                ),
            ];
            T
        }
        Msg::AgentCardSignature => {
            const T: &[Field] = &[
                f!("protected", "protected", Str),
                f!("signature", "signature", Str),
                f!("header", "header", Struct),
            ];
            T
        }
    }
}

/// A `google.protobuf.Value`, as a `Struct` or a `ListValue` holds it.
#[derive(Clone, PartialEq)]
enum Value {
    Null,
    Bool(bool),
    Number(f64),
    Text(String),
    List(Vec<Value>),
    Object(Vec<(String, Value)>),
}

/// What a field holds once set.
#[derive(Clone)]
enum Slot {
    Str(String),
    Bool(bool),
    Strs(Vec<String>),
    Message(Parsed),
    Messages(Vec<Parsed>),
    MapStr(Vec<(String, String)>),
    MapMessage(Vec<(String, Parsed)>),
    Struct(Vec<(String, Value)>),
}

/// A message as parsed: each of its fields' slot, `None` while unset.
#[derive(Clone)]
struct Parsed {
    msg: Msg,
    slots: Vec<Option<Slot>>,
}

impl Parsed {
    fn new(msg: Msg) -> Self {
        Self {
            msg,
            slots: vec![None; fields(msg).len()],
        }
    }
}

// A card is a peer's (a received message's): its `Debug` names the
// message type and each value's kind, never what the peer wrote.

impl std::fmt::Debug for Value {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Null => "Null",
            Self::Bool(_) => "Bool",
            Self::Number(_) => "Number",
            Self::Text(_) => "Text",
            Self::List(_) => "List",
            Self::Object(_) => "Object",
        })
    }
}

impl std::fmt::Debug for Slot {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Str(_) => "Str",
            Self::Bool(_) => "Bool",
            Self::Strs(_) => "Strs",
            Self::Message(_) => "Message",
            Self::Messages(_) => "Messages",
            Self::MapStr(_) => "MapStr",
            Self::MapMessage(_) => "MapMessage",
            Self::Struct(_) => "Struct",
        })
    }
}

impl std::fmt::Debug for Parsed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Parsed")
            .field("msg", &self.msg)
            .finish_non_exhaustive()
    }
}

impl std::fmt::Debug for Card {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_tuple("Card").field(&self.0).finish()
    }
}

/// `ParseDict` failed: the body is no card.
#[derive(Debug)]
struct Unparsed;

type Parse<T> = Result<T, Unparsed>;

/// `_VALID_EXTENSION_NAME.match(name)`: `\[[a-zA-Z0-9\._]*\]$`, where `$`
/// also matches before a final newline.
fn extension_name(name: &str) -> bool {
    let name = name.strip_suffix('\n').unwrap_or(name);
    name.len() >= 2
        && name.starts_with('[')
        && name.ends_with(']')
        && name[1..name.len() - 1]
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'_')
}

/// What `for name in js` yields: a dict's keys with their values, a
/// string's characters, or a list's items.
enum Names<'j> {
    Keys(&'j [(String, Json)]),
    Chars,
    Items(&'j [Json]),
}

/// `ConvertMessage(js, message)` for a regular message, at `depth` (the
/// messages being converted, this one included).
///
/// Regular messages nest a few deep at most, so only a `Struct`'s values
/// ([`structure`], [`value`]) reach the parser's depth in a card; the
/// check stays, as the Python's does, for the peer's input it guards.
fn convert(js: &Json, into: &mut Parsed, depth: usize) -> Parse<()> {
    if depth > PARSE_DEPTH {
        return Err(Unparsed);
    }
    let names = match js {
        Json::Object(members) => Names::Keys(members),
        Json::String(_) => Names::Chars,
        Json::Array(items) => Names::Items(items),
        // `for name in js` on a number, a bool or None: a TypeError.
        Json::Null | Json::Bool(_) | Json::Number(_) => return Err(Unparsed),
    };
    match names {
        Names::Keys(members) => {
            let mut seen: Vec<&str> = Vec::new();
            for (name, value) in members {
                let Some(at) = lookup(into.msg, name) else {
                    if extension_name(name) {
                        return Err(Unparsed);
                    }
                    continue;
                };
                // A dict's keys are unique, and none of these messages has a
                // field named as one of its oneofs: what the Python counts
                // twice is a oneof's member.
                debug_assert!(!seen.contains(&name.as_str()), "a field named as a oneof");
                let field = fields(into.msg)[at];
                if let (Some(oneof), false) = (field.oneof, matches!(value, Json::Null)) {
                    if seen.contains(&oneof) {
                        return Err(Unparsed);
                    }
                    seen.push(oneof);
                }
                set(into, at, field, value, depth)?;
            }
            Ok(())
        }
        // A field named by a character: none is one character long, and a
        // character never matches the extension pattern.
        Names::Chars => Ok(()),
        Names::Items(items) => {
            for item in items {
                // A non-string item is unhashable, or fails the pattern
                // match; a string naming a field is then looked up in a
                // list; one in brackets is an extension.
                let Json::String(name) = item else {
                    return Err(Unparsed);
                };
                if lookup(into.msg, name).is_some() || extension_name(name) {
                    return Err(Unparsed);
                }
            }
            Ok(())
        }
    }
}

/// The field `name` names, by its JSON name first, then its proto name.
fn lookup(msg: Msg, name: &str) -> Option<usize> {
    let all = fields(msg);
    all.iter()
        .position(|f| f.json == name)
        .or_else(|| all.iter().position(|f| f.proto == name))
}

/// Set field `at` of `into` from `value` (`_ConvertFieldValuePair`'s body).
fn set(into: &mut Parsed, at: usize, field: Field, value: &Json, depth: usize) -> Parse<()> {
    if matches!(value, Json::Null) {
        into.slots[at] = None;
        return Ok(());
    }
    let slot = match field.kind {
        Str => Slot::Str(text(value)?.to_owned()),
        Bool => match value {
            Json::Bool(b) => Slot::Bool(*b),
            _ => return Err(Unparsed),
        },
        Strs => Slot::Strs(
            list(value)?
                .iter()
                .map(|item| text(item).map(str::to_owned))
                .collect::<Parse<_>>()?,
        ),
        Messages(msg) => {
            let mut out = Vec::new();
            for item in list(value)? {
                // `null is not allowed to be used as an element`.
                if matches!(item, Json::Null) {
                    return Err(Unparsed);
                }
                let mut sub = Parsed::new(msg);
                convert(item, &mut sub, depth + 1)?;
                out.push(sub);
            }
            Slot::Messages(out)
        }
        MapStr => {
            let mut out: Vec<(String, String)> = Vec::new();
            for (key, v) in object(value)? {
                out.push((key.clone(), text(v)?.to_owned()));
            }
            Slot::MapStr(out)
        }
        MapMessage(msg) => {
            let mut out: Vec<(String, Parsed)> = Vec::new();
            for (key, v) in object(value)? {
                let mut sub = Parsed::new(msg);
                convert(v, &mut sub, depth + 1)?;
                out.push((key.clone(), sub));
            }
            Slot::MapMessage(out)
        }
        Message(msg) => {
            // `SetInParent`: a oneof's member clears the others. Nothing
            // is merged into: none of these message fields has two names
            // but a oneof's member, which can't be given twice.
            debug_assert!(
                !matches!(into.slots[at], Some(Slot::Message(_))),
                "a message field given twice"
            );
            if let Some(oneof) = field.oneof {
                clear_oneof(into, oneof, at);
            }
            let mut sub = Parsed::new(msg);
            convert(value, &mut sub, depth + 1)?;
            Slot::Message(sub)
        }
        Struct => Slot::Struct(structure(value, depth + 1)?),
    };
    into.slots[at] = Some(slot);
    Ok(())
}

/// Clear the members of `oneof` other than field `keep`.
fn clear_oneof(into: &mut Parsed, oneof: &str, keep: usize) {
    for (i, f) in fields(into.msg).iter().enumerate() {
        if i != keep && f.oneof == Some(oneof) {
            into.slots[i] = None;
        }
    }
}

fn text(v: &Json) -> Parse<&str> {
    match v {
        Json::String(s) => Ok(s),
        _ => Err(Unparsed),
    }
}

fn list(v: &Json) -> Parse<&[Json]> {
    match v {
        Json::Array(items) => Ok(items),
        _ => Err(Unparsed),
    }
}

fn object(v: &Json) -> Parse<&[(String, Json)]> {
    match v {
        Json::Object(members) => Ok(members),
        _ => Err(Unparsed),
    }
}

/// A `Struct` (`_ConvertStructMessage`), at `depth`.
fn structure(v: &Json, depth: usize) -> Parse<Vec<(String, Value)>> {
    if depth > PARSE_DEPTH {
        return Err(Unparsed);
    }
    // Its keys are unique: the body was read as a Python dict reads it.
    object(v)?
        .iter()
        .map(|(key, item)| Ok((key.clone(), value(item, depth + 1)?)))
        .collect()
}

/// A `Value` (`_ConvertValueMessage`), at `depth`.
fn value(v: &Json, depth: usize) -> Parse<Value> {
    if depth > PARSE_DEPTH {
        return Err(Unparsed);
    }
    Ok(match v {
        Json::Object(_) => Value::Object(structure(v, depth + 1)?),
        Json::Array(items) => {
            // The `ListValue`, then each of its values.
            if depth + 1 > PARSE_DEPTH {
                return Err(Unparsed);
            }
            Value::List(
                items
                    .iter()
                    .map(|item| value(item, depth + 2))
                    .collect::<Parse<_>>()?,
            )
        }
        Json::Null => Value::Null,
        Json::Bool(b) => Value::Bool(*b),
        Json::String(s) => Value::Text(s.clone()),
        // An int becomes the nearest double, as Python's float(int) does.
        Json::Number(n) => Value::Number(n.as_f64().ok_or(Unparsed)?),
    })
}

/// A card [`parse_card`] read.
#[derive(Clone)]
pub struct Card(Parsed);

/// `convert.parse_card`: the card `body` holds, or `None` when protobuf's
/// `ParseDict` can't read it as one (the card is then `malformed`).
#[must_use]
pub fn parse_card(body: &Json) -> Option<Card> {
    if !matches!(body, Json::Object(_)) {
        return None;
    }
    let mut card = Parsed::new(Msg::AgentCard);
    convert(body, &mut card, 1).ok()?;
    Some(Card(card))
}

impl Card {
    /// The text its signatures cover (`_canonicalize_agent_card`), or
    /// `None` when it has none (nesting past 128).
    #[must_use]
    pub fn canonical(&self) -> Option<String> {
        let cleaned = clean_empty(to_dict(&self.0, true), 0).ok()?;
        let mut out = String::new();
        write(cleaned.as_ref().unwrap_or(&Value::Null), &mut out, 1).ok()?;
        Some(out)
    }

    /// Each signature's `protected` and `signature`, as the card holds
    /// them (an unset one is empty).
    #[must_use]
    pub fn signatures(&self) -> Vec<(String, String)> {
        let at = lookup(Msg::AgentCard, "signatures").unwrap_or_default();
        let Some(Slot::Messages(signatures)) = &self.0.slots[at] else {
            return Vec::new();
        };
        let field = |s: &Parsed, name: &str| match lookup(s.msg, name).map(|i| &s.slots[i]) {
            Some(Some(Slot::Str(v))) => v.clone(),
            _ => String::new(),
        };
        signatures
            .iter()
            .map(|s| (field(s, "protected"), field(s, "signature")))
            .collect()
    }
}

/// `MessageToDict(message)`: a field without presence is left out at its
/// default, one with presence (a proto3 `optional`, a oneof's member, a
/// message) whenever it is set. `top` leaves the card's signatures out.
fn to_dict(m: &Parsed, top: bool) -> Value {
    let mut out: Vec<(String, Value)> = Vec::new();
    for (field, slot) in fields(m.msg).iter().zip(&m.slots) {
        let Some(slot) = slot else { continue };
        if top && field.json == "signatures" {
            continue;
        }
        let presence = field.oneof.is_some();
        let value = match slot {
            Slot::Str(s) if presence || !s.is_empty() => Value::Text(s.clone()),
            Slot::Bool(b) if presence || *b => Value::Bool(*b),
            Slot::Strs(items) if !items.is_empty() => {
                Value::List(items.iter().cloned().map(Value::Text).collect())
            }
            Slot::Message(sub) => to_dict(sub, false),
            Slot::Messages(items) if !items.is_empty() => {
                Value::List(items.iter().map(|s| to_dict(s, false)).collect())
            }
            Slot::MapStr(entries) if !entries.is_empty() => Value::Object(
                entries
                    .iter()
                    .map(|(k, v)| (k.clone(), Value::Text(v.clone())))
                    .collect(),
            ),
            Slot::MapMessage(entries) if !entries.is_empty() => Value::Object(
                entries
                    .iter()
                    .map(|(k, s)| (k.clone(), to_dict(s, false)))
                    .collect(),
            ),
            Slot::Struct(members) => Value::Object(members.clone()),
            _ => continue,
        };
        out.push((field.json.to_owned(), value));
    }
    Value::Object(out)
}

/// Nesting past the canonicalizer's depth.
#[derive(Debug)]
struct TooDeep;

/// `_clean_empty`: empty strings, lists and objects (and `null`) dropped,
/// at every level, at `depth`.
fn clean_empty(v: Value, depth: usize) -> Result<Option<Value>, TooDeep> {
    if depth > CANONICAL_DEPTH {
        return Err(TooDeep);
    }
    Ok(match v {
        Value::Object(members) => {
            let mut kept = Vec::new();
            for (k, item) in members {
                if let Some(item) = clean_empty(item, depth + 1)? {
                    kept.push((k, item));
                }
            }
            (!kept.is_empty()).then_some(Value::Object(kept))
        }
        Value::List(items) => {
            let mut kept = Vec::new();
            for item in items {
                if let Some(item) = clean_empty(item, depth + 1)? {
                    kept.push(item);
                }
            }
            (!kept.is_empty()).then_some(Value::List(kept))
        }
        Value::Text(s) if s.is_empty() => None,
        Value::Null => None,
        other => Some(other),
    })
}

/// RFC 8785 as `a2a.utils._jcs._write` writes it, at `depth` (the open
/// containers, this one included).
fn write(v: &Value, out: &mut String, depth: usize) -> Result<(), TooDeep> {
    let container = matches!(v, Value::List(_) | Value::Object(_));
    if container && depth > CANONICAL_DEPTH {
        return Err(TooDeep);
    }
    match v {
        Value::List(items) => {
            out.push('[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write(item, out, depth + 1)?;
            }
            out.push(']');
        }
        Value::Object(members) => {
            let mut sorted: Vec<&(String, Value)> = members.iter().collect();
            sorted.sort_by(|a, b| a.0.encode_utf16().cmp(b.0.encode_utf16()));
            out.push('{');
            for (i, (k, item)) in sorted.into_iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                quote(k, out);
                out.push(':');
                write(item, out, depth + 1)?;
            }
            out.push('}');
        }
        Value::Null => out.push_str("null"),
        Value::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        Value::Number(n) => out.push_str(&number(*n)),
        Value::Text(s) => quote(s, out),
    }
    Ok(())
}

/// A string: `"` and `\` escaped, the C0 controls as their short escape or
/// `\u00xx`, everything else as it is.
fn quote(s: &str, out: &mut String) {
    out.push('"');
    for c in s.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\u{8}' => out.push_str("\\b"),
            '\u{c}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if u32::from(c) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", u32::from(c));
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

/// `_format_number`: a finite double as ECMAScript writes it, from Python's
/// `str` of it, as `a2a.utils._jcs` rewrites that.
fn number(value: f64) -> String {
    if value == 0.0 {
        return "0".into();
    }
    if value < 0.0 {
        return format!("-{}", number(-value));
    }
    let stringified = float_repr(value);
    let (mut digits, mut exponent) = match stringified.find('e') {
        Some(at) if at > 0 => {
            let mut exp = stringified[at..].to_owned();
            if exp.as_bytes().get(2) == Some(&b'0') {
                // Python pads the exponent to two digits; ECMAScript doesn't.
                exp.remove(2);
            }
            (stringified[..at].to_owned(), exp)
        }
        _ => (stringified.clone(), String::new()),
    };
    let exponent_value: i32 = if exponent.is_empty() {
        0
    } else {
        exponent[1..].parse().unwrap_or(0)
    };
    let (mut first, mut dot, mut last) = match digits.find('.') {
        Some(at) if at > 0 => (
            digits[..at].to_owned(),
            ".".to_owned(),
            digits[at + 1..].to_owned(),
        ),
        _ => (std::mem::take(&mut digits), String::new(), String::new()),
    };
    if last == "0" {
        dot.clear();
        last.clear();
    }
    if 0 < exponent_value && exponent_value < 21 {
        first.push_str(&last);
        last.clear();
        dot.clear();
        exponent.clear();
        let pad = usize::try_from(exponent_value).unwrap_or(0) + 1;
        first.push_str(&"0".repeat(pad.saturating_sub(first.len())));
    } else if -7 < exponent_value && exponent_value < 0 {
        last = format!(
            "{}{first}{last}",
            "0".repeat(usize::try_from(-exponent_value - 1).unwrap_or(0))
        );
        first = "0".into();
        dot = ".".into();
        exponent.clear();
    }
    format!("{first}{dot}{last}{exponent}")
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `n` nested objects, innermost `inner`.
    fn nested(n: usize, inner: Value) -> Value {
        (0..n).fold(inner, |v, _| Value::Object(vec![("k".into(), v)]))
    }

    /// A card is a peer's: what `Debug` of one of its values or fields shows is
    /// its kind and nothing the peer wrote, so a log line that formats one
    /// carries no part of the card.
    #[test]
    fn a_values_debug_names_its_kind_and_none_of_what_the_peer_wrote() {
        let secret = "text-the-peer-wrote";
        let text = || Value::Text(secret.into());
        for (value, kind) in [
            (Value::Null, "Null"),
            (Value::Bool(true), "Bool"),
            (Value::Number(4242.5), "Number"),
            (text(), "Text"),
            (Value::List(vec![text()]), "List"),
            (Value::Object(vec![(secret.into(), text())]), "Object"),
        ] {
            assert_eq!(format!("{value:?}"), kind);
        }
    }

    #[test]
    fn a_slots_debug_names_its_kind_and_none_of_what_the_peer_wrote() {
        let secret = "text-the-peer-wrote";
        let text = || secret.to_string();
        let message = || Parsed::new(Msg::AgentCard);
        for (slot, kind) in [
            (Slot::Str(text()), "Str"),
            (Slot::Bool(true), "Bool"),
            (Slot::Strs(vec![text()]), "Strs"),
            (Slot::Message(message()), "Message"),
            (Slot::Messages(vec![message()]), "Messages"),
            (Slot::MapStr(vec![(text(), text())]), "MapStr"),
            (Slot::MapMessage(vec![(text(), message())]), "MapMessage"),
            (Slot::Struct(vec![(text(), Value::Text(text()))]), "Struct"),
        ] {
            assert_eq!(format!("{slot:?}"), kind);
        }
    }

    /// The card's own `Debug` is its message type and no field.
    #[test]
    fn a_cards_debug_shows_no_field() {
        let secret = "a-name-the-peer-chose";
        let body = Json::Object(vec![("name".into(), Json::String(secret.into()))]);
        let card = parse_card(&body).expect("a card with a name parses");
        let shown = format!("{card:?}");
        assert!(shown.contains("AgentCard"), "{shown}");
        assert!(!shown.contains(secret), "{shown}");
    }

    /// A message past the parser's depth fails, whatever it holds: a card
    /// never nests its messages so deep, but the check stays for the
    /// peer's input it guards.
    #[test]
    fn a_message_past_the_parsers_depth_fails() {
        let body = Json::Object(vec![("name".into(), Json::String("n".into()))]);
        let mut at_limit = Parsed::new(Msg::AgentCard);
        assert!(convert(&body, &mut at_limit, PARSE_DEPTH).is_ok());
        let mut past = Parsed::new(Msg::AgentCard);
        assert!(convert(&body, &mut past, PARSE_DEPTH + 1).is_err());
    }

    /// Nesting past the canonicalizer's 128 levels has no canonical form:
    /// neither `_clean_empty` nor the writer goes past it, and a card that
    /// held it would have none. The levels are written out, not taken from
    /// the constant, so a change to it fails here.
    #[test]
    fn nesting_past_128_has_no_canonical_form() {
        let fits = nested(127, Value::Bool(true));
        assert!(clean_empty(fits.clone(), 0).unwrap().is_some());
        let mut out = String::new();
        assert!(write(&fits, &mut out, 1).is_ok());
        assert!(out.starts_with("{\"k\":"));

        let deep = nested(129, Value::Bool(true));
        assert!(clean_empty(deep.clone(), 0).is_err());
        assert!(write(&deep, &mut String::new(), 1).is_err());

        let mut card = Parsed::new(Msg::AgentExtension);
        let params = lookup(Msg::AgentExtension, "params").unwrap();
        let Value::Object(members) = nested(128, Value::Bool(true)) else {
            unreachable!("nested() builds an object")
        };
        card.slots[params] = Some(Slot::Struct(members));
        assert_eq!(Card(card).canonical(), None);
    }
}
