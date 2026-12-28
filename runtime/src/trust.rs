//! Standing rules (ADR-007): a person's decision, made once, that this
//! runtime may approve matching connections on its own, as
//! `agentconnect.runtime.trust` shapes them.
//!
//! This module is a rule's shape: each kind's fields as [`fields`] keeps or
//! refuses them, whether a change narrows them ([`narrows`]) or widens the
//! rule ([`widens`]), the caps ([`caps`]), the profile and the purpose, a
//! connection's lifetime, the notes the human reads before committing, and
//! the hashes a rule and a change preview are known by ([`rule_hash`],
//! [`plan_hash`]), over the Python's canonical JSON ([`canonical`]); and
//! each kind's anchor check for a request ([`anchor`]), which reads
//! nothing but its arguments.
//!
//! A value the store keeps as text is built with its members in the
//! Python's order ([`Json`]); a value only compared is a [`Value`].
//!
//! `testdata/runtime-trust-rules.json` holds the Python's answers;
//! `tests/trust_rules_vectors.rs` checks this module against them.

use std::collections::{BTreeMap, BTreeSet};

use agentconnect_core::encoding::{b64_decode, hex};
use agentconnect_core::identity::{fingerprint, parse_identity};
use agentconnect_core::listing::owner_file_url;
use serde_json::Value;
use sha2::{Digest, Sha256};
use unicode_properties::{GeneralCategory, GeneralCategoryGroup, UnicodeGeneralCategory};

use crate::errors::ApiError;
use crate::pyjson::{self, Json};
use crate::tier::restricted_limits;

/// Rules together may approve this many new connections a day, below the
/// relay's 100 groups per mailbox (SPEC §8.3), so the human's own approvals
/// still get groups.
pub const DAILY_CONNECTIONS_CEILING: i64 = 80;
/// The longest purpose, in characters.
pub use agentconnect_core::policy::MAX_PURPOSE_CHARS;
/// The caps that count connections.
pub const CAP_LIMITS: [&str; 3] = ["new_per_hour", "new_per_day", "open_at_once"];
/// The order rules are tried in, from the most specific anchor to the least
/// (ADR-007 Decision 1).
pub const KIND_ORDER: [&str; 4] = ["pinned", "introductions", "owner_domain", "open"];
/// Kinds of which a runtime has one rule, under the kind's own name.
pub const SINGLETON_KINDS: [&str; 1] = ["pinned"];
/// At most this many pins (ADR-007 Decision 4).
pub const MAX_PINS: usize = 256;
/// The longest pin label, in characters.
pub const MAX_PIN_LABEL_CHARS: usize = 64;
/// At most this many domains in an owner-domain rule (Decision 3).
pub const MAX_OWNER_DOMAINS: usize = 16;
/// At most this many introducers in an introductions rule (Decision 5).
pub const MAX_INTRODUCERS: usize = 16;
/// What a connection an introduction made is anchored on.
pub const INTRODUCTION_ANCHOR: &str = "introduction";
/// Connections made by these anchors can't introduce: one hop only.
pub const NOT_INTRODUCERS: [&str; 2] = [INTRODUCTION_ANCHOR, "open"];
/// What an owner-domain rule does to its connections when a domain stops
/// vouching.
pub const ON_REVOKE: [&str; 2] = ["remove", "leave"];
/// The profiles a rule may have.
pub const PROFILES: [&str; 2] = ["restricted", "standard"];
/// What the human is told before confirming an open rule.
pub const PROBING_WARNING: &str =
    "Assume you are being probed: keep the caps and the lifetime tight.";
/// The sentence for an open door's listing, in place of one that says a
/// human approves every connection.
pub const OPEN_DOOR_SENTENCE: &str = "This door is open: an agent that knocks is connected \
automatically, to a restricted agent under low limits, and no human reviews the connection.";

/// What a rule may approve (ADR-007 Decision 7); `lifetime_secs` `None`: a
/// connection has no lifetime.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Caps {
    /// New connections an hour.
    pub new_per_hour: i64,
    /// New connections a day.
    pub new_per_day: i64,
    /// Connections open at once.
    pub open_at_once: i64,
    /// How long a connection lives.
    pub lifetime_secs: Option<i64>,
}

impl Caps {
    /// The [`CAP_LIMITS`]' values, in their order.
    const fn limits(&self) -> [i64; 3] {
        [self.new_per_hour, self.new_per_day, self.open_at_once]
    }
}

/// A kind's caps. (A macro, not a `const fn`: that would be code that only
/// runs at compile time.)
macro_rules! caps_of {
    ($hour:expr, $day:expr, $open:expr, $lifetime:expr $(,)?) => {
        Caps {
            new_per_hour: $hour,
            new_per_day: $day,
            open_at_once: $open,
            lifetime_secs: $lifetime,
        }
    };
}

const DAY: i64 = 86_400;

/// The most any rule may set: no setting goes past these.
pub const CEILINGS: Caps = caps_of!(
    DAILY_CONNECTIONS_CEILING,
    DAILY_CONNECTIONS_CEILING,
    256,
    None,
);

/// A kind's check of its fields: the clean fields, or the Python's message.
type Validate = fn(&[(String, Json)]) -> Result<Json, String>;

/// One kind of rule.
#[derive(Debug)]
pub struct KindSpec {
    /// Its name.
    pub name: &'static str,
    /// The caps a new rule of it gets.
    pub default_caps: Caps,
    /// The most a rule of it may set.
    pub ceilings: Caps,
    /// What the agent is told a connection it made is anchored on.
    pub anchor: &'static str,
    validate: Validate,
    narrows: fn(&Value, &Value) -> bool,
    check: fn(&Value, &Request) -> Anchor,
}

/// ADR-007 Decision 4: exact identities, one rule named `pinned`.
pub static PINNED: KindSpec = KindSpec {
    name: "pinned",
    default_caps: caps_of!(10, 20, 50, None),
    ceilings: CEILINGS,
    anchor: "pinned",
    validate: pins,
    narrows: fewer_pins,
    check: pinned,
};

/// ADR-007 Decision 3: exact owner domains whose file vouches for the
/// knocker.
pub static OWNER_DOMAIN: KindSpec = KindSpec {
    name: "owner_domain",
    default_caps: caps_of!(5, 20, 20, Some(30 * DAY)),
    ceilings: CEILINGS,
    anchor: "owner_domain",
    validate: domains,
    narrows: fewer_domains,
    check: vouched,
};

/// ADR-007 Decision 5: identities chosen peers introduce, one hop only.
pub static INTRODUCTIONS: KindSpec = KindSpec {
    name: "introductions",
    default_caps: caps_of!(2, 5, 10, Some(7 * DAY)),
    ceilings: CEILINGS,
    anchor: INTRODUCTION_ANCHOR,
    validate: introducers,
    narrows: fewer_introducers,
    check: introduced,
};

/// ADR-007 Decision 6: any knock on one listing, into the restricted tier.
pub static OPEN: KindSpec = KindSpec {
    name: "open",
    default_caps: caps_of!(4, 24, 16, Some(DAY)),
    ceilings: caps_of!(80, 80, 64, Some(7 * DAY)),
    anchor: "open",
    validate: listing_fields,
    narrows: same_listing,
    check: open,
};

/// Every kind, as the Python registers them.
pub static KINDS: [&KindSpec; 4] = [&PINNED, &INTRODUCTIONS, &OWNER_DOMAIN, &OPEN];

/// The kind named `name`, if any.
#[must_use]
pub fn kind(name: &str) -> Option<&'static KindSpec> {
    KINDS.iter().copied().find(|k| k.name == name)
}

fn bad(message: impl Into<String>) -> ApiError {
    ApiError::new(400, "bad_request", message)
}

// -- matching what the Python's patterns match ---------------------------------

/// `ac:v0:` and 43 base64url characters (`IDENTITY`).
pub(crate) fn identity_shaped(s: &str) -> bool {
    s.strip_prefix("ac:v0:").is_some_and(|key| {
        key.len() == 43
            && key
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    })
}

/// Refuse what can't be anybody's identity, before something is stored or
/// answered under it: a key alone, a fingerprint, a typo that makes no key.
/// `field` says what it was given as.
///
/// # Errors
///
/// `400 bad_request`.
pub fn require_identity(name: &str, field: &str) -> Result<(), ApiError> {
    if parse_identity(name).is_ok() {
        return Ok(());
    }
    Err(bad(if identity_shaped(name) {
        format!("{field} isn't an identity: no key reads like this one, so it is mistyped")
    } else {
        format!(
            "{field} must be a whole identity (ac:v0: and 43 characters), not a fingerprint or \
             a key alone"
        )
    }))
}

/// An identity's fingerprint (`_fingerprint`): its key, canonical base64url,
/// hashed as SPEC §2 says.
///
/// # Errors
///
/// `not canonical base64url`, as `unb64` says it.
pub fn identity_fingerprint(identity: &str) -> Result<String, String> {
    let key = identity.strip_prefix("ac:v0:").unwrap_or(identity);
    let raw = b64_decode(key, "identity").map_err(|_| "not canonical base64url".to_owned())?;
    let raw: [u8; 32] = raw
        .try_into()
        .map_err(|_| "an identity key is 32 bytes".to_owned())?;
    Ok(fingerprint(&raw))
}

/// One line of text (`_one_line`): no control, format, line or paragraph
/// separator, private-use, surrogate or unassigned character.
#[must_use]
pub fn one_line(text: &str) -> bool {
    !text.chars().any(|c| {
        c.general_category_group() == GeneralCategoryGroup::Other
            || matches!(
                c.general_category(),
                GeneralCategory::LineSeparator | GeneralCategory::ParagraphSeparator
            )
    })
}

fn keys(fields: &[(String, Json)]) -> BTreeSet<&str> {
    fields.iter().map(|(k, _)| k.as_str()).collect()
}

fn get<'a>(fields: &'a [(String, Json)], key: &str) -> Option<&'a Json> {
    fields.iter().find(|(k, _)| k == key).map(|(_, v)| v)
}

fn text(s: &str) -> Json {
    Json::String(s.to_owned())
}

// -- pinned ---------------------------------------------------------------------

/// What a pin admits: an identity, or a fingerprint (its canonical form).
fn pin_key(entry: &Value) -> (String, String) {
    match entry.get("identity") {
        Some(identity) => ("identity".into(), as_text(identity)),
        None => ("fingerprint".into(), as_text(&entry["fingerprint"])),
    }
}

fn as_text(v: &Value) -> String {
    v.as_str().map_or_else(|| v.to_string(), str::to_owned)
}

fn pin(raw: &Json) -> Result<Json, String> {
    let Json::Object(raw) = raw else {
        return Err("a pin has an identity or a fingerprint, and an optional label".into());
    };
    if keys(raw)
        .iter()
        .any(|k| !["identity", "fingerprint", "label"].contains(k))
    {
        return Err("a pin has an identity or a fingerprint, and an optional label".into());
    }
    let (has_id, has_fp) = (
        get(raw, "identity").is_some(),
        get(raw, "fingerprint").is_some(),
    );
    if has_id == has_fp {
        return Err("a pin has exactly one of identity and fingerprint".into());
    }
    let label = get(raw, "label").cloned().unwrap_or(Json::Null);
    let label_ok = match &label {
        Json::Null => true,
        Json::String(s) => s.chars().count() <= MAX_PIN_LABEL_CHARS && one_line(s),
        _ => false,
    };
    if !label_ok {
        return Err(format!(
            "a label is one line of at most {MAX_PIN_LABEL_CHARS} characters"
        ));
    }
    if let Some(identity) = get(raw, "identity") {
        // 43 base64url characters are the 32 bytes of an `IK` (SPEC §2).
        let Json::String(identity) = identity else {
            return Err("an identity is ac:v0: and its key, as agentconnect status prints".into());
        };
        if !identity_shaped(identity) {
            return Err("an identity is ac:v0: and its key, as agentconnect status prints".into());
        }
        return Ok(Json::Object(vec![
            ("identity".into(), text(identity)),
            ("label".into(), label),
        ]));
    }
    let flat = match get(raw, "fingerprint") {
        Some(Json::String(fp)) => fp.replace(' ', "").to_lowercase(),
        _ => String::new(),
    };
    if flat.len() != 32
        || !flat
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err("a fingerprint is 32 hex characters, as agentconnect status prints".into());
    }
    let canonical: Vec<&str> = (0..8).map(|i| &flat[i * 4..i * 4 + 4]).collect();
    Ok(Json::Object(vec![
        ("fingerprint".into(), text(&canonical.join(" "))),
        ("label".into(), label),
    ]))
}

fn pins(fields: &[(String, Json)]) -> Result<Json, String> {
    let entries = match get(fields, "entries") {
        Some(Json::Array(e)) if keys(fields).len() == 1 => e,
        _ => return Err("fields must be exactly entries, a list of pins".into()),
    };
    if entries.is_empty() || entries.len() > MAX_PINS {
        return Err(format!("a pin list holds 1 to {MAX_PINS} pins"));
    }
    let entries = entries.iter().map(pin).collect::<Result<Vec<_>, _>>()?;
    let mut seen: BTreeSet<(String, String)> = BTreeSet::new();
    for entry in &entries {
        let key = pin_key(&Value::from(entry));
        // An identity and its fingerprint are the same pin twice.
        let same = if key.0 == "identity" {
            Some(("fingerprint".to_owned(), identity_fingerprint(&key.1)?))
        } else {
            None
        };
        if seen.contains(&key) || same.as_ref().is_some_and(|s| seen.contains(s)) {
            return Err("each identity is pinned once".into());
        }
        seen.insert(key);
        if let Some(same) = same {
            seen.insert(same);
        }
    }
    Ok(Json::Object(vec![("entries".into(), Json::Array(entries))]))
}

fn pin_keys(fields: &Value) -> BTreeSet<(String, String)> {
    fields["entries"]
        .as_array()
        .map_or_else(BTreeSet::new, |e| e.iter().map(pin_key).collect())
}

/// Only dropping pins narrows; a label is the human's note and admits
/// nothing.
fn fewer_pins(old: &Value, new: &Value) -> bool {
    pin_keys(new).is_subset(&pin_keys(old))
}

// -- owner_domain ---------------------------------------------------------------

fn domains(fields: &[(String, Json)]) -> Result<Json, String> {
    let names = keys(fields);
    if names.iter().any(|k| !["domains", "on_revoke"].contains(k)) || !names.contains("domains") {
        return Err("fields must be domains, and optionally on_revoke".into());
    }
    let list = match get(fields, "domains") {
        Some(Json::Array(d)) if !d.is_empty() && d.len() <= MAX_OWNER_DOMAINS => d,
        _ => {
            return Err(format!(
                "domains is a list of 1 to {MAX_OWNER_DOMAINS} owner domains"
            ));
        }
    };
    let mut seen = BTreeSet::new();
    for d in list {
        // The SPEC §13.1.1 form: the core refuses to build a file URL otherwise.
        let Json::String(d) = d else {
            return Err(
                "a domain is an exact owner domain: lower case, no wildcard or dot at the end"
                    .into(),
            );
        };
        if owner_file_url(d).is_err() {
            return Err(
                "a domain is an exact owner domain: lower case, no wildcard or dot at the end"
                    .into(),
            );
        }
        seen.insert(d.as_str());
    }
    if seen.len() != list.len() {
        return Err("each domain is listed once".into());
    }
    let on_revoke = get(fields, "on_revoke").cloned().unwrap_or(text("remove"));
    if !matches!(&on_revoke, Json::String(s) if ON_REVOKE.contains(&s.as_str())) {
        return Err("on_revoke is remove or leave".into());
    }
    Ok(Json::Object(vec![
        ("domains".into(), Json::Array(list.clone())),
        ("on_revoke".into(), on_revoke),
    ]))
}

fn string_set(v: &Value) -> BTreeSet<String> {
    v.as_array()
        .map_or_else(BTreeSet::new, |a| a.iter().map(as_text).collect())
}

/// Dropping domains narrows, and so does `remove` in place of `leave`.
fn fewer_domains(old: &Value, new: &Value) -> bool {
    string_set(&new["domains"]).is_subset(&string_set(&old["domains"]))
        && (new["on_revoke"] == old["on_revoke"] || new["on_revoke"] == "remove")
}

// -- introductions ------------------------------------------------------------

fn introducers(fields: &[(String, Json)]) -> Result<Json, String> {
    let names = keys(fields);
    if names
        .iter()
        .any(|k| !["from", "require_verified", "accept_agent"].contains(k))
        || !names.contains("from")
    {
        return Err("fields must be from, and optionally require_verified and accept_agent".into());
    }
    let list = match get(fields, "from") {
        Some(Json::Array(f)) if !f.is_empty() && f.len() <= MAX_INTRODUCERS => f,
        _ => {
            return Err(format!(
                "from is a list of 1 to {MAX_INTRODUCERS} identities"
            ));
        }
    };
    if !list
        .iter()
        .all(|i| matches!(i, Json::String(s) if identity_shaped(s)))
    {
        return Err("from lists exact identities (ac:v0:...)".into());
    }
    let seen: BTreeSet<String> = list.iter().map(|i| as_text(&Value::from(i))).collect();
    if seen.len() != list.len() {
        return Err("from lists each identity once".into());
    }
    let verified = get(fields, "require_verified")
        .cloned()
        .unwrap_or(Json::Bool(true));
    let agent = get(fields, "accept_agent")
        .cloned()
        .unwrap_or(Json::Bool(false));
    if !matches!(verified, Json::Bool(_)) {
        return Err("require_verified is true or false".into());
    }
    if !matches!(agent, Json::Bool(_)) {
        return Err("accept_agent is true or false".into());
    }
    // accept_agent needs the restricted profile, which is the rule's: checked
    // with the rule (check_accept_agent).
    Ok(Json::Object(vec![
        ("from".into(), Json::Array(list.clone())),
        ("require_verified".into(), verified),
        ("accept_agent".into(), agent),
    ]))
}

/// Dropping introducers narrows, and so do requiring verification and
/// refusing introductions an agent asked for.
fn fewer_introducers(old: &Value, new: &Value) -> bool {
    let flag = |v: &Value, k: &str| v[k].as_bool().unwrap_or(false);
    let fewer = string_set(&new["from"]).is_subset(&string_set(&old["from"]));
    let stricter = (flag(new, "require_verified") || !flag(old, "require_verified"))
        && (flag(old, "accept_agent") || !flag(new, "accept_agent"));
    fewer && stricter
}

// -- open -----------------------------------------------------------------------

fn lower_alnum(b: u8) -> bool {
    b.is_ascii_lowercase() || b.is_ascii_digit()
}

/// An open door's listing: the directory's host (`LISTING_HOST`).
fn listing_host(s: &str) -> bool {
    let (host, port) = match s.split_once(':') {
        Some((host, port)) => (host, Some(port)),
        None => (s, None),
    };
    let b = host.as_bytes();
    let host_ok = !b.is_empty()
        && b.len() <= 253
        && lower_alnum(b[0])
        && lower_alnum(b[b.len() - 1])
        && b.iter().all(|&c| lower_alnum(c) || c == b'.' || c == b'-');
    host_ok
        && port.is_none_or(|p| (1..=5).contains(&p.len()) && p.bytes().all(|c| c.is_ascii_digit()))
}

/// A listing's name (`LISTING_NAME`).
fn listing_name(s: &str) -> bool {
    let b = s.as_bytes();
    !b.is_empty()
        && b.len() <= 63
        && lower_alnum(b[0])
        && b.iter().all(|&c| lower_alnum(c) || c == b'-')
}

fn listing_fields(fields: &[(String, Json)]) -> Result<Json, String> {
    if keys(fields) != BTreeSet::from(["directory", "name"]) {
        return Err("fields must be exactly directory and name: the listing's".into());
    }
    let directory = match get(fields, "directory") {
        Some(Json::String(d)) if listing_host(d) => d.clone(),
        _ => return Err("directory is the directory's host, as in [[directory]]".into()),
    };
    let name = match get(fields, "name") {
        Some(Json::String(n)) if listing_name(n) => n.clone(),
        _ => return Err("name is the listing's name: a-z, 0-9 and -".into()),
    };
    Ok(Json::Object(vec![
        ("directory".into(), Json::String(directory)),
        ("name".into(), Json::String(name)),
    ]))
}

fn same_listing(old: &Value, new: &Value) -> bool {
    old == new
}

// -- a rule -----------------------------------------------------------------------

/// A kind's clean fields (`_fields`), in the Python's order.
///
/// # Errors
///
/// `bad_request` with the kind's message.
pub fn fields(raw: &Json, spec: &KindSpec) -> Result<Json, ApiError> {
    let Json::Object(raw) = raw else {
        return Err(bad("fields must be an object"));
    };
    (spec.validate)(raw).map_err(bad)
}

/// Whether `new` lets in nothing `old` didn't, for a rule of `spec`.
#[must_use]
pub fn narrows(spec: &KindSpec, old: &Value, new: &Value) -> bool {
    (spec.narrows)(old, new)
}

fn lifetime_grew(old: Option<i64>, new: Option<i64>) -> bool {
    match (old, new) {
        (None, _) => false,
        (Some(_), None) => true,
        (Some(old), Some(new)) => new > old,
    }
}

/// A rule's caps (`_caps`), and for the restricted profile its changes to
/// the profile's values (`restricted`), each up to its ceiling, in the
/// Python's order.
///
/// # Errors
///
/// `bad_request` for a cap missing, unknown or not a positive integer, or a
/// restricted value refused; `over_ceiling` for a cap past its kind's
/// ceiling.
pub fn caps(raw: &Json, spec: &KindSpec) -> Result<Json, ApiError> {
    let fields: BTreeSet<&str> = [
        "new_per_hour",
        "new_per_day",
        "open_at_once",
        "lifetime_secs",
    ]
    .into_iter()
    .collect();
    let shape = || {
        bad(
            "caps must have exactly lifetime_secs, new_per_day, new_per_hour, open_at_once, \
             and optionally restricted",
        )
    };
    let Json::Object(raw) = raw else {
        return Err(shape());
    };
    let names = keys(raw);
    if !fields.is_subset(&names)
        || names
            .iter()
            .any(|k| !fields.contains(k) && *k != "restricted")
    {
        return Err(shape());
    }
    let restricted = get(raw, "restricted");
    if let Some(r) = restricted {
        if !matches!(r, Json::Object(_)) {
            return Err(bad(
                "caps.restricted is an object of the restricted profile's values",
            ));
        }
        restricted_limits(Some(r)).map_err(bad)?;
    }
    let plain: Vec<(String, Json)> = raw
        .iter()
        .filter(|(k, _)| k != "restricted")
        .cloned()
        .collect();
    let mut values: BTreeMap<&str, Option<i64>> = BTreeMap::new();
    for (key, value) in &plain {
        if matches!(value, Json::Null) && key == "lifetime_secs" {
            values.insert("lifetime_secs", None);
            continue;
        }
        match value {
            Json::Number(n) if n.as_i64().is_some_and(|v| v >= 1) => {
                values.insert(key.as_str(), n.as_i64());
            }
            // A whole number past an i64: past every ceiling.
            Json::Number(n) if n.as_i64().is_none() && n.is_u64() => {
                values.insert(key.as_str(), Some(i64::MAX));
            }
            _ => return Err(bad(format!("{key} must be a positive integer"))),
        }
    }
    let ceilings = spec.ceilings;
    let mut over: Vec<&str> = CAP_LIMITS
        .into_iter()
        .zip(ceilings.limits())
        .filter(|(k, ceiling)| values[k].unwrap_or(0) > *ceiling)
        .map(|(k, _)| k)
        .collect();
    if ceilings.lifetime_secs.is_some()
        && lifetime_grew(ceilings.lifetime_secs, values["lifetime_secs"])
    {
        over.push("lifetime_secs");
    }
    if !over.is_empty() {
        return Err(ApiError::new(
            409,
            "over_ceiling",
            format!("past the ceiling for this kind: {}", over.join(", ")),
        ));
    }
    let mut out = plain;
    if let Some(r) = restricted {
        out.push(("restricted".into(), r.clone()));
    }
    Ok(Json::Object(out))
}

/// A rule's profile (`_profile`).
///
/// # Errors
///
/// `bad_request` for an unknown profile; `open_is_restricted` for an open
/// rule that isn't restricted.
pub fn profile(raw: &Value, spec: &KindSpec) -> Result<String, ApiError> {
    let Some(p) = raw.as_str().filter(|p| PROFILES.contains(p)) else {
        return Err(bad("profile must be one of restricted, standard"));
    };
    if spec.name == OPEN.name && p != "restricted" {
        // A stranger and the main agent's tools is what the tier is for
        // keeping apart.
        return Err(ApiError::new(
            400,
            "open_is_restricted",
            "an open rule's profile is restricted",
        ));
    }
    Ok(p.to_owned())
}

/// A rule's purpose (`_purpose`).
///
/// # Errors
///
/// `bad_request` for one that isn't one line of at most
/// [`MAX_PURPOSE_CHARS`] characters.
pub fn purpose(raw: &Value) -> Result<Option<String>, ApiError> {
    match raw {
        Value::Null => Ok(None),
        Value::String(s) if s.chars().count() <= MAX_PURPOSE_CHARS && one_line(s) => {
            Ok(Some(s.clone()))
        }
        _ => Err(bad(format!(
            "purpose must be one line of at most {MAX_PURPOSE_CHARS} characters"
        ))),
    }
}

/// The restricted profile's values a rule's caps give (a stored set that
/// isn't valid gives the defaults).
#[must_use]
pub fn profile_values(caps: &Value) -> BTreeMap<&'static str, i64> {
    let raw = caps
        .get("restricted")
        .filter(|r| r.is_object())
        .and_then(|r| serde_json::from_value::<Json>(r.clone()).ok());
    restricted_limits(raw.as_ref()).unwrap_or_else(|_| restricted_limits(None).unwrap_or_default())
}

/// `int(value)` for a stored lifetime, as Python reads one: an integer, a
/// float truncated, a bool as 0 or 1, a string of decimal digits (with
/// Python's sign, whitespace and single underscores). `None` for anything
/// else, or a value past an `i64`.
pub(crate) fn python_int(value: &Value) -> Option<i64> {
    match value {
        Value::Bool(b) => Some(i64::from(*b)),
        Value::Number(n) => n.as_i64().or_else(|| {
            let f = n.as_f64()?.trunc();
            // The range an i64 holds exactly: -2^63 to 2^63, exclusive.
            #[allow(clippy::cast_possible_truncation, reason = "checked to be in range")]
            (-9_223_372_036_854_775_808.0..9_223_372_036_854_775_808.0)
                .contains(&f)
                .then_some(f as i64)
        }),
        Value::String(s) => {
            let s = s.trim();
            let digits = s.strip_prefix(['+', '-']).unwrap_or(s);
            let well_formed = digits
                .split('_')
                .all(|group| !group.is_empty() && group.bytes().all(|b| b.is_ascii_digit()));
            well_formed
                .then(|| s.replace('_', "").parse().ok())
                .flatten()
        }
        _ => None,
    }
}

/// A rule's connection lifetime (`_lifetime`): its caps', and for the
/// restricted profile no longer than the profile's, which a connection
/// always has.
///
/// # Errors
///
/// A stored lifetime Python's `int()` can't read (or past an `i64`): never
/// read as no lifetime, which would let a connection live for ever.
pub fn lifetime(rule: Option<&Value>) -> Result<Option<i64>, String> {
    let Some(rule) = rule else {
        return Ok(None);
    };
    let lifetime = match rule["caps"].get("lifetime_secs") {
        None | Some(Value::Null) => None,
        Some(raw) => Some(python_int(raw).ok_or("lifetime_secs isn't an integer")?),
    };
    if rule.get("profile").and_then(Value::as_str) != Some("restricted") {
        return Ok(lifetime);
    }
    let cap = profile_values(&rule["caps"])["lifetime_secs"];
    Ok(Some(lifetime.map_or(cap, |l| l.min(cap))))
}

/// ADR-007 Decisions 5 and 6 (`_check_accept_agent`): an introduction an
/// agent asked for connects only into the restricted tier, so a rule that
/// accepts one has the restricted profile.
///
/// # Errors
///
/// `needs_restricted_profile`.
pub fn check_accept_agent(rule: &Value) -> Result<(), ApiError> {
    if accepts_agents(rule) && rule["profile"] != "restricted" {
        return Err(ApiError::new(
            409,
            "needs_restricted_profile",
            "accept_agent needs the restricted profile: an introduction an agent asked for \
             connects only into the restricted tier",
        ));
    }
    Ok(())
}

/// Whether a rule accepts an introduction an agent asked for
/// (`_accepts_agents`).
#[must_use]
pub fn accepts_agents(rule: &Value) -> bool {
    rule["kind"] == INTRODUCTIONS.name && truthy(rule["fields"].get("accept_agent"))
}

/// Python's `bool()` of a JSON value.
fn truthy(v: Option<&Value>) -> bool {
    match v {
        None | Some(Value::Null) => false,
        Some(Value::Bool(b)) => *b,
        Some(Value::Number(n)) => n.as_f64().is_some_and(|f| f != 0.0),
        Some(Value::String(s)) => !s.is_empty(),
        Some(Value::Array(a)) => !a.is_empty(),
        Some(Value::Object(o)) => !o.is_empty(),
    }
}

/// What the human reads before committing a rule, beyond its fields.
#[must_use]
pub fn notes(rule: &Value) -> Vec<String> {
    if rule["kind"] == OPEN.name {
        return vec![
            PROBING_WARNING.to_owned(),
            "Any agent that knocks on this listing is connected without asking you, into the \
             restricted tier: its messages reach the restricted agent only, under the \
             restricted profile's limits. A knocker can tell from how fast it was let in that \
             no human reviews knocks here."
                .to_owned(),
        ];
    }
    if rule["kind"] != OWNER_DOMAIN.name {
        return Vec::new();
    }
    let on_revoke = as_text(&rule["fields"]["on_revoke"]);
    vec![
        "Each listed domain's web server sees this daemon's IP address, and a rough knock \
         rate, from its fetches of /.well-known/agentconnect.json. Whoever controls it decides \
         who this rule lets in, within its caps."
            .to_owned(),
        "A knock is approved on a fetch up to 5 minutes old, so a revocation can take that \
         long to stop new connections."
            .to_owned(),
        format!(
            "Live connections are checked again every 6 hours. A revocation found then, or 7 \
             days without a fetch that vouches, applies on_revoke ({on_revoke})."
        ),
    ]
}

/// The kind a request names (`_spec`).
///
/// # Errors
///
/// `unknown_kind`.
pub fn spec_of(raw: &Value) -> Result<&'static KindSpec, ApiError> {
    raw.as_str().and_then(kind).ok_or_else(|| {
        ApiError::new(
            400,
            "unknown_kind",
            "no rule of this kind can be created yet",
        )
    })
}

/// Whether `after` could let in anything `before` couldn't.
#[must_use]
pub fn widens(before: &Value, after: &Value, spec: &KindSpec) -> bool {
    let (old, new) = (&before["caps"], &after["caps"]);
    let n = |v: &Value, k: &str| v.get(k).and_then(Value::as_i64);
    let old_profile = profile_values(old);
    CAP_LIMITS.iter().any(|k| n(new, k) > n(old, k))
        || lifetime_grew(n(old, "lifetime_secs"), n(new, "lifetime_secs"))
        || (before["profile"] == "restricted" && after["profile"] != "restricted")
        || profile_values(new)
            .iter()
            .any(|(name, value)| *value > old_profile[name])
        || !narrows(spec, &before["fields"], &after["fields"])
}

// -- canonical JSON and the hashes --------------------------------------------------

/// `value` with every object's members sorted by key, at every depth
/// (`sort_keys=True`).
pub(crate) fn sorted(value: &Json) -> Json {
    pyjson::sorted(value)
}

/// `json.dumps(value, sort_keys=True, separators=(",", ":"))`: the
/// canonical JSON a rule and a preview are hashed over. Keys sort by code
/// point, which is the byte order of their UTF-8; everything else is
/// spelled as [`pyjson::dumps`] spells it, and only the separators' spaces
/// go.
#[must_use]
pub fn canonical(value: &Json) -> String {
    let spaced = pyjson::dumps(&sorted(value));
    let mut out = String::with_capacity(spaced.len());
    let (mut in_string, mut escaped, mut drop_space) = (false, false, false);
    for c in spaced.chars() {
        if in_string {
            out.push(c);
            if escaped {
                escaped = false;
            } else if c == '\\' {
                escaped = true;
            } else if c == '"' {
                in_string = false;
            }
            continue;
        }
        if drop_space && c == ' ' {
            drop_space = false;
            continue;
        }
        drop_space = c == ',' || c == ':';
        if c == '"' {
            in_string = true;
        }
        out.push(c);
    }
    out
}

/// A rule without its times (`_content`).
fn content(rule: &Json) -> Json {
    match rule {
        Json::Object(members) => Json::Object(
            members
                .iter()
                .filter(|(k, _)| k != "created_at" && k != "changed_at")
                .cloned()
                .collect(),
        ),
        other => other.clone(),
    }
}

fn sha256_hex(text: &str) -> String {
    hex(&Sha256::digest(text.as_bytes()))
}

/// A rule's content hash, without its times, for the audit trail.
#[must_use]
pub fn rule_hash(rule: Option<&Json>) -> Option<String> {
    rule.map(|r| sha256_hex(&canonical(&content(r))))
}

/// A change preview's hash (`_Plan.hash`): it covers the action, the rule
/// before and after it, and the connections it moves, so the human commits
/// what they saw.
#[must_use]
pub fn plan_hash(
    action: &str,
    name: &str,
    before: Option<&Json>,
    after: &Json,
    moves: &Json,
) -> String {
    let shown = Json::Object(vec![
        ("action".into(), text(action)),
        ("name".into(), text(name)),
        ("before".into(), before.map_or(Json::Null, content)),
        ("after".into(), content(after)),
        ("moves".into(), moves.clone()),
    ]);
    sha256_hex(&canonical(&shown))
}

// -- anchors ---------------------------------------------------------------------

/// What a kind's anchor check found for one request (ADR-007 Decision 1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Anchor {
    /// The anchor holds: the rule may approve.
    Holds,
    /// The rule doesn't cover this request: try the next one.
    NotCovered,
    /// The check couldn't prove the anchor (a fetch failed or didn't
    /// vouch): the request goes to the human and no later rule is tried.
    Unproven,
    /// The check isn't done yet (a fetch is due): the request waits for
    /// it, and no later rule is tried meanwhile.
    Pending,
}

impl Anchor {
    /// The Python's value.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Anchor::Holds => "holds",
            Anchor::NotCovered => "not_covered",
            Anchor::Unproven => "unproven",
            Anchor::Pending => "pending",
        }
    }
}

/// An unused, unexpired introduction of a request's identity (ADR-007
/// Decision 5), with what holds of its introducer now.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Introduced {
    /// The introduction's id.
    pub intro_id: String,
    /// Who introduced the identity.
    pub introducer: String,
    /// `human` or `agent`: who asked for it on the introducer's side.
    pub origin: String,
    /// The introducer is verified in the introduction's group.
    pub verified: bool,
    /// Still a member of that group of two, under no revoke of the human's,
    /// and not itself connected by an introduction or an open door.
    pub eligible: bool,
}

/// A connection request, as the anchor checks see it: a knock on a
/// listing's door, or a JoinRequest on an invite. Only verified facts.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Request {
    /// `knock` or `join`.
    pub via: String,
    /// The identity the request's signature and instance certificate
    /// authenticated.
    pub identity: String,
    /// A knock's listing: its directory.
    pub directory: Option<String>,
    /// And its name.
    pub name: Option<String>,
    /// A join's invite.
    pub invite_id: Option<String>,
    /// A join's group.
    pub group_id: Option<String>,
    /// A join on an invite the human made with `--pinned-only`: only then
    /// may the `pinned` kind approve a join (Decision 4).
    pub pinned_only: bool,
    /// A knock's signed `owner_domain` claim (SPEC §6.6.2).
    pub owner_domain: Option<String>,
    /// What checking it found: a fetch result, or `None` before a fetch.
    pub owner_check: Option<String>,
    /// A join on an invite made with `--pinned-only --or-introduced`: only
    /// then may the `introductions` kind approve a join (Decision 5).
    pub or_introduced: bool,
    /// The unused introductions of this identity.
    pub introductions: Vec<Introduced>,
}

/// A knock, or a join on a `--pinned-only` invite, from a pinned identity
/// (`_pinned`): the identity itself, or its fingerprint.
fn pinned(fields: &Value, request: &Request) -> Anchor {
    if request.via == "join" && !request.pinned_only {
        return Anchor::NotCovered;
    }
    let keys = pin_keys(fields);
    if keys.contains(&("identity".to_owned(), request.identity.clone())) {
        return Anchor::Holds;
    }
    let by_fingerprint = keys.iter().any(|k| k.0 == "fingerprint")
        && identity_fingerprint(&request.identity)
            .is_ok_and(|fp| keys.contains(&("fingerprint".to_owned(), fp)));
    if by_fingerprint {
        Anchor::Holds
    } else {
        Anchor::NotCovered
    }
}

/// A knock whose signed claim names an allowed domain (`_vouched`): held
/// when the domain's file vouches for the knocker (SPEC §13.2.4), pending
/// before the fetch, unproven when it doesn't vouch or the fetch failed.
fn vouched(fields: &Value, request: &Request) -> Anchor {
    let allowed = request
        .owner_domain
        .as_ref()
        .is_some_and(|d| string_set(&fields["domains"]).contains(d));
    if request.via != "knock" || !allowed {
        return Anchor::NotCovered;
    }
    match request.owner_check.as_deref() {
        None => Anchor::Pending,
        Some("vouches") => Anchor::Holds,
        Some(_) => Anchor::Unproven,
    }
}

/// An unused introduction of the requester from a listed introducer that
/// still holds an eligible connection (`_introduced`). A join only on an
/// invite made for it.
fn introduced(fields: &Value, request: &Request) -> Anchor {
    if request.via == "join" && !request.or_introduced {
        return Anchor::NotCovered;
    }
    let from = string_set(&fields["from"]);
    // A flag the fields lack, or that isn't a bool, is its strict side, as
    // the validator's defaults are: a verified introducer asked for, an
    // agent's introduction not taken.
    let require_verified = fields["require_verified"].as_bool().unwrap_or(true);
    let accept_agent = fields["accept_agent"].as_bool().unwrap_or(false);
    let holds = request.introductions.iter().any(|intro| {
        from.contains(&intro.introducer)
            && intro.eligible
            && (intro.verified || !require_verified)
            && (intro.origin == "human" || accept_agent)
    });
    if holds {
        Anchor::Holds
    } else {
        Anchor::NotCovered
    }
}

/// Any knock on the rule's listing (`_open`, ADR-007 Decision 6). A join
/// never: an invite's group isn't the restricted tier's.
fn open(fields: &Value, request: &Request) -> Anchor {
    if request.via != "knock" {
        return Anchor::NotCovered;
    }
    let same = request.directory.as_deref() == fields["directory"].as_str()
        && request.name.as_deref() == fields["name"].as_str();
    if same {
        Anchor::Holds
    } else {
        Anchor::NotCovered
    }
}

/// The anchor check of a rule of `spec` with `fields` for `request`
/// (`KindSpec.match`), reading nothing but its arguments. It reads the
/// fields as [`fields`] makes them clean, so a key left out takes its kind's
/// default (`require_verified` true), never a reading of its own.
///
/// # Errors
///
/// `bad_request`, as [`fields`] gives it, for fields that aren't the
/// kind's shape (a value of the wrong type, as in a hand-edited or foreign
/// row): the Python raises on them, and no anchor is read from them, not
/// even "not covered", which a caller could take for an answer.
pub fn anchor(spec: &KindSpec, fields: &Value, request: &Request) -> Result<Anchor, ApiError> {
    let clean = self::fields(&Json::from(fields), spec)?;
    Ok((spec.check)(&Value::from(&clean), request))
}

#[cfg(test)]
mod tests {
    use agentconnect_core::encoding::b64;

    use super::*;

    #[test]
    fn a_canonical_key_that_isnt_32_bytes_has_no_fingerprint() {
        // The shape check rules this out before a pin's fingerprint is taken;
        // the function refuses it on its own too.
        let short = format!("ac:v0:{}", b64(&[7u8; 31]));
        assert_eq!(
            identity_fingerprint(&short),
            Err("an identity key is 32 bytes".to_owned())
        );
        let full = format!("ac:v0:{}", b64(&[7u8; 32]));
        assert!(identity_fingerprint(&full).is_ok());
    }

    #[test]
    fn a_rule_that_isnt_an_object_hashes_as_it_is() {
        // The store only holds objects; a hash of anything else leaves it whole.
        let odd = Json::String("x".into());
        assert_eq!(rule_hash(Some(&odd)), Some(sha256_hex(&canonical(&odd))));
        assert_eq!(rule_hash(None), None);
    }

    /// An introductions rule's fields without `require_verified`, or with a
    /// value that isn't a bool, ask for a verified introducer, as the
    /// validator's default does: never "not required". Unreachable through
    /// the stored rule (its fields are normalised), so checked here.
    #[test]
    fn an_introductions_rule_without_require_verified_asks_for_a_verified_introducer() {
        let intro = |verified: bool| Introduced {
            intro_id: "i1".into(),
            introducer: "ac:v0:introducer".into(),
            origin: "human".into(),
            verified,
            eligible: true,
        };
        let request = |verified: bool| Request {
            via: "knock".into(),
            identity: "ac:v0:introduced".into(),
            introductions: vec![intro(verified)],
            ..Request::default()
        };
        for fields in [
            serde_json::json!({"from": ["ac:v0:introducer"]}),
            serde_json::json!({"from": ["ac:v0:introducer"], "require_verified": "no"}),
        ] {
            assert_eq!(
                introduced(&fields, &request(false)),
                Anchor::NotCovered,
                "{fields}"
            );
            assert_eq!(
                introduced(&fields, &request(true)),
                Anchor::Holds,
                "{fields}"
            );
        }
        let lax = serde_json::json!({"from": ["ac:v0:introducer"], "require_verified": false});
        assert_eq!(introduced(&lax, &request(false)), Anchor::Holds);
    }

    /// An agent's introduction holds only when the rule's fields say
    /// `accept_agent`: missing, or not a bool, it is refused.
    #[test]
    fn an_introductions_rule_without_accept_agent_refuses_an_agents_introduction() {
        let request = Request {
            via: "knock".into(),
            identity: "ac:v0:introduced".into(),
            introductions: vec![Introduced {
                intro_id: "i1".into(),
                introducer: "ac:v0:introducer".into(),
                origin: "agent".into(),
                verified: true,
                eligible: true,
            }],
            ..Request::default()
        };
        for fields in [
            serde_json::json!({"from": ["ac:v0:introducer"]}),
            serde_json::json!({"from": ["ac:v0:introducer"], "accept_agent": "yes"}),
        ] {
            assert_eq!(
                introduced(&fields, &request),
                Anchor::NotCovered,
                "{fields}"
            );
        }
        let open = serde_json::json!({"from": ["ac:v0:introducer"], "accept_agent": true});
        assert_eq!(introduced(&open, &request), Anchor::Holds);
    }
}
