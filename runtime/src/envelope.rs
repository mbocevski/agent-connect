//! A delivered envelope's shape (SPEC §7.1), checked before anything
//! reaches the core: the relay controls every field here, and a wrong type
//! must not surface after a commit merged (`Engine._envelope_problem`).
//!
//! This is where a `ct` that isn't canonical unpadded base64url is refused,
//! for every kind: the one point of refusal, so a respelled ciphertext is
//! the relay's malformed envelope, never a message that fails with its
//! sender taking the blame.

use agentconnect_core::encoding::b64_decode;
use agentconnect_core::identity::is_mailbox_id;
use serde_json::Value;

/// The envelope kinds (SPEC §7.1).
pub const KINDS: [&str; 6] = [
    "commit",
    "proposal",
    "application",
    "welcome_wrapped",
    "join_request",
    "knock",
];

/// The longest id an envelope names, in characters.
pub const MAX_ID_LEN: usize = 64;

/// A 16-byte id in base64url without padding: a `msg_id`, a `group_id`, a
/// `door_id`.
pub const ID16_CHARS: usize = 22;

/// The fields of a group's envelope, never on a knock.
pub const GROUP_FIELDS: [&str; 4] = ["group_id", "epoch", "to", "routing"];

/// A mailbox id (SPEC §2), as the relay checks one.
fn mailbox(v: Option<&Value>) -> bool {
    matches!(v, Some(Value::String(s)) if is_mailbox_id(s))
}

/// The id a test calls `name`: its bytes, padded to 16, in base64url. Names
/// that start alike give ids that do.
///
/// # Panics
///
/// If `name` is longer than 16 bytes.
#[cfg(any(test, feature = "testing"))]
#[must_use]
pub fn named_id(name: &str) -> String {
    let mut id = [0; 16];
    id[..name.len()].copy_from_slice(name.as_bytes());
    agentconnect_core::encoding::b64(&id)
}

/// A list of mailbox ids: `to`, `routing.add` and `routing.remove`
/// (SPEC 7.1), as the relay checks them.
fn mailbox_list(v: &Value) -> bool {
    matches!(v, Value::Array(items) if items.iter().all(|i| mailbox(Some(i))))
}

/// Canonical base64url of 16 bytes.
fn id16(v: Option<&Value>) -> bool {
    matches!(v, Some(Value::String(s))
        if s.chars().count() == ID16_CHARS
            && b64_decode(s, "id").is_ok_and(|b| b.len() == 16))
}

fn non_negative_int(v: Option<&Value>) -> bool {
    matches!(v, Some(Value::Number(n)) if n.is_u64())
}

/// Why a delivered envelope is malformed, or `None`: `version`, `kind`,
/// `ids`, `ct`, `door_id`, `knock_fields`, `group_id`, `epoch`, `to` or
/// `routing`, the first that applies, as the Python runtime answers.
#[must_use]
pub fn problem(env: &Value) -> Option<&'static str> {
    let Value::Object(env) = env else {
        return Some("version");
    };
    if !matches!(env.get("v"), Some(Value::Number(n)) if n.as_u64() == Some(0)) {
        return Some("version");
    }
    let kind = match env.get("kind") {
        Some(Value::String(k)) if KINDS.contains(&k.as_str()) => k.as_str(),
        _ => return Some("kind"),
    };
    // SPEC 7.1: `msg_id` is 16 bytes in base64url and `sender` a mailbox id
    // (§2), as the relay checks them when it takes the envelope: any other,
    // with a control or format character or a confusable letter in it, is
    // never stored or shown.
    if !id16(env.get("msg_id")) || !mailbox(env.get("sender")) {
        return Some("ids");
    }
    match env.get("ct") {
        Some(Value::String(ct)) if b64_decode(ct, "ct").is_ok() => {}
        _ => return Some("ct"),
    }
    if kind == "knock" {
        if !id16(env.get("door_id")) {
            return Some("door_id");
        }
        return GROUP_FIELDS
            .iter()
            .any(|f| env.contains_key(*f))
            .then_some("knock_fields");
    }
    if env.contains_key("door_id") {
        return Some("door_id");
    }
    // A join_request names no group; one that is given is an id all the same.
    let no_group = matches!(env.get("group_id"), None | Some(Value::Null));
    if !(id16(env.get("group_id")) || kind == "join_request" && no_group) {
        return Some("group_id");
    }
    if matches!(kind, "commit" | "proposal" | "application") && !non_negative_int(env.get("epoch"))
    {
        return Some("epoch");
    }
    if let Some(to) = env.get("to")
        && !mailbox_list(to)
    {
        return Some("to");
    }
    if kind == "commit"
        && let Some(routing) = env.get("routing")
    {
        let ok = match routing {
            Value::Object(r) => ["add", "remove"]
                .iter()
                .all(|k| r.get(*k).is_none_or(mailbox_list)),
            _ => false,
        };
        if !ok {
            return Some("routing");
        }
    }
    None
}

/// The envelope kinds that aren't a member's group message, and the key
/// space their inbox rows and journal keys take (`KEY_SPACES`, SPEC §7.1).
/// Nothing ties their envelope's sender to the MLS sender before they are
/// recorded, so their keys are kept apart from members' messages: a mailbox
/// id is base64url, so a key with a colon is never one a member's message
/// needs.
pub const KEY_SPACES: [(&str, &str); 3] = [
    ("welcome_wrapped", "welcome"),
    ("join_request", "join"),
    ("knock", "knock"),
];

/// Python's `str()` of a checked envelope's text field (the envelope check
/// makes `sender` and `msg_id` strings before any key is made).
fn text(env: &Value, key: &str) -> String {
    env.get(key)
        .and_then(Value::as_str)
        .map_or_else(|| "None".to_owned(), str::to_owned)
}

fn key_space(env: &Value) -> Option<&'static str> {
    let kind = env.get("kind").and_then(Value::as_str)?;
    KEY_SPACES
        .iter()
        .find(|(k, _)| *k == kind)
        .map(|(_, space)| *space)
}

/// The sender `env`'s inbox row and journal key are recorded under: its
/// envelope's sender, in its kind's key space (`inbox_sender`).
#[must_use]
pub fn inbox_sender(env: &Value) -> String {
    let sender = text(env, "sender");
    match key_space(env) {
        Some(space) => format!("{space}:{sender}"),
        None => sender,
    }
}

/// The sender a message that failed before the core checked its sender is
/// recorded under: a member's group message in the `unchecked:` key space,
/// so even a failure a relay could cause there can't take the key the real
/// message needs; other kinds are in their own key space already
/// (`unchecked_sender`).
#[must_use]
pub fn unchecked_sender(env: &Value) -> String {
    let sender = inbox_sender(env);
    if key_space(env).is_some() {
        sender
    } else {
        format!("unchecked:{sender}")
    }
}

/// The core journal key of a relay message (`journal_key`, ADR-004);
/// `sender` as [`inbox_sender`] gives it.
#[must_use]
pub fn journal_key(sender: &str, msg_id: &str) -> String {
    format!("{sender}/{msg_id}")
}

/// The `msg_id` a key is made from (`str(env.get("msg_id"))`).
#[must_use]
pub fn msg_id(env: &Value) -> String {
    text(env, "msg_id")
}
