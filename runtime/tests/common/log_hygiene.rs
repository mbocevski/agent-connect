//! The log seam's security check (AGENTS.md: never log message bodies,
//! keys, nonces or secrets): a vector suite captures every record the
//! ported paths log while it replays its cases, then checks each against
//! the cases' inputs.
//!
//! - No value holds a case's content (a ciphertext, plaintext, body, key,
//!   nonce, secret, token or invite secret), whole or in part.
//! - No value is a case's identifier (a group, message, sender, mailbox or
//!   event id): those are logged as `hid` tags only.
//! - No value is structured (a JSON object or array): a dumped envelope,
//!   frame or event is caught even when its values are too short to match.
//! - The identifier fields (`group`, `msg`, `entry`, `event_id`) are tags.
//! - A content field (`log::REDACTED_FIELDS`) is never logged unredacted.
//! - A `panic` record carries its thread and location only.
//!
//! Each suite also names the events it must have logged, so the check
//! can't pass on nothing.
//!
//! It catches verbatim leaks only: a value hex-encoded, re-cased, re-encoded
//! or cut shorter than [`MIN_PART`] passes it. The guarantee rests on the
//! field discipline the log calls keep (tags, error types, reason codes and
//! names, never a value as received); this check is the net under it.

use std::collections::BTreeSet;
use std::sync::{Mutex, OnceLock};

use agentconnect_runtime::log::{self, Collector, Record};
use serde_json::Value;
use tracing::Level;

/// Keys whose values are content: never logged, whole or in part.
const CONTENT: [&str; 15] = [
    "ct",
    "plaintext",
    "body",
    "text",
    "inner",
    "payload",
    "key",
    "secret",
    "nonce",
    "token",
    "sig",
    "url",
    "context",
    "invite_secret",
    "db_key",
];

/// The fields a `panic` record may carry: where it happened, nothing it
/// said.
const PANIC_FIELDS: [&str; 3] = ["thread", "file", "line"];

/// Keys whose values are identifiers: logged only as tags.
const IDS: [&str; 9] = [
    "msg_id",
    "group_id",
    "sender",
    "identity",
    "mailbox_id",
    "event_id",
    "instance_id_hex",
    "invite_id",
    "key",
];

/// The fields that carry an identifier's tag.
const TAGGED: [&str; 4] = ["group", "msg", "entry", "event_id"];

/// Content shorter than this is checked for equality only: a short value
/// (`"x"`) would match inside any text.
const MIN_PART: usize = 8;

fn records() -> &'static Mutex<Vec<Record>> {
    static RECORDS: OnceLock<Mutex<Vec<Record>>> = OnceLock::new();
    RECORDS.get_or_init(|| {
        let collector = Collector::new(Level::TRACE, |r| {
            records().lock().unwrap().push(r);
        });
        tracing::subscriber::set_global_default(collector).expect("one collector per suite");
        Mutex::new(Vec::new())
    })
}

/// Start capturing (once per suite): every record from here on is kept.
pub fn capture() {
    let _ = records();
}

#[derive(Default)]
struct Secrets {
    content: BTreeSet<String>,
    ids: BTreeSet<String>,
}

fn gather(value: &Value, under: Option<&str>, out: &mut Secrets) {
    match value {
        Value::String(s) if !s.is_empty() => {
            if let Some(key) = under {
                if CONTENT.contains(&key) {
                    out.content.insert(s.clone());
                }
                if IDS.contains(&key) {
                    out.ids.insert(s.clone());
                }
            }
        }
        Value::Array(items) => items.iter().for_each(|v| gather(v, under, out)),
        Value::Object(map) => {
            for (k, v) in map {
                // Below a content key, everything is content.
                let key = match under {
                    Some(u) if CONTENT.contains(&u) => u,
                    _ => k.as_str(),
                };
                gather(v, Some(key), out);
            }
        }
        _ => {}
    }
}

fn tag(text: &str) -> bool {
    text == "-" || (text.len() == 8 && text.bytes().all(|b| b.is_ascii_hexdigit()))
}

/// The problems of `records` against the inputs in `cases`.
pub fn problems(records: &[Record], cases: &Value) -> Vec<String> {
    let mut secrets = Secrets::default();
    gather(cases, None, &mut secrets);
    let mut found = Vec::new();
    for r in records {
        // A panic is reported by its thread and location only, never its
        // message or payload (`log::install_panic_hook`).
        if r.event == "panic" {
            for (name, _) in &r.fields {
                if !PANIC_FIELDS.contains(&name.as_str()) {
                    found.push(format!("panic: {name} is more than its location"));
                }
            }
        }
        for (name, value) in &r.fields {
            let text = match value {
                Value::String(s) => s.clone(),
                other => other.to_string(),
            };
            if log::redacted(name) && text != log::REDACTED {
                found.push(format!("{}: {name} logged unredacted", r.event));
            }
            if TAGGED.contains(&name.as_str()) && !tag(&text) {
                found.push(format!("{}: {name} is no tag: {text}", r.event));
            }
            for secret in &secrets.content {
                let leaked = if secret.len() >= MIN_PART {
                    text.contains(secret.as_str())
                } else {
                    text == *secret
                };
                if leaked {
                    found.push(format!("{}: {name} holds content", r.event));
                }
            }
            let trimmed = text.trim_start();
            if text != log::REDACTED && (trimmed.starts_with('{') || trimmed.starts_with('[')) {
                found.push(format!("{}: {name} is structured", r.event));
            }
            let id = secrets
                .ids
                .iter()
                .any(|id| text == *id || (id.len() >= MIN_PART && text.contains(id.as_str())));
            if id && !tag(&text) {
                found.push(format!("{}: {name} holds an identifier: {text}", r.event));
            }
        }
    }
    found
}

/// Check what was captured so far against `cases`, and that `expected`
/// events were among it.
pub fn check(cases: &Value, expected: &[&str]) {
    let records = records().lock().unwrap().clone();
    let logged: BTreeSet<&str> = records.iter().map(|r| r.event.as_str()).collect();
    for event in expected {
        assert!(
            logged.contains(event),
            "{event} never logged; logged: {logged:?}"
        );
    }
    let found = problems(&records, cases);
    assert!(found.is_empty(), "{found:#?}");
}
