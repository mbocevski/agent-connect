//! Logging that can't leak message content (`agentconnect.log`).
//!
//! The runtime logs each step with [`tracing`]: the message is the event's
//! name (`"message_dropped"`), and the fields are what the Python runtime
//! logs with it. Identifiers (group ids, mailbox ids, identities, message ids,
//! journal keys) are logged only as [`hid`] tags, errors only by their kind,
//! and never a message body, a key, a nonce or an invite secret (AGENTS.md).
//!
//! The host decides where the records go: it installs a [`Collector`], which
//! hands each record to a callback as a [`Record`] whose content fields
//! ([`REDACTED_FIELDS`]) are already replaced with `"[redacted]"`, as the
//! Python's processor chain replaces them. A native host writes
//! [`Record::line`] to its log; the browser and the apps pass the record to
//! their own logger. With no collector installed, nothing is logged.
//!
//! A test (`scripts/tests/test_tracing_fields.py`) reads the runtime's
//! sources and fails a tracing field that is not on its list of names, an
//! identifier that is not a [`hid`] tag, or a value built from something that
//! may hold content; `REDACTED_FIELDS` stays as the last line of defence. A
//! type that holds content prints it in no `{:?}`: `redact.rs`.
//!
//! Keep each log call on one line, its tags computed into locals first.
//! With `tracing`'s `log` feature on (a dependency turns it on), every log
//! macro expands a second time for the `log` crate, and that copy never
//! runs: a field on a line of its own then counts as an uncovered line, and
//! enough of them put the runtime under its coverage ratchet.

use serde_json::{Number, Value};
use sha2::{Digest, Sha256};
use tracing::field::{Field, Visit};
use tracing::span::{Attributes, Id, Record as Values};
use tracing::{Event, Level, Metadata, Subscriber};

use crate::pyjson::{self, Json};

/// The fields whose name suggests content: their values are never logged
/// (`log.REDACTED_FIELDS`).
pub const REDACTED_FIELDS: [&str; 21] = [
    "body",
    "card",
    "content",
    "ct",
    "db_key",
    "delivery",
    "env",
    "frame",
    "inner",
    "invite_secret",
    "key",
    "nonce",
    "payload",
    "plaintext",
    "raw",
    "request",
    "secret",
    "sig",
    "text",
    "token",
    "url",
];

/// What a redacted field's value becomes.
pub const REDACTED: &str = "[redacted]";

/// A short, stable tag for an identifier: the first 8 hex digits of its
/// SHA-256, or `-` for none (`log.hid`).
#[must_use]
pub fn hid(value: Option<&[u8]>) -> String {
    let Some(raw) = value else {
        return "-".into();
    };
    let digest = Sha256::digest(raw);
    agentconnect_core::encoding::hex(&digest[..4])
}

/// [`hid`] of a text identifier.
#[must_use]
pub fn hid_str(value: Option<&str>) -> String {
    hid(value.map(str::as_bytes))
}

/// The level's name as the Python runtime's lines give it.
#[must_use]
pub fn level_name(level: Level) -> &'static str {
    match level {
        Level::ERROR => "error",
        Level::WARN => "warning",
        Level::INFO => "info",
        Level::DEBUG => "debug",
        Level::TRACE => "trace",
    }
}

/// One logged event, its content fields redacted.
#[derive(Clone, Debug, PartialEq)]
pub struct Record {
    /// Its level.
    pub level: Level,
    /// Where it was logged (the module).
    pub logger: String,
    /// Its name.
    pub event: String,
    /// The rest of its fields, in the order they were logged.
    pub fields: Vec<(String, Value)>,
}

impl Record {
    /// The record as one JSON line, keys sorted, stamped `timestamp` (the
    /// Python's `_render`): `event`, `level`, `logger`, `timestamp` and the
    /// fields.
    #[must_use]
    pub fn line(&self, timestamp: &str) -> String {
        let mut members = vec![
            ("event".to_owned(), Json::String(self.event.clone())),
            (
                "level".to_owned(),
                Json::String(level_name(self.level).into()),
            ),
            ("logger".to_owned(), Json::String(self.logger.clone())),
            ("timestamp".to_owned(), Json::String(timestamp.into())),
        ];
        for (name, value) in &self.fields {
            members.retain(|(k, _)| k != name);
            members.push((name.clone(), json_of(value)));
        }
        pyjson::dumps_sorted(&Json::Object(members))
    }
}

fn json_of(value: &Value) -> Json {
    match value {
        Value::Null => Json::Null,
        Value::Bool(b) => Json::Bool(*b),
        Value::Number(n) => Json::Number(n.clone()),
        Value::String(s) => Json::String(s.clone()),
        Value::Array(items) => Json::Array(items.iter().map(json_of).collect()),
        Value::Object(map) => {
            Json::Object(map.iter().map(|(k, v)| (k.clone(), json_of(v))).collect())
        }
    }
}

/// Whether a field's value is never logged.
#[must_use]
pub fn redacted(name: &str) -> bool {
    REDACTED_FIELDS.contains(&name)
}

/// Gathers an event's fields, redacting the content ones.
#[derive(Default)]
struct Fields {
    event: Option<String>,
    fields: Vec<(String, Value)>,
}

impl Fields {
    fn put(&mut self, field: &Field, value: Value) {
        let name = field.name();
        if name == "message" {
            // Always text: a message comes through `record_debug`.
            if let Value::String(text) = value {
                self.event = Some(text);
            }
            return;
        }
        let value = if redacted(name) {
            Value::String(REDACTED.into())
        } else {
            value
        };
        self.fields.push((name.to_owned(), value));
    }
}

impl Visit for Fields {
    fn record_debug(&mut self, field: &Field, value: &dyn std::fmt::Debug) {
        self.put(field, Value::String(format!("{value:?}")));
    }

    fn record_str(&mut self, field: &Field, value: &str) {
        self.put(field, Value::String(value.to_owned()));
    }

    fn record_i64(&mut self, field: &Field, value: i64) {
        self.put(field, Value::Number(value.into()));
    }

    fn record_u64(&mut self, field: &Field, value: u64) {
        self.put(field, Value::Number(value.into()));
    }

    fn record_f64(&mut self, field: &Field, value: f64) {
        self.put(
            field,
            Number::from_f64(value).map_or(Value::Null, Value::Number),
        );
    }

    fn record_bool(&mut self, field: &Field, value: bool) {
        self.put(field, Value::Bool(value));
    }
}

/// The panic hook every host installs first (core-py at import, the
/// native daemon when it exists): a panic is reported by the fact, its
/// thread and its location, never its message or payload, which can carry
/// data ([`agentconnect_core::panic`]). Through the log seam when a global
/// subscriber is set, so a host that forwards the node's records carries it
/// as one `panic` record; else as one JSON line on stderr, so a panic is
/// never unseen. Unwinding is unchanged.
pub fn install_panic_hook() {
    agentconnect_core::panic::install_hook(report_panic);
}

fn report_panic(thread: &str, file: &str, line: u32) {
    if tracing::dispatcher::has_been_set() {
        tracing::error!(thread, file, line, "panic");
    } else {
        agentconnect_core::panic::report_to_stderr(thread, file, line);
    }
}

/// A [`Subscriber`] that hands each event at or above `level` to `sink` as
/// a [`Record`]. Spans are accepted and ignored: the runtime logs events.
pub struct Collector<F> {
    level: Level,
    sink: F,
}

impl<F: Fn(Record) + Send + Sync + 'static> Collector<F> {
    /// A collector of the events at `level` or above.
    pub fn new(level: Level, sink: F) -> Self {
        Self { level, sink }
    }
}

impl<F: Fn(Record) + Send + Sync + 'static> Subscriber for Collector<F> {
    fn enabled(&self, metadata: &Metadata<'_>) -> bool {
        *metadata.level() <= self.level
    }

    fn new_span(&self, _span: &Attributes<'_>) -> Id {
        Id::from_u64(1)
    }

    fn record(&self, _span: &Id, _values: &Values<'_>) {}

    fn record_follows_from(&self, _span: &Id, _follows: &Id) {}

    fn event(&self, event: &Event<'_>) {
        let mut fields = Fields::default();
        event.record(&mut fields);
        let metadata = event.metadata();
        (self.sink)(Record {
            level: *metadata.level(),
            logger: metadata.target().to_owned(),
            event: fields.event.unwrap_or_default(),
            fields: fields.fields,
        });
    }

    fn enter(&self, _span: &Id) {}

    fn exit(&self, _span: &Id) {}
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use super::*;

    fn captured(level: Level, log: impl FnOnce()) -> Vec<Record> {
        let records = Arc::new(Mutex::new(Vec::new()));
        let sink = records.clone();
        let collector = Collector::new(level, move |r| sink.lock().unwrap().push(r));
        tracing::subscriber::with_default(collector, log);
        // Taken, not unwrapped: another test's dispatch may still hold the
        // collector for a moment after `with_default` returns.
        std::mem::take(&mut *records.lock().unwrap())
    }

    /// A panic inside a node worker (a task on the node's runtime, on a
    /// thread of its own) whose message holds a marker is reported by the
    /// installed hook with its thread and location, never the marker:
    /// through the log seam when a global subscriber is set (`seam`), as one
    /// JSON line on stderr when none is (`stderr`). Run in child
    /// processes: the hook and the subscriber are the process's own.
    #[cfg(unix)]
    #[test]
    fn a_worker_panic_is_reported_without_its_message() {
        const CHILD: &str = "AC_TEST_PANIC_HOOK_MODE";
        const MARKER: &str = "marker-7f3a9c";
        if let Some(mode) = std::env::var_os(CHILD) {
            install_panic_hook();
            if mode == "seam" {
                tracing::subscriber::set_global_default(Collector::new(Level::INFO, |r| {
                    println!("RECORD {}", r.line(""));
                }))
                .unwrap();
            }
            let worker = std::thread::Builder::new()
                .name("node-worker".into())
                .spawn(|| {
                    let rt = tokio::runtime::Builder::new_current_thread()
                        .build()
                        .unwrap();
                    rt.block_on(async {
                        tokio::spawn(async { panic!("a worker failed on {MARKER}") })
                            .await
                            .is_err()
                    })
                })
                .unwrap();
            println!("unwound={}", worker.join().unwrap());
            std::process::exit(0);
        }
        for mode in ["seam", "stderr"] {
            let out = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "log::tests::a_worker_panic_is_reported_without_its_message",
                    "--nocapture",
                    "--test-threads=1",
                ])
                .env(CHILD, mode)
                .output()
                .unwrap();
            let (stdout, stderr) = (
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr),
            );
            assert!(out.status.success(), "{mode}: {stdout} {stderr}");
            assert!(
                stdout.contains("unwound=true"),
                "{mode}: unwinding is unchanged"
            );
            assert!(
                !stdout.contains(MARKER) && !stderr.contains(MARKER),
                "{mode}: {stdout} {stderr}"
            );
            let reported = if mode == "seam" { &stdout } else { &stderr };
            let line = reported
                .lines()
                .find(|l| l.contains("panic") && l.contains("node-worker"))
                .unwrap_or_else(|| panic!("{mode}: no panic record in {reported}"));
            assert!(line.contains("log.rs"), "{mode}: its location: {line}");
        }
    }

    #[test]
    fn an_event_becomes_a_record_with_its_content_redacted() {
        let records = captured(Level::INFO, || {
            tracing::warn!(group = %hid_str(Some("g")), attempt = 2_u64, body = "hello", ok = true, "inbound_transient");
            tracing::debug!("below_the_level");
        });
        assert_eq!(records.len(), 1);
        let r = &records[0];
        assert_eq!(r.event, "inbound_transient");
        assert_eq!(r.level, Level::WARN);
        assert_eq!(r.logger, module_path!());
        assert_eq!(
            r.fields,
            vec![
                ("group".into(), Value::String(hid_str(Some("g")))),
                ("attempt".into(), Value::Number(2.into())),
                ("body".into(), Value::String(REDACTED.into())),
                ("ok".into(), Value::Bool(true)),
            ]
        );
        assert!(!r.line("t").contains("hello"));
    }

    #[test]
    fn secret_and_content_fields_are_redacted() {
        let records = captured(Level::INFO, || {
            tracing::info!(nonce = "n", invite_secret = "s", "x");
            tracing::info!(db_key = "k", content = "c", "y");
        });
        let values: Vec<_> = records
            .iter()
            .flat_map(|r| r.fields.iter().map(|(_, v)| v.clone()))
            .collect();
        assert_eq!(values, vec![Value::String(REDACTED.into()); 4]);
    }

    #[test]
    fn spans_are_ignored() {
        let records = captured(Level::TRACE, || {
            let span = tracing::info_span!("step", secret = tracing::field::Empty);
            span.record("secret", "s");
            span.follows_from(tracing::info_span!("before").id());
            let _entered = span.enter();
            tracing::info!(f = 1.5_f64, n = -1_i64, "inside");
        });
        assert_eq!(records.len(), 1);
        assert_eq!(
            records[0].fields,
            vec![
                ("f".into(), serde_json::json!(1.5)),
                ("n".into(), serde_json::json!(-1)),
            ]
        );
    }

    /// A host may hand any JSON to a record: lists and objects render as the
    /// Python renders them, keys sorted.
    #[test]
    fn structured_values_render_as_the_python_renders_them() {
        let record = Record {
            level: Level::INFO,
            logger: "t".into(),
            event: "e".into(),
            fields: vec![("n".into(), serde_json::json!([1, {"b": 2, "a": [true]}]))],
        };
        assert_eq!(
            record.line("t"),
            r#"{"event": "e", "level": "info", "logger": "t", "n": [1, {"a": [true], "b": 2}], "timestamp": "t"}"#
        );
    }

    #[test]
    fn levels_are_named_as_the_python_names_them() {
        let names: Vec<_> = [
            Level::ERROR,
            Level::WARN,
            Level::INFO,
            Level::DEBUG,
            Level::TRACE,
        ]
        .into_iter()
        .map(level_name)
        .collect();
        assert_eq!(names, ["error", "warning", "info", "debug", "trace"]);
    }
}
