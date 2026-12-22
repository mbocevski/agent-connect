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

use std::collections::VecDeque;
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::time::Instant;

use serde_json::{Number, Value};
use sha2::{Digest, Sha256};
use tracing::field::{Field, Visit};
use tracing::span::{Attributes, Id, Record as Values};
use tracing::{Event, Level, Metadata, Subscriber};

use crate::pyjson::{self, Json};

pub mod limit;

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

/// The runtime's own codes for a relay or a directory that gave no usable
/// answer.
const NO_ANSWER_CODES: [&str; 10] = [
    "relay_unreachable",
    "bad_response",
    "directory",
    "unreachable",
    "timeout",
    "blocked",
    "unreadable",
    "redirect",
    "bad_directory_url",
    "unknown_directory",
];

/// A refusal's code as it may be logged. The other side chose it, so one
/// the runtime doesn't know is `other`: it could hold any text.
#[must_use]
pub fn known_code(code: &str) -> &'static str {
    crate::knocks::RELAY_CODES
        .iter()
        .chain(&crate::directory::DIRECTORY_CODES)
        .chain(&NO_ANSWER_CODES)
        .find(|known| **known == code)
        .copied()
        .unwrap_or("other")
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

thread_local! {
    /// Whether this thread is reporting a panic: the [`Forwarder`] then
    /// only tries its queue, never waits for it.
    static REPORTING: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

fn reporting() -> bool {
    REPORTING.with(std::cell::Cell::get)
}

/// The panic, always as core's stderr line, and also through the log seam
/// when a global subscriber is set: a record handed to a subscriber or a
/// forwarder may never be written (filtered out, a queue nobody drains at
/// shutdown, evicted from a full one), so it is never taken for the report.
/// Panics are rare; a second copy of one is fine.
fn report_panic(thread: &str, file: &str, line: u32) {
    agentconnect_core::panic::report_to_stderr(thread, file, line);
    if tracing::dispatcher::has_been_set() {
        REPORTING.with(|r| r.set(true));
        tracing::error!(thread, file, line, "panic");
        REPORTING.with(|r| r.set(false));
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

/// How many records wait for a host's logger before the oldest go.
pub const FORWARD_QUEUE: usize = 4096;

/// The records a node logs, on their way to the host's logger
/// ([`forwarding`]): a node's workers hand each one over without waiting
/// for the host (a Python host's writer takes the GIL), and one writer
/// takes them in order. When the queue is full the oldest go, counted, and
/// the writer is told how many once it has caught up. Of each kind only so
/// many are taken ([`limit`]): what a relay sends can't fill the log.
pub struct Forwarder {
    queue: Mutex<Queued>,
    ready: Condvar,
    capacity: usize,
    since: Instant,
}

#[derive(Default)]
struct Queued {
    records: VecDeque<Record>,
    dropped: u64,
    limit: limit::Limit,
}

impl Queued {
    /// Queue `record`; the oldest goes, counted, when `capacity` is reached.
    fn add(&mut self, record: Record, capacity: usize) {
        if self.records.len() >= capacity {
            self.records.pop_front();
            self.dropped += 1;
        }
        self.records.push_back(record);
    }
}

/// How many lines named `event` were left out ([`limit`]).
fn left_out(event: String, count: u64) -> Record {
    Record {
        level: Level::WARN,
        logger: module_path!().to_owned(),
        event: "log_lines_left_out".into(),
        fields: vec![
            ("type".into(), Value::String(event)),
            ("count".into(), Value::Number(count.into())),
        ],
    }
}

impl Forwarder {
    /// A forwarder that keeps at most `capacity` records (at least one).
    #[must_use]
    pub fn new(capacity: usize) -> Arc<Self> {
        Arc::new(Self {
            queue: Mutex::new(Queued::default()),
            ready: Condvar::new(),
            capacity: capacity.max(1),
            since: Instant::now(),
        })
    }

    fn queue(&self) -> MutexGuard<'_, Queued> {
        self.queue.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Hand `record` over: never waits for the writer; the oldest record
    /// goes, counted, when the queue is full.
    /// While this thread reports a panic, the queue is only tried, never
    /// waited for: the panicking thread may hold it, and the report is on
    /// stderr already.
    ///
    /// A record of a kind whose budget is spent is left out, and counted; how
    /// many were is logged before the next record, once a minute at most, and
    /// always before a stop's last one.
    pub fn push(&self, record: Record) {
        self.push_at(record, self.since.elapsed().as_secs_f64());
    }

    /// [`Forwarder::push`] at `now`, in seconds since the start.
    pub(crate) fn push_at(&self, record: Record, now: f64) {
        let mut q = if reporting() {
            match self.queue.try_lock() {
                Ok(q) => q,
                Err(std::sync::TryLockError::Poisoned(p)) => p.into_inner(),
                // Held, perhaps by the panicking thread: stderr has it.
                Err(std::sync::TryLockError::WouldBlock) => return,
            }
        } else {
            self.queue()
        };
        let field = |name: &str| {
            let found = record.fields.iter().find(|(n, _)| n == name);
            found.and_then(|(_, value)| value.as_str())
        };
        let kind = limit::kind_of(&record.event, field("type"));
        for (left, count) in q.limit.due(&kind, now) {
            q.add(left_out(left, count), self.capacity);
        }
        if q.limit.admits(&kind, field("group"), now) {
            q.add(record, self.capacity);
        }
        drop(q);
        self.ready.notify_one();
    }

    /// The writer's turn: wait for records, then take them all, in order.
    /// Once the queue is empty after records were dropped, the batch ends
    /// with one `node_log_dropped` record saying how many.
    #[must_use]
    pub fn take(&self) -> Vec<Record> {
        let mut q = self.queue();
        while q.records.is_empty() && q.dropped == 0 {
            q = self.ready.wait(q).unwrap_or_else(PoisonError::into_inner);
        }
        let mut batch: Vec<Record> = q.records.drain(..).collect();
        let dropped = std::mem::take(&mut q.dropped);
        drop(q);
        if dropped > 0 {
            batch.push(Record {
                level: Level::WARN,
                logger: module_path!().to_owned(),
                event: "node_log_dropped".into(),
                fields: vec![("count".into(), Value::Number(dropped.into()))],
            });
        }
        batch
    }
}

/// A [`Collector`] of the records at `level` or above that hands each to
/// `forwarder`, redacted as every record is.
pub fn forwarding(
    level: Level,
    forwarder: Arc<Forwarder>,
) -> Collector<impl Fn(Record) + Send + Sync + 'static> {
    Collector::new(level, move |record| forwarder.push(record))
}

/// Send the process's records at `level` or above to `writer`, run on a
/// thread of its own with the [`Forwarder`] to empty. `false`, with nothing
/// changed and no thread left behind, when that thread can't be started (a
/// later call may try again) or when the process already has a global
/// subscriber.
pub fn forward_to(level: Level, writer: impl FnOnce(Arc<Forwarder>) + Send + 'static) -> bool {
    start_forwarding(level, writer, |run| {
        let thread = std::thread::Builder::new().name("node-log".into());
        thread.spawn(run).map(drop)
    })
}

/// [`forward_to`], its thread started by `spawn`. The thread comes first and
/// waits for the subscriber: a subscriber can't be taken back, so one set
/// before a thread that never starts would swallow every record. When the
/// subscriber is refused, `start` is dropped and the thread ends.
fn start_forwarding(
    level: Level,
    writer: impl FnOnce(Arc<Forwarder>) + Send + 'static,
    spawn: impl FnOnce(Box<dyn FnOnce() + Send>) -> std::io::Result<()>,
) -> bool {
    let forwarder = Forwarder::new(FORWARD_QUEUE);
    let queue = Arc::clone(&forwarder);
    let (start, started) = std::sync::mpsc::channel::<()>();
    let run = Box::new(move || {
        if started.recv().is_ok() {
            writer(queue);
        }
    });
    if spawn(run).is_err() {
        return false;
    }
    if tracing::subscriber::set_global_default(forwarding(level, forwarder)).is_err() {
        return false;
    }
    start.send(()).is_ok()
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

    /// A subscriber that takes nothing, as one filtering out errors does.
    struct Deaf;

    impl Subscriber for Deaf {
        fn enabled(&self, _: &Metadata<'_>) -> bool {
            false
        }
        fn new_span(&self, _: &Attributes<'_>) -> Id {
            Id::from_u64(1)
        }
        fn record(&self, _: &Id, _: &Values<'_>) {}
        fn record_follows_from(&self, _: &Id, _: &Id) {}
        fn event(&self, _: &Event<'_>) {}
        fn enter(&self, _: &Id) {}
        fn exit(&self, _: &Id) {}
    }

    /// A panic inside a node worker (a task on the node's runtime, on a
    /// thread of its own) whose message holds a marker is reported by the
    /// installed hook with its thread and location, never the marker:
    /// through the log seam when a global subscriber takes it (`seam`), as
    /// one JSON line on stderr when none is set (`stderr`), when the
    /// panicking thread holds the forwarder's queue (`held`: never waited
    /// for, no deadlock), and when the subscriber filters it out
    /// (`filtered`). Run in child processes: the hook and the subscriber
    /// are the process's own.
    #[cfg(unix)]
    #[test]
    fn a_worker_panic_is_reported_without_its_message() {
        const CHILD: &str = "AC_TEST_PANIC_HOOK_MODE";
        const MARKER: &str = "marker-7f3a9c";
        if let Some(mode) = std::env::var_os(CHILD) {
            install_panic_hook();
            let forwarder = Forwarder::new(FORWARD_QUEUE);
            if mode == "seam" {
                tracing::subscriber::set_global_default(Collector::new(Level::INFO, |r| {
                    println!("RECORD {}", r.line(""));
                }))
                .unwrap();
            } else if mode == "held" {
                tracing::subscriber::set_global_default(forwarding(
                    Level::INFO,
                    Arc::clone(&forwarder),
                ))
                .unwrap();
            } else if mode == "filtered" {
                tracing::subscriber::set_global_default(Deaf).unwrap();
            }
            let held = mode == "held";
            let worker = std::thread::Builder::new()
                .name("node-worker".into())
                .spawn(move || {
                    // The panicking thread holds the forwarder's queue: the
                    // report must not wait for it.
                    let _queue = held.then(|| forwarder.queue());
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
        for mode in ["seam", "stderr", "held", "filtered"] {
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

    /// A panic reported while the global subscriber is a forwarder nobody
    /// drains (the host's writer has exited at interpreter shutdown, or is
    /// stuck in a sink that blocks) is still on stderr: a record in a queue
    /// is never taken for a report seen.
    #[cfg(unix)]
    #[test]
    fn a_panic_is_on_stderr_though_the_forwarder_is_never_drained() {
        const CHILD: &str = "AC_TEST_PANIC_UNDRAINED";
        if std::env::var_os(CHILD).is_some() {
            install_panic_hook();
            let forwarder = Forwarder::new(FORWARD_QUEUE);
            tracing::subscriber::set_global_default(forwarding(
                Level::INFO,
                Arc::clone(&forwarder),
            ))
            .unwrap();
            // No writer takes from `forwarder`.
            let worker = std::thread::Builder::new()
                .name("node-worker".into())
                .spawn(|| panic!("in a worker"))
                .unwrap();
            let _ = worker.join();
            println!("queued={}", forwarder.queue().records.len());
            std::process::exit(0);
        }
        let out = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "log::tests::a_panic_is_on_stderr_though_the_forwarder_is_never_drained",
                "--nocapture",
                "--test-threads=1",
            ])
            .env(CHILD, "1")
            .output()
            .unwrap();
        let (stdout, stderr) = (
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr),
        );
        assert!(out.status.success(), "{stdout} {stderr}");
        assert!(
            stdout.contains("queued=1"),
            "the forwarder has it too: {stdout}"
        );
        assert!(
            stderr
                .lines()
                .any(|l| l.contains("\"panic\"") && l.contains("node-worker")),
            "on stderr: {stderr}"
        );
    }

    /// Run the test `name` again in a child process with `env` set, for what
    /// a process has only one of (its global subscriber), and expect success.
    fn in_a_child(name: &str, env: &str) {
        let out = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", name, "--nocapture", "--test-threads=1"])
            .env(env, "1")
            .output()
            .unwrap();
        let (stdout, stderr) = (
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr),
        );
        assert!(out.status.success(), "{stdout} {stderr}");
        assert!(stdout.contains("1 passed"), "it ran: {stdout}");
    }

    /// When the writer's thread can't be started, no global subscriber is
    /// left behind to swallow the records: the call says so, and a later one
    /// succeeds and its writer gets what is logged.
    #[test]
    fn a_writer_thread_that_cannot_start_leaves_no_subscriber() {
        const CHILD: &str = "AC_TEST_FORWARD_NO_THREAD";
        if std::env::var_os(CHILD).is_none() {
            return in_a_child(
                "log::tests::a_writer_thread_that_cannot_start_leaves_no_subscriber",
                CHILD,
            );
        }
        let refused = start_forwarding(
            Level::INFO,
            |_| unreachable!("its thread never started"),
            |_| Err(std::io::ErrorKind::WouldBlock.into()),
        );
        assert!(!refused);
        let (wrote, written) = std::sync::mpsc::channel();
        assert!(
            forward_to(Level::INFO, move |f| wrote.send(f.take()).unwrap()),
            "the failed call left no subscriber"
        );
        tracing::info!("after");
        let batch = written.recv().unwrap();
        assert_eq!(batch[0].event, "after");
    }

    /// When the process already has a global subscriber, the call says so and
    /// the thread it started ends, its writer never run, rather than wait
    /// for ever.
    #[test]
    fn a_refused_subscriber_ends_the_writer_thread() {
        const CHILD: &str = "AC_TEST_FORWARD_REFUSED";
        if std::env::var_os(CHILD).is_none() {
            return in_a_child(
                "log::tests::a_refused_subscriber_ends_the_writer_thread",
                CHILD,
            );
        }
        tracing::subscriber::set_global_default(Deaf).unwrap();
        let (ran, end) = std::sync::mpsc::channel::<()>();
        let mut thread = None;
        let forwarded = start_forwarding(
            Level::INFO,
            move |_| ran.send(()).unwrap(),
            |run| {
                thread = Some(std::thread::Builder::new().spawn(run)?);
                Ok(())
            },
        );
        assert!(!forwarded);
        // The writer, and `ran` with it, is dropped only when the thread ends.
        assert_eq!(
            end.recv_timeout(std::time::Duration::from_secs(10)),
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected),
            "the thread ended without running the writer"
        );
        thread.expect("a thread was started").join().unwrap();
    }

    /// A flood the writer can't keep up with (it holds the host's lock,
    /// say) never makes a node worker wait: every hand-over returns at
    /// once, the oldest records go, and once the writer takes its turn it
    /// gets the newest ones in order and then how many went.
    #[test]
    fn a_flood_never_waits_and_the_dropped_are_counted() {
        let forwarder = Forwarder::new(8);
        for n in 0..1_000_u64 {
            forwarder.push(Record {
                level: Level::INFO,
                logger: "t".into(),
                // Of one kind only so many are taken.
                event: format!("e{n}"),
                fields: vec![("n".into(), Value::Number(n.into()))],
            });
        }
        let batch = forwarder.take();
        let kept: Vec<_> = batch[..8].iter().map(|r| r.fields[0].1.clone()).collect();
        assert_eq!(kept, (992..1_000_u64).map(Value::from).collect::<Vec<_>>());
        let told = &batch[8];
        assert_eq!(
            (told.event.as_str(), told.level),
            ("node_log_dropped", Level::WARN)
        );
        assert_eq!(told.fields, vec![("count".into(), Value::from(992_u64))]);
        assert_eq!(batch.len(), 9);
        // Told once: the next turn has only what came since.
        forwarder.push(Record {
            level: Level::INFO,
            logger: "t".into(),
            event: "after".into(),
            fields: Vec::new(),
        });
        let next = forwarder.take();
        assert_eq!(next.len(), 1);
        assert_eq!(next[0].event, "after");
    }

    /// What a relay sends can't fill the log: of a kind of line only so many
    /// are taken, whatever else is logged meanwhile, and the lines left out
    /// are told by their count.
    #[test]
    fn a_flood_of_one_kind_is_left_out_and_told() {
        let record = |event: &str, group: Option<&str>| Record {
            level: Level::INFO,
            logger: "t".into(),
            event: event.into(),
            fields: group
                .map(|g| ("group".into(), Value::String(g.into())))
                .into_iter()
                .collect(),
        };
        let forwarder = Forwarder::new(FORWARD_QUEUE);
        for _ in 0..3_000 {
            // As a relay that ends the link after each bad frame.
            for event in ["relay_connected", "relay_frame_ignored"] {
                forwarder.push_at(record(event, None), 0.0);
            }
            forwarder.push_at(record("event", Some("a")), 0.0);
        }
        forwarder.push_at(record("event", Some("b")), 0.0);
        let batch = forwarder.take();
        let count = |event: &str| batch.iter().filter(|r| r.event == event).count();
        assert_eq!(count("relay_connected"), 200);
        assert_eq!(count("relay_frame_ignored"), 200);
        assert_eq!(count("event"), 41);
        assert_eq!(batch.len(), 441);

        forwarder.push_at(record("daemon_stopped", None), 0.0);
        let batch = forwarder.take();
        let told: Vec<_> = batch[..3]
            .iter()
            .map(|r| (r.event.as_str(), r.level, r.fields.clone()))
            .collect();
        let expected = |kind: &str, count: u64| {
            let fields = vec![
                ("type".to_owned(), Value::from(kind)),
                ("count".to_owned(), Value::from(count)),
            ];
            ("log_lines_left_out", Level::WARN, fields)
        };
        assert_eq!(
            told,
            [
                expected("event", 2_960),
                expected("relay_connected", 2_800),
                expected("relay_frame_ignored", 2_800),
            ]
        );
        assert_eq!(batch[3].event, "daemon_stopped");
        assert_eq!(batch.len(), 4);
    }

    /// A relay that repeats one event can't keep another out of the log: each
    /// type has a budget of its own.
    #[test]
    fn a_flood_of_one_event_leaves_the_others_theirs() {
        let event = |kind: &str| Record {
            level: Level::INFO,
            logger: "t".into(),
            event: "event".into(),
            fields: vec![
                ("type".into(), Value::from(kind)),
                ("group".into(), Value::from("a")),
            ],
        };
        let forwarder = Forwarder::new(FORWARD_QUEUE);
        for _ in 0..300 {
            forwarder.push_at(event("application_gap"), 0.0);
        }
        forwarder.push_at(event("member_removed"), 0.0);
        forwarder.push_at(event("application_gap"), 60.0);
        let batch = forwarder.take();
        let logged = |kind: &str| {
            let of = |r: &&Record| r.event == "event" && r.fields[0].1 == *kind;
            batch.iter().filter(of).count()
        };
        assert_eq!(logged("application_gap"), 41);
        assert_eq!(logged("member_removed"), 1);
        let told = batch.iter().find(|r| r.event == "log_lines_left_out");
        assert_eq!(
            told.unwrap().fields,
            vec![
                ("type".to_owned(), Value::from("event/application_gap")),
                ("count".to_owned(), Value::from(260)),
            ]
        );
    }

    /// The writer waits for records, and a node's record reaches it
    /// already redacted: a marker in a content field never crosses.
    #[test]
    fn a_forwarded_record_crosses_redacted() {
        const MARKER: &str = "marker-51c0de";
        let forwarder = Forwarder::new(FORWARD_QUEUE);
        let writer = {
            let forwarder = Arc::clone(&forwarder);
            std::thread::spawn(move || forwarder.take())
        };
        tracing::subscriber::with_default(forwarding(Level::INFO, Arc::clone(&forwarder)), || {
            tracing::debug!(body = MARKER, "below_the_level");
            tracing::warn!(body = MARKER, attempt = 2_u64, "relay_error");
        });
        let batch = writer.join().unwrap();
        assert_eq!(batch.len(), 1);
        let r = &batch[0];
        assert_eq!((r.event.as_str(), r.level), ("relay_error", Level::WARN));
        assert_eq!(
            r.fields,
            vec![
                ("body".into(), Value::String(REDACTED.into())),
                ("attempt".into(), Value::from(2_u64)),
            ]
        );
        assert!(!format!("{batch:?}").contains(MARKER));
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

    /// Every code SPEC §8.4 lists is logged as itself, and a code no relay
    /// or directory is meant to send as `other`, whatever it holds.
    #[test]
    fn only_a_code_the_runtime_knows_is_logged() {
        let spec = include_str!("../../SPEC.md");
        let (_, section) = spec.split_once("### 8.4 Error codes").unwrap();
        let (list, _) = section.trim_start().split_once("\n\n").unwrap();
        let codes: Vec<&str> = list.split('`').skip(1).step_by(2).collect();
        assert!(codes.len() > 10, "{codes:?}");
        for code in codes.into_iter().chain(crate::directory::DIRECTORY_CODES) {
            assert_eq!(known_code(code), code);
        }
        for code in ["", "Internal", "internal ", "https://x.example.org/?t=1"] {
            assert_eq!(known_code(code), "other");
        }
    }
}
