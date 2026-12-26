//! Contract vector `testdata/runtime-inbound.json`: the inbound worker
//! (`Inbound::process`) makes the calls the Python runtime's
//! `Engine._process_frame` makes, in order, for each case of what a frame's
//! handlings meet and which failure records succeed, and leaves the same
//! counts (ADR-011).

use std::cell::RefCell;
use std::collections::{BTreeMap, VecDeque};
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use agentconnect_core::clock::FakeClock;
use agentconnect_core::rng::Rng;
use agentconnect_runtime::backoff::Backoff;
use agentconnect_runtime::inbound::{
    Attempts, BoxFuture, Cause, Counter, Failure, FrameFailing, Frames, Inbound, Kind,
    MAX_ENTRY_ATTEMPTS, MAX_TRANSIENT_RETRIES, fail_frame,
};
use agentconnect_runtime::platform::ManualTimer;
use serde_json::{Value, json};

#[path = "common/log_hygiene.rs"]
mod log_hygiene;

fn kind(name: &str) -> Kind {
    match name {
        "fails" => Kind::Fails,
        "transient" => Kind::Transient,
        "waits_unbounded" => Kind::WaitsUnbounded,
        "kept" => Kind::Kept,
        other => panic!("a kind the vectors don't name: {other}"),
    }
}

fn kind_name(kind: Kind) -> &'static str {
    match kind {
        Kind::Fails => "fails",
        Kind::Transient => "transient",
        Kind::WaitsUnbounded => "waits_unbounded",
        Kind::Kept => "kept",
        Kind::NotServed => unreachable!("a kind of the Rust runtime's only"),
    }
}

fn cause_name(cause: &Cause) -> &'static str {
    match cause {
        Cause::Exhausted => "exhausted",
        Cause::Failed(f) => kind_name(f.kind),
    }
}

/// The engine as the Python generator's stand-in is: each handling meets
/// the next failure of the script, then succeeds.
struct Case {
    replay: bool,
    script: Mutex<VecDeque<Failure>>,
    stop_at: Mutex<Option<String>>,
    stopped: Mutex<Option<String>>,
    flags: BTreeMap<String, bool>,
    calls: Mutex<Vec<Value>>,
}

impl Case {
    fn flag(&self, name: &str) -> bool {
        self.flags[name]
    }

    fn call(&self, call: Value) {
        self.calls.lock().unwrap().push(call);
    }

    fn consumed(&self, goes: bool) -> bool {
        if goes {
            *self.stop_at.lock().unwrap() = None;
        }
        goes
    }
}

impl Frames for Case {
    type Frame = ();
    type Entry = String;

    fn key(&self, (): &()) -> Option<String> {
        (!self.replay).then(|| "message".to_owned())
    }

    fn entry_key(&self, entry: &String) -> String {
        entry.clone()
    }

    fn dispatch<'a>(&'a self, (): &'a ()) -> BoxFuture<'a, Result<(), Failure>> {
        *self.stopped.lock().unwrap() = None;
        self.call(json!(["dispatch"]));
        let answer = match self.script.lock().unwrap().pop_front() {
            None => Ok(()),
            Some(failure) => {
                *self.stopped.lock().unwrap() = self.stop_at.lock().unwrap().clone();
                Err(failure)
            }
        };
        Box::pin(async move { answer })
    }

    fn stopped_at(&self) -> Option<String> {
        self.stopped.lock().unwrap().clone()
    }

    fn fail_frame<'a>(&'a self, (): &'a (), cause: Cause, exhausted: bool) -> BoxFuture<'a, bool> {
        self.call(json!(["fail_frame", cause_name(&cause), exhausted]));
        let settled = if !self.flag("report_fails") {
            true
        } else if exhausted {
            self.call(json!(["bare"]));
            !self.flag("bare_fails")
        } else {
            false
        };
        Box::pin(async move { settled })
    }

    fn fail_entry<'a>(&'a self, entry: &'a String, failure: Failure) -> BoxFuture<'a, bool> {
        self.call(json!(["fail_entry", entry, kind_name(failure.kind)]));
        let goes = self.consumed(self.flag("entry_goes"));
        Box::pin(async move { goes })
    }

    fn fail_entry_bare<'a>(&'a self, entry: &'a String) -> BoxFuture<'a, bool> {
        self.call(json!(["fail_entry_bare", entry]));
        let goes = self.consumed(self.flag("entry_bare_goes"));
        Box::pin(async move { goes })
    }

    fn gave_up<'a>(&'a self, failure: &'a Failure) -> BoxFuture<'a, ()> {
        self.call(json!(["gave_up", failure.group_id, failure.reason]));
        Box::pin(async {})
    }

    fn set_aside(&self, (): &(), _: &Failure) -> bool {
        false
    }

    fn next_try(&self) -> Option<std::time::SystemTime> {
        None
    }

    fn due(&self) -> Option<()> {
        None
    }

    fn housekeeping(&self) -> BoxFuture<'_, ()> {
        Box::pin(async {})
    }

    fn followup(&self) -> Option<()> {
        None
    }

    fn processed(&self, (): &()) {}
}

/// Counts in memory, as the stand-in store does.
#[derive(Default)]
struct Counts(RefCell<BTreeMap<String, i64>>);

impl Attempts for Counts {
    fn attempt(&self, key: &str, _now: i64) -> Result<i64, String> {
        let mut counts = self.0.borrow_mut();
        let n = counts.entry(key.to_owned()).or_insert(0);
        *n += 1;
        Ok(*n)
    }

    fn count(&self, key: &str) -> Result<i64, String> {
        Ok(self.0.borrow().get(key).copied().unwrap_or(0))
    }

    fn clear(&self, key: &str) -> Result<(), String> {
        self.0.borrow_mut().remove(key);
        Ok(())
    }
}

async fn run(case: &Value, failures: &Value) -> (Vec<Value>, Value) {
    let replay = case["frame"] == "replay";
    let failure = |name: &Value| {
        let name = name.as_str().unwrap();
        let [group, reason] = failures[name].as_array().unwrap().as_slice() else {
            panic!("a failure is its group and reason");
        };
        Failure {
            kind: kind(name),
            group_id: group.as_str().map(str::to_owned),
            reason: reason.as_str().unwrap().to_owned(),
        }
    };
    let engine = Case {
        replay,
        script: Mutex::new(
            case["script"]
                .as_array()
                .unwrap()
                .iter()
                .map(failure)
                .collect(),
        ),
        stop_at: Mutex::new(replay.then(|| "entry".to_owned())),
        stopped: Mutex::new(None),
        flags: [
            "report_fails",
            "bare_fails",
            "entry_goes",
            "entry_bare_goes",
        ]
        .into_iter()
        .map(|f| (f.to_owned(), case[f].as_bool().unwrap()))
        .collect(),
        calls: Mutex::new(Vec::new()),
    };
    let counts = Counts::default();
    let key = if replay { "entry" } else { "message" };
    counts
        .0
        .borrow_mut()
        .insert(key.to_owned(), case["count"].as_i64().unwrap());
    let clock = Arc::new(FakeClock::default());
    let timer = ManualTimer::new(clock.clone());
    let counter = Counter::new(&counts, &*clock);
    let backoff = Backoff::new(
        1.0,
        300.0,
        Backoff::DEFAULT_FACTOR,
        Rng::for_test("inbound"),
    )
    .unwrap();
    let mut inbound = Inbound::new(&engine, &counter, &*clock, &timer, backoff);
    let mut sleeps = 0;
    {
        let process = inbound.process(&());
        tokio::pin!(process);
        loop {
            tokio::select! {
                biased;
                () = &mut process => break,
                () = tokio::task::yield_now() => {
                    if timer.waiting() > 0 {
                        sleeps += 1;
                        timer.advance(Duration::from_secs(300));
                    }
                }
            }
        }
    }
    // The Python stand-in records each backoff where it is slept; the
    // timer here only tells how many, so they are checked apart.
    let mut calls = engine.calls.into_inner().unwrap();
    calls.retain(|c| c != &json!(["sleep"]));
    let counts: BTreeMap<_, _> = counts.0.into_inner();
    (calls, json!({"counts": counts, "sleeps": sleeps}))
}

#[tokio::test(flavor = "current_thread")]
async fn the_inbound_worker_makes_the_python_runtimes_calls() {
    log_hygiene::capture();
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../testdata/runtime-inbound.json");
    let vectors: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    assert_eq!(vectors["max_entry_attempts"], json!(MAX_ENTRY_ATTEMPTS));
    assert_eq!(
        vectors["max_transient_retries"],
        json!(MAX_TRANSIENT_RETRIES)
    );
    let cases = vectors["cases"].as_array().unwrap();
    assert!(cases.len() > 500);
    for (i, case) in cases.iter().enumerate() {
        let (calls, after) = run(case, &vectors["failures"]).await;
        let mut want: Vec<Value> = case["calls"].as_array().unwrap().clone();
        let sleeps = want.iter().filter(|c| **c == json!(["sleep"])).count();
        want.retain(|c| c != &json!(["sleep"]));
        assert_eq!(calls, want, "case {i}: {case}");
        assert_eq!(
            after["counts"], case["counts"],
            "case {i}: the counts after"
        );
        assert_eq!(after["sleeps"], json!(sleeps), "case {i}: the backoffs");
    }
    log_hygiene::check(&vectors, &["inbound_transient"]);
}

/// A runtime answering `_fail_frame`'s questions from a case (the core's
/// journal entry, which call fails) and recording what it was asked to do,
/// as the Python's stand-in did.
struct FailFrames<'a> {
    case: &'a Value,
    calls: Mutex<Vec<String>>,
}

/// The stand-in's journal entry: whether it is a Welcome's, and its context.
struct Entry {
    welcome: bool,
    context: String,
}

fn py_bool(b: bool) -> &'static str {
    if b { "True" } else { "False" }
}

impl FailFrames<'_> {
    fn step(&self, call: String) -> Result<(), Failure> {
        let name = call.split(':').next().unwrap().to_owned();
        self.calls.lock().unwrap().push(call);
        if self.case["fails_at"].as_str() == Some(name.as_str()) {
            return Err(Failure {
                kind: Kind::Fails,
                group_id: None,
                reason: "injected".into(),
            });
        }
        Ok(())
    }
}

impl FrameFailing for FailFrames<'_> {
    type Entry = Entry;

    fn journal_entry(&self, _: &Value) -> Result<Option<Entry>, Failure> {
        self.step("journal_entry".into())?;
        Ok(match self.case["entry"].as_str().unwrap() {
            "none" => None,
            "welcome" => Some(Entry {
                welcome: true,
                context: json!({"invite_id": "inv-1"}).to_string(),
            }),
            _ => Some(Entry {
                welcome: false,
                context: "{}".into(),
            }),
        })
    }

    fn joined(&self, entry: &Entry) -> Option<(String, Option<String>)> {
        agentconnect_runtime::journal::joined(entry.welcome, &[1; 16], entry.context.as_bytes())
    }

    fn event(&self, _: &Entry) -> Value {
        json!({"type": "message"})
    }

    fn fail_message<'a>(
        &'a self,
        _: &'a Value,
        failure: &'a Failure,
        event: Option<Value>,
        joined: Option<(String, Option<String>)>,
        checked: bool,
    ) -> BoxFuture<'a, Result<String, Failure>> {
        let joined = match joined {
            None => "None".to_owned(),
            Some((group, Some(invite))) => format!("('{group}', '{invite}')"),
            Some((group, None)) => format!("('{group}', None)"),
        };
        let call = format!(
            "fail_message:{}:{}:{joined}:{}",
            failure.reason,
            py_bool(event.is_some()),
            py_bool(checked)
        );
        let result = self.step(call).map(|()| "failed".to_owned());
        Box::pin(async move { result })
    }

    fn settle_recorded<'a>(&'a self, _: &'a Value) -> BoxFuture<'a, Result<(), Failure>> {
        let result = self.step("settle".into());
        Box::pin(async move { result })
    }

    fn ack_recorded<'a>(
        &'a self,
        env: &'a Value,
        state: &'a str,
    ) -> BoxFuture<'a, Result<(), Failure>> {
        let group = env["group_id"].as_str().unwrap_or("None");
        let call = format!(
            "ack_recorded:{}:{}:{group}:{state}",
            agentconnect_runtime::envelope::inbox_sender(env),
            env["msg_id"].as_str().unwrap()
        );
        let result = self.step(call);
        Box::pin(async move { result })
    }

    fn fail_bare<'a>(&'a self, _: &'a Value) -> BoxFuture<'a, bool> {
        self.calls.lock().unwrap().push("fail_bare".into());
        let settled = self.case["fails_at"].as_str() != Some("fail_bare");
        Box::pin(async move { settled })
    }
}

#[tokio::test(flavor = "current_thread")]
async fn a_frames_message_fails_alone_as_the_python_fails_it() {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../testdata/runtime-inbound.json");
    let v: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    let cases = v["fail_frame"].as_array().unwrap();
    assert!(cases.len() >= 200);
    let failure = Failure {
        kind: Kind::Fails,
        group_id: None,
        reason: "ValueError".into(),
    };
    for case in cases {
        let f = FailFrames {
            case,
            calls: Mutex::default(),
        };
        let exhausted = case["exhausted"].as_bool().unwrap();
        let settled = fail_frame(&f, &case["frame"], &failure, exhausted).await;
        let want: Vec<String> = case["calls"]
            .as_array()
            .unwrap()
            .iter()
            .map(|c| c.as_str().unwrap().to_owned())
            .collect();
        assert_eq!(f.calls.into_inner().unwrap(), want, "{case}");
        assert_eq!(settled, case["settled"].as_bool().unwrap(), "{case}");
    }
}
