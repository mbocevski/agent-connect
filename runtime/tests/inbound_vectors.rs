//! Contract vector `testdata/runtime-inbound.json`: the inbound worker
//! (`Inbound::process`) makes the calls the Python runtime's
//! `Engine._process_frame` makes, in order, for each case of what a frame's
//! handlings meet and which failure records succeed, and leaves the same
//! counts (ADR-011). The Python side is `daemon/tests/test_runtime_vectors.py`.

use std::cell::RefCell;
use std::collections::{BTreeMap, VecDeque};
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use agentconnect_core::clock::FakeClock;
use agentconnect_core::rng::Rng;
use agentconnect_runtime::backoff::Backoff;
use agentconnect_runtime::inbound::{
    Attempts, BoxFuture, Cause, Counter, Failure, Frames, Inbound, Kind, MAX_ENTRY_ATTEMPTS,
    MAX_TRANSIENT_RETRIES,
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

    fn gave_up<'a>(&'a self, group_id: Option<&'a str>, reason: &'a str) -> BoxFuture<'a, ()> {
        self.call(json!(["gave_up", group_id, reason]));
        Box::pin(async {})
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
