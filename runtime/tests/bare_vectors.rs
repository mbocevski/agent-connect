//! Contract vector `testdata/runtime-bare.json`: the journal replay
//! (`journal::replay`) makes the calls the Python runtime's
//! `Engine._replay_journal` makes, including the bare fallback for an entry
//! past its handlings, and settling an entry bare (`journal::fail_entry_bare`)
//! leaves the stand-in world as the Python's `Engine._fail_entry_bare` does: a
//! joined Welcome's group recorded with its message's inbox row in one
//! transaction, or neither (ADR-011).

use std::cell::RefCell;
use std::collections::{BTreeMap, HashMap};
use std::path::Path;
use std::sync::Mutex;

use agentconnect_core::clock::FakeClock;
use agentconnect_core::encoding::b64_decode;
use agentconnect_runtime::inbound::{Attempts, BoxFuture, Cause, Counter, Failure, Kind};
use agentconnect_runtime::journal::{self, Bare, Journal, Step, Write};
use serde_json::{Value, json};

#[path = "common/log_hygiene.rs"]
mod log_hygiene;

fn vectors() -> Value {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../testdata/runtime-bare.json");
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

fn kind(name: &str) -> Kind {
    match name {
        "fails" => Kind::Fails,
        "transient" => Kind::Transient,
        "waits_unbounded" => Kind::WaitsUnbounded,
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

fn block_on<T>(f: impl std::future::Future<Output = T>) -> T {
    tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap()
        .block_on(f)
}

/// The Python generator's stand-in entries.
struct Replay<'v> {
    case: &'v Value,
    failures: &'v Value,
    calls: Mutex<Vec<Value>>,
}

impl Replay<'_> {
    fn entry(&self, key: &str) -> &Value {
        self.case["entries"]
            .as_array()
            .unwrap()
            .iter()
            .find(|e| e["key"] == key)
            .unwrap()
    }

    fn call(&self, call: Value) {
        self.calls.lock().unwrap().push(call);
    }
}

impl Journal for Replay<'_> {
    type Entry = String;

    fn pending(&self) -> Result<Vec<String>, Failure> {
        if self.case["pending_fails"].as_bool().unwrap() {
            return Err(Failure {
                kind: Kind::Transient,
                group_id: None,
                reason: "core".into(),
            });
        }
        Ok(self.case["entries"]
            .as_array()
            .unwrap()
            .iter()
            .map(|e| e["key"].as_str().unwrap().to_owned())
            .collect())
    }

    fn key(&self, entry: &String) -> String {
        entry.clone()
    }

    fn welcome(&self, entry: &String) -> bool {
        self.entry(entry)["welcome"].as_bool().unwrap()
    }

    fn context<'e>(&self, _entry: &'e String) -> &'e [u8] {
        b""
    }

    fn finish<'a>(&'a self, entry: &'a String, _step: Step) -> BoxFuture<'a, Result<(), Failure>> {
        self.call(json!(["finish", entry]));
        let answer = self.entry(entry)["answer"].as_str().unwrap();
        let result = if answer == "ok" {
            Ok(())
        } else {
            let [group, reason] = self.failures[answer].as_array().unwrap().as_slice() else {
                panic!("a failure is its group and reason");
            };
            Err(Failure {
                kind: kind(answer),
                group_id: group.as_str().map(str::to_owned),
                reason: reason.as_str().unwrap().to_owned(),
            })
        };
        Box::pin(async move { result })
    }

    fn fail_entry<'a>(&'a self, entry: &'a String, cause: Cause) -> BoxFuture<'a, bool> {
        let cause = match cause {
            Cause::Exhausted => "exhausted",
            Cause::Failed(f) => kind_name(f.kind),
        };
        self.call(json!(["fail_entry", entry, cause]));
        let goes = self.entry(entry)["entry_goes"].as_bool().unwrap();
        Box::pin(async move { goes })
    }

    fn set_aside(&self, _: &String, _: &Failure) -> bool {
        false
    }

    fn passes_over(&self, _: &String) -> bool {
        false
    }

    fn fail_entry_bare<'a>(&'a self, entry: &'a String) -> BoxFuture<'a, bool> {
        self.call(json!(["fail_entry_bare", entry]));
        let goes = self.entry(entry)["bare_goes"].as_bool().unwrap();
        Box::pin(async move { goes })
    }
}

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

#[test]
fn the_replay_makes_the_python_runtimes_calls() {
    log_hygiene::capture();
    let vectors = vectors();
    let cases = vectors["replays"].as_array().unwrap();
    assert!(cases.len() > 200);
    for (i, case) in cases.iter().enumerate() {
        let host = Replay {
            case,
            failures: &vectors["failures"],
            calls: Mutex::new(Vec::new()),
        };
        let counts = Counts::default();
        for e in case["entries"].as_array().unwrap() {
            let n = e["count"].as_i64().unwrap();
            if n > 0 {
                counts
                    .0
                    .borrow_mut()
                    .insert(e["key"].as_str().unwrap().to_owned(), n);
            }
        }
        let clock = FakeClock::default();
        let counter = Counter::new(&counts, &clock);
        counter.begin();
        let result = match block_on(journal::replay(&host, &counter)) {
            Ok(()) => json!("ok"),
            Err((failure, at)) => json!(["stopped", at, kind_name(failure.kind)]),
        };
        assert_eq!(result, case["result"], "case {i}: {case}");
        assert_eq!(
            Value::Array(host.calls.into_inner().unwrap()),
            case["calls"],
            "case {i}: {case}"
        );
        // Deliberate difference: a replay stopped by a locked secret store
        // gives back the handling it counted for the entry it stopped at
        // (`journal::replay`), where the Python's `_replay_journal` leaves
        // that count for its worker, which clears it at once
        // (`_process_frame`). Both end uncounted once the worker has run;
        // the Rust replay doesn't depend on its caller for it. Every other
        // count is the Python's, exactly.
        let mut expected = case["counts"].clone();
        if case["result"][0] == "stopped" && case["result"][2] == "waits_unbounded" {
            let at = case["result"][1].as_str().unwrap();
            expected.as_object_mut().unwrap().remove(at);
        }
        assert_eq!(
            json!(counts.0.into_inner()),
            expected,
            "case {i}: the counts after"
        );
    }
    log_hygiene::check(&vectors, &[]);
}

/// The Python generator's stand-in world.
struct World {
    fails: Vec<String>,
    state: RefCell<Value>,
}

impl World {
    fn fail(&self, op: &str) -> Result<(), String> {
        if self.fails.iter().any(|f| f == op) {
            return Err(op.to_owned());
        }
        Ok(())
    }

    fn write(&self, state: &mut Value, write: &Write) -> Result<(), String> {
        match write {
            Write::RecordFailed {
                sender,
                row,
                msg_id,
                ..
            } => {
                let key = format!("{sender}/{msg_id}");
                let at = format!("{row}/{msg_id}");
                if state["inbox"].get(&key).is_none() && state["inbox"].get(&at).is_none() {
                    self.fail("record_inbox")?;
                    state["inbox"][at] = json!("failed");
                }
            }
            Write::JoinedOutOfSync {
                group_id,
                invite_id,
            } => {
                self.fail("out_of_sync")?;
                if state["groups"].get(group_id).is_some() {
                    state["groups"][group_id]["out_of_sync"] = json!("welcome_failed");
                } else {
                    state["groups"][group_id] =
                        json!({"status": "active", "out_of_sync": "welcome_failed"});
                }
                if let Some(invite) = invite_id {
                    state["joins"]
                        .as_array_mut()
                        .unwrap()
                        .push(json!([invite, group_id]));
                }
            }
            Write::CommitUnapplied { .. } => unreachable!("no case has a commit"),
        }
        Ok(())
    }
}

/// A journal entry as the vectors give it.
struct Entry {
    key: String,
    welcome: bool,
    group_id: Vec<u8>,
    context: Vec<u8>,
}

impl Bare for World {
    type Entry = Entry;

    fn key(&self, entry: &Entry) -> String {
        entry.key.clone()
    }

    fn welcome(&self, entry: &Entry) -> bool {
        entry.welcome
    }

    fn group_id<'e>(&self, entry: &'e Entry) -> &'e [u8] {
        &entry.group_id
    }

    fn context<'e>(&self, entry: &'e Entry) -> &'e [u8] {
        &entry.context
    }

    fn atomically(&self, writes: Vec<Write>) -> BoxFuture<'_, Result<(), String>> {
        // All or none: the writes go to a copy, kept only if every one
        // succeeds.
        let mut state = self.state.borrow().clone();
        let result = writes.iter().try_for_each(|w| self.write(&mut state, w));
        if result.is_ok() {
            *self.state.borrow_mut() = state;
        }
        Box::pin(async move { result })
    }

    fn consume(&self, key: &str, group_id: Option<&[u8]>) -> Result<(), String> {
        self.fail("consume")?;
        let mut state = self.state.borrow_mut();
        state["journal"]
            .as_array_mut()
            .unwrap()
            .retain(|k| k != key);
        let group = group_id.map(agentconnect_core::encoding::b64);
        state["consumed"]
            .as_array_mut()
            .unwrap()
            .push(json!([key, group]));
        Ok(())
    }

    fn forget_join_secrets(&self) -> Result<(), String> {
        self.fail("forget")?;
        let mut state = self.state.borrow_mut();
        state["forgets"] = json!(state["forgets"].as_i64().unwrap() + 1);
        Ok(())
    }
}

#[test]
fn settling_an_entry_bare_leaves_what_the_python_runtime_leaves() {
    log_hygiene::capture();
    let vectors = vectors();
    let cases = vectors["bare"].as_array().unwrap();
    assert!(cases.len() > 400);
    let mut seen: HashMap<(String, bool), usize> = HashMap::new();
    for (i, case) in cases.iter().enumerate() {
        let world = World {
            fails: case["fails"]
                .as_array()
                .unwrap()
                .iter()
                .map(|f| f.as_str().unwrap().to_owned())
                .collect(),
            state: RefCell::new(case["before"].clone()),
        };
        let entry = Entry {
            key: case["key"].as_str().unwrap().to_owned(),
            welcome: case["welcome"].as_bool().unwrap(),
            group_id: b64_decode(case["group_id"].as_str().unwrap(), "group").unwrap(),
            context: case["context"].as_str().unwrap().as_bytes().to_vec(),
        };
        let went = block_on(journal::fail_entry_bare(&world, &entry));
        assert_eq!(json!(went), case["went"], "case {i}: {case}");
        assert_eq!(world.state.into_inner(), case["after"], "case {i}: {case}");
        *seen
            .entry((case["name"].as_str().unwrap().to_owned(), went))
            .or_default() += 1;
    }
    // Every shape of entry both goes and stays somewhere in the vectors.
    for name in [
        "message",
        "message_unnamed",
        "message_unread",
        "welcome_invite",
        "welcome_knock",
        "welcome_unnamed",
        "welcome_unread",
    ] {
        assert!(seen.contains_key(&(name.to_owned(), true)), "{name} goes");
        assert!(seen.contains_key(&(name.to_owned(), false)), "{name} stays");
    }
    log_hygiene::check(
        &vectors,
        &["journal_entry_unsettled", "message_failed_unreported"],
    );
}
