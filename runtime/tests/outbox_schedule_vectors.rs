//! Contract vector `testdata/runtime-outbox-schedule.json`: [`Scheduler`]
//! picks the same outbox row, at the same time, as the Python engine's own
//! methods do (`Engine._next_row`, `_app_messages_held`, `_postpone`, `_requeue`,
//! `_refused_for_now`, `_pause_outbox`, `_outbox_idle`), step by step over
//! the same store, with the same jitter draws: every answer and the whole
//! scheduling state after each step, to the last bit of every time. The
//! Python side is `daemon/tests/test_send_vectors.py`.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use agentconnect_runtime::data_dir::{DB_KEY, DataDir};
use agentconnect_runtime::outbox::{self as sched, Queue, Refused, Scheduler, State};
use agentconnect_runtime::platform::{KeyStore, MemoryKeyStore, SqlCipherStorage, StorageError};
use agentconnect_runtime::pyjson::{self, Json};
use agentconnect_runtime::store::Store;
use agentconnect_runtime::store::outbox::{self, OutboxRow, STORED_DEPTH};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

fn testdata(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../testdata")
        .join(name)
}

fn open() -> (tempfile::TempDir, Store<SqlCipherStorage>) {
    let dir = tempfile::tempdir().unwrap();
    for name in ["mls.sqlite3", "daemon.sqlite3"] {
        std::fs::copy(testdata("data-dir").join(name), dir.path().join(name)).unwrap();
    }
    let keys = MemoryKeyStore::new();
    keys.put(
        DB_KEY,
        &Sha256::digest(b"agentconnect/test/data-dir-db-key"),
    )
    .unwrap();
    let data = DataDir::open(dir.path(), &keys).unwrap();
    (dir, Store::new(data.daemon))
}

/// The store, the stale groups a step names, and the stand-in freshness:
/// a stale group holds its application messages, ceremony messages
/// excepted.
struct Host<'a> {
    store: &'a Store<SqlCipherStorage>,
    stale: BTreeSet<String>,
    /// The groups whose core holds a leave no commit has taken in.
    leaves: BTreeSet<String>,
}

impl Queue for Host<'_> {
    fn next(&self) -> Result<Option<OutboxRow>, StorageError> {
        self.store.transaction(|tx| outbox::next(tx))
    }

    fn lanes(&self) -> Result<Vec<(i64, Option<String>)>, StorageError> {
        self.store.transaction(|tx| outbox::lanes(tx))
    }

    fn row(&self, seq: i64) -> Result<Option<OutboxRow>, StorageError> {
        self.store.transaction(|tx| outbox::get(tx, seq))
    }

    fn stale(&self) -> Result<BTreeSet<String>, StorageError> {
        Ok(self.stale.clone())
    }

    fn holds(&self, row: &OutboxRow, _group_id: &str) -> bool {
        // A missing `sas` and a null one are the same to the Python side.
        row.kind == "app" && row.payload.get("sas").is_none_or(|s| *s == Json::Null)
    }

    /// The Python runtime leaves a built commit behind the messages.
    fn unconfirmed_commits(&self) -> Result<BTreeMap<String, i64>, StorageError> {
        Ok(BTreeMap::new())
    }

    fn awaits_commit(&self, group_id: &str) -> bool {
        self.leaves.contains(group_id)
    }

    /// The Python runtime gives up a message whose sender is behind.
    fn awaits_epoch(&self, _: &str, _: u64) -> bool {
        false
    }
}

fn state_json(s: &State) -> Value {
    let mut state = json!({
        "postponed": s.postponed.iter().map(|(seq, at)| json!([seq, at])).collect::<Vec<_>>(),
        "refusals": s.refusals.iter().map(|(seq, n)| json!([seq, n])).collect::<Vec<_>>(),
        "throttled_until": s.throttled_until,
        "app_gate": [s.app_gate.0, s.app_gate.1],
        "app_gate_ends": s.app_gate_ends,
    });
    if !s.awaiting.is_empty() {
        state["awaiting"] = json!(s.awaiting);
    }
    state
}

fn steps() -> Vec<Value> {
    let text = std::fs::read_to_string(testdata("runtime-outbox-schedule.json")).unwrap();
    let v: Value = serde_json::from_str(&text).unwrap();
    v["steps"].as_array().unwrap().clone()
}

#[test]
fn the_next_row_and_its_time_are_the_pythons() {
    let (_dir, store) = open();
    // The fixture's own rows are answered, as the Python side does first.
    store
        .transaction(|tx| {
            for r in outbox::in_state(tx, "queued")? {
                outbox::update(tx, r.seq, None, Some("done"))?;
            }
            Ok(())
        })
        .unwrap();
    let units: Arc<Mutex<VecDeque<f64>>> = Arc::default();
    let drawn = Arc::clone(&units);
    let mut scheduler = Scheduler::new(Box::new(move || {
        drawn
            .lock()
            .unwrap()
            .pop_front()
            .expect("a draw the Python made")
    }));
    let mut host = Host {
        store: &store,
        stale: BTreeSet::new(),
        leaves: BTreeSet::new(),
    };
    let (mut millis, mut connections, mut caught_up) = (1_735_689_600_000_i64, 0_u64, 0_u64);
    let steps = steps();
    assert!(steps.len() > 700);
    for (i, step) in steps.iter().enumerate() {
        let (op, a) = (step["op"].as_str().unwrap(), &step["args"]);
        *units.lock().unwrap() = step["units"]
            .as_array()
            .unwrap()
            .iter()
            .map(|u| u.as_f64().unwrap())
            .collect();
        #[allow(clippy::cast_precision_loss)] // as the Python divides
        let now = millis as f64 / 1000.0;
        let seq = || a["seq"].as_i64().unwrap();
        let result = match op {
            "enqueue" => {
                let payload: Json =
                    pyjson::loads(a["payload"].as_str().unwrap().as_bytes(), STORED_DEPTH).unwrap();
                let kind = a["kind"].as_str().unwrap();
                let group = a["group_id"].as_str();
                json!(
                    store
                        .transaction(|tx| outbox::enqueue(tx, kind, group, &payload, millis / 1000))
                        .unwrap()
                )
            }
            "next" => {
                // The Python runtime waits as long after every connection.
                // This one waits less after each in a row whose drain wasn't
                // handled, so the one before counts as handled here.
                let handled = caught_up.max(connections.saturating_sub(1));
                let row = scheduler
                    .next_row(&host, now, connections, handled)
                    .unwrap();
                json!(row.map(|r| r.seq))
            }
            "tick" => {
                millis += a["millis"].as_i64().unwrap();
                Value::Null
            }
            "postpone" => {
                scheduler.postpone(seq(), now);
                Value::Null
            }
            "requeue" => {
                if let Some(to) = store.transaction(|tx| outbox::requeue(tx, seq())).unwrap() {
                    scheduler.requeued(seq(), to, now);
                }
                Value::Null
            }
            "refused" => json!(
                match scheduler.refused(seq(), a["code"].as_str().unwrap()) {
                    Refused::Pause => "pause",
                    Refused::Postpone => "postpone",
                    Refused::Fail => "fail",
                }
            ),
            "finish" => {
                let done = a["done"].as_bool().unwrap();
                scheduler.finished(seq(), done);
                let state = if done { "done" } else { "failed" };
                store
                    .transaction(|tx| outbox::update(tx, seq(), None, Some(state)))
                    .unwrap();
                Value::Null
            }
            "connect" => {
                connections += 1;
                Value::Null
            }
            "caught_up" => {
                caught_up = connections;
                Value::Null
            }
            "stale" => {
                host.stale = step["stale"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|g| g.as_str().unwrap().to_owned())
                    .collect();
                Value::Null
            }
            "leaves" => {
                host.leaves = a["groups"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|g| g.as_str().unwrap().to_owned())
                    .collect();
                Value::Null
            }
            "await" => {
                scheduler.await_commit(a["group_id"].as_str().unwrap(), now);
                Value::Null
            }
            "pause" => {
                scheduler.pause(now);
                Value::Null
            }
            "due" => json!(scheduler.due(now)),
            // The Python side chose its next draws; they are in `units`.
            "force" => Value::Null,
            other => panic!("an unknown step: {other}"),
        };
        assert_eq!(result, step["result"], "step {i}: {op} {a}");
        assert!(units.lock().unwrap().is_empty(), "step {i}: draws left");
        assert_eq!(
            state_json(&scheduler.state()),
            step["state"],
            "step {i}: {op} {a}"
        );
        assert_eq!(millis, step["now_millis"].as_i64().unwrap());
    }
}

#[test]
fn the_vectors_reach_every_answer() {
    let steps = steps();
    let answered = |op: &str, f: &dyn Fn(&Value) -> bool| {
        steps.iter().any(|s| s["op"] == op && f(&s["result"]))
    };
    for code in ["pause", "postpone", "fail"] {
        assert!(answered("refused", &|r| *r == json!(code)), "{code}");
    }
    assert!(answered("due", &Value::is_null));
    assert!(answered("due", &Value::is_f64));
    assert!(answered("next", &Value::is_null));
    assert!(answered("next", &Value::is_i64));
    // The waits each happen: a postponed row, a pause, a stale group, the
    // wait for the drain.
    assert!(
        steps
            .iter()
            .any(|s| !s["state"]["postponed"].as_array().unwrap().is_empty())
    );
    assert!(
        steps
            .iter()
            .any(|s| s["state"]["app_gate_ends"].as_f64() > Some(0.0))
    );
    assert!(
        steps
            .iter()
            .any(|s| !s["stale"].as_array().unwrap().is_empty())
    );
    // A leave waits for its commit, and a row goes on meanwhile.
    assert!(steps.iter().any(|s| {
        s["op"] == "next" && s["result"].is_i64() && s["state"].get("awaiting").is_some()
    }));
    assert!(steps.iter().any(|s| {
        s["state"]["throttled_until"].as_f64().unwrap() * 1000.0 > s["now_millis"].as_f64().unwrap()
    }));
}

#[test]
fn the_outbox_constants_and_not_now_codes_are_the_pythons() {
    let text = std::fs::read_to_string(testdata("runtime-outbox-schedule.json")).unwrap();
    let v: Value = serde_json::from_str(&text).unwrap();
    let c = &v["constants"];
    assert_eq!(json!(sched::APP_HOLD_SECS), c["app_hold_secs"]);
    assert_eq!(json!(sched::COMMIT_RECHECK_SECS), c["commit_recheck_secs"]);
    assert_eq!(json!(sched::RATE_WINDOW_SECS), c["rate_window_secs"]);
    assert_eq!(json!(sched::MAX_COMMIT_ATTEMPTS), c["max_commit_attempts"]);
    assert_eq!(json!(sched::PAUSE_RELAY_ERRORS), c["pause"]);
    assert_eq!(json!(sched::WAIT_RELAY_ERRORS), c["wait"]);
    let table = c["retryable"].as_object().unwrap();
    assert!(table.len() > 10);
    for (code, want) in table {
        assert_eq!(json!(sched::retryable(code)), *want, "{code:?}");
    }
}
