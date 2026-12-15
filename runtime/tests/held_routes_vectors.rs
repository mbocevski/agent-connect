//! Contract vector `testdata/runtime-held-routes.json`: the human's
//! held-message routes and holding (`held::hold`, `held_messages`,
//! `held_message`, `approve_message`, `reject_message`,
//! `drop_group_holds`) answer, call and store what the Python runtime's
//! `Engine` methods do, step by step through scripted stories on the same
//! copy of the data-directory fixture: the same answers and refusals, the
//! same calls outside the store, in order, the same events to notify, and
//! the same `held` rows. The Python side is
//! `daemon/tests/test_held_vectors.py`.

use std::cell::RefCell;
use std::path::{Path, PathBuf};

use agentconnect_runtime::data_dir::{DB_KEY, DataDir};
use agentconnect_runtime::held::{self, Held, HeldRoutes, Holding, RouteError, ToHold};
use agentconnect_runtime::inbound::{BoxFuture, Failure, Kind};
use agentconnect_runtime::platform::{KeyStore, MemoryKeyStore, SqlCipherStorage, SqlValue, Tx};
use agentconnect_runtime::pyjson::{self, Json};
use agentconnect_runtime::store::Store;
use agentconnect_runtime::store::held::{self as held_store, HeldPartial, HeldRow};
use agentconnect_runtime::tokens::HumanDigest;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

const ME: &str = "ac:v0:me";
const MY_INSTANCE: &str = "i-me";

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

fn failed(e: impl std::fmt::Display) -> Failure {
    Failure {
        kind: Kind::Fails,
        group_id: None,
        reason: e.to_string(),
    }
}

/// The Python stand-in engine: the real store, the scenario's world, and
/// every effect outside the store written to `calls`.
struct Engine<'a> {
    store: &'a Store<SqlCipherStorage>,
    world: RefCell<Value>,
    calls: RefCell<Vec<Value>>,
    /// The events handed to the adapters (expiry's).
    notified: RefCell<Vec<Json>>,
    /// Fail `release_inbound` (a store failure inside an approval).
    fail_release: bool,
}

impl Engine<'_> {
    fn call(&self, call: Value) {
        self.calls.borrow_mut().push(call);
    }

    fn read<T>(
        &self,
        f: impl FnOnce(&mut dyn Tx) -> Result<T, agentconnect_runtime::platform::StorageError>,
    ) -> Result<T, Failure> {
        let mut f = Some(f);
        self.store
            .transaction(|tx| (f.take().unwrap())(tx))
            .map_err(failed)
    }
}

fn held_of(r: &HeldRow) -> Held {
    Held {
        hold_id: r.hold_id.clone(),
        group_id: r.group_id.clone(),
        direction: r.direction.clone(),
        sender: r.sender.clone(),
        msg_id: r.msg_id.clone(),
        kind: r.kind.clone(),
        size: r.size,
        task_id: r.task_id.clone(),
        inbox_seq: r.inbox_seq,
        expires_at: r.expires_at,
    }
}

impl Holding for Engine<'_> {
    fn now(&self) -> i64 {
        self.world.borrow()["now"].as_i64().unwrap()
    }

    // Each store call is its own transaction here: the scenarios have no
    // failure to roll back (the rollback test below injects one).
    fn in_transaction(
        &self,
        body: &mut dyn FnMut() -> Result<Vec<Json>, Failure>,
    ) -> Result<Vec<Json>, Failure> {
        // A decision another call commits between the route's check and
        // this transaction, as the Python stand-in applies it.
        let decided = std::mem::take(&mut self.world.borrow_mut()["decided_elsewhere"]);
        self.world.borrow_mut()["decided_elsewhere"] = json!({});
        for (hold_id, first) in decided.as_object().into_iter().flatten() {
            let first = first.as_str().unwrap();
            self.read(|tx| held_store::set_held_status(tx, hold_id, first))?;
        }
        body()
    }

    fn held_items(&self) -> Result<Vec<Held>, Failure> {
        let rows = self.read(|tx| held_store::held_items(tx, "pending"))?;
        Ok(rows.iter().map(held_of).collect())
    }

    fn held_read(&self) -> Result<(Vec<Held>, Vec<HeldPartial>), Failure> {
        let read = self.read(|tx| held_store::held_read(tx, "pending"))?;
        Ok((read.rows.iter().map(held_of).collect(), read.unreadable))
    }

    fn set_held_status(&self, hold_id: &str, status: &str) -> Result<bool, Failure> {
        self.read(|tx| held_store::set_held_status(tx, hold_id, status))
    }

    fn inbox_state(&self, seq: i64) -> Result<Option<String>, Failure> {
        let world = self.world.borrow();
        Ok(world["inbox"]
            .get(seq.to_string())
            .map(|row| row["state"].as_str().unwrap().to_owned()))
    }

    fn set_inbox_state(&self, seq: i64, state: &str) -> Result<(), Failure> {
        self.call(json!(["set_inbox_state", seq, state]));
        self.world.borrow_mut()["inbox"][seq.to_string()]["state"] = json!(state);
        Ok(())
    }

    fn reject_task(&self, group_id: &str, sender: &str, task_id: &str) -> Result<(), Failure> {
        self.call(json!(["decide_task", group_id, sender, task_id, false]));
        Ok(())
    }

    fn audit(&self, item: &Held, decision: &str) -> Result<(), Failure> {
        self.call(json!([
            "audit",
            item.group_id,
            item.direction,
            item.sender,
            item.msg_id,
            item.kind,
            item.size,
            decision
        ]));
        Ok(())
    }

    fn record(
        &self,
        group_id: Option<&str>,
        kind: &str,
        cause: &str,
        data: &Json,
    ) -> Result<Option<Json>, Failure> {
        self.call(json!([
            "record",
            group_id,
            kind,
            cause,
            pyjson::dumps(data)
        ]));
        Ok(Some(one("recorded", Json::String(cause.into()))))
    }

    fn wake(&self) {
        self.call(json!(["wake"]));
    }

    fn checkpoint(&self) {
        self.call(json!(["checkpoint"]));
    }

    fn notify<'a>(&'a self, event: &'a Json) -> BoxFuture<'a, Result<(), Failure>> {
        // Expiry's; the routes hand their events back.
        self.notified.borrow_mut().push(event.clone());
        Box::pin(std::future::ready(Ok(())))
    }
}

impl HeldRoutes for Engine<'_> {
    fn held_row(&self, hold_id: &str) -> Result<Option<HeldRow>, Failure> {
        self.read(|tx| held_store::held(tx, hold_id))
    }

    fn held_rows(&self) -> Result<Vec<HeldRow>, Failure> {
        self.read(|tx| held_store::held_items(tx, "pending"))
    }

    fn held_status(&self, hold_id: &str) -> Result<Option<String>, Failure> {
        self.read(|tx| held_store::held_status(tx, hold_id))
    }

    fn set_aside_rows(&self) -> Result<Vec<HeldPartial>, Failure> {
        self.read(|tx| held_store::held_listed(tx, "failed"))
    }

    fn add_held(&self, item: &HeldRow) -> Result<(), Failure> {
        self.read(|tx| held_store::add_held(tx, item))
    }

    fn approval_ttl(&self, _group_id: &str) -> Result<i64, Failure> {
        Ok(self.world.borrow()["ttl"].as_i64().unwrap())
    }

    fn group_active(&self, group_id: &str) -> Result<bool, Failure> {
        Ok(self.world.borrow()["groups"].get(group_id) == Some(&json!("active")))
    }

    fn inbox_inner(&self, seq: i64) -> Result<Option<Json>, Failure> {
        let world = self.world.borrow();
        Ok(world["inbox"]
            .get(seq.to_string())
            .map(|row| Json::from(&row["inner"])))
    }

    fn release_inbound(&self, item: &HeldRow) -> Result<(), Failure> {
        if self.fail_release {
            return Err(failed("injected"));
        }
        self.call(json!(["release", item.hold_id]));
        let inner = Json::Object(vec![(
            "released".into(),
            Json::String(item.hold_id.clone()),
        )]);
        self.call(json!([
            "transcribe",
            item.group_id,
            "in",
            item.sender,
            item.msg_id,
            pyjson::dumps(&inner)
        ]));
        Ok(())
    }

    fn enqueue_send(&self, group_id: &str, payload: &Json) -> Result<(), Failure> {
        self.call(json!(["enqueue", group_id, pyjson::dumps(payload)]));
        let msg_id = payload.get("msg_id").map(Value::from).unwrap_or_default();
        let inner = payload.get("inner").cloned().unwrap_or(Json::Null);
        self.call(json!([
            "transcribe",
            group_id,
            "out",
            ME,
            msg_id,
            pyjson::dumps(&inner)
        ]));
        Ok(())
    }

    fn approve_task(&self, group_id: &str, sender: &str, task_id: &str) -> Result<(), Failure> {
        self.call(json!(["decide_task", group_id, sender, task_id, true]));
        Ok(())
    }

    fn released(&self) {
        self.call(json!(["released"]));
        self.call(json!(["wake"]));
    }
}

fn one(key: &str, value: Json) -> Json {
    Json::Object(vec![(key.into(), value)])
}

/// `{"ok": ...}` or `{"error": [code, message]}`, as the Python records it.
fn answer(r: Result<Json, RouteError>) -> Json {
    match r {
        Ok(v) => one("ok", v),
        Err(RouteError::Refused(e)) => one(
            "error",
            Json::Array(vec![Json::String(e.code), Json::String(e.message)]),
        ),
        Err(RouteError::Failed(f)) => panic!("{f:?}"),
    }
}

/// Run one step; its answer and the events to notify.
fn run(h: &Engine<'_>, op: &str, args: &Value, ordered: &Json) -> (Json, Vec<Json>) {
    let digest = HumanDigest::for_tests("human token");
    let human = digest.admit("human token").unwrap();
    let s = |k: &str| args[k].as_str().unwrap().to_owned();
    let ordered_arg = |k: &str| ordered.get("args").and_then(|a| a.get(k)).unwrap().clone();
    match op {
        "hold_in" => {
            let inner = ordered_arg("inner");
            let m = ToHold {
                group_id: &s("group_id"),
                direction: "in",
                inner: &inner,
                sender: &s("sender"),
                instance: &s("instance"),
                msg_id: &s("msg_id"),
                size: args["size"].as_i64().unwrap(),
                inbox_seq: args["inbox_seq"].as_i64(),
                payload: None,
            };
            (one("ok", Json::Null), held::hold(h, &m).unwrap())
        }
        "hold_out" => {
            let payload = ordered_arg("payload");
            let inner = payload.get("inner").unwrap().clone();
            let msg_id = args["payload"]["msg_id"].as_str().unwrap();
            let m = ToHold {
                group_id: &s("group_id"),
                direction: "out",
                inner: &inner,
                sender: ME,
                instance: MY_INSTANCE,
                msg_id,
                size: args["size"].as_i64().unwrap(),
                inbox_seq: None,
                payload: Some(&payload),
            };
            (one("ok", Json::Null), held::hold(h, &m).unwrap())
        }
        "held_messages" => {
            let direction = args["direction"].as_str();
            let r = held::held_messages(h, &human, direction).map(Json::Array);
            (answer(r), Vec::new())
        }
        "held_message" => (
            answer(held::held_message(h, &human, &s("hold_id"))),
            Vec::new(),
        ),
        "approve" | "reject" => {
            let r = if op == "approve" {
                held::approve_message(h, &human, &s("hold_id"))
            } else {
                held::reject_message(h, &human, &s("hold_id"))
            };
            match r {
                Ok(done) => (one("ok", done.answer), done.events),
                Err(e) => (answer(Err(e)), Vec::new()),
            }
        }
        "drop_group" => (
            one("ok", Json::Null),
            held::drop_group_holds(h, &s("group_id")).unwrap(),
        ),
        "corrupt" => {
            // A row no reader can interpret, written as the Python step does.
            let sql = format!("UPDATE held SET {} = ? WHERE hold_id = ?", s("column"));
            let args = [SqlValue::Text(s("value")), SqlValue::Text(s("hold_id"))];
            h.store
                .transaction(|tx| tx.execute(&sql, &args).map(drop))
                .unwrap();
            (one("ok", Json::Null), Vec::new())
        }
        "expire" => {
            let r = tokio::runtime::Builder::new_current_thread()
                .build()
                .unwrap()
                .block_on(held::expire_held(h));
            assert!(r.is_ok(), "{r:?}");
            let events = std::mem::take(&mut *h.notified.borrow_mut());
            (one("ok", Json::Null), events)
        }
        other => panic!("unknown op {other}"),
    }
}

fn held_rows(store: &Store<SqlCipherStorage>) -> Value {
    store
        .transaction(|tx| {
            let rows = tx.query("SELECT * FROM held ORDER BY hold_id", &[])?;
            Ok(Value::Array(
                rows.iter()
                    .map(|r| {
                        Value::Array(
                            r.iter()
                                .map(|c| match c {
                                    SqlValue::Null => Value::Null,
                                    SqlValue::Integer(n) => json!(n),
                                    SqlValue::Text(t) => json!(t),
                                    other => panic!("{other:?}"),
                                })
                                .collect(),
                        )
                    })
                    .collect(),
            ))
        })
        .unwrap()
}

#[test]
fn the_held_routes_do_what_the_python_does_step_by_step() {
    let text = std::fs::read_to_string(testdata("runtime-held-routes.json")).unwrap();
    let v: Value = serde_json::from_str(&text).unwrap();
    let ordered = pyjson::loads(text.as_bytes(), 64).unwrap();
    let Some(Json::Array(scenarios_ordered)) = ordered.get("scenarios").cloned() else {
        panic!("no scenarios");
    };
    let scenarios = v["scenarios"].as_array().unwrap();
    assert!(scenarios.len() >= 4);
    for (scenario, scenario_ordered) in scenarios.iter().zip(&scenarios_ordered) {
        let name = scenario["name"].as_str().unwrap();
        let Some(Json::Array(steps_ordered)) = scenario_ordered.get("steps").cloned() else {
            panic!("no steps");
        };
        let (_dir, store) = open();
        let host = Engine {
            store: &store,
            world: RefCell::new(Value::Null),
            calls: RefCell::new(Vec::new()),
            notified: RefCell::new(Vec::new()),
            fail_release: false,
        };
        let mut rows = json!([]);
        for (i, step) in scenario["steps"].as_array().unwrap().iter().enumerate() {
            if let Some(w) = step.get("world") {
                *host.world.borrow_mut() = w.clone();
            }
            if let Some(h) = step.get("held") {
                rows = h.clone();
            }
            let op = step["op"].as_str().unwrap();
            let (result, events) = run(&host, op, &step["args"], &steps_ordered[i]);
            let at = format!("{name} step {i} ({op} {})", step["args"]);
            // In the Python's key order, as the vectors' text has it.
            let want = |k: &str| steps_ordered[i].get(k).cloned().unwrap();
            assert_eq!(result, want("result"), "{at}: result");
            let calls = std::mem::take(&mut *host.calls.borrow_mut());
            assert_eq!(Value::from(calls), step["calls"], "{at}: calls");
            assert_eq!(Json::Array(events), want("events"), "{at}: events");
            assert_eq!(held_rows(&store), rows, "{at}: held rows");
        }
    }
}

/// An approval whose release fails hands back nothing: no events, and the
/// delivery isn't woken (`released` isn't called), so a message never
/// leaves before its approval commits.
#[test]
fn an_approval_that_fails_releases_nothing() {
    let (_dir, store) = open();
    let host = Engine {
        store: &store,
        world: RefCell::new(json!({
            "now": 100, "ttl": 60,
            "inbox": {"7": {"inner": {"kind": "a2a.message"}, "state": "held"}},
            "groups": {"g": "active"},
            "decided_elsewhere": {},
        })),
        calls: RefCell::new(Vec::new()),
        notified: RefCell::new(Vec::new()),
        fail_release: true,
    };
    let inner = Json::Object(vec![("kind".into(), Json::String("a2a.message".into()))]);
    let m = ToHold {
        group_id: "g",
        direction: "in",
        inner: &inner,
        sender: "ac:v0:alice",
        instance: "i-a",
        msg_id: "m",
        size: 1,
        inbox_seq: Some(7),
        payload: None,
    };
    held::hold(&host, &m).unwrap();
    host.calls.borrow_mut().clear();
    let digest = HumanDigest::for_tests("human token");
    let human = digest.admit("human token").unwrap();
    let id = held::hold_id("g", "in", "m");
    let r = held::approve_message(&host, &human, &id);
    assert!(matches!(r, Err(RouteError::Failed(_))), "{r:?}");
    assert!(
        !host.calls.borrow().iter().any(|c| c[0] == "released"),
        "{:?}",
        host.calls.borrow()
    );
}

/// A hold id names one (group, direction, message id): a stored row with
/// the same id that names another is refused, so a message can never take
/// over another's hold.
#[test]
fn a_hold_id_taken_by_another_message_is_refused() {
    let (_dir, store) = open();
    let host = Engine {
        store: &store,
        world: RefCell::new(json!({
            "now": 100, "ttl": 60, "inbox": {}, "groups": {}, "decided_elsewhere": {}
        })),
        calls: RefCell::new(Vec::new()),
        notified: RefCell::new(Vec::new()),
        fail_release: false,
    };
    let id = held::hold_id("g", "in", "m");
    let squatter = HeldRow {
        hold_id: id,
        group_id: "g".into(),
        direction: "in".into(),
        sender: "ac:v0:mallory".into(),
        instance: String::new(),
        msg_id: "other".into(),
        kind: "a2a.message".into(),
        size: 1,
        task_id: None,
        inbox_seq: None,
        payload: None,
        created_at: 0,
        expires_at: 1000,
        status: "pending".into(),
    };
    host.add_held(&squatter).unwrap();
    let inner = Json::Object(Vec::new());
    let m = ToHold {
        group_id: "g",
        direction: "in",
        inner: &inner,
        sender: "ac:v0:alice",
        instance: "i-a",
        msg_id: "m",
        size: 1,
        inbox_seq: None,
        payload: None,
    };
    let e = held::hold(&host, &m).unwrap_err();
    assert_eq!(e.reason, "hold_id_taken");
}

/// A host whose every store call is on one transaction the test owns, as
/// the node's are on the message's: `in_transaction` is a savepoint on it,
/// and `record` can be made to fail (a write after the hold's).
struct Shared<'a> {
    tx: RefCell<&'a mut dyn Tx>,
    fail_record: bool,
}

impl Shared<'_> {
    fn on<T>(
        &self,
        f: impl FnOnce(&mut dyn Tx) -> Result<T, agentconnect_runtime::platform::StorageError>,
    ) -> Result<T, Failure> {
        let mut tx = self.tx.borrow_mut();
        f(&mut **tx).map_err(failed)
    }
}

impl Holding for Shared<'_> {
    fn now(&self) -> i64 {
        100
    }
    fn in_transaction(
        &self,
        body: &mut dyn FnMut() -> Result<Vec<Json>, Failure>,
    ) -> Result<Vec<Json>, Failure> {
        self.on(|tx| tx.execute("SAVEPOINT t", &[]).map(drop))?;
        let out = body();
        if out.is_err() {
            self.on(|tx| tx.execute("ROLLBACK TO t", &[]).map(drop))?;
        }
        self.on(|tx| tx.execute("RELEASE t", &[]).map(drop))?;
        out
    }
    fn held_items(&self) -> Result<Vec<Held>, Failure> {
        unreachable!()
    }
    fn held_read(&self) -> Result<(Vec<Held>, Vec<HeldPartial>), Failure> {
        unreachable!()
    }
    fn set_held_status(&self, _: &str, _: &str) -> Result<bool, Failure> {
        unreachable!()
    }
    fn inbox_state(&self, _: i64) -> Result<Option<String>, Failure> {
        unreachable!()
    }
    fn set_inbox_state(&self, _: i64, _: &str) -> Result<(), Failure> {
        unreachable!()
    }
    fn reject_task(&self, _: &str, _: &str, _: &str) -> Result<(), Failure> {
        unreachable!()
    }
    fn audit(&self, _: &Held, _: &str) -> Result<(), Failure> {
        unreachable!()
    }
    fn record(
        &self,
        _: Option<&str>,
        _: &str,
        cause: &str,
        _: &Json,
    ) -> Result<Option<Json>, Failure> {
        if self.fail_record {
            return Err(failed("injected"));
        }
        Ok(Some(one("recorded", Json::String(cause.into()))))
    }
    fn wake(&self) {}
    fn checkpoint(&self) {}
    fn notify<'a>(&'a self, _event: &'a Json) -> BoxFuture<'a, Result<(), Failure>> {
        unreachable!()
    }
}

impl HeldRoutes for Shared<'_> {
    fn held_row(&self, hold_id: &str) -> Result<Option<HeldRow>, Failure> {
        self.on(|tx| held_store::held(tx, hold_id))
    }
    fn held_rows(&self) -> Result<Vec<HeldRow>, Failure> {
        unreachable!()
    }
    fn held_status(&self, _: &str) -> Result<Option<String>, Failure> {
        unreachable!()
    }
    fn set_aside_rows(&self) -> Result<Vec<HeldPartial>, Failure> {
        unreachable!()
    }
    fn add_held(&self, item: &HeldRow) -> Result<(), Failure> {
        self.on(|tx| held_store::add_held(tx, item))
    }
    fn approval_ttl(&self, _: &str) -> Result<i64, Failure> {
        Ok(60)
    }
    fn group_active(&self, _: &str) -> Result<bool, Failure> {
        unreachable!()
    }
    fn inbox_inner(&self, _: i64) -> Result<Option<Json>, Failure> {
        unreachable!()
    }
    fn release_inbound(&self, _: &HeldRow) -> Result<(), Failure> {
        unreachable!()
    }
    fn enqueue_send(&self, _: &str, _: &Json) -> Result<(), Failure> {
        unreachable!()
    }
    fn approve_task(&self, _: &str, _: &str, _: &str) -> Result<(), Failure> {
        unreachable!()
    }
    fn released(&self) {}
}

/// A hold is written with its event or not at all: a failure recording
/// `message_held` (after the hold's row) leaves no held row in the caller's
/// transaction, which then commits.
#[test]
fn a_hold_that_fails_part_way_holds_nothing() {
    let (_dir, store) = open();
    let inner = Json::Object(vec![("kind".into(), Json::String("a2a.message".into()))]);
    let m = ToHold {
        group_id: "g",
        direction: "in",
        inner: &inner,
        sender: "ac:v0:alice",
        instance: "i-a",
        msg_id: "m",
        size: 1,
        inbox_seq: Some(7),
        payload: None,
    };
    let rows = |store: &Store<SqlCipherStorage>| {
        store
            .transaction(|tx| tx.query("SELECT hold_id FROM held", &[]))
            .unwrap()
            .len()
    };
    for fail_record in [true, false] {
        store
            .transaction(|tx| {
                let host = Shared {
                    tx: RefCell::new(tx),
                    fail_record,
                };
                assert_eq!(held::hold(&host, &m).is_err(), fail_record);
                Ok(())
            })
            .unwrap();
        // Nothing after the failure; the hold, without it (the control).
        assert_eq!(rows(&store), usize::from(!fail_record));
    }
}
