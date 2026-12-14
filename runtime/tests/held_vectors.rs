//! Contract vector `testdata/runtime-held.json`: held-message expiry
//! (`held::expire_held`, `held::drop_hold`, `held::set_aside`) makes the
//! calls the Python
//! runtime's `Engine.expire_held` makes, in order, transactions included,
//! and leaves each item with the same status (ADR-011). The Python side is
//! `daemon/tests/test_runtime_vectors.py`.

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::path::Path;

use agentconnect_runtime::held::{self, Held, Holding};
use agentconnect_runtime::inbound::{BoxFuture, CORRUPT_ROW, Failure, Kind};
use agentconnect_runtime::json_object;
use agentconnect_runtime::pyjson::{self, Json};
use agentconnect_runtime::store::held::HeldPartial;
use serde_json::{Value, json};

/// The Python generator's stand-in engine.
struct Engine<'a> {
    case: &'a Value,
    calls: RefCell<Vec<String>>,
    status: RefCell<BTreeMap<String, String>>,
    inbox: RefCell<BTreeMap<String, String>>,
}

impl Engine<'_> {
    fn call(&self, line: String) -> Result<(), Failure> {
        let mut calls = self.calls.borrow_mut();
        calls.push(line);
        let at = Some(calls.len() as u64 - 1);
        // A failure that may pass; a row the store can't read; a bug.
        for (key, kind, reason) in [
            ("fail_at", Kind::Transient, "injected"),
            ("fails_at", Kind::Fails, CORRUPT_ROW),
            ("bug_at", Kind::Fails, "LockOrder"),
        ] {
            if self.case[key].as_u64() == at {
                return Err(Failure {
                    kind,
                    group_id: None,
                    reason: reason.into(),
                });
            }
        }
        Ok(())
    }

    fn listed(&self, key: &str, value: &str) -> bool {
        self.case[key]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v == value)
    }
}

fn held_of(v: &Value) -> Held {
    Held {
        hold_id: v["hold_id"].as_str().unwrap().into(),
        group_id: v["group_id"].as_str().unwrap().into(),
        direction: v["direction"].as_str().unwrap().into(),
        sender: v["sender"].as_str().unwrap().into(),
        msg_id: v["msg_id"].as_str().unwrap().into(),
        kind: v["kind"].as_str().unwrap().into(),
        size: v["size"].as_i64().unwrap(),
        task_id: v["task_id"].as_str().map(str::to_owned),
        inbox_seq: v["inbox_seq"].as_i64(),
        expires_at: v["expires_at"].as_i64().unwrap(),
    }
}

/// What the Python stand-in's row that can't be read has: the listed
/// columns it names, and its inbox row.
fn partial_of(v: &Value) -> HeldPartial {
    let listed = ["hold_id", "group_id", "direction", "msg_id"]
        .into_iter()
        .filter_map(|k| {
            let value = v.get(k)?.as_str()?;
            Some((k.to_owned(), Json::String(value.into())))
        })
        .collect();
    HeldPartial {
        hold_id: v["hold_id"].as_str().unwrap().into(),
        listed,
        inbox_seq: v["inbox_seq"].as_i64(),
    }
}

impl Holding for Engine<'_> {
    fn now(&self) -> i64 {
        self.case["now"].as_i64().unwrap()
    }

    fn in_transaction(
        &self,
        body: &mut dyn FnMut() -> Result<Vec<Json>, Failure>,
    ) -> Result<Vec<Json>, Failure> {
        self.calls.borrow_mut().push("tx".into());
        let saved = (self.status.borrow().clone(), self.inbox.borrow().clone());
        match body() {
            Ok(events) => {
                self.calls.borrow_mut().push("commit".into());
                Ok(events)
            }
            Err(failure) => {
                *self.status.borrow_mut() = saved.0;
                *self.inbox.borrow_mut() = saved.1;
                self.calls.borrow_mut().push("rollback".into());
                Err(failure)
            }
        }
    }

    fn held_items(&self) -> Result<Vec<Held>, Failure> {
        self.call("held_items".into())?;
        let status = self.status.borrow();
        Ok(self.case["items"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|i| status[i["hold_id"].as_str().unwrap()] == "pending")
            .map(held_of)
            .collect())
    }

    fn held_read(&self) -> Result<(Vec<Held>, Vec<HeldPartial>), Failure> {
        self.call("held_read".into())?;
        let status = self.status.borrow();
        let pending = |i: &&Value| status[i["hold_id"].as_str().unwrap()] == "pending";
        let items = self.case["items"].as_array().unwrap().iter();
        let unreadable = self.case["unreadable"].as_array().unwrap().iter();
        Ok((
            items.filter(pending).map(held_of).collect(),
            unreadable.filter(pending).map(partial_of).collect(),
        ))
    }

    fn set_held_status(&self, hold_id: &str, status: &str) -> Result<bool, Failure> {
        self.call(format!("set_held_status:{hold_id}:{status}"))?;
        let mut all = self.status.borrow_mut();
        if all[hold_id] != "pending" || self.listed("decided_elsewhere", hold_id) {
            return Ok(false);
        }
        all.insert(hold_id.into(), status.into());
        Ok(true)
    }

    fn inbox_state(&self, seq: i64) -> Result<Option<String>, Failure> {
        self.call(format!("inbox_row:{seq}"))?;
        Ok(self.inbox.borrow().get(&seq.to_string()).cloned())
    }

    fn set_inbox_state(&self, seq: i64, state: &str) -> Result<(), Failure> {
        self.call(format!("set_inbox_state:{seq}:{state}"))?;
        self.inbox
            .borrow_mut()
            .insert(seq.to_string(), state.into());
        Ok(())
    }

    fn reject_task(&self, group_id: &str, sender: &str, task_id: &str) -> Result<(), Failure> {
        self.call(format!("decide_task:{group_id}:{sender}:{task_id}:False"))
    }

    fn audit(&self, item: &Held, decision: &str) -> Result<(), Failure> {
        self.call(format!(
            "audit:{}:{}:{}:{}:{}:{}:{decision}",
            item.group_id, item.direction, item.sender, item.msg_id, item.kind, item.size
        ))
    }

    fn record(
        &self,
        group_id: Option<&str>,
        kind: &str,
        cause: &str,
        data: &Json,
    ) -> Result<Option<Json>, Failure> {
        // Unsorted: the event's text keeps the Python's key order.
        self.call(format!(
            "record:{}:{kind}:{cause}:{}",
            group_id.unwrap_or("None"),
            pyjson::dumps(data)
        ))?;
        if self.listed("known_events", cause) {
            return Ok(None);
        }
        Ok(Some(json_object! {"kind": kind, "cause": cause}))
    }

    fn wake(&self) {
        self.calls.borrow_mut().push("wake".into());
    }

    fn checkpoint(&self) {
        self.calls.borrow_mut().push("checkpoint".into());
    }

    fn notify<'a>(&'a self, event: &'a Json) -> BoxFuture<'a, Result<(), Failure>> {
        let text = |key: &str| match event.get(key) {
            Some(Json::String(s)) => s.clone(),
            other => panic!("{key}: {other:?}"),
        };
        let result = self.call(format!("notify:{}:{}", text("kind"), text("cause")));
        Box::pin(async move { result })
    }
}

fn block_on<T>(f: impl std::future::Future<Output = T>) -> T {
    tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap()
        .block_on(f)
}

#[test]
fn held_items_expire_as_the_python_expires_them() {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../testdata/runtime-held.json");
    let v: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    let cases = v["cases"].as_array().unwrap();
    assert!(cases.len() >= 200);
    let mut failures = 0;
    for case in cases {
        let status = case["items"]
            .as_array()
            .unwrap()
            .iter()
            .chain(case["unreadable"].as_array().unwrap())
            .map(|i| {
                (
                    i["hold_id"].as_str().unwrap().to_owned(),
                    "pending".to_owned(),
                )
            })
            .collect();
        let inbox = case["inbox"]
            .as_object()
            .unwrap()
            .iter()
            .map(|(k, v)| (k.clone(), v.as_str().unwrap().to_owned()))
            .collect();
        let engine = Engine {
            case,
            calls: RefCell::default(),
            status: RefCell::new(status),
            inbox: RefCell::new(inbox),
        };
        let result = block_on(held::expire_held(&engine));
        assert_eq!(json!(engine.calls.into_inner()), case["calls"], "{case}");
        assert_eq!(
            json!(engine.status.into_inner()),
            case["status_after"],
            "{case}"
        );
        assert_eq!(result.is_err(), case["failed"].as_bool().unwrap(), "{case}");
        failures += usize::from(result.is_err());
    }
    assert!(failures > 5, "{failures}");
    let set_aside = |kind: &str| {
        let marker = format!(r#""failure": "{kind}""#);
        cases
            .iter()
            .filter(|c| {
                c["calls"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|l| l.as_str().unwrap().contains(&marker))
            })
            .count()
    };
    assert!(
        set_aside("unreadable") > 5,
        "rows that can't be read set aside"
    );
    assert!(set_aside("fails") > 2, "drops that fail for good set aside");
}

/// Only a row the store can't read is set aside, never a bug: a drop that
/// fails with a lock-order bug (a failure that fails alone, but no corrupt
/// row) leaves the item pending, records no `held_set_aside`, and the pass
/// answers it, so the next pass tries the item again.
#[test]
fn a_drop_that_meets_a_bug_is_never_set_aside() {
    let case = json!({
        "now": 100,
        "items": [{
            "hold_id": "h1", "group_id": "g", "direction": "out", "sender": "ac:v0:me",
            "msg_id": "m1", "kind": "a2a.message", "size": 1, "task_id": null,
            "inbox_seq": null, "expires_at": 50,
        }],
        "unreadable": [],
        "inbox": {},
        "decided_elsewhere": [],
        "known_events": [],
        // held_read, tx, then the drop's first store call.
        "bug_at": 2,
    });
    let engine = Engine {
        case: &case,
        calls: RefCell::default(),
        status: RefCell::new([("h1".to_owned(), "pending".to_owned())].into()),
        inbox: RefCell::default(),
    };
    let failed = block_on(held::expire_held(&engine)).unwrap_err();
    assert_eq!(
        (failed.kind, failed.reason.as_str()),
        (Kind::Fails, "LockOrder")
    );
    assert_eq!(engine.status.borrow()["h1"], "pending");
    let calls = engine.calls.into_inner();
    assert!(
        !calls
            .iter()
            .any(|c| c.contains("held_set_aside") || c.contains(":failed")),
        "{calls:?}"
    );
}
