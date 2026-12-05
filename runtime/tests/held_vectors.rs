//! Contract vector `testdata/runtime-held.json`: held-message expiry
//! (`held::expire_held`, `held::drop_hold`) makes the calls the Python
//! runtime's `Engine.expire_held` makes, in order, transactions included,
//! and leaves each item with the same status (ADR-011). The Python side is
//! `daemon/tests/test_runtime_vectors.py`.

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::path::Path;

use agentconnect_runtime::held::{self, Held, Holding};
use agentconnect_runtime::inbound::{BoxFuture, Failure, Kind};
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
        if self.case["fail_at"].as_u64() == Some(calls.len() as u64 - 1) {
            return Err(Failure {
                kind: Kind::Transient,
                group_id: None,
                reason: "injected".into(),
            });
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

/// Python's `json.dumps(data, sort_keys=True)`.
fn dumps_sorted(v: &Value) -> String {
    match v {
        Value::Object(map) => {
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort();
            let members: Vec<String> = keys
                .into_iter()
                .map(|k| format!("{}: {}", json!(k), dumps_sorted(&map[k])))
                .collect();
            format!("{{{}}}", members.join(", "))
        }
        other => other.to_string(),
    }
}

impl Holding for Engine<'_> {
    fn now(&self) -> i64 {
        self.case["now"].as_i64().unwrap()
    }

    fn in_transaction(
        &self,
        body: &mut dyn FnMut() -> Result<Vec<Value>, Failure>,
    ) -> Result<Vec<Value>, Failure> {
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
        group_id: &str,
        kind: &str,
        cause: &str,
        data: &Value,
    ) -> Result<Option<Value>, Failure> {
        self.call(format!(
            "record:{group_id}:{kind}:{cause}:{}",
            dumps_sorted(data)
        ))?;
        if self.listed("known_events", cause) {
            return Ok(None);
        }
        Ok(Some(json!({"kind": kind, "cause": cause})))
    }

    fn wake(&self) {
        self.calls.borrow_mut().push("wake".into());
    }

    fn notify<'a>(&'a self, event: &'a Value) -> BoxFuture<'a, Result<(), Failure>> {
        let result = self.call(format!(
            "notify:{}:{}",
            event["kind"].as_str().unwrap(),
            event["cause"].as_str().unwrap()
        ));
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
}
