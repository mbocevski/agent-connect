//! Contract vector `testdata/runtime-settle.json`: a frame's bare record
//! (`settle::fail_bare`), the replay's (`journal::fail_entry_bare`) and a
//! recorded message's settling (`settle::settle_recorded`), alone and in
//! turn as a redelivery and a replay race after a reconnect, leave the
//! stand-in world as the Python runtime's `Engine._fail_bare`,
//! `_fail_entry_bare` and `_settle_recorded` do: a Welcome the core joined
//! is never consumed without its group (ADR-011). The Python side is
//! `daemon/tests/test_runtime_vectors.py`.

use std::cell::RefCell;
use std::collections::HashSet;
use std::path::Path;

use agentconnect_core::encoding::{b64, b64_decode};
use agentconnect_runtime::inbound::BoxFuture;
use agentconnect_runtime::journal::{self, Bare, Write};
use agentconnect_runtime::settle::{self, Settle};
use serde_json::{Value, json};

#[path = "common/log_hygiene.rs"]
mod log_hygiene;

fn block_on<T>(f: impl std::future::Future<Output = T>) -> T {
    tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap()
        .block_on(f)
}

/// A journal entry as the vectors give it.
#[derive(Clone)]
struct Entry {
    key: String,
    welcome: bool,
    group_id: Vec<u8>,
    context: Vec<u8>,
}

/// The Python generator's stand-in world.
struct World {
    fails: RefCell<HashSet<String>>,
    state: RefCell<Value>,
    entry: Entry,
    /// The ended group's leave after a mismatch is under way.
    leaving: bool,
}

impl World {
    fn fail(&self, op: &str) -> Result<(), String> {
        if self.fails.borrow().contains(op) {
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
        }
        Ok(())
    }

    fn pending_now(&self) -> bool {
        self.state.borrow()["journal"]
            .as_array()
            .unwrap()
            .iter()
            .any(|k| k == self.entry.key.as_str())
    }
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
        state["consumed"]
            .as_array_mut()
            .unwrap()
            .push(json!([key, group_id.map(b64)]));
        Ok(())
    }

    fn forget_join_secrets(&self) -> Result<(), String> {
        self.fail("forget")?;
        let mut state = self.state.borrow_mut();
        state["forgets"] = json!(state["forgets"].as_i64().unwrap() + 1);
        Ok(())
    }
}

impl Settle for World {
    fn pending(&self) -> Result<Vec<Entry>, String> {
        self.fail("pending")?;
        Ok(if self.pending_now() {
            vec![self.entry.clone()]
        } else {
            Vec::new()
        })
    }

    fn group_status(&self, group_id: &str) -> Option<String> {
        self.state.borrow()["groups"]
            .get(group_id)
            .map(|g| g["status"].as_str().unwrap().to_owned())
    }

    fn kept_for_leave(&self, _: &str) -> bool {
        self.leaving
    }

    fn delete_group(&self, group_id: &[u8]) {
        if self.fail("delete").is_err() {
            return;
        }
        self.state.borrow_mut()["deleted"]
            .as_array_mut()
            .unwrap()
            .push(json!(b64(group_id)));
    }

    fn wake_delivery(&self) {
        let mut state = self.state.borrow_mut();
        state["wakes"] = json!(state["wakes"].as_i64().unwrap() + 1);
    }

    fn ack<'a>(&'a self, msg_id: &'a str) -> BoxFuture<'a, ()> {
        self.state.borrow_mut()["acked"]
            .as_array_mut()
            .unwrap()
            .push(json!(msg_id));
        Box::pin(async {})
    }
}

#[test]
fn settling_leaves_what_the_python_runtime_leaves() {
    log_hygiene::capture();
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../testdata/runtime-settle.json");
    let vectors: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    let cases = vectors["cases"].as_array().unwrap();
    assert!(cases.len() > 250);
    for case in cases {
        let name = case["name"].as_str().unwrap();
        let e = &case["entry"];
        let world = World {
            fails: RefCell::default(),
            state: RefCell::new(case["before"].clone()),
            leaving: case["start"]["leaving"].as_bool().unwrap_or(false),
            entry: Entry {
                key: e["key"].as_str().unwrap().to_owned(),
                welcome: e["welcome"].as_bool().unwrap(),
                group_id: b64_decode(e["group_id"].as_str().unwrap(), "group").unwrap(),
                context: e["context"].as_str().unwrap().as_bytes().to_vec(),
            },
        };
        let env = &case["env"];
        for (i, step) in case["steps"].as_array().unwrap().iter().enumerate() {
            *world.fails.borrow_mut() = step["fails"]
                .as_array()
                .unwrap()
                .iter()
                .map(|f| f.as_str().unwrap().to_owned())
                .collect();
            let answer = match step["op"].as_str().unwrap() {
                "fail_bare" => json!(block_on(settle::fail_bare(&world, env))),
                "fail_entry_bare" if world.pending_now() => {
                    json!(block_on(journal::fail_entry_bare(&world, &world.entry)))
                }
                "fail_entry_bare" => json!("skipped"),
                _ => {
                    block_on(settle::settle_recorded(&world, env));
                    Value::Null
                }
            };
            world.fails.borrow_mut().clear();
            assert_eq!(answer, step["answer"], "{name}, step {i}: {case}");
            assert_eq!(
                *world.state.borrow(),
                step["after"],
                "{name}, step {i}: {case}"
            );
        }
    }
    log_hygiene::check(
        &vectors,
        &[
            "inbound_unsettled",
            "journal_entry_unsettled",
            "message_failed_unreported",
            "welcome_settle_deferred",
        ],
    );
}
