use std::path::Path;

use serde_json::{Map, Value, json};

use super::super::failed::guard_failed;
use crate::inbound::Failure;
use crate::node::inbound::storage;
use crate::node::test_support::{Native, node, query};
use crate::platform::{SqlValue, Storage as _};
use crate::store::groups as groups_store;

fn execute(node: &Native, sql: &str, params: &[SqlValue]) {
    node.databases()
        .unwrap()
        .store()
        .transaction(|tx| tx.execute(sql, params))
        .unwrap();
}

/// A JSON value as the Python's `sqlite3` binds it.
fn bound(v: &Value) -> SqlValue {
    match v {
        Value::Null => SqlValue::Null,
        Value::Number(n) => SqlValue::Integer(n.as_i64().unwrap()),
        Value::String(s) => SqlValue::Text(s.clone()),
        other => panic!("not bound: {other}"),
    }
}

fn text_of(v: &SqlValue) -> Value {
    match v {
        SqlValue::Text(t) => serde_json::from_str(t).unwrap(),
        other => panic!("{other:?}"),
    }
}

/// Every `loop_guard` event's data, in order.
fn tripped(node: &Native) -> Vec<Value> {
    query(
        node,
        "SELECT data FROM events WHERE type = 'loop_guard' ORDER BY seq",
    )
    .iter()
    .map(|row| text_of(&row[0]))
    .collect()
}

/// Every queued `control.pause`'s inner, in order (the fixture's outbox
/// holds other rows).
fn queued(node: &Native) -> Vec<Value> {
    query(node, "SELECT payload FROM outbox ORDER BY rowid")
        .iter()
        .map(|row| text_of(&row[0])["inner"].clone())
        .filter(|inner| inner["kind"] == "control.pause")
        .collect()
}

/// The guard's keys for `group`, as the Python reads them.
fn keys(node: &Native, group: &str) -> Value {
    let mut out = Map::new();
    for key in ["loop_paused", "trigger_hop", "trigger_msg"] {
        let rows = query(
            node,
            &format!("SELECT value FROM kv WHERE key = '{key}/{group}'"),
        );
        let value = match rows.first().map(|r| &r[0]) {
            Some(SqlValue::Text(t)) => Value::String(t.clone()),
            None => Value::Null,
            other => panic!("{other:?}"),
        };
        out.insert(key.to_owned(), value);
    }
    Value::Object(out)
}

fn group_row(node: &Native, group: &str) -> crate::store::GroupRow {
    node.databases()
        .unwrap()
        .store()
        .transaction(|tx| groups_store::get(tx, group))
        .unwrap()
        .unwrap()
}

/// Run one of the vectors' steps on the node, under a scope of its own, as
/// each message's effects are: the events it raises take their ids from it.
fn run(node: &Native, group: &str, max_turns: u64, step: &Value, at: &str) {
    let scope = crate::emit::Scope::new("mb", at, crate::emit::Step::Apply);
    let scope = Some(&scope);
    let text = |k: &str| step[k].as_str().unwrap().to_owned();
    match step["op"].as_str().unwrap() {
        "trip" => {
            let (msg_id, sender) = (text("msg_id"), text("sender"));
            let hop = step["hop"].as_u64().unwrap();
            node.transact(scope, |t| {
                t.trip_loop_guard(group, &msg_id, &sender, hop, max_turns)
            })
            .unwrap();
        }
        "failed" => {
            let (msg_id, sender) = (text("msg_id"), text("sender"));
            let Value::Object(inner) = step["inner"].clone() else {
                panic!("{at}")
            };
            let row = group_row(node, group);
            node.transact(scope, |t| {
                guard_failed(t, &row, &msg_id, &sender, &inner);
                Ok(())
            })
            .unwrap();
        }
        "resume" => node
            .transact(scope, |t| {
                t.stored(|tx| crate::groups::reset_loop_guard(tx, group))
            })
            .unwrap(),
        other => panic!("{at}: {other}"),
    }
}

/// Contract vector `testdata/runtime-loop-guard.json`: the trip, the guard
/// on a failed message's hop and the reset do on the node what the Python
/// engine's `_loop_guard`, `_guard_failed` and `_reset_loop_guard` do over
/// the same seeded data directory: the same `loop_guard` event, the same
/// `control.pause` queued (or refused, the trip standing), and the same
/// keys after each step.
#[test]
fn the_trip_matches_the_python_vectors() {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../testdata/runtime-loop-guard.json");
    let vectors: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    let cases = vectors["cases"].as_array().unwrap();
    let (mut trips, mut refused) = (0, 0);
    // One node for every case, set back to the fixture's group before each:
    // opening one per case would take most of the tier's budget.
    let (_dir, node, group) = node();
    assert!(!group_row(&node, &group).tier);
    let policy = query(
        &node,
        &format!("SELECT policy FROM groups WHERE group_id = '{group}'"),
    )[0][0]
        .clone();
    assert_eq!(
        query(&node, "SELECT COUNT(*) FROM auto_connections"),
        [[SqlValue::Integer(0)]]
    );
    for (i, case) in cases.iter().enumerate() {
        execute(
            &node,
            "UPDATE groups SET policy = ?, tier = 0 WHERE group_id = ?",
            &[policy.clone(), SqlValue::Text(group.clone())],
        );
        for sql in [
            "DELETE FROM auto_connections",
            "DELETE FROM hops WHERE msg_id LIKE 'm-%'",
            "DELETE FROM kv WHERE key LIKE 'loop_paused/%' OR key LIKE 'trigger_hop/%' \
             OR key LIKE 'trigger_msg/%'",
        ] {
            execute(&node, sql, &[]);
        }
        for seed in case["seed_sql"].as_array().unwrap() {
            let params: Vec<SqlValue> = seed[1].as_array().unwrap().iter().map(bound).collect();
            execute(&node, seed[0].as_str().unwrap(), &params);
        }
        let row = group_row(&node, &group);
        let max_turns = node
            .databases()
            .unwrap()
            .store()
            .transaction(|tx| Ok(super::super::decide::max_turns(tx, &row)))
            .unwrap();
        assert_eq!(json!(max_turns), case["max_turns"], "case {i}");
        for (n, step) in case["steps"].as_array().unwrap().iter().enumerate() {
            let at = format!("case {i} step {n}");
            let (events, sent) = (tripped(&node).len(), queued(&node).len());
            run(&node, &group, max_turns, step, &at);
            let raised = &tripped(&node)[events..];
            assert_eq!(json!(raised.len()), step["events"], "{at}");
            assert_eq!(
                raised.first().unwrap_or(&Value::Null),
                &step["event"],
                "{at}"
            );
            let pauses = &queued(&node)[sent..];
            match &step["pause"] {
                Value::Null => assert_eq!(pauses, &[] as &[Value], "{at}"),
                pause => {
                    assert_eq!(pauses.len(), 1, "{at}");
                    assert_eq!(pauses[0]["kind"], pause["kind"], "{at}");
                    assert_eq!(pauses[0]["body"], pause["body"], "{at}");
                    assert_eq!(pauses[0]["reply_to"], pause["reply_to"], "{at}");
                    assert_eq!(pause["internal"], true, "{at}");
                    trips += 1;
                }
            }
            if !step["event"].is_null() && step["pause"].is_null() {
                refused += 1;
            }
            assert_eq!(keys(&node, &group), step["keys"], "{at}");
        }
    }
    // The vectors reach both ends of the trip.
    assert!(trips > 0 && refused > 0, "{trips} {refused}");
}

/// A trip is one pause until a human's `control.resume`: the second trip
/// raises nothing and queues nothing; after the reset, the next one pauses
/// again.
#[test]
fn a_group_is_paused_once_until_a_resume() {
    let (_dir, node, group) = node();
    let trip = |msg_id: &str| {
        node.transact(None, |t| {
            t.trip_loop_guard(&group, msg_id, "ac:v0:peer", 21, 20)
        })
        .unwrap();
    };
    trip("m-1");
    trip("m-2");
    assert_eq!(tripped(&node).len(), 1);
    assert_eq!(queued(&node).len(), 1);
    node.transact(None, |t| {
        t.stored(|tx| crate::groups::reset_loop_guard(tx, &group))
    })
    .unwrap();
    trip("m-3");
    let raised = tripped(&node);
    assert_eq!(raised.len(), 2);
    assert_eq!(raised[1]["msg_id"], "m-3");
    assert_eq!(queued(&node)[1]["reply_to"], json!(["m-3"]));
}

/// Every word this runtime sends in a control message of its own is a
/// control word: the loop guard's pause reason, and what its adapters say
/// they accept (their names aren't sent).
#[test]
fn every_word_this_code_sends_is_a_control_word() {
    let (_dir, node, group) = node();
    node.transact(None, |t| {
        t.trip_loop_guard(&group, "m-1", "ac:v0:peer", 21, 20)
    })
    .unwrap();
    let mut sent = vec![
        queued(&node)[0]["body"]["reason"]
            .as_str()
            .unwrap()
            .to_owned(),
    ];
    sent.extend(crate::delivery::Capabilities::default().accepts);
    assert_eq!(sent, ["loop_guard", "text", "data"]);
    for word in sent {
        assert!(crate::schemas::is_control_word(&word), "{word:?}");
    }
}

/// A step that fails keeps nothing: neither its writes nor the events it
/// raised, which are never told, while the transaction around it goes on
/// and commits.
#[test]
fn a_step_that_fails_keeps_no_writes_and_tells_no_events() {
    let (_dir, node, group) = node();
    node.transact(None, |t| {
        let failed: Result<(), Failure> = t.step(|| {
            t.trip_loop_guard(&group, "m-1", "ac:v0:peer", 21, 20)?;
            Err(storage("after the trip"))
        });
        assert!(failed.is_err());
        assert!(t.raised_nothing(), "the trip's event is not told");
        Ok(())
    })
    .unwrap();
    assert_eq!(tripped(&node), Vec::<Value>::new());
    assert_eq!(queued(&node), Vec::<Value>::new());
    assert_eq!(keys(&node, &group)["loop_paused"], Value::Null);
    // A step that succeeds keeps all of it.
    node.transact(None, |t| {
        t.step(|| t.trip_loop_guard(&group, "m-2", "ac:v0:peer", 21, 20))
    })
    .unwrap();
    assert_eq!(tripped(&node).len(), 1);
    assert_eq!(queued(&node).len(), 1);
}
