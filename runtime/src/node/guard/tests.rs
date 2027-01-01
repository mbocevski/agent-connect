use std::path::Path;

use serde_json::{Map, Value, json};

use super::super::failed::guard_failed;
use crate::inbound::Failure;
use crate::node::inbound::storage;
use crate::node::test_support::{Native, catch_up, node, node_caught_up, query};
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
                t.trip_loop_guard(group, &msg_id, &sender, hop, max_turns, false)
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
                t.stored(|tx| crate::groups::reset_loop_guard(tx, group, &[]))
            })
            .unwrap(),
        other => panic!("{at}: {other}"),
    }
}

/// The recorded step that tells another hop since, as (case, step, hop): the
/// messages it names are from before the resume, so it has the one it claims
/// (SPEC 10.3). It still trips: the message before it reached the limit.
const HOP_SINCE: (usize, usize, u64) = (19, 3, 10);

/// Contract vector `testdata/runtime-loop-guard.json`: the trip, the guard
/// on a failed message's hop and the reset do on the node what the Python
/// engine's `_loop_guard`, `_guard_failed` and `_reset_loop_guard` do over
/// the same seeded data directory: the same `loop_guard` event, the same
/// `control.pause` queued (or refused, the trip standing), and the same
/// keys after each step, but for [`HOP_SINCE`].
#[test]
fn the_trip_matches_the_python_vectors() {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../testdata/runtime-loop-guard.json");
    let vectors: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    let cases = vectors["cases"].as_array().unwrap();
    let (mut trips, mut refused) = (0, 0);
    // One node for every case, set back to the fixture's group before each:
    // opening one per case would take most of the tier's budget.
    let (_dir, node, group) = node_caught_up();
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
            let mut event = step["event"].clone();
            if (i, n) == (HOP_SINCE.0, HOP_SINCE.1) {
                event["hop"] = json!(HOP_SINCE.2);
            }
            assert_eq!(raised.first().unwrap_or(&Value::Null), &event, "{at}");
            let pauses = &queued(&node)[sent..];
            match &step["pause"] {
                Value::Null => assert_eq!(pauses, &[] as &[Value], "{at}"),
                pause => {
                    assert_eq!(pauses.len(), 1, "{at}");
                    assert_eq!(pauses[0]["kind"], pause["kind"], "{at}");
                    assert_eq!(pauses[0]["body"], pause["body"], "{at}");
                    // A step may take the id of an earlier one: then the
                    // pause names one more, which nobody knows.
                    let named = pauses[0]["reply_to"].as_array().unwrap();
                    assert_eq!(json!(named[..1]), pause["reply_to"], "{at}");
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
    let (_dir, node, group) = node_caught_up();
    let trip = |msg_id: &str| {
        node.transact(None, |t| {
            t.trip_loop_guard(&group, msg_id, "ac:v0:peer", 21, 20, false)
        })
        .unwrap();
    };
    trip("m-1");
    trip("m-2");
    assert_eq!(tripped(&node).len(), 1);
    assert_eq!(queued(&node).len(), 1);
    node.transact(None, |t| {
        t.stored(|tx| crate::groups::reset_loop_guard(tx, &group, &[]))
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
    let (_dir, node, group) = node_caught_up();
    node.transact(None, |t| {
        t.trip_loop_guard(&group, "m-1", "ac:v0:peer", 21, 20, false)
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
    let (_dir, node, group) = node_caught_up();
    node.transact(None, |t| {
        let failed: Result<(), Failure> = t.step(|| {
            t.trip_loop_guard(&group, "m-1", "ac:v0:peer", 21, 20, false)?;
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
        t.step(|| t.trip_loop_guard(&group, "m-2", "ac:v0:peer", 21, 20, false))
    })
    .unwrap();
    assert_eq!(tripped(&node).len(), 1);
    assert_eq!(queued(&node).len(), 1);
}

/// What the group's pause is, as the API shows it.
fn paused(node: &Native, group: &str) -> Option<crate::groups::GroupPause> {
    node.databases()
        .unwrap()
        .store()
        .transaction(|tx| crate::groups::paused(tx, group))
        .unwrap()
}

/// The guard's look at a trip that isn't told yet, as the group timer's.
fn look(node: &Native, group: &str) -> Option<i64> {
    node.transact(None, |t| t.tell_waiting_loop_guard(group, false))
        .unwrap()
}

fn trip(node: &Native, group: &str, msg_id: &str) {
    node.transact(None, |t| {
        t.trip_loop_guard(group, msg_id, "ac:v0:peer", 21, 20, false)
    })
    .unwrap();
}

/// A trip before the reconnect drain is handled pauses the group at once,
/// and is told when the drain is, once.
#[test]
fn a_trip_in_the_drain_is_told_when_the_drain_is_handled() {
    let (_dir, node, group) = node();
    trip(&node, &group, "m-1");
    assert_eq!(paused(&node, &group).unwrap().by, "self");
    assert!(tripped(&node).is_empty() && queued(&node).is_empty());
    assert_eq!(look(&node, &group), Some(node.now_secs() + 60));
    assert!(tripped(&node).is_empty() && queued(&node).is_empty());
    catch_up(&node);
    assert_eq!(look(&node, &group), None);
    assert_eq!(tripped(&node)[0]["msg_id"], "m-1");
    assert_eq!(queued(&node)[0]["reply_to"], json!(["m-1"]));
    assert_eq!(look(&node, &group), None);
    assert_eq!((tripped(&node).len(), queued(&node).len()), (1, 1));
}

/// In a group out of sync the notice waits for its time and no longer, also
/// once the drain is handled: what can't be read yet may hold the resume.
#[tokio::test]
async fn a_trip_in_a_group_out_of_sync_is_told_after_a_minute() {
    let (_dir, node, group) = node();
    trip(&node, &group, "m-1");
    execute(&node, "UPDATE groups SET out_of_sync = 1", &[]);
    catch_up(&node);
    let mut revoke = node.timer_backoff();
    let until = node.now_secs() + 60;
    #[allow(clippy::cast_precision_loss)] // unix seconds
    let at = until as f64;
    assert_eq!(node.group_timer_step(&mut revoke).await.unwrap(), Some(at));
    assert_eq!(tripped(&node), Vec::<Value>::new());
    execute(
        &node,
        "UPDATE kv SET value = json_set(value, '$.until', ?) WHERE key LIKE 'loop_notice/%'",
        &[SqlValue::Integer(node.now_secs())],
    );
    node.group_timer_step(&mut revoke).await.unwrap();
    assert_eq!(tripped(&node).len(), 1);
}

/// A notice that can't be read is logged and stops no other check.
#[tokio::test]
async fn a_waiting_notice_that_cant_be_read_stops_no_pass() {
    let records = crate::node::test_support::log_records();
    let (_dir, node, group) = node();
    trip(&node, &group, "m-1");
    let notices = ["{}", "{\"data\": {}}", "{\"data\": {\"msg_id\": \"m\"}}"];
    for notice in notices {
        execute(
            &node,
            "UPDATE kv SET value = ? WHERE key LIKE 'loop_notice/%'",
            &[SqlValue::Text(notice.into())],
        );
        let mut revoke = node.timer_backoff();
        node.group_timer_step(&mut revoke).await.unwrap();
    }
    let records = records.lock().unwrap();
    let failed = records.iter().filter(|r| r.event == "group_timer_failed");
    assert_eq!(failed.count(), notices.len());
}

/// The pause about a message whose id another one had before names an id that
/// nobody knows too, also if it waited: to the others that id may be from
/// before the resume, and a pause that names nothing else would be late.
#[test]
fn a_pause_about_a_reused_id_is_never_late() {
    for waits in [false, true] {
        let (_dir, node, group) = if waits { node() } else { node_caught_up() };
        node.transact(None, |t| {
            t.trip_loop_guard(&group, "m-1", "ac:v0:peer", 21, 20, true)
        })
        .unwrap();
        catch_up(&node);
        look(&node, &group);
        let names = queued(&node)[0]["reply_to"].clone();
        assert_eq!(names[0], "m-1");
        assert_eq!(names.as_array().unwrap().len(), 2, "{names}");
    }
}

/// A resume among the rest of the drain takes the notice away: neither the
/// person nor the group hears of an episode that is over.
#[test]
fn a_resume_in_the_drain_takes_the_notice_away() {
    let (_dir, node, group) = node();
    trip(&node, &group, "m-1");
    run(&node, &group, 20, &json!({"op": "resume"}), "resume");
    catch_up(&node);
    assert_eq!(look(&node, &group), None);
    assert!(tripped(&node).is_empty() && queued(&node).is_empty());
    assert_eq!(paused(&node, &group), None);
}

/// A relay that never ends the drain holds the notice up for a minute and no
/// longer, and a clock that went back doesn't make it longer.
#[test]
fn a_drain_that_never_ends_holds_the_notice_for_a_minute() {
    for (until, told) in [(1, false), (0, true), (60, false), (61, true)] {
        let (_dir, node, group) = node();
        trip(&node, &group, "m-1");
        execute(
            &node,
            "UPDATE kv SET value = json_set(value, '$.until', ?) WHERE key LIKE 'loop_notice/%'",
            &[SqlValue::Integer(node.now_secs() + until)],
        );
        assert_eq!(look(&node, &group).is_none(), told, "{until}");
        assert_eq!(tripped(&node).len(), usize::from(told), "{until}");
        assert_eq!(queued(&node).len(), usize::from(told), "{until}");
    }
}
