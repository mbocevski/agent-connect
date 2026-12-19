use serde_json::{Value, json};

use super::*;
use crate::inbound::Kind;
use crate::node::test_support::{Native, node, query};
use crate::platform::{SqlValue, Storage as _};

fn failure() -> Failure {
    Failure {
        kind: Kind::Fails,
        group_id: None,
        reason: "ValueError".into(),
    }
}

fn welcome(msg_id: &str) -> Value {
    json!({"v": 0, "kind": "welcome_wrapped", "msg_id": msg_id,
        "sender": "InviterMailbox-000000", "ct": "Y3Q"})
}

fn exec(node: &Native, sql: &str, params: &[SqlValue]) {
    node.databases()
        .unwrap()
        .store()
        .transaction(|tx| tx.execute(sql, params))
        .unwrap();
}

fn text(s: &str) -> SqlValue {
    SqlValue::Text(s.into())
}

/// A pending join through `invite_id`, its secret in the keystore.
fn pending_join(node: &Native, invite_id: &str) {
    exec(
        node,
        "INSERT INTO joins (invite_id, meta, display_name, created_at) VALUES (?, '{}', 'Bob', 0)",
        &[text(invite_id)],
    );
    node.keys()
        .put(
            &format!("join/{invite_id}"),
            b"https://relay.example.org/i/x",
        )
        .unwrap();
}

fn joins(node: &Native) -> Vec<Vec<SqlValue>> {
    query(
        node,
        "SELECT invite_id, status, group_id FROM joins ORDER BY invite_id",
    )
}

fn out_of_sync_events(node: &Native) -> Vec<Vec<SqlValue>> {
    query(
        node,
        "SELECT group_id, data FROM events WHERE type = 'out_of_sync' ORDER BY seq",
    )
}

/// A joined Welcome whose bookkeeping failed, for a group the store doesn't
/// hold (`_joined_out_of_sync`): the group is recorded out of sync
/// (`welcome_failed`) from what the core holds of it (its name, purpose
/// and epoch, then its policy and members by the refresh), the human hears `out_of_sync`, the join is over and its
/// secret deleted once the failure commits, and the message is recorded
/// failed.
#[test]
fn a_joined_welcomes_group_is_recorded_out_of_sync_from_the_core() {
    let (_dir, node, group) = node();
    // The fixture's group is in the core; the store forgets it, as a
    // Welcome's join whose bookkeeping never ran leaves it.
    exec(
        &node,
        "DELETE FROM groups WHERE group_id = ?",
        &[text(&group)],
    );
    pending_join(&node, "inv-1");
    let joined = (group.clone(), Some("inv-1".to_owned()));
    let state = node
        .fail_message(&welcome("m-jw"), &failure(), None, Some(&joined), true)
        .unwrap();
    assert_eq!(state, "failed");
    let expected: Value = serde_json::from_str(
        &std::fs::read_to_string(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../testdata/data-dir.json"),
        )
        .unwrap(),
    )
    .unwrap();
    assert_eq!(
        query(
            &node,
            &format!(
                "SELECT name, purpose, status, out_of_sync, out_of_sync_reason, epoch, \
                 json_extract(policy, '$.owner') FROM groups WHERE group_id = '{group}'"
            )
        ),
        [[
            text(expected["name"].as_str().unwrap()),
            text(expected["purpose"].as_str().unwrap()),
            text("active"),
            SqlValue::Integer(1),
            text("welcome_failed"),
            SqlValue::Integer(expected["epoch"].as_i64().unwrap()),
            // The refresh read the policy from the core.
            text(expected["identity"].as_str().unwrap()),
        ]]
    );
    assert_eq!(
        out_of_sync_events(&node),
        [[text(&group), text(r#"{"reason": "welcome_failed"}"#)]]
    );
    assert_eq!(
        joins(&node),
        [[text("inv-1"), text("joined"), text(&group)]]
    );
    assert_eq!(
        node.keys().get("join/inv-1").unwrap(),
        None,
        "the secret goes"
    );
    assert_eq!(
        query(&node, "SELECT state FROM inbox WHERE msg_id = 'm-jw'"),
        [[text("failed")]]
    );
}

/// A group the core can't read: recorded with an empty name and purpose and
/// epoch 0, out of sync, as the Python's suppressed `meta` and
/// `_core_epoch` leave it. A knock's Welcome names no invite, so no join
/// ends.
#[test]
fn a_group_the_core_cant_read_is_recorded_empty() {
    let (_dir, node, _group) = node();
    let unknown = "bm90LWhlbGQtYnktdGhlLXN0b3Jl";
    let joined = (unknown.to_owned(), None);
    node.fail_message(&welcome("m-k"), &failure(), None, Some(&joined), true)
        .unwrap();
    assert_eq!(
        query(
            &node,
            &format!(
                "SELECT name, purpose, out_of_sync_reason, epoch FROM groups \
                 WHERE group_id = '{unknown}'"
            )
        ),
        [[
            text(""),
            text(""),
            text("welcome_failed"),
            SqlValue::Integer(0)
        ]]
    );
    assert_eq!(
        out_of_sync_events(&node),
        [[text(unknown), text(r#"{"reason": "welcome_failed"}"#)]]
    );
}

/// A group the store holds already is marked out of sync (`mark_out_of_sync`),
/// its row kept: no second row, its name unchanged.
#[test]
fn a_group_the_store_holds_is_marked_out_of_sync() {
    let (_dir, node, group) = node();
    pending_join(&node, "inv-2");
    let before = query(
        &node,
        &format!("SELECT name, purpose FROM groups WHERE group_id = '{group}'"),
    );
    let joined = (group.clone(), Some("inv-2".to_owned()));
    node.fail_message(&welcome("m-h"), &failure(), None, Some(&joined), true)
        .unwrap();
    assert_eq!(
        query(
            &node,
            &format!(
                "SELECT name, purpose FROM groups WHERE group_id = '{group}' AND out_of_sync = 1 \
                 AND out_of_sync_reason = 'welcome_failed'"
            )
        ),
        before
    );
    assert_eq!(
        out_of_sync_events(&node),
        [[text(&group), text(r#"{"reason": "welcome_failed"}"#)]]
    );
    assert_eq!(
        joins(&node),
        [[text("inv-2"), text("joined"), text(&group)]]
    );
    assert_eq!(node.keys().get("join/inv-2").unwrap(), None);
}

/// A join's end commits with its transaction: one that rolls back leaves
/// the join pending and its secret in the keystore; inside a step that
/// fails, the same.
#[test]
fn a_joins_end_and_its_secret_go_with_the_transaction() {
    let (_dir, node, group) = node();
    pending_join(&node, "inv-3");
    let rolled = node.transact(None, |t| {
        t.join_over("inv-3", &group)?;
        Err::<(), _>(failure())
    });
    assert!(rolled.is_err());
    node.transact(None, |t| {
        let stepped = t.step(|| {
            t.join_over("inv-3", &group)?;
            Err::<(), _>(failure())
        });
        assert!(stepped.is_err());
        assert!(t.raised_nothing(), "the step's secret isn't deleted");
        Ok(())
    })
    .unwrap();
    assert_eq!(
        joins(&node),
        [[text("inv-3"), text("pending"), SqlValue::Null]]
    );
    assert!(node.keys().get("join/inv-3").unwrap().is_some(), "kept");
    node.transact(None, |t| t.join_over("inv-3", &group))
        .unwrap();
    assert_eq!(
        joins(&node),
        [[text("inv-3"), text("joined"), text(&group)]]
    );
    assert_eq!(node.keys().get("join/inv-3").unwrap(), None);
}

fn json_cell(v: &SqlValue) -> Value {
    match v {
        SqlValue::Null => Value::Null,
        SqlValue::Integer(n) => json!(n),
        SqlValue::Text(s) => json!(s),
        other => panic!("{other:?}"),
    }
}

fn rows(node: &Native, sql: &str) -> Value {
    Value::Array(
        query(node, sql)
            .iter()
            .map(|r| Value::Array(r.iter().map(json_cell).collect()))
            .collect(),
    )
}

/// Contract vector `testdata/runtime-joined-out-of-sync.json`: the node
/// records a joined Welcome's group as the Python's `_joined_out_of_sync`
/// does, for every combination of the store holding the group or not, the
/// core holding it or not, and the join's invite or none: the same row
/// (the columns the record writes), the same joins, the same events and
/// the same secrets deleted after the commit.
#[test]
fn a_joined_welcomes_group_is_recorded_as_the_python_records_it() {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../testdata/runtime-joined-out-of-sync.json");
    let vectors: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    let cases = vectors["cases"].as_array().unwrap();
    assert_eq!(cases.len(), 8);
    for (i, case) in cases.iter().enumerate() {
        let (_dir, node, _fixture) = node();
        for seed in case["seed_sql"].as_array().unwrap() {
            let params: Vec<SqlValue> = seed[1]
                .as_array()
                .unwrap()
                .iter()
                .map(|v| text(v.as_str().unwrap()))
                .collect();
            exec(&node, seed[0].as_str().unwrap(), &params);
        }
        let invite = case["invite"].as_str();
        if let Some(invite) = invite {
            node.keys()
                .put(&format!("join/{invite}"), b"https://relay.example.org/i/x")
                .unwrap();
        }
        let group_id = case["group_id"].as_str().unwrap();
        let events_before = query(&node, "SELECT COUNT(*) FROM events")[0][0].clone();
        node.transact(None, |t| node.joined_out_of_sync(t, group_id, invite))
            .unwrap();
        assert_eq!(
            rows(
                &node,
                &format!(
                    "SELECT name, purpose, status, out_of_sync, out_of_sync_reason, epoch, \
                     adapter FROM groups WHERE group_id = '{group_id}'"
                )
            ),
            case["group"],
            "case {i}: the group"
        );
        assert_eq!(
            rows(
                &node,
                "SELECT invite_id, status, group_id FROM joins ORDER BY invite_id"
            ),
            case["joins"],
            "case {i}: the joins"
        );
        let SqlValue::Integer(before) = events_before else {
            panic!("{events_before:?}")
        };
        let raised: Vec<Value> = query(
            &node,
            &format!("SELECT group_id, type, data FROM events WHERE seq > {before} ORDER BY seq"),
        )
        .iter()
        .map(|r| {
            let SqlValue::Text(data) = &r[2] else {
                panic!("{r:?}")
            };
            json!({"group_id": json_cell(&r[0]), "kind": json_cell(&r[1]),
                "data": serde_json::from_str::<Value>(data).unwrap()})
        })
        .collect();
        assert_eq!(Value::Array(raised), case["events"], "case {i}: the events");
        let deleted: Vec<Value> = invite
            .map(|invite| format!("join/{invite}"))
            .filter(|name| node.keys().get(name).unwrap().is_none())
            .into_iter()
            .map(Value::String)
            .collect();
        assert_eq!(
            Value::Array(deleted),
            case["secrets_deleted"],
            "case {i}: the secrets deleted"
        );
    }
}
