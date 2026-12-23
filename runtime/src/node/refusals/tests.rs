use serde_json::{Value, json};

use super::*;
use crate::node::test_support::{node, query};
use crate::platform::{SqlValue, Storage as _};

fn vectors() -> Value {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../testdata/runtime-group-refusals.json"
    );
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

fn value(v: &SqlValue) -> Value {
    match v {
        SqlValue::Null => Value::Null,
        SqlValue::Integer(n) => json!(n),
        SqlValue::Text(s) => json!(s),
        other => panic!("{other:?}"),
    }
}

fn write(node: &crate::node::test_support::Native, sql: &str, params: &[SqlValue]) {
    node.databases()
        .unwrap()
        .store()
        .transaction(|tx| tx.execute(sql, params).map(drop))
        .unwrap();
}

/// The case's setup, as the Python's generator makes it.
fn set_up(node: &crate::node::test_support::Native, group: &str, setup: &str, rule: &str) {
    let now = node.now_secs();
    let g = SqlValue::Text(group.into());
    match setup {
        "left" => write(
            node,
            "UPDATE groups SET status = 'left' WHERE group_id = ?",
            &[g],
        ),
        "out_of_sync" => write(
            node,
            "UPDATE groups SET out_of_sync = 1, out_of_sync_reason = 'earlier' WHERE group_id = ?",
            &[g],
        ),
        "rule_knock" => write(
            node,
            "INSERT INTO knock_requests (request_id, knock_id, door_id, directory, name, \
             identity, mailbox_id, kp_ref, ts, lapses_at, received_at, status, group_id, rule) \
             VALUES ('kr-1', 'k-1', 'door-1', 'directory.example.org', 'n', 'ac:v0:knocker', \
             'KnockerMailbox________', 'kp', ?, ?, ?, 'approved', ?, ?)",
            &[
                SqlValue::Integer(now),
                SqlValue::Integer(now + 3600),
                SqlValue::Integer(now),
                g,
                SqlValue::Text(rule.into()),
            ],
        ),
        other => panic!("{other}"),
    }
}

/// Each refusal does to the group, its events and the rules' relay-quota
/// mark what the Python engine recorded, on the same fixture, seed and
/// clock.
#[tokio::test]
async fn a_refusal_does_what_the_python_records() {
    let v = vectors();
    let group = v["group"].as_str().unwrap();
    for case in v["cases"].as_array().unwrap() {
        let (_dir, node, fixture_group) = node();
        assert_eq!(fixture_group, group);
        assert_eq!(node.now_secs(), v["start"].as_i64().unwrap());
        if let Some(setup) = case["setup"].as_str() {
            set_up(&node, group, setup, v["rule"].as_str().unwrap());
        }
        let before = match &query(&node, "SELECT COALESCE(MAX(seq), 0) FROM events")[0][0] {
            SqlValue::Integer(n) => *n,
            other => panic!("{other:?}"),
        };
        for call in case["calls"].as_array().unwrap() {
            let gid = call["group"].as_str().unwrap();
            match call["call"].as_str().unwrap() {
                "on_group_refused" => node.on_group_refused(gid, call["code"].as_str().unwrap()),
                "on_group_create_refused" => {
                    node.on_group_create_refused(gid, call["code"].as_str().unwrap())
                }
                _ => node.transact(None, |t| {
                    let data = call["data"]
                        .as_object()
                        .unwrap()
                        .iter()
                        .map(|(k, v)| (k.clone(), Json::from(v)))
                        .collect();
                    Node::mark_out_of_sync(
                        t,
                        gid,
                        call["reason"].as_str().unwrap(),
                        call["cause"].as_str(),
                        data,
                    )
                }),
            }
            .unwrap();
        }
        let row: Vec<Value> = query(
            &node,
            &format!("SELECT status, out_of_sync, out_of_sync_reason FROM groups WHERE group_id = '{group}'"),
        )[0]
            .iter()
            .map(value)
            .collect();
        let events: Vec<Value> = query(
            &node,
            &format!("SELECT group_id, type, data, at, event_id FROM events WHERE seq > {before} ORDER BY seq"),
        )
        .iter()
        .map(|r| {
            let data: Value = match &r[2] {
                SqlValue::Text(s) => serde_json::from_str(s).unwrap(),
                other => panic!("{other:?}"),
            };
            let id = match &r[4] {
                SqlValue::Null => Value::Null,
                _ => json!("<id>"),
            };
            json!([value(&r[0]), value(&r[1]), data, value(&r[3]), id])
        })
        .collect();
        let quota = query(
            &node,
            "SELECT value FROM kv WHERE key = 'rules/relay_quota_until'",
        )
        .first()
        .map_or(Value::Null, |r| value(&r[0]));
        let recorded = &case["recorded"];
        assert_eq!(json!(row), recorded["group"], "{}", case["name"]);
        assert_eq!(json!(events), recorded["events"], "{}", case["name"]);
        assert_eq!(quota, recorded["relay_quota_until"], "{}", case["name"]);
        node.stop().await;
    }
}

/// A group the relay lost twice, rejoined in between: the human hears of it
/// both times.
#[tokio::test]
async fn a_group_refused_again_after_a_rejoin_is_told_again() {
    let (_dir, node, group) = node();
    for _ in 0..2 {
        write(&node, "UPDATE groups SET out_of_sync = 0", &[]);
        node.on_group_refused(&group, "unknown_group").unwrap();
    }
    let told = "SELECT COUNT(*) FROM events WHERE type = 'out_of_sync'";
    assert_eq!(query(&node, told), [[SqlValue::Integer(2)]]);
    node.stop().await;
}
