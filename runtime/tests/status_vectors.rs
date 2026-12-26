//! The daemon's status on the Rust runtime answers what the Python engine's
//! does (`runtime-status.json`): for the human and for the agent, on seeded
//! copies of the data-directory fixture. Python's status expires what is due
//! before it counts; this count reads with the same rules and writes
//! nothing, so the answers are the same either way. The agent's counts leave
//! out a group that is gone, which Python's had. What the node's status
//! writes first is checked against the vectors' `after` on the node.

use std::path::{Path, PathBuf};

use agentconnect_runtime::approvals::APPROVAL_TIMEOUT_SECS;
use agentconnect_runtime::data_dir::{DB_KEY, DataDir};
use agentconnect_runtime::node::api::status::{Facts, Scope, status};
use agentconnect_runtime::platform::{
    KeyStore, MemoryKeyStore, SqlValue, Storage as _, Tx, url_origin,
};
use agentconnect_runtime::store::held::held_items;
use serde_json::Value;
use sha2::{Digest, Sha256};

fn testdata(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../testdata")
        .join(name)
}

fn sql_value(v: &Value) -> SqlValue {
    match v {
        Value::Null => SqlValue::Null,
        Value::Number(n) => SqlValue::Integer(n.as_i64().unwrap()),
        Value::String(s) => SqlValue::Text(s.clone()),
        other => panic!("a parameter the seed doesn't use: {other}"),
    }
}

fn seed(tx: &mut dyn Tx, statements: &Value) {
    for s in statements.as_array().unwrap() {
        let params: Vec<SqlValue> = s[1].as_array().unwrap().iter().map(sql_value).collect();
        tx.execute(s[0].as_str().unwrap(), &params).unwrap();
    }
}

/// What the recorded agent's answer counts and this runtime's doesn't: the
/// rows of a group that is gone, and those of none that aren't a frame. By
/// count, for the counts these rows are in.
fn not_the_agents(tx: &dyn Tx, now: i64) -> [(&'static str, i64); 3] {
    let gone = "(group_id IS NOT NULL AND group_id NOT IN (SELECT group_id FROM groups))";
    let live = now - APPROVAL_TIMEOUT_SECS;
    [
        (
            "outbox_queued",
            format!(
                "outbox WHERE state = 'queued' AND ({gone} OR (group_id IS NULL AND \
                 json_extract(payload, '$.frame') IS NULL))"
            ),
        ),
        (
            "inbox_pending",
            format!("inbox WHERE state = 'pending' AND ({gone} OR group_id IS NULL)"),
        ),
        (
            "pending_approvals",
            format!("approvals WHERE status = 'pending' AND received_at >= {live} AND {gone}"),
        ),
    ]
    .map(|(count, rows)| {
        let counted = tx
            .query(&format!("SELECT COUNT(*) FROM {rows}"), &[])
            .unwrap();
        match counted[0][0] {
            SqlValue::Integer(n) => (count, n),
            ref other => panic!("a count: {other:?}"),
        }
    })
}

#[test]
fn the_status_is_the_pythons_for_the_human_and_the_agent() {
    let vectors: Value =
        serde_json::from_str(&std::fs::read_to_string(testdata("runtime-status.json")).unwrap())
            .unwrap();
    let keys = MemoryKeyStore::new();
    keys.put(
        DB_KEY,
        &Sha256::digest(b"agentconnect/test/data-dir-db-key"),
    )
    .unwrap();
    let cases = vectors["cases"].as_array().unwrap();
    let mut left_out = [0; 3];
    for (c, case) in cases.iter().enumerate() {
        let dir = tempfile::tempdir().unwrap();
        for f in ["mls.sqlite3", "daemon.sqlite3"] {
            std::fs::copy(testdata("data-dir").join(f), dir.path().join(f)).unwrap();
        }
        let store = DataDir::open(dir.path(), &keys).unwrap().daemon;
        store
            .transaction(|tx| {
                seed(tx, &case["seed_sql"]);
                Ok(())
            })
            .unwrap();
        let f = &case["facts"];
        let text = |k: &str| f[k].as_str().unwrap();
        // What Node::status passes: the configured URL by its origin.
        let origin = url_origin(text("relay_url"));
        let facts = Facts {
            identity: text("identity"),
            fingerprint: text("fingerprint"),
            instance_id: text("instance_id"),
            device_key: "device:v0:key",
            mailbox_id: text("mailbox_id"),
            relay_url: &origin,
            keystore: text("keystore"),
            connected: case["connected"].as_bool().unwrap(),
            serves_queue: false,
            now: case["now"].as_i64().unwrap(),
        };
        for (scope, key) in [(Scope::Human, "human"), (Scope::Agent, "agent")] {
            let got = store
                .transaction(|tx| {
                    let held = held_items(tx, "pending")?;
                    status(tx, &facts, scope, &held)
                })
                .unwrap();
            let mut want = case[key].clone();
            if scope == Scope::Agent {
                let less = store
                    .transaction(|tx| Ok(not_the_agents(&*tx, facts.now)))
                    .unwrap();
                for (i, (count, rows)) in less.into_iter().enumerate() {
                    want[count] = (want[count].as_i64().unwrap() - rows).into();
                    left_out[i] += rows;
                }
            }
            // Not in the vectors: the Python had no device key.
            want["device_key"] = "device:v0:key".into();
            assert_eq!(Value::from(&got), want, "case {c}, {key}");
        }
    }
    assert!(cases.len() > 40, "the generator's cases");
    assert!(left_out.iter().all(|rows| *rows > 0), "{left_out:?}");
}

/// What the agent must never count, planted: a group hidden from it and a
/// tier group with their queues, held sends and join request, and a peer's
/// held message in a group it sees. The human counts them all.
#[test]
fn the_agents_status_counts_nothing_it_cant_see() {
    let vectors: Value =
        serde_json::from_str(&std::fs::read_to_string(testdata("runtime-status.json")).unwrap())
            .unwrap();
    let planted = vectors["cases"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["seed_sql"].to_string().contains("h-peer"))
        .expect("the scripted case");
    let (human, agent) = (&planted["human"], &planted["agent"]);
    // The relay is shown by its origin: the password and the token in the
    // configured URL reach neither caller.
    let configured = planted["facts"]["relay_url"].as_str().unwrap();
    let (password, token) = (
        configured.split(['@', ':']).nth(2).unwrap(),
        configured.rsplit('=').next().unwrap(),
    );
    for answer in [human, agent] {
        assert_eq!(answer["relay"]["url"], "<redacted>");
        let text = answer.to_string();
        assert!(!text.contains(password) && !text.contains(token), "{text}");
    }
    assert_eq!(agent["out_of_sync"], Value::Array(Vec::new()));
    assert!(human["out_of_sync"].as_array().unwrap().len() >= 2);
    // One own held send in a group it sees; the peer's, the hidden group's
    // and the tier's aren't the agent's to count.
    assert_eq!(agent["held_messages"], 1);
    assert_eq!(human["held_messages"], 4);
    // The live join request in a group it sees; the hidden group's, the
    // overdue one and the knocks aren't.
    assert_eq!(agent["pending_approvals"], 1);
    assert_eq!(human["pending_approvals"], 3);
    assert!(agent["outbox_queued"].as_i64() < human["outbox_queued"].as_i64());
    assert!(agent["inbox_pending"].as_i64() < human["inbox_pending"].as_i64());
}
