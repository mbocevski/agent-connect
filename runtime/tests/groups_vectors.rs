//! Contract vector `testdata/runtime-groups.json`: the typed store writes a
//! group's records exactly as the Python store does (`agentconnect.store`),
//! call by call, on the same copy of the data-directory fixture with rows of
//! every table a group's data spans: the `groups` row, `members`,
//! `agent_cards`, and what forgetting a group's data deletes and keeps, as
//! stored (ADR-011: one database for both runtimes).

#[path = "common/replay.rs"]
mod replay;

use std::path::{Path, PathBuf};

use agentconnect_core::encoding::{b64, b64_decode};
use agentconnect_runtime::data_dir::{DB_KEY, DataDir};
use agentconnect_runtime::limits::MAX_DEPTH;
use agentconnect_runtime::platform::{
    KeyStore, MemoryKeyStore, SqlCipherStorage, SqlValue, StorageError, Tx,
};
use agentconnect_runtime::pyjson::{self, Json};
use agentconnect_runtime::store::membership::{self, NewGroup};
use agentconnect_runtime::store::schema::{
    ADMISSIONS_MARKER, MEMBER_NAMES_MARKER, OWNER_CHECKS_MARKER, OWNER_STATES_MARKER,
};
use agentconnect_runtime::store::{GroupRow, MemberRow, Store, groups, members};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

const FILE: &str = "runtime-groups.json";

/// Written when the recorded file is opened, since the recording.
const NEW_KEYS: [&str; 5] = [
    OWNER_CHECKS_MARKER.0,
    OWNER_STATES_MARKER.0,
    ADMISSIONS_MARKER.0,
    MEMBER_NAMES_MARKER.0,
    "schema/admissions_own",
];

const TABLES: [&str; 26] = [
    "groups",
    "members",
    "agent_cards",
    "group_safety",
    "task_decisions",
    "listed_peers",
    "floor_state",
    "floor_writes",
    "task_requests",
    "request_tasks",
    "answered_tasks",
    "asked_requests",
    "a2a_agent_tasks",
    "sas_answered",
    "sas_sent",
    "sas_held",
    "sas_warnings",
    "succession_votes",
    "auto_connections",
    "inbox",
    "held",
    "approvals",
    "invites",
    "join_ledger",
    "joins",
    "kv",
];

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

fn vectors() -> Value {
    let text = std::fs::read_to_string(testdata(FILE)).unwrap();
    serde_json::from_str(&text).unwrap()
}

/// A stored value as the vectors write it: a BLOB as `{"blob": <b64>}`.
fn cell(v: &SqlValue) -> Value {
    match v {
        SqlValue::Null => Value::Null,
        SqlValue::Integer(n) => json!(n),
        SqlValue::Real(f) => json!(f),
        SqlValue::Text(s) => json!(s),
        SqlValue::Blob(b) => json!({"blob": b64(b)}),
    }
}

fn sql(v: &Value) -> SqlValue {
    match v {
        Value::Null => SqlValue::Null,
        Value::Number(n) => SqlValue::Integer(n.as_i64().unwrap()),
        Value::String(s) => SqlValue::Text(s.clone()),
        Value::Object(o) => {
            SqlValue::Blob(b64_decode(o["blob"].as_str().unwrap(), "blob").unwrap())
        }
        other => panic!("not a stored value: {other}"),
    }
}

fn tables(tx: &dyn Tx) -> Value {
    let mut out = serde_json::Map::new();
    for table in TABLES {
        let n = tx
            .query(
                &format!("SELECT name FROM pragma_table_info('{table}')"),
                &[],
            )
            .unwrap()
            .len();
        let order = (1..=n)
            .map(|i| i.to_string())
            .collect::<Vec<_>>()
            .join(", ");
        let rows = tx
            .query(&format!("SELECT * FROM {table} ORDER BY {order}"), &[])
            .unwrap();
        let rows = rows
            .iter()
            .filter(|r| {
                table != "kv"
                    || !matches!(&r[0], SqlValue::Text(k) if NEW_KEYS.contains(&k.as_str()))
            })
            .map(|r| Value::Array(r.iter().map(cell).collect()))
            .collect();
        out.insert(table.into(), Value::Array(rows));
    }
    Value::Object(out)
}

fn loads(text: &str) -> Json {
    pyjson::loads(text.as_bytes(), MAX_DEPTH + 8).unwrap()
}

fn group_json(r: Option<GroupRow>) -> Value {
    r.map_or(Value::Null, |r| {
        json!({
            "group_id": r.group_id,
            "name": r.name,
            "purpose": r.purpose,
            "policy": r.policy,
            "adapter": r.adapter,
            "status": r.status,
            "out_of_sync": r.out_of_sync,
            "out_of_sync_reason": r.out_of_sync_reason,
            "epoch": r.epoch,
            "created_at": r.created_at,
            "last_own_commit_at": r.last_own_commit_at,
            "msgs_since_commit": r.msgs_since_commit,
            "hidden": r.hidden,
            "origin": r.origin,
            "adapters": r.adapters,
            "tier": r.tier,
        })
    })
}

fn member_json(m: MemberRow) -> Value {
    json!({
        "identity": m.identity,
        "display_name": m.display_name,
        "role": m.role,
        "verified": m.verified,
        "instances": m.instances,
        "verified_epoch": m.verified_epoch,
    })
}

fn s<'a>(a: &'a Value, key: &str) -> &'a str {
    a[key].as_str().unwrap()
}

fn new_group(r: &Value) -> NewGroup {
    let origin = loads(s(r, "origin"));
    NewGroup {
        group_id: s(r, "group_id").into(),
        name: s(r, "name").into(),
        purpose: s(r, "purpose").into(),
        policy: loads(s(r, "policy")),
        adapter: s(r, "adapter").into(),
        status: s(r, "status").into(),
        out_of_sync: r["out_of_sync"].as_bool().unwrap(),
        out_of_sync_reason: r["out_of_sync_reason"].as_str().map(Into::into),
        epoch: r["epoch"].as_i64().unwrap(),
        created_at: r["created_at"].as_i64().unwrap(),
        last_own_commit_at: r["last_own_commit_at"].as_i64().unwrap(),
        msgs_since_commit: r["msgs_since_commit"].as_i64().unwrap(),
        hidden: r["hidden"].as_bool().unwrap(),
        origin: (origin != Json::Null).then_some(origin),
        adapters: r["adapters"]
            .as_array()
            .map(|a| a.iter().map(|v| v.as_str().unwrap().to_owned()).collect()),
        tier: r["tier"].as_bool().unwrap(),
    }
}

/// One step, run as the Python store ran it: its answer, as JSON.
fn run(tx: &mut dyn Tx, op: &str, a: &Value) -> Result<Value, StorageError> {
    Ok(match op {
        "add_group" => {
            membership::add(tx, &new_group(&a["row"]))?;
            Value::Null
        }
        "update_group" => {
            let fields: Vec<(String, Json)> = a["fields"]
                .as_array()
                .unwrap()
                .iter()
                .map(|f| {
                    (
                        f[0].as_str().unwrap().to_owned(),
                        loads(f[1].as_str().unwrap()),
                    )
                })
                .collect();
            let fields: Vec<(&str, Json)> = fields
                .iter()
                .map(|(c, v)| (c.as_str(), v.clone()))
                .collect();
            membership::update(tx, s(a, "group_id"), &fields)?;
            Value::Null
        }
        "set_members" => {
            let given: Vec<(String, String, Json)> = a["members"]
                .as_array()
                .unwrap()
                .iter()
                .map(|m| {
                    (
                        m[0].as_str().unwrap().to_owned(),
                        m[1].as_str().unwrap().to_owned(),
                        loads(m[2].as_str().unwrap()),
                    )
                })
                .collect();
            let given: Vec<(&str, &str, &Json)> = given
                .iter()
                .map(|(i, r, inst)| (i.as_str(), r.as_str(), inst))
                .collect();
            let (joined, gone) = membership::set_members(tx, s(a, "group_id"), &given)?;
            json!([joined, gone])
        }
        // The runtime has no such call since "verified" goes by instance
        // (`store::admissions`): the rows it left for the other calls.
        "set_verified" => {
            let verified = a["verified"].as_bool().unwrap();
            let epoch = a["epoch"].as_i64().filter(|_| verified);
            let done = tx.execute(
                "UPDATE members SET verified = ?, verified_epoch = ? \
                 WHERE group_id = ? AND identity = ?",
                &[
                    SqlValue::Integer(i64::from(verified)),
                    epoch.map_or(SqlValue::Null, SqlValue::Integer),
                    SqlValue::Text(s(a, "group_id").into()),
                    SqlValue::Text(s(a, "identity").into()),
                ],
            )?;
            json!(done.changes == 1)
        }
        "put_card" => {
            membership::put_card(tx, s(a, "group_id"), s(a, "identity"), &loads(s(a, "card")))?;
            Value::Null
        }
        "group" => group_json(groups::get(tx, s(a, "group_id"))?),
        "groups" => Value::Array(
            groups::all(tx)?
                .into_iter()
                .map(|g| group_json(Some(g)))
                .collect(),
        ),
        "members" => Value::Array(
            members::of(tx, s(a, "group_id"))?
                .into_iter()
                .map(member_json)
                .collect(),
        ),
        "cards" => Value::Array(
            membership::cards(tx, s(a, "group_id"))?
                .iter()
                .map(|(i, c)| json!([i, pyjson::dumps(c)]))
                .collect(),
        ),
        "bump_messages" => {
            membership::bump_messages(tx, s(a, "group_id"))?;
            Value::Null
        }
        "set_display_name" => {
            membership::set_display_name(tx, s(a, "group_id"), s(a, "identity"), s(a, "name"))?;
            Value::Null
        }
        "set_group_adapters" => {
            let adapters = match a["adapters"].as_array() {
                Some(list) => Json::Array(
                    list.iter()
                        .map(|v| Json::String(v.as_str().unwrap().to_owned()))
                        .collect(),
                ),
                None => Json::Null,
            };
            membership::update(tx, s(a, "group_id"), &[("adapters", adapters)])?;
            Value::Null
        }
        "delete_group_data" => {
            membership::delete_data(tx, s(a, "group_id"))?;
            Value::Null
        }
        "delete_group" => {
            membership::delete(tx, s(a, "group_id"))?;
            Value::Null
        }
        "start" | "end" => Value::Null,
        other => panic!("an unknown step: {other}"),
    })
}

#[test]
fn a_groups_records_are_written_as_the_python_writes_them() {
    let v = vectors();
    let (_dir, store) = open();
    store
        .transaction(|tx| {
            for statement in v["seed"].as_array().unwrap() {
                let params: Vec<SqlValue> =
                    statement[1].as_array().unwrap().iter().map(sql).collect();
                tx.execute(statement[0].as_str().unwrap(), &params)?;
            }
            Ok(())
        })
        .unwrap();
    assert!(v["steps"].as_array().unwrap().len() > 300);
    let mut idx = 0usize;
    replay::check(FILE, &["result", "tables"], |step| {
        let i = idx;
        idx += 1;
        let op = step["op"].as_str().unwrap();
        let mut out = serde_json::Map::new();
        match store.transaction(|tx| run(tx, op, &step["args"])) {
            Ok(got) => {
                assert!(
                    step.get("error").is_none(),
                    "step {i}: {step}: answered {got}"
                );
                out.insert("result".into(), got);
            }
            Err(e) => assert!(step.get("error").is_some(), "step {i}: {step}: {e}"),
        }
        if let Some(want) = step.get("tables").and_then(Value::as_object) {
            let have = store.transaction(|tx| Ok(tables(tx))).unwrap();
            let mut subset = serde_json::Map::new();
            for table in want.keys() {
                subset.insert(table.clone(), have[table].clone());
            }
            out.insert("tables".into(), Value::Object(subset));
        }
        Value::Object(out)
    });
}

#[test]
fn the_vectors_reach_every_call_and_refusal() {
    let v = vectors();
    let steps = v["steps"].as_array().unwrap();
    for op in [
        "add_group",
        "update_group",
        "set_members",
        "set_verified",
        "put_card",
        "cards",
        "bump_messages",
        "set_display_name",
        "set_group_adapters",
        "delete_group_data",
        "delete_group",
    ] {
        assert!(steps.iter().any(|s| s["op"] == op), "{op}");
    }
    for error in ["ValueError", "TypeError"] {
        assert!(steps.iter().any(|s| s["error"] == error), "{error}");
    }
    assert!(
        steps
            .iter()
            .any(|s| s["op"] == "set_verified" && s["result"] == json!(false))
    );
}

#[test]
fn an_update_with_no_fields_changes_nothing_and_a_value_too_large_is_refused() {
    let (_dir, store) = open();
    store
        .transaction(|tx| {
            membership::update(tx, "g", &[])?;
            let huge = Json::Number(u64::MAX.into());
            assert!(membership::update(tx, "g", &[("epoch", huge)]).is_err());
            let real = Json::Number(serde_json::Number::from_f64(1.5).unwrap());
            membership::update(tx, "g", &[("epoch", real)])?;
            Ok(())
        })
        .unwrap();
}

#[test]
fn a_card_that_isnt_json_is_refused() {
    let (_dir, store) = open();
    store
        .transaction(|tx| {
            tx.execute(
                "INSERT INTO agent_cards (group_id, identity, card) VALUES ('g', 'a', 'nope')",
                &[],
            )?;
            assert!(membership::cards(tx, "g").is_err());
            tx.execute(
                "INSERT INTO members (group_id, identity, role, instances) VALUES ('h', x'00', 'member', '[]')",
                &[],
            )?;
            assert!(membership::set_members(tx, "h", &[]).is_err());
            Ok(())
        })
        .unwrap();
}

#[test]
fn an_ended_invite_goes_with_its_join_requests_and_nothing_else() {
    let (_dir, store) = open();
    store
        .transaction(|tx| {
            for (invite, group) in [("inv-a", "g1"), ("inv-b", "g1")] {
                tx.execute(
                    "INSERT INTO invites (invite_id, group_id, expires_at, max_uses, created_at, \
                     status) VALUES (?, ?, 1, 1, 1, 'revoked')",
                    &[SqlValue::Text(invite.into()), SqlValue::Text(group.into())],
                )?;
                tx.execute(
                    "INSERT INTO join_ledger (request_id, invite_id, kp_ref, forget_after) \
                     VALUES (?, ?, 'kp', 9)",
                    &[
                        SqlValue::Text(format!("req-{invite}")),
                        SqlValue::Text(invite.into()),
                    ],
                )?;
            }
            membership::forget_ended_invite(tx, "inv-a")
        })
        .unwrap();
    let left = |table: &str| {
        store
            .transaction(|tx| {
                tx.query(
                    &format!("SELECT invite_id FROM {table} ORDER BY invite_id"),
                    &[],
                )
            })
            .unwrap()
            .into_iter()
            .map(|r| cell(&r[0]))
            .collect::<Vec<_>>()
    };
    assert_eq!(left("invites"), [json!("inv-b")]);
    assert_eq!(left("join_ledger"), [json!("inv-b")]);
}
