//! Contract vector `testdata/runtime-trust-store.json`: the typed store's
//! standing-rule functions answer and store exactly what the Python store's
//! do (`agentconnect.store`), call by call, on the same copy of the
//! data-directory fixture: the rows of `trust_rules`, `auto_connections`,
//! `open_identities`, `tier_budgets` and `rule_uses` as stored, and the open
//! rules' MAC key (ADR-011: one database for both runtimes). The Python
//! side is `daemon/tests/test_trust_vectors.py`.

use std::path::{Path, PathBuf};

use agentconnect_runtime::data_dir::{DB_KEY, DataDir};
use agentconnect_runtime::platform::{
    KeyStore, MemoryKeyStore, SqlCipherStorage, SqlValue, StorageError, Tx,
};
use agentconnect_runtime::pyjson::Json;
use agentconnect_runtime::store::Store;
use agentconnect_runtime::store::trust::{self, AutoConnection, RuleRow};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

const TABLES: [(&str, &str); 5] = [
    ("trust_rules", "name"),
    ("auto_connections", "group_id, identity"),
    ("open_identities", "rule, mac, at"),
    ("tier_budgets", "key"),
    ("rule_uses", "rule, at"),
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

fn cell(v: &SqlValue) -> Value {
    match v {
        SqlValue::Null => Value::Null,
        SqlValue::Integer(n) => json!(n),
        SqlValue::Text(s) => json!(s),
        other => panic!("a column these tables don't hold: {other:?}"),
    }
}

fn sql_value(v: &Value) -> SqlValue {
    match v {
        Value::Null => SqlValue::Null,
        Value::Number(n) => SqlValue::Integer(n.as_i64().unwrap()),
        Value::String(s) => SqlValue::Text(s.clone()),
        other => panic!("a setup value: {other}"),
    }
}

fn tables(tx: &dyn Tx) -> Value {
    let rows = |sql: &str| -> Value {
        Value::Array(
            tx.query(sql, &[])
                .unwrap()
                .iter()
                .map(|r| Value::Array(r.iter().map(cell).collect()))
                .collect(),
        )
    };
    let mut out = serde_json::Map::new();
    for (table, order) in TABLES {
        out.insert(
            table.into(),
            rows(&format!("SELECT * FROM {table} ORDER BY {order}")),
        );
    }
    out.insert(
        "kv".into(),
        rows("SELECT key, value FROM kv WHERE key LIKE 'open/%'"),
    );
    Value::Object(out)
}

fn rule_json(r: &RuleRow) -> Value {
    json!({
        "name": r.name,
        "kind": r.kind,
        "enabled": r.enabled,
        "created_at": r.created_at,
        "changed_at": r.changed_at,
        "caps": Value::from(&r.caps),
        "profile": r.profile,
        "purpose": r.purpose,
        "fields": Value::from(&r.fields),
    })
}

fn rule_of(v: &Value) -> RuleRow {
    let json = |v: &Value| serde_json::from_value::<Json>(v.clone()).unwrap();
    RuleRow {
        name: v["name"].as_str().unwrap().into(),
        kind: v["kind"].as_str().unwrap().into(),
        enabled: v["enabled"].as_bool().unwrap(),
        created_at: v["created_at"].as_i64().unwrap(),
        changed_at: v["changed_at"].as_i64().unwrap(),
        caps: json(&v["caps"]),
        profile: v["profile"].as_str().unwrap().into(),
        purpose: v["purpose"].as_str().map(str::to_owned),
        fields: json(&v["fields"]),
    }
}

fn auto_json(a: &AutoConnection) -> Value {
    json!({
        "group_id": a.group_id, "identity": a.identity, "rule": a.rule, "anchor": a.anchor,
        "via": a.via, "request_id": a.request_id, "rule_hash": a.rule_hash,
        "approved_at": a.approved_at, "expires_at": a.expires_at, "ended_at": a.ended_at,
        "display_name": a.display_name, "note": a.note, "directory": a.directory,
        "name": a.name, "ending": a.ending, "instances": a.instances,
        "owner_domain": a.owner_domain, "mailbox_id": a.mailbox_id,
        "introducer": a.introducer, "intro_id": a.intro_id, "intro_group": a.intro_group,
    })
}

fn auto_of(v: &Value) -> AutoConnection {
    let s = |k: &str| v[k].as_str().unwrap().to_owned();
    let o = |k: &str| v.get(k).and_then(Value::as_str).map(str::to_owned);
    AutoConnection {
        group_id: s("group_id"),
        identity: s("identity"),
        rule: s("rule"),
        anchor: s("anchor"),
        via: s("via"),
        request_id: s("request_id"),
        rule_hash: s("rule_hash"),
        approved_at: v["approved_at"].as_i64().unwrap(),
        expires_at: v.get("expires_at").and_then(Value::as_i64),
        ended_at: v.get("ended_at").and_then(Value::as_i64),
        display_name: o("display_name"),
        note: o("note"),
        directory: o("directory"),
        name: o("name"),
        ending: o("ending"),
        instances: o("instances"),
        owner_domain: o("owner_domain"),
        mailbox_id: o("mailbox_id"),
        introducer: o("introducer"),
        intro_id: o("intro_id"),
        intro_group: o("intro_group"),
    }
}

fn strings(v: &Value) -> Option<Vec<String>> {
    v.as_array()
        .map(|a| a.iter().map(|s| s.as_str().unwrap().to_owned()).collect())
}

fn step(tx: &mut dyn Tx, s: &Value) -> Result<Value, StorageError> {
    let a = &s["args"];
    let st = |k: &str| a[k].as_str().unwrap().to_owned();
    let i = |k: &str| a[k].as_i64().unwrap();
    let mut fresh = || s["fresh_key"].as_str().unwrap().to_owned();
    Ok(match s["op"].as_str().unwrap() {
        "put_rule" => {
            // Read from its text, in order: the caps and fields are written
            // with their keys sorted, whatever order they came in.
            let text = a["rule_text"].as_str().unwrap();
            let ordered: Json = serde_json::from_str(text).unwrap();
            let mut rule = rule_of(&serde_json::from_str(text).unwrap());
            rule.caps = ordered.get("caps").unwrap().clone();
            rule.fields = ordered.get("fields").unwrap().clone();
            trust::put_rule(tx, &rule)?;
            Value::Null
        }
        "rule" => trust::rule(tx, &st("name"))?.map_or(Value::Null, |r| rule_json(&r)),
        "rules" => Value::Array(trust::rules(tx)?.iter().map(rule_json).collect()),
        "delete_rule" => {
            trust::delete_rule(tx, &st("name"))?;
            Value::Null
        }
        "add_auto" => trust::add_auto(tx, &auto_of(&a["row"]))?.into(),
        "open_auto" => trust::open_auto(tx, &st("group_id"), &st("identity"))?.into(),
        "auto_connections" => Value::Object(
            trust::autos(tx, &st("group_id"))?
                .iter()
                .map(|(k, v)| (k.clone(), auto_json(v)))
                .collect(),
        ),
        "open_autos" => Value::Array(trust::open_autos(tx)?.iter().map(auto_json).collect()),
        "move_auto" => {
            trust::move_auto(
                tx,
                &st("group_id"),
                &st("identity"),
                &st("rule"),
                &st("anchor"),
                &st("rule_hash"),
                a["expires_at"].as_i64(),
            )?;
            Value::Null
        }
        "end_auto" => trust::end_auto(tx, &st("group_id"), &st("identity"), i("at"))?.into(),
        "set_ending" => trust::set_ending(
            tx,
            &st("group_id"),
            &st("identity"),
            &st("reason"),
            strings(&a["instances"]).as_deref(),
        )?
        .into(),
        "set_instances" => {
            trust::set_instances(
                tx,
                &st("group_id"),
                &st("identity"),
                strings(&a["instances"]).as_deref(),
            )?;
            Value::Null
        }
        "clear_ending" => {
            trust::clear_ending(tx, &st("group_id"), &st("identity"))?;
            Value::Null
        }
        "auto_ending" => json!(trust::ending(tx, &st("group_id"))?),
        "automatic" => Value::Array(
            trust::automatic(tx, i("since"))?
                .iter()
                .map(auto_json)
                .collect(),
        ),
        "purge_autos" => {
            trust::purge_autos(tx, i("before"))?;
            Value::Null
        }
        "forget_revoked" => {
            trust::forget_revoked(tx, &st("group_id"), &st("identity"))?;
            Value::Null
        }
        "live_count" => trust::live_count(tx, &st("rule"))?.into(),
        "live" => trust::live(tx, &st("rule"), &st("identity"))?.into(),
        "add_open" => {
            trust::add_open_identity(tx, &st("rule"), &st("identity"), i("at"), &mut fresh)?;
            Value::Null
        }
        "open_seen" => {
            trust::open_identity_seen(tx, &st("rule"), &st("identity"), i("since"), &mut fresh)?
                .into()
        }
        "purge_open" => {
            trust::purge_open_identities(tx, i("before"))?;
            Value::Null
        }
        "budget_take" => {
            let items: Vec<(String, i64, i64)> = a["items"]
                .as_array()
                .unwrap()
                .iter()
                .map(|x| {
                    (
                        x[0].as_str().unwrap().to_owned(),
                        x[1].as_i64().unwrap(),
                        x[2].as_i64().unwrap(),
                    )
                })
                .collect();
            trust::budget_take(tx, &items, i("day"))?.into()
        }
        "budget_purge" => {
            trust::budget_purge(tx, i("before_day"))?;
            Value::Null
        }
        "add_use" => {
            trust::add_use(tx, &st("rule"), i("at"))?;
            Value::Null
        }
        "uses_since" => trust::uses_since(tx, &st("rule"), i("since"))?.into(),
        "all_uses_since" => trust::all_uses_since(tx, i("since"))?.into(),
        "delete_uses" => {
            trust::delete_uses(tx, &st("rule"))?;
            Value::Null
        }
        "purge_uses" => {
            trust::purge_uses(tx, i("before"))?;
            Value::Null
        }
        "end" => Value::Null,
        other => panic!("unknown op {other}"),
    })
}

#[test]
fn the_rule_tables_are_the_pythons_call_by_call() {
    let v: Value = serde_json::from_str(
        &std::fs::read_to_string(testdata("runtime-trust-store.json")).unwrap(),
    )
    .unwrap();
    let (_dir, store) = open();
    store
        .transaction(|tx| {
            for row in v["setup"].as_array().unwrap() {
                let params: Vec<SqlValue> =
                    row[1].as_array().unwrap().iter().map(sql_value).collect();
                tx.execute(row[0].as_str().unwrap(), &params)?;
            }
            Ok(())
        })
        .unwrap();
    let steps = v["steps"].as_array().unwrap();
    assert!(steps.len() > 100);
    for (i, s) in steps.iter().enumerate() {
        let (got, rows) = store
            .transaction(|tx| Ok((step(tx, s)?, tables(tx))))
            .unwrap();
        assert_eq!(got, s["result"], "step {i}: {s}");
        if let Some(expected) = s.get("tables") {
            assert_eq!(&rows, expected, "step {i}: tables");
        }
    }
}

#[test]
fn a_row_the_python_store_wouldnt_write_is_refused() {
    let (_dir, store) = open();
    store
        .transaction(|tx| {
            tx.execute(
                "INSERT INTO trust_rules VALUES ('x', 'pinned', 2, 0, 0, '{}', 'standard', NULL, '{}')",
                &[],
            )?;
            assert!(trust::rule(tx, "x").is_err(), "enabled 2");
            tx.execute(
                "UPDATE trust_rules SET enabled = 1, caps = 'not json' WHERE name = 'x'",
                &[],
            )?;
            assert!(trust::rules(tx).is_err(), "caps that aren't JSON");
            tx.execute(
                "INSERT INTO kv (key, value) VALUES ('open/identity_mac_key', 'zz')",
                &[],
            )?;
            let mut fresh = || unreachable!("the key is there");
            assert!(trust::identity_mac(tx, "ac:v0:x", &mut fresh).is_err());
            Ok(())
        })
        .unwrap();
}

/// A budget whose stored sum is near the top of an `i64` is refused, as the
/// Python's unbounded sum is over its limit: the sum saturates, never wraps
/// round below the limit and lets the request through.
#[test]
fn a_budget_near_the_top_of_an_i64_is_refused_not_wrapped() {
    let (_dir, store) = open();
    store
        .transaction(|tx| {
            tx.execute(
                "INSERT INTO tier_budgets (key, day, used) VALUES ('k', 7, ?)",
                &[SqlValue::Integer(i64::MAX - 1)],
            )?;
            let items = [("k".to_owned(), 5, 10)];
            assert!(!trust::budget_take(tx, &items, 7)?);
            Ok(())
        })
        .unwrap();
}
