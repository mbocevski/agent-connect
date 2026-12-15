//! Contract vector `testdata/runtime-introductions-store.json`: the Python
//! store's calls on the `introductions` table (`agentconnect.store`, ADR-007
//! Decision 5) and `agentconnect_runtime::store::introductions` answer the
//! same and leave the same rows, call by call, on the same copy of the
//! data-directory fixture. The Python side is
//! `daemon/tests/test_introductions_vectors.py`.

use std::path::{Path, PathBuf};

use agentconnect_runtime::data_dir::{DB_KEY, DataDir};
use agentconnect_runtime::platform::{
    KeyStore, MemoryKeyStore, SqlCipherStorage, SqlValue, StorageError, Tx,
};
use agentconnect_runtime::store::Store;
use agentconnect_runtime::store::introductions::{self, IntroductionRow, Void};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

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

fn hex(b: &[u8]) -> Value {
    json!({"hex": b.iter().map(|x| format!("{x:02x}")).collect::<String>()})
}

fn unhex(v: &Value) -> Vec<u8> {
    let s = v["hex"].as_str().unwrap();
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn cell(v: &SqlValue) -> Value {
    match v {
        SqlValue::Null => Value::Null,
        SqlValue::Integer(n) => json!(n),
        SqlValue::Text(s) => json!(s),
        SqlValue::Blob(b) => hex(b),
        other => panic!("a column the table doesn't hold: {other:?}"),
    }
}

fn table(tx: &dyn Tx) -> Value {
    let rows = tx
        .query("SELECT * FROM introductions ORDER BY intro_id", &[])
        .unwrap();
    Value::Array(
        rows.iter()
            .map(|r| Value::Array(r.iter().map(cell).collect()))
            .collect(),
    )
}

fn s(v: &Value) -> String {
    v.as_str().unwrap().to_owned()
}

fn row_in(v: &Value) -> IntroductionRow {
    IntroductionRow {
        intro_id: s(&v["intro_id"]),
        group_id: s(&v["group_id"]),
        introducer: s(&v["introducer"]),
        instance_id: s(&v["instance_id"]),
        introduced: s(&v["introduced"]),
        issued_at: v["issued_at"].as_i64().unwrap(),
        expires_at: v["expires_at"].as_i64().unwrap(),
        origin: s(&v["origin"]),
        object: unhex(&v["object"]),
        sig_key: unhex(&v["sig_key"]),
        received_at: v["received_at"].as_i64().unwrap(),
        status: s(&v["status"]),
        request_id: v["request_id"].as_str().map(str::to_owned),
    }
}

fn row_out(r: &IntroductionRow) -> Value {
    json!({
        "intro_id": r.intro_id,
        "group_id": r.group_id,
        "introducer": r.introducer,
        "instance_id": r.instance_id,
        "introduced": r.introduced,
        "issued_at": r.issued_at,
        "expires_at": r.expires_at,
        "origin": r.origin,
        "object": hex(&r.object),
        "sig_key": hex(&r.sig_key),
        "received_at": r.received_at,
        "status": r.status,
        "request_id": r.request_id,
    })
}

fn opt<'a>(v: &'a Value, key: &str) -> Option<&'a str> {
    v[key].as_str()
}

/// One call through the Rust, and what it answered as the vectors keep it.
fn step(tx: &mut dyn Tx, st: &Value) -> Result<Value, StorageError> {
    let a = &st["args"];
    let now = || a["now"].as_i64().unwrap();
    Ok(match st["op"].as_str().unwrap() {
        "tick" | "end" => Value::Null,
        "add" => {
            introductions::add(tx, &row_in(&a["row"]))?;
            Value::Null
        }
        "get" => introductions::get(tx, a["intro_id"].as_str().unwrap())?
            .as_ref()
            .map_or(Value::Null, row_out),
        "count_kept" => json!(introductions::count_kept(tx, now())?),
        "next_purge" => json!(introductions::next_purge(tx)?),
        "unused_of" => Value::Array(
            introductions::unused_of(tx, a["introduced"].as_str().unwrap(), now())?
                .iter()
                .map(row_out)
                .collect(),
        ),
        "count_from" => json!(introductions::count_from(
            tx,
            a["introducer"].as_str().unwrap(),
            now()
        )?),
        "unused_from" => json!(introductions::unused_from(
            tx,
            a["introducer"].as_str().unwrap(),
            now()
        )?),
        "set_status" => json!(introductions::set_status(
            tx,
            a["intro_id"].as_str().unwrap(),
            a["status"].as_str().unwrap(),
            opt(a, "request_id"),
            a["expect"].as_str().unwrap(),
        )?),
        "void" => json!(introductions::void(
            tx,
            Void {
                group_id: opt(a, "group_id"),
                introducer: opt(a, "introducer"),
                introduced: opt(a, "introduced"),
                instance_id: opt(a, "instance_id"),
            },
        )?),
        "purge" => json!(introductions::purge(
            tx,
            a["expired_before"].as_i64().unwrap()
        )?),
        other => panic!("a call the vectors don't have: {other}"),
    })
}

#[test]
fn the_introductions_table_is_the_pythons_call_by_call() {
    let v: Value = serde_json::from_str(
        &std::fs::read_to_string(testdata("runtime-introductions-store.json")).unwrap(),
    )
    .unwrap();
    let (_dir, store) = open();
    let steps = v["steps"].as_array().unwrap();
    assert!(steps.len() > 300);
    let mut refused = 0;
    for (i, st) in steps.iter().enumerate() {
        // Each call in a transaction of its own, as the Python's runs alone;
        // one refused leaves nothing behind.
        let got = store.transaction(|tx| step(tx, st));
        match (&got, st.get("error")) {
            (Ok(value), None) => assert_eq!(value, &st["result"], "step {i}: {st}"),
            (Err(_), Some(_)) => refused += 1,
            (got, want) => panic!("step {i}: {got:?}, the Python: {want:?}: {st}"),
        }
        if let Some(expected) = st.get("table") {
            let rows = store.transaction(|tx| Ok(table(tx))).unwrap();
            assert_eq!(&rows, expected, "step {i}: the table");
        }
    }
    assert!(refused > 0, "no step adds an intro_id already kept");
}

/// An introductions rule whose stored fields aren't its kind's shape picks
/// no introduction, never one a rule can't vouch for; the same rule with
/// well-formed fields picks it (the control).
#[test]
fn a_rule_whose_fields_arent_its_kinds_shape_picks_nothing() {
    use agentconnect_runtime::introductions::pick;
    use agentconnect_runtime::trust::Introduced;

    let introducer = format!("ac:v0:{}", "B".repeat(43));
    let intro = Introduced {
        intro_id: "i1".into(),
        introducer: introducer.clone(),
        origin: "human".into(),
        verified: true,
        eligible: true,
    };
    let (_dir, store) = open();
    let picked = |fields: &str| {
        store
            .transaction(|tx| {
                tx.execute(
                    "INSERT OR REPLACE INTO trust_rules (name, kind, enabled, created_at, \
                     changed_at, caps, profile, purpose, fields) \
                     VALUES ('friends', 'introductions', 1, 0, 0, '{}', 'standard', NULL, ?)",
                    &[agentconnect_runtime::platform::SqlValue::Text(
                        fields.into(),
                    )],
                )?;
                pick(tx, "friends", std::slice::from_ref(&intro))
            })
            .unwrap()
    };
    let well_formed = format!(r#"{{"from": ["{introducer}"], "require_verified": true}}"#);
    assert_eq!(picked(&well_formed), Some(intro.clone()));
    for odd in [
        format!(r#"{{"from": "{introducer}"}}"#),
        format!(r#"{{"from": ["{introducer}"], "require_verified": "yes"}}"#),
        format!(r#"{{"from": ["{introducer}"], "colour": "red"}}"#),
        r#"{"require_verified": true}"#.to_owned(),
        "[]".to_owned(),
    ] {
        assert_eq!(picked(&odd), None, "{odd}");
    }
}

/// A kept introduction whose signed object isn't a blob (a row the Python
/// store never writes) is refused as corrupt, not read.
#[test]
fn an_introduction_whose_object_isnt_a_blob_is_corrupt() {
    let (_dir, store) = open();
    let derived =
        |label: &str| Sha256::digest(format!("agentconnect/test/intro-store/{label}")).to_vec();
    let row = IntroductionRow {
        intro_id: "intro-corrupt".into(),
        group_id: "g".into(),
        introducer: "ac:v0:introducer".into(),
        instance_id: "0101010101010101".into(),
        introduced: "ac:v0:introduced".into(),
        issued_at: 1_800_000_000,
        expires_at: 1_800_086_400,
        origin: "human".into(),
        object: derived("object"),
        sig_key: derived("sig_key"),
        received_at: 1_800_000_000,
        status: "unused".into(),
        request_id: None,
    };
    store
        .transaction(|tx| introductions::add(tx, &row))
        .unwrap();
    assert_eq!(
        store.transaction(|tx| introductions::get(tx, "intro-corrupt")),
        Ok(Some(row))
    );
    store
        .transaction(|tx| {
            tx.execute(
                "UPDATE introductions SET object = 'not a blob' WHERE intro_id = ?",
                &[SqlValue::Text("intro-corrupt".into())],
            )
            .map(drop)
        })
        .unwrap();
    assert_eq!(
        store.transaction(|tx| introductions::get(tx, "intro-corrupt")),
        Err(StorageError::Corrupt("introductions".into()))
    );
}
