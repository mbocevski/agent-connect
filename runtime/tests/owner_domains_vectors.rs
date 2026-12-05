//! Contract vector `testdata/runtime-owner-domains.json`: the Rust
//! runtime's owner-domain checks give the verdicts the Python runtime's do
//! (`OwnerDomainChecks`: `check`, `standing`, `revoked`, `negative`,
//! `history`, `mark_told`), and fold and store each listing's history as it
//! does, call by call on the same copy of the data-directory fixture (ADR-011:
//! one database for both runtimes). The Python side is
//! `daemon/tests/test_discovery_vectors.py`.

use std::path::{Path, PathBuf};

use agentconnect_core::encoding::b64;
use agentconnect_runtime::data_dir::{DB_KEY, DataDir};
use agentconnect_runtime::owner_domains::{
    self, CHECK_TTL_SECS, FAILURE_GRACE_SECS, FAILURE_NOTICE_SECS, MAX_FETCHES, RECHECK_SECS,
};
use agentconnect_runtime::platform::{
    KeyStore, MemoryKeyStore, SqlCipherStorage, SqlValue, StorageError, Tx,
};
use agentconnect_runtime::store::Store;
use agentconnect_runtime::store::owner_domains::{self as table, OwnerDomainHistory};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};

const TABLES: [(&str, &str); 2] = [
    ("owner_domain_fetches", "domain"),
    ("owner_domain_history", "domain, identity, directory, name"),
];

fn testdata(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../testdata")
        .join(name)
}

fn vectors() -> Value {
    let text = std::fs::read_to_string(testdata("runtime-owner-domains.json")).unwrap();
    serde_json::from_str(&text).unwrap()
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

/// A stored value as the vectors write it: a BLOB as `{"blob": <b64>}`.
fn cell(v: &SqlValue) -> Value {
    match v {
        SqlValue::Null => Value::Null,
        SqlValue::Integer(n) => json!(n),
        SqlValue::Text(s) => json!(s),
        SqlValue::Blob(b) => json!({"blob": b64(b)}),
        SqlValue::Real(_) => panic!("a column these tables don't hold: {v:?}"),
    }
}

fn tables(tx: &dyn Tx) -> Value {
    let mut out = Map::new();
    for (table, order) in TABLES {
        let rows = tx
            .query(&format!("SELECT * FROM {table} ORDER BY {order}"), &[])
            .unwrap();
        let rows: Vec<Value> = rows
            .iter()
            .map(|r| Value::Array(r.iter().map(cell).collect()))
            .collect();
        out.insert(table.into(), Value::Array(rows));
    }
    Value::Object(out)
}

/// A history as the Python store's dict of it.
fn history_json(h: &OwnerDomainHistory) -> Value {
    json!({
        "last_vouched_at": h.last_vouched_at,
        "last_negative_at": h.last_negative_at,
        "last_negative": h.last_negative,
        "latest_at": h.latest_at,
        "latest": h.latest,
        "revoked_told_at": h.revoked_told_at,
    })
}

fn s<'a>(a: &'a Value, key: &str) -> &'a str {
    a[key].as_str().unwrap()
}

fn n(a: &Value, key: &str) -> i64 {
    a[key].as_i64().unwrap()
}

/// One step, run as the Python ran it: its answer (and, for `history`, the
/// negative verdict it stands on).
fn run(tx: &mut dyn Tx, step: &Value) -> Result<(Value, Value), StorageError> {
    let a = &step["args"];
    let listing = || {
        (
            s(a, "domain").to_owned(),
            s(a, "identity").to_owned(),
            s(a, "directory").to_owned(),
            s(a, "name").to_owned(),
        )
    };
    Ok(match step["op"].as_str().unwrap() {
        "put_fetch" => {
            let data = a["data"].as_str().map(str::as_bytes);
            table::put_fetch(tx, s(a, "domain"), n(a, "at"), data, a["failure"].as_str())?;
            (Value::Null, Value::Null)
        }
        "told_failure" => {
            table::told_failure(tx, s(a, "domain"), n(a, "at"))?;
            (Value::Null, Value::Null)
        }
        "check" => {
            let (d, i, dir, name) = listing();
            let got = owner_domains::check(tx, &d, &i, &dir, &name, n(a, "now"))?;
            (json!(got), Value::Null)
        }
        "standing" => {
            let (d, i, dir, name) = listing();
            let got = owner_domains::standing(tx, &d, &i, &dir, &name, n(a, "now"))?;
            (json!(got), Value::Null)
        }
        "revoked" => {
            let (d, i, dir, name) = listing();
            let got = owner_domains::revoked(tx, (&d, &i, &dir, &name), n(a, "now"))?;
            (json!(got), Value::Null)
        }
        "mark_told" => {
            let (d, i, dir, name) = listing();
            owner_domains::mark_told(tx, (&d, &i, &dir, &name), a["at"].as_i64())?;
            (Value::Null, Value::Null)
        }
        "history" => {
            let (d, i, dir, name) = listing();
            let key = (d.as_str(), i.as_str(), dir.as_str(), name.as_str());
            let stored = table::history(tx, key)?;
            let seen = owner_domains::history(tx, key)?;
            (
                stored.as_ref().map_or(Value::Null, history_json),
                json!(owner_domains::negative(&seen)),
            )
        }
        "end" => (Value::Null, Value::Null),
        other => panic!("unknown step {other}"),
    })
}

#[test]
fn the_limits_are_the_pythons() {
    let v = vectors();
    let limits = &v["limits"];
    assert_eq!(limits["check_ttl_secs"], CHECK_TTL_SECS);
    assert_eq!(limits["recheck_secs"], RECHECK_SECS);
    assert_eq!(limits["failure_grace_secs"], FAILURE_GRACE_SECS);
    assert_eq!(limits["max_fetches"], MAX_FETCHES);
    assert_eq!(limits["failure_notice_secs"], FAILURE_NOTICE_SECS);
}

#[test]
fn owner_domain_checks_answer_and_store_what_the_python_does() {
    let v = vectors();
    let (_dir, store) = open();
    let steps = v["steps"].as_array().unwrap();
    for (i, step) in steps.iter().enumerate() {
        let (result, negative) = store.transaction(|tx| run(tx, step)).unwrap();
        assert_eq!(result, step["result"], "step {i}: {step}");
        if step["op"] == "history" {
            assert_eq!(negative, step["negative"], "step {i}: {step}");
        }
        if let Some(want) = step.get("tables") {
            let got = store.transaction(|tx| Ok(tables(tx))).unwrap();
            assert_eq!(&got, want, "step {i}");
        }
    }
    // Every verdict of each check is in the file.
    let seen =
        |op: &str, result: Value| steps.iter().any(|s| s["op"] == op && s["result"] == result);
    for verdict in ["vouches", "does_not_vouch", "revoked", "failed"] {
        assert!(seen("standing", json!(verdict)), "standing {verdict}");
        assert!(seen("check", json!(verdict)), "check {verdict}");
    }
    assert!(seen("check", Value::Null) && seen("standing", Value::Null));
    assert!(seen("revoked", json!(true)) && seen("revoked", json!(false)));
}

/// No history, or one the Python store would never write (a verdict it doesn't know),
/// is an error, not a guess.
#[test]
fn a_history_of_an_unknown_verdict_is_refused() {
    let (_dir, store) = open();
    let key = ("example.com", "ac:v0:x", "directory.example.org", "planner");
    store
        .transaction(|tx| {
            // No fetch has made a history: no answer, not "still vouched".
            assert!(owner_domains::revoked(tx, key, 150).is_err());
            table::put_fetch(tx, key.0, 100, None, Some("blocked"))?;
            for bad in [
                OwnerDomainHistory {
                    latest_at: Some(1),
                    latest: Some("maybe".into()),
                    ..OwnerDomainHistory::default()
                },
                OwnerDomainHistory {
                    latest_at: Some(1),
                    ..OwnerDomainHistory::default()
                },
                OwnerDomainHistory {
                    last_negative_at: Some(1),
                    last_negative: Some("vouches".into()),
                    ..OwnerDomainHistory::default()
                },
                OwnerDomainHistory {
                    last_negative_at: Some(1),
                    ..OwnerDomainHistory::default()
                },
            ] {
                table::put_history(tx, key, &bad)?;
                assert!(owner_domains::check(tx, key.0, key.1, key.2, key.3, 150).is_err());
            }
            tx.execute(
                "UPDATE owner_domain_fetches SET data = 'text' WHERE domain = ?",
                &[SqlValue::Text(key.0.into())],
            )?;
            assert!(table::fetch(tx, key.0).is_err());
            Ok(())
        })
        .unwrap();
}
