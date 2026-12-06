//! Contract vector `testdata/runtime-ledger.json`: the replay ledgers
//! (`agentconnect.runtime.ledger`) remember, load and purge as the Python
//! does, call by call, on the same copy of the data-directory fixture: each
//! answer, the core ledger's entries, and the `knock_ledger` and
//! `join_ledger` rows after every call; and `join_quota`, the refusals'
//! reasons and the entries' keys. The Python side is
//! `daemon/tests/test_ledger_vectors.py`.

use std::path::{Path, PathBuf};

use agentconnect_core::Error as CoreError;
use agentconnect_core::ledger::MemoryLedger;
use agentconnect_runtime::data_dir::{DB_KEY, DataDir};
use agentconnect_runtime::ledger::{
    KNOCK_ID_LEN, Ledger, LedgerError, entry_key, join_quota, load, purge, reason, remember,
};
use agentconnect_runtime::platform::{KeyStore, MemoryKeyStore, SqlCipherStorage, SqlValue, Tx};
use agentconnect_runtime::store::Store;
use agentconnect_runtime::store::ledger as knocks;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

fn testdata(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../testdata")
        .join(name)
}

fn vectors() -> Value {
    serde_json::from_str(&std::fs::read_to_string(testdata("runtime-ledger.json")).unwrap())
        .unwrap()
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

fn hexs(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn unhex(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
        .collect()
}

fn which(name: &str) -> Ledger {
    match name {
        "knock" => Ledger::Knock,
        "join" => Ledger::Join,
        other => panic!("ledger {other}"),
    }
}

fn cell(v: &SqlValue) -> Value {
    match v {
        SqlValue::Null => Value::Null,
        SqlValue::Integer(n) => json!(n),
        SqlValue::Text(s) => json!(s),
        other => panic!("a column these tables don't hold: {other:?}"),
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
    json!({
        "knock_ledger": rows("SELECT * FROM knock_ledger ORDER BY knock_id"),
        "join_ledger": rows("SELECT * FROM join_ledger ORDER BY request_id"),
    })
}

fn entries(core: &MemoryLedger) -> Value {
    Value::Array(
        core.entries()
            .iter()
            .map(|e| json!([hexs(&e.id), hexs(&e.key_package_ref), e.forget_after]))
            .collect(),
    )
}

/// A core error of the kind the Python's stand-in refused with.
fn refusal(kind: &str) -> CoreError {
    match kind {
        "replay" => CoreError::Replayed,
        "busy" => CoreError::LedgerFull,
        "malformed" => CoreError::Malformed("refused"),
        "expired" => CoreError::InviteExpired,
        other => panic!("kind {other}"),
    }
}

#[test]
fn the_quota_the_reasons_and_the_keys_are_the_pythons() {
    let v = vectors();
    for c in v["join_quota"].as_array().unwrap() {
        let got = join_quota(
            c["max_uses"].as_i64().unwrap(),
            c["per_invite"].as_i64().unwrap(),
        );
        assert_eq!(json!(got), c["quota"], "{c}");
    }
    for c in v["reasons"].as_array().unwrap() {
        let got = reason(
            which(c["ledger"].as_str().unwrap()),
            c["kind"].as_str().unwrap(),
        );
        assert_eq!(json!(got), c["reason"], "{c}");
    }
    for c in v["keys"].as_array().unwrap() {
        let key = entry_key(
            which(c["ledger"].as_str().unwrap()),
            c["id"].as_str().unwrap(),
        );
        assert_eq!(json!(hexs(&key.unwrap())), c["key"], "{c}");
    }
}

#[test]
fn the_ledgers_remember_load_and_purge_as_the_pythons_do() {
    let v = vectors();
    let scenarios = v["scenarios"].as_array().unwrap();
    assert!(scenarios.len() > 20);
    for (n, sc) in scenarios.iter().enumerate() {
        let ledger = which(sc["ledger"].as_str().unwrap());
        let (_dir, store) = open();
        let mut core = MemoryLedger::default();
        for (i, s) in sc["steps"].as_array().unwrap().iter().enumerate() {
            let a = &s["args"];
            let (got, rows) = store
                .transaction(|tx| {
                    let got = match s["op"].as_str().unwrap() {
                        "load" => {
                            let capacity =
                                usize::try_from(a["capacity"].as_u64().unwrap()).unwrap();
                            core = load(tx, ledger, capacity).unwrap();
                            if s["result"].is_null() {
                                Value::Null
                            } else {
                                json!(core.capacity())
                            }
                        }
                        "purge" => {
                            purge(tx, ledger, &mut core, a["now"].as_i64().unwrap())?;
                            Value::Null
                        }
                        "remember" => {
                            let entry_id = a["entry_id"].as_str().unwrap();
                            let kp_ref = unhex(a["kp_ref"].as_str().unwrap());
                            let until = a["forget_after"].as_i64().unwrap();
                            let refuse = a["refuse"].as_str();
                            // As the Python's stand-in: a refusal of the chosen kind,
                            // else the core ledger's own refusals (a seen entry, a
                            // full ledger, a knock id that isn't 16 bytes).
                            let mut remember_in = |c: &mut MemoryLedger| -> Result<(), CoreError> {
                                if let Some(kind) = refuse {
                                    return Err(refusal(kind));
                                }
                                let key = entry_key(ledger, entry_id)?;
                                if agentconnect_core::ledger::ReplayLedger::seen(c, &key, &kp_ref)?
                                {
                                    return Err(CoreError::Replayed);
                                }
                                if ledger == Ledger::Knock && key.len() != KNOCK_ID_LEN {
                                    return Err(CoreError::Malformed("ledger id must be 16 bytes"));
                                }
                                c.insert(key, kp_ref.clone(), u64::try_from(until).unwrap())
                            };
                            json!(remember(
                                tx,
                                ledger,
                                &mut core,
                                &mut remember_in,
                                entry_id,
                                &kp_ref,
                                until,
                                a["invite_id"].as_str(),
                            )?)
                        }
                        other => panic!("op {other}"),
                    };
                    Ok((got, tables(tx)))
                })
                .unwrap();
            assert_eq!(got, s["result"], "scenario {n} step {i}: {s}");
            assert_eq!(
                entries(&core),
                s["entries"],
                "scenario {n} step {i}: entries"
            );
            assert_eq!(rows, s["tables"], "scenario {n} step {i}: tables");
        }
    }
}

/// A stored knock id the ledger can't hold (not 16 bytes, or not canonical
/// base64url, as a foreign or hand-edited row): loading fails on it, as the
/// Python's does, and doesn't drop it; a request seen before must never
/// pass because its row was unreadable.
#[test]
fn a_stored_knock_id_the_ledger_cant_hold_fails_the_load() {
    let v = vectors();
    let cases = v["bad_rows"].as_array().unwrap();
    assert_eq!(cases.len(), 3);
    for c in cases {
        let (_dir, store) = open();
        let got = store
            .transaction(|tx| {
                knocks::ledger_add(
                    tx,
                    c["knock_id"].as_str().unwrap(),
                    "AAAAAAAAAAAAAAAAAAAAAA",
                    1,
                )?;
                Ok(load(tx, Ledger::Knock, 4).map(|_| ()))
            })
            .unwrap();
        match c["error"].as_str().unwrap() {
            "malformed" => assert!(
                matches!(&got, Err(LedgerError::Core(e)) if e.kind().as_str() == "malformed"),
                "{c}: {got:?}"
            ),
            _ => assert!(matches!(&got, Err(LedgerError::Core(_))), "{c}: {got:?}"),
        }
    }
}
