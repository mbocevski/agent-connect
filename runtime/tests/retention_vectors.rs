//! Contract vector `testdata/runtime-retention.json`: the Rust runtime keeps
//! the Python runtime's retention limits, and trims its event and attempt
//! tables as `Engine._trim_tables` does, and purges settled inbox rows as
//! `Store.purge_settled_inbox` does on the data-directory fixture.

use std::path::Path;
use std::sync::Mutex;

use agentconnect_runtime::data_dir::{DB_KEY, DataDir};
use agentconnect_runtime::inbound::{Failure, Kind};
use agentconnect_runtime::platform::{KeyStore, MemoryKeyStore, SqlValue};
use agentconnect_runtime::retention::{self, Trimmed, Trimming, trim};
use agentconnect_runtime::store::{Store, inbox, settled};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

struct Fake<'a> {
    case: &'a Value,
    calls: Mutex<Vec<String>>,
}

impl Fake<'_> {
    fn call(&self, line: String) -> Result<(), Failure> {
        let mut calls = self.calls.lock().unwrap();
        calls.push(line);
        if self.case["fail_at"].as_u64() == Some(calls.len() as u64 - 1) {
            return Err(Failure {
                kind: Kind::Transient,
                group_id: None,
                reason: "injected".into(),
            });
        }
        Ok(())
    }
}

impl Trimming for Fake<'_> {
    fn events_purge(&self, before: i64, keep: i64) -> Result<(), Failure> {
        self.call(format!("events_purge:{before}:{keep}"))
    }

    fn attempts_purge(&self, before: i64) -> Result<(), Failure> {
        self.call(format!("attempts_purge:{before}"))
    }

    fn journal_keys(&self) -> Option<Vec<String>> {
        // Not a store call: it fails only as the core does.
        self.calls.lock().unwrap().push("journal_pending".into());
        if self.case["journal_fails"].as_bool() == Some(true) {
            return None;
        }
        Some(
            self.case["journal"]
                .as_array()
                .unwrap()
                .iter()
                .map(|k| k.as_str().unwrap().to_owned())
                .collect(),
        )
    }

    fn purge_settled(&self, before: i64) -> Result<(), Failure> {
        self.call(format!("purge_settled:{before}"))
    }

    fn checkpoint(&self) -> Result<bool, Failure> {
        self.call("checkpoint".into()).map(|()| true)
    }

    fn purge_settled_inbox(&self, before: i64, keep: &[String]) -> Result<(), Failure> {
        // As Python's json.dumps spells the list.
        let keep: Vec<String> = keep.iter().map(|k| format!("\"{k}\"")).collect();
        self.call(format!(
            "purge_settled_inbox:{before}:[{}]",
            keep.join(", ")
        ))
    }
}

fn vectors() -> Value {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../testdata/runtime-retention.json"
    );
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

#[test]
fn the_limits_are_the_pythons() {
    let v = vectors();
    let limits = &v["limits"];
    for (name, ours) in [
        ("MAX_EVENT_ROWS", retention::MAX_EVENT_ROWS),
        ("RETENTION_EVERY_SECS", retention::RETENTION_EVERY_SECS),
        ("HOP_MEMORY_SECS", retention::HOP_MEMORY_SECS),
        ("DAY_SECS", retention::DAY_SECS),
        (
            "DEFAULT_EVENT_RETENTION_DAYS",
            retention::DEFAULT_EVENT_RETENTION_DAYS,
        ),
        (
            "MAX_EVENT_RETENTION_DAYS",
            retention::MAX_EVENT_RETENTION_DAYS,
        ),
        ("QUEUE_KEEP", retention::QUEUE_KEEP),
        ("FEED_KEEP", retention::FEED_KEEP),
        ("FEED_RETENTION_SECS", retention::FEED_RETENTION_SECS),
        ("HANDLED_KEEP", retention::HANDLED_KEEP),
    ] {
        assert_eq!(limits[name].as_i64(), Some(ours), "{name}");
    }
    assert_eq!(
        limits.as_object().unwrap().len(),
        10,
        "every limit is checked"
    );
}

#[test]
fn the_tables_are_trimmed_as_the_python_trims_them() {
    let v = vectors();
    let cases = v["cases"].as_array().unwrap();
    assert!(cases.len() >= 80);
    let mut failures = 0;
    for case in cases {
        let fake = Fake {
            case,
            calls: Mutex::new(Vec::new()),
        };
        let mut trimmed = Trimmed::default();
        let days = case["days"].as_i64().unwrap();
        for (now, want) in case["steps"]
            .as_array()
            .unwrap()
            .iter()
            .zip(case["want"]["steps"].as_array().unwrap())
        {
            let before = fake.calls.lock().unwrap().len();
            let result = trim(&fake, now.as_i64().unwrap(), days, &mut trimmed);
            let calls = fake.calls.lock().unwrap()[before..].to_vec();
            let want_calls: Vec<String> = want["calls"]
                .as_array()
                .unwrap()
                .iter()
                .map(|c| c.as_str().unwrap().to_owned())
                .collect();
            assert_eq!(calls, want_calls, "{case}");
            assert_eq!(result.is_err(), want["failed"].as_bool().unwrap(), "{case}");
            failures += usize::from(result.is_err());
        }
    }
    assert!(failures > 10, "{failures}");
}

/// Trimmed while the clock was an hour ahead: the next time comes after the
/// interval from when it was put right.
#[test]
fn a_clock_put_back_keeps_no_trim_waiting() {
    let v = vectors();
    let case = v["cases"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| {
            let steps = c["want"]["steps"].as_array().unwrap();
            steps.iter().all(|s| s["failed"] == false)
        })
        .unwrap();
    let fake = Fake {
        case,
        calls: Mutex::new(Vec::new()),
    };
    let mut trimmed = Trimmed::default();
    let mut due = |now| trim(&fake, now, 30, &mut trimmed).unwrap();
    assert!(due(1_000_000 + 3_600));
    assert!(!due(1_000_000));
    assert!(!due(999_999 + retention::RETENTION_EVERY_SECS));
    assert!(due(1_000_000 + retention::RETENTION_EVERY_SECS));
}

fn cell(v: &SqlValue) -> Value {
    match v {
        SqlValue::Null => Value::Null,
        SqlValue::Integer(n) => json!(n),
        SqlValue::Text(s) => json!(s),
        other => panic!("a column the inbox tables don't hold: {other:?}"),
    }
}

#[test]
fn settled_inbox_rows_are_purged_as_the_python_purges_them() {
    let v = vectors();
    let cases = v["inbox_purge"].as_array().unwrap();
    assert!(cases.len() >= 10);
    let mut purged_any = false;
    for case in cases {
        let dir = tempfile::tempdir().unwrap();
        let data = Path::new(env!("CARGO_MANIFEST_DIR")).join("../testdata/data-dir");
        for name in ["mls.sqlite3", "daemon.sqlite3"] {
            std::fs::copy(data.join(name), dir.path().join(name)).unwrap();
        }
        let keys = MemoryKeyStore::new();
        keys.put(
            DB_KEY,
            &Sha256::digest(b"agentconnect/test/data-dir-db-key"),
        )
        .unwrap();
        let store = Store::new(DataDir::open(dir.path(), &keys).unwrap().daemon);
        let mut purged = None;
        for step in case["steps"].as_array().unwrap() {
            let s = |i: usize| step[i].as_str().unwrap().to_owned();
            match step[0].as_str().unwrap() {
                "record" => store
                    .transaction(|tx| {
                        inbox::record(
                            tx,
                            &s(1),
                            &s(2),
                            step[3].as_str(),
                            &s(4),
                            step[5].as_i64().unwrap(),
                            None,
                            None,
                        )
                    })
                    .unwrap(),
                "unacked" => store
                    .transaction(|tx| inbox::mark_unacked(tx, &s(1), &s(2)))
                    .unwrap(),
                "ack" => store
                    .transaction(|tx| {
                        tx.execute(
                            "INSERT OR IGNORE INTO inbox_acks (inbox_seq, adapter) \
                             SELECT seq, ? FROM inbox WHERE sender = ? AND msg_id = ?",
                            &[
                                SqlValue::Text(s(3)),
                                SqlValue::Text(s(1)),
                                SqlValue::Text(s(2)),
                            ],
                        )
                        .map(drop)
                    })
                    .unwrap(),
                _ => {
                    let keep: Vec<String> = step[2]
                        .as_array()
                        .unwrap()
                        .iter()
                        .map(|k| k.as_str().unwrap().to_owned())
                        .collect();
                    let before = step[1].as_i64().unwrap();
                    purged = Some(
                        store
                            .transaction(|tx| inbox::purge_settled(tx, before, &keep))
                            .unwrap(),
                    );
                }
            }
        }
        assert_eq!(json!(purged), case["purged"], "{case}");
        purged_any |= purged.unwrap_or(0) > 0;
        let (rows, acks) = store
            .transaction(|tx| {
                let rows = |sql: &str| -> Result<Value, _> {
                    Ok(Value::Array(
                        tx.query(sql, &[])?
                            .iter()
                            .map(|r| Value::Array(r.iter().map(cell).collect()))
                            .collect(),
                    ))
                };
                Ok((
                    rows("SELECT sender, msg_id, state, received_at, unacked FROM inbox ORDER BY seq")?,
                    rows("SELECT inbox_seq, adapter FROM inbox_acks ORDER BY inbox_seq, adapter")?,
                ))
            })
            .unwrap();
        assert_eq!(rows, case["inbox"], "{case}");
        assert_eq!(acks, case["acks"], "{case}");
    }
    assert!(purged_any);
}

fn sql_value(v: &Value) -> SqlValue {
    match v {
        Value::Null => SqlValue::Null,
        Value::Number(n) => SqlValue::Integer(n.as_i64().unwrap()),
        Value::String(s) => SqlValue::Text(s.clone()),
        other => panic!("a setup argument the vectors don't use: {other}"),
    }
}

#[test]
fn settled_rows_are_retired_as_the_python_retires_them() {
    let v = vectors();
    let cases = v["settled_purge"].as_array().unwrap();
    assert!(cases.len() >= 10);
    let dumps = v["settled_dumps"].as_object().unwrap();
    for case in cases {
        let dir = tempfile::tempdir().unwrap();
        let data = Path::new(env!("CARGO_MANIFEST_DIR")).join("../testdata/data-dir");
        for name in ["mls.sqlite3", "daemon.sqlite3"] {
            std::fs::copy(data.join(name), dir.path().join(name)).unwrap();
        }
        let keys = MemoryKeyStore::new();
        keys.put(
            DB_KEY,
            &Sha256::digest(b"agentconnect/test/data-dir-db-key"),
        )
        .unwrap();
        let store = Store::new(DataDir::open(dir.path(), &keys).unwrap().daemon);
        store
            .transaction(|tx| {
                for step in case["setup"].as_array().unwrap() {
                    let args: Vec<SqlValue> =
                        step[1].as_array().unwrap().iter().map(sql_value).collect();
                    tx.execute(step[0].as_str().unwrap(), &args)?;
                }
                Ok(())
            })
            .unwrap();
        let before = case["before"].as_i64().unwrap();
        store.transaction(|tx| settled::purge(tx, before)).unwrap();
        for (table, sql) in dumps {
            let left = store
                .transaction(|tx| {
                    Ok(Value::Array(
                        tx.query(sql.as_str().unwrap(), &[])?
                            .iter()
                            .map(|r| Value::Array(r.iter().map(cell).collect()))
                            .collect(),
                    ))
                })
                .unwrap();
            assert_eq!(left, case["left"][table], "{table}: {case}");
        }
    }
}
