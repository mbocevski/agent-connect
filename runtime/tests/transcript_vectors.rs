//! Contract vector `testdata/runtime-transcript.json`: a group's transcript
//! is written and trimmed as the Python store does it
//! (`store::policy::transcript_add`): seeded runs on a copy of the
//! data-directory fixture whose `transcript` and `transcript_bytes` match the
//! Python's after every entry, and what the reader answers at the end. The
//! Python side is `daemon/tests/test_runtime_vectors.py`.

use std::path::{Path, PathBuf};

use agentconnect_runtime::data_dir::{DB_KEY, DataDir};
use agentconnect_runtime::platform::{KeyStore, MemoryKeyStore, SqlValue, Storage as _, Tx};
use agentconnect_runtime::pyjson::Json;
use agentconnect_runtime::store::policy::{self, TranscriptKeep, TranscriptRow};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

const TABLES: [(&str, &str); 2] = [
    ("transcript", "SELECT * FROM transcript ORDER BY seq"),
    (
        "transcript_bytes",
        "SELECT * FROM transcript_bytes ORDER BY group_id",
    ),
];

fn testdata(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../testdata")
        .join(name)
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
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
    let mut out = serde_json::Map::new();
    for (table, query) in TABLES {
        let rows = tx.query(query, &[]).unwrap();
        out.insert(
            table.into(),
            Value::Array(
                rows.iter()
                    .map(|r| Value::Array(r.iter().map(cell).collect()))
                    .collect(),
            ),
        );
    }
    Value::Object(out)
}

/// The tables' SHA-256 as the Python takes it: over their compact JSON,
/// keys sorted (the rows are arrays, so only the table names are keys).
fn digest(tables: &Value) -> String {
    let mut names: Vec<&String> = tables.as_object().unwrap().keys().collect();
    names.sort();
    let body: Vec<String> = names
        .iter()
        .map(|n| format!("{}:{}", json!(n), tables[n.as_str()]))
        .collect();
    hex(&Sha256::digest(
        format!("{{{}}}", body.join(",")).as_bytes(),
    ))
}

fn one(tx: &dyn Tx, sql: &str) -> Vec<Vec<SqlValue>> {
    tx.query(sql, &[]).unwrap()
}

fn n(v: &SqlValue) -> i64 {
    match v {
        SqlValue::Integer(n) => *n,
        other => panic!("a count: {other:?}"),
    }
}

/// The byte totals are a recount of the rows, kept in the same transaction
/// as the entry and its trims, and no group, sender or total is over its
/// limit.
fn kept_within(tx: &dyn Tx, keep: TranscriptKeep, step: usize) {
    let recount = one(
        tx,
        "SELECT group_id, SUM(size) FROM transcript GROUP BY group_id ORDER BY group_id",
    );
    let kept = one(
        tx,
        "SELECT group_id, bytes FROM transcript_bytes ORDER BY group_id",
    );
    assert_eq!(kept, recount, "step {step}: the totals are a recount");
    for row in one(
        tx,
        "SELECT COUNT(*), SUM(size) FROM transcript GROUP BY group_id",
    ) {
        assert!(n(&row[0]) <= keep.rows, "step {step}: a group's rows");
        assert!(
            n(&row[1]) <= keep.group_bytes,
            "step {step}: a group's bytes"
        );
    }
    for row in one(
        tx,
        "SELECT COUNT(*) FROM transcript GROUP BY group_id, sender",
    ) {
        assert!(
            n(&row[0]) <= keep.sender_rows,
            "step {step}: a sender's rows"
        );
    }
    let total = one(tx, "SELECT COALESCE(SUM(size), 0) FROM transcript");
    assert!(
        n(&total[0][0]) <= keep.total_bytes,
        "step {step}: all groups' bytes"
    );
}

#[test]
fn the_transcript_is_the_pythons_after_every_entry() {
    let v: Value = serde_json::from_str(
        &std::fs::read_to_string(testdata("runtime-transcript.json")).unwrap(),
    )
    .unwrap();
    let keys = MemoryKeyStore::new();
    keys.put(
        DB_KEY,
        &Sha256::digest(b"agentconnect/test/data-dir-db-key"),
    )
    .unwrap();
    for story in v["runs"].as_array().unwrap() {
        let dir = tempfile::tempdir().unwrap();
        for name in ["mls.sqlite3", "daemon.sqlite3"] {
            std::fs::copy(testdata("data-dir").join(name), dir.path().join(name)).unwrap();
        }
        let store = DataDir::open(dir.path(), &keys).unwrap().daemon;
        let l = &story["limits"];
        let keep = TranscriptKeep {
            rows: l["max_rows"].as_i64().unwrap(),
            sender_rows: l["max_sender_rows"].as_i64().unwrap(),
            group_bytes: l["max_group_bytes"].as_i64().unwrap(),
            total_bytes: l["max_bytes"].as_i64().unwrap(),
        };
        for (i, step) in story["steps"].as_array().unwrap().iter().enumerate() {
            let c = &step["call"];
            let s = |k: &str| c[k].as_str().unwrap();
            let inner = Json::from(&c["inner"]);
            let row = TranscriptRow {
                group_id: s("group_id"),
                at: c["at"].as_i64().unwrap(),
                direction: s("direction"),
                sender: s("sender"),
                msg_id: s("msg_id"),
                kind: s("kind"),
                inner: &inner,
            };
            let now = store
                .transaction(|tx| {
                    policy::transcript_add(tx, &row, keep)?;
                    Ok(tables(&*tx))
                })
                .unwrap();
            assert_eq!(digest(&now), step["digest"].as_str().unwrap(), "step {i}");
            store
                .transaction(|tx| {
                    kept_within(&*tx, keep, i);
                    Ok(())
                })
                .unwrap();
        }
        let (end, total, read) = store
            .transaction(|tx| {
                let mut read = serde_json::Map::new();
                for g in ["g", "h", "k", "none"] {
                    let rows: Vec<Value> = policy::transcript(&*tx, g, 0, 3)?
                        .iter()
                        .map(Value::from)
                        .collect();
                    read.insert(
                        g.into(),
                        json!({"bytes": policy::transcript_bytes(&*tx, Some(g))?, "rows": rows}),
                    );
                }
                Ok((tables(&*tx), policy::transcript_bytes(&*tx, None)?, read))
            })
            .unwrap();
        assert_eq!(end, story["tables"]);
        assert_eq!(json!(total), story["bytes"]);
        assert_eq!(Value::Object(read), story["read"]);
    }
}

/// A transcript entry holds a whole message: its `Debug` names the entry
/// and never shows the message.
#[test]
fn a_transcript_entry_debug_leaves_the_message_out() {
    let body = "the body nobody logs";
    let inner = Json::Object(vec![(
        "body".into(),
        Json::Object(vec![("text".into(), Json::String(body.into()))]),
    )]);
    let row = TranscriptRow {
        group_id: "g",
        at: 1,
        direction: "in",
        sender: "ac:v0:a",
        msg_id: "m1",
        kind: "a2a.message",
        inner: &inner,
    };
    let shown = format!("{row:?}");
    assert!(shown.contains("m1"), "{shown}");
    assert!(!shown.contains(body) && !shown.contains("inner"), "{shown}");
}

fn fixture_store() -> (
    tempfile::TempDir,
    agentconnect_runtime::platform::SqlCipherStorage,
) {
    let keys = MemoryKeyStore::new();
    keys.put(
        DB_KEY,
        &Sha256::digest(b"agentconnect/test/data-dir-db-key"),
    )
    .unwrap();
    let dir = tempfile::tempdir().unwrap();
    for f in ["mls.sqlite3", "daemon.sqlite3"] {
        std::fs::copy(testdata("data-dir").join(f), dir.path().join(f)).unwrap();
    }
    let store = DataDir::open(dir.path(), &keys).unwrap().daemon;
    store
        .transaction(|tx| {
            tx.execute("DELETE FROM transcript", &[])?;
            tx.execute("DELETE FROM transcript_bytes", &[]).map(drop)
        })
        .unwrap();
    (dir, store)
}

/// A group's total that no entries back (a store an older daemon left
/// stale) is dropped once trimming has deleted every entry it has, as the
/// Python's `_drop_oldest_transcript` does: the trim ends, and nothing of
/// that group is left.
#[test]
fn a_stale_total_with_no_entries_left_is_dropped() {
    let (_dir, store) = fixture_store();
    let inner = Json::Object(vec![("v".into(), Json::Number(0.into()))]);
    let keep = TranscriptKeep {
        rows: 100,
        sender_rows: 100,
        group_bytes: 1_000,
        total_bytes: 1 << 30,
    };
    let left = store
        .transaction(|tx| {
            tx.execute(
                "INSERT INTO transcript_bytes (group_id, bytes) VALUES ('g', 1000000)",
                &[],
            )?;
            policy::transcript_add(
                tx,
                &TranscriptRow {
                    group_id: "g",
                    at: 1,
                    direction: "in",
                    sender: "ac:v0:a",
                    msg_id: "m1",
                    kind: "a2a.message",
                    inner: &inner,
                },
                keep,
            )?;
            Ok((
                one(&*tx, "SELECT count(*) FROM transcript"),
                one(&*tx, "SELECT count(*) FROM transcript_bytes"),
            ))
        })
        .unwrap();
    assert_eq!(
        left,
        (
            vec![vec![SqlValue::Integer(0)]],
            vec![vec![SqlValue::Integer(0)]]
        )
    );
}

/// An entry whose stored message isn't JSON is the store's failure when
/// read, never an entry with its message left out.
#[test]
fn an_entry_whose_message_isnt_json_fails_the_read() {
    let (_dir, store) = fixture_store();
    let got = store
        .transaction(|tx| {
            tx.execute(
                "INSERT INTO transcript (group_id, at, direction, sender, msg_id, kind, inner, \
                 size) VALUES ('g', 1, 'in', 'ac:v0:a', 'm1', 'a2a.message', '{not json', 9)",
                &[],
            )?;
            Ok(policy::transcript(&*tx, "g", 0, 10))
        })
        .unwrap();
    assert!(
        matches!(
            &got,
            Err(agentconnect_runtime::platform::StorageError::Backend(_))
        ),
        "{got:?}"
    );
}

fn add(
    tx: &mut dyn Tx,
    group_id: &str,
    msg_id: &str,
    keep: TranscriptKeep,
) -> Result<(), agentconnect_runtime::platform::StorageError> {
    let inner = Json::Object(vec![("v".into(), Json::Number(0.into()))]);
    policy::transcript_add(
        tx,
        &TranscriptRow {
            group_id,
            at: 1,
            direction: "in",
            sender: "ac:v0:a",
            msg_id,
            kind: "a2a.message",
            inner: &inner,
        },
        keep,
    )
}

/// A total for all groups that a corrupt row of another group holds up (a
/// total with no entries behind it): the trim drops that row, the group
/// holding the most, and ends; the entry just kept stays.
#[test]
fn a_corrupt_total_of_another_group_ends_the_trim() {
    let (_dir, store) = fixture_store();
    let keep = TranscriptKeep {
        rows: 100,
        sender_rows: 100,
        group_bytes: 1 << 20,
        total_bytes: 1_000,
    };
    let left = store
        .transaction(|tx| {
            tx.execute(
                "INSERT INTO transcript_bytes (group_id, bytes) VALUES ('h', 1000000000000)",
                &[],
            )?;
            add(tx, "g", "m1", keep)?;
            Ok((
                one(&*tx, "SELECT msg_id FROM transcript"),
                one(&*tx, "SELECT group_id FROM transcript_bytes"),
            ))
        })
        .unwrap();
    assert_eq!(
        left,
        (
            vec![vec![SqlValue::Text("m1".into())]],
            vec![vec![SqlValue::Text("g".into())]]
        )
    );
}

/// A limit for all groups below nothing: every entry and total goes, and
/// then the trim stops instead of looking for more to drop.
#[test]
fn a_total_limit_below_nothing_empties_the_transcript_and_stops() {
    let (_dir, store) = fixture_store();
    let keep = TranscriptKeep {
        rows: 100,
        sender_rows: 100,
        group_bytes: 1 << 20,
        total_bytes: -1,
    };
    let left = store
        .transaction(|tx| {
            add(tx, "g", "m1", keep)?;
            Ok((
                one(&*tx, "SELECT count(*) FROM transcript"),
                one(&*tx, "SELECT count(*) FROM transcript_bytes"),
            ))
        })
        .unwrap();
    assert_eq!(
        left,
        (
            vec![vec![SqlValue::Integer(0)]],
            vec![vec![SqlValue::Integer(0)]]
        )
    );
}
