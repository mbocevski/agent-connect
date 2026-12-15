//! Contract vector `testdata/runtime-succession-store.json`: the Python
//! store's calls on the `succession_votes` table (`agentconnect.store`,
//! ADR-008) and `agentconnect_runtime::store::succession` answer the same and
//! leave the same rows, call by call, on the same copy of the data-directory
//! fixture. The Python side is `daemon/tests/test_succession_vectors.py`.

use std::path::{Path, PathBuf};

use agentconnect_runtime::data_dir::{DB_KEY, DataDir};
use agentconnect_runtime::platform::{
    KeyStore, MemoryKeyStore, SqlCipherStorage, SqlValue, StorageError, Tx,
};
use agentconnect_runtime::store::Store;
use agentconnect_runtime::store::succession::{self, VoteRow};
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
        .query(
            "SELECT * FROM succession_votes ORDER BY group_id, voter, old_owner",
            &[],
        )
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

fn row_out(r: &VoteRow) -> Value {
    json!({
        "group_id": r.group_id,
        "voter": r.voter,
        "old_owner": r.old_owner,
        "new_owner": r.new_owner,
        "round": r.round,
        "seq": r.seq,
        "expires_at": r.expires_at,
        "vote": hex(&r.vote),
        "received_at": r.received_at,
    })
}

fn step(tx: &mut dyn Tx, st: &Value) -> Result<Value, StorageError> {
    let a = &st["args"];
    let n = |k: &str| a[k].as_i64().unwrap();
    Ok(match st["op"].as_str().unwrap() {
        "tick" | "end" => Value::Null,
        "put" => {
            succession::put(
                tx,
                &VoteRow {
                    group_id: s(&a["group_id"]),
                    voter: s(&a["voter"]),
                    old_owner: s(&a["old_owner"]),
                    new_owner: s(&a["new_owner"]),
                    round: n("round"),
                    seq: n("seq"),
                    expires_at: n("expires_at"),
                    vote: unhex(&a["vote"]),
                    received_at: n("received_at"),
                },
            )?;
            Value::Null
        }
        "votes" => Value::Array(
            succession::votes(tx, a["group_id"].as_str().unwrap())?
                .iter()
                .map(row_out)
                .collect(),
        ),
        "delete" => {
            succession::delete(
                tx,
                a["group_id"].as_str().unwrap(),
                a["voter"].as_str().unwrap(),
                a["old_owner"].as_str().unwrap(),
            )?;
            Value::Null
        }
        "purge" => json!(succession::purge(tx, n("now"))?),
        "next_expiry" => json!(succession::next_expiry(tx)?),
        other => panic!("a call the vectors don't have: {other}"),
    })
}

#[test]
fn the_succession_votes_table_is_the_pythons_call_by_call() {
    let v: Value = serde_json::from_str(
        &std::fs::read_to_string(testdata("runtime-succession-store.json")).unwrap(),
    )
    .unwrap();
    let (_dir, store) = open();
    let steps = v["steps"].as_array().unwrap();
    assert!(steps.len() > 200);
    for (i, st) in steps.iter().enumerate() {
        let got = store.transaction(|tx| step(tx, st)).unwrap();
        assert_eq!(got, st["result"], "step {i}: {st}");
        if let Some(expected) = st.get("table") {
            let rows = store.transaction(|tx| Ok(table(tx))).unwrap();
            assert_eq!(&rows, expected, "step {i}: the table");
        }
    }
}

/// A kept vote whose `vote` column isn't a blob (a row the Python store
/// never writes) is refused as corrupt, not read as some other vote.
#[test]
fn a_vote_that_isnt_a_blob_is_corrupt() {
    let (_dir, store) = open();
    let row = VoteRow {
        group_id: "g-corrupt".into(),
        voter: "ac:v0:voter".into(),
        old_owner: "ac:v0:old".into(),
        new_owner: "ac:v0:new".into(),
        round: 1,
        seq: 1,
        expires_at: 2_000_000_000,
        vote: Sha256::digest(b"agentconnect/test/succession-store/vote").to_vec(),
        received_at: 1_800_000_000,
    };
    store.transaction(|tx| succession::put(tx, &row)).unwrap();
    let kept = store
        .transaction(|tx| succession::votes(tx, "g-corrupt"))
        .unwrap();
    assert_eq!(kept, [row]);
    store
        .transaction(|tx| {
            tx.execute(
                "UPDATE succession_votes SET vote = 'not a blob' WHERE group_id = ?",
                &[SqlValue::Text("g-corrupt".into())],
            )
            .map(drop)
        })
        .unwrap();
    assert_eq!(
        store.transaction(|tx| succession::votes(tx, "g-corrupt")),
        Err(StorageError::Corrupt("succession_votes".into()))
    );
}
