//! Contract vector `testdata/runtime-listings.json`: the typed store's
//! listing and door functions answer and store exactly what the Python
//! store's do (`agentconnect.store`), call by call, on the same copy of the
//! data-directory fixture: the rows of `listings` and `doors` as stored,
//! private keys included (ADR-011: one database for both runtimes). The
//! Python side is `daemon/tests/test_discovery_vectors.py`.

use std::path::{Path, PathBuf};

use agentconnect_core::encoding::{b64, b64_decode};
use agentconnect_runtime::data_dir::{DB_KEY, DataDir};
use agentconnect_runtime::platform::{
    KeyStore, MemoryKeyStore, SqlCipherStorage, SqlValue, StorageError, Tx,
};
use agentconnect_runtime::store::Store;
use agentconnect_runtime::store::doors::{self, DoorRow};
use agentconnect_runtime::store::listings::{self, COLUMNS, ListingRow};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};

const TABLES: [(&str, &str); 2] = [("listings", "directory, name"), ("doors", "door_id")];

fn testdata(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../testdata")
        .join(name)
}

fn vectors() -> Value {
    let text = std::fs::read_to_string(testdata("runtime-listings.json")).unwrap();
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

fn opt_text(v: &Value) -> Option<String> {
    v.as_str().map(str::to_owned)
}

fn opt_blob(v: &Value) -> Option<Vec<u8>> {
    match sql(v) {
        SqlValue::Blob(b) => Some(b),
        _ => None,
    }
}

fn listing_row(r: &Value) -> ListingRow {
    let s = |k: &str| r[k].as_str().unwrap().to_owned();
    let n = |k: &str| r[k].as_i64().unwrap();
    ListingRow {
        directory: s("directory"),
        name: s("name"),
        state: s("state"),
        content: s("content"),
        token: s("token"),
        token_expires_at: n("token_expires_at"),
        owner_domain: opt_text(&r["owner_domain"]),
        seq: n("seq"),
        max_signed_seq: n("max_signed_seq"),
        published: opt_blob(&r["published"]),
        published_sha256: opt_text(&r["published_sha256"]),
        published_at: r["published_at"].as_i64(),
        pending: opt_blob(&r["pending"]),
        pending_door: opt_text(&r["pending_door"]),
        owner_state: opt_text(&r["owner_state"]),
        next_renewal_at: r["next_renewal_at"].as_i64(),
        retry_at: r["retry_at"].as_i64(),
        attempts: n("attempts"),
        failing_since: r["failing_since"].as_i64(),
        stale_since: r["stale_since"].as_i64(),
        last_error: opt_text(&r["last_error"]),
        token_warned: n("token_warned"),
        restore_state: opt_text(&r["restore_state"]),
        restore_renewal_at: r["restore_renewal_at"].as_i64(),
        created_at: n("created_at"),
        updated_at: n("updated_at"),
    }
}

fn blob_json(b: Option<&Vec<u8>>) -> Value {
    b.map_or(Value::Null, |b| json!({"blob": b64(b)}))
}

fn listing_json(r: &ListingRow) -> Value {
    let v = json!({
        "directory": r.directory,
        "name": r.name,
        "state": r.state,
        "content": r.content,
        "token": r.token,
        "token_expires_at": r.token_expires_at,
        "owner_domain": r.owner_domain,
        "seq": r.seq,
        "max_signed_seq": r.max_signed_seq,
        "published": blob_json(r.published.as_ref()),
        "published_sha256": r.published_sha256,
        "published_at": r.published_at,
        "pending": blob_json(r.pending.as_ref()),
        "pending_door": r.pending_door,
        "owner_state": r.owner_state,
        "next_renewal_at": r.next_renewal_at,
        "retry_at": r.retry_at,
        "attempts": r.attempts,
        "failing_since": r.failing_since,
        "stale_since": r.stale_since,
        "last_error": r.last_error,
        "token_warned": r.token_warned,
        "restore_state": r.restore_state,
        "restore_renewal_at": r.restore_renewal_at,
        "created_at": r.created_at,
        "updated_at": r.updated_at,
    });
    assert_eq!(v.as_object().unwrap().len(), COLUMNS.len());
    v
}

fn door_json(r: &DoorRow) -> Value {
    json!({
        "door_id": r.door_id,
        "directory": r.directory,
        "name": r.name,
        "expires_at": r.expires_at,
        "created_at": r.created_at,
        "state": r.state,
    })
}

fn fields(a: &Value) -> Vec<(&str, SqlValue)> {
    a["fields"]
        .as_object()
        .unwrap()
        .iter()
        .map(|(k, v)| (k.as_str(), sql(v)))
        .collect()
}

fn s<'a>(a: &'a Value, key: &str) -> &'a str {
    a[key].as_str().unwrap()
}

/// One step, run as the Python store ran it: its answer, as JSON.
fn run(tx: &mut dyn Tx, op: &str, a: &Value) -> Result<Value, StorageError> {
    Ok(match op {
        "put_listing" => {
            listings::put(tx, &listing_row(&a["row"]))?;
            Value::Null
        }
        "update_listing" => {
            listings::update(tx, s(a, "directory"), s(a, "name"), &fields(a))?;
            Value::Null
        }
        "listing" => listings::get(tx, s(a, "directory"), s(a, "name"))?
            .as_ref()
            .map_or(Value::Null, listing_json),
        "listings" => Value::Array(listings::all(tx)?.iter().map(listing_json).collect()),
        "add_door" => {
            let secret = b64_decode(s(a, "secret"), "secret").unwrap();
            doors::add(
                tx,
                s(a, "door_id"),
                s(a, "directory"),
                s(a, "name"),
                &secret,
                a["expires_at"].as_i64().unwrap(),
                a["now"].as_i64().unwrap(),
            )?;
            Value::Null
        }
        "doors" => Value::Array(
            doors::of(tx, a["directory"].as_str(), a["name"].as_str())?
                .iter()
                .map(door_json)
                .collect(),
        ),
        "door_secrets" => Value::Array(
            doors::secrets(tx)?
                .iter()
                .map(|d| json!([d.door_id, b64(&d.secret)]))
                .collect(),
        ),
        "drop_door_secret" => {
            doors::drop_secret(tx, s(a, "door_id"), s(a, "state"))?;
            Value::Null
        }
        "update_door" => {
            doors::update(tx, s(a, "door_id"), &fields(a))?;
            Value::Null
        }
        "delete_door" => {
            doors::delete(tx, s(a, "door_id"))?;
            Value::Null
        }
        "end" => Value::Null,
        other => panic!("unknown step {other}"),
    })
}

#[test]
fn listing_and_door_calls_answer_and_store_what_the_python_store_does() {
    let v = vectors();
    let (_dir, store) = open();
    let steps = v["steps"].as_array().unwrap();
    for (i, step) in steps.iter().enumerate() {
        let op = step["op"].as_str().unwrap();
        let got = store.transaction(|tx| Ok(run(tx, op, &step["args"])));
        match got.unwrap() {
            Ok(answer) => {
                assert!(step.get("error").is_none(), "step {i}: {step}");
                assert_eq!(answer, step["result"], "step {i}: {step}");
            }
            Err(e) => assert!(step.get("error").is_some(), "step {i}: {step}: {e}"),
        }
        if let Some(want) = step.get("tables") {
            let got = store.transaction(|tx| Ok(tables(tx))).unwrap();
            assert_eq!(&got, want, "step {i}");
        }
    }
    // Every call is in the file, and the refusals too: a door id taken,
    // and a column that can't be set.
    for op in [
        "put_listing",
        "update_listing",
        "listing",
        "listings",
        "add_door",
        "doors",
        "door_secrets",
        "drop_door_secret",
        "update_door",
        "delete_door",
    ] {
        assert!(steps.iter().any(|s| s["op"] == op), "{op}");
    }
    for op in ["add_door", "update_listing", "update_door"] {
        assert!(
            steps
                .iter()
                .any(|s| s["op"] == op && s.get("error").is_some()),
            "{op}"
        );
    }
}

#[test]
fn an_update_names_a_column_it_may_set() {
    let (_dir, store) = open();
    let set = |tx: &mut dyn Tx, fields: &[(&str, SqlValue)]| {
        listings::update(tx, "directory.example.org", "alice", fields)
    };
    store
        .transaction(|tx| {
            assert!(set(tx, &[]).is_err());
            assert!(set(tx, &[("directory", SqlValue::Null)]).is_err());
            assert!(set(tx, &[("name", SqlValue::Null)]).is_err());
            assert!(set(tx, &[("secret", SqlValue::Null)]).is_err());
            assert!(set(tx, &[("attempts", SqlValue::Integer(1))]).is_ok());
            assert!(doors::update(tx, "d", &[]).is_err());
            assert!(doors::update(tx, "d", &[("door_id", SqlValue::Null)]).is_err());
            assert!(doors::update(tx, "d", &[("secret", SqlValue::Null)]).is_err());
            assert!(doors::update(tx, "d", &[("state", SqlValue::Null)]).is_ok());
            Ok(())
        })
        .unwrap();
}

#[test]
fn a_door_secret_is_not_printed() {
    let (_dir, store) = open();
    let secret = Sha256::digest(b"agentconnect/test/door-secret").to_vec();
    let kept = store
        .transaction(|tx| {
            doors::add(tx, "door", "directory.example.org", "alice", &secret, 9, 1)?;
            doors::secrets(tx)
        })
        .unwrap();
    assert_eq!(kept.len(), 1);
    assert_eq!(*kept[0].secret, secret);
    assert_eq!(
        format!("{:?}", kept[0]),
        r#"DoorSecret { door_id: "door", .. }"#
    );
}

/// A row the Python store would never write (text where it keeps bytes)
/// is an error, not a value.
#[test]
fn a_row_of_the_wrong_type_is_refused() {
    let (_dir, store) = open();
    let v = vectors();
    let put = v["steps"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["op"] == "put_listing")
        .unwrap();
    let row = listing_row(&put["args"]["row"]);
    let secret = Sha256::digest(b"agentconnect/test/door-secret").to_vec();
    store
        .transaction(|tx| {
            listings::put(tx, &row)?;
            tx.execute("UPDATE listings SET published = 'text'", &[])?;
            assert!(listings::get(tx, &row.directory, &row.name).is_err());
            assert!(listings::all(tx).is_err());
            doors::add(tx, "door", &row.directory, &row.name, &secret, 9, 1)?;
            tx.execute("UPDATE doors SET secret = 'text'", &[])?;
            assert!(doors::secrets(tx).is_err());
            Ok(())
        })
        .unwrap();
}
