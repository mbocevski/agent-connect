//! Contract vector `testdata/runtime-store-schema.json`: the runtime makes
//! and migrates `daemon.sqlite3` as the Python store does (ADR-011). Each
//! case runs its setup on a new file, then `schema::prepare`, and the file
//! must hold what the Python store left: the same version, the same
//! `sqlite_master` rows and the same table rows; a newer file is refused
//! and left as it was. Each case runs twice: on the native SQLCipher file,
//! and on a storage that is only the `Storage` seam (in memory), as the
//! browser's is. The Python side is `daemon/tests/test_runtime_vectors.py`.

use std::path::Path;

use agentconnect_core::DbKey;
use agentconnect_core::encoding::b64;
use agentconnect_runtime::platform::{
    MemoryStorage, SqlCipherStorage, SqlValue, Storage, StorageError,
};
use agentconnect_runtime::store::schema::{self, SCHEMA, SCHEMA_VERSION};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

fn vectors() -> Value {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../testdata/runtime-store-schema.json");
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

fn value(v: SqlValue) -> Value {
    match v {
        SqlValue::Null => Value::Null,
        SqlValue::Integer(n) => json!(n),
        SqlValue::Real(f) => json!(f),
        SqlValue::Text(t) => json!(t),
        SqlValue::Blob(b) => json!({"blob": b64(&b)}),
    }
}

fn query<S: Storage>(db: &S, sql: &str) -> Vec<Vec<Value>> {
    db.transaction(|tx| tx.query(sql, &[]))
        .unwrap()
        .into_iter()
        .map(|r| r.into_iter().map(value).collect())
        .collect()
}

fn master<S: Storage>(db: &S) -> Vec<Vec<Value>> {
    query(
        db,
        "SELECT type, name, tbl_name, sql FROM sqlite_master ORDER BY type, name",
    )
}

/// What the file holds, as the generator's `_store_state` and `_against`
/// read it: its schema as it differs from a new file's (`fresh`).
fn state<S: Storage>(db: &S, fresh: &[Value]) -> Value {
    let master = master(db);
    let mut rows = serde_json::Map::new();
    for row in &master {
        let name = row[1].as_str().unwrap();
        if row[0] == "table" && !name.starts_with("sqlite_") {
            let found = query(db, &format!("SELECT * FROM {name} ORDER BY rowid"));
            if !found.is_empty() {
                rows.insert(name.to_owned(), json!(found));
            }
        }
    }
    let as_json: Vec<Value> = master.iter().map(|r| json!(r)).collect();
    let extra: Vec<&Value> = as_json.iter().filter(|r| !fresh.contains(r)).collect();
    let missing: Vec<Value> = fresh
        .iter()
        .filter(|f| !master.iter().any(|r| r[0] == f[0] && r[1] == f[1]))
        .map(|f| json!([f[0], f[1]]))
        .collect();
    json!({
        "user_version": schema::version(db).unwrap(),
        "master_extra": extra,
        "master_missing": missing,
        "rows": rows,
    })
}

#[test]
fn the_schema_is_the_python_stores() {
    let v = vectors();
    assert_eq!(SCHEMA, v["schema"].as_str().unwrap());
    assert_eq!(SCHEMA_VERSION, v["version"].as_i64().unwrap());
}

/// Run each case on a storage `open` gives (once for its setup, once for
/// `prepare`), through the `Storage` seam alone.
fn replay<S: Storage>(open: impl Fn(&str, &tempfile::TempDir) -> S) {
    replay_cases(|_| true, open);
}

/// [`replay`] over the cases `wanted` names.
fn replay_cases<S: Storage>(
    wanted: impl Fn(&str) -> bool,
    open: impl Fn(&str, &tempfile::TempDir) -> S,
) {
    let v = vectors();
    let cases = v["cases"].as_array().unwrap();
    assert!(cases.len() >= 15);
    let fresh = v["fresh_master"].as_array().unwrap();
    let mut ran = 0;
    for case in cases {
        let name = case["name"].as_str().unwrap();
        if !wanted(name) {
            continue;
        }
        ran += 1;
        let dir = tempfile::tempdir().unwrap();
        let base = match case["base"].as_str() {
            Some(base) => v["bases"][base].as_array().unwrap().clone(),
            None => Vec::new(),
        };
        let setup: Vec<Value> = base
            .into_iter()
            .chain(case["setup"].as_array().unwrap().iter().cloned())
            .collect();
        let db = open(case["key_label"].as_str().unwrap(), &dir);
        for sql in setup {
            db.transaction(|tx| tx.execute(sql.as_str().unwrap(), &[]).map(drop))
                .unwrap();
        }
        match (schema::prepare(&db), &case["refused"]) {
            (Ok(()), Value::Null) => {}
            (Err(e @ StorageError::UnknownSchema { found, known }), refused) => {
                let message = refused["message"].as_str().unwrap();
                assert_eq!(
                    json!({"found": found, "known": known, "message": message}),
                    *refused,
                    "{name}"
                );
                // The Python's words after the file's path, which the
                // storage error doesn't know.
                assert!(e.to_string().ends_with(message), "{name}: {e}");
            }
            (got, want) => panic!("{name}: {got:?}, want {want}"),
        }
        assert_eq!(state(&db, fresh), case["after"], "{name}");
    }
    assert!(ran > 0, "no case was replayed");
}

#[test]
fn files_are_made_and_migrated_as_the_python_store_makes_them() {
    replay(|label, dir| {
        let key = DbKey::from_bytes(&Sha256::digest(label.as_bytes())).unwrap();
        SqlCipherStorage::create(&dir.path().join("daemon.sqlite3"), &key).unwrap()
    });
}

/// The same through the browser's open (ADR-011 phase 4a): a file made by
/// name in a SQLite VFS, here SQLite's own, with the browser's rollback
/// journal; a newer file is refused untouched, as natively. A rollback
/// journal with full sync is slow on disk, so this replays one case of each
/// kind (new, from version 1, a development file of each base, the
/// verified reset, newer); the replays above run them all.
#[test]
fn files_are_made_and_migrated_by_name_in_a_vfs() {
    const KINDS: [&str; 7] = [
        "fresh",
        "version_1",
        "development_0",
        "development_1",
        "verified_before_the_reset",
        "verified_after_the_reset",
        "newer",
    ];
    replay_cases(
        |name| KINDS.contains(&name),
        |label, dir| {
            let key = DbKey::from_bytes(&Sha256::digest(label.as_bytes())).unwrap();
            let path = dir.path().join("daemon.sqlite3");
            SqlCipherStorage::create_in("unix", path.to_str().unwrap(), &key).unwrap()
        },
    );
}

/// The same over the `Storage` seam alone, as a browser storage runs it.
#[test]
fn any_storage_is_made_and_migrated_the_same() {
    replay(|_, _| MemoryStorage::new());
}

/// The schema splits into its statements, and they put back together are
/// the schema.
#[test]
fn the_schema_splits_into_its_statements() {
    let statements: Vec<&str> = schema::statements().collect();
    assert_eq!(statements.len(), 74);
    assert!(
        statements
            .iter()
            .all(|s| s.trim_start().starts_with("CREATE"))
    );
    assert_eq!(statements.concat().trim(), SCHEMA.trim());
}

/// A new file's schema is the one `testdata/store-schema.json` records for
/// this version.
#[test]
fn a_new_files_schema_has_the_recorded_hash() {
    let raw = Path::new(env!("CARGO_MANIFEST_DIR")).join("../testdata/store-schema.json");
    let recorded: Value = serde_json::from_str(&std::fs::read_to_string(raw).unwrap()).unwrap();
    let dir = tempfile::tempdir().unwrap();
    let key = DbKey::from_bytes(&Sha256::digest(b"agentconnect/test/store-schema")).unwrap();
    let db = SqlCipherStorage::create(&dir.path().join("daemon.sqlite3"), &key).unwrap();
    schema::prepare(&db).unwrap();
    let master = master(&db);
    let hash =
        agentconnect_core::encoding::hex(&Sha256::digest(serde_json::to_string(&master).unwrap()));
    assert_eq!(
        hash,
        recorded["versions"][SCHEMA_VERSION.to_string()]
            .as_str()
            .unwrap()
    );
}

/// A new file is private: 0600, in a directory made 0700.
#[test]
fn a_new_file_is_private() {
    use std::os::unix::fs::PermissionsExt as _;

    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("data/daemon.sqlite3");
    let key = DbKey::from_bytes(&Sha256::digest(b"agentconnect/test/private")).unwrap();
    drop(SqlCipherStorage::create(&path, &key).unwrap());
    let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode(&path), 0o600);
    assert_eq!(mode(path.parent().unwrap()), 0o700);
    // A file that is there already, readable by others, is made 0600 too.
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
    drop(SqlCipherStorage::create(&path, &key).unwrap());
    assert_eq!(mode(&path), 0o600);
}

/// A file at version 2, from before the A2A context's table, gains the
/// table when it is opened and is stamped at the current version: the
/// schema's `CREATE TABLE IF NOT EXISTS` makes it, and there is nothing
/// to migrate.
#[test]
fn a_version_2_file_gains_the_a2a_context_table_on_open() {
    let db = MemoryStorage::new();
    schema::prepare(&db).unwrap();
    db.transaction(|tx| {
        tx.execute("DROP TABLE a2a_context", &[])?;
        tx.execute("PRAGMA user_version = 2", &[])
    })
    .unwrap();
    assert!(
        query(
            &db,
            "SELECT name FROM sqlite_master WHERE name = 'a2a_context'"
        )
        .is_empty()
    );
    schema::prepare(&db).unwrap();
    assert_eq!(
        query(
            &db,
            "SELECT name FROM sqlite_master WHERE name = 'a2a_context'"
        ),
        vec![vec![json!("a2a_context")]]
    );
    assert_eq!(schema::version(&db).unwrap(), 4);
}

/// A version-3 file's A2A context doesn't say which adapter kept it: the
/// table is made again, empty, as a new file's.
#[test]
fn a_version_3_files_a2a_context_is_made_again_with_its_adapter() {
    let made = "SELECT sql FROM sqlite_master WHERE tbl_name = 'a2a_context' ORDER BY name";
    let db = MemoryStorage::new();
    schema::prepare(&db).unwrap();
    let fresh = query(&db, made);
    db.transaction(|tx| {
        tx.execute("DROP TABLE a2a_context", &[])?;
        tx.execute(
            "CREATE TABLE a2a_context (seq INTEGER PRIMARY KEY AUTOINCREMENT, \
             group_id TEXT NOT NULL, sender TEXT NOT NULL, instance TEXT NOT NULL, \
             msg_id TEXT NOT NULL, entry TEXT NOT NULL)",
            &[],
        )?;
        tx.execute(
            "CREATE INDEX a2a_context_group ON a2a_context (group_id, seq)",
            &[],
        )?;
        tx.execute(
            "INSERT INTO a2a_context (group_id, sender, instance, msg_id, entry) \
             VALUES ('g', 's', 'i', 'm', '{}')",
            &[],
        )?;
        tx.execute("PRAGMA user_version = 3", &[])
    })
    .unwrap();
    schema::prepare(&db).unwrap();
    assert_eq!(query(&db, made), fresh);
    assert!(query(&db, "SELECT seq FROM a2a_context").is_empty());
    assert_eq!(schema::version(&db).unwrap(), 4);
}
