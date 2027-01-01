//! Contract vector `testdata/runtime-store-schema.json`: the runtime makes and
//! migrates `daemon.sqlite3` as the Python store does (ADR-011). Each case
//! runs its setup on a new file, then `schema::prepare`, and the file must
//! hold what the Python store left: the same version, the same `sqlite_master`
//! rows and the same table rows; a newer file is refused and left as it was.
//! Each case runs twice: on the native SQLCipher file, and on a storage that
//! is only the `Storage` seam (in memory), as the browser's is.
//!
//! The recording is of version 4 and stays so. What later versions added
//! ([`ADDED`], [`NEW_KEYS`]) is checked here and left out before a file is compared.

use std::path::Path;

use agentconnect_core::DbKey;
use agentconnect_core::encoding::b64;
use agentconnect_runtime::admissions::{Admissions, Change, Instance};
use agentconnect_runtime::platform::{
    MemoryStorage, SqlCipherStorage, SqlValue, Storage, StorageError, Tx,
};
use agentconnect_runtime::store::schema::{
    self, ADMISSIONS_MARKER, MEMBER_NAMES_MARKER, OWNER_CHECKS_MARKER, OWNER_STATES_MARKER, SCHEMA,
    SCHEMA_VERSION,
};
use agentconnect_runtime::store::{admissions, kv, members, sas};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

/// The tables that versions after the recorded one added.
const ADDED: [&str; 6] = [
    "card_names",
    "sas_held",
    "admissions",
    "resyncs",
    "admissions_confirmed",
    "knockers",
];

/// The column they added to a recorded table, as `schema.sql` writes it.
const ADDED_COLUMN: (&str, &str) = ("audit", ",\n    names TEXT");

/// And the `kv` keys they write into every file.
const NEW_KEYS: [&str; 5] = [
    OWNER_CHECKS_MARKER.0,
    OWNER_STATES_MARKER.0,
    ADMISSIONS_MARKER.0,
    MEMBER_NAMES_MARKER.0,
    "schema/admissions_own",
];

/// The recorded cases' version, and how many versions came since.
const RECORDED: i64 = 4;
const SINCE: i64 = SCHEMA_VERSION - RECORDED;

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
    let mut master = master(db);
    master.retain(|r| !ADDED.iter().any(|t| r[2] == *t));
    for table in master.iter_mut().filter(|r| r[1] == ADDED_COLUMN.0) {
        // An older file has it as `ALTER TABLE` writes it.
        let sql = table[3].as_str().unwrap();
        table[3] = json!(
            sql.replace(ADDED_COLUMN.1, "")
                .replace(", names TEXT)", ")")
        );
    }
    let mut rows = serde_json::Map::new();
    for row in &master {
        let name = row[1].as_str().unwrap();
        if row[0] == "table" && !name.starts_with("sqlite_") {
            let mut found = query(db, &format!("SELECT * FROM {name} ORDER BY rowid"));
            if name == "kv" {
                found.retain(|r| !NEW_KEYS.iter().any(|k| r[0] == *k));
            }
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
    let recorded: String = schema::statements()
        .filter(|s| !ADDED.iter().any(|t| s.contains(&format!(" {t} ("))))
        .collect();
    let recorded = recorded.replace(ADDED_COLUMN.1, "");
    assert_eq!(recorded, v["schema"].as_str().unwrap());
    assert_eq!(v["version"], RECORDED);
}

/// What the refusal of a newer file tells the human to do. The Python named
/// the copy without its limit.
const ADVICE: &str = "run the newer version. A copy of the data directory from before the \
                      upgrade can be restored only if the newer version has sent and received \
                      nothing and no group has changed since";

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
        let mut after = case["after"].clone();
        if case["refused"].is_null() {
            after["user_version"] = json!(SCHEMA_VERSION);
        } else {
            // Newer than the version now, as it was than the recorded one.
            let newer = after["user_version"].as_i64().unwrap() + SINCE;
            after["user_version"] = json!(newer);
            let set = format!("PRAGMA user_version = {newer}");
            db.transaction(|tx| tx.execute(&set, &[]).map(drop))
                .unwrap();
        }
        match (schema::prepare(&db), &case["refused"]) {
            (Ok(()), Value::Null) => {
                for table in ADDED {
                    assert!(query(&db, &format!("SELECT * FROM {table}")).is_empty());
                }
            }
            (Err(e @ StorageError::UnknownSchema { found, known }), refused) => {
                let was = |n: i64| format!("schema {n}; this version knows {}", n - 1);
                let message = refused["message"].as_str().unwrap();
                let message = &message.replace(&was(found - SINCE), &was(found));
                assert_eq!(
                    (json!(found - SINCE), json!(known - SINCE)),
                    (refused["found"].clone(), refused["known"].clone()),
                    "{name}"
                );
                // The Python's words after the file's path, which the
                // storage error doesn't know, but for its advice.
                let (says, _) = message.split_once(": run").unwrap();
                let want = format!("the database {says}: {ADVICE}");
                assert_eq!(e.to_string(), want, "{name}");
            }
            (got, want) => panic!("{name}: {got:?}, want {want}"),
        }
        if ["verified_after_the_reset", "verified_before_its_epoch"].contains(&name) {
            // Since version 7 "verified" goes by instance, and this member's
            // row has none: it isn't kept, and the human hears so.
            let told = r#"{"ac:v0:b":{"confirmed":[],"unconfirmed":[]}}"#;
            after["rows"]["members"][0][4] = json!(0);
            let kv = after["rows"]["kv"].as_array_mut().unwrap();
            kv.push(json!(["notice/admissions/g", told]));
        }
        assert_eq!(state(&db, fresh), after, "{name}");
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
    assert_eq!(statements.len(), 80);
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
    assert_eq!(schema::version(&db).unwrap(), SCHEMA_VERSION);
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
    assert_eq!(schema::version(&db).unwrap(), SCHEMA_VERSION);
}

/// A file at version 4, which 0.2.0 writes, gains the table of the held SAS
/// commitments when it is opened, keeps what it held and is stamped. A
/// version that knows 4 only then refuses it.
#[test]
fn a_version_4_file_gains_the_held_commitments_table_on_open() {
    let made = "SELECT sql FROM sqlite_master WHERE tbl_name = 'sas_held' ORDER BY name";
    let db = MemoryStorage::new();
    schema::prepare(&db).unwrap();
    let fresh = query(&db, made);
    assert!(!fresh.is_empty());
    db.transaction(|tx| {
        tx.execute("DROP TABLE sas_held", &[])?;
        tx.execute(
            "INSERT INTO sas_warnings (group_id, peer, count) VALUES ('g', 'p', 1)",
            &[],
        )?;
        tx.execute("PRAGMA user_version = 4", &[])
    })
    .unwrap();
    schema::prepare(&db).unwrap();
    assert_eq!(query(&db, made), fresh);
    assert_eq!(
        query(&db, "SELECT group_id, peer, count FROM sas_warnings"),
        vec![vec![json!("g"), json!("p"), json!(1)]]
    );
    assert_eq!(schema::version(&db).unwrap(), SCHEMA_VERSION);
}

/// A file at version 5 keeps the commitments it holds. None says whether its
/// sender names what it answers, so each is a peer's that names none.
#[test]
fn a_version_5_file_keeps_its_held_commitments_on_open() {
    let db = MemoryStorage::new();
    schema::prepare(&db).unwrap();
    db.transaction(|tx| {
        tx.execute("ALTER TABLE sas_held DROP COLUMN names", &[])?;
        tx.execute(
            "INSERT INTO sas_held (group_id, peer, instance, epoch, commitment, at) \
             VALUES ('g', 'p', 'i', 3, x'0102', 7)",
            &[],
        )?;
        tx.execute("PRAGMA user_version = 5", &[])
    })
    .unwrap();
    schema::prepare(&db).unwrap();
    assert_eq!(schema::version(&db).unwrap(), SCHEMA_VERSION);
    let held = db
        .transaction(|tx| sas::held(tx, "g", "p", 3))
        .unwrap()
        .remove(0);
    assert_eq!((held.instance.as_str(), held.at), ("i", 7));
    assert_eq!((held.commitment, held.names), (vec![1, 2], false));
}

/// A file at version 7 has nowhere to keep what a group is asked for a way
/// back. Opening it makes room, and leaves the admissions as they are.
#[test]
fn a_version_7_file_gains_the_tables_of_a_way_back_on_open() {
    let db = MemoryStorage::new();
    schema::prepare(&db).unwrap();
    let fresh = master(&db);
    let me = Instance {
        identity: "me".into(),
        instance_id: "1".into(),
        mailbox_id: "mb-1".into(),
    };
    let known = Admissions::welcomed(std::slice::from_ref(&me), &me, 0);
    db.transaction(|tx| {
        admissions::save(tx, "g", &known)?;
        tx.execute("DROP TABLE resyncs", &[])?;
        tx.execute("DROP TABLE admissions_confirmed", &[])?;
        tx.execute("PRAGMA user_version = 7", &[])
    })
    .unwrap();
    schema::prepare(&db).unwrap();
    assert_eq!(schema::version(&db).unwrap(), SCHEMA_VERSION);
    assert_eq!(master(&db), fresh);
    let kept = db.transaction(|tx| admissions::load(tx, "g")).unwrap();
    assert_eq!(kept.all(), known.all());
}

/// A file at version 6 kept "verified" for each identity: opening it decides
/// for each instance, once.
#[test]
fn a_version_6_files_verified_members_are_kept_by_instance() {
    let of = |id: &str, joined: Value| {
        let mut i = json!({"instance_id": id, "mailbox_id": format!("mb-{id}")});
        if !joined.is_null() {
            i["joined_epoch"] = joined;
        }
        i
    };
    let rows = [
        // (identity, verified, verified_epoch, instances)
        ("me", 0, None, vec![of("1", json!(0)), of("2", json!(4))]),
        (
            "both",
            1,
            Some(5),
            vec![of("3", json!(1)), of("4", json!(5))],
        ),
        (
            "later",
            1,
            Some(5),
            vec![of("5", json!(1)), of("6", json!(6))],
        ),
        ("no-epoch", 1, None, vec![of("7", json!(0))]),
        (
            "unknown",
            1,
            Some(5),
            vec![of("8", Value::Null), of("9", json!("1"))],
        ),
        ("never", 0, Some(5), vec![of("a", json!(1))]),
    ];
    let db = MemoryStorage::new();
    schema::prepare(&db).unwrap();
    let old = |table: &str| {
        db.transaction(|tx| {
            tx.execute(&format!("DROP TABLE {table}"), &[])?;
            tx.execute("DELETE FROM kv WHERE key LIKE 'schema/admissions%'", &[])?;
            tx.execute("PRAGMA user_version = 6", &[])
        })
        .unwrap();
    };
    old("admissions");
    db.transaction(|tx| {
        for (identity, verified, epoch, instances) in &rows {
            tx.execute(
                "INSERT INTO members (group_id, identity, verified, verified_epoch, instances) \
                 VALUES ('g', ?, ?, ?, ?)",
                &[
                    SqlValue::Text((*identity).into()),
                    SqlValue::Integer(*verified),
                    epoch.map_or(SqlValue::Null, SqlValue::Integer),
                    SqlValue::Text(json!(instances).to_string()),
                ],
            )?;
        }
        // One whose instances nobody can read: its group trusts nobody.
        tx.execute(
            "INSERT INTO members (group_id, identity, verified, verified_epoch, instances) \
             VALUES ('h', 'p', 1, 5, '[{}]')",
            &[],
        )?;
        // Another, that trusted nobody before: there is nothing to tell.
        tx.execute(
            "INSERT INTO members (group_id, identity, verified, instances) \
             VALUES ('i', 'p', 0, '[{}]')",
            &[],
        )
    })
    .unwrap();
    let confirmed = || {
        db.transaction(|tx| admissions::load(tx, "g"))
            .unwrap()
            .all()
            .iter()
            .filter(|a| a.confirmed)
            .map(|a| a.instance.instance_id.clone())
            .collect::<std::collections::BTreeSet<_>>()
            .into_iter()
            .collect::<Vec<_>>()
    };
    let verified = |group: &str| {
        db.transaction(|tx| members::of(tx, group))
            .unwrap()
            .into_iter()
            .filter(|m| m.verified)
            .map(|m| m.identity)
            .collect::<Vec<_>>()
    };
    schema::prepare(&db).unwrap();
    assert_eq!(schema::version(&db).unwrap(), SCHEMA_VERSION);
    assert_eq!(confirmed(), ["3", "4", "5"]);
    assert_eq!(verified("g"), ["both"]);
    assert!(verified("h").is_empty());
    let notice = query(
        &db,
        "SELECT key, value FROM kv WHERE key LIKE 'notice/admissions/%' ORDER BY key",
    );
    assert_eq!(notice.len(), 2);
    assert_eq!(notice[0][0], "notice/admissions/g");
    assert_eq!(notice[1], [json!("notice/admissions/h"), json!("{}")]);
    assert_eq!(
        serde_json::from_str::<Value>(notice[0][1].as_str().unwrap()).unwrap(),
        json!({
            "both": {"confirmed": ["3", "4"], "unconfirmed": []},
            "later": {"confirmed": ["5"], "unconfirmed": ["6"]},
            "no-epoch": {"confirmed": [], "unconfirmed": ["7"]},
            "unknown": {"confirmed": [], "unconfirmed": ["8", "9"]},
        })
    );
    // This instance's own identity follows once it is known, and only once.
    let own = || {
        db.transaction(|tx| admissions::confirm_own(tx, "me", "mb-1"))
            .unwrap()
    };
    own();
    assert_eq!(confirmed(), ["1", "2", "3", "4", "5"]);
    let told = query(
        &db,
        "SELECT value FROM kv WHERE key = 'notice/admissions/g'",
    );
    let told: Value = serde_json::from_str(told[0][0].as_str().unwrap()).unwrap();
    assert_eq!(told["me"], json!({"confirmed": ["2"]}));
    assert_eq!(told.as_object().unwrap().len(), 5, "the others stay");
    db.transaction(|tx| admissions::mismatch(tx, "g", "both").map(drop))
        .unwrap();
    db.transaction(|tx| admissions::mismatch(tx, "g", "me").map(drop))
        .unwrap();
    schema::prepare(&db).unwrap();
    own();
    assert_eq!(confirmed(), ["5"], "neither is done again");
}

/// The update confirms one's own other instances as the first start finds
/// them. If that start couldn't, and anything has changed in a group since,
/// none of them is confirmed any more: not a copy of the key that came
/// later, nor one that the human stopped trusting.
#[test]
fn a_change_before_the_update_is_done_leaves_ones_own_instances_unconfirmed() {
    let of = |id: &str| Instance {
        identity: "me".into(),
        instance_id: id.into(),
        mailbox_id: format!("mb-{id}"),
    };
    type Between = fn(&mut dyn Tx, &Instance, &Instance) -> Result<(), StorageError>;
    let cases: [(&str, Between, &[&str]); 4] = [
        ("nothing", |_, _, _| Ok(()), &["1", "2"]),
        (
            "a copy is added",
            |tx, me, copy| {
                let mut known = admissions::load(tx, "g")?;
                let other = Instance {
                    identity: "p".into(),
                    ..copy.clone()
                };
                let change = Change {
                    epoch: 9,
                    committer: &other,
                    added: std::slice::from_ref(copy),
                    removed: &[],
                    left: &[],
                    returned: &[],
                };
                known.settle(&change, me);
                admissions::save(tx, "g", &known)
            },
            &["1"],
        ),
        (
            "a group with a copy is joined",
            |tx, me, copy| {
                let there = [me.clone(), copy.clone()];
                admissions::save(tx, "h", &Admissions::welcomed(&there, me, 0))
            },
            &["1"],
        ),
        (
            "the codes differed",
            |tx, _, _| admissions::mismatch(tx, "g", "me").map(drop),
            &[],
        ),
    ];
    for (what, between, want) in cases {
        let db = MemoryStorage::new();
        schema::prepare(&db).unwrap();
        db.transaction(|tx| {
            let there = [of("1"), of("2")];
            admissions::save(tx, "g", &Admissions::welcomed(&there, &of("1"), 0))?;
            // As the update leaves it.
            tx.execute("UPDATE admissions SET confirmed = 0", &[])?;
            kv::set(tx, "schema/admissions_own", "1")
        })
        .unwrap();
        db.transaction(|tx| between(tx, &of("1"), &of("3")))
            .unwrap();
        for start in ["the next start", "the one after"] {
            db.transaction(|tx| admissions::confirm_own(tx, "me", "mb-1"))
                .unwrap();
            let confirmed: std::collections::BTreeSet<_> = query(
                &db,
                "SELECT instance_id FROM admissions WHERE confirmed = 1",
            )
            .iter()
            .map(|r| r[0].as_str().unwrap().to_owned())
            .collect();
            assert!(confirmed.iter().eq(want), "{what}, {start}: {confirmed:?}");
            let told = "SELECT value FROM kv WHERE key LIKE 'notice/admissions/%'";
            let told = query(&db, told).len();
            assert_eq!(told, usize::from(what == "nothing"), "{what}, {start}");
        }
    }
}

/// A file from before owner checks were kept to one domain and key may hold a
/// vouch for another one: opening it drops the vouches, once, and keeps the
/// negative results and the rollback marks.
#[test]
fn an_older_files_vouches_are_dropped_once() {
    let rows = "SELECT name, hw_issued_at, last_vouched_at, last_negative_at, last_negative, \
                latest_at, latest, seen_at FROM listings_seen ORDER BY name";
    let see = |db: &MemoryStorage, name: &str, vouched: Option<i64>, negative: Option<&str>| {
        let at = |v: Option<i64>| v.map_or(SqlValue::Null, SqlValue::Integer);
        let latest = negative.unwrap_or("vouches");
        db.transaction(|tx| {
            tx.execute(
                "INSERT INTO listings_seen (directory, name, hw_issued_at, last_vouched_at, \
                 last_negative_at, last_negative, latest_at, latest, seen_at) \
                 VALUES ('d', ?, 5, ?, ?, ?, 8, ?, 9)",
                &[
                    SqlValue::Text(name.into()),
                    at(vouched),
                    at(negative.map(|_| 8)),
                    negative.map_or(SqlValue::Null, |n| SqlValue::Text(n.into())),
                    SqlValue::Text(latest.into()),
                ],
            )
        })
        .unwrap();
    };
    let db = MemoryStorage::new();
    schema::prepare(&db).unwrap();
    db.transaction(|tx| {
        tx.execute(
            "DELETE FROM kv WHERE key = ?",
            &[SqlValue::Text(OWNER_CHECKS_MARKER.0.into())],
        )
    })
    .unwrap();
    see(&db, "a", Some(8), None);
    see(&db, "b", Some(7), Some("revoked"));
    schema::prepare(&db).unwrap();
    let kept = [
        json!(["a", 5, null, null, null, null, null, 9]),
        json!(["b", 5, null, 8, "revoked", null, null, 9]),
    ];
    assert_eq!(json!(query(&db, rows)), json!(kept));

    see(&db, "c", Some(8), None);
    schema::prepare(&db).unwrap();
    assert_eq!(
        query(&db, rows)[2],
        vec![
            json!("c"),
            json!(5),
            json!(8),
            json!(null),
            json!(null),
            json!(8),
            json!("vouches"),
            json!(9)
        ]
    );
}

/// An owner state that a knock or a listed peer kept from before a check
/// counted only for its own domain and key isn't shown as a vouch: marked once,
/// also in a file whose checks were dropped already. The other states stay, and
/// so does what is stored later.
#[test]
fn an_older_files_stored_vouches_are_marked_once() {
    let states = |db: &MemoryStorage, table: &str| {
        query(
            db,
            &format!("SELECT owner_state FROM {table} ORDER BY name"),
        )
        .into_iter()
        .map(|r| r[0].as_str().unwrap().to_owned())
        .collect::<Vec<_>>()
    };
    let keep = |db: &MemoryStorage, name: &str, state: &str| {
        db.transaction(|tx| {
            let (name, state) = (SqlValue::Text(name.into()), SqlValue::Text(state.into()));
            tx.execute(
                "INSERT INTO knocks (knock_id, directory, name, identity, door_id, listing, \
                 listing_sha256, owner_domain, owner_state, display_name, msg_id, ts, \
                 gives_up_at, created_at, status) \
                 VALUES (?1, 'd', ?1, 'i', 'o', X'', 'h', 'example.net', ?2, 'n', 'm', 1, 2, 1, \
                 'joined')",
                &[name.clone(), state.clone()],
            )?;
            tx.execute(
                "INSERT INTO listed_peers VALUES (?1, 'i', 'd', ?1, 'example.net', ?2, 'h', 1)",
                &[name, state],
            )
        })
        .unwrap();
    };
    for markers in [
        &[OWNER_STATES_MARKER.0][..],
        &[OWNER_STATES_MARKER.0, OWNER_CHECKS_MARKER.0],
    ] {
        let db = MemoryStorage::new();
        schema::prepare(&db).unwrap();
        for marker in markers {
            db.transaction(|tx| {
                let marker = SqlValue::Text((*marker).into());
                tx.execute("DELETE FROM kv WHERE key = ?", &[marker])
            })
            .unwrap();
        }
        let before = [
            "verified",
            "stale",
            "unclaimed",
            "failed",
            "revoked",
            "checking",
            "unchecked",
        ];
        for (n, state) in before.iter().enumerate() {
            keep(&db, &n.to_string(), state);
        }
        schema::prepare(&db).unwrap();
        let mut want = before.map(str::to_owned).to_vec();
        want[..2].fill("unchecked_since_update".into());
        for table in ["knocks", "listed_peers"] {
            assert_eq!(states(&db, table), want, "{table}");
        }
        keep(&db, "later", "verified");
        want.push("verified".into());
        schema::prepare(&db).unwrap();
        for table in ["knocks", "listed_peers"] {
            assert_eq!(states(&db, table), want, "{table}, opened again");
        }
    }
}

/// A file at version 7 gains the table of who is paused or blocked when it is
/// opened, empty.
#[test]
fn a_version_7_file_gains_the_knockers_table_on_open() {
    let made = "SELECT sql FROM sqlite_master WHERE tbl_name = 'knockers' ORDER BY name";
    let db = MemoryStorage::new();
    schema::prepare(&db).unwrap();
    let fresh = query(&db, made);
    assert!(!fresh.is_empty());
    db.transaction(|tx| {
        tx.execute("DROP TABLE knockers", &[])?;
        tx.execute("PRAGMA user_version = 7", &[])
    })
    .unwrap();
    schema::prepare(&db).unwrap();
    assert_eq!(query(&db, made), fresh);
    assert_eq!(
        query(&db, "SELECT * FROM knockers"),
        Vec::<Vec<Value>>::new()
    );
    assert_eq!(schema::version(&db).unwrap(), SCHEMA_VERSION);
}

/// A file at version 9 gains the table of the cards that count, empty, and the
/// audit's names, and keeps its cards and its audit rows.
#[test]
fn a_version_9_file_gains_the_card_names_on_open() {
    let made = "SELECT sql FROM sqlite_master WHERE tbl_name = 'card_names' ORDER BY name";
    let db = MemoryStorage::new();
    schema::prepare(&db).unwrap();
    let fresh = query(&db, made);
    assert!(!fresh.is_empty());
    db.transaction(|tx| {
        tx.execute("DROP TABLE card_names", &[])?;
        tx.execute("ALTER TABLE audit DROP COLUMN names", &[])?;
        tx.execute(
            "INSERT INTO members (group_id, identity) VALUES ('g', 'ac:v0:a')",
            &[],
        )?;
        tx.execute(
            "INSERT INTO agent_cards (group_id, identity, card) VALUES ('g', 'ac:v0:a', '{}')",
            &[],
        )?;
        tx.execute(
            "INSERT INTO audit (group_id, at, direction, sender, msg_id, kind, size, decision, \
             reason) VALUES ('g', 1, 'in', 'ac:v0:a', 'm', 'a2a.agent_card', 2, 'deliver', '')",
            &[],
        )?;
        tx.execute("PRAGMA user_version = 9", &[])
    })
    .unwrap();
    schema::prepare(&db).unwrap();
    assert_eq!(query(&db, made), fresh);
    assert!(query(&db, "SELECT * FROM card_names").is_empty());
    assert_eq!(query(&db, "SELECT card FROM agent_cards"), [[json!("{}")]]);
    assert_eq!(
        query(&db, "SELECT msg_id, names FROM audit"),
        [[json!("m"), Value::Null]]
    );
    assert_eq!(schema::version(&db).unwrap(), SCHEMA_VERSION);
}

#[test]
fn stored_member_names_and_stale_cards_are_cleaned_once_on_open() {
    let db = MemoryStorage::new();
    schema::prepare(&db).unwrap();
    db.transaction(|tx| {
        tx.execute("DELETE FROM kv WHERE key = 'schema/member_names'", &[])?;
        for (id, name) in [
            ("ac:v0:a", "\u{202e}  Helper\x1b  ".to_owned()),
            ("ac:v0:b", "   ".to_owned()),
            ("ac:v0:c", "ac:v0:other".to_owned()),
            ("ac:v0:d", "x".repeat(81)),
        ] {
            tx.execute(
                "INSERT INTO members (group_id, identity, display_name) VALUES ('g', ?, ?)",
                &[SqlValue::Text(id.into()), SqlValue::Text(name)],
            )?;
        }
        tx.execute(
            "INSERT INTO agent_cards (group_id, identity, card) VALUES \
             ('g', 'ac:v0:a', '{}'), ('g', 'ac:v0:gone', '{}')",
            &[],
        )
    })
    .unwrap();
    schema::prepare(&db).unwrap();
    assert_eq!(
        query(
            &db,
            "SELECT identity, display_name FROM members ORDER BY identity"
        ),
        vec![
            vec![json!("ac:v0:a"), json!("Helper")],
            vec![json!("ac:v0:b"), Value::Null],
            vec![json!("ac:v0:c"), Value::Null],
            vec![json!("ac:v0:d"), json!("x".repeat(80))],
        ]
    );
    assert_eq!(
        query(&db, "SELECT identity FROM agent_cards ORDER BY identity"),
        vec![vec![json!("ac:v0:a")]]
    );
}

#[test]
fn non_text_member_name_or_key_does_not_block_open() {
    fn check<S: Storage>(db: &S) {
        schema::prepare(db).unwrap();
        db.transaction(|tx| {
            tx.execute("DELETE FROM kv WHERE key = 'schema/member_names'", &[])?;
            tx.execute(
                "INSERT INTO members (group_id, identity, display_name) VALUES \
                 ('good', 'ac:v0:a', '  Ada  '), \
                 ('blob-bad', 'ac:v0:b', x'00ff'), \
                 ('blob-utf8', 'ac:v0:c', x'20204164612020'), \
                 ('blob-clean', 'ac:v0:c2', x'416461'), \
                 ('utf8-name', 'ac:v0:d', CAST(x'41ff42' AS TEXT)), \
                 ('utf8-id', CAST(x'69ff64' AS TEXT), '  Bob  '), \
                 (CAST(x'67ff31' AS TEXT), 'ac:v0:e', '  Cal  '), \
                 (CAST(x'67ff32' AS TEXT), CAST(x'69ff65' AS TEXT), CAST(x'41ff43' AS TEXT)), \
                 (x'dead', x'beef', '  Skip  ')",
                &[],
            )?;
            tx.execute(
                "INSERT INTO agent_cards (group_id, identity, card) VALUES \
                 ('good', 'ac:v0:a', '{}'), \
                 ('good', 'ac:v0:gone', '{}'), \
                 ('utf8-id', CAST(x'69ff64' AS TEXT), '{}'), \
                 (CAST(x'67ff99' AS TEXT), 'ac:v0:x', '{}'), \
                 ('good', CAST(x'69ff99' AS TEXT), CAST(x'7bff7d' AS TEXT)), \
                 (x'cafe', x'babe', x'00ff')",
                &[],
            )
        })
        .unwrap();
        schema::prepare(db).unwrap();
        assert_eq!(
            query(
                db,
                "SELECT typeof(display_name), display_name FROM members ORDER BY rowid"
            ),
            vec![
                vec![json!("text"), json!("Ada")],
                vec![json!("null"), Value::Null],
                vec![json!("text"), json!("Ada")],
                vec![json!("text"), json!("Ada")],
                vec![json!("null"), Value::Null],
                vec![json!("text"), json!("Bob")],
                vec![json!("text"), json!("Cal")],
                vec![json!("null"), Value::Null],
                vec![json!("text"), json!("Skip")],
            ]
        );
        assert_eq!(
            query(
                db,
                "SELECT CAST(group_id AS BLOB), CAST(identity AS BLOB) \
                 FROM agent_cards ORDER BY rowid"
            )
            .len(),
            2
        );
        assert_eq!(
            query(
                db,
                "SELECT identity FROM agent_cards WHERE group_id = 'good'"
            ),
            vec![vec![json!("ac:v0:a")]]
        );
    }

    check(&MemoryStorage::new());
    let dir = tempfile::tempdir().unwrap();
    let key = DbKey::from_bytes(&Sha256::digest(b"agentconnect/test/member-names-utf8")).unwrap();
    let encrypted = SqlCipherStorage::create(&dir.path().join("daemon.sqlite3"), &key).unwrap();
    check(&encrypted);
}
