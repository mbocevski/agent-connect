//! The Rust runtime opens a data directory the Python runtime made
//! (`testdata/data-dir/`) with the same keys, makes a new one, migrates an older daemon database
//! and refuses a newer one (ADR-011, phase 1b). `testdata/data-dir.json` lists what is in it.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use agentconnect_core::clock::FakeClock;
use agentconnect_core::encoding::b64_decode;
use agentconnect_core::provider::open_keyed;
use agentconnect_core::{Client, DbKey, Identity, Rng};
use agentconnect_runtime::data_dir::{DAEMON_DB, DAEMON_SCHEMA_VERSION, DB_KEY, DataDir, MLS_DB};
use agentconnect_runtime::platform::{
    KeyStore, MemoryKeyStore, SqlCipherStorage, SqlValue, Storage, StorageError,
};
use rusqlite::OpenFlags;
use serde_json::Value;
use sha2::{Digest, Sha256};

/// The fixture's database key: SHA-256 of this label. No key is committed.
const DB_KEY_LABEL: &[u8] = b"agentconnect/test/data-dir-db-key";

/// The version 0.2.0 writes: an older one is refused.
const FIRST_KEPT: i64 = 4;

fn testdata(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../testdata")
        .join(name)
}

fn expected() -> Value {
    let raw = std::fs::read_to_string(testdata("data-dir.json")).unwrap();
    serde_json::from_str(&raw).unwrap()
}

/// A copy of the fixture (opening a directory writes to it), and a
/// keystore with its database key.
fn fixture() -> (tempfile::TempDir, MemoryKeyStore) {
    let dir = tempfile::tempdir().unwrap();
    for name in [MLS_DB, DAEMON_DB] {
        std::fs::copy(testdata("data-dir").join(name), dir.path().join(name)).unwrap();
    }
    let keys = MemoryKeyStore::new();
    keys.put(DB_KEY, &Sha256::digest(DB_KEY_LABEL)).unwrap();
    (dir, keys)
}

fn text(v: &Value) -> SqlValue {
    SqlValue::Text(v.as_str().unwrap().to_owned())
}

#[test]
fn the_recorded_schema_version_is_the_runtimes() {
    let raw = std::fs::read_to_string(testdata("store-schema.json")).unwrap();
    let schema: Value = serde_json::from_str(&raw).unwrap();
    assert_eq!(schema["version"].as_i64(), Some(DAEMON_SCHEMA_VERSION));
    // The fixture stays at the version it was made at, and is migrated.
    assert_eq!(expected()["schema_version"].as_i64(), Some(FIRST_KEPT));
    let (dir, keys) = fixture();
    let data = DataDir::open(dir.path(), &keys).unwrap();
    assert_eq!(data.daemon.schema_version().unwrap(), DAEMON_SCHEMA_VERSION);
}

#[test]
fn it_reads_both_databases_and_writes_in_a_transaction() {
    let (dir, keys) = fixture();
    let want = expected();
    let data = DataDir::open(dir.path(), &keys).unwrap();
    assert_eq!(format!("{data:?}"), "DataDir");

    let group = data
        .daemon
        .transaction(|tx| {
            tx.query(
                "SELECT name, purpose, status FROM groups WHERE group_id = ?",
                &[text(&want["group_id"])],
            )
        })
        .unwrap();
    assert_eq!(
        group,
        [vec![
            text(&want["name"]),
            text(&want["purpose"]),
            SqlValue::Text("active".into())
        ]]
    );

    // The MLS state of that group, through the core as the runtime uses it.
    // Loading a group reads the store; any instance does (the fixture's own
    // keys aren't committed).
    let clock = Arc::new(FakeClock::new(Duration::from_hours(482_136)));
    let rng = Rng::for_test("data-dir-instance");
    let instance = Identity::generate(&rng)
        .unwrap()
        .create_instance(&rng, clock.as_ref())
        .unwrap();
    let client = Client::new(data.mls, Rng::for_test("data-dir"), instance, clock).unwrap();
    let gid = b64_decode(want["group_id"].as_str().unwrap(), "group id").unwrap();
    let mls = client
        .load_group(&gid)
        .unwrap()
        .expect("the group's MLS state");
    assert_eq!(Some(mls.epoch()), want["epoch"].as_u64());
    drop(client);

    data.daemon
        .transaction(|tx| {
            tx.execute(
                "INSERT INTO kv (key, value) VALUES ('rust/opened', 'yes')",
                &[],
            )
            .map(drop)
        })
        .unwrap();
    drop(data.daemon);
    let again = DataDir::open(dir.path(), &keys).unwrap();
    let kept = again
        .daemon
        .transaction(|tx| tx.query("SELECT value FROM kv WHERE key = 'rust/opened'", &[]))
        .unwrap();
    assert_eq!(kept, [vec![SqlValue::Text("yes".into())]]);
}

#[test]
fn it_migrates_an_older_daemon_database_and_refuses_a_newer_one() {
    // Older: migrated, as the Python store migrates it, and stamped.
    let (dir, keys) = fixture();
    let set = |data: &DataDir, version: i64| {
        data.daemon
            .transaction(|tx| {
                tx.execute(&format!("PRAGMA user_version = {version}"), &[])
                    .map(drop)
            })
            .unwrap();
    };
    let data = DataDir::open(dir.path(), &keys).unwrap();
    set(&data, 0);
    drop(data);
    let data = DataDir::open(dir.path(), &keys).unwrap();
    assert_eq!(data.daemon.schema_version().unwrap(), DAEMON_SCHEMA_VERSION);
    // Newer (a downgrade since): refused, and left at its version.
    set(&data, DAEMON_SCHEMA_VERSION + 1);
    drop(data);
    assert_eq!(
        DataDir::open(dir.path(), &keys).err(),
        Some(StorageError::UnknownSchema {
            found: DAEMON_SCHEMA_VERSION + 1,
            known: DAEMON_SCHEMA_VERSION
        })
    );
    let raw = SqlCipherStorage::open(
        &dir.path().join(DAEMON_DB),
        &DbKey::from_bytes(&Sha256::digest(DB_KEY_LABEL))
            .unwrap()
            .derive(agentconnect_core::db::DAEMON_DB_INFO),
    )
    .unwrap();
    assert_eq!(raw.schema_version().unwrap(), DAEMON_SCHEMA_VERSION + 1);
}

/// A database from before 0.2.0 is refused with nothing written to it, so
/// the version that wrote it can still open it: its number, its tables and the
/// file itself stay. One without a number may be a first start that was cut
/// short, which is finished (the test above).
#[test]
fn it_refuses_a_database_an_older_release_wrote_and_leaves_it() {
    for found in 1..FIRST_KEPT {
        let (dir, keys) = fixture();
        let data = DataDir::open(dir.path(), &keys).unwrap();
        data.daemon
            .execute_batch(&format!(
                "DROP TABLE a2a_context; PRAGMA user_version = {found}"
            ))
            .unwrap();
        drop(data);
        let files =
            || [DAEMON_DB, MLS_DB].map(|name| std::fs::read(dir.path().join(name)).unwrap());
        let before = files();
        let refused = DataDir::open(dir.path(), &keys).err().unwrap();
        assert_eq!(refused, StorageError::RetiredSchema { found });
        assert!(refused.to_string().contains("AgentConnect 0.1.x"));
        assert!(files() == before, "schema {found}");
    }
}

/// A new data directory is made: both files, private, the daemon database
/// at the current version.
#[test]
fn a_new_data_directory_is_made() {
    use std::os::unix::fs::PermissionsExt as _;

    let dir = tempfile::tempdir().unwrap();
    let keys = MemoryKeyStore::new();
    keys.put(DB_KEY, &Sha256::digest(b"agentconnect/test/new-data-dir"))
        .unwrap();
    let data = DataDir::open(dir.path(), &keys).unwrap();
    assert_eq!(data.daemon.schema_version().unwrap(), DAEMON_SCHEMA_VERSION);
    drop(data);
    for name in [MLS_DB, DAEMON_DB] {
        let mode = std::fs::metadata(dir.path().join(name))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600, "{name}");
    }
    // And opened again as it is.
    DataDir::open(dir.path(), &keys).unwrap();
}

/// The names in a directory, sorted.
fn listing(dir: &Path) -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .collect();
    names.sort();
    names
}

/// No key is kept beside the databases: the committed fixture holds them
/// and its README (which says how to derive the key) only, and a data directory
/// this runtime makes holds the two databases only, its key in the key
/// store.
#[test]
fn a_data_directory_holds_no_key_files() {
    let fixture = testdata("data-dir");
    assert_eq!(
        listing(&fixture),
        ["README.md", DAEMON_DB, MLS_DB],
        "no key files in the fixture"
    );
    let readme = std::fs::read_to_string(fixture.join("README.md")).unwrap();
    assert!(readme.contains("Their key is SHA-256"), "{readme}");

    let dir = tempfile::tempdir().unwrap();
    let keys = MemoryKeyStore::new();
    keys.put(DB_KEY, &Sha256::digest(b"agentconnect/test/new-data-dir"))
        .unwrap();
    drop(DataDir::open(dir.path(), &keys).unwrap());
    assert_eq!(listing(dir.path()), [DAEMON_DB, MLS_DB], "no key files");
}

#[test]
fn it_refuses_an_mls_store_with_a_migration_it_doesnt_have() {
    let (dir, keys) = fixture();
    let root = DbKey::from_bytes(&keys.get(DB_KEY).unwrap().unwrap()).unwrap();
    let conn = open_keyed(&dir.path().join(MLS_DB), &root, OpenFlags::default()).unwrap();
    conn.execute(
        "INSERT INTO openmls_sqlite_storage_migrations (version, name, applied_on, checksum) \
         SELECT max(version) + 1, 'from_a_later_build', applied_on, checksum \
         FROM openmls_sqlite_storage_migrations",
        (),
    )
    .unwrap();
    drop(conn);
    // The core's OpenMLS migration runner refuses a file with a migration
    // it doesn't have, and nothing else in the open fails.
    let err = DataDir::open(dir.path(), &keys).unwrap_err();
    assert!(
        matches!(&err, StorageError::Backend(m) if m.contains("from_a_later_build")),
        "{err}"
    );
}

#[test]
fn it_needs_the_files_and_the_key() {
    let (dir, keys) = fixture();
    keys.put(
        DB_KEY,
        DbKey::generate(&Rng::for_test("other")).unwrap().as_bytes(),
    )
    .unwrap();
    assert_eq!(
        DataDir::open(dir.path(), &keys).err(),
        Some(StorageError::WrongKey)
    );

    let (dir, keys) = fixture();
    keys.delete(DB_KEY).unwrap();
    assert!(matches!(
        DataDir::open(dir.path(), &keys),
        Err(StorageError::Backend(m)) if m.contains("missing from the keystore")
    ));

    // A key that isn't 32 bytes, an empty one included, is refused with a
    // clear error before SQLCipher sees it, and no file is touched.
    for bad in [&b""[..], b"short", &[7u8; 31], &[7u8; 33]] {
        let (dir, keys) = fixture();
        let before: Vec<Vec<u8>> = [MLS_DB, DAEMON_DB]
            .iter()
            .map(|name| std::fs::read(dir.path().join(name)).unwrap())
            .collect();
        keys.put(DB_KEY, bad).unwrap();
        assert!(
            matches!(
                DataDir::open(dir.path(), &keys),
                Err(StorageError::Backend(m)) if m.contains("32 bytes")
            ),
            "{} bytes",
            bad.len()
        );
        let after: Vec<Vec<u8>> = [MLS_DB, DAEMON_DB]
            .iter()
            .map(|name| std::fs::read(dir.path().join(name)).unwrap())
            .collect();
        assert_eq!(before, after, "{} bytes", bad.len());
    }

    // A missing file is made, as the Python runtime makes it.
    for name in [MLS_DB, DAEMON_DB] {
        let (dir, keys) = fixture();
        std::fs::remove_file(dir.path().join(name)).unwrap();
        DataDir::open(dir.path(), &keys).unwrap();
        assert!(dir.path().join(name).is_file(), "{name}");
    }
}

#[test]
fn an_mls_store_under_another_key_is_refused() {
    // The daemon database opens, but the MLS file was re-keyed.
    let (dir, keys) = fixture();
    let root = DbKey::from_bytes(&keys.get(DB_KEY).unwrap().unwrap()).unwrap();
    let other = DbKey::generate(&Rng::for_test("rekeyed")).unwrap();
    agentconnect_core::SqliteStore::rekey(&dir.path().join(MLS_DB), &root, &other).unwrap();
    assert_eq!(
        DataDir::open(dir.path(), &keys).err(),
        Some(StorageError::WrongKey)
    );
}

/// The identity a Python runtime stored in this data directory comes back
/// in Rust from the same test seed, and once stored it is loaded, never made
/// again (ADR-011, phase 1c).
#[test]
fn the_fixtures_identity_loads_from_its_seed() {
    use agentconnect_runtime::identity::{Seeded, load_identity};

    let want = expected();
    let seeded = Seeded::new(want["seed"].as_u64().unwrap());
    let keys = MemoryKeyStore::new();
    let identity = load_identity(&keys, Some(seeded)).unwrap();
    assert_eq!(identity.id(), want["identity"].as_str().unwrap());
    // Stored: a later start loads it, whatever seed (or none) it has.
    let again = load_identity(&keys, None).unwrap();
    assert_eq!(again.id(), identity.id());
}

/// A group written into the fixture's MLS database is there when the data
/// directory is opened again, beside the one it came with, and another key is
/// still refused.
#[test]
fn it_writes_to_an_older_mls_database_and_opens_it_again() {
    let (dir, keys) = fixture();
    let want = expected();
    let clock = Arc::new(FakeClock::new(Duration::from_hours(482_136)));
    // Any instance writes and reads: the fixture's own keys aren't committed.
    let client = |mls, label: &str| {
        let rng = Rng::for_test(label);
        let instance = Identity::generate(&rng)
            .unwrap()
            .create_instance(&rng, clock.as_ref())
            .unwrap();
        Client::new(mls, rng, instance, Arc::clone(&clock) as _).unwrap()
    };
    let old = b64_decode(want["group_id"].as_str().unwrap(), "group id").unwrap();

    let writer = client(DataDir::open(dir.path(), &keys).unwrap().mls, "writer");
    let written = writer
        .create_group("Written", "to an older database")
        .unwrap()
        .group_id()
        .to_vec();
    drop(writer);

    let reader = client(DataDir::open(dir.path(), &keys).unwrap().mls, "reader");
    let new = reader
        .load_group(&written)
        .unwrap()
        .expect("the group written");
    assert_eq!(new.epoch(), 0);
    let kept = reader
        .load_group(&old)
        .unwrap()
        .expect("the group it came with");
    assert_eq!(Some(kept.epoch()), want["epoch"].as_u64());
    drop(reader);

    keys.put(
        DB_KEY,
        DbKey::generate(&Rng::for_test("other")).unwrap().as_bytes(),
    )
    .unwrap();
    assert_eq!(
        DataDir::open(dir.path(), &keys).err(),
        Some(StorageError::WrongKey)
    );
}
