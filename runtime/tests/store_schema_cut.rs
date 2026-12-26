//! `daemon.sqlite3` is made or migrated in one transaction: a start cut off
//! at any statement leaves the file as it was, and the next start finishes
//! it.

use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};

use agentconnect_core::DbKey;
use agentconnect_runtime::platform::{
    Executed, Rows, SqlCipherStorage, SqlValue, Storage, StorageError, Tx,
};
use agentconnect_runtime::store::schema::{self, SCHEMA_VERSION};
use sha2::{Digest, Sha256};

const FILE: &str = "daemon.sqlite3";

fn open(dir: &Path) -> SqlCipherStorage {
    let key = DbKey::from_bytes(&Sha256::digest(b"agentconnect/test/schema-cut")).unwrap();
    SqlCipherStorage::create(&dir.join(FILE), &key).unwrap()
}

/// A storage that calls `before` with the number of each write, and counts
/// the transactions that write.
struct Watched<'a, F> {
    db: &'a SqlCipherStorage,
    before: F,
    writes: AtomicUsize,
    transactions: AtomicUsize,
}

struct WatchedTx<'a, F> {
    tx: &'a mut dyn Tx,
    before: &'a F,
    writes: &'a AtomicUsize,
    wrote: bool,
}

impl<F: Fn(usize) -> Result<(), StorageError>> Tx for WatchedTx<'_, F> {
    fn query(&self, sql: &str, params: &[SqlValue]) -> Result<Rows, StorageError> {
        self.tx.query(sql, params)
    }

    fn execute(&mut self, sql: &str, params: &[SqlValue]) -> Result<Executed, StorageError> {
        self.wrote = true;
        (self.before)(self.writes.fetch_add(1, Relaxed))?;
        self.tx.execute(sql, params)
    }

    fn poison(&mut self) {
        self.tx.poison();
    }
}

impl<F: Fn(usize) -> Result<(), StorageError> + Send + Sync> Storage for Watched<'_, F> {
    fn transaction<R>(
        &self,
        f: impl FnOnce(&mut dyn Tx) -> Result<R, StorageError>,
    ) -> Result<R, StorageError> {
        self.db.transaction(|tx| {
            let mut watched = WatchedTx {
                tx,
                before: &self.before,
                writes: &self.writes,
                wrote: false,
            };
            let out = f(&mut watched);
            self.transactions
                .fetch_add(usize::from(watched.wrote), Relaxed);
            out
        })
    }
}

fn watched<F>(db: &SqlCipherStorage, before: F) -> Watched<'_, F> {
    Watched {
        db,
        before,
        writes: AtomicUsize::new(0),
        transactions: AtomicUsize::new(0),
    }
}

/// All a file holds that `prepare` writes: its version, schema and markers.
fn content(db: &SqlCipherStorage) -> (i64, Rows, Rows) {
    let read = |sql: &str| -> Rows { db.transaction(|tx| tx.query(sql, &[])).unwrap() };
    let schema =
        read("SELECT type, name, tbl_name, sql FROM sqlite_master ORDER BY type DESC, name");
    let made = schema
        .iter()
        .any(|r| r[1] == SqlValue::Text("kv".to_owned()));
    let markers = if made {
        read("SELECT key, value FROM kv ORDER BY key")
    } else {
        Vec::new()
    };
    (schema::version(db).unwrap(), schema, markers)
}

/// Make each write of `prepare` fail in turn; the file stays as it was.
/// How many there were.
fn fail_each_write(db: &SqlCipherStorage) -> usize {
    let was = content(db);
    let mut at = 0;
    loop {
        let failing = watched(db, |n: usize| {
            if n == at {
                return Err(StorageError::Backend("cut off".into()));
            }
            Ok(())
        });
        if schema::prepare(&failing).is_ok() {
            return at;
        }
        assert_eq!(content(db), was, "after write {at}");
        at += 1;
    }
}

#[test]
fn a_new_file_is_made_in_one_transaction() {
    let dir = tempfile::tempdir().unwrap();
    let db = open(dir.path());
    let counted = watched(&db, |_: usize| Ok(()));
    schema::prepare(&counted).unwrap();
    assert!(counted.writes.load(Relaxed) > schema::statements().count());
    assert_eq!(counted.transactions.load(Relaxed), 1);
}

/// A copy of the files taken before each write is what a kill there leaves.
#[test]
fn a_start_killed_at_any_write_is_finished_by_the_next() {
    let dir = tempfile::tempdir().unwrap();
    let db = open(dir.path());
    let empty = content(&db);
    let copies = tempfile::tempdir().unwrap();
    let copying = watched(&db, |n: usize| {
        let to = copies.path().join(n.to_string());
        std::fs::create_dir(&to).unwrap();
        for file in [FILE.to_owned(), format!("{FILE}-wal")] {
            std::fs::copy(dir.path().join(&file), to.join(&file)).unwrap();
            let bytes = std::fs::read(to.join(&file)).unwrap();
            for plain in [&b"SQLite format 3"[..], b"sas_held", b"CREATE"] {
                assert!(!bytes.windows(plain.len()).any(|w| w == plain));
            }
        }
        Ok(())
    });
    schema::prepare(&copying).unwrap();
    let made = content(&db);
    assert_eq!(made.0, SCHEMA_VERSION);
    for n in 0..copying.writes.load(Relaxed) {
        let copy = open(&copies.path().join(n.to_string()));
        assert_eq!(content(&copy), empty, "killed before write {n}");
        schema::prepare(&copy).unwrap();
        assert_eq!(content(&copy), made, "killed before write {n}");
    }
}

#[test]
fn a_new_file_whose_making_fails_stays_empty() {
    let dir = tempfile::tempdir().unwrap();
    let db = open(dir.path());
    assert!(fail_each_write(&db) > schema::statements().count());
    assert_eq!(content(&db).0, SCHEMA_VERSION);
}

/// A disk that fills up at any page leaves the file empty, and the next
/// start makes it.
#[test]
fn a_new_file_on_a_full_disk_stays_empty() {
    let dir = tempfile::tempdir().unwrap();
    let db = open(dir.path());
    let empty = content(&db);
    let mut pages = 1;
    loop {
        db.execute_batch(&format!("PRAGMA max_page_count = {pages}"))
            .unwrap();
        if schema::prepare(&db).is_ok() {
            break;
        }
        assert_eq!(content(&db), empty, "{pages} pages");
        pages += 7;
    }
    assert!(pages > 50, "{pages}");
    assert_eq!(content(&db).0, SCHEMA_VERSION);
}

#[test]
fn an_older_file_whose_migration_fails_stays_as_it_was() {
    let dir = tempfile::tempdir().unwrap();
    let db = open(dir.path());
    schema::prepare(&db).unwrap();
    let made = content(&db);
    db.transaction(|tx| {
        for sql in [
            "ALTER TABLE sas_held DROP COLUMN names",
            "DELETE FROM kv",
            "DROP INDEX inbox_pending",
            "PRAGMA user_version = 5",
        ] {
            tx.execute(sql, &[])?;
        }
        Ok(())
    })
    .unwrap();
    assert!(fail_each_write(&db) > schema::statements().count());
    let migrated = content(&db);
    assert_eq!((migrated.0, migrated.2), (made.0, made.2));
}

/// Earlier versions committed each statement: a file one of them was cut off
/// in has some of the tables and no version.
#[test]
fn a_half_made_file_of_an_earlier_version_is_finished() {
    let dir = tempfile::tempdir().unwrap();
    let whole = open(dir.path());
    schema::prepare(&whole).unwrap();
    let made = content(&whole);
    let statements: Vec<&str> = schema::statements().collect();
    for n in (1..=statements.len()).step_by(7) {
        let dir = tempfile::tempdir().unwrap();
        let db = open(dir.path());
        db.transaction(|tx| {
            statements[..n]
                .iter()
                .try_for_each(|sql| tx.execute(sql, &[]).map(drop))
        })
        .unwrap();
        schema::prepare(&db).unwrap();
        assert_eq!(content(&db), made, "{n} statements");
    }
}
