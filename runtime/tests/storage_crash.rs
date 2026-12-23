//! Crash consistency of the native storage (ADR-004): a failpoint inside a
//! transaction leaves the database as it was, and so does a process killed
//! in the middle of one, after its pages reached the file.
//!
//! The killed process is this test binary run again: `a_child_that_dies`
//! does nothing unless [`CHILD`] names a directory, and then aborts inside
//! a transaction (no unwinding, no destructors, as a `SIGKILL` would).

use std::os::unix::process::ExitStatusExt as _;
use std::path::Path;
use std::process::Command;

use agentconnect_core::{DbKey, EncryptedDb, Rng};
use agentconnect_runtime::platform::{
    Action, ArmedFailpoints, Failpoints, SqlCipherStorage, SqlValue, Storage, StorageError,
};

const CHILD: &str = "AC_STORAGE_CRASH_CHILD";
const DB: &str = "daemon.sqlite3";

fn key() -> DbKey {
    DbKey::generate(&Rng::for_test("storage-crash")).unwrap()
}

fn made(dir: &Path) {
    let db = EncryptedDb::open(&dir.join(DB), &key()).unwrap();
    db.execute_batch("CREATE TABLE t (k TEXT PRIMARY KEY, v BLOB)")
        .unwrap();
    db.close().unwrap();
}

fn open(dir: &Path) -> SqlCipherStorage {
    SqlCipherStorage::open(&dir.join(DB), &key()).unwrap()
}

fn put(tx: &mut dyn agentconnect_runtime::platform::Tx, k: &str) -> Result<(), StorageError> {
    tx.execute(
        "INSERT INTO t VALUES (?, ?)",
        &[SqlValue::Text(k.into()), SqlValue::Blob(vec![7; 1024])],
    )
    .map(drop)
}

fn keys(s: &SqlCipherStorage) -> Vec<SqlValue> {
    s.transaction(|tx| tx.query("SELECT k FROM t ORDER BY k", &[]))
        .unwrap()
        .into_iter()
        .map(|mut row| row.remove(0))
        .collect()
}

fn integrity(s: &SqlCipherStorage) -> Vec<Vec<SqlValue>> {
    s.transaction(|tx| tx.query("PRAGMA integrity_check", &[]))
        .unwrap()
}

#[test]
fn a_failpoint_inside_a_transaction_leaves_the_database_as_it_was() {
    let dir = tempfile::tempdir().unwrap();
    made(dir.path());
    let s = open(dir.path());
    s.transaction(|tx| put(tx, "before")).unwrap();
    let fp = ArmedFailpoints::new(&["store.mid_tx"]);
    let step = |s: &SqlCipherStorage| {
        s.transaction(|tx| {
            put(tx, "during")?;
            fp.hit("store.mid_tx")
                .map_err(|e| StorageError::Aborted(e.to_string()))?;
            put(tx, "after")
        })
    };
    fp.arm("store.mid_tx", Action::Error, 1).unwrap();
    assert!(matches!(step(&s), Err(StorageError::Aborted(_))));
    fp.arm("store.mid_tx", Action::Crash, 1).unwrap();
    let crashed = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| step(&s)));
    assert!(crashed.is_err());
    assert_eq!(fp.fired(), ["store.mid_tx", "store.mid_tx"]);
    drop(s);
    let s = open(dir.path());
    assert_eq!(keys(&s), [SqlValue::Text("before".into())]);
    // Disarmed, the same step commits.
    step(&s).unwrap();
    assert_eq!(keys(&s).len(), 3);
}

#[test]
fn a_reopen_after_a_killed_write_is_consistent() {
    let dir = tempfile::tempdir().unwrap();
    made(dir.path());
    // The child aborts, which would make the system write a core dump of the
    // whole test process on every run (and some hosts keep them): its core
    // limit is 0, so it dies the same way and leaves nothing.
    let status = Command::new("sh")
        .args(["-c", "ulimit -c 0; exec \"$0\" \"$@\""])
        .arg(std::env::current_exe().unwrap())
        .args([
            "a_child_that_dies",
            "--exact",
            "--nocapture",
            "--test-threads=1",
        ])
        .env(CHILD, dir.path())
        // The same per-run seed, so the child derives the same key.
        .env(
            "AC_TEST_SEED",
            agentconnect_core::rng::test_seed().to_string(),
        )
        .status()
        .unwrap();
    assert!(!status.success(), "the child died in its transaction");
    // By the abort (SIGABRT is 6 on Linux and macOS), not by `sh` failing.
    assert_eq!(status.signal(), Some(6), "{status:?}");
    // Its uncommitted pages reached the WAL before it died.
    let wal = std::fs::metadata(dir.path().join(format!("{DB}-wal"))).unwrap();
    assert!(wal.len() > 512 * 1024, "{} bytes in the WAL", wal.len());

    let s = open(dir.path());
    assert_eq!(keys(&s), [SqlValue::Text("committed".into())]);
    assert_eq!(integrity(&s), [vec![SqlValue::Text("ok".into())]]);
    s.transaction(|tx| put(tx, "next")).unwrap();
    assert_eq!(keys(&s).len(), 2);
}

/// Not a test of its own: the process `a_reopen_after_a_killed_write_is_consistent`
/// kills.
#[test]
fn a_child_that_dies() {
    let Some(dir) = std::env::var_os(CHILD) else {
        return;
    };
    let s = open(Path::new(&dir));
    s.transaction(|tx| put(tx, "committed")).unwrap();
    let _ = s.transaction(|tx| -> Result<(), StorageError> {
        // A one-page cache, so the transaction's pages go to the WAL
        // as it writes them, before any commit.
        tx.execute("PRAGMA cache_size = 1", &[])?;
        for i in 0..1000 {
            put(tx, &format!("lost{i:04}"))?;
        }
        std::process::abort();
    });
}
