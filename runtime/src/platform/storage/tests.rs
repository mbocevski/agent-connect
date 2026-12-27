use std::path::PathBuf;

use agentconnect_core::commit_check::{COMMIT, COMMIT_SAVED, COMMIT_UNREADABLE};
use agentconnect_core::read_check::READ_CHECK;
use agentconnect_core::{EncryptedDb, Rng};

use super::*;

const MARKER: &str = "PLAINTEXT-MARKER-runtime-record";

fn key(label: &str) -> DbKey {
    DbKey::generate(&Rng::for_test(label)).unwrap()
}

fn text(s: &str) -> SqlValue {
    SqlValue::Text(s.to_owned())
}

/// A file made as the Python store makes one: through the core's
/// `EncryptedDb`, with a table of its own.
fn made(dir: &tempfile::TempDir, k: &DbKey) -> PathBuf {
    let path = dir.path().join("daemon.sqlite3");
    let db = EncryptedDb::open(&path, k).unwrap();
    db.execute_batch("CREATE TABLE t (k TEXT PRIMARY KEY, v)")
        .unwrap();
    db.close().unwrap();
    path
}

fn put(s: &impl Storage, k: &str) -> Result<(), StorageError> {
    s.transaction(|tx| {
        tx.execute("INSERT INTO t VALUES (?, ?)", &[text(k), text("v")])
            .map(drop)
    })
}

fn keys(s: &impl Storage) -> Vec<String> {
    s.transaction(|tx| tx.query("SELECT k FROM t ORDER BY k", &[]))
        .unwrap()
        .into_iter()
        .map(|row| match &row[0] {
            SqlValue::Text(t) => t.clone(),
            other => panic!("{other:?}"),
        })
        .collect()
}

fn memory() -> MemoryStorage {
    let s = MemoryStorage::default();
    s.transaction(|tx| {
        tx.execute("CREATE TABLE t (k TEXT PRIMARY KEY, v)", &[])
            .map(drop)
    })
    .unwrap();
    s
}

fn all_or_nothing(s: &impl Storage) {
    put(s, "a").unwrap();
    let r: Result<(), _> = s.transaction(|tx| {
        tx.execute("INSERT INTO t VALUES ('b', 1)", &[])?;
        tx.execute("DELETE FROM t WHERE k = 'a'", &[])?;
        Err(StorageError::Aborted("no".into()))
    });
    assert_eq!(r, Err(StorageError::Aborted("no".into())));
    assert_eq!(keys(s), ["a"]);
    // A failed statement fails the transaction it is in.
    assert!(matches!(put(s, "a"), Err(StorageError::Backend(_))));
    assert_eq!(keys(s), ["a"]);
}

fn a_panic_writes_nothing(s: &impl Storage) {
    put(s, "a").unwrap();
    let caught = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        s.transaction(|tx| -> Result<(), StorageError> {
            tx.execute("INSERT INTO t VALUES ('b', 1)", &[])?;
            panic!("a crash mid-transaction");
        })
    }));
    assert!(caught.is_err());
    assert_eq!(keys(s), ["a"], "rolled back as it unwound");
    put(s, "c").unwrap();
    assert_eq!(keys(s), ["a", "c"], "and the lock it poisoned still works");
}

fn values_round_trip(s: &impl Storage) {
    let row = vec![
        SqlValue::Null,
        SqlValue::Integer(-7),
        SqlValue::Real(1.5),
        text("t"),
        SqlValue::Blob(vec![1, 2]),
    ];
    let (done, read, own) = s
        .transaction(|tx| {
            tx.execute("CREATE TABLE v (a, b, c, d, e)", &[])?;
            let done = tx.execute("INSERT INTO v VALUES (?, ?, ?, ?, ?)", &row)?;
            let read = tx.query("SELECT * FROM v", &[])?;
            // A statement that returns rows can be run for its effect.
            tx.execute("SELECT * FROM v", &[])?;
            let own = tx.execute("UPDATE v SET a = 1", &[])?.changes;
            Ok((done, read, own))
        })
        .unwrap();
    assert_eq!(
        done,
        Executed {
            changes: 1,
            last_insert_rowid: 1
        }
    );
    assert_eq!(read, vec![row]);
    assert_eq!(own, 1);
    assert!(matches!(
        s.transaction(|tx| tx.query("SELECT nope", &[])),
        Err(StorageError::Backend(_))
    ));
}

/// Every variant, with the extremes a conversion could lose, through the
/// seam and back.
fn every_value_comes_back_exactly(s: &impl Storage) {
    let values = [
        SqlValue::Null,
        SqlValue::Integer(i64::MIN),
        SqlValue::Integer(i64::MAX),
        SqlValue::Integer(0),
        SqlValue::Real(f64::MAX),
        SqlValue::Real(f64::MIN_POSITIVE),
        SqlValue::Real(-1.5),
        SqlValue::Text(String::new()),
        SqlValue::Text("é\u{0}😀".into()),
        SqlValue::Blob(Vec::new()),
        SqlValue::Blob(vec![0, 255, 0]),
    ];
    let read = s
        .transaction(|tx| {
            tx.execute("CREATE TABLE x (n INTEGER PRIMARY KEY, x)", &[])?;
            for v in &values {
                tx.execute("INSERT INTO x (x) VALUES (?)", std::slice::from_ref(v))?;
            }
            tx.query("SELECT x FROM x ORDER BY n", &[])
        })
        .unwrap();
    let read: Vec<SqlValue> = read.into_iter().flatten().collect();
    assert_eq!(read, values);
}

#[test]
fn sqlcipher_storage_returns_every_value_exactly() {
    let dir = tempfile::tempdir().unwrap();
    let k = key("v");
    let s = SqlCipherStorage::open(&made(&dir, &k), &k).unwrap();
    every_value_comes_back_exactly(&s);
    every_value_comes_back_exactly(&memory());
}

#[test]
fn memory_storage_keeps_all_or_nothing() {
    all_or_nothing(&memory());
    a_panic_writes_nothing(&memory());
    values_round_trip(&memory());
    assert_eq!(format!("{:?}", memory()), "MemoryStorage");
    let _ = <MemoryStorage as Default>::default();
}

#[test]
fn sqlcipher_storage_keeps_all_or_nothing_on_disk() {
    let k = key("d");
    let cases: [fn(&SqlCipherStorage); 3] =
        [all_or_nothing, a_panic_writes_nothing, values_round_trip];
    for case in cases {
        let dir = tempfile::tempdir().unwrap();
        let path = made(&dir, &k);
        case(&SqlCipherStorage::open(&path, &k).unwrap());
    }
    // And after a reopen, only what was committed.
    let dir = tempfile::tempdir().unwrap();
    let path = made(&dir, &k);
    let s = SqlCipherStorage::open(&path, &k).unwrap();
    a_panic_writes_nothing(&s);
    drop(s);
    assert_eq!(
        keys(&SqlCipherStorage::open(&path, &k).unwrap()),
        ["a", "c"]
    );
}

#[test]
fn it_opens_only_an_existing_file_under_its_key() {
    let dir = tempfile::tempdir().unwrap();
    let missing = dir.path().join("none.sqlite3");
    assert!(matches!(
        SqlCipherStorage::open(&missing, &key("k")),
        Err(StorageError::Backend(m)) if m.starts_with("no database at")
    ));
    assert!(!missing.exists(), "nothing was created");
    let path = made(&dir, &key("right"));
    assert_eq!(
        SqlCipherStorage::open(&path, &key("wrong")).err(),
        Some(StorageError::WrongKey)
    );
    // A cleartext SQLite file is no encrypted database.
    let plain = dir.path().join("plain.sqlite3");
    agentconnect_core::db::open_connection(&plain, rusqlite::OpenFlags::default())
        .unwrap()
        .execute_batch("CREATE TABLE x (y)")
        .unwrap();
    assert_eq!(
        SqlCipherStorage::open(&plain, &key("k")).err(),
        Some(StorageError::WrongKey)
    );
}

#[test]
fn it_runs_as_the_python_store_does_and_writes_no_plaintext() {
    let dir = tempfile::tempdir().unwrap();
    let k = key("d");
    let path = made(&dir, &k);
    let s = SqlCipherStorage::open(&path, &k).unwrap();
    let pragmas = s
        .transaction(|tx| {
            ["journal_mode", "synchronous", "secure_delete"]
                .iter()
                .map(|p| Ok(tx.query(&format!("PRAGMA {p}"), &[])?[0][0].clone()))
                .collect::<Result<Vec<_>, StorageError>>()
        })
        .unwrap();
    assert_eq!(
        pragmas,
        [text("wal"), SqlValue::Integer(2), SqlValue::Integer(1)],
        "WAL, synchronous=FULL, secure_delete"
    );
    for i in 0..50 {
        s.transaction(|tx| {
            tx.execute(
                "INSERT INTO t VALUES (?, ?)",
                &[text(&format!("{MARKER}{i}")), text(MARKER)],
            )
            .map(drop)
        })
        .unwrap();
    }
    assert_eq!(s.schema_version().unwrap(), 0);
    assert_eq!(format!("{s:?}"), "SqlCipherStorage");
    let mut bytes = Vec::new();
    for entry in std::fs::read_dir(dir.path()).unwrap() {
        bytes.extend(std::fs::read(entry.unwrap().path()).unwrap());
    }
    assert!(bytes.len() > 4096, "the database and its WAL were written");
    assert!(!bytes.windows(MARKER.len()).any(|w| w == MARKER.as_bytes()));
}

/// The browser's open (ADR-011 phase 4a), here through SQLite's own VFS: a
/// file made natively, in WAL mode, opens alone with a rollback journal
/// emptied at each commit (a browser VFS's export refuses a database whose
/// journal has bytes in it),
/// since a browser VFS has no shared memory for WAL.
#[test]
fn open_in_a_vfs_runs_alone_with_a_rollback_journal_and_writes_no_plaintext() {
    let dir = tempfile::tempdir().unwrap();
    let k = key("vfs");
    let path = made(&dir, &k);
    let s = SqlCipherStorage::open_in("unix", path.to_str().unwrap(), &k).unwrap();
    let pragmas = s
        .transaction(|tx| {
            [
                "journal_mode",
                "synchronous",
                "secure_delete",
                "locking_mode",
            ]
            .iter()
            .map(|p| Ok(tx.query(&format!("PRAGMA {p}"), &[])?[0][0].clone()))
            .collect::<Result<Vec<_>, StorageError>>()
        })
        .unwrap();
    assert_eq!(
        pragmas,
        [
            text("truncate"),
            SqlValue::Integer(2),
            SqlValue::Integer(1),
            text("exclusive")
        ],
        "a rollback journal, synchronous=FULL, secure_delete, one connection"
    );
    all_or_nothing(&s);
    for i in 0..50 {
        s.transaction(|tx| {
            tx.execute(
                "INSERT INTO t VALUES (?, ?)",
                &[text(&format!("{MARKER}{i}")), text(MARKER)],
            )
            .map(drop)
        })
        .unwrap();
    }
    drop(s);
    let mut bytes = Vec::new();
    for entry in std::fs::read_dir(dir.path()).unwrap() {
        bytes.extend(std::fs::read(entry.unwrap().path()).unwrap());
    }
    assert!(!bytes.windows(MARKER.len()).any(|w| w == MARKER.as_bytes()));
}

#[test]
fn open_in_a_vfs_opens_only_an_existing_file_under_its_key() {
    let dir = tempfile::tempdir().unwrap();
    let missing = dir.path().join("none.sqlite3");
    assert!(matches!(
        SqlCipherStorage::open_in("unix", missing.to_str().unwrap(), &key("k")),
        Err(StorageError::Backend(m)) if m.starts_with("no database")
    ));
    assert!(!missing.exists(), "nothing was created");
    let path = made(&dir, &key("right"));
    assert_eq!(
        SqlCipherStorage::open_in("unix", path.to_str().unwrap(), &key("wrong")).err(),
        Some(StorageError::WrongKey)
    );
    let plain = dir.path().join("plain.sqlite3");
    agentconnect_core::db::open_connection(&plain, rusqlite::OpenFlags::default())
        .unwrap()
        .execute_batch("CREATE TABLE x (y)")
        .unwrap();
    assert_eq!(
        SqlCipherStorage::open_in("unix", plain.to_str().unwrap(), &key("k")).err(),
        Some(StorageError::WrongKey)
    );
}

/// A file this user can't open isn't refused as a wrong key: the key may
/// be right, and SQLite never read the file.
#[test]
fn a_database_this_user_cant_open_is_a_backend_error() {
    use std::os::unix::fs::PermissionsExt as _;

    let dir = tempfile::tempdir().unwrap();
    let k = key("k");
    let path = made(&dir, &k);
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o000)).unwrap();
    if std::fs::File::open(&path).is_ok() {
        return; // root reads it anyway: nothing to check
    }
    let err = SqlCipherStorage::open(&path, &k).err();
    assert!(matches!(err, Some(StorageError::Backend(_))), "{err:?}");
}

#[test]
fn execute_batch_runs_several_statements_and_reports_a_failure() {
    let dir = tempfile::tempdir().unwrap();
    let k = key("batch");
    let s = SqlCipherStorage::open(&made(&dir, &k), &k).unwrap();
    s.execute_batch(
        "CREATE TABLE b (n INTEGER); INSERT INTO b VALUES (1); INSERT INTO b VALUES (2);",
    )
    .unwrap();
    let count = s
        .transaction(|tx| tx.query("SELECT COUNT(*) FROM b", &[]))
        .unwrap();
    assert_eq!(count, vec![vec![SqlValue::Integer(2)]]);
    assert!(matches!(
        s.execute_batch("NOT SQL"),
        Err(StorageError::Backend(_))
    ));
}

#[cfg(unix)]
#[test]
fn a_private_file_cannot_be_made_where_a_directory_is() {
    let dir = tempfile::tempdir().unwrap();
    assert!(private_file(dir.path()).is_err());
}

fn busy_timeout(conn: &Connection) -> i64 {
    conn.query_row("PRAGMA busy_timeout", [], |r| r.get(0))
        .unwrap()
}

/// The checkpoint never waits, and the connection's busy timeout is back
/// however it ends: left at 0, every write under contention would fail at
/// once.
#[test]
fn without_waiting_restores_the_busy_timeout_however_it_ends() {
    let conn = agentconnect_core::db::open_memory().unwrap();
    conn.busy_timeout(std::time::Duration::from_millis(5000))
        .unwrap();
    let seen = without_waiting(&conn, |c| {
        c.query_row("PRAGMA busy_timeout", [], |r| r.get::<_, i64>(0))
    })
    .unwrap();
    assert_eq!(seen, 0);
    assert_eq!(busy_timeout(&conn), 5000);
    // It fails.
    let failed = without_waiting(&conn, |c| {
        c.query_row("NOT SQL", [], |r| r.get::<_, i64>(0))
    });
    assert!(matches!(failed, Err(StorageError::Backend(_))));
    assert_eq!(busy_timeout(&conn), 5000);
    // It panics.
    let panicked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _ = without_waiting(&conn, |_| -> rusqlite::Result<()> { panic!("injected") });
    }));
    assert!(panicked.is_err());
    assert_eq!(busy_timeout(&conn), 5000);
}

/// A refusal under the core's client lock: a panic in a debug build, so a
/// regression fails its tests; in a release build,
/// [`StorageError::LockOrder`], which no retry passes.
pub(crate) fn refused_under_core_lock(refused: std::thread::Result<Result<(), StorageError>>) {
    if cfg!(debug_assertions) {
        assert!(refused.is_err(), "a debug build panics: {refused:?}");
    } else {
        let refused = refused.expect("a release build refuses");
        assert!(
            matches!(&refused, Err(StorageError::LockOrder(why)) if why == UNDER_CORE_LOCK),
            "{refused:?}"
        );
    }
}

/// The core's client lock is a leaf: a store transaction asked for while
/// this thread holds it is refused at once, never waited for (the order is
/// a store transaction, then the client lock). The refusal ends with the
/// lock, and another thread is never refused for it.
#[test]
fn a_transaction_under_the_core_client_lock_is_refused() {
    let store = MemoryStorage::new();
    let held = CoreHeld::enter();
    let mut ran = false;
    let quiet = std::panic::take_hook();
    std::panic::set_hook(Box::new(|_| {}));
    let refused = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        store.transaction(|_| {
            ran = true;
            Ok(())
        })
    }));
    std::panic::set_hook(quiet);
    refused_under_core_lock(refused);
    assert!(!ran, "its body never runs");
    let other = std::thread::spawn(|| MemoryStorage::new().transaction(|_| Ok(())).is_ok());
    assert!(other.join().unwrap(), "another thread isn't refused");
    drop(held);
    assert!(store.transaction(|_| Ok(())).is_ok(), "released: it runs");
    // The client lock taken inside a transaction is the right order.
    let inside = store.transaction(|_| {
        let _held = CoreHeld::enter();
        Ok(core_client_held())
    });
    assert_eq!(inside, Ok(true));
    assert!(!core_client_held());
}

/// A transaction marks its thread while it runs (so a store write a
/// callback would make refuses instead of waiting on the same lock), and
/// the mark goes however it ends: committed, failed or panicked. Another
/// thread never sees it.
#[test]
fn a_transaction_marks_its_thread_while_it_runs() {
    let store = MemoryStorage::new();
    assert!(!in_transaction());
    let inside = store
        .transaction(|_| {
            Ok((
                in_transaction(),
                std::thread::spawn(in_transaction).join().unwrap(),
            ))
        })
        .unwrap();
    assert_eq!(inside, (true, false), "this thread, not another");
    assert!(!in_transaction(), "committed");
    let failed: Result<(), _> = store.transaction(|_| Err(StorageError::Backend("x".into())));
    assert!(failed.is_err());
    assert!(!in_transaction(), "failed");
    let panicked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _ = store.transaction(|_| -> Result<(), StorageError> { panic!("injected") });
    }));
    assert!(panicked.is_err());
    assert!(!in_transaction(), "panicked");
}

/// A store transaction opened while another is open on the same thread
/// refuses at once rather than wait for ever on a lock its own thread
/// holds (the node answering through a transaction of its own from inside
/// one): a debug build panics, so the regression fails its tests; a release
/// build answers the caller with a permanent lock-order error, which fails
/// what asked for it alone, never retried. The outer transaction is not
/// touched, and a transaction after it opens as before.
#[test]
fn a_transaction_inside_another_on_its_thread_refuses_at_once() {
    let store = MemoryStorage::new();
    let other = MemoryStorage::new();
    let nested = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        store.transaction(|_| Ok(other.transaction(|_| Ok(()))))
    }));
    #[cfg(debug_assertions)]
    assert!(nested.is_err(), "a debug build panics");
    #[cfg(not(debug_assertions))]
    assert!(
        matches!(nested, Ok(Ok(Err(ref e @ StorageError::LockOrder(_)))) if e.is_permanent()),
        "{nested:?}"
    );
    assert!(!in_transaction());
    store.transaction(|_| Ok(())).unwrap();
}

/// A step not ported is a kind of store error ([`StorageError::NotPorted`]),
/// never its text: no runtime source builds a store error from text that
/// names a seam, or reads one back by its text, so a reworded message can't
/// turn a wait into a counted failure. Whitespace is dropped first, so a
/// construction split over lines counts too.
#[test]
fn a_seam_is_a_store_errors_kind_never_its_text() {
    fn sources(dir: &std::path::Path, out: &mut Vec<std::path::PathBuf>) {
        for entry in std::fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                sources(&path, out);
            } else if path.extension().is_some_and(|e| e == "rs") {
                out.push(path);
            }
        }
    }
    let seam = '"'.to_string() + "not_ported";
    let built: Vec<String> = ["Backend(", "Aborted(", "Lost(", "Corrupt("]
        .iter()
        .flat_map(|v| [format!("{v}{seam}"), format!("{v}format!({seam}")])
        .collect();
    let read: Vec<String> = ["starts_with(", "contains(", "ends_with("]
        .iter()
        .map(|m| format!("to_string().{m}{seam}"))
        .collect();
    let mut files = Vec::new();
    sources(
        &std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src"),
        &mut files,
    );
    assert!(files.len() > 50, "the runtime's sources");
    let mut found = Vec::new();
    for file in files {
        let text: String = std::fs::read_to_string(&file)
            .unwrap()
            .chars()
            .filter(|c| !c.is_whitespace())
            .collect();
        for needle in built.iter().chain(&read) {
            if text.contains(needle.as_str()) {
                found.push(format!("{}: {needle}", file.display()));
            }
        }
    }
    assert!(found.is_empty(), "use StorageError::NotPorted: {found:#?}");
}

/// A transaction with a time limit gives up once another thread has held
/// the store past it, as busy, and runs once the store is free.
#[test]
#[cfg(feature = "native")]
fn a_transaction_with_a_limit_gives_up_on_a_store_held_past_it() {
    let dir = tempfile::tempdir().unwrap();
    let k = key("busy");
    let s = std::sync::Arc::new(SqlCipherStorage::open(&made(&dir, &k), &k).unwrap());
    let (held, holding) = std::sync::mpsc::channel();
    let (release, released) = std::sync::mpsc::channel::<()>();
    let holder = std::thread::spawn({
        let s = std::sync::Arc::clone(&s);
        move || {
            let _conn = s.sql.lock();
            held.send(()).unwrap();
            released.recv().unwrap();
        }
    });
    holding.recv().unwrap();
    let short = std::time::Duration::from_millis(20);
    let busy = s.transaction_within(short, |_| Ok(())).unwrap_err();
    assert!(
        matches!(&busy, StorageError::Backend(m) if m.contains("busy")),
        "{busy}"
    );
    release.send(()).unwrap();
    holder.join().unwrap();
    let wrote = s.transaction_within(short, |tx| {
        tx.execute("CREATE TABLE busy_t (k TEXT)", &[]).map(drop)
    });
    wrote.unwrap();
}

/// How a transaction of [`undone_and_read`] undoes its writes.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Undo {
    Error,
    Panic,
    /// A step inside it, rolled back while the transaction commits.
    Step,
}

/// Regression: in the browser's journal mode, a transaction that rolled back,
/// all of it or one step, could leave the schema unreadable ("database disk
/// image is malformed"). About one rollback in 5,000 did, by bytes from
/// OpenSSL's generator that no test seeds: with the fix every run passes, and
/// without it few do.
fn undone_and_read(how: Undo) {
    let dir = tempfile::tempdir().unwrap();
    let k = key("rolled-back");
    let path = made(&dir, &k);
    let s = SqlCipherStorage::open_in("unix", path.to_str().unwrap(), &k).unwrap();
    s.execute_batch("PRAGMA synchronous = OFF").unwrap();
    let undo = || {
        s.transaction(|tx| -> Result<(), StorageError> {
            if how == Undo::Step {
                tx.execute("SAVEPOINT step", &[])?;
            }
            // New pages, so page 1 is written and rolled back.
            tx.execute("INSERT INTO t VALUES ('k', zeroblob(5000))", &[])?;
            match how {
                Undo::Error => Err(StorageError::Aborted("undone".into())),
                Undo::Panic => std::panic::resume_unwind(Box::new(())),
                Undo::Step => {
                    tx.execute("ROLLBACK TO step", &[])?;
                    tx.execute("RELEASE step", &[]).map(drop)
                }
            }
        })
    };
    for round in 0..20_000 {
        let undone = std::panic::catch_unwind(std::panic::AssertUnwindSafe(undo));
        assert_eq!(undone.is_err(), how == Undo::Panic);
        let listed = s.transaction(|tx| tx.query("SELECT name FROM sqlite_master", &[]));
        let listed = listed.map(|rows| rows.len()).map_err(|e| e.to_string());
        assert_eq!(listed, Ok(2), "round {round}, {how:?}");
    }
}

#[test]
fn an_error_leaves_the_schema_readable() {
    undone_and_read(Undo::Error);
}

#[test]
fn a_panic_leaves_the_schema_readable() {
    undone_and_read(Undo::Panic);
}

#[test]
fn a_step_rolled_back_leaves_the_schema_readable() {
    undone_and_read(Undo::Step);
}

/// The browser's store asks what became of a commit that failed: a saved one
/// is done, one that isn't fails, and the store goes on either way.
#[test]
fn a_vfs_store_tells_a_saved_commit_from_a_failed_one() {
    let dir = tempfile::tempdir().unwrap();
    let k = key("asks");
    let path = made(&dir, &k);
    let open = || SqlCipherStorage::open_in("unix", path.to_str().unwrap(), &k).unwrap();
    let s = open();
    let put_with = |fault, name: &str| {
        s.faults().fail(fault, rusqlite::ffi::SQLITE_IOERR);
        let done = put(&s, name);
        s.faults().heal();
        done
    };
    assert_eq!(put_with(COMMIT_SAVED, "a"), Ok(()));
    let failed = put_with(COMMIT, "b");
    assert!(
        matches!(failed, Err(StorageError::Backend(_))),
        "{failed:?}"
    );
    assert_eq!(s.faults().outages(), 1, "only the one that wasn't saved");
    assert_eq!(put_with(COMMIT_SAVED, "c"), Ok(()));
    let keys = |s: &SqlCipherStorage| {
        s.transaction(|tx| tx.query("SELECT k FROM t ORDER BY k", &[]))
            .unwrap()
    };
    assert_eq!(keys(&s), [[text("a")], [text("c")]]);
    drop(s);
    assert_eq!(keys(&open()), [[text("a")], [text("c")]]);
}

/// If the database can't say, what asked for the transaction hears that and
/// nothing else, and the store takes no other until it is opened again.
#[test]
fn a_vfs_store_that_cant_say_takes_no_further_transaction() {
    let dir = tempfile::tempdir().unwrap();
    let k = key("cant-say");
    let path = made(&dir, &k);
    let open = || SqlCipherStorage::open_in("unix", path.to_str().unwrap(), &k).unwrap();
    let s = open();
    s.faults()
        .fail(COMMIT_UNREADABLE, rusqlite::ffi::SQLITE_IOERR);
    assert_eq!(put(&s, "a"), Err(StorageError::OutcomeUnknown));
    s.faults().heal();
    assert!(s.faults().ended());
    assert_eq!(put(&s, "b"), Err(StorageError::Stopped));
    assert_eq!(
        s.transaction(|_| -> Result<(), _> { panic!("run") }),
        Err(StorageError::Stopped)
    );
    drop(s);
    let s = open();
    let rows = s
        .transaction(|tx| tx.query("SELECT k FROM t", &[]))
        .unwrap();
    assert_eq!(rows, [[text("a")]]);
    put(&s, "b").unwrap();
}

/// So it does if the look at what was read fails as well, as it must when the
/// files give nothing any more: "it failed" would be taken for "undone".
#[test]
fn a_store_that_cant_say_isnt_taken_for_one_that_undid() {
    let dir = tempfile::tempdir().unwrap();
    let k = key("cant-say-or-read");
    let path = made(&dir, &k);
    let open = || SqlCipherStorage::open_in("unix", path.to_str().unwrap(), &k).unwrap();
    let s = open();
    let faults = s.faults().clone();
    s.faults()
        .on_end(move || faults.fail(READ_CHECK, rusqlite::ffi::SQLITE_IOERR));
    s.faults()
        .fail(COMMIT_UNREADABLE, rusqlite::ffi::SQLITE_IOERR);
    assert_eq!(put(&s, "a"), Err(StorageError::OutcomeUnknown));
    drop(s);
    let rows = open()
        .transaction(|tx| tx.query("SELECT k FROM t", &[]))
        .unwrap();
    assert_eq!(rows, [[text("a")]], "it was saved");
}

/// Only a transaction that wrote, in the browser's store, is marked: one
/// that only reads leaves the file as it is, and a native store has no mark.
#[test]
fn only_a_vfs_store_marks_what_it_wrote() {
    let dir = tempfile::tempdir().unwrap();
    let k = key("marks");
    let path = made(&dir, &k);
    let mark = |s: &SqlCipherStorage| {
        s.transaction(|tx| tx.query("PRAGMA application_id", &[]))
            .unwrap()[0][0]
            .clone()
    };
    let s = SqlCipherStorage::open(&path, &k).unwrap();
    assert!(!s.faults().lone());
    put(&s, "native").unwrap();
    assert_eq!(mark(&s), SqlValue::Integer(0));
    drop(s);
    let s = SqlCipherStorage::open_in("unix", path.to_str().unwrap(), &k).unwrap();
    let before = std::fs::read(&path).unwrap();
    s.transaction(|tx| tx.query("SELECT k FROM t", &[]))
        .unwrap();
    assert!(before == std::fs::read(&path).unwrap(), "nothing written");
    put(&s, "a").unwrap();
    assert_eq!(mark(&s), SqlValue::Integer(1));
}

/// A closed database at `path` with a row in `good` and one in `bad`, all of
/// it in the main file, and the offset of `bad`'s only page.
fn two_tables(dir: &tempfile::TempDir, k: &DbKey) -> (PathBuf, usize) {
    let path = dir.path().join("two.sqlite3");
    let s = SqlCipherStorage::create(&path, k).unwrap();
    let number = |tx: &mut dyn Tx, sql: &str| match tx.query(sql, &[])?[0][0] {
        SqlValue::Integer(n) => Ok(usize::try_from(n).unwrap()),
        // The cipher's own answer to `PRAGMA page_size`.
        SqlValue::Text(ref n) => Ok(n.parse().unwrap()),
        ref other => panic!("{other:?}"),
    };
    let at = s
        .transaction(|tx| {
            for table in ["good", "bad"] {
                tx.execute(&format!("CREATE TABLE {table} (v TEXT)"), &[])?;
                tx.execute(&format!("INSERT INTO {table} VALUES ('{table}')"), &[])?;
            }
            let page = number(tx, "SELECT rootpage FROM sqlite_master WHERE name = 'bad'")?;
            Ok((page - 1) * number(tx, "PRAGMA page_size")?)
        })
        .unwrap();
    assert!(s.checkpoint().unwrap());
    (path, at)
}

fn overwrite(path: &std::path::Path, at: usize, bytes: &[u8]) {
    use std::os::unix::fs::FileExt as _;

    let file = std::fs::OpenOptions::new().write(true).open(path).unwrap();
    file.write_all_at(bytes, at as u64).unwrap();
}

fn read(s: &impl Storage, table: &str) -> Result<Vec<Vec<SqlValue>>, StorageError> {
    s.transaction(|tx| tx.query(&format!("SELECT v FROM {table} ORDER BY rowid"), &[]))
}

/// How a store opens an existing file.
type Open = fn(&std::path::Path, &DbKey) -> Result<SqlCipherStorage, StorageError>;

/// The native way, and the browser's: by name in a VFS, with a rollback
/// journal.
const OPENS: [Open; 2] = [SqlCipherStorage::open, |path, k| {
    SqlCipherStorage::open_in("unix", path.to_str().unwrap(), k)
}];

/// A browser's store isn't opened again in place: once its connection has
/// broken it takes no further transaction, and the host opens the node anew.
/// So does this, for a look at what is there.
fn after_a_failure(s: SqlCipherStorage, path: &std::path::Path, k: &DbKey) -> SqlCipherStorage {
    if !s.faults().ended() {
        return s;
    }
    assert!(s.faults().lone(), "only a browser's store ends");
    assert!(matches!(read(&s, "good"), Err(StorageError::Stopped)));
    drop(s);
    OPENS[1](path, k).unwrap()
}

/// What a browser's store met ends it, and tells its host once; a full disk
/// or a failing one doesn't.
#[test]
fn a_browsers_store_ends_with_its_connection() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    let dir = tempfile::tempdir().unwrap();
    let k = key("ends");
    let (path, at) = two_tables(&dir, &k);
    overwrite(&path, at + 100, &[0x5a; 64]);
    let s = OPENS[1](&path, &k).unwrap();
    let told = Arc::new(AtomicUsize::new(0));
    let count = Arc::clone(&told);
    s.faults().on_end(move || {
        count.fetch_add(1, Ordering::SeqCst);
    });
    for code in [rusqlite::ffi::SQLITE_FULL, rusqlite::ffi::SQLITE_IOERR] {
        s.faults().fail_some("execute", code, 0, 1);
        s.transaction(|tx| tx.execute("INSERT INTO good VALUES ('no')", &[]))
            .unwrap_err();
        assert!(!s.faults().ended(), "{code}");
    }
    assert_eq!(read(&s, "good").unwrap().len(), 1);
    read(&s, "bad").unwrap_err();
    assert!(s.faults().ended());
    for table in ["bad", "good"] {
        assert!(matches!(read(&s, table), Err(StorageError::Stopped)));
    }
    assert_eq!(told.load(Ordering::SeqCst), 1);
}

/// SQLCipher answers nothing any more on a connection that has read a page it
/// couldn't decrypt. Only what is on that page may be lost by it.
#[test]
fn a_damaged_page_costs_only_what_is_on_it() {
    let dir = tempfile::tempdir().unwrap();
    let k = key("damaged");
    let (path, at) = two_tables(&dir, &k);
    overwrite(&path, at + 100, &[0x5a; 64]);
    let s = SqlCipherStorage::open(&path, &k).unwrap();
    for n in 1..=3 {
        read(&s, "bad").unwrap_err();
        s.transaction(|tx| tx.execute("INSERT INTO good VALUES ('more')", &[]))
            .unwrap();
        assert_eq!(read(&s, "good").unwrap().len(), 1 + n);
    }
}

/// A file that couldn't be read for a while is used again once it can.
#[test]
fn a_store_works_again_once_its_file_does() {
    let dir = tempfile::tempdir().unwrap();
    let k = key("again");
    let (path, _) = two_tables(&dir, &k);
    let s = SqlCipherStorage::open(&path, &k).unwrap();
    let whole = std::fs::read(&path).unwrap();
    overwrite(&path, 0, &vec![0x5a; whole.len()]);
    read(&s, "bad").unwrap_err();
    read(&s, "good").unwrap_err();
    overwrite(&path, 0, &whole);
    assert_eq!(read(&s, "good"), Ok(vec![vec![text("good")]]));
    assert_eq!(read(&s, "bad"), Ok(vec![vec![text("bad")]]));
}

/// A store never takes up another file than the one it opened: not a new
/// empty one, and not a copy put in its place.
#[test]
fn a_broken_store_doesnt_take_up_another_file() {
    let dir = tempfile::tempdir().unwrap();
    let k = key("another");
    let (path, _) = two_tables(&dir, &k);
    let copy = dir.path().join("copy.sqlite3");
    std::fs::copy(&path, &copy).unwrap();
    let s = SqlCipherStorage::open(&path, &k).unwrap();
    let whole = std::fs::read(&path).unwrap();
    overwrite(&path, 0, &vec![0x5a; whole.len()]);
    read(&s, "bad").unwrap_err();

    std::fs::remove_file(&path).unwrap();
    read(&s, "good").unwrap_err();
    assert!(!path.exists(), "no new file");

    std::fs::rename(&copy, &path).unwrap();
    read(&s, "good").unwrap_err();
    drop(s);
    let s = SqlCipherStorage::open(&path, &k).unwrap();
    assert_eq!(read(&s, "good"), Ok(vec![vec![text("good")]]));
}

/// A newer runtime changed the file before a broken store opened it again: the
/// store doesn't use a schema that it doesn't know.
#[test]
fn a_broken_store_doesnt_take_up_a_newer_schema() {
    use crate::store::schema::SCHEMA_VERSION;

    let dir = tempfile::tempdir().unwrap();
    let k = key("newer");
    let (path, _) = two_tables(&dir, &k);
    let s = SqlCipherStorage::open(&path, &k).unwrap();
    let whole = std::fs::read(&path).unwrap();
    overwrite(&path, 0, &vec![0x5a; whole.len()]);
    read(&s, "good").unwrap_err();
    overwrite(&path, 0, &whole);

    let newer = SqlCipherStorage::open(&path, &k).unwrap();
    let set = |version: i64| {
        let sql = format!("PRAGMA user_version = {version}");
        newer.sql.lock().execute_batch(&sql).unwrap();
    };
    set(SCHEMA_VERSION + 1);
    let before = s.faults().outages();
    for _ in 0..2 {
        let refused = read(&s, "good").unwrap_err();
        assert!(
            refused.to_string().contains("of another version"),
            "{refused}"
        );
    }
    assert_eq!(s.faults().outages(), before + 2, "a person hears of it");
    set(SCHEMA_VERSION);
    assert_eq!(read(&s, "good"), Ok(vec![vec![text("good")]]));
}

/// The file can fail again after a new connection's first read of it: that
/// connection isn't used. Without its key, every read fails.
#[test]
fn a_connection_that_cant_be_set_up_isnt_used() {
    let dir = tempfile::tempdir().unwrap();
    let (path, _) = two_tables(&dir, &key("set up"));
    let conn =
        agentconnect_core::db::open_connection(&path, rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE)
            .unwrap();
    let failed = set_up_again(&conn).unwrap_err().to_string();
    assert!(!failed.contains("of another version"), "{failed}");
}

/// A damaged page that continues a long value is read as zeros, and `SQLite`
/// reports nothing. The store does: what it gives is what was written, or an
/// error that counts as an outage. Other rows are read on the next try.
#[test]
fn a_value_read_wrong_is_an_error() {
    const PAGE: usize = 4096;
    let dir = tempfile::tempdir().unwrap();
    let k = key("long value");
    let path = dir.path().join("long.sqlite3");
    let s = SqlCipherStorage::create(&path, &k).unwrap();
    s.transaction(|tx| {
        tx.execute("CREATE TABLE good (v)", &[])?;
        tx.execute("INSERT INTO good VALUES ('here')", &[])?;
        tx.execute("CREATE TABLE long (v)", &[])?;
        // No zero byte in it.
        let long = "INSERT INTO long VALUES (CAST(hex(zeroblob(9000)) AS BLOB))";
        tx.execute(long, &[])
    })
    .unwrap();
    let whole = read(&s, "long").unwrap();
    drop(s);
    let bytes = std::fs::read(&path).unwrap();
    let mut failed = [0; 2];
    let damages = [vec![0x5a; 64], vec![0; PAGE]];
    let cases = (1..bytes.len() / PAGE).flat_map(|p| damages.iter().map(move |d| (p, d)));
    for (way, (page, damage)) in cases.flat_map(|c| [(0, c), (1, c)]) {
        std::fs::write(&path, &bytes).unwrap();
        overwrite(&path, page * PAGE + (PAGE - damage.len()) / 2, damage);
        let Ok(s) = OPENS[way](&path, &k) else {
            continue;
        };
        if read(&s, "good").is_err() {
            continue;
        }
        let before = s.faults().outages();
        if let Ok(rows) = read(&s, "long") {
            assert!(rows == whole, "page {page} was read wrong");
        } else {
            failed[way] += 1;
            assert!(s.faults().outages() > before, "page {page}");
        }
        let s = after_a_failure(s, &path, &k);
        assert_eq!(read(&s, "good").unwrap().len(), 1, "page {page}");
    }
    assert!(failed.iter().all(|n| *n > 3), "several pages: {failed:?}");
}

/// The same if the node's other database ends both while this one is read.
#[test]
fn a_value_read_wrong_as_the_store_ends_is_an_error() {
    const PAGE: usize = 4096;
    let dir = tempfile::tempdir().unwrap();
    let k = key("ends meanwhile");
    let path = dir.path().join("long.sqlite3");
    let s = SqlCipherStorage::create(&path, &k).unwrap();
    s.transaction(|tx| {
        tx.execute("CREATE TABLE long (v)", &[])?;
        let long = "INSERT INTO long VALUES (CAST(hex(zeroblob(9000)) AS BLOB))";
        tx.execute(long, &[])
    })
    .unwrap();
    let whole = read(&s, "long").unwrap();
    drop(s);
    let bytes = std::fs::read(&path).unwrap();
    let mut wrong = 0;
    for page in 1..bytes.len() / PAGE {
        std::fs::write(&path, &bytes).unwrap();
        overwrite(&path, page * PAGE + 100, &[0x5a; 64]);
        let Ok(s) = OPENS[1](&path, &k) else {
            continue;
        };
        let mut seen = false;
        let got = s.transaction(|tx| {
            let rows = tx.query("SELECT v FROM long", &[])?;
            seen = rows != whole;
            s.faults().end();
            Ok(())
        });
        if seen {
            wrong += 1;
            assert!(matches!(got, Err(StorageError::Backend(_))), "page {page}");
        }
    }
    assert!(wrong > 0, "a page is read wrong without an error");
}

/// A transaction that wrote, and then read wrong content: neither its commit
/// nor its rollback lets the value out as if it were right, and nothing it
/// wrote is kept.
#[test]
fn a_value_read_wrong_after_a_write_is_an_error() {
    const PAGE: usize = 4096;
    let dir = tempfile::tempdir().unwrap();
    let k = key("written first");
    let path = dir.path().join("long.sqlite3");
    let s = SqlCipherStorage::create(&path, &k).unwrap();
    s.transaction(|tx| {
        tx.execute("CREATE TABLE good (v)", &[])?;
        tx.execute("INSERT INTO good VALUES ('here')", &[])?;
        tx.execute("CREATE TABLE long (v)", &[])?;
        let long = "INSERT INTO long VALUES (CAST(hex(zeroblob(9000)) AS BLOB))";
        tx.execute(long, &[])
    })
    .unwrap();
    let whole = read(&s, "long").unwrap();
    drop(s);
    let bytes = std::fs::read(&path).unwrap();
    let mut wrong = [0; 2];
    let cases = (1..bytes.len() / PAGE).flat_map(|p| [(p, false), (p, true)]);
    for (way, (page, fails)) in cases.flat_map(|c| [(0, c), (1, c)]) {
        std::fs::write(&path, &bytes).unwrap();
        overwrite(&path, page * PAGE + 100, &[0x5a; 64]);
        let Ok(s) = OPENS[way](&path, &k) else {
            continue;
        };
        let before = s.faults().outages();
        let mut seen = false;
        let done = s.transaction(|tx| {
            tx.execute("INSERT INTO good VALUES ('new')", &[])?;
            seen = tx.query("SELECT v FROM long", &[])? != whole;
            if fails {
                return Err(StorageError::Corrupt("long.v".into()));
            }
            Ok(())
        });
        if seen {
            wrong[way] += 1;
            assert!(matches!(done, Err(StorageError::Backend(_))), "{done:?}");
            assert!(s.faults().outages() > before, "page {page}");
            let s = after_a_failure(s, &path, &k);
            assert_eq!(read(&s, "good").unwrap().len(), 1, "page {page}");
        }
    }
    assert_eq!(wrong, [2, 2], "one page is read wrong without an error");
}

/// The columns behind a long value can lie on its last page, too: a number
/// there is read as 0 and a text as zero bytes, though nobody asked for the
/// long one. Each row of these tables is read as it was written, or not.
#[test]
fn what_is_stored_behind_a_long_value_isnt_read_wrong() {
    const PAGE: usize = 4096;
    let tables = [
        ("held", vec!["payload"]),
        ("inbox", vec!["delivery"]),
        ("knock_requests", vec!["knock"]),
        ("listings", vec!["content", "published", "pending"]),
        ("groups", vec!["policy"]),
    ];
    for (table, long) in tables {
        let dir = tempfile::tempdir().unwrap();
        let k = key(table);
        let path = dir.path().join("daemon.sqlite3");
        let s = SqlCipherStorage::create(&path, &k).unwrap();
        crate::store::schema::prepare(&s).unwrap();
        let info = format!("SELECT name, type FROM pragma_table_info('{table}')");
        let columns = s.transaction(|tx| tx.query(&info, &[])).unwrap();
        let (mut names, mut short, mut values) = (Vec::new(), Vec::new(), Vec::new());
        for (n, column) in columns.iter().enumerate() {
            let [SqlValue::Text(name), SqlValue::Text(kind)] = &column[..] else {
                panic!("{column:?}");
            };
            names.push(name.clone());
            values.push(if long.contains(&name.as_str()) {
                SqlValue::Text("x".repeat(9000))
            } else {
                short.push(name.clone());
                match kind.as_str() {
                    "INTEGER" => SqlValue::Integer(70_000 + i64::try_from(n).unwrap()),
                    _ => SqlValue::Text(format!("value {n}")),
                }
            });
        }
        let marks = vec!["?"; names.len()].join(", ");
        let insert = format!("INSERT INTO {table} VALUES ({marks})");
        s.transaction(|tx| tx.execute(&insert, &values)).unwrap();
        let asked = [
            format!("SELECT {} FROM {table}", short.join(", ")),
            format!("SELECT {} FROM {table}", names.join(", ")),
        ];
        let ask = |s: &SqlCipherStorage, sql: &str| s.transaction(|tx| tx.query(sql, &[]));
        let right = asked.each_ref().map(|sql| ask(&s, sql).unwrap());
        drop(s);
        let bytes = std::fs::read(&path).unwrap();
        // How often the database itself answers with something else.
        let mut wrong = [[0; 2]; 2];
        for page in 1..bytes.len() / PAGE {
            for (way, (n, sql)) in asked.iter().enumerate().flat_map(|a| [(0, a), (1, a)]) {
                std::fs::write(&path, &bytes).unwrap();
                overwrite(&path, page * PAGE + 100, &[0x5a; 64]);
                let Ok(s) = OPENS[way](&path, &k) else {
                    continue;
                };
                let answer = s.transaction(|tx| {
                    let rows = tx.query(sql, &[])?;
                    wrong[way][n] += usize::from(rows != right[n]);
                    Ok(rows)
                });
                if let Ok(rows) = answer {
                    assert!(rows == right[n], "{table}, page {page}");
                } else {
                    assert!(s.faults().outages() > 0, "{table}, page {page}");
                }
            }
        }
        assert!(wrong.iter().flatten().all(|n| *n > 0), "{table}: {wrong:?}");
    }
}

/// A row is set to what it already is: `SQLite` counts a change, but writes no
/// page, so the commit says nothing of a page that was read wrong.
#[test]
fn a_value_read_wrong_beside_an_unchanged_write_is_an_error() {
    const PAGE: usize = 4096;
    let set = "INSERT INTO kv (key, value) VALUES ('k', 'same') \
               ON CONFLICT(key) DO UPDATE SET value = excluded.value";
    let read = "SELECT policy, tier, hidden FROM groups";
    let dir = tempfile::tempdir().unwrap();
    let k = key("unchanged");
    let path = dir.path().join("daemon.sqlite3");
    let s = SqlCipherStorage::create(&path, &k).unwrap();
    crate::store::schema::prepare(&s).unwrap();
    s.transaction(|tx| {
        tx.execute(set, &[])?;
        let group = "INSERT INTO groups (group_id, name, purpose, policy, adapter, created_at, \
                     last_own_commit_at, hidden, tier) VALUES ('g', 'n', 'p', ?, 'a', 1, 1, 1, 1)";
        tx.execute(group, &[text(&"x".repeat(9000))])
    })
    .unwrap();
    let whole = s.transaction(|tx| tx.query(read, &[])).unwrap();
    drop(s);
    let bytes = std::fs::read(&path).unwrap();
    let (mut wrong, mut let_out) = ([0; 2], Vec::new());
    for page in 1..bytes.len() / PAGE {
        for (way, write_first) in [(0, true), (0, false), (1, true), (1, false)] {
            std::fs::write(&path, &bytes).unwrap();
            overwrite(&path, page * PAGE + 100, &[0x5a; 64]);
            let Ok(s) = OPENS[way](&path, &k) else {
                continue;
            };
            let mut seen = false;
            let done = s.transaction(|tx| {
                tx.query("SELECT value FROM kv WHERE key = 'k'", &[])?;
                if write_first {
                    tx.execute(set, &[])?;
                }
                seen = tx.query(read, &[])? != whole;
                if !write_first {
                    tx.execute(set, &[])?;
                }
                Ok(())
            });
            wrong[way] += usize::from(seen);
            if seen && done.is_ok() {
                let_out.push((way, page, write_first));
            }
        }
    }
    assert!(wrong.iter().all(|n| *n > 0));
    assert!(
        let_out.is_empty(),
        "{wrong:?} read wrong, let out: {let_out:?}"
    );
}

/// What the look before a commit fails on isn't saved: the caller, who is told
/// so, may do it again.
#[test]
fn what_is_refused_beside_a_wrong_read_isnt_saved() {
    const PAGE: usize = 4096;
    let dir = tempfile::tempdir().unwrap();
    let k = key("refused");
    let path = dir.path().join("daemon.sqlite3");
    let s = SqlCipherStorage::create(&path, &k).unwrap();
    let long = "x".repeat(9000);
    s.transaction(|tx| {
        tx.execute("CREATE TABLE long (v TEXT)", &[])?;
        tx.execute("CREATE TABLE done (n INTEGER)", &[])?;
        tx.execute("INSERT INTO long VALUES (?)", &[text(&long)])
    })
    .unwrap();
    drop(s);
    let bytes = std::fs::read(&path).unwrap();
    let mut refused = [0; 2];
    for (way, page) in (1..bytes.len() / PAGE).flat_map(|p| [(0, p), (1, p)]) {
        std::fs::write(&path, &bytes).unwrap();
        overwrite(&path, page * PAGE + 100, &[0x5a; 64]);
        let Ok(s) = OPENS[way](&path, &k) else {
            continue;
        };
        let done = s.transaction(|tx| {
            tx.execute("INSERT INTO done VALUES (1)", &[])?;
            tx.query("SELECT v FROM long", &[])
        });
        drop(s);
        overwrite(&path, page * PAGE, &bytes[page * PAGE..(page + 1) * PAGE]);
        let s = OPENS[way](&path, &k).unwrap();
        let rows = s
            .transaction(|tx| tx.query("SELECT n FROM done", &[]))
            .unwrap();
        assert_eq!(rows.len(), usize::from(done.is_ok()), "page {page}");
        refused[way] += usize::from(done.is_err());
    }
    assert!(refused.iter().all(|n| *n > 0), "{refused:?}");
}
