//! The running time that is counted for a stored time in the future
//! (`store::running`), over a clock that was ahead and one that is behind, by
//! an hour and by years, and over a restart.

use std::path::Path;

use agentconnect_runtime::data_dir::{DB_KEY, DataDir};
use agentconnect_runtime::platform::{
    KeyStore as _, MemoryKeyStore, SqlCipherStorage, SqlValue, StorageError, Tx,
};
use agentconnect_runtime::store::{Store, kv, running};
use sha2::{Digest as _, Sha256};

const DAY: i64 = 86_400;
const NOW: i64 = 1_800_000_000;
const OFF_BY: [i64; 2] = [3600, NOW - DAY];

fn data() -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    for name in ["mls.sqlite3", "daemon.sqlite3"] {
        let from = Path::new(env!("CARGO_MANIFEST_DIR")).join("../testdata/data-dir");
        std::fs::copy(from.join(name), dir.path().join(name)).unwrap();
    }
    dir
}

/// As at each start: what isn't in the file is gone.
fn open(dir: &tempfile::TempDir) -> Store<SqlCipherStorage> {
    let keys = MemoryKeyStore::new();
    let key = Sha256::digest(b"agentconnect/test/data-dir-db-key");
    keys.put(DB_KEY, &key).unwrap();
    Store::new(DataDir::open(dir.path(), &keys).unwrap().daemon)
}

fn run<V>(
    store: &Store<SqlCipherStorage>,
    f: impl FnOnce(&mut dyn Tx) -> Result<V, StorageError>,
) -> V {
    store.transaction(f).unwrap()
}

/// The one open connection, approved at `at`.
fn approved(store: &Store<SqlCipherStorage>, at: i64) {
    run(store, |tx| {
        tx.execute("DELETE FROM auto_connections", &[])?;
        tx.execute(
            "INSERT INTO auto_connections (group_id, identity, rule, anchor, via, request_id, \
             rule_hash, approved_at) VALUES ('g', 'i', 'r', 'pinned', 'join', 'q', 'h', ?)",
            &[SqlValue::Integer(at)],
        )
        .map(drop)
    });
}

fn pass(store: &Store<SqlCipherStorage>, now: i64, ran: i64) {
    run(store, |tx| running::pass(tx, now, ran));
}

fn age(store: &Store<SqlCipherStorage>, at: i64, now: i64) -> i64 {
    run(store, |tx| {
        running::age(&*tx, &running::connection("g", "i"), at, now)
    })
}

fn kept(store: &Store<SqlCipherStorage>) -> Option<String> {
    run(store, |tx| kv::get(&*tx, "future-times"))
}

/// A time in the past is as old as the clock says, and nothing is kept.
#[test]
fn a_time_in_the_past_is_not_counted() {
    let dir = data();
    let store = open(&dir);
    for at in [NOW, NOW - 1] {
        approved(&store, at);
        pass(&store, NOW, 0);
        pass(&store, NOW, 500);
        assert_eq!(age(&store, at, NOW), NOW - at);
        assert_eq!(kept(&store), None);
    }
}

/// The clock was ahead: the age is what has run since the first pass after
/// the one that noticed it, over a restart too, and a pass without a second
/// changes nothing.
#[test]
fn a_time_from_the_future_ages_by_what_has_run() {
    for ahead in OFF_BY {
        let dir = data();
        let store = open(&dir);
        let at = NOW + ahead;
        approved(&store, at);
        assert_eq!(age(&store, at, NOW), 0, "not noticed yet");
        pass(&store, NOW, 900);
        assert_eq!(age(&store, at, NOW), 0, "that was before");
        pass(&store, NOW, 100);
        assert_eq!(age(&store, at, NOW), 0, "it may have begun before");
        pass(&store, NOW, 30);
        assert_eq!(age(&store, at, NOW), 30);
        drop(store);
        let store = open(&dir);
        assert_eq!(age(&store, at, NOW), 30);
        pass(&store, NOW, 0);
        pass(&store, NOW, 12);
        assert_eq!(age(&store, at, NOW), 42);
        // Once the time has come the larger of the two counts.
        pass(&store, at + 10, 0);
        assert_eq!(age(&store, at, at + 10), 42);
        assert_eq!(age(&store, at, at + 43), 43);
    }
}

/// The clock is behind and then put right, before or after a restart: the
/// age is the true one, never more.
#[test]
fn a_clock_that_is_behind_adds_nothing() {
    for behind in OFF_BY {
        for restart in [false, true] {
            let dir = data();
            let mut store = open(&dir);
            let at = NOW - 50;
            approved(&store, at);
            let wrong = NOW - behind;
            pass(&store, wrong, 0);
            pass(&store, wrong, 20);
            pass(&store, wrong + 600, 600);
            assert_eq!(age(&store, at, wrong + 600), 600);
            if restart {
                drop(store);
                store = open(&dir);
            }
            pass(&store, NOW + 620, 0);
            assert_eq!(age(&store, at, NOW + 620), 670);
        }
    }
}

/// A note belongs to one stored time: another one starts anew, and it goes
/// with its connection, as the count does with the last.
#[test]
fn a_note_goes_with_its_time() {
    let dir = data();
    let store = open(&dir);
    approved(&store, NOW + DAY);
    for ran in [0, 0, 60] {
        pass(&store, NOW, ran);
    }
    assert_eq!(age(&store, NOW + DAY, NOW), 60);
    assert_eq!(age(&store, NOW + DAY + 1, NOW), 0);
    approved(&store, NOW + DAY + 1);
    pass(&store, NOW, 60);
    pass(&store, NOW, 5);
    assert_eq!(age(&store, NOW + DAY + 1, NOW), 0);
    pass(&store, NOW, 5);
    assert_eq!(age(&store, NOW + DAY + 1, NOW), 5);
    run(&store, |tx| {
        running::restart(tx, &running::connection("g", "other"))
    });
    assert_eq!(age(&store, NOW + DAY + 1, NOW), 5);
    run(&store, |tx| {
        running::restart(tx, &running::connection("g", "i"))
    });
    assert_eq!(age(&store, NOW + DAY + 1, NOW), 0);
    assert_eq!(kept(&store), None);
    pass(&store, NOW, 0);
    assert!(kept(&store).is_some());
    run(&store, |tx| {
        tx.execute(
            "UPDATE auto_connections SET ended_at = ?",
            &[SqlValue::Integer(NOW)],
        )
    });
    pass(&store, NOW, 5);
    assert_eq!(kept(&store), None);
}

/// Notes that can't be read are an error, never an age.
#[test]
fn unreadable_notes_are_refused() {
    let dir = data();
    let store = open(&dir);
    run(&store, |tx| kv::set(tx, "future-times", "{"));
    let name = running::connection("g", "i");
    let e = store.transaction(|tx| running::age(&*tx, &name, NOW, NOW));
    assert!(matches!(e, Err(StorageError::Corrupt(_))));
    let e = store.transaction(|tx| running::pass(tx, NOW, 0));
    assert!(matches!(e, Err(StorageError::Corrupt(_))));
}
