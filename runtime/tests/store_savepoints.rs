//! A store helper that runs in the caller's transaction and writes more
//! than once is all or nothing on its own: a write that fails rolls back the
//! helper's earlier writes, even when the caller goes on and commits (to keep
//! a refusal's audit row, say). Each helper here is made to fail at each of
//! its writes in turn, the caller commits, and nothing the helper wrote is
//! kept.

use std::path::{Path, PathBuf};

use agentconnect_runtime::data_dir::{DB_KEY, DataDir};
use agentconnect_runtime::platform::{
    Executed, KeyStore, MemoryKeyStore, Rows, SqlValue, Storage as _, StorageError, Tx,
};
use agentconnect_runtime::pyjson::Json;
use agentconnect_runtime::store::policy::{self, TranscriptKeep, TranscriptRow};
use agentconnect_runtime::store::tasks;
use sha2::{Digest, Sha256};

fn testdata(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../testdata")
        .join(name)
}

/// The caller's transaction, failing its `fail_on`th write (savepoint
/// statements aside); `writes` counts what the helper wrote.
struct Failing<'a> {
    inner: &'a mut dyn Tx,
    fail_on: usize,
    writes: usize,
}

fn bookkeeping(sql: &str) -> bool {
    let s = sql.trim_start();
    s.starts_with("SAVEPOINT") || s.starts_with("RELEASE") || s.starts_with("ROLLBACK")
}

impl Tx for Failing<'_> {
    fn query(&self, sql: &str, params: &[SqlValue]) -> Result<Rows, StorageError> {
        self.inner.query(sql, params)
    }

    fn execute(&mut self, sql: &str, params: &[SqlValue]) -> Result<Executed, StorageError> {
        if !bookkeeping(sql) {
            self.writes += 1;
            if self.writes == self.fail_on {
                return Err(StorageError::Backend("injected".into()));
            }
        }
        self.inner.execute(sql, params)
    }
}

fn tables(tx: &dyn Tx) -> Vec<Rows> {
    [
        "SELECT * FROM transcript ORDER BY seq",
        "SELECT * FROM transcript_bytes ORDER BY group_id",
        "SELECT * FROM asked_requests ORDER BY group_id, msg_id",
        "SELECT * FROM answered_tasks ORDER BY group_id, task_id",
    ]
    .iter()
    .map(|q| tx.query(q, &[]).unwrap())
    .collect()
}

/// For each write `helper` makes, a run where that write fails: the helper
/// answers the failure, the caller commits, and the tables are as before.
fn all_or_nothing(
    name: &str,
    setup: impl Fn(&mut dyn Tx) -> Result<(), StorageError>,
    helper: impl Fn(&mut dyn Tx) -> Result<(), StorageError>,
) {
    let keys = MemoryKeyStore::new();
    keys.put(
        DB_KEY,
        &Sha256::digest(b"agentconnect/test/data-dir-db-key"),
    )
    .unwrap();
    // How many writes the helper makes, on a store set up the same way.
    let count = {
        let dir = tempfile::tempdir().unwrap();
        for f in ["mls.sqlite3", "daemon.sqlite3"] {
            std::fs::copy(testdata("data-dir").join(f), dir.path().join(f)).unwrap();
        }
        let store = DataDir::open(dir.path(), &keys).unwrap().daemon;
        store.transaction(|tx| setup(tx)).unwrap();
        store
            .transaction(|tx| {
                let mut counting = Failing {
                    inner: tx,
                    fail_on: usize::MAX,
                    writes: 0,
                };
                helper(&mut counting)?;
                Ok(counting.writes)
            })
            .unwrap()
    };
    assert!(count > 1, "{name} writes more than once");
    for fail_on in 1..=count {
        let dir = tempfile::tempdir().unwrap();
        for f in ["mls.sqlite3", "daemon.sqlite3"] {
            std::fs::copy(testdata("data-dir").join(f), dir.path().join(f)).unwrap();
        }
        let store = DataDir::open(dir.path(), &keys).unwrap().daemon;
        store.transaction(|tx| setup(tx)).unwrap();
        let before = store.transaction(|tx| Ok(tables(&*tx))).unwrap();
        store
            .transaction(|tx| {
                let mut failing = Failing {
                    inner: tx,
                    fail_on,
                    writes: 0,
                };
                assert!(
                    helper(&mut failing).is_err(),
                    "{name}: write {fail_on} fails"
                );
                // The caller goes on, and commits.
                Ok(())
            })
            .unwrap();
        let after = store.transaction(|tx| Ok(tables(&*tx))).unwrap();
        assert_eq!(
            after, before,
            "{name}: write {fail_on} failed, nothing kept"
        );
    }
}

#[test]
fn a_transcript_entry_is_all_or_nothing() {
    let inner = Json::Object(vec![("v".into(), Json::Number(0.into()))]);
    let row = |msg: &'static str| TranscriptRow {
        group_id: "g",
        at: 1,
        direction: "in",
        sender: "ac:v0:a",
        msg_id: msg,
        kind: "a2a.message",
        inner: &inner,
    };
    let keep = TranscriptKeep {
        rows: 1,
        sender_rows: 1,
        group_bytes: 1_000,
        total_bytes: 1_000,
    };
    all_or_nothing(
        "transcript_add",
        |tx| policy::transcript_add(tx, &row("m1"), keep),
        // Its insert, its total, and a trim of the entry before it.
        |tx| policy::transcript_add(tx, &row("m2"), keep),
    );
}

#[test]
fn a_touched_task_is_all_or_nothing() {
    all_or_nothing(
        "touch_task",
        |tx| {
            tasks::record_asked(tx, "g", "m1", Some("t1"), "ac:v0:a", 1)?;
            tasks::record_answered(tx, "g", "t1", "m1", 1)
        },
        |tx| tasks::touch_task(tx, "g", "t1", 99),
    );
}

#[test]
fn an_answered_request_is_all_or_nothing() {
    all_or_nothing(
        "answered_asked",
        |tx| tasks::record_asked(tx, "g", "m1", None, "ac:v0:a", 1),
        |tx| tasks::answered_asked(tx, "g", "m1", "t1", Some("working"), true),
    );
}

/// A host that lends the caller's transaction, as a service's host does.
struct Lending<'a> {
    tx: &'a mut dyn Tx,
    told: Vec<String>,
}

fn lend<'a>(h: &'a mut Lending<'_>) -> &'a mut dyn Tx {
    &mut *h.tx
}

/// A step through a lending host is all or nothing too, and its host's
/// other methods run inside it; a step that succeeds keeps its writes, and
/// steps nest.
#[test]
fn a_step_through_a_lending_host_is_all_or_nothing() {
    use agentconnect_runtime::store::{lent_savepoint, savepoint};
    all_or_nothing(
        "lent_savepoint",
        |_| Ok(()),
        |tx| {
            let mut h = Lending {
                tx,
                told: Vec::new(),
            };
            lent_savepoint(&mut h, lend, |h| {
                tasks::record_asked(&mut *h.tx, "g", "m1", None, "ac:v0:a", 1)?;
                h.told.push("asked".into());
                // A step inside the step.
                savepoint(&mut *h.tx, |tx| {
                    tasks::record_answered(tx, "g", "t1", "m1", 1)
                })
            })
        },
    );
    // And kept when it succeeds.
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
    let kept = store
        .transaction(|tx| {
            let mut h = Lending {
                tx,
                told: Vec::new(),
            };
            lent_savepoint(&mut h, lend, |h| {
                tasks::record_asked(&mut *h.tx, "g", "m1", None, "ac:v0:a", 1)
            })?;
            Ok(tables(&*h.tx))
        })
        .unwrap();
    assert_eq!(kept[2].len(), 1, "the step's write is kept");
}
