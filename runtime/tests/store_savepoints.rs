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

    fn poison(&mut self) {
        self.inner.poison();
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

fn fresh_store(keys: &MemoryKeyStore) -> (tempfile::TempDir, SqlStore) {
    let dir = tempfile::tempdir().unwrap();
    for f in ["mls.sqlite3", "daemon.sqlite3"] {
        std::fs::copy(testdata("data-dir").join(f), dir.path().join(f)).unwrap();
    }
    let store = DataDir::open(dir.path(), keys).unwrap().daemon;
    (dir, store)
}

type SqlStore = agentconnect_runtime::platform::SqlCipherStorage;

fn test_keys() -> MemoryKeyStore {
    let keys = MemoryKeyStore::new();
    keys.put(
        DB_KEY,
        &Sha256::digest(b"agentconnect/test/data-dir-db-key"),
    )
    .unwrap();
    keys
}

/// A transcript entry whose trim fails between deleting the entry and
/// lowering its group's byte total, after which the caller commits: the
/// totals still match the rows kept.
#[test]
fn a_failed_trim_leaves_the_byte_totals_matching_the_rows() {
    /// Fails the first lowering of a byte total (a negative delta).
    struct FailLowering<'a> {
        inner: &'a mut dyn Tx,
        armed: bool,
    }
    impl Tx for FailLowering<'_> {
        fn query(&self, sql: &str, p: &[SqlValue]) -> Result<Rows, StorageError> {
            self.inner.query(sql, p)
        }
        fn execute(&mut self, sql: &str, p: &[SqlValue]) -> Result<Executed, StorageError> {
            if self.armed
                && sql.starts_with("INSERT INTO transcript_bytes")
                && matches!(p.get(1), Some(SqlValue::Integer(n)) if *n < 0)
            {
                self.armed = false;
                return Err(StorageError::Backend("injected".into()));
            }
            self.inner.execute(sql, p)
        }
        fn poison(&mut self) {
            self.inner.poison();
        }
    }
    let keys = test_keys();
    let (_dir, store) = fresh_store(&keys);
    let keep = TranscriptKeep {
        rows: 2,
        sender_rows: 100,
        group_bytes: 1 << 20,
        total_bytes: 1 << 30,
    };
    let inner = Json::Object(vec![("text".into(), Json::String("hello".into()))]);
    let add = |tx: &mut dyn Tx, n: i64| {
        let msg_id = format!("m{n}");
        policy::transcript_add(
            tx,
            &TranscriptRow {
                group_id: "gD",
                at: n,
                direction: "in",
                sender: "ac:v0:s",
                msg_id: &msg_id,
                kind: "a2a.message",
                inner: &inner,
            },
            keep,
        )
    };
    store
        .transaction(|tx| {
            tx.execute("DELETE FROM transcript", &[])?;
            tx.execute("DELETE FROM transcript_bytes", &[])?;
            add(tx, 1)?;
            add(tx, 2)?;
            // The third entry trims the first; lowering the total fails.
            let mut failing = FailLowering {
                inner: tx,
                armed: true,
            };
            assert!(add(&mut failing, 3).is_err());
            Ok(())
        })
        .unwrap();
    let (rows, sum, total) = store
        .transaction(|tx| {
            let n = |q: &str| match &tx.query(q, &[]).unwrap()[0][0] {
                SqlValue::Integer(n) => *n,
                other => panic!("{other:?}"),
            };
            Ok((
                n("SELECT COUNT(*) FROM transcript WHERE group_id = 'gD'"),
                n("SELECT COALESCE(SUM(size), 0) FROM transcript WHERE group_id = 'gD'"),
                policy::transcript_bytes(tx, Some("gD"))?,
            ))
        })
        .unwrap();
    assert_eq!(rows, 2, "the failed entry isn't kept, nor its trim");
    assert_eq!(sum, total, "the byte total is the rows' sizes");
}

/// The caller's transaction, failing every write of the key "boom" and the
/// first `ROLLBACK TO`.
struct RollbackFails<'a> {
    inner: &'a mut dyn Tx,
    rollbacks_failed: usize,
}

impl Tx for RollbackFails<'_> {
    fn query(&self, sql: &str, p: &[SqlValue]) -> Result<Rows, StorageError> {
        self.inner.query(sql, p)
    }
    fn execute(&mut self, sql: &str, p: &[SqlValue]) -> Result<Executed, StorageError> {
        if sql.starts_with("ROLLBACK TO") && self.rollbacks_failed == 0 {
            self.rollbacks_failed += 1;
            return Err(StorageError::Backend("rollback failed".into()));
        }
        if matches!(p.first(), Some(SqlValue::Text(k)) if k == "boom") {
            return Err(StorageError::Backend("injected".into()));
        }
        self.inner.execute(sql, p)
    }
    fn poison(&mut self) {
        self.inner.poison();
    }
}

fn put(tx: &mut dyn Tx, key: &str) -> Result<(), StorageError> {
    tx.execute(
        "INSERT OR REPLACE INTO kv (key, value) VALUES (?, 'v')",
        &[SqlValue::Text(key.into())],
    )
    .map(drop)
}

/// A step that can't be rolled back, alone or inside another: the step
/// answers that the transaction is aborted, the caller's commit fails, and
/// nothing is kept, the caller's own writes included.
#[test]
fn a_step_that_cant_be_rolled_back_keeps_nothing() {
    use agentconnect_runtime::platform::POISONED;
    use agentconnect_runtime::store::savepoint;
    let keys = test_keys();
    for nested in [false, true] {
        let (_dir, store) = fresh_store(&keys);
        let committed = store.transaction(|tx| {
            put(tx, "probe/caller")?;
            let mut bad = RollbackFails {
                inner: tx,
                rollbacks_failed: 0,
            };
            let step: Result<(), StorageError> = if nested {
                savepoint(&mut bad, |tx| {
                    put(tx, "probe/outer")?;
                    savepoint(tx, |tx| {
                        put(tx, "probe/inner")?;
                        put(tx, "boom")
                    })
                })
            } else {
                savepoint(&mut bad, |tx| {
                    put(tx, "probe/one")?;
                    put(tx, "boom")
                })
            };
            assert!(
                matches!(&step, Err(StorageError::Aborted(why)) if why == POISONED),
                "nested={nested}: {step:?}"
            );
            // The caller goes on, and commits.
            Ok(())
        });
        assert!(
            matches!(&committed, Err(StorageError::Aborted(why)) if why == POISONED),
            "nested={nested}: {committed:?}"
        );
        let kept = store
            .transaction(|tx| tx.query("SELECT key FROM kv WHERE key LIKE 'probe/%'", &[]))
            .unwrap();
        assert!(kept.is_empty(), "nested={nested}: {kept:?}");
    }
}

/// The statements a transaction ran.
struct Recording<'a> {
    inner: &'a mut dyn Tx,
    ran: Vec<String>,
}

impl Tx for Recording<'_> {
    fn query(&self, sql: &str, p: &[SqlValue]) -> Result<Rows, StorageError> {
        self.inner.query(sql, p)
    }
    fn execute(&mut self, sql: &str, p: &[SqlValue]) -> Result<Executed, StorageError> {
        if bookkeeping(sql) {
            self.ran.push(sql.to_owned());
        }
        if matches!(p.first(), Some(SqlValue::Text(k)) if k == "boom") {
            return Err(StorageError::Backend("injected".into()));
        }
        self.inner.execute(sql, p)
    }
    fn poison(&mut self) {
        self.inner.poison();
    }
}

/// Each step has its own savepoint: a step inside another closes its own,
/// never the outer one's, and an outer step that fails after an inner one
/// failed rolls back its own writes.
#[test]
fn nested_steps_each_close_their_own_savepoint() {
    use agentconnect_runtime::store::savepoint;
    let keys = test_keys();
    let (_dir, store) = fresh_store(&keys);
    let ran = store
        .transaction(|tx| {
            put(tx, "probe/caller")?;
            let mut rec = Recording {
                inner: tx,
                ran: Vec::new(),
            };
            let step: Result<(), StorageError> = savepoint(&mut rec, |tx| {
                put(tx, "probe/outer")?;
                let inner = savepoint(tx, |tx| {
                    put(tx, "probe/inner")?;
                    put(tx, "boom")
                });
                assert!(inner.is_err());
                put(tx, "boom")
            });
            assert!(step.is_err());
            Ok(rec.ran)
        })
        .unwrap();
    let name = |s: &str| s.rsplit(' ').next().unwrap().to_owned();
    assert_eq!(ran.len(), 6, "{ran:?}");
    let (outer, inner) = (name(&ran[0]), name(&ran[1]));
    assert_ne!(outer, inner, "{ran:?}");
    assert_eq!(
        ran,
        [
            format!("SAVEPOINT {outer}"),
            format!("SAVEPOINT {inner}"),
            format!("ROLLBACK TO {inner}"),
            format!("RELEASE {inner}"),
            format!("ROLLBACK TO {outer}"),
            format!("RELEASE {outer}"),
        ]
    );
    let kept = store
        .transaction(|tx| tx.query("SELECT key FROM kv WHERE key LIKE 'probe/%'", &[]))
        .unwrap();
    assert_eq!(
        kept,
        [[SqlValue::Text("probe/caller".into())]],
        "only the caller's write is kept"
    );
}

/// The caller's transaction, failing the first `RELEASE`.
struct ReleaseFails<'a> {
    inner: &'a mut dyn Tx,
    failed: bool,
}

impl Tx for ReleaseFails<'_> {
    fn query(&self, sql: &str, p: &[SqlValue]) -> Result<Rows, StorageError> {
        self.inner.query(sql, p)
    }
    fn execute(&mut self, sql: &str, p: &[SqlValue]) -> Result<Executed, StorageError> {
        if sql.starts_with("RELEASE") && !self.failed {
            self.failed = true;
            return Err(StorageError::Backend("release failed".into()));
        }
        self.inner.execute(sql, p)
    }
    fn poison(&mut self) {
        self.inner.poison();
    }
}

/// A step whose writes succeeded but whose savepoint couldn't be released
/// answers the error, and its writes aren't kept when the caller commits.
#[test]
fn a_step_that_cant_be_released_keeps_nothing() {
    use agentconnect_runtime::store::savepoint;
    let keys = test_keys();
    let (_dir, store) = fresh_store(&keys);
    store
        .transaction(|tx| {
            put(tx, "probe/caller")?;
            let mut bad = ReleaseFails {
                inner: tx,
                failed: false,
            };
            let step: Result<(), StorageError> = savepoint(&mut bad, |tx| put(tx, "probe/step"));
            assert!(
                matches!(&step, Err(StorageError::Backend(why)) if why == "release failed"),
                "{step:?}"
            );
            Ok(())
        })
        .unwrap();
    let kept = store
        .transaction(|tx| tx.query("SELECT key FROM kv WHERE key LIKE 'probe/%'", &[]))
        .unwrap();
    assert_eq!(kept, [[SqlValue::Text("probe/caller".into())]]);
}

/// The caller's transaction, failing the first `RELEASE` and every write
/// of the key "boom".
struct BoomAndReleaseFail<'a> {
    inner: &'a mut dyn Tx,
    releases: usize,
}

impl Tx for BoomAndReleaseFail<'_> {
    fn query(&self, sql: &str, p: &[SqlValue]) -> Result<Rows, StorageError> {
        self.inner.query(sql, p)
    }
    fn execute(&mut self, sql: &str, p: &[SqlValue]) -> Result<Executed, StorageError> {
        if sql.starts_with("RELEASE") {
            self.releases += 1;
            if self.releases == 1 {
                return Err(StorageError::Backend("release failed".into()));
            }
        }
        if matches!(p.first(), Some(SqlValue::Text(k)) if k == "boom") {
            return Err(StorageError::Backend("injected".into()));
        }
        self.inner.execute(sql, p)
    }
    fn poison(&mut self) {
        self.inner.poison();
    }
}

/// A step that fails, and whose savepoint, rolled back, then can't be
/// released: it answers its own error, which says more than the release's,
/// and keeps nothing.
#[test]
fn a_failed_step_answers_its_own_error_when_its_release_fails_too() {
    use agentconnect_runtime::store::savepoint;
    let keys = test_keys();
    let (_dir, store) = fresh_store(&keys);
    store
        .transaction(|tx| {
            let mut bad = BoomAndReleaseFail {
                inner: tx,
                releases: 0,
            };
            let step: Result<(), StorageError> = savepoint(&mut bad, |tx| {
                put(tx, "probe/step")?;
                put(tx, "boom")
            });
            assert!(
                matches!(&step, Err(StorageError::Backend(why)) if why == "injected"),
                "{step:?}"
            );
            Ok(())
        })
        .unwrap();
    let kept = store
        .transaction(|tx| tx.query("SELECT key FROM kv WHERE key LIKE 'probe/%'", &[]))
        .unwrap();
    assert!(kept.is_empty(), "{kept:?}");
}
