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
use agentconnect_runtime::store::held::{self as held_store, HeldRow};
use agentconnect_runtime::store::membership;
use agentconnect_runtime::store::policy::{
    self, AuditKeep, AuditRow, TranscriptKeep, TranscriptRow,
};
use agentconnect_runtime::store::queue::{self, Audience};
use agentconnect_runtime::store::{budgets, events, inbox, knocks, outbox, settled, tasks};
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
        "SELECT * FROM audit ORDER BY seq",
        "SELECT * FROM audit_suppressed ORDER BY 1, 2, 3",
    ]
    .iter()
    .map(|q| tx.query(q, &[]).unwrap())
    .collect()
}

/// Every table of the store, each in its rows' order.
fn every_table(tx: &dyn Tx) -> Vec<Rows> {
    let names = tx
        .query(
            "SELECT name FROM sqlite_master WHERE type = 'table' ORDER BY name",
            &[],
        )
        .unwrap();
    names
        .iter()
        .map(|r| {
            let SqlValue::Text(name) = &r[0] else {
                panic!("a table's name")
            };
            tx.query(&format!("SELECT * FROM \"{name}\" ORDER BY rowid"), &[])
                .unwrap_or_else(|_| tx.query(&format!("SELECT * FROM \"{name}\""), &[]).unwrap())
        })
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
        let before = store.transaction(|tx| Ok(every_table(&*tx))).unwrap();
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
        let after = store.transaction(|tx| Ok(every_table(&*tx))).unwrap();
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

/// A listing seen: the check of its directory's live marks, its row, then
/// the pruning by age and by each directory's cap (a row seen long ago, its
/// mark spent, is pruned).
#[test]
fn a_listing_seen_is_all_or_nothing() {
    let (now, keep_since) = (1_800_000_000, 1_800_000_000 - 90 * 86_400);
    let row = |name: &str, seen_at: i64, hw_issued_at: Option<i64>| knocks::SeenRow {
        directory: "directory.example.org".into(),
        name: name.into(),
        hw_issued_at,
        seen_at,
        ..knocks::SeenRow::default()
    };
    all_or_nothing(
        "put_seen",
        |tx| knocks::put_seen(tx, &row("old", keep_since - 1, None), 0, keep_since - 1).map(drop),
        // A new listing with a live mark, so its directory's marks are counted.
        |tx| knocks::put_seen(tx, &row("new", now, Some(now)), keep_since, now).map(drop),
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

fn obj(pairs: &[(&str, Json)]) -> Json {
    Json::Object(
        pairs
            .iter()
            .map(|(k, v)| ((*k).to_owned(), v.clone()))
            .collect(),
    )
}

fn text(s: &str) -> Json {
    Json::String(s.to_owned())
}

/// Events in group `g`: `e1`..`e3`, at 1, the agent's when `agent`.
fn three_events(tx: &mut dyn Tx, agent: bool) -> Result<(), StorageError> {
    for id in ["e1", "e2", "e3"] {
        events::add(tx, Some("g"), "message", &obj(&[]), 1, id, agent, false)?;
    }
    Ok(())
}

#[test]
fn the_events_helpers_are_all_or_nothing() {
    all_or_nothing(
        "number_agent_events",
        |tx| {
            three_events(tx, false)?;
            tx.execute("DELETE FROM kv WHERE key = 'schema/agent_seq'", &[])
                .map(drop)
        },
        |tx| events::number_agent_events(tx, &[]),
    );
    all_or_nothing(
        "release",
        |tx| three_events(tx, false),
        |tx| events::release(tx, "g", &[], false).map(drop),
    );
    all_or_nothing(
        "mark_notified",
        |tx| {
            three_events(tx, true)?;
            events::mark(tx, "e1", "a")
        },
        |tx| events::mark_notified(tx, "e1"),
    );
    all_or_nothing(
        "purge",
        |tx| {
            three_events(tx, true)?;
            for id in ["e1", "e2", "e3"] {
                events::mark(tx, id, "a")?;
                events::mark_notified(tx, id)?;
            }
            events::mark(tx, "e1", "b")
        },
        |tx| events::purge(tx, 100, 1),
    );
    all_or_nothing(
        "settle",
        |tx| {
            three_events(tx, true)?;
            for id in ["e1", "e2"] {
                events::mark(tx, id, "a")?;
            }
            Ok(())
        },
        |tx| events::settle(tx, Some("g"), &["a"]).map(drop),
    );
}

/// Messages `m1`, `m2` from `ac:v0:a` in group `g`, at 1, in `state`, with
/// a delivery.
fn two_messages(tx: &mut dyn Tx, state: &str) -> Result<Vec<i64>, StorageError> {
    let delivery = obj(&[("text", text("hello"))]);
    for msg in ["m1", "m2"] {
        inbox::record(
            tx,
            "ac:v0:a",
            msg,
            Some("g"),
            state,
            1,
            Some(&delivery),
            None,
        )?;
    }
    let rows = tx.query(
        "SELECT seq FROM inbox WHERE group_id = 'g' ORDER BY seq",
        &[],
    )?;
    Ok(rows
        .iter()
        .map(|r| match r[0] {
            SqlValue::Integer(n) => n,
            _ => panic!("a seq"),
        })
        .collect())
}

/// The first of group `g`'s messages.
fn first_seq(tx: &dyn Tx) -> Result<i64, StorageError> {
    let rows = tx.query("SELECT MIN(seq) FROM inbox WHERE group_id = 'g'", &[])?;
    match rows[0][0] {
        SqlValue::Integer(n) => Ok(n),
        _ => panic!("a seq"),
    }
}

#[test]
fn the_inbox_helpers_are_all_or_nothing() {
    all_or_nothing(
        "purge_settled",
        |tx| {
            let seqs = two_messages(tx, "pending")?;
            for seq in seqs {
                inbox::mark_delivered(tx, seq, "a", &["a", "b"])?;
                inbox::set_state(tx, seq, "failed")?;
            }
            Ok(())
        },
        |tx| inbox::purge_settled(tx, 100, &[]).map(drop),
    );
    all_or_nothing(
        "forget_hops",
        |tx| {
            for msg in ["m1", "m2"] {
                inbox::record_hop(tx, "g", msg, 1, 1)?;
            }
            Ok(())
        },
        |tx| inbox::forget_hops(tx, 100),
    );
    all_or_nothing(
        "take_unacked",
        |tx| {
            two_messages(tx, "done")?;
            for msg in ["m1", "m2"] {
                inbox::mark_unacked(tx, "ac:v0:a", msg)?;
            }
            Ok(())
        },
        |tx| inbox::take_unacked(tx, "g", false).map(drop),
    );
    all_or_nothing(
        "mark_delivered",
        |tx| two_messages(tx, "pending").map(drop),
        |tx| {
            let seq = first_seq(tx)?;
            inbox::mark_delivered(tx, seq, "a", &["a"]).map(drop)
        },
    );
    all_or_nothing(
        "set_state",
        |tx| {
            let seq = two_messages(tx, "pending")?[0];
            inbox::mark_delivered(tx, seq, "a", &["a", "b"]).map(drop)
        },
        |tx| {
            let seq = first_seq(tx)?;
            inbox::set_state(tx, seq, "dropped")
        },
    );
}

fn held_row(hold_id: &str) -> HeldRow {
    HeldRow {
        hold_id: hold_id.into(),
        group_id: "g".into(),
        direction: "in".into(),
        sender: "ac:v0:a".into(),
        instance: String::new(),
        msg_id: hold_id.into(),
        kind: "a2a.message".into(),
        size: 1,
        task_id: None,
        inbox_seq: None,
        payload: None,
        created_at: 1,
        expires_at: 2,
        status: "pending".into(),
    }
}

#[test]
fn the_settled_purge_is_all_or_nothing() {
    all_or_nothing(
        "settled::purge",
        |tx| {
            held_store::add_held(tx, &held_row("h1"))?;
            held_store::set_held_status(tx, "h1", "rejected")?;
            let seq = outbox::enqueue(tx, "send", Some("g"), &obj(&[]), 1)?;
            outbox::update(tx, seq, None, Some("sent"))
        },
        |tx| settled::purge(tx, 100),
    );
}

#[test]
fn the_policy_purges_are_all_or_nothing() {
    let keep = AuditKeep {
        total: None,
        group: None,
        sender: None,
    };
    let row = |msg: &'static str, at: i64| AuditRow {
        group_id: "g",
        at,
        direction: "in",
        sender: "ac:v0:a",
        msg_id: msg,
        kind: "a2a.message",
        size: 1,
        decision: "allowed",
        reason: "",
        names: None,
    };
    all_or_nothing(
        "audit_purge",
        |tx| {
            policy::audit_add(tx, &row("m1", 1), keep)?;
            policy::audit_add(tx, &row("m2", 200), keep)?;
            policy::audit_add(tx, &row("m3", 200), keep)
        },
        |tx| policy::audit_purge(tx, 100, 1),
    );
    let inner = obj(&[("v", Json::Number(0.into()))]);
    let entry = |msg: &'static str, at: i64| TranscriptRow {
        group_id: "g",
        at,
        direction: "in",
        sender: "ac:v0:a",
        msg_id: msg,
        kind: "a2a.message",
        inner: &inner,
    };
    let tkeep = TranscriptKeep {
        rows: 10,
        sender_rows: 10,
        group_bytes: 10_000,
        total_bytes: 10_000,
    };
    all_or_nothing(
        "transcript_purge",
        |tx| {
            policy::transcript_add(tx, &entry("m1", 1), tkeep)?;
            policy::transcript_add(tx, &entry("m2", 200), tkeep)
        },
        |tx| policy::transcript_purge(tx, "g", 100),
    );
}

/// A stored entry whose size isn't a number: the purge refuses it, and the
/// caller that goes on and commits keeps nothing of it.
#[test]
fn a_purge_over_a_size_that_is_not_one_is_refused_and_keeps_nothing() {
    let keys = test_keys();
    let (_dir, store) = fresh_store(&keys);
    store
        .transaction(|tx| {
            tx.execute(
                "INSERT INTO transcript (group_id, at, direction, sender, msg_id, kind, inner, \
                 size) VALUES ('g', 1, 'in', 'ac:v0:a', 'm1', 'a2a.message', '{}', 'many')",
                &[],
            )
            .map(drop)
        })
        .unwrap();
    let before = store.transaction(|tx| Ok(every_table(&*tx))).unwrap();
    let refused = store
        .transaction(|tx| Ok(policy::transcript_purge(tx, "g", 100).is_err()))
        .unwrap();
    assert!(refused, "a size that isn't a number is refused");
    let after = store.transaction(|tx| Ok(every_table(&*tx))).unwrap();
    assert_eq!(after, before, "nothing kept");
}

#[test]
fn the_queue_helpers_are_all_or_nothing() {
    let payload = obj(&[("group_id", text("g"))]);
    all_or_nothing(
        "queue::add",
        |tx| queue::add(tx, "a", "e1", &payload, 1, false).map(drop),
        |tx| queue::add(tx, "a", "e2", &payload, 1, false).map(drop),
    );
    all_or_nothing(
        "handled_add",
        |tx| queue::handled_add(tx, "k1", 1),
        |tx| queue::handled_add(tx, "k2", 1),
    );
    all_or_nothing(
        "feed_add",
        |tx| queue::feed_add(tx, Audience::Agent, "k1", Some("g"), &payload, 1, 1).map(drop),
        |tx| queue::feed_add(tx, Audience::Agent, "k2", Some("g"), &payload, 1, 1).map(drop),
    );
    all_or_nothing(
        "feed_purge",
        |tx| {
            for key in ["k1", "k2"] {
                queue::feed_add(tx, Audience::Agent, key, Some("g"), &payload, 1, 10)?;
            }
            Ok(())
        },
        |tx| queue::feed_purge(tx, Audience::Agent, 100).map(drop),
    );
    let from_a = obj(&[("sender", obj(&[("identity", text("ac:v0:a"))]))]);
    all_or_nothing(
        "feed_withdraw",
        |tx| {
            for key in ["k1", "k2"] {
                queue::feed_add(tx, Audience::Agent, key, Some("g"), &from_a, 1, 10)?;
            }
            Ok(())
        },
        |tx| queue::feed_withdraw(tx, Audience::Agent, "g", "ac:v0:a", None).map(drop),
    );
}

fn group(tx: &mut dyn Tx) -> Result<(), StorageError> {
    membership::add(
        tx,
        &membership::NewGroup {
            group_id: "g".into(),
            name: "g".into(),
            purpose: String::new(),
            policy: obj(&[]),
            adapter: "a".into(),
            status: "active".into(),
            out_of_sync: false,
            out_of_sync_reason: None,
            epoch: 1,
            created_at: 1,
            last_own_commit_at: 1,
            msgs_since_commit: 0,
            hidden: false,
            origin: None,
            adapters: None,
            tier: false,
        },
    )?;
    let none = Json::Array(Vec::new());
    membership::set_members(
        tx,
        "g",
        &[("ac:v0:a", "owner", &none), ("ac:v0:b", "member", &none)],
    )?;
    held_store::add_held(tx, &held_row("h1"))?;
    two_messages(tx, "pending").map(drop)
}

#[test]
fn the_membership_helpers_are_all_or_nothing() {
    all_or_nothing("delete_data", group, |tx| membership::delete_data(tx, "g"));
    all_or_nothing("delete", group, |tx| membership::delete(tx, "g"));
    let none = Json::Array(Vec::new());
    all_or_nothing("set_members", group, |tx| {
        membership::set_members(
            tx,
            "g",
            &[("ac:v0:b", "owner", &none), ("ac:v0:c", "member", &none)],
        )
        .map(drop)
    });
}

#[test]
fn an_outbox_update_is_all_or_nothing() {
    all_or_nothing(
        "outbox::update",
        |tx| outbox::enqueue(tx, "send", Some("g"), &obj(&[]), 1).map(drop),
        |tx| {
            let seq = tx.query("SELECT MAX(seq) FROM outbox", &[])?;
            let SqlValue::Integer(seq) = seq[0][0] else {
                panic!("a seq")
            };
            // Queued: the payload is written as given (any other state
            // scrubs it first), so the first write shows.
            outbox::update(tx, seq, Some(&obj(&[("v", text("x"))])), Some("queued"))
        },
    );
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

fn audit_row<'a>(sender: &'a str, decision: &'a str, at: i64) -> AuditRow<'a> {
    AuditRow {
        group_id: "g",
        at,
        direction: "in",
        sender,
        msg_id: "",
        kind: "a2a.message",
        size: 0,
        decision,
        reason: "why",
        names: None,
    }
}

/// An audit row and the trims it makes (a sender's, the group's fairly,
/// the total) are all or nothing.
#[test]
fn an_audit_row_and_its_trims_are_all_or_nothing() {
    let keep = AuditKeep {
        total: Some(1),
        group: Some(1),
        sender: Some(1),
    };
    all_or_nothing(
        "audit_add",
        |tx| {
            for (sender, at) in [("ac:v0:a", 1), ("ac:v0:a", 2), ("ac:v0:b", 3)] {
                let unbounded = AuditKeep {
                    total: None,
                    group: None,
                    sender: None,
                };
                policy::audit_add(tx, &audit_row(sender, "drop", at), unbounded)?;
            }
            Ok(())
        },
        |tx| policy::audit_add(tx, &audit_row("ac:v0:a", "drop", 4), keep),
    );
}

/// A security row past its sender's limit, and the count of the rows its
/// trim suppressed, are all or nothing too.
#[test]
fn a_security_rows_trim_and_its_count_are_all_or_nothing() {
    let keep = AuditKeep {
        total: None,
        group: None,
        sender: Some(2),
    };
    all_or_nothing(
        "audit_add security",
        |tx| {
            for at in 1..=3 {
                policy::audit_add(tx, &audit_row("ac:v0:a", "auto_approved", at), keep)?;
            }
            Ok(())
        },
        |tx| policy::audit_add(tx, &audit_row("ac:v0:a", "auto_approved", 4), keep),
    );
}

/// What a test's after-commit actions did, in order.
type Ran = std::sync::Arc<std::sync::Mutex<Vec<&'static str>>>;

/// Leave `what` for after the commit: it is pushed to `ran` when it runs.
fn leave(ran: &Ran, what: &'static str) {
    let ran = std::sync::Arc::clone(ran);
    agentconnect_runtime::after_commit::after_commit(Box::new(move || {
        ran.lock().unwrap().push(what);
    }));
}

/// A step that leaves an action for after the commit and then fails: the
/// caller commits, and the action never runs, while the caller's own does.
/// Both kinds of step.
#[test]
fn a_step_rolled_back_drops_what_it_left_for_after_the_commit() {
    use agentconnect_runtime::after_commit;
    use agentconnect_runtime::store::{lent_savepoint, savepoint};
    let keys = test_keys();
    let (_dir, store) = fresh_store(&keys);
    let ran = Ran::default();
    after_commit::transaction(|| {
        store.transaction(|tx| {
            leave(&ran, "the caller's");
            let failed: Result<(), StorageError> = savepoint(tx, |_| {
                leave(&ran, "rolled back");
                Err(StorageError::Backend("the step failed".into()))
            });
            assert!(failed.is_err());
            let mut h = Lending {
                tx,
                told: Vec::new(),
            };
            let failed: Result<(), StorageError> = lent_savepoint(&mut h, lend, |_| {
                leave(&ran, "lent, rolled back");
                Err(StorageError::Backend("the step failed".into()))
            });
            assert!(failed.is_err());
            savepoint(&mut *h.tx, |_| {
                leave(&ran, "released");
                Ok::<(), StorageError>(())
            })
        })
    })
    .unwrap();
    assert_eq!(*ran.lock().unwrap(), vec!["the caller's", "released"]);
}

/// Steps nest: an inner step that is rolled back drops only its own
/// actions, and the outer step that is released keeps its own, before and
/// after the inner one.
#[test]
fn a_nested_step_rolled_back_drops_only_its_own() {
    use agentconnect_runtime::after_commit;
    use agentconnect_runtime::store::savepoint;
    let keys = test_keys();
    let (_dir, store) = fresh_store(&keys);
    let ran = Ran::default();
    after_commit::transaction(|| {
        store.transaction(|tx| {
            savepoint(tx, |tx| {
                leave(&ran, "outer, before");
                let inner: Result<(), StorageError> = savepoint(tx, |_| {
                    leave(&ran, "inner");
                    Err(StorageError::Backend("the inner step failed".into()))
                });
                assert!(inner.is_err());
                leave(&ran, "outer, after");
                Ok::<(), StorageError>(())
            })
        })
    })
    .unwrap();
    assert_eq!(*ran.lock().unwrap(), vec!["outer, before", "outer, after"]);
}

/// A step outside any after-commit transaction runs as before: what it
/// leaves runs at once, as `after_commit` does there.
#[test]
fn a_step_outside_a_transaction_runs_what_it_leaves_at_once() {
    use agentconnect_runtime::store::savepoint;
    let keys = test_keys();
    let (_dir, store) = fresh_store(&keys);
    let ran = Ran::default();
    store
        .transaction(|tx| {
            savepoint(tx, |_| {
                leave(&ran, "at once");
                Ok::<(), StorageError>(())
            })
        })
        .unwrap();
    assert_eq!(*ran.lock().unwrap(), vec!["at once"]);
}

fn budget(key: &str) -> budgets::Item {
    budgets::Item {
        key: key.into(),
        amount: 1,
        limit: 5,
    }
}

#[test]
fn a_budget_give_back_is_all_or_nothing() {
    let items = [budget("tier/a"), budget("tier/b")];
    all_or_nothing(
        "give_back",
        |tx| budgets::take(tx, &items, 7).map(drop),
        |tx| budgets::give_back(tx, &items, 7),
    );
}

/// The caller's transaction, failing the second budget update and every
/// `ROLLBACK TO`.
struct GiveBackStuck<'a> {
    inner: &'a mut dyn Tx,
    updates: usize,
}

impl Tx for GiveBackStuck<'_> {
    fn query(&self, sql: &str, p: &[SqlValue]) -> Result<Rows, StorageError> {
        self.inner.query(sql, p)
    }
    fn execute(&mut self, sql: &str, p: &[SqlValue]) -> Result<Executed, StorageError> {
        if sql.starts_with("ROLLBACK TO") {
            return Err(StorageError::Backend("rollback failed".into()));
        }
        if sql.starts_with("UPDATE tier_budgets") {
            self.updates += 1;
            if self.updates == 2 {
                return Err(StorageError::Backend("injected".into()));
            }
        }
        self.inner.execute(sql, p)
    }
    fn poison(&mut self) {
        self.inner.poison();
    }
}

/// A give back whose failed update can't be rolled back poisons the
/// caller's transaction, as every store step does: its commit fails, and
/// the first item's slot isn't given back alone.
#[test]
fn a_give_back_that_cant_be_rolled_back_keeps_nothing() {
    use agentconnect_runtime::platform::POISONED;
    let keys = test_keys();
    let (_dir, store) = fresh_store(&keys);
    let items = [budget("tier/a"), budget("tier/b")];
    store
        .transaction(|tx| budgets::take(tx, &items, 7))
        .unwrap();
    let used = |store: &SqlStore| {
        store
            .transaction(|tx| tx.query("SELECT key, used FROM tier_budgets ORDER BY key", &[]))
            .unwrap()
    };
    let before = used(&store);
    let committed = store.transaction(|tx| {
        let mut stuck = GiveBackStuck {
            inner: tx,
            updates: 0,
        };
        let given = budgets::give_back(&mut stuck, &items, 7);
        assert!(
            matches!(&given, Err(StorageError::Aborted(why)) if why == POISONED),
            "{given:?}"
        );
        // The caller goes on, and commits.
        Ok(())
    });
    assert!(
        matches!(&committed, Err(StorageError::Aborted(why)) if why == POISONED),
        "{committed:?}"
    );
    assert_eq!(used(&store), before, "nothing given back");
}

/// A step that writes and then panics: the caller catches the unwind and
/// commits, and the step's write is not kept, nor what it left for after
/// the commit. Both kinds of step.
#[test]
fn a_step_that_panics_is_rolled_back() {
    use std::panic::{AssertUnwindSafe, catch_unwind};

    use agentconnect_runtime::after_commit;
    use agentconnect_runtime::store::{lent_savepoint, savepoint};
    let keys = test_keys();
    let (_dir, store) = fresh_store(&keys);
    let ran = Ran::default();
    let quiet = std::panic::take_hook();
    std::panic::set_hook(Box::new(|_| {}));
    after_commit::transaction(|| {
        store.transaction(|tx| {
            let caught = catch_unwind(AssertUnwindSafe(|| {
                savepoint(&mut *tx, |tx| {
                    tasks::record_asked(tx, "g", "m1", None, "ac:v0:a", 1)?;
                    leave(&ran, "the step's");
                    if true {
                        panic!("the step panics");
                    }
                    Ok::<(), StorageError>(())
                })
            }));
            assert!(caught.is_err());
            let mut h = Lending {
                tx,
                told: Vec::new(),
            };
            let caught = catch_unwind(AssertUnwindSafe(|| {
                lent_savepoint(&mut h, lend, |h| {
                    tasks::record_asked(&mut *h.tx, "g", "m2", None, "ac:v0:a", 1)?;
                    if true {
                        panic!("the lent step panics");
                    }
                    Ok::<(), StorageError>(())
                })
            }));
            assert!(caught.is_err());
            // The caller goes on, and commits.
            Ok(())
        })
    })
    .unwrap();
    std::panic::set_hook(quiet);
    let asked = store
        .transaction(|tx| tx.query("SELECT msg_id FROM asked_requests", &[]))
        .unwrap();
    assert!(
        asked.is_empty(),
        "nothing the steps wrote is kept: {asked:?}"
    );
    assert!(ran.lock().unwrap().is_empty());
}

/// Undo `what` if the transaction it is left in doesn't commit: it is pushed
/// to `ran` when it runs.
fn undo(ran: &Ran, what: &'static str) {
    let ran = std::sync::Arc::clone(ran);
    agentconnect_runtime::after_commit::on_rollback(Box::new(move || {
        ran.lock().unwrap().push(what);
    }));
}

/// A store step that is rolled back, failing or panicking, runs its own
/// undos at once and drops its own after-commit actions; one that is
/// released hands both to the transaction, whose commit runs its actions
/// and drops its undos. What was left before the step waits for the
/// transaction's end, untouched.
#[test]
fn a_step_rolled_back_runs_its_own_undos_and_a_kept_one_hands_them_on() {
    use agentconnect_runtime::after_commit;
    use agentconnect_runtime::store::savepoint;
    let keys = test_keys();
    let (_dir, store) = fresh_store(&keys);
    let ran = Ran::default();
    after_commit::transaction(|| {
        store.transaction(|tx| {
            undo(&ran, "undo, before the step");
            leave(&ran, "the caller's");
            let failed: Result<(), StorageError> = savepoint(tx, |_| {
                undo(&ran, "undo, rolled back");
                leave(&ran, "left, rolled back");
                Err(StorageError::Backend("the step failed".into()))
            });
            assert!(failed.is_err());
            assert_eq!(
                *ran.lock().unwrap(),
                vec!["undo, rolled back"],
                "at once, its own only"
            );
            // A step that panics is rolled back as the panic goes on: its
            // own undos run then too.
            let quiet = std::panic::take_hook();
            std::panic::set_hook(Box::new(|_| {}));
            let caught = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                savepoint(&mut *tx, |_| {
                    undo(&ran, "undo, panicked");
                    leave(&ran, "left, panicked");
                    if true {
                        panic!("the step panics");
                    }
                    Ok::<(), StorageError>(())
                })
            }));
            std::panic::set_hook(quiet);
            assert!(caught.is_err());
            assert_eq!(
                *ran.lock().unwrap(),
                vec!["undo, rolled back", "undo, panicked"],
                "at once, its own only"
            );
            savepoint(tx, |_| {
                undo(&ran, "undo, kept");
                leave(&ran, "left, kept");
                Ok::<(), StorageError>(())
            })
        })
    })
    .unwrap();
    assert_eq!(
        *ran.lock().unwrap(),
        vec![
            "undo, rolled back",
            "undo, panicked",
            "the caller's",
            "left, kept"
        ],
        "committed: the kept step's action runs, no other undo does"
    );
    // The same steps in a transaction that fails: every undo left in it
    // runs, newest first, and no action does.
    let ran = Ran::default();
    let failed: Result<(), StorageError> = after_commit::transaction(|| {
        store.transaction(|tx| {
            undo(&ran, "undo, before the step");
            savepoint(tx, |_| {
                undo(&ran, "undo, kept");
                leave(&ran, "left, kept");
                Ok::<(), StorageError>(())
            })?;
            Err(StorageError::Backend("the transaction failed".into()))
        })
    });
    assert!(failed.is_err());
    assert_eq!(
        *ran.lock().unwrap(),
        vec!["undo, kept", "undo, before the step"]
    );
}
