//! The groups' store helpers that write more than once on the caller's
//! transaction take all or none of their writes: each write failed in
//! turn, with the caller committing after the error, leaves every table as
//! it was. And sending to a group is refused as the Python runtime refuses
//! it (`_refuse_if_ending`).

use std::path::{Path, PathBuf};

use agentconnect_runtime::data_dir::{DB_KEY, DataDir};
use agentconnect_runtime::groups::{GroupError, refuse_if_ending, reset_loop_guard};
use agentconnect_runtime::platform::{
    Executed, KeyStore, MemoryKeyStore, Rows, SqlCipherStorage, SqlValue, Storage as _,
    StorageError, Tx,
};
use agentconnect_runtime::store::{budgets, kv, membership};
use sha2::{Digest, Sha256};

/// The data-directory fixture's group.
const GROUP: &str = "fIdXQ_h9VnIUKzSKeIp6xw";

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

fn open() -> (tempfile::TempDir, SqlCipherStorage) {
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
    (dir, store)
}

/// Every table's rows, in order.
fn tables(tx: &dyn Tx) -> Rows {
    let names = tx
        .query(
            "SELECT name FROM sqlite_master WHERE type = 'table' ORDER BY name",
            &[],
        )
        .unwrap();
    let mut out = Rows::new();
    for n in names {
        let SqlValue::Text(name) = &n[0] else {
            panic!("a table name")
        };
        out.push(vec![n[0].clone()]);
        out.extend(tx.query(&format!("SELECT * FROM \"{name}\""), &[]).unwrap());
    }
    out
}

/// Some rows each helper deletes: an ending connection, an ended invite
/// with a ledger entry, and the loop guard's keys.
fn setup(tx: &mut dyn Tx) -> Result<(), StorageError> {
    tx.execute(
        "INSERT INTO invites (invite_id, group_id, expires_at, max_uses, created_at, status) \
         VALUES ('inv-x', ?, 1, 1, 0, 'revoked')",
        &[SqlValue::Text(GROUP.into())],
    )?;
    tx.execute(
        "INSERT INTO join_ledger (request_id, kp_ref, forget_after, invite_id) \
         VALUES ('e1', 'k1', 9, 'inv-x')",
        &[],
    )?;
    kv::set(tx, &format!("loop_paused/{GROUP}"), "1")?;
    Ok(())
}

/// `helper`, with each of its writes failed in turn and the caller
/// committing after the error: nothing changed.
fn all_or_none(name: &str, helper: &dyn Fn(&mut dyn Tx) -> Result<(), StorageError>) {
    let count = {
        let (_dir, store) = open();
        store.transaction(setup).unwrap();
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
        let (_dir, store) = open();
        store.transaction(setup).unwrap();
        let before = store.transaction(|tx| Ok(tables(&*tx))).unwrap();
        store
            .transaction(|tx| {
                let mut failing = Failing {
                    inner: tx,
                    fail_on,
                    writes: 0,
                };
                assert!(helper(&mut failing).is_err(), "{name}: write {fail_on}");
                // The caller goes on, and commits.
                Ok(())
            })
            .unwrap();
        let after = store.transaction(|tx| Ok(tables(&*tx))).unwrap();
        assert!(
            before == after,
            "{name}: write {fail_on} of {count} kept something"
        );
    }
}

#[test]
fn a_groups_data_goes_all_or_none() {
    all_or_none("delete_data", &|tx| membership::delete_data(tx, GROUP));
    all_or_none("delete", &|tx| membership::delete(tx, GROUP));
    all_or_none("forget_ended_invite", &|tx| {
        membership::forget_ended_invite(tx, "inv-x")
    });
}

#[test]
fn a_tier_budget_is_taken_all_or_none() {
    let items = [
        budgets::Item {
            key: "sends/a".into(),
            amount: 1,
            limit: 5,
        },
        budgets::Item {
            key: "sends/b".into(),
            amount: 1,
            limit: 5,
        },
    ];
    all_or_none("take", &|tx| budgets::take(tx, &items, 7).map(drop));
}

#[test]
fn the_loop_guard_starts_again_all_or_none() {
    all_or_none("reset_loop_guard", &|tx| reset_loop_guard(tx, GROUP, &[]));
    let (_dir, store) = open();
    store.transaction(setup).unwrap();
    store
        .transaction(|tx| reset_loop_guard(tx, GROUP, &[]))
        .unwrap();
    let keys = store
        .transaction(|tx| {
            ["trigger_hop", "trigger_msg", "loop_paused"]
                .iter()
                .map(|k| kv::get(&*tx, &format!("{k}/{GROUP}")))
                .collect::<Result<Vec<_>, _>>()
        })
        .unwrap();
    assert_eq!(
        keys,
        [
            Some("0".to_owned()),
            Some(String::new()),
            Some("0".to_owned())
        ]
    );
}

fn refusal(r: Result<agentconnect_runtime::store::GroupRow, GroupError>) -> (u16, String, String) {
    match r {
        Err(GroupError::Refused(e)) => (e.status, e.code, e.message),
        other => panic!("{other:?}"),
    }
}

#[test]
fn nothing_is_sent_to_a_group_gone_or_with_its_connections_ending() {
    let (_dir, store) = open();
    store
        .transaction(|tx| {
            assert_eq!(refuse_if_ending(&*tx, GROUP, true).unwrap().group_id, GROUP);
            assert_eq!(
                refusal(refuse_if_ending(&*tx, "gone", true)),
                (404, "not_found".into(), "no such active group".into())
            );
            // A connection a rule made, ending.
            tx.execute(
                "INSERT INTO auto_connections (group_id, identity, rule, anchor, via, \
                 request_id, rule_hash, approved_at, ending) \
                 VALUES (?, 'ac:v0:x', 'r', 'a', 'join', 'q1', 'h', 0, 'revoked')",
                &[SqlValue::Text(GROUP.into())],
            )?;
            assert_eq!(
                refusal(refuse_if_ending(&*tx, GROUP, true)),
                (
                    409,
                    "not_sent".into(),
                    "nothing can be sent to this group right now".into()
                )
            );
            // Unless what is sent isn't held.
            assert!(refuse_if_ending(&*tx, GROUP, false).is_ok());
            // An ended one no longer counts.
            tx.execute("UPDATE auto_connections SET ended_at = 1", &[])?;
            assert!(refuse_if_ending(&*tx, GROUP, true).is_ok());
            // A group not active is gone.
            tx.execute(
                "UPDATE groups SET status = 'left' WHERE group_id = ?",
                &[SqlValue::Text(GROUP.into())],
            )?;
            assert_eq!(refusal(refuse_if_ending(&*tx, GROUP, false)).1, "not_found");
            Ok(())
        })
        .unwrap();
}

#[test]
fn the_loop_guard_trips_once_until_resumed() {
    use agentconnect_runtime::groups::loop_guard;
    use agentconnect_runtime::pyjson;
    let (_dir, store) = open();
    store
        .transaction(|tx| {
            let tripped = loop_guard(tx, GROUP, "m1", "ac:v0:bob", 21, 20, 1_740_000_000)?.unwrap();
            assert_eq!(
                pyjson::dumps(&tripped),
                r#"{"msg_id": "m1", "sender": "ac:v0:bob", "hop": 21, "max_agent_turns": 20}"#
            );
            assert_eq!(
                kv::get(&*tx, &format!("loop_paused/{GROUP}"))?.as_deref(),
                Some("1")
            );
            // Paused already: not again.
            assert!(loop_guard(tx, GROUP, "m2", "ac:v0:bob", 22, 20, 1_740_000_000)?.is_none());
            // Until a human control.resume starts it again.
            reset_loop_guard(tx, GROUP, &[])?;
            assert!(loop_guard(tx, GROUP, "m3", "ac:v0:bob", 23, 20, 1_740_000_000)?.is_some());
            Ok(())
        })
        .unwrap();
}
