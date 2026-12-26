//! The join approvals' failures, which the Python's vectors don't reach: a
//! store or group service that fails part-way leaves nothing of the step,
//! a refusal keeps what it wrote, and the outbox's intents are read as the
//! Python reads them.

use std::path::{Path, PathBuf};

use agentconnect_runtime::approvals::{self, ApproveHost};
use agentconnect_runtime::data_dir::{DB_KEY, DataDir};
use agentconnect_runtime::envelope::inbox_sender;
use agentconnect_runtime::errors::ApiError;
use agentconnect_runtime::groups::GroupError;
use agentconnect_runtime::platform::{
    Executed, KeyStore, MemoryKeyStore, Rows, SqlCipherStorage, SqlValue, Storage as _,
    StorageError, Tx,
};
use agentconnect_runtime::store::{invites, running};
use agentconnect_runtime::tokens::HumanDigest;
use agentconnect_runtime::trust::Introduced;
use serde_json::json;
use sha2::{Digest, Sha256};

const START: i64 = 1_735_700_000;

fn testdata(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../testdata")
        .join(name)
}

/// The human's proof, for the human-only calls.
fn human() -> agentconnect_runtime::tokens::Human<'static> {
    HumanDigest::for_tests("human token")
        .admit("human token")
        .unwrap()
}

fn txt(s: &str) -> SqlValue {
    SqlValue::Text(s.to_owned())
}

/// An identity key: 32 bytes of the test's seed, as `ac:v0:` prints them.
fn identity(label: &str) -> String {
    let raw = Sha256::digest(format!("agentconnect/test/approvals/{label}").as_bytes());
    format!("ac:v0:{}", agentconnect_core::encoding::b64(&raw))
}

/// The fixture's store with one pending join request, `r1`, on an open
/// invite of group `g`, from the mailbox it names.
fn store_with_request(who: &str) -> (tempfile::TempDir, SqlCipherStorage) {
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
    let sender = inbox_sender(&json!({"kind": "join_request", "sender": "mb-1"}));
    store
        .transaction(|tx| {
            tx.execute(
                "INSERT INTO invites (invite_id, group_id, expires_at, max_uses, created_at) \
                 VALUES ('i1', 'g', ?, 5, ?)",
                &[SqlValue::Integer(START + 86_400), SqlValue::Integer(START)],
            )?;
            tx.execute(
                "INSERT INTO approvals (request_id, invite_id, group_id, request, identity, \
                 display_name, mailbox_id, received_at) \
                 VALUES ('r1', 'i1', 'g', 'e30=', ?, '', 'mb-1', ?)",
                &[txt(who), SqlValue::Integer(START)],
            )?;
            tx.execute(
                "INSERT INTO inbox (sender, msg_id, state, received_at) \
                 VALUES (?, 'r1', 'done', ?)",
                &[txt(&sender), SqlValue::Integer(START)],
            )
            .map(drop)
        })
        .unwrap();
    (dir, store)
}

/// A host whose group answers `room` (or fails), and that records nothing.
struct Host {
    room: Result<Option<i64>, GroupError>,
}

impl ApproveHost for Host {
    fn now(&self) -> i64 {
        START + 10
    }

    fn rules_active(&self) -> bool {
        true
    }

    fn room(&self, _tx: &dyn Tx, _group_id: &str) -> Result<Option<i64>, GroupError> {
        self.room.clone()
    }

    fn used_by(
        &self,
        _tx: &dyn Tx,
        _intro_id: Option<&str>,
    ) -> Result<Vec<Introduced>, StorageError> {
        Ok(Vec::new())
    }

    fn withdraw_join(
        &self,
        _tx: &mut dyn Tx,
        _group_id: &str,
        _identity: &str,
        _request_id: &str,
    ) -> Result<(), StorageError> {
        Ok(())
    }

    fn wake_outbox(&self) {}
}

/// The caller's transaction, failing every statement that starts with
/// `fails` (reads included).
struct Failing<'a> {
    inner: &'a mut dyn Tx,
    fails: &'static str,
}

impl Failing<'_> {
    fn check(&self, sql: &str) -> Result<(), StorageError> {
        if sql.trim_start().starts_with(self.fails) {
            return Err(StorageError::Backend("injected".into()));
        }
        Ok(())
    }
}

impl Tx for Failing<'_> {
    fn query(&self, sql: &str, params: &[SqlValue]) -> Result<Rows, StorageError> {
        self.check(sql)?;
        self.inner.query(sql, params)
    }

    fn execute(&mut self, sql: &str, params: &[SqlValue]) -> Result<Executed, StorageError> {
        self.check(sql)?;
        self.inner.execute(sql, params)
    }

    fn poison(&mut self) {
        self.inner.poison();
    }
}

fn status(store: &SqlCipherStorage, request_id: &str) -> String {
    store
        .transaction(|tx| invites::approval(&*tx, request_id))
        .unwrap()
        .unwrap()
        .status
}

fn queued(store: &SqlCipherStorage) -> usize {
    store
        .transaction(|tx| tx.query("SELECT 1 FROM outbox WHERE state = 'queued'", &[]))
        .unwrap()
        .len()
}

fn failed(got: Result<impl std::fmt::Debug, GroupError>) {
    assert!(matches!(got, Err(GroupError::Failed(_))), "{got:?}");
}

/// The Add can't be queued: the request isn't left `approving` with no Add
/// to build, when the caller goes on and commits.
#[test]
fn an_add_that_cant_be_queued_leaves_the_request_pending() {
    let (_dir, store) = store_with_request(&identity("a"));
    let h = Host { room: Ok(None) };
    let before = queued(&store);
    store
        .transaction(|tx| {
            let mut tx = Failing {
                inner: tx,
                fails: "INSERT INTO outbox",
            };
            failed(approvals::testing::approve_join(&h, &mut tx, "r1"));
            failed(approvals::approve(&h, &mut tx, "r1", None, &human()));
            Ok(())
        })
        .unwrap();
    assert_eq!(status(&store, "r1"), "pending");
    assert_eq!(queued(&store), before, "no Add kept");
}

/// Forgetting a revoke fails after the Add was queued: neither is kept.
#[test]
fn an_approval_whose_revoke_cant_be_forgotten_keeps_nothing() {
    let (_dir, store) = store_with_request(&identity("a"));
    let h = Host { room: Ok(None) };
    let before = queued(&store);
    store
        .transaction(|tx| {
            let mut tx = Failing {
                inner: tx,
                fails: "DELETE FROM auto_connections",
            };
            failed(approvals::approve(&h, &mut tx, "r1", None, &human()));
            Ok(())
        })
        .unwrap();
    assert_eq!(status(&store, "r1"), "pending");
    assert_eq!(queued(&store), before, "no Add kept");
}

/// The group service's failure is the approval's, as it gave it, and the
/// request stays pending.
#[test]
fn the_group_services_failure_is_passed_on() {
    let (_dir, store) = store_with_request(&identity("a"));
    for room in [
        Err(GroupError::Failed("no group".into())),
        Err(GroupError::Refused(ApiError::new(
            404,
            "not_found",
            "no such group",
        ))),
    ] {
        let h = Host { room: room.clone() };
        let got = store
            .transaction(|tx| Ok(approvals::testing::approve_join(&h, tx, "r1")))
            .unwrap();
        assert_eq!(got, Err(room.unwrap_err()));
        assert_eq!(status(&store, "r1"), "pending");
    }
}

/// A rejection the store can't read or write is its failure.
#[test]
fn a_rejection_the_store_fails_is_a_failure() {
    let (_dir, store) = store_with_request(&identity("a"));
    for fails in ["SELECT", "UPDATE approvals"] {
        store
            .transaction(|tx| {
                let mut tx = Failing { inner: tx, fails };
                failed(approvals::reject(&mut tx, "r1", &human()));
                Ok(())
            })
            .unwrap();
    }
    assert_eq!(status(&store, "r1"), "pending");
}

/// A rule withdrawn whose queued Add can't be failed: the request isn't put
/// back to the human, nor its connection ended, without it.
#[test]
fn a_withdrawal_whose_add_cant_be_failed_keeps_nothing() {
    let who = identity("a");
    let (_dir, store) = store_with_request(&who);
    store
        .transaction(|tx| {
            tx.execute(
                "INSERT INTO auto_connections (group_id, identity, rule, anchor, via, \
                 request_id, rule_hash, approved_at) \
                 VALUES ('g', ?, 'gone', 'pinned', 'join', 'r1', 'h', ?)",
                &[txt(&who), SqlValue::Integer(START)],
            )?;
            tx.execute(
                "UPDATE approvals SET status = 'approving' WHERE request_id = 'r1'",
                &[],
            )
            .map(drop)
        })
        .unwrap();
    let approval = store
        .transaction(|tx| invites::approval(&*tx, "r1"))
        .unwrap()
        .unwrap();
    let h = Host { room: Ok(None) };
    store
        .transaction(|tx| {
            let mut tx = Failing {
                inner: tx,
                fails: "UPDATE outbox",
            };
            failed(approvals::testing::rule_still_approves(
                &h, &mut tx, "g", &approval,
            ));
            Ok(())
        })
        .unwrap();
    assert_eq!(status(&store, "r1"), "approving");
    let ended = store
        .transaction(|tx| tx.query("SELECT ended_at FROM auto_connections", &[]))
        .unwrap();
    assert_eq!(ended, [[SqlValue::Null]]);
}

/// A connection approved while the clock was ahead, whose lifetime has been
/// counted before its Add: it is over, whatever its stored end says.
#[test]
fn a_lifetime_that_is_counted_ends_before_the_add() {
    let who = identity("a");
    let (_dir, store) = store_with_request(&who);
    let ahead = START + 400 * 86_400;
    let h = Host { room: Ok(None) };
    let approval = store
        .transaction(|tx| {
            tx.execute(
                "INSERT INTO auto_connections (group_id, identity, rule, anchor, via, \
                 request_id, rule_hash, approved_at, expires_at) \
                 VALUES ('g', ?, 'gone', 'pinned', 'join', 'r1', 'h', ?, ?)",
                &[
                    txt(&who),
                    SqlValue::Integer(ahead),
                    SqlValue::Integer(ahead + 3600),
                ],
            )?;
            running::pass(tx, START, 0)?;
            running::pass(tx, START, 0)?;
            running::pass(tx, START, 3600)?;
            invites::approval(&*tx, "r1")
        })
        .unwrap()
        .unwrap();
    let got = store
        .transaction(|tx| {
            Ok(approvals::testing::rule_still_approves(
                &h, tx, "g", &approval,
            ))
        })
        .unwrap();
    assert!(matches!(got, Err(GroupError::Refused(e)) if e.code == "lifetime"));
}

/// The outbox's intents read as `(payload.get("intent") or {}).get("type")`:
/// a falsy one is no removal; one that is truthy but no object is the
/// store's failure, as the Python's `.get` on it.
#[test]
fn a_queued_commits_intent_is_read_as_the_pythons() {
    let (_dir, store) = store_with_request(&identity("a"));
    let full = Host { room: Ok(Some(0)) };
    for (intent, removal) in [
        (json!(null), Some(false)),
        (json!(false), Some(false)),
        (json!(0), Some(false)),
        (json!(""), Some(false)),
        (json!([]), Some(false)),
        (json!({}), Some(false)),
        (json!({"type": "remove"}), Some(true)),
        (json!(true), None),
        (json!(1), None),
        (json!("remove"), None),
        (json!(["remove"]), None),
        (json!({"x": 1}), Some(false)),
    ] {
        let got = store
            .transaction(|tx| {
                tx.execute("DELETE FROM outbox", &[])?;
                tx.execute(
                    "INSERT INTO outbox (kind, group_id, payload, created_at) \
                     VALUES ('commit', 'g', ?, ?)",
                    &[
                        txt(&json!({"intent": intent}).to_string()),
                        SqlValue::Integer(START),
                    ],
                )?;
                Ok(approvals::testing::approve_join(&full, tx, "r1"))
            })
            .unwrap();
        match (removal, got) {
            (Some(true), Err(GroupError::Refused(e))) => assert_eq!(e.code, "removal_pending"),
            (Some(false), Err(GroupError::Refused(e))) => assert_eq!(e.code, "group_full"),
            // An unreadable row, named by where it is (never its value).
            (None, Err(GroupError::Failed(m))) => {
                assert_eq!(m, "unreadable row: outbox.payload intent", "{intent}");
            }
            (want, got) => panic!("{intent}: {want:?}, got {got:?}"),
        }
    }
}

/// A request whose identity isn't one can't be listed: an unreadable row,
/// named by where it is, never a request shown without its fingerprint.
#[test]
fn a_request_whose_identity_isnt_one_fails_the_list() {
    let (_dir, store) = store_with_request("ac:v0:not-a-key");
    let h = Host { room: Ok(None) };
    let got = store
        .transaction(|tx| Ok(approvals::join_approvals(&h, tx, "ac:v0:me", &human())))
        .unwrap();
    assert!(
        matches!(&got, Err(GroupError::Failed(m)) if m == "unreadable row: approvals.identity"),
        "{got:?}"
    );
}

/// A request under this runtime's own identity is listed with a warning, one
/// under any other without.
#[test]
fn a_request_under_the_own_identity_is_listed_with_a_warning() {
    let rng = agentconnect_core::Rng::for_test("approvals/own-identity");
    let who = agentconnect_core::Identity::generate(&rng).unwrap().id();
    let (_dir, store) = store_with_request(&who);
    let h = Host { room: Ok(None) };
    for (me, claims) in [(who.as_str(), Some("own_identity")), ("ac:v0:me", None)] {
        let listed = store
            .transaction(|tx| Ok(approvals::join_approvals(&h, tx, me, &human())))
            .unwrap()
            .unwrap();
        let [listed] = &listed[..] else {
            panic!("{listed:?}")
        };
        let listed = serde_json::Value::from(listed);
        assert_eq!(listed["identity"], who);
        assert_eq!(listed["claims"].as_str(), claims);
        assert_eq!(listed["warning"].is_string(), claims.is_some());
        // This request's stored bytes are no JoinRequest: no key to show.
        let key = listed.get("device_key");
        assert_eq!(key, claims.is_some().then_some(&serde_json::Value::Null));
    }
}
