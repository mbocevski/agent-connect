//! A processed group message's effects on the node, in one transaction
//! (MAR-389, N3b; `Engine._apply`, `_effects`, ADR-004): the host of
//! [`effects::effects`] over that transaction.
//!
//! The effects are recorded in one transaction of the runtime database
//! ([`Node::transact`]): what any piece defers runs only once it commits,
//! and is dropped if it rolls back.
//! The effects must not suspend (they touch the store and the core and emit
//! events, which are batched), so they are polled once inside the
//! transaction; one that suspends rolls it back (`_run_to_end`,
//! `BodySuspendedError`). The events they raise are recorded in the
//! transaction, under the message's `/apply` scope, and handed to the
//! events worker once it commits; the delivery workers are woken then.
//!
//! What the node doesn't run yet fails closed, each naming its port, so the
//! transaction rolls back and the message waits unacked: the floor
//! (porter3), a message the daemon keeps to itself
//! (`daemon_only`: introductions and succession votes, the implementer; the
//! SAS ceremony, porter3), the delivery and its decision, the audit, the
//! violations and the transcript (N3b), a hold (porter3), the loop guard
//! and what a commit, a removal or a leave proposal does to the groups
//! (porter2).

use std::cell::RefMut;
use std::future::Future;
use std::pin::pin;
use std::task::{Context, Poll, Waker};

use serde_json::Value;

use super::Node;
use super::inbound::not_ported;
use super::tx::InTx;
use crate::commit::own_confirmed_key;
use crate::effects::{self, Effects};
use crate::envelope;
use crate::forkwatch::{self, ForkHost};
use crate::inbound::{BoxFuture, Failure, Kind};
use crate::make::Made;
use crate::platform::{StorageError, Tx};
use crate::platform::{Timer, Transport};
use crate::policy::Decision;
use crate::pyjson::Json;
use crate::store::{MemberRow, inbox, kv, members, membership};

fn text<'a>(v: &'a Value, key: &str) -> &'a str {
    v.get(key).and_then(Value::as_str).unwrap_or_default()
}

/// Drive `future` to its end without suspending (`_run_to_end`): `None` if
/// it would suspend.
fn run_to_end<F: Future>(future: F) -> Option<F::Output> {
    let mut future = pin!(future);
    match future
        .as_mut()
        .poll(&mut Context::from_waker(Waker::noop()))
    {
        Poll::Ready(output) => Some(output),
        Poll::Pending => None,
    }
}

fn ready<'a, T: Send + 'a>(value: T) -> BoxFuture<'a, T> {
    Box::pin(async move { value })
}

/// One message's effects, over the transaction recording them.
struct Applying<'a, 't, T: Transport + 'static, M: Timer + 'static> {
    t: &'a InTx<'t, T, M>,
    group_id: &'a str,
    sender: &'a str,
    msg_id: &'a str,
}

impl<T: Transport + 'static, M: Timer + 'static> Effects for Applying<'_, '_, T, M> {
    fn record(
        &self,
        state: &str,
        delivery: Option<&Json>,
        hop: Option<u64>,
    ) -> Result<(), Failure> {
        let hop = hop.and_then(|h| i64::try_from(h).ok());
        let now = self.t.now_secs();
        self.t.stored(|tx| {
            inbox::record(
                tx,
                self.sender,
                self.msg_id,
                Some(self.group_id),
                state,
                now,
                delivery,
                hop,
            )
        })
    }

    fn emit<'a>(&'a self, kind: &'a str, data: Json) -> BoxFuture<'a, Result<(), Failure>> {
        ready(self.t.emit(Some(self.group_id), kind, None, &data))
    }

    fn bump_messages(&self) -> Result<(), Failure> {
        self.t
            .stored(|tx| membership::bump_messages(tx, self.group_id))
    }

    /// The fork watch hears the message's sender in its epoch
    /// (`forks.heard`), over the message's transaction: the watch's row and
    /// any `relay_misbehaviour` it raises commit with the effects. The
    /// mailbox is the core-verified MLS sender's, from the event, never the
    /// envelope's.
    fn heard<'a>(
        &'a self,
        mailbox_id: &'a str,
        epoch: u64,
        replayed: bool,
    ) -> BoxFuture<'a, Result<(), Failure>> {
        let mut forks = Forks {
            t: self.t,
            tx: self.t.lend(),
            mailbox: self.t.node.mailbox(),
        };
        let heard = forkwatch::heard(&mut forks, self.group_id, mailbox_id, epoch, replayed)
            .map_err(|e| fork_failure(self.group_id, &e));
        ready(heard)
    }

    /// Never answered "not the daemon's" until each kind's port lands: an
    /// introduction or a succession vote (the implementer), a SAS ceremony
    /// message (porter3) must never reach an adapter.
    fn daemon_only(&self, _: &Value) -> Result<bool, Failure> {
        Err(not_ported("daemon_only: introductions, succession, SAS"))
    }

    /// The delivery and its decision (`Safety::admit`): N3b.
    fn make_delivery(&self, _: &Value, _: bool) -> Result<Made, Failure> {
        Err(not_ported("MAR-389 N3b"))
    }

    /// The audit: N3b.
    fn audit(&self, _: &str, _: &str, _: usize, _: &Decision) -> Result<(), Failure> {
        Err(not_ported("MAR-389 N3b"))
    }

    /// Asked only once a delivery was made, which waits for its port; 0
    /// until then, so the loop guard (also waiting) would trip on any hop.
    fn max_turns(&self) -> u64 {
        0
    }

    /// The loop guard: porter2.
    fn loop_guard<'a>(&'a self, _: &'a str, _: u64) -> BoxFuture<'a, Result<(), Failure>> {
        ready(Err(not_ported("loop guard: porter2")))
    }

    /// Asked only once a delivery was made, which waits for its port.
    fn floor_grant(&self, _: &Value) -> Option<Value> {
        None
    }

    /// The floor: porter3.
    fn accept_floor<'a>(&'a self, _: &'a Value, _: Value) -> BoxFuture<'a, Result<(), Failure>> {
        ready(Err(not_ported("floor: porter3")))
    }

    /// The violations: N3b.
    fn violation(&self, _: &str, _: &str) -> Result<Option<Json>, Failure> {
        Err(not_ported("MAR-389 N3b"))
    }

    /// A hold: porter3.
    fn hold<'a>(&'a self, _: &'a Json, _: usize) -> BoxFuture<'a, Result<(), Failure>> {
        ready(Err(not_ported("holds: porter3")))
    }

    /// The transcript: N3b.
    fn transcribe(&self, _: &str, _: &Json) -> Result<(), Failure> {
        Err(not_ported("MAR-389 N3b"))
    }

    fn defer_wake(&self) {
        self.t.wake_delivery();
    }

    /// `close_pending/{group}` is the message's id until the human answers.
    fn close_pending(&self) -> Result<(), Failure> {
        let key = format!("close_pending/{}", self.group_id);
        self.t.stored(|tx| kv::set(tx, &key, self.msg_id))
    }

    fn own_confirmed(&self) -> Result<(), Failure> {
        let key = own_confirmed_key(self.group_id);
        self.t.stored(|tx| kv::set(tx, &key, self.msg_id))
    }

    /// What a commit does to the group: porter2.
    fn after_commit<'a>(&'a self, _: &'a Value, _: bool) -> BoxFuture<'a, Result<(), Failure>> {
        ready(Err(not_ported("groups: porter2")))
    }

    /// This instance's removal: porter2.
    fn removed<'a>(&'a self, _: &'a Value) -> BoxFuture<'a, Result<(), Failure>> {
        ready(Err(not_ported("groups: porter2")))
    }

    /// A leave proposal: porter2.
    fn leave_proposed<'a>(&'a self, _: &'a Value) -> BoxFuture<'a, Result<(), Failure>> {
        ready(Err(not_ported("groups: porter2")))
    }
}

/// The fork watch's host over the message's transaction, lent whole.
struct Forks<'b, 'a, T: Transport + 'static, M: Timer + 'static> {
    t: &'b InTx<'a, T, M>,
    tx: RefMut<'b, &'a mut dyn Tx>,
    mailbox: String,
}

impl<T: Transport + 'static, M: Timer + 'static> ForkHost for Forks<'_, '_, T, M> {
    fn tx(&mut self) -> &mut dyn Tx {
        &mut **self.tx
    }

    fn now(&self) -> i64 {
        self.t.now_secs()
    }

    fn mailbox(&self) -> &str {
        &self.mailbox
    }

    fn drained(&self) -> bool {
        self.t.node.link_drained()
    }

    fn members(&mut self, group_id: &str) -> Result<Vec<MemberRow>, forkwatch::Error> {
        members::of(&**self.tx, group_id).map_err(forkwatch::Error::Storage)
    }

    fn emit(
        &mut self,
        group_id: &str,
        kind: &str,
        cause: &str,
        data: Json,
    ) -> Result<(), forkwatch::Error> {
        self.t
            .emit_with(&mut **self.tx, Some(group_id), kind, Some(cause), &data)
            .map_err(|f| forkwatch::Error::Storage(StorageError::Backend(f.reason)))
    }
}

/// What a fork watch failure means for the message: a store failure is
/// retried; a stored watch that isn't the Python's shape fails the message
/// alone (never read as no watch).
fn fork_failure(group_id: &str, e: &forkwatch::Error) -> Failure {
    Failure {
        kind: if e.transient() {
            Kind::Transient
        } else {
            Kind::Fails
        },
        group_id: Some(group_id.to_owned()),
        reason: if e.transient() {
            "StorageError".into()
        } else {
            "ForkWatchState".into()
        },
    }
}

impl<T: Transport + 'static, M: Timer + 'static> Node<T, M> {
    /// `_apply` of a message's effects: `body` in one transaction, under
    /// the message's `/apply` scope; `None` from it (the effects would
    /// suspend) rolls it back (`BodySuspendedError`).
    fn apply(
        &self,
        path: &str,
        env: &Value,
        body: impl FnOnce(&Applying<'_, '_, T, M>) -> Option<Result<String, Failure>>,
    ) -> Result<String, Failure> {
        let (group_id, sender, msg_id) = (
            text(env, "group_id"),
            text(env, "sender"),
            text(env, "msg_id"),
        );
        let scope = format!("{}/apply", envelope::journal_key(sender, msg_id));
        self.transact(Some(&scope), |t| {
            let applying = Applying {
                t,
                group_id,
                sender,
                msg_id,
            };
            body(&applying).unwrap_or_else(|| {
                tracing::error!(path, "transaction_body_suspended");
                Err(Failure {
                    kind: Kind::Fails,
                    group_id: Some(group_id.to_owned()),
                    reason: "BodySuspendedError".into(),
                })
            })
        })
    }

    /// A message's effects (`_effects`) in one transaction (`_apply`).
    pub(super) fn apply_effects(
        &self,
        path: &str,
        env: &Value,
        event: &Value,
    ) -> Result<String, Failure> {
        let size = super::event::plaintext(event).len();
        self.apply(path, env, |applying| {
            run_to_end(effects::effects(applying, env, event, size))
        })
    }

    /// A message whose group is no longer active: recorded dropped, in its
    /// own transaction (`_finish`'s `dropped`).
    pub(super) fn apply_dropped(&self, path: &str, env: &Value) -> Result<String, Failure> {
        self.apply(path, env, |applying| {
            Some(
                applying
                    .record("dropped", None, None)
                    .map(|()| "dropped".to_owned()),
            )
        })
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;
    use std::sync::Arc;
    use std::time::Duration;

    use serde_json::json;
    use sha2::{Digest, Sha256};

    use super::*;
    use crate::config::Config;
    use crate::data_dir::{DAEMON_DB, DB_KEY, MLS_DB};
    use crate::emit;
    use crate::identity::Seeded;
    use crate::node::Options;
    use crate::platform::Storage as _;
    use crate::platform::{
        Clock, FakeClock, KeyStore, MemoryKeyStore, NativeTransport, SqlValue, TokioTimer,
    };

    type Native = Node<NativeTransport, TokioTimer>;

    /// A node over a copy of the Python runtime's data directory
    /// (`testdata/data-dir/`); its group's id.
    fn node() -> (tempfile::TempDir, Native, String) {
        let testdata = Path::new(env!("CARGO_MANIFEST_DIR")).join("../testdata");
        let expected: Value =
            serde_json::from_str(&std::fs::read_to_string(testdata.join("data-dir.json")).unwrap())
                .unwrap();
        let dir = tempfile::tempdir().unwrap();
        for name in [MLS_DB, DAEMON_DB] {
            std::fs::copy(testdata.join("data-dir").join(name), dir.path().join(name)).unwrap();
        }
        let keys = MemoryKeyStore::new();
        keys.put(
            DB_KEY,
            &Sha256::digest(b"agentconnect/test/data-dir-db-key"),
        )
        .unwrap();
        let mut cfg = Config::from_tables(
            &serde_json::Map::new(),
            false,
            Path::new("/c/config.toml"),
            &std::collections::BTreeMap::new(),
        )
        .unwrap();
        cfg.data_dir = dir.path().to_owned();
        cfg.relay_url = "ws://127.0.0.1:9".into();
        cfg.relay_host = "relay.test".into();
        let clock: Arc<dyn Clock> = Arc::new(FakeClock::new(Duration::from_hours(482_136)));
        let node = Node::open(
            &cfg,
            &keys,
            clock,
            Arc::new(TokioTimer),
            Arc::new(NativeTransport::new().unwrap()),
            Options {
                testing: Some(Seeded::new(expected["seed"].as_u64().unwrap())),
                ..Options::default()
            },
        )
        .unwrap();
        (dir, node, expected["group_id"].as_str().unwrap().to_owned())
    }

    fn query(node: &Native, sql: &str) -> Vec<Vec<SqlValue>> {
        node.databases()
            .unwrap()
            .store()
            .transaction(|tx| tx.query(sql, &[]))
            .unwrap()
    }

    fn env(group: &str, msg_id: &str) -> Value {
        json!({"group_id": group, "sender": "mb-peer", "msg_id": msg_id})
    }

    /// What the effects record commits together, and only then are the
    /// events handed on and the delivery workers woken.
    #[tokio::test]
    async fn what_the_effects_record_commits_then_is_handed_on() {
        let (_dir, node, group) = node();
        let (wakes, notified) = (node.event_wakes(), node.delivery_wakes());
        let state = node
            .apply("receive", &env(&group, "m-1"), |a| {
                let reason = Json::Object(vec![("reason".into(), Json::String("r".into()))]);
                Some(
                    run_to_end(a.emit("relay_misbehaviour", reason))
                        .unwrap()
                        .and_then(|()| a.close_pending())
                        .and_then(|()| a.own_confirmed())
                        .and_then(|()| a.record("pending", None, Some(1)))
                        .map(|()| {
                            a.defer_wake();
                            "pending".to_owned()
                        }),
                )
            })
            .unwrap();
        assert_eq!(state, "pending");
        assert_eq!(
            query(&node, "SELECT sender, msg_id, state, hop FROM inbox"),
            [vec![
                SqlValue::Text("mb-peer".into()),
                SqlValue::Text("m-1".into()),
                SqlValue::Text("pending".into()),
                SqlValue::Integer(1),
            ]]
        );
        assert_eq!(
            query(
                &node,
                "SELECT key, value FROM kv WHERE key LIKE 'close_pending/%' \
                 OR key LIKE 'own-commit-confirmed/%' ORDER BY key"
            ),
            [
                vec![
                    SqlValue::Text(format!("close_pending/{group}")),
                    SqlValue::Text("m-1".into())
                ],
                vec![
                    SqlValue::Text(format!("own-commit-confirmed/{group}")),
                    SqlValue::Text("m-1".into())
                ],
            ]
        );
        // Its event, under the message's /apply scope, then handed on.
        let event = query(
            &node,
            "SELECT type, event_id FROM events WHERE type = 'relay_misbehaviour'",
        );
        let mut causes = emit::Causes::default();
        causes.enter(&format!(
            "{}/apply",
            envelope::journal_key("mb-peer", "m-1")
        ));
        let reason = Json::Object(vec![("reason".into(), Json::String("r".into()))]);
        let id = emit::event_id(
            Some(&group),
            "relay_misbehaviour",
            None,
            &reason,
            &mut causes,
            &agentconnect_core::rng::Rng::for_test("unused"),
        )
        .unwrap();
        assert_eq!(
            event,
            [vec![
                SqlValue::Text("relay_misbehaviour".into()),
                SqlValue::Text(id)
            ]]
        );
        assert_eq!(
            node.event_wakes(),
            wakes + 2,
            "the events worker is told when it is recorded, and when handed on"
        );
        assert_eq!(
            node.delivery_wakes(),
            notified + 1,
            "the delivery workers wake"
        );
    }

    /// Nothing deferred, nobody woken; an event of a group hidden from the
    /// agent is the human's, read in the same transaction.
    #[tokio::test]
    async fn a_hidden_groups_event_is_the_humans_and_nothing_deferred_wakes_nobody() {
        let (_dir, node, group) = node();
        let notified = node.delivery_wakes();
        node.databases()
            .unwrap()
            .store()
            .transaction(|tx| tx.execute("UPDATE groups SET hidden = 1", &[]).map(drop))
            .unwrap();
        node.apply("receive", &env(&group, "m-4"), |a| {
            let reason = Json::Object(vec![("reason".into(), Json::String("h".into()))]);
            Some(
                run_to_end(a.emit("relay_misbehaviour", reason))
                    .unwrap()
                    .map(|()| "done".into()),
            )
        })
        .unwrap();
        assert_eq!(node.delivery_wakes(), notified, "nothing deferred");
        assert_eq!(
            query(
                &node,
                r#"SELECT agent_seq IS NULL, notified FROM events WHERE data = '{"reason": "h"}'"#
            ),
            [vec![SqlValue::Integer(1), SqlValue::Integer(1)]]
        );
    }

    /// A host that asks for the transaction whole borrows it ([`InTx::lend`])
    /// and raises events through it ([`InTx::emit_with`]): they commit with
    /// what it wrote, and roll back with it.
    #[tokio::test]
    async fn events_raised_through_a_lent_transaction_follow_it() {
        let (_dir, node, group) = node();
        let reason = Json::Object(vec![("reason".into(), Json::String("lent".into()))]);
        let raise = |t: &InTx<'_, NativeTransport, TokioTimer>, key: &str| {
            let mut tx = t.lend();
            kv::set(&mut **tx, key, "v").unwrap();
            t.emit_with(
                &mut **tx,
                Some(&group),
                "relay_misbehaviour",
                Some(key),
                &reason,
            )
        };
        let wakes = node.event_wakes();
        node.transact(None, |t| raise(t, "lent/kept")).unwrap();
        let failed = node
            .transact(None, |t| {
                raise(t, "lent/rolled-back")?;
                Err::<(), _>(not_ported("test"))
            })
            .unwrap_err();
        assert_eq!(failed.reason, "not_ported");
        assert_eq!(
            query(&node, "SELECT key FROM kv WHERE key LIKE 'lent/%'"),
            [vec![SqlValue::Text("lent/kept".into())]]
        );
        // Its id from the cause given (`Engine._record`).
        let id = emit::event_id(
            Some(&group),
            "relay_misbehaviour",
            Some("lent/kept"),
            &reason,
            &mut emit::Causes::default(),
            &agentconnect_core::rng::Rng::for_test("unused"),
        )
        .unwrap();
        assert_eq!(
            query(
                &node,
                r#"SELECT event_id FROM events WHERE data = '{"reason": "lent"}'"#
            ),
            [vec![SqlValue::Text(id)]]
        );
        assert_eq!(
            node.event_wakes(),
            wakes + 3,
            "recorded twice, handed on once"
        );
    }

    /// The fork watch hears a message's sender over its transaction: a
    /// survivor heard in the watched epoch leaves the watch, committed with
    /// the effects; a stored watch that isn't the Python's shape fails the
    /// message alone, never read as no watch.
    #[tokio::test]
    async fn the_fork_watch_hears_over_the_messages_transaction() {
        let (_dir, node, group) = node();
        let watch = |text: &str| {
            node.databases()
                .unwrap()
                .store()
                .transaction(|tx| kv::set(tx, &forkwatch::key(&group), text))
                .unwrap();
        };
        watch(
            r#"{"alerted": false, "epoch": 1, "since": 0, "survivors": {"mb-a": null, "mb-b": null}}"#,
        );
        node.apply("receive", &env(&group, "m-1"), |a| {
            Some(
                run_to_end(a.heard("mb-a", 1, false))
                    .unwrap()
                    .map(|()| "done".into()),
            )
        })
        .unwrap();
        assert_eq!(
            query(&node, "SELECT value FROM kv WHERE key LIKE 'fork-watch/%'"),
            [vec![SqlValue::Text(
                r#"{"alerted": false, "epoch": 1, "since": 0, "survivors": {"mb-b": null}}"#.into()
            )]]
        );
        watch("{}");
        let failed = node
            .apply("receive", &env(&group, "m-2"), |a| {
                Some(
                    run_to_end(a.heard("mb-b", 1, false))
                        .unwrap()
                        .map(|()| "done".into()),
                )
            })
            .unwrap_err();
        assert_eq!(failed.kind, Kind::Fails);
        assert_eq!(failed.reason, "ForkWatchState");
    }

    /// A failure, or a body that would suspend, rolls the whole of it back:
    /// nothing it recorded is kept, and nothing is handed on.
    #[tokio::test]
    async fn a_failed_or_suspended_body_rolls_back() {
        let (_dir, node, group) = node();
        let notified = node.delivery_wakes();
        let failed = node
            .apply("receive", &env(&group, "m-2"), |a| {
                a.record("done", None, None).unwrap();
                a.defer_wake();
                Some(Err(not_ported("test")))
            })
            .unwrap_err();
        assert_eq!(failed.kind, Kind::WaitsUnbounded);
        let suspended = node
            .apply("receive", &env(&group, "m-3"), |a| {
                a.record("done", None, None).unwrap();
                run_to_end(std::future::pending::<Result<String, Failure>>())
            })
            .unwrap_err();
        assert_eq!(suspended.kind, Kind::Fails);
        assert_eq!(suspended.reason, "BodySuspendedError");
        assert_eq!(
            query(&node, "SELECT COUNT(*) FROM inbox"),
            [vec![SqlValue::Integer(0)]]
        );
        assert_eq!(node.delivery_wakes(), notified, "nobody woken");
    }
}
