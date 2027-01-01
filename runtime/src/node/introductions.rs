//! The introductions' host on the node (ADR-007 Decision 5):
//! what a received `control.introduction` needs, over the transaction of
//! the message's effects.
//!
//! The receive side is the node's: the members and the group's status read
//! from the transaction, the events the introductions tell the human
//! recorded through it and handed on once it commits, the audit row of a
//! dropped introduction written in it. So is the sending side, over the
//! local API route's transaction: the group to send to, the core's signed
//! introduction, the inner message with its `seq`, and the queued message,
//! the outbox woken once it commits.
//! Whether the group is stale is freshness's, read on the same
//! transaction. What isn't ported yet is a seam: the check that the
//! standing rules count (the start-up isolation check). A seam
//! records which port it hit ([`IntroHost::seam`]) and fails, so the
//! transaction rolls back and the message or route waits for that port.
//! Until the standing rules count here (the start-up isolation check, which
//! the node doesn't hold yet), they count for nothing.

use std::cell::Cell;
use std::sync::PoisonError;

use serde_json::Value;

use super::tx::InTx;
use crate::admissions::Instance;
use crate::errors::ApiError;
use crate::groups::GroupError;
use agentconnect_core::introduction::Origin;

use crate::introductions::{DecidingHost, IntroductionsHost, Member};
use crate::platform::{StorageError, Timer, Transport, Tx};
use crate::pyjson::Json;
use crate::store::policy::{AuditRow, audit_add};
use crate::store::{admissions, groups, kv, members, outbox};

/// The introductions' host over a message's transaction.
pub(super) struct IntroHost<'b, 'a, T: Transport + 'static, M: Timer + 'static> {
    t: &'b InTx<'a, T, M>,
    seam: Cell<Option<&'static str>>,
    /// A store failure building an inner message, for the queueing after
    /// it ([`IntroductionsHost::enqueue_app`]).
    failed: Cell<Option<StorageError>>,
}

impl<'b, 'a, T: Transport + 'static, M: Timer + 'static> IntroHost<'b, 'a, T, M> {
    pub(super) fn new(t: &'b InTx<'a, T, M>) -> Self {
        Self {
            t,
            seam: Cell::new(None),
            failed: Cell::new(None),
        }
    }

    /// The port a seam hit, if one did: the first one.
    pub(super) fn seam(&self) -> Option<&'static str> {
        self.seam.get()
    }

    fn fail(&self, e: StorageError) {
        let first = self.failed.take().unwrap_or(e);
        self.failed.set(Some(first));
    }

    /// The id the random source gave, or none ([`IntroHost::no_msg_id`]).
    pub(super) fn msg_id_of(&self, id: Option<String>) -> String {
        id.unwrap_or_else(|| self.no_msg_id())
    }

    /// The random source failed for a message id: noted, so the queueing
    /// fails and the empty id is never sent.
    pub(super) fn no_msg_id(&self) -> String {
        self.fail(StorageError::Backend(
            "no randomness for a message id".into(),
        ));
        String::new()
    }
}

/// `str()` of a stored instance's `instance_id`, as the Python reads it.
pub(super) fn instance_id(instance: &Value) -> String {
    match instance.get("instance_id") {
        None | Some(Value::Null) => "None".into(),
        Some(Value::String(s)) => s.clone(),
        Some(other) => other.to_string(),
    }
}

impl<T: Transport + 'static, M: Timer + 'static> DecidingHost for IntroHost<'_, '_, T, M> {
    fn now(&self) -> i64 {
        self.t.now_secs()
    }

    fn me(&self) -> String {
        self.t.node.me()
    }

    /// The standing rules count only once the start-up isolation check
    /// found the separate-OS-user mode ([`Node::set_isolation`](super::Node::set_isolation)).
    fn rules_active(&self) -> bool {
        self.t.node.isolation().rules_active
    }

    fn members(&self, tx: &dyn Tx, group_id: &str) -> Result<Vec<Member>, StorageError> {
        Ok(members::of(tx, group_id)?
            .into_iter()
            .map(|m| Member {
                identity: m.identity,
                instances: m.instances.iter().map(instance_id).collect(),
            })
            .collect())
    }

    fn confirmed(
        &self,
        tx: &dyn Tx,
        group_id: &str,
        instance: &Instance,
    ) -> Result<bool, StorageError> {
        Ok(admissions::load(tx, group_id)?.confirmed(instance))
    }

    fn group_status(&self, tx: &dyn Tx, group_id: &str) -> Result<Option<String>, StorageError> {
        Ok(groups::get(tx, group_id)?.map(|g| g.status))
    }

    /// Recorded in the transaction and handed on once it commits: nothing
    /// is left for `notify_soon`.
    fn told(
        &self,
        tx: &mut dyn Tx,
        kind: &str,
        cause: &str,
        data: &Json,
    ) -> Result<Option<Json>, StorageError> {
        self.t
            .emit_with(tx, None, kind, Some(cause), data)
            .map_err(|f| StorageError::Backend(f.reason))?;
        Ok(None)
    }

    fn notify_soon(&self, _: Vec<Json>) {}
}

impl<T: Transport + 'static, M: Timer + 'static> IntroductionsHost for IntroHost<'_, '_, T, M> {
    /// The dropped introduction's audit row (`SafetyPolicy.audit`), with
    /// its trims, in the message's transaction.
    fn audit_drop(
        &self,
        tx: &mut dyn Tx,
        group_id: &str,
        sender: &str,
        reason: &str,
    ) -> Result<(), StorageError> {
        let row = AuditRow {
            group_id,
            at: self.t.now_secs(),
            direction: "in",
            sender,
            msg_id: "",
            kind: "control.introduction",
            size: 0,
            decision: "drop",
            reason,
            names: None,
        };
        audit_add(tx, &row, self.t.node.kept.audit)
    }

    /// `Engine._refuse_if_ending(held=True)`: an active group, unless
    /// everyone it would reach is a connection that is ending.
    fn refuse_if_ending(&self, group_id: &str) -> Result<(), ApiError> {
        let tx = self.t.lend();
        match crate::groups::refuse_if_ending(&**tx, group_id, true) {
            Ok(_) => Ok(()),
            Err(GroupError::Refused(e)) => Err(e),
            Err(_) => Err(ApiError::new(500, "internal", "internal error")),
        }
    }

    /// `Freshness.is_stale`, on the route's transaction: a group whose
    /// freshness can't be read is stale, never fresh.
    fn is_stale(&self, group_id: &str) -> bool {
        let tx = self.t.lend();
        self.t.node.is_stale_in(&**tx, group_id)
    }

    fn require_rules_active(&self) -> Result<(), ApiError> {
        if self.rules_active() {
            return Ok(());
        }
        Err(ApiError::new(
            409,
            "needs_isolation",
            crate::rules::NEEDS_ISOLATION,
        ))
    }

    /// The core's signed introduction (`client.create_introduction`), as
    /// its JSON.
    fn create_introduction(
        &self,
        group_id: &[u8],
        recipient: &str,
        introduced: &str,
        issued_at: u64,
        lifetime_secs: u64,
        origin: Origin,
    ) -> Result<Vec<u8>, String> {
        let gid: [u8; 16] = group_id
            .try_into()
            .map_err(|_| "group id: 16 bytes".to_owned())?;
        let databases = self.t.node.databases().ok_or("stopped")?;
        let client = databases
            .client()
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        client
            .create_introduction(
                &gid,
                recipient,
                introduced,
                issued_at,
                lifetime_secs,
                origin,
            )
            .map(|intro| intro.to_json())
            // Its kind only: the core's text may quote what it was given,
            // and the answer may be the agent's.
            .map_err(|e| e.kind().as_str().to_owned())
    }

    /// The inner message (`Engine.inner`): its `seq` the next per-instance
    /// one, persisted (`Store.next_seq`). A store failure fails the queueing
    /// that follows ([`IntroHost::enqueue_app`]).
    fn inner(&self, kind: &str, body: &Json, to: &[String], origin: &str, hop: i64) -> Json {
        let seq = {
            let mut tx = self.t.lend();
            crate::store::savepoint(&mut **tx, |tx| {
                let n = kv::get(tx, "inner_seq")?
                    .and_then(|s| s.parse::<i64>().ok())
                    .unwrap_or(0)
                    + 1;
                kv::set(tx, "inner_seq", &n.to_string())?;
                Ok::<_, StorageError>(n)
            })
        };
        let seq = seq.unwrap_or_else(|e| {
            self.fail(e);
            0
        });
        let text = |s: &str| Json::String(s.to_owned());
        Json::Object(vec![
            ("v".into(), Json::Number(0.into())),
            ("seq".into(), Json::Number(seq.into())),
            ("sender".into(), text(&self.t.node.me())),
            (
                "instance_id".into(),
                text(&format!("{:016x}", self.t.node.instance().instance_id())),
            ),
            (
                "to".into(),
                Json::Array(to.iter().map(|s| text(s)).collect()),
            ),
            ("hop".into(), Json::Number(hop.into())),
            ("origin".into(), text(origin)),
            ("kind".into(), text(kind)),
            ("body".into(), body.clone()),
        ])
    }

    /// A failure of the random source fails the queueing that follows
    /// ([`IntroHost::enqueue_app`]): nothing is queued under a fixed id.
    fn msg_id(&self) -> String {
        self.msg_id_of(self.t.node.try_new_msg_id())
    }

    /// Queue the message (`Engine._enqueue("app", …)`) and wake the outbox
    /// once the transaction commits. Fails if building its inner message
    /// failed.
    fn enqueue_app(
        &self,
        tx: &mut dyn Tx,
        group_id: &str,
        inner: &Json,
        msg_id: &str,
    ) -> Result<(), StorageError> {
        if let Some(e) = self.failed.take() {
            return Err(e);
        }
        let payload = Json::Object(vec![
            ("inner".into(), inner.clone()),
            ("msg_id".into(), Json::String(msg_id.to_owned())),
        ]);
        outbox::enqueue(tx, "app", Some(group_id), &payload, self.t.now_secs())?;
        self.t.wake_outbox();
        Ok(())
    }

    /// `f` in a savepoint of the route's transaction, as the Python's nested
    /// `store.tx()` is: what it wrote goes if it fails.
    fn transaction(
        &self,
        f: &mut dyn FnMut(&mut dyn Tx) -> Result<(), StorageError>,
    ) -> Result<(), StorageError> {
        let mut tx = self.t.lend();
        crate::store::savepoint(&mut **tx, |tx| f(tx))
    }
}

#[cfg(test)]
mod tests {
    use crate::node::test_support::node;

    /// Whether a group is stale is read on the transaction, not a seam: a
    /// host that asked names no port.
    #[tokio::test(flavor = "current_thread")]
    async fn asking_whether_a_group_is_stale_names_no_seam() {
        use crate::introductions::IntroductionsHost;
        let (_dir, node, group) = node();
        let (stale, named) = node
            .transact(None, |t| {
                let host = super::IntroHost::new(t);
                Ok((host.is_stale(&group), host.seam()))
            })
            .unwrap();
        assert!(!stale);
        assert_eq!(named, None);
        node.stop().await;
    }

    /// A flood from one introducer writes one audit row an hour: none in the
    /// hour's last second, one again once the hour is over.
    #[tokio::test(flavor = "current_thread")]
    async fn a_flood_is_audited_once_an_hour() {
        use std::sync::Arc;
        use std::time::Duration;

        use agentconnect_core::clock::FakeClock;

        use crate::introductions::{INTRODUCTIONS_PER_MINUTE, Introductions, Sender};
        use crate::node::test_support::{node_on, query};
        use crate::platform::TokioTimer;
        use crate::pyjson::Json;

        let clock = Arc::new(FakeClock::new(Duration::from_hours(482_136)));
        let (_dir, node, group) = node_on(Arc::clone(&clock), Arc::new(TokioTimer));
        let sender = Sender {
            identity: "ac:v0:flooding".to_owned(),
            instance_id_hex: "0000000000000000".to_owned(),
            signature_key: None,
        };
        let mut taken = Introductions::new();
        for (wait, rows) in [(0, 1), (3599, 1), (1, 2)] {
            clock.advance(Duration::from_secs(wait));
            node.transact(None, |t| {
                let host = super::IntroHost::new(t);
                let mut tx = t.lend();
                for _ in 0..=INTRODUCTIONS_PER_MINUTE {
                    taken
                        .on_message(&host, &mut **tx, &group, &sender, &Json::Null)
                        .unwrap();
                }
                Ok(())
            })
            .unwrap();
            let audited = query(
                &node,
                "SELECT at FROM audit WHERE reason = 'introduction:rate_limited'",
            );
            assert_eq!(audited.len(), rows, "{wait} s later");
        }
        node.stop().await;
    }

    /// The core's refusal of an introduction reaches the answer by its kind
    /// alone, never the core's text, which may quote what it was given.
    #[tokio::test(flavor = "current_thread")]
    async fn a_core_refusal_is_told_by_its_kind() {
        use agentconnect_core::encoding::b64_decode;

        use super::Origin;
        use crate::introductions::IntroductionsHost;
        let (_dir, node, group) = node();
        let gid = b64_decode(&group, "group_id").unwrap();
        let me = node.me();
        let refused = node
            .transact(None, |t| {
                let host = super::IntroHost::new(t);
                Ok(host.create_introduction(&gid, &me, "not an identity", 0, 3600, Origin::Human))
            })
            .unwrap()
            .unwrap_err();
        assert_eq!(refused, "malformed");
        node.stop().await;
    }
}
