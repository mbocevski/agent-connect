//! The services' hosts on the node, for the local API's routes (ADR-011
//! §3): over the route's one transaction ([`InTx`]), so what a route writes,
//! the events it raises and what it wakes are kept or dropped together.
//!
//! What a host method needs and isn't ported yet is a seam: it records which
//! port it hit (the first one), and fails, so the route rolls back whole and
//! answers `501 not_ported` naming the port. A seam fails only where the
//! Python method would do more than the store's part: each one's doc names
//! the store state that makes it so.

use std::cell::{Cell, RefMut};
use std::collections::BTreeSet;

use serde_json::Value;

use super::super::Node;
use super::super::tx::InTx;
use crate::introductions::{self, Leaf as IntroLeaf};
use crate::platform::{StorageError, Timer, Transport, Tx};
use crate::pyjson::Json;
use crate::rules::RulesHost;
use crate::rules::connections::{
    self, Audit, ConnectionsHost, Instance, JoinApproval, Leaf, Member,
};
use crate::rules::revoke::{QueuedRemoval, RevokeHost};
use crate::store::introductions::{self as intro_store, Void};
use crate::store::policy::{self, AuditKeep, AuditRow};
use crate::store::trust::AutoConnection;
use crate::store::{invites, knocks, kv, members, outbox};
use crate::trust::Introduced;

/// The knock service's (`Knocks.add_failed`): ending a knock's approval
/// before its Add builds its group's deletion and tells the human.
pub(super) const KNOCKS: &str = "knocks: porter";
/// The delivery path's (`Engine._drop_if_ending` and the adapters' kept
/// deliveries).
pub(super) const DELIVERIES: &str = "deliveries: porter2";
/// The send path's (`Engine._queue_card`).
pub(super) const CARD: &str = "agent card: porter2";

fn failure(e: &crate::inbound::Failure) -> StorageError {
    StorageError::Backend(e.reason.clone())
}

/// A limit of the config's policy (`Config::policy_limits`).
fn limit<T: Transport + 'static, M: Timer + 'static>(node: &Node<T, M>, name: &str) -> i64 {
    node.policy_limit(name)
}

/// The audit's limits ([`Node::audit_keep`]).
pub(in crate::node) fn audit_keep<T: Transport + 'static, M: Timer + 'static>(
    node: &Node<T, M>,
) -> AuditKeep {
    node.audit_keep()
}

/// The connection and revoke paths' host over a route's transaction.
pub(super) struct ApiHost<'b, 'a, T: Transport + 'static, M: Timer + 'static> {
    pub(super) t: &'b InTx<'a, T, M>,
    seam: Cell<Option<&'static str>>,
}

impl<'b, 'a, T: Transport + 'static, M: Timer + 'static> ApiHost<'b, 'a, T, M> {
    pub(super) fn new(t: &'b InTx<'a, T, M>) -> Self {
        Self {
            t,
            seam: Cell::new(None),
        }
    }

    /// The port a seam hit, if one did: the first one.
    pub(super) fn seam(&self) -> Option<&'static str> {
        self.seam.get()
    }

    pub(super) fn hit(&self, port: &'static str) -> StorageError {
        if self.seam.get().is_none() {
            self.seam.set(Some(port));
        }
        StorageError::Backend(format!("not_ported: {port}"))
    }
}

/// `str()` of a stored instance's field, as the Python reads it.
fn field(instance: &Value, key: &str) -> Option<String> {
    match instance.get(key) {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) => Some(s.clone()),
        Some(other) => Some(other.to_string()),
    }
}

impl<T: Transport + 'static, M: Timer + 'static> ConnectionsHost for ApiHost<'_, '_, T, M> {
    fn now(&self) -> i64 {
        self.t.now_secs()
    }

    /// The route's transaction: a service's `with store.tx()` inside it is
    /// the route's, as the Python's nests.
    fn transaction(
        &self,
        f: &mut dyn FnMut(&mut dyn Tx) -> Result<(), StorageError>,
    ) -> Result<(), StorageError> {
        let mut tx = self.t.lend();
        f(&mut **tx)
    }

    fn members(&self, tx: &dyn Tx, group_id: &str) -> Result<Vec<Member>, StorageError> {
        Ok(members::of(tx, group_id)?
            .into_iter()
            .map(|m| Member {
                identity: m.identity,
                verified: m.verified,
                instances: m
                    .instances
                    .iter()
                    .map(|i| Instance {
                        instance_id: field(i, "instance_id").unwrap_or_else(|| "None".into()),
                        mailbox_id: field(i, "mailbox_id"),
                    })
                    .collect(),
            })
            .collect())
    }

    fn approval(
        &self,
        tx: &dyn Tx,
        request_id: &str,
    ) -> Result<Option<JoinApproval>, StorageError> {
        Ok(invites::approval(tx, request_id)?.map(|a| JoinApproval {
            status: a.status,
            instance_id: a.instance_id,
            invite_id: Some(a.invite_id),
        }))
    }

    fn set_approval_status(
        &self,
        tx: &mut dyn Tx,
        request_id: &str,
        status: &str,
    ) -> Result<(), StorageError> {
        invites::set_approval_status(tx, request_id, status)
    }

    fn fail_queued_add(&self, tx: &mut dyn Tx, request_id: &str) -> Result<(), StorageError> {
        outbox::fail_queued_add(tx, request_id)
    }

    fn knock_mailbox(&self, tx: &dyn Tx, request_id: &str) -> Result<Option<String>, StorageError> {
        Ok(knocks::get(tx, request_id)?.map(|r| r.mailbox_id))
    }

    fn queued_commits(&self, tx: &dyn Tx) -> Result<Vec<(String, Json)>, StorageError> {
        Ok(outbox::in_state(tx, "queued")?
            .into_iter()
            .filter(|r| r.kind == "commit")
            .map(|r| {
                let intent = r.payload.get("intent").cloned().unwrap_or(Json::Null);
                (r.group_id.unwrap_or_default(), intent)
            })
            .collect())
    }

    /// `Engine._enqueue("commit", …)`: queued, and the sender woken once the
    /// route commits.
    fn enqueue_commit(
        &self,
        tx: &mut dyn Tx,
        group_id: &str,
        intent: &Json,
    ) -> Result<(), StorageError> {
        let payload = Json::Object(vec![("intent".into(), intent.clone())]);
        outbox::enqueue(tx, "commit", Some(group_id), &payload, self.t.now_secs())?;
        self.t.wake_delivery();
        Ok(())
    }

    /// A seam ([`DELIVERIES`]) while the group has a delivery waiting for an
    /// adapter (`Store.pending_deliveries`): the Python goes through them to
    /// drop the sender's. With none waiting, and no adapter on the node
    /// keeping one, there is nothing to drop.
    fn drop_pending_from(
        &self,
        tx: &mut dyn Tx,
        group_id: &str,
        _identity: &str,
        _held: Option<&BTreeSet<String>>,
    ) -> Result<(), StorageError> {
        if crate::store::inbox::pending(tx, Some(group_id), Some(1), None, 0)?.is_empty() {
            return Ok(());
        }
        Err(self.hit(DELIVERIES))
    }

    /// A seam ([`CARD`]) when the group has a card held back
    /// (`card_held/{group}`) and no connection in it is ending: the Python
    /// sends it then.
    fn card_after_hold(&self, tx: &mut dyn Tx, group_id: &str) -> Result<(), StorageError> {
        if !crate::store::trust::ending(tx, group_id)?.is_empty() {
            return Ok(());
        }
        if kv::get(tx, &format!("card_held/{group_id}"))?.is_none() {
            return Ok(());
        }
        Err(self.hit(CARD))
    }

    fn audit(&self, tx: &mut dyn Tx, entry: &Audit) -> Result<(), StorageError> {
        policy::audit_add(
            tx,
            &AuditRow {
                group_id: &entry.group_id,
                at: self.t.now_secs(),
                direction: &entry.direction,
                sender: &entry.sender,
                msg_id: &entry.msg_id,
                kind: &entry.kind,
                size: entry.size,
                decision: &entry.decision,
                reason: &entry.reason,
            },
            audit_keep(self.t.node),
        )
    }

    /// Recorded in the route's transaction and handed on once it commits:
    /// the batch carries it, so there is nothing for `notify_soon`.
    fn told(
        &self,
        tx: &mut dyn Tx,
        kind: &str,
        cause: &str,
        data: &Json,
    ) -> Result<Option<Json>, StorageError> {
        self.t
            .emit_with(tx, None, kind, Some(cause), data)
            .map_err(|e| failure(&e))?;
        Ok(None)
    }

    fn notify_soon(&self, _events: Vec<Json>) {}

    fn void_instances(
        &self,
        tx: &mut dyn Tx,
        group_id: &str,
        leaves: &[Leaf],
    ) -> Result<(), StorageError> {
        let leaves: Vec<IntroLeaf> = leaves
            .iter()
            .map(|l| IntroLeaf {
                identity: l.identity.clone(),
                instance_id_hex: l.instance.instance_id.clone(),
            })
            .collect();
        introductions::void_instances(tx, group_id, &leaves)
    }

    fn tier_lifetime(&self, tx: &dyn Tx, group_id: &str) -> Result<Option<i64>, StorageError> {
        // The node reads a tier's profile one way: the most restrictive
        // across its rules' connections, the shortest lifetime with several.
        Ok(super::super::tier::tier_profile(tx, group_id)?
            .and_then(|profile| profile.get("lifetime_secs").copied()))
    }

    /// A seam ([`KNOCKS`]): the knock service's, which always has work.
    fn add_failed(
        &self,
        _tx: &mut dyn Tx,
        _request_id: &str,
        _reason: &str,
    ) -> Result<(), StorageError> {
        Err(self.hit(KNOCKS))
    }

    fn audit_retention_days(&self) -> i64 {
        limit(self.t.node, "audit_retention_days")
    }
}

impl<T: Transport + 'static, M: Timer + 'static> RevokeHost for ApiHost<'_, '_, T, M> {
    fn pinned_only(&self, tx: &dyn Tx, invite_id: &str) -> Result<bool, StorageError> {
        Ok(invites::invite(tx, invite_id)?.is_some_and(|i| i.pinned_only))
    }

    fn introduction_candidates(
        &self,
        tx: &dyn Tx,
        identity: &str,
        now: i64,
    ) -> Result<Vec<Introduced>, StorageError> {
        let host = super::super::introductions::IntroHost::new(self.t);
        introductions::candidates(&host, tx, identity, now, now)
    }

    fn queued_removals(
        &self,
        tx: &dyn Tx,
        group_id: &str,
        identity: &str,
    ) -> Result<Vec<QueuedRemoval>, StorageError> {
        Ok(outbox::queued_removals(tx, group_id, identity)?
            .into_iter()
            .map(|r| QueuedRemoval {
                seq: r.seq,
                built: r.payload.get("env").is_some(),
            })
            .collect())
    }

    fn fail_outbox(&self, tx: &mut dyn Tx, seq: i64) -> Result<(), StorageError> {
        outbox::update(tx, seq, None, Some("failed"))
    }

    fn void_from(
        &self,
        tx: &mut dyn Tx,
        group_id: &str,
        introducer: &str,
    ) -> Result<(), StorageError> {
        introductions::void_from(tx, group_id, introducer).map(drop)
    }

    fn void_introductions(&self, tx: &mut dyn Tx, introducer: &str) -> Result<(), StorageError> {
        intro_store::void(
            tx,
            Void {
                introducer: Some(introducer),
                ..Void::default()
            },
        )
        .map(drop)
    }

    fn emit(&self, kind: &str, data: &Json) -> Result<(), StorageError> {
        self.t.emit(None, kind, None, data).map_err(|e| failure(&e))
    }
}

/// The rule routes' host: the route's transaction lent whole, as
/// [`RulesHost::tx`] asks, and the connection paths through it.
pub(super) struct RulesNode<'c, 'b, 'a, T: Transport + 'static, M: Timer + 'static> {
    host: &'c ApiHost<'b, 'a, T, M>,
    tx: RefMut<'b, &'a mut dyn Tx>,
}

impl<'c, 'b, 'a, T: Transport + 'static, M: Timer + 'static> RulesNode<'c, 'b, 'a, T, M> {
    pub(super) fn new(host: &'c ApiHost<'b, 'a, T, M>) -> Self {
        Self {
            host,
            tx: host.t.lend(),
        }
    }
}

impl<T: Transport + 'static, M: Timer + 'static> RulesHost for RulesNode<'_, '_, '_, T, M> {
    fn tx(&mut self) -> &mut dyn Tx {
        &mut **self.tx
    }

    fn now(&self) -> i64 {
        self.host.t.now_secs()
    }

    fn active(&self) -> bool {
        self.host.t.node.isolation().rules_active
    }

    fn serves_restricted(&self) -> bool {
        self.host.t.node.isolation().serves_restricted
    }

    fn knocks_in_flight(&mut self) -> Result<Vec<(String, String)>, StorageError> {
        Ok(knocks::in_states(&**self.tx, &["auto", "approving"])?
            .into_iter()
            .map(|r| (r.request_id, r.rule.unwrap_or_default()))
            .collect())
    }

    fn knock_status(&mut self, request_id: &str) -> Result<Option<String>, StorageError> {
        Ok(knocks::get(&**self.tx, request_id)?.map(|r| r.status))
    }

    fn withdraw_knock_approval(
        &mut self,
        request_id: &str,
        reason: &str,
    ) -> Result<(), StorageError> {
        knocks::withdraw_knock_approval(&mut **self.tx, request_id, reason)
    }

    /// A seam ([`KNOCKS`]): the knock service's, which always has work.
    fn knock_failed(&mut self, _request_id: &str, _code: &str) -> Result<(), StorageError> {
        Err(self.host.hit(KNOCKS))
    }

    fn end_now(&mut self, connection: &AutoConnection, reason: &str) -> Result<(), StorageError> {
        connections::end_now(self.host, &mut **self.tx, connection, reason, false)
    }

    fn withdraw_join(
        &mut self,
        group_id: &str,
        identity: &str,
        request_id: &str,
    ) -> Result<(), StorageError> {
        connections::withdraw_join(self.host, &mut **self.tx, group_id, identity, request_id)
    }

    fn ends_at(&mut self, connection: &AutoConnection) -> Result<Option<i64>, StorageError> {
        connections::ends_at(self.host, &**self.tx, connection)
    }

    fn emit(&mut self, kind: &str, data: Json) -> Result<(), StorageError> {
        self.host
            .t
            .emit_with(&mut **self.tx, None, kind, None, &data)
            .map_err(|e| failure(&e))
    }

    /// The human's rule change (`Safety.audit` from `RuleService._record`).
    fn audit(&mut self, decision: &str, reason: &str) -> Result<(), StorageError> {
        policy::audit_add(
            &mut **self.tx,
            &AuditRow {
                group_id: "",
                at: self.host.t.now_secs(),
                direction: "local",
                sender: "human",
                msg_id: "",
                kind: "trust_rule",
                size: 0,
                decision,
                reason,
            },
            audit_keep(self.host.t.node),
        )
    }

    /// A hint to look again, not state: no knock worker runs on the node
    /// yet, and the one the knocks port brings scans when it starts
    /// ("knocks: porter").
    fn wake_knocks(&mut self) {}
}
