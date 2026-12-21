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

use agentconnect_core::GroupPolicy;
use agentconnect_core::succession::SuccessionVote;

use super::super::introductions::IntroHost;
use super::super::tx::InTx;
use crate::deliver;
use crate::floor::register as floor;
use crate::introductions::{self, IntroductionsHost as _, Leaf as IntroLeaf};
use crate::node::floor as node_floor;
use crate::platform::{StorageError, Timer, Transport, Tx};
use crate::pyjson::Json;
use crate::rules::RulesHost;
use crate::rules::connections::{
    self, Audit, ConnectionsHost, Instance, JoinApproval, Leaf, Member,
};
use crate::rules::revoke::{QueuedRemoval, RevokeHost};
use crate::store::a2a_context;
use crate::store::introductions::{self as intro_store, Void};
use crate::store::policy::{self, AuditRow};
use crate::store::trust::AutoConnection;
use crate::store::{inbox, invites, knocks, members, outbox};
use crate::trust::Introduced;

fn failure(e: crate::inbound::Failure) -> StorageError {
    StorageError::Backend(e.reason)
}

/// The connection and revoke paths' host over a route's transaction.
pub(in crate::node) struct ApiHost<'b, 'a, T: Transport + 'static, M: Timer + 'static> {
    pub(super) t: &'b InTx<'a, T, M>,
    seam: Cell<Option<&'static str>>,
}

impl<'b, 'a, T: Transport + 'static, M: Timer + 'static> ApiHost<'b, 'a, T, M> {
    /// A `connection_ending` drop of a message `identity` sent, in the
    /// audit log (`Engine.drop_pending_from`'s audit).
    fn ending_audit(
        &self,
        tx: &mut dyn Tx,
        group_id: &str,
        identity: &str,
        msg_id: &str,
        kind: &str,
        size: usize,
    ) -> Result<(), StorageError> {
        policy::audit_add(
            tx,
            &AuditRow {
                group_id,
                at: self.t.now_secs(),
                direction: "in",
                sender: identity,
                msg_id,
                kind,
                size: i64::try_from(size).unwrap_or(i64::MAX),
                decision: "drop",
                reason: "connection_ending",
            },
            self.t.node.kept.audit,
        )
    }

    pub(in crate::node) fn new(t: &'b InTx<'a, T, M>) -> Self {
        Self {
            t,
            seam: Cell::new(None),
        }
    }

    /// The port a seam hit, if one did: the first one.
    pub(in crate::node) fn seam(&self) -> Option<&'static str> {
        self.seam.get()
    }

    /// What a transaction it lent out ([`InTx::over`]) did, settled into
    /// the route's: its outbox wake carried over, so its rows go out once
    /// the route commits. Anything else it raised (an event, a delivery
    /// wake, a group to forget, a SAS mark) only a node transaction tells
    /// after its own commit, which the lent one never sees: it fails rather
    /// than lose that.
    fn settle(&self, inner: &InTx<'_, T, M>) -> Result<(), StorageError> {
        if inner.outbox_woken() {
            self.t.wake_outbox();
        }
        if inner.raised_nothing() {
            Ok(())
        } else {
            Err(StorageError::Corrupt(
                "a lent transaction raised what only a node transaction tells".into(),
            ))
        }
    }

    /// An approved knock that can't be completed (`knocks.add_failed`), in
    /// `tx`, the route's transaction: the knock service's decision and
    /// audit are written in it, and what it leaves for after the commit
    /// (the core's delete of the knock's group, its notice) runs once the
    /// route commits, never on a rollback. A node whose knock service
    /// didn't start fails the route, which may pass.
    fn knock_add_failed(
        &self,
        tx: &mut dyn Tx,
        request_id: &str,
        code: &str,
    ) -> Result<(), StorageError> {
        let knocks = self
            .t
            .node
            .owner_knocks()
            .cloned()
            .ok_or_else(|| StorageError::Backend("the knock service isn't running".into()))?;
        knocks.add_failed_in(tx, request_id, code)?;
        crate::after_commit::after_commit(Box::new(move || knocks.flush()));
        Ok(())
    }

    pub(super) fn hit(&self, port: &'static str) -> StorageError {
        if self.seam.get().is_none() {
            self.seam.set(Some(port));
        }
        StorageError::NotPorted(port)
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

    /// `Engine._enqueue("commit", …)`: queued, and the outbox woken once the
    /// route commits.
    fn enqueue_commit(
        &self,
        tx: &mut dyn Tx,
        group_id: &str,
        intent: &Json,
    ) -> Result<(), StorageError> {
        let payload = Json::Object(vec![("intent".into(), intent.clone())]);
        outbox::enqueue(tx, "commit", Some(group_id), &payload, self.t.now_secs())?;
        self.t.wake_outbox();
        Ok(())
    }

    /// Drop what `identity` (only its `held` instances, when given) sent to
    /// the group that still waits for an adapter (`Engine.drop_pending_from`):
    /// each such pending delivery is dropped and audited as
    /// `connection_ending` (a row whose delivery can't be read, from anyone,
    /// as `unreadable_delivery`), and then every registered adapter gives back
    /// what it kept of that sender's ([`Adapter::withdraw`]), audited the
    /// same way. All of it is in the route's transaction, so no adapter is
    /// handed that sender's message after its connection ends, and a
    /// refusal rolls the whole step back.
    ///
    /// [`Adapter::withdraw`]: crate::delivery::Adapter::withdraw
    fn drop_pending_from(
        &self,
        tx: &mut dyn Tx,
        group_id: &str,
        identity: &str,
        held: Option<&BTreeSet<String>>,
    ) -> Result<(), StorageError> {
        let rows: Vec<deliver::Row> = inbox::pending(tx, Some(group_id), None, None, 0)?
            .into_iter()
            .map(|r| deliver::Row {
                seq: r.seq,
                msg_id: r.msg_id,
                group_id: r.group_id,
                delivery: r.delivery,
            })
            .collect();
        let sent = deliver::sent_by(&rows, identity, held);
        for gone in sent.dropped {
            inbox::set_state(tx, gone.seq, "dropped")?;
            self.ending_audit(tx, group_id, identity, &gone.msg_id, &gone.kind, gone.size)?;
        }
        // A row that can't be read is never handed over: it goes too, so it
        // can't keep the human from cutting a sender off. Its sender, kind
        // and size are unknown.
        for gone in sent.unreadable {
            inbox::set_state(tx, gone.seq, "dropped")?;
            policy::audit_add(
                tx,
                &AuditRow {
                    group_id,
                    at: self.t.now_secs(),
                    direction: "in",
                    sender: "",
                    msg_id: &gone.msg_id,
                    kind: "",
                    size: 0,
                    decision: "drop",
                    reason: "unreadable_delivery",
                },
                self.t.node.kept.audit,
            )?;
        }
        let withdrawn = self
            .t
            .node
            .withdraw(tx, group_id, identity, held)
            .map_err(|e| StorageError::Backend(format!("withdraw refused: {e}")))?;
        for gone in withdrawn {
            self.ending_audit(tx, group_id, identity, &gone.msg_id, &gone.kind, gone.size)?;
        }
        // And the A2A adapter's context, which the node keeps for it.
        for gone in a2a_context::withdraw(tx, group_id, identity, held)? {
            let size = usize::try_from(gone.size).unwrap_or_default();
            self.ending_audit(tx, group_id, identity, &gone.msg_id, gone.kind, size)?;
        }
        Ok(())
    }

    /// A card held back while a connection in the group ended
    /// (`card_held/{group}`) goes to the whole group once none is ending
    /// (`card_after_hold`), queued in this transaction. Queueing it raises
    /// nothing a node transaction tells after its commit; if it did, it
    /// fails rather than lose that.
    fn card_after_hold(&self, tx: &mut dyn Tx, group_id: &str) -> Result<(), StorageError> {
        let t = self.t.over(tx);
        t.card_after_hold(group_id).map_err(|f| {
            if f.kind == crate::inbound::Kind::Fails {
                StorageError::Corrupt(f.reason)
            } else {
                StorageError::Backend(f.reason)
            }
        })?;
        self.settle(&t)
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
            self.t.node.kept.audit,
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
            .map_err(failure)?;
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

    /// The knock service's (`knocks.add_failed`), in the route's
    /// transaction.
    fn add_failed(
        &self,
        tx: &mut dyn Tx,
        request_id: &str,
        reason: &str,
    ) -> Result<(), StorageError> {
        self.knock_add_failed(tx, request_id, reason)
    }

    fn audit_retention_days(&self) -> i64 {
        self.t.node.kept.audit_retention_days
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
        self.t.emit(None, kind, None, data).map_err(failure)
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

    /// The knock service's (`knocks.add_failed`), in the rule change's
    /// transaction.
    fn knock_failed(&mut self, request_id: &str, code: &str) -> Result<(), StorageError> {
        self.host.knock_add_failed(&mut **self.tx, request_id, code)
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
            .map_err(failure)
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
            self.host.t.node.kept.audit,
        )
    }

    /// A hint to look again, not state: no knock worker runs on the node
    /// yet, and the one the knocks port brings scans when it starts
    /// ("knocks").
    fn wake_knocks(&mut self) {}
}

/// The floor register's host for the grant route: the route's transaction
/// lent whole, the core read through the node's client.
pub(super) struct FloorNode<'c, 'b, 'a, T: Transport + 'static, M: Timer + 'static> {
    host: &'c ApiHost<'b, 'a, T, M>,
    /// The route's transaction, lent to the host while it uses it; given
    /// back while the send path queues a message on it.
    tx: Option<RefMut<'b, &'a mut dyn Tx>>,
    me: String,
    instance: String,
    mailbox: String,
}

impl<'c, 'b, 'a, T: Transport + 'static, M: Timer + 'static> FloorNode<'c, 'b, 'a, T, M> {
    pub(super) fn new(host: &'c ApiHost<'b, 'a, T, M>) -> Self {
        let node = host.t.node;
        Self {
            host,
            tx: None,
            me: node.me(),
            instance: format!("{:016x}", node.instance().instance_id()),
            mailbox: node.mailbox(),
        }
    }

    /// `f` over the group as the core holds it.
    fn group<R>(
        &self,
        group_id: &str,
        f: impl FnOnce(&agentconnect_core::Group) -> agentconnect_core::Result<R>,
    ) -> Result<R, floor::Error> {
        let core = |e: agentconnect_core::Error| floor::Error::Host(e.to_string());
        let raw = agentconnect_core::encoding::b64_decode(group_id, "group_id")
            .map_err(|_| floor::Error::Host("malformed group id".into()))?;
        let client = self
            .host
            .t
            .databases()
            .client()
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let group = client
            .load_group(&raw)
            .map_err(core)?
            .ok_or_else(|| core(agentconnect_core::Error::Malformed("unknown group id")))?;
        f(&group).map_err(core)
    }
}

impl<T: Transport + 'static, M: Timer + 'static> floor::Host for FloorNode<'_, '_, '_, T, M> {
    fn tx(&mut self) -> &mut dyn Tx {
        let t = self.host.t;
        &mut ***self.tx.get_or_insert_with(|| t.lend())
    }

    fn me(&self) -> &str {
        &self.me
    }

    fn instance(&self) -> &str {
        &self.instance
    }

    fn mailbox(&self) -> &str {
        &self.mailbox
    }

    fn policy(&mut self, group_id: &str) -> Result<Json, floor::Error> {
        let raw = self.group(group_id, |g| g.policy()?.to_json())?;
        crate::pyjson::loads(&raw, 64).map_err(|e| floor::Error::Host(e.to_string()))
    }

    fn client_members(&mut self, group_id: &str) -> Result<Vec<floor::ClientMember>, floor::Error> {
        Ok(self
            .group(group_id, agentconnect_core::Group::members)?
            .into_iter()
            .map(|m| floor::ClientMember {
                identity: m.identity,
                mailbox_id: m.mailbox_id,
                leaf_index: u64::from(m.leaf_index),
            })
            .collect())
    }

    fn epoch(&mut self, group_id: &str) -> Result<u64, floor::Error> {
        self.group(group_id, |g| Ok(g.epoch()))
    }

    fn members(&mut self, group_id: &str) -> Result<Vec<crate::store::MemberRow>, floor::Error> {
        Ok(members::of(self.tx(), group_id)?)
    }

    fn group_status(&mut self, group_id: &str) -> Result<Option<String>, floor::Error> {
        Ok(crate::store::groups::get(self.tx(), group_id)?.map(|g| g.status))
    }

    fn groups(&mut self) -> Result<Vec<(String, String)>, floor::Error> {
        Ok(crate::store::groups::all(self.tx())?
            .into_iter()
            .map(|g| (g.group_id, g.status))
            .collect())
    }

    fn outbox_state(&mut self, msg_id: &str) -> Result<Option<String>, floor::Error> {
        Ok(outbox::state_of(self.tx(), msg_id)?)
    }

    fn emit(&mut self, group_id: &str, kind: &str, data: Json) -> Result<(), floor::Error> {
        let t = self.host.t;
        t.emit_with(self.tx(), Some(group_id), kind, None, &data)
            .map_err(|e| floor::Error::Host(e.reason))
    }

    /// Recorded in the route's transaction and handed on once it commits:
    /// the batch carries it, so there is nothing to hand back.
    fn record(
        &mut self,
        group_id: &str,
        kind: &str,
        cause: &str,
        data: Json,
    ) -> Result<Value, floor::Error> {
        let t = self.host.t;
        t.emit_with(self.tx(), Some(group_id), kind, Some(cause), &data)
            .map_err(|e| floor::Error::Host(e.reason))?;
        Ok(Value::Null)
    }

    /// The node's send path, as the floor's own host queues a copy
    /// ([`node_floor::send_copy`]), the route's transaction given back
    /// first. A seam it hits is the route's.
    fn queue_copy(
        &mut self,
        group_id: &str,
        body: Json,
        to: Vec<String>,
    ) -> Result<String, floor::Error> {
        self.tx = None;
        let host = self.host;
        node_floor::send_copy(host.t, group_id, body, to, |p| route_seam(host, p))
    }

    /// The node's send path, labelled with who asked
    /// ([`node_floor::send_grant`]): it may refuse the grant as it refuses
    /// a message, and that is the route's answer.
    fn queue_grant(
        &mut self,
        group_id: &str,
        body: Json,
        origin: &str,
    ) -> Result<String, floor::GrantError> {
        self.tx = None;
        let host = self.host;
        node_floor::send_grant(host.t, group_id, body, origin, |p| route_seam(host, p))
    }
}

/// A seam the send path hit, as the floor register's error: the route's,
/// which answers it.
fn route_seam<T: Transport + 'static, M: Timer + 'static>(
    host: &ApiHost<'_, '_, T, M>,
    port: &'static str,
) -> floor::Error {
    floor::Error::Storage(host.hit(port))
}

/// The succession routes' host over a route's transaction. A vote goes out
/// as an introduction does (`Engine.inner`, `Engine._enqueue("app", …)`,
/// `_refuse_if_ending(held=True)`): through the introductions' host.
pub(super) struct SuccessionNode<'h, 'b, 'a, T: Transport + 'static, M: Timer + 'static> {
    host: &'h ApiHost<'b, 'a, T, M>,
    sends: IntroHost<'b, 'a, T, M>,
}

impl<'h, 'b, 'a, T: Transport + 'static, M: Timer + 'static> SuccessionNode<'h, 'b, 'a, T, M> {
    pub(super) fn new(host: &'h ApiHost<'b, 'a, T, M>) -> Self {
        Self {
            host,
            sends: IntroHost::new(host.t),
        }
    }
}

impl<T: Transport + 'static, M: Timer + 'static> crate::succession::SuccessionHost
    for SuccessionNode<'_, '_, '_, T, M>
{
    fn now(&self) -> i64 {
        self.host.t.now_secs()
    }

    fn me(&self) -> String {
        self.host.t.node.me()
    }

    fn instance_id_hex(&self) -> String {
        format!("{:016x}", self.host.t.node.instance().instance_id())
    }

    fn policy(&self, group_id: &str) -> Result<Vec<u8>, StorageError> {
        let raw = agentconnect_core::encoding::b64_decode(group_id, "group_id")
            .map_err(|e| StorageError::Backend(e.to_string()))?;
        let client = self
            .host
            .t
            .databases()
            .client()
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let core = |e: agentconnect_core::Error| StorageError::Backend(e.to_string());
        let group = client
            .load_group(&raw)
            .map_err(core)?
            .ok_or_else(|| core(agentconnect_core::Error::Malformed("unknown group id")))?;
        group.policy().and_then(|p| p.to_json()).map_err(core)
    }

    fn audit(
        &self,
        tx: &mut dyn Tx,
        group_id: &str,
        sender: &str,
        decision: &str,
        reason: &str,
    ) -> Result<(), StorageError> {
        policy::audit_add(
            tx,
            &AuditRow {
                group_id,
                at: self.host.t.now_secs(),
                direction: "in",
                sender,
                msg_id: "",
                kind: crate::succession::KIND,
                size: 0,
                decision,
                reason,
            },
            self.host.t.node.audit_keep(),
        )
    }

    /// Recorded in the route's transaction and handed on once it commits.
    fn told(
        &self,
        tx: &mut dyn Tx,
        group_id: &str,
        kind: &str,
        cause: &str,
        data: &Json,
    ) -> Result<Option<Json>, StorageError> {
        self.host
            .t
            .emit_with(tx, Some(group_id), kind, Some(cause), data)
            .map_err(failure)?;
        Ok(None)
    }

    fn notify_soon(&self, _events: Vec<Json>) {}

    fn emit(&self, group_id: &str, kind: &str, data: &Json) -> Result<(), StorageError> {
        self.host
            .t
            .emit(Some(group_id), kind, None, data)
            .map_err(failure)
    }

    /// `Groups.wake`: the group timer, which commits a quorum's
    /// succession after its delay, woken once the route commits.
    fn wake_groups(&self) {
        self.host.t.node.wake_groups();
    }

    fn enqueue_commit(
        &self,
        tx: &mut dyn Tx,
        group_id: &str,
        intent: &Json,
    ) -> Result<(), StorageError> {
        ConnectionsHost::enqueue_commit(self.host, tx, group_id, intent)
    }

    /// Queued with the route's write (`Engine._enqueue("app", …)`): the
    /// outbox is woken once the route commits.
    fn enqueue_app(
        &self,
        tx: &mut dyn Tx,
        group_id: &str,
        inner: &Json,
        msg_id: &str,
    ) -> Result<(), StorageError> {
        self.sends.enqueue_app(tx, group_id, inner, msg_id)
    }

    fn msg_id(&self) -> String {
        self.sends.msg_id()
    }

    /// `Engine.inner`: under the next per-instance `seq`.
    fn inner(&self, kind: &str, body: &Json, to: &[String], origin: &str, hop: i64) -> Json {
        self.sends.inner(kind, body, to, origin, hop)
    }

    /// `Engine._refuse_if_ending(held=True)`.
    fn refuse_if_ending(&self, group_id: &str) -> Result<(), crate::errors::ApiError> {
        self.sends.refuse_if_ending(group_id)
    }

    /// `Engine._group_or_raise`: the group, active.
    fn group_or_raise(&self, group_id: &str) -> Result<(), crate::errors::ApiError> {
        let active = self
            .host
            .t
            .stored(|tx| crate::store::groups::get(tx, group_id))
            .map(|g| g.is_some_and(|g| g.status == "active"));
        match active {
            Ok(true) => Ok(()),
            Ok(false) => Err(crate::errors::ApiError::new(
                404,
                "not_found",
                "no such active group",
            )),
            Err(_) => Err(crate::errors::ApiError::new(
                500,
                "internal",
                "internal error",
            )),
        }
    }

    /// This identity's vote, signed with its key
    /// (`Identity.sign_succession_vote`), as its JCS. A failure says the
    /// core's reason, which names no secret.
    fn sign_vote(
        &self,
        policy: &[u8],
        group_id: &[u8],
        new_owner: &str,
        issued_at: u64,
        lifetime_secs: u64,
    ) -> Result<Vec<u8>, String> {
        let gid: [u8; 16] = group_id
            .try_into()
            .map_err(|_| "group id: 16 bytes".to_owned())?;
        let policy = GroupPolicy::from_json(policy).map_err(|e| e.to_string())?;
        SuccessionVote::sign(
            &self.host.t.node.identity,
            &policy,
            &gid,
            new_owner,
            issued_at,
            lifetime_secs,
        )
        .map(|vote| vote.to_json())
        .map_err(|e| e.to_string())
    }

    fn transaction(
        &self,
        f: &mut dyn FnMut(&mut dyn Tx) -> Result<(), StorageError>,
    ) -> Result<(), StorageError> {
        ConnectionsHost::transaction(self.host, f)
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    /// A port the send path names, for the seams the tests hit.
    const SEND: &str = "send path";
    use crate::node::test_support::{Native, node};
    use crate::platform::{Executed, Rows, SqlValue};
    use crate::rules::connections::Audit;

    /// `f` over a host on a node transaction that then rolls back.
    fn within(node: &Native, f: impl FnOnce(&ApiHost<'_, '_, NativeHost, NativeTimer>)) {
        let _ = node.transact(None, |t| {
            f(&ApiHost::new(t));
            Err::<(), _>(crate::node::inbound::not_ported("test roll back"))
        });
    }

    type NativeHost = crate::platform::NativeTransport;
    type NativeTimer = crate::platform::TokioTimer;

    fn count(tx: &dyn Tx, sql: &str) -> usize {
        tx.query(sql, &[]).unwrap().len()
    }

    /// A transaction whose every write fails.
    struct NoWrites<'a>(&'a mut dyn Tx);

    impl Tx for NoWrites<'_> {
        fn query(&self, sql: &str, params: &[SqlValue]) -> Result<Rows, StorageError> {
            self.0.query(sql, params)
        }
        fn execute(&mut self, _: &str, _: &[SqlValue]) -> Result<Executed, StorageError> {
            Err(StorageError::Backend("no writes".into()))
        }
        fn poison(&mut self) {
            self.0.poison();
        }
    }

    /// An instance's field reads as the Python's `str()` of it.
    #[test]
    fn a_stored_instances_field_reads_as_the_pythons_str() {
        assert_eq!(field(&json!({}), "k"), None);
        assert_eq!(field(&json!({"k": null}), "k"), None);
        assert_eq!(field(&json!({"k": "s"}), "k"), Some("s".into()));
        assert_eq!(field(&json!({"k": 5}), "k"), Some("5".into()));
    }

    /// A held card goes once no connection in the group is ending; when
    /// whether one is can't be read (a corrupt connection row), the step
    /// fails as that row's, never as a passing store error.
    #[tokio::test]
    async fn a_held_card_over_a_row_that_cant_be_read_fails_as_that_row() {
        let (_dir, node, group) = node();
        within(&node, |host| {
            let mut tx = host.t.lend();
            tx.execute(
                "INSERT INTO auto_connections (group_id, identity, rule, anchor, via, \
                 request_id, rule_hash, approved_at, mailbox_id, ending) \
                 VALUES (?, X'07', 'r', 'pin', 'knock', 'q', 'h', 0, 'mb', 'revoked')",
                &[SqlValue::Text(group.clone())],
            )
            .unwrap();
            assert!(matches!(
                host.card_after_hold(&mut **tx, &group),
                Err(StorageError::Corrupt(_))
            ));
        });
    }

    /// The connections' host writes where the Python's does: an audit row
    /// of the route's time, the voided introductions; the knock service's
    /// part is a seam, and the first seam hit is the one named.
    #[tokio::test]
    async fn the_connections_host_writes_where_the_pythons_does() {
        let (_dir, node, group) = node();
        within(&node, |host| {
            let mut tx = host.t.lend();
            let before = count(&**tx, "SELECT 1 FROM audit");
            let entry = Audit {
                group_id: group.clone(),
                direction: "in".into(),
                sender: "ac:v0:p".into(),
                msg_id: "m".into(),
                kind: "join".into(),
                size: 0,
                decision: "auto_approved".into(),
                reason: "pinned".into(),
            };
            host.audit(&mut **tx, &entry).unwrap();
            let rows = tx
                .query(
                    "SELECT at, kind, decision FROM audit ORDER BY seq DESC LIMIT 1",
                    &[],
                )
                .unwrap();
            assert_eq!(count(&**tx, "SELECT 1 FROM audit"), before + 1);
            assert_eq!(
                rows[0],
                [
                    SqlValue::Integer(host.t.now_secs()),
                    SqlValue::Text("join".into()),
                    SqlValue::Text("auto_approved".into())
                ]
            );
            host.void_instances(&mut **tx, &group, &[]).unwrap();
            let gone = Leaf {
                identity: "ac:v0:p".into(),
                instance: Instance {
                    instance_id: "a".repeat(16),
                    mailbox_id: None,
                },
            };
            host.void_instances(&mut **tx, &group, &[gone]).unwrap();
            assert_eq!(host.seam(), None);
            // Before the knock service starts, a knock's failure is the
            // store's for now, never a seam.
            assert!(host.add_failed(&mut **tx, "r", "why").is_err());
            assert_eq!(host.seam(), None);
            let _ = host.hit("first");
            // A later seam doesn't replace the first.
            let _ = host.hit("later");
            assert_eq!(host.seam(), Some("first"));
        });
    }

    /// An event the route's transaction can't record is the store's
    /// failure, for the connections' host and the revokes' alike.
    /// A transaction lent out and run as an `InTx` of its own settles into
    /// the route's: its outbox wake is carried over; anything else it raised
    /// (a delivery wake, here) fails the route rather than be lost.
    #[tokio::test]
    async fn a_lent_transaction_settles_its_wake_and_refuses_the_rest() {
        let (_dir, node, _group) = node();
        let wakes = node.outbox_wakes();
        node.transact(None, |t| {
            let host = ApiHost::new(t);
            let mut tx = t.lend();
            let inner = t.over(&mut **tx);
            inner.wake_outbox();
            assert_eq!(host.settle(&inner), Ok(()));
            inner.wake_delivery();
            assert!(matches!(host.settle(&inner), Err(StorageError::Corrupt(_))));
            Ok(())
        })
        .unwrap();
        assert!(
            node.outbox_wakes() > wakes,
            "the inner wake reached the route's commit"
        );
    }

    #[tokio::test]
    async fn an_event_that_cant_be_recorded_is_the_stores_failure() {
        let (_dir, node, _group) = node();
        within(&node, |host| {
            let mut tx = host.t.lend();
            let data = Json::Object(vec![]);
            let mut no_writes = NoWrites(&mut **tx);
            let told = host.told(&mut no_writes, "connection_ended", "c", &data);
            assert!(matches!(told, Err(StorageError::Backend(_))), "{told:?}");
            // Reads still go through, and a poisoning reaches the
            // transaction underneath (which `within` rolls back anyway).
            assert_eq!(count(&no_writes, "SELECT 1 FROM groups"), 1);
            no_writes.poison();
        });
        within(&node, |host| {
            host.emit("rule_changed", &Json::Object(vec![])).unwrap();
        });
    }

    /// The rules' host reads and writes the knocks over the lent
    /// transaction, and ends a connection when the rule's lifetime says.
    #[tokio::test]
    async fn the_rules_host_reads_the_knocks_over_the_lent_transaction() {
        let (_dir, node, group) = node();
        within(&node, |host| {
            let mut rules = RulesNode::new(host);
            assert_eq!(rules.knock_status("no such knock").unwrap(), None);
            rules
                .withdraw_knock_approval("no such knock", "rule")
                .unwrap();
            let c = AutoConnection {
                group_id: group.clone(),
                identity: "ac:v0:p".into(),
                rule: "gone".into(),
                approved_at: 1,
                expires_at: Some(10),
                ..AutoConnection::default()
            };
            assert_eq!(rules.ends_at(&c).unwrap(), Some(10));
        });
    }

    /// A store failure that names a seam no host reported is still the
    /// store's failure: `500 internal`, never `501 not_ported`, which only
    /// a host's own seam answers.
    #[tokio::test]
    async fn an_unreported_seams_failure_is_internal() {
        let (_dir, node, _group) = node();
        for failed in [
            StorageError::NotPorted("knocks"),
            StorageError::Backend("disk".into()),
        ] {
            let message = failed.to_string();
            let e = node
                .route(|_t| (Err::<(), _>(super::super::Stop::Storage(failed)), None))
                .unwrap_err();
            assert_eq!((e.status, e.code.as_str()), (500, "internal"), "{message}");
        }
    }

    /// A seam whose failure a service swallowed still rolls the route back
    /// and answers `501 not_ported` naming it, never the swallowed answer.
    #[tokio::test]
    async fn a_swallowed_seam_still_answers_not_ported() {
        let (_dir, node, _group) = node();
        let before = node.tx(|tx| Ok(count(&*tx, "SELECT 1 FROM kv"))).unwrap();
        let e = node
            .route(|t| {
                let wrote = crate::store::kv::set(&mut **t.lend(), "swallowed", "1");
                (
                    wrote.map_err(super::super::Stop::Storage),
                    Some("swallowed"),
                )
            })
            .unwrap_err();
        assert_eq!((e.status, e.code.as_str()), (501, "not_ported"));
        assert_eq!(e.message, "swallowed");
        let after = node.tx(|tx| Ok(count(&*tx, "SELECT 1 FROM kv"))).unwrap();
        assert_eq!(after, before, "nothing kept");
    }

    /// A group id that isn't base64url, and one no group has.
    const MALFORMED: &str = "not base64!";
    const UNKNOWN: &str = "AAAAAAAAAAAAAAAAAAAAAA";

    /// The floor register's host over a route's transaction: the core's
    /// view of the group, the store's, the events through the batch, and
    /// the node's send path.
    #[tokio::test]
    async fn the_floor_host_reads_the_core_and_the_store_and_queues_through_the_send_path() {
        use floor::Host as _;
        let (_dir, node, group) = node();
        within(&node, |host| {
            let mut f = FloorNode::new(host);
            assert_eq!(f.me(), node.me());
            assert_eq!(f.instance().len(), 16);
            assert_eq!(f.mailbox(), node.mailbox());
            assert!(matches!(f.policy(&group).unwrap(), Json::Object(_)));
            assert_ne!(f.client_members(&group).unwrap().len(), 0);
            let _ = f.epoch(&group).unwrap();
            assert_ne!(f.members(&group).unwrap().len(), 0);
            assert_eq!(f.group_status(&group).unwrap().as_deref(), Some("active"));
            assert!(f.groups().unwrap().iter().any(|(g, _)| *g == group));
            assert_eq!(f.outbox_state("no such message").unwrap(), None);
            let before = count(f.tx(), "SELECT 1 FROM events");
            f.emit(&group, "floor_changed", Json::Object(vec![]))
                .unwrap();
            let recorded = f.record(&group, "floor_changed", "c", Json::Object(vec![]));
            assert_eq!(recorded.unwrap(), Value::Null);
            assert_eq!(count(f.tx(), "SELECT 1 FROM events"), before + 2);
            for bad in [MALFORMED, UNKNOWN] {
                assert!(matches!(f.epoch(bad), Err(floor::Error::Host(_))), "{bad}");
            }
            // The send path refuses a body that isn't a floor's: the copy's
            // refusal propagates, the grant's is its answer.
            let copy = f.queue_copy(&group, Json::Null, Vec::new());
            assert!(
                matches!(&copy, Err(floor::Error::Host(code)) if code == "bad_request"),
                "{copy:?}"
            );
            let grant = f.queue_grant(&group, Json::Null, "human");
            assert!(
                matches!(&grant, Err(floor::GrantError::Refused(_))),
                "{grant:?}"
            );
            // An event the transaction can't record is the host's failure.
            f.tx().execute("DROP TABLE events", &[]).unwrap();
            let data = || Json::Object(vec![]);
            assert!(matches!(
                f.emit(&group, "floor_changed", data()),
                Err(floor::Error::Host(_))
            ));
            assert!(matches!(
                f.record(&group, "floor_changed", "c", data()),
                Err(floor::Error::Host(_))
            ));
            drop(f);
            assert_eq!(host.seam(), None);
            // A seam the send path hits is the route's, named.
            assert!(matches!(route_seam(host, SEND), floor::Error::Storage(_)));
            assert_eq!(host.seam(), Some(SEND));
        });
    }

    /// A commit a route queues (`Engine._enqueue("commit", …)`) wakes the
    /// outbox once the route commits, as `_enqueue` sets `_outbox_wake`; a
    /// route that rolls back keeps no row and wakes nothing.
    #[tokio::test]
    async fn a_routes_commit_wakes_the_outbox_once_committed() {
        let (_dir, node, group) = node();
        let intent = Json::Object(vec![("type".into(), Json::String("present".into()))]);
        let rows = |node: &Native| {
            crate::node::test_support::query(
                node,
                "SELECT COUNT(*) FROM outbox WHERE kind = 'commit'",
            )
        };
        let before = rows(&node);
        let wakes = node.outbox_wakes();
        within(&node, |host| {
            let mut tx = host.t.lend();
            ConnectionsHost::enqueue_commit(host, &mut **tx, &group, &intent).unwrap();
            drop(tx);
            assert_eq!(node.outbox_wakes(), wakes, "not before the commit");
        });
        assert_eq!(rows(&node), before, "rolled back: no row");
        assert_eq!(node.outbox_wakes(), wakes, "rolled back: not woken");
        node.transact(None, |t| {
            let host = ApiHost::new(t);
            let mut tx = t.lend();
            ConnectionsHost::enqueue_commit(&host, &mut **tx, &group, &intent).unwrap();
            Ok(())
        })
        .unwrap();
        assert_ne!(rows(&node), before, "queued");
        assert_eq!(node.outbox_wakes(), wakes + 1, "woken once committed");
    }

    /// The succession's host wakes the group timer (`Groups.wake`) once the
    /// route commits, and not when it rolls back: a pass before the commit
    /// would find nothing to do.
    #[tokio::test]
    async fn the_succession_host_wakes_the_group_timer_once_the_route_commits() {
        use crate::succession::SuccessionHost;
        let (_dir, node, _group) = node();
        let woken = || {
            std::pin::pin!(node.group_wake.notified())
                .as_mut()
                .poll(&mut std::task::Context::from_waker(std::task::Waker::noop()))
                .is_ready()
        };
        within(&node, |host| SuccessionNode::new(host).wake_groups());
        assert!(!woken(), "rolled back");
        node.transact(None, |t| {
            SuccessionNode::new(&ApiHost::new(t)).wake_groups();
            Ok(())
        })
        .unwrap();
        assert!(woken(), "committed");
    }

    /// The succession's host: the core's policy, an audit row of the route's
    /// time, events through the batch, a commit and an app message queued,
    /// and no seam.
    #[tokio::test]
    async fn the_succession_host_reads_and_writes_where_the_pythons_does() {
        use crate::succession::SuccessionHost;
        let (_dir, node, group) = node();
        within(&node, |host| {
            let h = SuccessionNode::new(host);
            assert_eq!(h.now(), host.t.now_secs());
            assert_eq!(h.me(), node.me());
            assert_eq!(h.instance_id_hex().len(), 16);
            assert_ne!(h.policy(&group).unwrap(), Vec::<u8>::new());
            assert!(h.policy(MALFORMED).is_err());
            assert!(h.policy(UNKNOWN).is_err());
            {
                let mut tx = host.t.lend();
                let audited = count(&**tx, "SELECT 1 FROM audit");
                h.audit(&mut **tx, &group, "ac:v0:p", "drop", "why")
                    .unwrap();
                assert_eq!(count(&**tx, "SELECT 1 FROM audit"), audited + 1);
                let data = Json::Object(vec![]);
                assert_eq!(h.told(&mut **tx, &group, "k", "c", &data).unwrap(), None);
                assert!(
                    h.told(&mut NoWrites(&mut **tx), &group, "k", "c", &data)
                        .is_err()
                );
                let queued = count(&**tx, "SELECT 1 FROM outbox");
                h.enqueue_commit(&mut **tx, &group, &Json::Object(vec![]))
                    .unwrap();
                assert_eq!(count(&**tx, "SELECT 1 FROM outbox"), queued + 1);
                h.enqueue_app(&mut **tx, &group, &Json::Null, "m").unwrap();
                assert_eq!(count(&**tx, "SELECT 1 FROM outbox"), queued + 2);
            }
            h.notify_soon(Vec::new());
            // The group timer is woken once the route commits: this one
            // rolls back.
            h.wake_groups();
            h.emit(&group, "succession_vote", &Json::Object(vec![]))
                .unwrap();
            assert_eq!(h.msg_id().len(), 22);
            let inner = Value::from(&h.inner("k", &Json::Null, &[], "agent", 0));
            assert_eq!(
                (&inner["kind"], &inner["origin"]),
                (&json!("k"), &json!("agent"))
            );
            h.refuse_if_ending(&group).unwrap();
            assert_eq!(h.refuse_if_ending(UNKNOWN).unwrap_err().status, 404);
            assert_eq!(host.seam(), None);
            h.group_or_raise(&group).unwrap();
            assert_eq!(h.group_or_raise(UNKNOWN).unwrap_err().status, 404);
            assert!(h.sign_vote(b"p", b"g", "ac:v0:p", 0, 0).is_err());
            // The group's own id and policy: a policy that doesn't parse, and
            // a vote the core won't sign (a lifetime of 0), are each refused
            // with the core's reason.
            let gid = agentconnect_core::encoding::b64_decode(&group, "group_id").unwrap();
            let policy = h.policy(&group).unwrap();
            assert!(h.sign_vote(b"p", &gid, "ac:v0:p", 0, 1).is_err());
            assert!(h.sign_vote(&policy, &gid, &node.me(), 0, 0).is_err());
            let mut ran = false;
            h.transaction(&mut |_| {
                ran = true;
                Ok(())
            })
            .unwrap();
            assert!(ran);
            // A group row the store can't read: `500 internal`.
            host.t
                .lend()
                .execute("UPDATE groups SET tier = 'yes'", &[])
                .unwrap();
            assert_eq!(h.group_or_raise(&group).unwrap_err().status, 500);
        });
    }
}
