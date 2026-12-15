//! The introductions' host on the node (MAR-389, N3b; ADR-007 Decision 5):
//! what a received `control.introduction` needs, over the transaction of
//! the message's effects.
//!
//! The receive side is the node's: the members and the group's status read
//! from the transaction, the events the introductions tell the human
//! recorded through it and handed on once it commits, the audit row of a
//! dropped introduction written in it. What isn't ported yet is a seam: the
//! sending side (the local API's introductions route), and
//! what the sending side asks of the groups and the send path (porter2).
//! A seam records which port it hit ([`IntroHost::seam`]) and fails, so the
//! transaction rolls back and the message waits for that port.
//! Until the standing rules count here (the start-up isolation check, which
//! the node doesn't hold yet), they count for nothing.

use std::cell::Cell;

use serde_json::Value;

use super::tx::InTx;
use crate::errors::ApiError;
use agentconnect_core::introduction::Origin;

use crate::introductions::{DecidingHost, IntroductionsHost, Member};
use crate::platform::{StorageError, Timer, Transport, Tx};
use crate::pyjson::Json;
use crate::store::policy::{AuditRow, audit_add};
use crate::store::{groups, members};

/// The introductions' host over a message's transaction.
pub(super) struct IntroHost<'b, 'a, T: Transport + 'static, M: Timer + 'static> {
    t: &'b InTx<'a, T, M>,
    seam: Cell<Option<&'static str>>,
}

impl<'b, 'a, T: Transport + 'static, M: Timer + 'static> IntroHost<'b, 'a, T, M> {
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

    fn hit(&self, port: &'static str) -> StorageError {
        if self.seam.get().is_none() {
            self.seam.set(Some(port));
        }
        StorageError::NotPorted(port)
    }

    fn refused(&self, port: &'static str) -> ApiError {
        let _ = self.hit(port);
        ApiError::new(501, "not_ported", port)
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

/// The sending side's signing and queueing: reached only after
/// `refuse_if_ending`, the groups' port, so they wait for it.
const SENDING: &str = "introductions sending: groups: porter2";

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
                verified: m.verified,
                instances: m.instances.iter().map(instance_id).collect(),
            })
            .collect())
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
        };
        audit_add(tx, &row, self.t.node.kept.audit)
    }

    /// `Engine._refuse_if_ending`: the groups' port (porter2).
    fn refuse_if_ending(&self, _: &str) -> Result<(), ApiError> {
        Err(self.refused("groups: porter2"))
    }

    /// `Freshness.is_stale`: the groups' port (porter2).
    fn is_stale(&self, _: &str) -> bool {
        let _ = self.hit("freshness: porter2");
        true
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

    fn create_introduction(
        &self,
        _: &[u8],
        _: &str,
        _: &str,
        _: u64,
        _: u64,
        _: Origin,
    ) -> Result<Vec<u8>, String> {
        let _ = self.hit(SENDING);
        Err(format!("not_ported: {SENDING}"))
    }

    /// `Engine.inner`: the send port (porter2).
    fn inner(&self, _: &str, _: &Json, _: &[String], _: &str, _: i64) -> Json {
        let _ = self.hit("send: porter2");
        Json::Null
    }

    fn msg_id(&self) -> String {
        let _ = self.hit(SENDING);
        String::new()
    }

    fn enqueue_app(&self, _: &mut dyn Tx, _: &str, _: &Json, _: &str) -> Result<(), StorageError> {
        Err(self.hit(SENDING))
    }

    /// The route's transaction, lent: a service's `with store.tx()` inside
    /// it is the route's, as the Python's nests.
    fn transaction(
        &self,
        f: &mut dyn FnMut(&mut dyn Tx) -> Result<(), StorageError>,
    ) -> Result<(), StorageError> {
        let mut tx = self.t.lend();
        f(&mut **tx)
    }
}
