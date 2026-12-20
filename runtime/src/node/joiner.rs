//! The joiner's side on the node ([`crate::welcome`]): a Welcome for one of
//! this instance's pending joins joined through the core client, its group
//! recorded in the daemon database, and the frames parked for it released
//! to follow it.
//!
//! What the node doesn't run yet: a Welcome that rejoins a group the store
//! still holds (the groups' rejoin) waits for the groups' port, its journal
//! entry kept, as the joins' failure after the core joined always is; the
//! capabilities and the Agent Card after a join are logged and skipped, and
//! the join holds, as a knock's join does.

use std::sync::{Arc, PoisonError};

use agentconnect_core::Error as CoreError;
use agentconnect_core::rng::Rng;
use agentconnect_core::{InviteLink, InviteMeta, Rejoin};
use serde_json::Value;
use zeroize::Zeroizing;

use super::inbound::not_ported;
use super::storage::NodeStorage;
use super::tx::InTx;
use super::{Databases, Node};
use crate::emit::{self, Event, Recording};
use crate::inbound::{Failure, Kind};
use crate::joins::malformed::Unread;
use crate::platform::{FailpointError, Timer, Transport, Tx};
use crate::pyjson::Json;
use crate::store::Store;
use crate::welcome::{self, GroupMeta, JoinerHost};

/// The joiner's host over the node, for one Welcome.
pub(super) struct NodeJoiner<'n, T: Transport + 'static, M: Timer + 'static> {
    node: &'n Node<T, M>,
    databases: Arc<Databases>,
    store: Store<NodeStorage>,
}

impl<'n, T: Transport + 'static, M: Timer + 'static> NodeJoiner<'n, T, M> {
    pub(super) fn new(node: &'n Node<T, M>) -> Result<Self, Failure> {
        let databases = node
            .databases()
            .ok_or_else(|| super::inbound::storage("stopped"))?;
        let store = Store::new(NodeStorage::new(&databases));
        Ok(Self {
            node,
            databases,
            store,
        })
    }

    fn client(&self) -> super::ClientGuard<'_> {
        self.databases
            .client()
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    fn group(&self, gid: &[u8]) -> Result<agentconnect_core::Group, CoreError> {
        self.client()
            .load_group(gid)?
            .ok_or(CoreError::Malformed("the joined group"))
    }
}

impl<T: Transport + 'static, M: Timer + 'static> JoinerHost for NodeJoiner<'_, T, M> {
    type Storage = NodeStorage;

    fn store(&self) -> &Store<NodeStorage> {
        &self.store
    }
    fn now(&self) -> i64 {
        self.node.now_secs()
    }
    fn me(&self) -> String {
        self.node.me()
    }
    fn display_name(&self) -> String {
        self.node.display_name.clone()
    }
    fn default_adapter(&self) -> String {
        self.node.default_adapter.clone()
    }
    fn join_url(&self, invite_id: &str) -> Result<Option<Zeroizing<Vec<u8>>>, Unread> {
        self.node
            .keys()
            .get(&format!("join/{invite_id}"))
            .map_err(|_| Unread)
    }
    /// The node arms no failpoints.
    fn failpoint(&self, _: &str) -> Result<(), FailpointError> {
        Ok(())
    }
    fn join(
        &self,
        link: &InviteLink,
        meta: &[u8],
        wrapped: &[u8],
        (key, context): (&str, &[u8]),
        known: &[Vec<u8>],
        rejoin: Option<&Rejoin>,
    ) -> Result<Vec<u8>, CoreError> {
        let expected = InviteMeta::from_json(meta)?;
        let joined = self.client().join_journaled_rejoining(
            link.secret(),
            &expected,
            wrapped,
            key,
            context,
            known,
            rejoin,
        )?;
        Ok(joined.value.group_id().to_vec())
    }
    fn group_meta(&self, gid: &[u8]) -> Result<GroupMeta, CoreError> {
        let meta = self.group(gid)?.meta()?;
        Ok(GroupMeta {
            name: meta.name,
            purpose: meta.purpose,
            created_by: meta.created_by,
        })
    }
    fn group_epoch(&self, gid: &[u8]) -> Result<i64, CoreError> {
        Ok(i64::try_from(self.group(gid)?.epoch()).unwrap_or(i64::MAX))
    }
    fn journal_consume(&self, key: &str) {
        // Suppressed, as the Python's is: the entry is consumed again.
        let _ = self.client().journal_consume(None, key);
    }
    fn knock_welcome(&self, env: &Value, wrapped: &[u8]) -> Result<Option<String>, Failure> {
        self.node.knock_welcome(env, wrapped)
    }
    /// The groups' rejoin: its port. The core has joined, so the Welcome's
    /// journal entry stays, to be finished once it is on the node.
    fn rejoined(&self, _: &mut dyn Tx, _: &str, _: &GroupMeta) -> Result<Json, Failure> {
        Err(not_ported("2c groups"))
    }
    fn tell_rejoined(&self, _: &mut dyn Tx, _: &str, _: &Json, _: &str) -> Result<(), Failure> {
        Err(not_ported("2c groups"))
    }
    /// The joined group's view, read from the core into the join's
    /// transaction (the node's view refresh): a refresh that would raise
    /// what only a node transaction tells fails alone, as nobody carries
    /// it over.
    fn refresh(&self, tx: &mut dyn Tx, group_id: &str) -> Result<(), Failure> {
        let t = InTx::lent_to(self.node, &self.databases, self.node.now_secs(), tx);
        super::groups::refresh_view_in(&t, group_id)?;
        if t.raised_nothing() && !t.outbox_woken() {
            Ok(())
        } else {
            Err(Failure {
                kind: Kind::Fails,
                group_id: Some(group_id.to_owned()),
                reason: "a join's refresh raised what only a node transaction tells".into(),
            })
        }
    }
    /// The groups port: the join holds, and the capabilities go once it is
    /// on the node.
    fn send_capabilities(&self, _: &str) {
        tracing::info!(port = "groups", "capabilities_not_sent");
    }
    /// The Agent Card port: the join holds, and the card goes once it is on
    /// the node.
    fn send_card(&self, _: &str, _: &[&str]) {
        tracing::info!(port = "agent card", "card_not_sent");
    }
    fn forget_secret(&self, name: &str) {
        if self.node.forget_secret(name).is_err() {
            // The kind only: the name says whose join it was.
            tracing::warn!(error = "StorageError", "secret_not_forgotten");
        }
    }
    fn wake_freshness(&self) {
        self.node.fresh.wake.notify_one();
    }
    fn events(&self) -> &dyn Recording {
        self.node
    }
    fn rng(&self) -> &Rng {
        self.node.event_rng()
    }
    /// Told at once: the joiner calls it once its transaction committed.
    fn notify_soon(&self, events: Vec<Event>) {
        for event in &events {
            if emit::queue(self.node, event).is_err() {
                tracing::warn!(r#type = %event.kind, "event_not_handed_on");
            }
        }
    }
    fn ack(&self, msg_id: &str) {
        self.node.send_ack(msg_id);
    }
    fn pulse(&self) {
        Recording::pulse(self.node);
    }
}

impl<T: Transport + 'static, M: Timer + 'static> Node<T, M> {
    /// A Welcome (`_on_welcome_env`): one of this node's pending joins, or
    /// else one of its knocks, joins its group, and the frames parked for
    /// that group follow it; one nothing opened is recorded and acked.
    pub(super) fn on_welcome_env(&self, env: &Value) -> Result<(), Failure> {
        let joiner = NodeJoiner::new(self)?;
        if let Some(group_id) = welcome::on_welcome_env(&joiner, env)? {
            // Each is a message of its own: handled after this frame, so
            // that a failure in one is neither the Welcome's nor another's.
            self.release_parked(&group_id);
        }
        Ok(())
    }

    /// Finish a join the core journalled (`_finish_welcome`, from the
    /// journal replay): `invite_id` as the entry's context spells it.
    pub(super) fn finish_welcome(
        &self,
        env: &Value,
        invite_id: &str,
        gid: &[u8],
        sender: &str,
    ) -> Result<(), Failure> {
        let joiner = NodeJoiner::new(self)?;
        welcome::finish_welcome(&joiner, env, invite_id, gid, Some(sender)).map(drop)
    }
}

#[cfg(test)]
mod tests;
