//! The A2A adapter's context on the node (ADR-011, its 2026-12-21
//! amendment): kept and read here for the adapter, which still decides
//! what to keep, and withdrawn by the node itself in the step that ends a
//! sender's connection (`drop_pending_from`).

use super::Node;
use super::deliveries::deliverable_in;
use crate::platform::{Storage as _, StorageError, Timer, Transport};
use crate::store::a2a_context;

fn stopped() -> StorageError {
    StorageError::Backend("the node is stopped".into())
}

impl<T: Transport + 'static, M: Timer + 'static> Node<T, M> {
    /// Keep `entry`, the JSON text the A2A adapter's `_remember` made of
    /// `sender`'s message `msg_id` from its instance `instance`, as
    /// `group_id`'s context, which keeps its newest `cap` entries; `false`,
    /// keeping nothing, once that message may no longer reach the agent
    /// ([`deliverable_in`]): its sender's connection is ending or ended, or the
    /// message was dropped. One transaction, so a revoke that commits
    /// before it is seen, and one after it withdraws what it kept.
    ///
    /// # Errors
    ///
    /// [`StorageError`] from the store, or for a node that is stopped.
    pub fn a2a_context_keep(
        &self,
        group_id: &str,
        sender: &str,
        instance: &str,
        msg_id: &str,
        entry: &str,
        cap: usize,
    ) -> Result<bool, StorageError> {
        let databases = self.databases().ok_or_else(stopped)?;
        databases.store().transaction(|tx| {
            if !deliverable_in(&*tx, group_id, sender, instance, msg_id)? {
                return Ok(false);
            }
            a2a_context::keep(tx, group_id, sender, instance, msg_id, entry, cap)?;
            Ok(true)
        })
    }

    /// `group_id`'s context, each entry's JSON text, oldest first: what the
    /// A2A adapter shows its local agent alongside the next message.
    ///
    /// # Errors
    ///
    /// [`StorageError`] from the store, or for a node that is stopped.
    pub fn a2a_context(&self, group_id: &str) -> Result<Vec<String>, StorageError> {
        let databases = self.databases().ok_or_else(stopped)?;
        databases
            .store()
            .transaction(|tx| a2a_context::entries(&*tx, group_id))
    }

    /// Forget every group's context, as a restart forgets the Python
    /// adapter's: at the node's start, before anything is delivered.
    pub(super) fn clear_a2a_context(&self) -> Result<(), StorageError> {
        let databases = self.databases().ok_or_else(stopped)?;
        databases.store().transaction(a2a_context::clear)
    }
}
