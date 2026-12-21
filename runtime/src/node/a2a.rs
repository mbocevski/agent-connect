//! The A2A adapter's context on the node (ADR-011, its 2026-12-21
//! amendment): kept and read here for the adapter, which still decides
//! what to keep, and withdrawn by the node itself in the step that ends a
//! sender's connection (`drop_pending_from`).

use super::Node;
use super::deliveries::deliverable_in;
use crate::platform::{Storage as _, StorageError, Timer, Transport, Tx};
use crate::store::a2a::{self, Task};
use crate::store::{a2a_context, tasks};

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

    /// One transaction of the node's store, for the A2A adapter's own
    /// tables.
    fn a2a_tx<R>(
        &self,
        f: impl FnOnce(&mut dyn Tx) -> Result<R, StorageError>,
    ) -> Result<R, StorageError> {
        let databases = self.databases().ok_or_else(stopped)?;
        databases.store().transaction(f)
    }

    /// The A2A adapter's task `task_id` (`Store.a2a_task`), if it is kept.
    ///
    /// # Errors
    ///
    /// [`StorageError`] from the store, or for a node that is stopped.
    pub fn a2a_task(&self, task_id: &str) -> Result<Option<Task>, StorageError> {
        self.a2a_tx(|tx| a2a::task(&*tx, task_id))
    }

    /// Keep the A2A adapter's task `task_id` (`Store.a2a_task_put`): see
    /// [`a2a::task_put`].
    ///
    /// # Errors
    ///
    /// [`StorageError`] from the store, or for a node that is stopped.
    #[allow(clippy::too_many_arguments)]
    pub fn a2a_task_put(
        &self,
        task_id: &str,
        group_id: &str,
        requester: &str,
        instance: &str,
        msg_id: &str,
        now: i64,
        keep: i64,
    ) -> Result<(), StorageError> {
        self.a2a_tx(|tx| {
            a2a::task_put(
                tx, task_id, group_id, requester, instance, msg_id, now, keep,
            )
        })
    }

    /// Whether the A2A adapter handled the key hashed to `h` already
    /// (`Store.a2a_seen_has`).
    ///
    /// # Errors
    ///
    /// [`StorageError`] from the store, or for a node that is stopped.
    pub fn a2a_seen_has(&self, h: &str) -> Result<bool, StorageError> {
        self.a2a_tx(|tx| a2a::seen_has(&*tx, h))
    }

    /// The A2A adapter's newest seen entry's number (`Store.a2a_seen_last`).
    ///
    /// # Errors
    ///
    /// [`StorageError`] from the store, or for a node that is stopped.
    pub fn a2a_seen_last(&self) -> Result<i64, StorageError> {
        self.a2a_tx(|tx| a2a::seen_last(&*tx))
    }

    /// Keep `h` as seen by the A2A adapter, numbered `n`
    /// (`Store.a2a_seen_add`).
    ///
    /// # Errors
    ///
    /// [`StorageError`] from the store, or for a node that is stopped.
    pub fn a2a_seen_add(&self, h: &str, n: i64) -> Result<(), StorageError> {
        self.a2a_tx(|tx| a2a::seen_add(tx, h, n))
    }

    /// Forget the A2A adapter's seen entries numbered `upto` or lower
    /// (`Store.a2a_seen_prune`).
    ///
    /// # Errors
    ///
    /// [`StorageError`] from the store, or for a node that is stopped.
    pub fn a2a_seen_prune(&self, upto: i64) -> Result<(), StorageError> {
        self.a2a_tx(|tx| a2a::seen_prune(tx, upto))
    }

    /// Whether the request `request` this instance sent in `group_id` asked
    /// `identity`'s instance `instance` (`Store.request_asks`, SPEC 9.3):
    /// the A2A adapter's facade takes a reply only from a member it asked.
    ///
    /// # Errors
    ///
    /// [`StorageError`] from the store, or for a node that is stopped.
    pub fn a2a_request_asks(
        &self,
        group_id: &str,
        request: &str,
        identity: &str,
        instance: &str,
    ) -> Result<bool, StorageError> {
        self.a2a_tx(|tx| tasks::request_asks(&*tx, group_id, request, identity, instance))
    }

    /// Forget every group's context, as a restart forgets the Python
    /// adapter's: at the node's start, before anything is delivered.
    pub(super) fn clear_a2a_context(&self) -> Result<(), StorageError> {
        let databases = self.databases().ok_or_else(stopped)?;
        databases.store().transaction(a2a_context::clear)
    }
}

#[cfg(test)]
mod tests {
    use crate::node::test_support::node;

    /// The adapter's task map, seen set and request check reach the node's
    /// store, each in its own transaction.
    #[test]
    fn the_adapters_tables_are_the_nodes() {
        let (_dir, node, _) = node();
        assert_eq!(node.a2a_task("t1").unwrap(), None);
        node.a2a_task_put("t1", "g", "ac:v0:a", "i1", "m1", 5, 2)
            .unwrap();
        assert_eq!(
            node.a2a_task("t1").unwrap(),
            Some(("g".into(), "ac:v0:a".into(), "i1".into(), "m1".into()))
        );
        assert_eq!(node.a2a_seen_last().unwrap(), 0);
        node.a2a_seen_add("h1", 1).unwrap();
        assert!(node.a2a_seen_has("h1").unwrap());
        assert_eq!(node.a2a_seen_last().unwrap(), 1);
        node.a2a_seen_prune(1).unwrap();
        assert!(!node.a2a_seen_has("h1").unwrap());
        assert!(!node.a2a_request_asks("g", "m1", "ac:v0:a", "i1").unwrap());
        node.clear_a2a_context().unwrap();
        assert_eq!(node.a2a_context("g").unwrap(), Vec::<String>::new());
    }

    /// A stopped node keeps and reads nothing: each call fails as a store
    /// that's gone.
    #[tokio::test]
    async fn a_stopped_node_refuses_the_adapters_calls() {
        let (_dir, node, _) = node();
        node.stop().await;
        assert!(node.a2a_context("g").is_err());
        assert!(
            node.a2a_context_keep("g", "ac:v0:a", "i", "m", "{}", 5)
                .is_err()
        );
        assert!(node.a2a_task("t1").is_err());
        assert!(node.clear_a2a_context().is_err());
    }
}
