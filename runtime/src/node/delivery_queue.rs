//! The node's delivery queue ([`crate::delivery_queue`]): the adapter the
//! MCP host registers, bound to the node's own store.

use std::sync::{Arc, Weak};

use super::Node;
use crate::delivery_queue::{DeliveryQueue, QueueStore};
use crate::platform::{Storage as _, StorageError, Timer, Transport, Tx};

/// The node's store as the queue reaches it: each call one transaction of
/// the runtime database, failing once the node is gone or stopped. A stop
/// waits for one under way ([`Node::lend`]). The SSE hubs reach it so too.
pub(super) struct NodeStore<T: Transport + 'static, M: Timer + 'static>(
    pub(super) Weak<Node<T, M>>,
);

impl<T: Transport + 'static, M: Timer + 'static> QueueStore for NodeStore<T, M> {
    fn tx(
        &self,
        f: &mut dyn FnMut(&mut dyn Tx) -> Result<(), StorageError>,
    ) -> Result<(), StorageError> {
        let stopped = || StorageError::Backend("the node is stopped".into());
        let node = self.0.upgrade().ok_or_else(stopped)?;
        let lent = node.lend().ok_or_else(stopped)?;
        lent.databases.store().transaction(|tx| f(tx))
    }
}

impl<T: Transport + 'static, M: Timer + 'static> Node<T, M> {
    /// The node's delivery queue, bound to its store (`bind_store`): what
    /// the MCP host registers as its adapter ([`crate::delivery_queue::ADAPTER_NAME`])
    /// and the deliveries routes take from. One queue per node, whoever
    /// asks.
    #[must_use]
    pub fn delivery_queue(self: &Arc<Self>) -> Arc<DeliveryQueue<M>> {
        self.delivery_queue
            .bind_store(Arc::new(NodeStore(Arc::downgrade(self))));
        Arc::clone(&self.delivery_queue)
    }

    /// Whether the delivery queue is one of the adapters the node started
    /// (`ApiServer._queue`): the deliveries routes take from it, and answer
    /// 409 `no_deliveries` without it. An adapter merely named `mcp` isn't
    /// the queue.
    #[must_use]
    pub fn serves_deliveries(&self) -> bool {
        self.adapters.registry().is_some_and(|r| r.queue)
    }

    /// The delivery queue if it is one of the node's adapters
    /// ([`Node::serves_deliveries`]): registered, so its store is bound.
    pub(crate) fn served_queue(&self) -> Option<Arc<DeliveryQueue<M>>> {
        self.serves_deliveries()
            .then(|| Arc::clone(&self.delivery_queue))
    }
}

#[cfg(test)]
mod tests;
