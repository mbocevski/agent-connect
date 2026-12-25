//! The node's delivery queue ([`crate::delivery_queue`]): the adapter the
//! MCP host registers, bound to the node's own store.

use std::sync::{Arc, Weak};

use super::Node;
use crate::delivery_queue::{ADAPTER_NAME, DeliveryQueue, QueueStore};
use crate::inbound::Failure;
use crate::platform::{Storage as _, StorageError, Timer, Transport, Tx};
use crate::pyjson::Json;
use crate::store::{kv, queue};

/// The `kv` key of the newest queued message the human was told that
/// nothing serves (`queue_unserved`), by its `seq` in the queue.
const UNSERVED_TOLD: &str = "queue/unserved_told";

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
        let node = self.0.upgrade().ok_or(StorageError::Stopped)?;
        let lent = node.lend().ok_or(StorageError::Stopped)?;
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

    /// As the adapters start without the queue: tell the human of the
    /// messages an MCP session left in it (`queue_unserved`, with their
    /// number alone), which no adapter here delivers. Told once: the newest
    /// is remembered with the event, and a later start tells again only if
    /// a newer one was left. A notice that can't be recorded is logged, and
    /// the next start tries again.
    pub(super) fn announce_unserved_queue(&self) {
        let told = self.transact(None, |t| {
            let Some((messages, newest)) = t.stored(|tx| queue::left(&*tx, ADAPTER_NAME))? else {
                return Ok(None);
            };
            if t.stored(|tx| unserved_told(&*tx))? >= newest {
                return Ok(None);
            }
            let data = Json::Object(vec![("messages".into(), Json::Number(messages.into()))]);
            // Its id is the newest message's: never the same notice twice.
            let newest = newest.to_string();
            t.emit(None, "queue_unserved", Some(&newest), &data)?;
            t.stored(|tx| kv::set(tx, UNSERVED_TOLD, &newest))?;
            Ok::<_, Failure>(Some(messages))
        });
        match told {
            Ok(Some(messages)) => tracing::warn!(count = messages, "queue_unserved"),
            Ok(None) => {}
            Err(failure) => tracing::warn!(reason = %failure.reason, "queue_unserved_untold"),
        }
    }
}

/// The `seq` of the newest message told ([`UNSERVED_TOLD`]); 0 for none, or
/// for one that isn't a number, which the next notice writes anew.
fn unserved_told(tx: &dyn Tx) -> Result<i64, StorageError> {
    Ok(kv::get(tx, UNSERVED_TOLD)?.map_or(0, |raw| raw.parse().unwrap_or(0)))
}

#[cfg(test)]
mod tests;
