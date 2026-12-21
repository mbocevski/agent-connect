//! The node's SSE hubs ([`crate::sse`]): the adapters the hosts register
//! for the event stream, bound to the node's own store.

use std::sync::Arc;

use super::Node;
use super::delivery_queue::NodeStore;
use crate::platform::{Timer, Transport};
use crate::sse::SseHub;

impl<T: Transport + 'static, M: Timer + 'static> Node<T, M> {
    /// The node's SSE hub, the main agent's or the restricted tier's
    /// (`restricted`), bound to its store (`bind_store`): what a host
    /// registers as its adapter ([`crate::sse::ADAPTER_NAME`],
    /// [`crate::sse::RESTRICTED_NAME`]) and the event stream reads. One of
    /// each per node, whoever asks.
    #[must_use]
    pub fn sse_hub(self: &Arc<Self>, restricted: bool) -> Arc<SseHub> {
        let hub = &self.sse_hubs[usize::from(restricted)];
        hub.bind_store(Arc::new(NodeStore(Arc::downgrade(self))));
        Arc::clone(hub)
    }
}

#[cfg(test)]
mod tests;
