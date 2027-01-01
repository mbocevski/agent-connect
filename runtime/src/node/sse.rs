//! The node's SSE hubs ([`crate::sse`]): the adapters the hosts register
//! for the event stream, bound to the node's own store.

use std::sync::Arc;

use super::Node;
use super::delivery_queue::NodeStore;
use crate::delivery::Adapter;
use crate::platform::{Spawn, Timer, Transport};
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

    /// An SSE hub with custom retention and subscriber queue size, bound to
    /// this node's store, for vector replay.
    #[cfg(any(test, feature = "testing"))]
    #[must_use]
    pub fn sse_hub_for_testing(
        self: &Arc<Self>,
        restricted: bool,
        retention_secs: i64,
        subscriber_queue: usize,
    ) -> Arc<SseHub> {
        let hub = Arc::new(
            SseHub::new(restricted, Arc::clone(&self.clock), retention_secs)
                .with_subscriber_queue(subscriber_queue),
        );
        hub.bind_store(Arc::new(NodeStore(Arc::downgrade(self))));
        hub
    }

    /// Whether `adapter` is this node's SSE hub of that audience itself,
    /// not merely one named as it.
    pub(super) fn is_sse_hub(&self, adapter: &Arc<dyn Adapter>, restricted: bool) -> bool {
        let hub = &self.sse_hubs[usize::from(restricted)];
        std::ptr::addr_eq(Arc::as_ptr(adapter), Arc::as_ptr(hub))
    }

    /// The node's SSE hub of that audience if it is one of the adapters the
    /// node started (`ApiServer._events`'s hub): registered, so its store
    /// is bound. The event stream answers 409 `no_sse_adapter` without it.
    pub(crate) fn served_sse(&self, restricted: bool) -> Option<Arc<SseHub>> {
        self.adapters
            .registry()
            .is_some_and(|r| r.sse[usize::from(restricted)])
            .then(|| Arc::clone(&self.sse_hubs[usize::from(restricted)]))
    }

    /// Start the served hubs' retention timer, if any is served: their
    /// feeds lose what is past their retention on a timer, traffic or not
    /// (`SseAdapter._run_purger`).
    pub(super) fn start_sse_purge(self: &Arc<Self>, spawn: &dyn Spawn) {
        let hubs: Vec<_> = [false, true]
            .into_iter()
            .filter_map(|restricted| self.served_sse(restricted))
            .collect();
        if hubs.is_empty() {
            return;
        }
        let node = Arc::downgrade(self);
        self.spawn_worker(spawn, "sse_purge", move || {
            let (node, hubs) = (node.clone(), hubs.clone());
            Box::pin(async move {
                if let Some(node) = node.upgrade() {
                    node.sse_purge_worker(&hubs).await;
                }
            })
        });
    }

    /// The served hubs' retention timer (`SseAdapter._run_purger`): each
    /// feed loses what is past its retention now, then every interval the
    /// shortest of theirs, until the node stops. A purge that fails is
    /// logged and tried at the next interval.
    pub(super) async fn sse_purge_worker(&self, hubs: &[Arc<SseHub>]) {
        let Some(interval) = hubs.iter().map(|h| h.purge_interval()).min() else {
            return;
        };
        loop {
            for hub in hubs {
                if let Err(e) = hub.purge() {
                    tracing::warn!(error = %e, "sse_purge_failed");
                }
            }
            let next = self.clock.now() + interval;
            self.timer.sleep_until(next).await;
        }
    }
}

#[cfg(test)]
mod tests;
