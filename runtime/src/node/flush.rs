//! The wait a host's stop gives queued sends (`Runtime._flush`).
//!
//! A host that stops calls [`Node::flush`] first, while its local API still
//! answers, then stops the API's server, then the node ([`Node::stop`]):
//! `Runtime.stop`'s order. [`Node::stop`] itself flushes nothing, as
//! `Engine.stop` doesn't: whatever hasn't gone out by then stays in the
//! outbox for the next start.

use std::sync::Arc;
use std::time::Duration;

use super::Node;
use crate::platform::{Storage as _, StorageError, Timer, Transport};
use crate::store::outbox;

/// How long a stop lets queued sends go out (`STOP_FLUSH_SECS`).
pub const STOP_FLUSH: Duration = Duration::from_secs(3);

impl<T: Transport + 'static, M: Timer + 'static> Node<T, M> {
    /// Give the queued sends up to `within`, on the node's timer, to go out
    /// while the relay is connected. Ends as soon as nothing is queued, the
    /// link is down, the node stops, or the store can't be read; the
    /// limit holds whatever the relay does. Nothing is lost by its end:
    /// what is still queued goes at the next start.
    pub async fn flush(self: &Arc<Self>, within: Duration) {
        if within.is_zero() {
            return;
        }
        let Some(until) = self.timer.now().checked_add(within) else {
            return;
        };
        // Counted among the node's running work: a stop meanwhile ends the
        // wait, and lets go of the databases only once it has.
        let Some(_running) = self.track_as("flush") else {
            return;
        };
        let mut stop = self.stop.subscribe();
        let mut link = self.link.connected_changes();
        let mut changes = self.pulse_changes();
        let limit = self.timer.sleep_until(until);
        tokio::pin!(limit);
        loop {
            // Both marked seen before the outbox is read: a change after
            // the read isn't missed.
            changes.mark_unchanged();
            if !*link.borrow_and_update() {
                return;
            }
            match self.sends_queued() {
                Ok(true) => {}
                Ok(false) => return,
                Err(_) => {
                    tracing::warn!("stop_flush_store_failed");
                    return;
                }
            }
            tokio::select! {
                biased;
                _ = stop.wait_for(|s| *s) => return,
                () = &mut limit => return,
                _ = changes.changed() => {}
                _ = link.changed() => {}
            }
        }
    }

    /// Whether any row is queued in the outbox, whatever it holds.
    fn sends_queued(&self) -> Result<bool, StorageError> {
        let databases = self
            .databases()
            .ok_or_else(|| StorageError::Backend("stopped".into()))?;
        databases.store().transaction(|tx| outbox::any_queued(tx))
    }
}

#[cfg(test)]
mod tests {
    use std::future::Future;
    use std::pin::pin;
    use std::task::{Context, Poll, Waker};
    use std::time::UNIX_EPOCH;

    use serde_json::{Value, json};
    use tokio::task::JoinHandle;

    use super::*;
    use crate::node::outbox::tests::{
        Memory, connected, connected_to_peer, incoming_peer, next, query, queue, say, write,
    };
    use crate::node::test_support;
    use crate::platform::{
        FakeClock, ManualTimer, MemoryKeyStore, MemoryTransport, Peer, SqlValue, TokioSpawn,
        TransportError,
    };

    /// Let every task that can run do so.
    async fn settle() {
        for _ in 0..100 {
            tokio::task::yield_now().await;
        }
    }

    /// Whether `f` ends without waiting for anything.
    fn at_once(f: impl Future<Output = ()>) -> bool {
        pin!(f).poll(&mut Context::from_waker(Waker::noop())) == Poll::Ready(())
    }

    /// The node's outbox worker, as its start runs it.
    fn run_outbox(node: &Arc<Memory>) {
        let worker = Arc::clone(node);
        node.spawn_worker(
            &TokioSpawn::new(tokio::runtime::Handle::current()),
            "outbox",
            move || {
                let node = Arc::clone(&worker);
                Box::pin(async move { node.outbox_worker().await })
            },
        );
    }

    /// A connected node with its outbox worker running and one message
    /// queued and written to the relay, which hasn't answered; its id.
    async fn sending() -> (tempfile::TempDir, Arc<Memory>, Peer, String) {
        let (dir, node, group, mut peer) = connected_to_peer().await;
        let node = Arc::new(node);
        let msg_id = queue(&node, &group);
        run_outbox(&node);
        let frame: Value = next(&mut peer).await;
        assert_eq!(frame["env"]["msg_id"], msg_id.as_str());
        (dir, node, peer, msg_id)
    }

    /// A flush of `node` under way.
    async fn flushing(node: &Arc<Memory>) -> JoinHandle<()> {
        let node = Arc::clone(node);
        let flush = tokio::spawn(async move { node.flush(STOP_FLUSH).await });
        settle().await;
        flush
    }

    const STATES: &str = "SELECT state FROM outbox ORDER BY seq";

    fn one(state: &str) -> Vec<Vec<SqlValue>> {
        vec![vec![SqlValue::Text(state.into())]]
    }

    /// The flush holds the stop until the relay took what was queued, and
    /// ends then, not at its limit: the clock never moves.
    #[tokio::test]
    async fn a_queued_send_goes_out_before_the_flush_ends() {
        let (_dir, node, peer, msg_id) = sending().await;
        let before = node.timer.now();
        let flush = flushing(&node).await;
        assert!(!flush.is_finished(), "the relay hasn't taken it yet");
        say(&peer, &json!({"t": "accepted", "msg_id": msg_id}));
        flush.await.unwrap();
        assert_eq!(query(&node, STATES), one("done"));
        assert_eq!(node.timer.now(), before);
        node.stop().await;
    }

    /// Nothing queued, no time to wait, or a node already stopped: the
    /// flush doesn't wait. Rows already answered aren't waited for.
    #[tokio::test]
    async fn with_nothing_to_wait_for_the_flush_ends_at_once() {
        let (_dir, node, group, _peer) = connected().await;
        let node = Arc::new(node);
        assert!(at_once(node.flush(STOP_FLUSH)), "nothing queued");
        queue(&node, &group);
        assert!(!at_once(node.flush(STOP_FLUSH)), "one queued");
        assert!(at_once(node.flush(Duration::ZERO)), "no time given");
        write(&node, "UPDATE outbox SET state = 'failed'");
        assert!(at_once(node.flush(STOP_FLUSH)), "answered");
        write(&node, "UPDATE outbox SET state = 'queued'");
        node.stop().await;
        assert!(at_once(node.flush(STOP_FLUSH)), "stopped");
    }

    /// Without the relay there is no wait, whatever is queued: not at the
    /// start, and not once the connection is lost during the flush.
    #[tokio::test]
    async fn without_a_connection_the_flush_doesnt_wait() {
        let (_dir, node, peer, _) = sending().await;
        let flush = flushing(&node).await;
        assert!(!flush.is_finished());
        drop(peer);
        flush.await.unwrap();
        assert!(!node.link.connected());
        assert!(at_once(node.flush(STOP_FLUSH)), "not connected");
        assert_eq!(query(&node, STATES), one("queued"));
        node.stop().await;
    }

    /// A relay that never answers, its connection up, holds the flush for
    /// its limit and no longer, though the send itself would wait ten times
    /// that. The message is still queued, and goes out after the node opens
    /// again.
    #[tokio::test]
    async fn a_silent_relay_holds_the_flush_to_its_limit_and_the_next_start_sends() {
        let (dir, node, _peer, msg_id) = sending().await;
        let flush = flushing(&node).await;
        node.timer
            .advance(STOP_FLUSH.checked_sub(Duration::from_millis(1)).unwrap());
        settle().await;
        assert!(!flush.is_finished(), "not before its limit");
        node.timer.advance(Duration::from_millis(1));
        flush.await.unwrap();
        assert!(node.link.connected(), "the limit ended it, not the link");
        node.stop().await;
        let now = node.timer.now();
        drop(node);

        let clock = Arc::new(FakeClock::new(now.duration_since(UNIX_EPOCH).unwrap()));
        let timer = Arc::new(ManualTimer::new(Arc::clone(&clock)));
        let (transport, mut incoming) =
            MemoryTransport::new(|_| Err(TransportError::Request("none".into())));
        let node = Arc::new(
            test_support::open_at_keys(
                dir.path(),
                clock,
                timer,
                Arc::new(MemoryKeyStore::new()),
                Arc::new(transport),
                |_| {},
            )
            .unwrap(),
        );
        assert_eq!(query(&node, STATES), one("queued"));
        let mut peer = incoming_peer(&node, &mut incoming).await;
        run_outbox(&node);
        settle().await;
        // Past the reconnect's wait for the drain, which no relay ends here.
        node.timer.advance(Duration::from_secs(61));
        let frame = next(&mut peer).await;
        assert_eq!(frame["env"]["msg_id"], msg_id.as_str());
        say(&peer, &json!({"t": "accepted", "msg_id": msg_id}));
        let flush = flushing(&node).await;
        flush.await.unwrap();
        assert_eq!(query(&node, STATES), one("done"));
        node.stop().await;
    }

    /// Two flushes at once both end as the message goes out, and a stop
    /// ends any still waiting: the databases aren't held past it.
    #[tokio::test]
    async fn two_at_once_end_together_and_a_stop_ends_a_flush() {
        let (_dir, node, peer, msg_id) = sending().await;
        let (first, second) = (flushing(&node).await, flushing(&node).await);
        assert!(!first.is_finished() && !second.is_finished());
        say(&peer, &json!({"t": "accepted", "msg_id": msg_id}));
        first.await.unwrap();
        second.await.unwrap();
        node.stop().await;

        let (_dir, node, _peer, _) = sending().await;
        let flush = flushing(&node).await;
        assert!(!flush.is_finished());
        tokio::join!(node.stop(), node.stop());
        assert!(node.databases().is_none());
        assert_eq!(*node.running.borrow(), 0, "the flush is off the count");
        flush.await.unwrap();
    }

    /// A store that can't be read ends the flush: the stop goes on.
    #[tokio::test]
    async fn a_store_that_cant_be_read_ends_the_flush() {
        let (_dir, node, _, _peer) = connected().await;
        write(&node, "DROP TABLE outbox");
        let node = Arc::new(node);
        assert!(at_once(node.flush(STOP_FLUSH)));
        node.stop().await;
    }
}
