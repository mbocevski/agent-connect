//! What an in-process agent's handlers finished with (`HandledIds`): the
//! `msg_id` and `event_id` values, in the node's encrypted database, so a
//! redelivery after a restart doesn't reach the handlers again.

use std::sync::Arc;
use std::time::Duration;

use tokio::sync::watch;

use super::deliveries::DELIVERABLE_WAIT;
use super::{Node, lock};
use crate::platform::{StorageError, Timer, Transport, Tx};
use crate::retention::HANDLED_KEEP;
use crate::store::queue;

/// A call counted while it lives, off the count however it ends.
struct Counted<'a>(&'a watch::Sender<usize>);

impl<'a> Counted<'a> {
    fn new(calls: &'a watch::Sender<usize>) -> Self {
        calls.send_modify(|n| *n += 1);
        Self(calls)
    }
}

impl Drop for Counted<'_> {
    fn drop(&mut self) {
        self.0.send_modify(|n| *n -= 1);
    }
}

impl<T: Transport + 'static, M: Timer + 'static> Node<T, M> {
    /// One transaction of the node's store for a host's in-process agent,
    /// waiting at most `limit` for the store: the call is made on the host's
    /// event loop.
    ///
    /// It is answered while the node stops, until the stop takes the
    /// databases: the stop waits for the handlers still running, and what one
    /// finished meanwhile has to be recorded, or it is handed over again
    /// after the next start. The stop then waits for the calls that have the
    /// databases, so once it returns none holds the data directory. (A delivery's check is refused from the stop's start
    /// instead, [`Node::deliverable`]: nothing new is handed over then.)
    pub(crate) fn host_tx<R>(
        self: &Arc<Self>,
        limit: Duration,
        f: impl FnOnce(&mut dyn Tx) -> Result<R, StorageError>,
    ) -> Result<R, StorageError> {
        // Counted under the lock the stop takes the databases under: it
        // either sees this call, or this call finds them gone.
        let (counted, databases) = {
            let open = lock(&self.databases);
            let databases = open
                .clone()
                .ok_or_else(|| StorageError::Backend("the node is stopped".into()))?;
            (Counted::new(&self.host_calls), databases)
        };
        let done = databases.store().transaction_within(limit, f);
        // Let go of before the call is off the count (as an unwind does).
        drop(databases);
        drop(counted);
        done
    }

    /// Whether a handler finished with `key` (`Store.handled_has`).
    ///
    /// # Errors
    ///
    /// [`StorageError`] from the store, one that stays busy past the wait,
    /// or for a node that is stopped.
    pub fn handled_has(self: &Arc<Self>, key: &str) -> Result<bool, StorageError> {
        self.host_tx(DELIVERABLE_WAIT, |tx| queue::handled_has(&*tx, key))
    }

    /// Remember that a handler finished with `key` (`Store.handled_add`).
    /// Only the newest [`HANDLED_KEEP`] stay.
    ///
    /// # Errors
    ///
    /// As [`Node::handled_has`].
    pub fn handled_add(self: &Arc<Self>, key: &str) -> Result<(), StorageError> {
        self.host_tx(DELIVERABLE_WAIT, |tx| {
            queue::handled_add(tx, key, HANDLED_KEEP)
        })
    }
}

#[cfg(test)]
mod tests {
    use std::task::{Context, Waker};

    use super::*;
    use crate::node::test_support::{node, open_at};
    use crate::platform::{FakeClock, Storage as _, TokioTimer};

    #[tokio::test]
    async fn a_handled_id_outlives_a_restart_and_a_stopped_node_refuses() {
        let (dir, node, _) = node();
        let node = Arc::new(node);
        assert!(!node.handled_has("m1").unwrap());
        node.handled_add("m1").unwrap();
        node.handled_add("m1").unwrap();
        assert!(node.handled_has("m1").unwrap());
        node.stop().await;
        assert!(node.handled_has("m1").is_err());
        assert!(node.handled_add("m2").is_err());
        drop(node);
        let clock = Arc::new(FakeClock::new(Duration::from_hours(482_136)));
        let node = Arc::new(open_at(dir.path(), clock, Arc::new(TokioTimer)).unwrap());
        assert!(node.handled_has("m1").unwrap());
        assert!(!node.handled_has("m2").unwrap());
        node.stop().await;
    }

    /// The stop has begun and waits for a handler: what the handler
    /// finished with is recorded, and read back after the next start.
    #[tokio::test]
    async fn an_id_handled_while_the_node_stops_is_kept() {
        let (dir, node, _) = node();
        let node = Arc::new(node);
        let handler = node.track().unwrap();
        let mut stop = Box::pin(node.stop());
        assert!(
            std::future::poll_fn(|cx| std::task::Poll::Ready(stop.as_mut().poll(cx)))
                .await
                .is_pending()
        );
        assert!(node.track().is_none(), "the stop began");
        node.handled_add("m1").unwrap();
        drop(handler);
        stop.as_mut().await;
        drop(stop);
        drop(node);
        let clock = Arc::new(FakeClock::new(Duration::from_hours(482_136)));
        let node = Arc::new(open_at(dir.path(), clock, Arc::new(TokioTimer)).unwrap());
        assert!(node.handled_has("m1").unwrap());
        node.stop().await;
    }

    /// A call waits for a store another thread holds at most its limit, then
    /// fails as busy instead of blocking the host's loop.
    #[tokio::test(flavor = "current_thread")]
    async fn a_call_gives_up_on_a_store_held_past_its_limit() {
        let (_dir, node, _) = node();
        let node = Arc::new(node);
        let (held, holding) = std::sync::mpsc::channel();
        let (release, released) = std::sync::mpsc::channel::<()>();
        let holder = std::thread::spawn({
            let databases = node.databases().unwrap();
            move || {
                databases
                    .store()
                    .transaction(|_| {
                        held.send(()).unwrap();
                        released.recv().unwrap();
                        Ok(())
                    })
                    .unwrap();
            }
        });
        holding.recv().unwrap();
        let busy = node
            .host_tx(Duration::from_millis(20), |tx| {
                queue::handled_add(tx, "m1", HANDLED_KEEP)
            })
            .unwrap_err();
        assert!(busy.to_string().contains("busy"), "{busy}");
        release.send(()).unwrap();
        holder.join().unwrap();
        assert!(!node.handled_has("m1").unwrap());
        node.stop().await;
    }

    /// A call that came while the node stops, from another thread, holds the
    /// stop until it is done: once the stop returns, the data directory is
    /// free to be opened again. The stop refuses new calls before it waits,
    /// so calls that keep coming can't hold it.
    #[tokio::test]
    async fn a_stop_waits_for_a_call_that_came_meanwhile_and_takes_no_more() {
        let (dir, node, _) = node();
        let node = Arc::new(node);
        let handler = node.track().unwrap();
        let mut stop = Box::pin(node.stop());
        let mut waiting = |why: &str| {
            let polled = stop.as_mut().poll(&mut Context::from_waker(Waker::noop()));
            assert!(polled.is_pending(), "it waits for {why}");
        };
        waiting("the handler");

        let (entered, inside) = std::sync::mpsc::channel();
        let (release, released) = std::sync::mpsc::channel::<()>();
        let call = std::thread::spawn({
            let node = Arc::clone(&node);
            move || {
                node.host_tx(DELIVERABLE_WAIT, |tx| {
                    entered.send(()).unwrap();
                    released.recv().unwrap();
                    queue::handled_add(tx, "m1", HANDLED_KEEP)
                })
            }
        });
        inside.recv().unwrap();
        drop(handler);
        waiting("the call");
        assert!(node.handled_add("m2").is_err(), "and takes no more");

        release.send(()).unwrap();
        call.join().unwrap().unwrap();
        stop.await;
        // The node is still held here, as a host may hold it.
        let clock = Arc::new(FakeClock::new(Duration::from_hours(482_136)));
        let again = Arc::new(open_at(dir.path(), clock, Arc::new(TokioTimer)).unwrap());
        assert!(again.handled_has("m1").unwrap());
        assert!(!again.handled_has("m2").unwrap());
        again.stop().await;
    }
}
