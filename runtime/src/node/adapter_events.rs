//! An in-process adapter's event queue on the node: the rows of
//! `adapter_events` the callback adapter keeps its events in until a
//! callback took them (`agentconnect.callback.EventQueue`), each call one
//! transaction of the node's store. The adapter decides when to add, read
//! and finish them; the queue outlives a stop, so an event no callback took
//! is handed over again after a restart.
//!
//! The table also holds the MCP host's delivery queue
//! ([`crate::delivery_queue`]), so every call here names the adapter it is
//! for and reaches that adapter's rows only.
//!
//! The calls come from the host's event loop, so each waits for the store at
//! most [`DELIVERABLE_WAIT`], and they are answered while the node stops,
//! until its databases close ([`Node::host_tx`]): a callback the stop waits
//! for still finishes its event, which would else be handed over again after
//! the next start.

use std::sync::Arc;

use super::Node;
use super::deliveries::DELIVERABLE_WAIT;
use crate::platform::{StorageError, Timer, Transport};
use crate::pyjson::Json;
use crate::store::queue;

/// Events an adapter keeps queued, the newest (`Store.adapter_event_add`'s
/// `keep`).
const EVENTS_KEEP: i64 = 10_000;

impl<T: Transport + 'static, M: Timer + 'static> Node<T, M> {
    /// Queue the event `event_id` for `adapter` (`Store.adapter_event_add`);
    /// `false` if it is queued already. Only the newest `EVENTS_KEEP` of
    /// the adapter's stay.
    ///
    /// # Errors
    ///
    /// [`StorageError`] from the store, one that stays busy past the wait,
    /// or for a node that is stopped.
    pub fn adapter_event_add(
        self: &Arc<Self>,
        adapter: &str,
        event_id: &str,
        payload: &Json,
    ) -> Result<bool, StorageError> {
        self.host_tx(DELIVERABLE_WAIT, |tx| {
            queue::add(tx, adapter, event_id, payload, EVENTS_KEEP, false)
        })
    }

    /// `adapter`'s queued events for `group_id` (`None`: about no group),
    /// oldest first, at most `limit` (`Store.adapter_events`).
    ///
    /// # Errors
    ///
    /// [`StorageError`] from the store, one that stays busy past the wait,
    /// or for a node that is stopped.
    pub fn adapter_events(
        self: &Arc<Self>,
        adapter: &str,
        group_id: Option<&str>,
        limit: i64,
    ) -> Result<Vec<(i64, Json)>, StorageError> {
        self.host_tx(DELIVERABLE_WAIT, |tx| {
            queue::of(&*tx, adapter, group_id, limit)
        })
    }

    /// The groups (`None`: no group) `adapter` has queued events for, by
    /// their oldest (`Store.adapter_event_groups`).
    ///
    /// # Errors
    ///
    /// [`StorageError`] from the store, one that stays busy past the wait,
    /// or for a node that is stopped.
    pub fn adapter_event_groups(
        self: &Arc<Self>,
        adapter: &str,
    ) -> Result<Vec<Option<String>>, StorageError> {
        self.host_tx(DELIVERABLE_WAIT, |tx| queue::groups(&*tx, adapter))
    }

    /// Take `adapter`'s event `seq` off its queue, once a callback took it.
    /// Another adapter's row of that number stays (the Python's
    /// `Store.adapter_event_done` takes it whoever's it is).
    ///
    /// # Errors
    ///
    /// [`StorageError`] from the store, one that stays busy past the wait,
    /// or for a node that is stopped.
    pub fn adapter_event_done(
        self: &Arc<Self>,
        adapter: &str,
        seq: i64,
    ) -> Result<(), StorageError> {
        self.host_tx(DELIVERABLE_WAIT, |tx| queue::done_by(tx, adapter, seq))
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;
    use crate::node::test_support::{Native, node, open_at, query};
    use crate::platform::{FakeClock, Storage as _, TokioTimer};
    use crate::pyjson;

    /// An event's payload, about `group` or about none.
    fn payload(n: i64, group: Option<&str>) -> Json {
        let text = match group {
            Some(g) => format!(r#"{{"group": {{"id": "{g}"}}, "n": {n}}}"#),
            None => format!(r#"{{"group": null, "n": {n}}}"#),
        };
        pyjson::loads(text.as_bytes(), 8).unwrap()
    }

    /// The `n` of each of `adapter`'s events queued for `group`, in order.
    fn queued(node: &Arc<Native>, adapter: &str, group: Option<&str>) -> Vec<i64> {
        node.adapter_events(adapter, group, 100)
            .unwrap()
            .iter()
            .map(|(_, p)| match p.get("n") {
                Some(Json::Number(n)) => n.as_i64().unwrap(),
                other => panic!("{other:?}"),
            })
            .collect()
    }

    /// Events wait in order within their group, the groups by their oldest;
    /// one queued already isn't queued again; a read takes at most its
    /// limit, and one taken is gone.
    #[tokio::test]
    async fn an_adapters_events_wait_in_order_per_group_until_taken() {
        let (_dir, node, _) = node();
        let node = Arc::new(node);
        for (n, group) in [(1, Some("g1")), (2, None), (3, Some("g2")), (4, Some("g1"))] {
            let id = format!("e{n}");
            assert!(
                node.adapter_event_add("sdk", &id, &payload(n, group))
                    .unwrap()
            );
        }
        assert!(
            !node
                .adapter_event_add("sdk", "e1", &payload(9, Some("g1")))
                .unwrap()
        );
        assert_eq!(
            node.adapter_event_groups("sdk").unwrap(),
            [Some("g1".to_owned()), None, Some("g2".to_owned())]
        );
        assert_eq!(queued(&node, "sdk", Some("g1")), [1, 4]);
        assert_eq!(queued(&node, "sdk", None), [2]);
        let first = node.adapter_events("sdk", Some("g1"), 1).unwrap();
        assert_eq!(first.len(), 1);
        node.adapter_event_done("sdk", first[0].0).unwrap();
        assert_eq!(queued(&node, "sdk", Some("g1")), [4]);
        node.stop().await;
    }

    /// An adapter reads and takes its own rows only: the same event is
    /// queued for each, and one adapter's `done` leaves another's, the MCP
    /// host's queued messages among them, where it is.
    #[tokio::test]
    async fn an_adapter_reaches_no_other_adapters_rows() {
        let (_dir, node, _) = node();
        let node = Arc::new(node);
        for adapter in ["sdk", crate::delivery_queue::ADAPTER_NAME] {
            assert!(
                node.adapter_event_add(adapter, "e1", &payload(1, None))
                    .unwrap()
            );
        }
        let theirs = node
            .adapter_events(crate::delivery_queue::ADAPTER_NAME, None, 1)
            .unwrap()[0]
            .0;
        node.adapter_event_done("sdk", theirs).unwrap();
        assert_eq!(
            queued(&node, crate::delivery_queue::ADAPTER_NAME, None),
            [1]
        );
        assert_eq!(queued(&node, "sdk", None), [1]);
        assert_eq!(node.adapter_event_groups("other").unwrap().len(), 0);
        node.stop().await;
    }

    /// The queue keeps an adapter's newest `EVENTS_KEEP`, and another
    /// adapter's rows don't count towards it.
    #[tokio::test]
    async fn an_adapters_queue_keeps_its_newest_events() {
        let (_dir, node, _) = node();
        let node = Arc::new(node);
        node.adapter_event_add("other", "e0", &payload(0, None))
            .unwrap();
        let sql = format!(
            "WITH RECURSIVE i(n) AS (SELECT 1 UNION ALL SELECT n + 1 FROM i WHERE n < {EVENTS_KEEP}) \
             INSERT INTO adapter_events (adapter, event_id, payload, group_id, addressed) \
             SELECT 'sdk', 'e' || n, '{{\"n\": ' || n || '}}', NULL, 0 FROM i"
        );
        node.host_tx(DELIVERABLE_WAIT, |tx| tx.execute(&sql, &[]).map(drop))
            .unwrap();
        assert!(
            node.adapter_event_add("sdk", "new", &payload(-1, None))
                .unwrap()
        );
        assert_eq!(queued(&node, "sdk", None)[..2], [2, 3], "the oldest went");
        let kept = query(
            &node,
            "SELECT COUNT(*) FROM adapter_events WHERE adapter = 'sdk'",
        );
        assert_eq!(kept, [[crate::platform::SqlValue::Integer(EVENTS_KEEP)]]);
        assert_eq!(queued(&node, "other", None), [0]);
        node.stop().await;
    }

    /// An event no callback took before the stop is there after a restart
    /// on the same data directory; one taken isn't. A stopped node's queue
    /// is refused, not read as empty.
    #[tokio::test]
    async fn an_event_not_taken_outlives_a_restart() {
        let (dir, node, _) = node();
        let node = Arc::new(node);
        for n in [1, 2] {
            node.adapter_event_add("sdk", &format!("e{n}"), &payload(n, None))
                .unwrap();
        }
        let taken = node.adapter_events("sdk", None, 1).unwrap()[0].0;
        node.adapter_event_done("sdk", taken).unwrap();
        node.stop().await;
        assert!(node.adapter_events("sdk", None, 1).is_err());
        assert!(
            node.adapter_event_add("sdk", "e3", &payload(3, None))
                .is_err()
        );
        assert!(node.adapter_event_groups("sdk").is_err());
        assert!(node.adapter_event_done("sdk", 1).is_err());
        drop(node);
        let clock = Arc::new(FakeClock::new(Duration::from_hours(482_136)));
        let node = Arc::new(open_at(dir.path(), clock, Arc::new(TokioTimer)).unwrap());
        assert_eq!(queued(&node, "sdk", None), [2]);
        node.stop().await;
    }

    /// The stop has begun and waits for a callback: the event it took is
    /// finished, and isn't handed over again after the next start.
    #[tokio::test]
    async fn an_event_taken_while_the_node_stops_is_finished() {
        let (dir, node, _) = node();
        let node = Arc::new(node);
        node.adapter_event_add("sdk", "e1", &payload(1, None))
            .unwrap();
        let seq = node.adapter_events("sdk", None, 1).unwrap()[0].0;
        let callback = node.track().unwrap();
        let mut stop = Box::pin(node.stop());
        let begun = std::future::poll_fn(|cx| std::task::Poll::Ready(stop.as_mut().poll(cx)));
        assert!(begun.await.is_pending());
        assert!(node.track().is_none(), "the stop began");
        node.adapter_event_done("sdk", seq).unwrap();
        drop(callback);
        stop.as_mut().await;
        drop(stop);
        drop(node);
        let clock = Arc::new(FakeClock::new(Duration::from_hours(482_136)));
        let node = Arc::new(open_at(dir.path(), clock, Arc::new(TokioTimer)).unwrap());
        assert_eq!(queued(&node, "sdk", None).len(), 0);
        node.stop().await;
    }

    /// A call waits for a store another thread holds at most its limit, then
    /// fails as busy instead of blocking the host's loop, and changed
    /// nothing.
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
                queue::add(tx, "sdk", "e1", &payload(1, None), EVENTS_KEEP, false)
            })
            .unwrap_err();
        assert!(busy.to_string().contains("busy"), "{busy}");
        release.send(()).unwrap();
        holder.join().unwrap();
        assert_eq!(queued(&node, "sdk", None).len(), 0);
        node.stop().await;
    }
}
