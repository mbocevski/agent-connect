//! What the stop does with an adapter's close.

use std::collections::BTreeSet;
use std::sync::{Arc, Mutex, Weak};
use std::time::Duration;

use agentconnect_core::clock::FakeClock;

use super::super::test_support::node_on;
use super::{CLOSE_LIMIT, lock};
use crate::delivery::{
    Adapter, BoxFuture, Handover, Outcome, Settings, View, WithdrawRefused, Withdrawal,
};
use crate::emit::Event;
use crate::node::Node;
use crate::platform::{ManualTimer, NativeTransport, Spawn, TokioSpawn};
use crate::pyjson::Json;
use tokio::sync::Notify;

type Native = Node<NativeTransport, ManualTimer>;

/// How an adapter's close ends.
#[derive(Clone, Copy)]
enum Ends {
    Well,
    Raises,
    Never,
}

/// An adapter that notes its close and what of the node it saw then,
/// and its close's cancellation.
struct Closing {
    name: &'static str,
    ends: Ends,
    node: Mutex<Weak<Native>>,
    log: Arc<Mutex<Vec<String>>>,
    /// A cancelled close stops once told.
    stops: Arc<Notify>,
}

/// Notes that the close it is part of was cancelled.
struct Dropped(Arc<Mutex<Vec<String>>>, &'static str);

impl Drop for Dropped {
    fn drop(&mut self) {
        lock(&self.0).push(format!("{} cancelled", self.1));
    }
}

impl Adapter for Closing {
    fn name(&self) -> &str {
        self.name
    }
    fn deliver(&self, _: &View, _: &Json) -> Handover {
        unreachable!("nothing is delivered")
    }
    fn on_event(&self, _: Option<&View>, _: &Event) -> Handover {
        unreachable!("nothing is raised")
    }
    fn idle(&self) -> BoxFuture<()> {
        Box::pin(async {})
    }
    fn withdraw(
        &self,
        _: &str,
        _: &str,
        _: Option<&BTreeSet<String>>,
    ) -> Result<Withdrawal, WithdrawRefused> {
        Ok(Withdrawal {
            gone: Vec::new(),
            forget: None,
        })
    }
    fn close(&self) -> Option<Handover> {
        let node = lock(&self.node).upgrade().unwrap();
        let (log, name, ends) = (Arc::clone(&self.log), self.name, self.ends);
        let stops = Arc::clone(&self.stops);
        Some(Handover {
            outcome: Box::pin(async move {
                let workers = *node.running.borrow();
                let store = node.tx(|tx| tx.query("SELECT 1", &[])).is_ok();
                drop(node);
                lock(&log).push(format!("{name} workers={workers} store={store}"));
                match ends {
                    Ends::Well => Outcome::Ack,
                    Ends::Raises => Outcome::Retry,
                    Ends::Never => {
                        let _cancelled = Dropped(log, name);
                        std::future::pending().await
                    }
                }
            }),
            stopped: Box::pin(async move {
                if matches!(ends, Ends::Never) {
                    stops.notified().await;
                }
            }),
        })
    }
}

type Log = Arc<Mutex<Vec<String>>>;

/// A node running adapters whose closes end so, in order.
fn running(
    adapters: &[(&'static str, Ends)],
) -> (
    tempfile::TempDir,
    Arc<Native>,
    Arc<ManualTimer>,
    Log,
    Arc<Notify>,
) {
    let clock = Arc::new(FakeClock::default());
    let timer = Arc::new(ManualTimer::new(Arc::clone(&clock)));
    let (dir, node, _group) = node_on(clock, Arc::clone(&timer));
    let node = Arc::new(node);
    let log = Log::default();
    let stops = Arc::new(Notify::new());
    let list = adapters
        .iter()
        .map(|(name, ends)| {
            Arc::new(Closing {
                name,
                ends: *ends,
                node: Mutex::new(Arc::downgrade(&node)),
                log: Arc::clone(&log),
                stops: Arc::clone(&stops),
            }) as Arc<dyn Adapter>
        })
        .collect();
    let spawn: Arc<dyn Spawn> = Arc::new(TokioSpawn::new(tokio::runtime::Handle::current()));
    node.start_adapters(list, Settings::default(), Vec::new(), &spawn)
        .unwrap();
    (dir, node, timer, log, stops)
}

async fn settle() {
    for _ in 0..200 {
        tokio::task::yield_now().await;
    }
}

/// Each adapter is closed, in order, once the workers have ended and
/// while the store is open; one whose close fails keeps neither the
/// others from closing nor the node from stopping.
#[tokio::test]
async fn a_stop_closes_each_adapter_between_its_workers_and_its_store() {
    let (_dir, node, _timer, log, _stops) =
        running(&[("a", Ends::Well), ("b", Ends::Raises), ("c", Ends::Well)]);
    node.stop().await;
    assert_eq!(
        *lock(&log),
        [
            "a workers=0 store=true",
            "b workers=0 store=true",
            "c workers=0 store=true"
        ]
    );
    assert!(node.tx(|tx| tx.query("SELECT 1", &[])).is_err(), "closed");
}

/// A close that never returns is cancelled at the limit, and the next
/// adapter is closed and the node stops.
#[tokio::test]
async fn a_close_that_never_returns_is_cancelled_at_the_limit() {
    let (_dir, node, timer, log, stops) = running(&[("a", Ends::Never), ("b", Ends::Well)]);
    let stopping = tokio::spawn({
        let node = Arc::clone(&node);
        async move { node.stop().await }
    });
    settle().await;
    assert_eq!(*lock(&log), ["a workers=0 store=true"]);
    timer.advance(CLOSE_LIMIT.checked_sub(Duration::from_millis(1)).unwrap());
    settle().await;
    assert!(!stopping.is_finished(), "within the limit");
    timer.advance(Duration::from_millis(1));
    settle().await;
    // Cancelled, and given its grace to stop before the next one.
    assert_eq!(lock(&log)[1..], ["a cancelled"]);
    stops.notify_one();
    stopping.await.unwrap();
    assert_eq!(lock(&log)[1..], ["a cancelled", "b workers=0 store=true"]);
}

/// A cancelled close that never stops is left behind after the grace.
#[tokio::test]
async fn a_cancelled_close_that_never_stops_is_left_after_the_grace() {
    let (_dir, node, timer, log, _stops) = running(&[("a", Ends::Never), ("b", Ends::Well)]);
    let stopping = tokio::spawn({
        let node = Arc::clone(&node);
        async move { node.stop().await }
    });
    settle().await;
    timer.advance(CLOSE_LIMIT);
    settle().await;
    assert!(!stopping.is_finished(), "within the grace");
    timer.advance(Settings::default().cancel_grace);
    stopping.await.unwrap();
    assert_eq!(lock(&log)[1..], ["a cancelled", "b workers=0 store=true"]);
}
