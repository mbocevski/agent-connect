//! The events runner over a fake store and the manual timer: every event
//! reaches every adapter in order, a raising adapter is retried after its
//! backoff without holding up the other, a store failure ends every worker
//! and the supervisor starts again after its backoff, and close ends the
//! workers.

use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};

use agentconnect_core::clock::{Clock, FakeClock};
use serde_json::Value;

use super::*;
use crate::emit::Event;
use crate::notify::{Marks, Row};
use crate::platform::{ManualTimer, Timer, TokioSpawn};
use crate::pyjson::Json;

/// What an adapter does with one event.
#[derive(Clone, Copy, Debug)]
enum Answer {
    Accept,
    Raise,
    /// Never returns, until cancelled.
    Hang,
}

/// The events of group "g", oldest first, and what each adapter accepted.
struct Store {
    clock: Arc<FakeClock>,
    timer: Arc<ManualTimer>,
    events: Mutex<Vec<String>>,
    acks: Mutex<HashSet<(String, String)>>,
    notified: Mutex<Vec<String>>,
    script: Mutex<HashMap<(String, String), VecDeque<Answer>>>,
    handed: Mutex<Vec<(String, String)>>,
    /// `on_event` calls under way (cancelled ones stop at once).
    running: Arc<AtomicUsize>,
    failing_reads: AtomicUsize,
}

const ADAPTERS: [&str; 2] = ["a", "b"];

impl Store {
    fn new() -> Arc<Self> {
        let clock = Arc::new(FakeClock::default());
        Arc::new(Self {
            timer: Arc::new(ManualTimer::new(clock.clone())),
            clock,
            events: Mutex::new(Vec::new()),
            acks: Mutex::new(HashSet::new()),
            notified: Mutex::new(Vec::new()),
            script: Mutex::new(HashMap::new()),
            handed: Mutex::new(Vec::new()),
            running: Arc::new(AtomicUsize::new(0)),
            failing_reads: AtomicUsize::new(0),
        })
    }

    fn add(&self, event_id: &str) {
        self.events.lock().unwrap().push(event_id.into());
    }

    fn answer(&self, adapter: &str, event_id: &str, answers: &[Answer]) {
        self.script.lock().unwrap().insert(
            (adapter.into(), event_id.into()),
            answers.iter().copied().collect(),
        );
    }

    fn handed(&self) -> Vec<(String, String)> {
        self.handed.lock().unwrap().clone()
    }

    fn notified(&self) -> Vec<String> {
        self.notified.lock().unwrap().clone()
    }
}

impl Marks for Store {
    fn mark_event(&self, event_id: &str, adapter: &str) -> Result<(), Failure> {
        self.acks
            .lock()
            .unwrap()
            .insert((event_id.into(), adapter.into()));
        Ok(())
    }

    fn event_marked(&self, event_id: &str, adapter: &str) -> Result<bool, Failure> {
        let acks = self.acks.lock().unwrap();
        Ok(acks.contains(&(event_id.to_owned(), adapter.to_owned())))
    }

    fn mark_notified(&self, event_id: &str) -> Result<(), Failure> {
        self.notified.lock().unwrap().push(event_id.into());
        Ok(())
    }
}

impl Notifying for Store {
    fn unnotified_groups(&self) -> Result<Vec<Option<String>>, Failure> {
        let notified = self.notified.lock().unwrap();
        let waiting = self
            .events
            .lock()
            .unwrap()
            .iter()
            .any(|e| !notified.contains(e));
        Ok(if waiting {
            vec![Some("g".into())]
        } else {
            Vec::new()
        })
    }

    fn adapter_names(&self, _: Option<&str>) -> Result<Vec<String>, Failure> {
        Ok(ADAPTERS.iter().map(|a| (*a).to_owned()).collect())
    }

    fn unavailable(&self, _: Option<&str>) -> Result<Option<Vec<String>>, Failure> {
        Ok(None)
    }

    fn settle_events(&self, _: Option<&str>, _: &[String]) -> Result<i64, Failure> {
        Ok(0)
    }

    fn unnotified_for(&self, _: Option<&str>, adapter: &str) -> Result<Vec<Row>, Failure> {
        if self
            .failing_reads
            .try_update(Ordering::SeqCst, Ordering::SeqCst, |n| n.checked_sub(1))
            .is_ok()
        {
            return Err(Failure {
                kind: crate::inbound::Kind::Transient,
                group_id: None,
                reason: "the store failed".into(),
            });
        }
        let notified = self.notified.lock().unwrap();
        let acks = self.acks.lock().unwrap();
        Ok(self
            .events
            .lock()
            .unwrap()
            .iter()
            .filter(|e| {
                !notified.contains(e) && !acks.contains(&((*e).clone(), adapter.to_owned()))
            })
            .map(|e| Row {
                event_id: e.clone(),
                kind: "member_joined".into(),
                group_id: Some("g".into()),
                data: Json::Object(Vec::new()),
            })
            .collect())
    }

    fn view(&self, _: &str) -> Result<Option<Value>, Failure> {
        Ok(None)
    }

    fn on_event<'a>(
        &'a self,
        adapter: &'a str,
        _: Option<&'a Value>,
        event: &'a Event,
    ) -> BoxFuture<'a, bool> {
        self.handed
            .lock()
            .unwrap()
            .push((adapter.into(), event.event_id.clone()));
        let answer = self
            .script
            .lock()
            .unwrap()
            .get_mut(&(adapter.to_owned(), event.event_id.clone()))
            .and_then(VecDeque::pop_front)
            .unwrap_or(Answer::Accept);
        let running = self.running.clone();
        Box::pin(async move {
            match answer {
                Answer::Accept => true,
                Answer::Raise => false,
                Answer::Hang => {
                    struct Running(Arc<AtomicUsize>);
                    impl Drop for Running {
                        fn drop(&mut self) {
                            self.0.fetch_sub(1, Ordering::SeqCst);
                        }
                    }
                    running.fetch_add(1, Ordering::SeqCst);
                    let _running = Running(running);
                    std::future::pending::<bool>().await
                }
            }
        })
    }

    fn transaction(
        &self,
        body: &mut dyn FnMut(&dyn Marks) -> Result<(), Failure>,
    ) -> Result<(), Failure> {
        body(self)
    }

    fn pulse(&self) {}

    fn sleep(&self, delay: Duration) -> BoxFuture<'_, ()> {
        Box::pin(self.timer.sleep_until(self.clock.now() + delay))
    }
}

/// Let every task run until none can make progress.
async fn settle() {
    for _ in 0..50 {
        tokio::task::yield_now().await;
    }
}

fn events(store: &Arc<Store>) -> Events<Store> {
    let events = Events::new(store.clone(), Rng::for_test("events-runner"));
    events.start(Arc::new(TokioSpawn::new(tokio::runtime::Handle::current())));
    events
}

fn pairs(list: &[(&str, &str)]) -> Vec<(String, String)> {
    list.iter()
        .map(|(a, e)| ((*a).into(), (*e).into()))
        .collect()
}

#[tokio::test(flavor = "current_thread")]
async fn every_event_reaches_every_adapter_in_order_and_is_then_notified() {
    let store = Store::new();
    store.add("e1");
    store.add("e2");
    let events = events(&store);
    assert_eq!(format!("{events:?}"), "Events");
    settle().await;
    let mut handed = store.handed();
    handed.sort();
    assert_eq!(
        handed,
        pairs(&[("a", "e1"), ("a", "e2"), ("b", "e1"), ("b", "e2")])
    );
    let mut notified = store.notified();
    notified.sort();
    assert_eq!(notified, ["e1", "e2"]);
    store.add("e3");
    events.wake();
    settle().await;
    assert!(store.notified().contains(&"e3".to_owned()), "woken for e3");
}

#[tokio::test(flavor = "current_thread")]
async fn a_raising_adapter_is_retried_after_its_backoff_and_holds_up_only_itself() {
    let store = Store::new();
    store.answer("a", "e1", &[Answer::Raise]);
    store.add("e1");
    store.add("e2");
    let _events = events(&store);
    settle().await;
    let of = |adapter: &str| {
        store
            .handed()
            .into_iter()
            .filter(|(a, _)| a == adapter)
            .map(|(_, e)| e)
            .collect::<Vec<_>>()
    };
    assert_eq!(of("a"), ["e1"], "e2 waits behind e1 for a");
    assert_eq!(of("b"), ["e1", "e2"], "b isn't held up");
    assert!(store.notified().is_empty(), "a has neither yet");
    store.timer.advance(Duration::from_secs(1));
    settle().await;
    assert_eq!(of("a"), ["e1", "e1", "e2"]);
    assert_eq!(store.notified().len(), 2);
}

#[tokio::test(flavor = "current_thread")]
async fn a_store_failure_ends_every_worker_and_the_runner_starts_again() {
    let store = Store::new();
    store.answer("a", "e1", &[Answer::Hang, Answer::Accept]);
    store.add("e1");
    let events = events(&store);
    settle().await;
    assert_eq!(
        store.running.load(Ordering::SeqCst),
        1,
        "a's on_event hangs"
    );
    store.failing_reads.store(1, Ordering::SeqCst);
    store.add("e2");
    events.wake();
    settle().await;
    // b's worker read again for e2 and failed: every worker ended, a's
    // on_event cancelled with it.
    assert_eq!(store.running.load(Ordering::SeqCst), 0);
    let before = store.handed().len();
    store.timer.advance(Duration::from_secs(1));
    settle().await;
    assert!(
        store.handed().len() > before,
        "started again after the backoff"
    );
    let mut notified = store.notified();
    notified.sort();
    assert_eq!(notified, ["e1", "e2"]);
}

#[tokio::test(flavor = "current_thread")]
async fn close_cancels_what_runs_and_starts_nothing_more() {
    let store = Store::new();
    store.answer("a", "e1", &[Answer::Hang]);
    store.add("e1");
    let events = events(&store);
    settle().await;
    assert_eq!(store.running.load(Ordering::SeqCst), 1);
    events.close();
    settle().await;
    assert_eq!(
        store.running.load(Ordering::SeqCst),
        0,
        "on_event cancelled"
    );
    store.add("e2");
    events.wake();
    store.timer.advance(Duration::from_secs(60));
    settle().await;
    assert!(!store.handed().iter().any(|(_, e)| e == "e2"), "closed");
}
