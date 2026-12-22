//! The events runner over a fake store, the manual timer and the adapter
//! boundary: every event reaches every adapter in order, a raising adapter
//! is retried after its backoff without holding up the other, a handler
//! past its timeout is cancelled, a store failure ends every worker (the
//! hand-overs under way the timeout's way) and the supervisor starts again
//! after its backoff, handlers that ignore their cancellation stay bounded
//! across failures, and close ends what runs.

use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};

use agentconnect_core::clock::{Clock, FakeClock};
use tokio::sync::oneshot;

use super::*;
use crate::delivery::{
    Adapter, BoxFuture as Handing, Gate, Handlers, Handover, Outcome, Settings, View,
};
use crate::emit::Event;
use crate::notify::{Marks, Row};
use crate::platform::{ManualTimer, Timer, TokioSpawn};
use crate::pyjson::Json;

/// What an adapter's handler does with one event.
#[derive(Clone, Copy, Debug)]
enum Answer {
    Accept,
    Raise,
    /// Never returns; stops once cancelled.
    Hang,
    /// Never returns, and ignores its cancellation until the test lets it.
    Ignore,
}

/// One adapter's handlers for events, steered by the test.
struct EventAdapter {
    name: &'static str,
    script: Mutex<HashMap<String, VecDeque<Answer>>>,
    handed: Arc<Mutex<Vec<(String, String)>>>,
    running: Arc<AtomicUsize>,
    stopped: Arc<Notify>,
    /// Released by the test: handlers ignoring their cancellation stop.
    stop_gate: Arc<Notify>,
    ignored: Mutex<Vec<String>>,
}

impl EventAdapter {
    fn new(name: &'static str, handed: Arc<Mutex<Vec<(String, String)>>>) -> Arc<Self> {
        Arc::new(Self {
            name,
            script: Mutex::new(HashMap::new()),
            handed,
            running: Arc::new(AtomicUsize::new(0)),
            stopped: Arc::new(Notify::new()),
            stop_gate: Arc::new(Notify::new()),
            ignored: Mutex::new(Vec::new()),
        })
    }
}

struct Cancel(Option<oneshot::Sender<()>>);

impl Cancel {
    /// The handler answered: nothing to cancel any more.
    fn disarm(&mut self) {
        self.0 = None;
    }
}

impl Drop for Cancel {
    fn drop(&mut self) {
        if let Some(tx) = self.0.take() {
            let _ = tx.send(());
        }
    }
}

impl Adapter for Arc<EventAdapter> {
    fn name(&self) -> &str {
        self.name
    }

    fn deliver(&self, _: &View, _: &Json) -> Handover {
        unreachable!("the events tests deliver nothing")
    }

    fn on_event(&self, _: Option<&View>, event: &Event) -> Handover {
        self.handed
            .lock()
            .unwrap()
            .push((self.name.into(), event.event_id.clone()));
        let answer = self
            .script
            .lock()
            .unwrap()
            .get_mut(&event.event_id)
            .and_then(VecDeque::pop_front)
            .unwrap_or(Answer::Accept);
        let (done_tx, done_rx) = oneshot::channel();
        let (cancel_tx, cancel_rx) = oneshot::channel::<()>();
        let (stopped_tx, stopped_rx) = oneshot::channel::<()>();
        let (running, stopped, gate) = (
            self.running.clone(),
            self.stopped.clone(),
            self.stop_gate.clone(),
        );
        running.fetch_add(1, Ordering::SeqCst);
        tokio::spawn(async move {
            match answer {
                Answer::Accept => drop(done_tx.send(Outcome::Ack)),
                Answer::Raise => drop(done_tx.send(Outcome::Retry)),
                Answer::Hang => drop(cancel_rx.await),
                Answer::Ignore => {
                    let _ = cancel_rx.await;
                    gate.notified().await;
                }
            }
            running.fetch_sub(1, Ordering::SeqCst);
            stopped.notify_waiters();
            let _ = stopped_tx.send(());
        });
        let mut cancel = Cancel(Some(cancel_tx));
        Handover {
            outcome: Box::pin(async move {
                let outcome = done_rx.await.unwrap_or(Outcome::Retry);
                cancel.disarm();
                outcome
            }),
            stopped: Box::pin(async move {
                let _ = stopped_rx.await;
            }),
        }
    }

    /// Keeps nothing after its ack: nothing to give back.
    fn withdraw(
        &self,
        _: &str,
        _: &str,
        _: Option<&std::collections::BTreeSet<String>>,
    ) -> Result<crate::delivery::Withdrawal, crate::delivery::WithdrawRefused> {
        Ok(crate::delivery::Withdrawal::none())
    }

    fn idle(&self) -> Handing<()> {
        let (running, stopped) = (self.running.clone(), self.stopped.clone());
        Box::pin(async move {
            loop {
                let woken = stopped.notified();
                if running.load(Ordering::SeqCst) == 0 {
                    return;
                }
                woken.await;
            }
        })
    }

    fn ignored_cancel(&self, group: &str) {
        self.ignored.lock().unwrap().push(group.into());
    }
}

type TestGate = Gate<Arc<FakeClock>, Arc<ManualTimer>>;
type TestHandlers = Arc<Handlers<Arc<FakeClock>, Arc<ManualTimer>>>;

/// The events of group "g", oldest first, and what each adapter accepted;
/// each hand-over goes through its adapter's handlers.
struct Store {
    clock: Arc<FakeClock>,
    timer: Arc<ManualTimer>,
    gate: Arc<TestGate>,
    adapters: Vec<Arc<EventAdapter>>,
    handlers: HashMap<String, TestHandlers>,
    handed: Arc<Mutex<Vec<(String, String)>>>,
    events: Mutex<Vec<String>>,
    acks: Mutex<HashSet<(String, String)>>,
    notified: Mutex<Vec<String>>,
    failing_reads: AtomicUsize,
    last_read: last_read::LastRead,
}

const SETTINGS: Settings = Settings {
    timeout: Duration::from_secs(10),
    retry_base: Duration::from_secs(1),
    retry_cap: Duration::from_secs(4),
    cancel_grace: Duration::from_secs(5),
};

impl Store {
    fn new() -> Arc<Self> {
        let clock = Arc::new(FakeClock::default());
        let timer = Arc::new(ManualTimer::new(clock.clone()));
        let gate = Gate::new(clock.clone(), timer.clone(), SETTINGS).unwrap();
        let handed = Arc::new(Mutex::new(Vec::new()));
        let adapters = vec![
            EventAdapter::new("a", handed.clone()),
            EventAdapter::new("b", handed.clone()),
        ];
        let handlers = adapters
            .iter()
            .map(|a| {
                let boundary: Arc<dyn Adapter> = Arc::new(a.clone());
                (a.name.to_owned(), Handlers::new(boundary, gate.clone()))
            })
            .collect();
        Arc::new(Self {
            clock,
            timer,
            gate,
            adapters,
            handlers,
            handed,
            events: Mutex::new(Vec::new()),
            acks: Mutex::new(HashSet::new()),
            notified: Mutex::new(Vec::new()),
            failing_reads: AtomicUsize::new(0),
            last_read: last_read::LastRead::default(),
        })
    }

    fn add(&self, event_id: &str) {
        self.events.lock().unwrap().push(event_id.into());
    }

    fn adapter(&self, name: &str) -> &Arc<EventAdapter> {
        self.adapters.iter().find(|a| a.name == name).unwrap()
    }

    fn answer(&self, adapter: &str, event_id: &str, answers: &[Answer]) {
        self.adapter(adapter)
            .script
            .lock()
            .unwrap()
            .insert(event_id.into(), answers.iter().copied().collect());
    }

    fn handed(&self) -> Vec<(String, String)> {
        self.handed.lock().unwrap().clone()
    }

    fn handed_to(&self, adapter: &str) -> Vec<String> {
        self.handed()
            .into_iter()
            .filter(|(a, _)| a == adapter)
            .map(|(_, e)| e)
            .collect()
    }

    fn notified(&self) -> Vec<String> {
        let mut notified = self.notified.lock().unwrap().clone();
        notified.sort();
        notified
    }

    fn running(&self, adapter: &str) -> usize {
        self.adapter(adapter).running.load(Ordering::SeqCst)
    }

    async fn close(&self, grace: Duration) -> bool {
        let handlers: Vec<TestHandlers> = self.handlers.values().cloned().collect();
        self.gate.close(grace, &handlers).await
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
    type Clock = Arc<FakeClock>;
    type Timer = Arc<ManualTimer>;

    fn unnotified_groups(&self) -> Result<Vec<Option<String>>, Failure> {
        self.last_read.look();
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
        Ok(self.adapters.iter().map(|a| a.name.to_owned()).collect())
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
        let rows: Vec<Row> = self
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
            .collect();
        drop((notified, acks));
        if rows.is_empty() {
            self.last_read.empty();
        }
        Ok(rows)
    }

    fn view(&self, _: &str) -> Result<Option<Json>, Failure> {
        Ok(None)
    }

    fn handlers(&self, adapter: &str) -> Option<&Handlers<Arc<FakeClock>, Arc<ManualTimer>>> {
        self.handlers.get(adapter).map(|h| &**h)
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

async fn advance(store: &Store, secs: u64) {
    store.timer.advance(Duration::from_secs(secs));
    settle().await;
}

fn events(store: &Arc<Store>) -> Events<Store, Arc<FakeClock>, Arc<ManualTimer>> {
    let events = Events::new(
        store.clone(),
        store.gate.clone(),
        Rng::for_test("events-runner"),
    );
    events.start(Arc::new(TokioSpawn::new(tokio::runtime::Handle::current())));
    events
}

#[tokio::test(flavor = "current_thread")]
async fn every_event_reaches_every_adapter_in_order_and_is_then_notified() {
    let store = Store::new();
    store.add("e1");
    store.add("e2");
    let events = events(&store);
    assert_eq!(format!("{events:?}"), "Events");
    settle().await;
    assert_eq!(store.handed_to("a"), ["e1", "e2"]);
    assert_eq!(store.handed_to("b"), ["e1", "e2"]);
    assert_eq!(store.notified(), ["e1", "e2"]);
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
    assert_eq!(store.handed_to("a"), ["e1"], "e2 waits behind e1 for a");
    assert_eq!(store.handed_to("b"), ["e1", "e2"], "b isn't held up");
    assert!(store.notified().is_empty(), "a has neither yet");
    advance(&store, 1).await;
    assert_eq!(store.handed_to("a"), ["e1", "e1", "e2"]);
    assert_eq!(store.notified(), ["e1", "e2"]);
}

#[tokio::test(flavor = "current_thread")]
async fn a_handler_past_its_timeout_is_cancelled_and_retried() {
    let store = Store::new();
    store.answer("a", "e1", &[Answer::Hang]);
    store.add("e1");
    let _events = events(&store);
    settle().await;
    assert_eq!(store.running("a"), 1);
    advance(&store, 10).await;
    assert_eq!(store.running("a"), 0, "cancelled at its timeout");
    advance(&store, 1).await;
    assert_eq!(store.handed_to("a"), ["e1", "e1"]);
    assert_eq!(store.notified(), ["e1"]);
}

#[tokio::test(flavor = "current_thread")]
async fn a_store_failure_ends_every_worker_and_the_runner_starts_again() {
    // What the supervisor logs, on this test's one thread.
    let seen: Arc<Mutex<Vec<crate::log::Record>>> = Arc::default();
    let sink = Arc::clone(&seen);
    let _logs = tracing::subscriber::set_default(crate::log::Collector::new(
        tracing::Level::TRACE,
        move |r| sink.lock().unwrap().push(r),
    ));
    let store = Store::new();
    store.answer("a", "e1", &[Answer::Hang, Answer::Accept]);
    store.add("e1");
    let events = events(&store);
    settle().await;
    assert_eq!(store.running("a"), 1, "a's on_event hangs");
    store.failing_reads.store(1, Ordering::SeqCst);
    store.add("e2");
    events.wake();
    settle().await;
    // b's worker read again for e2 and failed: a's hand-over ended the
    // timeout's way (its handler stopped once cancelled), then every worker.
    assert_eq!(store.running("a"), 0);
    // Logged once, by the worker's name and the failure's kind only.
    let died: Vec<_> = seen
        .lock()
        .unwrap()
        .iter()
        .filter(|r| r.event == "worker_died")
        .map(|r| {
            r.fields
                .iter()
                .map(|(k, v)| (k.clone(), v.to_string()))
                .collect::<Vec<_>>()
        })
        .collect();
    assert_eq!(died.len(), 1, "{died:?}");
    assert!(
        died[0]
            .iter()
            .any(|(k, v)| k == "worker" && v.contains("events")),
        "{died:?}"
    );
    assert!(died[0].iter().any(|(k, _)| k == "reason"), "{died:?}");
    let before = store.handed().len();
    advance(&store, 1).await;
    assert!(
        store.handed().len() > before,
        "started again after the backoff"
    );
    assert_eq!(store.notified(), ["e1", "e2"]);
}

/// The probe of #342's first review, for events: a handler that ignores
/// its cancellation, across worker failures, stays one of at most two kept
/// per group, each reported once; other events still go out.
#[tokio::test(flavor = "current_thread")]
async fn worker_failures_dont_pile_up_event_handlers_that_ignore_cancel() {
    let store = Store::new();
    store.answer("a", "stuck", &[Answer::Ignore; 16]);
    store.add("stuck");
    let events = events(&store);
    settle().await;
    for round in 0..4 {
        store.failing_reads.store(1, Ordering::SeqCst);
        store.add(&format!("next{round}"));
        events.wake();
        settle().await;
        for _ in 0..4 {
            advance(&store, 60).await;
            events.wake();
            settle().await;
        }
        let stuck = store
            .handed_to("a")
            .iter()
            .filter(|e| *e == "stuck")
            .count();
        let running = store.running("a");
        assert!(
            stuck <= 2 && running <= 2,
            "round {round}: {stuck} hand-overs, {running} running"
        );
    }
    assert_eq!(*store.adapter("a").ignored.lock().unwrap(), ["g", "g"]);
    assert!(
        store.handed_to("b").contains(&"next3".to_owned()),
        "b goes on"
    );
    store.adapter("a").stop_gate.notify_waiters();
    settle().await;
    advance(&store, 60).await;
    events.wake();
    settle().await;
    assert_eq!(
        store.running("a"),
        1,
        "the group goes on: one more hand-over"
    );
}

#[tokio::test(flavor = "current_thread")]
async fn close_cancels_what_runs_and_starts_nothing_more() {
    let store = Store::new();
    store.answer("a", "e1", &[Answer::Hang]);
    store.add("e1");
    let events = events(&store);
    settle().await;
    assert_eq!(store.running("a"), 1);
    let mut closing = Box::pin(store.close(Duration::from_secs(30)));
    tokio::select! {
        _ = &mut closing => panic!("closed while the handler runs, within the grace"),
        () = settle() => {}
    }
    store.timer.advance(Duration::from_secs(30));
    assert!(closing.await, "the handler stopped once cancelled");
    assert_eq!(store.running("a"), 0);
    store.add("e2");
    events.wake();
    advance(&store, 60).await;
    assert!(!store.handed().iter().any(|(_, e)| e == "e2"), "closed");
}

/// Each gate waits for its own handlers only: an event handler stuck on
/// the events gate doesn't hold up another gate's close on the same
/// adapter (the deliveries'), and the events gate's close still reports it.
#[tokio::test(flavor = "current_thread")]
async fn a_gate_closes_on_its_own_handlers_not_another_gates_on_the_same_adapter() {
    let store = Store::new();
    store.answer("a", "e1", &[Answer::Ignore]);
    store.add("e1");
    let _events = events(&store);
    settle().await;
    assert_eq!(store.running("a"), 1);
    let other = Gate::new(store.clock.clone(), store.timer.clone(), SETTINGS).unwrap();
    let boundary: Arc<dyn Adapter> = Arc::new(store.adapter("a").clone());
    let theirs = Handlers::new(boundary, other.clone());
    assert!(
        other.close(Duration::ZERO, &[theirs]).await,
        "nothing of its own runs"
    );
    let mut closing = Box::pin(store.close(Duration::ZERO));
    tokio::select! {
        _ = &mut closing => panic!("closed with its handler running"),
        () = settle() => {}
    }
    store.timer.advance(Duration::from_secs(5));
    assert!(!closing.await, "its handler ignored the cancellation");
    store.adapter("a").stop_gate.notify_waiters();
    settle().await;
    assert_eq!(store.running("a"), 0);
}

/// An event recorded after a worker's last read, whose wake finds that
/// worker still running, is handed over once the worker has ended.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_event_that_comes_as_a_worker_ends_is_handed_over() {
    let store = Store::new();
    let events = Arc::new(events(&store));
    let (weak, waker) = (Arc::downgrade(&store), Arc::downgrade(&events));
    let _ = store.last_read.hook.set(Box::new(move || {
        weak.upgrade().unwrap().add("e2");
        waker.upgrade().unwrap().wake();
    }));
    store.add("e1");
    events.wake();
    tokio::time::timeout(Duration::from_secs(10), async {
        // The acceptances: this store has no transactions, so on several
        // threads both adapters can find an event complete and notify it.
        while store.acks.lock().unwrap().len() < 4 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("e2 waits for the next wake");
    assert_eq!(store.handed_to("a"), ["e1", "e2"]);
    assert_eq!(store.handed_to("b"), ["e1", "e2"]);
}

/// Work split into two keys, each worker's end in the test's hands: it takes
/// its key's rows, and reports its end once the test lets it.
struct Held {
    rows: [AtomicUsize; 2],
    taken: [AtomicUsize; 2],
    /// Keys whose rows no worker can take now: they stay, as a message
    /// another adapter still has to accept does.
    stuck: AtomicUsize,
    report: [Notify; 2],
    starts: AtomicUsize,
    /// Each key's workers now.
    workers: [AtomicUsize; 2],
}

impl Held {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            rows: Default::default(),
            taken: Default::default(),
            stuck: AtomicUsize::new(0),
            report: Default::default(),
            starts: AtomicUsize::new(0),
            workers: Default::default(),
        })
    }

    fn supervised(self: &Arc<Self>) -> (Arc<Notify>, watch::Sender<bool>) {
        let wake = Arc::new(Notify::new());
        let (stop, stopped) = watch::channel(false);
        let spawn: Arc<dyn Spawn> = Arc::new(TokioSpawn::new(tokio::runtime::Handle::current()));
        tokio::spawn(supervise(
            Arc::clone(self),
            spawn,
            Arc::clone(&wake),
            stopped,
            Arc::new(Rng::for_test("held-runner")),
        ));
        (wake, stop)
    }

    fn starts(&self) -> usize {
        self.starts.load(Ordering::SeqCst)
    }
}

impl Jobs for Held {
    const NAME: &'static str = "held";

    type Key = usize;
    type Settled = ();

    fn start<'a>(
        &'a self,
        (): &'a mut (),
        table: &'a mut Table<Self>,
    ) -> BoxFuture<'a, Result<(), Failure>> {
        Box::pin(async move {
            for (key, rows) in self.rows.iter().enumerate() {
                if rows.load(Ordering::SeqCst) > 0 && !table.running(&key) {
                    self.starts.fetch_add(1, Ordering::SeqCst);
                    table.start(key);
                }
            }
            Ok(())
        })
    }

    fn work(self: Arc<Self>, key: usize, _: Backoff) -> BoxFuture<'static, Result<(), Failure>> {
        Box::pin(async move {
            let others = self.workers[key].fetch_add(1, Ordering::SeqCst);
            assert_eq!(others, 0, "one worker a key");
            if self.stuck.load(Ordering::SeqCst) == 0 {
                let rows = self.rows[key].swap(0, Ordering::SeqCst);
                self.taken[key].fetch_add(rows, Ordering::SeqCst);
            }
            self.report[key].notified().await;
            self.workers[key].fetch_sub(1, Ordering::SeqCst);
            Ok(())
        })
    }

    fn backoff(&self, rng: Rng) -> Backoff {
        Backoff::new(1.0, 2.0, Backoff::DEFAULT_FACTOR, rng).unwrap()
    }

    fn sleep(&self, _: Duration) -> BoxFuture<'_, ()> {
        Box::pin(std::future::pending())
    }

    fn cancelled(&self) -> BoxFuture<'_, ()> {
        Box::pin(std::future::pending())
    }

    fn ending(&self) -> BoxFuture<'_, ()> {
        Box::pin(std::future::ready(()))
    }

    fn ended(&self) {}
}

/// Work recorded after a worker's last read, whose wake comes before the
/// runner knows that the worker ended, gets a worker once it has.
#[tokio::test(flavor = "current_thread")]
async fn a_wake_as_a_worker_ends_is_not_lost() {
    let work = Held::new();
    work.rows[0].store(1, Ordering::SeqCst);
    let (wake, _stop) = work.supervised();
    settle().await;
    assert_eq!(work.taken[0].load(Ordering::SeqCst), 1);
    work.rows[0].store(1, Ordering::SeqCst);
    wake.notify_one();
    settle().await;
    assert_eq!(work.starts(), 1, "one worker a key");
    work.report[0].notify_one();
    settle().await;
    assert_eq!(work.taken[0].load(Ordering::SeqCst), 2);
    // Nothing woke the runner since: that worker's end starts no other.
    work.report[0].notify_one();
    settle().await;
    assert_eq!(work.starts(), 2);
}

/// Two keys whose work no worker can take now don't start each other's
/// workers again and again: only a wake asks for another look.
#[tokio::test(flavor = "current_thread")]
async fn workers_that_can_do_nothing_dont_restart_each_other() {
    let work = Held::new();
    work.stuck.store(1, Ordering::SeqCst);
    for rows in &work.rows {
        rows.store(1, Ordering::SeqCst);
    }
    let (wake, _stop) = work.supervised();
    settle().await;
    wake.notify_one();
    settle().await;
    for _ in 0..20 {
        for report in &work.report {
            report.notify_one();
            settle().await;
        }
    }
    assert!(work.starts() <= 6, "{} starts for one wake", work.starts());
}
