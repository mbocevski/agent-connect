use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicUsize, Ordering};

use agentconnect_core::clock::FakeClock;
use tokio::sync::oneshot;

use super::*;
use crate::platform::{ManualTimer, TokioSpawn};
use agentconnect_core::rng::Rng;

/// An inbox in memory: the deliveries, and what each adapter handled.
#[derive(Default)]
struct FakeInbox {
    rows: Mutex<Vec<Delivery>>,
    handled: Mutex<Vec<(u64, String, Outcome)>>,
}

impl FakeInbox {
    fn add(&self, seq: u64, group: &str, msg_id: &str) {
        lock(&self.rows).push(Delivery {
            seq,
            group: group.into(),
            sender: "ac:v0:peer".into(),
            msg_id: msg_id.into(),
            payload: "{}".into(),
        });
    }
}

impl Inbox for Arc<FakeInbox> {
    fn next(&self, group: &str, adapter: &str, after: u64) -> Option<Delivery> {
        let done = lock(&self.handled);
        lock(&self.rows)
            .iter()
            .find(|d| {
                d.group == group
                    && d.seq > after
                    && !done.iter().any(|(s, a, _)| *s == d.seq && a == adapter)
            })
            .cloned()
    }

    fn handled(&self, seq: u64, adapter: &str, outcome: Outcome) {
        lock(&self.handled).push((seq, adapter.into(), outcome));
    }
}

/// A handler the test steers: each call takes the next scripted answer
/// for its message (`None`: it never answers), runs as a task of its own,
/// and once cancelled stops only when the test lets it (a Python handler
/// still unwinding after its task was cancelled).
#[derive(Default)]
struct FakeAdapter {
    script: Mutex<HashMap<String, VecDeque<Option<Outcome>>>>,
    calls: Mutex<Vec<String>>,
    running: Arc<AtomicUsize>,
    cancelled: Arc<AtomicUsize>,
    stopped: Arc<Notify>,
    /// Released by the test: cancelled handlers may finish stopping.
    stop_gate: Arc<Notify>,
    /// Messages whose handler acks only once the test releases `hold_gate`.
    held: Mutex<Vec<String>>,
    hold_gate: Arc<Notify>,
    /// Groups the workers reported a handler ignoring its cancellation for.
    ignored: Mutex<Vec<String>>,
}

impl FakeAdapter {
    fn answer(&self, msg_id: &str, answers: &[Option<Outcome>]) {
        lock(&self.script).insert(msg_id.into(), answers.iter().copied().collect());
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

impl Adapter for Arc<FakeAdapter> {
    fn name(&self) -> &'static str {
        "fake"
    }

    fn deliver(&self, delivery: Delivery) -> Handover {
        lock(&self.calls).push(delivery.msg_id.clone());
        let answer = lock(&self.script)
            .get_mut(&delivery.msg_id)
            .and_then(VecDeque::pop_front)
            .unwrap_or(Some(Outcome::Ack));
        let (done_tx, done_rx) = oneshot::channel();
        let (cancel_tx, cancel_rx) = oneshot::channel::<()>();
        let (running, cancelled, stopped, gate) = (
            self.running.clone(),
            self.cancelled.clone(),
            self.stopped.clone(),
            self.stop_gate.clone(),
        );
        let hold = lock(&self.held)
            .contains(&delivery.msg_id)
            .then(|| self.hold_gate.clone());
        let (stopped_tx, stopped_rx) = oneshot::channel::<()>();
        running.fetch_add(1, Ordering::SeqCst);
        tokio::spawn(async move {
            if let Some(hold) = hold {
                hold.notified().await;
                let _ = done_tx.send(Outcome::Ack);
            } else if let Some(outcome) = answer {
                let _ = done_tx.send(outcome);
            } else {
                let _ = cancel_rx.await;
                cancelled.fetch_add(1, Ordering::SeqCst);
                gate.notified().await;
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

    fn ignored_cancel(&self, group: &str) {
        lock(&self.ignored).push(group.into());
    }

    fn idle(&self) -> BoxFuture<()> {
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
}

struct Setup {
    inbox: Arc<FakeInbox>,
    adapter: Arc<FakeAdapter>,
    timer: Arc<ManualTimer>,
    deliveries: Deliveries<Arc<FakeInbox>, Arc<FakeClock>, Arc<ManualTimer>>,
}

fn setup() -> Setup {
    let clock = Arc::new(FakeClock::default());
    let timer = Arc::new(ManualTimer::new(clock.clone()));
    let inbox = Arc::new(FakeInbox::default());
    let adapter = Arc::new(FakeAdapter::default());
    let settings = Settings {
        timeout: Duration::from_secs(10),
        retry_base: Duration::from_secs(1),
        retry_cap: Duration::from_secs(4),
        cancel_grace: Duration::from_secs(5),
    };
    let deliveries = Deliveries::new(
        inbox.clone(),
        vec![Arc::new(adapter.clone()) as Arc<dyn Adapter>],
        clock,
        timer.clone(),
        settings,
        Rng::for_test("delivery-workers"),
    )
    .unwrap();
    Setup {
        inbox,
        adapter,
        timer,
        deliveries,
    }
}

/// Let every task run until none can make progress.
async fn settle() {
    for _ in 0..50 {
        tokio::task::yield_now().await;
    }
}

fn calls(s: &Setup) -> Vec<String> {
    lock(&s.adapter.calls).clone()
}

fn spawn() -> TokioSpawn {
    TokioSpawn::new(tokio::runtime::Handle::current())
}

#[tokio::test(flavor = "current_thread")]
async fn a_group_is_handed_over_in_order_and_a_retry_holds_the_ones_after() {
    let s = setup();
    s.adapter
        .answer("m1", &[Some(Outcome::Retry), Some(Outcome::Ack)]);
    s.inbox.add(1, "g", "m1");
    s.inbox.add(2, "g", "m2");
    s.deliveries.start_group(&spawn(), "g").unwrap();
    settle().await;
    // m1 asked for a retry: m2 waits behind it, through the backoff.
    assert_eq!(calls(&s), ["m1"]);
    s.timer.advance(Duration::from_secs(1));
    settle().await;
    assert_eq!(calls(&s), ["m1", "m1", "m2"]);
    let handled: Vec<_> = lock(&s.inbox.handled)
        .iter()
        .map(|(seq, _, o)| (*seq, *o))
        .collect();
    assert_eq!(handled, [(1, Outcome::Ack), (2, Outcome::Ack)]);
}

#[tokio::test(flavor = "current_thread")]
async fn a_dropped_delivery_is_recorded_and_not_handed_over_again() {
    let s = setup();
    s.adapter.answer("m1", &[Some(Outcome::Dropped)]);
    s.inbox.add(1, "g", "m1");
    s.deliveries.start_group(&spawn(), "g").unwrap();
    settle().await;
    s.timer.advance(Duration::from_secs(5));
    settle().await;
    assert_eq!(calls(&s), ["m1"]);
    assert_eq!(lock(&s.inbox.handled)[0].2, Outcome::Dropped);
}

#[tokio::test(flavor = "current_thread")]
async fn a_stuck_group_holds_up_only_itself() {
    let s = setup();
    s.adapter.answer("stuck", &[None]);
    s.inbox.add(1, "a", "stuck");
    s.inbox.add(2, "b", "free");
    s.deliveries.start_group(&spawn(), "a").unwrap();
    s.deliveries.start_group(&spawn(), "b").unwrap();
    settle().await;
    let seen = calls(&s);
    assert!(seen.contains(&"free".to_owned()) && seen.contains(&"stuck".to_owned()));
    assert_eq!(lock(&s.inbox.handled).len(), 1, "only b's");
}

#[tokio::test(flavor = "current_thread")]
async fn a_handler_past_its_timeout_is_cancelled_and_retried() {
    let s = setup();
    s.adapter.answer("m1", &[None, Some(Outcome::Ack)]);
    s.inbox.add(1, "g", "m1");
    s.deliveries.start_group(&spawn(), "g").unwrap();
    settle().await;
    s.timer.advance(Duration::from_secs(10));
    settle().await;
    assert_eq!(s.adapter.cancelled.load(Ordering::SeqCst), 1);
    s.adapter.stop_gate.notify_waiters(); // it stops within the cancel grace
    settle().await;
    s.timer.advance(Duration::from_secs(1));
    settle().await;
    assert_eq!(calls(&s), ["m1", "m1"]);
    assert_eq!(lock(&s.inbox.handled).len(), 1);
}

#[tokio::test(flavor = "current_thread")]
async fn a_new_delivery_wakes_its_group() {
    let s = setup();
    assert_eq!(format!("{:?}", s.deliveries), "Deliveries");
    s.deliveries.start_group(&spawn(), "g").unwrap();
    settle().await;
    assert_eq!(calls(&s), Vec::<String>::new());
    s.inbox.add(1, "g", "late");
    s.deliveries.wake("g");
    settle().await;
    assert_eq!(calls(&s), ["late"]);
}

/// Spike A, condition 4: a handler still running when the grace is over
/// is cancelled, and close returns only once it has stopped, not when its
/// own workers have.
#[tokio::test(flavor = "current_thread")]
async fn close_cancels_after_the_grace_and_waits_for_the_handler_to_stop() {
    let s = setup();
    s.adapter.answer("m1", &[None]);
    s.inbox.add(1, "g", "m1");
    s.deliveries.start_group(&spawn(), "g").unwrap();
    settle().await;
    let mut closing = Box::pin(s.deliveries.close(Duration::from_secs(30)));
    tokio::select! {
        _ = &mut closing => panic!("closed while the handler runs, within the grace"),
        () = settle() => {}
    }
    assert_eq!(s.adapter.cancelled.load(Ordering::SeqCst), 0, "not yet");
    s.timer.advance(Duration::from_secs(30));
    tokio::select! {
        _ = &mut closing => panic!("closed while a cancelled handler still runs"),
        () = settle() => {}
    }
    assert_eq!(s.adapter.cancelled.load(Ordering::SeqCst), 1);
    s.adapter.stop_gate.notify_waiters();
    assert!(closing.await, "every handler stopped");
    assert_eq!(s.adapter.running.load(Ordering::SeqCst), 0);
}

/// A handler that finishes within the grace (one that closed the runtime
/// and then returns, say) is never cancelled, and its delivery is handled.
#[tokio::test(flavor = "current_thread")]
async fn close_lets_a_handler_that_finishes_within_the_grace_finish() {
    let s = setup();
    lock(&s.adapter.held).push("m1".into());
    s.inbox.add(1, "g", "m1");
    s.inbox.add(2, "g", "m2");
    s.deliveries.start_group(&spawn(), "g").unwrap();
    settle().await;
    let mut closing = Box::pin(s.deliveries.close(Duration::from_secs(30)));
    tokio::select! {
        _ = &mut closing => panic!("closed while the handler runs"),
        () = settle() => {}
    }
    s.adapter.hold_gate.notify_waiters();
    assert!(closing.await, "every handler stopped");
    assert_eq!(s.adapter.cancelled.load(Ordering::SeqCst), 0);
    assert_eq!(lock(&s.inbox.handled).len(), 1, "m1 handled");
    assert_eq!(calls(&s), ["m1"], "m2 never started: closing");
}

type CloseFn = Box<dyn Fn() + Send + Sync>;

/// [`FakeInbox`], but the first `next()` that finds a delivery first runs
/// a close to the end, from another thread: close lands after the worker
/// looked for work and before it hands the delivery over.
struct RacyInbox {
    inner: Arc<FakeInbox>,
    close: std::sync::OnceLock<CloseFn>,
    fired: std::sync::atomic::AtomicBool,
}

impl Inbox for Arc<RacyInbox> {
    fn next(&self, group: &str, adapter: &str, after: u64) -> Option<Delivery> {
        let d = self.inner.next(group, adapter, after);
        if d.is_some()
            && !self.fired.swap(true, Ordering::SeqCst)
            && let Some(close) = self.close.get()
        {
            close();
        }
        d
    }

    fn handled(&self, seq: u64, adapter: &str, outcome: Outcome) {
        self.inner.handled(seq, adapter, outcome);
    }
}

/// Spike A, condition 4: a close between the worker's look for work and
/// its hand-over is never missed. Once close has returned, no handler
/// starts.
#[tokio::test(flavor = "current_thread")]
async fn no_handler_starts_after_close_returned() {
    let clock = Arc::new(FakeClock::default());
    let timer = Arc::new(ManualTimer::new(clock.clone()));
    let adapter = Arc::new(FakeAdapter::default());
    adapter.answer("m1", &[None]);
    let inbox = Arc::new(RacyInbox {
        inner: Arc::new(FakeInbox::default()),
        close: std::sync::OnceLock::new(),
        fired: std::sync::atomic::AtomicBool::new(false),
    });
    inbox.inner.add(1, "g", "m1");
    let deliveries = Arc::new(
        Deliveries::new(
            inbox.clone(),
            vec![Arc::new(adapter.clone()) as Arc<dyn Adapter>],
            clock,
            timer,
            Settings::default(),
            Rng::for_test("close-race"),
        )
        .unwrap(),
    );
    let calls_at_close = Arc::new(AtomicUsize::new(usize::MAX));
    let (d, a, at) = (deliveries.clone(), adapter.clone(), calls_at_close.clone());
    let _ = inbox.close.set(Box::new(move || {
        let (d, a, at) = (d.clone(), a.clone(), at.clone());
        std::thread::spawn(move || {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            rt.block_on(d.close(Duration::ZERO));
            at.store(lock(&a.calls).len(), Ordering::SeqCst);
        })
        .join()
        .unwrap();
    }));
    deliveries.start_group(&spawn(), "g").unwrap();
    settle().await;
    assert_eq!(calls_at_close.load(Ordering::SeqCst), 0);
    assert!(
        lock(&adapter.calls).is_empty(),
        "nothing handed over after close"
    );
    assert_eq!(adapter.running.load(Ordering::SeqCst), 0);
}

/// A handler that ignores its cancellation after a timeout is left
/// running, at most one per group: the next timeout waits for its own
/// handler instead of starting a third (callback.py's rule).
#[tokio::test(flavor = "current_thread")]
async fn handlers_that_ignore_cancel_dont_pile_up() {
    let s = setup();
    s.adapter.answer("m1", &[None; 8]);
    s.inbox.add(1, "g", "m1");
    s.deliveries.start_group(&spawn(), "g").unwrap();
    settle().await;
    for _ in 0..5 {
        for step in [10, 5, 4] {
            s.timer.advance(Duration::from_secs(step));
            settle().await;
        }
    }
    assert_eq!(calls(&s), ["m1", "m1"], "one abandoned, one waited for");
    assert_eq!(s.adapter.running.load(Ordering::SeqCst), 2);
    assert_eq!(*lock(&s.adapter.ignored), ["g"], "told once");
    s.adapter.stop_gate.notify_waiters();
    settle().await;
    assert_eq!(s.adapter.running.load(Ordering::SeqCst), 0);
    s.timer.advance(Duration::from_secs(4));
    settle().await;
    assert_eq!(calls(&s).len(), 3, "retried once the handler stopped");
}

/// A cancelled handler that stops within the cancel grace after a timeout
/// isn't reported, and the delivery is retried after the backoff.
#[tokio::test(flavor = "current_thread")]
async fn a_cancelled_handler_that_stops_in_time_isnt_reported() {
    let s = setup();
    s.adapter.answer("m1", &[None, Some(Outcome::Ack)]);
    s.inbox.add(1, "g", "m1");
    s.deliveries.start_group(&spawn(), "g").unwrap();
    settle().await;
    s.timer.advance(Duration::from_secs(10));
    settle().await;
    s.adapter.stop_gate.notify_waiters();
    settle().await;
    s.timer.advance(Duration::from_secs(4));
    settle().await;
    assert_eq!(calls(&s), ["m1", "m1"]);
    assert!(lock(&s.adapter.ignored).is_empty());
    assert_eq!(lock(&s.inbox.handled).len(), 1);
}

/// Close tells its caller when a handler ignored its cancellation: it
/// gives up after the cancel grace and returns false.
#[tokio::test(flavor = "current_thread")]
async fn close_returns_false_when_a_handler_ignores_its_cancellation() {
    let s = setup();
    s.adapter.answer("m1", &[None]);
    s.inbox.add(1, "g", "m1");
    s.deliveries.start_group(&spawn(), "g").unwrap();
    settle().await;
    let mut closing = Box::pin(s.deliveries.close(Duration::from_secs(30)));
    for step in [30, 5] {
        tokio::select! {
            _ = &mut closing => panic!("closed early"),
            () = settle() => {}
        }
        s.timer.advance(Duration::from_secs(step));
    }
    assert!(!closing.await, "a handler is still running");
    assert_eq!(s.adapter.running.load(Ordering::SeqCst), 1);
}

/// Once the group's abandoned handler has stopped, the next handler that
/// ignores its cancellation takes its place, and is reported too.
#[tokio::test(flavor = "current_thread")]
async fn a_stopped_abandoned_handler_makes_room_for_the_next() {
    let s = setup();
    s.adapter.answer("m1", &[None; 4]);
    s.inbox.add(1, "g", "m1");
    s.deliveries.start_group(&spawn(), "g").unwrap();
    settle().await;
    for step in [10, 5] {
        s.timer.advance(Duration::from_secs(step));
        settle().await;
    }
    s.adapter.stop_gate.notify_waiters(); // the abandoned one stops
    for step in [4, 10, 5] {
        s.timer.advance(Duration::from_secs(step));
        settle().await;
    }
    assert_eq!(calls(&s), ["m1", "m1"]);
    assert_eq!(*lock(&s.adapter.ignored), ["g", "g"]);
}

/// Close while a worker waits for a cancelled handler to stop (in the
/// cancel grace, or for a second one that ignored it): the worker stops at
/// the cancellation, and close reports the handlers still running.
#[tokio::test(flavor = "current_thread")]
async fn close_ends_a_worker_waiting_for_a_cancelled_handler() {
    for steps in [&[10][..], &[10, 5, 4, 10, 5][..]] {
        let s = setup();
        s.adapter.answer("m1", &[None; 4]);
        s.inbox.add(1, "g", "m1");
        s.deliveries.start_group(&spawn(), "g").unwrap();
        settle().await;
        for step in steps {
            s.timer.advance(Duration::from_secs(*step));
            settle().await;
        }
        let mut closing = Box::pin(s.deliveries.close(Duration::ZERO));
        tokio::select! {
            _ = &mut closing => panic!("closed with handlers running"),
            () = settle() => {}
        }
        s.timer.advance(Duration::from_secs(5));
        assert!(!closing.await);
        s.adapter.stop_gate.notify_waiters();
        settle().await;
        assert_eq!(s.adapter.running.load(Ordering::SeqCst), 0);
    }
}

/// The trait's defaults: a hand-over prints without its futures, and an
/// adapter that doesn't watch for handlers ignoring their cancellation
/// needn't.
#[tokio::test(flavor = "current_thread")]
async fn a_handover_prints_and_the_ignored_cancel_hook_is_optional() {
    struct Quiet;
    impl Adapter for Quiet {
        fn name(&self) -> &'static str {
            "quiet"
        }
        fn deliver(&self, _: Delivery) -> Handover {
            Handover {
                outcome: Box::pin(async { Outcome::Ack }),
                stopped: Box::pin(async {}),
            }
        }
        fn idle(&self) -> BoxFuture<()> {
            Box::pin(async {})
        }
    }
    let handover = Quiet.deliver(Delivery {
        seq: 1,
        group: "g".into(),
        sender: "ac:v0:peer".into(),
        msg_id: "m1".into(),
        payload: "{}".into(),
    });
    assert_eq!(format!("{handover:?}"), "Handover");
    Quiet.ignored_cancel("g");
    assert_eq!(handover.outcome.await, Outcome::Ack);
    handover.stopped.await;
    Quiet.idle().await;
}

#[test]
fn the_defaults_are_the_python_runtimes_and_bad_settings_are_refused() {
    let d = Settings::default();
    assert_eq!(
        (d.timeout, d.retry_base, d.retry_cap, d.cancel_grace),
        (
            Duration::from_secs(120),
            Duration::from_secs(1),
            Duration::from_secs(300),
            Duration::from_secs(5)
        )
    );
    let clock = Arc::new(FakeClock::default());
    let bad = Settings {
        retry_base: Duration::ZERO,
        ..d
    };
    let made = Deliveries::new(
        Arc::new(FakeInbox::default()),
        vec![],
        clock.clone(),
        Arc::new(ManualTimer::new(clock)),
        bad,
        Rng::for_test("bad"),
    );
    assert_eq!(made.map(|m| format!("{m:?}")), Err(BackoffError));
}
