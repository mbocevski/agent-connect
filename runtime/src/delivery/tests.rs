//! The runner and the boundary over the stand-in engine ([`memory`]):
//! order, retries, timeouts, the cancellation spike A tested, close, and
//! the supervisor after a failure.

use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use agentconnect_core::clock::FakeClock;
use tokio::sync::oneshot;

use super::memory::{Inbox, MemoryHost, parts};
use super::*;
use crate::json_object;
use crate::platform::{ManualTimer, TokioSpawn};

/// What the test's handler does with a delivery.
#[derive(Clone, Copy, Debug)]
enum Answer {
    Ack,
    Retry,
    /// Refused for good: recorded as `drop`, then acked (core-py's
    /// mapping of an adapter's "drop").
    Drop,
    /// Never answers; once cancelled it stops only when the test lets it.
    Never,
}

/// A handler the test steers: each call takes the next scripted answer
/// for its message (then acks), runs as a task of its own, and once
/// cancelled stops only when the test lets it (a Python handler still
/// unwinding after its task was cancelled).
#[derive(Default)]
struct FakeAdapter {
    inbox: Arc<Inbox>,
    script: Mutex<HashMap<String, VecDeque<Answer>>>,
    calls: Mutex<Vec<String>>,
    running: Arc<AtomicUsize>,
    cancelled: Arc<AtomicUsize>,
    stopped: Arc<Notify>,
    /// Released by the test: cancelled handlers may finish stopping.
    stop_gate: Arc<Notify>,
    /// Messages whose handler acks only once the test releases `hold_gate`.
    held: Mutex<Vec<String>>,
    hold_gate: Arc<Notify>,
    /// Groups the boundary reported a handler ignoring its cancellation for.
    ignored: Mutex<Vec<String>>,
    /// Messages whose handler calls [`FakeAdapter::closer`] (closes the
    /// runtime, say) and then acks.
    closes: Mutex<Vec<String>>,
    closer: Mutex<Option<Arc<dyn Fn() + Send + Sync>>>,
    /// It times its own deliveries ([`Adapter::times_deliveries`]).
    times: AtomicBool,
}

impl FakeAdapter {
    fn answer(&self, msg_id: &str, answers: &[Answer]) {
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

    fn deliver(&self, _: &Json, delivery: &Json) -> Handover {
        let (seq, _, _, msg_id, _) = parts(delivery).expect("a stand-in delivery");
        lock(&self.calls).push(msg_id.to_owned());
        let answer = lock(&self.script)
            .get_mut(msg_id)
            .and_then(VecDeque::pop_front)
            .unwrap_or(Answer::Ack);
        let (done_tx, done_rx) = oneshot::channel();
        let (cancel_tx, cancel_rx) = oneshot::channel::<()>();
        let (running, cancelled, stopped, gate) = (
            self.running.clone(),
            self.cancelled.clone(),
            self.stopped.clone(),
            self.stop_gate.clone(),
        );
        let hold = lock(&self.held)
            .iter()
            .any(|m| m == msg_id)
            .then(|| self.hold_gate.clone());
        let closer = lock(&self.closes)
            .iter()
            .any(|m| m == msg_id)
            .then(|| lock(&self.closer).clone())
            .flatten();
        let (stopped_tx, stopped_rx) = oneshot::channel::<()>();
        let inbox = self.inbox.clone();
        running.fetch_add(1, Ordering::SeqCst);
        tokio::spawn(async move {
            if let Some(close) = closer {
                close();
                let _ = done_tx.send(Outcome::Ack);
            } else if let Some(hold) = hold {
                hold.notified().await;
                let _ = done_tx.send(Outcome::Ack);
            } else {
                match answer {
                    Answer::Ack => {
                        let _ = done_tx.send(Outcome::Ack);
                    }
                    Answer::Retry => {
                        let _ = done_tx.send(Outcome::Retry);
                    }
                    Answer::Drop => {
                        inbox.record_drop(seq, "fake");
                        let _ = done_tx.send(Outcome::Ack);
                    }
                    Answer::Never => {
                        let _ = cancel_rx.await;
                        cancelled.fetch_add(1, Ordering::SeqCst);
                        gate.notified().await;
                    }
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

    fn times_deliveries(&self) -> bool {
        self.times.load(Ordering::SeqCst)
    }

    fn ignored_cancel(&self, group: &str) {
        lock(&self.ignored).push(group.into());
    }

    fn on_event(&self, _: Option<&View>, _: &Event) -> Handover {
        unreachable!("the delivery tests hand over no events")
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

type StandIn = MemoryHost<Arc<FakeClock>, Arc<ManualTimer>>;

struct Setup {
    inbox: Arc<Inbox>,
    adapter: Arc<FakeAdapter>,
    handlers: Arc<Handlers<Arc<FakeClock>, Arc<ManualTimer>>>,
    timer: Arc<ManualTimer>,
    deliveries: Arc<Deliveries<StandIn, Arc<FakeClock>, Arc<ManualTimer>>>,
}

const SETTINGS: Settings = Settings {
    timeout: Duration::from_secs(10),
    retry_base: Duration::from_secs(1),
    retry_cap: Duration::from_secs(4),
    cancel_grace: Duration::from_secs(5),
};

fn setup_with(inbox: Arc<Inbox>, settings: Settings) -> Setup {
    let clock = Arc::new(FakeClock::default());
    let timer = Arc::new(ManualTimer::new(clock.clone()));
    let adapter = Arc::new(FakeAdapter {
        inbox: inbox.clone(),
        ..FakeAdapter::default()
    });
    let gate = Gate::new(clock, timer.clone(), settings).unwrap();
    let boundary: Arc<dyn Adapter> = Arc::new(adapter.clone());
    let handlers = Handlers::new(boundary.clone(), gate.clone());
    let host = Arc::new(MemoryHost::new(
        inbox.clone(),
        vec![handlers.clone()],
        gate.clone(),
    ));
    let deliveries = Arc::new(Deliveries::new(
        host,
        gate,
        vec![handlers.clone()],
        Rng::for_test("delivery-workers"),
    ));
    deliveries.start(Arc::new(spawn()));
    Setup {
        inbox,
        adapter,
        handlers,
        timer,
        deliveries,
    }
}

fn setup() -> Setup {
    setup_with(Arc::new(Inbox::default()), SETTINGS)
}

impl Setup {
    fn add(&self, group: &str, msg_id: &str) {
        self.inbox.receive(group, "ac:v0:peer", msg_id, "{}");
    }

    fn taken(&self) -> Vec<(String, &'static str)> {
        self.inbox
            .taken()
            .into_iter()
            .map(|(m, _, what)| (m, what))
            .collect()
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
    s.adapter.answer("m1", &[Answer::Retry, Answer::Ack]);
    s.add("g", "m1");
    s.add("g", "m2");
    s.deliveries.wake();
    settle().await;
    // m1 asked for a retry: m2 waits behind it, through the backoff.
    assert_eq!(calls(&s), ["m1"]);
    s.timer.advance(Duration::from_secs(1));
    settle().await;
    assert_eq!(calls(&s), ["m1", "m1", "m2"]);
    assert_eq!(s.taken(), [("m1".into(), "ack"), ("m2".into(), "ack")]);
}

/// A message that comes after the worker's last read, and whose wake finds
/// that worker still running, is handed over once the worker has ended.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_message_that_comes_as_its_worker_ends_is_handed_over() {
    let s = setup();
    let (inbox, deliveries) = (s.inbox.clone(), Arc::downgrade(&s.deliveries));
    let _ = s.inbox.last_read.hook.set(Box::new(move || {
        inbox.receive("g", "ac:v0:peer", "m2", "{}");
        deliveries.upgrade().unwrap().wake();
    }));
    s.add("g", "m1");
    s.deliveries.wake();
    tokio::time::timeout(Duration::from_secs(10), async {
        while s.inbox.pending_count(1) > 0 || s.taken().len() < 2 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("m2 waits for the group's next wake");
    assert_eq!(calls(&s), ["m1", "m2"]);
}

/// core-py maps an adapter's "drop" to an ack at the boundary, the row
/// recorded as taken with `drop`: it isn't handed over again.
#[tokio::test(flavor = "current_thread")]
async fn a_dropped_delivery_is_recorded_and_not_handed_over_again() {
    let s = setup();
    s.adapter.answer("m1", &[Answer::Drop]);
    s.add("g", "m1");
    s.deliveries.wake();
    settle().await;
    s.timer.advance(Duration::from_secs(5));
    s.deliveries.wake();
    settle().await;
    assert_eq!(calls(&s), ["m1"]);
    assert_eq!(s.taken(), [("m1".into(), "drop")]);
    assert_eq!(s.inbox.pending_count(1), 0);
}

#[tokio::test(flavor = "current_thread")]
async fn a_stuck_group_holds_up_only_itself() {
    let s = setup();
    s.adapter.answer("stuck", &[Answer::Never]);
    s.add("a", "stuck");
    s.add("b", "free");
    s.deliveries.wake();
    settle().await;
    let seen = calls(&s);
    assert!(seen.contains(&"free".to_owned()) && seen.contains(&"stuck".to_owned()));
    assert_eq!(s.taken(), [("free".into(), "ack")], "only b's");
}

#[tokio::test(flavor = "current_thread")]
async fn a_handler_past_its_timeout_is_cancelled_and_retried() {
    let s = setup();
    s.adapter.answer("m1", &[Answer::Never, Answer::Ack]);
    s.add("g", "m1");
    s.deliveries.wake();
    settle().await;
    s.timer.advance(Duration::from_secs(10));
    settle().await;
    assert_eq!(s.adapter.cancelled.load(Ordering::SeqCst), 1);
    s.adapter.stop_gate.notify_waiters(); // it stops within the cancel grace
    settle().await;
    s.timer.advance(Duration::from_secs(1));
    settle().await;
    assert_eq!(calls(&s), ["m1", "m1"]);
    assert_eq!(s.taken().len(), 1);
}

/// A test moves the clock between two hand-overs, never during one.
#[tokio::test(flavor = "current_thread")]
async fn a_clock_moved_between_hand_overs_cuts_none_off() {
    let s = setup();
    let past = || s.timer.advance(SETTINGS.timeout * 2);
    s.adapter.answer("m1", &[Answer::Never, Answer::Ack]);
    s.add("g", "m1");
    s.deliveries.wake();
    settle().await;
    let start = s.timer.now();
    assert!(!s.handlers.gate.between_hand_overs(past));
    assert_eq!(s.timer.now(), start);
    past();
    settle().await;
    s.adapter.stop_gate.notify_waiters(); // cancelled, it stops
    settle().await;
    // Nothing is handed over until its retry.
    assert!(s.handlers.gate.between_hand_overs(past));
    assert_eq!(s.timer.now(), start + SETTINGS.timeout * 4);
    settle().await;
    assert_eq!(s.taken(), [("m1".into(), "ack")]);
}

/// An adapter that times its own deliveries is left to it: the handler
/// timeout doesn't cancel one. Close still does.
#[tokio::test(flavor = "current_thread")]
async fn an_adapter_that_times_its_deliveries_is_cancelled_by_close_only() {
    let s = setup();
    s.adapter.times.store(true, Ordering::SeqCst);
    s.adapter.answer("m1", &[Answer::Never]);
    s.add("g", "m1");
    s.deliveries.wake();
    settle().await;
    s.timer.advance(SETTINGS.timeout * 100);
    settle().await;
    assert_eq!(s.adapter.cancelled.load(Ordering::SeqCst), 0);
    assert_eq!(calls(&s), ["m1"], "still with the adapter");

    let deliveries = s.deliveries.clone();
    let close = tokio::spawn(async move { deliveries.close(Duration::ZERO).await });
    settle().await;
    assert_eq!(s.adapter.cancelled.load(Ordering::SeqCst), 1);
    s.adapter.stop_gate.notify_waiters();
    assert!(close.await.unwrap(), "it stopped");
    assert!(s.taken().is_empty(), "delivered again at the next start");
}

#[tokio::test(flavor = "current_thread")]
async fn a_new_delivery_wakes_the_runner() {
    let s = setup();
    assert_eq!(format!("{:?}", s.deliveries), "Deliveries");
    settle().await;
    assert_eq!(calls(&s), Vec::<String>::new());
    s.add("g", "late");
    settle().await;
    assert_eq!(calls(&s), Vec::<String>::new(), "not until woken");
    s.deliveries.wake();
    settle().await;
    assert_eq!(calls(&s), ["late"]);
}

/// Spike A, condition 4: a handler still running when the grace is over
/// is cancelled, and close returns only once it has stopped, not when its
/// own workers have.
#[tokio::test(flavor = "current_thread")]
async fn close_cancels_after_the_grace_and_waits_for_the_handler_to_stop() {
    let s = setup();
    s.adapter.answer("m1", &[Answer::Never]);
    s.add("g", "m1");
    s.deliveries.wake();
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
/// and then returns, say) is never cancelled, and its delivery is taken.
#[tokio::test(flavor = "current_thread")]
async fn close_lets_a_handler_that_finishes_within_the_grace_finish() {
    let s = setup();
    lock(&s.adapter.held).push("m1".into());
    s.add("g", "m1");
    s.add("g", "m2");
    s.deliveries.wake();
    settle().await;
    let mut closing = Box::pin(s.deliveries.close(Duration::from_secs(30)));
    tokio::select! {
        _ = &mut closing => panic!("closed while the handler runs"),
        () = settle() => {}
    }
    s.adapter.hold_gate.notify_waiters();
    assert!(closing.await, "every handler stopped");
    settle().await;
    assert_eq!(s.adapter.cancelled.load(Ordering::SeqCst), 0);
    assert_eq!(s.taken(), [("m1".into(), "ack")], "m1 taken");
    assert_eq!(calls(&s), ["m1"], "m2 never started: closing");
}

/// A real handler that closes the runtime and then returns, within the
/// grace, is never cancelled for it: the close it started waits for it to
/// return, says every handler stopped, and its delivery is taken.
#[tokio::test(flavor = "current_thread")]
async fn a_handler_that_closes_the_runtime_and_returns_is_never_cancelled() {
    let s = setup();
    let closing: Arc<Mutex<Option<tokio::task::JoinHandle<bool>>>> = Arc::default();
    let (d, c) = (s.deliveries.clone(), closing.clone());
    *lock(&s.adapter.closer) = Some(Arc::new(move || {
        let d = d.clone();
        let close = tokio::spawn(async move { d.close(Duration::from_secs(30)).await });
        *lock(&c) = Some(close);
    }));
    lock(&s.adapter.closes).push("m1".into());
    s.add("g", "m1");
    s.add("g", "m2");
    s.deliveries.wake();
    // A bound on a hang only: the close resolves on its own.
    let closed = tokio::time::timeout(Duration::from_secs(30), async {
        loop {
            let started = lock(&closing).take();
            if let Some(close) = started {
                return close.await.unwrap();
            }
            settle().await;
        }
    })
    .await
    .expect("the close resolved");
    assert!(closed, "every handler stopped");
    assert_eq!(
        s.adapter.cancelled.load(Ordering::SeqCst),
        0,
        "never cancelled"
    );
    assert_eq!(s.taken(), [("m1".into(), "ack")], "m1 taken");
    assert_eq!(calls(&s), ["m1"], "m2 never started: closing");
}

/// Spike A, condition 4: a close between the worker's read of the inbox
/// and its hand-over is never missed. Once close has returned, no handler
/// starts.
#[tokio::test(flavor = "current_thread")]
async fn no_handler_starts_after_close_returned() {
    let inbox = Arc::new(Inbox::default());
    inbox.receive("g", "ac:v0:peer", "m1", "{}");
    let s = setup_with(inbox.clone(), Settings::default());
    s.adapter.answer("m1", &[Answer::Never]);
    let calls_at_close = Arc::new(AtomicUsize::new(usize::MAX));
    let (d, a, at) = (
        s.deliveries.clone(),
        s.adapter.clone(),
        calls_at_close.clone(),
    );
    let _ = inbox.on_read.set(Box::new(move || {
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
    s.deliveries.wake();
    settle().await;
    assert!(inbox.fired.load(Ordering::SeqCst), "the race ran");
    assert_eq!(calls_at_close.load(Ordering::SeqCst), 0);
    assert_eq!(
        calls(&s),
        Vec::<String>::new(),
        "nothing handed over after close"
    );
    assert_eq!(s.adapter.running.load(Ordering::SeqCst), 0);
}

/// A handler that ignores its cancellation after a timeout is left
/// running, at most one per group: the next timeout waits for its own
/// handler instead of starting a third (callback.py's rule).
#[tokio::test(flavor = "current_thread")]
async fn handlers_that_ignore_cancel_dont_pile_up() {
    let s = setup();
    s.adapter.answer("m1", &[Answer::Never; 8]);
    s.add("g", "m1");
    s.deliveries.wake();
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
    s.adapter.answer("m1", &[Answer::Never, Answer::Ack]);
    s.add("g", "m1");
    s.deliveries.wake();
    settle().await;
    s.timer.advance(Duration::from_secs(10));
    settle().await;
    s.adapter.stop_gate.notify_waiters();
    settle().await;
    s.timer.advance(Duration::from_secs(4));
    settle().await;
    assert_eq!(calls(&s), ["m1", "m1"]);
    assert!(lock(&s.adapter.ignored).is_empty());
    assert_eq!(s.taken().len(), 1);
}

/// Close tells its caller when a handler ignored its cancellation: it
/// gives up after the cancel grace and returns false.
#[tokio::test(flavor = "current_thread")]
async fn close_returns_false_when_a_handler_ignores_its_cancellation() {
    let s = setup();
    s.adapter.answer("m1", &[Answer::Never]);
    s.add("g", "m1");
    s.deliveries.wake();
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

/// The group's worker may try its next hand-over while close waits for a
/// cancelled handler, and looks whether that one still runs: close still
/// returns as soon as it stops, not at the end of the cancel grace.
#[tokio::test(flavor = "current_thread")]
async fn close_hears_a_cancelled_handler_stop_after_a_worker_asked_about_it() {
    let s = setup();
    s.adapter.answer("m1", &[Answer::Never]);
    s.add("g", "m1");
    s.deliveries.wake();
    settle().await;
    let deliveries = s.deliveries.clone();
    let closing = tokio::spawn(async move { deliveries.close(Duration::ZERO).await });
    settle().await;
    let handed = s.handlers.hand_over("g", &Json::Null, &Json::Null).await;
    assert_eq!(handed, Handed::Retry, "nothing starts any more");
    s.adapter.stop_gate.notify_waiters();
    settle().await;
    assert!(
        closing.is_finished(),
        "close waits though the handler stopped"
    );
    assert!(closing.await.unwrap());
}

/// Once the group's abandoned handler has stopped, the next handler that
/// ignores its cancellation takes its place, and is reported too.
#[tokio::test(flavor = "current_thread")]
async fn a_stopped_abandoned_handler_makes_room_for_the_next() {
    let s = setup();
    s.adapter.answer("m1", &[Answer::Never; 4]);
    s.add("g", "m1");
    s.deliveries.wake();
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

/// Close while a hand-over waits for a cancelled handler to stop (in the
/// cancel grace, or for a second one that ignored it): the wait ends at
/// the cancellation, and close reports the handlers still running.
#[tokio::test(flavor = "current_thread")]
async fn close_ends_a_worker_waiting_for_a_cancelled_handler() {
    for steps in [&[10][..], &[10, 5, 4, 10, 5][..]] {
        let s = setup();
        s.adapter.answer("m1", &[Answer::Never; 4]);
        s.add("g", "m1");
        s.deliveries.wake();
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

/// A worker that fails (the store's failure) ends every worker, its
/// handlers cancelled, and the supervisor starts again after its backoff
/// (`Engine._delivery`, `Engine._supervised`): then every group is
/// delivered.
#[tokio::test(flavor = "current_thread")]
async fn a_failing_worker_ends_every_worker_and_the_runner_starts_again() {
    let s = setup();
    s.adapter.answer("stuck", &[Answer::Never, Answer::Ack]);
    s.add("a", "stuck");
    s.deliveries.wake();
    settle().await;
    assert_eq!(calls(&s), ["stuck"]);
    s.inbox.failing_reads.store(1, Ordering::SeqCst);
    s.add("b", "next");
    s.deliveries.wake();
    settle().await;
    assert_eq!(
        s.adapter.cancelled.load(Ordering::SeqCst),
        1,
        "a's worker ended too"
    );
    s.adapter.stop_gate.notify_waiters();
    settle().await;
    assert_eq!(
        calls(&s),
        ["stuck"],
        "nothing until the supervisor's backoff"
    );
    s.timer.advance(Duration::from_secs(1));
    settle().await;
    let mut seen = calls(&s);
    seen.sort();
    assert_eq!(seen, ["next", "stuck", "stuck"]);
    assert_eq!(s.inbox.pending_count(1), 0);
}

/// A row whose sender's connection ended before its hand-over isn't handed
/// over.
#[tokio::test(flavor = "current_thread")]
async fn a_row_dropped_at_the_end_of_its_connection_isnt_handed_over() {
    let s = setup();
    s.add("g", "m1");
    assert_eq!(s.inbox.end_connection("g", "ac:v0:peer"), ["m1"]);
    assert!(!s.inbox.still_pending(1));
    s.deliveries.wake();
    settle().await;
    assert_eq!(calls(&s), Vec::<String>::new());
    assert_eq!(s.inbox.pending_count(1), 0);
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
        fn deliver(&self, _: &Json, _: &Json) -> Handover {
            Handover {
                outcome: Box::pin(async { Outcome::Ack }),
                stopped: Box::pin(async {}),
            }
        }
        fn on_event(&self, _: Option<&View>, _: &Event) -> Handover {
            self.deliver(&Json::Null, &Json::Null)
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

        fn idle(&self) -> BoxFuture<()> {
            Box::pin(async {})
        }
    }
    let handover = Quiet.deliver(&Json::Null, &Json::Null);
    assert_eq!(format!("{handover:?}"), "Handover");
    Quiet.ignored_cancel("g");
    let event = Event {
        kind: "joined".into(),
        group_id: None,
        data: Json::Null,
        event_id: "e".into(),
    };
    assert_eq!(Quiet.on_event(None, &event).outcome.await, Outcome::Ack);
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
    let made = Gate::new(clock.clone(), Arc::new(ManualTimer::new(clock)), bad);
    assert_eq!(made.map(|g| format!("{g:?}")), Err(BackoffError));
}

/// The stand-in's fixed answers, each pinned: the real engine replaces
/// exactly these.
#[tokio::test(flavor = "current_thread")]
async fn the_stand_in_answers_as_its_docs_say() {
    let s = setup();
    let clock = Arc::new(FakeClock::default());
    let gate = Gate::new(clock.clone(), Arc::new(ManualTimer::new(clock)), SETTINGS).unwrap();
    let boundary: Arc<dyn Adapter> = Arc::new(s.adapter.clone());
    let handlers = Handlers::new(boundary, gate.clone());
    assert_eq!(format!("{handlers:?} {gate:?}"), "Handlers Gate");
    let host = MemoryHost::new(s.inbox.clone(), vec![handlers], gate);
    assert_eq!(format!("{host:?} {:?}", s.inbox), "MemoryHost Inbox");
    let seq = s.inbox.receive("g", "p", "m1", "x");
    let names = ["fake".to_owned()];
    assert_eq!(host.me(), "");
    let peer = crate::admissions::Instance {
        identity: "p".into(),
        instance_id: "i".into(),
        mailbox_id: "mb-p".into(),
    };
    assert!(host.now() > 0);
    assert_eq!(host.adapter_names("g").unwrap(), names);
    assert_eq!(host.unavailable("g").unwrap(), None);
    assert!(!host.gated("g").unwrap() && !host.restricted("g").unwrap());
    assert!(!host.ending("g", "p", "").unwrap());
    assert_eq!(host.member("g", &peer).unwrap(), None);
    assert_eq!(
        host.trust_of("g", "p", false).unwrap(),
        ("unverified".into(), None)
    );
    assert_eq!(host.trust_state("g").unwrap(), Json::Object(Vec::new()));
    assert_eq!(host.triggered_adapter("g", &Json::Null).unwrap(), None);
    assert_eq!(
        host.view("g").unwrap(),
        Some(json_object! {"group_id": "g"})
    );
    assert_eq!(host.pending_load("g").unwrap(), (0, None));
    assert_eq!(host.take_unacked("g", true).unwrap(), Vec::<String>::new());
    assert_eq!(host.settle("g", &names).unwrap(), 0);
    assert_eq!(host.flags(deliver::STALLED_KEY).unwrap(), None);
    let set = host.set_flags_and_record("k", "{}", "g", "kind", "c", &Json::Null);
    assert_eq!(set.unwrap(), None);
    host.drop_ending(seq, "g", "p", "m1", "k", 0).unwrap();
    assert!(!host.put_card("g", &peer, seq, &Json::Null).unwrap());
    host.set_display_name("g", "p", "n").unwrap();
    assert_eq!(host.failed_report("g", "p"), None);
    host.failed_counted("g", "p", true);
    host.emit("g", "k", "c", Json::Null).await.unwrap();
    host.ack("m1").await.unwrap();
    host.notify(Vec::new());
    host.pulse();
    assert_eq!(host.pending_groups().unwrap(), ["g"]);
    assert_eq!(host.row_state(seq).unwrap().as_deref(), Some("pending"));
    assert_eq!(host.row_state(seq + 9).unwrap(), None);
    assert!(!host.delivered_to(seq, "fake").unwrap());
    let rows = host.pending("g", 10, Some("fake"), 0).unwrap();
    let delivery = rows[0].delivery.as_ref().unwrap();
    assert_eq!(parts(delivery), Some((seq, "g", "p", "m1", "x")));
    assert_eq!(parts(&Json::Null), None);
    let odd = |body: &str| crate::pyjson::loads(body.as_bytes(), 8).unwrap();
    let no_seq = odd(r#"{"body": {"seq": "1"}}"#);
    let numbered = odd(r#"{"group_id": 7, "body": {"seq": 1}}"#);
    assert_eq!((parts(&no_seq), parts(&numbered)), (None, None));
    let anywhere = host.hand_over("other", &Json::Null, &Json::Null).await;
    assert_eq!(anywhere, Handed::Retry, "no group, no such adapter");
    let other = host.hand_over("other", &Json::Null, delivery).await;
    assert_eq!(other, Handed::Retry, "no such adapter");
    assert!(host.mark_delivered(seq, "fake", &names).unwrap());
    assert!(host.delivered_to(seq, "fake").unwrap());
    assert_eq!(host.row_state(seq).unwrap().as_deref(), Some("done"));
    assert!(
        !host.mark_delivered(seq, "fake", &names).unwrap(),
        "done already"
    );
    assert!(
        !host.mark_delivered(seq + 9, "fake", &names).unwrap(),
        "no such row"
    );
    s.inbox.record_drop(seq, "fake");
    assert_eq!(
        s.inbox.taken(),
        [("m1".into(), "fake".into(), "ack")],
        "taken once"
    );
    assert_eq!(
        s.inbox.end_connection("g", "p"),
        Vec::<String>::new(),
        "taken"
    );
    let dropped = s.inbox.receive("g", "q", "m2", "x");
    s.inbox.end_connection("g", "q");
    assert_eq!(host.row_state(dropped).unwrap().as_deref(), Some("dropped"));
    assert!(
        !host.mark_delivered(dropped, "fake", &names).unwrap(),
        "dropped"
    );
    host.sleep(Duration::ZERO).await;
}

/// Close while the supervisor waits out its backoff after a failure ends
/// it there.
#[tokio::test(flavor = "current_thread")]
async fn close_ends_the_supervisors_backoff() {
    let s = setup();
    s.inbox.failing_reads.store(1, Ordering::SeqCst);
    s.add("g", "m1");
    s.deliveries.wake();
    settle().await;
    assert!(s.deliveries.close(Duration::ZERO).await);
    s.timer.advance(Duration::from_secs(60));
    settle().await;
    assert_eq!(calls(&s), Vec::<String>::new(), "never started again");
}

/// The start of the workers failing (the store's failure) ends every
/// worker too, and the supervisor starts again after its backoff.
#[tokio::test(flavor = "current_thread")]
async fn a_failing_start_ends_every_worker_and_the_runner_starts_again() {
    let s = setup();
    s.adapter.answer("stuck", &[Answer::Never, Answer::Ack]);
    s.add("a", "stuck");
    s.deliveries.wake();
    settle().await;
    s.inbox.failing_group_reads.store(1, Ordering::SeqCst);
    s.deliveries.wake();
    settle().await;
    assert_eq!(
        s.adapter.cancelled.load(Ordering::SeqCst),
        1,
        "a's worker ended"
    );
    s.adapter.stop_gate.notify_waiters(); // it stops within the cancel grace
    settle().await;
    s.timer.advance(Duration::from_secs(1));
    settle().await;
    assert_eq!(calls(&s), ["stuck", "stuck"]);
    assert_eq!(s.inbox.pending_count(1), 0);
}

/// With two adapters, one's "drop" and the runner's ack after it record
/// the row once for that adapter; it waits for the other.
#[tokio::test(flavor = "current_thread")]
async fn a_drop_then_the_runners_ack_records_the_adapter_once() {
    let s = setup();
    let clock = Arc::new(FakeClock::default());
    let gate = Gate::new(clock.clone(), Arc::new(ManualTimer::new(clock)), SETTINGS).unwrap();
    let boundary: Arc<dyn Adapter> = Arc::new(s.adapter.clone());
    let handlers = vec![
        Handlers::new(boundary.clone(), gate.clone()),
        Handlers::new(boundary, gate.clone()),
    ];
    let host = MemoryHost::new(s.inbox.clone(), handlers, gate);
    let seq = s.inbox.receive("g", "p", "m1", "x");
    s.inbox.record_drop(seq, "fake");
    let names = ["fake".to_owned(), "other".to_owned()];
    assert!(
        !host.mark_delivered(seq, "fake", &names).unwrap(),
        "other hasn't"
    );
    assert_eq!(s.inbox.taken(), [("m1".into(), "fake".into(), "drop")]);
}

/// A worker failure ends the hand-overs under way as a timeout does: a
/// handler that ignores its cancellation is kept and reported, at most two
/// per group, and the restarted worker waits for one to stop rather than
/// piling up handlers for one message, however often the workers fail.
#[tokio::test(flavor = "current_thread")]
async fn worker_failures_dont_pile_up_handlers_that_ignore_cancel() {
    let s = setup();
    s.adapter.answer("stuck", &[Answer::Never; 16]);
    s.add("a", "stuck");
    s.deliveries.wake();
    settle().await;
    for round in 0..4 {
        s.inbox.failing_reads.store(1, Ordering::SeqCst);
        s.add("b", &format!("next{round}"));
        s.deliveries.wake();
        settle().await;
        for _ in 0..4 {
            s.timer.advance(Duration::from_secs(60));
            settle().await;
        }
        let stuck = calls(&s).iter().filter(|m| *m == "stuck").count();
        let running = s.adapter.running.load(Ordering::SeqCst);
        assert!(
            stuck <= 2 && running <= 2,
            "round {round}: {stuck} hand-overs, {running} running"
        );
    }
    // The first left running after the first failure; the second, which
    // the group waited for, kept when the next failure ended the workers.
    // Each reported once, and no third.
    assert_eq!(*lock(&s.adapter.ignored), ["a", "a"], "each reported once");
    assert_group_goes_on_once_its_handlers_stop(&s).await;
}

/// Once the group's handlers left running stop, its waiting hand-over goes
/// on: one more hand-over, and only its handler runs.
async fn assert_group_goes_on_once_its_handlers_stop(s: &Setup) {
    let stuck = |s: &Setup| calls(s).iter().filter(|m| *m == "stuck").count();
    let before = stuck(s);
    s.adapter.stop_gate.notify_waiters();
    settle().await;
    s.timer.advance(Duration::from_secs(60));
    s.deliveries.wake();
    settle().await;
    assert_eq!(stuck(s), before + 1);
    assert_eq!(s.adapter.running.load(Ordering::SeqCst), 1);
}

/// A group whose hand-over waits for a second handler that ignored its
/// cancellation (one is left running already) holds up no other group when
/// a worker fails: that handler is kept too, the runner ends its workers
/// and starts again, and the other groups are delivered. Every handler
/// still running is one the boundary keeps, two at most.
#[tokio::test(flavor = "current_thread")]
async fn a_group_waiting_for_its_handler_holds_up_no_other_group_when_a_worker_fails() {
    let s = setup();
    s.adapter.answer("stuck", &[Answer::Never; 16]);
    s.add("a", "stuck");
    s.deliveries.wake();
    settle().await;
    // Timeout, grace (left running), backoff, the second hand-over, its
    // timeout and grace: now it waits for that handler.
    for step in [10, 5, 4, 10, 5] {
        s.timer.advance(Duration::from_secs(step));
        settle().await;
    }
    assert_eq!(s.adapter.running.load(Ordering::SeqCst), 2);
    s.inbox.failing_reads.store(1, Ordering::SeqCst);
    s.add("b", "fails");
    s.deliveries.wake();
    settle().await;
    s.add("c", "other");
    for _ in 0..20 {
        s.timer.advance(Duration::from_secs(60));
        s.deliveries.wake();
        settle().await;
    }
    let taken: Vec<String> = s.taken().into_iter().map(|(m, _)| m).collect();
    assert!(
        taken.contains(&"other".to_owned()),
        "c delivered: {taken:?}"
    );
    assert!(
        taken.contains(&"fails".to_owned()),
        "b delivered: {taken:?}"
    );
    let running = s.adapter.running.load(Ordering::SeqCst);
    let kept = lock(&s.handlers.abandoned).get("a").map_or(0, Vec::len);
    assert_eq!((running, kept), (2, 2), "every handler running is kept");
    assert_eq!(calls(&s).iter().filter(|m| *m == "stuck").count(), 2);
    assert_eq!(*lock(&s.adapter.ignored), ["a", "a"]);
    assert_group_goes_on_once_its_handlers_stop(&s).await;
}

/// While the runner ends its workers, no hand-over starts: it is a retry,
/// and the adapter never hears of it.
#[tokio::test(flavor = "current_thread")]
async fn no_hand_over_starts_while_the_workers_end() {
    let s = setup();
    s.handlers.gate.ending.send_replace(true);
    let handed = s.handlers.hand_over("g", &Json::Null, &Json::Null).await;
    assert_eq!(handed, Handed::Retry);
    assert_eq!(calls(&s), Vec::<String>::new());
}

/// An adapter that says nothing of its capabilities has Python's defaults:
/// it accepts text and data, has no Agent Card, and answers what triggers
/// it; one that says answers its own.
#[test]
fn an_adapters_capabilities_default_to_the_pythons() {
    struct Plain;
    impl Adapter for Plain {
        fn name(&self) -> &'static str {
            "plain"
        }
        fn deliver(&self, _: &View, _: &Json) -> Handover {
            unreachable!("not delivered to")
        }
        fn on_event(&self, _: Option<&View>, _: &Event) -> Handover {
            unreachable!("not told")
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

        fn idle(&self) -> BoxFuture<()> {
            Box::pin(async {})
        }
    }
    struct Carded;
    impl Adapter for Carded {
        fn name(&self) -> &'static str {
            "carded"
        }
        fn deliver(&self, _: &View, _: &Json) -> Handover {
            unreachable!("not delivered to")
        }
        fn on_event(&self, _: Option<&View>, _: &Event) -> Handover {
            unreachable!("not told")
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

        fn idle(&self) -> BoxFuture<()> {
            Box::pin(async {})
        }
        fn capabilities(&self) -> Capabilities {
            Capabilities {
                accepts: vec!["text".into()],
                agent_card: Some(Json::Object(vec![(
                    "name".into(),
                    Json::String("Planner".into()),
                )])),
                card_expected: false,
                answers: false,
            }
        }
    }
    let defaults = Capabilities::default();
    assert_eq!(defaults.accepts, ["text", "data"]);
    assert_eq!(defaults.agent_card, None);
    assert!(defaults.answers);
    assert_eq!(Plain.capabilities(), defaults);
    let own = Carded.capabilities();
    assert_eq!(own.accepts, ["text"]);
    assert!(own.agent_card.is_some());
    assert!(!own.answers);
}

/// The boundary's `withdraw` is its adapter's: the group, the identity and
/// the instances asked about reach it as given, and what it gives back, or
/// its refusal, comes back as it is.
#[test]
fn the_boundary_withdraws_through_its_adapter() {
    type Asked = (String, String, Option<std::collections::BTreeSet<String>>);
    #[derive(Default)]
    struct Keeper {
        asked: Mutex<Vec<Asked>>,
        refuse: bool,
    }
    impl Adapter for Arc<Keeper> {
        fn name(&self) -> &'static str {
            "keeper"
        }
        fn deliver(&self, _: &View, _: &Json) -> Handover {
            unreachable!("not delivered to")
        }
        fn on_event(&self, _: Option<&View>, _: &Event) -> Handover {
            unreachable!("not told")
        }
        fn withdraw(
            &self,
            group: &str,
            identity: &str,
            instances: Option<&std::collections::BTreeSet<String>>,
        ) -> Result<Withdrawal, WithdrawRefused> {
            lock(&self.asked).push((group.into(), identity.into(), instances.cloned()));
            if self.refuse {
                return Err(WithdrawRefused("not now"));
            }
            Ok(Withdrawal {
                gone: vec![Withdrawn {
                    msg_id: "m1".into(),
                    kind: "text".into(),
                    size: 2,
                }],
                forget: None,
            })
        }
        fn idle(&self) -> BoxFuture<()> {
            Box::pin(async {})
        }
    }
    let clock = Arc::new(FakeClock::new(std::time::Duration::from_hours(1)));
    let gate = || {
        Gate::new(
            clock.clone(),
            Arc::new(ManualTimer::new(clock.clone())),
            SETTINGS,
        )
        .unwrap()
    };
    let instances: std::collections::BTreeSet<String> = ["i1".to_owned()].into();

    let keeper = Arc::new(Keeper::default());
    let handlers = Handlers::new(Arc::new(keeper.clone()), gate());
    let returned = handlers
        .withdraw("g", "ac:v0:peer", Some(&instances))
        .unwrap();
    assert_eq!(
        returned.gone,
        vec![Withdrawn {
            msg_id: "m1".into(),
            kind: "text".into(),
            size: 2
        }]
    );
    handlers.withdraw("g", "ac:v0:peer", None).unwrap();
    assert_eq!(
        *lock(&keeper.asked),
        vec![
            ("g".into(), "ac:v0:peer".into(), Some(instances)),
            ("g".into(), "ac:v0:peer".into(), None),
        ]
    );

    let refusing = Arc::new(Keeper {
        refuse: true,
        ..Keeper::default()
    });
    let handlers = Handlers::new(Arc::new(refusing), gate());
    assert_eq!(
        handlers.withdraw("g", "ac:v0:peer", None).unwrap_err(),
        WithdrawRefused("not now")
    );
}

/// What an adapter gives back shows in a debug line by the messages it gave
/// and whether it has a forget, never the forget itself; one that keeps
/// nothing gives nothing and has nothing to forget.
#[test]
fn a_withdrawal_shows_what_it_gave_never_its_forget() {
    let none = Withdrawal::none();
    assert!(none.gone.is_empty() && none.forget.is_none());
    let given = Withdrawal {
        gone: vec![Withdrawn {
            msg_id: "m1".into(),
            kind: "text".into(),
            size: 2,
        }],
        forget: Some(Box::new(|| {})),
    };
    assert_eq!(
        format!("{given:?}"),
        r#"Withdrawal { gone: [Withdrawn { msg_id: "m1", kind: "text", size: 2 }], forget: true }"#
    );
}
