//! Waiting for a time: the [`Clock`] from `agentconnect_core`, and a
//! [`Timer`] that sleeps on it.

use std::future::Future;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, SystemTime};

#[cfg(feature = "native")]
use agentconnect_core::clock::SystemClock;
use agentconnect_core::clock::{Clock, FakeClock};
use tokio::sync::oneshot;

/// Sleeps until a time on the runtime's [`Clock`].
pub trait Timer: Send + Sync {
    /// The time it sleeps against: a deadline for [`Timer::sleep_until`]
    /// taken from any other clock could disagree with it.
    fn now(&self) -> SystemTime;

    /// How long it has been running, by a clock that no one sets: a jump of
    /// [`Timer::now`] adds nothing. Only the difference of two readings means
    /// anything.
    fn running(&self) -> Duration;

    /// Resolve once the clock reads `at` or later.
    fn sleep_until(&self, at: SystemTime) -> impl Future<Output = ()> + Send;

    /// [`Timer::sleep_until`] for a time that only bounds a wait for something
    /// else, or for a check that comes round whatever happens. A test's timer
    /// doesn't count it as what a test waits for ([`ManualTimer::next_wake`]).
    fn guard_until(&self, at: SystemTime) -> impl Future<Output = ()> + Send {
        self.sleep_until(at)
    }
}

/// The native timer: `tokio`'s sleep, against the system clock.
#[derive(Debug, Clone, Copy, Default)]
#[cfg(feature = "native")]
pub struct TokioTimer;

#[cfg(feature = "native")]
impl Timer for TokioTimer {
    fn now(&self) -> SystemTime {
        SystemClock.now()
    }

    fn running(&self) -> Duration {
        static FIRST: std::sync::LazyLock<std::time::Instant> =
            std::sync::LazyLock::new(std::time::Instant::now);
        FIRST.elapsed()
    }

    fn sleep_until(&self, at: SystemTime) -> impl Future<Output = ()> + Send {
        let left = at
            .duration_since(SystemClock.now())
            .unwrap_or(Duration::ZERO);
        tokio::time::sleep(left)
    }
}

/// A wait on a [`ManualTimer`].
#[derive(Debug)]
struct Sleeper {
    at: SystemTime,
    /// Whether it is a guard ([`Timer::guard_until`]).
    guard: bool,
    wake: oneshot::Sender<()>,
}

type Sleepers = Vec<Sleeper>;

/// A timer for tests on a [`FakeClock`]: time moves only through
/// [`ManualTimer::advance`], which wakes every sleeper that is due.
#[derive(Debug)]
pub struct ManualTimer {
    clock: Arc<FakeClock>,
    sleepers: Mutex<Sleepers>,
    /// What [`ManualTimer::advance`] moved it by: a clock that is set isn't.
    ran: Mutex<Duration>,
}

impl ManualTimer {
    /// A timer on `clock`.
    #[must_use]
    pub fn new(clock: Arc<FakeClock>) -> Self {
        Self {
            clock,
            sleepers: Mutex::new(Vec::new()),
            ran: Mutex::new(Duration::ZERO),
        }
    }

    fn sleepers(&self) -> std::sync::MutexGuard<'_, Sleepers> {
        self.sleepers.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// How many sleeps are waiting: the code under test is blocked on a
    /// deadline once this is non-zero.
    #[must_use]
    pub fn waiting(&self) -> usize {
        self.sleepers()
            .iter()
            .filter(|s| !s.wake.is_closed())
            .count()
    }

    /// The earliest time a waiting sleeper is due, if any waits.
    #[must_use]
    pub fn next_due(&self) -> Option<SystemTime> {
        self.sleepers()
            .iter()
            .filter(|s| !s.wake.is_closed())
            .map(|s| s.at)
            .min()
    }

    /// [`Self::next_due`] without the guards ([`Timer::guard_until`]): what a
    /// test that moves the clock to a retry waits for.
    #[must_use]
    pub fn next_wake(&self) -> Option<SystemTime> {
        self.sleepers()
            .iter()
            .filter(|s| !s.guard && !s.wake.is_closed())
            .map(|s| s.at)
            .min()
    }

    /// Run `fut` to its end, moving the clock to the next sleeper due (a
    /// guard only when nothing else waits) whenever `fut` has made no progress for `tick` of the system's time:
    /// for a test's teardown, so a wait on this clock (a stop's grace for a
    /// handler that never returns) ends instead of holding it for good.
    #[cfg(feature = "native")]
    pub async fn drive<F: Future>(&self, fut: F, tick: Duration) -> F::Output {
        let mut fut = std::pin::pin!(fut);
        loop {
            tokio::select! {
                out = &mut fut => return out,
                () = tokio::time::sleep(tick) => {
                    if let Some(at) = self.next_wake().or_else(|| self.next_due()) {
                        self.advance(at.duration_since(self.clock.now()).unwrap_or(Duration::ZERO));
                    }
                }
            }
        }
    }

    /// Move the clock forward by `by` and wake every sleeper now due.
    pub fn advance(&self, by: Duration) {
        self.clock.advance(by);
        *self.ran.lock().unwrap_or_else(PoisonError::into_inner) += by;
        let now = self.clock.now();
        let mut sleepers = self.sleepers();
        let (due, later): (Sleepers, Sleepers) = sleepers.drain(..).partition(|s| s.at <= now);
        *sleepers = later;
        drop(sleepers);
        for sleeper in due {
            let _ = sleeper.wake.send(());
        }
    }

    /// Set the clock to `to`, as time synchronisation or a person does: no time
    /// has passed by it ([`Timer::running`]), and no sleeper wakes. Each sleeps
    /// for what it had left, as the native timer's do.
    pub fn set_clock(&self, to: SystemTime) {
        let mut sleepers = self.sleepers();
        let from = self.clock.now();
        self.clock.set(to);
        for sleeper in sleepers.iter_mut() {
            let left = sleeper.at.duration_since(from).unwrap_or_default();
            sleeper.at = to + left;
        }
    }

    fn wait(&self, at: SystemTime, guard: bool) -> impl Future<Output = ()> + Send + use<> {
        let (wake, woken) = oneshot::channel();
        if at <= self.clock.now() {
            let _ = wake.send(());
        } else {
            self.sleepers().push(Sleeper { at, guard, wake });
        }
        async move {
            let _ = woken.await;
        }
    }
}

impl<T: Timer> Timer for Arc<T> {
    fn now(&self) -> SystemTime {
        (**self).now()
    }

    fn running(&self) -> Duration {
        (**self).running()
    }

    fn sleep_until(&self, at: SystemTime) -> impl Future<Output = ()> + Send {
        (**self).sleep_until(at)
    }

    fn guard_until(&self, at: SystemTime) -> impl Future<Output = ()> + Send {
        (**self).guard_until(at)
    }
}

impl Timer for ManualTimer {
    fn now(&self) -> SystemTime {
        self.clock.now()
    }

    fn running(&self) -> Duration {
        *self.ran.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn sleep_until(&self, at: SystemTime) -> impl Future<Output = ()> + Send {
        self.wait(at, false)
    }

    fn guard_until(&self, at: SystemTime) -> impl Future<Output = ()> + Send {
        self.wait(at, true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::platform::{LocalSpawn, Spawn};
    use std::sync::atomic::{AtomicBool, Ordering};

    #[test]
    fn a_manual_timer_wakes_sleepers_only_when_the_clock_reaches_them() {
        let clock = Arc::new(FakeClock::new(Duration::from_secs(1_000)));
        let timer = Arc::new(ManualTimer::new(clock.clone()));
        let spawn = LocalSpawn::new();
        let woke = Arc::new(AtomicBool::new(false));
        let (t, w) = (timer.clone(), woke.clone());
        let at = clock.now() + Duration::from_secs(10);
        spawn.spawn(Box::pin(async move {
            t.sleep_until(at).await;
            w.store(true, Ordering::SeqCst);
        }));
        spawn.run_until_stalled();
        assert_eq!(timer.waiting(), 1);
        timer.advance(Duration::from_secs(9));
        spawn.run_until_stalled();
        assert!(!woke.load(Ordering::SeqCst));
        timer.advance(Duration::from_secs(1));
        spawn.run_until_stalled();
        assert!(woke.load(Ordering::SeqCst));
        assert_eq!(timer.waiting(), 0);
    }

    /// A guard wakes when the clock reaches it, and is never what a test waits
    /// for, through an `Arc` too, as the node holds its timer.
    #[test]
    fn a_guard_wakes_on_time_and_is_not_what_a_test_waits_for() {
        let clock = Arc::new(FakeClock::new(Duration::from_secs(1_000)));
        let timer = Arc::new(ManualTimer::new(clock.clone()));
        let after = |secs| clock.now() + Duration::from_secs(secs);
        let mut guard = std::pin::pin!(timer.guard_until(after(5)));
        let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
        assert!(guard.as_mut().poll(&mut cx).is_pending());
        assert_eq!((timer.waiting(), timer.next_wake()), (1, None));
        assert_eq!(timer.next_due(), Some(after(5)));
        let due = after(9);
        let sleep = timer.sleep_until(due);
        assert_eq!(timer.next_wake(), Some(due));
        timer.advance(Duration::from_secs(5));
        assert!(guard.as_mut().poll(&mut cx).is_ready());
        drop(sleep);
        assert_eq!(timer.next_wake(), None);
    }

    #[test]
    fn a_time_already_past_is_no_wait() {
        let clock = Arc::new(FakeClock::new(Duration::from_secs(1_000)));
        let timer = Arc::new(ManualTimer::new(clock.clone()));
        let spawn = LocalSpawn::new();
        let done = Arc::new(AtomicBool::new(false));
        let (t, d) = (timer.clone(), done.clone());
        spawn.spawn(Box::pin(async move {
            t.sleep_until(clock.now()).await;
            d.store(true, Ordering::SeqCst);
        }));
        spawn.run_until_stalled();
        assert!(done.load(Ordering::SeqCst));
        assert_eq!(timer.waiting(), 0);
    }

    /// Its running time goes on by the system's monotonic clock.
    #[test]
    fn the_native_timer_runs_on() {
        let (first, start) = (TokioTimer.running(), std::time::Instant::now());
        while TokioTimer.running() == first {
            assert!(start.elapsed() < Duration::from_secs(10), "it stands still");
            std::thread::yield_now();
        }
    }

    /// A clock that is set wakes no one and has run for no time.
    #[test]
    fn a_manual_clock_that_is_set_has_not_run() {
        let clock = Arc::new(FakeClock::new(Duration::from_secs(1_000)));
        let timer = Arc::new(ManualTimer::new(clock.clone()));
        timer.advance(Duration::from_secs(3));
        timer.set_clock(clock.now() + Duration::from_secs(500));
        assert_eq!(timer.running(), Duration::from_secs(3));
    }

    #[tokio::test(start_paused = true)]
    async fn the_native_timer_sleeps_for_what_is_left() {
        let before = tokio::time::Instant::now();
        TokioTimer
            .sleep_until(SystemClock.now() + Duration::from_secs(5))
            .await;
        assert!(before.elapsed() >= Duration::from_secs(4));
        TokioTimer
            .sleep_until(SystemClock.now() - Duration::from_secs(5))
            .await;
    }
}
