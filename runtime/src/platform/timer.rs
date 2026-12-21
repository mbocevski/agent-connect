//! Waiting for a time: the [`Clock`] from `agentconnect_core`, and a
//! [`Timer`] that sleeps on it.

use std::future::Future;
use std::sync::{Arc, Mutex};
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

    /// Resolve once the clock reads `at` or later.
    fn sleep_until(&self, at: SystemTime) -> impl Future<Output = ()> + Send;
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

    fn sleep_until(&self, at: SystemTime) -> impl Future<Output = ()> + Send {
        let left = at
            .duration_since(SystemClock.now())
            .unwrap_or(Duration::ZERO);
        tokio::time::sleep(left)
    }
}

type Sleepers = Vec<(SystemTime, oneshot::Sender<()>)>;

/// A timer for tests on a [`FakeClock`]: time moves only through
/// [`ManualTimer::advance`], which wakes every sleeper that is due.
#[derive(Debug)]
pub struct ManualTimer {
    clock: Arc<FakeClock>,
    sleepers: Mutex<Sleepers>,
}

impl ManualTimer {
    /// A timer on `clock`.
    #[must_use]
    pub fn new(clock: Arc<FakeClock>) -> Self {
        Self {
            clock,
            sleepers: Mutex::new(Vec::new()),
        }
    }

    fn sleepers(&self) -> std::sync::MutexGuard<'_, Sleepers> {
        self.sleepers
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// How many sleeps are waiting: the code under test is blocked on a
    /// deadline once this is non-zero.
    #[must_use]
    pub fn waiting(&self) -> usize {
        self.sleepers()
            .iter()
            .filter(|(_, tx)| !tx.is_closed())
            .count()
    }

    /// Move the clock forward by `by` and wake every sleeper now due.
    pub fn advance(&self, by: Duration) {
        self.clock.advance(by);
        let now = self.clock.now();
        let mut sleepers = self.sleepers();
        let (due, later): (Sleepers, Sleepers) = sleepers.drain(..).partition(|(at, _)| *at <= now);
        *sleepers = later;
        drop(sleepers);
        for (_, tx) in due {
            let _ = tx.send(());
        }
    }
}

impl<T: Timer> Timer for Arc<T> {
    fn now(&self) -> SystemTime {
        (**self).now()
    }

    fn sleep_until(&self, at: SystemTime) -> impl Future<Output = ()> + Send {
        (**self).sleep_until(at)
    }
}

impl Timer for ManualTimer {
    fn now(&self) -> SystemTime {
        self.clock.now()
    }

    fn sleep_until(&self, at: SystemTime) -> impl Future<Output = ()> + Send {
        let (tx, rx) = oneshot::channel();
        if at <= self.clock.now() {
            let _ = tx.send(());
        } else {
            self.sleepers().push((at, tx));
        }
        async move {
            let _ = rx.await;
        }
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
