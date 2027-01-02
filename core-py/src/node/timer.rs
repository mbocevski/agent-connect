//! The timer a node sleeps on: `tokio`'s, on the system's time, for every
//! node a host opens; with the test hooks, a manual timer on the test's
//! clock for a node opened for tests, so its sleepers wake when the test
//! advances that clock and never before.

use std::future::Future;
use std::pin::Pin;
#[cfg(feature = "test-hooks")]
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use agentconnect_core::clock::Clock;
#[cfg(feature = "test-hooks")]
use agentconnect_runtime::platform::ManualTimer;
use agentconnect_runtime::platform::{Timer, TokioTimer};

/// A node's timer. Only the test hooks' build has a manual one, so a
/// release build's node can only sleep on the system's time.
#[derive(Debug)]
pub enum NodeTimer {
    /// The system's time (`Node.open`).
    System(TokioTimer),
    /// A test's clock, moved by `_advance_for_testing`.
    #[cfg(feature = "test-hooks")]
    Test(Arc<ManualTimer>),
}

impl Timer for NodeTimer {
    fn now(&self) -> SystemTime {
        match self {
            Self::System(t) => t.now(),
            #[cfg(feature = "test-hooks")]
            Self::Test(t) => t.now(),
        }
    }

    fn running(&self) -> Duration {
        match self {
            Self::System(t) => t.running(),
            #[cfg(feature = "test-hooks")]
            Self::Test(t) => t.running(),
        }
    }

    fn reading(&self, clock: &dyn Clock) -> (SystemTime, Duration) {
        match self {
            Self::System(t) => t.reading(clock),
            #[cfg(feature = "test-hooks")]
            Self::Test(t) => t.reading(clock),
        }
    }

    fn sleep_until(&self, at: SystemTime) -> impl Future<Output = ()> + Send {
        let sleep: Pin<Box<dyn Future<Output = ()> + Send + '_>> = match self {
            Self::System(t) => Box::pin(t.sleep_until(at)),
            #[cfg(feature = "test-hooks")]
            Self::Test(t) => Box::pin(t.sleep_until(at)),
        };
        sleep
    }

    fn guard_until(&self, at: SystemTime) -> impl Future<Output = ()> + Send {
        let guard: Pin<Box<dyn Future<Output = ()> + Send + '_>> = match self {
            Self::System(t) => Box::pin(t.guard_until(at)),
            #[cfg(feature = "test-hooks")]
            Self::Test(t) => Box::pin(t.guard_until(at)),
        };
        guard
    }
}
