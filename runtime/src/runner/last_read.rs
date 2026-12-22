//! Tests only: work recorded between a worker's last read and its end, with
//! the runner's look at what waits in between.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Condvar, Mutex, OnceLock};
use std::time::Duration;

/// Holds the first read that finds nothing, while the test's hook records
/// more work and wakes the runner, until the runner has looked. The worker
/// then goes on with what it read before, and ends.
#[derive(Default)]
pub(crate) struct LastRead {
    pub(crate) hook: OnceLock<Box<dyn Fn() + Send + Sync>>,
    fired: AtomicBool,
    looks: Mutex<usize>,
    looked: Condvar,
}

impl LastRead {
    /// The runner looks at what waits: it has already taken off its list
    /// every worker whose end it knows.
    pub(crate) fn look(&self) {
        *self.looks.lock().unwrap() += 1;
        self.looked.notify_all();
    }

    /// A worker's read found nothing. Needs a runtime with several threads:
    /// the runner runs on another one meanwhile.
    pub(crate) fn empty(&self) {
        let Some(hook) = self.hook.get() else { return };
        if self.fired.swap(true, Ordering::SeqCst) {
            return;
        }
        // The hook's wake may queue the runner on this very thread: another
        // one takes its tasks over.
        tokio::task::block_in_place(|| {
            let before = *self.looks.lock().unwrap();
            hook();
            let (_looks, wait) = self
                .looked
                .wait_timeout_while(
                    self.looks.lock().unwrap(),
                    Duration::from_secs(30),
                    |looks| *looks == before,
                )
                .unwrap();
            assert!(!wait.timed_out(), "the wake reached no runner");
        });
    }
}
