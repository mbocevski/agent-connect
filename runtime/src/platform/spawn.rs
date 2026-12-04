//! Running the runtime's tasks: `tokio` natively, one thread in tests and
//! (later) in the browser.

use std::collections::VecDeque;
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Wake, Waker};

/// A task the runtime hands to [`Spawn`].
pub type Task = Pin<Box<dyn Future<Output = ()> + Send + 'static>>;

/// Starts the runtime's background tasks.
pub trait Spawn: Send + Sync {
    /// Run `task` to completion in the background.
    fn spawn(&self, task: Task);
}

/// The native spawner: tasks on a `tokio` runtime.
#[derive(Debug, Clone)]
#[cfg(feature = "native")]
pub struct TokioSpawn {
    handle: tokio::runtime::Handle,
}

#[cfg(feature = "native")]
impl TokioSpawn {
    /// Spawn onto the runtime `handle` belongs to.
    #[must_use]
    pub fn new(handle: tokio::runtime::Handle) -> Self {
        Self { handle }
    }
}

#[cfg(feature = "native")]
impl Spawn for TokioSpawn {
    fn spawn(&self, task: Task) {
        drop(self.handle.spawn(task));
    }
}

struct Flag(AtomicBool);

impl Wake for Flag {
    fn wake(self: Arc<Self>) {
        self.0.store(true, Ordering::SeqCst);
    }
}

struct Slot {
    task: Task,
    woken: Arc<Flag>,
}

/// A spawner for tests: tasks run on the calling thread, only inside
/// [`LocalSpawn::run_until_stalled`], so a test decides when they make
/// progress.
#[derive(Default)]
pub struct LocalSpawn {
    tasks: Mutex<VecDeque<Slot>>,
}

impl std::fmt::Debug for LocalSpawn {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LocalSpawn")
            .field("pending", &self.pending())
            .finish()
    }
}

impl LocalSpawn {
    /// A spawner with no tasks.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    fn tasks(&self) -> std::sync::MutexGuard<'_, VecDeque<Slot>> {
        self.tasks
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// How many tasks haven't finished.
    #[must_use]
    pub fn pending(&self) -> usize {
        self.tasks().len()
    }

    /// Poll every task that is woken until none is: each new or woken task
    /// runs until it waits. Tasks spawned meanwhile run too.
    pub fn run_until_stalled(&self) {
        loop {
            let ready: Vec<Slot> = {
                let mut tasks = self.tasks();
                let (ready, waiting): (VecDeque<Slot>, VecDeque<Slot>) = tasks
                    .drain(..)
                    .partition(|s| s.woken.0.swap(false, Ordering::SeqCst));
                *tasks = waiting;
                ready.into()
            };
            if ready.is_empty() {
                return;
            }
            for mut slot in ready {
                let waker = Waker::from(slot.woken.clone());
                let mut cx = Context::from_waker(&waker);
                if slot.task.as_mut().poll(&mut cx) == Poll::Pending {
                    self.tasks().push_back(slot);
                }
            }
        }
    }
}

impl Spawn for LocalSpawn {
    fn spawn(&self, task: Task) {
        self.tasks().push_back(Slot {
            task,
            woken: Arc::new(Flag(AtomicBool::new(true))),
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;
    use tokio::sync::oneshot;

    #[test]
    fn local_tasks_run_only_when_the_test_runs_them() {
        let spawn = Arc::new(LocalSpawn::new());
        let count = Arc::new(AtomicUsize::new(0));
        let (tx, rx) = oneshot::channel::<()>();
        let c = count.clone();
        spawn.spawn(Box::pin(async move {
            c.fetch_add(1, Ordering::SeqCst);
            let _ = rx.await;
            c.fetch_add(1, Ordering::SeqCst);
        }));
        assert_eq!(count.load(Ordering::SeqCst), 0);
        spawn.run_until_stalled();
        assert_eq!((count.load(Ordering::SeqCst), spawn.pending()), (1, 1));
        tx.send(()).unwrap();
        spawn.run_until_stalled();
        assert_eq!((count.load(Ordering::SeqCst), spawn.pending()), (2, 0));
        assert_eq!(format!("{spawn:?}"), "LocalSpawn { pending: 0 }");
    }

    #[tokio::test]
    async fn native_tasks_run_on_tokio() {
        let (tx, rx) = oneshot::channel();
        TokioSpawn::new(tokio::runtime::Handle::current()).spawn(Box::pin(async move {
            tx.send(7).unwrap();
        }));
        assert_eq!(rx.await.unwrap(), 7);
    }
}
