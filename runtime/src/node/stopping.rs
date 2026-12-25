//! Which step a node's stop is in, and the watch that tells when one takes
//! far longer than it may.
//!
//! Every step of a stop ends by itself: the ones that wait for a peer, a
//! handler or an adapter have a limit of their own, and the others wait for
//! work that ends soon. Should one not end all the same (a storage call that
//! blocks, say), the stop can't tell: it may be blocked in the store itself.
//! So its host runs a [`StopWatch`] beside it, in a task of its own, and the
//! stop on a thread of its own ([`apart`]), which it may block. The
//! watch cuts nothing short. The stop goes on, and keeps the data directory's
//! lock for as long as anything may still write there.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::sync::watch;

use super::{Node, lock};
use crate::platform::{Timer, Transport};

/// How long a step may last past its own limit before the log names it.
pub const STOP_WARN: Duration = Duration::from_secs(5);

/// How long before the watch gives up on it ([`StopWatch::overdue`]): as long
/// as the exit of a Python host waits for a stop.
pub const STOP_GIVE_UP: Duration = Duration::from_secs(10);

/// How often the watch wakes meanwhile: a test's timer that is driven moves
/// from one to the next, so a slow step there gets as long as anywhere.
const TICK: Duration = Duration::from_secs(1);

/// The steps, as the log and the host's error name them.
pub mod step {
    /// The calls a host has under way on the node.
    pub const HOST_CALLS: &str = "the host's calls";
    /// [`Node::flush`](super::Node::flush), before the stop.
    pub const FLUSH: &str = "the queued sends";
    /// The end of the local API's server.
    pub const API_SERVER: &str = "the local API's requests";
    pub(in crate::node) const STORE: &str = "the store";
    pub(in crate::node) const HANDLERS: &str = "the adapters' handlers";
    pub(in crate::node) const WORKERS: &str = "the workers";
    pub(in crate::node) const ADAPTER_CLOSE: &str = "an adapter's close";
    pub(in crate::node) const STORE_CALLS: &str = "the calls inside the store";
}

/// A step under way.
#[derive(Debug, Clone)]
struct Step {
    name: &'static str,
    /// What of it, if that is known as it begins: an adapter's name.
    of: Option<String>,
    /// Its own limit: zero for one that has none.
    within: Duration,
}

/// The names of the work under way, each with how often.
type Names = Arc<Mutex<BTreeMap<&'static str, usize>>>;

/// A node's stop, as its watch sees it.
#[derive(Debug)]
pub(super) struct Stopping {
    step: watch::Sender<Option<Step>>,
    /// What `Node::running` counts, by name.
    names: Names,
}

impl Stopping {
    pub(super) fn new() -> Self {
        Self {
            step: watch::Sender::new(None),
            names: Names::default(),
        }
    }

    pub(super) fn step(&self, name: &'static str, of: Option<String>, within: Duration) {
        self.step.send_replace(Some(Step { name, of, within }));
    }

    /// The last step has ended.
    pub(super) fn ended(&self) {
        self.step.send_replace(None);
    }
}

impl<T: Transport + 'static, M: Timer + 'static> Node<T, M> {
    /// Say which step the stop is in now, and how long that one may take by
    /// itself: for a host's own steps around [`Node::stop_within`].
    pub fn stop_step(&self, name: &'static str, within: Duration) {
        self.stopping.step(name, None, within);
    }

    /// The watch on this node's stop. It doesn't hold the node.
    #[must_use]
    pub fn stop_watch(&self) -> StopWatch<M> {
        StopWatch {
            timer: Arc::clone(&self.timer),
            step: self.stopping.step.subscribe(),
            names: Arc::clone(&self.stopping.names),
        }
    }

    /// Count a piece of work named `name` among the running ones, until the
    /// guard is dropped.
    pub(super) fn work_begins(&self, name: &'static str) -> Tracked {
        *lock(&self.stopping.names).entry(name).or_default() += 1;
        self.running.send_modify(|n| *n += 1);
        Tracked {
            name,
            names: Arc::clone(&self.stopping.names),
            running: Arc::clone(&self.running),
        }
    }
}

/// A piece of work counted among a node's running ones ([`Node::track`]):
/// taken off the count when dropped, however the work ends (done, panicked,
/// or dropped unfinished). It doesn't hold the node: a stop that hears of the
/// last one's end may answer at once, on another thread, and the node has to
/// be gone then.
#[derive(Debug)]
pub struct Tracked {
    name: &'static str,
    names: Names,
    running: Arc<watch::Sender<usize>>,
}

impl Drop for Tracked {
    fn drop(&mut self) {
        {
            let mut names = lock(&self.names);
            if let Some(n) = names.get_mut(self.name) {
                *n -= 1;
                if *n == 0 {
                    names.remove(self.name);
                }
            }
        }
        self.running.send_modify(|n| *n -= 1);
    }
}

/// A watch on a node's stop ([`Node::stop_watch`]).
#[derive(Debug)]
pub struct StopWatch<M> {
    timer: Arc<M>,
    step: watch::Receiver<Option<Step>>,
    names: Names,
}

impl<M: Timer> StopWatch<M> {
    /// Resolves with what the stop waits for once one of its steps has lasted
    /// [`STOP_GIVE_UP`] past its own limit, logged as `stop_overdue`. At
    /// [`STOP_WARN`] it logs `stop_waiting`. Never resolves for a stop whose
    /// steps all end before.
    pub async fn overdue(mut self) -> String {
        loop {
            let step = self.step.borrow_and_update().clone();
            let Some(step) = step else {
                self.next_step().await;
                continue;
            };
            let since = self.timer.now();
            if !self.lasts(since, step.within, STOP_WARN).await {
                continue;
            }
            let of = self.of(&step);
            tracing::warn!(step = step.name, what = of, "stop_waiting");
            if !self.lasts(since, step.within, STOP_GIVE_UP).await {
                continue;
            }
            let of = self.of(&step);
            tracing::error!(step = step.name, what = of, "stop_overdue");
            return if of.is_empty() {
                step.name.into()
            } else {
                format!("{} ({of})", step.name)
            };
        }
    }

    /// Whether the step that began at `since` still lasts `past` its limit.
    async fn lasts(
        &mut self,
        since: std::time::SystemTime,
        within: Duration,
        past: Duration,
    ) -> bool {
        let until = within
            .checked_add(past)
            .and_then(|all| since.checked_add(all));
        loop {
            let now = self.timer.now();
            if until.is_some_and(|until| until <= now) {
                return true;
            }
            let tick = now + TICK;
            let at = until.map_or(tick, |until| until.min(tick));
            let timer = Arc::clone(&self.timer);
            tokio::select! {
                biased;
                () = self.next_step() => return false,
                () = timer.guard_until(at) => {}
            }
        }
    }

    /// Resolves at the stop's next step; never once the node is gone.
    async fn next_step(&mut self) {
        if self.step.changed().await.is_err() {
            std::future::pending::<()>().await;
        }
    }

    /// What of `step`, if that is known: the names of the workers, or the
    /// adapter's.
    fn of(&self, step: &Step) -> String {
        if step.name == step::WORKERS {
            let names = lock(&self.names);
            names.keys().copied().collect::<Vec<_>>().join(", ")
        } else {
            step.of.clone().unwrap_or_default()
        }
    }
}

/// Run a stop on a thread of its own, which it may block: it does inside the
/// store, for as long as the disk doesn't answer. On one of the runtime's
/// workers it could keep its own watch from running, which that worker had
/// just woken and no other may take.
#[cfg(feature = "native")]
pub fn apart(
    runtime: &tokio::runtime::Handle,
    stop: impl Future<Output = ()> + Send + 'static,
) -> tokio::task::JoinHandle<()> {
    let handle = runtime.clone();
    runtime.spawn_blocking(move || handle.block_on(stop))
}

/// Wait for a stop that runs [`apart`]; gives it back once it is `overdue`,
/// still running.
#[cfg(feature = "native")]
pub async fn unless_overdue<T>(
    mut stop: tokio::task::JoinHandle<()>,
    overdue: impl Future<Output = T>,
) -> Option<tokio::task::JoinHandle<()>> {
    tokio::select! {
        biased;
        _ = &mut stop => None,
        _ = overdue => Some(stop),
    }
}

#[cfg(test)]
mod tests;
