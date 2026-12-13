//! The assembled Rust runtime (ADR-011 phase 2): a node on one data
//! directory, as `Engine.__init__`, `Engine.start` and `Engine.stop` run
//! the Python one.
//!
//! [`Node::open`] takes the data directory's lock, then loads the
//! identity, its instance and the database key from the keystore (made on
//! first start only), opens both databases and the core's client over the
//! MLS store, and makes the relay link. If any step fails, the lock is
//! released. [`Node::start`] starts the workers; [`Node::stop`] stops them
//! and releases the lock.
//!
//! The ported paths join the node as their hosts land: today it runs the
//! relay link, under the supervisor every worker runs under (a worker that
//! ends is logged as `worker_died` and started again after a backoff).

use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::Path;
use std::sync::{Arc, Mutex, PoisonError};
use std::task::Poll;

use agentconnect_core::provider::SqliteStore;
use agentconnect_core::{Client, Identity, Instance, Rng};
use tokio::sync::watch;

use crate::backoff::Backoff;
use crate::config::Config;
use crate::data_dir::{DAEMON_DB, DataDir, DataDirLock, Holder, LockError, MLS_DB};
use crate::identity::{IdentityError, Seeded, load_db_key, load_identity, load_instance};
use crate::platform::{
    Clock, KeyStore, Spawn, SqlCipherStorage, StorageError, Task, Timer, Transport,
};
use crate::relay::{
    FRAME_QUEUE, FRAME_QUEUE_BYTES, FrameReceiver, RelayError, RelayLink, frame_channel,
};
use crate::tokens::{TokenError, Tokens};

pub mod api;
mod apply;
mod event;
mod events;
mod fresh;
mod inbound;
mod introductions;
mod route;
mod sas;
mod tier;
mod tx;

/// The supervisor's backoff after a worker ended, 1 s up to 60 s
/// (`Engine._supervised`).
const SUPERVISOR_BASE: f64 = 1.0;
const SUPERVISOR_CAP: f64 = 60.0;

/// What a node is opened with, besides its config (the Python's
/// `Options`).
#[derive(Debug)]
pub struct Options {
    /// Seeded randomness, for tests: the same identity, instance and
    /// client randomness on every run (`Options.testing`).
    pub testing: Option<Seeded>,
    /// Who holds the data directory's lock, as its note names it.
    pub holder: Holder,
    /// The keystore's kind, as the start is logged (`keystore.kind`).
    pub keystore_kind: &'static str,
    /// The backoff jitter's randomness (`Options.backoff_rng`); the
    /// operating system's if none.
    pub backoff_rng: Option<Rng>,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            testing: None,
            holder: Holder::Daemon,
            keystore_kind: "file",
            backoff_rng: None,
        }
    }
}

/// Why a node didn't open.
#[derive(Debug, thiserror::Error)]
pub enum NodeError {
    /// Another runtime holds the data directory.
    #[error(transparent)]
    Lock(#[from] LockError),
    /// The config names no relay (`Config.require_relay`).
    #[error("no relay is configured")]
    NoRelay,
    /// The identity, its instance or the database key.
    #[error(transparent)]
    Identity(#[from] IdentityError),
    /// A database.
    #[error(transparent)]
    Storage(#[from] StorageError),
    /// The core.
    #[error(transparent)]
    Core(#[from] agentconnect_core::Error),
    /// The relay link.
    #[error(transparent)]
    Relay(#[from] RelayError),
    /// The randomness.
    #[error("no randomness: {0}")]
    Rng(String),
    /// The local API's token files.
    #[error(transparent)]
    Tokens(#[from] TokenError),
}

/// A data directory's open databases, and its lock: the lock is released
/// only once both databases have closed, whoever holds them last, as
/// `Engine.stop` closes them before it releases the lock. The order is
/// [`Drop`]'s, not the fields': both are closed there, then the lock goes.
pub struct Databases {
    // `Some` until dropped: `Drop` takes them out to close them first.
    client: Option<Mutex<Client<SqliteStore>>>,
    store: Option<SqlCipherStorage>,
    lock: DataDirLock,
}

impl Drop for Databases {
    fn drop(&mut self) {
        drop(self.client.take());
        drop(self.store.take());
        self.lock.release();
    }
}

impl std::fmt::Debug for Databases {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Databases")
    }
}

impl Databases {
    /// The runtime database.
    #[must_use]
    pub fn store(&self) -> &SqlCipherStorage {
        self.store
            .as_ref()
            .unwrap_or_else(|| unreachable!("open until dropped"))
    }

    /// The core's client, over the MLS store.
    #[must_use]
    pub fn client(&self) -> &Mutex<Client<SqliteStore>> {
        self.client
            .as_ref()
            .unwrap_or_else(|| unreachable!("open until dropped"))
    }
}

/// A runtime on one data directory.
pub struct Node<T: Transport, M: Timer> {
    identity: Identity,
    instance: Arc<Instance>,
    databases: Mutex<Option<Arc<Databases>>>,
    link: Arc<RelayLink<T, M>>,
    frames: Mutex<Option<FrameReceiver>>,
    clock: Arc<dyn Clock>,
    timer: Arc<M>,
    keystore_kind: &'static str,
    backoff_rng: Rng,
    stop: watch::Sender<bool>,
    running: watch::Sender<usize>,
    inbound: inbound::InboundState,
    events: events::EventsState,
    /// The received introductions' rates (`Introductions`).
    introductions: Mutex<crate::introductions::Introductions>,
    tokens: Tokens,
    isolation: std::sync::OnceLock<api::Isolation>,
    policy_limits: Vec<(&'static str, i64)>,
    /// The SAS runs, in memory (`SasService`'s): one for the routes and the
    /// inbound path alike ([`Node::sas_runs`]).
    sas: Mutex<crate::sas::run::Runs>,
    /// The source of the runs' and their messages' ids.
    sas_ids: Rng,
    /// Wakes the SAS timer ([`Node::sas_worker`]).
    sas_wake: tokio::sync::Notify,
}

impl<T: Transport, M: Timer> std::fmt::Debug for Node<T, M> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Node")
    }
}

fn lock<V>(m: &Mutex<V>) -> std::sync::MutexGuard<'_, V> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

fn rng(testing: Option<Seeded>, label: &str) -> Result<Rng, NodeError> {
    match testing {
        Some(seeded) => Ok(Rng::from_u64(seeded.derive(label))),
        None => Rng::os().map_err(|e| NodeError::Rng(e.to_string())),
    }
}

/// The node's clock, sized, for the generic workers.
struct ClockRef(Arc<dyn Clock>);

impl agentconnect_core::clock::Clock for ClockRef {
    fn now(&self) -> std::time::SystemTime {
        self.0.now()
    }
}

/// A generator of its own, seeded from `rng`.
fn child(rng: &Rng) -> Rng {
    let mut seed = [0_u8; 32];
    let _ = rng.fill(&mut seed);
    Rng::seeded(seed)
}

impl<T: Transport + 'static, M: Timer + 'static> Node<T, M> {
    /// Open the node on `config`'s data directory, its keys in `keys`.
    ///
    /// # Errors
    ///
    /// [`NodeError`]; the data directory is released.
    pub fn open(
        config: &Config,
        keys: &dyn KeyStore,
        clock: Arc<dyn Clock>,
        timer: Arc<M>,
        transport: Arc<T>,
        options: Options,
    ) -> Result<Self, NodeError> {
        // Released by its drop if the rest fails: after what was opened,
        // which `open_locked` dropped as it failed.
        let held = DataDirLock::acquire(&config.data_dir, options.holder, true)?;
        Self::open_locked(config, keys, clock, timer, transport, options, held)
    }

    fn open_locked(
        config: &Config,
        keys: &dyn KeyStore,
        clock: Arc<dyn Clock>,
        timer: Arc<M>,
        transport: Arc<T>,
        options: Options,
        held: DataDirLock,
    ) -> Result<Self, NodeError> {
        let url = config.relay_ws().ok_or(NodeError::NoRelay)?;
        let identity = load_identity(keys, options.testing)?;
        let instance = load_instance(keys, &identity, options.testing, clock.as_ref())?;
        let dir: &Path = &config.data_dir;
        load_db_key(keys, &[&dir.join(MLS_DB), &dir.join(DAEMON_DB)])?;
        // Before the databases: a refused token file releases the lock as a
        // failed database does.
        let tokens = Tokens::load(dir)?;
        let DataDir { mls, daemon } = DataDir::open(dir, keys)?;
        // The client gets its own copy of the instance, from its secret, as
        // the Python's `open_core_client` makes it.
        let own = Instance::from_secret_bytes(&instance.to_secret_bytes()?)?;
        let client = Client::new(
            mls,
            rng(options.testing, "client")?,
            own,
            Arc::clone(&clock),
        )?;
        let instance = Arc::new(instance);
        let backoff_rng = match options.backoff_rng {
            Some(r) => r,
            None => rng(options.testing, "backoff")?,
        };
        let link_backoff = Backoff::new(
            Backoff::DEFAULT_BASE,
            Backoff::DEFAULT_CAP,
            Backoff::DEFAULT_FACTOR,
            child(&backoff_rng),
        )
        .expect("constant settings");
        let (frames_tx, frames) = frame_channel(FRAME_QUEUE, FRAME_QUEUE_BYTES);
        let link = RelayLink::new(
            url,
            config.relay_host.clone(),
            Arc::clone(&instance),
            Arc::clone(&clock),
            Arc::clone(&timer),
            transport,
            link_backoff,
            frames_tx,
        )?;
        Ok(Self {
            identity,
            instance,
            databases: Mutex::new(Some(Arc::new(Databases {
                client: Some(Mutex::new(client)),
                store: Some(daemon),
                lock: held,
            }))),
            link: Arc::new(link),
            frames: Mutex::new(Some(frames)),
            clock,
            timer,
            keystore_kind: options.keystore_kind,
            backoff_rng,
            stop: watch::Sender::new(false),
            running: watch::Sender::new(0),
            inbound: inbound::InboundState::default(),
            events: events::EventsState::new(rng(options.testing, "event-ids")?),
            introductions: Mutex::new(crate::introductions::Introductions::new()),
            tokens,
            isolation: std::sync::OnceLock::new(),
            policy_limits: config.policy_limits.clone(),
            sas: Mutex::new(crate::sas::run::Runs::new()),
            sas_ids: rng(options.testing, "sas-ids")?,
            sas_wake: tokio::sync::Notify::new(),
        })
    }

    /// The received introductions' rates.
    pub(crate) fn introductions(
        &self,
    ) -> std::sync::MutexGuard<'_, crate::introductions::Introductions> {
        lock(&self.introductions)
    }

    /// This instance's mailbox at the relay.
    #[must_use]
    pub fn mailbox(&self) -> String {
        self.instance.mailbox_id()
    }

    /// This node's identity (`ac:v0:…`).
    #[must_use]
    pub fn me(&self) -> String {
        self.identity.id()
    }

    /// This node's instance.
    #[must_use]
    pub fn instance(&self) -> &Arc<Instance> {
        &self.instance
    }

    /// The open databases, until the node stops. A holder keeps them, and
    /// the data directory's lock, until it lets go.
    #[must_use]
    pub fn databases(&self) -> Option<Arc<Databases>> {
        lock(&self.databases).clone()
    }

    /// The relay link.
    #[must_use]
    pub fn link(&self) -> &Arc<RelayLink<T, M>> {
        &self.link
    }

    /// The frames the link received, once: the inbound worker takes them.
    pub fn take_frames(&self) -> Option<FrameReceiver> {
        lock(&self.frames).take()
    }

    /// Start the workers on `spawn`, each under the supervisor
    /// (`Engine.start`).
    pub fn start(self: &Arc<Self>, spawn: &dyn Spawn) {
        // Before the relay connects: runs don't survive a restart, and
        // their commitments are cancelled. One that fails is logged; the
        // runs start empty either way.
        if let Err(failure) = self.sas_recover() {
            tracing::warn!(reason = %failure.reason, "sas_recover_failed");
        }
        let link = Arc::clone(&self.link);
        self.spawn_worker(spawn, "relay_link", move || {
            let link = Arc::clone(&link);
            Box::pin(async move { link.run().await })
        });
        // The link's frames, unless a caller took them (its own reader).
        if let Some(frames) = self.take_frames() {
            let frames = Arc::new(tokio::sync::Mutex::new(frames));
            let node = Arc::clone(self);
            self.spawn_worker(spawn, "inbound", move || {
                let (node, frames) = (Arc::clone(&node), Arc::clone(&frames));
                Box::pin(async move { node.inbound(&frames).await })
            });
        }
        let node = Arc::clone(self);
        self.spawn_worker(spawn, "sas", move || {
            let node = Arc::clone(&node);
            Box::pin(async move { node.sas_worker().await })
        });
        let (identity, keystore) = (crate::log::hid_str(Some(&self.me())), self.keystore_kind);
        tracing::info!(identity = %identity, keystore, "daemon_started");
    }

    /// The inbound worker (`Engine._inbound`): the processing journal's
    /// replay first, then each frame the link delivers, in order, under
    /// the failure rules of [`crate::inbound::Inbound`].
    async fn inbound(&self, frames: &tokio::sync::Mutex<FrameReceiver>) {
        let clock = ClockRef(Arc::clone(&self.clock));
        let counter = crate::inbound::Counter::new(self, &clock);
        let backoff = Backoff::new(
            1.0,
            300.0,
            Backoff::DEFAULT_FACTOR,
            child(&self.backoff_rng),
        )
        .expect("constant settings");
        let mut worker =
            crate::inbound::Inbound::new(self, &counter, &clock, self.timer.as_ref(), backoff);
        worker
            .take(serde_json::json!({"t": crate::inbound::REPLAY_JOURNAL}))
            .await;
        let mut frames = frames.lock().await;
        while let Some(frame) = frames.recv().await {
            worker.take(frame).await;
        }
    }

    /// Run `worker` on `spawn`, under [`supervised`], until the node stops:
    /// [`Node::stop`] waits for it to end, so what its tasks hold (the
    /// databases) is let go before the data directory is released.
    ///
    /// A worker must yield: one that blocks without awaiting keeps `stop`
    /// waiting. And it must not hand [`Node::databases`] to a task outside
    /// the supervisor: `stop` can't wait for that task, so the databases,
    /// and the data directory's lock with them, would stay held until it
    /// ends (safe, since the lock is kept, but a leak).
    ///
    /// # Panics
    ///
    /// Never: the supervisor's backoff settings are constants.
    pub fn spawn_worker(
        self: &Arc<Self>,
        spawn: &dyn Spawn,
        name: &'static str,
        worker: impl Fn() -> Task + Send + 'static,
    ) {
        let node = Arc::clone(self);
        let stop = self.stop.subscribe();
        let backoff = Backoff::new(
            SUPERVISOR_BASE,
            SUPERVISOR_CAP,
            Backoff::DEFAULT_FACTOR,
            child(&self.backoff_rng),
        )
        .expect("constant settings");
        self.running.send_modify(|n| *n += 1);
        spawn.spawn(Box::pin(async move {
            let (clock, timer) = (Arc::clone(&node.clock), Arc::clone(&node.timer));
            supervised(name, worker, stop, clock.as_ref(), timer.as_ref(), backoff).await;
            node.running.send_modify(|n| *n -= 1);
        }));
    }

    /// Stop the workers and the relay link, wait for the workers to end,
    /// then let go of the databases (`Engine.stop`): they close, and then
    /// the data directory is released, unless something still holds them;
    /// then both wait for it.
    pub async fn stop(&self) {
        self.stop.send_replace(true);
        self.link.stop();
        let mut running = self.running.subscribe();
        let _ = running.wait_for(|n| *n == 0).await;
        drop(lock(&self.databases).take());
        tracing::info!("daemon_stopped");
    }
}

/// Run `worker` until `stop` says so: if it ever returns, it is logged as
/// `worker_died` and started again after `backoff` (`Engine._supervised`).
/// A worker that panics, while being made or run, is caught and the same:
/// logged as `worker_panicked` with its name only (the panic's payload may
/// carry data, so it is never logged) and started again after `backoff`, so
/// the task it shares with other workers goes on. Only a worker still
/// running as the node stops is dropped outside the catch, by the stop: a
/// panic as it is dropped then goes on, but the node is stopping anyway.
pub async fn supervised<M: Timer>(
    name: &'static str,
    worker: impl Fn() -> Task,
    mut stop: watch::Receiver<bool>,
    clock: &dyn Clock,
    timer: &M,
    mut backoff: Backoff,
) {
    loop {
        let panicked = tokio::select! {
            // The stop first: a worker that returns because the node stops
            // (the link does) didn't die.
            biased;
            _ = stop.wait_for(|s| *s) => return,
            panicked = caught(catch_unwind(AssertUnwindSafe(&worker))) => panicked,
        };
        if panicked {
            tracing::error!(worker = name, "worker_panicked");
        } else {
            tracing::error!(worker = name, reason = "returned", "worker_died");
        }
        let at = clock.now() + backoff.next_duration();
        tokio::select! {
            () = timer.sleep_until(at) => {}
            _ = stop.wait_for(|s| *s) => return,
        }
    }
}

/// Run the worker made (or the panic making it) to its end: whether it
/// panicked, in a poll or as its future is dropped after it. The payload is
/// dropped unread.
async fn caught(made: std::thread::Result<Task>) -> bool {
    let Ok(mut task) = made else {
        return true;
    };
    let panicked = std::future::poll_fn(|cx| {
        match catch_unwind(AssertUnwindSafe(|| task.as_mut().poll(cx))) {
            Ok(Poll::Pending) => Poll::Pending,
            Ok(Poll::Ready(())) => Poll::Ready(false),
            Err(_) => Poll::Ready(true),
        }
    })
    .await;
    // A future written by hand may panic as it is dropped, even after a poll
    // that panicked.
    catch_unwind(AssertUnwindSafe(move || drop(task))).is_err() || panicked
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;

    use agentconnect_core::clock::FakeClock;

    use super::*;
    use crate::platform::ManualTimer;

    /// A worker that returns is started again after the backoff, each time,
    /// until the node stops.
    #[tokio::test(flavor = "current_thread")]
    async fn a_worker_that_returns_is_started_again_after_a_backoff() {
        let clock = Arc::new(FakeClock::new(Duration::from_secs(1_000)));
        let timer = ManualTimer::new(Arc::clone(&clock));
        let starts = Arc::new(AtomicUsize::new(0));
        let counted = Arc::clone(&starts);
        let worker = move || -> Task {
            counted.fetch_add(1, Ordering::SeqCst);
            Box::pin(async {})
        };
        let (stop, stopped) = watch::channel(false);
        let backoff = Backoff::new(1.0, 60.0, 2.0, Rng::for_test("supervisor")).unwrap();
        let run = supervised("w", worker, stopped, clock.as_ref(), &timer, backoff);
        tokio::pin!(run);
        assert!(poll(run.as_mut()).is_pending());
        assert_eq!(starts.load(Ordering::SeqCst), 1, "waits out the backoff");
        timer.advance(Duration::from_secs(61));
        assert!(poll(run.as_mut()).is_pending());
        assert_eq!(starts.load(Ordering::SeqCst), 2, "started again");
        stop.send_replace(true);
        assert!(poll(run.as_mut()).is_ready(), "ends when the node stops");
        assert_eq!(starts.load(Ordering::SeqCst), 2);
    }

    /// A worker that returns as the node stops (the link does) is neither
    /// reported dead nor started again.
    #[tokio::test(flavor = "current_thread")]
    async fn a_worker_ending_with_the_node_isnt_restarted() {
        let clock = Arc::new(FakeClock::new(Duration::from_secs(1_000)));
        let timer = ManualTimer::new(Arc::clone(&clock));
        let starts = Arc::new(AtomicUsize::new(0));
        let counted = Arc::clone(&starts);
        let worker = move || -> Task {
            counted.fetch_add(1, Ordering::SeqCst);
            Box::pin(async {})
        };
        let (_stop, stopped) = watch::channel(true);
        let backoff = Backoff::new(1.0, 60.0, 2.0, Rng::for_test("supervisor")).unwrap();
        let run = supervised("w", worker, stopped, clock.as_ref(), &timer, backoff);
        tokio::pin!(run);
        // Ended at once: not reported dead, so no backoff sleep and no
        // second start (the select makes the worker's future, unpolled).
        assert!(poll(run.as_mut()).is_ready());
        assert_eq!(starts.load(Ordering::SeqCst), 1);
    }

    /// A worker that panics is caught: logged as `worker_panicked` with its
    /// name only (never the panic's payload), started again after the
    /// backoff, and then runs; a worker supervised beside it in the same
    /// task keeps running, never unwound with it. A panic while making the
    /// worker is caught too.
    #[tokio::test(flavor = "current_thread")]
    async fn a_worker_that_panics_is_restarted_and_its_neighbour_runs_on() {
        use crate::log::{Collector, Record};
        let clock = Arc::new(FakeClock::new(Duration::from_secs(1_000)));
        let timer = ManualTimer::new(Arc::clone(&clock));
        let (starts, done, other) = (
            Arc::new(AtomicUsize::new(0)),
            Arc::new(AtomicUsize::new(0)),
            Arc::new(AtomicUsize::new(0)),
        );
        let (counted, finished) = (Arc::clone(&starts), Arc::clone(&done));
        let panicky = move || -> Task {
            let n = counted.fetch_add(1, Ordering::SeqCst);
            assert_ne!(n, 1, "the second start panics making its worker");
            let finished = Arc::clone(&finished);
            Box::pin(async move {
                assert_ne!(n, 0, "secret-payload: the first run panics");
                finished.fetch_add(1, Ordering::SeqCst);
                std::future::pending::<()>().await;
            })
        };
        let ran = Arc::clone(&other);
        let neighbour = move || -> Task {
            ran.fetch_add(1, Ordering::SeqCst);
            Box::pin(async {})
        };
        let (stop, stopped) = watch::channel(false);
        let backoff = || Backoff::new(1.0, 60.0, 2.0, Rng::for_test("supervisor")).unwrap();
        let both = async {
            tokio::join!(
                supervised(
                    "panicky",
                    panicky,
                    stopped.clone(),
                    clock.as_ref(),
                    &timer,
                    backoff()
                ),
                supervised(
                    "neighbour",
                    neighbour,
                    stopped.clone(),
                    clock.as_ref(),
                    &timer,
                    backoff()
                ),
            )
        };
        tokio::pin!(both);
        let records = Arc::new(Mutex::new(Vec::<Record>::new()));
        let kept = Arc::clone(&records);
        let collector = Collector::new(tracing::Level::TRACE, move |r| {
            kept.lock().unwrap().push(r);
        });
        let quiet = std::panic::take_hook();
        std::panic::set_hook(Box::new(|_| {}));
        tracing::subscriber::with_default(collector, || {
            assert!(poll(both.as_mut()).is_pending());
            assert_eq!(starts.load(Ordering::SeqCst), 1);
            assert_eq!(other.load(Ordering::SeqCst), 1, "its neighbour ran");
            // Two backoffs: the second start panics too, while being made.
            for _ in 0..2 {
                timer.advance(Duration::from_secs(61));
                assert!(poll(both.as_mut()).is_pending());
            }
            assert_eq!(starts.load(Ordering::SeqCst), 3, "started again each time");
            assert_eq!(done.load(Ordering::SeqCst), 1, "and then it runs");
            assert_eq!(other.load(Ordering::SeqCst), 3, "its neighbour ran on");
            stop.send_replace(true);
            assert!(
                poll(both.as_mut()).is_ready(),
                "both end when the node stops"
            );
        });
        std::panic::set_hook(quiet);
        let records = records.lock().unwrap();
        let panicked: Vec<_> = records
            .iter()
            .filter(|r| r.event == "worker_panicked")
            .collect();
        assert_eq!(panicked.len(), 2);
        for record in panicked {
            assert_eq!(record.level, tracing::Level::ERROR);
            assert_eq!(
                record.fields,
                [("worker".to_owned(), serde_json::json!("panicky"))],
                "the name only"
            );
        }
        assert!(
            !records
                .iter()
                .any(|r| format!("{:?}", r.fields).contains("secret-payload")),
            "no panic payload is logged"
        );
    }

    /// A worker that panics, and whose future panics again as it is
    /// dropped after the poll, is caught both times: never unwinding the
    /// task the supervisor runs in. (An `async` block drops what it holds
    /// while its panic unwinds, where a second panic aborts whatever
    /// catches it; a future written by hand can keep it until it is
    /// dropped.)
    #[tokio::test(flavor = "current_thread")]
    async fn a_worker_that_panics_as_it_is_dropped_is_caught() {
        struct Twice;
        impl std::future::Future for Twice {
            type Output = ();
            fn poll(
                self: std::pin::Pin<&mut Self>,
                _: &mut std::task::Context<'_>,
            ) -> std::task::Poll<()> {
                panic!("the run panics");
            }
        }
        impl Drop for Twice {
            fn drop(&mut self) {
                panic!("the drop panics");
            }
        }
        let clock = Arc::new(FakeClock::new(Duration::from_secs(1_000)));
        let timer = ManualTimer::new(Arc::clone(&clock));
        let worker = || -> Task { Box::pin(Twice) };
        let (stop, stopped) = watch::channel(false);
        let backoff = Backoff::new(1.0, 60.0, 2.0, Rng::for_test("supervisor")).unwrap();
        let run = supervised("w", worker, stopped, clock.as_ref(), &timer, backoff);
        tokio::pin!(run);
        let quiet = std::panic::take_hook();
        std::panic::set_hook(Box::new(|_| {}));
        let polled = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            poll(run.as_mut()).is_pending()
        }));
        std::panic::set_hook(quiet);
        assert_eq!(
            polled.ok(),
            Some(true),
            "caught, and waiting out the backoff"
        );
        stop.send_replace(true);
        assert!(poll(run.as_mut()).is_ready());
    }

    fn poll<F: std::future::Future>(f: std::pin::Pin<&mut F>) -> std::task::Poll<F::Output> {
        let waker = std::task::Waker::noop();
        f.poll(&mut std::task::Context::from_waker(waker))
    }
}
