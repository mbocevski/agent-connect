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
//!
//! # Lock order
//!
//! The node takes its locks in one order:
//!
//! 1. a worker's own tokio lock (the inbound frames, the listing manager's
//!    pass, the knocker's send, the outbox scheduler);
//! 2. the knocks' Welcome-and-lapse lock;
//! 3. the REST client's timestamp lock;
//! 4. the lock of a count of the running time;
//! 5. a store transaction;
//! 6. the in-memory state a transaction updates (SAS runs, introductions,
//!    violations, rate counts, event causes) or asks for (the time the
//!    deletions go by);
//! 7. the core's client lock.
//!
//! A lock is never taken while one later in this list is held. The core's
//! client lock and the leaf locks (door keys, knock windows, the relay
//! link, the keystore) take nothing while held; the client lock enforces
//! it ([`CoreClient`]): a store transaction asked for under it is refused,
//! never waited for. A store transaction is a synchronous closure: nothing
//! in it awaits, and no relay request or REST call is made inside it (the
//! REST client refuses one, `TsNotKept`). Only a worker's own tokio lock
//! may be held across an await or a relay call.

use std::panic::{AssertUnwindSafe, catch_unwind};
#[cfg(feature = "native")]
use std::path::PathBuf;
use std::sync::{Arc, LockResult, Mutex, MutexGuard, PoisonError};
use std::task::Poll;
use std::time::Duration;

use agentconnect_core::provider::{SqliteStore, StoreFaults};
use agentconnect_core::{Client, Identity, Instance, Rng};
use tokio::sync::watch;

use crate::backoff::Backoff;
#[cfg(feature = "native")]
use crate::card_keys::{CardKeys, KeysError};
use crate::config::Config;
#[cfg(feature = "native")]
use crate::data_dir::{DataDirLock, Holder, LockError};
use crate::identity::{IdentityError, Seeded};
#[cfg(feature = "native")]
use crate::isolation::{IsolationError, PeerGate};
use crate::platform::{
    Clock, CoreHeld, KeyStore, Spawn, SqlCipherStorage, Storage as _, StorageError, Task, Timer,
    Transport,
};
use crate::relay::{
    FRAME_QUEUE, FRAME_QUEUE_BYTES, FrameReceiver, RelayError, RelayLink, RelayRest, frame_channel,
};
use crate::tokens::{TokenError, Tokens};

mod a2a;
mod adapter_events;
mod adapters;
pub mod api;
mod apply;
#[allow(dead_code, reason = "the knocker's join calls send_capabilities, next")]
mod capabilities;
mod clocks;
mod commits;
mod crash;
mod decide;
mod deliveries;
mod delivery_queue;
mod erase;
mod event;
mod events;
mod failed;
mod floor;
mod flush;
mod frames;
mod fresh;
mod group_timer;
mod groups;
mod guard;
mod handled;
mod holds;
mod housekeeping;
mod inbound;
mod introductions;
mod invites;
mod join_requests;
mod joined;
mod joiner;
#[cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "the groups' build hook calls it for an add intent"
    )
)]
mod joins;
#[cfg(all(
    test,
    feature = "native",
    any(target_os = "linux", target_os = "macos")
))]
mod keystore_choice_tests;
mod knocker;
#[allow(dead_code, reason = "the node's commit worker calls the knock hooks")]
mod knocks;
#[cfg(all(
    test,
    feature = "native",
    any(target_os = "linux", target_os = "macos")
))]
mod leftover_tests;
mod listing;
mod mismatch;
mod mismatch_leave;
mod noted;
mod notify;
#[cfg(feature = "native")]
mod open;
#[cfg(all(test, feature = "native", target_os = "linux"))]
mod open_failure_tests;
#[cfg(not(feature = "native"))]
mod open_vfs;
mod outage;
mod outbox;
mod proposals;
mod recover;
mod refusals;
mod renames;
mod renewal;
mod replay;
mod resync_waits;
mod route;
mod safety;
mod sas;
mod send;
mod sse;
mod stopping;
mod storage;
mod succession;
pub use capabilities::CapabilitiesError;
pub use deliveries::{DELIVERABLE_WAIT, deliverable_in};
pub use flush::STOP_FLUSH;
pub use send::Queued;
pub use stopping::{STOP_GIVE_UP, STOP_WARN, StopWatch, Tracked, step};
#[cfg(feature = "native")]
pub use stopping::{apart, unless_overdue};
#[cfg(test)]
pub(crate) mod test_support;
mod tier;
mod tx;
mod unseen;
mod unstarted;
mod unusable;
mod waiting;
mod way_back;

use crate::runner::{SUPERVISOR_BASE, SUPERVISOR_CAP};

/// What a node is opened with, besides its config (the Python's
/// `Options`).
#[derive(Debug)]
pub struct Options {
    /// Seeded randomness, for tests: the same identity, instance and
    /// client randomness on every run (`Options.testing`).
    pub testing: Option<Seeded>,
    /// Who holds the data directory's lock, as its note names it.
    #[cfg(feature = "native")]
    pub holder: Holder,
    /// The keystore's kind, as the start is logged (`keystore.kind`).
    pub keystore_kind: &'static str,
    /// The backoff jitter's randomness (`Options.backoff_rng`); the
    /// operating system's if none.
    pub backoff_rng: Option<Rng>,
    /// A test's human, on a host that has none, who may also own groups:
    /// test builds only.
    #[cfg(all(feature = "testing", not(feature = "native")))]
    pub testing_human: Option<crate::tokens::Presented>,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            testing: None,
            #[cfg(feature = "native")]
            holder: Holder::Daemon,
            keystore_kind: "file",
            backoff_rng: None,
            #[cfg(all(feature = "testing", not(feature = "native")))]
            testing_human: None,
        }
    }
}

/// Why a node didn't open.
#[derive(Debug, thiserror::Error)]
pub enum NodeError {
    /// Another runtime holds the data directory.
    #[cfg(feature = "native")]
    #[error(transparent)]
    Lock(#[from] LockError),
    /// The separate-OS-user setup isn't safe ([`PeerGate::from_config`]).
    #[cfg(feature = "native")]
    #[error(transparent)]
    Isolation(#[from] IsolationError),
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
    /// The pinned Agent Card keys file (`a2a.card_keys_file`) can't be used,
    /// or pins no usable key: no card's signature would be checked.
    #[cfg(feature = "native")]
    #[error("the card keys file {} didn't load: {reason}", path.display())]
    CardKeys {
        /// The file.
        path: PathBuf,
        /// What is wrong with it.
        reason: KeysError,
    },
    /// The config asks for what only a native host has: the setting.
    #[cfg(not(feature = "native"))]
    #[error("`{0}` isn't supported here: remove the setting")]
    NativeOnly(&'static str),
    /// The keystore the config names can't be opened
    /// ([`crate::platform::open_keystore`]): its kind, never a key.
    #[error(transparent)]
    Keystore(#[from] crate::platform::KeyStoreError),
}

/// A data directory's open databases, and its lock: the lock is released
/// only once both databases have closed, whoever holds them last, as
/// `Engine.stop` closes them before it releases the lock. The order is
/// [`Drop`]'s, not the fields': both are closed there, then the lock goes.
pub struct Databases {
    // `Some` until dropped: `Drop` takes them out to close them first.
    client: Option<CoreClient>,
    store: Option<SqlCipherStorage>,
    /// The failures of the core's store, read without the client's lock.
    core_faults: StoreFaults,
    /// A native host's. Elsewhere the storage's owner holds one of its own.
    #[cfg(feature = "native")]
    lock: DataDirLock,
}

impl Drop for Databases {
    fn drop(&mut self) {
        drop(self.client.take());
        drop(self.store.take());
        #[cfg(feature = "native")]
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

    /// The failures of the core's store.
    #[must_use]
    pub fn core_faults(&self) -> &StoreFaults {
        &self.core_faults
    }

    /// The failures of both: the runtime's database, then the core's store.
    pub(crate) fn both_faults(&self) -> [&StoreFaults; 2] {
        [self.store().faults(), &self.core_faults]
    }

    /// How many calls of either database have failed because it couldn't
    /// work: a full disk, an I/O error, a damaged page. Nothing a peer sends
    /// makes one ([`agentconnect_core::provider::is_outage`]).
    #[must_use]
    pub fn outages(&self) -> u64 {
        self.store().faults().outages() + self.core_faults.outages()
    }

    /// Whether either takes no further transaction, since nobody can tell
    /// if a step was saved ([`StoreFaults::end`]).
    fn ended(&self) -> [bool; 2] {
        [self.store().faults().ended(), self.core_faults.ended()]
    }

    /// When one of them ends, so do both, and `stop` is told: the node's
    /// workers end, and nothing goes on with memory that may differ from
    /// what is stored.
    fn end_together(self: &Arc<Self>, stop: &watch::Sender<bool>) {
        for faults in [self.store().faults(), &self.core_faults] {
            let (all, stop) = (Arc::downgrade(self), stop.clone());
            faults.on_end(move || {
                let Some(all) = all.upgrade() else { return };
                if all.ended() != [true, true] {
                    tracing::error!("store_outcome_unknown");
                }
                all.store().faults().end();
                all.core_faults.end();
                // Last: who waits for it finds both ended.
                stop.send_replace(true);
            });
        }
    }

    /// The core's client, over the MLS store, behind its lock: a leaf
    /// ([`CoreClient`]).
    #[must_use]
    pub fn client(&self) -> &CoreClient {
        self.client
            .as_ref()
            .unwrap_or_else(|| unreachable!("open until dropped"))
    }
}

/// The core's client behind its lock. The lock is a leaf (the module's
/// lock order): while its guard lives, this thread is marked
/// ([`CoreHeld`]), and a store transaction asked for is refused rather
/// than waited for.
pub struct CoreClient(Mutex<Client<SqliteStore>>);

impl CoreClient {
    /// Lock the client, as [`Mutex::lock`]. A database whose connection has
    /// broken is opened again first.
    ///
    /// # Errors
    ///
    /// A poisoned lock, with its guard, as [`Mutex::lock`].
    pub fn lock<'a>(&'a self) -> LockResult<ClientGuard<'a>> {
        let held = |guard: MutexGuard<'a, Client<SqliteStore>>| {
            #[cfg(feature = "native")]
            let mut guard = guard;
            // No step is under way. If it can't be opened, the next one fails
            // on it and is an outage's, as this one would be.
            #[cfg(feature = "native")]
            let _ = guard.reopen_if_broken();
            ClientGuard {
                guard,
                _held: CoreHeld::enter(),
            }
        };
        self.0
            .lock()
            .map(held)
            .map_err(|poisoned| PoisonError::new(held(poisoned.into_inner())))
    }
}

/// The core's client, locked: the thread is marked for as long as it
/// lives. Not `Send`, as the guard it wraps.
pub struct ClientGuard<'a> {
    guard: MutexGuard<'a, Client<SqliteStore>>,
    _held: CoreHeld,
}

impl std::ops::Deref for ClientGuard<'_> {
    type Target = Client<SqliteStore>;

    fn deref(&self) -> &Self::Target {
        &self.guard
    }
}

impl std::ops::DerefMut for ClientGuard<'_> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.guard
    }
}

/// The kv key of the last `ts` a REST request used (`REST_TS_KEY`).
pub const REST_TS_KEY: &str = "relay/rest_ts";

/// A runtime on one data directory.
pub struct Node<T: Transport, M: Timer> {
    identity: Arc<Identity>,
    /// The keystore it opened with: invite and join secrets are read and
    /// deleted through it while it runs.
    keys: Arc<dyn KeyStore>,
    /// Signed REST calls to the relay (`Engine.rest`).
    rest: Arc<RelayRest<T, M>>,
    /// The relay's host name (`relay_host`), as an invite names it.
    relay_host: String,
    instance: Arc<Instance>,
    databases: Mutex<Option<Arc<Databases>>>,
    link: Arc<RelayLink<T, M>>,
    /// The transport the link was made over, for the directory calls of
    /// the node's longer-lived hosts (the listing manager's).
    transport: Arc<T>,
    frames: Mutex<Option<FrameReceiver>>,
    clock: Arc<dyn Clock>,
    timer: Arc<M>,
    keystore_kind: &'static str,
    /// The relay's URL, as configured (`config.relay_url`), for the status.
    relay_url: String,
    backoff_rng: Rng,
    stop: watch::Sender<bool>,
    /// The core's store's failures, to read once the databases are let go of
    /// ([`Node::outcome_unknown`]).
    core_faults: StoreFaults,
    running: Arc<watch::Sender<usize>>,
    /// Which step the stop is in, and the names of the running work.
    stopping: stopping::Stopping,
    /// The calls from outside the workers holding the databases
    /// ([`Node::lend`]): counted apart, as they are still taken while
    /// [`Node::stop`] waits for the work in `running`.
    host_calls: watch::Sender<usize>,
    inbound: inbound::InboundState,
    /// What a database that couldn't work left waiting.
    outage: outage::Outage,
    /// What the human was told of a database that can't work.
    telling: unusable::Telling,
    events: events::EventsState,
    /// Queueing's wake-ups of the outbox.
    send: Arc<send::SendState>,
    /// The outbox worker's scheduling.
    outbox: outbox::OutboxState,
    /// The freshness timer ([`Node::fresh_worker`]).
    fresh: fresh::FreshState,
    /// The received introductions' rates (`Introductions`).
    introductions: Arc<Mutex<crate::introductions::Introductions>>,
    /// Wakes the group timer (`GroupService.wake`).
    group_wake: Arc<tokio::sync::Notify>,
    /// The requests for a way back into a group ([`way_back`]).
    ask_wake: Arc<tokio::sync::Notify>,
    /// The groups that couldn't be asked for one when they were last looked at.
    unanswerable: Mutex<std::collections::HashSet<String>>,
    /// The leaves after a mismatch (`MismatchLeaves`).
    mismatch_leaves: mismatch_leave::Leaves,
    /// The groups whose state in the core is still to erase.
    erasing: Arc<erase::Erasing>,
    /// The received succession votes' rates (`Succession`).
    succession: Arc<Mutex<crate::succession::Succession>>,
    tokens: Tokens,
    /// Whether this member may own a group, and invite: not in a browser
    /// (ADR-011 §7), where nobody can approve a join either.
    may_own: bool,
    /// The pinned Agent Card signing keys (`a2a.card_keys_file`).
    #[cfg(feature = "native")]
    card_keys: CardKeys,
    /// The separate-OS-user mode's gate, as the open's check made it; `None`
    /// with the mode off. The rules and the server both go by this one.
    #[cfg(feature = "native")]
    gate: Option<PeerGate>,
    /// What a test says the check found, in place of `gate`'s.
    #[cfg(any(test, feature = "testing"))]
    isolation: std::sync::OnceLock<api::Isolation>,
    /// The failpoints a test arms ([`Node::failpoint`]).
    #[cfg(any(test, feature = "testing"))]
    failpoints: crate::platform::ArmedFailpoints,
    /// Whether the rules that count for nothing here were told this start
    /// (`rules_inert_told`).
    rules_inert_told: std::sync::atomic::AtomicBool,
    /// The SAS runs, in memory (`SasService`'s): one for the routes and the
    /// inbound path alike ([`Node::sas_runs`]).
    sas: Mutex<crate::sas::run::Runs>,
    /// The source of the runs' and their messages' ids.
    sas_ids: Rng,
    /// The source of jitter for delayed outbound name cards.
    name_rng: Rng,
    /// The delivery queue the MCP host registers as its adapter
    /// ([`Node::delivery_queue`]).
    delivery_queue: Arc<crate::delivery_queue::DeliveryQueue<M>>,
    /// The SSE hubs the hosts register as adapters, the main agent's and
    /// the restricted tier's ([`Node::sse_hub`]).
    sse_hubs: [Arc<crate::sse::SseHub>; 2],
    /// Wakes the SAS timer ([`Node::sas_worker`]), and the groups whose
    /// mismatch action is under way.
    sas_state: sas::SasState,
    /// The daemon's one safety policy (`SafetyPolicy`).
    safety: crate::send::Safety,
    /// What the policy keeps besides: the audit log's and the transcript's
    /// limits.
    kept: safety::Kept,
    /// The report windows of the messages that failed alone
    /// (`Engine._failed`).
    failed: Arc<Mutex<crate::failed::Reports>>,
    /// The safety policy's violation counters.
    violations: Arc<Mutex<crate::violations::Violations>>,
    /// `groups.cleanup_departed_roles`.
    cleanup_departed_roles: bool,
    /// `groups.leave_timeout_secs`: how long a leave waits for a commit
    /// before it ends here.
    leave_timeout_secs: i64,
    /// The listing manager, once started ([`Node::start_listings`]).
    listings: std::sync::OnceLock<Arc<dyn listing::ListingPort>>,
    /// The name this runtime shows its peers (`Config::display_name`), in a
    /// group it creates or joins.
    display_name: String,
    /// The adapter a new group starts with (`Config::default_adapter`).
    default_adapter: String,
    /// The host's adapters, the events worker and the delivery workers, once
    /// started ([`Node::start_adapters`]), and where each delivery worker
    /// has read to.
    adapters: adapters::State<T, M>,
    /// What the invites' host keeps: the configuration it reads and the
    /// invites being registered in this run.
    invites: invites::InviteState,
    /// Wakes the held-items timer ([`Node::held_worker`]): a new hold, or a
    /// decision, once its transaction commits.
    held_wake: Arc<tokio::sync::Notify>,
    /// When a join seen closed is next checked ([`Node::connect_worker`]).
    joins_due: housekeeping::JoinsDue,
    /// The knock services: the `[knock]` limits, and the owner's and the
    /// knocker's sides once started.
    knocking: knocks::KnockState,
    /// The join requests' replay ledger, their failures counted and the
    /// policy's limits on them.
    joins: join_requests::JoinState,
    /// What the housekeeping passes keep between them.
    housekeeping: housekeeping::HousekeepingState,
    /// The questions for the relay's time ([`Node::clocks_worker`]).
    asking: clocks::Asking,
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
    #[cfg(test)]
    rng_fault::take(label)?;
    match testing {
        Some(seeded) => Ok(Rng::from_u64(seeded.derive(label))),
        None => Rng::os().map_err(|e| NodeError::Rng(e.to_string())),
    }
}

/// Makes one of the calls of [`rng`] on this thread fail.
#[cfg(test)]
mod rng_fault {
    use std::cell::Cell;

    use super::NodeError;

    thread_local! {
        /// The calls so far, and the one that fails (0: none).
        static CALLS: Cell<(usize, usize)> = const { Cell::new((0, 0)) };
    }

    /// Count from here, and fail the `n`th call.
    #[cfg(target_os = "linux")]
    pub(super) fn fail(n: usize) {
        CALLS.set((0, n));
    }

    /// The calls since [`fail`].
    #[cfg(target_os = "linux")]
    pub(super) fn drawn() -> usize {
        CALLS.get().0
    }

    pub(super) fn take(label: &str) -> Result<(), NodeError> {
        let (calls, fail) = CALLS.get();
        CALLS.set((calls + 1, fail));
        if calls + 1 == fail {
            return Err(NodeError::Rng(format!("{label} failed on request")));
        }
        Ok(())
    }
}

/// What a host opened before the node is assembled over it. The lock is
/// last, so dropped after the databases.
struct Opened {
    /// The relay's WebSocket URL, and its REST base.
    relay: (String, String),
    identity: Identity,
    instance: Instance,
    mls: SqliteStore,
    daemon: SqlCipherStorage,
    tokens: Tokens,
    may_own: bool,
    #[cfg(feature = "native")]
    card_keys: CardKeys,
    #[cfg(feature = "native")]
    gate: Option<PeerGate>,
    #[cfg(feature = "native")]
    lock: DataDirLock,
}

/// The node's clock, sized, for the generic workers.
pub(crate) struct ClockRef(pub(crate) Arc<dyn Clock>);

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
    /// The relay's REST client. Its `ts` starts at the last one a request
    /// used, kept in the store, so a restart in the same second never signs
    /// the same input again (one that isn't a number is a corrupt row, as
    /// the Python's `int()` of it raises); each new one is kept before it is
    /// signed.
    fn rest_client(
        config: &Config,
        rest_base: &str,
        instance: &Arc<Instance>,
        (clock, timer, transport): (&Arc<dyn Clock>, &Arc<M>, &Arc<T>),
        databases: &Arc<Databases>,
    ) -> Result<RelayRest<T, M>, NodeError> {
        let last_ts = match databases
            .store()
            .transaction(|tx| crate::store::kv::get(tx, REST_TS_KEY))?
        {
            None => 0,
            Some(text) => text
                .parse::<u64>()
                .map_err(|_| StorageError::Corrupt("kv.relay/rest_ts".into()))?,
        };
        // Held weakly: a node that stopped lets its databases and the data
        // directory's lock go, whatever the REST client keeps. A `ts` it
        // can't store (a stopped node's, or a failed write) is never signed.
        let stored = Arc::downgrade(databases);
        let on_ts = move |ts: u64| -> Result<(), String> {
            // Never on a thread inside a store transaction: `next_ts`
            // refuses one before it takes its lock.
            let databases = stored.upgrade().ok_or("stopped")?;
            databases
                .store()
                .transaction(|tx| crate::store::kv::set(tx, REST_TS_KEY, &ts.to_string()))
                .map_err(|e| e.to_string())
        };
        Ok(RelayRest::new(
            rest_base,
            config.relay_host.clone(),
            Arc::clone(instance),
            Arc::clone(clock),
            Arc::clone(timer),
            Arc::clone(transport),
            last_ts,
            Some(Box::new(on_ts)),
        )?)
    }

    /// The node on what its host `opened`, with `config` and `keys`.
    #[allow(clippy::too_many_lines)] // one field for each of the node's services
    fn assemble(
        config: &Config,
        keys: Arc<dyn KeyStore>,
        (clock, timer, transport): (Arc<dyn Clock>, Arc<M>, Arc<T>),
        options: Options,
        opened: Opened,
    ) -> Result<Self, NodeError> {
        // The lock first: what is bound last is dropped first, and an error
        // below must close the databases before the lock is let go.
        let Opened {
            #[cfg(feature = "native")]
            lock,
            relay: (url, rest_base),
            identity,
            instance,
            mls,
            daemon,
            tokens,
            may_own,
            #[cfg(feature = "native")]
            card_keys,
            #[cfg(feature = "native")]
            gate,
        } = opened;
        // The client gets its own copy of the instance, from its secret, as
        // the Python's `open_core_client` makes it.
        let own = Instance::from_secret_bytes(&instance.to_secret_bytes()?)?;
        let mut client = Client::new(
            mls,
            rng(options.testing, "client")?,
            own,
            Arc::clone(&clock),
        )?;
        if !may_own {
            // So the others hand it no group (ADR-011 §7).
            client = client.in_a_browser();
        }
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
        let frames_in = frames.frames_in();
        let link = RelayLink::new(
            url,
            config.relay_host.clone(),
            Arc::clone(&instance),
            Arc::clone(&clock),
            Arc::clone(&timer),
            Arc::clone(&transport),
            link_backoff,
            frames_tx,
        )?;
        let databases = Arc::new(Databases {
            core_faults: client.store_faults(),
            client: Some(CoreClient(Mutex::new(client))),
            store: Some(daemon),
            #[cfg(feature = "native")]
            lock,
        });
        let stop = watch::Sender::new(false);
        databases.end_together(&stop);
        for faults in databases.both_faults() {
            faults.time_by(Arc::clone(&clock));
        }
        let core_faults = databases.core_faults.clone();
        let rest = Self::rest_client(
            config,
            &rest_base,
            &instance,
            (&clock, &timer, &transport),
            &databases,
        )?;
        let policy = safety::safety(config, Arc::clone(&clock));
        let delivery_queue = Arc::new(crate::delivery_queue::DeliveryQueue::new(
            crate::delivery_queue::ADAPTER_NAME,
            Arc::clone(&clock),
            Arc::clone(&timer),
            rng(options.testing, "delivery-queue")?,
        ));
        let sse_hubs = [false, true].map(|restricted| {
            Arc::new(crate::sse::SseHub::new(
                restricted,
                Arc::clone(&clock),
                config.sse_retention,
            ))
        });
        Ok(Self {
            identity: Arc::new(identity),
            keys,
            rest: Arc::new(rest),
            relay_host: config.relay_host.clone(),
            instance,
            databases: Mutex::new(Some(databases)),
            link: Arc::new(link),
            transport,
            frames: Mutex::new(Some(frames)),
            clock,
            timer,
            keystore_kind: options.keystore_kind,
            relay_url: config.relay_url.clone(),
            backoff_rng,
            stop,
            core_faults,
            running: Arc::new(watch::Sender::new(0)),
            stopping: stopping::Stopping::new(),
            host_calls: watch::Sender::new(0),
            inbound: inbound::InboundState::new(frames_in),
            outage: outage::Outage::default(),
            telling: unusable::Telling::default(),
            events: events::EventsState::new(rng(options.testing, "event-ids")?),
            send: Arc::default(),
            outbox: outbox::OutboxState::new(rng(options.testing, "outbox")?),
            fresh: fresh::FreshState::default(),
            introductions: Arc::new(Mutex::new(crate::introductions::Introductions::new())),
            group_wake: Arc::new(tokio::sync::Notify::new()),
            ask_wake: Arc::new(tokio::sync::Notify::new()),
            unanswerable: Mutex::default(),
            mismatch_leaves: mismatch_leave::Leaves::default(),
            erasing: Arc::default(),
            succession: Arc::new(Mutex::new(crate::succession::Succession::new().recording())),
            tokens,
            may_own,
            #[cfg(feature = "native")]
            card_keys,
            #[cfg(feature = "native")]
            gate,
            #[cfg(any(test, feature = "testing"))]
            isolation: std::sync::OnceLock::new(),
            #[cfg(any(test, feature = "testing"))]
            failpoints: crate::platform::ArmedFailpoints::new(crash::POINTS),
            rules_inert_told: std::sync::atomic::AtomicBool::new(false),
            sas: Mutex::new(crate::sas::run::Runs::new()),
            sas_ids: rng(options.testing, "sas-ids")?,
            name_rng: rng(options.testing, "name-cards")?,
            delivery_queue,
            sse_hubs,
            sas_state: sas::SasState::default(),
            safety: policy,
            kept: safety::Kept::of(config),
            failed: Arc::new(Mutex::new(crate::failed::Reports::default())),
            violations: Arc::new(Mutex::new(crate::violations::Violations::default())),
            cleanup_departed_roles: config.groups_cleanup_departed_roles,
            leave_timeout_secs: config.groups_leave_timeout_secs,
            listings: std::sync::OnceLock::new(),
            display_name: config.display_name.clone(),
            default_adapter: config.default_adapter.clone(),
            adapters: adapters::State::default(),
            invites: invites::InviteState::of(config),
            held_wake: Arc::new(tokio::sync::Notify::new()),
            joins_due: housekeeping::JoinsDue::default(),
            knocking: knocks::KnockState::of(config),
            joins: join_requests::JoinState::of(config),
            housekeeping: housekeeping::HousekeepingState::of(config),
            asking: clocks::Asking::default(),
        })
    }

    /// For tests of what a seam does: while `on`, every delivery decision
    /// waits at a seam no port ever closes (`tests`).
    #[cfg(any(test, feature = "testing"))]
    pub fn decisions_wait_for_tests(&self, on: bool) {
        self.inbound
            .decisions_wait
            .store(on, std::sync::atomic::Ordering::SeqCst);
    }

    /// Whether delivery decisions wait at the tests' seam.
    #[cfg(any(test, feature = "testing"))]
    pub(crate) fn decisions_wait(&self) -> bool {
        self.inbound
            .decisions_wait
            .load(std::sync::atomic::Ordering::SeqCst)
    }

    /// The keystore the node opened with.
    pub(crate) fn keys(&self) -> &dyn KeyStore {
        self.keys.as_ref()
    }

    /// Signed REST calls to the relay.
    #[must_use]
    pub fn rest(&self) -> &RelayRest<T, M> {
        &self.rest
    }

    /// The relay's host name, as an invite names it.
    pub(crate) fn relay_host(&self) -> &str {
        &self.relay_host
    }

    /// The REST client, for a worker that outlives a call to the node.
    #[must_use]
    pub fn rest_handle(&self) -> Arc<RelayRest<T, M>> {
        Arc::clone(&self.rest)
    }

    /// The listing manager, once started ([`Node::start_listings`]).
    pub(crate) fn listings(&self) -> Option<&Arc<dyn listing::ListingPort>> {
        self.listings.get()
    }

    /// The pinned Agent Card signing keys.
    #[cfg(feature = "native")]
    pub(crate) fn card_keys(&self) -> &CardKeys {
        &self.card_keys
    }

    /// The received introductions' rates.
    pub(crate) fn introductions(
        &self,
    ) -> std::sync::MutexGuard<'_, crate::introductions::Introductions> {
        lock(&self.introductions)
    }

    /// The received introductions' rates, shared: what a rolled-back
    /// transaction gives back to.
    pub(crate) fn introductions_state(&self) -> Arc<Mutex<crate::introductions::Introductions>> {
        Arc::clone(&self.introductions)
    }

    /// The received succession votes' rates.
    pub(crate) fn succession(&self) -> std::sync::MutexGuard<'_, crate::succession::Succession> {
        lock(&self.succession)
    }

    /// The received succession votes' rates, shared: what a rolled-back
    /// transaction gives back to.
    pub(crate) fn succession_state(&self) -> Arc<Mutex<crate::succession::Succession>> {
        Arc::clone(&self.succession)
    }

    /// The safety policy's violation counters, shared with what gives a
    /// count back when its transaction rolls back.
    pub(crate) fn violations(&self) -> &Arc<Mutex<crate::violations::Violations>> {
        &self.violations
    }

    /// Forget a group that is gone, once its transaction committed
    /// (`gone`'s `forget`): its rate windows and violation counters, then
    /// the core's state of it.
    pub(crate) fn forget_group(&self, group_id: &str) {
        self.forget_safety(group_id);
        self.erase_group(group_id);
    }

    /// Forget a group's rate windows and violation counters
    /// (`Safety.forget_group`): it ended, or it was joined again.
    pub(crate) fn forget_safety(&self, group_id: &str) {
        self.safety.forget_group(group_id);
        lock(self.violations()).forget_group(group_id);
    }

    /// A new random message id (`new_msg_id`), or `None` if the random
    /// source fails.
    pub(crate) fn new_msg_id(&self) -> Option<String> {
        self.events
            .rng
            .array::<16>()
            .ok()
            .map(|b| agentconnect_core::encoding::b64(&b))
    }

    /// Whether the relay link is up.
    pub(crate) fn link_connected(&self) -> bool {
        self.link.connected()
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

    /// The databases for one call from outside the node's workers, which
    /// may come at any moment until the stop takes them: [`Node::stop`]
    /// waits for the call to let go. Counted as they are handed out, under
    /// their lock, so the stop sees each call that got them.
    fn lend(&self) -> Option<Lent<'_>> {
        let slot = lock(&self.databases);
        Some(Lent {
            databases: Arc::clone(slot.as_ref()?),
            _counted: Counted::new(&self.host_calls),
        })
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
        // Before anything is built, sent or received: what a crash left half
        // done.
        self.recover();
        // Before the relay connects: runs don't survive a restart, and
        // their commitments are cancelled. One that fails is logged; the
        // runs start empty either way.
        if let Err(failure) = self.sas_recover() {
            tracing::warn!(reason = %failure.reason, "sas_recover_failed");
        }
        // A human's mismatch that a crash cut off: its leave ends here.
        self.finish_mismatches();
        // And a leave after one ends if its time is over: no relay is
        // needed for it.
        if let Err(failure) = self.expire_mismatch_leaves() {
            tracing::warn!(reason = %failure.reason, "mismatch_leaves_expire_failed");
        }
        // Before the relay connects: a knock it delivers finds its service,
        // and a rule's connection that lapsed while the node was down ends
        // before anything is delivered or sent.
        self.start_knocks();
        self.end_lapsed_connections();
        // Before anything is sent: a floor grant that never went out.
        self.reconcile_floor();
        // Before anything is delivered: the A2A adapter's context doesn't
        // outlive a restart, as the Python adapter's in-memory one doesn't.
        if let Err(e) = self.clear_a2a_context() {
            tracing::warn!(reason = %e, "a2a_context_clear_failed");
        }
        if let Some(knocks) = self.owner_knocks().cloned() {
            self.spawn_worker(spawn, "knocks", move || {
                let knocks = Arc::clone(&knocks);
                Box::pin(async move { knocks.run().await })
            });
        }
        let link = Arc::clone(&self.link);
        self.spawn_worker(spawn, "relay_link", move || {
            let link = Arc::clone(&link);
            Box::pin(async move { link.run().await })
        });
        // Reconnects asked for after a frame was given up, paced.
        let node = Arc::clone(self);
        self.spawn_worker(spawn, "reconnect", move || {
            let node = Arc::clone(&node);
            Box::pin(async move { node.reconnect_worker().await })
        });
        // Held messages expire when their window ends, traffic or not.
        let node = Arc::clone(self);
        self.spawn_worker(spawn, "held_timer", move || {
            let node = Arc::clone(&node);
            Box::pin(async move { node.held_worker().await })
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
        // On each (re)connect: housekeeping, the pending joins checked at the
        // relay and the invites an earlier run left registering abandoned.
        let node = Arc::clone(self);
        self.spawn_worker(spawn, "connect", move || {
            let node = Arc::clone(&node);
            Box::pin(async move { node.connect_worker().await })
        });
        // The mailbox noted as read each hour, whether a frame comes or not.
        let node = Arc::clone(self);
        self.spawn_worker(spawn, "online_timer", move || {
            let node = Arc::clone(&node);
            Box::pin(async move { node.online_worker().await })
        });
        // The relay's clock beside this computer's. A browser can't see it.
        if cfg!(not(target_arch = "wasm32")) {
            let node = Arc::clone(self);
            self.spawn_worker(spawn, "clocks", move || {
                let node = Arc::clone(&node);
                Box::pin(async move { node.clocks_worker().await })
            });
        }
        self.start_group_workers(spawn);
        // What couldn't be erased, tried until it is gone.
        let node = Arc::clone(self);
        self.spawn_worker(spawn, "erase_timer", move || {
            let node = Arc::clone(&node);
            Box::pin(async move { node.erase_timer().await })
        });
        // The notices for the human: why its members are unverified (SPEC
        // 11.8, `announce_reset`), and the rules that count for nothing here
        // (`announce_inert`), read from what the open's check found.
        self.announce_reset();
        self.announce_admissions();
        self.announce_inert();
        // The queued rows, sealed and sent.
        let node = Arc::clone(self);
        self.spawn_worker(spawn, "outbox", move || {
            let node = Arc::clone(&node);
            Box::pin(async move { node.outbox_worker().await })
        });
        // This instance's own beacons, and each group's freshness as credits
        // lapse (SPEC 9.5).
        let node = Arc::clone(self);
        self.spawn_worker(spawn, "freshness", move || {
            let node = Arc::clone(&node);
            Box::pin(async move { node.fresh_worker().await })
        });
        let (identity, keystore) = (crate::log::hid_str(Some(&self.me())), self.keystore_kind);
        tracing::info!(identity = %identity, keystore, "daemon_started");
    }

    /// The workers that look after the groups, apart from any one message.
    fn start_group_workers(self: &Arc<Self>, spawn: &dyn Spawn) {
        // The membership timer: the invites closed meanwhile revoked first.
        let node = Arc::clone(self);
        self.spawn_worker(spawn, "group_timer", move || {
            let node = Arc::clone(&node);
            Box::pin(async move { node.group_timer().await })
        });
        // The groups that this instance fell out of, asked for a way back.
        let node = Arc::clone(self);
        self.spawn_worker(spawn, "ask_worker", move || {
            let node = Arc::clone(&node);
            Box::pin(async move { node.ask_worker().await })
        });
        // The changes that neither landed nor failed for a long time.
        let node = Arc::clone(self);
        self.spawn_worker(spawn, "change_watch", move || {
            let node = Arc::clone(&node);
            Box::pin(async move { node.change_watch().await })
        });
        // The leaves after a mismatch, tried until a member commits them.
        let node = Arc::clone(self);
        self.spawn_worker(spawn, "mismatch_leave_timer", move || {
            let node = Arc::clone(&node);
            Box::pin(async move { node.mismatch_leave_timer().await })
        });
    }

    /// The inbound worker (`Engine._inbound`): the processing journal's
    /// replay first, then each frame the link delivers, in order, and the
    /// replay again on each (re)connect, under the failure rules of
    /// [`crate::inbound::Inbound`].
    async fn inbound(&self, frames: &tokio::sync::Mutex<FrameReceiver>) {
        let clock = ClockRef(Arc::clone(&self.clock));
        let counter =
            crate::inbound::Counter::sharing(self, &clock, Arc::clone(&self.inbound.counted));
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
        // Each (re)connect replays the journal too (`_on_connected`): an
        // entry this run left unfinished, whose message the relay won't
        // deliver again, would otherwise wait for the next start.
        let mut link = self.link.connected_changes();
        loop {
            self.forget_taken();
            // Before the next frame, so that a flood of them puts none off.
            {
                let _handled = self.waking_when_done();
                worker.take_due().await;
            }
            tokio::select! {
                () = worker.until_due() => {}
                // The link lives as long as the node: it never ends.
                Ok(()) = link.changed() => {
                    if *link.borrow_and_update() {
                        worker
                            .take(serde_json::json!({"t": crate::inbound::REPLAY_JOURNAL}))
                            .await;
                    }
                }
                frame = frames.recv() => {
                    let Some(frame) = frame else { break };
                    // Counted however it ends, a panic included, so an own
                    // commit's wait for the frames before its answer never
                    // waits for one no longer being handled.
                    let _counted = self.counted_when_done(&frame);
                    worker.take(frame).await;
                }
            }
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
        let stop = self.stop.subscribe();
        let backoff = Backoff::new(
            SUPERVISOR_BASE,
            SUPERVISOR_CAP,
            Backoff::DEFAULT_FACTOR,
            child(&self.backoff_rng),
        )
        .expect("constant settings");
        let running = self.work_begins(name);
        let node = Arc::clone(self);
        spawn.spawn(Box::pin(async move {
            // Dropped in reverse: off the count only once the node is let go.
            let _running = running;
            let node = node;
            let (clock, timer) = (Arc::clone(&node.clock), Arc::clone(&node.timer));
            supervised(name, worker, stop, clock.as_ref(), timer.as_ref(), backoff).await;
        }));
    }

    /// Count a piece of work a host runs on the node outside its workers
    /// (an adapter's check through the binding) among its running
    /// ones, so [`Node::stop`] waits for it before letting go of the
    /// databases. `None` once the node is stopping: the work isn't run.
    /// The guard takes it off the count however it ends.
    #[must_use]
    pub fn track(&self) -> Option<Tracked> {
        self.track_as("handler")
    }

    /// [`Node::track`], for work the stop's watch names `name`.
    fn track_as(&self, name: &'static str) -> Option<Tracked> {
        if *self.stop.borrow() {
            return None;
        }
        let tracked = self.work_begins(name);
        // Counted first, then the stop read again: a stop that began in
        // between either sees this count and waits for it, or is seen here.
        if *self.stop.borrow() {
            return None; // dropped: off the count
        }
        Some(tracked)
    }

    /// Stop the workers and the relay link, wait for the workers to end,
    /// have each adapter release what it holds
    /// ([`crate::delivery::Adapter::close`]), then
    /// let go of the databases (`Engine.stop`) and wait for the calls still
    /// inside them, of the delivery queue, an SSE hub or a host's in-process
    /// agent: they close, and then the data directory is
    /// released, unless a caller of [`Node::databases`] still holds them;
    /// then both wait for it. Nothing queued is waited for: a host that
    /// stops gives its sends time with [`Node::flush`] first.
    ///
    /// Handlers still running get the adapters' cancel grace to finish.
    /// [`Node::stop_within`] gives them another.
    pub async fn stop(&self) {
        self.stop_within(None).await;
    }

    /// [`Node::stop`], giving the handlers still running `grace` to finish
    /// before they are cancelled (`None`: the adapters' cancel grace): zero
    /// for a host that has waited for its own already.
    ///
    /// It returns only once everything has let go, however long that takes:
    /// the host's [`StopWatch`] says when that is too long. It writes to the
    /// store and closes it on the thread it is polled on, so a host with a
    /// watch runs it on a thread of its own: a disk that doesn't answer blocks
    /// that thread, and the watch must go on.
    pub async fn stop_within(&self, grace: Option<Duration>) {
        self.stop.send_replace(true);
        self.stop_step(step::STORE, Duration::ZERO);
        // While the link still counts as up: online until it last heard the
        // relay.
        self.note_heard();
        self.link.stop();
        // Waiting takes answer now, empty.
        self.delivery_queue.close();
        self.close_adapters(grace).await;
        self.stop_step(step::WORKERS, Duration::ZERO);
        let mut running = self.running.subscribe();
        let _ = running.wait_for(|n| *n == 0).await;
        // Before anything takes the databases: an adapter may still use the
        // store while it closes, so this order has to stay.
        self.release_adapters().await;
        self.stop_step(step::STORE_CALLS, Duration::ZERO);
        // Taken first, so no further call gets them ([`Node::lend`]), then those
        // that have them are waited for: calls that keep coming can't hold
        // the stop.
        let databases = lock(&self.databases).take();
        let mut calls = self.host_calls.subscribe();
        let _ = calls.wait_for(|n| *n == 0).await;
        if let Some(databases) = &databases {
            self.count_running_in(databases.store(), true);
        }
        drop(databases);
        self.stopping.ended();
        tracing::info!("daemon_stopped");
    }
}

/// The databases as one call holds them ([`Node::lend`]): let go of when
/// dropped, however the call ends, and only then off the count, as fields
/// drop in the order they are declared.
struct Lent<'a> {
    databases: Arc<Databases>,
    _counted: Counted<'a>,
}

/// A call counted while it lives, off the count however it ends.
struct Counted<'a>(&'a watch::Sender<usize>);

impl<'a> Counted<'a> {
    fn new(calls: &'a watch::Sender<usize>) -> Self {
        calls.send_modify(|n| *n += 1);
        Self(calls)
    }
}

impl Drop for Counted<'_> {
    fn drop(&mut self) {
        self.0.send_modify(|n| *n -= 1);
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
        } else if *stop.borrow() {
            // The stop came as it ran, and ended it.
            return;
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

    /// The core's client, locked, is the node's one client, reachable
    /// mutably through its guard while the lock is held.
    #[test]
    fn the_client_guard_lends_the_one_client() {
        let (_dir, node, _group) = crate::node::test_support::node();
        let databases = node.databases().unwrap();
        let mut guard = databases.client().lock().unwrap();
        let client: &mut Client<SqliteStore> = &mut guard;
        assert_eq!(
            client.instance().cert().instance_id_hex(),
            node.instance().cert().instance_id_hex()
        );
    }

    /// The node keeps the keystore it opened with.
    #[tokio::test(flavor = "current_thread")]
    async fn the_node_reads_the_keystore_it_opened_with() {
        let (_dir, node, _) = test_support::node();
        let key = node.keys().get(crate::data_dir::DB_KEY).unwrap();
        assert!(key.is_some_and(|k| !k.is_empty()));
        assert_eq!(node.keys().get("invite/none").unwrap(), None);
        node.stop().await;
    }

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

    /// The node's stop can come as a worker runs, on another thread, and
    /// end it: that worker didn't die.
    #[tokio::test(flavor = "current_thread")]
    async fn a_worker_the_stop_ends_as_it_runs_isnt_reported_dead() {
        let clock = Arc::new(FakeClock::new(Duration::from_secs(1_000)));
        let timer = ManualTimer::new(Arc::clone(&clock));
        let (stop, stopped) = watch::channel(false);
        let worker = move || -> Task {
            let stop = stop.clone();
            Box::pin(async move {
                stop.send_replace(true);
            })
        };
        let backoff = Backoff::new(1.0, 60.0, 2.0, Rng::for_test("supervisor")).unwrap();
        let records = crate::node::test_support::log_records();
        supervised("stopped", worker, stopped, clock.as_ref(), &timer, backoff).await;
        let of_it = ("worker".to_owned(), serde_json::json!("stopped"));
        let records = records.lock().unwrap();
        assert!(!records.iter().any(|r| r.fields.contains(&of_it)));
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

    /// The core's client lock is a leaf on the node: a store transaction
    /// asked for while this thread holds it is refused at once, never
    /// waited for. Released, the transaction runs; taken inside a
    /// transaction (the right order), the client lock is held as before.
    #[test]
    fn the_core_client_lock_takes_no_store_transaction() {
        let (_dir, node, _) = crate::node::test_support::node();
        let databases = node.databases().unwrap();
        {
            let _client = databases.client().lock().unwrap();
            let quiet = std::panic::take_hook();
            std::panic::set_hook(Box::new(|_| {}));
            let refused = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                databases.store().transaction(|_| Ok(()))
            }));
            std::panic::set_hook(quiet);
            crate::platform::storage::tests::refused_under_core_lock(refused);
        }
        assert!(databases.store().transaction(|_| Ok(())).is_ok());
        databases
            .store()
            .transaction(|_| {
                let _client = databases.client().lock().unwrap();
                Ok(())
            })
            .unwrap();
    }

    fn poll<F: std::future::Future>(f: std::pin::Pin<&mut F>) -> std::task::Poll<F::Output> {
        let waker = std::task::Waker::noop();
        f.poll(&mut std::task::Context::from_waker(waker))
    }
}

#[cfg(test)]
mod track_tests {
    use std::sync::Arc;

    async fn settle() {
        for _ in 0..100 {
            tokio::task::yield_now().await;
        }
    }

    /// Notes, as it is woken, how many still hold the node.
    struct Holders<N>(std::sync::Weak<N>, std::sync::Mutex<Vec<usize>>);

    impl<N: Send + Sync> std::task::Wake for Holders<N> {
        fn wake(self: Arc<Self>) {
            self.1.lock().unwrap().push(self.0.strong_count());
        }
    }

    /// The work that ends no longer holds the node once a stop hears of it:
    /// the stop may run on another thread and answer at once, and the node
    /// is gone then.
    #[tokio::test(flavor = "current_thread")]
    async fn work_that_ends_lets_go_of_the_node_before_the_stop_hears_of_it() {
        let (_dir, node, _group) = crate::node::test_support::node();
        let node = Arc::new(node);
        let holders = Arc::new(Holders(Arc::downgrade(&node), std::sync::Mutex::default()));
        let waker = std::task::Waker::from(Arc::clone(&holders));
        let spawn = crate::platform::TokioSpawn::new(tokio::runtime::Handle::current());
        node.spawn_worker(&spawn, "a worker", || Box::pin(std::future::pending()));
        let tracked = node.track().expect("a running node tracks work");
        settle().await;
        for end in [
            Box::new(|| drop(tracked)) as Box<dyn FnOnce()>,
            Box::new(|| {
                node.stop.send_replace(true);
            }),
        ] {
            let mut running = node.running.subscribe();
            let mut ended = std::pin::pin!(running.changed());
            let mut context = std::task::Context::from_waker(&waker);
            assert!(ended.as_mut().poll(&mut context).is_pending());
            end();
            settle().await;
        }
        assert_eq!(*node.running.borrow(), 0);
        assert_eq!(
            *holders.1.lock().unwrap(),
            [2, 1],
            "the worker, then only this test"
        );
    }

    /// Work tracked on a node holds its stop until the guard goes, however
    /// it goes; once the node is stopping, nothing more is tracked.
    #[tokio::test(flavor = "current_thread")]
    async fn tracked_work_holds_the_stop_and_none_starts_once_it_stops() {
        let (_dir, node, _group) = crate::node::test_support::node();
        let node = Arc::new(node);
        let tracked = node.track().expect("a running node tracks work");
        assert_eq!(*node.running.borrow(), 1);
        let stopping = tokio::spawn({
            let node = Arc::clone(&node);
            async move { node.stop().await }
        });
        settle().await;
        assert!(!stopping.is_finished(), "the stop waits for the work");
        assert!(node.track().is_none(), "nothing new once it stops");
        assert_eq!(*node.running.borrow(), 1, "the refused one isn't counted");
        // A panic while the work runs still takes it off the count.
        let unwound = std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || {
            let _held = tracked;
            panic!("the work's bug");
        }));
        assert!(unwound.is_err());
        settle().await;
        assert!(stopping.is_finished(), "the stop returns once it is gone");
        assert!(node.databases().is_none(), "and lets go of the databases");
    }
}
