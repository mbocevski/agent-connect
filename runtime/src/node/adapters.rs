//! The host's adapters on the node (`Engine.start`'s adapters): the one
//! registry of them, in the order the host registered them, each with its
//! boundary ([`Handlers`]) behind one [`Gate`]; the adapters a group goes to
//! ([`targets`]); the view an adapter is shown; and the start and close of
//! the runners that hand over through them (the events worker,
//! [`notify`](super::notify), and the delivery workers,
//! [`deliveries`](super::deliveries)).
//!
//! An adapter that fails every time, or never returns, holds up only its
//! own workers: each (group, adapter) has a worker of its own, and a
//! hand-over that hangs ends at the handlers' timeout and is tried again
//! after the backoff. What an adapter raises never reaches this side as
//! text: its hand-over only answers that it should be tried again.

use std::collections::{BTreeSet, HashSet};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use super::{ClockRef, Node, deliveries, lock, notify, step};
use crate::deliver::Cursors;
use crate::delivery::{
    Adapter, Capabilities, Deliveries, Gate, Handlers, Outcome, Settings, WithdrawRefused,
    Withdrawn,
};
use crate::inbound::Failure;
use crate::platform::{Spawn, StorageError, Timer, Transport, Tx};
use crate::pyjson::Json;
use crate::runner::Events;
use crate::store::groups;
use crate::targets::{self, Registered};

/// The node's handlers' clock and timer.
pub(super) type Handler<M> = Handlers<ClockRef, Arc<M>>;

/// One registered adapter.
pub(super) struct Entry<M: Timer> {
    /// Its boundary: every hand-over to it goes through these; its name is
    /// theirs.
    pub(super) handlers: Arc<Handler<M>>,
    /// It is one of the restricted tier's endpoints.
    pub(super) restricted: bool,
    /// What it accepts and its Agent Card as they stand now: read from the
    /// adapter at start, then replaced whole when the host says they
    /// changed ([`Node::set_capabilities`]). Its own lock, never held with
    /// the store's.
    pub(super) capabilities: Mutex<Capabilities>,
}

/// The spawn the adapters' runners start their tasks on: each task, the
/// supervisor's and every worker's, counts among the node's running ones
/// until it ends, so [`Node::stop`] waits for it before letting go of the
/// databases. A runner's task may be inside a transaction when the stop
/// comes; uncounted, it would hold the databases, and the data directory's
/// lock, past the stop.
struct Counted<T: Transport + 'static, M: Timer + 'static> {
    inner: Arc<dyn Spawn>,
    node: std::sync::Weak<Node<T, M>>,
}

impl<T: Transport + 'static, M: Timer + 'static> Spawn for Counted<T, M> {
    fn spawn(&self, task: crate::platform::Task) {
        let Some(node) = self.node.upgrade() else {
            return; // the node is gone: nothing to run for
        };
        let done = node.work_begins("deliveries");
        self.inner.spawn(Box::pin(async move {
            // Taken off the count however the task ends: done, panicked,
            // or dropped unfinished.
            let _done = done;
            task.await;
        }));
    }
}

/// The host's adapters, in the order it registered them.
pub(super) struct Adapters<M: Timer> {
    entries: Vec<Entry<M>>,
    /// The config's adapter list (`daemon.adapters`).
    config: Vec<String>,
    /// Listed adapters already warned about as not registered.
    warned: Mutex<HashSet<String>>,
    /// The node's delivery queue is one of them (`ApiServer._queue`): the
    /// deliveries routes take from it.
    pub(super) queue: bool,
    /// The node's SSE hubs among them, the main agent's and the restricted
    /// tier's (`ApiServer._events`'s `sse`, `restricted-sse`): the event
    /// stream reads them.
    pub(super) sse: [bool; 2],
}

/// Why an expected own Agent Card is missing on [`Adapters::own_card_unavailable`].
pub(super) enum CardMissing {
    /// Reported endpoint and reason.
    Known(crate::capabilities::CardUnavailable),
    /// Expected, with no endpoint or reason reported yet.
    Awaited,
}

impl<M: Timer + 'static> Adapters<M> {
    fn registered(&self) -> Vec<Registered<'_>> {
        self.entries
            .iter()
            .map(|e| Registered {
                name: e.handlers.name(),
                restricted: e.restricted,
            })
            .collect()
    }

    /// The group's list as written and whether it is a tier group.
    fn listed(
        &self,
        tx: &dyn Tx,
        group_id: Option<&str>,
    ) -> Result<(Vec<String>, bool), StorageError> {
        let group = match group_id {
            Some(g) => groups::get(tx, g)?,
            None => None,
        };
        let pinned = group.as_ref().and_then(|g| g.adapters.as_deref());
        let tier = group.as_ref().is_some_and(|g| g.tier);
        Ok((targets::listed(pinned, &self.config), tier))
    }

    /// The adapters the group goes to, in order (`adapter_names`); a listed
    /// one that isn't registered is warned about once.
    pub(super) fn adapter_names(
        &self,
        tx: &dyn Tx,
        group_id: Option<&str>,
    ) -> Result<Vec<String>, StorageError> {
        let (listed, tier) = self.listed(tx, group_id)?;
        let registered = self.registered();
        for name in targets::unregistered(&registered, &listed, tier) {
            if lock(&self.warned).insert(name.clone()) {
                tracing::warn!(adapter = %name, "adapter_not_registered");
            }
        }
        Ok(targets::adapter_names(&registered, &listed, tier))
    }

    /// The group's listed adapters when none of them runs (`unavailable`).
    pub(super) fn unavailable(
        &self,
        tx: &dyn Tx,
        group_id: Option<&str>,
    ) -> Result<Option<Vec<String>>, StorageError> {
        let (listed, tier) = self.listed(tx, group_id)?;
        Ok(targets::unavailable(&self.registered(), &listed, tier))
    }

    /// None registered, the config listing `config` (tests only).
    #[cfg(test)]
    pub(super) fn with_config(config: &[&str]) -> Arc<Self> {
        Arc::new(Self {
            entries: Vec::new(),
            config: config.iter().map(|s| (*s).to_owned()).collect(),
            warned: Mutex::new(HashSet::new()),
            queue: false,
            sse: [false; 2],
        })
    }

    /// Whether `adapter`'s agent answers the messages that trigger it, as
    /// its capabilities stand now (`Capabilities.answers`); an adapter not
    /// registered doesn't.
    pub(super) fn answers(&self, adapter: &str) -> bool {
        self.get(adapter)
            .is_some_and(|e| lock(&e.capabilities).answers)
    }

    /// The adapter registered as `name`, if one is.
    pub(super) fn get(&self, name: &str) -> Option<&Entry<M>> {
        self.entries.iter().find(|e| e.handlers.name() == name)
    }

    /// The group's adapters, in the order it goes to them
    /// ([`Adapters::adapter_names`]), each with its capabilities as they
    /// stand now (`targets(group)`, then `capabilities()`).
    pub(super) fn capabilities_of(
        &self,
        tx: &dyn Tx,
        group_id: &str,
    ) -> Result<Vec<(String, Capabilities)>, StorageError> {
        Ok(self
            .adapter_names(tx, Some(group_id))?
            .into_iter()
            .filter_map(|name| {
                let entry = self.get(&name)?;
                // Taken inside the store's transaction, and so always after
                // it: nothing takes the store while it holds a snapshot.
                let capabilities = lock(&entry.capabilities).clone();
                Some((name, capabilities))
            })
            .collect())
    }

    /// The registered adapters' names, in the order the host registered
    /// them.
    pub(super) fn names(&self) -> impl Iterator<Item = &str> {
        self.entries.iter().map(|e| e.handlers.name())
    }

    /// The first own card that can't be sent among the registered adapters
    /// visible to the caller (`include_restricted` includes restricted-tier
    /// adapters).
    pub(super) fn own_card_refusal(
        &self,
        include_restricted: bool,
    ) -> Option<crate::capabilities::CardRefusal> {
        self.entries
            .iter()
            .filter(|e| include_restricted || !e.restricted)
            .find_map(|e| {
                let card = lock(&e.capabilities).agent_card.clone()?;
                crate::capabilities::card_refusal(&card)
            })
    }

    /// The first registered adapter visible to the caller (`include_restricted`
    /// includes restricted-tier adapters) that is set up to have an Agent Card
    /// and has none loaded, with its reported endpoint and reason if any.
    pub(super) fn own_card_unavailable(&self, include_restricted: bool) -> Option<CardMissing> {
        self.entries
            .iter()
            .filter(|e| include_restricted || !e.restricted)
            .find_map(|e| {
                let caps = lock(&e.capabilities);
                if !lacks_card(&caps) {
                    return None;
                }
                Some(
                    caps.card_unavailable
                        .clone()
                        .map_or(CardMissing::Awaited, CardMissing::Known),
                )
            })
    }
}

/// Whether an adapter with `caps` is set up to have an Agent Card and has none.
fn lacks_card(caps: &Capabilities) -> bool {
    caps.card_expected && caps.agent_card.is_none()
}

/// What an adapter learns about the group (`GroupView`), if it still
/// exists (`_view`): its id, name, purpose, epoch, floor mode and who holds
/// the floor as this instance sees it.
pub(super) fn view(tx: &dyn Tx, group_id: &str) -> Result<Option<Json>, StorageError> {
    let Some(g) = groups::get(tx, group_id)? else {
        return Ok(None);
    };
    let floor = match g.policy.get("floor") {
        None => "free".to_owned(),
        Some(serde_json::Value::String(s)) => s.clone(),
        Some(other) => other.to_string(),
    };
    let holder = crate::store::floor::get(tx, group_id)?.and_then(|(holder, _)| holder);
    Ok(Some(Json::Object(vec![
        ("group_id".into(), Json::String(g.group_id)),
        ("name".into(), Json::String(g.name)),
        ("purpose".into(), Json::String(g.purpose)),
        ("epoch".into(), Json::Number(g.epoch.into())),
        ("floor".into(), Json::String(floor)),
        (
            "floor_holder".into(),
            holder.map_or(Json::Null, Json::String),
        ),
    ])))
}

/// Why the host's adapters can't be started.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum StartError {
    /// The handlers' timeout and backoff settings are refused.
    #[error("the adapters' backoff settings are refused")]
    Backoff(#[from] crate::backoff::BackoffError),
    /// Two adapters registered under one name: a hand-over looks an adapter
    /// up by its name, so one of them could get what the other's groups
    /// are meant to get (a restricted tier's endpoint and a plain adapter,
    /// say). Python's adapters are a dict by name, so it never has two.
    #[error("two adapters are registered as {0}")]
    Duplicate(String),
}

/// The node's adapters, once started, and where each delivery worker has
/// read to (`Engine._cursors`), which a held message the human approved
/// rewinds for its group (`_release_inbound`).
pub(super) struct State<T: Transport, M: Timer> {
    pub(super) running: std::sync::OnceLock<Running<T, M>>,
    pub(super) cursors: Arc<Cursors>,
    /// True while host adapters' async startup (`on_outbound`) is still running.
    pub(super) starting: std::sync::atomic::AtomicBool,
}

impl<T: Transport, M: Timer> State<T, M> {
    /// The host's adapters, once [`Node::start_adapters`] registered them.
    pub(super) fn registry(&self) -> Option<&Arc<Adapters<M>>> {
        self.running.get().map(|r| &r.registry)
    }
}

impl<T: Transport, M: Timer> Default for State<T, M> {
    fn default() -> Self {
        Self {
            running: std::sync::OnceLock::new(),
            cursors: Arc::default(),
            starting: std::sync::atomic::AtomicBool::new(false),
        }
    }
}

/// The registry and its runners while they run: what the node's stop
/// closes.
pub(super) struct Running<T: Transport, M: Timer> {
    /// The registry the runners and the senders read.
    pub(super) registry: Arc<Adapters<M>>,
    events: Events<notify::Host<T, M>, ClockRef, Arc<M>>,
    deliveries: Deliveries<deliveries::Host<T, M>, ClockRef, Arc<M>>,
    gate: Arc<Gate<ClockRef, Arc<M>>>,
    handlers: Vec<Arc<Handler<M>>>,
    grace: Duration,
}

impl<T: Transport + 'static, M: Timer + 'static> Node<T, M> {
    /// What every registered adapter kept of `identity`'s messages in
    /// `group` (only from its `instances`, when given), each one given back
    /// ([`Adapter::withdraw`], `Engine.drop_pending_from`), in the order
    /// they were registered; each adapter forgets them once the transaction
    /// under way commits. Each is asked in that transaction, `tx`
    /// ([`Adapter::withdraw_in`]): one whose messages are the store's rows
    /// takes them off there. Before the adapters start there are none.
    ///
    /// # Errors
    ///
    /// The first adapter's [`WithdrawRefused`]: what the step ends rolls
    /// back.
    pub(super) fn withdraw(
        &self,
        tx: &mut dyn crate::platform::Tx,
        group: &str,
        identity: &str,
        instances: Option<&BTreeSet<String>>,
    ) -> Result<Vec<Withdrawn>, WithdrawRefused> {
        let Some(running) = self.adapters.running.get() else {
            return Ok(Vec::new());
        };
        // Every adapter is asked before any forgets: a refusal leaves all
        // of them as they were.
        let mut asked = Vec::new();
        for handlers in &running.handlers {
            asked.push(handlers.withdraw_in(tx, group, identity, instances)?);
        }
        let mut withdrawn = Vec::new();
        for withdrawal in asked {
            withdrawn.extend(withdrawal.gone);
            if let Some(forget) = withdrawal.forget {
                crate::after_commit::after_commit(forget);
            }
        }
        Ok(withdrawn)
    }

    /// The status is asked for, by a `person` or the main agent: each adapter
    /// that the caller sees and that lacks its Agent Card tries to load it
    /// ([`Adapter::try_card`]). With `wait`, they begin at once and this returns
    /// when they have ended, or after [`CARD_WAIT`](crate::delivery::CARD_WAIT).
    pub(crate) async fn try_cards(&self, person: bool, wait: bool) {
        let Some(registry) = self.adapters.registry() else {
            return;
        };
        // All begin here: the waits below are for all of them at once.
        let tries: Vec<_> = registry
            .entries
            .iter()
            .filter(|e| (person || !e.restricted) && lacks_card(&lock(&e.capabilities)))
            .filter_map(|e| e.handlers.try_card(wait))
            .collect();
        if wait {
            for tried in tries {
                tried.await;
            }
        }
    }

    /// Whether `adapter` is this node's delivery queue itself, not merely
    /// one named as it.
    fn is_delivery_queue(&self, adapter: &Arc<dyn Adapter>) -> bool {
        std::ptr::addr_eq(Arc::as_ptr(adapter), Arc::as_ptr(&self.delivery_queue))
    }

    /// Register the host's `adapters`, in the order given, and start the
    /// events worker (`Engine._events`) and the delivery workers
    /// (`Engine._start_deliveries`) over them, with the handlers' timeout
    /// and backoff `settings`: the recorded events and pending deliveries
    /// not every adapter has are handed over now, and each new one as it
    /// comes. A second start does nothing.
    ///
    /// # Errors
    ///
    /// The settings the handlers' backoff refuses, or two adapters with one
    /// name; nothing is started either way.
    #[allow(clippy::too_many_lines)] // the registry, then each worker it starts, in order
    pub fn start_adapters(
        self: &Arc<Self>,
        adapters: Vec<Arc<dyn Adapter>>,
        settings: Settings,
        config_adapters: Vec<String>,
        spawn: &Arc<dyn Spawn>,
    ) -> Result<(), StartError> {
        let mut names = HashSet::new();
        if let Some(twice) = adapters.iter().find(|a| !names.insert(a.name().to_owned())) {
            return Err(StartError::Duplicate(twice.name().to_owned()));
        }
        // Before any pending delivery is handed over: a rule's connection
        // that lapsed while the node was down ends first, and what its peer
        // sent goes with it.
        self.end_lapsed_connections();
        let gate = Gate::new(
            ClockRef(Arc::clone(&self.clock)),
            Arc::clone(&self.timer),
            settings,
        )?;
        let queue = adapters.iter().any(|a| self.is_delivery_queue(a));
        let sse =
            [false, true].map(|restricted| adapters.iter().any(|a| self.is_sse_hub(a, restricted)));
        let entries: Vec<Entry<M>> = adapters
            .into_iter()
            .map(|a| Entry {
                restricted: a.restricted(),
                capabilities: Mutex::new(a.capabilities()),
                handlers: Handlers::new(a, Arc::clone(&gate)),
            })
            .collect();
        let handlers: Vec<Arc<Handler<M>>> =
            entries.iter().map(|e| Arc::clone(&e.handlers)).collect();
        let registry = Arc::new(Adapters {
            entries,
            config: config_adapters,
            warned: Mutex::new(HashSet::new()),
            queue,
            sse,
        });
        let events = Events::new(
            Arc::new(notify::Host::new(
                Arc::downgrade(self),
                Arc::clone(&registry),
            )),
            Arc::clone(&gate),
            super::child(&self.backoff_rng),
        );
        let deliveries = Deliveries::new(
            Arc::new(deliveries::Host::new(
                Arc::downgrade(self),
                Arc::clone(&registry),
                ClockRef(Arc::clone(&self.clock)),
                self.me(),
                Arc::clone(&self.adapters.cursors),
            )),
            Arc::clone(&gate),
            handlers.clone(),
            super::child(&self.backoff_rng),
        );
        let running = Running {
            registry,
            events,
            deliveries,
            gate,
            handlers,
            grace: settings.cancel_grace,
        };
        if self.adapters.running.set(running).is_err() {
            return Ok(());
        }
        let Some(running) = self.adapters.running.get() else {
            return Ok(());
        };
        // Told now, not with a group's first message.
        self.check_held_groups(&running.registry);
        if !running.registry.queue {
            self.announce_unserved_queue();
        }
        // Counted, so the node's stop waits for every task they start.
        let counted: Arc<dyn Spawn> = Arc::new(Counted {
            inner: Arc::clone(spawn),
            node: Arc::downgrade(self),
        });
        running.events.start(Arc::clone(&counted));
        running.events.wake();
        running.deliveries.start(counted);
        running.deliveries.wake();
        let node = Arc::downgrade(self);
        self.spawn_worker(&**spawn, "events_wake", move || {
            let node = node.clone();
            Box::pin(async move {
                let Some(node) = node.upgrade() else {
                    return;
                };
                loop {
                    node.events_woken().await;
                    if let Some(running) = node.adapters.running.get() {
                        running.events.wake();
                    }
                }
            })
        });
        let node = Arc::downgrade(self);
        self.spawn_worker(&**spawn, "delivery_wake", move || {
            let node = node.clone();
            Box::pin(async move {
                let Some(node) = node.upgrade() else {
                    return;
                };
                loop {
                    node.delivery_woken().await;
                    if let Some(running) = node.adapters.running.get() {
                        running.deliveries.wake();
                    }
                }
            })
        });
        self.start_sse_purge(&**spawn);
        if !self
            .adapters
            .starting
            .load(std::sync::atomic::Ordering::Acquire)
        {
            self.on_adapters_ready();
        }
        Ok(())
    }

    /// Hold off startup name-card checks until the host's async adapter
    /// startup (`on_outbound`) finishes and calls [`Node::mark_adapters_ready`].
    pub fn defer_adapters_ready(&self) {
        self.adapters
            .starting
            .store(true, std::sync::atomic::Ordering::Release);
    }

    /// The host's async adapter startup finished: adapters' initial cards are
    /// now registered.
    pub fn mark_adapters_ready(&self) {
        self.adapters
            .starting
            .store(false, std::sync::atomic::Ordering::Release);
        self.on_adapters_ready();
    }

    /// Whether adapters have been registered and any async `on_outbound` start
    /// has finished.
    pub(super) fn are_adapters_ready(&self) -> bool {
        self.adapters.running.get().is_some()
            && !self
                .adapters
                .starting
                .load(std::sync::atomic::Ordering::Acquire)
    }

    /// Close the runners, if they run: the hand-overs under way get `grace`
    /// (`None`: the cancel grace) to finish, then are cancelled. Whether
    /// every handler stopped.
    pub(super) async fn close_adapters(&self, grace: Option<Duration>) -> bool {
        match self.adapters.running.get() {
            Some(running) => {
                let grace = grace.unwrap_or(running.grace);
                let within = grace.saturating_add(running.grace);
                self.stop_step(step::HANDLERS, within);
                running.gate.close(grace, &running.handlers).await
            }
            None => true,
        }
    }

    /// Have each adapter, in order, release what it holds
    /// ([`Adapter::close`]), for the stop once every worker has ended. One
    /// that fails, or is cancelled at [`CLOSE_LIMIT`], is logged by its
    /// name only, and the next goes on; a cancelled one has the cancel
    /// grace to stop first, with the store still open.
    pub(super) async fn release_adapters(&self) {
        let Some(running) = self.adapters.running.get() else {
            return;
        };
        for handlers in &running.handlers {
            let within = CLOSE_LIMIT.saturating_add(running.grace);
            let name = Some(handlers.name().to_string());
            self.stopping.step(step::ADAPTER_CLOSE, name, within);
            let Some(closing) = handlers.close() else {
                continue;
            };
            let reason = tokio::select! {
                biased;
                outcome = closing.outcome => match outcome {
                    Outcome::Ack => continue,
                    Outcome::Retry => "failed",
                },
                () = self.timer.sleep_until(self.timer.now() + CLOSE_LIMIT) => "timed_out",
            };
            // The select dropped the outcome: a close past its limit is
            // cancelled by now. One that ended has stopped already.
            tokio::select! {
                biased;
                () = closing.stopped => {}
                () = self.timer.sleep_until(self.timer.now() + running.grace) => {}
            }
            let adapter = handlers.name();
            tracing::warn!(adapter, reason, "adapter_close_failed");
        }
    }
}

/// How long an adapter's close may take before it is cancelled and the
/// node's stop goes on without it.
pub(super) const CLOSE_LIMIT: Duration = Duration::from_secs(10);

/// A store failure as the runners take it.
pub(super) fn store_failure(e: &StorageError) -> Failure {
    Failure::of_storage(e)
}

#[cfg(test)]
mod close_tests;

#[cfg(test)]
mod counted_tests {
    use std::sync::Arc;

    use super::Counted;
    use crate::platform::{Spawn, Task, TokioSpawn};

    async fn settle() {
        for _ in 0..100 {
            tokio::task::yield_now().await;
        }
    }

    /// A spawn that drops every task without running it.
    struct Dropping;

    impl Spawn for Dropping {
        fn spawn(&self, task: Task) {
            drop(task);
        }
    }

    /// A runner task that panics, or is dropped before it runs, still comes
    /// off the node's running count, so the node's stop doesn't wait for it
    /// for good.
    #[tokio::test(flavor = "current_thread")]
    async fn a_runner_task_that_panics_or_is_dropped_doesnt_hold_the_stop() {
        let (_dir, node, _group) = crate::node::test_support::node();
        let node = Arc::new(node);
        let spawns: [Arc<dyn Spawn>; 2] = [
            Arc::new(TokioSpawn::new(tokio::runtime::Handle::current())),
            Arc::new(Dropping),
        ];
        for inner in spawns {
            let counted = Counted {
                inner,
                node: Arc::downgrade(&node),
            };
            counted.spawn(Box::pin(async { panic!("a worker's bug") }));
            settle().await;
            assert_eq!(*node.running.borrow(), 0, "off the count");
        }
        let stopping = tokio::spawn({
            let node = Arc::clone(&node);
            async move { node.stop().await }
        });
        settle().await;
        assert!(stopping.is_finished(), "the stop returns");
    }
}
