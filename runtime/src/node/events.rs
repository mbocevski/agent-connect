//! Recording events on the node (MAR-389, N3a-3): the store's side of
//! [`emit`](crate::emit) (`Engine.emit`), and the wake-up the events
//! worker (N4) waits on.
//!
//! Each store call is a transaction of its own, as the Python's are outside
//! a batch. The scope events take their ids from is the node's, as
//! `Engine._cause` is the engine's; routing a message enters it
//! (`Engine._causing`).

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, PoisonError};

use agentconnect_core::rng::Rng;
use tokio::sync::Notify;

use super::Node;
use crate::emit::{self, Causes, Recording};
use crate::inbound::Failure;
use crate::platform::{Timer, Transport};
use crate::pyjson::Json;
use crate::store::{events, groups};

/// What recording events keeps on the node.
pub(super) struct EventsState {
    /// The scope the events being raised take their ids from.
    causes: Mutex<Causes>,
    /// A one-off event's id randomness.
    rng: Rng,
    /// Wakes the events worker (`_event_wake`, N4).
    wake: Notify,
    /// Something changed (`_pulse`), for the node's own checks.
    pulses: AtomicU64,
    /// The events worker's wake-ups, for the node's own checks.
    wakes: AtomicU64,
}

impl EventsState {
    pub(super) fn new(rng: Rng) -> Self {
        Self {
            causes: Mutex::new(Causes::default()),
            rng,
            wake: Notify::new(),
            pulses: AtomicU64::new(0),
            wakes: AtomicU64::new(0),
        }
    }
}

impl<T: Transport + 'static, M: Timer + 'static> Node<T, M> {
    /// Raise `kind` for `group_id` (`Engine.emit`, outside a batch): its id
    /// from `cause`, else from the scope entered, else from its data.
    ///
    /// # Errors
    ///
    /// The store's failure, or the random source's for a one-off's id.
    pub fn emit_event(
        &self,
        group_id: Option<&str>,
        kind: &str,
        cause: Option<&str>,
        data: &Json,
    ) -> Result<(), Failure> {
        let mut causes = self
            .events
            .causes
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        emit::emit(
            self,
            group_id,
            kind,
            cause,
            data,
            &mut causes,
            &self.events.rng,
            None,
        )
    }

    /// Events raised from now take their ids from `scope`
    /// (`Engine._causing`); returns what to [`Node::leave_scope`] with.
    pub(super) fn enter_scope(&self, scope: &str) -> Option<(String, u64)> {
        self.events
            .causes
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .enter(scope)
    }

    /// Back to the scope [`Node::enter_scope`] replaced.
    pub(super) fn leave_scope(&self, saved: Option<(String, u64)>) {
        self.events
            .causes
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .restore(saved);
    }

    /// How many times the events worker was woken.
    #[must_use]
    pub fn event_wakes(&self) -> u64 {
        self.events.wakes.load(Ordering::SeqCst)
    }

    /// How many times something changed (`_pulse`).
    #[must_use]
    pub fn pulses(&self) -> u64 {
        self.events.pulses.load(Ordering::SeqCst)
    }

    fn group_flags(&self, group_id: &str) -> Result<Option<(bool, bool)>, Failure> {
        Ok(self
            .tx(|tx| groups::get(tx, group_id))?
            .map(|group| (group.hidden, group.tier)))
    }
}

impl<T: Transport + 'static, M: Timer + 'static> Recording for Node<T, M> {
    fn now(&self) -> i64 {
        self.now_secs()
    }

    fn hidden_from_agent(&self, group_id: Option<&str>) -> Result<bool, Failure> {
        let Some(group_id) = group_id else {
            return Ok(false);
        };
        // A group with no row (gone) is hidden: fail closed.
        Ok(self
            .group_flags(group_id)?
            .is_none_or(|(hidden, tier)| hidden || tier))
    }

    fn visible_to_restricted(&self, group_id: &str) -> Result<bool, Failure> {
        Ok(self
            .group_flags(group_id)?
            .is_some_and(|(hidden, tier)| tier && !hidden))
    }

    fn add_event(
        &self,
        group_id: Option<&str>,
        kind: &str,
        data: &Json,
        now: i64,
        event_id: &str,
        agent: bool,
        restricted: bool,
    ) -> Result<bool, Failure> {
        self.tx(|tx| events::add(tx, group_id, kind, data, now, event_id, agent, restricted))
    }

    fn event_notified(&self, event_id: &str) -> Result<bool, Failure> {
        self.tx(|tx| events::notified(tx, event_id))
    }

    fn agent_visible(&self, event_id: &str) -> Result<bool, Failure> {
        self.tx(|tx| events::agent_visible(tx, event_id))
    }

    fn mark_notified(&self, event_id: &str) -> Result<(), Failure> {
        self.tx(|tx| events::mark_notified(tx, event_id))
    }

    fn wake_events(&self) {
        self.events.wakes.fetch_add(1, Ordering::SeqCst);
        self.events.wake.notify_one();
    }

    fn pulse(&self) {
        self.events.pulses.fetch_add(1, Ordering::SeqCst);
    }
}
