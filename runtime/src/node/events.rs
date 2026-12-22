//! Recording events on the node: the store's side of
//! [`emit`](crate::emit) (`Engine.emit`), and the wake-up the events
//! worker waits on.
//!
//! Each store call is a transaction of its own, as the Python's are outside
//! a batch. The scope events take their ids from is the node's, as
//! `Engine._cause` is the engine's; routing a message enters it
//! (`Engine._causing`).

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, PoisonError};

use agentconnect_core::rng::Rng;
use tokio::sync::{Notify, watch};

use super::Node;
use crate::emit::{self, Causes, Recording};
use crate::inbound::Failure;
use crate::platform::{Timer, Transport};
use crate::pyjson::Json;
use crate::store::events;

/// What recording events keeps on the node.
pub(super) struct EventsState {
    /// The scope the events being raised take their ids from.
    causes: Mutex<Causes>,
    /// A one-off event's id randomness.
    pub(super) rng: Rng,
    /// Wakes the events worker (`_event_wake`, N4).
    wake: Notify,
    /// Something changed (`_pulse`), for the node's own checks.
    pulses: watch::Sender<u64>,
    /// The events worker's wake-ups, for the node's own checks.
    wakes: AtomicU64,
}

impl EventsState {
    pub(super) fn new(rng: Rng) -> Self {
        Self {
            causes: Mutex::new(Causes::default()),
            rng,
            wake: Notify::new(),
            pulses: watch::Sender::new(0),
            wakes: AtomicU64::new(0),
        }
    }
}

impl<T: Transport + 'static, M: Timer + 'static> Node<T, M> {
    /// A one-off event's id randomness, for the hosts that raise events.
    #[allow(
        dead_code,
        reason = "the knock hooks use it, which the node's commit worker calls"
    )]
    pub(super) fn event_rng(&self) -> &Rng {
        &self.events.rng
    }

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

    /// Raise `kind` for `group_id` through `host` (the store's side, in a
    /// transaction under way), batched: the events to hand to the events
    /// worker once it commits (`Engine.emit` inside `_apply`, or
    /// `Engine._record` with its `cause`).
    ///
    /// # Errors
    ///
    /// The store's failure, or the random source's for a one-off's id.
    pub(super) fn emit_batched(
        &self,
        host: &dyn Recording,
        group_id: Option<&str>,
        kind: &str,
        cause: Option<&str>,
        data: &Json,
        batch: &mut Vec<emit::Event>,
    ) -> Result<(), Failure> {
        let mut causes = self
            .events
            .causes
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        emit::emit(
            host,
            group_id,
            kind,
            cause,
            data,
            &mut causes,
            &self.events.rng,
            Some(batch),
        )
    }

    /// A new random message id: 16 bytes, base64url (`new_msg_id`); none
    /// if the random source fails, never a fixed one.
    pub(super) fn try_new_msg_id(&self) -> Option<String> {
        msg_id_of(self.events.rng.array::<16>())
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
        *self.events.pulses.borrow()
    }

    /// The same count, to wait on: each pulse from here on.
    pub(super) fn pulse_changes(&self) -> watch::Receiver<u64> {
        self.events.pulses.subscribe()
    }

    /// Something changed for the events worker (`_pulse`).
    pub(super) fn pulse_events(&self) {
        self.events.pulses.send_modify(|n| *n += 1);
    }

    /// Wait for an event to be recorded: what wakes the events worker.
    pub(super) async fn events_woken(&self) {
        self.events.wake.notified().await;
    }

    fn group_flags(&self, group_id: &str) -> Result<Option<(bool, bool)>, Failure> {
        self.tx(|tx| flags(tx, group_id))
    }
}

/// The group flags' rule, the store's (`store::groups`): the node's
/// transactions and its `Recording` read it the same way as an
/// `emit::InTx` does inside a host's transaction.
pub(super) use crate::store::groups::{flags, hidden, restricted};

impl<T: Transport + 'static, M: Timer + 'static> Recording for Node<T, M> {
    fn now(&self) -> i64 {
        self.now_secs()
    }

    fn hidden_from_agent(&self, group_id: Option<&str>) -> Result<bool, Failure> {
        let Some(group_id) = group_id else {
            return Ok(false);
        };
        Ok(hidden(self.group_flags(group_id)?))
    }

    fn visible_to_restricted(&self, group_id: &str) -> Result<bool, Failure> {
        Ok(restricted(self.group_flags(group_id)?))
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
        self.events.pulses.send_modify(|n| *n += 1);
    }
}

/// A message id from `bytes`, base64url; none without them.
pub(super) fn msg_id_of<E>(bytes: Result<[u8; 16], E>) -> Option<String> {
    bytes.ok().map(|b| agentconnect_core::encoding::b64(&b))
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;

    use agentconnect_core::rng::Rng;

    use crate::emit::{self, Causes, Recording as _};
    use crate::node::test_support::node;
    use crate::platform::SqlValue;
    use crate::pyjson::Json;

    /// A group's event raised inside a node transaction (`emit::InTx`, the
    /// node its engine) reads the group's flags in that transaction: asking
    /// the node would open a transaction of its own inside this one, which
    /// waits on itself. The agent sees the event of a group it sees, and not
    /// once the group is hidden.
    #[tokio::test]
    async fn a_group_event_raised_inside_a_node_transaction_reads_the_group_there() {
        let (_dir, node, group) = node();
        let rng = Rng::for_test("node-events-in-tx");
        let raise = |kind: &str| {
            node.tx(|tx| {
                let r = emit::InTx {
                    tx: RefCell::new(tx),
                    engine: &node,
                    now: node.now_secs(),
                };
                let mut batch = Vec::new();
                emit::emit(
                    &r,
                    Some(&group),
                    kind,
                    None,
                    &Json::Null,
                    &mut Causes::default(),
                    &rng,
                    Some(&mut batch),
                )
                .map_err(|f| crate::platform::StorageError::Backend(f.reason))?;
                let id = batch[0].event_id.clone();
                r.agent_visible(&id)
                    .map_err(|f| crate::platform::StorageError::Backend(f.reason))
            })
            .unwrap()
        };
        assert!(raise("member_joined"), "a group the agent sees");
        node.tx(|tx| {
            tx.execute(
                "UPDATE groups SET hidden = 1 WHERE group_id = ?",
                &[SqlValue::Text(group.clone())],
            )
            .map(drop)
        })
        .unwrap();
        assert!(!raise("member_left"), "hidden from the agent");
    }
}
