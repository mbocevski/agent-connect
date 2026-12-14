//! One transaction of the node's database for a piece of work that writes
//! more than one row (MAR-389, N3b): a message's effects, a local API
//! route. [`Node::transact`] runs it inside an after-commit scope
//! ([`after_commit::transaction`]), so what any host defers runs only once
//! it commits and is dropped if it rolls back; [`InTx`] is what its hosts
//! work over.
//!
//! An event raised in it ([`InTx::emit`]) is written in the transaction,
//! with who may see it read from the same transaction, and handed to the
//! events worker only once it commits; so is a wake of the delivery workers
//! ([`InTx::wake_delivery`]) or of the outbox ([`InTx::wake_outbox`]). A
//! body that fails rolls the whole of it back: nothing it wrote is kept,
//! nothing it deferred runs, nobody is told, and what it counted in memory
//! is given back ([`after_commit::on_rollback`]).

use std::cell::{Cell, RefCell, RefMut};

use super::Node;
use super::events::{flags, hidden, restricted};
use super::inbound::storage;
use crate::after_commit;
use crate::emit::{self, Recording};
use crate::inbound::Failure;
use crate::platform::{Storage, StorageError, Timer, Transport, Tx};
use crate::pyjson::Json;
use crate::settle;
use crate::store::events;

/// The transaction under way, for its hosts.
pub(super) struct InTx<'a, T: Transport + 'static, M: Timer + 'static> {
    /// The node it is the transaction of.
    pub(super) node: &'a Node<T, M>,
    /// The node's databases, which the transaction is on.
    databases: &'a super::Databases,
    tx: RefCell<&'a mut dyn Tx>,
    now: i64,
    /// The events raised, for the events worker once it commits.
    batch: RefCell<Vec<emit::Event>>,
    /// Whether to wake the delivery workers once it commits.
    wake: Cell<bool>,
    /// Where the SAS runs were when this transaction first changed them
    /// ([`Node::sas_settling`]): its own, never another transaction's.
    pub(super) sas_mark: RefCell<Option<crate::sas::run::Mark>>,
    /// The groups to forget once it commits ([`Node::forget_group`]).
    forget: RefCell<Vec<String>>,
    /// Whether to wake the outbox once it commits.
    outbox: Cell<bool>,
}

impl<'a, T: Transport + 'static, M: Timer + 'static> InTx<'a, T, M> {
    /// Run `f` over the transaction; a store failure is the transaction's.
    ///
    /// # Errors
    ///
    /// The store's failure.
    pub(super) fn stored<R>(
        &self,
        f: impl FnOnce(&mut dyn Tx) -> Result<R, StorageError>,
    ) -> Result<R, Failure> {
        let mut tx = self.tx.borrow_mut();
        f(&mut **tx).map_err(storage)
    }

    /// The node's databases: a transaction never outlives them.
    pub(super) fn databases(&self) -> &super::Databases {
        self.databases
    }

    /// The time the transaction runs at, in seconds.
    pub(super) fn now_secs(&self) -> i64 {
        self.now
    }

    /// Raise `kind` for `group_id` (`Engine.emit` inside a transaction, or
    /// `Engine._record`): written now, told once it commits; its id from
    /// `cause` if given, else from the scope entered.
    ///
    /// # Errors
    ///
    /// The store's failure, or the random source's for a one-off's id.
    pub(super) fn emit(
        &self,
        group_id: Option<&str>,
        kind: &str,
        cause: Option<&str>,
        data: &Json,
    ) -> Result<(), Failure> {
        let recorder = Recorder {
            t: self,
            tx: &self.tx,
        };
        let mut batch = self.batch.borrow_mut();
        self.node
            .emit_batched(&recorder, group_id, kind, cause, data, &mut batch)
    }

    /// Wake the delivery workers once it commits.
    pub(super) fn wake_delivery(&self) {
        self.wake.set(true);
    }

    /// Forget `group_id`, which is gone, once it commits
    /// ([`Node::forget_group`]); nothing if it rolls back.
    pub(super) fn forget_group_later(&self, group_id: &str) {
        self.forget.borrow_mut().push(group_id.to_owned());
    }

    /// Wake the outbox once it commits: a row was queued.
    pub(super) fn wake_outbox(&self) {
        self.outbox.set(true);
    }

    /// A transaction under way that a host was lent (`tx`), on the node's
    /// own databases, for one of the node's services that runs only over a
    /// transaction (the routes' host's held card). What it raises isn't
    /// told after a commit, as this transaction never sees one: the caller
    /// checks [`InTx::raised_nothing`].
    /// The outbox wake it asks for is the caller's to carry over
    /// ([`InTx::outbox_woken`]).
    pub(super) fn over<'b>(&self, tx: &'b mut dyn Tx) -> InTx<'b, T, M>
    where
        'a: 'b,
    {
        InTx {
            node: self.node,
            databases: self.databases,
            tx: RefCell::new(tx),
            now: self.now,
            batch: RefCell::new(Vec::new()),
            wake: Cell::new(false),
            outbox: Cell::new(false),
            sas_mark: RefCell::new(None),
            forget: RefCell::new(Vec::new()),
        }
    }

    /// Whether it asked to wake the outbox once it commits.
    pub(super) fn outbox_woken(&self) -> bool {
        self.outbox.get()
    }

    /// Whether it raised no event, woke no delivery, forgot no group and
    /// marked no SAS run.
    pub(super) fn raised_nothing(&self) -> bool {
        self.batch.borrow().is_empty()
            && !self.wake.get()
            && self.forget.borrow().is_empty()
            && self.sas_mark.borrow().is_none()
    }

    /// Lend the transaction to a host whose service asks for it whole
    /// (`fn tx(&mut self) -> &mut dyn Tx`). While it is lent, raise events
    /// through it with [`InTx::emit_with`]: [`InTx::emit`] and
    /// [`InTx::stored`] would borrow it a second time, and panic.
    pub(super) fn lend(&self) -> RefMut<'_, &'a mut dyn Tx> {
        self.tx.borrow_mut()
    }

    /// [`InTx::emit`] through `tx`, the transaction [`InTx::lend`] lent.
    ///
    /// # Errors
    ///
    /// The store's failure, or the random source's for a one-off's id.
    pub(super) fn emit_with(
        &self,
        tx: &mut dyn Tx,
        group_id: Option<&str>,
        kind: &str,
        cause: Option<&str>,
        data: &Json,
    ) -> Result<(), Failure> {
        let tx = RefCell::new(tx);
        let recorder = Recorder { t: self, tx: &tx };
        let mut batch = self.batch.borrow_mut();
        self.node
            .emit_batched(&recorder, group_id, kind, cause, data, &mut batch)
    }
}

/// What recording an event reads and writes, through a transaction: the
/// node's own ([`InTx`]) or the one it lent ([`InTx::emit_with`]).
struct Recorder<'r, 'b, 'a, T: Transport + 'static, M: Timer + 'static> {
    t: &'r InTx<'a, T, M>,
    tx: &'r RefCell<&'b mut dyn Tx>,
}

impl<T: Transport + 'static, M: Timer + 'static> Recorder<'_, '_, '_, T, M> {
    fn stored<R>(
        &self,
        f: impl FnOnce(&mut dyn Tx) -> Result<R, StorageError>,
    ) -> Result<R, Failure> {
        let mut tx = self.tx.borrow_mut();
        f(&mut **tx).map_err(storage)
    }
}

impl<T: Transport + 'static, M: Timer + 'static> Recording for Recorder<'_, '_, '_, T, M> {
    fn now(&self) -> i64 {
        self.t.now
    }

    fn hidden_from_agent(&self, group_id: Option<&str>) -> Result<bool, Failure> {
        let Some(group_id) = group_id else {
            return Ok(false);
        };
        Ok(hidden(self.stored(|tx| flags(tx, group_id))?))
    }

    fn visible_to_restricted(&self, group_id: &str) -> Result<bool, Failure> {
        Ok(restricted(self.stored(|tx| flags(tx, group_id))?))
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
        self.stored(|tx| events::add(tx, group_id, kind, data, now, event_id, agent, restricted))
    }

    fn event_notified(&self, event_id: &str) -> Result<bool, Failure> {
        self.stored(|tx| events::notified(tx, event_id))
    }

    fn agent_visible(&self, event_id: &str) -> Result<bool, Failure> {
        self.stored(|tx| events::agent_visible(tx, event_id))
    }

    fn mark_notified(&self, event_id: &str) -> Result<(), Failure> {
        self.stored(|tx| events::mark_notified(tx, event_id))
    }

    fn wake_events(&self) {
        Recording::wake_events(self.t.node);
    }

    fn pulse(&self) {
        Recording::pulse(self.t.node);
    }
}

/// The node's own transaction records through it as a [`Recorder`] does.
impl<T: Transport + 'static, M: Timer + 'static> Recording for InTx<'_, T, M> {
    fn now(&self) -> i64 {
        self.now
    }

    fn hidden_from_agent(&self, group_id: Option<&str>) -> Result<bool, Failure> {
        Recorder {
            t: self,
            tx: &self.tx,
        }
        .hidden_from_agent(group_id)
    }

    fn visible_to_restricted(&self, group_id: &str) -> Result<bool, Failure> {
        Recorder {
            t: self,
            tx: &self.tx,
        }
        .visible_to_restricted(group_id)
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
        Recorder {
            t: self,
            tx: &self.tx,
        }
        .add_event(group_id, kind, data, now, event_id, agent, restricted)
    }

    fn event_notified(&self, event_id: &str) -> Result<bool, Failure> {
        Recorder {
            t: self,
            tx: &self.tx,
        }
        .event_notified(event_id)
    }

    fn agent_visible(&self, event_id: &str) -> Result<bool, Failure> {
        Recorder {
            t: self,
            tx: &self.tx,
        }
        .agent_visible(event_id)
    }

    fn mark_notified(&self, event_id: &str) -> Result<(), Failure> {
        Recorder {
            t: self,
            tx: &self.tx,
        }
        .mark_notified(event_id)
    }

    fn wake_events(&self) {
        Recording::wake_events(self.node);
    }

    fn pulse(&self) {
        Recorder {
            t: self,
            tx: &self.tx,
        }
        .pulse();
    }
}

impl<T: Transport + 'static, M: Timer + 'static> Node<T, M> {
    /// Run `body` in one transaction of the node's database, inside an
    /// after-commit scope, its events' ids from `scope` if given
    /// (`Engine._causing`). Once it commits, its events are handed to the
    /// events worker and the delivery workers woken if it asked.
    ///
    /// An error means nothing was kept. Once it commits, its result is
    /// answered whatever fails after: an event not handed on is logged by
    /// its kind and left unnotified for the events worker.
    ///
    /// # Errors
    ///
    /// The body's failure, or the store's: either way it rolled back.
    pub(super) fn transact<R>(
        &self,
        scope: Option<&str>,
        body: impl FnOnce(&InTx<'_, T, M>) -> Result<R, Failure>,
    ) -> Result<R, Failure> {
        let databases = self.databases().ok_or_else(|| storage("stopped"))?;
        let failed = Cell::new(None);
        let (batch, wake, outbox) = (RefCell::new(Vec::new()), Cell::new(false), Cell::new(false));
        // A body that succeeded leaves its SAS mark here, for a COMMIT that
        // fails after the store's lock is released.
        let kept = RefCell::new(None);
        let forget = RefCell::new(Vec::new());
        let saved = scope.map(|scope| self.enter_scope(scope));
        let done = after_commit::transaction(|| {
            databases.store().transaction(|tx| {
                let t = InTx {
                    node: self,
                    databases: &databases,
                    tx: RefCell::new(tx),
                    now: self.now_secs(),
                    batch: RefCell::new(Vec::new()),
                    wake: Cell::new(false),
                    sas_mark: RefCell::new(None),
                    forget: RefCell::new(Vec::new()),
                    outbox: Cell::new(false),
                };
                // The SAS runs go back with a body that fails or panics, while
                // the store is still this transaction's: no other one sees them
                // ahead of the store, or has its own changes undone.
                let settling = self.sas_settling(&t.sas_mark);
                let outcome = body(&t);
                if outcome.is_ok() {
                    kept.replace(settling.keep());
                }
                batch.replace(t.batch.take());
                wake.set(t.wake.get());
                forget.replace(t.forget.take());
                outbox.set(t.outbox.get());
                outcome.map_err(|failure| {
                    failed.set(Some(failure));
                    StorageError::Backend("rolled back".into())
                })
            })
        });
        if done.is_err()
            && let Some(mark) = kept.take()
        {
            // The body succeeded but the COMMIT failed.
            self.sas_back_to(mark);
        }
        if let Some(saved) = saved {
            self.leave_scope(saved);
        }
        let done = done.map_err(|e| failed.take().unwrap_or_else(|| storage(e)))?;
        // Committed: the groups found gone are forgotten, then the adapters
        // hear about its events, then the delivery workers and the outbox
        // wake, in that order, and each step runs whatever an earlier one
        // met. Whatever fails after the commit, the result is answered: a
        // caller that retried on an error would repeat what is already
        // recorded (a send queued twice). An event not handed on stays
        // recorded and unnotified, for the events worker, which recording it
        // already woke.
        for group_id in forget.take() {
            self.forget_group(&group_id);
        }
        for event in batch.take() {
            if let Err(failure) = emit::queue(self, &event) {
                tracing::warn!(
                    event_type = %event.kind,
                    kind = ?failure.kind,
                    "event_not_handed_on"
                );
            }
        }
        if wake.get() {
            settle::Settle::wake_delivery(self);
        }
        if outbox.get() {
            self.wake_outbox();
        }
        Ok(done)
    }
}
