//! One transaction of the node's database for a piece of work that writes
//! more than one row: a message's effects, a local API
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
use std::panic::{AssertUnwindSafe, catch_unwind, resume_unwind};

use super::Node;
use super::events::{flags, hidden, restricted};
use super::inbound::{Reading, storage};
use crate::after_commit;
use crate::emit::{self, Recording};
use crate::inbound::Failure;
use crate::platform::{Storage, StorageError, Timer, Transport, Tx};
use crate::pyjson::Json;
use crate::settle;
use crate::store::events;

/// What of a group to forget once a transaction commits.
#[derive(Clone, Copy, Debug)]
enum Forget {
    /// The whole group: it is gone ([`Node::forget_group`]).
    Group,
    /// Its safety state alone ([`Node::forget_safety`]): it was joined
    /// again, and the core's state is the new membership's; or a mismatch's
    /// hand-over still needs that state.
    Safety,
}

/// The transaction under way, for its hosts.
pub(super) struct InTx<'a, T: Transport + 'static, M: Timer + 'static> {
    /// The node it is the transaction of.
    pub(super) node: &'a Node<T, M>,
    /// The node's databases, which the transaction is on.
    databases: &'a super::Databases,
    tx: RefCell<&'a mut dyn Tx>,
    at: Reading,
    /// The events raised, for the events worker once it commits.
    batch: RefCell<Vec<emit::Event>>,
    /// Whether to wake the delivery workers once it commits.
    wake: Cell<bool>,
    /// The groups whose delivery workers read from the start once it
    /// commits: an older row of theirs turned pending.
    rewind: RefCell<Vec<String>>,
    /// Where the SAS runs were when this transaction first changed them
    /// ([`Node::sas_settling`]): its own, never another transaction's.
    pub(super) sas_mark: RefCell<Option<crate::sas::run::Mark>>,
    /// The groups to forget once it commits: wholly, gone ([`Node::forget_group`]),
    /// or their safety state alone, rejoined ([`Node::forget_safety`]).
    forget: RefCell<Vec<(String, Forget)>>,
    /// The secrets to delete once it commits (`_forget_secret`).
    secrets: RefCell<Vec<String>>,
    /// Whether to wake the outbox once it commits.
    outbox: Cell<bool>,
    /// The path whose `after_tx` failpoint is passed once it commits
    /// ([`InTx::failpoints`]).
    #[cfg(any(test, feature = "testing"))]
    pub(super) after_tx: RefCell<Option<String>>,
    /// For each open step ([`InTx::step`]), innermost last, where the SAS
    /// runs were when it first changed them ([`Node::with_runs`]): `None`
    /// until it does.
    pub(super) step_runs: RefCell<Vec<Option<crate::sas::run::Mark>>>,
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
        self.at.now
    }

    /// [`InTx::now_secs`], with how long the node had run then.
    pub(super) fn reading(&self) -> Reading {
        self.at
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

    /// Wake the delivery workers once it commits, and have `group_id`'s read
    /// from the start: a row older than some they took turned pending.
    /// Nothing if it rolls back.
    pub(super) fn rewind_delivery(&self, group_id: &str) {
        self.rewind.borrow_mut().push(group_id.to_owned());
        self.wake_delivery();
    }

    /// Forget `group_id`, which is gone, once it commits
    /// ([`Node::forget_group`]); nothing if it rolls back.
    pub(super) fn forget_group_later(&self, group_id: &str) {
        self.forget
            .borrow_mut()
            .push((group_id.to_owned(), Forget::Group));
    }

    /// Note the core state of each group forgotten as still to erase, in
    /// this transaction ([`super::erase`]).
    fn note_forgotten(&self) -> Result<(), Failure> {
        for (group_id, what) in self.forget.borrow().iter() {
            if matches!(what, Forget::Group) {
                self.stored(|tx| super::erase::note(tx, group_id, true))?;
            }
        }
        Ok(())
    }

    /// Forget `group_id`'s safety state once it commits
    /// ([`Node::forget_safety`]), its core state kept.
    pub(super) fn forget_safety_later(&self, group_id: &str) {
        self.forget
            .borrow_mut()
            .push((group_id.to_owned(), Forget::Safety));
    }

    /// Delete the secret `name` once it commits (`_defer(_forget_secret)`):
    /// a join's or an invite's that ended. Nothing if it rolls back.
    pub(super) fn forget_secret_later(&self, name: &str) {
        self.secrets.borrow_mut().push(name.to_owned());
    }

    /// Wake the outbox once it commits: a row was queued.
    pub(super) fn wake_outbox(&self) {
        self.outbox.set(true);
    }

    /// A transaction under way that a host was lent (`tx`), on the node's
    /// own `databases`, seen as an `InTx` of its own `at` then: for one of
    /// the node's services that runs only over a transaction (the routes'
    /// host's held card, a knock's refresh). What it raises isn't told after
    /// a commit, as this transaction never sees one: the caller checks
    /// [`InTx::raised_nothing`], and carries over the outbox wake it asks
    /// for ([`InTx::outbox_woken`]) or refuses it.
    pub(super) fn lent_to<'b>(
        node: &'b Node<T, M>,
        databases: &'b super::Databases,
        at: Reading,
        tx: &'b mut dyn Tx,
    ) -> InTx<'b, T, M> {
        InTx {
            node,
            databases,
            tx: RefCell::new(tx),
            at,
            batch: RefCell::new(Vec::new()),
            wake: Cell::new(false),
            rewind: RefCell::new(Vec::new()),
            outbox: Cell::new(false),
            sas_mark: RefCell::new(None),
            forget: RefCell::new(Vec::new()),
            secrets: RefCell::new(Vec::new()),
            #[cfg(any(test, feature = "testing"))]
            after_tx: RefCell::new(None),
            step_runs: RefCell::new(Vec::new()),
        }
    }

    /// The transaction this one lent out (`tx`), as an `InTx` of its own
    /// ([`InTx::lent_to`]) at this one's time.
    pub(super) fn over<'b>(&self, tx: &'b mut dyn Tx) -> InTx<'b, T, M>
    where
        'a: 'b,
    {
        InTx::lent_to(self.node, self.databases, self.at, tx)
    }

    /// The events it recorded, taken: for a caller that tells them after
    /// its own commit, as this transaction never sees one.
    pub(super) fn take_events(&self) -> Vec<emit::Event> {
        std::mem::take(&mut *self.batch.borrow_mut())
    }

    /// Whether it asked to wake the outbox once it commits.
    pub(super) fn outbox_woken(&self) -> bool {
        self.outbox.get()
    }

    /// Whether it raised no event, woke no delivery, forgot no group or
    /// secret and marked no SAS run.
    pub(super) fn raised_nothing(&self) -> bool {
        self.batch.borrow().is_empty()
            && !self.wake.get()
            && self.rewind.borrow().is_empty()
            && self.forget.borrow().is_empty()
            && self.secrets.borrow().is_empty()
            && self.sas_mark.borrow().is_none()
    }

    /// Lend the transaction to a host whose service asks for it whole
    /// (`fn tx(&mut self) -> &mut dyn Tx`). While it is lent, raise events
    /// through it with [`InTx::emit_with`]: [`InTx::emit`] and
    /// [`InTx::stored`] would borrow it a second time, and panic.
    pub(super) fn lend(&self) -> RefMut<'_, &'a mut dyn Tx> {
        self.tx.borrow_mut()
    }

    /// Run `f` as one step of the transaction (a savepoint): if it fails,
    /// nothing of it is kept, even if the caller goes on and commits. Its
    /// writes roll back, and so does all it deferred to the commit
    /// ([`Deferred`]): the events it raised aren't told, the groups it
    /// asked to forget aren't forgotten, the wakes it asked for aren't
    /// rung, and the SAS runs it changed are put back. What it queued with
    /// [`after_commit::after_commit`] never runs, and what it queued with
    /// [`after_commit::on_rollback`] runs at once. Steps nest.
    ///
    /// A step that panics keeps nothing either: it is given back as one
    /// that failed, then the panic goes on, so a caller that catches it
    /// inside the transaction and commits keeps nothing of the step.
    ///
    /// # Errors
    ///
    /// `f`'s failure, or the savepoint's.
    pub(super) fn step<R>(&self, f: impl FnOnce() -> Result<R, Failure>) -> Result<R, Failure> {
        let at = Deferred::of(self);
        self.step_runs.borrow_mut().push(None);
        let mut panicked = None;
        let out = crate::store::borrowed_savepoint(
            |op| op(&mut **self.lend()),
            || match catch_unwind(AssertUnwindSafe(f)) {
                Ok(out) => out.map_err(Stepped),
                Err(panic) => {
                    panicked = Some(panic);
                    Err(Stepped(storage("panicked")))
                }
            },
        )
        .map_err(|Stepped(f)| f);
        let runs = self.step_runs.borrow_mut().pop().flatten();
        if out.is_err() {
            at.give_back(self, runs);
        }
        if let Some(panic) = panicked {
            resume_unwind(panic);
        }
        out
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

/// Where each thing a transaction defers to its commit stood when a step
/// began ([`InTx::step`]), to give back what the step added if it fails.
struct Deferred {
    raised: usize,
    wake: bool,
    rewind: usize,
    outbox: bool,
    forget: usize,
    secrets: usize,
    sas_marked: bool,
}

impl Deferred {
    fn of<T: Transport + 'static, M: Timer + 'static>(t: &InTx<'_, T, M>) -> Self {
        // Every field is named, so one added to `InTx` doesn't compile here
        // until it says whether a failed step gives it back.
        let InTx {
            node: _,
            databases: _,
            tx: _,
            at: _,
            batch,
            wake,
            rewind,
            sas_mark,
            forget,
            secrets,
            outbox,
            #[cfg(any(test, feature = "testing"))]
                after_tx: _, // the body's end sets it, past every step
            step_runs: _, // the step's own slot: given back by `give_back`
        } = t;
        Self {
            raised: batch.borrow().len(),
            wake: wake.get(),
            rewind: rewind.borrow().len(),
            outbox: outbox.get(),
            forget: forget.borrow().len(),
            secrets: secrets.borrow().len(),
            sas_marked: sas_mark.borrow().is_some(),
        }
    }

    /// Give back what a failed step added; `runs`: where the SAS runs were
    /// when it first changed them, if it did.
    fn give_back<T: Transport + 'static, M: Timer + 'static>(
        self,
        t: &InTx<'_, T, M>,
        runs: Option<crate::sas::run::Mark>,
    ) {
        t.batch.borrow_mut().truncate(self.raised);
        t.wake.set(self.wake);
        t.rewind.borrow_mut().truncate(self.rewind);
        t.outbox.set(self.outbox);
        t.forget.borrow_mut().truncate(self.forget);
        t.secrets.borrow_mut().truncate(self.secrets);
        if let Some(mark) = runs {
            t.node.sas_back_to(mark);
        }
        if !self.sas_marked {
            *t.sas_mark.borrow_mut() = None;
        }
    }
}

/// A step's failure ([`InTx::step`]), so its savepoint can report its own
/// as the store's.
struct Stepped(Failure);

impl From<StorageError> for Stepped {
    fn from(e: StorageError) -> Self {
        Self(storage(e))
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
        self.t.at.now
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
        self.at.now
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
        scope: Option<&emit::Scope>,
        body: impl FnOnce(&InTx<'_, T, M>) -> Result<R, Failure>,
    ) -> Result<R, Failure> {
        let databases = self.databases().ok_or_else(|| storage("stopped"))?;
        let failed = Cell::new(None);
        let (batch, wake, outbox) = (RefCell::new(Vec::new()), Cell::new(false), Cell::new(false));
        // A body that succeeded leaves its SAS mark here, for a COMMIT that
        // fails after the store's lock is released.
        let kept = RefCell::new(None);
        let rewind = RefCell::new(Vec::new());
        let forget = RefCell::new(Vec::new());
        let secrets = RefCell::new(Vec::new());
        #[cfg(any(test, feature = "testing"))]
        let after_tx = RefCell::new(None);
        let causing = scope.map(emit::causing);
        let done = after_commit::transaction(|| {
            databases.store().transaction(|tx| {
                let t = InTx {
                    node: self,
                    databases: &databases,
                    tx: RefCell::new(tx),
                    at: self.reading(),
                    batch: RefCell::new(Vec::new()),
                    wake: Cell::new(false),
                    rewind: RefCell::new(Vec::new()),
                    sas_mark: RefCell::new(None),
                    forget: RefCell::new(Vec::new()),
                    secrets: RefCell::new(Vec::new()),
                    outbox: Cell::new(false),
                    #[cfg(any(test, feature = "testing"))]
                    after_tx: RefCell::new(None),
                    step_runs: RefCell::new(Vec::new()),
                };
                // The SAS runs go back with a body that fails or panics, while
                // the store is still this transaction's: no other one sees them
                // ahead of the store, or has its own changes undone.
                let settling = self.sas_settling(&t.sas_mark);
                let outcome = body(&t).and_then(|done| {
                    t.note_forgotten()?;
                    Ok(done)
                });
                if outcome.is_ok() {
                    kept.replace(settling.keep());
                }
                batch.replace(t.batch.take());
                wake.set(t.wake.get());
                rewind.replace(t.rewind.take());
                forget.replace(t.forget.take());
                secrets.replace(t.secrets.take());
                outbox.set(t.outbox.get());
                #[cfg(any(test, feature = "testing"))]
                after_tx.replace(t.after_tx.take());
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
        drop(causing);
        let done = done.map_err(|e| failed.take().unwrap_or_else(|| storage(e)))?;
        // A crash there ends it here; a failure is the caller's, once what
        // follows the commit has run, as nothing between the two can fail.
        #[cfg(any(test, feature = "testing"))]
        let failed_after = after_tx
            .take()
            .map_or(Ok(()), |path| self.failpoint(&path, "after_tx"));
        // Committed: the groups found gone are forgotten, then the adapters
        // hear about its events, then the delivery workers and the outbox
        // wake, in that order, and each step runs whatever an earlier one
        // met. Whatever fails after the commit, the result is answered: a
        // caller that retried on an error would repeat what is already
        // recorded (a send queued twice). An event not handed on stays
        // recorded and unnotified, for the events worker, which recording it
        // already woke.
        for (group_id, what) in forget.take() {
            match what {
                Forget::Group => self.forget_group(&group_id),
                Forget::Safety => self.forget_safety(&group_id),
            }
        }
        // A secret the keystore can't delete now is kept for housekeeping
        // (`forget_secret`); one whose keeping fails too is logged.
        for name in secrets.take() {
            if let Err(e) = self.forget_secret(&name) {
                // The kind only: the name says whose join it was.
                let error = match e {
                    crate::groups::GroupError::Corrupt(_) => "Corrupt",
                    _ => "StorageError",
                };
                tracing::warn!(error, "secret_not_forgotten");
            }
        }
        for event in batch.take() {
            if let Err(failure) = emit::queue(self, &event) {
                tracing::warn!(
                    r#type = %event.kind,
                    kind = ?failure.kind,
                    "event_not_handed_on"
                );
            }
        }
        // Before the wake: a worker it starts reads from the start.
        for group_id in rewind.take() {
            self.adapters.cursors.rewind(&group_id);
        }
        if wake.get() {
            settle::Settle::wake_delivery(self);
        }
        if outbox.get() {
            self.wake_outbox();
        }
        #[cfg(any(test, feature = "testing"))]
        failed_after?;
        Ok(done)
    }
}

/// Re-read `group_id`'s members, policy and epoch from the core into the
/// store (`groups::refresh`), and keep its floor row and its creator
/// (`Engine._refresh`), in `tx`, a transaction a knock host was lent: the
/// groups' host over it ([`super::groups::GroupsHost`]). A seam it
/// reaches is that port's wait (`StorageError::NotPorted`). A refusal, by
/// the core or the groups, fails alone (`StorageError::Corrupt`, which no
/// retry passes); only a failure that may pass is retried. A refresh that
/// raised an event, woke something, forgot a group or marked a SAS run
/// fails alone too, rather than lose what only a node transaction tells
/// after its commit: a knock's new group raises none.
///
/// # Errors
///
/// The store's or the core's, as the store's; a seam's wait.
pub(super) fn refresh_in<T: Transport + 'static, M: Timer + 'static>(
    node: &Node<T, M>,
    tx: &mut dyn Tx,
    group_id: &str,
) -> Result<(), StorageError> {
    let databases = node
        .databases()
        .ok_or_else(|| StorageError::Backend("stopped".into()))?;
    let t = InTx::lent_to(node, &databases, node.reading(), tx);
    let host = super::groups::GroupsHost::new(&t);
    let refreshed = crate::groups::refresh(&host, group_id);
    if let Some(port) = host.seam() {
        return Err(StorageError::NotPorted(port));
    }
    if refreshed.is_ok() {
        super::groups::keep_floor_and_creator(&t, &host, group_id).map_err(lent_failure)?;
    }
    refresh_answer(&t, group_id, refreshed)
}

/// A failure over a lent transaction, as the store's: one that would be
/// the same on every try fails alone, as a store row no retry can read
/// does; anything else may pass, and is retried.
fn lent_failure(failure: crate::inbound::Failure) -> StorageError {
    if failure.kind == crate::inbound::Kind::Fails {
        StorageError::Corrupt(format!("refresh refused: {}", failure.reason))
    } else {
        StorageError::Backend(failure.reason)
    }
}

/// What a knock's refresh over a lent transaction (`t`) answers: its
/// refusal fails alone, a failure that may pass is retried, and a refresh
/// that raised anything only a node transaction tells after its commit
/// (an event, a delivery or outbox wake, a group to forget, a SAS mark)
/// fails alone rather than lose it, as nobody carries it over.
fn refresh_answer<T: Transport + 'static, M: Timer + 'static>(
    t: &InTx<'_, T, M>,
    group_id: &str,
    refreshed: Result<(), crate::groups::GroupError>,
) -> Result<(), StorageError> {
    match refreshed {
        Ok(()) if t.raised_nothing() && !t.outbox_woken() => Ok(()),
        // It would raise the same on every try: never retried.
        Ok(()) => Err(StorageError::Corrupt(
            "a knock's refresh raised what only a node transaction tells".into(),
        )),
        // The groups' own reading: a refusal (the core's, or the groups')
        // or a row that doesn't read fails alone.
        Err(e) => Err(lent_failure(super::groups::group_failure(
            None, group_id, e,
        ))),
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::{InTx, refresh_answer, refresh_in};
    use crate::node::test_support::node;
    use crate::platform::{SqlValue, Storage as _, StorageError};

    /// A knock's refresh in a transaction it was lent: the group's members
    /// read from the core into the store; a group the core doesn't hold is
    /// a refusal, which fails alone and is never retried; an epoch the store
    /// saw differently from the core's is read from the core again; a store
    /// failure on the way may pass, and is retried; a node that stopped
    /// answers for another try.
    #[tokio::test]
    async fn a_lent_refresh_reads_the_core_or_waits_for_its_port() {
        let (_dir, node, group) = node();
        let node = Arc::new(node);
        let store = node.databases().unwrap();
        let refreshed = store
            .store()
            .transaction(|tx| refresh_in(&node, tx, &group));
        assert_eq!(refreshed, Ok(()));
        let unknown = agentconnect_core::encoding::b64(&[7; 16]);
        let gone = store
            .store()
            .transaction(|tx| refresh_in(&node, tx, &unknown));
        assert!(
            matches!(gone, Err(StorageError::Corrupt(ref why)) if why.starts_with("refresh refused")),
            "a group the core doesn't hold fails alone: {gone:?}"
        );
        store
            .store()
            .transaction(|tx| {
                tx.execute(
                    "UPDATE groups SET epoch = 5 WHERE group_id = ?",
                    &[SqlValue::Text(group.clone())],
                )
                .map(drop)
            })
            .unwrap();
        let reread = store
            .store()
            .transaction(|tx| refresh_in(&node, tx, &group));
        assert_eq!(reread, Ok(()));
        assert_ne!(
            crate::node::test_support::query(
                &node,
                &format!("SELECT epoch FROM groups WHERE group_id = '{group}'")
            ),
            [[SqlValue::Integer(5)]],
            "the core's epoch, read again"
        );
        // A store failure may pass: retried, never failed alone.
        let failing = store.store().transaction(|tx| {
            tx.execute(
                "UPDATE groups SET epoch = 0 WHERE group_id = ?",
                &[SqlValue::Text(group.clone())],
            )?;
            tx.execute("DROP TABLE members", &[])?;
            Ok(refresh_in(&node, tx, &group))
        });
        assert!(
            matches!(failing, Ok(Err(StorageError::Backend(_)))),
            "retried: {failing:?}"
        );
        node.stop().await;
        let stopped = store
            .store()
            .transaction(|tx| refresh_in(&node, tx, &group));
        assert!(matches!(stopped, Err(StorageError::Backend(ref why)) if why == "stopped"));
    }

    /// A knock's refresh keeps the new group's creator, which a later rejoin
    /// is checked against (SPEC 9.1), and gives it a floor row nobody holds,
    /// as the Python's `_refresh` does. A creator kept already stays.
    #[tokio::test]
    async fn a_lent_refresh_keeps_the_creator_and_a_floor_row() {
        let (_dir, node, group) = node();
        let node = Arc::new(node);
        let store = node.databases().unwrap();
        let key = SqlValue::Text(format!("group_creator/{group}"));
        let refresh = |setup: &str, params: &[SqlValue]| {
            store
                .store()
                .transaction(|tx| {
                    tx.execute(setup, params)?;
                    tx.execute("DELETE FROM floor_state", &[])?;
                    refresh_in(&node, tx, &group)?;
                    Ok((
                        tx.query(
                            "SELECT value FROM kv WHERE key = ?",
                            std::slice::from_ref(&key),
                        )?,
                        tx.query("SELECT holder FROM floor_state", &[])?,
                    ))
                })
                .unwrap()
        };
        let created_by = {
            let client = store.client().lock().unwrap();
            let gid = agentconnect_core::encoding::b64_decode(&group, "group_id").unwrap();
            let held = client.load_group(&gid).unwrap().unwrap();
            held.meta().unwrap().created_by
        };
        let (creator, floor) = refresh("DELETE FROM kv WHERE key = ?", std::slice::from_ref(&key));
        assert_eq!(creator, [[SqlValue::Text(created_by)]]);
        assert_eq!(floor, [[SqlValue::Null]]);
        let kept = SqlValue::Text("ac:v0:recorded-before".into());
        let (creator, _) = refresh(
            "INSERT OR REPLACE INTO kv (key, value) VALUES (?, ?)",
            &[key.clone(), kept.clone()],
        );
        assert_eq!(creator, [[kept]]);
    }

    /// A knock's refresh over a lent transaction answers Ok only while that
    /// transaction raised nothing: a delivery wake, or an outbox wake nobody
    /// carries over, fails it alone rather than be lost.
    #[tokio::test]
    async fn a_lent_refresh_that_raised_anything_fails_alone() {
        let (_dir, node, group) = node();
        let databases = node.databases().unwrap();
        node.tx(|tx| {
            let quiet = InTx::lent_to(&node, &databases, node.reading(), &mut *tx);
            assert_eq!(refresh_answer(&quiet, &group, Ok(())), Ok(()));
            quiet.wake_delivery();
            assert!(matches!(
                refresh_answer(&quiet, &group, Ok(())),
                Err(StorageError::Corrupt(_))
            ));
            Ok(())
        })
        .unwrap();
        node.tx(|tx| {
            let queued = InTx::lent_to(&node, &databases, node.reading(), &mut *tx);
            queued.wake_outbox();
            assert!(matches!(
                refresh_answer(&queued, &group, Ok(())),
                Err(StorageError::Corrupt(_))
            ));
            Ok(())
        })
        .unwrap();
    }
}

/// What a failed step ([`InTx::step`]) keeps and gives back.
#[cfg(test)]
pub(super) mod step_tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::*;
    use crate::node::test_support::{Native, end_groups, node, query};
    use crate::platform::{NativeTransport, SqlValue, TokioTimer};

    fn raise(
        t: &InTx<'_, NativeTransport, TokioTimer>,
        group: &str,
        n: i64,
    ) -> Result<(), Failure> {
        t.emit(
            Some(group),
            "step_probe",
            Some(&format!("probe/{n}")),
            &Json::Object(vec![("n".into(), Json::Number(n.into()))]),
        )
    }

    /// The probe events recorded, by their `n`, in order.
    fn recorded(node: &Native) -> Vec<SqlValue> {
        query(
            node,
            "SELECT json_extract(data, '$.n') FROM events WHERE type = 'step_probe' ORDER BY seq",
        )
        .into_iter()
        .map(|mut row| row.remove(0))
        .collect()
    }

    fn told(t: &InTx<'_, NativeTransport, TokioTimer>) -> Vec<String> {
        t.batch
            .borrow()
            .iter()
            .map(|e| e.event_id.clone())
            .collect()
    }

    fn failed() -> Failure {
        storage("the step fails")
    }

    /// A step that fails keeps none of the events raised in it, while those
    /// raised before it, and after it, are recorded and told once the
    /// transaction commits.
    #[test]
    fn a_failed_step_drops_its_events_and_keeps_the_ones_around_it() {
        let (_dir, node, group) = node();
        node.transact(Some(&scope("probe")), |t| {
            raise(t, &group, 1)?;
            let before = told(t);
            let out: Result<(), Failure> = t.step(|| {
                raise(t, &group, 2)?;
                Err(failed())
            });
            assert!(out.is_err());
            assert_eq!(told(t), before, "only what came before is told");
            raise(t, &group, 3)?;
            assert_eq!(told(t).len(), 2);
            Ok(())
        })
        .unwrap();
        assert_eq!(
            recorded(&node),
            [SqlValue::Integer(1), SqlValue::Integer(3)]
        );
    }

    /// The effects of the message `msg_id`.
    fn scope(msg_id: &str) -> emit::Scope {
        emit::Scope::new("mb", msg_id, emit::Step::Apply)
    }

    /// Two threads' transactions, one waiting for the other: each one's events
    /// take their ids from its own scope, in its own order, so a message
    /// handled again gives the same ids.
    #[test]
    fn transactions_at_once_keep_their_own_event_ids() {
        let (_dir, node, group) = node();
        let data = Json::Object(Vec::new());
        for round in 0..50 {
            let start = std::sync::Barrier::new(2);
            let ids = &|scope: &emit::Scope| {
                start.wait();
                node.transact(Some(scope), |t| {
                    for _ in 0..4 {
                        t.emit(Some(&group), "probe", None, &data)?;
                    }
                    Ok(told(t))
                })
                .unwrap()
            };
            let scopes = ["one", "two"].map(|m| scope(&format!("{m}-{round}")));
            let got = std::thread::scope(|s| {
                let threads = scopes.each_ref().map(|scope| s.spawn(move || ids(scope)));
                threads.map(|t| t.join().unwrap())
            });
            for (scope, got) in scopes.iter().zip(got) {
                let mut causes = emit::Causes::default();
                causes.enter(scope.as_str());
                let alone: Vec<String> = (0..4)
                    .map(|_| {
                        let rng = node.event_rng();
                        emit::event_id(Some(&group), "probe", None, &data, &mut causes, rng)
                            .unwrap()
                    })
                    .collect();
                assert_eq!(got, alone, "{scope:?}");
            }
        }
    }

    /// Each message's events are recorded while another message is handled
    /// again and again beside it: an event with that one's id would be taken
    /// for one recorded already, and dropped. These are two the human must
    /// not miss.
    #[test]
    fn a_transaction_beside_it_costs_a_message_no_event() {
        const ROUNDS: i64 = 200;
        const KINDS: [&str; 2] = ["member_removed", "sas_mismatch"];
        let (_dir, node, group) = node();
        let start = std::sync::Barrier::new(2);
        std::thread::scope(|s| {
            s.spawn(|| {
                for _ in 0..ROUNDS {
                    start.wait();
                    node.transact(Some(&scope("again")), |_| Ok(())).unwrap();
                }
            });
            for round in 0..ROUNDS {
                start.wait();
                node.transact(Some(&scope(&format!("message-{round}"))), |t| {
                    let data = Json::Object(Vec::new());
                    KINDS
                        .iter()
                        .try_for_each(|kind| t.emit(Some(&group), kind, None, &data))
                })
                .unwrap();
            }
        });
        let recorded = KINDS.map(|kind| {
            let sql = format!("SELECT COUNT(*) FROM events WHERE type = '{kind}'");
            query(&node, &sql)
        });
        assert_eq!(recorded, KINDS.map(|_| [[SqlValue::Integer(ROUNDS)]]));
    }

    /// An event raised outside a transaction, while one raises its own:
    /// neither waits for what the other holds.
    #[test]
    fn events_in_and_outside_a_transaction_dont_block_each_other() {
        const ROUNDS: usize = 200;
        let (_dir, node, group) = node();
        let start = std::sync::Barrier::new(2);
        let data = Json::Object(Vec::new());
        std::thread::scope(|s| {
            s.spawn(|| {
                for round in 0..ROUNDS {
                    start.wait();
                    let cause = format!("outside-{round}");
                    node.emit_event(Some(&group), "outside", Some(&cause), &data)
                        .unwrap();
                }
            });
            for _ in 0..ROUNDS {
                start.wait();
                node.transact(Some(&scope("m")), |t| {
                    t.emit(Some(&group), "inside", None, &data)
                })
                .unwrap();
            }
        });
        let outside = "SELECT COUNT(*) FROM events WHERE type = 'outside'";
        assert_eq!(query(&node, outside), [[SqlValue::Integer(200)]]);
    }

    /// Regression: an event raised in a savepoint that rolled back was
    /// still handed on once the transaction around it committed (the
    /// events worker pulsed for an event no row records). A failed step
    /// hands nothing on; an event raised outside it is kept as ever.
    #[test]
    fn an_event_raised_in_a_failed_step_is_not_handed_on_after_the_commit() {
        let (_dir, node, group) = node();
        // Recording an event wakes the events worker in the transaction;
        // handing it on after the commit marks it notified and pulses.
        let before = node.pulses();
        node.transact(Some(&scope("probe")), |t| {
            let out: Result<(), Failure> = t.step(|| {
                raise(t, &group, 1)?;
                Err(failed())
            });
            assert!(out.is_err());
            Ok(())
        })
        .unwrap();
        assert_eq!(recorded(&node), Vec::<SqlValue>::new());
        assert_eq!(
            node.pulses(),
            before,
            "nothing handed on for a rolled-back event"
        );
        node.transact(Some(&scope("probe-kept")), |t| raise(t, &group, 2))
            .unwrap();
        assert_eq!(recorded(&node), [SqlValue::Integer(2)]);
    }

    /// A group a failed step asked to forget isn't forgotten once the
    /// transaction commits: the core keeps it, as the store does (the
    /// security review's probe). One asked outside a step is.
    #[test]
    fn a_failed_steps_forget_group_is_dropped() {
        let (_dir, node, group) = node();
        end_groups(&node);
        let gid = agentconnect_core::encoding::b64_decode(&group, "group_id").unwrap();
        let in_core = |node: &Native| {
            node.databases()
                .unwrap()
                .client()
                .lock()
                .unwrap()
                .load_group(&gid)
                .unwrap()
                .is_some()
        };
        assert!(in_core(&node), "the fixture's group is in the core");
        node.transact(None, |t| {
            let out: Result<(), Failure> = t.step(|| {
                t.forget_group_later(&group);
                Err(failed())
            });
            assert!(out.is_err());
            assert!(t.raised_nothing());
            Ok(())
        })
        .unwrap();
        assert!(in_core(&node), "a rolled-back step's forget doesn't run");
        node.transact(None, |t| {
            t.forget_group_later(&group);
            Ok(())
        })
        .unwrap();
        assert!(!in_core(&node), "one outside a step does");
    }

    /// The wakes a failed step asked for aren't rung once the transaction
    /// commits: neither the delivery workers' nor the outbox's. Those asked
    /// before it stay asked.
    #[test]
    fn a_failed_steps_wakes_are_not_rung() {
        let (_dir, node, _group) = node();
        let (delivery, outbox) = (node.delivery_wakes(), node.outbox_wakes());
        node.transact(None, |t| {
            let out: Result<(), Failure> = t.step(|| {
                t.wake_delivery();
                t.wake_outbox();
                Err(failed())
            });
            assert!(out.is_err());
            Ok(())
        })
        .unwrap();
        assert_eq!(node.delivery_wakes(), delivery, "no delivery wake");
        assert_eq!(node.outbox_wakes(), outbox, "no outbox wake");
        node.transact(None, |t| {
            t.wake_delivery();
            t.wake_outbox();
            let out: Result<(), Failure> = t.step(|| Err(failed()));
            assert!(out.is_err());
            Ok(())
        })
        .unwrap();
        assert!(node.delivery_wakes() > delivery, "asked before the step");
        assert!(node.outbox_wakes() > outbox, "asked before the step");
    }

    /// The delivery workers read a group from the start once the transaction
    /// that made an older row pending commits, not before, and never for a
    /// step, a body or a commit that failed.
    #[test]
    fn a_group_is_rewound_only_by_a_commit() {
        let (_dir, node, group) = node();
        let cursors = &node.adapters.cursors;
        assert!(cursors.advance(&group, "a", 7, 0));
        node.transact(None, |t| {
            let out: Result<(), Failure> = t.step(|| {
                t.rewind_delivery(&group);
                Err(failed())
            });
            assert!(out.is_err());
            assert!(t.raised_nothing());
            Ok(())
        })
        .unwrap();
        let rolled_back: Result<(), Failure> = node.transact(None, |t| {
            t.rewind_delivery(&group);
            assert!(!t.raised_nothing(), "a lent transaction refuses it");
            Err(failed())
        });
        assert!(rolled_back.is_err());
        let mut done = false;
        let not_committed = node.transact(None, |t| {
            t.rewind_delivery(&group);
            t.stored(|tx| {
                tx.execute("PRAGMA defer_foreign_keys = ON", &[])?;
                tx.execute("CREATE TABLE p (id INTEGER PRIMARY KEY)", &[])?;
                tx.execute("CREATE TABLE c (p INTEGER REFERENCES p (id))", &[])?;
                tx.execute("INSERT INTO c VALUES (1)", &[]).map(drop)
            })?;
            done = true;
            Ok(())
        });
        assert!(done && not_committed.is_err(), "only the commit fails");
        assert_eq!(
            (cursors.after(&group, "a"), cursors.generation(&group)),
            (7, 0)
        );
        let wakes = node.delivery_wakes();
        node.transact(None, |t| {
            t.rewind_delivery(&group);
            assert_eq!(cursors.after(&group, "a"), 7, "not before the commit");
            Ok(())
        })
        .unwrap();
        assert_eq!(
            (cursors.after(&group, "a"), cursors.generation(&group)),
            (0, 1)
        );
        assert_eq!(node.delivery_wakes(), wakes + 1);
    }

    /// A step that panics, caught by its caller inside the transaction,
    /// keeps nothing, as one that fails: its writes roll back, its events
    /// aren't told, the group it asked to forget isn't forgotten, its wakes
    /// aren't rung, its after-commit action never runs and its rollback undo
    /// runs; its slot for the SAS runs goes, so an enclosing step never
    /// takes it for its own. The panic goes on to the caller.
    #[test]
    fn a_step_that_panics_keeps_nothing_and_the_panic_goes_on() {
        let (_dir, node, group) = node();
        let gid = agentconnect_core::encoding::b64_decode(&group, "group_id").unwrap();
        let in_core = |node: &Native| {
            node.databases()
                .unwrap()
                .client()
                .lock()
                .unwrap()
                .load_group(&gid)
                .unwrap()
                .is_some()
        };
        let (ran, undone) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
        let (delivery, outbox, pulses) =
            (node.delivery_wakes(), node.outbox_wakes(), node.pulses());
        node.transact(Some(&scope("probe")), |t| {
            let caught = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                let _ = t.step(|| {
                    then_panic(true, || {
                        t.stored(|tx| crate::store::kv::set(tx, "step_probe", "kept?"))?;
                        raise(t, &group, 1)?;
                        t.forget_group_later(&group);
                        t.wake_delivery();
                        t.wake_outbox();
                        after_commit::after_commit(counting(&ran));
                        after_commit::on_rollback(counting(&undone));
                        Ok(())
                    })
                });
            }));
            assert!(caught.is_err(), "the panic goes on");
            assert!(t.raised_nothing(), "nothing of the step is told");
            assert!(!t.outbox_woken());
            assert!(t.step_runs.borrow().is_empty(), "its slot goes");
            Ok(())
        })
        .unwrap();
        assert_eq!(
            query(&node, "SELECT COUNT(*) FROM kv WHERE key = 'step_probe'"),
            [[SqlValue::Integer(0)]],
            "its writes roll back"
        );
        assert_eq!(recorded(&node), Vec::<SqlValue>::new());
        assert!(in_core(&node), "the group isn't forgotten");
        assert_eq!(node.delivery_wakes(), delivery);
        assert_eq!(node.outbox_wakes(), outbox);
        assert_eq!(node.pulses(), pulses);
        assert_eq!(ran.load(Ordering::SeqCst), 0, "its action never runs");
        assert_eq!(undone.load(Ordering::SeqCst), 1, "its undo runs");
        // The same step answering instead keeps its write and its action.
        node.transact(Some(&scope("probe")), |t| {
            t.step(|| {
                then_panic(false, || {
                    t.stored(|tx| crate::store::kv::set(tx, "step_probe", "kept"))?;
                    after_commit::after_commit(counting(&ran));
                    Ok(())
                })
            })
        })
        .unwrap();
        assert_eq!(
            query(&node, "SELECT COUNT(*) FROM kv WHERE key = 'step_probe'"),
            [[SqlValue::Integer(1)]]
        );
        assert_eq!(ran.load(Ordering::SeqCst), 1, "its action runs");
    }

    /// `body`'s answer, then, when `panics`, a panic: a step that panics
    /// after what it did, or the same step answering.
    pub(in crate::node) fn then_panic<R>(
        panics: bool,
        body: impl FnOnce() -> Result<R, Failure>,
    ) -> Result<R, Failure> {
        let answer = body()?;
        assert!(!panics, "the step panics");
        Ok(answer)
    }

    /// An action that adds one to `count` when it runs.
    fn counting(count: &Arc<AtomicUsize>) -> after_commit::Action {
        let count = Arc::clone(count);
        Box::new(move || {
            count.fetch_add(1, Ordering::SeqCst);
        })
    }

    /// Nested steps: an inner step that fails drops only its own events,
    /// the outer one keeping its own; an outer step that fails drops all of
    /// them, the inner step's that succeeded included.
    #[test]
    fn nested_steps_drop_only_what_failed() {
        let (_dir, node, group) = node();
        node.transact(Some(&scope("probe")), |t| {
            t.step(|| {
                raise(t, &group, 1)?;
                let inner: Result<(), Failure> = t.step(|| {
                    raise(t, &group, 2)?;
                    Err(failed())
                });
                assert!(inner.is_err());
                raise(t, &group, 3)
            })?;
            assert_eq!(told(t).len(), 2);
            let outer: Result<(), Failure> = t.step(|| {
                raise(t, &group, 4)?;
                t.step(|| raise(t, &group, 5))?;
                Err(failed())
            });
            assert!(outer.is_err());
            assert_eq!(
                told(t).len(),
                2,
                "the outer step's events go, its inner one's too"
            );
            Ok(())
        })
        .unwrap();
        assert_eq!(
            recorded(&node),
            [SqlValue::Integer(1), SqlValue::Integer(3)]
        );
    }

    /// What a failed step defers never runs, and what it asked undone on a
    /// rollback runs at once; what a step that succeeded defers runs once
    /// the transaction commits.
    #[test]
    fn a_failed_steps_after_commit_actions_never_run() {
        let (_dir, node, _group) = node();
        let (ran, undone) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
        // One action for both steps: what only the failed step queued never
        // runs, and what the kept one queued does.
        let count = |counter: &Arc<AtomicUsize>, by: usize| -> after_commit::Action {
            let counter = Arc::clone(counter);
            Box::new(move || {
                counter.fetch_add(by, Ordering::SeqCst);
            })
        };
        node.transact(None, |t| {
            let out: Result<(), Failure> = t.step(|| {
                after_commit::after_commit(count(&ran, 1));
                after_commit::on_rollback(count(&undone, 1));
                Err(failed())
            });
            assert!(out.is_err());
            assert_eq!(undone.load(Ordering::SeqCst), 1, "undone with the step");
            t.step(|| {
                after_commit::after_commit(count(&ran, 10));
                Ok(())
            })?;
            assert_eq!(
                ran.load(Ordering::SeqCst),
                0,
                "nothing runs before the commit"
            );
            Ok(())
        })
        .unwrap();
        assert_eq!(
            ran.load(Ordering::SeqCst),
            10,
            "only the kept step's action ran"
        );
        assert_eq!(undone.load(Ordering::SeqCst), 1);
    }

    /// A savepoint that can't be opened or closed fails the step as the
    /// store's failure, retried as any other.
    #[test]
    fn a_savepoint_failure_is_the_stores() {
        let Stepped(failure) = Stepped::from(StorageError::Backend("closed".into()));
        assert_eq!(failure, storage(StorageError::Backend("closed".into())));
    }
}
