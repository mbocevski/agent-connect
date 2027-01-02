//! The SAS runs on the node (ADR-011 phase 2d; `SasService` in the engine):
//! the host of [`crate::sas::run`] over one of the node's transactions,
//! and the calls into the runs that the rest of the node makes.
//!
//! The runs live in memory ([`Node::sas_runs`]), one instance for the
//! local API's routes and for everything here. Each call takes their lock
//! inside one transaction's body, never across an await, and puts them
//! back as they were if that transaction rolls back, so the runs and the
//! store never disagree.
//!
//! What calls in:
//! - a received ceremony message, from the message's effects
//!   ([`Node::sas_message`]);
//! - the outbox worker, for a queued ceremony message
//!   ([`Node::sas_stale`], [`Node::sas_sealed`], [`Node::sas_sent`],
//!   [`Node::sas_send_failed`]) and for the cadence Update
//!   ([`Node::sas_defer`]);
//! - the groups' commit path, once a commit merged
//!   ([`Node::sas_epoch_changed`]);
//! - the SAS timer, a worker of the node's ([`Node::sas_worker`]);
//! - the start, before the relay connects ([`Node::sas_recover`]).
//!
//! The events a run raises are recorded in the transaction and handed on
//! once it commits. A queued ceremony message waits in the outbox for its
//! worker.

use std::cell::{Cell, RefCell, RefMut};
use std::sync::PoisonError;
use std::time::{Duration, UNIX_EPOCH};

use agentconnect_core::encoding::{b64, b64_decode};
use agentconnect_core::sas::{self as core_sas, SasNonce};
use serde_json::{Map, Value};

use super::Node;
use super::route::core_epoch_strict;
use super::tx::InTx;
use crate::backoff::Backoff;
use crate::inbound::{Failure, Kind};
use crate::platform::{StorageError, Timer, Transport, Tx};
use crate::pyjson::Json;
use crate::sas::run::{self, Code, Error, Host, Mark, Runs};
use crate::store::outbox::{Reveal, Unsealed};
use crate::store::{self, MemberRow, groups, kv, members, outbox};

/// The node's SAS state beside its runs: what wakes the SAS timer, and the
/// groups whose mismatch action is under way.
#[derive(Default)]
pub(super) struct SasState {
    /// Wakes the SAS timer ([`Node::sas_worker`]).
    pub(super) wake: tokio::sync::Notify,
    /// The groups whose mismatch action is under way.
    pub(super) mismatches: super::mismatch::Mismatches,
}

/// The SAS runs' host over one of the node's transactions.
pub(super) struct SasHost<'b, 'a, T: Transport + 'static, M: Timer + 'static> {
    t: &'b InTx<'a, T, M>,
    tx: RefMut<'b, &'a mut dyn Tx>,
    me: String,
    instance: String,
    /// The first failure a call that can't answer one (`tell`) met: the
    /// transaction fails with it.
    failed: Cell<Option<Failure>>,
}

impl<'b, 'a, T: Transport + 'static, M: Timer + 'static> SasHost<'b, 'a, T, M> {
    /// Over `t`, whose transaction it borrows until it is dropped: raise
    /// events through it, never through `t` while it lives.
    pub(super) fn new(t: &'b InTx<'a, T, M>) -> Self {
        Self {
            t,
            tx: t.lend(),
            me: t.node.me(),
            instance: format!("{:016x}", t.node.instance().instance_id()),
            failed: Cell::new(None),
        }
    }

    /// The failure a call met that it couldn't answer itself.
    fn take_failed(&self) -> Option<Failure> {
        self.failed.take()
    }

    fn fail(&self, failure: Failure) {
        let first = self.failed.take().unwrap_or(failure);
        self.failed.set(Some(first));
    }

    /// Run `f` on the group's core state.
    fn group<R>(
        &self,
        group_id: &str,
        f: impl FnOnce(
            &agentconnect_core::Group,
            &agentconnect_core::Client<agentconnect_core::provider::SqliteStore>,
        ) -> agentconnect_core::Result<R>,
    ) -> Result<R, Error> {
        let client = self
            .t
            .databases()
            .client()
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let gid = b64_decode(group_id, "group_id").map_err(|e| core(&e))?;
        caught(|| {
            let group = client
                .load_group(&gid)
                .map_err(|e| core(&e))?
                .ok_or_else(|| Error::Core("unknown group".into()))?;
            f(&group, &client).map_err(|e| core(&e))
        })
    }
}

/// The core's failure, by its kind: one that may pass (storage, keys,
/// randomness, internal) is [`Error::Transient`], any other a refusal.
fn core(e: &agentconnect_core::Error) -> Error {
    if e.kind() == agentconnect_core::ErrorKind::Transient {
        Error::Transient(e.kind().as_str().into())
    } else {
        Error::Core(e.to_string())
    }
}

/// `call`, a panic in the core taken as a failure that may pass, as the
/// Python's `CoreError` is.
fn caught<R>(call: impl FnOnce() -> Result<R, Error>) -> Result<R, Error> {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(call))
        .unwrap_or_else(|_| Err(Error::Transient("panic".into())))
}

/// The next per-instance inner `seq` (SPEC §7.2, `Store.next_seq`),
/// persisted in the transaction.
pub(super) fn next_seq(tx: &mut dyn Tx) -> Result<i64, StorageError> {
    let n = kv::get(tx, "inner_seq")?
        .and_then(|v| v.parse::<i64>().ok())
        .unwrap_or(0)
        + 1;
    kv::set(tx, "inner_seq", &n.to_string())?;
    Ok(n)
}

impl<T: Transport + 'static, M: Timer + 'static> Host for SasHost<'_, '_, T, M> {
    fn tx(&mut self) -> &mut dyn Tx {
        &mut **self.tx
    }

    fn now(&self) -> i64 {
        self.t.now_secs()
    }

    fn running(&self) -> Duration {
        self.t.node.timer.running()
    }

    fn me(&self) -> &str {
        &self.me
    }

    fn instance(&self) -> &str {
        &self.instance
    }

    fn random_id(&mut self) -> Result<String, Error> {
        // A failing random source ends the step here, with no id to use.
        self.t
            .node
            .sas_ids
            .array::<16>()
            .map(|bytes| b64(&bytes))
            .map_err(|_| Error::Transient("the random source failed".into()))
    }

    fn group_status(&mut self, group_id: &str) -> Result<Option<String>, Error> {
        Ok(groups::get(&**self.tx, group_id)?.map(|g| g.status))
    }

    fn members(&mut self, group_id: &str) -> Result<Vec<MemberRow>, Error> {
        Ok(members::of(&**self.tx, group_id)?)
    }

    /// The group's epoch to compare with (`Engine._core_epoch_strict`,
    /// [`core_epoch_strict`]): a failure that may pass, a panic included, is
    /// the caller's to try again; a refusal or a group the core doesn't
    /// hold reads as 0.
    fn core_epoch(&mut self, group_id: &str) -> Result<u64, Error> {
        let Ok(gid) = b64_decode(group_id, "group_id") else {
            return Ok(0);
        };
        let client = self
            .t
            .databases()
            .client()
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        core_epoch_strict(&client, &gid).map_err(|e| core(&e))
    }

    fn has_pending_commit(&mut self, group_id: &str) -> Result<bool, Error> {
        self.group(group_id, |g, _| Ok(g.has_pending_commit()))
    }

    fn has_pending_proposals(&mut self, group_id: &str) -> Result<bool, Error> {
        self.group(group_id, |g, _| Ok(g.has_pending_proposals()))
    }

    fn sas_nonce(&mut self) -> Result<SasNonce, Error> {
        let client = self
            .t
            .databases()
            .client()
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        caught(|| SasNonce::generate(client.rng()).map_err(|e| core(&e)))
    }

    fn sas_commitment(
        &mut self,
        group_id: &str,
        peer: &str,
        nonce: &SasNonce,
    ) -> Result<[u8; 32], Error> {
        self.group(group_id, |g, client| {
            Ok(g.sas_commitment(client, peer, nonce))
        })
    }

    fn sas_code(
        &mut self,
        group_id: &str,
        epoch: u64,
        nonce: &SasNonce,
        peer: &str,
        peer_instance: u64,
        peer_nonce: &[u8; 32],
    ) -> Result<Code, Error> {
        self.group(group_id, |g, client| {
            let sas = g.sas_code(client, epoch, nonce, peer, peer_instance, peer_nonce)?;
            Ok(Code {
                decimal: sas.decimal(),
                emoji_indices: sas.emoji_indices().to_vec(),
            })
        })
    }

    fn expected_commitment(
        &mut self,
        group_id: &str,
        epoch: u64,
        sender: &str,
        sender_instance: u64,
        peer: &str,
        nonce: &[u8; 32],
    ) -> Result<[u8; 32], Error> {
        let gid = b64_decode(group_id, "group_id").map_err(|e| core(&e))?;
        Ok(core_sas::commitment(
            &gid,
            epoch,
            sender,
            sender_instance,
            peer,
            nonce,
        ))
    }

    fn confirm_instance(
        &mut self,
        group_id: &str,
        identity: &str,
        instance: &str,
        epoch: u64,
        name: Option<&str>,
    ) -> Result<bool, Error> {
        let epoch = i64::try_from(epoch).unwrap_or(i64::MAX);
        Ok(store::admissions::confirm(
            &mut **self.tx,
            group_id,
            identity,
            (instance, epoch),
            name,
        )?)
    }

    /// `SasService._send`: the inner as `Engine.inner` builds it for the
    /// human's origin at hop 0, queued for the outbox worker.
    fn enqueue(
        &mut self,
        group_id: &str,
        kind: &str,
        body: Json,
        to: Vec<String>,
        msg_id: String,
        meta: Json,
    ) -> Result<(), Error> {
        let text = |s: &str| Json::String(s.to_owned());
        let seq = next_seq(&mut **self.tx)?;
        let inner = Json::Object(vec![
            ("v".into(), Json::Number(0.into())),
            ("seq".into(), Json::Number(seq.into())),
            ("sender".into(), text(&self.me)),
            ("instance_id".into(), text(&self.instance)),
            (
                "to".into(),
                Json::Array(to.iter().map(|p| text(p)).collect()),
            ),
            ("hop".into(), Json::Number(0.into())),
            ("origin".into(), text("human")),
            ("kind".into(), text(kind)),
            ("body".into(), body),
        ]);
        let payload = Json::Object(vec![
            ("inner".into(), inner),
            ("msg_id".into(), Json::String(msg_id)),
            ("sas".into(), meta),
        ]);
        let now = self.t.now_secs();
        outbox::enqueue(&mut **self.tx, "app", Some(group_id), &payload, now)?;
        // As the Python's `_enqueue`: the outbox worker runs it once the
        // transaction commits, not at its next unrelated wake.
        self.t.wake_outbox();
        Ok(())
    }

    fn tell(&mut self, group_id: &str, kind: &str, data: Json) {
        if let Err(failure) = self
            .t
            .emit_with(&mut **self.tx, Some(group_id), kind, None, &data)
        {
            self.fail(failure);
        }
    }

    fn wake(&mut self) {
        self.t.node.sas_state.wake.notify_one();
    }

    fn withdraw(&mut self, run: &str) -> Result<Reveal, Error> {
        Ok(outbox::withdraw_sas(&mut **self.tx, run)?)
    }

    fn drop_queued_sas(&mut self) -> Result<Vec<Unsealed>, Error> {
        let unsealed = outbox::unsealed_reveals(&**self.tx)?;
        outbox::drop_queued_sas(&mut **self.tx)?;
        Ok(unsealed)
    }
}

/// Settles the SAS runs when a node transaction's body ends
/// ([`Node::sas_settling`]): over that transaction's own mark.
pub(super) struct SasSettling<'g, T: Transport + 'static, M: Timer + 'static> {
    node: &'g Node<T, M>,
    mark: &'g RefCell<Option<Mark>>,
}

impl<T: Transport + 'static, M: Timer + 'static> SasSettling<'_, T, M> {
    /// The body succeeded: the runs' changes stay unless its COMMIT fails,
    /// which is the caller's to settle with the mark returned.
    pub(super) fn keep(self) -> Option<Mark> {
        self.mark.take()
    }
}

impl<T: Transport + 'static, M: Timer + 'static> Drop for SasSettling<'_, T, M> {
    fn drop(&mut self) {
        if let Some(mark) = self.mark.take() {
            self.node.sas_back_to(mark);
        }
    }
}

/// A run's failure as the node reports it: the store's as every store
/// failure is read ([`Failure::of_storage`]: tried again, unless no retry
/// passes); the core's and an unreadable run's fail the message alone.
fn failure(group_id: Option<&str>, e: &Error) -> Failure {
    let (kind, reason) = match e {
        Error::Storage(s) => {
            let f = Failure::of_storage(s);
            return Failure {
                group_id: group_id.map(str::to_owned),
                ..f
            };
        }
        Error::Core(_) => (Kind::Fails, "CoreError"),
        // Tried again by the inbound worker, counted: nothing of a run
        // changed.
        Error::Transient(_) => (Kind::Transient, "transient"),
        Error::State(_) => (Kind::Fails, "SasState"),
    };
    Failure {
        kind,
        group_id: group_id.map(str::to_owned),
        reason: reason.into(),
    }
}

impl<T: Transport + 'static, M: Timer + 'static> Node<T, M> {
    /// The SAS runs, in memory (`SasService`'s): one for the routes and
    /// the inbound path alike. Take it inside one transaction's body, and
    /// never across an await.
    pub fn sas_runs(&self) -> &std::sync::Mutex<Runs> {
        &self.sas
    }

    /// Run `f` on the runs through a host over `t`'s transaction. If it
    /// fails, the runs are put back as they were, since the transaction
    /// rolls back with it.
    pub(super) fn with_runs<R>(
        &self,
        t: &InTx<'_, T, M>,
        group_id: Option<&str>,
        f: impl FnOnce(&mut dyn Host, &mut Runs) -> Result<R, Error>,
    ) -> Result<R, Failure> {
        let mut runs = self.sas.lock().unwrap_or_else(PoisonError::into_inner);
        let mark = runs.mark();
        // The first call in this transaction marks where it began, for
        // [`Node::sas_settling`] once it ends.
        {
            let mut pending = t.sas_mark.borrow_mut();
            if pending.is_none() {
                *pending = Some(runs.mark());
            }
        }
        // And for each open step that hadn't changed them yet, so a step
        // that fails puts them back ([`InTx::step`]).
        for slot in t.step_runs.borrow_mut().iter_mut().filter(|s| s.is_none()) {
            *slot = Some(runs.mark());
        }
        let mut host = SasHost::new(t);
        let out = f(&mut host, &mut runs).map_err(|e| failure(group_id, &e));
        let out = match (out, host.take_failed()) {
            (Ok(v), None) => Ok(v),
            (Err(f), _) | (Ok(_), Some(f)) => Err(f),
        };
        if out.is_err() {
            self.failed_on_rollback(&runs.back_to(mark));
        }
        out
    }

    /// A guard over the body of one of the node's transactions
    /// ([`Node::transact`]), whose mark is `mark`: unless the body succeeded
    /// ([`SasSettling::keep`]), its drop puts the runs back to where that
    /// transaction first changed them ([`Runs::back_to`]), so they never run
    /// ahead of the store, a failure and a panic alike. It drops while the
    /// store is still the transaction's: transactions on the node's
    /// database run one at a time, so nothing else changed the runs since.
    pub(super) fn sas_settling<'g>(
        &'g self,
        mark: &'g RefCell<Option<Mark>>,
    ) -> SasSettling<'g, T, M> {
        SasSettling { node: self, mark }
    }

    /// Put the runs back to `mark` ([`Runs::back_to`]).
    pub(super) fn sas_back_to(&self, mark: Mark) {
        let mut runs = self.sas.lock().unwrap_or_else(PoisonError::into_inner);
        self.failed_on_rollback(&runs.back_to(mark));
    }

    /// Runs a rolled-back step had spent the nonce of end, failed: by count
    /// only. The timer tells the human ([`run::step`]).
    fn failed_on_rollback(&self, failed: &[String]) {
        if !failed.is_empty() {
            tracing::warn!(runs = failed.len(), "sas_runs_failed_on_rollback");
            self.sas_state.wake.notify_one();
        }
    }

    /// A received ceremony message, in the message's transaction
    /// (`SasService.on_message`): `event` is the core's, its sender as MLS
    /// authenticated it, and `inner` the message's inner.
    pub(super) fn sas_message(
        &self,
        t: &InTx<'_, T, M>,
        group_id: &str,
        event: &Value,
        inner: &Map<String, Value>,
    ) -> Result<(), Failure> {
        let sender = &event["sender"];
        let text = |k: &str| sender.get(k).and_then(Value::as_str).unwrap_or_default();
        let (identity, instance) = (text("identity"), text("instance_id_hex"));
        let Some(epoch) = event.get("epoch").and_then(Value::as_u64) else {
            return Ok(());
        };
        self.with_runs(t, Some(group_id), |h, runs| {
            run::on_message(h, runs, group_id, identity, instance, epoch, inner)
        })
    }

    /// Whether the outbox worker drops a queued ceremony message unsent
    /// instead of sealing it in `epoch` ([`run::stale`]); `meta` is its
    /// row's `sas`.
    pub fn sas_stale(&self, meta: &Value, epoch: u64) -> bool {
        let runs = self.sas.lock().unwrap_or_else(PoisonError::into_inner);
        run::stale(&runs, meta, epoch)
    }

    /// An application message was sealed; `meta` is its row's `sas`, `None`
    /// for one that isn't a ceremony message ([`run::on_sealed`]).
    ///
    /// # Errors
    ///
    /// The run's failure: the transaction rolls back.
    pub(super) fn sas_sealed(
        &self,
        t: &InTx<'_, T, M>,
        meta: Option<&Value>,
    ) -> Result<(), Failure> {
        self.with_runs(t, None, |h, runs| run::on_sealed(h, runs, meta))
    }

    /// The relay accepted a ceremony message ([`run::on_sent`]).
    ///
    /// # Errors
    ///
    /// The run's failure: the transaction rolls back.
    pub(super) fn sas_sent(&self, t: &InTx<'_, T, M>, meta: &Value) -> Result<(), Failure> {
        self.with_runs(t, None, |h, runs| run::on_sent(h, runs, meta))
    }

    /// A ceremony message failed with `code` ([`run::on_send_failed`]).
    ///
    /// # Errors
    ///
    /// The run's failure: the transaction rolls back.
    pub(super) fn sas_send_failed(
        &self,
        t: &InTx<'_, T, M>,
        meta: &Value,
        code: &str,
    ) -> Result<(), Failure> {
        self.with_runs(t, None, |h, runs| run::on_send_failed(h, runs, meta, code))
    }

    /// Whether to defer this instance's cadence Update in `group_id`
    /// ([`run::defer`]).
    ///
    /// # Errors
    ///
    /// The run's failure: the transaction rolls back.
    pub(super) fn sas_defer(&self, t: &InTx<'_, T, M>, group_id: &str) -> Result<bool, Failure> {
        self.with_runs(t, Some(group_id), |h, runs| {
            Ok(run::defer(h, runs, group_id))
        })
    }

    /// A commit merged in `group_id`, `committer`'s (this instance's own
    /// included) ([`run::on_epoch_changed`]).
    ///
    /// # Errors
    ///
    /// The run's failure: the transaction rolls back.
    pub(super) fn sas_epoch_changed(
        &self,
        t: &InTx<'_, T, M>,
        group_id: &str,
        committer: Option<&str>,
    ) -> Result<(), Failure> {
        self.with_runs(t, Some(group_id), |h, runs| {
            run::on_epoch_changed(h, runs, group_id, committer)
        })
    }

    /// At the start, before the relay connects (`SasService.recover`): runs
    /// don't survive a restart.
    ///
    /// # Errors
    ///
    /// The run's failure, or the store's.
    pub fn sas_recover(&self) -> Result<(), Failure> {
        self.transact(None, |t| {
            let mut host = SasHost::new(t);
            let out = run::recover(&mut host).map_err(|e| failure(None, &e));
            match (out, host.take_failed()) {
                (Ok(()), None) => Ok(()),
                (Err(f), _) | (Ok(()), Some(f)) => Err(f),
            }
        })
    }

    /// One pass of the SAS timer ([`run::step_in_time`]), in its own transaction:
    /// when it is next due, in seconds.
    ///
    /// # Errors
    ///
    /// The run's failure, or the store's.
    pub fn sas_step(&self) -> Result<Option<i64>, Failure> {
        self.transact(None, |t| self.with_runs(t, None, run::step_in_time))
    }

    /// The SAS timer (`SasService._worker`): a pass when it is due or
    /// woken, until the node stops. A pass that fails is logged by its kind
    /// only and tried again after a backoff (1 s up to 60 s), or at a wake
    /// before then.
    pub(super) async fn sas_worker(&self) {
        let mut backoff = Backoff::new(
            1.0,
            60.0,
            Backoff::DEFAULT_FACTOR,
            super::child(&self.backoff_rng),
        )
        .expect("constant settings");
        loop {
            let due = match self.sas_step() {
                Ok(due) => {
                    backoff.reset();
                    due.map(|at| UNIX_EPOCH + Duration::from_secs(u64::try_from(at).unwrap_or(0)))
                }
                Err(failure) => {
                    tracing::warn!(kind = ?failure.kind, "sas_timer_failed");
                    Some(self.clock.now() + backoff.next_duration())
                }
            };
            let wake = self.sas_state.wake.notified();
            match due {
                Some(at) => {
                    tokio::select! {
                        () = wake => {}
                        () = self.timer.sleep_until(at) => {}
                    }
                }
                None => wake.await,
            }
        }
    }
}

#[cfg(test)]
mod walks;

#[cfg(test)]
pub(super) mod tests {
    use serde_json::json;

    use super::*;
    use crate::inbound::Kind;
    use crate::node::test_support::{Native, node};
    use crate::node::tx::InTx;
    use crate::node::tx::step_tests::then_panic;
    use crate::platform::{ManualTimer, NativeTransport, SqlValue, Storage as _, TokioTimer};
    use crate::sas::run::RunError;
    use crate::tokens::HumanDigest;

    pub(in crate::node) fn peer() -> String {
        format!("ac:v0:{}", "P".repeat(43))
    }

    /// The fixture's group, with a peer member besides this instance.
    pub(in crate::node) fn with_peer<T: Transport + 'static, M: Timer + 'static>(
        node: &Node<T, M>,
        group: &str,
    ) {
        with_member(node, group, &peer(), "00000000000000aa");
    }

    /// The store's member `identity`, its one instance `instance` (hex).
    pub(super) fn with_member<T: Transport + 'static, M: Timer + 'static>(
        node: &Node<T, M>,
        group: &str,
        identity: &str,
        instance: &str,
    ) {
        let instances = json!([{"instance_id": instance, "mailbox_id": "mb-peer"}]);
        node.databases()
            .unwrap()
            .store()
            .transaction(|tx| {
                tx.execute(
                    "INSERT INTO members (group_id, identity, role, instances) \
                     VALUES (?, ?, 'member', ?)",
                    &[
                        SqlValue::Text(group.into()),
                        SqlValue::Text(identity.into()),
                        SqlValue::Text(instances.to_string()),
                    ],
                )
                .map(drop)
            })
            .unwrap();
        let new = crate::admissions::Instance {
            identity: identity.to_owned(),
            instance_id: instance.to_owned(),
            mailbox_id: "mb-peer".to_owned(),
        };
        crate::node::test_support::let_in(node, group, &new, false);
    }

    fn count(node: &Native, sql: &str) -> i64 {
        let rows = node
            .databases()
            .unwrap()
            .store()
            .transaction(|tx| tx.query(sql, &[]))
            .unwrap();
        let SqlValue::Integer(n) = rows[0][0] else {
            panic!("a count")
        };
        n
    }

    /// The runs' own checks that need a host, over the node's.
    #[tokio::test]
    async fn the_runs_own_checks_hold_over_the_nodes_host() {
        use crate::sas::run::tests as checks;
        let (_dir, node, _group) = node();
        node.transact(None, |t| {
            let mut host = SasHost::new(t);
            checks::an_ended_run_or_one_with_its_code_derives_none(&mut host);
            checks::the_end_of_a_run_leaves_the_one_under_way(&mut host);
            Ok(())
        })
        .unwrap();
    }

    /// A random source that fails stops a SAS start for good: the route
    /// answers an error, and nothing is left of the run, in memory or in the
    /// store (no run, no queued ceremony message, no event), so no id made
    /// of nothing is ever kept or sent.
    #[tokio::test]
    async fn a_failing_random_source_leaves_no_run_and_queues_nothing() {
        /// The store's tables of the ceremony.
        const SAS_TABLES: [&str; 3] = ["sas_answered", "sas_sent", "sas_warnings"];
        let (_dir, mut node, group) = node();
        with_peer(&node, &group);
        node.sas_ids = agentconnect_core::rng::Rng::failing_for_test();
        let token = "human token";
        let human = HumanDigest::for_tests(token);
        let human = human.admit(token).unwrap();
        let before = (
            count(&node, "SELECT COUNT(*) FROM outbox"),
            count(&node, "SELECT COUNT(*) FROM events"),
        );
        let sas_rows: std::collections::BTreeMap<_, _> = SAS_TABLES
            .into_iter()
            .map(|t| (t, count(&node, &format!("SELECT COUNT(*) FROM {t}"))))
            .collect();
        let e = node
            .sas_start(&human, &group, &peer(), None, false)
            .unwrap_err();
        assert_eq!((e.status, e.code.as_str()), (500, "internal"), "{e:?}");
        assert_eq!(node.sas_runs().lock().unwrap().len(), 0, "no run is kept");
        assert_eq!(
            (
                count(&node, "SELECT COUNT(*) FROM outbox"),
                count(&node, "SELECT COUNT(*) FROM events"),
            ),
            before,
            "nothing is queued or recorded"
        );
        for table in SAS_TABLES {
            assert_eq!(
                count(&node, &format!("SELECT COUNT(*) FROM {table}")),
                sas_rows[table],
                "{table} is as it was"
            );
        }
        // Each stored message is read, not matched as text: every one has a
        // message id, and none an empty one.
        let rows = node
            .databases()
            .unwrap()
            .store()
            .transaction(|tx| tx.query("SELECT payload FROM outbox", &[]))
            .unwrap();
        assert!(!rows.is_empty(), "the fixture queued messages to look at");
        for row in rows {
            let SqlValue::Text(payload) = &row[0] else {
                panic!("a payload is text")
            };
            let payload: Value = serde_json::from_str(payload).unwrap();
            let id = payload.get("msg_id").and_then(Value::as_str);
            assert!(id.is_some_and(|id| !id.is_empty()), "a message id: {id:?}");
        }
    }

    /// A random source that fails ends the step at the call that asked for the
    /// id: not even inside the step's transaction is a run, a queued message
    /// or a ceremony row made of it, and no message holds an empty id.
    #[tokio::test]
    async fn a_failing_random_source_ends_the_step_at_the_call() {
        let (_dir, mut node, group) = node();
        with_peer(&node, &group);
        node.sas_ids = agentconnect_core::rng::Rng::failing_for_test();
        let token = "human token";
        let human = HumanDigest::for_tests(token);
        let human = human.admit(token).unwrap();
        let outbox = |t: &InTx<'_, NativeTransport, TokioTimer>| {
            let rows = t.lend().query("SELECT payload FROM outbox", &[]).unwrap();
            rows.into_iter()
                .map(|row| match &row[0] {
                    SqlValue::Text(payload) => serde_json::from_str::<Value>(payload).unwrap(),
                    other => panic!("a payload is text: {other:?}"),
                })
                .collect::<Vec<_>>()
        };
        let mut looked = false;
        let out = node.transact(None, |t| {
            let queued = outbox(t).len();
            let step = node.with_runs(t, Some(&group), |h, runs| {
                run::start(&human, h, runs, &group, &peer(), None, false)
                    .map(drop)
                    .map_err(|e| match e {
                        RunError::Failed(e) => e,
                        RunError::Refused(r) => panic!("refused: {}", r.message),
                    })
            });
            // Inside the transaction still, before anything rolls back.
            assert!(step.is_err(), "the step failed");
            assert_eq!(node.sas_runs().lock().unwrap().len(), 0, "no run");
            let after = outbox(t);
            assert_eq!(after.len(), queued, "no message was queued");
            for payload in after {
                let id = payload.get("msg_id").and_then(Value::as_str);
                assert!(id.is_some_and(|id| !id.is_empty()), "a message id: {id:?}");
            }
            for table in ["sas_answered", "sas_sent", "sas_warnings"] {
                let rows = t
                    .lend()
                    .query(&format!("SELECT COUNT(*) FROM {table}"), &[])
                    .unwrap();
                assert_eq!(rows[0][0], SqlValue::Integer(0), "{table} has no row");
            }
            looked = true;
            step
        });
        assert!(looked, "the step was looked at inside its transaction");
        assert!(out.is_err());
    }

    /// A run started in a step that then fails is put back with the step
    /// ([`InTx::step`]), even though the transaction around it commits; the
    /// transaction is left as if it never touched the runs. Nested: an inner
    /// step that started one and failed gives it back while the outer step
    /// commits; an outer step that fails gives back what an inner step that
    /// succeeded started. A step that panics gives its run back too.
    #[tokio::test]
    async fn a_failed_step_puts_the_runs_back() {
        let (_dir, node, group) = node();
        with_peer(&node, &group);
        let token = "human token";
        let human = HumanDigest::for_tests(token);
        let human = human.admit(token).unwrap();
        let failed = || Failure {
            kind: Kind::Fails,
            group_id: None,
            reason: "test".into(),
        };
        let start = |t: &InTx<'_, NativeTransport, TokioTimer>| {
            node.with_runs(t, Some(&group), |h, runs| {
                Ok(run::start(&human, h, runs, &group, &peer(), None, false).unwrap())
            })
            .map(drop)
        };
        let runs = || node.sas_runs().lock().unwrap().len();
        // One step that fails.
        node.transact(None, |t| {
            let out = t.step(|| {
                start(t)?;
                Err::<(), _>(failed())
            });
            assert!(out.is_err());
            assert!(t.sas_mark.borrow().is_none(), "as if never touched");
            Ok(())
        })
        .unwrap();
        assert_eq!(runs(), 0, "the failed step's run is gone");
        // An inner step fails, the outer one commits.
        node.transact(None, |t| {
            t.step(|| {
                let inner = t.step(|| {
                    start(t)?;
                    Err::<(), _>(failed())
                });
                assert!(inner.is_err());
                Ok(())
            })
        })
        .unwrap();
        assert_eq!(runs(), 0, "the inner step's run is gone");
        // An inner step succeeds, the outer one fails.
        node.transact(None, |t| {
            let outer = t.step(|| {
                t.step(|| start(t))?;
                Err::<(), _>(failed())
            });
            assert!(outer.is_err());
            Ok(())
        })
        .unwrap();
        assert_eq!(runs(), 0, "the outer step takes the inner one's run");
        // A step that panics after starting one, the panic caught inside
        // the transaction: the run is put back, the transaction commits.
        node.transact(None, |t| {
            let caught = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                let _ = t.step(|| then_panic(true, || start(t)));
            }));
            assert!(caught.is_err());
            assert!(t.sas_mark.borrow().is_none(), "as if never touched");
            Ok(())
        })
        .unwrap();
        assert_eq!(runs(), 0, "the panicking step's run is gone");
        // Both succeed: the run is kept.
        node.transact(None, |t| t.step(|| t.step(|| start(t))))
            .unwrap();
        assert_eq!(runs(), 1, "the run kept");
        // A transaction that touched the runs before a step that fails keeps
        // its own mark: only the step's is given back.
        node.transact(None, |t| {
            node.with_runs(t, Some(&group), |_, _| Ok(()))?;
            let failed: Result<(), Failure> = t.step(|| Err(failed()));
            assert!(failed.is_err());
            assert!(
                t.sas_mark.borrow().is_some(),
                "the transaction's mark stays"
            );
            Ok(())
        })
        .unwrap();
        assert_eq!(runs(), 1);
    }

    /// A start in a node transaction: its run, once it commits; none, its
    /// nonce with it, once it rolls back (the transaction failing after the
    /// start succeeded).
    #[tokio::test]
    async fn the_runs_go_back_with_a_transaction_that_rolls_back() {
        let (_dir, node, group) = node();
        with_peer(&node, &group);
        let token = "human token";
        let human = HumanDigest::for_tests(token);
        let human = human.admit(token).unwrap();
        let start = |commit: bool| {
            node.transact(None, |t| {
                let view = node.with_runs(t, Some(&group), |h, runs| {
                    Ok(run::start(&human, h, runs, &group, &peer(), None, false).unwrap())
                })?;
                if commit {
                    Ok(view)
                } else {
                    Err(Failure {
                        kind: Kind::Fails,
                        group_id: None,
                        reason: "test".into(),
                    })
                }
            })
        };
        let outbox = "SELECT COUNT(*) FROM outbox";
        let (queued, events) = (
            count(&node, outbox),
            count(&node, "SELECT COUNT(*) FROM events"),
        );
        assert!(start(false).is_err());
        assert_eq!(node.sas_runs().lock().unwrap().len(), 0, "no run kept");
        assert_eq!(count(&node, outbox), queued);
        assert_eq!(count(&node, "SELECT COUNT(*) FROM events"), events);
        let view = Value::from(&start(true).unwrap());
        assert_eq!(view["peer"], peer());
        assert_eq!(node.sas_runs().lock().unwrap().len(), 1, "the run kept");
        // Its commitment queued, for the outbox worker.
        assert_eq!(count(&node, outbox), queued + 1);
        assert_eq!(
            count(
                &node,
                "SELECT COUNT(*) FROM outbox WHERE \
                 json_extract(payload, '$.sas.kind') = 'control.sas_commit' \
                 AND json_extract(payload, '$.inner.origin') = 'human' \
                 AND json_extract(payload, '$.inner.hop') = 0"
            ),
            1
        );
    }

    fn human_op<T: Transport + 'static, M: Timer + 'static>(
        node: &Node<T, M>,
        group: &str,
        op: impl FnOnce(&crate::tokens::Human<'_>, &mut dyn Host, &mut Runs) -> Result<Json, RunError>,
    ) -> Value {
        let token = "human token";
        let human = HumanDigest::for_tests(token);
        let human = human.admit(token).unwrap();
        let view = node
            .transact(None, |t| {
                node.with_runs(t, Some(group), |h, runs| {
                    op(&human, h, runs).map_err(|e| -> Error { panic!("{e}") })
                })
            })
            .unwrap();
        Value::from(&view)
    }

    /// A run's view, as the human's route gives it.
    fn view_of<T: Transport + 'static, M: Timer + 'static>(
        node: &Node<T, M>,
        group: &str,
        run: &str,
    ) -> Value {
        human_op(node, group, |human, h, runs| {
            run::view(human, h, runs, group, run)
        })
    }

    /// Whether the node still knows the run.
    fn knows<T: Transport + 'static, M: Timer + 'static>(
        node: &Node<T, M>,
        group: &str,
        run: &str,
    ) -> bool {
        let known = human_op(node, group, |human, h, runs| {
            match run::view(human, h, runs, group, run) {
                Err(RunError::Refused(_)) => Ok(Json::Null),
                known => known,
            }
        });
        !known.is_null()
    }

    /// Start a run with [`peer`], committed.
    pub(in crate::node) fn start<T: Transport + 'static, M: Timer + 'static>(
        node: &Node<T, M>,
        group: &str,
    ) -> Value {
        start_with(node, group, &peer())
    }

    /// Start a run with `peer`, committed.
    fn start_with<T: Transport + 'static, M: Timer + 'static>(
        node: &Node<T, M>,
        group: &str,
        peer: &str,
    ) -> Value {
        human_op(node, group, |human, h, runs| {
            run::start(human, h, runs, group, peer, None, false)
        })
    }

    /// The SAS timer sleeps until a run is due, and then steps it: a run no
    /// one answered times out after 600 s, and is forgotten 1800 s after its
    /// start with nothing else to wake the timer.
    #[tokio::test]
    async fn the_timer_steps_the_runs_when_due() {
        use std::sync::Arc;

        use crate::platform::FakeClock;
        let clock = Arc::new(FakeClock::new(Duration::from_hours(482_136)));
        let timer = Arc::new(ManualTimer::new(Arc::clone(&clock)));
        let (_dir, node, group) = crate::node::test_support::node_on(clock, Arc::clone(&timer));
        let node = Arc::new(node);
        with_peer(&*node, &group);
        let run = start(&*node, &group)["run"].as_str().unwrap().to_owned();
        let worker = tokio::spawn({
            let node = Arc::clone(&node);
            async move { node.sas_worker().await }
        });
        // Asleep until the run's next look (its unpaired notice, 60 s on).
        let asleep = || async {
            for _ in 0..10_000 {
                if timer.waiting() == 1 {
                    break;
                }
                tokio::task::yield_now().await;
            }
            assert_eq!(timer.waiting(), 1, "the timer never slept");
        };
        asleep().await;
        timer.advance(Duration::from_secs(
            u64::try_from(crate::sas::RUN_TIMEOUT_SECS).unwrap(),
        ));
        // Stepped: ended.
        let mut view = Value::Null;
        for _ in 0..10_000 {
            view = view_of(&*node, &group, &run);
            if view["state"] == "aborted" {
                break;
            }
            tokio::task::yield_now().await;
        }
        assert_eq!(view["state"], "aborted", "{view}");
        assert_eq!(view["reason"], "timed_out", "{view}");
        // Asleep again, until the run is to be forgotten.
        asleep().await;
        timer.advance(Duration::from_mins(20));
        let mut forgotten = false;
        for _ in 0..10_000 {
            forgotten = !knows(&*node, &group, &run);
            if forgotten {
                break;
            }
            tokio::task::yield_now().await;
        }
        assert!(forgotten, "the ended run is still there");
        worker.abort();
    }

    /// At the start, the runs don't survive the restart: their queued
    /// ceremony messages fail, and a commitment sent in the last 600 s is
    /// cancelled, so its peer doesn't pair with it.
    #[tokio::test]
    async fn recovery_fails_the_queued_ceremony_messages() {
        let (_dir, node, group) = node();
        with_peer(&node, &group);
        start(&node, &group);
        let of = |kind: &str, state: &str| {
            count(
                &node,
                &format!(
                    "SELECT COUNT(*) FROM outbox WHERE state = '{state}' \
                     AND json_extract(payload, '$.sas.kind') = '{kind}'"
                ),
            )
        };
        assert_eq!(of("control.sas_commit", "queued"), 1);
        // A restart: the runs are gone.
        *node.sas_runs().lock().unwrap() = Runs::new();
        node.sas_recover().unwrap();
        assert_eq!(of("control.sas_commit", "queued"), 0);
        // Failed, and scrubbed as a failed row is: its `sas` meta gone.
        assert_eq!(
            count(
                &node,
                "SELECT COUNT(*) FROM outbox WHERE kind = 'app' AND state = 'failed'"
            ),
            1
        );
        assert_eq!(of("control.sas_cancel", "queued"), 1);
    }

    /// The `sas` meta and the inner body of the queued ceremony message of
    /// `kind`, the latest.
    fn queued<T: Transport + 'static, M: Timer + 'static>(
        node: &Node<T, M>,
        kind: &str,
    ) -> (Value, Value) {
        let rows = node
            .databases()
            .unwrap()
            .store()
            .transaction(|tx| {
                tx.query(
                    "SELECT json_extract(payload, '$.sas'), \
                     json_extract(payload, '$.inner.body') FROM outbox \
                     WHERE state = 'queued' AND json_extract(payload, '$.sas.kind') = ? \
                     ORDER BY seq DESC LIMIT 1",
                    &[SqlValue::Text(kind.into())],
                )
            })
            .unwrap();
        let json = |v: &SqlValue| match v {
            SqlValue::Text(t) => serde_json::from_str(t).unwrap(),
            other => panic!("{other:?}"),
        };
        (json(&rows[0][0]), json(&rows[0][1]))
    }

    /// A ceremony message from the peer's instance, received in a
    /// transaction of the node's, as the message's effects hand it on.
    fn receive(node: &Native, group: &str, kind: &str, body: &Value) {
        receive_from(node, group, (&peer(), "00000000000000aa", 0), kind, body);
    }

    /// A ceremony message from `(identity, instance, epoch)`.
    fn receive_from<T: Transport + 'static, M: Timer + 'static>(
        node: &Node<T, M>,
        group: &str,
        (sender, instance, epoch): (&str, &str, u64),
        kind: &str,
        body: &Value,
    ) {
        let inner = json!({"v": 0, "seq": 1, "sender": sender, "instance_id": instance,
            "to": [node.me()], "hop": 0, "origin": "human", "kind": kind, "body": body});
        let event = json!({"type": "application", "epoch": epoch,
            "sender": {"identity": sender, "instance_id_hex": instance}});
        node.transact(None, |t| {
            node.sas_message(t, group, &event, inner.as_object().unwrap())
        })
        .unwrap();
    }

    /// The node's person and the one of `peer`, a member, compare codes, which
    /// both see now: the run's id. Each comparison of a test is `which`.
    pub(in crate::node) fn shows_a_code<T: Transport + 'static, M: Timer + 'static>(
        node: &Node<T, M>,
        group: &str,
        human: &crate::tokens::Human<'_>,
        peer: &agentconnect_core::Instance,
        which: &str,
    ) -> String {
        let gid = b64_decode(group, "group_id").unwrap();
        let (them, id) = (peer.identity(), peer.instance_id());
        let instance = format!("{id:016x}");
        let epoch = {
            let databases = node.databases().unwrap();
            let core = databases.client().lock().unwrap();
            core.load_group(&gid).unwrap().unwrap().epoch()
        };
        let from = (them, instance.as_str(), epoch);
        let theirs: [u8; 32] = agentconnect_core::rng::Rng::for_test(&format!("node/sas {which}"))
            .array()
            .unwrap();
        let commitment = core_sas::commitment(&gid, epoch, them, id, &node.me(), &theirs);
        let commit = json!({"commitment": b64(&commitment), "epoch": epoch, "peer": node.me()});
        receive_from(node, group, from, "control.sas_commit", &commit);
        let view = node.sas_start(human, group, them, None, false).unwrap();
        let run = Value::from(&view)["run"].as_str().unwrap().to_owned();
        node.sas_peer_started(human, group, &run).unwrap();
        let (meta, body) = queued(node, "control.sas_commit");
        node.transact(None, |t| node.sas_sent(t, &meta)).unwrap();
        let (reveal, _) = queued(node, "control.sas_reveal");
        node.transact(None, |t| node.sas_sealed(t, Some(&reveal)))
            .unwrap();
        let answer = json!({"answers": body["commitment"], "epoch": epoch, "nonce": b64(&theirs)});
        receive_from(node, group, from, "control.sas_reveal", &answer);
        let view = Value::from(&node.sas_run(human, group, &run).unwrap());
        assert_eq!(view["state"], "done", "{view}");
        run
    }

    /// The node's run with [`peer`], its reveal queued: the run's id, the
    /// commitment it sent, and the peer's.
    fn with_a_queued_reveal(node: &Native, group: &str) -> (String, Value, String) {
        let theirs = b64(
            &agentconnect_core::rng::Rng::for_test("node/sas queued reveal")
                .array::<32>()
                .unwrap(),
        );
        receive(
            node,
            group,
            "control.sas_commit",
            &json!({"commitment": theirs, "epoch": 0, "peer": node.me()}),
        );
        let run = start(node, group)["run"].as_str().unwrap().to_owned();
        let (meta, body) = queued(node, "control.sas_commit");
        node.databases()
            .unwrap()
            .store()
            .transaction(|tx| {
                tx.execute(
                    "UPDATE outbox SET state = 'done', payload = '{}' \
                     WHERE json_extract(payload, '$.sas.kind') = 'control.sas_commit'",
                    &[],
                )
                .map(drop)
            })
            .unwrap();
        node.transact(None, |t| node.sas_sent(t, &meta)).unwrap();
        queued(node, "control.sas_reveal");
        (run, body["commitment"].clone(), theirs)
    }

    /// The reveal's envelope is stored: sealed, though its run hasn't heard.
    fn seal_the_reveal(node: &Native) {
        node.databases()
            .unwrap()
            .store()
            .transaction(|tx| {
                let sealed = tx.execute(
                    "UPDATE outbox SET payload = json_set(payload, '$.env', json('{}')) \
                     WHERE json_extract(payload, '$.sas.kind') = 'control.sas_reveal'",
                    &[],
                )?;
                assert_eq!(sealed.changes, 1);
                Ok(())
            })
            .unwrap();
    }

    /// The relay called the sealed message of `kind` out of date, as the send
    /// path stores it: no envelope, and a mark that one was sent.
    fn refuse(node: &Native, kind: &str) {
        node.databases()
            .unwrap()
            .store()
            .transaction(|tx| {
                let refused = tx.execute(
                    "UPDATE outbox SET payload = \
                     json_set(json_remove(payload, '$.env'), '$.sent_before', json('true')) \
                     WHERE json_extract(payload, '$.sas.kind') = ?",
                    &[SqlValue::Text(kind.into())],
                )?;
                assert_eq!(refused.changes, 1);
                Ok(())
            })
            .unwrap();
    }

    fn refuse_the_reveal(node: &Native) {
        seal_the_reveal(node);
        refuse(node, "control.sas_reveal");
    }

    fn cancels(node: &Native) -> i64 {
        count(
            node,
            "SELECT COUNT(*) FROM outbox WHERE state = 'queued' \
             AND json_extract(payload, '$.sas.kind') = 'control.sas_cancel'",
        )
    }

    /// A restart between the queuing of a reveal and its seal: the reveal is
    /// never sent, so the peer is told that the commitment it would have
    /// opened is over. A sealed one may have gone out, and one that the relay
    /// refused did: nothing is withdrawn.
    #[tokio::test]
    async fn a_restart_withdraws_the_commitment_of_an_unsealed_reveal() {
        type Step = Option<fn(&Native)>;
        for (step, name) in [
            (None as Step, "queued"),
            (Some(seal_the_reveal), "sealed"),
            (Some(refuse_the_reveal), "refused"),
        ] {
            let sealed = step.is_some();
            let (_dir, node, group) = node();
            with_peer(&node, &group);
            let (_, ours, _) = with_a_queued_reveal(&node, &group);
            if let Some(step) = step {
                step(&node);
            }
            *node.sas_runs().lock().unwrap() = Runs::new();
            node.sas_recover().unwrap();
            assert_eq!(cancels(&node), i64::from(!sealed), "{name}");
            if !sealed {
                let (meta, body) = queued(&node, "control.sas_cancel");
                assert_eq!(body, json!({"commitment": ours, "epoch": 0}));
                assert_eq!(meta["epoch"], 0);
            }
            assert_eq!(
                count(
                    &node,
                    "SELECT COUNT(*) FROM outbox WHERE state = 'queued' \
                     AND json_extract(payload, '$.sas.kind') = 'control.sas_reveal'"
                ),
                0
            );
        }
    }

    /// Once the reveal is sealed its nonce is spent, also before the run
    /// hears of it: the peer's cancel comes too late, nothing is withdrawn,
    /// and an end is a warning. That holds after the relay refused it too.
    #[tokio::test]
    async fn a_sealed_reveal_counts_before_its_run_hears_of_it() {
        for step in [seal_the_reveal as fn(&Native), refuse_the_reveal] {
            let (_dir, node, group) = node();
            with_peer(&node, &group);
            let (run, _, theirs) = with_a_queued_reveal(&node, &group);
            step(&node);
            receive(
                &node,
                &group,
                "control.sas_cancel",
                &json!({"commitment": theirs, "epoch": 0}),
            );
            assert_eq!(view_of(&node, &group, &run)["state"], "exchanging");
            let next = agentconnect_core::rng::Rng::for_test("node/sas next")
                .array::<32>()
                .unwrap();
            receive(
                &node,
                &group,
                "control.sas_commit",
                &json!({"commitment": b64(&next), "epoch": 0, "peer": node.me()}),
            );
            let view = view_of(&node, &group, &run);
            assert_eq!(
                (&view["reason"], &view["warning"]),
                (&json!("peer_restarted"), &json!(true)),
                "{view}"
            );
            assert_eq!(cancels(&node), 0);
        }
    }

    /// A run that ended names nobody: what it had queued to name the peer's
    /// commitment is withdrawn, also after the relay refused it, and wouldn't be sealed
    /// either.
    #[tokio::test]
    async fn an_ended_run_names_no_commitment() {
        for refused in [false, true] {
            let (_dir, node, group) = node();
            with_peer(&node, &group);
            start(&node, &group);
            let theirs = b64(&agentconnect_core::rng::Rng::for_test("node/sas naming")
                .array::<32>()
                .unwrap());
            receive(
                &node,
                &group,
                "control.sas_commit",
                &json!({"answers": null, "commitment": theirs, "epoch": 0, "peer": node.me()}),
            );
            let (naming, body) = queued(&node, "control.sas_pair");
            assert_eq!(body["answers"], theirs);
            assert!(!node.sas_stale(&naming, 0));
            if refused {
                refuse(&node, "control.sas_pair");
            }
            receive(
                &node,
                &group,
                "control.sas_cancel",
                &json!({"commitment": theirs, "epoch": 0}),
            );
            assert_eq!(cancels(&node), 1);
            assert_eq!(
                count(
                    &node,
                    "SELECT COUNT(*) FROM outbox WHERE state = 'queued' \
                     AND json_extract(payload, '$.sas.kind') = 'control.sas_pair'"
                ),
                0
            );
            assert!(node.sas_stale(&naming, 0));
        }
    }

    /// A whole exchange through the node's calls: the peer's commitment
    /// received and a run started pair; once the relay accepts this
    /// instance's commitment its reveal is queued, and once sealed it is
    /// revealed; the peer's reveal, matching its commitment, completes it,
    /// and the code is derived by the core (which refuses it here: the
    /// fixture's group has no such member, so the run ends). Then the
    /// outbox's and the commit path's calls on a second run.
    #[tokio::test]
    async fn an_exchange_runs_through_the_nodes_calls() {
        let (_dir, node, group) = node();
        with_peer(&node, &group);
        let gid = b64_decode(&group, "group_id").unwrap();
        let theirs = agentconnect_core::rng::Rng::for_test("node/sas peer nonce")
            .array::<32>()
            .unwrap();
        let commitment = core_sas::commitment(&gid, 0, &peer(), 0xaa, &node.me(), &theirs);
        receive(
            &node,
            &group,
            "control.sas_commit",
            &json!({"commitment": b64(&commitment), "epoch": 0, "peer": node.me()}),
        );
        let run = start(&node, &group);
        assert_eq!(run["peer_instance"], "00000000000000aa", "{run}");
        let run = run["run"].as_str().unwrap().to_owned();
        let (meta, body) = queued(&node, "control.sas_commit");
        assert!(!node.sas_stale(&meta, 0), "this epoch's");
        assert!(node.sas_stale(&meta, 1), "an earlier epoch's");
        // While it runs, the cadence Update waits.
        assert!(node.transact(None, |t| node.sas_defer(t, &group)).unwrap());
        node.transact(None, |t| node.sas_sent(t, &meta)).unwrap();
        let (reveal, _) = queued(&node, "control.sas_reveal");
        node.transact(None, |t| node.sas_sealed(t, None)).unwrap();
        node.transact(None, |t| node.sas_sealed(t, Some(&reveal)))
            .unwrap();
        receive(
            &node,
            &group,
            "control.sas_reveal",
            &json!({"answers": body["commitment"], "epoch": 0, "nonce": b64(&theirs)}),
        );
        let view = view_of(&node, &group, &run);
        // The core refused the code: no such member in its group.
        assert_eq!(
            (&view["state"], &view["reason"]),
            (&json!("aborted"), &json!("epoch_changed")),
            "{view}"
        );
        // A second run: its send fails, and an epoch change finds nothing.
        let second = start(&node, &group)["run"].as_str().unwrap().to_owned();
        let (meta, _) = queued(&node, "control.sas_commit");
        node.transact(None, |t| node.sas_send_failed(t, &meta, "bad_request"))
            .unwrap();
        let view = view_of(&node, &group, &second);
        assert_eq!(view["reason"], "send_failed", "{view}");
        node.transact(None, |t| node.sas_epoch_changed(t, &group, None))
            .unwrap();
        assert!(!node.transact(None, |t| node.sas_defer(t, &group)).unwrap());
    }

    /// A commit that merged but whose bookkeeping failed ends the earlier
    /// epoch's run all the same (SPEC 11.3), and a message that failed
    /// leaves it: a code is never compared over a group that moved on.
    #[tokio::test]
    async fn a_merged_commit_that_fails_ends_the_run_under_way() {
        let (_dir, node, group) = node();
        with_peer(&node, &group);
        let run = start(&node, &group)["run"].as_str().unwrap().to_owned();
        let running = view_of(&node, &group, &run)["state"].clone();
        assert_ne!(running, json!("aborted"));
        let fail = |kind: &str, msg_id: &str, event: &Value| {
            let env = json!({"v": 0, "kind": kind, "msg_id": msg_id, "sender": "mbox-peer",
                "group_id": group, "epoch": 0, "ct": "Y3Q"});
            let failure = Failure {
                kind: Kind::Fails,
                group_id: None,
                reason: "ValueError".into(),
            };
            let state = node.fail_message(&env, &failure, Some(event), None, true);
            assert_eq!(state, Ok("failed".into()), "{msg_id}");
        };
        let message = json!({"type": "application", "sender": {"identity": peer()}});
        fail("application", "m-1", &message);
        assert_eq!(view_of(&node, &group, &run)["state"], running);
        // The core merged the commit: the group is in its next epoch.
        {
            let gid = b64_decode(&group, "group_id").unwrap();
            let databases = node.databases().unwrap();
            let client = databases.client().lock().unwrap();
            let mut g = client.load_group(&gid).unwrap().unwrap();
            let out = g.update(&client).unwrap();
            g.confirm_pending_commit(&client, &out.msg_id).unwrap();
        }
        let commit = json!({"type": "commit", "committer": {"identity": peer()}});
        fail("commit", "m-2", &commit);
        let view = view_of(&node, &group, &run);
        assert_eq!(
            (&view["state"], &view["reason"]),
            (&json!("aborted"), &json!("epoch_changed")),
            "{view}"
        );
    }

    /// A body that panics after a SAS call puts the runs back as a rollback
    /// does: no run kept, and the next transaction starts afresh.
    #[tokio::test]
    async fn a_panic_puts_the_runs_back() {
        let (_dir, node, group) = node();
        with_peer(&node, &group);
        let token = "human token";
        let human = HumanDigest::for_tests(token);
        let human = human.admit(token).unwrap();
        let panicked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            node.transact(None, |t| {
                then_panic(true, || {
                    node.with_runs(t, Some(&group), |h, runs| {
                        run::start(&human, h, runs, &group, &peer(), None, false).unwrap();
                        Ok(())
                    })
                })
            })
        }));
        assert!(panicked.is_err());
        assert_eq!(node.sas_runs().lock().unwrap().len(), 0, "no run kept");
        // The next transaction keeps what it starts.
        start(&node, &group);
        assert_eq!(node.sas_runs().lock().unwrap().len(), 1);
    }

    /// A run's call that fails puts the runs back at once, and fails its
    /// transaction as the node reports it: the store's failure transient,
    /// the core's and an unreadable state the message's alone.
    #[tokio::test]
    async fn a_failing_call_puts_the_runs_back_and_reports_its_kind() {
        let (_dir, node, group) = node();
        with_peer(&node, &group);
        let token = "human token";
        let human = HumanDigest::for_tests(token);
        let human = human.admit(token).unwrap();
        let cases = [
            (
                Error::Storage(StorageError::Backend("x".into())),
                Kind::Transient,
                "StorageError",
            ),
            // What no retry passes fails alone, as every store failure is
            // read (`Failure::of_storage`): a row no reader can interpret, a
            // store transaction asked for under the core's lock.
            (
                Error::Storage(StorageError::Corrupt("sas_sent.epoch".into())),
                Kind::Fails,
                "CorruptRow",
            ),
            (
                Error::Storage(StorageError::LockOrder("sas".into())),
                Kind::Fails,
                "LockOrder",
            ),
            (Error::Core("x".into()), Kind::Fails, "CoreError"),
            // A core failure that may pass: the message is tried again.
            (Error::Transient("x".into()), Kind::Transient, "transient"),
            (Error::State("x"), Kind::Fails, "SasState"),
        ];
        for (error, kind, reason) in cases {
            let got = node.transact(None, |t| {
                node.with_runs(t, Some(&group), |h, runs| {
                    run::start(&human, h, runs, &group, &peer(), None, false)
                        .map_err(|e| -> Error { panic!("{e}") })?;
                    Err::<(), _>(error)
                })
            });
            let got = got.unwrap_err();
            assert_eq!((got.kind, got.reason.as_str()), (kind, reason));
            assert_eq!(got.group_id.as_deref(), Some(group.as_str()));
            assert_eq!(node.sas_runs().lock().unwrap().len(), 0);
        }
    }

    /// The core's failures as a run reads them, by kind: one that may pass
    /// (storage, keys, randomness, internal) or a panic is transient, any
    /// other a refusal; the epoch is read strictly, so a failure that may
    /// pass is never taken for epoch 0.
    #[test]
    fn a_core_failure_that_may_pass_is_transient() {
        use agentconnect_core::Error as Core;
        for e in [
            Core::Storage("disk".into()),
            Core::StorageKey,
            Core::Rng,
            Core::Internal("x"),
        ] {
            assert!(matches!(core(&e), Error::Transient(_)), "{e:?}");
        }
        for e in [Core::UnknownMember, Core::NotPermitted("x")] {
            assert!(matches!(core(&e), Error::Core(_)), "{e:?}");
        }
        let panicked = caught::<()>(|| panic!("in the core"));
        assert!(matches!(panicked, Err(Error::Transient(ref why)) if why == "panic"));
        assert!(matches!(caught(|| Ok(1)), Ok(1)));
    }

    /// The host's own answers: this instance, a member marked verified at
    /// an epoch, and a group the core doesn't hold refused as the core's.
    #[tokio::test]
    async fn the_host_answers_for_the_node() {
        let (_dir, node, group) = node();
        with_peer(&node, &group);
        node.transact(None, |t| {
            let mut host = SasHost::new(t);
            assert_eq!(
                host.instance(),
                format!("{:016x}", node.instance().instance_id())
            );
            let mut confirm = |who: &str, instance: &str| {
                host.confirm_instance(&group, who, instance, 3, None)
                    .unwrap()
            };
            assert!(!confirm(&peer(), "00000000000000bb"), "another one's id");
            assert!(!confirm("ac:v0:nobody", "00000000000000aa"));
            assert!(confirm(&peer(), "00000000000000aa"));
            let unknown = b64(&[0; 16]);
            assert!(matches!(
                host.has_pending_commit(&unknown),
                Err(Error::Core(_))
            ));
            assert_eq!(
                host.core_epoch(&unknown).unwrap(),
                0,
                "a refusal reads as 0"
            );
            Ok(())
        })
        .unwrap();
        assert_eq!(
            count(
                &node,
                "SELECT COUNT(*) FROM members WHERE verified = 1 AND verified_epoch = 3"
            ),
            1
        );
    }

    /// The host's epoch read is strict: one the core's store fails (its
    /// group tables gone under the open node) is a failure that may pass,
    /// for the run's step to try again, never epoch 0, which the run's
    /// checks would take for another epoch.
    #[tokio::test]
    async fn an_epoch_the_cores_store_fails_is_retried_not_read_as_0() {
        use std::sync::Arc;

        use crate::platform::{FakeClock, KeyStore as _, MemoryKeyStore, TokioTimer};

        let keys = Arc::new(MemoryKeyStore::new());
        let clock = Arc::new(FakeClock::new(Duration::from_hours(482_136)));
        let (dir, node, group) =
            crate::node::test_support::node_on_keys(clock, Arc::new(TokioTimer), keys.clone());
        let key = keys.get(crate::identity::DB_KEY).unwrap().unwrap();
        let key = agentconnect_core::DbKey::from_bytes(&key).unwrap();
        let mls = agentconnect_core::provider::open_keyed(
            &dir.path().join(crate::data_dir::MLS_DB),
            &key,
            rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE,
        )
        .unwrap();
        let tables: Vec<String> = mls
            .prepare("SELECT name FROM sqlite_master WHERE type = 'table' AND name LIKE 'openmls%'")
            .unwrap()
            .query_map([], |row| row.get(0))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        assert_ne!(tables, Vec::<String>::new());
        for table in tables {
            mls.execute_batch(&format!("DROP TABLE \"{table}\""))
                .unwrap();
        }
        node.transact(None, |t| {
            let mut host = SasHost::new(t);
            assert!(matches!(host.core_epoch(&group), Err(Error::Transient(_))));
            Ok(())
        })
        .unwrap();
    }

    /// A ceremony message whose event names no epoch is nobody's: dropped.
    #[tokio::test]
    async fn a_message_without_an_epoch_is_dropped() {
        let (_dir, node, group) = node();
        let event = json!({"type": "application", "sender": {"identity": peer()}});
        let inner = json!({"kind": "control.sas_commit"});
        node.transact(None, |t| {
            node.sas_message(t, &group, &event, inner.as_object().unwrap())
        })
        .unwrap();
        assert!(node.sas_runs().lock().unwrap().is_empty());
    }

    /// How the human was told that runs ended: each one's reason, and
    /// whether it was a warning.
    fn ends_told(node: &Native) -> Vec<Vec<SqlValue>> {
        let databases = node.databases().unwrap();
        let sql = "SELECT json_extract(data, '$.reason'), json_extract(data, '$.warning') \
                   FROM events WHERE type = 'sas_aborted'";
        let rows = databases.store().transaction(|tx| tx.query(sql, &[]));
        rows.unwrap()
    }

    fn rolled_back() -> Failure {
        Failure {
            kind: Kind::Transient,
            group_id: None,
            reason: "test".into(),
        }
    }

    /// A run whose end was lost: the peer's bad reveal ended it after its own
    /// reveal went out, and the message's transaction rolled back. Its id.
    fn with_a_lost_warning(node: &Native, group: &str) -> String {
        let (run, ours, _) = with_a_queued_reveal(node, group);
        seal_the_reveal(node);
        let (reveal, _) = queued(node, "control.sas_reveal");
        node.transact(None, |t| node.sas_sealed(t, Some(&reveal)))
            .unwrap();
        let wrong = agentconnect_core::rng::Rng::for_test("node/sas wrong nonce")
            .array::<32>()
            .unwrap();
        let inner = json!({"v": 0, "seq": 1, "sender": peer(), "instance_id": "00000000000000aa",
            "to": [node.me()], "hop": 0, "origin": "human", "kind": "control.sas_reveal",
            "body": {"answers": ours, "epoch": 0, "nonce": b64(&wrong)}});
        let event = json!({"type": "application", "epoch": 0,
            "sender": {"identity": peer(), "instance_id_hex": "00000000000000aa"}});
        let got = node.transact(None, |t| {
            node.sas_message(t, group, &event, inner.as_object().unwrap())?;
            Err::<(), _>(rolled_back())
        });
        assert!(got.is_err());
        run
    }

    /// A start counts a warning that was lost with its step: the human reads
    /// why the runs stopped first.
    #[tokio::test]
    async fn a_start_counts_a_warning_that_rolled_back() {
        let (_dir, node, group) = node();
        with_peer(&node, &group);
        with_a_lost_warning(&node, &group);
        let databases = node.databases().unwrap();
        let one = |tx: &mut dyn Tx| store::sas::set_warnings(tx, &group, &peer(), 1, &[]);
        databases.store().transaction(one).unwrap();
        let start = |acknowledge| {
            human_op(&node, &group, |human, h, runs| {
                match run::start(human, h, runs, &group, &peer(), None, acknowledge) {
                    Err(RunError::Refused(e)) => Ok(Json::String(e.code)),
                    other => other,
                }
            })
        };
        assert_eq!(start(false), json!("sas_stopped"));
        assert_eq!(start(true)["state"], "waiting");
    }

    /// The outbox drops the reveal of a run that a rolled-back step ended
    /// before the timer looks at it: the end is told all the same. Nothing says
    /// any more that the reveal was never sealed, so no cancel goes out.
    #[tokio::test]
    async fn an_end_that_rolled_back_is_told_after_its_reveal_was_dropped() {
        let (_dir, node, group) = node();
        with_peer(&node, &group);
        with_a_queued_reveal(&node, &group);
        let (reveal, _) = queued(&node, "control.sas_reveal");
        let got = node.transact(None, |t| {
            node.sas_send_failed(t, &reveal, "bad_request")?;
            Err::<(), _>(rolled_back())
        });
        assert!(got.is_err());
        assert!(node.sas_stale(&reveal, 0), "the outbox drops it");
        let drops = "UPDATE outbox SET state = 'failed' \
                     WHERE json_extract(payload, '$.sas.kind') = 'control.sas_reveal'";
        let databases = node.databases().unwrap();
        let dropped = databases.store().transaction(|tx| tx.execute(drops, &[]));
        assert_eq!(dropped.unwrap().changes, 1);
        node.sas_step().unwrap();
        let told = [[SqlValue::Text("send_failed".into()), SqlValue::Integer(0)]];
        assert_eq!(ends_told(&node), told);
        assert_eq!(cancels(&node), 0);
    }

    /// An end and its warning aren't lost when their step rolls back. A pass of
    /// the timer tells them, once, and one that fails itself leaves them to the
    /// next.
    #[tokio::test]
    async fn an_end_that_rolled_back_is_told_later() {
        let (_dir, node, group) = node();
        with_peer(&node, &group);
        let run = with_a_lost_warning(&node, &group);
        assert_eq!(view_of(&node, &group, &run)["state"], "aborted");
        assert_eq!(ends_told(&node).len(), 0);
        let failed = node.transact(None, |t| {
            node.with_runs(t, None, run::step)?;
            Err::<(), _>(rolled_back())
        });
        assert!(failed.is_err());
        assert_eq!(ends_told(&node).len(), 0);
        for _ in 0..2 {
            node.sas_step().unwrap();
            let warned = [[SqlValue::Text("bad_reveal".into()), SqlValue::Integer(1)]];
            assert_eq!(ends_told(&node), warned);
        }
        let view = view_of(&node, &group, &run);
        assert_eq!(
            (&view["reason"], &view["warning"]),
            (&json!("bad_reveal"), &json!(true)),
            "{view}"
        );
        assert_eq!(cancels(&node), 0, "its nonce is out");
    }

    /// A step that spends a run's nonce (its send failed, so it ends) and
    /// then rolls back with its transaction can't give the nonce back: the
    /// run ends, failed. Nothing was revealed, so the next pass of the timer
    /// cancels its commitment and tells the end without a warning. Two calls
    /// in one transaction share its first mark.
    #[tokio::test]
    async fn a_rolled_back_step_that_spent_a_nonce_fails_its_run() {
        let (_dir, node, group) = node();
        with_peer(&node, &group);
        let run = start(&node, &group)["run"].as_str().unwrap().to_owned();
        let (meta, _) = queued(&node, "control.sas_commit");
        let got = node.transact(None, |t| {
            assert!(node.sas_defer(t, &group)?);
            node.sas_send_failed(t, &meta, "bad_request")?;
            Err::<(), _>(Failure {
                kind: Kind::Fails,
                group_id: None,
                reason: "test".into(),
            })
        });
        assert!(got.is_err());
        let view = view_of(&node, &group, &run);
        assert_eq!(
            (&view["state"], &view["reason"], &view["warning"]),
            (&json!("aborted"), &json!("failed"), &json!(false)),
            "{view}"
        );
        assert_eq!(cancels(&node), 0);
        node.sas_step().unwrap();
        let told = [[SqlValue::Text("send_failed".into()), SqlValue::Integer(0)]];
        assert_eq!(ends_told(&node), told);
        assert_eq!(cancels(&node), 1);
    }

    /// A whole exchange with a peer that is a member of the core's group:
    /// the run completes, and its code is the one the core gives for the
    /// two nonces revealed.
    #[tokio::test]
    async fn an_exchange_with_a_member_gives_the_cores_code() {
        use std::sync::Arc;

        use agentconnect_core::clock::FakeClock;
        use agentconnect_core::group::Client;
        use agentconnect_core::rng::Rng;
        use agentconnect_core::{Identity, Invite, MemoryStore};

        let (_dir, node, group) = node();
        let gid = b64_decode(&group, "group_id").unwrap();
        // The peer joins the node's group through an invite of the node's.
        let databases = node.databases().unwrap();
        let (them, instance_id) = {
            let client = databases.client().lock().unwrap();
            let rng = Rng::for_test("node/sas member");
            let id = Identity::generate(&rng).unwrap();
            let inst = id.create_instance(&rng, client.clock()).unwrap();
            let clock = Arc::new(FakeClock::new(Duration::from_hours(482_136)));
            let joiner = Client::new(
                MemoryStore::new(),
                Rng::for_test("node/sas member client"),
                inst,
                clock,
            )
            .unwrap();
            let invite = Invite::create(
                client.rng(),
                client.clock(),
                "relay.example.org",
                Duration::from_secs(60),
            )
            .unwrap();
            let request = joiner.create_join_request(invite.secret(), "j").unwrap();
            let verified = client
                .verify_join_request(&request, &invite, &request.mailbox_id)
                .unwrap();
            let mut g = client.load_group(&gid).unwrap().unwrap();
            let out = g.add_member(&client, &verified, &invite, true).unwrap();
            g.confirm_pending_commit(&client, &out.msg_id).unwrap();
            (
                joiner.instance().identity().to_owned(),
                joiner.instance().instance_id(),
            )
        };
        let instance = format!("{instance_id:016x}");
        with_member(&node, &group, &them, &instance);
        let theirs = Rng::for_test("node/sas member nonce")
            .array::<32>()
            .unwrap();
        let commitment = core_sas::commitment(&gid, 1, &them, instance_id, &node.me(), &theirs);
        let from = (them.as_str(), instance.as_str(), 1);
        receive_from(
            &node,
            &group,
            from,
            "control.sas_commit",
            &json!({"commitment": b64(&commitment), "epoch": 1, "peer": node.me()}),
        );
        let run = start_with(&node, &group, &them)["run"]
            .as_str()
            .unwrap()
            .to_owned();
        let (meta, body) = queued(&node, "control.sas_commit");
        node.transact(None, |t| node.sas_sent(t, &meta)).unwrap();
        let (reveal, revealed) = queued(&node, "control.sas_reveal");
        node.transact(None, |t| node.sas_sealed(t, Some(&reveal)))
            .unwrap();
        receive_from(
            &node,
            &group,
            from,
            "control.sas_reveal",
            &json!({"answers": body["commitment"], "epoch": 1, "nonce": b64(&theirs)}),
        );
        let view = view_of(&node, &group, &run);
        assert_eq!(view["state"], "done", "{view}");
        let mine: [u8; 32] = b64_decode(revealed["nonce"].as_str().unwrap(), "nonce")
            .unwrap()
            .try_into()
            .unwrap();
        let client = databases.client().lock().unwrap();
        let direct = client
            .load_group(&gid)
            .unwrap()
            .unwrap()
            .sas_code(
                &client,
                1,
                &SasNonce::from_bytes(mine),
                &them,
                instance_id,
                &theirs,
            )
            .unwrap();
        assert_eq!(view["sas"]["decimal"], direct.decimal());
        assert_eq!(view["sas"]["emoji_indices"], json!(direct.emoji_indices()));
    }

    /// A peer joined into the node's group through an invite of the
    /// node's, in the core: its identity and instance id.
    pub(super) fn joined_member<T: Transport + 'static, M: Timer + 'static>(
        node: &Node<T, M>,
        gid: &[u8],
    ) -> (String, u64) {
        use std::sync::Arc;

        use agentconnect_core::clock::FakeClock;
        use agentconnect_core::group::Client;
        use agentconnect_core::rng::Rng;
        use agentconnect_core::{Identity, Invite, MemoryStore};

        let databases = node.databases().unwrap();
        let client = databases.client().lock().unwrap();
        let rng = Rng::for_test("node/sas route member");
        let id = Identity::generate(&rng).unwrap();
        let inst = id.create_instance(&rng, client.clock()).unwrap();
        let clock = Arc::new(FakeClock::new(Duration::from_hours(482_136)));
        let joiner = Client::new(
            MemoryStore::new(),
            Rng::for_test("node/sas route member client"),
            inst,
            clock,
        )
        .unwrap();
        let invite = Invite::create(
            client.rng(),
            client.clock(),
            "relay.example.org",
            Duration::from_secs(60),
        )
        .unwrap();
        let request = joiner.create_join_request(invite.secret(), "j").unwrap();
        let verified = client
            .verify_join_request(&request, &invite, &request.mailbox_id)
            .unwrap();
        let mut g = client.load_group(gid).unwrap().unwrap();
        let out = g.add_member(&client, &verified, &invite, true).unwrap();
        g.confirm_pending_commit(&client, &out.msg_id).unwrap();
        (
            joiner.instance().identity().to_owned(),
            joiner.instance().instance_id(),
        )
    }

    /// `method` on `target` through `router` with `token` and `body`: the
    /// answer's status and JSON; for a refusal before the route, its status
    /// and `null`.
    async fn route_call<M: Timer + 'static>(
        router: &crate::api_server::router::Router<NativeTransport, M>,
        conn: &crate::api_server::Conn,
        token: &str,
        method: &str,
        target: &str,
        body: &Value,
    ) -> (u16, Value) {
        use crate::api_server::head::{end_of_head, parse};
        use crate::api_server::{Routes as _, Watch};

        let body = body.to_string();
        let text = format!(
            "{method} {target} HTTP/1.1\r\nAuthorization: Bearer {token}\r\n\
             Content-Length: {}\r\n\r\n",
            body.len()
        );
        let n = end_of_head(text.as_bytes()).unwrap().unwrap();
        let head = parse(&text.as_bytes()[..n]).unwrap();
        let found = match router.route(&head, conn) {
            Ok(found) => found,
            Err(refused) => return (refused.status, Value::Null),
        };
        // A detached call is always answered: no client leaves it.
        match router
            .run(found, body.into_bytes(), Watch::detached())
            .await
        {
            Some(answer) => (answer.status, Value::from(&answer.payload)),
            None => (0, Value::Null),
        }
    }

    /// The routes of a node, as its human calls them.
    struct Humans {
        node: std::sync::Arc<Node<NativeTransport, ManualTimer>>,
        router: crate::api_server::router::Router<NativeTransport, ManualTimer>,
        token: String,
        group: String,
        /// Its clock can be set, and a sleep of the machine moves it alone.
        clock: std::sync::Arc<crate::platform::FakeClock>,
        /// Time that passes, on the clock too.
        timer: std::sync::Arc<ManualTimer>,
        dir: tempfile::TempDir,
    }

    impl Humans {
        fn new() -> Self {
            let clock = std::sync::Arc::new(crate::platform::FakeClock::new(Duration::from_hours(
                482_136,
            )));
            let timer = std::sync::Arc::new(ManualTimer::new(std::sync::Arc::clone(&clock)));
            let (dir, node, group) = crate::node::test_support::node_on(
                std::sync::Arc::clone(&clock),
                std::sync::Arc::clone(&timer),
            );
            let token = std::fs::read_to_string(dir.path().join(crate::tokens::HUMAN_TOKEN_FILE))
                .unwrap()
                .trim()
                .to_owned();
            let node = std::sync::Arc::new(node);
            Self {
                router: crate::api_server::router::Router::new(std::sync::Arc::clone(&node)),
                node,
                token,
                group,
                clock,
                timer,
                dir,
            }
        }

        async fn call(&self, method: &str, path: &str, body: &Value) -> (u16, Value) {
            let conn = crate::api_server::Conn {
                restricted: false,
                peer: None,
                human_allowed: true,
                restricted_allowed: false,
            };
            let target = format!("/v0/groups/{}{path}", self.group);
            route_call(&self.router, &conn, &self.token, method, &target, body).await
        }

        /// A member joined, and a comparison with it whose code is shown: the
        /// member, its instance and the run.
        async fn compared(&self) -> (String, String, String) {
            self.compared_as(None).await
        }

        /// What the member calls itself from now on, as its card says it.
        fn call_it(&self, them: &str, name: Option<&str>) {
            let sql = "UPDATE members SET display_name = ? WHERE group_id = ? AND identity = ?";
            let name = name.map_or(SqlValue::Null, |n| SqlValue::Text(n.into()));
            let group = SqlValue::Text(self.group.clone());
            self.node
                .tx(|tx| {
                    tx.execute(sql, &[name, group, SqlValue::Text(them.into())])
                        .map(drop)
                })
                .unwrap();
        }

        /// [`Self::compared`], with a member that has this name as it starts.
        async fn compared_as(&self, name: Option<&str>) -> (String, String, String) {
            use agentconnect_core::rng::Rng;

            let (node, group) = (&*self.node, &self.group);
            let gid = b64_decode(group, "group_id").unwrap();
            let (them, instance_id) = joined_member(node, &gid);
            let instance = format!("{instance_id:016x}");
            with_member(node, group, &them, &instance);
            self.call_it(&them, name);
            // The peer's commitment first, so the run pairs at once.
            let theirs = Rng::for_test("node/sas route member nonce")
                .array::<32>()
                .unwrap();
            let commitment = core_sas::commitment(&gid, 1, &them, instance_id, &node.me(), &theirs);
            let from = (them.as_str(), instance.as_str(), 1);
            receive_from(
                node,
                group,
                from,
                "control.sas_commit",
                &json!({"commitment": b64(&commitment), "epoch": 1, "peer": node.me()}),
            );
            let start = format!("/members/{them}/sas");
            let (status, started) = self.call("POST", &start, &json!({})).await;
            assert_eq!(status, 200, "{started}");
            let run = started["run"].as_str().unwrap().to_owned();
            let said = format!("/sas/runs/{run}/peer-started");
            let (status, said) = self.call("POST", &said, &json!({})).await;
            assert_eq!(
                (status, &said["peer_started"]),
                (200, &json!(true)),
                "{said}"
            );
            // The relay takes this instance's commitment, its reveal is
            // sealed, and the peer's reveal completes the exchange.
            let (meta, body) = queued(node, "control.sas_commit");
            node.transact(None, |t| node.sas_sent(t, &meta)).unwrap();
            let (reveal, _) = queued(node, "control.sas_reveal");
            node.transact(None, |t| node.sas_sealed(t, Some(&reveal)))
                .unwrap();
            receive_from(
                node,
                group,
                from,
                "control.sas_reveal",
                &json!({"answers": body["commitment"], "epoch": 1, "nonce": b64(&theirs)}),
            );
            let target = format!("/sas/runs/{run}");
            let (status, shown) = self.call("GET", &target, &json!({})).await;
            assert_eq!((status, &shown["state"]), (200, &json!("done")), "{shown}");
            (them, instance, run)
        }

        /// The human read the same code.
        async fn same(&self, them: &str, run: &str) {
            let target = format!("/members/{them}/verify");
            let (status, marked) = self.call("POST", &target, &json!({"run": run})).await;
            assert_eq!((status, marked), (200, json!({"verified": true})));
        }

        /// Another device in the group since `epoch`, of an identity: its
        /// instance and its device key.
        fn device(
            &self,
            of: &str,
            label: &str,
            epoch: i64,
        ) -> (crate::admissions::Instance, String) {
            let key = agentconnect_core::rng::Rng::for_test(label)
                .array::<32>()
                .unwrap();
            let new = crate::admissions::Instance {
                identity: of.to_owned(),
                instance_id: "00000000000000d1".to_owned(),
                mailbox_id: agentconnect_core::identity::mailbox_id(&key),
            };
            crate::node::test_support::let_in(&self.node, &self.group, &new, false);
            self.node
                .databases()
                .unwrap()
                .store()
                .transaction(|tx| {
                    let mut all = crate::store::admissions::load(tx, &self.group)?
                        .all()
                        .to_vec();
                    let new = all.last_mut().unwrap();
                    (new.since, new.confirmed) = (epoch, false);
                    let known = crate::admissions::Admissions::new(all);
                    crate::store::admissions::save(tx, &self.group, &known)
                })
                .unwrap();
            (new, crate::device_key::device_key(&key))
        }

        fn confirmed(&self, instance: &crate::admissions::Instance) -> bool {
            self.node
                .tx(|tx| crate::store::admissions::load(tx, &self.group))
                .unwrap()
                .confirmed(instance)
        }

        /// The refusal's code, or `None` if the device was confirmed.
        async fn confirm(&self, path: &str, key: &str, since: i64) -> Option<String> {
            let body = json!({"device_key": key, "joined_epoch": since});
            let (status, said) = self.call("POST", path, &body).await;
            if status == 200 {
                assert_eq!(said, json!({"verified": true}));
                return None;
            }
            Some(said["code"].as_str().unwrap().to_owned())
        }
    }

    /// A whole comparison driven through the local API's router, as the
    /// human's client drives it: the run started by the route (its id the
    /// one the answer gives), the peer's start said, the exchange done, the
    /// code read by the route, and the member marked verified by the route
    /// with that run. The recorded route cases can't start a run (its id is
    /// drawn at random), so this is where marking verified is pinned end to
    /// end.
    #[tokio::test]
    async fn a_member_is_verified_through_the_routes() {
        let humans = Humans::new();
        let (them, _, run) = humans.compared().await;
        humans.same(&them, &run).await;
        let (node, group) = (&humans.node, &humans.group);
        let member = node
            .databases()
            .unwrap()
            .store()
            .transaction(|tx| members::of(tx, group))
            .unwrap()
            .into_iter()
            .find(|m| m.identity == them)
            .unwrap();
        assert!(member.verified);
        assert_eq!(member.verified_epoch, Some(1));
    }

    /// A member that changes its name between the code and the yes is verified
    /// under the name that its human was shown, never under the later one: the
    /// run says so before the answer, and the answer says it too.
    #[tokio::test]
    async fn a_name_that_changes_before_the_yes_is_told_and_not_recorded() {
        for (now, told) in [
            (Some("Marko"), Some(json!("Marko"))),
            (None, Some(Value::Null)),
            // Looks the same.
            (Some("  Priya "), None),
        ] {
            let humans = Humans::new();
            let (them, _, run) = humans.compared_as(Some("Priya")).await;
            let target = format!("/sas/runs/{run}");
            let (_, before) = humans.call("GET", &target, &json!({})).await;
            assert_eq!(before.get("renamed_to"), None, "{before}");
            humans.call_it(&them, now);
            let (_, shown) = humans.call("GET", &target, &json!({})).await;
            assert_eq!(shown["peer_name"], "Priya", "{now:?}");
            assert_eq!(shown.get("renamed_to"), told.as_ref(), "{now:?}");
            let verify = format!("/members/{them}/verify");
            // What a client says of the name counts for nothing.
            let body = json!({"run": run, "name": "Marko", "peer_name": "Marko"});
            let (status, said) = humans.call("POST", &verify, &body).await;
            assert_eq!((status, &said["verified"]), (200, &json!(true)));
            assert_eq!(said.get("renamed_to"), told.as_ref(), "{now:?}");
            let (group, me) = (&humans.group, humans.node.me());
            let view = humans
                .node
                .tx(|tx| crate::store::names::view(tx, group, &them, &me, now, true))
                .unwrap();
            let was = told.as_ref().map(|_| "Priya");
            assert_eq!(view.name_when_verified.as_deref(), was, "{now:?}");
            assert!(view.verified_name_recorded, "{now:?}");
        }
    }

    /// The run names the device that is confirmed, so an answer that names one
    /// itself is refused; one that takes a mark back names it whole.
    #[tokio::test]
    async fn verify_takes_an_instance_only_to_take_its_mark_back() {
        let humans = Humans::new();
        let (them, instance, run) = humans.compared().await;
        humans.same(&them, &run).await;
        let verify = format!("/members/{them}/verify");
        let named = "the run names the instance that was compared";
        let shape = "instance must be 16 lowercase hex characters";
        for (body, message) in [
            (json!({"run": run, "instance": instance}), named),
            (json!({"run": run, "instance": 1}), named),
            (
                json!({"verified": false, "instance": &instance[1..]}),
                shape,
            ),
            (
                json!({"verified": false, "instance": "A".repeat(16)}),
                shape,
            ),
            (json!({"verified": false, "instance": 1}), shape),
        ] {
            let (status, said) = humans.call("POST", &verify, &body).await;
            assert_eq!(
                (status, &said["code"]),
                (400, &json!("bad_request")),
                "{body}"
            );
            assert_eq!(said["message"], json!(message), "{body}");
        }
        let unknown = json!({"verified": false, "instance": "0".repeat(16)});
        assert_eq!(humans.call("POST", &verify, &unknown).await.0, 404);
        assert_eq!(confirmed(&humans), [true, true], "nothing was taken back");
        let known = json!({"verified": false, "instance": instance});
        let back = humans.call("POST", &verify, &known).await;
        assert_eq!(back, (200, json!({"verified": false})));
        assert_eq!(confirmed(&humans), [true, false]);
    }

    /// Whether each device that was ever in the group is verified, this one
    /// first.
    fn confirmed(humans: &Humans) -> Vec<bool> {
        let known = humans
            .node
            .tx(|tx| crate::store::admissions::load(tx, &humans.group))
            .unwrap();
        known.all().iter().map(|a| a.confirmed).collect()
    }

    /// "Same" says nothing of a device that left the group, or came back,
    /// after the code was shown: it is refused, and nobody is verified.
    #[tokio::test]
    async fn same_code_is_refused_for_a_device_that_left_or_came_back() {
        for (left, member_gone, expected) in [
            (false, false, (409, "stale_epoch")),
            (true, false, (409, "stale_epoch")),
            (true, true, (404, "not_found")),
        ] {
            let humans = Humans::new();
            let (them, _, run) = humans.compared().await;
            humans
                .node
                .tx(|tx| {
                    use crate::store::admissions;

                    let mut all = admissions::load(tx, &humans.group)?.all().to_vec();
                    let theirs = all.last_mut().unwrap();
                    (theirs.in_group, theirs.since) = (!left, 2);
                    if member_gone {
                        tx.execute(
                            "DELETE FROM members WHERE identity = ?",
                            &[SqlValue::Text(them.clone())],
                        )?;
                    }
                    admissions::save(tx, &humans.group, &crate::admissions::Admissions::new(all))
                })
                .unwrap();
            let verify = format!("/members/{them}/verify");
            let (status, said) = humans.call("POST", &verify, &json!({"run": run})).await;
            assert_eq!((status, said["code"].as_str().unwrap()), expected, "{said}");
            assert_eq!(confirmed(&humans), [true, false]);
        }
    }

    /// After "same code" the other human names their further devices: each is
    /// confirmed alone, if it was there at the comparison. It isn't before
    /// the answer, for one that came later or back, for a device of anybody
    /// else, or once the comparison doesn't count any more.
    #[tokio::test]
    async fn further_devices_are_confirmed_after_a_comparison() {
        let humans = Humans::new();
        let (them, first, run) = humans.compared().await;
        let path = format!("/sas/runs/{run}/devices");
        let (other, key) = humans.device(&them, "a further device", 1);
        let (own, own_key) = humans.device(&humans.node.me(), "an own device", 1);
        let (late, late_key) = humans.device(&them, "a device that came later", 2);
        let refused = |code: &str| Some(code.to_owned());
        assert_eq!(humans.confirm(&path, &key, 1).await, refused("not_done"));
        humans.same(&them, &run).await;
        assert!(!humans.confirmed(&other), "only the one compared");
        for (key, since, code) in [
            (&late_key, 2, "stale_epoch"),
            // As it was before it came back.
            (&late_key, 1, "device_changed"),
            (&key, 0, "device_changed"),
            (&own_key, 1, "device_changed"),
        ] {
            assert_eq!(humans.confirm(&path, key, since).await, refused(code));
        }
        let unknown = humans.confirm("/sas/runs/none/devices", &key, 1).await;
        assert_eq!(unknown, refused("not_found"));
        assert_eq!(humans.confirm(&path, &key, 1).await, None);
        assert!(humans.confirmed(&other));
        assert!(!humans.confirmed(&own) && !humans.confirmed(&late));
        // The comparison is taken back: it vouches for nobody any more.
        let verify = format!("/members/{them}/verify");
        for id in [&other.instance_id, &first] {
            let back = json!({"verified": false, "instance": id});
            assert_eq!(humans.call("POST", &verify, &back).await.0, 200);
        }
        assert_eq!(humans.confirm(&path, &key, 1).await, refused("stale_epoch"));
        assert!(!humans.confirmed(&other));
    }

    /// A further device that is confirmed after a rename leaves the name of the
    /// comparison as it is: nobody compared codes under the new one.
    #[tokio::test]
    async fn a_further_device_keeps_the_name_of_the_comparison() {
        let humans = Humans::new();
        let (them, _, run) = humans.compared_as(Some("Priya")).await;
        let (other, key) = humans.device(&them, "a further device", 1);
        humans.same(&them, &run).await;
        humans.call_it(&them, Some("Marko"));
        let path = format!("/sas/runs/{run}/devices");
        assert_eq!(humans.confirm(&path, &key, 1).await, None);
        assert!(humans.confirmed(&other));
        let (group, me) = (&humans.group, humans.node.me());
        let view = humans
            .node
            .tx(|tx| crate::store::names::view(tx, group, &them, &me, Some("Marko"), true))
            .unwrap();
        assert_eq!(view.name_when_verified.as_deref(), Some("Priya"));
    }

    /// The further devices have the time an answer has, and a newer
    /// comparison with the member ends it.
    #[tokio::test]
    async fn a_comparison_vouches_for_further_devices_only_for_a_while() {
        for newer in [false, true] {
            let humans = Humans::new();
            let (them, _, run) = humans.compared().await;
            let (other, key) = humans.device(&them, "a further device", 1);
            humans.same(&them, &run).await;
            if newer {
                start_with(&*humans.node, &humans.group, &them);
            } else {
                humans.clock.advance(Duration::from_secs(601));
            }
            let path = format!("/sas/runs/{run}/devices");
            let refused = humans.confirm(&path, &key, 1).await;
            assert_eq!(refused.as_deref(), Some("stale_epoch"), "newer: {newer}");
            assert!(!humans.confirmed(&other));
        }
    }

    /// The time for the further devices is 600 s from the answer, however late
    /// after the code that came, and whether or not the timer ran meanwhile.
    /// Neither a clock that is put back nor a sleep of the machine makes it
    /// longer.
    #[tokio::test]
    async fn further_devices_have_600_seconds_from_the_answer() {
        #[derive(Clone, Copy)]
        enum Then {
            Pass(u64),
            Sleep(u64),
            Back(u64),
            Look,
        }
        use Then::{Back, Look, Pass, Sleep};
        use agentconnect_core::clock::Clock as _;

        for (shown, then, counts) in [
            (590, &[Pass(20)][..], true),
            (590, &[Pass(20), Look], true),
            (590, &[Pass(600), Look], true),
            (590, &[Pass(601)], false),
            (590, &[Pass(601), Look], false),
            (0, &[Pass(590), Look], true),
            (0, &[Sleep(601)], false),
            (0, &[Sleep(601), Look, Back(601)], false),
            (0, &[Back(3600), Pass(590), Look], true),
            (0, &[Back(3600), Pass(601)], false),
            (0, &[Pass(590), Back(590), Pass(590), Back(590)], false),
            (0, &[Pass(590), Back(590), Look, Pass(590), Look], false),
        ] {
            let humans = Humans::new();
            let (them, _, run) = humans.compared().await;
            let (_, key) = humans.device(&them, "a further device", 1);
            humans.timer.advance(Duration::from_secs(shown));
            humans.same(&them, &run).await;
            for step in then {
                match *step {
                    Pass(secs) => humans.timer.advance(Duration::from_secs(secs)),
                    Sleep(secs) => humans.clock.advance(Duration::from_secs(secs)),
                    Back(secs) => humans
                        .timer
                        .set_clock(humans.clock.now() - Duration::from_secs(secs)),
                    Look => {
                        humans.node.sas_step().unwrap();
                    }
                }
            }
            let path = format!("/sas/runs/{run}/devices");
            let refused = humans.confirm(&path, &key, 1).await;
            let expected = (!counts).then_some("stale_epoch");
            assert_eq!(refused.as_deref(), expected, "{shown} {}", then.len());
        }
    }

    /// Only a look at the clock finds that it was set, so it is looked at every
    /// minute while the further devices can be confirmed, and then no more.
    #[tokio::test]
    async fn the_clock_is_looked_at_while_further_devices_can_be_confirmed() {
        let humans = Humans::new();
        let (them, _, run) = humans.compared().await;
        humans.timer.advance(Duration::from_secs(590));
        humans.same(&them, &run).await;
        let wait = || humans.node.sas_step().unwrap().unwrap() - humans.node.now_secs();
        for _ in 0..10 {
            assert_eq!(wait(), 60);
            humans.timer.advance(Duration::from_secs(60));
        }
        humans.timer.advance(Duration::from_secs(1));
        assert!(wait() > 60);
    }

    /// A device of one's own identity is confirmed by its key, by a route of
    /// its own: another's isn't, nor one of the same id with another key, nor
    /// one that came back since it was shown. `verify` never takes one.
    #[tokio::test]
    async fn an_own_device_is_confirmed_by_its_key() {
        let humans = Humans::new();
        let me = humans.node.me();
        let (theirs, their_key) = humans.device(&peer(), "a device of a peer", 3);
        let (own, key) = humans.device(&me, "an own device", 3);
        let copy = agentconnect_core::rng::Rng::for_test("a copy with the same id")
            .array::<32>()
            .unwrap();
        let copy = crate::device_key::device_key(&copy);
        for (key, since) in [(&their_key, 3), (&copy, 3), (&key, 2)] {
            let refused = humans.confirm("/own-devices", key, since).await;
            assert_eq!(refused.as_deref(), Some("device_changed"));
        }
        // An instance id isn't a device key.
        for body in [
            json!({"device_key": own.instance_id, "joined_epoch": 3}),
            json!({"device_key": key}),
            json!({"joined_epoch": 3}),
        ] {
            let (status, said) = humans.call("POST", "/own-devices", &body).await;
            assert_eq!((status, &said["code"]), (400, &json!("bad_request")));
        }
        let verify = format!("/members/{me}/verify");
        for body in [
            json!({"run": "none"}),
            json!({"run": "none", "instance": own.instance_id}),
            json!({"instance": own.instance_id, "device_key": key, "joined_epoch": 3}),
        ] {
            let (status, said) = humans.call("POST", &verify, &body).await;
            assert!(status >= 400, "{body}: {said}");
        }
        assert!(!humans.confirmed(&own) && !humans.confirmed(&theirs));
        assert_eq!(humans.confirm("/own-devices", &key, 3).await, None);
        assert!(humans.confirmed(&own) && !humans.confirmed(&theirs));
    }

    /// The human sees each device's key and who let it in; the agent's token
    /// opens none of these routes.
    #[tokio::test]
    async fn the_devices_are_listed_for_the_human_alone() {
        let humans = Humans::new();
        let (node, group) = (&*humans.node, &humans.group);
        let gid = b64_decode(group, "group_id").unwrap();
        let (them, id) = joined_member(node, &gid);
        let leaf = {
            let databases = node.databases().unwrap();
            let client = databases.client().lock().unwrap();
            let g = client.load_group(&gid).unwrap().unwrap();
            let members = g.members().unwrap();
            members.into_iter().find(|m| m.identity == them).unwrap()
        };
        let new = crate::admissions::Instance {
            identity: them.clone(),
            instance_id: format!("{id:016x}"),
            mailbox_id: leaf.mailbox_id,
        };
        crate::node::test_support::let_in(node, group, &new, false);
        let path = format!("/members/{them}/devices");
        let (status, said) = humans.call("GET", &path, &json!({})).await;
        assert_eq!(status, 200, "{said}");
        let key: [u8; 32] = leaf.signature_key.try_into().unwrap();
        let mine = node.instance.cert().instance_id_hex();
        assert_eq!(
            said["devices"],
            json!([{
                "instance_id": new.instance_id,
                "device_key": crate::device_key::device_key(&key),
                "joined_epoch": 0,
                "verified": false,
                "self": false,
                "added_by": {"identity": node.me(), "instance_id": mine},
                "added_here": true,
            }])
        );
        let (_, said) = humans
            .call(
                "GET",
                &format!("/members/{}/devices", node.me()),
                &json!({}),
            )
            .await;
        assert_eq!(said["devices"][0]["self"], json!(true), "{said}");
        assert_eq!(said["devices"][0]["added_here"], json!(false), "{said}");
        assert_eq!(
            humans
                .call("GET", "/members/nobody/devices", &json!({}))
                .await
                .0,
            404
        );
        // One that the core's group doesn't have yet, or any more.
        humans.device(&them, "a device without a leaf", 0);
        assert_eq!(humans.call("GET", &path, &json!({})).await.0, 409);

        let api = std::fs::read_to_string(humans.dir.path().join(crate::tokens::API_TOKEN_FILE));
        let agent = Humans {
            token: api.unwrap().trim().to_owned(),
            ..humans
        };
        for (method, path) in [
            ("GET", path.as_str()),
            ("POST", "/own-devices"),
            ("POST", "/sas/runs/none/devices"),
        ] {
            assert_eq!(agent.call(method, path, &json!({})).await.0, 403, "{path}");
        }
    }

    /// A store that fails under the runs: recovery fails as the store's,
    /// and an event the host can't record fails the call that raised it,
    /// the first failure kept.
    #[tokio::test]
    async fn a_failing_store_fails_recovery_and_the_hosts_events() {
        let (_dir, node, group) = node();
        let drop_table = |table: &str| {
            node.databases()
                .unwrap()
                .store()
                .transaction(|tx| tx.execute(&format!("DROP TABLE {table}"), &[]).map(drop))
                .unwrap();
        };
        drop_table("events");
        node.transact(None, |t| {
            let mut host = SasHost::new(t);
            host.tell(&group, "sas_started", Json::Object(Vec::new()));
            host.tell(&group, "sas_started", Json::Object(Vec::new()));
            let failed = host.take_failed().unwrap();
            assert_eq!(failed.kind, Kind::Transient, "{failed:?}");
            assert!(host.take_failed().is_none(), "taken");
            let unknown = host.has_pending_commit("AAAA");
            assert!(matches!(unknown, Err(Error::Core(_))), "{unknown:?}");
            Ok(())
        })
        .unwrap();
        drop_table("outbox");
        let failed = node.sas_recover().unwrap_err();
        assert_eq!(failed.kind, Kind::Transient, "{failed:?}");
    }

    /// A pass of the timer that fails is logged by its kind and tried again
    /// after a backoff that grows: the worker goes on, and a database that
    /// stays broken doesn't fill the log.
    #[tokio::test]
    async fn the_timer_logs_a_failed_pass_and_tries_again_later_and_later() {
        use std::sync::{Arc, Mutex};

        use crate::platform::FakeClock;
        let records = Arc::new(Mutex::new(Vec::new()));
        let sink = Arc::clone(&records);
        let collector =
            crate::log::Collector::new(tracing::Level::INFO, move |r| sink.lock().unwrap().push(r));
        let _collecting = tracing::subscriber::set_default(collector);
        let failed = || {
            let records = records.lock().unwrap();
            let failed = records.iter().filter(|r| r.event == "sas_timer_failed");
            failed.map(|r| r.fields.clone()).collect::<Vec<_>>()
        };
        let clock = Arc::new(FakeClock::new(Duration::from_hours(482_136)));
        let timer = Arc::new(ManualTimer::new(Arc::clone(&clock)));
        let (_dir, node, group) = crate::node::test_support::node_on(clock, Arc::clone(&timer));
        let node = Arc::new(node);
        with_peer(&*node, &group);
        start(&*node, &group);
        // The run's next look raises an event, which nothing can record.
        node.databases()
            .unwrap()
            .store()
            .transaction(|tx| tx.execute("DROP TABLE events", &[]).map(drop))
            .unwrap();
        // Its unpaired notice is due 60 s on.
        timer.advance(Duration::from_secs(60));
        assert!(node.sas_step().is_err(), "the pass fails");
        let worker = tokio::spawn({
            let node = Arc::clone(&node);
            async move { node.sas_worker().await }
        });
        let waits = || async {
            for _ in 0..10_000 {
                if timer.waiting() == 1 {
                    break;
                }
                tokio::task::yield_now().await;
            }
            timer.waiting()
        };
        // It failed at once, twice if the run's start left it a wake, and
        // then sleeps: nothing runs until the time moves.
        assert_eq!(waits().await, 1);
        for _ in 0..50 {
            tokio::task::yield_now().await;
        }
        let first = failed();
        assert!((1..=2).contains(&first.len()), "{first:?}");
        assert_eq!(first[0].len(), 1, "its kind only: {first:?}");
        assert_eq!(first[0][0].0, "kind");
        timer.advance(Duration::from_secs(1));
        assert_eq!(waits().await, 1, "still running");
        // Ten more minutes: a wait of a minute at most, half of it at least
        // once it has grown.
        for _ in 0..600 {
            timer.advance(Duration::from_secs(1));
            assert_eq!(waits().await, 1);
        }
        let passes = failed().len();
        assert!((10..=30).contains(&passes), "{passes} passes");
        assert!(!worker.is_finished());
        worker.abort();
    }

    /// Recovery that fails at the start is logged, and the node starts
    /// with no runs.
    #[tokio::test]
    async fn the_node_starts_when_recovery_fails() {
        use std::sync::Arc;

        use crate::platform::TokioSpawn;
        let (_dir, node, _group) = node();
        let node = Arc::new(node);
        node.databases()
            .unwrap()
            .store()
            .transaction(|tx| tx.execute("DROP TABLE outbox", &[]).map(drop))
            .unwrap();
        assert!(node.sas_recover().is_err());
        node.start(&TokioSpawn::new(tokio::runtime::Handle::current()));
        assert_eq!(node.sas_runs().lock().unwrap().len(), 0);
        node.stop().await;
    }

    /// A transaction that fails puts the runs back before another one can
    /// take the store: the next transaction never sees a run the failed
    /// one started, and never has its own changes undone by it.
    #[tokio::test]
    async fn a_failed_transaction_settles_before_the_next_one_runs() {
        use std::sync::mpsc;

        let (_dir, node, group) = node();
        with_peer(&node, &group);
        let token = "human token";
        let human = HumanDigest::for_tests(token);
        let human = human.admit(token).unwrap();
        let (started, wait) = mpsc::channel();
        let seen = std::thread::scope(|scope| {
            scope.spawn(|| {
                node.transact(None, |t| {
                    node.with_runs(t, Some(&group), |h, runs| {
                        run::start(&human, h, runs, &group, &peer(), None, false).unwrap();
                        Ok(())
                    })?;
                    started.send(()).unwrap();
                    Err::<(), _>(Failure {
                        kind: Kind::Fails,
                        group_id: None,
                        reason: "test".into(),
                    })
                })
            });
            wait.recv().unwrap();
            // Waits for the failed transaction's store lock, then looks.
            node.transact(None, |_| Ok(node.sas_runs().lock().unwrap().len()))
                .unwrap()
        });
        assert_eq!(seen, 0, "the failed start was put back first");
        assert_eq!(node.sas_runs().lock().unwrap().len(), 0);
    }

    /// A body that succeeded whose COMMIT fails puts the runs back too: the
    /// start it made is gone with the store's rows.
    #[tokio::test]
    async fn a_commit_that_fails_puts_the_runs_back() {
        let (_dir, node, group) = node();
        with_peer(&node, &group);
        let token = "human token";
        let human = HumanDigest::for_tests(token);
        let human = human.admit(token).unwrap();
        let queued = count(&node, "SELECT COUNT(*) FROM outbox");
        let got = node.transact(None, |t| {
            node.with_runs(t, Some(&group), |h, runs| {
                run::start(&human, h, runs, &group, &peer(), None, false).unwrap();
                Ok(())
            })?;
            t.stored(|tx| {
                tx.poison();
                Ok(())
            })
        });
        assert!(got.is_err());
        assert_eq!(node.sas_runs().lock().unwrap().len(), 0, "no run kept");
        assert_eq!(
            count(&node, "SELECT COUNT(*) FROM outbox"),
            queued,
            "nor its commitment"
        );
    }

    /// The inner `seq` counts 1, 2, 3 from a store that kept none, and goes
    /// on from the one kept (`Store.next_seq`): it outlasts the transaction
    /// that took it.
    #[test]
    fn the_inner_seq_counts_on_from_the_one_kept() {
        let (_dir, node, _group) = node();
        let databases = node.databases().unwrap();
        let store = databases.store();
        store
            .transaction(|tx| {
                tx.execute("DELETE FROM kv WHERE key = 'inner_seq'", &[])
                    .map(drop)
            })
            .unwrap();
        let taken: Vec<i64> = (0..3)
            .map(|_| store.transaction(|tx| next_seq(tx)).unwrap())
            .collect();
        assert_eq!(taken, [1, 2, 3]);
        store
            .transaction(|tx| crate::store::kv::set(tx, "inner_seq", "41"))
            .unwrap();
        assert_eq!(store.transaction(|tx| next_seq(tx)), Ok(42));
    }
}
