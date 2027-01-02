//! The node's outbox worker (`Engine._outbox`): it waits for the relay
//! link, takes the next queued row that may run ([`Scheduler`]), runs it
//! ([`worker::step`]) and records how it ended. The worker's logic is
//! [`crate::worker`], [`crate::send::run_app`], [`crate::commit`] and
//! [`crate::frame`]; this is their host on the node.
//!
//! The node keeps these rules for every host method:
//!
//! - **One short transaction per store method** ([`Node::transact`]):
//!   events are handed on after it commits.
//! - **No relay request inside a transaction**, and the core's client lock
//!   is never held across an await.
//! - **A port not landed yet postpones the row** (a seam, logged
//!   `not_ported`): never fails it. A question a seam answers without a way
//!   to fail records the seam; from then on the run's seal transaction
//!   rolls back, nothing is sent, and the run's answer is a postponement,
//!   whatever it answered.
//! - **A store error is retried** ([`Stop::Transient`]), never a refusal.
//! - **Lock order:** a store transaction, then the core's client lock
//!   (sealing reads the epoch with the ciphertext inside the transaction
//!   that stores it); nothing takes them the other way round.
//!
//! Application messages go end to end: sealed in the group's current
//! epoch under the client lock, stored with their envelope in one
//! transaction, then sent. So do commits, through the node's commit host
//! (`commits`), as far as the ports that follow a merged commit allow.
//! Frames go too ([`super::frames`]), but for a knock's (the knocker's
//! port). A floor grant goes too: the register takes it as it is sealed,
//! confirms it once the relay takes it, and takes it back if its row fails.
//! So does this instance's leave proposal ([`super::proposals`]).

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, UNIX_EPOCH};

use agentconnect_core::encoding::b64_decode;
use agentconnect_core::rng::Rng;
use serde_json::Value;

use super::Node;
use super::apply::run_to_end;
use super::commits::Committer;
use super::tx::InTx;
use crate::commit::Refusal;
use crate::freshness;
use crate::groups::{self, Pace};
use crate::inbound::{Failure, Kind};
use crate::outbox::{Conflict, Queue, Refused, Scheduler};
use crate::platform::{Storage as _, StorageError, Timer, Transport, Tx};
use crate::pyjson::{self, Json};
use crate::relay::RelayError;
use crate::send::{self, AppHost, BoxFuture, Ran, SealSteps, SealTx, Stop};
use crate::store::outbox::{self, Handled, Mark, OutboxRow};
use crate::store::{self, GroupRow, inbox, membership};
use crate::worker::{self, Sched, WorkerHost};

fn lock<V>(m: &Mutex<V>) -> std::sync::MutexGuard<'_, V> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// A uniform draw in `[0, 1)` from `rng`; 1.0 (the slower choice) if the
/// source fails, as [`crate::backoff::Backoff`] draws its jitter.
pub(super) fn unit(rng: &Rng) -> f64 {
    rng.array::<8>().map_or(1.0, |b| {
        f64::from_bits(0x3FF0_0000_0000_0000 | (u64::from_be_bytes(b) >> 12)) - 1.0
    })
}

/// What the outbox worker keeps on the node.
pub(super) struct OutboxState {
    sched: Mutex<Scheduler>,
    /// Per group: the marks of messages remembered in [`outbox::ON_THE_WAY`].
    taken: Mutex<BTreeMap<String, Vec<Mark>>>,
    /// Called each time a message's run has read its group's epoch, for a
    /// test to move the group on before the message is sealed.
    #[cfg(test)]
    pub(super) epoch_read: Mutex<Option<Box<dyn Fn() + Send>>>,
    /// Called each time a message's run is about to seal it, all its looks
    /// at the group done.
    #[cfg(test)]
    before_seal: Mutex<Option<Box<dyn Fn() + Send>>>,
    /// Called once the transaction that forgets marks has ended, for a test to
    /// end a message's row just then.
    #[cfg(test)]
    forgotten: Mutex<Option<Box<dyn FnOnce() + Send>>>,
}

impl OutboxState {
    /// The scheduler, its jitter drawn from `rng`.
    pub(super) fn new(rng: Rng) -> Self {
        Self {
            sched: Mutex::new(Scheduler::new(Box::new(move || unit(&rng)))),
            taken: Mutex::new(BTreeMap::new()),
            #[cfg(test)]
            epoch_read: Mutex::new(None),
            #[cfg(test)]
            before_seal: Mutex::new(None),
            #[cfg(test)]
            forgotten: Mutex::new(None),
        }
    }
}

/// A store failure, as a host method reports it: retried, except what no
/// retry passes (a corrupt row, a lock-order bug), which fails the row
/// ([`Stop::of_storage`]).
#[allow(clippy::needless_pass_by_value)] // a `map_err` callback
pub(super) fn retried(e: StorageError) -> Stop {
    let stop = Stop::of_storage(&e);
    if stop == Stop::Transient {
        tracing::warn!("outbox_store_failed");
    }
    stop
}

/// A node failure, as it ends the row it met: one that fails (a corrupt
/// row, a lock-order refusal) fails the row alone, never retried; the rest
/// may pass, and the row runs again.
#[allow(clippy::needless_pass_by_value)] // a `map_err` callback
pub(super) fn stop_of(f: crate::inbound::Failure) -> Stop {
    match f.kind {
        Kind::Fails => Stop::Error(f.reason),
        _ => Stop::Transient,
    }
}

impl<T: Transport + 'static, M: Timer + 'static> Node<T, M> {
    /// The time, unix seconds with milliseconds.
    fn now_f64(&self) -> f64 {
        #[allow(clippy::cast_precision_loss)]
        let ms = self.clock.unix_millis() as f64;
        ms / 1000.0
    }

    /// Send `frame` on the link and wait for the relay's answer: `Ok(Ok(mark))`
    /// with the answer's frame mark, or `Ok(Err(refusal))` if refused (`_request`).
    pub(super) async fn outbox_request(
        &self,
        frame: &Json,
        msg_id: &str,
    ) -> Result<Result<Option<Mark>, Refusal>, Stop> {
        let frame: Value =
            serde_json::from_str(&pyjson::dumps(frame)).map_err(|_| Stop::Error("frame".into()))?;
        match self.link.request(&frame, msg_id, || {}).await {
            Ok(answer) => {
                let mark = answer
                    .get(crate::relay::FRAMES_KEY)
                    .and_then(Value::as_u64)
                    .map(|frames| Mark {
                        connection: answer
                            .get(crate::relay::CONNECTION_KEY)
                            .and_then(Value::as_u64)
                            .unwrap_or_default(),
                        frames,
                    });
                Ok(Ok(mark))
            }
            Err(RelayError::Refused {
                code,
                current_epoch,
                ..
            }) => {
                let t = frame.get("t").and_then(Value::as_str).unwrap_or_default();
                tracing::info!(t, code = code.known(), "relay_request_failed");
                Ok(Err(Refusal {
                    code,
                    current_epoch,
                }))
            }
            Err(RelayError::NotConnected(_)) => Err(Stop::NotConnected),
            // Nothing reached the relay: an answer still owed, or a
            // timestamp the store couldn't keep (the store's, retried).
            Err(RelayError::Pending(_) | RelayError::TsNotKept(_)) => Err(Stop::Transient),
            // A frame on the link is never signed; were it refused one,
            // it fails alone rather than retrying a refusal.
            Err(RelayError::NotSigned(_)) => Err(Stop::Error("not_signed".into())),
            // The link checked its URL when it was made.
            Err(RelayError::BadUrl(_)) => Err(Stop::Error("bad_relay_url".into())),
        }
    }

    /// The frames handled, as the marks of `group_id`'s messages are compared
    /// with them.
    pub(super) fn handled(&self, group_id: &str) -> Handled {
        Handled {
            connection: self.link.connections(),
            frames: self.frames_counted().1,
            drained: self.inbound_drained(),
            unsettled: self.group_unsettled(group_id),
        }
    }

    /// The relay took the message of `row` with `mark`, whose row ends in `tx`
    /// ([`outbox::taken`]). Its marks are noted in the same transaction, so
    /// that [`Self::forget_taken`] never undoes it. If `tx` rolls back, a mark
    /// noted too many does nothing; none is taken away here.
    fn message_taken(
        &self,
        tx: &mut dyn Tx,
        row: &OutboxRow,
        mark: Option<Mark>,
    ) -> Result<(), StorageError> {
        let group_id = row.group_id.as_deref().unwrap_or_default();
        let marks = outbox::taken(tx, row, mark, self.handled(group_id))?;
        if !marks.is_empty() {
            lock(&self.outbox.taken).insert(group_id.to_owned(), marks);
        }
        Ok(())
    }

    /// After a restart ([`outbox::recover_taken`]).
    pub(super) fn recover_taken(&self) -> Result<(), Failure> {
        self.reset_inbound_drained();
        let groups = self.tx(outbox::recover_taken)?;
        let mut taken = lock(&self.outbox.taken);
        taken.clear();
        for group_id in groups {
            taken.insert(
                group_id,
                vec![Mark {
                    connection: 0,
                    frames: 0,
                }],
            );
        }
        Ok(())
    }

    /// After each frame: once all that a group's remembered messages waited for
    /// is handled, none is remembered for that group. Left behind, one would
    /// count as on its way at the next reconnect. A failure is tried again
    /// after the next frame.
    pub(super) fn forget_taken(&self) {
        let ready: Vec<(String, Vec<Mark>)> = {
            let taken = lock(&self.outbox.taken);
            if taken.is_empty() {
                return;
            }
            taken
                .iter()
                .filter(|(group_id, marks)| {
                    let handled = self.handled(group_id);
                    marks.iter().all(|&m| !handled.owes(m))
                })
                .map(|(group_id, marks)| (group_id.clone(), marks.clone()))
                .collect()
        };
        if ready.is_empty() {
            return;
        }
        let forgotten = self.tx(|tx| {
            for (group_id, _) in &ready {
                let marks = outbox::forget_group_taken(tx, group_id, self.handled(group_id))?;
                let mut taken = lock(&self.outbox.taken);
                if marks.is_empty() {
                    taken.remove(group_id);
                } else {
                    taken.insert(group_id.clone(), marks);
                }
            }
            Ok(())
        });
        #[cfg(test)]
        if let Some(then) = lock(&self.outbox.forgotten).take() {
            then();
        }
        if let Err(failure) = forgotten {
            tracing::warn!(reason = %failure.reason, "taken_messages_not_forgotten");
            let mut taken = lock(&self.outbox.taken);
            for (group_id, marks) in ready {
                taken.entry(group_id).or_insert(marks);
            }
        }
    }

    /// The relay answered row `seq`'s own send "not now" with `code`
    /// (`_refused_for_now`): counted toward the row's tries.
    pub(super) fn outbox_refused(&self, seq: i64, code: &str) -> Refused {
        lock(&self.outbox.sched).refused(seq, code)
    }

    /// The relay answered `commit`, row `seq`'s, with `internal`: whether it
    /// has done so for too long.
    pub(super) fn outbox_never_answered(&self, seq: i64, commit: &str) -> bool {
        let now = self.now_f64();
        lock(&self.outbox.sched).never_answered(seq, commit, now)
    }

    /// Row `from` moved to the end of the queue as `to`: `to` waits out
    /// the backoff `from` had.
    pub(super) fn outbox_requeued(&self, from: i64, to: i64) {
        let now = self.now_f64();
        lock(&self.outbox.sched).requeued(from, to, now);
    }

    /// Each postponed row's seq and how long until it may run again.
    #[cfg(test)]
    pub(super) fn outbox_postponed(&self) -> Vec<(i64, f64)> {
        let now = self.now_f64();
        let state = lock(&self.outbox.sched).state();
        state
            .postponed
            .into_iter()
            .map(|(seq, at)| (seq, at - now))
            .collect()
    }

    /// Record an event about `group_id`, named by `cause` when it has one,
    /// in a transaction of its own; what no retry passes (a lock-order
    /// refusal) fails the row.
    pub(super) fn outbox_emit(
        &self,
        group_id: &str,
        kind: &str,
        cause: Option<&str>,
        data: &Json,
    ) -> Result<(), Stop> {
        self.transact(None, |t| t.emit(Some(group_id), kind, cause, data))
            .map_err(stop_of)
    }

    /// One short transaction of the store, its failure retried.
    pub(super) fn outbox_stored<R>(
        &self,
        f: impl FnOnce(&mut dyn Tx) -> Result<R, StorageError>,
    ) -> Result<R, Stop> {
        let databases = self.databases().ok_or(Stop::Transient)?;
        databases.store().transaction(f).map_err(retried)
    }

    /// The outbox worker (`Engine._outbox`): turns until a store failure the
    /// worker can't take (then the supervisor starts it again after a
    /// backoff).
    pub(super) async fn outbox_worker(&self) {
        loop {
            let mut sched = NodeSched { node: self };
            let host = Worker::new(self);
            if let Err(stop) = worker::step(&host, &mut sched).await {
                tracing::warn!(error = ?stop_code(&stop), "outbox_step_failed");
                return;
            }
        }
    }
}

/// A [`Stop`] by its kind only, for the logs: a store error's text stays
/// out of them.
fn stop_code(stop: &Stop) -> &'static str {
    match stop {
        Stop::NotConnected => "not_connected",
        Stop::RateLimited => "rate_limited",
        Stop::Transient => "transient",
        Stop::LeftMeanwhile => "left_meanwhile",
        Stop::ProposalPending => "proposal_pending",
        Stop::Behind => "behind",
        Stop::Error(_) => "error",
    }
}

// -- the scheduler over the store ----------------------------------------------

/// The queue the scheduler reads, over the store.
struct NodeQueue<'n, T: Transport + 'static, M: Timer + 'static> {
    node: &'n Node<T, M>,
}

impl<T: Transport + 'static, M: Timer + 'static> NodeQueue<'_, T, M> {
    /// `f` in a transaction of its own.
    fn read<R>(
        &self,
        f: impl FnOnce(&dyn Tx) -> Result<R, StorageError>,
    ) -> Result<R, StorageError> {
        let databases = self
            .node
            .databases()
            .ok_or_else(|| StorageError::Backend("stopped".into()))?;
        databases.store().transaction(|tx| f(&*tx))
    }

    /// Whether `group_id` is active and in sync, as far as the store says.
    fn in_sync(&self, group_id: &str) -> bool {
        self.read(|tx| {
            Ok(store::groups::get(tx, group_id)?
                .is_some_and(|group| group.status == "active" && !group.out_of_sync))
        })
        .unwrap_or(false)
    }
}

impl<T: Transport + 'static, M: Timer + 'static> Queue for NodeQueue<'_, T, M> {
    fn next(&self) -> Result<Option<OutboxRow>, StorageError> {
        self.read(outbox::next)
    }

    fn lanes(&self) -> Result<Vec<(i64, Option<String>)>, StorageError> {
        self.read(outbox::lanes)
    }

    fn row(&self, seq: i64) -> Result<Option<OutboxRow>, StorageError> {
        self.read(|tx| outbox::get(tx, seq))
    }

    /// The groups that aren't confirmed are among them: they hold rows, too.
    /// Each group judged on its own ([`Node::is_stale_in`]): one whose
    /// freshness can't be judged is stale, and holds only its own content.
    /// Only a list of the groups the store can't give is the store's error.
    fn stale(&self) -> Result<BTreeSet<String>, StorageError> {
        self.read(|tx| {
            Ok(store::groups::all(tx)?
                .into_iter()
                .map(|group| group.group_id)
                .filter(|group_id| {
                    self.node.is_stale_in(tx, group_id)
                        || membership::is_unconfirmed(tx, group_id).unwrap_or(true)
                        || membership::is_removal_first(tx, group_id).unwrap_or(true)
                })
                .collect())
        })
    }

    /// Judged by the group as this transaction reads it
    /// ([`Node::holds_in`]); a group gone since, or an answer the store
    /// can't give, holds the row. A gone group leaves the stale set on the
    /// next pass, and its row is failed then.
    fn holds(&self, row: &OutboxRow, group_id: &str) -> bool {
        self.read(|tx| {
            Ok(store::groups::get(tx, group_id)?
                .is_none_or(|group| self.node.holds_in(tx, row, &group)))
        })
        .unwrap_or(true)
    }

    fn goes_on(&self, group_id: &str) -> bool {
        self.node.drain_ended() && !self.node.group_waits(group_id)
    }

    fn unconfirmed_commits(&self) -> Result<BTreeMap<String, i64>, StorageError> {
        self.read(outbox::unconfirmed_commits)
    }

    /// Judged by the core's own state; a group the store or the core can't
    /// give, one out of sync or one that ended waits for no commit. One that
    /// this instance fell out of and may come back into waits for that.
    fn awaits_commit(&self, group_id: &str) -> bool {
        if !self.in_sync(group_id) {
            let group = self.read(|tx| store::groups::get(tx, group_id));
            let fell_out = matches!(group, Ok(Some(g)) if g.status == "active" && g.out_of_sync);
            return fell_out && self.node.may_return(group_id);
        }
        App::new(self.node)
            .has_pending_proposals(group_id)
            .unwrap_or(false)
    }

    /// Judged as [`Queue::awaits_commit`] is.
    fn awaits_epoch(&self, group_id: &str, epoch: u64) -> bool {
        self.in_sync(group_id)
            && App::new(self.node)
                .core(group_id, |_, g| {
                    Ok(g.epoch() <= epoch && !g.has_pending_proposals())
                })
                .unwrap_or(false)
    }
}

/// The group of the row the worker would run next.
#[cfg(test)]
pub(super) fn next_group_for_test<T: Transport + 'static, M: Timer + 'static>(
    node: &Node<T, M>,
) -> Option<String> {
    NodeSched { node }.next_row().unwrap()?.group_id
}

/// The worker's scheduling over the node's [`Scheduler`].
struct NodeSched<'n, T: Transport + 'static, M: Timer + 'static> {
    node: &'n Node<T, M>,
}

impl<T: Transport + 'static, M: Timer + 'static> Sched for NodeSched<'_, T, M> {
    fn next_row(&mut self) -> Result<Option<OutboxRow>, StorageError> {
        let node = self.node;
        let (now, connections, caught_up) =
            (node.now_f64(), node.link.connections(), node.drained());
        lock(&node.outbox.sched).next_row(&NodeQueue { node }, now, connections, caught_up)
    }

    fn postpone(&mut self, seq: i64) {
        let now = self.node.now_f64();
        lock(&self.node.outbox.sched).postpone(seq, now);
    }

    fn await_commit(&mut self, group_id: &str) {
        let now = self.node.now_f64();
        lock(&self.node.outbox.sched).await_commit(group_id, now);
    }

    fn pause(&mut self) {
        let now = self.node.now_f64();
        lock(&self.node.outbox.sched).pause(now);
    }

    fn finished(&mut self, seq: i64, done: bool) {
        lock(&self.node.outbox.sched).finished(seq, done);
    }

    fn due(&self) -> Option<f64> {
        lock(&self.node.outbox.sched).due(self.node.now_f64())
    }
}

// -- the worker's host -----------------------------------------------------------

/// [`worker::step`]'s host on the node.
struct Worker<'n, T: Transport + 'static, M: Timer + 'static> {
    node: &'n Node<T, M>,
    /// The mark returned by `outbox_request` for this step's `app` row.
    took: Mutex<Option<(String, Mark)>>,
}

fn ready<'a, R: Send + 'a>(value: R) -> BoxFuture<'a, R> {
    Box::pin(async move { value })
}

impl<'n, T: Transport + 'static, M: Timer + 'static> Worker<'n, T, M> {
    fn new(node: &'n Node<T, M>) -> Self {
        Self {
            node,
            took: Mutex::new(None),
        }
    }

    /// Whether one that the removal `intent` names, an identity or some of its
    /// instances, is in the group; `None` if that can't be told.
    fn named_member(&self, group_id: &str, intent: &Json) -> Option<bool> {
        let stored = self
            .node
            .outbox_stored(|tx| store::groups::get(tx, group_id))
            .ok()??;
        if stored.out_of_sync {
            // The view it went out of sync with is an old one: the removal
            // may have landed all the same.
            return None;
        }
        let members = App::new(self.node)
            .core(group_id, |_, g| {
                g.is_active().then(|| g.members()).transpose()
            })
            .ok()??;
        let identity = intent.get("identity");
        Some(members.iter().any(|m| match intent.get("instances") {
            Some(Json::Array(named)) => named.contains(&Json::String(m.instance_id_hex())),
            Some(_) => false,
            None => identity == Some(&Json::String(m.identity.clone())),
        }))
    }
}

impl<T: Transport + 'static, M: Timer + 'static> Worker<'_, T, M> {
    fn end(
        &self,
        row: &OutboxRow,
        state: &str,
        code: &str,
        unsent: Option<(&str, &str)>,
    ) -> Result<(), Stop> {
        // The core is asked before the store is locked.
        let named = match (row.group_id.as_deref(), row.payload.get("intent")) {
            (Some(group_id), Some(intent)) if state != "done" => {
                self.named_member(group_id, intent)
            }
            _ => None,
        };
        let msg_id = row.payload.get("msg_id").map(send::py_str);
        let mark = lock(&self.took)
            .clone()
            .filter(|(id, _)| Some(id) == msg_id.as_ref())
            .map(|(_, mark)| mark);
        let ended = |t: &InTx<'_, T, M>| {
            t.stored(|tx| match state {
                outbox::REFUSED => outbox::set_refused(tx, row.seq, None),
                _ => outbox::update(tx, row.seq, None, Some(state)),
            })?;
            if row.kind == "app"
                && let Some((group_id, id)) = row.group_id.as_deref().zip(msg_id.as_deref())
            {
                t.stored(|tx| outbox::forget_before_resume(tx, group_id, id))?;
            }
            if state == "done" && row.kind == "app" {
                t.stored(|tx| self.node.message_taken(tx, row, mark))?;
            }
            unsent.map_or(Ok(()), |(group_id, msg_id)| {
                super::floor::unsent(t, group_id, msg_id)
            })
        };
        let tell = |rules: bool| {
            self.node.transact(None, |t| {
                ended(t)?;
                if state != "done" {
                    let host = Ending { t, named, rules };
                    // Every step of it is ready at once.
                    run_to_end(worker::row_failed(&host, row, code)).unwrap_or_else(|| {
                        Err(super::inbound::storage(StorageError::Backend(
                            "row_failed: pending".into(),
                        )))
                    })?;
                    if state == outbox::REFUSED {
                        t.stored(|tx| {
                            let id = commit_failed_id(row.group_id.as_deref(), row.seq);
                            if store::events::recorded(tx, &id)? {
                                outbox::failure_told(tx, row.seq)?;
                            }
                            Ok(())
                        })?;
                    }
                }
                t.failpoints("outbox_end")
            })
        };
        let never = |told: &Result<(), Failure>| {
            told.as_ref()
                .is_err_and(|f| !matches!(f.kind, Kind::Transient | Kind::WaitsUnbounded))
        };
        let mut told = tell(true);
        if never(&told) {
            // The rules' records can't be read, say: the human hears that the
            // removal failed all the same.
            told = tell(false);
            if told.is_ok() {
                tracing::error!(kind = %row.kind, "outbox_failure_unheard_by_rules");
            }
        }
        match told {
            told if never(&told) => {
                // It would fail on every try: the row ends all the same, or it
                // would hold up every row behind it for good.
                tracing::error!(kind = %row.kind, "outbox_failure_untold");
                self.node.transact(None, ended).map_err(stop_of)?;
            }
            told => told.map_err(stop_of)?,
        }
        if state != "done"
            && row.kind == "app"
            && let Some(sas) = row.payload.get("sas").filter(|s| **s != Json::Null)
        {
            self.sas_send_failed(sas, code);
        }
        if state == outbox::REFUSED {
            // How long it holds a key update back counts from here.
            self.node.wake_groups();
        }
        Ok(())
    }

    /// The SAS runs hear of it (`Sas.on_send_failed`), in a transaction
    /// of their own: a run doesn't outlive this process. Its failure is
    /// logged: the row has failed already.
    fn sas_send_failed(&self, sas: &Json, code: &str) {
        let meta = Value::from(sas);
        let told = self
            .node
            .transact(None, |t| self.node.sas_send_failed(t, &meta, code));
        if let Err(failure) = told {
            // The kind only: a store failure's reason may carry its text.
            tracing::warn!(kind = ?failure.kind, "sas_send_failed_unheard");
        }
    }
}

/// The id of the `commit_failed` that tells of row `seq`.
pub(super) fn commit_failed_id(group_id: Option<&str>, seq: i64) -> String {
    crate::emit::caused_id(group_id, "commit_failed", &format!("outbox/{seq}"))
}

/// Telling whoever waits for a row that failed, in the transaction that ends
/// it ([`worker::row_failed`]).
struct Ending<'b, 'a, T: Transport + 'static, M: Timer + 'static> {
    t: &'b InTx<'a, T, M>,
    /// Whether one that a removal names is in the group, as
    /// [`Worker::named_member`] says.
    named: Option<bool>,
    /// Whether the rules hear of a removal that failed.
    rules: bool,
}

impl<T: Transport + 'static, M: Timer + 'static> worker::RowFailedHost for Ending<'_, '_, T, M> {
    type Error = Failure;

    /// Heard once the row has ended ([`Worker::end`]).
    fn sas_send_failed(&self, _: &Json, _: &str) {}

    /// The rules record it and the human hears `auto_connection_end_failed`,
    /// before the row's `commit_failed`.
    fn removal_failed(&self, group_id: &str, identity: &str, code: &str) -> Result<(), Failure> {
        if !self.rules {
            return Ok(());
        }
        let host = super::api::hosts::ApiHost::new(self.t);
        let told = {
            let mut tx = self.t.lend();
            crate::rules::connections::removal_failed(&host, &mut **tx, group_id, identity, code)
        };
        if let Some(port) = host.seam() {
            return Err(super::inbound::not_ported(port));
        }
        told.map_err(super::inbound::storage)
    }

    fn succession_failed(&self, group_id: &str, intent: &Json) -> Result<bool, Failure> {
        super::succession::commit_failed(self.t, group_id, intent)
    }

    /// As the core has the group now. A group this instance is no longer in
    /// shows only who was there when it went.
    fn still_there(&self, _: &str, intent: &Json) -> Option<bool> {
        self.named
            .filter(|_| matches!(intent.get("instances"), Some(Json::Array(_))))
    }

    fn still_member(&self, _: &str, _: &Json) -> bool {
        self.named == Some(true)
    }

    fn in_sync(&self, group_id: &str) -> bool {
        self.t
            .stored(|tx| store::groups::get(tx, group_id))
            .is_ok_and(|g| g.is_some_and(|g| g.status == "active" && !g.out_of_sync))
    }

    fn emit<'r>(
        &'r self,
        group_id: &'r str,
        kind: &'r str,
        cause: Option<&'r str>,
        data: Json,
    ) -> BoxFuture<'r, Result<(), Failure>> {
        let update = Json::String("update".into());
        if kind == "commit_failed" && data.get("intent") == Some(&update) {
            // A key update a message began with (SPEC 3.1), which nobody
            // asked for: the next message begins with one again.
            return ready(Ok(()));
        }
        ready(self.t.emit(Some(group_id), kind, cause, &data))
    }
}

impl<T: Transport + 'static, M: Timer + 'static> WorkerHost for Worker<'_, T, M> {
    fn wait_connected(&self) -> BoxFuture<'_, ()> {
        Box::pin(self.node.link.wait_connected())
    }

    /// A new row (the outbox woken), or `due`.
    fn idle(&self, due: Option<f64>) -> BoxFuture<'_, ()> {
        let node = self.node;
        Box::pin(async move {
            let woken = node.outbox_woken();
            match due {
                Some(due) => {
                    let at = UNIX_EPOCH + Duration::from_secs_f64(due.max(0.0));
                    tokio::select! {
                        () = woken => {}
                        () = node.timer.sleep_until(at) => {}
                    }
                }
                None => woken.await,
            }
        })
    }

    fn group(&self, group_id: &str) -> Result<Option<GroupRow>, Stop> {
        self.node
            .outbox_stored(|tx| store::groups::get(tx, group_id))
    }

    /// A frame row ([`crate::frame::run_frame`] over [`super::frames::Frames`]).
    fn run_frame<'a>(&'a self, row: &'a OutboxRow) -> BoxFuture<'a, Result<Ran, Stop>> {
        Box::pin(async move {
            let frames = super::frames::Frames { node: self.node };
            crate::frame::run_frame(&frames, row).await
        })
    }

    fn run_app<'a>(
        &'a self,
        row: &'a OutboxRow,
        group: GroupRow,
    ) -> BoxFuture<'a, Result<Ran, Stop>> {
        Box::pin(async move {
            let app = App::new(self.node);
            let group_id = group.group_id.clone();
            let ran = app.answer(send::run_app(&app, row, group).await);
            if ran == Ok(Ran::Done) {
                *lock(&self.took) = lock(&app.took).take();
            }
            if ran == Err(Stop::Transient) {
                // What kept it from being sealed may be a commit no row holds.
                self.node.discard_unsent_commit(&group_id);
            }
            ran
        })
    }

    /// A commit's row, run by the node's commit host.
    fn run_commit<'a>(
        &'a self,
        row: &'a OutboxRow,
        group: &'a GroupRow,
    ) -> BoxFuture<'a, Result<Ran, Stop>> {
        Box::pin(async move {
            self.node.discard_unsent_commit(&group.group_id);
            Committer::new(self.node).run(row, group).await
        })
    }

    fn run_proposal<'a>(
        &'a self,
        row: &'a OutboxRow,
        group: &'a GroupRow,
    ) -> BoxFuture<'a, Result<Ran, Stop>> {
        Box::pin(async move {
            self.node.discard_unsent_commit(&group.group_id);
            let host = super::proposals::Proposer::new(self.node);
            crate::groups::proposal::run_proposal(&host, row, group).await
        })
    }

    /// One transaction for the row's state, a failed floor grant's write and
    /// what [`worker::row_failed`] tells, so that none is there without the
    /// others.
    fn end_row<'a>(
        &'a self,
        row: &'a OutboxRow,
        state: &'a str,
        code: &'a str,
        unsent: Option<(&'a str, &'a str)>,
    ) -> BoxFuture<'a, Result<(), Stop>> {
        ready(self.end(row, state, code, unsent))
    }

    fn fail_unreadable(&self) -> Result<Option<i64>, StorageError> {
        let databases = self
            .node
            .databases()
            .ok_or_else(|| StorageError::Backend("stopped".into()))?;
        let failed = databases.store().transaction(outbox::fail_unreadable)?;
        if failed.is_some() {
            // Which message it was can't be read: a grant is found by its
            // row being gone.
            self.node.reconcile_floor();
        }
        Ok(failed)
    }

    fn never_sent(&self, seq: i64) -> bool {
        self.node
            .outbox_stored(|tx| outbox::never_sent(tx, seq))
            .unwrap_or(false)
    }

    fn may_have_landed(&self, seq: i64) -> bool {
        self.node
            .outbox_stored(|tx| outbox::may_have_landed(tx, seq))
            .unwrap_or(true)
    }

    fn pulse(&self) {
        crate::emit::Recording::pulse(self.node);
    }
}

// -- an application message's run ---------------------------------------------

/// [`send::run_app`]'s host on the node, for one run of one row. A seam it
/// hits is recorded ([`App::hit`]): from then on nothing is stored or
/// sent, and the run's answer is a postponement.
pub(super) struct App<'n, T: Transport + 'static, M: Timer + 'static> {
    node: &'n Node<T, M>,
    mailbox: String,
    seam: Mutex<Option<&'static str>>,
    took: Mutex<Option<(String, Mark)>>,
}

impl<'n, T: Transport + 'static, M: Timer + 'static> App<'n, T, M> {
    pub(super) fn new(node: &'n Node<T, M>) -> Self {
        Self {
            node,
            mailbox: node.mailbox(),
            seam: Mutex::new(None),
            took: Mutex::new(None),
        }
    }

    /// Record that the run reached `port`'s seam: no question of the app
    /// host is one now, so only the tests of what a seam does use it.
    #[cfg(test)]
    fn hit(&self, port: &'static str) {
        let mut first = lock(&self.seam);
        if first.is_none() {
            tracing::warn!(owner = port, "not_ported");
            *first = Some(port);
        }
    }

    fn hit_any(&self) -> bool {
        lock(&self.seam).is_some()
    }

    /// Record that a step the run needs failed (the SAS runs' store): as a
    /// seam, nothing more is stored or sent, and the row is postponed.
    fn stop(&self, reason: &str) {
        let mut first = lock(&self.seam);
        if first.is_none() {
            tracing::warn!(reason, "outbox_step_failed");
            *first = Some("a failed step");
        }
    }

    /// What the run answered, unless it reached a seam: then the row waits.
    fn answer(&self, ran: Result<Ran, Stop>) -> Result<Ran, Stop> {
        if self.hit_any() {
            return Err(Stop::Transient);
        }
        ran
    }

    /// The group's state in the core, under the client lock.
    fn core<R>(
        &self,
        group_id: &str,
        f: impl FnOnce(
            &agentconnect_core::Client<agentconnect_core::provider::SqliteStore>,
            &mut agentconnect_core::Group,
        ) -> Result<R, agentconnect_core::Error>,
    ) -> Result<R, Stop> {
        let gid = b64_decode(group_id, "group_id").map_err(|_| Stop::Error("group_id".into()))?;
        let databases = self.node.databases().ok_or(Stop::Transient)?;
        let client = databases
            .client()
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let mut group = client
            .load_group(&gid)
            .map_err(|_| Stop::Transient)?
            .ok_or_else(|| Stop::Error("no such group in the core".into()))?;
        f(&client, &mut group).map_err(|_| Stop::Transient)
    }
}

impl<T: Transport + 'static, M: Timer + 'static> AppHost for App<'_, T, M> {
    fn mailbox(&self) -> &str {
        &self.mailbox
    }

    fn now(&self) -> i64 {
        self.node.now_secs()
    }

    fn may_return(&self, group_id: &str) -> bool {
        self.node.may_return(group_id)
    }

    fn epoch(&self, group_id: &str) -> Result<u64, Stop> {
        let epoch = self.core(group_id, |_, g| Ok(g.epoch()))?;
        #[cfg(test)]
        if let Some(hook) = lock(&self.node.outbox.epoch_read).as_ref() {
            hook();
        }
        Ok(epoch)
    }

    /// SPEC §3.1's cadence (`GroupService.update_due`), and what the number of
    /// kept keys makes of it. If the core can't say, building the commit meets
    /// the same failure.
    fn update_due(&self, group: &GroupRow) -> bool {
        let instance = format!("{:016x}", self.node.instance().instance_id());
        let now = self.node.now_secs();
        // What is due after a week is due after a day.
        if !groups::update_due(group, &instance, now) {
            return false;
        }
        let leaf = self.core(&group.group_id, |c, g| g.own_leaf(c));
        match leaf.map_or(Pace::Daily, |l| Pace::of(l.kept_keys)) {
            Pace::Daily => true,
            Pace::Weekly => groups::weekly_update_due(group, now),
            Pace::Never => false,
        }
    }

    /// Whether a SAS run under way defers the cadence Update (`Sas.defer`),
    /// in a transaction of its own: a run it ends goes with it. One that
    /// fails defers it, and the row is postponed.
    fn sas_defer(&self, group_id: &str) -> bool {
        self.node
            .transact(None, |t| self.node.sas_defer(t, group_id))
            .unwrap_or_else(|failure| {
                self.stop(&failure.reason);
                true
            })
    }

    /// Whether a queued ceremony message is dropped instead of sealed in
    /// `epoch` (`Sas.stale`): the runs alone, under their lock.
    fn sas_stale(&self, sas: &Json, epoch: u64) -> bool {
        self.node.sas_stale(&Value::from(sas), epoch)
    }

    fn has_pending_proposals(&self, group_id: &str) -> Result<bool, Stop> {
        self.core(group_id, |_, g| Ok(g.has_pending_proposals()))
    }

    /// Not asked of a group that a commit has just removed this instance
    /// from: its messages fail as such, whoever is left there.
    fn alone(&self, group_id: &str) -> Result<bool, Stop> {
        self.core(group_id, |_, g| {
            if !g.is_active() {
                return Ok(None);
            }
            Ok(Some(g.members()?.len() == 1))
        })?
        .ok_or(Stop::LeftMeanwhile)
    }

    /// A message was sealed (`Sas.on_sealed`), right after the seal's
    /// transaction committed, as the Python calls it: in one of its own.
    /// One that fails postpones the row before it is sent.
    fn sas_on_sealed(&self, sas: Option<&Json>) {
        let meta = sas.map(Value::from);
        let told = self
            .node
            .transact(None, |t| self.node.sas_sealed(t, meta.as_ref()));
        if let Err(failure) = told {
            self.stop(&failure.reason);
        }
    }

    /// The relay took a ceremony message (`Sas.on_sent`), in a transaction
    /// of its own. One that fails postpones the row.
    fn sas_on_sent(&self, sas: &Json) {
        let meta = Value::from(sas);
        let told = self.node.transact(None, |t| self.node.sas_sent(t, &meta));
        if let Err(failure) = told {
            self.stop(&failure.reason);
        }
    }

    /// The relay took this instance's grant (`FloorService.confirmed`), in
    /// a transaction of its own.
    fn floor_confirmed(&self, group_id: &str, msg_id: &str) -> Result<(), Stop> {
        super::floor::floor_confirmed(self.node, group_id, msg_id)
    }

    /// The seal steps in one transaction; rolled back whole if a seam was
    /// reached on the way, so nothing is stored for a run that waits.
    fn seal_tx(&self, f: &mut SealSteps<'_>) -> Result<Option<Json>, Stop> {
        if self.hit_any() {
            return Err(Stop::Transient);
        }
        #[cfg(test)]
        if let Some(hook) = lock(&self.node.outbox.before_seal).as_ref() {
            hook();
        }
        let stopped = Mutex::new(None);
        let done = self.node.transact(None, |t| {
            let mut steps = Seal { app: self, t };
            let out = f(&mut steps);
            let out = match out {
                Ok(_) if self.hit_any() => Err(Stop::Transient),
                other => other,
            };
            out.map_err(|stop| {
                *lock(&stopped) = Some(stop);
                crate::inbound::Failure {
                    kind: crate::inbound::Kind::Transient,
                    group_id: None,
                    reason: "seal".into(),
                }
            })
        });
        done.map_err(|_| lock(&stopped).take().unwrap_or(Stop::Transient))
    }

    /// Only the floor's come here, and the node records them in their
    /// transaction and tells them once it commits: nothing is left to tell.
    fn notify(&self, _: Json) -> BoxFuture<'_, Result<(), Stop>> {
        ready(Ok(()))
    }

    /// Sent outside any transaction. Nothing goes once a seam was reached.
    fn request<'a>(
        &'a self,
        frame: Json,
        msg_id: &'a str,
    ) -> BoxFuture<'a, Result<Result<(), Refusal>, Stop>> {
        Box::pin(async move {
            if self.hit_any() {
                return Err(Stop::Transient);
            }
            match self.node.outbox_request(&frame, msg_id).await? {
                Ok(mark) => {
                    *lock(&self.took) = mark.map(|mark| (msg_id.to_owned(), mark));
                    Ok(Ok(()))
                }
                Err(refusal) => Ok(Err(refusal)),
            }
        })
    }

    /// While a leave waits for its commit the message waits for that one
    /// instead, uncounted: the next look at it says so
    /// ([`Stop::ProposalPending`]).
    fn conflicted(
        &self,
        seq: i64,
        payload: &Json,
        group_id: &str,
        sealed: u64,
        late: bool,
    ) -> Result<Conflict, Stop> {
        // If a resume came since it was queued, it was never sent and counts as
        // from before the resume; otherwise it keeps at least its queued hop.
        let msg_id = payload.get("msg_id").map_or_else(String::new, send::py_str);
        self.node.outbox_stored(|tx| {
            if outbox::queued_before_resume(tx, group_id, &msg_id)? {
                inbox::from_before(tx, group_id, &msg_id)?;
            }
            outbox::update(tx, seq, Some(payload), None)
        })?;
        let (at, leaving) =
            self.core(group_id, |_, g| Ok((g.epoch(), g.has_pending_proposals())))?;
        if leaving {
            return Ok(Conflict::Again);
        }
        let now = self.node.now_f64();
        Ok(lock(&self.node.outbox.sched).conflicted(seq, group_id, sealed, at, late, now))
    }

    fn refused(&self, seq: i64, code: &str) -> Refused {
        self.node.outbox_refused(seq, code)
    }

    fn forget_refusals(&self, seq: i64) {
        lock(&self.node.outbox.sched).forget(seq);
    }

    fn on_group_refused<'a>(
        &'a self,
        group_id: &'a str,
        code: &'a str,
    ) -> BoxFuture<'a, Result<(), Stop>> {
        ready(self.node.on_group_refused(group_id, code).map_err(stop_of))
    }

    fn bump_messages(&self, group_id: &str) -> Result<(), Stop> {
        self.node
            .outbox_stored(|tx| membership::bump_messages(tx, group_id))
    }

    fn enqueue(&self, kind: &str, group_id: &str, payload: &Json, now: i64) -> Result<i64, Stop> {
        let seq = self
            .node
            .outbox_stored(|tx| outbox::enqueue(tx, kind, Some(group_id), payload, now))?;
        self.node.wake_outbox();
        Ok(seq)
    }

    fn update_outbox(
        &self,
        seq: i64,
        payload: Option<&Json>,
        state: Option<&str>,
    ) -> Result<(), Stop> {
        self.node.outbox_stored(|tx| match state {
            Some(outbox::REFUSED) => outbox::set_refused(tx, seq, payload),
            _ => outbox::update(tx, seq, payload, state),
        })
    }

    fn outbox_row(&self, seq: i64) -> Result<Option<OutboxRow>, Stop> {
        self.node.outbox_stored(|tx| outbox::get(tx, seq))
    }

    fn group(&self, group_id: &str) -> Result<Option<GroupRow>, Stop> {
        self.node
            .outbox_stored(|tx| store::groups::get(tx, group_id))
    }

    /// The cadence Update's commit, run by the node's commit host in its
    /// own row: `done`, `failed` or [`outbox::REFUSED`].
    fn run_commit<'a>(
        &'a self,
        row: &'a OutboxRow,
        group: &'a GroupRow,
    ) -> BoxFuture<'a, Result<String, Stop>> {
        Box::pin(async move {
            if self.hit_any() {
                return Err(Stop::Transient);
            }
            Ok(match Committer::new(self.node).run(row, group).await? {
                Ran::Done => "done".to_owned(),
                Ran::Failed(_) => "failed".to_owned(),
                Ran::Refused(_) => outbox::REFUSED.to_owned(),
            })
        })
    }
}

/// The seal transaction's steps over the node's transaction, each lending
/// it for its own step.
struct Seal<'s, 'n, 't, T: Transport + 'static, M: Timer + 'static> {
    app: &'s App<'n, T, M>,
    t: &'s super::tx::InTx<'t, T, M>,
}

impl<T: Transport + 'static, M: Timer + 'static> SealTx for Seal<'_, '_, '_, T, M> {
    /// The floor takes this instance's grant as it is sealed, its counter
    /// filled in (`FloorService.seal`); `floor_changed` is recorded in this
    /// transaction and told once it commits, so nothing is left to tell.
    fn floor_seal(
        &mut self,
        group_id: &str,
        payload: &mut Json,
        epoch: u64,
    ) -> Result<Option<Json>, Stop> {
        super::floor::seal(self.t, group_id, payload, epoch).map_err(super::floor::stop_of)?;
        Ok(None)
    }

    fn unsealed(&mut self, seq: i64) -> Result<bool, Stop> {
        let tx = self.t.lend();
        outbox::unsealed(&**tx, seq).map_err(retried)
    }

    /// One more than the largest hop it names as known now, and not below the
    /// one it was queued with. That one counts no more once a resume came since
    /// it was queued: the last trigger's does, as for a new message. With this
    /// person's own resume behind it in the lane it goes out before it, and
    /// keeps its hop, as does the guard's pause, which tells of the old
    /// episode. A beacon and a name card aren't agent turns, and a person's
    /// message (or daemon control) has hop 0 and keeps it.
    fn hop_seal(&mut self, group_id: &str, inner: &mut Json, row: &OutboxRow) -> Result<(), Stop> {
        if outbox::guard_pause(row) || outbox::beacon(row) || outbox::name_card(row) {
            return Ok(());
        }
        let msg_id = &row
            .payload
            .get("msg_id")
            .map_or_else(String::new, send::py_str);
        let now = self.t.now_secs();
        let mut tx = self.t.lend();
        let before = inbox::only_from_before(&**tx, group_id, &[msg_id]).map_err(retried)?
            || outbox::queued_before_resume(&**tx, group_id, msg_id).map_err(retried)?;
        if before && outbox::resume_behind(&**tx, group_id, row.seq).map_err(retried)? {
            return Ok(());
        }
        let map = Value::from(&*inner);
        let queued = map.get("hop").and_then(Value::as_i64).unwrap_or(0);
        let hop = if queued == 0 {
            0
        } else {
            let refs = map.as_object().map_or_default(super::decide::refs);
            let least = if before {
                super::send::after_trigger(&**tx, group_id).map_err(retried)?
            } else {
                queued
            };
            super::send::hop_after(&**tx, group_id, &refs, least).map_err(retried)?
        };
        send::set(inner, "hop", hop.into());
        inbox::sealed_hop(&mut **tx, group_id, msg_id, hop, now).map_err(retried)
    }

    /// A beacon's body is the epoch it goes in and this instance's clock
    /// (`Freshness.seal`).
    fn freshness_seal(&mut self, inner: &mut Json, epoch: u64) {
        if inner.get("kind") != Some(&Json::String(freshness::BEACON.into())) {
            return;
        }
        let body = Json::Object(vec![
            ("epoch".into(), Json::Number(epoch.into())),
            ("at".into(), Json::Number(self.app.node.now_secs().into())),
        ]);
        if let Json::Object(members) = inner {
            match members.iter_mut().find(|(k, _)| k == "body") {
                Some(member) => member.1 = body,
                None => members.push(("body".into(), body)),
            }
        }
    }

    /// Sealed in the group's current epoch, read with the ciphertext under
    /// the one client lock. A group that a commit has just removed this
    /// instance from seals nothing any more: no later try would. Nor does
    /// one where a leave came since the run looked for one: MLS would refuse.
    /// If this instance came back to the group since the row was chosen, the
    /// row waits for the group to be confirmed, unless it goes before that, and
    /// for a removal that goes first.
    fn seal(
        &mut self,
        group_id: &str,
        plaintext: &[u8],
        row: &OutboxRow,
    ) -> Result<(Vec<u8>, u64), Stop> {
        let unconfirmed = crate::resync::goes_unconfirmed(row);
        if membership::holds(&**self.t.lend(), group_id, row).map_err(retried)? {
            return Err(Stop::Transient);
        }
        let sealed = self.app.core(group_id, |client, g| {
            if !unconfirmed && g.unconfirmed(client)?.is_some() {
                return Ok(Err(Stop::Transient));
            }
            if !g.is_active() {
                return Ok(Err(Stop::LeftMeanwhile));
            }
            if g.has_pending_proposals() {
                return Ok(Err(Stop::ProposalPending));
            }
            Ok(Ok((g.seal(client, plaintext)?, g.epoch())))
        });
        sealed?
    }

    fn store_payload(&mut self, seq: i64, payload: &Json) -> Result<(), Stop> {
        let mut tx = self.t.lend();
        outbox::update(&mut **tx, seq, Some(payload), None).map_err(retried)
    }
}

#[cfg(test)]
pub(super) mod tests {
    use std::sync::Arc;

    use serde_json::json;
    use tokio::sync::mpsc::error::TryRecvError;

    use super::*;
    use crate::json_object;
    use crate::node::Queued;
    use crate::node::api::Caller;
    use crate::node::group_timer::tests::{
        core_instance, core_peer, peer_about_to_leave, peer_leaving, take_leave,
    };
    use crate::node::test_support::node_with;
    use crate::platform::{
        FakeClock, ManualTimer, MemoryTransport, Peer, SqlValue, TransportError,
    };
    use crate::send::Message;

    pub(in crate::node) type Memory = Node<MemoryTransport, ManualTimer>;

    pub(in crate::node) fn say(peer: &Peer, frame: &Value) {
        peer.to_runtime.send(frame.to_string()).unwrap();
    }

    pub(in crate::node) async fn next(peer: &mut Peer) -> Value {
        serde_json::from_str(&peer.from_runtime.recv().await.unwrap()).unwrap()
    }

    pub(in crate::node) fn write(node: &Memory, sql: &str) {
        node.databases()
            .unwrap()
            .store()
            .transaction(|tx| tx.execute(sql, &[]).map(drop))
            .unwrap();
    }

    pub(in crate::node) fn query(node: &Memory, sql: &str) -> Vec<Vec<SqlValue>> {
        node.databases()
            .unwrap()
            .store()
            .transaction(|tx| tx.query(sql, &[]))
            .unwrap()
    }

    /// A node over the data-directory fixture whose relay link is up (the
    /// handshake answered), past the wait for the reconnect's drain, its
    /// group's cadence Update not due; the relay's end. Nobody else is in the
    /// group, so it sends no message of the agent's ([`connected_to_peer`]
    /// does).
    pub(in crate::node) async fn connected() -> (tempfile::TempDir, Memory, String, Peer) {
        connected_holding(false).await
    }

    /// [`connected`], with another member in the group to send to.
    pub(in crate::node) async fn connected_to_peer() -> (tempfile::TempDir, Memory, String, Peer) {
        let (dir, node, group, peer) = connected().await;
        core_peer(&node, &group);
        (dir, node, group, peer)
    }

    /// The node's link run and its handshake answered; the relay's end.
    pub(in crate::node) async fn incoming_peer(
        node: &Memory,
        incoming: &mut tokio::sync::mpsc::UnboundedReceiver<(String, Peer)>,
    ) -> Peer {
        let link = Arc::clone(&node.link);
        tokio::spawn(async move { link.run().await });
        let (_, peer) = incoming.recv().await.unwrap();
        greeted(node, peer).await
    }

    /// The relay's end of a new connection, its handshake answered.
    pub(in crate::node) async fn greeted(node: &Memory, mut peer: Peer) -> Peer {
        let nonce = Rng::for_test("outbox-relay")
            .array::<{ crate::relay::NONCE_LEN }>()
            .unwrap();
        say(
            &peer,
            &json!({"t": "challenge", "nonce": agentconnect_core::encoding::b64(&nonce)}),
        );
        assert_eq!(next(&mut peer).await["t"], "auth");
        say(&peer, &json!({"t": "ready", "mailbox_id": node.mailbox()}));
        node.link.wait_connected().await;
        peer
    }

    /// The wait for the drain starts with the connection, and is past after
    /// `APP_HOLD_SECS`.
    pub(in crate::node) fn held_since_now(node: &Memory) {
        let (now, connections) = (node.now_f64(), node.link.connections());
        lock(&node.outbox.sched).app_messages_held(now, connections, node.drained());
    }

    /// [`connected`], with its application messages still held for the
    /// drain when `held` (the clock not moved past `APP_HOLD_SECS`).
    pub(in crate::node) async fn connected_holding(
        held: bool,
    ) -> (tempfile::TempDir, Memory, String, Peer) {
        let clock = Arc::new(FakeClock::new(Duration::from_hours(482_136)));
        let (transport, mut incoming) =
            MemoryTransport::new(|_| Err(TransportError::Request("none".into())));
        // The timer follows the fake clock: the link's request timeouts
        // fire only when a test moves it.
        let timer = Arc::new(ManualTimer::new(Arc::clone(&clock)));
        let (dir, node, group) = node_with(Arc::clone(&clock), timer, Arc::new(transport));
        let peer = incoming_peer(&node, &mut incoming).await;
        held_since_now(&node);
        if !held {
            clock.advance(Duration::from_secs(61));
        }
        let now = node.now_secs();
        write(
            &node,
            &format!("UPDATE groups SET last_own_commit_at = {now}, msgs_since_commit = 0"),
        );
        // Only the test's own rows.
        write(&node, "DELETE FROM outbox");
        (dir, node, group, peer)
    }

    fn message(group: &str) -> Message {
        Message {
            group_id: group.into(),
            body: pyjson::loads(br#"{"parts": [{"text": "hi"}]}"#, 16).unwrap(),
            to: None,
            kind: "a2a.message".into(),
            origin: "agent".into(),
            reply_to: None,
            internal: false,
            addressee: None,
            floor_grant: false,
            daemon_control: false,
            instance: None,
        }
    }

    pub(in crate::node) fn queue(node: &Memory, group: &str) -> String {
        match node.queue_message(&message(group)).unwrap() {
            Queued::Done(msg_id, "queued") => msg_id,
            other => panic!("{other:?}"),
        }
    }

    pub(in crate::node) async fn step(node: &Memory) {
        turn(node).await.unwrap();
    }

    pub(in crate::node) async fn turn(node: &Memory) -> Result<(), Stop> {
        worker::step(&Worker::new(node), &mut NodeSched { node }).await
    }

    fn row(node: &Memory, msg_id: &str) -> Vec<SqlValue> {
        query(
            node,
            &format!(
                "SELECT state, json_extract(payload, '$.env') IS NOT NULL FROM outbox \
                 WHERE json_extract(payload, '$.msg_id') = '{msg_id}'"
            ),
        )
        .remove(0)
    }

    /// The agent's message goes end to end: sealed in the group's current
    /// epoch, stored with its envelope, sent outside any transaction, and,
    /// once the relay took it, done and counted toward the cadence.
    #[tokio::test]
    async fn an_agents_message_is_sealed_stored_sent_and_done() {
        let (_dir, node, group, mut peer) = connected_to_peer().await;
        let msg_id = queue(&node, &group);
        let relay = async {
            let frame = next(&mut peer).await;
            assert_eq!(frame["t"], "send");
            let env = frame["env"].clone();
            assert_eq!(
                (
                    env["kind"].as_str(),
                    env["group_id"].as_str(),
                    env["msg_id"].as_str()
                ),
                (
                    Some("application"),
                    Some(group.as_str()),
                    Some(msg_id.as_str())
                )
            );
            assert_eq!(env["sender"], node.mailbox());
            say(&peer, &json!({"t": "accepted", "msg_id": msg_id}));
            env
        };
        let ((), env) = tokio::join!(step(&node), relay);
        assert_eq!(
            row(&node, &msg_id),
            [SqlValue::Text("done".into()), SqlValue::Integer(0)]
        );
        assert_eq!(
            query(&node, "SELECT msgs_since_commit FROM groups"),
            [vec![SqlValue::Integer(1)]]
        );
        assert!(env["ct"].as_str().is_some_and(|ct| !ct.is_empty()));
    }

    /// A message queued before a resume that goes out after it has the hop of
    /// a first answer, for its sender and the others alike. One with the
    /// person's own resume behind it in the lane goes first, and keeps its
    /// hop, as the guard's pause does.
    #[tokio::test]
    async fn a_message_that_goes_out_after_a_resume_starts_the_count_again() {
        for (resumed, behind, kind, sent, known) in [
            (false, false, "a2a.message", 4, 4),
            (true, false, "a2a.message", 1, 1),
            (true, true, "a2a.message", 4, -1),
            (true, false, "control.pause", 4, -1),
        ] {
            let (_dir, node, group, mut peer) = connected_to_peer().await;
            let msg_id = queue(&node, &group);
            write(
                &node,
                &format!(
                    "UPDATE outbox SET payload = json_set(payload, '$.inner.hop', 4, \
                     '$.inner.kind', '{kind}', '$.inner.body.reason', 'loop_guard') \
                     WHERE json_extract(payload, '$.msg_id') = '{msg_id}'"
                ),
            );
            write(&node, "UPDATE hops SET hop = 4");
            if resumed {
                node.stored(|tx| crate::groups::reset_loop_guard(tx, &group, &[]))
                    .unwrap();
            }
            if behind {
                let mut resume = message(&group);
                resume.kind = "control.resume".into();
                resume.origin = "human".into();
                resume.body = json_object! {};
                node.queue_message(&resume).unwrap();
            }
            let relay = async {
                let frame = next(&mut peer).await;
                assert_eq!(frame["env"]["msg_id"], msg_id.as_str());
                let inner = query(
                    &node,
                    &format!(
                        "SELECT json_extract(payload, '$.inner.hop') FROM outbox \
                         WHERE json_extract(payload, '$.msg_id') = '{msg_id}'"
                    ),
                );
                say(&peer, &json!({"t": "accepted", "msg_id": msg_id}));
                inner
            };
            let ((), inner) = tokio::join!(step(&node), relay);
            assert_eq!(inner, [vec![SqlValue::Integer(sent)]], "{kind} {behind}");
            assert_eq!(
                query(
                    &node,
                    &format!("SELECT hop FROM hops WHERE msg_id = '{msg_id}'")
                ),
                [vec![SqlValue::Integer(known)]],
                "{kind} {behind}"
            );
        }
    }

    /// A chain of agent messages queued before a resume counts up as each is
    /// sealed, a person's message keeps hop 0, and a burst without `reply_to`
    /// still counts a trigger received since the resume.
    #[tokio::test]
    async fn a_chain_or_burst_sealed_after_a_resume_counts_by_the_ordinary_rule() {
        let (_dir, node, group, mut peer) = connected_to_peer().await;
        let mut human = message(&group);
        human.origin = "human".into();
        let super::super::send::Queued::Done(h_id, _) = node.queue_message(&human).unwrap() else {
            panic!();
        };
        let mut chain = Vec::new();
        let mut prev = h_id.clone();
        for _ in 0..3 {
            let mut m = message(&group);
            m.reply_to = Some(vec![prev]);
            let super::super::send::Queued::Done(id, _) = node.queue_message(&m).unwrap() else {
                panic!();
            };
            prev = id.clone();
            chain.push(id);
        }
        let burst = [queue(&node, &group), queue(&node, &group)];
        node.stored(|tx| crate::groups::reset_loop_guard(tx, &group, &[]))
            .unwrap();
        // Seal the person's message and the 3-step chain: 0, 1, 2, 3.
        for (expected, msg_id) in [
            (0_i64, &h_id),
            (1, &chain[0]),
            (2, &chain[1]),
            (3, &chain[2]),
        ] {
            let relay = async {
                let frame = next(&mut peer).await;
                assert_eq!(frame["env"]["msg_id"], msg_id.as_str());
                let sent = query(
                    &node,
                    &format!(
                        "SELECT json_extract(payload, '$.inner.hop') FROM outbox \
                         WHERE json_extract(payload, '$.msg_id') = '{msg_id}'"
                    ),
                );
                say(&peer, &json!({"t": "accepted", "msg_id": msg_id}));
                sent
            };
            let ((), sent) = tokio::join!(step(&node), relay);
            assert_eq!(sent, [vec![SqlValue::Integer(expected)]]);
            assert_eq!(
                query(
                    &node,
                    &format!("SELECT hop FROM hops WHERE msg_id = '{msg_id}'")
                ),
                [vec![SqlValue::Integer(expected)]]
            );
        }
        // Now a message triggers this instance at hop 2 before the burst seals.
        node.stored(|tx| store::kv::set(tx, &format!("trigger_hop/{group}"), "2"))
            .unwrap();
        for msg_id in &burst {
            let relay = async {
                let frame = next(&mut peer).await;
                assert_eq!(frame["env"]["msg_id"], msg_id.as_str());
                let sent = query(
                    &node,
                    &format!(
                        "SELECT json_extract(payload, '$.inner.hop') FROM outbox \
                         WHERE json_extract(payload, '$.msg_id') = '{msg_id}'"
                    ),
                );
                say(&peer, &json!({"t": "accepted", "msg_id": msg_id}));
                sent
            };
            let ((), sent) = tokio::join!(step(&node), relay);
            assert_eq!(sent, [vec![SqlValue::Integer(3)]]);
        }
    }

    /// The hop of `msg_id` in its stored payload and as the group knows it.
    fn hops_of(node: &Memory, msg_id: &str) -> [SqlValue; 2] {
        [
            format!(
                "SELECT json_extract(payload, '$.inner.hop') FROM outbox \
                 WHERE json_extract(payload, '$.msg_id') = '{msg_id}'"
            ),
            format!("SELECT hop FROM hops WHERE msg_id = '{msg_id}'"),
        ]
        .map(|sql| query(node, &sql)[0][0].clone())
    }

    /// Any agent's message takes its hop as it is sealed: one more than what
    /// it names as known then, and not below the one it was queued with.
    #[tokio::test]
    async fn a_message_counts_what_it_names_as_it_is_sealed() {
        for (known, sent) in [(-1, 2), (0, 2), (1, 2), (4, 5)] {
            let (_dir, node, group, mut peer) = connected_to_peer().await;
            node.stored(|tx| inbox::record_hop(tx, &group, "named", 1, 0))
                .unwrap();
            let mut answer = message(&group);
            answer.reply_to = Some(vec!["named".into()]);
            let Queued::Done(msg_id, _) = node.queue_message(&answer).unwrap() else {
                panic!()
            };
            write(
                &node,
                &format!("UPDATE hops SET hop = {known} WHERE msg_id = 'named'"),
            );
            let relay = async {
                next(&mut peer).await;
                let hops = hops_of(&node, &msg_id);
                say(&peer, &json!({"t": "accepted", "msg_id": msg_id}));
                hops
            };
            let ((), hops) = tokio::join!(step(&node), relay);
            assert_eq!(hops, [SqlValue::Integer(sent), SqlValue::Integer(sent)]);
        }
    }

    /// A resume handled while a message is on its way: the relay had the
    /// resume first if it takes the message, which keeps its hop. Refused,
    /// the message was never sent, and is a first answer as it goes again.
    #[tokio::test]
    async fn a_refused_message_is_from_before_the_resume() {
        let (_dir, node, group, mut peer) = connected_to_peer().await;
        let msg_id = queue(&node, &group);
        write(
            &node,
            "UPDATE outbox SET payload = json_set(payload, '$.inner.hop', 4)",
        );
        write(
            &node,
            &format!(
                "INSERT INTO held (hold_id, group_id, direction, sender, instance, msg_id, \
                 kind, size, created_at, expires_at, status) \
                 VALUES ('h-1', '{group}', 'out', 'ac:v0:me', '00', 'held-1', \
                 'a2a.message', 10, 0, 100, 'pending')"
            ),
        );
        let relay = async {
            next(&mut peer).await;
            node.stored(|tx| {
                let on_the_way = outbox::on_the_way(tx, &group, node.handled(&group))?;
                crate::groups::reset_loop_guard(tx, &group, &on_the_way)
            })
            .unwrap();
            let before = hops_of(&node, &msg_id);
            say(
                &peer,
                &json!({"t": "error", "msg_id": msg_id, "code": "epoch_conflict", "detail": "", "current_epoch": 0}),
            );
            next(&mut peer).await;
            let after = hops_of(&node, &msg_id);
            say(&peer, &json!({"t": "accepted", "msg_id": msg_id}));
            [before, after]
        };
        let ((), hops) = tokio::join!(step(&node), relay);
        assert_eq!(
            hops,
            [4, 1].map(|hop| [0, 1].map(|_| SqlValue::Integer(hop)))
        );
        node.stored(|tx| {
            assert!(outbox::queued_before_resume(tx, &group, "held-1")?);
            assert!(!outbox::queued_before_resume(tx, &group, &msg_id)?);
            outbox::forget_before_resume(tx, &group, "unknown")?;
            outbox::forget_before_resume(tx, &group, "held-1")?;
            Ok(())
        })
        .unwrap();
    }

    /// Without a resume since the message was queued, a refusal never lowers
    /// its hop below the queued count, even if a hop-0 message lowered the
    /// last trigger meanwhile.
    #[tokio::test]
    async fn a_refused_message_without_a_resume_keeps_its_queued_hop() {
        let (_dir, node, group, mut peer) = connected_to_peer().await;
        let msg_id = queue(&node, &group);
        write(
            &node,
            "UPDATE outbox SET payload = json_set(payload, '$.inner.hop', 5)",
        );
        write(&node, "UPDATE hops SET hop = 5");
        let relay = async {
            next(&mut peer).await;
            node.stored(|tx| store::kv::set(tx, &format!("trigger_hop/{group}"), "0"))
                .unwrap();
            say(
                &peer,
                &json!({"t": "error", "msg_id": msg_id, "code": "epoch_conflict", "detail": "", "current_epoch": 0}),
            );
            next(&mut peer).await;
            let after = hops_of(&node, &msg_id);
            say(&peer, &json!({"t": "accepted", "msg_id": msg_id}));
            after
        };
        let ((), after) = tokio::join!(step(&node), relay);
        assert_eq!(after, [SqlValue::Integer(5), SqlValue::Integer(5)]);
    }

    /// The relay's end: it has delivered `frames` before it takes `msg_id`.
    /// Nobody handles them.
    async fn taken_after(node: &Memory, peer: &mut Peer, msg_id: &str, frames: u64) {
        next(peer).await;
        let (queued, _) = node.frames_counted();
        for _ in 0..frames {
            say(peer, &json!({"t": "deliver", "env": {}}));
        }
        while node.frames_counted().0 < queued + frames {
            tokio::task::yield_now().await;
        }
        say(peer, &json!({"t": "accepted", "msg_id": msg_id}));
    }

    /// The relay's drain of the first connection is handled.
    async fn drain_handled(node: &Memory) {
        let drained = json!({"t": crate::relay::CAUGHT_UP, "connection": 1});
        crate::inbound::Frames::dispatch(node, &drained)
            .await
            .unwrap();
        assert!(node.link_drained());
    }

    fn on_the_way(node: &Memory, group: &str) -> Vec<String> {
        node.stored(|tx| outbox::on_the_way(tx, group, node.handled(group)))
            .unwrap()
    }

    /// The relay's answer comes after what it had for this instance before
    /// the message. The message is done at once, and a resume among those
    /// frames finds it on its way; one behind them doesn't.
    #[tokio::test]
    async fn a_message_is_on_its_way_for_the_frames_before_its_answer() {
        let (_dir, node, group, mut peer) = connected_to_peer().await;
        drain_handled(&node).await;
        let msg_id = queue(&node, &group);
        tokio::join!(step(&node), taken_after(&node, &mut peer, &msg_id, 2));
        assert_eq!(row(&node, &msg_id)[0], SqlValue::Text("done".into()));
        for _ in 0..2 {
            assert_eq!(on_the_way(&node, &group), [msg_id.as_str()]);
            node.frame_done();
        }
        assert_eq!(on_the_way(&node, &group), [""; 0]);
        // The next message done forgets it.
        let kept = "SELECT COUNT(*) FROM kv WHERE key LIKE 'on-the-way/%'";
        assert_eq!(query(&node, kept), [[SqlValue::Integer(1)]]);
        let next_one = queue(&node, &group);
        tokio::join!(step(&node), taken_after(&node, &mut peer, &next_one, 0));
        assert_eq!(query(&node, kept), [[SqlValue::Integer(0)]]);
    }

    /// The frames that nobody handled before a stop come again, in the
    /// reconnect's drain, and counting starts anew: the message is on its way
    /// until the drain is handled.
    #[tokio::test]
    async fn a_restart_keeps_a_message_on_its_way_until_the_drain_is_handled() {
        let (_dir, node, group, mut peer) = connected_to_peer().await;
        drain_handled(&node).await;
        let msg_id = queue(&node, &group);
        tokio::join!(step(&node), taken_after(&node, &mut peer, &msg_id, 8));
        // As the next run begins: nothing handled, no connection caught up.
        node.recover();
        node.not_caught_up();
        for _ in 0..3 {
            node.frame_done();
            assert_eq!(on_the_way(&node, &group), [msg_id.as_str()]);
        }
        drain_handled(&node).await;
        assert_eq!(on_the_way(&node, &group), [""; 0]);
    }

    /// A frame that failed for now is counted, and comes again on a later
    /// connection: the message behind it is on its way until that one's drain
    /// is handled, also if it was sent after the failure. Then nothing is
    /// remembered.
    #[tokio::test]
    async fn a_frame_given_up_keeps_the_messages_behind_it_on_their_way() {
        let (_dir, node, group, mut peer) = connected_to_peer().await;
        drain_handled(&node).await;
        let before = queue(&node, &group);
        tokio::join!(step(&node), taken_after(&node, &mut peer, &before, 1));
        node.unsettled();
        node.frame_done();
        let after = queue(&node, &group);
        tokio::join!(step(&node), taken_after(&node, &mut peer, &after, 0));
        node.forget_taken();
        assert_eq!(on_the_way(&node, &group), [before, after]);
        crate::receive::Dispatching::caught_up(&node, node.link.connections());
        node.forget_taken();
        assert_eq!(on_the_way(&node, &group), [""; 0]);
        let kept = "SELECT COUNT(*) FROM kv WHERE key LIKE 'on-the-way/%'";
        assert_eq!(query(&node, kept), [[SqlValue::Integer(0)]]);
    }

    /// A message's mark goes once the frames before its answer on the same
    /// connection are handled, even when `drained` never arrives and another
    /// group has unsettled frames.
    #[tokio::test]
    async fn a_mark_goes_on_its_connection_without_a_drain_or_another_groups_settled_frames() {
        let (_dir, node, group, mut peer) = connected_to_peer().await;
        let other = json!({"t": "deliver", "env": {"v": 0, "kind": "application",
            "group_id": "other-group", "epoch": 0, "msg_id": "o-1",
            "sender": "mb-peer", "ct": ""}});
        let failed = crate::inbound::Failure {
            kind: crate::inbound::Kind::WaitsUnbounded,
            group_id: Some("other-group".into()),
            reason: crate::inbound::STORE_FAILS.into(),
        };
        assert!(node.keep_for_later(&other, &failed));
        let transient = crate::inbound::Failure {
            kind: crate::inbound::Kind::Transient,
            group_id: None,
            reason: "other_transient".into(),
        };
        crate::inbound::Frames::gave_up_frame(&node, &other, &transient).await;
        assert!(!node.link_drained());
        let msg_id = queue(&node, &group);
        tokio::join!(step(&node), taken_after(&node, &mut peer, &msg_id, 2));
        node.frame_done();
        assert_eq!(on_the_way(&node, &group), [msg_id.as_str()]);
        node.frame_done();
        assert_eq!(on_the_way(&node, &group), [""; 0]);
        write(
            &node,
            "CREATE TRIGGER block_kv BEFORE DELETE ON kv \
             BEGIN SELECT RAISE(ABORT, 'busy'); END",
        );
        node.forget_taken();
        write(&node, "DROP TRIGGER block_kv");
        node.forget_taken();
        let kept = format!("SELECT COUNT(*) FROM kv WHERE key = 'on-the-way/{group}'");
        assert_eq!(query(&node, &kept), [[SqlValue::Integer(0)]]);
        for i in 0..=1024 {
            node.unsettled_for(Some(&format!("spill-{i}")));
        }
        assert!(node.group_unsettled(&group));
    }

    /// A message whose row ends just after the transaction that forgot the
    /// marks: its own mark is known, and goes once its frames are handled.
    #[tokio::test]
    async fn a_mark_noted_as_others_are_forgotten_is_forgotten_later() {
        let (_dir, node, group, mut peer) = connected_to_peer().await;
        drain_handled(&node).await;
        let first = queue(&node, &group);
        tokio::join!(step(&node), taken_after(&node, &mut peer, &first, 1));
        node.frame_done();
        let second = queue(&node, &group);
        let row = node.stored(|tx| outbox::in_state(tx, "queued")).unwrap();
        let mark = Mark {
            connection: 1,
            frames: node.frames_counted().1 + 1,
        };
        let node = Arc::new(node);
        let ends = Arc::clone(&node);
        *lock(&node.outbox.forgotten) = Some(Box::new(move || {
            ends.stored(|tx| {
                outbox::update(tx, row[0].seq, None, Some("done"))?;
                ends.message_taken(tx, &row[0], Some(mark))
            })
            .unwrap();
        }));
        node.forget_taken();
        assert_eq!(on_the_way(&node, &group), [second]);
        node.frame_done();
        node.forget_taken();
        let kept = "SELECT COUNT(*) FROM kv WHERE key LIKE 'on-the-way/%'";
        assert_eq!(query(&node, kept), [[SqlValue::Integer(0)]]);
        assert!(lock(&node.outbox.taken).is_empty());
    }

    /// Another caller of `outbox_request` answering while `Worker::end` waits
    /// on the store lock cannot overwrite the message's mark.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn another_outbox_request_cannot_overwrite_a_messages_mark() {
        let (_dir, node, group, mut peer) = connected_to_peer().await;
        let node = Arc::new(node);
        drain_handled(&node).await;
        let msg_id = queue(&node, &group);
        let (locked_tx, locked_rx) = tokio::sync::oneshot::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        let databases = node.databases().unwrap();
        let relay = async {
            next(&mut peer).await;
            let (queued, _) = node.frames_counted();
            for _ in 0..2 {
                say(&peer, &json!({"t": "deliver", "env": {}}));
            }
            while node.frames_counted().0 < queued + 2 {
                tokio::task::yield_now().await;
            }
            let blocker = std::thread::spawn(move || {
                databases
                    .store()
                    .transaction(|tx| {
                        tx.execute(
                            "INSERT OR REPLACE INTO kv (key, value) VALUES ('_lock', '1')",
                            &[],
                        )?;
                        let _ = locked_tx.send(());
                        let _ = release_rx.recv();
                        Ok(())
                    })
                    .unwrap();
            });
            locked_rx.await.unwrap();
            say(&peer, &json!({"t": "accepted", "msg_id": msg_id}));
            for _ in 0..20 {
                tokio::task::yield_now().await;
            }
            let other = async {
                let mark = node
                    .outbox_request(
                        &json_object! {"t": "send", "msg_id": "other-req"},
                        "other-req",
                    )
                    .await
                    .unwrap()
                    .unwrap();
                assert!(mark.is_some());
            };
            let answer_other = async {
                let frame = next(&mut peer).await;
                assert_eq!(frame["msg_id"], "other-req");
                say(&peer, &json!({"t": "accepted", "msg_id": "other-req"}));
            };
            tokio::join!(other, answer_other);
            let _ = release_tx.send(());
            blocker.join().unwrap();
        };
        let node_for_step = Arc::clone(&node);
        let worker = tokio::spawn(async move { step(&node_for_step).await });
        relay.await;
        worker.await.unwrap();
        assert_eq!(on_the_way(&node, &group), [msg_id.as_str()]);
    }

    /// SPEC §3.1: a message queued while the group's cadence Update is due
    /// goes out only after the Update. The Update's commit is built, sent
    /// and merged first, its own row done, and the message is sealed and
    /// sent after it, in the epoch the Update made.
    #[tokio::test]
    async fn a_due_cadence_update_goes_before_the_message() {
        let (_dir, node, group, mut peer) = connected_to_peer().await;
        write(&node, "UPDATE groups SET last_own_commit_at = 0");
        let msg_id = queue(&node, &group);
        let relay = async {
            let update = next(&mut peer).await;
            assert_eq!(update["env"]["kind"], "commit", "the Update first");
            say(
                &peer,
                &json!({"t": "accepted", "msg_id": update["env"]["msg_id"]}),
            );
            let sent = next(&mut peer).await;
            assert_eq!(sent["env"]["kind"], "application");
            assert_eq!(sent["env"]["msg_id"], msg_id.as_str());
            say(&peer, &json!({"t": "accepted", "msg_id": msg_id}));
            (update, sent)
        };
        let ((), (update, sent)) = tokio::join!(step(&node), relay);
        let epoch = |f: &Value| f["env"]["epoch"].as_u64().unwrap();
        assert_eq!(
            epoch(&sent),
            epoch(&update) + 1,
            "sealed in the Update's epoch"
        );
        assert_eq!(
            query(&node, "SELECT state FROM outbox WHERE kind = 'commit'"),
            [vec![SqlValue::Text("done".into())]],
            "the Update's own row"
        );
        assert_eq!(row(&node, &msg_id)[0], SqlValue::Text("done".into()));
    }

    /// The clock was a year ahead at the last own commit. The key is renewed
    /// before the first message, and only then.
    #[tokio::test]
    async fn a_commit_dated_in_the_future_doesnt_put_the_cadence_update_off() {
        let (_dir, node, group, mut peer) = connected_to_peer().await;
        let ahead = node.now_secs() + 365 * 86_400;
        write(
            &node,
            &format!("UPDATE groups SET last_own_commit_at = {ahead}"),
        );
        for kinds in [&["commit", "application"][..], &["application"]] {
            queue(&node, &group);
            let relay = async {
                for kind in kinds {
                    let sent = next(&mut peer).await;
                    assert_eq!(sent["env"]["kind"], *kind);
                    say(
                        &peer,
                        &json!({"t": "accepted", "msg_id": sent["env"]["msg_id"]}),
                    );
                }
            };
            tokio::join!(step(&node), relay);
            let at = query(&node, "SELECT last_own_commit_at FROM groups");
            assert_eq!(at, [vec![SqlValue::Integer(node.now_secs())]]);
        }
    }

    /// A SAS run under way defers the cadence Update (SPEC 11.3, `Sas.defer`):
    /// a message queued while the Update is due goes without it, in the
    /// epoch the run began in, and no commit is sent.
    #[tokio::test]
    async fn a_sas_run_defers_the_cadence_update() {
        let (_dir, node, group, mut peer) = connected_to_peer().await;
        start_run(&node, &group);
        write(&node, "UPDATE groups SET last_own_commit_at = 0");
        let msg_id = queue(&node, &group);
        let mut kinds = Vec::new();
        loop {
            let relay = async {
                let frame = next(&mut peer).await;
                say(
                    &peer,
                    &json!({"t": "accepted", "msg_id": frame["env"]["msg_id"]}),
                );
                frame
            };
            let ((), frame) = tokio::join!(step(&node), relay);
            kinds.push(frame["env"]["kind"].as_str().unwrap().to_owned());
            if frame["env"]["msg_id"] == msg_id.as_str() {
                break;
            }
        }
        assert!(kinds.iter().all(|k| k == "application"), "{kinds:?}");
        assert_eq!(
            query(
                &node,
                "SELECT COUNT(*) FROM outbox WHERE json_extract(payload, '$.intent.type') = 'update'"
            ),
            [vec![SqlValue::Integer(0)]],
            "no Update queued"
        );
    }

    /// The relay's answers to a sent message: "not now" keeps it queued (a
    /// paused budget pauses the whole outbox, anything else postpones its
    /// lane); an epoch conflict seals it again in the epoch the group is at
    /// and sends it; a refusal for good fails it, and goes through the
    /// group's refusal: `unknown_group` leaves the group out of sync.
    #[tokio::test]
    async fn the_relays_answers_keep_the_row_or_send_it_again() {
        for (code, state, paused, postponed, out_of_sync) in [
            ("rate_limited", "queued", true, false, None),
            ("over_budget", "queued", false, true, None),
            ("forbidden", "failed", false, false, None),
            (
                "unknown_group",
                "failed",
                false,
                false,
                Some("unknown_group"),
            ),
        ] {
            let (_dir, node, group, mut peer) = connected_to_peer().await;
            let msg_id = queue(&node, &group);
            let relay = async {
                let frame = next(&mut peer).await;
                assert_eq!(frame["t"], "send");
                say(
                    &peer,
                    &json!({"t": "error", "msg_id": msg_id, "code": code, "detail": ""}),
                );
            };
            tokio::join!(step(&node), relay);
            assert_eq!(
                row(&node, &msg_id)[0],
                SqlValue::Text(state.into()),
                "{code}"
            );
            let held = lock(&node.outbox.sched).state();
            assert_eq!(
                held.throttled_until > 0.0,
                paused,
                "{code}: the outbox paused"
            );
            assert_eq!(
                !held.postponed.is_empty(),
                postponed,
                "{code}: its lane postponed"
            );
            let reason = query(&node, "SELECT out_of_sync_reason FROM groups");
            assert_eq!(
                reason,
                [vec![
                    out_of_sync.map_or(SqlValue::Null, |r| SqlValue::Text(r.into()))
                ]],
                "{code}: the group"
            );
        }
        let (_dir, node, group, mut peer) = connected_to_peer().await;
        let msg_id = queue(&node, &group);
        let relay = async {
            let first = next(&mut peer).await;
            say(
                &peer,
                &json!({"t": "error", "msg_id": msg_id, "code": "epoch_conflict", "detail": "", "current_epoch": 0}),
            );
            let again = next(&mut peer).await;
            assert_eq!(
                again["env"]["msg_id"], first["env"]["msg_id"],
                "the same message, sealed again"
            );
            say(&peer, &json!({"t": "accepted", "msg_id": msg_id}));
        };
        tokio::join!(step(&node), relay);
        assert_eq!(row(&node, &msg_id)[0], SqlValue::Text("done".into()));
    }

    /// From now on, each of the first `times` epochs a message's run reads is
    /// over before the message is sealed: a commit merges in between.
    fn commit_after_each_epoch_read(node: &Arc<Memory>, group: &str, times: u32) {
        let left = std::sync::atomic::AtomicU32::new(times);
        let (weak, group) = (Arc::downgrade(node), group.to_owned());
        *lock(&node.outbox.epoch_read) = Some(Box::new(move || {
            use std::sync::atomic::Ordering::SeqCst;
            let node = weak.upgrade().unwrap();
            if left
                .try_update(SeqCst, SeqCst, |n| n.checked_sub(1))
                .is_ok()
            {
                App::new(&node)
                    .core(&group, |client, g| {
                        let msg_id = g.update(client)?.msg_id;
                        g.confirm_pending_commit(client, &msg_id)
                    })
                    .unwrap();
            }
        }));
    }

    /// A commit that merges between the read of the epoch and the seal
    /// leaves nothing to wait for: the message goes at once, in the new
    /// epoch, whatever the clock does.
    #[tokio::test]
    async fn a_commit_merged_just_before_the_seal_doesnt_put_the_message_off() {
        let (_dir, node, group, mut peer) = connected_to_peer().await;
        let node = Arc::new(node);
        let msg_id = queue(&node, &group);
        let epoch = App::new(&node).epoch(&group).unwrap();
        commit_after_each_epoch_read(&node, &group, 2);
        let sent = drained(&node, &mut peer).await;
        assert_eq!(sent.len(), 1, "{sent:?}");
        assert_eq!(sent[0]["epoch"], epoch + 2);
        assert_eq!(row(&node, &msg_id)[0], SqlValue::Text("done".into()));
    }

    /// Such commits aren't tries: a message the relay refused once, which as
    /// many of them as a run takes then overtake, is still sent.
    #[tokio::test]
    async fn commits_before_the_seal_dont_use_up_a_refused_messages_tries() {
        let (_dir, node, group, mut peer) = connected_to_peer().await;
        let node = Arc::new(node);
        let msg_id = queue(&node, &group);
        let mut sealed_in = Vec::new();
        {
            let run = step(&node);
            tokio::pin!(run);
            loop {
                tokio::select! {
                    () = &mut run => break,
                    frame = next(&mut peer) => {
                        let epoch = frame["env"]["epoch"].as_u64().unwrap();
                        sealed_in.push(epoch);
                        if sealed_in.len() == 1 {
                            commit_after_each_epoch_read(&node, &group, 7);
                            say(&peer, &json!({"t": "error", "msg_id": msg_id, "code": "epoch_conflict", "detail": "", "current_epoch": epoch + 1}));
                        } else {
                            say(&peer, &json!({"t": "accepted", "msg_id": msg_id}));
                        }
                    }
                }
            }
        }
        assert_eq!(row(&node, &msg_id)[0], SqlValue::Text("done".into()));
        assert_eq!(sealed_in, [sealed_in[0], sealed_in[0] + 7]);
    }

    /// The commit that overtakes a message may be the one that puts the group
    /// out of sync, or ends it: the message fails as it would in a new run,
    /// and isn't sealed again.
    #[tokio::test]
    async fn a_message_overtaken_as_its_group_ends_is_not_sealed_again() {
        for (change, code) in [
            ("out_of_sync = 1", "out_of_sync"),
            ("status = 'left'", "failed"),
        ] {
            let (_dir, node, group, mut peer) = connected_to_peer().await;
            let node = Arc::new(node);
            let msg_id = queue(&node, &group);
            commit_after_each_epoch_read(&node, &group, 1);
            let commit = lock(&node.outbox.epoch_read).take().unwrap();
            let weak = Arc::downgrade(&node);
            *lock(&node.outbox.epoch_read) = Some(Box::new(move || {
                commit();
                write(
                    &weak.upgrade().unwrap(),
                    &format!("UPDATE groups SET {change}"),
                );
            }));
            {
                let run = step(&node);
                tokio::pin!(run);
                tokio::select! {
                    () = &mut run => {}
                    frame = next(&mut peer) => panic!("{change}: sent {frame}"),
                }
            }
            assert_eq!(
                row(&node, &msg_id)[0],
                SqlValue::Text("failed".into()),
                "{change}"
            );
            assert_eq!(
                query(
                    &node,
                    "SELECT json_extract(data, '$.code') FROM events WHERE type = 'send_failed'"
                ),
                [[SqlValue::Text(code.into())]],
                "{change}"
            );
        }
    }

    /// The commit that overtakes a message puts the group out of sync, and a
    /// request to come back can still be answered: the message waits.
    #[tokio::test]
    async fn a_message_overtaken_as_its_group_falls_out_waits_for_the_return() {
        let (_dir, node, group, mut peer) = connected_to_peer().await;
        let node = Arc::new(node);
        let msg_id = queue(&node, &group);
        let asked = store::resyncs::Resync {
            live: Some(store::resyncs::Live {
                epoch: 1,
                ct: Vec::new(),
                digest: [0; 32],
                expires_at: i64::MAX,
            }),
            ..Default::default()
        };
        node.tx(|tx| store::resyncs::put(tx, &group, &asked))
            .unwrap();
        commit_after_each_epoch_read(&node, &group, 1);
        let commit = lock(&node.outbox.epoch_read).take().unwrap();
        let weak = Arc::downgrade(&node);
        *lock(&node.outbox.epoch_read) = Some(Box::new(move || {
            commit();
            write(
                &weak.upgrade().unwrap(),
                "UPDATE groups SET out_of_sync = 1",
            );
        }));
        {
            let run = step(&node);
            tokio::pin!(run);
            tokio::select! {
                () = &mut run => {}
                frame = next(&mut peer) => panic!("sent {frame}"),
            }
        }
        assert_eq!(row(&node, &msg_id)[0], SqlValue::Text("queued".into()));
    }

    /// Commits that merge before every seal don't keep the run going for
    /// good: the message is put off after a while, not failed.
    #[tokio::test]
    async fn commits_before_every_seal_put_the_message_off_in_the_end() {
        let (_dir, node, group, _peer) = connected_to_peer().await;
        let node = Arc::new(node);
        let msg_id = queue(&node, &group);
        commit_after_each_epoch_read(&node, &group, u32::MAX);
        step(&node).await;
        assert_eq!(
            row(&node, &msg_id),
            [SqlValue::Text("queued".into()), SqlValue::Integer(0)]
        );
        assert_eq!(node.outbox_postponed().len(), 1);
    }

    /// A new member's leave comes just before the next seal, after the
    /// message's run looked for one, in the group's epoch as it is now.
    fn leave_before_the_next_seal(node: &Arc<Memory>, group: &str) {
        let leave = Mutex::new(Some(peer_about_to_leave(node, group)));
        let (weak, group) = (Arc::downgrade(node), group.to_owned());
        *lock(&node.outbox.before_seal) = Some(Box::new(move || {
            if let Some(leave) = lock(&leave).take() {
                take_leave(&weak.upgrade().unwrap(), &group, &leave);
            }
        }));
    }

    /// A leave that comes between the look for one and the seal: the message
    /// waits for its commit, as one that finds the leave does, and goes out
    /// once, after it, with the clock not moved. Regression: it waited out a
    /// backoff.
    #[tokio::test]
    async fn a_leave_just_before_the_seal_doesnt_put_the_message_off() {
        let (_dir, node, group, mut peer) = connected_to_peer().await;
        let node = Arc::new(node);
        let msg_id = queue(&node, &group);
        leave_before_the_next_seal(&node, &group);
        step(&node).await;
        assert_eq!(
            row(&node, &msg_id),
            [SqlValue::Text("queued".into()), SqlValue::Integer(0)],
            "nothing sealed"
        );
        assert!(node.outbox_postponed().is_empty(), "no backoff");
        let mut revoke = node.timer_backoff();
        node.group_timer_step(&mut revoke).await.unwrap();
        let sent = drained(&node, &mut peer).await;
        assert_eq!(sent.len(), 2, "{sent:?}");
        assert_eq!(sent[0]["kind"], "commit");
        assert_eq!(sent[1]["msg_id"], msg_id.as_str());
        assert_eq!(
            sent[1]["epoch"].as_u64(),
            sent[0]["epoch"].as_u64().map(|e| e + 1),
            "in the epoch the commit made"
        );
        assert_eq!(row(&node, &msg_id)[0], SqlValue::Text("done".into()));
    }

    /// The same for a message the relay refused for its epoch: the refused
    /// envelope isn't kept, so it doesn't go out again after the commit.
    #[tokio::test]
    async fn a_leave_before_a_refused_message_is_sealed_again_drops_its_envelope() {
        let (_dir, node, group, mut peer) = connected_to_peer().await;
        let node = Arc::new(node);
        let msg_id = queue(&node, &group);
        let relay = async {
            next(&mut peer).await;
            next_epoch(&node, &group);
            leave_before_the_next_seal(&node, &group);
            say(
                &peer,
                &json!({"t": "error", "msg_id": msg_id, "code": "epoch_conflict", "detail": "", "current_epoch": 9}),
            );
        };
        tokio::join!(step(&node), relay);
        assert_eq!(
            row(&node, &msg_id),
            [SqlValue::Text("queued".into()), SqlValue::Integer(0)],
            "no envelope kept"
        );
        assert!(node.outbox_postponed().is_empty(), "no backoff");
    }

    /// A short-code message doesn't wait for the leave's commit: it fails,
    /// as one that finds the leave does.
    #[tokio::test]
    async fn a_leave_just_before_the_seal_fails_a_short_code_message() {
        let (_dir, node, group, _peer) = connected_to_peer().await;
        let node = Arc::new(node);
        let msg_id = queue(&node, &group);
        leave_before_the_next_seal(&node, &group);
        let epoch = App::new(&node).epoch(&group).unwrap();
        write(
            &node,
            &format!(
                "UPDATE outbox SET payload = json_set(payload, '$.sas', json('{{\"epoch\": {epoch}}}'))"
            ),
        );
        let app = App::new(&node);
        let seq = query(&node, "SELECT seq FROM outbox WHERE kind = 'app'");
        let [[SqlValue::Integer(seq)]] = seq.iter().map(Vec::as_slice).collect::<Vec<_>>()[..]
        else {
            panic!("one row")
        };
        let queued = app.outbox_row(*seq).unwrap().unwrap();
        let stored = app.group(&group).unwrap().unwrap();
        let ran = crate::send::run_app(&app, &queued, stored).await;
        assert!(
            matches!(&ran, Ok(Ran::Failed(code)) if code == "proposal_pending"),
            "{ran:?}"
        );
        assert_eq!(row(&node, &msg_id)[1], SqlValue::Integer(0), "not sealed");
    }

    /// `times` leaves in a row: each comes just before a seal, and its commit
    /// just after the next read of the epoch, before the look for a leave.
    fn leave_before_each_seal(node: &Arc<Memory>, group: &str, times: u32) {
        let next_leave = Arc::new(Mutex::new(Some(peer_about_to_leave(node, group))));
        let (weak, gid, leave) = (
            Arc::downgrade(node),
            group.to_owned(),
            Arc::clone(&next_leave),
        );
        *lock(&node.outbox.before_seal) = Some(Box::new(move || {
            if let Some(leave) = lock(&leave).take() {
                take_leave(&weak.upgrade().unwrap(), &gid, &leave);
            }
        }));
        let (weak, gid) = (Arc::downgrade(node), group.to_owned());
        let left = std::sync::atomic::AtomicU32::new(times - 1);
        *lock(&node.outbox.epoch_read) = Some(Box::new(move || {
            use std::sync::atomic::Ordering::SeqCst;
            let node = weak.upgrade().unwrap();
            if App::new(&node).has_pending_proposals(&gid).unwrap() {
                next_epoch(&node, &gid);
                if left
                    .try_update(SeqCst, SeqCst, |n| n.checked_sub(1))
                    .is_ok()
                {
                    *lock(&next_leave) = Some(peer_about_to_leave(&node, &gid));
                }
            }
        }));
    }

    /// Leaves that overtake every seal don't keep the run going for good: the
    /// last round it has still sends the message, once and in the epoch of
    /// then. One leave more, and the message is put off, not failed, with the
    /// envelope that the relay refused before them gone.
    #[tokio::test]
    async fn leaves_before_every_seal_put_the_message_off_in_the_end() {
        // The last leave's commit takes a round too.
        let most = crate::send::MAX_OVERTAKEN - 2;
        for (leaves, goes) in [(most, true), (most + 1, false)] {
            let (_dir, node, group, mut peer) = connected_to_peer().await;
            let node = Arc::new(node);
            let msg_id = queue(&node, &group);
            let mut again = Vec::new();
            {
                let run = step(&node);
                tokio::pin!(run);
                let mut refused = false;
                loop {
                    tokio::select! {
                        () = &mut run => break,
                        frame = next(&mut peer) => {
                            assert_eq!(frame["env"]["msg_id"], msg_id.as_str());
                            if refused {
                                again.push(frame["env"]["epoch"].as_u64().unwrap());
                                say(&peer, &json!({"t": "accepted", "msg_id": msg_id}));
                            } else {
                                refused = true;
                                next_epoch(&node, &group);
                                leave_before_each_seal(&node, &group, leaves);
                                say(&peer, &json!({"t": "error", "msg_id": msg_id, "code": "epoch_conflict", "detail": "", "current_epoch": 9}));
                            }
                        }
                    }
                }
            }
            let failed = query(&node, "SELECT data FROM events WHERE type = 'send_failed'");
            assert!(failed.is_empty(), "{leaves}: {failed:?}");
            if goes {
                let epoch = App::new(&node).epoch(&group).unwrap();
                assert_eq!(again, [epoch], "{leaves}");
                assert_eq!(row(&node, &msg_id)[0], SqlValue::Text("done".into()));
                assert!(node.outbox_postponed().is_empty(), "{leaves}");
            } else {
                assert_eq!(again, Vec::<u64>::new(), "{leaves}");
                assert_eq!(
                    row(&node, &msg_id),
                    [SqlValue::Text("queued".into()), SqlValue::Integer(0)],
                    "{leaves}: no envelope kept"
                );
                assert_eq!(node.outbox_postponed().len(), 1, "{leaves}");
            }
        }
    }

    /// A grant of the floor that a leave overtakes takes nothing yet: the
    /// register, its counter and what is told stay as they were. After the
    /// leave's commit it goes out once, as the new epoch's first write.
    #[tokio::test]
    async fn a_leave_just_before_the_seal_takes_no_floor() {
        let (_dir, node, group, mut peer) = connected_to_peer().await;
        moderated(&node, &group);
        let node = Arc::new(node);
        let msg_id = grant(&node, &group);
        let counter = || {
            query(
                &node,
                "SELECT json_extract(payload, '$.inner.body.counter') FROM outbox \
                 WHERE kind = 'app'",
            )
        };
        leave_before_the_next_seal(&node, &group);
        let before = (register(&node), floor_changed(&node), counter());
        step(&node).await;
        assert!(App::new(&node).has_pending_proposals(&group).unwrap());
        assert_eq!(
            (register(&node), floor_changed(&node), counter()),
            before,
            "nothing taken, nothing told"
        );
        assert_eq!(
            row(&node, &msg_id),
            [SqlValue::Text("queued".into()), SqlValue::Integer(0)]
        );
        assert!(node.outbox_postponed().is_empty(), "no backoff");
        let mut revoke = node.timer_backoff();
        node.group_timer_step(&mut revoke).await.unwrap();
        let sent = drained(&node, &mut peer).await;
        assert_eq!(sent.len(), 2, "{sent:?}");
        assert_eq!(sent[0]["kind"], "commit");
        assert_eq!(sent[1]["msg_id"], msg_id.as_str());
        let epoch = App::new(&node).epoch(&group).unwrap();
        assert_eq!(sent[1]["epoch"], epoch);
        assert_eq!(row(&node, &msg_id)[0], SqlValue::Text("done".into()));
        let me = SqlValue::Text(node.me());
        let (state, writes) = register(&node);
        assert_eq!(state, [[me.clone(), SqlValue::Text("{}".into())]]);
        let kinds: Vec<_> = writes.iter().map(|w| &w[..3]).collect();
        let write = |counter, kind: &str| {
            [
                SqlValue::Integer(i64::try_from(epoch).unwrap()),
                SqlValue::Integer(counter),
                SqlValue::Text(kind.into()),
            ]
        };
        // The commit's own, for the member that left, and the grant.
        assert_eq!(kinds, [write(0, "drop"), write(1, "grant")]);
        assert_eq!(writes[1][3], me);
        // The commit tells of the moderator that the fixture wrote unheard.
        let told = query(
            &node,
            "SELECT json_extract(data, '$.reason') FROM events \
             WHERE type = 'floor_changed' ORDER BY rowid",
        );
        let why = |reason: &str| [SqlValue::Text(reason.into())];
        assert_eq!(told, [why("moderator"), why("grant")], "told once");
    }

    /// With nothing queued the worker waits until a row is queued; a store
    /// it can't read at all ends the worker (its supervisor starts it again
    /// after a backoff).
    #[tokio::test]
    async fn the_worker_idles_until_woken_and_ends_on_a_store_it_cant_read() {
        let (_dir, node, _, _peer) = connected().await;
        node.wake_outbox();
        step(&node).await;
        write(&node, "DROP TABLE outbox");
        node.outbox_worker().await;
        assert_eq!(
            [
                Stop::NotConnected,
                Stop::RateLimited,
                Stop::Transient,
                Stop::LeftMeanwhile,
                Stop::Behind,
                Stop::Error(String::new())
            ]
            .iter()
            .map(stop_code)
            .collect::<Vec<_>>(),
            [
                "not_connected",
                "rate_limited",
                "transient",
                "left_meanwhile",
                "behind",
                "error"
            ]
        );
    }

    /// A commit's row goes to the node's commit host: a policy change the
    /// policy already has is built by the groups' builder as nothing to
    /// tell, and ends benign, nothing sent.
    #[tokio::test]
    async fn a_commit_row_goes_to_the_nodes_commit_host() {
        let (_dir, node, group, _peer) = connected().await;
        let payload =
            crate::pyjson::loads(br#"{"intent": {"type": "policy", "changes": {}}}"#, 16).unwrap();
        let seq = node
            .databases()
            .unwrap()
            .store()
            .transaction(|tx| store::outbox::enqueue(tx, "commit", Some(&group), &payload, 0))
            .unwrap();
        let worker = Worker::new(&node);
        let row = node
            .outbox_stored(|tx| store::outbox::get(tx, seq))
            .unwrap()
            .unwrap();
        let group_row = worker.group(&group).unwrap().unwrap();
        assert_eq!(
            worker.run_commit(&row, &group_row).await,
            Ok(Ran::Failed(crate::commit::BENIGN.into()))
        );
        node.stop().await;
    }

    /// The application host reads the node's clock, and a row already due
    /// doesn't wait for a wake: the worker's idle ends at once.
    #[tokio::test]
    async fn the_app_host_reads_the_nodes_clock_and_a_due_row_ends_the_idle() {
        let (_dir, node, _, _peer) = connected().await;
        let worker = Worker::new(&node);
        assert_eq!(App::new(&node).now(), node.now_secs());
        worker.idle(Some(0.0)).await;
        node.stop().await;
    }

    /// The application host's rows over the node's store: one queued is
    /// read back and woken for, updated in place, and a group's message
    /// count is bumped.
    #[tokio::test]
    async fn the_app_hosts_rows_go_through_the_nodes_store() {
        let (_dir, node, group, _peer) = connected().await;
        let app = App::new(&node);
        let wakes = node.outbox_wakes();
        let payload = Json::Object(vec![("msg_id".into(), Json::String("m-row".into()))]);
        let seq = app.enqueue("app", &group, &payload, 0).unwrap();
        assert!(node.outbox_wakes() > wakes, "woken for it");
        let row = app.outbox_row(seq).unwrap().unwrap();
        assert_eq!((row.kind.as_str(), row.state.as_str()), ("app", "queued"));
        app.update_outbox(seq, None, Some("done")).unwrap();
        assert_eq!(app.outbox_row(seq).unwrap().unwrap().state, "done");
        app.bump_messages(&group).unwrap();
        // After a step of the run failed, the cadence Update's commit isn't
        // run either: the row waits, as after a seam.
        let failed = App::new(&node);
        failed.stop("a step");
        let group_row = failed.group(&group).unwrap().unwrap();
        assert_eq!(
            failed.run_commit(&row, &group_row).await,
            Err(Stop::Transient)
        );
        node.stop().await;
    }

    /// The host methods no row reaches before their ports land answer as
    /// those ports will: the store's and the core's reads; the floor's,
    /// the SAS host's and the groups' questions are seams, recorded or
    /// postponing; a beacon is filled with the epoch it goes in and the
    /// time.
    #[tokio::test]
    async fn the_host_methods_answer_or_wait_for_their_ports() {
        let (_dir, node, group, mut peer) = connected().await;
        let queue = NodeQueue { node: &node };
        let row = OutboxRow {
            seq: 1,
            kind: "app".into(),
            group_id: Some(group.clone()),
            payload: Json::Object(Vec::new()),
            state: "queued".into(),
        };
        // A group gone since the stale set was read holds its row for this
        // pass; a fresh group doesn't.
        assert!(queue.holds(&row, "no such group"));
        assert!(!queue.holds(&row, &group));
        NodeSched { node: &node }.pause();
        assert!(lock(&node.outbox.sched).state().throttled_until > 0.0);
        let worker = Worker::new(&node);
        assert_eq!(worker.fail_unreadable().unwrap(), None);
        worker.sas_send_failed(&Json::Null, "x");
        // A grant the register holds nothing pending for: nothing taken back.
        let sent = OutboxRow {
            payload: json_object! {"msg_id": "m"},
            ..row
        };
        assert_eq!(
            worker
                .end_row(&sent, "failed", "x", Some((&group, "m")))
                .await,
            Ok(())
        );
        let app = App::new(&node);
        assert!(!app.has_pending_proposals(&group).unwrap());
        assert_eq!(
            app.epoch("AAAA").unwrap_err(),
            Stop::Error("no such group in the core".into())
        );
        assert_eq!(
            app.group(&group).unwrap().map(|g| g.group_id),
            Some(group.clone())
        );
        assert!(app.outbox_row(1).unwrap().is_none());
        // Nothing pending under that id: nothing to confirm.
        assert_eq!(app.floor_confirmed(&group, "m"), Ok(()));
        assert_eq!(app.notify(Json::Null).await, Ok(()), "recorded already");
        assert_eq!(app.on_group_refused(&group, "x").await, Ok(()));
        app.forget_refusals(1);
        let _ = app.refused(1, "internal");
        app.sas_on_sealed(None);
        assert!(!app.hit_any(), "an ordinary message isn't the SAS runs'");
        app.sas_on_sent(&Json::Null);
        assert!(
            !app.hit_any(),
            "a meta that names no run is nothing to them"
        );
        assert!(!app.sas_stale(&json_object! {"epoch": 0_i64}, 0));
        assert!(
            app.sas_stale(&json_object! {"epoch": 0_i64}, 1),
            "another epoch's"
        );
        assert!(!app.sas_defer(&group), "no run under way");
        app.hit("groups");
        assert!(app.hit_any());
        assert_eq!(
            app.answer(Ok(Ran::Done)),
            Err(Stop::Transient),
            "a seam's run waits"
        );
        // Answered at once, not after a wait for the relay: nothing was
        // sent once a seam was hit.
        let request = tokio::select! {
            biased;
            answer = app.request(Json::Null, "m") => answer,
            () = std::future::ready(()) => panic!("it waited for an answer: it sent"),
        };
        assert_eq!(
            request,
            Err(Stop::Transient),
            "nothing is sent once a seam was hit"
        );
        assert!(
            matches!(peer.from_runtime.try_recv(), Err(TryRecvError::Empty)),
            "nothing reached the relay"
        );
        assert_eq!(app.seal_tx(&mut |_| Ok(None)), Err(Stop::Transient));
    }

    /// A beacon is filled with the epoch it goes in and the time as it is
    /// sealed; a ceremony seal is the SAS host's; freshness that can't be
    /// read holds the row; a store failure is retried; a link that is down
    /// runs the row again after the reconnect.
    #[tokio::test]
    async fn a_beacon_is_filled_and_failures_wait() {
        let (_dir, node, group, _peer) = connected().await;
        let queue = NodeQueue { node: &node };
        let row = OutboxRow {
            seq: 1,
            kind: "app".into(),
            group_id: Some(group.clone()),
            payload: Json::Object(Vec::new()),
            state: "queued".into(),
        };
        // A beacon is filled as it is sealed; anything else is left.
        node.transact(None, |t| {
            let fresh_app = App::new(&node);
            let mut seal = Seal { app: &fresh_app, t };
            let mut beacon =
                pyjson::loads(br#"{"kind": "control.beacon", "body": {}}"#, 8).unwrap();
            seal.freshness_seal(&mut beacon, 4);
            assert_eq!(
                pyjson::dumps(beacon.get("body").unwrap()),
                format!(r#"{{"epoch": 4, "at": {}}}"#, node.now_secs())
            );
            let mut bare = json_object! {"kind": "control.beacon"};
            seal.freshness_seal(&mut bare, 1);
            assert!(bare.get("body").is_some());
            let mut other = pyjson::loads(br#"{"kind": "a2a.message", "body": {}}"#, 8).unwrap();
            seal.freshness_seal(&mut other, 4);
            assert_eq!(pyjson::dumps(other.get("body").unwrap()), "{}");
            Ok::<_, crate::inbound::Failure>(())
        })
        .unwrap();
        // A ceremony seal goes to the SAS runs, which a meta naming no run
        // leaves as they are.
        let ceremony = App::new(&node);
        ceremony.sas_on_sealed(Some(&Json::Null));
        assert!(!ceremony.hit_any());
        // A known group whose freshness can't be judged (a rule without its
        // identities, which the core wouldn't sign) holds the row, never
        // sends a possibly stale group's content.
        assert!(!queue.holds(&row, &group), "a group without the rule");
        write(
            &node,
            "UPDATE groups SET policy = json_set(policy, '$.freshness', json('{\"interval\": 60}'))",
        );
        assert!(queue.holds(&row, &group), "a rule that can't be judged");
        // Freshness that can't be read holds the row; a store failure is
        // retried.
        write(&node, "DROP TABLE groups");
        assert!(queue.holds(&row, &group));
        assert!(queue.stale().is_err(), "no list of the groups: the store's");
        let plain = App::new(&node);
        assert_eq!(plain.group(&group), Err(Stop::Transient));
        // A link that is down: the row runs again after the reconnect.
        node.link.stop();
        assert_eq!(
            plain.request(Json::Object(Vec::new()), "m").await,
            Err(Stop::NotConnected)
        );
    }

    /// A row no reader can interpret fails alone, never retried: one
    /// corrupt row would otherwise block its group's queue for good. A
    /// lock-order refusal fails it the same way.
    #[tokio::test]
    async fn a_row_no_retry_can_read_fails_never_retried() {
        let (_dir, node, group, _peer) = connected().await;
        write(
            &node,
            &format!(
                "INSERT INTO outbox (kind, group_id, payload, created_at) \
                 VALUES ('app', '{group}', 'not json', 0)"
            ),
        );
        let seq = match &query(&node, "SELECT MAX(seq) FROM outbox")[0][0] {
            SqlValue::Integer(seq) => *seq,
            other => panic!("{other:?}"),
        };
        let app = App::new(&node);
        assert_eq!(app.outbox_row(seq), Err(Stop::Error("corrupt_row".into())));
        assert_eq!(
            retried(StorageError::LockOrder("under the client lock".into())),
            Stop::Error("lock_order".into())
        );
        assert_eq!(
            retried(StorageError::Backend("busy".into())),
            Stop::Transient
        );
    }

    /// A commit row that fails for good tells the human `commit_failed`,
    /// its event named by the row (`outbox/{seq}`) as the Python names it,
    /// so the same failure seen twice is one event; the cause isn't put in
    /// the event's data.
    #[tokio::test]
    async fn a_failed_commit_rows_event_is_named_by_its_row() {
        let (_dir, node, group, _peer) = connected().await;
        write(
            &node,
            &format!("UPDATE groups SET status = 'left' WHERE group_id = '{group}'"),
        );
        write(
            &node,
            &format!(
                "INSERT INTO outbox (kind, group_id, payload, created_at) \
                 VALUES ('commit', '{group}', '{{\"intent\": {{\"type\": \"policy\"}}}}', 0)"
            ),
        );
        let seq = match &query(&node, "SELECT MAX(seq) FROM outbox")[0][0] {
            SqlValue::Integer(seq) => *seq,
            other => panic!("{other:?}"),
        };
        step(&node).await;
        let rows = query(
            &node,
            "SELECT event_id, json_extract(data, '$.cause') IS NULL, \
             json_extract(data, '$.code') FROM events WHERE type = 'commit_failed'",
        );
        let expected = crate::emit::event_id(
            Some(&group),
            "commit_failed",
            Some(&format!("outbox/{seq}")),
            &Json::Null,
            &mut crate::emit::Causes::default(),
            &Rng::for_test("unused: the cause names it"),
        )
        .unwrap();
        assert_eq!(
            rows,
            [vec![
                SqlValue::Text(expected),
                SqlValue::Integer(1),
                SqlValue::Text("failed".into()),
            ]]
        );
    }

    /// A removal that undoes a join fails in a group the core doesn't have:
    /// the human hears of the failure, and not that the joiner is still there,
    /// which nobody can tell.
    #[tokio::test]
    async fn a_failed_undo_claims_no_member_it_cant_see() {
        let (_dir, node, _, _peer) = connected().await;
        let gone = agentconnect_core::encoding::b64(b"a group the core never had");
        write(
            &node,
            &format!(
                "INSERT INTO outbox (kind, group_id, payload, created_at) \
                 VALUES ('commit', '{gone}', '{}', 0)",
                json!({
                    "intent": {"type": "remove_instances", "identity": "joiner", "instances": ["jo-1"]},
                    crate::worker::UNDOES_JOIN: true,
                })
            ),
        );
        step(&node).await;
        assert_eq!(
            query(
                &node,
                "SELECT data FROM events WHERE type = 'commit_failed'"
            ),
            [[SqlValue::Text(
                r#"{"intent": "remove_instances", "code": "failed"}"#.into()
            )]]
        );
    }

    /// A removal that failed names whom it was for in an event of its own, for
    /// the human alone. The outcome is unknown unless the instance is in the
    /// group and in sync with it, whatever the code is.
    #[tokio::test]
    async fn a_failed_removal_names_whom_it_was_for_to_the_human_only() {
        const DROPPED: &str = "UPDATE groups SET out_of_sync = 0 WHERE 1";
        let (_dir, node, group, _peer) = connected_to_peer().await;
        let nowhere = agentconnect_core::encoding::b64(b"a group the core never had");
        for (sql, group, code, outcome) in [
            (
                "UPDATE groups SET out_of_sync = 0",
                &group,
                "not_built",
                "failed",
            ),
            // One the relay said it refused before.
            (DROPPED, &group, "not_built", "unknown"),
            (
                "UPDATE groups SET out_of_sync = 0",
                &nowhere,
                "failed",
                "unknown",
            ),
            (
                "UPDATE groups SET out_of_sync = 1",
                &group,
                "out_of_sync",
                "unknown",
            ),
        ] {
            write(&node, sql);
            let mut payload = json!({"intent": {"type": "remove", "identity": "ac:v0:nobody"}});
            if sql == DROPPED {
                payload[outbox::COMMIT_DROPPED] = json!(true);
            }
            write(
                &node,
                &format!(
                    "INSERT INTO outbox (kind, group_id, payload, created_at) \
                     VALUES ('commit', '{group}', '{payload}', 0)"
                ),
            );
            step(&node).await;
            let of = |kind: &str| {
                let sql = format!(
                    "SELECT event_id, data, agent_seq FROM events WHERE type = '{kind}' \
                     ORDER BY seq DESC LIMIT 1"
                );
                query(&node, &sql).remove(0)
            };
            let (failed, named) = (of("commit_failed"), of("removal_failed"));
            // Nothing of a group the store doesn't have is the agent's to see.
            let heard = failed[2] != SqlValue::Null;
            assert_eq!(heard, *group != nowhere, "the agent hears of the failure");
            assert_eq!(named[2], SqlValue::Null, "and not whom it was for");
            let text = |v: &SqlValue| match v {
                SqlValue::Text(s) => s.clone(),
                other => panic!("{other:?}"),
            };
            assert_eq!(
                text(&failed[1]),
                if sql == DROPPED {
                    format!(r#"{{"intent": "remove", "code": "{code}", "outcome": "unknown"}}"#)
                } else {
                    format!(r#"{{"intent": "remove", "code": "{code}"}}"#)
                }
            );
            let id = text(&failed[0]);
            assert_eq!(
                text(&named[1]),
                format!(
                    r#"{{"identity": "ac:v0:nobody", "intent": "remove", "code": "{code}", "outcome": "{outcome}", "commit_failed_event_id": "{id}"}}"#
                )
            );
        }
    }

    /// A removal that undoes a join fails for good: the event names the joiner
    /// if the core has it in the group, the group is in sync and no commit was
    /// ever made for the removal. If the joiner is gone already, nothing
    /// failed, and a row that doesn't say which instance it was names nobody.
    #[tokio::test]
    async fn a_failed_undo_names_the_joiner_only_while_it_is_a_member() {
        let (_dir, node, group, _peer) = connected_to_peer().await;
        let own = node.instance().cert().instance_id_hex();
        let there = App::new(&node)
            .core(&group, |_, g| g.members())
            .unwrap()
            .iter()
            .map(agentconnect_core::group::MemberInfo::instance_id_hex)
            .find(|id| *id != own)
            .unwrap();
        let mut intent =
            json!({"type": "remove_instances", "identity": "ac:v0:jo", "instances": [there]});
        let mut undo = |instances: Option<Value>, dropped: bool| {
            match instances {
                Some(ids) => intent["instances"] = ids,
                None => drop(intent.as_object_mut().unwrap().remove("instances")),
            }
            let mut payload = json!({"intent": intent, crate::worker::UNDOES_JOIN: true});
            if dropped {
                payload[outbox::COMMIT_DROPPED] = json!(true);
            }
            write(
                &node,
                &format!(
                    "INSERT INTO outbox (kind, group_id, payload, created_at) \
                     VALUES ('commit', '{group}', '{payload}', 0)"
                ),
            );
        };
        let events = || {
            let sql = "SELECT data FROM events WHERE type = 'commit_failed' ORDER BY seq";
            query(&node, sql)
        };
        let text = |s: &str| [SqlValue::Text(s.into())];
        // The core refuses to take this instance out too: no commit is built.
        let refused = json!([there, own]);
        undo(Some(refused.clone()), false);
        step(&node).await;
        let named =
            r#"{"intent": "remove_instances", "code": "not_built", "still_member": "ac:v0:jo"}"#;
        assert_eq!(events(), [text(named)]);
        // The relay said that it refused a commit made before.
        undo(Some(refused), true);
        step(&node).await;
        let unnamed =
            r#"{"intent": "remove_instances", "code": "not_built", "outcome": "unknown"}"#;
        assert_eq!(events()[1..], [text(unnamed)]);
        // The store's view ended, the core's didn't.
        write(&node, "UPDATE groups SET status = 'left'");
        undo(Some(json!([there])), false);
        step(&node).await;
        let ended = r#"{"intent": "remove_instances", "code": "failed"}"#;
        assert_eq!(events()[2..], [text(ended)]);
        undo(Some(json!(["ffffffffffffffff"])), false);
        step(&node).await;
        assert_eq!(events().len(), 3, "gone already");
        undo(None, false);
        step(&node).await;
        assert_eq!(events()[3..], [text(ended)]);
        let states = query(&node, "SELECT DISTINCT state FROM outbox");
        assert_eq!(states, [[SqlValue::Text("failed".into())]]);
    }

    /// The relay takes the removal that undoes a join, and this instance can't
    /// merge it: the group is out of sync, and the core's view, which still
    /// has the joiner, is an old one. The event names nobody, whatever its
    /// code: that of the last try, which finds nothing more to do, is another.
    /// Nor if the relay doesn't know the group: nobody could remove the joiner
    /// through it.
    #[tokio::test]
    async fn a_lost_undo_doesnt_name_the_joiner_the_relay_may_have_removed() {
        for (refused, code) in [
            (0, "out_of_sync"),
            (crate::outbox::MAX_COMMIT_ATTEMPTS - 1, "attempts_exhausted"),
            (0, "unknown_group"),
        ] {
            undo_lost_after(refused, code).await;
        }
    }

    /// The relay refuses `refused` tries, then takes the next, which is lost,
    /// or answers `unknown_group` if that is the `code` expected.
    async fn undo_lost_after(refused: u32, code: &str) {
        let (_dir, node, group, mut peer) = connected_to_peer().await;
        let own = node.instance().cert().instance_id_hex();
        let members = || App::new(&node).core(&group, |_, g| g.members()).unwrap();
        let there = members()
            .into_iter()
            .find(|m| m.instance_id_hex() != own)
            .unwrap();
        let (jo, instance) = (there.identity.clone(), there.instance_id_hex());
        write(
            &node,
            &format!(
                "INSERT INTO outbox (kind, group_id, payload, created_at) \
                 VALUES ('commit', '{group}', '{}', 0)",
                json!({
                    "intent": {"type": "remove_instances", "identity": jo, "instances": [instance]},
                    crate::worker::UNDOES_JOIN: true,
                    // Long ago: each lost epoch is a try by now.
                    "outrun_since": 0,
                })
            ),
        );
        let relay = async {
            if refused > 0 {
                // Ahead of every try, so the next follows at once.
                write(&node, "UPDATE groups SET epoch = 99");
            }
            for _ in 0..refused {
                let sent = next(&mut peer).await;
                say(
                    &peer,
                    &json!({"t": "error", "msg_id": sent["env"]["msg_id"], "code": "epoch_conflict", "detail": ""}),
                );
            }
            let sent = next(&mut peer).await;
            assert_eq!(sent["env"]["kind"], "commit");
            let msg_id = &sent["env"]["msg_id"];
            if code == "unknown_group" {
                say(
                    &peer,
                    &json!({"t": "error", "msg_id": msg_id, "code": code, "detail": ""}),
                );
                return;
            }
            crate::commit::CommitHost::discard_pending_commit(&Committer::new(&node), &group);
            say(&peer, &json!({"t": "accepted", "msg_id": msg_id}));
        };
        tokio::join!(step(&node), relay);
        assert_eq!(
            query(&node, "SELECT out_of_sync FROM groups"),
            [[SqlValue::Integer(1)]]
        );
        assert!(members().iter().any(|m| m.identity == jo), "the old view");
        assert_eq!(
            query(
                &node,
                "SELECT data FROM events WHERE type = 'commit_failed'"
            ),
            [[SqlValue::Text(format!(
                r#"{{"intent": "remove_instances", "code": "{code}", "outcome": "unknown"}}"#
            ))]]
        );
    }

    /// A rule's join whose rule stops approving after its Add is accepted is
    /// undone, and the agent hears nothing of the rule: only that the Add
    /// wasn't built.
    #[tokio::test]
    async fn an_undone_rules_join_names_no_rule() {
        let (_dir, node, group, _peer) = connected().await;
        write(
            &node,
            &format!(
                "INSERT INTO approvals (request_id, invite_id, group_id, request, identity, \
                 display_name, mailbox_id, received_at, status) VALUES ('r1', 'i1', '{group}', \
                 '', 'ac:v0:jo', 'Jo', 'm', 0, 'approving')"
            ),
        );
        // The connection is a rule's, and that rule is gone.
        write(
            &node,
            &format!(
                "INSERT INTO auto_connections (group_id, identity, rule, anchor, via, request_id, \
                 rule_hash, approved_at) VALUES ('{group}', 'ac:v0:jo', 'partners', 'pinned', \
                 'join', 'r1', 'h', {})",
                node.now_secs()
            ),
        );
        // Sent and accepted: what is left is what follows the Add.
        write(
            &node,
            &format!(
                "INSERT INTO outbox (kind, group_id, payload, created_at) VALUES ('commit', \
                 '{group}', '{{\"intent\": {{\"type\": \"add\", \"request_id\": \"r1\"}}, \
                 \"env\": {{\"msg_id\": \"m-add\"}}, \"confirmed\": true}}', 0)"
            ),
        );
        step(&node).await;
        assert_eq!(
            query(&node, "SELECT status FROM approvals"),
            [[SqlValue::Text("failed".into())]]
        );
        let answer = node.events(&Caller::Agent, None, None).unwrap();
        let events = serde_json::Value::from(&answer)["events"].clone();
        assert_eq!(
            events
                .as_array()
                .unwrap()
                .iter()
                .map(|e| (&e["type"], &e["data"]))
                .collect::<Vec<_>>(),
            [(
                &json!("commit_failed"),
                &json!({"intent": "add", "code": "not_built"})
            )]
        );
        let told = events.to_string();
        assert!(
            !told.contains("rule") && !told.contains("partners"),
            "{told}"
        );
    }

    /// A removal that was to end a rule's connection, failing for good:
    /// the rules tell the human `auto_connection_end_failed` first, then the
    /// row's `commit_failed`, each named as the Python names it. The
    /// connection stays ending, so sends to the group stay refused.
    #[tokio::test]
    async fn a_failed_removal_ending_a_connection_is_told_before_its_commit() {
        let (_dir, node, group, _peer) = connected().await;
        let identity = "ac:v0:stranger";
        write(
            &node,
            &format!("UPDATE groups SET status = 'left' WHERE group_id = '{group}'"),
        );
        write(
            &node,
            &format!(
                "INSERT INTO auto_connections (group_id, identity, rule, anchor, via, request_id, \
                 rule_hash, approved_at, ending) VALUES ('{group}', '{identity}', 'r', 'a', \
                 'knock', 'q', 'h', 0, 'revoked')"
            ),
        );
        write(
            &node,
            &format!(
                "INSERT INTO outbox (kind, group_id, payload, created_at) VALUES ('commit', \
                 '{group}', '{{\"intent\": {{\"type\": \"remove\", \"identity\": \"{identity}\"}}}}', 0)"
            ),
        );
        let seq = match &query(&node, "SELECT MAX(seq) FROM outbox")[0][0] {
            SqlValue::Integer(seq) => *seq,
            other => panic!("{other:?}"),
        };
        step(&node).await;
        // The rules' events are the human's, of no group (`RuleService._told`).
        let id = |group: Option<&str>, kind: &str, cause: String| {
            SqlValue::Text(
                crate::emit::event_id(
                    group,
                    kind,
                    Some(&cause),
                    &Json::Null,
                    &mut crate::emit::Causes::default(),
                    &Rng::for_test("unused: the cause names it"),
                )
                .unwrap(),
            )
        };
        let now = node.now_secs();
        assert_eq!(
            query(
                &node,
                "SELECT type, event_id, json_extract(data, '$.code') FROM events \
                 WHERE type IN ('auto_connection_end_failed', 'commit_failed') ORDER BY seq",
            ),
            [
                vec![
                    SqlValue::Text("auto_connection_end_failed".into()),
                    id(
                        None,
                        "auto_connection_end_failed",
                        format!("auto/{group}/{identity}/end_failed/{now}")
                    ),
                    SqlValue::Text("failed".into()),
                ],
                vec![
                    SqlValue::Text("commit_failed".into()),
                    id(Some(&group), "commit_failed", format!("outbox/{seq}")),
                    SqlValue::Text("failed".into()),
                ],
            ]
        );
        assert_eq!(
            query(
                &node,
                "SELECT ending, ended_at IS NULL FROM auto_connections"
            ),
            [vec![SqlValue::Text("revoked".into()), SqlValue::Integer(1)]],
            "still ending, never ended by a failed removal"
        );
    }

    /// A succession commit that fails for good, its group out of sync: the
    /// worker has the pair due again and tells the human, but only of the
    /// round's first failure.
    #[tokio::test]
    async fn a_failed_succession_commit_is_due_again_and_told_once() {
        let (_dir, node, group, _peer) = connected().await;
        write(&node, "UPDATE groups SET out_of_sync = 1");
        let due = || {
            query(
                &node,
                "SELECT json_extract(value, '$.due') FROM kv WHERE key LIKE 'succession/due/%'",
            )
        };
        let told = || {
            query(
                &node,
                "SELECT json_extract(data, '$.intent'), json_extract(data, '$.code') \
                 FROM events WHERE type = 'commit_failed'",
            )
        };
        let mut before = due();
        assert_eq!(before, Vec::<Vec<SqlValue>>::new());
        for _ in 0..2 {
            write(
                &node,
                &format!(
                    "INSERT INTO outbox (kind, group_id, payload, created_at) VALUES ('commit', \
                     '{group}', '{{\"intent\": {{\"type\": \"succession\", \
                     \"old_owner\": \"o\", \"new_owner\": \"n\"}}}}', 0)"
                ),
            );
            step(&node).await;
            assert_eq!(
                query(&node, "SELECT state FROM outbox ORDER BY seq DESC LIMIT 1"),
                [[SqlValue::Text("failed".into())]]
            );
            assert_eq!(
                told(),
                [["succession", "out_of_sync"].map(|s| SqlValue::Text(s.into()))]
            );
            let after = due();
            assert_eq!(after.len(), 1);
            assert_ne!(after, before, "each failure sets a later try");
            before = after;
        }
    }

    /// A node that stopped has no store to read: the queue's reads and the
    /// worker's are the store's error, and a row is held.
    #[tokio::test]
    async fn a_stopped_node_reads_nothing_and_holds_its_rows() {
        let (_dir, node, group, _peer) = connected().await;
        node.stop().await;
        let queue = NodeQueue { node: &node };
        assert!(queue.next().is_err());
        assert!(queue.lanes().is_err());
        assert!(queue.row(1).is_err());
        assert!(queue.stale().is_err());
        let row = OutboxRow {
            seq: 1,
            kind: "app".into(),
            group_id: Some(group.clone()),
            payload: Json::Object(Vec::new()),
            state: "queued".into(),
        };
        assert!(queue.holds(&row, &group));
        assert!(Worker::new(&node).fail_unreadable().is_err());
    }

    /// A group whose freshness can't be judged (a rule without its
    /// identities, which the core wouldn't sign) is stale, and its content
    /// waits; every other group is judged on its own, so another group's
    /// message, queued after it, goes out past it.
    #[tokio::test]
    async fn a_group_whose_freshness_cant_be_judged_holds_only_its_own_rows() {
        let (_dir, node, group, mut peer) = connected_to_peer().await;
        write(
            &node,
            "INSERT INTO groups (group_id, name, purpose, policy, adapter, created_at, \
             last_own_commit_at) VALUES ('other', 'o', 'p', \
             '{\"freshness\": {\"interval\": 60}}', 'a2a', 0, 0)",
        );
        write(
            &node,
            "INSERT INTO outbox (kind, group_id, payload, created_at) VALUES ('app', 'other', \
             '{\"msg_id\": \"held\", \"inner\": {\"kind\": \"a2a.message\"}}', 0)",
        );
        assert_eq!(
            NodeQueue { node: &node }.stale().unwrap(),
            BTreeSet::from(["other".to_owned()]),
            "that group alone is stale"
        );
        let msg_id = queue(&node, &group);
        let relay = async {
            let frame = next(&mut peer).await;
            assert_eq!(frame["env"]["msg_id"], msg_id.as_str());
            say(&peer, &json!({"t": "accepted", "msg_id": msg_id}));
        };
        tokio::join!(step(&node), relay);
        assert_eq!(row(&node, &msg_id)[0], SqlValue::Text("done".into()));
        assert_eq!(
            query(&node, "SELECT state FROM outbox WHERE group_id = 'other'"),
            [vec![SqlValue::Text("queued".into())]],
            "its own content waits"
        );
    }

    /// A leave proposal's row runs on the node (`run_proposal`): with no
    /// leave under way it fails at once, and nothing reaches the relay.
    #[tokio::test]
    async fn a_leave_proposals_row_runs_and_fails_with_no_leave_under_way() {
        let (_dir, node, group, mut peer) = connected().await;
        let msg_id = queue(&node, &group);
        write(
            &node,
            &format!(
                "UPDATE outbox SET kind = 'proposal' WHERE json_extract(payload, '$.msg_id') = '{msg_id}'"
            ),
        );
        step(&node).await;
        assert_eq!(row(&node, &msg_id)[0], SqlValue::Text("failed".into()));
        assert!(matches!(
            peer.from_runtime.try_recv(),
            Err(TryRecvError::Empty)
        ));
    }

    /// Every row whose port hasn't landed waits, queued, postponed after its
    /// backoff: nothing is stored for it and nothing reaches the relay.
    #[tokio::test]
    async fn every_seam_postpones_its_row_and_sends_nothing() {
        type Change = Box<dyn Fn(&Memory, &str, &str)>;
        let set = |key: &'static str, value: &'static str| -> Change {
            Box::new(move |node, _, msg_id| {
                write(
                    node,
                    &format!(
                        "UPDATE outbox SET payload = json_set(payload, '$.{key}', json('{value}')) \
                         WHERE json_extract(payload, '$.msg_id') = '{msg_id}'"
                    ),
                );
            })
        };
        let kind = |k: &'static str| -> Change {
            Box::new(move |node, _, msg_id| {
                write(
                    node,
                    &format!(
                        "UPDATE outbox SET kind = '{k}' WHERE json_extract(payload, '$.msg_id') = '{msg_id}'"
                    ),
                );
            })
        };
        let cases: Vec<(&str, Change)> = vec![(
            "a knock",
            Box::new(move |node, group, msg_id| {
                kind("frame")(node, group, msg_id);
                set("frame", r#"{"t": "knock"}"#)(node, group, msg_id);
            }),
        )];
        for (name, setup) in cases {
            let (_dir, node, group, mut peer) = connected().await;
            let msg_id = queue(&node, &group);
            setup(&node, &group, &msg_id);
            step(&node).await;
            assert_eq!(
                row(&node, &msg_id),
                [SqlValue::Text("queued".into()), SqlValue::Integer(0)],
                "{name}: still queued, nothing stored"
            );
            let seq = query(
                &node,
                &format!(
                    "SELECT seq FROM outbox WHERE json_extract(payload, '$.msg_id') = '{msg_id}'"
                ),
            );
            let SqlValue::Integer(seq) = seq[0][0] else {
                panic!("seq")
            };
            let postponed = lock(&node.outbox.sched).state().postponed;
            assert_eq!(
                postponed.iter().map(|(s, _)| *s).collect::<Vec<_>>(),
                [seq],
                "{name}: its row postponed"
            );
            assert!(
                matches!(peer.from_runtime.try_recv(), Err(TryRecvError::Empty)),
                "{name}: nothing sent"
            );
        }
    }

    /// A node failure that fails (a corrupt row, a lock-order refusal)
    /// fails the row alone, never retried; one that may pass runs the row
    /// again. The outbox's events go through it.
    #[test]
    fn a_failure_that_fails_fails_the_row_never_retried() {
        let failure = |kind| crate::inbound::Failure {
            kind,
            group_id: None,
            reason: "LockOrder".into(),
        };
        assert_eq!(
            stop_of(failure(Kind::Fails)),
            Stop::Error("LockOrder".into())
        );
        assert_eq!(stop_of(failure(Kind::Transient)), Stop::Transient);
        assert_eq!(stop_of(failure(Kind::WaitsUnbounded)), Stop::Transient);
    }

    /// The record of a rule's connection that can't be read, another member's
    /// even, doesn't keep a failed removal from the human.
    #[tokio::test]
    async fn a_failed_removal_is_told_though_the_rules_cant_hear_of_it() {
        let (_dir, node, group, _peer) = connected().await;
        write(
            &node,
            &format!(
                "INSERT INTO auto_connections (group_id, identity, rule, anchor, via, request_id, \
                 rule_hash, approved_at, ending) VALUES ('{group}', 'ac:v0:other', 'r', 'a', \
                 'knock', 'q', 'h', 'not a time', 'revoked')"
            ),
        );
        let app = App::new(&node);
        let payload = json_object! {
            "intent": json_object! {"type": "remove", "identity": "ac:v0:p"},
        };
        let seq = app.enqueue("commit", &group, &payload, 0).unwrap();
        let row = app.outbox_row(seq).unwrap().unwrap();
        let worker = Worker::new(&node);
        assert_eq!(worker.end_row(&row, "failed", "x", None).await, Ok(()));
        assert_eq!(app.outbox_row(seq).unwrap().unwrap().state, "failed");
        assert_eq!(
            query(&node, "SELECT type FROM events ORDER BY seq"),
            [
                [SqlValue::Text("commit_failed".into())],
                [SqlValue::Text("removal_failed".into())],
            ]
        );
    }

    /// What can never be told about a row, as its group's own row can't be
    /// read, doesn't keep the row: it would hold up the ones behind it for good.
    #[tokio::test]
    async fn a_row_ends_untold_if_telling_can_never_work() {
        let (_dir, node, group, _peer) = connected().await;
        let app = App::new(&node);
        let payload = json_object! {"msg_id": "m"};
        let seq = app.enqueue("app", &group, &payload, 0).unwrap();
        let row = app.outbox_row(seq).unwrap().unwrap();
        write(
            &node,
            "UPDATE groups SET hidden = 'not a flag', tier = 'not a flag'",
        );
        let worker = Worker::new(&node);
        assert_eq!(worker.end_row(&row, "failed", "x", None).await, Ok(()));
        assert_eq!(app.outbox_row(seq).unwrap().unwrap().state, "failed");
        let told = query(
            &node,
            "SELECT count(*) FROM events WHERE type = 'send_failed'",
        );
        assert_eq!(told[0][0], SqlValue::Integer(0));
    }

    /// Start a SAS run with the peer the SAS tests use, as the human's
    /// route does: its commitment is queued for the outbox.
    fn start_run(node: &Memory, group: &str) {
        use crate::node::sas::tests::{peer, with_peer};
        use crate::tokens::HumanDigest;
        with_peer(node, group);
        let token = "human token";
        let human = HumanDigest::for_tests(token);
        let human = human.admit(token).unwrap();
        node.transact(None, |t| {
            node.with_runs(t, Some(group), |h, runs| {
                crate::sas::run::start(&human, h, runs, group, &peer(), None, false).unwrap();
                Ok(())
            })
        })
        .unwrap();
    }

    /// A SAS run's ceremony message is queued with a wake, as the Python's
    /// `_enqueue` sets it: the outbox worker, idle with nothing queued,
    /// sends it with no other wake, and once the relay took it the row is
    /// done and the run hears so.
    #[tokio::test]
    async fn a_queued_ceremony_message_is_sent_without_another_wake() {
        let (_dir, node, group, mut peer) = connected().await;
        let worker = node.outbox_worker();
        let body = async {
            // Idle: nothing queued yet.
            for _ in 0..1_000 {
                tokio::task::yield_now().await;
            }
            let wakes = node.outbox_wakes();
            start_run(&node, &group);
            assert_eq!(node.outbox_wakes(), wakes + 1, "woken by the run's start");
            let frame = next(&mut peer).await;
            assert_eq!(frame["t"], "send");
            let msg_id = frame["env"]["msg_id"].as_str().unwrap().to_owned();
            say(&peer, &json!({"t": "accepted", "msg_id": msg_id}));
            for _ in 0..10_000 {
                if row(&node, &msg_id)[0] == SqlValue::Text("done".into()) {
                    break;
                }
                tokio::task::yield_now().await;
            }
            msg_id
        };
        let msg_id = tokio::select! {
            () = worker => panic!("the worker stopped"),
            msg_id = body => msg_id,
        };
        // Done: the relay took it (its `sas` meta scrubbed with the row).
        assert_eq!(row(&node, &msg_id)[0], SqlValue::Text("done".into()));
    }

    /// A ceremony message queued in another epoch than the group's is
    /// dropped unsent (`Sas.stale`): nothing reaches the relay, and its row
    /// fails, the runs told.
    #[tokio::test]
    async fn a_ceremony_message_of_another_epoch_is_dropped_unsent() {
        let (_dir, node, group, mut peer) = connected().await;
        let msg_id = queue(&node, &group);
        write(
            &node,
            &format!(
                "UPDATE outbox SET payload = json_set(payload, '$.sas', \
                 json('{{\"run\": \"r\", \"kind\": \"control.sas_commit\", \"epoch\": 9}}')) \
                 WHERE json_extract(payload, '$.msg_id') = '{msg_id}'"
            ),
        );
        // Dropped before it is sealed: a frame going out instead fails the
        // test at once, never waiting for a relay that won't answer.
        tokio::select! {
            () = step(&node) => {}
            frame = peer.from_runtime.recv() => panic!("sent: {frame:?}"),
        }
        assert_eq!(row(&node, &msg_id)[0], SqlValue::Text("failed".into()));
        assert!(matches!(
            peer.from_runtime.try_recv(),
            Err(TryRecvError::Empty)
        ));
    }

    /// When whether a ceremony keeps the group's Update waiting can't be
    /// read, it waits: a message that should wait behind a commit never goes
    /// out because the SAS state couldn't be told.
    #[tokio::test]
    async fn a_deferral_that_cant_be_decided_waits() {
        let (_dir, node, group, _peer) = connected().await;
        node.stop().await;
        assert!(AppHost::sas_defer(&App::new(&node), &group));
    }

    /// A ceremony message from the peer the SAS tests use, received as the
    /// message's effects hand it on.
    fn receive_ceremony(node: &Memory, group: &str, kind: &str, body: &Value) {
        use crate::node::sas::tests::peer;
        let instance = "00000000000000aa";
        let inner = json!({"v": 0, "seq": 1, "sender": peer(), "instance_id": instance,
            "to": [node.me()], "hop": 0, "origin": "human", "kind": kind, "body": body});
        let event = json!({"type": "application", "epoch": 0,
            "sender": {"identity": peer(), "instance_id_hex": instance}});
        node.transact(None, |t| {
            node.sas_message(t, group, &event, inner.as_object().unwrap())
        })
        .unwrap();
    }

    /// The payload field `path` of the queued row of ceremony `kind`.
    fn ceremony(node: &Memory, kind: &str, path: &str) -> SqlValue {
        query(
            node,
            &format!(
                "SELECT json_extract(payload, '{path}') FROM outbox \
                 WHERE json_extract(payload, '$.sas.kind') = '{kind}'"
            ),
        )
        .remove(0)
        .remove(0)
    }

    /// A reveal whose seal committed (its envelope stored, its MLS
    /// generation spent) and whose `on_sealed` then failed is postponed,
    /// unsent. Run again, it goes out from the stored envelope, never
    /// sealed a second time, and reaches the relay once. Its code had taken
    /// the nonce when the step failed, so the rollback ended the run; the
    /// run hears the seal again before that send, and its end is told then,
    /// as a warning.
    #[tokio::test]
    async fn a_sealed_row_whose_sas_step_failed_goes_once_from_its_stored_envelope() {
        use agentconnect_core::encoding::{b64, b64_decode};
        use agentconnect_core::rng::Rng;
        use agentconnect_core::sas as core_sas;

        use crate::node::sas::tests::peer;
        let (_dir, node, group, mut relay) = connected().await;
        // Paired with the peer's commitment, then our commitment sent.
        let gid = b64_decode(&group, "group_id").unwrap();
        let theirs = Rng::for_test("outbox sas peer nonce")
            .array::<32>()
            .unwrap();
        let commitment = core_sas::commitment(&gid, 0, &peer(), 0xaa, &node.me(), &theirs);
        start_run(&node, &group);
        receive_ceremony(
            &node,
            &group,
            "control.sas_commit",
            &json!({"commitment": b64(&commitment), "epoch": 0, "peer": node.me()}),
        );
        let ours = ceremony(&node, "control.sas_commit", "$.inner.body.commitment");
        let SqlValue::Text(ours) = ours else {
            panic!("{ours:?}")
        };
        let sent = async {
            let frame = next(&mut relay).await;
            say(
                &relay,
                &json!({"t": "accepted", "msg_id": frame["env"]["msg_id"]}),
            );
        };
        tokio::join!(step(&node), sent);
        // The peer reveals first; our reveal is queued.
        receive_ceremony(
            &node,
            &group,
            "control.sas_reveal",
            &json!({"answers": ours, "epoch": 0, "nonce": b64(&theirs)}),
        );
        // Sealing ours completes the run, whose event can't be written.
        write(&node, "ALTER TABLE events RENAME TO events_off");
        tokio::select! {
            () = step(&node) => {}
            frame = next(&mut relay) => panic!("sent before the SAS runs heard: {frame}"),
        }
        assert_ne!(
            ceremony(&node, "control.sas_reveal", "$.env.ct"),
            SqlValue::Null,
            "sealed and stored"
        );
        assert!(
            matches!(relay.from_runtime.try_recv(), Err(TryRecvError::Empty)),
            "nothing sent"
        );
        let stored = ceremony(&node, "control.sas_reveal", "$.env.ct");
        write(&node, "ALTER TABLE events_off RENAME TO events");
        // Its backoff over: run again.
        let row_seq = query(
            &node,
            "SELECT seq FROM outbox WHERE json_extract(payload, '$.sas.kind') = 'control.sas_reveal'",
        );
        let SqlValue::Integer(row_seq) = row_seq[0][0] else {
            panic!("row")
        };
        lock(&node.outbox.sched).finished(row_seq, false);
        let resent = async {
            let frame = next(&mut relay).await;
            say(
                &relay,
                &json!({"t": "accepted", "msg_id": frame["env"]["msg_id"]}),
            );
            frame
        };
        let ((), frame) = tokio::join!(step(&node), resent);
        assert_eq!(
            SqlValue::Text(frame["env"]["ct"].as_str().unwrap().to_owned()),
            stored,
            "the stored envelope, not sealed again"
        );
        assert!(
            matches!(relay.from_runtime.try_recv(), Err(TryRecvError::Empty)),
            "sent once"
        );
        assert_eq!(
            query(&node, "SELECT COUNT(*) FROM events WHERE type = 'sas_code'"),
            [[SqlValue::Integer(0)]],
            "ended, with no code"
        );
        // The peer has the nonce by then, so the human is warned.
        let told = "SELECT json_extract(data, '$.reason'), json_extract(data, '$.warning') \
                    FROM events WHERE type = 'sas_aborted'";
        let warned = [[SqlValue::Text("epoch_changed".into()), SqlValue::Integer(1)]];
        assert_eq!(query(&node, told), warned);
        // Once, whatever looks at the run next.
        node.sas_step().unwrap();
        assert_eq!(query(&node, told), warned);
    }

    /// A run that ends just before its reveal is sealed, as the inbound
    /// worker takes the peer's cancel then, reveals nothing: the seal finds
    /// the reveal gone, and this instance's cancel goes out instead.
    #[tokio::test]
    async fn a_reveal_whose_run_ended_just_before_its_seal_is_never_sealed() {
        use agentconnect_core::encoding::{b64, b64_decode};
        use agentconnect_core::rng::Rng;
        use agentconnect_core::sas as core_sas;

        use crate::node::sas::tests::peer;
        let (_dir, node, group, mut relay) = connected().await;
        let node = Arc::new(node);
        let gid = b64_decode(&group, "group_id").unwrap();
        let theirs = Rng::for_test("outbox sas seal race").array::<32>().unwrap();
        let commitment = b64(&core_sas::commitment(
            &gid,
            0,
            &peer(),
            0xaa,
            &node.me(),
            &theirs,
        ));
        start_run(&node, &group);
        receive_ceremony(
            &node,
            &group,
            "control.sas_commit",
            &json!({"commitment": commitment, "epoch": 0, "peer": node.me()}),
        );
        let accept = async |relay: &mut Peer| {
            let frame = next(relay).await;
            say(
                relay,
                &json!({"t": "accepted", "msg_id": frame["env"]["msg_id"]}),
            );
            frame["env"]["msg_id"].clone()
        };
        tokio::join!(step(&node), accept(&mut relay));
        let SqlValue::Text(reveal) = ceremony(&node, "control.sas_reveal", "$.msg_id") else {
            panic!("no reveal queued")
        };
        let weak = Arc::downgrade(&node);
        let (g, once) = (group.clone(), std::sync::Once::new());
        *lock(&node.outbox.before_seal) = Some(Box::new(move || {
            once.call_once(|| {
                let node = weak.upgrade().unwrap();
                receive_ceremony(
                    &node,
                    &g,
                    "control.sas_cancel",
                    &json!({"commitment": commitment, "epoch": 0}),
                );
            });
        }));
        let sent = async {
            tokio::select! {
                id = accept(&mut relay) => id,
                () = async { loop { step(&node).await; tokio::task::yield_now().await } } => unreachable!(),
            }
        };
        let sent = sent.await;
        assert_ne!(sent, json!(reveal), "the reveal of an ended run went out");
        assert_eq!(
            query(
                &node,
                "SELECT json_extract(data, '$.reason'), json_extract(data, '$.warning') \
                 FROM events WHERE type = 'sas_aborted'"
            ),
            [[
                SqlValue::Text("peer_cancelled".into()),
                SqlValue::Integer(0)
            ]]
        );
        assert_eq!(
            query(
                &node,
                &format!(
                    "SELECT state FROM outbox WHERE json_extract(payload, '$.msg_id') = '{reveal}'"
                )
            ),
            [[SqlValue::Text("failed".into())]]
        );
        assert_eq!(
            ceremony(&node, "control.sas_cancel", "$.msg_id"),
            SqlValue::Text(sent.as_str().unwrap().to_owned()),
            "its own commitment is withdrawn"
        );
    }

    /// The fixture's group made `moderated`, in the core and the store: this
    /// instance, its owner, moderates it.
    fn moderated(node: &Memory, group: &str) {
        let databases = node.databases().unwrap();
        {
            let client = databases.client().lock().unwrap();
            let gid = b64_decode(group, "group_id").unwrap();
            let mut g = client.load_group(&gid).unwrap().unwrap();
            let mut policy = g.policy().unwrap();
            policy.floor = agentconnect_core::policy::Floor::Moderated;
            let out = g.set_policy(&client, &policy).unwrap();
            g.confirm_pending_commit(&client, &out.msg_id).unwrap();
        }
        write(
            node,
            "UPDATE groups SET policy = json_set(policy, '$.floor', 'moderated'), epoch = 1",
        );
    }

    /// The human grants the floor to this instance: the grant's msg id.
    fn grant(node: &Memory, group: &str) -> String {
        let proof = crate::tokens::HumanDigest::for_tests("the human's token");
        let human = super::super::api::Caller::Human(proof.admit("the human's token").unwrap());
        let me = node.me();
        let granted = node.grant_floor(&human, group, Some(&me)).unwrap();
        Value::from(&granted)["msg_id"].as_str().unwrap().to_owned()
    }

    /// The register's holder, its pending own grants and its writes.
    fn register(node: &Memory) -> (Vec<Vec<SqlValue>>, Vec<Vec<SqlValue>>) {
        (
            query(
                node,
                "SELECT holder, json_extract(state, '$.pending') FROM floor_state",
            ),
            query(
                node,
                "SELECT epoch, counter, kind, holder FROM floor_writes ORDER BY counter",
            ),
        )
    }

    fn floor_changed(node: &Memory) -> Vec<Vec<SqlValue>> {
        query(
            node,
            "SELECT COUNT(*) FROM events WHERE type = 'floor_changed'",
        )
    }

    /// A grant that passes its checks goes out (`FloorService.seal`,
    /// `confirmed`): sealed with the epoch's next counter in its body, the
    /// write taken as it is sealed (pending) and `floor_changed` told; once
    /// the relay takes it, the write is final and nothing is pending.
    #[tokio::test]
    async fn a_granted_floor_is_sealed_with_its_counter_sent_and_confirmed() {
        let (_dir, node, group, mut peer) = connected().await;
        moderated(&node, &group);
        let msg_id = grant(&node, &group);
        let me = SqlValue::Text(node.me());
        let relay = async {
            let frame = next(&mut peer).await;
            assert_eq!(frame["env"]["msg_id"], msg_id.as_str());
            let (state, _) = register(&node);
            assert_eq!(state[0][0], me, "taken as it was sealed");
            assert!(
                matches!(&state[0][1], SqlValue::Text(p) if p.contains(&msg_id)),
                "pending until the relay takes it: {state:?}"
            );
            let counter = query(
                &node,
                &format!(
                    "SELECT json_extract(payload, '$.inner.body.counter') FROM outbox \
                     WHERE json_extract(payload, '$.msg_id') = '{msg_id}'"
                ),
            );
            assert_eq!(counter, [vec![SqlValue::Integer(1)]], "sealed with it");
            say(&peer, &json!({"t": "accepted", "msg_id": msg_id}));
        };
        tokio::join!(step(&node), relay);
        assert_eq!(row(&node, &msg_id)[0], SqlValue::Text("done".into()));
        let (state, writes) = register(&node);
        assert_eq!(state, [vec![me.clone(), SqlValue::Text("{}".into())]]);
        assert_eq!(
            writes,
            [vec![
                SqlValue::Integer(1),
                SqlValue::Integer(1),
                SqlValue::Text("grant".into()),
                me
            ]]
        );
        assert_eq!(
            floor_changed(&node),
            [vec![SqlValue::Integer(1)]],
            "the human was told"
        );
    }

    /// A grant the relay refuses for good never went out (`unsent`): its
    /// row fails, its write is taken back in the same transaction, the
    /// register is as it was, and the change back is told.
    #[tokio::test]
    async fn a_refused_grant_is_taken_back() {
        let (_dir, node, group, mut peer) = connected().await;
        moderated(&node, &group);
        let msg_id = grant(&node, &group);
        let relay = async {
            let frame = next(&mut peer).await;
            say(
                &peer,
                &json!({"t": "error", "msg_id": frame["env"]["msg_id"], "code": "forbidden", "detail": ""}),
            );
        };
        tokio::join!(step(&node), relay);
        assert_eq!(row(&node, &msg_id)[0], SqlValue::Text("failed".into()));
        let (state, writes) = register(&node);
        assert_eq!(state, [vec![SqlValue::Null, SqlValue::Text("{}".into())]]);
        assert!(writes.is_empty(), "taken back: {writes:?}");
        assert_eq!(
            floor_changed(&node),
            [vec![SqlValue::Integer(2)]],
            "the grant, then its taking back"
        );
    }

    /// A sealed grant whose row can't be read any more never goes out: its
    /// row fails, and its write is taken back with it. A register that can't
    /// be read doesn't keep the row in the way of the ones after it.
    #[tokio::test]
    async fn a_grant_whose_row_cant_be_read_is_taken_back() {
        for register_reads in [true, false] {
            let (_dir, node, group, mut peer) = connected().await;
            moderated(&node, &group);
            let msg_id = grant(&node, &group);
            // Sealed, and still queued: the end of its row was cut off.
            write(
                &node,
                "CREATE TRIGGER cut BEFORE DELETE ON floor_writes \
                 BEGIN SELECT RAISE(ABORT, 'cut off'); END",
            );
            let refusal = async {
                let frame = next(&mut peer).await;
                say(
                    &peer,
                    &json!({"t": "error", "msg_id": frame["env"]["msg_id"], "code": "forbidden", "detail": ""}),
                );
            };
            let mut sched = NodeSched { node: &node };
            let host = Worker::new(&node);
            let (stopped, ()) = tokio::join!(worker::step(&host, &mut sched), refusal);
            assert!(stopped.is_err());
            write(&node, "DROP TRIGGER cut");
            assert!(matches!(&register(&node).0[0][1], SqlValue::Text(p) if p.contains(&msg_id)));
            write(
                &node,
                "UPDATE outbox SET payload = '{\"n\": NaN}' WHERE state = 'queued'",
            );
            if !register_reads {
                write(&node, "UPDATE floor_state SET state = '{\"facts\": 5}'");
            }
            node.timer.advance(Duration::from_secs(600));
            step(&node).await;
            assert_eq!(
                query(
                    &node,
                    "SELECT COUNT(*) FROM outbox WHERE state = 'queued' OR payload != '{}'"
                ),
                [vec![SqlValue::Integer(0)]],
                "the row is given up"
            );
            let (state, writes) = register(&node);
            if register_reads {
                assert_eq!(state, [vec![SqlValue::Null, SqlValue::Text("{}".into())]]);
                assert!(writes.is_empty(), "taken back: {writes:?}");
                assert_eq!(floor_changed(&node), [vec![SqlValue::Integer(2)]]);
            } else {
                assert_eq!(writes.len(), 1, "as it was");
            }
        }
    }

    /// The refused grant's row fails and its write is taken back in one
    /// transaction: cut off between the two, both are as they were, and the
    /// row goes again.
    #[tokio::test]
    async fn a_refused_grant_and_its_row_are_taken_back_together() {
        let (_dir, node, group, mut peer) = connected().await;
        moderated(&node, &group);
        let msg_id = grant(&node, &group);
        write(
            &node,
            "CREATE TRIGGER cut BEFORE DELETE ON floor_writes \
             BEGIN SELECT RAISE(ABORT, 'cut off'); END",
        );
        let refusal = async {
            let frame = next(&mut peer).await;
            say(
                &peer,
                &json!({"t": "error", "msg_id": frame["env"]["msg_id"], "code": "forbidden", "detail": ""}),
            );
            frame
        };
        let mut sched = NodeSched { node: &node };
        let host = Worker::new(&node);
        let (stopped, sent) = tokio::join!(worker::step(&host, &mut sched), refusal);
        assert!(stopped.is_err(), "the worker ends, to be started again");
        assert_eq!(row(&node, &msg_id)[0], SqlValue::Text("queued".into()));
        let (state, writes) = register(&node);
        assert_eq!(state[0][0], SqlValue::Text(node.me()), "still granted");
        assert!(
            matches!(&state[0][1], SqlValue::Text(p) if p.contains(&msg_id)),
            "still pending: {state:?}"
        );
        assert_eq!(writes.len(), 1);
        write(&node, "DROP TRIGGER cut");
        node.timer.advance(Duration::from_secs(600));
        let taken = async {
            let frame = next(&mut peer).await;
            say(&peer, &json!({"t": "accepted", "msg_id": msg_id}));
            frame
        };
        let ((), resent) = tokio::join!(step(&node), taken);
        assert_eq!(resent, sent, "the stored envelope");
        assert_eq!(row(&node, &msg_id)[0], SqlValue::Text("done".into()));
        let (state, _) = register(&node);
        assert_eq!(
            state,
            [vec![SqlValue::Text(node.me()), SqlValue::Text("{}".into())]]
        );
    }

    /// A grant the relay answers "not now" goes again from its stored
    /// envelope: the same bytes, never sealed a second time, so it takes
    /// no second counter.
    #[tokio::test]
    async fn a_postponed_grant_goes_again_from_its_stored_envelope() {
        let (_dir, node, group, mut peer) = connected().await;
        moderated(&node, &group);
        let msg_id = grant(&node, &group);
        let first = async {
            let frame = next(&mut peer).await;
            say(
                &peer,
                &json!({"t": "error", "msg_id": frame["env"]["msg_id"], "code": "over_budget", "detail": ""}),
            );
            frame
        };
        let ((), sent) = tokio::join!(step(&node), first);
        assert_eq!(row(&node, &msg_id)[0], SqlValue::Text("queued".into()));
        // Past the lane's backoff.
        node.timer.advance(Duration::from_secs(600));
        let again = async {
            let frame = next(&mut peer).await;
            say(&peer, &json!({"t": "accepted", "msg_id": msg_id}));
            frame
        };
        let ((), resent) = tokio::join!(step(&node), again);
        assert_eq!(resent, sent, "the stored envelope, byte for byte");
        let (_, writes) = register(&node);
        assert_eq!(writes.len(), 1, "one write, one counter: {writes:?}");
    }

    /// A grant whose register the store can't read as it is sealed waits:
    /// the seal's transaction rolls back whole (no envelope stored, no write
    /// taken, nothing told), nothing is sent, and the row stays queued for
    /// another try.
    #[tokio::test]
    async fn a_grant_whose_register_cant_be_read_as_it_is_sealed_waits() {
        let (_dir, node, group, mut peer) = connected().await;
        moderated(&node, &group);
        let msg_id = grant(&node, &group);
        let told = floor_changed(&node);
        write(&node, "DROP TABLE floor_writes");
        step(&node).await;
        assert_eq!(
            row(&node, &msg_id),
            [SqlValue::Text("queued".into()), SqlValue::Integer(0)],
            "still queued, nothing stored"
        );
        assert_eq!(floor_changed(&node), told, "nothing told");
        assert!(
            matches!(peer.from_runtime.try_recv(), Err(TryRecvError::Empty)),
            "nothing sent"
        );
    }

    /// Application messages held for a reconnect's drain go once the drain
    /// is handled, with no other wake and the clock not moved: its
    /// `caught_up` wakes the outbox (the Python's `_outbox_wake.set()`
    /// there). Regression: the worker slept to the hold's end, up to
    /// `APP_HOLD_SECS` after every reconnect.
    #[tokio::test]
    async fn a_held_message_goes_once_the_drain_is_handled() {
        let (_dir, node, group, mut peer) = connected_holding(true).await;
        core_peer(&node, &group);
        let worker = node.outbox_worker();
        let body = async {
            let msg_id = queue(&node, &group);
            // Held: the worker idles to the hold's end, nothing sent.
            for _ in 0..1_000 {
                tokio::task::yield_now().await;
            }
            assert!(peer.from_runtime.try_recv().is_err(), "held for the drain");
            let connection = node.link.connections();
            crate::receive::dispatch_frame(
                &node,
                &json!({"t": crate::relay::CAUGHT_UP, "connection": connection}),
            )
            .await
            .unwrap();
            let mut sent = None;
            for _ in 0..10_000 {
                if let Ok(raw) = peer.from_runtime.try_recv() {
                    sent = Some(serde_json::from_str::<Value>(&raw).unwrap());
                    break;
                }
                tokio::task::yield_now().await;
            }
            let frame = sent.expect("sent once the drain was handled");
            assert_eq!(frame["t"], "send");
            assert_eq!(frame["env"]["msg_id"], msg_id.as_str());
        };
        tokio::select! {
            () = worker => panic!("the worker stopped"),
            () = body => {}
        }
    }

    /// How long (by the node's clock) a message queued on a line that drops
    /// every `up` seconds waits, or `None` if it isn't sent in 20 minutes.
    /// With `drained`, each connection's drain is handled at once.
    async fn wait_on_a_dropping_line(up: u64, drained: bool) -> Option<Duration> {
        let clock = Arc::new(FakeClock::new(Duration::from_hours(482_136)));
        let (transport, mut incoming) =
            MemoryTransport::new(|_| Err(TransportError::Request("none".into())));
        let timer = Arc::new(ManualTimer::new(Arc::clone(&clock)));
        let (_dir, node, group) = node_with(Arc::clone(&clock), timer, Arc::new(transport));
        let mut peer = incoming_peer(&node, &mut incoming).await;
        core_peer(&node, &group);
        let now = node.now_secs();
        write(
            &node,
            &format!("UPDATE groups SET last_own_commit_at = {now}, msgs_since_commit = 0"),
        );
        write(&node, "DELETE FROM outbox");
        let start = node.clock.now();
        let msg_id = queue(&node, &group);
        let worker = node.outbox_worker();
        let body = async {
            while node.clock.now().duration_since(start).unwrap() < Duration::from_mins(20) {
                if drained {
                    let connection = node.link.connections();
                    let handled = json!({"t": crate::relay::CAUGHT_UP, "connection": connection});
                    crate::receive::dispatch_frame(&node, &handled)
                        .await
                        .unwrap();
                }
                for _ in 0..up {
                    for _ in 0..200 {
                        tokio::task::yield_now().await;
                    }
                    if let Ok(raw) = peer.from_runtime.try_recv() {
                        let frame: Value = serde_json::from_str(&raw).unwrap();
                        assert_eq!(frame["env"]["msg_id"], msg_id.as_str());
                        return Some(node.clock.now().duration_since(start).unwrap());
                    }
                    node.timer.advance(Duration::from_secs(1));
                }
                // The line drops; the link connects again after its backoff.
                drop(peer);
                peer = 'connected: loop {
                    for _ in 0..200 {
                        if let Ok((_, next)) = incoming.try_recv() {
                            break 'connected greeted(&node, next).await;
                        }
                        tokio::task::yield_now().await;
                    }
                    node.timer.advance(Duration::from_secs(1));
                };
            }
            None
        };
        tokio::select! {
            () = worker => panic!("the worker stopped"),
            waited = body => waited,
        }
    }

    /// A line that drops again and again before the reconnect's drain is
    /// handled, as with a relay that never says where the drain ends, doesn't
    /// hold the messages for ever: the wait doesn't start anew with each
    /// connection. Regression: nothing went out as long as each connection
    /// lasted less than `APP_HOLD_SECS`.
    #[tokio::test]
    async fn a_line_that_keeps_dropping_holds_no_message_for_ever() {
        for up in [10, 20, 30, 59] {
            assert_eq!(
                wait_on_a_dropping_line(up, true).await,
                Some(Duration::ZERO),
                "{up} s: the drain handled"
            );
            let waited = wait_on_a_dropping_line(up, false).await;
            assert!(
                waited.is_some_and(|w| w <= Duration::from_mins(3)),
                "{up} s: {waited:?}"
            );
        }
        assert_eq!(
            wait_on_a_dropping_line(61, false).await,
            Some(Duration::from_mins(1)),
            "one connection: the whole wait"
        );
    }

    /// The first connection after an hour offline still has the whole wait:
    /// a message queued meanwhile goes once the drain is handled, not before.
    #[tokio::test]
    async fn after_an_hour_offline_the_drain_is_handled_before_a_message_goes() {
        let clock = Arc::new(FakeClock::new(Duration::from_hours(482_136)));
        let (transport, mut incoming) =
            MemoryTransport::new(|_| Err(TransportError::Request("none".into())));
        let timer = Arc::new(ManualTimer::new(Arc::clone(&clock)));
        let (_dir, node, group) = node_with(Arc::clone(&clock), timer, Arc::new(transport));
        let handled = async |connection: u64| {
            let marker = json!({"t": crate::relay::CAUGHT_UP, "connection": connection});
            crate::receive::dispatch_frame(&node, &marker)
                .await
                .unwrap();
        };
        let peer = incoming_peer(&node, &mut incoming).await;
        core_peer(&node, &group);
        handled(node.link.connections()).await;
        drop(peer);
        clock.advance(Duration::from_hours(1));
        let now = node.now_secs();
        write(
            &node,
            &format!("UPDATE groups SET last_own_commit_at = {now}, msgs_since_commit = 0"),
        );
        write(&node, "DELETE FROM outbox");
        let msg_id = queue(&node, &group);
        let worker = node.outbox_worker();
        let body = async {
            let mut peer = 'connected: loop {
                for _ in 0..200 {
                    if let Ok((_, next)) = incoming.try_recv() {
                        break 'connected greeted(&node, next).await;
                    }
                    tokio::task::yield_now().await;
                }
                node.timer.advance(Duration::from_secs(1));
            };
            for second in 0..59 {
                for _ in 0..200 {
                    tokio::task::yield_now().await;
                }
                let sent = peer.from_runtime.try_recv();
                assert!(sent.is_err(), "sent after {second} s: {sent:?}");
                node.timer.advance(Duration::from_secs(1));
            }
            handled(node.link.connections()).await;
            assert_eq!(next(&mut peer).await["env"]["msg_id"], msg_id.as_str());
        };
        tokio::select! {
            () = worker => panic!("the worker stopped"),
            () = body => {}
        }
    }

    /// What holds a queued item back is logged by its kind, and a relay's
    /// refusal by the frame's type and a code the runtime knows: a code the
    /// relay made up is `other`, never its text.
    #[tokio::test]
    async fn what_holds_the_outbox_back_is_logged() {
        let refused = |code: &str| {
            (
                "info",
                "relay_request_failed",
                json!({"t": "send", "code": code}),
            )
        };
        for (code, want) in [
            (
                "rate_limited",
                vec![
                    refused("rate_limited"),
                    ("warning", "outbox_throttled", json!({"kind": "app"})),
                ],
            ),
            (
                "over_budget",
                vec![
                    refused("over_budget"),
                    ("warning", "outbox_transient", json!({"kind": "app"})),
                ],
            ),
            (
                "https://marzipan.example.org/?token=1",
                vec![refused("other")],
            ),
        ] {
            let (_dir, node, group, mut peer) = connected_to_peer().await;
            let msg_id = queue(&node, &group);
            let relay = async {
                next(&mut peer).await;
                say(
                    &peer,
                    &json!({"t": "error", "msg_id": msg_id, "code": code, "detail": "marzipan"}),
                );
            };
            let seen = Arc::new(Mutex::new(Vec::new()));
            let sink = Arc::clone(&seen);
            let guard = tracing::subscriber::set_default(crate::log::Collector::new(
                tracing::Level::INFO,
                move |r| sink.lock().unwrap().push(r),
            ));
            tokio::join!(step(&node), relay);
            drop(guard);
            let seen: Vec<crate::log::Record> = lock(&seen).clone();
            let got: Vec<(&str, &str, Value)> = seen
                .iter()
                .filter(|r| r.event.starts_with("outbox_") || r.event.starts_with("relay_"))
                .map(|r| {
                    let fields = r.fields.iter().cloned().collect();
                    let level = crate::log::level_name(r.level);
                    (level, r.event.as_str(), Value::Object(fields))
                })
                .collect();
            assert_eq!(got, want, "{code}");
            assert!(
                !format!("{seen:?}").contains("marzipan"),
                "{code}: {seen:?}"
            );
        }
    }

    /// An item that fails on an error of the runtime's own is logged by its
    /// kind, never the error's text.
    #[tokio::test]
    async fn an_item_that_fails_on_an_error_is_logged_by_its_kind() {
        let (_dir, node, group, _peer) = connected_to_peer().await;
        queue(&node, &group);
        write(
            &node,
            "UPDATE outbox SET payload = json_remove(payload, '$.inner')",
        );
        let seen = Arc::new(Mutex::new(Vec::new()));
        let sink = Arc::clone(&seen);
        let guard = tracing::subscriber::set_default(crate::log::Collector::new(
            tracing::Level::WARN,
            move |r| sink.lock().unwrap().push(r),
        ));
        step(&node).await;
        drop(guard);
        let seen: Vec<crate::log::Record> = lock(&seen).clone();
        assert_eq!(seen.len(), 1, "{seen:?}");
        assert_eq!(seen[0].event, "outbox_failed");
        assert_eq!(seen[0].level, tracing::Level::ERROR);
        assert_eq!(seen[0].fields, [("kind".to_owned(), json!("app"))]);
    }

    /// The kinds and ids of the queued rows, in order.
    fn queued_rows(node: &Memory) -> Vec<String> {
        query(
            node,
            "SELECT kind || ':' || COALESCE(json_extract(payload, '$.msg_id'), '') \
             FROM outbox WHERE state = 'queued' ORDER BY seq",
        )
        .into_iter()
        .map(|r| match &r[0] {
            SqlValue::Text(t) => t.clone(),
            other => panic!("{other:?}"),
        })
        .collect()
    }

    /// Turns of the outbox until nothing is queued, the relay taking every
    /// frame: the envelopes sent, in order.
    pub(in crate::node) async fn drained(node: &Memory, peer: &mut Peer) -> Vec<Value> {
        let mut sent = Vec::new();
        for _ in 0..12 {
            let queued = queued_rows(node);
            if queued.is_empty() {
                return sent;
            }
            let runs = NodeSched { node }.next_row().unwrap().is_some();
            assert!(runs, "the outbox waits with {queued:?} queued");
            let run = step(node);
            tokio::pin!(run);
            loop {
                tokio::select! {
                    () = &mut run => break,
                    frame = next(peer) => {
                        say(peer, &json!({"t": "accepted", "msg_id": frame["env"]["msg_id"]}));
                        sent.push(frame["env"].clone());
                    }
                }
            }
        }
        panic!("still queued: {:?}", queued_rows(node));
    }

    /// Another member's leave arrives while messages are queued: the
    /// commit that takes the leave in goes ahead of them, though it was
    /// queued behind them, and then they go, each once, in order and in the
    /// new epoch.
    #[tokio::test]
    async fn a_leaves_commit_goes_ahead_of_the_messages_queued_before_it() {
        let (_dir, node, group, mut peer) = connected_to_peer().await;
        let (first, second) = (queue(&node, &group), queue(&node, &group));
        peer_leaving(&node, &group);
        let mut revoke = node.timer_backoff();
        node.group_timer_step(&mut revoke).await.unwrap();
        let rows = queued_rows(&node);
        assert_eq!(rows.len(), 3, "{rows:?}");
        assert!(rows[2].starts_with("commit:"), "{rows:?}");
        let sent = drained(&node, &mut peer).await;
        let ids: Vec<&Value> = sent.iter().skip(1).map(|e| &e["msg_id"]).collect();
        assert_eq!(sent[0]["kind"], "commit", "{sent:?}");
        assert_eq!(ids, [&json!(first), &json!(second)]);
        let epoch = sent[0]["epoch"].as_u64().unwrap();
        for env in &sent[1..] {
            assert_eq!(env["epoch"].as_u64().unwrap(), epoch + 1, "the new epoch");
        }
        for id in [&first, &second] {
            assert_eq!(row(&node, id)[0], SqlValue::Text("done".into()));
        }
    }

    /// Commits that went ahead of a queued message while a leave waited for
    /// its commit: this node's is refused as another member's took the leave
    /// in, is built again, and the relay answers "not now". The leave no
    /// longer lets it go first, but MLS seals nothing while it is pending, so
    /// it still goes ahead of the message. Regression: each waited for the
    /// other for good, and the group's messages with them.
    #[tokio::test]
    async fn a_built_commit_goes_ahead_of_the_messages_once_the_leave_is_in() {
        for code in ["internal", "over_budget"] {
            let (_dir, node, group, mut peer) = connected_to_peer().await;
            let msg_id = queue(&node, &group);
            let update = json_object! {"intent": json_object! {"type": "update"}};
            let now = node.now_secs();
            node.outbox_stored(|tx| outbox::enqueue(tx, "commit", Some(&group), &update, now))
                .unwrap();
            peer_leaving(&node, &group);
            step(&node).await;
            let relay = async {
                let first = next(&mut peer).await;
                assert_eq!(first["env"]["kind"], "commit");
                let epoch = first["env"]["epoch"].as_u64().unwrap();
                // Another member's commit takes the leave in.
                App::new(&node)
                    .core(&group, |client, g| {
                        g.discard_pending_commit(client)?;
                        let msg_id = g.commit_pending_proposals(client)?.msg_id;
                        g.confirm_pending_commit(client, &msg_id)
                    })
                    .unwrap();
                write(&node, &format!("UPDATE groups SET epoch = {}", epoch + 1));
                say(
                    &peer,
                    &json!({"t": "error", "msg_id": first["env"]["msg_id"], "code": "epoch_conflict", "detail": "", "current_epoch": epoch + 1}),
                );
                let again = next(&mut peer).await;
                assert_eq!(again["env"]["epoch"], json!(epoch + 1), "built again");
                say(
                    &peer,
                    &json!({"t": "error", "msg_id": again["env"]["msg_id"], "code": code, "detail": ""}),
                );
                again["env"].clone()
            };
            let ((), commit) = tokio::join!(step(&node), relay);
            node.timer.advance(Duration::from_secs(61));
            let sent = drained(&node, &mut peer).await;
            assert_eq!(sent.len(), 2, "{code}: {sent:?}");
            assert_eq!(sent[0], commit, "{code}: the same commit first");
            assert_eq!(sent[1]["msg_id"], json!(msg_id), "{code}");
            assert_eq!(row(&node, &msg_id)[0], SqlValue::Text("done".into()));
        }
    }

    /// What a built commit goes ahead of: every row of its own group that
    /// isn't built yet, whatever its kind. Not a sealed message, nor another
    /// group's, and not once it is confirmed, however long its Welcome waits.
    #[tokio::test]
    async fn only_an_unconfirmed_commit_goes_ahead_and_only_of_unbuilt_rows() {
        let (_dir, node, group, _peer) = connected_to_peer().await;
        let app = |fields: Json| ("app", group.clone(), fields);
        let env = || json_object! {"v": Json::Number(0.into())};
        let built = |confirmed: bool| json_object! {"env": env(), "confirmed": confirmed};
        let first = |front: (&str, String, Json), commit: Json| {
            write(&node, "DELETE FROM outbox");
            let mut seqs = [
                ("front", front),
                ("commit", ("commit", group.clone(), commit)),
            ]
            .map(|(name, (kind, group, payload))| {
                let seq = node
                    .outbox_stored(|tx| outbox::enqueue(tx, kind, Some(&group), &payload, 0))
                    .unwrap();
                (seq, name)
            });
            seqs.sort_unstable();
            let next = NodeSched { node: &node }.next_row().unwrap().unwrap().seq;
            seqs.iter().find(|(seq, _)| *seq == next).unwrap().1
        };
        let empty = || Json::Object(Vec::new());
        let sas = json_object! {"sas": json_object! {"run": "r"}};
        for front in [
            app(empty()),
            app(sas),
            ("proposal", group.clone(), empty()),
            ("commit", group.clone(), json_object! {"env": Json::Null}),
        ] {
            let what = format!("{front:?}");
            assert_eq!(first(front, built(false)), "commit", "{what}");
        }
        let sealed = app(json_object! {"env": env()});
        assert_eq!(first(sealed, built(false)), "front", "sealed already");
        let other = ("app", "another group".to_owned(), empty());
        assert_eq!(first(other, built(false)), "front", "another group's");
        assert_eq!(first(app(empty()), built(true)), "front", "confirmed");
        assert_eq!(first(app(empty()), empty()), "front", "not built");
    }

    /// The other member of a group of two leaves while a message is queued:
    /// the leave is committed, and the message, which nobody is left to
    /// receive, isn't sent but fails, and the agent and the human hear it.
    #[tokio::test]
    async fn a_message_nobody_is_left_to_receive_fails_and_is_told() {
        let (_dir, node, group, mut peer) = connected().await;
        let msg_id = queue(&node, &group);
        peer_leaving(&node, &group);
        let mut revoke = node.timer_backoff();
        node.group_timer_step(&mut revoke).await.unwrap();
        let sent = drained(&node, &mut peer).await;
        assert_eq!(sent.len(), 1, "{sent:?}");
        assert_eq!(sent[0]["kind"], "commit");
        assert_eq!(row(&node, &msg_id)[0], SqlValue::Text("failed".into()));
        let told = query(&node, "SELECT data FROM events WHERE type = 'send_failed'");
        let SqlValue::Text(data) = &told[0][0] else {
            panic!("{told:?}")
        };
        assert_eq!(told.len(), 1, "once: {told:?}");
        let data: Value = serde_json::from_str(data).unwrap();
        assert_eq!(
            (&data["msg_id"], &data["code"]),
            (&json!(msg_id), &json!("no_recipients"))
        );
    }

    /// A message that waits for a leave's commit is looked at again after a
    /// while, is still queued and uncounted then, and fails at once when the
    /// group goes out of sync: no commit is coming.
    #[tokio::test]
    async fn a_message_waiting_for_a_commit_fails_once_the_group_is_out_of_sync() {
        let (_dir, node, group, _peer) = connected_to_peer().await;
        let msg_id = queue(&node, &group);
        peer_leaving(&node, &group);
        step(&node).await;
        let mut sched = NodeSched { node: &node };
        assert_eq!(sched.next_row().unwrap(), None);
        assert_eq!(
            sched.due(),
            Some(node.now_f64() + crate::outbox::COMMIT_RECHECK_SECS)
        );
        node.timer.advance(Duration::from_secs(60));
        assert_eq!(sched.next_row().unwrap(), None);
        assert_eq!(
            sched.due(),
            Some(node.now_f64() + crate::outbox::COMMIT_RECHECK_SECS)
        );
        assert_eq!(row(&node, &msg_id)[0], SqlValue::Text("queued".into()));
        assert_eq!(lock(&node.outbox.sched).state().refusals, []);
        let wakes = node.outbox_wakes();
        node.out_of_sync(&group, "commit_rejected", None, Vec::new())
            .unwrap();
        assert!(node.outbox_wakes() > wakes, "woken");
        step(&node).await;
        assert_eq!(row(&node, &msg_id)[0], SqlValue::Text("failed".into()));
    }

    /// An envelope the relay refuses as of an old epoch, while a leave waits
    /// for its commit: the message waits as one that was never sealed, so the
    /// commit goes past it, and is sealed again in the new epoch.
    #[tokio::test]
    async fn a_message_sealed_too_early_waits_for_the_commit_too() {
        let (_dir, node, group, mut peer) = connected_to_peer().await;
        let msg_id = queue(&node, &group);
        let relay = async {
            next(&mut peer).await;
            peer_leaving(&node, &group);
            say(
                &peer,
                &json!({"t": "error", "msg_id": msg_id, "code": "epoch_conflict", "detail": "", "current_epoch": 9}),
            );
        };
        tokio::join!(step(&node), relay);
        assert_eq!(
            row(&node, &msg_id),
            [SqlValue::Text("queued".into()), SqlValue::Integer(0)],
            "no envelope kept"
        );
        assert_eq!(NodeSched { node: &node }.next_row().unwrap(), None);
        let mut revoke = node.timer_backoff();
        node.group_timer_step(&mut revoke).await.unwrap();
        let sent = drained(&node, &mut peer).await;
        assert_eq!(sent.len(), 2, "{sent:?}");
        assert_eq!(sent[0]["kind"], "commit");
        assert_eq!(sent[1]["msg_id"], msg_id.as_str());
    }

    /// A leave taken in by another member's commit, which ends this node's
    /// own built one: the core and the group's row are in the next epoch.
    fn their_commit_wins(node: &Memory, group: &str) {
        App::new(node)
            .core(group, |client, g| {
                g.discard_pending_commit(client)?;
                let msg_id = g.commit_pending_proposals(client)?.msg_id;
                g.confirm_pending_commit(client, &msg_id)?;
                assert!(!g.has_pending_proposals());
                Ok(())
            })
            .unwrap();
        let epoch = App::new(node).epoch(group).unwrap();
        write(node, &format!("UPDATE groups SET epoch = {epoch}"));
        node.frame_done();
    }

    /// A message is queued, then a leave arrives, then this node queues a
    /// commit, which goes past the message; another member's commit wins its
    /// epoch, and this node's is built again in the next. The relay answers
    /// that one with the code `answer`, or the run is cut off before it
    /// answers. The message's id.
    async fn commit_built_again_behind_a_message(
        node: &Memory,
        group: &str,
        peer: &mut Peer,
        answer: Option<&str>,
    ) -> String {
        let msg_id = queue(node, group);
        peer_leaving(node, group);
        let update = pyjson::loads(br#"{"intent": {"type": "update"}}"#, 8).unwrap();
        node.tx(|tx| outbox::enqueue(tx, "commit", Some(group), &update, 0))
            .unwrap();
        step(node).await; // the message waits for the leave's commit
        let run = step(node);
        tokio::pin!(run);
        let mut epochs = Vec::new();
        loop {
            tokio::select! {
                () = &mut run => break,
                frame = next(peer) => {
                    let env = &frame["env"];
                    assert_eq!(env["kind"], "commit", "it goes past the message");
                    epochs.push(env["epoch"].as_u64().unwrap());
                    let mut error = json!({"t": "error", "msg_id": env["msg_id"], "detail": ""});
                    if epochs.len() == 1 {
                        their_commit_wins(node, group);
                        error["code"] = json!("epoch_conflict");
                        error["current_epoch"] = json!(epochs[0] + 1);
                    } else if let Some(code) = answer {
                        error["code"] = json!(code);
                    } else {
                        break; // cut off before the relay's answer
                    }
                    say(peer, &error);
                }
            }
        }
        assert_eq!(epochs, [epochs[0], epochs[0] + 1], "built again");
        msg_id
    }

    /// The outbox run for an hour of the node's clock with a relay that takes
    /// everything: the envelopes sent, in order.
    async fn an_hour(node: &Memory, peer: &mut Peer) -> Vec<Value> {
        let mut sent = Vec::new();
        for _ in 0..60 {
            node.timer.advance(Duration::from_secs(60));
            for _ in 0..4 {
                let ready = NodeSched { node }.next_row().unwrap().is_some();
                if !ready {
                    break;
                }
                let run = step(node);
                tokio::pin!(run);
                loop {
                    tokio::select! {
                        () = &mut run => break,
                        frame = next(peer) => {
                            say(peer, &json!({"t": "accepted", "msg_id": frame["env"]["msg_id"]}));
                            sent.push(frame["env"].clone());
                        }
                    }
                }
            }
        }
        sent
    }

    /// Every row's kind and state, in order.
    fn rows(node: &Memory) -> Vec<String> {
        query(node, "SELECT kind || ':' || state FROM outbox ORDER BY seq")
            .into_iter()
            .map(|r| match &r[0] {
                SqlValue::Text(t) => t.clone(),
                other => panic!("{other:?}"),
            })
            .collect()
    }

    /// The commit went, then the message, in the epoch it made.
    fn both_went(node: &Memory, sent: &[Value], msg_id: &str) {
        assert_eq!(rows(node), ["app:done", "commit:done"], "sent: {sent:?}");
        assert_eq!(sent.len(), 2, "{sent:?}");
        assert_eq!(sent[0]["kind"], "commit");
        assert_eq!(sent[1]["msg_id"], msg_id);
        assert_eq!(
            sent[1]["epoch"].as_u64().unwrap(),
            sent[0]["epoch"].as_u64().unwrap() + 1
        );
    }

    /// This node's commit, built and refused for now, stands behind a message
    /// of its group, which can't be sealed until the commit is through: the
    /// commit goes first, and then the message. Regression: each waited for the
    /// other for good, uncounted, and the group's queue stood still.
    #[tokio::test]
    async fn an_own_commit_refused_for_now_goes_past_the_message_before_it() {
        let (_dir, node, group, mut peer) = connected_to_peer().await;
        let answer = Some("internal");
        let msg_id = commit_built_again_behind_a_message(&node, &group, &mut peer, answer).await;
        let sent = an_hour(&node, &mut peer).await;
        both_went(&node, &sent, &msg_id);
    }

    /// The same when the message would begin with a cadence Update: none is
    /// built while the commit waits. Regression: each try queued one more
    /// Update, and each failed.
    #[tokio::test]
    async fn an_own_commit_goes_past_a_message_whose_update_is_due() {
        let (_dir, node, group, mut peer) = connected_to_peer().await;
        let answer = Some("internal");
        let msg_id = commit_built_again_behind_a_message(&node, &group, &mut peer, answer).await;
        write(&node, "UPDATE groups SET last_own_commit_at = 0");
        let sent = an_hour(&node, &mut peer).await;
        both_went(&node, &sent, &msg_id);
    }

    /// The same after the node was cut off before the relay answered and
    /// started again: the start keeps the commit, which may have been sent.
    #[tokio::test]
    async fn an_own_commit_cut_off_goes_past_the_message_after_a_restart() {
        let (dir, node, group, mut peer) = connected_to_peer().await;
        let msg_id = commit_built_again_behind_a_message(&node, &group, &mut peer, None).await;
        let keys = Arc::clone(&node.keys);
        node.stop().await;
        drop((node, peer));

        let clock = Arc::new(FakeClock::new(Duration::from_hours(482_137)));
        let timer = Arc::new(ManualTimer::new(Arc::clone(&clock)));
        let (transport, mut incoming) =
            MemoryTransport::new(|_| Err(TransportError::Request("none".into())));
        let node = crate::node::test_support::open_at_keys(
            dir.path(),
            clock,
            timer,
            keys,
            Arc::new(transport),
            |_| {},
        )
        .unwrap();
        node.recover();
        let mut peer = incoming_peer(&node, &mut incoming).await;
        let sent = an_hour(&node, &mut peer).await;
        both_went(&node, &sent, &msg_id);
    }

    /// The write that keeps a commit just built fails once: the commit is
    /// built and sent later, and what is queued behind it goes. Regression:
    /// the core kept a commit no row had, so the row failed (`not_built`) and
    /// no message of the group was sealed until the next start.
    #[tokio::test]
    async fn a_commit_whose_row_cant_be_kept_once_holds_nothing_up() {
        let (_dir, node, group, mut peer) = connected_to_peer().await;
        let update = pyjson::loads(br#"{"intent": {"type": "update"}}"#, 8).unwrap();
        node.tx(|tx| outbox::enqueue(tx, "commit", Some(&group), &update, 0))
            .unwrap();
        let msg_id = queue(&node, &group);
        write(
            &node,
            "CREATE TRIGGER full BEFORE UPDATE OF payload ON outbox \
             BEGIN SELECT RAISE(ABORT, 'full'); END",
        );
        step(&node).await;
        write(&node, "DROP TRIGGER full");
        assert_eq!(rows(&node), ["commit:queued", "app:queued"]);

        let sent = an_hour(&node, &mut peer).await;
        assert_eq!(rows(&node), ["commit:done", "app:done"], "sent: {sent:?}");
        assert_eq!(sent.len(), 2, "{sent:?}");
        assert_eq!(sent[1]["msg_id"], msg_id.as_str());
    }

    /// The same with a message queued ahead of the commit no row holds, as
    /// after a commit that went past it: found when the message can't be
    /// sealed, and discarded.
    #[tokio::test]
    async fn a_commit_no_row_holds_keeps_no_message_from_being_sealed() {
        let (_dir, node, group, mut peer) = connected_to_peer().await;
        let msg_id = queue(&node, &group);
        App::new(&node)
            .core(&group, |client, g| g.update(client))
            .unwrap();
        let sent = an_hour(&node, &mut peer).await;
        assert_eq!(rows(&node), ["app:done"], "sent: {sent:?}");
        assert_eq!(sent.len(), 1);
        assert_eq!(sent[0]["msg_id"], msg_id.as_str());
    }

    /// The other way round: another member's commit wins every epoch, so this
    /// node's, which goes past the messages, is built again each time. It
    /// fails after its tries, and the messages go out in their order.
    #[tokio::test]
    async fn a_commit_that_never_wins_doesnt_hold_the_messages_for_good() {
        let (_dir, node, group, mut peer) = connected_to_peer().await;
        let first =
            commit_built_again_behind_a_message(&node, &group, &mut peer, Some("internal")).await;
        let second = queue(&node, &group);
        let (mut lost, mut sent) = (0, Vec::new());
        for _ in 0..60 {
            node.timer.advance(Duration::from_secs(60));
            while (NodeSched { node: &node }).next_row().unwrap().is_some() {
                let run = step(&node);
                tokio::pin!(run);
                loop {
                    tokio::select! {
                        () = &mut run => break,
                        frame = next(&mut peer) => {
                            let env = &frame["env"];
                            if env["kind"] == "application" {
                                sent.push(env["msg_id"].clone());
                                say(&peer, &json!({"t": "accepted", "msg_id": env["msg_id"]}));
                                continue;
                            }
                            lost += 1;
                            App::new(&node)
                                .core(&group, |client, g| g.discard_pending_commit(client))
                                .unwrap();
                            next_epoch(&node, &group);
                            let epoch = App::new(&node).epoch(&group).unwrap();
                            write(&node, &format!("UPDATE groups SET epoch = {epoch}"));
                            node.frame_done();
                            say(&peer, &json!({"t": "error", "msg_id": env["msg_id"], "code": "epoch_conflict", "detail": "", "current_epoch": epoch}));
                        }
                    }
                }
            }
        }
        assert_eq!(rows(&node), ["app:done", "commit:failed", "app:done"]);
        assert_eq!(sent, [json!(first), json!(second)]);
        assert!((1..=20).contains(&lost), "{lost}");
    }

    /// A key update that a message begins with fails for good, as a row of
    /// its own that went past the message: nobody asked for it, so nobody
    /// hears of it, and the message goes out.
    #[tokio::test]
    async fn a_messages_own_key_update_fails_silently() {
        let (_dir, node, group, mut peer) = connected_to_peer().await;
        write(&node, "UPDATE groups SET last_own_commit_at = 0");
        queue(&node, &group);
        let mut refused = 0;
        for _ in 0..60 {
            node.timer.advance(Duration::from_secs(60));
            while (NodeSched { node: &node }).next_row().unwrap().is_some() {
                let run = step(&node);
                tokio::pin!(run);
                loop {
                    tokio::select! {
                        () = &mut run => break,
                        frame = next(&mut peer) => {
                            let id = &frame["env"]["msg_id"];
                            if frame["env"]["kind"] == "commit" {
                                refused += 1;
                                say(&peer, &json!({"t": "error", "msg_id": id, "code": "bad_request", "detail": ""}));
                            } else {
                                say(&peer, &json!({"t": "accepted", "msg_id": id}));
                            }
                        }
                    }
                }
            }
        }
        assert_eq!(refused, 1);
        assert_eq!(rows(&node), ["app:done", "commit:refused"]);
        let told = query(&node, "SELECT data FROM events WHERE type LIKE '%failed'");
        assert!(told.is_empty(), "{told:?}");
    }

    /// The group's next epoch, as a commit that came would lead to it.
    fn next_epoch(node: &Memory, group: &str) {
        App::new(node)
            .core(group, |client, g| {
                let msg_id = g.update(client)?.msg_id;
                g.confirm_pending_commit(client, &msg_id)
            })
            .unwrap();
    }

    /// The outbox sends message `msg_id`, and the relay refuses it as of two
    /// epochs before its own. The epoch it was sealed in.
    async fn refused_two_behind(node: &Memory, peer: &mut Peer, msg_id: &str) -> u64 {
        let relay = async {
            let sent = next(peer).await;
            assert_eq!(sent["env"]["msg_id"], msg_id);
            let epoch = sent["env"]["epoch"].as_u64().unwrap();
            say(
                peer,
                &json!({"t": "error", "msg_id": msg_id, "code": "epoch_conflict", "detail": "", "current_epoch": epoch + 2}),
            );
            epoch
        };
        tokio::join!(step(node), relay).1
    }

    /// A message its sender is too far behind to send waits without its
    /// envelope for the next epoch, the ones after it behind it, and is
    /// sealed again in that one.
    #[tokio::test]
    async fn a_message_behind_its_group_is_sealed_again_in_the_next_epoch() {
        let (_dir, node, group, mut peer) = connected_to_peer().await;
        let ids = [queue(&node, &group), queue(&node, &group)];
        let epoch = refused_two_behind(&node, &mut peer, &ids[0]).await;
        assert_eq!(
            row(&node, &ids[0]),
            [SqlValue::Text("queued".into()), SqlValue::Integer(0)],
            "no envelope kept"
        );
        assert_eq!(NodeSched { node: &node }.next_row().unwrap(), None);
        next_epoch(&node, &group);
        let sent = drained(&node, &mut peer).await;
        let sent: Vec<_> = sent
            .iter()
            .map(|e| (e["msg_id"].as_str().unwrap(), e["epoch"].as_u64().unwrap()))
            .collect();
        assert_eq!(
            sent,
            [(ids[0].as_str(), epoch + 1), (ids[1].as_str(), epoch + 1)]
        );
    }

    /// A relay that refuses every message and delivers no commit: all that
    /// were queued fail within the one limit, in order, and none is kept.
    #[tokio::test]
    async fn the_messages_queued_behind_a_refused_one_fail_with_it() {
        let (_dir, node, group, mut peer) = connected_to_peer().await;
        let ids = [(); 3].map(|()| queue(&node, &group));
        for _ in 1..crate::outbox::MAX_COMMIT_ATTEMPTS {
            refused_two_behind(&node, &mut peer, &ids[0]).await;
            assert_eq!(row(&node, &ids[0])[0], SqlValue::Text("queued".into()));
            node.timer.advance(Duration::from_secs(60));
        }
        for id in &ids {
            assert_eq!(row(&node, id)[0], SqlValue::Text("queued".into()));
            refused_two_behind(&node, &mut peer, id).await;
            assert_eq!(row(&node, id)[0], SqlValue::Text("failed".into()));
        }
        let told = query(
            &node,
            "SELECT json_extract(data, '$.msg_id'), json_extract(data, '$.code') \
             FROM events WHERE type = 'send_failed' ORDER BY seq",
        );
        let want = ids.map(|id| {
            let code = "attempts_exhausted".to_owned();
            vec![SqlValue::Text(id), SqlValue::Text(code)]
        });
        assert_eq!(told, want);
        // One sent now waits for the commit.
        let later = queue(&node, &group);
        refused_two_behind(&node, &mut peer, &later).await;
        assert_eq!(row(&node, &later)[0], SqlValue::Text("queued".into()));
        next_epoch(&node, &group);
        assert_eq!(drained(&node, &mut peer).await.len(), 1);
        assert_eq!(row(&node, &later)[0], SqlValue::Text("done".into()));
    }

    /// The run that drops a refused envelope stops before it seals another:
    /// the store has dropped it too.
    #[tokio::test]
    async fn a_refused_envelope_is_never_sent_again() {
        let (_dir, node, group, mut peer) = connected_to_peer().await;
        let msg_id = queue(&node, &group);
        let never_sent = || {
            let sql = "SELECT seq FROM outbox WHERE kind = 'app' ORDER BY seq DESC LIMIT 1";
            let found = node.stored(|tx| tx.query(sql, &[])).unwrap();
            let SqlValue::Integer(seq) = found[0][0] else {
                panic!("{found:?}")
            };
            node.stored(|tx| outbox::never_sent(tx, seq)).unwrap()
        };
        assert!(never_sent());
        let relay = async {
            next(&mut peer).await;
            assert!(!never_sent());
            next_epoch(&node, &group);
            write(
                &node,
                "CREATE TRIGGER no_seal BEFORE UPDATE ON outbox \
                 WHEN json_extract(NEW.payload, '$.env') IS NOT NULL \
                 BEGIN SELECT RAISE(ABORT, 'sealed'); END",
            );
            say(
                &peer,
                &json!({"t": "error", "msg_id": msg_id, "code": "epoch_conflict", "detail": "", "current_epoch": 9}),
            );
        };
        tokio::join!(step(&node), relay);
        assert_eq!(
            row(&node, &msg_id),
            [SqlValue::Text("queued".into()), SqlValue::Integer(0)],
            "no envelope kept"
        );
        assert!(!never_sent(), "the relay may have handed it on");
    }

    /// The next epoch came before the relay's answer: the message doesn't
    /// wait for another.
    #[tokio::test]
    async fn a_message_whose_group_moved_on_meanwhile_is_sealed_again_at_once() {
        let (_dir, node, group, mut peer) = connected_to_peer().await;
        let msg_id = queue(&node, &group);
        let relay = async {
            let first = next(&mut peer).await["env"]["epoch"].as_u64().unwrap();
            next_epoch(&node, &group);
            say(
                &peer,
                &json!({"t": "error", "msg_id": msg_id, "code": "epoch_conflict", "detail": "", "current_epoch": first + 2}),
            );
            assert_eq!(next(&mut peer).await["env"]["epoch"], first + 1);
            say(&peer, &json!({"t": "accepted", "msg_id": msg_id}));
        };
        tokio::join!(step(&node), relay);
        assert_eq!(row(&node, &msg_id)[0], SqlValue::Text("done".into()));
    }

    /// A leave that comes while the message waits: this instance may be the
    /// one to commit it, so the message waits for that commit instead.
    #[tokio::test]
    async fn a_leaves_commit_goes_past_a_message_behind_its_group() {
        let (_dir, node, group, mut peer) = connected_to_peer().await;
        let msg_id = queue(&node, &group);
        refused_two_behind(&node, &mut peer, &msg_id).await;
        peer_leaving(&node, &group);
        let mut revoke = node.timer_backoff();
        node.group_timer_step(&mut revoke).await.unwrap();
        // Its next look only finds the leave.
        step(&node).await;
        let sent = drained(&node, &mut peer).await;
        assert_eq!(sent.len(), 2, "{sent:?}");
        assert_eq!(sent[0]["kind"], "commit");
        assert_eq!(sent[1]["msg_id"], msg_id.as_str());
    }

    /// A group that goes out of sync ends the wait, and its message.
    #[tokio::test]
    async fn a_message_behind_its_group_fails_once_the_group_is_out_of_sync() {
        let (_dir, node, group, mut peer) = connected_to_peer().await;
        let msg_id = queue(&node, &group);
        refused_two_behind(&node, &mut peer, &msg_id).await;
        node.out_of_sync(&group, "commit_rejected", None, Vec::new())
            .unwrap();
        step(&node).await;
        assert_eq!(row(&node, &msg_id)[0], SqlValue::Text("failed".into()));
    }

    /// Another instance of this one's own identity is someone to send to:
    /// only a group this instance is alone in has nobody.
    #[tokio::test]
    async fn another_instance_of_the_same_identity_receives_messages() {
        let (_dir, node, group, mut peer) = connected().await;
        assert_eq!(App::new(&node).alone(&group), Ok(true));
        assert_eq!(core_instance(&node, &group, &node.identity), node.me());
        assert_eq!(App::new(&node).alone(&group), Ok(false));
        let msg_id = queue(&node, &group);
        let sent = drained(&node, &mut peer).await;
        assert_eq!(sent.len(), 1, "{sent:?}");
        assert_eq!(row(&node, &msg_id)[0], SqlValue::Text("done".into()));
    }
}
