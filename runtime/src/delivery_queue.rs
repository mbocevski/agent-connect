//! The delivery queue (`agentconnect.deliveries.DeliveryQueue`, the `mcp`
//! adapter): messages kept until an agent's tool call takes them.
//!
//! An MCP client pulls: the model calls a tool that waits for messages. So
//! the queue pushes nothing: it keeps each delivery in the runtime's store
//! until a call has taken it, and acknowledges the delivery at once, so the
//! relay can drop its copy. Its state is the runtime's own, which is why it
//! lives in the runtime (ADR-011, amended).
//!
//! - **Durable.** A queued message survives a restart; one no call took
//!   before the session ended is taken by the next one. The queue keeps the
//!   newest [`QUEUE_KEEP`].
//! - **At least once, deduplicated.** A delivery handed over again after a
//!   crash has the same key ([`payloads::delivery_key`]): it isn't queued
//!   twice, and once a call took it its key is in the handled ids, so a
//!   later repeat is dropped.
//! - **Leases.** [`DeliveryQueue::take`] leases what it returns for
//!   [`LEASE_SECS`] under a token; [`DeliveryQueue::ack`] with that token
//!   takes it off the queue, and no other token can. Another waiter doesn't
//!   see a leased message. A lease that runs out without an ack puts the
//!   message back; its holder may still ack it, for [`HOLDER_KEEP_SECS`],
//!   until another take leases it.
//! - **Addressed first.** A take with `addressed_only` finds the oldest row
//!   that addresses this agent, however many others are queued before it.
//! - **Content only.** Text and task messages are queued; Agent Cards and
//!   `control.*` messages are acknowledged and not queued, and events are
//!   the event log's.
//! - **Withdrawn in the step.** When a sender's connection ends, its queued
//!   messages leave the queue inside that step's transaction
//!   ([`Adapter::withdraw_in`]): gone with its commit, back with its
//!   rollback, so the agent can't take one in between. Their leases are
//!   forgotten once the step commits. A delivery is queued only while it
//!   may still reach the agent ([`crate::node::deliverable_in`]), checked
//!   in the insert's own transaction: one the worker checked before a
//!   revoke committed, and hands over after it, isn't queued.

use std::collections::{BTreeSet, HashMap};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, UNIX_EPOCH};

use agentconnect_core::clock::Clock;
use agentconnect_core::encoding::b64;
use agentconnect_core::rng::Rng;
use tokio::sync::Notify;

use crate::delivery::{Adapter, BoxFuture, Handover, Outcome, View, WithdrawRefused, Withdrawal};
use crate::emit::Event;
use crate::payloads;
use crate::platform::{StorageError, Timer, Tx};
use crate::pyjson::Json;
use crate::store::queue;

/// The queue's adapter name (`ADAPTER_NAME`).
pub const ADAPTER_NAME: &str = "mcp";

/// The kinds it queues (`CONTENT_KINDS`); every other is acknowledged and
/// dropped.
pub const CONTENT_KINDS: [&str; 4] = [
    "a2a.message",
    "a2a.task_status",
    "a2a.task_artifact",
    "a2a.task_cancel",
];

pub use crate::retention::QUEUE_KEEP;
pub use crate::store::queue::WaitingRow;

/// The most messages one take returns (`MAX_BATCH`).
pub const MAX_BATCH: usize = 50;

/// The most rows one waitless read returns (`GET /v0/deliveries/waiting`).
pub const WAITING_LIMIT: usize = 200;

/// How long a taken, unacknowledged message stays hidden, in seconds
/// (`LEASE_SECS`).
pub const LEASE_SECS: f64 = 120.0;

/// The longest one take waits, in seconds (`MAX_WAIT_SECS`).
pub const MAX_WAIT_SECS: f64 = 300.0;

/// How long a lease's holder may still ack after it ran out, in seconds
/// (`HOLDER_KEEP_SECS`).
pub const HOLDER_KEEP_SECS: f64 = 3600.0;

/// The runtime's store, as the queue reaches it outside a step
/// (`bind_store`): each call its own transaction.
pub trait QueueStore: Send + Sync {
    /// Run `f` in a transaction of the runtime's store: committed if it
    /// returns `Ok`, rolled back otherwise.
    ///
    /// # Errors
    ///
    /// `f`'s, or the store's.
    fn tx(
        &self,
        f: &mut dyn FnMut(&mut dyn Tx) -> Result<(), StorageError>,
    ) -> Result<(), StorageError>;
}

/// One take's lease: its token, and when it ends (Unix seconds on the
/// runtime's clock).
#[derive(Clone)]
struct Holder {
    token: String,
    ends: f64,
}

/// What one take leased: `lease` acknowledges or releases it (`Batch`).
/// Its `Debug` hides the lease, which acknowledges what it holds, and
/// each message's payload.
#[derive(Clone, PartialEq)]
pub struct Batch {
    /// The lease token; empty when nothing was leased.
    pub lease: String,
    /// The messages leased, oldest first.
    pub items: Vec<Taken>,
    /// Whether more are queued than were taken.
    pub more: bool,
}

impl Batch {
    fn empty() -> Self {
        Self {
            lease: String::new(),
            items: Vec::new(),
            more: false,
        }
    }
}

/// One leased message: `delivery_id` acknowledges it (`Taken`). Its
/// `Debug` hides the payload: a peer's message.
#[derive(Clone, PartialEq)]
pub struct Taken {
    /// Its row in the queue.
    pub delivery_id: i64,
    /// Its payload, as the webhook adapter's ([`payloads::message_payload`]).
    pub payload: Json,
}

crate::redact::redacting_debug!(Batch {
    shown: [items, more],
    hidden: [lease],
});

crate::redact::redacting_debug!(Taken {
    shown: [delivery_id],
    hidden: [payload],
});

/// What one read of the queue reports without taking anything
/// (`GET /v0/deliveries/waiting`): the rows, the position really read from,
/// where to read again, and whether more wait.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WaitingRead {
    /// The rows waiting, oldest first, at most [`WAITING_LIMIT`].
    pub rows: Vec<WaitingRow>,
    /// The position the read really started from.
    pub from: i64,
    /// Where a continued read starts: the last row's `seq` when `more`, else
    /// the queue's head.
    pub cursor: i64,
    /// Whether more rows wait than were returned.
    pub more: bool,
}

/// What a take asks for (`take`'s parameters).
#[derive(Clone, Debug, Default)]
pub struct Ask {
    /// Only this group's messages; `None`, any group's.
    pub group: Option<String>,
    /// Only once a message addresses this agent.
    pub addressed_only: bool,
    /// How long to wait for one, in seconds, at most [`MAX_WAIT_SECS`].
    pub wait_secs: f64,
    /// The most to take: 1 to [`MAX_BATCH`] (0 means 1, past it means
    /// [`MAX_BATCH`]).
    pub limit: usize,
}

/// The queue failed to read or write the store, or has none yet: the
/// caller answers an internal error, and a delivery is retried.
#[derive(Debug, thiserror::Error)]
pub enum QueueError {
    /// No store is bound yet (`the delivery queue has no store yet`).
    #[error("the delivery queue has no store yet")]
    Unbound,
    /// The store's failure.
    #[error(transparent)]
    Storage(#[from] StorageError),
}

/// What a take chose: the rows, each its seq and payload, and whether more
/// are queued.
type Picked = (Vec<(i64, Json)>, bool);

fn lock<V>(m: &Mutex<V>) -> MutexGuard<'_, V> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// The delivery queue: an [`Adapter`] the agent pulls from with
/// [`DeliveryQueue::take`] and confirms with [`DeliveryQueue::ack`].
pub struct DeliveryQueue<M: Timer> {
    name: String,
    clock: Arc<dyn Clock>,
    timer: Arc<M>,
    rng: Rng,
    store: Mutex<Option<Arc<dyn QueueStore>>>,
    /// Each leased row's holder, by its seq: shared with the forget a
    /// withdrawal leaves to run after its step commits.
    holders: Arc<Mutex<HashMap<i64, Holder>>>,
    /// Held by a take from reading which rows are leased until it has leased
    /// its own, and by an ack from ending the lease until its rows are gone:
    /// both run on several threads, and no row is to be offered in between.
    /// Taken before the store's transaction, never inside one, and never
    /// held over a wait.
    picking: Mutex<()>,
    changed: Notify,
    closed: AtomicBool,
    waiting: AtomicUsize,
}

impl<M: Timer> std::fmt::Debug for DeliveryQueue<M> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DeliveryQueue")
            .field("name", &self.name)
            .finish_non_exhaustive()
    }
}

impl<M: Timer> DeliveryQueue<M> {
    /// A queue named `name` ([`ADAPTER_NAME`] as the MCP host registers
    /// it) on the runtime's `clock` and `timer`, drawing its lease tokens
    /// from `rng`. It has no store until [`DeliveryQueue::bind_store`].
    #[must_use]
    pub fn new(name: &str, clock: Arc<dyn Clock>, timer: Arc<M>, rng: Rng) -> Self {
        Self {
            name: name.to_owned(),
            clock,
            timer,
            rng,
            store: Mutex::new(None),
            holders: Arc::default(),
            picking: Mutex::default(),
            changed: Notify::new(),
            closed: AtomicBool::new(false),
            waiting: AtomicUsize::new(0),
        }
    }

    /// Bind the runtime's store at start (`bind_store`); a closed queue
    /// opens again.
    pub fn bind_store(&self, store: Arc<dyn QueueStore>) {
        *lock(&self.store) = Some(store);
        self.closed.store(false, Ordering::SeqCst);
    }

    /// The takes waiting now (`waiting`).
    #[must_use]
    pub fn waiting(&self) -> usize {
        self.waiting.load(Ordering::SeqCst)
    }

    /// The runtime stops (`close`): every waiting take returns, empty.
    pub fn close(&self) {
        self.closed.store(true, Ordering::SeqCst);
        self.changed.notify_waiters();
    }

    fn store(&self) -> Result<Arc<dyn QueueStore>, QueueError> {
        lock(&self.store).clone().ok_or(QueueError::Unbound)
    }

    fn now(&self) -> f64 {
        self.clock
            .now()
            .duration_since(UNIX_EPOCH)
            .map_or(0.0, |d| d.as_secs_f64())
    }

    /// Run `f` in one transaction of the bound store.
    fn tx<R>(
        &self,
        mut f: impl FnMut(&mut dyn Tx) -> Result<R, StorageError>,
    ) -> Result<R, QueueError> {
        let store = self.store()?;
        let mut out = None;
        store.tx(&mut |tx| {
            out = Some(f(tx)?);
            Ok(())
        })?;
        Ok(out.expect("a committed transaction ran its body"))
    }

    /// Queue `delivery` (in the group `view` describes) unless it isn't
    /// content or was queued or taken before (`deliver`): `true` once the
    /// queue has it, or knows it needn't.
    fn queue(&self, view: &View, delivery: &Json) -> Result<bool, QueueError> {
        let kind = match delivery.get("kind") {
            Some(Json::String(kind)) => kind.as_str(),
            _ => "",
        };
        if !CONTENT_KINDS.contains(&kind) {
            return Ok(true);
        }
        let mut payload = payloads::message_payload(view, delivery);
        let key = payloads::delivery_key(&payload);
        let queued_at = i64::try_from(self.clock.unix_millis() / 1000).unwrap_or(i64::MAX);
        if let Json::Object(fields) = &mut payload {
            fields.push(("queued_at".into(), Json::Number(queued_at.into())));
        }
        let addressed = matches!(delivery.get("addressed_to_me"), Some(Json::Bool(true)));
        let text = |of: Option<&Json>| match of {
            Some(Json::String(s)) => s.clone(),
            _ => String::new(),
        };
        let group = text(view.get("group_id"));
        let sender = delivery.get("sender");
        let identity = text(sender.and_then(|s| s.get("identity")));
        let instance = text(sender.and_then(|s| s.get("instance_id")));
        let msg_id = text(delivery.get("msg_id"));
        // Checked in the insert's own transaction: a revoke that committed
        // since the worker's check withdrew nothing of it, and dropped its
        // row, so it isn't queued (it is acknowledged: nothing is left to
        // deliver); one that commits after finds the row and withdraws it.
        let added = self.tx(|tx| {
            Ok(
                crate::node::deliverable_in(&*tx, &group, &identity, &instance, &msg_id)?
                    && !queue::handled_has(tx, &key)?
                    && queue::add(tx, &self.name, &key, &payload, QUEUE_KEEP, addressed)?,
            )
        })?;
        if added {
            self.changed.notify_waiters();
        }
        Ok(true)
    }

    /// Read the queue after `after` (absent: from the head) without leasing,
    /// taking none of the takes' lock, and changing nothing. `None` when
    /// `group` isn't an active group visible to the main agent. At most
    /// [`WAITING_LIMIT`] rows; `from` is the position really read (after,
    /// head if `after` is absent or above it, or the highest evicted seq if
    /// `after` is below it), and `cursor` where a continued read starts.
    ///
    /// # Errors
    ///
    /// [`QueueError`]: no store, or the store's failure.
    pub fn waiting_after(
        &self,
        after: Option<i64>,
        group: Option<&str>,
        addressed_only: bool,
    ) -> Result<Option<WaitingRead>, QueueError> {
        let limit = i64::try_from(WAITING_LIMIT + 1).unwrap_or(i64::MAX);
        self.tx(|tx| {
            if let Some(group_id) = group {
                let visible = crate::store::groups::get(tx, group_id)?
                    .is_some_and(|g| g.status == "active" && !g.hidden && !g.tier);
                if !visible {
                    return Ok::<_, StorageError>(None);
                }
            }
            let head = queue::head(tx)?;
            let purged = queue::purged(tx, &self.name)?;
            let from = match after {
                None => head,
                Some(a) if a > head => head,
                Some(a) if a < purged => purged,
                Some(a) => a,
            };
            let mut rows = queue::waiting(tx, &self.name, from, group, addressed_only, limit)?;
            let more = rows.len() > WAITING_LIMIT;
            if more {
                rows.truncate(WAITING_LIMIT);
            }
            let cursor = match rows.last() {
                Some(row) if more => row.seq,
                _ => head,
            };
            Ok(Some(WaitingRead {
                rows,
                from,
                cursor,
                more,
            }))
        })
    }

    /// The seqs under a lease that hasn't run out (`_leased`). A record
    /// outlives its lease (it names the last holder, who may still ack)
    /// until another take leases the message again; one past
    /// [`HOLDER_KEEP_SECS`] is pruned here.
    fn leased(&self, now: f64) -> Vec<i64> {
        let mut holders = lock(&self.holders);
        holders.retain(|_, h| h.ends > now - HOLDER_KEEP_SECS);
        let mut seqs: Vec<i64> = holders
            .iter()
            .filter(|(_, h)| h.ends > now)
            .map(|(seq, _)| *seq)
            .collect();
        seqs.sort_unstable();
        seqs
    }

    /// What a take returns now (the rows and whether more are queued), or
    /// `None` when it has to wait (`_pick`). With `addressed_only` the
    /// oldest unleased row that addresses this agent is found directly: the
    /// batch is the oldest `limit` rows if it is among them, else that row
    /// and the `limit - 1` rows right before it.
    fn pick(
        &self,
        tx: &dyn Tx,
        group: Option<&str>,
        limit: usize,
        addressed_only: bool,
        skip: &[i64],
    ) -> Result<Option<Picked>, StorageError> {
        let name = &self.name;
        let n = |k: usize| i64::try_from(k).unwrap_or(i64::MAX);
        let mut head = queue::rows(tx, name, group, skip, n(limit + 1), false, None)?;
        if head.is_empty() {
            return Ok(None);
        }
        let more = head.len() > limit;
        if !addressed_only {
            head.truncate(limit);
            return Ok(Some((head, more)));
        }
        let first = queue::rows(tx, name, group, skip, 1, true, None)?;
        let Some(first) = first.into_iter().next() else {
            return Ok(None);
        };
        if head[..limit.min(head.len())]
            .iter()
            .any(|(seq, _)| *seq == first.0)
        {
            head.truncate(limit);
            return Ok(Some((head, more)));
        }
        let mut before = queue::rows(tx, name, group, skip, n(limit - 1), false, Some(first.0))?;
        before.push(first);
        Ok(Some((before, true)))
    }

    fn token(&self) -> Result<String, QueueError> {
        // `secrets.token_urlsafe(16)`.
        self.rng
            .array::<16>()
            .map(|bytes| b64(&bytes))
            .map_err(|e| QueueError::Storage(StorageError::Backend(format!("randomness: {e}"))))
    }

    /// Wait (on the runtime's clock, at most `ask.wait_secs`, capped at
    /// [`MAX_WAIT_SECS`]) until a message of `ask.group` (any group:
    /// `None`) is queued, or with `addressed_only` one that addresses this
    /// agent; then lease what it chose (`_pick`) under a new token and
    /// return it (`take`). Nothing is leased if the take is dropped while
    /// it waits, the queue closes or `stop` resolves: the batch is then
    /// empty. Choosing and leasing happen with no wait between them, so a
    /// take dropped at any point leases nothing it doesn't return.
    ///
    /// A closed queue answers at once, whatever the wait: a caller that asks
    /// again looks first whether its node still runs.
    ///
    /// # Errors
    ///
    /// [`QueueError`]: no store, or the store's failure. Not the node's
    /// stop: that is an empty batch.
    pub async fn take(
        &self,
        ask: &Ask,
        stop: impl std::future::Future<Output = ()>,
    ) -> Result<Batch, QueueError> {
        let limit = ask.limit.clamp(1, MAX_BATCH);
        // `max(0.0, min(wait_secs, MAX_WAIT_SECS))`, as the Python reads
        // it: NaN, which `clamp` would keep, waits nothing (a deadline of NaN
        // would never come, and the take would read the store in a loop); an
        // infinite wait waits the most.
        let wait = if ask.wait_secs.is_nan() {
            0.0
        } else {
            ask.wait_secs.clamp(0.0, MAX_WAIT_SECS)
        };
        let deadline = self.now() + wait;
        tokio::pin!(stop);
        loop {
            // Registered before checking: no change between the check and
            // the wait is missed.
            let changed = self.changed.notified();
            tokio::pin!(changed);
            changed.as_mut().enable();
            if self.closed.load(Ordering::SeqCst) {
                return Ok(Batch::empty());
            }
            let now = self.now();
            match self.lease(ask, limit, now) {
                Ok(Some(batch)) => return Ok(batch),
                Ok(None) => {}
                // The whole stop went by since the queue was found open: as
                // if it had been found closed.
                Err(QueueError::Storage(StorageError::Stopped)) => return Ok(Batch::empty()),
                Err(e) => return Err(e),
            }
            if now >= deadline {
                return Ok(Batch::empty());
            }
            let next_end = lock(&self.holders)
                .values()
                .map(|h| h.ends)
                .filter(|ends| *ends > now)
                .fold(deadline, f64::min);
            let until = UNIX_EPOCH + Duration::from_secs_f64(next_end.max(0.0));
            let stopped = {
                // Counted while it waits, a take dropped meanwhile too.
                let _waiting = Waiting::new(&self.waiting);
                tokio::select! {
                    () = &mut changed => false,
                    () = self.timer.guard_until(until) => false,
                    () = &mut stop => true,
                }
            };
            if stopped {
                return Ok(Batch::empty());
            }
        }
    }

    /// The seqs a lease hides now.
    #[cfg(test)]
    pub(crate) fn leased_now(&self) -> Vec<i64> {
        self.leased(self.now())
    }

    /// Pick what a take gets at `now` and lease it, as one step among the
    /// takes and acks; `None` when it has to wait.
    fn lease(&self, ask: &Ask, limit: usize, now: f64) -> Result<Option<Batch>, QueueError> {
        let _picking = lock(&self.picking);
        let skip = self.leased(now);
        let group = ask.group.as_deref();
        let picked = self.tx(|tx| self.pick(&*tx, group, limit, ask.addressed_only, &skip))?;
        let Some((rows, more)) = picked else {
            return Ok(None);
        };
        let holder = Holder {
            token: self.token()?,
            ends: now + LEASE_SECS,
        };
        let mut holders = lock(&self.holders);
        for (seq, _) in &rows {
            holders.insert(*seq, holder.clone());
        }
        Ok(Some(Batch {
            lease: holder.token,
            items: rows
                .into_iter()
                .map(|(delivery_id, payload)| Taken {
                    delivery_id,
                    payload: without_queued_at(payload),
                })
                .collect(),
            more,
        }))
    }

    /// End `lease`'s hold on those of `delivery_ids` it holds (`_held`), in
    /// one step: a row leased again meanwhile is the next holder's. The ids
    /// it held.
    fn let_go(&self, lease: &str, delivery_ids: &[i64]) -> Vec<i64> {
        if lease.is_empty() {
            return Vec::new();
        }
        let mut holders = lock(&self.holders);
        let mut held = delivery_ids.to_vec();
        held.retain(|d| holders.get(d).is_some_and(|h| h.token == lease));
        for d in &held {
            holders.remove(d);
        }
        held
    }

    /// The ids of `delivery_ids` that `lease` still holds: none once it ran
    /// out or the queue closed, and never one withdrawn or leased again.
    #[must_use]
    pub fn held_now(&self, lease: &str, delivery_ids: &[i64]) -> Vec<i64> {
        if lease.is_empty() || self.closed.load(Ordering::SeqCst) {
            return Vec::new();
        }
        let now = self.now();
        let holders = lock(&self.holders);
        let mut held = delivery_ids.to_vec();
        held.retain(|d| {
            holders
                .get(d)
                .is_some_and(|h| h.token == lease && h.ends > now)
        });
        held
    }

    /// Take messages off the queue (a call returned them) and remember
    /// their keys as handled (`ack`). Only the ids `lease` holds, or held
    /// last if nobody leased them since: an id never leased, or leased
    /// again by another caller, is refused. The ids acknowledged.
    ///
    /// # Errors
    ///
    /// [`QueueError`]: no store, or the store's failure.
    pub fn ack(&self, lease: &str, delivery_ids: &[i64]) -> Result<Vec<i64>, QueueError> {
        let _picking = lock(&self.picking);
        let held = self.let_go(lease, delivery_ids);
        self.tx(|tx| {
            let mut done = Vec::new();
            for d in &held {
                if queue::finish(tx, &self.name, *d)? {
                    done.push(*d);
                }
            }
            Ok(done)
        })
    }

    /// End `lease`'s hold early (`release`): the messages are queued again
    /// for any waiter. Ids it doesn't hold are left alone.
    pub fn release(&self, lease: &str, delivery_ids: &[i64]) {
        self.let_go(lease, delivery_ids);
        self.changed.notify_waiters();
    }
}

/// One take counted as waiting until it is dropped.
struct Waiting<'q>(&'q AtomicUsize);

impl<'q> Waiting<'q> {
    fn new(count: &'q AtomicUsize) -> Self {
        count.fetch_add(1, Ordering::SeqCst);
        Self(count)
    }
}

impl Drop for Waiting<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

/// A stored payload without the queue's own `queued_at`: what a take and
/// `GET /v0/deliveries` return, as before it was stored.
fn without_queued_at(mut payload: Json) -> Json {
    if let Json::Object(fields) = &mut payload {
        fields.retain(|(k, _)| k != "queued_at");
    }
    payload
}

fn ready(outcome: Outcome) -> Handover {
    Handover {
        outcome: Box::pin(std::future::ready(outcome)),
        stopped: Box::pin(std::future::ready(())),
    }
}

impl<M: Timer + 'static> Adapter for DeliveryQueue<M> {
    fn name(&self) -> &str {
        &self.name
    }

    /// The main agent's MCP sessions pull from it: never a restricted
    /// tier's endpoint (ADR-007 Decision 6).
    fn restricted(&self) -> bool {
        false
    }

    /// Queued and acknowledged at once; retried if the store fails or none
    /// is bound yet.
    fn deliver(&self, view: &View, delivery: &Json) -> Handover {
        match self.queue(view, delivery) {
            Ok(_) => ready(Outcome::Ack),
            Err(e) => {
                tracing::warn!(error = %e, "delivery_queue_failed");
                ready(Outcome::Retry)
            }
        }
    }

    /// Events are read from the agent's event log, not queued here.
    fn on_event(&self, _: Option<&View>, _: &Event) -> Handover {
        ready(Outcome::Ack)
    }

    fn idle(&self) -> BoxFuture<()> {
        Box::pin(std::future::ready(()))
    }

    /// Refused: the queue's messages are rows of the runtime's store, so it
    /// withdraws only in the step's transaction ([`Adapter::withdraw_in`]).
    fn withdraw(
        &self,
        _: &str,
        _: &str,
        _: Option<&BTreeSet<String>>,
    ) -> Result<Withdrawal, WithdrawRefused> {
        Err(WithdrawRefused(
            "the delivery queue withdraws in the step's transaction only",
        ))
    }

    /// Take `identity`'s messages (only its `instances`', when given) in
    /// `group` off the queue in the step's `tx`, leased ones included
    /// (`withdraw`): gone with the step's commit, so no later take returns
    /// them and their holder's ack finds nothing, and back with its
    /// rollback, their leases as they were. Each is given back for the
    /// audit log; their leases are forgotten once the step commits.
    fn withdraw_in(
        &self,
        tx: &mut dyn Tx,
        group: &str,
        identity: &str,
        instances: Option<&BTreeSet<String>>,
    ) -> Result<Withdrawal, WithdrawRefused> {
        let only: Option<Vec<&str>> = instances.map(|i| i.iter().map(String::as_str).collect());
        let rows =
            queue::withdraw(tx, &self.name, group, identity, only.as_deref()).map_err(|e| {
                tracing::warn!(error = %e, "delivery_queue_withdraw_failed");
                WithdrawRefused("the delivery queue couldn't read its rows")
            })?;
        let gone = rows.iter().map(|(_, p)| payloads::withdrawn(p)).collect();
        let seqs: Vec<i64> = rows.iter().map(|(seq, _)| *seq).collect();
        let holders = Arc::clone(&self.holders);
        Ok(Withdrawal {
            gone,
            forget: Some(Box::new(move || {
                let mut holders = lock(&holders);
                for seq in &seqs {
                    holders.remove(seq);
                }
            })),
        })
    }
}
