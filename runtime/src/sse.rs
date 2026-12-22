//! The SSE hub (`agentconnect.sse.SseAdapter`, the `sse` adapter, and the
//! restricted tier's `restricted-sse`): what stands behind `GET /v0/events`
//! as an event stream.
//!
//! Every message and event it is handed goes into a durable feed in the
//! runtime's store, one per audience; a feed item's `seq` is the stream's
//! event id. A consumer subscribes, resuming after an id it was given
//! (`Last-Event-ID`), and gets the feed's items after it first, then each
//! new one. Its state is the runtime's own, which is why it lives in the
//! runtime (ADR-011, amended).
//!
//! - **At least once.** A message whose group no subscriber listens to is
//!   retried ([`Outcome::Retry`]): it waits in the runtime's inbound queue,
//!   and nothing is lost while nobody listens. With a listener it is
//!   appended to the feed and acknowledged; a consumer that dies before
//!   handling it resumes and gets it again. Events are appended either way.
//!   A message is appended only while it may still reach the agent
//!   ([`crate::node::deliverable_in`]), checked in the append's own
//!   transaction: one the worker checked before a revoke committed, and
//!   hands over after it, is acknowledged and not streamed.
//! - **Deduplicated.** A message or event handed over again after a crash
//!   has the same key (its `msg_id` or `event_id`), and is in the feed
//!   once.
//! - **Bounded.** The feed keeps the newest [`FEED_KEEP`] items, and items
//!   older than its retention are purged (before each append and
//!   subscription, and on a timer). A consumer that resumes from before the
//!   purged items gets [`GAP_EVENT`] first. One that reads too slowly for
//!   its queue is dropped ([`Subscription::overflowed`]), and resumes.
//! - **Withdrawn in the step.** When a sender's connection ends, its items
//!   leave the feed inside that step's transaction, and leave what the
//!   subscribers haven't read at once ([`Adapter::withdraw_in`]): gone with
//!   its commit, back with its rollback, so no consumer reads one in
//!   between.
//!
//! The hub is the stream's only writer: an append and its fan-out, and a
//! subscription's replay and its registration, run under one lock, so an
//! item reaches a subscriber either in its replay or live, once. That lock
//! is taken before the store's; a withdrawal, which runs with the store's
//! transaction open, never takes it.

use std::collections::{BTreeSet, VecDeque};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, UNIX_EPOCH};

use agentconnect_core::clock::Clock;
use tokio::sync::Notify;

use crate::delivery::{Adapter, BoxFuture, Handover, Outcome, View, WithdrawRefused, Withdrawal};
use crate::delivery_queue::QueueStore;
use crate::emit::Event;
use crate::payloads;
use crate::platform::{StorageError, Tx};
use crate::pyjson::Json;
use crate::store::queue::{self, Audience};

/// The main agent's hub (`SseAdapter.name`).
pub const ADAPTER_NAME: &str = "sse";

/// The restricted tier's hub, on a feed of its own (ADR-007 Decision 6).
pub const RESTRICTED_NAME: &str = "restricted-sse";

/// Feed items kept, the newest (`FEED_KEEP`); also the most a replay
/// gives.
pub const FEED_KEEP: i64 = 10_000;

/// Live items a subscriber may have unread before it is dropped
/// (`SUBSCRIBER_QUEUE`).
pub const SUBSCRIBER_QUEUE: usize = 1024;

/// The event a consumer that resumed from before the purged items gets
/// first (`GAP_EVENT`).
pub const GAP_EVENT: &str = "sse_gap";

/// The longest the purge timer waits (`MAX_PURGE_INTERVAL`).
pub const MAX_PURGE_INTERVAL: Duration = Duration::from_secs(60);

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// One item of the stream: a feed item, or the gap (`Item`). Its `Debug`
/// hides the payload: a peer's message.
#[derive(Clone, PartialEq)]
pub struct Item {
    /// Its feed `seq`, the stream's event id.
    pub seq: i64,
    /// Its group, if any.
    pub group_id: Option<String>,
    /// What the consumer gets, as the webhook adapter's payload.
    pub payload: Json,
}

impl Item {
    /// The item as one event-stream frame (`Item.frame`): its id, its
    /// event, and its payload as compact JSON with sorted keys on one
    /// `data:` line (non-ASCII escaped, so no line break can split it).
    #[must_use]
    pub fn frame(&self) -> Vec<u8> {
        let event = match self.payload.get("event") {
            Some(Json::String(e)) => e.as_str(),
            _ => "",
        };
        let data = crate::trust::canonical(&self.payload);
        format!(
            "id: {}
event: {event}
data: {data}

",
            self.seq
        )
        .into_bytes()
    }
}

crate::redact::redacting_debug!(Item {
    shown: [seq, group_id],
    hidden: [payload],
});

/// One connected consumer (`Subscription`): its replay first, then the live
/// items, until it reads too slowly and is dropped.
pub struct Subscription {
    group: Option<String>,
    /// The most items it may have unread before a live one drops it.
    cap: usize,
    unread: Mutex<VecDeque<Item>>,
    overflowed: AtomicBool,
    /// Wakes its reader: an item queued or put back, or it overflowed.
    ready: Notify,
}

impl std::fmt::Debug for Subscription {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Subscription")
            .field("group", &self.group)
            .field("overflowed", &self.overflowed())
            .finish_non_exhaustive()
    }
}

impl Subscription {
    /// Whether it wants `item`: every group's, or its group's.
    fn wants(&self, item: &Item) -> bool {
        self.group.is_none() || item.group_id == self.group
    }

    /// Queue `item` live: `false`, queueing nothing, when it already has
    /// its cap unread.
    fn push(&self, item: Item) -> bool {
        let mut unread = lock(&self.unread);
        if unread.len() >= self.cap {
            return false;
        }
        unread.push_back(item);
        drop(unread);
        self.ready.notify_one();
        true
    }

    /// Take its unread items whose `seq` is in `gone`, in order.
    fn take_out(&self, gone: &BTreeSet<i64>) -> Vec<Item> {
        let mut unread = lock(&self.unread);
        let (out, kept): (Vec<Item>, Vec<Item>) =
            unread.drain(..).partition(|i| gone.contains(&i.seq));
        unread.extend(kept);
        out
    }

    /// Put `items` back where they were, by `seq`.
    fn put_back(&self, items: Vec<Item>) {
        let mut unread = lock(&self.unread);
        for item in items {
            let at = unread.partition_point(|i| i.seq < item.seq);
            unread.insert(at, item);
        }
        drop(unread);
        self.ready.notify_one();
    }

    /// Its next unread item, waiting for one; `None` once it overflowed
    /// and has nothing left unread (its consumer resumes with the last id
    /// it handled).
    pub async fn next(&self) -> Option<Item> {
        loop {
            let ready = self.ready.notified();
            if let Some(item) = lock(&self.unread).pop_front() {
                return Some(item);
            }
            if self.overflowed() {
                return None;
            }
            ready.await;
        }
    }

    /// Its group, or `None` for every group's.
    #[must_use]
    pub fn group(&self) -> Option<&str> {
        self.group.as_deref()
    }

    /// Take everything it has unread, oldest first.
    pub fn drain(&self) -> Vec<Item> {
        lock(&self.unread).drain(..).collect()
    }

    /// What it has unread, oldest first, left unread.
    #[cfg(test)]
    pub(crate) fn peek(&self) -> Vec<Item> {
        lock(&self.unread).iter().cloned().collect()
    }

    /// The `seq` of each item it has unread, oldest first.
    #[must_use]
    pub fn unread(&self) -> Vec<i64> {
        lock(&self.unread).iter().map(|i| i.seq).collect()
    }

    /// It read too slowly and was dropped: it gets nothing more, and its
    /// consumer resumes with the last id it handled.
    #[must_use]
    pub fn overflowed(&self) -> bool {
        self.overflowed.load(Ordering::SeqCst)
    }
}

/// The hub (`SseAdapter`) over one audience's feed.
pub struct SseHub {
    name: &'static str,
    audience: Audience,
    /// Seconds the feed keeps an item (`[sse] retention_secs`).
    retention: i64,
    clock: Arc<dyn Clock>,
    store: Mutex<Option<Arc<dyn QueueStore>>>,
    /// Held across an append and its fan-out, and a replay and its
    /// registration: taken before the store's transaction.
    writer: Mutex<()>,
    subs: Arc<Mutex<Vec<Arc<Subscription>>>>,
    subscriber_queue: usize,
}

impl std::fmt::Debug for SseHub {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SseHub")
            .field("name", &self.name)
            .finish_non_exhaustive()
    }
}

impl SseHub {
    /// The main agent's hub, or the restricted tier's (`restricted`), on
    /// the runtime's `clock`, keeping items `retention` seconds. It has no
    /// store until [`SseHub::bind_store`].
    #[must_use]
    pub fn new(restricted: bool, clock: Arc<dyn Clock>, retention: i64) -> Self {
        let (name, audience) = if restricted {
            (RESTRICTED_NAME, Audience::Restricted)
        } else {
            (ADAPTER_NAME, Audience::Agent)
        };
        Self {
            name,
            audience,
            retention,
            clock,
            store: Mutex::new(None),
            writer: Mutex::new(()),
            subs: Arc::default(),
            subscriber_queue: SUBSCRIBER_QUEUE,
        }
    }

    /// The same hub with `n` live items a subscriber may have unread, in
    /// place of [`SUBSCRIBER_QUEUE`] (a test's small queue).
    #[must_use]
    pub fn with_subscriber_queue(mut self, n: usize) -> Self {
        self.subscriber_queue = n;
        self
    }

    /// Bind the runtime's store at start (`bind_store`).
    pub fn bind_store(&self, store: Arc<dyn QueueStore>) {
        *lock(&self.store) = Some(store);
    }

    /// How often the purge timer runs: the retention, at most
    /// [`MAX_PURGE_INTERVAL`].
    #[must_use]
    pub fn purge_interval(&self) -> Duration {
        let retention = Duration::from_secs(u64::try_from(self.retention).unwrap_or(0));
        retention.min(MAX_PURGE_INTERVAL)
    }

    /// Unix seconds on the runtime's clock (`unix_seconds`).
    fn now(&self) -> i64 {
        self.clock
            .now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
    }

    /// Run `f` in one transaction of the bound store.
    fn tx<R>(
        &self,
        mut f: impl FnMut(&mut dyn Tx) -> Result<R, StorageError>,
    ) -> Result<R, StorageError> {
        let store = lock(&self.store)
            .clone()
            .ok_or_else(|| StorageError::Backend("the SSE hub has no store".into()))?;
        let mut out = None;
        store.tx(&mut |tx| {
            out = Some(f(tx)?);
            Ok(())
        })?;
        Ok(out.expect("a committed transaction ran its body"))
    }

    /// Delete the feed's items older than the retention (`purge`): how many
    /// went.
    ///
    /// # Errors
    ///
    /// The store's, or [`StorageError::Backend`] with no store bound.
    pub fn purge(&self) -> Result<i64, StorageError> {
        let before = self.now() - self.retention;
        self.tx(|tx| queue::feed_purge(tx, self.audience, before))
    }

    /// Append `payload` under `key` (purging first), and queue it for the
    /// subscribers that want it, dropping each that has its cap unread
    /// (`_publish`). Nothing when the key is in the feed already, or when
    /// `from` (a delivery's sender, its instance and its `msg_id`) says a
    /// message may no longer reach the agent: checked in the append's own
    /// transaction, so a revoke that committed since the worker's check,
    /// and withdrew nothing of it, leaves nothing to stream.
    fn publish(
        &self,
        key: &str,
        group: Option<&str>,
        payload: Json,
        from: Option<(&str, &str, &str)>,
    ) -> Result<(), StorageError> {
        let _writer = lock(&self.writer);
        let now = self.now();
        let before = now - self.retention;
        let added = self.tx(|tx| {
            queue::feed_purge(tx, self.audience, before)?;
            if let Some((identity, instance, msg_id)) = from {
                let group = group.unwrap_or_default();
                if !crate::node::deliverable_in(&*tx, group, identity, instance, msg_id)? {
                    return Ok(None);
                }
            }
            queue::feed_add(tx, self.audience, key, group, &payload, now, FEED_KEEP)
        })?;
        let Some(seq) = added else {
            return Ok(());
        };
        let item = Item {
            seq,
            group_id: group.map(str::to_owned),
            payload,
        };
        lock(&self.subs).retain(|sub| {
            if !sub.wants(&item) || sub.push(item.clone()) {
                return true;
            }
            // Too slow: dropped. It resumes with the last id it handled.
            sub.overflowed.store(true, Ordering::SeqCst);
            sub.ready.notify_one();
            false
        });
        Ok(())
    }

    /// Whether a subscriber listens to `group`'s items (`has_listener`).
    #[must_use]
    pub fn has_listener(&self, group: &str) -> bool {
        lock(&self.subs)
            .iter()
            .any(|s| s.group.as_deref().is_none_or(|g| g == group))
    }

    /// Register a consumer of `group`'s items (every group's for `None`),
    /// its unread queue holding the replay after `last_event_id` first, the
    /// gap ahead of it when it resumes from before the purged items
    /// (`subscribe`). No id, or one that isn't a number, starts live.
    ///
    /// # Errors
    ///
    /// The store's, or [`StorageError::Backend`] with no store bound.
    pub fn subscribe(
        &self,
        group: Option<&str>,
        last_event_id: Option<&str>,
    ) -> Result<Arc<Subscription>, StorageError> {
        let _writer = lock(&self.writer);
        let before = self.now() - self.retention;
        let (after, rows, purged) = self.tx(|tx| {
            queue::feed_purge(tx, self.audience, before)?;
            let after = match resume_point(last_event_id) {
                Some(after) => after,
                None => queue::feed_last(&*tx, self.audience)?,
            };
            let rows = queue::feed_since(&*tx, self.audience, after, group, FEED_KEEP)?;
            Ok((after, rows, queue::feed_purged(&*tx, self.audience)?))
        })?;
        // Room for the replay, the gap, and its live items (Python's queue
        // size: the gap's place counted whether it comes or not).
        let cap = self.subscriber_queue + rows.len() + 1;
        let mut unread = VecDeque::with_capacity(rows.len() + 1);
        if last_event_id.is_some() && after < purged {
            unread.push_back(gap(after, purged));
        }
        unread.extend(rows.into_iter().map(|(seq, group_id, payload)| Item {
            seq,
            group_id,
            payload,
        }));
        let sub = Arc::new(Subscription {
            group: group.map(str::to_owned),
            cap,
            unread: Mutex::new(unread),
            overflowed: AtomicBool::new(false),
            ready: Notify::new(),
        });
        lock(&self.subs).push(Arc::clone(&sub));
        Ok(sub)
    }

    /// Stop handing `sub` new items (`unsubscribe`).
    pub fn unsubscribe(&self, sub: &Arc<Subscription>) {
        lock(&self.subs).retain(|s| !Arc::ptr_eq(s, sub));
    }

    /// Whether `sub` is one of the hub's subscribers now.
    #[must_use]
    pub fn is_listening(&self, sub: &Arc<Subscription>) -> bool {
        lock(&self.subs).iter().any(|s| Arc::ptr_eq(s, sub))
    }
}

/// The feed `seq` a consumer resumes after (`_resume_point`): its id when it
/// is ASCII digits, `None` (start live) otherwise. One past what an `i64`
/// holds is past every item.
fn resume_point(last_event_id: Option<&str>) -> Option<i64> {
    let id = last_event_id?;
    if id.is_empty() || !id.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    Some(id.parse().unwrap_or(i64::MAX))
}

/// The gap item for a consumer that resumed `after` a point the feed purged
/// up to `purged` (`_gap`): its id is `purged`, so the consumer's resume
/// point moves past the hole, and it should re-sync from the source.
fn gap(after: i64, purged: i64) -> Item {
    let payload = Json::Object(vec![
        ("event".into(), Json::String(GAP_EVENT.into())),
        (
            "event_id".into(),
            Json::String(format!("{GAP_EVENT}-{purged}")),
        ),
        ("group".into(), Json::Null),
        ("untrusted".into(), Json::Bool(true)),
        (
            "data".into(),
            Json::Object(vec![
                ("missed_through".into(), Json::from(purged)),
                ("resumed_from".into(), Json::from(after)),
            ]),
        ),
    ]);
    Item {
        seq: purged,
        group_id: None,
        payload,
    }
}

/// A JSON string's text, or `""` for anything else.
fn text(of: Option<&Json>) -> &str {
    match of {
        Some(Json::String(s)) => s,
        _ => "",
    }
}

fn ready(outcome: Outcome) -> Handover {
    Handover {
        outcome: Box::pin(std::future::ready(outcome)),
        stopped: Box::pin(std::future::ready(())),
    }
}

impl Adapter for SseHub {
    fn name(&self) -> &str {
        self.name
    }

    fn restricted(&self) -> bool {
        self.audience == Audience::Restricted
    }

    /// Retried while no subscriber listens to its group; otherwise appended
    /// and acknowledged, or retried if the store fails.
    fn deliver(&self, view: &View, delivery: &Json) -> Handover {
        let group = match view.get("group_id") {
            Some(Json::String(g)) => g.as_str(),
            _ => "",
        };
        if !self.has_listener(group) {
            return ready(Outcome::Retry);
        }
        let key = text(delivery.get("msg_id"));
        let sender = delivery.get("sender");
        let from = (
            text(sender.and_then(|s| s.get("identity"))),
            text(sender.and_then(|s| s.get("instance_id"))),
            key,
        );
        let payload = payloads::message_payload(view, delivery);
        match self.publish(key, Some(group), payload, Some(from)) {
            Ok(()) => ready(Outcome::Ack),
            Err(e) => {
                tracing::warn!(error = %e, "sse_publish_failed");
                ready(Outcome::Retry)
            }
        }
    }

    /// Appended whether anyone listens or not.
    fn on_event(&self, view: Option<&View>, event: &Event) -> Handover {
        let payload = payloads::event_payload(view, event);
        match self.publish(&event.event_id, event.group_id.as_deref(), payload, None) {
            Ok(()) => ready(Outcome::Ack),
            Err(e) => {
                tracing::warn!(error = %e, "sse_publish_failed");
                ready(Outcome::Retry)
            }
        }
    }

    fn idle(&self) -> BoxFuture<()> {
        Box::pin(std::future::ready(()))
    }

    /// Refused: the feed's items are rows of the runtime's store, so the
    /// hub withdraws only in the step's transaction ([`Adapter::withdraw_in`]).
    fn withdraw(
        &self,
        _: &str,
        _: &str,
        _: Option<&BTreeSet<String>>,
    ) -> Result<Withdrawal, WithdrawRefused> {
        Err(WithdrawRefused(
            "the SSE hub withdraws in the step's transaction only",
        ))
    }

    /// Take `identity`'s items (only its `instances`', when given) in
    /// `group` out of the feed in the step's `tx`, and out of what each
    /// subscriber hasn't read, putting those back if the step rolls back.
    fn withdraw_in(
        &self,
        tx: &mut dyn Tx,
        group: &str,
        identity: &str,
        instances: Option<&BTreeSet<String>>,
    ) -> Result<Withdrawal, WithdrawRefused> {
        let only: Option<Vec<&str>> = instances.map(|i| i.iter().map(String::as_str).collect());
        let rows = queue::feed_withdraw(tx, self.audience, group, identity, only.as_deref())
            .map_err(|e| {
                tracing::warn!(error = %e, "sse_withdraw_failed");
                WithdrawRefused("the SSE feed couldn't read its items")
            })?;
        let gone: BTreeSet<i64> = rows.iter().map(|(seq, _)| *seq).collect();
        let held: Vec<(Arc<Subscription>, Vec<Item>)> = lock(&self.subs)
            .iter()
            .map(|sub| (Arc::clone(sub), sub.take_out(&gone)))
            .filter(|(_, items)| !items.is_empty())
            .collect();
        if !held.is_empty() {
            crate::after_commit::on_rollback(Box::new(move || {
                for (sub, items) in held {
                    sub.put_back(items);
                }
            }));
        }
        Ok(Withdrawal {
            gone: rows.iter().map(|(_, p)| payloads::withdrawn(p)).collect(),
            forget: None,
        })
    }
}

#[cfg(test)]
mod tests;
