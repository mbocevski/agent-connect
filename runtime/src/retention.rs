//! Retention, as the Python runtime keeps it (`Engine.expire`'s trimming,
//! and the limits its tables are trimmed to): how long and how much of what
//! the runtime records it keeps.
//!
//! [`trim`] is the engine's periodic step: at most every
//! [`RETENTION_EVERY_SECS`], events past the human's retention
//! (`daemon.event_retention_days`) and beyond the newest [`MAX_EVENT_ROWS`]
//! go, and a message's counted handlings once the relay could no longer
//! redeliver it ([`HOP_MEMORY_SECS`]), and so do its settled inbox rows
//! (the dedupe), except one a pending journal entry's replay reads. If the
//! journal can't be read, no inbox row is purged that pass: a failed read
//! must not widen what is deleted. Settled held messages, join approvals
//! and outbox rows go on the same horizon.
//!
//! The other tables' limits are passed by their callers, as in the Python:
//! each is here, with the Python's value, so a ported caller passes it from
//! one place (`testdata/runtime-retention.json` pins every one against the
//! Python's). The adapter queue keeps [`QUEUE_KEEP`] items, each SSE feed
//! [`FEED_KEEP`] for [`FEED_RETENTION_SECS`], and an in-process agent's
//! handled ids [`HANDLED_KEEP`].

use crate::inbound::Failure;

/// Events kept at most, the newest (`MAX_EVENT_ROWS`).
pub const MAX_EVENT_ROWS: i64 = 100_000;

/// How often the event and attempt tables are trimmed, in seconds
/// (`RETENTION_EVERY_SECS`).
pub const RETENTION_EVERY_SECS: i64 = 60;

/// How long the relay keeps a mailbox's messages, in seconds (SPEC 8.3).
pub const MAILBOX_TTL_SECS: i64 = 7 * 24 * 3600;

/// How long a message may still be redelivered, in seconds: its hop, its
/// journal tombstone and its counted handlings are kept that long
/// (`HOP_MEMORY_SECS`).
pub const HOP_MEMORY_SECS: i64 = MAILBOX_TTL_SECS;

/// A day, in seconds (`DAY_SECS`).
pub const DAY_SECS: i64 = 86_400;

/// `daemon.event_retention_days` when the config doesn't set it.
pub const DEFAULT_EVENT_RETENTION_DAYS: i64 = 30;

/// The longest `daemon.event_retention_days` the config takes.
pub const MAX_EVENT_RETENTION_DAYS: i64 = 365;

/// Adapter-queue items kept per runtime, the newest
/// (`agentconnect.deliveries.QUEUE_KEEP`).
pub const QUEUE_KEEP: i64 = 10_000;

/// Items an SSE feed keeps, the newest (`agentconnect.sse.FEED_KEEP`).
pub const FEED_KEEP: i64 = 10_000;

/// How long an SSE feed keeps an item by default, in seconds
/// (`agentconnect.sse.RETENTION_SECS`).
pub const FEED_RETENTION_SECS: i64 = 3600;

/// Ids an in-process agent finished with, kept the newest
/// (`agentconnect.store.HANDLED_KEEP`).
pub const HANDLED_KEEP: i64 = 50_000;

/// The runtime's side of trimming.
pub trait Trimming {
    /// Purge events stamped before `before` that may go, and any beyond the
    /// newest `keep` (`store.events_purge`).
    ///
    /// # Errors
    ///
    /// The store's failure.
    fn events_purge(&self, before: i64, keep: i64) -> Result<(), Failure>;

    /// Forget the counted handlings stamped before `before`
    /// (`store.attempts_purge`).
    ///
    /// # Errors
    ///
    /// The store's failure.
    fn attempts_purge(&self, before: i64) -> Result<(), Failure>;

    /// The keys of the core journal's pending entries; `None` if the
    /// journal can't be read (`client.journal_pending`).
    fn journal_keys(&self) -> Option<Vec<String>>;

    /// Purge the settled inbox rows received before `before`, but for
    /// those whose journal key is in `keep` (`store.purge_settled_inbox`,
    /// [`crate::store::inbox::purge_settled`]).
    ///
    /// # Errors
    ///
    /// The store's failure.
    fn purge_settled_inbox(&self, before: i64, keep: &[String]) -> Result<(), Failure>;

    /// Retire the held messages, join approvals and outbox rows settled
    /// before `before` (`store.purge_settled`,
    /// [`crate::store::settled::purge`]).
    ///
    /// # Errors
    ///
    /// The store's failure.
    fn purge_settled(&self, before: i64) -> Result<(), Failure>;

    /// Empty the store's write-ahead log, so what the pass deleted leaves
    /// the `-wal` file too (`Store.checkpoint`); whether it did. Never
    /// waiting: a reader elsewhere makes it give up, and the next pass
    /// tries again.
    ///
    /// # Errors
    ///
    /// The store's failure.
    fn checkpoint(&self) -> Result<bool, Failure>;
}

/// When the tables were last trimmed (`Engine._trimmed_at`): never, at
/// first, so the first [`trim`] does.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Trimmed(i64);

impl Default for Trimmed {
    fn default() -> Self {
        Self(-RETENTION_EVERY_SECS)
    }
}

/// Trim the event, attempt and settled inbox tables, at most every
/// [`RETENTION_EVERY_SECS`]; whether it did. The time is taken before the
/// trimming, so a failing store is tried again only at the next interval.
///
/// # Errors
///
/// The store's failure.
pub fn trim(
    host: &dyn Trimming,
    now: i64,
    retention_days: i64,
    trimmed: &mut Trimmed,
) -> Result<bool, Failure> {
    trimmed.0 = trimmed.0.min(now);
    if now - trimmed.0 < RETENTION_EVERY_SECS {
        return Ok(false);
    }
    trimmed.0 = now;
    host.events_purge(now - retention_days * DAY_SECS, MAX_EVENT_ROWS)?;
    host.attempts_purge(now - HOP_MEMORY_SECS)?;
    if let Some(keep) = host.journal_keys() {
        host.purge_settled_inbox(now - HOP_MEMORY_SECS, &keep)?;
    }
    // Held messages, join approvals and sends, once settled, on the same
    // horizon, whether or not the journal could be read.
    host.purge_settled(now - HOP_MEMORY_SECS)?;
    // Last: what was deleted (a decided held message's content among it)
    // leaves the write-ahead log too, by the next pass at most.
    host.checkpoint()?;
    Ok(true)
}

/// The runtime's side of forgetting what only a redelivery needs.
pub trait Forgetting {
    /// Forget the hop-memory rows stamped before `before`
    /// (`store.forget_hops`).
    ///
    /// # Errors
    ///
    /// The store's failure.
    fn forget_hops(&self, before: i64) -> Result<(), Failure>;

    /// Purge the core journal's tombstones of entries consumed before
    /// `before` (`client.journal_purge`).
    ///
    /// # Errors
    ///
    /// The core's failure, which [`forget`] ignores.
    fn journal_purge(&self, before: i64) -> agentconnect_core::Result<u64>;
}

/// Forget a message's hop and task rows, and the core journal's tombstones,
/// once the relay can no longer redeliver it ([`HOP_MEMORY_SECS`];
/// `Engine._forget_old`). The core failing to purge is ignored, as the
/// Python suppresses it: the next pass tries again.
///
/// # Errors
///
/// The store's failure.
pub fn forget(host: &dyn Forgetting, now: i64) -> Result<(), Failure> {
    host.forget_hops(now - HOP_MEMORY_SECS)?;
    let _ = host.journal_purge(now - HOP_MEMORY_SECS);
    Ok(())
}
