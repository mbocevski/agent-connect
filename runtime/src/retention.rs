//! Retention, as the Python runtime keeps it (`Engine.expire`'s trimming,
//! and the limits its tables are trimmed to): how long and how much of what
//! the runtime records it keeps.
//!
//! [`trim`] is the engine's periodic step: at most every
//! [`RETENTION_EVERY_SECS`], events past the human's retention
//! (`daemon.event_retention_days`) and beyond the newest [`MAX_EVENT_ROWS`]
//! go, and a message's counted handlings once the relay could no longer
//! redeliver it ([`HOP_MEMORY_SECS`]).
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

/// How long a message may still be redelivered, in seconds: its hop, its
/// journal tombstone and its counted handlings are kept that long
/// (`HOP_MEMORY_SECS`).
pub const HOP_MEMORY_SECS: i64 = 7 * 24 * 3600;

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

/// How long an SSE feed keeps an item, in seconds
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

/// Trim the event and attempt tables, at most every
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
    if now - trimmed.0 < RETENTION_EVERY_SECS {
        return Ok(false);
    }
    trimmed.0 = now;
    host.events_purge(now - retention_days * DAY_SECS, MAX_EVENT_ROWS)?;
    host.attempts_purge(now - HOP_MEMORY_SECS)?;
    Ok(true)
}
