//! Held messages past their approval window (`Engine.expire_held`,
//! `_drop_hold`; SPEC §10.2): dropped silently (the peer is not told), the
//! human gets `held_expired`, and the plaintext doesn't outlive the window.
//!
//! Dropping a hold is one transaction, decided once (a concurrent caller
//! that decided it first wins): its plaintext goes, an inbound one's inbox
//! row still held is dropped, a task's first update rejects the task and
//! the updates held behind it go with it (SPEC §9.3), the audit log records
//! it, and the events are recorded: the human's `held_expired` on expiry,
//! the agent's `send_failed` for its own send. The events are handed to the
//! adapters after the transaction commits.

use serde_json::Value;

use crate::inbound::{BoxFuture, Failure};
use crate::pyjson::Json;

/// A held item, as the store keeps it (`held_items`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Held {
    /// Its id.
    pub hold_id: String,
    /// Its group.
    pub group_id: String,
    /// `in` (a peer's message) or `out` (this agent's send).
    pub direction: String,
    /// Who sent it.
    pub sender: String,
    /// Its message id.
    pub msg_id: String,
    /// Its message kind.
    pub kind: String,
    /// Its plaintext's size.
    pub size: i64,
    /// The task it belongs to, if any.
    pub task_id: Option<String>,
    /// An inbound message's inbox row, if any.
    pub inbox_seq: Option<i64>,
    /// When its approval window ends, in seconds.
    pub expires_at: i64,
}

/// What dropping held messages needs from the runtime.
pub trait Holding {
    /// The time, in seconds.
    fn now(&self) -> i64;

    /// Run `body` in one store transaction: committed if it returns `Ok`,
    /// rolled back if it returns an error.
    ///
    /// # Errors
    ///
    /// The body's failure, or the store's.
    fn in_transaction(
        &self,
        body: &mut dyn FnMut() -> Result<Vec<Value>, Failure>,
    ) -> Result<Vec<Value>, Failure>;

    /// The pending held items, oldest first.
    ///
    /// # Errors
    ///
    /// The store's failure.
    fn held_items(&self) -> Result<Vec<Held>, Failure>;

    /// Decide a pending held item (its payload goes); `false` if it was
    /// decided already.
    ///
    /// # Errors
    ///
    /// The store's failure.
    fn set_held_status(&self, hold_id: &str, status: &str) -> Result<bool, Failure>;

    /// The state of the inbox row `seq`, if there is one.
    ///
    /// # Errors
    ///
    /// The store's failure.
    fn inbox_state(&self, seq: i64) -> Result<Option<String>, Failure>;

    /// Set the state of the inbox row `seq`.
    ///
    /// # Errors
    ///
    /// The store's failure.
    fn set_inbox_state(&self, seq: i64, state: &str) -> Result<(), Failure>;

    /// Record the human's decision on a task's first update (rejected).
    ///
    /// # Errors
    ///
    /// The store's failure.
    fn reject_task(&self, group_id: &str, sender: &str, task_id: &str) -> Result<(), Failure>;

    /// Record a held item's fate in the audit log.
    ///
    /// # Errors
    ///
    /// The store's failure.
    fn audit(&self, item: &Held, decision: &str) -> Result<(), Failure>;

    /// Record an event in the current transaction; the event to notify, or
    /// `None` if the adapters already have it (`_record`).
    ///
    /// # Errors
    ///
    /// The store's failure.
    fn record(
        &self,
        group_id: &str,
        kind: &str,
        cause: &str,
        data: &Json,
    ) -> Result<Option<Value>, Failure>;

    /// Wake the held-items timer.
    fn wake(&self);

    /// Hand an event to the adapters.
    fn notify<'a>(&'a self, event: &'a Value) -> BoxFuture<'a, Result<(), Failure>>;
}

/// The other held inbound updates of `item`'s task (its sender's, in its
/// group), in the order they arrived (`_task_holds`).
fn task_holds<H: Holding + ?Sized>(host: &H, item: &Held) -> Result<Vec<Held>, Failure> {
    Ok(host
        .held_items()?
        .into_iter()
        .filter(|other| {
            other.hold_id != item.hold_id
                && other.direction == "in"
                && other.group_id == item.group_id
                && other.sender == item.sender
                && other.task_id == item.task_id
        })
        .collect())
}

fn object(members: Vec<(&str, Json)>) -> Json {
    Json::Object(
        members
            .into_iter()
            .map(|(k, v)| (k.to_owned(), v))
            .collect(),
    )
}

fn text(value: &str) -> Json {
    Json::String(value.to_owned())
}

/// A held item's event data, its keys in the Python's order: metadata
/// only, the human reads the content with the human token (`_held_event`).
fn held_event(item: &Held) -> Json {
    object(vec![
        ("hold_id", text(&item.hold_id)),
        ("direction", text(&item.direction)),
        ("sender", text(&item.sender)),
        ("msg_id", text(&item.msg_id)),
        ("size", Json::Number(item.size.into())),
        ("expires_at", Json::Number(item.expires_at.into())),
        ("message_kind", text(&item.kind)),
    ])
}

/// The body of [`drop_hold`], inside its transaction.
fn drop_in_tx<H: Holding + ?Sized>(
    host: &H,
    item: &Held,
    status: &str,
    code: &str,
) -> Result<Option<Vec<Value>>, Failure> {
    if !host.set_held_status(&item.hold_id, status)? {
        return Ok(None);
    }
    let mut events = Vec::new();
    if item.direction == "in"
        && let Some(seq) = item.inbox_seq
        && host.inbox_state(seq)?.as_deref() == Some("held")
    {
        host.set_inbox_state(seq, "dropped")?;
    }
    if let Some(task_id) = &item.task_id
        && item.direction == "in"
    {
        host.reject_task(&item.group_id, &item.sender, task_id)?;
        // A task the human rejected (or let expire) ends there: the updates
        // held behind its first go with it (SPEC §9.3).
        for queued in task_holds(host, item)? {
            events.extend(drop_hold(host, &queued, status, code)?);
        }
    }
    host.audit(item, status)?;
    if status == "expired" {
        let cause = format!("hold={}/expired", item.hold_id);
        events.extend(host.record(&item.group_id, "held_expired", &cause, &held_event(item))?);
    }
    if item.direction == "out" {
        let data = object(vec![
            ("msg_id", text(&item.msg_id)),
            ("hold_id", text(&item.hold_id)),
            ("code", text(code)),
        ]);
        let cause = format!("hold={}/{status}", item.hold_id);
        events.extend(host.record(&item.group_id, "send_failed", &cause, &data)?);
    }
    Ok(Some(events))
}

/// Drop a held item once (`_drop_hold`): see the module documentation.
/// The events to notify.
///
/// # Errors
///
/// The store's failure; the transaction rolls back.
pub fn drop_hold<H: Holding + ?Sized>(
    host: &H,
    item: &Held,
    status: &str,
    code: &str,
) -> Result<Vec<Value>, Failure> {
    let mut decided = false;
    let events = host.in_transaction(&mut || {
        let events = drop_in_tx(host, item, status, code)?;
        decided = events.is_some();
        Ok(events.unwrap_or_default())
    })?;
    if decided {
        host.wake();
    }
    Ok(events)
}

/// Drop the held items past their approval window (`expire_held`), and
/// hand their events to the adapters.
///
/// # Errors
///
/// The first failure; what came before it stays done.
pub async fn expire_held<H: Holding + ?Sized>(host: &H) -> Result<(), Failure> {
    let now = host.now();
    for item in host.held_items()? {
        if now < item.expires_at {
            continue;
        }
        for event in drop_hold(host, &item, "expired", "expired")? {
            host.notify(&event).await?;
        }
    }
    Ok(())
}
