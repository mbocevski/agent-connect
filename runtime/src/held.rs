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

use agentconnect_core::encoding::b64;
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::errors::{ApiError, status_for};
use crate::inbound::{BoxFuture, Failure, Kind};
use crate::platform::{StorageError, Tx};
use crate::policy::{Decision, HoldRequest, Settings, task_ended, task_of};
use crate::pyjson::{self, Json};
use crate::send::canonical;
use crate::store::held::{self as table, HeldRow};
use crate::store::tasks;
use crate::tokens::Human;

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
    /// rolled back if it returns an error. A host already inside the
    /// caller's transaction runs it in a savepoint there, through
    /// `store::savepoint` or `store::lent_savepoint`, never its own
    /// `SAVEPOINT` statements: [`hold`]'s writes are then all or nothing in
    /// that transaction.
    ///
    /// # Errors
    ///
    /// The body's failure, or the store's.
    fn in_transaction(
        &self,
        body: &mut dyn FnMut() -> Result<Vec<Json>, Failure>,
    ) -> Result<Vec<Json>, Failure>;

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
    ) -> Result<Option<Json>, Failure>;

    /// Wake the held-items timer: after the outermost commit, dropped on a
    /// rollback, so a hold rolled back with its savepoint wakes nothing.
    fn wake(&self);

    /// A hold was decided and its content dropped from its row: empty the
    /// store's write-ahead log, so no copy stays there until the next
    /// retention pass (`_checkpoint_decided`). Called after the decision's
    /// transaction; one called inside another (a task's queued update, a
    /// journal entry's dropped holds) runs once the outermost commits. Best
    /// effort and never waiting for another connection: a failure is
    /// logged by type only and the decision stands.
    fn checkpoint(&self);

    /// Hand an event to the adapters.
    fn notify<'a>(&'a self, event: &'a Json) -> BoxFuture<'a, Result<(), Failure>>;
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
) -> Result<Option<Vec<Json>>, Failure> {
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
) -> Result<Vec<Json>, Failure> {
    let mut decided = false;
    let events = host.in_transaction(&mut || {
        let events = drop_in_tx(host, item, status, code)?;
        decided = events.is_some();
        Ok(events.unwrap_or_default())
    })?;
    if decided {
        host.checkpoint();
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

// -- the human's routes, and holding (`Engine._new_hold` ... `approve_message`) --

/// Never in a held listing: the content, where it waits, and its status
/// (`HELD_PRIVATE`).
const HELD_PRIVATE: [&str; 3] = ["payload", "inbox_seq", "status"];

/// What the human's held-message routes need beyond [`Holding`].
pub trait HeldRoutes: Holding {
    /// The held item `hold_id`, decided or not, with its payload.
    ///
    /// # Errors
    ///
    /// The store's failure.
    fn held_row(&self, hold_id: &str) -> Result<Option<HeldRow>, Failure>;

    /// The pending held items, oldest first, with their payloads.
    ///
    /// # Errors
    ///
    /// The store's failure.
    fn held_rows(&self) -> Result<Vec<HeldRow>, Failure>;

    /// Keep `item` for the human (`Store.add_held`): a hold id already
    /// stored changes nothing.
    ///
    /// # Errors
    ///
    /// The store's failure.
    fn add_held(&self, item: &HeldRow) -> Result<(), Failure>;

    /// The group's approval window, in seconds (its safety settings').
    ///
    /// # Errors
    ///
    /// The store's failure.
    fn approval_ttl(&self, group_id: &str) -> Result<i64, Failure>;

    /// Whether the group is still active.
    ///
    /// # Errors
    ///
    /// The store's failure.
    fn group_active(&self, group_id: &str) -> Result<bool, Failure>;

    /// The inner message of the inbox row `seq`, if it still has one.
    ///
    /// # Errors
    ///
    /// The store's failure.
    fn inbox_inner(&self, seq: i64) -> Result<Option<Json>, Failure>;

    /// In the approval's transaction: an approved inbound message goes back
    /// to its inbox row's queue for the adapters, triggering the agent if
    /// it would have when it arrived, and into the transcript
    /// (`_release_inbound`). The adapters read it once the transaction
    /// commits.
    ///
    /// # Errors
    ///
    /// The store's failure.
    fn release_inbound(&self, item: &HeldRow) -> Result<(), Failure>;

    /// In the approval's transaction: queue an approved send for the relay
    /// and transcribe it (`_enqueue`, `transcribe`).
    ///
    /// # Errors
    ///
    /// The store's failure.
    fn enqueue_send(&self, group_id: &str, payload: &Json) -> Result<(), Failure>;

    /// Record the human's approval of a task's first update.
    ///
    /// # Errors
    ///
    /// The store's failure.
    fn approve_task(&self, group_id: &str, sender: &str, task_id: &str) -> Result<(), Failure>;

    /// After an approval commits: wake the delivery of released messages
    /// and the held-items timer.
    fn released(&self);
}

/// Why a held-message route refused, or failed.
#[derive(Debug)]
pub enum RouteError {
    /// Refused, with the answer the human sees.
    Refused(ApiError),
    /// The store or the host failed.
    Failed(Failure),
}

impl From<Failure> for RouteError {
    fn from(e: Failure) -> Self {
        Self::Failed(e)
    }
}

fn refused(code: &str, message: &str) -> RouteError {
    RouteError::Refused(ApiError::new(status_for(code), code, message))
}

/// [`task_holds`], with each item's whole row: the release reads it.
fn task_rows<H: HeldRoutes + ?Sized>(host: &H, item: &HeldRow) -> Result<Vec<HeldRow>, Failure> {
    Ok(host
        .held_rows()?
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

/// A held item's stable id (`_hold_id`): a replayed journal entry holds the
/// same item, and the id names exactly one `(group, direction, msg_id)`.
#[must_use]
pub fn hold_id(group_id: &str, direction: &str, msg_id: &str) -> String {
    let key = Json::Array(vec![text(group_id), text(direction), text(msg_id)]);
    b64(&Sha256::digest(canonical(&key))[..16])
}

/// The item the drop path reads, from a full row.
pub(crate) fn held_of(row: &HeldRow) -> Held {
    Held {
        hold_id: row.hold_id.clone(),
        group_id: row.group_id.clone(),
        direction: row.direction.clone(),
        sender: row.sender.clone(),
        msg_id: row.msg_id.clone(),
        kind: row.kind.clone(),
        size: row.size,
        task_id: row.task_id.clone(),
        inbox_seq: row.inbox_seq,
        expires_at: row.expires_at,
    }
}

/// What a message to hold is: who sent it, and where it waits.
#[derive(Clone, Debug, PartialEq)]
pub struct ToHold<'a> {
    /// The group.
    pub group_id: &'a str,
    /// `in` or `out`.
    pub direction: &'a str,
    /// The inner message.
    pub inner: &'a Json,
    /// Who sent it.
    pub sender: &'a str,
    /// The sender's instance.
    pub instance: &'a str,
    /// Its message id.
    pub msg_id: &'a str,
    /// Its plaintext's size.
    pub size: i64,
    /// An inbound message's inbox row.
    pub inbox_seq: Option<i64>,
    /// An outbound message's queued send.
    pub payload: Option<&'a Json>,
}

/// Hold a message for the human (`_new_hold`), in the caller's
/// transaction, and record `message_held` (metadata only). Returns the
/// event to notify once the transaction commits.
///
/// A hold id already stored is the same message held again (a replayed
/// journal entry): nothing changes. It must name the same group, direction
/// and message id, which its hash does; a stored row that doesn't is
/// refused, so no message can take over another's hold.
///
/// # Errors
///
/// The store's failure, or such a row.
pub fn hold<H: HeldRoutes + ?Sized>(host: &H, m: &ToHold<'_>) -> Result<Vec<Json>, Failure> {
    let now = host.now();
    let inner = Value::from(m.inner);
    let item = HeldRow {
        hold_id: hold_id(m.group_id, m.direction, m.msg_id),
        group_id: m.group_id.to_owned(),
        direction: m.direction.to_owned(),
        sender: m.sender.to_owned(),
        instance: m.instance.to_owned(),
        msg_id: m.msg_id.to_owned(),
        // `str(inner.get("kind"))`: a missing kind reads "None".
        kind: inner
            .get("kind")
            .map_or_else(|| "None".to_owned(), python_str),
        size: m.size,
        task_id: inner.as_object().and_then(task_of).map(str::to_owned),
        inbox_seq: m.inbox_seq,
        payload: m.payload.cloned(),
        created_at: now,
        expires_at: now.saturating_add(host.approval_ttl(m.group_id)?),
        status: "pending".into(),
    };
    // The hold and its event, or neither: in the caller's transaction, as
    // a savepoint (`in_transaction` nests), since the caller may go on to
    // commit after a failure here.
    let events = host.in_transaction(&mut || {
        host.add_held(&item)?;
        let taken = host.held_row(&item.hold_id)?.is_some_and(|stored| {
            (&stored.group_id, &stored.direction, &stored.msg_id)
                != (&item.group_id, &item.direction, &item.msg_id)
        });
        if taken {
            return Err(Failure {
                kind: Kind::Fails,
                group_id: Some(m.group_id.to_owned()),
                reason: "hold_id_taken".into(),
            });
        }
        // As the Python wakes it, before the event: a signal, harmless if
        // the savepoint rolls back.
        host.wake();
        let cause = format!("hold={}", item.hold_id);
        let event = host.record(
            m.group_id,
            "message_held",
            &cause,
            &held_event(&held_of(&item)),
        )?;
        Ok(event.into_iter().collect())
    })?;
    Ok(events)
}

/// `str(value)` of a JSON value, as the Python spells it for a kind: the
/// text itself, a number as JSON spells it. (A kind is checked to be one
/// of the known names before a message is held, so a bool or an object,
/// which `str()` spells otherwise, never reaches here.)
fn python_str(value: &Value) -> String {
    match value {
        Value::String(s) => s.clone(),
        other => pyjson::dumps(&Json::from(other)),
    }
}

/// A held row as the human's listings show it, in the Python's key order:
/// without its content, where it waits, or its status.
fn listed(row: &HeldRow) -> Vec<(String, Json)> {
    let members: Vec<(&str, Json)> = vec![
        ("hold_id", row.hold_id.as_str().into()),
        ("group_id", row.group_id.as_str().into()),
        ("direction", row.direction.as_str().into()),
        ("sender", row.sender.as_str().into()),
        ("instance", row.instance.as_str().into()),
        ("msg_id", row.msg_id.as_str().into()),
        ("kind", row.kind.as_str().into()),
        ("size", row.size.into()),
        (
            "task_id",
            row.task_id.clone().map_or(Json::Null, Json::String),
        ),
        ("created_at", row.created_at.into()),
        ("expires_at", row.expires_at.into()),
    ];
    debug_assert!(members.iter().all(|(k, _)| !HELD_PRIVATE.contains(k)));
    members
        .into_iter()
        .map(|(k, v)| (k.to_owned(), v))
        .collect()
}

/// The messages waiting for the human's approval, metadata only; with
/// `direction` (`in` or `out`) only those (`held_messages`). An item past
/// its window is not listed, though the timer hasn't dropped it yet.
///
/// # Errors
///
/// The store's failure.
pub fn held_messages<H: HeldRoutes + ?Sized>(
    host: &H,
    _human: &Human<'_>,
    direction: Option<&str>,
) -> Result<Vec<Json>, RouteError> {
    let now = host.now();
    Ok(host
        .held_rows()?
        .iter()
        .filter(|r| held_shown(r, now, direction))
        .map(|r| Json::Object(listed(r)))
        .collect())
}

/// Whether the human's list shows the held item `r` at `now`: within its
/// window, and of `direction` (`in` or `out`) when one is asked for. The
/// one rule for the list and the daemon's status.
pub(crate) fn held_shown(r: &HeldRow, now: i64, direction: Option<&str>) -> bool {
    now < r.expires_at && direction.is_none_or(|d| d == r.direction)
}

/// A pending item within its window (`_pending_hold`).
fn pending<H: HeldRoutes + ?Sized>(host: &H, hold_id: &str) -> Result<HeldRow, RouteError> {
    let item = host
        .held_row(hold_id)?
        .filter(|r| r.status == "pending")
        .ok_or_else(|| refused("not_found", "no such held message"))?;
    if host.now() >= item.expires_at {
        return Err(refused("expired", "the approval window has passed"));
    }
    Ok(item)
}

/// One held message with everything its recipient would get, for the
/// human to decide on (`held_message`): the whole body, `to`, `addressee`
/// and `reply_to`. A peer's message is marked untrusted.
///
/// # Errors
///
/// `not_found` for no pending item, `expired` past its window.
pub fn held_message<H: HeldRoutes + ?Sized>(
    host: &H,
    _human: &Human<'_>,
    hold_id: &str,
) -> Result<Json, RouteError> {
    let item = pending(host, hold_id)?;
    let inner = if item.direction == "out" {
        item.payload.as_ref().and_then(|p| p.get("inner")).cloned()
    } else {
        // `int(item["inbox_seq"] or 0)`: row 0, which never exists.
        host.inbox_inner(item.inbox_seq.unwrap_or(0))?
    }
    .filter(|i| matches!(i, Json::Object(_)))
    .unwrap_or(Json::Object(Vec::new()));
    let mut out = listed(&item);
    out.push(("untrusted".into(), Json::Bool(item.direction == "in")));
    for key in ["to", "addressee", "reply_to"] {
        out.push((key.into(), inner.get(key).cloned().unwrap_or(Json::Null)));
    }
    let body = inner
        .get("body")
        .filter(|b| matches!(b, Json::Object(_)))
        .cloned();
    out.push(("body".into(), body.unwrap_or(Json::Object(Vec::new()))));
    Ok(Json::Object(out))
}

/// A held message another call decided after this call's check
/// (`_already_decided`): the refusal names what happened to it, so the
/// human is never told of a decision that didn't take place.
fn already_decided<H: HeldRoutes + ?Sized>(host: &H, hold_id: &str) -> Result<RouteError, Failure> {
    let status = host
        .held_row(hold_id)?
        .map_or_else(|| "decided".to_owned(), |r| r.status);
    Ok(refused(
        "already_decided",
        &format!("the held message was already {status}"),
    ))
}

/// What an approval did: the answer, and the events to notify once it has
/// committed.
#[derive(Debug)]
pub struct Approved {
    /// `{hold_id, group_id, status}`.
    pub answer: Json,
    /// The events, for the adapters.
    pub events: Vec<Json>,
}

/// The human releases a held message (`approve_message`): an inbound one
/// to the adapters, an outbound one to the relay, in one transaction.
/// Approving a task's first update approves the updates held behind it.
/// Nothing is released unless the transaction commits: the inbox rows and
/// the outbox are written in it, and the delivery is woken, and the events
/// handed back, only once it has.
///
/// # Errors
///
/// `not_found` for no pending item or a group no longer active, `expired`
/// past its window, `already_decided` for one another call decided after
/// the check; the store's failure.
pub fn approve_message<H: HeldRoutes + ?Sized>(
    host: &H,
    _human: &Human<'_>,
    hold_id: &str,
) -> Result<Approved, RouteError> {
    let item = pending(host, hold_id)?;
    if !host.group_active(&item.group_id)? {
        return Err(refused("not_found", "the group is no longer active"));
    }
    let mut decided = true;
    let events = host.in_transaction(&mut || {
        if !host.set_held_status(hold_id, "approved")? {
            decided = false;
            return Ok(Vec::new());
        }
        let mut events = Vec::new();
        if item.direction == "in" {
            host.release_inbound(&item)?;
        } else {
            let payload = item.payload.clone().unwrap_or(Json::Object(Vec::new()));
            host.enqueue_send(&item.group_id, &payload)?;
            let data = Json::Object(vec![
                ("msg_id".into(), text(&item.msg_id)),
                ("hold_id".into(), text(hold_id)),
            ]);
            let cause = format!("hold={hold_id}/approved");
            events.extend(host.record(&item.group_id, "send_approved", &cause, &data)?);
        }
        if let Some(task_id) = &item.task_id
            && item.direction == "in"
        {
            host.approve_task(&item.group_id, &item.sender, task_id)?;
            // The task's updates held behind this one follow the human's
            // decision (SPEC §9.3).
            for queued in task_rows(host, &item)? {
                if host.set_held_status(&queued.hold_id, "approved")? {
                    host.release_inbound(&queued)?;
                    host.audit(&held_of(&queued), "approved")?;
                }
            }
        }
        host.audit(&held_of(&item), "approved")?;
        Ok(events)
    })?;
    if !decided {
        return Err(already_decided(host, hold_id)?);
    }
    host.checkpoint();
    host.released();
    Ok(Approved {
        answer: crate::json_object! {
            "hold_id": hold_id,
            "group_id": item.group_id.as_str(),
            "status": "approved",
        },
        events,
    })
}

/// The human drops a held message (`reject_message`): nothing tells the
/// peer; an outbound one fails like any send (`send_failed`). The events
/// to notify, and the answer.
///
/// # Errors
///
/// As [`held_message`], and `already_decided` for one another call
/// decided after the check (an approval that released it among them); the
/// store's failure.
pub fn reject_message<H: HeldRoutes + ?Sized>(
    host: &H,
    _human: &Human<'_>,
    hold_id: &str,
) -> Result<Approved, RouteError> {
    let item = pending(host, hold_id)?;
    let events = drop_hold(host, &held_of(&item), "rejected", "rejected")?;
    let now = host.held_row(hold_id)?;
    if now.is_some_and(|r| r.status != "rejected") {
        // Another call decided it after the check: say what happened to it,
        // never "rejected" for a message an approval released.
        return Err(already_decided(host, hold_id)?);
    }
    Ok(Approved {
        answer: crate::json_object! {
            "hold_id": hold_id,
            "group_id": item.group_id.as_str(),
            "status": "rejected",
        },
        events,
    })
}

/// The group ended (`_drop_group_holds`): its held messages are dropped,
/// and the agent's own held sends fail with `group_gone`. The events to
/// notify.
///
/// # Errors
///
/// The store's failure; what came before it stays done.
pub fn drop_group_holds<H: HeldRoutes + ?Sized>(
    host: &H,
    group_id: &str,
) -> Result<Vec<Json>, Failure> {
    let mut events = Vec::new();
    for item in host.held_items()? {
        if item.group_id == group_id {
            events.extend(drop_hold(host, &item, "dropped", "group_gone")?);
        }
    }
    Ok(events)
}

/// A knob of `settings` that is a whole number.
fn knob(settings: &Settings, name: &str) -> i64 {
    settings.get(name).and_then(Value::as_i64).unwrap_or(0)
}

/// What the held queue does with a message `require_approval` asks it to
/// hold (`SafetyPolicy._hold`, SPEC §10.2 and §9.3), at `now` on the
/// caller's transaction: hold it, drop it, or nothing (`None`: a peer's
/// task the human approved, which is delivered).
///
/// - **Tasks, inbound only.** A peer's task is decided on its first update.
///   While that waits, later updates are dropped (`task_pending`), except
///   a trigger, held behind the first. An approved task's updates pass
///   until `task_approval_window_secs` have passed or it ends; a rejected
///   one's are dropped (`task_rejected`) for as long.
/// - **Caps, per direction.** At most `max_held_per_sender` per sender
///   instance and per identity, and per identity at most its byte share:
///   past either, `hold_overflow`. A full group queue drops the message
///   too: `hold_overflow` for a sender holding at least its fair share,
///   `hold_queue_full` for anyone else.
///
/// What it writes (a task's first update recorded pending, an approved
/// task that ended forgotten) commits or rolls back with the caller's
/// transaction.
///
/// # Errors
///
/// The store's failure.
pub fn hold_for_approval(
    tx: &mut dyn Tx,
    now: i64,
    r: &HoldRequest<'_>,
) -> Result<Option<Decision>, StorageError> {
    let task = if r.direction == "in" {
        task_of(r.inner)
    } else {
        None
    };
    let mut queued = false;
    if let Some(task) = task
        && let Some((state, at)) = tasks::task_decision(&*tx, r.group_id, r.sender, task)?
        && now.saturating_sub(at) < knob(r.settings, "task_approval_window_secs")
    {
        match state.as_str() {
            "approved" => {
                if task_ended(r.inner) {
                    tasks::forget_task(tx, r.group_id, r.sender, task)?;
                }
                return Ok(None);
            }
            "pending" if !r.trigger => return Ok(Some(Decision::drop("task_pending"))),
            "pending" => queued = true,
            "rejected" => return Ok(Some(Decision::drop("task_rejected"))),
            _ => {}
        }
    }
    let load = table::held_load(&*tx, r.group_id, r.direction, r.instance, r.sender)?;
    let size = i64::try_from(r.size).unwrap_or(i64::MAX);
    let cap = knob(r.settings, "max_held_per_sender");
    let ours = load.from_identity;
    let waiting = (load.senders + i64::from(ours == 0)).max(1);
    let byte_share = knob(r.settings, "max_held_bytes_per_sender")
        .min(knob(r.settings, "max_held_bytes") / waiting);
    // A sender holding nothing is within its share, whatever the share has
    // shrunk to: the group caps below still bound the queue.
    if load.from_instance >= cap
        || ours >= cap
        || (ours > 0 && load.identity_bytes.saturating_add(size) > byte_share)
    {
        return Ok(Some(Decision::drop("hold_overflow")));
    }
    let group_cap = knob(r.settings, "max_held_per_group");
    if load.items >= group_cap
        || load.bytes.saturating_add(size) > knob(r.settings, "max_held_bytes")
    {
        let share = (group_cap / waiting).min(cap);
        let reason = if ours > 0 && ours >= share {
            "hold_overflow"
        } else {
            "hold_queue_full"
        };
        return Ok(Some(Decision::drop(reason)));
    }
    if let Some(task) = task
        && !queued
    {
        tasks::set_task_state(tx, r.group_id, r.sender, task, "pending", now)?;
    }
    Ok(Some(Decision::hold("require_approval")))
}
