//! Recording an event, as the Python runtime does (`Engine.emit`,
//! `Engine._record`, `Engine._event_id`, `Engine._queue_event`; ADR-004,
//! SPEC §10.2): its stable id, who may see it, and what the events worker
//! is told.
//!
//! - **A stable id.** An event's id is derived from its cause: the one
//!   given; else the message being handled and the event's place among
//!   those it caused ([`Causes`]); else an id in its data (a `msg_id`,
//!   `request_id`, `invite_id`, `knock_id` or `epoch`). So an event raised
//!   again after a crash has the same id, and an adapter that has it isn't
//!   told again. Without a cause it is a one-off, with a random id.
//! - **Who may see it.** The events in [`HUMAN_EVENTS`] are the human's
//!   only; any other is the agent's unless its group is hidden from the
//!   agent, and the restricted tier's agent's when its group is that tier's.
//! - **Recorded first.** An event is recorded (in the transaction under
//!   way, if any) before the events worker hands it to the adapters; one the
//!   human alone sees, or the agent can't, is marked notified at once.
//!
//! A cause read from a field of the data is that field's `str()` in the
//! Python. Every caller puts a string, an int or a bool there: ids this
//! runtime makes, the core's epochs, and an envelope's `msg_id` and
//! `epoch`, which the envelope check typed before (SPEC §7.1). A list or an
//! object there would be Python's `repr`, which this doesn't reproduce, so
//! it is refused (and a debug build stops): a caller passing one fails
//! loudly, never with an id the Python wouldn't make.
//!
//! The store and the engine's answers are the [`Recording`] trait.

use agentconnect_core::encoding::b64;
use agentconnect_core::rng::Rng;
use sha2::{Digest, Sha256};

use std::cell::RefCell;

use crate::envelope::journal_key;
use crate::inbound::{Failure, Kind};
use crate::platform::{StorageError, Tx};
use crate::pyjson::{self, Json};

#[cfg(feature = "sqlite")]
mod causing;
#[cfg(feature = "sqlite")]
pub(crate) use causing::{causing, causing_in, with_causes};

/// The events only the human sees, never an adapter (`HUMAN_EVENTS`): the
/// safety policy's own, the rule set's shape, a knock until its group is
/// the agent's, the short-code ceremony's, and where deliveries stand.
pub const HUMAN_EVENTS: [&str; 60] = [
    "adapter_available",
    "adapter_unavailable",
    "auto_approved",
    "auto_connection_end_failed",
    "auto_connection_ended",
    "auto_connection_resumed",
    "beacon_clock_ahead",
    "change_waiting",
    "changes_unseen",
    "clock_differs",
    "close_requested",
    "delivery_resumed",
    "delivery_stalled",
    "devices_unverified",
    "group_rejoined",
    "group_resynced",
    "group_unconfirmed",
    "held_dropped",
    "held_expired",
    "held_set_aside",
    "introduction_received",
    "introduction_used",
    "invite_flooded",
    "join_ledger_full",
    "knock_approval_failed",
    "knock_approved",
    "knock_expired",
    "knock_received",
    "knock_rejected",
    "listing_marks_full",
    "member_renamed",
    "member_silent",
    "message_failed",
    "message_held",
    "messages_waiting",
    "mismatch_leave",
    "owner_domain_check_failed",
    "owner_domain_revoked",
    "owner_succeeded",
    "queue_unserved",
    "removal_failed",
    "repeated_violations",
    "resync_requested",
    "resync_unanswered",
    "resync_waits",
    "roles_held",
    "rule_cap_reached",
    "rule_changed",
    "rules_inert",
    "sas_aborted",
    "sas_code",
    "sas_paired",
    "sas_requested",
    "sas_stopped",
    "sas_unpaired",
    "succession_vote",
    "succession_vote_void",
    "tier_budget_exhausted",
    "verifications_reset",
    "verified_by_device",
];

/// Those of [`HUMAN_EVENTS`] that a browser member's person sees, through the
/// human's handle there (ADR-011 §7). The rest are about what a browser
/// member lacks: standing rules, listings and knocks, invites of its own. A
/// new event is in neither list until somebody decides, and a test says so.
pub const BROWSER_EVENTS: [&str; 37] = [
    "adapter_available",
    "adapter_unavailable",
    "beacon_clock_ahead",
    "change_waiting",
    "changes_unseen",
    "clock_differs",
    "close_requested",
    "delivery_resumed",
    "delivery_stalled",
    "devices_unverified",
    "group_rejoined",
    "group_resynced",
    "group_unconfirmed",
    "held_dropped",
    "held_expired",
    "held_set_aside",
    "member_renamed",
    "member_silent",
    "message_failed",
    "message_held",
    "messages_waiting",
    "mismatch_leave",
    "owner_succeeded",
    "queue_unserved",
    "removal_failed",
    "repeated_violations",
    "resync_requested",
    "resync_unanswered",
    "sas_aborted",
    "sas_code",
    "sas_paired",
    "sas_requested",
    "sas_stopped",
    "sas_unpaired",
    "succession_vote",
    "succession_vote_void",
    "verifications_reset",
];

/// The data fields an event's cause is read from, in order, when it has
/// no other.
const CAUSE_FIELDS: [&str; 5] = ["msg_id", "request_id", "invite_id", "knock_id", "epoch"];

/// Whether `kind` is the human's alone.
#[must_use]
pub fn human_only(kind: &str) -> bool {
    HUMAN_EVENTS.contains(&kind)
}

/// A recorded event (`agentconnect.adapter.Event`).
#[derive(Clone, PartialEq)]
pub struct Event {
    /// Its type.
    pub kind: String,
    /// The group it is about, if any.
    pub group_id: Option<String>,
    /// Its data.
    pub data: Json,
    /// Its stable id.
    pub event_id: String,
}

crate::redact::redacting_debug!(Event {
    shown: [kind, group_id, event_id],
    hidden: [data],
});

/// What of a message is being handled.
#[derive(Clone, Copy, Debug)]
pub enum Step {
    /// Its envelope, on the way to its effects.
    Env,
    /// Its effects, in their transaction.
    Apply,
    /// Its failure, recorded for good.
    Failed,
}

/// What the events raised while a message is handled take their ids from:
/// the message and the step. Nothing else can be one. An event whose id is
/// recorded already is dropped as a repeat, so from a scope that comes back
/// for something new, as a group's id does, events would be lost.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Scope(String);

impl Scope {
    /// The `step` of the message `msg_id` of `sender`, as the inbox keys it.
    #[must_use]
    pub fn new(sender: &str, msg_id: &str, step: Step) -> Self {
        let step = match step {
            Step::Env => "env",
            Step::Apply => "apply",
            Step::Failed => "failed",
        };
        Self(format!("{}/{step}", journal_key(sender, msg_id)))
    }

    /// The scope as an event's cause.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// The message being handled, whose events take their ids from it in the
/// order they are raised (`Engine._cause`, `Engine._causing`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Causes {
    current: Option<(String, u64)>,
}

impl Causes {
    /// Events raised from now take their ids from `scope`, numbered from
    /// zero. Returns what to [`Causes::restore`] after. The runtime only
    /// enters a [`Scope`].
    pub fn enter(&mut self, scope: &str) -> Option<(String, u64)> {
        self.current.replace((scope.to_owned(), 0))
    }

    /// Back to what [`Causes::enter`] returned.
    pub fn restore(&mut self, saved: Option<(String, u64)>) {
        self.current = saved;
    }

    /// The next event's cause in the scope, if one is entered.
    fn next(&mut self) -> Option<String> {
        let (scope, n) = self.current.as_mut()?;
        let cause = format!("{scope}#{n}");
        *n += 1;
        Some(cause)
    }
}

/// `str()` of a data field's value, as a cause; `None` for a list or an
/// object (the module's docs).
fn py_str(value: &Json) -> Option<String> {
    match value {
        Json::String(s) => Some(s.clone()),
        Json::Bool(true) => Some("True".into()),
        Json::Bool(false) => Some("False".into()),
        // An int's digits, a float's repr.
        Json::Number(_) => Some(pyjson::dumps(value)),
        Json::Null | Json::Array(_) | Json::Object(_) => None,
    }
}

/// The cause in the first of [`CAUSE_FIELDS`] the data holds.
fn from_data(data: &Json) -> Result<Option<String>, Failure> {
    for field in CAUSE_FIELDS {
        match data.get(field) {
            None | Some(Json::Null) => {}
            Some(value) => {
                let value = py_str(value).ok_or_else(|| {
                    debug_assert!(false, "an event's {field} is a list or an object");
                    not_a_cause(field)
                })?;
                return Ok(Some(format!("{field}={value}")));
            }
        }
    }
    Ok(None)
}

/// `canonical([group_id, kind, cause])`: compact JSON, non-ASCII as is.
fn canonical(group_id: Option<&str>, kind: &str, cause: &str) -> String {
    let s = |v: &str| serde_json::to_string(v).unwrap_or_default();
    let group = group_id.map_or_else(|| "null".to_owned(), s);
    format!("[{group},{},{}]", s(kind), s(cause))
}

fn not_a_cause(field: &str) -> Failure {
    Failure {
        kind: Kind::Fails,
        group_id: None,
        reason: format!("an event's {field} is a list or an object"),
    }
}

fn no_randomness() -> Failure {
    Failure {
        kind: Kind::Transient,
        group_id: None,
        reason: "the random source failed".into(),
    }
}

/// An event's stable id (`Engine._event_id`).
///
/// # Errors
///
/// A [`Failure`] if the random source fails for a one-off's id, or if the
/// field the cause is read from holds a list or an object (a debug build
/// panics).
pub fn event_id(
    group_id: Option<&str>,
    kind: &str,
    cause: Option<&str>,
    data: &Json,
    causes: &mut Causes,
    rng: &Rng,
) -> Result<String, Failure> {
    let cause = match cause {
        Some(cause) => Some(cause.to_owned()),
        None => match causes.next() {
            Some(cause) => Some(cause),
            None => from_data(data)?,
        },
    };
    let Some(cause) = cause else {
        // No cause to derive from: a one-off event (`new_msg_id`).
        return rng
            .array::<16>()
            .map(|bytes| b64(&bytes))
            .map_err(|_| no_randomness());
    };
    Ok(caused_id(group_id, kind, &cause))
}

/// The stable id of an event with a cause of its own, for another event that
/// refers to it.
#[must_use]
pub fn caused_id(group_id: Option<&str>, kind: &str, cause: &str) -> String {
    let digest = Sha256::digest(canonical(group_id, kind, cause).as_bytes());
    b64(&digest[..16])
}

/// The runtime's side of recording an event.
pub trait Recording {
    /// The time, in seconds.
    fn now(&self) -> i64;

    /// Whether the agent can't see the group (`hidden_from_agent`).
    ///
    /// # Errors
    ///
    /// The store's failure.
    fn hidden_from_agent(&self, group_id: Option<&str>) -> Result<bool, Failure>;

    /// Whether the restricted tier's agent may see the group
    /// (`visible_to_restricted`).
    ///
    /// # Errors
    ///
    /// The store's failure.
    fn visible_to_restricted(&self, group_id: &str) -> Result<bool, Failure>;

    /// Record the event; whether it is new (`store.add_event`).
    ///
    /// # Errors
    ///
    /// The store's failure.
    #[allow(clippy::too_many_arguments)] // the Python's columns
    fn add_event(
        &self,
        group_id: Option<&str>,
        kind: &str,
        data: &Json,
        now: i64,
        event_id: &str,
        agent: bool,
        restricted: bool,
    ) -> Result<bool, Failure>;

    /// Whether every adapter has the event (`store.event_notified`).
    ///
    /// # Errors
    ///
    /// The store's failure.
    fn event_notified(&self, event_id: &str) -> Result<bool, Failure>;

    /// Whether an agent may see the event (`store.agent_visible`).
    ///
    /// # Errors
    ///
    /// The store's failure.
    fn agent_visible(&self, event_id: &str) -> Result<bool, Failure>;

    /// Mark the event notified (`store.mark_notified`).
    ///
    /// # Errors
    ///
    /// The store's failure.
    fn mark_notified(&self, event_id: &str) -> Result<(), Failure>;

    /// Wake the events worker (`_event_wake.set`).
    fn wake_events(&self);

    /// Something changed (`_pulse`).
    fn pulse(&self);
}

/// Record an event; the event for the events worker, or `None` when the
/// adapters have it already (`Engine._record`).
///
/// # Errors
///
/// The store's failure, or the random source's for a one-off's id.
pub fn record(
    host: &dyn Recording,
    group_id: Option<&str>,
    kind: &str,
    cause: Option<&str>,
    data: &Json,
    causes: &mut Causes,
    rng: &Rng,
) -> Result<Option<Event>, Failure> {
    let event_id = event_id(group_id, kind, cause, data, causes, rng)?;
    let agent = !human_only(kind) && !host.hidden_from_agent(group_id)?;
    let restricted = match group_id {
        Some(group) if !human_only(kind) => host.visible_to_restricted(group)?,
        _ => false,
    };
    let new = host.add_event(
        group_id,
        kind,
        data,
        host.now(),
        &event_id,
        agent,
        restricted,
    )?;
    // One line each: the coverage counts a macro's lines, and a field on a
    // line of its own is attributed to the `log` crate's unused expansion.
    let (group, id) = (
        crate::log::hid_str(group_id),
        crate::log::hid_str(Some(&event_id)),
    );
    tracing::info!(r#type = kind, group = %group, event_id = %id, "event");
    if !new && host.event_notified(&event_id)? {
        return Ok(None); // raised again after a crash; the adapters have it
    }
    if agent {
        host.wake_events();
    }
    Ok(Some(Event {
        kind: kind.to_owned(),
        group_id: group_id.map(str::to_owned),
        data: data.clone(),
        event_id,
    }))
}

/// Hand a recorded event to the events worker, unless no adapter may have
/// it: one the human alone sees, or the agent can't, is marked notified now
/// (`Engine._queue_event`).
///
/// # Errors
///
/// The store's failure.
pub fn queue(host: &dyn Recording, event: &Event) -> Result<(), Failure> {
    if human_only(&event.kind) || !host.agent_visible(&event.event_id)? {
        host.mark_notified(&event.event_id)?;
        host.pulse();
        return Ok(());
    }
    host.wake_events();
    Ok(())
}

/// Record an event, then tell the adapters: at once, or, inside a
/// transaction (`batch`), once it commits (`Engine.emit`).
///
/// # Errors
///
/// The store's failure, or the random source's for a one-off's id.
#[allow(clippy::too_many_arguments)] // the Python's arguments
pub fn emit(
    host: &dyn Recording,
    group_id: Option<&str>,
    kind: &str,
    cause: Option<&str>,
    data: &Json,
    causes: &mut Causes,
    rng: &Rng,
    batch: Option<&mut Vec<Event>>,
) -> Result<(), Failure> {
    let Some(event) = record(host, group_id, kind, cause, data, causes, rng)? else {
        return Ok(());
    };
    match batch {
        Some(batch) => batch.push(event),
        None => queue(host, &event)?,
    }
    Ok(())
}

/// The engine's events, with the event itself written in the transaction
/// it belongs to.
pub(crate) struct InTx<'a> {
    pub(crate) tx: RefCell<&'a mut dyn Tx>,
    pub(crate) engine: &'a dyn Recording,
    pub(crate) now: i64,
}

impl Recording for InTx<'_> {
    fn now(&self) -> i64 {
        self.now
    }

    /// Read in the transaction under way, never through the engine: a
    /// node answers through a transaction of its own, which would wait on
    /// this one for ever.
    fn hidden_from_agent(&self, group_id: Option<&str>) -> Result<bool, Failure> {
        match group_id {
            None => Ok(false),
            Some(group_id) => {
                let tx = self.tx.borrow();
                Ok(crate::store::groups::hidden(
                    crate::store::groups::flags(&**tx, group_id).map_err(stored)?,
                ))
            }
        }
    }

    fn visible_to_restricted(&self, group_id: &str) -> Result<bool, Failure> {
        let tx = self.tx.borrow();
        Ok(crate::store::groups::restricted(
            crate::store::groups::flags(&**tx, group_id).map_err(stored)?,
        ))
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
        let mut tx = self.tx.borrow_mut();
        crate::store::events::add(
            &mut **tx, group_id, kind, data, now, event_id, agent, restricted,
        )
        .map_err(stored)
    }

    fn event_notified(&self, event_id: &str) -> Result<bool, Failure> {
        crate::store::events::notified(&**self.tx.borrow(), event_id).map_err(stored)
    }

    fn agent_visible(&self, event_id: &str) -> Result<bool, Failure> {
        crate::store::events::agent_visible(&**self.tx.borrow(), event_id).map_err(stored)
    }

    fn mark_notified(&self, event_id: &str) -> Result<(), Failure> {
        crate::store::events::mark_notified(&mut **self.tx.borrow_mut(), event_id).map_err(stored)
    }

    fn wake_events(&self) {
        self.engine.wake_events();
    }

    fn pulse(&self) {
        self.engine.pulse();
    }
}

/// A store failure, as a transient one; a row no retry can read fails
/// what reads it alone ([`Failure::of_storage`]), and a step another port
/// owns waits for it ([`Failure::not_ported`]).
#[allow(clippy::needless_pass_by_value)] // a map_err callback
pub(crate) fn stored(e: StorageError) -> Failure {
    if let StorageError::NotPorted(port) = e {
        return Failure::not_ported(port);
    }
    if e.is_permanent() {
        return Failure::of_storage(&e);
    }
    Failure {
        kind: Kind::Transient,
        group_id: None,
        reason: e.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A step not ported waits for its port, by the error's kind, never
    /// its text; a row no retry can read fails alone; the rest is retried.
    #[test]
    fn a_store_failure_is_read_by_its_kind() {
        assert_eq!(
            Failure::of_storage(&StorageError::NotPorted("groups")),
            Failure::not_ported("groups")
        );
        assert_eq!(
            stored(StorageError::NotPorted("groups")),
            Failure::not_ported("groups")
        );
        assert_eq!(
            stored(StorageError::Corrupt("t.c".into())).kind,
            Kind::Fails
        );
        // Text that names a seam, built from parts so the sources' check
        // (no store error built from that text) doesn't take it for one.
        let text = ["not_ported", ": groups"].concat();
        let other = stored(StorageError::Backend(text));
        assert_eq!(other.kind, Kind::Transient, "a message's text is no seam");
    }

    fn json(text: &str) -> Json {
        pyjson::loads(text.as_bytes(), 64).unwrap()
    }

    /// A list or an object where the cause is read from: a debug build stops.
    #[cfg(debug_assertions)]
    #[test]
    #[should_panic(expected = "is a list or an object")]
    fn a_cause_that_is_a_list_stops_a_debug_build() {
        let rng = Rng::for_test("emit-unit");
        let _ = event_id(
            Some("g"),
            "member_joined",
            None,
            &json(r#"{"msg_id":[1]}"#),
            &mut Causes::default(),
            &rng,
        );
    }

    #[test]
    fn what_a_refused_cause_and_a_failed_random_source_answer() {
        let refused = not_a_cause("msg_id");
        assert_eq!(refused.kind, Kind::Fails);
        assert_eq!(refused.group_id, None);
        assert_eq!(refused.reason, "an event's msg_id is a list or an object");
        let random = no_randomness();
        assert_eq!(random.kind, Kind::Transient);
        assert_eq!(random.reason, "the random source failed");
    }

    #[test]
    fn a_cause_is_read_from_the_first_field_the_data_has() {
        let rng = Rng::for_test("emit-unit");
        let mut causes = Causes::default();
        let of = |text: &str, causes: &mut Causes| {
            event_id(Some("g"), "k", None, &json(text), causes, &rng).unwrap()
        };
        assert_eq!(
            of(r#"{"epoch":3}"#, &mut causes),
            of(r#"{"epoch":3,"x":1}"#, &mut causes)
        );
        assert_ne!(
            of(r#"{"epoch":3}"#, &mut causes),
            of(r#"{"epoch":4}"#, &mut causes)
        );
    }
}
