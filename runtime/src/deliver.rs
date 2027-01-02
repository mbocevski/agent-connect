//! Handing the inbox's pending deliveries to the adapters, as the Python
//! runtime does (`Engine._start_deliveries`, `Engine._deliver_group` and
//! what they call; ADR-005, SPEC §7.1, §10.1, §10.4): which (group,
//! adapter) gets a worker, what a worker reads and in which order, the
//! checks before each hand-over, the delivery framed as the adapter gets it
//! now, and what is recorded after.
//!
//! The pieces they call (the store, the group's adapters and trust, the
//! adapter's hand-over, the relay's ack) are the [`Host`] trait; this is
//! their order. [`crate::delivery::Deliveries`] runs the workers.
//!
//! What a worker keeps, as the Python runtime does:
//!
//! - **Order per group and adapter.** It reads the group's pending rows
//!   the adapter hasn't taken, after its cursor, [`DELIVERY_BATCH`] at a
//!   time. A row that turns pending again behind the cursor (a held message
//!   the human approved) bumps the group's [`Cursors`] generation: the
//!   worker reads again from the start, so that row goes next.
//! - **Checked per row.** The group may have been gated (SPEC §10.4) or the
//!   adapter taken out of it, and the row settled or its sender's
//!   connection ended meanwhile.
//! - **Framed now.** Trust can change between reception and delivery: the
//!   delivery is framed with the sender's current trust, the group's tier,
//!   and which of the group's adapters it triggers.
//! - **Failures.** A delivery no adapter can write out fails alone for that
//!   adapter (acked, `message_failed`); an adapter that raises is retried
//!   after a backoff. Any other failure (the store's) ends the worker: the
//!   Python runtime's supervisor ends every worker with it and starts
//!   again after its own backoff.
//!
//! A known difference: a row whose delivery holds a lone surrogate (only
//! an older Python runtime recorded those) can't be read by the Rust store,
//! so it fails the pass rather than failing alone as undeliverable. And the
//! Python runtime coerces a stored delivery's fields (`Delivery.from_json`)
//! where this refuses a row whose fields aren't of the types either runtime
//! writes.

use std::collections::{BTreeSet, HashMap};
use std::sync::{Mutex, PoisonError};
use std::time::Duration;

use crate::admissions::Instance;
use crate::backoff::Backoff;
use crate::inbound::{BoxFuture, Failure, Kind};
use crate::json_object;
use crate::pyjson::{self, Json};

/// Pending rows a worker reads at a time (`DELIVERY_BATCH`).
pub const DELIVERY_BATCH: i64 = 100;

/// Bytes of pending deliveries past which a group's messages are no longer
/// acked early (`PENDING_MAX_BYTES`).
pub const PENDING_MAX_BYTES: i64 = 64 << 20;

/// Age of the oldest pending delivery past which the same holds
/// (`PENDING_MAX_AGE_SECS`).
pub const PENDING_MAX_AGE_SECS: i64 = crate::retention::MAILBOX_TTL_SECS;

/// The groups past their pending limits (`STALLED_KEY`).
pub const STALLED_KEY: &str = "delivery/stalled";

/// The groups none of whose listed adapters runs (`HELD_KEY`).
pub const HELD_KEY: &str = "delivery/unavailable";

/// The kind whose delivery the runtime keeps as the sender's Agent Card.
use crate::capabilities::AGENT_CARD;

/// The longest display name taken from an Agent Card.
use crate::schemas::MAX_CARD_NAME;

/// A pending inbox row (`agentconnect.store.InboxRow`, what a worker reads).
#[derive(Clone, PartialEq)]
pub struct Row {
    /// Its place in the inbox.
    pub seq: i64,
    /// The mailbox id of the instance that sent it.
    pub sender: String,
    /// Its message id.
    pub msg_id: String,
    /// The group it came in, if any.
    pub group_id: Option<String>,
    /// What the adapters get, while it is pending.
    pub delivery: Option<Json>,
}

crate::redact::redacting_debug!(Row {
    shown: [seq, sender, msg_id, group_id],
    hidden: [delivery],
});

/// A message's sender as a member of the group, as framing reads it.
#[derive(Clone, PartialEq, Eq)]
pub struct Member {
    /// Whether the instance asked about counts as verified (SPEC §11.5).
    pub verified: bool,
    /// Whether it doesn't, though another instance of its identity does
    /// (`None`: unknown).
    pub new_since_verified: Option<bool>,
    /// Its display name, if known.
    pub display_name: Option<String>,
    /// The name when verified, while `verified` and the shown name differs.
    pub name_when_verified: Option<String>,
    /// `false` when `verified` with a shown name and no name was recorded at verification.
    pub verified_name_recorded: bool,
}

// A member's display name is what the peer calls itself.
crate::redact::redacting_debug!(Member {
    shown: [verified, new_since_verified, verified_name_recorded],
    hidden: [display_name, name_when_verified],
});

/// What an adapter made of a hand-over.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Handed {
    /// The adapter has it.
    Ack,
    /// Not now: try again after a backoff.
    Retry,
    /// The adapter raised: retried.
    Raised,
    /// The adapter couldn't write it out (a `UnicodeError`): it fails alone.
    Unencodable,
}

/// Where each (group, adapter) worker has read to, and each group's
/// generation (`Engine._cursors`, `Engine._cursor_gen`).
#[derive(Debug, Default)]
pub struct Cursors {
    inner: Mutex<CursorState>,
}

#[derive(Debug, Default)]
struct CursorState {
    after: HashMap<(String, String), i64>,
    generation: HashMap<String, u64>,
}

impl Cursors {
    fn with<R>(&self, f: impl FnOnce(&mut CursorState) -> R) -> R {
        f(&mut self.inner.lock().unwrap_or_else(PoisonError::into_inner))
    }

    /// The last row `adapter` took in `group`, or 0.
    #[must_use]
    pub fn after(&self, group: &str, adapter: &str) -> i64 {
        self.with(|s| {
            s.after
                .get(&(group.to_owned(), adapter.to_owned()))
                .copied()
                .unwrap_or(0)
        })
    }

    /// The group's generation.
    #[must_use]
    pub fn generation(&self, group: &str) -> u64 {
        self.with(|s| s.generation.get(group).copied().unwrap_or(0))
    }

    /// `adapter` took row `seq` of `group`, read at `generation`: whether
    /// its worker goes on after it. Not when the group was rewound since:
    /// an older row is pending, and the worker reads from the start. One
    /// step, as the approval that rewinds may run on another thread.
    #[must_use]
    pub fn advance(&self, group: &str, adapter: &str, seq: i64, generation: u64) -> bool {
        self.with(|s| {
            if s.generation.get(group).copied().unwrap_or(0) != generation {
                return false;
            }
            s.after.insert((group.to_owned(), adapter.to_owned()), seq);
            true
        })
    }

    /// A row of `group` turned pending again: every worker of it reads
    /// from the start (`Engine._release_inbound`).
    pub fn rewind(&self, group: &str) {
        self.with(|s| {
            s.after.retain(|(g, _), _| g != group);
            *s.generation.entry(group.to_owned()).or_insert(0) += 1;
        });
    }
}

/// The runtime's side of delivering.
pub trait Host: Sync {
    /// The time, in seconds.
    fn now(&self) -> i64;

    /// This instance's identity.
    fn me(&self) -> &str;

    /// The workers' cursors.
    fn cursors(&self) -> &Cursors;

    /// The groups with pending rows that can be handed over, by their
    /// oldest (`store.pending_groups`).
    ///
    /// # Errors
    ///
    /// The store's failure.
    fn pending_groups(&self) -> Result<Vec<String>, Failure>;

    /// The group's pending rows (`store.pending_deliveries`).
    ///
    /// # Errors
    ///
    /// The store's failure.
    fn pending(
        &self,
        group: &str,
        limit: i64,
        adapter: Option<&str>,
        after: i64,
    ) -> Result<Vec<Row>, Failure>;

    /// A row's state (`store.inbox_row_state`).
    ///
    /// # Errors
    ///
    /// The store's failure.
    fn row_state(&self, seq: i64) -> Result<Option<String>, Failure>;

    /// The bytes of the group's pending rows and when the oldest arrived.
    ///
    /// # Errors
    ///
    /// The store's failure.
    fn pending_load(&self, group: &str) -> Result<(i64, Option<i64>), Failure>;

    /// Whether `adapter` took row `seq`.
    ///
    /// # Errors
    ///
    /// The store's failure.
    fn delivered_to(&self, seq: i64, adapter: &str) -> Result<bool, Failure>;

    /// The msg ids of the group's rows the relay kept that may be acked
    /// now, with `pending_too` also those still pending.
    ///
    /// # Errors
    ///
    /// The store's failure.
    fn take_unacked(&self, group: &str, pending_too: bool) -> Result<Vec<String>, Failure>;

    /// Mark done the group's rows every one of `names` took; how many.
    ///
    /// # Errors
    ///
    /// The store's failure.
    fn settle(&self, group: &str, names: &[String]) -> Result<i64, Failure>;

    /// `adapter` took row `seq`; whether every one of `names` has now.
    ///
    /// # Errors
    ///
    /// The store's failure.
    fn mark_delivered(&self, seq: i64, adapter: &str, names: &[String]) -> Result<bool, Failure>;

    /// The stored JSON under `key`, if any (`store.kv_get`).
    ///
    /// # Errors
    ///
    /// The store's failure, or text that isn't JSON.
    fn flags(&self, key: &str) -> Result<Option<Json>, Failure>;

    /// In one transaction: store `text` under `key` and record the event
    /// `kind` of `group`; the event to notify, unless the adapters have it.
    ///
    /// # Errors
    ///
    /// The store's failure.
    fn set_flags_and_record(
        &self,
        key: &str,
        text: &str,
        group: &str,
        kind: &str,
        cause: &str,
        data: &Json,
    ) -> Result<Option<Json>, Failure>;

    /// In one transaction: drop row `seq` and audit it as dropped because
    /// its sender's connection is ending.
    ///
    /// # Errors
    ///
    /// The store's failure.
    fn drop_ending(
        &self,
        seq: i64,
        group: &str,
        sender: &str,
        msg_id: &str,
        kind: &str,
        size: usize,
    ) -> Result<(), Failure>;

    /// Keep the Agent Card of `sender`, delivered from the inbox row `seq`, if
    /// it is the one that counts ([`crate::store::cards::keep`]); whether it is.
    ///
    /// # Errors
    ///
    /// The store's failure.
    fn put_card(
        &self,
        group: &str,
        sender: &Instance,
        seq: i64,
        body: &Json,
    ) -> Result<bool, Failure>;

    /// Set `identity`'s display name.
    ///
    /// # Errors
    ///
    /// The store's failure.
    fn set_display_name(&self, group: &str, identity: &str, name: &str) -> Result<(), Failure>;

    /// The adapters the group delivers to, in order (`adapter_names`).
    ///
    /// # Errors
    ///
    /// The store's failure.
    fn adapter_names(&self, group: &str) -> Result<Vec<String>, Failure>;

    /// The group's listed adapters when none of them runs (`unavailable`).
    ///
    /// # Errors
    ///
    /// The store's failure.
    fn unavailable(&self, group: &str) -> Result<Option<Vec<String>>, Failure>;

    /// Hold `row` for the human, with every other message of the group that
    /// waits for the agent and whose sender's device is gone, in a group that
    /// asks for verified members (SPEC §10.4). What `row` came to: if it was
    /// one of them it is held, as nobody can compare codes with such a device
    /// any more, and it would block what is behind it. One that the human
    /// released is none.
    ///
    /// # Errors
    ///
    /// The store's failure.
    fn hold_if_gone(&self, group: &str, row: &Row) -> Result<Checked, Failure>;

    /// Whether the group's deliveries wait (`_gated`, SPEC §10.4).
    ///
    /// # Errors
    ///
    /// The store's failure.
    fn gated(&self, group: &str) -> Result<bool, Failure>;

    /// Whether the connection of `identity`'s `instance` is ending
    /// (`_ending`).
    ///
    /// # Errors
    ///
    /// The store's failure.
    fn ending(&self, group: &str, identity: &str, instance: &str) -> Result<bool, Failure>;

    /// What the adapter learns about the group, if it still exists
    /// (`_view`).
    ///
    /// # Errors
    ///
    /// The store's failure.
    fn view(&self, group: &str) -> Result<Option<Json>, Failure>;

    /// The identity of `sender` as a member of the group, if it is one, with
    /// what is known of that instance: one reading, so the two never
    /// contradict each other.
    ///
    /// # Errors
    ///
    /// The store's failure.
    fn member(&self, group: &str, sender: &Instance) -> Result<Option<Member>, Failure>;

    /// A member's trust state and the anchor of the rule that connected
    /// it (`groups.trust_of`, ADR-007 Decision 2).
    ///
    /// # Errors
    ///
    /// The store's failure.
    fn trust_of(
        &self,
        group: &str,
        identity: &str,
        verified: bool,
    ) -> Result<(String, Option<String>), Failure>;

    /// The group's trust state (`_trust_state`).
    ///
    /// # Errors
    ///
    /// The store's failure.
    fn trust_state(&self, group: &str) -> Result<Json, Failure>;

    /// Whether the group is a restricted tier's (`tier_limits`).
    ///
    /// # Errors
    ///
    /// The store's failure.
    fn restricted(&self, group: &str) -> Result<bool, Failure>;

    /// Which of the group's adapters a triggering `delivery` is for
    /// (`_triggered_adapter`).
    ///
    /// # Errors
    ///
    /// The store's failure.
    fn triggered_adapter(&self, group: &str, delivery: &Json) -> Result<Option<String>, Failure>;

    /// Hand `delivery` to `adapter`.
    fn hand_over<'a>(
        &'a self,
        adapter: &'a str,
        view: &'a Json,
        delivery: &'a Json,
    ) -> BoxFuture<'a, Handed>;

    /// The `count` of a `message_failed` event for one more failure from
    /// `identity` in `group`, unless it is counted toward the next one
    /// (`_failed_report`).
    fn failed_report(&self, group: &str, identity: &str) -> Option<i64>;

    /// One failure more, or one reported now (`_failed_counted`).
    fn failed_counted(&self, group: &str, identity: &str, reported: bool);

    /// Emit an event about the group, its id derived from `cause`.
    fn emit<'a>(
        &'a self,
        group: &'a str,
        kind: &'a str,
        cause: &'a str,
        data: Json,
    ) -> BoxFuture<'a, Result<(), Failure>>;

    /// Ack `msg_id` at the relay.
    fn ack<'a>(&'a self, msg_id: &'a str) -> BoxFuture<'a, Result<(), Failure>>;

    /// Hand recorded events to the events worker (`_notify_soon`).
    fn notify(&self, events: Vec<Json>);

    /// Something changed (`_pulse`).
    fn pulse(&self);

    /// Wait out `delay` (`_sleep`).
    fn sleep(&self, delay: Duration) -> BoxFuture<'_, ()>;
}

/// What [`Host::hold_if_gone`] says of a message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Checked {
    /// Nothing keeps it from the adapter.
    Passes,
    /// It doesn't wait for the adapter any more: the human decides.
    Held,
    /// Nobody can tell yet: the group is ending, or its policy can't be read.
    /// It waits as behind a gate ([`Host::gated`]).
    Waits,
}

/// The running workers, one per (group, adapter), as [`start`] sees them:
/// the runner's.
pub trait Workers {
    /// Whether `adapter` has a worker in `group`.
    fn running(&self, group: &str, adapter: &str) -> bool;

    /// Start a worker for `adapter` in `group` ([`deliver_group`]).
    fn start(&mut self, group: &str, adapter: &str);
}

/// What [`start`] keeps between wakes: each group's adapter list when its
/// rows were last settled (`Engine._settled["inbox", group]`), and its
/// [`Cursors::generation`] then.
pub type Settled = HashMap<String, (Vec<String>, u64)>;

fn malformed(what: &str) -> Failure {
    Failure {
        kind: Kind::Fails,
        group_id: None,
        reason: format!("a stored delivery's {what} isn't what the runtime writes"),
    }
}

fn object(json: Option<&Json>, what: &str) -> Result<Vec<(String, Json)>, Failure> {
    match json {
        Some(Json::Object(members)) => Ok(members.clone()),
        _ => Err(malformed(what)),
    }
}

fn string(json: Option<&Json>, what: &str) -> Result<String, Failure> {
    match json {
        Some(Json::String(s)) => Ok(s.clone()),
        _ => Err(malformed(what)),
    }
}

fn opt_string(json: Option<&Json>, what: &str) -> Result<Option<String>, Failure> {
    match json {
        None | Some(Json::Null) => Ok(None),
        other => string(other, what).map(Some),
    }
}

fn boolean(json: Option<&Json>, default: Option<bool>, what: &str) -> Result<bool, Failure> {
    match (json, default) {
        (Some(Json::Bool(b)), _) => Ok(*b),
        (None, Some(b)) => Ok(b),
        _ => Err(malformed(what)),
    }
}

fn opt(s: Option<&String>) -> Json {
    s.map_or(Json::Null, |s| Json::String(s.clone()))
}

/// A stored delivery (`Delivery.from_json`), the dataclass's fields.
#[allow(clippy::struct_excessive_bools)] // the Python dataclass's fields
#[derive(Clone)]
struct Stored {
    group_id: String,
    msg_id: String,
    kind: String,
    body: Vec<(String, Json)>,
    identity: String,
    instance_id: String,
    display_name: Option<String>,
    verified: bool,
    trust: String,
    anchor: Option<String>,
    new_since_verified: Option<bool>,
    short_id: String,
    name_when_verified: Option<String>,
    verified_name_recorded: bool,
    to: Vec<Json>,
    addressed_to_me: bool,
    scope: String,
    trust_state: Json,
    origin: String,
    hop: Json,
    inner: Vec<(String, Json)>,
    untrusted: bool,
    frame_text: bool,
    tier: Option<String>,
}

crate::redact::redacting_debug!(Stored {
    shown: [
        group_id,
        msg_id,
        kind,
        identity,
        instance_id,
        display_name,
        verified,
        trust,
        anchor,
        new_since_verified,
        short_id,
        verified_name_recorded,
        to,
        addressed_to_me,
        scope,
        trust_state,
        origin,
        hop,
        untrusted,
        frame_text,
        tier
    ],
    hidden: [body, inner, name_when_verified],
});

impl Stored {
    fn read(d: &Json) -> Result<Self, Failure> {
        let sender = d.get("sender").ok_or_else(|| malformed("sender"))?;
        object(Some(sender), "sender")?;
        let verified = boolean(sender.get("verified"), None, "sender.verified")?;
        let trust = match sender.get("trust") {
            None => if verified { "verified" } else { "unverified" }.to_owned(),
            t => string(t, "sender.trust")?,
        };
        // A row from before the field: nothing is known of the instance.
        let new_since_verified = match sender.get("new_since_verified") {
            None => (!verified).then_some(false),
            Some(Json::Null) => None,
            b => Some(boolean(b, None, "sender.new_since_verified")?),
        };
        let to = match d.get("to") {
            Some(Json::Array(to)) if to.iter().all(|x| matches!(x, Json::String(_))) => to.clone(),
            _ => return Err(malformed("to")),
        };
        let hop = match d.get("hop") {
            Some(Json::Number(n)) if n.is_i64() || n.is_u64() => Json::Number(n.clone()),
            _ => return Err(malformed("hop")),
        };
        let trust_state = Json::Object(object(d.get("trust_state"), "trust_state")?);
        let identity = string(sender.get("identity"), "sender.identity")?;
        let short_id = match sender.get("short_id") {
            Some(Json::String(s)) if !s.is_empty() => s.clone(),
            _ => crate::names::identity_short_id(&identity).unwrap_or_default(),
        };
        let name_when_verified = opt_string(
            sender.get("name_when_verified"),
            "sender.name_when_verified",
        )?;
        let verified_name_recorded = boolean(
            sender.get("verified_name_recorded"),
            Some(true),
            "sender.verified_name_recorded",
        )?;
        Ok(Self {
            group_id: string(d.get("group_id"), "group_id")?,
            msg_id: string(d.get("msg_id"), "msg_id")?,
            kind: string(d.get("kind"), "kind")?,
            body: object(d.get("body"), "body")?,
            identity,
            instance_id: string(sender.get("instance_id"), "sender.instance_id")?,
            display_name: opt_string(sender.get("display_name"), "sender.display_name")?,
            verified,
            trust,
            anchor: opt_string(sender.get("anchor"), "sender.anchor")?,
            new_since_verified,
            short_id,
            name_when_verified,
            verified_name_recorded,
            to,
            addressed_to_me: boolean(d.get("addressed_to_me"), None, "addressed_to_me")?,
            scope: string(d.get("scope"), "scope")?,
            trust_state,
            origin: string(d.get("origin"), "origin")?,
            hop,
            inner: object(d.get("inner"), "inner")?,
            untrusted: boolean(d.get("untrusted"), Some(true), "untrusted")?,
            frame_text: boolean(d.get("frame_text"), Some(true), "frame_text")?,
            tier: opt_string(d.get("tier"), "tier")?,
        })
    }

    /// `Delivery.to_json`: its fields in the dataclass's order.
    fn to_json(&self) -> Json {
        let s = |v: &str| Json::String(v.to_owned());
        let mut sender_fields = vec![
            ("identity".into(), s(&self.identity)),
            ("instance_id".into(), s(&self.instance_id)),
            ("display_name".into(), opt(self.display_name.as_ref())),
            ("verified".into(), Json::Bool(self.verified)),
            ("trust".into(), s(&self.trust)),
            ("anchor".into(), opt(self.anchor.as_ref())),
            (
                "new_since_verified".into(),
                self.new_since_verified.map_or(Json::Null, Json::Bool),
            ),
            ("short_id".into(), s(&self.short_id)),
        ];
        if let Some(ref was) = self.name_when_verified {
            sender_fields.push(("name_when_verified".into(), s(was)));
        }
        if !self.verified_name_recorded {
            sender_fields.push(("verified_name_recorded".into(), Json::Bool(false)));
        }
        Json::Object(vec![
            ("group_id".into(), s(&self.group_id)),
            ("msg_id".into(), s(&self.msg_id)),
            ("kind".into(), s(&self.kind)),
            ("body".into(), Json::Object(self.body.clone())),
            ("sender".into(), Json::Object(sender_fields)),
            ("to".into(), Json::Array(self.to.clone())),
            ("addressed_to_me".into(), Json::Bool(self.addressed_to_me)),
            ("scope".into(), s(&self.scope)),
            ("trust_state".into(), self.trust_state.clone()),
            ("origin".into(), s(&self.origin)),
            ("hop".into(), self.hop.clone()),
            ("inner".into(), Json::Object(self.inner.clone())),
            ("untrusted".into(), Json::Bool(self.untrusted)),
            ("frame_text".into(), Json::Bool(self.frame_text)),
            ("tier".into(), opt(self.tier.as_ref())),
        ])
    }
}

/// Characters, as Python's `len` counts them.
fn chars(text: &str) -> usize {
    text.chars().count()
}

/// A pending delivery that the end of its sender's connection drops: its
/// row, and what the audit log records of it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Dropped {
    /// Its place in the inbox.
    pub seq: i64,
    /// Its message id (the inbox row's).
    pub msg_id: String,
    /// Its kind.
    pub kind: String,
    /// Its size, in characters of its inner message's JSON.
    pub size: usize,
}

/// What the end of a sender's connection drops of a group's pending rows
/// ([`sent_by`]).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Sent {
    /// The sender's, in order.
    pub dropped: Vec<Dropped>,
    /// Rows whose stored delivery can't be read, whoever sent them: they
    /// can never be handed over, so they go too.
    pub unreadable: Vec<Unreadable>,
}

/// A pending row whose stored delivery can't be read.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Unreadable {
    /// Its place in the inbox.
    pub seq: i64,
    /// Its message id (the inbox row's).
    pub msg_id: String,
}

/// Of a group's pending `rows`, those `identity` sent (only from its
/// `instances`, when given), for the end of its connection to drop
/// (`Engine.drop_pending_from`, `_drop_if_ending` with `sent_by`), and the
/// ones whose stored delivery can't be read. A row without a delivery or a
/// group is left alone. The Python raises on an unreadable row and the
/// whole step fails, so one bad row would keep the human from cutting a
/// sender off; here it is dropped with the rest.
#[must_use]
pub fn sent_by(rows: &[Row], identity: &str, instances: Option<&BTreeSet<String>>) -> Sent {
    let mut sent = Sent::default();
    for row in rows {
        let (Some(delivery), Some(_)) = (row.delivery.as_ref(), row.group_id.as_ref()) else {
            continue;
        };
        let Ok(stored) = Stored::read(delivery) else {
            sent.unreadable.push(Unreadable {
                seq: row.seq,
                msg_id: row.msg_id.clone(),
            });
            continue;
        };
        if stored.identity != identity
            || instances.is_some_and(|only| !only.contains(&stored.instance_id))
        {
            continue;
        }
        sent.dropped.push(Dropped {
            seq: row.seq,
            msg_id: row.msg_id.clone(),
            kind: stored.kind,
            size: chars(&pyjson::dumps(&Json::Object(stored.inner))),
        });
    }
    sent
}

/// Drop a pending delivery whose sender's connection is ending
/// (`_drop_if_ending`); whether it was dropped.
fn drop_if_ending(host: &dyn Host, row: &Row, stored: &Stored) -> Result<bool, Failure> {
    let Some(group) = row.group_id.as_deref() else {
        return Ok(false);
    };
    if !host.ending(group, &stored.identity, &stored.instance_id)? {
        return Ok(false);
    }
    let size = chars(&pyjson::dumps(&Json::Object(stored.inner.clone())));
    host.drop_ending(
        row.seq,
        group,
        &stored.identity,
        &row.msg_id,
        &stored.kind,
        size,
    )?;
    Ok(true)
}

/// The stored delivery from the instance at `mailbox`, as `adapter` gets it
/// now (`_framed`).
fn framed(
    host: &dyn Host,
    stored: &Stored,
    mailbox: &str,
    adapter: &str,
) -> Result<Stored, Failure> {
    let group = &stored.group_id;
    let sender = Instance {
        identity: stored.identity.clone(),
        instance_id: stored.instance_id.clone(),
        mailbox_id: mailbox.to_owned(),
    };
    let known = host.member(group, &sender)?;
    let verified = known.as_ref().is_some_and(|m| m.verified);
    let (trust, anchor) = host.trust_of(group, &stored.identity, verified)?;
    let mut delivery = stored.clone();
    delivery.verified = verified;
    delivery.trust = trust;
    delivery.anchor = anchor;
    delivery.new_since_verified = known.as_ref().map_or(Some(false), |m| m.new_since_verified);
    if let Some(known) = known {
        delivery.display_name = known.display_name;
        delivery.name_when_verified = known.name_when_verified;
        delivery.verified_name_recorded = known.verified_name_recorded;
    } else {
        delivery.name_when_verified = None;
        delivery.verified_name_recorded = true;
    }
    delivery.trust_state = host.trust_state(group)?;
    if host.restricted(group)? {
        // A restricted tier's group: said on every delivery, and always
        // with the §10.1 notice (ADR-007 Decision 6).
        delivery.tier = Some("restricted".into());
        delivery.frame_text = true;
    }
    if delivery.addressed_to_me {
        let mine = host.triggered_adapter(group, &delivery.to_json())?;
        delivery.addressed_to_me = mine.as_deref() == Some(adapter);
    }
    Ok(delivery)
}

/// Keep a peer's Agent Card, and the name in it, once its delivery passed
/// the SPEC §10.4 gate and the safety policy (`_keep_card`).
fn keep_card(host: &dyn Host, row: &Row, delivery: &Stored) -> Result<(), Failure> {
    let identity = &delivery.identity;
    if delivery.kind != AGENT_CARD || identity == host.me() {
        return Ok(());
    }
    let body = Json::Object(delivery.body.clone());
    let sender = Instance {
        identity: identity.clone(),
        instance_id: delivery.instance_id.clone(),
        mailbox_id: row.sender.clone(),
    };
    if host.put_card(&delivery.group_id, &sender, row.seq, &body)?
        && let Some(Json::String(name)) = body.get("name")
        && !name.is_empty()
    {
        let name: String = name.chars().take(MAX_CARD_NAME).collect();
        host.set_display_name(&delivery.group_id, identity, &name)?;
    }
    Ok(())
}

/// Give `adapter` one delivery (`_hand_over`): one it can't write out
/// fails alone for it, and is acked; one it raised on is retried.
async fn hand_over(
    host: &dyn Host,
    adapter: &str,
    view: &Json,
    delivery: &Stored,
) -> Result<bool, Failure> {
    match host.hand_over(adapter, view, &delivery.to_json()).await {
        Handed::Ack => Ok(true),
        Handed::Retry => Ok(false),
        Handed::Raised => {
            // The adapter's error stays at its boundary: nothing it quoted.
            tracing::warn!("adapter_deliver_failed");
            Ok(false)
        }
        Handed::Unencodable => {
            undeliverable(host, delivery, adapter).await?;
            Ok(true)
        }
    }
}

/// A delivery that can't be written out fails alone for `adapter`: the
/// human hears, at most once per sender, group and window
/// (`_undeliverable`).
async fn undeliverable(host: &dyn Host, delivery: &Stored, adapter: &str) -> Result<(), Failure> {
    let (group, identity) = (&delivery.group_id, &delivery.identity);
    tracing::warn!(group = %crate::log::hid_str(Some(group)), adapter, "delivery_unencodable");
    let count = host.failed_report(group, identity);
    if let Some(count) = count {
        let cause = format!("{}/{adapter}/unencodable", delivery.msg_id);
        let data = json_object! {
            "sender": identity.as_str(),
            "msg_id": delivery.msg_id.as_str(),
            "message_kind": delivery.kind.as_str(),
            "reason": "unencodable",
            "count": u64::try_from(count).unwrap_or(u64::MAX),
        };
        host.emit(group, "message_failed", &cause, data).await?;
    }
    host.failed_counted(group, identity, count.is_some());
    Ok(())
}

/// A JSON object's members: `dict(json.loads(raw))`.
fn flags(host: &dyn Host, key: &str) -> Result<Vec<(String, Json)>, Failure> {
    members(host.flags(key)?, key)
}

/// The members of the stored JSON `found` under `key`.
fn members(found: Option<Json>, key: &str) -> Result<Vec<(String, Json)>, Failure> {
    match found {
        None => Ok(Vec::new()),
        Some(Json::Object(members)) => Ok(members),
        Some(_) => Err(malformed(key)),
    }
}

/// `d[key] = value` on a Python dict: in place if present, else last.
fn put(map: &mut Vec<(String, Json)>, key: &str, value: Json) {
    if let Some(slot) = map.iter_mut().find(|(k, _)| k == key) {
        slot.1 = value;
    } else {
        map.push((key.to_owned(), value));
    }
}

/// `d.pop(key)`.
fn pop(map: &mut Vec<(String, Json)>, key: &str) -> Json {
    let at = map.iter().position(|(k, _)| k == key);
    at.map_or(Json::Null, |i| map.remove(i).1)
}

fn names_json(names: &[String]) -> Json {
    Json::Array(names.iter().map(|n| Json::String(n.clone())).collect())
}

fn obj(members: Vec<(&str, Json)>) -> Json {
    Json::Object(
        members
            .into_iter()
            .map(|(k, v)| (k.to_owned(), v))
            .collect(),
    )
}

fn int(n: i64) -> Json {
    Json::Number(n.into())
}

/// What the held check reads and records (`_check_held`): a [`Host`]'s
/// own, or a route's that changed the group's adapters.
pub trait Held {
    /// The time, in seconds.
    fn now(&self) -> i64;

    /// The stored JSON under `key`, if any (`store.kv_get`).
    ///
    /// # Errors
    ///
    /// The store's failure, or text that isn't JSON.
    fn flags(&self, key: &str) -> Result<Option<Json>, Failure>;

    /// The group's listed adapters when none of them runs (`unavailable`).
    ///
    /// # Errors
    ///
    /// The store's failure.
    fn unavailable(&self, group: &str) -> Result<Option<Vec<String>>, Failure>;

    /// The adapters the group delivers to, in order (`adapter_names`).
    ///
    /// # Errors
    ///
    /// The store's failure.
    fn adapter_names(&self, group: &str) -> Result<Vec<String>, Failure>;

    /// Store `text` under `key` and record the event `kind` of `group`,
    /// together; the event to notify, unless the adapters have it.
    ///
    /// # Errors
    ///
    /// The store's failure.
    fn set_flags_and_record(
        &self,
        key: &str,
        text: &str,
        group: &str,
        kind: &str,
        cause: &str,
        data: &Json,
    ) -> Result<Option<Json>, Failure>;
}

/// A [`Host`] as the held check reads it.
struct AsHeld<'h>(&'h dyn Host);

impl Held for AsHeld<'_> {
    fn now(&self) -> i64 {
        self.0.now()
    }
    fn flags(&self, key: &str) -> Result<Option<Json>, Failure> {
        self.0.flags(key)
    }
    fn unavailable(&self, group: &str) -> Result<Option<Vec<String>>, Failure> {
        self.0.unavailable(group)
    }
    fn adapter_names(&self, group: &str) -> Result<Vec<String>, Failure> {
        self.0.adapter_names(group)
    }
    fn set_flags_and_record(
        &self,
        key: &str,
        text: &str,
        group: &str,
        kind: &str,
        cause: &str,
        data: &Json,
    ) -> Result<Option<Json>, Failure> {
        self.0
            .set_flags_and_record(key, text, group, kind, cause, data)
    }
}

/// Tell the human, once each way, when none of the group's listed
/// adapters runs and when one does again (`_check_held`): the event to
/// notify, if one was recorded.
///
/// # Errors
///
/// The store's failure, or held groups stored as something other than a
/// JSON object.
pub fn check_held(host: &dyn Held, group: &str) -> Result<Vec<Json>, Failure> {
    let mut held = members(host.flags(HELD_KEY)?, HELD_KEY)?;
    let names = host.unavailable(group)?;
    // `held.get(group)`: a key holding null counts as absent.
    let was = held.iter().any(|(k, v)| k == group && *v != Json::Null);
    if names.is_none() != was {
        return Ok(Vec::new());
    }
    let (kind, data) = if let Some(names) = names {
        put(&mut held, group, names_json(&names));
        tracing::warn!(group = %crate::log::hid_str(Some(group)), "group_delivery_held");
        ("adapter_unavailable", names_json(&names))
    } else {
        pop(&mut held, group);
        ("adapter_available", names_json(&host.adapter_names(group)?))
    };
    let cause = format!("{kind}/{}/{}", host.now(), held.len());
    let text = pyjson::dumps(&Json::Object(held));
    let data = obj(vec![("adapters", data)]);
    let event = host.set_flags_and_record(HELD_KEY, &text, group, kind, &cause, &data)?;
    Ok(event.into_iter().collect())
}

fn pending_over(host: &dyn Host, group: &str) -> Result<bool, Failure> {
    let (size, oldest) = host.pending_load(group)?;
    Ok(size > PENDING_MAX_BYTES
        || oldest.is_some_and(|oldest| host.now() - oldest > PENDING_MAX_AGE_SECS))
}

/// Past its pending limits a group's messages are no longer acked early;
/// below them again, what waited is acked (`_check_stalled`). The events,
/// and the msg ids to ack now.
fn check_stalled(host: &dyn Host, group: &str) -> Result<(Vec<Json>, Vec<String>), Failure> {
    let mut stalled = flags(host, STALLED_KEY)?;
    let over = pending_over(host, group)?;
    if over == stalled.iter().any(|(k, _)| k == group) {
        return Ok((Vec::new(), Vec::new()));
    }
    let (size, oldest) = host.pending_load(group)?;
    let (kind, data, acks) = if over {
        // Behind: the adapters that haven't taken the oldest pending row.
        let oldest_row = host.pending(group, 1, None, 0)?;
        let mut behind = Vec::new();
        for name in host.adapter_names(group)? {
            if let Some(row) = oldest_row.first()
                && !host.delivered_to(row.seq, &name)?
            {
                behind.push(name);
            }
        }
        put(&mut stalled, group, names_json(&behind));
        let data = obj(vec![
            ("adapters", names_json(&behind)),
            ("bytes", int(size)),
            ("since", oldest.map_or(Json::Null, int)),
        ]);
        tracing::warn!(group = %crate::log::hid_str(Some(group)), "group_delivery_stalled");
        ("delivery_stalled", data, Vec::new())
    } else {
        let data = obj(vec![("adapters", pop(&mut stalled, group))]);
        ("delivery_resumed", data, host.take_unacked(group, true)?)
    };
    let cause = format!("{kind}/{}/{}", host.now(), stalled.len());
    let text = pyjson::dumps(&Json::Object(stalled));
    let event = host.set_flags_and_record(STALLED_KEY, &text, group, kind, &cause, &data)?;
    Ok((event.into_iter().collect(), acks))
}

/// A row of the group is done, or an adapter of it waited out a backoff:
/// ack what the relay kept for rows that are done, and see where the group
/// stands against its pending limits (`_release`).
///
/// # Errors
///
/// The store's failure, or the ack's.
pub async fn release(host: &dyn Host, group: &str) -> Result<(), Failure> {
    let (events, mut acks) = check_stalled(host, group)?;
    acks.extend(host.take_unacked(group, false)?);
    for msg_id in &acks {
        host.ack(msg_id).await?;
    }
    host.notify(events);
    Ok(())
}

/// A worker for every group and adapter with rows it can take that has
/// none yet, and where each group's
/// deliveries stand: held for its adapters, stalled past its limits
/// (`_start_deliveries`).
///
/// # Errors
///
/// The store's failure, or an ack's. The runner ends every worker then,
/// as the Python runtime's supervisor does.
pub async fn start(
    host: &dyn Host,
    settled: &mut Settled,
    workers: &mut (dyn Workers + Send),
) -> Result<(), Failure> {
    let mut events = Vec::new();
    let mut acks = Vec::new();
    let pending = host.pending_groups()?;
    let mut groups = pending.clone();
    for (group, _) in flags(host, STALLED_KEY)? {
        if !groups.contains(&group) {
            groups.push(group);
        }
    }
    for group in &groups {
        let (got, ack) = check_stalled(host, group)?;
        events.extend(got);
        acks.extend(ack);
    }
    for group in &pending {
        events.extend(check_held(&AsHeld(host), group)?);
        let names = host.adapter_names(group)?;
        if names.is_empty() {
            continue; // held for its adapters, or none registered
        }
        // Taken by every adapter it still goes to (its list changed, or the
        // human released a message they had already): done. Only then, not
        // on every wake.
        let now = (names.clone(), host.cursors().generation(group));
        if settled.get(group) != Some(&now) {
            settled.insert(group.clone(), now);
            if host.settle(group, &names)? != 0 {
                acks.extend(host.take_unacked(group, false)?);
                host.pulse();
            }
        }
        if host.gated(group)? {
            continue;
        }
        for name in &names {
            if !workers.running(group, name) {
                workers.start(group, name);
            }
        }
    }
    for msg_id in &acks {
        host.ack(msg_id).await?;
    }
    host.notify(events);
    Ok(())
}

/// What one batch of a worker's pass came to.
enum Batch {
    /// The group was gated, or the adapter taken out of it: the worker ends,
    /// and the next wake looks again.
    Gone,
    /// The adapter asked for a retry: wait out the backoff.
    Retry,
    /// This many rows were handed over (or read again from the start).
    Read(usize),
}

/// One group's pending deliveries to one adapter, in order, until none is
/// left that it can take now; a retry waits out `backoff`
/// (`_deliver_group`).
///
/// # Errors
///
/// The store's failure, a stored delivery that isn't what the runtime
/// writes, or an ack's: the worker ends.
pub async fn deliver_group(
    host: &dyn Host,
    group: &str,
    adapter: &str,
    backoff: &mut Backoff,
) -> Result<(), Failure> {
    loop {
        match batch(host, group, adapter, backoff).await? {
            Batch::Gone | Batch::Read(0) => return Ok(()),
            Batch::Read(_) => {}
            Batch::Retry => {
                host.sleep(backoff.next_duration()).await;
                // Old pending messages stall it by age alone.
                release(host, group).await?;
            }
        }
    }
}

async fn batch(
    host: &dyn Host,
    group: &str,
    adapter: &str,
    backoff: &mut Backoff,
) -> Result<Batch, Failure> {
    let cursors = host.cursors();
    let generation = cursors.generation(group);
    let rows = host.pending(
        group,
        DELIVERY_BATCH,
        Some(adapter),
        cursors.after(group, adapter),
    )?;
    let mut delivered = 0;
    for row in rows {
        // Each row, not each batch: the human may have taken this adapter
        // out of the group meanwhile, or the row was settled.
        let names = host.adapter_names(group)?;
        if host.gated(group)? || !names.iter().any(|n| n == adapter) {
            return Ok(Batch::Gone);
        }
        let Some(stored) = row.delivery.as_ref() else {
            continue;
        };
        if host.row_state(row.seq)?.as_deref() != Some("pending") {
            continue;
        }
        let stored = Stored::read(stored)?;
        if drop_if_ending(host, &row, &stored)? {
            continue;
        }
        match host.hold_if_gone(group, &row)? {
            Checked::Passes => {}
            Checked::Held => {
                // Fewer are pending now: what the relay waits for may go.
                release(host, group).await?;
                continue;
            }
            Checked::Waits => return Ok(Batch::Gone),
        }
        let delivery = framed(host, &stored, &row.sender, adapter)?;
        let Some(view) = host.view(&delivery.group_id)? else {
            continue;
        };
        keep_card(host, &row, &delivery)?;
        if !hand_over(host, adapter, &view, &delivery).await? {
            return Ok(Batch::Retry);
        }
        // Recorded per adapter; done once every adapter has it.
        if host.mark_delivered(row.seq, adapter, &names)? {
            release(host, group).await?;
        }
        delivered += 1;
        if !cursors.advance(group, adapter, row.seq, generation) {
            // An older row became pending meanwhile: read again from the
            // start, so it comes next.
            break;
        }
        backoff.reset();
        host.pulse();
    }
    Ok(Batch::Read(delivered))
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod debug_tests {
    use super::*;

    /// A stored delivery's body and inner message are not printed.
    #[test]
    fn a_stored_delivery_hides_its_body_and_its_inner_message() {
        let secret = || {
            vec![(
                "text".to_owned(),
                Json::String("the-hidden-content-0xC0FFEE".into()),
            )]
        };
        let stored = Stored {
            group_id: "the-shown-field".into(),
            msg_id: "m".into(),
            kind: "a2a.message".into(),
            body: secret(),
            identity: "id".into(),
            instance_id: "i".into(),
            display_name: None,
            verified: false,
            trust: "unverified".into(),
            anchor: None,
            new_since_verified: Some(false),
            short_id: String::new(),
            name_when_verified: Some("the-hidden-content-0xC0FFEE".into()),
            verified_name_recorded: true,
            to: vec![],
            addressed_to_me: true,
            scope: "group".into(),
            trust_state: Json::Null,
            origin: "agent".into(),
            hop: Json::Null,
            inner: secret(),
            untrusted: true,
            frame_text: false,
            tier: None,
        };
        for output in [format!("{stored:?}"), format!("{stored:#?}")] {
            assert!(!output.contains("0xC0FFEE"), "{output}");
            assert!(output.contains("the-shown-field"), "{output}");
            assert!(output.contains("body: [redacted]"), "{output}");
            assert!(output.contains("inner: [redacted]"), "{output}");
        }
    }
}
