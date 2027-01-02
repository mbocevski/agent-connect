//! Queueing a message on the node (`Engine.queue_message`, `_enqueue`): the
//! host of [`send::queue_message`] over the caller's transaction ([`InTx`],
//! lent whole), so a queued message and what it records commit with the
//! route or the effects that queued it.
//!
//! The safety policy clears the message on that transaction, so its
//! decision and its tier budget slot commit or roll back with the outbox
//! row. The message's own writes (its hop, its task links, its audit row,
//! its outbox row and its transcript) are one step, all or none
//! ([`store::savepoint`]): a step that fails leaves nothing of it, even if
//! the caller goes on and commits. A refused message's audit row is the
//! caller's to keep: it is written whatever the caller does next, as the
//! Python writes it outside the message's transaction. The outbox wakes once
//! the caller's transaction commits ([`InTx::wake_outbox`]), and its worker
//! seals and sends the row.
//!
//! What isn't ported yet is a seam, naming its port and failing the whole
//! of it: a hold, when the group requires the human's approval (the holds
//! port). A `moderated` floor's request asks whom the floor register reads
//! as its moderator and holder, on the same transaction. A
//! question that can't fail and meets a store failure records it and
//! answers the strict value; the message then fails on it.

use std::cell::{Cell, RefCell};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use serde_json::{Map, Value};
use tokio::sync::Notify;

use super::Node;
use super::inbound::{not_ported, storage};
use super::tx::InTx;
use crate::after_commit;
use crate::errors::ApiError;
use crate::floor::addressed_to_me;
use crate::inbound::Failure;
use crate::limits::{MAX_RECIPIENTS, TASK_UPDATE_KINDS, U32_MAX};
use crate::make::{REQUEST_KINDS, request_task};
use crate::platform::{StorageError, Timer, Transport, Tx};
use crate::policy::{Decision, TERMINAL_STATES, acts_on, task_of, task_state};
use crate::pyjson::{self, Json};
use crate::recipients::{self, Candidate};
use crate::send::{
    self, Cleared, MAX_REPLY_TO, Message, QueueError, QueueHost, QueueTx, Recipients, RecordSteps,
    Safety, Stop,
};
use crate::store::policy::{AuditRow, TranscriptKeep, TranscriptRow, audit_add, transcript_add};
use crate::store::{self, GroupRow, MemberRow, inbox, members, outbox, tasks, trust};

/// What queueing keeps on the node.
#[derive(Default)]
pub(super) struct SendState {
    /// Wakes the outbox worker (`_outbox_wake`).
    wake: Notify,
    /// Wakes the watch over changes that wait ([`super::waiting`]).
    changes: Notify,
    /// The outbox's wake-ups, for the node's own checks.
    wakes: AtomicU64,
    /// Called at each wake, for a test to see what the outbox would find.
    #[cfg(test)]
    pub(super) on_wake: std::sync::Mutex<Option<Box<dyn Fn() + Send>>>,
}

impl SendState {
    fn wake_outbox(&self) {
        #[cfg(test)]
        if let Some(hook) = self.on_wake.lock().unwrap().as_ref() {
            hook();
        }
        self.wakes.fetch_add(1, Ordering::SeqCst);
        self.wake.notify_one();
        self.changes.notify_one();
    }
}

impl<T: Transport + 'static, M: Timer + 'static> Node<T, M> {
    /// Wake the outbox worker: a row was queued.
    pub(super) fn wake_outbox(&self) {
        self.send.wake_outbox();
    }

    /// Wake the outbox worker once the transaction open on this thread
    /// commits, or now if none is: a pass that ran before the commit would
    /// not find the row and sleep on.
    pub(super) fn wake_outbox_after_commit(&self) {
        let send = Arc::clone(&self.send);
        after_commit::after_commit(Box::new(move || send.wake_outbox()));
    }

    /// Resolves once the outbox is woken (at once if it was woken since
    /// the worker last waited).
    pub(super) fn outbox_woken(&self) -> tokio::sync::futures::Notified<'_> {
        self.send.wake.notified()
    }

    /// Wake the watch over what waits, as [`Self::wake_outbox_after_commit`].
    pub(super) fn wake_changes(&self) {
        let send = Arc::clone(&self.send);
        after_commit::after_commit(Box::new(move || send.changes.notify_one()));
    }

    /// Resolves once a row was queued since the watch over the waiting
    /// changes last looked.
    pub(super) fn changes_woken(&self) -> tokio::sync::futures::Notified<'_> {
        self.send.changes.notified()
    }

    /// How many times the outbox was woken.
    #[must_use]
    pub fn outbox_wakes(&self) -> u64 {
        self.send.wakes.load(Ordering::SeqCst)
    }
}

/// A store failure, as a queue's step reports it.
#[allow(clippy::needless_pass_by_value)] // a `map_err` callback
fn stopped(e: StorageError) -> Stop {
    Stop::Error(e.to_string())
}

/// `inner` as the policy and the task tables read it.
fn as_map(inner: &Json) -> Map<String, Value> {
    match serde_json::from_str::<Value>(&pyjson::dumps(inner)) {
        Ok(Value::Object(m)) => m,
        _ => Map::new(),
    }
}

/// The `reply_to` entries the runtime reads (`_refs`; SPEC §7.2).
fn refs(inner: &Map<String, Value>) -> Vec<&str> {
    match inner.get("reply_to") {
        Some(Value::Array(refs)) => refs
            .iter()
            .take(MAX_REPLY_TO)
            .filter_map(Value::as_str)
            .collect(),
        _ => Vec::new(),
    }
}

/// The identities a message names (`_named`): its `addressee`, else its
/// `to` unless that is `["*"]`.
fn named(inner: &Map<String, Value>) -> Vec<String> {
    let strs = |list: &[Value]| list.iter().map(py_str).collect();
    match (inner.get("addressee"), inner.get("to")) {
        (Some(Value::Array(addressee)), _) => strs(addressee),
        (_, Some(Value::Array(to))) if !to.iter().any(|t| t == "*") => strs(to),
        _ => Vec::new(),
    }
}

/// `str()` of a JSON value, as the Python reads a list's items.
fn py_str(v: &Value) -> String {
    match v {
        Value::String(s) => s.clone(),
        other => pyjson::dumps(&Json::from(other)),
    }
}

/// The group's floor mode, as `str(policy.get("floor", "free"))` compares.
fn floor_of(group: &GroupRow) -> &str {
    match group.policy.get("floor") {
        None => "free",
        Some(Value::String(f)) => f.as_str(),
        Some(_) => "",
    }
}

/// The state, if this instance's task update triggers its requester as the
/// requester's grant takes it (`_own_trigger`, SPEC §9.3).
fn own_trigger_in(
    tx: &dyn Tx,
    group_id: &str,
    inner: &Map<String, Value>,
) -> Result<Option<String>, StorageError> {
    let (state, task, refs) = (task_state(inner), task_of(inner), refs(inner));
    let (Some(task), Some(first)) = (task, refs.first()) else {
        return Ok(None);
    };
    if !acts_on(state.as_deref()) {
        return Ok(None);
    }
    let entered = state.as_deref().unwrap_or("None");
    Ok(tasks::answer_triggers(tx, group_id, first, task, entered)?
        .then_some(state)
        .flatten())
}

/// The steps of a queued message's transaction, over the caller's
/// transaction lent whole.
pub(super) struct Steps<'b, 'a, T: Transport + 'static, M: Timer + 'static> {
    t: &'b InTx<'a, T, M>,
    me: String,
}

impl<'b, 'a, T: Transport + 'static, M: Timer + 'static> Steps<'b, 'a, T, M> {
    /// Over `t`, whose transaction each step lends for itself alone, so the
    /// floor register and the held queue can lend it too.
    pub(super) fn new(t: &'b InTx<'a, T, M>) -> Self {
        Self { t, me: t.node.me() }
    }

    /// Whom a `moderated` floor triggers (`FloorService.triggers`): the
    /// effective moderator and the floor holder, as the floor register
    /// reads them on the message's transaction; both `None` in any other
    /// floor mode.
    fn floor_triggers(&self, group: &GroupRow) -> Result<(Option<String>, Option<String>), Stop> {
        super::floor::triggers(self.t, &group.group_id, &group.policy)
            .map_err(|f| Stop::Error(f.reason))
    }

    /// Whom a request this instance sends asks, and its instance hint
    /// (`_request_asks`, SPEC §9.3).
    fn request_asks(
        &self,
        group: &GroupRow,
        kind: &str,
        inner: &Map<String, Value>,
    ) -> Result<(Vec<String>, Option<String>), Stop> {
        let empty = Map::new();
        let body = inner
            .get("body")
            .and_then(Value::as_object)
            .unwrap_or(&empty);
        let hint = body
            .get("metadata")
            .and_then(Value::as_object)
            .and_then(|m| m.get("instance"))
            .and_then(Value::as_str)
            .map(str::to_owned);
        let floor = floor_of(group);
        let (moderator, holder) = self.floor_triggers(group)?;
        let members = members::of(&**self.t.lend(), &group.group_id).map_err(stopped)?;
        let asked: Vec<String> = members
            .into_iter()
            .map(|m| m.identity)
            .filter(|identity| {
                *identity != self.me
                    && addressed_to_me(
                        floor,
                        inner,
                        identity,
                        hint.as_deref().unwrap_or_default(),
                        moderator.as_deref(),
                        holder.as_deref(),
                        None,
                    )
            })
            .collect();
        let Some(task) = request_task(kind, body) else {
            return Ok((asked, hint));
        };
        let owner = tasks::task_owner(&**self.t.lend(), &group.group_id, task).map_err(stopped)?;
        match owner {
            None => {
                let named = named(inner);
                Ok((
                    asked.into_iter().filter(|m| named.contains(m)).collect(),
                    hint,
                ))
            }
            Some((owner, instance)) => {
                if !asked.contains(&owner) || hint.as_ref().is_some_and(|h| *h != instance) {
                    Ok((Vec::new(), hint))
                } else {
                    Ok((vec![owner], Some(instance)))
                }
            }
        }
    }
}

impl<T: Transport + 'static, M: Timer + 'static> QueueTx for Steps<'_, '_, T, M> {
    fn record_hop(&mut self, group_id: &str, msg_id: &str, hop: i64, now: i64) -> Result<(), Stop> {
        inbox::record_hop(&mut **self.t.lend(), group_id, msg_id, hop, now).map_err(stopped)
    }

    /// A request: whom a peer's task updates answering it may trigger. A
    /// task update: the request this instance's task answers, and whether
    /// the update triggered its requester (`_record_task_links`).
    fn record_task_links(
        &mut self,
        group: &GroupRow,
        msg_id: &str,
        kind: &str,
        inner: &Json,
        task_refs: &[String],
    ) -> Result<(), Stop> {
        let inner = as_map(inner);
        let (group_id, now) = (group.group_id.as_str(), self.t.now_secs());
        if REQUEST_KINDS.contains(&kind) {
            let (asked, hint) = self.request_asks(group, kind, &inner)?;
            let empty = Map::new();
            let body = inner
                .get("body")
                .and_then(Value::as_object)
                .unwrap_or(&empty);
            let asked: Vec<&str> = asked.iter().map(String::as_str).collect();
            tasks::record_request(
                &mut **self.t.lend(),
                group_id,
                msg_id,
                request_task(kind, body),
                &asked,
                hint.as_deref(),
                now,
            )
            .map_err(stopped)?;
        }
        if let (Some(task), Some(first)) = (task_of(&inner), task_refs.first()) {
            let mut tx = self.t.lend();
            tasks::record_answered(&mut **tx, group_id, task, first, now).map_err(stopped)?;
            tasks::touch_task(&mut **tx, group_id, task, now).map_err(stopped)?;
            let state = own_trigger_in(&**tx, group_id, &inner).map_err(stopped)?;
            let terminal = state
                .as_deref()
                .is_some_and(|s| TERMINAL_STATES.contains(&s));
            tasks::answered_asked(&mut **tx, group_id, first, task, state.as_deref(), terminal)
                .map_err(stopped)?;
        }
        Ok(())
    }

    /// The decision's audit row, with its trims (`SafetyPolicy.audit`).
    fn audit(
        &mut self,
        group_id: &str,
        msg_id: &str,
        kind: &str,
        size: usize,
        decision: &Decision,
    ) -> Result<(), Stop> {
        let row = AuditRow {
            group_id,
            at: self.t.now_secs(),
            direction: "out",
            sender: &self.me,
            msg_id,
            kind,
            size: i64::try_from(size).unwrap_or(i64::MAX),
            decision: decision.verdict.as_str(),
            reason: &decision.reason,
            names: None,
        };
        audit_add(&mut **self.t.lend(), &row, self.t.node.kept.audit).map_err(stopped)
    }

    /// Held for the human's approval (`_hold_outbound`), in the message's
    /// step: the held item with its payload, and `message_held`, recorded
    /// in the transaction and told once it commits, so nothing is left to
    /// tell here. A step that fails afterwards gives them back with it.
    fn hold(
        &mut self,
        group: &GroupRow,
        payload: &Json,
        size: usize,
        _: &Cleared,
    ) -> Result<Vec<Json>, Stop> {
        // The send path made the payload: its `msg_id` is a string.
        let msg_id =
            crate::freshness::py_str(&Value::from(payload.get("msg_id").unwrap_or(&Json::Null)));
        let inner = payload.get("inner").cloned().unwrap_or(Json::Null);
        let (msg_id, instance) = (
            msg_id,
            format!("{:016x}", self.t.node.instance().instance_id()),
        );
        let item = crate::held::ToHold {
            group_id: &group.group_id,
            direction: "out",
            inner: &inner,
            sender: &self.me,
            instance: &instance,
            msg_id: &msg_id,
            size: i64::try_from(size).unwrap_or(i64::MAX),
            inbox_seq: None,
            payload: Some(payload),
        };
        crate::held::hold(&super::holds::NodeHolds::new(self.t), &item)
            .map_err(|f| Stop::Error(f.reason))
    }

    /// `_enqueue`: the outbox wakes once the transaction commits.
    fn enqueue(
        &mut self,
        kind: &str,
        group_id: &str,
        payload: &Json,
        _: &Cleared,
    ) -> Result<(), Stop> {
        let now = self.t.now_secs();
        outbox::enqueue(&mut **self.t.lend(), kind, Some(group_id), payload, now)
            .map_err(stopped)?;
        self.t.wake_outbox();
        Ok(())
    }

    fn transcribe(&mut self, group_id: &str, msg_id: &str, inner: &Json) -> Result<(), Stop> {
        transcribe_out(self.t, &mut **self.t.lend(), group_id, msg_id, inner)
    }
}

/// This instance's message `msg_id` in full, if the group keeps a
/// transcript (`SafetyPolicy.transcribe`), with its trims, on `tx`: a sent
/// message, and an approved held send.
///
/// # Errors
///
/// The store's.
pub(super) fn transcribe_out<T: Transport + 'static, M: Timer + 'static>(
    t: &InTx<'_, T, M>,
    tx: &mut dyn Tx,
    group_id: &str,
    msg_id: &str,
    inner: &Json,
) -> Result<(), Stop> {
    let settings = t.node.safety.settings(&*tx, group_id)?;
    if settings.get("transcript").and_then(Value::as_bool) != Some(true) {
        return Ok(());
    }
    let knob = |name: &str| settings.get(name).and_then(Value::as_i64).unwrap_or(0);
    let kind = match inner.get("kind") {
        Some(Json::String(kind)) => kind.as_str(),
        _ => "None",
    };
    let me = t.node.me();
    let row = TranscriptRow {
        group_id,
        at: t.now_secs(),
        direction: "out",
        sender: &me,
        msg_id,
        kind,
        inner,
    };
    let keep = TranscriptKeep {
        rows: knob("transcript_max_rows"),
        sender_rows: knob("transcript_max_rows_per_sender"),
        group_bytes: knob("transcript_max_group_bytes"),
        total_bytes: t.node.kept.transcript_bytes,
    };
    transcript_add(tx, &row, keep).map_err(stopped)
}

/// What queueing a message on the node answers: queued (its msg id, and
/// `queued` or `held`), refused (the caller's answer), or a failure that
/// rolls the caller's transaction back (a seam's included).
#[derive(Debug)]
pub enum Queued {
    /// Queued or held: the message's id, and which.
    Done(String, &'static str),
    /// Refused: the caller's answer.
    Refused(ApiError),
}

/// [`send::queue_message`]'s host over the caller's transaction.
struct Sender<'b, 'a, T: Transport + 'static, M: Timer + 'static> {
    t: &'b InTx<'a, T, M>,
    me: String,
    instance: String,
    /// The port a seam hit, if one did: the first one.
    seam: Cell<Option<&'static str>>,
    /// A store failure a question that can't fail met, if one did.
    failure: RefCell<Option<Failure>>,
    /// Whom the message is for, once that is settled.
    recipients: RefCell<Recipients>,
}

impl<T: Transport + 'static, M: Timer + 'static> Sender<'_, '_, T, M> {
    /// Record that queueing reached `port`'s seam: no step of the send
    /// path is one now, so only the tests of what a seam does use it.
    #[cfg(test)]
    fn hit(&self, port: &'static str) {
        if self.seam.get().is_none() {
            self.seam.set(Some(port));
        }
    }

    fn stored<R>(&self, f: impl FnOnce(&mut dyn Tx) -> Result<R, StorageError>) -> Result<R, Stop> {
        self.t.stored(f).map_err(|f| Stop::Error(f.reason))
    }
}

/// The SPEC §10.3 hop of an agent message and the ids it replies to
/// (`_reply_hop`): one more than the largest of the messages it replies
/// to, and of the last that triggered this instance, never past a u32.
pub(super) fn reply_hop(
    tx: &dyn Tx,
    group_id: &str,
    reply_to: &[String],
) -> Result<(i64, Vec<String>), StorageError> {
    let mut refs: Vec<String> = reply_to.iter().take(MAX_REPLY_TO).cloned().collect();
    let asked: Vec<&str> = refs.iter().map(String::as_str).collect();
    let hop = hop_after(tx, group_id, &asked, after_trigger(tx, group_id)?)?;
    let last = store::kv::get(tx, &format!("trigger_msg/{group_id}"))?.unwrap_or_default();
    if refs.is_empty() && !last.is_empty() {
        refs = vec![last];
    }
    Ok((hop, refs))
}

/// One more than the hop of the last message that triggered this instance
/// since the last resume.
pub(super) fn after_trigger(tx: &dyn Tx, group_id: &str) -> Result<i64, StorageError> {
    let hop = store::kv::get(tx, &format!("trigger_hop/{group_id}"))?;
    hop.map_or(Ok(0), |hop| hop.trim().parse::<i64>())
        .map(|hop| hop.saturating_add(1))
        .map_err(|_| StorageError::Corrupt("kv.trigger_hop".into()))
}

/// One more than the largest known hop of the messages `refs`, at least
/// `least`, never past a u32.
pub(super) fn hop_after(
    tx: &dyn Tx,
    group_id: &str,
    refs: &[&str],
    least: i64,
) -> Result<i64, StorageError> {
    let named = inbox::hops(tx, group_id, refs)?.into_iter().max();
    let hop = named.map_or(least, |max| least.max(max.saturating_add(1)));
    Ok(hop.min(i64::try_from(U32_MAX).unwrap_or(i64::MAX)))
}

impl<T: Transport + 'static, M: Timer + 'static> Sender<'_, '_, T, M> {
    /// `reply_to` for an agent's task update sent without one
    /// (`_task_request`): the request whose task it is, else the last
    /// message from the addressee that triggered this instance.
    fn task_request(
        tx: &dyn Tx,
        group_id: &str,
        kind: &str,
        body: &Map<String, Value>,
        addressee: Option<&[String]>,
    ) -> Result<Option<Vec<String>>, Stop> {
        if !TASK_UPDATE_KINDS.contains(&kind) {
            return Ok(None);
        }
        if let Some(task) = body
            .get("taskId")
            .and_then(Value::as_str)
            .filter(|t| !t.is_empty())
            && let Some(known) = tasks::answered_request(tx, group_id, task).map_err(stopped)?
        {
            return Ok(Some(vec![known]));
        }
        if let Some(first) = addressee.and_then(<[String]>::first) {
            let last =
                store::kv::get(tx, &format!("trigger_from/{group_id}/{first}")).map_err(stopped)?;
            if let Some(last) = last.filter(|l| !l.is_empty()) {
                return Ok(Some(vec![last]));
            }
        }
        Ok(None)
    }
}

impl<T: Transport + 'static, M: Timer + 'static> Sender<'_, '_, T, M> {
    /// The members of `rows`, as the group's view shows them, and this
    /// identity as the sender.
    fn candidates(&self, group_id: &str, rows: Vec<MemberRow>) -> Result<Vec<Candidate>, Stop> {
        let known = self.stored(|tx| store::admissions::load(tx, group_id))?;
        rows.into_iter()
            .map(|r| {
                if r.identity == self.me {
                    let others = r.instances.len() > 1;
                    return Ok(Candidate::own(r.identity, r.display_name, others));
                }
                let verified = known
                    .all()
                    .iter()
                    .filter(|a| a.in_group && a.confirmed && a.instance.identity == r.identity)
                    .count();
                let (trust, anchor, nv) = self.stored(|tx| {
                    let (trust, anchor) =
                        super::decide::trust_of(tx, group_id, &r.identity, r.verified)?;
                    let nv = store::names::view(
                        tx,
                        group_id,
                        &r.identity,
                        &self.me,
                        r.display_name.as_deref(),
                        r.verified || verified > 0,
                    )?;
                    Ok((trust, anchor, nv))
                })?;
                let state = crate::names::state_text(
                    crate::names::sender_state(r.verified, None, &trust, anchor.as_deref()),
                    &crate::names::Said {
                        name: r.display_name.as_deref(),
                        when_verified: nv.name_when_verified.as_deref(),
                        recorded: nv.verified_name_recorded,
                        devices: Some((verified, r.instances.len())),
                    },
                );
                Ok(Candidate::new(r.identity, r.display_name, &state))
            })
            .collect()
    }
}

impl<T: Transport + 'static, M: Timer + 'static> QueueHost for Sender<'_, '_, T, M> {
    fn me(&self) -> &str {
        &self.me
    }

    fn instance_id(&self) -> &str {
        &self.instance
    }

    fn now(&self) -> i64 {
        self.t.now_secs()
    }

    fn group(&self, group_id: &str) -> Result<Option<GroupRow>, Stop> {
        self.stored(|tx| store::groups::get(tx, group_id))
    }

    /// Whether a connection in the group is ending (`Store.auto_ending`).
    fn auto_ending(&self, group_id: &str) -> Result<bool, Stop> {
        Ok(!self.stored(|tx| trust::ending(tx, group_id))?.is_empty())
    }

    fn agent_is_out(&self, group_id: &str) -> Result<bool, Stop> {
        self.stored(|tx| store::leaves::agent_is_out(tx, group_id))
    }

    /// An agent's message's hop, the ids it replies to and the task ones
    /// among them (`_agent_refs`): a task update that replies only to the
    /// last trigger (a bystander's, maybe) names none.
    fn agent_refs(
        &self,
        group_id: &str,
        kind: &str,
        body: &Json,
        reply_to: Option<&[String]>,
        addressee: Option<&[String]>,
    ) -> Result<(i64, Vec<String>, Vec<String>), QueueError> {
        let body = as_map(body);
        let tx = self.t.lend();
        let named = match reply_to {
            Some(refs) if !refs.is_empty() => Some(refs.to_vec()),
            _ => Self::task_request(&**tx, group_id, kind, &body, addressee)?,
        };
        let named_any = named.as_ref().is_some_and(|n| !n.is_empty());
        let (hop, mut refs) =
            reply_hop(&**tx, group_id, named.as_deref().unwrap_or_default()).map_err(stopped)?;
        if !named_any && TASK_UPDATE_KINDS.contains(&kind) {
            refs = Vec::new();
        }
        let task_refs = if named_any { refs.clone() } else { Vec::new() };
        Ok((hop, refs, task_refs))
    }

    fn recipients(&self, m: &Message) -> Result<Recipients, QueueError> {
        let everyone = |to: &String| to == recipients::EVERYONE;
        let to = m.to.as_deref().unwrap_or_default();
        if to.len() > MAX_RECIPIENTS {
            let message = format!("to must list at most {MAX_RECIPIENTS} members");
            return Err(QueueError::Refused(ApiError::new(
                400,
                "bad_request",
                message,
            )));
        }
        let mut out = Recipients {
            to: to.to_vec(),
            ..Recipients::default()
        };
        if to.len() > 1 || !to.iter().all(everyone) || m.addressee.is_some() {
            let rows = self.stored(|tx| members::of(tx, &m.group_id))?;
            let members: Vec<String> = rows.iter().map(|r| r.identity.clone()).collect();
            let fingerprint = |identity: &str| crate::trust::identity_fingerprint(identity).ok();
            out.to = match recipients::resolve(to, &members, fingerprint) {
                Ok(to) => to,
                Err(unresolved) => {
                    let members = self.candidates(&m.group_id, rows)?;
                    return Err(QueueError::Refused(unresolved.refusal(members)));
                }
            };
            if let Some(addressee) = &m.addressee {
                let (all, gone) = recipients::resolve_known(addressee, &members, fingerprint);
                (out.addressee, out.not_members) = (Some(all), gone);
            }
        }
        self.recipients.replace(out.clone());
        Ok(out)
    }

    /// The next per-instance inner `seq` (`Store.next_seq`), in the
    /// caller's transaction.
    fn next_seq(&self) -> Result<i64, Stop> {
        self.stored(|tx| {
            let n = store::kv::get(tx, "inner_seq")?
                .and_then(|s| s.parse::<i64>().ok())
                .unwrap_or(0)
                + 1;
            store::kv::set(tx, "inner_seq", &n.to_string())?;
            Ok(n)
        })
    }

    /// Whether the task update triggers its requester (`_own_trigger`): a
    /// store failure is the strict answer (no: the rates count it), and
    /// fails the message.
    fn own_trigger(&self, group_id: &str, inner: &Json) -> bool {
        let inner = as_map(inner);
        match self.t.stored(|tx| own_trigger_in(tx, group_id, &inner)) {
            Ok(state) => state.is_some(),
            Err(failure) => {
                self.failure.borrow_mut().get_or_insert(failure);
                false
            }
        }
    }

    fn safety(&self) -> &Safety {
        &self.t.node.safety
    }

    /// A refused message's audit row (no msg id), with its trims: the
    /// caller's transaction keeps it.
    fn audit_refused(
        &self,
        group_id: &str,
        kind: &str,
        size: usize,
        decision: &Decision,
    ) -> Result<(), Stop> {
        let row = AuditRow {
            group_id,
            at: self.t.now_secs(),
            direction: "out",
            sender: &self.me,
            msg_id: "",
            kind,
            size: i64::try_from(size).unwrap_or(i64::MAX),
            decision: decision.verdict.as_str(),
            reason: &decision.reason,
            names: None,
        };
        let keep = self.t.node.kept.audit;
        self.stored(|tx| audit_add(tx, &row, keep))
    }

    /// A random id; if the random source fails, the message fails
    /// (retried), never sent under a fixed id.
    fn new_msg_id(&self) -> String {
        self.msg_id_or_fail(self.t.node.try_new_msg_id())
    }

    /// The steps run on the caller's transaction, lent whole, as one step
    /// of it: all of them or none.
    fn record(&self, f: &mut RecordSteps<'_>) -> Result<Vec<Json>, Stop> {
        // A question that failed on the way (the message id, its own
        // trigger): nothing of the message is written, even if the caller
        // goes on and commits.
        if self.failure.borrow().is_some() {
            return Err(Stop::Transient);
        }
        let stop = RefCell::new(None);
        // One step of the caller's transaction ([`InTx::step`]): a step that
        // fails gives back what it deferred to the commit as well as its
        // writes, so a hold's `message_held` is never told for a message
        // that wasn't kept.
        let done = self.t.step(|| {
            let mut steps = Steps::new(self.t);
            f(&mut steps).map_err(|s| {
                *stop.borrow_mut() = Some(s);
                Failure {
                    kind: crate::inbound::Kind::Transient,
                    group_id: None,
                    reason: "a queue step failed".into(),
                }
            })
        });
        done.map_err(|f| stop.into_inner().unwrap_or(Stop::Error(f.reason)))
    }

    /// Only a hold tells events, and the node records a hold's in its
    /// transaction and tells them once it commits: nothing is left here.
    fn notify_soon(&self, _: Vec<Json>) {}

    /// A human's `control.resume` starts the loop guard again
    /// (`_reset_loop_guard`).
    fn reset_loop_guard(&self, group_id: &str) -> Result<(), Stop> {
        // Its lane keeps the order: what was queued before it goes first.
        self.stored(|tx| crate::groups::reset_loop_guard(tx, group_id, &[]))?;
        self.t.node.wake_groups();
        Ok(())
    }

    fn pause_group(&self, group_id: &str, reason: &str, now: i64) -> Result<(), Stop> {
        self.stored(|tx| crate::groups::pause_group(tx, group_id, "self", reason, now))
    }

    fn wake_outbox(&self) {
        self.t.wake_outbox();
    }

    /// The policy clears the message on the caller's transaction, so its
    /// decision and its budget slot commit with the outbox row.
    fn lend_tx(
        &self,
        clear: &mut dyn FnMut(&mut dyn Tx) -> Result<Cleared, Stop>,
    ) -> Result<Cleared, Stop> {
        let mut tx = self.t.lend();
        clear(&mut **tx)
    }
}

/// Why queueing in a transaction stopped: a step whose port hasn't landed
/// (its port), or a failure.
#[derive(Debug)]
pub(super) enum Unsent {
    /// A seam: the port it hit.
    Seam(&'static str),
    /// The store's failure, or the random source's.
    Failed(Failure),
}

impl From<Unsent> for Failure {
    /// A seam waits for its port; a failure is as it is.
    fn from(unsent: Unsent) -> Self {
        match unsent {
            Unsent::Seam(port) => not_ported(port),
            Unsent::Failed(failure) => failure,
        }
    }
}

impl<T: Transport + 'static, M: Timer + 'static> InTx<'_, T, M> {
    /// Queue `m` in this transaction (`Engine.queue_message`).
    ///
    /// # Errors
    ///
    /// A store failure, or a step whose port hasn't landed (named): the
    /// caller's transaction rolls back.
    pub(super) fn queue_message(&self, m: &Message) -> Result<Queued, Failure> {
        self.queue(m).map_err(Failure::from)
    }

    /// [`Self::queue_message`] for a caller's send, with whom it is for, and
    /// the port of the seam a step hit, if one did: a route answers it `501
    /// not_ported`, naming the port.
    pub(super) fn queue_message_seamed(
        &self,
        m: &Message,
    ) -> (Result<(Queued, Recipients), Failure>, Option<&'static str>) {
        match self.queue_for(m) {
            Err(Unsent::Seam(port)) => (Err(not_ported(port)), Some(port)),
            other => (other.map_err(Failure::from), None),
        }
    }

    /// [`InTx::queue_message`], a seam's port as it is: for a host that
    /// records the seams it hits. The transaction must not be lent.
    ///
    /// # Errors
    ///
    /// [`Unsent`].
    pub(super) fn queue(&self, m: &Message) -> Result<Queued, Unsent> {
        self.queue_for(m).map(|(queued, _)| queued)
    }

    fn queue_for(&self, m: &Message) -> Result<(Queued, Recipients), Unsent> {
        self.flush_due_name_before(m).map_err(Unsent::Failed)?;
        let sender = Sender {
            t: self,
            me: self.node.me(),
            instance: format!("{:016x}", self.node.instance().instance_id()),
            seam: Cell::new(None),
            failure: RefCell::new(None),
            recipients: RefCell::default(),
        };
        let queued = send::queue_message(&sender, m);
        let recipients = sender.recipients.take();
        Ok((sender.answer(queued)?, recipients))
    }
}

impl<T: Transport + 'static, M: Timer + 'static> Sender<'_, '_, T, M> {
    /// `id`, or, recording the failure, an empty one the message never
    /// goes out under.
    fn msg_id_or_fail(&self, id: Option<String>) -> String {
        id.unwrap_or_else(|| {
            self.failure
                .borrow_mut()
                .get_or_insert(storage("randomness"));
            String::new()
        })
    }

    /// What queueing answered, unless a seam was hit or a question met a
    /// store failure on the way: then that, whatever it answered.
    fn answer(self, queued: Result<(String, &'static str), QueueError>) -> Result<Queued, Unsent> {
        if let Some(port) = self.seam.get() {
            return Err(Unsent::Seam(port));
        }
        if let Some(failure) = self.failure.into_inner() {
            return Err(Unsent::Failed(failure));
        }
        match queued {
            Ok((msg_id, state)) => Ok(Queued::Done(msg_id, state)),
            Err(QueueError::Refused(refusal)) => Ok(Queued::Refused(refusal)),
            Err(QueueError::Stop(_)) => Err(Unsent::Failed(storage("queue"))),
        }
    }
}

impl<T: Transport + 'static, M: Timer + 'static> Node<T, M> {
    /// Queue `m` in a transaction of its own (`Engine.queue_message`); a
    /// route queues in its own transaction (`InTx::queue_message`).
    ///
    /// # Errors
    ///
    /// A store failure, or a step whose port hasn't landed (named): nothing
    /// is queued.
    pub fn queue_message(&self, m: &Message) -> Result<Queued, Failure> {
        self.transact(None, |t| t.queue_message(m))
    }

    /// Queue an inner message past the sender's own checks: a peer that
    /// doesn't enforce them, for a scenario that checks the receivers do.
    /// `fields` replace those this instance would write (`v`, `seq`,
    /// `sender`, `instance_id`, `to` everyone, `hop` 0, `origin` the agent),
    /// and add the rest, `kind` and `body` included. The outbox seals and
    /// sends it as any other row; nothing else of a send is recorded (no
    /// hop, task link, audit row or transcript). Its message id.
    ///
    /// # Errors
    ///
    /// The store's failure, or the random source's.
    #[cfg(any(test, feature = "testing"))]
    pub fn queue_inner_for_testing(
        &self,
        group_id: &str,
        fields: Vec<(String, Json)>,
    ) -> Result<String, Failure> {
        let msg_id = self.try_new_msg_id().ok_or_else(|| storage("randomness"))?;
        self.transact(None, |t| {
            let seq = t.stored(super::sas::next_seq)?;
            let instance = format!("{:016x}", self.instance().instance_id());
            let mut inner: Vec<(String, Json)> = vec![
                ("v".into(), Json::Number(0.into())),
                ("seq".into(), Json::Number(seq.into())),
                ("sender".into(), Json::String(self.me())),
                ("instance_id".into(), Json::String(instance)),
                ("to".into(), Json::Array(vec!["*".into()])),
                ("hop".into(), Json::Number(0.into())),
                ("origin".into(), "agent".into()),
            ];
            inner.retain(|(key, _)| fields.iter().all(|(k, _)| k != key));
            inner.extend(fields);
            let payload = Json::Object(vec![
                ("inner".into(), Json::Object(inner)),
                ("msg_id".into(), Json::String(msg_id.clone())),
            ]);
            let now = t.now_secs();
            t.stored(|tx| outbox::enqueue(tx, "app", Some(group_id), &payload, now))?;
            t.wake_outbox();
            Ok(())
        })?;
        Ok(msg_id)
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;
    use crate::inbound::Kind;
    use crate::node::test_support::{Native, end_groups, node, query};
    use crate::platform::{NativeTransport, SqlValue, Storage as _, TokioTimer};

    fn control(group_id: &str, kind: &str, body: &Value) -> Message {
        Message {
            group_id: group_id.into(),
            body: pyjson::loads(body.to_string().as_bytes(), 16).unwrap(),
            to: None,
            kind: kind.into(),
            origin: "agent".into(),
            reply_to: None,
            internal: true,
            addressee: None,
            floor_grant: false,
            daemon_control: true,
            instance: None,
        }
    }

    /// The agent's own message, as the local API queues it.
    fn agents(group_id: &str, kind: &str, body: &Value) -> Message {
        Message {
            internal: false,
            daemon_control: false,
            ..control(group_id, kind, body)
        }
    }

    fn text() -> Value {
        json!({"parts": [{"text": "hi"}]})
    }

    fn write(node: &Native, sql: &str) {
        node.databases()
            .unwrap()
            .store()
            .transaction(|tx| tx.execute(sql, &[]).map(drop))
            .unwrap();
    }

    fn overrides(node: &Native, group: &str, values: &Value) {
        node.databases()
            .unwrap()
            .store()
            .transaction(|tx| {
                store::policy::set_safety_overrides(tx, group, values.as_object().unwrap())
            })
            .unwrap();
    }

    /// Everything queueing may write.
    fn written(node: &Native) -> Vec<Vec<Vec<SqlValue>>> {
        [
            "outbox",
            "hops",
            "kv",
            "audit",
            "transcript",
            "task_requests",
            "answered_tasks",
            "tier_budgets",
        ]
        .iter()
        .map(|table| query(node, &format!("SELECT * FROM {table}")))
        .collect()
    }

    fn done(queued: Queued) -> (String, &'static str) {
        match queued {
            Queued::Done(msg_id, state) => (msg_id, state),
            Queued::Refused(e) => panic!("refused: {} {}", e.code, e.message),
        }
    }

    /// A refusal before the policy is the caller's answer, and nothing is
    /// written.
    #[tokio::test]
    async fn a_refused_message_writes_nothing() {
        let (_dir, node, _) = node();
        let before = written(&node);
        let queued = node
            .queue_message(&control(
                "no-such-group",
                "control.capabilities",
                &json!({}),
            ))
            .unwrap();
        assert!(
            matches!(&queued, Queued::Refused(e) if e.code == "not_found"),
            "{queued:?}"
        );
        assert_eq!(written(&node), before);
    }

    /// An inner message a test queues past the checks goes to the outbox with
    /// the instance's own fields but for those the test gives, and the outbox
    /// wakes. Nothing else of a send is written.
    #[tokio::test]
    async fn a_tests_own_inner_message_is_queued_unchecked() {
        let (_dir, node, group) = node();
        let wakes = node.outbox_wakes();
        let [_, hops, _, audit, ..] = &written(&node)[..] else {
            unreachable!()
        };
        let before = query(&node, "SELECT seq FROM outbox").len();
        // A kind no agent may send, in another's name.
        let fields = vec![
            ("kind".into(), "control.close".into()),
            ("body".into(), Json::Object(vec![])),
            ("sender".into(), "someone else".into()),
        ];
        let msg_id = node.queue_inner_for_testing(&group, fields).unwrap();
        let rows = query(&node, "SELECT kind, group_id, payload FROM outbox");
        // After the rows the fixture left queued, and its `seq` too.
        let row = rows.last().unwrap();
        assert_eq!(rows.len(), before + 1);
        let [
            SqlValue::Text(kind),
            SqlValue::Text(gid),
            SqlValue::Text(payload),
        ] = &row[..]
        else {
            panic!("{row:?}")
        };
        assert_eq!((kind.as_str(), gid), ("app", &group));
        assert_eq!(
            serde_json::from_str::<Value>(payload).unwrap(),
            json!({
                "msg_id": msg_id,
                "inner": {
                    "v": 0, "seq": 2, "to": ["*"], "hop": 0, "origin": "agent",
                    "instance_id": format!("{:016x}", node.instance().instance_id()),
                    "kind": "control.close", "body": {}, "sender": "someone else",
                },
            })
        );
        assert_eq!(node.outbox_wakes(), wakes + 1);
        let after = written(&node);
        assert_eq!((&after[1], &after[3]), (hops, audit));
    }

    /// The daemon's own control is cleared and recorded in the caller's
    /// transaction: its outbox row, its audit row and its seq commit
    /// together, and the outbox wakes only once they have.
    #[tokio::test]
    async fn a_daemon_control_is_queued_audited_and_wakes_the_outbox_after_the_commit() {
        let (_dir, node, group) = node();
        let wakes = node.outbox_wakes();
        let (msg_id, state) = node
            .transact(None, |t| {
                let queued = t.queue_message(&control(
                    &group,
                    "control.pause",
                    &json!({"reason": "loop_guard"}),
                ))?;
                assert_eq!(node.outbox_wakes(), wakes, "not before the commit");
                Ok(queued)
            })
            .map(done)
            .unwrap();
        assert_eq!(state, "queued");
        assert_eq!(node.outbox_wakes(), wakes + 1);
        assert_eq!(
            query(
                &node,
                &format!(
                    "SELECT COUNT(*) FROM outbox WHERE kind = 'app' \
                     AND json_extract(payload, '$.msg_id') = '{msg_id}'"
                )
            ),
            [vec![SqlValue::Integer(1)]]
        );
        assert_eq!(
            query(
                &node,
                &format!(
                    "SELECT direction, sender, kind, decision FROM audit WHERE msg_id = '{msg_id}'"
                )
            ),
            [["out", node.me().as_str(), "control.pause", "deliver"]
                .map(|s| SqlValue::Text(s.into()))
                .to_vec()]
        );
    }

    /// While this instance is leaving the group the agent's messages and floor
    /// grants are refused; a person's go, and so do the runtime's own. That
    /// holds while the leave is blocked too.
    #[tokio::test]
    async fn an_agents_message_to_a_group_it_is_leaving_is_refused() {
        let (_dir, node, group) = node();
        let leave = |blocked: &str| {
            write(
                &node,
                &format!(
                    "INSERT OR REPLACE INTO kv (key, value) VALUES ('leaving/{group}', '1'), \
                     ('leave_blocked/{group}', '{blocked}')"
                ),
            );
        };
        let agents_text = agents(&group, "a2a.message", &text());
        let queued = || query(&node, "SELECT seq FROM outbox").len();
        let before = queued();
        let grant = Message {
            floor_grant: true,
            ..agents(&group, "control.floor", &json!({"holder": node.me()}))
        };
        for blocked in ["", "blocked", "timeout"] {
            leave(blocked);
            for message in [&agents_text, &grant] {
                match node.queue_message(message).unwrap() {
                    Queued::Refused(e) => assert_eq!((e.status, e.code.as_str()), (409, "leaving")),
                    Queued::Done(..) => panic!("sent: {blocked}"),
                }
            }
        }
        assert_eq!(queued(), before);
        let persons = Message {
            origin: "human".into(),
            ..agents(&group, "a2a.message", &text())
        };
        done(node.queue_message(&persons).unwrap());
        let own = control(&group, "control.leave", &json!({}));
        done(node.queue_message(&own).unwrap());
        assert_eq!(queued(), before + 2);
    }

    /// The agent's message takes its hop from the last message that
    /// triggered this instance and replies to it; a request records whom it
    /// asked, and a group that keeps a transcript keeps it.
    #[tokio::test]
    async fn an_agent_request_replies_to_its_trigger_and_records_whom_it_asked() {
        let (_dir, node, group) = node();
        overrides(&node, &group, &json!({"transcript": true}));
        node.databases()
            .unwrap()
            .store()
            .transaction(|tx| {
                store::kv::set(tx, &format!("trigger_hop/{group}"), "4")?;
                store::kv::set(tx, &format!("trigger_msg/{group}"), "m-in")
            })
            .unwrap();
        let (msg_id, _) = done(
            node.queue_message(&agents(&group, "a2a.message", &text()))
                .unwrap(),
        );
        let inner = query(
            &node,
            &format!(
                "SELECT json_extract(payload, '$.inner.hop'), json(json_extract(payload, '$.inner.reply_to')) \
                 FROM outbox WHERE json_extract(payload, '$.msg_id') = '{msg_id}'"
            ),
        );
        assert_eq!(
            inner,
            [vec![
                SqlValue::Integer(5),
                SqlValue::Text(r#"["m-in"]"#.into())
            ]]
        );
        assert_eq!(
            query(
                &node,
                &format!("SELECT hop FROM hops WHERE msg_id = '{msg_id}'")
            ),
            [vec![SqlValue::Integer(5)]]
        );
        assert_eq!(
            query(
                &node,
                &format!("SELECT asked FROM task_requests WHERE msg_id = '{msg_id}'")
            ),
            [vec![SqlValue::Text("[]".into())]],
            "the group has no other member to ask"
        );
        assert_eq!(
            query(
                &node,
                &format!("SELECT direction, kind FROM transcript WHERE msg_id = '{msg_id}'")
            ),
            [["out", "a2a.message"]
                .map(|s| SqlValue::Text(s.into()))
                .to_vec()]
        );
    }

    /// A message the policy refuses is the caller's answer, and its audit
    /// row (no msg id) is kept when the caller's transaction commits.
    #[tokio::test]
    async fn a_refused_messages_audit_row_survives_the_callers_commit() {
        let (_dir, node, group) = node();
        overrides(&node, &group, &json!({"sender_per_minute": 1}));
        done(
            node.queue_message(&agents(&group, "a2a.message", &text()))
                .unwrap(),
        );
        let queued = node
            .queue_message(&agents(&group, "a2a.message", &text()))
            .unwrap();
        assert!(
            matches!(&queued, Queued::Refused(e) if e.code == "rate_limited"),
            "{queued:?}"
        );
        assert_eq!(
            query(
                &node,
                "SELECT msg_id, decision, reason FROM audit \
                 WHERE direction = 'out' AND decision = 'drop'"
            ),
            [["", "drop", "rate_limited"]
                .map(|s| SqlValue::Text(s.into()))
                .to_vec()]
        );
    }

    /// A restricted agent whose connection has used up its daily sends is told
    /// so, and when to try again, not that its message is malformed. The next
    /// UTC day takes the same message.
    #[tokio::test]
    async fn a_used_up_daily_budget_says_when_it_starts_again() {
        use crate::budget::DAY_SECS;
        use crate::store::budgets::{self, Item};

        let (_dir, node, group, _peer) = crate::node::outbox::tests::connected().await;
        let send = || {
            node.queue_message(&agents(&group, "a2a.message", &text()))
                .unwrap()
        };
        let sql = |sql: &str| {
            node.databases()
                .unwrap()
                .store()
                .transaction(|tx| tx.execute(sql, &[]).map(drop))
                .unwrap();
        };
        sql("UPDATE groups SET tier = 1");
        let limit = crate::tier::restricted_limits(None).unwrap()["endpoint_sends_per_day"];
        let day = node.now_secs().div_euclid(DAY_SECS);
        let spent = Item {
            key: format!("sends/{group}"),
            amount: limit - 1,
            limit,
        };
        node.databases()
            .unwrap()
            .store()
            .transaction(|tx| budgets::take(tx, &[spent], day).map(drop))
            .unwrap();
        assert!(
            matches!(send(), Queued::Done(_, "queued")),
            "the day's last"
        );

        // 90 seconds before the day ends.
        let end = (day + 1) * DAY_SECS;
        let wait = u64::try_from(end - 90 - node.now_secs()).unwrap();
        node.timer.advance(std::time::Duration::from_secs(wait));
        let Queued::Refused(refused) = send() else {
            panic!("over the budget");
        };
        assert_eq!(
            (
                refused.status,
                refused.code.as_str(),
                refused.message.as_str()
            ),
            (
                429,
                "rate_limited",
                "the connection's daily budget is used up; it starts again at 00:00 UTC, \
                 in 2 minutes"
            )
        );
        node.timer.advance(std::time::Duration::from_secs(90));
        assert!(matches!(send(), Queued::Done(_, "queued")), "a new day");
    }

    /// A day's budget used up while the clock was ahead is used up today, once
    /// the clock is right, and starts again tomorrow: not only once the day it
    /// was stored with has passed. The refused send keeps that, so nothing
    /// else has to run in between.
    #[tokio::test]
    async fn a_budget_used_up_on_a_future_day_starts_again_tomorrow() {
        use crate::budget::DAY_SECS;
        use crate::store::budgets::{self, Item};

        let (_dir, node, group, _peer) = crate::node::outbox::tests::connected().await;
        let send = || {
            node.queue_message(&agents(&group, "a2a.message", &text()))
                .unwrap()
        };
        let limit = crate::tier::restricted_limits(None).unwrap()["endpoint_sends_per_day"];
        let day = node.now_secs().div_euclid(DAY_SECS);
        let spent = Item {
            key: format!("sends/{group}"),
            amount: limit,
            limit,
        };
        node.databases()
            .unwrap()
            .store()
            .transaction(|tx| {
                tx.execute("UPDATE groups SET tier = 1", &[])?;
                budgets::take(tx, &[spent], day + 30)
            })
            .unwrap();
        assert!(matches!(send(), Queued::Refused(r) if r.code == "rate_limited"));
        node.timer.advance(std::time::Duration::from_hours(24));
        assert!(matches!(send(), Queued::Done(_, "queued")), "a new day");
    }

    /// A message to a group that requires the human's approval of what this
    /// instance sends is held (`_hold_outbound`): its held item keeps the
    /// payload, `message_held` is recorded with the message's transaction,
    /// its audit row says so, and nothing is queued for the relay, so the
    /// outbox isn't woken. The answer is `held`.
    #[tokio::test]
    async fn a_send_in_a_group_that_requires_approval_is_held() {
        let (_dir, node, group) = node();
        overrides(&node, &group, &json!({"require_approval": "outbound"}));
        let (rows, wakes) = (
            query(&node, "SELECT COUNT(*) FROM outbox"),
            node.outbox_wakes(),
        );
        let (msg_id, how) = done(
            node.queue_message(&agents(&group, "a2a.message", &text()))
                .unwrap(),
        );
        assert_eq!(how, "held");
        let held = query(
            &node,
            "SELECT direction, msg_id, status, json_extract(payload, '$.msg_id') FROM held",
        );
        let t = |s: &str| SqlValue::Text(s.into());
        assert_eq!(held, [vec![t("out"), t(&msg_id), t("pending"), t(&msg_id)]]);
        assert_eq!(
            query(
                &node,
                &format!("SELECT decision FROM audit WHERE msg_id = '{msg_id}'")
            ),
            [vec![t("hold_for_approval")]]
        );
        assert_eq!(
            query(
                &node,
                "SELECT COUNT(*) FROM events WHERE type = 'message_held'"
            ),
            [vec![SqlValue::Integer(1)]]
        );
        assert_eq!(
            query(&node, "SELECT COUNT(*) FROM outbox"),
            rows,
            "nothing queued"
        );
        assert_eq!(node.outbox_wakes(), wakes, "nothing to send");
    }

    /// What this instance sends is kept in full only in a group whose
    /// transcript the human turned on.
    #[tokio::test]
    async fn a_sent_message_is_transcribed_only_when_the_group_keeps_a_transcript() {
        let (_dir, node, group) = node();
        let sent = || {
            done(
                node.queue_message(&agents(&group, "a2a.message", &text()))
                    .unwrap(),
            )
            .0
        };
        let transcript = || query(&node, "SELECT direction, msg_id FROM transcript");
        sent();
        assert_eq!(transcript(), Vec::<Vec<SqlValue>>::new());
        overrides(&node, &group, &json!({"transcript": true}));
        let kept = sent();
        assert_eq!(
            transcript(),
            [vec![SqlValue::Text("out".into()), SqlValue::Text(kept)]]
        );
    }

    /// The message's own writes are one step of the caller's transaction
    /// ([`InTx::step`]): a caller that goes on after a step failed and
    /// commits keeps nothing of the message (its hop, its audit row, its task
    /// links, its held item), only what the caller wrote itself; and nothing
    /// the step deferred to the commit happens (the hold's wake of the
    /// held-items timer). Here the hold's `message_held` can't be recorded,
    /// after the hold woke the timer.
    #[tokio::test]
    async fn a_failed_step_leaves_nothing_of_the_message_when_the_caller_commits() {
        let (_dir, node, group) = node();
        overrides(&node, &group, &json!({"require_approval": "outbound"}));
        write(
            &node,
            "CREATE TRIGGER no_held_event BEFORE INSERT ON events \
             WHEN NEW.type = 'message_held' BEGIN SELECT RAISE(ABORT, 'the test fails it'); END",
        );
        let before = written(&node);
        node.transact(None, |t| {
            assert!(
                t.queue_message(&agents(&group, "a2a.message", &text()))
                    .is_err()
            );
            t.stored(|tx| store::kv::set(tx, "caller/own", "kept"))
        })
        .unwrap();
        let mut after = written(&node);
        // The caller's row, and the seq the message took before its steps,
        // are the caller's transaction's; the rest is as before.
        let kv = query(
            &node,
            "SELECT * FROM kv WHERE key NOT IN ('caller/own', 'inner_seq')",
        );
        after[2] = kv;
        let mut expected = before;
        expected[2] = query(
            &node,
            "SELECT * FROM kv WHERE key NOT IN ('caller/own', 'inner_seq')",
        );
        assert_eq!(after, expected);
        assert_eq!(
            query(&node, "SELECT COUNT(*) FROM held"),
            [vec![SqlValue::Integer(0)]]
        );
        let woken = {
            let notified = node.held_wake.notified();
            tokio::pin!(notified);
            notified
                .as_mut()
                .poll(&mut std::task::Context::from_waker(std::task::Waker::noop()))
                .is_ready()
        };
        assert!(!woken, "the hold's wake went with its step");
    }

    /// The agent's task update answering a request this instance was asked
    /// names that request, records the task it answers with, and triggers
    /// its requester on a state it acts on (so the rates don't count it);
    /// an update with no request to answer names none.
    #[tokio::test]
    async fn a_task_update_answers_its_request_and_triggers_its_requester() {
        let (_dir, node, group) = node();
        let now = node.now_secs();
        node.databases()
            .unwrap()
            .store()
            .transaction(|tx| tasks::record_asked(tx, &group, "req-in", None, "ac:v0:peer", now))
            .unwrap();
        let update = |state: &str| {
            let mut m = agents(
                &group,
                "a2a.task_status",
                &json!({"taskId": "t-1", "status": {"state": state}}),
            );
            m.reply_to = Some(vec!["req-in".into()]);
            m
        };
        let (msg_id, _) = done(node.queue_message(&update("completed")).unwrap());
        assert_eq!(
            query(
                &node,
                "SELECT task_id, msg_id FROM answered_tasks WHERE task_id = 't-1'"
            ),
            [["t-1", "req-in"].map(|s| SqlValue::Text(s.into())).to_vec()]
        );
        let payload = query(
            &node,
            &format!(
                "SELECT json_extract(payload, '$.inner.reply_to') FROM outbox \
                 WHERE json_extract(payload, '$.msg_id') = '{msg_id}'"
            ),
        );
        assert_eq!(payload, [vec![SqlValue::Text(r#"["req-in"]"#.into())]]);
        // Its task, by its id, when it names no request.
        let (msg_id, _) = done(
            node.queue_message(&agents(
                &group,
                "a2a.task_status",
                &json!({"taskId": "t-1", "status": {"state": "working"}}),
            ))
            .unwrap(),
        );
        let payload = query(
            &node,
            &format!(
                "SELECT json_extract(payload, '$.inner.reply_to') FROM outbox \
                 WHERE json_extract(payload, '$.msg_id') = '{msg_id}'"
            ),
        );
        assert_eq!(payload, [vec![SqlValue::Text(r#"["req-in"]"#.into())]]);
        // An update of an unknown task, with nobody to answer: none.
        let (msg_id, _) = done(
            node.queue_message(&agents(
                &group,
                "a2a.task_status",
                &json!({"taskId": "t-9", "status": {"state": "working"}}),
            ))
            .unwrap(),
        );
        let payload = query(
            &node,
            &format!(
                "SELECT json_extract(payload, '$.inner.reply_to') FROM outbox \
                 WHERE json_extract(payload, '$.msg_id') = '{msg_id}'"
            ),
        );
        assert_eq!(payload, [vec![SqlValue::Null]]);
    }

    const PEER: &str = "ac:v0:peer";

    fn asked(node: &Native, msg_id: &str) -> Vec<Vec<SqlValue>> {
        query(
            node,
            &format!("SELECT asked, instance FROM task_requests WHERE msg_id = '{msg_id}'"),
        )
    }

    fn queued(node: &Native, m: &Message) -> String {
        done(node.queue_message(m).unwrap()).0
    }

    /// In a `moderated` group a request asks only the members the floor
    /// register reads as its moderator or holder (SPEC §9.3): this instance
    /// moderates and nobody holds the floor, so the peer isn't asked, as it
    /// is in a free floor.
    #[tokio::test]
    async fn a_moderated_floors_request_asks_only_its_moderator_and_holder() {
        let (_dir, node, group) = node();
        write(
            &node,
            &format!(
                "INSERT INTO members (group_id, identity, instances) \
                 VALUES ('{group}', '{PEER}', '[{{\"instance_id\": \"000000000000000a\"}}]')"
            ),
        );
        let text = |s: &str| SqlValue::Text(s.into());
        let message = agents(&group, "a2a.message", &json!({"parts": [{"text": "hi"}]}));
        let m = queued(&node, &message);
        assert_eq!(
            asked(&node, &m),
            [vec![text(r#"["ac:v0:peer"]"#), SqlValue::Null]]
        );
        write(
            &node,
            "UPDATE groups SET policy = json_set(policy, '$.floor', 'moderated')",
        );
        let m = queued(&node, &message);
        assert_eq!(asked(&node, &m), [vec![text("[]"), SqlValue::Null]]); // A register the store can't read fails the message, never asks
        // everyone.
        write(&node, "ALTER TABLE floor_state RENAME TO floor_state_off");
        let failed = node.queue_message(&message).unwrap_err();
        assert_eq!(failed.kind, Kind::Transient);
    }

    /// Whom a request asks (`_request_asks`): the other members it
    /// triggers, narrowed by its instance hint; a cancel naming a task asks
    /// only the member running it when this instance knows it (and none if
    /// the hint names another instance), else only the members it names.
    #[tokio::test]
    async fn a_request_asks_the_members_it_triggers_and_a_cancel_its_tasks_runner() {
        let (_dir, node, group) = node();
        write(
            &node,
            &format!(
                "INSERT INTO members (group_id, identity, instances) \
                 VALUES ('{group}', '{PEER}', '[{{\"instance_id\": \"000000000000000a\"}}]')"
            ),
        );
        let text = |s: &str| SqlValue::Text(s.into());
        let m = queued(
            &node,
            &agents(
                &group,
                "a2a.message",
                &json!({"parts": [{"text": "hi"}], "metadata": {"instance": "000000000000000a"}}),
            ),
        );
        assert_eq!(
            asked(&node, &m),
            [vec![text(r#"["ac:v0:peer"]"#), text("000000000000000a")]]
        );
        // A cancel of a task this instance knows no runner of: the members
        // it names.
        let mut cancel = agents(&group, "a2a.task_cancel", &json!({"id": "t-1"}));
        cancel.to = Some(vec![PEER.into()]);
        let m = queued(&node, &cancel);
        assert_eq!(
            asked(&node, &m),
            [vec![text(r#"["ac:v0:peer"]"#), SqlValue::Null]]
        );
        let mut unnamed = agents(&group, "a2a.task_cancel", &json!({"id": "t-1"}));
        unnamed.addressee = Some(vec!["ac:v0:someone".into()]);
        let m = queued(&node, &unnamed);
        assert_eq!(asked(&node, &m), [vec![text("[]"), SqlValue::Null]]);
        // Its runner, once known; a hint at another instance asks nobody.
        write(
            &node,
            &format!(
                "INSERT INTO request_tasks (group_id, msg_id, responder, instance, task_id, at) \
                 VALUES ('{group}', 'req-0', '{PEER}', '000000000000000a', 't-1', 0)"
            ),
        );
        let m = queued(
            &node,
            &agents(&group, "a2a.task_cancel", &json!({"id": "t-1"})),
        );
        assert_eq!(
            asked(&node, &m),
            [vec![text(r#"["ac:v0:peer"]"#), text("000000000000000a")]]
        );
        let elsewhere = agents(
            &group,
            "a2a.task_cancel",
            &json!({"id": "t-1", "metadata": {"instance": "000000000000000b"}}),
        );
        let m = queued(&node, &elsewhere);
        assert_eq!(
            asked(&node, &m),
            [vec![text("[]"), text("000000000000000b")]]
        );
        // A floor that isn't a mode triggers nobody; none is `free`.
        write(
            &node,
            "UPDATE groups SET policy = json_set(policy, '$.floor', 5)",
        );
        let m = queued(&node, &agents(&group, "a2a.message", &text_body()));
        assert_eq!(asked(&node, &m), [vec![text("[]"), SqlValue::Null]]);
        write(
            &node,
            "UPDATE groups SET policy = json_remove(policy, '$.floor')",
        );
        let m = queued(&node, &agents(&group, "a2a.message", &text_body()));
        assert_eq!(
            asked(&node, &m),
            [vec![text(r#"["ac:v0:peer"]"#), SqlValue::Null]]
        );
    }

    fn text_body() -> Value {
        text()
    }

    /// An agent's message replying to a message this instance knows is one
    /// hop past it; a task update to an addressee replies to the addressee's
    /// last message that triggered this instance.
    #[tokio::test]
    async fn an_agent_message_is_one_hop_past_what_it_replies_to() {
        let (_dir, node, group) = node();
        node.databases()
            .unwrap()
            .store()
            .transaction(|tx| {
                inbox::record_hop(tx, &group, "m-in", 7, 0)?;
                store::kv::set(tx, &format!("trigger_from/{group}/{PEER}"), "m-from")
            })
            .unwrap();
        let mut reply = agents(&group, "a2a.message", &text());
        reply.reply_to = Some(vec!["m-in".into()]);
        let m = queued(&node, &reply);
        let inner = |node: &Native, m: &str| {
            query(
                node,
                &format!(
                    "SELECT json_extract(payload, '$.inner.hop'), \
                     json_extract(payload, '$.inner.reply_to') FROM outbox \
                     WHERE json_extract(payload, '$.msg_id') = '{m}'"
                ),
            )
        };
        assert_eq!(inner(&node, &m)[0][0], SqlValue::Integer(8));
        let mut update = agents(
            &group,
            "a2a.task_status",
            &json!({"taskId": "t-5", "status": {"state": "working"}}),
        );
        update.addressee = Some(vec![PEER.into()]);
        let m = queued(&node, &update);
        assert_eq!(
            inner(&node, &m)[0][1],
            SqlValue::Text(r#"["m-from"]"#.into())
        );
    }

    /// Naming a message with a lower hop, such as the human's, doesn't start
    /// the count again: an agent's message is at least one hop past the last
    /// that triggered this instance, whatever it replies to. Two agents that
    /// keep naming the human's message would never reach the loop guard's
    /// limit otherwise.
    #[tokio::test]
    async fn replying_to_the_humans_message_doesnt_reset_the_hop() {
        let (_dir, node, group) = node();
        node.databases()
            .unwrap()
            .store()
            .transaction(|tx| {
                inbox::record_hop(tx, &group, "m-human", 0, 0)?;
                store::kv::set(tx, &format!("trigger_hop/{group}"), "4")?;
                store::kv::set(tx, &format!("trigger_msg/{group}"), "m-agent")
            })
            .unwrap();
        let mut reply = agents(&group, "a2a.message", &text());
        reply.reply_to = Some(vec!["m-human".into()]);
        let m = queued(&node, &reply);
        assert_eq!(
            query(
                &node,
                &format!(
                    "SELECT json_extract(payload, '$.inner.hop'), \
                     json_extract(payload, '$.inner.reply_to') FROM outbox \
                     WHERE json_extract(payload, '$.msg_id') = '{m}'"
                ),
            ),
            [vec![
                SqlValue::Integer(5),
                SqlValue::Text(r#"["m-human"]"#.into())
            ]]
        );
    }

    /// A store that fails a question that can't fail (whether a task update
    /// triggers its requester) fails the message, nothing queued; a trigger
    /// hop that isn't a number fails it too.
    #[tokio::test]
    async fn a_store_failure_fails_the_queued_message() {
        let (_dir, node, group) = node();
        let mut update = agents(
            &group,
            "a2a.task_status",
            &json!({"taskId": "t-1", "status": {"state": "completed"}}),
        );
        update.reply_to = Some(vec!["req-in".into()]);
        write(&node, "DROP TABLE asked_requests");
        let before = written(&node);
        assert!(node.queue_message(&update).is_err());
        assert_eq!(written(&node), before);
        let (_dir, node, group) = super::super::test_support::node();
        node.databases()
            .unwrap()
            .store()
            .transaction(|tx| store::kv::set(tx, &format!("trigger_hop/{group}"), "x"))
            .unwrap();
        let failed = node
            .queue_message(&agents(&group, "a2a.message", &text()))
            .unwrap_err();
        assert_eq!(failed.kind, Kind::Transient);
    }

    fn sender<'b, 'a>(
        t: &'b InTx<'a, NativeTransport, TokioTimer>,
    ) -> Sender<'b, 'a, NativeTransport, TokioTimer> {
        Sender {
            t,
            me: t.node.me(),
            instance: format!("{:016x}", t.node.instance().instance_id()),
            seam: Cell::new(None),
            failure: RefCell::new(None),
            recipients: RefCell::default(),
        }
    }

    /// Whether a task update triggers its requester, when the store can't
    /// say: no (the rates count it), and the failure is recorded; a
    /// recorded failure is the message's, whatever queueing answered.
    #[tokio::test]
    async fn an_unread_own_trigger_is_no_and_fails_the_message() {
        let (_dir, node, group) = node();
        write(&node, "DROP TABLE asked_requests");
        let mut update = json!({"v": 0, "kind": "a2a.task_status", "reply_to": ["req-in"],
            "body": {"taskId": "t-1", "status": {"state": "completed"}}});
        let inner = pyjson::loads(update.take().to_string().as_bytes(), 16).unwrap();
        let failed = node
            .transact(None, |t| {
                let sender = sender(t);
                assert!(!sender.own_trigger(&group, &inner), "strict: no");
                assert!(sender.failure.borrow().is_some(), "recorded");
                sender
                    .answer(Ok(("m-1".into(), "queued")))
                    .map_err(Failure::from)
            })
            .unwrap_err();
        assert_eq!(failed.kind, Kind::Transient);
        let answered = node.transact(None, |t| {
            sender(t)
                .answer(Ok(("m-1".into(), "queued")))
                .map_err(Failure::from)
        });
        assert!(matches!(answered, Ok(Queued::Done(_, "queued"))));
    }

    /// A request naming a task whose runner this instance doesn't know asks
    /// only the members it names, not every member the floor triggers.
    #[tokio::test]
    async fn a_task_request_with_no_known_runner_asks_only_whom_it_names() {
        let (_dir, node, group) = node();
        write(
            &node,
            &format!(
                "INSERT INTO members (group_id, identity) VALUES ('{group}', '{PEER}'), \
                 ('{group}', 'ac:v0:other')"
            ),
        );
        let mut cancel = agents(&group, "a2a.task_cancel", &json!({"id": "t-2"}));
        cancel.to = Some(vec![PEER.into()]);
        let m = queued(&node, &cancel);
        assert_eq!(
            asked(&node, &m),
            [vec![
                SqlValue::Text(r#"["ac:v0:peer"]"#.into()),
                SqlValue::Null
            ]]
        );
        let m = queued(&node, &agents(&group, "a2a.message", &text()));
        assert_eq!(
            asked(&node, &m),
            [vec![
                SqlValue::Text(r#"["ac:v0:other", "ac:v0:peer"]"#.into()),
                SqlValue::Null
            ]],
            "a request naming no task asks every member it triggers"
        );
    }

    /// An agent's task update that names no request doesn't carry the last
    /// trigger (a bystander's message, maybe) in its `reply_to`, which that
    /// daemon would take as the answer to its request; its hop still counts
    /// the trigger, never past a u32.
    #[tokio::test]
    async fn a_task_update_never_carries_a_bystanders_msg_id() {
        let (_dir, node, group) = node();
        node.databases()
            .unwrap()
            .store()
            .transaction(|tx| {
                store::kv::set(tx, &format!("trigger_hop/{group}"), &U32_MAX.to_string())?;
                store::kv::set(tx, &format!("trigger_msg/{group}"), "m-bystander")
            })
            .unwrap();
        let m = queued(
            &node,
            &agents(
                &group,
                "a2a.task_status",
                &json!({"taskId": "t-7", "status": {"state": "working"}}),
            ),
        );
        let inner = query(
            &node,
            &format!(
                "SELECT json_extract(payload, '$.inner.reply_to'), json_extract(payload, '$.inner.hop') \
                 FROM outbox WHERE json_extract(payload, '$.msg_id') = '{m}'"
            ),
        );
        assert_eq!(
            inner,
            [vec![
                SqlValue::Null,
                SqlValue::Integer(i64::try_from(U32_MAX).unwrap())
            ]]
        );
        // Another kind replies to the last trigger.
        let m = queued(&node, &agents(&group, "a2a.message", &text()));
        let reply = query(
            &node,
            &format!(
                "SELECT json_extract(payload, '$.inner.reply_to') FROM outbox \
                 WHERE json_extract(payload, '$.msg_id') = '{m}'"
            ),
        );
        assert_eq!(reply, [vec![SqlValue::Text(r#"["m-bystander"]"#.into())]]);
    }

    /// The agent's task update addressed to a member that never triggered
    /// this instance, for a task it answers no request of, names no request
    /// (`_task_request`): it replies to nothing.
    #[tokio::test]
    async fn a_task_update_to_a_member_that_never_triggered_it_names_no_request() {
        let (_dir, node, group) = node();
        let mut update = agents(
            &group,
            "a2a.task_status",
            &json!({"taskId": "t-8", "status": {"state": "working"}}),
        );
        update.addressee = Some(vec![PEER.into()]);
        let m = queued(&node, &update);
        let reply = query(
            &node,
            &format!(
                "SELECT json_extract(payload, '$.inner.reply_to') FROM outbox \
                 WHERE json_extract(payload, '$.msg_id') = '{m}'"
            ),
        );
        assert_eq!(reply, [vec![SqlValue::Null]]);
    }

    /// A message id the random source can't give is none, never a fixed
    /// one (two sends would share it at the relay); a queued message then
    /// fails, and nothing of it is written, even if the caller commits.
    #[tokio::test]
    async fn a_msg_id_the_random_source_cant_give_fails_the_message() {
        assert_eq!(super::super::events::msg_id_of::<()>(Err(())), None);
        let id = super::super::events::msg_id_of(Ok::<_, ()>([7_u8; 16])).unwrap();
        assert_eq!(id.len(), 22, "16 bytes, base64url");
        let (_dir, node, group) = node();
        let failed = node
            .transact(None, |t| {
                let sender = sender(t);
                assert_eq!(sender.msg_id_or_fail(None), String::new());
                sender
                    .answer(Ok((String::new(), "queued")))
                    .map_err(Failure::from)
            })
            .unwrap_err();
        assert_eq!(failed.kind, Kind::Transient);
        let before = written(&node);
        node.transact(None, |t| {
            let sender = sender(t);
            let _ = sender.msg_id_or_fail(None);
            let writes = sender.record(&mut |steps| {
                steps.record_hop(&group, "", 1, 0)?;
                Ok(Vec::new())
            });
            assert_eq!(writes, Err(Stop::Transient));
            Ok::<_, Failure>(())
        })
        .unwrap();
        assert_eq!(
            written(&node),
            before,
            "nothing written though the caller committed"
        );
    }

    /// The helpers' edges: a store failure is the step's error; an inner
    /// that isn't an object reads as empty; `reply_to` and `to` that aren't
    /// lists name nothing; a non-string identity reads as Python's `str()`;
    /// a transcribed message with no kind is kept as `None`'s; holds tell
    /// nothing here.
    #[tokio::test]
    async fn the_helpers_edges() {
        assert_eq!(
            stopped(StorageError::Backend("x".into())),
            Stop::Error(StorageError::Backend("x".into()).to_string())
        );
        assert_eq!(as_map(&Json::Null), Map::new());
        let map = |v: Value| v.as_object().unwrap().clone();
        assert_eq!(refs(&map(json!({"reply_to": "m"}))), Vec::<&str>::new());
        assert_eq!(named(&map(json!({"to": ["*"]}))), Vec::<String>::new());
        assert_eq!(named(&map(json!({"to": ["ac:v0:a", 7]}))), ["ac:v0:a", "7"]);
        let (_dir, node, group) = node();
        // A second seam keeps the first's port, and is the answer whatever
        // queueing answered: the message waits for that port.
        node.transact(None, |t| {
            let sender = sender(t);
            sender.hit("first");
            sender.hit("second");
            assert_eq!(sender.seam.get(), Some("first"));
            let waits = Failure::from(sender.answer(Ok((String::new(), "queued"))).unwrap_err());
            assert_eq!(waits.reason, "not_ported:first");
            Ok::<(), Failure>(())
        })
        .unwrap();
        overrides(&node, &group, &json!({"transcript": true}));
        node.transact(None, |t| {
            let sender = sender(t);
            sender.notify_soon(Vec::new());
            let mut steps = Steps::new(t);
            steps
                .transcribe(&group, "m-none", &Json::Object(Vec::new()))
                .map_err(|_| storage("transcribe"))
        })
        .unwrap();
        assert_eq!(
            query(&node, "SELECT kind FROM transcript WHERE msg_id = 'm-none'"),
            [vec![SqlValue::Text("None".into())]]
        );
    }

    /// A commit that queues a row and forgets its group (found gone): the
    /// group is forgotten first, then the outbox woken. Forgetting a group
    /// drops nothing the store holds, so the row queued in that commit
    /// stays, and the woken outbox finds no group in the core to seal for:
    /// nothing goes out for a group the same commit forgot.
    #[tokio::test]
    async fn a_commit_that_forgets_a_group_keeps_its_row_and_wakes_the_outbox_after() {
        let (_dir, node, group) = node();
        end_groups(&node);
        let gid = agentconnect_core::encoding::b64_decode(&group, "group_id").unwrap();
        let in_core = |node: &Native| {
            node.databases()
                .unwrap()
                .client()
                .lock()
                .unwrap()
                .load_group(&gid)
                .unwrap()
                .is_some()
        };
        assert!(in_core(&node));
        let wakes = node.outbox_wakes();
        // What the core held for the group when the outbox was woken.
        let seen = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let (saw, client_gid) = (std::sync::Arc::clone(&seen), gid.clone());
        let databases = node.databases().unwrap();
        *node.send.on_wake.lock().unwrap() = Some(Box::new(move || {
            let held = databases
                .client()
                .lock()
                .unwrap()
                .load_group(&client_gid)
                .unwrap()
                .is_some();
            saw.lock().unwrap().push(held);
        }));
        node.transact(None, |t| {
            t.stored(|tx| {
                tx.execute(
                    "INSERT INTO outbox (kind, group_id, payload, created_at) \
                     VALUES ('app', ?, '{\"msg_id\": \"m-f\"}', 0)",
                    &[SqlValue::Text(group.clone())],
                )
                .map(drop)
            })?;
            t.wake_outbox();
            t.forget_group_later(&group);
            assert_eq!(node.outbox_wakes(), wakes, "not before the commit");
            Ok::<_, crate::inbound::Failure>(())
        })
        .unwrap();
        assert!(!in_core(&node), "forgotten once it committed");
        assert_eq!(node.outbox_wakes(), wakes + 1, "and the outbox woken");
        assert_eq!(
            *seen.lock().unwrap(),
            [false],
            "after the group was forgotten"
        );
        *node.send.on_wake.lock().unwrap() = None;
        assert_eq!(
            query(
                &node,
                "SELECT COUNT(*) FROM outbox WHERE json_extract(payload, '$.msg_id') = 'm-f'"
            )[0][0],
            SqlValue::Integer(1),
            "its row kept"
        );
    }

    /// A step after the commit that fails (an event the store can't hand
    /// on) skips none of the others, and the transaction answers its result:
    /// the delivery workers and the outbox are woken all the same, and the
    /// event is left recorded and unnotified for the events worker, which
    /// recording it woke.
    #[tokio::test]
    async fn a_failing_step_after_the_commit_answers_its_result_and_wakes_the_workers() {
        let (_dir, node, group) = node();
        let (wakes, event_wakes) = (node.outbox_wakes(), node.event_wakes());
        let records = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let sink = std::sync::Arc::clone(&records);
        let collector =
            crate::log::Collector::new(tracing::Level::INFO, move |r| sink.lock().unwrap().push(r));
        let answered = tracing::subscriber::with_default(collector, || {
            node.transact(None, |t| {
                t.emit(Some(&group), "out_of_sync", None, &Json::Object(Vec::new()))?;
                // The event is recorded; once committed, it can't be read back.
                t.stored(|tx| {
                    tx.execute("ALTER TABLE events RENAME TO events_away", &[])
                        .map(drop)
                })?;
                t.wake_outbox();
                t.wake_delivery();
                Ok::<_, crate::inbound::Failure>(())
            })
        });
        // The hand-off's failure is logged with the event's type, never its
        // content.
        let records = std::mem::take(&mut *records.lock().unwrap());
        let logged = records
            .iter()
            .find(|r| r.event == "event_not_handed_on")
            .expect("the failed hand-off is logged");
        assert!(
            logged
                .fields
                .contains(&("type".to_owned(), serde_json::Value::from("out_of_sync"))),
            "{:?}",
            logged.fields
        );
        // Committed: its result is answered, never the failure after it, so
        // a caller never repeats what is already recorded.
        assert_eq!(answered, Ok(()), "committed: its result");
        assert_eq!(
            node.outbox_wakes(),
            wakes + 1,
            "the outbox woken all the same"
        );
        assert!(
            node.event_wakes() > event_wakes,
            "the events worker woken (recording the event woke it)"
        );
        node.databases()
            .unwrap()
            .store()
            .transaction(|tx| {
                tx.execute("ALTER TABLE events_away RENAME TO events", &[])
                    .map(drop)
            })
            .unwrap();
        let left = node
            .databases()
            .unwrap()
            .store()
            .transaction(|tx| crate::store::events::unnotified(tx))
            .unwrap();
        assert!(
            left.iter().any(|e| e.kind == "out_of_sync"),
            "left unnotified, for the events worker to hand on"
        );
    }

    /// A human's `control.resume` starts the loop guard again.
    #[tokio::test]
    async fn a_humans_resume_resets_the_loop_guard() {
        let (_dir, node, group) = node();
        node.databases()
            .unwrap()
            .store()
            .transaction(|tx| store::kv::set(tx, &format!("loop_paused/{group}"), "1"))
            .unwrap();
        let resume = Message {
            origin: "human".into(),
            ..agents(&group, "control.resume", &json!({}))
        };
        done(node.queue_message(&resume).unwrap());
        assert_eq!(
            query(
                &node,
                &format!("SELECT value FROM kv WHERE key = 'loop_paused/{group}'")
            ),
            [vec![SqlValue::Text("0".into())]]
        );
    }
}
