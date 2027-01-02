//! Sending an application message's outbox row (`Engine._run_app` and
//! `_cadence_update`; SPEC §3.1, §7, §8.3).
//!
//! A row is sealed in the group's current epoch, stored with its envelope
//! in the same transaction (the envelope names the epoch the core sealed
//! in; if a commit merged since the epoch was read, the transaction rolls
//! back and the row is sealed again later) (so a crash after the relay took it resends the
//! same envelope, never a second one), and sent. Before it is sealed, the
//! cadence Update runs if one is due (SPEC §3.1): its commit has an outbox
//! row of its own, remembered in the message's row, so a reconnect or a
//! restart resumes that commit instead of building a second one. The relay
//! may answer:
//!
//! - `epoch_conflict`: the group moved on, so the envelope is dropped and
//!   the message sealed again in the new epoch: at once if the group is in
//!   it here too, else once the next commit comes ([`Stop::Behind`]), until
//!   the row's tries run out ([`crate::outbox::Scheduler::conflicted`]);
//! - a "not now" code ([`crate::outbox::retryable`]): the same envelope
//!   again after a backoff ([`Stop`]), until the row's tries run out;
//! - anything else: the row fails, and the group hears of the refusal.
//!
//! A ceremony message (SPEC §11.3) is never sealed in a later epoch than
//! the one it was made for, nor while a proposal waits for its commit.
//!
//! What it asks of the rest of the runtime is [`AppHost`]; this is their
//! order, pinned by `testdata/runtime-send-app.json` but for the wait for a
//! commit, which the Python runtime doesn't have.

use std::borrow::Cow;
use std::cell::RefCell;
use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::pin::Pin;
use std::sync::{Arc, Mutex};

use agentconnect_core::clock::Clock;

use serde_json::Value;

use crate::budget::DAY_SECS;
use crate::commit::Refusal;
use crate::limits::{MAX_KEYS, RateLimiter};
use crate::outbox::{Conflict, Refused, retryable};
use crate::platform::{StorageError, Tx};
use crate::policy::{Budgeted, Decision, Hold, HoldRequest, Inbound, Outbound, Policy, Settings};
use crate::pyjson::{self, Json};
use crate::store::GroupRow;
use crate::store::outbox::{OutboxRow, SENT_BEFORE};

/// A future the host hands back.
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Why a run of a row stopped before it ended: the outbox loop's
/// exceptions.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Stop {
    /// The relay link is down: the row runs again after the reconnect
    /// (`NotConnectedError`).
    NotConnected,
    /// The relay's send budget is used up: the whole outbox pauses
    /// (`RateLimitedError`).
    RateLimited,
    /// Not now: the row is postponed and runs again from what it recorded
    /// (`TransientFailure`).
    Transient,
    /// A mismatch was reported in the row's group while its commit was
    /// being sent: the row fails, and the leave settles the commit
    /// (`LeftMeanwhileError`, SPEC §11.5). Or this instance was removed just
    /// before its message was sealed.
    LeftMeanwhile,
    /// A leave waits for its commit and MLS seals nothing until then: the
    /// message stays queued and the commit goes ahead of it
    /// (`ProposalPendingError`).
    ProposalPending,
    /// The message's sender is behind the group: it stays queued until the
    /// next commit comes ([`crate::outbox::Scheduler::conflicted`]).
    Behind,
    /// Anything else: the row fails (code `failed`).
    Error(String),
}

impl Stop {
    /// A store failure while running a row: postponed, as a store failure
    /// is retried, except what no retry passes
    /// ([`StorageError::is_permanent`]): a lock-order bug, logged as an
    /// error, and a row no reader can interpret, logged by its table and
    /// column only. Those fail the row, never retried quietly.
    #[must_use]
    pub fn of_storage(e: &StorageError) -> Self {
        match e {
            StorageError::LockOrder(what) => {
                tracing::error!(what = %what, "store_lock_order_broken");
                Self::Error("lock_order".into())
            }
            StorageError::Corrupt(what) => {
                tracing::warn!(what = %what, "store_row_unreadable");
                Self::Error("corrupt_row".into())
            }
            _ => Self::Transient,
        }
    }
}

/// How a run of a row ended.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Ran {
    /// The relay took it.
    Done,
    /// It failed for good, and why (`Engine._fail_codes`).
    Failed(String),
    /// A change failed, and why, since the relay refused its commit. The
    /// commit stays pending: it may have been delivered all the same.
    Refused(String),
}

/// Why a message fails when nobody else is in the group to receive it: the
/// others left while it was queued, or nobody has joined yet.
pub const NO_RECIPIENTS: &str = "no_recipients";

/// The steps of the transaction that seals a message and stores its
/// envelope.
pub trait SealTx {
    /// The floor takes this instance's own `control.floor` as it is sealed
    /// in `epoch`, which may fill in its counter (`FloorService.seal`); the
    /// event to tell, if any.
    ///
    /// # Errors
    ///
    /// The store's.
    fn floor_seal(
        &mut self,
        group_id: &str,
        payload: &mut Json,
        epoch: u64,
    ) -> Result<Option<Json>, Stop>;

    /// Whether the ceremony message's row `seq` is still queued and unsealed:
    /// its run may have ended, and withdrawn it, since the row was read.
    ///
    /// # Errors
    ///
    /// The store's.
    fn unsealed(&mut self, seq: i64) -> Result<bool, Stop>;

    /// An agent's message takes its hop as it is sealed (SPEC §10.3), from
    /// what it names as known then; recorded before the next message of the
    /// group is sealed.
    ///
    /// # Errors
    ///
    /// The store's.
    fn hop_seal(&mut self, group_id: &str, inner: &mut Json, row: &OutboxRow) -> Result<(), Stop>;

    /// A beacon's body is filled as it is sealed (`Freshness.seal`).
    fn freshness_seal(&mut self, inner: &mut Json, epoch: u64);

    /// The ciphertext of `plaintext` in the group's current epoch, and that
    /// epoch: the one the envelope names, read with the ciphertext.
    ///
    /// # Errors
    ///
    /// The core's; [`Stop::ProposalPending`] if a leave waits for its commit.
    /// [`Stop::Transient`] if the `row` waits after a return
    /// ([`crate::store::membership::holds`]).
    fn seal(
        &mut self,
        group_id: &str,
        plaintext: &[u8],
        row: &OutboxRow,
    ) -> Result<(Vec<u8>, u64), Stop>;

    /// Store the row's payload, its envelope included.
    ///
    /// # Errors
    ///
    /// The store's.
    fn store_payload(&mut self, seq: i64, payload: &Json) -> Result<(), Stop>;
}

/// The body of the transaction [`AppHost::seal_tx`] runs: the event to
/// tell, if any.
pub type SealSteps<'a> = dyn FnMut(&mut dyn SealTx) -> Result<Option<Json>, Stop> + Send + 'a;

/// What [`run_app`] asks of the rest of the runtime.
pub trait AppHost: Sync {
    /// This instance's mailbox, the envelopes' sender.
    fn mailbox(&self) -> &str;

    /// The clock, in unix seconds.
    fn now(&self) -> i64;

    /// The group's epoch in the core.
    ///
    /// # Errors
    ///
    /// The core's.
    fn epoch(&self, group_id: &str) -> Result<u64, Stop>;

    /// Whether this instance, out of sync with `group_id`, may still come back
    /// into it by re-sync (ADR-014): its messages wait for that.
    fn may_return(&self, group_id: &str) -> bool {
        let _ = group_id;
        false
    }

    /// Whether the cadence Update is due before the next send (SPEC §3.1,
    /// `GroupService.update_due`).
    fn update_due(&self, group: &GroupRow) -> bool;

    /// Whether a SAS run defers the cadence Update (`Sas.defer`).
    fn sas_defer(&self, group_id: &str) -> bool;

    /// Whether a queued ceremony message is dropped instead of sealed in
    /// `epoch` (`Sas.stale`).
    fn sas_stale(&self, sas: &Json, epoch: u64) -> bool;

    /// Whether a proposal waits for its commit.
    ///
    /// # Errors
    ///
    /// The core's.
    fn has_pending_proposals(&self, group_id: &str) -> Result<bool, Stop>;

    /// Whether this instance is the group's only member.
    ///
    /// # Errors
    ///
    /// The core's.
    fn alone(&self, group_id: &str) -> Result<bool, Stop>;

    /// A message was sealed (`Sas.on_sealed`, with its ceremony metadata).
    fn sas_on_sealed(&self, sas: Option<&Json>);

    /// The relay took a ceremony message (`Sas.on_sent`).
    fn sas_on_sent(&self, sas: &Json);

    /// The relay took this instance's `control.floor` (`FloorService.confirmed`).
    ///
    /// # Errors
    ///
    /// The store's.
    fn floor_confirmed(&self, group_id: &str, msg_id: &str) -> Result<(), Stop>;

    /// Run `f` as one transaction of the store.
    ///
    /// # Errors
    ///
    /// What `f` returned, or the store's.
    fn seal_tx(&self, f: &mut SealSteps<'_>) -> Result<Option<Json>, Stop>;

    /// Tell the event the floor gave (`Engine._notify`).
    fn notify(&self, event: Json) -> BoxFuture<'_, Result<(), Stop>>;

    /// Send `frame` to the relay and wait for its answer: `Ok(Err(..))`
    /// is a refusal (`RelayError`).
    fn request<'a>(
        &'a self,
        frame: Json,
        msg_id: &'a str,
    ) -> BoxFuture<'a, Result<Result<(), Refusal>, Stop>>;

    /// The relay refused row `seq`'s message, sealed in epoch `sealed`, with
    /// an epoch conflict ([`crate::outbox::Scheduler::conflicted`]). `late`:
    /// commits it took haven't come yet, and the message may wait for them.
    /// The row is stored as `payload`, without that envelope, first: whatever
    /// stops the run next, no later one sends it again.
    ///
    /// # Errors
    ///
    /// The store's or the core's.
    fn conflicted(
        &self,
        seq: i64,
        payload: &Json,
        group_id: &str,
        sealed: u64,
        late: bool,
    ) -> Result<Conflict, Stop>;

    /// The relay answered row `seq`'s own send "not now"
    /// ([`crate::outbox::Scheduler::refused`]).
    fn refused(&self, seq: i64, code: &str) -> Refused;

    /// Forget row `seq`'s "not now" count (the cadence Update's own row,
    /// once it ran).
    fn forget_refusals(&self, seq: i64);

    /// The relay refused a send to the group for good
    /// (`Engine.on_group_refused`).
    fn on_group_refused<'a>(
        &'a self,
        group_id: &'a str,
        code: &'a str,
    ) -> BoxFuture<'a, Result<(), Stop>>;

    /// Count a message since this instance's last commit.
    ///
    /// # Errors
    ///
    /// The store's.
    fn bump_messages(&self, group_id: &str) -> Result<(), Stop>;

    /// Queue a row; its seq.
    ///
    /// # Errors
    ///
    /// The store's.
    fn enqueue(&self, kind: &str, group_id: &str, payload: &Json, now: i64) -> Result<i64, Stop>;

    /// Change row `seq`'s payload or state.
    ///
    /// # Errors
    ///
    /// The store's.
    fn update_outbox(
        &self,
        seq: i64,
        payload: Option<&Json>,
        state: Option<&str>,
    ) -> Result<(), Stop>;

    /// The row `seq`.
    ///
    /// # Errors
    ///
    /// The store's.
    fn outbox_row(&self, seq: i64) -> Result<Option<OutboxRow>, Stop>;

    /// The group `group_id`.
    ///
    /// # Errors
    ///
    /// The store's.
    fn group(&self, group_id: &str) -> Result<Option<GroupRow>, Stop>;

    /// Build, send and confirm a commit row (`Engine._run_commit`): `done`
    /// or `failed`.
    fn run_commit<'a>(
        &'a self,
        row: &'a OutboxRow,
        group: &'a GroupRow,
    ) -> BoxFuture<'a, Result<String, Stop>>;
}

/// The inner message's bytes as the Python runtime seals them
/// (`engine.canonical`): `json.dumps(obj, sort_keys=True,
/// separators=(",", ":"), ensure_ascii=False)` as UTF-8.
#[must_use]
pub fn canonical(value: &Json) -> Vec<u8> {
    let mut out = String::new();
    canonical_into(value, &mut out);
    out.into_bytes()
}

fn canonical_into(value: &Json, out: &mut String) {
    match value {
        Json::Array(items) => {
            out.push('[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                canonical_into(item, out);
            }
            out.push(']');
        }
        Json::Object(members) => {
            out.push('{');
            let mut members: Vec<&(String, Json)> = members.iter().collect();
            members.sort_by(|a, b| a.0.cmp(&b.0));
            for (i, (key, item)) in members.into_iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                string(key, out);
                out.push(':');
                canonical_into(item, out);
            }
            out.push('}');
        }
        Json::String(s) => string(s, out),
        // null, booleans and numbers are spelled as json.dumps spells them.
        other => out.push_str(&pyjson::dumps(other)),
    }
}

/// A string as `json.dumps(..., ensure_ascii=False)` writes it: only `"`,
/// `\` and the control characters escaped.
fn string(s: &str, out: &mut String) {
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{8}' => out.push_str("\\b"),
            '\u{c}' => out.push_str("\\f"),
            c if u32::from(c) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", u32::from(c));
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

/// Python's truth value of a JSON value.
fn truthy(v: Option<&Json>) -> bool {
    match v {
        None | Some(Json::Null) => false,
        Some(Json::Bool(b)) => *b,
        Some(Json::Number(n)) => n.as_f64().is_some_and(|f| f != 0.0),
        Some(Json::String(s)) => !s.is_empty(),
        Some(Json::Array(items)) => !items.is_empty(),
        Some(Json::Object(members)) => !members.is_empty(),
    }
}

/// Set `key` as a Python dict does: in its place if present, else last. A
/// payload that isn't an object becomes one.
pub(crate) fn set(payload: &mut Json, key: &str, value: Json) {
    let Json::Object(m) = payload else {
        *payload = Json::Object(vec![(key.to_owned(), value)]);
        return;
    };
    match m.iter_mut().find(|(k, _)| k == key) {
        Some(member) => member.1 = value,
        None => m.push((key.to_owned(), value)),
    }
}

/// Remove `key` and give its value, as a Python dict's `pop`. A payload
/// that isn't an object becomes an empty one.
fn pop(payload: &mut Json, key: &str) -> Option<Json> {
    let Json::Object(m) = payload else {
        *payload = Json::Object(Vec::new());
        return None;
    };
    let i = m.iter().position(|(k, _)| k == key)?;
    Some(m.remove(i).1)
}

/// Python's `str()` of a JSON value that is a message id.
pub(crate) fn py_str(v: &Json) -> String {
    match v {
        Json::String(s) => s.clone(),
        Json::Null => "None".into(),
        Json::Bool(b) => if *b { "True" } else { "False" }.into(),
        other => pyjson::dumps(other),
    }
}

/// Run the cadence Update before an application send (`_cadence_update`):
/// the group as it is after it.
async fn cadence_update<H: AppHost + ?Sized>(
    host: &H,
    row: &OutboxRow,
    payload: &mut Json,
    group: GroupRow,
) -> Result<GroupRow, Stop> {
    let seq = match payload.get("update_row") {
        Some(Json::Number(n)) => n.as_i64().ok_or_else(|| Stop::Error("update_row".into()))?,
        Some(Json::Null) | None => {
            let update = Json::Object(vec![(
                "intent".into(),
                Json::Object(vec![("type".into(), Json::String("update".into()))]),
            )]);
            let seq = host.enqueue("commit", &group.group_id, &update, host.now())?;
            set(payload, "update_row", Json::Number(seq.into()));
            host.update_outbox(row.seq, Some(payload), None)?;
            seq
        }
        Some(_) => return Err(Stop::Error("update_row".into())),
    };
    if let Some(update) = host.outbox_row(seq)?
        && update.state == "queued"
    {
        let state = host.run_commit(&update, &group).await?;
        host.update_outbox(update.seq, None, Some(&state))?;
        host.forget_refusals(update.seq);
    }
    pop(payload, "update_row");
    host.update_outbox(row.seq, Some(payload), None)?;
    Ok(host.group(&group.group_id)?.unwrap_or(group))
}

/// Why a queued ceremony message isn't sealed now, if it isn't
/// (`_sas_unsealable`).
fn sas_unsealable<H: AppHost + ?Sized>(
    host: &H,
    sas: Option<&Json>,
    group_id: &str,
    epoch: u64,
) -> Result<Option<&'static str>, Stop> {
    let Some(sas) = sas else {
        return Ok(None);
    };
    if host.sas_stale(sas, epoch) {
        // Dropped across an epoch change, never sealed in a new one.
        return Ok(Some("sas_stale"));
    }
    if host.has_pending_proposals(group_id)? {
        // MLS seals nothing while a proposal waits for its commit: the
        // run waits for it (SPEC 11.3).
        return Ok(Some("proposal_pending"));
    }
    Ok(None)
}

/// Whether a queued message, not a ceremony's, is sealed now
/// (`_check_sealable`): why it fails, if it does. `dropped`: this run
/// dropped the envelope the store still has.
fn check_sealable<H: AppHost + ?Sized>(
    host: &H,
    seq: i64,
    payload: &Json,
    dropped: bool,
    group_id: &str,
) -> Result<Option<&'static str>, Stop> {
    if host.has_pending_proposals(group_id)? {
        // MLS seals nothing while a leave waits for its commit: the message
        // waits, and the commit goes ahead of it. An envelope the relay
        // refused is dropped from the store too, or the row would look
        // sealed.
        if dropped {
            host.update_outbox(seq, Some(payload), None)?;
        }
        return Err(Stop::ProposalPending);
    }
    let kind = payload.get("inner").and_then(|inner| inner.get("kind"));
    let control = matches!(kind, Some(Json::String(k)) if k.starts_with("control."));
    if !control && host.alone(group_id)? {
        // The relay takes a message for nobody and says so to nobody.
        return Ok(Some(NO_RECIPIENTS));
    }
    Ok(None)
}

/// How many commits may merge, or leaves come, just before a message is
/// sealed, in one run, until the run puts it off. They aren't tries of the
/// message: they never fail it.
pub(crate) const MAX_OVERTAKEN: u32 = 8;

/// What is left of a queued message that waits for this instance to be back in
/// its group: its content, to be sealed for the group as it is then. `None`
/// for what doesn't wait: a message of a short-code run, which is over by
/// then, and a row of another kind.
pub(crate) fn to_seal_again(row: &OutboxRow) -> Option<Json> {
    if row.kind != "app" || truthy(row.payload.get("sas")) {
        return None;
    }
    let mut payload = row.payload.clone();
    if payload.get("env").is_some() {
        pop(&mut payload, "env");
        // It may have reached the group all the same.
        set(&mut payload, SENT_BEFORE, Json::Bool(true));
    }
    Some(payload)
}

/// Seal and send an application message's row (`_run_app`).
///
/// # Errors
///
/// [`Stop`], which leaves the row queued (it resumes from what it stored)
/// or fails it, as the outbox loop decides.
#[allow(clippy::too_many_lines)] // one Python method, step for step
pub async fn run_app<H: AppHost + ?Sized>(
    host: &H,
    row: &OutboxRow,
    mut group: GroupRow,
) -> Result<Ran, Stop> {
    if group.out_of_sync {
        if let Some(payload) = to_seal_again(row).filter(|_| host.may_return(&group.group_id)) {
            host.update_outbox(row.seq, Some(&payload), None)?;
            return Err(Stop::ProposalPending);
        }
        return Ok(Ran::Failed("out_of_sync".into()));
    }
    let mut overtaken = 0;
    let mut payload = row.payload.clone();
    let mut dropped = false;
    loop {
        if payload.get("env").is_none() {
            let sas = payload.get("sas").filter(|s| **s != Json::Null).cloned();
            let kind = payload.get("inner").and_then(|i| i.get("kind"));
            let own_card =
                matches!(kind, Some(Json::String(k)) if k == crate::capabilities::AGENT_CARD);
            if sas.is_none()
                && !own_card
                && host.update_due(&group)
                && !host.sas_defer(&group.group_id)
            {
                // SPEC §3.1: renew keys just before the next send. Not for a
                // ceremony message or a card, and deferred while a SAS run is
                // under way (SPEC 11.3).
                group = cadence_update(host, row, &mut payload, group).await?;
            }
            let epoch = host.epoch(&group.group_id)?;
            if let Some(code) = sas_unsealable(host, sas.as_ref(), &group.group_id, epoch)? {
                return Ok(Ran::Failed(code.into()));
            }
            if sas.is_none()
                && let Some(code) =
                    check_sealable(host, row.seq, &payload, dropped, &group.group_id)?
            {
                return Ok(Ran::Failed(code.into()));
            }
            let (group_id, mailbox) = (group.group_id.clone(), host.mailbox().to_owned());
            let mut sealing = payload.clone();
            let mut moved = false;
            let mut withdrawn = false;
            let sealed = host.seal_tx(&mut |tx| {
                if sas.is_some() && !tx.unsealed(row.seq)? {
                    withdrawn = true;
                    return Err(Stop::Transient);
                }
                let mut p = sealing.clone();
                let mut event = None;
                if truthy(p.get("floor")) {
                    // Taken as it is sealed, in this epoch.
                    event = tx.floor_seal(&group_id, &mut p, epoch)?;
                }
                let mut inner = p
                    .get("inner")
                    .cloned()
                    .ok_or_else(|| Stop::Error("inner".into()))?;
                tx.hop_seal(&group_id, &mut inner, row)?;
                tx.freshness_seal(&mut inner, epoch);
                set(&mut p, "inner", inner.clone());
                let (ct, sealed_in) = match tx.seal(&group_id, &canonical(&inner), row) {
                    Err(Stop::ProposalPending) => {
                        // A leave came since the run looked for one. Nothing
                        // is sealed or stored, and the next look finds it.
                        moved = true;
                        return Err(Stop::Transient);
                    }
                    sealed => sealed?,
                };
                if sealed_in != epoch {
                    // A commit merged since the epoch was read: the floor's
                    // and the beacon's fills name the old one. Nothing is
                    // stored.
                    moved = true;
                    return Err(Stop::Transient);
                }
                let msg_id = p
                    .get("msg_id")
                    .cloned()
                    .ok_or_else(|| Stop::Error("msg_id".into()))?;
                let env = Json::Object(vec![
                    ("v".into(), Json::Number(0.into())),
                    ("kind".into(), Json::String("application".into())),
                    ("group_id".into(), Json::String(group_id.clone())),
                    ("epoch".into(), Json::Number(sealed_in.into())),
                    ("msg_id".into(), msg_id),
                    ("sender".into(), Json::String(mailbox.clone())),
                    (
                        "ct".into(),
                        Json::String(agentconnect_core::encoding::b64(&ct)),
                    ),
                ]);
                set(&mut p, "env", env);
                tx.store_payload(row.seq, &p)?;
                sealing = p;
                Ok(event)
            });
            if withdrawn {
                return Ok(Ran::Failed("sas_stale".into()));
            }
            if moved {
                overtaken += 1;
                if overtaken < MAX_OVERTAKEN {
                    // At once, with the group as it is now, as a new run
                    // would read it: sealed in the new epoch, unless a leave
                    // is in the way.
                    let now = host.group(&group.group_id)?;
                    let Some(now) = now.filter(|g| g.status == "active") else {
                        return Ok(Ran::Failed("failed".into()));
                    };
                    if now.out_of_sync {
                        if sas.is_none() && host.may_return(&now.group_id) {
                            return Err(Stop::ProposalPending);
                        }
                        return Ok(Ran::Failed("out_of_sync".into()));
                    }
                    group = now;
                    continue;
                }
            }
            let event = sealed?;
            payload = sealing;
            host.sas_on_sealed(sas.as_ref());
            if let Some(event) = event {
                host.notify(event).await?;
            }
        } else {
            // Sealed on an earlier run, whose ceremony step may not have
            // heard it (`on_sealed` failed after the seal committed): it
            // hears now, before the stored envelope goes out. A run that
            // already heard it is unchanged.
            let sas = payload.get("sas").filter(|s| **s != Json::Null).cloned();
            host.sas_on_sealed(sas.as_ref());
        }
        let env = payload.get("env").cloned().unwrap_or(Json::Null);
        let sealed = match env.get("epoch") {
            Some(Json::Number(n)) => n.as_u64().unwrap_or(0),
            _ => 0,
        };
        let frame = Json::Object(vec![
            ("t".into(), Json::String("send".into())),
            ("env".into(), env),
        ]);
        let msg_id = payload.get("msg_id").map_or_else(String::new, py_str);
        match host.request(frame, &msg_id).await? {
            Ok(()) => {
                host.bump_messages(&group.group_id)?;
                if truthy(payload.get("floor")) {
                    host.floor_confirmed(&group.group_id, &msg_id)?;
                }
                if truthy(payload.get("sas")) {
                    host.sas_on_sent(payload.get("sas").unwrap_or(&Json::Null));
                }
                return Ok(Ran::Done);
            }
            Err(Refusal {
                code,
                current_epoch,
            }) if code == "epoch_conflict" => {
                pop(&mut payload, "env"); // too old an epoch: seal again
                // Only the relay says that nobody got it.
                set(&mut payload, SENT_BEFORE, Json::Bool(true));
                dropped = true;
                // The relay takes the epoch before its own too, so one that
                // names no later epoch than the next has nothing on the way.
                // A ceremony message is dropped across an epoch change: no
                // commit is worth its wait.
                let late = current_epoch.is_none_or(|e| e > sealed.saturating_add(1))
                    && !truthy(payload.get("sas"));
                match host.conflicted(row.seq, &payload, &group.group_id, sealed, late)? {
                    Conflict::Again => {}
                    Conflict::Wait => return Err(Stop::Behind),
                    Conflict::Fail => return Ok(Ran::Failed("attempts_exhausted".into())),
                }
            }
            Err(Refusal { code, .. }) if retryable(&code) => {
                // Not now: the same envelope again after a backoff.
                return match host.refused(row.seq, &code) {
                    Refused::Pause => Err(Stop::RateLimited),
                    Refused::Postpone => Err(Stop::Transient),
                    Refused::Fail => Ok(Ran::Failed("attempts_exhausted".into())),
                };
            }
            Err(Refusal { code, .. }) => {
                host.on_group_refused(&group.group_id, &code).await?;
                return Ok(Ran::Failed(code.to_string()));
            }
        }
    }
}

// -- queueing an application message (Engine.queue_message) ---------------------

/// The daemon's own controls that still go out while a connection in the
/// group is ending: they carry nothing of the agent's, so the human can
/// always leave (ADR-007 Decision 8, `UNHELD_KINDS`).
pub const UNHELD_KINDS: [&str; 2] = ["control.leave", "control.capabilities"];
/// The kinds an instance hint (SPEC 9.4) can narrow: the ones that trigger
/// (`HINTED_KINDS`).
pub const HINTED_KINDS: [&str; 4] = [
    "a2a.message",
    "a2a.task_status",
    "a2a.task_artifact",
    "a2a.task_cancel",
];
/// Kinds only the human may send.
pub use crate::policy::HUMAN_ONLY_KINDS;
/// SPEC 7.2: the most members an `addressee` may name, at most the group's
/// size (`MAX_ADDRESSEE`).
pub const MAX_ADDRESSEE: usize = agentconnect_core::policy::MAX_GROUP_SIZE as usize;
/// SPEC 7.2: the most message ids a `reply_to` may name (`MAX_REPLY_TO`).
pub const MAX_REPLY_TO: usize = 16;
pub(crate) const INSTANCE_ID_RULE: &str = "must be an instance id: 16 lowercase hex characters";

/// Why a message wasn't queued: the caller's answer (`DaemonError`), or the
/// run stopped.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum QueueError {
    /// Refused, with its code and message.
    Refused(crate::errors::ApiError),
    /// A failure of the store's or the core's.
    Stop(Stop),
}

impl From<Stop> for QueueError {
    fn from(stop: Stop) -> Self {
        QueueError::Stop(stop)
    }
}

fn refused(code: &str, message: &str) -> QueueError {
    QueueError::Refused(crate::errors::ApiError::new(
        crate::errors::status_for(code),
        code,
        message,
    ))
}

/// What the safety policy refused, as the caller hears it
/// (`OUTBOUND_PROBLEMS`), at `now` in unix seconds; `bad_request`/`malformed`
/// for a reason without an answer, which is logged.
#[must_use]
pub fn outbound_problem(reason: &str, now: i64) -> (&'static str, Cow<'static, str>) {
    outbound_answer(reason, now).unwrap_or_else(|| {
        tracing::error!(reason, "outbound_refusal_without_answer");
        ("bad_request", "malformed".into())
    })
}

/// The answer to the policy's `reason`, if it has one.
fn outbound_answer(reason: &str, now: i64) -> Option<(&'static str, Cow<'static, str>)> {
    let (code, text) = match reason {
        "tier_budget" => {
            // The budgets' day is a UTC day ([`crate::budget`]).
            let left = DAY_SECS - now.rem_euclid(DAY_SECS);
            let minutes = (left + 59) / 60;
            let s = if minutes == 1 { "" } else { "s" };
            return Some((
                "rate_limited",
                format!(
                    "the connection's daily budget is used up; it starts again at 00:00 UTC, \
                     in {minutes} minute{s}"
                )
                .into(),
            ));
        }
        "malformed" => ("bad_request", "malformed"),
        "unknown_kind" => ("bad_request", "unknown message kind"),
        "too_large" => (
            "too_large",
            "message too large (SPEC 10.2: 256 KiB, or the group's limit)",
        ),
        "part_kind" => (
            "forbidden",
            "only text and data parts are allowed (SPEC 10.2), and file parts where the \
             group's policy allows them",
        ),
        "file_too_large" => (
            "too_large",
            "file part larger than the group's max_file_bytes",
        ),
        "rate_limited" => ("rate_limited", "over the SPEC 10.2 message rate"),
        "hold_overflow" => (
            "rate_limited",
            "too many messages already wait for the human's approval",
        ),
        "hold_queue_full" => ("rate_limited", "the group's approval queue is full"),
        "task_pending" => (
            "forbidden",
            "the task's first update waits for the human's approval",
        ),
        "task_rejected" => ("forbidden", "the human rejected this task"),
        "not_for_agents" => (
            "forbidden",
            "control messages and Agent Cards come from the daemon or the human, not the agent",
        ),
        _ => return None,
    };
    Some((code, text.into()))
}

/// Who may queue a message of `kind` as `origin` (SPEC 7.3, `_check_kind`).
///
/// # Errors
///
/// The refusal, if nobody here may.
pub fn check_kind(
    kind: &str,
    origin: &str,
    internal: bool,
    floor_grant: bool,
) -> Result<(), QueueError> {
    if !crate::limits::KNOWN_KINDS.contains(&kind) {
        return Err(refused("bad_request", "unknown message kind"));
    }
    if kind == "control.beacon" && !internal {
        // SPEC 9.5: its `at` is this daemon's clock, set as it is sealed.
        return Err(refused("forbidden", "control.beacon is the daemon's own"));
    }
    if origin != "agent" && origin != "human" {
        return Err(refused("bad_request", "origin must be agent or human"));
    }
    if HUMAN_ONLY_KINDS.contains(&kind) && origin != "human" {
        return Err(refused(
            "forbidden",
            &format!("{kind} must come from the human"),
        ));
    }
    if kind == "control.floor" && !(internal || floor_grant) {
        // The grant checks the role first (FloorService.grant).
        return Err(refused(
            "bad_request",
            "grant the floor with POST /v0/groups/{gid}/floor",
        ));
    }
    Ok(())
}

fn instance_id(value: &str) -> bool {
    value.len() == 16
        && value
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// `body` with the instance hint `instance` (SPEC 9.4) as
/// `metadata.instance`, replacing any the body had (`with_instance`).
/// Without `instance`, a hint the body carries must be well formed too.
///
/// # Errors
///
/// The refusal of a malformed hint, or one on a kind it can't narrow.
pub fn with_instance(kind: &str, body: &Json, instance: Option<&str>) -> Result<Json, QueueError> {
    let metadata = body.get("metadata");
    let Some(instance) = instance else {
        if let Some(Json::Object(_)) = metadata
            && let Some(hint) = metadata.and_then(|m| m.get("instance"))
            && HINTED_KINDS.contains(&kind)
            && *hint != Json::Null
            && !matches!(hint, Json::String(s) if instance_id(s))
        {
            return Err(refused(
                "bad_request",
                &format!("body.metadata.instance {INSTANCE_ID_RULE}"),
            ));
        }
        return Ok(body.clone());
    };
    if !instance_id(instance) {
        return Err(refused(
            "bad_request",
            &format!("instance {INSTANCE_ID_RULE}"),
        ));
    }
    if !HINTED_KINDS.contains(&kind) {
        let mut kinds = HINTED_KINDS.to_vec();
        kinds.sort_unstable();
        return Err(refused(
            "bad_request",
            &format!("an instance hint goes on {} only", kinds.join(", ")),
        ));
    }
    let mut metadata = match metadata {
        None | Some(Json::Null) => Json::Object(Vec::new()),
        Some(m @ Json::Object(_)) => m.clone(),
        Some(_) => return Err(refused("bad_request", "body.metadata must be an object")),
    };
    set(&mut metadata, "instance", Json::String(instance.to_owned()));
    let mut out = body.clone();
    set(&mut out, "metadata", metadata);
    Ok(out)
}

/// A message to queue (`Engine.queue_message`'s arguments).
#[derive(Clone, PartialEq)]
#[allow(clippy::struct_excessive_bools)] // the Python method's flags
pub struct Message {
    /// The group.
    pub group_id: String,
    /// Its body.
    pub body: Json,
    /// Who it's for; `["*"]` when `None` or empty.
    pub to: Option<Vec<String>>,
    /// Its kind.
    pub kind: String,
    /// `agent` or `human`.
    pub origin: String,
    /// The message ids it answers.
    pub reply_to: Option<Vec<String>>,
    /// The daemon's own message: never held, nor counted against the rate.
    pub internal: bool,
    /// Who it triggers (SPEC 9.3).
    pub addressee: Option<Vec<String>>,
    /// A `control.floor` the floor checked (`FloorService.grant`).
    pub floor_grant: bool,
    /// A control the daemon sends on its own, on nobody's behalf.
    pub daemon_control: bool,
    /// The one instance it triggers (SPEC 9.4).
    pub instance: Option<String>,
}

crate::redact::redacting_debug!(Message {
    shown: [
        group_id,
        to,
        kind,
        origin,
        reply_to,
        internal,
        addressee,
        floor_grant,
        daemon_control,
        instance
    ],
    hidden: [body],
});

/// The safety policy's decision on one message to send
/// (`SafetyPolicy.outbound`, SPEC §10.2). Only the daemon's [`Safety`]
/// makes one, deciding with the group's own settings and the daemon's one
/// rate limiter; [`queue_message`] asks it, and the transaction's
/// [`QueueTx::enqueue`] and [`QueueTx::hold`] take the token, so nothing is
/// queued or held for the human without that decision.
///
/// Nothing outside the crate can make one:
///
/// ```compile_fail
/// use agentconnect_runtime::policy::{Decision, Outbound};
/// use agentconnect_runtime::send::Cleared;
///
/// fn waved_through(decision: Decision, on: Outbound) -> Cleared {
///     Cleared { decision, on }
/// }
/// ```
///
/// nor decide with a policy of its own making:
///
/// ```compile_fail
/// use agentconnect_runtime::policy::{Hold, Outbound, Policy};
/// use agentconnect_runtime::send::Cleared;
///
/// fn minted(policy: &mut Policy<'_>, m: &Outbound, hold: &mut Hold<'_>) -> Cleared {
///     Cleared::by_policy(policy, m, hold)
/// }
/// ```
#[derive(Debug, Clone)]
pub struct Cleared {
    decision: Decision,
    on: Outbound,
}

impl Cleared {
    /// The policy's decision on `m`, with the group's held queue `hold`.
    pub(crate) fn by_policy(policy: &mut Policy<'_>, m: &Outbound, hold: &mut Hold<'_>) -> Self {
        Self {
            decision: policy.outbound(m, hold),
            on: m.clone(),
        }
    }

    /// The decision.
    #[must_use]
    pub fn decision(&self) -> &Decision {
        &self.decision
    }

    /// What it was decided on.
    #[must_use]
    pub fn on(&self) -> &Outbound {
        &self.on
    }
}

// Each reader runs on the caller's transaction, as the Python's readers
// run on its one connection: it sees what the caller wrote, opens no
// transaction of its own inside the caller's, and what it writes (a tier
// budget taken) commits or rolls back with the caller's.

/// A group's safety overrides, as stored (`Store.safety_overrides`).
pub(crate) type Overrides =
    dyn Fn(&dyn Tx, &str) -> Result<serde_json::Map<String, Value>, Stop> + Send + Sync;
/// A restricted tier's group's profile (`Engine.tier_limits`), or `None`.
pub(crate) type TierLimits =
    dyn Fn(&dyn Tx, &str) -> Option<BTreeMap<&'static str, i64>> + Send + Sync;
/// The held queue's answer on a message to hold (`SafetyPolicy._hold`),
/// on the caller's transaction: what it writes (a task's first update
/// pending) commits or rolls back with the message.
pub(crate) type HeldQueue =
    dyn Fn(&mut dyn Tx, &HoldRequest<'_>) -> Result<Option<Decision>, Stop> + Send + Sync;
/// Whether a tier group's daily budgets take a message, taking from them
/// if so (`Engine._tier_budget`, [`crate::budget::tier_budget`]).
pub(crate) type Budgets = dyn Fn(&mut dyn Tx, Budgeted<'_>) -> Result<bool, Stop> + Send + Sync;
/// Gives back the slot a message took from a tier group's daily budgets when
/// it then wasn't kept (dropped as held-queue full)
/// ([`crate::budget::tier_refund`]), on the caller's transaction too.
pub(crate) type Refunds = dyn Fn(&mut dyn Tx, Budgeted<'_>) -> Result<(), Stop> + Send + Sync;
#[cfg(any(test, feature = "testing"))]
type Scripted = dyn Fn(&Outbound) -> Decision + Send + Sync;

/// The safety policy for every group of one daemon (`SafetyPolicy`): the
/// configured defaults, the daemon's one rate limiter, and how it reads a
/// group's overrides, its tier and its held queue. Only the crate builds
/// one (`Safety::new`, by the node), so a host can only ask it
/// ([`QueueHost::safety`]), never compose a policy of its own.
///
/// ```compile_fail
/// use agentconnect_runtime::send::Safety;
///
/// fn composed() -> Safety {
///     Safety::new(Default::default(), todo!(), todo!(), todo!(), todo!(), todo!(), todo!())
/// }
/// ```
pub struct Safety {
    defaults: Settings,
    limiter: Arc<Mutex<RateLimiter>>,
    overrides: Box<Overrides>,
    tier_limits: Box<TierLimits>,
    hold: Box<HeldQueue>,
    budgets: Box<Budgets>,
    refunds: Box<Refunds>,
    #[cfg(any(test, feature = "testing"))]
    scripted: Option<Box<Scripted>>,
}

impl std::fmt::Debug for Safety {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Safety")
            .field("defaults", &self.defaults)
            .finish_non_exhaustive()
    }
}

impl Safety {
    /// The daemon's safety policy: `defaults` from its configuration, a
    /// limiter on `clock`, and the store's and the engine's readers: a
    /// group's overrides, its tier's profile, its held queue and the tier's
    /// daily budgets, with `refunds` to give a slot back for a message that
    /// took one and is then dropped because the group's held queue is full (a
    /// slot is spent only by a message that is kept).
    #[cfg_attr(
        not(feature = "native"),
        allow(dead_code, reason = "only the native node builds it yet")
    )]
    pub(crate) fn new(
        defaults: Settings,
        clock: Arc<dyn Clock>,
        overrides: Box<Overrides>,
        tier_limits: Box<TierLimits>,
        hold: Box<HeldQueue>,
        budgets: Box<Budgets>,
        refunds: Box<Refunds>,
    ) -> Self {
        Self {
            defaults,
            limiter: Arc::new(Mutex::new(RateLimiter::new(clock, MAX_KEYS).recording())),
            overrides,
            tier_limits,
            hold,
            budgets,
            refunds,
            #[cfg(any(test, feature = "testing"))]
            scripted: None,
        }
    }

    /// Forget a group's rate windows: it ended (`SafetyPolicy.forget_group`'s
    /// limiter; the violation counters are [`crate::violations`]').
    pub fn forget_group(&self, group_id: &str) {
        self.limiter
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .forget_group(group_id);
    }

    /// A safety policy that answers `decide` for every message, for a test
    /// of the code around the policy.
    #[cfg(any(test, feature = "testing"))]
    #[must_use]
    pub fn scripted(decide: Box<Scripted>) -> Self {
        let clock: Arc<dyn Clock> = Arc::new(agentconnect_core::clock::FakeClock::new(
            std::time::Duration::ZERO,
        ));
        Self {
            scripted: Some(decide),
            ..Self::new(
                Settings::default(),
                clock,
                Box::new(|_, _| Ok(serde_json::Map::new())),
                Box::new(|_, _| None),
                Box::new(|_, _| Ok(None)),
                Box::new(|_, _| Ok(true)),
                Box::new(|_, _| Ok(())),
            )
        }
    }

    /// A group's settings (`SafetyPolicy.settings`): the defaults with its
    /// stored overrides, clamped to its tier's profile, read on the
    /// caller's transaction `tx`.
    ///
    /// # Errors
    ///
    /// The store's.
    pub fn settings(&self, tx: &dyn Tx, group_id: &str) -> Result<Settings, Stop> {
        let settings = self.defaults.merged(&(self.overrides)(tx, group_id)?);
        Ok(match (self.tier_limits)(tx, group_id) {
            Some(limits) => crate::tier::clamp_settings(&settings, &limits),
            None => settings,
        })
    }

    /// The decision on a message to send (`SafetyPolicy.outbound`), with
    /// the group's own settings and the daemon's rate windows, which count
    /// it. It reads, and takes a tier budget, on the caller's transaction
    /// `tx`: the one the message is recorded in.
    ///
    /// # Errors
    ///
    /// The store's.
    pub fn clear(&self, tx: &mut dyn Tx, m: &Outbound) -> Result<Cleared, Stop> {
        #[cfg(any(test, feature = "testing"))]
        if let Some(decide) = &self.scripted {
            return Ok(Cleared {
                decision: decide(m),
                on: m.clone(),
            });
        }
        self.with_policy(tx, &m.group_id, |policy, hold| {
            Cleared::by_policy(policy, m, hold)
        })
    }

    /// Whether the rates take an own card of `instance` of `me` in `group_id`
    /// and a message after it.
    ///
    /// # Errors
    ///
    /// The store's, or a limiter left poisoned by a panic.
    #[cfg_attr(
        not(feature = "sqlite"),
        allow(dead_code, reason = "only the node sends its card")
    )]
    pub(crate) fn takes_card_and_message(
        &self,
        tx: &mut dyn Tx,
        group_id: &str,
        me: &str,
        instance: &str,
    ) -> Result<bool, Stop> {
        self.with_policy(tx, group_id, |policy, _| {
            policy.room(group_id, me, instance) >= 2
        })
    }

    /// The policy for `group_id`, assembled from the group's own settings,
    /// the daemon's one rate limiter and the tier's budgets, for `f`, with
    /// the held queue's answer. Both readers run on `tx`.
    ///
    /// # Errors
    ///
    /// The store's, or a limiter left poisoned by a panic.
    fn with_policy<R>(
        &self,
        tx: &mut dyn Tx,
        group_id: &str,
        f: impl FnOnce(&mut Policy<'_>, &mut dyn FnMut(&HoldRequest<'_>) -> Option<Decision>) -> R,
    ) -> Result<R, Stop> {
        let settings = self.settings(&*tx, group_id)?;
        // A panic elsewhere while it held the lock may have left its
        // windows half-updated: nothing is decided on them (fails closed).
        let mut limiter = self
            .limiter
            .lock()
            .map_err(|_| Stop::Error("the rate limiter's lock is poisoned".into()))?;
        // A store failure taking the tier's budgets drops the message, so
        // nothing after the budgets runs, and then stops the caller. One
        // giving a slot back stops it too, and so does one in the held
        // queue.
        let failure = RefCell::new(None);
        // The policy asks the budgets and the held queue in turn, never one
        // inside the other: they share the transaction.
        let tx = RefCell::new(tx);
        let mut budgets = |b: Budgeted<'_>| {
            (self.budgets)(&mut **tx.borrow_mut(), b).unwrap_or_else(|stop| {
                *failure.borrow_mut() = Some(stop);
                false
            })
        };
        let mut refund = |b: Budgeted<'_>| {
            if let Err(stop) = (self.refunds)(&mut **tx.borrow_mut(), b) {
                *failure.borrow_mut() = Some(stop);
            }
        };
        // A store failure in the held queue holds the message (it is never
        // delivered on it), and then stops the caller, as the budgets'.
        let mut hold = |r: &HoldRequest<'_>| {
            (self.hold)(&mut **tx.borrow_mut(), r).unwrap_or_else(|stop| {
                *failure.borrow_mut() = Some(stop);
                Some(Decision::hold("require_approval"))
            })
        };
        let out = {
            let mut policy = Policy::new(&settings, &mut limiter)
                .with_budget(&mut budgets)
                .with_refund(&mut refund);
            f(&mut policy, &mut hold)
        };
        // What it counted is the caller's transaction's: given back unless
        // that commits (a seam rolled it back, it failed, it panicked), so a
        // message the relay delivers again never spends its sender's rate
        // twice. A rate-limit drop commits: it counted nothing.
        let taken = limiter.taken();
        if !taken.is_empty() {
            let limiter = Arc::clone(&self.limiter);
            crate::after_commit::on_rollback(Box::new(move || {
                // A limiter left poisoned isn't decided on again.
                if let Ok(mut limiter) = limiter.lock() {
                    limiter.give_back(&taken);
                }
            }));
        }
        failure.into_inner().map_or(Ok(out), Err)
    }

    /// SPEC §10.2 before anything else reads a received message
    /// (`SafetyPolicy.admit`): a refusal, or an [`Admitted`] token for
    /// [`Safety::inbound`], which then doesn't count the message twice.
    /// `delivery` names this delivery of it (the envelope's msg id, or its
    /// journal entry's): the token holds for that delivery only.
    /// The rates and the tier's daily budgets count it, the budgets on the
    /// caller's transaction `tx`.
    ///
    /// # Errors
    ///
    /// The store's, or a limiter left poisoned by a panic.
    pub fn admit(
        &self,
        tx: &mut dyn Tx,
        m: &Inbound,
        delivery: &str,
        drain_exempt: &mut dyn FnMut() -> bool,
    ) -> Result<Admission, Stop> {
        let refused =
            self.with_policy(tx, &m.group_id, |policy, _| policy.admit(m, drain_exempt))?;
        Ok(match refused {
            Some(decision) => Admission::Refused(decision),
            None => Admission::Admitted(Admitted {
                on: admitted_on(m, delivery),
            }),
        })
    }

    /// The decision for a received message (`SafetyPolicy.inbound`). It is
    /// admitted first unless `admitted` is this daemon's own [`Admitted`]
    /// token for this very message, which this call consumes: nothing the
    /// message carries (its own `admitted` field included) can skip the
    /// rates or the budgets, and no token covers a second delivery, even of
    /// an identical message. It reads, and takes a tier budget, on the
    /// caller's transaction `tx`.
    ///
    /// # Errors
    ///
    /// The store's, or a limiter left poisoned by a panic.
    pub fn inbound(
        &self,
        tx: &mut dyn Tx,
        m: &Inbound,
        delivery: &str,
        admitted: Option<Admitted>,
        drain_exempt: &mut dyn FnMut() -> bool,
    ) -> Result<Decision, Stop> {
        let mut m = m.clone();
        // The token is consumed here: one admission, one delivery.
        m.admitted = admitted.is_some_and(|a| a.on == admitted_on(&m, delivery));
        self.with_policy(tx, &m.group_id, |policy, hold| {
            policy.inbound(&m, hold, drain_exempt)
        })
    }
}

/// What [`Safety::admit`] answered.
#[derive(Debug)]
pub enum Admission {
    /// Dropped before anything else reads it.
    Refused(Decision),
    /// Admitted: its token, for [`Safety::inbound`].
    Admitted(Admitted),
}

/// This daemon's admission of one received message: only [`Safety::admit`]
/// makes one, it holds only for the message it was made for, and
/// [`Safety::inbound`] consumes it, so one admission covers one delivery. It
/// can't be copied or used twice (E0382, use of a moved value):
///
/// ```compile_fail,E0382
/// use agentconnect_runtime::platform::Tx;
/// use agentconnect_runtime::policy::Inbound;
/// use agentconnect_runtime::send::{Admitted, Safety};
///
/// fn twice(s: &Safety, tx: &mut dyn Tx, m: &Inbound, token: Admitted) {
///     let _ = s.inbound(tx, m, "d1", Some(token), &mut || false);
///     let _ = s.inbound(tx, m, "d1", Some(token), &mut || false);
/// }
/// ```
///
/// Nor cloned (E0599, no method `clone`):
///
/// ```compile_fail,E0599
/// use agentconnect_runtime::send::Admitted;
///
/// fn copied(token: &Admitted) -> Admitted {
///     token.clone()
/// }
/// ```
#[derive(Debug)]
pub struct Admitted {
    on: AdmittedOn,
}

/// What an [`Admitted`] holds for: the delivery (the envelope's msg id, or
/// its journal entry's), and the message's group, sender, instance, inner
/// message and size.
#[derive(PartialEq)]
struct AdmittedOn {
    delivery: String,
    group_id: String,
    sender: String,
    instance: String,
    inner: serde_json::Map<String, Value>,
    size: usize,
}

crate::redact::redacting_debug!(AdmittedOn {
    shown: [delivery, group_id, sender, instance, size],
    hidden: [inner],
});

fn admitted_on(m: &Inbound, delivery: &str) -> AdmittedOn {
    AdmittedOn {
        delivery: delivery.to_owned(),
        group_id: m.group_id.clone(),
        sender: m.sender.clone(),
        instance: m.instance.clone(),
        inner: m.inner.clone(),
        size: m.size,
    }
}

/// The steps of the transaction that records a queued message.
pub trait QueueTx {
    /// Remember the message's hop (SPEC 10.3).
    ///
    /// # Errors
    ///
    /// The store's.
    fn record_hop(&mut self, group_id: &str, msg_id: &str, hop: i64, now: i64) -> Result<(), Stop>;

    /// Link the message to the tasks it answers (`_record_task_links`).
    ///
    /// # Errors
    ///
    /// The store's.
    fn record_task_links(
        &mut self,
        group: &GroupRow,
        msg_id: &str,
        kind: &str,
        inner: &Json,
        task_refs: &[String],
    ) -> Result<(), Stop>;

    /// Audit the safety policy's decision.
    ///
    /// # Errors
    ///
    /// The store's.
    fn audit(
        &mut self,
        group_id: &str,
        msg_id: &str,
        kind: &str,
        size: usize,
        decision: &Decision,
    ) -> Result<(), Stop>;

    /// Hold the message for the human's approval (`_hold_outbound`); the
    /// events to tell.
    ///
    /// # Errors
    ///
    /// The store's.
    fn hold(
        &mut self,
        group: &GroupRow,
        payload: &Json,
        size: usize,
        cleared: &Cleared,
    ) -> Result<Vec<Json>, Stop>;

    /// Queue an outbox row (`_enqueue`).
    ///
    /// # Errors
    ///
    /// The store's.
    fn enqueue(
        &mut self,
        kind: &str,
        group_id: &str,
        payload: &Json,
        cleared: &Cleared,
    ) -> Result<(), Stop>;

    /// Keep the message in the group's transcript.
    ///
    /// # Errors
    ///
    /// The store's.
    fn transcribe(&mut self, group_id: &str, msg_id: &str, inner: &Json) -> Result<(), Stop>;
}

/// The body of the transaction [`QueueHost::record`] runs: the events to
/// tell.
pub type RecordSteps<'a> = dyn FnMut(&mut dyn QueueTx) -> Result<Vec<Json>, Stop> + Send + 'a;

/// What [`queue_message`] asks of the rest of the runtime.
pub trait QueueHost {
    /// This instance's identity.
    fn me(&self) -> &str;
    /// This instance's id, as 16 hex characters.
    fn instance_id(&self) -> &str;
    /// The clock, in unix seconds.
    fn now(&self) -> i64;

    /// The group, as stored.
    ///
    /// # Errors
    ///
    /// The store's.
    fn group(&self, group_id: &str) -> Result<Option<GroupRow>, Stop>;

    /// Whether a connection in the group is ending (`Store.auto_ending`).
    ///
    /// # Errors
    ///
    /// The store's.
    fn auto_ending(&self, group_id: &str) -> Result<bool, Stop>;

    /// Whether the agent has nothing more to do with the group, which this
    /// instance is leaving ([`crate::store::leaves::agent_is_out`]).
    ///
    /// # Errors
    ///
    /// The store's.
    fn agent_is_out(&self, group_id: &str) -> Result<bool, Stop>;

    /// An agent's message's hop, the ids it replies to and the task ones
    /// among them (`_agent_refs`).
    ///
    /// # Errors
    ///
    /// Its refusal, or the store's.
    fn agent_refs(
        &self,
        group_id: &str,
        kind: &str,
        body: &Json,
        reply_to: Option<&[String]>,
        addressee: Option<&[String]>,
    ) -> Result<(i64, Vec<String>, Vec<String>), QueueError>;

    /// The next per-instance inner `seq` (SPEC 7.2).
    ///
    /// # Errors
    ///
    /// The store's.
    fn next_seq(&self) -> Result<i64, Stop>;
    /// The members that `m`, which isn't the daemon's own, is for.
    ///
    /// # Errors
    ///
    /// The refusal of a recipient that is no member, or the store's.
    fn recipients(&self, m: &Message) -> Result<Recipients, QueueError>;

    /// Whether the message is a trigger of this instance's own
    /// (`_own_trigger`).
    fn own_trigger(&self, group_id: &str, inner: &Json) -> bool;

    /// The daemon's safety policy, which the crate built: the host can
    /// only lend it, not compose one.
    fn safety(&self) -> &Safety;

    /// Audit a refused message (no msg id).
    ///
    /// # Errors
    ///
    /// The store's.
    fn audit_refused(
        &self,
        group_id: &str,
        kind: &str,
        size: usize,
        decision: &Decision,
    ) -> Result<(), Stop>;

    /// A new random message id.
    fn new_msg_id(&self) -> String;

    /// Run `f` as one transaction of the store.
    ///
    /// # Errors
    ///
    /// What `f` returned, or the store's.
    fn record(&self, f: &mut RecordSteps<'_>) -> Result<Vec<Json>, Stop>;

    /// Run `clear` on the store transaction the message is recorded in, the
    /// one [`QueueHost::record`] runs on: the policy reads what the caller
    /// wrote, and the tier budget it takes commits or rolls back with the
    /// message.
    ///
    /// # Errors
    ///
    /// What `clear` returned, or the store's.
    fn lend_tx(
        &self,
        clear: &mut dyn FnMut(&mut dyn Tx) -> Result<Cleared, Stop>,
    ) -> Result<Cleared, Stop>;

    /// Tell `events` once the caller has its answer (`_notify_soon`).
    fn notify_soon(&self, events: Vec<Json>);

    /// The human resumed the group: the loop guard starts again.
    ///
    /// # Errors
    ///
    /// The store's.
    fn reset_loop_guard(&self, group_id: &str) -> Result<(), Stop>;

    /// Record a non-internal `control.pause` queued in `group_id`.
    ///
    /// # Errors
    ///
    /// The store's.
    fn pause_group(&self, _group_id: &str, _reason: &str, _now: i64) -> Result<(), Stop> {
        Ok(())
    }

    /// Wake the outbox: a row was queued.
    fn wake_outbox(&self);
}

/// Whom a message is for, as identities ([`crate::recipients`]).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Recipients {
    /// Its `to`, each once; empty for everyone.
    pub to: Vec<String>,
    /// Its `addressee`.
    pub addressee: Option<Vec<String>>,
    /// Those of the `addressee` that aren't in the group.
    pub not_members: Vec<String>,
}

/// What the agent is told about a send to a group that it is leaving.
pub const LEAVING_MESSAGE: &str =
    "this instance is leaving the group, so your agent can't send to it any more";

/// Queue an application message (`Engine.queue_message`): its msg id and
/// `queued`, or `held` when the group's `require_approval` holds it for
/// the human.
///
/// # Errors
///
/// [`QueueError::Refused`] with the caller's answer, or the store's
/// failure.
#[allow(clippy::too_many_lines)] // one Python method, step for step
pub fn queue_message<H: QueueHost + ?Sized>(
    host: &H,
    m: &Message,
) -> Result<(String, &'static str), QueueError> {
    let internal = m.internal || m.daemon_control;
    // A leave notice and capabilities still go while a connection is
    // ending; everything else waits, the Agent Card included.
    let held = !(internal && UNHELD_KINDS.contains(&m.kind.as_str()));
    let group = host
        .group(&m.group_id)?
        .filter(|g| g.status == "active")
        .ok_or_else(|| refused("not_found", "no such active group"))?;
    if held && host.auto_ending(&m.group_id)? {
        return Err(refused(
            "not_sent",
            "nothing can be sent to this group right now",
        ));
    }
    // What the runtime sends in the agent's name still goes, the notice of the
    // leave with it, and what a person sends.
    if m.origin == "agent" && !internal && host.agent_is_out(&m.group_id)? {
        return Err(refused(crate::store::leaves::LEAVING, LEAVING_MESSAGE));
    }
    if m.kind == "control.close"
        && group.policy.get("owner").and_then(Value::as_str) != Some(host.me())
    {
        // SPEC 7.3: every receiver drops another member's close.
        return Err(refused("forbidden", "only the group's owner may close it"));
    }
    if let Some(addressee) = &m.addressee
        && (addressee.is_empty()
            || addressee.len() > MAX_ADDRESSEE
            || addressee.iter().any(|a| !short_str(a)))
    {
        return Err(refused(
            "bad_request",
            &format!("addressee must list 1 to {MAX_ADDRESSEE} members"),
        ));
    }
    check_kind(&m.kind, &m.origin, internal, m.floor_grant)?;
    let for_whom = if internal {
        Recipients {
            to: m.to.clone().unwrap_or_default(),
            addressee: m.addressee.clone(),
            not_members: Vec::new(),
        }
    } else {
        host.recipients(m)?
    };
    let mut body = with_instance(&m.kind, &m.body, m.instance.as_deref())?;
    let no_turn = crate::policy::NO_TURN_KINDS.contains(&m.kind.as_str());
    let (hop, refs, task_refs) = if m.daemon_control || no_turn {
        (0, Vec::new(), Vec::new())
    } else if m.origin == "human" {
        let refs: Vec<String> = m
            .reply_to
            .clone()
            .unwrap_or_default()
            .into_iter()
            .take(MAX_REPLY_TO)
            .collect();
        (0, refs.clone(), refs)
    } else {
        host.agent_refs(
            &group.group_id,
            &m.kind,
            &body,
            m.reply_to.as_deref(),
            for_whom.addressee.as_deref(),
        )?
    };
    // A control or cancel goes out in its schema's shape only; a card as
    // built (a signature covers it).
    if let Some(shaped) = crate::schemas::normalize_ordered(&m.kind, &body)
        && m.kind != "a2a.agent_card"
    {
        body = shaped;
    }
    let to = if for_whom.to.is_empty() {
        vec![crate::recipients::EVERYONE.to_owned()]
    } else {
        for_whom.to
    };
    let strings = |v: &[String]| Json::Array(v.iter().map(|s| Json::String(s.clone())).collect());
    let mut fields: Vec<(String, Json)> = vec![
        ("v".into(), Json::Number(0.into())),
        ("seq".into(), Json::Number(host.next_seq()?.into())),
        ("sender".into(), Json::String(host.me().into())),
        (
            "instance_id".into(),
            Json::String(host.instance_id().into()),
        ),
        ("to".into(), strings(&to)),
        ("hop".into(), Json::Number(hop.into())),
        ("origin".into(), Json::String(m.origin.clone())),
        ("kind".into(), Json::String(m.kind.clone())),
        ("body".into(), body),
    ];
    if !refs.is_empty() {
        fields.push(("reply_to".into(), strings(&refs)));
    }
    if let Some(addressee) = &for_whom.addressee {
        fields.push(("addressee".into(), strings(addressee)));
    }
    // The policy's view of it, as serde's map of the same fields.
    let inner_map: serde_json::Map<String, Value> = fields
        .iter()
        .map(|(k, v)| (k.clone(), Value::from(v)))
        .collect();
    let inner = Json::Object(fields);
    let size = canonical(&inner).len();
    let trigger = !task_refs.is_empty() && host.own_trigger(&group.group_id, &inner);
    let outbound = Outbound {
        group_id: group.group_id.clone(),
        sender: host.me().to_owned(),
        instance: host.instance_id().to_owned(),
        inner: inner_map,
        size,
        internal,
        grant: m.floor_grant,
        trigger,
    };
    let safety = host.safety();
    let cleared = host.lend_tx(&mut |tx| safety.clear(tx, &outbound))?;
    let decision = cleared.decision();
    if decision.verdict == crate::policy::Verdict::Drop {
        host.audit_refused(&group.group_id, &m.kind, size, decision)?;
        let (code, text) = outbound_problem(&decision.reason, host.now());
        return Err(refused(code, &text));
    }
    let msg_id = host.new_msg_id();
    let mut payload = Json::Object(vec![
        ("inner".into(), inner.clone()),
        ("msg_id".into(), Json::String(msg_id.clone())),
    ]);
    if m.kind == "control.floor" {
        // This instance's own: taken when sealed.
        set(&mut payload, "floor", Json::Bool(true));
    }
    let for_human = decision.verdict == crate::policy::Verdict::HoldForApproval;
    let now = host.now();
    let events = host.record(&mut |tx| {
        // The loop guard keeps nothing of what is no turn (SPEC §10.3).
        if !no_turn {
            tx.record_hop(&group.group_id, &msg_id, hop, now)?;
        }
        tx.record_task_links(&group, &msg_id, &m.kind, &inner, &task_refs)?;
        tx.audit(&group.group_id, &msg_id, &m.kind, size, decision)?;
        if for_human {
            return tx.hold(&group, &payload, size, &cleared);
        }
        tx.enqueue("app", &group.group_id, &payload, &cleared)?;
        tx.transcribe(&group.group_id, &msg_id, &inner)?;
        Ok(Vec::new())
    })?;
    if for_human {
        host.notify_soon(events);
        return Ok((msg_id, "held"));
    }
    host.wake_outbox();
    if HUMAN_ONLY_KINDS.contains(&m.kind.as_str()) {
        host.reset_loop_guard(&group.group_id)?;
    }
    if m.kind == "control.pause"
        && !m.internal
        && let Some(Json::String(reason)) = inner.get("body").and_then(|b| b.get("reason"))
    {
        host.pause_group(&group.group_id, reason, now)?;
    }
    Ok((msg_id, "queued"))
}

/// A short string, as `_short_str` checks one: 1 to [`MAX_ID_LEN`](crate::envelope::MAX_ID_LEN)
/// characters.
fn short_str(s: &str) -> bool {
    (1..=crate::envelope::MAX_ID_LEN).contains(&s.chars().count())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pyjson;

    fn json(text: &str) -> Json {
        pyjson::loads(text.as_bytes(), 64).unwrap()
    }

    /// The reasons in `source`: each string literal between `before` and `"`.
    fn literals<'a>(source: &'a str, before: &str) -> Vec<&'a str> {
        source
            .split(before)
            .skip(1)
            .map(|rest| rest.split('"').next().unwrap())
            .collect()
    }

    /// The function that starts with `signature`, up to its closing brace.
    fn body<'a>(source: &'a str, signature: &str) -> &'a str {
        let start = source.find(signature).expect(signature);
        let line = source[..start].rfind('\n').map_or(0, |at| at + 1);
        let end = format!("\n{}}}\n", &source[line..start]);
        let rest = &source[start..];
        &rest[..rest.find(&end).expect("its end")]
    }

    /// Every reason the safety policy can refuse a message of this instance's
    /// for has an answer of its own: a new one without would tell the agent
    /// that its message is malformed. The reasons are read from the code that
    /// gives them, so a new one can't be left out here.
    #[test]
    fn every_outbound_refusal_has_its_own_answer() {
        let policy = body(include_str!("policy.rs"), "pub fn outbound(&mut self");
        let content = body(include_str!("limits.rs"), "pub fn content_problem(");
        let held = body(include_str!("held.rs"), "pub fn hold_for_approval(");
        let drops = |source| literals(source, "Decision::drop(\"");
        let mut reasons = [drops(policy), drops(held), literals(content, "Some(\"")].concat();
        // Those not given as a literal: `outbound` passes on the content's
        // problem, and the hold names one of these two.
        assert_eq!(
            policy.matches("Decision::drop(").count(),
            drops(policy).len() + 1
        );
        assert_eq!(
            held.matches("Decision::drop(").count(),
            drops(held).len() + 1
        );
        reasons.extend(["hold_overflow", "hold_queue_full"]);
        assert!(reasons.contains(&"tier_budget"), "{reasons:?}");
        assert!(reasons.contains(&"file_too_large"), "{reasons:?}");
        assert!(reasons.contains(&"task_rejected"), "{reasons:?}");
        for reason in reasons {
            assert!(outbound_answer(reason, 0).is_some(), "{reason}");
        }
        assert_eq!(outbound_answer("no such reason", 0), None);
        assert_eq!(
            outbound_problem("no such reason", 0),
            ("bad_request", "malformed".into())
        );
    }

    /// The minutes until the next UTC day, never none left.
    #[test]
    fn a_used_up_budget_names_the_minutes_left() {
        for (now, minutes) in [
            (0, "in 1440 minutes"),
            (59, "in 1440 minutes"),
            (60, "in 1439 minutes"),
            (86_399, "in 1 minute"),
        ] {
            let (_, text) = outbound_problem("tier_budget", now);
            assert!(text.ends_with(minutes), "{now}: {text}");
        }
    }

    /// A store failure in the outbox postpones its row, except what no
    /// retry passes: a lock-order bug (logged as an error) and a row no
    /// reader can interpret (logged by its table and column) fail it.
    #[test]
    fn a_lock_order_bug_or_a_corrupt_row_fails_the_row_and_any_other_failure_postpones_it() {
        use crate::log::{Collector, Record};
        let records = std::sync::Arc::new(std::sync::Mutex::new(Vec::<Record>::new()));
        let kept = std::sync::Arc::clone(&records);
        let collector = Collector::new(tracing::Level::TRACE, move |r| {
            kept.lock().unwrap().push(r);
        });
        let (bug, corrupt, other) = tracing::subscriber::with_default(collector, || {
            (
                Stop::of_storage(&StorageError::LockOrder(
                    crate::platform::UNDER_CORE_LOCK.into(),
                )),
                Stop::of_storage(&StorageError::Corrupt("groups.policy".into())),
                Stop::of_storage(&StorageError::Backend("disk".into())),
            )
        });
        assert_eq!(bug, Stop::Error("lock_order".into()));
        assert_eq!(corrupt, Stop::Error("corrupt_row".into()));
        assert_eq!(other, Stop::Transient);
        let logged: Vec<_> = records
            .lock()
            .unwrap()
            .iter()
            .map(|r| (r.level, r.event.clone()))
            .collect();
        assert_eq!(
            logged,
            [
                (tracing::Level::ERROR, "store_lock_order_broken".to_owned()),
                (tracing::Level::WARN, "store_row_unreadable".to_owned()),
            ]
        );
    }

    #[test]
    fn a_string_is_written_as_json_dumps_writes_it() {
        let text = Json::String("a\r\t\u{8}\u{c}\n\u{1}\"\\é".into());
        let out = String::from_utf8(canonical(&text)).unwrap();
        assert_eq!(out, r#""a\r\t\b\f\n\u0001\"\\é""#);
    }

    #[test]
    fn the_truth_of_a_value_is_pythons() {
        for (text, truth) in [
            ("null", false),
            ("false", false),
            ("true", true),
            ("0", false),
            ("0.0", false),
            ("2", true),
            (r#""""#, false),
            (r#""x""#, true),
            ("[]", false),
            ("[0]", true),
            ("{}", false),
            (r#"{"a":0}"#, true),
        ] {
            assert_eq!(truthy(Some(&json(text))), truth, "{text}");
        }
        assert!(!truthy(None));
    }

    #[test]
    fn a_key_is_set_in_its_place_or_last_and_a_non_object_becomes_one() {
        let mut payload = json(r#"{"a":1,"b":2}"#);
        set(&mut payload, "a", json("3"));
        set(&mut payload, "c", json("4"));
        assert_eq!(pyjson::dumps(&payload), r#"{"a": 3, "b": 2, "c": 4}"#);
        let mut other = json("[1]");
        set(&mut other, "k", json("true"));
        assert_eq!(pyjson::dumps(&other), r#"{"k": true}"#);
    }
}

#[cfg(test)]
mod safety_tests;

#[cfg(test)]
mod debug_tests {
    use super::*;

    /// What an admitted message's inner message holds is not printed.
    #[test]
    fn what_an_admission_is_for_hides_the_inner_message() {
        let Value::Object(inner) =
            serde_json::json!({"body": {"text": "the-hidden-content-0xC0FFEE"}})
        else {
            unreachable!()
        };
        let on = AdmittedOn {
            delivery: "the-shown-field".into(),
            group_id: "g".into(),
            sender: "s".into(),
            instance: "i".into(),
            inner,
            size: 1,
        };
        for output in [format!("{on:?}"), format!("{on:#?}")] {
            assert!(!output.contains("0xC0FFEE"), "{output}");
            assert!(output.contains("the-shown-field"), "{output}");
            assert!(output.contains("inner: [redacted]"), "{output}");
        }
    }
}
