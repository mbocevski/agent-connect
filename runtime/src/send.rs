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
//!   the message sealed again in the new epoch, up to
//!   [`MAX_COMMIT_ATTEMPTS`] times in one run;
//! - a "not now" code ([`crate::outbox::retryable`]): the same envelope
//!   again after a backoff ([`Stop`]), until the row's tries run out;
//! - anything else: the row fails, and the group hears of the refusal.
//!
//! A ceremony message (SPEC §11.3) is never sealed in a later epoch than
//! the one it was made for, nor while a proposal waits for its commit.
//!
//! What it asks of the rest of the runtime is [`AppHost`]; this is their
//! order, pinned by `testdata/runtime-send-app.json`.

use std::fmt::Write as _;
use std::pin::Pin;

use serde_json::Value;

use crate::outbox::{MAX_COMMIT_ATTEMPTS, Refused, retryable};
use crate::pyjson::{self, Json};
use crate::store::GroupRow;
use crate::store::outbox::OutboxRow;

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
    /// Anything else: the row fails (code `failed`).
    Error(String),
}

/// How a run of a row ended.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Ran {
    /// The relay took it.
    Done,
    /// It failed for good, and why (`Engine._fail_codes`).
    Failed(String),
}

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
    ) -> Result<Option<Value>, Stop>;

    /// A beacon's body is filled as it is sealed (`Freshness.seal`).
    fn freshness_seal(&mut self, inner: &mut Json, epoch: u64);

    /// The ciphertext of `plaintext` in the group's current epoch, and that
    /// epoch: the one the envelope names, read with the ciphertext.
    ///
    /// # Errors
    ///
    /// The core's.
    fn seal(&mut self, group_id: &str, plaintext: &[u8]) -> Result<(Vec<u8>, u64), Stop>;

    /// Store the row's payload, its envelope included.
    ///
    /// # Errors
    ///
    /// The store's.
    fn store_payload(&mut self, seq: i64, payload: &Json) -> Result<(), Stop>;
}

/// The body of the transaction [`AppHost::seal_tx`] runs: the event to
/// tell, if any.
pub type SealSteps<'a> = dyn FnMut(&mut dyn SealTx) -> Result<Option<Value>, Stop> + Send + 'a;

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
    fn seal_tx(&self, f: &mut SealSteps<'_>) -> Result<Option<Value>, Stop>;

    /// Tell the event the floor gave (`Engine._notify`).
    fn notify(&self, event: Value) -> BoxFuture<'_, Result<(), Stop>>;

    /// Send `frame` to the relay and wait for its answer: `Ok(Err(code))`
    /// is a refusal (`RelayError`).
    fn request<'a>(
        &'a self,
        frame: Json,
        msg_id: &'a str,
    ) -> BoxFuture<'a, Result<Result<(), String>, Stop>>;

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

fn members(payload: &mut Json) -> &mut Vec<(String, Json)> {
    if !matches!(payload, Json::Object(_)) {
        *payload = Json::Object(Vec::new());
    }
    match payload {
        Json::Object(m) => m,
        _ => unreachable!("an object"),
    }
}

/// Set `key` as a Python dict does: in its place if present, else last.
fn set(payload: &mut Json, key: &str, value: Json) {
    let m = members(payload);
    match m.iter_mut().find(|(k, _)| k == key) {
        Some(member) => member.1 = value,
        None => m.push((key.to_owned(), value)),
    }
}

fn pop(payload: &mut Json, key: &str) -> Option<Json> {
    let m = members(payload);
    let i = m.iter().position(|(k, _)| k == key)?;
    Some(m.remove(i).1)
}

/// Python's `str()` of a JSON value that is a message id.
fn py_str(v: &Json) -> String {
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
        return Ok(Ran::Failed("out_of_sync".into()));
    }
    let mut payload = row.payload.clone();
    for _ in 0..MAX_COMMIT_ATTEMPTS {
        if payload.get("env").is_none() {
            let sas = payload.get("sas").filter(|s| **s != Json::Null).cloned();
            if sas.is_none() && host.update_due(&group) && !host.sas_defer(&group.group_id) {
                // SPEC §3.1: renew keys just before the next send. Not for a
                // ceremony message, and deferred while a SAS run is under
                // way (SPEC 11.3).
                group = cadence_update(host, row, &mut payload, group).await?;
            }
            let epoch = host.epoch(&group.group_id)?;
            if let Some(code) = sas_unsealable(host, sas.as_ref(), &group.group_id, epoch)? {
                return Ok(Ran::Failed(code.into()));
            }
            let (group_id, mailbox) = (group.group_id.clone(), host.mailbox().to_owned());
            let mut sealing = payload.clone();
            let event = host.seal_tx(&mut |tx| {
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
                tx.freshness_seal(&mut inner, epoch);
                set(&mut p, "inner", inner.clone());
                let (ct, sealed_in) = tx.seal(&group_id, &canonical(&inner))?;
                if sealed_in != epoch {
                    // A commit merged since the epoch was read: the floor's
                    // and the beacon's fills name the old one. Nothing is
                    // stored, and the row is sealed again after a backoff.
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
            })?;
            payload = sealing;
            host.sas_on_sealed(sas.as_ref());
            if let Some(event) = event {
                host.notify(event).await?;
            }
        }
        let env = payload.get("env").cloned().unwrap_or(Json::Null);
        let frame = Json::Object(vec![
            ("t".into(), Json::String("send".into())),
            ("env".into(), env),
        ]);
        let msg_id = payload.get("msg_id").map_or_else(String::new, py_str);
        match host.request(frame, &msg_id).await? {
            Ok(()) => {}
            Err(code) if code == "epoch_conflict" => {
                pop(&mut payload, "env"); // too old an epoch: seal again
                continue;
            }
            Err(code) if retryable(&code) => {
                // Not now: the same envelope again after a backoff.
                return match host.refused(row.seq, &code) {
                    Refused::Pause => Err(Stop::RateLimited),
                    Refused::Postpone => Err(Stop::Transient),
                    Refused::Fail => Ok(Ran::Failed("attempts_exhausted".into())),
                };
            }
            Err(code) => {
                host.on_group_refused(&group.group_id, &code).await?;
                return Ok(Ran::Failed(code));
            }
        }
        host.bump_messages(&group.group_id)?;
        if truthy(payload.get("floor")) {
            host.floor_confirmed(&group.group_id, &msg_id)?;
        }
        if truthy(payload.get("sas")) {
            host.sas_on_sent(payload.get("sas").unwrap_or(&Json::Null));
        }
        return Ok(Ran::Done);
    }
    Ok(Ran::Failed("attempts_exhausted".into()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pyjson;

    fn json(text: &str) -> Json {
        pyjson::loads(text.as_bytes(), 64).unwrap()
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
