//! The runtime's side of one processed group event, inside its
//! transaction (`Engine._effects`; ADR-004, SPEC §7.1, §9.3, §10.2,
//! §10.3): what it records and emits, and in which order, for an
//! application message, a commit, this instance's removal and a leave
//! proposal. The inbox state it records is its answer.
//!
//! The pieces it calls (the delivery and its policy decision, the safety
//! policy's audit and violations, the loop guard, the floor, the groups)
//! are the [`Effects`] trait, ported path by path; this is their order.

use serde_json::Value;

use crate::freshness::BEACON;
use crate::inbound::{BoxFuture, Failure};
use crate::make::Made;
use crate::policy::{Decision, Verdict};
use crate::pyjson::Json;

/// The runtime's side of [`effects`].
pub trait Effects {
    /// Record the message in the inbox in `state` (with its delivery and
    /// hop, while it is pending or held).
    ///
    /// # Errors
    ///
    /// The store's failure.
    fn record(&self, state: &str, delivery: Option<&Json>, hop: Option<u64>)
    -> Result<(), Failure>;

    /// Emit an event about the group, `data` in the Python's key order.
    fn emit<'a>(&'a self, kind: &'a str, data: Json) -> BoxFuture<'a, Result<(), Failure>>;

    /// Count a message since this instance's last commit (SPEC §3.1).
    ///
    /// # Errors
    ///
    /// The store's failure.
    fn bump_messages(&self) -> Result<(), Failure>;

    /// The fork watch hears that the message's sender is in the message's
    /// epoch (`forks.heard`, the second half of `_count_message`).
    ///
    /// # Errors
    ///
    /// The store's failure.
    fn heard<'a>(
        &'a self,
        mailbox_id: &'a str,
        epoch: u64,
        replayed: bool,
    ) -> BoxFuture<'a, Result<(), Failure>>;

    /// Handle a message the runtime keeps to itself (an introduction, a
    /// SAS ceremony message); whether it was one.
    ///
    /// # Errors
    ///
    /// Its handler's failure.
    fn daemon_only(&self, event: &Value) -> Result<bool, Failure>;

    /// A beacon that passed the safety policy's rates, from `identity`'s
    /// instance with the mailbox id `mailbox`, sealed in `epoch` (`freshness.on_beacon`, SPEC 9.5).
    ///
    /// # Errors
    ///
    /// The store's, or an event's.
    fn on_beacon<'a>(
        &'a self,
        identity: &'a str,
        mailbox: &'a str,
        epoch: u64,
        body: &'a Json,
    ) -> BoxFuture<'a, Result<(), Failure>>;

    /// The delivery and the policy's decision.
    ///
    /// # Errors
    ///
    /// The policy's or the store's failure.
    fn make_delivery(&self, event: &Value, replayed: bool) -> Result<Made, Failure>;

    /// Whether the agent has nothing more to do with the group, which this
    /// instance is leaving ([`crate::store::leaves::agent_is_out`]).
    ///
    /// # Errors
    ///
    /// The store's failure.
    fn agent_is_out(&self) -> Result<bool, Failure>;

    /// Audit the decision.
    ///
    /// # Errors
    ///
    /// The store's failure.
    fn audit(
        &self,
        identity: &str,
        kind: &str,
        size: usize,
        decision: &Decision,
    ) -> Result<(), Failure>;

    /// The most agent turns the group allows (SPEC §10.3).
    fn max_turns(&self) -> u64;

    /// The loop guard trips: the group is paused (SPEC §10.3).
    fn loop_guard<'a>(&'a self, identity: &'a str, hop: u64) -> BoxFuture<'a, Result<(), Failure>>;

    /// The floor grant the message carries, if any (`_floor_inner`).
    fn floor_grant(&self, event: &Value) -> Option<Value>;

    /// A valid floor grant moves the group's floor register (SPEC §9.3).
    fn accept_floor<'a>(
        &'a self,
        event: &'a Value,
        grant: Value,
    ) -> BoxFuture<'a, Result<(), Failure>>;

    /// A dropped message counts toward the sender's violations; the alert,
    /// if it crossed the threshold.
    ///
    /// # Errors
    ///
    /// The store's failure.
    fn violation(&self, identity: &str, reason: &str) -> Result<Option<Json>, Failure>;

    /// Hold the message for the human's approval.
    fn hold<'a>(&'a self, delivery: &'a Json, size: usize) -> BoxFuture<'a, Result<(), Failure>>;

    /// Keep the message in the group's transcript.
    ///
    /// # Errors
    ///
    /// The store's failure.
    fn transcribe(&self, identity: &str, delivery: &Json) -> Result<(), Failure>;

    /// Wake the delivery workers once the transaction commits.
    fn defer_wake(&self);

    /// The owner asks everyone to leave: remembered until the human answers.
    ///
    /// # Errors
    ///
    /// The store's failure.
    fn close_pending(&self) -> Result<(), Failure>;

    /// This instance's own commit the core confirmed: its `msg_id` is kept
    /// as the group's last confirmed own commit, the one lasting trace that
    /// it merged once the group has moved on and its journal entry is
    /// consumed (`_record_done`).
    ///
    /// # Errors
    ///
    /// The store's failure.
    fn own_confirmed(&self) -> Result<(), Failure>;

    /// A commit, received or this instance's own confirmed.
    fn after_commit<'a>(
        &'a self,
        event: &'a Value,
        own: bool,
    ) -> BoxFuture<'a, Result<(), Failure>>;

    /// This instance was removed from the group.
    fn removed<'a>(&'a self, event: &'a Value) -> BoxFuture<'a, Result<(), Failure>>;

    /// A member proposed to leave.
    fn leave_proposed<'a>(&'a self, event: &'a Value) -> BoxFuture<'a, Result<(), Failure>>;
}

fn text<'a>(v: &'a Value, path: &[&str]) -> &'a str {
    path.iter()
        .try_fold(v, |v, k| v.get(*k))
        .and_then(Value::as_str)
        .unwrap_or_default()
}

/// The first `n` characters of `s`, as Python's `s[:n]`.
fn first_chars(s: &str, n: usize) -> String {
    s.chars().take(n).collect()
}

/// The effects of one processed group event; the inbox state recorded.
/// `size` is an application message's plaintext length, in bytes.
///
/// # Errors
///
/// The first failure of a piece: the transaction rolls back.
pub async fn effects<E: Effects + ?Sized>(
    e: &E,
    env: &Value,
    event: &Value,
    size: usize,
) -> Result<String, Failure> {
    match text(event, &["type"]) {
        "application" => application(e, env, event, size).await,
        kind @ ("commit" | "own_commit_confirmed") => {
            let own = kind == "own_commit_confirmed";
            e.after_commit(event, own).await?;
            let state = done(e)?;
            if own {
                e.own_confirmed()?;
            }
            Ok(state)
        }
        "removed" => {
            e.removed(event).await?;
            done(e)
        }
        "leave_proposed" => {
            e.leave_proposed(event).await?;
            done(e)
        }
        _ => done(e),
    }
}

fn done<E: Effects + ?Sized>(e: &E) -> Result<String, Failure> {
    e.record("done", None, None)?;
    Ok("done".into())
}

async fn application<E: Effects + ?Sized>(
    e: &E,
    env: &Value,
    event: &Value,
    size: usize,
) -> Result<String, Failure> {
    if event.get("epoch") != env.get("epoch") {
        // SPEC §7.1: envelope and MLS epochs must agree.
        e.record("dropped", None, None)?;
        e.emit(
            "relay_misbehaviour",
            Json::Object(vec![(
                "reason".into(),
                Json::String("epoch_mismatch".into()),
            )]),
        )
        .await?;
        return Ok("dropped".into());
    }
    // Counted, whatever the policy decides for it later (`_count_message`):
    // toward the key update cadence, and as its sender's epoch.
    e.bump_messages()?;
    let replayed = event
        .get("replayed")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    e.heard(
        text(event, &["sender", "mailbox_id"]),
        event
            .get("epoch")
            .and_then(Value::as_u64)
            .unwrap_or_default(),
        replayed,
    )
    .await?;
    if e.daemon_only(event)? {
        e.record("done", None, None)?;
        return Ok("done".into());
    }
    let mut made = e.make_delivery(event, replayed)?;
    let identity = text(event, &["sender", "identity"]);
    if let Some(state) = beacon(e, &mut made, event, identity).await? {
        return Ok(state);
    }
    // Only what the agent would get: the counts, the floor and the beacons go on
    // until this instance is out.
    if made.delivery.is_some() && e.agent_is_out()? {
        made.delivery = None;
        made.decision = Decision::drop(crate::store::leaves::LEAVING);
    }
    e.audit(identity, &made.kind, size, &made.decision)?;
    // SPEC §10.3 on the hop alone, before and whatever the policy decided:
    // a pause only for what passed would tell a peer which probes passed.
    if let Some(hop) = made.hop
        && hop > e.max_turns()
    {
        e.loop_guard(identity, hop).await?;
    }
    // SPEC §9.3: a valid grant moves the floor register on every member,
    // whatever this member's own delivery policy decided.
    if let Some(grant) = e.floor_grant(event) {
        e.accept_floor(event, grant).await?;
    }
    let Some(delivery) = made.delivery else {
        if made.decision.verdict != Verdict::Drop {
            e.record("done", None, None)?;
            return Ok("done".into());
        }
        e.record("dropped", None, None)?;
        // A replay counts too: it follows an attempt that rolled back, whose
        // count was given back (or a restart, which kept none).
        if let Some(alert) = e.violation(identity, &made.decision.reason)? {
            e.emit("repeated_violations", alert).await?;
        }
        return Ok("dropped".into());
    };
    let held = made.decision.verdict == Verdict::HoldForApproval;
    let state = if held { "held" } else { "pending" };
    let hop = match delivery.get("hop") {
        Some(Json::Number(n)) => n.as_u64(),
        _ => None,
    };
    e.record(state, Some(&delivery), hop)?;
    if held {
        e.hold(&delivery, size).await?;
    } else {
        e.transcribe(identity, &delivery)?;
        e.defer_wake();
    }
    if delivery.get("kind") == Some(&Json::String("control.close".into())) {
        // SPEC §7.3: the owner asks everyone to leave; leaving is the
        // human's decision.
        e.close_pending()?;
        let reason = match delivery.get("body").and_then(|b| b.get("reason")) {
            Some(Json::String(r)) => first_chars(r, 200),
            _ => String::new(),
        };
        // The identity as the delivery has it (`delivery.sender.identity`).
        let sender = delivery
            .get("sender")
            .and_then(|s| s.get("identity"))
            .cloned()
            .unwrap_or(Json::Null);
        e.emit(
            "close_requested",
            // `emit(..., sender=..., reason=...)`: in that order.
            Json::Object(vec![
                ("sender".into(), sender),
                ("reason".into(), Json::String(reason)),
            ]),
        )
        .await?;
    }
    Ok(state.into())
}

/// A beacon (SPEC 9.5): one in the epoch it names goes to freshness and is
/// done, with no delivery, audit row or trigger; one naming another epoch is
/// dropped as malformed (SPEC 7.3). `None`: not a beacon, or dropped.
async fn beacon<E: Effects + ?Sized>(
    e: &E,
    made: &mut Made,
    event: &Value,
    identity: &str,
) -> Result<Option<String>, Failure> {
    let Some(delivery) = &made.delivery else {
        return Ok(None);
    };
    if delivery.get("kind") != Some(&Json::String(BEACON.into())) {
        return Ok(None);
    }
    if let Some(epoch) = event.get("epoch").and_then(Value::as_u64)
        && let Some(body) = delivery.get("body")
        && let Some(Json::Number(said)) = body.get("epoch")
        && said.as_u64() == Some(epoch)
    {
        // SPEC 9.5: counted against the rates above, then the daemon's
        // own: no delivery, no audit row, nobody triggered.
        let mailbox = text(event, &["sender", "mailbox_id"]);
        e.on_beacon(identity, mailbox, epoch, body).await?;
        e.record("done", None, None)?;
        return Ok(Some("done".into()));
    }
    // SPEC 7.3: a beacon names the epoch it was sealed in.
    made.delivery = None;
    made.decision = Decision::drop("malformed");
    Ok(None)
}
