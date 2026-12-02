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

use crate::inbound::{BoxFuture, Failure};

/// The safety policy's decision on an inbound message.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Decision {
    /// `deliver`, `deliver_as_context`, `hold_for_approval` or `drop`.
    pub verdict: String,
    /// Why, for the audit (empty: no reason).
    pub reason: String,
}

/// What the runtime makes of an application message for its adapters
/// (`Engine._make_delivery`).
#[derive(Clone, Debug, PartialEq)]
pub struct Made {
    /// The delivery, as the inbox keeps it; `None`: it is dropped.
    pub delivery: Option<Value>,
    /// The policy's decision.
    pub decision: Decision,
    /// The inner message's kind, for the audit.
    pub kind: String,
    /// Its SPEC §10.3 hop, if it counts for the loop guard.
    pub hop: Option<i64>,
}

/// The runtime's side of [`effects`].
pub trait Effects {
    /// Record the message in the inbox in `state` (with its delivery and
    /// hop, while it is pending or held).
    ///
    /// # Errors
    ///
    /// The store's failure.
    fn record(
        &self,
        state: &str,
        delivery: Option<&Value>,
        hop: Option<i64>,
    ) -> Result<(), Failure>;

    /// Emit an event about the group.
    fn emit<'a>(&'a self, kind: &'a str, data: Value) -> BoxFuture<'a, Result<(), Failure>>;

    /// Count a message since this instance's last commit (SPEC §3.1).
    ///
    /// # Errors
    ///
    /// The store's failure.
    fn bump_messages(&self) -> Result<(), Failure>;

    /// Handle a message the runtime keeps to itself (an introduction, a
    /// SAS ceremony message); whether it was one.
    ///
    /// # Errors
    ///
    /// Its handler's failure.
    fn daemon_only(&self, event: &Value) -> Result<bool, Failure>;

    /// The delivery and the policy's decision.
    ///
    /// # Errors
    ///
    /// The policy's or the store's failure.
    fn make_delivery(&self, event: &Value, replayed: bool) -> Result<Made, Failure>;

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
    fn max_turns(&self) -> i64;

    /// The loop guard trips: the group is paused (SPEC §10.3).
    fn loop_guard<'a>(&'a self, identity: &'a str, hop: i64) -> BoxFuture<'a, Result<(), Failure>>;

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
    fn violation(&self, identity: &str, reason: &str) -> Result<Option<Value>, Failure>;

    /// Hold the message for the human's approval.
    fn hold<'a>(&'a self, delivery: &'a Value, size: usize) -> BoxFuture<'a, Result<(), Failure>>;

    /// Keep the message in the group's transcript.
    ///
    /// # Errors
    ///
    /// The store's failure.
    fn transcribe(&self, identity: &str, delivery: &Value) -> Result<(), Failure>;

    /// Wake the delivery workers once the transaction commits.
    fn defer_wake(&self);

    /// The owner asks everyone to leave: remembered until the human answers.
    ///
    /// # Errors
    ///
    /// The store's failure.
    fn close_pending(&self) -> Result<(), Failure>;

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
            e.after_commit(event, kind == "own_commit_confirmed")
                .await?;
            done(e)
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
            serde_json::json!({"reason": "epoch_mismatch"}),
        )
        .await?;
        return Ok("dropped".into());
    }
    e.bump_messages()?;
    if e.daemon_only(event)? {
        e.record("done", None, None)?;
        return Ok("done".into());
    }
    let replayed = event
        .get("replayed")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let made = e.make_delivery(event, replayed)?;
    let identity = text(event, &["sender", "identity"]);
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
        e.record("dropped", None, None)?;
        if !replayed && let Some(alert) = e.violation(identity, &made.decision.reason)? {
            e.emit("repeated_violations", alert).await?;
        }
        return Ok("dropped".into());
    };
    let held = made.decision.verdict == "hold_for_approval";
    let state = if held { "held" } else { "pending" };
    let hop = delivery.get("hop").and_then(Value::as_i64);
    e.record(state, Some(&delivery), hop)?;
    if held {
        e.hold(&delivery, size).await?;
    } else {
        e.transcribe(identity, &delivery)?;
        e.defer_wake();
    }
    if delivery.get("kind").and_then(Value::as_str) == Some("control.close") {
        // SPEC §7.3: the owner asks everyone to leave; leaving is the
        // human's decision.
        e.close_pending()?;
        let reason = delivery
            .get("body")
            .and_then(|b| b.get("reason"))
            .and_then(Value::as_str)
            .map_or_else(String::new, |r| first_chars(r, 200));
        let sender = text(&delivery, &["sender", "identity"]);
        e.emit(
            "close_requested",
            serde_json::json!({"sender": sender, "reason": reason}),
        )
        .await?;
    }
    Ok(state.into())
}
