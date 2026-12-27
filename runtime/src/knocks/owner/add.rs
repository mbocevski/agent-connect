//! An approved knock's Add (`KnockService.build_add`, `after_add`, SPEC
//! 6.6.4 steps 4-6): the `knock_add` commit built from the stored knock,
//! then, once the relay took it, the Welcome sent to the knock's mailbox,
//! once, and the approval done, the group shown to the agent. A knocker
//! that has stopped waiting, or a rule's knock its rule stopped approving
//! meanwhile, is removed again instead ([`super::add_failed`]).
//!
//! The commit worker (`commit.rs`) calls these through its host:
//! `CommitHost::build` for a `knock_add` intent, and
//! `CommitHost::knock_after_add`.

use agentconnect_core::encoding::b64;

use super::approve::landed_after_failure;
use super::{
    ADD_MARGIN_SECS, Abort, GIVE_UP_SECS, KnockOwnerHost, OwnerKnocks, add_failed, expired, in_tx,
    n, obj, rule_stands, s,
};
use crate::commit::Built;
use crate::inbound::{Failure, Kind};
use crate::knocks::relay_code;
use crate::outbox::{PAUSE_RELAY_ERRORS, retryable};
use crate::pyjson::Json;
use crate::send::Stop;
use crate::store::GroupRow;
use crate::store::knocks::{self, Decision, KnockRequestRow};
use crate::store::outbox;

/// Why an approved knock's Add wasn't built.
#[derive(Debug)]
pub enum BuildError {
    /// The knock is no longer one to add (`DaemonError("gone")`): why.
    Gone(&'static str),
    /// The core refused it.
    Core(agentconnect_core::Error),
    /// The store's.
    Failed(Failure),
}

impl From<Failure> for BuildError {
    fn from(f: Failure) -> Self {
        Self::Failed(f)
    }
}

/// A failure, as the outbox reads it: one that may pass is tried again,
/// any other fails the row.
pub(crate) fn stop(f: Failure) -> Stop {
    match f.kind {
        Kind::Fails => Stop::Error(f.reason),
        Kind::Transient | Kind::WaitsUnbounded | Kind::Kept | Kind::NotServed => Stop::Transient,
    }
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

/// Python's `str()` of a JSON scalar.
fn py_str(v: Option<&Json>) -> String {
    match v {
        None | Some(Json::Null) => "None".into(),
        Some(Json::Bool(b)) => if *b { "True" } else { "False" }.into(),
        Some(Json::String(s)) => s.clone(),
        Some(other) => crate::pyjson::dumps(other),
    }
}

/// `payload[key] = value`: in its place, or last.
fn set(payload: &mut Json, key: &str, value: Json) {
    if let Json::Object(fields) = payload {
        match fields.iter_mut().find(|(k, _)| k == key) {
            Some((_, old)) => *old = value,
            None => fields.push((key.to_owned(), value)),
        }
    }
}

/// A Welcome the relay asked to send again later (`RETRY_WELCOME`).
fn retry_welcome(code: &str) -> bool {
    retryable(code) || code == "quota_exceeded"
}

/// The `knock_add` commit (`build_add`): the stored knock checked again
/// by the core (its `KeyPackage` still unused) and added to the fresh
/// group `gid`, its Welcome wrapped under the knock's key.
///
/// # Errors
///
/// [`BuildError::Gone`] for a knock no longer approving, about to lapse
/// or for another group; the core's; the store's.
pub fn build_add<H: KnockOwnerHost + ?Sized>(
    host: &H,
    gid: &[u8],
    intent: &Json,
) -> Result<Built, BuildError> {
    let request_id = py_str(intent.get("request_id"));
    let (row, secret) = in_tx(host, |tx, _| {
        Ok((
            knocks::get(tx, &request_id)?,
            knocks::secret(tx, &request_id)?,
        ))
    })?;
    let (Some(row), Some(secret)) = (row.filter(|r| r.status == "approving"), secret) else {
        return Err(BuildError::Gone("the knock is no longer waiting"));
    };
    if host.now() > row.lapses_at.saturating_sub(ADD_MARGIN_SECS) {
        return Err(BuildError::Gone("the knock lapsed"));
    }
    if row.group_id.as_deref() != Some(b64(gid).as_str()) {
        return Err(BuildError::Gone("the knock is for another group"));
    }
    host.add_knock(gid, &secret).map_err(BuildError::Core)
}

/// The Add is confirmed (`after_add`): send the Welcome to the knock's
/// mailbox, once, then record the approval done and show the group to
/// the agent (SPEC 6.6.4 steps 5-6). A knocker that has stopped waiting,
/// or a rule's knock that may no longer be shown, is removed again.
/// Each step is recorded in row `seq`'s payload, so a retry repeats
/// neither. If a step fails for good, nothing tries it again: the approval
/// ends here, as one that can't be completed ([`super::add_failed`]). If it had
/// failed before the Add was in, the knocker is removed again too.
///
/// # Errors
///
/// [`Stop::RateLimited`] or [`Stop::Transient`] when the relay asks for
/// the Welcome later; the store's, as a [`Stop`].
pub async fn after_add<H: KnockOwnerHost + ?Sized>(
    host: &H,
    seq: i64,
    group: &GroupRow,
    intent: &Json,
    payload: &Json,
) -> Result<(), Stop> {
    let done = follow_up(host, seq, group, intent, payload).await;
    if let Err(Stop::Error(reason)) = &done {
        tracing::warn!(reason = %reason, "knock_add_unfinished");
        let rid = py_str(intent.get("request_id"));
        failed(host, &rid, "failed")?;
        landed_late(host, &rid, group)?;
    }
    done
}

/// [`landed_after_failure`] in a transaction of its own.
fn landed_late<H: KnockOwnerHost + ?Sized>(
    host: &H,
    request_id: &str,
    group: &GroupRow,
) -> Result<(), Stop> {
    in_tx(host, |tx, batch| {
        Ok(landed_after_failure(
            host,
            tx,
            batch,
            request_id,
            &group.group_id,
        )?)
    })
    .map_err(stop)
}

/// [`after_add`]'s steps.
async fn follow_up<H: KnockOwnerHost + ?Sized>(
    host: &H,
    seq: i64,
    group: &GroupRow,
    intent: &Json,
    payload: &Json,
) -> Result<(), Stop> {
    let request_id = py_str(intent.get("request_id"));
    let rid = request_id.as_str();
    let req = in_tx(host, |tx, _| Ok(knocks::get(tx, rid)?)).map_err(stop)?;
    let Some(req) = req.filter(|r| r.status == "approving") else {
        return landed_late(host, rid, group);
    };
    let mut payload = payload.clone();
    if payload.get("welcome").is_some() && !truthy(payload.get("welcome_sent")) {
        if host.now() >= req.ts.saturating_add(GIVE_UP_SECS) - ADD_MARGIN_SECS {
            return failed(host, rid, "too_late");
        }
        if payload.get("welcome_msg_id").is_none() {
            set(&mut payload, "welcome_msg_id", s(&host.new_msg_id()));
            store_payload(host, seq, &payload)?;
        }
        let welcome = obj(vec![
            ("v", n(0)),
            ("kind", s("welcome_wrapped")),
            ("group_id", s(&group.group_id)),
            (
                "msg_id",
                payload.get("welcome_msg_id").cloned().unwrap_or(Json::Null),
            ),
            ("sender", s(&host.mailbox())),
            ("to", Json::Array(vec![s(&req.mailbox_id)])),
            ("ct", payload.get("welcome").cloned().unwrap_or(Json::Null)),
        ]);
        let msg_id = py_str(payload.get("welcome_msg_id"));
        let frame = obj(vec![("t", s("send")), ("env", welcome)]);
        if let Err(refusal) = host.request(frame, &msg_id).await? {
            let code = relay_code(&refusal.code);
            if retry_welcome(code) {
                // Not now: the outbox sends it again (the same msg_id)
                // after a backoff, until the deadline above.
                tracing::info!(code, "knock_welcome_retry");
                if PAUSE_RELAY_ERRORS.contains(&code) {
                    return Err(Stop::RateLimited);
                }
                return Err(Stop::Transient);
            }
            tracing::info!(code, "knock_welcome_not_sent");
            return failed(host, rid, code);
        }
        host.failpoint("knock_add.after_welcome")
            .map_err(|_| Stop::Transient)?;
        set(&mut payload, "welcome_sent", Json::Bool(true));
        store_payload(host, seq, &payload)?;
    }
    if let Some(refused) = refused_after_add(host, &req).map_err(stop)? {
        return failed(host, rid, &refused);
    }
    in_tx(host, |tx, batch| {
        let decision = Decision {
            expect: &["approving"],
            ..Decision::default()
        };
        if knocks::decide(tx, rid, "approved", host.now(), &decision)? {
            // The group is the agent's from now on: what it recorded so
            // far reaches the agent now, and so do the messages that
            // waited in the inbox.
            batch.extend(host.reveal_to_agent(tx, &group.group_id)?);
        }
        // Nothing to consume: the follow-ups are done.
        set(&mut payload, "consume_queued", Json::Bool(true));
        outbox::update(tx, seq, Some(&payload), None).map_err(Abort::from)
    })
    .map_err(stop)?;
    tracing::info!("knock_welcome_sent");
    Ok(())
}

/// Store row `seq`'s payload as it is now.
fn store_payload<H: KnockOwnerHost + ?Sized>(
    host: &H,
    seq: i64,
    payload: &Json,
) -> Result<(), Stop> {
    in_tx(host, |tx, _| {
        Ok(outbox::update(tx, seq, Some(payload), None)?)
    })
    .map_err(stop)
}

/// [`super::add_failed`] in a transaction of its own.
fn failed<H: KnockOwnerHost + ?Sized>(host: &H, request_id: &str, code: &str) -> Result<(), Stop> {
    in_tx(host, |tx, _| Ok(add_failed(host, tx, request_id, code)?)).map_err(stop)
}

/// Why a rule's knock may not be shown to the agent once its Add is in,
/// read again before the group is (`_refused_after_add`, ADR-007
/// Decisions 1 and 7): withdrawn by its rule while the Add was on its
/// way, past its lifetime, or its rule disabled or narrowed meanwhile.
/// `None` for the human's knock, or one that may be shown.
///
/// # Errors
///
/// The store's.
pub fn refused_after_add<H: KnockOwnerHost + ?Sized>(
    host: &H,
    req: &KnockRequestRow,
) -> Result<Option<String>, Failure> {
    if req.rule.is_none() {
        return Ok(None);
    }
    in_tx(host, |tx, _| {
        let req = knocks::get(tx, &req.request_id)?.unwrap_or_else(|| req.clone());
        if let Some(withdrawn) = knocks::knock_withdrawn(&req) {
            return Ok(Some(withdrawn.to_owned()));
        }
        if expired(host, tx, &req)? {
            return Ok(Some("lifetime".to_owned()));
        }
        Ok((!rule_stands(host, tx, &req)?).then(|| "rule_disabled".to_owned()))
    })
}

impl<H: KnockOwnerHost> OwnerKnocks<H> {
    /// [`build_add`] over this owner's host.
    ///
    /// # Errors
    ///
    /// As [`build_add`].
    pub fn build_add(&self, gid: &[u8], intent: &Json) -> Result<Built, BuildError> {
        build_add(&self.host, gid, intent)
    }

    /// [`after_add`] over this owner's host.
    ///
    /// # Errors
    ///
    /// As [`after_add`].
    pub async fn after_add(
        &self,
        seq: i64,
        group: &GroupRow,
        intent: &Json,
        payload: &Json,
    ) -> Result<(), Stop> {
        after_add(&self.host, seq, group, intent, payload).await
    }

    /// [`refused_after_add`] over this owner's host.
    ///
    /// # Errors
    ///
    /// As [`refused_after_add`].
    pub fn refused_after_add(&self, req: &KnockRequestRow) -> Result<Option<String>, Failure> {
        refused_after_add(&self.host, req)
    }
}

#[cfg(test)]
mod tests {
    //! The helpers' cases the vectors don't reach.

    use super::*;

    fn json(text: &str) -> Json {
        crate::pyjson::loads(text.as_bytes(), 1 << 10).unwrap()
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
            ("\"\"", false),
            ("\"x\"", true),
            ("[]", false),
            ("[0]", true),
            ("{}", false),
            ("{\"a\": 0}", true),
        ] {
            assert_eq!(truthy(Some(&json(text))), truth, "{text}");
        }
        assert!(!truthy(None));
    }

    #[test]
    fn a_scalar_reads_as_pythons_str() {
        assert_eq!(py_str(None), "None");
        assert_eq!(py_str(Some(&Json::Null)), "None");
        assert_eq!(py_str(Some(&json("true"))), "True");
        assert_eq!(py_str(Some(&json("false"))), "False");
        assert_eq!(py_str(Some(&json("\"kn-1\""))), "kn-1");
        assert_eq!(py_str(Some(&json("7"))), "7");
    }

    /// A key is set in its place, or last; anything but an object is left
    /// as it is.
    #[test]
    fn a_key_is_set_in_its_place_or_last() {
        let mut payload = json(r#"{"welcome_sent": false, "intent": {}}"#);
        set(&mut payload, "welcome_sent", Json::Bool(true));
        set(&mut payload, "consume_queued", Json::Bool(true));
        assert_eq!(
            crate::pyjson::dumps(&payload),
            r#"{"welcome_sent": true, "intent": {}, "consume_queued": true}"#
        );
        let mut list = json("[]");
        set(&mut list, "k", Json::Null);
        assert_eq!(list, json("[]"));
    }

    /// A failure that may pass is tried again; any other fails the row.
    #[test]
    fn a_failure_reads_as_the_outbox_reads_it() {
        let failure = |kind| Failure {
            kind,
            group_id: None,
            reason: "why".into(),
        };
        assert_eq!(stop(failure(Kind::Fails)), Stop::Error("why".into()));
        for kind in [Kind::Transient, Kind::WaitsUnbounded, Kind::Kept] {
            assert_eq!(stop(failure(kind)), Stop::Transient);
        }
        assert!(matches!(
            BuildError::from(failure(Kind::Fails)),
            BuildError::Failed(f) if f.reason == "why"
        ));
    }
}
