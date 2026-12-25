//! Sending a relay request queued as an outbox frame (`Engine._run_frame`
//! and `_release_refused`; SPEC §8.3, §8.4): registering a group
//! (`group.create`), releasing one (`group.delete`), a join, an invite's
//! use (`invite.consume`), a knock, or a group-bound send queued as a frame
//! (a leave proposal).
//!
//! The relay's answers: the mailbox's send rate or the relay's storage
//! pauses the whole outbox; the mailbox's budget makes this row wait; a
//! group's registration that isn't taken now (`internal`) goes again after
//! a backoff until its tries run out. Anything else fails the row and tells
//! whoever waits on it. Once an invite's uses are all taken, it is
//! exhausted: its secret is deleted and the join ledger forgets its
//! requests.
//!
//! What it asks of the rest of the runtime is [`FrameHost`]; this is their
//! order, pinned by `testdata/runtime-send-frame.json`.

use crate::commit::Refusal;
use crate::json_object;
use crate::outbox::{PAUSE_RELAY_ERRORS, Refused, WAIT_RELAY_ERRORS, retryable};
use crate::pyjson::Json;
use crate::send::{BoxFuture, Ran, Stop};
use crate::store::invites::InviteRow;
use crate::store::outbox::OutboxRow;

/// Marks the payload of the row that sends the leave of a refused join
/// ([`crate::welcome::leave_row`]).
pub const REFUSED_JOIN: &str = "refused_join";

/// What [`run_frame`] asks of the rest of the runtime.
pub trait FrameHost: Sync {
    /// Send `frame` and wait for the relay's answer.
    fn request<'a>(
        &'a self,
        frame: &'a Json,
        msg_id: &'a str,
    ) -> BoxFuture<'a, Result<Result<(), Refusal>, Stop>>;

    /// Send a knock's frame (`Knocks.send_frame`).
    fn knock_send_frame<'a>(&'a self, payload: &'a Json) -> BoxFuture<'a, Result<Ran, Stop>>;

    /// The relay answered row `seq`'s own send "not now".
    fn refused(&self, seq: i64, code: &str) -> Refused;

    /// The relay refused to register a group this instance created
    /// (`Engine.on_group_create_refused`).
    fn on_group_create_refused<'a>(
        &'a self,
        group_id: &'a str,
        code: &'a str,
    ) -> BoxFuture<'a, Result<(), Stop>>;

    /// The relay refused a send to a group this instance is in.
    fn on_group_refused<'a>(
        &'a self,
        group_id: &'a str,
        code: &'a str,
    ) -> BoxFuture<'a, Result<(), Stop>>;

    /// Keep the queued row `seq`'s payload (`update_outbox`).
    ///
    /// # Errors
    ///
    /// The store's.
    fn keep_payload(&self, seq: i64, payload: &Json) -> Result<(), Stop>;

    /// A join sent again was refused because its invite is closed: it stays
    /// pending for the Welcome its first request may have brought
    /// ([`crate::joins::check::await_welcome`]).
    ///
    /// # Errors
    ///
    /// The store's.
    fn await_welcome(&self, invite_id: &str) -> Result<(), Stop>;

    /// End a join with `invite_id` in `status`.
    ///
    /// # Errors
    ///
    /// The store's.
    fn finish_join(&self, invite_id: &str, status: &str) -> Result<(), Stop>;

    /// Delete a secret whose invite or join ended (`_forget_secret`).
    ///
    /// # Errors
    ///
    /// A name the keystore refuses.
    fn forget_secret(&self, name: &str) -> Result<(), Stop>;

    /// Emit an event about no group.
    fn emit<'a>(&'a self, kind: &'a str, data: Json) -> BoxFuture<'a, Result<(), Stop>>;

    /// The invite `invite_id`.
    ///
    /// # Errors
    ///
    /// The store's.
    fn invite(&self, invite_id: &str) -> Result<Option<InviteRow>, Stop>;

    /// How many approved joins used the invite `invite_id`.
    ///
    /// # Errors
    ///
    /// The store's.
    fn approved_uses(&self, invite_id: &str) -> Result<i64, Stop>;

    /// Set an invite's state.
    ///
    /// # Errors
    ///
    /// The store's.
    fn set_invite_status(&self, invite_id: &str, status: &str) -> Result<(), Stop>;

    /// The join ledger forgets the invite's requests
    /// (`_forget_invite_requests`).
    ///
    /// # Errors
    ///
    /// The store's.
    fn forget_invite_requests(&self, invite_id: &str) -> Result<(), Stop>;
}

/// Python's `str()` of a JSON value, `None` when absent.
fn py_str(v: Option<&Json>) -> String {
    match v {
        None | Some(Json::Null) => "None".into(),
        Some(Json::Bool(b)) => if *b { "True" } else { "False" }.into(),
        Some(Json::String(s)) => s.clone(),
        Some(other) => crate::pyjson::dumps(other),
    }
}

fn not_now(refused: Refused) -> Result<(), Stop> {
    match refused {
        Refused::Pause => Err(Stop::RateLimited),
        Refused::Postpone => Err(Stop::Transient),
        Refused::Fail => Ok(()),
    }
}

fn failed() -> Ran {
    Ran::Failed("failed".into())
}

/// The relay refused a `group.delete` (SPEC §8.3): not now (`internal`),
/// again after a backoff; already gone (`unknown_group`), or this mailbox
/// isn't in it there (`not_member`): nothing is left to release; others
/// still in it: the relay keeps it until it is idle (`_release_refused`).
fn release_refused<H: FrameHost + ?Sized>(host: &H, seq: i64, code: &str) -> Result<Ran, Stop> {
    if retryable(code) {
        not_now(host.refused(seq, code))?;
    }
    Ok(if matches!(code, "unknown_group" | "not_member") {
        Ran::Done
    } else {
        failed()
    })
}

/// The payload of a join about to go out, marked `sent`.
fn marked(payload: &Json) -> Json {
    let mut members = match payload {
        Json::Object(members) => members.clone(),
        _ => Vec::new(),
    };
    members.retain(|(k, _)| k != "sent");
    members.push(("sent".into(), Json::Bool(true)));
    Json::Object(members)
}

/// Send a frame row (`_run_frame`).
///
/// # Errors
///
/// [`Stop`], which leaves the row queued or fails it, as the outbox loop
/// decides.
pub async fn run_frame<H: FrameHost + ?Sized>(host: &H, row: &OutboxRow) -> Result<Ran, Stop> {
    let frame = row
        .payload
        .get("frame")
        .ok_or_else(|| Stop::Error("frame".into()))?;
    let msg_id = py_str(Some(
        row.payload
            .get("msg_id")
            .ok_or_else(|| Stop::Error("msg_id".into()))?,
    ));
    let t = frame.get("t");
    let is = |name: &str| t == Some(&Json::String(name.into()));
    if is("knock") {
        return host.knock_send_frame(&row.payload).await;
    }
    let resent = row.payload.get("sent") == Some(&Json::Bool(true));
    if is("join") && !resent {
        // Kept before it goes: whatever cuts off its answer, the next run
        // knows that the relay may have taken it.
        host.keep_payload(row.seq, &marked(&row.payload))?;
    }
    if let Err(refusal) = host.request(frame, &msg_id).await? {
        let code = refusal.code.known();
        if PAUSE_RELAY_ERRORS.contains(&code) {
            // The mailbox's send rate (group.create, join), or the relay's
            // storage: not now, for the whole outbox.
            return Err(Stop::RateLimited);
        }
        if WAIT_RELAY_ERRORS.contains(&code) {
            // The mailbox's budget (a join): this row waits.
            return Err(Stop::Transient);
        }
        if is("group.create") {
            let group_id = py_str(frame.get("group_id"));
            if retryable(code) {
                // Not now: the same frame again after a backoff, until the
                // row's tries run out. A repeat the relay already took is
                // answered `accepted` (SPEC 8.3).
                not_now(host.refused(row.seq, code))?;
            }
            host.on_group_create_refused(&group_id, code).await?;
        }
        if let Some(env @ Json::Object(_)) = frame.get("env")
            && let Some(Json::String(group_id)) = env.get("group_id")
        {
            if row.payload.get(REFUSED_JOIN) == Some(&Json::Bool(true)) {
                // The leave of a join this node refused: the answer is about
                // that entry, never about the group on record under the same
                // id. Only these bytes are ever sent, so "not now" sends
                // them again and anything else is the end of it.
                if retryable(code) {
                    not_now(host.refused(row.seq, code))?;
                }
                return Ok(failed());
            }
            // A group-bound send queued as a frame (a leave proposal).
            host.on_group_refused(group_id, code).await?;
        }
        if is("group.delete") {
            return release_refused(host, row.seq, code);
        }
        if is("join") {
            let invite_id = py_str(frame.get("invite_id"));
            if resent && code == "invite_not_open" {
                host.await_welcome(&invite_id)?;
                return Ok(failed());
            }
            host.finish_join(&invite_id, "failed")?;
            host.forget_secret(&format!("join/{invite_id}"))?;
            host.emit(
                "join_failed",
                json_object! {"invite_id": invite_id, "reason": code},
            )
            .await?;
        }
        return Ok(failed());
    }
    if is("invite.consume") {
        let invite_id = py_str(Some(
            frame
                .get("invite_id")
                .ok_or_else(|| Stop::Error("invite_id".into()))?,
        ));
        if let Some(invite) = host.invite(&invite_id)?
            && host.approved_uses(&invite.invite_id)? >= invite.max_uses
        {
            host.set_invite_status(&invite.invite_id, "exhausted")?;
            host.forget_secret(&format!("invite/{}", invite.invite_id))?;
            host.forget_invite_requests(&invite.invite_id)?;
        }
    }
    Ok(Ran::Done)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn not_now_is_the_refusals_answer() {
        assert_eq!(not_now(Refused::Pause), Err(Stop::RateLimited));
        assert_eq!(not_now(Refused::Postpone), Err(Stop::Transient));
        assert_eq!(not_now(Refused::Fail), Ok(()));
    }
}
