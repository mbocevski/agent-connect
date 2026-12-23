//! The joiner's check of its pending joins on each (re)connect
//! (`Engine.check_joins`, SPEC §4.3): a pending join whose invite the relay
//! shows used up, revoked or expired fails with the "already used or
//! revoked" warning, so a joiner beaten to a single-use link (perhaps by
//! whoever intercepted it) hears of it.
//!
//! The relay marks an invite used only once the inviter sent the Welcome, so
//! a join fails only once its invite has been seen closed for
//! [`JOIN_CLOSED_GRACE_SECS`]: its Welcome may still be on the way. The
//! check answers when it is due again, so a grace ends on a connection that
//! stays up too. A join whose invite expired that long ago ends as
//! `expired`, whatever the relay says of the invite. The check at a
//! (re)connect ends no join: the drain, which may hold the Welcome, is still
//! to come. Nothing is checked while a Welcome waits for a locked
//! keystore: it may be this join's.
//!
//! A join sent again (its first answer was lost) that the relay refuses
//! because the invite is closed waits the same grace ([`await_welcome`]).

use crate::expire::{self, JOIN_CLOSED_GRACE_SECS, PendingJoin, WELCOME_WAITING};
use crate::inbound::{BoxFuture, Failure, Kind};
use crate::invites::INVITE_WARNING;
use crate::platform::{StorageError, Tx};
use crate::pyjson::Json;
use crate::relay::RelayError;
use crate::retention::HOP_MEMORY_SECS;
use crate::store::{invites, kv};

/// Where the time an invite was first seen closed is kept.
const SEEN_CLOSED: &str = "join_closed";

/// An invite's states at the relay that end the joins waiting on it.
const CLOSED: [&str; 3] = ["exhausted", "revoked", "expired"];

/// What [`check_joins`] reads and changes, one call each, as the Python
/// engine's store, relay and events are called.
pub trait CheckJoinsHost {
    /// The time now, in seconds.
    fn now(&self) -> i64;

    /// A kv value.
    ///
    /// # Errors
    ///
    /// The store's.
    fn kv_get(&self, key: &str) -> Result<Option<String>, Failure>;

    /// Set a kv value.
    ///
    /// # Errors
    ///
    /// The store's.
    fn kv_set(&self, key: &str, value: &str) -> Result<(), Failure>;

    /// The pending joins, oldest first.
    ///
    /// # Errors
    ///
    /// The store's.
    fn pending_joins(&self) -> Result<Vec<PendingJoin>, Failure>;

    /// The invite's metadata at the relay.
    fn invite_meta<'a>(&'a self, invite_id: &'a str) -> BoxFuture<'a, Result<Json, RelayError>>;

    /// The join's status and group, if it is known.
    ///
    /// # Errors
    ///
    /// The store's.
    fn join_status(&self, invite_id: &str) -> Result<Option<(String, Option<String>)>, Failure>;

    /// End the join as `status`, with no group, if it is still pending:
    /// whether it was (a Welcome on another worker may have joined it since
    /// [`CheckJoinsHost::join_status`] read it).
    ///
    /// # Errors
    ///
    /// The store's.
    fn end_join(&self, invite_id: &str, status: &str) -> Result<bool, Failure>;

    /// Delete a secret whose join ended (`_forget_secret`): one the keystore
    /// can't delete now is kept for a later housekeeping pass.
    ///
    /// # Errors
    ///
    /// The store's, or a name the keystore refuses.
    fn forget_secret(&self, name: &str) -> Result<(), Failure>;

    /// Tell the human the join failed (`join_failed`).
    ///
    /// # Errors
    ///
    /// The store's.
    fn emit_join_failed(&self, data: Json) -> BoxFuture<'_, Result<(), Failure>>;
}

/// A kv time as Python's `int()` reads it: an integer, with blanks around
/// it allowed.
fn seconds(value: &str) -> Result<i64, Failure> {
    value.trim().parse().map_err(|_| Failure {
        kind: Kind::Fails,
        group_id: None,
        reason: "a kept time isn't a number".into(),
    })
}

/// When a join's invite was first seen closed, if the `kept` time can be right:
/// `None` for one that isn't a number (a damaged store) or that is in the future
/// (the clock was ahead when it was kept, and was put right since). Such a time
/// counts as none, so that the join still ends with its warning.
fn seen_closed(kept: Option<String>, now: i64) -> Option<i64> {
    kept.and_then(|seen| seconds(&seen).ok())
        .filter(|seen| *seen <= now)
}

/// Whether a Welcome waits for a locked keystore and may still come
/// (`_welcome_waiting`).
fn welcome_waiting<H: CheckJoinsHost + ?Sized>(host: &H) -> Result<bool, Failure> {
    let since = host.kv_get(WELCOME_WAITING)?.unwrap_or_default();
    if since.is_empty() {
        return Ok(false);
    }
    Ok(host.now() - seconds(&since)? < HOP_MEMORY_SECS)
}

/// The relay refused a join sent again because its invite is closed
/// (`_await_welcome`). It may have taken the first one, whose answer was
/// lost: this instance's own Add closes a single-use invite. So the join
/// stays pending for [`JOIN_CLOSED_GRACE_SECS`], for its Welcome, and
/// [`check_joins`] ends it if none came: when that is due, or `None` if the
/// join is no longer pending. A kept first sight that can't be right counts
/// from now.
///
/// # Errors
///
/// The store's.
pub fn await_welcome(
    tx: &mut dyn Tx,
    invite_id: &str,
    now: i64,
) -> Result<Option<i64>, StorageError> {
    if invites::join_status(tx, invite_id)? != Some(("pending".to_owned(), None)) {
        return Ok(None); // joined, or over
    }
    let key = format!("{SEEN_CLOSED}/{invite_id}");
    let kept = seen_closed(kv::get(tx, &key)?, now);
    if kept.is_none() {
        kv::set(tx, &key, &now.to_string())?;
    }
    Ok(Some(kept.unwrap_or(now) + JOIN_CLOSED_GRACE_SECS))
}

/// Check each pending join's invite at the relay (`check_joins`). Answers
/// when to check again: when the first pending join is due (a grace from
/// now for one seen closed the relay couldn't tell about), `None` with none.
/// A join past its grace, since its invite was seen closed or since it
/// expired, ends only if it was due by `ends`, a time every frame that had
/// arrived by then is handled, the drain's too; else it is due at once.
///
/// A relay that can't answer for an invite skips that join. A kept first sight
/// that can't be right counts from now and is kept anew, so that the join still
/// ends with its warning. The Python raises at one that isn't a number, which
/// leaves that join and every one after it to the next connect, and waits for
/// one in the future.
/// A join a Welcome ended meanwhile is left as it ended: its secret stays
/// and nothing is told.
///
/// # Errors
///
/// The store's, or a kept Welcome-waiting time that isn't a number.
pub async fn check_joins<H: CheckJoinsHost + ?Sized>(
    host: &H,
    ends: Option<i64>,
) -> Result<Option<i64>, Failure> {
    if welcome_waiting(host)? {
        return Ok(None);
    }
    let mut due: Option<i64> = None;
    let mut again = |at: i64| due = Some(due.map_or(at, |d| d.min(at)));
    for PendingJoin {
        invite_id,
        expires_at,
    } in host.pending_joins()?
    {
        if let Some(expires) = expire::py_int(expires_at.as_ref()) {
            let lapses = expires.saturating_add(JOIN_CLOSED_GRACE_SECS);
            if ends.is_some_and(|by| by >= lapses) {
                if host.join_status(&invite_id)? != Some(("pending".to_owned(), None)) {
                    continue; // the Welcome arrived meanwhile
                }
                // The secret first: a join that ended is looked at no more,
                // and would leave it behind (SPEC §6.3). A Welcome that
                // joined on another worker has no more use for it.
                host.forget_secret(&format!("join/{invite_id}"))?;
                if host.end_join(&invite_id, "expired")? {
                    let text = |s: &str| Json::String(s.to_owned());
                    host.emit_join_failed(Json::Object(vec![
                        ("invite_id".into(), text(&invite_id)),
                        ("reason".into(), text("expired")),
                    ]))
                    .await?;
                }
                continue;
            }
            again(lapses);
            if host.now() >= lapses {
                continue;
            }
        }
        let status = match host.invite_meta(&invite_id).await {
            Ok(meta) => match meta.get("status") {
                Some(Json::String(status)) => Some(status.clone()),
                None | Some(Json::Null) => None,
                Some(_) => Some(String::new()), // no state that ends a join
            },
            Err(e) if e.code() == "invite_not_open" => Some("revoked".to_owned()),
            Err(_) => None,
        };
        if status.as_deref().is_some_and(|s| !CLOSED.contains(&s)) {
            continue;
        }
        let key = format!("{SEEN_CLOSED}/{invite_id}");
        let seen = host.kv_get(&key)?;
        if status.is_none() {
            if seen.is_some() {
                again(host.now() + JOIN_CLOSED_GRACE_SECS);
            }
            continue;
        }
        let Some(seen) = seen_closed(seen, host.now()) else {
            host.kv_set(&key, &host.now().to_string())?;
            again(host.now() + JOIN_CLOSED_GRACE_SECS);
            continue;
        };
        if ends.is_none_or(|by| by - seen < JOIN_CLOSED_GRACE_SECS) {
            again(seen + JOIN_CLOSED_GRACE_SECS);
            continue;
        }
        if host.join_status(&invite_id)? != Some(("pending".to_owned(), None)) {
            continue; // the Welcome arrived meanwhile
        }
        if !host.end_join(&invite_id, "failed")? {
            continue; // and since the read, on another worker
        }
        host.forget_secret(&format!("join/{invite_id}"))?;
        let text = |s: &str| Json::String(s.to_owned());
        host.emit_join_failed(Json::Object(vec![
            ("invite_id".into(), text(&invite_id)),
            ("reason".into(), text("invite_used")),
            ("warning".into(), text(INVITE_WARNING)),
        ]))
        .await?;
    }
    Ok(due)
}
