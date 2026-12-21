//! The joiner's check of its pending joins on each (re)connect
//! (`Engine.check_joins`, SPEC §4.3): a pending join whose invite the relay
//! shows used up, revoked or expired fails with the "already used or
//! revoked" warning, so a joiner beaten to a single-use link (perhaps by
//! whoever intercepted it) hears of it.
//!
//! The relay marks an invite used only once the inviter sent the Welcome, so
//! a join fails only once its invite has been seen closed for
//! [`JOIN_CLOSED_GRACE_SECS`]: its Welcome may still be on the way. Nothing
//! is checked while a Welcome waits for a locked keystore: it may be this
//! join's.

use crate::expire::{JOIN_CLOSED_GRACE_SECS, WELCOME_WAITING};
use crate::inbound::{BoxFuture, Failure, Kind};
use crate::invites::INVITE_WARNING;
use crate::pyjson::Json;
use crate::relay::RelayError;
use crate::retention::HOP_MEMORY_SECS;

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

    /// The pending joins' invite ids, oldest first.
    ///
    /// # Errors
    ///
    /// The store's.
    fn pending_joins(&self) -> Result<Vec<String>, Failure>;

    /// The invite's metadata at the relay.
    fn invite_meta<'a>(&'a self, invite_id: &'a str) -> BoxFuture<'a, Result<Json, RelayError>>;

    /// The join's status and group, if it is known.
    ///
    /// # Errors
    ///
    /// The store's.
    fn join_status(&self, invite_id: &str) -> Result<Option<(String, Option<String>)>, Failure>;

    /// End the join as `failed`, with no group, if it is still pending:
    /// whether it was (a Welcome on another worker may have joined it since
    /// [`CheckJoinsHost::join_status`] read it).
    ///
    /// # Errors
    ///
    /// The store's.
    fn fail_join(&self, invite_id: &str) -> Result<bool, Failure>;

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

/// Whether a Welcome waits for a locked keystore and may still come
/// (`_welcome_waiting`).
fn welcome_waiting<H: CheckJoinsHost + ?Sized>(host: &H) -> Result<bool, Failure> {
    let since = host.kv_get(WELCOME_WAITING)?.unwrap_or_default();
    if since.is_empty() {
        return Ok(false);
    }
    Ok(host.now() - seconds(&since)? < HOP_MEMORY_SECS)
}

/// Check each pending join's invite at the relay (`check_joins`).
///
/// A relay that can't answer for an invite skips that join, and so does a
/// join whose kept first sight isn't a number (logged by its kind), where
/// the Python raises and leaves every join after it to the next connect.
/// A join a Welcome ended meanwhile is left as it ended: its secret stays
/// and nothing is told.
///
/// # Errors
///
/// The store's, or a kept Welcome-waiting time that isn't a number.
pub async fn check_joins<H: CheckJoinsHost + ?Sized>(host: &H) -> Result<(), Failure> {
    if welcome_waiting(host)? {
        return Ok(());
    }
    for invite_id in host.pending_joins()? {
        let status = match host.invite_meta(&invite_id).await {
            Ok(meta) => match meta.get("status") {
                Some(Json::String(status)) => Some(status.clone()),
                _ => None,
            },
            Err(e) if e.code() == "invite_not_open" => Some("revoked".to_owned()),
            Err(_) => None,
        };
        if !status.is_some_and(|s| CLOSED.contains(&s.as_str())) {
            continue;
        }
        let key = format!("{SEEN_CLOSED}/{invite_id}");
        let Some(seen) = host.kv_get(&key)? else {
            host.kv_set(&key, &host.now().to_string())?;
            continue;
        };
        let seen = match seconds(&seen) {
            Ok(seen) => seen,
            Err(failure) => {
                tracing::warn!(kind = ?failure.kind, "check_joins_skipped");
                continue;
            }
        };
        if host.now() - seen < JOIN_CLOSED_GRACE_SECS {
            continue;
        }
        if host.join_status(&invite_id)? != Some(("pending".to_owned(), None)) {
            continue; // the Welcome arrived meanwhile
        }
        if !host.fail_join(&invite_id)? {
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
    Ok(())
}
