//! The runtime's housekeeping pass (`Engine.expire`, SPEC §6.1 and §4.3):
//! secrets don't outlive their invites, a join that can no longer complete
//! fails, and every table keeps its retention. It runs before each inbound
//! frame (outside its failure handling) and on (re)connect.
//!
//! In order:
//!
//! 1. While connected, the mailbox is noted as read.
//! 2. Secrets kept for later because the keystore couldn't delete them are
//!    tried again; one that fails again stays kept and holds up nothing.
//! 3. An open invite past its `expires_at` expires and its secret goes;
//!    the ended invites' join requests are forgotten (SPEC §6.2).
//! 4. Unless a Welcome waits for a locked keystore (and may still come,
//!    within [`HOP_MEMORY_SECS`]), a pending join past its invite's expiry
//!    plus [`JOIN_CLOSED_GRACE_SECS`] fails (`join_failed`, `expired`) and
//!    its secret goes. The waiting mark is cleared once it is stale or no
//!    join is left to wait for.
//! 5. With no join pending, parked frames are dropped.
//! 6. The retention steps: old hop rows and journal tombstones, the join
//!    replay ledger, held messages, the safety policy, and the tables.
//!
//! A secret the keystore can't delete now (locked, unavailable, a failing
//! disk) is kept for a later pass; a name it refuses is a bug, and ends
//! the pass (`_forget_secret`).

use serde_json::Value;

use crate::inbound::{BoxFuture, Failure, Kind};
use crate::pyjson::{self, Json};
use crate::retention::HOP_MEMORY_SECS;

/// Seconds a pending join outlives its invite's expiry, for a Welcome
/// already in flight (`JOIN_CLOSED_GRACE_SECS`).
pub const JOIN_CLOSED_GRACE_SECS: i64 = 60;

/// Where the secrets kept for a later deletion are listed (`KEPT_SECRETS`).
pub const KEPT_SECRETS: &str = "secrets/kept";

/// Where a Welcome waiting for a locked keystore is marked, with the time
/// it began waiting (`WELCOME_WAITING`).
pub const WELCOME_WAITING: &str = "welcome_waiting";

/// Why the keystore couldn't delete a secret.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Undeleted {
    /// Its state (locked, unavailable, a failing disk): tried again later.
    Deferred,
    /// A bug (a name it refuses, a bad argument): the pass ends.
    Refused,
}

/// An open invite.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Invite {
    /// Its id.
    pub invite_id: String,
    /// When it expires, in seconds.
    pub expires_at: i64,
}

/// A join this instance started and the core hasn't finished.
#[derive(Clone, Debug, PartialEq)]
pub struct PendingJoin {
    /// The invite it joins through.
    pub invite_id: String,
    /// Its metadata's `expires_at`, as stored (any JSON value).
    pub expires_at: Option<Value>,
}

/// What the housekeeping pass needs from the runtime.
pub trait Expiring {
    /// Whether the relay link is up.
    fn connected(&self) -> bool;

    /// Note the mailbox as read now (`_note_online`).
    ///
    /// # Errors
    ///
    /// The store's failure.
    fn note_online(&self) -> Result<(), Failure>;

    /// A key-value entry of the store.
    ///
    /// # Errors
    ///
    /// The store's failure.
    fn kv_get(&self, key: &str) -> Result<Option<String>, Failure>;

    /// Set a key-value entry of the store.
    ///
    /// # Errors
    ///
    /// The store's failure.
    fn kv_set(&self, key: &str, value: &str) -> Result<(), Failure>;

    /// Delete the secret `name` from the keystore.
    ///
    /// # Errors
    ///
    /// Why it couldn't.
    fn delete_secret(&self, name: &str) -> Result<(), Undeleted>;

    /// The open invites.
    ///
    /// # Errors
    ///
    /// The store's failure.
    fn open_invites(&self) -> Result<Vec<Invite>, Failure>;

    /// Mark an invite expired.
    ///
    /// # Errors
    ///
    /// The store's failure.
    fn expire_invite(&self, invite_id: &str) -> Result<(), Failure>;

    /// Forget the ended invites' join requests and rebuild the join ledger
    /// if any went (`_forget_invite_requests`).
    ///
    /// # Errors
    ///
    /// The store's failure.
    fn forget_invite_requests(&self, invite_ids: &[String]) -> Result<(), Failure>;

    /// The pending joins.
    ///
    /// # Errors
    ///
    /// The store's failure.
    fn pending_joins(&self) -> Result<Vec<PendingJoin>, Failure>;

    /// Mark a pending join expired.
    ///
    /// # Errors
    ///
    /// The store's failure.
    fn expire_join(&self, invite_id: &str) -> Result<(), Failure>;

    /// Tell the human the join failed (`join_failed`, `expired`).
    fn join_failed<'a>(&'a self, invite_id: &'a str) -> BoxFuture<'a, Result<(), Failure>>;

    /// Whether frames are parked for a Welcome.
    fn parked(&self) -> bool;

    /// Whether a Welcome may still come (a join or a knock is pending).
    ///
    /// # Errors
    ///
    /// The store's failure.
    fn may_join(&self) -> Result<bool, Failure>;

    /// Drop the parked frames.
    fn clear_parked(&self);

    /// The retention steps, in order: old hop rows and journal tombstones
    /// (`_forget_old`), the join replay ledger (`replay.purge`), held
    /// messages (`expire_held`), the safety policy (`safety.purge`) and the
    /// tables (`_trim_tables`).
    fn retention(&self, now: i64) -> BoxFuture<'_, Result<(), Failure>>;
}

fn bug(reason: &str) -> Failure {
    Failure {
        kind: Kind::Fails,
        group_id: None,
        reason: reason.to_owned(),
    }
}

/// A list of names as Python's `json.dumps` writes it.
fn names_json(names: &[String]) -> String {
    pyjson::dumps(&Json::Array(
        names.iter().cloned().map(Json::String).collect(),
    ))
}

/// The names kept for a later deletion.
fn kept<E: Expiring + ?Sized>(host: &E) -> Result<Vec<String>, Failure> {
    let text = host.kv_get(KEPT_SECRETS)?.unwrap_or_default();
    let text = if text.is_empty() { "[]" } else { text.as_str() };
    serde_json::from_str(text).map_err(|_| bug("kept secrets aren't a list of names"))
}

/// Delete a secret whose invite or join ended (`_forget_secret`, SPEC
/// §6.3); one the keystore can't delete now is kept for a later pass.
///
/// # Errors
///
/// A name the keystore refuses, or the store's failure.
pub fn forget_secret<E: Expiring + ?Sized>(host: &E, name: &str) -> Result<(), Failure> {
    match host.delete_secret(name) {
        Ok(()) => Ok(()),
        Err(Undeleted::Refused) => Err(bug("the keystore refused a secret's name")),
        Err(Undeleted::Deferred) => {
            let mut names = kept(host)?;
            names.push(name.to_owned());
            names.sort();
            names.dedup();
            host.kv_set(KEPT_SECRETS, &names_json(&names))
        }
    }
}

/// Delete the secrets kept for later (`_forget_kept_secrets`); one that
/// fails, whatever the error, stays kept.
fn forget_kept_secrets<E: Expiring + ?Sized>(host: &E) -> Result<(), Failure> {
    let names = kept(host)?;
    if names.is_empty() {
        return Ok(());
    }
    let left: Vec<String> = names
        .into_iter()
        .filter(|name| host.delete_secret(name).is_err())
        .collect();
    host.kv_set(KEPT_SECRETS, &names_json(&left))
}

/// Whether a Welcome waits for a locked keystore and may still come
/// (`_welcome_waiting`).
fn welcome_waiting<E: Expiring + ?Sized>(host: &E, now: i64) -> Result<bool, Failure> {
    let since = host.kv_get(WELCOME_WAITING)?.unwrap_or_default();
    if since.is_empty() {
        return Ok(false);
    }
    let since: i64 = since
        .trim()
        .parse()
        .map_err(|_| bug("the waiting Welcome's time isn't a number"))?;
    Ok(now - since < HOP_MEMORY_SECS)
}

/// Python's `isinstance(v, int)` for a JSON value, as its integer: a
/// boolean is one too.
fn py_int(v: Option<&Value>) -> Option<i64> {
    match v? {
        Value::Bool(b) => Some(i64::from(*b)),
        Value::Number(n) => n.as_i64(),
        _ => None,
    }
}

/// One housekeeping pass at `now` (`Engine.expire`).
///
/// # Errors
///
/// The first failure; what came before it stays done.
pub async fn expire<E: Expiring + ?Sized>(host: &E, now: i64) -> Result<(), Failure> {
    if host.connected() {
        host.note_online()?;
    }
    forget_kept_secrets(host)?;
    let mut ended = Vec::new();
    for invite in host.open_invites()? {
        if now >= invite.expires_at {
            host.expire_invite(&invite.invite_id)?;
            forget_secret(host, &format!("invite/{}", invite.invite_id))?;
            ended.push(invite.invite_id);
        }
    }
    host.forget_invite_requests(&ended)?;
    let waiting = welcome_waiting(host, now)?;
    let pending = host.pending_joins()?;
    if !waiting {
        for join in &pending {
            let Some(expires) = py_int(join.expires_at.as_ref()) else {
                continue;
            };
            if now >= expires + JOIN_CLOSED_GRACE_SECS {
                host.expire_join(&join.invite_id)?;
                forget_secret(host, &format!("join/{}", join.invite_id))?;
                host.join_failed(&join.invite_id).await?;
            }
        }
    }
    let mark = host.kv_get(WELCOME_WAITING)?.unwrap_or_default();
    if !mark.is_empty() && (!waiting || pending.is_empty()) {
        // Stale (the Welcome can't come again), or no join left to wait.
        host.kv_set(WELCOME_WAITING, "")?;
    }
    if host.parked() && !host.may_join()? {
        host.clear_parked();
    }
    host.retention(now).await
}
