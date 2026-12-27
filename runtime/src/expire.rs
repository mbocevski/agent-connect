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
//!    plus [`JOIN_CLOSED_GRACE_SECS`] is due: the joins' check ends it once
//!    what waits at the relay, its Welcome perhaps, is handled. Once the
//!    relay can't hold its Welcome any more ([`HOP_MEMORY_SECS`] later) it
//!    fails here (`join_failed`, `expired`) and its secret goes. The waiting
//!    mark is cleared once it is stale or no join is left to wait for.
//! 5. With no join pending, parked frames are dropped.
//! 6. The retention steps, each its own: old hop rows and journal
//!    tombstones, the join replay ledger, held messages, the safety policy,
//!    and the tables.
//!
//! Each step runs whatever an earlier one met, and the pass answers the
//! first failure once all have run ([`expire`]). A secret the keystore
//! can't delete now (locked, unavailable, a failing disk) is kept for a
//! later pass; a name it refuses is a bug, and fails its step
//! (`_forget_secret`).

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
#[derive(Clone, PartialEq)]
pub struct PendingJoin {
    /// The invite it joins through.
    pub invite_id: String,
    /// Its metadata's `expires_at`, as stored (any JSON value).
    pub expires_at: Option<Value>,
}

// Its `expires_at` is the invite's metadata as the relay gave it, which the
// inviter or the relay may have written as anything.
crate::redact::redacting_debug!(PendingJoin {
    shown: [invite_id],
    hidden: [expires_at],
});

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

    /// Delete a secret kept for later, unless something uses its name again
    /// (an invite accepted once more while its join is pending): whether it
    /// may leave the list.
    ///
    /// # Errors
    ///
    /// Why it couldn't.
    fn delete_kept(&self, name: &str) -> Result<bool, Undeleted> {
        self.delete_secret(name).map(|()| true)
    }

    /// Change the list of the names kept for later. The node reads and
    /// writes it in one transaction, so a name another worker adds
    /// meanwhile isn't lost.
    ///
    /// # Errors
    ///
    /// The store's failure, or a kept list that isn't a list of names.
    fn change_kept(&self, change: &dyn Fn(&mut Vec<String>)) -> Result<(), Failure> {
        let mut names = names_in(self.kv_get(KEPT_SECRETS)?)?;
        change(&mut names);
        self.kv_set(KEPT_SECRETS, &names_json(&names))
    }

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

    /// Mark a join expired if it is still pending (a Welcome on another
    /// worker may have joined it since it was listed), and tell the human
    /// (`join_failed`, `expired`): in one transaction, as a join that ended
    /// is looked at no more.
    ///
    /// # Errors
    ///
    /// The store's failure.
    fn expire_join(&self, invite_id: &str) -> Result<(), Failure>;

    /// Check the pending joins at `due` too, once what waits at the relay
    /// is handled (`_check_joins_at`).
    fn check_joins_at(&self, due: i64);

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

    /// Forget old hop rows and the core journal's tombstones (`_forget_old`).
    ///
    /// # Errors
    ///
    /// The store's failure.
    fn forget_old(&self, now: i64) -> Result<(), Failure>;

    /// Purge the join replay ledger (`replay.purge`).
    ///
    /// # Errors
    ///
    /// The store's failure.
    fn purge_join_ledger(&self, now: i64) -> Result<(), Failure>;

    /// Drop held messages past their approval window (`expire_held`).
    fn expire_held(&self) -> BoxFuture<'_, Result<(), Failure>>;

    /// Purge the safety policy's windows (`safety.purge`).
    ///
    /// # Errors
    ///
    /// Its failure.
    fn purge_safety(&self) -> Result<(), Failure>;

    /// Trim the tables (`_trim_tables`).
    ///
    /// # Errors
    ///
    /// The store's failure.
    fn trim_tables(&self, now: i64) -> Result<(), Failure>;
}

fn bug(reason: &str) -> Failure {
    Failure {
        kind: Kind::Fails,
        group_id: None,
        reason: reason.to_owned(),
    }
}

/// A list of names as Python's `json.dumps` writes it.
pub(crate) fn names_json(names: &[String]) -> String {
    pyjson::dumps(&Json::Array(
        names.iter().cloned().map(Json::String).collect(),
    ))
}

/// The names in the list kept for a later deletion.
///
/// # Errors
///
/// A list that isn't one of names.
pub(crate) fn names_in(list: Option<String>) -> Result<Vec<String>, Failure> {
    let text = list.unwrap_or_default();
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
        Err(Undeleted::Deferred) => host.change_kept(&|names| {
            names.push(name.to_owned());
            names.sort();
            names.dedup();
        }),
    }
}

/// Delete the secrets kept for later (`_forget_kept_secrets`); one that
/// fails, whatever the error, stays kept, and so does one that is in use
/// again ([`Expiring::delete_kept`]).
fn forget_kept_secrets<E: Expiring + ?Sized>(host: &E) -> Result<(), Failure> {
    let names = names_in(host.kv_get(KEPT_SECRETS)?)?;
    if names.is_empty() {
        return Ok(());
    }
    let gone: Vec<String> = names
        .into_iter()
        .filter(|name| {
            host.delete_kept(name).unwrap_or_else(|_| {
                // Never the name: it says whose join or invite it was.
                tracing::warn!(error = "KeyStoreError", "kept_secret_not_deleted");
                false
            })
        })
        .collect();
    host.change_kept(&|names| names.retain(|name| !gone.contains(name)))
}

/// Whether a Welcome waits for a locked keystore and may still come
/// (`_welcome_waiting`).
fn welcome_waiting<E: Expiring + ?Sized>(host: &E, now: i64) -> Result<bool, Failure> {
    let kept = host.kv_get(WELCOME_WAITING)?;
    welcome_waits(kept.as_deref(), now, |again| {
        host.kv_set(WELCOME_WAITING, again)
    })
}

/// Whether the Welcome that `kept` marks as waiting may still come at `now`. A
/// time that can't be right, because it isn't a number (a damaged store) or is
/// in the future (the clock was ahead, and was put right since), counts as now
/// and is kept `again`: a Welcome that does wait gets its whole time, and no mark
/// keeps the joins pending for good.
///
/// # Errors
///
/// `again`'s.
pub(crate) fn welcome_waits(
    kept: Option<&str>,
    now: i64,
    again: impl FnOnce(&str) -> Result<(), Failure>,
) -> Result<bool, Failure> {
    let Some(kept) = kept.filter(|k| !k.is_empty()) else {
        return Ok(false);
    };
    // As Python's `int()` reads it, with blanks around it.
    let since = kept.trim().parse().ok().filter(|since: &i64| *since <= now);
    if since.is_none() {
        again(&now.to_string())?;
    }
    Ok(now.saturating_sub(since.unwrap_or(now)) < HOP_MEMORY_SECS)
}

/// Python's `isinstance(v, int)` for a JSON value, as its integer: a
/// boolean is one too.
pub(crate) fn py_int(v: Option<&Value>) -> Option<i64> {
    match v? {
        Value::Bool(b) => Some(i64::from(*b)),
        Value::Number(n) => n.as_i64(),
        _ => None,
    }
}

/// The open invites past their expiry expire, their secrets go and their
/// join requests are forgotten.
///
/// An invite or a join ends only once its secret was deleted, or kept for
/// a later pass: if neither can be done (a kept list no pass can read), it
/// stays as it is and is tried again, rather than ending with its secret
/// left in the keystore for good (SPEC §6.3). Each on its own: one that
/// fails holds up neither the others nor the ended invites' requests, and
/// the first failure is the step's.
fn expire_invites<E: Expiring + ?Sized>(host: &E, now: i64) -> Result<(), Failure> {
    let (mut ended, mut failed) = (Vec::new(), None);
    for invite in host.open_invites()? {
        if now >= invite.expires_at {
            let done = forget_secret(host, &format!("invite/{}", invite.invite_id))
                .and_then(|()| host.expire_invite(&invite.invite_id));
            match done {
                Ok(()) => ended.push(invite.invite_id),
                Err(e) => {
                    failed.get_or_insert(e);
                }
            }
        }
    }
    host.forget_invite_requests(&ended)?;
    failed.map_or(Ok(()), Err)
}

/// Unless a Welcome waits, the pending joins past their expiry and the
/// grace are due at the joins' check, and those whose Welcome the relay
/// can't hold any more fail, each on its own as an invite does; a stale
/// waiting mark is cleared.
fn expire_joins<E: Expiring + ?Sized>(host: &E, now: i64) -> Result<(), Failure> {
    let waiting = welcome_waiting(host, now)?;
    let pending = host.pending_joins()?;
    let mut failed = None;
    if !waiting {
        for join in &pending {
            let Some(expires) = py_int(join.expires_at.as_ref()) else {
                continue;
            };
            let lapses = expires.saturating_add(JOIN_CLOSED_GRACE_SECS);
            if now < lapses {
                continue;
            }
            if now < lapses.saturating_add(HOP_MEMORY_SECS) {
                // Its Welcome may wait at the relay.
                host.check_joins_at(lapses);
            } else {
                // Not under the join secrets' lock: past its expiry and the
                // grace, the relay no longer answers the invite as open,
                // so no accept of it again reaches the join's start.
                let done = forget_secret(host, &format!("join/{}", join.invite_id))
                    .and_then(|()| host.expire_join(&join.invite_id));
                if let Err(e) = done {
                    failed.get_or_insert(e);
                }
            }
        }
    }
    let mark = host.kv_get(WELCOME_WAITING)?.unwrap_or_default();
    if !mark.is_empty() && (!waiting || pending.is_empty()) {
        // Stale (the Welcome can't come again), or no join left to wait.
        host.kv_set(WELCOME_WAITING, "")?;
    }
    failed.map_or(Ok(()), Err)
}

/// The first failure of the pass's steps, each logged by its step.
#[derive(Default)]
struct First(Option<Failure>);

impl First {
    fn note(&mut self, step: &'static str, result: Result<(), Failure>) {
        if let Err(failure) = result {
            tracing::warn!(step, error = %failure.reason, "housekeeping_step_failed");
            self.0.get_or_insert(failure);
        }
    }
}

/// One housekeeping pass at `now` (`Engine.expire`).
///
/// Each step runs whatever an earlier one met: a step that fails for good
/// (a corrupt row, a keystore refusing a name) would otherwise stop every
/// later step, and the store would grow without bound. A failure is logged
/// by its step, and the first is answered once every step has run; the
/// steps are idempotent, so the next pass tries a failed one again.
///
/// # Errors
///
/// The first failure; every step ran.
pub async fn expire<E: Expiring + ?Sized>(host: &E, now: i64) -> Result<(), Failure> {
    let mut first = First::default();
    if host.connected() {
        first.note("online", host.note_online());
    }
    first.note("kept_secrets", forget_kept_secrets(host));
    first.note("invites", expire_invites(host, now));
    first.note("joins", expire_joins(host, now));
    let parked = if host.parked() {
        host.may_join().map(|may| {
            if !may {
                host.clear_parked();
            }
        })
    } else {
        Ok(())
    };
    first.note("parked", parked);
    // Hops are needed only while a reply can still arrive (relay TTL); so
    // are the journal's tombstones of consumed entries.
    first.note("hops", host.forget_old(now));
    // After the invites above: an entry outlives its invite's expiry.
    first.note("join_ledger", host.purge_join_ledger(now));
    first.note("held", host.expire_held().await);
    first.note("safety", host.purge_safety());
    first.note("tables", host.trim_tables(now));
    first.0.map_or(Ok(()), Err)
}
