//! Settling a message that is recorded, or whose failure can only be
//! recorded bare (ADR-004; `Engine._settle_recorded`, `_unrecorded_join`,
//! `_journal_entry`, `_fail_bare`).
//!
//! - **A message found recorded** (a redelivery, or a replay after the
//!   effects were recorded) has what follows its effects finished
//!   ([`settle_recorded`]): its journal entry consumed, a join's secrets
//!   forgotten, a group that is no longer active deleted in the core unless
//!   a leave after a mismatch still needs its state. All of it is
//!   idempotent. While the entry can't be consumed the message isn't
//!   settled: the caller doesn't ack it and tries again (ADR-004: consumed,
//!   and only then acked). The core's other failures are ignored: the host
//!   erases what it couldn't.
//! - **A Welcome the core joined is never consumed while its group has no
//!   row here**, nor while it is recorded only as failed, its join not
//!   recorded. It is settled through its journal entry instead
//!   ([`journal::fail_entry_bare`]), which records the group out of sync,
//!   so the human can see and leave it. While the journal can't be read,
//!   nothing is consumed: the entry may be a joined group's.
//! - **A frame's bare record** ([`fail_bare`], the last resort once a
//!   message's handlings run out and its report can't be recorded) settles
//!   a message the core journalled through its entry, so a joined group
//!   stays visible whichever of the replay and the relay's redelivery gets
//!   there first after a reconnect; any other message is marked failed and
//!   settled as recorded. Either way the relay's copy is acked, but never
//!   while the core may still hold the message's entry.

use agentconnect_core::encoding::b64_decode;
use serde_json::Value;

use crate::envelope;
use crate::inbound::BoxFuture;
use crate::journal::{self, Bare, Write};

/// What settling a recorded message needs from the runtime, beyond
/// settling an entry bare.
pub trait Settle: Bare {
    /// The entries the core holds and the runtime hasn't consumed.
    ///
    /// # Errors
    ///
    /// The core's failure.
    fn pending(&self) -> Result<Vec<Self::Entry>, String>;

    /// The status of the group `group_id`, if this instance holds it.
    fn group_status(&self, group_id: &str) -> Option<String>;

    /// Whether the Welcome of `entry` is recorded only as failed: the core
    /// joined its group, and that was never recorded here, though a row of
    /// an earlier membership may be.
    ///
    /// # Errors
    ///
    /// It can't be told: the entry stays, and is settled again.
    fn failed_unjoined(&self, _entry: &Self::Entry) -> Result<bool, String> {
        Ok(false)
    }

    /// Whether the group's core state stays for a leave after a mismatch
    /// (`MismatchLeaves.keeps`), or that can't be told.
    fn kept_for_leave(&self, group_id: &str) -> bool;

    /// Delete the group in the core; the host tries again what fails.
    fn delete_group(&self, group_id: &[u8]);

    /// Wake the delivery workers.
    fn wake_delivery(&self);

    /// Ack the relay's copy of the message `msg_id`.
    fn ack<'a>(&'a self, msg_id: &'a str) -> BoxFuture<'a, ()>;
}

fn text<'a>(env: &'a Value, key: &str) -> Option<&'a str> {
    env.get(key).and_then(Value::as_str)
}

/// The core journal key of a relay message (`journal_key`), its sender in
/// its kind's key space (`inbox_sender`). The envelope is checked before
/// any of this runs, so its sender and id are strings.
fn key(env: &Value) -> String {
    envelope::journal_key(&envelope::inbox_sender(env), &envelope::msg_id(env))
}

/// The core's pending entry for the message `env` carries, if any; `None`
/// too if the journal can't be read (`_journal_entry`).
fn journal_entry<S: Settle>(host: &S, env: &Value) -> Option<S::Entry> {
    let key = key(env);
    host.pending()
        .ok()?
        .into_iter()
        .find(|e| host.key(e) == key)
}

/// Whether the Welcome entry `key` must not be consumed now: the journal
/// can't be read (it may be a joined group's), or the core joined a group
/// with no row here, or whose join was never recorded, which is then settled
/// bare (or, if that fails, left pending) (`_unrecorded_join`).
async fn unrecorded_join<S: Settle>(host: &S, key: &str) -> Result<bool, String> {
    let pending = host.pending().inspect_err(|_| {
        // Not its text: the core's own error.
        tracing::warn!(error = "CoreError", "welcome_settle_deferred");
    })?;
    let Some(entry) = pending.into_iter().find(|e| host.key(e) == key) else {
        return Ok(false);
    };
    let joined = journal::joined(
        host.welcome(&entry),
        host.group_id(&entry),
        host.context(&entry),
    );
    let Some((group_id, _)) = joined else {
        return Ok(false);
    };
    if host.group_status(&group_id).is_some() && !host.failed_unjoined(&entry)? {
        return Ok(false);
    }
    if journal::fail_entry_bare(host, &entry).await {
        Ok(true)
    } else {
        Err("the entry isn't settled".to_owned())
    }
}

/// Finish what follows a recorded message's effects (`_settle_recorded`).
///
/// # Errors
///
/// The message's journal entry is still pending, or may be: the message
/// isn't acked, and is settled again.
pub async fn settle_recorded<S: Settle>(host: &S, env: &Value) -> Result<(), String> {
    let settled = consume_recorded(host, env).await;
    host.wake_delivery();
    settled
}

/// [`settle_recorded`], but for the delivery workers' wake.
async fn consume_recorded<S: Settle>(host: &S, env: &Value) -> Result<(), String> {
    let key = key(env);
    if text(env, "kind") == Some("welcome_wrapped") {
        if !unrecorded_join(host, &key).await? {
            host.consume(&key, None)?;
            let _ = host.forget_join_secrets();
        }
    } else if let Some(group_id) = text(env, "group_id")
        && let Ok(gid) = b64_decode(group_id, "group_id")
    {
        host.consume(&key, Some(&gid))?;
        if host
            .group_status(group_id)
            .is_some_and(|status| status != "active")
            && !host.kept_for_leave(group_id)
        {
            host.delete_group(&gid);
        }
    }
    Ok(())
}

/// The last resort for a message whose failure couldn't be recorded in
/// its handlings (`_fail_bare`): settled through its journal entry if the
/// core journalled it, or else marked failed in the inbox and settled as
/// recorded; then the relay's copy is acked. Whether it was settled; if
/// not, nothing is acked.
pub async fn fail_bare<S: Settle>(host: &S, env: &Value) -> bool {
    let msg_id = text(env, "msg_id").unwrap_or("None");
    if let Some(entry) = journal_entry(host, env) {
        if !journal::fail_entry_bare(host, &entry).await {
            return false;
        }
        host.ack(msg_id).await;
        return true;
    }
    // No journal entry: the core never checked its sender, so the row goes
    // in the unchecked key space and takes no key the real message needs.
    let group_id = text(env, "group_id");
    // A sender no record keeps as it came is keyed by its digest.
    let keyed = crate::failed::sanitized(env);
    let record = Write::RecordFailed {
        sender: envelope::inbox_sender(&keyed),
        row: envelope::unchecked_sender(&keyed),
        msg_id: msg_id.to_owned(),
        group_id: group_id.map(str::to_owned),
    };
    let mut writes = vec![record];
    if let (Some("commit"), Some(group_id), Some(epoch)) = (
        text(env, "kind"),
        group_id,
        env.get("epoch").and_then(Value::as_u64),
    ) {
        writes.push(Write::CommitUnapplied {
            group_id: group_id.to_owned(),
            unmerged: Some(epoch),
        });
    }
    if host.atomically(writes).await.is_err() {
        tracing::error!(error = "StorageError", "inbound_unsettled");
        return false;
    }
    if settle_recorded(host, env).await.is_err() {
        // The core may hold its entry still: only the relay's next copy or a
        // replay settles it.
        return false;
    }
    host.ack(msg_id).await;
    tracing::error!(group = %crate::log::hid_str(group_id), "message_failed_unreported");
    true
}
