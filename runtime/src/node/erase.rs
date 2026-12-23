//! Erasing the core's state of a group that is over (SPEC §9.2): it was
//! left, or this instance was removed from it, or it was made for something
//! that failed. Keys kept longer than their group are keys that can leak, so
//! what can't be erased now is erased later.
//!
//! The transaction that ends a group notes it ([`note`]), under [`KEY`] in the
//! store, and the note goes once the state is gone: a crash or a failure at
//! any point in between leaves it. The state is erased right after the commit
//! ([`Node::erase_group`]). While that fails, [`Node::erase_timer`] tries
//! again after a pause that grows, and at the next start. It needs no frame
//! and no connection, unlike housekeeping.
//!
//! A group made for something that failed has no such transaction: its id
//! exists only once the core made it, and what is written with it is rolled
//! back. It is noted when its undo starts, or, for one undone while the
//! transaction rolls back, kept in memory until the timer notes it.
//!
//! A group joined again meanwhile is never erased. The check and the erase
//! are one store transaction and one hold of the client lock: a rejoin is
//! recorded in the store before its journal entry goes, so one of the two
//! always shows it.

use std::collections::BTreeSet;
use std::sync::{Arc, Mutex};

use agentconnect_core::Error as CoreError;
use agentconnect_core::encoding::b64_decode;
use tokio::sync::Notify;

use super::mismatch_leave::{self, Left, unix};
use super::{Node, lock};
use crate::platform::{StorageError, Timer, Transport, Tx};
use crate::store::{groups, kv};

/// The `kv` key of the groups still to erase, a list of their ids.
const KEY: &str = "groups_to_erase";

/// The groups still to erase, as far as the store couldn't take them, and
/// the timer's wake.
#[derive(Default)]
pub(super) struct Erasing {
    unnoted: Mutex<BTreeSet<String>>,
    wake: Notify,
}

impl Erasing {
    /// Erase the group soon, from the timer: for where the store can't be
    /// used, as while a transaction rolls back.
    pub(super) fn soon(&self, group_id: &str) {
        lock(&self.unnoted).insert(group_id.to_owned());
        self.wake.notify_one();
    }
}

/// The groups noted.
fn noted(tx: &dyn Tx) -> Result<BTreeSet<String>, StorageError> {
    noted_in(tx, KEY)
}

/// The ids noted under `key`. A note that isn't a list counts for none, or it
/// would keep every other from being erased.
pub(super) fn noted_in(tx: &dyn Tx, key: &str) -> Result<BTreeSet<String>, StorageError> {
    let text = match kv::get(tx, key) {
        Ok(text) => text.unwrap_or_default(),
        Err(StorageError::Corrupt(_)) => String::new(), // the value isn't text
        Err(e) => return Err(e),
    };
    Ok(serde_json::from_str(&text).unwrap_or_default())
}

/// Note the group as still to erase, or no longer.
///
/// # Errors
///
/// The store's.
pub(super) fn note(tx: &mut dyn Tx, group_id: &str, still: bool) -> Result<(), StorageError> {
    note_in(tx, KEY, group_id, still)
}

/// Note the id under `key`, or no longer.
///
/// # Errors
///
/// The store's.
pub(super) fn note_in(
    tx: &mut dyn Tx,
    key: &str,
    id: &str,
    still: bool,
) -> Result<(), StorageError> {
    let mut ids = noted_in(tx, key)?;
    let changed = if still {
        ids.insert(id.to_owned())
    } else {
        ids.remove(id)
    };
    if !changed {
        return Ok(());
    }
    if ids.is_empty() {
        return kv::delete(tx, key);
    }
    let text = serde_json::to_string(&ids).map_err(|_| StorageError::Backend(key.into()))?;
    kv::set(tx, key, &text)
}

/// What `SQLite` says about the database itself, in its own fixed words.
const SQLITE_SAYS: [&str; 9] = [
    "database is locked",
    "database table is locked",
    "disk I/O error",
    "unable to open database file",
    "database or disk is full",
    "database disk image is malformed",
    "attempt to write a readonly database",
    "SQL statements in progress",
    "interrupted",
];

/// What went wrong in the core, for the log: which error it was, and for the
/// store's which of [`SQLITE_SAYS`], never its text, which may name a file.
pub(super) fn core_error(e: &CoreError) -> String {
    match e {
        CoreError::Storage(text) => SQLITE_SAYS
            .iter()
            .find(|says| text.contains(**says))
            .map_or_else(|| "storage".to_owned(), |says| format!("storage: {says}")),
        CoreError::StorageKey => "storage key".to_owned(),
        CoreError::Rng => "rng".to_owned(),
        CoreError::Internal(what) => format!("internal: {what}"),
        other => other.kind().as_str().to_owned(),
    }
}

impl<T: Transport + 'static, M: Timer + 'static> Node<T, M> {
    /// Erase the core's state of a group that is over, now or, if that
    /// fails, as soon as it can be. Not from inside a store transaction
    /// ([`Erasing::soon`]).
    pub(crate) fn erase_group(&self, group_id: &str) {
        if !self.try_erase(group_id) {
            self.erasing.wake.notify_one();
        }
    }

    /// [`Self::erase_group`] for one no transaction noted, noted first.
    pub(super) fn erase_unnoted_group(&self, group_id: &str) {
        // One that can't be noted is kept in memory if it can't be erased.
        let _ = self.tx(|tx| note(tx, group_id, true));
        self.erase_group(group_id);
    }

    /// One try; whether nothing is left to do for the group. A state still
    /// needed isn't erased, nor noted any more: whatever needs it notes it
    /// again at its end ([`Self::still_needed`]).
    fn try_erase(&self, group_id: &str) -> bool {
        let now = self.now_secs();
        let mut failed = None;
        let done = self.tx(|tx| {
            let over = groups::get(tx, group_id)?.is_none_or(|g| g.status != "active")
                && !self.still_needed(tx, group_id, now)?;
            let still = over
                && match self.erase_in_core(group_id) {
                    // Joined again, and the store doesn't say so yet.
                    Ok(Left::JoinedAgain) => true,
                    Ok(Left::Gone | Left::Here(())) => false,
                    Err(reason) => {
                        failed = Some(reason);
                        true
                    }
                };
            note(tx, group_id, still)?;
            Ok(!still)
        });
        let mut unnoted = lock(&self.erasing.unnoted);
        let done = if let Ok(done) = done {
            unnoted.remove(group_id);
            done
        } else {
            // Kept here, the store having failed: gone or not, a later try
            // tells.
            unnoted.insert(group_id.to_owned());
            failed.get_or_insert_with(|| "the node's store".to_owned());
            false
        };
        drop(unnoted);
        if let Some(reason) = failed {
            let group = crate::log::hid_str(Some(group_id));
            tracing::warn!(group = %group, reason, "group_delete_failed");
        }
        done
    }

    /// Whether a group that is over still needs its state: for the leave after
    /// a mismatch, or for the hand-over before that leave. One a crash cut off
    /// waits for nothing: the start ends it ([`Self::finish_mismatches`]).
    fn still_needed(&self, tx: &dyn Tx, group_id: &str, now: i64) -> Result<bool, StorageError> {
        Ok(mismatch_leave::keeps(tx, group_id, now)?
            || self.sas_state.mismatches.held(group_id)
                && kv::get(tx, &crate::groups::mismatch_key(group_id))?.is_some())
    }

    /// Erase the group in the core, in a store transaction of the caller's.
    fn erase_in_core(&self, group_id: &str) -> Result<Left<()>, String> {
        if b64_decode(group_id, "group_id").is_err() {
            return Ok(Left::Gone); // no group has such an id
        }
        self.in_left_group(group_id, |client, group| {
            // `delete` takes the group: another handle on the same state.
            client
                .load_group(group.group_id())?
                .map_or(Ok(()), |g| g.delete(client))
        })
        .map_err(|failure| failure.reason)
    }

    /// Try each group still to erase; whether none is left. The failpoint
    /// `erase.before_core` fails the pass before it reads anything.
    pub(super) fn erase_step(&self) -> bool {
        if self.failpoint("erase", "before_core").is_err() {
            return false;
        }
        let Ok(mut ids) = self.tx(|tx| noted(tx)) else {
            tracing::warn!("groups_to_erase_unknown");
            return false;
        };
        ids.extend(lock(&self.erasing.unnoted).iter().cloned());
        // Each is tried, whatever became of the one before.
        let left = ids.iter().filter(|id| !self.try_erase(id)).count();
        left == 0
    }

    /// Have the timer try what is noted now.
    pub(super) fn erase_soon(&self) {
        self.erasing.wake.notify_one();
    }

    /// Erase what couldn't be erased, the secrets of accepts that didn't end
    /// in a join included ([`super::unstarted`]): at the start, when another
    /// is added, and after a pause that grows while any is left.
    pub(super) async fn erase_timer(&self) {
        let mut pause = self.leave_backoff();
        loop {
            let sleep = async {
                let groups = self.erase_step();
                if self.forget_unstarted() && groups {
                    pause.reset();
                    return std::future::pending().await;
                }
                #[allow(clippy::cast_precision_loss)] // unix seconds
                let at = self.now_secs() as f64 + pause.next_delay();
                self.timer.sleep_until(unix(at)).await;
            };
            tokio::select! {
                biased;
                () = sleep => {}
                () = self.erasing.wake.notified() => {}
            }
        }
    }

    /// The groups still to erase, for an undo that outlives the borrow of the
    /// node ([`crate::after_commit::on_rollback`]).
    pub(super) fn erasing(&self) -> Arc<Erasing> {
        Arc::clone(&self.erasing)
    }
}

#[cfg(test)]
mod tests;
