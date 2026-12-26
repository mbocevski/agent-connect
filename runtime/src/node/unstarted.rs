//! The secret of an invite accepted here that no join holds yet (SPEC §6.3).
//!
//! Accepting an invite keeps its whole link in the keystore, then adds the
//! join. The keystore and the store share no transaction, so the invite is
//! noted first ([`KEY`]), and the transaction that adds its join takes the note
//! back. A note that is still there, after a crash or an accept that failed, is
//! a secret to delete: [`Node::erase_timer`] does it at the start, and tries
//! again while the keystore fails.

use super::{Node, erase};
use crate::groups::GroupError;
use crate::platform::{KeyStoreError, StorageError, Timer, Transport, Tx};
use crate::store::invites;

/// The `kv` key of the invites noted, a list of their ids.
const KEY: &str = "joins_unstarted";

/// Note the invite, before its secret is kept, or take the note back.
///
/// # Errors
///
/// The store's.
pub(super) fn note(tx: &mut dyn Tx, invite_id: &str, still: bool) -> Result<(), StorageError> {
    erase::note_in(tx, KEY, invite_id, still)
}

impl<T: Transport + 'static, M: Timer + 'static> Node<T, M> {
    /// Note the invite as being accepted.
    ///
    /// # Errors
    ///
    /// The store's: no secret may be kept without the note.
    pub(super) fn note_unstarted(&self, invite_id: &str) -> Result<(), GroupError> {
        self.stored(|tx| note(tx, invite_id, true))
    }

    /// Delete the secret of each noted invite that has no pending join; whether
    /// none is left. An invite accepted again while its join was pending
    /// keeps its secret: that join needs it.
    ///
    /// Under the join secrets' lock: an accept that is between its note and
    /// its join is waited for.
    pub(super) fn forget_unstarted(&self) -> bool {
        let _sweeping = self.sweeping_join_secrets();
        let Ok(ids) = self.tx(|tx| erase::noted_in(tx, KEY)) else {
            tracing::warn!("joins_unstarted_unknown");
            return false;
        };
        // Each is tried, whatever became of the one before.
        ids.iter().filter(|id| !self.forget_one(id)).count() == 0
    }

    fn forget_one(&self, invite_id: &str) -> bool {
        let pending = self.tx(|tx| invites::join_status(tx, invite_id));
        let gone = match pending {
            Ok(Some((status, _))) if status == "pending" => true,
            Ok(_) => match self.keys().delete(&format!("join/{invite_id}")) {
                // No secret can be kept under a name the keystore refuses.
                Ok(_) | Err(KeyStoreError::Name) => true,
                // Asked again: the note stays until it is.
                Err(KeyStoreError::Unwritten) => {
                    tracing::info!("unstarted_secret_not_deleted_yet");
                    false
                }
                Err(KeyStoreError::Backend(_)) => {
                    // Never the invite: it says which join it was.
                    tracing::warn!(error = "KeyStoreError", "unstarted_secret_not_deleted");
                    false
                }
            },
            Err(_) => false,
        };
        gone && self.tx(|tx| note(tx, invite_id, false)).is_ok()
    }
}

#[cfg(test)]
mod tests;
