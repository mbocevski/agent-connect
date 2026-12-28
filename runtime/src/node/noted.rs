//! Removals are noted in the core before they are queued (ADR-014): one that
//! never lands still tells whom this instance doesn't want to be let back in
//! by, if it falls out of sync later.

use agentconnect_core::encoding::b64_decode;

use super::{Databases, Node};
use crate::json_object;
use crate::platform::{StorageError, Timer, Transport, Tx};
use crate::pyjson::Json;
use crate::store::{kv, outbox};

/// Queues the commit in `payload` for `group_id`. Whom it removes is noted
/// first, in the core's own transaction, so a crash or a rollback leaves a
/// note too many and never one too few.
///
/// # Errors
///
/// The store's, or [`StorageError::Backend`] if the note couldn't be kept:
/// nothing is queued then. Where that must not undo the rest of the
/// transaction, call [`note`] by itself first.
pub(in crate::node) fn enqueue_commit(
    databases: &Databases,
    tx: &mut dyn Tx,
    group_id: &str,
    payload: &Json,
    now: i64,
) -> Result<(), StorageError> {
    if let Some(intent) = payload.get("intent") {
        note(databases, group_id, intent)?;
    }
    outbox::enqueue(tx, "commit", Some(group_id), payload, now).map(drop)
}

/// Set once the removals from before the core kept notes are noted.
const NOTED: &str = "queued_removals_noted";

impl<T: Transport + 'static, M: Timer + 'static> Node<T, M> {
    /// Notes the removals that already waited when the core began to keep
    /// notes, at the first start at which it does. Only once: the row of a
    /// refused removal stays, and by then its note may have ended.
    pub(super) fn note_queued_removals(&self) {
        let Some(databases) = self.databases() else {
            return;
        };
        let keeps = databases
            .client()
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .keeps_removals();
        if !keeps {
            return;
        }
        let done = self.tx(|tx| {
            if kv::get(tx, NOTED)?.is_some() {
                return Ok(());
            }
            for (group_id, payload) in outbox::open_commits(tx)? {
                let Some(intent) = payload.get("intent") else {
                    continue;
                };
                match outbox::succession_from(intent) {
                    // Removes the old owner. The core notes that as it builds
                    // the commit, so only one that is built already is left.
                    Some(old) if payload.get("env").is_some() => {
                        let whole = json_object! {"type": "remove", "identity": old};
                        note(&databases, &group_id, &whole)?;
                    }
                    _ => note(&databases, &group_id, intent)?,
                }
            }
            kv::set(tx, NOTED, "1")
        });
        if let Err(failure) = done {
            // Tried again at the next start.
            tracing::warn!(reason = %failure.reason, "queued_removals_not_noted");
        }
    }
}

/// Notes whom `intent` removes; nothing for any other commit, for a group that
/// the core doesn't have, or while the core keeps no notes.
///
/// # Errors
///
/// [`StorageError::Backend`]: the core couldn't keep the note.
pub(in crate::node) fn note(
    databases: &Databases,
    group_id: &str,
    intent: &Json,
) -> Result<(), StorageError> {
    let text = |key: &str| match intent.get(key) {
        Some(Json::String(value)) => Some(value.as_str()),
        _ => None,
    };
    let instances = match text("type") {
        Some("remove") => None,
        Some("remove_instances") => Some(intent.get("instances")),
        _ => return Ok(()),
    };
    let (Some(identity), Ok(gid)) = (text("identity"), b64_decode(group_id, "group_id")) else {
        return Ok(());
    };
    let client = databases
        .client()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if !client.keeps_removals() {
        return Ok(());
    }
    let noted = || -> agentconnect_core::Result<()> {
        let Some(mut group) = client.load_group(&gid)? else {
            return Ok(());
        };
        let Some(instances) = instances else {
            return group.note_removal(&client, identity, None);
        };
        // The core goes by the mailbox: whoever has the identity's key can
        // make another instance with the same id. The removal takes them all.
        let named = |id: String| match instances {
            Some(Json::Array(ids)) => ids.contains(&Json::String(id)),
            _ => false,
        };
        // Whoever is missing from a false copy is still in the real group.
        let known = group.unconfirmed(&client)?.map(|last| last.roster);
        let known = known.into_iter().flatten().map(|known| known.member);
        let mailboxes: Vec<String> = group
            .members()?
            .into_iter()
            .chain(known)
            .filter(|m| m.identity == identity && named(m.instance_id_hex()))
            .map(|m| m.mailbox_id)
            .collect();
        group.note_removal(&client, identity, Some(&mailboxes))
    };
    noted().map_err(|e| StorageError::Backend(format!("removal not noted: {}", e.kind().as_str())))
}

#[cfg(test)]
pub(in crate::node) mod tests;
