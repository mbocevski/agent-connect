//! Removals are noted in the core before they are queued (ADR-014): one that
//! never lands still tells whom this instance doesn't want to be let back in
//! by, if it falls out of sync later.

use agentconnect_core::encoding::b64_decode;

use super::Databases;
use crate::platform::{StorageError, Tx};
use crate::pyjson::Json;
use crate::store::outbox;

/// Queues the commit in `payload` for `group_id`. Whom it removes is noted
/// first, in the core's own transaction, so a crash or a rollback leaves a
/// note too many and never one too few.
///
/// # Errors
///
/// The store's, or [`StorageError::Backend`] if the note couldn't be kept:
/// nothing is queued then.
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

/// Notes whom `intent` removes; nothing for any other commit, nor for a group
/// that the core doesn't have.
fn note(databases: &Databases, group_id: &str, intent: &Json) -> Result<(), StorageError> {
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
        let members = group.members()?.into_iter();
        let mailboxes: Vec<String> = members
            .filter(|m| m.identity == identity && named(m.instance_id_hex()))
            .map(|m| m.mailbox_id)
            .collect();
        group.note_removal(&client, identity, Some(&mailboxes))
    };
    noted().map_err(|e| StorageError::Backend(format!("removal not noted: {}", e.kind().as_str())))
}

#[cfg(test)]
mod tests;
