//! Which of a group's adapters a message that triggers is for
//! (`Engine._triggered_adapter`): the one that sent the message it replies
//! to, else the first that answers (`Capabilities.answers`). The others get
//! it as context, so two answering adapters don't both reply.
//!
//! A peer names what it replies to, so what it names only steers within
//! the group's own adapters: a reference counts when this instance's
//! message of that id went out in this group through one of them
//! (`sent_via`). A task update counts only the request that granted the
//! task to its sender (SPEC 9.3), not whichever other message it names.
//! The answer is one of `names`, or none when none of them answers.

use serde_json::{Map, Value};

use crate::policy::task_of;
use crate::send::MAX_REPLY_TO;

/// The `reply_to` entries the runtime reads (`_refs`; SPEC §7.2: at most
/// [`MAX_REPLY_TO`], strings only).
#[must_use]
pub fn refs(inner: &Map<String, Value>) -> Vec<&str> {
    match inner.get("reply_to") {
        Some(Value::Array(refs)) => refs
            .iter()
            .take(MAX_REPLY_TO)
            .filter_map(Value::as_str)
            .collect(),
        _ => Vec::new(),
    }
}

/// Which of `names` (the group's adapters, in order: `adapter_names`) the
/// message `inner` from `sender` triggers (`_triggered_adapter`).
///
/// - `answers` says whether an adapter's agent answers.
/// - `granting` is the store's `granting_request(refs, sender, task)`.
/// - `sent_via` is the store's `sent_via` for a message id of the group.
///
/// # Errors
///
/// The store's, from `granting` or `sent_via`.
pub fn triggered_adapter<E>(
    names: &[String],
    answers: impl Fn(&str) -> bool,
    inner: &Map<String, Value>,
    sender: &str,
    granting: impl FnOnce(&[&str], &str, &str) -> Result<Option<String>, E>,
    mut sent_via: impl FnMut(&str) -> Result<Option<String>, E>,
) -> Result<Option<String>, E> {
    let mut refs: Vec<String> = refs(inner).into_iter().map(str::to_owned).collect();
    if let Some(task) = task_of(inner) {
        // A task update is for the adapter whose request granted it.
        let given: Vec<&str> = refs.iter().map(String::as_str).collect();
        refs = granting(&given, sender, task)?.into_iter().collect();
    }
    for msg_id in &refs {
        if let Some(via) = sent_via(msg_id)?
            && names.contains(&via)
        {
            return Ok(Some(via));
        }
    }
    Ok(names.iter().find(|n| answers(n)).cloned())
}
