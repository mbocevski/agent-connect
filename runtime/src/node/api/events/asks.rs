//! What waits for the person's own answer now, for the human's handle in a
//! browser (ADR-011 §7). It is read from what the store keeps until they
//! answer, not from the events: a member that causes more notices than a page
//! holds, or than retention keeps, hides none of it.
//!
//! An entry names the kind, the group, the identity and the time, never a
//! name or a text that somebody else chose.

use crate::platform::{StorageError, Tx};
use crate::pyjson::Json;
use crate::sas::HELD_TTL_SECS;
use crate::store::{events, sas};

/// The most entries one answer has. An owner's request comes before every
/// comparison, so no member's requests push one out.
pub(super) const MOST: usize = 200;

/// `asks` and whether [`MOST`] left some out: the owners who asked everyone
/// to leave, then the members who ask to compare short codes, each oldest
/// first. Reading them marks nothing.
///
/// # Errors
///
/// The store's.
pub(super) fn asks(tx: &dyn Tx, now: i64) -> Result<(Vec<Json>, bool), StorageError> {
    let limit = i64::try_from(MOST + 1).unwrap_or(i64::MAX);
    let mut all: Vec<Json> = events::closes_asked(tx)?
        .into_iter()
        .map(|(group, asked)| {
            // Gone with its event, if retention took that.
            let (by, at) = asked.map_or((None, None), |e| {
                let by = match e.data.get("sender") {
                    Some(Json::String(by)) => Some(by.clone()),
                    _ => None,
                };
                (by, Some(e.at))
            });
            ask("close_requested", group, by, at)
        })
        .collect();
    let compare = sas::asking(tx, now - HELD_TTL_SECS, limit)?;
    all.extend(
        compare
            .into_iter()
            .map(|(group, peer, at)| ask("sas_requested", group, Some(peer), Some(at))),
    );
    let cut = all.len() > MOST;
    all.truncate(MOST);
    Ok((all, cut))
}

fn ask(kind: &str, group: String, identity: Option<String>, at: Option<i64>) -> Json {
    let mut fields = vec![
        ("kind".into(), Json::String(kind.into())),
        ("group_id".into(), Json::String(group)),
    ];
    fields.extend(identity.map(|i| ("identity".into(), Json::String(i))));
    fields.extend(at.map(|at| ("at".into(), Json::Number(at.into()))));
    Json::Object(fields)
}

#[cfg(test)]
mod tests;
