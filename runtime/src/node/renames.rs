//! Emitting `member_renamed` on the node: immediately on the first rename in
//! an hour, and once at the end of the hour for any further changes in it.

use super::tx::InTx;
use crate::inbound::Failure;
use crate::names::{identity_short_id, sender_state_for};
use crate::platform::{StorageError, Timer, Transport, Tx};
use crate::pyjson::Json;
use crate::store::members;
use crate::store::names::{self, RenameStep};

fn event_data(
    tx: &dyn Tx,
    group_id: &str,
    identity: &str,
    me: &str,
    from: Option<String>,
    to: Option<String>,
    changes: i64,
) -> Result<Json, StorageError> {
    let member = members::of(tx, group_id)?
        .into_iter()
        .find(|m| m.identity == identity);
    let verified = member.as_ref().is_some_and(|m| m.verified);
    let (trust, anchor) = super::decide::trust_of(tx, group_id, identity, verified)?;
    let nv = names::view(tx, group_id, identity, me, to.as_deref(), verified)?;
    let state = sender_state_for(
        verified,
        None,
        &trust,
        anchor.as_deref(),
        to.as_deref(),
        nv.name_when_verified.as_deref(),
        nv.verified_name_recorded,
    );
    let short_id = identity_short_id(identity).unwrap_or_default();
    let opt = |s: Option<String>| s.map_or(Json::Null, Json::String);
    let mut fields = vec![
        ("identity".to_owned(), Json::String(identity.to_owned())),
        ("short_id".to_owned(), Json::String(short_id)),
        ("from".to_owned(), opt(from)),
        ("to".to_owned(), opt(to)),
        ("verified".to_owned(), Json::Bool(verified)),
        ("state".to_owned(), Json::String(state)),
        ("changes".to_owned(), Json::Number(changes.into())),
    ];
    if let Some(was) = nv.name_when_verified {
        fields.push(("name_when_verified".to_owned(), Json::String(was)));
    }
    if !nv.verified_name_recorded {
        fields.push(("verified_name_recorded".to_owned(), Json::Bool(false)));
    }
    Ok(Json::Object(fields))
}

/// Record a peer display-name update in `t` and emit `member_renamed` (or arm
/// the group timer when suppressed within the 1-hour window).
pub(super) fn after_name_change<T: Transport + 'static, M: Timer + 'static>(
    t: &InTx<'_, T, M>,
    group_id: &str,
    identity: &str,
    old: Option<&str>,
    new: Option<&str>,
    cause: &str,
) -> Result<(), Failure> {
    let me = t.node.me();
    let now = t.now_secs();
    let step =
        t.stored(
            |tx| match names::note_peer_name(tx, group_id, identity, &me, old, new, now)? {
                RenameStep::None => Ok(None),
                RenameStep::Deferred(due_at) => Ok(Some(Err(due_at))),
                RenameStep::Emit { from, to, changes } => {
                    let data = event_data(tx, group_id, identity, &me, from, to, changes)?;
                    Ok(Some(Ok(data)))
                }
            },
        )?;
    match step {
        None => Ok(()),
        Some(Err(_due_at)) => {
            t.node.wake_groups();
            Ok(())
        }
        Some(Ok(data)) => t.emit(Some(group_id), "member_renamed", Some(cause), &data),
    }
}

/// Settle deferred `member_renamed` summaries in `group_id` that are due now,
/// answering the earliest timestamp still waiting.
pub(super) fn step_due<T: Transport + 'static, M: Timer + 'static>(
    t: &InTx<'_, T, M>,
    group_id: &str,
) -> Result<Option<i64>, Failure> {
    let me = t.node.me();
    let now = t.now_secs();
    let (settled, next_due) = t.stored(|tx| {
        let (due, next_due) = names::take_due(tx, group_id, &me, now)?;
        let mut events = Vec::with_capacity(due.len());
        for d in due {
            let cause = format!("window:{}:{}", d.identity, d.due_at);
            let data = event_data(tx, group_id, &d.identity, &me, d.from, d.to, d.changes)?;
            events.push((cause, data));
        }
        Ok((events, next_due))
    })?;
    for (cause, data) in settled {
        t.emit(Some(group_id), "member_renamed", Some(&cause), &data)?;
    }
    Ok(next_due)
}
