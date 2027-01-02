//! Telling the human that a member changed its name (`member_renamed`): at once,
//! or later if they heard of it within the hour
//! ([`names::RENAME_WINDOW_SECS`], [`names::GROUP_RENAMES`]).

use super::tx::InTx;
use crate::inbound::Failure;
use crate::names::{identity_short_id, sender_state};
use crate::platform::{StorageError, Timer, Transport, Tx};
use crate::pyjson::Json;
use crate::store::members;
use crate::store::names::{self, Rename, RenameStep};

fn event_data(tx: &dyn Tx, group_id: &str, me: &str, rename: Rename) -> Result<Json, StorageError> {
    let identity = rename.identity;
    let verified = members::of(tx, group_id)?
        .iter()
        .any(|m| m.identity == identity && m.verified);
    let (trust, anchor) = super::decide::trust_of(tx, group_id, &identity, verified)?;
    let any = verified || names::any_verified(tx, group_id, &identity)?;
    let view = names::view(tx, group_id, &identity, me, rename.to.as_deref(), any)?;
    let state = sender_state(verified, None, &trust, anchor.as_deref());
    let short_id = identity_short_id(&identity).unwrap_or_default();
    let opt = |s: Option<String>| s.map_or(Json::Null, Json::String);
    let mut fields = vec![
        ("identity".to_owned(), Json::String(identity)),
        ("short_id".to_owned(), Json::String(short_id)),
        ("from".to_owned(), opt(rename.from)),
        ("to".to_owned(), opt(rename.to)),
        ("verified".to_owned(), Json::Bool(verified)),
        ("state".to_owned(), Json::String(state.to_owned())),
        ("changes".to_owned(), Json::Number(rename.changes.into())),
    ];
    if let Some(was) = view.name_when_verified {
        fields.push(("name_when_verified".to_owned(), Json::String(was)));
    }
    if !view.verified_name_recorded {
        fields.push(("verified_name_recorded".to_owned(), Json::Bool(false)));
    }
    Ok(Json::Object(fields))
}

/// A peer's name was `old` and is `new` now: tell the human, or have the group
/// timer do it later.
pub(super) fn after_name_change<T: Transport + 'static, M: Timer + 'static>(
    t: &InTx<'_, T, M>,
    group_id: &str,
    identity: &str,
    old: Option<&str>,
    new: Option<&str>,
    cause: &str,
) -> Result<(), Failure> {
    let (me, now) = (t.node.me(), t.now_secs());
    let of = (group_id, identity, me.as_str());
    match t.stored(|tx| names::note_peer_name(tx, of, old, new, now))? {
        RenameStep::None => Ok(()),
        RenameStep::Later => {
            t.node.wake_groups();
            Ok(())
        }
        RenameStep::Tell(rename) => {
            let data = t.stored(|tx| event_data(tx, group_id, &me, rename))?;
            t.emit(Some(group_id), "member_renamed", Some(cause), &data)
        }
    }
}

/// Tell what waited in `group_id` and is due now; when to look again.
pub(super) fn step_due<T: Transport + 'static, M: Timer + 'static>(
    t: &InTx<'_, T, M>,
    group_id: &str,
) -> Result<Option<i64>, Failure> {
    let (me, now) = (t.node.me(), t.now_secs());
    let (due, next) = t.stored(|tx| names::take_due(tx, group_id, now))?;
    for rename in due {
        let cause = format!("window:{}:{now}", rename.identity);
        let data = t.stored(|tx| event_data(tx, group_id, &me, rename))?;
        t.emit(Some(group_id), "member_renamed", Some(&cause), &data)?;
    }
    Ok(next)
}
