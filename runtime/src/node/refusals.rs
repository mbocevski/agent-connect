//! What the relay's refusal of a group's send or registration does to the
//! group (`Engine.on_group_refused`, `Engine.on_group_create_refused`,
//! `Engine.mark_out_of_sync`), for the hosts that send to the relay: the
//! outbox's app, commit and frame rows.
//!
//! - **A refused send** (`on_group_refused`): `unknown_group`, the relay
//!   doesn't hold the group (it deleted it after the idle period, or never
//!   registered it), so it goes out of sync and the human hears of it;
//!   nothing re-creates it. `not_member`, the relay's group doesn't have
//!   this instance though the MLS group does: the human hears of it, once
//!   per epoch, and the group stays as it is. Any other code changes
//!   nothing. A group that is gone, not active or already out of sync is
//!   left alone.
//! - **A refused registration** (`on_group_create_refused`): the group
//!   exists only here, so it goes out of sync with reason `not_created` and
//!   the relay's code. A rule's knock whose group the relay refused for its
//!   quota counts as a rule's cap reached (`relay_quota_reached`).
//!
//! Each runs in one transaction of its own: the group's row and the events
//! go together, or not at all. None is a scope for the events' ids: a group
//! can be refused again after a rejoin, and that is another event.
//! `runtime-group-refusals.json` pins them.

use super::Node;
use super::api::hosts::ApiHost;
use super::tx::InTx;
use crate::inbound::Failure;
use crate::platform::{StorageError, Timer, Transport, Tx};
use crate::pyjson::Json;
use crate::store::{groups, knocks, membership};

/// The row of `group_id`, out of sync for `reason`.
fn set_out_of_sync(tx: &mut dyn Tx, group_id: &str, reason: &str) -> Result<(), StorageError> {
    membership::update(
        tx,
        group_id,
        &[
            ("out_of_sync", Json::Bool(true)),
            ("out_of_sync_reason", Json::String(reason.to_owned())),
        ],
    )
}

impl<T: Transport + 'static, M: Timer + 'static> Node<T, M> {
    /// Mark `group_id` out of sync for `reason` (`mark_out_of_sync`): its
    /// row, then the `out_of_sync` event with the reason, `data` after it,
    /// and `cause`.
    ///
    /// # Errors
    ///
    /// The store's.
    pub(super) fn mark_out_of_sync(
        t: &InTx<'_, T, M>,
        group_id: &str,
        reason: &str,
        cause: Option<&str>,
        data: Vec<(String, Json)>,
    ) -> Result<(), Failure> {
        t.stored(|tx| set_out_of_sync(tx, group_id, reason))?;
        t.stored(|tx| crate::store::outbox::end_refused(tx, group_id, None))?;
        // Messages that waited for a commit fail now.
        t.wake_outbox();
        t.node.wake_asking(group_id);
        let mut fields = vec![("reason".to_owned(), Json::String(reason.to_owned()))];
        fields.extend(data);
        t.emit(Some(group_id), "out_of_sync", cause, &Json::Object(fields))
    }

    /// [`Self::mark_out_of_sync`] in a transaction of its own, for the hosts
    /// that mark a group outside one (the receive path's, the frames' and
    /// the commits'). The relay brings most of these about, as often as it
    /// likes and in any order, so a group is told out of sync once until it is
    /// rejoined: one that is already only takes the new reason. Without a
    /// `cause` the event gets an id of this node's own, not one from `data`,
    /// which the relay chose; only a random source that fails leaves that one.
    ///
    /// # Errors
    ///
    /// The store's.
    pub(super) fn out_of_sync(
        &self,
        group_id: &str,
        reason: &str,
        cause: Option<&str>,
        data: Vec<(String, Json)>,
    ) -> Result<(), Failure> {
        self.transact(None, |t| {
            let group = t.stored(|tx| groups::get(tx, group_id))?;
            if group.is_some_and(|g| g.out_of_sync) {
                return t.stored(|tx| set_out_of_sync(tx, group_id, reason));
            }
            let own = self.try_new_msg_id().map(|id| format!("{reason}/{id}"));
            Self::mark_out_of_sync(t, group_id, reason, cause.or(own.as_deref()), data)
        })
    }

    /// The relay refused a send to `group_id` with `code`
    /// (`on_group_refused`; the module's docs).
    ///
    /// # Errors
    ///
    /// The store's.
    pub(super) fn on_group_refused(&self, group_id: &str, code: &str) -> Result<(), Failure> {
        self.transact(None, |t| {
            let Some(group) = t.stored(|tx| groups::get(tx, group_id))? else {
                return Ok(());
            };
            if group.status != "active" || group.out_of_sync {
                return Ok(());
            }
            let hid = crate::log::hid_str(Some(group_id));
            match code {
                "unknown_group" => {
                    tracing::warn!(group = %hid, "group_unknown_at_relay");
                    Self::mark_out_of_sync(t, group_id, "unknown_group", None, Vec::new())
                }
                "not_member" => {
                    tracing::warn!(group = %hid, "not_member_at_relay");
                    let cause = format!("not_member/{group_id}/{}", group.epoch);
                    let data = Json::Object(vec![(
                        "reason".to_owned(),
                        Json::String("not_member".to_owned()),
                    )]);
                    t.emit(Some(group_id), "relay_misbehaviour", Some(&cause), &data)
                }
                _ => Ok(()),
            }
        })
    }

    /// The relay refused to register `group_id`, a group this instance
    /// created, with `code` (`on_group_create_refused`; the module's docs).
    ///
    /// # Errors
    ///
    /// The store's.
    pub(super) fn on_group_create_refused(
        &self,
        group_id: &str,
        code: &str,
    ) -> Result<(), Failure> {
        self.transact(None, |t| {
            let Some(group) = t.stored(|tx| groups::get(tx, group_id))? else {
                return Ok(());
            };
            if group.out_of_sync {
                return Ok(());
            }
            tracing::warn!(group = %crate::log::hid_str(Some(group_id)), code, "group_not_created");
            let request = t.stored(|tx| knocks::for_group(tx, group_id))?;
            if code == "quota_exceeded"
                && let Some(rule) = request.and_then(|r| r.rule)
            {
                crate::rules::revoke::relay_quota_reached(&ApiHost::new(t), &rule)
                    .map_err(|e| Failure::of_storage(&e))?;
            }
            let data = vec![("code".to_owned(), Json::String(code.to_owned()))];
            Self::mark_out_of_sync(t, group_id, "not_created", None, data)
        })
    }
}

#[cfg(test)]
mod tests;
