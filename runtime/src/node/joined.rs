//! A group the core joined, recorded on the node (the joiner's side,
//! `runtime/src/welcome.rs`): the join's end ([`InTx::join_over`]) and a
//! joined Welcome whose bookkeeping failed (`_joined_out_of_sync`), whose
//! group is recorded out of sync so the human sees it and can leave it.

use std::sync::PoisonError;

use agentconnect_core::encoding::b64_decode;

use super::Node;
use super::apply::run_to_end;
use super::groups::GroupsHost;
use super::inbound::storage;
use super::joiner::NodeJoiner;
use super::tx::InTx;
use crate::groups::GroupError;
use crate::groups::rejoin::rejoined_unread;
use crate::inbound::Failure;
use crate::platform::{Timer, Transport};
use crate::pyjson::Json;
use crate::store::membership::{MEMBERS_UNTOLD, Unconfirmed};
use crate::store::{self, groups, invites};
use crate::welcome::{self, Joined};

/// Why a joined Welcome's group is out of sync.
const WELCOME_FAILED: &str = "welcome_failed";

impl<T: Transport + 'static, M: Timer + 'static> InTx<'_, T, M> {
    /// The join through `invite_id` is over, into `group_id`
    /// (`finish_join(..., "joined", group_id)`), and its secret is deleted
    /// once the transaction commits (SPEC §6.3: the invite secret goes once
    /// the join succeeded); nothing of it if it rolls back.
    ///
    /// # Errors
    ///
    /// The store's.
    pub(super) fn join_over(&self, invite_id: &str, group_id: &str) -> Result<(), Failure> {
        self.stored(|tx| invites::finish_join(tx, invite_id, "joined", Some(group_id)))?;
        self.forget_secret_later(&format!("join/{invite_id}"));
        Ok(())
    }
}

impl<T: Transport + 'static, M: Timer + 'static> Node<T, M> {
    /// What the core holds of `gid`: its name and purpose, empty when its
    /// metadata can't be read, and its epoch, `None` when that can't.
    ///
    /// # Errors
    ///
    /// The core's database couldn't work: what it holds isn't known, and
    /// recording the group empty would stand.
    fn core_joined(&self, gid: &[u8]) -> Result<(String, String, Option<i64>), Failure> {
        let Some(databases) = self.databases() else {
            return Ok((String::new(), String::new(), None));
        };
        let outages = databases.core_faults().outages();
        let client = databases
            .client()
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let loaded = client.load_group(gid);
        if databases.core_faults().outages() > outages {
            return Err(storage("the core's database can't work"));
        }
        let Ok(Some(group)) = loaded else {
            return Ok((String::new(), String::new(), None));
        };
        let epoch = Some(i64::try_from(group.epoch()).unwrap_or(i64::MAX));
        Ok(match group.meta() {
            Ok(meta) => (meta.name, meta.purpose, epoch),
            Err(_) => (String::new(), String::new(), epoch),
        })
    }

    /// Whether the core is in `group_id` by re-sync, and nobody confirmed the
    /// group since. It counts as that too if the core can't say.
    ///
    /// # Errors
    ///
    /// The core's database couldn't work.
    fn core_came_back(&self, group_id: &str) -> Result<bool, Failure> {
        let gid = b64_decode(group_id, "group_id").map_err(|_| storage("group_id"))?;
        let Some(databases) = self.databases() else {
            return Ok(true);
        };
        let outages = databases.core_faults().outages();
        let client = databases
            .client()
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let back = match client.load_group(&gid) {
            Ok(Some(group)) => !matches!(group.unconfirmed(&client), Ok(None)),
            Ok(None) => false,
            Err(_) => true,
        };
        if databases.core_faults().outages() > outages {
            return Err(storage("the core's database can't work"));
        }
        Ok(back)
    }

    /// The group's view as `_refresh` takes it (members, roles, policy, the
    /// floor row, the creator): a refresh that fails leaves nothing of
    /// itself, and the group stays recorded.
    ///
    /// # Errors
    ///
    /// A database couldn't work: recorded without its policy, the group would
    /// have the agent act on messages that it should only see.
    fn refresh_joined(t: &InTx<'_, T, M>, group_id: &str) -> Result<(), Failure> {
        let outages = t.node.outages();
        let refreshed = t.step(|| super::groups::refresh_view_in(t, group_id));
        if let Err(failure) = refreshed {
            if t.node.outages() > outages {
                return Err(failure);
            }
            tracing::info!(
                group = %crate::log::hid_str(Some(group_id)),
                "joined_refresh_failed"
            );
        }
        Ok(())
    }

    /// The core joined `group_id` through a Welcome whose bookkeeping never
    /// succeeded (`_joined_out_of_sync`), in the failure's transaction. A
    /// group the store doesn't hold is recorded out of sync from what the
    /// core holds of it, its members, roles and policy as far as they can
    /// be read, and the human hears `out_of_sync`; one it holds is marked
    /// out of sync, and is active again if it had ended: this instance is a
    /// member, and the human can leave it. Nobody counts as verified in it, as
    /// after any rejoin, and the comparisons of short codes from before are
    /// over. The join through `invite_id`, if any, is over.
    ///
    /// If it came back by re-sync, the group isn't confirmed either, and what
    /// was last confirmed is kept, its members too. One that ended meanwhile
    /// stays ended, as it does when the return is recorded.
    ///
    /// # Errors
    ///
    /// The store's, or an event's.
    pub(super) fn joined_out_of_sync(
        &self,
        t: &InTx<'_, T, M>,
        group_id: &str,
        invite_id: Option<&str>,
    ) -> Result<(), Failure> {
        let mut back = false;
        if let Some(group) = t.stored(|tx| groups::get(tx, group_id))? {
            // Only a join has an invite.
            back = invite_id.is_none() && self.core_came_back(group_id)?;
            if group.status != "active" {
                if back {
                    return Ok(());
                }
                let host = GroupsHost::new(t);
                run_to_end(rejoined_unread(&host, group_id))
                    .unwrap_or_else(|| Err(GroupError::Failed("suspended".into())))
                    .map_err(|e| host.failure(group_id, e))?;
            }
            if back {
                let gid = b64_decode(group_id, "group_id").map_err(|_| storage("group_id"))?;
                let older = NodeJoiner::new(self)?.opened_before_return(&gid)?;
                let before = t.stored(|tx| store::membership::unconfirmed(tx, group_id))?;
                let unconfirmed = Unconfirmed::returned(before, t.now_secs(), older);
                t.stored(|tx| {
                    store::admissions::keep_confirmed(tx, group_id)?;
                    store::membership::set_unconfirmed(tx, group_id, &unconfirmed)?;
                    store::membership::unverify(tx, group_id)
                })?;
            } else {
                let now = t.now_secs();
                t.stored(|tx| {
                    // Whoever invited it is trusted for that, whatever it came
                    // back to before.
                    if invite_id.is_some() {
                        store::membership::clear_unconfirmed(tx, group_id, now)?;
                    }
                    store::admissions::forget(tx, group_id)
                })?;
                // Who is in it now, none of them confirmed.
                Self::refresh_joined(t, group_id)?;
            }
            Node::mark_out_of_sync(t, group_id, WELCOME_FAILED, None, Vec::new())?;
            self.with_runs(t, Some(group_id), |h, runs| {
                crate::sas::run::on_joined_again(h, runs, group_id, false)
            })?;
        } else {
            let gid = b64_decode(group_id, "group_id").map_err(|_| storage("group_id"))?;
            let (name, purpose, epoch) = self.core_joined(&gid)?;
            let joined = Joined {
                group_id,
                name: &name,
                purpose: &purpose,
                // 0 if it can't be read (`_core_epoch`).
                epoch: epoch.unwrap_or(0),
            };
            let now = t.now_secs();
            t.stored(|tx| {
                welcome::add_joined_group(
                    tx,
                    &joined,
                    &self.default_adapter,
                    now,
                    Some(WELCOME_FAILED),
                )
            })?;
            Self::refresh_joined(t, group_id)?;
            let data = Json::Object(vec![(
                "reason".to_owned(),
                Json::String(WELCOME_FAILED.to_owned()),
            )]);
            t.emit(Some(group_id), "out_of_sync", None, &data)?;
        }
        if !back {
            // After a return they are still the ones that the human knows.
            t.stored(|tx| store::kv::set(tx, &format!("{MEMBERS_UNTOLD}/{group_id}"), "1"))?;
        }
        if super::way_back::heard_before_return(t, group_id).is_err() {
            // The core can't say what it has of the group.
            t.stored(|tx| crate::last_heard::forget(tx, group_id))?;
        }
        let others = t.stored(|tx| welcome::other_rejoins(tx, group_id, invite_id))?;
        if !others.is_empty() {
            let gid = b64_decode(group_id, "group_id").map_err(|_| storage("group_id"))?;
            let (_, _, epoch) = self.core_joined(&gid)?;
            // Joined at an unknown epoch, none of them is known to be newer:
            // the highest one refuses them all, for good (the note only goes
            // up). The human can still accept a new rejoin.
            t.stored(|tx| welcome::outdate(tx, &others, epoch.unwrap_or(i64::MAX)))?;
        }
        if let Some(invite_id) = invite_id {
            t.join_over(invite_id, group_id)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests;
