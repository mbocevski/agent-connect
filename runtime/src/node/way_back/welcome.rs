//! The Welcome that lets this instance back into a group that it asked
//! (ADR-014): joined through the core, and recorded once, as a rejoin is.
//!
//! What was recorded of the group before goes, as in a rejoin. Two things
//! stay: the agent's queued messages, which go out sealed anew, and who let
//! whom in, which says later whose word confirms the group.

use std::collections::BTreeSet;

use agentconnect_core::Error as CoreError;
use agentconnect_core::encoding::{b64, b64_decode};
use agentconnect_core::policy::Role;
use serde_json::{Value, json};

use super::Node;
use crate::emit::{Scope, Step};
use crate::envelope;
use crate::groups::PolicyHost as _;
use crate::inbound::{Failure, Kind};
use crate::journal;
use crate::json_object;
use crate::last_heard;
use crate::node::groups::GroupsHost;
use crate::node::inbound::stopped;
use crate::node::joiner::{NodeJoinTx, NodeJoiner};
use crate::node::tx::InTx;
use crate::platform::{SqlValue, StorageError, Timer, Transport, Tx};
use crate::receive::gap;
use crate::store::membership::Unconfirmed;
use crate::store::{admissions, groups, inbox, membership, resyncs};
use crate::welcome::{
    GroupMeta, JoinTx as _, JoinerHost as _, LOST_BEFORE, other_rejoins, outdate,
};

fn failing(kind: Kind, reason: &str) -> Failure {
    Failure {
        kind,
        group_id: None,
        reason: reason.to_owned(),
    }
}

impl<T: Transport + 'static, M: Timer + 'static> Node<T, M> {
    /// Join by the Welcome `wrapped` in `env` if it answers a request of this
    /// instance's; the group it is back in. `None` if it doesn't, or if the
    /// core refuses it: the request can still be answered.
    ///
    /// Only the group that the envelope names is tried. Frames wait in the
    /// line of that one, so a Welcome under another name would pass them.
    ///
    /// # Errors
    ///
    /// The store's or the core's: the Welcome waits, unacked.
    pub(in crate::node) fn welcome_back(
        &self,
        env: &Value,
        wrapped: &[u8],
    ) -> Result<Option<String>, Failure> {
        let group_id = env["group_id"].as_str().unwrap_or_default();
        // One that doesn't decode has no request either.
        let gid = b64_decode(group_id, "group_id").unwrap_or_default();
        if self.tx(|tx| resyncs::get(tx, group_id))?.is_none() {
            return Ok(None);
        }
        let joiner = NodeJoiner::new(self)?;
        joiner
            .failpoint("welcome.before_core")
            .map_err(|e| hit(&e))?;
        let mut env = env.clone();
        // Kept with the entry, so that a return finished after a crash tells
        // of it.
        let lost = joiner.lost_by_join(group_id, &env)?;
        if let Some(fields) = env.as_object_mut() {
            fields.remove(LOST_BEFORE);
            fields.extend(lost.map(|lost| (LOST_BEFORE.to_owned(), lost)));
        }
        let key = envelope::journal_key(&envelope::inbox_sender(&env), &envelope::msg_id(&env));
        let databases = self.databases().ok_or_else(stopped)?;
        // In one transaction, so that the group can't end in between: the core
        // would hold one again that this instance has left.
        let back = self.tx(|tx| {
            if !groups::get(tx, group_id)?.is_some_and(|g| super::fell_out(&g)) {
                return Ok(Err(CoreError::NotMember));
            }
            let client = databases
                .client()
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let context = journal::return_context(&env);
            Ok(client
                .join_resynced(&gid, wrapped, &key, &context)
                .map(drop))
        })?;
        match back {
            Ok(()) => {}
            Err(CoreError::WelcomeAuth | CoreError::NotMember) => return Ok(None),
            Err(e) => {
                let why = e.kind().as_str();
                if why == "transient" {
                    return Err(failing(Kind::Transient, "AgentConnectError"));
                }
                tracing::warn!(error = why, "resync_welcome_refused");
                return Ok(None);
            }
        }
        joiner
            .failpoint("welcome.after_core")
            .map_err(|e| hit(&e))?;
        let sender = envelope::inbox_sender(&env);
        self.finish_return(&env, &gid, &sender).map(Some)
    }

    /// Record a return that the core journalled, once, consume its entry and
    /// ack it; also from the journal's replay after a crash.
    ///
    /// # Errors
    ///
    /// The store's, the core's or an event's: the entry stays pending, to be
    /// finished again.
    pub(in crate::node) fn finish_return(
        &self,
        env: &Value,
        gid: &[u8],
        sender: &str,
    ) -> Result<String, Failure> {
        let joiner = NodeJoiner::new(self)?;
        let msg_id = envelope::msg_id(env);
        let group_id = b64(gid);
        self.return_once(&joiner, env, gid, (sender, &msg_id))?;
        joiner.journal_consume(&envelope::journal_key(sender, &msg_id))?;
        joiner
            .failpoint("welcome.after_consume")
            .map_err(|e| hit(&e))?;
        self.wake_outbox();
        joiner.ack(&msg_id);
        joiner.pulse();
        tracing::info!(group = %crate::log::hid_str(Some(&group_id)), "resync_joined");
        Ok(group_id)
    }

    /// What a return changes, in one transaction, unless its Welcome is
    /// recorded already.
    fn return_once(
        &self,
        joiner: &NodeJoiner<'_, T, M>,
        env: &Value,
        gid: &[u8],
        (sender, msg_id): (&str, &str),
    ) -> Result<(), Failure> {
        let core = |e: CoreError| failing(Kind::Transient, e.kind().as_str());
        let group_id = b64(gid);
        let group_id = group_id.as_str();
        let scope = Scope::new(sender, msg_id, Step::Apply);
        self.transact(Some(&scope), |t| {
            if t.stored(|tx| inbox::state(tx, sender, msg_id))?.is_some() {
                return Ok(());
            }
            let ended = |g: crate::store::GroupRow| g.status != "active";
            if t.stored(|tx| groups::get(tx, group_id))?.is_none_or(ended) {
                // It ended after the core joined: nothing brings it back.
                let id = Some(group_id);
                return t.stored(|tx| {
                    inbox::record(
                        tx,
                        sender,
                        msg_id,
                        id,
                        "dropped",
                        self.now_secs(),
                        None,
                        None,
                    )
                });
            }
            let join = NodeJoinTx { t };
            let meta: GroupMeta = joiner.group_meta(gid).map_err(core)?;
            let epoch = joiner.group_epoch(gid).map_err(core)?;
            let me = self.me();
            let now = self.now_secs();
            // Recorded after this, a change of the old membership would end
            // the new one.
            let key = envelope::journal_key(sender, msg_id);
            let replaced = joiner.replaced_by_join(gid, &key)?;
            let older = joiner.opened_before_join(gid, &key, true)?;
            let before = t.stored(|tx| membership::unconfirmed(tx, group_id))?;
            let unconfirmed = Unconfirmed::returned(before, now, older);
            let closing = t.stored(|tx| super::told::open_invites(tx, group_id))?;
            t.stored(|tx| {
                for (sender, id) in &replaced {
                    inbox::record(tx, sender, id, Some(group_id), "dropped", now, None, None)?;
                }
                admissions::keep_confirmed(tx, group_id)?;
                membership::set_unconfirmed(tx, group_id, &unconfirmed)
            })?;
            join.returned(group_id, &meta)?;
            t.stored(|tx| {
                let others = other_rejoins(tx, group_id, None)?;
                outdate(tx, &others, epoch)
            })?;
            join.refresh(group_id)?;
            heard_before_return(t, group_id)?;
            t.stored(|tx| {
                if !is_named(tx, group_id, &me)? {
                    membership::set_display_name(tx, group_id, &me, &self.display_name)?;
                }
                inbox::record(tx, sender, msg_id, Some(group_id), "done", now, None, None)?;
                crate::node::outage::note_rejoin(tx, group_id, epoch)
            })?;
            self.outage.rejoins_changed();
            // What was sent meanwhile is lost, whether the relay said so or
            // not. The cause is that of the relay's own notice, so that the
            // human is told once.
            let since = json!({"epoch": epoch});
            let lost = env.get(LOST_BEFORE).unwrap_or(&since);
            let cause = format!("application_gap/{group_id}/{epoch}");
            t.emit(Some(group_id), "application_gap", Some(&cause), &gap(lost))?;
            t.stored(|tx| crate::node::outage::rejoin_loss_told(tx, group_id))?;
            // SPEC 9.5: whoever joins starts stale, and beacons from now on.
            join.wake_freshness_later();
            join.send_capabilities(group_id)?;
            join.send_card(group_id, &["*"])?;
            t.joined_name(group_id, true)?;
            // The commit that takes it out of the group needs no new key.
            if !join.leave_again(group_id)? {
                renew_key(t, group_id)?;
            }
            let view = super::confirm::unsettled(t, group_id, &BTreeSet::new())?;
            // A pair needs nobody else.
            super::confirm::settle(t, group_id)?;
            super::told::returned(
                t,
                group_id,
                view.as_ref(),
                &closing,
                unconfirmed.distrusted.as_deref(),
            )?;
            t.failpoints("welcome")
        })
    }
}

/// What this instance knows of who was last heard in `group_id`, now that it is
/// in it once more and its members were read: after a return, what it heard up to
/// the last confirmed epoch; if the core can't tell what that was, nothing.
///
/// # Errors
///
/// The store's, or the core's.
pub(in crate::node) fn heard_before_return<T: Transport + 'static, M: Timer + 'static>(
    t: &InTx<'_, T, M>,
    group_id: &str,
) -> Result<(), Failure> {
    let host = GroupsHost::new(t);
    let (epoch, returned) = host
        .with_group(group_id, |g, c| Ok((g.epoch(), g.unconfirmed(c)?)))
        .map_err(|e| host.failure(group_id, e))?;
    t.stored(|tx| match returned {
        Some(last) => last_heard::returned(tx, group_id, Some(last.epoch), last.returned_at),
        None => last_heard::returned(tx, group_id, None, epoch),
    })
}

/// Queue a commit of this instance's own, so that it needn't keep the key of
/// the leaf it came back with. The owner's would void the votes of a
/// succession: it keeps the key until its next commit.
fn renew_key<T: Transport + 'static, M: Timer + 'static>(
    t: &InTx<'_, T, M>,
    group_id: &str,
) -> Result<(), Failure> {
    let host = GroupsHost::new(t);
    let me = t.node.me();
    let voids_votes = host.active_or_applying(group_id, |group, _| {
        let policy = group.policy()?;
        Ok(policy.role_of(&me) == Role::Owner && policy.succession.is_some())
    });
    let queued = voids_votes.and_then(|voids| match voids {
        Some(false) => {
            let update = json_object! {"intent": json_object! {"type": "update"}};
            host.enqueue_commit(group_id, &update)
        }
        _ => Ok(()),
    });
    queued.map_err(|e| host.failure(group_id, e))
}

/// Whether this instance has a name in the group.
fn is_named(tx: &dyn Tx, group_id: &str, me: &str) -> Result<bool, StorageError> {
    let sql = "SELECT 1 FROM members WHERE group_id = ? AND identity = ? AND display_name != ''";
    let of = [group_id, me].map(|s| SqlValue::Text(s.to_owned()));
    Ok(!tx.query(sql, &of)?.is_empty())
}

fn hit(e: &crate::platform::FailpointError) -> Failure {
    failing(Kind::Transient, &e.to_string())
}
