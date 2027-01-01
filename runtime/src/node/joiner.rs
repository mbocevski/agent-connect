//! The joiner's side on the node ([`crate::welcome`]): a Welcome for one of
//! this instance's pending joins joined through the core client, its group
//! recorded in the daemon database, and the frames parked for it released
//! to follow it.
//!
//! A join's bookkeeping runs in one node transaction, as `_apply` runs
//! it: a Welcome that rejoins a group the store still holds forgets the
//! old membership and tells the human what changed (the groups' rejoin),
//! and the SAS runs it ended are put back if the transaction rolls back.
//! The capabilities and the Agent Card are queued in that transaction, so a
//! join that rolls back sends neither. A knock's join runs in the same kind
//! of transaction ([`NodeJoinTx`]).

use std::sync::{Arc, PoisonError};

use agentconnect_core::Error as CoreError;
use agentconnect_core::group::Event;
use agentconnect_core::{InviteLink, InviteMeta, Rejoin};
use serde_json::Value;
use zeroize::Zeroizing;

use super::apply::run_to_end;
use super::groups::GroupsHost;
use super::inbound::storage;
use super::storage::NodeStorage;
use super::tx::InTx;
use super::{Databases, Node};
use crate::emit::Recording;
use crate::emit::Scope;
use crate::envelope;
use crate::groups::rejoin::{self, Before};
use crate::groups::{GroupError, MemberHost};
use crate::inbound::{Failure, Kind};
use crate::joins::malformed::Unread;
use crate::journal::{self, Step, step};
use crate::platform::{FailpointError, StorageError, Timer, Transport, Tx};
use crate::pyjson::Json;
use crate::store::Store;
use crate::welcome::{self, GroupMeta, JoinTx, JoinerHost};

/// The joiner's host over the node, for one Welcome.
pub(super) struct NodeJoiner<'n, T: Transport + 'static, M: Timer + 'static> {
    node: &'n Node<T, M>,
    databases: Arc<Databases>,
    store: Store<NodeStorage>,
}

impl<'n, T: Transport + 'static, M: Timer + 'static> NodeJoiner<'n, T, M> {
    pub(super) fn new(node: &'n Node<T, M>) -> Result<Self, Failure> {
        let databases = node
            .databases()
            .ok_or_else(|| super::inbound::storage("stopped"))?;
        let store = Store::new(NodeStorage::new(&databases));
        Ok(Self {
            node,
            databases,
            store,
        })
    }

    /// The sender and the `msg_id` of what the core opened of the group before
    /// it joined by `welcome`, and that still waits: the agent's `messages` and
    /// the daemons', or else the changes.
    pub(super) fn opened_before_join(
        &self,
        gid: &[u8],
        welcome: &str,
        messages: bool,
    ) -> Result<Vec<(String, String)>, Failure> {
        let pending = self.node.journal_pending().map_err(storage)?;
        // The oldest is first: what comes after the join is of the new membership.
        let join = pending.iter().position(|e| e.welcome && e.key == welcome);
        let before = pending.iter().take(join.unwrap_or_default());
        let of_group = before.filter(|e| !e.welcome && e.group_id == gid);
        let these = of_group.filter(|e| matches!(e.event, Some(Event::Application(_))) == messages);
        let envs = these.filter_map(|e| match step(&e.key, &e.context, false) {
            Step::Message { env, .. } => Some(Value::Object(env)),
            _ => None,
        });
        Ok(envs
            .map(|env| (envelope::inbox_sender(&env), envelope::msg_id(&env)))
            .collect())
    }

    /// The agent's messages that the core opened of the group before it came back
    /// by the Welcome that still waits, as [`Self::opened_before_join`].
    pub(super) fn opened_before_return(
        &self,
        gid: &[u8],
    ) -> Result<Vec<(String, String)>, Failure> {
        let pending = self.node.journal_pending().map_err(storage)?;
        let of_group = pending.iter().rfind(|e| e.welcome && e.group_id == gid);
        let welcome = of_group.map_or("", |e| e.key.as_str());
        self.opened_before_join(gid, welcome, true)
    }

    fn client(&self) -> super::ClientGuard<'_> {
        self.databases
            .client()
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    fn group(&self, gid: &[u8]) -> Result<agentconnect_core::Group, CoreError> {
        self.client()
            .load_group(gid)?
            .ok_or(CoreError::Malformed("the joined group"))
    }
}

impl<T: Transport + 'static, M: Timer + 'static> JoinerHost for NodeJoiner<'_, T, M> {
    type Storage = NodeStorage;

    fn store(&self) -> &Store<NodeStorage> {
        &self.store
    }
    fn now(&self) -> i64 {
        self.node.now_secs()
    }
    fn me(&self) -> String {
        self.node.me()
    }
    fn display_name(&self) -> String {
        self.node.display_name.clone()
    }
    fn default_adapter(&self) -> String {
        self.node.default_adapter.clone()
    }
    fn join_url(&self, invite_id: &str) -> Result<Option<Zeroizing<Vec<u8>>>, Unread> {
        self.node
            .keys()
            .get(&format!("join/{invite_id}"))
            .map_err(|_| Unread)
    }
    fn failpoint(&self, name: &str) -> Result<(), FailpointError> {
        self.node.hit(name)
    }
    fn join(
        &self,
        link: &InviteLink,
        meta: &[u8],
        wrapped: &[u8],
        (key, context): (&str, &[u8]),
        known: &[Vec<u8>],
        rejoin: Option<&Rejoin>,
        in_use: &[Vec<u8>],
    ) -> Result<Vec<u8>, CoreError> {
        let expected = InviteMeta::from_json(meta)?;
        let joined = self.client().join_journaled_or_leave(
            link.secret(),
            &expected,
            wrapped,
            key,
            context,
            known,
            rejoin,
            in_use,
        )?;
        Ok(joined.value.group_id().to_vec())
    }
    fn refused_leave(&self, key: &str) -> Result<Option<Json>, Failure> {
        let kept = self
            .client()
            .refused_joins()
            .map_err(super::inbound::storage)?;
        let Some(refused) = kept.into_iter().find(|r| r.key == key) else {
            return Ok(None);
        };
        welcome::leave_row(&refused.leave, &self.node.mailbox(), &refused.msg_id)
            .map(Some)
            .map_err(|e| Failure {
                kind: Kind::Fails,
                group_id: None,
                reason: e.kind().as_str().to_owned(),
            })
    }
    fn wake_outbox(&self) {
        self.node.wake_outbox();
    }
    fn replaced_by_join(
        &self,
        gid: &[u8],
        welcome: &str,
    ) -> Result<Vec<(String, String)>, Failure> {
        self.opened_before_join(gid, welcome, false)
    }
    fn lost_by_join(&self, group_id: &str, env: &Value) -> Result<Option<Value>, Failure> {
        self.node.lost_by_join(group_id, env)
    }
    fn group_meta(&self, gid: &[u8]) -> Result<GroupMeta, CoreError> {
        let meta = self.group(gid)?.meta()?;
        Ok(GroupMeta {
            name: meta.name,
            purpose: meta.purpose,
            created_by: meta.created_by,
        })
    }
    fn group_epoch(&self, gid: &[u8]) -> Result<i64, CoreError> {
        Ok(i64::try_from(self.group(gid)?.epoch()).unwrap_or(i64::MAX))
    }
    fn journal_consume(&self, key: &str) -> Result<(), Failure> {
        self.node.consume_entry(key, None)
    }
    /// One that answers a request to come back is no knock's.
    fn knock_welcome(&self, env: &Value, wrapped: &[u8]) -> Result<Option<String>, Failure> {
        if let Some(group_id) = self.node.welcome_back(env, wrapped)? {
            return Ok(Some(group_id));
        }
        self.node.knock_welcome(env, wrapped)
    }
    /// The body in a node transaction under `scope`: its events are told,
    /// its secrets deleted and its wakes run once it commits, and the SAS
    /// runs a rejoin ended are put back if it rolls back. A join's, which has
    /// a scope, passes the failpoints around its commit.
    fn apply(
        &self,
        scope: Option<&Scope>,
        body: &mut dyn FnMut(&dyn JoinTx) -> Result<(), Failure>,
    ) -> Result<(), Failure> {
        self.node.transact(scope, |t| {
            body(&NodeJoinTx { t })?;
            if scope.is_some() {
                t.failpoints("welcome")?;
            }
            Ok(())
        })
    }
    fn ack(&self, msg_id: &str) {
        self.node.send_ack(msg_id);
    }
    fn pulse(&self) {
        Recording::pulse(self.node);
    }
}

/// A join's transaction on the node, an invite's or a knock's: a node
/// transaction, the groups' rejoin and refresh over it, and the
/// capabilities and the Agent Card queued in it.
pub(super) struct NodeJoinTx<'b, 'a, T: Transport + 'static, M: Timer + 'static> {
    pub(super) t: &'b InTx<'a, T, M>,
}

impl<T: Transport + 'static, M: Timer + 'static> NodeJoinTx<'_, '_, T, M> {
    /// [`rejoin::returned`], in this transaction.
    pub(super) fn returned(&self, group_id: &str, meta: &GroupMeta) -> Result<(), Failure> {
        self.groups(group_id, |host| {
            run_to_end(rejoin::returned(host, group_id, &meta.name, &meta.purpose))
        })
    }

    /// [`rejoin::leave_again`], in this transaction.
    pub(super) fn leave_again(&self, group_id: &str) -> Result<bool, Failure> {
        self.groups(group_id, |host| {
            run_to_end(rejoin::leave_again(host, group_id))
        })
    }

    /// A groups' step, each ready at once, run to its end.
    fn groups<R>(
        &self,
        group_id: &str,
        step: impl FnOnce(&GroupsHost<'_, '_, T, M>) -> Option<Result<R, GroupError>>,
    ) -> Result<R, Failure> {
        let host = GroupsHost::new(self.t);
        let done =
            step(&host).unwrap_or_else(|| Err(GroupError::Failed("a rejoin step waited".into())));
        done.map_err(|e| host.failure(group_id, e))
    }
}

impl<T: Transport + 'static, M: Timer + 'static> JoinTx for NodeJoinTx<'_, '_, T, M> {
    fn stored(
        &self,
        f: &mut dyn FnMut(&mut dyn Tx) -> Result<(), StorageError>,
    ) -> Result<(), Failure> {
        self.t.stored(|tx| f(tx))
    }
    fn emit(&self, group_id: Option<&str>, kind: &str, data: &Json) -> Result<(), Failure> {
        self.t.emit(group_id, kind, None, data)?;
        // The one a join tells of: what it loses.
        match group_id {
            Some(group_id) if kind == "application_gap" => {
                self.t.node.outage.rejoins_changed();
                self.t
                    .stored(|tx| super::outage::rejoin_loss_told(tx, group_id))
            }
            _ => Ok(()),
        }
    }
    fn rejoined(&self, group_id: &str, meta: &GroupMeta) -> Result<Before, Failure> {
        self.groups(group_id, |host| {
            run_to_end(rejoin::rejoined(host, group_id, &meta.name, &meta.purpose))
        })
    }
    fn tell_rejoined(&self, group_id: &str, before: &Before, inviter: &str) -> Result<(), Failure> {
        let epoch = self.groups(group_id, |host| {
            let told = run_to_end(rejoin::tell_rejoined(host, group_id, before, inviter))?;
            Some(told.and_then(|()| MemberHost::epoch(host, group_id)))
        })?;
        self.t.node.outage.rejoins_changed();
        self.t.stored(|tx| {
            crate::last_heard::begin(tx, group_id, epoch)?;
            super::outage::note_rejoin(tx, group_id, epoch)
        })
    }
    fn tell_roles_held(&self, group_id: &str) -> Result<(), Failure> {
        self.groups(group_id, |host| {
            run_to_end(rejoin::tell_roles_held(host, group_id))
        })
    }
    fn refresh(&self, group_id: &str) -> Result<(), Failure> {
        super::groups::refresh_view_in(self.t, group_id)
    }
    fn forget_secret_later(&self, name: &str) {
        self.t.forget_secret_later(name);
    }
    fn wake_freshness_later(&self) {
        let wake = Arc::clone(&self.t.node.fresh.wake);
        crate::after_commit::after_commit(Box::new(move || wake.notify_one()));
    }
    fn send_capabilities(&self, group_id: &str) -> Result<(), Failure> {
        self.t.send_capabilities(group_id)
    }
    fn send_card(&self, group_id: &str, to: &[&str]) -> Result<(), Failure> {
        let to: Vec<String> = to.iter().map(|s| (*s).to_owned()).collect();
        self.t.send_card(group_id, &to)
    }
    fn joined_name(&self, group_id: &str) -> Result<(), Failure> {
        self.t.joined_name(group_id, false)
    }
    fn knocked_name(&self, group_id: &str) -> Result<(), Failure> {
        self.t.knocked_name(group_id)
    }
}

impl<T: Transport + 'static, M: Timer + 'static> Node<T, M> {
    /// A Welcome (`_on_welcome_env`): one of this node's pending joins, or
    /// else one of its knocks, joins its group, and the frames parked for
    /// that group follow it; one nothing opened is recorded and acked.
    pub(super) fn on_welcome_env(&self, env: &Value) -> Result<(), Failure> {
        let joiner = NodeJoiner::new(self)?;
        if let Some(group_id) = welcome::on_welcome_env(&joiner, env)? {
            // Each is a message of its own: handled after this frame, so
            // that a failure in one is neither the Welcome's nor another's.
            self.release_parked(&group_id);
        }
        Ok(())
    }

    /// Record what a crash left of the joins the core refused and leaves
    /// again ([`welcome::finish_refused`]), before the journal's own entries.
    /// One whose context doesn't read is dropped: this runtime wrote none.
    pub(super) fn finish_refused_joins(&self) -> Result<(), Failure> {
        let joiner = NodeJoiner::new(self)?;
        let kept = joiner
            .client()
            .refused_joins()
            .map_err(super::inbound::storage)?;
        for refused in kept {
            let step = journal::step(&refused.key, &refused.context, true);
            let Step::Welcome {
                env,
                invite_id,
                sender,
            } = step
            else {
                tracing::warn!("refused_join_dropped");
                self.tell_step_lost(&refused.key)?;
                joiner.journal_consume(&refused.key)?;
                continue;
            };
            let env = Value::Object(env);
            let done =
                welcome::finish_refused(&joiner, &env, &invite_id, &refused.error, Some(&sender));
            match done {
                // No retry passes it: it must not hold up the journal's
                // entries, and is there at the next start.
                Err(f) if f.kind == Kind::Fails => {
                    tracing::warn!(reason = %f.reason, "refused_join_not_recorded");
                }
                done => done?,
            }
        }
        Ok(())
    }

    /// The group the Welcome in `env` joins again ([`welcome::rejoins`]).
    pub(super) fn welcome_rejoins(
        &self,
        env: &Value,
    ) -> Result<Option<String>, welcome::Unmatched> {
        let joiner = NodeJoiner::new(self).map_err(|_| welcome::Unmatched::StoreFailed)?;
        welcome::rejoins(&joiner, env)
    }

    /// Finish a join the core journalled (`_finish_welcome`, from the
    /// journal replay): `invite_id` as the entry's context spells it. What was
    /// held for the group follows, as after its Welcome.
    pub(super) fn finish_welcome(
        &self,
        env: &Value,
        invite_id: &str,
        gid: &[u8],
        sender: &str,
    ) -> Result<(), Failure> {
        let joiner = NodeJoiner::new(self)?;
        let group_id = welcome::finish_welcome(&joiner, env, invite_id, gid, Some(sender))?;
        self.release_parked(&group_id);
        Ok(())
    }
}

#[cfg(test)]
mod tests;
