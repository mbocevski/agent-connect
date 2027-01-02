//! The groups' host on the node: what following a merged
//! commit, this instance's removal and another member's leave proposal ask
//! of the runtime ([`crate::groups`]'s `after_commit`, `on_removed` and
//! `on_leave_proposed`), over the transaction of the message's effects.
//!
//! The store's part, the core's reads and the fork watch are the node's.
//! What another port owns and the node doesn't hold yet is a seam: it
//! records which port it hit ([`GroupsHost::seam`], the first one) and
//! fails, so the transaction rolls back and the message waits for that
//! port. A row the store can't read fails the message alone
//! ([`GroupError::Corrupt`]).

use std::cell::Cell;
use std::collections::BTreeSet;

use agentconnect_core::encoding::b64_decode;
use agentconnect_core::group::{Group, MemberInfo};
use agentconnect_core::{Client, SqliteStore};

use super::Node;
use super::api::hosts::ApiHost;
use super::apply::{Forks, run_to_end};
use super::fresh::FreshTx;
use super::inbound::{not_ported, storage};
use super::tx::InTx;
use crate::forkwatch;
use crate::freshness;
use crate::groups::{
    CoreRefusal, Followup, FollowupHost, GroupError, InviteHost, MemberHost, MismatchHost,
    PolicyCommit, PolicyHost, rejoin::RejoinHost,
};
use crate::inbound::{Failure, Kind};
use crate::platform::{StorageError, Timer, Transport};
use crate::pyjson::{self, Json};
use crate::rules::connections::{self, ConnectionsHost, Instance, Leaf};
use crate::store::invites::{self, InviteRow};
use crate::store::outbox::{self, OutboxRow};
use crate::store::{GroupRow, MemberRow, admissions, groups, kv, members, membership, trust};

/// What a core error that would repeat on every try reads as: the message
/// fails alone (Python's `_transient`).
const CORE_REFUSED: &str = "core refused: ";
/// What a store's broken lock order reads as: a bug, never retried, the
/// message fails alone ([`crate::inbound::Failure::of_storage`]).
const LOCK_ORDER: &str = "lock order: ";

/// The groups' host over a message's transaction.
pub(super) struct GroupsHost<'b, 'a, T: Transport + 'static, M: Timer + 'static> {
    t: &'b InTx<'a, T, M>,
    me: String,
    mailbox: String,
    seam: Cell<Option<&'static str>>,
    /// The random source failed for a message id.
    no_randomness: Cell<bool>,
}

/// A removed leaf as a commit's summary names it: its identity, its
/// instance and the instance's mailbox, if it has one.
fn removed_leaf(leaf: &Json) -> Option<Leaf> {
    let text = |k: &str| match leaf.get(k) {
        Some(Json::String(s)) => Some(s.clone()),
        _ => None,
    };
    Some(Leaf {
        identity: text("identity")?,
        instance: Instance {
            instance_id: text("instance_id_hex")?,
            mailbox_id: text("mailbox_id"),
        },
    })
}

/// A leaf as the core-py's `members()` gives it, the fields the groups
/// read.
fn leaf(m: &MemberInfo) -> Json {
    Json::Object(vec![
        ("leaf_index".into(), Json::Number(m.leaf_index.into())),
        ("identity".into(), Json::String(m.identity.clone())),
        ("instance_id".into(), Json::Number(m.instance_id.into())),
        ("instance_id_hex".into(), Json::String(m.instance_id_hex())),
        ("mailbox_id".into(), Json::String(m.mailbox_id.clone())),
    ])
}

/// A rule's connection as the Python store's row reads it: the columns
/// the groups read.
fn auto_json(c: &trust::AutoConnection) -> Json {
    let opt_int = |v: Option<i64>| v.map_or(Json::Null, |n| Json::Number(n.into()));
    let opt_text = |v: &Option<String>| v.clone().map_or(Json::Null, Json::String);
    Json::Object(vec![
        ("identity".into(), Json::String(c.identity.clone())),
        ("rule".into(), Json::String(c.rule.clone())),
        ("anchor".into(), Json::String(c.anchor.clone())),
        ("ended_at".into(), opt_int(c.ended_at)),
        ("ending".into(), opt_text(&c.ending)),
    ])
}

impl<'b, 'a, T: Transport + 'static, M: Timer + 'static> GroupsHost<'b, 'a, T, M> {
    pub(super) fn new(t: &'b InTx<'a, T, M>) -> Self {
        Self {
            t,
            me: t.node.me(),
            mailbox: t.node.mailbox(),
            seam: Cell::new(None),
            no_randomness: Cell::new(false),
        }
    }

    /// The port a seam hit, if one did: the first one.
    pub(super) fn seam(&self) -> Option<&'static str> {
        self.seam.get()
    }

    /// Hit a seam no port ever closes, for tests of what a seam hit does.
    #[cfg(test)]
    pub(super) fn hit_for_tests(&self) -> GroupError {
        self.hit("tests")
    }

    /// The groups' answer, unless the random source failed on the way: a
    /// message id it couldn't make is never sent.
    pub(super) fn settled(&self, answer: Result<(), GroupError>) -> Result<(), GroupError> {
        if self.no_randomness.get() {
            return Err(GroupError::Failed("no_randomness".into()));
        }
        answer
    }

    /// What the groups' answer means for the message, given what this host
    /// saw on the way ([`group_failure`]).
    pub(super) fn failure(&self, group_id: &str, e: GroupError) -> Failure {
        if self.seam.get().is_none() && self.no_randomness.get() {
            return Failure {
                kind: Kind::Transient,
                group_id: Some(group_id.to_owned()),
                reason: "no_randomness".into(),
            };
        }
        group_failure(self.seam.get(), group_id, e)
    }

    fn hit(&self, port: &'static str) -> GroupError {
        if self.seam.get().is_none() {
            self.seam.set(Some(port));
        }
        GroupError::Failed(format!("not_ported: {port}"))
    }

    /// The core's failure: one of the transient kind may pass if tried
    /// again; any other is marked ([`CORE_REFUSED`]) so that, if it is what
    /// the groups answer with, the message fails alone.
    fn core(e: &agentconnect_core::Error) -> GroupError {
        if e.kind() == agentconnect_core::ErrorKind::Transient {
            GroupError::Failed(format!("core: {}", e.kind().as_str()))
        } else {
            GroupError::Failed(format!("{CORE_REFUSED}{}", e.kind().as_str()))
        }
    }

    /// The random source failed for a message id: noted, so the answer
    /// fails ([`GroupsHost::settled`]) and the empty id is never sent.
    fn no_msg_id(&self) -> String {
        self.no_randomness.set(true);
        String::new()
    }

    /// The rule service's connections over the message's transaction,
    /// through the trust routes' host, as one store step: all of it or
    /// nothing, even if the caller goes on. A seam that host hit is this
    /// host's.
    pub(super) fn connections<R>(
        &self,
        f: impl FnOnce(&dyn ConnectionsHost, &mut dyn crate::platform::Tx) -> Result<R, StorageError>,
    ) -> Result<R, GroupError> {
        let host = ApiHost::new(self.t);
        let out = self.stored(|tx| crate::store::savepoint(tx, |tx| f(&host, tx)));
        match host.seam() {
            Some(port) => Err(self.hit(port)),
            None => out,
        }
    }

    /// The group that this instance came back to by the answer to `request`
    /// (`None` if the core confirmed it already) is confirmed: what waited for
    /// that is done now, in this transaction.
    pub(super) fn confirm(
        &self,
        group_id: &str,
        request: Option<&[u8; 32]>,
        by_word: bool,
    ) -> Result<(), GroupError> {
        use super::way_back::{by_word as word, removal};
        let failed = |f: crate::inbound::Failure| GroupError::Failed(f.reason);
        let returned_at = self.with_group(group_id, |g, client| {
            Ok(g.unconfirmed(client)?.map(|last| last.returned_at))
        })?;
        word::resume(self.t, group_id, returned_at).map_err(failed)?;
        let before = word::live(self.t, group_id).map_err(failed)?;
        if let Some(request) = request {
            self.in_core_mut(group_id, |g, client| g.confirm_resync(client, request))
                .map_err(|e| Self::core(&e))?;
        }
        let now = self.t.now_secs();
        self.stored(|tx| {
            crate::store::admissions::drop_confirmed(tx, group_id)?;
            membership::clear_unconfirmed(tx, group_id, now)
        })?;
        // What waited goes now.
        self.t.wake_outbox();
        self.t.node.wake_groups();
        FreshTx::new(self.t)
            .owe_beacon(group_id)
            .map_err(|_| GroupError::Failed("beacon".into()))?;
        crate::groups::rejoin::confirmed(self, group_id)?;
        word::mark(self.t, group_id, &before, by_word).map_err(failed)?;
        removal::goes_first(self.t, group_id).map_err(failed)
    }

    /// The groups' error for where a service of the node's stopped: a seam
    /// it hit is this host's.
    fn stopped(&self, stop: super::succession::Stop) -> GroupError {
        match stop {
            super::succession::Stop::Seam(port) => self.hit(port),
            super::succession::Stop::Store(e) => GroupError::from(e),
        }
    }

    fn stored<R>(
        &self,
        f: impl FnOnce(&mut dyn crate::platform::Tx) -> Result<R, StorageError>,
    ) -> Result<R, GroupError> {
        let mut tx = self.t.lend();
        f(&mut **tx).map_err(GroupError::from)
    }

    /// `f` over the core's state of `group_id`; a group the core doesn't
    /// hold fails, as core-py's lookup raises.
    pub(super) fn with_group<R>(
        &self,
        group_id: &str,
        f: impl FnOnce(&Group, &Client<SqliteStore>) -> agentconnect_core::Result<R>,
    ) -> Result<R, GroupError> {
        self.in_core(group_id, f).map_err(|e| Self::core(&e))
    }

    /// [`GroupsHost::with_group`], the core's error as it is. A node that
    /// stopped meanwhile is the core's transient failure.
    fn in_core<R>(
        &self,
        group_id: &str,
        f: impl FnOnce(&Group, &Client<SqliteStore>) -> agentconnect_core::Result<R>,
    ) -> agentconnect_core::Result<R> {
        self.in_core_mut(group_id, |g, c| f(g, c))
    }

    /// [`GroupsHost::in_core`] on the group to change: a commit or a
    /// proposal the core builds.
    fn in_core_mut<R>(
        &self,
        group_id: &str,
        f: impl FnOnce(&mut Group, &Client<SqliteStore>) -> agentconnect_core::Result<R>,
    ) -> agentconnect_core::Result<R> {
        let gid = b64_decode(group_id, "group_id")?;
        let databases = self
            .t
            .node
            .databases()
            .ok_or(agentconnect_core::Error::Internal("stopped"))?;
        let client = databases
            .client()
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut group = client
            .load_group(&gid)?
            .ok_or(agentconnect_core::Error::Malformed("unknown group id"))?;
        f(&mut group, &client)
    }

    /// `f` over the core's state of the group, read for a view whose store row
    /// says the group is active. `None` for a group the
    /// core no longer has this instance in (inactive, or gone) by a message
    /// the store hasn't recorded yet (its journal entry pending, between
    /// `process` and `finish`): the row is behind the core. Such a group
    /// with nothing pending for it is the core's failure: store and core
    /// out of step.
    ///
    /// # Errors
    ///
    /// The core's.
    pub(super) fn active_or_applying<R>(
        &self,
        group_id: &str,
        f: impl FnOnce(&Group, &Client<SqliteStore>) -> agentconnect_core::Result<R>,
    ) -> Result<Option<R>, GroupError> {
        let read = || -> agentconnect_core::Result<Option<R>> {
            let gid = b64_decode(group_id, "group_id")?;
            let databases = self
                .t
                .node
                .databases()
                .ok_or(agentconnect_core::Error::Internal("stopped"))?;
            let client = databases
                .client()
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            // One read under the client's lock: `process` drops the group
            // and writes its journal entry under it too.
            let group = client.load_group(&gid)?;
            if let Some(group) = group.as_ref().filter(|g| g.is_active()) {
                return f(group, &client).map(Some);
            }
            if client
                .journal_pending()?
                .iter()
                .any(|e| !e.welcome && e.group_id == gid)
            {
                return Ok(None);
            }
            Err(agentconnect_core::Error::Malformed("unknown group id"))
        };
        read().map_err(|e| Self::core(&e))
    }

    fn forks<R>(
        &self,
        f: impl FnOnce(&mut Forks<'_, 'a, T, M>) -> Result<R, forkwatch::Error>,
    ) -> Result<R, GroupError> {
        let mut forks = Forks::new(self.t);
        f(&mut forks).map_err(fork_error)
    }
}

/// A fork watch failure as the groups take it: the store's as it is, and a
/// stored watch that isn't the Python's shape as corrupt, failing alone.
fn fork_error(e: forkwatch::Error) -> GroupError {
    match e {
        forkwatch::Error::Storage(e) => GroupError::from(e),
        forkwatch::Error::State(what) => GroupError::Corrupt(what.into()),
    }
}

/// A freshness, held-queue or own-card hook's failure as the groups take it, its
/// kind kept: one that fails alone (a stored state this runtime wouldn't write, a lock
/// order broken) fails the message alone, anything else is retried.
fn fresh_error(f: Failure) -> GroupError {
    match f.kind {
        Kind::Fails => GroupError::Corrupt(f.reason),
        _ => GroupError::Failed(f.reason),
    }
}

/// The floor register's failure as the groups take it, its kind kept: the
/// store's as [`crate::inbound::Failure::of_storage`] reads it (a row it
/// can't read, or a broken lock order, fails alone; the rest is retried), a
/// stored floor state that isn't the Python's shape as corrupt, and the
/// host's (a core refusal, the send path's refusal of a copy) as a refusal
/// that would repeat on every try, failing alone.
fn floor_error(e: crate::floor::register::Error) -> GroupError {
    use crate::floor::register::Error;
    match e {
        Error::Storage(StorageError::LockOrder(what)) => {
            GroupError::Failed(format!("{LOCK_ORDER}{what}"))
        }
        Error::Storage(e) => GroupError::from(e),
        Error::State(what) => GroupError::Corrupt(format!("floor_state: {what}")),
        Error::Host(_) => GroupError::Failed(format!("{CORE_REFUSED}floor")),
    }
}

impl<T: Transport + 'static, M: Timer + 'static> Node<T, M> {
    /// The store's view of `group_id` follows the core again
    /// (`Engine._refresh`), in a transaction of its own: its members,
    /// roles, policy and epoch (`groups::refresh`), a floor row with nobody
    /// holding the floor if it has none, and its creator if none is kept
    /// (one the core can't say is left out, as the Python suppresses it).
    ///
    /// Run after a message's effects rolled back, "whatever fails": a
    /// failure is logged by the group's tag and its kind, and changes
    /// nothing. The view stays as the rollback left it until the next
    /// refresh, which every merged commit runs first (`after_commit`), as
    /// does the next rollback.
    pub(super) fn refresh_view(&self, group_id: &str) {
        let refreshed = self.transact(None, |t| refresh_view_in(t, group_id));
        if let Err(failure) = refreshed {
            tracing::warn!(
                group = %crate::log::hid_str(Some(group_id)),
                error = ?failure.kind,
                "group_refresh_failed"
            );
        }
    }
}

/// The store's view of `group_id` follows the core again in `t`
/// (`Engine._refresh`): its members, roles, policy and epoch
/// (`groups::refresh`), a floor row with nobody holding the floor if it
/// has none, and its creator if none is kept (one the core can't say is
/// left out, as the Python suppresses it). [`Node::refresh_view`] runs it
/// in a transaction of its own; a caller already in one runs it in a step,
/// so that a refresh that fails leaves nothing of itself.
///
/// # Errors
///
/// The groups', the floor's or the store's failure, a seam's as its port.
pub(super) fn refresh_view_in<T: Transport + 'static, M: Timer + 'static>(
    t: &InTx<'_, T, M>,
    group_id: &str,
) -> Result<(), Failure> {
    let host = GroupsHost::new(t);
    crate::groups::refresh(&host, group_id).map_err(|e| host.failure(group_id, e))?;
    keep_floor_and_creator(t, &host, group_id)
}

/// What the Python's `_refresh` does after `groups.refresh`: a floor row
/// with nobody holding the floor if `group_id` has none, and its creator
/// if none is kept. A rejoin is checked against the creator once the
/// core's state is gone (SPEC 9.1), so every group made or joined here
/// needs it from the start.
///
/// It also wakes the group timer to look at the group, once the transaction
/// commits. On a node that stays connected and hears nothing, nothing else
/// would, and this instance's key is renewed by the timer.
///
/// # Errors
///
/// The floor's or the store's failure.
pub(super) fn keep_floor_and_creator<T: Transport + 'static, M: Timer + 'static>(
    t: &InTx<'_, T, M>,
    host: &GroupsHost<'_, '_, T, M>,
    group_id: &str,
) -> Result<(), Failure> {
    super::floor::ensure(t, group_id)?;
    let key = format!("{}/{group_id}", crate::invites::CREATOR_KEY);
    if t.stored(|tx| kv::get(tx, &key))?.is_none()
        && let Ok(meta) = host.in_core(group_id, |g, _| g.meta())
    {
        t.stored(|tx| kv::set(tx, &key, &meta.created_by))?;
    }
    t.node.wake_groups();
    Ok(())
}

/// What a groups' answer means for the message: a seam waits for its port,
/// a corrupt row fails the message alone, a refusal (which the Python
/// raises inside the transaction) fails it, and anything else is retried.
pub(super) fn group_failure(seam: Option<&str>, group_id: &str, e: GroupError) -> Failure {
    if let Some(port) = seam {
        return not_ported(port);
    }
    match e {
        GroupError::Failed(why) if why.starts_with(LOCK_ORDER) => {
            storage(StorageError::LockOrder(why[LOCK_ORDER.len()..].to_owned()))
        }
        GroupError::Failed(why) if why.starts_with(CORE_REFUSED) => Failure {
            kind: Kind::Fails,
            group_id: Some(group_id.to_owned()),
            reason: "CoreError".into(),
        },
        GroupError::Corrupt(what) => storage(StorageError::Corrupt(what)),
        GroupError::Refused(refused) => Failure {
            kind: Kind::Fails,
            group_id: Some(group_id.to_owned()),
            reason: refused.code,
        },
        GroupError::Failed(why) => Failure {
            kind: Kind::Transient,
            group_id: Some(group_id.to_owned()),
            reason: why,
        },
        GroupError::Locked => Failure {
            kind: Kind::WaitsUnbounded,
            group_id: Some(group_id.to_owned()),
            reason: crate::inbound::KEYSTORE_LOCKED.into(),
        },
    }
}

impl<T: Transport + 'static, M: Timer + 'static> PolicyHost for GroupsHost<'_, '_, T, M> {
    fn me(&self) -> &str {
        &self.me
    }

    fn group(&self, group_id: &str) -> Result<Option<GroupRow>, GroupError> {
        self.stored(|tx| groups::get(tx, group_id))
    }

    fn is_unconfirmed(&self, group_id: &str) -> Result<bool, GroupError> {
        self.stored(|tx| membership::is_unconfirmed(tx, group_id))
    }

    fn way_back(&self, group_id: &str) -> Result<crate::resync::lost::WayBack, GroupError> {
        self.stored(|tx| self.t.node.way_back(tx, group_id))
    }

    fn policy(&self, group_id: &str) -> Result<Json, GroupError> {
        let text: Vec<u8> = self.with_group(group_id, |g, _| g.policy()?.to_json())?;
        pyjson::loads(&text, crate::limits::MAX_DEPTH)
            .map_err(|_| GroupError::Failed("core: policy".into()))
    }

    fn identities(&self, group_id: &str) -> Result<Vec<String>, GroupError> {
        let mut ids: Vec<String> = self
            .with_group(group_id, |g, _| g.members())?
            .into_iter()
            .map(|m| m.identity)
            .collect();
        ids.sort();
        ids.dedup();
        Ok(ids)
    }

    fn only_in_browsers(&self, group_id: &str, identity: &str) -> Result<bool, GroupError> {
        self.with_group(group_id, |g, _| g.only_in_browsers(identity))
    }

    fn check_policy_change(&self, group_id: &str, policy: &[u8]) -> Result<(), CoreRefusal> {
        let refusal = |e: agentconnect_core::Error| CoreRefusal {
            kind: e.kind().as_str().to_owned(),
            message: e.to_string(),
        };
        // core-py's order: the policy is read before the group is looked up.
        let p = agentconnect_core::GroupPolicy::from_json(policy).map_err(refusal)?;
        self.in_core(group_id, |g, client| g.check_policy_change(client, &p))
            .map_err(refusal)
    }

    fn kv(&self, key: &str) -> Result<Option<String>, GroupError> {
        self.stored(|tx| kv::get(tx, key))
    }

    fn members(&self, group_id: &str) -> Result<Vec<MemberRow>, GroupError> {
        self.stored(|tx| members::of(tx, group_id))
    }

    fn enqueue_commit(&self, group_id: &str, payload: &Json) -> Result<(), GroupError> {
        let now = self.t.now_secs();
        self.stored(|tx| {
            super::noted::enqueue_commit(self.t.databases(), tx, group_id, payload, now)
        })?;
        self.t.wake_outbox();
        Ok(())
    }
}

impl<T: Transport + 'static, M: Timer + 'static> InviteHost for GroupsHost<'_, '_, T, M> {
    fn now(&self) -> i64 {
        self.t.now_secs()
    }

    fn invites(&self, status: &str) -> Result<Vec<InviteRow>, GroupError> {
        self.stored(|tx| invites::invites(tx, status))
    }

    fn set_invite_status(&self, invite_id: &str, status: &str) -> Result<(), GroupError> {
        self.stored(|tx| invites::set_invite_status(tx, invite_id, status))
    }

    fn group(&self, group_id: &str) -> Result<Option<GroupRow>, GroupError> {
        PolicyHost::group(self, group_id)
    }

    /// The group timer, once this transaction commits.
    fn wake(&self) {
        self.t.node.wake_groups();
    }
}

impl<T: Transport + 'static, M: Timer + 'static> MemberHost for GroupsHost<'_, '_, T, M> {
    fn mailbox(&self) -> &str {
        &self.mailbox
    }

    fn epoch(&self, group_id: &str) -> Result<i64, GroupError> {
        let epoch = self.with_group(group_id, |g, _| Ok(g.epoch()))?;
        i64::try_from(epoch).map_err(|_| GroupError::Failed("core: epoch".into()))
    }

    fn leaves(&self, group_id: &str) -> Result<Vec<Json>, GroupError> {
        Ok(self
            .with_group(group_id, |g, _| g.members())?
            .iter()
            .map(leaf)
            .collect())
    }

    fn members_followed(&self, group_id: &str) -> Result<Vec<MemberRow>, GroupError> {
        PolicyHost::members(self, group_id)
    }

    fn set_members(
        &self,
        group_id: &str,
        members: &[(&str, &str, &Json)],
    ) -> Result<(Vec<String>, Vec<String>), GroupError> {
        // The core's: after a return the store still has the one from before.
        let epoch = MemberHost::epoch(self, group_id)?;
        let (joined, gone, renamed) = self.stored(|tx| {
            let changed = membership::set_members_named(tx, group_id, members)?;
            admissions::follow(tx, group_id, &self.mailbox, epoch)?;
            Ok(changed)
        })?;
        for (identity, old, new) in renamed {
            let cause = format!("epoch:{epoch}:{identity}");
            super::renames::after_name_change(
                self.t,
                group_id,
                &identity,
                old.as_deref(),
                new.as_deref(),
                &cause,
            )
            .map_err(|f| GroupError::Failed(f.reason))?;
        }
        super::way_back::removal::settle(self.t, group_id)
            .and_then(|()| super::way_back::by_word::added(self.t, group_id))
            .map_err(|f| GroupError::Failed(f.reason))?;
        Ok((joined, gone))
    }

    fn admissions_after_commit(&self, group_id: &str, summary: &Json) -> Result<(), GroupError> {
        let told =
            self.stored(|tx| admissions::after_commit(tx, group_id, &self.mailbox, summary))?;
        let Some(data) = told else {
            return Ok(());
        };
        self.t
            .emit(Some(group_id), "devices_unverified", None, &data)
            .map_err(|f| GroupError::Failed(f.reason))
    }

    fn update_group(&self, group_id: &str, fields: &[(&str, Json)]) -> Result<(), GroupError> {
        self.stored(|tx| membership::update(tx, group_id, fields))
    }

    fn kv_set(&self, key: &str, value: &str) -> Result<(), GroupError> {
        self.stored(|tx| kv::set(tx, key, value))
    }

    fn kv_delete(&self, key: &str) -> Result<(), GroupError> {
        self.stored(|tx| kv::delete(tx, key))
    }

    /// This instance is in `epoch` now (`Freshness.entered_epoch`), in the
    /// message's transaction.
    fn freshness_entered_epoch(&self, group_id: &str, epoch: i64) -> Result<(), GroupError> {
        freshness::entered_epoch(&FreshTx::new(self.t), group_id, epoch).map_err(GroupError::from)
    }

    fn connection_ended(
        &self,
        group_id: &str,
        identity: &str,
        why: &str,
    ) -> Result<Vec<Json>, GroupError> {
        self.connections(|h, tx| connections::connection_ended(h, tx, group_id, identity, why))
    }

    fn void_introductions(&self, group_id: &str, identity: &str) -> Result<(), GroupError> {
        self.stored(|tx| crate::introductions::void_from(tx, group_id, identity).map(drop))
    }

    /// The connections' events are recorded in the transaction and handed
    /// on once it commits: nothing is left to hand on here.
    fn notify_soon(&self, _: Vec<Json>) {}

    fn auto_connections(&self, group_id: &str) -> Result<Vec<(String, Json)>, GroupError> {
        Ok(self
            .stored(|tx| trust::autos(tx, group_id))?
            .into_iter()
            .map(|(identity, c)| (identity, auto_json(&c)))
            .collect())
    }

    /// The queued rows (`Store.outbox`).
    fn outbox(&self) -> Result<Vec<OutboxRow>, GroupError> {
        self.stored(|tx| outbox::in_state(tx, "queued"))
    }

    fn cleanup_departed_roles(&self) -> bool {
        self.t.node.cleanup_departed_roles
    }
}

/// A SAS runs' failure as the groups answer it: one that may pass if
/// tried again stays so; any other (a row no reader can interpret, the core
/// refusing, a run's state unreadable) fails the message alone.
fn sas_failure(f: Failure) -> GroupError {
    match f.kind {
        Kind::Transient => GroupError::Failed(f.reason),
        _ => GroupError::Failed(format!("{CORE_REFUSED}{}", f.reason)),
    }
}

fn ready<'r>(r: Result<(), GroupError>) -> Followup<'r> {
    Box::pin(async move { r })
}

/// The core's refusal of a commit or proposal it won't build: its kind and
/// message, as core-py raises it.
fn refusal(e: &agentconnect_core::Error) -> CoreRefusal {
    CoreRefusal {
        kind: e.kind().as_str().into(),
        message: e.to_string(),
    }
}

/// The SAS mismatch's hand-over commit, built in the core under the client
/// lock, and the start of its leave, in the route's transaction.
impl<T: Transport + 'static, M: Timer + 'static> MismatchHost for GroupsHost<'_, '_, T, M> {
    fn drop_waiting(&self, group_id: &str) -> Result<(), GroupError> {
        const REASON: &str = "sas_mismatch";
        self.stored(|tx| super::deliveries::drop_waiting(self.t, tx, group_id, REASON))?;
        let host = super::holds::NodeHolds::because(self.t, REASON);
        crate::held::drop_received(&host, group_id)
            .map(drop)
            .map_err(fresh_error)
    }

    fn joined_again(&self, group_id: &str) -> bool {
        self.t.node.joined_again(group_id)
    }

    fn set_policy(
        &self,
        group_id: &str,
        over: &Json,
        policy: &[u8],
    ) -> Result<Option<PolicyCommit>, CoreRefusal> {
        #[cfg(test)]
        if let Some(meanwhile) = super::commits::PLANNED.take() {
            meanwhile();
        }
        let over = crate::send::canonical(over);
        let out = self
            .in_core_mut(group_id, |g, c| {
                let policy = agentconnect_core::GroupPolicy::from_json(policy)?;
                if g.policy()? != agentconnect_core::GroupPolicy::from_json(&over)? {
                    return Ok(None);
                }
                g.set_policy(c, &policy).map(Some)
            })
            .map_err(|e| refusal(&e))?;
        let Some(out) = out else { return Ok(None) };
        let names = |v: &[String]| Json::Array(v.iter().cloned().map(Json::String).collect());
        Ok(Some(PolicyCommit {
            epoch: i64::try_from(out.epoch).unwrap_or(i64::MAX),
            msg_id: out.msg_id,
            routing: Json::Object(vec![
                ("add".into(), names(&out.routing.add)),
                ("remove".into(), names(&out.routing.remove)),
            ]),
            commit: out.commit,
        }))
    }

    fn begin_leave(&self, group_id: &str, since: i64) -> Result<(), GroupError> {
        self.stored(|tx| super::mismatch_leave::begin(tx, group_id, since))?;
        self.t.node.mismatch_leaves.forget(group_id);
        self.t.node.wake_mismatch_leaves();
        Ok(())
    }
}

/// What a `leave_blocked` event says about the agent
/// ([`crate::store::leaves::agent_is_out`]).
const LEAVE_BLOCKED_NOTE: &str =
    "Your agent gets nothing new of this group and can't send to it, also while the leave waits.";

impl<T: Transport + 'static, M: Timer + 'static> FollowupHost for GroupsHost<'_, '_, T, M> {
    fn confirmed_policy(&self, group_id: &str) -> Result<Json, GroupError> {
        let text: Vec<u8> =
            self.with_group(group_id, |g, client| match g.unconfirmed(client)? {
                Some(last) => last.policy.to_json(),
                None => g.policy()?.to_json(),
            })?;
        pyjson::loads(&text, crate::limits::MAX_DEPTH)
            .map_err(|_| GroupError::Failed("core: policy".into()))
    }

    fn emit<'r>(
        &'r self,
        group_id: &'r str,
        kind: &'r str,
        cause: Option<&'r str>,
        mut data: Json,
    ) -> Followup<'r> {
        if let ("leave_blocked", Json::Object(fields)) = (kind, &mut data) {
            fields.push(("note".into(), LEAVE_BLOCKED_NOTE.into()));
        }
        let mut tx = self.t.lend();
        let emitted = self
            .t
            .emit_with(&mut **tx, Some(group_id), kind, cause, &data)
            .map_err(|f| GroupError::Failed(f.reason));
        ready(emitted)
    }

    fn forks_others(&self, group_id: &str) -> Result<BTreeSet<String>, GroupError> {
        self.forks(|f| forkwatch::others(f, group_id))
    }

    fn forks_after_commit(
        &self,
        group_id: &str,
        epoch: u64,
        own: bool,
        before: &BTreeSet<String>,
    ) -> Result<(), GroupError> {
        self.forks(|f| forkwatch::after_commit(f, group_id, epoch, own, before))
    }

    fn forks_heard(&self, group_id: &str, mailbox: &str, epoch: i64) -> Result<(), GroupError> {
        let epoch = u64::try_from(epoch).map_err(|_| GroupError::Corrupt("groups.epoch".into()))?;
        self.forks(|f| forkwatch::heard(f, group_id, mailbox, epoch, false))
    }

    /// The instances a commit removed (`Rules.instances_gone`), as the
    /// summary names them: a leaf it can't name is corrupt.
    fn instances_gone(&self, group_id: &str, removed: &[Json]) -> Result<Vec<Json>, GroupError> {
        let leaves = removed
            .iter()
            .map(removed_leaf)
            .collect::<Option<Vec<_>>>()
            .ok_or_else(|| GroupError::Corrupt("summary.removed".into()))?;
        self.connections(|h, tx| connections::instances_gone(h, tx, group_id, &leaves))
    }

    fn end_join_requests(&self, group_id: &str, mailboxes: &[String]) -> Result<(), GroupError> {
        self.stored(|tx| crate::approvals::end_requests_of(tx, group_id, mailboxes))
    }

    /// A newcomer gets this instance's Agent Card (`_send_card`), queued
    /// in the commit's own transaction, so it commits with the commit. A
    /// failure that would fail alone still does.
    fn send_card<'r>(&'r self, group_id: &'r str, to: Vec<String>) -> Followup<'r> {
        ready(self.t.send_card(group_id, &to).map_err(fresh_error))
    }

    fn schedule_join_name(&self, group_id: &str) -> Result<(), GroupError> {
        self.t.schedule_join_name(group_id).map_err(fresh_error)
    }

    /// A succession told and the kept votes checked again
    /// (`Succession.after_commit`), in the commit's transaction.
    fn succession_after_commit<'r>(&'r self, group_id: &'r str, summary: &'r Json) -> Followup<'r> {
        ready(
            super::succession::after_commit_on(self.t, group_id, summary)
                .map_err(|stop| self.stopped(stop)),
        )
    }

    /// The floor register, over the commit's transaction: a seam the send
    /// path hit is the message's to wait for.
    fn floor_after_commit<'r>(
        &'r self,
        group_id: &'r str,
        summary: &'r Json,
        joined: &'r [String],
    ) -> Followup<'r> {
        let (done, seam) = super::floor::after_commit(self.t, group_id, &summary.into(), joined);
        ready(match seam {
            Some(port) => Err(self.hit(port)),
            None => done.map_err(floor_error),
        })
    }

    /// A merged commit's newcomers and policy (`Freshness.after_commit`),
    /// in the message's transaction: its events are told and the timer
    /// woken once it commits.
    fn freshness_after_commit<'r>(
        &'r self,
        group_id: &'r str,
        summary: &'r Json,
        joined: &'r [String],
    ) -> Followup<'r> {
        let host = FreshTx::new(self.t);
        let done = run_to_end(freshness::after_commit(&host, group_id, summary, joined))
            .unwrap_or_else(|| Err(storage("suspended")));
        ready(done.map_err(fresh_error))
    }

    fn sas_on_epoch_changed(&self, group_id: &str, committer: &str) -> Result<(), GroupError> {
        self.t
            .node
            .with_runs(self.t, Some(group_id), |h, runs| {
                crate::sas::run::on_epoch_changed(h, runs, group_id, Some(committer))
            })
            .map_err(sas_failure)
    }

    /// What waits in a group that ends is held or dropped
    /// ([`group_ends`](super::holds::group_ends)), and the held items that
    /// don't outlive it are dropped ([`crate::held::drop_group_holds`]), all in
    /// the message's transaction: their rows, events and audit go with it,
    /// and the held-items timer wakes once it commits.
    fn drop_group_holds<'r>(&'r self, group_id: &'r str) -> Followup<'r> {
        let host = super::holds::NodeHolds::new(self.t);
        ready(
            super::holds::group_ends(self.t, group_id)
                .and_then(|()| crate::held::drop_group_holds(&host, group_id))
                .map(drop)
                .map_err(fresh_error),
        )
    }

    /// Whatever still waits for a policy that couldn't be read any more is
    /// looked at again once it commits ([`Checked::Waits`]).
    ///
    /// [`Checked::Waits`]: crate::deliver::Checked::Waits
    fn delete_group_data(&self, group_id: &str) -> Result<(), GroupError> {
        self.t.wake_delivery();
        self.stored(|tx| membership::delete_data(tx, group_id))
    }

    /// The safety windows and violation counts of a group that is gone
    /// are forgotten once the transaction commits.
    fn forget_group_later(&self, group_id: &str) {
        self.t.forget_group_later(group_id);
    }

    fn forget_safety_later(&self, group_id: &str) {
        self.t.forget_safety_later(group_id);
    }

    /// Queue a row (`_enqueue`), the outbox woken once it commits.
    fn enqueue(
        &self,
        kind: &str,
        group_id: Option<&str>,
        payload: &Json,
    ) -> Result<(), GroupError> {
        let now = self.t.now_secs();
        self.stored(|tx| outbox::enqueue(tx, kind, group_id, payload, now).map(drop))?;
        // `Engine._enqueue`: the outbox is woken, once this commits.
        self.t.wake_outbox();
        Ok(())
    }

    /// A failure of the random source fails the transaction once the
    /// groups answer ([`GroupsHost::failure`]); the id is then never sent.
    fn new_msg_id(&self) -> String {
        self.t.node.new_msg_id().unwrap_or_else(|| self.no_msg_id())
    }

    fn pending_leaves(&self, group_id: &str) -> Result<Vec<Json>, GroupError> {
        Ok(self
            .with_group(group_id, |g, _| g.pending_leaves())?
            .iter()
            .map(leaf)
            .collect())
    }

    fn kept_leaf_keys(&self, group_id: &str) -> Result<usize, GroupError> {
        let leaf = self.with_group(group_id, Group::own_leaf)?;
        Ok(if leaf.keeps_keys { leaf.kept_keys } else { 0 })
    }

    fn pending_approval(&self, group_id: &str) -> Result<bool, GroupError> {
        Ok(self
            .stored(|tx| invites::approvals(tx, "pending"))?
            .iter()
            .any(|a| a.group_id == group_id))
    }
}

/// Telling whoever waits for a row of the old membership that failed, in
/// the rejoin's transaction ([`crate::worker::row_failed`]).
impl<T: Transport + 'static, M: Timer + 'static> crate::worker::RowFailedHost
    for GroupsHost<'_, '_, T, M>
{
    type Error = GroupError;

    /// A ceremony row's run hears of it; a failure to tell it is logged by
    /// its kind, as the outbox worker logs it.
    fn sas_send_failed(&self, sas: &Json, code: &str) {
        let meta = serde_json::Value::from(sas);
        if let Err(failure) = self.t.node.sas_send_failed(self.t, &meta, code) {
            tracing::warn!(kind = ?failure.kind, "sas_send_failed_unheard");
        }
    }

    fn removal_failed(&self, group_id: &str, identity: &str, code: &str) -> Result<(), GroupError> {
        let host = ApiHost::new(self.t);
        let told = {
            let mut tx = self.t.lend();
            crate::rules::connections::removal_failed(&host, &mut **tx, group_id, identity, code)
        };
        if let Some(port) = host.seam() {
            return Err(self.hit(port));
        }
        told.map_err(GroupError::from)
    }

    fn succession_failed(&self, group_id: &str, intent: &Json) -> Result<bool, GroupError> {
        super::succession::commit_failed(self.t, group_id, intent)
            .map_err(|f| GroupError::Failed(f.reason))
    }

    fn in_sync(&self, group_id: &str) -> bool {
        PolicyHost::group(self, group_id)
            .is_ok_and(|g| g.is_some_and(|g| g.status == "active" && !g.out_of_sync))
    }

    fn emit<'r>(
        &'r self,
        group_id: &'r str,
        kind: &'r str,
        cause: Option<&'r str>,
        data: Json,
    ) -> Followup<'r> {
        FollowupHost::emit(self, group_id, kind, cause, data)
    }
}

/// Whether this instance's view is current (`Engine.caught_up`): the link
/// drained, and then the core's journal read with nothing pending. A
/// journal that can't be read is not current: nothing ends on a view the
/// node can't check.
fn current(drained: bool, pending: impl FnOnce() -> Result<usize, String>) -> bool {
    drained && pending().is_ok_and(|n| n == 0)
}

impl<T: Transport + 'static, M: Timer + 'static> crate::groups::LeaveTimeoutHost
    for GroupsHost<'_, '_, T, M>
{
    /// `Engine.caught_up`: connected, the reconnect drain handled with
    /// nothing given up, and the core's journal replayed. A journal that
    /// can't be read isn't caught up: nothing ends on a view it can't
    /// check.
    fn caught_up(&self) -> bool {
        current(self.t.node.link_drained(), || {
            self.t.node.journal_pending().map(|p| p.len())
        })
    }

    fn leave_timeout_secs(&self) -> i64 {
        self.t.node.leave_timeout_secs
    }

    fn leave_ran(&self, group_id: &str, since: &str) -> Result<i64, GroupError> {
        self.stored(|tx| crate::store::leaves::ran(tx, group_id, since))
    }
}

impl<T: Transport + 'static, M: Timer + 'static> RejoinHost for GroupsHost<'_, '_, T, M> {
    fn row_failed<'r>(
        &'r self,
        row: &'r OutboxRow,
        code: &'r str,
    ) -> crate::send::BoxFuture<'r, Result<(), GroupError>> {
        // Every step here is ready at once: run to its end, so the future
        // holds nothing of the host across an await.
        let failed = self
            .stored(|tx| outbox::update(tx, row.seq, None, Some("failed")))
            .and_then(|()| {
                let pending = Err(GroupError::Failed("row_failed: pending".into()));
                run_to_end(crate::worker::row_failed(self, row, code)).unwrap_or(pending)
            });
        ready(failed)
    }

    fn sas_state_ended(&self, group_id: &str) -> Result<(), GroupError> {
        self.t
            .node
            .with_runs(self.t, Some(group_id), |h, runs| {
                crate::sas::run::on_joined_again(h, runs, group_id, true)
            })
            .map_err(sas_failure)
    }

    fn forget_introductions(&self, group_id: &str) -> Result<(), GroupError> {
        self.stored(|tx| crate::store::introductions::forget_group(tx, group_id).map(drop))
    }

    fn drop_for_return(&self, group_id: &str) -> Result<(), GroupError> {
        self.stored(|tx| membership::drop_for_return(tx, group_id))
    }

    fn replace_later(&self, seq: i64) -> Result<(), GroupError> {
        self.stored(|tx| outbox::update(tx, seq, None, Some("failed")))
    }

    fn succession_after_return(
        &self,
        group_id: &str,
        old_owner: Option<&str>,
    ) -> Result<(), GroupError> {
        super::succession::after_return_on(self.t, group_id, old_owner)
            .map_err(|stop| self.stopped(stop))
    }

    fn end_connections_again(&self, group_id: &str) -> Result<(), GroupError> {
        self.connections(|h, tx| connections::end_after_return(h, tx, group_id))
    }

    fn requeue(&self, seq: i64, payload: &Json) -> Result<(), GroupError> {
        self.stored(|tx| outbox::update(tx, seq, Some(payload), None))
    }

    fn welcome_sender(&self, group_id: &str) -> Result<Option<String>, GroupError> {
        let gid = b64_decode(group_id, "group_id").map_err(|e| Self::core(&e))?;
        self.with_group(group_id, |_, client| client.welcome_sender(&gid))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::node::test_support::{Native, end_groups, node};
    use crate::platform::SqlValue;

    fn core_group(node: &Native, group: &str) -> bool {
        let gid = b64_decode(group, "group_id").unwrap();
        let databases = node.databases().unwrap();
        let client = databases.client().lock().unwrap();
        client.load_group(&gid).unwrap().is_some()
    }

    const PEER: &str = "ac:v0:connected-peer";
    const PEER_INSTANCE: &str = "5e1f0c2a9d3b7e64";

    fn write(node: &Native, statements: &[(&str, Vec<SqlValue>)]) {
        use crate::platform::Storage as _;
        node.databases()
            .unwrap()
            .store()
            .transaction(|tx| {
                for (sql, params) in statements {
                    tx.execute(sql, params)?;
                }
                Ok(())
            })
            .unwrap();
    }

    /// A member a rule let in through a knock, whose instance a commit
    /// has removed: the member row lists no instance left.
    fn connected(node: &Native, group: &str) {
        let text = |s: &str| SqlValue::Text(s.into());
        write(
            node,
            &[
                (
                    "INSERT INTO members (group_id, identity, role, instances) \
                     VALUES (?, ?, 'member', '[]')",
                    vec![text(group), text(PEER)],
                ),
                (
                    "INSERT INTO auto_connections (group_id, identity, rule, anchor, via, \
                     request_id, rule_hash, approved_at, mailbox_id) \
                     VALUES (?, ?, 'pinned', 'pin', 'knock', 'req-peer', 'h1', 1, 'mb-peer')",
                    vec![text(group), text(PEER)],
                ),
            ],
        );
    }

    fn removed(identity: &str) -> Json {
        Json::Object(vec![
            ("identity".into(), Json::String(identity.into())),
            ("instance_id_hex".into(), Json::String(PEER_INSTANCE.into())),
            ("mailbox_id".into(), Json::String("mb-peer".into())),
            ("leaf_index".into(), Json::Number(1.into())),
        ])
    }

    fn ended(t: &InTx<'_, crate::platform::NativeTransport, crate::platform::TokioTimer>) -> bool {
        let rows = t.lend().query(
            "SELECT ended_at IS NOT NULL FROM auto_connections WHERE identity = ?",
            &[SqlValue::Text(PEER.into())],
        );
        rows.unwrap()[0][0] == SqlValue::Integer(1)
    }

    fn events(
        t: &InTx<'_, crate::platform::NativeTransport, crate::platform::TokioTimer>,
    ) -> usize {
        t.lend()
            .query(
                "SELECT 1 FROM events WHERE type = 'auto_connection_ended'",
                &[],
            )
            .unwrap()
            .len()
    }

    /// A commit that removed the instances a rule's connection brought in
    /// ends the connection (`Rules.instances_gone`), told to the human in
    /// the commit's transaction, with no seam left on the way: a removed
    /// identity with no connection, or one ended already, changes nothing.
    #[tokio::test]
    async fn a_rule_connection_ends_with_the_instances_a_commit_removed() {
        let (_dir, node, group) = node();
        connected(&node, &group);
        let _ = node.transact(None, |t| {
            let h = GroupsHost::new(t);
            let other = h.instances_gone(&group, &[removed("ac:v0:someone-else")]);
            assert_eq!(other.unwrap(), Vec::<Json>::new());
            assert!(!ended(t));
            // The events are recorded in the transaction: none to hand on.
            assert_eq!(h.instances_gone(&group, &[removed(PEER)]).unwrap(), vec![]);
            assert!(ended(t));
            assert_eq!(events(t), 1);
            h.notify_soon(Vec::new());
            // Ended already: nothing more.
            assert_eq!(h.connection_ended(&group, PEER, "removed").unwrap(), vec![]);
            assert_eq!(events(t), 1);
            assert_eq!(h.seam(), None);
            Err::<(), _>(not_ported("test roll back"))
        });
    }

    /// B's second instance removes the one that let it in: the human hears
    /// which instance isn't confirmed any more, and why, once.
    #[tokio::test]
    async fn an_instance_that_isnt_confirmed_any_more_is_told_with_the_reason() {
        use serde_json::{Value, json};

        use crate::node::test_support::{let_in, query};
        use crate::platform::SqlValue;
        let (_dir, node, group) = node();
        let of = |id: &str| crate::admissions::Instance {
            identity: "ac:v0:b".into(),
            instance_id: id.into(),
            mailbox_id: format!("mb-{id}"),
        };
        let leaf = |id: &str| json!({"identity": "ac:v0:b", "instance_id_hex": id, "mailbox_id": format!("mb-{id}")});
        let commit = |epoch: i64, by: &str, added: Value, removed: Value| {
            let summary = Json::from(&json!({
                "epoch": epoch, "committer": leaf(by), "added": added, "removed": removed, "left": [],
            }));
            node.transact(None, |t| {
                let done = GroupsHost::new(t).admissions_after_commit(&group, &summary);
                done.unwrap();
                Ok(())
            })
            .unwrap();
        };
        let told = || {
            let sql = "SELECT data FROM events WHERE type = 'devices_unverified' ORDER BY seq";
            let row = |r: Vec<SqlValue>| match &r[0] {
                SqlValue::Text(s) => serde_json::from_str::<Value>(s).unwrap(),
                other => panic!("{other:?}"),
            };
            query(&node, sql).into_iter().map(row).collect::<Vec<_>>()
        };
        let_in(&node, &group, &of("0a"), true);
        commit(3, "0a", json!([leaf("0b")]), json!([]));
        assert_eq!(told(), Vec::<Value>::new());
        commit(4, "0b", json!([]), json!([leaf("0a")]));
        let named = |id: &str| json!([{"identity": "ac:v0:b", "instance_id": id}]);
        let removal = json!({
            "epoch": 4, "by": "ac:v0:b", "devices": named("0b"), "removed": named("0a"),
            "returned": [],
        });
        assert_eq!(told(), std::slice::from_ref(&removal));
        // One that came back, whoever answered it.
        node.tx(|tx| crate::store::admissions::confirm(tx, &group, "ac:v0:b", ("0b", 4), None))
            .unwrap();
        commit(5, "0b", json!([leaf("0b")]), json!([leaf("0b")]));
        let returned = json!({
            "epoch": 5, "by": "ac:v0:b", "devices": [], "removed": [], "returned": named("0b"),
        });
        assert_eq!(told(), [removal, returned]);
        // A notice that can't be recorded fails the commit's step, which is
        // done again: the human isn't left without it.
        node.tx(|tx| crate::store::admissions::confirm(tx, &group, "ac:v0:b", ("0b", 5), None))
            .unwrap();
        let summary = Json::from(&json!({
            "epoch": 6, "committer": leaf("0b"), "added": [leaf("0b")], "removed": [leaf("0b")],
        }));
        let failed = node.transact(None, |t| {
            t.stored(|tx| tx.execute("DROP TABLE events", &[]).map(drop))?;
            let done = GroupsHost::new(t).admissions_after_commit(&group, &summary);
            assert!(matches!(done, Err(GroupError::Failed(_))));
            Err::<(), _>(not_ported("test roll back"))
        });
        assert!(failed.is_err());
    }

    /// A commit that removed nobody (a plain Update, most commits) passes
    /// the connections' step with nothing to do: no seam, no event, and a
    /// live connection, even one whose member has no instance left, stays.
    #[tokio::test]
    async fn a_commit_that_removed_nobody_ends_no_connection() {
        let (_dir, node, group) = node();
        connected(&node, &group);
        let _ = node.transact(None, |t| {
            let h = GroupsHost::new(t);
            assert_eq!(h.instances_gone(&group, &[]).unwrap(), Vec::<Json>::new());
            assert!(!ended(t));
            assert_eq!(events(t), 0);
            assert_eq!(h.seam(), None);
            Err::<(), _>(not_ported("test roll back"))
        });
    }

    /// Where a service of the node's stopped, as the groups see it: a seam
    /// it hit is this host's, the store's failure a failure.
    #[tokio::test]
    async fn a_seam_a_service_of_the_nodes_hit_is_the_groups_hosts() {
        use super::super::succession::Stop;
        let (_dir, node, group) = node();
        let _ = node.transact(None, |t| {
            let h = GroupsHost::new(t);
            let failed = h.stopped(Stop::Store(StorageError::Backend("disk".into())));
            assert!(matches!(failed, GroupError::Failed(_)), "{failed:?}");
            assert_eq!(h.seam(), None);
            let _ = h.stopped(Stop::Seam("some port"));
            assert_eq!(h.seam(), Some("some port"));
            // The succession's follow-up failing through the store.
            t.lend()
                .execute("DROP TABLE succession_votes", &[])
                .unwrap();
            let summary = Json::from(&serde_json::json!({"epoch": 1, "policy_changed": false}));
            let followed =
                crate::node::apply::run_to_end(h.succession_after_commit(&group, &summary));
            assert!(
                matches!(followed, Some(Err(GroupError::Failed(_)))),
                "{followed:?}"
            );
            Err::<(), _>(not_ported("roll back"))
        });
    }

    /// A removed leaf the summary can't name is corrupt: the message fails
    /// alone.
    #[tokio::test]
    async fn a_removed_leaf_without_its_instance_is_corrupt() {
        let (_dir, node, group) = node();
        let _ = node.transact(None, |t| {
            let h = GroupsHost::new(t);
            let leaf = Json::Object(vec![("identity".into(), Json::String(PEER.into()))]);
            assert!(matches!(
                h.instances_gone(&group, &[leaf]),
                Err(GroupError::Corrupt(_))
            ));
            Err::<(), _>(not_ported("test roll back"))
        });
    }

    /// Ending a connection is one store step: an event it can't record
    /// takes back the connection's end too, though the caller goes on.
    #[tokio::test]
    async fn a_connections_end_that_fails_keeps_nothing() {
        let (_dir, node, group) = node();
        connected(&node, &group);
        let _ = node.transact(None, |t| {
            t.lend().execute("DROP TABLE events", &[]).unwrap();
            let h = GroupsHost::new(t);
            assert!(h.connection_ended(&group, PEER, "removed").is_err());
            assert!(!ended(t), "the step rolled back");
            assert_eq!(h.seam(), None, "the store's failure, not a seam");
            Err::<(), _>(not_ported("test roll back"))
        });
    }

    /// The agent card a connection's hold kept back goes once no
    /// connection in the group is ending (`card_after_hold`), in this
    /// transaction: the hold's mark is cleared, and with no adapter that
    /// has a card, nothing is queued.
    #[tokio::test]
    async fn a_held_card_goes_once_the_connection_ended() {
        let (_dir, node, group) = node();
        connected(&node, &group);
        write(
            &node,
            &[(
                "INSERT INTO kv (key, value) VALUES (?, '1')",
                vec![SqlValue::Text(format!("card_held/{group}"))],
            )],
        );
        let queued = || {
            node.tx(|tx| tx.query("SELECT 1 FROM outbox WHERE group_id IS NOT NULL", &[]))
                .unwrap()
                .len()
        };
        let before = queued();
        node.transact(None, |t| {
            let h = GroupsHost::new(t);
            assert!(h.connection_ended(&group, PEER, "removed").is_ok());
            assert_eq!(h.seam(), None);
            assert!(ended(t));
            Ok(())
        })
        .unwrap();
        let held = node
            .tx(|tx| crate::store::kv::get(&*tx, &format!("card_held/{group}")))
            .unwrap();
        assert_eq!(held, None, "the hold is over");
        assert_eq!(queued(), before, "no adapter has a card");
    }

    /// The host reads the core's state of the group and the store's rows,
    /// and writes the store, over the transaction it was given.
    #[tokio::test]
    async fn the_host_reads_the_core_and_the_store_over_its_transaction() {
        let (_dir, node, group) = node();
        let me = node.me();
        node.transact(None, |t| {
            let h = GroupsHost::new(t);
            assert_eq!(h.epoch(&group).unwrap(), 0);
            let leaves = h.leaves(&group).unwrap();
            assert_eq!(leaves.len(), 1);
            assert_eq!(
                leaves[0].get("mailbox_id"),
                Some(&Json::String(node.mailbox()))
            );
            assert_eq!(leaves[0].get("identity"), Some(&Json::String(me.clone())));
            assert_eq!(leaves[0].get("leaf_index"), Some(&Json::Number(0.into())));
            assert_eq!(h.pending_leaves(&group).unwrap().len(), 0);
            assert_eq!(
                h.policy(&group).unwrap().get("owner"),
                Some(&Json::String(me.clone()))
            );
            assert_eq!(h.identities(&group).unwrap(), vec![me.clone()]);
            assert!(PolicyHost::group(&h, &group).unwrap().is_some());
            assert!(PolicyHost::group(&h, "nope").unwrap().is_none());
            h.kv_set("k/x", "v").unwrap();
            assert_eq!(h.kv("k/x").unwrap().as_deref(), Some("v"));
            h.kv_delete("k/x").unwrap();
            assert_eq!(h.kv("k/x").unwrap(), None);
            h.update_group(&group, &[("msgs_since_commit", Json::Number(5.into()))])
                .unwrap();
            assert_eq!(
                PolicyHost::group(&h, &group)
                    .unwrap()
                    .unwrap()
                    .msgs_since_commit,
                5
            );
            let before = h.outbox().unwrap().len();
            h.enqueue_commit(&group, &Json::Object(Vec::new())).unwrap();
            let rows = h.outbox().unwrap();
            assert_eq!(rows.len(), before + 1);
            assert_eq!(rows.last().map(|r| r.kind.as_str()), Some("commit"));
            assert!(!h.pending_approval(&group).unwrap());
            assert_eq!(h.auto_connections(&group).unwrap().len(), 0);
            assert_eq!(h.new_msg_id().len(), 22, "16 bytes, base64url");
            assert_eq!(h.seam(), None);
            Ok(())
        })
        .unwrap();
    }

    /// A group the core doesn't hold is the core's refusal, which would
    /// repeat on every try: the message fails alone. A row the store can't
    /// read fails it alone as corrupt, never retried.
    #[tokio::test]
    async fn what_would_fail_again_fails_the_message_alone() {
        let (_dir, node, group) = node();
        let unknown = agentconnect_core::encoding::b64(&[7; 16]);
        node.transact(None, |t| {
            let h = GroupsHost::new(t);
            let e = h.epoch(&unknown).unwrap_err();
            let failure = h.failure(&unknown, e);
            assert_eq!(
                (failure.kind, failure.reason.as_str()),
                (Kind::Fails, "CoreError")
            );
            Ok(())
        })
        .unwrap();
        node.transact(None, |t| {
            t.stored(|tx| {
                tx.execute(
                    "UPDATE groups SET epoch = 'x' WHERE group_id = ?",
                    &[SqlValue::Text(group.clone())],
                )
            })?;
            let h = GroupsHost::new(t);
            let e = PolicyHost::group(&h, &group).unwrap_err();
            assert!(matches!(e, GroupError::Corrupt(_)), "{e:?}");
            let failure = h.failure(&group, e);
            assert_eq!(
                (failure.kind, failure.reason.as_str()),
                (Kind::Fails, "CorruptRow")
            );
            Err::<(), _>(not_ported("test roll back"))
        })
        .unwrap_err();
        // A store failure that may pass is tried again; a refusal fails.
        let failed = group_failure(None, &group, GroupError::Failed("disk".into()));
        assert_eq!(failed.kind, Kind::Transient);
        let refused = crate::errors::ApiError::new(409, "gone", "x");
        let failed = group_failure(None, &group, GroupError::Refused(refused));
        assert_eq!((failed.kind, failed.reason.as_str()), (Kind::Fails, "gone"));
        // A locked keystore is waited for, by the reason the human reads.
        let failed = group_failure(None, &group, GroupError::Locked);
        assert_eq!(
            (failed.kind, failed.reason.as_str()),
            (Kind::WaitsUnbounded, "KeystoreError")
        );
        // Only what the groups answer with decides: a core refusal a
        // service met and got past doesn't make a later store failure
        // fail the message for good.
        node.transact(None, |t| {
            let h = GroupsHost::new(t);
            let _ = h.epoch(&unknown);
            let failure = h.failure(&group, GroupError::Failed("disk".into()));
            assert_eq!(failure.kind, Kind::Transient);
            Ok(())
        })
        .unwrap();
    }

    /// A seam a service hits is named, the first one, and the message waits
    /// for that port; an empty notice is nothing to tell.
    #[tokio::test]
    async fn the_first_seam_hit_is_the_one_named() {
        let (_dir, node, group) = node();
        node.transact(None, |t| {
            let h = GroupsHost::new(t);
            let _ = h.hit_for_tests();
            let _ = h.hit("later");
            assert_eq!(h.seam(), Some("tests"));
            let failure = h.failure(&group, GroupError::Failed(String::new()));
            assert_eq!(failure.kind, Kind::NotServed);
            assert!(failure.reason.contains("tests"));
            let h = GroupsHost::new(t);
            h.notify_soon(Vec::new());
            assert_eq!(h.seam(), None);
            Ok(())
        })
        .unwrap();
    }

    /// An epoch change ends the SAS state of the epochs before it, in the
    /// commit's transaction and without a seam: the commitments answered and
    /// sent in an earlier epoch are forgotten, the current epoch's kept.
    #[tokio::test]
    async fn an_epoch_change_forgets_the_sas_state_of_earlier_epochs() {
        let (_dir, node, group) = node();
        // The group a commit further on: an Update of this instance's.
        {
            let databases = node.databases().unwrap();
            let client = databases.client().lock().unwrap();
            let gid = b64_decode(&group, "group").unwrap();
            let mut g = client.load_group(&gid).unwrap().unwrap();
            let out = g.update(&client).unwrap();
            g.confirm_pending_commit(&client, &out.msg_id).unwrap();
        }
        node.transact(None, |t| {
            let h = GroupsHost::new(t);
            let now = u64::try_from(h.epoch(&group).unwrap()).unwrap();
            let mut tx = t.lend();
            for epoch in [now - 1, now] {
                let c = [u8::try_from(epoch % 256).unwrap(); 32];
                crate::store::sas::add_answered(&mut **tx, &group, epoch, &c).map_err(storage)?;
                let sent = crate::store::sas::Sent {
                    group_id: group.clone(),
                    epoch,
                    peer: "ac:v0:peer".into(),
                    commitment: c.to_vec(),
                    at: 0,
                };
                crate::store::sas::add_sent(&mut **tx, &sent).map_err(storage)?;
            }
            drop(tx);
            h.sas_on_epoch_changed(&group, "ac:v0:peer").unwrap();
            assert_eq!(h.seam(), None);
            let tx = t.lend();
            let answered = |epoch: u64| {
                let c = [u8::try_from(epoch % 256).unwrap(); 32];
                crate::store::sas::answered(&**tx, &group, epoch, &c).unwrap()
            };
            assert_eq!((answered(now - 1), answered(now)), (false, true));
            let sent: Vec<u64> = crate::store::sas::sent(&**tx)
                .unwrap()
                .into_iter()
                .filter(|s| s.group_id == group)
                .map(|s| s.epoch)
                .collect();
            assert_eq!(sent, [now]);
            Ok(())
        })
        .unwrap();
    }

    /// A SAS runs' failure keeps its kind through the groups: a transient
    /// one is tried again, one that would repeat fails the message alone.
    #[test]
    fn a_sas_failure_keeps_its_kind_through_the_groups() {
        let of = |kind, reason: &str| {
            let f = Failure {
                kind,
                group_id: None,
                reason: reason.into(),
            };
            group_failure(None, "g", sas_failure(f)).kind
        };
        assert_eq!(of(Kind::Transient, "StorageError"), Kind::Transient);
        for reason in ["CorruptRow", "LockOrder", "CoreError", "SasState"] {
            assert_eq!(of(Kind::Fails, reason), Kind::Fails, "{reason}");
        }
    }

    /// The store failing while an epoch change ends the SAS state fails
    /// the message for another try, never alone and never as a seam.
    #[tokio::test]
    async fn a_store_failure_ending_the_sas_state_is_tried_again() {
        let (_dir, node, group) = node();
        node.transact(None, |t| {
            t.lend()
                .execute("DROP TABLE sas_answered", &[])
                .map_err(storage)?;
            let h = GroupsHost::new(t);
            let e = h.sas_on_epoch_changed(&group, "ac:v0:peer").unwrap_err();
            assert_eq!(h.seam(), None);
            assert_eq!(h.failure(&group, e).kind, Kind::Transient);
            Err::<(), _>(not_ported("test roll back"))
        })
        .unwrap_err();
    }

    /// The store failing while a group that is gone drops its held items
    /// fails the message for another try, never alone and never as a seam.
    #[tokio::test]
    async fn a_store_failure_dropping_the_held_items_is_tried_again() {
        let (_dir, node, group) = node();
        node.transact(None, |t| {
            t.lend().execute("DROP TABLE held", &[]).map_err(storage)?;
            let h = GroupsHost::new(t);
            let e = run_to_end(h.drop_group_holds(&group)).unwrap().unwrap_err();
            assert_eq!(h.seam(), None);
            assert_eq!(h.failure(&group, e).kind, Kind::Transient);
            Err::<(), _>(not_ported("test roll back"))
        })
        .unwrap_err();
    }

    /// The floor register's failure keeps its kind: a row the store can't
    /// read and a broken lock order fail alone, as an unreadable floor state
    /// and the host's refusal do; any other store failure is retried.
    #[test]
    fn a_floor_failure_keeps_its_kind() {
        use crate::floor::register::Error;
        let of = |e: Error| {
            let f = group_failure(None, "g", floor_error(e));
            (f.kind, f.reason)
        };
        let fails = |reason: &str| (Kind::Fails, reason.to_owned());
        assert_eq!(
            of(Error::Storage(StorageError::Corrupt("row".into()))),
            fails("CorruptRow")
        );
        assert_eq!(
            of(Error::Storage(StorageError::LockOrder("bug".into()))),
            fails("LockOrder")
        );
        assert_eq!(of(Error::State("facts")), fails("CorruptRow"));
        assert_eq!(of(Error::Host("unknown group".into())), fails("CoreError"));
        let (kind, _) = of(Error::Storage(StorageError::Backend("disk".into())));
        assert_eq!(kind, Kind::Transient);
    }

    /// A group that is gone is forgotten (its core state deleted) only once
    /// the transaction that found it gone commits.
    #[tokio::test]
    async fn a_group_is_forgotten_only_once_its_transaction_commits() {
        let (_dir, node, group) = node();
        end_groups(&node);
        node.transact(None, |t| {
            GroupsHost::new(t).forget_group_later(&group);
            Err::<(), _>(not_ported("test roll back"))
        })
        .unwrap_err();
        assert!(core_group(&node, &group), "rolled back: kept");
        node.transact(None, |t| {
            GroupsHost::new(t).forget_group_later(&group);
            Ok(())
        })
        .unwrap();
        assert!(!core_group(&node, &group), "committed: forgotten");
    }

    /// An event the groups raise is recorded in the message's transaction;
    /// a store that can't record it fails the follow-up (and the
    /// transaction rolls back), never drops the event silently.
    #[tokio::test]
    async fn an_event_the_store_cant_record_fails_the_follow_up() {
        let (_dir, node, group) = node();
        let rolled = node.transact(None, |t| {
            t.stored(|tx| tx.execute("DROP TABLE events", &[]).map(drop))?;
            let h = GroupsHost::new(t);
            let mut emitted = std::pin::pin!(FollowupHost::emit(
                &h,
                &group,
                "member_leaving",
                None,
                Json::Null
            ));
            let polled = emitted
                .as_mut()
                .poll(&mut std::task::Context::from_waker(std::task::Waker::noop()));
            match polled {
                std::task::Poll::Ready(Err(GroupError::Failed(_))) => {}
                other => panic!("{other:?}"),
            }
            Err::<(), _>(crate::node::inbound::storage("rolled back"))
        });
        assert!(rolled.is_err());
        // The table is back: the transaction rolled back.
        node.transact(None, |t| {
            t.stored(|tx| tx.query("SELECT COUNT(*) FROM events", &[]).map(drop))
        })
        .unwrap();
    }

    /// The invites', the rule connections' and the group data's part of
    /// the host, the core's check of a policy change, and how a fork watch
    /// failure or a random source that failed is taken.
    #[tokio::test]
    async fn the_rest_of_the_host_is_the_stores_and_the_cores() {
        let (_dir, node, group) = node();
        node.transact(None, |t| {
            let h = GroupsHost::new(t);
            assert_eq!(PolicyHost::me(&h), node.me());
            assert_eq!(h.mailbox(), node.mailbox());
            assert_eq!(InviteHost::now(&h), t.now_secs());
            assert!(h.cleanup_departed_roles(), "the config's default");
            assert!(InviteHost::group(&h, &group).unwrap().is_some());
            t.stored(|tx| {
                invites::add_invite(
                    tx,
                    &invites::NewInvite {
                        invite_id: "inv1",
                        group_id: &group,
                        expires_at: t.now_secs() + 60,
                        max_uses: 1,
                        status: "open",
                        replica: false,
                        instance: None,
                        pinned_only: false,
                        no_fallback: false,
                        or_introduced: false,
                    },
                    t.now_secs(),
                )?;
                invites::add_approval(
                    tx,
                    &invites::NewApproval {
                        request_id: "r1",
                        invite_id: "inv1",
                        group_id: &group,
                        request: "",
                        identity: "ac:v0:jo",
                        display_name: "Jo",
                        mailbox_id: "mb-jo",
                        received_at: t.now_secs(),
                        kp_ref: Some("kp1"),
                        instance_id: Some("0000000000000000"),
                    },
                )?;
                invites::set_approval_status(tx, "r1", "pending")?;
                trust::add_auto(
                    tx,
                    &trust::AutoConnection {
                        group_id: group.clone(),
                        identity: "ac:v0:jo".into(),
                        rule: "friends".into(),
                        anchor: "pinned".into(),
                        via: "join".into(),
                        request_id: "r1".into(),
                        rule_hash: "h".into(),
                        approved_at: t.now_secs(),
                        ending: Some("revoked".into()),
                        ..trust::AutoConnection::default()
                    },
                )
                .map(drop)
            })?;
            assert_eq!(h.invites("open").unwrap().len(), 1);
            h.set_invite_status("inv1", "closed").unwrap();
            assert_eq!(h.invites("closed").unwrap().len(), 1);
            assert!(h.pending_approval(&group).unwrap());
            assert!(!h.pending_approval("other").unwrap());
            let autos = h.auto_connections(&group).unwrap();
            assert_eq!(autos.len(), 1);
            assert_eq!(autos[0].0, "ac:v0:jo");
            let row = &autos[0].1;
            assert_eq!(row.get("anchor"), Some(&Json::String("pinned".into())));
            assert_eq!(row.get("ended_at"), Some(&Json::Null));
            assert_eq!(row.get("ending"), Some(&Json::String("revoked".into())));
            h.void_introductions(&group, "ac:v0:jo").unwrap();
            h.delete_group_data(&group).unwrap();
            // The core checks a policy change against the group's state.
            let policy = h.with_group(&group, |g, _| g.policy()?.to_json()).unwrap();
            assert_eq!(h.check_policy_change(&group, &policy), Ok(()));
            let bad = h.check_policy_change(&group, b"{").unwrap_err();
            assert_ne!(bad.kind, "");
            let unknown = agentconnect_core::encoding::b64(&[7; 16]);
            assert!(h.check_policy_change(&unknown, &policy).is_err());
            assert!(h.check_policy_change("not base64!", b"{}").is_err());
            Ok(())
        })
        .unwrap();
    }

    /// A fork watch that can't be read fails alone, the store's failure is
    /// taken as it is, and a random source that failed fails the answer.
    #[tokio::test]
    async fn a_fork_watch_or_a_random_source_that_fails_is_taken_as_the_python_does() {
        let (_dir, node, group) = node();
        assert!(matches!(
            fork_error(forkwatch::Error::State("watch")),
            GroupError::Corrupt(_)
        ));
        assert!(matches!(
            fork_error(forkwatch::Error::Storage(StorageError::Backend(
                "disk".into()
            ))),
            GroupError::Failed(_)
        ));
        // A message id the random source couldn't make is never sent: the
        // groups' answer fails, and the message is tried again.
        node.transact(None, |t| {
            let h = GroupsHost::new(t);
            assert_eq!(h.no_msg_id(), "");
            let e = h.settled(Ok(())).unwrap_err();
            let failure = h.failure(&group, e);
            assert_eq!(
                (failure.kind, failure.reason.as_str()),
                (Kind::Transient, "no_randomness")
            );
            // A transient core error may pass if tried again: retried.
            let h = GroupsHost::new(t);
            let e =
                GroupsHost::<crate::platform::NativeTransport, crate::platform::TokioTimer>::core(
                    &agentconnect_core::Error::Internal("busy"),
                );
            let failure = h.failure(&group, e);
            assert_eq!(failure.kind, Kind::Transient);
            Ok(())
        })
        .unwrap();
    }

    // -- epoch freshness's hooks ----------------------------------------------

    /// `freshness = {interval: 60, identities: 1}` on the group, as stored.
    fn freshness_on(
        t: &InTx<'_, crate::platform::NativeTransport, crate::platform::TokioTimer>,
        group: &str,
    ) {
        t.stored(|tx| {
            tx.execute(
                r#"UPDATE groups SET policy = json_set(policy, '$.freshness',
                   json('{"interval": 60, "identities": 1}')) WHERE group_id = ?"#,
                &[SqlValue::Text(group.into())],
            )
            .map(drop)
        })
        .unwrap();
    }

    /// The group's stored freshness, read in `t`.
    fn fresh_state(
        t: &InTx<'_, crate::platform::NativeTransport, crate::platform::TokioTimer>,
        group: &str,
    ) -> Option<crate::freshness::State> {
        t.stored(|tx| kv::get(tx, &format!("freshness/{group}")))
            .unwrap()
            .map(|raw| crate::freshness::State::from_json(&raw).unwrap())
    }

    #[allow(clippy::cast_precision_loss)] // seconds
    fn secs(node: &Native) -> f64 {
        node.clock.unix_millis() as f64 / 1000.0
    }

    /// A merged commit's epoch is the one this instance entered, now: the
    /// stored state keeps it, through the groups' host, with no seam.
    #[tokio::test]
    async fn the_epoch_a_commit_enters_is_recorded() {
        let (_dir, node, group) = node();
        let now = secs(&node);
        node.transact(None, |t| {
            freshness_on(t, &group);
            t.stored(|tx| {
                kv::set(
                    tx,
                    &format!("freshness/{group}"),
                    &crate::freshness::State::new(BTreeSet::new(), BTreeSet::new()).to_json(),
                )
            })?;
            let h = GroupsHost::new(t);
            h.freshness_entered_epoch(&group, 7).unwrap();
            assert_eq!(h.seam(), None);
            assert_eq!(fresh_state(t, &group).unwrap().entered, Some((7, now)));
            Ok(())
        })
        .unwrap();
    }

    /// After a merged commit: a newcomer waits to count, and a policy that
    /// turned `freshness` on starts the state stale and tells the human,
    /// as `Freshness.after_commit` does; the timer wakes once it commits.
    #[tokio::test]
    async fn after_a_commit_a_newcomer_waits_and_freshness_starts_stale() {
        let (_dir, node, group) = node();
        let now = secs(&node);
        let woken = node.fresh.wake.notified();
        tokio::pin!(woken);
        let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
        node.transact(None, |t| {
            freshness_on(t, &group);
            t.stored(|tx| {
                tx.execute(
                    "INSERT INTO members (group_id, identity, role, instances) \
                     VALUES (?, 'ac:v0:new', 'member', '[]')",
                    &[SqlValue::Text(group.clone())],
                )
                .map(drop)
            })?;
            let h = GroupsHost::new(t);
            let summary = pyjson::loads(br#"{"epoch": 3}"#, 4).unwrap();
            let joined = vec!["ac:v0:new".to_owned()];
            crate::node::apply::run_to_end(h.freshness_after_commit(&group, &summary, &joined))
                .unwrap()
                .unwrap();
            assert_eq!(h.seam(), None);
            let state = fresh_state(t, &group).unwrap();
            assert!(state.stale, "stale from the start");
            assert_eq!(state.turns, 1);
            assert_eq!(state.entered, Some((3, now)));
            assert!(!state.countable.contains("ac:v0:new"), "waits to count");
            assert_eq!(
                state.newcomers.get("ac:v0:new"),
                Some(&(3, BTreeSet::new()))
            );
            Ok(())
        })
        .unwrap();
        let told = node
            .transact(None, |t| {
                t.stored(|tx| {
                    tx.query(
                        "SELECT data FROM events WHERE group_id = ? AND type = 'group_stale'",
                        &[SqlValue::Text(group.clone())],
                    )
                })
            })
            .unwrap();
        assert_eq!(
            told,
            [vec![SqlValue::Text(
                r#"{"reason": "too_few_heard", "heard": 0, "needed": 1}"#.into()
            )]]
        );
        assert!(woken.as_mut().poll(&mut cx).is_ready(), "the timer woke");
    }

    /// After a merged commit that turned `freshness` off in a stale group:
    /// the state goes, the human is told the group is fresh (`off`), and
    /// the outbox is woken to send what it held, once the transaction
    /// commits; one that rolls back wakes nothing and keeps the state, as
    /// `Freshness.after_commit` does.
    #[tokio::test]
    async fn a_commit_turning_freshness_off_wakes_the_outbox_once_committed() {
        let (_dir, node, group) = node();
        let summary = pyjson::loads(br#"{"epoch": 2}"#, 4).unwrap();
        let stale = |t: &InTx<'_, _, _>| {
            let mut state = crate::freshness::State::new(BTreeSet::new(), BTreeSet::new());
            state.turns = 1;
            t.stored(|tx| kv::set(tx, &format!("freshness/{group}"), &state.to_json()))
        };
        let told = |node: &crate::node::test_support::Native| {
            node.transact(None, |t| {
                t.stored(|tx| {
                    tx.query(
                        "SELECT data FROM events WHERE group_id = ? AND type = 'group_fresh'",
                        &[SqlValue::Text(group.clone())],
                    )
                })
            })
            .unwrap()
        };
        node.transact(None, |t| stale(t)).unwrap();
        let wakes = node.outbox_wakes();
        let rolled = node.transact(None, |t| {
            let h = GroupsHost::new(t);
            crate::node::apply::run_to_end(h.freshness_after_commit(&group, &summary, &[]))
                .unwrap()
                .unwrap();
            Err::<(), _>(not_ported("roll back"))
        });
        assert!(rolled.is_err());
        assert_eq!(node.outbox_wakes(), wakes, "rolled back: not woken");
        assert_eq!(told(&node), Vec::<Vec<SqlValue>>::new(), "nothing told");
        node.transact(None, |t| {
            assert!(fresh_state(t, &group).is_some(), "kept");
            let h = GroupsHost::new(t);
            crate::node::apply::run_to_end(h.freshness_after_commit(&group, &summary, &[]))
                .unwrap()
                .unwrap();
            assert_eq!(h.seam(), None);
            // Gone, stored empty as the Python's `_save(None)` stores it.
            let raw = t.stored(|tx| kv::get(tx, &format!("freshness/{group}")))?;
            assert_eq!(raw.as_deref(), Some(""), "the state goes");
            Ok(())
        })
        .unwrap();
        assert_eq!(node.outbox_wakes(), wakes + 1, "woken once committed");
        assert_eq!(
            told(&node),
            [vec![SqlValue::Text(r#"{"reason": "off"}"#.into())]]
        );
    }

    /// What the groups queue (a commit, a message) wakes the outbox once
    /// the transaction commits, as `Engine._enqueue` does; a transaction
    /// that rolls back keeps no row and wakes nothing.
    #[tokio::test]
    async fn what_the_groups_queue_wakes_the_outbox_once_committed() {
        let (_dir, node, group) = node();
        let payload = pyjson::loads(br#"{"intent": {"type": "proposals"}}"#, 4).unwrap();
        let rows = |node: &crate::node::test_support::Native| {
            crate::node::test_support::query(
                node,
                "SELECT COUNT(*) FROM outbox WHERE kind = 'commit'",
            )
        };
        let before = rows(&node);
        let wakes = node.outbox_wakes();
        let rolled = node.transact(None, |t| {
            FollowupHost::enqueue(&GroupsHost::new(t), "commit", Some(&group), &payload).unwrap();
            assert_eq!(node.outbox_wakes(), wakes, "not before the commit");
            Err::<(), _>(not_ported("roll back"))
        });
        assert!(rolled.is_err());
        assert_eq!(rows(&node), before, "rolled back: no row");
        assert_eq!(node.outbox_wakes(), wakes, "rolled back: not woken");
        node.transact(None, |t| {
            FollowupHost::enqueue(&GroupsHost::new(t), "commit", Some(&group), &payload).unwrap();
            Ok(())
        })
        .unwrap();
        assert_ne!(rows(&node), before, "queued");
        assert_eq!(node.outbox_wakes(), wakes + 1, "woken once committed");
    }

    /// A view is current only with the link drained and the core's journal
    /// read with nothing pending; one that can't be read is never current,
    /// and with the link not drained the journal isn't read at all.
    #[test]
    fn a_view_is_current_only_drained_with_the_journal_read_and_empty() {
        assert!(super::current(true, || Ok(0)));
        assert!(!super::current(true, || Ok(1)), "an entry pending");
        assert!(
            !super::current(true, || Err("unreadable".into())),
            "a journal that can't be read"
        );
        assert!(
            !super::current(false, || panic!("not read when not drained")),
            "not drained"
        );
    }

    /// The hook wakes the timer only once its transaction commits.
    #[tokio::test]
    async fn the_hook_wakes_the_timer_only_after_the_commit() {
        let (_dir, node, group) = node();
        let rolled = node.transact(None, |t| {
            freshness_on(t, &group);
            let h = GroupsHost::new(t);
            let summary = pyjson::loads(br#"{"epoch": 1}"#, 4).unwrap();
            crate::node::apply::run_to_end(h.freshness_after_commit(&group, &summary, &[]))
                .unwrap()
                .unwrap();
            Err::<(), _>(not_ported("test roll back"))
        });
        assert!(rolled.is_err());
        let woken = node.fresh.wake.notified();
        tokio::pin!(woken);
        let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
        assert!(woken.as_mut().poll(&mut cx).is_pending(), "rolled back");
    }

    /// A store failure in the hooks is retried; a freshness state this
    /// runtime wouldn't write fails the message alone.
    #[tokio::test]
    async fn a_store_failure_retries_and_a_corrupt_state_fails_alone() {
        let (_dir, node, group) = node();
        let summary = pyjson::loads(br#"{"epoch": 1}"#, 4).unwrap();
        node.transact(None, |t| {
            freshness_on(t, &group);
            t.stored(|tx| kv::set(tx, &format!("freshness/{group}"), "not json"))?;
            let h = GroupsHost::new(t);
            let e = h.freshness_entered_epoch(&group, 2).unwrap_err();
            let failure = h.failure(&group, e);
            assert_eq!(
                (failure.kind, failure.reason.as_str()),
                (Kind::Fails, "CorruptRow")
            );
            let e = crate::node::apply::run_to_end(h.freshness_after_commit(&group, &summary, &[]))
                .unwrap()
                .unwrap_err();
            let failure = h.failure(&group, e);
            assert_eq!(failure.kind, Kind::Fails);
            assert_eq!(h.seam(), None);
            Err::<(), _>(not_ported("test roll back"))
        })
        .unwrap_err();
        node.transact(None, |t| {
            t.stored(|tx| tx.execute("DROP TABLE kv", &[]).map(drop))?;
            let h = GroupsHost::new(t);
            let e = h.freshness_entered_epoch(&group, 2).unwrap_err();
            assert_eq!(h.failure(&group, e).kind, Kind::Transient);
            let e = crate::node::apply::run_to_end(h.freshness_after_commit(&group, &summary, &[]))
                .unwrap()
                .unwrap_err();
            assert_eq!(h.failure(&group, e).kind, Kind::Transient);
            assert_eq!(h.seam(), None);
            Err::<(), _>(not_ported("test roll back"))
        })
        .unwrap_err();
    }

    /// After a message's effects roll back, the store's view of its group
    /// follows the core again (`Engine._refresh`): its members, roles,
    /// policy and epoch, a floor row with nobody holding the floor, and its
    /// creator, in a transaction of its own. A refresh that fails is logged
    /// by the group's tag and its error's kind, and changes nothing; the
    /// next refresh (the next merged commit's, or the next rollback's)
    /// brings the view back.
    #[test]
    fn a_refresh_after_a_rollback_brings_the_view_back_to_the_core() {
        use crate::receive::Finishing as _;

        let records = crate::node::test_support::log_records();
        let (_dir, node, group) = node();
        let query = |sql: &str| crate::node::test_support::query(&node, sql);
        let view = || {
            (
                query("SELECT identity, role, instances FROM members ORDER BY identity"),
                query("SELECT epoch, policy FROM groups"),
                query("SELECT COUNT(*) FROM floor_state"),
                query("SELECT value FROM kv WHERE key LIKE 'group_creator/%'"),
            )
        };
        let core = view();
        assert!(!core.0.is_empty(), "the fixture's group has members");
        let creator = {
            let gid = b64_decode(&group, "group_id").unwrap();
            let databases = node.databases().unwrap();
            let client = databases.client().lock().unwrap();
            client
                .load_group(&gid)
                .unwrap()
                .unwrap()
                .meta()
                .unwrap()
                .created_by
        };
        // The view as a rolled-back message's effects could leave it apart
        // from the core.
        let stale = [
            ("DELETE FROM members", vec![]),
            ("UPDATE groups SET epoch = 7, policy = '{}'", vec![]),
            ("DELETE FROM floor_state", vec![]),
            ("DELETE FROM kv WHERE key LIKE 'group_creator/%'", vec![]),
        ];
        write(&node, &stale);
        let stale_view = view();

        // A refresh that fails changes nothing and says so in the log.
        write(
            &node,
            &[("ALTER TABLE floor_state RENAME TO floor_away", vec![])],
        );
        node.refresh(&group);
        write(
            &node,
            &[("ALTER TABLE floor_away RENAME TO floor_state", vec![])],
        );
        assert_eq!(view(), stale_view, "rolled back whole");
        let tag = crate::log::hid_str(Some(&group));
        let failed: Vec<_> = records
            .lock()
            .unwrap()
            .iter()
            .filter(|r| r.event == "group_refresh_failed")
            .filter(|r| r.fields.iter().any(|(k, v)| k == "group" && *v == tag))
            .cloned()
            .collect();
        assert_eq!(failed.len(), 1, "{failed:?}");
        let fields: Vec<&str> = failed[0].fields.iter().map(|(k, _)| k.as_str()).collect();
        assert_eq!(fields, ["group", "error"]);

        // The next one brings the view back to the core's.
        node.refresh(&group);
        let refreshed = view();
        assert_eq!(refreshed.0, core.0, "members and roles");
        assert_eq!(refreshed.1, core.1, "epoch and policy");
        assert_eq!(refreshed.2, [vec![SqlValue::Integer(1)]], "a floor row");
        assert_eq!(refreshed.3, [vec![SqlValue::Text(creator)]], "the creator");
    }

    /// Whichever way a group came, reading it into the store wakes the group
    /// timer, which gives this instance's key its first look: once that
    /// transaction commits, and not if it is rolled back. A knock reads it in a
    /// transaction it was lent.
    #[tokio::test]
    async fn reading_a_group_into_the_store_wakes_the_group_timer() {
        let (_dir, node, group) = node();
        let woken = || {
            std::pin::pin!(node.group_wake.notified())
                .as_mut()
                .poll(&mut std::task::Context::from_waker(std::task::Waker::noop()))
                .is_ready()
        };
        woken(); // what the group's own making left
        for lent in [false, true] {
            for commits in [false, true] {
                let read = node.transact(None, |t| {
                    if lent {
                        super::super::tx::refresh_in(&node, &mut **t.lend(), &group).unwrap();
                    } else {
                        super::refresh_view_in(t, &group)?;
                    }
                    assert!(!woken(), "not before the commit");
                    if commits {
                        Ok(())
                    } else {
                        Err(super::super::inbound::stopped())
                    }
                });
                assert_eq!(read.is_ok(), commits);
                assert_eq!(woken(), commits, "lent: {lent}");
            }
        }
    }
}

#[cfg(test)]
mod rejoin_tests;
