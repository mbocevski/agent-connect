//! The inviter's side of a join request on the node (`Engine._on_join_request`,
//! SPEC §6.2): [`crate::joins::receive::on_join_request`] over the node's
//! store, keystore and core ([`NodeJoins`]), then the request's one
//! transaction, [`crate::joins::record::recorded`] over a node transaction
//! ([`TxJoins`]). A malformed join request or Welcome is told to the human
//! here too ([`Node::malformed_join`]).
//!
//! The request's checks run before anything is written for it: an invite
//! this node holds open, with uses left, and the core's MAC, signature and
//! sender checks. One that fails them is only marked handled in the inbox
//! and counted, to tell the human of a flood; it leaves no ledger or
//! approval row. One that passes is remembered in the join replay ledger,
//! and its approval, its event and its inbox row are written in the same
//! transaction, so a replay of it is dropped with an audit row and nothing
//! else.
//!
//! The replay ledger in memory has no remove: it is read from the store when
//! first needed, and read again after a transaction that didn't commit and
//! after an invite's requests are forgotten. The failed requests are
//! counted in memory, so a restart starts them again, as the Python's do.
//!
//! The invite's secret is read from the keystore into zeroized buffers and
//! handed to the core; it is never logged, and no error carries it. Neither
//! is a request's body: an error is logged by its kind.

use std::cell::{Cell, RefCell};
use std::sync::{Mutex, PoisonError};

use agentconnect_core::group::VerifiedJoinRequest;
use agentconnect_core::invite::Invite;
use agentconnect_core::ledger::{DEFAULT_LEDGER_CAPACITY, MemoryLedger, ReplayLedger};
use agentconnect_core::{Error as CoreError, JoinRequest};
use futures_util::FutureExt as _;
use serde_json::Value;
use zeroize::Zeroizing;

use super::Node;
use super::api::hosts::ApiHost;
use super::inbound::storage;
use super::introductions::IntroHost;
use super::tx::InTx;
use crate::approvals::ApproveHost;
use crate::config::Config;
use crate::evaluation::{self, Decision};
use crate::groups::GroupError;
use crate::inbound::{Failure, Kind};
use crate::joins::malformed::{self, JoinSecrets, MalformedHost, Unread};
use crate::joins::receive::{JoinFailures, ReceiveHost, Verified, on_join_request};
use crate::joins::record::{self, Capped, RecordHost, Recorded, Req};
use crate::ledger::{self as replay, Ledger};
use crate::platform::{Storage as _, StorageError, Timer, Transport, Tx};
use crate::pyjson::Json;
use crate::resync::lost::WayBack;
use crate::rules::connections;
use crate::send::BoxFuture;
use crate::store::invites::{self, InviteRow, NewApproval};
use crate::store::policy::{AuditRow, audit_add};
use crate::store::trust::{self, AutoConnection};
use crate::store::{GroupRow, groups, inbox, knockers};
use crate::trust::{Introduced, Request};

/// What the node keeps for join requests: the replay ledger (read from the
/// store when first needed), the failed requests counted, and the policy's
/// limits on them.
pub(super) struct JoinState {
    /// The join replay ledger, `None` until read from the store, and again
    /// once it must be read again.
    ledger: Mutex<Option<MemoryLedger>>,
    /// The failed requests of each invite, by reason.
    failures: Mutex<JoinFailures>,
    /// `policy.max_failed_joins_per_invite`.
    max_failed: usize,
    /// `policy.max_pending_joins_per_invite`.
    max_pending: i64,
    /// `policy.join_ledger_per_invite`.
    per_invite: i64,
    /// `policy.auto_approve`.
    auto_approve: bool,
}

impl JoinState {
    pub(super) fn of(config: &Config) -> Self {
        let limit = |key: &str| {
            let value = config
                .policy_limits
                .iter()
                .find(|(k, _)| *k == key)
                .map(|(_, v)| *v);
            debug_assert!(value.is_some(), "the config has every policy limit: {key}");
            value.unwrap_or_default()
        };
        Self {
            ledger: Mutex::new(None),
            failures: Mutex::new(JoinFailures::default()),
            max_failed: usize::try_from(limit("max_failed_joins_per_invite")).unwrap_or(0),
            max_pending: limit("max_pending_joins_per_invite"),
            per_invite: limit("join_ledger_per_invite"),
            auto_approve: config.auto_approve,
        }
    }

    /// `f` over the ledger, read through `tx` first if it isn't held.
    pub(super) fn with_ledger<R>(
        &self,
        tx: &dyn Tx,
        f: impl FnOnce(&mut MemoryLedger) -> R,
    ) -> Result<R, GroupError> {
        let mut held = self.ledger.lock().unwrap_or_else(PoisonError::into_inner);
        if held.is_none() {
            *held = Some(load(tx)?);
        }
        Ok(f(held.get_or_insert_with(MemoryLedger::default)))
    }

    /// Read the ledger from the store again when next needed: the store
    /// changed under it (a rollback, forgotten requests).
    pub(super) fn reload(&self) {
        *self.ledger.lock().unwrap_or_else(PoisonError::into_inner) = None;
    }

    /// Forget the entries past their `forget_after` at `now`, in the store
    /// through `tx` and in the ledger held in memory, under its lock
    /// (`replay.purge`); one not read yet is read from the store as purged.
    ///
    /// # Errors
    ///
    /// The store's failure.
    pub(super) fn purge(&self, tx: &mut dyn Tx, now: i64) -> Result<(), StorageError> {
        let mut held = self.ledger.lock().unwrap_or_else(PoisonError::into_inner);
        match held.as_mut() {
            Some(ledger) => replay::purge(tx, Ledger::Join, ledger, now),
            None => invites::ledger_purge(tx, now).map(drop),
        }
    }
}

/// The join ledger as stored (`_load_join_ledger`).
fn load(tx: &dyn Tx) -> Result<MemoryLedger, GroupError> {
    replay::load(tx, Ledger::Join, DEFAULT_LEDGER_CAPACITY).map_err(|e| match e {
        replay::LedgerError::Storage(e) => GroupError::from(e),
        replay::LedgerError::Core(e) => {
            GroupError::Corrupt(format!("join_ledger: {}", e.kind().as_str()))
        }
    })
}

/// A failure of the node's, as the join's steps report one.
pub(super) fn group_error(f: Failure) -> GroupError {
    match f.kind {
        Kind::Fails => GroupError::Corrupt(f.reason),
        _ => GroupError::Failed(f.reason),
    }
}

/// The core's error, by its kind only: its text may quote the request.
fn core(e: &CoreError) -> GroupError {
    GroupError::Failed(format!("core: {}", e.kind().as_str()))
}

/// The event's cause, if its data names one (`flood_event`'s), and the
/// rest of its data: the Python's `emit(…, cause=…, **data)`.
pub(super) fn split_cause(data: Json) -> (Option<String>, Json) {
    let Json::Object(members) = data else {
        return (None, data);
    };
    let mut cause = None;
    let rest = members
        .into_iter()
        .filter_map(|(key, value)| match (key.as_str(), value) {
            ("cause", Json::String(c)) => {
                cause = Some(c);
                None
            }
            (_, value) => Some((key, value)),
        })
        .collect();
    (cause, Json::Object(rest))
}

/// A join request's way through the node, outside any transaction: each
/// store call is its own short one, as the Python store commits each.
pub(super) struct NodeJoins<'n, T: Transport + 'static, M: Timer + 'static> {
    node: &'n Node<T, M>,
    /// The port a seam in the request's transaction hit, if one did.
    seam: Mutex<Option<&'static str>>,
}

impl<'n, T: Transport + 'static, M: Timer + 'static> NodeJoins<'n, T, M> {
    pub(super) fn new(node: &'n Node<T, M>) -> Self {
        Self {
            node,
            seam: Mutex::new(None),
        }
    }

    /// The port a seam hit, if one did.
    pub(super) fn seam(&self) -> Option<&'static str> {
        *self.seam.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn stored<R>(
        &self,
        f: impl FnOnce(&mut dyn Tx) -> Result<R, StorageError>,
    ) -> Result<R, GroupError> {
        let databases = self
            .node
            .databases()
            .ok_or_else(|| GroupError::Failed("stopped".into()))?;
        databases.store().transaction(f).map_err(GroupError::from)
    }

    /// The request's transaction and what follows its commit
    /// ([`record::recorded`]), in one node transaction whose events are
    /// told once it commits. The transaction's body must not suspend (the
    /// Python's `_apply` says so too): every host call answers at once, and
    /// a body that would wait rolls back.
    fn record(&self, r: &Req<'_, VerifiedJoinRequest>) -> Result<(), GroupError> {
        let mut ledger = ReloadUnlessKept {
            joins: &self.node.joins,
            kept: false,
        };
        let failed = RefCell::new(None);
        let after = RefCell::new(After::default());
        let done = self.node.transact(None, |t| {
            let host = TxJoins::new(t);
            let ended = record::recorded(&host, r)
                .now_or_never()
                .unwrap_or_else(|| Err(GroupError::Failed("the body suspended".into())));
            *self.seam.lock().unwrap_or_else(PoisonError::into_inner) = host.seam.get();
            match ended {
                Ok(()) => {
                    after.replace(host.after.take());
                    Ok(())
                }
                Err(e) => {
                    failed.replace(Some(e));
                    Err(storage("rolled back"))
                }
            }
        });
        if let Err(f) = done {
            // Rolled back, the COMMIT included: the ledger rows it wrote are
            // gone, and so must the ledger's entries be (the guard).
            return Err(failed.take().unwrap_or_else(|| group_error(f)));
        }
        // Committed: the human hears of rules at a cap, and the timer that
        // ends a rule's connections looks again if one approved it.
        let after = after.take();
        self.tell_capped(&after.capped)?;
        ledger.kept = true;
        if after.wake_knocks
            && let Some(knocks) = self.node.owner_knocks()
        {
            knocks.wake();
        }
        Ok(())
    }

    /// `rules.tell_capped`, in a node transaction of its own.
    fn tell_capped(&self, capped: &Capped) -> Result<(), GroupError> {
        if capped.is_empty() {
            return Ok(());
        }
        let capped: Vec<(String, String)> = capped
            .iter()
            .map(|(rule, cap)| (rule.clone(), (*cap).to_owned()))
            .collect();
        self.node
            .transact(None, |t| {
                crate::rules::revoke::tell_capped(&ApiHost::new(t), &capped).map_err(storage)
            })
            .map_err(group_error)
    }
}

impl<T: Transport + 'static, M: Timer + 'static> ReceiveHost for NodeJoins<'_, T, M> {
    type Request = VerifiedJoinRequest;

    fn now(&self) -> i64 {
        self.node.now_secs()
    }

    fn invite(&self, invite_id: &str) -> Result<Option<InviteRow>, GroupError> {
        self.stored(|tx| invites::invite(tx, invite_id))
    }

    fn uses_taken(&self, invite_id: &str) -> Result<i64, GroupError> {
        self.stored(|tx| invites::uses_taken(tx, invite_id))
    }

    fn invite_object(&self, invite: &InviteRow) -> Result<Option<Invite>, GroupError> {
        super::joins::invite_object(self.node, invite)
    }

    fn record_inbox(&self, sender: &str, msg_id: &str, state: &str) -> Result<(), GroupError> {
        let now = self.node.now_secs();
        self.stored(|tx| inbox::record(tx, sender, msg_id, None, state, now, None, None))
    }

    fn verify(
        &self,
        raw: &[u8],
        invite: &Invite,
        sender: &str,
    ) -> Result<(Verified, VerifiedJoinRequest), CoreError> {
        let request = JoinRequest::from_json(raw)?;
        let databases = self
            .node
            .databases()
            .ok_or(CoreError::Internal("stopped"))?;
        let verified = databases
            .client()
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .verify_join_request(&request, invite, sender)?;
        let facts = Verified {
            identity: verified.identity().to_owned(),
            display_name: verified.display_name().to_owned(),
            mailbox_id: verified.mailbox_id().to_owned(),
            instance_id: format!("{:016x}", verified.instance_id()),
            sig_key: verified.signing_key(),
            key_package_ref: verified.key_package_ref().to_vec(),
            forget_after: i64::try_from(verified.forget_after()).unwrap_or(i64::MAX),
        };
        Ok((facts, verified))
    }

    fn audit_dropped(
        &self,
        group_id: &str,
        sender: &str,
        msg_id: &str,
        size: usize,
        reason: &str,
    ) -> Result<(), GroupError> {
        let (now, keep) = (self.node.now_secs(), self.node.kept.audit);
        self.stored(|tx| {
            audit_add(
                tx,
                &dropped(group_id, sender, msg_id, size, reason, now),
                keep,
            )
        })
    }

    fn seen_ref(&self, key_package_ref: &[u8]) -> Result<bool, GroupError> {
        let seen = |l: &MemoryLedger| l.seen_ref(key_package_ref).map_err(|e| core(&e));
        if let Some(ledger) = self
            .node
            .joins
            .ledger
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .as_ref()
        {
            return seen(ledger);
        }
        // Read outside the ledger's lock: a transaction under way holds the
        // store, and takes the ledger's lock inside it.
        let loaded = self.stored(|tx| Ok(load(tx)))??;
        let mut held = self
            .node
            .joins
            .ledger
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        seen(held.get_or_insert(loaded))
    }

    fn open_approval_for(&self, kp_ref: &str) -> Result<Option<String>, GroupError> {
        self.stored(|tx| invites::open_approval_for(tx, kp_ref))
    }

    fn failures(&self) -> &Mutex<JoinFailures> {
        &self.node.joins.failures
    }

    fn max_failed_joins(&self) -> usize {
        self.node.joins.max_failed
    }

    fn emit<'a>(
        &'a self,
        group_id: Option<&'a str>,
        kind: &'a str,
        data: Json,
    ) -> BoxFuture<'a, Result<(), GroupError>> {
        let (cause, data) = split_cause(data);
        let emitted = self
            .node
            .emit_event(group_id, kind, cause.as_deref(), &data)
            .map_err(group_error);
        Box::pin(std::future::ready(emitted))
    }

    fn recorded<'a>(
        &'a self,
        env: &'a Value,
        invite: &'a InviteRow,
        raw: &'a [u8],
        verified: Verified,
        request: VerifiedJoinRequest,
    ) -> BoxFuture<'a, Result<(), GroupError>> {
        let row = crate::envelope::inbox_sender(env);
        let msg_id = crate::envelope::msg_id(env);
        let done = self.record(&Req {
            row: &row,
            msg_id: &msg_id,
            raw,
            invite,
            verified: &verified,
            request: &request,
        });
        Box::pin(std::future::ready(done))
    }
}

/// The audit row of a dropped join request: metadata only.
fn dropped<'a>(
    group_id: &'a str,
    sender: &'a str,
    msg_id: &'a str,
    size: usize,
    reason: &'a str,
    now: i64,
) -> AuditRow<'a> {
    AuditRow {
        group_id,
        at: now,
        direction: "in",
        sender,
        msg_id,
        kind: "join_request",
        size: i64::try_from(size).unwrap_or(i64::MAX),
        decision: "drop",
        reason,
        names: None,
    }
}

/// Reads the join ledger again from the store when dropped, unless the
/// request ended well: a transaction that failed, a COMMIT that failed, a
/// failure after it (as `recorded` does), and a panic that unwinds through
/// it (the inbound worker outlives one) leave no entry in memory that the
/// store doesn't hold, so the joiner's retry isn't dropped as a replay.
struct ReloadUnlessKept<'s> {
    joins: &'s JoinState,
    kept: bool,
}

impl Drop for ReloadUnlessKept<'_> {
    fn drop(&mut self) {
        if !self.kept {
            self.joins.reload();
        }
    }
}

/// What follows the request's commit, noted in its transaction.
#[derive(Default)]
struct After {
    /// The rules found at a cap.
    capped: Capped,
    /// Whether a rule connected the joiner.
    wake_knocks: bool,
}

/// A verified request's transaction over a node transaction: every call
/// on the transaction it is handed, its events recorded through it and
/// told once it commits.
pub(super) struct TxJoins<'b, 'a, T: Transport + 'static, M: Timer + 'static> {
    t: &'b InTx<'a, T, M>,
    seam: Cell<Option<&'static str>>,
    after: RefCell<After>,
}

impl<'b, 'a, T: Transport + 'static, M: Timer + 'static> TxJoins<'b, 'a, T, M> {
    pub(super) fn new(t: &'b InTx<'a, T, M>) -> Self {
        Self {
            t,
            seam: Cell::new(None),
            after: RefCell::new(After::default()),
        }
    }

    /// Note the first seam a service's host hit.
    fn noted(&self, seam: Option<&'static str>) {
        if self.seam.get().is_none() {
            self.seam.set(seam);
        }
    }

    /// Run `f` with a source of fresh keys from the node's randomness.
    fn with_fresh<R>(
        &self,
        f: impl FnOnce(&mut dyn FnMut() -> String) -> Result<R, StorageError>,
    ) -> Result<R, StorageError> {
        super::knocks::with_fresh(self.t.node.event_rng(), f)
    }
}

impl<T: Transport + 'static, M: Timer + 'static> ApproveHost for TxJoins<'_, '_, T, M> {
    fn now(&self) -> i64 {
        self.t.now_secs()
    }

    /// The standing rules count only once the start-up isolation check
    /// found the separate-OS-user mode.
    fn rules_active(&self) -> bool {
        self.t.node.isolation().rules_active
    }

    fn way_back(&self, tx: &dyn Tx, group_id: &str) -> Result<WayBack, StorageError> {
        self.t.node.way_back(tx, group_id)
    }

    fn room(&self, tx: &dyn Tx, group_id: &str) -> Result<Option<i64>, GroupError> {
        super::joins::room(self.t.node, tx, group_id)
    }

    fn role_held(
        &self,
        tx: &dyn Tx,
        group_id: &str,
        identity: &str,
    ) -> Result<Option<&'static str>, GroupError> {
        super::joins::role_held(self.t.node, tx, group_id, identity)
    }

    fn used_by(
        &self,
        tx: &dyn Tx,
        intro_id: Option<&str>,
    ) -> Result<Vec<Introduced>, StorageError> {
        let host = IntroHost::new(self.t);
        let used = crate::introductions::used_by(&host, tx, intro_id);
        self.noted(host.seam());
        used
    }

    fn withdraw_join(
        &self,
        tx: &mut dyn Tx,
        group_id: &str,
        identity: &str,
        request_id: &str,
    ) -> Result<(), StorageError> {
        let host = ApiHost::new(self.t);
        let done = connections::withdraw_join(&host, tx, group_id, identity, request_id);
        self.noted(host.seam());
        done
    }

    /// An approval queued its Add: the outbox builds it once the request
    /// commits.
    fn wake_outbox(&self) {
        self.t.wake_outbox();
    }
}

impl<T: Transport + 'static, M: Timer + 'static> RecordHost for TxJoins<'_, '_, T, M> {
    type Request = VerifiedJoinRequest;

    fn me(&self) -> String {
        self.t.node.me()
    }

    fn join_ledger_per_invite(&self) -> i64 {
        self.t.node.joins.per_invite
    }

    fn max_pending_joins_per_invite(&self) -> i64 {
        self.t.node.joins.max_pending
    }

    fn auto_approve(&self) -> bool {
        self.t.node.joins.auto_approve
    }

    fn ledger_count(&self, tx: &dyn Tx, invite_id: &str) -> Result<i64, GroupError> {
        Ok(invites::join_ledger_count(tx, invite_id)?)
    }

    /// Read from the ledger the transaction loaded as it began
    /// ([`RecordHost::transact`]). If it was let go since (an invite's
    /// requests forgotten meanwhile), the request fails as one that may
    /// pass: it rolls back, and its retry reads the ledger again.
    fn ledger_seen(&self, key: &[u8], kp_ref: &[u8]) -> Result<bool, GroupError> {
        let held = self
            .t
            .node
            .joins
            .ledger
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let ledger = held
            .as_ref()
            .ok_or_else(|| GroupError::Failed("the join ledger isn't loaded".into()))?;
        ledger.seen(key, kp_ref).map_err(|e| core(&e))
    }

    fn remember(
        &self,
        tx: &mut dyn Tx,
        request: &VerifiedJoinRequest,
        key: &[u8],
        verified: &Verified,
        request_id: &str,
        invite_id: &str,
    ) -> Result<Option<String>, GroupError> {
        // Held through the write: no one sees the ledger without this
        // request while the transaction is under way.
        let mut held = self
            .t
            .node
            .joins
            .ledger
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if held.is_none() {
            *held = Some(load(&*tx)?);
        }
        let ledger = held.get_or_insert_with(MemoryLedger::default);
        Ok(replay::remember(
            tx,
            Ledger::Join,
            ledger,
            &mut |l| request.remember_in(l, key),
            request_id,
            &verified.key_package_ref,
            verified.forget_after,
            Some(invite_id),
        )?)
    }

    fn listed(&self, tx: &dyn Tx, group_id: &str, mailbox_id: &str) -> Result<bool, GroupError> {
        Ok(crate::approvals::listed(tx, group_id, mailbox_id)?)
    }

    fn blocked(&self, tx: &dyn Tx, identity: &str) -> Result<bool, GroupError> {
        Ok(knockers::blocked(tx, identity)?)
    }

    fn group(&self, tx: &dyn Tx, group_id: &str) -> Result<Option<GroupRow>, GroupError> {
        Ok(groups::get(tx, group_id)?)
    }

    fn auto_connection(
        &self,
        tx: &dyn Tx,
        group_id: &str,
        identity: &str,
    ) -> Result<Option<AutoConnection>, GroupError> {
        Ok(trust::autos(tx, group_id)?.remove(identity))
    }

    fn introductions(&self, tx: &dyn Tx, identity: &str) -> Result<Vec<Introduced>, GroupError> {
        let now = self.t.now_secs();
        let host = IntroHost::new(self.t);
        let found = crate::introductions::candidates(&host, tx, identity, now, now);
        self.noted(host.seam());
        Ok(found?)
    }

    fn decide(&self, tx: &mut dyn Tx, request: &Request) -> Result<Decision, GroupError> {
        let (active, now) = (self.rules_active(), self.t.now_secs());
        let restricted = self.t.node.isolation().serves_restricted;
        Ok(self
            .with_fresh(|fresh| evaluation::decide(tx, request, active, now, restricted, fresh))?)
    }

    fn approval_taken(
        &self,
        tx: &dyn Tx,
        request_id: &str,
        kp_ref: &str,
    ) -> Result<bool, GroupError> {
        Ok(invites::approval(tx, request_id)?.is_some()
            || invites::open_approval_for(tx, kp_ref)?.is_some())
    }

    fn pending(
        &self,
        tx: &dyn Tx,
        invite_id: &str,
        identity: Option<&str>,
        since: i64,
    ) -> Result<i64, GroupError> {
        Ok(match identity {
            Some(identity) => invites::pending_approvals_of(tx, invite_id, identity, since)?,
            None => invites::pending_approvals_for(tx, invite_id, since)?,
        })
    }

    fn record_inbox(
        &self,
        tx: &mut dyn Tx,
        sender: &str,
        msg_id: &str,
        state: &str,
    ) -> Result<(), GroupError> {
        let now = self.t.now_secs();
        Ok(inbox::record(
            tx, sender, msg_id, None, state, now, None, None,
        )?)
    }

    fn add_approval(&self, tx: &mut dyn Tx, approval: &Json) -> Result<(), GroupError> {
        let text = |key: &str| match approval.get(key) {
            Some(Json::String(s)) => Ok(s.as_str()),
            _ => Err(GroupError::Corrupt(format!("approval.{key}"))),
        };
        let received_at = match approval.get("received_at") {
            Some(Json::Number(n)) => n
                .as_i64()
                .ok_or_else(|| GroupError::Corrupt("approval.received_at".into()))?,
            _ => return Err(GroupError::Corrupt("approval.received_at".into())),
        };
        invites::add_approval(
            tx,
            &NewApproval {
                request_id: text("request_id")?,
                invite_id: text("invite_id")?,
                group_id: text("group_id")?,
                request: text("request")?,
                identity: text("identity")?,
                display_name: text("display_name")?,
                mailbox_id: text("mailbox_id")?,
                received_at,
                kp_ref: Some(text("kp_ref")?),
                instance_id: Some(text("instance_id")?),
            },
        )?;
        Ok(())
    }

    fn audit_dropped(
        &self,
        tx: &mut dyn Tx,
        group_id: &str,
        sender: &str,
        msg_id: &str,
        size: usize,
        reason: &str,
    ) -> Result<(), GroupError> {
        let row = dropped(group_id, sender, msg_id, size, reason, self.t.now_secs());
        Ok(audit_add(tx, &row, self.t.node.kept.audit)?)
    }

    fn emit(
        &self,
        tx: &mut dyn Tx,
        group_id: Option<&str>,
        kind: &str,
        data: Json,
    ) -> Result<(), GroupError> {
        let (cause, data) = split_cause(data);
        self.t
            .emit_with(tx, group_id, kind, cause.as_deref(), &data)
            .map_err(group_error)
    }

    fn pick_introduction(
        &self,
        tx: &dyn Tx,
        rule: &str,
        candidates: &[Introduced],
    ) -> Result<Option<Introduced>, GroupError> {
        Ok(crate::introductions::pick(tx, rule, candidates)?)
    }

    fn use_introduction(
        &self,
        tx: &mut dyn Tx,
        used: &Introduced,
        request_id: &str,
    ) -> Result<AutoConnection, GroupError> {
        let host = IntroHost::new(self.t);
        let kept = crate::introductions::use_introduction(&host, tx, used, request_id);
        self.noted(host.seam());
        let kept = kept?;
        Ok(AutoConnection {
            introducer: Some(kept.introducer),
            intro_id: Some(kept.intro_id),
            intro_group: kept.intro_group,
            ..AutoConnection::default()
        })
    }

    fn add_auto(&self, tx: &mut dyn Tx, row: &AutoConnection) -> Result<bool, GroupError> {
        Ok(trust::add_auto(tx, row)?)
    }

    fn add_rule_use(&self, tx: &mut dyn Tx, rule: &str) -> Result<(), GroupError> {
        Ok(trust::add_use(tx, rule, self.t.now_secs())?)
    }

    fn rule_expiry(&self, tx: &dyn Tx, rule: &str) -> Result<Option<i64>, GroupError> {
        Ok(connections::expiry(tx, rule, self.t.now_secs())?)
    }

    /// `rules.approved(group_id, "join", request_id)`: its event is
    /// recorded in this transaction and told once it commits.
    fn rule_approved(
        &self,
        tx: &mut dyn Tx,
        group_id: &str,
        request_id: &str,
    ) -> Result<(), GroupError> {
        let host = ApiHost::new(self.t);
        let done = connections::approved(&host, tx, group_id, "join", request_id);
        self.noted(host.seam());
        done?;
        Ok(())
    }

    fn approve_join(&self, tx: &mut dyn Tx, request_id: &str) -> Result<(), GroupError> {
        crate::approvals::approve_join(self, tx, request_id)
    }

    fn is_unconfirmed(&self, tx: &dyn Tx, group_id: &str) -> Result<bool, GroupError> {
        Ok(crate::store::membership::is_unconfirmed(tx, group_id)?)
    }

    /// The node transaction under way is the request's.
    fn transact(
        &self,
        f: &mut dyn FnMut(&mut dyn Tx) -> Result<Recorded, GroupError>,
    ) -> Result<Recorded, GroupError> {
        let recorded = {
            let mut tx = self.t.lend();
            // Read before the body: its checks read the ledger.
            self.t.node.joins.with_ledger(&**tx, |_| ())?;
            f(&mut **tx)?
        };
        self.after.borrow_mut().capped.clone_from(&recorded.capped);
        Ok(recorded)
    }

    fn reload_ledger(&self) {
        self.t.node.joins.reload();
    }

    /// Noted for once the request commits, when the caller tells them.
    fn tell_capped<'c>(&'c self, _: &'c Capped) -> BoxFuture<'c, Result<(), GroupError>> {
        Box::pin(std::future::ready(Ok(())))
    }

    fn connected_by_rule(&self, group_id: &str, identity: &str) -> Result<bool, GroupError> {
        self.t
            .stored(|tx| Ok(trust::autos(tx, group_id)?.contains_key(identity)))
            .map_err(group_error)
    }

    /// Noted for once the request commits.
    fn wake_knocks(&self) {
        self.after.borrow_mut().wake_knocks = true;
    }
}

/// A malformed envelope's invite, looked up on the node.
struct Lookup<'n, T: Transport + 'static, M: Timer + 'static>(&'n Node<T, M>);

impl<T: Transport + 'static, M: Timer + 'static> MalformedHost for Lookup<'_, T, M> {
    fn invite_known(&self, invite_id: &str) -> Result<bool, Unread> {
        self.0
            .tx(|tx| invites::invite(tx, invite_id))
            .map(|invite| invite.is_some())
            .map_err(|_| Unread)
    }
}

impl<T: Transport + 'static, M: Timer + 'static> JoinSecrets for Lookup<'_, T, M> {
    fn pending_joins(&self) -> Result<Vec<String>, Unread> {
        self.0
            .tx(|tx| invites::pending_joins(tx))
            .map(|joins| joins.into_iter().map(|j| j.invite_id).collect())
            .map_err(|_| Unread)
    }

    fn join_url(&self, invite_id: &str) -> Result<Option<Zeroizing<Vec<u8>>>, Unread> {
        self.0
            .keys()
            .get(&format!("join/{invite_id}"))
            .map_err(|_| Unread)
    }
}

impl<T: Transport + 'static, M: Timer + 'static> Node<T, M> {
    /// An invite's join request (`_on_join_request`): handled, or the
    /// failure the frame waits or fails with. A seam it reached rolls the
    /// request back, and it waits for that port.
    pub(super) async fn receive_join_request(&self, env: &Value) -> Result<(), Failure> {
        let host = NodeJoins::new(self);
        let handled = on_join_request(&host, env).await;
        handled.map_err(|e| match host.seam() {
            Some(port) => super::inbound::not_ported(port),
            None => join_failure(e),
        })
    }

    /// Tell the human the relay sent a malformed join request or Welcome
    /// (`_malformed_join`): `relay_misbehaviour` with no group, naming the
    /// invite when it is this instance's, at most once per kind, invite and
    /// window (the event's cause).
    pub(super) fn tell_malformed_join(
        &self,
        env: &Value,
        kind: &str,
        problem: &str,
    ) -> Result<(), Failure> {
        let raw = malformed::lenient_b64(env.get("ct"));
        let invite = malformed::malformed_invite(&Lookup(self), kind, raw.as_deref());
        let (cause, data) = malformed::notice(kind, problem, invite.as_deref(), self.now_secs());
        self.emit_event(None, "relay_misbehaviour", Some(&cause), &data)
    }
}

/// A join request's failure, as the frame's: a refusal or a row that
/// isn't the store's shape fails it alone; a locked keystore waits for its
/// unlock, uncounted; anything else may pass, and it waits unacked.
fn join_failure(e: GroupError) -> Failure {
    match e {
        GroupError::Refused(refused) => Failure {
            kind: Kind::Fails,
            group_id: None,
            reason: refused.code,
        },
        GroupError::Corrupt(what) => storage(StorageError::Corrupt(what)),
        GroupError::Failed(why) => Failure {
            kind: Kind::Transient,
            group_id: None,
            reason: why,
        },
        GroupError::Locked => Failure {
            kind: Kind::WaitsUnbounded,
            group_id: None,
            reason: crate::inbound::KEYSTORE_LOCKED.into(),
        },
    }
}

#[cfg(test)]
mod tests;
