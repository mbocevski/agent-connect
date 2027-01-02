//! This instance's leave proposal on the node: the host of
//! [`crate::groups::proposal::run_proposal`] for the outbox's proposal
//! rows. The leave's state and the owner's hand-over are read through the
//! groups' host, each in a transaction of its own; the proposal is the
//! core's, built under the client lock; the send is the outbox's request,
//! and the relay's refusal goes through the group's refusal
//! ([`Node::on_group_refused`]).

use std::sync::PoisonError;

use agentconnect_core::encoding::b64_decode;
use agentconnect_core::{ErrorKind, Group};

use super::Node;
use super::apply::run_to_end;
use super::groups::GroupsHost;
use super::outbox::stop_of;
use super::tx::InTx;
use crate::commit::Refusal;
use crate::groups::proposal::ProposalHost;
use crate::groups::{FollowupHost as _, MemberHost as _};
use crate::outbox::Refused;
use crate::platform::{Timer, Transport};
use crate::pyjson::Json;
use crate::send::{BoxFuture, Stop};
use crate::store::outbox;

/// The proposal host over `node`.
pub(super) struct Proposer<'a, T: Transport + 'static, M: Timer + 'static> {
    node: &'a Node<T, M>,
    mailbox: String,
}

impl<'a, T: Transport + 'static, M: Timer + 'static> Proposer<'a, T, M> {
    pub(super) fn new(node: &'a Node<T, M>) -> Self {
        Self {
            node,
            mailbox: node.mailbox(),
        }
    }

    /// `f` over the groups' host, in a transaction of its own.
    fn groups<R>(
        &self,
        group_id: &str,
        f: impl FnOnce(&GroupsHost<'_, '_, T, M>) -> Result<R, crate::groups::GroupError>,
    ) -> Result<R, Stop> {
        self.node
            .transact(None, |t: &InTx<'_, T, M>| {
                let host = GroupsHost::new(t);
                f(&host).map_err(|e| host.failure(group_id, e))
            })
            .map_err(stop_of)
    }

    /// `f` over the group in the core, under the client lock alone; a
    /// failure of the core that may pass is retried, a stopped node too, and
    /// a panic fails the row.
    fn core<R>(
        &self,
        group_id: &str,
        f: impl FnOnce(
            &agentconnect_core::Client<agentconnect_core::SqliteStore>,
            &mut Group,
        ) -> agentconnect_core::Result<R>,
    ) -> Result<agentconnect_core::Result<R>, Stop> {
        let gid = b64_decode(group_id, "group_id").map_err(|_| Stop::Error("group_id".into()))?;
        let databases = self.node.databases().ok_or(Stop::Transient)?;
        let client = databases
            .client()
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let answer = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            match client.load_group(&gid)? {
                Some(mut group) => f(&client, &mut group),
                None => Err(agentconnect_core::Error::Malformed("unknown group id")),
            }
        }))
        // A panic would repeat on every try: the row fails rather than wait
        // for ever.
        .map_err(|_| Stop::Error("core_panic".into()))?;
        match answer {
            Err(e) if e.kind() == ErrorKind::Transient => Err(Stop::Transient),
            answer => Ok(answer),
        }
    }
}

impl<T: Transport + 'static, M: Timer + 'static> ProposalHost for Proposer<'_, T, M> {
    fn mailbox(&self) -> &str {
        &self.mailbox
    }

    fn epoch(&self, group_id: &str) -> Result<i64, Stop> {
        let epoch = self
            .core(group_id, |_, g| Ok(g.epoch()))?
            .map_err(|e| Stop::Error(e.kind().as_str().into()))?;
        i64::try_from(epoch).map_err(|_| Stop::Error("epoch".into()))
    }

    fn leaving(&self, group_id: &str) -> Result<bool, Stop> {
        self.groups(group_id, |h| crate::groups::leaving(h, group_id))
    }

    fn owner_must_transfer(&self, group_id: &str) -> Result<bool, Stop> {
        self.groups(group_id, |h| {
            crate::groups::owner_must_transfer(h, group_id)
        })
    }

    fn blocked<'a>(&'a self, group_id: &'a str) -> BoxFuture<'a, Result<(), Stop>> {
        let told = self.groups(group_id, |h| {
            let pending = Err(crate::groups::GroupError::Failed("blocked: pending".into()));
            run_to_end(crate::groups::blocked(h, group_id)).unwrap_or(pending)
        });
        Box::pin(async move { told })
    }

    fn members(&self, group_id: &str) -> Result<Vec<Json>, Stop> {
        self.groups(group_id, |h| h.leaves(group_id))
    }

    fn pending_leaves(&self, group_id: &str) -> Result<Vec<Json>, Stop> {
        self.groups(group_id, |h| h.pending_leaves(group_id))
    }

    fn propose_leave(&self, group_id: &str) -> Result<Option<(Vec<u8>, i64)>, Stop> {
        let node = self.node;
        node.outbox_stored(|tx| crate::store::outbox::end_refused(tx, group_id, None))?;
        // Both under one lock: the envelope names the epoch the proposal is
        // made in, whatever commit is followed next.
        let proposed = self.core(group_id, |c, g| {
            if g.pending_refused(c)? {
                // Its own leave takes the place of a commit the relay refused.
                g.discard_pending_commit(c)?;
            }
            let epoch = g.epoch();
            Ok((g.propose_leave(c)?, epoch))
        })?;
        let Ok((proposal, epoch)) = proposed else {
            return Ok(None);
        };
        let epoch = i64::try_from(epoch).map_err(|_| Stop::Error("epoch".into()))?;
        Ok(Some((proposal, epoch)))
    }

    fn left_epoch(&self, group_id: &str, epoch: i64) -> Result<bool, Stop> {
        Ok(self.epoch(group_id)? != epoch)
    }

    fn new_msg_id(&self) -> Result<String, Stop> {
        self.node.new_msg_id().ok_or(Stop::Transient)
    }

    fn update_outbox(&self, seq: i64, payload: &Json) -> Result<(), Stop> {
        self.node
            .outbox_stored(|tx| outbox::update(tx, seq, Some(payload), None))
    }

    fn request<'a>(
        &'a self,
        frame: Json,
        msg_id: &'a str,
    ) -> BoxFuture<'a, Result<Result<(), Refusal>, Stop>> {
        Box::pin(async move {
            self.node
                .outbox_request(&frame, msg_id)
                .await
                .map(|r| r.map(drop))
        })
    }

    fn refused(&self, seq: i64, code: &str) -> Refused {
        self.node.outbox_refused(seq, code)
    }

    fn on_group_refused<'a>(
        &'a self,
        group_id: &'a str,
        code: &'a str,
    ) -> BoxFuture<'a, Result<(), Stop>> {
        let done = self.node.on_group_refused(group_id, code).map_err(stop_of);
        Box::pin(async move { done })
    }
}

#[cfg(test)]
mod tests;
