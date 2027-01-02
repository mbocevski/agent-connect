//! The node's host for an outbox frame row ([`crate::frame::run_frame`],
//! `Engine._run_frame`): registering or releasing a group, a join, an
//! invite's use, a knock, or a group-bound send queued as a frame.
//!
//! It keeps the outbox's rules ([`super::outbox`]): the frame goes on the
//! link outside any transaction, and what follows the relay's answer is
//! one short transaction per store method, as the Python's autocommit.
//! A crash between the relay's answer and those writes sends the row
//! again, with its own `msg_id`, and the relay answers each as a repeat
//! (SPEC §8.3, §8.4): a join's envelope is dropped, a group's registration
//! is `accepted` and changes nothing, and an invite's use isn't spent
//! twice. A join whose invite closed meanwhile is refused instead: it stays
//! pending a while, for the Welcome its first request may have brought.

use super::Node;
use super::outbox::stop_of;
use crate::commit::Refusal;
use crate::frame::FrameHost;
use crate::groups::GroupError;
use crate::joins::check;
use crate::outbox::Refused;
use crate::platform::{Timer, Transport};
use crate::pyjson::Json;
use crate::send::{BoxFuture, Ran, Stop};
use crate::store::invites::{self, InviteRow};
use crate::store::outbox;

fn ready<'a, R: Send + 'a>(value: R) -> BoxFuture<'a, R> {
    Box::pin(async move { value })
}

/// [`FrameHost`] on the node.
pub(super) struct Frames<'n, T: Transport + 'static, M: Timer + 'static> {
    pub(super) node: &'n Node<T, M>,
}

/// A secret's deletion that failed, as the outbox reads it: a store
/// failure is retried, a corrupt kept list fails the row.
fn forgotten(e: GroupError) -> Stop {
    match e {
        GroupError::Corrupt(why) => Stop::Error(why),
        GroupError::Refused(_) | GroupError::Failed(_) | GroupError::Locked => Stop::Transient,
    }
}

impl<T: Transport + 'static, M: Timer + 'static> FrameHost for Frames<'_, T, M> {
    fn request<'a>(
        &'a self,
        frame: &'a Json,
        msg_id: &'a str,
    ) -> BoxFuture<'a, Result<Result<(), Refusal>, Stop>> {
        Box::pin(async move {
            self.node
                .outbox_request(frame, msg_id)
                .await
                .map(|r| r.map(drop))
        })
    }

    /// A knock's row: the node's knocker sends it.
    fn knock_send_frame<'a>(&'a self, payload: &'a Json) -> BoxFuture<'a, Result<Ran, Stop>> {
        Box::pin(self.node.knock_send_frame(payload))
    }

    fn refused(&self, seq: i64, code: &str) -> Refused {
        self.node.outbox_refused(seq, code)
    }

    fn on_group_create_refused<'a>(
        &'a self,
        group_id: &'a str,
        code: &'a str,
    ) -> BoxFuture<'a, Result<(), Stop>> {
        ready(
            self.node
                .on_group_create_refused(group_id, code)
                .map_err(stop_of),
        )
    }

    fn on_group_refused<'a>(
        &'a self,
        group_id: &'a str,
        code: &'a str,
    ) -> BoxFuture<'a, Result<(), Stop>> {
        ready(self.node.on_group_refused(group_id, code).map_err(stop_of))
    }

    fn keep_payload(&self, seq: i64, payload: &Json) -> Result<(), Stop> {
        self.node
            .outbox_stored(|tx| outbox::update(tx, seq, Some(payload), None))
    }

    fn await_welcome(&self, invite_id: &str) -> Result<(), Stop> {
        let now = self.node.now_secs();
        let due = self
            .node
            .outbox_stored(|tx| check::await_welcome(tx, invite_id, now))?;
        self.node.check_joins_at(due);
        Ok(())
    }

    fn finish_join(&self, invite_id: &str, status: &str) -> Result<(), Stop> {
        self.node
            .outbox_stored(|tx| invites::finish_join(tx, invite_id, status, None))
    }

    fn forget_secret(&self, name: &str) -> Result<(), Stop> {
        self.node.forget_secret(name).map_err(forgotten)
    }

    /// An event about no group, in a transaction of its own; what no retry
    /// passes (a lock-order refusal) fails the row.
    fn emit<'a>(&'a self, kind: &'a str, data: Json) -> BoxFuture<'a, Result<(), Stop>> {
        let emitted = self
            .node
            .transact(None, |t| t.emit(None, kind, None, &data))
            .map_err(stop_of);
        ready(emitted)
    }

    fn invite(&self, invite_id: &str) -> Result<Option<InviteRow>, Stop> {
        self.node.outbox_stored(|tx| invites::invite(tx, invite_id))
    }

    fn approved_uses(&self, invite_id: &str) -> Result<i64, Stop> {
        let approved = self
            .node
            .outbox_stored(|tx| invites::approvals(tx, "approved"))?;
        let used = approved.iter().filter(|a| a.invite_id == invite_id).count();
        Ok(i64::try_from(used).unwrap_or(i64::MAX))
    }

    fn set_invite_status(&self, invite_id: &str, status: &str) -> Result<(), Stop> {
        self.node
            .outbox_stored(|tx| invites::set_invite_status(tx, invite_id, status))
    }

    /// The store's rows, then the ledger in memory, which is read again.
    fn forget_invite_requests(&self, invite_id: &str) -> Result<(), Stop> {
        let forgotten = self
            .node
            .outbox_stored(|tx| invites::join_ledger_forget(tx, invite_id).map(drop));
        self.node.joins.reload();
        forgotten
    }
}

#[cfg(test)]
mod tests;
