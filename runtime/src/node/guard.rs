//! The SPEC 10.3 loop guard's trip on the node (`Engine._loop_guard`): a
//! received message whose hop is past the group's limit, which didn't
//! trigger the agent, pauses the group once. The guard's key is set
//! ([`groups::loop_guard`]), the human hears `loop_guard`, and the group's
//! internal `control.pause` (reason `loop_guard`, replying to the message)
//! is queued through the node's send path, all in the message's
//! transaction. A pause the send path refuses (`not_sent`, when a
//! connection in the group is ending) is logged, as the Python logs its
//! `DaemonError`, and the trip stands. A human's `control.resume` starts
//! the guard again ([`groups::reset_loop_guard`]).
//!
//! A trip while the reconnect drain isn't handled yet (SPEC 8.2) pauses the
//! group here at once, but its person and the group are told only when the
//! drain is handled, or after [`WAIT_SECS`]: the resume that ended the
//! episode may be among the messages still to come, and takes the notice
//! away.
//!
//! The message's effects take it on its hop alone ([`super::apply`]), and
//! so does a message that failed ([`super::failed`]), whose trip is one
//! step of the failure's transaction: one that fails is logged and leaves
//! nothing, so it never keeps the message from failing alone.

use super::send::Queued;
use super::tx::InTx;
use crate::groups;
use crate::inbound::Failure;
use crate::limits::MAX_DEPTH;
use crate::node::inbound::storage;
use crate::platform::{Timer, Transport};
use crate::pyjson::{self, Json};
use crate::send::Message;
use crate::store::kv;

/// How long a trip's notice waits for the reconnect drain at most: a relay
/// may never finish it.
const WAIT_SECS: i64 = 60;

impl<T: Transport + 'static, M: Timer + 'static> InTx<'_, T, M> {
    /// Trip the loop guard for `msg_id` from `sender` at `hop`, past
    /// `max_turns` (`_loop_guard`): nothing if the group is paused already.
    /// `reused`: another message had its id before.
    ///
    /// # Errors
    ///
    /// The store's, the event's, or the send path's failure (a refusal
    /// isn't one).
    pub(super) fn trip_loop_guard(
        &self,
        group_id: &str,
        msg_id: &str,
        sender: &str,
        hop: u64,
        max_turns: u64,
        reused: bool,
    ) -> Result<(), Failure> {
        let hop = i64::try_from(hop).unwrap_or(i64::MAX);
        let now = self.now_secs();
        let Some(data) = self
            .stored(|tx| groups::loop_guard(tx, group_id, msg_id, sender, hop, max_turns, now))?
        else {
            return Ok(());
        };
        if self.node.link_drained() {
            return self.tell_loop_guard(group_id, msg_id, reused, &data);
        }
        let notice = Json::Object(vec![
            ("until".into(), Json::Number((now + WAIT_SECS).into())),
            ("reused".into(), Json::Bool(reused)),
            ("data".into(), data),
        ]);
        let key = format!("{}/{group_id}", groups::GUARD_NOTICE);
        self.stored(|tx| kv::set(tx, &key, &pyjson::dumps(&notice)))?;
        self.node.wake_groups();
        Ok(())
    }

    /// Tell the person and the group about a trip that waited, once the
    /// reconnect drain is handled or its time is up; when to look again. In a
    /// group `out_of_sync` it waits for its time: what this instance can't
    /// read yet may hold the resume. A resume meanwhile took the notice away ([`groups::reset_loop_guard`]).
    ///
    /// # Errors
    ///
    /// The store's, the event's, or the send path's failure.
    pub(super) fn tell_waiting_loop_guard(
        &self,
        group_id: &str,
        out_of_sync: bool,
    ) -> Result<Option<i64>, Failure> {
        let key = format!("{}/{group_id}", groups::GUARD_NOTICE);
        let Some(raw) = self.stored(|tx| kv::get(tx, &key))? else {
            return Ok(None);
        };
        let corrupt = || storage("StorageError: kv.loop_notice");
        let notice = pyjson::loads(raw.as_bytes(), MAX_DEPTH).map_err(|_| corrupt())?;
        let data = notice.get("data").ok_or_else(corrupt)?;
        let Some(Json::String(msg_id)) = data.get("msg_id") else {
            return Err(corrupt());
        };
        let until = match notice.get("until") {
            Some(Json::Number(n)) => n.as_i64().ok_or_else(corrupt)?,
            _ => return Err(corrupt()),
        };
        // Never longer than the wait from now: the clock may have gone back.
        let now = self.now_secs();
        let waits = out_of_sync || !self.node.link_drained();
        if waits && now < until && until <= now + WAIT_SECS {
            return Ok(Some(until));
        }
        self.stored(|tx| kv::delete(tx, &key))?;
        let reused = notice.get("reused") == Some(&Json::Bool(true));
        self.tell_loop_guard(group_id, msg_id, reused, data)?;
        Ok(None)
    }

    /// The human's `loop_guard` event and the group's `control.pause`. An id
    /// that is `reused` may be known from before the resume to the others,
    /// who would take a pause that names nothing else for a late one: then it
    /// names an id that nobody knows as well.
    fn tell_loop_guard(
        &self,
        group_id: &str,
        msg_id: &str,
        reused: bool,
        data: &Json,
    ) -> Result<(), Failure> {
        self.emit(Some(group_id), "loop_guard", None, data)?;
        let mut names = vec![msg_id.to_owned()];
        if reused {
            names.extend(self.node.new_msg_id());
        }
        let pause = Message {
            group_id: group_id.to_owned(),
            body: Json::Object(vec![(
                "reason".into(),
                Json::String(groups::GUARD_REASON.into()),
            )]),
            to: None,
            kind: "control.pause".to_owned(),
            origin: "agent".to_owned(),
            reply_to: Some(names),
            internal: true,
            addressee: None,
            floor_grant: false,
            daemon_control: false,
            instance: None,
        };
        if let Queued::Refused(refusal) = self.queue_message(&pause)? {
            tracing::info!(code = %refusal.code, "loop_guard_pause_not_sent");
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests;
