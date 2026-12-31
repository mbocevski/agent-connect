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
//! The message's effects take it on its hop alone ([`super::apply`]), and
//! so does a message that failed ([`super::failed`]), whose trip is one
//! step of the failure's transaction: one that fails is logged and leaves
//! nothing, so it never keeps the message from failing alone.

use super::send::Queued;
use super::tx::InTx;
use crate::groups;
use crate::inbound::Failure;
use crate::platform::{Timer, Transport};
use crate::pyjson::Json;
use crate::send::Message;

impl<T: Transport + 'static, M: Timer + 'static> InTx<'_, T, M> {
    /// Trip the loop guard for `msg_id` from `sender` at `hop`, past
    /// `max_turns` (`_loop_guard`): nothing if the group is paused already.
    ///
    /// # Errors
    ///
    /// The store's, the event's, or the send path's failure (a refusal
    /// isn't one).
    #[cfg(test)]
    pub(super) fn trip_loop_guard(
        &self,
        group_id: &str,
        msg_id: &str,
        sender: &str,
        hop: u64,
        max_turns: u64,
    ) -> Result<(), Failure> {
        self.trip_loop_guard_with_refs(group_id, msg_id, sender, hop, max_turns, &[])
    }

    pub(super) fn trip_loop_guard_with_refs(
        &self,
        group_id: &str,
        msg_id: &str,
        sender: &str,
        hop: u64,
        max_turns: u64,
        refs: &[String],
    ) -> Result<(), Failure> {
        let hop = i64::try_from(hop).unwrap_or(i64::MAX);
        let now = self.now_secs();
        let Some(data) = self.stored(|tx| {
            let tripped = groups::loop_guard(tx, group_id, msg_id, sender, hop, max_turns)?;
            if tripped.is_some() {
                groups::pause_group(tx, group_id, "self", "loop_guard", now, refs)?;
            }
            Ok(tripped)
        })?
        else {
            return Ok(());
        };
        self.emit(Some(group_id), "loop_guard", None, &data)?;
        let pause = Message {
            group_id: group_id.to_owned(),
            body: Json::Object(vec![("reason".into(), Json::String("loop_guard".into()))]),
            to: None,
            kind: "control.pause".to_owned(),
            origin: "agent".to_owned(),
            reply_to: Some(vec![msg_id.to_owned()]),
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
