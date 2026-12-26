//! The processing journal's replay on the node (`Engine._replay_journal`,
//! `_replay_entry`, `_fail_entry`, ADR-004): every entry the core holds and
//! the node didn't consume, because a crash or a failure came after the
//! core committed and before the node recorded the result, is finished as
//! [`journal::replay`] decides, with the inbound worker's counting.
//!
//! - A context the runtime didn't write is dropped: the entry is consumed.
//! - A group message's entry finishes as the message would have
//!   ([`receive::finish`]), its event marked replayed, from the relay or
//!   as an own commit confirmed at its ack (`confirm`, no ack), as its
//!   context says: as `_finish` does for both.
//! - A Welcome's entry finishes its join as the Welcome would have: an
//!   invite's as the joiner's does (`_finish_welcome`), a knock's as the
//!   knocker's does, under its Welcome-and-lapse lock
//!   ([`Node::knock_replay`]). A node whose knocker didn't start leaves a
//!   knock's waiting, never failed: the core has joined the group.
//! - An entry whose message fails for a reason that would repeat fails
//!   alone ([`Node::fail_message`]) and is consumed, so the others go on.
//!
//! A replay that stops (a failure that may pass, or one nothing on the node
//! serves yet) leaves the entry it stopped at for the worker
//! ([`crate::inbound::Frames::stopped_at`]), which counts it with the
//! counter the replay shares. A database that fails for an entry stops only
//! the entries of its group, which are tried again apart.

use std::collections::HashSet;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use agentconnect_core::encoding::b64;
use agentconnect_core::journal::JournalEntry;
use serde_json::Value;

use super::Node;
use super::inbound::storage;
use crate::inbound::{BoxFuture, Cause, Counter, Failure, Kind};
use crate::journal::{self, Journal, Step};
use crate::limits::{self, MAX_PAYLOAD_DEPTH};
use crate::platform::{Timer, Transport};
use crate::receive;

/// The event the core recorded in `entry`, as core-py's `event()` gives
/// the Python runtime its `entry["event"]`; `None` for a Welcome's.
pub(super) fn entry_event(entry: &JournalEntry) -> Option<Value> {
    let mut event = super::event::event_value(entry.event.as_ref()?, false);
    if let Value::Object(map) = &mut event {
        map.remove("replayed");
    }
    Some(event)
}

impl<T: Transport + 'static, M: Timer + 'static> Node<T, M> {
    /// Finish what the processing journal holds (`_replay_journal`), with
    /// the inbound worker's counting. If it stops, the entry it stopped at
    /// is kept for the worker.
    ///
    /// A database that fails for one group's entry stops only the entries of
    /// that group: they are kept to be tried again apart
    /// ([`Node::replay_group`]), and the group's messages wait for them. The
    /// refused joins, which are of no group, are kept apart in the same way.
    pub(super) async fn replay(&self) -> Result<(), Failure> {
        let outages = self.outages();
        if let Err(failure) = self.finish_refused_joins() {
            let failure = self.judged(outages, failure);
            if !failure.store_fails() {
                return Err(failure);
            }
            self.keep_replay(None, &failure);
        }
        self.replay_of(None).await
    }

    /// Finish the entries of `group` alone, in their order; the first that
    /// fails stops them.
    pub(super) async fn replay_group(&self, group: &str) -> Result<(), Failure> {
        self.replay_of(Some(group)).await
    }

    async fn replay_of(&self, only: Option<&str>) -> Result<(), Failure> {
        let replaying = Replaying {
            node: self,
            only,
            left: Mutex::default(),
        };
        let clock = super::ClockRef(Arc::clone(&self.clock));
        let counter = Counter::sharing(self, &clock, Arc::clone(&self.inbound.counted));
        match journal::replay(&replaying, &counter).await {
            Ok(()) => Ok(()),
            Err((failure, entry)) => {
                *self
                    .inbound
                    .stopped
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner) = entry;
                Err(failure)
            }
        }
    }

    /// The entry's message fails alone and the entry is consumed
    /// (`_fail_entry`): whether it went. If anything of it fails, it is
    /// logged and the entry stays, as before.
    pub(super) fn fail_entry(&self, entry: &JournalEntry, failure: &Failure) -> bool {
        if self.failed_unjoined(entry) != Ok(false) {
            // Its message is recorded as failed already, without the group it
            // joined: the bare record shows that.
            return false;
        }
        let failed = (|| {
            let ctx =
                limits::loads(&entry.context, MAX_PAYLOAD_DEPTH).map_err(|_| storage("context"))?;
            let joined = journal::joined(entry.welcome, &entry.group_id, &entry.context);
            if let Some(env) = ctx.get("env").filter(|env| {
                env.get("sender").is_some_and(Value::is_string)
                    && env.get("msg_id").is_some_and(Value::is_string)
            }) {
                let event = if entry.welcome {
                    None
                } else {
                    entry_event(entry)
                };
                self.fail_message(env, failure, event.as_ref(), joined.as_ref(), true)?;
            }
            let group_id = (!entry.welcome).then_some(entry.group_id.as_slice());
            journal::Bare::consume(self, &entry.key, group_id).map_err(storage)?;
            if joined.is_some() {
                journal::Bare::forget_join_secrets(self).map_err(storage)?;
            }
            Ok::<(), Failure>(())
        })();
        match failed {
            Ok(()) => true,
            Err(e) => {
                tracing::warn!(
                    kind = ?e.kind,
                    entry = %crate::log::hid_str(Some(&entry.key)),
                    "journal_replay_failed"
                );
                false
            }
        }
    }

    /// Finish `entry` by `step`.
    async fn finish_entry(&self, entry: &JournalEntry, step: Step) -> Result<(), Failure> {
        if self.failed_unjoined(entry)? {
            // Its message is over; the group is shown, out of sync.
            return if journal::fail_entry_bare(self, entry).await {
                Ok(())
            } else {
                Err(storage("unsettled"))
            };
        }
        match step {
            Step::Drop => {
                let group_id = (!entry.welcome).then_some(entry.group_id.as_slice());
                journal::Bare::consume(self, &entry.key, group_id).map_err(storage)
            }
            Step::Message {
                env,
                from_relay,
                path,
            } => {
                let kind = env.get("kind").and_then(Value::as_str).unwrap_or_default();
                let msg = crate::log::hid_str(env.get("msg_id").and_then(Value::as_str));
                tracing::info!(kind, msg = %msg, "journal_replay");
                let mut event = entry_event(entry).unwrap_or(Value::Null);
                if let Value::Object(map) = &mut event {
                    map.insert("replayed".into(), Value::Bool(true));
                }
                let env = Value::Object(env);
                receive::finish(self, &env, &event, from_relay, path).await
            }
            // Finishing a join the core journalled (`_finish_welcome`).
            Step::Welcome {
                env,
                invite_id,
                sender,
            } => {
                let kind = env.get("kind").and_then(Value::as_str).unwrap_or_default();
                let msg = crate::log::hid_str(env.get("msg_id").and_then(Value::as_str));
                tracing::info!(kind, msg = %msg, "journal_replay");
                let env = Value::Object(env);
                self.finish_welcome(&env, &invite_id, &entry.group_id, &sender)
            }
            // Finishing a knock's join, under the knocker's Welcome and
            // lapse lock (`KnockService.finish_welcome`).
            Step::KnockWelcome {
                env,
                knock_id,
                sender,
            } => {
                let kind = env.get("kind").and_then(Value::as_str).unwrap_or_default();
                let msg = crate::log::hid_str(env.get("msg_id").and_then(Value::as_str));
                tracing::info!(kind, msg = %msg, "journal_replay");
                let env = Value::Object(env);
                self.knock_replay(&env, &knock_id, &entry.group_id, &sender)
                    .map(drop)
            }
        }
    }
}

/// **Tests only**: the runtime's database works again once this goes.
#[cfg(test)]
struct Healed<'a, T: Transport + 'static, M: Timer + 'static>(&'a Node<T, M>);

#[cfg(test)]
impl<T: Transport + 'static, M: Timer + 'static> Drop for Healed<'_, T, M> {
    fn drop(&mut self) {
        if let Some(databases) = self.0.databases() {
            databases.store().faults().heal();
        }
    }
}

/// One replay, of every group's entries or of one's.
struct Replaying<'a, T: Transport + 'static, M: Timer + 'static> {
    node: &'a Node<T, M>,
    only: Option<&'a str>,
    /// The groups whose entries stay, as the database fails for one of them.
    left: Mutex<HashSet<String>>,
}

impl<T: Transport + 'static, M: Timer + 'static> Replaying<'_, T, M> {
    fn left(&self) -> MutexGuard<'_, HashSet<String>> {
        self.left.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl<T: Transport + 'static, M: Timer + 'static> Journal for Replaying<'_, T, M> {
    type Entry = JournalEntry;

    fn pending(&self) -> Result<Vec<JournalEntry>, Failure> {
        let mut entries = self.node.journal_pending().map_err(storage)?;
        if let Some(group) = self.only {
            entries.retain(|entry| b64(&entry.group_id) == group);
        }
        Ok(entries)
    }

    /// Kept to be tried again apart, unless this is that try: its frame is
    /// kept already.
    fn set_aside(&self, entry: &JournalEntry, failure: &Failure) -> bool {
        if self.only.is_some() || !failure.store_fails() {
            return false;
        }
        let group = b64(&entry.group_id);
        self.node.keep_replay(Some(&group), failure);
        self.left().insert(group);
        true
    }

    fn passes_over(&self, entry: &JournalEntry) -> bool {
        self.left().contains(&b64(&entry.group_id))
    }

    fn key(&self, entry: &JournalEntry) -> String {
        entry.key.clone()
    }

    fn welcome(&self, entry: &JournalEntry) -> bool {
        entry.welcome
    }

    fn context<'e>(&self, entry: &'e JournalEntry) -> &'e [u8] {
        &entry.context
    }

    fn finish<'a>(
        &'a self,
        entry: &'a JournalEntry,
        step: Step,
    ) -> BoxFuture<'a, Result<(), Failure>> {
        Box::pin(async move {
            #[cfg(test)]
            let _healed = self.node.damages(entry).then(|| Healed(self.node));
            let outages = self.node.outages();
            let finished = self.node.finish_entry(entry, step).await;
            finished.map_err(|failure| self.node.judged(outages, failure))
        })
    }

    fn fail_entry<'a>(&'a self, entry: &'a JournalEntry, cause: Cause) -> BoxFuture<'a, bool> {
        let failure = match cause {
            Cause::Failed(failure) => failure,
            Cause::Exhausted => Failure {
                kind: Kind::Fails,
                group_id: None,
                reason: crate::inbound::RETRIES_EXHAUSTED.into(),
            },
        };
        let went = Node::fail_entry(self.node, entry, &failure);
        Box::pin(async move { went })
    }

    fn fail_entry_bare<'a>(&'a self, entry: &'a JournalEntry) -> BoxFuture<'a, bool> {
        Box::pin(journal::fail_entry_bare(self.node, entry))
    }
}

#[cfg(test)]
mod tests;
