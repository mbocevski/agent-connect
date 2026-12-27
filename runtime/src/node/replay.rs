//! The processing journal's replay on the node (`Engine._replay_journal`,
//! `_replay_entry`, `_fail_entry`, ADR-004): every entry the core holds and
//! the node didn't consume, because a crash or a failure came after the
//! core committed and before the node recorded the result, is finished as
//! [`journal::replay`] decides, with the inbound worker's counting.
//!
//! - An entry whose context the runtime can't read can't be finished: the
//!   human hears of that step too, as of a damaged one, below.
//! - A group message's entry finishes as the message would have
//!   ([`receive::finish`]), its event marked replayed, from the relay or
//!   as an own commit confirmed at its ack (`confirm`, no ack), as its
//!   context says: as `_finish` does for both.
//! - A Welcome's entry finishes its join as the Welcome would have: an
//!   invite's as the joiner's does (`_finish_welcome`), a knock's as the
//!   knocker's does, under its Welcome-and-lapse lock
//!   ([`Node::knock_replay`]). A node whose knocker didn't start leaves a
//!   knock's waiting, never failed: the core has joined the group.
//! - A damaged entry, whose result the core can't read, fails alone too: the
//!   human hears which group lost a step ([`Node::finish_damaged`]).
//! - An entry whose message fails for a reason that would repeat fails
//!   alone ([`Node::fail_message`]) and is consumed, so the others go on.
//!
//! An entry that can't be finished (a failure that may pass, a database that
//! fails, or what nothing on the node serves yet) stops only the entries of its
//! group. They are tried again apart, and that replay leaves the entry it
//! stopped at for the worker ([`crate::inbound::Frames::stopped_at`]), which
//! counts it with the counter the replay shares.

use std::collections::HashSet;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use agentconnect_core::Event;
use agentconnect_core::encoding::b64;
use agentconnect_core::journal::JournalEntry;
use serde_json::{Value, json};

use super::Node;
use super::inbound::storage;
use crate::inbound::{BoxFuture, Cause, Counter, Failure, Kind};
use crate::journal::{self, Journal, Step};
use crate::limits::{self, MAX_PAYLOAD_DEPTH};
use crate::platform::{Timer, Transport};
use crate::pyjson::Json;
use crate::receive;
use crate::store::groups;

/// The reason of a step whose entry is damaged, as the human reads it.
const STEP_UNREADABLE: &str = "step_unreadable";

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
    /// An entry that can't be finished, whatever the reason, stops only the
    /// entries of its group: they are kept to be tried again apart
    /// ([`Node::replay_group`]), and the group's messages wait for them. The
    /// refused joins, which are of no group, are kept apart in the same way.
    pub(super) async fn replay(&self) -> Result<(), Failure> {
        let outages = self.outages();
        let refused = self.finish_refused_joins().or_else(|failure| {
            let failure = self.judged(outages, failure);
            if !failure.store_fails() {
                return Err(failure);
            }
            self.keep_replay(None, &failure);
            Ok(())
        });
        // Whatever failed there, the entries are read: until they are, no
        // message may be handled.
        self.replay_of(None).await?;
        refused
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
        if entry.is_damaged() {
            return self.finish_damaged(entry).is_ok();
        }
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

    /// `entry` doesn't say what the core did, or for which message: its message
    /// fails alone, and the human hears of it. A lost change of a group, or a
    /// step that may have been one, puts the group out of sync. If the entry
    /// names no group the node has, the human hears which groups it may be of.
    fn finish_damaged(&self, entry: &JournalEntry) -> Result<(), Failure> {
        let context = limits::loads(&entry.context, MAX_PAYLOAD_DEPTH);
        let mut env = context
            .ok()
            .and_then(|mut context| context.get_mut("env").map(Value::take))
            .filter(|env| {
                env.get("sender").is_some_and(Value::is_string)
                    && env.get("msg_id").is_some_and(Value::is_string)
            })
            .unwrap_or_else(|| {
                let (sender, msg_id) = entry.key.rsplit_once('/').unwrap_or(("", &entry.key));
                json!({"sender": sender, "msg_id": msg_id})
            });
        let named = env.get("group_id").and_then(Value::as_str);
        let mut known = None;
        for id in [Some(b64(&entry.group_id).as_str()), named]
            .into_iter()
            .flatten()
        {
            if known.is_none() {
                known = self.tx(|tx| groups::get(tx, id))?.map(|g| g.group_id);
            }
        }
        if let Some(group) = known.filter(|_| !entry.welcome) {
            env["group_id"] = json!(group);
            let kind = env.get("kind").and_then(Value::as_str);
            let changed = !matches!(kind, Some("application" | "proposal"));
            let event = entry_event(entry);
            let event = event.or_else(|| changed.then(|| json!({"type": "commit"})));
            let failure = Failure {
                kind: Kind::Fails,
                group_id: Some(group),
                reason: STEP_UNREADABLE.into(),
            };
            self.fail_message(&env, &failure, event.as_ref(), None, true)?;
        } else {
            self.tell_step_lost(&entry.key)?;
        }
        self.drop_entry(entry)
    }

    /// The step of the entry `key`, of no group that is known, is lost: the
    /// human hears of it, with the groups it may be of. The human alone
    /// ([`crate::emit::HUMAN_EVENTS`]): some may be hidden from the agent.
    pub(super) fn tell_step_lost(&self, key: &str) -> Result<(), Failure> {
        let groups = self.tx(|tx| groups::all(tx))?;
        let active = groups.into_iter().filter(|g| g.status == "active");
        let groups = active.map(|g| Json::String(g.group_id)).collect();
        let msg_id = key.rsplit_once('/').map_or(key, |(_, msg_id)| msg_id);
        let text = |value: &str| Json::String(value.into());
        let data = Json::Object(vec![
            ("sender".into(), text("unknown")),
            ("msg_id".into(), text(msg_id)),
            ("message_kind".into(), text("unknown")),
            ("reason".into(), text(STEP_UNREADABLE)),
            ("count".into(), Json::Number(1.into())),
            ("groups".into(), Json::Array(groups)),
        ]);
        let cause = format!("{STEP_UNREADABLE}/{key}");
        self.emit_event(None, "message_failed", Some(&cause), &data)
    }

    fn drop_entry(&self, entry: &JournalEntry) -> Result<(), Failure> {
        let group_id = (!entry.welcome).then_some(entry.group_id.as_slice());
        journal::Bare::consume(self, &entry.key, group_id).map_err(storage)
    }

    /// Finish `entry` by `step`.
    pub(super) async fn finish_entry(
        &self,
        entry: &JournalEntry,
        step: Step,
    ) -> Result<(), Failure> {
        if entry.is_damaged() {
            return self.finish_damaged(entry);
        }
        if self.failed_unjoined(entry)? {
            // Its message is over; the group is shown, out of sync.
            return if journal::fail_entry_bare(self, entry).await {
                Ok(())
            } else {
                Err(storage("unsettled"))
            };
        }
        match step {
            // Nothing of it is lost.
            Step::Drop if entry.event == Some(Event::OwnEcho) => self.drop_entry(entry),
            // The core joined the group: it is shown, out of sync.
            Step::Drop if entry.welcome => {
                if journal::fail_entry_bare(self, entry).await {
                    Ok(())
                } else {
                    Err(storage("unsettled"))
                }
            }
            Step::Drop => self.finish_damaged(entry),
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
            // Finishing a return that the core journalled.
            Step::Return { env, sender } => {
                let kind = env.get("kind").and_then(Value::as_str).unwrap_or_default();
                let msg = crate::log::hid_str(env.get("msg_id").and_then(Value::as_str));
                tracing::info!(kind, msg = %msg, "journal_replay");
                let env = Value::Object(env);
                let group_id = self.finish_return(&env, &entry.group_id, &sender)?;
                self.release_parked(&group_id);
                Ok(())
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
    /// The groups whose entries stay, as one of them can't be finished.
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
        let entries = self.node.journal_pending().map_err(storage);
        let Some(group) = self.only else {
            let entries = entries.map_err(|failure| self.node.entries_unread(failure))?;
            self.node.entries_read();
            return Ok(entries);
        };
        let mut entries = entries?;
        entries.retain(|entry| b64(&entry.group_id) == group);
        if !self.node.counts_try(group) {
            // Tried again so soon, it isn't given up the sooner: the count is
            // only read if this handling has one already.
            let mut counted = super::lock(&self.node.inbound.counted);
            counted.extend(entries.iter().map(|entry| (entry.key.clone(), 0)));
        }
        Ok(entries)
    }

    /// Kept to be tried again apart, unless this is that try: its frame is
    /// kept already.
    fn set_aside(&self, entry: &JournalEntry, failure: &Failure) -> bool {
        if self.only.is_some() {
            return false;
        }
        let group = b64(&entry.group_id);
        self.node.keep_replay(Some(&group), failure);
        self.left().insert(group);
        true
    }

    fn passes_over(&self, entry: &JournalEntry) -> bool {
        let group = b64(&entry.group_id);
        self.left().contains(&group) || self.only.is_none() && self.node.replayed_apart(&group)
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
            #[cfg(test)]
            if let Some(failure) = self.node.unfinished(entry) {
                return Err(failure);
            }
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
