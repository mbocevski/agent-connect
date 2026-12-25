//! What the node does while one of its databases can't work (a full disk, an
//! I/O error, a damaged page): no message is judged by it.
//!
//! - **It says nothing about the message.** A frame whose handling failed
//!   while a database did ([`super::Databases::outages`]) waits as one that
//!   needs a locked keystore does ([`Kind::WaitsUnbounded`]): retried in
//!   place, then given up unacked, never counted and never failed alone.
//!   Nothing a peer or the relay sends makes a database count an outage, so
//!   no message can wait this way by what is in it.
//! - **The group's later messages wait behind it.** They were delivered after
//!   it: handled before it, a commit's followers would look like messages
//!   from an epoch ahead, and put the group out of sync. So they are given up
//!   at once, unacked, until it is handled, or a later connection's drain
//!   ends without it (the relay no longer has it).
//! - **Nobody can tell what was saved.** A browser's database can report a
//!   commit as failed that it saved. It is asked then
//!   ([`agentconnect_core::commit_check`]); if it can't say, the node's
//!   memory may differ from it, so both databases take nothing more, the
//!   workers end, and the call that met it answers `interrupted`
//!   ([`Outcome`]). The host stops the node and opens it again.
//! - **The human hears once**, not at every try, and again if a later
//!   connection had no such failure in between.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, MutexGuard, PoisonError};

use serde_json::Value;

use agentconnect_core::provider::StoreFaults;

use super::Node;
use crate::envelope;
use crate::errors::ApiError;
use crate::expire::WELCOME_WAITING;
use crate::inbound::{Failure, Kind, STORE_FAILS};
use crate::platform::{Timer, Transport};
use crate::receive::text;
use crate::store::kv;

/// Why a message waits behind an earlier one of its group.
const BEHIND: &str = "waits_for_an_earlier_message";

/// What a call that changes something answers when nobody can tell whether
/// it did.
const MAYBE_DONE: &str = "the database can't say whether this was saved: it may or may not have \
    been carried out. Check before you repeat it";

/// The most groups whose messages wait. The relay names the group, so it
/// could name any number while the runtime's own database fails.
const MAX_GROUPS: usize = 1024;

/// A group's message that a failing database left unhandled.
struct Waiting {
    /// Its journal key.
    key: String,
    /// The connection it last failed on.
    connection: u64,
}

/// What an outage left waiting.
#[derive(Default)]
pub(super) struct Outage {
    /// Each group's first message left waiting.
    groups: Mutex<HashMap<String, Waiting>>,
    /// The connection a frame last failed on for an outage.
    connection: Mutex<Option<u64>>,
    /// Whether the human heard of this outage.
    told: AtomicBool,
}

impl Outage {
    fn groups(&self) -> MutexGuard<'_, HashMap<String, Waiting>> {
        self.groups.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn connection(&self) -> MutexGuard<'_, Option<u64>> {
        self.connection
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    /// The first message of its group to fail waits; one that fails again
    /// did so on `connection`.
    fn waits(&self, group: &str, key: &str, connection: u64) {
        let mut groups = self.groups();
        if let Some(waiting) = groups.get_mut(group) {
            if waiting.key == key {
                waiting.connection = connection;
            }
        } else if groups.len() < MAX_GROUPS {
            groups.insert(
                group.to_owned(),
                Waiting {
                    key: key.to_owned(),
                    connection,
                },
            );
        }
    }

    /// Whether the message `key` comes after one of its group's that waits.
    fn behind(&self, group: &str, key: &str) -> bool {
        self.groups().get(group).is_some_and(|w| w.key != key)
    }

    /// The message `key` was handled, or failed alone.
    fn settled(&self, group: &str, key: &str) {
        let mut groups = self.groups();
        if groups.get(group).is_some_and(|w| w.key == key) {
            groups.remove(group);
        }
    }

    /// The drain of `connection` is over. A message that last failed on an
    /// earlier one didn't come again, so nothing waits for it any more:
    /// whether any did.
    fn drained(&self, connection: u64) -> bool {
        if self.connection().is_none_or(|last| last < connection) {
            self.told.store(false, Ordering::SeqCst);
        }
        let mut groups = self.groups();
        let before = groups.len();
        groups.retain(|_, w| w.connection >= connection);
        groups.len() < before
    }
}

/// What a call from outside the node met, for its answer if it fails.
pub(crate) struct Outcome {
    faults: StoreFaults,
    /// The databases took nothing more before the call began.
    late: bool,
}

impl Outcome {
    /// `e` as the call answers it: `interrupted` if nobody can tell since the
    /// call began whether a step was saved, and `busy` if it began later and
    /// so did nothing.
    pub(crate) fn of(&self, e: ApiError) -> ApiError {
        if self.late {
            ApiError::new(503, "busy", "the node is stopped")
        } else if self.faults.ended() {
            ApiError::new(503, "interrupted", MAYBE_DONE)
        } else {
            e
        }
    }
}

/// The group and the journal key of a group message's frame.
fn group_message(frame: &Value) -> Option<(&str, String)> {
    let env = frame
        .get("env")
        .filter(|_| text(frame, "t") == Some("deliver"))?;
    if !matches!(
        text(env, "kind"),
        Some("application" | "commit" | "proposal")
    ) {
        return None;
    }
    let group = text(env, "group_id").filter(|g| g.len() <= envelope::MAX_ID_LEN)?;
    let (sender, msg_id) = (text(env, "sender")?, text(env, "msg_id")?);
    Some((group, envelope::journal_key(sender, msg_id)))
}

impl<T: Transport + 'static, M: Timer + 'static> Node<T, M> {
    /// Whether nobody can tell if a step was saved. The node does nothing
    /// more: its host stops it and opens it again, which reads what is there.
    #[must_use]
    pub fn outcome_unknown(&self) -> bool {
        self.core_faults.ended()
    }

    /// Watch what a call that begins now meets.
    pub(crate) fn outcome(&self) -> Outcome {
        Outcome {
            faults: self.core_faults.clone(),
            late: self.outcome_unknown(),
        }
    }

    /// How many calls of the node's databases have failed because one
    /// couldn't work; what a later reading is compared with.
    pub(super) fn outages(&self) -> u64 {
        self.databases().map_or(0, |d| d.outages())
    }

    /// `failure` as it stands for a step that began when `before` outages
    /// had been counted: one that came with an outage says nothing about the
    /// message, whatever it was taken for on its way here.
    pub(super) fn judged(&self, before: u64, failure: Failure) -> Failure {
        if matches!(failure.kind, Kind::Transient | Kind::Fails) && self.outages() > before {
            Failure {
                kind: Kind::WaitsUnbounded,
                group_id: failure.group_id,
                reason: STORE_FAILS.into(),
            }
        } else {
            failure
        }
    }

    /// Why `frame` can't be handled yet: an earlier message of its group
    /// waits for a database that failed. It is given up at once.
    pub(super) fn waits_behind(&self, frame: &Value) -> Result<(), Failure> {
        match group_message(frame) {
            Some((group, key)) if self.outage.behind(group, &key) => Err(Failure {
                kind: Kind::NotServed,
                group_id: Some(group.to_owned()),
                reason: BEHIND.into(),
            }),
            _ => Ok(()),
        }
    }

    /// `frame`'s handling ended with `failure`, which an outage may be
    /// behind ([`Node::judged`]).
    pub(super) fn note_outage(&self, frame: &Value, failure: &Failure) {
        if !failure.store_fails() {
            return;
        }
        let connection = self.link.connections();
        *self.outage.connection() = Some(connection);
        if let Some((group, key)) = group_message(frame) {
            self.outage.waits(group, &key, connection);
        }
        // As for a locked keystore: no pending join lapses while a Welcome
        // waits. Cleared once one is handled.
        let kind = frame.get("env").and_then(|env| text(env, "kind"));
        if kind == Some("welcome_wrapped") {
            let now = self.now_secs().to_string();
            if self.tx(|tx| kv::set(tx, WELCOME_WAITING, &now)).is_err() {
                tracing::warn!("welcome_waiting_unrecorded");
            }
        }
    }

    /// `frame` is done with: handled, or failed alone.
    pub(super) fn outage_settled(&self, frame: &Value) {
        if let Some((group, key)) = group_message(frame) {
            self.outage.settled(group, &key);
        }
    }

    /// The drain of `connection` is over: whether messages waited behind one
    /// that didn't come again, so that they have to be delivered again.
    pub(super) fn outage_drained(&self, connection: u64) -> bool {
        self.outage.drained(connection)
    }

    /// Whether a frame of this connection failed for an outage.
    pub(super) fn outage_now(&self) -> bool {
        *self.outage.connection() == Some(self.link.connections())
    }

    /// Whether the human is told of a frame given up with `failure`: of an
    /// outage once, and of anything else each time.
    pub(super) fn tells_give_up(&self, failure: &Failure) -> bool {
        !failure.store_fails() || !self.outage.told.load(Ordering::SeqCst)
    }

    /// The human was told of a frame given up with `failure`.
    pub(super) fn told_give_up(&self, failure: &Failure) {
        if failure.store_fails() {
            self.outage.told.store(true, Ordering::SeqCst);
        }
    }
}

#[cfg(test)]
mod tests;
