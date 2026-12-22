//! The leave of a member that reported a SAS mismatch, until a member
//! commits it (`MismatchLeaves`, SPEC §11.5).
//!
//! A leave proposal is void once its epoch ends, so one proposal isn't
//! enough: another commit may land first, the member may be behind, or the
//! relay may fail. After the report nothing passes to or from the agent, and
//! the group is `left` for everyone who asks. Only the group's MLS state
//! stays, for this: the member follows the group's commits in the core
//! alone, and proposes its leave once in each epoch it reaches.
//!
//! It ends when the removal is committed, when the member can't follow the
//! group any more, when it became the owner's last instance and can't hand
//! ownership over, and at the latest [`KEEP_SECS`] after the report, by this
//! instance's own clock. Whatever ends it, the state is erased and the human
//! is told how it went (`mismatch_leave`).
//!
//! The timer and the inbound worker run on different threads, so whatever
//! acts on the group in the core does it in one hold of the client lock with
//! the check that the core hasn't joined the group again
//! ([`Node::in_left_group`]), inside a store transaction that found the
//! leave still under way: nothing here ever acts on a new membership.

use std::collections::BTreeMap;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use agentconnect_core::encoding::{b64, b64_decode};
use agentconnect_core::group::{Group, MessageKind, peek_header};
use agentconnect_core::{Client, ErrorKind, SqliteStore};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use super::groups::GroupsHost;
use super::inbound::{stopped, storage};
use super::mismatch::HandOverNode;
use super::route::core_epoch_strict;
use super::tx::InTx;
use super::{Node, child, lock};
use crate::after_commit;
use crate::backoff::Backoff;
use crate::groups;
use crate::inbound::{Failure, Kind};
use crate::json_object;
use crate::platform::{StorageError, Timer, Transport, Tx};
use crate::pyjson::Json;
use crate::store::{GroupRow, kv, outbox};

/// The `kv` prefix of a leave's record, and the kind of the event that tells
/// the human how it went.
const KEY: &str = "mismatch_leave";
/// How long the core's state is kept, from the report.
pub(super) const KEEP_SECS: i64 = 24 * 3600;
/// An answer the relay holds back is waited for this long; the same bytes go
/// out again after it, under the same `msg_id` (SPEC §8.3).
const ANSWER_SECS: i64 = 30;
/// The backoff between tries of the same bytes (`Backoff(base=1.0,
/// cap=300.0)`).
const BASE_SECS: f64 = 1.0;
const CAP_SECS: f64 = 300.0;

/// How a leave stands.
#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum State {
    /// Under way.
    Pending,
    /// The removal was committed.
    Through,
    /// Its time was over first.
    TimedOut,
    /// A commit this member couldn't follow.
    CannotFollow,
    /// This member became the owner's last instance, and nobody took over.
    NoOwner,
}

impl State {
    fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Through => "through",
            Self::TimedOut => "timed_out",
            Self::CannotFollow => "cannot_follow",
            Self::NoOwner => "no_owner",
        }
    }
}

/// A leave's record: after its end only `state` and `until` matter. The
/// envelopes hold ciphertext and routing only.
#[derive(Clone, Serialize, Deserialize)]
#[allow(clippy::struct_excessive_bools)] // a record of what happened
struct Leave {
    state: State,
    /// When the core's state goes at the latest, in unix seconds.
    until: i64,
    /// An own commit from before the report that may have reached the relay.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    commit: Option<Value>,
    /// The relay refused `commit`'s repeat: the group's messages decide.
    refused: bool,
    /// The epoch the leave was last proposed in.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    tried: Option<u64>,
    /// `control.leave`, and whether the relay took it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    notice: Option<Value>,
    noticed: bool,
    /// The proposal, until its epoch ends.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    proposal: Option<Value>,
    /// The one hand-over was tried.
    handed_over: bool,
    /// The record kept made no sense: a leave that can't be followed, its
    /// time over. Never stored.
    #[serde(skip)]
    unreadable: bool,
}

impl Leave {
    fn new(state: State, until: i64) -> Self {
        Self {
            state,
            until,
            commit: None,
            refused: false,
            tried: None,
            notice: None,
            noticed: false,
            proposal: None,
            handed_over: false,
            unreadable: false,
        }
    }

    /// Whether the envelopes kept are ones this runtime can send.
    fn makes_sense(&self) -> bool {
        [&self.commit, &self.notice, &self.proposal]
            .into_iter()
            .flatten()
            .all(|env| {
                env.get("msg_id").is_some_and(Value::is_string)
                    && env.get("epoch").is_some_and(Value::is_u64)
            })
    }
}

fn key(group_id: &str) -> String {
    format!("{KEY}/{group_id}")
}

/// A leave's record. One that makes no sense is a leave that can't be
/// followed: its time is over, so the group's state isn't kept for it, and
/// the next [`Node::expire_mismatch_leaves`] ends it and tells the human. A
/// store that can't be read is the error, and decides nothing.
fn load(tx: &dyn Tx, group_id: &str) -> Result<Option<Leave>, StorageError> {
    let text = match kv::get(tx, &key(group_id)) {
        Ok(None) => return Ok(None),
        Ok(Some(text)) => Some(text),
        Err(StorageError::Corrupt(_)) => None, // the value isn't text
        Err(e) => return Err(e),
    };
    let leave = text
        .and_then(|text| serde_json::from_str::<Leave>(&text).ok())
        .filter(Leave::makes_sense);
    Ok(Some(leave.unwrap_or_else(|| {
        let group = crate::log::hid_str(Some(group_id));
        tracing::warn!(group = %group, "mismatch_leave_unreadable");
        Leave {
            unreadable: true,
            ..Leave::new(State::Pending, 0)
        }
    })))
}

fn load_pending(tx: &dyn Tx, group_id: &str) -> Result<Option<Leave>, StorageError> {
    Ok(load(tx, group_id)?.filter(|l| l.state == State::Pending))
}

fn save(tx: &mut dyn Tx, group_id: &str, leave: &Leave) -> Result<(), StorageError> {
    let text =
        serde_json::to_string(leave).map_err(|_| StorageError::Backend("mismatch_leave".into()))?;
    kv::set(tx, &key(group_id), &text)
}

/// Whether the group's core state stays at `now` for a leave under way
/// (`MismatchLeaves.keeps`).
///
/// # Errors
///
/// The store's.
pub(super) fn keeps(tx: &dyn Tx, group_id: &str, now: i64) -> Result<bool, StorageError> {
    Ok(load_pending(tx, group_id)?.is_some_and(|l| now < l.until))
}

/// For the group view: how the leave went, or until when it is tried
/// (`MismatchLeaves.view`); `null` without one.
///
/// # Errors
///
/// The store's.
pub(super) fn view(tx: &dyn Tx, group_id: &str) -> Result<Json, StorageError> {
    Ok(load(tx, group_id)?.map_or(Json::Null, |l| {
        let state = if l.unreadable {
            State::CannotFollow
        } else {
            l.state
        };
        json_object! {"state": state.as_str(), "until": l.until}
    }))
}

/// Start the leave, in the caller's transaction: the limit counts from
/// `since`, the report (`MismatchLeaves.begin`).
///
/// An own commit still pending in the core blocks the proposal. The outbox
/// row that would settle it fails with the group, so its envelope moves
/// here. The row gets the envelope before the first send: without one, the
/// commit was never sent.
///
/// # Errors
///
/// The store's.
pub(super) fn begin(tx: &mut dyn Tx, group_id: &str, since: i64) -> Result<(), StorageError> {
    let commit = outbox::in_state(tx, "queued")?
        .iter()
        .filter(|r| r.kind == "commit" && r.group_id.as_deref() == Some(group_id))
        .find_map(|r| r.payload.get("env").map(Value::from));
    let leave = Leave {
        commit,
        ..Leave::new(State::Pending, since.saturating_add(KEEP_SECS))
    };
    save(tx, group_id, &leave)
}

/// The leaves' timer: its wake, and when each group's bytes go out again
/// (forgotten by a restart).
#[derive(Default)]
pub(super) struct Leaves {
    wake: Arc<tokio::sync::Notify>,
    retry: Mutex<BTreeMap<String, Retry>>,
    /// Holds a step right after it asked whether this instance must hand
    /// the group over.
    #[cfg(test)]
    asked_owner: tests::Pause,
}

struct Retry {
    backoff: Backoff,
    at: f64,
}

impl Leaves {
    /// Forget `group_id`'s backoff: the relay took something, or the leave
    /// is another one or over.
    pub(super) fn forget(&self, group_id: &str) {
        lock(&self.retry).remove(group_id);
    }

    /// The group moved on: whatever is next goes out now.
    fn now(&self, group_id: &str) {
        if let Some(retry) = lock(&self.retry).get_mut(group_id) {
            retry.at = 0.0;
        }
    }

    fn at(&self, group_id: &str) -> f64 {
        lock(&self.retry).get(group_id).map_or(0.0, |r| r.at)
    }
}

/// What the relay said to an envelope.
enum Answer {
    /// It took it.
    Accepted,
    /// Nothing, or "not now": the same bytes go out again.
    NotNow,
    /// "No", with this code.
    Refused(crate::relay::RelayCode),
}

/// The group in the core, as [`Node::in_left_group`] found it.
enum Left<R> {
    /// The core joined it again, or that can't be told: nothing was done.
    JoinedAgain,
    /// The core holds no such group.
    Gone,
    /// It is the one that was left.
    Here(R),
}

/// What [`Node::next_env`] found to send.
enum Next {
    /// The leave ended, or it was proposed in this epoch.
    Nothing,
    /// The group moved to another epoch meanwhile.
    Moved,
    /// This one was taken already.
    Taken,
    /// This envelope.
    Send(Value),
}

/// What goes out in an epoch, in this order.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Step {
    /// `control.leave` (SPEC §9.2). It never brings a key update with it
    /// (SPEC §3.1).
    Notice,
    Proposal,
}

/// A core failure, by its kind: one that may pass is tried again.
fn core_failure(group_id: &str, e: &agentconnect_core::Error) -> Failure {
    Failure {
        kind: if e.kind() == ErrorKind::Transient {
            Kind::Transient
        } else {
            Kind::Fails
        },
        group_id: Some(group_id.to_owned()),
        reason: format!("core: {}", e.kind().as_str()),
    }
}

/// Whether the core's group no longer has the member at `mailbox`.
fn removed(group: &Group, mailbox: &str) -> bool {
    !group.is_active()
        || group
            .members()
            .is_ok_and(|members| members.iter().all(|m| m.mailbox_id != mailbox))
}

/// A unix time in seconds as the timer's deadline.
fn unix(at: f64) -> SystemTime {
    UNIX_EPOCH + Duration::from_secs_f64(at.max(0.0))
}

impl<T: Transport + 'static, M: Timer + 'static> Node<T, M> {
    /// Wake the leaves' timer once the transaction open on this thread
    /// commits, or now if none is.
    pub(super) fn wake_mismatch_leaves(&self) {
        let wake = Arc::clone(&self.mismatch_leaves.wake);
        after_commit::after_commit(Box::new(move || wake.notify_one()));
    }

    /// Whether the group's core state stays for a leave under way.
    ///
    /// # Errors
    ///
    /// The store's.
    pub(super) fn keeps_for_leave(&self, group_id: &str) -> Result<bool, Failure> {
        let now = self.now_secs();
        self.tx(|tx| keeps(tx, group_id, now))
    }

    /// `f` on the group that was left, in one hold of the client lock with
    /// the check that the core hasn't joined it again. The caller holds a
    /// store transaction that found the leave under way: a rejoin ends the
    /// leave in the transaction that records it, before its journal entry
    /// goes, so one of the two always shows it. A panic in the core is a
    /// failure that may pass.
    fn in_left_group<R>(
        &self,
        group_id: &str,
        f: impl FnOnce(&Client<SqliteStore>, &mut Group) -> agentconnect_core::Result<R>,
    ) -> Result<Left<R>, Failure> {
        let gid = b64_decode(group_id, "group_id").map_err(|e| core_failure(group_id, &e))?;
        let databases = self.databases().ok_or_else(stopped)?;
        let client = databases
            .client()
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        catch_unwind(AssertUnwindSafe(|| {
            let entries = client.journal_pending()?;
            if entries.iter().any(|e| e.welcome && e.group_id == gid) {
                return Ok(Left::JoinedAgain);
            }
            match client.load_group(&gid)? {
                Some(mut group) => f(&client, &mut group).map(Left::Here),
                None => Ok(Left::Gone),
            }
        }))
        .unwrap_or(Err(agentconnect_core::Error::Internal("panicked")))
        .map_err(|e| core_failure(group_id, &e))
    }

    /// `f` on the leave's record, if it is under way, in a transaction that
    /// stores what `f` made of it.
    fn on_leave<R>(
        &self,
        group_id: &str,
        f: impl FnOnce(&InTx<'_, T, M>, &mut Leave) -> Result<R, Failure>,
    ) -> Result<Option<R>, Failure> {
        self.transact(None, |t| {
            let Some(mut leave) = t.stored(|tx| load_pending(tx, group_id))? else {
                return Ok(None);
            };
            let done = f(t, &mut leave)?;
            t.stored(|tx| save(tx, group_id, &leave))?;
            Ok(Some(done))
        })
    }

    /// Record how the leave went, tell the human, and erase the state
    /// (`MismatchLeaves._end`).
    fn end_leave(&self, group_id: &str, outcome: State) -> Result<(), Failure> {
        let ended = self.transact(None, |t| {
            let Some(leave) = t.stored(|tx| load_pending(tx, group_id))? else {
                return Ok(false);
            };
            let until = if leave.unreadable {
                t.now_secs()
            } else {
                leave.until
            };
            let over = Leave::new(outcome, until);
            t.stored(|tx| save(tx, group_id, &over))?;
            let cause = format!("{KEY}/{group_id}/{until}");
            let data = json_object! {"outcome": outcome.as_str()};
            t.emit(Some(group_id), KEY, Some(&cause), &data)?;
            Ok(true)
        })?;
        self.mismatch_leaves.forget(group_id);
        if ended {
            // After the record, so a crash in between leaves the state for
            // the next start, which erases it (`Node::recover`).
            if let Err(failure) = self.erase_left(group_id) {
                tracing::warn!(reason = %failure.reason, "group_delete_failed");
            }
            let group = crate::log::hid_str(Some(group_id));
            let reason = outcome.as_str();
            tracing::info!(group = %group, reason, "mismatch_leave_ended");
        }
        Ok(())
    }

    /// Erase the core's state of the group, unless it was joined again.
    fn erase_left(&self, group_id: &str) -> Result<(), Failure> {
        self.transact(None, |t| {
            let row = t.stored(|tx| crate::store::groups::get(tx, group_id))?;
            if row.is_some_and(|g| g.status == "active") {
                return Ok(());
            }
            self.in_left_group(group_id, |client, group| {
                // `delete` takes the group: another handle on the same state.
                client
                    .load_group(group.group_id())?
                    .map_or(Ok(()), |g| g.delete(client))
            })
            .map(drop)
        })
    }

    /// End every leave whose time is over, or whose record makes no sense
    /// (`MismatchLeaves.expire`). Also run at start, before the node
    /// connects: no relay is needed for it.
    ///
    /// # Errors
    ///
    /// The store's.
    pub(super) fn expire_mismatch_leaves(&self) -> Result<(), Failure> {
        for (group, leave) in self.leaves_under_way()? {
            if self.now_secs() >= leave.until {
                let outcome = if leave.unreadable {
                    State::CannotFollow
                } else {
                    State::TimedOut
                };
                self.end_leave(&group.group_id, outcome)?;
            }
        }
        Ok(())
    }

    fn leaves_under_way(&self) -> Result<Vec<(GroupRow, Leave)>, Failure> {
        self.tx(|tx| {
            let mut found = Vec::new();
            for group in crate::store::groups::all(tx)? {
                if group.status != "active"
                    && let Some(leave) = load_pending(tx, &group.group_id)?
                {
                    found.push((group, leave));
                }
            }
            Ok(found)
        })
    }

    // -- following the group --------------------------------------------------

    /// A frame of the group, for the core alone (`MismatchLeaves.follow`):
    /// no event, no delivery, no journal entry. Application messages aren't
    /// opened. A frame of an epoch that ended (an old commit delivered
    /// again) changes nothing. The core checks the envelope's sender
    /// (SPEC §7.1) and the group policy (SPEC §9.2) as for any member: a
    /// commit it refuses isn't merged, and the member can't follow the group
    /// past it.
    ///
    /// # Errors
    ///
    /// A failure that may pass: the message is tried again.
    pub(super) fn follow_for_leave(&self, group_id: &str, env: &Value) -> Result<(), Failure> {
        let text = |k: &str| env.get(k).and_then(Value::as_str).unwrap_or_default();
        let (Ok(gid), Ok(ct)) = (
            b64_decode(group_id, "group_id"),
            b64_decode(text("ct"), "ct"),
        ) else {
            return Ok(());
        };
        let Ok(head) = peek_header(&ct) else {
            return Ok(());
        };
        let transient = || Failure {
            kind: Kind::Transient,
            group_id: Some(group_id.to_owned()),
            reason: "CoreError".into(),
        };
        let mailbox = self.mailbox();
        let databases = self.databases().ok_or_else(stopped)?;
        let client = databases
            .client()
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let epoch = core_epoch_strict(&client, &gid).map_err(|_| transient())?;
        if head.group_id != gid {
            return Ok(());
        }
        if text("kind") != crate::receive::kind_name(head.content_type) {
            // SPEC 7.1: every member drops it, so nobody merges a commit
            // under another label. Anything else labelled a commit took the
            // epoch's place in the relay's order: nobody can follow past it.
            drop(client);
            let moved =
                text("kind") == "commit" && env.get("epoch").and_then(Value::as_u64) == Some(epoch);
            return if moved {
                self.end_leave(group_id, State::CannotFollow)
            } else {
                Ok(())
            };
        }
        if head.content_type == MessageKind::Application || head.epoch < epoch {
            return Ok(());
        }
        let commit = head.content_type == MessageKind::Commit;
        if head.epoch > epoch {
            drop(client);
            return if commit {
                self.end_leave(group_id, State::CannotFollow)
            } else {
                Ok(())
            };
        }
        let followed = catch_unwind(AssertUnwindSafe(|| {
            let mut group = client
                .load_group(&gid)?
                .ok_or(agentconnect_core::Error::Malformed("unknown group id"))?;
            group.process_from(&client, text("sender"), &ct)?;
            Ok(removed(&group, &mailbox))
        }))
        .unwrap_or(Err(agentconnect_core::Error::Internal("panicked")));
        drop(client);
        match followed {
            Err(e) if e.kind() == ErrorKind::Transient => Err(transient()),
            // Another member's message under this sender's name changed
            // nothing (SPEC 7.1): the real one may still come.
            Err(e) if commit && e.kind() != ErrorKind::SenderMismatch => {
                self.end_leave(group_id, State::CannotFollow)
            }
            Ok(true) if commit => self.end_leave(group_id, State::Through),
            Ok(false) if commit => {
                self.on_leave(group_id, |_, leave| {
                    leave.commit = None;
                    leave.refused = false;
                    Ok(())
                })?;
                self.mismatch_leaves.now(group_id);
                self.wake_mismatch_leaves();
                Ok(())
            }
            _ => Ok(()),
        }
    }

    // -- leaving --------------------------------------------------------------

    /// One pass over the leaves under way; when the next is due, in unix
    /// seconds (`MismatchLeaves.step`).
    ///
    /// # Errors
    ///
    /// The store's.
    #[allow(clippy::cast_precision_loss)] // unix seconds
    async fn mismatch_leave_step(&self) -> Result<Option<f64>, Failure> {
        self.expire_mismatch_leaves()?;
        let mut times = Vec::new();
        for (group, leave) in self.leaves_under_way()? {
            let id = group.group_id.as_str();
            times.push(leave.until as f64);
            if !self.link_drained() || self.joined_again(id) {
                continue; // catching up wakes this
            }
            if self.mismatch_leaves.at(id) <= self.now_secs() as f64
                && let Err(failure) = self.advance_leave(&group).await
            {
                // One group's must not stop the others'.
                tracing::info!(reason = %failure.reason, "mismatch_leave_not_now");
                self.leave_later(id);
            }
            let again = self.mismatch_leaves.at(id);
            if again > self.now_secs() as f64 {
                times.push(again);
            }
        }
        Ok(times.into_iter().reduce(f64::min))
    }

    fn leave_backoff(&self) -> Backoff {
        Backoff::new(
            BASE_SECS,
            CAP_SECS,
            Backoff::DEFAULT_FACTOR,
            child(&self.backoff_rng),
        )
        .expect("constant settings")
    }

    #[allow(clippy::cast_precision_loss)] // unix seconds
    fn leave_later(&self, group_id: &str) {
        let now = self.now_secs() as f64;
        let mut retry = lock(&self.mismatch_leaves.retry);
        let entry = retry.entry(group_id.to_owned()).or_insert_with(|| Retry {
            backoff: self.leave_backoff(),
            at: 0.0,
        });
        entry.at = now + entry.backoff.next_delay();
    }

    /// Whatever the leave needs next in the core's epoch
    /// (`MismatchLeaves._advance`).
    async fn advance_leave(&self, group: &GroupRow) -> Result<(), Failure> {
        let id = group.group_id.as_str();
        let mailbox = self.mailbox();
        let survey = || {
            self.on_leave(id, |_, _| {
                self.in_left_group(id, |_, g| {
                    Ok((removed(g, &mailbox), g.has_pending_commit(), g.epoch()))
                })
            })
        };
        let pending = match survey()? {
            None | Some(Left::JoinedAgain) => return Ok(()),
            // Merged, or erased, right before a crash.
            Some(Left::Gone | Left::Here((true, ..))) => {
                return self.end_leave(id, State::Through);
            }
            Some(Left::Here((false, pending, _))) => pending,
        };
        if pending && !self.settle_own_commit(id).await? {
            return Ok(());
        }
        // The epoch first: a commit followed after it, which may make this
        // instance the owner, has `next_env` start over.
        let Some(Left::Here((_, _, epoch))) = survey()? else {
            return Ok(());
        };
        let must_transfer = self.transact(None, |t| {
            let host = GroupsHost::new(t);
            groups::owner_must_transfer(&host, id).map_err(|e| host.failure(id, e))
        })?;
        #[cfg(test)]
        self.mismatch_leaves.asked_owner.here().await;
        if must_transfer {
            return self.hand_over_once(group).await;
        }
        for step in [Step::Notice, Step::Proposal] {
            let env = match self.next_env(id, epoch, step)? {
                Next::Nothing => return Ok(()),
                Next::Moved => {
                    self.wake_mismatch_leaves();
                    return Ok(());
                }
                Next::Taken => continue,
                Next::Send(env) => env,
            };
            let conflict = match self.send_for_leave(id, &env).await? {
                Answer::NotNow => {
                    self.leave_later(id);
                    return Ok(());
                }
                Answer::Accepted => {
                    if step == Step::Notice {
                        self.on_leave(id, |_, leave| {
                            leave.noticed = true;
                            Ok(())
                        })?;
                    }
                    false
                }
                Answer::Refused(code) => code == "epoch_conflict",
            };
            if step == Step::Proposal || conflict {
                // Taken, or refused for this epoch: either way the group's
                // next commit decides what follows.
                self.on_leave(id, |_, leave| {
                    leave.tried = Some(epoch);
                    Ok(())
                })?;
                return Ok(());
            }
        }
        Ok(())
    }

    /// The envelope `step` sends in `epoch`: the one built before, or a new
    /// one, stored before it is sent.
    fn next_env(&self, group_id: &str, epoch: u64, step: Step) -> Result<Next, Failure> {
        let next = self.on_leave(group_id, |t, leave| {
            if leave.tried == Some(epoch) {
                return Ok(Next::Nothing); // once: the next commit wakes this
            }
            if step == Step::Notice && leave.noticed {
                return Ok(Next::Taken);
            }
            let kept = match step {
                Step::Notice => &mut leave.notice,
                Step::Proposal => &mut leave.proposal,
            };
            if let Some(env) = kept
                && env.get("epoch").and_then(Value::as_u64) == Some(epoch)
            {
                return Ok(Next::Send(env.clone()));
            }
            let inner = match step {
                Step::Notice => Some(self.leave_notice(t)?),
                Step::Proposal => None,
            };
            let built = self.in_left_group(group_id, |client, g| {
                if g.epoch() != epoch {
                    return Ok(None);
                }
                match &inner {
                    Some(inner) => g.seal(client, inner),
                    None => g.propose_leave(client),
                }
                .map(Some)
            })?;
            let ct = match built {
                Left::JoinedAgain | Left::Gone => return Ok(Next::Nothing),
                Left::Here(None) => return Ok(Next::Moved),
                Left::Here(Some(ct)) => ct,
            };
            let msg_id = self.new_msg_id().ok_or_else(|| storage("no_randomness"))?;
            let env = json!({
                "v": 0,
                "kind": if step == Step::Notice { "application" } else { "proposal" },
                "group_id": group_id,
                "epoch": epoch,
                "msg_id": msg_id,
                "sender": self.mailbox(),
                "ct": b64(&ct),
            });
            *kept = Some(env.clone());
            Ok(Next::Send(env))
        })?;
        Ok(next.unwrap_or(Next::Nothing))
    }

    /// `control.leave`'s inner message, as it is sealed (`Engine.inner`).
    fn leave_notice(&self, t: &InTx<'_, T, M>) -> Result<Vec<u8>, Failure> {
        let seq = t.stored(|tx| super::sas::next_seq(tx))?;
        let inner = json_object! {
            "v": 0i64,
            "seq": seq,
            "sender": self.me(),
            "instance_id": format!("{:016x}", self.instance().instance_id()),
            "to": Json::Array(vec!["*".into()]),
            "hop": 0i64,
            "origin": "agent",
            "kind": "control.leave",
            "body": Json::Object(Vec::new()),
        };
        Ok(crate::send::canonical(&inner))
    }

    /// Settle an own commit from before the report; whether it is
    /// (`MismatchLeaves._settle_commit`).
    ///
    /// One that was never sent is discarded. Any other may have been taken,
    /// so the same bytes go out again: `accepted` confirms it. A refusal of
    /// the repeat proves nothing, since a relay forgets a `msg_id` in time
    /// (SPEC §8.3). The group's messages decide then: the commit's own copy
    /// merges it, another member's commit replaces it.
    async fn settle_own_commit(&self, group_id: &str) -> Result<bool, Failure> {
        let env = self.on_leave(group_id, |_, leave| {
            if leave.commit.is_none() {
                self.in_left_group(group_id, |client, g| {
                    if g.has_pending_commit() {
                        g.discard_pending_commit(client)?;
                    }
                    Ok(())
                })?;
                return Ok(Err(true));
            }
            Ok(if leave.refused {
                Err(false)
            } else {
                Ok(leave.commit.clone().unwrap_or_default())
            })
        })?;
        let env = match env {
            None => return Ok(false),
            Some(Err(settled)) => return Ok(settled),
            Some(Ok(env)) => env,
        };
        let answer = self.send_for_leave(group_id, &env).await?;
        let msg_id = env.get("msg_id").and_then(Value::as_str);
        let msg_id = msg_id.unwrap_or_default();
        let settled = self.on_leave(group_id, |_, leave| match &answer {
            Answer::Accepted => {
                self.in_left_group(group_id, |client, g| {
                    if g.has_pending_commit() {
                        g.confirm_pending_commit(client, msg_id)?;
                    }
                    Ok(())
                })?;
                leave.commit = None;
                Ok(true)
            }
            Answer::NotNow => Ok(false),
            Answer::Refused(_) => {
                leave.refused = leave.commit.is_some();
                Ok(false)
            }
        })?;
        if matches!(answer, Answer::NotNow) && settled.is_some() {
            self.leave_later(group_id);
        }
        Ok(settled.unwrap_or(false))
    }

    /// This instance became the owner's last one meanwhile: one bounded
    /// hand-over, as at the report (`MismatchLeaves._hand_over`). Without it
    /// nobody can commit the leave, and the group has to be created again.
    async fn hand_over_once(&self, group: &GroupRow) -> Result<(), Failure> {
        let id = group.group_id.as_str();
        let hand_over = self.on_leave(id, |t, leave| {
            if leave.handed_over || self.joined_again(id) {
                return Ok(None);
            }
            leave.handed_over = true;
            let host = GroupsHost::new(t);
            let new_owner = groups::next_owner(&host, group).map_err(|e| host.failure(id, e))?;
            Ok(new_owner.map(|to| groups::build_hand_over(&host, id, &to)))
        })?;
        let Some(hand_over) = hand_over else {
            return Ok(()); // the leave ended
        };
        if let Some(hand_over) = hand_over
            && groups::settle_hand_over(&HandOverNode { node: self }, id, &hand_over).await
        {
            self.wake_mismatch_leaves();
            return Ok(());
        }
        self.end_leave(id, State::NoOwner)
    }

    /// Send `env` and wait for the relay's answer, at most [`ANSWER_SECS`]
    /// and never past the leave's own limit (`MismatchLeaves._send`).
    async fn send_for_leave(&self, group_id: &str, env: &Value) -> Result<Answer, Failure> {
        let Some(leave) = self.tx(|tx| load_pending(tx, group_id))? else {
            return Ok(Answer::NotNow);
        };
        let secs = (leave.until - self.now_secs()).clamp(0, ANSWER_SECS);
        let until = self.clock.now() + Duration::from_secs(secs.unsigned_abs());
        let frame = json_object! {"t": "send", "env": Json::from(env)};
        let msg_id = env.get("msg_id").and_then(Value::as_str);
        let answer = tokio::select! {
            biased;
            answer = self.outbox_request(&frame, msg_id.unwrap_or_default()) => answer,
            () = self.timer.sleep_until(until) => return Ok(Answer::NotNow),
        };
        Ok(match answer {
            Ok(Ok(())) => {
                self.mismatch_leaves.forget(group_id);
                Answer::Accepted
            }
            Ok(Err(refusal)) if !crate::outbox::retryable(&refusal.code) => {
                Answer::Refused(refusal.code)
            }
            _ => Answer::NotNow,
        })
    }

    /// The leaves' timer (`MismatchLeaves.run`): a pass, then a wait for a
    /// wake or the pass's next due time. A pass that fails is logged by its
    /// kind and tried again after a backoff.
    pub(super) async fn mismatch_leave_timer(&self) {
        let mut failed = self.leave_backoff();
        loop {
            let due = match self.mismatch_leave_step().await {
                Ok(due) => {
                    failed.reset();
                    due
                }
                Err(failure) => {
                    tracing::warn!(reason = ?failure.kind, "mismatch_leave_failed");
                    #[allow(clippy::cast_precision_loss)] // unix seconds
                    Some(self.now_secs() as f64 + failed.next_delay())
                }
            };
            self.pulse_events();
            let sleep = async {
                match due {
                    Some(at) => self.timer.sleep_until(unix(at)).await,
                    None => std::future::pending().await,
                }
            };
            tokio::select! {
                () = self.mismatch_leaves.wake.notified() => {}
                () = sleep => {}
            }
        }
    }
}

#[cfg(test)]
mod tests;
