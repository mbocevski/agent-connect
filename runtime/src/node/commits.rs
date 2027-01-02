//! The commit host on the node: what [`crate::commit::run_commit`] asks of
//! the runtime (`Engine._run_commit` and the methods around it), for a
//! commit's outbox row and for the cadence Update before an application
//! send.
//!
//! Each call to the store is one short transaction of its own, its failure
//! retried unless no retry passes ([`super::outbox::retried`]); each call into the core
//! runs under the client lock alone, never inside a store transaction. A
//! panic in the core is transient, as the Python's `CoreError` is.
//!
//! A commit the core builds by itself is built here: an Update, the pending
//! leaves, a removal, a removal of instances, a withdrawal of votes and a
//! presence. Whether one wasn't built is the Python's `_build_commit`'s
//! answer, by the core's kind: nothing to commit is benign, a change this
//! member may not make is refused, and any other refusal wasn't built; none
//! of them is ever retried. A build the core says may pass (its `transient`
//! kind) or one it panicked in is retried, counted as below.
//!
//! What counts toward a row's tries is the Python's rule
//! (`_refused_for_now`): the relay's "not now" answers to the row's own
//! send, and a build that may pass, and the one that uses up
//! [`crate::outbox::MAX_COMMIT_ATTEMPTS`] fails the row. A paused budget
//! and a wait for the sender's undelivered budget aren't counted, and
//! neither is a failure of this runtime's own store or a node that stopped:
//! the row is postponed
//! on its own backoff, capped at a minute, so a full disk is waited out
//! rather than turned into a lost commit. What no
//! retry passes (a corrupt row, a lock-order refusal) fails the row at once
//! ([`super::outbox::retried`]), so nothing is retried for ever on a
//! failure that can't pass.
//!
//! A commit another port builds waits for that port: a policy change
//! (groups), a knock's Add (knocks), a succession and a join's Add (joins).
//! Its build answers [`NotBuilt::Retry`], so nothing is built or sent and
//! the row stays queued; the hooks that follow such a commit are seams of
//! the same ports and are never reached. So are marking a group out of sync
//! and what a group's refusal does to it (groups).

use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use agentconnect_core::encoding::b64_decode;
use agentconnect_core::group::{Event, Group};
use agentconnect_core::succession::SuccessionVote;
use agentconnect_core::{Client, CommitOut, ErrorKind, SqliteStore};
use serde_json::Value;

use super::Node;
use super::outbox::stop_of;
use super::tx::InTx;
use crate::commit::{
    Built, CONFIRM_WAIT_SECS, CommitHost, CoreError, Keep, MAX_REPLACED, NotBuilt, OWN_INTENTS,
    REBUILD_WAIT_SECS, Refusal, Room,
};
use crate::groups::{GroupError, Pace};
use crate::joins::add::AddError;
use crate::outbox::Refused;
use crate::platform::{StorageError, Timer, Transport, Tx};
use crate::pyjson::{self, Json};
use crate::rules::connections::{Ended, ended};
use crate::send::{BoxFuture, Ran, Stop};
use crate::store::invites::Approval;
use crate::store::outbox::OutboxRow;
use crate::store::{self, GroupRow, events, inbox, invites, membership, outbox};
use crate::worker::UNDOES_JOIN;

/// The intents a policy change commits (`POLICY_INTENTS`).
const POLICY_INTENTS: [&str; 4] = ["policy", "owner", "role", "drop_roles"];

/// Why a call into the core didn't answer.
enum Call {
    /// The node stopped: its databases are gone.
    Stopped,
    /// The group id isn't base64url.
    BadId,
    /// The core has no such group.
    NoGroup,
    /// The core refused it.
    Core(agentconnect_core::Error),
    /// The core panicked.
    Panicked,
}

impl Call {
    /// As a commit's check reads it (`_core_error`): a panic, a stopped
    /// node and the core's storage, key, randomness and internal failures
    /// may pass.
    fn core_error(self) -> CoreError {
        match self {
            Self::Stopped | Self::Panicked => CoreError::Transient,
            Self::Core(e) if e.kind() == ErrorKind::Transient => CoreError::Transient,
            Self::Core(e) => CoreError::Other(e.kind().as_str().to_owned()),
            Self::BadId => CoreError::Other("malformed".into()),
            Self::NoGroup => CoreError::Other("unknown_group".into()),
        }
    }
}

/// Run a call into the core, a panic in it caught as the Python's
/// `CoreError`.
fn caught<R>(call: impl FnOnce() -> agentconnect_core::Result<R>) -> Result<R, Call> {
    match catch_unwind(AssertUnwindSafe(call)) {
        Ok(answer) => answer.map_err(Call::Core),
        Err(_) => Err(Call::Panicked),
    }
}

/// A commit the core built, as the runner keeps it (`_build`'s answer).
fn built(out: CommitOut) -> Built {
    let names = |v: &[String]| Json::Array(v.iter().cloned().map(Json::String).collect());
    Built {
        epoch: out.epoch,
        msg_id: out.msg_id,
        routing: Json::Object(vec![
            ("add".into(), names(&out.routing.add)),
            ("remove".into(), names(&out.routing.remove)),
        ]),
        commit: out.commit,
        welcome: out.welcome,
    }
}

fn text<'a>(v: &'a Json, key: &str) -> Option<&'a str> {
    match v.get(key) {
        Some(Json::String(s)) => Some(s),
        _ => None,
    }
}

/// A [`Json`] as the serde value the node's other paths read.
fn value(v: &Json) -> Value {
    serde_json::from_str(&pyjson::dumps(v)).unwrap_or(Value::Null)
}

/// Why the core didn't build a commit, as the Python's `_build_commit`
/// takes it: nothing to commit is benign, a change this member may not make
/// is refused, and any other refusal wasn't built, none of them retried. A
/// failure the core says may pass (its `transient` kind: storage, keys,
/// randomness, internal) and a panic are a "not now" counted toward the
/// row's tries ([`NotBuilt::Transient`]); a node that stopped is retried
/// uncounted.
fn not_built(call: Call) -> NotBuilt {
    match call {
        Call::Core(e) => match e.kind() {
            ErrorKind::NothingToCommit => NotBuilt::Benign,
            ErrorKind::Unauthorized | ErrorKind::NotPermitted => {
                tracing::info!(reason = e.kind().as_str(), "commit_not_built");
                NotBuilt::Refused
            }
            ErrorKind::Transient => NotBuilt::Transient,
            _ => {
                tracing::info!(reason = e.kind().as_str(), "commit_not_built");
                NotBuilt::Other
            }
        },
        Call::BadId | Call::NoGroup => {
            tracing::info!("commit_not_built");
            NotBuilt::Other
        }
        Call::Panicked => NotBuilt::Transient,
        Call::Stopped => NotBuilt::Retry(Stop::Transient),
    }
}

/// [`CommitHost`] on the node, for one run of one row.
pub(super) struct Committer<'n, T: Transport + 'static, M: Timer + 'static> {
    node: &'n Node<T, M>,
    mailbox: String,
    /// The random source failed for an id this run handed out: what would
    /// send it fails instead.
    no_id: AtomicBool,
}

impl<'n, T: Transport + 'static, M: Timer + 'static> Committer<'n, T, M> {
    pub(super) fn new(node: &'n Node<T, M>) -> Self {
        Self {
            node,
            mailbox: node.mailbox(),
            no_id: AtomicBool::new(false),
        }
    }

    /// `id`, or, if the random source couldn't give one, none: what would
    /// send it fails instead ([`CommitHost::queue_consume`]), never a fixed
    /// id two sends would share.
    fn msg_id_or_flag(&self, id: Option<String>) -> String {
        id.unwrap_or_else(|| {
            self.no_id.store(true, Ordering::SeqCst);
            String::new()
        })
    }

    /// Run a commit's row: `done` or `failed`, as the cadence Update's
    /// caller keeps its row.
    pub(super) async fn run(&self, row: &OutboxRow, group: &GroupRow) -> Result<Ran, Stop> {
        crate::commit::run_commit(self, row, group).await
    }

    fn stored<R>(&self, f: impl FnOnce(&mut dyn Tx) -> Result<R, StorageError>) -> Result<R, Stop> {
        self.node.outbox_stored(f)
    }

    /// Queues the removal that undoes a join.
    fn queue_undo(
        &self,
        tx: &mut dyn Tx,
        group_id: &str,
        payload: &Json,
        now: i64,
    ) -> Result<(), StorageError> {
        let databases = self.node.databases();
        let databases = databases.ok_or_else(|| StorageError::Backend("stopped".into()))?;
        super::noted::enqueue_commit(&databases, tx, group_id, payload, now)
    }

    /// Run `f` on the group in the core, under the client lock alone.
    fn core<R>(
        &self,
        group_id: &str,
        f: impl FnOnce(&Client<SqliteStore>, &mut Group) -> agentconnect_core::Result<R>,
    ) -> Result<R, Call> {
        let gid = b64_decode(group_id, "group_id").map_err(|_| Call::BadId)?;
        let databases = self.node.databases().ok_or(Call::Stopped)?;
        let client = databases
            .client()
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        caught(|| {
            let mut group = client.load_group(&gid)?;
            group.as_mut().map(|g| f(&client, g)).transpose()
        })?
        .ok_or(Call::NoGroup)
    }

    /// The commit the core builds by itself for `intent`, if it is one.
    /// A succession's commit (`Succession.build_commit`): the votes of the
    /// pair its intent was queued for, if they make the quorum now, as
    /// the commit's. With no quorum (another admin's landed, the owner
    /// ended the round, votes were withdrawn or lapsed) nothing is built
    /// and there is nothing to tell.
    fn build_succession(&self, group_id: &str, intent: &Json) -> Result<Built, NotBuilt> {
        let votes = super::succession::commit_votes(self.node, group_id, intent)
            .map_err(|f| NotBuilt::Retry(super::outbox::stop_of(f)))?
            .ok_or(NotBuilt::Benign)?;
        // The votes passed the core's checks when they were read; one that
        // doesn't parse now fails the build as any core error does.
        self.core(group_id, move |c, g| {
            votes
                .iter()
                .map(|v| SuccessionVote::from_json(v))
                .collect::<agentconnect_core::Result<Vec<_>>>()
                .and_then(|votes| g.succession_commit(c, &votes))
        })
        .map(built)
        .map_err(not_built)
    }

    /// A policy intent's commit (`_build`, `groups.build_policy_commit`):
    /// the policy it sets against the one in force, then set by the core. A
    /// commit applied between the two makes the plan stale: set, it would
    /// undo that commit's change. So it is planned again.
    fn build_policy(&self, group_id: &str, intent: &Json) -> Result<Built, NotBuilt> {
        loop {
            let (epoch, policy) = self.plan_policy(group_id, intent)?;
            #[cfg(test)]
            if let Some(meanwhile) = PLANNED.take() {
                meanwhile();
            }
            // A policy the core refuses to read is refused as malformed, as
            // the Python's set_policy's from_json does: not built.
            let set = self.core(group_id, |c, g| {
                if g.epoch() != epoch {
                    return Ok(None);
                }
                let policy = agentconnect_core::GroupPolicy::from_json(&policy)?;
                g.set_policy(c, &policy).map(Some)
            });
            if let Some(out) = set.map_err(not_built)? {
                return Ok(built(out));
            }
        }
    }

    /// [`CommitHost::build`], unless this instance came back to the group since
    /// the row was chosen: then the row waits for the group to be confirmed.
    /// Whatever the building said was of a group that may be a false copy, and
    /// nothing ends by that. A return after this makes the core drop the commit.
    fn build_known(&self, group_id: &str, intent: &Json) -> Result<Built, NotBuilt> {
        let waits = !crate::resync::commit_goes_unconfirmed(intent);
        if !crate::resync::commit_goes_before_removal(intent) {
            // The node may have come back and been confirmed since the row was
            // chosen, with somebody to be removed first.
            let first = |tx: &mut dyn Tx| crate::store::membership::is_removal_first(tx, group_id);
            if self.stored(first).map_err(NotBuilt::Retry)? {
                return Err(NotBuilt::Retry(Stop::Transient));
            }
        }
        // Before too: building an Add may end a connection.
        if waits && matches!(self.core(group_id, |c, g| g.unconfirmed(c)), Ok(Some(_))) {
            return Err(NotBuilt::Retry(Stop::Transient));
        }
        let built = self.build(group_id, intent);
        if waits {
            let unconfirmed = self.core(group_id, |c, g| {
                let unconfirmed = g.unconfirmed(c)?.is_some();
                if unconfirmed && built.is_ok() {
                    g.discard_pending_commit(c)?;
                }
                Ok(unconfirmed)
            });
            // A group that the core can't tell of has its answer from the building.
            if matches!(unconfirmed, Ok(true)) {
                return Err(NotBuilt::Retry(Stop::Transient));
            }
        }
        built
    }

    /// The policy `intent` sets, planned in a node transaction through the
    /// groups' host (the present identities, a departed role's return), and
    /// the epoch whose policy it was planned against.
    fn plan_policy(&self, group_id: &str, intent: &Json) -> Result<(u64, Vec<u8>), NotBuilt> {
        let planned = self.node.transact(None, |t| {
            let reads = PolicyReads {
                committer: self,
                t,
                me: self.node.me(),
                cause: std::cell::RefCell::new(None),
                epoch: std::cell::Cell::new(None),
            };
            let planned = crate::groups::build_policy_commit(&reads, group_id, intent);
            Ok((planned, reads.epoch.get(), reads.cause.into_inner()))
        });
        // The transaction's own failure (the store's, a stopped node): not
        // now, uncounted, as the succession's and a knock's Add builders
        // take theirs; a row that isn't the store's shape isn't built.
        let (planned, epoch, cause) = planned.map_err(|f| match stop_of(f) {
            Stop::Error(_) => NotBuilt::Other,
            stop => NotBuilt::Retry(stop),
        })?;
        match (planned, cause) {
            // The builder read the policy, and its epoch with it.
            (Ok(policy), _) => Ok((epoch.ok_or(NotBuilt::Other)?, policy)),
            // A read that failed, by the kind it failed with.
            (Err(_), Some(Cause::Core(call))) => Err(not_built(call)),
            (Err(_), Some(Cause::Store(e))) => Err(store_not_built(&e)),
            // The builder's own answer: a refusal, or a row it can't read.
            (Err(e), None) => Err(policy_not_built(e)),
        }
    }

    /// A removal and a leave take the roles of those they leave with no
    /// instance in the same commit, if this node cleans up departed roles
    /// (`groups.cleanup_departed_roles`) and is the owner's. The core tells
    /// both from the group as it builds the commit, so each time it is built.
    fn build_core(&self, group_id: &str, intent: &Json) -> Option<Result<CommitOut, Call>> {
        let drop_roles = self.node.cleanup_departed_roles;
        let built = match text(intent, "type").unwrap_or_default() {
            "update" => self.core(group_id, |c, g| g.update(c)),
            "proposals" => self.core(group_id, |c, g| {
                if drop_roles {
                    g.commit_pending_proposals_and_drop_roles(c)
                } else {
                    g.commit_pending_proposals(c)
                }
            }),
            "remove" => {
                let identity = text(intent, "identity").unwrap_or_default().to_owned();
                self.core(group_id, move |c, g| {
                    if drop_roles {
                        g.remove_and_drop_roles(c, &identity)
                    } else {
                        g.remove(c, &identity)
                    }
                })
            }
            "remove_instances" => {
                let wanted: Vec<String> = match intent.get("instances") {
                    Some(Json::Array(ids)) => ids
                        .iter()
                        .map(|id| match id {
                            Json::String(s) => s.clone(),
                            other => pyjson::dumps(other),
                        })
                        .collect(),
                    _ => Vec::new(),
                };
                let identity = text(intent, "identity").unwrap_or_default().to_owned();
                self.core(group_id, move |c, g| {
                    let members = g.members()?;
                    if drop_roles && !members.iter().any(|m| m.identity == identity) {
                        // All of them went another way first: a role is left.
                        return g.remove_and_drop_roles(c, &identity);
                    }
                    let mut leaves = Vec::new();
                    for want in &wanted {
                        // An id is unique only within its identity.
                        let found: Vec<u32> = members
                            .iter()
                            .filter(|m| m.identity == identity && m.instance_id_hex() == *want)
                            .map(|m| m.leaf_index)
                            .collect();
                        if found.is_empty() {
                            return Err(agentconnect_core::Error::UnknownMember);
                        }
                        leaves.extend(found);
                    }
                    if drop_roles {
                        g.remove_instances_and_drop_roles(c, &leaves)
                    } else {
                        g.remove_instances(c, &leaves)
                    }
                })
            }
            "withdraw_votes" => self.core(group_id, |c, g| g.withdraw_votes(c)),
            "present" => self.core(group_id, |c, g| g.present(c)),
            _ => return None,
        };
        Some(built)
    }
}

impl<T: Transport + 'static, M: Timer + 'static> CommitHost for Committer<'_, T, M> {
    fn left_by_mismatch(&self, group_id: &str) -> Result<bool, Stop> {
        let now = self.node.now_secs();
        self.stored(|tx| super::mismatch_leave::keeps(tx, group_id, now))
    }

    fn mailbox(&self) -> &str {
        &self.mailbox
    }

    fn now(&self) -> i64 {
        self.node.now_secs()
    }

    fn new_msg_id(&self) -> String {
        self.msg_id_or_flag(self.node.new_msg_id())
    }

    // -- the store ---------------------------------------------------------

    fn group(&self, group_id: &str) -> Result<Option<GroupRow>, Stop> {
        self.stored(|tx| store::groups::get(tx, group_id))
    }

    fn outbox_row(&self, seq: i64) -> Result<Option<OutboxRow>, Stop> {
        self.stored(|tx| outbox::get(tx, seq))
    }

    fn store_payload(&self, seq: i64, payload: &Json) -> Result<(), Stop> {
        self.stored(|tx| outbox::update(tx, seq, Some(payload), None))
    }

    fn kv_get(&self, key: &str) -> Result<Option<String>, Stop> {
        self.stored(|tx| store::kv::get(tx, key))
    }

    fn kv_set(&self, key: &str, value: &str) -> Result<(), Stop> {
        self.stored(|tx| store::kv::set(tx, key, value))
    }

    fn inbox_state(&self, sender: &str, msg_id: &str) -> Result<Option<String>, Stop> {
        self.stored(|tx| inbox::state(tx, sender, msg_id))
    }

    fn approval(&self, request_id: &str) -> Result<Option<Approval>, Stop> {
        self.stored(|tx| invites::approval(tx, request_id))
    }

    fn invite_expires_at(&self, invite_id: &str) -> Result<Option<i64>, Stop> {
        self.stored(|tx| {
            let invite = invites::invite(tx, invite_id)?;
            Ok(invite.filter(|i| !i.revoked()).map(|i| i.expires_at))
        })
    }

    fn set_approval_status(&self, request_id: &str, status: &str) -> Result<(), Stop> {
        self.stored(|tx| invites::set_approval_status(tx, request_id, status))
    }

    fn set_display_name(&self, group_id: &str, identity: &str, name: &str) -> Result<(), Stop> {
        self.stored(|tx| {
            let existing = crate::store::members::of(tx, group_id)?
                .into_iter()
                .find(|m| m.identity == identity)
                .and_then(|m| m.display_name);
            let has_card = !tx
                .query(
                    "SELECT 1 FROM card_names WHERE group_id = ?1 AND identity = ?2 \
                     UNION ALL SELECT 1 FROM agent_cards WHERE group_id = ?1 AND identity = ?2 \
                     LIMIT 1",
                    &[
                        crate::platform::SqlValue::Text(group_id.into()),
                        crate::platform::SqlValue::Text(identity.into()),
                    ],
                )?
                .is_empty();
            if existing.is_none() && !has_card {
                membership::set_display_name(tx, group_id, identity, name)?;
            }
            Ok(())
        })
    }

    /// The invite's consumption, queued as the Python queues it: a frame
    /// row under `consume_id`, with the row's payload, in one transaction.
    /// An id the random source couldn't give is never queued.
    fn queue_consume(
        &self,
        invite_id: &str,
        consume_id: &str,
        seq: i64,
        payload: &Json,
    ) -> Result<(), Stop> {
        if self.no_id.load(Ordering::SeqCst) {
            tracing::warn!("commit_id_not_drawn");
            return Err(Stop::Transient);
        }
        let frame = Json::Object(vec![
            (
                "frame".into(),
                Json::Object(vec![
                    ("t".into(), "invite.consume".into()),
                    ("invite_id".into(), invite_id.into()),
                    ("msg_id".into(), consume_id.into()),
                ]),
            ),
            ("msg_id".into(), consume_id.into()),
        ]);
        let now = self.node.now_secs();
        self.stored(|tx| {
            outbox::enqueue(tx, "frame", None, &frame, now)?;
            outbox::update(tx, seq, Some(payload), None)
        })
    }

    fn wake_outbox(&self) {
        self.node.wake_outbox();
    }

    // -- the core ----------------------------------------------------------

    fn build(&self, group_id: &str, intent: &Json) -> Result<Built, NotBuilt> {
        let kind = text(intent, "type").unwrap_or_default();
        if POLICY_INTENTS.contains(&kind) {
            return self.build_policy(group_id, intent);
        }
        if kind == "knock_add" {
            // An approved knock's Add: the knock service's.
            let Ok(gid) = b64_decode(group_id, "group_id") else {
                return Err(NotBuilt::Other);
            };
            return super::knocks::build_add(self.node, &gid, intent);
        }
        if kind == "succession" {
            return self.build_succession(group_id, intent);
        }
        if kind == "add" {
            // An approved join's Add (`_build`, `add`): the joins' builder.
            let request_id = text(intent, "request_id").unwrap_or_default();
            return super::joins::build_join_add(self.node, group_id, request_id)
                .map_err(|e| add_not_built(&e));
        }
        let Some(answer) = self.build_core(group_id, intent) else {
            // An intent no runtime writes (`bad_intent`).
            tracing::info!("commit_not_built");
            return Err(NotBuilt::Other);
        };
        answer.map(built).map_err(not_built)
    }

    fn build_row(
        &self,
        seq: i64,
        group_id: &str,
        intent: &Json,
        payload: &mut dyn FnMut(Built) -> Json,
    ) -> Result<(), NotBuilt> {
        if !matches!(text(intent, "type"), Some("remove" | "remove_instances")) {
            let out = self.build_known(group_id, intent)?;
            return self
                .store_payload(seq, &payload(out))
                .map_err(NotBuilt::Retry);
        }
        self.stored(|tx| {
            let row = outbox::get(tx, seq)?.filter(|r| r.state == "queued");
            let Some(row) = row else {
                return Ok(Err(NotBuilt::Benign));
            };
            if row.payload.get("intent") != Some(intent) {
                // Its next turn reads what it is now.
                return Ok(Err(NotBuilt::Retry(Stop::Transient)));
            }
            match self.build_known(group_id, intent) {
                Ok(out) => outbox::update(tx, seq, Some(&payload(out)), None).map(Ok),
                Err(why) => Ok(Err(why)),
            }
        })
        .map_err(NotBuilt::Retry)?
    }

    fn change_landed(&self, seq: i64, group: &GroupRow, intent: &Json) -> Result<(), Stop> {
        let kind = text(intent, "type").unwrap_or_default();
        if matches!(kind, "knock_add" | "succession") {
            return Ok(()); // they tell their failure and their success themselves
        }
        let cause = format!("outbox/{seq}");
        let failed = super::outbox::commit_failed_id(Some(&group.group_id), seq);
        let data = Json::Object(vec![
            ("intent".into(), kind.into()),
            ("commit_failed_event_id".into(), failed.as_str().into()),
        ]);
        let gid = Some(group.group_id.as_str());
        self.node
            .transact(None, |t| {
                // Some fail silently, as the key update a message begins with.
                // A row from before the mark has only its event to go by.
                let told = |tx: &mut dyn Tx| {
                    Ok(outbox::was_told(tx, seq)? || events::recorded(tx, &failed)?)
                };
                if !t.stored(told)? {
                    return Ok(());
                }
                t.emit(gid, "change_landed", Some(&cause), &data)
            })
            .map_err(stop_of)
    }

    fn invite_revoked(&self, invite_id: &str) -> Result<bool, Stop> {
        let invite = self.stored(|tx| invites::invite(tx, invite_id))?;
        Ok(invite.is_none_or(|i| i.revoked()))
    }

    fn gives_way(&self, group_id: &str) -> Result<bool, Stop> {
        if self.stored(|tx| outbox::asked_change(tx, group_id))? {
            return Ok(true);
        }
        // Building the commit meets the same failure, and says what comes of it.
        let leaf = self.core(group_id, |c, g| g.own_leaf(c));
        Ok(leaf.is_ok_and(|l| Pace::of(l.kept_keys) == Pace::Never))
    }

    fn renewal_held(&self, group_id: &str, renews: Option<&str>) -> Result<bool, Stop> {
        self.node
            .transact(None, |t| super::renewal::held(t, group_id, renews))
            .map_err(stop_of)
    }

    fn renewal_lost(&self, group_id: &str) -> Result<bool, Stop> {
        let (now, rng) = (self.node.now_secs(), &self.node.backoff_rng);
        let at_once = self.stored(|tx| super::renewal::lost(tx, group_id, now, rng))?;
        self.node.wake_groups();
        Ok(at_once)
    }

    fn make_room(&self, row: &OutboxRow, group: &GroupRow) -> Result<Room, Stop> {
        let group_id = &group.group_id;
        let Some(old) = self.stored(|tx| outbox::refused(tx, group_id))? else {
            return Ok(Room::Free);
        };
        let part = |name| old.payload.get(name).filter(|v| **v != Json::Null).cloned();
        let intent = row.payload.get("intent");
        if let Some(env) = part("env")
            && old.payload.get("intent") == intent
            && self.has_pending_commit(group_id) == Ok(true)
        {
            // In one step: the commit always has a row that names it.
            let mut taken = row.payload.clone();
            if let Json::Object(members) = &mut taken {
                members.push(("env".into(), env.clone()));
                members.extend(part("welcome").map(|w| ("welcome".into(), w)));
            }
            let room = self.stored(|tx| {
                // Dropped or changed since it was read: as in `build_row`.
                let now = outbox::get(tx, row.seq)?.filter(|r| r.state == "queued");
                let Some(now) = now else {
                    return Ok(Some(Room::Full));
                };
                if now.payload.get("intent") != intent {
                    return Ok(None);
                }
                outbox::update(tx, row.seq, Some(&taken), None)?;
                outbox::update(tx, old.seq, None, Some("failed"))?;
                Ok(Some(Room::Same(env, part("welcome"))))
            })?;
            return room.ok_or(Stop::Transient);
        }
        if !self.node.link_drained() {
            // The outbox is woken once it is.
            return Err(Stop::Transient);
        }
        let kind = intent.and_then(|i| text(i, "type")).unwrap_or_default();
        // The removal of a joiner whose join was undone isn't one of them:
        // there is only one for each Add that landed.
        // The runtime's own may not take its place without end.
        if OWN_INTENTS.contains(&kind) {
            let key = format!("refused-replaced/{group_id}");
            let epoch = self.group(group_id)?.map_or(group.epoch, |g| g.epoch);
            let before = self.kv_get(&key)?;
            let count = before
                .as_deref()
                .and_then(|v| v.split_once(':'))
                .filter(|(e, _)| *e == epoch.to_string())
                .and_then(|(_, n)| n.parse::<u32>().ok())
                .unwrap_or(0);
            if count >= MAX_REPLACED {
                return Ok(Room::Full);
            }
            self.kv_set(&key, &format!("{epoch}:{}", count + 1))?;
        }
        self.discard_pending_commit(group_id);
        self.stored(|tx| outbox::end_refused(tx, group_id, None))?;
        Ok(Room::Free)
    }

    fn discard_pending_commit(&self, group_id: &str) {
        let _ = self.core(group_id, |c, g| g.discard_pending_commit(c));
    }

    fn keep_refused(&self, group_id: &str, msg_id: &str, commit: &[u8]) -> Result<Keep, CoreError> {
        self.core(group_id, |c, g| {
            if g.own_commit_merged(c, commit)? {
                return Ok(Keep::Merged);
            }
            match g.set_pending_refused(c, msg_id, true) {
                // Another member's commit took its place already.
                Ok(()) | Err(agentconnect_core::Error::NoPendingCommit) => Ok(Keep::Kept),
                Err(e) => Err(e),
            }
        })
        .map_err(Call::core_error)
    }

    fn answer_open(&self, group_id: &str, msg_id: &str) -> Result<(), CoreError> {
        self.core(group_id, |c, g| {
            if g.pending_refused(c)? {
                g.set_pending_refused(c, msg_id, false)?;
            }
            Ok(())
        })
        .map_err(Call::core_error)
    }

    fn own_commit_merged(&self, group_id: &str, commit: &[u8]) -> Result<bool, CoreError> {
        self.core(group_id, |c, g| g.own_commit_merged(c, commit))
            .map_err(Call::core_error)
    }

    fn commit_landed(&self, env: &Json) -> Result<bool, Stop> {
        crate::commit::own_commit_landed(self, env)
    }

    fn has_pending_commit(&self, group_id: &str) -> Result<bool, CoreError> {
        self.core(group_id, |_, g| Ok(g.has_pending_commit()))
            .map_err(Call::core_error)
    }

    fn journal_confirms(&self, key: &str) -> Result<bool, CoreError> {
        let databases = self
            .node
            .databases()
            .ok_or_else(|| Call::Stopped.core_error())?;
        let client = databases
            .client()
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let entries = caught(|| client.journal_pending()).map_err(Call::core_error)?;
        if entries.iter().any(|e| e.key == key && e.is_damaged()) {
            // It may have been: the replay settles the entry first.
            return Err(CoreError::Transient);
        }
        Ok(entries
            .iter()
            .any(|e| e.key == key && matches!(e.event, Some(Event::OwnCommitConfirmed(_)))))
    }

    fn confirm_pending_commit(
        &self,
        group_id: &str,
        msg_id: &str,
        key: &str,
        env: &Json,
    ) -> Result<Json, CoreError> {
        self.node
            .failpoint("confirm", "before_core")
            .map_err(|_| CoreError::Transient)?;
        let context = crate::journal::context(&value(env), false, None, None);
        let journaled = self
            .core(group_id, |c, g| {
                g.confirm_pending_commit_journaled(c, msg_id, key, &context)
            })
            .map_err(Call::core_error)?;
        let summary = super::event::event_value(
            &Event::OwnCommitConfirmed(journaled.value),
            journaled.replayed,
        );
        Ok(pyjson::sorted_value(&summary))
    }

    // -- the rest of the runtime ---------------------------------------------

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

    fn never_answered(&self, seq: i64, commit: &str) -> bool {
        self.node.outbox_never_answered(seq, commit)
    }

    fn requeue(&self, seq: i64) -> Result<(), Stop> {
        if let Some(to) = self.stored(|tx| outbox::requeue(tx, seq))? {
            self.node.outbox_requeued(seq, to);
        }
        Ok(())
    }

    fn on_group_refused<'a>(
        &'a self,
        group_id: &'a str,
        code: &'a str,
    ) -> BoxFuture<'a, Result<(), Stop>> {
        Box::pin(async move { self.node.on_group_refused(group_id, code).map_err(stop_of) })
    }

    fn emit<'a>(
        &'a self,
        group_id: &'a str,
        kind: &'a str,
        data: Json,
    ) -> BoxFuture<'a, Result<(), Stop>> {
        Box::pin(async move { self.node.outbox_emit(group_id, kind, None, &data) })
    }

    fn mark_out_of_sync<'a>(
        &'a self,
        group_id: &'a str,
        reason: &'a str,
        cause: &'a str,
    ) -> BoxFuture<'a, Result<(), Stop>> {
        Box::pin(async move {
            self.node
                .out_of_sync(group_id, reason, Some(cause), Vec::new())
                .map_err(stop_of)
        })
    }

    /// Until the group moved past `built_epoch` (gone, no longer active,
    /// out of sync, or in a later epoch), checked after each frame handled,
    /// or [`REBUILD_WAIT_SECS`] (`_await_epoch`). While messages of the group
    /// wait for a database, the winning commit may be among them: the row runs
    /// again later at once, and other groups' rows go on.
    fn await_epoch<'a>(
        &'a self,
        group_id: &'a str,
        built_epoch: u64,
    ) -> BoxFuture<'a, Result<(), Stop>> {
        Box::pin(async move {
            let until = self.node.clock.now() + Duration::from_secs_f64(REBUILD_WAIT_SECS);
            loop {
                let pulsed = self.node.pulsed();
                tokio::pin!(pulsed);
                pulsed.as_mut().enable();
                let moved = self.group(group_id)?.is_none_or(|g| {
                    g.status != "active"
                        || g.out_of_sync
                        || u64::try_from(g.epoch).unwrap_or(0) > built_epoch
                });
                if moved {
                    return Ok(());
                }
                if self.node.group_waits(group_id) {
                    return Err(Stop::Transient);
                }
                tokio::select! {
                    // A frame handled is looked at before the deadline.
                    biased;
                    () = &mut pulsed => {}
                    () = self.node.timer.sleep_until(until) => return Ok(()),
                }
            }
        })
    }

    fn drained(&self) -> bool {
        self.node.link_drained()
    }

    /// Until every frame the link queued before now has been handled, or
    /// [`CONFIRM_WAIT_SECS`]: then the row runs again later, and the
    /// commit's fan-out copy, reached in its place, confirms it meanwhile
    /// (`_await_earlier_frames`). Nothing is held while waiting. While
    /// earlier messages of the group wait for a database, handled or not,
    /// the row runs again later at once: other groups' rows go on.
    fn await_earlier_frames<'a>(&'a self, group_id: &'a str) -> BoxFuture<'a, Result<(), Stop>> {
        Box::pin(async move {
            let open = || {
                if self.node.group_waits(group_id) {
                    return Err(Stop::Transient);
                }
                Ok(())
            };
            open()?;
            let (mark, handled) = self.node.frames_counted();
            if handled < mark {
                self.node.failpoint("confirm", "waiting").map_err(stop_of)?;
            }
            let until = self.node.clock.now() + Duration::from_secs_f64(CONFIRM_WAIT_SECS);
            loop {
                let pulsed = self.node.pulsed();
                tokio::pin!(pulsed);
                pulsed.as_mut().enable();
                if self.node.frames_counted().1 >= mark {
                    // One may have been set aside meanwhile.
                    return open();
                }
                tokio::select! {
                    // A frame handled is looked at before the deadline.
                    biased;
                    () = &mut pulsed => {}
                    () = self.node.timer.sleep_until(until) => {
                        let group = crate::log::hid_str(Some(group_id));
                        tracing::warn!(group = %group, "own_commit_waits_for_frames");
                        return Err(Stop::Transient);
                    }
                }
            }
        })
    }

    fn settle_recorded<'a>(&'a self, env: &'a Json) -> BoxFuture<'a, Result<(), Stop>> {
        Box::pin(async move {
            crate::settle::settle_recorded(self.node, &value(env))
                .await
                .map_err(|e| stop_of(super::inbound::storage(e)))
        })
    }

    fn finish<'a>(&'a self, env: &'a Json, summary: Json) -> BoxFuture<'a, Result<(), Stop>> {
        Box::pin(async move {
            self.node
                .failpoint("confirm", "after_core")
                .map_err(stop_of)?;
            crate::receive::finish(self.node, &value(env), &value(&summary), false, "confirm")
                .await
                .map_err(stop_of)
        })
    }

    /// An approved knock's Add that can't be completed: the knock
    /// service's (`Knocks.add_failed`).
    fn knock_add_failed(&self, request_id: &str, code: &str) -> Result<(), Stop> {
        super::knocks::add_failed(self.node, request_id, code)
    }

    /// An approved knock's Add is in: its Welcome, the knock service's
    /// (`Knocks.after_add`).
    fn knock_after_add<'a>(
        &'a self,
        seq: i64,
        group: &'a GroupRow,
        intent: &'a Json,
        payload: &'a Json,
    ) -> BoxFuture<'a, Result<(), Stop>> {
        Box::pin(async move {
            let mut payload = payload.clone();
            super::knocks::after_add(self.node, seq, group, intent, &mut payload).await
        })
    }

    /// Whether the join may no longer be admitted now that its Add is in
    /// (`_join_withdrawn`), read in a transaction of its own.
    fn join_withdrawn(&self, group_id: &str, approval: &Approval) -> Result<bool, Stop> {
        super::joins::join_withdrawn(self.node, group_id, approval).map_err(stop_of)
    }

    /// The joiner's approval was withdrawn after its Add (`_undo_join`), in
    /// one transaction: the approval fails if it still runs (giving back
    /// its use), its connection ends, and its instance's removal is queued
    /// unless one is already. Nothing goes to the joiner; the agent hears
    /// only that the Add wasn't built (the commit runner's `not_built`).
    fn undo_join(
        &self,
        _: i64,
        group: &GroupRow,
        _: &Json,
        approval: &Approval,
    ) -> Result<(), Stop> {
        let (identity, instance) = (&approval.identity, approval.instance_id.as_deref());
        let now = self.node.now_secs();
        let queued = self.stored(|tx| {
            fail_add(tx, &approval.request_id)?;
            let instance = instance.filter(|i| !i.is_empty());
            let brought: Vec<String> = instance.into_iter().map(str::to_owned).collect();
            let why = Ended::TakenBack(&approval.request_id, &brought);
            ended(tx, &group.group_id, identity, why, now)?;
            let Some(instance) = instance else {
                return Ok(false);
            };
            if removal_queued(&*tx, &group.group_id, identity, instance)? {
                return Ok(false);
            }
            let payload = removal(identity, instance);
            self.queue_undo(tx, &group.group_id, &payload, now)?;
            Ok(true)
        })?;
        if instance.is_none_or(str::is_empty) {
            // Removing the identity would take its human-approved instances
            // too: the human removes it, if need be.
            tracing::warn!("join_withdrawn_no_instance");
            // One that is held, in a group that isn't confirmed, stays so until
            // the human acts: they hear it.
            self.node
                .transact(None, |t| {
                    let host = super::api::hosts::ApiHost::new(t);
                    t.stored(|tx| {
                        let id = &group.group_id;
                        crate::rules::connections::removal_failed(
                            &host,
                            tx,
                            id,
                            identity,
                            "no_instance",
                        )
                    })
                })
                .map_err(stop_of)?;
        }
        if queued {
            self.node.wake_outbox();
        }
        tracing::info!(reason = "rule_withdrawn", "join_withdrawn_after_add");
        Ok(())
    }

    /// The Add is in, but its Welcome can't reach the joiner
    /// (`_welcome_failed`), in one transaction: the approval fails
    /// (releasing its use of the invite) and the instance the Add put in
    /// the group is removed again.
    fn welcome_failed(
        &self,
        _: i64,
        group: &GroupRow,
        _: &Json,
        approval: &Approval,
    ) -> Result<(), Stop> {
        let now = self.node.now_secs();
        let instance = approval.instance_id.as_deref().filter(|i| !i.is_empty());
        self.stored(|tx| {
            fail_add(tx, &approval.request_id)?;
            if let Some(instance) = instance {
                let payload = removal(&approval.identity, instance);
                self.queue_undo(tx, &group.group_id, &payload, now)?;
            }
            Ok(())
        })?;
        if instance.is_some() {
            self.node.wake_outbox();
        }
        Ok(())
    }
}

/// Why one of a policy build's reads failed, as it came: the core's call
/// or the store's, so the build's answer follows its kind (never a text).
enum Cause {
    Core(Call),
    Store(StorageError),
}

/// The policy builder's reads (`build_policy_commit`) for a commit's build:
/// the policy in force and the present identities from the core, the
/// departed roles and the members from the store, in the build's
/// transaction. Each failure is kept as it came ([`Cause`]) before the
/// builder gets it as a [`GroupError`].
struct PolicyReads<'r, 'n, 'x, 'a, T: Transport + 'static, M: Timer + 'static> {
    committer: &'r Committer<'n, T, M>,
    t: &'x InTx<'a, T, M>,
    me: String,
    cause: std::cell::RefCell<Option<Cause>>,
    /// The epoch the policy was read in.
    epoch: std::cell::Cell<Option<u64>>,
}

impl<T: Transport + 'static, M: Timer + 'static> PolicyReads<'_, '_, '_, '_, T, M> {
    fn core<R>(
        &self,
        group_id: &str,
        f: impl FnOnce(&Client<SqliteStore>, &mut Group) -> agentconnect_core::Result<R>,
    ) -> Result<R, GroupError> {
        self.committer.core(group_id, f).map_err(|call| {
            let failed = GroupError::Failed("the core".into());
            self.cause.borrow_mut().get_or_insert(Cause::Core(call));
            failed
        })
    }

    fn stored<R>(
        &self,
        f: impl FnOnce(&mut dyn Tx) -> Result<R, StorageError>,
    ) -> Result<R, GroupError> {
        let mut tx = self.t.lend();
        f(&mut **tx).map_err(|e| {
            let failed = GroupError::Failed(e.to_string());
            self.cause.borrow_mut().get_or_insert(Cause::Store(e));
            failed
        })
    }
}

impl<T: Transport + 'static, M: Timer + 'static> crate::groups::PolicyHost
    for PolicyReads<'_, '_, '_, '_, T, M>
{
    fn me(&self) -> &str {
        &self.me
    }

    fn group(&self, group_id: &str) -> Result<Option<GroupRow>, GroupError> {
        self.stored(|tx| store::groups::get(tx, group_id))
    }

    fn is_unconfirmed(&self, group_id: &str) -> Result<bool, GroupError> {
        self.stored(|tx| store::membership::is_unconfirmed(tx, group_id))
    }

    fn way_back(&self, group_id: &str) -> Result<crate::resync::lost::WayBack, GroupError> {
        self.stored(|tx| self.committer.node.way_back(tx, group_id))
    }

    fn policy(&self, group_id: &str) -> Result<Json, GroupError> {
        let (epoch, text) = self.core(group_id, |_, g| Ok((g.epoch(), g.policy()?.to_json()?)))?;
        self.epoch.set(Some(epoch));
        pyjson::loads(&text, crate::limits::MAX_DEPTH)
            .map_err(|_| GroupError::Corrupt("the core's policy".into()))
    }

    fn identities(&self, group_id: &str) -> Result<Vec<String>, GroupError> {
        let mut ids: Vec<String> = self
            .core(group_id, |_, g| g.members())?
            .into_iter()
            .map(|m| m.identity)
            .collect();
        ids.sort();
        ids.dedup();
        Ok(ids)
    }

    fn only_in_browsers(&self, group_id: &str, identity: &str) -> Result<bool, GroupError> {
        self.core(group_id, |_, g| g.only_in_browsers(identity))
    }

    /// Not a build's: only a route checks a change before it queues it.
    fn check_policy_change(
        &self,
        group_id: &str,
        policy: &[u8],
    ) -> Result<(), crate::groups::CoreRefusal> {
        let refusal = |e: agentconnect_core::Error| crate::groups::CoreRefusal {
            kind: e.kind().as_str().to_owned(),
            message: e.to_string(),
        };
        let p = agentconnect_core::GroupPolicy::from_json(policy).map_err(refusal)?;
        let gid = b64_decode(group_id, "group_id").map_err(refusal)?;
        let databases = self
            .committer
            .node
            .databases()
            .ok_or_else(|| refusal(agentconnect_core::Error::Malformed("stopped")))?;
        let client = databases
            .client()
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let group = client
            .load_group(&gid)
            .map_err(refusal)?
            .ok_or_else(|| refusal(agentconnect_core::Error::Malformed("unknown group id")))?;
        group.check_policy_change(&client, &p).map_err(refusal)
    }

    fn kv(&self, key: &str) -> Result<Option<String>, GroupError> {
        self.stored(|tx| store::kv::get(tx, key))
    }

    fn members(&self, group_id: &str) -> Result<Vec<store::MemberRow>, GroupError> {
        self.stored(|tx| store::members::of(tx, group_id))
    }

    /// Not a build's: a build commits, it never queues another commit.
    fn enqueue_commit(&self, _: &str, _: &Json) -> Result<(), GroupError> {
        Err(GroupError::Corrupt("a build queues no commit".into()))
    }
}

/// How the commit runner takes a store's failure in a policy build's reads:
/// a row it can't read or a broken lock order (a bug) isn't built; anything
/// else is this runtime's own and waits, uncounted, as the other builders'
/// store failures do.
fn store_not_built(e: &StorageError) -> NotBuilt {
    match e {
        StorageError::Corrupt(_) | StorageError::LockOrder(_) => {
            tracing::info!("commit_not_built");
            NotBuilt::Other
        }
        _ => NotBuilt::Retry(Stop::Transient),
    }
}

/// How the commit runner takes a policy change the groups' builder didn't
/// plan (`_build_commit`): one the policy already has is benign (nothing to
/// tell), one this member may not make refused, any other refusal or a row
/// that isn't the store's shape not built. A read that failed never reaches
/// here: [`PolicyReads`] keeps its cause, classified by its kind.
fn policy_not_built(e: GroupError) -> NotBuilt {
    match e {
        GroupError::Refused(e) if e.code == crate::groups::UNCHANGED => NotBuilt::Benign,
        GroupError::Refused(e) if e.code == "not_permitted" => NotBuilt::Refused,
        GroupError::Refused(e) => {
            tracing::info!(reason = e.code, "commit_not_built");
            NotBuilt::Other
        }
        GroupError::Corrupt(_) => {
            tracing::info!("commit_not_built");
            NotBuilt::Other
        }
        // A failure no read caused (those are classified by their cause
        // first) is the builder's own, and would repeat: not built.
        GroupError::Failed(_) | GroupError::Locked => {
            tracing::info!("commit_not_built");
            NotBuilt::Other
        }
    }
}

/// How the commit runner takes an Add that wasn't built
/// ([`AddError::not_built`]). A locked keystore waits for its unlock,
/// uncounted. A failure the builder reports as it is (a store's, or a port
/// the node doesn't serve yet) runs the row again, counted toward its
/// tries: one that never passes ends the row as not built, the join not
/// admitted, and the group's later commits, removals included, go on.
fn add_not_built(e: &AddError) -> NotBuilt {
    if matches!(e, AddError::Locked) {
        tracing::warn!(intent = "add", "commit_build_waits_for_keystore");
    }
    e.not_built().unwrap_or_else(|| {
        if let AddError::Failed(why) = e
            && let Some(port) = why.strip_prefix("not_ported:").map(str::trim_start)
        {
            tracing::warn!(owner = port, "not_ported");
        }
        NotBuilt::Transient
    })
}

/// An Add's intent failed (`_fail_intent`, `add`): an approval still
/// running fails, giving back its use; one a withdrawn rule handed back to
/// the human stays pending.
fn fail_add(tx: &mut dyn Tx, request_id: &str) -> Result<(), StorageError> {
    if invites::approval(&*tx, request_id)?.is_some_and(|a| a.status == "approving") {
        invites::set_approval_status(tx, request_id, "failed")?;
    }
    Ok(())
}

/// The commit payload that removes `identity`'s `instance` again.
fn removal(identity: &str, instance: &str) -> Json {
    Json::Object(vec![
        (
            "intent".into(),
            Json::Object(vec![
                ("type".into(), Json::String("remove_instances".into())),
                ("identity".into(), Json::String(identity.to_owned())),
                (
                    "instances".into(),
                    Json::Array(vec![Json::String(instance.to_owned())]),
                ),
            ]),
        ),
        (UNDOES_JOIN.into(), Json::Bool(true)),
    ])
}

/// Whether that removal is queued already (`_undo_join`'s check, run again
/// after a crash): a queued commit row of the group whose intent is it.
fn removal_queued(
    tx: &dyn Tx,
    group_id: &str,
    identity: &str,
    instance: &str,
) -> Result<bool, StorageError> {
    let payload = removal(identity, instance);
    let want = payload.get("intent").unwrap_or(&Json::Null);
    Ok(outbox::in_state(tx, "queued")?.iter().any(|r| {
        r.kind == "commit"
            && r.group_id.as_deref() == Some(group_id)
            && r.payload.get("intent").is_some_and(|i| same(i, want))
    }))
}

/// Python's `==` of two JSON values: objects compare as sets of members.
fn same(a: &Json, b: &Json) -> bool {
    match (a, b) {
        (Json::Object(a), Json::Object(b)) => {
            a.len() == b.len()
                && a.iter()
                    .all(|(k, v)| b.iter().any(|(k2, v2)| k == k2 && same(v, v2)))
        }
        (Json::Array(a), Json::Array(b)) => {
            a.len() == b.len() && a.iter().zip(b).all(|(a, b)| same(a, b))
        }
        (a, b) => a == b,
    }
}

#[cfg(test)]
thread_local! {
    /// Runs once, after a policy change was planned and before it is set.
    pub(super) static PLANNED: std::cell::RefCell<Option<Box<dyn FnOnce()>>> =
        const { std::cell::RefCell::new(None) };
}

#[cfg(test)]
mod listing_tests;
#[cfg(test)]
mod order_tests;
#[cfg(test)]
mod policy_tests;
#[cfg(test)]
mod removal_tests;
#[cfg(test)]
pub(super) mod renewal_tests;
#[cfg(test)]
mod taken_back_tests;

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::time::Duration;

    use agentconnect_core::clock::FakeClock;
    use agentconnect_core::{MemoryStore, Rng};
    use serde_json::json;

    use super::super::test_support::open_at;
    use crate::platform::TokioTimer;

    use super::super::outbox::tests::{Memory, connected, next, query, say, write};
    use super::super::test_support::open_at_keys;
    use super::*;
    use crate::inbound::Kind;
    use crate::platform::{
        ManualTimer, MemoryKeyStore, MemoryTransport, Peer, TokioSpawn, TransportError,
    };
    use crate::platform::{SqlValue, Storage as _};
    use crate::receive;

    /// Queue a commit row for `intent`; its seq.
    pub(super) fn queue_commit(node: &Memory, group: &str, intent: &str) -> i64 {
        let payload = pyjson::loads(format!(r#"{{"intent": {intent}}}"#).as_bytes(), 16).unwrap();
        node.databases()
            .unwrap()
            .store()
            .transaction(|tx| outbox::enqueue(tx, "commit", Some(group), &payload, 0))
            .unwrap()
    }

    fn state(node: &Memory, seq: i64) -> SqlValue {
        query(node, &format!("SELECT state FROM outbox WHERE seq = {seq}"))
            .remove(0)
            .remove(0)
    }

    fn epoch(node: &Memory, group: &str) -> u64 {
        Committer::new(node)
            .core(group, |_, g| Ok(g.epoch()))
            .ok()
            .unwrap()
    }

    pub(super) fn row_and_group(node: &Memory, seq: i64, group: &str) -> (OutboxRow, GroupRow) {
        let databases = node.databases().unwrap();
        databases
            .store()
            .transaction(|tx| {
                Ok((
                    outbox::get(tx, seq)?.unwrap(),
                    store::groups::get(tx, group)?.unwrap(),
                ))
            })
            .unwrap()
    }

    /// Run row `seq` once, the relay answering each send with `answer`
    /// (given the frame); the frames sent.
    pub(super) async fn run_once(
        node: &Memory,
        peer: &mut Peer,
        seq: i64,
        group: &str,
        answer: impl Fn(&Value) -> Value,
    ) -> (Result<Ran, Stop>, Vec<Value>) {
        let (row, g) = row_and_group(node, seq, group);
        run_taken(node, peer, &row, &g, answer).await
    }

    /// [`run_once`] for a row as the outbox took it up.
    async fn run_taken(
        node: &Memory,
        peer: &mut Peer,
        row: &OutboxRow,
        g: &GroupRow,
        answer: impl Fn(&Value) -> Value,
    ) -> (Result<Ran, Stop>, Vec<Value>) {
        let committer = Committer::new(node);
        let run = committer.run(row, g);
        tokio::pin!(run);
        let mut sent = Vec::new();
        loop {
            tokio::select! {
                ran = &mut run => {
                    let after = std::iter::from_fn(|| peer.from_runtime.try_recv().ok());
                    sent.extend(after.map(|f| serde_json::from_str::<Value>(&f).unwrap()));
                    return (ran, sent);
                }
                frame = next(peer) => {
                    say(peer, &answer(&frame));
                    sent.push(frame);
                }
            }
        }
    }

    pub(super) fn accepted(frame: &Value) -> Value {
        json!({"t": "accepted", "msg_id": frame["env"]["msg_id"]})
    }

    pub(super) fn refused(code: &'static str) -> impl Fn(&Value) -> Value {
        move |frame| {
            json!({
                "t": "error", "msg_id": frame["env"]["msg_id"], "code": code, "detail": "",
            })
        }
    }

    /// An Update's row: built, stored with its envelope before it is sent,
    /// sent, and once the relay took it merged under its own confirmation
    /// in the core's journal, and followed to its end on the node: the
    /// ports that follow a commit (freshness, the SAS runs, the floor, the
    /// succession) run in its transaction, so the row is done.
    #[tokio::test]
    async fn an_update_is_built_stored_sent_merged_and_followed() {
        let (_dir, node, group, mut peer) = connected().await;
        let before = epoch(&node, &group);
        let seq = queue_commit(&node, &group, r#"{"type": "update"}"#);
        let (ran, sent) = run_once(&node, &mut peer, seq, &group, accepted).await;
        assert_eq!(ran, Ok(Ran::Done), "followed to its end");
        assert_eq!(sent.len(), 1, "{sent:?}");
        let frame = &sent[0];
        let env = &frame["env"];
        assert_eq!(frame["t"], "send");
        assert_eq!(
            (
                &env["kind"],
                &env["group_id"],
                &env["sender"],
                &env["epoch"]
            ),
            (
                &json!("commit"),
                &json!(group),
                &json!(node.mailbox()),
                &json!(before)
            )
        );
        // Stored before it was sent: a restart resends these bytes.
        let stored = query(
            &node,
            &format!("SELECT json_extract(payload, '$.env.ct') FROM outbox WHERE seq = {seq}"),
        );
        assert_eq!(
            stored[0][0],
            SqlValue::Text(env["ct"].as_str().unwrap().into())
        );
        assert_eq!(state(&node, seq), SqlValue::Text("queued".into()));
        assert_eq!(epoch(&node, &group), before + 1, "merged in the core");
        let key = crate::envelope::journal_key(&node.mailbox(), env["msg_id"].as_str().unwrap());
        // Its confirmation was journalled, then consumed once its effects
        // were recorded: nothing is left to replay.
        assert_eq!(Committer::new(&node).journal_confirms(&key), Ok(false));
        // Merged: a refusal now would discard nothing.
        let ct =
            agentconnect_core::encoding::b64_decode(env["ct"].as_str().unwrap(), "ct").unwrap();
        let c = Committer::new(&node);
        let msg_id = env["msg_id"].as_str().unwrap();
        assert_eq!(c.keep_refused(&group, msg_id, &ct), Ok(Keep::Merged));
        // Nor does a core that can't say so now: that isn't a "no".
        let databases = node.databases().unwrap();
        let faults = databases.core_faults();
        faults.fail(agentconnect_core::provider::RECORD_READ, 11);
        assert_eq!(
            c.keep_refused(&group, msg_id, &ct),
            Err(CoreError::Transient)
        );
        faults.heal();
    }

    /// An own commit the relay took whose follow-up then fails: the
    /// transaction rolls back and the row waits, queued, with the core's
    /// confirmation pending in its journal. Run again, it isn't sent twice:
    /// the journal gives the confirmation back, and the follow-up finishes.
    #[tokio::test]
    async fn a_follow_up_that_fails_is_replayed_from_the_journal_not_resent() {
        let (_dir, node, group, mut peer) = connected().await;
        let before = epoch(&node, &group);
        // The follow-up's events can't be recorded until the trigger goes.
        super::super::outbox::tests::write(
            &node,
            "CREATE TRIGGER no_events BEFORE INSERT ON events \
             BEGIN SELECT RAISE(ABORT, 'no events'); END",
        );
        let seq = queue_commit(&node, &group, r#"{"type": "update"}"#);
        let (ran, sent) = run_once(&node, &mut peer, seq, &group, accepted).await;
        assert!(ran.is_err(), "{ran:?}");
        assert_eq!(sent.len(), 1, "{sent:?}");
        assert_eq!(state(&node, seq), SqlValue::Text("queued".into()));
        assert_eq!(epoch(&node, &group), before + 1, "merged in the core");
        let key = crate::envelope::journal_key(
            &node.mailbox(),
            sent[0]["env"]["msg_id"].as_str().unwrap(),
        );
        assert_eq!(Committer::new(&node).journal_confirms(&key), Ok(true));
        super::super::outbox::tests::write(&node, "DROP TRIGGER no_events");
        let (again, resent) = run_once(&node, &mut peer, seq, &group, accepted).await;
        assert_eq!(again, Ok(Ran::Done), "replayed and followed");
        assert!(resent.is_empty(), "never sent twice: {resent:?}");
        assert_eq!(epoch(&node, &group), before + 1);
        assert_eq!(Committer::new(&node).journal_confirms(&key), Ok(false));
    }

    /// The same, and the journal's entry is damaged meanwhile: that says
    /// nothing of whether the commit landed, until the replay has failed the
    /// entry alone. The commit isn't sent twice then either.
    #[tokio::test]
    async fn an_own_commit_whose_entry_is_damaged_is_not_resent() {
        let (dir, node, group, mut peer) = connected().await;
        super::super::outbox::tests::write(
            &node,
            "CREATE TRIGGER no_events BEFORE INSERT ON events \
             BEGIN SELECT RAISE(ABORT, 'no events'); END",
        );
        let seq = queue_commit(&node, &group, r#"{"type": "update"}"#);
        let (_, sent) = run_once(&node, &mut peer, seq, &group, accepted).await;
        let key = crate::envelope::journal_key(
            &node.mailbox(),
            sent[0]["env"]["msg_id"].as_str().unwrap(),
        );
        let db_key = node.keys().get(crate::data_dir::DB_KEY).unwrap().unwrap();
        let core = agentconnect_core::provider::open_keyed(
            &dir.path().join(crate::data_dir::MLS_DB),
            &agentconnect_core::DbKey::from_bytes(&db_key).unwrap(),
            rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE,
        )
        .unwrap();
        let damage = "UPDATE agentconnect_journal SET result = X'00' WHERE result IS NOT NULL";
        assert_eq!(core.execute(damage, ()).unwrap(), 1);
        assert_eq!(
            Committer::new(&node).journal_confirms(&key),
            Err(CoreError::Transient)
        );
        super::super::outbox::tests::write(&node, "DROP TRIGGER no_events");
        node.replay().await.unwrap();
        assert_eq!(Committer::new(&node).journal_confirms(&key), Ok(false));
        let reason = SqlValue::Text("commit_unapplied".into());
        assert_eq!(out_of_sync(&node, &group).0, reason);
        let (ran, resent) = run_once(&node, &mut peer, seq, &group, accepted).await;
        assert_eq!(ran, Ok(Ran::Done));
        assert!(resent.is_empty(), "never sent twice: {resent:?}");
    }

    /// An own commit confirmed in the core but not yet followed to its end
    /// leaves its confirmation in the core's journal, under its key only:
    /// the next run finds it there and replays it instead of sending again.
    #[tokio::test]
    async fn a_confirmation_not_yet_followed_is_found_in_the_journal() {
        let (_dir, node, group, _peer) = connected().await;
        let c = Committer::new(&node);
        let out = c
            .core(&group, |c, g| g.update(c))
            .map_err(Call::core_error)
            .unwrap();
        let key = crate::envelope::journal_key(&node.mailbox(), &out.msg_id);
        let env = pyjson::loads(
            json!({"sender": node.mailbox(), "msg_id": out.msg_id, "group_id": group})
                .to_string()
                .as_bytes(),
            4,
        )
        .unwrap();
        c.confirm_pending_commit(&group, &out.msg_id, &key, &env)
            .unwrap();
        assert_eq!(c.journal_confirms(&key), Ok(true));
        let other = crate::envelope::journal_key(&node.mailbox(), "another");
        assert_eq!(c.journal_confirms(&other), Ok(false));
        node.stop().await;
    }

    /// The outbox and the inbound worker both finish an own commit: the
    /// relay's answer and the commit's fan-out copy, or after a crash the
    /// commit sent again and the journal's replay. Its effects are recorded
    /// once, even if both saw that nothing had recorded it.
    #[tokio::test]
    async fn a_commit_two_tasks_finish_at_once_has_its_effects_once() {
        let (_dir, node, group, _peer) = connected().await;
        let c = Committer::new(&node);
        let out = c
            .core(&group, |c, g| g.update(c))
            .map_err(Call::core_error)
            .unwrap();
        let key = crate::envelope::journal_key(&node.mailbox(), &out.msg_id);
        let env = json!({
            "kind": "commit", "sender": node.mailbox(), "msg_id": out.msg_id, "group_id": group,
        });
        let summary = c
            .confirm_pending_commit(&group, &out.msg_id, &key, &Json::from(&env))
            .unwrap();
        let mut event = value(&summary);
        event["type"] = "own_commit_confirmed".into();
        receive::finish(&node, &env, &event, false, "receive")
            .await
            .unwrap();
        // Messages counted since then.
        write(&node, "UPDATE groups SET msgs_since_commit = 3");
        // The other task looked before that, and goes on to the effects.
        let state = node.apply_effects("confirm", &env, &event, false);
        assert_eq!(state.as_deref(), Ok("done"));
        let told = query(
            &node,
            "SELECT count(*) FROM events WHERE type = 'epoch_changed'",
        );
        assert_eq!(told[0][0], SqlValue::Integer(1));
        let since = query(&node, "SELECT msgs_since_commit FROM groups");
        assert_eq!(since[0][0], SqlValue::Integer(3), "not started again");
        assert_eq!(c.journal_confirms(&key), Ok(false), "consumed");
        node.stop().await;
    }

    /// The node of `dir` after a crash, on a new link of its own.
    async fn started_again(dir: &std::path::Path) -> (Arc<Memory>, Peer) {
        let clock = Arc::new(FakeClock::new(
            Duration::from_hours(482_136) + Duration::from_secs(61),
        ));
        let timer = Arc::new(ManualTimer::new(Arc::clone(&clock)));
        let (transport, mut incoming) =
            MemoryTransport::new(|_| Err(TransportError::Request("none".into())));
        let node = Arc::new(
            open_at_keys(
                dir,
                clock,
                timer,
                Arc::new(MemoryKeyStore::new()),
                Arc::new(transport),
                |_| {},
            )
            .unwrap(),
        );
        node.start(&TokioSpawn::new(tokio::runtime::Handle::current()));
        let (_, mut peer) = incoming.recv().await.unwrap();
        let nonce = Rng::for_test("recover-relay")
            .array::<{ crate::relay::NONCE_LEN }>()
            .unwrap();
        say(
            &peer,
            &json!({"t": "challenge", "nonce": agentconnect_core::encoding::b64(&nonce)}),
        );
        assert_eq!(next(&mut peer).await["t"], "auth");
        say(&peer, &json!({"t": "ready", "mailbox_id": node.mailbox()}));
        (node, peer)
    }

    /// A crash after the core built a commit and before its row kept the
    /// envelope: the commit was never sent, so the start discards it (SPEC
    /// §8.3, `Engine._recover`) and the row is built and sent. Left pending,
    /// the core refuses every later commit of this member.
    #[tokio::test]
    async fn a_commit_built_and_never_stored_is_discarded_at_the_start() {
        let (dir, node, group, peer) = connected().await;
        let before = epoch(&node, &group);
        let seq = queue_commit(&node, &group, r#"{"type": "update"}"#);
        let intent = pyjson::loads(br#"{"type": "update"}"#, 16).unwrap();
        assert!(Committer::new(&node).build(&group, &intent).is_ok());
        drop(peer);
        node.stop().await;
        drop(node);

        let (node, mut peer) = started_again(dir.path()).await;
        // The relay takes what is sent until the row ends; the wait is only
        // the test's guard.
        let ended = tokio::time::timeout(Duration::from_secs(20), async {
            while state(&node, seq) == SqlValue::Text("queued".into()) {
                tokio::select! {
                    frame = next(&mut peer) => {
                        if frame["t"] == "send" {
                            say(&peer, &accepted(&frame));
                        }
                    }
                    () = tokio::time::sleep(Duration::from_millis(5)) => {}
                }
            }
        })
        .await;
        assert!(ended.is_ok(), "the row never ended");
        assert_eq!(
            (state(&node, seq), epoch(&node, &group)),
            (SqlValue::Text("done".into()), before + 1)
        );
        node.stop().await;
    }

    /// A crash after the row kept the envelope: the relay may have the
    /// commit already, so the start leaves it pending and the row sends the
    /// same bytes again, once, and merges them.
    #[tokio::test]
    async fn a_commit_stored_for_sending_is_sent_again_after_a_crash() {
        let (dir, node, group, mut peer) = connected().await;
        let before = epoch(&node, &group);
        let seq = queue_commit(&node, &group, r#"{"type": "update"}"#);
        let (row, held) = row_and_group(&node, seq, &group);
        let committer = Committer::new(&node);
        let sent = tokio::select! {
            _ = committer.run(&row, &held) => panic!("no answer reached it"),
            frame = next(&mut peer) => frame,
        };
        assert_eq!(sent["env"]["kind"], "commit");
        drop(peer);
        node.stop().await;
        drop(node);

        sent_again(dir.path(), seq, &group, before, &sent).await;
    }

    /// The node started again on `dir` sends the commit row `seq` as it was
    /// (`sent`), once, and merges it.
    async fn sent_again(
        dir: &std::path::Path,
        seq: i64,
        group: &str,
        before: u64,
        sent: &serde_json::Value,
    ) {
        let (node, mut peer) = started_again(dir).await;
        let mut again = Vec::new();
        let ended = tokio::time::timeout(Duration::from_secs(20), async {
            while state(&node, seq) == SqlValue::Text("queued".into()) {
                tokio::select! {
                    frame = next(&mut peer) => {
                        if frame["t"] == "send" {
                            say(&peer, &accepted(&frame));
                            again.push(frame);
                        }
                    }
                    () = tokio::time::sleep(Duration::from_millis(5)) => {}
                }
            }
        })
        .await;
        assert!(ended.is_ok(), "the row never ended");
        again.retain(|f| f["env"]["kind"] == "commit");
        assert_eq!(again.len(), 1);
        assert_eq!(again[0]["env"], sent["env"]);
        assert_eq!(
            (state(&node, seq), epoch(&node, group)),
            (SqlValue::Text("done".into()), before + 1)
        );
        node.stop().await;
    }

    /// A crash while a commit the relay accepted waits for the frames
    /// delivered before the answer: nothing was merged, so the commit is
    /// sent again after the start, and merged once.
    #[tokio::test]
    async fn a_crash_while_a_commit_waits_for_earlier_frames_loses_nothing() {
        use futures_util::FutureExt as _;

        let (dir, node, group, mut peer) = connected().await;
        let before = epoch(&node, &group);
        let seq = queue_commit(&node, &group, r#"{"type": "update"}"#);
        delivered(&node, &peer).await;
        node.failpoints_for_tests()
            .arm("confirm.waiting", crate::platform::Action::Crash, 1)
            .unwrap();
        let sent = std::cell::RefCell::new(None);
        let answer = |frame: &serde_json::Value| {
            sent.replace(Some(frame.clone()));
            accepted(frame)
        };
        let run = AssertUnwindSafe(run_once(&node, &mut peer, seq, &group, answer));
        assert!(run.catch_unwind().await.is_err(), "no crash");
        assert_eq!(node.failpoints_for_tests().fired(), ["confirm.waiting"]);
        drop(peer);
        node.stop().await;
        drop(node);

        let sent = sent.into_inner().unwrap();
        assert_eq!(sent["env"]["kind"], "commit");
        sent_again(dir.path(), seq, &group, before, &sent).await;
    }

    /// A commit the relay refuses for good, end to end through the commit
    /// host: the row is refused, the commit stays pending, and the
    /// group's refusal follows: `unknown_group` leaves the group out of
    /// sync, `not_member` reports the relay once, any other code leaves the
    /// group as it is.
    #[tokio::test]
    async fn a_commit_refused_for_good_goes_through_the_groups_refusal() {
        for (code, reason) in [
            ("unknown_group", Some("unknown_group")),
            ("bad_request", None),
            ("not_member", None),
        ] {
            let (_dir, node, group, mut peer) = connected().await;
            let before = epoch(&node, &group);
            let seq = queue_commit(&node, &group, r#"{"type": "update"}"#);
            let (ran, sent) = run_once(&node, &mut peer, seq, &group, refused(code)).await;
            assert_eq!(sent.len(), 1, "{code}");
            assert_eq!(ran, Ok(Ran::Refused(code.into())), "{code}");
            assert_eq!(epoch(&node, &group), before, "{code}");
            assert_eq!(
                Committer::new(&node).has_pending_commit(&group),
                Ok(true),
                "{code}"
            );
            assert_eq!(
                query(&node, "SELECT out_of_sync_reason FROM groups"),
                [vec![
                    reason.map_or(SqlValue::Null, |r| SqlValue::Text(r.into()))
                ]],
                "{code}"
            );
            assert_eq!(
                query(
                    &node,
                    "SELECT COUNT(*) FROM events WHERE type = 'relay_misbehaviour'"
                ),
                [vec![SqlValue::Integer(i64::from(code == "not_member"))]],
                "{code}"
            );
        }
    }

    /// The relay accepts an own commit that can no longer merge (its pending
    /// commit discarded meanwhile): the commit is lost, and the commit host
    /// marks the group out of sync from inside the commit's run, once.
    #[tokio::test]
    async fn an_own_commit_lost_marks_the_group_from_inside_the_run() {
        let (_dir, node, group, mut peer) = connected().await;
        let seq = queue_commit(&node, &group, r#"{"type": "update"}"#);
        let lose = |frame: &Value| {
            Committer::new(&node).discard_pending_commit(&group);
            accepted(frame)
        };
        let (ran, sent) = run_once(&node, &mut peer, seq, &group, lose).await;
        assert_eq!(sent.len(), 1);
        assert_eq!(ran, Ok(Ran::Failed("out_of_sync".into())));
        assert_eq!(
            query(&node, "SELECT out_of_sync, out_of_sync_reason FROM groups"),
            [vec![
                SqlValue::Integer(1),
                SqlValue::Text("own_commit_lost".into())
            ]]
        );
        assert_eq!(
            query(&node, "SELECT data FROM events WHERE type = 'out_of_sync'"),
            [vec![SqlValue::Text(
                r#"{"reason": "own_commit_lost"}"#.into()
            )]]
        );
    }

    /// A joiner's Add as it is once the relay took it: its commit sent, not
    /// again, and its Welcome still to go. The row, and the joiner's invite
    /// expires at `expires_at`.
    fn added_joiner(node: &Memory, group: &str, expires_at: i64) -> i64 {
        added_through(node, group, expires_at, false)
    }

    /// [`added_joiner`], its invite the human's replica one if `replica`.
    fn added_through(node: &Memory, group: &str, expires_at: i64, replica: bool) -> i64 {
        let now = node.now_secs();
        let payload = pyjson::loads(
            br#"{"intent": {"type": "add", "request_id": "r1"}, "env": {"msg_id": "c1"},
                "confirmed": true, "welcome": "d2VsY29tZQ"}"#,
            16,
        )
        .unwrap();
        node.databases()
            .unwrap()
            .store()
            .transaction(|tx| {
                store::invites::add_invite(
                    tx,
                    &store::invites::NewInvite {
                        invite_id: "i1",
                        group_id: group,
                        expires_at,
                        max_uses: 1,
                        status: "open",
                        replica,
                        instance: None,
                        pinned_only: false,
                        no_fallback: false,
                        or_introduced: false,
                    },
                    now,
                )?;
                store::invites::add_approval(
                    tx,
                    &store::invites::NewApproval {
                        request_id: "r1",
                        invite_id: "i1",
                        group_id: group,
                        request: "",
                        identity: "ac:v0:jo",
                        display_name: "Jo",
                        mailbox_id: "mbox-jo",
                        received_at: now,
                        kp_ref: Some("kp1"),
                        instance_id: None,
                    },
                )?;
                store::invites::set_approval_status(tx, "r1", "approving")?;
                outbox::enqueue(tx, "commit", Some(group), &payload, now)
            })
            .unwrap()
    }

    /// Once a joiner through the human's replica invite is in a tier group,
    /// the invite's use is queued as a frame that names no group: the human's
    /// status counts it, the agent's doesn't.
    #[tokio::test(flavor = "current_thread")]
    async fn a_replica_invites_use_in_a_tier_group_isnt_the_agents_to_count() {
        use crate::node::api::Caller;

        let (_dir, node, group, mut peer) = connected().await;
        for (tier, seen) in [(1, 0), (0, 1)] {
            write(&node, &format!("UPDATE groups SET tier = {tier}"));
            let seq = added_through(&node, &group, node.now_secs() + 3600, true);
            let (ran, sent) = run_once(&node, &mut peer, seq, &group, accepted).await;
            assert_eq!(ran, Ok(Ran::Done));
            assert_eq!(sent.len(), 1, "its Welcome: {sent:?}");
            // What the outbox does with a row that is done.
            write(&node, &format!("DELETE FROM outbox WHERE seq = {seq}"));
            let queued = query(
                &node,
                "SELECT group_id, json_extract(payload, '$.frame.t'), \
                 json_extract(payload, '$.frame.invite_id') FROM outbox WHERE state = 'queued'",
            );
            let text = |s: &str| SqlValue::Text(s.into());
            assert_eq!(
                queued,
                [vec![SqlValue::Null, text("invite.consume"), text("i1")]]
            );
            let proof = crate::tokens::HumanDigest::for_tests("human token");
            let human = proof.admit("human token").unwrap();
            for (caller, want) in [(Caller::Agent, seen), (Caller::Human(human), 1)] {
                let status = Value::from(&node.status(&caller).unwrap());
                assert_eq!(status["outbox_queued"], want, "tier {tier}");
            }
            for table in ["outbox", "approvals", "invites"] {
                write(&node, &format!("DELETE FROM {table}"));
            }
        }
    }

    /// A Welcome the relay refuses for now goes again as it was, under the
    /// same message id, which the row keeps between its runs: a relay that
    /// took it and whose answer was lost sees a repeat, never a second
    /// Welcome.
    #[tokio::test(flavor = "current_thread")]
    async fn a_welcome_refused_for_now_goes_again_under_its_id() {
        let (_dir, node, group, mut peer) = connected().await;
        let seq = added_joiner(&node, &group, node.now_secs() + 3600);
        let mut sent = Vec::new();
        for (code, stop) in [
            ("internal", Stop::Transient),
            ("rate_limited", Stop::RateLimited),
        ] {
            let (ran, frames) = run_once(&node, &mut peer, seq, &group, refused(code)).await;
            assert_eq!(ran, Err(stop), "{code}");
            sent.extend(frames);
        }
        let (ran, frames) = run_once(&node, &mut peer, seq, &group, accepted).await;
        assert_eq!(ran, Ok(Ran::Done));
        sent.extend(frames);
        assert_eq!(sent.len(), 3);
        assert_eq!(sent[0]["env"]["kind"], "welcome_wrapped");
        assert_eq!(sent[0]["env"]["group_id"], json!(group));
        assert_eq!(sent[0]["env"]["to"], json!(["mbox-jo"]));
        assert!(
            sent.iter().all(|f| f["env"] == sent[0]["env"]),
            "the same Welcome, the same id"
        );
    }

    /// A joiner waits for its Welcome until
    /// [`JOIN_CLOSED_GRACE_SECS`](crate::expire::JOIN_CLOSED_GRACE_SECS)
    /// after its invite's expiry. The last one goes 30 s before that; a later
    /// one isn't sent, and the joiner is removed again.
    #[tokio::test(flavor = "current_thread")]
    async fn a_welcome_the_joiner_no_longer_waits_for_isnt_sent() {
        for (since_expiry, goes) in [(29, true), (30, false), (300, false)] {
            let (_dir, node, group, mut peer) = connected().await;
            let seq = added_joiner(&node, &group, node.now_secs() - since_expiry);
            let (ran, frames) = run_once(&node, &mut peer, seq, &group, accepted).await;
            let (end, sent) = if goes {
                (Ran::Done, 1)
            } else {
                (Ran::Failed("welcome_not_sent".into()), 0)
            };
            assert_eq!(ran, Ok(end), "{since_expiry} s after the expiry");
            assert_eq!(frames.len(), sent, "{since_expiry} s after the expiry");
        }
    }

    /// The approval `r1`'s status, and the instances whose removal waits.
    fn approval_and_removals(node: &Memory) -> (String, Vec<String>) {
        node.databases()
            .unwrap()
            .store()
            .transaction(|tx| {
                let status = store::invites::approval(tx, "r1")?.unwrap().status;
                let removals = outbox::in_state(tx, "queued")?
                    .iter()
                    .filter_map(|row| row.payload.get("intent")?.get("instances"))
                    .map(pyjson::dumps)
                    .collect();
                Ok((status, removals))
            })
            .unwrap()
    }

    /// A revoke ends the tries of a Welcome the relay refused for now, from
    /// the moment it is stored, whether or not the relay confirmed it: the
    /// approval fails and the instance the Add put in the group goes again.
    #[tokio::test(flavor = "current_thread")]
    async fn a_revoke_ends_the_tries_of_an_unsent_welcome() {
        for revoke in ["revoking", "revoked"] {
            let (_dir, node, group, mut peer) = connected().await;
            let seq = added_joiner(&node, &group, node.now_secs() + 3600);
            write(&node, "UPDATE approvals SET instance_id = 'jo-1'");
            let (ran, sent) = run_once(&node, &mut peer, seq, &group, refused("internal")).await;
            assert_eq!((ran, sent.len()), (Err(Stop::Transient), 1), "{revoke}");
            assert_eq!(
                approval_and_removals(&node),
                ("approving".into(), vec![]),
                "{revoke}"
            );
            write(&node, &format!("UPDATE invites SET status = '{revoke}'"));
            let (ran, sent) = run_once(&node, &mut peer, seq, &group, accepted).await;
            assert_eq!(ran, Ok(Ran::Failed("welcome_not_sent".into())), "{revoke}");
            assert_eq!(sent, Vec::<Value>::new(), "{revoke}");
            assert_eq!(
                approval_and_removals(&node),
                ("failed".into(), vec![r#"["jo-1"]"#.into()]),
                "{revoke}"
            );
        }
    }

    /// A revoke doesn't touch a join whose Welcome the relay has taken: the
    /// rest of its Add is done and the joiner stays.
    #[tokio::test(flavor = "current_thread")]
    async fn a_revoke_leaves_a_join_whose_welcome_went() {
        let (_dir, node, group, mut peer) = connected().await;
        let seq = added_joiner(&node, &group, node.now_secs() + 3600);
        write(&node, "UPDATE approvals SET instance_id = 'jo-1'");
        write(&node, "UPDATE invites SET status = 'revoked'");
        write(
            &node,
            "UPDATE outbox SET payload = json_set(payload, '$.welcome_sent', json('true'))",
        );
        let (ran, sent) = run_once(&node, &mut peer, seq, &group, accepted).await;
        assert_eq!((ran, sent), (Ok(Ran::Done), vec![]));
        assert_eq!(approval_and_removals(&node), ("approved".into(), vec![]));
    }

    /// An epoch conflict, answered to the first send; the second is taken.
    fn conflict_then_accepted(
        sends: &std::sync::atomic::AtomicUsize,
    ) -> impl Fn(&Value) -> Value + '_ {
        move |frame| {
            if sends.fetch_add(1, std::sync::atomic::Ordering::SeqCst) == 0 {
                return json!({
                    "t": "error", "msg_id": frame["env"]["msg_id"],
                    "code": "epoch_conflict", "detail": "",
                });
            }
            accepted(frame)
        }
    }

    /// Until the run waits for the winning commit: its commit kept as
    /// refused, and a deadline more than `base` waiting.
    async fn waiting_for_the_winner(node: &Memory, group: &str, base: usize) {
        loop {
            tokio::task::yield_now().await;
            let refused = Committer::new(node).core(group, |c, g| g.pending_refused(c));
            if matches!(refused, Ok(true)) && node.timer.waiting() > base {
                return;
            }
        }
    }

    /// An epoch conflict waits for the commit that won the epoch: once a frame handled moved the group on, it is built
    /// again under a new id and sent.
    #[tokio::test]
    async fn an_epoch_conflict_waits_for_the_winner_and_builds_again() {
        let (_dir, node, group, mut peer) = connected().await;
        let seq = queue_commit(&node, &group, r#"{"type": "update"}"#);
        let base = node.timer.waiting();
        let sends = std::sync::atomic::AtomicUsize::new(0);
        let winner = async {
            waiting_for_the_winner(&node, &group, base).await;
            super::super::outbox::tests::write(&node, "UPDATE groups SET epoch = epoch + 1");
            node.frame_done();
        };
        let ((ran, sent), ()) = tokio::join!(
            run_once(
                &node,
                &mut peer,
                seq,
                &group,
                conflict_then_accepted(&sends)
            ),
            winner
        );
        assert_eq!(ran, Ok(Ran::Done), "merged and followed");
        assert_eq!(sent.len(), 2, "{sent:?}");
        assert_ne!(
            sent[0]["env"]["msg_id"], sent[1]["env"]["msg_id"],
            "built again"
        );
    }

    /// The count of `internal` is the commit's: one built again on the next
    /// epoch isn't given up on at its first.
    #[tokio::test]
    async fn a_commit_built_again_has_its_own_count_of_internal() {
        let (_dir, node, group, mut peer) = connected().await;
        let seq = queue_commit(&node, &group, r#"{"type": "update"}"#);
        for _ in 0..8 {
            let (ran, _) = run_once(&node, &mut peer, seq, &group, refused("internal")).await;
            assert_eq!(ran, Err(Stop::Transient));
            node.timer.advance(Duration::from_secs(110));
        }
        node.timer.advance(Duration::from_secs(60));
        let base = node.timer.waiting();
        let winner = async {
            waiting_for_the_winner(&node, &group, base).await;
            super::super::outbox::tests::write(&node, "UPDATE groups SET epoch = epoch + 1");
            node.frame_done();
        };
        let sends = std::sync::atomic::AtomicUsize::new(0);
        let answer = |frame: &Value| match sends.fetch_add(1, Ordering::SeqCst) {
            0 => refused("epoch_conflict")(frame),
            _ => refused("internal")(frame),
        };
        let ((ran, sent), ()) =
            tokio::join!(run_once(&node, &mut peer, seq, &group, answer), winner);
        assert_eq!((ran, sent.len()), (Err(Stop::Transient), 2));
        assert_ne!(sent[0]["env"]["msg_id"], sent[1]["env"]["msg_id"]);
        // Its own eight, and its own quarter of an hour.
        for n in 2..=8 {
            node.timer.advance(Duration::from_secs(150));
            let (ran, _) = run_once(&node, &mut peer, seq, &group, refused("internal")).await;
            let given_up = Ok(Ran::Refused("attempts_exhausted".into()));
            assert_eq!(ran == given_up, n == 8, "{n}: {ran:?}");
        }
    }

    /// The relay's queue is read.
    pub(super) fn queue_read(node: &Memory) {
        receive::Dispatching::caught_up(node, node.link.connections());
    }

    /// A commit row that ran and was refused for good, ended as the worker
    /// ends it; its envelope.
    async fn refused_row(
        node: &Memory,
        peer: &mut Peer,
        group: &str,
        intent: &str,
    ) -> (i64, Value) {
        queue_read(node);
        let seq = queue_commit(node, group, intent);
        let (ran, sent) = run_once(node, peer, seq, group, refused("bad_request")).await;
        assert_eq!(ran, Ok(Ran::Refused("bad_request".into())));
        node.outbox_stored(|tx| outbox::set_refused(tx, seq, None))
            .unwrap();
        (seq, sent[0]["env"].clone())
    }

    /// The commit in `env` merges from its own copy, as the inbound worker
    /// has it.
    pub(super) async fn own_copy(node: &Memory, group: &str, env: &Value) {
        let msg_id = env["msg_id"].as_str().unwrap();
        let key = crate::envelope::journal_key(&node.mailbox(), msg_id);
        let summary = Committer::new(node)
            .confirm_pending_commit(group, msg_id, &key, &Json::from(env))
            .unwrap();
        let mut event = value(&summary);
        event["type"] = "own_commit_confirmed".into();
        receive::finish(node, env, &event, false, "receive")
            .await
            .unwrap();
    }

    fn text_state(node: &Memory, seq: i64) -> String {
        match state(node, seq) {
            SqlValue::Text(s) => s,
            other => panic!("{other:?}"),
        }
    }

    /// A removal was built and its row couldn't be written, then the human took
    /// it back: the commit that the core still holds is never sent, the note
    /// stays ended, and the group's next change goes out.
    #[tokio::test]
    async fn a_built_removal_that_no_row_holds_is_taken_back() {
        let (_dir, node, group, mut peer) = connected().await;
        let databases = node.databases().unwrap();
        databases
            .client()
            .lock()
            .unwrap()
            .keep_epoch_keys_for_testing(true);
        let member = crate::node::group_timer::tests::core_peer(&node, &group);
        let noted = || {
            Committer::new(&node)
                .core(&group, |c, g| Ok(g.noted_removals(c)?.len()))
                .ok()
                .unwrap()
        };
        let intent = json!({"type": "remove", "identity": member}).to_string();
        let seq = queue_commit(&node, &group, &intent);
        write(
            &node,
            "CREATE TRIGGER stuck BEFORE UPDATE ON outbox \
             BEGIN SELECT RAISE(ABORT, 'disk I/O error'); END",
        );
        let (ran, sent) = run_once(&node, &mut peer, seq, &group, accepted).await;
        assert!(ran.is_err(), "{ran:?}");
        assert_eq!((sent.len(), noted()), (0, 1));
        assert_eq!(Committer::new(&node).has_pending_commit(&group), Ok(true));
        write(&node, "DROP TRIGGER stuck");

        let proof = crate::tokens::HumanDigest::for_tests("human token");
        let human = proof.admit("human token").unwrap();
        let body = Json::from(&json!({"identity": member}));
        node.withdraw_removal(&human, &group, &body).unwrap();
        assert_eq!((text_state(&node, seq).as_str(), noted()), ("failed", 0));

        let next = queue_commit(&node, &group, r#"{"type": "update"}"#);
        node.discard_unsent_commit(&group); // as before each commit's turn
        let (ran, sent) = run_once(&node, &mut peer, next, &group, accepted).await;
        assert_eq!(ran, Ok(Ran::Done));
        let removes: Vec<&Value> = sent
            .iter()
            .map(|f| &f["env"]["routing"]["remove"])
            .collect();
        assert_eq!(removes, [&json!([])]);
        assert_eq!(noted(), 0);
        let members = Committer::new(&node).core(&group, |_, g| g.members());
        let members = members.ok().unwrap();
        assert!(members.iter().any(|m| m.identity == member));
    }

    /// A commit refused for good stays pending, and messages go out beside
    /// it. If its own copy comes, the row runs again and is finished, without
    /// anything being sent.
    #[tokio::test]
    async fn a_change_that_failed_and_lands_after_all_is_finished() {
        let (_dir, node, group, mut peer) = connected().await;
        let before = epoch(&node, &group);
        let (seq, env) = refused_row(&node, &mut peer, &group, r#"{"type": "update"}"#).await;
        let c = Committer::new(&node);
        assert_eq!(c.has_pending_commit(&group), Ok(true));
        assert!(matches!(
            c.core(&group, |c, g| g.pending_refused(c)),
            Ok(true)
        ));
        // A start in between keeps it: its row still names it.
        node.discard_unsent_commit(&group);
        assert_eq!(c.has_pending_commit(&group), Ok(true));

        own_copy(&node, &group, &env).await;
        assert_eq!(text_state(&node, seq), "queued");
        let (ran, sent) = run_once(&node, &mut peer, seq, &group, accepted).await;
        assert_eq!((ran, sent), (Ok(Ran::Done), vec![]));
        assert_eq!(epoch(&node, &group), before + 1);
    }

    /// Asked for again in the same epoch, the change goes out as the same
    /// commit. Another one takes its place, and the old row ends.
    #[tokio::test]
    async fn a_refused_commit_goes_again_or_makes_room() {
        let (_dir, node, group, mut peer) = connected().await;
        let other = super::super::group_timer::tests::core_peer(&node, &group);
        let remove = json!({"type": "remove", "identity": other}).to_string();
        let (first, env) = refused_row(&node, &mut peer, &group, &remove).await;
        let (second, again) = refused_row(&node, &mut peer, &group, &remove).await;
        assert_eq!(env, again);
        assert_eq!(text_state(&node, first), "failed");
        assert_eq!(text_state(&node, second), "refused");

        let seq = queue_commit(&node, &group, r#"{"type": "update"}"#);
        let (ran, sent) = run_once(&node, &mut peer, seq, &group, accepted).await;
        assert_eq!((ran, sent.len()), (Ok(Ran::Done), 1));
        assert_ne!(sent[0]["env"]["msg_id"], env["msg_id"]);
        assert_eq!(text_state(&node, second), "failed");
    }

    /// The own copy of a refused commit may still be in the relay's queue: it
    /// isn't discarded for another change before that is read.
    #[tokio::test]
    async fn a_refused_commit_makes_room_only_once_the_queue_is_read() {
        let (_dir, node, group, mut peer) = connected().await;
        let other = super::super::group_timer::tests::core_peer(&node, &group);
        let remove = json!({"type": "remove", "identity": other}).to_string();
        let (first, _) = refused_row(&node, &mut peer, &group, r#"{"type": "update"}"#).await;
        receive::Dispatching::caught_up(&node, 0);
        let seq = queue_commit(&node, &group, &remove);
        let (ran, sent) = run_once(&node, &mut peer, seq, &group, accepted).await;
        assert_eq!((ran, sent), (Err(Stop::Transient), vec![]));
        assert_eq!(text_state(&node, first), "refused");
        assert_eq!(Committer::new(&node).has_pending_commit(&group), Ok(true));
        queue_read(&node);
        let (ran, sent) = run_once(&node, &mut peer, seq, &group, accepted).await;
        assert_eq!((ran, sent.len()), (Ok(Ran::Done), 1));
    }

    /// While a human's change or a leave waits, no key update goes out: none is
    /// built, and one that is built but was never sent is dropped, also after a
    /// restart. What may have been sent goes on. A change of the runtime's own
    /// holds none up.
    #[tokio::test]
    async fn a_key_update_gives_way_to_a_change_of_the_humans() {
        let dropped = || (Ok(Ran::Failed(crate::commit::BENIGN.into())), vec![]);
        let update = r#"{"type": "update"}"#;
        for (kind, payload, gives_way) in [
            (
                "commit",
                r#"{"intent": {"type": "policy", "changes": {}}}"#,
                true,
            ),
            (
                "commit",
                r#"{"intent": {"type": "remove", "identity": "x"}}"#,
                true,
            ),
            ("proposal", "{}", true),
            ("commit", r#"{"intent": {"type": "drop_roles"}}"#, false),
        ] {
            for (built, sent_before) in [(false, false), (true, false), (true, true)] {
                let (_dir, node, group, mut peer) = connected().await;
                let seq = queue_commit(&node, &group, update);
                let c = Committer::new(&node);
                if built {
                    // As a crash right after the build leaves it.
                    let (row, _) = row_and_group(&node, seq, &group);
                    let built = c.build(&group, row.payload.get("intent").unwrap()).unwrap();
                    let mut stored = json!({
                        "intent": {"type": "update"},
                        "env": {
                            "v": 0, "kind": "commit", "group_id": group, "epoch": built.epoch,
                            "msg_id": built.msg_id, "sender": node.mailbox(), "routing": {},
                            "ct": agentconnect_core::encoding::b64(&built.commit),
                        },
                    });
                    if !sent_before {
                        stored["unsent"] = true.into();
                    }
                    c.store_payload(seq, &Json::from(&stored)).unwrap();
                }
                let payload = pyjson::loads(payload.as_bytes(), 16).unwrap();
                node.stored(|tx| outbox::enqueue(tx, kind, Some(&group), &payload, 0))
                    .unwrap();
                let ran = run_once(&node, &mut peer, seq, &group, accepted).await;
                let case = format!("{payload:?} {built} {sent_before}");
                if gives_way && !sent_before {
                    assert_eq!(ran, dropped(), "{case}");
                } else {
                    assert_eq!((ran.0, ran.1.len()), (Ok(Ran::Done), 1), "{case}");
                }
                assert_eq!(c.has_pending_commit(&group), Ok(false), "{case}");
            }
        }
    }

    /// A key update that the relay didn't answer may have been sent.
    #[tokio::test]
    async fn a_key_update_that_was_sent_no_longer_gives_way() {
        let (_dir, node, group, mut peer) = connected().await;
        let seq = queue_commit(&node, &group, r#"{"type": "update"}"#);
        let (ran, first) = run_once(&node, &mut peer, seq, &group, refused("internal")).await;
        assert_eq!(ran, Err(Stop::Transient));
        queue_commit(&node, &group, r#"{"type": "remove", "identity": "x"}"#);
        let (ran, again) = run_once(&node, &mut peer, seq, &group, accepted).await;
        assert_eq!(
            (ran, again[0]["env"].clone()),
            (Ok(Ran::Done), first[0]["env"].clone())
        );
    }

    /// A relay that refuses everything gets a limited number of commits out
    /// of the runtime in one epoch. What a human asks for always goes.
    #[tokio::test]
    async fn the_runtimes_own_commits_replace_a_refused_one_three_times() {
        let (_dir, node, group, mut peer) = connected().await;
        let other = super::super::group_timer::tests::core_peer(&node, &group);
        let remove = json!({"type": "remove", "identity": other}).to_string();
        let update = r#"{"type": "update"}"#;
        for _ in 0..3 {
            refused_row(&node, &mut peer, &group, &remove).await;
            refused_row(&node, &mut peer, &group, update).await;
        }
        refused_row(&node, &mut peer, &group, &remove).await;
        let seq = queue_commit(&node, &group, update);
        let (ran, sent) = run_once(&node, &mut peer, seq, &group, accepted).await;
        assert_eq!(
            (ran, sent),
            (Ok(Ran::Failed(crate::commit::BENIGN.into())), vec![])
        );

        // Nor is the removal of a joiner held back whose join was undone.
        let floor = r#"{"type": "policy", "changes": {"floor": "moderated"}}"#;
        refused_row(&node, &mut peer, &group, floor).await;
        let undo = pyjson::loads(
            format!(r#"{{"intent": {remove}, "undoes_join": true}}"#).as_bytes(),
            8,
        );
        let now = node.now_secs();
        let seq = node
            .outbox_stored(|tx| outbox::enqueue(tx, "commit", Some(&group), &undo.unwrap(), now))
            .unwrap();
        let (ran, sent) = run_once(&node, &mut peer, seq, &group, accepted).await;
        assert_eq!((ran, sent.len()), (Ok(Ran::Done), 1));
        write(
            &node,
            &format!("UPDATE outbox SET state = 'done' WHERE seq = {seq}"),
        );
        // A new epoch counts from the start.
        let rng = agentconnect_core::Rng::for_test("node/a second peer");
        let second = agentconnect_core::Identity::generate(&rng).unwrap();
        let second = super::super::group_timer::tests::core_instance(&node, &group, &second);
        let remove = json!({"type": "remove", "identity": second}).to_string();
        refused_row(&node, &mut peer, &group, &remove).await;
        refused_row(&node, &mut peer, &group, update).await;
    }

    /// The commit's own copy comes after the refusal and before its row is
    /// set aside: the row runs again all the same. Another commit in that gap
    /// ends it.
    #[tokio::test]
    async fn a_commit_settled_before_its_row_is_set_aside_is_not_forgotten() {
        let (_dir, node, group, mut peer) = connected().await;
        let seq = queue_commit(&node, &group, r#"{"type": "update"}"#);
        let (_, sent) = run_once(&node, &mut peer, seq, &group, refused("bad_request")).await;
        own_copy(&node, &group, &sent[0]["env"]).await;
        node.outbox_stored(|tx| outbox::set_refused(tx, seq, None))
            .unwrap();
        assert_eq!(text_state(&node, seq), "queued");
        let (ran, _) = run_once(&node, &mut peer, seq, &group, accepted).await;
        assert_eq!(ran, Ok(Ran::Done));

        let seq = queue_commit(&node, &group, r#"{"type": "update"}"#);
        run_once(&node, &mut peer, seq, &group, refused("bad_request"))
            .await
            .0
            .unwrap();
        node.outbox_stored(|tx| {
            tx.execute("UPDATE groups SET epoch = epoch + 1", &[])?;
            outbox::set_refused(tx, seq, None)
        })
        .unwrap();
        assert_eq!(text_state(&node, seq), "failed");
    }

    /// While the relay only says "not now", the same bytes go again under the
    /// same id, and no message goes out beside the commit. Only `internal` ends
    /// that: at the eighth, and not before 15 minutes. The commit then stays
    /// pending as a refused one does.
    #[tokio::test]
    async fn not_now_ends_only_after_a_quarter_of_an_hour_of_internal() {
        for (code, step, ends) in [
            ("internal", 50, Some(19)),
            ("internal", 200, Some(8)),
            ("internal", 0, None),
            ("over_budget", 100, None),
        ] {
            let (_dir, node, group, mut peer) = connected().await;
            let seq = queue_commit(&node, &group, r#"{"type": "update"}"#);
            let refused_in_core = || {
                let c = Committer::new(&node);
                c.core(&group, |c, g| g.pending_refused(c)).ok().unwrap()
            };
            let mut first = None;
            for n in 1..=20 {
                let (ran, sent) = run_once(&node, &mut peer, seq, &group, refused(code)).await;
                let sent = sent[0]["env"].clone();
                assert_eq!(*first.get_or_insert_with(|| sent.clone()), sent);
                if Some(n) == ends {
                    assert_eq!(
                        ran,
                        Ok(Ran::Refused("attempts_exhausted".into())),
                        "{code} {step}"
                    );
                    assert!(refused_in_core());
                    break;
                }
                assert_eq!(ran, Err(Stop::Transient), "{code} {step} {n}");
                assert!(!refused_in_core());
                assert!(n < 20 || ends.is_none());
                node.timer.advance(Duration::from_secs(step));
            }
        }
    }

    /// A commit given up on after `internal` lands after all: the failure is
    /// corrected. The relay said neither yes nor no, so it isn't reported.
    #[tokio::test]
    async fn a_commit_without_an_answer_that_lands_corrects_its_failure() {
        let (_dir, node, group, mut peer) = connected().await;
        let seq = queue_commit(&node, &group, r#"{"type": "update"}"#);
        let mut tries = 0;
        let env = loop {
            tries += 1;
            assert!(tries < 20, "never given up");
            let answer = refused("internal");
            let (ran, sent) = run_once(&node, &mut peer, seq, &group, answer).await;
            if ran == Ok(Ran::Refused("attempts_exhausted".into())) {
                break sent[0]["env"].clone();
            }
            node.timer.advance(Duration::from_secs(200));
        };
        tell_failed(&node, &group, seq);
        node.outbox_stored(|tx| outbox::set_refused(tx, seq, None))
            .unwrap();
        own_copy(&node, &group, &env).await;
        let (ran, _) = run_once(&node, &mut peer, seq, &group, accepted).await;
        assert_eq!(ran, Ok(Ran::Done));
        let told = "SELECT type FROM events WHERE type IN ('change_landed', 'relay_misbehaviour')";
        assert_eq!(
            query(&node, told),
            [[SqlValue::Text("change_landed".into())]]
        );
    }

    /// The failure of row `seq`, as the outbox tells it.
    fn tell_failed(node: &Memory, group: &str, seq: i64) {
        let cause = format!("outbox/{seq}");
        node.outbox_emit(group, "commit_failed", Some(&cause), &Json::Object(vec![]))
            .unwrap();
    }

    /// A key update that a message began with fails silently, so nothing is
    /// corrected when it lands after all.
    #[tokio::test]
    async fn a_late_landing_is_told_only_if_its_failure_was() {
        let (_dir, node, group, mut peer) = connected().await;
        let (seq, env) = refused_row(&node, &mut peer, &group, r#"{"type": "update"}"#).await;
        own_copy(&node, &group, &env).await;
        let (ran, _) = run_once(&node, &mut peer, seq, &group, accepted).await;
        assert_eq!(ran, Ok(Ran::Done));
        let told = query(&node, "SELECT 1 FROM events WHERE type = 'change_landed'");
        assert_eq!(told, Vec::<Vec<SqlValue>>::new());
    }

    /// The failure is corrected however late the commit lands: also once the
    /// event that told of it has expired.
    #[tokio::test]
    async fn a_late_landing_corrects_a_failure_whose_event_has_expired() {
        use super::super::outbox::tests::step;
        let (_dir, node, group, mut peer) = connected().await;
        let other = super::super::group_timer::tests::core_peer(&node, &group);
        queue_read(&node);
        let remove = json!({"type": "remove", "identity": other}).to_string();
        let seq = queue_commit(&node, &group, &remove);
        let relay = async {
            let frame = next(&mut peer).await;
            say(&peer, &refused("bad_request")(&frame));
            frame["env"].clone()
        };
        let ((), env) = tokio::join!(step(&node), relay);
        assert_eq!(text_state(&node, seq), "refused");
        let id = crate::emit::caused_id(Some(&group), "commit_failed", &format!("outbox/{seq}"));
        let told = "SELECT event_id FROM events WHERE type = 'commit_failed'";
        assert_eq!(query(&node, told), [[SqlValue::Text(id.clone())]]);
        write(&node, "DELETE FROM events");

        own_copy(&node, &group, &env).await;
        step(&node).await;
        assert_eq!(text_state(&node, seq), "done");
        let landed = "SELECT json_extract(data, '$.intent'), \
             json_extract(data, '$.commit_failed_event_id') \
             FROM events WHERE type = 'change_landed'";
        assert_eq!(
            query(&node, landed),
            [[SqlValue::Text("remove".into()), SqlValue::Text(id)]]
        );
    }

    /// A change that landed after its failure is told once, by the failure it
    /// corrects, and the relay for delivering what it refused.
    #[tokio::test]
    async fn a_late_landing_corrects_the_failure() {
        let (_dir, node, group, mut peer) = connected().await;
        let (seq, env) = refused_row(&node, &mut peer, &group, r#"{"type": "update"}"#).await;
        tell_failed(&node, &group, seq);
        own_copy(&node, &group, &env).await;
        for _ in 0..2 {
            let (ran, _) = run_once(&node, &mut peer, seq, &group, accepted).await;
            assert_eq!(ran, Ok(Ran::Done));
        }
        let id = crate::emit::caused_id(Some(&group), "commit_failed", &format!("outbox/{seq}"));
        assert_eq!(
            query(
                &node,
                "SELECT data FROM events WHERE type = 'change_landed'"
            ),
            [[SqlValue::Text(format!(
                r#"{{"intent": "update", "commit_failed_event_id": "{id}"}}"#
            ))]]
        );
        assert_eq!(
            query(
                &node,
                "SELECT json_extract(data, '$.reason'), json_extract(data, '$.code') \
                 FROM events WHERE type = 'relay_misbehaviour'"
            ),
            [[
                SqlValue::Text("refused_delivered_commit".into()),
                SqlValue::Text("bad_request".into())
            ]]
        );
    }

    /// Another member of `group`, there through a standing rule.
    fn ruled_member(node: &Memory, group: &str) -> String {
        let member = super::super::group_timer::tests::core_peer(node, group);
        let (instance, mailbox) = Committer::new(node)
            .core(group, |_, g| {
                let members = g.members()?;
                let m = members.iter().find(|m| m.identity == member).unwrap();
                Ok((m.instance_id_hex(), m.mailbox_id.clone()))
            })
            .ok()
            .unwrap();
        let instances = json!([{"instance_id": instance, "mailbox_id": mailbox}]);
        write(
            node,
            &format!(
                "INSERT INTO members (group_id, identity, instances) \
                 VALUES ('{group}', '{member}', '{instances}')"
            ),
        );
        write(
            node,
            &format!(
                "INSERT INTO auto_connections (group_id, identity, rule, anchor, via, request_id, \
                 rule_hash, approved_at, mailbox_id) VALUES ('{group}', '{member}', 'od', \
                 'owner_domain', 'knock', 'kn-1', 'h', 0, '{mailbox}')"
            ),
        );
        member
    }

    /// The human abandons the removal of a connection after the outbox took up
    /// its row: nothing is built, and a commit that the relay refused before for
    /// the same removal isn't sent again.
    #[tokio::test]
    async fn a_removal_abandoned_before_its_build_isnt_sent() {
        for refused_before in [false, true] {
            let (_dir, node, group, mut peer) = connected().await;
            let member = ruled_member(&node, &group);
            let proof = crate::tokens::HumanDigest::for_tests("human token");
            let human = proof.admit("human token").unwrap();
            let revoke = |abandon| {
                let answer = node.trust_revoke(&human, &group, Some(&member), false, abandon);
                Value::from(&answer.unwrap())
            };
            queue_read(&node);
            assert_eq!(revoke(false)["status"], "ending");
            let removal = |tx: &mut dyn crate::platform::Tx| {
                Ok(outbox::queued_removals(tx, &group, &member)?.remove(0))
            };
            if refused_before {
                let row = node.outbox_stored(removal).unwrap();
                let (ran, _) =
                    run_once(&node, &mut peer, row.seq, &group, refused("bad_request")).await;
                assert_eq!(ran, Ok(Ran::Refused("bad_request".into())));
                node.outbox_stored(|tx| outbox::set_refused(tx, row.seq, None))
                    .unwrap();
                assert_eq!(revoke(false)["status"], "ending");
            }
            let row = node.outbox_stored(removal).unwrap();
            let (_, g) = row_and_group(&node, row.seq, &group);
            let abandoned = revoke(true);
            assert_eq!(abandoned["status"], "abandoned");
            // Only a removal that the relay refused may still land.
            let may_land = abandoned.get("may_still_land") == Some(&json!(true));
            assert_eq!(may_land, refused_before);
            let rows = "SELECT state, payload FROM outbox WHERE kind = 'commit'";
            let before = query(&node, rows);

            let (ran, sent) = run_taken(&node, &mut peer, &row, &g, accepted).await;
            assert_eq!(sent, Vec::<Value>::new(), "{refused_before}");
            assert_eq!(ran, Ok(Ran::Failed("benign".into())), "{refused_before}");
            assert_eq!(query(&node, rows), before);
        }
    }

    /// The relay refuses the removal that ends a connection, the human abandons
    /// it, and then it lands after all: the member is out, the human hears that
    /// the removal took effect, and the connection isn't ended a second time.
    #[tokio::test]
    async fn an_abandoned_removal_that_lands_late_is_told() {
        let (_dir, node, group, mut peer) = connected().await;
        let member = ruled_member(&node, &group);
        let proof = crate::tokens::HumanDigest::for_tests("human token");
        let human = proof.admit("human token").unwrap();
        let revoke = |abandon| {
            let answer = node.trust_revoke(&human, &group, Some(&member), false, abandon);
            Value::from(&answer.unwrap())
        };
        queue_read(&node);
        assert_eq!(revoke(false)["status"], "ending");
        let turn = super::super::outbox::tests::step(&node);
        let relay = async {
            let frame = next(&mut peer).await;
            say(&peer, &refused("bad_request")(&frame));
            frame["env"].clone()
        };
        let ((), env) = tokio::join!(turn, relay);
        let abandoned = revoke(true);
        assert_eq!(abandoned["status"], "abandoned");
        assert_eq!(abandoned["may_still_land"], true);
        let ended = "SELECT ending, ended_at FROM auto_connections";
        let before = query(&node, ended);
        assert_ne!(before[0][1], SqlValue::Null);
        let told = || {
            let types = query(&node, "SELECT type FROM events ORDER BY seq").into_iter();
            types
                .map(|mut r| match r.remove(0) {
                    SqlValue::Text(kind) => kind,
                    other => panic!("{other:?}"),
                })
                .collect::<Vec<_>>()
        };
        let failed = [
            "auto_connection_end_failed",
            "commit_failed",
            "removal_failed",
            "auto_connection_ended",
        ];
        assert_eq!(told(), failed);

        own_copy(&node, &group, &env).await;
        super::super::outbox::tests::step(&node).await;
        let landed = told().split_off(failed.len());
        assert_eq!(
            landed,
            [
                "member_removed",
                "epoch_changed",
                "relay_misbehaviour",
                "change_landed"
            ]
        );
        assert_eq!(query(&node, ended), before, "ended once");
        let gone = format!("SELECT 1 FROM members WHERE identity = '{member}'");
        assert_eq!(query(&node, &gone), Vec::<Vec<SqlValue>>::new());
        let members = Committer::new(&node).core(&group, |_, g| g.members());
        let members = members.ok().unwrap();
        assert!(members.iter().all(|m| m.identity != member));
        super::super::outbox::tests::queue(&node, &group);
    }

    /// The Add of the approval `r1`, refused by the relay and told as failed:
    /// its row and envelope. It stands on another commit, so no joiner is
    /// needed.
    async fn refused_add(node: &Memory, peer: &mut Peer, group: &str) -> (i64, Value) {
        let joiner = added_joiner(node, group, node.now_secs() + 3600);
        node.outbox_stored(|tx| outbox::update(tx, joiner, None, Some("failed")))
            .unwrap();
        write(
            node,
            "UPDATE approvals SET status = 'failed', instance_id = 'jo-1'",
        );
        let (seq, env) = refused_row(node, peer, group, r#"{"type": "update"}"#).await;
        let (row, _) = row_and_group(node, seq, group);
        let mut payload = value(&row.payload);
        payload["intent"] = json!({"type": "add", "request_id": "r1"});
        payload["welcome"] = "d2VsY29tZQ".into();
        node.outbox_stored(|tx| outbox::update(tx, seq, Some(&Json::from(&payload)), None))
            .unwrap();
        (seq, env)
    }

    /// An Add that lands after its failure was told lets the joiner in, if it
    /// is still wanted. With its invite revoked meanwhile no Welcome goes out,
    /// and the joiner is removed again.
    #[tokio::test]
    async fn a_joiner_whose_add_lands_late_gets_in_only_if_still_wanted() {
        for revoked in [false, true] {
            let (_dir, node, group, mut peer) = connected().await;
            let (seq, env) = refused_add(&node, &mut peer, &group).await;
            if revoked {
                write(&node, "UPDATE invites SET status = 'revoked'");
            }
            own_copy(&node, &group, &env).await;
            let (ran, sent) = run_once(&node, &mut peer, seq, &group, accepted).await;
            let kinds: Vec<_> = sent.iter().map(|f| f["env"]["kind"].clone()).collect();
            if revoked {
                assert_eq!(ran, Ok(Ran::Failed("not_built".into())));
                assert_eq!(kinds, Vec::<Value>::new());
                assert_eq!(
                    approval_and_removals(&node),
                    ("failed".into(), vec![r#"["jo-1"]"#.into()])
                );
            } else {
                assert_eq!(ran, Ok(Ran::Done));
                assert_eq!(kinds, ["welcome_wrapped"]);
                assert_eq!(approval_and_removals(&node), ("approved".into(), vec![]));
            }
        }
    }

    /// An Add that lands late although its request went back to the human, who
    /// hasn't answered: no Welcome goes out and the joiner is removed again. (An
    /// Add that merges ends its joiner's open requests; this fixture's commit
    /// has no joiner.)
    #[tokio::test]
    async fn an_add_that_lands_after_its_request_went_back_to_the_human_is_undone() {
        let (_dir, node, group, mut peer) = connected().await;
        let (seq, env) = refused_add(&node, &mut peer, &group).await;
        write(&node, "UPDATE approvals SET status = 'pending'");
        own_copy(&node, &group, &env).await;
        let (ran, sent) = run_once(&node, &mut peer, seq, &group, accepted).await;
        assert_eq!(ran, Ok(Ran::Failed("not_built".into())));
        assert_eq!(sent, Vec::<Value>::new());
        assert_eq!(approval_and_removals(&node).1, [r#"["jo-1"]"#]);
    }

    /// The human's approval of a request that was approved unasked before takes
    /// the refused Add over, too: the mark isn't part of what is asked for.
    #[tokio::test]
    async fn the_humans_approval_takes_over_a_refused_add_made_unasked() {
        let (_dir, node, group, mut peer) = connected().await;
        let (first, env) = refused_add(&node, &mut peer, &group).await;
        write(
            &node,
            &format!(
                "UPDATE outbox SET payload = json_set(payload, '$.{}', json('true')) \
                 WHERE seq = {first}",
                outbox::UNASKED
            ),
        );
        write(&node, "UPDATE approvals SET status = 'approving'");
        let intent = json!({"type": "add", "request_id": "r1"}).to_string();
        let seq = queue_commit(&node, &group, &intent);
        let (ran, sent) = run_once(&node, &mut peer, seq, &group, accepted).await;
        assert_eq!(ran, Ok(Ran::Done));
        assert_eq!(sent[0]["env"], env);
        assert_eq!(approval_and_removals(&node).0, "approved");
    }

    /// The same Add asked for again takes the refused one's commit over, its
    /// Welcome included: another Welcome wouldn't open the group.
    #[tokio::test]
    async fn an_add_asked_for_again_goes_out_with_its_first_welcome() {
        let (_dir, node, group, mut peer) = connected().await;
        let (first, env) = refused_add(&node, &mut peer, &group).await;
        write(&node, "UPDATE approvals SET status = 'approving'");
        let intent = json!({"type": "add", "request_id": "r1"}).to_string();
        let seq = queue_commit(&node, &group, &intent);
        let (ran, sent) = run_once(&node, &mut peer, seq, &group, accepted).await;
        assert_eq!(ran, Ok(Ran::Done));
        assert_eq!(sent.len(), 2);
        assert_eq!(sent[0]["env"], env);
        assert_eq!(sent[1]["env"]["ct"], "d2VsY29tZQ");
        assert_eq!(text_state(&node, first), "failed");
        assert_eq!(approval_and_removals(&node).0, "approved");
    }

    /// Knocks and successions tell their own ends.
    #[tokio::test]
    async fn a_late_landing_of_a_knock_or_a_succession_is_told_by_its_service() {
        let (_dir, node, group, _peer) = connected().await;
        let g = store_group(&node, &group);
        for kind in ["knock_add", "succession"] {
            let intent = Json::from(&json!({"type": kind}));
            Committer::new(&node).change_landed(7, &g, &intent).unwrap();
        }
        let told = query(&node, "SELECT 1 FROM events WHERE type = 'change_landed'");
        assert_eq!(told, Vec::<Vec<SqlValue>>::new());
    }

    /// This member's own leave takes the place of a refused commit.
    #[tokio::test]
    async fn a_leave_drops_the_refused_commit_first() {
        use crate::groups::proposal::ProposalHost;
        let (_dir, node, group, mut peer) = connected().await;
        super::super::group_timer::tests::core_peer(&node, &group);
        let (seq, _) = refused_row(&node, &mut peer, &group, r#"{"type": "update"}"#).await;
        super::super::proposals::Proposer::new(&node)
            .propose_leave(&group)
            .unwrap();
        assert_eq!(text_state(&node, seq), "failed");
        assert_eq!(Committer::new(&node).has_pending_commit(&group), Ok(false));
    }

    /// A row that is gone can't be set aside, and one whose commit names no
    /// epoch isn't kept waiting for it.
    #[tokio::test]
    async fn only_a_commit_that_can_still_merge_is_set_aside() {
        let (_dir, node, group, _peer) = connected().await;
        node.outbox_stored(|tx| outbox::set_refused(tx, 9_999, None))
            .unwrap();
        let seq = queue_commit(&node, &group, r#"{"type": "update"}"#);
        node.outbox_stored(|tx| outbox::set_refused(tx, seq, None))
            .unwrap();
        assert_eq!(text_state(&node, seq), "failed");
    }

    /// Out of sync, or out of the group, nothing is left of it.
    #[tokio::test]
    async fn a_refused_commit_ends_with_the_group() {
        let (_dir, node, group, mut peer) = connected().await;
        let (seq, _) = refused_row(&node, &mut peer, &group, r#"{"type": "update"}"#).await;
        node.out_of_sync(&group, "epoch_ahead", None, Vec::new())
            .unwrap();
        assert_eq!(text_state(&node, seq), "failed");
    }

    /// A removal whose commit the relay said it refused may have landed all
    /// the same, and the row keeps that once the commit is dropped from it;
    /// one that was never built can't have.
    #[tokio::test]
    async fn a_refused_removal_is_remembered_as_one_that_may_have_landed() {
        let (_dir, node, group, mut peer) = connected().await;
        let other = super::super::group_timer::tests::core_peer(&node, &group);
        let landed = |seq| {
            node.outbox_stored(|tx| outbox::may_have_landed(tx, seq))
                .unwrap()
        };
        let remove = |who: &str| {
            let intent = json!({"type": "remove", "identity": who});
            queue_commit(&node, &group, &intent.to_string())
        };
        let nobody = remove("ac:v0:nobody");
        let (ran, sent) = run_once(&node, &mut peer, nobody, &group, accepted).await;
        assert_eq!((ran, sent.len()), (Ok(Ran::Failed("not_built".into())), 0));
        assert!(!landed(nobody));

        let seq = remove(&other);
        assert!(!landed(seq), "not built yet");
        let (ran, sent) = run_once(&node, &mut peer, seq, &group, refused("bad_request")).await;
        assert_eq!(
            (ran, sent.len()),
            (Ok(Ran::Refused("bad_request".into())), 1)
        );
        assert!(landed(seq));
    }

    /// With no winning commit coming, the wait ends after
    /// `REBUILD_WAIT_SECS`, and the same bytes go again: the relay may have
    /// taken them and forgotten it.
    #[tokio::test]
    async fn an_epoch_conflict_with_no_winner_sends_the_same_bytes_after_the_wait() {
        let (_dir, node, group, mut peer) = connected().await;
        let seq = queue_commit(&node, &group, r#"{"type": "update"}"#);
        let base = node.timer.waiting();
        let sends = std::sync::atomic::AtomicUsize::new(0);
        let wait = async {
            waiting_for_the_winner(&node, &group, base).await;
            node.timer
                .advance(Duration::from_secs_f64(REBUILD_WAIT_SECS - 1.0));
            for _ in 0..16 {
                tokio::task::yield_now().await;
            }
            assert_eq!(
                sends.load(std::sync::atomic::Ordering::SeqCst),
                1,
                "still waiting"
            );
            node.timer.advance(Duration::from_secs(1));
        };
        let ((ran, sent), ()) = tokio::join!(
            run_once(
                &node,
                &mut peer,
                seq,
                &group,
                conflict_then_accepted(&sends)
            ),
            wait
        );
        assert_eq!(ran, Ok(Ran::Done));
        assert_eq!(sent.len(), 2, "{sent:?}");
        assert_eq!(sent[0]["env"], sent[1]["env"]);
        assert_eq!(
            epoch(&node, &group),
            u64::try_from(sent[0]["env"]["epoch"].as_i64().unwrap()).unwrap() + 1
        );
    }

    /// The relay took a commit, forgot it and refused its repeat. Then the
    /// commit's own copy comes: the member stays in step, the row is
    /// finished as accepted and nothing is built or sent again.
    #[tokio::test]
    async fn a_refused_commit_whose_own_copy_comes_is_finished() {
        let (_dir, node, group, mut peer) = connected().await;
        let before = epoch(&node, &group);
        let seq = queue_commit(&node, &group, r#"{"type": "update"}"#);
        let base = node.timer.waiting();
        let copy = async {
            waiting_for_the_winner(&node, &group, base).await;
            let (row, _) = row_and_group(&node, seq, &group);
            let env = value(row.payload.get("env").unwrap());
            let msg_id = env["msg_id"].as_str().unwrap().to_owned();
            let key = crate::envelope::journal_key(&node.mailbox(), &msg_id);
            let summary = Committer::new(&node)
                .confirm_pending_commit(&group, &msg_id, &key, &Json::from(&env))
                .unwrap();
            let mut event = value(&summary);
            event["type"] = "own_commit_confirmed".into();
            receive::finish(&node, &env, &event, false, "receive")
                .await
                .unwrap();
            node.frame_done();
        };
        let ((ran, sent), ()) = tokio::join!(
            run_once(&node, &mut peer, seq, &group, refused("epoch_conflict")),
            copy
        );
        assert_eq!((ran, sent.len()), (Ok(Ran::Done), 1));
        assert_eq!(epoch(&node, &group), before + 1);
        let told = query(
            &node,
            "SELECT count(*) FROM events WHERE type = 'relay_misbehaviour'",
        );
        assert_eq!(told[0][0], SqlValue::Integer(1));
        let (_, row) = row_and_group(&node, seq, &group);
        assert!(!row.out_of_sync);
    }

    /// Why the core didn't build a commit, as the Python's `_build_commit`
    /// takes it, class by class: a refusal fails the intent at once; a
    /// failure the core says may pass (its `transient` kind) or a panic is
    /// retried, counted toward the row's tries; a node that stopped is
    /// retried uncounted.
    #[test]
    fn a_commit_not_built_is_retried_only_when_the_python_retries_it() {
        use agentconnect_core::Error;
        for (call, want) in [
            (Call::Core(Error::NothingToCommit), NotBuilt::Benign),
            (Call::Core(Error::Unauthorized("x")), NotBuilt::Refused),
            (Call::Core(Error::NotPermitted("x")), NotBuilt::Refused),
            (Call::Core(Error::UnknownMember), NotBuilt::Other),
            (
                Call::Core(Error::Storage("disk".into())),
                NotBuilt::Transient,
            ),
            (Call::Core(Error::StorageKey), NotBuilt::Transient),
            (Call::Core(Error::Rng), NotBuilt::Transient),
            (Call::Core(Error::Internal("x")), NotBuilt::Transient),
            (Call::BadId, NotBuilt::Other),
            (Call::NoGroup, NotBuilt::Other),
            (Call::Panicked, NotBuilt::Transient),
            (Call::Stopped, NotBuilt::Retry(Stop::Transient)),
        ] {
            assert_eq!(not_built(call), want);
        }
    }

    /// The core's failures, as a commit's checks read them (`_core_error`).
    #[test]
    fn a_core_failure_may_pass_only_as_the_pythons_does() {
        use agentconnect_core::Error;
        for (call, want) in [
            (Call::Stopped, CoreError::Transient),
            (Call::Panicked, CoreError::Transient),
            (
                Call::Core(Error::Storage("disk".into())),
                CoreError::Transient,
            ),
            (
                Call::Core(Error::NothingToCommit),
                CoreError::Other("nothing_to_commit".into()),
            ),
            (Call::BadId, CoreError::Other("malformed".into())),
            (Call::NoGroup, CoreError::Other("unknown_group".into())),
        ] {
            assert_eq!(call.core_error(), want);
        }
    }

    /// A commit the core won't build ends its row as the Python's does, by
    /// its class, and nothing is sent: nothing left to commit is benign; a
    /// removal of an instance the group doesn't have, an intent no runtime
    /// writes, or a group the core doesn't hold wasn't built.
    #[tokio::test]
    async fn a_commit_not_built_ends_its_row_by_its_class() {
        let (_dir, node, group, mut peer) = connected().await;
        for (intent, code) in [
            (r#"{"type": "proposals"}"#, "benign"),
            (
                r#"{"type": "remove_instances", "instances": ["0000000000000000"]}"#,
                "not_built",
            ),
            (r#"{"type": "no such intent"}"#, "not_built"),
        ] {
            let seq = queue_commit(&node, &group, intent);
            let (ran, sent) = run_once(&node, &mut peer, seq, &group, accepted).await;
            assert_eq!(ran, Ok(Ran::Failed(code.into())), "{intent}");
            assert!(sent.is_empty(), "{intent}: {sent:?}");
        }
        let c = Committer::new(&node);
        assert_eq!(
            c.build(
                "AAAAAAAAAAAAAAAAAAAAAA",
                &pyjson::loads(br#"{"type": "update"}"#, 4).unwrap()
            ),
            Err(NotBuilt::Other),
            "a group the core doesn't hold"
        );
        assert_eq!(
            c.build(
                "not base64!",
                &pyjson::loads(br#"{"type": "update"}"#, 4).unwrap()
            ),
            Err(NotBuilt::Other)
        );
    }

    /// A succession's commit through the commit host (`build_commit`):
    /// with no quorum for its pair when built, nothing is built and the
    /// row ends benign; with one, those votes go to the core, which here
    /// refuses it (only an admin commits a succession, and this daemon is
    /// the owner), so the row ends not permitted; a store that can't read
    /// the votes leaves the row queued. Nothing is sent.
    #[tokio::test]
    async fn a_succession_is_built_from_the_votes_at_its_quorum_when_built() {
        use agentconnect_core::policy::Succession as Quorum;
        use agentconnect_core::{Identity, Rng};

        let (_dir, node, group, mut peer) = connected().await;
        let voter = Identity::generate(&Rng::for_test("node-commit-succession")).unwrap();
        let gid = b64_decode(&group, "group_id").unwrap();
        let policy = {
            let databases = node.databases().unwrap();
            let client = databases.client().lock().unwrap();
            let mut core = client.load_group(&gid).unwrap().unwrap();
            let mut policy = core.policy().unwrap();
            policy.admins = vec![voter.id()];
            policy.succession = Some(Quorum { quorum: 1 });
            let out = core.set_policy(&client, &policy).unwrap();
            core.confirm_pending_commit(&client, &out.msg_id).unwrap();
            core.policy().unwrap()
        };
        let intent =
            json!({"type": "succession", "old_owner": policy.owner, "new_owner": voter.id()})
                .to_string();
        // No vote yet: no quorum, nothing to tell.
        let seq = queue_commit(&node, &group, &intent);
        let (ran, sent) = run_once(&node, &mut peer, seq, &group, accepted).await;
        assert_eq!(ran, Ok(Ran::Failed("benign".into())));
        assert!(sent.is_empty(), "{sent:?}");
        // The voter's vote makes the quorum: the core is asked, and refuses.
        let now = u64::try_from(node.now_secs()).unwrap();
        let gid16: [u8; 16] = gid.clone().try_into().unwrap();
        let vote = SuccessionVote::sign(&voter, &policy, &gid16, &voter.id(), now, 3600).unwrap();
        let int = |n: u64| i64::try_from(n).unwrap();
        let row = crate::store::succession::VoteRow {
            group_id: group.clone(),
            voter: vote.voter.clone(),
            old_owner: vote.old_owner.clone(),
            new_owner: vote.new_owner.clone(),
            round: int(vote.round),
            seq: int(vote.seq),
            expires_at: int(vote.expires_at),
            vote: vote.to_json(),
            received_at: node.now_secs(),
        };
        node.databases()
            .unwrap()
            .store()
            .transaction(|tx| crate::store::succession::put(tx, &row))
            .unwrap();
        let seq = queue_commit(&node, &group, &intent);
        let (ran, sent) = run_once(&node, &mut peer, seq, &group, accepted).await;
        assert_eq!(ran, Ok(Ran::Failed("not_permitted".into())));
        assert!(sent.is_empty(), "{sent:?}");
        // The votes can't be read: not now, and the row waits.
        super::super::outbox::tests::write(&node, "DROP TABLE succession_votes");
        let seq = queue_commit(&node, &group, &intent);
        let (ran, sent) = run_once(&node, &mut peer, seq, &group, accepted).await;
        assert_eq!(ran, Err(Stop::Transient));
        assert!(sent.is_empty(), "{sent:?}");
        assert_eq!(state(&node, seq), SqlValue::Text("queued".into()));
    }

    /// A peer joins the group's core and is made its owner, with this
    /// instance an admin and a quorum of one: the policy then.
    fn peer_owned<T, M>(node: &Node<T, M>, gid: &[u8]) -> agentconnect_core::GroupPolicy
    where
        T: crate::platform::Transport + 'static,
        M: crate::platform::Timer + 'static,
    {
        use agentconnect_core::group::Client;
        use agentconnect_core::policy::Succession as Quorum;
        use agentconnect_core::{Identity, Invite, MemoryStore, Rng};

        let databases = node.databases().unwrap();
        let client = databases.client().lock().unwrap();
        let rng = Rng::for_test("node-commit-succession-owner");
        let id = Identity::generate(&rng).unwrap();
        let joiner = Client::new(
            MemoryStore::new(),
            Rng::for_test("node-commit-succession-owner-client"),
            id.create_instance(&rng, client.clock()).unwrap(),
            std::sync::Arc::new(agentconnect_core::clock::FakeClock::new(
                std::time::Duration::from_hours(482_136),
            )),
        )
        .unwrap();
        let invite = Invite::create(
            client.rng(),
            client.clock(),
            "relay.example.org",
            std::time::Duration::from_secs(60),
        )
        .unwrap();
        let request = joiner.create_join_request(invite.secret(), "j").unwrap();
        let verified = client
            .verify_join_request(&request, &invite, &request.mailbox_id)
            .unwrap();
        let mut g = client.load_group(gid).unwrap().unwrap();
        let out = g.add_member(&client, &verified, &invite, true).unwrap();
        g.confirm_pending_commit(&client, &out.msg_id).unwrap();
        let mut policy = g.policy().unwrap();
        policy.owner = joiner.instance().identity().to_owned();
        policy.admins = vec![node.me()];
        policy.succession = Some(Quorum { quorum: 1 });
        let out = g.set_policy(&client, &policy).unwrap();
        g.confirm_pending_commit(&client, &out.msg_id).unwrap();
        g.policy().unwrap()
    }

    /// The node stops after the core has merged its succession commit and
    /// before it followed it, and the votes are gone by then (the new round
    /// ends them): the next run finishes it from the journal and tells the
    /// human the voters the commit carried.
    #[tokio::test]
    async fn a_succession_followed_after_a_restart_names_its_voters() {
        let (dir, node, group) = super::super::test_support::node();
        let gid = b64_decode(&group, "group_id").unwrap();
        let policy = peer_owned(&node, &gid);
        let gid16: [u8; 16] = gid.clone().try_into().unwrap();
        let now = u64::try_from(node.now_secs()).unwrap();
        let vote =
            SuccessionVote::sign(&node.identity, &policy, &gid16, &node.me(), now, 3600).unwrap();
        let me = node.me();

        let before = {
            let databases = node.databases().unwrap();
            let client = databases.client().lock().unwrap();
            client.load_group(&gid).unwrap().unwrap().epoch()
        };
        let c = Committer::new(&node);
        let out = c
            .core(&group, |c, g| {
                g.succession_commit(c, std::slice::from_ref(&vote))
            })
            .map_err(Call::core_error)
            .unwrap();
        let key = crate::envelope::journal_key(&node.mailbox(), &out.msg_id);
        let env = pyjson::loads(
            // A whole envelope: a replay drops an entry whose context isn't one.
            json!({"v": 0, "kind": "commit", "sender": node.mailbox(), "msg_id": out.msg_id,
                   "group_id": group, "epoch": before})
            .to_string()
            .as_bytes(),
            4,
        )
        .unwrap();
        c.confirm_pending_commit(&group, &out.msg_id, &key, &env)
            .unwrap();
        assert_eq!(c.journal_confirms(&key), Ok(true));
        let told = "SELECT data FROM events WHERE type = 'owner_succeeded'";
        let events = node
            .databases()
            .unwrap()
            .store()
            .transaction(|tx| tx.query(told, &[]))
            .unwrap();
        assert_eq!(events, Vec::<Vec<SqlValue>>::new());
        let votes = node
            .databases()
            .unwrap()
            .store()
            .transaction(|tx| crate::store::succession::votes(tx, &group))
            .unwrap();
        assert_eq!(votes, []);
        node.stop().await;
        drop(node);

        let clock = Arc::new(FakeClock::new(Duration::from_hours(482_136)));
        let node = open_at(dir.path(), clock, Arc::new(TokioTimer)).unwrap();
        node.replay().await.map_err(|_| "replay").unwrap();
        let events = node
            .databases()
            .unwrap()
            .store()
            .transaction(|tx| tx.query(told, &[]))
            .unwrap();
        let [row] = events.as_slice() else {
            panic!("{events:?}");
        };
        let SqlValue::Text(data) = &row[0] else {
            panic!("{row:?}");
        };
        let data: Value = serde_json::from_str(data).unwrap();
        assert_eq!(data["voters"], json!([me]));
        node.stop().await;
    }

    /// This instance's own vote for itself, stored as one it received.
    pub(super) fn store_own_vote(
        node: &Memory,
        policy: &agentconnect_core::GroupPolicy,
        gid: &[u8],
    ) {
        let gid16: [u8; 16] = gid.try_into().unwrap();
        let now = u64::try_from(node.now_secs()).unwrap();
        let vote =
            SuccessionVote::sign(&node.identity, policy, &gid16, &node.me(), now, 3600).unwrap();
        let int = |n: u64| i64::try_from(n).unwrap();
        let row = crate::store::succession::VoteRow {
            group_id: agentconnect_core::encoding::b64(gid),
            voter: vote.voter.clone(),
            old_owner: vote.old_owner.clone(),
            new_owner: vote.new_owner.clone(),
            round: int(vote.round),
            seq: int(vote.seq),
            expires_at: int(vote.expires_at),
            vote: vote.to_json(),
            received_at: node.now_secs(),
        };
        node.databases()
            .unwrap()
            .store()
            .transaction(|tx| crate::store::succession::put(tx, &row))
            .unwrap();
    }

    /// A client of its own identity; `old`: its leaves list what 0.2.0 lists.
    fn member(name: &str, old: bool) -> agentconnect_core::group::Client<MemoryStore> {
        use agentconnect_core::{Identity, Rng};
        let rng = Rng::for_test(name);
        let clock = Arc::new(FakeClock::new(Duration::from_hours(482_136)));
        let instance = Identity::generate(&rng)
            .unwrap()
            .create_instance(&rng, clock.as_ref())
            .unwrap();
        let mut c = agentconnect_core::group::Client::new(MemoryStore::new(), rng, instance, clock)
            .unwrap();
        if old {
            c.list_as_0_2_0_for_testing();
        }
        c
    }

    /// `joiner`'s Add, built by `by` in `group`: the commit, and the joiner's
    /// group once that is confirmed.
    fn add<S: agentconnect_core::Store>(
        by: &agentconnect_core::group::Client<S>,
        group: &mut agentconnect_core::Group,
        joiner: &agentconnect_core::group::Client<MemoryStore>,
    ) -> (Vec<u8>, agentconnect_core::Group) {
        use agentconnect_core::invite::{Invite, InviteMeta};
        let ttl = Duration::from_secs(60);
        let invite = Invite::create(by.rng(), by.clock(), "relay.example.org", ttl).unwrap();
        let request = joiner.create_join_request(invite.secret(), "j").unwrap();
        let verified = by
            .verify_join_request(&request, &invite, &request.mailbox_id)
            .unwrap();
        let out = group.add_member(by, &verified, &invite, false).unwrap();
        group.confirm_pending_commit(by, &out.msg_id).unwrap();
        let meta = group.meta().unwrap();
        let meta = InviteMeta::expected(invite.secret().id(), &meta.name, &meta.purpose);
        let theirs = joiner
            .join_from_wrapped_welcome(invite.secret(), &meta, out.welcome.as_ref().unwrap())
            .unwrap();
        (out.commit, theirs)
    }

    /// The type of the extension in a commit's `authenticated_data`, which the
    /// relay can read.
    pub(super) fn aad_type(frame: &Value) -> [u8; 2] {
        let ct = frame["env"]["ct"].as_str().unwrap();
        let ct = b64_decode(ct, "ct").unwrap();
        let known = [[0xF0, 0xA4], [0xF0, 0xA6]];
        // MLSMessage: version(2), wire_format(2), group_id<V>(1 + 16),
        // epoch(8), content_type(1), authenticated_data<V>.
        let length = 1 << (ct[30] >> 6);
        let found = ct[30 + length..32 + length].try_into().unwrap();
        assert!(known.contains(&found), "{found:x?}");
        found
    }

    /// A sealed succession loses its epoch to the Add of a member that can't
    /// open the seal: it is built again and goes out readable, and the group's
    /// view names that member.
    #[tokio::test]
    async fn a_succession_built_again_takes_the_form_of_its_new_epoch() {
        use agentconnect_core::policy::{InvitePermission, Succession as Quorum};

        let (_dir, node, group, mut peer) = connected().await;
        let gid = b64_decode(&group, "group_id").unwrap();
        let (owner, m) = (member("seal-owner", false), member("seal-m", false));
        let unsealed_by = || {
            let shown = node.transact(None, |t| {
                Ok(super::super::api::group_info::core_view(t, &group)
                    .ok()
                    .flatten()
                    .map(|v| v.unsealed_by))
            });
            shown
                .unwrap()
                .unwrap()
                .map(|instances| Value::from(&instances))
        };
        assert_eq!(unsealed_by(), None, "succession is off");
        let (policy, mut m_group) = {
            let databases = node.databases().unwrap();
            let client = databases.client().lock().unwrap();
            let mut g = client.load_group(&gid).unwrap().unwrap();
            // The stored group is from an older version.
            let out = g.update(&client).unwrap();
            g.confirm_pending_commit(&client, &out.msg_id).unwrap();
            add(&client, &mut g, &owner);
            let (_, mut m_group) = add(&client, &mut g, &m);
            let mut policy = g.policy().unwrap();
            policy.owner = owner.instance().identity().to_owned();
            policy.admins = vec![node.me()];
            policy.invite = InvitePermission::Members;
            policy.succession = Some(Quorum { quorum: 1 });
            let out = g.set_policy(&client, &policy).unwrap();
            g.confirm_pending_commit(&client, &out.msg_id).unwrap();
            m_group.process(&m, &out.commit).unwrap();
            (g.policy().unwrap(), m_group)
        };
        assert_eq!(unsealed_by(), Some(json!([])));
        let store_epoch = |epoch: u64| {
            let sql = format!("UPDATE groups SET epoch = {epoch}");
            super::super::outbox::tests::write(&node, &sql);
        };
        store_epoch(m_group.epoch());
        store_own_vote(&node, &policy, &gid);
        let intent =
            json!({"type": "succession", "old_owner": policy.owner, "new_owner": node.me()})
                .to_string();
        let seq = queue_commit(&node, &group, &intent);
        let base = node.timer.waiting();
        let sends = std::sync::atomic::AtomicUsize::new(0);
        let old = member("seal-old", true);
        let winner = async {
            waiting_for_the_winner(&node, &group, base).await;
            let (commit, _) = add(&m, &mut m_group, &old);
            Committer::new(&node)
                .core(&group, |c, g| g.process(c, &commit))
                .ok()
                .unwrap();
            store_epoch(m_group.epoch());
            assert_eq!(
                unsealed_by(),
                Some(json!([{
                "instance_id": old.instance().cert().instance_id_hex(),
                "identity": old.instance().identity(),
                }]))
            );
            node.frame_done();
        };
        let ((ran, sent), ()) = tokio::join!(
            run_once(
                &node,
                &mut peer,
                seq,
                &group,
                conflict_then_accepted(&sends)
            ),
            winner
        );
        assert_eq!(ran, Ok(Ran::Done));
        let forms: Vec<_> = sent.iter().map(aad_type).collect();
        assert_eq!(forms, [[0xF0, 0xA6], [0xF0, 0xA4]], "sealed, then readable");
    }

    /// A succession at its quorum, with this instance an admin and a
    /// peer the owner: built from this instance's own vote, stored, sent
    /// and merged, and the row is done; the core then has this instance as
    /// the owner.
    #[tokio::test]
    async fn a_succession_at_its_quorum_is_built_and_sent() {
        let (_dir, node, group, mut peer) = connected().await;
        let gid = b64_decode(&group, "group_id").unwrap();
        let policy = peer_owned(&node, &gid);
        store_own_vote(&node, &policy, &gid);
        let before = epoch(&node, &group);
        let intent =
            json!({"type": "succession", "old_owner": policy.owner, "new_owner": node.me()})
                .to_string();
        let seq = queue_commit(&node, &group, &intent);
        let (ran, sent) = run_once(&node, &mut peer, seq, &group, accepted).await;
        assert_eq!(ran, Ok(Ran::Done), "built, sent, merged and followed");
        assert_eq!(sent.len(), 1, "{sent:?}");
        assert_eq!(
            (&sent[0]["env"]["kind"], &sent[0]["env"]["epoch"]),
            (&json!("commit"), &json!(before))
        );
        assert_eq!(epoch(&node, &group), before + 1, "merged");
        let owner = {
            let databases = node.databases().unwrap();
            let client = databases.client().lock().unwrap();
            client
                .load_group(&gid)
                .unwrap()
                .unwrap()
                .policy()
                .unwrap()
                .owner
        };
        assert_eq!(owner, node.me(), "this instance is the owner now");
    }

    /// A policy change (`policy`, `owner`, `role`, `drop_roles`) is built
    /// by the groups' builder against the policy in force (`_build`,
    /// `build_policy_commit`), the core sets it, and it is stored, sent,
    /// merged and followed like any own commit.
    #[tokio::test]
    async fn a_policy_change_is_built_sent_merged_and_followed() {
        let (_dir, node, group, mut peer) = connected().await;
        let before = epoch(&node, &group);
        let seq = queue_commit(
            &node,
            &group,
            r#"{"type": "policy", "changes": {"floor": "moderated"}}"#,
        );
        let (ran, sent) = run_once(&node, &mut peer, seq, &group, accepted).await;
        assert_eq!(ran, Ok(Ran::Done), "followed to its end");
        assert_eq!(sent.len(), 1, "{sent:?}");
        assert_eq!(sent[0]["env"]["kind"], "commit");
        assert_eq!(epoch(&node, &group), before + 1, "merged in the core");
        let floor = {
            let databases = node.databases().unwrap();
            let client = databases.client().lock().unwrap();
            let gid = b64_decode(&group, "group_id").unwrap();
            client
                .load_group(&gid)
                .unwrap()
                .unwrap()
                .policy()
                .unwrap()
                .floor
        };
        assert_eq!(floor, agentconnect_core::policy::Floor::Moderated);
    }

    /// A policy change that isn't one any more (the policy already says so)
    /// ends its row as benign, nothing sent; one the groups' builder
    /// refuses (an owner who isn't a member) ends it not built.
    #[tokio::test]
    async fn a_policy_change_with_nothing_to_change_or_refused_isnt_built() {
        let (_dir, node, group, mut peer) = connected().await;
        let before = epoch(&node, &group);
        for (intent, code) in [
            (
                r#"{"type": "policy", "changes": {}}"#,
                crate::commit::BENIGN,
            ),
            (
                r#"{"type": "owner", "identity": "ac:v0:nobody", "keep_admin": false}"#,
                "not_built",
            ),
            // The owner's role changes only with a transfer.
            (
                r#"{"type": "role", "identity": "OWNER", "role": "admin"}"#,
                "not_built",
            ),
            // No admin among those named: nothing to drop.
            (
                r#"{"type": "drop_roles", "identities": ["ac:v0:gone"]}"#,
                crate::commit::BENIGN,
            ),
        ] {
            let intent = intent.replace("OWNER", &node.me());
            let intent = intent.as_str();
            let seq = queue_commit(&node, &group, intent);
            let (ran, sent) = run_once(&node, &mut peer, seq, &group, accepted).await;
            assert_eq!(ran, Ok(Ran::Failed(code.into())), "{intent}");
            assert!(sent.is_empty(), "{intent}");
        }
        assert_eq!(epoch(&node, &group), before, "nothing committed");
    }

    /// A peer joins the group in the core alone, which the store hasn't
    /// recorded yet, and `change` sets the policy; the peer's identity.
    fn with_peer(
        node: &Memory,
        group: &str,
        change: impl FnOnce(&mut agentconnect_core::GroupPolicy, String),
    ) -> String {
        use agentconnect_core::group::Client;
        use agentconnect_core::{Identity, Invite, MemoryStore, Rng};

        let gid = b64_decode(group, "group_id").unwrap();
        let databases = node.databases().unwrap();
        let client = databases.client().lock().unwrap();
        let rng = Rng::for_test("node-commit-policy-owner");
        let id = Identity::generate(&rng).unwrap();
        let joiner = Client::new(
            MemoryStore::new(),
            Rng::for_test("node-commit-policy-owner-client"),
            id.create_instance(&rng, client.clock()).unwrap(),
            std::sync::Arc::new(agentconnect_core::clock::FakeClock::new(
                std::time::Duration::from_hours(482_136),
            )),
        )
        .unwrap();
        let invite = Invite::create(
            client.rng(),
            client.clock(),
            "relay.example.org",
            std::time::Duration::from_secs(60),
        )
        .unwrap();
        let request = joiner.create_join_request(invite.secret(), "j").unwrap();
        let verified = client
            .verify_join_request(&request, &invite, &request.mailbox_id)
            .unwrap();
        let mut g = client.load_group(&gid).unwrap().unwrap();
        let out = g.add_member(&client, &verified, &invite, true).unwrap();
        g.confirm_pending_commit(&client, &out.msg_id).unwrap();
        let peer = joiner.instance().identity().to_owned();
        let mut policy = g.policy().unwrap();
        change(&mut policy, peer.clone());
        let out = g.set_policy(&client, &policy).unwrap();
        g.confirm_pending_commit(&client, &out.msg_id).unwrap();
        peer
    }

    /// An admin that departed is back in the core, and the store hasn't
    /// recorded that commit yet: its `drop_roles`, built in between, drops
    /// the role all the same. Regression: the build saw it present and not
    /// returned, so it had nothing to drop and ended, and what follows the
    /// commit queued no other, as this one was still queued.
    #[tokio::test]
    async fn a_departed_admin_the_store_doesnt_show_back_yet_loses_the_role() {
        let (_dir, node, group, mut peer) = connected().await;
        let back = with_peer(&node, &group, |policy, peer| policy.admins = vec![peer]);
        let admins = || {
            let gid = b64_decode(&group, "group_id").unwrap();
            let databases = node.databases().unwrap();
            let client = databases.client().lock().unwrap();
            let g = client.load_group(&gid).unwrap().unwrap();
            g.policy().unwrap().admins
        };
        assert_eq!(admins(), std::slice::from_ref(&back));
        node.stored(|tx| {
            let departed = serde_json::json!({ &back: 0 }).to_string();
            store::kv::set(tx, &format!("departed_roles/{group}"), &departed)
        })
        .unwrap();
        let intent = serde_json::json!({"type": "drop_roles", "identities": [back]});
        let seq = queue_commit(&node, &group, &intent.to_string());
        let (ran, sent) = run_once(&node, &mut peer, seq, &group, accepted).await;
        assert_eq!(ran, Ok(Ran::Done));
        assert_eq!(sent.len(), 1, "{sent:?}");
        assert_eq!(admins(), [] as [String; 0]);
    }

    /// A policy change by a member who may not make it (a peer owns the
    /// group and this instance is no admin): the core refuses it, and its
    /// row ends refused (`not_permitted`), nothing sent or committed.
    #[tokio::test]
    async fn a_policy_change_this_member_may_not_make_is_refused() {
        let (_dir, node, group, mut peer) = connected().await;
        with_peer(&node, &group, |policy, peer| {
            policy.owner = peer;
            policy.admins = Vec::new();
        });
        let before = epoch(&node, &group);
        let seq = queue_commit(
            &node,
            &group,
            r#"{"type": "policy", "changes": {"floor": "moderated"}}"#,
        );
        let (ran, sent) = run_once(&node, &mut peer, seq, &group, accepted).await;
        assert_eq!(ran, Ok(Ran::Failed("not_permitted".into())));
        assert!(sent.is_empty(), "{sent:?}");
        assert_eq!(epoch(&node, &group), before, "nothing committed");
        assert!(!Committer::new(&node).has_pending_commit(&group).unwrap());
    }

    /// A policy build whose store read fails (the departed roles a
    /// `drop_roles` reads, its table away) waits, uncounted, with nothing
    /// sent; once the store answers it is built.
    #[tokio::test]
    async fn a_policy_build_whose_store_read_fails_waits() {
        let (_dir, node, group, mut peer) = connected().await;
        let intent = r#"{"type": "drop_roles", "identities": ["ac:v0:gone"]}"#;
        let seq = queue_commit(&node, &group, intent);
        let rename = |from: &str, to: &str| {
            node.databases()
                .unwrap()
                .store()
                .transaction(|tx| tx.execute(&format!("ALTER TABLE {from} RENAME TO {to}"), &[]))
                .unwrap();
        };
        rename("kv", "kv_away");
        for _ in 0..2 * crate::outbox::MAX_COMMIT_ATTEMPTS {
            let (ran, sent) = run_once(&node, &mut peer, seq, &group, accepted).await;
            assert_eq!(ran, Err(Stop::Transient));
            assert!(sent.is_empty(), "{sent:?}");
        }
        rename("kv_away", "kv");
        let (ran, _) = run_once(&node, &mut peer, seq, &group, accepted).await;
        assert_eq!(
            ran,
            Ok(Ran::Failed(crate::commit::BENIGN.into())),
            "no admin to drop"
        );
    }

    /// A `drop_roles` whose departed-roles record can't be read ends not
    /// built at once, as the Python's fails it, rather than wait for ever:
    /// the commit queued behind it in the group's lane goes out.
    #[tokio::test]
    async fn a_drop_roles_over_a_corrupt_record_ends_and_frees_its_lane() {
        let (_dir, node, group, mut peer) = connected().await;
        node.databases()
            .unwrap()
            .store()
            .transaction(|tx| {
                tx.execute(
                    "INSERT INTO kv (key, value) VALUES (?, '{')",
                    &[SqlValue::Text(format!("departed_roles/{group}"))],
                )
            })
            .unwrap();
        let drop = queue_commit(
            &node,
            &group,
            r#"{"type": "drop_roles", "identities": ["ac:v0:gone"]}"#,
        );
        let update = queue_commit(&node, &group, r#"{"type": "update"}"#);
        let (ran, sent) = run_once(&node, &mut peer, drop, &group, accepted).await;
        assert_eq!(ran, Ok(Ran::Failed("not_built".into())));
        assert!(sent.is_empty(), "{sent:?}");
        let (ran, sent) = run_once(&node, &mut peer, update, &group, accepted).await;
        assert_eq!(ran, Ok(Ran::Done), "the lane goes on");
        assert_eq!(sent.len(), 1, "{sent:?}");
    }

    /// The reads a policy build makes come from the core and the store, in
    /// the build's transaction: this identity, the stored group, the policy
    /// in force, the present identities (sorted, once each) and the
    /// members. A build queues no commit.
    #[tokio::test]
    async fn a_policy_builds_reads_come_from_the_core_and_the_store() {
        use crate::groups::PolicyHost as _;
        use crate::resync::lost::WayBack;
        let (_dir, node, group, _peer) = connected().await;
        let committer = Committer::new(&node);
        node.transact(None, |t| {
            let reads = PolicyReads {
                committer: &committer,
                t,
                me: node.me(),
                cause: std::cell::RefCell::new(None),
                epoch: std::cell::Cell::new(None),
            };
            assert_eq!(reads.me(), node.me());
            let row = reads.group(&group).unwrap().expect("the group is stored");
            assert_eq!(row.group_id, group);
            assert!(reads.group("AAAAAAAAAAAAAAAAAAAAAA").unwrap().is_none());
            assert!(!reads.is_unconfirmed(&group).unwrap());
            assert_eq!(reads.way_back(&group).unwrap(), WayBack::Off);
            let policy = reads.policy(&group).unwrap();
            let in_core = reads.core(&group, |_, g| g.policy()?.to_json()).unwrap();
            assert_eq!(policy, pyjson::loads(&in_core, crate::limits::MAX_DEPTH).unwrap());
            let identities = reads.identities(&group).unwrap();
            let mut sorted = identities.clone();
            sorted.sort();
            sorted.dedup();
            assert_eq!(identities, sorted, "sorted, once each");
            assert!(identities.iter().any(|i| i.as_str() == node.me()), "{identities:?}");
            let members: Vec<_> = reads
                .members(&group)
                .unwrap()
                .into_iter()
                .map(|m| m.identity)
                .collect();
            assert!(members.iter().any(|i| i.as_str() == node.me()), "{members:?}");
            assert_eq!(reads.kv("no-such-key").unwrap(), None);
            let queued = reads.enqueue_commit(&group, &Json::Object(vec![]));
            assert!(
                matches!(&queued, Err(GroupError::Corrupt(why)) if why.contains("queues no commit")),
                "{queued:?}"
            );
            assert!(reads.cause.borrow().is_none(), "nothing failed");
            Ok(())
        })
        .unwrap();
    }

    /// A read of a policy build that fails keeps what failed, as it came
    /// and the first one only: the build's answer follows the core's call
    /// or the store's failure, never a text.
    #[tokio::test]
    async fn a_failed_read_of_a_policy_build_keeps_the_first_cause() {
        use crate::groups::PolicyHost as _;
        let (_dir, node, group, _peer) = connected().await;
        let committer = Committer::new(&node);
        node.transact(None, |t| {
            let reads = PolicyReads {
                committer: &committer,
                t,
                me: node.me(),
                cause: std::cell::RefCell::new(None),
                epoch: std::cell::Cell::new(None),
            };
            assert!(matches!(
                reads.policy("not b64!"),
                Err(GroupError::Failed(_))
            ));
            assert!(matches!(
                reads.policy("AAAAAAAAAAAAAAAAAAAAAA"),
                Err(GroupError::Failed(_))
            ));
            assert!(
                matches!(reads.cause.take(), Some(Cause::Core(Call::BadId))),
                "the first failure stays"
            );
            assert!(matches!(
                reads.identities("AAAAAAAAAAAAAAAAAAAAAA"),
                Err(GroupError::Failed(_))
            ));
            assert!(
                matches!(reads.cause.take(), Some(Cause::Core(Call::NoGroup))),
                "a group the core doesn't have"
            );
            Ok(())
        })
        .unwrap();
        // A group the store has and the core hasn't is not built, whatever
        // the intent says.
        node.databases()
            .unwrap()
            .store()
            .transaction(|tx| {
                tx.execute(
                    "UPDATE groups SET group_id = ? WHERE group_id = ?",
                    &[
                        SqlValue::Text("AAAAAAAAAAAAAAAAAAAAAA".into()),
                        SqlValue::Text(group.clone()),
                    ],
                )
            })
            .unwrap();
        let intent = pyjson::loads(
            br#"{"type": "policy", "changes": {"floor": "moderated"}}"#,
            16,
        )
        .unwrap();
        let planned = committer.build_policy("AAAAAAAAAAAAAAAAAAAAAA", &intent);
        assert_eq!(planned.err(), Some(NotBuilt::Other));
    }

    /// A route checks a policy change with the core before it queues it: the
    /// core's refusal comes back with its kind and its message, for a text
    /// that isn't a policy, a group id that isn't one and a group the core
    /// doesn't have; a change the core would make passes.
    #[tokio::test]
    async fn a_policy_change_is_checked_with_the_core_before_it_is_queued() {
        use crate::groups::PolicyHost as _;
        let (_dir, node, group, _peer) = connected().await;
        let committer = Committer::new(&node);
        node.transact(None, |t| {
            let reads = PolicyReads {
                committer: &committer,
                t,
                me: node.me(),
                cause: std::cell::RefCell::new(None),
                epoch: std::cell::Cell::new(None),
            };
            let mut policy = reads.core(&group, |_, g| g.policy()).unwrap();
            policy.floor = agentconnect_core::policy::Floor::Moderated;
            let text = policy.to_json().unwrap();
            assert_eq!(reads.check_policy_change(&group, &text), Ok(()));

            let broken = agentconnect_core::GroupPolicy::from_json(b"{").unwrap_err();
            let refused = reads.check_policy_change(&group, b"{").unwrap_err();
            assert_eq!(refused.kind, broken.kind().as_str());
            assert_eq!(refused.message, broken.to_string());

            let bad_id = b64_decode("not b64!", "group_id").unwrap_err();
            let refused = reads.check_policy_change("not b64!", &text).unwrap_err();
            assert_eq!(refused.kind, bad_id.kind().as_str());

            let unknown = agentconnect_core::Error::Malformed("unknown group id");
            let refused = reads
                .check_policy_change("AAAAAAAAAAAAAAAAAAAAAA", &text)
                .unwrap_err();
            assert_eq!(refused.kind, unknown.kind().as_str());
            assert_eq!(refused.message, unknown.to_string());
            Ok(())
        })
        .unwrap();
    }

    /// How the groups' builder's answer ends a policy commit's row, as
    /// `_build_commit` takes it: a change the policy already has is benign,
    /// one this member may not make refused, any other refusal or a row
    /// that isn't the store's shape not built, the core's failure that may
    /// pass tried again, counted, and this runtime's own store's, uncounted.
    #[test]
    fn a_policy_builders_answers_end_its_row_as_the_pythons_do() {
        use crate::errors::ApiError;
        use crate::groups::{GroupError, UNCHANGED};
        let refused = |code: &str| GroupError::Refused(ApiError::new(400, code, "x"));
        assert_eq!(policy_not_built(refused(UNCHANGED)), NotBuilt::Benign);
        assert_eq!(
            policy_not_built(refused("not_permitted")),
            NotBuilt::Refused
        );
        assert_eq!(policy_not_built(refused("bad_request")), NotBuilt::Other);
        assert_eq!(
            policy_not_built(GroupError::Corrupt("policy".into())),
            NotBuilt::Other
        );
        // A failure no read caused is the builder's own and would repeat.
        assert_eq!(
            policy_not_built(GroupError::Failed("x".into())),
            NotBuilt::Other
        );
        assert_eq!(policy_not_built(GroupError::Locked), NotBuilt::Other);
        // A read's failure, by its kind: the core's as any build's
        // (`not_built`), and the store's: a row it can't read or a broken
        // lock order not built, anything else uncounted.
        assert_eq!(
            store_not_built(&StorageError::Backend("disk".into())),
            NotBuilt::Retry(Stop::Transient)
        );
        assert_eq!(
            store_not_built(&StorageError::Corrupt("policy".into())),
            NotBuilt::Other
        );
        assert_eq!(
            store_not_built(&StorageError::LockOrder("x".into())),
            NotBuilt::Other
        );
    }

    /// An approved join's Add is built by the joins' builder: an Add whose
    /// approval is gone isn't built (`gone`, not built); a failure the
    /// builder reports as it is runs the row again, counted.
    #[test]
    fn a_joins_add_is_the_joins_builders() {
        let (_dir, node, group) = crate::node::test_support::node();
        let c = Committer::new(&node);
        let gone = pyjson::loads(br#"{"type": "add", "request_id": "gone"}"#, 4).unwrap();
        assert!(matches!(c.build(&group, &gone), Err(NotBuilt::Other)));
        // A failure reported as it is, a port the node doesn't serve yet
        // included, runs the row again, counted toward its tries: the
        // commit runner ends it, not built, once they run out.
        for why in ["not_ported: a port", "keystore"] {
            assert!(matches!(
                add_not_built(&AddError::Failed(why.into())),
                NotBuilt::Transient
            ));
        }
        assert!(matches!(
            add_not_built(&AddError::Corrupt("x".into())),
            NotBuilt::Other
        ));
        // A locked keystore waits for its unlock at the end of the queue,
        // uncounted.
        assert_eq!(add_not_built(&AddError::Locked), NotBuilt::Requeue);
    }

    /// An approved knock's Add is built by the knock service's builder: one
    /// for a group id that isn't one, or for a knock that is no longer
    /// waiting (`gone`), isn't built.
    #[test]
    fn a_knocks_add_is_the_knock_services() {
        let (_dir, node, group) = crate::node::test_support::node();
        let c = Committer::new(&node);
        let add = pyjson::loads(br#"{"type": "knock_add", "request_id": "gone"}"#, 4).unwrap();
        assert!(matches!(c.build("not base64!", &add), Err(NotBuilt::Other)));
        assert!(matches!(c.build(&group, &add), Err(NotBuilt::Other)));
    }

    /// The relay delivers a frame the inbound worker hasn't handled.
    async fn delivered(node: &Memory, peer: &Peer) {
        let (before, _) = node.frames_counted();
        say(peer, &json!({"t": "deliver", "env": {}}));
        while node.frames_counted().0 == before {
            tokio::task::yield_now().await;
        }
    }

    /// An own commit's confirmation waits until every frame queued before
    /// it was handled, however it ended (`_await_earlier_frames`), and no
    /// longer than `CONFIRM_WAIT_SECS`: then the row runs again later.
    #[tokio::test]
    async fn a_confirmation_waits_for_the_frames_before_it_and_no_longer() {
        let (_dir, node, group, peer) = connected().await;
        let c = Committer::new(&node);
        let (mark, done) = node.frames_counted();
        assert_eq!(mark, done);
        assert_eq!(c.await_earlier_frames(&group).await, Ok(()), "none waiting");
        delivered(&node, &peer).await;
        let base = node.timer.waiting();
        // `join!` polls the wait first: its deadline is set before this runs.
        let handled = async {
            assert!(node.timer.waiting() > base, "waiting");
            node.frame_done();
        };
        let (waited, ()) = tokio::join!(c.await_earlier_frames(&group), handled);
        assert_eq!(waited, Ok(()));
        // Owed and never handled: still waiting a second before the
        // deadline, given up at it.
        delivered(&node, &peer).await;
        let base = node.timer.waiting();
        let finished = std::sync::atomic::AtomicBool::new(false);
        let wait = async {
            let waited = c.await_earlier_frames(&group).await;
            finished.store(true, std::sync::atomic::Ordering::SeqCst);
            waited
        };
        let never = async {
            assert!(node.timer.waiting() > base, "waiting");
            node.timer
                .advance(Duration::from_secs_f64(CONFIRM_WAIT_SECS - 1.0));
            for _ in 0..16 {
                tokio::task::yield_now().await;
            }
            assert!(
                !finished.load(std::sync::atomic::Ordering::SeqCst),
                "still waiting"
            );
            node.timer.advance(Duration::from_secs(1));
        };
        let (waited, ()) = tokio::join!(wait, never);
        assert_eq!(waited, Err(Stop::Transient), "a frame still owed");
    }

    /// The store's part, one transaction each: a join's approval, its
    /// invite's expiry, the decision and the joiner's name, and the invite's
    /// consumption queued with the row's payload in one transaction as the
    /// Python queues it. An id the random source couldn't give is never
    /// queued. What other ports own waits for them.
    #[tokio::test]
    async fn the_host_methods_answer_or_wait_for_their_ports() {
        let (_dir, node, group, _peer) = connected().await;
        let c = Committer::new(&node);
        node.databases()
            .unwrap()
            .store()
            .transaction(|tx| {
                invites::add_invite(
                    tx,
                    &invites::NewInvite {
                        invite_id: "inv",
                        group_id: &group,
                        expires_at: 99,
                        max_uses: 1,
                        status: "open",
                        replica: false,
                        instance: None,
                        pinned_only: false,
                        no_fallback: false,
                        or_introduced: false,
                    },
                    0,
                )?;
                invites::add_approval(
                    tx,
                    &invites::NewApproval {
                        request_id: "req",
                        invite_id: "inv",
                        group_id: &group,
                        request: "r",
                        identity: "ac:v0:joiner",
                        display_name: "Joiner",
                        mailbox_id: "mbox-joiner",
                        received_at: 0,
                        kp_ref: None,
                        instance_id: None,
                    },
                )
                .map(drop)
            })
            .unwrap();
        let approval = c.approval("req").unwrap().unwrap();
        assert_eq!(approval.invite_id, "inv");
        assert_eq!(c.invite_expires_at("inv"), Ok(Some(99)));
        assert_eq!(c.invite_expires_at("none"), Ok(None));
        c.set_approval_status("req", "approved").unwrap();
        assert_eq!(c.approval("req").unwrap().unwrap().status, "approved");
        c.set_display_name(&group, "ac:v0:joiner", "Joiner")
            .unwrap();
        assert_eq!(c.inbox_state("mbox-x", "m"), Ok(None));
        c.kv_set("k", "v").unwrap();
        assert_eq!(c.kv_get("k"), Ok(Some("v".into())));
        let seq = queue_commit(&node, &group, r#"{"type": "add", "request_id": "req"}"#);
        let payload =
            pyjson::loads(br#"{"intent": {"type": "add"}, "consume_queued": true}"#, 8).unwrap();
        let id = c.msg_id_or_flag(Some("consume-1".into()));
        c.queue_consume("inv", &id, seq, &payload).unwrap();
        let frames = query(
            &node,
            "SELECT kind, group_id IS NULL, payload FROM outbox WHERE kind = 'frame'",
        );
        assert_eq!(
            frames,
            [vec![
                SqlValue::Text("frame".into()),
                SqlValue::Integer(1),
                SqlValue::Text(
                    r#"{"frame": {"t": "invite.consume", "invite_id": "inv", "msg_id": "consume-1"}, "msg_id": "consume-1"}"#.into()
                ),
            ]]
        );
        assert_eq!(
            query(
                &node,
                &format!(
                    "SELECT json_extract(payload, '$.consume_queued') FROM outbox WHERE seq = {seq}"
                )
            ),
            [vec![SqlValue::Integer(1)]]
        );
        // The random source failed: nothing is queued under an empty id.
        let flagged = Committer::new(&node);
        assert_eq!(flagged.msg_id_or_flag(None), "");
        assert_eq!(
            flagged.queue_consume("inv", "", seq, &payload),
            Err(Stop::Transient)
        );
        assert_eq!(
            query(&node, "SELECT COUNT(*) FROM outbox WHERE kind = 'frame'"),
            [vec![SqlValue::Integer(1)]]
        );
        assert_eq!(c.new_msg_id().len(), 22, "16 bytes, base64url");
        c.wake_outbox();
    }

    /// What other ports own waits for them; the core's reads answer for a
    /// group with nothing pending, and one it doesn't hold.
    #[tokio::test]
    async fn what_other_ports_own_waits_for_them() {
        let (_dir, node, group, _peer) = connected().await;
        let c = Committer::new(&node);
        assert!(!c.drained(), "the relay's drain not handled");
        let seq = queue_commit(&node, &group, r#"{"type": "update"}"#);
        let approval = invites::Approval {
            request_id: "req".into(),
            invite_id: "inv".into(),
            group_id: group.clone(),
            request: String::new(),
            identity: "ac:v0:joiner".into(),
            display_name: "Joiner".into(),
            mailbox_id: "mbox-joiner".into(),
            received_at: 0,
            status: "approving".into(),
            instance_id: None,
        };
        let row_group = store_group(&node, &group);
        let intent = Json::Null;
        // The knock service's: a knock it doesn't hold has nothing to fail,
        // and nothing to welcome.
        assert_eq!(c.knock_add_failed("req", "x"), Ok(()));
        assert_eq!(
            c.knock_after_add(seq, &row_group, &intent, &intent).await,
            Ok(())
        );
        // A human's approval (no rule connection) stands.
        assert_eq!(c.join_withdrawn(&group, &approval), Ok(false));
        // Nothing pending: nothing to discard, and nothing merged.
        c.discard_pending_commit(&group);
        assert_eq!(c.own_commit_merged(&group, b"x"), Ok(false));
        assert_eq!(
            c.has_pending_commit("AAAAAAAAAAAAAAAAAAAAAA"),
            Err(CoreError::Other("unknown_group".into()))
        );
        c.emit(&group, "commit_test", Json::Object(Vec::new()))
            .await
            .unwrap();
    }

    /// The group's out-of-sync reason and its `out_of_sync` events' data.
    fn out_of_sync(node: &Memory, group: &str) -> (SqlValue, Vec<Vec<SqlValue>>) {
        let reason = query(
            node,
            &format!("SELECT out_of_sync_reason FROM groups WHERE group_id = '{group}'"),
        )
        .remove(0)
        .remove(0);
        let events = query(
            node,
            "SELECT data FROM events WHERE type = 'out_of_sync' ORDER BY seq",
        );
        (reason, events)
    }

    /// The commit host marks a group out of sync, and acts on a group's
    /// refusal, as the outbox's other hosts do: a refused send with
    /// `unknown_group` leaves the group out of sync, and any other code
    /// leaves it as it is.
    #[tokio::test]
    async fn a_lost_commit_or_a_refused_group_marks_the_group() {
        let (_dir, node, group, _peer) = connected().await;
        let c = Committer::new(&node);
        assert_eq!(c.on_group_refused(&group, "forbidden").await, Ok(()));
        assert_eq!(out_of_sync(&node, &group), (SqlValue::Null, Vec::new()));
        assert_eq!(c.on_group_refused(&group, "unknown_group").await, Ok(()));
        assert_eq!(
            out_of_sync(&node, &group),
            (
                SqlValue::Text("unknown_group".into()),
                vec![vec![SqlValue::Text(
                    r#"{"reason": "unknown_group"}"#.into()
                )]]
            )
        );

        let (_dir, node, group, _peer) = connected().await;
        let c = Committer::new(&node);
        let cause = format!("out_of_sync/{group}/own_commit_lost/1");
        assert_eq!(
            c.mark_out_of_sync(&group, "own_commit_lost", &cause).await,
            Ok(())
        );
        assert_eq!(
            out_of_sync(&node, &group),
            (
                SqlValue::Text("own_commit_lost".into()),
                vec![vec![SqlValue::Text(
                    r#"{"reason": "own_commit_lost"}"#.into()
                )]]
            )
        );
        assert!(store_group(&node, &group).out_of_sync);
    }

    fn store_group(node: &Memory, group: &str) -> GroupRow {
        node.databases()
            .unwrap()
            .store()
            .transaction(|tx| store::groups::get(tx, group))
            .unwrap()
            .unwrap()
    }

    /// The cadence Update's commit runs in its own row through the commit
    /// host, and its caller keeps that row by how it ended: here, nothing
    /// left to commit, so `failed`. No SAS run is under way, so nothing
    /// defers it.
    #[tokio::test]
    async fn the_cadence_updates_commit_runs_through_the_commit_host() {
        use crate::send::AppHost as _;
        let (_dir, node, group, _peer) = connected().await;
        let seq = queue_commit(&node, &group, r#"{"type": "proposals"}"#);
        let (row, g) = row_and_group(&node, seq, &group);
        let app = super::super::outbox::App::new(&node);
        assert_eq!(app.run_commit(&row, &g).await, Ok("failed".into()));
        assert!(!app.sas_defer(&group), "no SAS run under way");
        assert_eq!(app.run_commit(&row, &g).await, Ok("failed".into()));
    }

    /// Each commit the core builds by itself is built, or refused by the
    /// core's own kind, never retried; an intent's fields that aren't text
    /// read as none.
    #[tokio::test]
    async fn every_commit_the_core_builds_is_built_or_refused_by_its_kind() {
        let (_dir, node, group, _peer) = connected().await;
        let c = Committer::new(&node);
        let own = format!("{:016x}", node.instance().instance_id());
        for (i, intent) in [
            r#"{"type": "update"}"#.to_owned(),
            r#"{"type": "remove", "identity": "ac:v0:nobody"}"#.to_owned(),
            format!(r#"{{"type": "remove_instances", "instances": ["{own}"]}}"#),
            r#"{"type": "remove_instances", "instances": [7]}"#.to_owned(),
            r#"{"type": "remove_instances"}"#.to_owned(),
            r#"{"type": "withdraw_votes"}"#.to_owned(),
            r#"{"type": "present"}"#.to_owned(),
            r#"{"type": 5}"#.to_owned(),
        ]
        .iter()
        .enumerate()
        {
            let built = c.build(&group, &pyjson::loads(intent.as_bytes(), 8).unwrap());
            // By its place in the list: an intent may hold an instance id.
            assert!(!matches!(built, Err(NotBuilt::Retry(_))), "intent {i}");
            c.discard_pending_commit(&group);
        }
        assert_eq!(c.now(), node.now_secs());
    }

    /// A panic in the core is caught and may pass, as the Python's
    /// `CoreError`; so does a node that stopped. A failure that fails is
    /// the row's.
    #[tokio::test]
    async fn a_panic_in_the_core_or_a_stopped_node_may_pass() {
        let (_dir, node, group, _peer) = connected().await;
        let c = Committer::new(&node);
        let panicked = c.core(&group, |_, _| -> agentconnect_core::Result<()> {
            panic!("in the core")
        });
        assert!(matches!(panicked, Err(Call::Panicked)));
        let failed = crate::inbound::Failure {
            kind: Kind::Fails,
            group_id: None,
            reason: "lock_order".into(),
        };
        assert_eq!(stop_of(failed), Stop::Error("lock_order".into()));
        let env = pyjson::loads(
            br#"{"sender": "mbox-x", "msg_id": "m", "group_id": "g"}"#,
            4,
        )
        .unwrap();
        assert_eq!(c.settle_recorded(&env).await, Ok(()));
        node.stop().await;
        let update = pyjson::loads(br#"{"type": "update"}"#, 4).unwrap();
        assert_eq!(
            c.build(&group, &update),
            Err(NotBuilt::Retry(Stop::Transient))
        );
        assert_eq!(c.journal_confirms("k"), Err(CoreError::Transient));
    }

    /// A stored value as JSON.
    fn cell(v: &SqlValue) -> Value {
        match v {
            SqlValue::Null => Value::Null,
            SqlValue::Integer(n) => json!(n),
            SqlValue::Text(t) => json!(t),
            other => panic!("{other:?}"),
        }
    }

    /// The rows `sql` reads, as JSON.
    fn rows(node: &crate::node::test_support::Native, sql: &str) -> Value {
        Value::Array(
            crate::node::test_support::query(node, sql)
                .iter()
                .map(|r| Value::Array(r.iter().map(cell).collect()))
                .collect(),
        )
    }

    /// Run a vector's seed statements, their parameters bound as the
    /// Python's `sqlite3` binds them.
    fn seeded(node: &crate::node::test_support::Native, seed: &Value) {
        for statement in seed.as_array().unwrap() {
            let params: Vec<SqlValue> = statement[1]
                .as_array()
                .unwrap()
                .iter()
                .map(|v| match v {
                    Value::Null => SqlValue::Null,
                    Value::Number(n) => SqlValue::Integer(n.as_i64().unwrap()),
                    Value::String(s) => SqlValue::Text(s.clone()),
                    other => panic!("{other}"),
                })
                .collect();
            node.databases()
                .unwrap()
                .store()
                .transaction(|tx| tx.execute(statement[0].as_str().unwrap(), &params))
                .unwrap();
        }
    }

    /// Contract vector `testdata/runtime-join-add-hooks.json`: what follows
    /// the relay's acceptance of an approved join's Add on the node, as the
    /// Python's `_join_withdrawn`, `_undo_join` and `_welcome_failed` decide
    /// and record it over the same seeded data directory: whether the join
    /// is withdrawn, then the approval, the connection and the commits
    /// queued after the removal or the failed Welcome.
    #[test]
    fn the_join_add_hooks_do_what_the_python_does() {
        use crate::node::test_support::node_on;

        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../testdata/runtime-join-add-hooks.json");
        let vectors: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
        for (i, case) in vectors["cases"].as_array().unwrap().iter().enumerate() {
            let now = case["now"].as_u64().unwrap();
            let clock = std::sync::Arc::new(agentconnect_core::clock::FakeClock::new(
                Duration::from_secs(now),
            ));
            let (_dir, node, group) =
                node_on(clock, std::sync::Arc::new(crate::platform::TokioTimer));
            seeded(&node, &case["seed_sql"]);
            if case["rules_active"] == true {
                node.set_isolation(crate::node::api::Isolation {
                    rules_active: true,
                    serves_restricted: false,
                })
                .unwrap();
            }
            let c = Committer::new(&node);
            let approval = c.approval("req-1").unwrap().unwrap();
            let row_group = node
                .databases()
                .unwrap()
                .store()
                .transaction(|tx| store::groups::get(tx, &group))
                .unwrap()
                .unwrap();
            let intent = Json::Null;
            let withdrawn = c.join_withdrawn(&group, &approval).unwrap();
            assert_eq!(json!(withdrawn), case["withdrawn"], "case {i}");
            if withdrawn {
                c.undo_join(7, &row_group, &intent, &approval).unwrap();
            } else {
                c.welcome_failed(7, &row_group, &intent, &approval).unwrap();
            }
            let after = &case["after"];
            assert_eq!(
                rows(
                    &node,
                    "SELECT status FROM approvals WHERE request_id = 'req-1'"
                ),
                after["approval"],
                "case {i}: the approval"
            );
            assert_eq!(
                rows(
                    &node,
                    &format!(
                        "SELECT request_id, ended_at, ending FROM auto_connections \
                         WHERE group_id = '{group}' ORDER BY identity"
                    )
                ),
                after["connection"],
                "case {i}: the connection"
            );
            let commits: Vec<Value> = crate::node::test_support::query(
                &node,
                &format!(
                    "SELECT payload FROM outbox WHERE kind = 'commit' AND group_id = '{group}' \
                     ORDER BY seq"
                ),
            )
            .iter()
            .map(|r| {
                let mut row: Value = serde_json::from_str(cell(&r[0]).as_str().unwrap()).unwrap();
                // The mark the Python runtime doesn't set: it only adds to
                // what the human hears of a removal that fails.
                row.as_object_mut().unwrap().remove(UNDOES_JOIN);
                row
            })
            .collect();
            assert_eq!(
                Value::Array(commits),
                after["commits"],
                "case {i}: the commits"
            );
        }
    }

    /// The store fails once as the end of a row is told: the row is as
    /// before, and its next run ends it and tells whoever waits, once.
    #[tokio::test]
    async fn a_row_doesnt_end_without_being_told() {
        for (kind, told) in [
            ("commit", &["commit_failed", "removal_failed"][..]),
            ("app", &["send_failed"][..]),
        ] {
            for fails_at in told {
                let (_dir, node, group, mut peer) = connected().await;
                let other = super::super::group_timer::tests::core_peer(&node, &group);
                let seq = if kind == "commit" {
                    let intent = json!({"type": "remove", "identity": other}).to_string();
                    queue_commit(&node, &group, &intent)
                } else {
                    super::super::outbox::tests::queue(&node, &group);
                    match query(&node, "SELECT seq FROM outbox WHERE kind = 'app'")[0][0] {
                        SqlValue::Integer(seq) => seq,
                        ref other => panic!("{other:?}"),
                    }
                };
                write(
                    &node,
                    &format!(
                        "CREATE TRIGGER full BEFORE INSERT ON events WHEN NEW.type = '{fails_at}' \
                         BEGIN SELECT RAISE(ABORT, 'full'); END"
                    ),
                );
                assert!(refuse_all(&node, &mut peer).await.is_err(), "{fails_at}");
                assert_eq!(state(&node, seq), SqlValue::Text("queued".into()));
                let types = || {
                    query(
                        &node,
                        "SELECT type FROM events WHERE type LIKE '%_failed' ORDER BY rowid",
                    )
                    .into_iter()
                    .map(|r| r[0].clone())
                    .collect::<Vec<_>>()
                };
                assert_eq!(types(), [], "none of them alone");
                write(&node, "DROP TRIGGER full");
                refuse_all(&node, &mut peer).await.unwrap();
                assert_ne!(state(&node, seq), SqlValue::Text("queued".into()));
                let want: Vec<_> = told.iter().map(|t| SqlValue::Text((*t).into())).collect();
                assert_eq!(types(), want);
            }
        }
    }

    /// One turn of the outbox worker, with a relay that refuses for good.
    async fn refuse_all(node: &Memory, peer: &mut Peer) -> Result<(), Stop> {
        let run = super::super::outbox::tests::turn(node);
        tokio::pin!(run);
        loop {
            tokio::select! {
                ended = &mut run => return ended,
                frame = next(peer) => say(peer, &refused("bad_request")(&frame)),
            }
        }
    }
}
