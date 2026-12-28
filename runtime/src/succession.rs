//! Owner succession (ADR-008, SPEC §7.3 and §9.2), as the Python runtime's
//! `agentconnect.runtime.succession` runs it: admins vote to replace an owner
//! whose identity is lost, and a quorum of their votes replaces it in one
//! commit.
//!
//! A vote is a `control.succession_vote`, signed with the voter's identity
//! key. It stays in the daemon: it is never delivered to an adapter, it
//! triggers nobody, and the agent can neither send one nor see one. The
//! human casts a vote, withdraws its votes, and (as the owner) makes the
//! "present" commit that ends the round, all with the human's proof
//! ([`Human`]).
//!
//! Every check on a vote is the core's
//! ([`agentconnect_core::succession`]): the voter is a current admin under
//! the group's policy, the signature is its identity key's, the vote is for
//! this group, its round is the policy's current one (so a vote never counts
//! across an owner's commit), and its clock. Each valid vote is kept until
//! it expires, its round ends or its voter withdraws; every kept vote is
//! checked again against the policy whenever the votes are counted, and one
//! that no longer passes goes. The quorum is the policy's `succession.quorum`
//! distinct voters for the same owner replacement; with no `succession` in
//! the policy there is none.
//!
//! Who commits: a succession commit is for one replacement and carries only
//! its votes. The daemon whose own vote completes the quorum for a
//! replacement commits that replacement at once. Another admin's daemon that sees a quorum commits only if no
//! succession lands within a delay of 30 to 120 seconds, drawn per instance
//! and round ([`commit_delay`]), and two that race are ordered by the relay.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use agentconnect_core::encoding::b64_decode;
use agentconnect_core::policy::GroupPolicy;
use agentconnect_core::succession::SuccessionVote;
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::errors::ApiError;
use crate::platform::{StorageError, Tx};
use crate::pyjson::{self, Json};
use crate::store::kv;
use crate::store::succession::{self as store, VoteRow};
use crate::tokens::Human;
use crate::trust::canonical;

/// The inner message kind.
pub const KIND: &str = "control.succession_vote";
/// The event that a vote of this identity's no longer counts, because the
/// owner committed.
pub const VOID: &str = "succession_vote_void";
/// A vote this daemon signs is valid this long (the longest SPEC §7.3
/// allows).
#[allow(clippy::cast_possible_wrap)] // far below i64::MAX
pub const LIFETIME_SECS: i64 = agentconnect_core::succession::MAX_VOTE_SECS as i64;
/// The least another admin's daemon waits, after it sees a quorum, before
/// it commits the succession itself.
pub const DELAY_MIN_SECS: i64 = 30;
/// The most it waits.
pub const DELAY_MAX_SECS: i64 = 120;
/// The longest a daemon whose succession commit failed for good waits before
/// it commits it again: its delay doubles with each failure in the round.
pub const RETRY_MAX_SECS: i64 = 3600;
/// Votes taken from one sender a minute: they don't go through the safety
/// policy's per-sender rates.
pub const VOTES_PER_MINUTE: usize = 10;
const MINUTE: i64 = 60;
/// What a vote's human is told when it casts one.
pub const VOTE_NOTICE: &str = "This vote stays usable until you withdraw it or the owner \
     commits anything, whatever its expiry: the expiry only decides which votes daemons keep.";
/// What the human is told about a quorum of 1 before it sets one.
pub const QUORUM_ONE_WARNING: &str = "With a quorum of 1, any single admin can take the group \
     from its owner, whenever it wants to.";
const DELAY_INFO: &str = "agentconnect/succession-delay";

/// What MLS authenticated about the sender of a `control.succession_vote`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Sender {
    /// Its identity.
    pub identity: String,
}

/// What the succession asks of the rest of the runtime.
pub trait SuccessionHost {
    /// The runtime's clock, Unix seconds.
    fn now(&self) -> i64;

    /// This daemon's identity.
    fn me(&self) -> String;

    /// This instance's id, 16 lowercase hex.
    fn instance_id_hex(&self) -> String;

    /// The group's current policy, as its JCS bytes (`Client.policy`).
    ///
    /// # Errors
    ///
    /// The group's, as the core's.
    fn policy(&self, group_id: &str) -> Result<Vec<u8>, StorageError>;

    /// Whether each instance of `identity` in the group says that it runs in
    /// a browser (`ac_browser`, SPEC §3.2).
    ///
    /// # Errors
    ///
    /// The group's, as the core's.
    fn only_in_browsers(&self, group_id: &str, identity: &str) -> Result<bool, StorageError>;

    /// An audit row (`SafetyPolicy.audit`): group `group_id`, direction
    /// `in`, sender `sender`, no message id, kind [`KIND`], size 0, and
    /// `decision` and `reason`.
    ///
    /// # Errors
    ///
    /// The store's.
    fn audit(
        &self,
        tx: &mut dyn Tx,
        group_id: &str,
        sender: &str,
        decision: &str,
        reason: &str,
    ) -> Result<(), StorageError>;

    /// Record an event for the human in `group_id` (`Engine._record`): what
    /// it recorded, or `None` for one recorded before.
    ///
    /// # Errors
    ///
    /// The store's.
    fn told(
        &self,
        tx: &mut dyn Tx,
        group_id: &str,
        kind: &str,
        cause: &str,
        data: &Json,
    ) -> Result<Option<Json>, StorageError>;

    /// Hand recorded events to the events worker (`Engine._notify_soon`):
    /// after the outermost commit, dropped on a rollback.
    fn notify_soon(&self, events: Vec<Json>);

    /// Tell the human now (`Engine.emit`).
    ///
    /// # Errors
    ///
    /// The store's.
    fn emit(&self, group_id: &str, kind: &str, data: &Json) -> Result<(), StorageError>;

    /// Wake the group timer, which runs [`check`] (`Groups.wake`).
    fn wake_groups(&self);

    /// Queue a commit with `intent` in `group_id` (`Engine._enqueue("commit",
    /// …)`).
    ///
    /// # Errors
    ///
    /// The store's.
    fn enqueue_commit(
        &self,
        tx: &mut dyn Tx,
        group_id: &str,
        intent: &Json,
    ) -> Result<(), StorageError>;

    /// Queue an application message in `group_id` (`Engine._enqueue("app",
    /// …)`).
    ///
    /// # Errors
    ///
    /// The store's.
    fn enqueue_app(
        &self,
        tx: &mut dyn Tx,
        group_id: &str,
        inner: &Json,
        msg_id: &str,
    ) -> Result<(), StorageError>;

    /// A fresh message id: 16 random bytes, base64url.
    fn msg_id(&self) -> String;

    /// The inner message of `kind` with `body` to `to` (`Engine.inner`).
    fn inner(&self, kind: &str, body: &Json, to: &[String], origin: &str, hop: i64) -> Json;

    /// Refuse a group that is ending (`Engine._refuse_if_ending(held=True)`).
    ///
    /// # Errors
    ///
    /// The refusal.
    fn refuse_if_ending(&self, group_id: &str) -> Result<(), ApiError>;

    /// Refuse a group this daemon doesn't have (`Engine._group_or_raise`).
    ///
    /// # Errors
    ///
    /// The refusal.
    fn group_or_raise(&self, group_id: &str) -> Result<(), ApiError>;

    /// Sign this identity's vote for `new_owner` under `policy`
    /// (`Identity.sign_succession_vote`): the vote's JCS, or why the core
    /// refused.
    ///
    /// # Errors
    ///
    /// The core's refusal, as text.
    fn sign_vote(
        &self,
        policy: &[u8],
        group_id: &[u8],
        new_owner: &str,
        issued_at: u64,
        lifetime_secs: u64,
    ) -> Result<Vec<u8>, String>;

    /// Run `f` as one transaction.
    ///
    /// # Errors
    ///
    /// What `f` returned, or the store's.
    fn transaction(
        &self,
        f: &mut dyn FnMut(&mut dyn Tx) -> Result<(), StorageError>,
    ) -> Result<(), StorageError>;
}

/// Why a route stopped.
#[derive(Debug, thiserror::Error)]
pub enum SuccessionError {
    /// An answer for the local API.
    #[error("{} {}: {}", .0.status, .0.code, .0.message)]
    Api(ApiError),
    /// The store's.
    #[error(transparent)]
    Storage(#[from] StorageError),
}

impl From<ApiError> for SuccessionError {
    fn from(e: ApiError) -> Self {
        Self::Api(e)
    }
}

fn backend(e: impl std::fmt::Display) -> StorageError {
    StorageError::Backend(e.to_string())
}

fn text(s: &str) -> Json {
    Json::String(s.to_owned())
}

fn int(n: i64) -> Json {
    Json::Number(n.into())
}

fn object(members: Vec<(&str, Json)>) -> Json {
    Json::Object(
        members
            .into_iter()
            .map(|(k, v)| (k.to_owned(), v))
            .collect(),
    )
}

fn loads(raw: &[u8], what: &str) -> Result<Json, StorageError> {
    pyjson::loads(raw, raw.len()).map_err(|_| backend(format!("{what}: not JSON")))
}

fn gid(group_id: &str) -> Result<Vec<u8>, StorageError> {
    b64_decode(group_id, "group id").map_err(backend)
}

/// The clock in unsigned seconds, as the core checks a vote's time. A clock
/// before 1970 is an error, as the Python's binding raises on it: read as 0,
/// every vote would look unexpired.
fn seconds(now: i64) -> Result<u64, StorageError> {
    u64::try_from(now).map_err(|_| backend("the clock is before 1970"))
}

/// An integer field as the Python's `int()` reads one the core wrote.
fn integer(value: Option<&Json>, what: &str) -> Result<i64, StorageError> {
    match value {
        Some(Json::Number(n)) => n
            .as_i64()
            .ok_or_else(|| backend(format!("{what}: not an integer"))),
        _ => Err(backend(format!("{what}: not an integer"))),
    }
}

/// The policy's `succession_round`, 0 when it has none.
fn round_of(policy: &Json) -> Result<i64, StorageError> {
    match policy.get("succession_round") {
        None => Ok(0),
        some => integer(some, "succession_round"),
    }
}

/// Seconds another admin's daemon waits before it commits a quorum it saw:
/// drawn per instance and round in [`DELAY_MIN_SECS`]..=[`DELAY_MAX_SECS`].
/// Derived, so it survives a restart (`commit_delay`).
#[must_use]
pub fn commit_delay(group_id: &str, round: i64, instance_id: &str) -> i64 {
    let items = Json::Array(vec![
        text(DELAY_INFO),
        text(group_id),
        int(round),
        text(instance_id),
    ]);
    let digest = Sha256::digest(canonical(&items).as_bytes());
    let mut first = [0u8; 8];
    first.copy_from_slice(&digest[..8]);
    let span = u64::try_from(DELAY_MAX_SECS - DELAY_MIN_SECS + 1).unwrap_or(1);
    let drawn = u64::from_be_bytes(first) % span;
    DELAY_MIN_SECS + i64::try_from(drawn).unwrap_or(0)
}

/// The `vote` object of a `control.succession_vote` inner message, or `None`
/// when its body has none (`vote_inner`).
#[must_use]
pub fn vote_inner(inner: &Json) -> Option<&Json> {
    match inner.get("body")?.get("vote")? {
        obj @ Json::Object(_) => Some(obj),
        _ => None,
    }
}

/// The group's policy: its JCS and as JSON (`_policy`).
fn policy(h: &dyn SuccessionHost, group_id: &str) -> Result<(Vec<u8>, Json), StorageError> {
    let raw = h.policy(group_id)?;
    let json = loads(&raw, "policy")?;
    Ok((raw, json))
}

/// A vote's checks against `policy` with the clock (`verify_succession_vote`
/// with `now`): the core's error of the first that fails.
fn verify(
    policy: &[u8],
    group: &[u8],
    data: &[u8],
    now: u64,
) -> Result<SuccessionVote, agentconnect_core::Error> {
    let policy = GroupPolicy::from_json(policy)?;
    let vote = SuccessionVote::from_json(data)?;
    vote.check_received(&policy, group, now)?;
    Ok(vote)
}

fn kv_json(tx: &dyn Tx, key: &str) -> Result<Option<Json>, StorageError> {
    kv::get(tx, key)?
        .map(|raw| loads(raw.as_bytes(), key).map_err(|_| crate::store::corrupt_kv(key)))
        .transpose()
}

fn kv_delete(tx: &mut dyn Tx, key: &str) -> Result<(), StorageError> {
    tx.execute(
        "DELETE FROM kv WHERE key = ?",
        &[crate::platform::SqlValue::Text(key.to_owned())],
    )
    .map(drop)
}

fn queued_key(group_id: &str) -> String {
    format!("succession/queued/{group_id}")
}

fn due_key(group_id: &str) -> String {
    format!("succession/due/{group_id}")
}

fn failed_key(group_id: &str) -> String {
    format!("succession/failed/{group_id}")
}

/// Whether this daemon is an admin and not the owner (`_admin`).
fn admin(policy: &Json, me: &str) -> bool {
    let owner = matches!(policy.get("owner"), Some(Json::String(o)) if o == me);
    let listed = matches!(policy.get("admins"), Some(Json::Array(a))
        if a.iter().any(|x| matches!(x, Json::String(s) if s == me)));
    !owner && listed
}

/// The receiver's memory of what arrived (`SuccessionService`'s
/// `_arrivals`): in memory, so a restart forgets it, which only resets a
/// minute's window.
#[derive(Debug, Default)]
pub struct Succession {
    arrivals: BTreeMap<String, VecDeque<i64>>,
    /// What the votes since [`Succession::taken`] last drained counted, so
    /// a caller can give it back ([`Succession::give_back`]); `None`: not
    /// recorded.
    taken: Option<Vec<Taken>>,
}

/// One arrival a [`Succession`] counted: its sender and its time.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Taken {
    sender: String,
    at: i64,
}

impl Succession {
    /// No arrivals yet.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// This memory, recording what it counts until drained
    /// ([`Succession::taken`]).
    #[must_use]
    pub fn recording(mut self) -> Self {
        self.taken = Some(Vec::new());
        self
    }

    /// What it counted since the last call (none unless recording).
    pub fn taken(&mut self) -> Vec<Taken> {
        self.taken.as_mut().map_or_else(Vec::new, std::mem::take)
    }

    /// Give back arrivals it counted: each comes out of its sender's
    /// window, if the window still holds it. The caller gives back what
    /// [`Succession::taken`] handed it, once.
    pub fn give_back(&mut self, taken: &[Taken]) {
        for Taken { sender, at } in taken {
            if let Some(times) = self.arrivals.get_mut(sender)
                && let Some(i) = times.iter().rposition(|t| t == at)
            {
                times.remove(i);
            }
        }
    }

    fn take(&mut self, now: i64, sender: &str) -> bool {
        let times = self.arrivals.entry(sender.to_owned()).or_default();
        crate::limits::none_later(times, now);
        while times
            .front()
            .is_some_and(|t| now.saturating_sub(*t) >= MINUTE)
        {
            times.pop_front();
        }
        if times.len() >= VOTES_PER_MINUTE {
            return false;
        }
        times.push_back(now);
        if let Some(taken) = &mut self.taken {
            taken.push(Taken {
                sender: sender.to_owned(),
                at: now,
            });
        }
        true
    }

    /// A `control.succession_vote` from this group, inside the event's
    /// transaction (`on_message`): the checks of SPEC §7.3, then kept, shown
    /// to the human and audited. The first failure drops it, with an audit
    /// row. With a quorum this admin's daemon wakes the group timer, which
    /// commits after its delay.
    ///
    /// # Errors
    ///
    /// The store's.
    pub fn on_message(
        &mut self,
        h: &dyn SuccessionHost,
        tx: &mut dyn Tx,
        group_id: &str,
        sender: &Sender,
        inner: &Json,
    ) -> Result<(), StorageError> {
        let who = sender.identity.as_str();
        let drop = |tx: &mut dyn Tx, reason: &str| {
            h.audit(tx, group_id, who, "drop", &format!("succession:{reason}"))
        };
        if !self.take(h.now(), who) {
            return drop(tx, "rate_limited");
        }
        let Some(obj) = vote_inner(inner) else {
            return drop(tx, "malformed");
        };
        // SPEC §7.3 check 2: the voter is the authenticated sender.
        if !matches!(obj.get("voter"), Some(Json::String(v)) if v == who) {
            return drop(tx, "voter");
        }
        let data = canonical(obj).into_bytes();
        // A policy that can't be read stops the event, where the Python
        // drops the vote: the group was just used to open the message, so no
        // peer can cause it.
        let (raw, _) = policy(h, group_id)?;
        let vote = match verify(&raw, &gid(group_id)?, &data, seconds(h.now())?) {
            Ok(vote) => vote,
            Err(e) => return drop(tx, e.kind().as_str()),
        };
        if let Some((kept, kept_data)) = kept(tx, group_id, &vote.voter, &vote.old_owner)?
            && order(&vote, &data) <= order(&kept, &kept_data)
        {
            // Not the voter's latest: the relay chooses the delivery order,
            // so the last vote delivered isn't the last one made.
            return drop(tx, "stale");
        }
        keep(h, tx, group_id, &vote, &data)?;
        let reason = format!("for={}", vote.new_owner);
        h.audit(tx, group_id, who, "succession_vote", &reason)?;
        on_quorum_change(h, tx, group_id, None)
    }
}

/// Which of one voter's signed votes about one owner it made later
/// (`_order`): by round, then counter, then time, then (two instances voting
/// in the same second) the canonical bytes, so every member orders them
/// alike (SPEC §7.3).
fn order<'a>(vote: &SuccessionVote, data: &'a [u8]) -> (u64, u64, u64, &'a [u8]) {
    (vote.round, vote.seq, vote.issued_at, data)
}

/// The vote `voter` has kept here about `old_owner`, as signed, with its
/// canonical bytes (`_kept`).
fn kept(
    tx: &dyn Tx,
    group_id: &str,
    voter: &str,
    old_owner: &str,
) -> Result<Option<(SuccessionVote, Vec<u8>)>, StorageError> {
    store::get(tx, group_id, voter, old_owner)?
        .map(|row| {
            let vote = SuccessionVote::from_json(&row.vote)
                .map_err(|_| StorageError::Corrupt("succession_votes.vote".into()))?;
            Ok((vote, row.vote))
        })
        .transpose()
}

/// What names `vote` as the cause of an event.
fn cause(group_id: &str, vote: &SuccessionVote) -> String {
    format!(
        "succession={group_id}/{}/{}/{}/{}",
        vote.voter, vote.round, vote.seq, vote.issued_at
    )
}

fn voted_key(group_id: &str) -> String {
    format!("vote-came/{group_id}")
}

/// The last round that a vote was kept for here. Unlike the vote it stays
/// when the vote is withdrawn or expires.
///
/// # Errors
///
/// The store's.
pub fn voted_round(tx: &dyn Tx, group_id: &str) -> Result<Option<i64>, StorageError> {
    let key = voted_key(group_id);
    kv::get(tx, &key)?
        .map(|round| {
            let corrupt = |_| StorageError::Corrupt(format!("kv.{key}"));
            round.parse().map_err(corrupt)
        })
        .transpose()
}

fn note_voted(tx: &mut dyn Tx, group_id: &str, round: i64) -> Result<(), StorageError> {
    if voted_round(tx, group_id)?.is_some_and(|known| known >= round) {
        return Ok(());
    }
    kv::set(tx, &voted_key(group_id), &round.to_string())
}

/// Store a checked vote (replacing the voter's earlier one about the same
/// owner) and tell the human (`_keep`).
fn keep(
    h: &dyn SuccessionHost,
    tx: &mut dyn Tx,
    group_id: &str,
    vote: &SuccessionVote,
    data: &[u8],
) -> Result<(), StorageError> {
    let n = |v: u64| i64::try_from(v).map_err(backend);
    let expires_at = n(vote.expires_at)?;
    store::put(
        tx,
        &VoteRow {
            group_id: group_id.to_owned(),
            voter: vote.voter.clone(),
            old_owner: vote.old_owner.clone(),
            new_owner: vote.new_owner.clone(),
            round: n(vote.round)?,
            seq: n(vote.seq)?,
            expires_at,
            vote: data.to_vec(),
            received_at: h.now(),
        },
    )?;
    note_voted(tx, group_id, n(vote.round)?)?;
    let cause = cause(group_id, vote);
    let data = object(vec![
        ("voter", text(&vote.voter)),
        ("old_owner", text(&vote.old_owner)),
        ("new_owner", text(&vote.new_owner)),
        ("expires_at", int(expires_at)),
    ]);
    let event = h.told(tx, group_id, "succession_vote", &cause, &data)?;
    h.notify_soon(event.into_iter().collect());
    Ok(())
}

/// The kept votes that still pass every check, with the clock: one whose
/// round ended, whose voter withdrew or is no longer an admin, or that
/// expired goes here (`valid_votes`). Only this identity's own whose round
/// ended stays until [`after_commit`] has told its human.
///
/// # Errors
///
/// The store's.
pub fn valid_votes(
    h: &dyn SuccessionHost,
    tx: &mut dyn Tx,
    group_id: &str,
) -> Result<Vec<VoteRow>, StorageError> {
    let group = gid(group_id)?;
    let (raw, policy) = policy(h, group_id)?;
    let round = round_of(&policy)?;
    let now = h.now();
    let mut out = Vec::new();
    for row in store::votes(tx, group_id)? {
        if row.round < round && row.voter == h.me() {
            continue; // `after_commit` says whose commit ended it
        }
        if verify(&raw, &group, &row.vote, seconds(now)?).is_err() {
            store::delete(tx, group_id, &row.voter, &row.old_owner)?;
            continue;
        }
        out.push(row);
    }
    Ok(out)
}

/// An owner replacement: `(old_owner, new_owner)`.
pub type Pair = (String, String);

/// Every owner replacement whose valid votes reach the quorum, with those
/// votes, in the order each pair's first vote was kept. Votes for different
/// new owners count separately, each by its distinct voters (`quorums`).
/// Those for a member that is only in browsers count once it has an instance
/// elsewhere: this one makes nobody the owner who can't act as one.
///
/// # Errors
///
/// The store's, or a policy whose quorum isn't an integer.
pub fn quorums(
    h: &dyn SuccessionHost,
    tx: &mut dyn Tx,
    group_id: &str,
) -> Result<Vec<(Pair, Vec<VoteRow>)>, StorageError> {
    let (_, policy) = policy(h, group_id)?;
    let Some(succession @ Json::Object(_)) = policy.get("succession") else {
        return Ok(Vec::new());
    };
    let needed = integer(succession.get("quorum"), "succession.quorum")?;
    let mut by_pair: Vec<(Pair, Vec<VoteRow>)> = Vec::new();
    for row in valid_votes(h, tx, group_id)? {
        let pair = (row.old_owner.clone(), row.new_owner.clone());
        match by_pair.iter_mut().find(|(p, _)| *p == pair) {
            Some((_, votes)) => votes.push(row),
            None => by_pair.push((pair, vec![row])),
        }
    }
    by_pair.retain(|(_, votes)| {
        let voters: BTreeSet<&str> = votes.iter().map(|v| v.voter.as_str()).collect();
        i64::try_from(voters.len()).unwrap_or(i64::MAX) >= needed
    });
    let mut reached = Vec::new();
    for (pair, votes) in by_pair {
        if !h.only_in_browsers(group_id, &pair.1)? {
            reached.push((pair, votes));
        }
    }
    Ok(reached)
}

fn is(pair: &Pair, (old, new): (&str, &str)) -> bool {
    pair.0 == old && pair.1 == new
}

/// The valid votes of `pair` if they reach the quorum, else `None`; with no
/// pair, of the first pair that does (`quorum`).
///
/// # Errors
///
/// As [`quorums`].
pub fn quorum(
    h: &dyn SuccessionHost,
    tx: &mut dyn Tx,
    group_id: &str,
    pair: Option<(&str, &str)>,
) -> Result<Option<Vec<VoteRow>>, StorageError> {
    Ok(quorums(h, tx, group_id)?
        .into_iter()
        .find(|(p, _)| pair.is_none_or(|want| is(p, want)))
        .map(|(_, votes)| votes))
}

/// After a vote was kept: with a quorum, the daemon whose own vote completed
/// it commits that pair now; another admin's waits for that pair's delay
/// (the group timer). `own` is the pair this human's vote was for, if it
/// was this human's: only that pair's quorum skips the delay, the old
/// owner's window to show presence, so a vote for one candidate never
/// hurries another's succession. It skips the wait after a failed commit
/// too, and starts the count of failures over, so the human hears whether
/// this one lands (`_on_quorum_change`).
fn on_quorum_change(
    h: &dyn SuccessionHost,
    tx: &mut dyn Tx,
    group_id: &str,
    own: Option<(&str, &str)>,
) -> Result<(), StorageError> {
    let (_, policy) = policy(h, group_id)?;
    if !admin(&policy, &h.me()) {
        return Ok(());
    }
    let reached = quorums(h, tx, group_id)?;
    if reached.is_empty() {
        return Ok(());
    }
    let round = round_of(&policy)?;
    match own {
        Some(want) if reached.iter().any(|(p, _)| is(p, want)) => {
            if !queued(tx, group_id, round)? {
                kv_delete(tx, &failed_key(group_id))?;
            }
            queue(h, tx, group_id, round, want)
        }
        _ => {
            h.wake_groups();
            Ok(())
        }
    }
}

fn same_round(row: Option<&Json>, round: i64) -> bool {
    matches!(row.and_then(|r| r.get("round")), Some(Json::Number(n)) if n.as_i64() == Some(round))
}

/// Whether a succession commit is queued in `round` (`_queued`).
fn queued(tx: &dyn Tx, group_id: &str, round: i64) -> Result<bool, StorageError> {
    Ok(same_round(
        kv_json(tx, &queued_key(group_id))?.as_ref(),
        round,
    ))
}

/// Queue the succession commit of `pair`, one at a time in a round: it
/// carries only that pair's votes ([`commit_votes`], `_queue`).
fn queue(
    h: &dyn SuccessionHost,
    tx: &mut dyn Tx,
    group_id: &str,
    round: i64,
    (old, new): (&str, &str),
) -> Result<(), StorageError> {
    if queued(tx, group_id, round)? {
        return Ok(());
    }
    let row = object(vec![
        ("round", int(round)),
        ("old_owner", text(old)),
        ("new_owner", text(new)),
    ]);
    kv::set(tx, &queued_key(group_id), &pyjson::dumps(&row))?;
    let intent = object(vec![
        ("type", text("succession")),
        ("old_owner", text(old)),
        ("new_owner", text(new)),
        ("round", int(round)),
    ]);
    h.enqueue_commit(tx, group_id, &intent)
}

/// The group timer's pass: commit a pair's quorum this admin saw once that
/// pair's own delay is over. Each pair's delay starts when this daemon first
/// sees it at the quorum, and is kept, so a pair that reaches it late never
/// inherits another's timer. When the next check is due, if one is
/// (`check`).
///
/// # Errors
///
/// The store's.
pub fn check(
    h: &dyn SuccessionHost,
    tx: &mut dyn Tx,
    group_id: &str,
) -> Result<Option<i64>, StorageError> {
    let (_, policy) = policy(h, group_id)?;
    let round = round_of(&policy)?;
    let key = due_key(group_id);
    let reached = if admin(&policy, &h.me()) {
        quorums(h, tx, group_id)?
    } else {
        Vec::new()
    };
    if reached.is_empty() {
        kv_delete(tx, &key)?;
        return Ok(None);
    }
    if queued(tx, group_id, round)? {
        return Ok(None);
    }
    let due_row = kv_json(tx, &key)?;
    let current = same_round(due_row.as_ref(), round);
    let kept = dues(due_row.as_ref(), round, &key)?;
    let now = h.now();
    let delay = commit_delay(group_id, round, &h.instance_id_hex());
    // Only the pairs at the quorum now: one that falls below it starts over
    // if it reaches it again.
    let dues: Vec<(String, i64)> = reached
        .iter()
        .map(|((old, new), _)| {
            let name = format!("{old} {new}");
            let due = kept
                .iter()
                .find(|(k, _)| *k == name)
                .map_or(now.saturating_add(delay), |(_, d)| *d);
            (name, due)
        })
        .collect();
    let same = kept.len() == dues.len() && dues.iter().all(|d| kept.contains(d));
    if !current || !same {
        keep_dues(tx, &key, round, &dues)?;
    }
    for (((old, new), _), (_, due)) in reached.iter().zip(&dues) {
        if now >= *due {
            queue(h, tx, group_id, round, (old, new))?;
            return Ok(None);
        }
    }
    Ok(dues.iter().map(|(_, d)| *d).min())
}

/// Each pair's due time in a kept `succession/due` row, for `round`: none
/// for no row, another round's, or a row an older daemon kept (one due time
/// for the whole group), which is rewritten with each pair's own (`_dues`).
fn dues(row: Option<&Json>, round: i64, key: &str) -> Result<Vec<(String, i64)>, StorageError> {
    let mut kept = Vec::new();
    if same_round(row, round)
        && let Some(Json::Object(members)) = row.and_then(|r| r.get("due"))
    {
        for (name, v) in members {
            kept.push((name.clone(), integer(Some(v), key)?));
        }
    }
    Ok(kept)
}

fn keep_dues(
    tx: &mut dyn Tx,
    key: &str,
    round: i64,
    dues: &[(String, i64)],
) -> Result<(), StorageError> {
    let due = dues.iter().map(|(k, d)| (k.clone(), int(*d))).collect();
    let row = object(vec![("round", int(round)), ("due", Json::Object(due))]);
    kv::set(tx, key, &pyjson::dumps(&row))
}

/// The succession commit queued with `intent` failed for good. While its
/// round lasts, its pair is committed again after this daemon's delay, twice
/// as long after each further failure in the round (at most
/// [`RETRY_MAX_SECS`]), if its votes still reach the quorum then ([`check`]).
/// Nothing is left to do once its round ended: another succession landed, or
/// the owner is there. Whether the human is to hear of it: of the first
/// failure in a round, not of each try (`commit_failed`).
///
/// # Errors
///
/// The store's.
pub fn commit_failed(
    h: &dyn SuccessionHost,
    tx: &mut dyn Tx,
    group_id: &str,
    intent: &Json,
) -> Result<bool, StorageError> {
    let (_, policy) = policy(h, group_id)?;
    let round = round_of(&policy)?;
    // An intent an older daemon queued names no round: this one's.
    if intent.get("round").is_some() && !same_round(Some(intent), round) {
        return Ok(false);
    }
    let key = failed_key(group_id);
    let failed = kv_json(tx, &key)?;
    let tries = if same_round(failed.as_ref(), round) {
        integer(failed.as_ref().and_then(|r| r.get("tries")), &key)?
    } else {
        0
    };
    // The shift is bounded: the delay is at its longest long before.
    let delay = commit_delay(group_id, round, &h.instance_id_hex()) << tries.clamp(0, 16);
    let at = h.now().saturating_add(delay.min(RETRY_MAX_SECS));
    let row = object(vec![
        ("round", int(round)),
        ("tries", int(tries.saturating_add(1))),
    ]);
    kv::set(tx, &key, &pyjson::dumps(&row))?;
    let key = due_key(group_id);
    let mut dues = dues(kv_json(tx, &key)?.as_ref(), round, &key)?;
    if let (Some(Json::String(old)), Some(Json::String(new))) =
        (intent.get("old_owner"), intent.get("new_owner"))
    {
        let name = format!("{old} {new}");
        match dues.iter_mut().find(|(k, _)| *k == name) {
            Some((_, due)) => *due = at,
            None => dues.push((name, at)),
        }
    }
    keep_dues(tx, &key, round, &dues)?;
    kv_delete(tx, &queued_key(group_id))?;
    h.wake_groups();
    Ok(tries == 0)
}

/// After a restart: a round marked as having its commit queued, with none in
/// the outbox, is free again. A crash after the commit failed and before
/// [`commit_failed`] leaves it so (`recover`).
///
/// # Errors
///
/// The store's.
pub fn recover(tx: &mut dyn Tx) -> Result<(), StorageError> {
    // Those kept by a version that didn't note their round.
    for (group_id, round) in store::rounds(tx)? {
        note_voted(tx, &group_id, round)?;
    }
    store::forget_unqueued(tx)
}

/// When the next kept vote expires: the timer purges it then
/// (`next_expiry`).
///
/// # Errors
///
/// The store's.
pub fn next_expiry(tx: &dyn Tx) -> Result<Option<i64>, StorageError> {
    store::next_expiry(tx)
}

/// Forget the votes that expired by `now` (`purge`).
///
/// # Errors
///
/// The store's.
pub fn purge(tx: &mut dyn Tx, now: i64) -> Result<(), StorageError> {
    store::purge(tx, now).map(drop)
}

/// The votes the succession commit queued with `intent` carries: those of the
/// pair it was queued for that reach the quorum now, or `None` when that
/// pair's quorum is gone (another admin's succession landed, the owner ended
/// the round, or votes were withdrawn), which is nothing to commit. So is an
/// intent an older daemon queued without a pair. Either frees the round:
/// its queued marker goes and the timer wakes, to queue the pair at the
/// quorum after its own delay (`build_commit`).
///
/// # Errors
///
/// The store's.
pub fn commit_votes(
    h: &dyn SuccessionHost,
    tx: &mut dyn Tx,
    group_id: &str,
    intent: &Json,
) -> Result<Option<Vec<Vec<u8>>>, StorageError> {
    let votes = match (intent.get("old_owner"), intent.get("new_owner")) {
        (Some(Json::String(old)), Some(Json::String(new))) => {
            quorum(h, tx, group_id, Some((old.as_str(), new.as_str())))?
        }
        _ => None,
    };
    let Some(votes) = votes else {
        // Nothing to commit for this intent: its pair lost the quorum, or an
        // older daemon queued it without a pair. The round's marker goes, so
        // the timer queues the pair that is at the quorum now, after that
        // pair's own delay.
        kv_delete(tx, &queued_key(group_id))?;
        h.wake_groups();
        return Ok(None);
    };
    Ok(Some(votes.into_iter().map(|v| v.vote).collect()))
}

/// After any merged commit: a succession is told to the human with the
/// voters it carried (the summary's `voters`: the kept votes may be gone by
/// now), and kept votes that no longer pass go
/// (`after_commit`). `summary` is the merge's, as the groups pass it to
/// each after-commit hook: its `policy_changed`, `previous_policy` and
/// `policy` (their JCS), `voters`, `committer.identity` and `epoch`.
///
/// # Errors
///
/// The store's.
pub fn after_commit(
    h: &dyn SuccessionHost,
    group_id: &str,
    summary: &Value,
) -> Result<(), StorageError> {
    let policy_text = |k: &str| summary.get(k).and_then(Value::as_str);
    let changed = summary.get("policy_changed").and_then(Value::as_bool) == Some(true);
    let mut ended = None;
    if let (true, Some(previous), Some(now)) = (
        changed,
        policy_text("previous_policy"),
        policy_text("policy"),
    ) {
        let previous = loads(previous.as_bytes(), "previous policy")?;
        let policy = loads(now.as_bytes(), "policy")?;
        let old = previous.get("owner").cloned().unwrap_or(Json::Null);
        let new = policy.get("owner").cloned().unwrap_or(Json::Null);
        let committer = summary["committer"]["identity"]
            .as_str()
            .ok_or_else(|| backend("summary: no committer"))?;
        let committer = text(committer);
        let succeeded = old != new
            && old != committer
            && round_of(&policy)? == round_of(&previous)?.saturating_add(1);
        ended = Some((round_of(&policy)?, succeeded));
        if succeeded {
            let mut voters: BTreeSet<String> = summary
                .get("voters")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
                .filter_map(|v| v.as_str().map(str::to_owned))
                .collect();
            // A summary that names none (journalled before it did): the
            // votes kept here.
            if voters.is_empty() {
                let mut rows = Vec::new();
                h.transaction(&mut |tx| {
                    rows = store::votes(tx, group_id)?;
                    Ok(())
                })?;
                voters = rows
                    .into_iter()
                    .filter(|v| text(&v.old_owner) == old && text(&v.new_owner) == new)
                    .map(|v| v.voter)
                    .collect();
            }
            let data = object(vec![
                ("old_owner", old.clone()),
                ("new_owner", new.clone()),
                ("by", committer),
                (
                    "voters",
                    Json::Array(voters.into_iter().map(Json::String).collect()),
                ),
                (
                    "epoch",
                    int(summary["epoch"]
                        .as_i64()
                        .ok_or_else(|| backend("summary: no epoch"))?),
                ),
            ]);
            h.emit(group_id, "owner_succeeded", &data)?;
        }
    }
    h.transaction(&mut |tx| {
        if let Some((round, succeeded)) = ended {
            end_own(h, tx, group_id, round, succeeded)?;
        }
        valid_votes(h, tx, group_id)?;
        kv_delete(tx, &due_key(group_id))?;
        kv_delete(tx, &queued_key(group_id))?;
        kv_delete(tx, &failed_key(group_id))
    })
}

/// This instance came back into the group by re-sync, which had `old_owner`
/// before: the kept votes are checked again, and the human is told of an own
/// one that no longer counts, unless the owner is another now.
///
/// # Errors
///
/// The store's.
pub fn after_return(
    h: &dyn SuccessionHost,
    group_id: &str,
    old_owner: Option<&str>,
) -> Result<(), StorageError> {
    let (_, policy) = policy(h, group_id)?;
    let same =
        matches!(policy.get("owner"), Some(Json::String(o)) if Some(o.as_str()) == old_owner);
    let round = round_of(&policy)?;
    h.transaction(&mut |tx| {
        end_own(h, tx, group_id, round, !same)?;
        valid_votes(h, tx, group_id).map(drop)
    })?;
    h.wake_groups();
    Ok(())
}

/// Forget this identity's votes from before `round`, and tell the human of
/// each unless a succession ended it: an owner's commit did, and nobody else
/// tells them that the vote no longer counts.
fn end_own(
    h: &dyn SuccessionHost,
    tx: &mut dyn Tx,
    group_id: &str,
    round: i64,
    succeeded: bool,
) -> Result<(), StorageError> {
    let me = h.me();
    for row in store::votes(tx, group_id)? {
        if row.voter != me || row.round >= round {
            continue;
        }
        if !succeeded {
            let vote = SuccessionVote::from_json(&row.vote)
                .map_err(|_| StorageError::Corrupt("succession_votes.vote".into()))?;
            let data = object(vec![
                ("old_owner", text(&row.old_owner)),
                ("new_owner", text(&row.new_owner)),
            ]);
            h.told(tx, group_id, VOID, &cause(group_id, &vote), &data)?;
        }
        store::delete(tx, group_id, &me, &row.old_owner)?;
    }
    Ok(())
}

fn refuse(status: u16, message: &str) -> SuccessionError {
    ApiError::new(status, "not_permitted", message).into()
}

/// **Human-only.** The human's vote to replace the owner with `new_owner`:
/// signed with this identity's key, kept here, and sent to every member.
/// With a quorum it completes, this daemon commits the succession at once
/// (`vote`).
///
/// # Errors
///
/// [`SuccessionError::Api`] for a vote the Python refuses, else the store's.
pub fn vote(
    _human: &Human<'_>,
    h: &dyn SuccessionHost,
    group_id: &str,
    new_owner: &str,
    old_owner: Option<&str>,
) -> Result<Json, SuccessionError> {
    h.refuse_if_ending(group_id)?;
    let group = gid(group_id)?;
    let (raw, policy) = policy(h, group_id)?;
    if !matches!(policy.get("succession"), Some(Json::Object(_))) {
        return Err(refuse(409, "succession is off in this group"));
    }
    if !admin(&policy, &h.me()) {
        return Err(refuse(403, "only an admin votes"));
    }
    if let Some(old) = old_owner
        && !matches!(policy.get("owner"), Some(Json::String(o)) if o == old)
    {
        return Err(refuse(409, "that identity is not the owner"));
    }
    if h.only_in_browsers(group_id, new_owner)? {
        return Err(crate::groups::owner_in_browser().into());
    }
    let now = seconds(h.now())?;
    // Made later than the vote it replaces, even within the same second, so
    // every member keeps this one whatever order the two arrive in.
    let owner = match policy.get("owner") {
        Some(Json::String(o)) => o.clone(),
        _ => String::new(),
    };
    let me = h.me();
    let mut before = None;
    h.transaction(&mut |tx| {
        before = kept(tx, group_id, &me, &owner)?.map(|(v, _)| v.issued_at);
        Ok(())
    })?;
    let issued_at = before.map_or(now, |t| now.max(t.saturating_add(1)));
    let data = h
        .sign_vote(&raw, &group, new_owner, issued_at, seconds(LIFETIME_SECS)?)
        .map_err(|e| refuse(409, &format!("vote: {e}")))?;
    let vote = verify(&raw, &group, &data, now).map_err(|e| refuse(409, &format!("vote: {e}")))?;
    let obj = loads(&data, "vote")?;
    let inner = h.inner(
        KIND,
        &object(vec![("vote", obj)]),
        &["*".to_owned()],
        "human",
        0,
    );
    h.transaction(&mut |tx| {
        keep(h, tx, group_id, &vote, &data)?;
        let msg_id = h.msg_id();
        h.enqueue_app(tx, group_id, &inner, &msg_id)?;
        on_quorum_change(
            h,
            tx,
            group_id,
            Some((vote.old_owner.as_str(), vote.new_owner.as_str())),
        )
    })?;
    let n = |v: u64| i64::try_from(v).map_err(backend);
    Ok(object(vec![
        ("group_id", text(group_id)),
        ("old_owner", text(&vote.old_owner)),
        ("new_owner", text(&vote.new_owner)),
        ("round", int(n(vote.round)?)),
        ("expires_at", int(n(vote.expires_at)?)),
        ("notice", text(VOTE_NOTICE)),
    ]))
}

/// Who may make a succession commit of the routes below.
#[derive(Clone, Copy)]
enum May {
    Admin,
    Owner,
}

fn commit(
    h: &dyn SuccessionHost,
    group_id: &str,
    intent: &str,
    may: May,
) -> Result<String, SuccessionError> {
    h.refuse_if_ending(group_id)?;
    let (_, policy) = policy(h, group_id)?;
    if !matches!(policy.get("succession"), Some(Json::Object(_))) {
        return Err(refuse(409, "succession is off in this group"));
    }
    let me = h.me();
    match may {
        May::Admin if !admin(&policy, &me) => {
            return Err(refuse(403, "only an admin withdraws votes"));
        }
        May::Owner if !matches!(policy.get("owner"), Some(Json::String(o)) if *o == me) => {
            return Err(refuse(403, "only the owner makes a present commit"));
        }
        _ => {}
    }
    let intent = object(vec![("type", text(intent))]);
    h.transaction(&mut |tx| h.enqueue_commit(tx, group_id, &intent))?;
    Ok("committing".to_owned())
}

/// **Human-only.** Withdraw every vote this identity made in the group: a
/// commit that raises its own counter (SPEC §9.2, `withdraw`).
///
/// # Errors
///
/// [`SuccessionError::Api`] for a request the Python refuses, else the
/// store's.
pub fn withdraw(
    _human: &Human<'_>,
    h: &dyn SuccessionHost,
    group_id: &str,
) -> Result<String, SuccessionError> {
    commit(h, group_id, "withdraw_votes", May::Admin)
}

/// **Human-only.** The owner's present commit: it ends the round, so every
/// standing vote is void (SPEC §9.2, `present`).
///
/// # Errors
///
/// [`SuccessionError::Api`] for a request the Python refuses, else the
/// store's.
pub fn present(
    _human: &Human<'_>,
    h: &dyn SuccessionHost,
    group_id: &str,
) -> Result<String, SuccessionError> {
    commit(h, group_id, "present", May::Owner)
}

/// **Human-only.** The group's succession settings and the votes this daemon
/// keeps (`status`).
///
/// # Errors
///
/// [`SuccessionError::Api`] for no such group, else the store's.
pub fn status(
    _human: &Human<'_>,
    h: &dyn SuccessionHost,
    group_id: &str,
) -> Result<Json, SuccessionError> {
    h.group_or_raise(group_id)?;
    let (_, policy) = policy(h, group_id)?;
    let mut votes = Vec::new();
    let mut due = None;
    h.transaction(&mut |tx| {
        votes = valid_votes(h, tx, group_id)?;
        due = kv_json(tx, &due_key(group_id))?;
        Ok(())
    })?;
    let field = |k: &str| policy.get(k).cloned().unwrap_or(Json::Null);
    // The earliest of the pairs' due times; none for no row, or a row an
    // older daemon kept (one due time for the whole group).
    let commit_due = match due.as_ref().and_then(|row| row.get("due")) {
        Some(Json::Object(members)) => {
            let mut times = Vec::new();
            for (_, v) in members {
                times.push(integer(Some(v), "succession/due")?);
            }
            times.into_iter().min().map_or(Json::Null, int)
        }
        _ => Json::Null,
    };
    Ok(object(vec![
        ("group_id", text(group_id)),
        ("succession", field("succession")),
        ("round", int(round_of(&policy)?)),
        ("owner", field("owner")),
        (
            "votes",
            Json::Array(
                votes
                    .iter()
                    .map(|v| {
                        object(vec![
                            ("voter", text(&v.voter)),
                            ("old_owner", text(&v.old_owner)),
                            ("new_owner", text(&v.new_owner)),
                            ("expires_at", int(v.expires_at)),
                        ])
                    })
                    .collect(),
            ),
        ),
        ("commit_due", commit_due),
    ]))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_clock_put_back_keeps_a_full_window_for_a_minute() {
        let mut memory = Succession::new();
        assert!((0..VOTES_PER_MINUTE).all(|_| memory.take(3_700, "a")));
        assert!(!memory.take(100, "a"));
        assert!(!memory.take(99 + MINUTE, "a"));
        assert!(memory.take(100 + MINUTE, "a"));
    }

    /// A recording memory hands what it counted over once, and takes back
    /// only what its windows still hold; one not recording hands nothing.
    #[test]
    fn counted_arrivals_are_handed_over_once_and_given_back_where_held() {
        let mut quiet = Succession::new();
        assert!(quiet.take(0, "a"));
        assert_eq!(quiet.taken(), []);
        let mut memory = Succession::new().recording();
        for _ in 0..VOTES_PER_MINUTE {
            assert!(memory.take(0, "a"));
        }
        assert!(!memory.take(0, "a"), "the window is full");
        let taken = memory.taken();
        assert_eq!(taken.len(), VOTES_PER_MINUTE, "a refusal counts nothing");
        assert_eq!(memory.taken(), [], "handed over once");
        memory.give_back(&taken[..1]);
        assert!(memory.take(0, "a"), "one given back");
        // A window that moved on, or a sender it never saw: nothing to take.
        let gone = Taken {
            sender: "b".into(),
            at: 0,
        };
        memory.give_back(&[gone]);
        assert!(memory.take(MINUTE, "a"));
        memory.give_back(&taken[..1]);
        assert_eq!(memory.arrivals["a"].len(), 1);
    }
}
