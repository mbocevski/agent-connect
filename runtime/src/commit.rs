//! Sending a commit's outbox row and confirming it (`Engine._run_commit`
//! and the methods around it; SPEC §8.3, ADR-004).
//!
//! A commit is built from the row's intent and stored, envelope and Welcome
//! included, before it is sent, so a restart resends the same bytes. Once
//! the relay accepts it, it is merged under the key its fan-out copy is
//! processed under, so whichever comes first confirms it and the other finds
//! it done. Then an Add's Welcome goes out and the invite's use is consumed,
//! each step recorded in the row so a retry repeats neither.
//!
//! **Whether an own commit merged is decided from the MLS state, never from
//! the envelope's `sender` and `msg_id`** ([`own_commit_landed`]): its
//! confirmation was recorded (`own-commit-confirmed/{group}` = its msg id,
//! written only in the transaction that merged it), the epoch the group is
//! in was started by these exact bytes, or nothing is pending and the
//! core's journal holds its confirmation. The relay chooses an envelope's
//! `sender` and `msg_id`, so another member's genuine message delivered
//! under them would record the same inbox and journal keys. That is why a
//! refusal is trusted only once it is known the commit did not merge: a
//! refused commit that already merged (its fan-out copy got there first) is
//! finished as accepted, an Add's Welcome included, and reported as
//! `relay_misbehaviour` (`refused_delivered_commit`) unless the answer only
//! said to try again.
//!
//! An epoch conflict keeps the commit pending, since the relay may have taken
//! it and forgotten that, and waits: the commit's own copy finishes it, and
//! once another member's commit has won the epoch it is built again. If
//! neither comes, the same bytes go again. If no winner comes although this member is
//! connected and drained, the miss is counted across commits and restarts
//! (`no-winner/{group}`), and at [`NO_WINNER_LIMIT`] the group is out of
//! sync: the relay's epoch has passed every commit this member can get.
//!
//! A person's change isn't given up because others change the group too: for
//! the first ten minutes, an epoch it lost to a commit that this member merged
//! isn't one of its tries (`outrun`), also across restarts.
//!
//! What it asks of the rest of the runtime is [`CommitHost`]; this is their
//! order, pinned by `testdata/runtime-send-commit.json`.

use crate::envelope::journal_key;
use crate::expire::JOIN_CLOSED_GRACE_SECS;
use crate::json_object;
use crate::outbox::{MAX_COMMIT_ATTEMPTS, PAUSE_RELAY_ERRORS, Refused, retryable};
use crate::pyjson::Json;
use crate::send::{BoxFuture, Ran, Stop};
use crate::store::GroupRow;
use crate::store::invites::Approval;
use crate::store::outbox::{COMMIT_DROPPED, LANDED_LATE, OutboxRow};

/// How many refusals as out of date in a row, with no winning commit
/// coming, mark a group out of sync (SPEC §8.3).
pub const NO_WINNER_LIMIT: u32 = 3;

/// The "not now" a build that may pass counts toward the row's tries as.
const TRANSIENT_BUILD: &str = "transient";

/// In the row of a key update whose commit was built and certainly not sent:
/// it still gives way to a change of a human's.
pub(crate) const UNSENT: &str = "unsent";

/// In the row of a key update that this instance makes by itself
/// ([`crate::groups::renewal`]): the hash of the leaf key it renews, in hex.
pub const RENEWAL: &str = "renewal";

/// In a row set aside: what the relay refused its commit with.
const REFUSED_CODE: &str = "refused_code";
/// How long epochs lost to other members' commits don't count: as for a message
/// ([`crate::outbox::BEHIND_SECS`]).
const OUTRUN_SECS: i64 = 600;
/// In a person's change: since when its commits have lost epochs to other
/// members' ones (unix seconds).
const OUTRUN_SINCE: &str = "outrun_since";
/// In a person's change: when it last lost an epoch to one of them.
const OUTRUN_LAST: &str = "outrun_last";
/// In a person's change: how often [`OUTRUN_SECS`] have begun.
const OUTRUN_TIMES: &str = "outrun_times";
/// After how long without a lost epoch they begin again: an outage doesn't use
/// them up.
const OUTRUN_PAUSE_SECS: i64 = 60;
/// How often they may begin. With no limit, a relay and a member could keep a
/// change going without an end, one epoch at a time.
const MAX_OUTRUN_TIMES: i64 = 3;
/// In a person's change: how many tries it has lost to them after
/// [`OUTRUN_SECS`].
const OUTRUN_TRIES: &str = "outrun_tries";

/// How often in an epoch the runtime's own commits may take the place of one
/// the relay refused.
pub const MAX_REPLACED: u32 = 3;

/// The changes the runtime makes by itself: they may not take the place of a
/// refused commit without end ([`CommitHost::make_room`]), and a key update
/// gives way to every other.
pub(crate) const OWN_INTENTS: [&str; 4] = ["update", "proposals", "present", "drop_roles"];

/// How long a commit refused as out of date waits for the commit that won
/// its epoch before it is built again (`REBUILD_WAIT_SECS`).
pub const REBUILD_WAIT_SECS: f64 = 60.0;

/// How long an own commit's confirmation waits for the frames the relay
/// delivered before its answer (`CONFIRM_WAIT_SECS`).
pub const CONFIRM_WAIT_SECS: f64 = 30.0;

/// The fail code of a row nobody needs to hear about.
pub const BENIGN: &str = "benign";

/// The fail code of an Add whose Welcome can't reach the joiner.
pub const WELCOME_NOT_SENT: &str = "welcome_not_sent";

/// Where a group's own commit's confirmation is kept
/// (`own-commit-confirmed/{group}`).
#[must_use]
pub fn own_confirmed_key(group_id: &str) -> String {
    format!("own-commit-confirmed/{group_id}")
}

/// Where a group's count of epoch refusals with no winning commit is kept
/// (`no-winner/{group}`).
#[must_use]
pub fn no_winner_key(group_id: &str) -> String {
    format!("no-winner/{group_id}")
}

/// A relay's refusal of a send (`RelayError`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Refusal {
    /// Its code.
    pub code: crate::relay::RelayCode,
    /// The group's epoch at the relay, when it says.
    pub current_epoch: Option<u64>,
}

/// A commit the core built (`_build`'s answer).
#[derive(Clone, Debug, PartialEq)]
pub struct Built {
    /// The epoch it was built in.
    pub epoch: u64,
    /// Its message id.
    pub msg_id: String,
    /// Who the relay delivers it to, as the core gave it.
    pub routing: Json,
    /// The commit's bytes.
    pub commit: Vec<u8>,
    /// An Add's Welcome, if any.
    pub welcome: Option<Vec<u8>>,
}

impl From<agentconnect_core::group::CommitOut> for Built {
    /// The core's commit as `_build` reads it (`commit_out`): its routing
    /// as the binding's dict, `{"add": [...], "remove": [...]}`.
    fn from(out: agentconnect_core::group::CommitOut) -> Self {
        let names = |list: Vec<String>| Json::Array(list.into_iter().map(Json::String).collect());
        Self {
            epoch: out.epoch,
            msg_id: out.msg_id,
            routing: Json::Object(vec![
                ("add".into(), names(out.routing.add)),
                ("remove".into(), names(out.routing.remove)),
            ]),
            commit: out.commit,
            welcome: out.welcome,
        }
    }
}

/// The code of an Add not built because the joiner's KeyPackage ends too soon
/// ([`NotBuilt::KeyPackageEnds`]).
const KEY_PACKAGE_EXPIRING: &str = "key_package_expiring";

/// What became of a commit the relay refused, when it was to be kept
/// ([`CommitHost::keep_refused`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Keep {
    /// The core had merged it.
    Merged,
    /// It stays pending, or another commit took its place already.
    Kept,
}

/// Whether a new commit can be built beside one the relay refused
/// ([`CommitHost::make_room`]).
pub enum Room {
    /// Nothing is in its way (any more).
    Free,
    /// The refused commit makes this very change: its envelope, and an Add's
    /// Welcome. It is sent again as it was.
    Same(Json, Option<Json>),
    /// Not in this epoch, or the row was dropped meanwhile.
    Full,
}

/// Why a commit wasn't built.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NotBuilt {
    /// Nothing left to do: the leaves were committed, or the policy already
    /// says what the change asked for.
    Benign,
    /// This member may not make the change.
    Refused,
    /// The joiner's KeyPackage ends too soon to be added now: it has to ask
    /// again.
    KeyPackageEnds,
    /// Anything else.
    Other,
    /// A failure the core itself says may pass (its `transient` kind:
    /// storage, keys, randomness, an internal failure), or a panic in it.
    /// It says nothing about the change, so the row runs again with the
    /// intent kept, but it counts toward the row's tries as the relay's
    /// "not now" does ([`CommitHost::refused`]): once they run out the row
    /// fails, not built, so one that recurs can't hold the group's later
    /// commits for ever (`_build_commit`). Never a refusal.
    Transient,
    /// Not now, uncounted: what the builder reads failed in the runtime's
    /// own way that may pass (a store error, a node that stopped). The row
    /// is postponed with this [`Stop`] and the intent is kept. The Python
    /// runtime's outbox fails a row on such a store error instead; the Rust
    /// answer is the one kept.
    Retry(Stop),
    /// Not now, uncounted, and for as long as it takes: the build waits on
    /// a locked or unavailable keystore, which the human unlocking fixes.
    /// So that the rows of its lane behind it don't wait as long, a
    /// removal among them, the row moves to the end of the queue
    /// ([`CommitHost::requeue`]) and waits there, its intent kept.
    Requeue,
}

/// A failure of the core's.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CoreError {
    /// It may go away on its own (`_core_error(e) == "transient"`).
    Transient,
    /// It won't.
    Other(String),
}

/// What [`run_commit`] asks of the rest of the runtime.
#[allow(clippy::too_many_arguments)]
pub trait CommitHost: Sync {
    /// Whether this instance reported a mismatch in the group and its leave
    /// is under way (`MismatchLeaves.keeps`).
    ///
    /// # Errors
    ///
    /// The store's, as a stop.
    fn left_by_mismatch(&self, group_id: &str) -> Result<bool, Stop>;

    /// This instance's mailbox.
    fn mailbox(&self) -> &str;

    /// The clock, in unix seconds.
    fn now(&self) -> i64;

    /// A new random message id.
    fn new_msg_id(&self) -> String;

    /// [`CommitHost::build`] for row `seq`, and store what `payload` makes of
    /// the commit. The runtime does both in one step with a look at a
    /// removal's row: one that was taken back meanwhile isn't built.
    ///
    /// # Errors
    ///
    /// The build's, or the store's as a [`NotBuilt::Retry`].
    fn build_row(
        &self,
        seq: i64,
        group_id: &str,
        intent: &Json,
        payload: &mut dyn FnMut(Built) -> Json,
    ) -> Result<(), NotBuilt> {
        let out = self.build(group_id, intent)?;
        self.store_payload(seq, &payload(out))
            .map_err(NotBuilt::Retry)
    }

    // -- the store ---------------------------------------------------------

    /// The group, as stored now.
    ///
    /// # Errors
    ///
    /// The store's.
    fn group(&self, group_id: &str) -> Result<Option<GroupRow>, Stop>;

    /// The row `seq`, as stored now.
    ///
    /// # Errors
    ///
    /// The store's.
    fn outbox_row(&self, seq: i64) -> Result<Option<OutboxRow>, Stop>;

    /// Store row `seq`'s payload.
    ///
    /// # Errors
    ///
    /// The store's.
    fn store_payload(&self, seq: i64, payload: &Json) -> Result<(), Stop>;

    /// The value kept under `key`.
    ///
    /// # Errors
    ///
    /// The store's.
    fn kv_get(&self, key: &str) -> Result<Option<String>, Stop>;

    /// Keep `value` under `key`, in a transaction of its own.
    ///
    /// # Errors
    ///
    /// The store's.
    fn kv_set(&self, key: &str, value: &str) -> Result<(), Stop>;

    /// The inbox state of `sender`'s message `msg_id`, if recorded.
    ///
    /// # Errors
    ///
    /// The store's.
    fn inbox_state(&self, sender: &str, msg_id: &str) -> Result<Option<String>, Stop>;

    /// The join request `request_id`.
    ///
    /// # Errors
    ///
    /// The store's.
    fn approval(&self, request_id: &str) -> Result<Option<Approval>, Stop>;

    /// When the invite `invite_id` expires; `None` once it is revoked,
    /// confirmed by the relay or not, or no longer kept.
    ///
    /// # Errors
    ///
    /// The store's.
    fn invite_expires_at(&self, invite_id: &str) -> Result<Option<i64>, Stop>;

    /// Decide a join request.
    ///
    /// # Errors
    ///
    /// The store's.
    fn set_approval_status(&self, request_id: &str, status: &str) -> Result<(), Stop>;

    /// Set a member's display name.
    ///
    /// # Errors
    ///
    /// The store's.
    fn set_display_name(&self, group_id: &str, identity: &str, name: &str) -> Result<(), Stop>;

    /// In one transaction: queue the invite's consumption, a frame with
    /// `consume_id`, and store row `seq`'s payload.
    ///
    /// # Errors
    ///
    /// The store's.
    fn queue_consume(
        &self,
        invite_id: &str,
        consume_id: &str,
        seq: i64,
        payload: &Json,
    ) -> Result<(), Stop>;

    /// Wake the outbox: a row was queued.
    fn wake_outbox(&self);

    // -- the core ------------------------------------------------------------

    /// Build the commit `intent` asks for (`Engine._build`).
    ///
    /// # Errors
    ///
    /// [`NotBuilt`]: why it wasn't built.
    fn build(&self, group_id: &str, intent: &Json) -> Result<Built, NotBuilt>;

    /// The change of row `seq`, which was reported as failed, landed after all:
    /// tell it, naming the `commit_failed` it corrects. Told once, however
    /// often it is called.
    ///
    /// # Errors
    ///
    /// The store's.
    fn change_landed(&self, seq: i64, group: &GroupRow, intent: &Json) -> Result<(), Stop>;

    /// Whether the human revoked the invite, or it isn't known any more.
    ///
    /// # Errors
    ///
    /// The store's.
    fn invite_revoked(&self, invite_id: &str) -> Result<bool, Stop>;

    /// Whether a queued key update isn't to be made: something waits in the
    /// group that it gives way to, a change that the runtime doesn't make by
    /// itself or a leave, or so many old keys are kept that it makes none.
    ///
    /// # Errors
    ///
    /// The store's.
    fn gives_way(&self, group_id: &str) -> Result<bool, Stop>;

    /// Whether the key update of a row marked [`RENEWAL`] isn't to be built now:
    /// it would void votes that came since it was queued, or the key isn't
    /// `renews` any more, the one it was queued for. The row ends, and another
    /// is queued in its own time.
    ///
    /// # Errors
    ///
    /// The store's.
    fn renewal_held(&self, group_id: &str, renews: Option<&str>) -> Result<bool, Stop>;

    /// The key update of a row marked [`RENEWAL`] lost its epoch to another
    /// commit: whether it is built again at once. If not, the row ends, and
    /// another is queued in its own time.
    ///
    /// # Errors
    ///
    /// The store's.
    fn renewal_lost(&self, group_id: &str) -> Result<bool, Stop>;

    /// Before `row`'s commit is built: what becomes of one the relay refused
    /// in this epoch and that is still pending. It is discarded, and its row
    /// ends, unless it makes the same change or the runtime has replaced one
    /// [`MAX_REPLACED`] times in the epoch: a relay must not be able to have
    /// it build commits without end. A change the human made always goes. None
    /// is discarded before the relay's queue is read, since its own copy may be
    /// in there.
    ///
    /// # Errors
    ///
    /// [`Stop`].
    fn make_room(&self, row: &OutboxRow, group: &GroupRow) -> Result<Room, Stop>;

    /// Discard the group's pending commit; its failures are ignored.
    fn discard_pending_commit(&self, group_id: &str);

    /// After the relay refused this instance's commit `commit`, sent as
    /// `msg_id`, as out of date: note in the core that it is refused, unless
    /// the core merged it meanwhile, in one step under the core's lock.
    ///
    /// # Errors
    ///
    /// The core's.
    fn keep_refused(&self, group_id: &str, msg_id: &str, commit: &[u8]) -> Result<Keep, CoreError>;

    /// The pending commit `msg_id` is about to be sent, so its answer is open
    /// (again): the core seals nothing until it is there.
    ///
    /// # Errors
    ///
    /// The core's.
    fn answer_open(&self, group_id: &str, msg_id: &str) -> Result<(), CoreError>;

    /// Whether the epoch the group is in was started by `commit`.
    ///
    /// # Errors
    ///
    /// The core's.
    fn own_commit_merged(&self, group_id: &str, commit: &[u8]) -> Result<bool, CoreError>;

    /// [`own_commit_landed`], asked of the commit in `env` while its group is
    /// out of sync: the Python runtime asked nothing there.
    ///
    /// # Errors
    ///
    /// [`Stop`].
    fn commit_landed(&self, env: &Json) -> Result<bool, Stop>;

    /// Whether a commit of this instance's is pending.
    ///
    /// # Errors
    ///
    /// The core's.
    fn has_pending_commit(&self, group_id: &str) -> Result<bool, CoreError>;

    /// Whether the core's journal holds an `own_commit_confirmed` entry
    /// under `key`.
    ///
    /// # Errors
    ///
    /// The core's.
    fn journal_confirms(&self, key: &str) -> Result<bool, CoreError>;

    /// Merge the pending commit the relay accepted, journalled under `key`
    /// with `env`'s context; the group event's summary.
    ///
    /// # Errors
    ///
    /// The core's.
    fn confirm_pending_commit(
        &self,
        group_id: &str,
        msg_id: &str,
        key: &str,
        env: &Json,
    ) -> Result<Json, CoreError>;

    // -- the rest of the runtime ----------------------------------------------

    /// Send `frame` and wait for the relay's answer.
    fn request<'a>(
        &'a self,
        frame: Json,
        msg_id: &'a str,
    ) -> BoxFuture<'a, Result<Result<(), Refusal>, Stop>>;

    /// The relay answered row `seq`'s own send "not now".
    fn refused(&self, seq: i64, code: &str) -> Refused;

    /// The relay answered `commit`, the `msg_id` of row `seq`'s commit, with
    /// `internal`: whether it has done so for so long that no answer is to be expected
    /// ([`crate::outbox::Scheduler::never_answered`]).
    fn never_answered(&self, seq: i64, commit: &str) -> bool;

    /// Move row `seq`, not built, to the end of the queue and postpone it
    /// there ([`NotBuilt::Requeue`]), so its lane goes on without it.
    ///
    /// # Errors
    ///
    /// [`Stop`], when the row can't be moved: it is then postponed in
    /// place.
    fn requeue(&self, seq: i64) -> Result<(), Stop>;

    /// The relay refused a send to the group for good.
    fn on_group_refused<'a>(
        &'a self,
        group_id: &'a str,
        code: &'a str,
    ) -> BoxFuture<'a, Result<(), Stop>>;

    /// Emit an event about the group.
    fn emit<'a>(
        &'a self,
        group_id: &'a str,
        kind: &'a str,
        data: Json,
    ) -> BoxFuture<'a, Result<(), Stop>>;

    /// Mark the group out of sync (`Engine.mark_out_of_sync`).
    fn mark_out_of_sync<'a>(
        &'a self,
        group_id: &'a str,
        reason: &'a str,
        cause: &'a str,
    ) -> BoxFuture<'a, Result<(), Stop>>;

    /// Wait until the commit that won `built_epoch` has been processed, or
    /// a while.
    fn await_epoch<'a>(
        &'a self,
        group_id: &'a str,
        built_epoch: u64,
    ) -> BoxFuture<'a, Result<(), Stop>>;

    /// Whether this member is connected and has handled the relay's drain.
    fn drained(&self) -> bool;

    /// Wait until every frame the relay delivered before this answer has
    /// been handled (`_await_earlier_frames`).
    fn await_earlier_frames<'a>(&'a self, group_id: &'a str) -> BoxFuture<'a, Result<(), Stop>>;

    /// Settle the recorded fan-out copy of this own commit
    /// (`_settle_recorded`).
    fn settle_recorded<'a>(&'a self, env: &'a Json) -> BoxFuture<'a, Result<(), Stop>>;

    /// Finish a confirmed own commit's group event (`_finish`).
    fn finish<'a>(&'a self, env: &'a Json, summary: Json) -> BoxFuture<'a, Result<(), Stop>>;

    /// An approved knock's Add failed.
    ///
    /// # Errors
    ///
    /// The store's.
    fn knock_add_failed(&self, request_id: &str, code: &str) -> Result<(), Stop>;

    /// An approved knock's Add is in: its Welcome (`Knocks.after_add`).
    fn knock_after_add<'a>(
        &'a self,
        seq: i64,
        group: &'a GroupRow,
        intent: &'a Json,
        payload: &'a Json,
    ) -> BoxFuture<'a, Result<(), Stop>>;

    /// Whether a join whose Add the relay accepted may no longer be
    /// admitted (`_join_withdrawn`).
    ///
    /// # Errors
    ///
    /// The store's.
    fn join_withdrawn(&self, group_id: &str, approval: &Approval) -> Result<bool, Stop>;

    /// Remove again a joiner whose approval was withdrawn after its Add
    /// (`_undo_join`, which fails the intent).
    ///
    /// # Errors
    ///
    /// The store's.
    fn undo_join(
        &self,
        seq: i64,
        group: &GroupRow,
        intent: &Json,
        approval: &Approval,
    ) -> Result<(), Stop>;

    /// The Add is in but its Welcome can't reach the joiner
    /// (`_welcome_failed`, which fails the intent).
    ///
    /// # Errors
    ///
    /// The store's.
    fn welcome_failed(
        &self,
        seq: i64,
        group: &GroupRow,
        intent: &Json,
        approval: &Approval,
    ) -> Result<(), Stop>;
}

/// The last Welcome to a joiner goes this long before it stops waiting
/// ([`JOIN_CLOSED_GRACE_SECS`] after its invite's expiry), so it still
/// arrives (`WELCOME_MARGIN_SECS`).
pub const WELCOME_MARGIN_SECS: i64 = 30;

/// Retries of a Welcome: a "not now" answer, or the joiner's quota.
fn retry_welcome(code: &str) -> bool {
    retryable(code) || code == "quota_exceeded"
}

fn text<'a>(v: &'a Json, key: &str) -> Option<&'a str> {
    match v.get(key) {
        Some(Json::String(s)) => Some(s),
        _ => None,
    }
}

/// Python's `str()` of a JSON value.
fn py_str(v: Option<&Json>) -> String {
    match v {
        None | Some(Json::Null) => "None".into(),
        Some(Json::Bool(b)) => if *b { "True" } else { "False" }.into(),
        Some(Json::String(s)) => s.clone(),
        Some(other) => crate::pyjson::dumps(other),
    }
}

fn truthy(v: Option<&Json>) -> bool {
    match v {
        None | Some(Json::Null) => false,
        Some(Json::Bool(b)) => *b,
        Some(Json::Number(n)) => n.as_f64().is_some_and(|f| f != 0.0),
        Some(Json::String(s)) => !s.is_empty(),
        Some(Json::Array(items)) => !items.is_empty(),
        Some(Json::Object(members)) => !members.is_empty(),
    }
}

fn set(obj: &mut Json, key: &str, value: Json) {
    if let Json::Object(m) = obj {
        match m.iter_mut().find(|(k, _)| k == key) {
            Some(member) => member.1 = value,
            None => m.push((key.to_owned(), value)),
        }
    }
}

fn pop(obj: &mut Json, key: &str) {
    if let Json::Object(m) = obj {
        m.retain(|(k, _)| k != key);
    }
}

fn has(obj: &Json, key: &str) -> bool {
    obj.get(key).is_some()
}

fn epoch_of(env: &Json) -> Result<u64, Stop> {
    match env.get("epoch") {
        Some(Json::Number(n)) => n.as_u64().ok_or_else(|| Stop::Error("epoch".into())),
        _ => Err(Stop::Error("epoch".into())),
    }
}

/// The intent's type.
fn kind(intent: &Json) -> &str {
    text(intent, "type").unwrap_or_default()
}

/// The types of intent the runtime itself queues.
const INTENT_KINDS: [&str; 11] = [
    "add",
    "knock_add",
    "remove",
    "remove_instances",
    "update",
    "proposals",
    "withdraw_votes",
    "present",
    "role",
    "owner",
    "drop_roles",
];

/// The intent's type for a log line: one of the runtime's own, and `other` for
/// anything else, so what a row's payload says never reaches the log.
fn intent_kind(intent: &Json) -> &'static str {
    let found = kind(intent);
    INTENT_KINDS
        .iter()
        .find(|known| **known == found)
        .copied()
        .unwrap_or("other")
}

/// The row's intent failed: an Add's approval fails (one handed back to the
/// human stays pending), and an approved knock's Add is reported
/// (`_fail_intent`).
fn fail_intent<H: CommitHost + ?Sized>(host: &H, intent: &Json, code: &str) -> Result<(), Stop> {
    let request_id = py_str(intent.get("request_id"));
    match kind(intent) {
        "add" => {
            if host
                .approval(&request_id)?
                .is_some_and(|a| a.status == "approving")
            {
                host.set_approval_status(&request_id, "failed")?;
            }
        }
        "knock_add" => host.knock_add_failed(&request_id, code)?,
        _ => {}
    }
    Ok(())
}

/// An Add landed after its failure was told: its approval is where it was
/// before [`fail_intent`], so that what withdraws an approval is checked as
/// for any other Add.
fn reopen_approval<H: CommitHost + ?Sized>(host: &H, intent: &Json) -> Result<(), Stop> {
    let request_id = py_str(intent.get("request_id"));
    if kind(intent) == "add"
        && host
            .approval(&request_id)?
            .is_some_and(|a| a.status == "failed")
    {
        host.set_approval_status(&request_id, "approving")?;
    }
    Ok(())
}

/// Whether the core merged this own commit (`_own_commit_landed`): from the
/// MLS state, never from the envelope's keys.
///
/// # Errors
///
/// [`Stop::Transient`] for a core failure that may go away; the store's.
pub fn own_commit_landed<H: CommitHost + ?Sized>(host: &H, env: &Json) -> Result<bool, Stop> {
    own_commit_landed_with(host, env).map(|(landed, _)| landed)
}

/// [`own_commit_landed`], and the commit's bytes when it had to read them
/// (always when it didn't land): a discard that follows uses the same.
fn own_commit_landed_with<H: CommitHost + ?Sized>(
    host: &H,
    env: &Json,
) -> Result<(bool, Option<Vec<u8>>), Stop> {
    let group_id = py_str(env.get("group_id"));
    let msg_id = py_str(env.get("msg_id"));
    if host.kv_get(&own_confirmed_key(&group_id))?.as_deref() == Some(msg_id.as_str()) {
        return Ok((true, None));
    }
    let ct = agentconnect_core::encoding::b64_decode(&py_str(env.get("ct")), "ct")
        .map_err(|e| Stop::Error(e.to_string()))?;
    let answer = (|| {
        if host.own_commit_merged(&group_id, &ct)? {
            return Ok(true);
        }
        if host.has_pending_commit(&group_id)? {
            return Ok(false);
        }
        host.journal_confirms(&journal_key(host.mailbox(), &msg_id))
    })();
    match answer {
        Ok(landed) => Ok((landed, Some(ct))),
        Err(CoreError::Transient) => Err(Stop::Transient),
        Err(CoreError::Other(_)) => Ok((false, Some(ct))),
    }
}

/// A core failure the row can't go on after.
fn core_stop(e: CoreError) -> Stop {
    match e {
        CoreError::Transient => Stop::Transient,
        CoreError::Other(why) => Stop::Error(why),
    }
}

/// Whether the commit a queued row holds, if it holds one, is known to have
/// merged. In a group out of sync such a row is finished as any other: what
/// was lost came on top of it, or before, and undoes none of it.
fn landed_already<H: CommitHost + ?Sized>(host: &H, payload: &Json) -> Result<bool, Stop> {
    match payload.get("env") {
        Some(env) if *env != Json::Null => host.commit_landed(env),
        _ => Ok(false),
    }
}

/// Whether the inbox row under this own commit's key is its own: a row is
/// there and the commit merged (`_recorded_own`).
fn recorded_own<H: CommitHost + ?Sized>(host: &H, env: &Json) -> Result<bool, Stop> {
    let recorded = host
        .inbox_state(host.mailbox(), &py_str(env.get("msg_id")))?
        .is_some();
    Ok(recorded && own_commit_landed(host, env)?)
}

/// Merge an own commit the relay accepted (`_confirm_own`); `false`: it
/// neither merged nor can.
async fn confirm_own<H: CommitHost + ?Sized>(
    host: &H,
    group_id: &str,
    env: &Json,
) -> Result<bool, Stop> {
    let msg_id = py_str(env.get("msg_id"));
    if recorded_own(host, env)? {
        host.settle_recorded(env).await?;
        return Ok(true);
    }
    host.await_earlier_frames(group_id).await?;
    if recorded_own(host, env)? {
        // The fan-out copy was reached while waiting and confirmed it.
        host.settle_recorded(env).await?;
        return Ok(true);
    }
    let key = journal_key(host.mailbox(), &msg_id);
    match host.confirm_pending_commit(group_id, &msg_id, &key, env) {
        Ok(mut summary) => {
            set(&mut summary, "type", Json::from("own_commit_confirmed"));
            host.finish(env, summary).await?;
            Ok(true)
        }
        Err(CoreError::Transient) => Err(Stop::Transient),
        // Merged from the fan-out copy and finished there already, or not.
        Err(CoreError::Other(_)) => own_commit_landed(host, env),
    }
}

/// The relay accepted a commit that neither merged nor can: the group may
/// have moved to an epoch this instance can't enter (SPEC §8.3, "own commit
/// lost").
async fn own_commit_never_merged<H: CommitHost + ?Sized>(
    host: &H,
    group_id: &str,
    env: &Json,
) -> Result<(), Stop> {
    host.discard_pending_commit(group_id);
    let cause = format!(
        "out_of_sync/{group_id}/own_commit_lost/{}",
        py_str(env.get("epoch"))
    );
    host.mark_out_of_sync(group_id, "own_commit_lost", &cause)
        .await
}

/// The relay refused a commit it also delivered: reported, unless the
/// answer only said to try again (SPEC §7.1).
async fn report_refused_delivery<H: CommitHost + ?Sized>(
    host: &H,
    env: &Json,
    code: &str,
) -> Result<(), Stop> {
    if retryable(code) {
        return Ok(());
    }
    let group_id = py_str(env.get("group_id"));
    let cause = format!(
        "refused_delivered_commit/{group_id}/{}",
        py_str(env.get("epoch"))
    );
    host.emit(
        &group_id,
        "relay_misbehaviour",
        json_object! {"cause": cause, "reason": "refused_delivered_commit", "code": code},
    )
    .await
}

/// After the wait for the commit that won `built_epoch`: if none came
/// although this member is connected and drained, count it until the
/// group's epoch moves, and at [`NO_WINNER_LIMIT`] mark the group out of
/// sync (`_count_missing_winner`).
async fn count_missing_winner<H: CommitHost + ?Sized>(
    host: &H,
    group_id: &str,
    built_epoch: u64,
) -> Result<(), Stop> {
    let Some(group) = host.group(group_id)? else {
        return Ok(());
    };
    let moved = u64::try_from(group.epoch).map_or(true, |e| e > built_epoch);
    if group.status != "active" || group.out_of_sync || moved || !host.drained() {
        return Ok(());
    }
    let before = host.kv_get(&no_winner_key(group_id))?;
    let missed = match before.as_deref() {
        None | Some("") => 0,
        Some(n) => n.parse::<u32>().map_err(|e| Stop::Error(e.to_string()))?,
    } + 1;
    let group = crate::log::hid_str(Some(group_id));
    tracing::warn!(group = %group, count = missed, "no_winning_commit");
    host.kv_set(&no_winner_key(group_id), &missed.to_string())?;
    if missed >= NO_WINNER_LIMIT {
        let cause = format!("out_of_sync/{group_id}/no_winning_commit/{built_epoch}");
        host.mark_out_of_sync(group_id, "no_winning_commit", &cause)
            .await?;
    }
    Ok(())
}

/// Take the commit out of the row: it is dropped, and what the row asks for
/// may be built again.
fn drop_commit<H: CommitHost + ?Sized>(
    host: &H,
    row: &OutboxRow,
    payload: &mut Json,
) -> Result<(), Stop> {
    pop(payload, "env");
    pop(payload, "welcome");
    // The relay may have handed it on all the same: nobody is told that the
    // change failed, whatever becomes of the row.
    set(payload, COMMIT_DROPPED, Json::Bool(true));
    host.store_payload(row.seq, payload)
}

/// The relay refused the row's commit for good, and the core keeps it
/// pending (SPEC §8.3): how the row ended (`_discard_refused`).
async fn refused_for_good<H: CommitHost + ?Sized>(
    host: &H,
    row: &OutboxRow,
    group: &GroupRow,
    payload: &mut Json,
    refusal: &Refusal,
) -> Result<Ran, Stop> {
    let intent = payload.get("intent").cloned().unwrap_or(Json::Null);
    fail_intent(host, &intent, &refusal.code)?;
    set(
        payload,
        REFUSED_CODE,
        Json::String(refusal.code.to_string()),
    );
    host.store_payload(row.seq, payload)?;
    host.on_group_refused(&group.group_id, &refusal.code)
        .await?;
    Ok(Ran::Refused(refusal.code.to_string()))
}

/// The row's commit was sent often enough, each time answered with `code`: it
/// is no longer sent, and stays pending.
fn given_up<H: CommitHost + ?Sized>(
    host: &H,
    row: &OutboxRow,
    payload: &mut Json,
    code: &str,
) -> Result<Ran, Stop> {
    let intent = payload.get("intent").cloned().unwrap_or(Json::Null);
    fail_intent(host, &intent, "attempts_exhausted")?;
    set(payload, REFUSED_CODE, Json::from(code));
    host.store_payload(row.seq, payload)?;
    Ok(Ran::Refused("attempts_exhausted".into()))
}

/// What came of a commit refused as out of date ([`await_settled`]).
enum Settled {
    /// The core merged its own copy.
    Merged,
    /// The row goes on: with the same commit, unless another one won its
    /// epoch.
    Again,
    /// Another one won its epoch, and that isn't one of its tries.
    Overtaken,
    /// The row ended.
    Ended(Ran),
}

/// Another member's commit, which the core checked and merged, won the epoch
/// of the row's commit. Whether that isn't one of the row's tries: for
/// [`OUTRUN_SECS`] after the first one, for a change that a person makes. They
/// begin again if none was lost for [`OUTRUN_PAUSE_SECS`], as in an outage, but
/// only [`MAX_OUTRUN_TIMES`] in all. The payload holds the count, so that a restart
/// doesn't begin it again.
fn outrun(payload: &mut Json, now: i64) -> bool {
    let intent = payload.get("intent").cloned().unwrap_or(Json::Null);
    if OWN_INTENTS.contains(&kind(&intent)) {
        return false;
    }
    let held = |key| payload.get(key).and_then(number);
    let (mut since, last) = (held(OUTRUN_SINCE), held(OUTRUN_LAST));
    let times = held(OUTRUN_TIMES).unwrap_or(0);
    if last.is_some_and(|last| now.saturating_sub(last) >= OUTRUN_PAUSE_SECS)
        && times < MAX_OUTRUN_TIMES
    {
        since = None;
    }
    if since.is_none() {
        set(payload, OUTRUN_TIMES, Json::Number((times + 1).into()));
        set(payload, OUTRUN_SINCE, Json::Number(now.into()));
    }
    set(payload, OUTRUN_LAST, Json::Number(now.into()));
    let since = since.unwrap_or(now);
    // A clock that was set back gives no more time.
    if (0..OUTRUN_SECS).contains(&now.saturating_sub(since)) {
        return true;
    }
    let tries = outrun_tries(payload) + 1;
    set(payload, OUTRUN_TRIES, Json::Number(tries.into()));
    false
}

/// How many of the row's tries were lost to other members' commits.
fn outrun_tries(payload: &Json) -> u32 {
    let tries = payload.get(OUTRUN_TRIES).and_then(number);
    tries.and_then(|n| u32::try_from(n).ok()).unwrap_or(0)
}

fn number(value: &Json) -> Option<i64> {
    if let Json::Number(n) = value {
        n.as_i64()
    } else {
        None
    }
}

/// The relay refused the row's commit as out of date, and it is still
/// pending: wait for what settles it.
async fn await_settled<H: CommitHost + ?Sized>(
    host: &H,
    row: &OutboxRow,
    group: &GroupRow,
    payload: &mut Json,
    refusal: &Refusal,
) -> Result<Settled, Stop> {
    let env = payload.get("env").cloned().unwrap_or(Json::Null);
    let built_epoch = epoch_of(&env)?;
    // In the row: every lane waits, usually only until the winning commit
    // (already on its way) is processed.
    host.await_epoch(&group.group_id, built_epoch).await?;
    if own_commit_landed(host, &env)? {
        return Ok(Settled::Merged);
    }
    if refusal.current_epoch.unwrap_or(0) > built_epoch {
        count_missing_winner(host, &group.group_id, built_epoch).await?;
    }
    let ended = match host.outbox_row(row.seq)? {
        Some(current) if current.state == "queued" => None,
        // Failed from outside meanwhile: nothing is rebuilt or sent, and
        // nobody is told twice.
        Some(current) if current.state == "done" => Some(Ran::Done),
        _ => Some(Ran::Failed(BENIGN.into())),
    };
    // The epoch the group is in, if this member still follows it.
    let epoch = host
        .group(&group.group_id)?
        .filter(|g| g.status == "active" && !g.out_of_sync)
        .and_then(|g| u64::try_from(g.epoch).ok());
    let lost = ended.is_none() && epoch.is_some_and(|e| e > built_epoch);
    let free = lost && outrun(payload, host.now());
    if ended.is_some() || epoch != Some(built_epoch) {
        // Gone with the winner already, or of no more use.
        host.discard_pending_commit(&group.group_id);
        drop_commit(host, row, payload)?;
    }
    Ok(match ended {
        Some(ran) => Settled::Ended(ran),
        None if free => Settled::Overtaken,
        None => Settled::Again,
    })
}

/// Build the row's commit and store it, envelope and Welcome, before it is
/// sent (`_build_commit`); the fail code if it wasn't built.
fn build_commit<H: CommitHost + ?Sized>(
    host: &H,
    row: &OutboxRow,
    group: &GroupRow,
    payload: &mut Json,
) -> Result<Option<&'static str>, Stop> {
    let intent = payload.get("intent").cloned().unwrap_or(Json::Null);
    let mut stored = |out: Built| {
        let env = Json::Object(vec![
            ("v".into(), Json::Number(0.into())),
            ("kind".into(), Json::String("commit".into())),
            ("group_id".into(), Json::String(group.group_id.clone())),
            ("epoch".into(), Json::Number(out.epoch.into())),
            ("msg_id".into(), Json::String(out.msg_id)),
            ("sender".into(), Json::String(host.mailbox().into())),
            ("routing".into(), out.routing),
            (
                "ct".into(),
                Json::String(agentconnect_core::encoding::b64(&out.commit)),
            ),
        ]);
        set(payload, "env", env);
        if kind(&intent) == "update" {
            set(payload, UNSENT, Json::Bool(true));
        }
        if let Some(welcome) = out.welcome {
            set(
                payload,
                "welcome",
                Json::String(agentconnect_core::encoding::b64(&welcome)),
            );
        }
        payload.clone()
    };
    match host.build_row(row.seq, &group.group_id, &intent, &mut stored) {
        Ok(()) => Ok(None),
        Err(why) => {
            let code = match why {
                // Not now: postponed, nothing failed.
                NotBuilt::Retry(stop) => return Err(stop),
                // Not now, and not ahead of the rows queued since.
                NotBuilt::Requeue => {
                    host.requeue(row.seq)?;
                    return Err(Stop::Transient);
                }
                // Not now, counted: postponed until the row's tries run out.
                NotBuilt::Transient => match host.refused(row.seq, TRANSIENT_BUILD) {
                    // A build's "not now" never pauses the whole outbox.
                    Refused::Pause | Refused::Postpone => return Err(Stop::Transient),
                    Refused::Fail => {
                        tracing::warn!(
                            intent = intent_kind(&intent),
                            "commit_build_retries_exhausted"
                        );
                        "not_built"
                    }
                },
                NotBuilt::Benign => BENIGN,
                NotBuilt::Refused => "not_permitted",
                NotBuilt::KeyPackageEnds => KEY_PACKAGE_EXPIRING,
                NotBuilt::Other => "not_built",
            };
            // The joiner can do something about this one, so whoever approved
            // it hears of it by name.
            let why = match code {
                KEY_PACKAGE_EXPIRING => code,
                _ => "not_built",
            };
            fail_intent(host, &intent, why)?;
            Ok(Some(code))
        }
    }
}

/// After an Add is confirmed: send the Welcome, then consume the invite's
/// use, each step recorded in the row (`_commit_followups`). The fail code
/// if the Welcome can't go out, and the joiner is removed again.
async fn commit_followups<H: CommitHost + ?Sized>(
    host: &H,
    row: &OutboxRow,
    group: &GroupRow,
    intent: &Json,
    payload: &mut Json,
) -> Result<Option<&'static str>, Stop> {
    if kind(intent) == "knock_add" {
        host.knock_after_add(row.seq, group, intent, payload)
            .await?;
        return Ok(None);
    }
    let approval = if kind(intent) == "add" {
        host.approval(&py_str(intent.get("request_id")))?
    } else {
        None
    };
    let Some(approval) = approval else {
        return Ok(None);
    };
    // Between a failure and a late landing the human may have revoked the
    // invite.
    let unwanted = truthy(payload.get(LANDED_LATE)) && host.invite_revoked(&approval.invite_id)?;
    if !truthy(payload.get("welcome_sent"))
        && (unwanted || host.join_withdrawn(&group.group_id, &approval)?)
    {
        // Its rule stopped approving after the Add was sent: no Welcome,
        // and the joiner is removed again (ADR-007).
        host.undo_join(row.seq, group, intent, &approval)?;
        return Ok(Some("not_built"));
    }
    if has(payload, "welcome") && !truthy(payload.get("welcome_sent")) {
        let deadline = host
            .invite_expires_at(&approval.invite_id)?
            .map_or(0, |e| e + JOIN_CLOSED_GRACE_SECS - WELCOME_MARGIN_SECS);
        if host.now() >= deadline {
            // Checked before every try: a Welcome this late, or after the
            // invite was revoked, could reach a joiner that has stopped
            // waiting.
            host.welcome_failed(row.seq, group, intent, &approval)?;
            return Ok(Some(WELCOME_NOT_SENT));
        }
        if !has(payload, "welcome_msg_id") {
            set(payload, "welcome_msg_id", Json::String(host.new_msg_id()));
            host.store_payload(row.seq, payload)?;
        }
        let msg_id = payload.get("welcome_msg_id").cloned().unwrap_or(Json::Null);
        let welcome = Json::Object(vec![
            ("v".into(), Json::Number(0.into())),
            ("kind".into(), Json::String("welcome_wrapped".into())),
            ("group_id".into(), Json::String(group.group_id.clone())),
            ("msg_id".into(), msg_id.clone()),
            ("sender".into(), Json::String(host.mailbox().into())),
            (
                "to".into(),
                Json::Array(vec![Json::String(approval.mailbox_id.clone())]),
            ),
            (
                "ct".into(),
                payload.get("welcome").cloned().unwrap_or(Json::Null),
            ),
        ]);
        let frame = Json::Object(vec![
            ("t".into(), Json::String("send".into())),
            ("env".into(), welcome),
        ]);
        if let Err(refusal) = host.request(frame, &py_str(Some(&msg_id))).await? {
            if retry_welcome(&refusal.code) {
                // Not now: the same Welcome again after a backoff, until the
                // deadline above.
                return Err(if PAUSE_RELAY_ERRORS.contains(&refusal.code.known()) {
                    Stop::RateLimited
                } else {
                    Stop::Transient
                });
            }
            host.welcome_failed(row.seq, group, intent, &approval)?;
            return Ok(Some(WELCOME_NOT_SENT));
        }
        set(payload, "welcome_sent", Json::Bool(true));
        host.store_payload(row.seq, payload)?;
    }
    let request_id = py_str(intent.get("request_id"));
    host.set_approval_status(&request_id, "approved")?;
    host.set_display_name(&group.group_id, &approval.identity, &approval.display_name)?;
    let consume_id = host.new_msg_id();
    set(payload, "consume_queued", Json::Bool(true));
    host.queue_consume(&approval.invite_id, &consume_id, row.seq, payload)?;
    host.wake_outbox();
    Ok(None)
}

/// Build, send and confirm a commit row (`_run_commit`).
///
/// # Errors
///
/// [`Stop`], which leaves the row queued (it resumes from what it stored)
/// or fails it, as the outbox loop decides.
#[allow(clippy::too_many_lines)] // one Python method, step for step
pub async fn run_commit<H: CommitHost + ?Sized>(
    host: &H,
    row: &OutboxRow,
    group: &GroupRow,
) -> Result<Ran, Stop> {
    let mut payload = row.payload.clone();
    let intent = payload
        .get("intent")
        .cloned()
        .ok_or_else(|| Stop::Error("intent".into()))?;
    let (mut tries, mut outrun) = (outrun_tries(&payload), 0);
    while tries < MAX_COMMIT_ATTEMPTS {
        tries += 1;
        let current = host.group(&group.group_id)?;
        let goes_on = match &current {
            Some(c) if c.status == "active" => !c.out_of_sync || landed_already(host, &payload)?,
            _ => false,
        };
        if !goes_on {
            // An approval waiting on this Add fails now, not never.
            let reason = current
                .and_then(|c| c.out_of_sync_reason)
                .filter(|r| !r.is_empty())
                .unwrap_or_else(|| "out_of_sync".into());
            fail_intent(host, &intent, &reason)?;
            return Ok(Ran::Failed("out_of_sync".into()));
        }
        if kind(&intent) == "update"
            && (!has(&payload, "env") || truthy(payload.get(UNSENT)))
            && (host.gives_way(&group.group_id)?
                || (truthy(payload.get(RENEWAL))
                    && host.renewal_held(&group.group_id, text(&payload, RENEWAL))?))
        {
            if has(&payload, "env") {
                host.discard_pending_commit(&group.group_id);
                pop(&mut payload, "env");
                host.store_payload(row.seq, &payload)?;
            }
            return Ok(Ran::Failed(BENIGN.into()));
        }
        if !has(&payload, "env") {
            match host.make_room(row, group)? {
                Room::Free => {}
                Room::Full => return Ok(Ran::Failed(BENIGN.into())),
                Room::Same(env, welcome) => {
                    set(&mut payload, "env", env);
                    if let Some(welcome) = welcome {
                        set(&mut payload, "welcome", welcome);
                    }
                }
            }
        }
        if !has(&payload, "env")
            && let Some(code) = build_commit(host, row, group, &mut payload)?
        {
            return Ok(Ran::Failed(code.into()));
        }
        let env = payload.get("env").cloned().unwrap_or(Json::Null);
        if !truthy(payload.get("confirmed")) {
            // Not sent if it already merged: a crash came after the relay
            // accepted it (ADR-004), and it is finished from the journal.
            if !own_commit_landed(host, &env)? {
                if host.left_by_mismatch(&group.group_id)? {
                    // Reported between its build and here: the leave found
                    // no envelope in the row, and discards it.
                    return Err(Stop::LeftMeanwhile);
                }
                let frame = Json::Object(vec![
                    ("t".into(), Json::String("send".into())),
                    ("env".into(), env.clone()),
                ]);
                if truthy(payload.get(UNSENT)) {
                    pop(&mut payload, UNSENT);
                    host.store_payload(row.seq, &payload)?;
                }
                host.answer_open(&group.group_id, &py_str(env.get("msg_id")))
                    .map_err(core_stop)?;
                let answer = host.request(frame, &py_str(env.get("msg_id"))).await?;
                if host.left_by_mismatch(&group.group_id)? {
                    // Whatever the answer is: the leave settles the commit
                    // (SPEC 11.5), which is never built again.
                    return Err(Stop::LeftMeanwhile);
                }
                if let Err(refusal) = answer {
                    let (mut merged, ct) = own_commit_landed_with(host, &env)?;
                    if retryable(&refusal.code) && !merged {
                        // SPEC 8.3: the same bytes under the same msg_id,
                        // after a backoff.
                        if host.refused(row.seq, &refusal.code) == Refused::Pause {
                            return Err(Stop::RateLimited);
                        }
                        let msg_id = py_str(env.get("msg_id"));
                        if &*refusal.code != "internal" || !host.never_answered(row.seq, &msg_id) {
                            return Err(Stop::Transient);
                        }
                        // What the relay did with it isn't known. It ends as
                        // a refused one does, so that it can't hold the
                        // group's messages and changes up for ever.
                        if let Some(ct) = ct.as_deref() {
                            merged = host
                                .keep_refused(&group.group_id, &msg_id, ct)
                                .map_err(core_stop)?
                                == Keep::Merged;
                        }
                        if !merged {
                            return given_up(host, row, &mut payload, &refusal.code);
                        }
                    }
                    // Not merged means its bytes were read to tell: the same
                    // bytes are kept or discarded. Checked in one step with
                    // it: a merge landing between the two must not look like
                    // a refusal.
                    if let (false, Some(ct)) = (merged, ct.as_deref()) {
                        // A row whose envelope can't be read is an error, not
                        // a refusal.
                        epoch_of(&env)?;
                        let msg_id = py_str(env.get("msg_id"));
                        merged = host
                            .keep_refused(&group.group_id, &msg_id, ct)
                            .map_err(core_stop)?
                            == Keep::Merged;
                        if !merged && refusal.code != "epoch_conflict" {
                            return refused_for_good(host, row, group, &mut payload, &refusal)
                                .await;
                        }
                        if !merged {
                            let settled =
                                await_settled(host, row, group, &mut payload, &refusal).await?;
                            // Its commit is gone: another won.
                            if matches!(settled, Settled::Again | Settled::Overtaken)
                                && !has(&payload, "env")
                                && truthy(payload.get(RENEWAL))
                                && !host.renewal_lost(&group.group_id)?
                            {
                                return Ok(Ran::Failed(BENIGN.into()));
                            }
                            match settled {
                                Settled::Merged => merged = true,
                                Settled::Again => continue,
                                Settled::Overtaken => {
                                    tries -= 1;
                                    outrun += 1;
                                    if outrun < MAX_COMMIT_ATTEMPTS {
                                        continue;
                                    }
                                    // The other groups' rows have waited
                                    // long enough: soon again, uncounted.
                                    return Err(Stop::Transient);
                                }
                                Settled::Ended(ran) => return Ok(ran),
                            }
                        }
                    }
                    debug_assert!(merged);
                    // Its fan-out copy merged it while the relay's answer
                    // said no: finished as accepted, an Add's Welcome
                    // included (SPEC 8.3).
                    report_refused_delivery(host, &env, &refusal.code).await?;
                }
            }
            if !confirm_own(host, &group.group_id, &env).await? {
                own_commit_never_merged(host, &group.group_id, &env).await?;
                continue; // out of sync now: the row fails
            }
            if truthy(payload.get(LANDED_LATE)) {
                let code = py_str(payload.get(REFUSED_CODE));
                report_refused_delivery(host, &env, &code).await?;
                host.change_landed(row.seq, group, &intent)?;
                reopen_approval(host, &intent)?;
            }
            set(&mut payload, "confirmed", Json::Bool(true));
            host.store_payload(row.seq, &payload)?;
        }
        if !truthy(payload.get("consume_queued"))
            && let Some(code) = commit_followups(host, row, group, &intent, &mut payload).await?
        {
            return Ok(Ran::Failed(code.into()));
        }
        return Ok(Ran::Done);
    }
    if has(&payload, "env") && !truthy(payload.get("confirmed")) {
        // Refused as out of date each time, and nothing came that settles it.
        return given_up(host, row, &mut payload, "epoch_conflict");
    }
    fail_intent(host, &intent, "attempts_exhausted")?;
    Ok(Ran::Failed("attempts_exhausted".into()))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A log line names the intent's type only when it is one of the runtime's own: what a
    /// row's payload says otherwise (a long text, a secret) never reaches it.
    #[test]
    fn the_logged_intent_type_is_one_of_the_runtimes_own_or_other() {
        for known in INTENT_KINDS {
            let intent = json_object! {"type": known};
            assert_eq!(intent_kind(&intent), known);
        }
        for odd in [
            json_object! {"type": "a secret the payload carried"},
            json_object! {"type": Json::Number(7.into())},
            json_object! {"kind": "add"},
        ] {
            assert_eq!(intent_kind(&odd), "other", "{odd:?}");
        }
        assert_eq!(intent_kind(&Json::Null), "other");
    }

    /// A core failure that may pass leaves the row for its next run; another
    /// one ends it.
    #[test]
    fn a_row_goes_on_after_a_core_failure_only_if_it_may_pass() {
        assert_eq!(core_stop(CoreError::Transient), Stop::Transient);
        let other = CoreError::Other("forked".into());
        assert_eq!(core_stop(other), Stop::Error("forked".into()));
    }

    /// The core's commit reads as the binding's `commit_out` dict does:
    /// routing as `{"add": [...], "remove": [...]}`, keys in that order.
    #[test]
    fn a_core_commit_reads_as_the_bindings_dict() {
        let built = Built::from(agentconnect_core::group::CommitOut {
            commit: vec![1, 2],
            msg_id: "m-1".into(),
            epoch: 4,
            routing: agentconnect_core::group::Routing {
                add: vec!["mb-a".into()],
                remove: Vec::new(),
            },
            welcome: Some(vec![3]),
        });
        assert_eq!(
            crate::pyjson::dumps(&built.routing),
            r#"{"add": ["mb-a"], "remove": []}"#
        );
        assert_eq!((built.epoch, built.msg_id.as_str()), (4, "m-1"));
        assert_eq!((built.commit, built.welcome), (vec![1, 2], Some(vec![3])));
    }
    use crate::pyjson;

    fn json(text: &str) -> Json {
        pyjson::loads(text.as_bytes(), 64).unwrap()
    }

    #[test]
    fn the_truth_of_a_value_is_pythons() {
        for (text, truth) in [
            ("null", false),
            ("false", false),
            ("true", true),
            ("0", false),
            ("2", true),
            (r#""""#, false),
            (r#""x""#, true),
            ("[]", false),
            ("[0]", true),
            ("{}", false),
            (r#"{"a":0}"#, true),
        ] {
            assert_eq!(truthy(Some(&json(text))), truth, "{text}");
        }
        assert!(!truthy(None));
    }

    #[test]
    fn a_key_is_set_in_its_place_or_last_and_popped() {
        let mut payload = json(r#"{"a":1,"b":2}"#);
        set(&mut payload, "a", json("3"));
        set(&mut payload, "c", json("4"));
        assert_eq!(pyjson::dumps(&payload), r#"{"a": 3, "b": 2, "c": 4}"#);
        pop(&mut payload, "b");
        assert!(has(&payload, "a") && !has(&payload, "b"));
        // Neither touches what isn't an object.
        let mut other = json("[1]");
        set(&mut other, "k", json("true"));
        pop(&mut other, "k");
        assert_eq!(pyjson::dumps(&other), "[1]");
    }

    #[test]
    fn a_text_field_is_a_string_or_nothing() {
        let value = json(r#"{"s":"x","n":1}"#);
        assert_eq!(text(&value, "s"), Some("x"));
        assert_eq!(text(&value, "n"), None);
        assert_eq!(text(&value, "missing"), None);
    }
}
