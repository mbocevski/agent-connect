//! The runs of one engine (`agentconnect.runtime.sas.SasService`, SPEC
//! §11.3): the human's side, pairing and the reveal, the code, received
//! ceremony messages, the outbox's answers, epoch changes, the timer's pass
//! ([`step`]), the cadence Update's deferral ([`defer`]) and the start-up
//! recovery ([`recover`]). The host runs [`step`] when it is due, or when
//! woken ([`Host::wake`]).
//!
//! What a run keeps:
//!
//! - in memory ([`Runs`]): the run itself (it doesn't survive a restart),
//!   the ceremony budget and the siblings' commitments;
//! - in the store ([`crate::store::sas`]): the peers' commitments received
//!   and not answered yet, those answered in the current epoch, written
//!   before the reveal goes out, this instance's commitments not yet
//!   revealed, and the warning count per peer.
//!
//! **Human-only.** Starting a run, viewing it, answering its code
//! ([`confirm`], [`labels`], [`mismatch`]), saying the peer started and
//! cancelling take a [`Human`] proof, which only the human's token gives
//! ([`crate::tokens`]). The hooks the receive path, the outbox and the timer
//! call take none, and none of them hands back a code or a run.
//!
//! ```compile_fail
//! // No human-only call without the human's proof.
//! use agentconnect_runtime::sas::run::{self, Host, Runs};
//! fn agent(h: &mut dyn Host, runs: &mut Runs) {
//!     run::confirm(h, runs, "group", "run", "ac:v0:peer");
//! }
//! ```
//!
//! The core computes the commitments and the code
//! (`agentconnect_core::sas`, pinned by `testdata/sas-commit-reveal.json`);
//! a run passes it exactly the epoch, identities, instance and nonces it
//! names, and shows its answer unchanged ([`Host`]).

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::time::Duration;

use agentconnect_core::encoding::b64;
use agentconnect_core::sas::SasNonce;
use serde_json::{Map, Value};

use super::{
    ALWAYS_WARNING, BUDGET, BUDGET_WINDOW_SECS, ENDED_KEEP_SECS, HELD_TTL_SECS, MAX_EPOCH,
    MAX_RESTARTS, MAX_STEP_TRIES, NONCE_LEN, OWN_ENDS, PROPOSAL_PENDING, REPLICAS_TEXT,
    RUN_TIMEOUT_SECS, SAME_WINDOW_SECS, SAS_CANCEL, SAS_COMMIT, SAS_PAIR, SAS_REVEAL,
    SIBLING_WINDOW_SECS, STOP_TEXT, UNPAIRED_NOTICE_SECS, UNPAIRED_TEXT, UPDATE_DEFER_SECS,
    WARNING_STOP, WARNING_TEXT, canonical_b64, canonical_identity, label,
};
use crate::errors::{ApiError, status_for};
use crate::platform::{StorageError, Tx};
use crate::pyjson::Json;
use crate::store::outbox::{Reveal, Unsealed};
use crate::store::sas::Holding;
use crate::store::{self, MemberRow};
use crate::tokens::Human;

/// A commitment or a nonce.
type Bytes32 = [u8; NONCE_LEN];

/// Why a run's step failed.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The store failed.
    #[error(transparent)]
    Storage(#[from] StorageError),
    /// The core refused (another epoch, a member gone): the run ends.
    #[error("the core refused: {0}")]
    Core(String),
    /// A core failure that may pass (a panic, or its `transient` kind:
    /// storage, keys, randomness, internal): it says nothing about the run.
    /// A run's step meeting it is tried again on the timer's next pass,
    /// counted ([`MAX_STEP_TRIES`]); a message meeting it is tried again
    /// by the inbound worker; a route answers it `internal`.
    #[error("the core failed for now: {0}")]
    Transient(String),
    /// A value the run keeps isn't one it would write.
    #[error("unreadable SAS run state: {0}")]
    State(&'static str),
}

/// Why a human's request about a run wasn't done.
#[derive(Debug, thiserror::Error)]
pub enum RunError {
    /// It was refused: the answer the API gives.
    #[error("{0}")]
    Refused(ApiError),
    /// The run's step failed.
    #[error(transparent)]
    Failed(#[from] Error),
}

impl From<StorageError> for RunError {
    fn from(e: StorageError) -> Self {
        RunError::Failed(Error::Storage(e))
    }
}

fn refused(code: &str, message: impl Into<String>) -> RunError {
    RunError::Refused(ApiError::new(status_for(code), code, message))
}

/// A code, as the core renders it (SPEC §11.4).
#[derive(Clone, PartialEq, Eq)]
pub struct Code {
    /// The decimal rendering.
    pub decimal: String,
    /// The emoji, as indices into the SAS emoji table.
    pub emoji_indices: Vec<u8>,
}

crate::redact::redacting_debug!(Code {
    shown: [],
    hidden: [decimal, emoji_indices],
});

/// What a run needs from the runtime around it.
pub trait Host {
    /// The transaction the step runs in.
    fn tx(&mut self) -> &mut dyn Tx;
    /// Now, in unix seconds.
    fn now(&self) -> i64;
    /// How long the process has been running, by a clock that nobody sets
    /// ([`crate::platform::Timer::running`]).
    fn running(&self) -> Duration;
    /// This instance's identity.
    fn me(&self) -> &str;
    /// This instance's id (hex).
    fn instance(&self) -> &str;
    /// A fresh random id: 16 bytes, unpadded base64url.
    ///
    /// # Errors
    ///
    /// [`Error::Transient`] when the random source fails: the step ends at the
    /// call, so nothing is ever made of an id that doesn't exist.
    fn random_id(&mut self) -> Result<String, Error>;
    /// The group's status, if the store has the group.
    ///
    /// # Errors
    ///
    /// The store's failure.
    fn group_status(&mut self, group_id: &str) -> Result<Option<String>, Error>;
    /// The group's members as the store keeps them, by identity.
    ///
    /// # Errors
    ///
    /// The store's failure.
    fn members(&mut self, group_id: &str) -> Result<Vec<MemberRow>, Error>;
    /// The group's MLS epoch; 0 when the core refuses (`_core_epoch`).
    ///
    /// # Errors
    ///
    /// [`Error::Transient`] when the core can't read it now: never read
    /// as epoch 0, which a run's checks would take for another epoch.
    fn core_epoch(&mut self, group_id: &str) -> Result<u64, Error>;
    /// Whether an own commit of the group waits for the relay.
    ///
    /// # Errors
    ///
    /// [`Error::Core`].
    fn has_pending_commit(&mut self, group_id: &str) -> Result<bool, Error>;
    /// Whether proposals of the group wait for a commit.
    ///
    /// # Errors
    ///
    /// [`Error::Core`].
    fn has_pending_proposals(&mut self, group_id: &str) -> Result<bool, Error>;
    /// A fresh nonce.
    ///
    /// # Errors
    ///
    /// [`Error::Core`].
    fn sas_nonce(&mut self) -> Result<SasNonce, Error>;
    /// This instance's commitment for a run with `peer` in the group's
    /// current epoch (`Group::sas_commitment`).
    ///
    /// # Errors
    ///
    /// [`Error::Core`].
    fn sas_commitment(
        &mut self,
        group_id: &str,
        peer: &str,
        nonce: &SasNonce,
    ) -> Result<Bytes32, Error>;
    /// The code of a completed run (`Group::sas_code`).
    ///
    /// # Errors
    ///
    /// [`Error::Core`]: another epoch, or the peer instance isn't a member.
    fn sas_code(
        &mut self,
        group_id: &str,
        epoch: u64,
        nonce: &SasNonce,
        peer: &str,
        peer_instance: u64,
        peer_nonce: &Bytes32,
    ) -> Result<Code, Error>;
    /// The commitment `sender`'s `sender_instance` made to `peer` with
    /// `nonce` in `epoch` (`agentconnect_core::sas::commitment`): what a
    /// peer's reveal must match.
    ///
    /// # Errors
    ///
    /// [`Error::Core`].
    fn expected_commitment(
        &mut self,
        group_id: &str,
        epoch: u64,
        sender: &str,
        sender_instance: u64,
        peer: &str,
        nonce: &Bytes32,
    ) -> Result<Bytes32, Error>;
    /// Confirm the member's `instance` (hex), compared in `epoch` while the
    /// human saw it as `name`; whether it is still there as it was then (SPEC
    /// §11.5).
    ///
    /// # Errors
    ///
    /// The store's failure.
    fn confirm_instance(
        &mut self,
        group_id: &str,
        identity: &str,
        instance: &str,
        epoch: u64,
        name: Option<&str>,
    ) -> Result<bool, Error>;
    /// Queue one ceremony message: `inner` as the engine builds it for the
    /// human's origin, hop 0, `msg_id`, and the run's `sas` meta.
    ///
    /// # Errors
    ///
    /// The store's failure.
    fn enqueue(
        &mut self,
        group_id: &str,
        kind: &str,
        body: Json,
        to: Vec<String>,
        msg_id: String,
        meta: Json,
    ) -> Result<(), Error>;
    /// Tell a human-only event once the transaction commits.
    fn tell(&mut self, group_id: &str, kind: &str, data: Json);
    /// Wake the SAS timer.
    fn wake(&mut self);
    /// Fail what is queued and not sealed of `run`'s reveal and naming
    /// ([`store::outbox::withdraw_sas`]): never sent. What the reveal was.
    ///
    /// # Errors
    ///
    /// The store's failure.
    fn withdraw(&mut self, run: &str) -> Result<Reveal, Error>;
    /// Fail the queued ceremony messages of runs a restart ended
    /// (`Store.drop_queued_sas`): never sent. The reveals among them that
    /// weren't sealed.
    ///
    /// # Errors
    ///
    /// The store's failure.
    fn drop_queued_sas(&mut self) -> Result<Vec<Unsealed>, Error>;
}

/// One run of this instance with `peer` (SPEC §11.3): the Python's
/// `Run` dataclass, field for field.
#[allow(clippy::struct_excessive_bools)]
struct Run {
    id: String,
    group_id: String,
    peer: String,
    /// What the member called itself when its human started to compare, over
    /// restarts: the name they see, and the one that "same" records.
    name: Option<String>,
    started_at: i64,
    command: String,
    restart: u32,
    want_instance: Option<String>,
    epoch: Option<u64>,
    /// `None` once the run ended or the reveal is sealed.
    nonce: Option<SasNonce>,
    commitment: Option<Bytes32>,
    commit_accepted: bool,
    /// The peer instance (hex) and its commitment.
    paired: Option<(String, Vec<u8>)>,
    /// The paired instance named this run's commitment, or can't (up to 0.2.1).
    named: bool,
    reveal_queued: bool,
    /// The reveal is sealed: the nonce is spent.
    revealed: bool,
    peer_nonce: Option<Bytes32>,
    code: Option<Code>,
    shown_at: Option<i64>,
    /// `starting`, `waiting`, `exchanging`, `done` or `aborted`.
    state: &'static str,
    reason: Option<String>,
    warning: bool,
    committer: Option<String>,
    peer_started: bool,
    unpaired_told: bool,
    same_closed: bool,
    answered: bool,
    /// When the human answered "same", if they did: by the clock, and by
    /// [`Host::running`].
    same_at: Option<(i64, Duration)>,
    next: Option<String>,
    acknowledged: bool,
    /// A step's tries that met a core failure that may pass
    /// ([`MAX_STEP_TRIES`]).
    begin_tries: u32,
    code_tries: u32,
    /// A step that rolled back ended the run ([`Runs::back_to`]): the reason
    /// and the committer it ended with. What that step stored and told went
    /// back with it, so a later one does it again ([`settle`]).
    unsettled: Option<(String, Option<String>)>,
}

crate::redact::redacting_debug!(Run {
    shown: [
        id,
        group_id,
        peer,
        started_at,
        command,
        restart,
        want_instance,
        epoch,
        nonce,
        commitment,
        commit_accepted,
        paired,
        named,
        reveal_queued,
        revealed,
        code,
        shown_at,
        state,
        reason,
        warning,
        committer,
        peer_started,
        unpaired_told,
        same_closed,
        answered,
        same_at,
        next,
        acknowledged,
        begin_tries,
        code_tries,
        unsettled
    ],
    hidden: [name, peer_nonce],
});

impl Run {
    fn under_way(&self) -> bool {
        matches!(self.state, "starting" | "waiting" | "exchanging")
    }

    /// Paired, and the peer named this run's commitment: until then, for its
    /// human, the run is one that doesn't pair.
    fn joined(&self) -> bool {
        self.paired.is_some() && self.named
    }

    /// What its human saw the member as: its name then, else its identity.
    fn called(&self) -> &str {
        self.name
            .as_deref()
            .filter(|n| !n.is_empty())
            .unwrap_or(&self.peer)
    }

    fn epoch_or_zero(&self) -> u64 {
        self.epoch.unwrap_or(0)
    }
}

impl Run {
    /// This run without its nonce: what a [`Mark`] keeps of it.
    fn without_nonce(&self) -> Run {
        Run {
            nonce: None,
            id: self.id.clone(),
            group_id: self.group_id.clone(),
            peer: self.peer.clone(),
            name: self.name.clone(),
            started_at: self.started_at,
            command: self.command.clone(),
            restart: self.restart,
            want_instance: self.want_instance.clone(),
            epoch: self.epoch,
            commitment: self.commitment,
            commit_accepted: self.commit_accepted,
            paired: self.paired.clone(),
            named: self.named,
            reveal_queued: self.reveal_queued,
            revealed: self.revealed,
            peer_nonce: self.peer_nonce,
            code: self.code.clone(),
            shown_at: self.shown_at,
            state: self.state,
            reason: self.reason.clone(),
            warning: self.warning,
            committer: self.committer.clone(),
            peer_started: self.peer_started,
            unpaired_told: self.unpaired_told,
            same_closed: self.same_closed,
            answered: self.answered,
            same_at: self.same_at,
            next: self.next.clone(),
            acknowledged: self.acknowledged,
            begin_tries: self.begin_tries,
            code_tries: self.code_tries,
            unsettled: self.unsettled.clone(),
        }
    }
}

/// Where the runs were ([`Runs::mark`]): every run as it was, but for its
/// nonce, and what the runs hold besides. Nothing secret is kept.
#[derive(Debug)]
pub struct Mark {
    /// Each run then, without its nonce, and whether it had one.
    runs: Vec<(Run, bool)>,
    active: BTreeMap<(String, String), String>,
    siblings: BTreeMap<(String, String), (u64, i64)>,
    budgets: BTreeMap<SenderKey, VecDeque<i64>>,
    defer_since: BTreeMap<String, i64>,
    ended: BTreeMap<(String, String), (String, i64)>,
    epoch_due: BTreeMap<String, Option<String>>,
}

/// (group, sender identity, sender instance): an instance id is unique only
/// within its identity (SPEC §9.2), so every key carries both.
type SenderKey = (String, String, String);

/// The runs of one engine, and what they hold in memory. Insertion order is
/// kept where the Python's dicts make it count.
#[derive(Debug, Default)]
pub struct Runs {
    all: Vec<Run>,
    /// (group, peer) -> the run under way.
    active: BTreeMap<(String, String), String>,
    /// (group, peer) -> (epoch, when) another instance of this identity
    /// last committed to that peer.
    siblings: BTreeMap<(String, String), (u64, i64)>,
    budgets: BTreeMap<SenderKey, VecDeque<i64>>,
    /// group -> since when this instance defers commits that can wait.
    defer_since: BTreeMap<String, i64>,
    /// (group, run id) -> (peer, forgotten at): the tombstones of runs that
    /// showed a code, kept for [`ENDED_KEEP_SECS`]. Keyed by the group too,
    /// so one is found only in its own group.
    ended: BTreeMap<(String, String), (String, i64)>,
    /// group -> the committer of a merged commit whose epoch couldn't be
    /// read yet: its runs are judged on the timer's next pass.
    epoch_due: BTreeMap<String, Option<String>>,
}

impl Runs {
    /// No runs.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// **Tests only**: a run of `peer` that showed a code and was forgotten
    /// at `at`, as a pass leaves it (`forget`): the labels a human reports
    /// for it are acted on as codes that differ.
    #[cfg(test)]
    pub(crate) fn forgotten_for_tests(
        &mut self,
        group_id: &str,
        run_id: &str,
        peer: &str,
        at: i64,
    ) {
        self.ended.insert(
            (group_id.to_owned(), run_id.to_owned()),
            (peer.to_owned(), at),
        );
    }

    /// **Tests only**: the id of the run started last.
    #[cfg(test)]
    pub(crate) fn last_id_for_tests(&self) -> Option<String> {
        self.all.last().map(|r| r.id.clone())
    }

    /// How many runs there are, ended ones included.
    #[must_use]
    pub fn len(&self) -> usize {
        self.all.len()
    }

    /// Whether there are none.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.all.is_empty()
    }

    /// Where the runs are now, to come back to ([`Runs::back_to`]) when the
    /// transaction that changes them next rolls back. Nothing secret is
    /// kept: a run's nonce isn't.
    #[must_use]
    pub fn mark(&self) -> Mark {
        Mark {
            runs: self
                .all
                .iter()
                .map(|r| (r.without_nonce(), r.nonce.is_some()))
                .collect(),
            active: self.active.clone(),
            siblings: self.siblings.clone(),
            budgets: self.budgets.clone(),
            defer_since: self.defer_since.clone(),
            ended: self.ended.clone(),
            epoch_due: self.epoch_due.clone(),
        }
    }

    /// Back to `mark`, as the store went back with its transaction:
    /// - the runs started since are dropped, their nonces wiped, and those
    ///   forgotten since come back;
    /// - a run that had no nonce then has none now (a start rolled back
    ///   keeps no nonce), and is as it was;
    /// - a run whose nonce was spent since (ended, or its code derived) is
    ///   as it was but ended (`failed`): it can't go on without the nonce,
    ///   and no copy of one is kept. Its ids are returned, and the timer's
    ///   next pass ([`step`]) stores its end, and tells the human, with a
    ///   warning if its reveal was sealed;
    /// - the rest is as it was.
    pub fn back_to(&mut self, mark: Mark) -> Vec<String> {
        let mut failed = Vec::new();
        // By id: a step may have forgotten runs as well as started them.
        let mut now: BTreeMap<String, Run> =
            self.all.drain(..).map(|r| (r.id.clone(), r)).collect();
        for (then, had_nonce) in mark.runs {
            let (mut nonce, mut end) = (None, None);
            if let Some(mut r) = now.remove(&then.id) {
                nonce = r.nonce.take();
                // The end it met, or `failed` for one that had its code.
                end = r.unsettled.take().or_else(|| {
                    let reason = r.reason.take().filter(|_| r.state == "aborted")?;
                    Some((reason, r.committer.take()))
                });
            }
            let spent = had_nonce && nonce.is_none();
            let mut run = Run {
                nonce: if had_nonce { nonce } else { None },
                ..then
            };
            if spent {
                run.state = "aborted";
                run.reason = Some("failed".into());
                run.unsettled = end.or_else(|| Some(("failed".into(), None)));
                failed.push(run.id.clone());
            }
            self.all.push(run);
        }
        // What is left was started since: dropped, its nonce wiped.
        drop(now);
        self.active = mark.active;
        for id in &failed {
            self.active.retain(|_, active| active != id);
        }
        self.siblings = mark.siblings;
        self.budgets = mark.budgets;
        self.defer_since = mark.defer_since;
        self.ended = mark.ended;
        self.epoch_due = mark.epoch_due;
        failed
    }

    /// Count each time that is later than `now` as `now`: the clock was ahead then
    /// and was put back. So nothing lasts longer than its length from now on. The
    /// budgets see to theirs ([`within_budget`]).
    fn none_later(&mut self, now: i64) {
        for run in &mut self.all {
            run.started_at = run.started_at.min(now);
            run.shown_at = run.shown_at.map(|at| at.min(now));
            run.same_at = run.same_at.map(|(at, ran)| (at.min(now), ran));
        }
        let siblings = self.siblings.values_mut().map(|(_, at)| at);
        let ended = self.ended.values_mut().map(|(_, at)| at);
        for at in siblings.chain(ended).chain(self.defer_since.values_mut()) {
            *at = now.min(*at);
        }
    }

    fn find(&self, run_id: &str) -> Option<usize> {
        self.all.iter().position(|r| r.id == run_id)
    }

    /// The run of `group_id` with id `run_id`, if any.
    fn of_group(&self, group_id: &str, run_id: &str) -> Option<usize> {
        self.find(run_id)
            .filter(|&i| self.all[i].group_id == group_id)
    }

    fn active_run(&self, group_id: &str, peer: &str) -> Option<usize> {
        self.active
            .get(&(group_id.to_owned(), peer.to_owned()))
            .and_then(|id| self.find(id))
    }
}

/// `str.format` of a run's text: each `{key}` once, in one pass.
fn format_text(template: &str, values: &[(&str, &str)]) -> String {
    let mut out = String::with_capacity(template.len());
    let mut rest = template;
    'scan: while let Some(open) = rest.find('{') {
        out.push_str(&rest[..open]);
        let after = &rest[open..];
        for (key, value) in values {
            let token = format!("{{{key}}}");
            if after.starts_with(&token) {
                out.push_str(value);
                rest = &after[token.len()..];
                continue 'scan;
            }
        }
        out.push('{');
        rest = &after[1..];
    }
    out.push_str(rest);
    out
}

fn display_name(h: &mut dyn Host, group_id: &str, identity: &str) -> Result<Option<String>, Error> {
    Ok(h.members(group_id)?
        .into_iter()
        .find(|m| m.identity == identity)
        .and_then(|m| m.display_name))
}

/// What a run's member is called now that it changed its name since its human
/// started to compare; `None` if it has no name any more.
pub struct Renamed {
    /// Its name now.
    pub to: Option<String>,
}

crate::redact::redacting_debug!(Renamed {
    shown: [],
    hidden: [to]
});

/// What the run's member is called now, if that isn't what its human saw when
/// they started. `None` too for one that is gone.
fn renamed(h: &mut dyn Host, run: &Run) -> Result<Option<Renamed>, Error> {
    let members = h.members(&run.group_id)?;
    let Some(member) = members.into_iter().find(|m| m.identity == run.peer) else {
        return Ok(None);
    };
    let shown = |name: Option<&str>| name.and_then(crate::names::shown_name);
    let now = member.display_name.as_deref().and_then(crate::names::clean);
    Ok((shown(now.as_deref()) != shown(run.name.as_deref())).then_some(Renamed { to: now }))
}

/// What the run's human saw the member as, for as long as it is in the group.
fn seen_as(h: &mut dyn Host, run: &Run) -> Result<Json, Error> {
    let there = h
        .members(&run.group_id)?
        .iter()
        .any(|m| m.identity == run.peer);
    Ok(opt_text(run.name.as_deref().filter(|_| there)))
}

/// `_name`: a member's display name, else its identity.
fn name(h: &mut dyn Host, group_id: &str, identity: &str) -> Result<String, Error> {
    Ok(display_name(h, group_id, identity)?
        .filter(|n| !n.is_empty())
        .unwrap_or_else(|| identity.to_owned()))
}

/// The members whose commits ended the comparisons of a stop, as identities:
/// each once, in order.
fn stopped_by(committers: &[String]) -> Json {
    let each: BTreeSet<&String> = committers.iter().collect();
    Json::Array(each.into_iter().map(|c| text(c)).collect())
}

fn stop_text(
    h: &mut dyn Host,
    group_id: &str,
    peer: &str,
    committers: &[String],
) -> Result<String, Error> {
    let mut names: Vec<String> = committers
        .iter()
        .map(|c| name(h, group_id, c))
        .collect::<Result<_, _>>()?;
    names.sort_unstable();
    names.dedup();
    let said = if names.is_empty() {
        String::new()
    } else {
        format!(
            " The runs were ended by commits from: {}.",
            names.join(", ")
        )
    };
    let peer_name = name(h, group_id, peer)?;
    Ok(format_text(
        STOP_TEXT,
        &[("name", &peer_name), ("committers", &said)],
    ))
}

fn group_or_refuse(h: &mut dyn Host, group_id: &str) -> Result<(), RunError> {
    if h.group_status(group_id)?.as_deref() != Some("active") {
        return Err(refused("not_found", "no such active group"));
    }
    Ok(())
}

fn text(s: &str) -> Json {
    Json::String(s.to_owned())
}

fn opt_text(s: Option<&str>) -> Json {
    s.map_or(Json::Null, text)
}

fn opt_u64(n: Option<u64>) -> Json {
    n.map_or(Json::Null, |n| Json::Number(n.into()))
}

/// `_event`: tell `kind` about `run`, with `data` after its run, peer and
/// peer's name.
fn event(
    h: &mut dyn Host,
    runs: &Runs,
    i: usize,
    kind: &str,
    data: Vec<(String, Json)>,
) -> Result<(), Error> {
    let run = &runs.all[i];
    let (group_id, peer) = (run.group_id.clone(), run.peer.clone());
    let mut all = vec![
        ("run".to_owned(), text(&run.id)),
        ("peer".to_owned(), text(&peer)),
        ("peer_name".to_owned(), seen_as(h, run)?),
    ];
    all.extend(data);
    h.tell(&group_id, kind, Json::Object(all));
    Ok(())
}

fn close_same(runs: &mut Runs, group_id: &str, peer: &str) {
    for r in &mut runs.all {
        if r.group_id == group_id && r.peer == peer {
            r.same_closed = true;
        }
    }
}

/// `_send`: queue one ceremony message of `runs.all[i]` (inside a
/// transaction). It bypasses the safety policy: own sends don't count
/// against what this instance accepts, and ceremony messages carry no
/// content.
fn send(
    h: &mut dyn Host,
    runs: &Runs,
    i: usize,
    kind: &str,
    body: Json,
    to: Vec<String>,
) -> Result<(), Error> {
    let run = &runs.all[i];
    let msg_id = h.random_id()?;
    let meta = Json::Object(vec![
        ("run".into(), text(&run.id)),
        ("kind".into(), text(kind)),
        ("epoch".into(), opt_u64(run.epoch)),
    ]);
    let group_id = run.group_id.clone();
    h.enqueue(&group_id, kind, body, to, msg_id, meta)
}

/// Take back what is queued and not sealed of a run that ends: its reveal and
/// its naming of the peer's commitment. The store says what the reveal was, not
/// the run, which hears of its seal only after that is stored.
fn withdraw(h: &mut dyn Host, runs: &Runs, i: usize) -> Result<Reveal, Error> {
    if runs.all[i].revealed {
        return Ok(Reveal::Sealed);
    }
    h.withdraw(&runs.all[i].id)
}

/// `_end`: the run ends with `reason`.
fn end(h: &mut dyn Host, runs: &mut Runs, i: usize, reason: &str) -> Result<(), Error> {
    if withdraw(h, runs, i)? == Reveal::Sealed {
        runs.all[i].revealed = true;
    }
    let run = &mut runs.all[i];
    run.state = "aborted";
    run.reason = Some(reason.to_owned());
    run.nonce = None;
    let (group_id, peer, run_id) = (run.group_id.clone(), run.peer.clone(), run.id.clone());
    if let Some(c) = run.commitment {
        store::sas::forget_sent(h.tx(), &group_id, &c)?;
    }
    // Over with the run. A restart ends no run, so there it stays held.
    if let Some((instance, commitment)) = run.paired.clone() {
        store::sas::forget_held(h.tx(), &group_id, (&peer, &instance), &commitment)?;
    }
    let key = (group_id, peer);
    if runs.active.get(&key) == Some(&run_id) {
        runs.active.remove(&key);
    }
    Ok(())
}

/// `_warn`: count a warning with the run's peer, persisted; at
/// [`WARNING_STOP`] the runs with it stop.
/// One more warning with `peer`, persisted (`_count_warning`): the count
/// and the committers.
fn count_warning(
    h: &mut dyn Host,
    group_id: &str,
    peer: &str,
    committer: Option<&str>,
) -> Result<(i64, Vec<String>), Error> {
    let (count, mut committers) = store::sas::warnings(h.tx(), group_id, peer)?;
    if let Some(c) = committer {
        committers.push(c.to_owned());
    }
    store::sas::set_warnings(h.tx(), group_id, peer, count + 1, &committers)?;
    Ok((count + 1, committers))
}

fn warn(h: &mut dyn Host, runs: &mut Runs, i: usize, committer: Option<&str>) -> Result<(), Error> {
    runs.all[i].warning = true;
    let (group_id, peer) = (runs.all[i].group_id.clone(), runs.all[i].peer.clone());
    close_same(runs, &group_id, &peer);
    let (count, committers) = count_warning(h, &group_id, &peer, committer)?;
    if count >= WARNING_STOP {
        let text_ = stop_text(h, &group_id, &peer, &committers)?;
        event(
            h,
            runs,
            i,
            "sas_stopped",
            vec![
                ("committers".into(), stopped_by(&committers)),
                ("text".into(), text(&text_)),
            ],
        )?;
    }
    Ok(())
}

/// `_abort`: the run ends with `reason`, a warning or not (SPEC §11.3).
fn abort(
    h: &mut dyn Host,
    runs: &mut Runs,
    i: usize,
    reason: &str,
    committer: Option<&str>,
) -> Result<(), Error> {
    end(h, runs, i, reason)?;
    let run = &runs.all[i];
    let mut warning =
        ALWAYS_WARNING.contains(&reason) || (run.revealed && !OWN_ENDS.contains(&reason));
    if reason == "timed_out" && !run.joined() && run.peer_started {
        warning = true;
    }
    // Only an epoch change names its committer to the human; a warning
    // counts whatever committer it was given.
    let told = if reason == "epoch_changed" {
        committer
    } else {
        None
    };
    runs.all[i].committer = told.map(str::to_owned);
    runs.all[i].warning = warning;
    if warning {
        warn(h, runs, i, committer)?;
    }
    let data = vec![
        ("reason".to_owned(), text(reason)),
        ("warning".to_owned(), Json::Bool(warning)),
        ("committer".to_owned(), opt_text(told)),
    ];
    event(h, runs, i, "sas_aborted", data)
}

/// Do what the end of a run asks for, once a step that ended it rolled back:
/// its peer hears that its commitment is over, or, once its reveal is sealed,
/// the human gets the warning. A run ends once, so this does nothing for any
/// other.
fn settle(h: &mut dyn Host, runs: &mut Runs, i: usize) -> Result<(), Error> {
    let Some((reason, committer)) = runs.all[i].unsettled.take() else {
        return Ok(());
    };
    let reveal = withdraw(h, runs, i)?;
    let group_id = runs.all[i].group_id.clone();
    if h.group_status(&group_id)?.as_deref() == Some("active") {
        send_cancel(h, runs, i, reveal)?;
    }
    abort(h, runs, i, &reason, committer.as_deref())
}

fn pairable(
    h: &mut dyn Host,
    runs: &Runs,
    i: usize,
    instance: &str,
    commitment: &[u8],
) -> Result<bool, Error> {
    let run = &runs.all[i];
    if run.state != "waiting"
        || run.paired.is_some()
        || run.want_instance.as_deref().is_some_and(|w| w != instance)
    {
        return Ok(false);
    }
    let (group_id, epoch) = (run.group_id.clone(), run.epoch_or_zero());
    Ok(!store::sas::answered(h.tx(), &group_id, epoch, commitment)?)
}

/// Step 2: the run pairs with `commitment` of `instance`. `named`: that names
/// this run's own, or its sender can't.
fn pair(
    h: &mut dyn Host,
    runs: &mut Runs,
    i: usize,
    instance: &str,
    commitment: Vec<u8>,
    named: bool,
) -> Result<(), Error> {
    runs.all[i].paired = Some((instance.to_owned(), commitment));
    runs.all[i].named = named;
    runs.all[i].state = "exchanging";
    event(
        h,
        runs,
        i,
        "sas_paired",
        vec![("peer_instance".into(), text(instance))],
    )?;
    maybe_reveal(h, runs, i)
}

/// Tell the paired instance which of its commitments this run answers: this
/// run's own went out before it was known.
fn name_theirs(h: &mut dyn Host, runs: &Runs, i: usize) -> Result<(), Error> {
    let run = &runs.all[i];
    let (Some((_, theirs)), Some(own)) = (&run.paired, &run.commitment) else {
        return Ok(());
    };
    let body = Json::Object(vec![
        ("answers".into(), text(&b64(theirs))),
        ("commitment".into(), text(&b64(own))),
        ("epoch".into(), opt_u64(run.epoch)),
    ]);
    let peer = run.peer.clone();
    send(h, runs, i, SAS_PAIR, body, vec![peer])
}

/// Whether this instance's commitment `own` is on record as sent and not
/// revealed. The store is asked, not the run: a transaction that queued the
/// reveal may have taken effect though its commit reported an error, and the
/// run went back to before it.
fn unrevealed(h: &mut dyn Host, group_id: &str, own: Option<[u8; 32]>) -> Result<bool, Error> {
    Ok(store::sas::sent(h.tx())?
        .iter()
        .any(|s| s.group_id == group_id && own.is_some_and(|c| s.commitment == c)))
}

/// Step 3: the reveal, once paired, once the relay accepted this instance's
/// commitment and once the peer named it: a run that ended names none, so it
/// is never revealed to. The answered commitment is stored, and no longer
/// held, in the same transaction that queues the reveal, so before the reveal
/// goes out.
fn maybe_reveal(h: &mut dyn Host, runs: &mut Runs, i: usize) -> Result<(), Error> {
    let run = &runs.all[i];
    let Some((instance, commitment)) = run.paired.clone() else {
        return Ok(());
    };
    if run.reveal_queued || !run.commit_accepted || !run.named || !run.under_way() {
        return Ok(());
    }
    let (group_id, own) = (run.group_id.clone(), run.commitment);
    if !unrevealed(h, &group_id, own)? {
        // The peer may know the nonce: revealed again, for a commitment made
        // since, it would give the peer a second try at the code.
        return abort(h, runs, i, "failed", None);
    }
    let run = &runs.all[i];
    let nonce = run
        .nonce
        .as_ref()
        .ok_or(Error::State("an under-way run's nonce"))?;
    let body = Json::Object(vec![
        ("answers".into(), text(&b64(&commitment))),
        ("epoch".into(), opt_u64(run.epoch)),
        ("nonce".into(), text(&b64(nonce.expose()))),
    ]);
    let (epoch, peer) = (run.epoch_or_zero(), run.peer.clone());
    let own = own.map_or_else(Vec::new, |c| c.to_vec());
    store::sas::add_answered(h.tx(), &group_id, epoch, &commitment)?;
    store::sas::forget_held(h.tx(), &group_id, (&peer, &instance), &commitment)?;
    store::sas::forget_sent(h.tx(), &group_id, &own)?;
    send(h, runs, i, SAS_REVEAL, body, vec![peer])?;
    runs.all[i].reveal_queued = true;
    Ok(())
}

fn instance_number(hex: &str) -> Result<u64, Error> {
    u64::from_str_radix(hex, 16).map_err(|_| Error::State("an instance id"))
}

/// Step 5: the code, under this epoch's authenticator only.
fn maybe_done(h: &mut dyn Host, runs: &mut Runs, i: usize) -> Result<(), Error> {
    let run = &runs.all[i];
    let (Some((instance, _)), Some(peer_nonce)) = (run.paired.clone(), run.peer_nonce) else {
        return Ok(());
    };
    // An ended run, or one with its code, derives none.
    if !run.revealed || !run.under_way() || run.code.is_some() {
        return Ok(());
    }
    let nonce = run
        .nonce
        .as_ref()
        .ok_or(Error::State("a revealed run's nonce"))?;
    let (group_id, peer) = (run.group_id.clone(), run.peer.clone());
    let got = h.sas_code(
        &group_id,
        run.epoch_or_zero(),
        nonce,
        &peer,
        instance_number(&instance)?,
        &peer_nonce,
    );
    let code = match got {
        Ok(code) => code,
        // No code from this try. The SAS timer tries again, until the tries
        // run out: then the run fails, and shows none.
        Err(Error::Transient(why)) => {
            runs.all[i].code_tries += 1;
            if runs.all[i].code_tries < MAX_STEP_TRIES {
                tracing::info!(error = %why, "sas_code_retry");
                h.wake();
                return Ok(());
            }
            tracing::info!(error = %why, "sas_code_failed");
            return abort(h, runs, i, "failed", None);
        }
        // Another epoch by now, or the peer instance left: no code.
        Err(Error::Core(_)) => return abort(h, runs, i, "epoch_changed", None),
        Err(e) => return Err(e),
    };
    let now = h.now();
    let run = &mut runs.all[i];
    run.code = Some(code);
    run.shown_at = Some(now);
    let own = run.commitment.map_or_else(Vec::new, |c| c.to_vec());
    store::sas::forget_sent(h.tx(), &group_id, &own)?;
    let run = &mut runs.all[i];
    run.state = "done";
    run.nonce = None;
    runs.active.remove(&(group_id, peer));
    event(h, runs, i, "sas_code", Vec::new())
}

/// `_begin`: step 1 once no own commit and no proposal is pending: the
/// nonce and the commitment.
fn begin(h: &mut dyn Host, runs: &mut Runs, i: usize) -> Result<(), Error> {
    let group_id = runs.all[i].group_id.clone();
    if h.group_status(&group_id)?.as_deref() != Some("active") {
        return abort(h, runs, i, "group_gone", None);
    }
    let peer = runs.all[i].peer.clone();
    let waits = h
        .has_pending_commit(&group_id)
        .and_then(|c| Ok(c || h.has_pending_proposals(&group_id)?));
    // Kept only together, just before the commitment is sent: a try that
    // fails leaves nothing stored or sent, so the next one draws its own
    // nonce and commitment.
    let made = match waits {
        // Waits: begun after the commit is confirmed or discarded, or once
        // the pending proposals are committed.
        Ok(true) => return Ok(()),
        Ok(false) => h.core_epoch(&group_id).and_then(|epoch| {
            let nonce = h.sas_nonce()?;
            Ok((epoch, h.sas_commitment(&group_id, &peer, &nonce)?, nonce))
        }),
        Err(e) => Err(e),
    };
    let (epoch, commitment, nonce) = match made {
        Ok(made) => made,
        Err(e @ (Error::Core(_) | Error::Transient(_))) => {
            runs.all[i].begin_tries += 1;
            if matches!(e, Error::Transient(_)) && runs.all[i].begin_tries < MAX_STEP_TRIES {
                // Still starting: the SAS timer tries again on its next pass.
                tracing::info!("sas_begin_retry");
                return Ok(());
            }
            tracing::info!("sas_begin_failed");
            return abort(h, runs, i, "failed", None);
        }
        Err(e) => return Err(e),
    };
    let run = &mut runs.all[i];
    run.epoch = Some(epoch);
    run.nonce = Some(nonce);
    run.commitment = Some(commitment);
    run.state = "waiting";
    // A commitment held from before the run (the peer's human started first),
    // the oldest first. It stays held until it is answered or the run ends: a
    // restart before then must not lose it.
    let now = h.now();
    store::sas::expire_held(h.tx(), now, HELD_TTL_SECS)?;
    let mut answers = None;
    for held in store::sas::held(h.tx(), &group_id, &peer, epoch)? {
        if pairable(h, runs, i, &held.instance, &held.commitment)? {
            answers = Some(held);
            break;
        }
    }
    let body = Json::Object(vec![
        (
            "answers".into(),
            opt_text(answers.as_ref().map(|a| b64(&a.commitment)).as_deref()),
        ),
        ("commitment".into(), text(&b64(&commitment))),
        ("epoch".into(), Json::Number(epoch.into())),
        ("peer".into(), text(&peer)),
    ]);
    let sent = store::sas::Sent {
        group_id: group_id.clone(),
        epoch,
        peer: peer.clone(),
        commitment: commitment.to_vec(),
        at: now,
    };
    // Kept until the reveal or the end, so that a restart can cancel it.
    store::sas::add_sent(h.tx(), &sent)?;
    send(h, runs, i, SAS_COMMIT, body, vec![peer])?;
    match answers {
        Some(a) => pair(h, runs, i, &a.instance, a.commitment, !a.names),
        None => Ok(()),
    }
}

/// Refuse a run with the member of `key` in this epoch, or so soon after one
/// by another instance of this identity.
fn may_begin(h: &mut dyn Host, runs: &mut Runs, key: &(String, String)) -> Result<(), RunError> {
    // One that may pass is the route's `internal`: the human asks again.
    let epoch = h.core_epoch(&key.0)?;
    if epoch > MAX_EPOCH {
        return Err(refused(
            "bad_request",
            "the group's epoch is beyond a run's range",
        ));
    }
    runs.none_later(h.now());
    if let Some((e, at)) = runs.siblings.get(key)
        && *e == epoch
        && h.now() - at < SIBLING_WINDOW_SECS
    {
        return Err(refused(
            "conflict",
            "another instance of your identity is comparing codes with this member",
        ));
    }
    Ok(())
}

/// `start`, also for a restart: `after` is the run this one restarts (same
/// command).
fn start_run(
    h: &mut dyn Host,
    runs: &mut Runs,
    group_id: &str,
    peer: &str,
    instance: Option<&str>,
    acknowledge: bool,
    after: Option<usize>,
) -> Result<usize, RunError> {
    let restart = after.map_or(0, |a| runs.all[a].restart + 1);
    group_or_refuse(h, group_id)?;
    if peer == h.me() {
        return Err(refused(
            "bad_request",
            "a run with one's own identity is refused",
        ));
    }
    let members = h.members(group_id)?;
    let Some(member) = members.iter().find(|m| m.identity == peer) else {
        return Err(refused("not_found", "no such member"));
    };
    let name = after.map_or_else(|| member.display_name.clone(), |a| runs.all[a].name.clone());
    if let Some(want) = instance
        && !member
            .instances
            .iter()
            .any(|i| python_str(i.get("instance_id")) == want)
    {
        return Err(refused("not_found", "no such instance of this member"));
    }
    let key = (group_id.to_owned(), peer.to_owned());
    if runs.active.contains_key(&key) {
        return Err(refused(
            "conflict",
            "a comparison with this member is under way",
        ));
    }
    may_begin(h, runs, &key)?;
    // A warning that rolled back with its step counts here too.
    for i in 0..runs.all.len() {
        if runs.all[i].group_id == group_id && runs.all[i].peer == peer {
            settle(h, runs, i)?;
        }
    }
    let (count, committers) = store::sas::warnings(h.tx(), group_id, peer)?;
    if count >= WARNING_STOP && !acknowledge && restart == 0 {
        let text_ = stop_text(h, group_id, peer, &committers)?;
        return Err(refused("sas_stopped", text_));
    }
    let now = h.now();
    let run_id = h.random_id()?;
    let command = match after {
        Some(a) => runs.all[a].command.clone(),
        None => h.random_id()?,
    };
    // SPEC §11.5: a new run ends the "same" window of earlier ones.
    close_same(runs, group_id, peer);
    runs.all.push(Run {
        id: run_id.clone(),
        group_id: group_id.to_owned(),
        peer: peer.to_owned(),
        name,
        started_at: now,
        command,
        restart,
        want_instance: instance.map(str::to_owned),
        epoch: None,
        nonce: None,
        commitment: None,
        commit_accepted: false,
        paired: None,
        named: false,
        reveal_queued: false,
        revealed: false,
        peer_nonce: None,
        code: None,
        shown_at: None,
        state: "starting",
        reason: None,
        warning: false,
        committer: None,
        peer_started: false,
        unpaired_told: false,
        same_closed: false,
        answered: false,
        same_at: None,
        next: None,
        acknowledged: acknowledge,
        begin_tries: 0,
        code_tries: 0,
        unsettled: None,
    });
    let i = runs.all.len() - 1;
    runs.active.insert(key, run_id);
    begin(h, runs, i)?;
    h.wake();
    Ok(i)
}

/// Python's `str()` of a stored instance id.
fn python_str(v: Option<&Value>) -> String {
    match v {
        None | Some(Value::Null) => "None".into(),
        Some(Value::String(s)) => s.clone(),
        Some(other) => other.to_string(),
    }
}

/// How often the clock is looked at while a comparison is under way or its code
/// can still be answered: put back, it adds no more than this to their time.
const CLOCK_LOOK_SECS: i64 = 60;

fn answerable(run: &Run, now: i64) -> bool {
    run.state == "done"
        && run.shown_at.is_some_and(|at| now - at <= SAME_WINDOW_SECS)
        && !run.same_closed
        && !run.answered
}

/// Whether its human can still confirm further devices by `run`: for as long
/// after the answer "same" as either clock says. The one that is shown may be
/// put back, and the other may stand still while the machine sleeps.
fn vouches(run: &Run, now: i64, running: Duration) -> bool {
    !run.same_closed
        && run.same_at.is_some_and(|(at, ran)| {
            now - at <= SAME_WINDOW_SECS
                && running.saturating_sub(ran).as_secs() <= SAME_WINDOW_SECS.unsigned_abs()
        })
}

fn view_of(h: &mut dyn Host, runs: &Runs, i: usize) -> Result<Json, Error> {
    let run = &runs.all[i];
    let now = h.now();
    let (group_id, peer) = (run.group_id.clone(), run.peer.clone());
    let (count, committers) = store::sas::warnings(h.tx(), &group_id, &peer)?;
    let unpaired = run.under_way() && !run.joined() && run.unpaired_told;
    let stopped = count >= WARNING_STOP;
    let mut out = vec![
        ("run".to_owned(), text(&run.id)),
        ("group_id".to_owned(), text(&group_id)),
        ("peer".to_owned(), text(&peer)),
        ("peer_name".to_owned(), seen_as(h, run)?),
        ("epoch".to_owned(), opt_u64(run.epoch)),
        ("state".to_owned(), text(run.state)),
        ("unpaired".to_owned(), Json::Bool(unpaired)),
        ("peer_started".to_owned(), Json::Bool(run.peer_started)),
        ("reason".to_owned(), opt_text(run.reason.as_deref())),
        ("warning".to_owned(), Json::Bool(run.warning)),
        ("committer".to_owned(), opt_text(run.committer.as_deref())),
        ("next".to_owned(), opt_text(run.next.as_deref())),
        ("warnings".to_owned(), Json::Number(count.into())),
        ("stopped".to_owned(), Json::Bool(stopped)),
        ("answerable".to_owned(), Json::Bool(answerable(run, now))),
        (
            "expires_at".to_owned(),
            Json::Number((run.started_at + RUN_TIMEOUT_SECS).into()),
        ),
    ];
    if let Some(Renamed { to: now }) = renamed(h, run)? {
        out.push(("renamed_to".to_owned(), opt_text(now.as_deref())));
    }
    if let Some((instance, _)) = &run.paired {
        out.push(("peer_instance".to_owned(), text(instance)));
    }
    if let Some(code) = &run.code {
        out.push((
            "sas".to_owned(),
            Json::Object(vec![
                ("decimal".into(), text(&code.decimal)),
                (
                    "emoji_indices".into(),
                    Json::Array(
                        code.emoji_indices
                            .iter()
                            .map(|n| Json::Number((*n).into()))
                            .collect(),
                    ),
                ),
            ]),
        ));
        let peer_label = label(run.paired.as_ref().map_or("", |(i, _)| i.as_str()));
        out.push((
            "labels".to_owned(),
            Json::Object(vec![
                ("self".into(), text(&label(h.instance()))),
                ("peer".into(), text(&peer_label)),
            ]),
        ));
    }
    if stopped {
        let t = stop_text(h, &group_id, &peer, &committers)?;
        out.push(("committers".to_owned(), stopped_by(&committers)));
        out.push(("stop_text".to_owned(), text(&t)));
    }
    let reason = run.reason.as_deref();
    let never_paired = run.state == "aborted"
        && match run.paired {
            None => reason != Some("mismatch"),
            Some(_) => reason == Some("timed_out") && !run.named,
        };
    if unpaired || never_paired {
        // SPEC §11.5: a run that never pairs is how a fork can show.
        let t = format_text(UNPAIRED_TEXT, &[("name", run.called())]);
        out.push(("unpaired_text".to_owned(), text(&t)));
    }
    if run.warning {
        out.push(("warning_text".to_owned(), text(WARNING_TEXT)));
    }
    Ok(Json::Object(out))
}

fn lookup(runs: &Runs, group_id: &str, run_id: &str, message: &str) -> Result<usize, RunError> {
    runs.of_group(group_id, run_id)
        .ok_or_else(|| refused("not_found", message))
}

/// **Human-only.** Start a run with `peer` (SPEC §11.3 step 1), with one of
/// its instances if `instance` names it; `acknowledge` starts one after two
/// warnings. Answers the run's view.
///
/// # Errors
///
/// [`RunError::Refused`]: `not_found` (the group, the member, its
/// instance), `bad_request` (oneself, an epoch past a run's range),
/// `conflict` (a run with the member under way, or another instance of
/// this identity comparing with it), `sas_stopped`.
pub fn start(
    _human: &Human<'_>,
    h: &mut dyn Host,
    runs: &mut Runs,
    group_id: &str,
    peer: &str,
    instance: Option<&str>,
    acknowledge: bool,
) -> Result<Json, RunError> {
    let i = start_run(h, runs, group_id, peer, instance, acknowledge, None)?;
    Ok(view_of(h, runs, i)?)
}

/// **Human-only.** A run as the human sees it (SPEC §11.5).
///
/// # Errors
///
/// [`RunError::Refused`]: `not_found`.
pub fn view(
    _human: &Human<'_>,
    h: &mut dyn Host,
    runs: &Runs,
    group_id: &str,
    run_id: &str,
) -> Result<Json, RunError> {
    let i = lookup(
        runs,
        group_id,
        run_id,
        "no such comparison (runs end with a restart)",
    )?;
    Ok(view_of(h, runs, i)?)
}

/// **Human-only.** The human read the same code (SPEC §11.5): `peer`, which
/// must be the run's, is verified at this instance, also after an epoch
/// change within the window. It counts for the name that the human saw when they
/// started. What the member is called now, if that is another one.
///
/// # Errors
///
/// [`RunError::Refused`]: `not_found`, `bad_request` (another member),
/// `not_done` (no code), `stale_epoch` (too old, or a newer run with the
/// member started).
pub fn confirm(
    _human: &Human<'_>,
    h: &mut dyn Host,
    runs: &mut Runs,
    group_id: &str,
    run_id: &str,
    peer: &str,
) -> Result<Option<Renamed>, RunError> {
    group_or_refuse(h, group_id)?;
    runs.none_later(h.now());
    let i = lookup(runs, group_id, run_id, "no such comparison")?;
    let run = &runs.all[i];
    if run.peer != peer {
        return Err(refused(
            "bad_request",
            "that comparison was with another member",
        ));
    }
    if run.state != "done" {
        return Err(refused(
            "not_done",
            "this comparison has no code yet, or it ended without one",
        ));
    }
    if !answerable(run, h.now()) {
        return Err(refused(
            "stale_epoch",
            "this code can't be confirmed any more (too old, or a newer comparison with this \
             member started): compare again",
        ));
    }
    let (group, who) = (run.group_id.clone(), run.peer.clone());
    let (Some((instance, _)), Some(epoch)) = (run.paired.clone(), run.epoch) else {
        return Err(refused("not_done", "this comparison has no code"));
    };
    let name = run.name.clone();
    if !h.confirm_instance(&group, &who, &instance, epoch, name.as_deref())? {
        if !h.members(&group)?.iter().any(|m| m.identity == who) {
            return Err(refused("not_found", "no such member"));
        }
        return Err(refused(
            "stale_epoch",
            "the device this code was compared with has left the group or came back since: \
             compare again",
        ));
    }
    store::sas::set_warnings(h.tx(), &group, &who, 0, &[])?;
    runs.all[i].answered = true;
    runs.all[i].same_at = Some((h.now(), h.running()));
    Ok(renamed(h, &runs.all[i])?)
}

/// A comparison that the human answered "same".
#[derive(Clone, Debug)]
pub struct Compared {
    /// The member it was made with.
    pub peer: String,
    /// Its instance (hex).
    pub instance: String,
    /// The epoch of which the code showed that both see the same group.
    pub epoch: i64,
}

/// **Human-only.** What the run compared, if the human answered "same" not
/// long ago and no newer run or warning with the member came since. Until
/// then its human can say which of its other devices are theirs.
///
/// # Errors
///
/// [`RunError::Refused`]: `not_found`, `not_done` (not answered "same"),
/// `stale_epoch` (too long ago, or not the last any more).
pub fn compared(
    _human: &Human<'_>,
    h: &mut dyn Host,
    runs: &mut Runs,
    group_id: &str,
    run_id: &str,
) -> Result<Compared, RunError> {
    group_or_refuse(h, group_id)?;
    runs.none_later(h.now());
    let run = &runs.all[lookup(runs, group_id, run_id, "no such comparison")?];
    let (Some(_), Some((instance, _)), Some(epoch)) = (run.same_at, &run.paired, run.epoch) else {
        return Err(refused(
            "not_done",
            "this comparison wasn't answered with the same code",
        ));
    };
    if !vouches(run, h.now(), h.running()) {
        return Err(refused(
            "stale_epoch",
            "that comparison doesn't count any more (too long ago, or a newer one with this \
             member started): compare again",
        ));
    }
    Ok(Compared {
        peer: run.peer.clone(),
        instance: instance.clone(),
        epoch: i64::try_from(epoch).unwrap_or(i64::MAX),
    })
}

/// **Human-only.** The other human reads the same code but labels that
/// don't mirror ours (SPEC §11.5); `theirs` is (their own label, their
/// peer's). It counts as a warning either way. Only when both name
/// instances in this instance's view are they replicas paired crosswise
/// (`{outcome: "replicas", instance, text}`); otherwise it is treated as
/// codes that differ (`{outcome: "mismatch"}`), and the caller leaves. A
/// peer that left (or was removed) since its code was shown has no
/// instances here, so the report is acted on as codes that differ: going
/// can't suppress it.
///
/// # Errors
///
/// [`RunError::Refused`]: `not_found`, `not_done`.
pub fn labels(
    _human: &Human<'_>,
    h: &mut dyn Host,
    runs: &mut Runs,
    group_id: &str,
    run_id: &str,
    theirs: (&str, &str),
) -> Result<Json, RunError> {
    group_or_refuse(h, group_id)?;
    runs.none_later(h.now());
    let Some(i) = runs.of_group(group_id, run_id) else {
        let key = (group_id.to_owned(), run_id.to_owned());
        if let Some((peer, at)) = runs.ended.get(&key).cloned()
            && h.now() - at < ENDED_KEEP_SECS
        {
            // Forgotten after it showed a code: no replicas can be checked any
            // more, so codes that differ, with the peer it recorded.
            count_warning(h, group_id, &peer, None)?;
            return Ok(Json::Object(vec![("outcome".into(), text("mismatch"))]));
        }
        // Never known (or long gone): nothing to act on, and a mistyped id
        // must not leave the group; the human can still report it.
        return Err(refused(
            "not_found",
            format!(
                "no such comparison (runs end with a restart): if the codes or the labels \
                 differ, report the mismatch (POST /v0/groups/{group_id}/sas/mismatch)"
            ),
        ));
    };
    let run = &runs.all[i];
    let Some((paired, _)) = run.paired.clone() else {
        return Err(refused("not_done", "this comparison has no code"));
    };
    if run.state != "done" {
        return Err(refused("not_done", "this comparison has no code"));
    }
    let peer = run.peer.clone();
    let members = h.members(group_id)?;
    let ids = |who: &str| -> Vec<String> {
        members
            .iter()
            .find(|m| m.identity == who)
            .map_or_else(Vec::new, |m| {
                m.instances
                    .iter()
                    .map(|i| python_str(i.get("instance_id")))
                    .collect()
            })
    };
    let (peer_ids, own_ids) = (ids(&peer), ids(h.me()));
    let mirrored = (label(&paired), label(h.instance()));
    runs.all[i].answered = true;
    warn(h, runs, i, None)?;
    let (their_self, their_peer) = theirs;
    let replica = peer_ids.iter().find(|i| label(i) == their_self);
    if (their_self, their_peer) != (mirrored.0.as_str(), mirrored.1.as_str())
        && let Some(replica) = replica
        && own_ids.iter().any(|i| label(i) == their_peer)
    {
        let peer_name = name(h, group_id, &peer)?;
        return Ok(Json::Object(vec![
            ("outcome".into(), text("replicas")),
            ("instance".into(), text(replica)),
            (
                "text".into(),
                text(&format_text(REPLICAS_TEXT, &[("name", &peer_name)])),
            ),
        ]));
    }
    Ok(Json::Object(vec![("outcome".into(), text("mismatch"))]))
}

/// **Human-only.** The human says the peer started its side: if the run
/// then times out unpaired, that is a warning (SPEC §11.3).
///
/// # Errors
///
/// [`RunError::Refused`]: `not_found`.
pub fn peer_started(
    human: &Human<'_>,
    h: &mut dyn Host,
    runs: &mut Runs,
    group_id: &str,
    run_id: &str,
) -> Result<Json, RunError> {
    let i = lookup(runs, group_id, run_id, "no such comparison")?;
    runs.all[i].peer_started = true;
    view(human, h, runs, group_id, run_id)
}

/// `_send_cancel`: `control.sas_cancel` for this instance's commitment,
/// only while its nonce is unrevealed and its epoch is current. `reveal` is
/// what [`withdraw`] found.
fn send_cancel(h: &mut dyn Host, runs: &Runs, i: usize, reveal: Reveal) -> Result<(), Error> {
    let run = &runs.all[i];
    let (Some(commitment), Some(epoch)) = (run.commitment, run.epoch) else {
        return Ok(());
    };
    let (group_id, peer) = (run.group_id.clone(), run.peer.clone());
    let unspent = match reveal {
        Reveal::Withdrawn => true,
        Reveal::Sealed => false,
        // The peer may know the nonce: the reveal is sent, or its queuing took
        // effect though the run went back to before it.
        Reveal::Absent => unrevealed(h, &group_id, Some(commitment))?,
    };
    if !unspent {
        return Ok(());
    }
    let current = match h.core_epoch(&group_id) {
        Ok(current) => current,
        // Can't tell now: sent anyway. It names only a commitment already
        // sent, and a member in another epoch drops it.
        Err(Error::Transient(_)) => epoch,
        Err(e) => return Err(e),
    };
    if epoch != current {
        return Ok(()); // the epoch's end dropped it everywhere already
    }
    let body = Json::Object(vec![
        ("commitment".into(), text(&b64(&commitment))),
        ("epoch".into(), Json::Number(epoch.into())),
    ]);
    store::sas::forget_sent(h.tx(), &group_id, &commitment)?;
    send(h, runs, i, SAS_CANCEL, body, vec![peer])
}

/// **Human-only.** The human gives a run up. Before this instance's reveal,
/// the peer is told (`control.sas_cancel`); after it, the peer's run ends
/// as a warning, as any withheld reveal does.
///
/// # Errors
///
/// [`RunError::Refused`]: `not_found`.
pub fn cancel(
    human: &Human<'_>,
    h: &mut dyn Host,
    runs: &mut Runs,
    group_id: &str,
    run_id: &str,
) -> Result<Json, RunError> {
    let i = lookup(runs, group_id, run_id, "no such comparison")?;
    if runs.all[i].under_way() {
        let reveal = withdraw(h, runs, i)?;
        send_cancel(h, runs, i, reveal)?;
        abort(h, runs, i, "cancelled", None)?;
    }
    view(human, h, runs, group_id, run_id)
}

/// **Human-only.** The human answered "differ" (or took the mismatch
/// action): the run ends; the caller leaves the group.
///
/// # Errors
///
/// [`Error`].
pub fn mismatch(
    _human: &Human<'_>,
    h: &mut dyn Host,
    runs: &mut Runs,
    group_id: &str,
    run_id: Option<&str>,
) -> Result<(), Error> {
    if let Some(i) = runs.of_group(group_id, run_id.unwrap_or_default()) {
        runs.all[i].answered = true;
        if runs.all[i].under_way() {
            end(h, runs, i, "mismatch")?;
        }
    }
    Ok(())
}

/// `_restart`: a new run in the new epoch, only for an abort before this
/// instance's reveal, at most [`MAX_RESTARTS`] times per command, and only
/// while the command waits. Any refusal or failure leaves it ended.
fn restart(h: &mut dyn Host, runs: &mut Runs, i: usize) -> Result<(), Error> {
    let run = &runs.all[i];
    if run.restart >= MAX_RESTARTS || h.now() - run.started_at >= RUN_TIMEOUT_SECS {
        return Ok(());
    }
    let (group_id, peer) = (run.group_id.clone(), run.peer.clone());
    let (want, acknowledged, started_at) =
        (run.want_instance.clone(), run.acknowledged, run.started_at);
    let (count, _) = store::sas::warnings(h.tx(), &group_id, &peer)?;
    if count >= WARNING_STOP && !acknowledged {
        return Ok(());
    }
    let Ok(new) = start_run(
        h,
        runs,
        &group_id,
        &peer,
        want.as_deref(),
        acknowledged,
        Some(i),
    ) else {
        return Ok(());
    };
    runs.all[i].next = Some(runs.all[new].id.clone());
    // The command's timeout carries over.
    runs.all[new].started_at = started_at;
    Ok(())
}

/// Python's `!= 0` on a JSON value: `0`, `0.0` and `false` are 0.
fn is_zero(v: Option<&Value>) -> bool {
    match v {
        Some(Value::Number(n)) => n.as_f64() == Some(0.0),
        Some(Value::Bool(b)) => !b,
        _ => false,
    }
}

fn to_is(inner: &Map<String, Value>, who: &Value) -> bool {
    inner.get("to") == Some(&Value::Array(vec![who.clone()]))
}

fn within_budget(h: &mut dyn Host, runs: &mut Runs, key: SenderKey) -> bool {
    let now = h.now();
    let times = runs.budgets.entry(key).or_default();
    crate::limits::none_later(times, now);
    while times.front().is_some_and(|t| now - t >= BUDGET_WINDOW_SECS) {
        times.pop_front();
    }
    if times.len() >= BUDGET {
        return false;
    }
    times.push_back(now);
    true
}

/// What a peer's commitment says of the commitment it answers.
enum Answers {
    /// Nothing: a peer up to 0.2.1, which names none.
    Unsaid,
    /// It answers none.
    Nothing,
    /// It answers this one; `None` for a value that is no commitment.
    This(Option<Vec<u8>>),
}

fn hold(
    h: &mut dyn Host,
    (group_id, identity, instance): SenderKey,
    commitment: Vec<u8>,
    epoch: u64,
    names: bool,
) -> Result<(), Error> {
    if store::sas::answered(h.tx(), &group_id, epoch, &commitment)? {
        return Ok(());
    }
    let held = store::sas::Held {
        group_id: group_id.clone(),
        peer: identity.clone(),
        instance: instance.clone(),
        epoch,
        commitment,
        at: h.now(),
        names,
    };
    // One prompt per sending instance while it holds.
    if store::sas::hold(h.tx(), &held)? == Holding::New {
        let peer_name = display_name(h, &group_id, &identity)?;
        let data = Json::Object(vec![
            ("peer".into(), text(&identity)),
            ("peer_name".into(), opt_text(peer_name.as_deref())),
            ("peer_instance".into(), text(&instance)),
        ]);
        h.tell(&group_id, "sas_requested", data);
    }
    h.wake();
    Ok(())
}

fn addressed_commit(
    h: &mut dyn Host,
    runs: &mut Runs,
    key: SenderKey,
    epoch: u64,
    commitment: Vec<u8>,
    answers: &Answers,
) -> Result<(), Error> {
    let (group_id, identity, instance) = key.clone();
    let active = runs
        .active_run(&group_id, &identity)
        .filter(|&i| runs.all[i].state != "starting");
    let named = if let Answers::This(answered) = answers {
        let own = active.and_then(|i| runs.all[i].commitment);
        if own.is_none() || own.map(|c| c.to_vec()) != *answered {
            return Ok(()); // paired with a commitment that is over
        }
        true
    } else {
        false
    };
    let can_name = !matches!(answers, Answers::Unsaid);
    let Some(i) = active else {
        return hold(h, key, commitment, epoch, can_name);
    };
    match runs.all[i].paired.clone() {
        None => {
            // Its older one is over, whether or not this one pairs.
            let from = (identity.as_str(), instance.as_str());
            store::sas::forget_held_of(h.tx(), &group_id, from)?;
            if runs.all[i].epoch == Some(epoch) && pairable(h, runs, i, &instance, &commitment)? {
                if !named {
                    // Held until it is answered, as one from before the run.
                    // One that names this run's commitment is over with it.
                    let held = store::sas::Held {
                        group_id,
                        peer: identity,
                        instance: instance.clone(),
                        epoch,
                        commitment: commitment.clone(),
                        at: h.now(),
                        names: can_name,
                    };
                    store::sas::hold(h.tx(), &held)?;
                }
                pair(h, runs, i, &instance, commitment, named || !can_name)?;
                if can_name && !named {
                    name_theirs(h, runs, i)?;
                }
            }
        }
        Some((paired, theirs)) if paired == instance && theirs != commitment => {
            // The paired instance committed again: never answered here, and
            // this run's own commitment is over before its reveal.
            let reveal = withdraw(h, runs, i)?;
            send_cancel(h, runs, i, reveal)?;
            abort(h, runs, i, "peer_restarted", None)?;
            if !named {
                hold(h, key, commitment, epoch, can_name)?;
            }
        }
        // Another instance's, or the same one again: ignored.
        Some(_) => {}
    }
    Ok(())
}

fn on_commit(
    h: &mut dyn Host,
    runs: &mut Runs,
    key: SenderKey,
    epoch: u64,
    inner: &Map<String, Value>,
    body: &Map<String, Value>,
) -> Result<(), Error> {
    let commitment = canonical_b64(body.get("commitment").unwrap_or(&Value::Null), NONCE_LEN);
    let peer = body.get("peer").cloned().unwrap_or(Value::Null);
    let Some(commitment) = commitment else {
        return Ok(());
    };
    if !canonical_identity(&peer) || !to_is(inner, &peer) {
        return Ok(());
    }
    let peer = peer.as_str().unwrap_or_default().to_owned();
    if key.1 == h.me() {
        // Another instance of this identity compares with `peer` (step 1).
        let now = h.now();
        runs.siblings.insert((key.0, peer), (epoch, now));
    } else if peer != h.me() {
        // Addressed to another member: ignored entirely.
    } else if within_budget(h, runs, key.clone()) {
        let answers = match body.get("answers") {
            None => Answers::Unsaid,
            Some(Value::Null) => Answers::Nothing,
            Some(v) => Answers::This(canonical_b64(v, NONCE_LEN)),
        };
        addressed_commit(h, runs, key, epoch, commitment, &answers)?;
    }
    Ok(())
}

/// The paired instance names this run's commitment, which went out before
/// theirs did. One that doesn't fit changes nothing, and so doesn't count
/// against the budget: at most one a run fits.
fn on_pair(
    h: &mut dyn Host,
    runs: &mut Runs,
    key: SenderKey,
    epoch: u64,
    inner: &Map<String, Value>,
    body: &Map<String, Value>,
) -> Result<(), Error> {
    let field = |k: &str| canonical_b64(body.get(k).unwrap_or(&Value::Null), NONCE_LEN);
    let (Some(answers), Some(commitment)) = (field("answers"), field("commitment")) else {
        return Ok(());
    };
    let me = Value::from(h.me());
    if !to_is(inner, &me) || key.1 == h.me() {
        return Ok(());
    }
    let (group_id, identity, instance) = key;
    let Some(i) = runs.active_run(&group_id, &identity) else {
        return Ok(());
    };
    let run = &runs.all[i];
    if run.named
        || run.epoch != Some(epoch)
        || run.commitment.map(|c| c.to_vec()) != Some(answers)
        || run.paired != Some((instance, commitment))
    {
        return Ok(());
    }
    runs.all[i].named = true;
    maybe_reveal(h, runs, i)
}

/// A peer gives its unrevealed commitment up: honoured for a held
/// commitment, or a run paired with it that hasn't revealed, from that same
/// sender instance.
fn on_cancel(
    h: &mut dyn Host,
    runs: &mut Runs,
    key: SenderKey,
    epoch: u64,
    inner: &Map<String, Value>,
    body: &Map<String, Value>,
) -> Result<(), Error> {
    let Some(commitment) = canonical_b64(body.get("commitment").unwrap_or(&Value::Null), NONCE_LEN)
    else {
        return Ok(());
    };
    let me = Value::from(h.me());
    if !to_is(inner, &me) || key.1 == h.me() {
        return Ok(());
    }
    if !within_budget(h, runs, key.clone()) {
        return Ok(());
    }
    let (group_id, identity, instance) = key;
    let from = (identity.as_str(), instance.as_str());
    store::sas::forget_held(h.tx(), &group_id, from, &commitment)?;
    if let Some(i) = runs.active_run(&group_id, &identity) {
        let run = &runs.all[i];
        if run.paired.as_ref() == Some(&(instance, commitment)) && run.epoch == Some(epoch) {
            let reveal = withdraw(h, runs, i)?;
            if reveal == Reveal::Sealed {
                return Ok(());
            }
            // The peer may hold this run's commitment, and would pair its
            // next run with it.
            send_cancel(h, runs, i, reveal)?;
            abort(h, runs, i, "peer_cancelled", None)?;
        }
    }
    Ok(())
}

fn on_reveal(
    h: &mut dyn Host,
    runs: &mut Runs,
    key: SenderKey,
    inner: &Map<String, Value>,
    body: &Map<String, Value>,
) -> Result<(), Error> {
    let answers = canonical_b64(body.get("answers").unwrap_or(&Value::Null), NONCE_LEN);
    let nonce = canonical_b64(body.get("nonce").unwrap_or(&Value::Null), NONCE_LEN);
    let (Some(answers), Some(nonce)) = (answers, nonce) else {
        return Ok(());
    };
    let me = Value::from(h.me());
    if !to_is(inner, &me) || key.1 == h.me() {
        return Ok(());
    }
    let (group_id, identity, instance) = key.clone();
    // Whatever it answers, its sender's commitment is spent: a run paired with
    // it after a restart would get no reveal. It counts against the budget
    // here, as a cancel does, or below: once.
    let from = (identity.as_str(), instance.as_str());
    let drops = store::sas::holds(h.tx(), &group_id, from)?;
    if drops {
        if !within_budget(h, runs, key.clone()) {
            return Ok(());
        }
        store::sas::forget_held_of(h.tx(), &group_id, from)?;
    }
    let Some(i) = runs.active_run(&group_id, &identity) else {
        return Ok(()); // addressed to another run, or none
    };
    if runs.all[i].commitment.map(|c| c.to_vec()) != Some(answers) {
        return Ok(());
    }
    if !drops && !within_budget(h, runs, key) {
        return Ok(());
    }
    let run = &runs.all[i];
    let Some((paired, theirs)) = run.paired.clone() else {
        return abort(h, runs, i, "out_of_order", None);
    };
    if paired != instance || run.peer_nonce.is_some() {
        return Ok(());
    }
    let nonce: Bytes32 = nonce.try_into().map_err(|_| Error::State("a nonce"))?;
    let epoch = run.epoch_or_zero();
    let me = h.me().to_owned();
    let expected = h.expected_commitment(
        &group_id,
        epoch,
        &identity,
        instance_number(&instance)?,
        &me,
        &nonce,
    )?;
    if expected.as_slice() != theirs.as_slice() {
        return abort(h, runs, i, "bad_reveal", None);
    }
    runs.all[i].peer_nonce = Some(nonce);
    // It opened the paired commitment, and it answers this run's: named.
    runs.all[i].named = true;
    maybe_reveal(h, runs, i)?;
    maybe_done(h, runs, i)
}

/// A received ceremony message (inside the message's transaction), from
/// `sender`'s `instance` (hex), sealed in `epoch`. Never delivered:
/// whatever it is, it ends here.
///
/// # Errors
///
/// [`Error`].
pub fn on_message(
    h: &mut dyn Host,
    runs: &mut Runs,
    group_id: &str,
    sender: &str,
    instance: &str,
    epoch: u64,
    inner: &Map<String, Value>,
) -> Result<(), Error> {
    let Some(body) = inner.get("body").and_then(Value::as_object) else {
        return Ok(());
    };
    let shaped = inner.get("sender").and_then(Value::as_str) == Some(sender)
        && inner.get("instance_id").and_then(Value::as_str) == Some(instance)
        && inner.get("origin").and_then(Value::as_str) == Some("human")
        && is_zero(inner.get("hop"))
        && !inner.contains_key("reply_to")
        && !inner.contains_key("addressee")
        && body
            .get("epoch")
            .filter(|e| e.is_i64() || e.is_u64())
            .and_then(Value::as_u64)
            == Some(epoch)
        && epoch <= MAX_EPOCH;
    if !shaped {
        return Ok(());
    }
    // One that may pass fails the message before anything of a run
    // changed: it is tried again.
    if epoch != h.core_epoch(group_id)? {
        return Ok(()); // from an earlier epoch (the grace window): never pairs
    }
    let key = (group_id.to_owned(), sender.to_owned(), instance.to_owned());
    match inner.get("kind").and_then(Value::as_str) {
        Some(SAS_COMMIT) => on_commit(h, runs, key, epoch, inner, body),
        Some(SAS_CANCEL) => on_cancel(h, runs, key, epoch, inner, body),
        Some(SAS_PAIR) => on_pair(h, runs, key, epoch, inner, body),
        _ => on_reveal(h, runs, key, inner, body),
    }
}

/// A ceremony message's `sas` meta: its run, kind and epoch.
fn meta_run<'a>(runs: &Runs, meta: &'a Value) -> (Option<usize>, Option<&'a str>) {
    let run = match meta.get("run") {
        Some(Value::String(r)) => runs.find(r),
        _ => None,
    };
    (run, meta.get("kind").and_then(Value::as_str))
}

/// The relay accepted a ceremony message (`accepted`); `meta` is its `sas`.
///
/// # Errors
///
/// [`Error`].
pub fn on_sent(h: &mut dyn Host, runs: &mut Runs, meta: &Value) -> Result<(), Error> {
    let (Some(i), Some(SAS_COMMIT)) = meta_run(runs, meta) else {
        return Ok(());
    };
    runs.all[i].commit_accepted = true;
    maybe_reveal(h, runs, i)
}

/// An application message was sealed (`meta` is `None` for one that isn't
/// a ceremony message). For the reveal, the nonce is spent from here on,
/// and the code can be derived (step 5).
///
/// # Errors
///
/// [`Error`].
pub fn on_sealed(h: &mut dyn Host, runs: &mut Runs, meta: Option<&Value>) -> Result<(), Error> {
    let Some(meta) = meta else {
        return Ok(());
    };
    let (Some(i), Some(SAS_REVEAL)) = meta_run(runs, meta) else {
        return Ok(());
    };
    // Heard once: a run that already heard its seal is left as it is when
    // its row goes out again from the stored envelope.
    if runs.all[i].revealed {
        return Ok(());
    }
    // Also of a run that a rolled-back step ended: its reveal goes out now,
    // so its end is a warning.
    runs.all[i].revealed = true;
    settle(h, runs, i)?;
    maybe_done(h, runs, i)
}

/// An `error` frame (or a stale epoch) for a ceremony message, or one that
/// couldn't be sealed while a proposal is pending ([`PROPOSAL_PENDING`]):
/// that run ends before its reveal, with no warning, and starts again,
/// waiting for the commit.
///
/// # Errors
///
/// [`Error`].
pub fn on_send_failed(
    h: &mut dyn Host,
    runs: &mut Runs,
    meta: &Value,
    code: &str,
) -> Result<(), Error> {
    let (Some(i), _) = meta_run(runs, meta) else {
        return Ok(());
    };
    if !runs.all[i].under_way() || code == "sas_stale" {
        return Ok(());
    }
    if code == PROPOSAL_PENDING && !runs.all[i].revealed {
        abort(h, runs, i, PROPOSAL_PENDING, None)?;
        return restart(h, runs, i);
    }
    abort(h, runs, i, "send_failed", None)
}

/// Whether a queued ceremony message is dropped instead of sealed in
/// `epoch`: one of an earlier epoch, never sealed in a new one, and a
/// reveal or a naming of a run that ended before it was sealed. A reveal that
/// was never sealed leaves its nonce unspent; one that the relay refused went
/// out, so its nonce is spent all the same.
#[must_use]
pub fn stale(runs: &Runs, meta: &Value, epoch: u64) -> bool {
    if meta.get("epoch").and_then(Value::as_u64) != Some(epoch) {
        return true;
    }
    let (run, kind) = meta_run(runs, meta);
    matches!(kind, Some(SAS_REVEAL | SAS_PAIR)) && run.is_none_or(|i| !runs.all[i].under_way())
}

/// A commit merged in `group_id` (another member's or this instance's own,
/// by `committer`): the runs of the earlier epoch end, held commitments
/// with them, and a run that ended before its reveal starts again in the
/// new epoch.
///
/// # Errors
///
/// [`Error`].
pub fn on_epoch_changed(
    h: &mut dyn Host,
    runs: &mut Runs,
    group_id: &str,
    committer: Option<&str>,
) -> Result<(), Error> {
    let epoch = match h.core_epoch(group_id) {
        Ok(epoch) => epoch,
        Err(Error::Transient(why)) => {
            // Judged on the timer's next pass, once the epoch can be read.
            tracing::info!(error = %why, "sas_epoch_unread");
            runs.epoch_due
                .insert(group_id.to_owned(), committer.map(str::to_owned));
            h.wake();
            return Ok(());
        }
        Err(e) => return Err(e),
    };
    runs.epoch_due.remove(group_id);
    if committer == Some(h.me()) {
        runs.defer_since.remove(group_id); // what waited went out
    }
    store::sas::forget_held_outside(h.tx(), group_id, epoch)?;
    store::sas::forget_answered(h.tx(), group_id, epoch)?;
    store::sas::forget_sent_before(h.tx(), group_id, epoch)?;
    let under_way: Vec<String> = runs
        .all
        .iter()
        .filter(|r| r.group_id == group_id && r.under_way())
        .map(|r| r.id.clone())
        .collect();
    for id in under_way {
        let Some(i) = runs.find(&id) else { continue };
        let run = &runs.all[i];
        if run.state == "starting" {
            continue; // begins in the new epoch
        }
        if run.epoch.is_some_and(|e| e != epoch) {
            abort(h, runs, i, "epoch_changed", committer)?;
            if !runs.all[i].revealed {
                restart(h, runs, i)?;
            }
        }
    }
    h.wake();
    Ok(())
}

/// This instance joined `group_id` again: every comparison from before is over.
/// A code that was shown isn't confirmed any more and vouches for no other
/// device. A run under way ends. If the group is `in_sync`, one that ended
/// before its reveal starts again.
///
/// # Errors
///
/// [`Error`].
pub fn on_joined_again(
    h: &mut dyn Host,
    runs: &mut Runs,
    group_id: &str,
    in_sync: bool,
) -> Result<(), Error> {
    runs.epoch_due.remove(group_id);
    store::sas::forget_group(h.tx(), group_id)?;
    let mut under_way = Vec::new();
    for run in runs.all.iter_mut().filter(|r| r.group_id == group_id) {
        if run.state == "done" {
            run.same_closed = true;
        } else if run.under_way() && run.state != "starting" {
            under_way.push(run.id.clone()); // one starting begins in the new epoch
        }
    }
    for id in under_way {
        let Some(i) = runs.find(&id) else { continue };
        abort(h, runs, i, "epoch_changed", None)?;
        if in_sync && !runs.all[i].revealed {
            restart(h, runs, i)?;
        }
    }
    h.wake();
    Ok(())
}

/// One run's timers (`_step_run`); returns when it next needs a look.
fn step_run(h: &mut dyn Host, runs: &mut Runs, i: usize, now: i64) -> Result<Vec<i64>, Error> {
    if runs.all[i].state == "starting" {
        begin(h, runs, i)?;
    } else if runs.all[i].code_tries > 0 {
        maybe_done(h, runs, i)?;
    }
    let run = &runs.all[i];
    let deadline = run.started_at + RUN_TIMEOUT_SECS;
    if now >= deadline {
        let reveal = withdraw(h, runs, i)?;
        send_cancel(h, runs, i, reveal)?;
        abort(h, runs, i, "timed_out", None)?;
        return Ok(Vec::new());
    }
    let mut due = vec![deadline];
    if run.state == "starting" || (run.code_tries > 0 && run.under_way()) {
        due.push(now + 1);
    }
    if !run.joined() {
        let notice = run.started_at + UNPAIRED_NOTICE_SECS;
        if now < notice {
            due.push(notice);
        } else if !run.unpaired_told {
            let t = format_text(UNPAIRED_TEXT, &[("name", run.called())]);
            runs.all[i].unpaired_told = true;
            event(h, runs, i, "sas_unpaired", vec![("text".into(), text(&t))])?;
        }
    }
    Ok(due)
}

/// The SAS timer's pass: timeouts, the unpaired notice, held expiry and
/// runs waiting for an own commit; ended runs are forgotten once their
/// answers can't come any more. Returns the next time something is due.
///
/// # Errors
///
/// [`Error`].
pub fn step(h: &mut dyn Host, runs: &mut Runs) -> Result<Option<i64>, Error> {
    let now = h.now();
    runs.none_later(now);
    let mut due = Vec::new();
    for i in 0..runs.all.len() {
        settle(h, runs, i)?;
    }
    for (group_id, committer) in runs.epoch_due.clone() {
        on_epoch_changed(h, runs, &group_id, committer.as_deref())?;
        if runs.epoch_due.contains_key(&group_id) {
            due.push(now + 1);
        }
    }
    // By index: a pass only ever adds runs (a restart), never removes one.
    let under_way: Vec<usize> = (0..runs.all.len())
        .filter(|&i| runs.all[i].under_way())
        .collect();
    for i in under_way {
        due.extend(step_run(h, runs, i, now)?);
    }
    due.extend(store::sas::expire_held(h.tx(), now, HELD_TTL_SECS)?);
    runs.budgets.retain(|_, times| {
        crate::limits::none_later(times, now);
        while times.front().is_some_and(|t| now - t >= BUDGET_WINDOW_SECS) {
            times.pop_front();
        }
        !times.is_empty()
    });
    runs.siblings
        .retain(|_, (_, at)| now - *at < SIBLING_WINDOW_SECS);
    due.extend(forget(runs, now));
    Ok(due.into_iter().min())
}

/// [`step`], and when to run it next: also every minute while a
/// comparison is under way, or its code can still be answered or its further
/// devices confirmed, as only a look at the clock finds that it was put back.
/// What is over by then stays so, whatever the clock says later.
///
/// # Errors
///
/// [`Error`].
pub fn step_in_time(h: &mut dyn Host, runs: &mut Runs) -> Result<Option<i64>, Error> {
    let due = step(h, runs)?;
    let now = h.now();
    let running = h.running();
    for run in &mut runs.all {
        // An answer "same" has a time of its own, from then on.
        run.same_closed |= if run.same_at.is_some() {
            !vouches(run, now, running)
        } else {
            run.shown_at.is_some_and(|at| now - at > SAME_WINDOW_SECS)
        };
    }
    let timed = |run: &Run| run.under_way() || answerable(run, now) || vouches(run, now, running);
    let look = runs.all.iter().any(timed).then_some(now + CLOCK_LOOK_SECS);
    Ok(due.into_iter().chain(look).min())
}

/// Ended runs are kept for their answers, then forgotten; one that showed a
/// code leaves a tombstone for a later labels report. When the ended runs and
/// the tombstones kept are due to go: nothing else may wake the timer then.
fn forget(runs: &mut Runs, now: i64) -> Vec<i64> {
    let mut due = Vec::new();
    let mut tombstones = Vec::new();
    runs.all.retain(|r| {
        if r.under_way() {
            return true;
        }
        let end = r.started_at + 2 * RUN_TIMEOUT_SECS + SAME_WINDOW_SECS;
        // After a late answer, until no further device can be confirmed.
        let end = r
            .same_at
            .map_or(end, |(at, _)| end.max(at + SAME_WINDOW_SECS + 1));
        let keep = now < end;
        if keep {
            due.push(end);
        } else if r.state == "done" {
            tombstones.push(((r.group_id.clone(), r.id.clone()), (r.peer.clone(), now)));
        }
        keep
    });
    runs.ended.extend(tombstones);
    runs.ended.retain(|_, (_, at)| {
        let keep = now - *at < ENDED_KEEP_SECS;
        if keep {
            due.push(*at + ENDED_KEEP_SECS);
        }
        keep
    });
    due
}

/// Whether to defer this instance's cadence Update in `group_id` (SPEC
/// §3.1, §11.3): only while it takes part in a run, its code waiting for an
/// answer included, and for at most [`UPDATE_DEFER_SECS`] in all until
/// this instance's next commit. A held commitment doesn't defer it.
pub fn defer(h: &mut dyn Host, runs: &mut Runs, group_id: &str) -> bool {
    let now = h.now();
    runs.none_later(now);
    let taking_part = runs
        .all
        .iter()
        .any(|r| r.group_id == group_id && (r.under_way() || answerable(r, now)));
    if !taking_part {
        runs.defer_since.remove(group_id);
        return false;
    }
    let since = *runs.defer_since.entry(group_id.to_owned()).or_insert(now);
    now - since < UPDATE_DEFER_SECS
}

/// The group's epoch, or `otherwise` when the core can't read it now.
fn epoch_or(h: &mut dyn Host, group_id: &str, otherwise: u64) -> Result<u64, Error> {
    match h.core_epoch(group_id) {
        Err(Error::Transient(_)) => Ok(otherwise),
        read => read,
    }
}

/// On start: runs don't survive a restart, so their queued messages are
/// dropped, and every commitment sent in the last [`HELD_TTL_SECS`] and not
/// yet revealed is cancelled, so its peer doesn't pair with it. That includes
/// one whose reveal was queued and not sealed.
///
/// # Errors
///
/// [`Error`].
pub fn recover(h: &mut dyn Host) -> Result<(), Error> {
    let mut sent = store::sas::sent(h.tx())?;
    let (me, instance) = (h.me().to_owned(), instance_number(h.instance())?);
    for r in h.drop_queued_sas()? {
        let commitment =
            h.expected_commitment(&r.group_id, r.epoch, &me, instance, &r.peer, &r.nonce)?;
        sent.push(store::sas::Sent {
            group_id: r.group_id,
            epoch: r.epoch,
            peer: r.peer,
            commitment: commitment.to_vec(),
            at: r.at,
        });
    }
    let now = h.now();
    for row in sent {
        if h.group_status(&row.group_id)?.as_deref() == Some("active")
            && now - row.at < HELD_TTL_SECS
            && row.epoch == epoch_or(h, &row.group_id, row.epoch)?
        {
            let body = Json::Object(vec![
                ("commitment".into(), text(&b64(&row.commitment))),
                ("epoch".into(), Json::Number(row.epoch.into())),
            ]);
            let meta = Json::Object(vec![
                ("run".into(), text("")),
                ("kind".into(), text(SAS_CANCEL)),
                ("epoch".into(), Json::Number(row.epoch.into())),
            ]);
            let msg_id = h.random_id()?;
            h.enqueue(
                &row.group_id,
                SAS_CANCEL,
                body,
                vec![row.peer],
                msg_id,
                meta,
            )?;
        }
    }
    store::sas::forget_all_sent(h.tx())?;
    Ok(())
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    #[test]
    fn a_brace_that_names_no_value_is_kept_as_it_is() {
        // As `str.format` of the texts the run fills: only `{name}`-like
        // tokens it was given are replaced.
        let got = format_text("{name} said {x} and {", &[("name", "bob")]);
        assert_eq!(got, "bob said {x} and {");
    }

    #[test]
    fn a_storage_failure_is_a_run_failure_not_a_refusal() {
        let got = RunError::from(StorageError::Backend("disk".into()));
        assert!(matches!(got, RunError::Failed(Error::Storage(_))));
    }

    #[test]
    fn only_a_number_or_a_bool_can_be_zero() {
        // Python's `!= 0`: a string, list, object or null is never 0.
        for v in [json_value("0"), json_value("0.0"), json_value("false")] {
            assert!(is_zero(Some(&v)), "{v}");
        }
        for v in ["\"0\"", "[]", "{}", "null", "1", "true"] {
            assert!(!is_zero(Some(&json_value(v))), "{v}");
        }
        assert!(!is_zero(None));
    }

    fn json_value(text: &str) -> Value {
        serde_json::from_str(text).unwrap()
    }

    /// A run under way with `peer`, no nonce yet.
    fn run(id: &str, peer: &str) -> Run {
        Run {
            id: id.into(),
            group_id: "g".into(),
            peer: peer.into(),
            name: None,
            started_at: 0,
            command: id.into(),
            restart: 0,
            want_instance: None,
            epoch: None,
            nonce: None,
            commitment: None,
            commit_accepted: false,
            paired: None,
            named: false,
            reveal_queued: false,
            revealed: false,
            peer_nonce: None,
            code: None,
            shown_at: None,
            state: "starting",
            reason: None,
            warning: false,
            committer: None,
            peer_started: false,
            unpaired_told: false,
            same_closed: false,
            answered: false,
            same_at: None,
            next: None,
            acknowledged: false,
            begin_tries: 0,
            code_tries: 0,
            unsettled: None,
        }
    }

    fn nonce() -> SasNonce {
        SasNonce::generate(&agentconnect_core::rng::Rng::for_test("sas/mark")).unwrap()
    }

    /// A run that ended, or already shows its code, derives none, whatever
    /// it holds: the core isn't asked, which over `h`, a host that knows no
    /// group `g`, would end the run or count a try. So a run that ended
    /// `failed` never shows a code, from any caller.
    pub(crate) fn an_ended_run_or_one_with_its_code_derives_none(h: &mut dyn Host) {
        let shown = Code {
            decimal: "493827".into(),
            emoji_indices: vec![17, 42],
        };
        for (state, code, asks) in [
            ("aborted", None, false),
            ("done", None, false),
            ("exchanging", Some(shown), false),
            // The core is asked for one that waits for its code.
            ("exchanging", None, true),
        ] {
            let mut runs = Runs::new();
            let mut r = run("a", "p1");
            r.state = state;
            r.revealed = true;
            r.nonce = Some(nonce());
            r.paired = Some(("0000000000000001".into(), Vec::new()));
            r.peer_nonce = Some(*nonce().expose());
            r.code.clone_from(&code);
            runs.all.push(r);
            maybe_done(h, &mut runs, 0).unwrap();
            let r = &runs.all[0];
            assert_eq!(r.code, code);
            let untouched = r.state == state && r.reason.is_none() && r.code_tries == 0;
            assert_eq!(untouched, !asks, "{state}");
        }
    }

    /// A run that ends leaves another one under way with the same peer.
    pub(crate) fn the_end_of_a_run_leaves_the_one_under_way(h: &mut dyn Host) {
        let mut runs = Runs::new();
        runs.all = vec![run("old", "p1"), run("new", "p1")];
        let key = ("g".to_owned(), "p1".to_owned());
        runs.active.insert(key.clone(), "new".into());
        end(h, &mut runs, 0, "failed").unwrap();
        assert_eq!(runs.active.get(&key).map(String::as_str), Some("new"));
        end(h, &mut runs, 1, "failed").unwrap();
        assert!(runs.active.is_empty());
    }

    /// A comparison that took long and was answered late is kept while its
    /// human may still go through the further devices.
    #[test]
    fn an_answered_run_is_kept_for_its_further_devices() {
        let mut runs = Runs::new();
        let mut late = run("late", "p1");
        (late.state, late.shown_at) = ("done", Some(1190));
        (late.answered, late.same_at) = (true, Some((1780, Duration::ZERO)));
        runs.all = vec![late];
        assert_eq!(forget(&mut runs, 2380), [2381]);
        assert_eq!(runs.len(), 1);
        forget(&mut runs, 2381);
        assert_eq!(runs.len(), 0);
    }

    /// Two runs under way, `a` with a nonce and `b` without.
    fn two() -> Runs {
        let mut runs = Runs::new();
        let mut a = run("a", "p1");
        a.state = "committing";
        a.nonce = Some(nonce());
        runs.all.push(a);
        runs.all.push(run("b", "p2"));
        for r in &runs.all {
            runs.active
                .insert((r.group_id.clone(), r.peer.clone()), r.id.clone());
        }
        runs
    }

    /// What the human's routes set comes back: a run started since goes,
    /// the one under way with each peer and each run's flags are as they
    /// were.
    #[test]
    fn back_to_a_mark_drops_new_runs_and_puts_flags_back() {
        let mut runs = two();
        let mark = runs.mark();
        runs.all.push(run("c", "p3"));
        runs.active.insert(("g".into(), "p3".into()), "c".into());
        runs.active.remove(&("g".into(), "p2".into()));
        for r in &mut runs.all {
            (r.same_closed, r.answered, r.peer_started) = (true, true, true);
        }
        assert_eq!(runs.back_to(mark), Vec::<String>::new());
        assert_eq!(runs.len(), 2);
        assert_eq!(runs.active, two().active);
        assert!(
            runs.all
                .iter()
                .all(|r| !r.same_closed && !r.answered && !r.peer_started)
        );
    }

    /// A rolled-back step keeps no nonce it drew: a run without one then
    /// has none now, and is as it was.
    #[test]
    fn a_nonce_drawn_in_a_rolled_back_step_is_not_kept() {
        let mut runs = two();
        let mark = runs.mark();
        runs.all[1].nonce = Some(nonce());
        runs.all[1].state = "committing";
        assert_eq!(runs.back_to(mark), Vec::<String>::new());
        assert!(runs.all[1].nonce.is_none());
        assert_eq!(runs.all[1].state, "starting");
        // The other run's nonce, untouched, stays.
        assert!(runs.all[0].nonce.is_some());
    }

    /// A run whose nonce a rolled-back step spent can't go on: it ends,
    /// failed, and is under way with no one. Its end is told later.
    #[test]
    fn a_run_whose_nonce_was_spent_ends_failed() {
        let mut runs = two();
        let mark = runs.mark();
        runs.all[0].nonce = None;
        runs.all[0].state = "done";
        runs.active.remove(&("g".into(), "p1".into()));
        assert_eq!(runs.back_to(mark), vec!["a".to_owned()]);
        let a = &runs.all[0];
        assert_eq!(
            (a.state, a.reason.as_deref(), a.warning),
            ("aborted", Some("failed"), false)
        );
        assert!(a.nonce.is_none());
        assert!(!runs.active.values().any(|id| id == "a"));
        assert_eq!(runs.active.len(), 1);
    }

    /// A run forgotten since comes back, in its place.
    #[test]
    fn a_run_forgotten_since_comes_back() {
        let mut runs = two();
        runs.all[1].state = "aborted";
        let mark = runs.mark();
        runs.all.remove(1);
        runs.all.push(run("c", "p3"));
        assert_eq!(runs.back_to(mark), Vec::<String>::new());
        let ids: Vec<_> = runs.all.iter().map(|r| r.id.as_str()).collect();
        assert_eq!(ids, ["a", "b"]);
        assert_eq!(runs.all[1].state, "aborted");
    }

    /// What the runs hold besides comes back too: the siblings' commits, the budgets, the deferrals and the
    /// tombstones.
    #[test]
    fn back_to_a_mark_puts_what_the_runs_hold_back() {
        let mut runs = two();
        let key = || ("g".to_owned(), "ac:v0:s".to_owned(), "00".to_owned());
        runs.siblings.insert(("g".into(), "p1".into()), (1, 1));
        runs.budgets.insert(key(), VecDeque::from([1]));
        runs.defer_since.insert("g".into(), 1);
        runs.ended
            .insert(("g".into(), "x".into()), ("p1".into(), 1));
        let mark = runs.mark();
        runs.siblings.insert(("g".into(), "p1".into()), (2, 2));
        runs.budgets.get_mut(&key()).unwrap().push_back(2);
        runs.defer_since.clear();
        runs.ended
            .insert(("g".into(), "y".into()), ("p2".into(), 2));
        assert_eq!(runs.back_to(mark), Vec::<String>::new());
        assert_eq!(runs.siblings[&("g".to_owned(), "p1".to_owned())], (1, 1));
        assert_eq!(runs.budgets[&key()], VecDeque::from([1]));
        assert_eq!(runs.defer_since.get("g"), Some(&1));
        assert_eq!(runs.ended.len(), 1);
    }

    /// A run's code and the peer's nonce, which the comparison rests on, are
    /// not printed (nor is its own nonce: `SasNonce` redacts itself).
    #[test]
    fn a_run_hides_its_code_and_the_peers_nonce() {
        let mut r = run("shown-id", "p1");
        r.code = Some(Code {
            decimal: "493827".into(),
            emoji_indices: vec![17, 42],
        });
        r.peer_nonce = Some([0x5a; 32]);
        for output in [format!("{r:?}"), format!("{r:#?}")] {
            assert!(output.contains("shown-id"), "{output}");
            assert!(output.contains("peer_nonce: [redacted]"), "{output}");
            assert!(output.contains("decimal: [redacted]"), "{output}");
            assert!(!output.contains("493827"), "{output}");
            assert!(!output.contains("90, 90"), "{output}");
        }
    }
}
