//! The delivery decision on the node (`Engine._make_delivery`; SPEC §7.2,
//! §9.3, §10): the host of [`make::make`] over the transaction of the
//! message's effects.
//!
//! The safety policy admits and decides on the message in that transaction
//! ([`Safety::admit`], [`Safety::inbound`]), so a tier budget taken for it
//! commits or rolls back with what it recorded. The token of its admission
//! is for this delivery only (the message's journal key), and moves into
//! the decision, so it is counted once. The facts its rates depend on (its
//! hop, whether it addresses this instance, the request a task update
//! answers) and what it leaves behind (its hop, the request it asks, the
//! loop guard's reset, its trigger, the task state it enters) are read and
//! written in the same transaction.
//!
//! A question [`Making`] asks without a way to fail (a check, a reading for
//! the delivery) that fails on the store records the failure and answers
//! the strict value: ending, not admitted, dropped, changed, not verified,
//! not trusted, framed; so does the floor register judging a grant (it is
//! ignored). Whatever the decision then was, a recorded failure is the
//! message's ([`Deciding::finish`]): the transaction rolls back. A
//! `moderated` floor's triggers are the floor register's, read in the
//! same transaction.
//!
//! An Agent Card can't be checked yet (its parsing and its pinned keys'
//! signatures): its problem is `card_unchecked`, so it is dropped.

use std::cell::RefCell;
use std::collections::BTreeMap;

use serde_json::{Map, Value};

use super::inbound::storage;
use super::introductions::instance_id;
use super::tier::tier_profile;
use super::tx::InTx;
use crate::admissions::Instance;
use crate::floor::addressed_to_me;
use crate::inbound::Failure;
use crate::limits::{DRAIN_RATE_MULTIPLE, TASK_UPDATE_KINDS, U32_MAX, valid_hop};
use crate::make::{self, Made, Making, TaskFacts, request_task};
use crate::platform::{StorageError, Timer, Transport, Tx};
use crate::policy::{Decision, Inbound, acts_on, is_no_turn, task_of, task_state};
use crate::pyjson::{self, Json};
use crate::rules::connections::auto_instances;
use crate::send::{Admission, Admitted, MAX_REPLY_TO, Stop};
use crate::store::cards::Named;
use crate::store::{
    self, GroupRow, MemberRow, admissions, groups, inbox, members, membership, tasks, trust,
};
use crate::tier;

/// The loop guard's limit when the group's policy names none
/// (`_max_turns`).
const DEFAULT_MAX_TURNS: u64 = agentconnect_core::policy::DEFAULT_MAX_AGENT_TURNS as u64;

/// The reason a decision the safety policy couldn't make is dropped with;
/// the message fails on what failed, so it is never recorded.
const UNDECIDED: &str = "processing_failed";

/// A failure of the safety policy's readers: retried, by its type only.
#[allow(clippy::needless_pass_by_value)] // a `map_err` callback
pub(super) fn safety_failure(_: Stop) -> Failure {
    storage("safety")
}

/// The `reply_to` entries the runtime reads (`_refs`; SPEC §7.2: at most
/// [`MAX_REPLY_TO`]).
pub(super) fn refs(inner: &Map<String, Value>) -> Vec<&str> {
    match inner.get("reply_to") {
        Some(Value::Array(refs)) => refs
            .iter()
            .take(MAX_REPLY_TO)
            .filter_map(Value::as_str)
            .collect(),
        _ => Vec::new(),
    }
}

/// SPEC §10.3's limit (`_max_turns`): the group policy's, and for a
/// restricted tier's group no more than its profile's. A profile that can't
/// be read is the restricted defaults'.
pub(super) fn max_turns(tx: &dyn Tx, group: &GroupRow) -> u64 {
    let turns = match group
        .policy
        .get("loop_guard")
        .and_then(|g| g.get("max_agent_turns"))
    {
        Some(Value::Number(n)) if n.is_i64() || n.is_u64() => {
            n.as_u64().unwrap_or(0) // a negative limit allows no turn
        }
        _ => DEFAULT_MAX_TURNS,
    };
    let profile = tier_profile(tx, &group.group_id).unwrap_or_else(|_| {
        let hid = crate::log::hid_str(Some(&group.group_id));
        tracing::warn!(group = %hid, "tier_limits_unread");
        tier::restricted_limits(None).ok()
    });
    match profile.and_then(|p| p.get("max_agent_turns").copied()) {
        Some(tier) => turns.min(u64::try_from(tier).unwrap_or(0)),
        None => turns,
    }
}

/// The SPEC §10.3 hop of a message received in `group_id`
/// (`_received_hop`): what it claims, and at least one more than any
/// message it replies to that this instance knows, never past a u32.
pub(super) fn received_hop(
    tx: &dyn Tx,
    group_id: &str,
    inner: &Map<String, Value>,
) -> Result<u64, StorageError> {
    let mut hop = inner.get("hop").and_then(Value::as_u64).unwrap_or(0);
    let known = inbox::hops(tx, group_id, &refs(inner))?;
    if let Some(max) = known.into_iter().max() {
        hop = hop.max(u64::try_from(max).unwrap_or(0).saturating_add(1));
    }
    Ok(hop.min(U32_MAX))
}

/// Whether a message at `hop` belongs to an episode that a person's resume
/// has ended (SPEC §10.3): the guard's pause, if it names only messages from
/// before the resume, or anything past `max_turns` that is
/// [`crate::groups::late`].
pub(super) fn late(
    tx: &dyn Tx,
    group_id: &str,
    inner: &Map<String, Value>,
    hop: u64,
    max_turns: u64,
) -> Result<bool, StorageError> {
    if crate::groups::is_guard_pause(inner) {
        return inbox::only_from_before(tx, group_id, &refs(inner));
    }
    Ok(hop > max_turns && crate::groups::late(tx, group_id, &refs(inner), max_turns)?)
}

/// The default "message replied to" for this instance's next agent message
/// in `group_id`, and for a task update to `identity` (`_triggered`), in
/// `t`'s transaction: all three or none. Also an approved held message's,
/// once it is released.
///
/// # Errors
///
/// The store's failure.
pub(super) fn triggered<T: Transport + 'static, M: Timer + 'static>(
    t: &InTx<'_, T, M>,
    group_id: &str,
    hop: u64,
    msg_id: &str,
    identity: &str,
) -> Result<(), Failure> {
    t.stored(|tx| {
        store::savepoint(tx, |tx| {
            store::kv::set(tx, &format!("trigger_hop/{group_id}"), &hop.to_string())?;
            store::kv::set(tx, &format!("trigger_msg/{group_id}"), msg_id)?;
            store::kv::set(tx, &format!("trigger_from/{group_id}/{identity}"), msg_id)
        })
    })
}

/// The delivery decision's host over a message's transaction.
/// A received card's problem under `keys`, from the message's text: its
/// `body` read in order ([`crate::pyjson`]), parsed as the A2A types parse
/// it, and its signatures checked.
///
/// A build without the native parts pins no keys (its open refuses a
/// config that names some), so it checks no signature, as a native node
/// without keys does.
fn card_problem(
    #[cfg(feature = "native")] keys: &crate::card_keys::CardKeys,
    plaintext: &[u8],
) -> &'static str {
    let inner = crate::pyjson::loads(plaintext, crate::limits::MAX_PAYLOAD_DEPTH).ok();
    let card = inner
        .as_ref()
        .and_then(|inner| inner.get("body"))
        .and_then(crate::agent_card::parse_card);
    match card {
        #[cfg(feature = "native")]
        Some(card) => crate::card_keys::problem(keys, &card),
        #[cfg(not(feature = "native"))]
        Some(_) => "",
        None => "malformed",
    }
}

pub(super) struct Deciding<'b, 'a, T: Transport + 'static, M: Timer + 'static> {
    t: &'b InTx<'a, T, M>,
    group: GroupRow,
    me: String,
    my_instance: String,
    /// The delivery decided on: the message's journal key.
    delivery: String,
    max_turns: u64,
    /// The admission's token, from [`Making::admit`] to [`Making::inbound`].
    admitted: RefCell<Option<Admitted>>,
    /// The first failure a question met, the message's once it is decided.
    failure: RefCell<Option<Failure>>,
}

impl<'b, 'a, T: Transport + 'static, M: Timer + 'static> Deciding<'b, 'a, T, M> {
    /// The host for the message `delivery` (its journal key) in `group_id`.
    ///
    /// # Errors
    ///
    /// The store's, or a group that isn't there.
    pub(super) fn new(
        t: &'b InTx<'a, T, M>,
        group_id: &str,
        delivery: String,
    ) -> Result<Self, Failure> {
        let (group, max_turns) = t.stored(|tx| {
            let group = groups::get(tx, group_id)?
                .ok_or_else(|| StorageError::Backend("no such group".into()))?;
            let turns = max_turns(tx, &group);
            Ok((group, turns))
        })?;
        Ok(Self {
            t,
            group,
            me: t.node.me(),
            my_instance: format!("{:016x}", t.node.instance().instance_id()),
            delivery,
            max_turns,
            admitted: RefCell::new(None),
            failure: RefCell::new(None),
        })
    }

    /// What the message became, unless a question met a failure or a seam
    /// on the way: then that, whatever it was decided.
    ///
    /// # Errors
    ///
    /// The first failure recorded, or the decision's own.
    pub(super) fn finish(&self, made: Result<Made, Failure>) -> Result<Made, Failure> {
        match self.failure.borrow_mut().take() {
            Some(failure) => Err(failure),
            None => made,
        }
    }

    /// The group's loop guard limit.
    pub(super) fn turns(&self) -> u64 {
        self.max_turns
    }

    /// Record `failure`, if it is the first.
    fn fail(&self, failure: Failure) {
        let mut first = self.failure.borrow_mut();
        if first.is_none() {
            *first = Some(failure);
        }
    }

    /// `f`'s answer over the transaction, or, recording its failure,
    /// `strict`.
    fn or_strict<R>(&self, strict: R, f: impl FnOnce(&mut dyn Tx) -> Result<R, StorageError>) -> R {
        self.t.stored(f).unwrap_or_else(|failure| {
            self.fail(failure);
            strict
        })
    }

    fn group_id_(&self) -> &str {
        &self.group.group_id
    }

    /// A member of the group, if `identity` is one.
    fn member(
        tx: &dyn Tx,
        group_id: &str,
        identity: &str,
    ) -> Result<Option<MemberRow>, StorageError> {
        Ok(members::of(tx, group_id)?
            .into_iter()
            .find(|m| m.identity == identity))
    }

    /// [`received_hop`] in this message's group.
    fn received_hop(&self, tx: &dyn Tx, inner: &Map<String, Value>) -> Result<u64, StorageError> {
        received_hop(tx, self.group_id_(), inner)
    }

    /// The facts, over the transaction (`_task_facts`).
    fn facts(
        &self,
        tx: &mut dyn Tx,
        (identity, instance): (&str, &str),
        inner: &Map<String, Value>,
        (moderator, holder): (Option<&str>, Option<&str>),
    ) -> Result<TaskFacts, Failure> {
        let group_id = self.group_id_();
        let hop = self.received_hop(tx, inner).map_err(storage)?;
        let floor = match self.group.policy.get("floor") {
            // The core writes a mode in every policy: without one, the group
            // was recorded but its policy never was. What it allows isn't
            // known, so the agent only sees the message.
            None => None,
            Some(Value::String(f)) => Some(f.as_str()),
            // `str()` of anything else is no floor mode.
            Some(_) => Some(""),
        };
        let mut addressed = floor.is_some_and(|floor| {
            addressed_to_me(
                floor,
                inner,
                &self.me,
                &self.my_instance,
                moderator,
                holder,
                Some(identity),
            )
        });
        let kind = inner
            .get("kind")
            .and_then(Value::as_str)
            .unwrap_or_default();
        if kind == "a2a.task_cancel" && addressed {
            // SPEC §7.2: only the task's requester may cancel it.
            let empty = Map::new();
            let body = inner
                .get("body")
                .and_then(Value::as_object)
                .unwrap_or(&empty);
            addressed = match request_task(kind, body) {
                Some(task) => {
                    tasks::task_requester(tx, group_id, task)
                        .map_err(storage)?
                        .as_deref()
                        == Some(identity)
                }
                None => false,
            };
        }
        if !TASK_UPDATE_KINDS.contains(&kind) {
            return Ok(TaskFacts {
                hop,
                addressed,
                granting: None,
                state: None,
                trigger: false,
            });
        }
        // SPEC §9.3: a task update triggers only the instance that asked.
        let granting = match task_of(inner) {
            Some(task) => tasks::grant_task(
                tx,
                group_id,
                &refs(inner),
                identity,
                instance,
                task,
                self.t.now_secs(),
            )
            .map_err(storage)?,
            None => None,
        };
        let state = granting.as_ref().and_then(|_| task_state(inner));
        let trigger = match &granting {
            Some(request) if acts_on(state.as_deref()) => tasks::task_triggers(
                tx,
                group_id,
                request,
                identity,
                state.as_deref().unwrap_or("None"),
            )
            .map_err(storage)?,
            _ => false,
        };
        Ok(TaskFacts {
            hop,
            addressed: addressed && trigger,
            granting,
            state,
            trigger,
        })
    }

    /// `_ending`, over the transaction.
    fn ending_in(
        &self,
        tx: &dyn Tx,
        identity: &str,
        instance: &str,
    ) -> Result<Option<Decision>, StorageError> {
        Ok(ending(tx, self.group_id_(), identity, instance)?
            .then(|| Decision::drop("connection_ending")))
    }

    /// Whether an Agent Card differs from the one kept (`_card_changed`),
    /// over the transaction: compared as values, as the Python's dicts are.
    fn card_changed_in(
        &self,
        tx: &dyn Tx,
        identity: &str,
        body: &Map<String, Value>,
    ) -> Result<bool, StorageError> {
        let Some(shaped) = crate::schemas::normalize("a2a.agent_card", body) else {
            return Ok(false);
        };
        let kept = membership::cards(tx, self.group_id_())?
            .into_iter()
            .find(|(i, _)| i == identity)
            .and_then(|(_, card)| serde_json::from_str::<Value>(&pyjson::dumps(&card)).ok());
        Ok(kept != Some(Value::Object(shaped)))
    }

    /// The newest Agent Card of `sender` that waits for the human's approval,
    /// if it says the same as `target`, a normalized one. Not this message
    /// itself, held before it was replayed.
    fn card_held_in(
        &self,
        tx: &dyn Tx,
        sender: &Instance,
        msg_id: &str,
        target: &Value,
    ) -> Result<Option<String>, StorageError> {
        let now = self.t.now_secs();
        let held = store::cards::newest_held(tx, self.group_id_(), sender)?
            .filter(|held| held.msg_id != msg_id);
        let waiting = self
            .t
            .node
            .held_ending(tx, now, held.into_iter().collect())?;
        let Some(held) = waiting.into_iter().find(|held| now < held.expires_at) else {
            return Ok(None);
        };
        let body = held
            .inbox_seq
            .map_or(Ok(None), |seq| inbox::get(tx, seq))?
            .and_then(|row| row.delivery?.get("body").map(Value::from));
        Ok((body.as_ref() == Some(target)).then_some(held.hold_id))
    }
}

/// The live connections the standing rules made in the group, by identity
/// (`_live_auto`).
fn live_auto(
    tx: &dyn Tx,
    group_id: &str,
) -> Result<BTreeMap<String, trust::AutoConnection>, StorageError> {
    let mut autos = trust::autos(tx, group_id)?;
    autos.retain(|_, c| c.ended_at.is_none());
    Ok(autos)
}

/// The group's trust state (SPEC §10.1, `_trust_state`, as
/// [`crate::groups::trust_state`]) as instance `me` sees it: a member a rule
/// connected counts as not verified. The one reading for the framing of a
/// received message and the deliveries.
///
/// # Errors
///
/// The store's.
pub(super) fn trust_state(tx: &dyn Tx, group_id: &str, me: &str) -> Result<Json, StorageError> {
    let all = members::of(tx, group_id)?;
    let others: Vec<_> = all.iter().filter(|m| m.identity != me).collect();
    let verified = others.iter().filter(|m| m.verified).count();
    let auto = live_auto(tx, group_id)?;
    let auto_members = others
        .iter()
        .filter(|m| !m.verified && auto.contains_key(&m.identity))
        .count();
    // Another instance of one's own identity has to be confirmed too: whoever
    // copied the identity key could have added it.
    let own = all.iter().find(|m| m.identity == me);
    let own_unconfirmed = own.is_some_and(|m| m.instances.len() > 1 && !m.verified);
    let me = if !others.is_empty() && !own_unconfirmed && verified == others.len() {
        "verified"
    } else {
        "unverified"
    };
    Ok(Json::Object(vec![
        ("self".into(), Json::String(me.into())),
        ("verified_members".into(), Json::Number(verified.into())),
        ("auto_members".into(), Json::Number(auto_members.into())),
        ("members".into(), Json::Number(all.len().into())),
    ]))
}

/// Whether a message from `identity`'s `instance` in the group comes
/// over a connection that is ending (`_ending`; ADR-007 Decision 8):
/// revoked, its rule disabled with its connections, or its lifetime over.
/// Delivery stopped in the transaction that began ending it, and a message
/// that arrives after the removal landed is held too, unless the human
/// abandoned the removal or added the instance back. The hold is on the
/// instances the connection brought in, when known: the identity's others,
/// which the human approved, are heard. The one reading for a received
/// message and the deliveries.
///
/// # Errors
///
/// The store's.
pub(super) fn ending(
    tx: &dyn Tx,
    group_id: &str,
    identity: &str,
    instance: &str,
) -> Result<bool, StorageError> {
    let Some(row) = trust::autos(tx, group_id)?.remove(identity) else {
        return Ok(false);
    };
    if row.ending.is_none() {
        return Ok(false);
    }
    let held = auto_instances(&row)?;
    if held.as_ref().is_some_and(|held| !held.contains(instance)) {
        return Ok(false);
    }
    let present = members::of(tx, group_id)?
        .into_iter()
        .find(|m| m.identity == identity)
        .is_some_and(|m| held.is_none() || m.instances.iter().any(|i| instance_id(i) == instance));
    Ok(row.ended_at.is_none() || !present)
}

/// A member's trust in the group and the anchor of the rule that connected
/// it, if one did (`GroupService.trust_of`; ADR-007 Decision 2): `verified`
/// once a human's SAS run said so, else `auto` while a live rule connection
/// holds it, else `unverified`. An open door's anchor is the human's to
/// know, so it is left out. The one reading for the framing of a received
/// message and the deliveries.
///
/// # Errors
///
/// The store's.
pub(super) fn trust_of(
    tx: &dyn Tx,
    group_id: &str,
    identity: &str,
    verified: bool,
) -> Result<(String, Option<String>), StorageError> {
    let row = live_auto(tx, group_id)?.remove(identity);
    let anchor = row
        .as_ref()
        .map(|r| r.anchor.clone())
        .filter(|a| a != "open");
    let state = match (verified, &row) {
        (true, _) => "verified",
        (false, None) => "unverified",
        (false, Some(_)) => "auto",
    };
    Ok((state.into(), anchor))
}

impl<T: Transport + 'static, M: Timer + 'static> Deciding<'_, '_, T, M> {
    /// How many messages of `m`'s sender the reconnect drain may pass the
    /// rates with in an hour, [`DRAIN_RATE_MULTIPLE`] times its per-minute
    /// rate; `None` for a message that didn't come in a drain. Read before
    /// the policy, which holds the transaction while it asks.
    fn drain_cap(&self, tx: &dyn Tx, m: &Inbound) -> Result<Option<usize>, Stop> {
        if !self.t.node.drain_frame() {
            return Ok(None);
        }
        let limits = self
            .t
            .node
            .safety
            .settings(tx, &m.group_id)?
            .limits(Some(&m.sender));
        Ok(Some(DRAIN_RATE_MULTIPLE * limits.sender_per_minute))
    }

    /// Whether the rates don't count `m`: it came in the reconnect drain,
    /// within its budget ([`Node::drain_exempt`]).
    fn drain_exempt(&self, m: &Inbound, cap: Option<usize>) -> bool {
        cap.is_some_and(|cap| self.t.node.drain_exempt(&m.group_id, &m.sender, cap))
    }
}

impl<T: Transport + 'static, M: Timer + 'static> Making for Deciding<'_, '_, T, M> {
    fn group_id(&self) -> &str {
        self.group_id_()
    }

    fn me(&self) -> &str {
        &self.me
    }

    fn owner(&self) -> Option<String> {
        self.group
            .policy
            .get("owner")
            .and_then(Value::as_str)
            .map(str::to_owned)
    }

    fn purpose(&self) -> String {
        self.group.purpose.clone()
    }

    fn max_turns(&self) -> u64 {
        self.max_turns
    }

    /// The hop of a message dropped as malformed (`_dropped_hop`): `None`
    /// for a human's or a malformed hop, and for a [`late`] message; the one
    /// it claims if the messages it replies to can't be read. Remembered, as
    /// any other message's.
    fn dropped_hop(&self, msg_id: &str, inner: &Map<String, Value>) -> Option<u64> {
        let zero = Value::from(0);
        let claimed = inner.get("hop").unwrap_or(&zero);
        if inner.get("origin").and_then(Value::as_str) == Some("human")
            || is_no_turn(inner)
            || !valid_hop(claimed)
        {
            return None;
        }
        self.t
            .stored(|tx| {
                let hop = self.received_hop(tx, inner)?;
                let late = late(tx, self.group_id_(), inner, hop, self.max_turns)?;
                let known = crate::groups::remembered(inner, hop, late);
                inbox::record_hop(tx, self.group_id_(), msg_id, known, self.t.now_secs())?;
                Ok((!late).then_some(hop))
            })
            .unwrap_or_else(|failure| {
                let group = crate::log::hid_str(Some(self.group_id_()));
                tracing::warn!(group = %group, error = %failure.reason, "hop_unread");
                claimed.as_u64()
            })
    }

    fn task_facts(
        &self,
        identity: &str,
        instance: &str,
        inner: &Map<String, Value>,
    ) -> Result<TaskFacts, Failure> {
        #[cfg(any(test, feature = "testing"))]
        if self.t.node.decisions_wait() {
            return Err(super::inbound::not_ported("tests"));
        }
        // The floor register lends itself the transaction: it is read
        // before the facts borrow it.
        let (moderator, holder) =
            super::floor::triggers(self.t, self.group_id_(), &self.group.policy)?;
        let mut tx = self.t.lend();
        self.facts(
            &mut **tx,
            (identity, instance),
            inner,
            (moderator.as_deref(), holder.as_deref()),
        )
    }

    /// A store failure reading the connection is the strict answer: ending.
    fn ending(&self, identity: &str, instance: &str) -> Option<Decision> {
        self.or_strict(Some(Decision::drop("connection_ending")), |tx| {
            self.ending_in(tx, identity, instance)
        })
    }

    /// The safety policy's admission, in the transaction, for this
    /// delivery: its token is kept for [`Making::inbound`].
    fn admit(&self, m: &Inbound) -> Option<Decision> {
        let admission = {
            let mut tx = self.t.lend();
            self.drain_cap(&**tx, m).and_then(|cap| {
                let mut exempt = || self.drain_exempt(m, cap);
                self.t
                    .node
                    .safety
                    .admit(&mut **tx, m, &self.delivery, &mut exempt)
            })
        };
        match admission {
            Ok(Admission::Refused(decision)) => Some(decision),
            Ok(Admission::Admitted(token)) => {
                *self.admitted.borrow_mut() = Some(token);
                None
            }
            Err(stop) => {
                self.fail(safety_failure(stop));
                Some(Decision::drop(UNDECIDED))
            }
        }
    }

    /// The safety policy's decision, in the transaction, with the token
    /// [`Making::admit`] kept: it is spent here.
    fn inbound(&self, m: &Inbound) -> Decision {
        let token = self.admitted.borrow_mut().take();
        let decided = {
            let mut tx = self.t.lend();
            self.drain_cap(&**tx, m).and_then(|cap| {
                let mut exempt = || self.drain_exempt(m, cap);
                self.t
                    .node
                    .safety
                    .inbound(&mut **tx, m, &self.delivery, token, &mut exempt)
            })
        };
        decided.unwrap_or_else(|stop| {
            self.fail(safety_failure(stop));
            Decision::drop(UNDECIDED)
        })
    }

    fn card_changed(&self, identity: &str, inner: &Map<String, Value>) -> bool {
        let Some(body) = inner.get("body").and_then(Value::as_object) else {
            return false;
        };
        if inner.get("kind").and_then(Value::as_str) != Some("a2a.agent_card") {
            return false;
        }
        self.or_strict(true, |tx| self.card_changed_in(tx, identity, body))
    }

    /// A store failure reading it: none, so the card is held, never dropped.
    fn card_held(
        &self,
        sender: &Instance,
        msg_id: &str,
        inner: &Map<String, Value>,
    ) -> Option<String> {
        let body = inner.get("body").and_then(Value::as_object)?;
        let shaped = Value::Object(crate::schemas::normalize("a2a.agent_card", body)?);
        self.or_strict(None, |tx| self.card_held_in(tx, sender, msg_id, &shaped))
    }

    fn renew_hold(&self, hold_id: &str) -> Result<(), Failure> {
        super::holds::renew(self.t, self.group_id_(), hold_id)
    }

    fn record_card_name(
        &self,
        sender: &Instance,
        msg_id: &str,
        name: &str,
        name_card: bool,
    ) -> Result<Option<Named>, Failure> {
        if sender.identity == self.me {
            self.t.sibling_named(self.group_id_())?;
            return Ok(None);
        }
        let named = self.t.stored(|tx| {
            store::cards::received(tx, self.group_id_(), sender, msg_id, name, !name_card)
        })?;
        if let Some(ref n) = named {
            let cause = format!("card:{}:{msg_id}", sender.mailbox_id);
            super::renames::after_name_change(
                self.t,
                self.group_id_(),
                &sender.identity,
                n.old.as_deref(),
                n.new.as_deref(),
                &cause,
            )?;
        }
        Ok(named)
    }

    /// `_card_problem`: a card the A2A types can't read is `malformed` (its
    /// signatures couldn't be checked, so it is never let through
    /// unchecked); one whose signatures fail against a pinned key is
    /// `bad_signature` (SPEC §10.5). The card is read as received, its
    /// keys in their order.
    fn card_problem(&self, inner: &Map<String, Value>, plaintext: &[u8]) -> String {
        if inner.get("kind").and_then(Value::as_str) != Some("a2a.agent_card") {
            return String::new();
        }
        card_problem(
            #[cfg(feature = "native")]
            self.t.node.card_keys(),
            plaintext,
        )
        .into()
    }

    /// A grant its epoch's facts don't allow (`FloorService.judge`); a
    /// failure judging it is recorded, and the grant ignored meanwhile.
    fn floor_ignores(
        &self,
        epoch: u64,
        identity: &str,
        instance: &str,
        inner: &Map<String, Value>,
    ) -> bool {
        super::floor::judged(self.t, self.group_id_(), (epoch, identity, instance), inner)
            .map_or_else(
                |failure| {
                    self.fail(failure);
                    true
                },
                |valid| !valid,
            )
    }

    fn late(&self, inner: &Map<String, Value>, hop: u64) -> bool {
        self.or_strict(false, |tx| {
            late(tx, self.group_id_(), inner, hop, self.max_turns)
        })
    }

    fn record_dropped(&self, msg_id: &str, hop: i64) -> Result<(), Failure> {
        self.record_hop(msg_id, hop)
    }

    fn record_hop(&self, msg_id: &str, hop: i64) -> Result<(), Failure> {
        let now = self.t.now_secs();
        self.t
            .stored(|tx| inbox::record_hop(tx, self.group_id_(), msg_id, hop, now))
    }

    fn record_asked(
        &self,
        msg_id: &str,
        task_id: Option<&str>,
        sender: &str,
    ) -> Result<(), Failure> {
        let now = self.t.now_secs();
        self.t
            .stored(|tx| tasks::record_asked(tx, self.group_id_(), msg_id, task_id, sender, now))
    }

    fn reset_loop_guard(&self) -> Result<(), Failure> {
        self.t.stored(|tx| {
            let on_the_way = crate::store::outbox::on_the_way(
                tx,
                self.group_id_(),
                self.t.node.handled(self.group_id_()),
            )?;
            crate::groups::reset_loop_guard(tx, self.group_id_(), &on_the_way)
        })?;
        self.t.node.wake_groups();
        Ok(())
    }

    fn pause_group(&self, by: &str, reason: &str) -> Result<(), Failure> {
        let now = self.t.now_secs();
        self.t
            .stored(|tx| crate::groups::pause_group(tx, self.group_id_(), by, reason, now))
    }

    /// [`triggered`] in the group decided on.
    fn triggered(&self, hop: u64, msg_id: &str, identity: &str) -> Result<(), Failure> {
        triggered(self.t, self.group_id_(), hop, msg_id, identity)
    }

    fn task_entered(
        &self,
        granting: &str,
        identity: &str,
        state: &str,
        terminal: bool,
    ) -> Result<(), Failure> {
        self.t.stored(|tx| {
            tasks::task_entered(tx, self.group_id_(), granting, identity, state, terminal)
        })
    }

    fn verified(&self, sender: &Instance) -> bool {
        self.or_strict(false, |tx| {
            Ok(admissions::load(tx, self.group_id_())?.confirmed(sender))
        })
    }

    fn new_since_verified(&self, sender: &Instance) -> Option<bool> {
        self.or_strict(None, |tx| {
            Ok(admissions::load(tx, self.group_id_())?.unconfirmed_beside(sender))
        })
    }

    fn display_name(&self, identity: &str) -> Option<String> {
        self.or_strict(None, |tx| {
            Ok(Self::member(tx, self.group_id_(), identity)?.and_then(|m| m.display_name))
        })
    }

    fn sender_name_view(&self, sender: &Instance, verified: bool) -> (Option<String>, bool) {
        self.or_strict((None, true), |tx| {
            let display =
                Self::member(tx, self.group_id_(), &sender.identity)?.and_then(|m| m.display_name);
            let nv = store::names::view(
                tx,
                self.group_id_(),
                &sender.identity,
                &self.me,
                display.as_deref(),
                verified,
            )?;
            Ok((nv.name_when_verified, nv.verified_name_recorded))
        })
    }

    /// The sender's trust here and the anchor of the rule that connected
    /// it, if one did (`trust_of`; ADR-007 Decision 2): an open door's
    /// anchor is the human's to know.
    fn trust_of(&self, identity: &str, verified: bool) -> (String, Option<String>) {
        self.or_strict(("unverified".into(), None), |tx| {
            trust_of(tx, self.group_id_(), identity, verified)
        })
    }

    /// SPEC §10.1 (`trust_state`, as [`crate::groups::trust_state`]): a
    /// member a rule connected counts as not verified.
    fn trust_state(&self) -> Json {
        self.or_strict(Json::Null, |tx| trust_state(tx, self.group_id_(), &self.me))
    }

    /// The group's setting; unread, framed.
    fn frame_text(&self) -> bool {
        self.or_strict(true, |tx| {
            let settings = self
                .t
                .node
                .safety
                .settings(tx, self.group_id_())
                .map_err(|_| StorageError::Backend("settings".into()))?;
            Ok(settings
                .get("frame_text")
                .and_then(Value::as_bool)
                .unwrap_or(true))
        })
    }
}

/// The delivery decision on `event`, the message `msg_id` of `sender` in
/// `group_id`, over its transaction; and the group's loop guard limit.
///
/// # Errors
///
/// The decision's failure, or the first a question met (a seam's included).
pub(super) fn decide<T: Transport + 'static, M: Timer + 'static>(
    t: &InTx<'_, T, M>,
    group_id: &str,
    sender: &str,
    msg_id: &str,
    event: &Value,
    replayed: bool,
) -> Result<(Made, u64), Failure> {
    let deciding = Deciding::new(t, group_id, crate::envelope::journal_key(sender, msg_id))?;
    let plaintext = super::event::plaintext(event);
    let made = make::make(&deciding, msg_id, event, &plaintext, replayed);
    deciding.finish(made).map(|made| (made, deciding.turns()))
}

#[cfg(test)]
mod tests {
    use std::future::Future as _;
    use std::sync::Arc;

    use crate::effects::Effects as _;

    use serde_json::json;

    use super::*;
    use crate::inbound::Kind;
    use crate::node::inbound::not_ported;
    use crate::node::test_support::{Native, node, query};
    use crate::platform::{SqlValue, Storage as _};
    use crate::receive;
    use crate::store::budgets::{self, Item};

    const PEER: &str = "ac:v0:peer";

    fn env(group: &str, msg_id: &str) -> Value {
        json!({"group_id": group, "sender": "mb-peer", "msg_id": msg_id, "epoch": 0})
    }

    /// An application event from the peer, its inner message `inner`.
    fn event_of(inner: &Value, replayed: bool) -> Value {
        let plaintext = serde_json::to_vec(inner).unwrap();
        json!({"type": "application", "epoch": 0, "replayed": replayed,
            "sender": {"identity": PEER, "instance_id_hex": "00", "mailbox_id": "mb-peer"},
            "plaintext": agentconnect_core::encoding::b64(&plaintext)})
    }

    fn inner_of(kind: &str, body: &Value) -> Value {
        json!({"v": 0, "seq": 1, "sender": PEER, "instance_id": "00", "to": ["*"],
            "hop": 0, "origin": "agent", "kind": kind, "body": body})
    }

    fn message() -> Value {
        inner_of("a2a.message", &json!({"parts": [{"text": "hi"}]}))
    }

    /// The node receives `event` as the relay's message `msg_id`
    /// (`from_relay`) or the journal's, through to its ack.
    async fn receive(
        node: &Native,
        group: &str,
        msg_id: &str,
        event: &Value,
        from_relay: bool,
    ) -> Result<(), Failure> {
        receive::finish(node, &env(group, msg_id), event, from_relay, "receive").await
    }

    fn write(node: &Native, sql: &str) {
        node.databases()
            .unwrap()
            .store()
            .transaction(|tx| tx.execute(sql, &[]).map(drop))
            .unwrap();
    }

    fn overrides(node: &Native, group: &str, values: &Value) {
        node.databases()
            .unwrap()
            .store()
            .transaction(|tx| {
                store::policy::set_safety_overrides(tx, group, values.as_object().unwrap())
            })
            .unwrap();
    }

    /// The delivery recorded for `msg_id`.
    fn delivery_of(node: &Native, msg_id: &str) -> Value {
        let row = one(
            node,
            &format!("SELECT delivery FROM inbox WHERE msg_id = '{msg_id}'"),
        );
        let SqlValue::Text(delivery) = &row[0] else {
            panic!("no delivery")
        };
        serde_json::from_str(delivery).unwrap()
    }

    fn one(node: &Native, sql: &str) -> Vec<SqlValue> {
        query(node, sql).remove(0)
    }

    /// Everything a message's effects may write.
    fn written(node: &Native) -> Vec<Vec<Vec<SqlValue>>> {
        [
            "inbox",
            "audit",
            "hops",
            "kv",
            "tier_budgets",
            "events",
            "transcript",
            "asked_requests",
            "request_tasks",
        ]
        .iter()
        .map(|table| query(node, &format!("SELECT * FROM {table}")))
        .collect()
    }

    /// A peer's message is decided in the transaction of its effects:
    /// delivered, its delivery recorded pending with its hop, audited (the
    /// metadata only), its trigger kept for this instance's next message,
    /// and acked.
    #[tokio::test]
    async fn a_peer_message_is_decided_recorded_audited_and_acked() {
        let (_dir, node, group) = node();
        let acks = node.acks_sent();
        receive(&node, &group, "m-1", &event_of(&message(), false), true)
            .await
            .unwrap();
        let row = one(
            &node,
            "SELECT state, hop, delivery FROM inbox WHERE msg_id = 'm-1'",
        );
        assert_eq!(
            row[..2],
            [SqlValue::Text("pending".into()), SqlValue::Integer(0)]
        );
        let SqlValue::Text(delivery) = &row[2] else {
            panic!("no delivery")
        };
        let delivery: Value = serde_json::from_str(delivery).unwrap();
        assert_eq!(delivery["addressed_to_me"], true);
        assert_eq!(delivery["sender"]["trust"], "unverified");
        assert_eq!(delivery["frame_text"], true);
        assert_eq!(
            one(
                &node,
                "SELECT direction, sender, msg_id, kind, decision, reason FROM audit \
                 WHERE direction = 'in'"
            ),
            ["in", PEER, "m-1", "a2a.message", "deliver", ""].map(|s| SqlValue::Text(s.into()))
        );
        assert_eq!(
            query(
                &node,
                &format!("SELECT value FROM kv WHERE key = 'trigger_msg/{group}'")
            ),
            [vec![SqlValue::Text("m-1".into())]]
        );
        assert_eq!(node.acks_sent(), acks + 1, "acked once recorded");
        // An ack waits on nothing the link does: done when asked.
        let ack = node.acked("m-2");
        let polled =
            std::pin::pin!(ack).poll(&mut std::task::Context::from_waker(std::task::Waker::noop()));
        assert!(polled.is_ready());
    }

    /// The recorded delivery says whether the sending instance is confirmed,
    /// whatever the member's others are, and whether another one is.
    #[tokio::test]
    async fn a_recorded_message_says_whether_its_instance_is_confirmed() {
        let (_dir, node, group) = node();
        peer_member(&node, &group, false);
        let sent = async |msg_id: &str| {
            receive(&node, &group, msg_id, &event_of(&message(), false), true)
                .await
                .unwrap();
            let sender = &delivery_of(&node, msg_id)["sender"];
            (
                sender["verified"].clone(),
                sender["new_since_verified"].clone(),
            )
        };
        let (yes, no) = (json!(true), json!(false));
        assert_eq!(sent("m-0").await, (no.clone(), no.clone()));
        write(
            &node,
            &format!(
                "UPDATE members SET instances = \
                 '[{{\"instance_id\": \"00\", \"mailbox_id\": \"mb-peer\"}}, \
                 {{\"instance_id\": \"01\", \"mailbox_id\": \"mb-other\"}}]' \
                 WHERE identity = '{PEER}'"
            ),
        );
        let other = Instance {
            instance_id: "01".into(),
            mailbox_id: "mb-other".into(),
            ..peer_instance()
        };
        crate::node::test_support::let_in(&node, &group, &other, true);
        assert_eq!(sent("m-1").await, (no.clone(), yes), "the other one is");
        assert!(store(&node, |tx| admissions::confirm(
            tx,
            &group,
            PEER,
            ("00", 9),
            None
        )));
        assert_eq!(sent("m-2").await, (json!(true), no));
    }

    /// The kind an audit row names: a kind the protocol defines, else
    /// `unknown`.
    fn known(kind: &str) -> &str {
        if crate::limits::KNOWN_KINDS.contains(&kind) {
            kind
        } else {
            "unknown"
        }
    }

    /// A message the daemon would keep to itself (an introduction, a
    /// succession vote, a SAS ceremony message) is the daemon's only within
    /// the SPEC §7.2 bounds: outside them, each is dropped as malformed,
    /// audited as its kind, and never delivered.
    #[tokio::test]
    async fn every_daemon_kind_outside_the_bounds_is_dropped_never_delivered() {
        let (_dir, node, group) = node();
        let kinds = ["control.introduction", "control.succession_vote"]
            .into_iter()
            .chain(crate::sas::SAS_KINDS);
        for (i, kind) in kinds.enumerate() {
            let mut inner = inner_of(kind, &json!({}));
            inner["to"] = json!("not a list");
            let msg_id = format!("d-{i}");
            let wakes = node.delivery_wakes();
            receive(&node, &group, &msg_id, &event_of(&inner, false), true)
                .await
                .unwrap();
            assert_eq!(
                one(
                    &node,
                    &format!("SELECT state, delivery IS NULL FROM inbox WHERE msg_id = '{msg_id}'")
                ),
                [SqlValue::Text("dropped".into()), SqlValue::Integer(1)],
                "{kind}"
            );
            assert_eq!(
                one(
                    &node,
                    &format!("SELECT kind, decision, reason FROM audit WHERE msg_id = '{msg_id}'")
                ),
                [known(kind), "drop", "malformed"].map(|s| SqlValue::Text(s.into())),
            );
            assert_eq!(node.delivery_wakes(), wakes, "{kind}: nobody woken");
        }
    }

    /// A message's rates and tier budgets are spent once: the same msg id
    /// again (the journal's replay after the relay's copy, or the relay's
    /// copy after the journal's replay) is settled as recorded, never
    /// decided again, and takes no budget or rate.
    #[tokio::test]
    async fn a_reused_msg_id_spends_no_rate_or_budget_in_either_order() {
        let (_dir, node, group) = node();
        write(&node, "UPDATE groups SET tier = 1");
        overrides(&node, &group, &json!({"sender_per_minute": 2}));
        let used = |node: &Native| {
            query(
                node,
                &format!("SELECT used FROM tier_budgets WHERE key = 'messages/{group}/{PEER}'"),
            )
        };
        // The relay's copy, then the journal's.
        receive(&node, &group, "m-1", &event_of(&message(), false), true)
            .await
            .unwrap();
        receive(&node, &group, "m-1", &event_of(&message(), true), false)
            .await
            .unwrap();
        assert_eq!(used(&node), [vec![SqlValue::Integer(1)]]);
        // The journal's, then the relay's: neither counted.
        receive(&node, &group, "m-2", &event_of(&message(), true), false)
            .await
            .unwrap();
        receive(&node, &group, "m-2", &event_of(&message(), false), true)
            .await
            .unwrap();
        assert_eq!(used(&node), [vec![SqlValue::Integer(1)]]);
        // One more is the rate's second; the next is over it.
        for msg_id in ["m-3", "m-4"] {
            receive(&node, &group, msg_id, &event_of(&message(), false), true)
                .await
                .unwrap();
        }
        assert_eq!(
            query(
                &node,
                "SELECT msg_id, decision, reason FROM audit WHERE direction = 'in' ORDER BY seq"
            ),
            [
                ["m-1", "deliver", ""],
                ["m-2", "deliver", ""],
                ["m-3", "deliver", ""],
                ["m-4", "drop", "rate_limited"],
            ]
            .map(|r| r.map(|s| SqlValue::Text(s.into())).to_vec())
        );
        assert_eq!(used(&node), [vec![SqlValue::Integer(2)]]);
    }

    /// Two senders using the same msg id are two messages: each is decided,
    /// admitted and counted once, against its own budget, as the journal
    /// key (and the admission it names) includes the sender.
    #[tokio::test]
    async fn two_senders_reusing_one_msg_id_are_counted_apart() {
        const OTHER: &str = "ac:v0:other";
        let (_dir, node, group) = node();
        write(&node, "UPDATE groups SET tier = 1");
        let mut from_other = event_of(&message(), false);
        from_other["sender"] =
            json!({"identity": OTHER, "instance_id_hex": "01", "mailbox_id": "mb-other"});
        receive(&node, &group, "m-1", &event_of(&message(), false), true)
            .await
            .unwrap();
        let mut other_env = env(&group, "m-1");
        other_env["sender"] = json!("mb-other");
        receive::finish(&node, &other_env, &from_other, true, "receive")
            .await
            .unwrap();
        assert_eq!(
            query(
                &node,
                "SELECT sender, decision FROM audit WHERE direction = 'in' AND msg_id = 'm-1' \
                 ORDER BY seq"
            ),
            [[PEER, "deliver"], [OTHER, "deliver"]]
                .map(|r| r.map(|s| SqlValue::Text(s.into())).to_vec())
        );
        for sender in [PEER, OTHER] {
            assert_eq!(
                query(
                    &node,
                    &format!(
                        "SELECT used FROM tier_budgets WHERE key = 'messages/{group}/{sender}'"
                    )
                ),
                [vec![SqlValue::Integer(1)]],
                "{sender}"
            );
        }
    }

    /// A first message under `require_approval` is held, never delivered:
    /// the held queue declines (delivers) only a peer's task the human
    /// approved, within its window. The hold commits with the message: its
    /// inbox row held, the held item naming that row, the human told
    /// `message_held`, and the copy at the relay acked. The delivery workers
    /// aren't woken.
    #[tokio::test]
    async fn a_first_message_under_require_approval_is_held_never_delivered() {
        let (_dir, node, group) = node();
        overrides(&node, &group, &json!({"require_approval": "inbound"}));
        let held = node.transact(None, |t| {
            let deciding = Deciding::new(t, &group, "k".into())?;
            let m = Inbound {
                group_id: group.clone(),
                sender: PEER.into(),
                instance: "00".into(),
                inner: message().as_object().unwrap().clone(),
                size: 10,
                owner: None,
                hop: 0,
                max_turns: 20,
                addressed: true,
                replayed: false,
                name_card: false,
                card_changed: false,
                card_held: false,
                card_problem: String::new(),
                requested: false,
                progress: false,
                trigger: false,
                admitted: false,
            };
            Ok::<_, Failure>(deciding.inbound(&m))
        });
        assert_eq!(held.unwrap(), Decision::hold("require_approval"));
        let (acks, wakes) = (node.acks_sent(), node.delivery_wakes());
        receive(&node, &group, "m-1", &event_of(&message(), false), true)
            .await
            .unwrap();
        let seq = one(&node, "SELECT seq FROM inbox WHERE msg_id = 'm-1'");
        assert_eq!(
            one(&node, "SELECT state FROM inbox WHERE msg_id = 'm-1'"),
            [SqlValue::Text("held".into())]
        );
        assert_eq!(
            one(
                &node,
                "SELECT direction, sender, msg_id, status, inbox_seq FROM held"
            ),
            [
                SqlValue::Text("in".into()),
                SqlValue::Text(PEER.into()),
                SqlValue::Text("m-1".into()),
                SqlValue::Text("pending".into()),
                seq[0].clone(),
            ]
        );
        assert_eq!(
            one(
                &node,
                "SELECT COUNT(*) FROM events WHERE type = 'message_held'"
            ),
            [SqlValue::Integer(1)]
        );
        assert_eq!(node.acks_sent(), acks + 1, "acked");
        assert_eq!(node.delivery_wakes(), wakes, "never delivered");
    }

    /// A message the node can't finish yet (it waits at a seam) is
    /// redelivered by the relay, unacked, and decided again each time. Each
    /// attempt's rate count is given back with its rolled-back transaction,
    /// so the message is never dropped as rate-limited for its own
    /// redeliveries, and keeps waiting for its port; the sender's rate is
    /// whole for its other messages, and a real rate drop still counts.
    #[tokio::test]
    async fn a_message_waiting_on_a_seam_spends_none_of_its_senders_rate() {
        let (_dir, node, group) = node();
        overrides(&node, &group, &json!({"sender_per_minute": 3}));
        node.decisions_wait_for_tests(true);
        let (before, acks) = (written(&node), node.acks_sent());
        for attempt in 1..=6 {
            let failed = receive(&node, &group, "m-1", &event_of(&message(), false), true)
                .await
                .unwrap_err();
            assert!(
                failed.reason.starts_with("not_ported:") && failed.reason.contains("tests"),
                "attempt {attempt}: {}",
                failed.reason
            );
        }
        assert_eq!(
            (written(&node), node.acks_sent()),
            (before, acks),
            "nothing kept or acked"
        );
        // The whole rate is left: three messages pass, a fourth doesn't.
        node.decisions_wait_for_tests(false);
        for msg_id in ["m-2", "m-3", "m-4", "m-5"] {
            receive(&node, &group, msg_id, &event_of(&message(), false), true)
                .await
                .unwrap();
        }
        assert_eq!(
            query(
                &node,
                "SELECT msg_id, decision, reason FROM audit WHERE direction = 'in' ORDER BY seq"
            ),
            [
                ["m-2", "deliver", ""],
                ["m-3", "deliver", ""],
                ["m-4", "deliver", ""],
                ["m-5", "drop", "rate_limited"],
            ]
            .map(|r| r.map(|s| SqlValue::Text(s.into())).to_vec())
        );
    }

    /// The node goes on to a frame the relay link marked as part of the
    /// reconnect drain, or not: what is received next is that frame's.
    async fn handling(node: &Native, drained: bool) {
        let frame = json!({"t": "tests", crate::relay::DRAIN_KEY: drained});
        crate::inbound::Frames::dispatch(node, &frame)
            .await
            .unwrap();
    }

    /// Receive `n` messages of the peer, `{prefix}-0` onwards, in one
    /// instant; how many were dropped as over the rate.
    async fn burst(node: &Native, group: &str, prefix: &str, n: usize) -> usize {
        for i in 0..n {
            let msg_id = format!("{prefix}-{i}");
            receive(node, group, &msg_id, &event_of(&message(), false), true)
                .await
                .unwrap();
        }
        query(
            node,
            &format!(
                "SELECT msg_id FROM audit WHERE reason = 'rate_limited' \
                 AND msg_id LIKE '{prefix}-%'"
            ),
        )
        .len()
    }

    /// What queued at the relay while the node was away doesn't count
    /// against its sender's per-minute rate, up to twice that rate; past
    /// it, the rate holds for the drain too. So a relay that never says
    /// the drain ended gets a sender no more than that past its rate.
    #[tokio::test]
    async fn a_drain_passes_the_rate_up_to_the_senders_budget() {
        let (_dir, node, group) = node();
        overrides(&node, &group, &json!({"sender_per_minute": 3}));
        handling(&node, true).await;
        assert_eq!(burst(&node, &group, "queued", 6).await, 0);
        // The budget is spent and none of the rate is: three more pass.
        assert_eq!(burst(&node, &group, "past", 5).await, 2);
    }

    /// The first message after the drain is limited as any other, however
    /// much of the drain's budget is left.
    #[tokio::test]
    async fn a_live_message_after_the_drain_is_limited_as_usual() {
        let (_dir, node, group) = node();
        overrides(&node, &group, &json!({"sender_per_minute": 3}));
        handling(&node, true).await;
        assert_eq!(burst(&node, &group, "queued", 4).await, 0);
        handling(&node, false).await;
        assert_eq!(burst(&node, &group, "live", 4).await, 1);
    }

    /// The budget is each identity's in each group: one peer's drained
    /// messages take nothing from another's.
    #[tokio::test]
    async fn one_senders_drain_spends_nothing_of_another() {
        let (_dir, node, group) = node();
        overrides(&node, &group, &json!({"sender_per_minute": 3}));
        for _ in 0..6 {
            assert!(node.drain_exempt(&group, "ac:v0:other", 6));
        }
        assert!(!node.drain_exempt(&group, "ac:v0:other", 6), "spent");
        handling(&node, true).await;
        assert_eq!(burst(&node, &group, "queued", 6).await, 0);
    }

    /// A drained message whose transaction rolls back gives its exemption
    /// back: the relay delivers it again, and it is counted once.
    #[tokio::test]
    async fn a_drained_message_rolled_back_spends_none_of_the_budget() {
        let (_dir, node, group) = node();
        overrides(&node, &group, &json!({"sender_per_minute": 3}));
        handling(&node, true).await;
        node.decisions_wait_for_tests(true);
        for _ in 0..8 {
            receive(&node, &group, "m-1", &event_of(&message(), false), true)
                .await
                .unwrap_err();
        }
        node.decisions_wait_for_tests(false);
        assert_eq!(
            burst(&node, &group, "queued", 9).await,
            0,
            "6 exempt, 3 counted"
        );
    }

    /// A restricted tier's message over its connection's daily budget is
    /// dropped as `tier_budget`, recorded and audited, and the human hears
    /// the budget is used up.
    #[tokio::test]
    async fn a_tier_message_over_its_daily_budget_is_dropped() {
        let (_dir, node, group) = node();
        write(&node, "UPDATE groups SET tier = 1");
        let limit = tier::restricted_limits(None).unwrap()["connection_messages_per_day"];
        let day = node.now_secs().div_euclid(crate::budget::DAY_SECS);
        node.databases()
            .unwrap()
            .store()
            .transaction(|tx| {
                let key = format!("messages/{group}/{PEER}");
                budgets::take(
                    tx,
                    &[Item {
                        key,
                        amount: limit,
                        limit,
                    }],
                    day,
                )
                .map(drop)
            })
            .unwrap();
        receive(&node, &group, "m-1", &event_of(&message(), false), true)
            .await
            .unwrap();
        assert_eq!(
            one(&node, "SELECT state FROM inbox WHERE msg_id = 'm-1'"),
            [SqlValue::Text("dropped".into())]
        );
        assert_eq!(
            one(
                &node,
                "SELECT decision, reason FROM audit WHERE msg_id = 'm-1'"
            ),
            ["drop", "tier_budget"].map(|s| SqlValue::Text(s.into()))
        );
        assert_eq!(
            one(
                &node,
                "SELECT COUNT(*) FROM events WHERE type = 'tier_budget_exhausted'"
            ),
            [SqlValue::Integer(1)]
        );
    }

    /// Every path whose port hasn't landed is a seam: the message's
    /// transaction rolls back whole (nothing it wrote is kept, a tier budget
    /// it took included) and it waits, unacked.
    #[tokio::test]
    async fn every_seam_rolls_the_message_back_and_leaves_it_unacked() {
        // Every delivery decision waits at the tests' seam, a port no one
        // closes: the paths that waited at a real port have all landed.
        type Setup = fn(&Native, &str);
        let waits: Setup = |node, _| node.decisions_wait_for_tests(true);
        let cases: Vec<(&str, Setup, Value, &str)> =
            vec![("a message", waits, event_of(&message(), false), "tests")];
        for (name, setup, event, port) in cases {
            let (_dir, node, group) = node();
            setup(&node, &group);
            let (before, acks) = (written(&node), node.acks_sent());
            let failed = receive(&node, &group, "m-1", &event, true)
                .await
                .expect_err(name);
            assert_eq!(failed.kind, Kind::NotServed, "{name}");
            assert!(
                failed.reason.starts_with("not_ported:") && failed.reason.contains(port),
                "{name}: {}",
                failed.reason
            );
            assert_eq!(written(&node), before, "{name}: nothing kept");
            assert_eq!(node.acks_sent(), acks, "{name}: unacked");
        }
    }

    /// A message past the group's limit, received end to end, doesn't
    /// trigger the agent and trips the loop guard with its record (SPEC
    /// 10.3): the human hears `loop_guard` and the group's `control.pause`
    /// is queued replying to it, once; the next one past the limit only
    /// arrives as context.
    #[tokio::test]
    async fn a_message_past_the_limit_trips_the_loop_guard_once() {
        let (_dir, node, group) = crate::node::test_support::node_caught_up();
        let mut far = message();
        far["hop"] = json!(25);
        for msg_id in ["m-1", "m-2"] {
            receive(&node, &group, msg_id, &event_of(&far, false), true)
                .await
                .unwrap();
        }
        assert_eq!(
            query(
                &node,
                "SELECT json_extract(data, '$.msg_id'), json_extract(data, '$.hop'), \
                 json_extract(data, '$.max_agent_turns') FROM events WHERE type = 'loop_guard'"
            ),
            [[
                SqlValue::Text("m-1".into()),
                SqlValue::Integer(25),
                SqlValue::Integer(20)
            ]]
        );
        assert_eq!(
            query(
                &node,
                "SELECT json_extract(payload, '$.inner.reply_to') FROM outbox \
                 WHERE json_extract(payload, '$.inner.kind') = 'control.pause'"
            ),
            [[SqlValue::Text(r#"["m-1"]"#.into())]]
        );
    }

    /// A drop for a violation counts against its sender, and the human
    /// hears when the count reaches the group's threshold, in the
    /// Python's key order. A replayed drop counts too: on the node a replay
    /// follows an attempt that rolled back, whose count was given back.
    #[tokio::test]
    async fn repeated_violations_alert_the_human_once_the_threshold_is_reached() {
        let (_dir, node, group) = node();
        overrides(&node, &group, &json!({"violation_threshold": 2}));
        receive(&node, &group, "v-1", &event_of(&malformed(), false), true)
            .await
            .unwrap();
        assert_eq!(alerts(&node), Vec::<Vec<SqlValue>>::new());
        receive(&node, &group, "v-2", &event_of(&malformed(), true), false)
            .await
            .unwrap();
        assert_eq!(alerts(&node), [vec![SqlValue::Text(alert(2))]]);
    }

    fn malformed() -> Value {
        let mut inner = message();
        inner["to"] = json!("not a list");
        inner
    }

    fn alerts(node: &Native) -> Vec<Vec<SqlValue>> {
        query(
            node,
            "SELECT data FROM events WHERE type = 'repeated_violations' ORDER BY rowid",
        )
    }

    fn alert(count: u32) -> String {
        format!(
            r#"{{"sender": "{PEER}", "count": {count}, "threshold": 2, "window_secs": 600, "last_reason": "malformed"}}"#
        )
    }

    /// The attempt that crosses the violations threshold rolls back (here a
    /// seam after it was counted): its count and its alert mark are given
    /// back with it, so its replay counts it again and raises the alert, and
    /// the alert of the next window isn't suppressed.
    #[tokio::test]
    async fn a_violations_alert_whose_attempt_rolled_back_is_raised_on_its_replay() {
        let clock = Arc::new(crate::platform::FakeClock::new(
            std::time::Duration::from_hours(482_136),
        ));
        let (_dir, node, group) = crate::node::test_support::node_on(
            Arc::clone(&clock),
            Arc::new(crate::platform::TokioTimer),
        );
        overrides(&node, &group, &json!({"violation_threshold": 2}));
        receive(&node, &group, "v-1", &event_of(&malformed(), false), true)
            .await
            .unwrap();
        // v-2's first attempt counts the violation, reaching the threshold,
        // then rolls back.
        let failed = node
            .apply_for_test(&group, "v-2", |a| {
                let alert = a.violation(PEER, "malformed").unwrap();
                assert!(alert.is_some(), "the threshold was reached");
                Some(Err(not_ported("test a seam after the count")))
            })
            .unwrap_err();
        assert!(failed.reason.starts_with("not_ported"));
        assert_eq!(alerts(&node), Vec::<Vec<SqlValue>>::new(), "rolled back");
        receive(&node, &group, "v-2", &event_of(&malformed(), true), false)
            .await
            .unwrap();
        assert_eq!(
            alerts(&node),
            [vec![SqlValue::Text(alert(2))]],
            "raised on its replay"
        );
        // A window later, the next crossing is alerted again.
        clock.advance(std::time::Duration::from_secs(601));
        for msg_id in ["v-3", "v-4"] {
            receive(&node, &group, msg_id, &event_of(&malformed(), false), true)
                .await
                .unwrap();
        }
        assert_eq!(alerts(&node).len(), 2, "the next window's alert");
    }

    /// A group that keeps a transcript keeps a delivered message's inner
    /// message in it, with the delivery; one that doesn't keeps nothing.
    #[tokio::test]
    async fn a_delivered_message_is_transcribed_when_the_group_keeps_a_transcript() {
        let (_dir, node, group) = node();
        let transcript = |node: &Native| {
            query(
                node,
                "SELECT direction, sender, msg_id, kind FROM transcript",
            )
        };
        receive(&node, &group, "t-1", &event_of(&message(), false), true)
            .await
            .unwrap();
        assert_eq!(transcript(&node), Vec::<Vec<SqlValue>>::new());
        overrides(&node, &group, &json!({"transcript": true}));
        receive(&node, &group, "t-2", &event_of(&message(), false), true)
            .await
            .unwrap();
        assert_eq!(
            transcript(&node),
            [["in", PEER, "t-2", "a2a.message"]
                .map(|s| SqlValue::Text(s.into()))
                .to_vec()]
        );
    }

    /// The human turns framing off for a group (SPEC 10.1): what is
    /// delivered in it says so, and says framed until then.
    #[tokio::test]
    async fn a_delivery_carries_the_groups_framing() {
        let (_dir, node, group) = node();
        let framed = |node: &Native| decided(node, &group, |d| d.frame_text());
        assert!(framed(&node), "the default");
        overrides(&node, &group, &json!({"frame_text": false}));
        assert!(!framed(&node), "turned off");
    }

    fn store<R>(node: &Native, f: impl FnOnce(&mut dyn Tx) -> Result<R, StorageError>) -> R {
        node.databases().unwrap().store().transaction(f).unwrap()
    }

    /// The peer's one instance.
    fn peer_instance() -> Instance {
        Instance {
            identity: PEER.into(),
            instance_id: "00".into(),
            mailbox_id: "mb-peer".into(),
        }
    }

    /// The peer as a member of the group, with its one instance.
    fn peer_member(node: &Native, group: &str, verified: bool) {
        write(
            node,
            &format!(
                "INSERT INTO members (group_id, identity, display_name, instances) VALUES \
                 ('{group}', '{PEER}', 'Peer', \
                 '[{{\"instance_id\": \"00\", \"mailbox_id\": \"mb-peer\"}}]')"
            ),
        );
        crate::node::test_support::let_in(node, group, &peer_instance(), verified);
    }

    /// A standing rule's connection of the peer, anchored on `anchor`.
    fn auto(node: &Native, group: &str, anchor: &str) {
        store(node, |tx| {
            trust::add_auto(
                tx,
                &trust::AutoConnection {
                    group_id: group.into(),
                    identity: PEER.into(),
                    rule: "rule-a".into(),
                    anchor: anchor.into(),
                    via: "knock".into(),
                    request_id: "r-1".into(),
                    rule_hash: "h".into(),
                    ..trust::AutoConnection::default()
                },
            )
            .map(drop)
        });
    }

    fn decided<R>(
        node: &Native,
        group: &str,
        f: impl FnOnce(
            &Deciding<'_, '_, crate::platform::NativeTransport, crate::platform::TokioTimer>,
        ) -> R,
    ) -> R {
        let mut out = None;
        node.transact(None, |t| {
            out = Some(f(&Deciding::new(t, group, "k".into())?));
            Ok::<_, Failure>(())
        })
        .unwrap();
        out.unwrap()
    }

    /// A task update that names no task, and an update of a task whose state
    /// nobody acts on (it is working), are not addressed to this instance,
    /// even from the peer this instance asked, and trigger nothing.
    #[tokio::test]
    async fn a_task_update_that_gives_nothing_to_act_on_addresses_nobody() {
        let (_dir, node, group) = node();
        let now = node.now_secs();
        store(&node, |tx| {
            tasks::record_request(tx, &group, "req-1", None, &[PEER], None, now)
        });
        let addressed = |msg_id: &str| delivery_of(&node, msg_id)["addressed_to_me"].clone();
        let mut nameless = inner_of(
            "a2a.task_status",
            &json!({"status": {"state": "input-required"}}),
        );
        nameless["reply_to"] = json!(["req-1"]);
        let mut working = inner_of(
            "a2a.task_status",
            &json!({"taskId": "t-1", "status": {"state": "working"}}),
        );
        working["reply_to"] = json!(["req-1"]);
        for (msg_id, inner) in [("n-0", nameless), ("w-0", working)] {
            receive(&node, &group, msg_id, &event_of(&inner, false), true)
                .await
                .unwrap();
            assert_eq!(addressed(msg_id), false, "{msg_id}");
        }
        assert_eq!(
            query(
                &node,
                "SELECT triggered FROM request_tasks WHERE msg_id = 'req-1'"
            ),
            [vec![SqlValue::Text("[]".into())]],
            "nothing triggered the request"
        );
    }

    /// A policy with no `floor` was never recorded, as when the core couldn't
    /// be read at a join: nothing is addressed to this instance, whose agent
    /// only sees the message. A `floor` that names no mode (a number) is no
    /// floor mode: neither is anything then, as this instance holds neither
    /// the moderator's role nor the floor.
    #[tokio::test]
    async fn a_policy_without_a_floor_or_a_mode_addresses_nobody() {
        let (_dir, node, group) = node();
        let addressed = |msg_id: &str| delivery_of(&node, msg_id)["addressed_to_me"].clone();
        write(&node, "UPDATE groups SET policy = '{}'");
        receive(
            &node,
            &group,
            "m-unknown",
            &event_of(&message(), false),
            true,
        )
        .await
        .unwrap();
        assert_eq!(addressed("m-unknown"), false);
        write(
            &node,
            "UPDATE groups SET policy = json_set(policy, '$.floor', 7)",
        );
        receive(&node, &group, "m-none", &event_of(&message(), false), true)
            .await
            .unwrap();
        assert_eq!(addressed("m-none"), false);
    }

    /// In a `moderated` group a message to everyone is addressed to this
    /// instance only while it is the effective moderator or holds the floor
    /// (SPEC §9.3), as the floor register reads them: the owner, by
    /// default. A grant its epoch's facts don't allow is ignored.
    #[tokio::test]
    async fn a_moderated_floor_addresses_its_moderator_as_the_register_reads_it() {
        let (_dir, node, group) = node();
        let addressed = |msg_id: &str| delivery_of(&node, msg_id)["addressed_to_me"].clone();
        write(
            &node,
            "UPDATE groups SET policy = json_set(policy, '$.floor', 'moderated')",
        );
        receive(&node, &group, "m-mine", &event_of(&message(), false), true)
            .await
            .unwrap();
        assert_eq!(addressed("m-mine"), true, "this instance moderates");
        // A grant from the peer, who neither moderates nor holds the floor,
        // is judged on its epoch's facts and ignored.
        let grant = inner_of("control.floor", &json!({"holder": PEER, "counter": 1}));
        receive(&node, &group, "g-1", &event_of(&grant, false), true)
            .await
            .unwrap();
        assert_eq!(
            one(
                &node,
                "SELECT decision, reason FROM audit WHERE msg_id = 'g-1'"
            ),
            ["drop", "floor_ignored"].map(|s| SqlValue::Text(s.into()))
        );
    }

    /// A task update answering a request of this instance that asked the
    /// peer is granted, triggers on a state the requester acts on (once),
    /// and records it entered; a cancel is addressed only from the task's
    /// requester.
    #[tokio::test]
    async fn a_task_update_triggers_its_requester_once_and_a_cancel_needs_the_requester() {
        let (_dir, node, group) = node();
        let now = node.now_secs();
        store(&node, |tx| {
            tasks::record_request(tx, &group, "req-1", None, &[PEER], None, now)
        });
        let mut update = inner_of(
            "a2a.task_status",
            &json!({"taskId": "t-1", "status": {"state": "input-required"}}),
        );
        update["reply_to"] = json!(["req-1"]);
        update["to"] = json!(["*"]);
        receive(&node, &group, "u-1", &event_of(&update, false), true)
            .await
            .unwrap();
        let addressed = |node: &Native, msg_id: &str| {
            let row = one(
                node,
                &format!("SELECT delivery FROM inbox WHERE msg_id = '{msg_id}'"),
            );
            let SqlValue::Text(delivery) = &row[0] else {
                panic!("no delivery")
            };
            serde_json::from_str::<Value>(delivery).unwrap()["addressed_to_me"].clone()
        };
        assert_eq!(addressed(&node, "u-1"), true, "granted, and acted on");
        assert_eq!(
            query(
                &node,
                "SELECT triggered FROM request_tasks WHERE msg_id = 'req-1'"
            ),
            [vec![SqlValue::Text(
                r#"["TASK_STATE_INPUT_REQUIRED"]"#.into()
            )]]
        );
        receive(&node, &group, "u-2", &event_of(&update, false), true)
            .await
            .unwrap();
        assert_eq!(
            addressed(&node, "u-2"),
            false,
            "the same state again: progress"
        );
        // A cancel of a task this instance doesn't run: not addressed.
        let cancel = inner_of("a2a.task_cancel", &json!({"id": "t-9"}));
        receive(&node, &group, "c-1", &event_of(&cancel, false), true)
            .await
            .unwrap();
        assert_eq!(addressed(&node, "c-1"), false);
    }

    /// A request grants one task to the member it asked, bound to the instance
    /// that opened it (SPEC §9.3): an update of another task, from another
    /// instance of the member or from a member not asked is context, and so is
    /// any update after the task ended.
    #[tokio::test]
    async fn a_request_grants_one_task_to_the_instance_that_answers_it() {
        let (_dir, node, group) = node();
        let now = node.now_secs();
        store(&node, |tx| {
            tasks::record_request(tx, &group, "req-1", None, &[PEER], None, now)
        });
        let updates = [
            ("u-1", PEER, "00", "t-1", "input-required", true),
            ("u-2", PEER, "00", "t-2", "completed", false),
            ("u-3", PEER, "01", "t-1", "completed", false),
            ("u-4", PEER, "01", "t-3", "completed", false),
            ("u-5", "ac:v0:other", "00", "t-1", "completed", false),
            ("u-6", PEER, "00", "t-1", "completed", true),
            ("u-7", PEER, "00", "t-1", "failed", false),
        ];
        for (msg_id, identity, instance, task, state, triggers) in updates {
            let mut update = inner_of(
                "a2a.task_status",
                &json!({"taskId": task, "status": {"state": state}}),
            );
            update["reply_to"] = json!(["req-1"]);
            update["sender"] = json!(identity);
            update["instance_id"] = json!(instance);
            let mut event = event_of(&update, false);
            event["sender"]["identity"] = json!(identity);
            event["sender"]["instance_id_hex"] = json!(instance);
            receive(&node, &group, msg_id, &event, true).await.unwrap();
            assert_eq!(
                delivery_of(&node, msg_id)["addressed_to_me"],
                triggers,
                "{msg_id}"
            );
        }
    }

    /// A message from an instance whose connection is ending is dropped,
    /// unless the hold is on other instances, or the connection ended and
    /// the instance is a member again.
    #[tokio::test]
    async fn a_message_from_an_ending_connection_is_dropped_unless_heard() {
        let (_dir, node, group) = node();
        let ending = |node: &Native| decided(node, &group, |d| d.ending(PEER, "00"));
        assert_eq!(ending(&node), None, "no connection");
        auto(&node, &group, "a");
        assert_eq!(ending(&node), None, "not ending");
        store(&node, |tx| {
            trust::set_ending(tx, &group, PEER, "revoked", Some(&["01".to_owned()])).map(drop)
        });
        assert_eq!(ending(&node), None, "another instance is held");
        store(&node, |tx| {
            trust::set_instances(tx, &group, PEER, None).map(drop)
        });
        let dropped = Some(Decision::drop("connection_ending"));
        assert_eq!(ending(&node), dropped, "ending");
        store(&node, |tx| trust::end_auto(tx, &group, PEER, 1).map(drop));
        assert_eq!(ending(&node), dropped, "ended, and not a member");
        peer_member(&node, &group, false);
        assert_eq!(ending(&node), None, "a member again");
    }

    /// The sender's trust: a member the human verified is `verified`; one a
    /// rule connected is `auto` with its rule's anchor, except an open
    /// door's; anyone else `unverified`. The group's counts follow.
    #[tokio::test]
    async fn the_senders_trust_is_its_verification_or_its_rule() {
        let (_dir, node, group) = node();
        let trust = |node: &Native, verified| decided(node, &group, |d| d.trust_of(PEER, verified));
        assert_eq!(trust(&node, false), ("unverified".into(), None));
        auto(&node, &group, "anchor-1");
        assert_eq!(
            trust(&node, false),
            ("auto".into(), Some("anchor-1".into()))
        );
        assert_eq!(
            trust(&node, true),
            ("verified".into(), Some("anchor-1".into()))
        );
        peer_member(&node, &group, false);
        let state = decided(&node, &group, |d| {
            (
                d.trust_state(),
                d.verified(&peer_instance()),
                d.display_name(PEER),
            )
        });
        assert_eq!(
            pyjson::dumps(&state.0),
            r#"{"self": "unverified", "verified_members": 0, "auto_members": 1, "members": 2}"#
        );
        assert_eq!((state.1, state.2.as_deref()), (false, Some("Peer")));
        // The human's SAS run changes the trust state only: the connection
        // stays under its rule, as it was.
        let connection = || query(&node, "SELECT * FROM auto_connections");
        let before = connection();
        store(&node, |tx| {
            admissions::confirm(tx, &group, PEER, ("00", 9), None)
        });
        assert_eq!(connection(), before);
        let state = decided(&node, &group, |d| {
            (d.trust_state(), d.verified(&peer_instance()))
        });
        assert_eq!(
            pyjson::dumps(&state.0),
            r#"{"self": "verified", "verified_members": 1, "auto_members": 0, "members": 2}"#
        );
        assert!(state.1);
        write(&node, "UPDATE auto_connections SET anchor = 'open'");
        assert_eq!(
            trust(&node, false),
            ("auto".into(), None),
            "an open door's anchor is the human's"
        );
    }

    /// An Agent Card is never let through unchecked; whether it changed is
    /// read against the card kept, as values.
    #[tokio::test]
    async fn an_agent_card_is_compared_with_the_one_kept() {
        let (_dir, node, group) = node();
        let card = json!({"name": "Peer", "description": "d", "version": "1"});
        let inner = inner_of("a2a.agent_card", &card);
        let map = inner.as_object().unwrap().clone();
        let changed = |node: &Native| decided(node, &group, |d| d.card_changed(PEER, &map));
        assert!(changed(&node), "none kept");
        let shaped =
            crate::schemas::normalize("a2a.agent_card", card.as_object().unwrap()).unwrap();
        let kept = pyjson::loads(Value::Object(shaped).to_string().as_bytes(), 16).unwrap();
        store(&node, |tx| membership::put_card(tx, &group, PEER, &kept));
        assert!(changed(&node), "absent member keeps no card");
        peer_member(&node, &group, false);
        store(&node, |tx| membership::put_card(tx, &group, PEER, &kept));
        assert!(!changed(&node), "the same card");
        assert!(!decided(&node, &group, |d| d
            .card_changed(PEER, message().as_object().unwrap())));
        // No keys pinned: a card that parses has no problem.
        let text = serde_json::to_vec(&inner).unwrap();
        assert_eq!(decided(&node, &group, |d| d.card_problem(&map, &text)), "");
        // A body the A2A types can't read is malformed.
        let unread = inner_of("a2a.agent_card", &json!({"capabilities": ["streaming"]}));
        let unread_text = serde_json::to_vec(&unread).unwrap();
        let unread_map = unread.as_object().unwrap().clone();
        assert_eq!(
            decided(&node, &group, |d| d.card_problem(&unread_map, &unread_text)),
            "malformed"
        );
    }

    /// A card signed with a pinned key (`a2a.card_keys_file`) is delivered;
    /// the same card changed after it was signed is dropped as
    /// `bad_signature`, with its audit row; an unsigned one isn't checked. The
    /// file's entries that pin nothing don't change that, and each is logged.
    #[tokio::test]
    async fn a_card_signed_with_a_pinned_key_is_delivered_and_a_bad_one_dropped() {
        use aws_lc_rs::signature::{Ed25519KeyPair, KeyPair as _};
        let seed: [u8; 32] = agentconnect_core::Rng::for_test("card-key")
            .array()
            .unwrap();
        let key = Ed25519KeyPair::from_seed_unchecked(&seed).unwrap();
        let b64 = agentconnect_core::encoding::b64;
        let x = b64(key.public_key().as_ref());
        let jwks = json!({"keys": [
            {"kty": "OKP", "crv": "Ed25519", "x": x},
            {"kty": "OKP", "crv": "Ed25519", "kid": "k1", "x": x},
            "k1",
        ]});
        let keys_dir = tempfile::tempdir().unwrap();
        let keys_file = keys_dir.path().join("card-keys.json");
        std::fs::write(&keys_file, jwks.to_string()).unwrap();
        let clock = Arc::new(crate::platform::FakeClock::new(
            std::time::Duration::from_hours(482_136),
        ));
        let logged = crate::node::test_support::log_records();
        let (_dir, node, group) = crate::node::test_support::node_configured(
            clock,
            Arc::new(crate::platform::TokioTimer),
            |cfg| cfg.a2a_card_keys_file = Some(keys_file.clone()),
        );
        let warned: Vec<_> = logged
            .lock()
            .unwrap()
            .iter()
            .filter(|r| r.event == "card_key_not_used")
            .map(|r| (r.level, r.fields.clone()))
            .collect();
        let entry = |n: u64, why: &str| {
            let fields = vec![
                ("position".to_owned(), json!(n)),
                ("reason".to_owned(), json!(why)),
            ];
            (tracing::Level::WARN, fields)
        };
        assert_eq!(
            warned,
            [entry(1, "it has no `kid`"), entry(3, "it isn't an object"),]
        );
        let card = json!({"name": "Peer", "description": "d", "version": "1"});
        let canonical =
            crate::agent_card::parse_card(&pyjson::loads(card.to_string().as_bytes(), 16).unwrap())
                .unwrap()
                .canonical()
                .unwrap();
        let protected = b64(br#"{"alg":"EdDSA","kid":"k1"}"#);
        let input = format!("{protected}.{}", b64(canonical.as_bytes()));
        let sig = b64(key.sign(input.as_bytes()).as_ref());
        let signed = |description: &str| {
            json!({"name": "Peer", "description": description, "version": "1",
                "signatures": [{"protected": protected, "signature": sig}]})
        };
        let problem = |body: &Value| {
            let inner = inner_of("a2a.agent_card", body);
            let text = serde_json::to_vec(&inner).unwrap();
            decided(&node, &group, |d| {
                d.card_problem(inner.as_object().unwrap(), &text)
            })
        };
        assert_eq!(problem(&signed("d")), "", "verified");
        assert_eq!(problem(&signed("changed")), "bad_signature");
        assert_eq!(problem(&card), "", "unsigned");
        let bad = inner_of("a2a.agent_card", &signed("changed"));
        receive(&node, &group, "card-bad", &event_of(&bad, false), true)
            .await
            .unwrap();
        assert_eq!(
            one(
                &node,
                "SELECT decision, reason FROM audit WHERE msg_id = 'card-bad'"
            ),
            ["drop", "bad_signature"].map(|s| SqlValue::Text(s.into()))
        );
        let good = inner_of("a2a.agent_card", &signed("d"));
        receive(&node, &group, "card-good", &event_of(&good, false), true)
            .await
            .unwrap();
        assert_eq!(
            query(
                &node,
                "SELECT reason FROM audit WHERE msg_id = 'card-good' AND decision = 'drop'"
            ),
            Vec::<Vec<SqlValue>>::new(),
            "not dropped"
        );
    }

    /// The loop guard's limit: the group policy's (20 by default), and a
    /// restricted tier's group's no more than its profile's, the restricted
    /// defaults' when it can't be read.
    #[tokio::test]
    async fn the_loop_guard_limit_is_the_group_policy_within_a_tier_profile() {
        let (_dir, node, group) = node();
        // The method's path ties the host's lifetimes to one call.
        #[allow(clippy::redundant_closure_for_method_calls)]
        let turns = |node: &Native| decided(node, &group, |d| d.turns());
        assert_eq!(turns(&node), DEFAULT_MAX_TURNS);
        write(
            &node,
            "UPDATE groups SET policy = json_set(policy, '$.loop_guard', json('{\"max_agent_turns\": 3}'))",
        );
        assert_eq!(turns(&node), 3);
        write(
            &node,
            "UPDATE groups SET policy = json_set(policy, '$.loop_guard', json('{\"max_agent_turns\": -1}'))",
        );
        assert_eq!(turns(&node), 0, "a negative limit allows no turn");
        write(
            &node,
            "UPDATE groups SET policy = json_remove(policy, '$.loop_guard'), tier = 1",
        );
        let tier =
            u64::try_from(tier::restricted_limits(None).unwrap()["max_agent_turns"]).unwrap();
        assert_eq!(turns(&node), DEFAULT_MAX_TURNS.min(tier));
        write(&node, "DROP TABLE auto_connections");
        assert_eq!(
            turns(&node),
            DEFAULT_MAX_TURNS.min(tier),
            "unread: the restricted defaults"
        );
    }

    /// The hop of a message dropped as malformed: none for a human's or a
    /// malformed hop; one more than a message it replies to; the hop it
    /// claims when those can't be read.
    #[tokio::test]
    async fn a_dropped_messages_hop_is_read_else_the_claimed_one() {
        let (_dir, node, group) = node();
        store(&node, |tx| inbox::record_hop(tx, &group, "m-0", 6, 0));
        let mut inner = message();
        inner["hop"] = json!(2);
        inner["reply_to"] = json!(["m-0", 5]);
        let hop = |node: &Native, inner: &Value| {
            decided(node, &group, |d| {
                d.dropped_hop("m-d", inner.as_object().unwrap())
            })
        };
        assert_eq!(hop(&node, &inner), Some(7));
        let mut human = inner.clone();
        human["origin"] = json!("human");
        assert_eq!(hop(&node, &human), None);
        let mut bad = inner.clone();
        bad["hop"] = json!(-1);
        assert_eq!(hop(&node, &bad), None);
        write(&node, "DROP TABLE hops");
        assert_eq!(hop(&node, &inner), Some(2), "unread: the claimed hop");
    }

    /// A human's resume, received, starts the loop guard again; its hop is
    /// kept for the messages that reply to it.
    #[tokio::test]
    async fn a_received_human_resume_resets_the_loop_guard() {
        let (_dir, node, group) = node();
        store(&node, |tx| {
            store::kv::set(tx, &format!("loop_paused/{group}"), "1")
        });
        let mut resume = inner_of("control.resume", &json!({}));
        resume["origin"] = json!("human");
        receive(&node, &group, "r-1", &event_of(&resume, false), true)
            .await
            .unwrap();
        assert_eq!(
            query(
                &node,
                &format!("SELECT value FROM kv WHERE key = 'loop_paused/{group}'")
            ),
            [vec![SqlValue::Text("0".into())]]
        );
    }

    /// An agent message, or a control, at `hop` that replies to `refs`.
    fn named(kind: &str, body: &Value, hop: u64, refs: &[&str]) -> Value {
        let mut inner = inner_of(kind, body);
        inner["hop"] = json!(hop);
        if !refs.is_empty() {
            inner["reply_to"] = json!(refs);
        }
        inner
    }

    /// Steps against one group: an inner received, and what the group shows
    /// after it: who reported a pause, how often this node's guard tripped
    /// and how often the agent was triggered.
    async fn play(steps: &[(&str, Value, Option<&str>, i64, i64)]) {
        let (_dir, node, group) = crate::node::test_support::node_caught_up();
        for (msg_id, inner, by, trips, triggered) in steps {
            receive(&node, &group, msg_id, &event_of(inner, false), true)
                .await
                .unwrap();
            let paused = store(&node, |tx| crate::groups::paused(tx, &group));
            assert_eq!(paused.map(|p| p.by).as_deref(), *by, "{msg_id}");
            let count = |sql: &str| one(&node, sql)[0].clone();
            assert_eq!(
                count("SELECT COUNT(*) FROM events WHERE type = 'loop_guard'"),
                SqlValue::Integer(*trips),
                "{msg_id}"
            );
            assert_eq!(
                count(
                    "SELECT COUNT(*) FROM inbox WHERE group_id IS NOT NULL \
                     AND msg_id LIKE 't-%' \
                     AND json_extract(delivery, '$.addressed_to_me') = 1"
                ),
                SqlValue::Integer(*triggered),
                "{msg_id}"
            );
        }
    }

    fn said(hop: u64, refs: &[&str]) -> Value {
        named(
            "a2a.message",
            &json!({"parts": [{"text": "hi"}]}),
            hop,
            refs,
        )
    }

    fn pause(hop: u64, refs: &[&str]) -> Value {
        named("control.pause", &json!({"reason": "loop_guard"}), hop, refs)
    }

    fn resume() -> Value {
        let mut resume = inner_of("control.resume", &json!({}));
        resume["origin"] = json!("human");
        resume
    }

    /// A pause about the episode that a person ended isn't shown and trips no
    /// guard, nor does one about that one; any other counts as before.
    #[tokio::test]
    async fn a_late_pause_pauses_nothing() {
        play(&[
            ("p-0", pause(0, &["x"]), Some(PEER), 0, 0),
            ("r-0", resume(), None, 0, 0),
            ("t-1", said(21, &[]), Some("self"), 1, 0),
            ("p-1", pause(22, &["t-1"]), Some("self"), 1, 0),
            ("r-1", resume(), None, 1, 0),
            ("p-2", pause(22, &["t-1"]), None, 1, 0),
            ("p-3", pause(23, &["p-2"]), None, 1, 0),
            ("p-4", pause(23, &["p-1"]), None, 1, 0),
            ("t-2", said(21, &[]), Some("self"), 2, 0),
            ("r-2", resume(), None, 2, 0),
            ("p-5", pause(22, &["t-2"]), None, 2, 0),
            // One that names a message since, one that isn't known, or nothing
            // is shown, as reported.
            ("t-3", said(1, &[]), None, 2, 1),
            ("p-6", pause(2, &["t-3", "t-2"]), Some(PEER), 2, 1),
            ("r-3", resume(), None, 2, 1),
            ("p-7", pause(0, &["t-2", "x"]), Some(PEER), 2, 1),
            ("r-4", resume(), None, 2, 1),
            ("p-8", pause(0, &[]), Some(PEER), 2, 1),
            // Past the limit, it trips this node's guard too, so that its
            // person hears of a loop that only the others saw the end of.
            ("r-5", resume(), None, 2, 1),
            ("p-9", pause(22, &["x"]), Some("self"), 3, 1),
        ])
        .await;
    }

    /// A person's pause counts whatever it names.
    #[tokio::test]
    async fn a_persons_late_pause_counts() {
        let human = named("control.pause", &json!({"reason": "human"}), 0, &["t-1"]);
        play(&[
            ("t-1", said(21, &[]), Some("self"), 1, 0),
            ("r-1", resume(), None, 1, 0),
            ("p-1", human, Some(PEER), 1, 0),
        ])
        .await;
    }

    /// What an ended episode left behind triggers nobody and pauses nothing,
    /// but naming it hides no new loop: a message at the limit since the
    /// resume, and the next one past it pauses whatever it names.
    #[tokio::test]
    async fn an_old_name_neither_pauses_nor_hides() {
        play(&[
            ("t-1", said(21, &[]), Some("self"), 1, 0),
            ("r-1", resume(), None, 1, 0),
            ("t-2", said(22, &["t-1"]), None, 1, 0),
            // Its hop isn't raised by the old message any more.
            ("t-4", said(1, &["t-1"]), None, 1, 1),
            ("t-5", said(19, &["t-1"]), None, 1, 2),
            ("t-6", said(21, &["t-1"]), None, 1, 2),
            // Raised by what came since, as before: 20, the limit.
            ("t-7", said(0, &["t-5"]), None, 1, 3),
            ("t-8", said(21, &["t-1"]), Some("self"), 2, 3),
        ])
        .await;
        // A claimed hop below what it names since the resume is raised past it.
        play(&[
            ("t-1", said(21, &[]), Some("self"), 1, 0),
            ("r-1", resume(), None, 1, 0),
            ("t-2", said(20, &["t-1"]), None, 1, 1),
            ("t-3", said(0, &["t-1", "t-2"]), Some("self"), 2, 1),
        ])
        .await;
    }

    /// An id from before the resume that another sender's message has since is
    /// from before it no more: the next message past the limit that names it
    /// pauses, and so does another member's pause.
    #[tokio::test]
    async fn a_reused_id_hides_no_new_loop() {
        for last in [said(21, &["t-1"]), pause(0, &["t-1"])] {
            let (_dir, node, group) = crate::node::test_support::node_caught_up();
            let steps = [
                ("mb-peer", "t-1", said(3, &[])),
                ("mb-peer", "r-1", resume()),
                ("mb-other", "t-1", said(19, &[])),
                ("mb-peer", "t-2", last),
            ];
            for (sender, msg_id, inner) in steps {
                assert!(store(&node, |tx| crate::groups::paused(tx, &group)).is_none());
                let mut env = env(&group, msg_id);
                env["sender"] = json!(sender);
                let event = event_of(&inner, false);
                receive::finish(&node, &env, &event, true, "receive")
                    .await
                    .unwrap();
            }
            assert!(store(&node, |tx| crate::groups::paused(tx, &group)).is_some());
        }
    }

    /// An id recorded since the resume keeps its first hop even if another
    /// sender reuses it with a higher hop on an accepted or dropped message.
    #[tokio::test]
    async fn an_id_since_the_resume_keeps_its_first_hop() {
        let (_dir, node, group) = crate::node::test_support::node_caught_up();
        let mut human = said(0, &[]);
        human["origin"] = json!("human");
        let mut malformed = said(20, &[]);
        malformed["to"] = json!("me");
        for (sender, msg_id, inner) in [
            ("mb-peer", "q-1", human),
            ("mb-other", "q-1", malformed),
            ("mb-other", "q-1", said(20, &[])),
            ("mb-peer", "a-1", said(1, &["q-1"])),
        ] {
            let mut env = env(&group, msg_id);
            env["sender"] = json!(sender);
            receive::finish(&node, &env, &event_of(&inner, false), true, "receive")
                .await
                .unwrap();
        }
        assert_eq!(
            store(&node, |tx| inbox::hops(tx, &group, &["q-1", "a-1"])),
            [0, 1]
        );
        assert!(store(&node, |tx| crate::groups::paused(tx, &group)).is_none());
    }

    /// The limit reached by a message that the agent never gets is reached: a
    /// late one past it pauses.
    #[tokio::test]
    async fn a_dropped_message_at_the_limit_counts() {
        let mut odd = said(20, &[]);
        odd["to"] = json!("me");
        let close = named("control.close", &json!({}), 20, &[]);
        for dropped in [odd, close] {
            play(&[
                ("t-1", said(21, &[]), Some("self"), 1, 0),
                ("r-1", resume(), None, 1, 0),
                ("o-1", dropped, None, 1, 0),
                ("t-2", said(21, &["t-1"]), Some("self"), 2, 0),
            ])
            .await;
        }
    }

    /// Where no turn is allowed, the first answer after the resume is past
    /// the limit, whatever it names: nothing is late but a guard's pause.
    #[tokio::test]
    async fn nothing_past_a_limit_of_no_turn_is_late() {
        let (_dir, node, group) = crate::node::test_support::node_caught_up();
        store(&node, |tx| {
            inbox::record_hop(tx, &group, "m", 1, 0)?;
            crate::groups::reset_loop_guard(tx, &group, &[])?;
            let late =
                |inner: Value, turns| super::late(tx, &group, inner.as_object().unwrap(), 1, turns);
            assert!(!late(said(1, &["m"]), 0)?);
            assert!(late(pause(1, &["m"]), 0)?);
            Ok(())
        });
    }

    /// This instance's own message that is sealed when a resume arrives may
    /// reach the others after it, so it keeps its count; one that isn't, and
    /// the guard's own pause, are from before it.
    #[tokio::test]
    async fn an_own_message_on_the_way_keeps_its_count_across_a_resume() {
        let (_dir, node, group) = crate::node::test_support::node_caught_up();
        store(&node, |tx| {
            for (msg_id, kind, sealed) in [
                ("m-sealed", "a2a.message", true),
                ("m-waits", "a2a.message", false),
                ("m-pause", "control.pause", true),
            ] {
                let mut payload = json!({"msg_id": msg_id,
                    "inner": {"kind": kind, "body": {"reason": "loop_guard"}}});
                if sealed {
                    payload["env"] = json!({});
                }
                let payload = crate::pyjson::Json::from(&payload);
                store::outbox::enqueue(tx, "app", Some(&group), &payload, 0)?;
                inbox::record_hop(tx, &group, msg_id, 4, 0)?;
            }
            Ok(())
        });
        receive(&node, &group, "r-1", &event_of(&resume(), false), true)
            .await
            .unwrap();
        assert_eq!(
            store(&node, |tx| inbox::hops(
                tx,
                &group,
                &["m-sealed", "m-waits", "m-pause"]
            )),
            [4, -1, -1]
        );
    }

    /// SPEC §10.3: a beacon neither counts toward the loop guard nor records a
    /// hop, whether its epoch matches, disagrees, fails schema validation, is
    /// dropped by policy, or is queued by this node's freshness timer.
    #[tokio::test]
    async fn beacons_never_count_toward_the_loop_guard_whatever_their_epoch() {
        let (_dir, node, group) = crate::node::test_support::node_caught_up();
        let before_hops = query(&node, "SELECT * FROM hops");
        let beacon = |body: Value| {
            let mut inner = inner_of(crate::freshness::BEACON, &body);
            inner["hop"] = json!(99);
            inner
        };
        for (i, body) in [
            json!({"epoch": 0, "at": 0}),
            json!({"epoch": 2, "at": 0}),
            json!({"epoch": "bad", "at": 0}),
        ]
        .into_iter()
        .enumerate()
        {
            receive(
                &node,
                &group,
                &format!("b-{i}"),
                &event_of(&beacon(body), false),
                true,
            )
            .await
            .unwrap();
        }
        overrides(&node, &group, &json!({"sender_per_minute": 1}));
        receive(
            &node,
            &group,
            "b-rate",
            &event_of(&beacon(json!({"epoch": 0, "at": 0})), false),
            true,
        )
        .await
        .unwrap();
        node.transact(None, |t| {
            t.stored(|tx| store::kv::set(tx, &format!("trigger_hop/{group}"), "20"))?;
            let host = crate::node::fresh::FreshTx::new(t);
            let _ = crate::freshness::TimerHost::send_internal(
                &host,
                &group,
                crate::freshness::BEACON,
                &crate::freshness::unsealed_beacon(),
            )
            .unwrap();
            Ok(())
        })
        .unwrap();
        assert_eq!(query(&node, "SELECT * FROM hops"), before_hops);
        assert!(!store(&node, |tx| inbox::reached(tx, &group, 2)));
        assert_eq!(store(&node, |tx| crate::groups::paused(tx, &group)), None);
        assert_eq!(
            query(&node, "SELECT * FROM events WHERE type = 'loop_guard'"),
            Vec::<Vec<SqlValue>>::new()
        );
    }

    /// SPEC §10.3: a card, or the capabilities a member says as it joins, is no
    /// turn and triggers no agent, whoever sends it, whatever it claims or
    /// carries, and whether it is taken, held, approved, dropped for the rate or
    /// malformed. Otherwise a card at hop 0 would be a way around the limit.
    #[tokio::test]
    async fn no_card_is_a_turn_or_triggers_an_agent_whatever_is_in_it() {
        for approval in ["off", "inbound"] {
            for max_turns in [0, 2] {
                for rate in [30, 1] {
                    cards_come(approval, max_turns, rate).await;
                }
            }
        }
    }

    /// What may come as a card or as capabilities.
    fn card_bodies() -> Vec<(&'static str, Value)> {
        let asks = json!({"name": "Planner", "description": "d", "taskId": "t-1", "id": "t-1",
            "state": "completed", "instance": "00", "holder": "ac:v0:me", "reason": "x"});
        vec![
            ("a2a.agent_card", asks.clone()),
            ("a2a.agent_card", json!({"name": "Planner"})),
            ("a2a.agent_card", json!({"name": 5})),
            (
                "a2a.agent_card",
                json!({"name": "x", "parts": [{"text": "do it"}]}),
            ),
            (
                "control.capabilities",
                json!({"adapters": [], "accepts": ["text"]}),
            ),
        ]
    }

    async fn cards_come(approval: &str, max_turns: i64, rate: i64) {
        use crate::tokens::HumanDigest;
        let approve = |node: &Native, hold_id: &str| {
            let digest = HumanDigest::for_tests("human");
            let human = digest.admit("human").unwrap();
            node.approve_message(&human, hold_id).unwrap();
        };
        let text = |v: &[SqlValue]| match &v[0] {
            SqlValue::Text(t) => t.clone(),
            other => panic!("{other:?}"),
        };
        let (_dir, node, group) = crate::node::test_support::node_caught_up();
        peer_member(&node, &group, false);
        write(
            &node,
            &format!(
                "UPDATE groups SET policy = json_set(policy, '$.loop_guard', \
                 json('{{\"max_agent_turns\": {max_turns}}}'))"
            ),
        );
        overrides(
            &node,
            &group,
            &json!({"require_approval": approval, "sender_per_minute": rate}),
        );
        // What the count is before: the agent's last trigger at 2,
        // and a message at the limit.
        store(&node, |tx| {
            store::kv::set(tx, &format!("trigger_hop/{group}"), "2")?;
            store::kv::set(tx, &format!("trigger_msg/{group}"), "m-0")?;
            inbox::record_hop(tx, &group, "m-0", 2, 0)
        });
        let count = || {
            let sql = "SELECT msg_id, hop FROM hops UNION ALL SELECT key, value \
                       FROM kv WHERE key LIKE 'trigger%' OR key LIKE 'loop_%'";
            (
                query(&node, sql),
                store(&node, |tx| crate::groups::paused(tx, &group)),
            )
        };
        let before = count();
        let me = node.me();
        let mut n = 0;
        for (kind, body) in card_bodies() {
            for (hop, origin, sender) in [
                (0, "agent", PEER),
                (0, "human", PEER),
                (99, "agent", PEER),
                (0, "agent", me.as_str()),
            ] {
                n += 1;
                let mut inner = inner_of(kind, &body);
                inner["hop"] = json!(hop);
                inner["origin"] = json!(origin);
                inner["sender"] = json!(sender);
                inner["to"] = json!([me]);
                inner["addressee"] = json!([me]);
                inner["reply_to"] = json!(["m-0"]);
                let mut event = event_of(&inner, false);
                event["sender"]["identity"] = json!(sender);
                receive(&node, &group, &format!("c-{n}"), &event, true)
                    .await
                    .unwrap();
            }
        }
        let held = query(&node, "SELECT hold_id FROM held WHERE status = 'pending'");
        assert_eq!(!held.is_empty(), approval == "inbound");
        if max_turns == 0 {
            // As an earlier version held it: one that triggers.
            write(
                &node,
                "UPDATE inbox SET delivery = \
                 json_set(delivery, '$.addressed_to_me', json('true')) \
                 WHERE state = 'held'",
            );
        }
        for row in &held {
            approve(&node, &text(row));
        }
        let case = format!("{approval}, {max_turns} turns, {rate} a minute");
        assert_eq!(count(), before, "{case}");
        let triggering = "SELECT msg_id FROM inbox WHERE \
                          json_extract(delivery, '$.addressed_to_me') = 1";
        assert_eq!(
            query(&node, triggering),
            Vec::<Vec<SqlValue>>::new(),
            "{case}"
        );
        let hop = store(&node, |tx| {
            crate::node::send::reply_hop(tx, &group, &["c-1".into()])
        });
        assert_eq!(hop.0, 3, "naming a card lowers nothing: {case}");
    }

    /// A late message is new all the same: what names it is not late. Another
    /// member's guard may have tripped on it, not knowing what it names.
    #[tokio::test]
    async fn what_names_a_late_message_counts() {
        for (last, by, trips) in [
            (pause(0, &["t-2"]), PEER, 1),
            (said(23, &["t-2"]), "self", 2),
        ] {
            play(&[
                ("t-1", said(21, &[]), Some("self"), 1, 0),
                ("r-1", resume(), None, 1, 0),
                ("t-2", said(22, &["t-1"]), None, 1, 0),
                ("t-3", last, Some(by), trips, 0),
            ])
            .await;
        }
    }

    /// A malformed message counts by its hop, as before, unless it is late.
    #[tokio::test]
    async fn a_malformed_message_past_the_limit_counts_unless_it_is_late() {
        let odd = |refs: &[&str]| {
            let mut inner = said(22, refs);
            inner["to"] = json!("me");
            inner
        };
        play(&[
            ("t-1", said(21, &[]), Some("self"), 1, 0),
            ("r-1", resume(), None, 1, 0),
            ("o-1", odd(&["t-1"]), None, 1, 0),
            ("o-2", odd(&["x"]), Some("self"), 2, 0),
        ])
        .await;
    }

    /// The safety policy failing to read the group's settings fails the
    /// message, its decision the strict one meanwhile: nothing is kept and
    /// it is not acked. So does a group that isn't there.
    #[tokio::test]
    async fn a_failure_of_the_policy_fails_the_message() {
        let (_dir, node, group) = node();
        write(&node, "DROP TABLE group_safety");
        let (before, acks) = (written(&node), node.acks_sent());
        let failed = receive(&node, &group, "m-1", &event_of(&message(), false), true)
            .await
            .unwrap_err();
        assert_eq!(failed.kind, Kind::Transient);
        assert_eq!((written(&node), node.acks_sent()), (before, acks));
        node.transact(None, |t| {
            let deciding = Deciding::new(t, &group, "k".into())?;
            assert!(deciding.frame_text(), "unread: framed");
            let m = Inbound {
                group_id: group.clone(),
                sender: PEER.into(),
                instance: "00".into(),
                inner: message().as_object().unwrap().clone(),
                size: 10,
                owner: None,
                hop: 0,
                max_turns: 20,
                addressed: true,
                replayed: false,
                name_card: false,
                card_changed: false,
                card_held: false,
                card_problem: String::new(),
                requested: false,
                progress: false,
                trigger: false,
                admitted: false,
            };
            assert_eq!(deciding.inbound(&m), Decision::drop(UNDECIDED));
            assert!(deciding.finish(Err(not_ported("x"))).is_err());
            assert!(Deciding::new(t, "no-such-group", "k".into()).is_err());
            Ok::<_, Failure>(())
        })
        .unwrap();
    }

    /// A failure judging a grant (the floor register's store) answers
    /// `ignored` and lets the decision carry on to a value, which still
    /// fails the decision: what it was decided is never the message's.
    #[tokio::test]
    async fn a_failed_floor_judgement_still_fails_the_decision() {
        let (_dir, node, group) = node();
        node.transact(None, |t| {
            t.stored(|tx| tx.execute("DROP TABLE floor_state", &[]).map(drop))?;
            let deciding = Deciding::new(t, &group, "k".into()).unwrap();
            assert!(deciding.floor_ignores(0, PEER, "00", &Map::new()));
            let made = Made {
                delivery: None,
                decision: Decision::drop("floor_ignored"),
                kind: "control.floor".into(),
                hop: Some(0),
                names: None,
            };
            let failed = deciding.finish(Ok(made)).unwrap_err();
            assert_eq!(
                (failed.kind, failed.reason.as_str()),
                (Kind::Transient, "StorageError")
            );
            Err::<(), _>(not_ported("test roll back"))
        })
        .unwrap_err();
    }

    /// The decision's own questions answer the strict value when the store
    /// fails them, and the message fails on it: a connection that can't be
    /// read is ending, a member that can't be read isn't verified.
    #[tokio::test]
    async fn a_store_failure_in_a_question_is_strict_and_fails_the_message() {
        let (_dir, node, group) = node();
        write(&node, "DROP TABLE auto_connections");
        let (before, acks) = (written(&node), node.acks_sent());
        let failed = receive(&node, &group, "m-1", &event_of(&message(), false), true)
            .await
            .unwrap_err();
        assert_eq!(failed.kind, Kind::Transient);
        assert_eq!(written(&node), before);
        assert_eq!(node.acks_sent(), acks);
        node.transact(None, |t| {
            let deciding = Deciding::new(t, &group, "k".into()).unwrap();
            assert_eq!(
                deciding.ending(PEER, "00"),
                Some(Decision::drop("connection_ending"))
            );
            assert_eq!(deciding.trust_of(PEER, false), ("unverified".into(), None));
            // What failed first is the message's, whatever was decided.
            let failed = deciding.finish(Err(not_ported("decided"))).unwrap_err();
            assert_eq!(failed.kind, Kind::Transient);
            Ok::<_, Failure>(())
        })
        .unwrap();
    }

    #[tokio::test]
    async fn receiving_control_pause_records_peer_and_own_pauses() {
        use crate::groups::{GroupPause, paused};

        let (_dir, node, group) = node();
        peer_member(&node, &group, false);
        let read_pause = || {
            node.databases()
                .unwrap()
                .store()
                .transaction(|tx| paused(&*tx, &group))
                .unwrap()
        };

        let peer_pause = inner_of("control.pause", &json!({"reason": "custom"}));
        receive(&node, &group, "m-p1", &event_of(&peer_pause, false), true)
            .await
            .unwrap();
        let first = read_pause().unwrap();
        assert_eq!((first.by.as_str(), first.reason.as_str()), (PEER, "other"));
        assert!(first.since.is_some());

        let me = node.me();
        let own_inner = json!({
            "v": 0, "seq": 2, "sender": me, "instance_id": "01", "to": ["*"],
            "hop": 0, "origin": "agent", "kind": "control.pause", "body": {"reason": "human"}
        });
        let own_bytes = serde_json::to_vec(&own_inner).unwrap();
        let own_event = json!({
            "type": "application", "epoch": 0, "replayed": false,
            "sender": {"identity": me, "instance_id_hex": "01", "mailbox_id": "mb-own"},
            "plaintext": agentconnect_core::encoding::b64(&own_bytes)
        });
        receive(&node, &group, "m-p2", &own_event, true)
            .await
            .unwrap();
        assert_eq!(
            read_pause(),
            Some(GroupPause {
                by: "self".into(),
                reason: "human".into(),
                since: first.since,
            })
        );
    }

    #[tokio::test]
    async fn a_name_card_records_the_name_and_is_done_with_no_delivery_hold_turn_or_trigger() {
        let (_dir, node, group) = node();
        peer_member(&node, &group, false);
        let outbox_before = query(&node, "SELECT 1 FROM outbox").len();
        for (i, mode) in ["inbound", "both"].into_iter().enumerate() {
            overrides(
                &node,
                &group,
                &json!({"require_approval": mode, "transcript": true}),
            );
            let mut card = inner_of("a2a.agent_card", &json!({"name": format!("Scout {i}")}));
            card["hop"] = json!(99);
            let msg_id = format!("nc-{i}");
            receive(&node, &group, &msg_id, &event_of(&card, false), true)
                .await
                .unwrap();
            assert_eq!(
                one(
                    &node,
                    &format!("SELECT state, delivery, hop FROM inbox WHERE msg_id = '{msg_id}'"),
                ),
                [
                    SqlValue::Text("done".into()),
                    SqlValue::Null,
                    SqlValue::Null
                ]
            );
            assert_eq!(
                one(
                    &node,
                    &format!("SELECT decision, reason, class FROM audit WHERE msg_id = '{msg_id}'"),
                ),
                ["deliver_as_context", "name", "routine"].map(|s| SqlValue::Text(s.into()))
            );
            assert_eq!(
                one(
                    &node,
                    &format!("SELECT display_name FROM members WHERE identity = '{PEER}'"),
                ),
                [SqlValue::Text(format!("Scout {i}"))]
            );
        }
        assert!(query(&node, "SELECT 1 FROM held").is_empty(), "never held");
        assert!(
            query(&node, "SELECT 1 FROM hops WHERE msg_id LIKE 'nc-%'").is_empty(),
            "no hop effect"
        );
        assert!(
            query(&node, "SELECT 1 FROM transcript").is_empty(),
            "not transcribed"
        );
        assert_eq!(
            query(&node, "SELECT 1 FROM outbox").len(),
            outbox_before,
            "no loop-guard pause queued"
        );
        assert!(
            query(&node, "SELECT 1 FROM kv WHERE key LIKE 'trigger_%'").is_empty(),
            "no trigger"
        );
        assert!(
            query(
                &node,
                &format!("SELECT 1 FROM agent_cards WHERE identity = '{PEER}'")
            )
            .is_empty(),
            "not stored as a full card"
        );
    }

    /// The name shown for the peer.
    fn shown(node: &Native) -> SqlValue {
        one(
            node,
            &format!("SELECT display_name FROM members WHERE identity = '{PEER}'"),
        )
        .remove(0)
    }

    fn txt(s: &str) -> SqlValue {
        SqlValue::Text(s.into())
    }

    fn full_card(name: &str) -> Value {
        json!({"name": name, "description": "d", "version": "1"})
    }

    /// An Agent Card, full or not, from the peer's device at `mb-peer`.
    async fn card(node: &Native, group: &str, msg_id: &str, body: &Value) {
        let event = event_of(&inner_of("a2a.agent_card", body), false);
        receive(node, group, msg_id, &event, true).await.unwrap();
    }

    fn reason(node: &Native, msg_id: &str) -> SqlValue {
        let sql = format!("SELECT reason FROM audit WHERE msg_id = '{msg_id}'");
        one(node, &sql).remove(0)
    }

    /// Without an adapter a full card waits, and its name is shown at receipt.
    /// Of one device's cards the newest counts, a name card too; a name card of
    /// another device doesn't count beside a full one.
    #[tokio::test]
    async fn the_newest_card_of_a_device_counts_and_a_full_one_beats_other_devices() {
        let (_dir, node, group) = node();
        peer_member(&node, &group, false);
        write(
            &node,
            "UPDATE members SET instances = json_insert(instances, '$[#]', \
             json('{\"instance_id\": \"01\", \"mailbox_id\": \"mb-two\"}'))",
        );
        card(&node, &group, "c-1", &json!({"name": "Name one"})).await;
        assert_eq!(shown(&node), txt("Name one"));
        card(&node, &group, "c-2", &full_card("Real\u{202e}  one")).await;
        assert_eq!(shown(&node), txt("Real one"), "cleaned");

        let mut other = event_of(
            &inner_of("a2a.agent_card", &json!({"name": "Name two"})),
            false,
        );
        other["sender"]["mailbox_id"] = json!("mb-two");
        other["sender"]["instance_id_hex"] = json!("01");
        receive(&node, &group, "c-3", &other, true).await.unwrap();
        assert_eq!(shown(&node), txt("Real one"), "a full card waits");
        assert_eq!(
            one(&node, "SELECT names FROM audit WHERE msg_id = 'c-3'"),
            [txt(
                r#"{"old": "Real one", "new": "Real one", "ignored": "Name two"}"#
            )]
        );

        card(&node, &group, "c-4", &json!({"name": "Name three"})).await;
        assert_eq!(shown(&node), txt("Name three"), "no full card any more");
        assert_eq!(
            query(
                &node,
                "SELECT msg_id, names FROM audit WHERE msg_id IN ('c-2', 'c-4') ORDER BY seq"
            ),
            [
                vec![txt("c-2"), SqlValue::Null],
                vec![
                    txt("c-4"),
                    txt(r#"{"old": "Real one", "new": "Name three"}"#)
                ]
            ]
        );
    }

    /// A card in the human's queue shows no name, and its copies renew it,
    /// unless another card of the device took effect since or was approved.
    #[tokio::test]
    async fn a_copy_renews_the_newest_card_that_waits_and_no_other() {
        let (_dir, node, group) = node();
        peer_member(&node, &group, false);
        node.believe_clock();
        overrides(&node, &group, &json!({"require_approval": "inbound"}));
        let hold = |msg_id: &str| crate::held::hold_id(&group, "in", msg_id);
        let until = |msg_id: &str| {
            let sql = format!(
                "SELECT expires_at FROM held WHERE hold_id = '{}'",
                hold(msg_id)
            );
            one(&node, &sql).remove(0)
        };
        let digest = crate::tokens::HumanDigest::for_tests("human");
        let human = digest.admit("human").unwrap();

        card(&node, &group, "b-1", &full_card("B")).await;
        assert_eq!(shown(&node), txt("Peer"), "nothing of a card that waits");
        write(
            &node,
            "UPDATE held SET created_at = created_at - 60, expires_at = expires_at - 60",
        );
        let before = until("b-1");
        card(&node, &group, "b-2", &full_card("B")).await;
        assert_eq!(reason(&node, "b-2"), txt("card_pending"));
        let (SqlValue::Integer(before), SqlValue::Integer(after)) = (before, until("b-1")) else {
            panic!("no times")
        };
        assert_eq!(after, before + 60, "as if it were held now");

        // A name card came between: B is the newest again only by a new hold.
        card(&node, &group, "n-1", &json!({"name": "N"})).await;
        card(&node, &group, "b-3", &full_card("B")).await;
        assert_eq!(reason(&node, "b-3"), txt("card_changed"));

        // C was approved and isn't delivered yet: B differs from it.
        card(&node, &group, "c-1", &full_card("C")).await;
        node.approve_message(&human, &hold("c-1")).unwrap();
        assert_eq!(shown(&node), txt("N"), "until it is delivered");
        card(&node, &group, "b-4", &full_card("B")).await;
        assert_eq!(reason(&node, "b-4"), txt("card_changed"));

        // One whose window has passed is no longer there to be renewed.
        write(
            &node,
            "UPDATE held SET created_at = created_at - 9000, expires_at = expires_at - 9000",
        );
        card(&node, &group, "b-5", &full_card("B")).await;
        assert_eq!(reason(&node, "b-5"), txt("card_changed"));
    }

    #[tokio::test]
    async fn a_real_card_already_held_for_a_member_is_not_held_twice() {
        let (_dir, node, group) = node();
        peer_member(&node, &group, false);
        overrides(&node, &group, &json!({"require_approval": "inbound"}));
        receive(
            &node,
            &group,
            "held-msg",
            &event_of(&message(), false),
            true,
        )
        .await
        .unwrap();

        let card = json!({"name": "Planner", "description": "Plans.", "version": "1"});
        for i in 0..5 {
            let mut body = card.clone();
            body["extra_ignored"] = json!(i);
            let inner = inner_of("a2a.agent_card", &body);
            receive(
                &node,
                &group,
                &format!("dup-{i}"),
                &event_of(&inner, false),
                true,
            )
            .await
            .unwrap();
        }
        assert_eq!(
            query(
                &node,
                "SELECT msg_id FROM held WHERE status = 'pending' AND kind = 'a2a.agent_card'"
            ),
            [[SqlValue::Text("dup-0".into())]],
            "same card held once across resends"
        );
        assert_eq!(
            one(
                &node,
                "SELECT decision, reason FROM audit WHERE msg_id = 'dup-1'"
            ),
            ["drop", "card_pending"].map(|s| SqlValue::Text(s.into()))
        );
        assert!(
            query(
                &node,
                "SELECT 1 FROM events WHERE type = 'repeated_violations'"
            )
            .is_empty(),
            "not a violation"
        );

        // A distinct real card from the same member IS held alongside the first.
        let changed = inner_of(
            "a2a.agent_card",
            &json!({"name": "Planner", "description": "Updated.", "version": "2"}),
        );
        receive(&node, &group, "diff-1", &event_of(&changed, false), true)
            .await
            .unwrap();
        assert_eq!(
            query(
                &node,
                "SELECT msg_id FROM held WHERE status = 'pending' AND kind = 'a2a.agent_card' \
                 ORDER BY created_at, hold_id"
            )
            .len(),
            2
        );
    }

    #[tokio::test]
    async fn hostile_and_non_member_name_cards_cannot_smuggle_content_or_rename() {
        let (_dir, node, group) = node();
        overrides(
            &node,
            &group,
            &json!({"require_approval": "inbound", "sender_per_minute": 4}),
        );

        // Non-member: ignored, creates no member row.
        let ghost = inner_of("a2a.agent_card", &json!({"name": "Ghost"}));
        receive(&node, &group, "nc-ghost", &event_of(&ghost, false), true)
            .await
            .unwrap();
        assert!(
            query(
                &node,
                &format!("SELECT 1 FROM members WHERE identity = '{PEER}'")
            )
            .is_empty(),
            "non-member creates no row"
        );

        peer_member(&node, &group, false);
        // Removed / other mailbox device of a present member: ignored.
        let mut wrong_mb = event_of(
            &inner_of("a2a.agent_card", &json!({"name": "From removed device"})),
            false,
        );
        wrong_mb["sender"]["mailbox_id"] = json!("mb-gone");
        receive(&node, &group, "nc-gone-dev", &wrong_mb, true)
            .await
            .unwrap();
        assert_eq!(
            one(
                &node,
                &format!("SELECT display_name FROM members WHERE identity = '{PEER}'")
            ),
            [SqlValue::Text("Peer".into())],
            "removed device does not overwrite the member's existing name"
        );

        // Own identity: never overwrites own display_name.
        let me = node.me();
        write(
            &node,
            &format!(
                "INSERT OR REPLACE INTO members (group_id, identity, role, instances, display_name) \
                 VALUES ('{group}', '{me}', 'owner', '[{{\"instance_id\":\"00\",\"mailbox_id\":\"mb-me\"}}]', 'Mine')"
            ),
        );
        let mut own_ev = event_of(
            &inner_of("a2a.agent_card", &json!({"name": "Other replica"})),
            false,
        );
        own_ev["sender"]["identity"] = json!(me);
        own_ev["sender"]["instance_id_hex"] = json!("01");
        own_ev["sender"]["mailbox_id"] = json!("mb-me");
        receive(&node, &group, "nc-own", &own_ev, true)
            .await
            .unwrap();
        assert_eq!(
            one(
                &node,
                &format!("SELECT display_name FROM members WHERE identity = '{me}'")
            ),
            [SqlValue::Text("Mine".into())]
        );

        // Fresh rate window for PEER: 4 allowed per minute, 5th rate_limited.
        let eighty = "N".repeat(80);
        let over = "N".repeat(81);
        for (id, body, want_reason) in [
            ("nc-80", json!({"name": eighty}), "name"),
            ("nc-81", json!({"name": over}), "malformed"),
            ("nc-type", json!({"name": 5}), "malformed"),
            ("nc-parts", json!({"name": "ok", "parts": []}), "malformed"),
            ("nc-id", json!({"name": "ac:v0:someone"}), "name"),
            ("nc-rate", json!({"name": "Too fast"}), "rate_limited"),
        ] {
            let inner = inner_of("a2a.agent_card", &body);
            receive(&node, &group, id, &event_of(&inner, false), true)
                .await
                .unwrap();
            assert_eq!(
                one(
                    &node,
                    &format!("SELECT reason FROM audit WHERE msg_id = '{id}'")
                ),
                [SqlValue::Text(want_reason.into())],
                "{id}"
            );
        }
        assert_eq!(
            one(
                &node,
                &format!("SELECT display_name FROM members WHERE identity = '{PEER}'")
            ),
            [SqlValue::Null],
            "id-shaped name cleared to null and rate-limited card did not overwrite"
        );
    }

    #[tokio::test(flavor = "current_thread")]
    async fn renamed_verified_members_propagate_through_all_node_views() {
        use crate::node::api::Caller;
        use crate::tokens::HumanDigest;

        let (_dir, node, group) = node();
        let node = std::sync::Arc::new(node);
        let peer = agentconnect_core::identity::identity_id(&[7; 32]);
        let peer_inst = Instance {
            identity: peer.clone(),
            instance_id: "00".into(),
            mailbox_id: "mb-peer".into(),
        };
        let digest = HumanDigest::for_tests("human token");
        let human = digest.admit("human token").unwrap();
        let human_caller = Caller::Human(digest.admit("human token").unwrap());

        write(
            &node,
            &format!(
                "INSERT INTO members (group_id, identity, display_name, role, instances) \
                 VALUES ('{group}', '{peer}', 'Peer', 'member', \
                 '[{{\"instance_id\":\"00\",\"mailbox_id\":\"mb-peer\"}}]')"
            ),
        );
        crate::node::test_support::let_in(&node, &group, &peer_inst, true);
        store(&node, |tx| {
            admissions::confirm(tx, &group, &peer, ("00", 0), Some("Peer"))
        });
        write(
            &node,
            &format!(
                "INSERT INTO auto_connections (group_id, identity, rule, anchor, via, request_id, \
                 rule_hash, approved_at, display_name, mailbox_id) VALUES \
                 ('{group}', '{peer}', 'pinned', 'pinned', 'invite', 'req-1', 'h1', 1, 'Peer', 'mb-peer')"
            ),
        );

        let from_peer = |mut inner: Value| {
            inner["sender"] = json!(peer);
            let mut ev = event_of(&inner, false);
            ev["sender"]["identity"] = json!(peer);
            ev
        };

        // Rename verified peer "Peer" -> "Marko".
        let nc = inner_of("a2a.agent_card", &json!({"name": "Marko"}));
        receive(&node, &group, "nc-marko", &from_peer(nc), true)
            .await
            .unwrap();

        receive(&node, &group, "m-renamed", &from_peer(message()), true)
            .await
            .unwrap();
        let recorded = delivery_of(&node, "m-renamed");
        assert_eq!(recorded["sender"]["name_when_verified"], "Peer");
        let shaped = Value::from(&crate::payloads::message_payload(
            &Json::Null,
            &Json::from(&recorded),
        ));
        assert_eq!(shaped["sender"]["name_when_verified"], "Peer");
        assert!(
            shaped["notice"]
                .as_str()
                .unwrap()
                .contains("(verified as \"Peer\", renamed since;")
        );

        // Group view, held item, approvals and trust connections all carry `name_when_verified`.
        let spawn: std::sync::Arc<dyn crate::platform::Spawn> = std::sync::Arc::new(
            crate::platform::TokioSpawn::new(tokio::runtime::Handle::current()),
        );
        node.start_adapters(
            Vec::new(),
            crate::delivery::Settings {
                timeout: std::time::Duration::from_secs(5),
                retry_base: std::time::Duration::from_secs(1),
                retry_cap: std::time::Duration::from_secs(2),
                cancel_grace: std::time::Duration::from_secs(1),
            },
            Vec::new(),
            &spawn,
        )
        .unwrap();
        node.start_knocks();
        let info = Value::from(&node.group_info(&Caller::Agent, &group).await.unwrap());
        let m_view = info["members"]
            .as_array()
            .unwrap()
            .iter()
            .find(|m| m["identity"] == peer)
            .unwrap();
        assert_eq!(m_view["name_when_verified"], "Peer");
        assert_eq!(m_view["previous_display_name"], "Peer");
        assert_eq!(m_view["state"], "verified");

        overrides(&node, &group, &json!({"require_approval": "inbound"}));
        receive(&node, &group, "m-held-1", &from_peer(message()), true)
            .await
            .unwrap();
        let apps = Value::from(&node.approvals_list(&human_caller).unwrap());
        assert_eq!(apps["messages"][0]["name_when_verified"], "Peer");
        assert_eq!(apps["automatic"][0]["name_when_verified"], "Peer");
        let conns = Value::from(&node.trust_connections(&human).unwrap());
        assert_eq!(conns["connections"][0]["display_name"], "Marko");
        assert_eq!(conns["connections"][0]["name_when_verified"], "Peer");
    }

    #[tokio::test(flavor = "current_thread")]
    async fn unrecorded_verified_members_propagate_through_all_node_views() {
        use crate::node::api::Caller;
        use crate::tokens::HumanDigest;

        let (_dir, node, group) = node();
        let node = std::sync::Arc::new(node);
        let peer = agentconnect_core::identity::identity_id(&[9; 32]);
        let peer_inst = Instance {
            identity: peer.clone(),
            instance_id: "00".into(),
            mailbox_id: "mb-peer".into(),
        };
        let digest = HumanDigest::for_tests("human token");
        let human = digest.admit("human token").unwrap();
        let human_caller = Caller::Human(digest.admit("human token").unwrap());
        write(
            &node,
            &format!(
                "INSERT INTO members (group_id, identity, display_name, role, instances) \
                 VALUES ('{group}', '{peer}', 'Vera', 'member', \
                 '[{{\"instance_id\":\"00\",\"mailbox_id\":\"mb-peer\"}}]')"
            ),
        );
        crate::node::test_support::let_in(&node, &group, &peer_inst, true);
        store(&node, |tx| {
            admissions::confirm(tx, &group, &peer, ("00", 0), Some("Vera"))
        });
        write(
            &node,
            &format!(
                "INSERT INTO auto_connections (group_id, identity, rule, anchor, via, request_id, \
                 rule_hash, approved_at, display_name, mailbox_id) VALUES \
                 ('{group}', '{peer}', 'pinned', 'pinned', 'invite', 'req-2', 'h1', 1, 'Vera', 'mb-peer')"
            ),
        );
        write(
            &node,
            &format!("DELETE FROM kv WHERE key = 'name/{group}/{peer}'"),
        );
        node.start_knocks();

        let mut inner = message();
        inner["sender"] = json!(peer);
        let mut ev = event_of(&inner, false);
        ev["sender"]["identity"] = json!(peer);
        overrides(&node, &group, &json!({"require_approval": "inbound"}));
        receive(&node, &group, "m-old-held", &ev, true)
            .await
            .unwrap();
        overrides(&node, &group, &json!({"require_approval": "off"}));
        receive(&node, &group, "m-old", &ev, true).await.unwrap();

        let old_rec = delivery_of(&node, "m-old");
        assert_eq!(old_rec["sender"]["verified_name_recorded"], false);
        let old_shaped = Value::from(&crate::payloads::message_payload(
            &Json::Null,
            &Json::from(&old_rec),
        ));
        assert_eq!(old_shaped["sender"]["verified_name_recorded"], false);
        assert!(
            old_shaped["notice"]
                .as_str()
                .unwrap()
                .contains("(verified; its name then isn't known;")
        );
        let apps_old = Value::from(&node.approvals_list(&human_caller).unwrap());
        assert_eq!(apps_old["messages"][0]["verified_name_recorded"], false);
        let conns_old = Value::from(&node.trust_connections(&human).unwrap());
        assert_eq!(conns_old["connections"][0]["verified_name_recorded"], false);
    }

    #[tokio::test(flavor = "current_thread")]
    async fn device_removal_uncovering_second_card_emits_member_renamed() {
        use crate::groups::MemberHost as _;

        let (_dir, node, group) = node();
        let peer = agentconnect_core::identity::identity_id(&[8; 32]);
        let peer_inst = Instance {
            identity: peer.clone(),
            instance_id: "00".into(),
            mailbox_id: "mb-peer".into(),
        };
        write(
            &node,
            &format!(
                "INSERT INTO members (group_id, identity, display_name, role, instances) \
                 VALUES ('{group}', '{peer}', 'Peer', 'member', \
                 '[{{\"instance_id\":\"00\",\"mailbox_id\":\"mb-peer\"}}, \
                   {{\"instance_id\":\"01\",\"mailbox_id\":\"mb-laptop\"}}]')"
            ),
        );
        let laptop = Instance {
            instance_id: "01".into(),
            mailbox_id: "mb-laptop".into(),
            ..peer_inst.clone()
        };
        store(&node, |tx| {
            store::cards::keep(
                tx,
                &group,
                &peer_inst,
                90,
                &Json::from(&json!({"name": "Phone", "description": "d", "version": "1"})),
            )?;
            store::cards::received(tx, &group, &laptop, "nc-lap", "Laptop", false)
        });
        let me = node.me();
        let own_inst = Json::from(&json!([{"instance_id": "aa", "mailbox_id": node.mailbox()}]));
        let kept_inst = Json::from(&json!([{"instance_id": "01", "mailbox_id": "mb-laptop"}]));
        node.transact(None, |t| {
            let host = crate::node::groups::GroupsHost::new(t);
            host.set_members(
                &group,
                &[(&me, "owner", &own_inst), (&peer, "member", &kept_inst)],
            )
            .map(drop)
            .map_err(|e| crate::inbound::Failure {
                kind: crate::inbound::Kind::Fails,
                group_id: None,
                reason: format!("{e:?}"),
            })
        })
        .unwrap();
        assert_eq!(
            one(
                &node,
                &format!("SELECT display_name FROM members WHERE identity = '{peer}'")
            ),
            [SqlValue::Text("Laptop".into())]
        );
    }
}
