//! The floor register of each group (`agentconnect.runtime.floor.
//! FloorService`, SPEC §9.3): what a received or sealed grant, a confirmed
//! or unsent own grant, a copy and a merged commit do to it.
//!
//! Every function runs inside the caller's transaction ([`Host::tx`]): the
//! one of the message, the seal, the outbox answer or the commit it belongs
//! to. The register keeps its holder and state in `floor_state` and the
//! writes not yet folded away in `floor_writes` ([`crate::store::floor`]).
//!
//! What the state holds (the Python's JSON object, written with sorted
//! keys):
//!
//! - `facts`: the floor facts of each epoch whose messages can still be
//!   decrypted ([`PAST_EPOCHS`] before the current one), by epoch.
//! - `counters`: the greatest counter written in each such epoch.
//! - `pending`: this instance's own sealed grants the relay hasn't taken yet,
//!   by msg id, with their write's key.
//! - `joins`: the epochs instances joined in, with their identities, whether
//!   this instance copies the floor to them, and the last copy's `seq`.
//! - `base`, `bound`: the value the writes folded away left, and the
//!   greatest key folded.
//! - `source`: the key of the write that set the current holder.
//! - `reported`: what `floor_changed` last told.
//! - `snapshot`: the rank of the copy this instance last took as its base.

use std::collections::{BTreeMap, BTreeSet};

use serde_json::{Map, Value};

use super::{
    FLOOR_KIND, Facts, Grant, Key, PAST_EPOCHS, Write, WriteKind, facts_of, floor_event,
    floor_write, fold,
};
use crate::errors::{ApiError, status_for};
use crate::platform::{StorageError, Tx};
use crate::pyjson::Json;
use crate::schemas::{MAX_FLOOR_COUNTER, normalize};
use crate::store::{self, MemberRow};

/// Why a register step failed: the store, a state the Python wouldn't
/// write, or the host (the core).
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The store failed.
    #[error(transparent)]
    Storage(#[from] StorageError),
    /// The stored state isn't one the Python writes.
    #[error("unreadable floor state: {0}")]
    State(&'static str),
    /// The host failed (the core's answer, a queue).
    #[error("{0}")]
    Host(String),
}

/// A member instance as the core lists it (`Client.members`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClientMember {
    /// Its identity.
    pub identity: String,
    /// Its mailbox.
    pub mailbox_id: String,
    /// Its leaf in the MLS tree.
    pub leaf_index: u64,
}

/// What the register needs from the runtime around it.
pub trait Host {
    /// The transaction the step runs in.
    fn tx(&mut self) -> &mut dyn Tx;
    /// This instance's identity.
    fn me(&self) -> &str;
    /// This instance's id (hex).
    fn instance(&self) -> &str;
    /// This instance's mailbox.
    fn mailbox(&self) -> &str;
    /// The group's policy as the core holds it, read in order.
    ///
    /// # Errors
    ///
    /// The core's failure.
    fn policy(&mut self, group_id: &str) -> Result<Json, Error>;
    /// The group's member instances as the core lists them.
    ///
    /// # Errors
    ///
    /// The core's failure.
    fn client_members(&mut self, group_id: &str) -> Result<Vec<ClientMember>, Error>;
    /// The group's MLS epoch.
    ///
    /// # Errors
    ///
    /// The core's failure.
    fn epoch(&mut self, group_id: &str) -> Result<u64, Error>;
    /// The group's members as the store keeps them.
    ///
    /// # Errors
    ///
    /// The store's failure.
    fn members(&mut self, group_id: &str) -> Result<Vec<MemberRow>, Error>;
    /// The group's status, if the store has the group.
    ///
    /// # Errors
    ///
    /// The store's failure.
    fn group_status(&mut self, group_id: &str) -> Result<Option<String>, Error>;
    /// The state of the outbox row that sends `msg_id`, if one is kept.
    ///
    /// # Errors
    ///
    /// The store's failure.
    fn outbox_state(&mut self, msg_id: &str) -> Result<Option<String>, Error>;
    /// Tell an event now (`Engine.emit`).
    ///
    /// # Errors
    ///
    /// The host's failure.
    fn emit(&mut self, group_id: &str, kind: &str, data: Json) -> Result<(), Error>;
    /// Record an event to tell once the transaction commits
    /// (`Engine._record`); what it returns is handed back to the caller.
    ///
    /// # Errors
    ///
    /// The host's failure.
    fn record(
        &mut self,
        group_id: &str,
        kind: &str,
        cause: &str,
        data: Json,
    ) -> Result<Value, Error>;
    /// Queue a copy of the floor for the instances `to` (the daemon's own
    /// control, hop 0, replying to nothing); returns its msg id.
    ///
    /// # Errors
    ///
    /// The host's failure.
    fn queue_copy(&mut self, group_id: &str, body: Json, to: Vec<String>) -> Result<String, Error>;
    /// Queue this instance's grant `body` (`{holder, counter}`, the counter
    /// set when it is sealed) as `origin` (`human` or `agent`, whose grants
    /// count against its send rate); returns its msg id. The send path may
    /// refuse it as it refuses a message.
    ///
    /// # Errors
    ///
    /// [`GrantError::Refused`] for the send path's refusal, else the host's
    /// failure.
    fn queue_grant(
        &mut self,
        group_id: &str,
        body: Json,
        origin: &str,
    ) -> Result<String, GrantError>;
}

#[derive(Clone, Debug, PartialEq)]
struct Base {
    holder: Option<String>,
    source: Option<Key>,
}

#[derive(Clone, Debug, PartialEq)]
struct Join {
    identities: Vec<String>,
    copier: bool,
    seq: Option<u64>,
}

#[derive(Clone, Debug, PartialEq)]
struct Reported {
    mode: Value,
    moderator: Value,
    effective: Option<String>,
    holder: Option<String>,
}

/// The register's state, as the Python keeps it in `floor_state.state`.
#[derive(Clone, Debug, PartialEq)]
struct State {
    counters: BTreeMap<String, u64>,
    pending: BTreeMap<String, Key>,
    joins: BTreeMap<String, Join>,
    base: Option<Base>,
    bound: Option<Key>,
    source: Option<Key>,
    facts: BTreeMap<String, Facts>,
    reported: Reported,
    snapshot: Option<(u64, String, String)>,
    /// Members a newer runtime may have written: kept as they are.
    other: Map<String, Value>,
}

const FIELDS: [&str; 9] = [
    "counters", "pending", "joins", "base", "bound", "source", "facts", "reported", "snapshot",
];

fn key_json(k: &Key) -> Value {
    Value::from(vec![
        Value::from(k.epoch),
        Value::from(k.counter),
        Value::from(k.sender.clone()),
        Value::from(k.instance.clone()),
    ])
}

/// `_key`: a key as the state keeps it, a list `[epoch, counter, sender,
/// instance]`; `null` is none.
fn key_of(v: &Value) -> Result<Option<Key>, Error> {
    if v.is_null() {
        return Ok(None);
    }
    let bad = || Error::State("key");
    let k = v.as_array().filter(|k| k.len() == 4).ok_or_else(bad)?;
    Ok(Some(Key {
        epoch: k[0].as_u64().ok_or_else(bad)?,
        counter: k[1].as_u64().ok_or_else(bad)?,
        sender: k[2].as_str().ok_or_else(bad)?.to_owned(),
        instance: k[3].as_str().ok_or_else(bad)?.to_owned(),
    }))
}

fn opt_string(v: Option<&Value>) -> Option<String> {
    v.and_then(Value::as_str).map(str::to_owned)
}

fn facts_json(f: &Facts) -> Value {
    let mut m = Map::new();
    m.insert("mode".into(), Value::from(&f.mode));
    m.insert("moderator".into(), Value::from(&f.moderator));
    m.insert("owner".into(), Value::from(&f.owner));
    m.insert(
        "effective".into(),
        f.effective.clone().map_or(Value::Null, Value::String),
    );
    m.insert("identities".into(), Value::from(f.identities.clone()));
    Value::Object(m)
}

fn facts_from(v: &Value) -> Result<Facts, Error> {
    let bad = || Error::State("facts");
    let json = |name: &str| -> Result<Json, Error> {
        serde_json::from_value(v.get(name).cloned().unwrap_or(Value::Null)).map_err(|_| bad())
    };
    let identities = v
        .get("identities")
        .and_then(Value::as_array)
        .ok_or_else(bad)?
        .iter()
        .map(|i| i.as_str().map(str::to_owned).ok_or_else(bad))
        .collect::<Result<_, _>>()?;
    Ok(Facts {
        mode: json("mode")?,
        moderator: json("moderator")?,
        owner: json("owner")?,
        effective: opt_string(v.get("effective")),
        identities,
    })
}

fn reported_of(facts: &Facts, holder: Option<String>) -> Reported {
    Reported {
        mode: Value::from(&facts.mode),
        moderator: Value::from(&facts.moderator),
        effective: facts.effective.clone(),
        holder,
    }
}

impl State {
    fn from_json(v: &Value) -> Result<Self, Error> {
        let obj = v.as_object().ok_or(Error::State("state"))?;
        let map = |name: &'static str| -> Result<Map<String, Value>, Error> {
            match obj.get(name) {
                None => Ok(Map::new()), // `setdefault`
                Some(Value::Object(m)) => Ok(m.clone()),
                Some(_) => Err(Error::State(name)),
            }
        };
        let counters = map("counters")?
            .into_iter()
            .map(|(k, v)| v.as_u64().map(|n| (k, n)).ok_or(Error::State("counters")))
            .collect::<Result<_, _>>()?;
        let pending = map("pending")?
            .into_iter()
            .map(|(k, v)| {
                key_of(&v)?
                    .map(|key| (k, key))
                    .ok_or(Error::State("pending"))
            })
            .collect::<Result<_, _>>()?;
        let joins = map("joins")?
            .into_iter()
            .map(|(k, v)| {
                let bad = || Error::State("joins");
                let identities = v
                    .get("identities")
                    .and_then(Value::as_array)
                    .ok_or_else(bad)?
                    .iter()
                    .map(|i| i.as_str().map(str::to_owned).ok_or_else(bad))
                    .collect::<Result<_, _>>()?;
                let copier = v.get("copier").and_then(Value::as_bool).ok_or_else(bad)?;
                let seq = match v.get("seq") {
                    None => None,
                    Some(s) => Some(s.as_u64().ok_or_else(bad)?),
                };
                Ok((
                    k,
                    Join {
                        identities,
                        copier,
                        seq,
                    },
                ))
            })
            .collect::<Result<_, Error>>()?;
        let base = match obj.get("base") {
            None | Some(Value::Null) => None,
            Some(b) => Some(Base {
                holder: opt_string(b.get("holder")),
                source: key_of(b.get("source").unwrap_or(&Value::Null))?,
            }),
        };
        let facts = obj
            .get("facts")
            .and_then(Value::as_object)
            .ok_or(Error::State("facts"))?
            .iter()
            .map(|(k, v)| Ok((k.clone(), facts_from(v)?)))
            .collect::<Result<_, Error>>()?;
        let r = obj
            .get("reported")
            .and_then(Value::as_object)
            .ok_or(Error::State("reported"))?;
        let reported = Reported {
            mode: r.get("mode").cloned().unwrap_or(Value::Null),
            moderator: r.get("moderator").cloned().unwrap_or(Value::Null),
            effective: opt_string(r.get("effective")),
            holder: opt_string(r.get("holder")),
        };
        let snapshot = match obj.get("snapshot") {
            None | Some(Value::Null) => None,
            Some(s) => {
                let bad = || Error::State("snapshot");
                let s = s.as_array().filter(|s| s.len() == 3).ok_or_else(bad)?;
                Some((
                    s[0].as_u64().ok_or_else(bad)?,
                    s[1].as_str().ok_or_else(bad)?.to_owned(),
                    s[2].as_str().ok_or_else(bad)?.to_owned(),
                ))
            }
        };
        let other = obj
            .iter()
            .filter(|(k, _)| !FIELDS.contains(&k.as_str()))
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        Ok(State {
            counters,
            pending,
            joins,
            base,
            bound: key_of(obj.get("bound").unwrap_or(&Value::Null))?,
            source: key_of(obj.get("source").unwrap_or(&Value::Null))?,
            facts,
            reported,
            snapshot,
            other,
        })
    }

    fn to_json(&self) -> Value {
        let opt_key = |k: &Option<Key>| k.as_ref().map_or(Value::Null, key_json);
        let opt_str = |s: &Option<String>| s.clone().map_or(Value::Null, Value::String);
        let mut m = self.other.clone();
        m.insert(
            "counters".into(),
            Value::Object(
                self.counters
                    .iter()
                    .map(|(k, v)| (k.clone(), Value::from(*v)))
                    .collect(),
            ),
        );
        m.insert(
            "pending".into(),
            Value::Object(
                self.pending
                    .iter()
                    .map(|(k, v)| (k.clone(), key_json(v)))
                    .collect(),
            ),
        );
        m.insert(
            "joins".into(),
            Value::Object(
                self.joins
                    .iter()
                    .map(|(k, j)| {
                        let mut o = Map::new();
                        o.insert("identities".into(), Value::from(j.identities.clone()));
                        o.insert("copier".into(), Value::Bool(j.copier));
                        if let Some(seq) = j.seq {
                            o.insert("seq".into(), Value::from(seq));
                        }
                        (k.clone(), Value::Object(o))
                    })
                    .collect(),
            ),
        );
        m.insert(
            "base".into(),
            self.base.as_ref().map_or(Value::Null, |b| {
                let mut o = Map::new();
                o.insert("holder".into(), opt_str(&b.holder));
                o.insert("source".into(), opt_key(&b.source));
                Value::Object(o)
            }),
        );
        m.insert("bound".into(), opt_key(&self.bound));
        m.insert("source".into(), opt_key(&self.source));
        m.insert(
            "facts".into(),
            Value::Object(
                self.facts
                    .iter()
                    .map(|(k, f)| (k.clone(), facts_json(f)))
                    .collect(),
            ),
        );
        let mut r = Map::new();
        r.insert("mode".into(), self.reported.mode.clone());
        r.insert("moderator".into(), self.reported.moderator.clone());
        r.insert("effective".into(), opt_str(&self.reported.effective));
        r.insert("holder".into(), opt_str(&self.reported.holder));
        m.insert("reported".into(), Value::Object(r));
        if let Some((seq, identity, instance)) = &self.snapshot {
            m.insert(
                "snapshot".into(),
                Value::from(vec![
                    Value::from(*seq),
                    Value::from(identity.clone()),
                    Value::from(instance.clone()),
                ]),
            );
        }
        Value::Object(m)
    }
}

/// The base value the register folds from.
fn base_of(state: &State) -> (Option<String>, Option<Key>) {
    state
        .base
        .as_ref()
        .map_or((None, None), |b| (b.holder.clone(), b.source.clone()))
}

fn now_facts(h: &mut dyn Host, group_id: &str) -> Result<Facts, Error> {
    let policy = h.policy(group_id)?;
    let identities: Vec<String> = h
        .client_members(group_id)?
        .into_iter()
        .map(|m| m.identity)
        .collect();
    Ok(facts_of(&policy, &identities))
}

fn writes(h: &mut dyn Host, group_id: &str) -> Result<Vec<Write>, Error> {
    Ok(store::floor::writes(h.tx(), group_id)?)
}

/// `_load`: the holder and the state; a group without a row (just created
/// or joined, or from before floor control) starts with nobody, and the
/// facts of its current epoch.
fn load(h: &mut dyn Host, group_id: &str) -> Result<(Option<String>, State), Error> {
    if let Some((holder, state)) = store::floor::get(h.tx(), group_id)? {
        return Ok((holder, State::from_json(&state)?));
    }
    let facts = now_facts(h, group_id)?;
    let epoch = h.epoch(group_id)?;
    let reported = reported_of(&facts, None);
    let state = State {
        counters: BTreeMap::new(),
        pending: BTreeMap::new(),
        joins: BTreeMap::new(),
        base: None,
        bound: None,
        source: None,
        facts: BTreeMap::from([(epoch.to_string(), facts)]),
        reported,
        snapshot: None,
        other: Map::new(),
    };
    Ok((None, state))
}

fn save(
    h: &mut dyn Host,
    group_id: &str,
    holder: Option<&str>,
    state: &State,
) -> Result<(), Error> {
    Ok(store::floor::set(
        h.tx(),
        group_id,
        holder,
        &state.to_json(),
    )?)
}

/// `_facts`: the facts of `epoch`, if kept; the current epoch's are taken
/// from the group when missing (a group from before floor control).
fn facts_at(
    h: &mut dyn Host,
    group_id: &str,
    state: &mut State,
    epoch: u64,
) -> Result<Option<Facts>, Error> {
    let name = epoch.to_string();
    if let Some(f) = state.facts.get(&name) {
        return Ok(Some(f.clone()));
    }
    if epoch == h.epoch(group_id)? {
        let f = now_facts(h, group_id)?;
        state.facts.insert(name, f.clone());
        return Ok(Some(f));
    }
    Ok(None)
}

/// `_fold`: the holder after the kept writes, and the state's `source`.
fn fold_state(
    h: &mut dyn Host,
    group_id: &str,
    state: &mut State,
) -> Result<Option<String>, Error> {
    let (holder, source) = base_of(state);
    let (holder, source) = fold(holder, source, &writes(h, group_id)?);
    state.source = source;
    Ok(holder)
}

fn pending_keys(state: &State) -> BTreeSet<Key> {
    state.pending.values().cloned().collect()
}

/// `_settled`: the register without this instance's own pending grants,
/// which may still be taken back: what a copy carries.
fn settled(
    h: &mut dyn Host,
    group_id: &str,
    state: &State,
) -> Result<(Option<String>, Option<Key>), Error> {
    let pending = pending_keys(state);
    let kept: Vec<Write> = writes(h, group_id)?
        .into_iter()
        .filter(|w| !pending.contains(&w.key))
        .collect();
    let (holder, source) = base_of(state);
    Ok(fold(holder, source, &kept))
}

/// `_merge`: keep a write and return the holder after it.
fn merge(
    h: &mut dyn Host,
    group_id: &str,
    state: &mut State,
    key: &Key,
    kind: WriteKind,
    value: Option<&str>,
) -> Result<Option<String>, Error> {
    if state.bound.as_ref().is_some_and(|b| key <= b) {
        return fold_state(h, group_id, state);
    }
    store::floor::add_write(h.tx(), group_id, key, kind, value)?;
    let counter = state.counters.entry(key.epoch.to_string()).or_insert(0);
    *counter = (*counter).max(key.counter);
    if kind == WriteKind::Grant {
        prune(h, group_id, state, key.epoch)?;
    }
    fold_state(h, group_id, state)
}

/// `_prune`: of an epoch's grants keep the greatest, the greatest that
/// isn't this instance's own pending one, and the pending ones.
fn prune(h: &mut dyn Host, group_id: &str, state: &State, epoch: u64) -> Result<(), Error> {
    let pending = pending_keys(state);
    let grants: Vec<Key> = writes(h, group_id)?
        .into_iter()
        .filter(|w| w.key.epoch == epoch && w.kind == WriteKind::Grant)
        .map(|w| w.key)
        .collect();
    let mut keep = pending.clone();
    if let Some(top) = grants.iter().max() {
        keep.insert(top.clone());
        if let Some(top) = grants.iter().filter(|g| !pending.contains(*g)).max() {
            keep.insert(top.clone());
        }
    }
    for g in grants.iter().filter(|g| !keep.contains(*g)) {
        store::floor::delete_write(h.tx(), group_id, g)?;
    }
    Ok(())
}

/// `_report`: `floor_changed` data when what was last told differs.
fn report(
    state: &mut State,
    facts: &Facts,
    holder: Option<&str>,
    by: &str,
    reason: &str,
) -> Option<Json> {
    let now = reported_of(facts, holder.map(str::to_owned));
    if state.reported == now {
        return None;
    }
    state.reported = now;
    Some(floor_event(facts, holder, by, reason))
}

/// `_changed`: the `floor_changed` data after a grant at `key`.
fn changed(
    h: &mut dyn Host,
    group_id: &str,
    state: &mut State,
    holder: Option<&str>,
    key: &Key,
) -> Result<Option<Json>, Error> {
    let facts = now_facts(h, group_id)?;
    let by = if key.sender.is_empty() {
        h.me().to_owned()
    } else {
        key.sender.clone()
    };
    Ok(report(state, &facts, holder, &by, "grant"))
}

/// `_judge`: the write a `control.floor` in `inner` sent in `epoch` makes.
fn judge_in(
    h: &mut dyn Host,
    group_id: &str,
    state: &mut State,
    epoch: u64,
    sender: &str,
    instance: &str,
    inner: &Map<String, Value>,
) -> Result<Option<(Key, Option<String>)>, Error> {
    let Some(grant) = inner
        .get("body")
        .and_then(Value::as_object)
        .and_then(Grant::from_body)
    else {
        return Ok(None);
    };
    let facts = facts_at(h, group_id, state, epoch)?;
    Ok(floor_write(facts.as_ref(), epoch, sender, instance, &grant))
}

/// Give a group that has no floor row one, with nobody holding the floor:
/// a group this runtime created or joined starts so.
///
/// # Errors
///
/// [`Error`].
pub fn ensure(h: &mut dyn Host, group_id: &str) -> Result<(), Error> {
    if store::floor::get(h.tx(), group_id)?.is_none() {
        let (holder, state) = load(h, group_id)?;
        save(h, group_id, holder.as_deref(), &state)?;
    }
    Ok(())
}

/// The group's floor holder.
///
/// # Errors
///
/// [`Error`].
pub fn holder(h: &mut dyn Host, group_id: &str) -> Result<Option<String>, Error> {
    Ok(store::floor::get(h.tx(), group_id)?.and_then(|(holder, _)| holder))
}

/// Python's `bool()` of a JSON value.
fn truthy(v: Option<&Json>) -> bool {
    truthy_value(v.map(Value::from).as_ref())
}

/// The group view's `floor`: the policy's mode, pin and moderator, the
/// effective moderator and the holder (both `null` for a group that isn't
/// active), in the Python's order.
///
/// # Errors
///
/// [`Error`].
pub fn view(h: &mut dyn Host, group_id: &str, policy: &Json, active: bool) -> Result<Json, Error> {
    let text = |s: Option<String>| s.map_or(Json::Null, Json::String);
    let (effective, holder) = if active {
        (now_facts(h, group_id)?.effective, holder(h, group_id)?)
    } else {
        (None, None)
    };
    let field = |name: &str| policy.get(name).cloned().unwrap_or(Json::Null);
    Ok(Json::Object(vec![
        ("mode".into(), field("floor")),
        (
            "pinned".into(),
            Json::Bool(truthy(policy.get("floor_pinned"))),
        ),
        ("moderator".into(), field("floor_moderator")),
        ("effective_moderator".into(), text(effective)),
        ("holder".into(), text(holder)),
    ]))
}

/// `(effective moderator, holder)`: whom `moderated` triggers; both `None`
/// in any other floor.
///
/// # Errors
///
/// [`Error`].
pub fn triggers(
    h: &mut dyn Host,
    group_id: &str,
    policy: &Json,
) -> Result<(Option<String>, Option<String>), Error> {
    if !matches!(policy.get("floor"), Some(Json::String(f)) if f == "moderated") {
        return Ok((None, None));
    }
    let effective = now_facts(h, group_id)?.effective;
    Ok((effective, holder(h, group_id)?))
}

/// The write a `control.floor` sent in `epoch` makes, or `None` when it
/// isn't valid (judged on that epoch's facts, [`floor_write`]).
///
/// # Errors
///
/// [`Error`].
pub fn judge(
    h: &mut dyn Host,
    group_id: &str,
    epoch: u64,
    sender: &str,
    instance: &str,
    inner: &Map<String, Value>,
) -> Result<Option<(Key, Option<String>)>, Error> {
    let (_, mut state) = load(h, group_id)?;
    judge_in(h, group_id, &mut state, epoch, sender, instance, inner)
}

/// `_recopy`: after a write at `key` that was `before` settled, if the
/// settled value changed, send a copy to the instances that joined in a
/// later epoch (which can't decrypt the write), when this instance is the
/// one that copies to them.
fn recopy(
    h: &mut dyn Host,
    group_id: &str,
    state: &mut State,
    before: &(Option<String>, Option<Key>),
    key: &Key,
) -> Result<(), Error> {
    let now = settled(h, group_id, state)?;
    if now == *before {
        return Ok(());
    }
    // In the order of the joins' keys as text, as the Python sorts them.
    let joins: Vec<(String, bool)> = state
        .joins
        .iter()
        .map(|(e, j)| (e.clone(), j.copier))
        .collect();
    for (epoch, copier) in joins {
        let join: i128 = epoch.parse().map_err(|_| Error::State("joins"))?;
        if i128::from(key.epoch) < join && copier {
            send_copy(h, group_id, state, &now, &epoch)?;
        }
    }
    Ok(())
}

/// `_send_copy`: send the instances that joined in `join` the settled
/// value with the key of the write that set it, and the next `seq`.
fn send_copy(
    h: &mut dyn Host,
    group_id: &str,
    state: &mut State,
    settled: &(Option<String>, Option<Key>),
    join: &str,
) -> Result<(), Error> {
    let (holder, Some(source)) = settled else {
        return Ok(());
    };
    let record = state.joins.get_mut(join).ok_or(Error::State("joins"))?;
    let seq = (record.seq.unwrap_or(0) + 1).min(MAX_FLOOR_COUNTER);
    record.seq = Some(seq);
    let mut to = record.identities.clone();
    to.sort_unstable();
    to.dedup();
    let join: u64 = join.parse().map_err(|_| Error::State("joins"))?;
    let copy = Json::Object(vec![
        ("epoch".into(), Json::Number(source.epoch.into())),
        ("sender".into(), Json::String(source.sender.clone())),
        ("instance".into(), Json::String(source.instance.clone())),
        ("join".into(), Json::Number(join.into())),
        ("seq".into(), Json::Number(seq.into())),
    ]);
    let body = Json::Object(vec![
        (
            "holder".into(),
            holder.clone().map_or(Json::Null, Json::String),
        ),
        ("counter".into(), Json::Number(source.counter.into())),
        ("copy".into(), copy),
    ]);
    h.queue_copy(group_id, body, to)?;
    Ok(())
}

/// `_join_epoch`: the epoch this instance joined the group in.
fn join_epoch(h: &mut dyn Host, group_id: &str) -> Result<Option<u64>, Error> {
    let mailbox = h.mailbox().to_owned();
    for m in h.members(group_id)? {
        for i in &m.instances {
            if i.get("mailbox_id").and_then(Value::as_str) == Some(mailbox.as_str()) {
                return match i.get("joined_epoch") {
                    None => Ok(Some(0)),
                    Some(j) => j.as_u64().map(Some).ok_or(Error::State("joined_epoch")),
                };
            }
        }
    }
    Ok(None)
}

/// Take a received grant (inside its message's transaction), whatever the
/// local delivery policy decided for the message: a rate or a size limit
/// is the receiver's own, and the register must not depend on it.
///
/// # Errors
///
/// [`Error`].
pub fn accept(
    h: &mut dyn Host,
    group_id: &str,
    epoch: u64,
    sender: &str,
    instance: &str,
    inner: &Map<String, Value>,
) -> Result<(), Error> {
    let (_, mut state) = load(h, group_id)?;
    let Some((key, value)) = judge_in(h, group_id, &mut state, epoch, sender, instance, inner)?
    else {
        return Ok(());
    };
    let shaped = inner
        .get("body")
        .and_then(Value::as_object)
        .and_then(|b| normalize(FLOOR_KIND, b));
    if let Some(copy) = shaped.as_ref().and_then(|b| b.get("copy")) {
        return snapshot(
            h,
            group_id,
            &mut state,
            copy,
            (key, value),
            (sender, instance),
        );
    }
    let before = settled(h, group_id, &state)?;
    let holder = merge(
        h,
        group_id,
        &mut state,
        &key,
        WriteKind::Grant,
        value.as_deref(),
    )?;
    recopy(h, group_id, &mut state, &before, &key)?;
    let data = changed(h, group_id, &mut state, holder.as_deref(), &key)?;
    save(h, group_id, holder.as_deref(), &state)?;
    if let Some(data) = data {
        h.emit(group_id, "floor_changed", data)?;
    }
    Ok(())
}

/// `_snapshot`: a copy is a snapshot for the instances that joined in its
/// `join` epoch: the latest one (by `seq`, then sender) replaces the base
/// the register folds from. Everyone else ignores it, and so does this
/// instance once it has folded writes of its own away.
fn snapshot(
    h: &mut dyn Host,
    group_id: &str,
    state: &mut State,
    copy: &Value,
    write: (Key, Option<String>),
    sender: (&str, &str),
) -> Result<(), Error> {
    let join = copy.get("join").and_then(Value::as_u64);
    if join != join_epoch(h, group_id)? || state.bound.is_some() {
        return Ok(());
    }
    let seq = copy.get("seq").and_then(Value::as_u64).unwrap_or_default();
    let rank = (seq, sender.0.to_owned(), sender.1.to_owned());
    if state.snapshot.as_ref().is_some_and(|last| rank <= *last) {
        return Ok(());
    }
    let (key, value) = write;
    state.snapshot = Some(rank);
    state.base = Some(Base {
        holder: value,
        source: Some(key.clone()),
    });
    let holder = fold_state(h, group_id, state)?;
    let data = changed(h, group_id, state, holder.as_deref(), &key)?;
    save(h, group_id, holder.as_deref(), state)?;
    if let Some(data) = data {
        h.emit(group_id, "floor_changed", data)?;
    }
    Ok(())
}

fn set_counter(body: &mut Json, counter: u64) {
    if let Json::Object(members) = body {
        match members.iter_mut().find(|(k, _)| k == "counter") {
            Some((_, v)) => *v = Json::Number(counter.into()),
            None => members.push(("counter".into(), Json::Number(counter.into()))),
        }
    }
}

/// This instance seals its own `control.floor` (`inner`, its body in
/// order) as `msg_id` in `epoch`, inside the transaction that stores the
/// sealed envelope: a grant gets the epoch's next counter, written into
/// the body, and the write is taken now, by the receivers' rule. It stays
/// pending until the relay confirms it ([`confirmed`]); a reseal in a later
/// epoch replaces it, and a send that fails takes it back ([`unsent`]).
/// Returns what [`Host::record`] gave for the `floor_changed` to tell, if
/// any. A copy is not this instance's write: nothing is taken.
///
/// # Errors
///
/// [`Error`].
pub fn seal(
    h: &mut dyn Host,
    group_id: &str,
    inner: &mut Json,
    msg_id: &str,
    epoch: u64,
) -> Result<Option<Value>, Error> {
    const NO_BODY: &str = "a sealed floor grant has no body";
    let Json::Object(members) = inner else {
        return Err(Error::State(NO_BODY));
    };
    let body = members
        .iter_mut()
        .find(|(k, _)| k == "body")
        .map(|(_, v)| v)
        .ok_or(Error::State(NO_BODY))?;
    if body.get("copy").is_some() {
        return Ok(None);
    }
    let (_, mut state) = load(h, group_id)?;
    take_back(h, group_id, &mut state, msg_id)?;
    let counter =
        (state.counters.get(&epoch.to_string()).copied().unwrap_or(0) + 1).min(MAX_FLOOR_COUNTER);
    set_counter(body, counter);
    let (me, instance) = (h.me().to_owned(), h.instance().to_owned());
    let as_value: Map<String, Value> = members
        .iter()
        .map(|(k, v)| (k.clone(), Value::from(v)))
        .collect();
    let write = judge_in(h, group_id, &mut state, epoch, &me, &instance, &as_value)?;
    let mut key = Key {
        epoch,
        counter: 0,
        sender: me,
        instance,
    };
    let holder = if let Some((k, value)) = write {
        key = k;
        state.pending.insert(msg_id.to_owned(), key.clone());
        merge(
            h,
            group_id,
            &mut state,
            &key,
            WriteKind::Grant,
            value.as_deref(),
        )?
    } else {
        fold_state(h, group_id, &mut state)? // a reseal may have taken one back
    };
    let data = changed(h, group_id, &mut state, holder.as_deref(), &key)?;
    save(h, group_id, holder.as_deref(), &state)?;
    match data {
        None => Ok(None),
        Some(data) => {
            let cause = format!("floor_sent/{msg_id}/{epoch}");
            Ok(Some(h.record(group_id, "floor_changed", &cause, data)?))
        }
    }
}

fn take_back(
    h: &mut dyn Host,
    group_id: &str,
    state: &mut State,
    msg_id: &str,
) -> Result<(), Error> {
    if let Some(key) = state.pending.remove(msg_id) {
        store::floor::delete_write(h.tx(), group_id, &key)?;
    }
    Ok(())
}

/// The relay took this instance's `control.floor` `msg_id`: it is final,
/// and the instances that joined since it was sealed get a copy if it
/// changes the settled value.
///
/// # Errors
///
/// [`Error`].
pub fn confirmed(h: &mut dyn Host, group_id: &str, msg_id: &str) -> Result<(), Error> {
    if store::floor::get(h.tx(), group_id)?.is_none() {
        return Ok(());
    }
    let (holder, mut state) = load(h, group_id)?;
    let Some(key) = state.pending.get(msg_id).cloned() else {
        return Ok(());
    };
    let before = settled(h, group_id, &state)?;
    state.pending.remove(msg_id);
    prune(h, group_id, &state, key.epoch)?;
    recopy(h, group_id, &mut state, &before, &key)?;
    save(h, group_id, holder.as_deref(), &state)
}

/// A sealed `control.floor` of this instance will never go out: take its
/// write back. Returns what [`Host::record`] gave for the `floor_changed`
/// to tell, if any.
///
/// # Errors
///
/// [`Error`].
pub fn unsent(h: &mut dyn Host, group_id: &str, msg_id: &str) -> Result<Option<Value>, Error> {
    if h.group_status(group_id)?.is_none() {
        return Ok(None);
    }
    let (_, mut state) = load(h, group_id)?;
    let Some(key) = state.pending.get(msg_id).cloned() else {
        return Ok(None);
    };
    take_back(h, group_id, &mut state, msg_id)?; // copies never carried it
    let holder = fold_state(h, group_id, &mut state)?;
    let data = changed(h, group_id, &mut state, holder.as_deref(), &key)?;
    save(h, group_id, holder.as_deref(), &state)?;
    match data {
        None => Ok(None),
        Some(data) => {
            let cause = format!("floor_unsent/{msg_id}");
            Ok(Some(h.record(group_id, "floor_changed", &cause, data)?))
        }
    }
}

/// A pending own grant of the group whose outbox row failed, or is gone, is
/// taken back; one whose row is done went out. For the start, and for a row
/// that failed without its grant being known. Such a grant normally never
/// went out. It may have if the relay took it, recording that failed, and the
/// row was damaged since: this node then shows no holder until the next grant,
/// while the others have one.
/// Returns what [`Host::record`] gave for each `floor_changed` to tell.
///
/// # Errors
///
/// [`Error`].
pub fn reconcile(h: &mut dyn Host, group_id: &str) -> Result<Vec<Value>, Error> {
    let mut events = Vec::new();
    if h.group_status(group_id)?.as_deref() != Some("active") {
        return Ok(events);
    }
    let Some((_, state)) = store::floor::get(h.tx(), group_id)? else {
        return Ok(events);
    };
    let pending: Vec<String> = state
        .get("pending")
        .and_then(Value::as_object)
        .map_or_else(Vec::new, |p| p.keys().cloned().collect());
    for msg_id in pending {
        match h.outbox_state(&msg_id)?.as_deref() {
            Some("done") => confirmed(h, group_id, &msg_id)?,
            None | Some("failed") => events.extend(unsent(h, group_id, &msg_id)?),
            Some(_) => {}
        }
    }
    Ok(events)
}

/// Python's truthiness of a summary's value.
fn truthy_value(v: Option<&Value>) -> bool {
    match v {
        None | Some(Value::Null) => false,
        Some(Value::Bool(b)) => *b,
        Some(Value::Number(n)) => n.as_f64().is_some_and(|f| f != 0.0),
        Some(Value::String(s)) => !s.is_empty(),
        Some(Value::Array(a)) => !a.is_empty(),
        Some(Value::Object(o)) => !o.is_empty(),
    }
}

/// `_floor_changed`: whether the commit changed `floor` or
/// `floor_moderator`.
fn floor_changed(summary: &Value, before: Option<&Facts>, facts: &Facts) -> Result<bool, Error> {
    if !truthy_value(summary.get("policy_changed")) {
        return Ok(false);
    }
    let now = (Value::from(&facts.mode), Value::from(&facts.moderator));
    if let Some(previous) = summary
        .get("previous_policy")
        .filter(|p| truthy_value(Some(p)))
    {
        let text = previous.as_str().ok_or(Error::State("previous_policy"))?;
        let old: Value = serde_json::from_str(text).map_err(|_| Error::State("previous_policy"))?;
        let field = |name: &str| old.get(name).cloned().unwrap_or(Value::Null);
        return Ok((field("floor"), field("floor_moderator")) != now);
    }
    // A summary journalled before the core reported policies.
    Ok(before.is_some_and(|b| (Value::from(&b.mode), Value::from(&b.moderator)) != now))
}

/// `_fold_old`: fold the writes of epochs before `oldest` into the base
/// value, as no grant from them can be decrypted any more. An epoch with an
/// own grant still pending keeps its writes and facts.
fn fold_old(
    h: &mut dyn Host,
    group_id: &str,
    state: &mut State,
    oldest: i128,
) -> Result<(), Error> {
    let oldest = state
        .pending
        .values()
        .map(|k| i128::from(k.epoch))
        .fold(oldest, i128::min);
    let old: Vec<Write> = writes(h, group_id)?
        .into_iter()
        .filter(|w| i128::from(w.key.epoch) < oldest)
        .collect();
    if let Some(last) = old.last() {
        let (holder, source) = base_of(state);
        let (holder, source) = fold(holder, source, &old);
        state.base = Some(Base { holder, source });
        state.bound = Some(last.key.clone());
        // `old` isn't empty, so `oldest` is past an epoch: positive.
        let before = u64::try_from(oldest).map_err(|_| Error::State("epoch"))?;
        store::floor::drop_writes(h.tx(), group_id, before)?;
    }
    let keep = |k: &String| -> Result<bool, Error> {
        Ok(k.parse::<i128>().map_err(|_| Error::State("epoch"))? >= oldest)
    };
    let mut kept = BTreeMap::new();
    for (k, v) in std::mem::take(&mut state.facts) {
        if keep(&k)? {
            kept.insert(k, v);
        }
    }
    state.facts = kept;
    let mut kept = BTreeMap::new();
    for (k, v) in std::mem::take(&mut state.counters) {
        if keep(&k)? {
            kept.insert(k, v);
        }
    }
    state.counters = kept;
    let mut kept = BTreeMap::new();
    for (k, v) in std::mem::take(&mut state.joins) {
        if keep(&k)? {
            kept.insert(k, v);
        }
    }
    state.joins = kept;
    Ok(())
}

/// Python's `str()` of a summary's `mailbox_id`.
fn mailbox_text(v: Option<&Value>) -> String {
    match v {
        None | Some(Value::Null) => "None".into(),
        Some(Value::String(s)) => s.clone(),
        Some(other) => other.to_string(),
    }
}

/// `_copier`: whether this instance copies the floor to the instances a
/// commit added: the lowest instance, among those that were in the group
/// before the commit, of the effective moderator, or else of the owner.
fn copier(h: &mut dyn Host, group_id: &str, summary: &Value, facts: &Facts) -> Result<bool, Error> {
    if !matches!(&facts.mode, Json::String(m) if m == "moderated") {
        return Ok(false);
    }
    let added: BTreeSet<String> =
        summary
            .get("added")
            .and_then(Value::as_array)
            .map_or_else(BTreeSet::new, |a| {
                a.iter()
                    .map(|m| mailbox_text(m.get("mailbox_id")))
                    .collect()
            });
    let members: Vec<ClientMember> = h
        .client_members(group_id)?
        .into_iter()
        .filter(|m| !added.contains(&m.mailbox_id))
        .collect();
    let of = |who: Option<&str>| -> Vec<&ClientMember> {
        members
            .iter()
            .filter(|m| Some(m.identity.as_str()) == who)
            .collect()
    };
    let owner = match &facts.owner {
        Json::String(o) => Some(o.as_str()),
        _ => None,
    };
    let mut senders = of(facts.effective.as_deref());
    if senders.is_empty() {
        senders = of(owner);
    }
    let lowest = senders.into_iter().min_by_key(|m| m.leaf_index);
    Ok(lowest.is_some_and(|m| m.mailbox_id == h.mailbox()))
}

/// After a merged commit (inside its transaction): keep the new epoch's
/// facts, write the resets the commit makes, fold away writes no grant can
/// come after any more, report a change, and send newcomers a copy of the
/// current value. `summary` is the core's commit summary; `joined` the
/// identities it added instances of.
///
/// # Errors
///
/// [`Error`].
pub fn after_commit(
    h: &mut dyn Host,
    group_id: &str,
    summary: &Value,
    joined: &[String],
) -> Result<(), Error> {
    let epoch = summary
        .get("epoch")
        .and_then(Value::as_u64)
        .ok_or(Error::State("summary"))?;
    let (mut holder, mut state) = load(h, group_id)?;
    let facts = now_facts(h, group_id)?;
    if epoch == h.epoch(group_id)? {
        state.facts.insert(epoch.to_string(), facts.clone());
    }
    let before = epoch
        .checked_sub(1)
        .and_then(|e| state.facts.get(&e.to_string()).cloned());
    let mut reason = "moderator";
    if floor_changed(summary, before.as_ref(), &facts)? {
        let reset = Key {
            epoch,
            counter: 0,
            sender: String::new(),
            instance: String::new(),
        };
        holder = merge(h, group_id, &mut state, &reset, WriteKind::Reset, None)?;
        reason = "policy";
    }
    let gone: BTreeSet<String> = summary
        .get("removed")
        .and_then(Value::as_array)
        .map_or_else(BTreeSet::new, |r| {
            r.iter()
                .filter_map(|m| m.get("identity"))
                .map(|i| i.as_str().map_or_else(|| i.to_string(), str::to_owned))
                .collect()
        });
    for identity in gone.iter().filter(|i| !facts.identities.contains(i)) {
        let drop = Key {
            epoch,
            counter: 0,
            sender: String::new(),
            instance: identity.clone(),
        };
        holder = merge(
            h,
            group_id,
            &mut state,
            &drop,
            WriteKind::Drop,
            Some(identity),
        )?;
    }
    if reason != "policy" && holder != state.reported.holder {
        reason = "reset";
    }
    if !joined.is_empty() {
        let copies = copier(h, group_id, summary, &facts)?;
        let mut identities = joined.to_vec();
        identities.sort_unstable();
        identities.dedup();
        state.joins.insert(
            epoch.to_string(),
            Join {
                identities,
                copier: copies,
                seq: None,
            },
        );
    }
    fold_old(
        h,
        group_id,
        &mut state,
        i128::from(epoch) - i128::from(PAST_EPOCHS),
    )?;
    let committer = summary
        .get("committer")
        .and_then(|c| c.get("identity"))
        .map(|i| i.as_str().map_or_else(|| i.to_string(), str::to_owned))
        .ok_or(Error::State("summary"))?;
    let data = report(&mut state, &facts, holder.as_deref(), &committer, reason);
    let now = settled(h, group_id, &state)?;
    let copies = !joined.is_empty()
        && state
            .joins
            .get(&epoch.to_string())
            .is_some_and(|j| j.copier);
    if copies && now.0.is_some() {
        send_copy(h, group_id, &mut state, &now, &epoch.to_string())?;
    }
    save(h, group_id, holder.as_deref(), &state)?;
    if let Some(data) = data {
        h.emit(group_id, "floor_changed", data)?;
    }
    Ok(())
}

/// Why a grant didn't go out.
#[derive(Debug, thiserror::Error)]
pub enum GrantError {
    /// It was refused: the answer the API gives.
    #[error("{0}")]
    Refused(ApiError),
    /// The register or the host failed.
    #[error(transparent)]
    Failed(#[from] Error),
}

fn refused(code: &str, message: &str) -> GrantError {
    GrantError::Refused(ApiError::new(status_for(code), code, message))
}

/// Grant the floor of a `moderated` group to `holder`, or release it
/// (`None`): queue `control.floor` to the group. Only the effective
/// moderator or the owner may; the grant is taken when it is sealed
/// ([`seal`]). `origin` is `human` for the human token, else `agent`. Either
/// token may grant: a grant triggers nobody. Answers
/// `{status: "granted", holder, msg_id}`.
///
/// # Errors
///
/// [`GrantError::Refused`]: `not_found` for a group that isn't active or a
/// holder that isn't a member, `not_moderated`, `not_permitted`, or the
/// send path's refusal.
pub fn grant(
    h: &mut dyn Host,
    group_id: &str,
    holder: Option<&str>,
    origin: &str,
) -> Result<Json, GrantError> {
    if h.group_status(group_id)?.as_deref() != Some("active") {
        return Err(refused("not_found", "no such active group"));
    }
    let facts = now_facts(h, group_id)?;
    if !matches!(&facts.mode, Json::String(m) if m == "moderated") {
        return Err(refused(
            "not_moderated",
            "the group's floor isn't moderated",
        ));
    }
    if !facts.may_grant(h.me()) {
        return Err(refused(
            "not_permitted",
            "only the effective moderator or the owner grants the floor (SPEC 9.3)",
        ));
    }
    if holder.is_some_and(|who| !facts.identities.iter().any(|m| m == who)) {
        return Err(refused("not_found", "no such member"));
    }
    let text = |s: Option<&str>| s.map_or(Json::Null, |s| Json::String(s.to_owned()));
    // The counter is the sealing epoch's, set when it is sealed.
    let body = Json::Object(vec![
        ("holder".into(), text(holder)),
        ("counter".into(), Json::Number(0.into())),
    ]);
    let msg_id = h.queue_grant(group_id, body, origin)?;
    Ok(Json::Object(vec![
        ("status".into(), Json::String("granted".into())),
        ("holder".into(), text(holder)),
        ("msg_id".into(), Json::String(msg_id)),
    ]))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v(text: &str) -> Value {
        serde_json::from_str(text).unwrap()
    }

    const STATE: &str = r#"{
        "counters": {"1": 2},
        "pending": {"m1": [1, 0, "ac:v0:a", "i1"]},
        "joins": {"2": {"identities": ["ac:v0:b"], "copier": true, "seq": 1}},
        "base": {"holder": "ac:v0:b", "source": [1, 0, "ac:v0:a", "i1"]},
        "bound": null,
        "source": null,
        "facts": {"1": {"mode": "moderated", "moderator": null, "owner": "ac:v0:a",
                        "effective": "ac:v0:a", "identities": ["ac:v0:a"]}},
        "reported": {"mode": "moderated", "moderator": null, "effective": "ac:v0:a",
                     "holder": null},
        "snapshot": [1, "ac:v0:a", "i1"],
        "extra": 5
    }"#;

    #[test]
    fn a_stored_state_reads_back_whole() {
        let state = State::from_json(&v(STATE)).unwrap();
        let back = state.to_json();
        assert_eq!(back["extra"], v("5"));
        assert_eq!(back["pending"], v(r#"{"m1": [1, 0, "ac:v0:a", "i1"]}"#));
        // A map left out reads as empty, as the Python's `setdefault`.
        let mut bare = v(STATE);
        bare.as_object_mut().unwrap().remove("counters");
        assert!(State::from_json(&bare).unwrap().counters.is_empty());
    }

    #[test]
    fn a_stored_state_that_isnt_the_registers_is_refused() {
        assert!(State::from_json(&v("[]")).is_err());
        for (field, odd) in [
            ("counters", "[]"),
            ("counters", r#"{"1": "two"}"#),
            ("pending", r#"{"m1": null}"#),
            ("pending", r#"{"m1": [1, 0, "a"]}"#),
            ("pending", r#"{"m1": [1, "0", "a", "b"]}"#),
            ("joins", r#"{"2": {"identities": "b", "copier": true}}"#),
            ("joins", r#"{"2": {"identities": [5], "copier": true}}"#),
            ("joins", r#"{"2": {"identities": [], "copier": "yes"}}"#),
            (
                "joins",
                r#"{"2": {"identities": [], "copier": true, "seq": "1"}}"#,
            ),
            ("base", r#"{"holder": null, "source": [1]}"#),
            ("bound", "[1, 0, 5, 6]"),
            ("facts", "null"),
            ("facts", r#"{"1": {"identities": "a"}}"#),
            ("facts", r#"{"1": {"identities": [5]}}"#),
            ("reported", "null"),
            ("snapshot", "[1, 2]"),
            ("snapshot", r#"[1, 2, "c"]"#),
            ("snapshot", r#"["1", "ac:v0:a", "i1"]"#),
        ] {
            let mut state = v(STATE);
            state[field] = v(odd);
            assert!(State::from_json(&state).is_err(), "{field}: {odd}");
        }
    }

    #[test]
    fn truthiness_is_pythons_bool() {
        for text in ["true", "1", "0.5", "\"x\"", "[0]", "{\"a\": 1}"] {
            assert!(truthy_value(Some(&v(text))), "{text}");
            let json: Json = serde_json::from_str(text).unwrap();
            assert!(truthy(Some(&json)), "{text}");
        }
        for text in ["null", "false", "0", "0.0", "\"\"", "[]", "{}"] {
            assert!(!truthy_value(Some(&v(text))), "{text}");
        }
        assert!(!truthy_value(None));
    }

    #[test]
    fn a_mailbox_id_reads_as_pythons_str() {
        assert_eq!(mailbox_text(None), "None");
        assert_eq!(mailbox_text(Some(&Value::Null)), "None");
        assert_eq!(mailbox_text(Some(&v("\"mb\""))), "mb");
        assert_eq!(mailbox_text(Some(&v("7"))), "7");
    }
}
