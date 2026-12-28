//! Epoch freshness (SPEC 9.5, ADR-009), ported from the Python runtime's
//! `agentconnect.runtime.freshness`: its rules, and the service that hears
//! beacons, follows commits and sends this instance's own. Whether a group is
//! stale for this instance now (from the beacons heard and when, or for an
//! anchored group, from its anchor), what the outbox holds while it is, the
//! stored per-group state, and the checks before an anchored `freshness` is
//! set; and the timer ([`Timer`]) and the hooks the node calls.
//!
//! In a group whose policy sets `freshness = {interval: T, identities: k}`,
//! the instance is fresh while beacons that count come from at least `k`
//! countable identities, and stale otherwise; it starts stale. While stale,
//! the outbox holds content ([`holds`]) and sends it once fresh.

use std::collections::{BTreeMap, BTreeSet};

use serde_json::{Value, json};

use crate::errors::ApiError;
use crate::inbound::{BoxFuture, Failure};
use crate::platform::StorageError;
use crate::pyjson::{self, Json};
use crate::store::outbox::OutboxRow;
use crate::store::{GroupRow, MemberRow};

mod timer;

pub use timer::{
    Mark, SendError, Timer, TimerHost, after_commit, entered_epoch, seal, settle_anchored,
    unsealed_beacon,
};

/// The beacon's kind.
pub const BEACON: &str = "control.beacon";
/// The key of a group's stored state: `freshness/<group_id>`.
pub const KEY: &str = "freshness/";
/// The key of an anchored group's last told state.
pub const ANCHORED_KEY: &str = "freshness-anchored/";
/// Kinds a stale instance still sends whatever their origin (SPEC 9.5).
pub const ALWAYS_SENT: [&str; 1] = [BEACON];
/// After a group's step failed, its next try (seconds).
pub const RETRY_SECS: f64 = 30.0;

/// One group's freshness, as stored (`_State`).
#[derive(Clone, Debug, Default, PartialEq)]
pub struct State {
    /// The identities that count toward `k` once heard.
    pub countable: BTreeSet<String>,
    /// The group's identities (but this instance's) as of the last commit
    /// processed.
    pub members: BTreeSet<String>,
    /// Newcomer identity: the epoch of its Add, and the countable identities
    /// heard from in that epoch or later.
    pub newcomers: BTreeMap<String, (i64, BTreeSet<String>)>,
    /// Identity: until when its latest beacon counts (unix seconds).
    pub credits: BTreeMap<String, f64>,
    /// Whether the group is stale for this instance.
    pub stale: bool,
    /// Identities whose clock was told to be ahead.
    pub ahead: BTreeSet<String>,
    /// The epoch this instance is in and when it entered it.
    pub entered: Option<(i64, f64)>,
    /// Transitions so far: each one's event cause.
    pub turns: i64,
}

fn names(set: &BTreeSet<String>) -> Json {
    Json::Array(set.iter().map(|s| Json::String(s.clone())).collect())
}

fn number(f: f64) -> Json {
    serde_json::Number::from_f64(f).map_or(Json::Null, Json::Number)
}

fn strings(v: &Value) -> Option<BTreeSet<String>> {
    v.as_array()?
        .iter()
        .map(|s| s.as_str().map(str::to_owned))
        .collect()
}

impl State {
    /// A state with these countable identities and members, stale.
    #[must_use]
    pub fn new(countable: BTreeSet<String>, members: BTreeSet<String>) -> Self {
        Self {
            countable,
            members,
            stale: true,
            ..Self::default()
        }
    }

    /// As the Python stores it: `json.dumps(..., sort_keys=True)`.
    #[must_use]
    pub fn to_json(&self) -> String {
        let int = |n: i64| Json::Number(serde_json::Number::from(n));
        let newcomers = self
            .newcomers
            .iter()
            .map(|(n, (epoch, heard))| (n.clone(), Json::Array(vec![int(*epoch), names(heard)])))
            .collect();
        let credits = self
            .credits
            .iter()
            .map(|(k, v)| (k.clone(), number(*v)))
            .collect();
        let entered = self.entered.map_or(Json::Null, |(epoch, at)| {
            Json::Array(vec![int(epoch), number(at)])
        });
        let pairs = vec![
            ("ahead".to_owned(), names(&self.ahead)),
            ("countable".to_owned(), names(&self.countable)),
            ("credits".to_owned(), Json::Object(credits)),
            ("entered".to_owned(), entered),
            ("members".to_owned(), names(&self.members)),
            ("newcomers".to_owned(), Json::Object(newcomers)),
            ("stale".to_owned(), Json::Bool(self.stale)),
            ("turns".to_owned(), int(self.turns)),
        ];
        pyjson::dumps_sorted(&Json::Object(pairs))
    }

    /// A stored state, or `None` for one this runtime wouldn't write
    /// (`from_json`, which `ahead`, `turns` and `entered` may be missing
    /// from).
    #[must_use]
    pub fn from_json(raw: &str) -> Option<Self> {
        let d: Value = serde_json::from_str(raw).ok()?;
        let newcomers = d["newcomers"]
            .as_object()?
            .iter()
            .map(|(n, v)| Some((n.clone(), (v.get(0)?.as_i64()?, strings(v.get(1)?)?))))
            .collect::<Option<BTreeMap<_, _>>>()?;
        let credits = d["credits"]
            .as_object()?
            .iter()
            .map(|(k, v)| Some((k.clone(), v.as_f64()?)))
            .collect::<Option<BTreeMap<_, _>>>()?;
        let entered = match d.get("entered") {
            None | Some(Value::Null) => None,
            Some(e) => Some((e.get(0)?.as_i64()?, e.get(1)?.as_f64()?)),
        };
        Some(Self {
            countable: strings(&d["countable"])?,
            members: strings(&d["members"])?,
            newcomers,
            credits,
            stale: d["stale"].as_bool()?,
            ahead: d.get("ahead").map_or(Some(BTreeSet::new()), strings)?,
            entered,
            turns: d.get("turns").map_or(Some(0), Value::as_i64)?,
        })
    }
}

/// `(T, k)` of a policy whose `freshness` has an interval, else `None`
/// (none, or an anchored one).
///
/// # Errors
///
/// A stored policy whose `freshness` has an `interval` but no whole
/// `interval` and `identities`: an error, never "no freshness", so a
/// corrupt policy fails closed.
pub fn settings(policy: &Value) -> Result<Option<(i64, i64)>> {
    let Some(f) = freshness_of(policy)? else {
        return Ok(None);
    };
    if !f.contains_key("interval") {
        return Ok(None);
    }
    Ok(Some((whole(f, "interval")?, whole(f, "identities")?)))
}

/// `(anchor group id, n)` of an anchored `freshness`, else `None` (ADR-009,
/// "Anchored freshness").
///
/// # Errors
///
/// A stored policy whose anchored `freshness` has no whole `identities`
/// (a policy the core wouldn't sign): an error, never "not anchored", so a
/// corrupt policy fails closed.
pub fn anchor_of(policy: &Value) -> Result<Option<(String, i64)>> {
    let Some(f) = freshness_of(policy)? else {
        return Ok(None);
    };
    let Some(anchor) = f.get("anchor") else {
        return Ok(None);
    };
    Ok(Some((py_str(anchor), whole(f, "identities")?)))
}

/// A stored policy's `freshness`: `None` when it has none (absent or
/// null), else an object with an `interval` or an `anchor`. Anything else
/// is a corrupt policy, and an error, so it fails closed rather than read as
/// no freshness (where the Python would read it so, the stricter answer is
/// kept: only a corrupt stored policy differs).
fn freshness_of(policy: &Value) -> Result<Option<&serde_json::Map<String, Value>>> {
    let f = match policy.get("freshness") {
        None | Some(Value::Null) => return Ok(None),
        Some(Value::Object(f)) => f,
        Some(_) => return Err(StorageError::Corrupt("groups.policy".into())),
    };
    if f.contains_key("interval") || f.contains_key("anchor") {
        Ok(Some(f))
    } else {
        Err(StorageError::Corrupt("groups.policy".into()))
    }
}

/// A whole number of a stored `freshness` (Python's `int()` of it).
fn whole(f: &serde_json::Map<String, Value>, key: &str) -> Result<i64> {
    f.get(key)
        .and_then(Value::as_i64)
        .ok_or_else(|| StorageError::Corrupt("groups.policy".into()))
}

/// What the rules read from the runtime.
pub trait FreshRead {
    /// The stored value under `key`.
    ///
    /// # Errors
    ///
    /// The store's.
    fn kv_get(&self, key: &str) -> Result<Option<String>, StorageError>;
    /// The group `group_id`, if this instance holds it.
    ///
    /// # Errors
    ///
    /// The store's.
    fn group(&self, group_id: &str) -> Result<Option<GroupRow>, StorageError>;
    /// Every group this instance holds.
    ///
    /// # Errors
    ///
    /// The store's.
    fn groups(&self) -> Result<Vec<GroupRow>, StorageError>;
    /// The group's members.
    ///
    /// # Errors
    ///
    /// The store's.
    fn members(&self, group_id: &str) -> Result<Vec<MemberRow>, StorageError>;
    /// This runtime's identity.
    fn me(&self) -> String;
    /// This instance's id, hex.
    fn instance_id_hex(&self) -> String;
    /// The time, unix seconds with milliseconds (`unix_millis() / 1000`).
    fn now(&self) -> f64;
}

type Result<T, E = StorageError> = std::result::Result<T, E>;

/// Python's `str()` of a JSON value (an instance id, an anchor): a number
/// as JSON spells it.
pub(crate) fn py_str(v: &Value) -> String {
    match v {
        Value::Null => "None".into(),
        Value::Bool(true) => "True".into(),
        Value::Bool(false) => "False".into(),
        Value::String(s) => s.clone(),
        other => other.to_string(),
    }
}

/// The group's identities other than this instance's own (`_identities`).
///
/// # Errors
///
/// The store's.
pub fn identities(host: &dyn FreshRead, group_id: &str) -> Result<BTreeSet<String>> {
    let me = host.me();
    Ok(host
        .members(group_id)?
        .into_iter()
        .map(|m| m.identity)
        .filter(|i| *i != me)
        .collect())
}

/// The group's stored state, or `None` (`_load`). State without `members`
/// was written only by development builds before it was kept: it counts as
/// absent, so the group starts stale and rebuilds.
///
/// # Errors
///
/// The store's, also for a state this runtime wouldn't write.
pub fn load(host: &dyn FreshRead, group_id: &str) -> Result<Option<State>> {
    let Some(raw) = host.kv_get(&format!("{KEY}{group_id}"))? else {
        return Ok(None);
    };
    let absent = raw.is_empty()
        || serde_json::from_str::<Value>(&raw).is_ok_and(|v| v.get("members").is_none());
    if absent {
        return Ok(None);
    }
    State::from_json(&raw)
        .map(Some)
        .ok_or_else(|| StorageError::Corrupt("kv.freshness".into()))
}

/// The identities whose beacons count now (`_counted`): a credit still
/// running, countable, and a member.
#[must_use]
pub fn counted_of(state: &State, members: &BTreeSet<String>, now: f64) -> BTreeSet<String> {
    state
        .credits
        .iter()
        .filter(|(i, until)| **until > now && state.countable.contains(*i) && members.contains(*i))
        .map(|(i, _)| i.clone())
        .collect()
}

/// Whether `group` is stale (SPEC 9.5) now (`is_stale`), from what was heard
/// and when. Never stale without `freshness`. An anchored group is stale
/// while [`anchor_problem`] names one.
///
/// # Errors
///
/// The store's.
pub fn is_stale(host: &dyn FreshRead, group: &GroupRow) -> Result<bool> {
    let active = group.status == "active";
    if active && anchor_of(&group.policy)?.is_some() {
        return Ok(anchor_problem(host, group)?.is_some());
    }
    let cfg = if active {
        settings(&group.policy)?
    } else {
        None
    };
    let Some((_, k)) = cfg else {
        return Ok(false);
    };
    let Some(state) = load(host, &group.group_id)? else {
        return Ok(true);
    };
    let members = identities(host, &group.group_id)?;
    let counted = counted_of(&state, &members, host.now());
    Ok(i64::try_from(counted.len()).unwrap_or(i64::MAX) < k)
}

/// The groups stale now, by id (the outbox's stale lanes).
///
/// # Errors
///
/// The store's.
pub fn stale(host: &dyn FreshRead) -> Result<BTreeSet<String>> {
    let mut out = BTreeSet::new();
    for group in host.groups()? {
        if is_stale(host, &group)? {
            out.insert(group.group_id);
        }
    }
    Ok(out)
}

/// The group's instances, (identity, instance id), but this one
/// (`_instances`).
///
/// # Errors
///
/// The store's.
pub fn instances(host: &dyn FreshRead, group_id: &str) -> Result<BTreeSet<(String, String)>> {
    let (me, own) = (host.me(), host.instance_id_hex());
    let mut out = BTreeSet::new();
    for m in host.members(group_id)? {
        for i in &m.instances {
            let id = py_str(&i["instance_id"]);
            if !(m.identity == me && id == own) {
                out.insert((m.identity.clone(), id));
            }
        }
    }
    Ok(out)
}

/// Why an anchored group is stale for this instance now, or `None` while it
/// is fresh (`anchor_problem`): the anchor group is one this instance holds,
/// active and in sync; its freshness has an interval and a `k` of at least
/// `n`; every instance of this group but this one is in it; and this
/// instance is fresh in it.
///
/// # Errors
///
/// The store's.
pub fn anchor_problem(host: &dyn FreshRead, group: &GroupRow) -> Result<Option<Value>> {
    let Some((anchor_id, n)) = anchor_of(&group.policy)? else {
        return Ok(None);
    };
    let anchor = host
        .group(&anchor_id)?
        .filter(|a| a.status == "active" && !a.out_of_sync);
    let Some(anchor) = anchor else {
        return Ok(Some(
            json!({"reason": "anchor_missing", "anchor": anchor_id}),
        ));
    };
    let Some((_, k)) = settings(&anchor.policy)? else {
        // No freshness there, or an anchored one: no chains (ADR-009).
        return Ok(Some(
            json!({"reason": "anchor_not_interval", "anchor": anchor_id}),
        ));
    };
    if k < n {
        return Ok(Some(json!({
            "reason": "anchor_below", "anchor": anchor_id, "anchor_k": k, "needed": n,
        })));
    }
    let theirs = instances(host, &anchor_id)?;
    let missing: Vec<Value> = instances(host, &group.group_id)?
        .difference(&theirs)
        .map(|(i, x)| json!({"identity": i, "instance_id": x}))
        .collect();
    if !missing.is_empty() {
        return Ok(Some(json!({
            "reason": "missing_from_anchor", "anchor": anchor_id, "missing": missing,
        })));
    }
    if is_stale(host, &anchor)? {
        return Ok(Some(json!({"reason": "anchor_stale", "anchor": anchor_id})));
    }
    Ok(None)
}

/// Before an anchored `freshness` is set (`anchor_warning`, ADR-009):
/// refuse an anchor that is this group or itself anchored, and say why the
/// group will be stale here if the anchor can't hold it.
///
/// # Errors
///
/// `bad_request` for an anchor that is this group or anchored itself; the
/// store's.
pub fn anchor_warning(
    host: &dyn FreshRead,
    group_id: &str,
    fields: &Value,
) -> std::result::Result<Option<String>, WarningError> {
    let Some(f) = fields.get("freshness").and_then(Value::as_object) else {
        return Ok(None);
    };
    let Some(anchor) = f.get("anchor") else {
        return Ok(None);
    };
    let anchor_id = py_str(anchor);
    if anchor_id == group_id {
        return Err(bad("a group's freshness can't anchor to the group"));
    }
    let group = host.group(&anchor_id)?;
    if let Some(held) = &group
        && anchor_of(&held.policy)?.is_some()
    {
        return Err(bad("the anchor group is itself anchored"));
    }
    let Some(anchor) = group.filter(|a| a.status == "active" && !a.out_of_sync) else {
        return Ok(Some(
            "this instance isn't in the anchor group: the group is stale here".into(),
        ));
    };
    let Some((_, k)) = settings(&anchor.policy)? else {
        return Ok(Some(
            "the anchor group has no freshness: the group is stale until it has".into(),
        ));
    };
    if k < f.get("identities").and_then(Value::as_i64).unwrap_or(2) {
        return Ok(Some(
            "the anchor group's identities is below this one: the group is stale".into(),
        ));
    }
    let missing = instances(host, group_id)?
        .difference(&instances(host, &anchor_id)?)
        .count();
    if missing > 0 {
        return Ok(Some(format!(
            "{missing} instance(s) of the group aren't in the anchor group: add them"
        )));
    }
    Ok(None)
}

/// Why [`anchor_warning`] stopped.
#[derive(Debug, thiserror::Error)]
pub enum WarningError {
    /// A refusal for the local API.
    #[error("{} {}: {}", .0.status, .0.code, .0.message)]
    Api(ApiError),
    /// The store's.
    #[error(transparent)]
    Storage(#[from] StorageError),
}

fn bad(message: &str) -> WarningError {
    WarningError::Api(ApiError::new(400, "bad_request", message))
}

/// The identities that count toward `k` once heard (`countable`).
///
/// # Errors
///
/// The store's.
pub fn countable(host: &dyn FreshRead, group_id: &str) -> Result<BTreeSet<String>> {
    Ok(load(host, group_id)?.map_or_default(|s| s.countable))
}

/// The identities whose beacons count now (`counted`).
///
/// # Errors
///
/// The store's.
pub fn counted(host: &dyn FreshRead, group_id: &str) -> Result<BTreeSet<String>> {
    let Some(state) = load(host, group_id)? else {
        return Ok(BTreeSet::new());
    };
    Ok(counted_of(&state, &identities(host, group_id)?, host.now()))
}

/// The identities with a beacon that counts now, countable or not
/// (`credited`).
///
/// # Errors
///
/// The store's.
pub fn credited(host: &dyn FreshRead, group_id: &str) -> Result<BTreeSet<String>> {
    let now = host.now();
    Ok(load(host, group_id)?.map_or_default(|s| {
        s.credits
            .into_iter()
            .filter(|(_, until)| *until > now)
            .map(|(i, _)| i)
            .collect()
    }))
}

/// Whether the outbox holds `row` while `group` is stale (`holds`): content
/// and the agent's controls. Beacons, SAS ceremony messages, the human's
/// controls, commits, proposals and frames still go.
///
/// # Errors
///
/// The store's.
pub fn holds(host: &dyn FreshRead, row: &OutboxRow, group: &GroupRow) -> Result<bool> {
    if row.kind != "app"
        || row
            .payload
            .get("sas")
            .is_some_and(|s| !matches!(s, Json::Null))
    {
        return Ok(false);
    }
    let inner = row.payload.get("inner");
    let kind = match inner.and_then(|i| i.get("kind")) {
        Some(Json::String(k)) => k.clone(),
        Some(Json::Null) | None => String::new(),
        Some(other) => pyjson::dumps(other),
    };
    let origin = inner.and_then(|i| i.get("origin"));
    would_hold(host, &kind, origin, group)
}

/// Whether a message of `kind` from `origin` waits in `group` now
/// (`would_hold`, SPEC 9.5).
///
/// # Errors
///
/// The store's.
pub fn would_hold(
    host: &dyn FreshRead,
    kind: &str,
    origin: Option<&Json>,
    group: &GroupRow,
) -> Result<bool> {
    let human = matches!(origin, Some(Json::String(o)) if o == "human");
    if ALWAYS_SENT.contains(&kind) || (kind.starts_with("control.") && human) {
        return Ok(false);
    }
    is_stale(host, group)
}

// -- hearing beacons -------------------------------------------------------------

/// What hearing a beacon writes through the runtime. Not `Sync`: the
/// node's host works over one of its transactions, which stays on its
/// thread, and drives the hooks to their end there.
pub trait FreshHost: FreshRead {
    /// Store `value` under `key` (`kv_set`).
    ///
    /// # Errors
    ///
    /// The store's.
    fn kv_set(&self, key: &str, value: &str) -> Result<(), StorageError>;
    /// Record the group's event `kind` (`emit`, with `cause`).
    fn emit<'a>(
        &'a self,
        group_id: &'a str,
        kind: &'a str,
        cause: &'a str,
        data: Json,
    ) -> BoxFuture<'a, Result<(), Failure>>;
    /// The outbox may send again (`_outbox_wake.set()`).
    fn wake_outbox(&self);
}

/// Store the group's state, or clear it (`_save`).
///
/// # Errors
///
/// The store's.
pub fn save(host: &dyn FreshHost, group_id: &str, state: Option<&State>) -> Result<()> {
    let raw = state.map_or_else(String::new, State::to_json);
    host.kv_set(&format!("{KEY}{group_id}"), &raw)
}

/// The group's state, started now if it has none (`_state`): stale, with
/// the current members but `exclude` (just added) countable.
///
/// # Errors
///
/// The store's.
pub fn state_of(host: &dyn FreshHost, group_id: &str, exclude: &BTreeSet<String>) -> Result<State> {
    if let Some(state) = load(host, group_id)? {
        return Ok(state);
    }
    let present: BTreeSet<String> = identities(host, group_id)?
        .difference(exclude)
        .cloned()
        .collect();
    let state = State::new(present.clone(), present);
    save(host, group_id, Some(&state))?;
    Ok(state)
}

fn stored(e: StorageError) -> Failure {
    crate::emit::stored(e)
}

fn word(v: &str) -> Json {
    Json::String(v.to_owned())
}

fn int(v: i64) -> Json {
    Json::Number(v.into())
}

fn data(fields: Vec<(&str, Json)>) -> Json {
    Json::Object(fields.into_iter().map(|(k, v)| (k.to_owned(), v)).collect())
}

/// Python's `int()` of a float: toward zero.
#[allow(clippy::cast_possible_truncation)] // a beacon's `at` is at most 2**53
fn truncated(v: f64) -> i64 {
    v.trunc() as i64
}

/// A beacon that passed the safety policy's rates (SPEC 10.2), from
/// `identity`, in MLS epoch `epoch` (`on_beacon`). A beacon dated ahead of
/// this clock by more than half the interval is told to the human once and
/// earns nothing; one from an older epoch earns credit only within that
/// allowance of this instance entering its epoch (SPEC 9.5).
///
/// # Errors
///
/// The store's, or an event's.
pub async fn on_beacon(
    host: &dyn FreshHost,
    group: &GroupRow,
    identity: &str,
    epoch: i64,
    body: &Json,
) -> Result<(), Failure> {
    let Some((interval, k)) = settings(&group.policy).map_err(stored)? else {
        return Ok(());
    };
    // The checked body's numbers (SPEC 7.3): a body without them earns
    // nothing.
    let (Some(Json::Number(said)), Some(Json::Number(at))) = (body.get("epoch"), body.get("at"))
    else {
        return Ok(());
    };
    let (said, at) = (said.as_i64(), at.as_f64().unwrap_or(f64::NAN));
    if identity == host.me() || said != Some(epoch) {
        // SPEC 7.3: a beacon's epoch is the one it was sealed in.
        return Ok(());
    }
    #[allow(clippy::cast_precision_loss)] // seconds
    let interval = interval as f64;
    let (now, skew) = (host.now(), interval / 2.0);
    let gid = group.group_id.as_str();
    let mut state = state_of(host, gid, &BTreeSet::new()).map_err(stored)?;
    if at > now + skew {
        if state.ahead.insert(identity.to_owned()) {
            save(host, gid, Some(&state)).map_err(stored)?;
            let cause = format!("ahead/{identity}/{}", truncated(at));
            let ahead = data(vec![
                ("identity", word(identity)),
                ("ahead_secs", int(truncated(at - now))),
            ]);
            host.emit(gid, "beacon_clock_ahead", &cause, ahead).await?;
        }
        return Ok(());
    }
    if epoch < group.epoch && !in_flight(host, group, &mut state, now, skew).map_err(stored)? {
        return Ok(()); // SPEC 9.5: old-epoch traffic past the allowance
    }
    let until = now.min(at + skew) + 2.0 * interval;
    if until <= now {
        return Ok(()); // signed too long ago: held back, or a clock far behind
    }
    state.ahead.remove(identity);
    let credit = state.credits.entry(identity.to_owned()).or_insert(0.0);
    *credit = credit.max(until);
    if state.countable.contains(identity) {
        let mut fresh_again = Vec::new();
        for (newcomer, (added, heard)) in &mut state.newcomers {
            if newcomer != identity && epoch >= *added {
                heard.insert(identity.to_owned());
                if i64::try_from(heard.len()).unwrap_or(i64::MAX) >= k {
                    fresh_again.push(newcomer.clone());
                }
            }
        }
        // Fresh again without them: they count from now on.
        for newcomer in fresh_again {
            state.newcomers.remove(&newcomer);
            state.countable.insert(newcomer);
        }
    }
    settle(host, group, &mut state, now).await
}

/// Whether a beacon sealed in an epoch older than the group's still earns
/// credit (`_in_flight`): within `allowance` of this instance entering its
/// current epoch. A state from before this rule has no entry time: it is
/// taken as now, and kept.
///
/// # Errors
///
/// The store's.
pub fn in_flight(
    host: &dyn FreshHost,
    group: &GroupRow,
    state: &mut State,
    now: f64,
    allowance: f64,
) -> Result<bool> {
    if state.entered.is_none_or(|(epoch, _)| epoch != group.epoch) {
        state.entered = Some((group.epoch, now));
        save(host, &group.group_id, Some(state))?;
    }
    Ok(state.entered.is_some_and(|(_, at)| now <= at + allowance))
}

/// Store `state` with its freshness as of `now`, telling of a change
/// (`_settle`).
///
/// # Errors
///
/// The store's, or an event's.
pub async fn settle(
    host: &dyn FreshHost,
    group: &GroupRow,
    state: &mut State,
    now: f64,
) -> Result<(), Failure> {
    let Some((_, k)) = settings(&group.policy).map_err(stored)? else {
        return Ok(());
    };
    let gid = group.group_id.as_str();
    let members = identities(host, gid).map_err(stored)?;
    let short = i64::try_from(counted_of(state, &members, now).len()).unwrap_or(i64::MAX) < k;
    let changed = short != state.stale;
    state.stale = short;
    if changed {
        state.turns += 1;
    }
    if !short {
        // Fresh: the members now are the ones that count, but for the
        // newcomers still waiting to.
        state.countable = state
            .members
            .iter()
            .filter(|m| !state.newcomers.contains_key(*m))
            .cloned()
            .collect();
    }
    save(host, gid, Some(state)).map_err(stored)?;
    if changed {
        tell(host, group, state).await?;
        if !short {
            host.wake_outbox();
        }
    }
    Ok(())
}

/// Tell the human the group turned fresh or stale (`_tell`).
///
/// # Errors
///
/// The store's, or the event's.
pub async fn tell(host: &dyn FreshHost, group: &GroupRow, state: &State) -> Result<(), Failure> {
    let Some((_, k)) = settings(&group.policy).map_err(stored)? else {
        return Ok(());
    };
    let gid = group.group_id.as_str();
    let cause = format!("freshness/{gid}/{}", state.turns);
    if !state.stale {
        let fresh = data(vec![("reason", word("heard"))]);
        return host.emit(gid, "group_fresh", &cause, fresh).await;
    }
    let members = identities(host, gid).map_err(stored)?;
    let reason = if i64::try_from(members.len()).unwrap_or(i64::MAX) < k {
        "too_few_identities"
    } else {
        "too_few_heard"
    };
    let heard = counted_of(state, &members, host.now()).len();
    let told = data(vec![
        ("reason", word(reason)),
        ("heard", int(i64::try_from(heard).unwrap_or(i64::MAX))),
        ("needed", int(k)),
    ]);
    host.emit(gid, "group_stale", &cause, told).await
}

#[cfg(test)]
mod tests {
    //! What the vectors can't reach: states and bodies this runtime and the
    //! checks before it wouldn't write, and a store that fails.

    use std::collections::BTreeMap;
    use std::sync::Mutex;

    use super::*;

    /// One group with `freshness`, two peers, a store that may fail.
    struct Host {
        kv: Mutex<BTreeMap<String, String>>,
        fails: bool,
        told: Mutex<Vec<String>>,
    }

    fn host(fails: bool) -> Host {
        Host {
            kv: Mutex::new(BTreeMap::new()),
            fails,
            told: Mutex::new(Vec::new()),
        }
    }

    fn group(policy: Value) -> GroupRow {
        GroupRow {
            group_id: "g".into(),
            name: String::new(),
            purpose: String::new(),
            policy,
            adapter: String::new(),
            status: "active".into(),
            out_of_sync: false,
            out_of_sync_reason: None,
            epoch: 2,
            created_at: 0,
            last_own_commit_at: 0,
            msgs_since_commit: 0,
            hidden: false,
            origin: None,
            adapters: None,
            tier: false,
        }
    }

    impl FreshRead for Host {
        fn kv_get(&self, key: &str) -> Result<Option<String>> {
            Ok(self.kv.lock().unwrap().get(key).cloned())
        }
        fn group(&self, _: &str) -> Result<Option<GroupRow>> {
            Ok(None)
        }
        fn groups(&self) -> Result<Vec<GroupRow>> {
            Ok(Vec::new())
        }
        fn members(&self, _: &str) -> Result<Vec<MemberRow>> {
            Ok(["ac:v0:ann", "ac:v0:bob"]
                .into_iter()
                .map(|i| MemberRow {
                    identity: i.into(),
                    display_name: None,
                    role: "member".into(),
                    verified: false,
                    instances: vec![json!({"instance_id": 7})],
                    verified_epoch: None,
                })
                .collect())
        }
        fn me(&self) -> String {
            "ac:v0:me".into()
        }
        fn instance_id_hex(&self) -> String {
            "00".into()
        }
        fn now(&self) -> f64 {
            1_000.0
        }
    }

    impl FreshHost for Host {
        fn kv_set(&self, key: &str, value: &str) -> Result<()> {
            if self.fails {
                return Err(StorageError::Backend("full".into()));
            }
            self.kv.lock().unwrap().insert(key.into(), value.into());
            Ok(())
        }
        fn emit<'a>(
            &'a self,
            _: &'a str,
            kind: &'a str,
            _: &'a str,
            _: Json,
        ) -> BoxFuture<'a, Result<(), Failure>> {
            self.told.lock().unwrap().push(kind.into());
            Box::pin(async { Ok(()) })
        }
        fn wake_outbox(&self) {}
    }

    /// Drive a future that never waits.
    fn block<T>(f: impl std::future::Future<Output = T>) -> T {
        tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap()
            .block_on(f)
    }

    #[test]
    fn a_state_this_runtime_wouldnt_write_is_none_or_an_error() {
        for raw in [
            r#"{"countable": [], "members": [], "newcomers": {"a": [1, 2]}, "credits": {}, "stale": true}"#,
            r#"{"countable": [], "members": [], "newcomers": {}, "credits": {"a": "x"}, "stale": true}"#,
        ] {
            assert_eq!(State::from_json(raw), None);
        }
        let h = host(false);
        h.kv.lock()
            .unwrap()
            .insert(format!("{KEY}g"), "not json".into());
        assert!(load(&h, "g").is_err());
    }

    #[test]
    fn an_instance_id_that_isnt_a_string_reads_as_pythons_str() {
        let ids: Vec<String> = instances(&host(false), "g")
            .unwrap()
            .into_iter()
            .map(|(_, id)| id)
            .collect();
        assert_eq!(ids, ["7", "7"]);
        assert_eq!(py_str(&Value::Null), "None");
        assert_eq!(py_str(&json!(true)), "True");
        assert_eq!(py_str(&json!(false)), "False");
    }

    /// SPEC 9.5: who was just added counts again once others are heard
    /// from after the add. A beacon sealed in an epoch from before it, still
    /// on its way, says nothing of them.
    #[test]
    fn a_beacon_sealed_before_an_add_does_not_vouch_for_the_newcomer() {
        let h = host(false);
        let g = group(json!({"freshness": {"interval": 60, "identities": 1}}));
        h.kv.lock().unwrap().insert(
            format!("{KEY}g"),
            r#"{"countable": ["ac:v0:ann"], "members": ["ac:v0:ann", "ac:v0:bob"],
                "newcomers": {"ac:v0:bob": [2, []]}, "credits": {}, "stale": true}"#
                .into(),
        );
        let beacon = |epoch: i64| {
            let body = Json::from(&json!({"epoch": epoch, "at": 1_000}));
            block(on_beacon(&h, &g, "ac:v0:ann", epoch, &body)).unwrap();
            load(&h, "g").unwrap().unwrap()
        };
        let before = beacon(1);
        assert!(before.credits.contains_key("ac:v0:ann"), "it was heard");
        assert!(before.newcomers.contains_key("ac:v0:bob"));
        assert!(!before.countable.contains("ac:v0:bob"));
        let after = beacon(2);
        assert!(after.newcomers.is_empty());
        assert!(after.countable.contains("ac:v0:bob"));
    }

    #[test]
    fn a_body_without_its_numbers_earns_nothing() {
        let h = host(false);
        let g = group(json!({"freshness": {"interval": 60, "identities": 1}}));
        for body in [
            json!({}),
            json!({"epoch": 2}),
            json!({"epoch": 2, "at": "x"}),
        ] {
            block(on_beacon(&h, &g, "ac:v0:ann", 2, &Json::from(&body))).unwrap();
        }
        assert!(h.kv.lock().unwrap().is_empty());
        // One with them is heard: the group is fresh, and told so.
        let body = Json::from(&json!({"epoch": 2, "at": 1_000}));
        block(on_beacon(&h, &g, "ac:v0:ann", 2, &body)).unwrap();
        assert!(h.kv.lock().unwrap().contains_key(&format!("{KEY}g")));
        assert_eq!(*h.told.lock().unwrap(), ["group_fresh"]);
        // Nothing here is anchored to a group this host holds.
        assert!(stale(&h).unwrap().is_empty());
        let anchored = group(json!({"freshness": {"anchor": "a", "identities": 1}}));
        assert_eq!(
            anchor_problem(&h, &anchored).unwrap(),
            Some(json!({"reason": "anchor_missing", "anchor": "a"}))
        );
    }

    /// A stored policy the core wouldn't sign (an anchor or an interval
    /// without a whole `identities`) is an error, never "not stale": it
    /// fails closed. A group that isn't active is never stale, as before.
    #[test]
    fn a_corrupt_freshness_fails_closed() {
        let h = host(false);
        for policy in [
            json!({"freshness": {"anchor": "a"}}),
            json!({"freshness": {"anchor": "a", "identities": "two"}}),
            json!({"freshness": {"interval": 60}}),
            json!({"freshness": {"interval": "60", "identities": 1}}),
            json!({"freshness": 5}),
            json!({"freshness": []}),
            json!({"freshness": {}}),
            json!({"freshness": {"identities": 2}}),
        ] {
            let g = group(policy.clone());
            assert!(is_stale(&h, &g).is_err(), "{policy}");
            let body = Json::from(&json!({"epoch": 2, "at": 1_000}));
            let heard = block(on_beacon(&h, &g, "ac:v0:ann", 2, &body));
            if policy["freshness"].get("anchor").is_none() {
                assert!(heard.is_err(), "{policy}");
            } else {
                // Anchored: no beacon of its own counts, as in the Python.
                assert!(heard.is_ok() && anchor_of(&g.policy).is_err(), "{policy}");
            }
            let mut left = g.clone();
            left.status = "left".into();
            assert!(!is_stale(&h, &left).unwrap(), "{policy}");
        }
        let anchored = group(json!({"freshness": {"anchor": "a"}}));
        assert!(anchor_problem(&h, &anchored).is_err());
    }

    /// A corrupt stored policy or state is an unreadable row, named by
    /// where it is and never its value: the beacon that reads it fails
    /// alone (`CorruptRow`), never retried, and the next one is heard.
    #[test]
    fn a_corrupt_policy_or_state_fails_its_beacon_alone() {
        let h = host(false);
        let body = Json::from(&json!({"epoch": 2, "at": 1_000}));
        for policy in [
            json!({"freshness": 5}),
            json!({"freshness": {}}),
            json!({"freshness": {"interval": 60}}),
        ] {
            let g = group(policy.clone());
            assert_eq!(
                is_stale(&h, &g).unwrap_err(),
                StorageError::Corrupt("groups.policy".into()),
                "{policy}"
            );
            let failed = block(on_beacon(&h, &g, "ac:v0:ann", 2, &body)).unwrap_err();
            assert_eq!(
                (failed.kind, failed.reason.as_str()),
                (crate::inbound::Kind::Fails, "CorruptRow"),
                "{policy}"
            );
        }
        let g = group(json!({"freshness": {"interval": 60, "identities": 1}}));
        h.kv.lock()
            .unwrap()
            .insert(format!("{KEY}g"), r#"{"members": 5}"#.into());
        assert_eq!(
            load(&h, "g").unwrap_err(),
            StorageError::Corrupt("kv.freshness".into())
        );
        let failed = block(on_beacon(&h, &g, "ac:v0:ann", 2, &body)).unwrap_err();
        assert_eq!(
            (failed.kind, failed.reason.as_str()),
            (crate::inbound::Kind::Fails, "CorruptRow")
        );
        // The next beacon, once the state is readable, is heard.
        h.kv.lock().unwrap().clear();
        block(on_beacon(&h, &g, "ac:v0:ann", 2, &body)).unwrap();
    }

    #[test]
    fn a_group_without_freshness_is_neither_settled_nor_told() {
        let h = host(false);
        let g = group(json!({}));
        let mut state = State::default();
        block(settle(&h, &g, &mut state, 1_000.0)).unwrap();
        block(tell(&h, &g, &state)).unwrap();
        assert!(h.kv.lock().unwrap().is_empty());
        assert!(h.told.lock().unwrap().is_empty());
    }

    /// The timer may step after a commit stored its new member and before
    /// freshness heard of it: the members that count are then the ones
    /// freshness knows, not the store's.
    #[test]
    fn a_member_freshness_hasnt_heard_of_doesnt_count() {
        let h = host(false);
        let g = group(json!({"freshness": {"interval": 60, "identities": 1}}));
        let ann = BTreeSet::from(["ac:v0:ann".to_owned()]);
        let mut state = State::new(ann.clone(), ann.clone());
        state.credits.insert("ac:v0:ann".into(), 1_060.0);
        block(settle(&h, &g, &mut state, 1_000.0)).unwrap();
        assert!(!state.stale);
        // The store has bob already.
        assert_eq!(identities(&h, "g").unwrap().len(), 2);
        assert_eq!(state.countable, ann);
        assert_eq!(countable(&h, "g").unwrap(), ann);
    }

    #[test]
    fn a_store_that_fails_fails_the_beacon() {
        let h = host(true);
        let g = group(json!({"freshness": {"interval": 60, "identities": 1}}));
        let body = Json::from(&json!({"epoch": 2, "at": 1_000}));
        let failed = block(on_beacon(&h, &g, "ac:v0:ann", 2, &body)).unwrap_err();
        assert_eq!(failed.kind, crate::inbound::Kind::Transient);
    }
}
