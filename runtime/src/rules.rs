//! The human's routes for the standing rules, as
//! `agentconnect.runtime.trust.RuleService` serves them (ADR-007): list a
//! rule or all of them, preview a change and commit it, disable a rule and
//! remove one.
//!
//! Each route takes a [`Human`]: an agent's request can't reach it. A
//! change is previewed first, and the commit carries the preview's hash:
//! the plan is made again from the body and the store as they are at the
//! commit, and a hash that isn't that plan's is refused before anything is
//! written, so the human commits what they saw. Every route runs in the
//! caller's transaction ([`RulesHost::tx`]); effects outside this module
//! (the knocks, a connection's ending, events, the audit row) are the
//! host's.
//!
//! And what happens to the connections the rules made ([`connections`]),
//! and the human's revokes of them ([`revoke`]).

pub mod connections;
pub mod revoke;

use std::collections::BTreeSet;
use std::fmt;

use serde_json::{Value, json};

use crate::errors::ApiError;
use crate::listing::{plan, says_human_approves};
use crate::platform::{SqlValue, StorageError, Tx};
use crate::pyjson::Json;
use crate::store::trust::{AutoConnection, RuleRow};
use crate::store::{self, groups, invites, listings, members, outbox};
use crate::tokens::Human;
use crate::trust::{
    self, Anchor, DAILY_CONNECTIONS_CEILING, INTRODUCTIONS, KindSpec, NOT_INTRODUCERS, OPEN,
    OPEN_DOOR_SENTENCE, PINNED, Request, SINGLETON_KINDS,
};

/// The fields a change's body may carry besides `action`, `name` and `hash`.
pub const RULE_FIELDS: [&str; 5] = ["caps", "fields", "kind", "profile", "purpose"];

/// Why a route failed.
#[derive(Debug)]
pub enum Error {
    /// Refused, with the answer the human sees.
    Refused(ApiError),
    /// The store or the host failed.
    Storage(StorageError),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Refused(e) => write!(f, "{} {}: {e}", e.status, e.code),
            Self::Storage(e) => write!(f, "{e}"),
        }
    }
}

impl std::error::Error for Error {}

impl From<ApiError> for Error {
    fn from(e: ApiError) -> Self {
        Self::Refused(e)
    }
}

impl From<StorageError> for Error {
    fn from(e: StorageError) -> Self {
        Self::Storage(e)
    }
}

/// What the routes need from the runtime beyond the store.
pub trait RulesHost {
    /// The transaction the route runs in.
    fn tx(&mut self) -> &mut dyn Tx;
    /// Now (unix seconds).
    fn now(&self) -> i64;
    /// Whether rules count in this runtime (`RuleService.active`).
    fn active(&self) -> bool;
    /// Whether there is a restricted tier to connect into.
    fn serves_restricted(&self) -> bool;
    /// The knocks a rule approved that aren't carried out yet (`auto` and
    /// `approving`), oldest first: each one's request id and rule.
    ///
    /// # Errors
    ///
    /// The host's failure.
    fn knocks_in_flight(&mut self) -> Result<Vec<(String, String)>, StorageError>;
    /// A knock request's status, `None` once its row is gone.
    ///
    /// # Errors
    ///
    /// The host's failure.
    fn knock_status(&mut self, request_id: &str) -> Result<Option<String>, StorageError>;
    /// Mark a knock's approval withdrawn for `reason`
    /// (`Store.withdraw_knock_approval`).
    ///
    /// # Errors
    ///
    /// The host's failure.
    fn withdraw_knock_approval(
        &mut self,
        request_id: &str,
        reason: &str,
    ) -> Result<(), StorageError>;
    /// Fail a knock whose Add isn't built yet (`KnockService.add_failed`).
    ///
    /// # Errors
    ///
    /// The host's failure.
    fn knock_failed(&mut self, request_id: &str, code: &str) -> Result<(), StorageError>;
    /// End a live connection now (`RuleService._end_now`).
    ///
    /// # Errors
    ///
    /// The host's failure.
    fn end_now(&mut self, connection: &AutoConnection, reason: &str) -> Result<(), StorageError>;
    /// Withdraw a join's approval (`RuleService.withdraw_join`).
    ///
    /// # Errors
    ///
    /// The host's failure.
    fn withdraw_join(
        &mut self,
        group_id: &str,
        identity: &str,
        request_id: &str,
    ) -> Result<(), StorageError>;
    /// When a connection ends (`RuleService.ends_at`).
    ///
    /// # Errors
    ///
    /// The host's failure.
    fn ends_at(&mut self, connection: &AutoConnection) -> Result<Option<i64>, StorageError>;
    /// Tell the adapter `kind` with `data` (no group).
    ///
    /// # Errors
    ///
    /// The host's failure.
    fn emit(&mut self, kind: &str, data: Json) -> Result<(), StorageError>;
    /// Write the human's rule change to the audit trail.
    ///
    /// # Errors
    ///
    /// The host's failure.
    fn audit(&mut self, decision: &str, reason: &str) -> Result<(), StorageError>;
    /// Have the knocks' timer look again.
    fn wake_knocks(&mut self);
}

fn bad(message: impl Into<String>) -> Error {
    Error::Refused(ApiError::new(400, "bad_request", message))
}

fn conflict(code: &str, message: impl Into<String>) -> Error {
    Error::Refused(ApiError::new(409, code, message))
}

fn unreadable(what: &str) -> Error {
    Error::Storage(StorageError::Corrupt(what.to_owned()))
}

/// A rule as the Python store hands it out (`Store._rule`).
#[must_use]
pub fn rule_value(r: &RuleRow) -> Value {
    json!({
        "name": r.name,
        "kind": r.kind,
        "enabled": r.enabled,
        "created_at": r.created_at,
        "changed_at": r.changed_at,
        "caps": Value::from(&r.caps),
        "profile": r.profile,
        "purpose": r.purpose,
        "fields": Value::from(&r.fields),
    })
}

/// A rule as the Python store hands it out, its keys in its order
/// (`Store._rule`): what the routes answer.
#[must_use]
pub fn rule_json(r: &RuleRow) -> Json {
    Json::Object(vec![
        ("name".into(), Json::String(r.name.clone())),
        ("kind".into(), Json::String(r.kind.clone())),
        ("enabled".into(), Json::Bool(r.enabled)),
        ("created_at".into(), Json::Number(r.created_at.into())),
        ("changed_at".into(), Json::Number(r.changed_at.into())),
        ("caps".into(), r.caps.clone()),
        ("profile".into(), Json::String(r.profile.clone())),
        (
            "purpose".into(),
            r.purpose.clone().map_or(Json::Null, Json::String),
        ),
        ("fields".into(), r.fields.clone()),
    ])
}

/// The rule named `name`, as the routes answer it ([`rule_json`]).
fn existing_json(tx: &dyn Tx, name: &str) -> Result<Json, Error> {
    store::trust::rule(tx, name)?
        .map(|r| rule_json(&r))
        .ok_or_else(|| Error::Refused(ApiError::new(404, "not_found", "no such rule")))
}

/// Set `key` in `object` as a Python dict does: in its place if it is
/// there, else last.
fn put(object: &mut Json, key: &str, value: Json) {
    if let Json::Object(members) = object {
        match members.iter_mut().find(|(k, _)| k == key) {
            Some((_, v)) => *v = value,
            None => members.push((key.to_owned(), value)),
        }
    }
}

fn existing(tx: &dyn Tx, name: &str) -> Result<Value, Error> {
    store::trust::rule(tx, name)?
        .map(|r| rule_value(&r))
        .ok_or_else(|| Error::Refused(ApiError::new(404, "not_found", "no such rule")))
}

/// Every rule, by name (`list`).
///
/// # Errors
///
/// [`Error::Storage`].
pub fn list(h: &mut dyn RulesHost, _human: &Human<'_>) -> Result<Value, Error> {
    let rules: Vec<Value> = store::trust::rules(h.tx())?
        .iter()
        .map(rule_value)
        .collect();
    Ok(json!({ "rules": rules }))
}

/// The rule named `name` (`get`).
///
/// # Errors
///
/// `not_found`.
pub fn get(h: &mut dyn RulesHost, _human: &Human<'_>, name: &str) -> Result<Value, Error> {
    existing(h.tx(), name)
}

/// A change as the human previews it, and commits it (`_Plan`). Its
/// `Debug` shows what it does to which rule, never the rule: a rule names
/// its anchors (pinned keys and their labels, domains, introducers).
#[derive(Clone, PartialEq)]
pub struct Plan {
    /// `create`, `change` or `enable`.
    pub action: &'static str,
    /// The rule's name.
    pub name: String,
    /// The rule as it is, for a change or an enable.
    pub before: Option<Value>,
    /// The rule as it would be.
    pub after: Value,
    /// Whether it could let in anything the rule as it is couldn't.
    pub widening: bool,
    /// Other rules' connections the change moves to the `pinned` rule
    /// (ADR-007 Decision 4).
    pub moves: Vec<Value>,
    /// What the human is shown: `before`, `after` and `moves` with their
    /// keys in the Python's order (a new rule's caps in the order the body
    /// gave them). The hash reads the plan's content, never these bytes.
    pub shown: Shown,
}

crate::redact::redacting_debug!(Plan {
    shown: [action, name, widening],
    hidden: [before, after, moves, shown],
});

/// A plan's rules and moves in the Python's key order. Its `Debug` shows
/// none of them: a rule names its anchors (pinned keys and their labels,
/// domains, introducers).
#[derive(Clone, PartialEq)]
pub struct Shown {
    /// The rule as it is.
    pub before: Option<Json>,
    /// The rule as it would be.
    pub after: Json,
    /// The moves.
    pub moves: Vec<Json>,
}

crate::redact::redacting_debug!(Shown {
    shown: [],
    hidden: [before, after, moves],
});

impl Plan {
    /// The hash the human commits the change with ([`trust::plan_hash`]).
    #[must_use]
    pub fn hash(&self) -> String {
        let before = self.before.as_ref().map(Json::from);
        let moves = Json::from(&Value::Array(self.moves.clone()));
        trust::plan_hash(
            self.action,
            &self.name,
            before.as_ref(),
            &Json::from(&self.after),
            &moves,
        )
    }
}

fn valid_name(name: &str) -> bool {
    (1..=32).contains(&name.len())
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

fn spec(rule: &Value) -> Result<&'static KindSpec, Error> {
    Ok(trust::spec_of(&rule["kind"])?)
}

fn plan(h: &mut dyn RulesHost, shown_body: &Json) -> Result<Plan, Error> {
    let body = &Value::from(shown_body);
    let Some(name) = body
        .get("name")
        .and_then(Value::as_str)
        .filter(|n| valid_name(n))
    else {
        return Err(bad("name must be 1 to 32 of a-z, 0-9 and -"));
    };
    let keys: BTreeSet<&str> = body
        .as_object()
        .into_iter()
        .flat_map(|o| o.keys().map(String::as_str))
        .collect();
    let unknown: Vec<&str> = keys
        .iter()
        .copied()
        .filter(|k| !RULE_FIELDS.contains(k) && !["action", "name", "hash"].contains(k))
        .collect();
    if !unknown.is_empty() {
        return Err(bad(format!("unknown field(s): {}", unknown.join(", "))));
    }
    let mut plan = match body.get("action").and_then(Value::as_str) {
        Some("create") => plan_create(h.tx(), name, body, shown_body)?,
        Some("change") => plan_change(h.tx(), name, body, shown_body)?,
        Some("enable") => plan_enable(h.tx(), name, &keys)?,
        _ => return Err(bad("action must be create, change or enable")),
    };
    let after = &plan.after;
    if after["kind"] == INTRODUCTIONS.name && plan.action != "enable" {
        check_one_hop(h.tx(), &after["fields"]["from"])?;
    }
    if after["kind"] == PINNED.name && after["enabled"] == true && plan.widening {
        // Moves belong to a change that widens (a pin, an enable), which
        // needs the separate-OS-user mode anyway; a narrowing change moves
        // nothing and works in any mode.
        plan.shown.moves = moves(h, &plan.after)?;
        plan.moves = plan.shown.moves.iter().map(Value::from).collect();
    }
    let after = &plan.after;
    if after["caps"].get("restricted").is_some() && after["profile"] != "restricted" {
        return Err(bad(
            "caps.restricted applies to a rule with the restricted profile only",
        ));
    }
    trust::check_accept_agent(after)?;
    if plan.widening {
        require_active(h)?;
        check_restricted(h, after)?;
        check_open(h.tx(), after)?;
        check_daily_total(h.tx(), after)?;
    }
    Ok(plan)
}

/// Why a rule that widens is refused outside the separate-OS-user mode
/// (`RuleService.require_active`).
pub const NEEDS_ISOLATION: &str = "standing rules need the separate-OS-user mode with a config \
     file root owns (docs/isolation.md): here the agent can read the human token or switch the \
     mode on, so connections stay a person's, one at a time";

fn require_active(h: &dyn RulesHost) -> Result<(), Error> {
    if h.active() {
        return Ok(());
    }
    Err(conflict("needs_isolation", NEEDS_ISOLATION))
}

fn check_restricted(h: &dyn RulesHost, after: &Value) -> Result<(), Error> {
    if after["profile"] == "restricted" && !h.serves_restricted() {
        // Its content would have nowhere isolated to go (ADR-007 Decision 6).
        return Err(conflict(
            "no_restricted_endpoint",
            "no restricted endpoint is configured: set isolation.restricted_users \
             (docs/isolation.md)",
        ));
    }
    Ok(())
}

/// ADR-007 Decision 5: a rule can't list an identity whose only
/// connections were made by an introduction or an open door.
fn check_one_hop(tx: &dyn Tx, introducers: &Value) -> Result<(), Error> {
    for identity in introducers.as_array().into_iter().flatten() {
        let identity = identity.as_str().ok_or_else(|| unreadable("introducer"))?;
        let mut anchors: Vec<Option<String>> = Vec::new();
        for group in groups::all(tx)? {
            if group.status != "active"
                || !members::of(tx, &group.group_id)?
                    .iter()
                    .any(|m| m.identity == identity)
            {
                continue;
            }
            let auto = store::trust::autos(tx, &group.group_id)?.remove(identity);
            anchors.push(auto.filter(|a| a.ended_at.is_none()).map(|a| a.anchor));
        }
        let only_strangers = anchors
            .iter()
            .all(|a| a.as_deref().is_some_and(|a| NOT_INTRODUCERS.contains(&a)));
        if !anchors.is_empty() && only_strangers {
            let fingerprint = trust::identity_fingerprint(identity).unwrap_or_default();
            return Err(conflict(
                "one_hop",
                format!(
                    "{fingerprint} is connected only by an introduction or an open door, so \
                     it can't introduce: pin it first if you trust it"
                ),
            ));
        }
    }
    Ok(())
}

/// One open rule per listing, and none while the listing says a human
/// approves every connection.
fn check_open(tx: &dyn Tx, after: &Value) -> Result<(), Error> {
    if after["kind"] != OPEN.name {
        return Ok(());
    }
    let fields = &after["fields"];
    for rule in store::trust::rules(tx)? {
        let same = rule.kind == OPEN.name && Value::from(&rule.fields) == *fields;
        if same && after["name"] != rule.name.as_str() {
            return Err(conflict(
                "listing_has_open_rule",
                format!("{} already opens this listing's door", rule.name),
            ));
        }
    }
    // The clean fields: an open rule names its listing.
    let listing = |k: &str| fields[k].as_str().unwrap_or_default();
    if listings::get(tx, listing("directory"), listing("name"))?
        .is_some_and(|l| says_human_approves(&l.content))
    {
        return Err(conflict(
            "listing_says_human_approves",
            format!(
                "the listing says a human approves every connection, which an open rule would \
                 make false: publish it again with this sentence instead: {OPEN_DOOR_SENTENCE}"
            ),
        ));
    }
    Ok(())
}

fn new_per_day(caps: &Value) -> Result<i64, Error> {
    caps["new_per_day"]
        .as_i64()
        .ok_or_else(|| unreadable("rule caps"))
}

fn check_daily_total(tx: &dyn Tx, after: &Value) -> Result<(), Error> {
    let mut others = 0;
    for r in store::trust::rules(tx)? {
        if r.enabled && after["name"] != r.name.as_str() {
            others += new_per_day(&Value::from(&r.caps))?;
        }
    }
    if after["enabled"] == true && others + new_per_day(&after["caps"])? > DAILY_CONNECTIONS_CEILING
    {
        return Err(conflict(
            "over_ceiling",
            format!(
                "rules together may approve at most {DAILY_CONNECTIONS_CEILING} new connections \
                 a day; the others take {others}"
            ),
        ));
    }
    Ok(())
}

/// Whether the request that made a connection was carried out.
fn settled(h: &mut dyn RulesHost, c: &AutoConnection) -> Result<bool, Error> {
    if c.via == "join" {
        let approval = invites::approval(h.tx(), &c.request_id)?;
        return Ok(approval.is_some_and(|a| a.status == "approved"));
    }
    // A decided knock's row goes after a week; a connection still live then
    // was carried out.
    let status = h.knock_status(&c.request_id)?;
    Ok(status.is_none_or(|s| s == "approved"))
}

/// Another rule's live, settled connections whose identity `pinned`
/// covers, each with when it ends now and the lifetime it gets instead.
fn moves(h: &mut dyn RulesHost, pinned: &Value) -> Result<Vec<Json>, Error> {
    let mut moves = Vec::new();
    for c in store::trust::open_autos(h.tx())? {
        if c.rule == PINNED.name || c.ending.is_some() || !settled(h, &c)? {
            continue;
        }
        let request = Request {
            via: "knock".into(),
            identity: c.identity.clone(),
            ..Request::default()
        };
        // The plan's clean fields, so the check reads them.
        if trust::anchor(&PINNED, &pinned["fields"], &request)? != Anchor::Holds {
            continue;
        }
        let tier = groups::get(h.tx(), &c.group_id)?.is_some_and(|g| g.tier);
        let ends_before = Json::from(&json!(h.ends_at(&c)?));
        moves.push(Json::Object(vec![
            ("group_id".into(), Json::String(c.group_id.clone())),
            ("identity".into(), Json::String(c.identity.clone())),
            ("rule".into(), Json::String(c.rule.clone())),
            ("ends_before".into(), ends_before),
            (
                "lifetime_after_secs".into(),
                Json::from(&pinned["caps"]["lifetime_secs"]),
            ),
            // Pinning is the only way out of the restricted tier (ADR-007
            // Decision 6); a pinned rule with the restricted profile keeps
            // it there.
            (
                "reveals_group".into(),
                Json::Bool(tier && pinned["profile"] != "restricted"),
            ),
        ]));
    }
    let key = |m: &Json| {
        let text = |k: &str| match m.get(k) {
            Some(Json::String(s)) => s.clone(),
            _ => String::new(),
        };
        (text("group_id"), text("identity"))
    };
    moves.sort_by_key(key);
    Ok(moves)
}

fn or<'a>(body: &'a Value, key: &str, default: &'a Value) -> &'a Value {
    body.get(key).unwrap_or(default)
}

fn plan_create(tx: &dyn Tx, name: &str, body: &Value, shown: &Json) -> Result<Plan, Error> {
    let spec = spec(body)?;
    if SINGLETON_KINDS.contains(&spec.name) && name != spec.name {
        return Err(bad(format!(
            "a daemon has one {0} rule, named {0}",
            spec.name
        )));
    }
    if store::trust::rule(tx, name)?.is_some() {
        return Err(conflict("rule_exists", "a rule with this name exists"));
    }
    let d = spec.default_caps;
    // The kind's defaults in their order (`asdict(spec.default_caps)`); a
    // body's caps in the order it gave them.
    let default_caps = Json::Object(vec![
        ("new_per_hour".into(), Json::from(&json!(d.new_per_hour))),
        ("new_per_day".into(), Json::from(&json!(d.new_per_day))),
        ("open_at_once".into(), Json::from(&json!(d.open_at_once))),
        ("lifetime_secs".into(), Json::from(&json!(d.lifetime_secs))),
    ]);
    let caps = trust::caps(shown.get("caps").unwrap_or(&default_caps), spec)?;
    let purpose = trust::purpose(or(body, "purpose", &Value::Null))?;
    let fields = trust::fields(&Json::from(or(body, "fields", &json!({}))), spec)?;
    let mut after = Json::Object(vec![
        ("name".into(), Json::String(name.to_owned())),
        ("kind".into(), Json::String(spec.name.to_owned())),
        ("enabled".into(), Json::Bool(true)),
        ("caps".into(), caps),
        ("purpose".into(), Json::from(&json!(purpose))),
        ("fields".into(), fields),
    ]);
    let restricted = spec.name == OPEN.name || trust::accepts_agents(&Value::from(&after));
    let default_profile = json!(if restricted { "restricted" } else { "standard" });
    let profile = trust::profile(or(body, "profile", &default_profile), spec)?;
    put(&mut after, "profile", Json::from(&json!(profile)));
    Ok(Plan {
        action: "create",
        name: name.to_owned(),
        before: None,
        after: Value::from(&after),
        widening: true,
        moves: Vec::new(),
        shown: Shown {
            before: None,
            after,
            moves: Vec::new(),
        },
    })
}

fn plan_change(tx: &dyn Tx, name: &str, body: &Value, shown: &Json) -> Result<Plan, Error> {
    let before = existing_json(tx, name)?;
    if body.get("kind").is_some() {
        return Err(bad("a rule's kind can't change"));
    }
    let spec = spec(&Value::from(&before))?;
    let mut after = before.clone();
    if let Some(caps) = shown.get("caps") {
        put(&mut after, "caps", trust::caps(caps, spec)?);
    }
    if let Some(profile) = body.get("profile") {
        put(
            &mut after,
            "profile",
            Json::from(&json!(trust::profile(profile, spec)?)),
        );
    }
    if let Some(purpose) = body.get("purpose") {
        put(
            &mut after,
            "purpose",
            Json::from(&json!(trust::purpose(purpose)?)),
        );
    }
    if let Some(fields) = body.get("fields") {
        put(
            &mut after,
            "fields",
            trust::fields(&Json::from(fields), spec)?,
        );
    }
    let (before_value, after_value) = (Value::from(&before), Value::from(&after));
    // A disabled rule lets in nothing whatever it says, but enabling it later
    // must not be the only check on what it says now.
    let widening = trust::widens(&before_value, &after_value, spec);
    Ok(Plan {
        action: "change",
        name: name.to_owned(),
        before: Some(before_value),
        after: after_value,
        widening,
        moves: Vec::new(),
        shown: Shown {
            before: Some(before),
            after,
            moves: Vec::new(),
        },
    })
}

fn plan_enable(tx: &dyn Tx, name: &str, keys: &BTreeSet<&str>) -> Result<Plan, Error> {
    let before = existing_json(tx, name)?;
    if keys.iter().any(|k| !["action", "name", "hash"].contains(k)) {
        return Err(bad("enable takes only the rule's name"));
    }
    spec(&Value::from(&before))?;
    let mut after = before.clone();
    put(&mut after, "enabled", Json::Bool(true));
    Ok(Plan {
        action: "enable",
        name: name.to_owned(),
        before: Some(Value::from(&before)),
        after: Value::from(&after),
        widening: true,
        moves: Vec::new(),
        shown: Shown {
            before: Some(before),
            after,
            moves: Vec::new(),
        },
    })
}

/// What a change would do, and the hash that commits it (`preview`).
/// Changes nothing.
///
/// # Errors
///
/// [`Error::Refused`] for a change the human can't make.
pub fn preview(h: &mut dyn RulesHost, _human: &Human<'_>, body: &Json) -> Result<Json, Error> {
    let plan = plan(h, body)?;
    let notes = Json::from(&json!(trust::notes(&plan.after)));
    let hash = plan.hash();
    let Plan {
        action,
        name,
        widening,
        shown,
        ..
    } = plan;
    Ok(Json::Object(vec![
        ("action".into(), Json::String(action.to_owned())),
        ("name".into(), Json::String(name)),
        ("before".into(), shown.before.unwrap_or(Json::Null)),
        ("after".into(), shown.after),
        ("widens".into(), Json::Bool(widening)),
        ("moves".into(), Json::Array(shown.moves)),
        ("hash".into(), Json::String(hash)),
        ("notes".into(), notes),
    ]))
}

/// Make the change the human previewed (`commit`): the plan is made again,
/// and refused unless its hash is the one the body carries.
///
/// # Errors
///
/// [`Error::Refused`]: as [`preview`], `bad_request` without a hash, and
/// `stale_preview` when the rule or the change differs from what was
/// previewed. Nothing is written then.
pub fn commit(h: &mut dyn RulesHost, _human: &Human<'_>, body: &Json) -> Result<Json, Error> {
    let plan = plan(h, body)?;
    let Some(Json::String(shown)) = body.get("hash") else {
        return Err(bad("hash is required: preview the change first"));
    };
    if *shown != plan.hash() {
        return Err(conflict(
            "stale_preview",
            "the rule or the change differs: preview again",
        ));
    }
    let change = Change {
        action: plan.action,
        name: &plan.name,
        before: plan.before.as_ref(),
        after: Some(&plan.after),
        end_connections: false,
        withdraw: false,
        moves: &plan.moves,
    };
    record(h, &change)?;
    existing_json(h.tx(), &plan.name)
}

/// What [`disable`] did, and the listing the node withdraws next, if the
/// human asked. Its `Debug` shows the listing, never the rule.
#[derive(Clone, PartialEq)]
pub struct Disabled {
    /// The rule as it is now, as the routes answer it.
    pub rule: Json,
    /// An open rule's listing (directory, name) to withdraw, once the
    /// transaction commits, if it is this daemon's withdrawable listing.
    pub withdraw_listing: Option<(String, String)>,
}

crate::redact::redacting_debug!(Disabled {
    shown: [withdraw_listing],
    hidden: [rule],
});

/// How [`disable`] stops a rule.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[allow(
    clippy::struct_excessive_bools,
    reason = "the route's three independent options, as the Python takes them"
)]
pub struct DisableOptions {
    /// The kill switch: the rule's live connections end now.
    pub end_connections: bool,
    /// An open rule's listing is withdrawn too.
    pub withdraw_listing: bool,
    /// Its approvals not carried out yet end now.
    pub withdraw: bool,
}

/// Stop a rule (`disable`); it takes no preview, so stopping a rule
/// doesn't wait for anything.
///
/// # Errors
///
/// `not_found`, and `bad_request` for `withdraw_listing` on a rule that
/// isn't open.
pub fn disable(
    h: &mut dyn RulesHost,
    _human: &Human<'_>,
    name: &str,
    options: DisableOptions,
) -> Result<Disabled, Error> {
    let before = existing(h.tx(), name)?;
    if options.withdraw_listing && before["kind"] != OPEN.name {
        return Err(bad(
            "withdraw_listing takes an open rule: its listing is the one withdrawn",
        ));
    }
    let mut after = before.clone();
    after["enabled"] = Value::Bool(false);
    let change = Change {
        action: "disable",
        name,
        before: Some(&before),
        after: Some(&after),
        end_connections: options.end_connections,
        withdraw: options.withdraw,
        moves: &[],
    };
    record(h, &change)?;
    let listing = &before["fields"];
    let withdraw_listing = options.withdraw_listing.then(|| {
        let text = |k: &str| listing[k].as_str().unwrap_or_default().to_owned();
        (text("directory"), text("name"))
    });
    if let Some((directory, name)) = &withdraw_listing {
        // Stored with the rule's change: the listing worker finishes one that
        // is cut off. A listing that can't be read never keeps the rule on.
        let stored = listings::all(h.tx()).and_then(|all| {
            plan::withdrawable(&all)
                .filter(|row| row.directory == *directory && row.name == *name)
                .map_or(Ok(()), |row| plan::request_withdrawal(h.tx(), row))
        });
        if stored.is_err() {
            tracing::warn!("rule_disabled_withdrawal_not_stored");
        }
    }
    Ok(Disabled {
        rule: existing_json(h.tx(), name)?,
        withdraw_listing,
    })
}

/// Remove a rule (`remove`), ending the approvals it decided that aren't
/// carried out yet (`rule_removed`): a rule made again under its name can't
/// revive them.
///
/// # Errors
///
/// `not_found`.
pub fn remove(h: &mut dyn RulesHost, _human: &Human<'_>, name: &str) -> Result<Value, Error> {
    let before = existing(h.tx(), name)?;
    let change = Change {
        action: "remove",
        name,
        before: Some(&before),
        after: None,
        end_connections: false,
        withdraw: true,
        moves: &[],
    };
    record(h, &change)?;
    Ok(json!({ "name": name, "status": "removed" }))
}

struct Change<'a> {
    action: &'a str,
    name: &'a str,
    before: Option<&'a Value>,
    after: Option<&'a Value>,
    end_connections: bool,
    withdraw: bool,
    moves: &'a [Value],
}

fn row_of(rule: &Value, created_at: i64, changed_at: i64) -> RuleRow {
    // A rule the plan made, so every one of these is text.
    let text = |k: &str| rule[k].as_str().unwrap_or_default().to_owned();
    RuleRow {
        name: text("name"),
        kind: text("kind"),
        enabled: rule["enabled"] == true,
        created_at,
        changed_at,
        caps: Json::from(&rule["caps"]),
        profile: text("profile"),
        purpose: rule["purpose"].as_str().map(str::to_owned),
        fields: Json::from(&rule["fields"]),
    }
}

fn rule_hash(rule: Option<&Value>) -> Option<String> {
    trust::rule_hash(rule.map(Json::from).as_ref())
}

/// `_record`: the change, its moves and what it ends, the event and the
/// audit row, in the route's transaction.
fn record(h: &mut dyn RulesHost, change: &Change<'_>) -> Result<(), Error> {
    // All of the change's writes, or none: the caller's transaction may go
    // on to commit after a failure here.
    crate::store::lent_savepoint(h, |h| h.tx(), |h| record_writes(h, change))?;
    // A lowered lifetime may end a connection sooner than the timer expects.
    h.wake_knocks();
    Ok(())
}

/// [`record`]'s writes: the rule, its moves, what it ends, the event and the
/// audit row.
fn record_writes(h: &mut dyn RulesHost, change: &Change<'_>) -> Result<(), Error> {
    let now = h.now();
    let name = change.name;
    if let Some(after) = change.after {
        // The stored rule's time (an integer column), else now.
        let created = change
            .before
            .and_then(|b| b["created_at"].as_i64())
            .unwrap_or(now);
        store::trust::put_rule(h.tx(), &row_of(after, created, now))?;
        let hash = rule_hash(Some(after)).unwrap_or_default();
        // Saturating: a lifetime near the top of an i64 never wraps round.
        let expires_at = trust::lifetime(Some(after))
            .map_err(|e| unreadable(&e))?
            .map(|l| now.saturating_add(l));
        for m in change.moves {
            let (group, identity) = (
                m["group_id"].as_str().unwrap_or_default(),
                m["identity"].as_str().unwrap_or_default(),
            );
            // The pinned rule's anchor and lifetime, from now; its trust
            // state and its approval time stay as they are.
            store::trust::move_auto(
                h.tx(),
                group,
                identity,
                name,
                PINNED.anchor,
                &hash,
                expires_at,
                now,
            )?;
            if m["reveals_group"] == true && after["profile"] != "restricted" {
                h.tx().execute(
                    "UPDATE groups SET tier = ? WHERE group_id = ?",
                    &[SqlValue::Integer(0), SqlValue::Text(group.into())],
                )?;
            }
        }
    } else {
        store::trust::delete_rule(h.tx(), name)?;
        store::trust::delete_uses(h.tx(), name)?;
    }
    if let Some(before) = change.before {
        void_unlisted(h.tx(), before)?;
    }
    if change.withdraw {
        // First, so that what it ends isn't ended again below.
        let reason = if change.after.is_none() {
            "rule_removed"
        } else {
            "rule_disabled"
        };
        withdraw_in_flight(h, name, reason)?;
    }
    if change.end_connections {
        for c in store::trust::open_autos(h.tx())? {
            if c.rule == name {
                h.end_now(&c, "rule_disabled")?;
            }
        }
        store::membership::end_marked(h.tx(), "rule_disabled", &|c| c.rule == name)?;
    }
    let (before_hash, after_hash) = (rule_hash(change.before), rule_hash(change.after));
    let opt = |h: &Option<String>| h.clone().map_or(Json::Null, Json::String);
    h.emit(
        "rule_changed",
        Json::Object(vec![
            ("rule".into(), Json::String(name.into())),
            ("action".into(), Json::String(change.action.into())),
            ("before_hash".into(), opt(&before_hash)),
            ("after_hash".into(), opt(&after_hash)),
        ]),
    )?;
    // Class `security`: only the human's own rule changes trim these rows.
    let dash = |h: &Option<String>| h.clone().unwrap_or_else(|| "-".into());
    h.audit(
        "rule_changed",
        &format!(
            "{} {} {}",
            change.action,
            dash(&before_hash),
            dash(&after_hash)
        ),
    )?;
    Ok(())
}

/// Void the unused introductions of each introducer that the rule listed and
/// no enabled rule lists any more (SPEC §6.6).
fn void_unlisted(tx: &mut dyn Tx, before: &Value) -> Result<(), StorageError> {
    if before["kind"] != INTRODUCTIONS.name {
        return Ok(());
    }
    let listed = store::trust::rules(tx)?
        .iter()
        .filter(|r| r.enabled && r.kind == INTRODUCTIONS.name)
        .flat_map(|r| introducers(&Value::from(&r.fields)))
        .collect::<Vec<_>>();
    for introducer in introducers(&before["fields"]) {
        if !listed.contains(&introducer) {
            let which = store::introductions::Void {
                introducer: Some(&introducer),
                ..Default::default()
            };
            store::introductions::void(tx, which)?;
        }
    }
    Ok(())
}

/// Whom an introductions rule's fields list.
fn introducers(fields: &Value) -> Vec<String> {
    let from = fields["from"].as_array().into_iter().flatten();
    from.filter_map(|i| i.as_str().map(str::to_owned)).collect()
}

/// End the rule's approvals not carried out yet (ADR-007 Decision 8): a
/// knock whose Add isn't built fails, one whose Add is built is marked
/// withdrawn (the check once the relay takes it removes the knocker), and
/// a join's pending approval is withdrawn.
fn withdraw_in_flight(h: &mut dyn RulesHost, name: &str, reason: &str) -> Result<(), Error> {
    for (request_id, rule) in h.knocks_in_flight()? {
        if rule != name {
            continue;
        }
        if outbox::knock_add_built(h.tx(), &request_id)? {
            h.withdraw_knock_approval(&request_id, reason)?;
        } else {
            h.knock_failed(&request_id, reason)?;
        }
    }
    for c in store::trust::open_autos(h.tx())? {
        if c.rule != name || c.via != "join" {
            continue;
        }
        let approval = invites::approval(h.tx(), &c.request_id)?;
        if approval.is_some_and(|a| a.status == "pending" || a.status == "approving") {
            h.withdraw_join(&c.group_id, &c.identity, &c.request_id)?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A plan's rules and moves stay out of `Debug`: a rule names its
    /// anchors.
    #[test]
    fn a_plans_shown_rules_stay_out_of_debug() {
        let rule = Json::Object(vec![(
            "label".into(),
            Json::String("a label of the human's".into()),
        )]);
        let shown = Shown {
            before: Some(rule.clone()),
            after: rule.clone(),
            moves: vec![rule],
        };
        let printed = format!("{shown:?}");
        assert!(!printed.contains("label"), "{printed}");
        assert!(printed.contains("[redacted]"), "{printed}");
    }

    /// A plan's `Debug` shows what it does to which rule, and a disabled
    /// rule's the listing it withdraws; neither shows the rule.
    #[test]
    fn a_plan_and_a_disabled_rule_show_no_rule_in_debug() {
        let rule = serde_json::json!({"label": "a label of the human's"});
        let json = Json::from(&rule);
        let plan = Plan {
            action: "change",
            name: "friends".into(),
            before: Some(rule.clone()),
            after: rule.clone(),
            widening: true,
            moves: vec![rule],
            shown: Shown {
                before: Some(json.clone()),
                after: json.clone(),
                moves: vec![json.clone()],
            },
        };
        let printed = format!("{plan:?}");
        assert!(!printed.contains("label"), "{printed}");
        assert!(
            printed.contains("friends") && printed.contains("change"),
            "{printed}"
        );
        let disabled = Disabled {
            rule: json,
            withdraw_listing: Some(("https://directory.example.org".into(), "a listing".into())),
        };
        let printed = format!("{disabled:?}");
        assert!(!printed.contains("label"), "{printed}");
        assert!(printed.contains("a listing"), "{printed}");
    }
}
