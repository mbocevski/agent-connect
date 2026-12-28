//! Whether a standing rule approves a request, as
//! `agentconnect.runtime.evaluation` decides it (ADR-007 Decisions 1, 3 and
//! 7): the rules in their order, each kind's anchor, and the caps.
//!
//! The walk stops at the first rule whose anchor can't be proven
//! ([`Anchor::Unproven`]) or isn't checked yet ([`Anchor::Pending`]): a
//! later rule never approves what an earlier one couldn't vouch for. A rule
//! at a cap is passed over, and the next one tried. Every cap is a rolling
//! window over the stored uses, and the day's ceiling counts every rule's
//! uses, removed rules' included.

use serde_json::Value;

use crate::platform::{StorageError, Tx};
use crate::pyjson::Json;
use crate::store::{knockers, kv, trust as rules};
use crate::trust::{self, Anchor, DAILY_CONNECTIONS_CEILING, KIND_ORDER, Request};

/// kv key: until when a relay `quota_exceeded` holds every rule at a cap.
pub const RELAY_QUOTA_KEY: &str = "rules/relay_quota_until";
/// How long a relay `quota_exceeded` on an automatic approval holds them.
pub const RELAY_QUOTA_SECS: i64 = 3600;
/// An hour, in seconds.
pub const HOUR: i64 = 3600;
/// A day, in seconds.
pub const DAY: i64 = 86_400;

/// A rule approved the request: its name, the anchor the agent sees, and a
/// hash of the rule's content when it decided ([`still_approves`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Approval {
    /// The rule's name.
    pub rule: String,
    /// The anchor the agent is told the connection stands on.
    pub anchor: String,
    /// [`trust::rule_hash`] of the rule as it was.
    pub hash: String,
}

/// What the rules decided for one request (`Decision`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Decision {
    /// The rule that approves it, if one does.
    pub approval: Option<Approval>,
    /// A knock whose only matches were `open` rules at a cap: dropped, so a
    /// flood can't fill the human's queue.
    pub drop: bool,
    /// The rules that matched but were at a cap, and which cap.
    pub capped: Vec<(String, &'static str)>,
    /// A rule's check isn't done yet (an owner domain's fetch is due).
    pub pending: bool,
}

fn bad(what: &str) -> StorageError {
    StorageError::Corrupt(what.to_owned())
}

/// A rule as the Python store hands it out (`Store._rule`), for its hash.
fn row_json(r: &rules::RuleRow) -> Json {
    let text = |s: &str| Json::String(s.to_owned());
    Json::Object(vec![
        ("name".into(), text(&r.name)),
        ("kind".into(), text(&r.kind)),
        ("enabled".into(), Json::Bool(r.enabled)),
        ("created_at".into(), Json::Number(r.created_at.into())),
        ("changed_at".into(), Json::Number(r.changed_at.into())),
        ("caps".into(), r.caps.clone()),
        ("profile".into(), text(&r.profile)),
        (
            "purpose".into(),
            r.purpose.as_deref().map_or(Json::Null, text),
        ),
        ("fields".into(), r.fields.clone()),
    ])
}

/// `_order`: the kind's place in [`KIND_ORDER`] (an unknown kind last),
/// then the name.
fn order(r: &rules::RuleRow) -> (usize, String) {
    let rank = KIND_ORDER
        .iter()
        .position(|k| *k == r.kind)
        .unwrap_or(KIND_ORDER.len());
    (rank, r.name.clone())
}

/// A cap's value, as the Python's `int(caps[cap])` reads it.
fn cap(caps: &Value, name: &str) -> Result<i64, StorageError> {
    caps[name].as_i64().ok_or_else(|| bad("rule caps"))
}

/// `_cap_reached`: the first cap `rule` is at, or `None` with room.
fn cap_reached(
    tx: &dyn Tx,
    rule: &rules::RuleRow,
    now: i64,
) -> Result<Option<&'static str>, StorageError> {
    if let Some(held) = kv::get(tx, RELAY_QUOTA_KEY)? {
        let until: i64 = held.trim().parse().map_err(|_| bad("relay quota"))?;
        if now < until {
            return Ok(Some("relay_quota"));
        }
    }
    // Every rule's approvals in the day, removed rules' included: no rule
    // disabled, removed or made anew gets the ceiling back.
    if rules::all_uses_since(tx, now.saturating_sub(DAY))? >= DAILY_CONNECTIONS_CEILING {
        return Ok(Some("daily_ceiling"));
    }
    let caps = Value::from(&rule.caps);
    for (name, window) in [("new_per_hour", HOUR), ("new_per_day", DAY)] {
        if rules::uses_since(tx, &rule.name, now.saturating_sub(window))? >= cap(&caps, name)? {
            return Ok(Some(name));
        }
    }
    if rules::live_count(tx, &rule.name)? >= cap(&caps, "open_at_once")? {
        return Ok(Some("open_at_once"));
    }
    Ok(None)
}

/// What the rules decide for `request` at `now` (`decide`).
///
/// `active` is whether rules count in this runtime: without it nothing is
/// evaluated. A rule with the restricted profile counts only with a
/// restricted tier to connect into (`restricted`), and for a knock only. An
/// open rule connects one identity once a day at most; `fresh` draws the
/// open identities' MAC key the first time one is needed.
///
/// # Errors
///
/// [`StorageError`], also for a stored rule or quota the Python would fail
/// on (fields not of its kind's shape, caps or a quota it can't read): the
/// walk ends there and nothing is approved.
pub fn decide(
    tx: &mut dyn Tx,
    request: &Request,
    active: bool,
    now: i64,
    restricted: bool,
    fresh: &mut dyn FnMut() -> String,
) -> Result<Decision, StorageError> {
    // Whom the human blocks is theirs to approve, whatever a rule says.
    if !active || knockers::blocked(tx, &request.identity)? {
        return Ok(Decision::default());
    }
    let mut capped: Vec<(String, &'static str)> = Vec::new();
    // A rule other than `open` matched, whether or not it could approve:
    // the request then waits for the human, never dropped.
    let mut trusted = false;
    // The identity already has a connection a rule made in this group
    // (under any rule): another one there is the human's to approve.
    let connected = match &request.group_id {
        Some(group) => rules::open_auto(tx, group, &request.identity)?,
        None => false,
    };
    let mut all = rules::rules(tx)?;
    all.sort_by_key(order);
    for rule in &all {
        if !rule.enabled {
            continue;
        }
        if rule.profile == "restricted" && (!restricted || request.via != "knock") {
            continue;
        }
        let Some(spec) = trust::kind(&rule.kind) else {
            continue;
        };
        // A rule whose fields aren't its kind's shape (a hand-edited or
        // foreign row) ends the walk, as unreadable caps do: the Python
        // fails on it, and a rule after it must not approve what it might
        // have stopped. `anchor` refuses such fields.
        match trust::anchor(spec, &Value::from(&rule.fields), request)
            .map_err(|_| bad("rule fields"))?
        {
            Anchor::Unproven => {
                return Ok(Decision {
                    capped,
                    ..Decision::default()
                });
            }
            // The check runs first; then the rules decide again. No later
            // rule is tried meanwhile.
            Anchor::Pending => {
                return Ok(Decision {
                    capped,
                    pending: true,
                    ..Decision::default()
                });
            }
            Anchor::NotCovered => continue,
            Anchor::Holds => {}
        }
        trusted = trusted || rule.kind != trust::OPEN.name;
        if connected || rules::live(tx, &rule.name, &request.identity)? {
            continue;
        }
        let mut reached = cap_reached(tx, rule, now)?;
        if reached.is_none()
            && rule.kind == trust::OPEN.name
            && rules::open_identity_seen(
                tx,
                &rule.name,
                &request.identity,
                now.saturating_sub(DAY),
                fresh,
            )?
        {
            // One new connection per identity a day.
            reached = Some("per_identity");
        }
        if let Some(name) = reached {
            capped.push((rule.name.clone(), name));
            continue;
        }
        // Every kind has an anchor, so the Python's `spec.anchor or kind`
        // is always the anchor.
        let anchor = spec.anchor.to_owned();
        let hash = trust::rule_hash(Some(&row_json(rule))).unwrap_or_default();
        return Ok(Decision {
            approval: Some(Approval {
                rule: rule.name.clone(),
                anchor,
                hash,
            }),
            capped,
            ..Decision::default()
        });
    }
    let drop = !capped.is_empty() && !trusted && request.via == "knock";
    Ok(Decision {
        drop,
        capped,
        ..Decision::default()
    })
}

/// The rule that approves `request`, or `None` (`evaluate`, [`decide`]
/// without a restricted tier).
///
/// # Errors
///
/// As [`decide`].
pub fn evaluate(
    tx: &mut dyn Tx,
    request: &Request,
    active: bool,
    now: i64,
    fresh: &mut dyn FnMut() -> String,
) -> Result<Option<Approval>, StorageError> {
    Ok(decide(tx, request, active, now, false, fresh)?.approval)
}

/// Whether the rule behind an automatic approval still approves `request`
/// (`still_approves`): read again before the approval is carried out and
/// before the group is shown to the agent. The rule must be the one that
/// decided, unchanged (`digest`, its content hash then), and its anchor
/// must still hold. None approves an identity that the human blocked since.
///
/// # Errors
///
/// [`StorageError`].
pub fn still_approves(
    tx: &dyn Tx,
    request: &Request,
    rule: &str,
    digest: &str,
    active: bool,
    restricted: bool,
) -> Result<bool, StorageError> {
    let row = if active { rules::rule(tx, rule)? } else { None };
    let Some(row) = row else {
        return Ok(false);
    };
    if knockers::blocked(tx, &request.identity)? {
        return Ok(false);
    }
    if !row.enabled || trust::rule_hash(Some(&row_json(&row))).as_deref() != Some(digest) {
        return Ok(false);
    }
    if row.profile == "restricted" && (!restricted || request.via != "knock") {
        return Ok(false);
    }
    let Some(spec) = trust::kind(&row.kind) else {
        return Ok(false);
    };
    // Fields that aren't the kind's shape: an error, as the Python's.
    let anchor = trust::anchor(spec, &Value::from(&row.fields), request);
    Ok(anchor.map_err(|_| bad("rule fields"))? == Anchor::Holds)
}
