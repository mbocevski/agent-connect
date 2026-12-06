//! Group roles, policy commits and what follows a commit
//! (`agentconnect.runtime.groups`, ADR-011).
//!
//! This holds the policy's arithmetic: what a request's fields change
//! ([`policy_changes`]), the policy a commit's intent makes of the one in
//! force ([`planned_policy`]), and who may invite, remove or holds a role.
//! The core checks each change again when it builds the commit, and every
//! member's core checks it when the commit arrives (SPEC 9.2).

use crate::errors::{ApiError, status_for};
use crate::pyjson::Json;

/// The fields a policy change may set (`POLICY_FIELDS`), as a request
/// names them.
pub const POLICY_FIELDS: [&str; 10] = [
    "require_verified",
    "invite",
    "remove",
    "max_members",
    "floor",
    "floor_pinned",
    "floor_moderator",
    "max_agent_turns",
    "freshness",
    "succession",
];

/// What a role change sets (`ROLES`); the owner changes by transfer.
pub const ROLES: [&str; 2] = ["admin", "member"];

/// The answer to a policy change the policy already has (`UNCHANGED`).
pub const UNCHANGED: &str = "unchanged";

fn refused(code: &str, message: impl Into<String>) -> ApiError {
    ApiError::new(status_for(code), code, message)
}

fn members(value: &Json) -> &[(String, Json)] {
    match value {
        Json::Object(m) => m,
        _ => &[],
    }
}

/// Set `key` as a Python dict does: in its place if present, else last.
fn set(object: &mut Json, key: &str, value: Json) {
    if let Json::Object(m) = object {
        match m.iter_mut().find(|(k, _)| k == key) {
            Some(member) => member.1 = value,
            None => m.push((key.to_owned(), value)),
        }
    }
}

fn pop(object: &mut Json, key: &str) -> Option<Json> {
    let Json::Object(m) = object else {
        return None;
    };
    let i = m.iter().position(|(k, _)| k == key)?;
    Some(m.remove(i).1)
}

/// Python's `==` on two JSON values: objects compare without their order,
/// and `True == 1`, `1 == 1.0`.
#[must_use]
pub fn py_eq(a: &Json, b: &Json) -> bool {
    fn number(v: &Json) -> Option<f64> {
        match v {
            Json::Bool(b) => Some(f64::from(u8::from(*b))),
            #[allow(clippy::cast_precision_loss)] // as Python compares an int to a float
            Json::Number(n) => n
                .as_i64()
                .map(|i| i as f64)
                .or_else(|| n.as_u64().map(|u| u as f64))
                .or_else(|| n.as_f64()),
            _ => None,
        }
    }
    match (a, b) {
        (Json::Number(x), Json::Number(y)) if x.is_i64() && y.is_i64() => x == y,
        (Json::Array(x), Json::Array(y)) => {
            x.len() == y.len() && x.iter().zip(y).all(|(x, y)| py_eq(x, y))
        }
        (Json::Object(x), Json::Object(y)) => {
            x.len() == y.len() && x.iter().all(|(k, v)| b.get(k).is_some_and(|w| py_eq(v, w)))
        }
        _ => match (number(a), number(b)) {
            (Some(x), Some(y)) => x == y,
            _ => a == b,
        },
    }
}

/// The policy changes that the fields of a request ask for, as they sit in
/// the policy (`policy_changes`): `max_agent_turns` goes in `loop_guard`,
/// and setting `floor` pins it (SPEC 9.1: no switch to `mention` when a
/// third identity joins) unless the request says `floor_pinned` itself.
/// Values are the core's to check.
///
/// # Errors
///
/// `bad_request` for a field no policy change sets, or for no field.
pub fn policy_changes(fields: &Json) -> Result<Json, ApiError> {
    let fields = members(fields);
    let mut unknown: Vec<&str> = fields
        .iter()
        .map(|(k, _)| k.as_str())
        .filter(|k| !POLICY_FIELDS.contains(k))
        .collect();
    unknown.sort_unstable();
    unknown.dedup();
    if !unknown.is_empty() {
        return Err(refused(
            "bad_request",
            format!("unknown policy field(s): {}", unknown.join(", ")),
        ));
    }
    if fields.is_empty() {
        return Err(refused("bad_request", "nothing to change"));
    }
    let mut changes = Json::Object(fields.to_vec());
    if let Some(turns) = pop(&mut changes, "max_agent_turns") {
        set(
            &mut changes,
            "loop_guard",
            Json::Object(vec![("max_agent_turns".into(), turns)]),
        );
    }
    if changes.get("floor").is_some() && changes.get("floor_pinned").is_none() {
        set(&mut changes, "floor_pinned", Json::Bool(true));
    }
    Ok(changes)
}

/// `changes` over `current` (`_merged`). `freshness: null` turns it off:
/// the key goes, since a policy never holds `null` there (SPEC 9.1).
#[must_use]
pub fn merged(current: &Json, changes: &Json) -> Json {
    let mut out = Json::Object(members(current).to_vec());
    for (k, v) in members(changes) {
        set(&mut out, k, v.clone());
    }
    if out.get("freshness") == Some(&Json::Null) {
        pop(&mut out, "freshness");
    }
    out
}

fn admins_of(policy: &Json) -> Option<&[Json]> {
    match policy.get("admins") {
        Some(Json::Array(a)) => Some(a),
        _ => None,
    }
}

fn is(value: Option<&Json>, identity: &str) -> bool {
    matches!(value, Some(Json::String(s)) if s == identity)
}

fn listed(list: Option<&[Json]>, identity: &str) -> bool {
    list.is_some_and(|l| {
        l.iter()
            .any(|a| matches!(a, Json::String(s) if s == identity))
    })
}

/// Whether the policy lets `identity` add members (SPEC 9.2,
/// `may_invite`).
#[must_use]
pub fn may_invite(policy: &Json, identity: &str) -> bool {
    let invite = policy.get("invite");
    is(invite, "members")
        || is(policy.get("owner"), identity)
        || (is(invite, "admins") && listed(admins_of(policy), identity))
}

/// Whether the policy lets `identity` remove other members (SPEC 9.2,
/// `may_remove`): the owner, or an admin where `remove` is `admins`.
#[must_use]
pub fn may_remove(policy: &Json, identity: &str) -> bool {
    is(policy.get("owner"), identity)
        || (is(policy.get("remove"), "admins") && listed(admins_of(policy), identity))
}

/// The identities a policy gives a role below the owner's
/// (`_role_holders`), in no order.
#[must_use]
pub fn role_holders(policy: &Json) -> Vec<String> {
    let mut out: Vec<String> = admins_of(policy)
        .unwrap_or_default()
        .iter()
        .map(py_str)
        .collect();
    if let Some(Json::String(m)) = policy.get("floor_moderator") {
        out.push(m.clone());
    }
    out.sort();
    out.dedup();
    out
}

/// `identity`'s role in the policy (`role_of`): `owner`, `admin` or
/// `member`.
#[must_use]
pub fn role_of(policy: &Json, identity: &str) -> &'static str {
    if is(policy.get("owner"), identity) {
        "owner"
    } else if listed(admins_of(policy), identity) {
        "admin"
    } else {
        "member"
    }
}

/// Python's `str()` of a JSON value from a policy or an intent.
fn py_str(value: &Json) -> String {
    match value {
        Json::String(s) => s.clone(),
        Json::Null => "None".into(),
        Json::Bool(b) => if *b { "True" } else { "False" }.into(),
        other => crate::pyjson::dumps(other),
    }
}

/// The policy a policy intent makes of `current`, the policy in force when
/// its commit is built (`planned_policy`). `present` are the identities in
/// the group.
///
/// * `policy`: `changes` over the current fields. A row queued before
///   changes were deltas holds a whole `policy`: only its
///   `require_verified` is applied, the one field such a row could change.
/// * `owner`: `identity` becomes the owner and leaves `admins`; with
///   `keep_admin` the old owner becomes an admin.
/// * `role`: `identity` joins `admins` (`admin`) or leaves it (`member`).
/// * `drop_roles`: those of `identities` that are no longer in the group
///   leave `admins` and `floor_moderator`: it only narrows roles.
///
/// # Errors
///
/// A role change of the owner's (`bad_request`), an admin role for an
/// identity no longer present (`not_permitted`), or an unknown intent
/// (`bad_intent`).
#[allow(clippy::too_many_lines)] // one Python function, branch for branch
pub fn planned_policy(current: &Json, intent: &Json, present: &[String]) -> Result<Json, ApiError> {
    let kind = intent.get("type");
    if is(kind, "policy") {
        let mut changes = intent.get("changes").cloned();
        if changes.is_none()
            && let Some(legacy @ Json::Object(_)) = intent.get("policy")
            && let Some(rv) = legacy.get("require_verified")
        {
            // Queued before changes were deltas: the only change such a row
            // could hold is require_verified (the API took nothing else).
            // Never the rest of the policy it cached, such as the owner.
            changes = Some(Json::Object(vec![("require_verified".into(), rv.clone())]));
        }
        let changes = match changes {
            Some(c @ Json::Object(_)) => c,
            _ => Json::Object(Vec::new()),
        };
        let mut out = merged(current, &changes);
        if matches!(out.get("succession"), None | Some(Json::Null)) {
            // Off is written by leaving the field out (SPEC 9.1).
            pop(&mut out, "succession");
        }
        return Ok(out);
    }
    let admins: Vec<String> = match current.get("admins") {
        Some(Json::Array(a)) => a
            .iter()
            .filter_map(|v| match v {
                Json::String(s) => Some(s.clone()),
                _ => None,
            })
            .collect(),
        // `current.get("admins") or []`, iterated: a string by its
        // characters, an object by its keys, as Python does.
        Some(Json::String(s)) => s.chars().map(String::from).collect(),
        Some(Json::Object(o)) => o.iter().map(|(k, _)| k.clone()).collect(),
        _ => Vec::new(),
    };
    let strings = |v: &[String]| Json::Array(v.iter().cloned().map(Json::String).collect());
    let identity = || py_str(intent.get("identity").unwrap_or(&Json::Null));
    if is(kind, "owner") {
        let new_owner = identity();
        let old = current.get("owner");
        if is(old, &new_owner) {
            return Ok(current.clone());
        }
        let mut admins: Vec<String> = admins.into_iter().filter(|a| *a != new_owner).collect();
        let keep = intent.get("keep_admin").is_none_or(truthy);
        if keep
            && let Some(Json::String(old)) = old
            && !admins.contains(old)
        {
            admins.push(old.clone());
        }
        let mut out = current.clone();
        set(&mut out, "owner", Json::String(new_owner));
        set(&mut out, "admins", strings(&admins));
        return Ok(out);
    }
    if is(kind, "role") {
        let who = identity();
        if is(current.get("owner"), &who) {
            return Err(refused(
                "bad_request",
                "the owner's role changes only with a transfer",
            ));
        }
        let mut out = current.clone();
        if is(intent.get("role"), "admin") {
            if !present.contains(&who) {
                // It left after the change was asked for (SPEC 9.2: roles
                // name members); don't hand a role to an absent identity.
                return Err(refused(
                    "not_permitted",
                    "that identity is no longer a member",
                ));
            }
            let mut admins = admins;
            if !admins.contains(&who) {
                admins.push(who);
            }
            set(&mut out, "admins", strings(&admins));
            return Ok(out);
        }
        let admins: Vec<String> = admins.into_iter().filter(|a| *a != who).collect();
        set(&mut out, "admins", strings(&admins));
        return Ok(out);
    }
    if is(kind, "drop_roles") {
        let named: Vec<String> = match intent.get("identities") {
            Some(Json::Array(a)) => a.iter().map(py_str).collect(),
            _ => Vec::new(),
        };
        let gone: Vec<&String> = named.iter().filter(|i| !present.contains(i)).collect();
        let admins: Vec<String> = admins.into_iter().filter(|a| !gone.contains(&a)).collect();
        let mut out = current.clone();
        set(&mut out, "admins", strings(&admins));
        if let Some(Json::String(m)) = current.get("floor_moderator")
            && gone.contains(&m)
        {
            set(&mut out, "floor_moderator", Json::Null);
        }
        return Ok(out);
    }
    Err(refused(
        "bad_intent",
        format!(
            "unknown policy intent {}",
            py_str(kind.unwrap_or(&Json::Null))
        ),
    ))
}

/// Python's truthiness of a JSON value.
fn truthy(value: &Json) -> bool {
    match value {
        Json::Null => false,
        Json::Bool(b) => *b,
        Json::Number(n) => n.as_f64().is_some_and(|f| f != 0.0),
        Json::String(s) => !s.is_empty(),
        Json::Array(a) => !a.is_empty(),
        Json::Object(o) => !o.is_empty(),
    }
}
