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

// -- changing roles and the policy (GroupService) ---------------------------------

/// Why a group operation didn't go ahead: the caller's answer
/// (`DaemonError`), or a failure of the store's or the core's.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum GroupError {
    /// Refused, with its code and message.
    Refused(ApiError),
    /// A failure to report as it is.
    Failed(String),
}

impl From<ApiError> for GroupError {
    fn from(e: ApiError) -> Self {
        GroupError::Refused(e)
    }
}

/// The core's refusal of a policy change: its error kind and message.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CoreRefusal {
    /// The core's error kind (`AgentConnectError.kind`).
    pub kind: String,
    /// Its message.
    pub message: String,
}

/// What the policy operations ask of the rest of the runtime.
pub trait PolicyHost {
    /// This identity.
    fn me(&self) -> &str;

    /// The group, as stored.
    ///
    /// # Errors
    ///
    /// The store's.
    fn group(&self, group_id: &str) -> Result<Option<crate::store::GroupRow>, GroupError>;

    /// The policy in force in the core's group state.
    ///
    /// # Errors
    ///
    /// The core's.
    fn policy(&self, group_id: &str) -> Result<Json, GroupError>;

    /// The identities in the core's group state.
    ///
    /// # Errors
    ///
    /// The core's.
    fn identities(&self, group_id: &str) -> Result<Vec<String>, GroupError>;

    /// The core's dry run of a change to `policy` (canonical JSON), as it
    /// would be made now (`check_policy_change`).
    ///
    /// # Errors
    ///
    /// The core's refusal.
    fn check_policy_change(&self, group_id: &str, policy: &[u8]) -> Result<(), CoreRefusal>;

    /// The store's value at `key`, if any.
    ///
    /// # Errors
    ///
    /// The store's.
    fn kv(&self, key: &str) -> Result<Option<String>, GroupError>;

    /// The group's members, as stored.
    ///
    /// # Errors
    ///
    /// The store's.
    fn members(&self, group_id: &str) -> Result<Vec<crate::store::MemberRow>, GroupError>;

    /// Queue a commit row with `payload` (`_enqueue("commit", ...)`).
    ///
    /// # Errors
    ///
    /// The store's.
    fn enqueue_commit(&self, group_id: &str, payload: &Json) -> Result<(), GroupError>;
}

fn active_group<H: PolicyHost + ?Sized>(
    host: &H,
    group_id: &str,
) -> Result<crate::store::GroupRow, GroupError> {
    host.group(group_id)?
        .filter(|g| g.status == "active")
        .ok_or_else(|| refused("not_found", "no such active group").into())
}

fn canonical(value: &Json) -> Vec<u8> {
    crate::send::canonical(value)
}

/// A new group's policy (`initial_policy`): the SPEC 9.1 defaults, with
/// this identity as the owner (`defaults`, the core's
/// `default_group_policy`), and the changes `fields` ask for. A new group
/// never starts with `succession`: its owner turns it on with a commit,
/// which starts a round (SPEC 9.1).
///
/// # Errors
///
/// `bad_request` for `succession` or a request [`policy_changes`] refuses.
pub fn initial_policy(defaults: &Json, fields: &Json) -> Result<Vec<u8>, ApiError> {
    if fields.get("succession").is_some() {
        return Err(refused(
            "bad_request",
            "turn succession on after the group is created (group policy)",
        ));
    }
    Ok(canonical(&merged(defaults, &policy_changes(fields)?)))
}

/// Queue the commit of a policy intent (`change_policy`, see
/// [`planned_policy`]): `committing`; or [`UNCHANGED`] when the policy
/// already says so. The core's dry run of the change, as it would be made
/// now, refuses one this instance may not make with `not_permitted` before
/// anything is queued.
///
/// # Errors
///
/// The refusal, or the store's or the core's failure.
pub fn change_policy<H: PolicyHost + ?Sized>(
    host: &H,
    group_id: &str,
    intent: &Json,
) -> Result<&'static str, GroupError> {
    let group = active_group(host, group_id)?;
    let current = host.policy(&group.group_id)?;
    let new = planned_policy(&current, intent, &host.identities(&group.group_id)?)?;
    if py_eq(&new, &current) {
        return Ok(UNCHANGED);
    }
    dry_run(host, &group.group_id, &new)?;
    host.enqueue_commit(
        &group.group_id,
        &Json::Object(vec![("intent".into(), intent.clone())]),
    )?;
    Ok("committing")
}

fn dry_run<H: PolicyHost + ?Sized>(
    host: &H,
    group_id: &str,
    policy: &Json,
) -> Result<(), GroupError> {
    let Err(err) = host.check_policy_change(group_id, &canonical(policy)) else {
        return Ok(());
    };
    match err.kind.as_str() {
        // An own commit is under way; the policy passed validation (checked
        // first). The core decides again when this one is built.
        "commit_pending" => Ok(()),
        "unauthorized" | "not_permitted" => Err(refused("not_permitted", err.message).into()),
        "malformed" | "unsupported_version" => Err(refused("bad_request", err.message).into()),
        _ => Err(GroupError::Failed(format!("{}: {}", err.kind, err.message))),
    }
}

/// The policy a policy intent's commit sets, against the policy in force
/// now (`build_policy_commit`), as canonical JSON for the core's
/// `set_policy`.
///
/// # Errors
///
/// [`UNCHANGED`] for a change the policy already has (nothing to tell),
/// [`planned_policy`]'s refusal, or the store's or the core's failure.
pub fn build_policy_commit<H: PolicyHost + ?Sized>(
    host: &H,
    group_id: &str,
    intent: &Json,
) -> Result<Vec<u8>, GroupError> {
    let current = host.policy(group_id)?;
    let mut present = host.identities(group_id)?;
    if is(intent.get("type"), "drop_roles") {
        // One that came back since it departed is new: it doesn't keep the
        // role (only a later grant gives it one again).
        let named: Vec<String> = match intent.get("identities") {
            Some(Json::Array(a)) => a.iter().map(py_str).collect(),
            _ => Vec::new(),
        };
        let back = returned(host, group_id, &named)?;
        present.retain(|p| !back.contains(p));
    }
    let new = planned_policy(&current, intent, &present)?;
    if py_eq(&new, &current) {
        return Err(refused(UNCHANGED, "the policy already says so").into());
    }
    Ok(canonical(&new))
}

/// Identities that held a role when a commit took their last instance,
/// each with the epoch that commit started (`_departed`, kv
/// `departed_roles/{group}`).
///
/// # Errors
///
/// The store's.
pub fn departed<H: PolicyHost + ?Sized>(
    host: &H,
    group_id: &str,
) -> Result<Vec<(String, i64)>, GroupError> {
    let raw = host
        .kv(&format!("departed_roles/{group_id}"))?
        .unwrap_or_default();
    let raw = if raw.is_empty() { "{}".to_owned() } else { raw };
    let parsed = crate::pyjson::loads(raw.as_bytes(), 64)
        .map_err(|e| GroupError::Failed(format!("{e:?}")))?;
    let Json::Object(m) = parsed else {
        return Ok(Vec::new());
    };
    m.into_iter()
        .map(|(k, v)| {
            py_int(&v)
                .map(|n| (k, n))
                .ok_or_else(|| GroupError::Failed("a departed role's epoch isn't a number".into()))
        })
        .collect()
}

/// Python's `int()` of a stored value, where it has one.
fn py_int(value: &Json) -> Option<i64> {
    match value {
        Json::Bool(b) => Some(i64::from(*b)),
        #[allow(clippy::cast_possible_truncation)] // int() truncates a float
        Json::Number(n) => n.as_i64().or_else(|| n.as_f64().map(|f| f.trunc() as i64)),
        Json::String(s) => s.trim().parse().ok(),
        _ => None,
    }
}

/// Python's `int()` of a stored instance's value, where it has one.
fn py_int_value(value: &serde_json::Value) -> Option<i64> {
    use serde_json::Value;
    match value {
        Value::Bool(b) => Some(i64::from(*b)),
        #[allow(clippy::cast_possible_truncation)] // int() truncates a float
        Value::Number(n) => n.as_i64().or_else(|| n.as_f64().map(|f| f.trunc() as i64)),
        Value::String(s) => s.trim().parse().ok(),
        _ => None,
    }
}

/// Those of `identities` recorded as departed whose every instance joined
/// after the departure: they came back (`_returned`).
///
/// # Errors
///
/// The store's.
pub fn returned<H: PolicyHost + ?Sized>(
    host: &H,
    group_id: &str,
    identities: &[String],
) -> Result<Vec<String>, GroupError> {
    let departed = departed(host, group_id)?;
    let mut out = Vec::new();
    for m in host.members(group_id)? {
        let Some(since) = departed
            .iter()
            .find(|(k, _)| *k == m.identity)
            .map(|(_, v)| *v)
        else {
            continue;
        };
        let after = |i: &serde_json::Value| {
            let joined = i.get("joined_epoch").map_or(Some(0), py_int_value);
            joined.is_some_and(|j| j > since)
        };
        if identities.contains(&m.identity)
            && !m.instances.is_empty()
            && m.instances.iter().all(after)
            && !out.contains(&m.identity)
        {
            out.push(m.identity.clone());
        }
    }
    Ok(out)
}

/// Make a member an admin or a plain member (`set_role`; the owner's role
/// changes with [`transfer_to`]). Only the owner may, which the core
/// checks.
///
/// # Errors
///
/// The refusal, or the store's or the core's failure.
pub fn set_role<H: PolicyHost + ?Sized>(
    host: &H,
    group_id: &str,
    identity: &str,
    role: &str,
) -> Result<&'static str, GroupError> {
    if !ROLES.contains(&role) {
        return Err(refused("bad_request", "role must be admin or member").into());
    }
    let gid = active_group(host, group_id)?.group_id;
    if !host.identities(&gid)?.iter().any(|i| i == identity) {
        return Err(refused("not_found", "no such member").into());
    }
    let current = host.policy(&gid)?;
    if is(current.get("owner"), identity) {
        return Err(refused(
            "bad_request",
            "that member is the owner: hand ownership over to change its role",
        )
        .into());
    }
    let grant = Json::Object(vec![
        ("type".into(), Json::String("role".into())),
        ("identity".into(), Json::String(identity.into())),
        ("role".into(), Json::String(role.into())),
    ]);
    if role == "admin"
        && departed(host, group_id)?.iter().any(|(k, _)| k == identity)
        && role_holders(&current).iter().any(|h| h == identity)
    {
        // It departed and came back, and the cleanup that drops its role
        // hasn't landed: answering "unchanged" would leave the role to that
        // cleanup. Drop the stale role, then grant it: every member reads
        // the second commit as a grant and forgets the departure.
        let admins: Vec<Json> = match current.get("admins") {
            Some(Json::Array(a)) => a
                .iter()
                .filter(|a| !matches!(a, Json::String(s) if s == identity))
                .cloned()
                .collect(),
            // `current.get("admins") or []`, iterated.
            Some(Json::String(s)) => s
                .chars()
                .map(|c| Json::String(c.into()))
                .filter(|c| !matches!(c, Json::String(s) if s == identity))
                .collect(),
            Some(Json::Object(o)) => o
                .iter()
                .filter(|(k, _)| k != identity)
                .map(|(k, _)| Json::String(k.clone()))
                .collect(),
            _ => Vec::new(),
        };
        let mut without = current.clone();
        set(&mut without, "admins", Json::Array(admins));
        dry_run(host, &gid, &without)?;
        let drop = Json::Object(vec![
            ("type".into(), Json::String("drop_roles".into())),
            (
                "identities".into(),
                Json::Array(vec![Json::String(identity.into())]),
            ),
        ]);
        host.enqueue_commit(group_id, &Json::Object(vec![("intent".into(), drop)]))?;
        host.enqueue_commit(group_id, &Json::Object(vec![("intent".into(), grant)]))?;
        return Ok("committing");
    }
    change_policy(host, group_id, &grant)
}

/// Hand ownership over to another member (SPEC 9.2, `transfer_to`); with
/// `keep_admin` this identity stays an admin.
///
/// # Errors
///
/// The refusal, or the store's or the core's failure.
pub fn transfer_to<H: PolicyHost + ?Sized>(
    host: &H,
    group_id: &str,
    identity: &str,
    keep_admin: bool,
) -> Result<&'static str, GroupError> {
    let gid = active_group(host, group_id)?.group_id;
    if !host.identities(&gid)?.iter().any(|i| i == identity) {
        return Err(refused("not_found", "no such member").into());
    }
    if is(host.policy(&gid)?.get("owner"), identity) {
        return Err(refused("bad_request", "that member is the owner already").into());
    }
    let intent = Json::Object(vec![
        ("type".into(), Json::String("owner".into())),
        ("identity".into(), Json::String(identity.into())),
        ("keep_admin".into(), Json::Bool(keep_admin)),
    ]);
    change_policy(host, group_id, &intent)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn json(text: &str) -> Json {
        crate::pyjson::loads(text.as_bytes(), 8).unwrap()
    }

    #[test]
    fn a_value_that_isnt_an_object_has_no_members_and_pops_nothing() {
        assert_eq!(members(&json("[1]")).len(), 0);
        let mut list = json("[1]");
        assert_eq!(pop(&mut list, "k"), None);
        assert_eq!(list, json("[1]"));
    }

    #[test]
    fn str_truth_and_int_are_pythons_for_scalars() {
        assert_eq!(py_str(&json("true")), "True");
        assert_eq!(py_str(&json("false")), "False");
        assert_eq!(py_str(&json("null")), "None");
        assert_eq!(py_str(&json("12")), "12");
        for (text, truth) in [
            ("[]", false),
            ("[0]", true),
            ("{}", false),
            (r#"{"a":0}"#, true),
            ("0", false),
            ("2.5", true),
        ] {
            assert_eq!(truthy(&json(text)), truth, "{text}");
        }
        for (text, int) in [
            ("true", Some(1)),
            ("3.9", Some(3)),
            (r#"" 7 ""#, Some(7)),
            (r#""x""#, None),
            ("[1]", None),
        ] {
            assert_eq!(py_int(&json(text)), int, "{text}");
        }
        for (v, int) in [
            (serde_json::json!(false), Some(0)),
            (serde_json::json!(-2.5), Some(-2)),
            (serde_json::json!("4"), Some(4)),
            (serde_json::json!([4]), None),
        ] {
            assert_eq!(py_int_value(&v), int, "{v}");
        }
    }

    struct Kv(Option<String>);

    impl PolicyHost for Kv {
        #[allow(clippy::unnecessary_literal_bound)] // the trait's signature
        fn me(&self) -> &str {
            "ac:v0:me"
        }
        fn group(&self, _: &str) -> Result<Option<crate::store::GroupRow>, GroupError> {
            unreachable!()
        }
        fn policy(&self, _: &str) -> Result<Json, GroupError> {
            unreachable!()
        }
        fn identities(&self, _: &str) -> Result<Vec<String>, GroupError> {
            unreachable!()
        }
        fn check_policy_change(&self, _: &str, _: &[u8]) -> Result<(), CoreRefusal> {
            unreachable!()
        }
        fn kv(&self, _: &str) -> Result<Option<String>, GroupError> {
            Ok(self.0.clone())
        }
        fn members(&self, _: &str) -> Result<Vec<crate::store::MemberRow>, GroupError> {
            unreachable!()
        }
        fn enqueue_commit(&self, _: &str, _: &Json) -> Result<(), GroupError> {
            unreachable!()
        }
    }

    #[test]
    fn a_departed_role_record_that_cant_be_read_is_none_or_a_failure() {
        assert_eq!(departed(&Kv(None), "g").unwrap(), []);
        assert_eq!(departed(&Kv(Some("[1]".into())), "g").unwrap(), []);
        assert_eq!(
            departed(&Kv(Some(r#"{"a": "3", "b": 2.0}"#.into())), "g").unwrap(),
            [("a".to_owned(), 3), ("b".to_owned(), 2)]
        );
        assert!(matches!(
            departed(&Kv(Some(r#"{"a": "x"}"#.into())), "g"),
            Err(GroupError::Failed(_))
        ));
        assert!(matches!(
            departed(&Kv(Some("{".into())), "g"),
            Err(GroupError::Failed(_))
        ));
    }
}
