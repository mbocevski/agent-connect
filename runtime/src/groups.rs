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
    /// A number as Python holds it: an int (exact), or a float.
    enum Num {
        Int(i128),
        Float(f64),
    }
    fn number(v: &Json) -> Option<Num> {
        match v {
            Json::Bool(b) => Some(Num::Int(i128::from(*b))),
            Json::Number(n) => n
                .as_i64()
                .map(|i| Num::Int(i128::from(i)))
                .or_else(|| n.as_u64().map(|u| Num::Int(i128::from(u))))
                .or_else(|| n.as_f64().map(Num::Float)),
            _ => None,
        }
    }
    /// Python's `int == float`: exact, never through a rounded float.
    fn int_is_float(i: i128, f: f64) -> bool {
        // 2^127, the first float past i128's range.
        const LIMIT: f64 = 170_141_183_460_469_231_731_687_303_715_884_105_728.0;
        #[allow(clippy::cast_possible_truncation)] // integral and in range
        let exact =
            f.is_finite() && f.fract() == 0.0 && (-LIMIT..LIMIT).contains(&f) && f as i128 == i;
        exact
    }
    match (a, b) {
        (Json::Array(x), Json::Array(y)) => {
            x.len() == y.len() && x.iter().zip(y).all(|(x, y)| py_eq(x, y))
        }
        (Json::Object(x), Json::Object(y)) => {
            x.len() == y.len() && x.iter().all(|(k, v)| b.get(k).is_some_and(|w| py_eq(v, w)))
        }
        _ => match (number(a), number(b)) {
            (Some(Num::Int(x)), Some(Num::Int(y))) => x == y,
            #[allow(clippy::float_cmp)] // Python's float == float
            (Some(Num::Float(x)), Some(Num::Float(y))) => x == y,
            (Some(Num::Int(i)), Some(Num::Float(f))) | (Some(Num::Float(f)), Some(Num::Int(i))) => {
                int_is_float(i, f)
            }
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
    let admins: Vec<String> = admin_list(current)?
        .iter()
        .filter_map(|v| match v {
            Json::String(s) => Some(s.clone()),
            _ => None,
        })
        .collect();
    let strings = |v: &[String]| Json::Array(v.iter().cloned().map(Json::String).collect());
    if (is(kind, "owner") || is(kind, "role"))
        && matches!(intent.get("identity"), None | Some(Json::Null))
    {
        // Malformed or foreign: refused, never planned for "None".
        return Err(refused("bad_intent", "a policy intent names no identity"));
    }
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
        let named = identities_of(intent)?;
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

/// A `drop_roles` intent's `identities`: none when absent or null; anything
/// but a list is refused (fails closed).
fn identities_of(intent: &Json) -> Result<Vec<String>, ApiError> {
    match intent.get("identities") {
        None | Some(Json::Null) => Ok(Vec::new()),
        Some(Json::Array(a)) => Ok(a.iter().map(py_str).collect()),
        Some(_) => Err(refused(
            "bad_intent",
            "a drop_roles intent's identities isn't a list",
        )),
    }
}

/// The policy's `admins`: none when absent or null; anything but a list is
/// refused, as a policy no writer makes (fails closed).
fn admin_list(policy: &Json) -> Result<&[Json], ApiError> {
    match policy.get("admins") {
        None | Some(Json::Null) => Ok(&[]),
        Some(Json::Array(a)) => Ok(a),
        Some(_) => Err(refused("bad_intent", "the policy's admins isn't a list")),
    }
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
        let named = identities_of(intent)?;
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
    departed_from(host.kv(&format!("departed_roles/{group_id}"))?)
}

/// The departed-role record as stored (`_departed`): `{identity: epoch}`
/// JSON, empty or anything but an object reading as none.
fn departed_from(raw: Option<String>) -> Result<Vec<(String, i64)>, GroupError> {
    let raw = raw
        .filter(|r| !r.is_empty())
        .unwrap_or_else(|| "{}".to_owned());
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

/// Whether every instance joined after the departure at `since` (Python's
/// `all()`, which stops at the first that didn't). An epoch that isn't a
/// number is an error, as Python's `int()` raises: never read as "not
/// back", which would keep a stale role.
fn came_back(instances: &[serde_json::Value], since: i64) -> Result<bool, GroupError> {
    for i in instances {
        let joined = i
            .get("joined_epoch")
            .map_or(Some(0), py_int_value)
            .ok_or_else(|| {
                GroupError::Failed("an instance's joined epoch isn't a number".into())
            })?;
        if joined <= since {
            return Ok(false);
        }
    }
    Ok(true)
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
        if !identities.contains(&m.identity) || m.instances.is_empty() {
            continue;
        }
        let back = came_back(&m.instances, since)?;
        if back && !out.contains(&m.identity) {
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
        let admins: Vec<Json> = admin_list(&current)?
            .iter()
            .filter(|a| !matches!(a, Json::String(s) if s == identity))
            .cloned()
            .collect();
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

// -- closing and revoking invites (GroupService) ----------------------------------

/// The relay's answers to an invite revocation that are worth trying again
/// later (`RELAY_RETRY`).
pub const RELAY_RETRY: [&str; 3] = ["relay_unreachable", "rate_limited", "internal"];

/// Why the relay didn't revoke an invite.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RevokeFailure {
    /// The relay answered with this error code (`RelayError.code`).
    Relay(String),
    /// Anything else, such as a dropped connection: the pass stops there,
    /// as the Python's exception does.
    Other(String),
}

/// The relay's answer to a revocation.
pub type Revoked<'a> = crate::send::BoxFuture<'a, Result<(), RevokeFailure>>;

/// When to try a refused revocation again (`Backoff`).
pub trait Delay {
    /// The next delay, in seconds.
    fn next(&mut self) -> f64;
    /// Start again from the shortest delay.
    fn reset(&mut self);
}

impl Delay for crate::backoff::Backoff {
    fn next(&mut self) -> f64 {
        self.next_delay()
    }

    fn reset(&mut self) {
        crate::backoff::Backoff::reset(self);
    }
}

/// What closing and revoking invites ask of the rest of the runtime.
pub trait InviteHost {
    /// The clock, in unix seconds.
    fn now(&self) -> i64;

    /// This runtime's invites in `status`, oldest first.
    ///
    /// # Errors
    ///
    /// The store's.
    fn invites(&self, status: &str) -> Result<Vec<crate::store::invites::InviteRow>, GroupError>;

    /// Set an invite's status.
    ///
    /// # Errors
    ///
    /// The store's.
    fn set_invite_status(&self, invite_id: &str, status: &str) -> Result<(), GroupError>;

    /// The group, as stored.
    ///
    /// # Errors
    ///
    /// The store's.
    fn group(&self, group_id: &str) -> Result<Option<crate::store::GroupRow>, GroupError>;

    /// Delete a secret whose invite ended, or keep its name to delete
    /// later (`_forget_secret`).
    ///
    /// # Errors
    ///
    /// The store's.
    fn forget_secret(&self, name: &str) -> Result<(), GroupError>;

    /// Forget an ended invite's join requests (`_forget_invite_requests`).
    ///
    /// # Errors
    ///
    /// The store's.
    fn forget_invite_requests(&self, invite_id: &str) -> Result<(), GroupError>;

    /// Forget an invite of a group that is gone, with its join requests
    /// ([`crate::store::membership::forget_ended_invite`]).
    ///
    /// # Errors
    ///
    /// The store's.
    fn forget_ended_invite(&self, invite_id: &str) -> Result<(), GroupError>;

    /// Whether the relay link is up.
    fn connected(&self) -> bool;

    /// Revoke an invite at the relay.
    fn revoke_invite<'a>(&'a self, invite_id: &'a str) -> Revoked<'a>;

    /// Wake the invite timer once the caller's transaction commits.
    fn wake(&self);
}

/// Close this instance's open invites for the group, because it may no
/// longer invite or is no longer in the group (`close_invites`). They are
/// `revoking` at once, so a join request for one is ignored, and the timer
/// revokes them at the relay ([`revoke_closed_invites`]). `keep_replica`
/// keeps the replica invites open: adding an instance of one's own identity
/// needs no `invite` permission (SPEC 9.2).
///
/// # Errors
///
/// The store's.
pub fn close_invites<H: InviteHost + ?Sized>(
    host: &H,
    group_id: &str,
    keep_replica: bool,
) -> Result<(), GroupError> {
    let ids: Vec<String> = host
        .invites("open")?
        .into_iter()
        .filter(|i| i.group_id == group_id && !(keep_replica && i.replica))
        .map(|i| i.invite_id)
        .collect();
    if ids.is_empty() {
        return Ok(());
    }
    for invite_id in &ids {
        host.set_invite_status(invite_id, "revoking")?;
    }
    host.wake();
    Ok(())
}

/// Drop the secrets of the invites [`close_invites`] closed and revoke them
/// at the relay (`revoke_closed_invites`). One the relay refused for now
/// (while connected) stays `revoking`: the answer is when to try again,
/// after `delay`. Offline, the reconnect wakes the timer. An invite of a
/// group this instance is no longer in goes once the relay revoked it, or
/// once it expired (the relay refuses it then anyway).
///
/// # Errors
///
/// The store's, or a revocation that failed other than with a relay code.
pub async fn revoke_closed_invites<H: InviteHost + ?Sized>(
    host: &H,
    delay: &mut dyn Delay,
) -> Result<Option<f64>, GroupError> {
    let mut retry = false;
    for invite in host.invites("revoking")? {
        let invite_id = invite.invite_id.as_str();
        host.forget_secret(&format!("invite/{invite_id}"))?;
        host.forget_invite_requests(invite_id)?;
        let gone = host
            .group(&invite.group_id)?
            .is_none_or(|g| g.status != "active");
        if gone && host.now() >= invite.expires_at {
            host.forget_ended_invite(invite_id)?;
            continue;
        }
        if !host.connected() {
            continue;
        }
        match host.revoke_invite(invite_id).await {
            Err(RevokeFailure::Relay(code)) if RELAY_RETRY.contains(&code.as_str()) => {
                retry = true;
                continue;
            }
            Err(RevokeFailure::Other(why)) => return Err(GroupError::Failed(why)),
            Ok(()) | Err(RevokeFailure::Relay(_)) => {}
        }
        host.set_invite_status(invite_id, "revoked")?;
        if gone {
            host.forget_ended_invite(invite_id)?;
        }
    }
    if !retry {
        delay.reset();
        return Ok(None);
    }
    // `float(now + delay)`: the timer's due time.
    #[allow(clippy::cast_precision_loss)] // unix seconds, well within f64
    Ok(Some(host.now() as f64 + delay.next()))
}

// -- the events of a merged commit ----------------------------------------------

/// One event to tell: its kind and data, in the order to tell them.
pub type GroupEvent = (&'static str, Json);

fn text_of(v: &Json, key: &str) -> String {
    py_str(v.get(key).unwrap_or(&Json::Null))
}

/// An instance as `(instance_id, mailbox_id)` (`_leaf_key`): a leaf that
/// repeats an instance id with another key is never taken for that
/// instance.
fn leaf_key(m: &Json) -> (String, String) {
    (
        text_of(m, "instance_id_hex"),
        m.get("mailbox_id").map_or_else(String::new, py_str),
    )
}

/// Each identity's instances, sorted (`_by_identity`), the identities in
/// order.
fn by_identity(members: &[Json]) -> Vec<(String, Vec<(String, String)>)> {
    let mut out: Vec<(String, Vec<(String, String)>)> = Vec::new();
    for m in members {
        let identity = text_of(m, "identity");
        match out.iter_mut().find(|(i, _)| *i == identity) {
            Some((_, keys)) => keys.push(leaf_key(m)),
            None => out.push((identity, vec![leaf_key(m)])),
        }
    }
    for (_, keys) in &mut out {
        keys.sort();
    }
    out.sort_by(|a, b| a.0.cmp(&b.0));
    out
}

fn list<'a>(v: &'a Json, key: &str) -> &'a [Json] {
    match v.get(key) {
        Some(Json::Array(a)) => a,
        _ => &[],
    }
}

fn object(members: Vec<(&str, Json)>) -> Json {
    Json::Object(
        members
            .into_iter()
            .map(|(k, v)| (k.to_owned(), v))
            .collect(),
    )
}

/// The membership events of a merged commit, from its summary and the
/// members after it (`Client.members`), in a stable order
/// (`membership_events`). An identity all of whose instances the commit
/// added joined (`member_joined`); a new instance of an identity already in
/// the group is `instance_joined`. An identity with no instance left is
/// `member_left` when every removed instance proposed its own leave
/// (`left`), else `member_removed`; one that keeps an instance gets
/// `instance_left` or `instance_removed` per instance.
#[must_use]
pub fn membership_events(summary: &Json, current: &[Json]) -> Vec<GroupEvent> {
    let by = Json::String(text_of(
        summary.get("committer").unwrap_or(&Json::Null),
        "identity",
    ));
    let after = by_identity(current);
    let after_of = |identity: &str| after.iter().find(|(i, _)| i == identity).map(|(_, k)| k);
    let left: Vec<(String, String)> = list(summary, "left").iter().map(leaf_key).collect();
    let mut out = Vec::new();
    for (identity, keys) in by_identity(list(summary, "added")) {
        if after_of(&identity).is_none_or(|have| have.iter().all(|k| keys.contains(k))) {
            let ids = keys.iter().map(|(i, _)| Json::String(i.clone())).collect();
            out.push((
                "member_joined",
                object(vec![
                    ("identity", Json::String(identity)),
                    ("instances", Json::Array(ids)),
                    ("by", by.clone()),
                ]),
            ));
            continue;
        }
        for (i, _) in keys {
            out.push((
                "instance_joined",
                object(vec![
                    ("identity", Json::String(identity.clone())),
                    ("instance_id", Json::String(i)),
                    ("by", by.clone()),
                ]),
            ));
        }
    }
    for (identity, keys) in by_identity(list(summary, "removed")) {
        if after_of(&identity).is_none() {
            let kind = if keys.iter().all(|k| left.contains(k)) {
                "member_left"
            } else {
                "member_removed"
            };
            out.push((
                kind,
                object(vec![
                    ("identity", Json::String(identity)),
                    ("by", by.clone()),
                ]),
            ));
            continue;
        }
        for k in keys {
            let kind = if left.contains(&k) {
                "instance_left"
            } else {
                "instance_removed"
            };
            out.push((
                kind,
                object(vec![
                    ("identity", Json::String(identity.clone())),
                    ("instance_id", Json::String(k.0)),
                    ("by", by.clone()),
                ]),
            ));
        }
    }
    out
}

/// `policy_changed` and one `role_changed` per identity whose role (owner,
/// admin, member) the commit changed, or that became or stopped being the
/// `floor_moderator`, from the policies in the summary (`policy_events`).
/// `current` is the policy the core holds now. A summary journalled before
/// the core reported the policies says `policy_changed` with neither: its
/// event carries the current policy, `previous_policy: null` and
/// `roles_known: false`, and no `role_changed` is made up for it.
///
/// # Errors
///
/// A policy in the summary that isn't JSON.
pub fn policy_events(summary: &Json, current: &Json) -> Result<Vec<GroupEvent>, GroupError> {
    let by = Json::String(text_of(
        summary.get("committer").unwrap_or(&Json::Null),
        "identity",
    ));
    let raw = |key: &str| match summary.get(key) {
        None | Some(Json::Null) => None,
        Some(v) => Some(v.clone()),
    };
    let (Some(previous_raw), Some(policy_raw)) = (raw("previous_policy"), raw("policy")) else {
        return Ok(vec![(
            "policy_changed",
            object(vec![
                ("policy", current.clone()),
                ("previous_policy", Json::Null),
                ("roles_known", Json::Bool(false)),
                ("by", by),
            ]),
        )]);
    };
    let parse = |v: &Json| {
        let Json::String(text) = v else {
            return Err(GroupError::Failed(
                "a policy in the summary isn't text".into(),
            ));
        };
        crate::pyjson::loads(text.as_bytes(), crate::limits::MAX_DEPTH)
            .map_err(|e| GroupError::Failed(format!("a policy in the summary: {e:?}")))
    };
    let (previous, policy) = (parse(&previous_raw)?, parse(&policy_raw)?);
    let mut out = vec![(
        "policy_changed",
        object(vec![
            ("policy", policy.clone()),
            ("previous_policy", previous.clone()),
            ("roles_known", Json::Bool(true)),
            ("by", by.clone()),
        ]),
    )];
    let mut named: Vec<String> = Vec::new();
    for p in [&previous, &policy] {
        let mut take = |v: Option<&Json>| {
            if let Some(Json::String(s)) = v {
                named.push(s.clone());
            }
        };
        take(p.get("owner"));
        if let Some(Json::Array(admins)) = p.get("admins") {
            for a in admins {
                take(Some(a));
            }
        }
        take(p.get("floor_moderator"));
    }
    named.sort();
    named.dedup();
    for identity in named {
        let (before, now) = (role_of(&previous, &identity), role_of(&policy, &identity));
        let was = is(previous.get("floor_moderator"), &identity);
        let moderator = is(policy.get("floor_moderator"), &identity);
        if before != now || was != moderator {
            out.push((
                "role_changed",
                object(vec![
                    ("identity", Json::String(identity)),
                    ("from", Json::String(before.into())),
                    ("to", Json::String(now.into())),
                    ("moderator_from", Json::Bool(was)),
                    ("moderator_to", Json::Bool(moderator)),
                    ("by", by.clone()),
                ]),
            ));
        }
    }
    Ok(out)
}

// -- member state (GroupService) -------------------------------------------------

/// What refreshing a group's members and following its policy ask of the
/// rest of the runtime, beyond [`PolicyHost`] and [`InviteHost`].
pub trait MemberHost: PolicyHost + InviteHost {
    /// This instance's mailbox id.
    fn mailbox(&self) -> &str;

    /// The group's epoch in the core.
    ///
    /// # Errors
    ///
    /// The core's.
    fn epoch(&self, group_id: &str) -> Result<i64, GroupError>;

    /// The group's leaves in the core (`Client.members`): `identity`,
    /// `instance_id_hex`, `mailbox_id`, `leaf_index`.
    ///
    /// # Errors
    ///
    /// The core's.
    fn leaves(&self, group_id: &str) -> Result<Vec<Json>, GroupError>;

    /// Replace the stored member set, `(identity, role, instances)` in
    /// order (`Store.set_members`): the identities that joined and that are
    /// gone, each sorted.
    ///
    /// # Errors
    ///
    /// The store's.
    fn set_members(
        &self,
        group_id: &str,
        members: &[(&str, &str, &Json)],
    ) -> Result<(Vec<String>, Vec<String>), GroupError>;

    /// Set the group's stored `policy` and `epoch`.
    ///
    /// # Errors
    ///
    /// The store's.
    fn update_group(&self, group_id: &str, fields: &[(&str, Json)]) -> Result<(), GroupError>;

    /// Set the store's value at `key`; empty deletes it in effect.
    ///
    /// # Errors
    ///
    /// The store's.
    fn kv_set(&self, key: &str, value: &str) -> Result<(), GroupError>;

    /// Delete the store's value at `key`.
    ///
    /// # Errors
    ///
    /// The store's.
    fn kv_delete(&self, key: &str) -> Result<(), GroupError>;

    /// The group entered `epoch` (`Freshness.entered_epoch`).
    ///
    /// # Errors
    ///
    /// The store's.
    fn freshness_entered_epoch(&self, group_id: &str, epoch: i64) -> Result<(), GroupError>;

    /// A rule's connection with `identity` ended for `why`
    /// (`Rules.connection_ended`): the events to tell.
    ///
    /// # Errors
    ///
    /// The store's.
    fn connection_ended(
        &self,
        group_id: &str,
        identity: &str,
        why: &str,
    ) -> Result<Vec<serde_json::Value>, GroupError>;

    /// `identity`'s pending introductions in the group are void
    /// (`Introductions.void_from`).
    ///
    /// # Errors
    ///
    /// The store's.
    fn void_introductions(&self, group_id: &str, identity: &str) -> Result<(), GroupError>;

    /// Tell `events` once the caller's transaction commits.
    fn notify_soon(&self, events: Vec<serde_json::Value>);

    /// The group's rule connections, by identity (`Store.auto_connections`):
    /// rows with `ended_at`, `anchor` and `ending`.
    ///
    /// # Errors
    ///
    /// The store's.
    fn auto_connections(&self, group_id: &str) -> Result<Vec<(String, Json)>, GroupError>;

    /// The outbox's rows.
    ///
    /// # Errors
    ///
    /// The store's.
    fn outbox(&self) -> Result<Vec<crate::store::outbox::OutboxRow>, GroupError>;

    /// Whether departed identities' roles are cleaned up
    /// (`groups_cleanup_departed_roles`).
    fn cleanup_departed_roles(&self) -> bool;
}

fn instance_text(v: &serde_json::Value, key: &str) -> String {
    match v.get(key) {
        Some(serde_json::Value::String(s)) => s.clone(),
        Some(other) => crate::pyjson::dumps(
            &crate::pyjson::loads(other.to_string().as_bytes(), 8).unwrap_or(Json::Null),
        ),
        None => String::new(),
    }
}

fn joined_epoch_of(v: &serde_json::Value) -> i64 {
    v.get("joined_epoch")
        .map_or(Some(0), py_int_value)
        .unwrap_or(0)
}

/// Re-read the group's members, roles, policy and epoch from the core
/// (`refresh`). The epoch each instance was first seen in is kept while it
/// stays, by id and mailbox, so a leaf repeating an id never inherits it.
///
/// # Errors
///
/// The store's or the core's.
pub fn refresh<H: MemberHost + ?Sized>(host: &H, group_id: &str) -> Result<(), GroupError> {
    let policy = host.policy(group_id)?;
    let epoch = host.epoch(group_id)?;
    let mut seen: Vec<((String, String), i64)> = Vec::new();
    for m in host.members(group_id)? {
        for i in &m.instances {
            let key = (
                instance_text(i, "instance_id"),
                instance_text(i, "mailbox_id"),
            );
            match seen.iter_mut().find(|(k, _)| *k == key) {
                Some(entry) => entry.1 = joined_epoch_of(i),
                None => seen.push((key, joined_epoch_of(i))),
            }
        }
    }
    let mut grouped: Vec<(String, Vec<Json>)> = Vec::new();
    for m in host.leaves(group_id)? {
        let key = leaf_key(&m);
        let joined = seen
            .iter()
            .find(|(k, _)| *k == key)
            .map_or(epoch, |(_, e)| *e);
        let instance = object(vec![
            (
                "instance_id",
                m.get("instance_id_hex").cloned().unwrap_or(Json::Null),
            ),
            (
                "mailbox_id",
                m.get("mailbox_id").cloned().unwrap_or(Json::Null),
            ),
            (
                "leaf_index",
                m.get("leaf_index").cloned().unwrap_or(Json::Null),
            ),
            ("joined_epoch", Json::Number(joined.into())),
        ]);
        let identity = text_of(&m, "identity");
        match grouped.iter_mut().find(|(i, _)| *i == identity) {
            Some((_, list)) => list.push(instance),
            None => grouped.push((identity, vec![instance])),
        }
    }
    let instances: Vec<(String, &'static str, Json)> = grouped
        .into_iter()
        .map(|(identity, list)| {
            let role = role_of(&policy, &identity);
            (identity, role, Json::Array(list))
        })
        .collect();
    let members: Vec<(&str, &str, &Json)> = instances
        .iter()
        .map(|(i, r, l)| (i.as_str(), *r, l))
        .collect();
    let (_joined, gone) = host.set_members(group_id, &members)?;
    let before = PolicyHost::group(host, group_id)?;
    host.update_group(
        group_id,
        &[("policy", policy), ("epoch", Json::Number(epoch.into()))],
    )?;
    if before.is_some_and(|b| b.epoch != epoch) {
        host.freshness_entered_epoch(group_id, epoch)?;
        host.kv_delete(&crate::commit::no_winner_key(group_id))?;
    }
    member_gone(host, group_id, &gone)
}

/// Members no longer in the group (`member_gone`): a connection a rule
/// made with one has ended, and the human hears why; its pending
/// introductions here are void.
///
/// # Errors
///
/// The store's.
pub fn member_gone<H: MemberHost + ?Sized>(
    host: &H,
    group_id: &str,
    identities: &[String],
) -> Result<(), GroupError> {
    let mut events = Vec::new();
    for identity in identities {
        events.extend(host.connection_ended(group_id, identity, "left")?);
        host.void_introductions(group_id, identity)?;
    }
    host.notify_soon(events);
    Ok(())
}

fn live_auto<H: MemberHost + ?Sized>(
    host: &H,
    group_id: &str,
) -> Result<Vec<(String, Json)>, GroupError> {
    Ok(host
        .auto_connections(group_id)?
        .into_iter()
        .filter(|(_, r)| matches!(r.get("ended_at"), None | Some(Json::Null)))
        .collect())
}

/// SPEC 10.1 (`trust_state`): a member a rule connected counts as not
/// verified.
///
/// # Errors
///
/// The store's.
pub fn trust_state<H: MemberHost + ?Sized>(host: &H, group_id: &str) -> Result<Json, GroupError> {
    let members = host.members(group_id)?;
    let others: Vec<_> = members.iter().filter(|m| m.identity != host.me()).collect();
    let verified = others.iter().filter(|m| m.verified).count();
    let auto = live_auto(host, group_id)?;
    let auto_members = others
        .iter()
        .filter(|m| !m.verified && auto.iter().any(|(i, _)| *i == m.identity))
        .count();
    let me = if !others.is_empty() && verified == others.len() {
        "verified"
    } else {
        "unverified"
    };
    Ok(object(vec![
        ("self", Json::String(me.into())),
        ("verified_members", Json::Number(verified.into())),
        ("auto_members", Json::Number(auto_members.into())),
        ("members", Json::Number(members.len().into())),
    ]))
}

fn own_leaf(leaves: &[Json], mailbox: &str) -> Option<i64> {
    leaves
        .iter()
        .find(|m| matches!(m.get("mailbox_id"), Some(Json::String(s)) if s == mailbox))
        .and_then(|m| m.get("leaf_index").and_then(py_int))
}

fn drop_queued<H: MemberHost + ?Sized>(host: &H, group_id: &str) -> Result<bool, GroupError> {
    Ok(host.outbox()?.iter().any(|r| {
        r.kind == "commit"
            && r.group_id.as_deref() == Some(group_id)
            && r.payload.get("env").is_none()
            && is(
                r.payload.get("intent").and_then(|i| i.get("type")),
                "drop_roles",
            )
    }))
}

/// Keep the departed-role record current (`_record_departures`): an
/// identity that held a role and lost its last instance in this commit is
/// recorded with the commit's epoch; one that holds no role any more, or
/// was granted one again in this commit, is forgotten.
///
/// # Errors
///
/// The store's, or a previous policy in the summary that isn't JSON.
pub fn record_departures<H: MemberHost + ?Sized>(
    host: &H,
    group_id: &str,
    summary: &Json,
    policy: &Json,
) -> Result<(), GroupError> {
    let roles = role_holders(policy);
    let present = host.identities(group_id)?;
    let removed: Vec<String> = list(summary, "removed")
        .iter()
        .map(|m| text_of(m, "identity"))
        .collect();
    let before = match summary.get("previous_policy") {
        Some(Json::String(text)) if !text.is_empty() => Some(
            crate::pyjson::loads(text.as_bytes(), crate::limits::MAX_DEPTH)
                .map_err(|e| GroupError::Failed(format!("{e:?}")))?,
        ),
        _ => None,
    };
    let granted: Vec<String> = before.as_ref().map_or_else(Vec::new, |b| {
        let had = role_holders(b);
        roles.iter().filter(|r| !had.contains(r)).cloned().collect()
    });
    let old = departed(host, group_id)?;
    let mut record: Vec<(String, i64)> = old
        .iter()
        .filter(|(k, _)| roles.contains(k) && !granted.contains(k))
        .cloned()
        .collect();
    let epoch = summary.get("epoch").and_then(py_int).unwrap_or_default();
    let mut newly: Vec<&String> = removed
        .iter()
        .filter(|i| !present.contains(i) && roles.contains(i))
        .collect();
    newly.sort();
    newly.dedup();
    for identity in newly {
        match record.iter_mut().find(|(k, _)| k == identity) {
            Some(entry) => entry.1 = epoch,
            None => record.push((identity.clone(), epoch)),
        }
    }
    // Read again, as the Python compares with a fresh `_departed`.
    let now = departed(host, group_id)?;
    let same = record.len() == now.len() && record.iter().all(|r| now.contains(r));
    if !same {
        let text = if record.is_empty() {
            String::new()
        } else {
            let obj = Json::Object(
                record
                    .into_iter()
                    .map(|(k, v)| (k, Json::Number(v.into())))
                    .collect(),
            );
            crate::pyjson::dumps_sorted(&obj)
        };
        host.kv_set(&format!("departed_roles/{group_id}"), &text)?;
    }
    Ok(())
}

/// Whether this instance is leaving the group (`leaving`).
///
/// # Errors
///
/// The store's.
pub fn leaving<H: PolicyHost + ?Sized>(host: &H, group_id: &str) -> Result<bool, GroupError> {
    Ok(host.kv(&format!("leaving/{group_id}"))?.as_deref() == Some("1"))
}

/// After a merged commit (`_follow_policy`): close this identity's open
/// invites for the group once the policy no longer lets it invite, and on
/// the owner's first instance queue a commit that drops identities the
/// commit removed from `admins` and `floor_moderator` (SPEC 9.2,
/// "Departed roles").
///
/// # Errors
///
/// The store's or the core's.
pub fn follow_policy<H: MemberHost + ?Sized>(
    host: &H,
    group_id: &str,
    summary: &Json,
) -> Result<(), GroupError> {
    let policy = host.policy(group_id)?;
    if !may_invite(&policy, host.me()) {
        close_invites(host, group_id, true)?;
    }
    let out_of_sync = PolicyHost::group(host, group_id)?.is_some_and(|g| g.out_of_sync);
    if !host.cleanup_departed_roles() || leaving(host, group_id)? || out_of_sync {
        return Ok(());
    }
    record_departures(host, group_id, summary, &policy)?;
    let leaves = host.leaves(group_id)?;
    let owner = policy.get("owner");
    let mut owner_leaves: Vec<i64> = leaves
        .iter()
        .filter(|m| m.get("identity") == owner && owner.is_some())
        .filter_map(|m| m.get("leaf_index").and_then(py_int))
        .collect();
    owner_leaves.sort_unstable();
    if owner_leaves.is_empty() || own_leaf(&leaves, host.mailbox()) != owner_leaves.first().copied()
    {
        return Ok(());
    }
    let present: Vec<String> = leaves.iter().map(|m| text_of(m, "identity")).collect();
    let departed_ids: Vec<String> = departed(host, group_id)?
        .into_iter()
        .map(|(k, _)| k)
        .collect();
    let mut gone: Vec<String> = departed_ids
        .iter()
        .filter(|d| !present.contains(d))
        .cloned()
        .collect();
    gone.extend(returned(host, group_id, &departed_ids)?);
    gone.sort();
    gone.dedup();
    if !gone.is_empty() && !drop_queued(host, group_id)? {
        let intent = object(vec![
            ("type", Json::String("drop_roles".into())),
            (
                "identities",
                Json::Array(gone.into_iter().map(Json::String).collect()),
            ),
        ]);
        host.enqueue_commit(group_id, &object(vec![("intent", intent)]))?;
    }
    Ok(())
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
        let mut text = json(r#""x""#);
        set(&mut text, "k", Json::Null);
        assert_eq!(text, json(r#""x""#));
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

    #[test]
    fn a_departed_role_record_that_cant_be_read_is_none_or_a_failure() {
        assert_eq!(departed_from(None).unwrap(), []);
        assert_eq!(departed_from(Some("[1]".into())).unwrap(), []);
        assert_eq!(
            departed_from(Some(r#"{"a": "3", "b": 2.0}"#.into())).unwrap(),
            [("a".to_owned(), 3), ("b".to_owned(), 2)]
        );
        assert!(matches!(
            departed_from(Some(r#"{"a": "x"}"#.into())),
            Err(GroupError::Failed(_))
        ));
        assert!(matches!(
            departed_from(Some("{".into())),
            Err(GroupError::Failed(_))
        ));
    }

    #[test]
    fn an_int_and_a_float_are_equal_only_exactly() {
        let eq = |a: &str, b: &str| py_eq(&json(a), &json(b));
        assert!(eq("3", "3.0"));
        assert!(eq("true", "1.0"));
        assert!(!eq("1", "1.5"));
        // Python: 2**53 + 1 != 2.0**53, though both round to the same float.
        assert!(!eq("9007199254740993", "9007199254740992.0"));
        assert!(eq("9007199254740992", "9007199254740992.0"));
        assert!(!eq("1", "1e300"));
        assert!(eq("2.5", "2.5"));
    }

    #[test]
    fn a_policy_intent_without_an_identity_is_refused() {
        let current = json(r#"{"owner": "ac:v0:o", "admins": []}"#);
        for intent in [
            r#"{"type": "owner"}"#,
            r#"{"type": "role", "role": "admin", "identity": null}"#,
        ] {
            let e = planned_policy(&current, &json(intent), &[]).unwrap_err();
            assert_eq!(e.code, "bad_intent", "{intent}");
        }
    }

    #[test]
    fn admins_that_arent_a_list_are_refused() {
        for admins in [r#""ab""#, r#"{"ac:v0:b": 1}"#, "5"] {
            let current = json(&format!(r#"{{"owner": "ac:v0:o", "admins": {admins}}}"#));
            for intent in [
                r#"{"type": "owner", "identity": "ac:v0:b"}"#,
                r#"{"type": "role", "identity": "ac:v0:b", "role": "member"}"#,
                r#"{"type": "drop_roles", "identities": ["ac:v0:b"]}"#,
            ] {
                let e = planned_policy(&current, &json(intent), &[]).unwrap_err();
                assert_eq!(e.code, "bad_intent", "{admins} {intent}");
            }
        }
        // Absent or null reads as none, as in Python.
        let none = json(r#"{"owner": "ac:v0:o", "admins": null}"#);
        let out = planned_policy(
            &none,
            &json(r#"{"type": "role", "identity": "ac:v0:b", "role": "member"}"#),
            &[],
        );
        assert!(out.is_ok());
    }

    #[test]
    fn drop_roles_identities_that_arent_a_list_are_refused() {
        let current = json(r#"{"owner": "ac:v0:o", "admins": ["ab", "a", "b"]}"#);
        let e = planned_policy(
            &current,
            &json(r#"{"type": "drop_roles", "identities": "ab"}"#),
            &[],
        )
        .unwrap_err();
        assert_eq!(e.code, "bad_intent");
        let none = planned_policy(
            &current,
            &json(r#"{"type": "drop_roles", "identities": null}"#),
            &[],
        );
        assert!(none.is_ok());
    }

    #[test]
    fn an_epoch_that_isnt_a_number_is_an_error_where_python_reads_it() {
        let v = |text: &str| serde_json::from_str::<Vec<serde_json::Value>>(text).unwrap();
        assert!(came_back(&v(r#"[{"joined_epoch": 5}, {"joined_epoch": "6"}]"#), 3).unwrap());
        assert!(!came_back(&v(r#"[{"joined_epoch": 5}, {}]"#), 3).unwrap());
        assert!(matches!(
            came_back(&v(r#"[{"joined_epoch": 5}, {"joined_epoch": "x"}]"#), 3),
            Err(GroupError::Failed(_))
        ));
        // Python's all() stops at the first that joined before: past it,
        // nothing is read.
        assert!(!came_back(&v(r#"[{"joined_epoch": 2}, {"joined_epoch": "x"}]"#), 3).unwrap());
    }
}
