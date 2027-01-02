//! Group roles, policy commits and what follows a commit
//! (`agentconnect.runtime.groups`, ADR-011).
//!
//! This holds the policy's arithmetic: what a request's fields change
//! ([`policy_changes`]), the policy a commit's intent makes of the one in
//! force ([`planned_policy`]), and who may invite, remove or holds a role.
//! The core checks each change again when it builds the commit, and every
//! member's core checks it when the commit arrives (SPEC 9.2).

use std::collections::BTreeSet;

use crate::errors::{ApiError, status_for};
use crate::pyjson::Json;
use crate::resync::lost::WayBack;
use crate::tokens::Human;

mod cadence;
pub mod proposal;
pub mod rejoin;
pub mod renewal;
pub mod roles;
pub use cadence::{
    Pace, UPDATE_AFTER_MESSAGES, UPDATE_AFTER_SECS, turn, update_due, update_threshold,
    weekly_update_due,
};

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

use crate::pyjson::truthy;

// -- changing roles and the policy (GroupService) ---------------------------------

/// Why a group operation didn't go ahead: the caller's answer
/// (`DaemonError`), or a failure of the store's or the core's.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum GroupError {
    /// Refused, with its code and message.
    Refused(ApiError),
    /// A failure to report as it is.
    Failed(String),
    /// A stored row that isn't the Python store's shape
    /// ([`crate::platform::StorageError::Corrupt`]): what reads it fails
    /// alone, never retried as a passing failure.
    Corrupt(String),
    /// The keystore can't be read now: locked or unavailable, an OS
    /// keyring nobody unlocked yet (`_waits_unbounded`). Waiting loses
    /// nothing and the human unlocking it fixes it, so what needs it waits,
    /// uncounted, for as long as that takes.
    Locked,
}

impl From<crate::platform::StorageError> for GroupError {
    fn from(e: crate::platform::StorageError) -> Self {
        match e {
            crate::platform::StorageError::Corrupt(what) => GroupError::Corrupt(what),
            other => GroupError::Failed(other.to_string()),
        }
    }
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

    /// Whether this instance came back to the group, and it isn't confirmed yet
    /// that it is the real one (ADR-014).
    ///
    /// # Errors
    ///
    /// The store's.
    fn is_unconfirmed(&self, group_id: &str) -> Result<bool, GroupError>;

    /// How it stands with this instance's way back into the group that it lost
    /// track of (ADR-014).
    ///
    /// # Errors
    ///
    /// The store's.
    fn way_back(&self, group_id: &str) -> Result<WayBack, GroupError>;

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

    /// Whether each instance of `identity` in the group says that it runs in
    /// a browser (`ac_browser`, SPEC §3.2).
    ///
    /// # Errors
    ///
    /// The core's.
    fn only_in_browsers(&self, group_id: &str, identity: &str) -> Result<bool, GroupError>;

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

/// The active group, for a change that somebody asks for now.
fn changeable<H: PolicyHost + ?Sized>(
    host: &H,
    group_id: &str,
) -> Result<crate::store::GroupRow, GroupError> {
    let group = active_group(host, group_id)?;
    is_confirmed(host, &group)?;
    Ok(group)
}

/// The same, for one that is over once it fails. A removal isn't: whoever is to
/// be removed can't let this instance back in.
fn in_step<H: PolicyHost + ?Sized>(
    host: &H,
    group_id: &str,
) -> Result<crate::store::GroupRow, GroupError> {
    let group = active_group(host, group_id)?;
    if group.out_of_sync {
        return Err(lost_track(host, &group)?.into());
    }
    is_confirmed(host, &group)?;
    Ok(group)
}

/// Nothing is changed in a group that this instance came back to and that isn't
/// confirmed yet.
fn is_confirmed<H: PolicyHost + ?Sized>(
    host: &H,
    group: &crate::store::GroupRow,
) -> Result<(), GroupError> {
    if host.is_unconfirmed(&group.group_id)? {
        return Err(resync_unconfirmed().into());
    }
    Ok(())
}

/// The refusal of what an instance can't do that lost track of `group`.
fn lost_track<H: PolicyHost + ?Sized>(
    host: &H,
    group: &crate::store::GroupRow,
) -> Result<ApiError, GroupError> {
    let owner = group.policy["owner"] == host.me();
    let way = host.way_back(&group.group_id)?;
    let reason = group.out_of_sync_reason.as_deref();
    let text = crate::resync::lost::refusal(&group.group_id, reason, owner, &way);
    Ok(refused("out_of_sync", text))
}

/// Nobody but the owner's own instances may remove one of the owner's: the core
/// would refuse the commit. Whoever tries may want to help one that lost track.
fn owners_only<H: PolicyHost + ?Sized>(
    host: &H,
    group: &crate::store::GroupRow,
    identity: &str,
) -> Result<(), GroupError> {
    if group.policy["owner"] != identity || identity == host.me() {
        return Ok(());
    }
    let way = host.way_back(&group.group_id)?;
    Err(refused("not_permitted", owners_device(&group.group_id, &way)).into())
}

/// What to say of an owner's device that somebody else wants out of the group.
/// `way` is how it stands with this instance's own way back, by which it knows
/// whether there is one.
pub(crate) fn owners_device(group_id: &str, way: &WayBack) -> String {
    let only = "only the owner's own devices may remove a device of the group's owner";
    if *way == WayBack::Off {
        return only.to_owned();
    }
    format!(
        "{only}. If that device lost track of the group, it asks for a way back by itself, and \
         `agentconnect resync {group_id}` on it asks again"
    )
}

/// The refusal of a change to a group that isn't confirmed after a return: in a
/// false copy it would look done, and be done nowhere else.
pub(crate) fn resync_unconfirmed() -> ApiError {
    refused(
        "resync_unconfirmed",
        "this device came back to the group, and the group isn't confirmed yet",
    )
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
    let group = in_step(host, group_id)?;
    let current = host.policy(&group.group_id)?;
    let new = planned_policy(&current, intent, &host.identities(&group.group_id)?)?;
    if py_eq(&new, &current) {
        return Ok(UNCHANGED);
    }
    no_owner_in_a_browser(host, &group.group_id, intent)?;
    dry_run(host, &group.group_id, &new)?;
    host.enqueue_commit(
        &group.group_id,
        &Json::Object(vec![("intent".into(), intent.clone())]),
    )?;
    Ok("committing")
}

/// Why a member that is only in browsers isn't made the owner, and what to do
/// (ADR-011 §7).
pub(crate) fn owner_in_browser() -> ApiError {
    refused(
        "owner_in_browser",
        "that member is only in browsers, where nobody can do what an owner has to: change \
         the policy or hand the group on. Add an instance of it that isn't in a browser, or \
         choose another member",
    )
}

/// Refuses the intent of an ownership transfer to a member that is only in
/// browsers. Only the one who hands over asks this: every member takes the
/// commit all the same, or the group would split.
fn no_owner_in_a_browser<H: PolicyHost + ?Sized>(
    host: &H,
    group_id: &str,
    intent: &Json,
) -> Result<(), GroupError> {
    if let (true, Some(Json::String(new))) =
        (is(intent.get("type"), "owner"), intent.get("identity"))
        && host.only_in_browsers(group_id, new)?
    {
        return Err(owner_in_browser().into());
    }
    Ok(())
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
    let present = if is(intent.get("type"), "drop_roles") {
        // One that came back since it departed is new: it doesn't keep the
        // role (only a later grant gives it one again). Both are read from
        // the store: the core may have merged a commit the store hasn't
        // recorded yet, and would show one back that isn't known as returned.
        let named = identities_of(intent)?;
        let back = returned(host, group_id, &named)?;
        let members = host.members(group_id)?.into_iter().map(|m| m.identity);
        members.filter(|p| !back.contains(p)).collect()
    } else {
        host.identities(group_id)?
    };
    let new = planned_policy(&current, intent, &present)?;
    if py_eq(&new, &current) {
        return Err(refused(UNCHANGED, "the policy already says so").into());
    }
    // Asked again: its native instance may have left since it was queued.
    no_owner_in_a_browser(host, group_id, intent)?;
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
    // A record that can't be read is corrupt: whatever reads it fails, never
    // waits for a store that will answer the same.
    let parsed = crate::pyjson::loads(raw.as_bytes(), 64)
        .map_err(|_| GroupError::Corrupt("kv.departed_roles".into()))?;
    let Json::Object(m) = parsed else {
        return Ok(Vec::new());
    };
    m.into_iter()
        .map(|(k, v)| {
            py_int(&v)
                .map(|n| (k, n))
                .ok_or_else(|| GroupError::Corrupt("kv.departed_roles".into()))
        })
        .collect()
}

/// Python's `int()` of a stored value, where it has one.
pub(crate) fn py_int(value: &Json) -> Option<i64> {
    match value {
        Json::Bool(b) => Some(i64::from(*b)),
        #[allow(clippy::cast_possible_truncation)] // int() truncates a float
        Json::Number(n) => n.as_i64().or_else(|| n.as_f64().map(|f| f.trunc() as i64)),
        Json::String(s) => s.trim().parse().ok(),
        _ => None,
    }
}

/// Python's `int()` of a stored instance's value, where it has one.
pub(crate) fn py_int_value(value: &serde_json::Value) -> Option<i64> {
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

/// The most instance ids a removal names (`MAX_INSTANCES`, SPEC 8.3: the
/// group size).
pub const MAX_INSTANCES: usize = agentconnect_core::policy::MAX_GROUP_SIZE as usize;

/// Whether `id` is an instance id: exactly 16 lowercase hex characters.
/// The Python runtime's pattern also takes one with a trailing newline
/// (`$` matches before it); this doesn't, deliberately.
fn instance_id(id: &str) -> bool {
    id.len() == 16 && id.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// A member's removal as the local API asks for it (`ApiServer._remove`):
/// some of `identity`'s instances (`remove_instances`), or, with no
/// `instances`, every one of another member's (`remove_member`). The
/// member is looked up in the store first, whatever the group's state.
///
/// # Errors
///
/// `not_found` for a member the store doesn't hold (or this identity, for a
/// whole member), and the removal's own refusals.
pub fn remove<H: PolicyHost + ?Sized>(
    host: &H,
    group_id: &str,
    identity: &str,
    instances: Option<&[String]>,
    me: &str,
    mine: &str,
) -> Result<(), GroupError> {
    let member = host
        .members(group_id)?
        .iter()
        .any(|m| m.identity == identity);
    match instances {
        Some(ids) if member => remove_instances(host, group_id, identity, ids, (me, mine)),
        Some(_) => Err(refused("not_found", "no such member").into()),
        None if member && identity != me => remove_member(host, group_id, identity),
        None => Err(refused("not_found", "no such other member").into()),
    }
}

/// Queue the commit removing every instance of `identity` (`remove_member`,
/// SPEC 9.2): the core checks this instance's role when it is built.
///
/// # Errors
///
/// `not_found` for a group that isn't active, or the store's failure.
pub fn remove_member<H: PolicyHost + ?Sized>(
    host: &H,
    group_id: &str,
    identity: &str,
) -> Result<(), GroupError> {
    let group = changeable(host, group_id)?;
    owners_only(host, &group, identity)?;
    let intent = Json::Object(vec![
        ("type".into(), Json::from("remove")),
        ("identity".into(), Json::from(identity)),
    ]);
    host.enqueue_commit(
        &group.group_id,
        &Json::Object(vec![("intent".into(), intent)]),
    )
}

/// Queue the commit removing some of `identity`'s instances, such as a dead
/// replica (`remove_instances`, SPEC 9.2). One's own identity's other
/// instances need no permission; anyone else's need `remove`, which the
/// core checks. This instance (`mine`) can't remove itself: it leaves.
///
/// # Errors
///
/// `not_found` for a group that isn't active, a member that isn't one or
/// an instance it doesn't have; `bad_request` for ids that aren't 1 to
/// [`MAX_INSTANCES`] instance ids, or that name this instance; the store's
/// failure.
pub fn remove_instances<H: PolicyHost + ?Sized>(
    host: &H,
    group_id: &str,
    identity: &str,
    instance_ids: &[String],
    (me, mine): (&str, &str),
) -> Result<(), GroupError> {
    let group = changeable(host, group_id)?;
    owners_only(host, &group, identity)?;
    if instance_ids.is_empty()
        || instance_ids.len() > MAX_INSTANCES
        || !instance_ids.iter().all(|i| instance_id(i))
    {
        return Err(refused(
            "bad_request",
            format!("instances must list 1 to {MAX_INSTANCES} instance ids (16 hex characters)"),
        )
        .into());
    }
    let Some(member) = host
        .members(group_id)?
        .into_iter()
        .find(|m| m.identity == identity)
    else {
        return Err(refused("not_found", "no such member").into());
    };
    let known: BTreeSet<String> = member
        .instances
        .iter()
        .map(|i| crate::freshness::py_str(i.get("instance_id").unwrap_or(&serde_json::Value::Null)))
        .collect();
    if !instance_ids.iter().all(|i| known.contains(i)) {
        return Err(refused("not_found", "no such instance of this member").into());
    }
    // Another identity's instance may have the same id.
    if identity == me && instance_ids.iter().any(|i| i == mine) {
        return Err(refused(
            "bad_request",
            "this instance can't remove itself: leave instead",
        )
        .into());
    }
    let named: BTreeSet<&String> = instance_ids.iter().collect();
    let intent = Json::Object(vec![
        ("type".into(), Json::from("remove_instances")),
        ("identity".into(), Json::from(identity)),
        (
            "instances".into(),
            Json::Array(named.into_iter().map(|i| Json::from(i.as_str())).collect()),
        ),
    ]);
    host.enqueue_commit(
        &group.group_id,
        &Json::Object(vec![("intent".into(), intent)]),
    )
}

/// Make a member an admin or a plain member (`set_role`; the owner's role
/// changes with [`transfer_to`]). Only the owner may, which the core
/// checks. An identity that is gone but still holds a role can be made a
/// plain member, which takes that role; the Python runtime answers
/// `not_found`.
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
    let gid = in_step(host, group_id)?.group_id;
    let present = host.identities(&gid)?.iter().any(|i| i == identity);
    if !present && role != "member" {
        return Err(refused("not_found", "no such member").into());
    }
    let current = host.policy(&gid)?;
    if !present {
        if !role_holders(&current).iter().any(|h| h == identity) {
            return Err(refused("not_found", "no such member").into());
        }
        let drop = Json::Object(vec![
            ("type".into(), Json::String("drop_roles".into())),
            (
                "identities".into(),
                Json::Array(vec![Json::String(identity.into())]),
            ),
        ]);
        return change_policy(host, group_id, &drop);
    }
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
    let gid = in_step(host, group_id)?.group_id;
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

/// The relay's answers that say nothing about the invite, only that it
/// can't revoke it now (`RELAY_RETRY`): the caller isn't given them as an
/// error. The timer tries again after others too.
pub const RELAY_RETRY: [&str; 3] = ["relay_unreachable", "rate_limited", "internal"];

/// Why the relay didn't revoke an invite.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RevokeFailure {
    /// The relay answered with this error code (`RelayError.code`).
    Relay(crate::relay::RelayCode),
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

/// What closing invites asks of the rest of the runtime ([`close_invites`]).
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

    /// Wake the invite timer once the caller's transaction commits.
    fn wake(&self);
}

/// What revoking closed invites asks besides ([`revoke_closed_invites`]):
/// deleting their secrets, forgetting their join requests and revoking them
/// at the relay. Only the invite timer has it, outside any transaction:
/// a host that runs inside a commit's transaction has [`InviteHost`] only,
/// so nothing on a commit's path can revoke at the relay or delete a
/// secret.
pub trait InviteRevokeHost: InviteHost {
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

    /// Whether an invite is being registered in this run (`_registering`).
    fn registering(&self, invite_id: &str) -> bool;

    /// Revoke an invite at the relay.
    fn revoke_invite<'a>(&'a self, invite_id: &'a str) -> Revoked<'a>;
}

/// Close this instance's open invites for the group, those the relay still
/// registers included, because it may no longer invite or is no longer in
/// the group (`close_invites`). They are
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
    let mut invites = host.invites("open")?;
    invites.extend(host.invites("registering")?);
    let ids: Vec<String> = invites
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
/// at the relay (`revoke_closed_invites`). One the relay refused (while
/// connected) stays `revoking`, whatever the reason, unless the relay holds
/// no such invite: the answer is when to try again, after `delay`. So does
/// one the relay still registers. The tries
/// end when the invite does: it is `expired` then. Offline, the reconnect
/// wakes the timer. An invite of a group this instance is no longer in goes
/// once the relay revoked it, or once it expired (the relay refuses it then
/// anyway).
///
/// # Errors
///
/// The store's, or a revocation that failed other than with a relay code.
pub async fn revoke_closed_invites<H: InviteRevokeHost + ?Sized>(
    host: &H,
    delay: &mut (dyn Delay + Send),
) -> Result<Option<f64>, GroupError> {
    let mut retry = false;
    for invite in host.invites("revoking")? {
        let invite_id = invite.invite_id.as_str();
        host.forget_secret(&format!("invite/{invite_id}"))?;
        host.forget_invite_requests(invite_id)?;
        if host.registering(invite_id) {
            retry = true; // the relay may not have it yet: once that ended
            continue;
        }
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
            // The relay may still hold it.
            Err(RevokeFailure::Relay(code)) if code != "invite_not_open" => {
                if host.now() >= invite.expires_at {
                    host.set_invite_status(invite_id, "expired")?;
                } else {
                    tracing::info!(code = code.known(), "invite_revoke_retry");
                    retry = true;
                }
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

// -- sending to a group --------------------------------------------------------

/// The group to send to (`_refuse_if_ending`): an active one, unless, with
/// `held`, everyone it would reach is a connection that is ending, when
/// delivery has stopped both ways (ADR-007 Decision 8) and nothing is sent.
///
/// # Errors
///
/// `not_found`, `not_sent`, or the store's.
pub fn refuse_if_ending(
    tx: &dyn crate::platform::Tx,
    group_id: &str,
    held: bool,
) -> Result<crate::store::GroupRow, GroupError> {
    let failed = |e: crate::platform::StorageError| GroupError::Failed(e.to_string());
    let group = match crate::store::groups::get(tx, group_id).map_err(failed)? {
        Some(g) if g.status == "active" => g,
        _ => return Err(refused("not_found", "no such active group").into()),
    };
    if held
        && !crate::store::trust::ending(tx, group_id)
            .map_err(failed)?
            .is_empty()
    {
        // A member being removed would read it until its removal lands.
        return Err(refused("not_sent", "nothing can be sent to this group right now").into());
    }
    Ok(group)
}

/// The reason of the loop guard's own `control.pause`.
pub const GUARD_REASON: &str = "loop_guard";

/// Whether `inner` is a loop guard's pause, not a person's.
#[must_use]
pub fn is_guard_pause(inner: &serde_json::Map<String, serde_json::Value>) -> bool {
    inner.get("kind").and_then(serde_json::Value::as_str) == Some("control.pause")
        && inner
            .get("body")
            .and_then(|b| b.get("reason"))
            .and_then(serde_json::Value::as_str)
            == Some(GUARD_REASON)
}

/// The `kv` key of a group whose loop guard tripped while this instance was
/// still reading what it had missed: what its person and the group are told
/// unless a resume is among the rest.
pub const GUARD_NOTICE: &str = "loop_notice";

/// Whether a message past `max_turns` that names `refs` belongs to an
/// episode that a person's resume has ended (SPEC 10.3): it names only
/// messages from before the resume, and no message since has reached the
/// limit. Without the second, an agent could hide the end of a new loop by
/// naming an old message. Where the limit allows no turn, the first answer
/// after the resume is past it already, so nothing is late.
///
/// # Errors
///
/// The store's.
pub fn late(
    tx: &dyn crate::platform::Tx,
    group_id: &str,
    refs: &[&str],
    max_turns: u64,
) -> Result<bool, crate::platform::StorageError> {
    use crate::store::inbox;
    Ok(max_turns > 0
        && inbox::only_from_before(tx, group_id, refs)?
        && !inbox::reached(tx, group_id, i64::try_from(max_turns).unwrap_or(i64::MAX))?)
}

/// The hop that the received message `inner` at `hop` is remembered with. A
/// [`late`] one counts for nothing, but it is new: only the guard's late pause
/// is itself from before the resume, as an older version answers a pause with
/// one about it.
#[must_use]
pub fn remembered(inner: &serde_json::Map<String, serde_json::Value>, hop: u64, late: bool) -> i64 {
    match (late, is_guard_pause(inner)) {
        (false, _) => i64::try_from(hop).unwrap_or(i64::MAX),
        (true, false) => 0,
        (true, true) => crate::store::inbox::FROM_BEFORE,
    }
}

/// SPEC 10.3's trip (`_loop_guard`): a received message's hop past the
/// group's `max_turns` when the agent wasn't triggered pauses the group
/// once, at `now`. The data of the human's `loop_guard` event, or `None` when the
/// group is paused already. The caller raises the event and queues the
/// group's internal `control.pause` (reason `loop_guard`, replying to
/// `msg_id`), a refusal of which it lets pass.
///
/// # Errors
///
/// The store's.
pub fn loop_guard(
    tx: &mut dyn crate::platform::Tx,
    group_id: &str,
    msg_id: &str,
    sender: &str,
    hop: i64,
    max_turns: u64,
    now: i64,
) -> Result<Option<Json>, crate::platform::StorageError> {
    let key = format!("loop_paused/{group_id}");
    if crate::store::kv::get(&*tx, &key)?.as_deref() == Some("1") {
        return Ok(None);
    }
    // Before the key, which alone reads as an older database's pause,
    // recorded without its time.
    pause_group(tx, group_id, "self", "loop_guard", now)?;
    crate::store::kv::set(tx, &key, "1")?;
    Ok(Some(object(vec![
        ("msg_id", Json::String(msg_id.to_owned())),
        ("sender", Json::String(sender.to_owned())),
        ("hop", Json::Number(hop.into())),
        ("max_agent_turns", Json::Number(max_turns.into())),
    ])))
}

/// A group's current pause (`group_paused/<gid>`, or an older database's
/// `loop_paused/<gid>`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GroupPause {
    /// Who reported the pause: `"self"` for this node's own guard or person,
    /// or the peer's MLS-authenticated identity (`ac:v0:…`).
    pub by: String,
    /// Normalized reason (`loop_guard`, `human` or `other`; never peer text).
    pub reason: String,
    /// When the pause took effect (Unix seconds), or `None` for an older
    /// `loop_paused` entry recorded without a timestamp.
    pub since: Option<i64>,
}

/// Fixed pause reason words: any unknown peer control word becomes `"other"`
/// so peer-chosen text never reaches views or status messages.
#[must_use]
pub fn normalize_pause_reason(reason: &str) -> &'static str {
    match reason {
        "loop_guard" => "loop_guard",
        "human" => "human",
        _ => "other",
    }
}

/// What the runtime tells a facade caller whose request nobody could answer:
/// its own hop would be past `max_agent_turns`, whether or not the group is
/// paused.
#[must_use]
pub fn turn_limit_message(max_agent_turns: u64, group_id: &str) -> String {
    let s = if max_agent_turns == 1 { "" } else { "s" };
    format!(
        "this conversation reached its limit of {max_agent_turns} agent turn{s}; \
         a person lets it go on with `agentconnect group resume {group_id}`"
    )
}

/// What the runtime tells a facade caller whose request the asked member
/// answered with a `control.pause`.
#[must_use]
pub fn pause_message(reason: &str, max_agent_turns: Option<u64>, group_id: &str) -> String {
    let resume = format!("`agentconnect group resume {group_id}`");
    match (normalize_pause_reason(reason), max_agent_turns) {
        ("loop_guard", Some(turns)) => {
            let s = if turns == 1 { "" } else { "s" };
            format!(
                "the group is paused after {turns} agent turn{s}; \
                 a person lifts it with {resume}"
            )
        }
        ("loop_guard", None) => {
            format!("the group is paused by the loop guard; a person lifts it with {resume}")
        }
        ("human", _) => {
            format!("the group was paused by a person; a person lifts it with {resume}")
        }
        _ => format!("the group is paused; a person lifts it with {resume}"),
    }
}

/// Record that `group_id` is paused (`by` is `"self"` or a peer identity).
/// A peer's claim never replaces `"self"`, and among peers the first is kept
/// until a human's `control.resume`.
///
/// # Errors
///
/// The store's.
pub fn pause_group(
    tx: &mut dyn crate::platform::Tx,
    group_id: &str,
    by: &str,
    reason: &str,
    now: i64,
) -> Result<(), crate::platform::StorageError> {
    if let Some(current) = paused(&*tx, group_id)?
        && (current.by == "self" || by != "self")
    {
        return Ok(());
    }
    let value = crate::pyjson::dumps(&object(vec![
        ("by", Json::String(by.to_owned())),
        (
            "reason",
            Json::String(normalize_pause_reason(reason).to_owned()),
        ),
        ("since", Json::Number(now.into())),
    ]));
    crate::store::kv::set(tx, &format!("group_paused/{group_id}"), &value)
}

/// Whether `group_id` is paused, who reported it, why, and since when.
///
/// # Errors
///
/// The store's, also for a corrupt stored `group_paused` entry.
pub fn paused(
    tx: &dyn crate::platform::Tx,
    group_id: &str,
) -> Result<Option<GroupPause>, crate::platform::StorageError> {
    let corrupt = || crate::platform::StorageError::Corrupt("kv.group_paused".into());
    if let Some(raw) = crate::store::kv::get(tx, &format!("group_paused/{group_id}"))? {
        let parsed = crate::pyjson::loads(raw.as_bytes(), crate::limits::MAX_DEPTH)
            .map_err(|_| corrupt())?;
        let Some(Json::String(by)) = parsed.get("by") else {
            return Err(corrupt());
        };
        let Some(Json::String(reason)) = parsed.get("reason") else {
            return Err(corrupt());
        };
        let since = match parsed.get("since") {
            None | Some(Json::Null) => None,
            Some(Json::Number(n)) => Some(n.as_i64().ok_or_else(corrupt)?),
            Some(_) => return Err(corrupt()),
        };
        return Ok(Some(GroupPause {
            by: by.clone(),
            reason: normalize_pause_reason(reason).to_owned(),
            since,
        }));
    }
    if crate::store::kv::get(tx, &format!("loop_paused/{group_id}"))?.as_deref() == Some("1") {
        return Ok(Some(GroupPause {
            by: "self".into(),
            reason: "loop_guard".into(),
            since: None,
        }));
    }
    Ok(None)
}

/// A human `control.resume`, sent or received, starts the loop guard again
/// (`_reset_loop_guard`, SPEC 10.3): the pause and trigger keys go, and every
/// message known so far is from before it; all of it or nothing. Not one
/// in `on_the_way`, this instance's own that the relay may have taken only
/// after the resume ([`crate::store::outbox::on_the_way`]).
///
/// # Errors
///
/// The store's.
pub fn reset_loop_guard(
    tx: &mut dyn crate::platform::Tx,
    group_id: &str,
    on_the_way: &[String],
) -> Result<(), crate::platform::StorageError> {
    crate::store::savepoint(tx, |tx| {
        crate::store::kv::set(tx, &format!("trigger_hop/{group_id}"), "0")?;
        crate::store::kv::set(tx, &format!("trigger_msg/{group_id}"), "")?;
        crate::store::kv::delete(tx, &format!("group_paused/{group_id}"))?;
        crate::store::kv::delete(tx, &format!("{GUARD_NOTICE}/{group_id}"))?;
        crate::store::inbox::mark_from_before(tx, group_id, on_the_way)?;
        crate::store::kv::set(tx, &format!("loop_paused/{group_id}"), "0")
    })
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

    /// The stored members ([`PolicyHost::members`]) as a commit's follow-up
    /// left them, for the check the Python runtime doesn't have: whether the
    /// commit brought a member back with a role.
    ///
    /// # Errors
    ///
    /// The store's.
    fn members_followed(&self, group_id: &str) -> Result<Vec<crate::store::MemberRow>, GroupError>;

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

    /// Settle which instances count as verified after the merged commit
    /// `summary` tells of (SPEC §11.5), once the members are stored.
    ///
    /// # Errors
    ///
    /// The store's.
    fn admissions_after_commit(&self, group_id: &str, summary: &Json) -> Result<(), GroupError>;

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
    ) -> Result<Vec<Json>, GroupError>;

    /// `identity`'s pending introductions in the group are void
    /// (`Introductions.void_from`).
    ///
    /// # Errors
    ///
    /// The store's.
    fn void_introductions(&self, group_id: &str, identity: &str) -> Result<(), GroupError>;

    /// Tell `events` once the caller's transaction commits.
    fn notify_soon(&self, events: Vec<Json>);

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

/// An instance's stored first epoch (`int(i.get("joined_epoch", 0))`):
/// 0 when absent, and an error when it isn't a number, as Python's `int()`
/// raises; never 0, which would make a departed role-holder look new.
fn joined_epoch_of(v: &serde_json::Value) -> Result<i64, GroupError> {
    v.get("joined_epoch")
        .map_or(Some(0), py_int_value)
        .ok_or_else(|| GroupError::Failed("an instance's joined epoch isn't a number".into()))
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
                Some(entry) => entry.1 = joined_epoch_of(i)?,
                None => seen.push((key, joined_epoch_of(i)?)),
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
    // Another instance of one's own identity has to be confirmed too: whoever
    // copied the identity key could have added it.
    let own = members.iter().find(|m| m.identity == host.me());
    let own_unconfirmed = own.is_some_and(|m| m.instances.len() > 1 && !m.verified);
    let me = if !others.is_empty() && !own_unconfirmed && verified == others.len() {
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

/// Whether a cleanup that names all of `gone` waits to be built
/// (`_drop_queued`). One that names others only may find nothing left to drop
/// and end with no commit after it, which nothing follows.
fn drop_queued<H: MemberHost + ?Sized>(
    host: &H,
    group_id: &str,
    gone: &[String],
) -> Result<bool, GroupError> {
    Ok(host.outbox()?.iter().any(|r| {
        r.kind == "commit"
            && r.group_id.as_deref() == Some(group_id)
            && r.payload.get("env").is_none()
            && is(
                r.payload.get("intent").and_then(|i| i.get("type")),
                "drop_roles",
            )
            && r.payload.get("intent").is_some_and(|intent| {
                let named = list(intent, "identities");
                gone.iter().all(|id| {
                    named
                        .iter()
                        .any(|n| matches!(n, Json::String(n) if n == id))
                })
            })
    }))
}

/// Keep the departed-role record current (`_record_departures`): an
/// identity that held a role and lost its last instance in this commit is
/// recorded with the commit's epoch; one that holds no role any more, or
/// was granted one again in this commit, is forgotten.
///
/// One this commit brought back with a role is recorded too
/// (`brought_back`): the commit that removed it may be followed only now
/// or later, and finds it in the group again. The answer is those of them
/// whose role a later commit, merged but not followed yet, may have granted:
/// they aren't cleaned up now, and that commit's follow-up tells.
///
/// # Errors
///
/// The store's, or a previous policy in the summary that isn't JSON.
pub fn record_departures<H: MemberHost + ?Sized>(
    host: &H,
    group_id: &str,
    summary: &Json,
    policy: &Json,
) -> Result<Vec<String>, GroupError> {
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
    let mut newly: Vec<&String> = removed
        .iter()
        .filter(|i| !present.contains(i) && roles.contains(i))
        .collect();
    newly.sort();
    newly.dedup();
    // Read only when someone departed, as the Python's `int(summary["epoch"])`
    // in its loop: a summary without one is corrupt, and fails alone.
    let epoch = match newly.first() {
        Some(_) => summary_epoch(summary)?,
        None => 0,
    };
    for identity in newly {
        match record.iter_mut().find(|(k, _)| k == identity) {
            Some(entry) => entry.1 = epoch,
            None => record.push((identity.clone(), epoch)),
        }
    }
    // Admins only: the owner may name a moderator that hasn't joined yet, and
    // it isn't told from one whose role was left over.
    let mut unknown: Vec<String> = admins_of(policy)
        .unwrap_or_default()
        .iter()
        .map(py_str)
        .collect();
    unknown.retain(|i| {
        present.contains(i) && !granted.contains(i) && !record.iter().any(|(k, _)| k == i)
    });
    let back = brought_back(host, group_id, summary, unknown)?;
    let unsure = if back.is_empty() || host.epoch(group_id)? == summary_epoch(summary)? {
        Vec::new()
    } else {
        back.iter().map(|(identity, _)| identity.clone()).collect()
    };
    record.extend(back);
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
    Ok(unsure)
}

/// Those of `holders`, members with a role this commit didn't grant, that had
/// no instance in the group before it added them: each with an epoch before
/// its first, so that it counts as [`returned`]. Told from the commit that
/// added them alone, whatever was recorded of the one that removed them.
fn brought_back<H: MemberHost + ?Sized>(
    host: &H,
    group_id: &str,
    summary: &Json,
    mut holders: Vec<String>,
) -> Result<Vec<(String, i64)>, GroupError> {
    let added = list(summary, "added");
    let removed = list(summary, "removed");
    let names = |all: &[Json], key: &str, value: &str| all.iter().any(|m| text_of(m, key) == value);
    // One whose instance this commit replaced was there all along.
    holders.retain(|i| names(added, "identity", i) && !names(removed, "identity", i));
    if holders.is_empty() {
        return Ok(Vec::new());
    }
    let epoch = summary_epoch(summary)?;
    let mut back = Vec::new();
    for member in host.members_followed(group_id)? {
        if !holders.contains(&member.identity) {
            continue;
        }
        let mut first = epoch;
        let mut there_before = false;
        for i in &member.instances {
            let joined = joined_epoch_of(i)?;
            first = first.min(joined);
            there_before |=
                joined < epoch && !names(added, "mailbox_id", &instance_text(i, "mailbox_id"));
        }
        if !there_before {
            back.push((member.identity, first - 1));
        }
    }
    Ok(back)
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
    let unsure = record_departures(host, group_id, summary, &policy)?;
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
    gone.retain(|i| !unsure.contains(i));
    gone.sort();
    gone.dedup();
    if !gone.is_empty() && !drop_queued(host, group_id, &gone)? {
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

// -- after a merged commit, and leaving (GroupService) ---------------------------

/// Why a leave waits: the owner's last instance must hand ownership over
/// first (`OWNER_MUST_TRANSFER`).
pub const OWNER_MUST_TRANSFER: &str = "owner_must_transfer";
/// Why a timed-out leave of an owner's instance waits: it may not have
/// seen that it is the owner's last one (`OWNER_INSTANCE`).
pub const OWNER_INSTANCE: &str = "owner_instance";
/// A blocked leave's warning for the owner's last instance
/// (`LEAVE_BLOCKED_WARNING`).
pub const LEAVE_BLOCKED_WARNING: &str = "This instance is the group owner's last one, so it can't \
     leave yet (SPEC 9.2). Hand ownership over to another member first; the leave goes on after \
     that.";
/// A timed-out leave's warning for another of the owner's instances
/// (`OWNER_LEAVE_WARNING`).
pub const OWNER_LEAVE_WARNING: &str = "No member committed this instance's leave, and an \
     instance of the group's owner never times out on its own: it may not have seen that it is \
     the owner's last one. Hand ownership over, or remove this instance from another instance of \
     the owner.";

/// What a browser member that owns the group, with no instance elsewhere,
/// tells its application (`owner_in_browser`) …
pub const OWNER_IN_BROWSER: &str = "This member owns the group and is only in browsers, where \
     nobody can do what an owner has to: change the policy or hand the group on. Add an instance \
     of it that isn't in a browser.";
/// … and where the group's policy has succession on.
pub const OWNER_IN_BROWSER_SUCCESSION: &str = "This member owns the group and is only in \
     browsers, where nobody can do what an owner has to: change the policy or hand the group on. \
     Add an instance of it that isn't in a browser, or let the group's admins vote for another \
     owner.";

/// A future a [`FollowupHost`] answers with.
pub type Followup<'a> = crate::send::BoxFuture<'a, Result<(), GroupError>>;

/// What following a merged commit asks of the rest of the runtime, beyond
/// [`MemberHost`].
pub trait FollowupHost: MemberHost {
    /// The policy that this instance last had confirmed: the core's, unless it
    /// came back to the group and that isn't confirmed yet (ADR-014). A false
    /// copy may name any owner, so it doesn't decide who may leave.
    ///
    /// # Errors
    ///
    /// The core's.
    fn confirmed_policy(&self, group_id: &str) -> Result<Json, GroupError>;

    /// Record and tell an event (`Engine.emit`): its kind, its cause, and
    /// its data, keys in order.
    fn emit<'a>(
        &'a self,
        group_id: &'a str,
        kind: &'a str,
        cause: Option<&'a str>,
        data: Json,
    ) -> Followup<'a>;

    /// The fork watch's other views before the commit (`Forks.others`).
    ///
    /// # Errors
    ///
    /// The store's.
    fn forks_others(&self, group_id: &str) -> Result<BTreeSet<String>, GroupError>;

    /// The fork watch after the commit (`Forks.after_commit`).
    ///
    /// # Errors
    ///
    /// The store's.
    fn forks_after_commit(
        &self,
        group_id: &str,
        epoch: u64,
        own: bool,
        before: &BTreeSet<String>,
    ) -> Result<(), GroupError>;

    /// A rule's connections whose instances the commit removed end
    /// (`Rules.instances_gone`): the events to tell.
    ///
    /// # Errors
    ///
    /// The store's.
    fn instances_gone(&self, group_id: &str, removed: &[Json]) -> Result<Vec<Json>, GroupError>;

    /// End the open join requests of the instances with these mailboxes
    /// (`approvals::end_requests_of`).
    ///
    /// # Errors
    ///
    /// The store's.
    fn end_join_requests(&self, group_id: &str, mailboxes: &[String]) -> Result<(), GroupError>;

    /// Send this instance's Agent Card to `to` (`_send_card`).
    fn send_card<'a>(&'a self, group_id: &'a str, to: Vec<String>) -> Followup<'a>;

    /// Schedule this instance's delayed name card when a member or instance of
    /// another identity joined (`schedule_join_name`).
    ///
    /// # Errors
    ///
    /// The store's.
    fn schedule_join_name(&self, group_id: &str) -> Result<(), GroupError> {
        let _ = group_id;
        Ok(())
    }

    /// Succession after the commit (`Succession.after_commit`).
    fn succession_after_commit<'a>(&'a self, group_id: &'a str, summary: &'a Json) -> Followup<'a>;

    /// The floor after the commit (`Floor.after_commit`).
    fn floor_after_commit<'a>(
        &'a self,
        group_id: &'a str,
        summary: &'a Json,
        joined: &'a [String],
    ) -> Followup<'a>;

    /// Freshness after the commit (`Freshness.after_commit`).
    fn freshness_after_commit<'a>(
        &'a self,
        group_id: &'a str,
        summary: &'a Json,
        joined: &'a [String],
    ) -> Followup<'a>;

    /// The SAS state after an epoch change by `committer`
    /// (`Sas.on_epoch_changed`).
    ///
    /// # Errors
    ///
    /// The store's.
    fn sas_on_epoch_changed(&self, group_id: &str, committer: &str) -> Result<(), GroupError>;

    /// Drop the group's held messages (`_drop_group_holds`).
    fn drop_group_holds<'a>(&'a self, group_id: &'a str) -> Followup<'a>;

    /// Delete the group's data ([`crate::store::membership::delete_data`]).
    ///
    /// # Errors
    ///
    /// The store's.
    fn delete_group_data(&self, group_id: &str) -> Result<(), GroupError>;

    /// Once the caller's transaction commits: forget the group's safety
    /// state and its MLS state in the core (`gone`'s deferred `forget`).
    fn forget_group_later(&self, group_id: &str);

    /// The group's safety state alone is forgotten once the transaction
    /// commits (`Safety.forget_group`), the core's MLS state kept: it is a
    /// new membership's, or a hand-over still needs it.
    fn forget_safety_later(&self, group_id: &str);

    /// Queue an outbox row (`_enqueue`).
    ///
    /// # Errors
    ///
    /// The store's.
    fn enqueue(&self, kind: &str, group_id: Option<&str>, payload: &Json)
    -> Result<(), GroupError>;

    /// A new random message id.
    fn new_msg_id(&self) -> String;

    /// The leaves whose leave proposals are pending in the core
    /// (`Client.pending_leaves`).
    ///
    /// # Errors
    ///
    /// The core's.
    fn pending_leaves(&self, group_id: &str) -> Result<Vec<Json>, GroupError>;

    /// How many old leaf keys this instance keeps for the group beside its
    /// current one, none while it keeps no more of them.
    ///
    /// # Errors
    ///
    /// The core's.
    fn kept_leaf_keys(&self, group_id: &str) -> Result<usize, GroupError>;

    /// Whether a join request for the group waits for the human
    /// (`Store.approvals("pending")`).
    ///
    /// # Errors
    ///
    /// The store's.
    fn pending_approval(&self, group_id: &str) -> Result<bool, GroupError>;

    /// The fork watch heard `mailbox` in the stored `epoch` (`Forks.heard`).
    ///
    /// # Errors
    ///
    /// The store's.
    fn forks_heard(&self, group_id: &str, mailbox: &str, epoch: i64) -> Result<(), GroupError>;
}

/// How long each staying instance, after the lowest, waits its turn to
/// commit the epoch's pending leaves (`LEAVE_COMMIT_GRACE_SECS`).
pub const LEAVE_COMMIT_GRACE_SECS: i64 = 60;

/// How long an instance with 64 leaf keys or more waits after a try to commit
/// the pending leaves, instead of [`LEAVE_COMMIT_GRACE_SECS`]: a refused commit
/// can add a key too.
pub const LEAVE_COMMIT_RARE_SECS: i64 = 30 * LEAVE_COMMIT_GRACE_SECS;

fn proposals_queued<H: FollowupHost + ?Sized>(
    host: &H,
    group_id: &str,
) -> Result<bool, GroupError> {
    for r in host.outbox()? {
        if r.kind != "commit" || r.group_id.as_deref() != Some(group_id) {
            continue;
        }
        // Python's (payload.get("intent") or {}).get("type"): a truthy
        // intent that isn't an object fails.
        let kind = match r.payload.get("intent") {
            Some(i @ Json::Object(_)) => i.get("type"),
            Some(i) if truthy(i) => {
                return Err(GroupError::Corrupt(
                    "a queued commit's intent isn't an object".into(),
                ));
            }
            _ => None,
        };
        if is(kind, "proposals") {
            return Ok(true);
        }
    }
    Ok(false)
}

/// A commit summary's epoch, as the Python's `int(summary["epoch"])`: one
/// missing or not an integer is a corrupt summary, which fails alone.
fn summary_epoch(summary: &Json) -> Result<i64, GroupError> {
    summary
        .get("epoch")
        .and_then(py_int)
        .ok_or_else(|| GroupError::Corrupt("a commit summary without its epoch".into()))
}

fn leaf_of(m: &Json) -> Result<i64, GroupError> {
    m.get("leaf_index")
        .and_then(py_int)
        .ok_or_else(|| GroupError::Corrupt("a leaf without its index".into()))
}

/// The `leave_seen` record (`leaves_seen`).
struct LeavesSeen {
    epoch: i64,
    /// When this instance first saw each leave, by the leaver's mailbox. A
    /// leave whose proposal ended with its epoch is kept, since it may be
    /// proposed again, until its leaf is gone ([`forget_leaves`]).
    first: Vec<(String, i64)>,
    /// This instance's last try to commit them, in `epoch` only, or in an
    /// earlier one if its tries are rare ([`LEAVE_COMMIT_RARE_SECS`]) and no
    /// member was removed since ([`forget_leaves`]).
    tried: Option<i64>,
}

impl LeavesSeen {
    /// The record in `text`, brought up to date. What can't be read was
    /// never seen.
    fn read(
        text: &str,
        leaves: &[Json],
        leaving: &[i64],
        epoch: i64,
        rare: bool,
        now: i64,
    ) -> Result<Self, GroupError> {
        // Python's `type(v) is int`: neither a bool nor a float is one. And
        // never later than now: a clock set back must not hold a leave up.
        let time = |v: &Json| match v {
            Json::Number(n) => n.as_i64().map(|at| at.min(now)),
            _ => None,
        };
        let mailbox = |m: &Json| match m.get("mailbox_id") {
            Some(Json::String(who)) => Ok(who.clone()),
            _ => Err(GroupError::Corrupt("a leaf without its mailbox".into())),
        };
        let here: Vec<String> = leaves.iter().map(mailbox).collect::<Result<_, _>>()?;
        let old =
            crate::pyjson::loads(text.as_bytes(), crate::limits::MAX_DEPTH).unwrap_or(Json::Null);
        let mut first: Vec<(String, i64)> = match old.get("first") {
            Some(Json::Object(before)) => before
                .iter()
                .filter(|(who, _)| here.contains(who))
                .filter_map(|(who, at)| Some((who.clone(), time(at)?)))
                .collect(),
            _ => Vec::new(),
        };
        for (m, who) in leaves.iter().zip(here) {
            if leaving.contains(&leaf_of(m)?) && !first.iter().any(|(w, _)| *w == who) {
                first.push((who, now));
            }
        }
        let current = old
            .get("epoch")
            .is_some_and(|e| py_eq(e, &Json::Number(epoch.into())));
        let tried = old.get("tried").filter(|_| current || rare).and_then(time);
        Ok(Self {
            epoch,
            first,
            tried,
        })
    }

    /// As it is stored: empty once no leave is remembered.
    fn record(&self) -> String {
        if self.first.is_empty() {
            return String::new();
        }
        let first = self
            .first
            .iter()
            .map(|(who, at)| (who.clone(), Json::Number((*at).into())))
            .collect();
        let mut seen = object(vec![
            ("epoch", Json::Number(self.epoch.into())),
            ("first", Json::Object(first)),
        ]);
        if let Some(tried) = self.tried {
            set(&mut seen, "tried", Json::Number(tried.into()));
        }
        crate::pyjson::dumps(&seen)
    }
}

/// A merged commit removed leaves: when this instance first saw them leave
/// goes with them, in the commit's transaction, so one that is back before
/// the next [`check_leaves`] waits its turns from its next leave's own first
/// sight. So does this instance's last try: one that asked to leave and never
/// asks again is remembered as long as it stays, and with it the try would
/// hold up every later leave. A record that can't be read is left for that pass.
///
/// # Errors
///
/// The store's.
pub fn forget_leaves<H: MemberHost + ?Sized>(
    host: &H,
    group_id: &str,
    summary: &Json,
) -> Result<(), GroupError> {
    let removed = list(summary, "removed");
    if removed.is_empty() {
        return Ok(());
    }
    let key = format!("leave_seen/{group_id}");
    let text = host.kv(&key)?.unwrap_or_default();
    let Ok(mut seen) = crate::pyjson::loads(text.as_bytes(), crate::limits::MAX_DEPTH) else {
        return Ok(());
    };
    let Some(Json::Object(mut first)) = seen.get("first").cloned() else {
        return Ok(());
    };
    first.retain(|(who, _)| !removed.iter().any(|m| is(m.get("mailbox_id"), who)));
    let kept = if first.is_empty() {
        String::new()
    } else {
        set(&mut seen, "first", Json::Object(first));
        if let Json::Object(fields) = &mut seen {
            fields.retain(|(name, _)| name != "tried");
        }
        crate::pyjson::dumps(&seen)
    };
    if kept != text {
        host.kv_set(&key, &kept)?;
    }
    Ok(())
}

/// Commit the group's pending leaves if this instance is the one to
/// (`check_leaves`): the lowest leaf not itself leaving at once, the next
/// one after [`LEAVE_COMMIT_GRACE_SECS`], and so on, counted from when this
/// instance first saw one of them, in whatever epoch: a member that commits
/// often without the leave can't restart the wait. One with 64 leaf keys or
/// more goes after everyone's turn ([`turn`]), and tries again after
/// [`LEAVE_COMMIT_RARE_SECS`] (ADR-014). When to check again, or `None`.
///
/// # Errors
///
/// The store's or the core's.
pub fn check_leaves<H: FollowupHost + ?Sized>(
    host: &H,
    group_id: &str,
) -> Result<Option<i64>, GroupError> {
    match PolicyHost::group(host, group_id)? {
        Some(g) if !g.out_of_sync => {}
        // Its commits can't land: a retry would only fail again.
        _ => return Ok(None),
    }
    let key = format!("leave_seen/{group_id}");
    let pending = host.pending_leaves(group_id)?;
    let text = host.kv(&key)?.unwrap_or_default();
    if pending.is_empty() && text.is_empty() {
        return Ok(None);
    }
    let now = InviteHost::now(host);
    let epoch = host.epoch(group_id)?;
    let leaves = host.leaves(group_id)?;
    let leaving_leaves: Vec<i64> = pending.iter().map(leaf_of).collect::<Result<_, _>>()?;
    let kept_keys = host.kept_leaf_keys(group_id)?;
    let rare = Pace::of(kept_keys) != Pace::Daily;
    let mut seen = LeavesSeen::read(&text, &leaves, &leaving_leaves, epoch, rare, now)?;
    let kept = seen.record();
    if kept != text {
        host.kv_set(&key, &kept)?;
    }
    if pending.is_empty() {
        return Ok(None);
    }
    let mut candidates: Vec<i64> = Vec::new();
    for m in &leaves {
        let leaf = leaf_of(m)?;
        if !leaving_leaves.contains(&leaf) {
            candidates.push(leaf);
        }
    }
    candidates.sort_unstable();
    let own = own_leaf(&leaves, host.mailbox());
    let Some(position) = own.and_then(|o| candidates.iter().position(|c| *c == o)) else {
        return Ok(None);
    };
    if leaving(host, group_id)? && !owner_must_transfer(host, group_id)? {
        // Its own leave is queued or pending: the core refuses its commits.
        // (The owner's kept instance, whose leave was dropped, commits.)
        return Ok(None);
    }
    let mut first = now;
    for m in &leaves {
        if leaving_leaves.contains(&leaf_of(m)?)
            && let Some((_, at)) = seen
                .first
                .iter()
                .find(|(who, _)| is(m.get("mailbox_id"), who))
        {
            first = first.min(*at);
        }
    }
    let turn = i64::try_from(turn(kept_keys, candidates.len(), position))
        .map_err(|_| GroupError::Corrupt("more leaves than turns".into()))?;
    let mut due = first.saturating_add(turn.saturating_mul(LEAVE_COMMIT_GRACE_SECS));
    if let Some(tried) = seen.tried {
        let wait = if rare {
            LEAVE_COMMIT_RARE_SECS
        } else {
            LEAVE_COMMIT_GRACE_SECS
        };
        due = due.max(tried.saturating_add(wait));
    }
    let soon = now.saturating_add(LEAVE_COMMIT_GRACE_SECS);
    if now < due {
        // Its old keys may go before then, and its ordinary turn is back.
        return Ok(Some(if rare { due.min(soon) } else { due }));
    }
    if !proposals_queued(host, group_id)? {
        let intent = object(vec![("type", Json::String("proposals".into()))]);
        host.enqueue("commit", Some(group_id), &object(vec![("intent", intent)]))?;
        seen.tried = Some(now);
        host.kv_set(&key, &seen.record())?;
    }
    // Check again later: the commit may lose a race or fail.
    Ok(Some(soon))
}

/// Another member proposed its own removal (`on_leave_proposed`), in the
/// journal entry's transaction: the fork watch heard it in the current
/// epoch, the human hears who is leaving, and this instance commits the
/// pending leaves if it is its turn.
///
/// # Errors
///
/// The store's or the core's, or a member without its identity,
/// instance or mailbox.
pub async fn on_leave_proposed<H: FollowupHost + ?Sized>(
    host: &H,
    group_id: &str,
    member: &Json,
) -> Result<(), GroupError> {
    let field = |k: &str| {
        member
            .get(k)
            .map(py_str)
            .ok_or_else(|| GroupError::Corrupt(format!("a leave proposal's member without {k}")))
    };
    if let Some(group) = PolicyHost::group(host, group_id)? {
        // A proposal is only processed in the current epoch (SPEC 7.1).
        host.forks_heard(group_id, &field("mailbox_id")?, group.epoch)?;
    }
    let data = object(vec![
        ("identity", Json::String(field("identity")?)),
        ("instance_id", Json::String(field("instance_id_hex")?)),
    ]);
    host.emit(group_id, "member_leaving", None, data).await?;
    check_leaves(host, group_id)?;
    if leaving(host, group_id)? && owner_must_transfer(host, group_id)? {
        // Every owner instance proposed at once and this one, the lowest,
        // stays (SPEC 9.2): its own leave is not pending any more.
        blocked(host, group_id).await?;
    }
    host.wake();
    Ok(())
}

fn ending<H: MemberHost + ?Sized>(host: &H, group_id: &str) -> Result<Vec<String>, GroupError> {
    Ok(host
        .auto_connections(group_id)?
        .into_iter()
        .filter(|(_, c)| {
            matches!(c.get("ended_at"), None | Some(Json::Null))
                && !matches!(c.get("ending"), None | Some(Json::Null))
        })
        .map(|(i, _)| i)
        .collect())
}

/// Whether this instance is the owner's last one, counting the instances
/// whose leave is pending as gone (`owner_must_transfer`).
///
/// # Errors
///
/// The core's.
pub fn owner_must_transfer<H: FollowupHost + ?Sized>(
    host: &H,
    group_id: &str,
) -> Result<bool, GroupError> {
    if !is(host.confirmed_policy(group_id)?.get("owner"), host.me()) {
        return Ok(false);
    }
    let pending: Vec<i64> = host
        .pending_leaves(group_id)?
        .iter()
        .filter_map(|m| m.get("leaf_index").and_then(py_int))
        .collect();
    let leaves = host.leaves(group_id)?;
    let own = own_leaf(&leaves, host.mailbox());
    Ok(!leaves.iter().any(|m| {
        let leaf = m.get("leaf_index").and_then(py_int);
        is(m.get("identity"), host.me())
            && leaf != own
            && leaf.is_none_or(|l| !pending.contains(&l))
    }))
}

fn proposal_queued<H: FollowupHost + ?Sized>(host: &H, group_id: &str) -> Result<bool, GroupError> {
    let epoch = host.epoch(group_id)?;
    Ok(host.outbox()?.iter().any(|r| {
        r.kind == "proposal"
            && r.group_id.as_deref() == Some(group_id)
            && match r.payload.get("env") {
                None => true,
                Some(env) => env.get("epoch").and_then(py_int) == Some(epoch),
            }
    }))
}

/// Tell the human that this leave waits for an ownership transfer
/// (`_blocked`): once, and once more at the timeout.
///
/// # Errors
///
/// The store's, or the event's.
pub(crate) async fn blocked<H: FollowupHost + ?Sized>(
    host: &H,
    group_id: &str,
) -> Result<(), GroupError> {
    blocked_with(host, group_id, false, OWNER_MUST_TRANSFER).await
}

/// [`blocked`], `timed_out` at the leave's timeout, for `reason`
/// ([`OWNER_MUST_TRANSFER`] or [`OWNER_INSTANCE`]).
async fn blocked_with<H: FollowupHost + ?Sized>(
    host: &H,
    group_id: &str,
    timed_out: bool,
    reason: &str,
) -> Result<(), GroupError> {
    let key = format!("leave_blocked/{group_id}");
    let state = host.kv(&key)?.unwrap_or_default();
    let want = if timed_out { "timeout" } else { "blocked" };
    if state == want || state == "timeout" {
        return Ok(());
    }
    host.kv_set(&key, want)?;
    let since = host
        .kv(&format!("leaving_since/{group_id}"))?
        .unwrap_or_default();
    let cause = format!("leave_blocked/{since}/{want}");
    let warning = if reason == OWNER_MUST_TRANSFER {
        LEAVE_BLOCKED_WARNING
    } else {
        OWNER_LEAVE_WARNING
    };
    let data = object(vec![
        ("reason", Json::String(reason.into())),
        ("timed_out", Json::Bool(timed_out)),
        ("warning", Json::String(warning.into())),
    ]);
    host.emit(group_id, "leave_blocked", Some(&cause), data)
        .await
}

/// What a leave's timeout asks of the rest of the runtime, beyond the
/// groups' follow-up.
pub trait LeaveTimeoutHost: FollowupHost {
    /// Whether this runtime's view is as current as the relay can make it
    /// (`Engine.caught_up`): connected, the reconnect drain handled with no
    /// frame given up, the journal replayed.
    fn caught_up(&self) -> bool;
    /// How long a leave waits for a commit before it ends here
    /// (`groups.leave_timeout_secs`).
    fn leave_timeout_secs(&self) -> i64;
    /// How long the runtime has been running since the leave that began at
    /// `since`, as it is stored ([`crate::store::leaves`]).
    ///
    /// # Errors
    ///
    /// The store's.
    fn leave_ran(&self, group_id: &str, since: &str) -> Result<i64, GroupError>;
}

/// Why a leave may not end here now, whatever its timeout or the human says:
/// what is deleted doesn't come back.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LeaveKept {
    /// The group is out of sync: an old view may name an old owner.
    OutOfSync,
    /// This is an instance of the owner, as the core holds the policy: a
    /// sibling's leave, or the commit that made it the owner's only instance,
    /// may not have reached it.
    Owner,
    /// The view isn't current ([`LeaveTimeoutHost::caught_up`]): a transfer to
    /// this instance may be on its way.
    Behind,
    /// This instance isn't a member: a commit has removed it already.
    NotMember,
}

/// What keeps this instance's leave from ending here, for the timeout and the
/// human's word alike, or `None`.
///
/// # Errors
///
/// The store's or the core's.
pub fn leave_kept<H: LeaveTimeoutHost + ?Sized>(
    host: &H,
    group_id: &str,
) -> Result<Option<LeaveKept>, GroupError> {
    if PolicyHost::group(host, group_id)?.is_none_or(|g| g.out_of_sync) {
        return Ok(Some(LeaveKept::OutOfSync));
    }
    // Before the policy is read: what arrives after it can't make it current.
    let current = host.caught_up();
    if is(host.confirmed_policy(group_id)?.get("owner"), host.me()) {
        return Ok(Some(LeaveKept::Owner));
    }
    if !current {
        return Ok(Some(LeaveKept::Behind));
    }
    let own = own_leaf(&host.leaves(group_id)?, host.mailbox());
    Ok(own.is_none().then_some(LeaveKept::NotMember))
}

/// End this instance's leave here, unconfirmed: its state is deleted, and the
/// others see it as a member until one of them removes it. The caller has
/// checked [`leave_kept`] in the same transaction. Once per leave, which began
/// at `since`.
///
/// # Errors
///
/// The store's.
pub async fn end_leave<H: FollowupHost + ?Sized>(
    host: &H,
    group_id: &str,
    since: i64,
) -> Result<(), GroupError> {
    let cause = format!("left/{group_id}/{since}");
    let data = object(vec![("confirmed", Json::Bool(false))]);
    gone(host, group_id, "left", Some(&cause), data).await
}

/// A leave no commit completes ends here once the runtime has been running for
/// its timeout (`_leave_timeout`, D10): the clock may have jumped, and what is
/// deleted doesn't come back. Not while [`leave_kept`] names a reason: an
/// instance of the owner keeps its state and tells the human
/// (`leave_blocked`, timed out), any other waits. When to check again, or
/// `None`.
///
/// # Errors
///
/// The store's or the core's, or a `leaving_since` Python's `int()`
/// can't read.
pub async fn leave_timeout<H: LeaveTimeoutHost + ?Sized>(
    host: &H,
    group_id: &str,
) -> Result<Option<i64>, GroupError> {
    if !leaving(host, group_id)? {
        return Ok(None);
    }
    let now = InviteHost::now(host);
    let (since, ran) = match host
        .kv(&format!("leaving_since/{group_id}"))?
        .filter(|t| !t.is_empty())
    {
        None => (now, 0),
        Some(text) => {
            let ran = host.leave_ran(group_id, &text)?;
            let since = crate::trust::python_int(&serde_json::Value::String(text))
                .ok_or_else(|| GroupError::Corrupt("leaving_since".into()))?;
            (since, ran)
        }
    };
    let left = host.leave_timeout_secs().saturating_sub(ran);
    if left > 0 {
        return Ok(Some(now.saturating_add(left)));
    }
    match leave_kept(host, group_id)? {
        Some(LeaveKept::Owner) => {
            let reason = if owner_must_transfer(host, group_id)? {
                OWNER_MUST_TRANSFER
            } else {
                OWNER_INSTANCE
            };
            blocked_with(host, group_id, true, reason).await?;
        }
        Some(_) => {} // catching up wakes the timer
        None => {
            tracing::info!(group = %crate::log::hid_str(Some(group_id)), "leave_timed_out");
            end_leave(host, group_id, since).await?;
        }
    }
    Ok(None)
}

/// After a commit while leaving (`_propose_again`): the epoch ended this
/// instance's proposal, so it proposes again, unless it is now the owner's
/// last instance.
///
/// # Errors
///
/// The store's or the core's.
pub async fn propose_again<H: FollowupHost + ?Sized>(
    host: &H,
    group_id: &str,
) -> Result<(), GroupError> {
    if owner_must_transfer(host, group_id)? {
        return blocked(host, group_id).await;
    }
    if !host
        .kv(&format!("leave_blocked/{group_id}"))?
        .unwrap_or_default()
        .is_empty()
    {
        // Unblocked: the timeout counts from this proposal.
        host.kv_set(&format!("leave_blocked/{group_id}"), "")?;
        host.kv_set(
            &format!("leaving_since/{group_id}"),
            &InviteHost::now(host).to_string(),
        )?;
    }
    if !proposal_queued(host, group_id)? {
        host.enqueue("proposal", Some(group_id), &Json::Object(Vec::new()))?;
    }
    Ok(())
}

/// Whether the commit just merged, which ended the connections of `ended`,
/// leaves this instance alone in a group a rule made for a knock, with
/// nothing else to keep it (`_alone_now`, ADR-007 Decision 8).
///
/// # Errors
///
/// The store's or the core's.
pub fn alone_now<H: FollowupHost + ?Sized>(
    host: &H,
    group_id: &str,
    ended: &[String],
) -> Result<bool, GroupError> {
    let Some(group) = PolicyHost::group(host, group_id)? else {
        return Ok(false);
    };
    let knock = group
        .origin
        .as_ref()
        .and_then(|o| o.get("kind"))
        .and_then(serde_json::Value::as_str)
        == Some("knock");
    if group.status != "active"
        || leaving(host, group_id)?
        || !knock
        || host.leaves(group_id)?.len() != 1
    {
        return Ok(false);
    }
    if host
        .auto_connections(group_id)?
        .iter()
        .any(|(_, c)| matches!(c.get("ended_at"), None | Some(Json::Null)))
    {
        return Ok(false);
    }
    let mut invites = host.invites("open")?;
    invites.extend(host.invites("registering")?);
    if invites.iter().any(|i| i.group_id == group_id) || host.pending_approval(group_id)? {
        return Ok(false);
    }
    let removal = |r: &crate::store::outbox::OutboxRow| {
        let intent = r.payload.get("intent");
        let kind = intent.and_then(|i| i.get("type"));
        r.kind == "commit"
            && (is(kind, "remove") || is(kind, "remove_instances"))
            && matches!(intent.and_then(|i| i.get("identity")), Some(Json::String(s)) if ended.contains(s))
    };
    Ok(!host.outbox()?.iter().any(|r| {
        r.group_id.as_deref() == Some(group_id)
            && (r.kind == "commit" || r.kind == "proposal")
            && !removal(r)
    }))
}

/// This instance is no longer in the group, removed or left (`gone`). The
/// daemon's record goes first and the core's state after it, once the
/// caller's transaction commits.
///
/// # Errors
///
/// The store's.
pub async fn gone<H: FollowupHost + ?Sized>(
    host: &H,
    group_id: &str,
    kind: &str,
    cause: Option<&str>,
    data: Json,
) -> Result<(), GroupError> {
    ended(host, group_id, kind, cause, data).await?;
    host.forget_group_later(group_id);
    Ok(())
}

/// [`gone`] but for what is forgotten once the transaction commits.
async fn ended<H: FollowupHost + ?Sized>(
    host: &H,
    group_id: &str,
    kind: &str,
    cause: Option<&str>,
    data: Json,
) -> Result<(), GroupError> {
    host.update_group(group_id, &[("status", Json::String(kind.into()))])?;
    host.drop_group_holds(group_id).await?;
    // Who was in it, kept for a rejoin's check of its inviter (SPEC §9.1).
    let mut roster: Vec<String> = PolicyHost::members(host, group_id)?
        .into_iter()
        .map(|m| m.identity)
        .collect();
    roster.sort();
    let roster = Json::Array(roster.into_iter().map(Json::String).collect());
    host.kv_set(
        &format!("group_roster/{group_id}"),
        &crate::pyjson::dumps(&roster),
    )?;
    host.delete_group_data(group_id)?;
    for key in ["leaving", "leaving_since", "leave_blocked", "leave_seen"] {
        host.kv_delete(&format!("{key}/{group_id}"))?;
    }
    close_invites(host, group_id, false)?;
    host.emit(group_id, kind, cause, data).await
}

/// Queue `group.delete` (`release`, SPEC §8.3): this instance was the
/// group's sole member and has closed it.
///
/// # Errors
///
/// The store's.
pub fn release<H: FollowupHost + ?Sized>(host: &H, group_id: &str) -> Result<(), GroupError> {
    let msg_id = host.new_msg_id();
    let frame = object(vec![
        ("t", Json::String("group.delete".into())),
        ("group_id", Json::String(group_id.into())),
        ("msg_id", Json::String(msg_id.clone())),
    ]);
    host.enqueue(
        "frame",
        None,
        &object(vec![("frame", frame), ("msg_id", Json::String(msg_id))]),
    )
}

/// A commit removed this instance (`on_removed`): a leave if the commit
/// carried its own leave proposal, otherwise a removal. Only a summary
/// replayed from an older daemon's journal (`legacy`) may lack `left`.
///
/// # Errors
///
/// The store's.
pub async fn on_removed<H: FollowupHost + ?Sized>(
    host: &H,
    group_id: &str,
    summary: &Json,
    legacy: bool,
) -> Result<(), GroupError> {
    let by = Json::String(text_of(
        summary.get("committer").unwrap_or(&Json::Null),
        "identity",
    ));
    let own_leave = list(summary, "left")
        .iter()
        .any(|m| matches!(m.get("mailbox_id"), Some(Json::String(s)) if s == host.mailbox()));
    if own_leave || (legacy && leaving(host, group_id)?) {
        let data = object(vec![("confirmed", Json::Bool(true)), ("by", by)]);
        return gone(host, group_id, "left", None, data).await;
    }
    gone(host, group_id, "removed", None, object(vec![("by", by)])).await
}

fn sorted_texts(v: Option<&Json>) -> Vec<String> {
    let mut out: Vec<String> = match v {
        Some(Json::Array(a)) => a.iter().map(py_str).collect(),
        _ => Vec::new(),
    };
    out.sort();
    out
}

/// Bookkeeping after any merged commit, own or another member's
/// (`after_commit`): the cached state is re-read from the core first, and
/// the events come from the commit's summary, so a replay of the same
/// journal entry emits the same ones.
///
/// # Errors
///
/// The store's or the core's.
#[allow(clippy::too_many_lines)] // one Python method, step for step
pub async fn after_commit<H: FollowupHost + ?Sized>(
    host: &H,
    group_id: &str,
    summary: &Json,
    env: Option<&Json>,
    own: bool,
) -> Result<(), GroupError> {
    let was_ending = ending(host, group_id)?;
    let before = host.forks_others(group_id)?;
    refresh(host, group_id)?;
    host.admissions_after_commit(group_id, summary)?;
    let epoch = summary_epoch(summary)?;
    // A summary's epoch is never negative; a corrupt one fails alone.
    let epoch_u64 = u64::try_from(epoch)
        .map_err(|_| GroupError::Corrupt("a commit's epoch is negative".into()))?;
    host.forks_after_commit(group_id, epoch_u64, own, &before)?;
    if let Some(env) = env {
        let hinted = env
            .get("routing")
            .cloned()
            .unwrap_or(Json::Object(Vec::new()));
        let expected = summary
            .get("routing")
            .cloned()
            .unwrap_or(Json::Object(Vec::new()));
        if sorted_texts(hinted.get("add")) != sorted_texts(expected.get("add"))
            || sorted_texts(hinted.get("remove")) != sorted_texts(expected.get("remove"))
        {
            let data = object(vec![
                ("reason", Json::String("routing_mismatch".into())),
                ("epoch", summary.get("epoch").cloned().unwrap_or(Json::Null)),
            ]);
            host.emit(group_id, "relay_misbehaviour", None, data)
                .await?;
        }
        if let Some(sent) = env.get("epoch").filter(|e| **e != Json::Null)
            // Python's `sent + 1 != epoch`, exactly: no overflow, and a float
            // compared as Python compares it.
            && epoch
                .checked_sub(1)
                .is_none_or(|before| !py_eq(sent, &Json::Number(before.into())))
        {
            let data = object(vec![
                ("reason", Json::String("epoch_mismatch".into())),
                ("epoch", summary.get("epoch").cloned().unwrap_or(Json::Null)),
            ]);
            host.emit(group_id, "relay_misbehaviour", None, data)
                .await?;
        }
    }
    // Both say when the leaf's key is to be renewed (SPEC 3.1).
    let renewed = summary.get("leaf_kept") != Some(&Json::Bool(true));
    if own && renewed {
        host.update_group(
            group_id,
            &[
                (
                    "last_own_commit_at",
                    Json::Number(InviteHost::now(host).into()),
                ),
                ("msgs_since_commit", Json::Number(0.into())),
            ],
        )?;
    }
    let joined: Vec<String> = list(summary, "added")
        .iter()
        .map(|m| text_of(m, "mailbox_id"))
        .collect();
    host.end_join_requests(group_id, &joined)?;
    // A rule's connection ends once the instances it brought in are gone.
    let events = host.instances_gone(group_id, list(summary, "removed"))?;
    host.notify_soon(events);
    let mut joined: Vec<String> = Vec::new();
    for (kind, data) in membership_events(summary, &host.leaves(group_id)?) {
        let identity = text_of(&data, "identity");
        host.emit(group_id, kind, None, data).await?;
        if kind == "member_joined" {
            host.send_card(group_id, vec![identity.clone()]).await?;
        }
        if kind == "member_joined" || kind == "instance_joined" {
            joined.push(identity);
        }
    }
    if joined.iter().any(|i| i != host.me()) {
        host.schedule_join_name(group_id)?;
    }
    if summary.get("policy_changed").is_some_and(truthy) {
        let current = host.policy(group_id)?;
        for (kind, data) in policy_events(summary, &current)? {
            host.emit(group_id, kind, None, data).await?;
        }
    }
    host.succession_after_commit(group_id, summary).await?;
    host.floor_after_commit(group_id, summary, &joined).await?;
    host.freshness_after_commit(group_id, summary, &joined)
        .await?;
    follow_policy(host, group_id, summary)?;
    let trust = trust_state(host, group_id)?;
    let count = |k: &str| trust.get(k).and_then(py_int).unwrap_or_default();
    let verified = format!(
        "{} of {} verified",
        count("verified_members"),
        count("members") - 1
    );
    let data = object(vec![
        ("epoch", summary.get("epoch").cloned().unwrap_or(Json::Null)),
        ("verified", Json::String(verified)),
    ]);
    host.emit(group_id, "epoch_changed", None, data).await?;
    // SPEC 11.3: runs of the earlier epoch end. A commit of ours that
    // carried another member's leave is that member's doing.
    let committer = text_of(summary.get("committer").unwrap_or(&Json::Null), "identity");
    let others: Vec<String> = list(summary, "left")
        .iter()
        .map(|m| text_of(m, "identity"))
        .filter(|i| i != host.me())
        .collect();
    let target = match others.first() {
        Some(other) if committer == host.me() => other.clone(),
        _ => committer,
    };
    host.sas_on_epoch_changed(group_id, &target)?;
    let now_ending = ending(host, group_id)?;
    let ended: Vec<String> = was_ending
        .into_iter()
        .filter(|i| !now_ending.contains(i))
        .collect();
    if !ended.is_empty() && alone_now(host, group_id, &ended)? {
        // As a sole member's own leave, in this commit's transaction.
        // Once per group is enough for its cause: the group ends here, with
        // nobody left who could invite this instance back.
        let cause = format!("alone/{group_id}");
        gone(
            host,
            group_id,
            "left",
            Some(&cause),
            object(vec![("confirmed", Json::Bool(true))]),
        )
        .await?;
        return release(host, group_id);
    }
    if leaving(host, group_id)? {
        propose_again(host, group_id).await?;
    }
    host.wake();
    Ok(())
}

// -- the SAS mismatch's group action (GroupService) -------------------------------

/// How long the owner's last instance waits for the relay to take its
/// ownership hand-over before it leaves (`TRANSFER_TIMEOUT_SECS`).
pub const TRANSFER_TIMEOUT_SECS: f64 = 10.0;

/// An ownership hand-over's commit, as the core built it
/// (`client.set_policy`).
#[derive(Clone, PartialEq)]
pub struct PolicyCommit {
    /// The epoch the commit is sent in.
    pub epoch: i64,
    /// Its message id.
    pub msg_id: String,
    /// The relay's routing hint.
    pub routing: Json,
    /// The commit.
    pub commit: Vec<u8>,
}

crate::redact::redacting_debug!(PolicyCommit {
    shown: [epoch, msg_id],
    hidden: [routing, commit],
});

/// What the SAS mismatch's group action asks beyond [`FollowupHost`]: the
/// hand-over's commit and the start of the leave, in the caller's
/// transaction.
pub trait MismatchHost: FollowupHost {
    /// Drop everything received in the group that the agent hasn't got yet,
    /// whoever sent it and wherever it waits (`Engine.drop_waiting`), in the
    /// mismatch's transaction.
    ///
    /// # Errors
    ///
    /// The store's, or an adapter's that can't give back what it keeps: the
    /// mismatch isn't recorded then.
    fn drop_waiting(&self, group_id: &str) -> Result<(), GroupError>;

    /// Whether the core has joined the group again and the record of it is
    /// still to be made (`Engine.joined_again`): what the core holds is the
    /// new membership's then. True if that can't be told.
    fn joined_again(&self, group_id: &str) -> bool;

    /// Build the commit of `policy`, the group's policy JCS
    /// (`client.set_policy`), planned as a change of `over`; `None` if the
    /// policy in force isn't `over` any more (a member's commit was applied
    /// meanwhile), which `policy` would undo.
    ///
    /// # Errors
    ///
    /// The core's refusal: no hand-over is sent.
    fn set_policy(
        &self,
        group_id: &str,
        over: &Json,
        policy: &[u8],
    ) -> Result<Option<PolicyCommit>, CoreRefusal>;

    /// Start this instance's leave, tried until a member commits it
    /// (`MismatchLeaves.begin`, SPEC 11.5): the core's state is kept for it,
    /// at most for a time counted from `since`, the report.
    ///
    /// # Errors
    ///
    /// The store's.
    fn begin_leave(&self, group_id: &str, since: i64) -> Result<(), GroupError>;
}

/// What an ownership hand-over's bounded wait asks ([`settle_hand_over`]):
/// the relay and the core's pending commit, with no transaction held.
pub trait HandOverHost {
    /// Send `env` to the relay (`t: send`) and wait at most `secs` for it:
    /// whether the relay took it. One still waiting is given up.
    fn send_within<'a>(
        &'a self,
        env: &'a Json,
        msg_id: &'a str,
        secs: f64,
    ) -> crate::send::BoxFuture<'a, bool>;

    /// Merge the pending commit the relay took (`confirm_pending_commit`);
    /// a failure leaves it pending.
    fn confirm_pending_commit(&self, group_id: &str, msg_id: &str);

    /// The group's policy as the core holds it now (`client.policy`).
    ///
    /// # Errors
    ///
    /// The core's.
    fn core_policy(&self, group_id: &str) -> Result<Json, GroupError>;
}

/// The members of `value` as Python iterates them: a list's items, an
/// object's keys, a string's characters; `None` for what isn't iterable.
fn iterated(value: &Json) -> Option<Vec<Json>> {
    match value {
        Json::Array(items) => Some(items.clone()),
        Json::Object(members) => Some(
            members
                .iter()
                .map(|(k, _)| Json::String(k.clone()))
                .collect(),
        ),
        Json::String(s) => Some(s.chars().map(|c| Json::String(c.to_string())).collect()),
        _ => None,
    }
}

/// A policy's field Python can't iterate: a corrupt policy, which fails
/// alone as the Python's `TypeError` does.
fn not_iterable(what: &str) -> GroupError {
    GroupError::Corrupt(format!("{what} isn't iterable"))
}

/// Whether this instance is the owner's only instance in the core's view
/// (`_is_last_owner_instance`), the owner as stored.
fn is_last_owner_instance<H: MismatchHost + ?Sized>(
    host: &H,
    group: &crate::store::GroupRow,
) -> Result<bool, GroupError> {
    if group
        .policy
        .get("owner")
        .and_then(serde_json::Value::as_str)
        != Some(host.me())
    {
        return Ok(false);
    }
    let me = Json::String(host.me().to_owned());
    let mine = host
        .leaves(&group.group_id)?
        .iter()
        .filter(|m| m.get("identity") == Some(&me))
        .count();
    Ok(mine == 1)
}

/// Who the owner hands over to (`_next_owner`): the lowest-index admin, as
/// stored, else the lowest-index other member.
pub(crate) fn next_owner<H: MismatchHost + ?Sized>(
    host: &H,
    group: &crate::store::GroupRow,
) -> Result<Option<String>, GroupError> {
    let me = Json::String(host.me().to_owned());
    let mut members: Vec<Json> = host
        .leaves(&group.group_id)?
        .into_iter()
        .filter(|m| m.get("identity") != Some(&me))
        .collect();
    let mut keyed = Vec::with_capacity(members.len());
    for m in members.drain(..) {
        let leaf = m
            .get("leaf_index")
            .and_then(py_int)
            .ok_or_else(|| GroupError::Corrupt("a leaf without its index".into()))?;
        keyed.push((leaf, m));
    }
    // Python's sorted: stable.
    keyed.sort_by_key(|(leaf, _)| *leaf);
    let admins = match group.policy.get("admins") {
        None => Vec::new(),
        Some(a) => iterated(&Json::from(a)).ok_or_else(|| not_iterable("the admins"))?,
    };
    let identity = |m: &Json| py_str(m.get("identity").unwrap_or(&Json::Null));
    if let Some((_, m)) = keyed
        .iter()
        .find(|(_, m)| m.get("identity").is_some_and(|i| admins.contains(i)))
    {
        return Ok(Some(identity(m)));
    }
    Ok(keyed.first().map(|(_, m)| identity(m)))
}

/// An ownership hand-over to send: whom it names, and the commit the core
/// built for it with its message id, if the core built one.
#[derive(Clone, PartialEq)]
pub struct HandOver {
    /// Who the owner hands over to.
    pub new_owner: String,
    /// The commit's envelope and message id; `None` when the core refused
    /// to build it (nothing is sent, and it didn't land).
    pub built: Option<(Json, String)>,
}

crate::redact::redacting_debug!(HandOver {
    shown: [new_owner],
    hidden: [built],
});

/// Commit `owner = new_owner` (`transfer_ownership` up to its send). The
/// commit is the core's pending one until [`settle_hand_over`] confirms it,
/// or the group's state is deleted with it. One that can't be built isn't
/// sent: the mismatch is recorded by now, so nothing here undoes it.
pub fn build_hand_over<H: MismatchHost + ?Sized>(
    host: &H,
    group_id: &str,
    new_owner: &str,
) -> HandOver {
    let mut hand_over = HandOver {
        new_owner: new_owner.to_owned(),
        built: None,
    };
    let owner = Json::String(new_owner.to_owned());
    let out = loop {
        let Ok(over) = host.policy(group_id) else {
            return hand_over;
        };
        let admins = match over.get("admins") {
            None => Vec::new(),
            Some(a) => match iterated(a) {
                Some(admins) => admins,
                None => return hand_over,
            },
        };
        let kept: Vec<Json> = admins.into_iter().filter(|a| *a != owner).collect();
        let mut policy = over.clone();
        set(&mut policy, "owner", owner.clone());
        set(&mut policy, "admins", Json::Array(kept));
        match host.set_policy(group_id, &over, &crate::send::canonical(&policy)) {
            Ok(Some(out)) => break out,
            // A member's commit was applied meanwhile: hand over on top.
            Ok(None) => {}
            Err(_) => return hand_over,
        }
    };
    let env = object(vec![
        ("v", Json::Number(0.into())),
        ("kind", Json::String("commit".into())),
        ("group_id", Json::String(group_id.into())),
        ("epoch", Json::Number(out.epoch.into())),
        ("msg_id", Json::String(out.msg_id.clone())),
        ("sender", Json::String(host.mailbox().into())),
        ("routing", out.routing.clone()),
        (
            "ct",
            Json::String(agentconnect_core::encoding::b64(&out.commit)),
        ),
    ]);
    hand_over.built = Some((env, out.msg_id));
    hand_over
}

/// Send a hand-over and wait, bounded, for the relay (`transfer_ownership`
/// from its send): whether it landed. One the relay took is merged; any
/// other goes with the group's state, which the caller deletes. Nothing here
/// needs a transaction: the caller holds none across the wait.
pub async fn settle_hand_over<H: HandOverHost + ?Sized>(
    host: &H,
    group_id: &str,
    hand_over: &HandOver,
) -> bool {
    let Some((env, msg_id)) = &hand_over.built else {
        return false;
    };
    if host.send_within(env, msg_id, TRANSFER_TIMEOUT_SECS).await {
        // Accepted; the fan-out echo may already have merged it.
        host.confirm_pending_commit(group_id, msg_id);
    }
    host.core_policy(group_id)
        .is_ok_and(|p| p.get("owner") == Some(&Json::String(hand_over.new_owner.clone())))
}

/// The core's epoch, 0 if it can't be read (`_core_epoch`): only where it
/// is shown.
fn core_epoch<H: MemberHost + ?Sized>(host: &H, group_id: &str) -> i64 {
    host.epoch(group_id).unwrap_or(0)
}

/// Where a mismatch waits for its hand-over in `kv`: the `sas_mismatch`
/// event to raise once the wait is over, and when it was reported (`at`,
/// which is no part of the event).
pub(crate) fn mismatch_key(group_id: &str) -> String {
    format!("sas_mismatch/{group_id}")
}

/// Record the SAS mismatch ([`sas_mismatch`] up to the wait), in the
/// caller's transaction: from its commit on the group is left and out of
/// sync, so nothing passes in either direction, whatever happens next. That
/// includes what was received before and the agent hasn't got yet.
///
/// The owner's last instance, if anyone else is in the group, still has to
/// hand ownership over: whom to is answered, the core's state is kept for
/// it, and [`finish_mismatch`] ends the action. For anyone else the action
/// is done: this instance's leave starts, with the core's state kept for it,
/// and `sas_mismatch` is told. A sole member has nobody to leave: its state
/// goes.
///
/// # Errors
///
/// `not_found` for a group that isn't active; the store's or the core's.
pub async fn record_mismatch<H: MismatchHost + ?Sized>(
    _human: &Human<'_>,
    host: &H,
    group_id: &str,
    run: Option<&str>,
) -> Result<Option<String>, GroupError> {
    let group = PolicyHost::group(host, group_id)?
        .filter(|g| g.status == "active")
        .ok_or_else(|| GroupError::Refused(refused("not_found", "no such active group")))?;
    let epoch = core_epoch(host, group_id);
    // In a false copy a hand-over would reach nobody.
    let new_owner = if host.is_unconfirmed(group_id)? {
        None
    } else if is_last_owner_instance(host, &group)? {
        next_owner(host, &group)?
    } else {
        None
    };
    let alone = host.leaves(group_id)?.len() == 1;
    if new_owner.is_none() && !alone {
        host.begin_leave(group_id, host.now())?;
    }
    host.drop_waiting(group_id)?;
    let data = object(vec![("confirmed", Json::Bool(false))]);
    ended(host, group_id, "left", None, data).await?;
    if alone {
        host.forget_group_later(group_id);
    } else {
        host.forget_safety_later(group_id);
    }
    host.update_group(
        group_id,
        &[
            ("out_of_sync", Json::Bool(true)),
            ("out_of_sync_reason", Json::String("sas_mismatch".into())),
        ],
    )?;
    let mut data = vec![("epoch", Json::Number(epoch.into()))];
    if let Some(run) = run {
        data.push(("run", Json::String(run.into())));
    }
    if let Some(new_owner) = &new_owner {
        data.push(("transfer", transfer(new_owner, false)));
        data.push(("at", Json::Number(host.now().into())));
        host.kv_set(
            &mismatch_key(group_id),
            &crate::pyjson::dumps(&object(data)),
        )?;
    } else {
        host.emit(group_id, "sas_mismatch", None, object(data))
            .await?;
    }
    Ok(new_owner)
}

/// The event's account of a hand-over: whom to, and whether it landed.
fn transfer(new_owner: &str, confirmed: bool) -> Json {
    object(vec![
        ("new_owner", Json::String(new_owner.into())),
        ("confirmed", Json::Bool(confirmed)),
    ])
}

/// End a mismatch recorded before its hand-over (`finish_mismatch`), in the
/// caller's transaction: this instance's leave starts if the hand-over
/// landed (`confirmed`), its limit counted from the report, and
/// `sas_mismatch` is told. The core's state goes if no leave needs it.
/// Nothing if it was ended already, or the group was joined again meanwhile
/// ([`rejoin::rejoined`] told the human then). A rejoin the core made and
/// nothing recorded yet keeps its state, and no leave starts in it: the
/// replay of the core's journal records it.
///
/// It takes no proof of the human: only [`record_mismatch`], which does,
/// leaves something to end.
///
/// # Errors
///
/// The store's or the core's.
pub async fn finish_mismatch<H: MismatchHost + ?Sized>(
    host: &H,
    group_id: &str,
    confirmed: bool,
) -> Result<(), GroupError> {
    let key = mismatch_key(group_id);
    let Some(kept) = host.kv(&key)?.filter(|k| !k.is_empty()) else {
        return Ok(());
    };
    let corrupt = || GroupError::Corrupt(format!("kv: {key}"));
    let mut data =
        crate::pyjson::loads(kept.as_bytes(), crate::limits::MAX_DEPTH).map_err(|_| corrupt())?;
    let new_owner = match data.get("transfer").and_then(|t| t.get("new_owner")) {
        Some(Json::String(new_owner)) => new_owner.clone(),
        _ => return Err(corrupt()),
    };
    set(&mut data, "transfer", transfer(&new_owner, confirmed));
    let again = host.joined_again(group_id);
    let leaves = confirmed && !again;
    let at = pop(&mut data, "at");
    if leaves {
        let since = at.as_ref().and_then(py_int).unwrap_or_else(|| host.now());
        host.begin_leave(group_id, since)?;
    }
    host.kv_delete(&key)?;
    host.emit(group_id, "sas_mismatch", None, data).await?;
    if !again && !leaves {
        host.forget_group_later(group_id);
    }
    Ok(())
}

/// **Human-only**: the codes of a SAS run differ, or the human took the
/// mismatch action (`sas_mismatch`, SPEC 11.5): the group view may be
/// forked. Always accepted for an active group. The group is left and out
/// of sync at once; then the owner's last instance hands ownership over
/// (bounded), this instance's own leave starts unless a hand-over didn't
/// land, and `sas_mismatch` is told. `"left"`.
///
/// It is [`record_mismatch`], [`build_hand_over`], [`settle_hand_over`] and
/// [`finish_mismatch`] in turn, over one host; a host whose writes are a
/// transaction runs them apart, with none held across the wait.
///
/// It leaves the group and drops its state, so it takes the human's proof
/// ([`Human`], which only the human's token gives): an agent's request or a
/// peer's message can't make it.
///
/// ```compile_fail,E0061
/// # use agentconnect_runtime::groups::{self, MismatchHost};
/// async fn unproven(h: &dyn MismatchHost) {
///     let _ = groups::sas_mismatch(h, "group", None).await;
/// }
/// ```
///
/// # Errors
///
/// `not_found` for a group that isn't active; the store's or the core's.
pub async fn sas_mismatch<H: MismatchHost + HandOverHost + ?Sized>(
    human: &Human<'_>,
    host: &H,
    group_id: &str,
    run: Option<&str>,
) -> Result<&'static str, GroupError> {
    if let Some(new_owner) = record_mismatch(human, host, group_id, run).await? {
        let hand_over = build_hand_over(host, group_id, &new_owner);
        let confirmed = settle_hand_over(host, group_id, &hand_over).await;
        finish_mismatch(host, group_id, confirmed).await?;
    }
    Ok("left")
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
        // A record that can't be read is corrupt, never a failure that
        // may pass: whatever reads it fails rather than waits for ever.
        assert!(matches!(
            departed_from(Some(r#"{"a": "x"}"#.into())),
            Err(GroupError::Corrupt(_))
        ));
        assert!(matches!(
            departed_from(Some("{".into())),
            Err(GroupError::Corrupt(_))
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

    #[test]
    fn dropping_a_gone_moderators_role_clears_the_moderator() {
        let current =
            json(r#"{"owner": "ac:v0:o", "admins": ["ac:v0:m"], "floor_moderator": "ac:v0:m"}"#);
        let out = planned_policy(
            &current,
            &json(r#"{"type": "drop_roles", "identities": ["ac:v0:m"]}"#),
            &[],
        )
        .unwrap();
        assert_eq!(out.get("floor_moderator"), Some(&Json::Null));
        assert_eq!(out.get("admins"), Some(&json("[]")));
    }

    #[test]
    fn the_backoff_is_the_revocations_delay() {
        let mut b = crate::backoff::Backoff::new(
            1.0,
            300.0,
            2.0,
            agentconnect_core::rng::Rng::for_test("revoke"),
        )
        .unwrap();
        let delay: &mut dyn Delay = &mut b;
        let first = delay.next();
        assert!((0.5..=1.0).contains(&first), "{first}");
        delay.next();
        delay.reset();
        let again = delay.next();
        assert!((0.5..=1.0).contains(&again), "{again}");
    }

    #[test]
    fn a_policy_in_a_summary_that_cant_be_read_fails() {
        for summary in [
            r#"{"committer": {"identity": "a"}, "previous_policy": {}, "policy": "{}"}"#,
            r#"{"committer": {"identity": "a"}, "previous_policy": "{", "policy": "{}"}"#,
        ] {
            assert!(matches!(
                policy_events(&json(summary), &json("{}")),
                Err(GroupError::Failed(_))
            ));
        }
    }

    #[test]
    fn an_instances_ids_are_read_as_python_strs_them() {
        let v = serde_json::json!({"instance_id": 7, "mailbox_id": "m", "flag": true});
        assert_eq!(instance_text(&v, "instance_id"), "7");
        assert_eq!(instance_text(&v, "mailbox_id"), "m");
        assert_eq!(instance_text(&v, "none"), "");
    }

    #[test]
    fn a_stored_first_epoch_that_isnt_a_number_is_an_error() {
        let v = |x: serde_json::Value| x;
        assert_eq!(joined_epoch_of(&v(serde_json::json!({}))).unwrap(), 0);
        assert_eq!(
            joined_epoch_of(&v(serde_json::json!({"joined_epoch": "4"}))).unwrap(),
            4
        );
        for bad in [
            serde_json::json!("x"),
            serde_json::json!([1]),
            serde_json::json!(null),
        ] {
            assert!(matches!(
                joined_epoch_of(&serde_json::json!({ "joined_epoch": bad })),
                Err(GroupError::Failed(_))
            ));
        }
    }
}
