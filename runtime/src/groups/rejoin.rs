//! Joining again a group this instance has a row for (SPEC 9.1, "Rejoining";
//! `GroupService.rejoined` and `tell_rejoined`): it was removed or left and
//! is added again, or it was out of sync and rejoined with a new invite.
//! The core replaced the old MLS state; [`rejoined`] forgets the daemon's
//! record of the old membership, so none of it carries over, and
//! [`tell_rejoined`] tells the human what changed and that every member is
//! unverified again: a member of the group could have given another group
//! its id, its creator and its members, and only the humans' comparison of
//! short codes tells them apart.

use super::roles::{Known, role_holders};
use super::{FollowupHost, GroupError, PolicyHost, close_invites, object};
use crate::pyjson::Json;
use crate::send::BoxFuture;
use crate::store::MemberRow;
use crate::store::membership::MEMBERS_UNTOLD;
use crate::store::outbox::OutboxRow;

/// What the group was before a rejoin, for [`tell_rejoined`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Before {
    /// The old policy's owner, if the old row named one.
    pub owner: Option<String>,
    /// The old members' identities, sorted; the roster kept when the
    /// group ended, when no member row is left.
    pub members: Vec<String>,
    /// Those members' instances, as far as they were kept.
    pub known: Known,
}

/// What a rejoin asks beyond the groups' follow-up host.
pub trait RejoinHost: FollowupHost {
    /// Row `row` of the old membership failed for good with `code`: it is
    /// marked failed, and whoever waits for it is told (`_row_failed`).
    fn row_failed<'a>(
        &'a self,
        row: &'a OutboxRow,
        code: &'a str,
    ) -> BoxFuture<'a, Result<(), GroupError>>;

    /// The SAS runs and records of the old state end
    /// (`Sas.on_epoch_changed` with no committer).
    ///
    /// # Errors
    ///
    /// The store's.
    fn sas_state_ended(&self, group_id: &str) -> Result<(), GroupError>;

    /// Forget the introductions this instance received in the group
    /// (`Store.forget_group_introductions`).
    ///
    /// # Errors
    ///
    /// The store's.
    fn forget_introductions(&self, group_id: &str) -> Result<(), GroupError>;

    /// What a return by re-sync drops goes
    /// ([`crate::store::membership::drop_for_return`]).
    ///
    /// # Errors
    ///
    /// The store's.
    fn drop_for_return(&self, group_id: &str) -> Result<(), GroupError>;

    /// Row `seq` stays queued, with `payload`.
    ///
    /// # Errors
    ///
    /// The store's.
    fn requeue(&self, seq: i64, payload: &Json) -> Result<(), GroupError>;

    /// Row `seq` failed, and nobody is told: what it was to do is queued anew.
    ///
    /// # Errors
    ///
    /// The store's.
    fn replace_later(&self, seq: i64) -> Result<(), GroupError>;

    /// The kept votes are checked again
    /// ([`crate::succession::after_return`]).
    ///
    /// # Errors
    ///
    /// The store's, or an event's.
    fn succession_after_return(
        &self,
        group_id: &str,
        old_owner: Option<&str>,
    ) -> Result<(), GroupError>;

    /// The connections that are ending go on to
    /// ([`crate::rules::connections::end_after_return`]).
    ///
    /// # Errors
    ///
    /// The store's.
    fn end_connections_again(&self, group_id: &str) -> Result<(), GroupError>;

    /// The identity that sent the Welcome this instance joined through
    /// (`Client.welcome_sender`), if the core knows it.
    ///
    /// # Errors
    ///
    /// The core's.
    fn welcome_sender(&self, group_id: &str) -> Result<Option<String>, GroupError>;
}

/// The per-group keys a rejoin forgets beside the leave's.
const REJOIN_KEYS: [&str; 7] = [
    "close_pending",
    "card_held",
    "trigger_from",
    "trigger_hop",
    "trigger_msg",
    "sas_mismatch",
    "mismatch_leave",
];

/// The keys of a leave under way (`_end_leave`).
const LEAVE_KEYS: [&str; 4] = ["leaving", "leaving_since", "leave_blocked", "leave_seen"];

fn owner_of(policy: &serde_json::Value) -> Option<String> {
    policy
        .get("owner")
        .and_then(serde_json::Value::as_str)
        .map(str::to_owned)
}

fn identities<H: PolicyHost + ?Sized>(host: &H, group_id: &str) -> Result<Vec<String>, GroupError> {
    let mut members: Vec<String> = PolicyHost::members(host, group_id)?
        .into_iter()
        .map(|m| m.identity)
        .collect();
    members.sort();
    Ok(members)
}

/// This instance joined again `group_id`, a group it had a row for
/// (`GroupService.rejoined`), named `name` with `purpose` by the core's
/// metadata: the daemon's record of the old membership goes. Members,
/// roles and verification go (the new policy and members come from the
/// core next, in the caller's refresh), and so do cards, rule connections,
/// the introductions received in it, the floor, tasks, SAS state, safety
/// overrides and holds, a leave under way (one after a mismatch too: the
/// new membership isn't left), open invites (closed), and
/// anything queued to send to the old membership, which fails with code
/// `rejoined`; a loop-guard pause goes
/// with the group's keys too. A mismatch whose hand-over is still waited
/// for is told first (`sas_mismatch`, not confirmed): its end finds nothing
/// left to do. The group's adapters and the inbox stay: the
/// first is the human's, and what arrived while it was a member was its
/// own. The group's creator is kept: it is what a later rejoin is checked
/// against. What the group was before, for [`tell_rejoined`].
///
/// # Errors
///
/// The store's or the core's.
pub async fn rejoined<H: RejoinHost + ?Sized>(
    host: &H,
    group_id: &str,
    name: &str,
    purpose: &str,
) -> Result<Before, GroupError> {
    let owner = PolicyHost::group(host, group_id)?.and_then(|g| owner_of(&g.policy));
    let mut members = identities(host, group_id)?;
    let mut known = Known::from_rows(&PolicyHost::members(host, group_id)?);
    let roster_key = format!("group_roster/{group_id}");
    if members.is_empty() {
        let roster = host.kv(&roster_key)?.unwrap_or_default();
        members =
            serde_json::from_str::<Vec<String>>(if roster.is_empty() { "[]" } else { &roster })
                .map_err(|_| GroupError::Corrupt(format!("kv: {roster_key}")))?;
        known = Known::from_identities(&members);
    }
    let untold_key = format!("{MEMBERS_UNTOLD}/{group_id}");
    if host.kv(&untold_key)?.is_some() {
        // Read by a join that didn't finish: no human has heard of them. Not
        // told by the group's `out_of_sync_reason`, which the relay can have
        // replaced since.
        known = Known::default();
        host.kv_delete(&untold_key)?;
    }
    // A mismatch the human reported, its hand-over still waited for: they
    // are told now, as its record goes with the old membership.
    let mismatch_key = super::mismatch_key(group_id);
    if let Some(kept) = host.kv(&mismatch_key)?.filter(|k| !k.is_empty()) {
        let mut data = crate::pyjson::loads(kept.as_bytes(), crate::limits::MAX_DEPTH)
            .map_err(|_| GroupError::Corrupt(format!("kv: {mismatch_key}")))?;
        super::pop(&mut data, "at"); // when it was reported: not the event's
        host.emit(group_id, "sas_mismatch", None, data).await?;
    }
    host.drop_group_holds(group_id).await?;
    host.delete_group_data(group_id)?;
    host.forget_introductions(group_id)?;
    host.kv_delete(&roster_key)?;
    for key in LEAVE_KEYS.iter().chain(&REJOIN_KEYS) {
        host.kv_delete(&format!("{key}/{group_id}"))?;
    }
    close_invites(host, group_id, false)?;
    let epoch = host.epoch(group_id)?;
    host.update_group(
        group_id,
        &[
            ("name", Json::String(name.into())),
            ("purpose", Json::String(purpose.into())),
            ("policy", Json::Object(Vec::new())),
            ("status", Json::String("active".into())),
            ("out_of_sync", Json::Bool(false)),
            ("out_of_sync_reason", Json::Null),
            ("epoch", Json::Number(epoch.into())),
            ("last_own_commit_at", Json::Number(host.now().into())),
            ("msgs_since_commit", Json::Number(0.into())),
            ("hidden", Json::Bool(false)),
        ],
    )?;
    for row in host.outbox()? {
        if row.group_id.as_deref() == Some(group_id) {
            host.row_failed(&row, "rejoined").await?;
        }
    }
    host.sas_state_ended(group_id)?;
    host.forget_safety_later(group_id);
    Ok(Before {
        owner,
        members,
        known,
    })
}

/// This instance is back in `group_id` by re-sync (ADR-014), named `name` with
/// `purpose` by the core's metadata, and the group is read again from the core.
///
/// A rejoin is the human's: they accept an invite. This comes by itself, so
/// all that the runtime keeps of the group stays but a short list
/// ([`crate::store::membership::drop_for_return`]). Verification is reset, and
/// the open invites close: whoever takes one would join a group that nobody
/// confirmed yet. The messages that wait to be sent are sealed for the group as
/// it is now; one of a short-code run fails, as the run is over. Queued changes
/// of the group fail, decided on a view that is out of date, but for the
/// removals of connections that are ending. Members who are gone are gone as
/// after any commit: a connection a rule made with one has ended.
///
/// # Errors
///
/// The store's or the core's.
pub async fn returned<H: RejoinHost + ?Sized>(
    host: &H,
    group_id: &str,
    name: &str,
    purpose: &str,
) -> Result<(), GroupError> {
    let before = PolicyHost::members(host, group_id)?;
    let owner = PolicyHost::group(host, group_id)?.and_then(|g| owner_of(&g.policy));
    close_invites(host, group_id, false)?;
    host.drop_for_return(group_id)?;
    host.update_group(
        group_id,
        &[
            ("name", Json::String(name.into())),
            ("purpose", Json::String(purpose.into())),
            ("out_of_sync", Json::Bool(false)),
            ("out_of_sync_reason", Json::Null),
            ("last_own_commit_at", Json::Number(host.now().into())),
            ("msgs_since_commit", Json::Number(0.into())),
        ],
    )?;
    host.sas_state_ended(group_id)?;
    // Who is ending, before those who are gone have ended.
    let ending = super::ending(host, group_id)?;
    super::refresh(host, group_id)?;
    let gone = gone_since(&before, &PolicyHost::members(host, group_id)?);
    let events = host.instances_gone(group_id, &gone)?;
    host.notify_soon(events);
    let still = super::ending(host, group_id)?;
    for row in host.outbox()? {
        if row.group_id.as_deref() != Some(group_id) {
            continue;
        }
        if let Some(payload) = crate::send::to_seal_again(&row) {
            host.requeue(row.seq, &payload)?;
            continue;
        }
        match row.payload.get("intent") {
            Some(i) if removal_of(i, "remove", &still) => {
                let intent = Json::Object(vec![("intent".into(), i.clone())]);
                host.requeue(row.seq, &intent)?;
            }
            // Named by instances, which may have changed, or who is gone.
            Some(i)
                if ["remove", "remove_instances"]
                    .iter()
                    .any(|k| removal_of(i, k, &ending)) =>
            {
                host.replace_later(row.seq)?;
            }
            _ => host.row_failed(&row, "rejoined").await?,
        }
    }
    host.succession_after_return(group_id, owner.as_deref())?;
    host.end_connections_again(group_id)
}

/// The group that this instance came back to is confirmed: the connections are
/// settled by who is in it. A removal that waits for somebody whose connection
/// has ended by that isn't needed any more.
///
/// # Errors
///
/// The store's or the core's.
pub fn confirmed<H: RejoinHost + ?Sized>(host: &H, group_id: &str) -> Result<(), GroupError> {
    let mut gone = super::ending(host, group_id)?;
    host.end_connections_again(group_id)?;
    let still = super::ending(host, group_id)?;
    gone.retain(|identity| !still.contains(identity));
    for row in host.outbox()? {
        let of_gone = |i: &Json| {
            ["remove", "remove_instances"]
                .iter()
                .any(|kind| removal_of(i, kind, &gone))
        };
        if row.group_id.as_deref() == Some(group_id)
            && row.payload.get("intent").is_some_and(of_gone)
        {
            host.replace_later(row.seq)?;
        }
    }
    Ok(())
}

/// Whether `intent` is the removal `kind` of one of `identities`.
fn removal_of(intent: &Json, kind: &str, identities: &[String]) -> bool {
    let is_of = |id: &Json| matches!(id, Json::String(id) if identities.contains(id));
    super::is(intent.get("type"), kind) && intent.get("identity").is_some_and(is_of)
}

/// The instances of `before` that aren't in `now`, as a commit's summary names
/// the ones it removed.
fn gone_since(before: &[MemberRow], now: &[MemberRow]) -> Vec<Json> {
    let all = |members: &[MemberRow]| -> Vec<(String, String, String)> {
        members
            .iter()
            .flat_map(|m| {
                m.instances.iter().map(|i| {
                    (
                        m.identity.clone(),
                        super::instance_text(i, "instance_id"),
                        super::instance_text(i, "mailbox_id"),
                    )
                })
            })
            .collect()
    };
    let now = all(now);
    all(before)
        .into_iter()
        .filter(|i| !now.contains(i))
        .map(|(identity, instance_id, mailbox_id)| {
            object(vec![
                ("identity", Json::String(identity)),
                ("instance_id_hex", Json::String(instance_id)),
                ("mailbox_id", Json::String(mailbox_id)),
            ])
        })
        .collect()
}

/// After [`returned`]: a leave of the human's that was under way goes on in the
/// group as it is now. The time it is given counts from here, as nobody could
/// commit it before. Whether there is one.
///
/// # Errors
///
/// The store's or the core's.
pub async fn leave_again<H: RejoinHost + ?Sized>(
    host: &H,
    group_id: &str,
) -> Result<bool, GroupError> {
    if !super::leaving(host, group_id)? {
        return Ok(false);
    }
    let since = host.now().to_string();
    host.kv_set(&format!("leaving_since/{group_id}"), &since)?;
    super::propose_again(host, group_id).await?;
    Ok(true)
}

/// [`rejoined`] for a rejoin whose bookkeeping failed for good: only what
/// makes this instance a member again. The group is active, and a mismatch or
/// a leave of the old membership is over, so nothing takes the new
/// membership's keys for the old one's. A mismatch still waited for is told,
/// if its record reads.
///
/// # Errors
///
/// The store's.
pub async fn rejoined_unread<H: RejoinHost + ?Sized>(
    host: &H,
    group_id: &str,
) -> Result<(), GroupError> {
    if let Ok(Some(kept)) = host.kv(&super::mismatch_key(group_id))
        && let Ok(mut data) = crate::pyjson::loads(kept.as_bytes(), crate::limits::MAX_DEPTH)
        && matches!(data, Json::Object(_))
    {
        super::pop(&mut data, "at"); // when it was reported: not the event's
        host.emit(group_id, "sas_mismatch", None, data).await?;
    }
    for key in LEAVE_KEYS.iter().chain(&["sas_mismatch", "mismatch_leave"]) {
        host.kv_delete(&format!("{key}/{group_id}"))?;
    }
    host.update_group(group_id, &[("status", Json::String("active".into()))])
}

/// After a rejoin, once the group is read again from the core
/// (`GroupService.tell_rejoined`): the human hears what changed
/// (`group_rejoined`: who invited, by the identity that sent the Welcome
/// and the name it claimed, the owner before and after, who joined or went
/// meanwhile, who holds a role) and that every member is unverified again, so the short codes
/// are compared anew; the agent gets `rejoined`, as what it knew of the
/// group may not hold any more.
///
/// # Errors
///
/// The store's or the core's.
pub async fn tell_rejoined<H: RejoinHost + ?Sized>(
    host: &H,
    group_id: &str,
    before: &Before,
    inviter_name: &str,
) -> Result<(), GroupError> {
    let policy = PolicyHost::group(host, group_id)?.map(|g| g.policy);
    let owner_after = policy.as_ref().and_then(owner_of);
    let holders = holders(host, group_id, policy.as_ref(), &before.known)?;
    let now = identities(host, group_id)?;
    let names =
        |list: Vec<&String>| Json::Array(list.into_iter().cloned().map(Json::String).collect());
    let added = names(now.iter().filter(|m| !before.members.contains(m)).collect());
    let gone = names(before.members.iter().filter(|m| !now.contains(m)).collect());
    let or_null = |v: Option<String>| v.map_or(Json::Null, Json::String);
    let data = object(vec![
        ("inviter", or_null(host.welcome_sender(group_id)?)),
        ("inviter_name", Json::String(inviter_name.into())),
        ("owner_before", or_null(before.owner.clone())),
        ("owner_after", or_null(owner_after)),
        ("members_added", added),
        ("members_gone", gone),
        ("verification", Json::String("reset".into())),
        ("roles", Json::Array(holders)),
    ]);
    host.emit(group_id, "group_rejoined", None, data).await?;
    host.emit(group_id, "rejoined", None, Json::Object(Vec::new()))
        .await
}

fn holders<H: PolicyHost + ?Sized>(
    host: &H,
    group_id: &str,
    policy: Option<&serde_json::Value>,
    before: &Known,
) -> Result<Vec<Json>, GroupError> {
    let policy = policy.map_or(Json::Null, Json::from);
    let now = PolicyHost::members(host, group_id)?;
    Ok(role_holders(&policy, &now, before))
}

/// After a first join, once the group is read from the core: if this is an
/// instance of the owner and someone else holds a role, the human hears who
/// (`roles_held`). It saw none of what happened before, so it can't tell a
/// role left over from one that was granted, and has nothing to compare with.
///
/// # Errors
///
/// The store's.
pub async fn tell_roles_held<H: FollowupHost + ?Sized>(
    host: &H,
    group_id: &str,
) -> Result<(), GroupError> {
    let policy = PolicyHost::group(host, group_id)?.map(|g| g.policy);
    let me = host.me();
    if policy.as_ref().and_then(owner_of).as_deref() != Some(me) {
        return Ok(());
    }
    let holders = holders(host, group_id, policy.as_ref(), &Known::default())?;
    let own = Json::from(me);
    if holders.iter().all(|h| h.get("identity") == Some(&own)) {
        return Ok(());
    }
    let data = object(vec![("roles", Json::Array(holders))]);
    host.emit(group_id, "roles_held", None, data).await
}
