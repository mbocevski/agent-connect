//! The human's decisions on join requests (SPEC 6.2; the Python engine's
//! `approve`, `reject`, `_approve_join`, `_check_rule_still_approves` and
//! `join_approvals`): approving one reserves a use of its invite and queues
//! its Add, after checks in the Python's order (the request pending, the
//! mailbox it came from, the hour it waits, the invite open, room in the
//! group); a rule's approval is checked again before its Add is built
//! (ADR-007 Decision 1).
//!
//! Everything runs in the caller's transaction. A refusal keeps the status
//! it wrote on the way (a request that expired, an invite that closed), as
//! the Python's does; a failure of the store's leaves nothing of the step.
//!
//! **Human-only.** [`approve`], [`reject`] and [`join_approvals`] take a
//! [`Human`] proof, which only the human's token gives (`crate::tokens`),
//! so an agent's request, or a peer's message, can't admit anyone:
//!
//! ```compile_fail,E0061
//! # use agentconnect_runtime::{approvals::{self, ApproveHost}, platform::Tx};
//! fn approve_unproven(h: &dyn ApproveHost, tx: &mut dyn Tx) {
//!     let _ = approvals::approve(h, tx, "request", None);
//! }
//! ```
//!
//! The approval a join request's receipt makes on a standing rule's say,
//! and the rule's re-check before its Add, are this crate's alone: nothing
//! outside it can admit a request without the human or a rule.
//!
//! ```compile_fail,E0603
//! # use agentconnect_runtime::{approvals::{self, ApproveHost}, platform::Tx};
//! fn approve_unproven(h: &dyn ApproveHost, tx: &mut dyn Tx) {
//!     let _ = approvals::approve_join(h, tx, "request");
//! }
//! ```
//!
//! ```compile_fail,E0603
//! # use agentconnect_runtime::{approvals::{self, ApproveHost}, platform::Tx};
//! # use agentconnect_runtime::store::invites::Approval;
//! fn recheck(h: &dyn ApproveHost, tx: &mut dyn Tx, approval: &Approval) {
//!     let _ = approvals::rule_still_approves(h, tx, "group", approval);
//! }
//! ```

use agentconnect_core::JoinRequest;
use agentconnect_core::encoding::b64_decode;

use crate::device_key::{self, Pin, device_key};
use crate::envelope::inbox_sender;
use crate::errors::{ApiError, status_for};
use crate::evaluation::still_approves;
use crate::groups::{GroupError, role_of};
use crate::platform::{StorageError, Tx};
use crate::pyjson::Json;
use crate::resync::lost::WayBack;
use crate::rules::connections::{Ended, ended};
use crate::store::invites::{self, Approval, InviteRow};
use crate::store::{self, inbox, open_times, outbox, savepoint};
use crate::tokens::Human;
use crate::trust::{Introduced, Request, identity_fingerprint};

/// How long a join request waits for the human: past it, the request
/// expires (`APPROVAL_TIMEOUT_SECS`).
pub const APPROVAL_TIMEOUT_SECS: i64 = 3600;

/// What the approvals ask of the rest of the runtime: the services the
/// Python engine reaches through `self` that they don't own.
pub trait ApproveHost {
    /// The time now, in seconds.
    fn now(&self) -> i64;

    /// Whether the standing rules may decide (`RuleService.active`).
    fn rules_active(&self) -> bool;

    /// How many more members the group's policy admits (`GroupService.room`),
    /// or `None` with no limit.
    ///
    /// # Errors
    ///
    /// The group service's.
    fn room(&self, tx: &dyn Tx, group_id: &str) -> Result<Option<i64>, GroupError>;

    /// How it stands with this instance's own way back into the group, by which
    /// it knows whether there is one for others (ADR-014).
    ///
    /// # Errors
    ///
    /// The store's.
    fn way_back(&self, tx: &dyn Tx, group_id: &str) -> Result<WayBack, StorageError> {
        let _ = (tx, group_id);
        Ok(WayBack::Off)
    }

    /// The role above a member's that the group's policy gives `identity`, if
    /// any: only the human lets in a new device of theirs (SPEC 6.2 step 4).
    /// As the store has the policy, unless the host asks the core as well,
    /// which has a merged commit's first.
    ///
    /// # Errors
    ///
    /// The store's or the core's.
    fn role_held(
        &self,
        tx: &dyn Tx,
        group_id: &str,
        identity: &str,
    ) -> Result<Option<&'static str>, GroupError> {
        Ok(role_held(tx, group_id, identity)?)
    }

    /// The introduction a decision used, for its re-check
    /// (`introductions.used_by`).
    ///
    /// # Errors
    ///
    /// The store's.
    fn used_by(&self, tx: &dyn Tx, intro_id: Option<&str>)
    -> Result<Vec<Introduced>, StorageError>;

    /// Withdraw a join a rule approved whose lifetime passed
    /// (`RuleService.withdraw_join`), in this transaction.
    ///
    /// # Errors
    ///
    /// The store's.
    fn withdraw_join(
        &self,
        tx: &mut dyn Tx,
        group_id: &str,
        identity: &str,
        request_id: &str,
    ) -> Result<(), StorageError>;

    /// A row was queued: the outbox looks again once the transaction
    /// commits (`_outbox_wake`).
    fn wake_outbox(&self);
}

/// A refusal with `code` and `message`, at its code's status.
fn refuse(code: &str, message: &str) -> GroupError {
    GroupError::Refused(ApiError::new(status_for(code), code, message))
}

/// A step's failure, in a savepoint: the store's, or the group service's.
struct Failed(GroupError);

impl From<StorageError> for Failed {
    fn from(e: StorageError) -> Self {
        Failed(failed(&e))
    }
}

fn failed(e: &StorageError) -> GroupError {
    GroupError::Failed(e.to_string())
}

/// A step whose refusals keep what it wrote: run in a savepoint that only a
/// failure rolls back.
fn step<R>(
    tx: &mut dyn Tx,
    f: impl FnOnce(&mut dyn Tx) -> Result<Result<R, GroupError>, Failed>,
) -> Result<R, GroupError> {
    savepoint(tx, f).map_err(|Failed(e)| e)?
}

/// Whether the human made this invite for one device, by its key: their word
/// for that device. A pin by instance id, from 0.2.1 or earlier, isn't: any
/// copy of the identity key can use the id.
pub(crate) fn pinned_to_key(invite: &InviteRow) -> bool {
    invite.replica
        && invite
            .instance
            .as_deref()
            .is_some_and(|pinned| matches!(Pin::stored(pinned), Pin::Key(_)))
}

/// The signing key of a stored request's joiner, which was verified when it
/// came. `None` for one that can't be read: it is shown without a device key
/// and never matches one.
fn stored_key(request: &str) -> Option<[u8; 32]> {
    let raw = b64_decode(request, "approvals.request").ok()?;
    JoinRequest::from_json(&raw).ok()?.signing_key().ok()
}

/// The human named the device they expect: the pending request `request_id`
/// must come from the one with that device key (SPEC §6.2 step 4). For the
/// transaction that approves it, before [`approve`].
///
/// # Errors
///
/// `bad_request` for text that is no device key, which the refusal doesn't
/// repeat; `not_found`; `device_mismatch`, and the request stays pending; the
/// store's.
pub fn expect_device(tx: &dyn Tx, request_id: &str, expected: &str) -> Result<(), GroupError> {
    let Some(expected) = device_key::parse(expected) else {
        return Err(refuse(
            "bad_request",
            "device_key must be a device key (device:v0: and 43 characters), as `agentconnect \
             status` prints it on that device",
        ));
    };
    let approval = invites::approval(tx, request_id).map_err(|e| failed(&e))?;
    let Some(approval) = approval.filter(|a| a.status == "pending") else {
        return Err(refuse("not_found", "no such pending request"));
    };
    if stored_key(&approval.request) != Some(expected) {
        return Err(refuse(
            "device_mismatch",
            "this request comes from another device than the one you named: reject it unless \
             you know why. It stays pending",
        ));
    }
    Ok(())
}

/// Whether `invite` takes no more joins: not open, expired, or every use
/// taken, counting approvals under way (`_invite_closed`).
///
/// # Errors
///
/// The store's.
pub fn invite_closed(tx: &dyn Tx, invite: &InviteRow, now: i64) -> Result<bool, StorageError> {
    Ok(invite.status != "open"
        || now >= invite.expires_at
        || invites::uses_taken(tx, &invite.invite_id)? >= invite.max_uses)
}

/// **Human-only.** The human approves join request `request_id`
/// (`approve`, after its check for a knock, which is the knock service's):
/// its Add is queued, and a revoke of the human's no longer holds this
/// identity's next joins here. `purpose` is for knocks only.
///
/// # Errors
///
/// A refusal of `approve_join`'s, `bad_request` for a purpose, or a
/// failure.
pub fn approve(
    h: &dyn ApproveHost,
    tx: &mut dyn Tx,
    request_id: &str,
    purpose: Option<&str>,
    _human: &Human<'_>,
) -> Result<Json, GroupError> {
    if purpose.is_some() {
        return Err(refuse("bad_request", "purpose is for knocks only"));
    }
    step(tx, |tx| {
        let approval = match approved(h, tx, request_id, false) {
            Ok(approval) => approval,
            Err(refused @ GroupError::Refused(_)) => return Ok(Err(refused)),
            Err(e @ (GroupError::Failed(_) | GroupError::Corrupt(_) | GroupError::Locked)) => {
                return Err(Failed(e));
            }
        };
        // The human lets this identity back in: a revoke of theirs no
        // longer holds its next joins here (a rule's included).
        store::trust::forget_revoked(tx, &approval.group_id, &approval.identity)?;
        Ok(Ok(Json::Object(vec![(
            "status".into(),
            Json::String("approving".into()),
        )])))
    })
}

/// **Human-only.** The human rejects join request `request_id` (`reject`,
/// after its check for a knock). The peer isn't told.
///
/// # Errors
///
/// `not_found` unless it is pending, or the store's failure.
pub fn reject(tx: &mut dyn Tx, request_id: &str, _human: &Human<'_>) -> Result<Json, GroupError> {
    let pending = invites::approval(&*tx, request_id)
        .map_err(|e| failed(&e))?
        .is_some_and(|a| a.status == "pending");
    if !pending {
        return Err(refuse("not_found", "no such pending request"));
    }
    invites::set_approval_status(tx, request_id, "rejected").map_err(|e| failed(&e))?;
    Ok(Json::Object(vec![(
        "status".into(),
        Json::String("rejected".into()),
    )]))
}

/// Commit the Add of a verified join request (`_approve_join`): it reserves
/// one of the invite's uses before its Add is queued (SPEC 6.2 step 1), so a
/// single-use link admits one joiner even when two redemptions arrive
/// together. A request that expired, or whose invite closed, is marked so
/// and refused; a full group, or one that lists the joiner already, refuses
/// and leaves it pending.
///
/// For a setting's or a standing rule's approval: the queued Add says that the
/// human wasn't asked, for [`role_needs_human`].
///
/// # Errors
///
/// `not_found`, `expired`, `invite_not_open`, `already_member`,
/// `removal_pending` or `group_full`, or a failure.
#[cfg_attr(
    not(feature = "sqlite"),
    allow(dead_code, reason = "only the native node takes join requests yet")
)]
pub(crate) fn approve_join(
    h: &dyn ApproveHost,
    tx: &mut dyn Tx,
    request_id: &str,
) -> Result<(), GroupError> {
    approved(h, tx, request_id, true).map(drop)
}

/// `approve_join`, and the approval it approved; `unasked` if no human did.
fn approved(
    h: &dyn ApproveHost,
    tx: &mut dyn Tx,
    request_id: &str,
    unasked: bool,
) -> Result<Approval, GroupError> {
    step(tx, |tx| {
        let approval = match invites::approval(&*tx, request_id)? {
            Some(a) if a.status == "pending" => a,
            _ => return Ok(Err(refuse("not_found", "no such pending request"))),
        };
        if !from_its_mailbox(&*tx, &approval)? {
            invites::set_approval_status(tx, request_id, "expired")?;
            let msg = "the request didn't come from the mailbox it names";
            return Ok(Err(refuse("expired", msg)));
        }
        if store::membership::is_unconfirmed(&*tx, &approval.group_id)? {
            // The request stays: it can be approved once the group is confirmed.
            return Ok(Err(crate::groups::resync_unconfirmed().into()));
        }
        let now = h.now();
        if join_request_lapsed(&*tx, now, &approval)? {
            invites::set_approval_status(tx, request_id, "expired")?;
            let msg = "the approval window (1 hour) has passed";
            return Ok(Err(refuse("expired", msg)));
        }
        let open = match invites::invite(&*tx, &approval.invite_id)? {
            Some(invite) => !invite_closed(&*tx, &invite, now)?,
            None => false,
        };
        if !open {
            invites::set_approval_status(tx, request_id, "rejected")?;
            let msg = "the invite has no uses left or expired";
            return Ok(Err(refuse("invite_not_open", msg)));
        }
        if listed(&*tx, &approval.group_id, &approval.mailbox_id)? {
            // The core would refuse the Add (SPEC 9.2, "One leaf per
            // instance"). It may have lost the group and ask to rejoin: the
            // request is good once the member is removed.
            return Ok(Err(if removal_pending(&*tx, &approval.group_id)? {
                let msg = "the member's removal isn't merged yet: approve again once it is";
                refuse("removal_pending", msg)
            } else if is_owners(&*tx, &approval)? {
                let way = h.way_back(&*tx, &approval.group_id)?;
                let msg = crate::groups::owners_device(&approval.group_id, &way);
                let msg = format!("this instance is still listed as a member, and {msg}");
                refuse(ALREADY_MEMBER, &msg)
            } else {
                let msg = "this instance is still listed as a member: if it can't use the \
                           group any more, someone who may remove members has to remove it \
                           first (an instance of the owner: only another instance of the \
                           owner), then approve again";
                refuse(ALREADY_MEMBER, msg)
            }));
        }
        let room = h.room(&*tx, &approval.group_id).map_err(Failed)?;
        if room.is_some_and(|r| r < 1) {
            // The core would refuse the Add (SPEC 9.2). The request stays
            // pending: removing a member makes room before it lapses.
            return Ok(Err(if removal_pending(&*tx, &approval.group_id)? {
                let msg = "a removal from the group isn't merged yet: approve again once it is";
                refuse("removal_pending", msg)
            } else {
                let msg = "the group is full (its policy's max_members): remove someone first";
                refuse("group_full", msg)
            }));
        }
        invites::set_approval_status(tx, request_id, "approving")?;
        let intent = Json::Object(vec![
            ("type".into(), Json::String("add".into())),
            ("request_id".into(), Json::String(request_id.into())),
        ]);
        let mut payload = vec![("intent".into(), intent)];
        if unasked {
            // Beside the intent: the same Add asked for again has an equal one.
            payload.push((outbox::UNASKED.into(), Json::Bool(true)));
        }
        let payload = Json::Object(payload);
        outbox::enqueue(tx, "commit", Some(&approval.group_id), &payload, now)?;
        h.wake_outbox();
        Ok(Ok(approval))
    })
}

/// Whether the joiner is of the identity that owns the group.
fn is_owners(tx: &dyn Tx, approval: &Approval) -> Result<bool, StorageError> {
    let group = store::groups::get(tx, &approval.group_id)?;
    Ok(group.is_some_and(|g| g.policy["owner"] == approval.identity.as_str()))
}

/// The refusal of an approval whose joiner is in the group already.
pub(crate) const ALREADY_MEMBER: &str = "already_member";

/// Whether the instance with this mailbox is a member already, as far as
/// this node's record goes. No Add of it can be built.
///
/// # Errors
///
/// The store's.
pub(crate) fn listed(tx: &dyn Tx, group_id: &str, mailbox_id: &str) -> Result<bool, StorageError> {
    let mailbox = Some(mailbox_id);
    Ok(store::members::of(tx, group_id)?
        .iter()
        .flat_map(|m| &m.instances)
        .any(|i| i.get("mailbox_id").and_then(serde_json::Value::as_str) == mailbox))
}

/// The fields that tell the human of a request under this runtime's own
/// identity (SPEC 6.2 step 4): its device key, and, unless they pinned the
/// invite to that key (`named`), what it claims and what to do. Only the
/// human lets a device in that they didn't name.
#[must_use]
pub fn own_identity_fields(sig_key: Option<&[u8; 32]>, named: bool) -> Vec<(String, Json)> {
    let mut fields = vec![(
        "device_key".into(),
        sig_key.map_or(Json::Null, |key| Json::String(device_key(key))),
    )];
    if !named {
        fields.extend([
            ("claims".into(), Json::String("own_identity".into())),
            (
                "warning".into(),
                Json::String(
                    "This comes from a device that claims to be you: it uses your agent's own \
                 identity. Approve it only if you are adding this device yourself, and only if \
                 its device key is the one that `agentconnect status` prints on that device. \
                 If that device prints none, update AgentConnect there first: don't go by the \
                 instance id, which any copy of your identity key can use. If you aren't \
                 adding a device, reject it: someone may have a copy of your identity key. To \
                 add your own devices without this question, use a replica invite pinned to \
                 the device key of each."
                        .into(),
                ),
            ),
        ]);
    }
    fields
}

/// [`ApproveHost::role_held`] by the store's copy of the policy. The policy
/// decides, not the member list: an admin who is away still is one.
///
/// # Errors
///
/// The store's.
pub(crate) fn role_held(
    tx: &dyn Tx,
    group_id: &str,
    identity: &str,
) -> Result<Option<&'static str>, StorageError> {
    let group = store::groups::get(tx, group_id)?;
    let role = group.map(|g| role_of(&Json::from(&g.policy), identity));
    Ok(role.filter(|role| *role != "member"))
}

/// The fields that tell the human of a request under the identity of the
/// group's owner or of an admin, as `role` says: its device key, what it
/// claims and what to do.
pub(crate) fn role_holder_fields(role: &str, sig_key: Option<&[u8; 32]>) -> Vec<(String, Json)> {
    let whose = if role == "owner" {
        "the group's owner"
    } else {
        "an admin of the group"
    };
    let warning = format!(
        "This would be another device of {whose}, with everything that the {role} may do in the \
         group. Approve it only if the {role} told you, in a way you trust, that they are adding \
         this device, and only if its device key is the one that `agentconnect status` prints on \
         it. If you can't ask them, reject it."
    );
    vec![
        (
            "device_key".into(),
            sig_key.map_or(Json::Null, |key| Json::String(device_key(key))),
        ),
        ("claims".into(), Json::String(format!("group_{role}"))),
        ("warning".into(), Json::String(warning)),
    ]
}

/// Who asks to join, as `pending_approval` tells the human: `waiting` is how
/// many requests on the invite claim this identity.
pub(crate) fn asked_by(
    request_id: &str,
    identity: &str,
    instance_id: Option<&str>,
    mailbox_id: &str,
    display_name: &str,
    waiting: i64,
) -> Vec<(String, Json)> {
    let text = |s: &str| Json::String(s.into());
    vec![
        ("request_id".into(), text(request_id)),
        ("identity".into(), text(identity)),
        ("instance_id".into(), instance_id.map_or(Json::Null, text)),
        ("mailbox_id".into(), text(mailbox_id)),
        ("display_name".into(), text(display_name)),
        ("display_name_verified".into(), Json::Bool(false)),
        ("identity_requests".into(), Json::Number(waiting.into())),
    ]
}

/// Before the Add of a join that nobody was asked about is built: its
/// identity may have become the group's owner or an admin since. Then the
/// request goes back to the human, the reserved use of the invite with it, a
/// rule's connection ended and its queued Add failed, all together. The answer
/// is the `pending_approval` that the caller tells the human in the same
/// transaction, before it refuses the Add as [`needs_human`]. A join that the
/// human approved stands (`None`), and so does one on an invite that they
/// pinned to the device's key ([`pinned_to_key`]).
///
/// # Errors
///
/// A failure.
pub(crate) fn role_needs_human(
    h: &dyn ApproveHost,
    tx: &mut dyn Tx,
    group_id: &str,
    approval: &Approval,
) -> Result<Option<Json>, GroupError> {
    step(tx, |tx| {
        let (request_id, identity) = (&approval.request_id, &approval.identity);
        if !outbox::added_unasked(&*tx, request_id)? {
            return Ok(Ok(None));
        }
        let Some(role) = h.role_held(&*tx, group_id, identity).map_err(Failed)? else {
            return Ok(Ok(None));
        };
        let invite = invites::invite(&*tx, &approval.invite_id)?;
        if invite.as_ref().is_some_and(pinned_to_key) {
            return Ok(Ok(None));
        }
        invites::set_approval_status(tx, request_id, "pending")?;
        let auto = store::trust::autos(&*tx, group_id)?.remove(identity.as_str());
        if auto.is_some_and(|a| &a.request_id == request_id && a.ended_at.is_none()) {
            ended(tx, group_id, identity, Ended::NotAdded, h.now())?;
        }
        outbox::fail_queued_add(tx, request_id)?;
        tracing::info!("join_needs_human");
        let since = h.now().saturating_sub(APPROVAL_TIMEOUT_SECS);
        let waiting = invites::pending_approvals_of(&*tx, &approval.invite_id, identity, since)?;
        let mut told = asked_by(
            request_id,
            identity,
            approval.instance_id.as_deref(),
            &approval.mailbox_id,
            &approval.display_name,
            waiting,
        );
        let key = stored_key(&approval.request);
        told.extend(role_holder_fields(role, key.as_ref()));
        Ok(Ok(Some(Json::Object(told))))
    })
}

/// The refusal of an Add whose request went back to the human
/// ([`role_needs_human`]).
pub(crate) fn needs_human() -> GroupError {
    refuse(
        "needs_human",
        "a new device of the group's owner or an admin needs a person's approval",
    )
}

/// End the open join requests to the group from the instances with these
/// `mailboxes`, which a commit has just added: made before that, none can
/// bring the instance back, since its node refuses a Welcome for a group it
/// knows that the request didn't name (SPEC 9.2, "Rejoining"). An Add that is
/// built already, the commit's own, isn't touched. The requests of an instance
/// that left or was removed stay: it may have asked to rejoin before the
/// commit that takes it out.
///
/// # Errors
///
/// The store's.
#[cfg_attr(
    not(feature = "sqlite"),
    allow(dead_code, reason = "only the native node takes join requests yet")
)]
pub(crate) fn end_requests_of(
    tx: &mut dyn Tx,
    group_id: &str,
    mailboxes: &[String],
) -> Result<(), StorageError> {
    if mailboxes.is_empty() {
        return Ok(());
    }
    let theirs = |a: &Approval| a.group_id == group_id && mailboxes.contains(&a.mailbox_id);
    for a in invites::approvals(&*tx, "pending")? {
        if theirs(&a) {
            invites::set_approval_status(tx, &a.request_id, "expired")?;
        }
    }
    for a in invites::approvals(&*tx, "approving")? {
        if theirs(&a) && !built(&*tx, &a)? {
            invites::set_approval_status(tx, &a.request_id, "expired")?;
        }
    }
    Ok(())
}

/// Withdraw the approved joins of `identity` whose Add isn't in yet, whoever
/// approved them; how many. Each approval expires, which gives its use of the
/// invite back, and a rule's connection ends. An Add that is on its way is
/// undone once it lands ([`join_withdrawn`]). The groups too in which the
/// connection is held instead of ended, as they aren't confirmed and the Add may
/// be in the real one: the caller queues the removal there.
///
/// # Errors
///
/// The store's.
pub(crate) fn withdraw_of(
    tx: &mut dyn Tx,
    identity: &str,
    now: i64,
) -> Result<(i64, Vec<String>), StorageError> {
    let (mut withdrawn, mut held) = (0, Vec::new());
    for a in invites::approvals(&*tx, "approving")? {
        if a.identity != identity {
            continue;
        }
        invites::set_approval_status(tx, &a.request_id, "expired")?;
        let auto = store::trust::autos(&*tx, &a.group_id)?.remove(identity);
        if auto.is_some_and(|c| c.request_id == a.request_id && c.ended_at.is_none()) {
            let why = Ended::TakenBack(&a.request_id, &[]);
            if !ended(tx, &a.group_id, identity, why, now)? {
                held.push(a.group_id.clone());
            }
        }
        outbox::fail_queued_add(tx, &a.request_id)?;
        withdrawn += 1;
    }
    Ok((withdrawn, held))
}

/// Whether the Add of an approved request isn't waiting to be built any
/// more: its queued row has the commit, or is gone.
fn built(tx: &dyn Tx, approval: &Approval) -> Result<bool, StorageError> {
    let id = approval.request_id.as_str();
    Ok(!outbox::in_state(tx, "queued")?.iter().any(|row| {
        let intent = row.payload.get("intent");
        let of = |key: &str| intent.and_then(|i| i.get(key));
        row.kind == "commit"
            && row.payload.get("env").is_none()
            && matches!(of("type"), Some(Json::String(k)) if k == "add")
            && matches!(of("request_id"), Some(Json::String(r)) if r == id)
    }))
}

/// A join request's approval refused unless it came from the mailbox it
/// names (`_check_approval_sender`): marked `expired`, then refused, as
/// before its Add is built.
///
/// # Errors
///
/// `expired`, or the store's (which keeps nothing).
pub(crate) fn check_approval_sender(
    tx: &mut dyn Tx,
    approval: &Approval,
) -> Result<(), GroupError> {
    step(tx, |tx| {
        if from_its_mailbox(&*tx, approval)? {
            return Ok(Ok(()));
        }
        invites::set_approval_status(tx, &approval.request_id, "expired")?;
        let msg = "the request didn't come from the mailbox it names";
        Ok(Err(refuse("expired", msg)))
    })
}

/// Whether a join request came from the mailbox it names
/// (`_check_approval_sender`, SPEC 6.2 step 3): its inbox row is keyed by
/// the envelope's sender in the join requests' key space, or, recorded by a
/// daemon before that key space, by the mailbox alone.
fn from_its_mailbox(tx: &dyn Tx, approval: &Approval) -> Result<bool, StorageError> {
    let envelope = serde_json::json!({"kind": "join_request", "sender": approval.mailbox_id});
    let sender = inbox_sender(&envelope);
    Ok(inbox::state(tx, &sender, &approval.request_id)?.is_some()
        || inbox::state(tx, &approval.mailbox_id, &approval.request_id)?.is_some())
}

/// Whether this instance queued a removal from `group_id` that isn't merged
/// yet (`_removal_pending`): a queued commit whose intent is a removal.
fn removal_pending(tx: &dyn Tx, group_id: &str) -> Result<bool, StorageError> {
    for row in outbox::in_state(tx, "queued")? {
        if row.kind != "commit" || row.group_id.as_deref() != Some(group_id) {
            continue;
        }
        // `(payload.get("intent") or {}).get("type")`: no intent, or a
        // falsy one, is none; anything else that isn't an object is the
        // Python's failure.
        let kind = match row.payload.get("intent") {
            Some(intent @ Json::Object(_)) => intent.get("type"),
            None | Some(Json::Null | Json::Bool(false)) => None,
            Some(Json::Number(n)) if n.as_f64() == Some(0.0) => None,
            Some(Json::String(s)) if s.is_empty() => None,
            Some(Json::Array(a)) if a.is_empty() => None,
            Some(_) => return Err(StorageError::Corrupt("outbox.payload intent".into())),
        };
        if matches!(kind, Some(Json::String(k)) if k == "remove" || k == "remove_instances") {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Before the Add of a join a standing rule approved is built
/// (`_check_rule_still_approves`): the rule must still approve it, as it was
/// when it decided (ADR-007 Decision 1). A connection whose lifetime passed
/// is withdrawn; one the rule no longer approves (disabled, narrowed or
/// replaced while the commit waited) goes back to the human, the reserved
/// use of the invite with it, its connection ended and its queued Add
/// failed, all together.
///
/// # Errors
///
/// `lifetime` or `rule_withdrawn`, or a failure.
pub(crate) fn rule_still_approves(
    h: &dyn ApproveHost,
    tx: &mut dyn Tx,
    group_id: &str,
    approval: &Approval,
) -> Result<(), GroupError> {
    step(tx, |tx| {
        let (request_id, identity) = (&approval.request_id, &approval.identity);
        let auto = store::trust::autos(&*tx, group_id)?.remove(identity.as_str());
        let Some(auto) = auto.filter(|a| &a.request_id == request_id && a.ended_at.is_none())
        else {
            return Ok(Ok(()));
        };
        let now = h.now();
        if crate::rules::connections::lapsed(&*tx, &auto, now)? {
            // Its lifetime passed before the Add: the connection is over.
            h.withdraw_join(tx, group_id, identity, request_id)?;
            let msg = "the connection's lifetime passed before its Add";
            return Ok(Err(refuse("lifetime", msg)));
        }
        let request = join_request_of(h, &*tx, approval, auto.intro_id.as_deref())?;
        let active = h.rules_active();
        if still_approves(&*tx, &request, &auto.rule, &auto.rule_hash, active, false)? {
            return Ok(Ok(()));
        }
        invites::set_approval_status(tx, request_id, "pending")?;
        ended(tx, group_id, identity, Ended::NotAdded, now)?;
        // In the same step: the intent can't stay queued for a retry to
        // build.
        outbox::fail_queued_add(tx, request_id)?;
        tracing::info!("join_rule_withdrawn");
        Ok(Err(refuse(
            "rule_withdrawn",
            "the rule no longer approves this request",
        )))
    })
}

/// Whether a join whose Add the relay accepted may no longer be admitted
/// (`_join_withdrawn`): no longer being approved, or, for a rule's
/// approval, its connection ending or ended, past its lifetime, or its rule
/// no longer approving it as it was when it decided. A human's approval
/// (no connection, or another request's) stands. `tier_lifetime`: the
/// restricted tier's connection lifetime for the group, if it is a tier's.
///
/// # Errors
///
/// The store's.
#[cfg(feature = "sqlite")]
pub(crate) fn join_withdrawn(
    h: &dyn ApproveHost,
    tx: &dyn Tx,
    group_id: &str,
    approval: &Approval,
    tier_lifetime: Option<i64>,
) -> Result<bool, StorageError> {
    if approval.status != "approving" {
        return Ok(true);
    }
    let auto = store::trust::autos(tx, group_id)?.remove(approval.identity.as_str());
    let Some(auto) = auto.filter(|a| a.request_id == approval.request_id) else {
        return Ok(false); // the human's approval
    };
    if auto.ending.is_some() {
        return Ok(true); // revoked, or its rule disabled with its connections
    }
    let ends = crate::rules::connections::ends_at_with(tx, &auto, tier_lifetime, h.now())?;
    if auto.ended_at.is_some() || ends.is_some_and(|at| h.now() >= at) {
        return Ok(true);
    }
    let request = join_request_of(h, tx, approval, auto.intro_id.as_deref())?;
    let active = h.rules_active();
    Ok(!still_approves(
        tx,
        &request,
        &auto.rule,
        &auto.rule_hash,
        active,
        false,
    )?)
}

/// A rule's view of an approved join, as it decided on it
/// (`_join_request_of`): its invite's `--pinned-only` included. An invite
/// gone since reads as an ordinary one, which the `pinned` rule doesn't
/// cover, so the re-check fails closed.
fn join_request_of(
    h: &dyn ApproveHost,
    tx: &dyn Tx,
    approval: &Approval,
    intro_id: Option<&str>,
) -> Result<Request, StorageError> {
    let invite = invites::invite(tx, &approval.invite_id)?;
    Ok(Request {
        via: "join".into(),
        identity: approval.identity.clone(),
        invite_id: Some(approval.invite_id.clone()),
        pinned_only: invite.as_ref().is_some_and(|i| i.pinned_only),
        or_introduced: invite.as_ref().is_some_and(|i| i.or_introduced),
        introductions: h.used_by(tx, intro_id)?,
        ..Request::default()
    })
}

/// Whether the join request `a` waited past its hour at `now`
/// (`APPROVAL_TIMEOUT_SECS`), by the clock or by what the runtime has run
/// ([`open_times::counted`]): it expires rather than wait. The one rule for the
/// approvals list, an approval and the daemon's status.
///
/// # Errors
///
/// The store's.
pub(crate) fn join_request_lapsed(
    tx: &dyn Tx,
    now: i64,
    a: &Approval,
) -> Result<bool, StorageError> {
    let ran = open_times::counted(tx, &open_times::join_request(&a.request_id), a.received_at)?;
    Ok(now.saturating_sub(a.received_at).max(ran) > APPROVAL_TIMEOUT_SECS)
}

/// Expire the join requests that waited past their hour at `now`
/// (`join_approvals`' writes): what listing the approvals does first, for
/// the approvals list and the daemon's status alike.
///
/// # Errors
///
/// The store's.
pub(crate) fn expire_lapsed(tx: &mut dyn Tx, now: i64) -> Result<(), StorageError> {
    for a in invites::approvals(&*tx, "pending")? {
        if join_request_lapsed(&*tx, now, &a)? {
            invites::set_approval_status(tx, &a.request_id, "expired")?;
        }
    }
    Ok(())
}

/// **Human-only.** The join requests waiting for the human (`join_approvals`), oldest
/// first; one waiting past the hour expires instead. Each with how many
/// requests on its invite claim its identity: more than one means someone
/// else may hold one of its KeyPackages (docs/groups.md). With a warning if
/// it claims `me`, this runtime's identity ([`own_identity_fields`]), or that
/// of the group's owner or an admin.
///
/// # Errors
///
/// A failure, also for an identity that isn't one.
pub fn join_approvals(
    h: &dyn ApproveHost,
    tx: &mut dyn Tx,
    me: &str,
    _human: &Human<'_>,
) -> Result<Vec<Json>, GroupError> {
    step(tx, |tx| {
        let now = h.now();
        expire_lapsed(tx, now)?;
        let mut out = Vec::new();
        for a in invites::approvals(&*tx, "pending")? {
            let fingerprint = identity_fingerprint(&a.identity)
                .map_err(|_| StorageError::Corrupt("approvals.identity".into()))?;
            let since = now.saturating_sub(APPROVAL_TIMEOUT_SECS);
            let claims = invites::pending_approvals_of(&*tx, &a.invite_id, &a.identity, since)?;
            let own = a.identity == me;
            let holds = if own {
                None
            } else {
                h.role_held(&*tx, &a.group_id, &a.identity)
                    .map_err(Failed)?
            };
            let key = (own || holds.is_some())
                .then(|| stored_key(&a.request))
                .flatten();
            let mut fields = vec![
                ("request_id".into(), Json::String(a.request_id)),
                ("group_id".into(), Json::String(a.group_id)),
                ("identity".into(), Json::String(a.identity)),
                ("display_name".into(), Json::String(a.display_name)),
                ("received_at".into(), Json::Number(a.received_at.into())),
                ("mailbox_id".into(), Json::String(a.mailbox_id)),
                (
                    "instance_id".into(),
                    a.instance_id.map_or(Json::Null, Json::String),
                ),
                ("kind".into(), Json::String("join".into())),
                ("display_name_verified".into(), Json::Bool(false)),
                ("fingerprint".into(), Json::String(fingerprint)),
                ("identity_requests".into(), Json::Number(claims.into())),
            ];
            if own {
                let invite = invites::invite(&*tx, &a.invite_id)?;
                let named = invite.as_ref().is_some_and(pinned_to_key);
                fields.extend(own_identity_fields(key.as_ref(), named));
            } else if let Some(role) = holds {
                fields.extend(role_holder_fields(role, key.as_ref()));
            }
            out.push(Json::Object(fields));
        }
        Ok(Ok(out))
    })
}

/// The crate's own approval paths, for the tests (the `testing` feature):
/// never in a production build.
#[cfg(any(test, feature = "testing"))]
pub mod testing {
    use super::{Approval, ApproveHost, GroupError, Tx};

    /// `approve_join`.
    ///
    /// # Errors
    ///
    /// Its.
    pub fn approve_join(
        h: &dyn ApproveHost,
        tx: &mut dyn Tx,
        request_id: &str,
    ) -> Result<(), GroupError> {
        super::approved(h, tx, request_id, false).map(drop)
    }

    /// `rule_still_approves`.
    ///
    /// # Errors
    ///
    /// Its.
    pub fn rule_still_approves(
        h: &dyn ApproveHost,
        tx: &mut dyn Tx,
        group_id: &str,
        approval: &Approval,
    ) -> Result<(), GroupError> {
        super::rule_still_approves(h, tx, group_id, approval)
    }
}
