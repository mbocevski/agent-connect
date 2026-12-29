//! The door owner's approval of a knock (`KnockService`'s approvals, SPEC
//! 6.6.4): what waits for the human, the human's and a standing rule's
//! approval (a new group, hidden until the knocker is in, its Add queued),
//! what lapses, and an approval that can't be completed.

use std::cell::Cell;

use agentconnect_core::encoding::{b64, b64_decode};
use serde_json::Value;

use super::{
    Abort, KnockAudit, KnockOwnerHost, OwnerError, OwnerKnocks, event, in_tx, n, obj, opt, s,
};
use crate::emit::Event;
use crate::errors::ApiError;
use crate::inbound::{Failure, Kind};
use crate::introductions;
use crate::platform::{StorageError, Tx};
use crate::pyjson::Json;
use crate::rules::connections::{self, Ended};
use crate::store::knocks::{self, Decision, KnockRequestRow};
use crate::store::membership::{self, NewGroup};
use crate::store::trust::{self as trust_store, AutoConnection};
use crate::store::{groups, invites, knockers, listings, members, outbox, savepoint};
use crate::tokens::Human;
use crate::trust::{MAX_PURPOSE_CHARS, identity_fingerprint, one_line};

/// No Add, and no Welcome, this close to a deadline (`ADD_MARGIN_SECS`).
pub const ADD_MARGIN_SECS: i64 = 60;

/// How long after its `ts` a knocker waits for its Welcome (`GIVE_UP_SECS`,
/// SPEC 6.6.6: the knock's lifetime and the clock skew it allows).
#[allow(clippy::cast_possible_wrap)] // far below i64::MAX
pub const GIVE_UP_SECS: i64 = (agentconnect_core::knock::KNOCK_LIFETIME_SECS
    + agentconnect_core::knock::KNOCK_FUTURE_SECS) as i64;

/// Why an approval failed that added somebody who can't be told: a row that
/// doesn't read. They may still be in the group.
const KNOCKER_UNKNOWN: &str = "knocker_unknown";
/// The knocker is in the group, but the core couldn't note their removal, so it
/// isn't queued.
const NOT_NOTED: &str = "not_noted";

/// The failpoint between the core's new group and its rows.
const AFTER_GROUP: &str = "knock_approve.after_group";

fn api(status: u16, code: &str, message: &str) -> OwnerError {
    ApiError::new(status, code, message).into()
}

fn not_pending() -> OwnerError {
    api(404, "not_found", "no such pending request")
}

/// A stored value that can't be what it is: the row fails, never retried.
fn corrupt(what: &str) -> StorageError {
    StorageError::Corrupt(what.to_owned())
}

/// An event that could not be recorded, as the store's failure: the
/// caller's transaction is rolled back with it.
fn aborted(a: Abort) -> StorageError {
    match a {
        Abort::Storage(e) => e,
        Abort::Event(f) => StorageError::Backend(f.reason),
    }
}

/// A listing's description, the default purpose of its group (`_purpose`):
/// none for no description.
fn description(content: &str) -> Result<String, StorageError> {
    let parsed: Value = serde_json::from_str(content).map_err(|_| corrupt("listings.content"))?;
    match parsed.as_object().map(|o| o.get("description")) {
        Some(None) => Ok(String::new()),
        Some(Some(Value::String(d))) => Ok(d.clone()),
        _ => Err(corrupt("listings.content")),
    }
}

/// What this runtime already knows about a knocker (`_known`): the active
/// groups it shares with it, and those where the human verified it.
fn known(tx: &dyn Tx, identity: &str) -> Result<Json, StorageError> {
    let shared = shared(tx, identity)?;
    let verified = shared.iter().filter(|g| g.verified);
    Ok(obj(vec![
        ("groups", n(i64::try_from(shared.len()).unwrap_or(i64::MAX))),
        (
            "verified_in",
            Json::Array(verified.map(|g| s(&g.name)).collect()),
        ),
    ]))
}

/// An active group that a knocker is in too.
pub(super) struct Shared {
    pub group_id: String,
    name: String,
    verified: bool,
}

/// The active groups that this runtime shares with `identity`.
pub(super) fn shared(tx: &dyn Tx, identity: &str) -> Result<Vec<Shared>, StorageError> {
    let mut shared = Vec::new();
    for g in groups::all(tx)? {
        if g.status != "active" {
            continue;
        }
        let members = members::of(tx, &g.group_id)?;
        if let Some(member) = members.iter().find(|m| m.identity == identity) {
            shared.push(Shared {
                group_id: g.group_id,
                name: g.name,
                verified: member.verified,
            });
        }
    }
    Ok(shared)
}

/// Python's `str()` of a member instance's `instance_id`.
fn instance_id(instance: &Value) -> String {
    match instance.get("instance_id") {
        None | Some(Value::Null) => "None".into(),
        Some(Value::String(id)) => id.clone(),
        Some(other) => other.to_string(),
    }
}

/// A knock's audit row: metadata only (`_audit`).
fn audit<H: KnockOwnerHost + ?Sized>(
    host: &H,
    tx: &mut dyn Tx,
    row: &KnockRequestRow,
    decision: &str,
    reason: &str,
) -> Result<(), StorageError> {
    host.audit_knock(
        tx,
        &KnockAudit {
            sender: &row.identity,
            msg_id: "",
            size: 0,
            decision,
            reason,
        },
    )
}

/// Close this instance's open invites of a group that is gone
/// (`GroupService.close_invites`): `revoking`, so the timer revokes them at
/// the relay.
fn close_invites<H: KnockOwnerHost + ?Sized>(
    host: &H,
    tx: &mut dyn Tx,
    group_id: &str,
) -> Result<(), StorageError> {
    let mut open = invites::invites(tx, "open")?;
    open.extend(invites::invites(tx, "registering")?);
    let ids: Vec<String> = open
        .into_iter()
        .filter(|i| i.group_id == group_id)
        .map(|i| i.invite_id)
        .collect();
    if ids.is_empty() {
        return Ok(());
    }
    for invite_id in &ids {
        invites::set_invite_status(tx, invite_id, "revoking")?;
    }
    host.wake_invites();
    Ok(())
}

/// The approved knock can't be completed (`add_failed`): the approval
/// fails, its secret goes, and its group is ended (or, if the knocker was
/// added, it is removed again). A group that holds any other instance
/// (another identity a human invited, or a replica of this one) isn't this
/// instance's alone: it is kept. The human hears of it; the knocker
/// doesn't. Nothing for a request that is gone or already decided.
///
/// It runs in the caller's transaction, all of it or none: a rule change's
/// recheck, say, commits with it. The core's delete of the group and the
/// event's notice go once that transaction commits, never on a rollback.
///
/// If a row it goes by can't be read, the approval ends all the same, by the
/// columns that can.
///
/// # Errors
///
/// The store's, or the event's as the store's.
pub fn add_failed<H: KnockOwnerHost + ?Sized>(
    host: &H,
    tx: &mut dyn Tx,
    request_id: &str,
    code: &str,
) -> Result<(), StorageError> {
    match savepoint(tx, |tx| fail(host, tx, request_id, code)) {
        Err(StorageError::Corrupt(what)) => {
            tracing::warn!(what = %what, "knock_approval_unreadable");
            savepoint(tx, |tx| fail_unread(host, tx, request_id, code))
        }
        done => done,
    }
}

/// [`add_failed`] for an approval whose rows don't all read, by single
/// columns: it fails, its secret goes, the human hears of it, and the knocker
/// is removed again ([`undo_add`]). The group is kept: it can't be told whether
/// it is this instance's alone.
fn fail_unread<H: KnockOwnerHost + ?Sized>(
    host: &H,
    tx: &mut dyn Tx,
    request_id: &str,
    code: &str,
) -> Result<(), StorageError> {
    let decision = Decision {
        expect: &["pending", "auto", "approving"],
        ..Decision::default()
    };
    if !knocks::decide(tx, request_id, "failed", host.now(), &decision)? {
        return Ok(());
    }
    let group_id = knocks::group_of(tx, request_id)?;
    let left = match &group_id {
        None => None,
        Some(group_id) => undo_add(host, tx, request_id, group_id)?,
    };
    let code = left.unwrap_or(code);
    let mut batch = Vec::new();
    told_failed(host, tx, &mut batch, request_id, group_id.as_deref(), code)?;
    host.notify_soon(batch);
    tracing::info!(code, "knock_approval_failed");
    Ok(())
}

/// The Add of `request_id` is in, but nothing follows it. If the approval had
/// failed before (it lapsed, say, or the relay delivered an Add that it had
/// refused), the knocker is removed again. Once, however often this runs.
pub(super) fn landed_after_failure<H: KnockOwnerHost + ?Sized>(
    host: &H,
    tx: &mut dyn Tx,
    batch: &mut Vec<Event>,
    request_id: &str,
    group_id: &str,
) -> Result<(), StorageError> {
    if knocks::failed(tx, request_id)?
        && let Some(code) = undo_add(host, tx, request_id, group_id)?
    {
        told_failed(host, tx, batch, request_id, Some(group_id), code)?;
    }
    Ok(())
}

/// Ends what the approval of `request_id` made in `group_id`: the rule's
/// connection, and the knocker's place if they were added. The knocker is who
/// the request names or, if that can't be read, the only other member of a group
/// that never had an invite: the approval made the group. Nobody is removed on a
/// guess. The code to tell the human if a knocker may stay: it can't be told
/// who they are, or their removal couldn't be noted.
fn undo_add<H: KnockOwnerHost + ?Sized>(
    host: &H,
    tx: &mut dyn Tx,
    request_id: &str,
    group_id: &str,
) -> Result<Option<&'static str>, StorageError> {
    let unknown = |left: bool| Ok(left.then_some(KNOCKER_UNKNOWN));
    match groups::get(tx, group_id) {
        Err(StorageError::Corrupt(_)) => {} // it is there
        group => {
            if group?.is_none_or(|g| g.status != "active") {
                return Ok(None);
            }
        }
    }
    let now = host.now();
    // Then who is in the group says nothing about the real one: a knocker who
    // is known is removed whether they seem to be there or not.
    let unconfirmed = membership::is_unconfirmed(tx, group_id)?;
    let everyone = members::identities(tx, group_id)?;
    let unread = everyone.iter().any(Option::is_none);
    let mut others: Vec<String> = everyone.into_iter().flatten().collect();
    others.retain(|other| *other != host.me());
    let knocker = match (knocks::knocker_of(tx, request_id)?, &others[..]) {
        (Some(identity), _) => identity,
        (None, []) if !unconfirmed => return unknown(unread),
        (None, [only]) if !unread && !unconfirmed && !invites::any_of(tx, group_id)? => {
            only.clone()
        }
        (None, _) => return unknown(true),
    };
    let why = Ended::TakenBack(request_id, &[]);
    connections::ended(tx, group_id, &knocker, why, now)?;
    if !unconfirmed && !others.contains(&knocker) {
        return unknown(unread);
    }
    let queued =
        outbox::removes(tx, group_id, &knocker)? || remove(host, tx, group_id, &knocker, now)?;
    Ok((!queued).then_some(NOT_NOTED))
}

/// Withdraws the approved joins of `identity`, whom the human blocks; how many.
/// Where the group isn't confirmed, the Add may be in the real one: what it
/// brought in is held then, and its removal queued.
pub(crate) fn withdraw_joins<H: KnockOwnerHost + ?Sized>(
    host: &H,
    tx: &mut dyn Tx,
    identity: &str,
) -> Result<i64, StorageError> {
    let now = host.now();
    let (withdrawn, held) = crate::approvals::withdraw_of(tx, identity, now)?;
    for group in held {
        // One that can't be noted stays held.
        let _ = outbox::removes(tx, &group, identity)? || remove(host, tx, &group, identity, now)?;
    }
    Ok(withdrawn)
}

/// Queues the removal of `identity`, which an approval added; `false` if it
/// couldn't be noted.
fn remove<H: KnockOwnerHost + ?Sized>(
    host: &H,
    tx: &mut dyn Tx,
    group_id: &str,
    identity: &str,
    now: i64,
) -> Result<bool, StorageError> {
    let payload = obj(vec![(
        "intent",
        obj(vec![("type", s("remove")), ("identity", s(identity))]),
    )]);
    host.enqueue_removal(tx, group_id, &payload, now)
}

/// Records for the human that the approval of `request_id` failed.
fn told_failed<H: KnockOwnerHost + ?Sized>(
    host: &H,
    tx: &mut dyn Tx,
    batch: &mut Vec<Event>,
    request_id: &str,
    group_id: Option<&str>,
    code: &str,
) -> Result<(), StorageError> {
    let data = obj(vec![
        ("request_id", s(request_id)),
        ("group_id", opt(group_id)),
        ("code", s(code)),
    ]);
    // An Add that lands later may show what the first event couldn't say.
    let what = if matches!(code, KNOCKER_UNKNOWN | NOT_NOTED) {
        code
    } else {
        "failed"
    };
    let cause = format!("knock={request_id}/{what}");
    event(host, tx, batch, "knock_approval_failed", &cause, &data).map_err(aborted)
}

/// [`add_failed`]'s reads and writes, in its savepoint.
fn fail<H: KnockOwnerHost + ?Sized>(
    host: &H,
    tx: &mut dyn Tx,
    request_id: &str,
    code: &str,
) -> Result<(), StorageError> {
    let Some(req) = knocks::get(tx, request_id)? else {
        return Ok(());
    };
    let group = match req.group_id.as_deref() {
        None => None,
        Some(group_id) => groups::get(tx, group_id)?,
    };
    let members = match &group {
        None => Vec::new(),
        Some(g) => members::of(tx, &g.group_id)?,
    };
    let added = members.iter().any(|m| m.identity == req.identity);
    // Another identity, or another instance of this one: not this
    // instance's alone to delete.
    let (me, mine) = (host.me(), host.instance_id_hex());
    let shared = members.iter().any(|m| m.identity != me)
        || members
            .iter()
            .filter(|m| m.identity == me)
            .flat_map(|m| m.instances.iter())
            .any(|i| instance_id(i) != mine);
    let now = host.now();
    let decision = Decision {
        expect: &["pending", "auto", "approving"],
        ..Decision::default()
    };
    if !knocks::decide(tx, request_id, "failed", now, &decision)? {
        return Ok(());
    }
    audit(
        host,
        tx,
        &req,
        "drop",
        &format!("knock_approval_failed:{code}"),
    )?;
    let mut code = code;
    let mut gone = None;
    if let Some(g) = &group {
        let why = Ended::TakenBack(request_id, &[]);
        connections::ended(tx, &g.group_id, &req.identity, why, now)?;
        if g.status == "active" {
            // In a group that isn't confirmed, they may be missing from this copy
            // only.
            if added || membership::is_unconfirmed(tx, &g.group_id)? {
                if !remove(host, tx, &g.group_id, &req.identity, now)? {
                    code = NOT_NOTED;
                }
            } else if !shared {
                // Nobody else was ever in it: it goes, here and in the
                // core. Any invite it had is closed like a leaver's.
                membership::delete(tx, &g.group_id)?;
                close_invites(host, tx, &g.group_id)?;
                gone = Some(
                    b64_decode(&g.group_id, "group_id")
                        .map_err(|_| corrupt("knock_requests.group_id"))?,
                );
            }
        }
    }
    let mut batch = Vec::new();
    let group_id = req.group_id.as_deref();
    told_failed(host, tx, &mut batch, request_id, group_id, code)?;
    // Only once the failure is kept: the core's delete can't be undone.
    if let Some(gid) = gone {
        host.delete_group_soon(tx, &gid)?;
    }
    host.notify_soon(batch);
    tracing::info!(code, "knock_approval_failed");
    Ok(())
}

impl<H: KnockOwnerHost> OwnerKnocks<H> {
    /// **Human-only.** Knocks waiting for the human, oldest first, with
    /// what the human decides on (`approvals`). The name and the note are
    /// the knocker's claims (`*_verified: false`). Lapsed ones expire
    /// first.
    ///
    /// # Errors
    ///
    /// The store's, also for a request whose identity isn't one.
    pub fn approvals(&self, _human: &Human<'_>) -> Result<Vec<Json>, Failure> {
        self.expire_due(None)?;
        let now = self.host.now();
        in_tx(&self.host, |tx, _| {
            let mut out = Vec::new();
            for r in knocks::in_states(tx, &["pending"])? {
                let fingerprint = identity_fingerprint(&r.identity)
                    .map_err(|_| corrupt("knock_requests.identity"))?;
                let mut fields = vec![
                    ("kind", s("knock")),
                    ("request_id", s(&r.request_id)),
                    ("group_id", Json::Null),
                    ("identity", s(&r.identity)),
                    ("display_name", s(r.display_name.as_deref().unwrap_or(""))),
                    ("display_name_verified", Json::Bool(false)),
                    ("fingerprint", s(&fingerprint)),
                    ("received_at", n(r.received_at)),
                    (
                        "listing",
                        obj(vec![("directory", s(&r.directory)), ("name", s(&r.name))]),
                    ),
                    ("note", opt(r.note.as_deref())),
                    ("note_verified", Json::Bool(false)),
                    ("ts", n(r.ts)),
                    ("lapses_at", n(r.lapses_at)),
                    ("known", known(tx, &r.identity)?),
                ];
                if let Some(domain) = r.owner_domain.as_deref() {
                    fields.push(("owner_domain", s(domain)));
                    fields.push(("owner_domain_check", opt(r.owner_check.as_deref())));
                }
                let before = knockers::known(tx, &r.identity, now)?;
                if before.rejected > 0 || before.lapsed > 0 {
                    let counts = vec![
                        ("rejected", n(before.rejected)),
                        ("lapsed", n(before.lapsed)),
                    ];
                    fields.push(("earlier_knocks", obj(counts)));
                }
                out.push(obj(fields));
            }
            Ok(out)
        })
    }

    /// How many knocks wait for the human (`pending`).
    ///
    /// # Errors
    ///
    /// The store's.
    pub fn pending(&self) -> Result<usize, Failure> {
        in_tx(&self.host, |tx, _| {
            Ok(knocks::in_states(tx, &["pending"])?.len())
        })
    }

    /// A request in `status` that may still be approved
    /// (`_pending_request`): one this close to its lapse expires now.
    fn pending_request(
        &self,
        request_id: &str,
        status: &str,
    ) -> Result<KnockRequestRow, OwnerError> {
        let row = in_tx(&self.host, |tx, _| Ok(knocks::get(tx, request_id)?))?;
        let Some(row) = row.filter(|r| r.status == status) else {
            return Err(not_pending());
        };
        if self.host.now() >= row.lapses_at.saturating_sub(ADD_MARGIN_SECS) {
            self.expire_due(Some(request_id))?;
            return Err(api(
                409,
                "expired",
                "the knock lapsed (an hour after it was sent)",
            ));
        }
        Ok(row)
    }

    /// The group's purpose (`_purpose`): the one given, or the listing's
    /// description; one line of at most [`MAX_PURPOSE_CHARS`] characters.
    fn purpose(&self, row: &KnockRequestRow, purpose: Option<&str>) -> Result<String, OwnerError> {
        let purpose = match purpose {
            Some(p) => p.to_owned(),
            None => in_tx(&self.host, |tx, _| {
                match listings::get(tx, &row.directory, &row.name)? {
                    None => Ok(String::new()),
                    Some(listing) => Ok(description(&listing.content)?),
                }
            })?,
        };
        if purpose.chars().count() > MAX_PURPOSE_CHARS || !one_line(&purpose) {
            let msg = format!("purpose must be one line of at most {MAX_PURPOSE_CHARS} characters");
            return Err(api(400, "bad_request", &msg));
        }
        Ok(purpose)
    }

    /// **Human-only.** Create the new group for an approved knock and
    /// queue its Add (`approve`, SPEC 6.6.4). The group is named after the
    /// listing, and its purpose (the scope the knocker's agent sees)
    /// defaults to the listing's description. It stays hidden from the
    /// agent until the knocker is in.
    ///
    /// Only the human approves a knock; the agent can't, without the
    /// human's proof:
    ///
    /// ```compile_fail,E0061
    /// use agentconnect_runtime::knocks::owner::{KnockOwnerHost, OwnerKnocks};
    ///
    /// fn agent<H: KnockOwnerHost>(owner: &OwnerKnocks<H>) {
    ///     let _ = owner.approve("kn-1", None);
    /// }
    /// ```
    ///
    /// nor approve one as a rule would:
    ///
    /// ```compile_fail,E0624
    /// use agentconnect_runtime::knocks::owner::{KnockOwnerHost, OwnerKnocks};
    ///
    /// fn agent<H: KnockOwnerHost>(owner: &OwnerKnocks<H>) {
    ///     let _ = owner.approve_as("kn-1", None, true);
    /// }
    /// ```
    ///
    /// nor list what waits for the human:
    ///
    /// ```compile_fail,E0061
    /// use agentconnect_runtime::knocks::owner::{KnockOwnerHost, OwnerKnocks};
    ///
    /// fn agent<H: KnockOwnerHost>(owner: &OwnerKnocks<H>) {
    ///     let _ = owner.approvals();
    /// }
    /// ```
    ///
    /// # Errors
    ///
    /// `404 not_found` for no pending request of that id, `409 expired`
    /// for one about to lapse, `400 bad_request` for a purpose that isn't
    /// one line of at most 500 characters or a group the core refuses; the
    /// store's.
    pub fn approve(
        &self,
        _human: &Human<'_>,
        request_id: &str,
        purpose: Option<&str>,
    ) -> Result<Json, OwnerError> {
        self.approve_as(request_id, purpose, false)
    }

    /// [`Self::approve`], by the human or (`auto`) for a standing rule's
    /// decision, the knocker `auto` in the group then.
    fn approve_as(
        &self,
        request_id: &str,
        purpose: Option<&str>,
        auto: bool,
    ) -> Result<Json, OwnerError> {
        let host = &self.host;
        let status = if auto { "auto" } else { "pending" };
        let row = self.pending_request(request_id, status)?;
        let purpose = self.purpose(&row, purpose)?;
        let gid = host
            .create_group(&row.name, &purpose)
            .map_err(|e| api(400, "bad_request", &e.to_string()))?;
        let group_id = b64(&gid);
        if let Err(e) = self.record_approval(&row, &purpose, &group_id, auto) {
            host.delete_group(&gid);
            return Err(e);
        }
        tracing::info!("knock_approved");
        host.wake();
        Ok(obj(vec![
            ("status", s("approving")),
            ("group_id", s(&group_id)),
        ]))
    }

    /// The new group's rows, its frame and Add queued, the request
    /// `approving`, and the approval recorded, in one transaction.
    fn record_approval(
        &self,
        row: &KnockRequestRow,
        purpose: &str,
        group_id: &str,
        auto: bool,
    ) -> Result<(), OwnerError> {
        let host = &self.host;
        host.failpoint(AFTER_GROUP).map_err(|e| {
            OwnerError::Failed(crate::emit::stored(StorageError::Backend(e.to_string())))
        })?;
        let status = if auto { "auto" } else { "pending" };
        let request_id = row.request_id.as_str();
        let lost = Cell::new(false);
        let done = in_tx(host, |tx, batch| {
            let now = host.now();
            let tier = auto && Self::restricted_rule(tx, row.rule.as_deref())?;
            membership::add(
                tx,
                &NewGroup {
                    group_id: group_id.to_owned(),
                    name: row.name.clone(),
                    purpose: purpose.to_owned(),
                    policy: Json::Object(Vec::new()),
                    adapter: host.default_adapter(),
                    status: "active".into(),
                    out_of_sync: false,
                    out_of_sync_reason: None,
                    epoch: 0,
                    created_at: now,
                    last_own_commit_at: now,
                    msgs_since_commit: 0,
                    // The agent's once the knocker is in.
                    hidden: true,
                    origin: Some(obj(vec![
                        ("kind", s("knock")),
                        ("directory", s(&row.directory)),
                        ("name", s(&row.name)),
                    ])),
                    adapters: None,
                    // A rule with the restricted profile connects into the
                    // restricted tier: never the main agent's (ADR-007
                    // Decision 6).
                    tier,
                },
            )?;
            host.refresh(tx, group_id)?;
            membership::set_display_name(tx, group_id, &host.me(), &host.display_name())?;
            let msg_id = host.new_msg_id();
            let frame = obj(vec![
                (
                    "frame",
                    obj(vec![
                        ("t", s("group.create")),
                        ("group_id", s(group_id)),
                        ("epoch", n(0)),
                        ("msg_id", s(&msg_id)),
                    ]),
                ),
                ("msg_id", s(&msg_id)),
            ]);
            outbox::enqueue(tx, "frame", None, &frame, now)?;
            host.wake_outbox();
            let add = obj(vec![(
                "intent",
                obj(vec![
                    ("type", s("knock_add")),
                    ("request_id", s(request_id)),
                ]),
            )]);
            outbox::enqueue(tx, "commit", Some(group_id), &add, now)?;
            host.wake_outbox();
            let decision = Decision {
                expect: &[status],
                keep_secret: true,
                group_id: Some(group_id),
                purpose: Some(purpose),
                ..Decision::default()
            };
            if !knocks::decide(tx, request_id, "approving", now, &decision)? {
                lost.set(true);
                return Err(StorageError::Backend("decided meanwhile".into()).into());
            }
            if auto {
                Self::add_connection(tx, row, group_id, now)?;
                batch.extend(host.rule_approved(tx, group_id, request_id)?);
            } else {
                self.audit(tx, row, "approved", "")?;
            }
            let cause = format!("knock={request_id}/approved");
            let data = obj(vec![
                ("request_id", s(request_id)),
                ("group_id", s(group_id)),
            ]);
            event(host, tx, batch, "knock_approved", &cause, &data)
        });
        match done {
            Err(_) if lost.get() => Err(not_pending()),
            Err(f) => Err(f.into()),
            Ok(()) => Ok(()),
        }
    }

    /// The knocker's connection a rule made (`add_auto_connection`): its
    /// lifetime from the rule, and what it keeps of the introduction it
    /// used.
    fn add_connection(
        tx: &mut dyn Tx,
        row: &KnockRequestRow,
        group_id: &str,
        now: i64,
    ) -> Result<(), StorageError> {
        let rule = row
            .rule
            .clone()
            .ok_or_else(|| corrupt("knock_requests.rule"))?;
        let anchor = row
            .anchor
            .clone()
            .ok_or_else(|| corrupt("knock_requests.anchor"))?;
        let rule_hash = row
            .rule_hash
            .clone()
            .ok_or_else(|| corrupt("knock_requests.rule_hash"))?;
        let kept = introductions::kept(tx, row.intro_id.as_deref())?;
        let expires_at = connections::expiry(tx, &rule, now)?;
        let connection = AutoConnection {
            group_id: group_id.to_owned(),
            identity: row.identity.clone(),
            owner_domain: if anchor == "owner_domain" {
                row.owner_domain.clone()
            } else {
                None
            },
            rule,
            anchor,
            via: "knock".into(),
            request_id: row.request_id.clone(),
            rule_hash,
            approved_at: now,
            expires_at,
            ended_at: None,
            display_name: row.display_name.clone(),
            note: row.note.clone(),
            directory: Some(row.directory.clone()),
            name: Some(row.name.clone()),
            ending: None,
            instances: None,
            mailbox_id: Some(row.mailbox_id.clone()),
            introducer: kept.as_ref().map(|k| k.introducer.clone()),
            intro_id: kept.as_ref().map(|k| k.intro_id.clone()),
            intro_group: kept.and_then(|k| k.intro_group),
        };
        if trust_store::add_auto(tx, &connection)? {
            Ok(())
        } else {
            // Its hold, lifetime and revocation would be lost.
            Err(StorageError::Backend("open_connection".into()))
        }
    }

    /// Whether a rule's approval goes into the restricted tier
    /// (`_restricted_rule`): a rule gone since it decided does too, until
    /// `still_approves` stops the approval.
    fn restricted_rule(tx: &dyn Tx, name: Option<&str>) -> Result<bool, StorageError> {
        let rule = match name {
            None => None,
            Some(name) => trust_store::rule(tx, name)?,
        };
        Ok(rule.is_none_or(|r| r.profile == "restricted"))
    }

    /// Carry out a rule's decision now; if that fails, the timer does
    /// (`_approve_soon`).
    pub fn approve_soon(&self, request_id: &str) {
        if self.approve_auto(request_id).is_err() {
            tracing::warn!("knock_auto_approve_retry");
            self.host.wake();
        }
    }

    /// Carry out a standing rule's decision on a knock, as the human's
    /// approval would (`approve_auto`, SPEC 6.6.4 "On approve"). A rule that
    /// no longer approves it, or an approval that can't be made, leaves the
    /// knock to the human; one about to lapse expires. Runs after the
    /// decision commits, and again from the timer.
    ///
    /// # Errors
    ///
    /// The store's, or the event's.
    pub fn approve_auto(&self, request_id: &str) -> Result<(), Failure> {
        let row = in_tx(&self.host, |tx, _| Ok(knocks::get(tx, request_id)?))?;
        let Some(row) = row.filter(|r| r.status == "auto") else {
            return Ok(());
        };
        if !in_tx(&self.host, |tx, _| Ok(self.rule_stands(tx, &row)?))? {
            return self.to_human(&row);
        }
        match self.approve_as(request_id, None, true) {
            Ok(_) => Ok(()),
            Err(OwnerError::Api(e)) if e.code == "expired" => Ok(()),
            Err(OwnerError::Api(e)) => {
                tracing::info!(code = %e.code, "knock_auto_approve_failed");
                self.to_human(&row)
            }
            Err(OwnerError::Failed(f)) => Err(f),
        }
    }

    /// Lapse what is due (`expire_due`, SPEC 6.6.4): what waits for the
    /// human or a rule at its `lapses_at` (`force`: this one now), and
    /// approvals whose Add never got its Welcome out before the knocker
    /// gave up.
    ///
    /// # Errors
    ///
    /// The store's, or an event's.
    pub fn expire_due(&self, force: Option<&str>) -> Result<(), Failure> {
        let host = &self.host;
        let now = host.now();
        // One by one: a row that doesn't read keeps no other from lapsing.
        let ids = |states: &'static [&str]| {
            in_tx(host, move |tx, _| Ok(knocks::ids_in_states(tx, states)?))
        };
        let read = |id: &str| match in_tx(host, |tx, _| Ok(knocks::get(tx, id)?)) {
            Err(failure) if failure.kind == Kind::Fails => {
                tracing::warn!(reason = %failure.reason, "knock_request_unreadable");
                Ok(None)
            }
            read => read,
        };
        for id in ids(&["pending", "auto", "checking"])? {
            let Some(r) = read(&id)? else {
                continue;
            };
            if knock_lapsed(now, r.lapses_at) || force == Some(r.request_id.as_str()) {
                // Only one that the human left waiting says that nobody looked,
                // not one that they approved too late.
                let waited = r.status == "pending" && force.is_none();
                let note: Option<super::Note> = if waited { Some(knockers::lapse) } else { None };
                self.decide(&r, "expired", "knock_expired", note)?;
            }
        }
        for id in ids(&["approving"])? {
            // One that doesn't read can't be completed either.
            let due = read(&id)?.is_none_or(|r| now >= r.ts.saturating_add(GIVE_UP_SECS));
            if !due {
                continue;
            }
            match in_tx(host, |tx, _| Ok(add_failed(host, tx, &id, "lapsed")?)) {
                Err(failure) if failure.kind == Kind::Fails => {
                    tracing::warn!(reason = %failure.reason, "knock_approval_not_ended");
                }
                ended => ended?,
            }
        }
        Ok(())
    }
}

/// Whether a knock waiting for a decision lapses at `now`: at its
/// `lapses_at` (SPEC 6.6.4, `expire_due`). The one rule for the lapse and
/// the daemon's status.
pub(crate) fn knock_lapsed(now: i64, lapses_at: i64) -> bool {
    now >= lapses_at
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    /// A member instance's `instance_id` reads as Python's `str()` prints
    /// it: `None` for none or a null, a string as it is, a number as
    /// its digits.
    #[test]
    fn an_instance_id_reads_as_python_prints_it() {
        assert_eq!(instance_id(&json!({})), "None");
        assert_eq!(instance_id(&json!({"instance_id": null})), "None");
        assert_eq!(instance_id(&json!({"instance_id": "ab12"})), "ab12");
        assert_eq!(instance_id(&json!({"instance_id": 7})), "7");
    }
}
