//! The connections the standing rules made (ADR-007 Decisions 1, 5, 6 and
//! 8), as `RuleService` keeps them: recording a rule's approval for the
//! human, ending a connection (its peer removed, sends held until it is),
//! when connections end under their lifetime, and the list the human reads.
//!
//! What lives in other parts of the runtime (the members, the approvals and
//! knocks, the outbox, the audit, events, introductions and the tier) is
//! asked of a [`ConnectionsHost`]; the rules' own tables are
//! [`crate::store::trust`]'s.
//!
//! `testdata/runtime-rule-connections.json` holds the Python service's answers
//! and calls; `tests/rule_connections_vectors.rs` checks this module against
//! them.

use std::collections::{BTreeMap, BTreeSet};

use serde_json::Value;

use crate::platform::{StorageError, Tx};
use crate::pyjson::{self, Json};
use crate::store::trust::{self as store, AutoConnection};
use crate::store::{admissions, knocks, membership, open_times, running};
use crate::trust::{INTRODUCTION_ANCHOR, OWNER_DOMAIN, PINNED, identity_fingerprint, lifetime};

/// A member of a group, as the runtime's store keeps it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Member {
    /// Its identity.
    pub identity: String,
    /// Whether the human verified it (SAS).
    pub verified: bool,
    /// Its instances in the group.
    pub instances: Vec<Instance>,
}

/// An instance of a member, or one leaving.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Instance {
    /// Its id (hex).
    pub instance_id: String,
    /// Its mailbox, if known.
    pub mailbox_id: Option<String>,
}

/// An instance a commit removed, or that left.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Leaf {
    /// Its identity.
    pub identity: String,
    /// The instance.
    pub instance: Instance,
}

/// A join request's approval, as the store keeps it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JoinApproval {
    /// `pending`, `approving`, `approved`, `expired` and so on.
    pub status: String,
    /// The instance it approved, if known.
    pub instance_id: Option<String>,
    /// The invite it was for.
    pub invite_id: Option<String>,
}

/// An audit row (`Safety.audit`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Audit {
    /// The group, or `""`.
    pub group_id: String,
    /// `in` or `out`.
    pub direction: String,
    /// Who it came from.
    pub sender: String,
    /// The message or request.
    pub msg_id: String,
    /// What it was.
    pub kind: String,
    /// Its size in bytes.
    pub size: i64,
    /// What was decided.
    pub decision: String,
    /// Why.
    pub reason: String,
}

/// What the connection paths ask of the rest of the runtime. Each method
/// that takes a transaction runs in it; the others run on their own.
pub trait ConnectionsHost {
    /// The clock, in unix seconds.
    fn now(&self) -> i64;

    /// Run `f` as one transaction of the store.
    ///
    /// # Errors
    ///
    /// What `f` returned, or the store's.
    fn transaction(
        &self,
        f: &mut dyn FnMut(&mut dyn Tx) -> Result<(), StorageError>,
    ) -> Result<(), StorageError>;

    /// The group's members (`Store.members`).
    ///
    /// # Errors
    ///
    /// The store's.
    fn members(&self, tx: &dyn Tx, group_id: &str) -> Result<Vec<Member>, StorageError>;

    /// A join request's approval (`Store.approval`).
    ///
    /// # Errors
    ///
    /// The store's.
    fn approval(&self, tx: &dyn Tx, request_id: &str)
    -> Result<Option<JoinApproval>, StorageError>;

    /// Set a join approval's status (`Store.set_approval_status`).
    ///
    /// # Errors
    ///
    /// The store's.
    fn set_approval_status(
        &self,
        tx: &mut dyn Tx,
        request_id: &str,
        status: &str,
    ) -> Result<(), StorageError>;

    /// Fail the Add queued for a join request (`Store.fail_queued_add`).
    ///
    /// # Errors
    ///
    /// The store's.
    fn fail_queued_add(&self, tx: &mut dyn Tx, request_id: &str) -> Result<(), StorageError>;

    /// The mailbox a knock came from, kept with its request
    /// (`Store.knock_request(...)["mailbox_id"]`).
    ///
    /// # Errors
    ///
    /// The store's.
    fn knock_mailbox(&self, tx: &dyn Tx, request_id: &str) -> Result<Option<String>, StorageError>;

    /// The commits queued in the outbox: each one's group and intent
    /// (`Store.outbox()`, its `commit` rows).
    ///
    /// # Errors
    ///
    /// The store's.
    fn queued_commits(&self, tx: &dyn Tx) -> Result<Vec<(String, Json)>, StorageError>;

    /// Queue a commit for `group_id` (`Engine._enqueue("commit", ...)`).
    /// `false`: nothing is queued, because the core couldn't note whom it
    /// removes; the caller's transaction goes on.
    ///
    /// # Errors
    ///
    /// The store's.
    fn enqueue_commit(
        &self,
        tx: &mut dyn Tx,
        group_id: &str,
        intent: &Json,
    ) -> Result<bool, StorageError>;

    /// Drop what `identity`'s instances (`held`; `None`: all of them) sent to
    /// the group that still waits (`Engine.drop_pending_from`).
    ///
    /// # Errors
    ///
    /// The store's.
    fn drop_pending_from(
        &self,
        tx: &mut dyn Tx,
        group_id: &str,
        identity: &str,
        held: Option<&BTreeSet<String>>,
    ) -> Result<(), StorageError>;

    /// A hold on the group ended: what it kept back goes now
    /// (`Engine.card_after_hold`).
    ///
    /// # Errors
    ///
    /// The store's.
    fn card_after_hold(&self, tx: &mut dyn Tx, group_id: &str) -> Result<(), StorageError>;

    /// Write an audit row (`Safety.audit`).
    ///
    /// # Errors
    ///
    /// The store's.
    fn audit(&self, tx: &mut dyn Tx, entry: &Audit) -> Result<(), StorageError>;

    /// Record a human event in the transaction (`RuleService._told`): the
    /// event to notify once it commits, or `None` when a batch carries it.
    ///
    /// # Errors
    ///
    /// The store's.
    fn told(
        &self,
        tx: &mut dyn Tx,
        kind: &str,
        cause: &str,
        data: &Json,
    ) -> Result<Option<Json>, StorageError>;

    /// Hand recorded events to the events worker (`Engine._notify_soon`).
    /// Called inside a transaction (as [`removal_failed`] is, under
    /// [`end_now`]), they go out only after the outermost commit and are
    /// dropped on a rollback; outside one, at once. The node does this with
    /// `runtime::after_commit`.
    fn notify_soon(&self, events: Vec<Json>);

    /// What the removed instances introduced is void
    /// (`Introductions.void_instances`, ADR-007 Decision 5).
    ///
    /// # Errors
    ///
    /// The store's.
    fn void_instances(
        &self,
        tx: &mut dyn Tx,
        group_id: &str,
        leaves: &[Leaf],
    ) -> Result<(), StorageError>;

    /// The connection lifetime of the group's restricted tier, if it has one
    /// (`Engine.tier_limits(...)["lifetime_secs"]`, ADR-007 Decision 6).
    ///
    /// # Errors
    ///
    /// The store's.
    fn tier_lifetime(&self, tx: &dyn Tx, group_id: &str) -> Result<Option<i64>, StorageError>;

    /// A knock's approval is withdrawn before its Add: its group goes
    /// (`Knocks.add_failed`, the knock service's `knocks::add_failed`). In
    /// the caller's transaction, so a recheck's verdict and the withdrawal
    /// commit together; its side effects go after the commit, as
    /// [`ConnectionsHost::notify_soon`]'s do.
    ///
    /// # Errors
    ///
    /// The store's.
    fn add_failed(
        &self,
        tx: &mut dyn Tx,
        request_id: &str,
        reason: &str,
    ) -> Result<(), StorageError>;

    /// How long the audit is kept, in days (`Safety.audit_retention_days`).
    fn audit_retention_days(&self) -> i64;
}

pub(super) fn backend(e: impl std::fmt::Display) -> StorageError {
    StorageError::Backend(e.to_string())
}

/// `f` in a transaction of its own, and what it returned.
pub(super) fn in_tx<R>(
    h: &dyn ConnectionsHost,
    mut f: impl FnMut(&mut dyn Tx) -> Result<R, StorageError>,
) -> Result<R, StorageError> {
    let mut out = None;
    h.transaction(&mut |tx| {
        out = Some(f(tx)?);
        Ok(())
    })?;
    out.ok_or_else(|| backend("the transaction ran nothing"))
}

pub(super) fn text(s: &str) -> Json {
    Json::String(s.to_owned())
}

pub(super) fn opt_text(s: Option<&str>) -> Json {
    s.map_or(Json::Null, text)
}

fn number(n: i64) -> Json {
    Json::Number(n.into())
}

fn opt_number(n: Option<i64>) -> Json {
    n.map_or(Json::Null, number)
}

pub(super) fn object(members: Vec<(&str, Json)>) -> Json {
    Json::Object(
        members
            .into_iter()
            .map(|(k, v)| (k.to_owned(), v))
            .collect(),
    )
}

/// A stored identity's fingerprint; one that isn't an identity is an
/// unreadable row, named by its column `what` and never its value.
fn fingerprint(identity: &str, what: &str) -> Result<String, StorageError> {
    identity_fingerprint(identity).map_err(|_| StorageError::Corrupt(what.to_owned()))
}

/// The instances an ending connection holds back (`auto_instances`), or
/// `None` when they aren't known: then it holds the whole identity. A value
/// that isn't a list of strings is the store's failure, never "none".
pub(crate) fn auto_instances(c: &AutoConnection) -> Result<Option<BTreeSet<String>>, StorageError> {
    let Some(raw) = c.instances.as_deref().filter(|r| !r.is_empty()) else {
        return Ok(None);
    };
    let items: Vec<String> = serde_json::from_str(raw)
        .map_err(|_| StorageError::Corrupt("auto_connections.instances".into()))?;
    Ok(Some(items.into_iter().collect()))
}

/// Which instances of the peer a connection brought in (`_owns`).
enum Owns {
    /// An ending connection's recorded instances.
    Recorded(BTreeSet<String>),
    /// A join's approved instance.
    Instance(String),
    /// The instance a knock added: its mailbox.
    Mailbox(String),
}

impl Owns {
    fn holds(&self, i: &Instance) -> bool {
        match self {
            Owns::Recorded(ids) => ids.contains(&i.instance_id),
            Owns::Instance(id) => &i.instance_id == id,
            Owns::Mailbox(m) => i.mailbox_id.as_deref() == Some(m.as_str()),
        }
    }
}

/// The join approval's instance, if it names one.
fn approved_instance(
    h: &dyn ConnectionsHost,
    tx: &dyn Tx,
    request_id: &str,
) -> Result<Option<String>, StorageError> {
    Ok(h.approval(tx, request_id)?
        .and_then(|a| a.instance_id)
        .filter(|i| !i.is_empty()))
}

/// `_owns`: `None` when the daemon doesn't know which instances the
/// connection brought in. Never one of the identity's instances a human
/// approved.
fn owns(
    h: &dyn ConnectionsHost,
    tx: &dyn Tx,
    c: &AutoConnection,
) -> Result<Option<Owns>, StorageError> {
    if c.ending.is_some()
        && let Some(recorded) = auto_instances(c)?
    {
        return Ok(Some(Owns::Recorded(recorded)));
    }
    if c.via == "join" {
        return Ok(approved_instance(h, tx, &c.request_id)?.map(Owns::Instance));
    }
    let mailbox = match &c.mailbox_id {
        Some(m) => Some(m.clone()),
        // A connection made before the column: its knock row.
        None => h.knock_mailbox(tx, &c.request_id)?,
    };
    Ok(mailbox.filter(|m| !m.is_empty()).map(Owns::Mailbox))
}

/// `_instances`: the peer's instances the connection brought in.
fn instances(
    h: &dyn ConnectionsHost,
    tx: &dyn Tx,
    c: &AutoConnection,
) -> Result<Vec<String>, StorageError> {
    if c.ending.is_some()
        && let Some(recorded) = auto_instances(c)?
    {
        return Ok(recorded.into_iter().collect());
    }
    if c.via == "join" {
        return Ok(approved_instance(h, tx, &c.request_id)?
            .into_iter()
            .collect());
    }
    let owns = owns(h, tx, c)?;
    let members = h.members(tx, &c.group_id)?;
    let Some(owns) = owns else {
        return Ok(Vec::new());
    };
    let mut there: Vec<Instance> = members
        .into_iter()
        .filter(|m| m.identity == c.identity)
        .flat_map(|m| m.instances)
        .collect();
    if membership::is_unconfirmed(tx, &c.group_id)? {
        // Whoever is missing from a false copy is still in the real group.
        for known in last_confirmed(tx, c)? {
            if !there.contains(&known) {
                there.push(known);
            }
        }
    }
    let held = there.into_iter().filter(|i| owns.holds(i));
    Ok(held.map(|i| i.instance_id).collect())
}

/// The instances that the peer of `c` had when the group was last confirmed.
fn last_confirmed(tx: &dyn Tx, c: &AutoConnection) -> Result<Vec<Instance>, StorageError> {
    let admitted = admissions::confirmed(tx, &c.group_id)?;
    let theirs = admitted
        .all()
        .iter()
        .filter(|a| a.in_group && a.instance.identity == c.identity)
        .map(|a| Instance {
            instance_id: a.instance.instance_id.clone(),
            mailbox_id: Some(a.instance.mailbox_id.clone()),
        });
    Ok(theirs.collect())
}

/// Stop a connection's delivery both ways, in the caller's transaction, and
/// queue the removal of the instances it brought in (`_end_now`, ADR-007
/// Decision 8). Sends to the group stay refused until that lands; if it
/// fails for good, the human hears so ([`removal_failed`]) and they stay
/// refused. `all_instances`: the identity as a whole, instances the human
/// approved included (the human's choice, after a warning).
///
/// # Errors
///
/// The store's, or a corrupt connection row's.
pub fn end_now(
    h: &dyn ConnectionsHost,
    tx: &mut dyn Tx,
    connection: &AutoConnection,
    reason: &str,
    all_instances: bool,
) -> Result<(), StorageError> {
    let (group_id, identity) = (connection.group_id.as_str(), connection.identity.as_str());
    let brought = instances(h, tx, connection)?;
    let held: Option<BTreeSet<String>> = if all_instances || brought.is_empty() {
        None
    } else {
        Some(brought.iter().cloned().collect())
    };
    if connection.ending.is_none() {
        // The hold is on the instances the connection brought in, not on
        // the identity's others the human approved.
        let kept: Vec<String> = held.iter().flatten().cloned().collect();
        store::set_ending(tx, group_id, identity, reason, Some(&kept))?;
    } else if all_instances {
        store::set_instances(tx, group_id, identity, None)?;
    }
    // What those instances sent before, still waiting for the agent's
    // adapter (or held for verification), stops here too.
    h.drop_pending_from(tx, group_id, identity, held.as_ref())?;
    let removal = if all_instances {
        object(vec![("type", text("remove")), ("identity", text(identity))])
    } else {
        object(vec![
            ("type", text("remove_instances")),
            ("identity", text(identity)),
            (
                "instances",
                Json::Array(brought.iter().map(|i| text(i)).collect()),
            ),
        ])
    };
    if brought.is_empty() && !all_instances {
        // Nothing known to remove: the human hears it (and can revoke with
        // all_instances), and sends stay refused until they act.
        return removal_failed(h, tx, group_id, identity, "no_instance");
    }
    let wanted = Value::from(&removal);
    let queued = h
        .queued_commits(tx)?
        .iter()
        .any(|(group, intent)| group == group_id && Value::from(intent) == wanted);
    if !queued && !h.enqueue_commit(tx, group_id, &removal)? {
        // Delivery stops all the same: only the removal waits for the human,
        // who revokes it again.
        return removal_failed(h, tx, group_id, identity, "not_noted");
    }
    Ok(())
}

/// A removal that ends a connection failed for good: the member is still
/// there, so sends to the group stay refused, and the human hears it
/// (`auto_connection_end_failed`, `removal_failed`). Revoking it again
/// queues the removal again.
///
/// # Errors
///
/// The store's.
pub fn removal_failed(
    h: &dyn ConnectionsHost,
    tx: &mut dyn Tx,
    group_id: &str,
    identity: &str,
    code: &str,
) -> Result<(), StorageError> {
    let autos = store::autos(tx, group_id)?;
    let Some(auto) = autos.get(identity) else {
        return Ok(());
    };
    if auto.ended_at.is_some() || auto.ending.is_none() {
        return Ok(());
    }
    end_failed(h, tx, auto, code, None)
}

/// Tell the human that the hold of the ending connection `auto` goes on
/// (`auto_connection_end_failed`), and with `hint` what they can do.
fn end_failed(
    h: &dyn ConnectionsHost,
    tx: &mut dyn Tx,
    auto: &AutoConnection,
    code: &str,
    hint: Option<&str>,
) -> Result<(), StorageError> {
    let (group_id, identity) = (&auto.group_id, &auto.identity);
    let mut data = vec![
        ("rule", text(&auto.rule)),
        ("group_id", text(group_id)),
        ("identity", text(identity)),
        ("code", text(code)),
    ];
    data.extend(hint.map(|hint| ("hint", text(hint))));
    let cause = format!("auto/{group_id}/{identity}/end_failed/{}", h.now());
    let events = h.told(tx, "auto_connection_end_failed", &cause, &object(data))?;
    h.notify_soon(events.into_iter().collect());
    Ok(())
}

/// A join a rule approved whose lifetime passed before its Add: the
/// approval expires, which gives the invite's use back, and the connection
/// ends. The queued Add then builds nothing (`withdraw_join`). If the group
/// isn't confirmed, the Add may be in the real one: the connection is held then,
/// and the removal of what it brought in queued. In the
/// caller's transaction: a rule's removal withdraws its joins in its own,
/// so both commit together or not at all.
///
/// # Errors
///
/// The store's.
pub fn withdraw_join(
    h: &dyn ConnectionsHost,
    tx: &mut dyn Tx,
    group_id: &str,
    identity: &str,
    request_id: &str,
) -> Result<(), StorageError> {
    if let Some(approval) = h.approval(tx, request_id)?
        && matches!(approval.status.as_str(), "pending" | "approving")
    {
        h.set_approval_status(tx, request_id, "expired")?;
    }
    if membership::is_unconfirmed(tx, group_id)? {
        let live = store::autos(tx, group_id)?.remove(identity);
        if let Some(c) = live.filter(|c| c.request_id == request_id && c.ended_at.is_none()) {
            end_now(h, tx, &c, WITHDRAWN, false)?;
        }
    } else {
        ended(
            tx,
            group_id,
            identity,
            Ended::TakenBack(request_id, &[]),
            h.now(),
        )?;
    }
    h.fail_queued_add(tx, request_id)
}

/// What the human wrote about a connection's peer: the label of the pin
/// that covers it, for the `pinned` rule (`detail`). Shown to the human
/// only.
///
/// # Errors
///
/// The store's, or an identity that isn't one.
pub fn detail(tx: &dyn Tx, rule: &str, identity: &str) -> Result<Option<String>, StorageError> {
    if rule != PINNED.name {
        return Ok(None);
    }
    let Some(row) = store::rule(tx, rule)? else {
        return Ok(None);
    };
    let fingerprint = fingerprint(identity, "auto_connections.identity")?;
    let Some(Json::Array(entries)) = row.fields.get("entries") else {
        return Ok(None);
    };
    for entry in entries {
        let is =
            |key: &str, want: &str| matches!(entry.get(key), Some(Json::String(v)) if v == want);
        if is("identity", identity) || is("fingerprint", &fingerprint) {
            return Ok(match entry.get("label") {
                None | Some(Json::Null) => None,
                Some(Json::String(label)) => Some(label.clone()),
                Some(other) => Some(Value::from(other).to_string()),
            });
        }
    }
    Ok(None)
}

/// What the human reads next to the anchor (`_detail`, never the agent's to
/// see: ADR-007 Decision 2): the owner domain whose file vouched, the
/// introducer, or the label of the pin that covers the peer.
fn connection_detail(tx: &dyn Tx, c: &AutoConnection) -> Result<Option<String>, StorageError> {
    if let Some(domain) = &c.owner_domain
        && c.anchor == OWNER_DOMAIN.anchor
    {
        return Ok(Some(format!("owner domain {domain}")));
    }
    if let Some(introducer) = &c.introducer
        && c.anchor == INTRODUCTION_ANCHOR
    {
        return Ok(Some(format!(
            "introduced by {}",
            fingerprint(introducer, "auto_connections.introducer")?
        )));
    }
    detail(tx, &c.rule, &c.identity)
}

/// The connection lifetime of rule `rule` (`_lifetime`), if it has one.
fn rule_lifetime(tx: &dyn Tx, rule: &str) -> Result<Option<i64>, StorageError> {
    let Some(row) = store::rule(tx, rule)? else {
        return Ok(None);
    };
    let caps = Value::from(&row.caps);
    // Caps or a lifetime the store wouldn't write are its failure, never
    // "none": that would keep the rule's connections open for good. A
    // lifetime is read as Python's `int()` reads it ([`lifetime`]).
    if !caps.is_object() {
        return Err(StorageError::Corrupt("trust_rules.caps".into()));
    }
    let row = serde_json::json!({"caps": caps, "profile": row.profile});
    lifetime(Some(&row)).map_err(|_| StorageError::Corrupt("trust_rules.caps".into()))
}

/// A rule's approval, for the human: `auto_approved` and an audit row
/// (`approved`, ADR-007 Decision 8). Neither carries a name or a note. Call
/// it in the transaction that recorded the connection; it returns the
/// event to notify once that commits.
///
/// # Errors
///
/// The store's.
pub fn approved(
    h: &dyn ConnectionsHost,
    tx: &mut dyn Tx,
    group_id: &str,
    source: &str,
    request_id: &str,
) -> Result<Vec<Json>, StorageError> {
    let autos = store::autos(tx, group_id)?;
    let Some(auto) = autos.into_values().find(|c| c.request_id == request_id) else {
        return Ok(Vec::new());
    };
    h.audit(
        tx,
        &Audit {
            group_id: if source == "join" {
                group_id.to_owned()
            } else {
                String::new()
            },
            direction: "in".to_owned(),
            sender: auto.identity.clone(),
            msg_id: request_id.to_owned(),
            kind: source.to_owned(),
            size: 0,
            decision: "auto_approved".to_owned(),
            reason: auto.anchor.clone(),
        },
    )?;
    let data = object(vec![
        ("rule", text(&auto.rule)),
        ("anchor", text(&auto.anchor)),
        ("source", text(source)),
        ("request_id", text(request_id)),
        ("group_id", text(group_id)),
        ("identity", text(&auto.identity)),
        (
            "fingerprint",
            text(&fingerprint(&auto.identity, "auto_connections.identity")?),
        ),
        ("detail", opt_text(connection_detail(tx, &auto)?.as_deref())),
        ("expires_at", opt_number(auto.expires_at)),
    ]);
    let cause = format!("auto/{group_id}/{}/{request_id}/approved", auto.identity);
    Ok(h.told(tx, "auto_approved", &cause, &data)?
        .into_iter()
        .collect())
}

/// The reason of a connection whose peer, or the instance it brought in, is no
/// longer in the group.
const LEFT: &str = "left";

/// What a connection is ending for whose admission was taken back before the
/// group was confirmed.
const WITHDRAWN: &str = "withdrawn";

/// Why a connection ends.
#[derive(Clone, Copy, Debug)]
pub(crate) enum Ended<'a> {
    /// Its peer, or what it brought in, is no longer in the group.
    Gone,
    /// The human gives up on removing its peer.
    ByHuman,
    /// The admission by this request is taken back, and the caller queues the
    /// removal of these instances (none: of the whole identity).
    TakenBack(&'a str, &'a [String]),
    /// Its request goes back to the human before the Add is built, which can't be
    /// while the group is unconfirmed.
    NotAdded,
}

/// The only place where a connection ends; whether it did. While the group is
/// unconfirmed none does because somebody is missing: whoever made a false copy
/// chose who is in it. One whose admission is taken back is held instead, until
/// the removal lands or its peer isn't in the confirmed group either.
///
/// # Errors
///
/// The store's.
pub(crate) fn ended(
    tx: &mut dyn Tx,
    group_id: &str,
    identity: &str,
    why: Ended<'_>,
    now: i64,
) -> Result<bool, StorageError> {
    let unconfirmed = membership::is_unconfirmed(tx, group_id)?;
    match why {
        Ended::Gone if unconfirmed => Ok(false),
        Ended::Gone | Ended::ByHuman | Ended::NotAdded => {
            store::end_auto(tx, group_id, identity, now)
        }
        Ended::TakenBack(request_id, brought) if unconfirmed => {
            let live = store::autos(tx, group_id)?.remove(identity);
            if live.is_some_and(|c| c.request_id == request_id) {
                store::set_ending(tx, group_id, identity, WITHDRAWN, Some(brought))?;
            }
            Ok(false)
        }
        Ended::TakenBack(request_id, _) => {
            store::end_auto_of(tx, group_id, identity, request_id, now)
        }
    }
}

/// End a live connection a rule made, and tell the human why
/// (`auto_connection_ended`, `connection_ended`). Nothing, if it had ended
/// already. In the caller's transaction; returns the event to notify.
///
/// # Errors
///
/// The store's.
pub fn connection_ended(
    h: &dyn ConnectionsHost,
    tx: &mut dyn Tx,
    group_id: &str,
    identity: &str,
    reason: &str,
) -> Result<Vec<Json>, StorageError> {
    let Some(auto) = store::autos(tx, group_id)?.remove(identity) else {
        return Ok(Vec::new());
    };
    let by = match reason {
        "human" => Ended::ByHuman,
        _ => Ended::Gone,
    };
    if !ended(tx, group_id, identity, by, h.now())? {
        return Ok(Vec::new());
    }
    // One the human revoked, or ended with its rule, ended for that reason.
    let why = auto.ending.as_deref().unwrap_or(reason);
    // Its hold may be the last in the group: what it kept back goes now.
    h.card_after_hold(tx, group_id)?;
    let data = object(vec![
        ("rule", text(&auto.rule)),
        ("group_id", text(group_id)),
        ("identity", text(identity)),
        ("reason", text(why)),
    ]);
    let cause = format!("auto/{group_id}/{identity}/{}/ended", auto.approved_at);
    Ok(h.told(tx, "auto_connection_ended", &cause, &data)?
        .into_iter()
        .collect())
}

/// Instances a commit removed (or that left) while their identity stays a
/// member: a connection ends once every instance it brought in is gone
/// (`instances_gone`; the identity leaving altogether is
/// [`connection_ended`] by `member_gone`). In the caller's transaction.
///
/// # Errors
///
/// The store's.
pub fn instances_gone(
    h: &dyn ConnectionsHost,
    tx: &mut dyn Tx,
    group_id: &str,
    leaves: &[Leaf],
) -> Result<Vec<Json>, StorageError> {
    // What the removed instances introduced is void (ADR-007 Decision 5).
    h.void_instances(tx, group_id, leaves)?;
    let members: BTreeMap<String, Member> = h
        .members(tx, group_id)?
        .into_iter()
        .map(|m| (m.identity.clone(), m))
        .collect();
    let autos = store::autos(tx, group_id)?;
    let gone: BTreeSet<&str> = leaves.iter().map(|l| l.identity.as_str()).collect();
    let mut events = Vec::new();
    for identity in gone {
        let (Some(connection), Some(member)) = (autos.get(identity), members.get(identity)) else {
            continue;
        };
        if connection.ended_at.is_some() {
            continue;
        }
        let Some(owns) = owns(h, tx, connection)? else {
            continue;
        };
        let mine = leaves
            .iter()
            .any(|l| l.identity == identity && owns.holds(&l.instance));
        if mine && !member.instances.iter().any(|i| owns.holds(i)) {
            events.extend(own_left(h, tx, connection, member)?);
        }
    }
    Ok(events)
}

/// No instance that `connection` brought in is in the group any more, but
/// `member` is: it has ended, unless it holds every instance and others are
/// there. The human hears that then, with what they can do, unless the removal
/// of the member is on its way.
fn own_left(
    h: &dyn ConnectionsHost,
    tx: &mut dyn Tx,
    connection: &AutoConnection,
    member: &Member,
) -> Result<Vec<Json>, StorageError> {
    let (group_id, identity) = (&connection.group_id, &connection.identity);
    if member.instances.is_empty()
        || connection.ending.is_none()
        || auto_instances(connection)?.is_some()
    {
        return connection_ended(h, tx, group_id, identity, LEFT);
    }
    if !membership::is_unconfirmed(tx, group_id)? && !removes_all(h, tx, group_id, identity)? {
        let revoke = format!("agentconnect trust revoke {group_id} {identity}");
        let hint = format!(
            "The device that the rule connected has left. The member's other devices are still \
             in the group and held, and nothing is sent to the group. To remove the member: \
             `{revoke} --all-instances`. To let them go on as an ordinary member: \
             `{revoke} --abandon`."
        );
        end_failed(h, tx, connection, "no_instance", Some(&hint))?;
    }
    Ok(Vec::new())
}

/// Whether the approval that made a connection is still being carried out: its
/// peer isn't in the group yet, rather than gone.
fn under_way(
    h: &dyn ConnectionsHost,
    tx: &dyn Tx,
    c: &AutoConnection,
) -> Result<bool, StorageError> {
    let status = if c.via == "join" {
        h.approval(tx, &c.request_id)?.map(|a| a.status)
    } else {
        knocks::status_of(tx, &c.request_id)?
    };
    Ok(status.is_some_and(|s| ["pending", "auto", "approving"].contains(&s.as_str())))
}

/// End the connections whose peer, or the instance they brought in, isn't in
/// the group as it was confirmed. Nothing told of that while it wasn't.
fn end_those_gone(
    h: &dyn ConnectionsHost,
    tx: &mut dyn Tx,
    group_id: &str,
) -> Result<(), StorageError> {
    let members = h.members(tx, group_id)?;
    let mut events = Vec::new();
    for (identity, c) in store::autos(tx, group_id)? {
        if c.ended_at.is_some() || under_way(h, tx, &c)? {
            continue;
        }
        let Some(member) = members.iter().find(|m| m.identity == identity) else {
            events.extend(connection_ended(h, tx, group_id, &identity, LEFT)?);
            continue;
        };
        if let Some(owns) = owns(h, tx, &c)?
            && !member.instances.iter().any(|i| owns.holds(i))
        {
            events.extend(own_left(h, tx, &c, member)?);
        }
    }
    h.notify_soon(events);
    Ok(())
}

/// This instance came back into the group by re-sync, and the group is
/// confirmed. A connection whose peer is gone has ended, and the instances that
/// an ending one brought in are to be removed still, as far as they are there.
/// The removal of a whole identity waits itself, or else the human was told
/// that it failed. Does nothing before the group is confirmed: whoever made a
/// false copy chose who is in it. In the caller's transaction.
///
/// # Errors
///
/// The store's, or a corrupt connection row's.
pub fn end_after_return(
    h: &dyn ConnectionsHost,
    tx: &mut dyn Tx,
    group_id: &str,
) -> Result<(), StorageError> {
    if membership::is_unconfirmed(tx, group_id)? {
        return Ok(());
    }
    end_those_gone(h, tx, group_id)?;
    let members = h.members(tx, group_id)?;
    for (identity, mut c) in store::autos(tx, group_id)? {
        if c.ended_at.is_some() || c.ending.is_none() {
            continue;
        }
        let Some(recorded) = auto_instances(&c)? else {
            continue;
        };
        let still: Vec<String> = members
            .iter()
            .filter(|m| m.identity == identity)
            .flat_map(|m| &m.instances)
            .filter(|i| recorded.contains(&i.instance_id))
            .map(|i| i.instance_id.clone())
            .collect();
        if still.is_empty() {
            let events = connection_ended(h, tx, group_id, &identity, LEFT)?;
            h.notify_soon(events);
            continue;
        }
        store::set_instances(tx, group_id, &identity, Some(&still))?;
        c.instances = Some(pyjson::dumps(&Json::Array(
            still.iter().map(|i| text(i)).collect(),
        )));
        end_now(h, tx, &c, "revoked", false)?;
    }
    Ok(())
}

/// Whether a removal of `identity` as a whole is queued.
fn removes_all(
    h: &dyn ConnectionsHost,
    tx: &dyn Tx,
    group_id: &str,
    identity: &str,
) -> Result<bool, StorageError> {
    let whole = object(vec![("type", text("remove")), ("identity", text(identity))]);
    let whole = Value::from(&whole);
    let queued = h.queued_commits(tx)?;
    Ok(queued
        .iter()
        .any(|(group, intent)| group == group_id && Value::from(intent) == whole))
}

/// When a connection rule `rule` approves now ends under its lifetime
/// (`expiry`).
///
/// # Errors
///
/// The store's.
pub fn expiry(tx: &dyn Tx, rule: &str, now: i64) -> Result<Option<i64>, StorageError> {
    // Saturating: an end past `i64::MAX` is never, as the Python's (whose
    // integers don't overflow) is never due.
    Ok(rule_lifetime(tx, rule)?.map(|l| now.saturating_add(l)))
}

/// When a connection ends (`ends_at`): its own lifetime from its approval,
/// or the rule's lifetime now if that is shorter, and within its restricted
/// tier's (ADR-007 Decision 6). A lowered lifetime shortens live
/// connections; a raised one, or a rule removed, doesn't lengthen them
/// (ADR-007 Decisions 1 and 7).
///
/// # Errors
///
/// The store's.
pub fn ends_at(
    h: &dyn ConnectionsHost,
    tx: &dyn Tx,
    c: &AutoConnection,
) -> Result<Option<i64>, StorageError> {
    ends_at_with(tx, c, h.tier_lifetime(tx, &c.group_id)?, h.now())
}

/// [`ends_at`] with the restricted tier's connection lifetime already read
/// (`tier_lifetime`, `None` for a group that isn't a tier's).
///
/// # Errors
///
/// The store's.
pub fn ends_at_with(
    tx: &dyn Tx,
    c: &AutoConnection,
    tier_lifetime: Option<i64>,
    now: i64,
) -> Result<Option<i64>, StorageError> {
    let mut ends: Vec<i64> = c.expires_at.into_iter().collect();
    if let Some(l) = rule_lifetime(tx, &c.rule)? {
        ends.push(c.approved_at.saturating_add(l));
    }
    if let Some(t) = tier_lifetime {
        ends.push(c.approved_at.saturating_add(t));
    }
    let early = early(tx, c, now)?;
    Ok(ends.into_iter().min().map(|e| e.saturating_sub(early)))
}

/// How much earlier than its stored times a connection ends: 0, unless the clock
/// was put back since its approval, or that lies in the future, or did. What it
/// has lasted is counted then ([`open_times::counted`], [`running::age`]), and
/// the rest is left from `now`.
fn early(tx: &dyn Tx, c: &AutoConnection, now: i64) -> Result<i64, StorageError> {
    let name = running::connection(&c.group_id, &c.identity);
    let ran = open_times::counted(tx, &name, c.approved_at)?;
    let age = running::age(tx, &name, c.approved_at, now)?.max(ran);
    let by_the_clock = now.saturating_sub(c.approved_at);
    Ok(age.saturating_sub(by_the_clock))
}

/// Whether the lifetime that a connection was made with has passed at `now`.
///
/// # Errors
///
/// The store's.
pub(crate) fn lapsed(tx: &dyn Tx, c: &AutoConnection, now: i64) -> Result<bool, StorageError> {
    let early = early(tx, c, now)?;
    Ok(c.expires_at
        .is_some_and(|at| now >= at.saturating_sub(early)))
}

/// When the next connection a rule made ends, if one does (`next_end`).
///
/// # Errors
///
/// The store's.
pub fn next_end(h: &dyn ConnectionsHost) -> Result<Option<i64>, StorageError> {
    in_tx(h, |tx| {
        let mut next = None;
        for c in store::open_autos(tx)? {
            if c.ending.is_none()
                && let Some(e) = ends_at(h, tx, &c)?
            {
                next = Some(next.map_or(e, |n: i64| n.min(e)));
            }
        }
        Ok(next)
    })
}

/// Remove the peers whose connection's lifetime has passed, verified or not
/// (`end_due`): the removal tells both sides what any removal tells them. A
/// member's connection ends as a revoked one does; a knock not added yet has
/// its approval withdrawn; a join not added yet is withdrawn
/// ([`withdraw_join`]).
///
/// # Errors
///
/// The store's.
pub fn end_due(h: &dyn ConnectionsHost) -> Result<(), StorageError> {
    for c in open(h)? {
        end_if_due(h, &c)?;
    }
    Ok(())
}

/// The connections that haven't ended.
///
/// # Errors
///
/// The store's.
pub fn open(h: &dyn ConnectionsHost) -> Result<Vec<AutoConnection>, StorageError> {
    in_tx(h, |tx| store::open_autos(tx))
}

/// [`end_due`] for one connection, as it is in the store now.
///
/// # Errors
///
/// The store's.
pub fn end_if_due(h: &dyn ConnectionsHost, c: &AutoConnection) -> Result<(), StorageError> {
    let ends = in_tx(h, |tx| ends_at(h, tx, c))?;
    if ends.is_none_or(|e| h.now() < e) || c.ending.is_some() {
        return Ok(()); // one ending already has its removal queued
    }
    let member = in_tx(h, |tx| {
        let there = h.members(tx, &c.group_id)?;
        Ok(there.iter().any(|m| m.identity == c.identity)
            // Missing from a false copy, rather than not added yet.
            || membership::is_unconfirmed(tx, &c.group_id)? && !under_way(h, tx, c)?)
    })?;
    if member {
        h.transaction(&mut |tx| end_now(h, tx, c, "lifetime", false))
    } else if c.via == "knock" {
        // Not added yet: the approval is withdrawn, its group goes.
        h.transaction(&mut |tx| h.add_failed(tx, &c.request_id, "lifetime"))
    } else {
        h.transaction(&mut |tx| withdraw_join(h, tx, &c.group_id, &c.identity, &c.request_id))
    }
}

/// The connections rules made, live or ended within the audit retention,
/// for the human's `approvals list` (`automatic`, ADR-007 Decision 8).
///
/// # Errors
///
/// The store's.
pub fn automatic(h: &dyn ConnectionsHost) -> Result<Vec<Json>, StorageError> {
    let retention = h.audit_retention_days() * 86_400;
    let now = h.now();
    in_tx(h, |tx| {
        let mut out = Vec::new();
        for c in store::automatic(tx, now - retention)? {
            let member = h
                .members(tx, &c.group_id)?
                .into_iter()
                .find(|m| m.identity == c.identity);
            let state = if c.ended_at.is_some() {
                "ended"
            } else if c.ending.as_deref().is_some_and(|e| !e.is_empty()) {
                "ending"
            } else if member.is_some_and(|m| m.verified) {
                "verified"
            } else {
                "auto"
            };
            let mut entry = vec![
                ("request_id", text(&c.request_id)),
                ("source", text(&c.via)),
                ("rule", text(&c.rule)),
                ("anchor", text(&c.anchor)),
                ("detail", opt_text(connection_detail(tx, &c)?.as_deref())),
                ("introducer", opt_text(c.introducer.as_deref())),
                ("group_id", text(&c.group_id)),
                ("identity", text(&c.identity)),
                (
                    "fingerprint",
                    text(&fingerprint(&c.identity, "auto_connections.identity")?),
                ),
                (
                    "display_name",
                    text(c.display_name.as_deref().unwrap_or("")),
                ),
                ("note", opt_text(c.note.as_deref())),
                ("display_name_verified", Json::Bool(false)),
                ("approved_at", number(c.approved_at)),
                ("expires_at", opt_number(ends_at(h, tx, &c)?)),
                ("state", text(state)),
            ];
            if let Some(directory) = &c.directory {
                entry.push((
                    "listing",
                    object(vec![
                        ("directory", text(directory)),
                        ("name", opt_text(c.name.as_deref())),
                    ]),
                ));
            }
            out.push(object(entry));
        }
        Ok(out)
    })
}
