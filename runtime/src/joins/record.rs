//! A verified JoinRequest's transaction (SPEC §6.2), as the Python
//! runtime's engine records it (the `body` of `_on_join_request`): the
//! early drops, the replay ledger, the standing rules' decision, the
//! request's approval row and its event, and a rule's or `auto_approve`'s
//! approval. Then, once it commits, the human hears of rules at a cap
//! (`_join_recorded`).
//!
//! Every write is on the caller's transaction (`_apply`'s): the ledger row,
//! the approval, its event and the inbox row are one transaction, and a
//! refused approval rolls them all back, as the Python's raise does.

use agentconnect_core::encoding::b64;

use super::receive::{Verified, flood_event};
use super::{JOIN_IDENTITY_FULL, MAX_PENDING_PER_IDENTITY};
use crate::approvals::{
    APPROVAL_TIMEOUT_SECS, ApproveHost, asked_by, own_identity_fields, pinned_to_key,
    role_holder_fields,
};
use crate::device_key::Pin;
use crate::evaluation::Decision;
use crate::groups::{GroupError, may_remove};
use crate::platform::Tx;
use crate::pyjson::Json;
use crate::send::BoxFuture;
use crate::store::GroupRow;
use crate::store::invites::InviteRow;
use crate::store::trust::AutoConnection;
use crate::trust::{Introduced, Request};

/// The rules found at a cap, for the human once the request commits.
pub type Capped = Vec<(String, &'static str)>;

/// What a verified request's transaction asks of the rest of the runtime.
/// Each call is on the request's transaction.
pub trait RecordHost: ApproveHost {
    /// The core's verified request.
    type Request;

    /// This instance's identity.
    fn me(&self) -> String;

    /// `policy.join_ledger_per_invite`.
    fn join_ledger_per_invite(&self) -> i64;

    /// `policy.max_pending_joins_per_invite`.
    fn max_pending_joins_per_invite(&self) -> i64;

    /// `policy.auto_approve`.
    fn auto_approve(&self) -> bool;

    /// The invite's entries in the join ledger (`join_ledger_count`).
    ///
    /// # Errors
    ///
    /// The store's.
    fn ledger_count(&self, tx: &dyn Tx, invite_id: &str) -> Result<i64, GroupError>;

    /// Whether the join ledger remembers this request id or KeyPackage.
    ///
    /// # Errors
    ///
    /// The ledger's.
    fn ledger_seen(&self, key: &[u8], kp_ref: &[u8]) -> Result<bool, GroupError>;

    /// Remember the request in the join ledger, in memory and in the store
    /// (`replay.remember`): `None` if it is new, else the reason code to
    /// drop it with.
    ///
    /// # Errors
    ///
    /// The store's.
    fn remember(
        &self,
        tx: &mut dyn Tx,
        request: &Self::Request,
        key: &[u8],
        verified: &Verified,
        request_id: &str,
        invite_id: &str,
    ) -> Result<Option<String>, GroupError>;

    /// Whether the group lists the instance with this mailbox already
    /// (`approvals::listed`).
    ///
    /// # Errors
    ///
    /// The store's.
    fn listed(&self, tx: &dyn Tx, group_id: &str, mailbox_id: &str) -> Result<bool, GroupError>;

    /// Whether the human blocks `identity` (`knockers::blocked`).
    ///
    /// # Errors
    ///
    /// The store's.
    fn blocked(&self, tx: &dyn Tx, identity: &str) -> Result<bool, GroupError>;

    /// The group, as stored.
    ///
    /// # Errors
    ///
    /// The store's.
    fn group(&self, tx: &dyn Tx, group_id: &str) -> Result<Option<GroupRow>, GroupError>;

    /// The connection a rule made for `identity` in the group, if any.
    ///
    /// # Errors
    ///
    /// The store's.
    fn auto_connection(
        &self,
        tx: &dyn Tx,
        group_id: &str,
        identity: &str,
    ) -> Result<Option<AutoConnection>, GroupError>;

    /// `identity`'s unused introductions (`introductions.candidates`).
    ///
    /// # Errors
    ///
    /// The store's.
    fn introductions(&self, tx: &dyn Tx, identity: &str) -> Result<Vec<Introduced>, GroupError>;

    /// What the standing rules decide (`evaluation.decide`).
    ///
    /// # Errors
    ///
    /// The store's.
    fn decide(&self, tx: &mut dyn Tx, request: &Request) -> Result<Decision, GroupError>;

    /// Whether an approval with this request id, or an undecided one with
    /// this KeyPackage, exists.
    ///
    /// # Errors
    ///
    /// The store's.
    fn approval_taken(
        &self,
        tx: &dyn Tx,
        request_id: &str,
        kp_ref: &str,
    ) -> Result<bool, GroupError>;

    /// The invite's requests waiting since `since`, all, or only those
    /// claiming `identity` (`pending_approvals_for`, `_of`).
    ///
    /// # Errors
    ///
    /// The store's.
    fn pending(
        &self,
        tx: &dyn Tx,
        invite_id: &str,
        identity: Option<&str>,
        since: i64,
    ) -> Result<i64, GroupError>;

    /// Record the message's inbox row.
    ///
    /// # Errors
    ///
    /// The store's.
    fn record_inbox(
        &self,
        tx: &mut dyn Tx,
        sender: &str,
        msg_id: &str,
        state: &str,
    ) -> Result<(), GroupError>;

    /// Add the request's approval row, `pending` (`add_approval`).
    ///
    /// # Errors
    ///
    /// The store's.
    fn add_approval(&self, tx: &mut dyn Tx, approval: &Json) -> Result<(), GroupError>;

    /// The audit row of a dropped join request.
    ///
    /// # Errors
    ///
    /// The store's.
    #[allow(clippy::too_many_arguments)]
    fn audit_dropped(
        &self,
        tx: &mut dyn Tx,
        group_id: &str,
        sender: &str,
        msg_id: &str,
        size: usize,
        reason: &str,
    ) -> Result<(), GroupError>;

    /// Record the human's event in the transaction; it is told once the
    /// transaction commits (`emit`, batched).
    ///
    /// # Errors
    ///
    /// The store's.
    fn emit(
        &self,
        tx: &mut dyn Tx,
        group_id: Option<&str>,
        kind: &str,
        data: Json,
    ) -> Result<(), GroupError>;

    /// The introduction a rule's approval uses, if one (`introductions.pick`).
    ///
    /// # Errors
    ///
    /// The store's.
    fn pick_introduction(
        &self,
        tx: &dyn Tx,
        rule: &str,
        candidates: &[Introduced],
    ) -> Result<Option<Introduced>, GroupError>;

    /// Mark the introduction used by this request (`introductions.use`):
    /// the connection's introduction fields.
    ///
    /// # Errors
    ///
    /// The store's.
    fn use_introduction(
        &self,
        tx: &mut dyn Tx,
        used: &Introduced,
        request_id: &str,
    ) -> Result<AutoConnection, GroupError>;

    /// Add a connection a rule made: `false` when one is open already.
    ///
    /// # Errors
    ///
    /// The store's.
    fn add_auto(&self, tx: &mut dyn Tx, row: &AutoConnection) -> Result<bool, GroupError>;

    /// Count a use of the rule (`add_rule_use`).
    ///
    /// # Errors
    ///
    /// The store's.
    fn add_rule_use(&self, tx: &mut dyn Tx, rule: &str) -> Result<(), GroupError>;

    /// When a connection the rule makes now ends (`rules.expiry`).
    ///
    /// # Errors
    ///
    /// The store's.
    fn rule_expiry(&self, tx: &dyn Tx, rule: &str) -> Result<Option<i64>, GroupError>;

    /// What a rule's approval writes besides its connection
    /// (`rules.approved`).
    ///
    /// # Errors
    ///
    /// The store's.
    fn rule_approved(
        &self,
        tx: &mut dyn Tx,
        group_id: &str,
        request_id: &str,
    ) -> Result<(), GroupError>;

    /// Approve the request without asking the human
    /// (`approvals::approve_join`).
    ///
    /// # Errors
    ///
    /// Its refusal, which rolls the request back.
    fn approve_join(&self, tx: &mut dyn Tx, request_id: &str) -> Result<(), GroupError>;

    /// Whether this instance came back to the group, and it isn't confirmed yet
    /// that it is the real one (ADR-014): only the human lets anybody in then.
    ///
    /// # Errors
    ///
    /// The store's.
    fn is_unconfirmed(&self, tx: &dyn Tx, group_id: &str) -> Result<bool, GroupError>;

    /// Run `f` as the request's transaction (`_apply`): its events are told
    /// once it commits.
    ///
    /// # Errors
    ///
    /// What `f` returned, or the store's.
    fn transact(
        &self,
        f: &mut dyn FnMut(&mut dyn Tx) -> Result<Recorded, GroupError>,
    ) -> Result<Recorded, GroupError>;

    /// The in-memory join ledger has no remove: rebuild it from the store
    /// after a transaction that didn't commit (`_load_join_ledger`).
    fn reload_ledger(&self);

    /// Tell the human of the rules at a cap (`rules.tell_capped`).
    fn tell_capped<'a>(&'a self, capped: &'a Capped) -> BoxFuture<'a, Result<(), GroupError>>;

    /// Whether a rule has connected `identity` in the group, ended or not
    /// (`identity in auto_connections(group_id)`).
    ///
    /// # Errors
    ///
    /// The store's.
    fn connected_by_rule(&self, group_id: &str, identity: &str) -> Result<bool, GroupError>;

    /// Wake the timer that ends a rule's connections (`knocks.wake`).
    fn wake_knocks(&self);
}

/// A verified request, recorded (`_apply("join_request", body)`), then
/// what follows its commit (`_join_recorded`). On any failure the in-memory
/// ledger is rebuilt from the store, which rolled back.
///
/// # Errors
///
/// The transaction's, or telling the human's.
pub async fn recorded<H: RecordHost + ?Sized>(
    host: &H,
    r: &Req<'_, H::Request>,
) -> Result<(), GroupError> {
    let ended = async {
        let recorded = host.transact(&mut |tx| record(host, tx, r))?;
        // After the commit: the human hears of rules at a cap, and the
        // timer that ends a rule's connections looks again if one approved
        // this request.
        host.tell_capped(&recorded.capped).await?;
        if host.connected_by_rule(&r.invite.group_id, &r.verified.identity)? {
            host.wake_knocks();
        }
        Ok(())
    }
    .await;
    if ended.is_err() {
        host.reload_ledger();
    }
    ended
}

/// What a request's transaction ended with: `dropped` or `held`, and the
/// rules found at a cap.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Recorded {
    /// `dropped` or `held`.
    pub state: &'static str,
    /// The rules at a cap, for the human once it commits.
    pub capped: Capped,
}

/// The facts of the request the transaction is about.
pub struct Req<'a, R> {
    /// The inbox row's sender (`inbox_sender`).
    pub row: &'a str,
    /// The request id: the envelope's msg id.
    pub msg_id: &'a str,
    /// The request's bytes.
    pub raw: &'a [u8],
    /// Its invite.
    pub invite: &'a InviteRow,
    /// What the core verified.
    pub verified: &'a Verified,
    /// The core's request itself.
    pub request: &'a R,
}

fn text(s: &str) -> Json {
    Json::String(s.to_owned())
}

/// The transaction of a verified request (the `body` of
/// `_on_join_request`): `dropped`, with its reason audited, or `held` for
/// the human, perhaps approved at once by a rule or `auto_approve`.
///
/// # Errors
///
/// The store's, or a refused approval: either rolls the request back.
pub fn record<H: RecordHost + ?Sized>(
    host: &H,
    tx: &mut dyn Tx,
    r: &Req<'_, H::Request>,
) -> Result<Recorded, GroupError> {
    let mut capped = Capped::new();
    let state = body(host, tx, r, &mut capped)?;
    Ok(Recorded { state, capped })
}

fn body<H: RecordHost + ?Sized>(
    host: &H,
    tx: &mut dyn Tx,
    r: &Req<'_, H::Request>,
    capped: &mut Capped,
) -> Result<&'static str, GroupError> {
    let invite = r.invite;
    let verified = r.verified;
    let group_id = invite.group_id.as_str();
    let invite_id = invite.invite_id.as_str();
    let request_id = r.msg_id;
    let kp_ref = b64(&verified.key_package_ref);
    // A join's ledger key is its request id, as text (`replay.entry_key`).
    let key = request_id.as_bytes();
    if let Some(early) = early_drop(host, tx, invite, key, verified)? {
        return if early == "join_not_replica" {
            drop_it(host, tx, r, early)
        } else {
            flooded(host, tx, r, early)
        };
    }
    if let Some(refused) = host.remember(tx, r.request, key, verified, request_id, invite_id)? {
        if refused == "join_ledger_full" {
            let (group, kind, data) = flood_event(None, None, &refused, None, host.now(), 0);
            host.emit(tx, group.as_deref(), kind, data)?;
        }
        return drop_it(host, tx, r, &refused);
    }
    // An instance the group lists already can't be added: the human removes
    // it first, if it lost the group.
    let listed = host.listed(tx, group_id, &verified.mailbox_id)?;
    // Another device of this runtime's own identity would count as this one:
    // the human decides, unless they made the invite for its key (`early_drop`
    // refused any other).
    let own = verified.identity == host.me();
    // So would one of the group's owner or of an admin have the role at once:
    // the human decides (SPEC 6.2 step 4).
    let holds = if own {
        None
    } else {
        host.role_held(tx, group_id, &verified.identity)?
    };
    let ruled = if listed || own || holds.is_some() {
        None
    } else {
        rule_decision(host, tx, invite, verified)?
    };
    let taken = match join_taken(host, tx, request_id, &kp_ref, invite_id, &verified.identity)? {
        Some(taken) => Some(taken),
        None => not_pinned(invite, ruled.as_ref(), capped),
    };
    if let Some(taken) = taken {
        return if taken == JOIN_IDENTITY_FULL {
            flooded(host, tx, r, taken)
        } else {
            drop_it(host, tx, r, taken)
        };
    }
    let since = host.now() - APPROVAL_TIMEOUT_SECS;
    if host.pending(tx, invite_id, None, since)? >= host.max_pending_joins_per_invite() {
        return flooded(host, tx, r, "join_invite_full");
    }
    // Before any approval: it checks the request's sender by this row.
    host.record_inbox(tx, r.row, request_id, "done")?;
    let int = |n: i64| Json::Number(n.into());
    host.add_approval(
        tx,
        &Json::Object(vec![
            ("request_id".into(), text(request_id)),
            ("invite_id".into(), text(invite_id)),
            ("group_id".into(), text(group_id)),
            ("request".into(), text(&b64(r.raw))),
            ("identity".into(), text(&verified.identity)),
            ("display_name".into(), text(&verified.display_name)),
            ("mailbox_id".into(), text(&verified.mailbox_id)),
            ("received_at".into(), int(host.now())),
            ("kp_ref".into(), text(&kp_ref)),
            ("instance_id".into(), text(&verified.instance_id)),
        ]),
    )?;
    let waiting = host.pending(tx, invite_id, Some(&verified.identity), since)?;
    let mut told = asked_by(
        request_id,
        &verified.identity,
        Some(&verified.instance_id),
        &verified.mailbox_id,
        &verified.display_name,
        waiting,
    );
    if own {
        let key = Some(&verified.sig_key);
        told.extend(own_identity_fields(key, pinned_to_key(invite)));
    } else if let Some(role) = holds {
        told.extend(role_holder_fields(role, Some(&verified.sig_key)));
    }
    host.emit(tx, Some(group_id), "pending_approval", Json::Object(told))?;
    if !rule_approves(host, tx, r, ruled, capped)?
        && host.auto_approve()
        && !listed
        && (!own || pinned_to_key(invite))
        && holds.is_none()
        // Only the pinned rule decides on a --pinned-only invite.
        && !invite.pinned_only
        && !host.blocked(tx, &verified.identity)?
    {
        // Joins only. In this transaction, so a failure can't leave the
        // approval pending until it lapses.
        auto_approve(host, tx, group_id, request_id)?;
    }
    Ok("held")
}

/// Drop the request: its audit row with the reason, its inbox row
/// `dropped`.
fn drop_it<H: RecordHost + ?Sized>(
    host: &H,
    tx: &mut dyn Tx,
    r: &Req<'_, H::Request>,
    reason: &str,
) -> Result<&'static str, GroupError> {
    host.audit_dropped(
        tx,
        &r.invite.group_id,
        &r.verified.identity,
        r.msg_id,
        r.raw.len(),
        reason,
    )?;
    host.record_inbox(tx, r.row, r.msg_id, "dropped")?;
    Ok("dropped")
}

/// Too many requests: tell the human which limit (naming the identity for
/// too many claiming one), then drop it.
fn flooded<H: RecordHost + ?Sized>(
    host: &H,
    tx: &mut dyn Tx,
    r: &Req<'_, H::Request>,
    reason: &str,
) -> Result<&'static str, GroupError> {
    let identity = (reason == JOIN_IDENTITY_FULL).then_some(r.verified.identity.as_str());
    let (group, kind, data) = flood_event(
        Some(&r.invite.group_id),
        Some(&r.invite.invite_id),
        reason,
        identity,
        host.now(),
        0,
    );
    host.emit(tx, group.as_deref(), kind, data)?;
    drop_it(host, tx, r, reason)
}

/// Why a request is dropped before the ledger (`_early_drop`): a replica
/// invite refuses another identity, or another device than its pinned
/// one (SPEC 9.4); then the invite's share of the ledger.
fn early_drop<H: RecordHost + ?Sized>(
    host: &H,
    tx: &dyn Tx,
    invite: &InviteRow,
    key: &[u8],
    verified: &Verified,
) -> Result<Option<&'static str>, GroupError> {
    if invite.replica
        && (verified.identity != host.me()
            || invite.instance.as_deref().is_some_and(|pinned| {
                !Pin::stored(pinned).admits(&verified.sig_key, &verified.instance_id)
            }))
    {
        return Ok(Some("join_not_replica"));
    }
    let quota = crate::ledger::join_quota(invite.max_uses, host.join_ledger_per_invite());
    // A replay is dropped as one, not as over the quota.
    if host.ledger_count(tx, &invite.invite_id)? >= quota
        && !host.ledger_seen(key, &verified.key_package_ref)?
    {
        return Ok(Some("join_invite_quota"));
    }
    Ok(None)
}

/// Why a new request can't get an approval of its own (`_join_taken`):
/// its id or KeyPackage taken (`join_replay`), or too many claiming its
/// identity.
fn join_taken<H: RecordHost + ?Sized>(
    host: &H,
    tx: &dyn Tx,
    request_id: &str,
    kp_ref: &str,
    invite_id: &str,
    identity: &str,
) -> Result<Option<&'static str>, GroupError> {
    if host.approval_taken(tx, request_id, kp_ref)? {
        return Ok(Some("join_replay"));
    }
    let since = host.now() - APPROVAL_TIMEOUT_SECS;
    if host.pending(tx, invite_id, Some(identity), since)? >= MAX_PENDING_PER_IDENTITY {
        return Ok(Some(JOIN_IDENTITY_FULL));
    }
    Ok(None)
}

/// SPEC 6.2 step 4: what the standing rules decide for this join
/// (`_rule_decision`), or `None` where no rule may: a replica invite, a
/// full group, a group this member couldn't end the connection in, or an
/// identity whose connection the human revoked.
fn rule_decision<H: RecordHost + ?Sized>(
    host: &H,
    tx: &mut dyn Tx,
    invite: &InviteRow,
    verified: &Verified,
) -> Result<Option<Decision>, GroupError> {
    if invite.replica {
        return Ok(None);
    }
    let group_id = invite.group_id.as_str();
    let room = host.room(tx, group_id)?;
    let group = host.group(tx, group_id)?;
    let removable = group
        .as_ref()
        .is_some_and(|g| may_remove(&Json::from(&g.policy), &host.me()));
    if room.is_some_and(|r| r < 1) || !removable {
        // A connection this member couldn't end is the human's to make.
        return Ok(None);
    }
    let earlier = host.auto_connection(tx, group_id, &verified.identity)?;
    if earlier.is_some_and(|e| e.ending.as_deref() == Some("revoked")) {
        // The human revoked it: whether it comes back is theirs to decide.
        return Ok(None);
    }
    let introductions = host.introductions(tx, &verified.identity)?;
    let request = Request {
        via: "join".into(),
        identity: verified.identity.clone(),
        invite_id: Some(invite.invite_id.clone()),
        group_id: Some(group_id.to_owned()),
        pinned_only: invite.pinned_only,
        or_introduced: invite.or_introduced,
        introductions,
        ..Request::default()
    };
    host.decide(tx, &request).map(Some)
}

/// A `--pinned-only --no-fallback` invite drops, unseen, what the pinned
/// rule doesn't approve (`_not_pinned`); the rules it found at a cap still
/// go to the human.
fn not_pinned(
    invite: &InviteRow,
    ruled: Option<&Decision>,
    capped: &mut Capped,
) -> Option<&'static str> {
    if !invite.no_fallback || ruled.is_some_and(|d| d.approval.is_some()) {
        return None;
    }
    if let Some(d) = ruled {
        capped.extend(d.capped.iter().cloned());
    }
    Some("join_not_pinned")
}

/// Carry out what the rules decided (`_rule_approves`), in the request's
/// transaction: the connection, its use of the rule, and the approval.
fn rule_approves<H: RecordHost + ?Sized>(
    host: &H,
    tx: &mut dyn Tx,
    r: &Req<'_, H::Request>,
    ruled: Option<Decision>,
    capped: &mut Capped,
) -> Result<bool, GroupError> {
    let Some(ruled) = ruled else {
        return Ok(false);
    };
    capped.extend(ruled.capped.iter().cloned());
    let Some(approval) = ruled.approval else {
        return Ok(false);
    };
    let group_id = r.invite.group_id.as_str();
    if host.is_unconfirmed(&*tx, group_id)? {
        return Ok(false);
    }
    let verified = r.verified;
    let mut kept = None;
    if approval.anchor == "introduction" {
        let candidates = host.introductions(tx, &verified.identity)?;
        if let Some(used) = host.pick_introduction(tx, &approval.rule, &candidates)? {
            kept = Some(host.use_introduction(tx, &used, r.msg_id)?);
        }
    }
    let expires_at = host.rule_expiry(tx, &approval.rule)?;
    let base = kept.unwrap_or_default();
    let row = AutoConnection {
        group_id: group_id.to_owned(),
        identity: verified.identity.clone(),
        rule: approval.rule.clone(),
        anchor: approval.anchor.clone(),
        via: "join".into(),
        request_id: r.msg_id.to_owned(),
        rule_hash: approval.hash.clone(),
        approved_at: host.now(),
        expires_at,
        display_name: Some(verified.display_name.clone()),
        ..base
    };
    if !host.add_auto(tx, &row)? {
        // Never reached through `decide`, which sends this to the human.
        return Ok(false);
    }
    host.add_rule_use(tx, &approval.rule)?;
    host.rule_approved(tx, group_id, r.msg_id)?;
    host.approve_join(tx, r.msg_id)?;
    Ok(true)
}

/// `policy.auto_approve` (`_auto_approve`): approve at once, unless the
/// group is full or isn't confirmed, when the request waits for the human.
fn auto_approve<H: RecordHost + ?Sized>(
    host: &H,
    tx: &mut dyn Tx,
    group_id: &str,
    request_id: &str,
) -> Result<(), GroupError> {
    if host.room(tx, group_id)?.is_some_and(|r| r < 1) || host.is_unconfirmed(&*tx, group_id)? {
        return Ok(());
    }
    host.approve_join(tx, request_id)
}
