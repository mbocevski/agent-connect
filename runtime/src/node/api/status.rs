//! `GET /v0/status` (`Engine.status`, and the agent's `AgentApi.status`):
//! this instance's identity and relay link, its queues and what waits for
//! the human, and when it was last online.
//!
//! The counts are read, never written here: [`Node::status`] first expires
//! the join requests past their hour and, for the human, lapses the knocks
//! that are due, as Python's status does as it lists them. The count uses
//! the same rules (`join_request_lapsed`, `knock_lapsed`, `held_shown`),
//! so it answers the same whether or not those writes ran (before the
//! knocks' service starts, the due knocks are left out alone).
//!
//! [`Node::status`]: crate::node::Node::status
//!
//! For the agent, nothing counts a group hidden from it (an approved knock's
//! group before the knocker is in, and the restricted tier's groups), or one
//! that is gone. A queued frame names its group, if any, in its payload: the
//! agent's count has it only if that group is one it sees, or if it is a
//! first join or a knock (`FrameKind`). Its
//! `held_messages` counts its own held sends in the groups it sees, never a
//! peer's message (SPEC 10.2), and its `pending_approvals` the join requests
//! only: the agent doesn't learn of incoming knocks.

use std::collections::HashSet;

use crate::approvals::join_request_lapsed;
use crate::delivery_queue::ADAPTER_NAME;
use crate::held::held_shown;
use crate::invites::REJOIN_KEY;
use crate::knocks::owner::knock_lapsed;
use crate::limits::MAX_DEPTH;
use crate::platform::{StorageError, Tx};
use crate::pyjson::{self, Json};
use crate::store::held::HeldRow;
use crate::store::{GroupRow, groups, inbox, invites, knocks, kv, membership, outbox, queue};

use super::super::events::{flags, hidden};

pub use crate::retention::MAILBOX_TTL_SECS;
/// From how long offline the status warns (`OFFLINE_WARN_SECS`, 5 days).
pub const OFFLINE_WARN_SECS: i64 = 5 * 86_400;
/// The `kv` key of when this instance last read its mailbox (`LAST_ONLINE`).
pub const LAST_ONLINE: &str = "last_online";

/// Who asks: the human sees everything; the agent what is its.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Scope {
    /// The human.
    Human,
    /// The main agent.
    Agent,
}

/// What the status says of the node itself.
#[derive(Clone, Copy, Debug)]
pub struct Facts<'a> {
    /// The identity (`ac:v0:…`).
    pub identity: &'a str,
    /// Its fingerprint.
    pub fingerprint: &'a str,
    /// This instance's id, in hex.
    pub instance_id: &'a str,
    /// This instance's device key ([`crate::device_key`]).
    pub device_key: &'a str,
    /// This instance's mailbox.
    pub mailbox_id: &'a str,
    /// The relay's origin: its configured URL's scheme and host, or a
    /// placeholder (`platform::url_origin`), never a password or a token.
    pub relay_url: &'a str,
    /// The keystore's kind.
    pub keystore: &'a str,
    /// Whether the relay link is up.
    pub connected: bool,
    /// Whether the MCP delivery queue is one of the node's adapters.
    pub serves_queue: bool,
    /// Now, in seconds.
    pub now: i64,
}

/// The status (`Engine.status`, `AgentApi.status`), `held` being the pending
/// held messages with the ends of their windows as they are now.
///
/// # Errors
///
/// The store's, also for a stored `last_online` that isn't a number.
pub fn status(
    tx: &dyn Tx,
    facts: &Facts<'_>,
    scope: Scope,
    held: &[HeldRow],
) -> Result<Json, StorageError> {
    let agent = scope == Scope::Agent;
    let now = facts.now;
    let all = groups::all(tx)?;
    // The agent's are the groups it sees; one with no row is hidden from it.
    let visible: HashSet<&str> = all
        .iter()
        .filter(|g| !hidden(Some((g.hidden, g.tier))))
        .map(|g| g.group_id.as_str())
        .collect();
    let counted = |group: Option<&str>| !agent || group.is_some_and(|g| visible.contains(g));
    let shown: Vec<_> = all.iter().filter(|g| counted(Some(&g.group_id))).collect();
    let mut joins = 0;
    for a in invites::approvals(tx, "pending")? {
        joins += usize::from(counted(Some(&a.group_id)) && !join_request_lapsed(tx, now, &a)?);
    }
    let knocking = if agent {
        0
    } else {
        knocks::in_states(tx, &["pending"])?
            .into_iter()
            .filter(|r| !knock_lapsed(now, r.lapses_at))
            .count()
    };
    let mut queued = 0;
    for r in outbox::in_state(tx, "queued")? {
        let has = match r.group_id.as_deref() {
            _ if !agent => true,
            None if r.kind == "frame" => match frame_group(tx, &r.payload)? {
                FrameGroup::Of(group) => counted(Some(&group)),
                FrameGroup::NoneYet => true,
                FrameGroup::Unknown => false,
            },
            group => counted(group),
        };
        queued += usize::from(has);
    }
    let waiting = inbox::pending(tx, None, None, None, 0)?
        .into_iter()
        .filter(|r| counted(r.group_id.as_deref()))
        .count();
    let mut held_count = 0;
    for r in held {
        if agent {
            // Its own sends, in a group it sees (`AgentApi._shown`: a group
            // with no row is hidden).
            if held_shown(r, now, Some("out")) && !hidden(flags(tx, &r.group_id)?) {
                held_count += 1;
            }
        } else if held_shown(r, now, None) {
            held_count += 1;
        }
    }
    // What an MCP session left in a queue nothing here serves.
    let mut unread = 0;
    if !facts.serves_queue {
        for (group, messages) in queue::counts(tx, ADAPTER_NAME)? {
            if counted(group.as_deref()) {
                unread += messages;
            }
        }
    }
    let n = |v: usize| Json::Number(v.into());
    let s = |v: &str| Json::String(v.to_owned());
    let mut status = vec![
        ("identity".into(), s(facts.identity)),
        ("fingerprint".into(), s(facts.fingerprint)),
        ("instance_id".into(), s(facts.instance_id)),
        ("device_key".into(), s(facts.device_key)),
        ("mailbox_id".into(), s(facts.mailbox_id)),
        (
            "relay".into(),
            Json::Object(vec![
                ("url".into(), s(facts.relay_url)),
                ("connected".into(), Json::Bool(facts.connected)),
            ]),
        ),
        ("keystore".into(), s(facts.keystore)),
        (
            "groups".into(),
            n(shown.iter().filter(|g| g.status == "active").count()),
        ),
        (
            "out_of_sync".into(),
            Json::Array(
                shown
                    .iter()
                    .filter(|g| g.out_of_sync)
                    .map(|g| s(&g.group_id))
                    .collect(),
            ),
        ),
        ("outbox_queued".into(), n(queued)),
        ("inbox_pending".into(), n(waiting)),
        ("pending_approvals".into(), n(joins + knocking)),
        ("held_messages".into(), n(held_count)),
        ("offline".into(), offline(tx, now, facts.connected)?),
    ];
    status.extend(unconfirmed(tx, &shown)?);
    if unread > 0 {
        status.push(("mcp_queue_unread".into(), Json::Number(unread.into())));
    }
    Ok(Json::Object(status))
}

/// The groups that this instance came back to and that nobody confirmed yet
/// (ADR-014), if there are any.
fn unconfirmed(tx: &dyn Tx, shown: &[&GroupRow]) -> Result<Option<(String, Json)>, StorageError> {
    let mut found = Vec::new();
    for g in shown.iter().filter(|g| g.status == "active") {
        if membership::is_unconfirmed(tx, &g.group_id)? {
            found.push(Json::String(g.group_id.clone()));
        }
    }
    Ok((!found.is_empty()).then(|| ("unconfirmed".into(), Json::Array(found))))
}

/// `status.offline` (ADR-005 Decision 3, `Engine.offline`): when this
/// instance was last online (now, while connected), and a warning as it
/// nears or passes the relay's 7-day mailbox TTL.
///
/// # Errors
///
/// The store's, also for a stored value that isn't a number.
pub fn offline(tx: &dyn Tx, now: i64, connected: bool) -> Result<Json, StorageError> {
    let last = if connected {
        Some(now)
    } else {
        match kv::get(tx, LAST_ONLINE)?.filter(|raw| !raw.is_empty()) {
            Some(raw) => Some(
                raw.parse::<i64>()
                    .map_err(|_| StorageError::Corrupt("kv.last_online".into()))?,
            ),
            None => None,
        }
    };
    let warning = match last {
        Some(last) if now - last >= MAILBOX_TTL_SECS => Some(
            "offline longer than the relay keeps messages (7 days): commits may be lost, \
             and groups out of sync"
                .to_owned(),
        ),
        Some(last) if now - last >= OFFLINE_WARN_SECS => {
            let left = (last + MAILBOX_TTL_SECS - now).div_euclid(3600);
            Some(format!(
                "offline for days: the relay drops this mailbox's messages in {left} h"
            ))
        }
        _ => None,
    };
    Ok(Json::Object(vec![
        (
            "last_online_at".into(),
            last.map_or(Json::Null, |v| Json::Number(v.into())),
        ),
        ("warning".into(), warning.map_or(Json::Null, Json::String)),
    ]))
}

/// A request to the relay that is queued as a frame, by its `t`: every
/// client frame of SPEC 8.2 but `auth` and `ack`, which are never queued. A
/// kind that is none of these isn't in the agent's count.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum FrameKind {
    Send,
    GroupCreate,
    GroupDelete,
    InviteConsume,
    Join,
    Knock,
}

impl FrameKind {
    fn of(t: &str) -> Option<Self> {
        Some(match t {
            "send" => Self::Send,
            "group.create" => Self::GroupCreate,
            "group.delete" => Self::GroupDelete,
            "invite.consume" => Self::InviteConsume,
            "join" => Self::Join,
            "knock" => Self::Knock,
            _ => return None,
        })
    }
}

/// The group a queued frame belongs to.
enum FrameGroup {
    /// This one.
    Of(String),
    /// None here yet: a first join, or a knock.
    NoneYet,
    /// It can't be told.
    Unknown,
}

/// The group of the frame in a queued row's `payload`: the one place that
/// maps each kind of frame to it.
fn frame_group(tx: &dyn Tx, payload: &Json) -> Result<FrameGroup, StorageError> {
    let text = |of: Option<&Json>, key: &str| match of.and_then(|o| o.get(key)) {
        Some(Json::String(s)) => Some(s.clone()),
        _ => None,
    };
    let frame = payload.get("frame");
    let Some(kind) = text(frame, "t").and_then(|t| FrameKind::of(&t)) else {
        return Ok(FrameGroup::Unknown);
    };
    let group = match kind {
        FrameKind::GroupCreate | FrameKind::GroupDelete => text(frame, "group_id"),
        FrameKind::Send => text(frame.and_then(|f| f.get("env")), "group_id"),
        FrameKind::InviteConsume => match text(frame, "invite_id") {
            Some(id) => invites::invite(tx, &id)?.map(|invite| invite.group_id),
            None => None,
        },
        FrameKind::Join => match text(frame, "invite_id") {
            Some(id) => return Ok(join_group(tx, &id)?.unwrap_or(FrameGroup::Unknown)),
            None => None,
        },
        FrameKind::Knock => return Ok(FrameGroup::NoneYet),
    };
    Ok(group.map_or(FrameGroup::Unknown, FrameGroup::Of))
}

/// The group of the join through `invite_id`; `None` for one that isn't
/// kept. Once its Welcome came, the join has its group, and what it was to
/// rejoin is forgotten, though its request may still wait for its answer.
fn join_group(tx: &dyn Tx, invite_id: &str) -> Result<Option<FrameGroup>, StorageError> {
    let Some((_, joined)) = invites::join_status(tx, invite_id)? else {
        return Ok(None);
    };
    if let Some(group) = joined {
        return Ok(Some(FrameGroup::Of(group)));
    }
    let Some(target) = kv::get(tx, &format!("{REJOIN_KEY}/{invite_id}"))? else {
        return Ok(Some(FrameGroup::NoneYet));
    };
    let target = pyjson::loads(target.as_bytes(), MAX_DEPTH).ok();
    Ok(match target.as_ref().and_then(|t| t.get("group_id")) {
        Some(Json::String(group)) => Some(FrameGroup::Of(group.clone())),
        _ => None,
    })
}

#[cfg(test)]
mod tests;
