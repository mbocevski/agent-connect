//! `GET /v0/groups/{gid}` (`Engine.group_info`, and the agent's
//! `AgentApi.group_info`): one group as this instance holds it, its policy
//! and what it says, how this instance's delivery and leave stand, its
//! floor, its members and what each peer said of itself.
//!
//! The human sees every group this instance has a row for, active or not.
//! The agent sees the ones not hidden from it, and the restricted tier's
//! agent its tier's (ADR-007 Decision 6); any other is "no such active
//! group", the words a group that isn't there gets, so the two can't be
//! told apart.
//!
//! What it reads is the Python's, in its order: the stored policy, origin,
//! instances and cards keep the order of their stored JSON. A peer's agent
//! card is marked untrusted, and a member's name is never taken as verified
//! (SPEC 10.1).

use super::super::Node;
use super::super::decide::{trust_of, trust_state};
use super::super::floor::FloorHost;
use super::super::groups::GroupsHost;
use super::super::tx::InTx;
use super::{ApiError, Caller, Stop};
use crate::admissions::{Admissions, Instance};
use crate::floor::register;
use crate::freshness;
use crate::platform::{SqlValue, StorageError, Timer, Transport, Tx};
use crate::pyjson::{self, Json};
use crate::store::{admissions, groups, kv, leaves, members, membership};
use crate::trust::identity_fingerprint;
use agentconnect_core::ChangesUnseen;
use agentconnect_core::group::MemberInfo;
use std::time::Duration;

/// How deep a stored policy, origin or instance list may nest.
const STORED_DEPTH: usize = 64;

/// How long a view waits for the store's row to catch up with the core,
/// while a removal or a leave the core applied is being recorded.
const VIEW_BEHIND_WAIT_SECS: u64 = 5;

fn missing() -> Stop {
    Stop::Refused(ApiError::new(404, "not_found", "no such active group"))
}

fn stored(e: StorageError) -> Stop {
    Stop::Storage(e)
}

fn corrupt(what: &str) -> Stop {
    Stop::Storage(StorageError::Corrupt(what.to_owned()))
}

/// `text` as JSON, its objects' keys in its order.
fn loads(text: &str, what: &str) -> Result<Json, Stop> {
    pyjson::loads(text.as_bytes(), STORED_DEPTH).map_err(|_| corrupt(what))
}

fn text(v: Option<&str>) -> Json {
    v.map_or(Json::Null, |s| Json::String(s.to_owned()))
}

/// Set `key` in `object` as a Python dict does: in its place if it is
/// there, else last.
fn put(object: &mut Vec<(String, Json)>, key: &str, value: Json) {
    match object.iter_mut().find(|(k, _)| k == key) {
        Some((_, v)) => *v = value,
        None => object.push((key.to_owned(), value)),
    }
}

/// The policy's field `key`, `null` if it has none (`policy.get(key)`).
fn field(policy: &Json, key: &str) -> Json {
    policy.get(key).cloned().unwrap_or(Json::Null)
}

/// An instance's `joined_epoch`, as `int(i.get("joined_epoch", 0))` reads
/// it.
fn joined_epoch(instance: &Json) -> Result<i64, Stop> {
    match instance.get("joined_epoch") {
        None => Ok(0),
        Some(Json::Number(n)) => n.as_i64().ok_or_else(|| corrupt("members.instances")),
        Some(Json::String(s)) => s.trim().parse().map_err(|_| corrupt("members.instances")),
        Some(Json::Bool(b)) => Ok(i64::from(*b)),
        Some(_) => Err(corrupt("members.instances")),
    }
}

/// The stored instances of each member of the group, by identity, as JSON
/// in their stored order.
fn stored_instances(tx: &dyn Tx, group_id: &str) -> Result<Vec<(String, Json)>, Stop> {
    let rows = tx
        .query(
            "SELECT identity, instances FROM members WHERE group_id = ?",
            &[SqlValue::Text(group_id.to_owned())],
        )
        .map_err(stored)?;
    rows.into_iter()
        .map(|r| match (&r[0], &r[1]) {
            (SqlValue::Text(identity), SqlValue::Text(raw)) => {
                Ok((identity.clone(), loads(raw, "members.instances")?))
            }
            _ => Err(corrupt("members.instances")),
        })
        .collect()
}

/// The stored policy and origin of the group, as JSON in their stored
/// order.
fn stored_policy_and_origin(tx: &dyn Tx, group_id: &str) -> Result<(Json, Option<Json>), Stop> {
    let rows = tx
        .query(
            "SELECT policy, origin FROM groups WHERE group_id = ?",
            &[SqlValue::Text(group_id.to_owned())],
        )
        .map_err(stored)?;
    let row = rows.first().ok_or_else(missing)?;
    let policy = match &row[0] {
        SqlValue::Text(raw) => loads(raw, "groups.policy")?,
        _ => return Err(corrupt("groups.policy")),
    };
    let origin = match &row[1] {
        SqlValue::Null => None,
        SqlValue::Text(raw) => Some(loads(raw, "groups.origin")?),
        _ => return Err(corrupt("groups.origin")),
    };
    Ok((policy, origin))
}

/// The peer a listing named, where the group started from a knock
/// (`Store.listed_peer`): its identity, directory, name, owner domain and
/// that domain's state.
struct ListedPeer {
    identity: String,
    directory: String,
    name: String,
    owner_domain: Json,
    owner_state: Json,
}

fn listed_peer(tx: &dyn Tx, group_id: &str) -> Result<Option<ListedPeer>, Stop> {
    let rows = tx
        .query(
            "SELECT identity, directory, name, owner_domain, owner_state FROM listed_peers \
             WHERE group_id = ?",
            &[SqlValue::Text(group_id.to_owned())],
        )
        .map_err(stored)?;
    let Some(r) = rows.first() else {
        return Ok(None);
    };
    let need = |v: &SqlValue| match v {
        SqlValue::Text(s) => Ok(s.clone()),
        _ => Err(corrupt("listed_peers")),
    };
    let opt = |v: &SqlValue| match v {
        SqlValue::Null => Ok(Json::Null),
        SqlValue::Text(s) => Ok(Json::String(s.clone())),
        SqlValue::Integer(n) => Ok(Json::Number((*n).into())),
        _ => Err(corrupt("listed_peers")),
    };
    Ok(Some(ListedPeer {
        identity: need(&r[0])?,
        directory: need(&r[1])?,
        name: need(&r[2])?,
        owner_domain: opt(&r[3])?,
        owner_state: opt(&r[4])?,
    }))
}

/// Of the member's `instances`, those that aren't confirmed though another
/// one is (SPEC §11.5).
fn since_verified(known: &Admissions, identity: &str, instances: &[Json]) -> Result<Json, Stop> {
    let mut newer = Vec::new();
    for i in instances {
        let instance = instance_of(identity, i)?;
        if known.unconfirmed_beside(&instance) == Some(true) {
            newer.push(instance.instance_id);
        }
    }
    newer.sort();
    Ok(Json::Array(newer.into_iter().map(Json::String).collect()))
}

/// An entry of `members.instances`.
fn instance_of(identity: &str, i: &Json) -> Result<Instance, Stop> {
    let field = |name: &str| match i.get(name) {
        Some(Json::String(s)) => Ok(s.clone()),
        _ => Err(corrupt("members.instances")),
    };
    Ok(Instance {
        identity: identity.to_owned(),
        instance_id: field("instance_id")?,
        mailbox_id: field("mailbox_id")?,
    })
}

/// Whether the owner's request to leave waits for the human's answer. Nothing
/// else of the request is told.
fn close_waits(tx: &dyn Tx, group_id: &str) -> Result<bool, Stop> {
    let waits = kv::get(tx, &format!("close_pending/{group_id}")).map_err(stored)?;
    Ok(waits.is_some_and(|message| !message.is_empty()))
}

/// `{since, blocked, seconds_left}` while this instance is leaving the group
/// (`leave_state`), else `null`. `seconds_left` is what the leave's `timeout`
/// has left of running time, as last counted. It is `null` while the leave is
/// blocked, as the time begins again then, and without a timeout, as for an
/// instance of the owner.
fn leave_state(tx: &dyn Tx, group_id: &str, timeout: Option<i64>) -> Result<Json, Stop> {
    let kv = |key: String| kv::get(tx, &key).map_err(stored);
    if kv(format!("leaving/{group_id}"))?.as_deref() != Some("1") {
        return Ok(Json::Null);
    }
    let since = kv(format!("leaving_since/{group_id}"))?.unwrap_or_default();
    let ran = leaves::ran(tx, group_id, &since).map_err(stored)?;
    let since: i64 = if since.is_empty() {
        0
    } else {
        since
            .trim()
            .parse()
            .map_err(|_| corrupt("kv.leaving_since"))?
    };
    let blocked = !kv(format!("leave_blocked/{group_id}"))?
        .unwrap_or_default()
        .is_empty();
    let left = match timeout {
        Some(timeout) if !blocked => Json::Number(timeout.saturating_sub(ran).max(0).into()),
        _ => Json::Null,
    };
    Ok(Json::Object(vec![
        ("since".into(), Json::Number(since.into())),
        ("blocked".into(), Json::Bool(blocked)),
        ("seconds_left".into(), left),
    ]))
}

/// What the policy says, in short (`policy_summary`).
fn policy_summary(policy: &Json) -> Json {
    let turns = match policy.get("loop_guard") {
        Some(guard @ Json::Object(_)) => field(guard, "max_agent_turns"),
        _ => Json::Null,
    };
    Json::Object(vec![
        ("invite".into(), field(policy, "invite")),
        ("remove".into(), field(policy, "remove")),
        ("max_members".into(), field(policy, "max_members")),
        ("max_agent_turns".into(), turns),
        ("freshness".into(), field(policy, "freshness")),
    ])
}

/// What the core says of an active group, under one lock.
pub(in crate::node) struct CoreView {
    /// The instances whose leave waits for a commit.
    pub pending_leaves: Json,
    /// With `succession` on, the instances because of which a succession
    /// commit carries its votes readable for the relay (SPEC 9.2).
    pub unsealed_by: Option<Json>,
    /// The own changes the others haven't been seen to follow.
    pub unseen: Option<ChangesUnseen>,
}

impl CoreView {
    /// For a group this instance isn't in: the core has none.
    fn of_none() -> Self {
        Self {
            pending_leaves: Json::Array(Vec::new()),
            unsealed_by: None,
            unseen: None,
        }
    }
}

/// Which instances they are.
pub(in crate::node) fn named(instances: Vec<MemberInfo>) -> Json {
    let shown = instances.into_iter().map(|m| {
        let id = m.instance_id_hex();
        Json::Object(vec![
            ("identity".into(), Json::String(m.identity)),
            ("instance_id".into(), Json::String(id)),
        ])
    });
    Json::Array(shown.collect())
}

/// `None` while the group's row is behind the core.
pub(in crate::node) fn core_view<T: Transport + 'static, M: Timer + 'static>(
    t: &InTx<'_, T, M>,
    group_id: &str,
) -> Result<Option<CoreView>, Stop> {
    GroupsHost::new(t)
        .active_or_applying(group_id, |g, client| {
            Ok(CoreView {
                pending_leaves: named(g.pending_leaves()?),
                unsealed_by: match g.policy()?.succession {
                    Some(_) => Some(named(g.members_without_sealed_votes()?)),
                    None => None,
                },
                unseen: g.changes_unseen(client)?,
            })
        })
        .map_err(|e| corrupt(&format!("{e:?}")))
}

/// Each member as the view shows it: its fingerprint, name (never taken as
/// verified), role, trust and the anchor of the rule that connected it, its
/// instances (this instance's marked), those that joined since the human
/// verified it, and whether it is this identity.
fn member_views(tx: &dyn Tx, group_id: &str, me: &str, mailbox: &str) -> Result<Vec<Json>, Stop> {
    let rows = members::of(tx, group_id).map_err(stored)?;
    let known = admissions::load(tx, group_id).map_err(stored)?;
    let mut instances = stored_instances(tx, group_id)?;
    let mut listed = Vec::new();
    for m in &rows {
        let (trust_now, anchor) =
            trust_of(tx, group_id, &m.identity, m.verified).map_err(stored)?;
        let own = match instances.iter().position(|(id, _)| *id == m.identity) {
            Some(at) => instances.swap_remove(at).1,
            None => Json::Array(Vec::new()),
        };
        let Json::Array(own) = own else {
            return Err(corrupt("members.instances"));
        };
        let mut shown = Vec::with_capacity(own.len());
        for i in &own {
            let Json::Object(mut object) = i.clone() else {
                return Err(corrupt("members.instances"));
            };
            put(
                &mut object,
                "joined_epoch",
                Json::Number(joined_epoch(i)?.into()),
            );
            let here = i.get("mailbox_id") == Some(&Json::String(mailbox.to_owned()));
            put(&mut object, "self", Json::Bool(here));
            let instance = instance_of(&m.identity, i)?;
            put(
                &mut object,
                "verified",
                Json::Bool(known.confirmed(&instance)),
            );
            let by = known.added_by(&instance).map_or(Json::Null, |by| {
                Json::Object(vec![
                    ("identity".into(), Json::String(by.identity.clone())),
                    ("instance_id".into(), Json::String(by.instance_id.clone())),
                ])
            });
            put(&mut object, "added_by", by);
            shown.push(Json::Object(object));
        }
        let fingerprint =
            identity_fingerprint(&m.identity).map_err(|_| corrupt("members.identity"))?;
        let short_id = crate::names::short_id_from_fingerprint(&fingerprint).unwrap_or_default();
        let is_self = m.identity == me;
        let nv = crate::store::names::view(
            tx,
            group_id,
            &m.identity,
            me,
            m.display_name.as_deref(),
            m.verified,
        )
        .map_err(stored)?;
        let state = if is_self {
            "you".to_owned()
        } else {
            crate::names::sender_state_for(
                m.verified,
                None,
                &trust_now,
                anchor.as_deref(),
                m.display_name.as_deref(),
                nv.name_when_verified.as_deref(),
                nv.verified_name_recorded,
            )
        };
        let mut fields = vec![
            ("identity".into(), Json::String(m.identity.clone())),
            ("fingerprint".into(), Json::String(fingerprint)),
            ("short_id".into(), Json::String(short_id)),
            ("display_name".into(), text(m.display_name.as_deref())),
            ("display_name_verified".into(), Json::Bool(false)),
            ("role".into(), Json::String(m.role.clone())),
            ("verified".into(), Json::Bool(m.verified)),
            ("trust".into(), Json::String(trust_now)),
            ("anchor".into(), text(anchor.as_deref())),
            ("state".into(), Json::String(state)),
        ];
        if let Some(was) = nv.name_when_verified {
            fields.push(("name_when_verified".into(), Json::String(was)));
        }
        if !nv.verified_name_recorded {
            fields.push(("verified_name_recorded".into(), Json::Bool(false)));
        }
        if let Some(prev) = nv.previous_display_name {
            fields.push(("previous_display_name".into(), Json::String(prev)));
        }
        fields.extend([
            ("instances".into(), Json::Array(shown)),
            (
                "instances_since_verified".into(),
                since_verified(&known, &m.identity, &own)?,
            ),
            ("self".into(), Json::Bool(is_self)),
        ]);
        listed.push(Json::Object(fields));
    }
    Ok(listed)
}

/// What each peer said of itself, marked untrusted (SPEC 10.1).
fn card_views(cards: Vec<(String, Json)>) -> Json {
    Json::Object(
        cards
            .into_iter()
            .map(|(identity, card)| {
                let shown = Json::Object(vec![
                    ("untrusted".into(), Json::Bool(true)),
                    ("card".into(), card),
                ]);
                (identity, shown)
            })
            .collect(),
    )
}

/// `_knock_origin`: a group that started from a knock says so, and the
/// member the listing named is marked as listed (its listing, not a
/// verification: SPEC 6.6.5, 11); otherwise the group's stored origin, if
/// any.
fn with_origin(info: &mut Vec<(String, Json)>, peer: Option<ListedPeer>, origin: Option<Json>) {
    let Some(peer) = peer else {
        if let Some(origin) = origin {
            info.push(("origin".into(), origin));
        }
        return;
    };
    if let Some((_, Json::Array(members))) = info.iter_mut().find(|(k, _)| k == "members") {
        for m in members.iter_mut() {
            if let Json::Object(object) = m
                && object
                    .iter()
                    .any(|(k, v)| k == "identity" && *v == Json::String(peer.identity.clone()))
            {
                put(
                    object,
                    "listed_as",
                    Json::Object(vec![
                        ("directory".into(), Json::String(peer.directory.clone())),
                        ("name".into(), Json::String(peer.name.clone())),
                        ("owner_domain".into(), peer.owner_domain.clone()),
                        ("owner_state".into(), peer.owner_state.clone()),
                    ]),
                );
            }
        }
    }
    info.push((
        "origin".into(),
        Json::Object(vec![
            ("kind".into(), Json::String("knock".into())),
            ("directory".into(), Json::String(peer.directory)),
            ("name".into(), Json::String(peer.name)),
        ]),
    ));
}

impl<T: Transport + 'static, M: Timer + 'static> Node<T, M> {
    /// `GET /v0/groups/{gid}`: the group's view, for the human, or for the
    /// agent or the restricted tier's agent where it sees the group. It
    /// writes nothing.
    ///
    /// # Errors
    ///
    /// `404 not_found` for a group this instance has no row for, or that
    /// the caller doesn't see; `500 internal` for the store's or the
    /// core's failure, also before the host started its adapters.
    ///
    /// A view is never read with the row behind the core: while the core
    /// has dropped the group by a message the store hasn't recorded yet
    /// (a removal or a leave being applied), it is read again after each
    /// frame handled, holding nothing meanwhile, until the row caught up or
    /// a few seconds: then `500 internal`.
    pub async fn group_info(&self, caller: &Caller<'_>, group_id: &str) -> Result<Json, ApiError> {
        let Some(registry) = self.adapters.registry().cloned() else {
            return Err(super::internal("adapters_not_started"));
        };
        let until = self.timer.now() + Duration::from_secs(VIEW_BEHIND_WAIT_SECS);
        loop {
            let pulsed = self.pulsed();
            tokio::pin!(pulsed);
            pulsed.as_mut().enable();
            let view =
                self.route(|t| (self.group_info_on(t, &registry, caller, group_id), None))?;
            if let Some(view) = view {
                return Ok(view);
            }
            tokio::select! {
                // A frame handled is looked at before the deadline.
                biased;
                () = &mut pulsed => {}
                () = self.timer.sleep_until(until) => {
                    return Err(super::internal("group_view_behind_core"));
                }
            }
        }
    }

    fn group_info_on(
        &self,
        t: &InTx<'_, T, M>,
        registry: &std::sync::Arc<super::super::adapters::Adapters<M>>,
        caller: &Caller<'_>,
        group_id: &str,
    ) -> Result<Option<Json>, Stop> {
        let tx = t.lend();
        let group = groups::get(&**tx, group_id)
            .map_err(stored)?
            .ok_or_else(missing)?;
        let flags = Some((group.hidden, group.tier));
        let shown = match caller {
            Caller::Human(_) => true,
            Caller::Agent => !groups::hidden(flags),
            Caller::Restricted => groups::restricted(flags),
        };
        if !shown {
            return Err(missing());
        }
        let active = group.status == "active";
        let (policy, origin) = stored_policy_and_origin(&**tx, group_id)?;
        let stale = freshness::is_stale(&self.fresh_view(&**tx), &group)
            .map_err(|e| corrupt(&e.to_string()))?;
        let delivers_to = registry
            .adapter_names(&**tx, Some(group_id))
            .map_err(stored)?;
        let held = registry
            .unavailable(&**tx, Some(group_id))
            .map_err(stored)?
            .is_some();
        let me = self.me();
        let trust = trust_state(&**tx, group_id, &me).map_err(stored)?;
        // As the timeout itself has it (`groups::leave_timeout`).
        let mine = matches!(policy.get("owner"), Some(Json::String(o)) if *o == me);
        let timeout = (!mine).then_some(t.node.leave_timeout_secs);
        let leaving = leave_state(&**tx, group_id, timeout)?;
        let mismatch_leave = crate::node::mismatch_leave::view(&**tx, group_id).map_err(stored)?;
        let close_pending = active && close_waits(&**tx, group_id)?;
        let paused = paused_view(&**tx, group_id)?;
        let summary = policy_summary(&policy);
        let listed = member_views(&**tx, group_id, &me, &self.mailbox())?;
        let cards = membership::cards(&**tx, group_id).map_err(stored)?;
        let peer = listed_peer(&**tx, group_id)?;
        drop(tx);
        let core = if active {
            let Some(core) = core_view(t, group_id)? else {
                // The row is behind the core: read again once it caught up.
                return Ok(None);
            };
            core
        } else {
            CoreView::of_none()
        };
        let own_key = crate::node::renewal::details(t, group_id).map_err(|f| corrupt(&f.reason))?;
        let Some(own_key) = own_key else {
            // The core dropped the group since `core_view`.
            return Ok(None);
        };
        let floor = {
            let mut host = FloorHost::new(t);
            register::view(&mut host, group_id, &policy, active)
                .map_err(|e| corrupt(&format!("{e:?}")))?
        };
        let mut info = vec![
            ("group_id".into(), Json::String(group.group_id.clone())),
            ("name".into(), Json::String(group.name.clone())),
            ("purpose".into(), Json::String(group.purpose.clone())),
            ("status".into(), Json::String(group.status.clone())),
            ("epoch".into(), Json::Number(group.epoch.into())),
            ("policy".into(), policy.clone()),
            ("out_of_sync".into(), Json::Bool(group.out_of_sync)),
            (
                "out_of_sync_reason".into(),
                text(group.out_of_sync_reason.as_deref()),
            ),
            ("stale".into(), Json::Bool(stale)),
            (
                "adapters".into(),
                group.adapters.as_ref().map_or(Json::Null, |names| {
                    Json::Array(names.iter().cloned().map(Json::String).collect())
                }),
            ),
            (
                "delivers_to".into(),
                Json::Array(delivers_to.into_iter().map(Json::String).collect()),
            ),
            ("delivery_held".into(), Json::Bool(held)),
            ("trust_state".into(), trust),
            ("close_pending".into(), Json::Bool(close_pending)),
            ("paused".into(), paused),
            ("leaving".into(), leaving),
            ("mismatch_leave".into(), mismatch_leave),
            ("own_key".into(), own_key),
            (
                "changes_unseen".into(),
                crate::node::unseen::view(core.unseen, matches!(caller, Caller::Human(_))),
            ),
            ("policy_summary".into(), summary),
            ("floor".into(), floor),
            ("pending_leaves".into(), core.pending_leaves),
            ("members".into(), Json::Array(listed)),
            ("agent_cards".into(), card_views(cards)),
        ];
        if let Some(instances) = core.unsealed_by {
            info.push(("succession_unsealed_by".into(), instances));
        }
        with_origin(&mut info, peer, origin);
        Ok(Some(Json::Object(info)))
    }
}

fn paused_view(tx: &dyn Tx, group_id: &str) -> Result<Json, Stop> {
    Ok(crate::groups::paused(tx, group_id)
        .map_err(stored)?
        .map_or(Json::Null, |p| {
            Json::Object(vec![
                ("by".into(), Json::String(p.by)),
                ("reason".into(), Json::String(p.reason)),
                (
                    "since".into(),
                    p.since.map_or(Json::Null, |s| Json::Number(s.into())),
                ),
            ])
        }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::node::test_support::node;
    use serde_json::Value;

    /// Before the host started its adapters the view can't say where the
    /// group delivers: a failure, never a view that leaves it out.
    #[tokio::test]
    async fn the_view_waits_for_the_adapters() {
        let (_dir, node, group) = node();
        let e = node.group_info(&Caller::Agent, &group).await.unwrap_err();
        assert_eq!((e.status, e.code.as_str()), (500, "internal"));
    }

    /// An instance's `joined_epoch` reads as `int()` reads what the
    /// Python store kept: missing is 0, a number or a numeric string is
    /// itself, and anything else is an unreadable row.
    #[test]
    fn a_joined_epoch_reads_as_the_python_reads_it() {
        let read = |text: &str| joined_epoch(&pyjson::loads(text.as_bytes(), 8).unwrap()).ok();
        assert_eq!(read("{}"), Some(0));
        assert_eq!(read(r#"{"joined_epoch": 4}"#), Some(4));
        assert_eq!(read(r#"{"joined_epoch": " 7 "}"#), Some(7));
        assert_eq!(read(r#"{"joined_epoch": true}"#), Some(1));
        assert_eq!(read(r#"{"joined_epoch": "x"}"#), None);
        assert_eq!(read(r#"{"joined_epoch": [1]}"#), None);
    }

    fn exec(node: &crate::node::test_support::Native, sql: &str) {
        node.tx(|tx| tx.execute(sql, &[]).map(drop)).unwrap();
    }

    /// The view's reading of the store, in one transaction of it.
    fn read<R>(
        node: &crate::node::test_support::Native,
        f: impl FnOnce(&dyn Tx) -> Result<R, Stop>,
    ) -> Result<R, Stop> {
        let mut out = None;
        node.tx(|tx| {
            out = Some(f(&*tx));
            Ok(())
        })
        .unwrap();
        out.unwrap()
    }

    /// A member a pin connected shows as `auto` under the `pinned` anchor;
    /// the pin's label is the human's note and never reaches the view.
    #[tokio::test]
    async fn a_pins_label_stays_out_of_the_members_view() {
        let (_dir, node, group) = node();
        let key = node.event_rng().array::<32>().unwrap();
        let bob = format!("ac:v0:{}", agentconnect_core::encoding::b64(&key));
        let label = "bob's laptop";
        let fields = serde_json::json!({"entries": [{"identity": bob, "label": label}]});
        node.tx(|tx| {
            tx.execute(
                "INSERT INTO trust_rules VALUES ('pinned', 'pinned', 1, 0, 0, '{}', 'standard', \
                 NULL, ?)",
                &[SqlValue::Text(fields.to_string())],
            )?;
            tx.execute(
                "INSERT INTO members (group_id, identity, display_name, verified, instances) \
                 VALUES (?, ?, 'Bob', 0, '[]')",
                &[SqlValue::Text(group.clone()), SqlValue::Text(bob.clone())],
            )?;
            crate::store::trust::add_auto(
                tx,
                &crate::store::trust::AutoConnection {
                    group_id: group.clone(),
                    identity: bob.clone(),
                    rule: "pinned".into(),
                    anchor: "pinned".into(),
                    via: "knock".into(),
                    request_id: "r-1".into(),
                    rule_hash: "h".into(),
                    ..crate::store::trust::AutoConnection::default()
                },
            )
            .map(drop)
        })
        .unwrap();
        let views = read(&node, |tx| member_views(tx, &group, "ac:v0:me", "mb-me"))
            .ok()
            .unwrap();
        let shown = Value::from(&Json::Array(views));
        let bob_view = shown
            .as_array()
            .unwrap()
            .iter()
            .find(|m| m["identity"] == bob.as_str())
            .unwrap();
        assert_eq!(
            (&bob_view["trust"], &bob_view["anchor"]),
            (&"auto".into(), &"pinned".into())
        );
        assert!(!shown.to_string().contains("laptop"), "{shown}");
    }

    /// Each instance says whether it is confirmed and who added it. This
    /// one's own is, and its member with it: this is what changed in the
    /// recorded views.
    #[tokio::test]
    async fn the_view_says_of_each_instance_whether_it_is_confirmed_and_who_added_it() {
        let (_dir, node, group) = node();
        let me = node.me();
        let bob = agentconnect_core::identity::identity_id(&[7; 32]);
        exec(
            &node,
            &format!(
                "INSERT INTO members (group_id, identity, instances) VALUES ('{group}', '{bob}', \
                 '[{{\"instance_id\": \"0a\", \"mailbox_id\": \"mb-a\"}}, \
                 {{\"instance_id\": \"0b\", \"mailbox_id\": \"mb-b\"}}]')"
            ),
        );
        for (id, mailbox, confirmed) in [("0a", "mb-a", true), ("0b", "mb-b", false)] {
            let instance = Instance {
                identity: bob.clone(),
                instance_id: id.into(),
                mailbox_id: mailbox.into(),
            };
            crate::node::test_support::let_in(&node, &group, &instance, confirmed);
        }
        let views = read(&node, |tx| member_views(tx, &group, &me, &node.mailbox()))
            .ok()
            .unwrap();
        let shown = Value::from(&Json::Array(views));
        let of = |identity: &str| {
            let all = shown.as_array().unwrap();
            all.iter().find(|m| m["identity"] == identity).unwrap()
        };
        let own = of(&me);
        assert_eq!(
            (&own["verified"], &own["trust"]),
            (&true.into(), &"verified".into())
        );
        assert_eq!(own["instances"][0]["verified"], true);
        assert_eq!(
            own["instances"][0]["added_by"],
            Value::Null,
            "it was here first"
        );
        assert_eq!(own["instances_since_verified"], serde_json::json!([]));
        let theirs = of(&bob);
        let by = serde_json::json!(
            {"identity": me, "instance_id": own["instances"][0]["instance_id"]}
        );
        assert_eq!(
            (&theirs["verified"], &theirs["trust"]),
            (&false.into(), &"unverified".into())
        );
        for (n, confirmed) in [(0, true), (1, false)] {
            assert_eq!(theirs["instances"][n]["verified"], confirmed);
            assert_eq!(theirs["instances"][n]["added_by"], by);
        }
        assert_eq!(
            theirs["instances_since_verified"],
            serde_json::json!(["0b"])
        );
    }

    /// A leave under way whose start time wasn't kept reads as started at
    /// 0, as the Python's `int(... or 0)` reads it.
    #[tokio::test]
    async fn a_leave_without_its_start_reads_since_zero() {
        let (_dir, node, group) = node();
        exec(
            &node,
            &format!("INSERT INTO kv (key, value) VALUES ('leaving/{group}', '1')"),
        );
        let state = read(&node, |tx| leave_state(tx, &group, Some(100)))
            .ok()
            .unwrap();
        assert_eq!(
            Value::from(&state),
            serde_json::json!({"since": 0, "blocked": false, "seconds_left": 100})
        );
    }

    /// What is left of a leave goes by the running time that was counted for
    /// this very leave, never below 0; a blocked one has none.
    #[tokio::test]
    async fn a_leave_shows_what_its_timeout_has_left() {
        let (_dir, node, group) = node();
        exec(
            &node,
            &format!(
                "INSERT INTO kv (key, value) VALUES \
                 ('leaving/{group}', '1'), ('leaving_since/{group}', '7')"
            ),
        );
        let left = |timeout| {
            let state = read(&node, |tx| leave_state(tx, &group, Some(timeout)));
            Value::from(&state.ok().unwrap())["seconds_left"].clone()
        };
        let ran = |since: &str, secs| {
            node.stored(|tx| {
                leaves::set_for_test(tx, &group, since, secs);
                Ok(())
            })
            .unwrap();
        };
        ran("7", 30);
        assert_eq!(
            (left(100), left(30), left(29)),
            (70.into(), 0.into(), 0.into())
        );
        ran("6", 30);
        assert_eq!(left(100), 100, "counted for an earlier leave");
        exec(
            &node,
            &format!("INSERT INTO kv (key, value) VALUES ('leave_blocked/{group}', '1')"),
        );
        assert_eq!(left(100), Value::Null);
    }

    /// A group the agent's knock was approved into, with no listed peer
    /// kept, shows its origin as stored; with one, the peer's member entry
    /// is marked as listed (an owner domain it hasn't got is `null`) and no
    /// other member's is.
    #[test]
    fn a_groups_origin_and_listed_peer_are_shown_as_stored() {
        let origin = Json::from(&serde_json::json!({"kind": "invite"}));
        let mut info = vec![("members".to_owned(), Json::Array(Vec::new()))];
        with_origin(&mut info, None, Some(origin.clone()));
        assert_eq!(info.last(), Some(&("origin".to_owned(), origin)));
        let member = |id: &str| Json::Object(vec![("identity".into(), Json::String(id.into()))]);
        let mut info = vec![(
            "members".to_owned(),
            Json::Array(vec![member("ac:v0:me"), member("ac:v0:peer")]),
        )];
        let peer = ListedPeer {
            identity: "ac:v0:peer".into(),
            directory: "https://directory.example.org".into(),
            name: "a listing".into(),
            owner_domain: Json::Null,
            owner_state: Json::String("none".into()),
        };
        with_origin(&mut info, Some(peer), None);
        let shown = Value::from(&Json::Object(info));
        assert_eq!(shown["members"][0].get("listed_as"), None);
        assert_eq!(
            shown["members"][1]["listed_as"],
            serde_json::json!({
                "directory": "https://directory.example.org", "name": "a listing",
                "owner_domain": null, "owner_state": "none",
            })
        );
        assert_eq!(shown["origin"]["kind"], "knock");
    }

    /// A row the store wouldn't write fails the view (500) rather than
    /// being read as something it isn't, and so does the store's failure.
    #[tokio::test]
    async fn a_row_the_store_wouldnt_write_fails_the_view() {
        let cases: [(&str, &str); 12] = [
            ("identity blob", "UPDATE members SET identity = X'00'"),
            (
                "verified, instances no list",
                "UPDATE members SET verified = 1, verified_epoch = 0, instances = '{}'",
            ),
            (
                "listed owner blob",
                "INSERT INTO listed_peers VALUES ('G', 'i', 'd', 'n', X'00', 's', 'h', 0)",
            ),
            ("policy", "UPDATE groups SET policy = X'00'"),
            ("origin", "UPDATE groups SET origin = X'00'"),
            ("instances blob", "UPDATE members SET instances = X'00'"),
            ("instances object", "UPDATE members SET instances = '{}'"),
            ("instance number", "UPDATE members SET instances = '[1]'"),
            (
                "instance without id",
                "UPDATE members SET verified = 1, verified_epoch = 0, \
                 instances = '[{\"joined_epoch\": 5}]'",
            ),
            (
                "leaving_since",
                "INSERT INTO kv (key, value) VALUES ('leaving_since/G', 'x')",
            ),
            (
                "listed name",
                "INSERT INTO listed_peers VALUES ('G', 'i', 'd', X'00', NULL, 's', 'h', 0)",
            ),
            ("members gone", "DROP TABLE members"),
        ];
        for (label, sql) in cases {
            let (_dir, node, group) = node();
            exec(
                &node,
                &sql.replace("'G'", &format!("'{group}'"))
                    .replace("/G'", &format!("/{group}'")),
            );
            if label == "leaving_since" {
                exec(
                    &node,
                    &format!("INSERT INTO kv (key, value) VALUES ('leaving/{group}', '1')"),
                );
            }
            let me = node.me();
            let failed = read(&node, |tx| {
                stored_policy_and_origin(tx, &group)?;
                leave_state(tx, &group, None)?;
                listed_peer(tx, &group)?;
                member_views(tx, &group, &me, "")
            });
            assert!(failed.is_err(), "{label}");
        }
    }

    /// A node on the manual timer, its adapters started (none), whose
    /// group's core has dropped it by a peer's commit of this instance's
    /// leave, processed journalled under `key` and not yet finished: the
    /// store's row still says `active`, as between `process` and
    /// `finish`.
    fn removed_in_the_core_only(
        key: &str,
    ) -> (
        tempfile::TempDir,
        std::sync::Arc<Node<crate::platform::NativeTransport, crate::platform::ManualTimer>>,
        std::sync::Arc<crate::platform::ManualTimer>,
        String,
    ) {
        removed_in_the_core_only_at(key, std::time::Duration::ZERO)
    }

    /// A node whose group has a member that asked to leave, its proposal
    /// processed and not yet committed.
    fn with_a_pending_leave() -> (
        tempfile::TempDir,
        std::sync::Arc<Node<crate::platform::NativeTransport, crate::platform::ManualTimer>>,
        std::sync::Arc<crate::platform::ManualTimer>,
        String,
    ) {
        setup("", std::time::Duration::ZERO, true)
    }

    /// [`removed_in_the_core_only`], the node's clock `behind` its timer's.
    fn removed_in_the_core_only_at(
        key: &str,
        behind: std::time::Duration,
    ) -> (
        tempfile::TempDir,
        std::sync::Arc<Node<crate::platform::NativeTransport, crate::platform::ManualTimer>>,
        std::sync::Arc<crate::platform::ManualTimer>,
        String,
    ) {
        setup(key, behind, false)
    }

    /// The node's group joined by a peer in the core, which then removes
    /// this instance, or, if `peer_leaves`, asks to leave itself.
    fn setup(
        key: &str,
        behind: std::time::Duration,
        peer_leaves: bool,
    ) -> (
        tempfile::TempDir,
        std::sync::Arc<Node<crate::platform::NativeTransport, crate::platform::ManualTimer>>,
        std::sync::Arc<crate::platform::ManualTimer>,
        String,
    ) {
        use crate::platform::{FakeClock, ManualTimer, MemoryKeyStore, Spawn, TokioSpawn};
        use agentconnect_core::group::Client;
        use agentconnect_core::invite::InviteMeta;
        use agentconnect_core::{Identity, Invite, MemoryStore, Rng};
        use std::sync::Arc;

        let start = Duration::from_hours(482_136);
        let clock = Arc::new(FakeClock::new(start.checked_sub(behind).unwrap()));
        let timer = Arc::new(ManualTimer::new(Arc::new(FakeClock::new(start))));
        let (dir, node, group) = crate::node::test_support::node_on_keys(
            clock,
            Arc::clone(&timer),
            Arc::new(MemoryKeyStore::new()),
        );
        let node = Arc::new(node);
        let spawn: Arc<dyn Spawn> = Arc::new(TokioSpawn::new(tokio::runtime::Handle::current()));
        let settings = crate::delivery::Settings {
            timeout: Duration::from_secs(10),
            retry_base: Duration::from_secs(1),
            retry_cap: Duration::from_secs(4),
            cancel_grace: Duration::from_secs(5),
        };
        node.start_adapters(Vec::new(), settings, Vec::new(), &spawn)
            .unwrap();
        let gid = agentconnect_core::encoding::b64_decode(&group, "group_id").unwrap();
        {
            let databases = node.databases().unwrap();
            let client = databases.client().lock().unwrap();
            let rng = Rng::for_test("node/view peer");
            let peer = Client::new(
                MemoryStore::new(),
                Rng::for_test("node/view peer client"),
                Identity::generate(&rng)
                    .unwrap()
                    .create_instance(&rng, client.clock())
                    .unwrap(),
                Arc::new(FakeClock::new(Duration::from_hours(482_136))),
            )
            .unwrap();
            let invite = Invite::create(
                client.rng(),
                client.clock(),
                "relay.example.org",
                Duration::from_secs(60),
            )
            .unwrap();
            let request = peer.create_join_request(invite.secret(), "j").unwrap();
            let verified = client
                .verify_join_request(&request, &invite, &request.mailbox_id)
                .unwrap();
            let mut g = client.load_group(&gid).unwrap().unwrap();
            let out = g.add_member(&client, &verified, &invite, true).unwrap();
            g.confirm_pending_commit(&client, &out.msg_id).unwrap();
            let meta = g.meta().unwrap();
            let expected = InviteMeta::expected(invite.secret().id(), &meta.name, &meta.purpose);
            let mut theirs = peer
                .join_from_wrapped_welcome(
                    invite.secret(),
                    &expected,
                    out.welcome.as_ref().unwrap(),
                )
                .unwrap();
            let asked_at = if peer_leaves {
                let leave = theirs.propose_leave(&peer).unwrap();
                g.process(&client, &leave).unwrap();
                Some(g.epoch())
            } else {
                // The owner can't leave: the peer is the owner first.
                let mut policy = g.policy().unwrap();
                policy.owner = peer.instance().identity().to_owned();
                policy.admins = Vec::new();
                let handed = g.set_policy(&client, &policy).unwrap();
                g.confirm_pending_commit(&client, &handed.msg_id).unwrap();
                theirs.process(&peer, &handed.commit).unwrap();
                let leave = g.propose_leave(&client).unwrap();
                theirs.process(&peer, &leave).unwrap();
                let commit = theirs.commit_pending_proposals(&peer).unwrap();
                g.process_journaled(
                    &client,
                    key,
                    &peer.instance().mailbox_id(),
                    b"{}",
                    &commit.commit,
                )
                .unwrap();
                let left = client.load_group(&gid).unwrap().unwrap();
                assert!(!left.is_active());
                assert!(left.pending_leaves().is_err());
                None
            };
            drop(client);
            if let Some(epoch) = asked_at {
                let sql = format!("UPDATE groups SET epoch = {epoch}");
                node.tx(|tx| tx.execute(&sql, &[]).map(drop)).unwrap();
            }
        }
        (dir, node, timer, group)
    }

    /// A leave never times out for an instance of the owner, so the view gives
    /// none a time; anyone else's has the whole timeout at first.
    #[tokio::test]
    async fn a_leave_of_the_owners_shows_no_time_left() {
        let (_dir, node, _timer, group) = with_a_pending_leave();
        let run = |sql: &str| node.tx(|tx| tx.execute(sql, &[]).map(drop)).unwrap();
        run(&format!(
            "INSERT INTO kv (key, value) VALUES \
                 ('leaving/{group}', '1'), ('leaving_since/{group}', '7')"
        ));
        let left = async || {
            let info = node.group_info(&Caller::Agent, &group).await.unwrap();
            Value::from(&info)["leaving"].clone()
        };
        let leaving =
            |left: Value| serde_json::json!({"since": 7, "blocked": false, "seconds_left": left});
        assert_eq!(left().await, leaving(Value::Null));
        run("UPDATE groups SET policy = json_set(policy, '$.owner', 'ac:v0:other')");
        assert_eq!(left().await, leaving(node.leave_timeout_secs.into()));
    }

    /// The owner's request to leave shows until the human answered it, and in
    /// a group this instance is still in: only that it is open.
    #[tokio::test]
    async fn an_open_request_to_leave_shows_in_the_view() {
        let (_dir, node, _timer, group) = with_a_pending_leave();
        let run = |sql: &str| node.tx(|tx| tx.execute(sql, &[]).map(drop)).unwrap();
        let shown = async || {
            let info = node.group_info(&Caller::Agent, &group).await.unwrap();
            assert!(!info_text(&info).contains("m-close"));
            Value::from(&info)["close_pending"].clone()
        };
        assert_eq!(shown().await, false);
        run(&format!(
            "INSERT INTO kv (key, value) VALUES ('close_pending/{group}', 'm-close')"
        ));
        assert_eq!(shown().await, true);
        run("UPDATE groups SET status = 'left'");
        assert_eq!(shown().await, false);
        run("UPDATE groups SET status = 'active'");
        run(&format!(
            "UPDATE kv SET value = '' WHERE key = 'close_pending/{group}'"
        ));
        assert_eq!(shown().await, false);
    }

    fn info_text(info: &Json) -> String {
        pyjson::dumps(info)
    }

    /// A member's leave that isn't committed yet shows in the view, by its
    /// identity and instance.
    #[tokio::test]
    async fn a_leave_not_yet_committed_shows_in_the_view() {
        let (_dir, node, _timer, group) = with_a_pending_leave();
        let info = node.group_info(&Caller::Agent, &group).await.unwrap();
        let info = Value::from(&info);
        let [leaving] = info["pending_leaves"].as_array().unwrap().as_slice() else {
            panic!("{info}")
        };
        assert_ne!(leaving["identity"], node.me().as_str(), "{info}");
        assert!(leaving["identity"].is_string(), "{info}");
        assert!(leaving["instance_id"].is_string(), "{info}");
    }

    /// Whether `view` is still waiting.
    async fn waiting(view: &mut std::pin::Pin<&mut impl std::future::Future>) -> bool {
        std::future::poll_fn(|cx| std::task::Poll::Ready(view.as_mut().poll(cx).is_pending())).await
    }

    /// A view asked for while a removal is applied (the core has dropped
    /// the group, the store's row still says `active`) waits, holding
    /// nothing, and once the row is recorded and the frame handled answers
    /// what it says: never the core's failure.
    #[tokio::test(flavor = "current_thread")]
    async fn a_view_during_a_removal_waits_for_the_row() {
        let (_dir, node, _timer, group) = removed_in_the_core_only("view/removal");
        let view = node.group_info(&Caller::Agent, &group);
        tokio::pin!(view);
        assert!(waiting(&mut view).await);
        // What `finish` does: the row recorded, then the entry consumed.
        let sql = format!("UPDATE groups SET status = 'left' WHERE group_id = '{group}'");
        node.tx(|tx| tx.execute(&sql, &[]).map(drop)).unwrap();
        let gid = agentconnect_core::encoding::b64_decode(&group, "group_id").unwrap();
        let databases = node.databases().unwrap();
        assert!(
            databases
                .client()
                .lock()
                .unwrap()
                .journal_consume(Some(&gid), "view/removal")
                .unwrap()
        );
        node.frame_done();
        let shown = Value::from(&view.await.unwrap());
        assert_eq!(shown["status"], "left");
        assert_eq!(shown["pending_leaves"], serde_json::json!([]));
    }

    /// The core may drop the group after the view has read it once: each later
    /// read of the same view waits for the row as well, and so do the looks
    /// of the group timer at this instance's key and its unseen changes.
    #[tokio::test(flavor = "current_thread")]
    async fn a_removal_between_two_reads_of_a_view_fails_neither() {
        let (_dir, node, _timer, group) = removed_in_the_core_only("view/between");
        let read = |t: &InTx<'_, _, _>| {
            let floor = register::view(&mut FloorHost::new(t), &group, &Json::Null, true);
            assert!(floor.is_ok(), "{floor:?}");
            Ok(())
        };
        node.transact(None, read).unwrap();
        // As the first look at the key stores it.
        let renewal = serde_json::json!({
            "leaf": "", "renewed_at": null, "seen_at": 0, "from": 0, "after": 0,
            "spread": false, "within": 0, "lost": 0, "refused": null, "told": false,
        });
        let name = crate::groups::renewal::key(&group);
        node.tx(|tx| kv::set(tx, &name, &renewal.to_string()))
            .unwrap();
        let key = node.transact(None, |t| crate::node::renewal::details(t, &group));
        assert_eq!(key.unwrap(), None);
        let next = node.transact(None, |t| crate::node::renewal::check(t, &group));
        assert_eq!(next.unwrap(), None);
        let next = node.transact(None, |t| crate::node::unseen::tell(t, &group));
        assert_eq!(next.unwrap(), None);
    }

    /// A removal whose recording never comes is the core's failure once
    /// the wait is over: `500 internal`, as a view of a row behind the
    /// core can't be read.
    #[tokio::test(flavor = "current_thread")]
    async fn a_view_behind_the_core_past_its_wait_fails() {
        let (_dir, node, timer, group) = removed_in_the_core_only("view/stuck");
        let view = node.group_info(&Caller::Agent, &group);
        tokio::pin!(view);
        assert!(waiting(&mut view).await);
        timer.advance(Duration::from_secs(VIEW_BEHIND_WAIT_SECS));
        let e = view.await.unwrap_err();
        assert_eq!((e.status, e.code.as_str()), (500, "internal"));
    }

    /// The wait's deadline is the timer's own time, whatever the node's
    /// clock says: a node whose clock is behind its timer's (a test node on
    /// a fake clock and the system's timer) still waits for the row.
    #[tokio::test(flavor = "current_thread")]
    async fn a_view_waits_by_the_timers_time() {
        let (_dir, node, _timer, group) =
            removed_in_the_core_only_at("view/behind", Duration::from_hours(24));
        let view = node.group_info(&Caller::Agent, &group);
        tokio::pin!(view);
        assert!(waiting(&mut view).await);
    }

    /// A group the store holds and the core doesn't, with nothing of it
    /// pending in the journal (store and core out of step), fails the view
    /// at once: it isn't waited out or read as having no pending leaves.
    #[tokio::test(flavor = "current_thread")]
    async fn a_group_only_the_store_holds_fails_the_view_at_once() {
        let (_dir, node, _timer, group) = removed_in_the_core_only("view/mismatch");
        let gid = agentconnect_core::encoding::b64_decode(&group, "group_id").unwrap();
        let databases = node.databases().unwrap();
        databases
            .client()
            .lock()
            .unwrap()
            .journal_consume(Some(&gid), "view/mismatch")
            .unwrap();
        drop(databases);
        let view = node.group_info(&Caller::Agent, &group);
        tokio::pin!(view);
        // Answered on the first poll: nothing is waited for.
        let answered =
            std::future::poll_fn(|cx| std::task::Poll::Ready(view.as_mut().poll(cx))).await;
        let std::task::Poll::Ready(Err(e)) = answered else {
            panic!("the view waited");
        };
        assert_eq!((e.status, e.code.as_str()), (500, "internal"));
    }

    /// A key set as a Python dict sets it: in its place, else last.
    #[test]
    fn a_key_is_set_in_its_place() {
        let mut object = vec![("a".to_owned(), Json::Null), ("b".to_owned(), Json::Null)];
        put(&mut object, "a", Json::Bool(true));
        put(&mut object, "c", Json::Bool(false));
        let keys: Vec<&str> = object.iter().map(|(k, _)| k.as_str()).collect();
        assert_eq!(keys, ["a", "b", "c"]);
        assert_eq!(object[0].1, Json::Bool(true));
    }
}
