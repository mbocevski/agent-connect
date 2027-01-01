//! The removals that this instance noted (ADR-014): the human sees whom they
//! are for, and takes one back. Whoever is let off may let this instance back
//! into the group, so both are the human's only.

use std::collections::BTreeSet;

use agentconnect_core::encoding::b64_decode;
use agentconnect_core::group::MemberInfo;
use agentconnect_core::{Client, Group, SqliteStore};

use super::super::Node;
use super::super::tx::InTx;
use super::super::way_back;
use super::Stop;
use crate::errors::ApiError;
use crate::json_object;
use crate::platform::{StorageError, Timer, Transport, Tx};
use crate::pyjson::Json;
use crate::store::{groups, members, outbox, trust};
use crate::tokens::Human;

/// What the core knows of a group's removals.
struct Known {
    /// Whom they are for: the identity, and one mailbox or `None` for all.
    noted: Vec<(String, Option<String>)>,
    members: Vec<MemberInfo>,
    unconfirmed: bool,
    /// Whom a commit of this instance's removes that is built and hasn't
    /// landed.
    pending: BTreeSet<String>,
}

#[cfg(test)]
thread_local! {
    /// Runs once, after the last checks and before the note ends.
    static CHECKED: std::cell::RefCell<Option<Box<dyn FnOnce()>>> =
        const { std::cell::RefCell::new(None) };
}

/// What of a removal waits in the outbox.
#[derive(Default)]
struct Left {
    /// The one instance that it is for, if the group's list has it.
    instance: Option<String>,
    /// Its rows that aren't built yet.
    queued: Vec<outbox::OutboxRow>,
    successions: Vec<outbox::OutboxRow>,
}

fn refused(status: u16, code: &str, message: &str) -> Stop {
    Stop::Refused(ApiError::new(status, code, message))
}

fn in_flight() -> Stop {
    let message =
        "a removal is in flight: it may still land, so wait until it has landed or failed";
    refused(409, "removal_in_flight", message)
}

/// The instances that a removal's row names; `None` if it is for the whole
/// member.
fn named(row: &outbox::OutboxRow) -> Option<Vec<&str>> {
    match row.payload.get("intent")?.get("instances")? {
        Json::Array(ids) => Some(
            ids.iter()
                .filter_map(|id| match id {
                    Json::String(id) => Some(id.as_str()),
                    _ => None,
                })
                .collect(),
        ),
        _ => None,
    }
}

/// The removals of exactly `identity`, or of its instance `instance`, that
/// the relay hasn't answered or has refused.
fn rows_of(
    tx: &dyn Tx,
    group_id: &str,
    identity: &str,
    instance: Option<&str>,
) -> Result<Vec<outbox::OutboxRow>, StorageError> {
    let mut rows = outbox::removals_in(tx, "queued", group_id, identity)?;
    rows.extend(outbox::removals_in(
        tx,
        outbox::REFUSED,
        group_id,
        identity,
    )?);
    rows.retain(|row| match (named(row), instance) {
        (None, None) => true,
        (Some(ids), Some(instance)) => ids.contains(&instance),
        _ => false,
    });
    Ok(rows)
}

/// The successions that remove `identity` as the owner, that the relay hasn't
/// answered or has refused.
fn successions_of(
    tx: &dyn Tx,
    group_id: &str,
    identity: &str,
) -> Result<Vec<outbox::OutboxRow>, StorageError> {
    let mut rows = outbox::successions_in(tx, "queued", group_id, identity)?;
    rows.extend(outbox::successions_in(
        tx,
        outbox::REFUSED,
        group_id,
        identity,
    )?);
    Ok(rows)
}

/// Whether the commit of `row` may still land, with `pending` if a commit that
/// removes the same identity is built in the core. A succession is built there before its row has
/// the commit, a removal in the same step.
fn sent(row: &outbox::OutboxRow, pending: bool) -> bool {
    pending || (row.state == "queued" && row.payload.get("env").is_some())
}

impl<T: Transport + 'static, M: Timer + 'static> Node<T, M> {
    /// `GET /v0/groups/{gid}/removals`: the removals that count although they
    /// haven't landed: whoever they are for can't let this instance back into
    /// the group. `mailbox_id` is null for a whole member, and `instance_id`
    /// also for an instance that the group's list no longer has.
    ///
    /// # Errors
    ///
    /// `not_found`, or `500 internal`.
    pub fn removals(&self, _human: &Human<'_>, group_id: &str) -> Result<Json, ApiError> {
        self.route(|t| {
            let answer = (|| {
                active(t, group_id)?;
                let known = self.known(group_id)?;
                let names = t.stored(|tx| members::of(tx, group_id)).map_err(failed)?;
                let rows = known.noted.iter().map(|(identity, mailbox)| {
                    let name = names.iter().find(|m| m.identity == *identity);
                    let name = name
                        .and_then(|m| m.display_name.as_deref())
                        .map_or(Json::Null, Json::from);
                    let instance = mailbox.as_deref().and_then(|m| known.instance(m));
                    let short_id = crate::names::identity_short_id(identity).unwrap_or_default();
                    json_object! {
                        "identity": identity.as_str(),
                        "short_id": short_id,
                        "display_name": name,
                        "mailbox_id": mailbox.as_deref().map_or(Json::Null, Json::from),
                        "instance_id": instance.map_or(Json::Null, Json::String),
                    }
                });
                Ok(json_object! {"removals": Json::Array(rows.collect())})
            })();
            (answer, None)
        })
    }

    /// `POST /v0/groups/{gid}/removals/withdraw`: the human no longer wants
    /// one of [`Node::removals`]. What of it waits in the outbox is never sent,
    /// and then the note ends: in that order, so that a crash in between
    /// leaves a note too many and no removal without one. A succession that
    /// waits stays, as it is the votes of the group: once it is built, its old
    /// owner is noted again, and the answer says so (`succession_waits`).
    ///
    /// # Errors
    ///
    /// `bad_request`; `not_found` for a group that isn't active or a removal
    /// that isn't noted; `409 whole_member_noted` for one instance of a member
    /// that is to go as a whole; `409 connection_ending`, `409
    /// resync_unconfirmed` and `409 removal_in_flight`; or `500 internal`.
    ///
    /// The human's only: it takes the [`Human`] that admitted the request.
    ///
    /// ```compile_fail,E0061
    /// use agentconnect_runtime::node::Node;
    /// use agentconnect_runtime::platform::{Timer, Transport};
    /// use agentconnect_runtime::pyjson::Json;
    ///
    /// fn agent<T: Transport + 'static, M: Timer + 'static>(node: &Node<T, M>) {
    ///     let _ = node.withdraw_removal("gA", &Json::Null);
    /// }
    /// ```
    pub fn withdraw_removal(
        &self,
        _human: &Human<'_>,
        group_id: &str,
        body: &Json,
    ) -> Result<Json, ApiError> {
        let (identity, mailbox) = crate::group_routes::withdraw_request(body)?;
        self.route(|t| {
            (
                self.unqueue(t, group_id, &identity, mailbox.as_deref()),
                None,
            )
        })?;
        let waits = self.route(|t| {
            let ended = self.end_note(t, group_id, &identity, mailbox);
            let ended = ended.and_then(|waits| {
                way_back::removal::settle(t, group_id).map_err(failed)?;
                Ok(waits)
            });
            (ended, None)
        })?;
        Ok(json_object! {"status": "withdrawn", "succession_waits": waits})
    }

    /// What of a removal is left to take back, once nothing is in the way.
    fn withdrawable(
        &self,
        t: &InTx<'_, T, M>,
        group_id: &str,
        identity: &str,
        mailbox: Option<&str>,
    ) -> Result<Left, Stop> {
        active(t, group_id)?;
        let known = self.known(group_id)?;
        if known.unconfirmed {
            return Err(Stop::Refused(crate::groups::resync_unconfirmed()));
        }
        let has = |mailbox: Option<&str>| {
            let mut noted = known.noted.iter();
            noted.any(|(i, m)| i == identity && m.as_deref() == mailbox)
        };
        if mailbox.is_some() && has(None) {
            let message = "the whole member is to be removed: take that back instead";
            return Err(refused(409, "whole_member_noted", message));
        }
        if !has(mailbox) {
            return Err(refused(404, "not_found", "no such removal"));
        }
        let autos = t.stored(|tx| trust::autos(tx, group_id)).map_err(failed)?;
        let ending = autos
            .get(identity)
            .is_some_and(|c| c.ended_at.is_none() && c.ending.is_some());
        if ending {
            let message = "a rule's connection with this member is ending: abandon that instead";
            return Err(refused(409, "connection_ending", message));
        }
        let instance = mailbox.and_then(|m| known.instance(m));
        if mailbox.is_some() && instance.is_none() {
            // Not in the group's list any more: no row can name it.
            return Ok(Left::default());
        }
        let (mut rows, successions) = t
            .stored(|tx| {
                let rows = rows_of(tx, group_id, identity, instance.as_deref())?;
                let successions = match instance {
                    None => successions_of(tx, group_id, identity)?,
                    Some(_) => Vec::new(),
                };
                Ok((rows, successions))
            })
            .map_err(failed)?;
        let pending = known.pending.contains(identity);
        let in_flight_now =
            |r: &outbox::OutboxRow| r.payload.get("env").is_some() && sent(r, pending);
        if rows.iter().any(in_flight_now) || successions.iter().any(|r| sent(r, pending)) {
            return Err(in_flight());
        }
        rows.retain(|r| r.state == "queued");
        Ok(Left {
            instance,
            queued: rows,
            successions,
        })
    }

    /// The checks, and then nothing of the removal waits any more.
    fn unqueue(
        &self,
        t: &InTx<'_, T, M>,
        group_id: &str,
        identity: &str,
        mailbox: Option<&str>,
    ) -> Result<(), Stop> {
        let left = self.withdrawable(t, group_id, identity, mailbox)?;
        let instance = left.instance.as_deref();
        for row in &left.queued {
            let rest: Vec<&str> = named(row).unwrap_or_default();
            let rest: Vec<&str> = rest.into_iter().filter(|i| Some(*i) != instance).collect();
            t.stored(|tx| {
                if rest.is_empty() {
                    outbox::update(tx, row.seq, None, Some("failed"))
                } else {
                    // The other instances that it names are still to go.
                    let intent = json_object! {
                        "type": "remove_instances",
                        "identity": identity,
                        "instances": Json::Array(rest.iter().map(|i| Json::from(*i)).collect()),
                    };
                    let mut payload = row.payload.clone();
                    if let Json::Object(fields) = &mut payload {
                        fields.retain(|(key, _)| key != "intent");
                        fields.push(("intent".into(), intent));
                    }
                    outbox::update(tx, row.seq, Some(&payload), None)
                }
            })
            .map_err(failed)?;
        }
        Ok(())
    }

    /// Ends the note, once nothing of the removal waits: with the checks
    /// again, as the member may have been removed anew since
    /// [`Node::unqueue`]. That removal keeps the note. The outbox looks at a
    /// removal's row again in the step that builds it, so nothing notes one
    /// that was taken back. A succession's row stays queued, and may be built
    /// at any time: then the note stays too. Whether one still waits.
    fn end_note(
        &self,
        t: &InTx<'_, T, M>,
        group_id: &str,
        identity: &str,
        mailbox: Option<String>,
    ) -> Result<bool, Stop> {
        let left = self.withdrawable(t, group_id, identity, mailbox.as_deref())?;
        if !left.queued.is_empty() {
            let message = "this removal was asked for again meanwhile, so it stays";
            return Err(refused(409, "removal_in_flight", message));
        }
        let successions = left.successions;
        #[cfg(test)]
        if let Some(meanwhile) = CHECKED.take() {
            meanwhile();
        }
        let mailboxes = mailbox.map(|m| vec![m]);
        let ended = self.in_core(group_id, |group, client| {
            let pending = group.pending_removals()?.contains(identity);
            if successions.iter().any(|r| sent(r, pending)) {
                return Ok(false);
            }
            group.withdraw_removal(client, identity, mailboxes.as_deref())?;
            Ok(true)
        })?;
        if !ended {
            return Err(in_flight());
        }
        Ok(successions.iter().any(|r| r.state == "queued"))
    }

    fn known(&self, group_id: &str) -> Result<Known, Stop> {
        self.in_core(group_id, |group, client| {
            let noted = group.noted_removals(client)?.into_iter();
            Ok(Known {
                noted: noted.map(|n| (n.identity, n.mailbox)).collect(),
                members: group.members()?,
                unconfirmed: group.unconfirmed(client)?.is_some(),
                pending: group.pending_removals()?,
            })
        })
    }

    /// Runs `f` on the group in the core, under the client's lock.
    fn in_core<R>(
        &self,
        group_id: &str,
        f: impl FnOnce(&mut Group, &Client<SqliteStore>) -> agentconnect_core::Result<R>,
    ) -> Result<R, Stop> {
        let failed = |e: agentconnect_core::Error| {
            Stop::Storage(StorageError::Backend(e.kind().as_str().into()))
        };
        let gid = b64_decode(group_id, "group_id").map_err(|_| super::group_admin::not_shown())?;
        let databases = self
            .databases()
            .ok_or_else(|| Stop::Storage(StorageError::Backend("stopped".into())))?;
        let client = databases
            .client()
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut group = client
            .load_group(&gid)
            .map_err(failed)?
            .ok_or_else(super::group_admin::not_shown)?;
        f(&mut group, &client).map_err(failed)
    }
}

impl Known {
    fn instance(&self, mailbox: &str) -> Option<String> {
        let found = self.members.iter().find(|m| m.mailbox_id == mailbox);
        found.map(MemberInfo::instance_id_hex)
    }
}

fn failed(failure: crate::inbound::Failure) -> Stop {
    Stop::Storage(StorageError::Backend(failure.reason))
}

fn active<T: Transport + 'static, M: Timer + 'static>(
    t: &InTx<'_, T, M>,
    group_id: &str,
) -> Result<(), Stop> {
    let row = t.stored(|tx| groups::get(tx, group_id)).map_err(failed)?;
    if row.is_some_and(|g| g.status == "active") {
        return Ok(());
    }
    Err(super::group_admin::not_shown())
}

#[cfg(test)]
mod tests;
