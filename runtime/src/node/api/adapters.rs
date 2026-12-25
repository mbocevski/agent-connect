//! `PUT /v0/groups/{gid}/adapters` (`ApiServer._set_adapters`,
//! `Engine.set_adapters`): the human pins the adapters a group delivers to,
//! or `null` to follow the config again. Which endpoints get a group's
//! plaintext is the human's to decide, so the route takes a [`Human`].
//!
//! The list is checked against the host's adapters ([`Adapters`]): each
//! name one of them, at most once, and none a restricted tier's endpoint,
//! which only a tier group delivers to; a tier group has no list at all
//! (ADR-007 Decision 6). The pin, the held check after it
//! (`Engine._check_held`: the held groups and the human's
//! `adapter_unavailable` or `adapter_available`) and the answer are one
//! transaction, so a refusal or a failure keeps nothing; the delivery
//! workers and the events worker are woken once it commits.
//!
//! A difference from the Python: before the host started its adapters
//! ([`Node::start_adapters`]) the node doesn't know them, and answers
//! `500 internal` without pinning anything; the Python engine has its
//! adapters before its API serves.

use std::sync::Arc;

use super::super::Node;
use super::super::adapters::Adapters;
use super::super::tx::InTx;
use super::{ApiError, Stop, internal, refuse};
use crate::deliver::{self, Held};
use crate::emit::Recording;
use crate::errors::status_for;
use crate::inbound::Failure;
use crate::platform::{StorageError, Timer, Transport};
use crate::pyjson::Json;
use crate::store::{groups, kv, membership};
use crate::tokens::Human;

fn bad_request(message: &str) -> ApiError {
    refuse(400, "bad_request", message)
}

fn refused(e: ApiError) -> Stop {
    Stop::Refused(e)
}

fn failed(failure: Failure) -> Stop {
    Stop::Storage(StorageError::Backend(failure.reason))
}

impl<T: Transport + 'static, M: Timer + 'static> Node<T, M> {
    /// `PUT /v0/groups/{gid}/adapters`: pin the active group's adapters to
    /// the body's `adapters`, a list of names in order, or `null` to follow
    /// the config's (`daemon.adapters`). Answers the group's id, its pinned
    /// list (or `null`) and the adapters it now delivers to.
    ///
    /// # Errors
    ///
    /// `400 bad_request` for a body without `adapters`, one that is neither
    /// a list nor `null`, a list that is empty or holds something other
    /// than strings, or a name that isn't one of the host's adapters, is
    /// listed twice or is a restricted tier's endpoint; `404 not_found` for
    /// a group that isn't active; `409 tier_group` for a restricted tier's
    /// group; or `500 internal`, also before the host started its adapters.
    ///
    /// The human's only: it takes the [`Human`] that admitted the request.
    ///
    /// ```compile_fail,E0061
    /// use agentconnect_runtime::node::Node;
    /// use agentconnect_runtime::platform::{Timer, Transport};
    /// use agentconnect_runtime::pyjson::Json;
    ///
    /// fn agent<T: Transport + 'static, M: Timer + 'static>(node: &Node<T, M>, body: &Json) {
    ///     let _ = node.set_adapters("gA", body);
    /// }
    /// ```
    pub fn set_adapters(
        &self,
        _human: &Human<'_>,
        group_id: &str,
        body: &Json,
    ) -> Result<Json, ApiError> {
        let names = match body.get("adapters") {
            None => {
                return Err(bad_request(
                    "adapters is required (a list of names, or null)",
                ));
            }
            Some(Json::Null) => None,
            Some(Json::Array(names)) => Some(names.as_slice()),
            Some(_) => return Err(bad_request("adapters must be a list of names, or null")),
        };
        let Some(registry) = self.adapters.registry().map(Arc::clone) else {
            return Err(internal("adapters_not_started"));
        };
        let answer = self.route(|t| (pin(t, &registry, group_id, names), None))?;
        // Committed: the events worker looks again at what each adapter
        // has (`_event_wake`); the delivery workers were asked in the
        // transaction, and wake with its commit.
        Recording::wake_events(self);
        Ok(answer)
    }
}

impl<T: Transport + 'static, M: Timer + 'static> Node<T, M> {
    /// The held check of every active group, as the adapters start: the
    /// human hears of a group none of whose adapters runs, or of one that
    /// has one again. A group that can't be checked is logged; the delivery
    /// workers check it again with its next message.
    pub(in crate::node) fn check_held_groups(&self, registry: &Adapters<M>) {
        let groups = match self.tx(|tx| groups::all(tx)) {
            Ok(groups) => groups,
            Err(e) => {
                tracing::warn!(reason = %e.reason, "held_groups_unchecked");
                return;
            }
        };
        for group in groups.iter().filter(|g| g.status == "active") {
            let group = group.group_id.as_str();
            let checked = self.transact(None, |t| {
                deliver::check_held(&InRoute { t, registry }, group).map(drop)
            });
            if let Err(failure) = checked {
                tracing::warn!(
                    group = %crate::log::hid_str(Some(group)),
                    reason = %failure.reason,
                    "held_groups_unchecked"
                );
            }
        }
    }
}

/// `Engine.set_adapters` past the body's shape, in the route's transaction.
fn pin<T: Transport + 'static, M: Timer + 'static>(
    t: &InTx<'_, T, M>,
    registry: &Adapters<M>,
    group_id: &str,
    names: Option<&[Json]>,
) -> Result<Json, Stop> {
    let group = t
        .stored(|tx| groups::get(&*tx, group_id))
        .map_err(failed)?
        .filter(|g| g.status == "active")
        .ok_or_else(|| refused(refuse(404, "not_found", "no such active group")))?;
    if group.tier {
        return Err(refused(refuse(
            status_for("tier_group"),
            "tier_group",
            "a restricted tier's group delivers to the restricted endpoints only",
        )));
    }
    let names = names.map(|list| checked(registry, list)).transpose()?;
    let pinned = names.as_ref().map_or(Json::Null, |names| {
        Json::Array(names.iter().map(|n| Json::String(n.clone())).collect())
    });
    t.stored(|tx| membership::update(tx, &group.group_id, &[("adapters", pinned.clone())]))
        .map_err(failed)?;
    tracing::info!(
        group = %crate::log::hid_str(Some(&group.group_id)),
        pinned = names.is_some(),
        "group_adapters_set"
    );
    // Its events are handed to the events worker with the commit.
    deliver::check_held(&InRoute { t, registry }, &group.group_id).map_err(failed)?;
    t.wake_delivery();
    let delivers_to = t
        .stored(|tx| registry.adapter_names(&*tx, Some(&group.group_id)))
        .map_err(failed)?;
    Ok(Json::Object(vec![
        ("group_id".into(), Json::String(group.group_id)),
        ("adapters".into(), pinned),
        (
            "delivers_to".into(),
            Json::Array(delivers_to.into_iter().map(Json::String).collect()),
        ),
    ]))
}

/// The list's names, if every one is a string naming one of the host's
/// adapters, at most once, that isn't a restricted tier's endpoint; the
/// first that fails is refused, in the list's order.
fn checked<M: Timer + 'static>(registry: &Adapters<M>, list: &[Json]) -> Result<Vec<String>, Stop> {
    let names: Option<Vec<String>> = list
        .iter()
        .map(|n| match n {
            Json::String(s) => Some(s.clone()),
            _ => None,
        })
        .collect();
    let names = names
        .filter(|n| !n.is_empty())
        .ok_or_else(|| refused(bad_request("adapters must list adapter names, or be null")))?;
    for name in &names {
        let Some(entry) = registry.get(name) else {
            let have = registry.names().collect::<Vec<_>>().join(", ");
            let have = if have.is_empty() { "none" } else { &have };
            return Err(refused(bad_request(&format!(
                "{name} is not an adapter of this runtime (it has: {have})"
            ))));
        };
        if names.iter().filter(|n| *n == name).count() > 1 {
            return Err(refused(bad_request(&format!(
                "{name} is listed more than once"
            ))));
        }
        if entry.restricted {
            return Err(refused(bad_request(&format!(
                "{name} is a restricted tier's endpoint: only its groups deliver there"
            ))));
        }
    }
    Ok(names)
}

/// The held check over the route's transaction and the host's adapters.
struct InRoute<'r, 'a, T: Transport + 'static, M: Timer + 'static> {
    t: &'r InTx<'a, T, M>,
    registry: &'r Adapters<M>,
}

impl<T: Transport + 'static, M: Timer + 'static> Held for InRoute<'_, '_, T, M> {
    fn now(&self) -> i64 {
        self.t.now_secs()
    }

    fn flags(&self, key: &str) -> Result<Option<Json>, Failure> {
        let Some(raw) = self.t.stored(|tx| kv::get(&*tx, key))? else {
            return Ok(None);
        };
        crate::pyjson::loads(raw.as_bytes(), raw.len())
            .map(Some)
            .map_err(|_| Failure::of_storage(&StorageError::Corrupt(format!("{key}: not JSON"))))
    }

    fn unavailable(&self, group: &str) -> Result<Option<Vec<String>>, Failure> {
        self.t
            .stored(|tx| self.registry.unavailable(&*tx, Some(group)))
    }

    fn adapter_names(&self, group: &str) -> Result<Vec<String>, Failure> {
        self.t
            .stored(|tx| self.registry.adapter_names(&*tx, Some(group)))
    }

    fn set_flags_and_record(
        &self,
        key: &str,
        text: &str,
        group: &str,
        kind: &str,
        cause: &str,
        data: &Json,
    ) -> Result<Option<Json>, Failure> {
        self.t.stored(|tx| kv::set(tx, key, text))?;
        self.t.emit(Some(group), kind, Some(cause), data)?;
        Ok(None)
    }
}

#[cfg(test)]
mod tests;
