//! A group that this instance came back to and that isn't confirmed (ADR-014):
//! the human looks at what changed and confirms it. Both are the human's only:
//! whoever let the instance back in may have led it into a false copy, and only
//! people can tell.

use std::collections::BTreeSet;

use agentconnect_core::encoding::b64;
use agentconnect_core::group::MemberInfo;

use super::super::Node;
use super::super::tx::InTx;
use super::super::way_back::confirm::{self, View};
use super::Stop;
use crate::errors::ApiError;
use crate::json_object;
use crate::platform::{StorageError, Timer, Transport};
use crate::pyjson::Json;
use crate::resync::lost::WayBack;
use crate::store::{MemberRow, groups, members, membership};
use crate::tokens::Human;

fn failed(failure: crate::inbound::Failure) -> Stop {
    Stop::Storage(StorageError::Backend(failure.reason))
}

fn refused(status: u16, code: &str, message: impl Into<String>) -> Stop {
    Stop::Refused(ApiError::new(status, code, message))
}

/// The names that the members gave themselves.
pub(in crate::node) struct Names(pub(in crate::node) Vec<MemberRow>);

impl Names {
    fn of(&self, identity: &str) -> Json {
        let member = self.0.iter().find(|m| m.identity == identity);
        let name = member.and_then(|m| m.display_name.as_deref());
        name.map_or(Json::Null, Json::from)
    }

    pub(in crate::node) fn person(&self, identity: &str) -> Json {
        let short_id = crate::names::identity_short_id(identity).unwrap_or_default();
        json_object! {
            "identity": identity,
            "short_id": short_id,
            "display_name": self.of(identity),
        }
    }

    fn device(&self, m: &MemberInfo) -> Json {
        let short_id = crate::names::identity_short_id(&m.identity).unwrap_or_default();
        json_object! {
            "identity": m.identity.as_str(),
            "short_id": short_id,
            "display_name": self.of(&m.identity),
            "instance_id": m.instance_id_hex(),
        }
    }
}

fn list(all: &BTreeSet<String>) -> Json {
    Json::Array(all.iter().map(|s| Json::from(s.as_str())).collect())
}

/// What the human confirms: this return, at this epoch. The number alone could
/// be that of another copy, which a second return led into meanwhile.
fn seen_as(view: &View) -> String {
    let of = match &view.last {
        Some(last) => b64(&last.request),
        None => view.kept.since.to_string(),
    };
    format!("{of}.{}", view.epoch)
}

/// What changed since the group was last confirmed; `None` if that isn't known.
pub(in crate::node) fn changes(view: &View, names: &Names) -> Option<Json> {
    let last = view.last.as_ref()?;
    let changes = &view.changes;
    let devices = |all: &[MemberInfo]| Json::Array(all.iter().map(|m| names.device(m)).collect());
    Some(json_object! {
        "owner_before": last.policy.owner.as_str(),
        "joined": devices(&changes.joined),
        "gone": Json::Array(changes.gone.iter().map(|i| names.person(i)).collect()),
        "devices": devices(&changes.devices),
        "policy": list(&changes.policy),
        "lost": list(&changes.lost),
    })
}

fn shown(view: &View, names: &Names) -> Json {
    let last = view.last.as_ref();
    let answered = last.map_or("", |l| &l.answered_by.identity);
    let here = |identity: &str| view.members.iter().any(|m| m.identity == identity);
    let open = view.open.iter().map(|identity| {
        let short_id = crate::names::identity_short_id(identity).unwrap_or_default();
        json_object! {
            "identity": identity.as_str(),
            "short_id": short_id,
            "display_name": names.of(identity),
            "in_group": here(identity),
            "answered": identity == answered,
            "codes_count": here(identity) && !view.ways.stuck.contains(identity),
        }
    });
    let mut all = json_object! {
        "status": "unconfirmed",
        "shown": seen_as(view),
        "since": view.kept.since,
        "answered_by": names.person(answered),
        "heard": list(&view.kept.heard),
        "needed": view.needed as u64,
        "ways": Json::Array(view.ways.names().into_iter().map(Json::from).collect()),
        "hint": view.ways.by_hand().map_or(Json::Null, Json::from),
        "any_of": Json::Array(view.ways.any_of.iter().map(|i| names.person(i)).collect()),
        "compared": list(&view.kept.compared),
        "removing": Json::Array(view.barred().iter().map(|i| names.person(i)).collect()),
        "to_account_for": Json::Array(open.collect()),
        "changes": changes(view, names).unwrap_or(Json::Null),
    };
    if let (None, Json::Object(fields)) = (last, &mut all) {
        // Nothing is known of what these compare with.
        fields.retain(|(key, _)| !["answered_by", "needed", "changes"].contains(&&**key));
    }
    all
}

impl<T: Transport + 'static, M: Timer + 'static> Node<T, M> {
    /// `GET /v0/groups/{gid}/resync`: whether the group is confirmed since this
    /// instance came back to it, and if not, what changed and whom the human
    /// has to account for before they can confirm it themselves.
    ///
    /// # Errors
    ///
    /// `not_found`, or `500 internal`.
    pub fn resync_view(&self, _human: &Human<'_>, group_id: &str) -> Result<Json, ApiError> {
        self.route(|t| {
            let answer = (|| {
                active(t, group_id)?;
                let view = confirm::view(t, group_id, &BTreeSet::new()).map_err(failed)?;
                let Some(view) = view else {
                    return Ok(json_object! {"status": "confirmed"});
                };
                let names = t.stored(|tx| members::of(tx, group_id)).map_err(failed)?;
                Ok(shown(&view, &Names(names)))
            })();
            (answer, None)
        })
    }

    /// `POST /v0/groups/{gid}/resync`: the human has this instance ask the group
    /// for a way back now, also after it had stopped, or in a group that it came
    /// back to and that isn't confirmed.
    ///
    /// # Errors
    ///
    /// `not_found`; `409 in_sync`; `409 change_in_flight` if this instance is in the
    /// group and waits for the answer to a commit; `409 resync_unsupported` if this version asks
    /// for none, the relay takes no request, or none can be made: the message says
    /// what helps; or `500 internal`.
    ///
    /// The human's only: it takes the [`Human`] that admitted the request.
    ///
    /// ```compile_fail,E0061
    /// use agentconnect_runtime::node::Node;
    /// use agentconnect_runtime::platform::{Timer, Transport};
    ///
    /// fn agent<T: Transport + 'static, M: Timer + 'static>(node: &Node<T, M>) {
    ///     let _ = node.ask_resync("gA");
    /// }
    /// ```
    pub fn ask_resync(&self, _human: &Human<'_>, group_id: &str) -> Result<Json, ApiError> {
        // Kept whatever becomes of the request: a relay can see to it that none
        // is possible, and the members of a false copy would confirm it meanwhile.
        self.route(|t| {
            let doubts =
                active(t, group_id).and_then(|()| confirm::doubted(t, group_id).map_err(failed));
            (doubts, None)
        })?;
        self.route(|t| (self.asks_again(t, group_id), None))?
    }

    /// All in one transaction: an instance that is in the group stays in it if no
    /// request can be made.
    fn asks_again(
        &self,
        t: &InTx<'_, T, M>,
        group_id: &str,
    ) -> Result<Result<Json, ApiError>, Stop> {
        active(t, group_id)?;
        let group = t.stored(|tx| groups::get(tx, group_id)).map_err(failed)?;
        let owner = (group.as_ref()).is_some_and(|g| g.policy["owner"] == self.me());
        let in_step = group.is_some_and(|g| !g.out_of_sync);
        let only_you = "Nobody but you can confirm this group now";
        let unsupported = |way: &WayBack| {
            let mut message = way.says(group_id, owner);
            if in_step {
                message = format!("{message}. {only_you}");
            }
            ApiError::new(409, "resync_unsupported", message)
        };
        let view = confirm::unsettled(t, group_id, &BTreeSet::new()).map_err(failed)?;
        if view.is_some_and(|v| v.ways.settled) {
            let message = crate::resync::lost::settled(group_id, owner, in_step);
            return Err(refused(409, "resync_unsupported", message));
        }
        if in_step {
            let unconfirmed = t.stored(|tx| membership::is_unconfirmed(tx, group_id));
            if !unconfirmed.map_err(failed)? {
                let message = "this device is in step with the group";
                return Err(refused(409, "in_sync", message));
            }
            let way = t.stored(|tx| self.way_back(tx, group_id)).map_err(failed)?;
            if matches!(way, WayBack::Off | WayBack::OldRelay) {
                return Err(Stop::Refused(unsupported(&way)));
            }
            // Nothing confirms the group from now on, and the answer leads into the
            // group that it is asked in then.
            Self::mark_out_of_sync(t, group_id, "asked_again", None, Vec::new()).map_err(failed)?;
        }
        let way = self.ask_again(t, group_id).map_err(failed)?;
        match way {
            None if in_step => {
                let message = format!(
                    "a change that this device sent has no answer yet: ask again once it has \
                     landed or failed. {only_you}"
                );
                Err(refused(409, "change_in_flight", message))
            }
            None | Some(WayBack::Soon | WayBack::Asking(_)) => Ok(Ok(json_object! {
                "status": "asking",
                "connected": self.link.connected(),
            })),
            // It has been out of the group before: what was noted of it stays.
            Some(way) if in_step => Err(Stop::Refused(unsupported(&way))),
            Some(way) => Ok(Err(unsupported(&way))),
        }
    }

    /// `POST /v0/groups/{gid}/resync/confirm`: the human says that this is the
    /// real group. `shown` is what [`Node::resync_view`] gave them, and `out`
    /// names those who told them, outside the group, that they left it.
    ///
    /// # Errors
    ///
    /// `bad_request`; `not_found`; `409 out_of_sync` while this instance is out of
    /// step with the group; `409 resync_changed` if the group changed since
    /// it was shown; `409 resync_unaccounted` with somebody left to account
    /// for; or `500 internal`.
    ///
    /// The human's only: it takes the [`Human`] that admitted the request.
    ///
    /// ```compile_fail,E0061
    /// use agentconnect_runtime::node::Node;
    /// use agentconnect_runtime::platform::{Timer, Transport};
    /// use agentconnect_runtime::pyjson::Json;
    ///
    /// fn agent<T: Transport + 'static, M: Timer + 'static>(node: &Node<T, M>) {
    ///     let _ = node.confirm_resync("gA", &Json::Null);
    /// }
    /// ```
    pub fn confirm_resync(
        &self,
        _human: &Human<'_>,
        group_id: &str,
        body: &Json,
    ) -> Result<Json, ApiError> {
        let (seen, out) = crate::group_routes::confirm_resync_request(body)?;
        self.route(|t| {
            let answer = (|| {
                active(t, group_id)?;
                let confirmed = json_object! {"status": "confirmed"};
                let Some(view) = confirm::view(t, group_id, &out).map_err(failed)? else {
                    return Ok(confirmed);
                };
                if view.ways.away {
                    let message = "this device isn't back in the group yet, so there is nothing \
                                   to confirm";
                    return Err(refused(409, "out_of_sync", message));
                }
                if seen_as(&view) != seen {
                    let message = "the group changed since you looked at it: look again";
                    return Err(refused(409, "resync_changed", message));
                }
                if view.ways.unreadable {
                    let message = "what this device had kept of its return to the group can't be \
                                   read, so it can't say who has to be accounted for: ask for \
                                   another way back, or leave the group";
                    return Err(refused(409, "resync_unaccounted", message));
                }
                if let Some(here) = view.members.iter().find(|m| out.contains(&m.identity)) {
                    let message = format!(
                        "{} is in the group as this device sees it: compare codes with them",
                        here.identity
                    );
                    return Err(refused(409, "resync_unaccounted", message));
                }
                if !view.open.is_empty() {
                    let message = match view.ways.by_hand() {
                        Some(how) => format!("not yet: {how}"),
                        None => format!(
                            "short codes with these members say nothing for the group, since \
                             their devices here are being removed or were let in by one that is: {}",
                            view.ways.stuck.iter().cloned().collect::<Vec<_>>().join(", ")
                        ),
                    };
                    return Err(refused(409, "resync_unaccounted", message));
                }
                confirm::by_hand(t, group_id, &view, &out).map_err(failed)?;
                Ok(confirmed)
            })();
            (answer, None)
        })
    }
}

fn active<T: Transport + 'static, M: Timer + 'static>(
    t: &InTx<'_, T, M>,
    group_id: &str,
) -> Result<(), Stop> {
    let group = t.stored(|tx| groups::get(tx, group_id)).map_err(failed)?;
    if group.is_some_and(|g| g.status == "active") {
        return Ok(());
    }
    Err(refused(404, "not_found", "no such active group"))
}
