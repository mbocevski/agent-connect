//! `POST /v0/groups/{gid}/messages` (`_send`, and the agent's
//! `AgentApi.send`): a message queued in the group, as the human or the
//! agent, over the node's queue ([`crate::send::queue_message`]).
//!
//! The human sends as the human; the agent and the restricted tier's agent
//! send as the agent (SPEC 7.2, 10.3), and the kinds SPEC 7.3 reserves to
//! the human are refused them. The agent sends only to a group it sees: an
//! approved knock's group before the knocker is in, or a tier's group,
//! answers as no such group, and the tier's agent sends to its tier's
//! groups only.

use serde_json::{Map, Value};

use super::super::Node;
use super::super::introductions::instance_id;
use super::super::send::Queued;
use super::super::tx::InTx;
use super::{ApiError, Caller, Stop, internal, refuse};
use crate::floor::addressed_to_me;
use crate::freshness;
use crate::inbound::Failure;
use crate::platform::{StorageError, Timer, Transport};
use crate::pyjson::Json;
use crate::recipients::EVERYONE;
use crate::send::{HUMAN_ONLY_KINDS, Message, Recipients};
use crate::store::{groups, members};

fn bad_request(message: &str) -> ApiError {
    refuse(400, "bad_request", message)
}

/// `_str`: the string under `key`, `default` when there is none; any other
/// value, `null` included, refused.
fn string<'b>(
    b: &'b Map<String, Value>,
    key: &str,
    default: Option<&'b str>,
) -> Result<&'b str, ApiError> {
    match b.get(key) {
        Some(Value::String(s)) => Ok(s),
        None => default.ok_or_else(|| bad_request(&format!("{key} must be a string"))),
        Some(_) => Err(bad_request(&format!("{key} must be a string"))),
    }
}

/// A list of strings under `key`: `None` for none or `null`, as the
/// Python's `b.get(key)` reads them; anything else refused with `message`.
fn strings(
    b: &Map<String, Value>,
    key: &str,
    message: &str,
) -> Result<Option<Vec<String>>, ApiError> {
    match b.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(value) => listed(value).map(Some).ok_or_else(|| bad_request(message)),
    }
}

fn listed(value: &Value) -> Option<Vec<String>> {
    value
        .as_array()?
        .iter()
        .map(|v| v.as_str().map(str::to_owned))
        .collect()
}

/// The `text` shorthand as an A2A v1.0 `Message` (`a2a_text`, SPEC 7.2):
/// its keys in the Python's order.
fn a2a_text(group_id: &str, text: &str, human: bool, msg_id: String) -> Json {
    let role = if human { "ROLE_USER" } else { "ROLE_AGENT" };
    Json::Object(vec![
        ("messageId".into(), Json::String(msg_id)),
        ("contextId".into(), Json::String(group_id.to_owned())),
        ("role".into(), Json::String(role.into())),
        (
            "parts".into(),
            Json::Array(vec![Json::Object(vec![(
                "text".into(),
                Json::String(text.to_owned()),
            )])]),
        ),
    ])
}

/// The message a send request asks for (`_send` and `AgentApi.send`), its
/// fields read and checked in the Python's order, or the refusal before
/// anything is queued. `msg_id` gives the `text` shorthand its
/// `messageId`. Whether the agent sees the group is the route's to check,
/// after this.
pub(crate) fn request(
    human: bool,
    group_id: &str,
    b: &Map<String, Value>,
    msg_id: impl FnOnce() -> Result<String, ApiError>,
) -> Result<Message, ApiError> {
    let body = match b.get("body") {
        None | Some(Value::Null) => a2a_text(group_id, string(b, "text", None)?, human, msg_id()?),
        Some(body @ Value::Object(_)) => Json::from(body),
        Some(_) => return Err(bad_request("body must be an object")),
    };
    let to = match b.get("to") {
        None => vec!["*".to_owned()],
        Some(value) => listed(value).ok_or_else(|| bad_request("to must be a list of strings"))?,
    };
    let kind = string(b, "kind", Some("a2a.message"))?.to_owned();
    let reply_to = strings(b, "reply_to", "reply_to must be a list of msg_ids")?;
    let addressee = strings(b, "addressee", "addressee must be a list of identities")?;
    let instance = match b.get("instance") {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) => Some(s.clone()),
        Some(_) => return Err(bad_request("instance must be a string")),
    };
    if !human && HUMAN_ONLY_KINDS.contains(&kind.as_str()) {
        // SPEC 7.3: the agent token can't send what is the human's.
        return Err(refuse(
            403,
            "human_only",
            &format!("{kind} needs the human token"),
        ));
    }
    Ok(Message {
        group_id: group_id.to_owned(),
        body,
        to: Some(to),
        kind,
        origin: if human { "human" } else { "agent" }.to_owned(),
        reply_to,
        internal: false,
        addressee,
        floor_grant: false,
        daemon_control: false,
        instance,
    })
}

/// The identities in a message's `to`.
fn named(for_whom: &Recipients) -> Vec<String> {
    let mut to = for_whom.to.clone();
    to.retain(|one| one != EVERYONE);
    to
}

/// Whose agents the message triggers as the group's floor is now (SPEC
/// §9.3), by identity: each that has an instance other than this one that
/// takes it as addressed to it. Whom `to` names is another matter: in `free`
/// mode everybody is triggered, in `moderated` mode the moderator and the
/// floor holder are.
fn triggered<T: Transport + 'static, M: Timer + 'static>(
    t: &InTx<'_, T, M>,
    message: &Message,
    for_whom: &Recipients,
) -> Result<Vec<String>, Failure> {
    let (Some(group), members) = t.stored(|tx| {
        Ok((
            groups::get(tx, &message.group_id)?,
            members::of(tx, &message.group_id)?,
        ))
    })?
    else {
        return Ok(Vec::new());
    };
    // A group whose policy isn't known triggers nobody.
    let Some(floor) = group.policy.get("floor").and_then(Value::as_str) else {
        return Ok(Vec::new());
    };
    let (moderator, holder) = super::super::floor::triggers(t, &message.group_id, &group.policy)?;
    let mut body = Value::from(&message.body);
    if let Some(instance) = &message.instance {
        body = serde_json::json!({"metadata": {"instance": instance}});
    }
    let mut inner = Map::new();
    inner.insert("to".into(), for_whom.to.clone().into());
    inner.insert("origin".into(), message.origin.clone().into());
    inner.insert("body".into(), body);
    if let Some(addressee) = &for_whom.addressee {
        inner.insert("addressee".into(), addressee.clone().into());
    }
    let (me, here) = (t.node.me(), t.node.instance().cert().instance_id_hex());
    let takes = |identity: &str, instance: &str| {
        (identity != me || instance != here)
            && addressed_to_me(
                floor,
                &inner,
                identity,
                instance,
                moderator.as_deref(),
                holder.as_deref(),
                Some(&me),
            )
    };
    Ok(members
        .into_iter()
        .filter(|m| {
            let mut instances = m.instances.iter().map(instance_id);
            instances.any(|i| takes(&m.identity, &i))
        })
        .map(|m| m.identity)
        .collect())
}

/// What an adapter's send answers (`SendReceipt`): the message's id, and
/// whether the group's `require_approval` holds it for the human, with the
/// hold's id to withdraw it by.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Receipt {
    /// The message's id.
    pub msg_id: String,
    /// Held for the human's approval.
    pub held: bool,
    /// The hold's id, when held.
    pub hold_id: Option<String>,
    /// The identities its `to` named; empty for everyone.
    pub to: Vec<String>,
}

impl Receipt {
    /// The receipt of a send the queue answered with `status` (`queued`
    /// or `held`): a held one names its hold (`_hold_id`).
    #[must_use]
    pub fn of(group_id: &str, msg_id: String, status: &str) -> Self {
        let held = status == "held";
        let hold_id = held.then(|| crate::held::hold_id(group_id, "out", &msg_id));
        Self {
            msg_id,
            held,
            hold_id,
            to: Vec::new(),
        }
    }
}

impl<T: Transport + 'static, M: Timer + 'static> Node<T, M> {
    /// `POST /v0/groups/{gid}/messages` (`_send`): queue a message in the
    /// group, as the human for the human token and as the agent otherwise.
    /// The answer has the message's id and `status` (`queued`, or `held`
    /// for the human's approval), the identities that `to` named,
    /// `not_members` for those of the `addressee` who aren't there, for an
    /// `a2a.message` whose agents it `triggers` as the floor is now, and
    /// `stale: true` when the group is stale and the message waits until it
    /// is fresh again (`send_result`, SPEC 9.5).
    ///
    /// # Errors
    ///
    /// `400 bad_request` for a field of the wrong type; `403 human_only` for
    /// a kind reserved to the human, from the agent; `404 not_found` for a
    /// group the caller doesn't see, and `404 unknown_recipient` or `409
    /// ambiguous_recipient` for a `to` that is not one member
    /// ([`crate::recipients`]); the queue's refusals; `501 not_ported`
    /// for a step whose port hasn't landed; `500 internal`.
    pub fn send_message(
        &self,
        caller: &Caller<'_>,
        group_id: &str,
        body: &Json,
    ) -> Result<Json, ApiError> {
        let Value::Object(b) = Value::from(body) else {
            return Err(bad_request("body must be a JSON object"));
        };
        let human = matches!(caller, Caller::Human(_));
        let msg_id = || self.try_new_msg_id().ok_or_else(|| internal("randomness"));
        let message = request(human, group_id, &b, msg_id)?;
        self.route(|t| {
            let flagged = |viewer: fn(Option<(bool, bool)>) -> bool| {
                t.stored(|tx| groups::flags(&*tx, group_id))
                    .map(viewer)
                    .map_err(|f| Stop::Storage(StorageError::Backend(f.reason)))
            };
            let visible = match caller {
                Caller::Human(_) => Ok(true),
                Caller::Agent => flagged(|flags| !groups::hidden(flags)),
                Caller::Restricted => flagged(groups::restricted),
            };
            match visible {
                Ok(true) => {}
                Ok(false) => {
                    return (
                        Err(Stop::Refused(refuse(
                            404,
                            "not_found",
                            "no such active group",
                        ))),
                        None,
                    );
                }
                Err(e) => return (Err(e), None),
            }
            let (queued, seam) = t.queue_message_seamed(&message);
            let answer = match queued {
                Ok((Queued::Done(msg_id, status), for_whom)) => self
                    .send_result(t, &message, msg_id, status, &for_whom)
                    .map_err(Stop::Storage),
                Ok((Queued::Refused(e), _)) => Err(Stop::Refused(e)),
                Err(failure) => Err(Stop::Storage(StorageError::Backend(failure.reason))),
            };
            (answer, seam)
        })
    }

    /// An adapter's send (`Engine._outbound_for`, `adapter_send`): the
    /// agent's send of `body`, through the same queue and policy as the
    /// agent's own (safety, holds, the floor, mentions), to a group the
    /// adapter sees (a restricted tier's endpoint, its tier's groups only;
    /// any other, the groups the agent sees), recording in the send's own
    /// transaction that `adapter` sent it (`sent_via`), so a reply to it
    /// triggers that adapter.
    ///
    /// It is taken while the node stops, until the stop has closed the
    /// adapters: a message whose handler ends in the stop's grace is done,
    /// so an answer refused then would be lost. Queued, it goes out after
    /// the next start. The stop waits for the call.
    ///
    /// # Errors
    ///
    /// `404 not_found` for a group the adapter doesn't see; the queue's
    /// refusals, as the agent's send meets them; `503 busy` once the
    /// node has stopped; `500 internal`.
    #[allow(clippy::too_many_arguments)]
    pub fn adapter_send(
        self: &std::sync::Arc<Self>,
        adapter: &str,
        restricted: bool,
        group_id: &str,
        body: Json,
        to: Option<Vec<String>>,
        kind: &str,
        reply_to: Option<Vec<String>>,
        addressee: Option<Vec<String>>,
        instance: Option<String>,
    ) -> Result<Receipt, ApiError> {
        let message = Message {
            group_id: group_id.to_owned(),
            body,
            to,
            kind: kind.to_owned(),
            origin: "agent".to_owned(),
            reply_to,
            internal: false,
            addressee,
            floor_grant: false,
            daemon_control: false,
            instance,
        };
        self.adapter_call(|| {
            self.route(|t| {
                let seen = t
                    .stored(|tx| groups::flags(&*tx, group_id))
                    .map(|flags| {
                        if restricted {
                            groups::restricted(flags)
                        } else {
                            !groups::hidden(flags)
                        }
                    })
                    .map_err(|f| Stop::Storage(StorageError::Backend(f.reason)));
                match seen {
                    Ok(true) => {}
                    Ok(false) => {
                        let gone = refuse(404, "not_found", "no such active group");
                        return (Err(Stop::Refused(gone)), None);
                    }
                    Err(e) => return (Err(e), None),
                }
                let (queued, seam) = t.queue_message_seamed(&message);
                let answer = match queued {
                    Ok((Queued::Done(msg_id, status), for_whom)) => t
                        .stored(|tx| {
                            crate::store::tasks::record_sent_via(
                                tx,
                                group_id,
                                &msg_id,
                                adapter,
                                t.now_secs(),
                            )
                        })
                        .map(|()| Receipt {
                            to: named(&for_whom),
                            ..Receipt::of(group_id, msg_id, status)
                        })
                        .map_err(|f| Stop::Storage(StorageError::Backend(f.reason))),
                    Ok((Queued::Refused(e), _)) => Err(Stop::Refused(e)),
                    Err(failure) => Err(Stop::Storage(StorageError::Backend(failure.reason))),
                };
                (answer, seam)
            })
        })
    }

    /// A send's answer (`send_result`): `stale` when the group is stale and
    /// a message of this kind from this origin waits until it is fresh.
    fn send_result(
        &self,
        t: &InTx<'_, T, M>,
        message: &Message,
        msg_id: String,
        status: &str,
        for_whom: &Recipients,
    ) -> Result<Json, StorageError> {
        let mut out = vec![
            ("msg_id".into(), Json::String(msg_id)),
            ("status".into(), Json::String(status.to_owned())),
        ];
        let listed = |list: Vec<String>| Json::Array(list.into_iter().map(Json::String).collect());
        for (key, list) in [
            ("to", named(for_whom)),
            ("not_members", for_whom.not_members.clone()),
        ] {
            if !list.is_empty() {
                out.push((key.into(), listed(list)));
            }
        }
        if message.kind == "a2a.message" {
            let triggers =
                triggered(t, message, for_whom).map_err(|f| StorageError::Backend(f.reason))?;
            out.push(("triggers".into(), listed(triggers)));
        }
        if status == "queued" {
            let origin = Json::String(message.origin.clone());
            let stale = t
                .stored(|tx| match groups::get(&*tx, &message.group_id)? {
                    Some(group) => freshness::would_hold(
                        &self.fresh_view(&*tx),
                        &message.kind,
                        Some(&origin),
                        &group,
                    ),
                    None => Ok(false),
                })
                .map_err(|f| StorageError::Backend(f.reason))?;
            if stale {
                out.push(("stale".into(), Json::Bool(true)));
            }
        }
        Ok(Json::Object(out))
    }
}

#[cfg(test)]
mod tests;
