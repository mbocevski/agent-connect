//! The invite routes on the node: `POST /v0/groups/{gid}/invites`
//! (`_create_invite`), `DELETE /v0/invites/{invite_id}` (`_revoke`) and
//! `POST /v0/invites/inspect` (`_inspect`). Each takes either token, as the
//! Python server's handlers do; a replica invite and a `--pinned-only` one
//! are the human's. What the routes read from a request and refuse is
//! [`create`] and [`inspect`] (`runtime-invite-routes.json`); what creating,
//! revoking and inspecting then do is [`crate::invites`]'s.

use super::{Caller, internal, refuse};
use crate::errors::ApiError;
use crate::groups::GroupError;
use crate::invites::{self, AgentInvite, CreateInvite, Created};
use crate::node::Node;
use crate::platform::{Timer, Transport};
use crate::pyjson::Json;
use crate::tokens::Human;
use zeroize::Zeroizing;

/// What `_create_invite` asks for, by who may ask it: the human's invites
/// carry the human's proof.
#[derive(Debug)]
pub(crate) enum Create<'h, 'req> {
    /// A plain invite, through the agent's API (`AgentApi.create_invite`),
    /// for the human too: in a group the agent sees.
    Plain(AgentInvite),
    /// A replica invite (`replica: true`), the human's: `Engine.create_invite`
    /// with the replica's flag and pin only.
    Replica(CreateInvite, &'h Human<'req>),
    /// A `--pinned-only` invite (`pinned_only`, `no_fallback` or
    /// `or_introduced`), the human's: `Engine.create_invite` with every flag.
    Pinned(CreateInvite, &'h Human<'req>),
}

/// `body[key]` if it is a bool; `default` if absent.
fn flag(body: &Json, key: &str) -> Option<bool> {
    match body.get(key) {
        None => Some(false),
        Some(Json::Bool(b)) => Some(*b),
        Some(_) => None,
    }
}

/// The longest an invite may last, in seconds (SPEC 4.3).
use crate::invites::INVITE_MAX_TTL_SECS as MAX_TTL_SECS;

/// `_int(body, key, default)`: an integer, never a bool. One past an
/// `i64` (Python's has no bound) is held as the nearest one, past any
/// bound a route checks it against.
fn int(body: &Json, key: &str, default: i64) -> Result<i64, ApiError> {
    match body.get(key) {
        None => Ok(default),
        Some(Json::Number(n)) if n.is_i64() || n.is_u64() => Ok(n.as_i64().unwrap_or(i64::MAX)),
        Some(_) => Err(bad(&format!("{key} must be an integer"))),
    }
}

fn bad(message: &str) -> ApiError {
    refuse(400, "bad_request", message)
}

/// `_create_invite`'s reading of `body` for `group_id`, by the caller's
/// token (`human`, the human's proof, or none for the agent): the call it
/// makes, or its refusal.
///
/// # Errors
///
/// `400 bad_request` for a field of the wrong type; `403 human_only` for
/// the agent's replica or `--pinned-only` invite.
pub(crate) fn create<'h, 'req>(
    group_id: &str,
    body: &Json,
    human: Option<&'h Human<'req>>,
) -> Result<Create<'h, 'req>, ApiError> {
    let inviter_name = match body.get("inviter_name") {
        None | Some(Json::Null) => None,
        Some(Json::String(name)) => Some(name.clone()),
        Some(_) => return Err(bad("inviter_name must be a string")),
    };
    let replica = flag(body, "replica").ok_or_else(|| bad("replica must be a boolean"))?;
    let instance = match body.get("instance") {
        None | Some(Json::Null) => None,
        Some(Json::String(pin)) if replica => Some(pin.clone()),
        Some(_) => return Err(bad("instance is a replica invite's pin: a string")),
    };
    let flags = ["pinned_only", "no_fallback", "or_introduced"].map(|key| flag(body, key));
    let [Some(pinned_only), Some(no_fallback), Some(or_introduced)] = flags else {
        return Err(bad(
            "pinned_only, no_fallback and or_introduced are booleans",
        ));
    };
    let ttl_secs = int(body, "ttl_secs", 86_400)?;
    let max_uses = int(body, "max_uses", 1)?;
    if !(1..=MAX_TTL_SECS).contains(&ttl_secs) {
        // A request outside the core's bounds is the caller's mistake.
        return Err(bad(&format!(
            "ttl_secs must be 1 to {MAX_TTL_SECS} (7 days)"
        )));
    }
    let ttl_secs = ttl_secs.unsigned_abs();
    let full = |replica: bool| CreateInvite {
        group_id: group_id.to_owned(),
        ttl_secs,
        max_uses,
        inviter_name: inviter_name.clone(),
        replica,
        instance: instance.clone(),
        pinned_only,
        no_fallback,
        or_introduced,
    };
    if pinned_only || no_fallback || or_introduced {
        let Some(proof) = human else {
            return Err(refuse(
                403,
                "human_only",
                "a --pinned-only invite needs the human token",
            ));
        };
        return Ok(Create::Pinned(full(replica), proof));
    }
    if !replica {
        return Ok(Create::Plain(AgentInvite {
            group_id: group_id.to_owned(),
            ttl_secs,
            max_uses,
            inviter_name,
        }));
    }
    let Some(proof) = human else {
        return Err(refuse(
            403,
            "human_only",
            "a replica invite needs the human token",
        ));
    };
    Ok(Create::Replica(full(true), proof))
}

/// `_inspect`'s reading of `body`: its `url`, the invite's secret in its
/// fragment, wiped once read.
///
/// # Errors
///
/// `400 bad_request` unless `url` is a string.
pub(crate) fn inspect(body: &Json) -> Result<Zeroizing<String>, ApiError> {
    match body.get("url") {
        Some(Json::String(url)) => Ok(Zeroizing::new(url.clone())),
        _ => Err(bad("url must be a string")),
    }
}

/// What `_accept` reads of a request: the invite's URL (its secret in
/// the fragment, wiped once read), an optional display name, and an
/// optional group to rejoin.
pub(crate) struct Accept {
    pub(crate) url: Zeroizing<String>,
    pub(crate) display_name: Option<String>,
    pub(crate) rejoin: Option<String>,
}

/// `_accept`'s reading of `body`, in the Python's order: the display
/// name's type, the rejoin's type, the human token for a rejoin, then the
/// URL.
///
/// # Errors
///
/// `400 bad_request` for a field of the wrong type; `403 human_only` for
/// a rejoin without the human token (`human` false).
pub(crate) fn accept(body: &Json, human: bool) -> Result<Accept, ApiError> {
    let display_name = match body.get("display_name") {
        None | Some(Json::Null) => None,
        Some(Json::String(name)) => Some(name.clone()),
        Some(_) => return Err(bad("display_name must be a string")),
    };
    let rejoin = match body.get("rejoin") {
        None | Some(Json::Null) => None,
        Some(Json::String(group_id)) => Some(group_id.clone()),
        Some(_) => return Err(bad("rejoin must be a group id")),
    };
    // A rejoin replaces what the daemon holds of a group (SPEC §9.1): the
    // human's decision, never the agent's.
    if rejoin.is_some() && !human {
        return Err(refuse(403, "human_only", "a rejoin needs the human token"));
    }
    Ok(Accept {
        url: inspect(body)?,
        display_name,
        rejoin,
    })
}

/// An invite service's error, as the API answers it: a refusal as it is;
/// anything else, `500 internal`.
fn answered(e: GroupError) -> ApiError {
    match e {
        GroupError::Refused(e) => e,
        GroupError::Failed(why) | GroupError::Corrupt(why) => internal(&why),
        GroupError::Locked => internal("keystore"),
    }
}

/// The route isn't the restricted tier's: it answers as the admission does.
fn not_for_the_tier() -> ApiError {
    refuse(404, "not_found", "no such endpoint")
}

impl<T: Transport + 'static, M: Timer + 'static> Node<T, M> {
    /// `POST /v0/groups/{gid}/invites` (`_create_invite`): an invite to
    /// `group_id`, its URL (the secret in its fragment, for the caller
    /// alone), id and expiry. A plain invite is the agent's API's, for the
    /// human too: refused (`404`) in a group the agent doesn't see.
    ///
    /// # Errors
    ///
    /// The request's (a field of the wrong type, `400`; the agent's replica
    /// or `--pinned-only` invite, `403 human_only`); `403 not_permitted` for
    /// a browser's member; `404 not_found` for a
    /// group the agent doesn't see; the
    /// invite service's refusals; `500 internal` for a failure.
    pub async fn create_invite(
        &self,
        caller: &Caller<'_>,
        group_id: &str,
        body: &Json,
    ) -> Result<Json, ApiError> {
        let human: Option<&Human<'_>> = match caller {
            Caller::Human(proof) => Some(proof),
            Caller::Agent => None,
            Caller::Restricted => return Err(not_for_the_tier()),
        };
        // Only this member could approve the join (SPEC §6.2), and nobody can
        // in a browser: the joiner would wait until the invite is over.
        if !self.may_own {
            return Err(refuse(
                403,
                "not_permitted",
                "nobody can approve a join in a browser: ask a member outside a browser to invite",
            ));
        }
        let host = self.invites_host();
        let created = match create(group_id, body, human)? {
            Create::Plain(new) => {
                if self.hidden_from_agent_api(group_id)? {
                    return Err(refuse(404, "not_found", "no such active group"));
                }
                invites::create_invite(&host, &new).await
            }
            Create::Replica(new, proof) | Create::Pinned(new, proof) => {
                invites::create_invite_as_human(&host, &new, proof).await
            }
        };
        let Created {
            url,
            invite_id,
            expires_at,
        } = created.map_err(answered)?;
        Ok(Json::Object(vec![
            ("url".into(), Json::String(url.to_string())),
            ("invite_id".into(), Json::String(invite_id)),
            (
                "expires_at".into(),
                Json::from(&serde_json::json!(expires_at)),
            ),
        ]))
    }

    /// `DELETE /v0/invites/{invite_id}` (`_revoke`): revoke an invite.
    /// `{"revoked": id}` once the relay confirmed it, else
    /// `{"revoking": id}`: stored, and finished when the relay answers.
    ///
    /// # Errors
    ///
    /// `404 not_found` for an invite this node doesn't hold; the relay's
    /// refusal; `500 internal` for a failure.
    pub async fn revoke_invite(
        &self,
        caller: &Caller<'_>,
        invite_id: &str,
    ) -> Result<Json, ApiError> {
        if matches!(caller, Caller::Restricted) {
            return Err(not_for_the_tier());
        }
        let confirmed = invites::revoke_invite(&self.invites_host(), invite_id)
            .await
            .map_err(answered)?;
        Ok(Json::Object(vec![(
            if confirmed { "revoked" } else { "revoking" }.into(),
            Json::String(invite_id.to_owned()),
        )]))
    }

    /// `POST /v0/invites/inspect` (`_inspect`): an invite URL's public
    /// metadata from the relay, `untrusted`. A link for another relay is
    /// refused before anything is asked.
    ///
    /// # Errors
    ///
    /// `400 bad_request` for a `url` that isn't a string, or isn't an
    /// invite link; `wrong_relay` or `invite_not_open`;
    /// `500 internal` for a failure.
    pub async fn inspect_invite(&self, caller: &Caller<'_>, body: &Json) -> Result<Json, ApiError> {
        if matches!(caller, Caller::Restricted) {
            return Err(not_for_the_tier());
        }
        let url = inspect(body)?;
        invites::inspect_invite(&self.invites_host(), &url)
            .await
            .map_err(answered)
    }

    /// `POST /v0/invites/accept` (`_accept`): send the join request for
    /// an invite URL, the join pending the inviter's human. `rejoin` (a
    /// group id) rejoins a group this instance was removed from, left or is
    /// out of sync with: the human's decision only.
    ///
    /// # Errors
    ///
    /// `400 bad_request` for a field of the wrong type, a URL that isn't
    /// an invite link, or a request the core refuses; `403 human_only` for
    /// the agent's rejoin; `409 too_many_joins` for the agent's accept
    /// past its pending joins' bound; `wrong_relay`, `invite_not_open`,
    /// `not_rejoinable` or `rejoin_unverifiable`; `500 internal` for a
    /// failure.
    pub async fn accept_invite(&self, caller: &Caller<'_>, body: &Json) -> Result<Json, ApiError> {
        if matches!(caller, Caller::Restricted) {
            return Err(not_for_the_tier());
        }
        let human = match caller {
            Caller::Human(proof) => Some(proof),
            _ => None,
        };
        let Accept {
            url,
            display_name,
            rejoin,
        } = accept(body, human.is_some())?;
        let host = self.invites_host();
        let name = display_name.as_deref();
        match (rejoin, human) {
            (Some(group_id), Some(human)) => {
                invites::rejoin_by_invite(&host, &url, name, &group_id, human).await
            }
            (None, Some(_)) => invites::accept_invite(&host, &url, name).await,
            // `accept` refused a rejoin without the human token: the agent's
            // accept, refused past its pending joins' bound. Counted first,
            // so that no relay call is made for an accept already refused,
            // and again in the transaction that adds the join, so that two
            // accepts under way at once can't both pass the bound.
            _ => {
                let this = agentconnect_core::InviteLink::parse(&url)
                    .ok()
                    .map(|link| link.secret().id_b64());
                let pending = self
                    .tx(|tx| crate::store::invites::pending_joins(tx))
                    .map_err(|f| internal(&f.reason))?;
                // Accepting a pending join again replaces it: never bounded.
                let replaced = pending.iter().any(|j| Some(&j.invite_id) == this.as_ref());
                if !replaced && pending.len() >= invites::MAX_AGENT_PENDING_JOINS {
                    return Err(invites::too_many_joins());
                }
                invites::accept_invite(&self.agent_invites_host(), &url, name).await
            }
        }
        .map_err(answered)
    }

    /// Whether `group_id` is hidden from the agent's API (`AgentApi._shown`
    /// for the agent): an approved knock's group before the knocker is in,
    /// a tier group, or none at all.
    fn hidden_from_agent_api(&self, group_id: &str) -> Result<bool, ApiError> {
        use crate::emit::Recording as _;
        self.hidden_from_agent(Some(group_id))
            .map_err(|f| internal(&f.reason))
    }
}

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};

    use super::{Create, accept, create, inspect};
    use crate::pyjson::Json;
    use crate::tokens::HumanDigest;

    /// A call as the vectors write it: the handler's, with every argument.
    fn written(call: &Create<'_, '_>) -> Value {
        match call {
            Create::Plain(new) => json!({
                "call": "agent_create_invite",
                "args": [new.group_id],
                "kw": {
                    "inviter_name": new.inviter_name,
                    "max_uses": new.max_uses,
                    "ttl_secs": new.ttl_secs,
                },
            }),
            Create::Replica(new, _) => json!({
                "call": "create_invite",
                "args": [new.group_id, new.ttl_secs, new.max_uses, new.inviter_name],
                "kw": {"instance": new.instance, "replica": true},
            }),
            Create::Pinned(new, _) => json!({
                "call": "create_invite",
                "args": [new.group_id, new.ttl_secs, new.max_uses, new.inviter_name],
                "kw": {
                    "instance": new.instance,
                    "no_fallback": new.no_fallback,
                    "or_introduced": new.or_introduced,
                    "pinned_only": new.pinned_only,
                    "replica": new.replica,
                },
            }),
        }
    }

    fn refusal(e: &crate::errors::ApiError) -> Value {
        json!({"status": e.status, "code": e.code, "message": e.message})
    }

    /// Each route reads a request, and refuses one, as the Python server's
    /// handler does, for each token.
    #[test]
    fn the_invite_routes_read_requests_as_the_python_handlers_do() {
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../testdata/runtime-invite-routes.json"
        );
        let v: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
        let digest = HumanDigest::for_tests("t");
        let proof = digest.admit("t").unwrap();
        let cases = v["cases"].as_array().unwrap();
        assert!(cases.len() > 90);
        for case in cases {
            let human = (case["scope"] == "human").then_some(&proof);
            let body = Json::from(&case["body"]);
            let (error, calls) = match case["route"].as_str().unwrap() {
                "create" => match create(case["params"]["gid"].as_str().unwrap(), &body, human) {
                    Ok(call) => (Value::Null, json!([written(&call)])),
                    Err(e) => (refusal(&e), json!([])),
                },
                "inspect" => match inspect(&body) {
                    Ok(url) => (
                        Value::Null,
                        json!([{"call": "inspect_invite", "args": [url.as_str()], "kw": {}}]),
                    ),
                    Err(e) => (refusal(&e), json!([])),
                },
                "accept" => match accept(&body, human.is_some()) {
                    Ok(a) => {
                        let call = match &a.rejoin {
                            Some(group_id) => {
                                json!({"call": "rejoin", "args": [a.url.as_str(), a.display_name, group_id], "kw": {}})
                            }
                            None => {
                                json!({"call": "accept_invite", "args": [a.url.as_str(), a.display_name], "kw": {}})
                            }
                        };
                        (Value::Null, json!([call]))
                    }
                    Err(e) => (refusal(&e), json!([])),
                },
                // The path's invite id, whatever the body holds.
                _ => (
                    Value::Null,
                    json!([{"call": "revoke_invite", "args": [case["params"]["invite_id"]], "kw": {}}]),
                ),
            };
            let want_error = case.get("error").cloned().unwrap_or(Value::Null);
            assert_eq!((&error, &calls), (&want_error, &case["calls"]), "{case}");
        }
    }
}
