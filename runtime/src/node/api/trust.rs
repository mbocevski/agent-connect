//! The standing rules' routes (ADR-007), as `ApiServer` serves them from
//! `RuleService`: the human's only.

use std::collections::BTreeSet;

use serde_json::Value;

use crate::errors::ApiError;
use crate::introductions::{self, Asker};
use crate::listing::manager::ListingError;
use crate::listing::plan::withdrawable;
use crate::platform::{Timer, Transport, Tx};
use crate::pyjson::Json;
use crate::rules::{self, DisableOptions, RulesHost as _, connections, revoke};
use crate::sas::run as sas;
use crate::store::listings;
use crate::store::trust as store;
use crate::tokens::Human;
use crate::trust::require_identity;

use super::super::Node;
use super::super::introductions::IntroHost;
use super::super::listing::ListingPort;
use super::super::tx::InTx;
use super::super::way_back;
use super::Caller;
use super::Stop;
use super::hosts::{ApiHost, FloorNode, RulesNode, SuccessionNode};
use super::named;
use crate::emit::Recording as _;
use crate::floor::register as floor;
use crate::platform::StorageError;
use crate::succession;

/// For a rule-approved connection whose member is `verified`, attach its
/// current group `display_name` and any rename state (`name_when_verified`,
/// `verified_name_recorded`) so `trust connections` and `approvals` match
/// `groups show`.
pub(super) fn enrich_verified_connection(
    tx: &dyn Tx,
    item: &mut Json,
    me: &str,
) -> Result<(), StorageError> {
    if item.get("state") == Some(&Json::String("verified".into()))
        && let (Some(Json::String(gid)), Some(Json::String(id))) =
            (item.get("group_id").cloned(), item.get("identity").cloned())
        && let Some(m) = crate::store::members::of(tx, &gid)?
            .into_iter()
            .find(|m| m.identity == id)
        && let Json::Object(fields) = item
    {
        let nv = crate::store::names::view(tx, &gid, &id, me, m.display_name.as_deref(), true)?;
        if let Some(ref cur) = m.display_name
            && let Some((_, v)) = fields.iter_mut().find(|(k, _)| k == "display_name")
        {
            *v = Json::String(cur.clone());
        }
        if let Some(was) = nv.name_when_verified {
            fields.push(("name_when_verified".into(), Json::String(was)));
        }
        if !nv.verified_name_recorded {
            fields.push(("verified_name_recorded".into(), Json::Bool(false)));
        }
    }
    Ok(())
}

/// A withdrawal after a disable that didn't finish: the manager's refusal
/// is the answer, as the Python's; anything else leaves the rule off and
/// the listing's state unknown.
#[allow(clippy::needless_pass_by_value)] // a `map_err` callback
fn withdrawal_failed(e: ListingError) -> ApiError {
    if let ListingError::Api(e) = e {
        return e;
    }
    tracing::warn!("rule_disabled_withdrawal_unfinished");
    ApiError::new(
        503,
        "listing_unknown",
        "the rule is disabled, but withdrawing its listing didn't finish, so whether it is \
         still published is unknown: check `agentconnect listing status`",
    )
}

/// A refusal to abandon an ending because the group isn't confirmed says what
/// the human can do in that group ([`crate::resync::ways`]).
fn held<T: Transport + 'static, M: Timer + 'static>(
    t: &InTx<'_, T, M>,
    host: &ApiHost<'_, '_, T, M>,
    group_id: &str,
    identity: Option<&str>,
    stop: Stop,
) -> Stop {
    if !matches!(&stop, Stop::Refused(refusal) if refusal.code == "resync_unconfirmed") {
        return stop;
    }
    let told = (|| {
        let Some(view) = way_back::confirm::view(t, group_id, &BTreeSet::new())? else {
            return Ok(None);
        };
        t.stored(|tx| {
            let mut autos = store::autos(tx, group_id)?.into_values();
            let ending = autos.find(|c| {
                c.ending.is_some()
                    && c.ended_at.is_none()
                    && identity.is_none_or(|i| c.identity == i)
            });
            let Some(connection) = ending else {
                return Ok(None);
            };
            let rules = revoke::still_matching(host, tx, &connection)?;
            Ok(Some(view.ways.held(group_id, &connection.identity, &rules)))
        })
    })();
    match told {
        Ok(Some(message)) => Stop::Refused(ApiError::new(409, "resync_unconfirmed", message)),
        Ok(None) => stop,
        Err(e) => {
            let failure: crate::inbound::Failure = e;
            Stop::Storage(StorageError::Backend(failure.reason))
        }
    }
}

impl<T: Transport + 'static, M: Timer + 'static> Node<T, M> {
    /// `GET /v0/trust/rules` (`RuleService.list`): every rule, by name.
    ///
    /// # Errors
    ///
    /// `500 internal`.
    ///
    /// The human's only: it takes the [`Human`] that admitted the request,
    /// which no agent caller has, so a call without one doesn't compile.
    ///
    /// ```compile_fail,E0061
    /// use agentconnect_runtime::node::Node;
    /// use agentconnect_runtime::platform::{Timer, Transport};
    ///
    /// fn agent<T: Transport + 'static, M: Timer + 'static>(node: &Node<T, M>) {
    ///     let _ = node.trust_rules();
    /// }
    /// ```
    pub fn trust_rules(&self, _human: &Human<'_>) -> Result<Json, ApiError> {
        let rules = self.api_tx(|tx| {
            store::rules(tx)?
                .iter()
                .map(|r| shown(tx, r))
                .collect::<Result<Vec<Json>, _>>()
        })?;
        Ok(Json::Object(vec![("rules".into(), Json::Array(rules))]))
    }

    /// `GET /v0/trust/rules/{name}` (`RuleService.get`).
    ///
    /// # Errors
    ///
    /// `404 not_found` for no such rule, or `500 internal`.
    ///
    /// The human's only: it takes the [`Human`] that admitted the request,
    /// which no agent caller has, so a call without one doesn't compile.
    ///
    /// ```compile_fail,E0061
    /// use agentconnect_runtime::node::Node;
    /// use agentconnect_runtime::platform::{Timer, Transport};
    ///
    /// fn agent<T: Transport + 'static, M: Timer + 'static>(node: &Node<T, M>) {
    ///     let _ = node.trust_rule("pinned");
    /// }
    /// ```
    pub fn trust_rule(&self, _human: &Human<'_>, name: &str) -> Result<Json, ApiError> {
        self.api_tx(|tx| store::rule(tx, name)?.map(|r| shown(tx, &r)).transpose())?
            .ok_or_else(|| ApiError::new(404, "not_found", "no such rule"))
    }
}

/// A rule as the routes answer it, with the identities in it that match nobody.
fn shown(tx: &dyn Tx, rule: &store::RuleRow) -> Result<Json, StorageError> {
    let mut answer = rules::rule_json(rule);
    named::mark_rule(tx, &mut answer)?;
    Ok(answer)
}

/// Wakes the listing worker when it goes: a stored withdrawal this call
/// doesn't finish, refused or cut off, is the worker's.
struct Waking<'a>(Option<&'a dyn ListingPort>);

impl Drop for Waking<'_> {
    fn drop(&mut self) {
        if let Some(listings) = self.0 {
            listings.wake();
        }
    }
}

/// The listing's withdrawal after a disable (`ListingManager.withdraw`):
/// the node doesn't hold the listing manager yet.
const LISTING: &str = "listing on the node";

impl<T: Transport + 'static, M: Timer + 'static> Node<T, M> {
    /// `POST /v0/trust/rules/preview` (`RuleService.preview`).
    ///
    /// # Errors
    ///
    /// The rule service's refusal, `501 not_ported`, or `500 internal`.
    pub fn trust_rule_preview(&self, human: &Human<'_>, body: &Json) -> Result<Json, ApiError> {
        self.rule_change(body, |r| rules::preview(r, human, body))
    }

    /// `POST /v0/trust/rules` (`RuleService.commit`).
    ///
    /// # Errors
    ///
    /// The rule service's refusal, `501 not_ported`, or `500 internal`.
    pub fn trust_rule_commit(&self, human: &Human<'_>, body: &Json) -> Result<Json, ApiError> {
        self.rule_change(body, |r| rules::commit(r, human, body))
    }

    /// `DELETE /v0/trust/rules/{name}` (`RuleService.remove`).
    ///
    /// # Errors
    ///
    /// The rule service's refusal, `501 not_ported`, or `500 internal`.
    pub fn trust_rule_remove(&self, human: &Human<'_>, name: &str) -> Result<Json, ApiError> {
        self.rules_route(|r| rules::remove(r, human, name).map(|v| Json::from(&v)))
    }

    /// `POST /v0/trust/rules/{name}/disable` (`RuleService.disable`): the
    /// rule is stopped in one transaction, and the listing withdrawn after
    /// it commits, where asked and it is this daemon's. A withdrawal that
    /// can't run here is refused only once the rule is off: the answer says
    /// the rule is disabled and its listing still published. So does a
    /// listings read that fails then, with the listing's state unknown.
    ///
    /// # Errors
    ///
    /// The rule service's refusal, `501 not_ported` (a seam, or the
    /// listing's withdrawal after the rule stopped), `503 listing_unknown`
    /// (the rule is off, the listing couldn't be read), or `500 internal`.
    pub async fn trust_rule_disable(
        &self,
        human: &Human<'_>,
        name: &str,
        options: DisableOptions,
    ) -> Result<Json, ApiError> {
        let disabled = self.route(|t| {
            let host = ApiHost::new(t);
            let answer = {
                let mut r = RulesNode::new(&host);
                rules::disable(&mut r, human, name, options).map_err(Stop::from)
            };
            if let Ok(disabled) = &answer
                && disabled.withdraw_listing.is_some()
                && let Some(listings) = self.listings()
            {
                // With the stored withdrawal: a publish that already waits
                // doesn't outlast it, however this call ends.
                listings.withdrawal_asked();
            }
            (answer, host.seam())
        })?;
        let mut rule = disabled.rule;
        let Some((directory, name)) = disabled.withdraw_listing else {
            return Ok(rule);
        };
        let _waking = Waking(self.listings().map(|l| &**l));
        // `_withdraw`: this daemon's withdrawable listing, if it is the open
        // rule's, is withdrawn; anything else is no withdrawal (`None`).
        // A listings read that fails here leaves the rule off: the answer
        // says so, with the listing's state unknown, never `500 internal`,
        // which would read as nothing done.
        let listings = self.tx(|tx| listings::all(tx)).map_err(|failure| {
            tracing::warn!(reason = failure.reason, "rule_disabled_listing_unknown");
            ApiError::new(
                503,
                "listing_unknown",
                "the rule is disabled, but this daemon couldn't read its listing, so whether \
                 it is still published is unknown: check `agentconnect listing status`",
            )
        })?;
        let ours = withdrawable(&listings)
            .is_some_and(|row| row.directory == directory && row.name == name);
        if !ours {
            put(&mut rule, "withdrawal", Json::Null);
            return Ok(rule);
        }
        // Withdrawn by the node's listing manager, once the rule's
        // transaction has committed, never inside it.
        let Some(listings) = self.listings() else {
            tracing::warn!(port = LISTING, "api_not_ported");
            return Err(ApiError::new(
                501,
                "not_ported",
                "the rule is disabled, but its listing is still published: withdrawing a \
                 listing isn't ported to this runtime yet",
            ));
        };
        let withdrawn = listings
            .withdraw(false, true)
            .await
            .map_err(withdrawal_failed)?;
        put(
            &mut rule,
            "withdrawal",
            super::super::listing::withdrawn_json(&withdrawn),
        );
        Ok(rule)
    }

    /// `GET /v0/trust/connections`: the live connections the standing
    /// rules made.
    ///
    /// # Errors
    ///
    /// `501 not_ported`, or `500 internal`.
    ///
    /// The human's only: it takes the [`Human`] that admitted the request,
    /// which no agent caller has, so a call without one doesn't compile.
    ///
    /// ```compile_fail,E0061
    /// use agentconnect_runtime::node::Node;
    /// use agentconnect_runtime::platform::{Timer, Transport};
    ///
    /// fn agent<T: Transport + 'static, M: Timer + 'static>(node: &Node<T, M>) {
    ///     let _ = node.trust_connections();
    /// }
    /// ```
    pub fn trust_connections(&self, _human: &Human<'_>) -> Result<Json, ApiError> {
        let me = self.me();
        self.route(|t| {
            let host = ApiHost::new(t);
            let answer = connections::automatic(&host)
                .map_err(Stop::from)
                .and_then(|all| {
                    let mut live: Vec<Json> = all
                        .into_iter()
                        .filter(
                            |c| !matches!(c.get("state"), Some(Json::String(s)) if s == "ended"),
                        )
                        .collect();
                    t.stored(|tx| {
                        for item in &mut live {
                            crate::names::enrich_named_object(item, true);
                            enrich_verified_connection(tx, item, &me)?;
                        }
                        Ok(())
                    })
                    .map_err(|e| Stop::Storage(StorageError::Backend(e.reason)))?;
                    Ok(Json::Object(vec![(
                        "connections".into(),
                        Json::Array(live),
                    )]))
                });
            (answer, host.seam())
        })
    }

    /// `POST /v0/trust/connections/revoke` (`RuleService.revoke`).
    ///
    /// # Errors
    ///
    /// The rule service's refusal, `501 not_ported`, or `500 internal`.
    pub fn trust_revoke(
        &self,
        human: &Human<'_>,
        group_id: &str,
        identity: Option<&str>,
        all_instances: bool,
        abandon: bool,
    ) -> Result<Json, ApiError> {
        self.route(|t| {
            let host = ApiHost::new(t);
            let answer = revoke::revoke(human, &host, group_id, identity, all_instances, abandon)
                .map_err(|e| held(t, &host, group_id, identity, Stop::from(e)))
                .and_then(|answer| {
                    t.failpoints("revoke")
                        .map_err(|e| Stop::Storage(StorageError::Backend(e.reason)))?;
                    Ok(answer)
                });
            (answer, host.seam())
        })
    }

    /// `POST /v0/trust/connections/revoke-introduced`
    /// (`RuleService.revoke_introduced`).
    ///
    /// # Errors
    ///
    /// The rule service's refusal, `501 not_ported`, or `500 internal`.
    pub fn trust_revoke_introduced(
        &self,
        human: &Human<'_>,
        introducer: &str,
        expect: &[String],
    ) -> Result<Json, ApiError> {
        self.route(|t| {
            let host = ApiHost::new(t);
            let answer = revoke::introduced_by(human, &host, introducer)
                .map_err(Stop::from)
                .and_then(|live| {
                    // Whoever introduced somebody here is an identity.
                    if live.is_empty() {
                        require_identity(introducer, "introducer").map_err(Stop::Refused)?;
                    }
                    revoke::revoke_introduced(human, &host, introducer, expect).map_err(Stop::from)
                });
            (answer, host.seam())
        })
    }

    /// `POST /v0/trust/agent-introductions` (`Introductions.allow_agent`).
    ///
    /// # Errors
    ///
    /// The service's refusal, `501 not_ported`, or `500 internal`.
    pub fn agent_introductions(
        &self,
        human: &Human<'_>,
        group_id: &str,
        allow: bool,
    ) -> Result<Json, ApiError> {
        self.route(|t| {
            let host = IntroHost::new(t);
            let answer =
                introductions::allow_agent(human, &host, group_id, allow).map_err(Stop::from);
            (answer, host.seam())
        })
    }

    /// `POST /v0/groups/{gid}/introductions` (`Introductions.introduce`):
    /// the human's, or the agent's where the human allowed it.
    ///
    /// # Errors
    ///
    /// The service's refusal, `501 not_ported`, or `500 internal`.
    pub fn introduce(
        &self,
        asker: Asker<'_, '_>,
        group_id: &str,
        identity: &str,
        confirm_stale: bool,
    ) -> Result<Json, ApiError> {
        self.route(|t| {
            // The agent's, in a group it doesn't see, is refused as one in
            // an unknown group, first (`AgentApi._visible`): a tier group is
            // the restricted agent's alone (ADR-007 Decision 6).
            if matches!(asker, Asker::Agent) {
                match t.hidden_from_agent(Some(group_id)) {
                    Err(e) => return (Err(Stop::Storage(StorageError::Backend(e.reason))), None),
                    Ok(true) => {
                        let missing = ApiError::new(404, "not_found", "no such active group");
                        return (Err(Stop::Refused(missing)), None);
                    }
                    Ok(false) => {}
                }
            }
            let host = IntroHost::new(t);
            let answer = introductions::introduce(&host, asker, group_id, identity, confirm_stale)
                .map_err(Stop::from);
            (answer, host.seam())
        })
    }

    /// [`Self::rules_route`] for a change to a rule: whom it names is checked,
    /// and the answer says who of them nobody here has ([`named::check_rule`]).
    fn rule_change(
        &self,
        body: &Json,
        f: impl FnOnce(&mut RulesNode<'_, '_, '_, T, M>) -> Result<Json, rules::Error>,
    ) -> Result<Json, ApiError> {
        self.route(|t| {
            let host = ApiHost::new(t);
            let mut r = RulesNode::new(&host);
            let answer = (|| {
                let name = match body.get("name") {
                    Some(Json::String(name)) => name.as_str(),
                    _ => "",
                };
                let before = store::rule(&*r.tx(), name)?
                    .map_or(Value::Null, |rule| Value::from(&rule.fields));
                let mut answer = f(&mut r).map_err(Stop::from)?;
                let after = body.get("fields").map_or(Value::Null, Value::from);
                named::check_rule(&*r.tx(), &before, &after, &mut answer)?;
                Ok(answer)
            })();
            (answer, host.seam())
        })
    }

    /// A rule route's body, over the route's transaction lent whole.
    fn rules_route(
        &self,
        f: impl FnOnce(&mut RulesNode<'_, '_, '_, T, M>) -> Result<Json, rules::Error>,
    ) -> Result<Json, ApiError> {
        self.route(|t| {
            let host = ApiHost::new(t);
            let answer = {
                let mut r = RulesNode::new(&host);
                f(&mut r).map_err(Stop::from)
            };
            (answer, host.seam())
        })
    }
}

impl<T: Transport + 'static, M: Timer + 'static> Node<T, M> {
    /// `POST /v0/groups/{gid}/floor` (`Engine.grant_floor`, and the agent's
    /// `grant_floor`): grant the floor of a moderated group to `holder`, or
    /// release it. Either token; the agent's, only in a group it sees.
    ///
    /// # Errors
    ///
    /// `not_found`, `not_moderated` or `not_permitted`, the send path's
    /// refusal once the grant passes them, or `500 internal`.
    pub fn grant_floor(
        &self,
        caller: &Caller<'_>,
        group_id: &str,
        holder: Option<&str>,
    ) -> Result<Json, ApiError> {
        self.route(|t| {
            let host = ApiHost::new(t);
            let answer = Self::grant_on(t, &host, caller, group_id, holder);
            (answer, host.seam())
        })
    }

    /// The floor grant's body over the route's transaction.
    fn grant_on(
        t: &InTx<'_, T, M>,
        host: &ApiHost<'_, '_, T, M>,
        caller: &Caller<'_>,
        group_id: &str,
        holder: Option<&str>,
    ) -> Result<Json, Stop> {
        let shown = match caller {
            Caller::Human(_) => Ok(true),
            Caller::Agent => t.hidden_from_agent(Some(group_id)).map(|h| !h),
            Caller::Restricted => t.visible_to_restricted(group_id),
        };
        match shown {
            Err(e) => Err(Stop::Storage(StorageError::Backend(e.reason))),
            Ok(false) => Err(Stop::Refused(ApiError::new(
                404,
                "not_found",
                "no such active group",
            ))),
            Ok(true) => {
                let origin = if matches!(caller, Caller::Human(_)) {
                    "human"
                } else {
                    "agent"
                };
                let mut f = FloorNode::new(host);
                floor::grant(&mut f, group_id, holder, origin).map_err(Stop::from)
            }
        }
    }
}

impl<T: Transport + 'static, M: Timer + 'static> Node<T, M> {
    /// `GET /v0/groups/{gid}/succession` (`SuccessionService.status`).
    ///
    /// # Errors
    ///
    /// `not_found`, or `500 internal`.
    pub fn succession_status(&self, human: &Human<'_>, group_id: &str) -> Result<Json, ApiError> {
        self.succession_route(|h| succession::status(human, h, group_id))
    }

    /// `POST /v0/groups/{gid}/succession/vote` (`SuccessionService.vote`).
    ///
    /// # Errors
    ///
    /// The service's refusal, or `500 internal`.
    pub fn succession_vote(
        &self,
        human: &Human<'_>,
        group_id: &str,
        new_owner: &str,
        old_owner: Option<&str>,
    ) -> Result<Json, ApiError> {
        self.succession_route(|h| succession::vote(human, h, group_id, new_owner, old_owner))
    }

    /// `POST /v0/groups/{gid}/succession/withdraw`
    /// (`SuccessionService.withdraw`): `{status}`.
    ///
    /// # Errors
    ///
    /// The service's refusal, or `500 internal`.
    pub fn succession_withdraw(&self, human: &Human<'_>, group_id: &str) -> Result<Json, ApiError> {
        self.succession_change(group_id, |h| succession::withdraw(human, h, group_id))
    }

    /// `POST /v0/groups/{gid}/succession/present`
    /// (`SuccessionService.present`): `{status}`.
    ///
    /// # Errors
    ///
    /// The service's refusal, or `500 internal`.
    pub fn succession_present(&self, human: &Human<'_>, group_id: &str) -> Result<Json, ApiError> {
        self.succession_change(group_id, |h| succession::present(human, h, group_id))
    }

    /// [`Node::succession_route`], for a commit.
    fn succession_change(
        &self,
        group_id: &str,
        f: impl FnOnce(&SuccessionNode<'_, '_, '_, T, M>) -> Result<String, succession::SuccessionError>,
    ) -> Result<Json, ApiError> {
        self.route(|t| {
            let host = ApiHost::new(t);
            let answer = f(&SuccessionNode::new(&host)).map_err(Stop::from);
            let answer = answer.and_then(|s| super::group_admin::waiting(t, group_id, status(s)));
            (answer, host.seam())
        })
    }

    fn succession_route(
        &self,
        f: impl FnOnce(&SuccessionNode<'_, '_, '_, T, M>) -> Result<Json, succession::SuccessionError>,
    ) -> Result<Json, ApiError> {
        self.route(|t| {
            let host = ApiHost::new(t);
            let answer = f(&SuccessionNode::new(&host)).map_err(Stop::from);
            (answer, host.seam())
        })
    }
}

/// `{"status": …}`, as the Python routes answer a commit's.
fn status(s: String) -> Json {
    Json::Object(vec![("status".into(), Json::String(s))])
}

/// `INSTANCE_ID_RULE`: what the start route asks of an instance id.
use crate::send::INSTANCE_ID_RULE;

fn lower_hex(s: &str, len: usize) -> bool {
    s.len() == len && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn bad_request(message: &str) -> Stop {
    Stop::Refused(ApiError::new(400, "bad_request", message))
}

impl<T: Transport + 'static, M: Timer + 'static> Node<T, M> {
    /// `POST /v0/groups/{gid}/members/{identity}/sas` (`Engine.sas_start`).
    ///
    /// # Errors
    ///
    /// The run's refusal, or `500 internal`.
    pub fn sas_start(
        &self,
        human: &Human<'_>,
        group_id: &str,
        identity: &str,
        instance: Option<&str>,
        acknowledge: bool,
    ) -> Result<Json, ApiError> {
        if instance.is_some_and(|i| !lower_hex(i, 16)) {
            return Err(ApiError::new(
                400,
                "bad_request",
                format!("instance {INSTANCE_ID_RULE}"),
            ));
        }
        self.sas_route(group_id, |h, runs| {
            sas::start(human, h, runs, group_id, identity, instance, acknowledge)
        })
    }

    /// `GET /v0/groups/{gid}/sas/runs/{run}` (`Engine.sas_run`).
    ///
    /// # Errors
    ///
    /// `not_found`, or `500 internal`.
    pub fn sas_run(&self, human: &Human<'_>, group_id: &str, run: &str) -> Result<Json, ApiError> {
        self.sas_route(group_id, |h, runs| sas::view(human, h, runs, group_id, run))
    }

    /// `POST /v0/groups/{gid}/sas/runs/{run}/peer-started`.
    ///
    /// # Errors
    ///
    /// `not_found`, or `500 internal`.
    pub fn sas_peer_started(
        &self,
        human: &Human<'_>,
        group_id: &str,
        run: &str,
    ) -> Result<Json, ApiError> {
        self.sas_route(group_id, |h, runs| {
            sas::peer_started(human, h, runs, group_id, run)
        })
    }

    /// `POST /v0/groups/{gid}/sas/runs/{run}/cancel` (`Engine.sas_cancel`).
    ///
    /// # Errors
    ///
    /// `not_found`, or `500 internal`.
    pub fn sas_cancel(
        &self,
        human: &Human<'_>,
        group_id: &str,
        run: &str,
    ) -> Result<Json, ApiError> {
        self.sas_route(group_id, |h, runs| {
            sas::cancel(human, h, runs, group_id, run)
        })
    }

    /// `POST /v0/groups/{gid}/sas/runs/{run}/labels` (`Engine.sas_labels`):
    /// labels that differ lead to the mismatch action once their own
    /// transaction committed, its `status` added to the answer.
    ///
    /// # Errors
    ///
    /// `bad_request`, the run's refusal, the mismatch action's
    /// ([`Node::sas_mismatch`]), or `500 internal`.
    pub async fn sas_labels(
        &self,
        human: &Human<'_>,
        group_id: &str,
        run: &str,
        labels: (&str, &str),
    ) -> Result<Json, ApiError> {
        let mut out = self.route(|t| {
            let answer = if !lower_hex(labels.0, 8) || !lower_hex(labels.1, 8) {
                Err(bad_request("labels are 8 lowercase hex characters"))
            } else {
                self.sas_on_route(t, group_id, |h, runs| {
                    sas::labels(human, h, runs, group_id, run, labels)
                })
            };
            (answer, None)
        })?;
        if matches!(out.get("outcome"), Some(Json::String(o)) if o == "mismatch") {
            let status = self.mismatch_action(human, group_id, Some(run)).await?;
            if let Json::Object(fields) = &mut out {
                fields.push(("status".into(), Json::String(status.into())));
            }
        }
        Ok(out)
    }

    /// `POST /v0/groups/{gid}/sas/mismatch` (`Engine.sas_mismatch`): the
    /// run marked, then the group action (SPEC 11.5): the owner's last
    /// instance hands ownership over, waiting at most
    /// [`crate::groups::TRANSFER_TIMEOUT_SECS`] with no transaction held,
    /// and this instance leaves. `{"status": "left"}`.
    ///
    /// # Errors
    ///
    /// `409 mismatch_in_progress` while another is under way for the group;
    /// `404 not_found` for a group that isn't active; `501 not_ported`;
    /// `500 internal`.
    pub async fn sas_mismatch(
        &self,
        human: &Human<'_>,
        group_id: &str,
        run: Option<&str>,
    ) -> Result<Json, ApiError> {
        let left = self.mismatch_action(human, group_id, run).await?;
        Ok(status(left.into()))
    }

    /// `POST /v0/groups/{gid}/members/{identity}/verify`
    /// (`Engine.mark_verified`): the member verified by the run the human
    /// compared, or the flag cleared: for all its instances, or with
    /// `instance` for that one, which may be gone, and all it let in. Your own
    /// identity's other instances can be named too. `{verified}`, and
    /// `renamed_to` if the member changed its name since the run began: what was
    /// confirmed counts for the name that the run has.
    ///
    /// # Errors
    ///
    /// `not_found`, `bad_request`, the run's refusal, or `500 internal`.
    pub fn verify_member(
        &self,
        human: &Human<'_>,
        group_id: &str,
        identity: &str,
        verified: bool,
        (run, instance): (Option<&str>, Option<&str>),
    ) -> Result<Json, ApiError> {
        let (me, mailbox) = (self.me(), self.mailbox());
        self.route(|t| {
            let host = ApiHost::new(t);
            let mut renamed = None;
            let answer = (|| {
                let active = t
                    .stored(|tx| crate::store::groups::get(tx, group_id))
                    .map_err(|e| Stop::Storage(StorageError::Backend(e.reason)))?
                    .is_some_and(|g| g.status == "active");
                let missing = |what: &str| Stop::Refused(ApiError::new(404, "not_found", what));
                if !active {
                    return Err(missing("no such active group"));
                }
                if identity == me && instance.is_none() {
                    return Err(missing("no such member"));
                }
                if let (false, Some(instance)) = (verified, instance) {
                    let of = (identity, instance);
                    let found = t
                        .stored(|tx| {
                            let was = way_back::confirm::not_compared(tx, group_id, identity)?;
                            let there =
                                crate::store::admissions::distrust(tx, group_id, &mailbox, of)?;
                            Ok(was || there)
                        })
                        .map_err(|e| Stop::Storage(StorageError::Backend(e.reason)))?;
                    if !found {
                        return Err(missing("no such device of this member"));
                    }
                } else if verified {
                    let run =
                        run.ok_or_else(|| bad_request("marking verified needs the run compared"))?;
                    let mut with = None;
                    self.sas_on_route(t, group_id, |h, runs| {
                        renamed = sas::confirm(human, h, runs, group_id, run, identity)?;
                        with = Some(sas::compared(human, h, runs, group_id, run)?);
                        Ok(Json::Null)
                    })?;
                    if let Some(with) = with {
                        way_back::confirm::compared(t, group_id, (identity, &with.instance))
                            .map_err(|e| Stop::Storage(StorageError::Backend(e.reason)))?;
                    }
                } else {
                    let found = t
                        .stored(|tx| {
                            let was = way_back::confirm::not_compared(tx, group_id, identity)?;
                            let there = crate::store::admissions::mismatch(tx, group_id, identity)?;
                            Ok(was || there)
                        })
                        .map_err(|e| Stop::Storage(StorageError::Backend(e.reason)))?;
                    if !found {
                        return Err(missing("no such member"));
                    }
                }
                t.wake_delivery();
                let mut out = vec![("verified".into(), Json::Bool(verified))];
                if let Some(sas::Renamed { to: now }) = renamed.take() {
                    out.push(("renamed_to".into(), now.map_or(Json::Null, Json::String)));
                }
                Ok(Json::Object(out))
            })();
            (answer, host.seam())
        })
    }

    /// A SAS route's body over the runs, in the route's transaction.
    fn sas_route(
        &self,
        group_id: &str,
        f: impl FnOnce(&mut dyn sas::Host, &mut sas::Runs) -> Result<Json, sas::RunError>,
    ) -> Result<Json, ApiError> {
        let mut out = self.route(|t| (self.sas_on_route(t, group_id, f), None))?;
        crate::names::enrich_named_object(&mut out, false);
        Ok(out)
    }

    /// One step of a SAS route over the runs, through the node's SAS host
    /// ([`Node::with_runs`]) on the route's transaction: the run's refusal
    /// is the route's, a failure the store's. A route that rolls back puts
    /// the runs back with it ([`Node::transact`]).
    pub(super) fn sas_on_route(
        &self,
        t: &InTx<'_, T, M>,
        group_id: &str,
        f: impl FnOnce(&mut dyn sas::Host, &mut sas::Runs) -> Result<Json, sas::RunError>,
    ) -> Result<Json, Stop> {
        match self.with_runs(t, Some(group_id), |h, runs| Ok(f(h, runs))) {
            Ok(answer) => answer.map_err(Stop::from),
            Err(failure) => Err(Stop::Storage(StorageError::Backend(failure.reason))),
        }
    }
}

/// Set `key` in `object` as a Python dict does: in its place if it is
/// there, else last.
fn put(object: &mut Json, key: &str, value: Json) {
    if let Json::Object(members) = object {
        match members.iter_mut().find(|(k, _)| k == key) {
            Some((_, v)) => *v = value,
            None => members.push((key.to_owned(), value)),
        }
    }
}

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};

    use std::sync::Arc;
    use std::time::Duration;

    use super::*;
    use crate::node::test_support::{Native, node, node_on};
    use crate::platform::{FakeClock, ManualTimer, NativeTransport, Storage as _};
    use crate::sas::run::{Error as RunFailure, RunError};
    use crate::succession::SuccessionError;
    use crate::tokens::HumanDigest;

    const TOKEN: &str = "human token";

    fn run_sql(node: &Native, sql: &str) {
        node.databases()
            .unwrap()
            .store()
            .transaction(|tx| tx.execute(sql, &[]).map(drop))
            .unwrap();
    }

    fn internal(e: &ApiError) {
        assert_eq!((e.status, e.code.as_str()), (500, "internal"), "{e:?}");
    }

    /// A commit's answer, as the Python routes give it.
    #[test]
    fn a_commits_status_is_the_pythons() {
        assert_eq!(
            Value::from(&status("committing".into())),
            json!({"status": "committing"})
        );
    }

    /// A SAS run's step that fails, whether through the store, the core or
    /// the node's SAS host, is the store's failure: `500 internal`.
    #[tokio::test]
    async fn a_sas_steps_failure_is_internal() {
        let (_dir, node, group) = node();
        let failures = [
            RunFailure::Storage(StorageError::Backend("disk".into())),
            RunFailure::Core("refused".into()),
        ];
        for failure in failures {
            let e = node
                .route(|t| {
                    let answer =
                        node.sas_on_route(t, &group, |_, _| Err(RunError::Failed(failure)));
                    (answer, None)
                })
                .unwrap_err();
            internal(&e);
        }
        // The host can't record the event it tells: the step fails.
        let e = node
            .route(|t| {
                t.lend().execute("DROP TABLE events", &[]).unwrap();
                let answer = node.sas_on_route(t, &group, |h, _| {
                    h.tell(&group, "sas_started", Json::Object(vec![]));
                    Ok(Json::Null)
                });
                (answer, None)
            })
            .unwrap_err();
        internal(&e);
    }

    /// Labels the human reports that differ from the run's lead to the
    /// mismatch action once their own transaction committed, and the answer
    /// says what became of the group (`status`) beside the outcome.
    #[tokio::test]
    async fn labels_that_differ_take_the_mismatch_action_and_say_its_status() {
        let (_dir, node, group) = node();
        let digest = HumanDigest::for_tests(TOKEN);
        let human = digest.admit(TOKEN).unwrap();
        let now = node.now_secs();
        node.sas_runs().lock().unwrap().forgotten_for_tests(
            &group,
            "forgotten-run",
            "ac:v0:a-peer-that-left",
            now,
        );
        let out = node
            .sas_labels(&human, &group, "forgotten-run", ("0123abcd", "4567ef01"))
            .await
            .unwrap();
        assert_eq!(
            Value::from(&out),
            json!({"outcome": "mismatch", "status": "left"})
        );
        let kept = node
            .databases()
            .unwrap()
            .store()
            .transaction(|tx| crate::store::groups::get(tx, &group))
            .unwrap()
            .expect("the group's row is kept");
        assert_ne!(kept.status, "active", "the group was left");
    }

    /// The succession's store failure is the route's `500 internal`.
    #[tokio::test]
    async fn a_succession_store_failure_is_internal() {
        let (_dir, node, _group) = node();
        let e = node
            .succession_route(|_| {
                Err(SuccessionError::Storage(StorageError::Backend(
                    "disk".into(),
                )))
            })
            .unwrap_err();
        internal(&e);
    }

    /// The fixture's group with succession on (quorum 2), by a commit of its
    /// own: with `admin`, its ownership handed to another identity and this
    /// one an admin; else this one still the owner, the other its admin. The
    /// other identity.
    fn succession_on(node: &Native, group: &str, admin: bool) -> String {
        succession_quorum(node, group, admin, 2)
    }

    /// [`succession_on`] with `quorum`.
    fn succession_quorum(node: &Native, group: &str, admin: bool, quorum: u32) -> String {
        use std::sync::Arc;
        use std::time::Duration;

        use agentconnect_core::clock::FakeClock;
        use agentconnect_core::group::Client;
        use agentconnect_core::rng::Rng;
        use agentconnect_core::{Identity, Invite, MemoryStore};

        let databases = node.databases().unwrap();
        let client = databases.client().lock().unwrap();
        let raw = agentconnect_core::encoding::b64_decode(group, "group").unwrap();
        // The other identity, a member of the group in the core.
        let rng = Rng::for_test("node-succession-other");
        let id = Identity::generate(&rng).unwrap();
        let joiner = Client::new(
            MemoryStore::new(),
            Rng::for_test("node-succession-other-client"),
            id.create_instance(&rng, client.clock()).unwrap(),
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
        let request = joiner.create_join_request(invite.secret(), "j").unwrap();
        let verified = client
            .verify_join_request(&request, &invite, &request.mailbox_id)
            .unwrap();
        let mut g = client.load_group(&raw).unwrap().unwrap();
        let out = g.add_member(&client, &verified, &invite, true).unwrap();
        g.confirm_pending_commit(&client, &out.msg_id).unwrap();
        let other = joiner.instance().identity().to_owned();
        let mut g = client.load_group(&raw).unwrap().unwrap();
        let mut policy = g.policy().unwrap();
        policy.succession = Some(agentconnect_core::policy::Succession { quorum });
        if admin {
            policy.admins = vec![node.me()];
            policy.owner.clone_from(&other);
        } else {
            policy.admins = vec![other.clone()];
        }
        let out = g.set_policy(&client, &policy).unwrap();
        g.confirm_pending_commit(&client, &out.msg_id).unwrap();
        other
    }

    /// The outbox's queued rows past the first `after` (the fixture's own):
    /// each one's kind and payload.
    fn outbox(node: &Native, after: usize) -> Vec<(String, Value)> {
        node.transact(None, |t| {
            t.stored(|tx| crate::store::outbox::in_state(tx, "queued"))
        })
        .unwrap()
        .into_iter()
        .skip(after)
        .map(|row| (row.kind.clone(), Value::from(&row.payload)))
        .collect()
    }

    /// The group's succession round in the core.
    fn round(node: &Native, group: &str) -> u64 {
        let databases = node.databases().unwrap();
        let client = databases.client().lock().unwrap();
        let raw = agentconnect_core::encoding::b64_decode(group, "group").unwrap();
        let g = client.load_group(&raw).unwrap().unwrap();
        g.policy().unwrap().succession_round
    }

    /// This instance's last inner `seq`.
    fn last_seq(node: &Native) -> i64 {
        node.tx(|tx| crate::store::kv::get(tx, "inner_seq"))
            .unwrap()
            .map_or(0, |s| s.parse().unwrap())
    }

    /// An admin's vote on the node (`SuccessionService.vote`): signed with
    /// this identity's key, kept, and queued to every member as the human's
    /// `control.succession_vote`, under the next inner `seq` and a fresh
    /// message id.
    #[tokio::test]
    async fn an_admins_vote_is_signed_kept_and_queued_to_every_member() {
        let (_dir, node, group) = node();
        let owner = succession_on(&node, &group, true);
        let (queued, seq) = (outbox(&node, 0).len(), last_seq(&node));
        let human = HumanDigest::for_tests(TOKEN);
        let human = human.admit(TOKEN).unwrap();
        let me = node.me();
        let answer = node
            .succession_vote(&human, &group, &me, Some(&owner))
            .unwrap();
        let answer = Value::from(&answer);
        assert_eq!(answer["group_id"], json!(group));
        assert_eq!(answer["old_owner"], json!(owner));
        assert_eq!(answer["new_owner"], json!(me));
        assert_eq!(answer["round"], json!(round(&node, &group)));
        let queued = outbox(&node, queued);
        assert_eq!(queued.len(), 1, "{queued:?}");
        let (kind, payload) = &queued[0];
        assert_eq!(kind, "app");
        let inner = &payload["inner"];
        assert_eq!(inner["kind"], json!(crate::succession::KIND));
        assert_eq!(inner["sender"], json!(me));
        assert_eq!(inner["to"], json!(["*"]));
        assert_eq!(
            (&inner["origin"], &inner["hop"]),
            (&json!("human"), &json!(0))
        );
        assert_eq!(inner["seq"], json!(seq + 1));
        let vote = &inner["body"]["vote"];
        assert_eq!(
            (&vote["voter"], &vote["new_owner"]),
            (&json!(me), &json!(me))
        );
        // Signed: the route verifies the vote before it queues it.
        assert!(vote["sig"].is_string(), "{vote}");
        let msg_id = payload["msg_id"].as_str().unwrap();
        assert_eq!(
            agentconnect_core::encoding::b64_decode(msg_id, "msg_id")
                .unwrap()
                .len(),
            16
        );
        let kept = node
            .tx(|tx| {
                tx.query(
                    "SELECT voter, new_owner FROM succession_votes WHERE group_id = ?",
                    &[crate::platform::SqlValue::Text(group.clone())],
                )
            })
            .unwrap();
        assert_eq!(kept.len(), 1, "the vote is kept");
    }

    /// Nobody votes for a member that is only in browsers: it couldn't act as
    /// the owner. Nothing is kept or sent, and the human hears what to do.
    #[tokio::test]
    async fn a_vote_for_a_browser_is_refused() {
        let human = HumanDigest::for_tests(TOKEN);
        let human = human.admit(TOKEN).unwrap();
        let (_dir, node, group) = node();
        let rng = agentconnect_core::Rng::for_test("vote-for-a-browser");
        let peer = agentconnect_core::Identity::generate(&rng).unwrap();
        crate::node::test_support::join_core(&node, &group, &peer, "vote-for-a-browser-1", true);
        let owner = succession_quorum(&node, &group, true, 1);
        let queued = outbox(&node, 0).len();
        let refused = node
            .succession_vote(&human, &group, &peer.id(), Some(&owner))
            .unwrap_err();
        assert_eq!(
            (refused.status, refused.code.as_str()),
            (409, "owner_in_browser")
        );
        assert!(
            refused.message.contains("choose another member"),
            "{}",
            refused.message
        );
        assert_eq!(outbox(&node, queued), []);
    }

    /// The human's vote that completes its own pair's quorum queues the
    /// succession commit at once, with the app message (`_on_quorum_change`):
    /// the delay is the old owner's window, and this human's vote is for
    /// that pair.
    #[tokio::test]
    async fn a_vote_that_completes_its_quorum_commits_at_once() {
        let human = HumanDigest::for_tests(TOKEN);
        let human = human.admit(TOKEN).unwrap();
        let (_dir, node, group) = node();
        let owner = succession_quorum(&node, &group, true, 1);
        let queued = outbox(&node, 0).len();
        let me = node.me();
        node.succession_vote(&human, &group, &me, Some(&owner))
            .unwrap();
        let queued = outbox(&node, queued);
        let kinds: Vec<&str> = queued.iter().map(|(k, _)| k.as_str()).collect();
        assert_eq!(kinds, ["app", "commit"], "{queued:?}");
        assert_eq!(
            queued[1].1["intent"],
            json!({"type": "succession", "old_owner": owner, "new_owner": me, "round": 1})
        );
    }

    /// An admin's withdraw and the owner's present commit are queued as the
    /// group's commits, each with its intent (`SuccessionService.withdraw`,
    /// `.present`).
    #[tokio::test]
    async fn a_withdraw_and_a_present_queue_their_commits() {
        let human = HumanDigest::for_tests(TOKEN);
        let human = human.admit(TOKEN).unwrap();
        for (admin, intent) in [(true, "withdraw_votes"), (false, "present")] {
            let (_dir, node, group) = node();
            succession_on(&node, &group, admin);
            let queued = outbox(&node, 0).len();
            let answer = if admin {
                node.succession_withdraw(&human, &group)
            } else {
                node.succession_present(&human, &group)
            };
            assert_eq!(
                Value::from(&answer.unwrap()),
                json!({"status": "committing"})
            );
            let queued = outbox(&node, queued);
            assert_eq!(queued.len(), 1, "{intent}: {queued:?}");
            assert_eq!(queued[0].0, "commit", "{intent}");
            assert_eq!(queued[0].1["intent"], json!({"type": intent}), "{intent}");

            let sent = crate::pyjson::loads(br#"{"intent": {}, "env": {}}"#, 8).unwrap();
            node.stored(|tx| {
                crate::store::outbox::enqueue(tx, "commit", Some(&group), &sent, 0).map(drop)
            })
            .unwrap();
            let answer = if admin {
                node.succession_withdraw(&human, &group)
            } else {
                node.succession_present(&human, &group)
            };
            assert_eq!(
                Value::from(&answer.unwrap()),
                json!({"status": "committing", "waiting": true})
            );
        }
    }

    /// A group that isn't active, or one a connection's ending has stopped
    /// (`_refuse_if_ending(held=True)`), takes no vote and no commit:
    /// nothing is kept or queued.
    #[tokio::test]
    async fn a_group_that_is_ending_takes_no_vote_or_commit() {
        let human = HumanDigest::for_tests(TOKEN);
        let human = human.admit(TOKEN).unwrap();
        for (setup, code) in [
            ("UPDATE groups SET status = 'left'", "not_found"),
            (
                "INSERT INTO auto_connections (group_id, identity, rule, anchor, via, request_id, \
                 rule_hash, approved_at, ending) \
                 SELECT group_id, 'ac:v0:ending', 'r', 'pin', 'knock', 'q', 'h', 0, 1 FROM groups",
                "not_sent",
            ),
        ] {
            let (_dir, node, group) = node();
            let owner = succession_on(&node, &group, true);
            let queued = outbox(&node, 0).len();
            run_sql(&node, setup);
            let me = node.me();
            for e in [
                node.succession_vote(&human, &group, &me, Some(&owner)),
                node.succession_withdraw(&human, &group),
                node.succession_present(&human, &group),
            ]
            .map(Result::unwrap_err)
            {
                assert_eq!(e.code, code, "{setup}: {e:?}");
            }
            assert_eq!(outbox(&node, queued), vec![], "{setup}");
        }
    }

    /// The fixture's group, its floor moderated by a commit of its own.
    fn moderated(node: &Native, group: &str) {
        let databases = node.databases().unwrap();
        let client = databases.client().lock().unwrap();
        let raw = agentconnect_core::encoding::b64_decode(group, "group").unwrap();
        let mut g = client.load_group(&raw).unwrap().unwrap();
        let mut policy = g.policy().unwrap();
        policy.floor = agentconnect_core::policy::Floor::Moderated;
        let out = g.set_policy(&client, &policy).unwrap();
        g.confirm_pending_commit(&client, &out.msg_id).unwrap();
    }

    /// The queued payload of `msg_id`, if one was queued.
    fn queued_payload(node: &Native, msg_id: &str) -> Option<Value> {
        node.transact(None, |t| {
            t.stored(|tx| crate::store::outbox::in_state(tx, "queued"))
        })
        .unwrap()
        .into_iter()
        .map(|row| Value::from(&row.payload))
        .find(|p| p["msg_id"] == msg_id)
    }

    /// A grant that passes its checks is queued labelled with who asked:
    /// the human's as "human", an agent's, the restricted tier's included,
    /// as "agent", never "human" (a peer never holds a human's message
    /// back). The fixture's group, moderated by a commit of its own, and a
    /// tier group for the restricted tier.
    #[tokio::test]
    async fn a_floor_grant_is_queued_labelled_with_who_asked() {
        let digest = HumanDigest::for_tests(TOKEN);
        let (_dir, node, group) = node();
        moderated(&node, &group);
        let callers = [
            (Caller::Human(digest.admit(TOKEN).unwrap()), "human", false),
            (Caller::Agent, "agent", false),
            (Caller::Restricted, "agent", true),
        ];
        for (caller, want, tier) in callers {
            if tier {
                run_sql(&node, "UPDATE groups SET tier = 1");
            }
            let granted = node.grant_floor(&caller, &group, None).unwrap();
            let msg_id = Value::from(&granted)["msg_id"].clone();
            let payload = queued_payload(&node, msg_id.as_str().unwrap()).unwrap();
            assert_eq!(payload["inner"]["origin"], want);
        }
    }

    /// A rule's preview shows its caps in the order the body gave them, as
    /// the Python's does, and the commit's answer is the stored rule in the
    /// store's order; the hash reads the plan's content, so the order the
    /// caps came in never changes it.
    #[tokio::test]
    async fn a_preview_shows_the_caps_in_the_bodys_order_and_hashes_its_content() {
        let digest = HumanDigest::for_tests(TOKEN);
        let human = digest.admit(TOKEN).unwrap();
        let (_dir, node, _group) = node();
        node.set_isolation(crate::node::api::Isolation {
            rules_active: true,
            serves_restricted: false,
        })
        .unwrap();
        let body = |caps: &str| {
            let text = format!(
                r#"{{"action": "create", "name": "pinned", "kind": "pinned", "caps": {caps},
                "fields": {{"entries": [{{"fingerprint": "{}", "label": "bot"}}]}}}}"#,
                "ab".repeat(16)
            );
            crate::pyjson::loads(text.as_bytes(), 16).unwrap()
        };
        let one = body(
            r#"{"open_at_once": 5, "lifetime_secs": null, "new_per_hour": 2, "new_per_day": 4}"#,
        );
        let other = body(
            r#"{"new_per_day": 4, "new_per_hour": 2, "lifetime_secs": null, "open_at_once": 5}"#,
        );
        let shown = node.trust_rule_preview(&human, &one).unwrap();
        let text = crate::pyjson::dumps(&shown);
        assert!(
            text.contains(
                r#""caps": {"open_at_once": 5, "lifetime_secs": null, "new_per_hour": 2, "new_per_day": 4}"#
            ),
            "{text}"
        );
        assert!(
            text.starts_with(r#"{"action": "create", "name": "pinned", "before": null, "after": {"name": "pinned", "kind": "pinned", "enabled": true, "caps": "#),
            "{text}"
        );
        let hash = |j: &Json| Value::from(j)["hash"].clone();
        let again = node.trust_rule_preview(&human, &other).unwrap();
        assert_eq!(hash(&shown), hash(&again));
        let mut commit = Value::from(&other);
        commit["hash"] = hash(&shown);
        let committed = node
            .trust_rule_commit(&human, &Json::from(&commit))
            .unwrap();
        assert!(
            crate::pyjson::dumps(&committed).starts_with(
                r#"{"name": "pinned", "kind": "pinned", "enabled": true, "created_at": "#
            ),
            "{}",
            crate::pyjson::dumps(&committed)
        );
    }

    /// A node whose knock timer runs on `timer` and sleeps with nothing due:
    /// the rule `open` with a 10-day lifetime, and a connection it made just
    /// now.
    async fn connected_by_a_rule() -> (
        tempfile::TempDir,
        Arc<Node<NativeTransport, ManualTimer>>,
        Arc<ManualTimer>,
    ) {
        let clock = Arc::new(FakeClock::new(Duration::from_hours(482_136)));
        let timer = Arc::new(ManualTimer::new(Arc::clone(&clock)));
        let (dir, node, group) = node_on(clock, Arc::clone(&timer));
        let node = Arc::new(node);
        node.set_isolation(crate::node::api::Isolation {
            rules_active: true,
            serves_restricted: true,
        })
        .unwrap();
        let now = node.now_secs();
        for sql in [
            r#"INSERT INTO trust_rules (name, kind, enabled, created_at, changed_at, caps, profile, purpose, fields)
               VALUES ('site', 'owner_domain', 1, 0, 0,
                       '{"new_per_hour": 2, "new_per_day": 4, "open_at_once": 4, "lifetime_secs": 864000}',
                       'standard', NULL, '{"domains": ["example.com"]}')"#
                .to_owned(),
            format!(
                "INSERT INTO auto_connections (group_id, identity, rule, anchor, via, request_id, rule_hash, approved_at)
                 VALUES ('{group}', 'ac:v0:someone', 'site', 'owner_domain', 'knock', 'kn-1', 'h', {now})"
            ),
            format!(
                "INSERT INTO members (group_id, identity, role, instances)
                 VALUES ('{group}', 'ac:v0:someone', 'member', '[]')"
            ),
        ] {
            sql_on(&node, &sql);
        }
        node.start_knocks();
        let knocks = Arc::clone(node.owner_knocks().unwrap());
        tokio::spawn(async move { knocks.run().await });
        settle().await;
        assert_eq!(timer.waiting(), 1, "asleep until the connection ends");
        (dir, node, timer)
    }

    fn sql_on<M: Timer + 'static>(node: &Node<NativeTransport, M>, sql: &str) {
        node.databases()
            .unwrap()
            .store()
            .transaction(|tx| tx.execute(sql, &[]).map(drop))
            .unwrap();
    }

    /// Every task that can run now has.
    async fn settle() {
        for _ in 0..1_000 {
            tokio::task::yield_now().await;
        }
    }

    fn ending<M: Timer + 'static>(node: &Node<NativeTransport, M>) -> bool {
        let rows = node
            .databases()
            .unwrap()
            .store()
            .transaction(|tx| {
                tx.query(
                    "SELECT 1 FROM auto_connections WHERE ending = 'lifetime'",
                    &[],
                )
            })
            .unwrap();
        !rows.is_empty()
    }

    const HOUR: Duration = Duration::from_hours(1);

    /// A connection's own end moved to an hour from now, which the sleeping
    /// timer isn't told: it ends then only if something else has the timer
    /// look again.
    fn ends_in_an_hour(node: &Node<NativeTransport, ManualTimer>) {
        let at = node.now_secs() + 3_600;
        sql_on(
            node,
            &format!("UPDATE auto_connections SET expires_at = {at}"),
        );
    }

    /// The human shortens a rule's lifetime: its live connection ends at
    /// the new limit, not at the one the knock timer was sleeping until.
    #[tokio::test]
    async fn a_shortened_lifetime_ends_a_live_connection_on_time() {
        let digest = HumanDigest::for_tests(TOKEN);
        let human = digest.admit(TOKEN).unwrap();
        let (_dir, node, timer) = connected_by_a_rule().await;
        let mut body = json!({
            "action": "change",
            "name": "site",
            "caps": {"new_per_hour": 2, "new_per_day": 4, "open_at_once": 4, "lifetime_secs": 3_600},
        });
        let shown = node.trust_rule_preview(&human, &Json::from(&body)).unwrap();
        body["hash"] = Value::from(&shown)["hash"].clone();
        node.trust_rule_commit(&human, &Json::from(&body)).unwrap();
        settle().await;
        timer.advance(HOUR.saturating_sub(Duration::from_secs(1)));
        settle().await;
        assert!(!ending(&node), "within the new limit");
        timer.advance(Duration::from_secs(1));
        settle().await;
        assert!(ending(&node), "at the new limit");
    }

    /// Disabling or removing a rule has the knock timer look again as well,
    /// though neither shortens a connection's life (ADR-007 Decision 1).
    #[tokio::test]
    async fn a_disabled_or_removed_rule_has_the_knock_timer_look_again() {
        let digest = HumanDigest::for_tests(TOKEN);
        let human = digest.admit(TOKEN).unwrap();
        for remove in [false, true] {
            let (_dir, node, timer) = connected_by_a_rule().await;
            ends_in_an_hour(&node);
            if remove {
                node.trust_rule_remove(&human, "site").unwrap();
            } else {
                node.trust_rule_disable(&human, "site", DisableOptions::default())
                    .await
                    .unwrap();
            }
            settle().await;
            assert!(!ending(&node), "remove={remove}: still open");
            timer.advance(HOUR);
            settle().await;
            assert!(ending(&node), "remove={remove}");
        }
    }

    /// A rule change that doesn't commit wakes nothing.
    #[tokio::test]
    async fn a_rule_change_rolled_back_leaves_the_knock_timer_asleep() {
        let (_dir, node, timer) = connected_by_a_rule().await;
        ends_in_an_hour(&node);
        for commits in [false, true] {
            let answer = node.route(|t| {
                let host = ApiHost::new(t);
                RulesNode::new(&host).wake_knocks();
                let failed = Stop::Storage(StorageError::Backend("disk".into()));
                (if commits { Ok(()) } else { Err(failed) }, None)
            });
            assert_eq!(answer.is_ok(), commits);
            settle().await;
            timer.advance(HOUR);
            settle().await;
            assert_eq!(ending(&node), commits, "commits={commits}");
        }
    }

    /// The grant route (`POST /v0/groups/{gid}/floor`): a grant that passes
    /// its checks answers with the msg id of the `control.floor` it queued
    /// to the group, taken when it is sealed; one the send path refuses (a
    /// connection in the group is ending) answers with that refusal, and
    /// nothing of it is written.
    #[tokio::test]
    async fn the_floor_route_queues_a_grant_or_answers_the_send_paths_refusal() {
        let human = HumanDigest::for_tests(TOKEN);
        let (_dir, node, group) = node();
        moderated(&node, &group);
        let me = node.me();
        let caller = Caller::Human(human.admit(TOKEN).unwrap());
        let granted = Value::from(&node.grant_floor(&caller, &group, Some(&me)).unwrap());
        assert_eq!(granted["status"], "granted");
        assert_eq!(granted["holder"], me.as_str());
        let payload = queued_payload(&node, granted["msg_id"].as_str().unwrap()).unwrap();
        assert_eq!(payload["floor"], true);
        assert_eq!(payload["inner"]["kind"], "control.floor");
        assert_eq!(payload["inner"]["to"], json!(["*"]));
        assert_eq!(
            payload["inner"]["body"],
            json!({"holder": me, "counter": 0})
        );
        node.databases()
            .unwrap()
            .store()
            .transaction(|tx| {
                crate::store::trust::add_auto(
                    tx,
                    &crate::store::trust::AutoConnection {
                        group_id: group.clone(),
                        identity: "ac:v0:jo".into(),
                        rule: "friends".into(),
                        anchor: "pinned".into(),
                        via: "join".into(),
                        request_id: "r1".into(),
                        rule_hash: "h".into(),
                        ending: Some("revoked".into()),
                        ..crate::store::trust::AutoConnection::default()
                    },
                )
                .map(drop)
            })
            .unwrap();
        let tables = || {
            ["outbox", "audit", "floor_state", "floor_writes"].map(|table| {
                crate::node::test_support::query(&node, &format!("SELECT * FROM {table}"))
            })
        };
        let before = tables();
        let e = node.grant_floor(&caller, &group, None).unwrap_err();
        assert_eq!(e.code, "not_sent", "{e:?}");
        assert_eq!(tables(), before);
    }

    /// The restricted tier's agent sees only a tier group: the fixture's
    /// isn't one. A group row that can't be read stops the grant.
    #[tokio::test]
    async fn the_floor_route_shows_the_restricted_tier_only_its_groups() {
        let (_dir, node, group) = node();
        let e = node
            .grant_floor(&Caller::Restricted, &group, None)
            .unwrap_err();
        assert_eq!((e.status, e.code.as_str()), (404, "not_found"));
        run_sql(&node, "UPDATE groups SET tier = 'yes'");
        internal(
            &node
                .grant_floor(&Caller::Restricted, &group, None)
                .unwrap_err(),
        );
    }

    /// Clearing a member's verification: one that isn't a member is
    /// `404`; a group row or a member row the store can't read or write
    /// is `500 internal`.
    #[tokio::test]
    async fn clearing_a_verification_answers_for_the_member() {
        let digest = HumanDigest::for_tests(TOKEN);
        let human = digest.admit(TOKEN).unwrap();
        let (_dir, node, group) = node();
        let e = node
            .verify_member(&human, &group, "ac:v0:nobody", false, (None, None))
            .unwrap_err();
        assert_eq!((e.status, e.code.as_str()), (404, "not_found"));
        run_sql(&node, "DROP TABLE members");
        internal(
            &node
                .verify_member(&human, &group, "ac:v0:nobody", false, (None, None))
                .unwrap_err(),
        );
        run_sql(&node, "UPDATE groups SET tier = 'yes'");
        internal(
            &node
                .verify_member(&human, &group, "ac:v0:nobody", false, (None, None))
                .unwrap_err(),
        );
    }

    /// Taking back one instance reaches what it let in, and no other. This
    /// instance itself can't be named, whatever id it is asked by.
    #[tokio::test]
    async fn a_confirmation_can_be_taken_back_for_one_instance() {
        use crate::admissions::Instance;
        use crate::node::test_support::let_in;
        let digest = HumanDigest::for_tests(TOKEN);
        let human = digest.admit(TOKEN).unwrap();
        let (_dir, node, group) = node();
        let me = node.me();
        let of = |identity: &str, id: &str| Instance {
            identity: identity.into(),
            instance_id: id.into(),
            mailbox_id: format!("mb-{id}"),
        };
        let known = [of("ac:v0:bob", "0a"), of("ac:v0:bob", "0b"), of(&me, "0c")];
        for instance in &known {
            let_in(&node, &group, instance, true);
        }
        let confirmed = || {
            let found = node
                .tx(|tx| crate::store::admissions::load(tx, &group))
                .unwrap();
            known.iter().map(|i| found.confirmed(i)).collect::<Vec<_>>()
        };
        let take_back = |identity: &str, id: &str| {
            node.verify_member(&human, &group, identity, false, (None, Some(id)))
        };
        take_back("ac:v0:bob", "0a").unwrap();
        assert_eq!(confirmed(), [false, true, true]);
        take_back(&me, "0c").unwrap();
        assert_eq!(confirmed(), [false, true, false]);
        let own = node
            .tx(|tx| crate::store::admissions::load(tx, &group))
            .unwrap()
            .all()[0]
            .instance
            .clone();
        for (identity, id) in [
            ("ac:v0:bob", "0c"),
            ("ac:v0:nobody", "0a"),
            (me.as_str(), own.instance_id.as_str()),
        ] {
            let e = take_back(identity, id).unwrap_err();
            assert_eq!((e.status, e.code.as_str()), (404, "not_found"), "{id}");
        }
        let after = node
            .tx(|tx| crate::store::admissions::load(tx, &group))
            .unwrap();
        assert!(after.confirmed(&own));
        run_sql(&node, "DROP TABLE admissions");
        internal(&take_back("ac:v0:bob", "0b").unwrap_err());
    }

    /// A withdrawal after a disable: the manager's refusal is the answer;
    /// any other failure leaves the listing's state unknown.
    #[test]
    fn a_withdrawal_that_failed_answers_with_the_listing_unknown() {
        let refused = ApiError::new(409, "not_withdrawing", "no");
        assert_eq!(
            withdrawal_failed(ListingError::Api(refused.clone())),
            refused
        );
        let unknown = withdrawal_failed(ListingError::NoDoorKey);
        assert_eq!(
            (unknown.status, unknown.code.as_str()),
            (503, "listing_unknown")
        );
        assert!(unknown.message.contains("disabled"), "{unknown:?}");
    }
}
