//! The standing rules' routes (ADR-007), as `ApiServer` serves them from
//! `RuleService`: the human's only.

use serde_json::Value;

use crate::errors::ApiError;
use crate::introductions::{self, Asker};
use crate::listing::plan::withdrawable;
use crate::platform::{Timer, Transport};
use crate::pyjson::Json;
use crate::rules::{self, DisableOptions, connections, revoke};
use crate::store::listings;
use crate::store::trust::{self as store, RuleRow};
use crate::tokens::Human;

use super::super::Node;
use super::super::introductions::IntroHost;
use super::Caller;
use super::Stop;
use super::hosts::{ApiHost, FloorNode, RulesNode, SuccessionNode};
use crate::emit::Recording as _;
use crate::floor::register as floor;
use crate::platform::StorageError;
use crate::succession;

/// A rule as the routes show it (`Store._rule`): its columns, its caps and
/// fields as JSON.
fn rule_json(r: RuleRow) -> Json {
    Json::Object(vec![
        ("name".into(), Json::String(r.name)),
        ("kind".into(), Json::String(r.kind)),
        ("enabled".into(), Json::Bool(r.enabled)),
        ("created_at".into(), Json::Number(r.created_at.into())),
        ("changed_at".into(), Json::Number(r.changed_at.into())),
        ("caps".into(), r.caps),
        ("profile".into(), Json::String(r.profile)),
        ("purpose".into(), r.purpose.map_or(Json::Null, Json::String)),
        ("fields".into(), r.fields),
    ])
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
        let rules = self.api_tx(|tx| store::rules(tx))?;
        Ok(Json::Object(vec![(
            "rules".into(),
            Json::Array(rules.into_iter().map(rule_json).collect()),
        )]))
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
        self.api_tx(|tx| store::rule(tx, name))?
            .map(rule_json)
            .ok_or_else(|| ApiError::new(404, "not_found", "no such rule"))
    }
}

/// The listing's withdrawal after a disable (`ListingManager.withdraw`):
/// the node doesn't hold the listing manager yet.
const LISTING: &str = "listing on the node: designer";

impl<T: Transport + 'static, M: Timer + 'static> Node<T, M> {
    /// `POST /v0/trust/rules/preview` (`RuleService.preview`).
    ///
    /// # Errors
    ///
    /// The rule service's refusal, `501 not_ported`, or `500 internal`.
    pub fn trust_rule_preview(&self, human: &Human<'_>, body: &Json) -> Result<Json, ApiError> {
        self.rules_route(|r| rules::preview(r, human, &Value::from(body)))
    }

    /// `POST /v0/trust/rules` (`RuleService.commit`).
    ///
    /// # Errors
    ///
    /// The rule service's refusal, `501 not_ported`, or `500 internal`.
    pub fn trust_rule_commit(&self, human: &Human<'_>, body: &Json) -> Result<Json, ApiError> {
        self.rules_route(|r| rules::commit(r, human, &Value::from(body)))
    }

    /// `DELETE /v0/trust/rules/{name}` (`RuleService.remove`).
    ///
    /// # Errors
    ///
    /// The rule service's refusal, `501 not_ported`, or `500 internal`.
    pub fn trust_rule_remove(&self, human: &Human<'_>, name: &str) -> Result<Json, ApiError> {
        self.rules_route(|r| rules::remove(r, human, name))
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
    pub fn trust_rule_disable(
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
            (answer, host.seam())
        })?;
        let mut rule = disabled.rule;
        let Some((directory, name)) = disabled.withdraw_listing else {
            return Ok(Json::from(&rule));
        };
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
        if ours {
            tracing::warn!(port = LISTING, "api_not_ported");
            return Err(ApiError::new(
                501,
                "not_ported",
                "the rule is disabled, but its listing is still published: withdrawing a \
                 listing isn't ported to this runtime yet",
            ));
        }
        rule["withdrawal"] = Value::Null;
        Ok(Json::from(&rule))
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
        self.route(|t| {
            let host = ApiHost::new(t);
            let answer = connections::automatic(&host)
                .map(|all| {
                    let live = all
                        .into_iter()
                        .filter(
                            |c| !matches!(c.get("state"), Some(Json::String(s)) if s == "ended"),
                        )
                        .collect();
                    Json::Object(vec![("connections".into(), Json::Array(live))])
                })
                .map_err(Stop::from);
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
                .map_err(Stop::from);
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
            let answer =
                revoke::revoke_introduced(human, &host, introducer, expect).map_err(Stop::from);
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
            let host = IntroHost::new(t);
            let answer = introductions::introduce(&host, asker, group_id, identity, confirm_stale)
                .map_err(Stop::from);
            (answer, host.seam())
        })
    }

    /// A rule route's body, over the route's transaction lent whole.
    fn rules_route(
        &self,
        f: impl FnOnce(&mut RulesNode<'_, '_, '_, T, M>) -> Result<Value, rules::Error>,
    ) -> Result<Json, ApiError> {
        self.route(|t| {
            let host = ApiHost::new(t);
            let answer = {
                let mut r = RulesNode::new(&host);
                f(&mut r).map(|v| Json::from(&v)).map_err(Stop::from)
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
    /// `not_found`, `not_moderated` or `not_permitted`, `501 not_ported`
    /// once the grant passes them (the send path), or `500 internal`.
    pub fn grant_floor(
        &self,
        caller: &Caller<'_>,
        group_id: &str,
        holder: Option<&str>,
    ) -> Result<Json, ApiError> {
        self.route(|t| {
            let host = ApiHost::new(t);
            let shown = match caller {
                Caller::Human(_) => Ok(true),
                Caller::Agent => t.hidden_from_agent(Some(group_id)).map(|h| !h),
                Caller::Restricted => t.visible_to_restricted(group_id),
            };
            let answer = match shown {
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
                    let mut f = FloorNode::new(&host);
                    floor::grant(&mut f, group_id, holder, origin).map_err(Stop::from)
                }
            };
            (answer, host.seam())
        })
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
    /// The service's refusal, `501 not_ported`, or `500 internal`.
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
    /// The service's refusal, `501 not_ported`, or `500 internal`.
    pub fn succession_withdraw(&self, human: &Human<'_>, group_id: &str) -> Result<Json, ApiError> {
        self.succession_route(|h| succession::withdraw(human, h, group_id).map(status))
    }

    /// `POST /v0/groups/{gid}/succession/present`
    /// (`SuccessionService.present`): `{status}`.
    ///
    /// # Errors
    ///
    /// The service's refusal, `501 not_ported`, or `500 internal`.
    pub fn succession_present(&self, human: &Human<'_>, group_id: &str) -> Result<Json, ApiError> {
        self.succession_route(|h| succession::present(human, h, group_id).map(status))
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
