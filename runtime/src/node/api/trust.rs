//! The standing rules' routes (ADR-007), as `ApiServer` serves them from
//! `RuleService`: the human's only.

use crate::errors::ApiError;
use crate::platform::{Timer, Transport};
use crate::pyjson::Json;
use crate::store::trust::{self as store, RuleRow};
use crate::tokens::Human;

use super::super::Node;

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
    pub fn trust_rule(&self, _human: &Human<'_>, name: &str) -> Result<Json, ApiError> {
        self.api_tx(|tx| store::rule(tx, name))?
            .map(rule_json)
            .ok_or_else(|| ApiError::new(404, "not_found", "no such rule"))
    }
}
