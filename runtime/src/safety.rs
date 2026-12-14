//! The human's routes for a group's safety settings (`Engine.safety_settings`,
//! `Engine.update_safety`; SPEC §10): the settings in force, the group's
//! overrides, and a change to them. Only the human changes a setting: each
//! route takes a [`Human`], and nothing a peer sends reaches them.

use serde_json::{Map, Value};

use crate::errors::{ApiError, status_for};
use crate::inbound::Failure;
use crate::policy::{KNOBS, apply_changes, check_changes};
use crate::pyjson::Json;
use crate::tokens::Human;

/// What the safety routes need from the runtime.
pub trait SafetyHost {
    /// Whether the group is still active.
    ///
    /// # Errors
    ///
    /// The store's failure.
    fn group_active(&self, group_id: &str) -> Result<bool, Failure>;

    /// The settings in force for the group, every knob and `senders`
    /// (`SafetyPolicy.settings(...).as_json()`): the defaults with its
    /// overrides, a restricted tier's group's clamped to its profile.
    ///
    /// # Errors
    ///
    /// The store's failure.
    fn settings(&self, group_id: &str) -> Result<Map<String, Value>, Failure>;

    /// The group's stored overrides.
    ///
    /// # Errors
    ///
    /// The store's failure.
    fn overrides(&self, group_id: &str) -> Result<Map<String, Value>, Failure>;

    /// Keep the group's overrides (none deletes them).
    ///
    /// # Errors
    ///
    /// The store's failure.
    fn set_overrides(&self, group_id: &str, overrides: &Map<String, Value>) -> Result<(), Failure>;
}

/// Why a safety route refused, or failed.
#[derive(Debug)]
pub enum SafetyError {
    /// Refused, with the answer the human sees.
    Refused(ApiError),
    /// The store failed.
    Failed(Failure),
}

impl From<Failure> for SafetyError {
    fn from(e: Failure) -> Self {
        Self::Failed(e)
    }
}

fn refused(code: &str, message: impl Into<String>) -> SafetyError {
    SafetyError::Refused(ApiError::new(status_for(code), code, message))
}

fn active<H: SafetyHost + ?Sized>(host: &H, group_id: &str) -> Result<(), SafetyError> {
    if host.group_active(group_id)? {
        Ok(())
    } else {
        Err(refused("not_found", "no such active group"))
    }
}

/// The settings in the Python's order (`Settings.as_json`): every knob in
/// [`KNOBS`]' order, then `senders`.
fn ordered(settings: &Map<String, Value>) -> Json {
    let names = KNOBS.iter().map(|k| k.name).chain(["senders"]);
    Json::Object(
        names
            .filter_map(|name| settings.get(name).map(|v| (name.to_owned(), Json::from(v))))
            .collect(),
    )
}

/// What the routes answer, in the Python's key order.
fn shown<H: SafetyHost + ?Sized>(host: &H, group_id: &str) -> Result<Json, SafetyError> {
    let overrides = Value::Object(host.overrides(group_id)?);
    Ok(crate::json_object! {
        "group_id": group_id,
        "settings": ordered(&host.settings(group_id)?),
        "overrides": Json::from(&overrides),
    })
}

/// A group's settings in force and its overrides (`safety_settings`).
///
/// # Errors
///
/// `not_found` for a group that isn't active; the store's failure.
pub fn safety_settings<H: SafetyHost + ?Sized>(
    host: &H,
    _human: &Human<'_>,
    group_id: &str,
) -> Result<Json, SafetyError> {
    active(host, group_id)?;
    shown(host, group_id)
}

/// A group's settings in force and its overrides, for the agent
/// (`AgentApi.safety`): read only, the same answer as the human's. Its
/// caller has already checked that the agent sees the group; a change stays
/// the human's ([`update_safety`]).
///
/// # Errors
///
/// `not_found` for a group that isn't active; the store's failure.
pub fn agent_safety_settings<H: SafetyHost + ?Sized>(
    host: &H,
    group_id: &str,
) -> Result<Json, SafetyError> {
    active(host, group_id)?;
    shown(host, group_id)
}

/// The human changes a group's overrides (`update_safety`): `null` clears
/// one; with `sender`, only that sender's limits. Each value is checked;
/// the first that fails refuses the whole change, and nothing is stored.
///
/// # Errors
///
/// `not_found` for a group that isn't active, `bad_request` for a change
/// that fails its check; the store's failure.
pub fn update_safety<H: SafetyHost + ?Sized>(
    host: &H,
    _human: &Human<'_>,
    group_id: &str,
    changes: &Map<String, Value>,
    sender: Option<&str>,
) -> Result<Json, SafetyError> {
    active(host, group_id)?;
    let checked =
        check_changes(changes, sender.is_some(), true).map_err(|e| refused("bad_request", e.0))?;
    let merged = apply_changes(&host.overrides(group_id)?, &checked, sender);
    host.set_overrides(group_id, &merged)?;
    shown(host, group_id)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::inbound::Kind;

    /// A failure of the store while a safety route ran is the route's
    /// failure, whole: the same kind, group and reason.
    #[test]
    fn a_failure_of_the_store_is_the_routes_failure() {
        let failure = Failure {
            kind: Kind::Transient,
            group_id: Some("g".into()),
            reason: "StorageError".into(),
        };
        match SafetyError::from(failure.clone()) {
            SafetyError::Failed(got) => assert_eq!(got, failure),
            SafetyError::Refused(e) => panic!("refused: {e:?}"),
        }
    }
}
