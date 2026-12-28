//! The identities a human names in a rule, a limit or a revoke: that each can
//! be one, and what the answer says of one that nobody here has.
//!
//! A name counts as an identity if it is a whole one
//! ([`crate::trust::require_identity`]) or if somebody here goes by it.

use std::collections::BTreeSet;

use serde_json::Value;

use crate::platform::{SqlValue, StorageError, Tx};
use crate::pyjson::Json;
use crate::trust::{identity_fingerprint, identity_shaped, require_identity};

use super::Stop;

/// The answer's key for the names that no limit or rule can match.
const NO_EFFECT: &str = "no_effect";
/// The answer's key for the names just set that nobody here has.
const UNKNOWN: &str = "unknown_here";

/// The members of `group_id`.
///
/// # Errors
///
/// [`StorageError::Backend`].
pub(super) fn members(tx: &dyn Tx, group_id: &str) -> Result<BTreeSet<String>, StorageError> {
    identities(
        tx,
        "SELECT identity FROM members WHERE group_id = ?",
        &[SqlValue::Text(group_id.to_owned())],
    )
}

/// Everyone this runtime has met: the members of its groups, and who asked to
/// be let into one.
///
/// # Errors
///
/// [`StorageError::Backend`].
pub(super) fn met(tx: &dyn Tx) -> Result<BTreeSet<String>, StorageError> {
    identities(
        tx,
        "SELECT identity FROM members UNION SELECT identity FROM knock_requests \
         UNION SELECT identity FROM approvals",
        &[],
    )
}

fn identities(
    tx: &dyn Tx,
    sql: &str,
    params: &[SqlValue],
) -> Result<BTreeSet<String>, StorageError> {
    let rows = tx.query(sql, params)?;
    Ok(rows
        .into_iter()
        .filter_map(|row| match row.into_iter().next() {
            Some(SqlValue::Text(identity)) => Some(identity),
            _ => None,
        })
        .collect())
}

/// Whether `name` can match anybody.
fn matches(name: &str, known: &BTreeSet<String>) -> bool {
    known.contains(name) || require_identity(name, "").is_ok()
}

/// Refuse the first of `names` that can't match anybody: `field` says what it
/// was given as, or else the refusal shows it.
///
/// # Errors
///
/// `400 bad_request`.
pub(super) fn check<'a>(
    names: impl IntoIterator<Item = &'a str>,
    known: &BTreeSet<String>,
    field: Option<&str>,
) -> Result<(), Stop> {
    for name in names {
        if !known.contains(name) {
            require_identity(name, field.unwrap_or(name)).map_err(Stop::Refused)?;
        }
    }
    Ok(())
}

/// Adds to `answer` which of `names` match nobody, if any do: an earlier
/// version stored them.
pub(super) fn say_no_effect<'a>(
    answer: &mut Json,
    names: impl IntoIterator<Item = &'a str>,
    known: &BTreeSet<String>,
) {
    say(
        answer,
        NO_EFFECT,
        names.into_iter().filter(|n| !matches(n, known)),
    );
}

/// Adds to `answer` which of `names` nobody of `known` has, if any: a pin's
/// fingerprint as well.
pub(super) fn say_unknown<'a>(
    answer: &mut Json,
    names: impl IntoIterator<Item = &'a str>,
    known: &BTreeSet<String>,
) {
    let fingerprints: BTreeSet<String> = known
        .iter()
        .filter_map(|identity| identity_fingerprint(identity).ok())
        .collect();
    say(
        answer,
        UNKNOWN,
        names
            .into_iter()
            .filter(|n| !known.contains(*n) && !fingerprints.contains(*n)),
    );
}

fn say<'a>(answer: &mut Json, key: &str, names: impl Iterator<Item = &'a str>) {
    let names: Vec<Json> = names.map(|n| Json::String(n.to_owned())).collect();
    if let Json::Object(answer) = answer
        && !names.is_empty()
    {
        answer.push((key.to_owned(), Json::Array(names)));
    }
}

/// Whom a rule's `fields` name: its pins (identities and fingerprints) or its
/// introducers.
pub(super) fn of_rule(fields: &Value) -> Vec<&str> {
    let list = |key: &str| fields[key].as_array().into_iter().flatten();
    list("entries")
        .filter_map(|pin| pin["identity"].as_str().or(pin["fingerprint"].as_str()))
        .chain(list("from").filter_map(Value::as_str))
        .collect()
}

/// Adds to a rule, as the routes answer it, which of its identities match
/// nobody.
///
/// # Errors
///
/// [`StorageError::Backend`].
pub(super) fn mark_rule(tx: &dyn Tx, rule: &mut Json) -> Result<(), StorageError> {
    let fields = rule.get("fields").map_or(Value::Null, Value::from);
    let names = identities_in(&fields);
    if names.iter().any(|n| require_identity(n, "").is_err()) {
        say_no_effect(rule, names, &met(tx)?);
    }
    Ok(())
}

/// [`of_rule`] without the fingerprints.
fn identities_in(fields: &Value) -> Vec<&str> {
    let mut names = of_rule(fields);
    names.retain(|n| identity_shaped(n));
    names
}

/// Checks whom the change to a rule names (`before` and `after` are its
/// fields) and says in `answer` who of them nobody here has. What the rule
/// named before isn't checked again, so that one bad entry an earlier version
/// stored doesn't stop every later change.
///
/// # Errors
///
/// `400 bad_request`, or the store's.
pub(super) fn check_rule(
    tx: &dyn Tx,
    before: &Value,
    after: &Value,
    answer: &mut Json,
) -> Result<(), Stop> {
    let had = of_rule(before);
    let mut new = of_rule(after);
    new.retain(|n| !had.contains(n));
    if new.is_empty() {
        return Ok(());
    }
    let known = met(tx).map_err(Stop::Storage)?;
    check(
        new.iter().copied().filter(|n| identity_shaped(n)),
        &known,
        None,
    )?;
    say_unknown(answer, new, &known);
    Ok(())
}
