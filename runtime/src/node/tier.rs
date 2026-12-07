//! A restricted tier's group's profile on the node (ADR-007 Decision 6):
//! read one way everywhere, and never loosened by the order of its rows.

use std::collections::{BTreeMap, BTreeSet};

use crate::platform::{StorageError, Tx};
use crate::pyjson::Json;
use crate::store::{self, trust};
use crate::tier;

/// A restricted tier's group's profile (`Engine.tier_limits`), the one
/// reading of it on the node (its safety policy, its budgets, the local
/// API's connection lifetimes): the values
/// of the rule that connected its stranger, else the defaults, which are
/// also what a stored value that isn't valid gives; `None` for any other
/// group.
///
/// A tier group has one stranger, so one rule connection. Should it ever
/// have several, the Python takes the first in row order; this takes the
/// most restrictive of their profiles, key by key, so the answer doesn't
/// depend on an order, and logs the anomaly (with no identity).
pub(super) fn tier_profile(
    tx: &dyn Tx,
    group_id: &str,
) -> Result<Option<BTreeMap<&'static str, i64>>, StorageError> {
    let Some(group) = store::groups::get(tx, group_id)? else {
        return Ok(None);
    };
    if !group.tier {
        return Ok(None);
    }
    let rules = tier_rules(tx, group_id)?;
    let hid = crate::log::hid_str(Some(group_id));
    let mut profile: Option<BTreeMap<&'static str, i64>> = None;
    for name in &rules {
        let rule = trust::rule(tx, name)?;
        let raw = rule.as_ref().and_then(|r| r.caps.get("restricted"));
        let raw = raw.filter(|r| matches!(r, Json::Object(_)));
        let limits = tier::restricted_limits(raw).or_else(|_| {
            tracing::warn!(group = %hid, "tier_limits_invalid");
            tier::restricted_limits(None)
        });
        let Ok(limits) = limits else { continue };
        profile = Some(match profile {
            None => limits,
            Some(mut tighter) => {
                for (key, value) in limits {
                    tighter
                        .entry(key)
                        .and_modify(|v| *v = (*v).min(value))
                        .or_insert(value);
                }
                tighter
            }
        });
    }
    if rules.len() > 1 {
        let rules = rules.len();
        tracing::warn!(group = %hid, rules, "tier_rules_several");
    }
    Ok(profile.or_else(|| tier::restricted_limits(None).ok()))
}

/// The rules whose connections are in a tier group, by name.
pub(super) fn tier_rules(tx: &dyn Tx, group_id: &str) -> Result<BTreeSet<String>, StorageError> {
    Ok(trust::autos(tx, group_id)?
        .into_values()
        .map(|c| c.rule)
        .collect())
}
