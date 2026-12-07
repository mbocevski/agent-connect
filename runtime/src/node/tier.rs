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
#[cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "the node's safety policy and the local API read it"
    )
)]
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
#[cfg_attr(
    not(test),
    expect(dead_code, reason = "the node's budgets count against it")
)]
pub(super) fn tier_rules(tx: &dyn Tx, group_id: &str) -> Result<BTreeSet<String>, StorageError> {
    Ok(trust::autos(tx, group_id)?
        .into_values()
        .map(|c| c.rule)
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::platform::{MemoryStorage, SqlValue, Storage as _};
    use crate::pyjson;

    fn rule(tx: &mut dyn Tx, name: &str, caps: &str) -> Result<(), StorageError> {
        trust::put_rule(
            tx,
            &trust::RuleRow {
                name: name.into(),
                kind: "pinned".into(),
                enabled: true,
                created_at: 0,
                changed_at: 0,
                caps: pyjson::loads(caps.as_bytes(), 8).unwrap(),
                profile: "restricted".into(),
                purpose: None,
                fields: Json::Object(Vec::new()),
            },
        )
    }

    fn connect(tx: &mut dyn Tx, rule: &str, identity: &str) -> Result<(), StorageError> {
        trust::add_auto(
            tx,
            &trust::AutoConnection {
                group_id: "g".into(),
                identity: identity.into(),
                rule: rule.into(),
                anchor: "a".into(),
                via: "knock".into(),
                request_id: format!("r-{rule}-{identity}"),
                rule_hash: "h".into(),
                ..trust::AutoConnection::default()
            },
        )
        .map(drop)
    }

    fn profile(db: &MemoryStorage) -> Option<BTreeMap<&'static str, i64>> {
        db.transaction(|tx| tier_profile(tx, "g")).unwrap()
    }

    /// A restricted tier's group's profile: none for no group or one that
    /// isn't a tier; the defaults with no rule, or with a rule whose stored
    /// value isn't valid; its rule's values; and with several rules (which
    /// a tier group never has), the most restrictive of theirs, key by key,
    /// whatever the order of their rows, the budgets counting against the
    /// first rule by name.
    #[test]
    fn a_tier_groups_profile_is_read_one_way_and_never_loosened() {
        let db = MemoryStorage::new();
        crate::store::schema::prepare(&db).unwrap();
        let defaults = tier::restricted_limits(None).unwrap();
        assert_eq!(profile(&db), None, "no group");
        db.transaction(|tx| {
            tx.execute(
                "INSERT INTO groups (group_id, name, purpose, adapter, created_at, \
                 last_own_commit_at) VALUES ('g', 'n', 'p', 'a2a', 0, 0)",
                &[],
            )
            .map(drop)
        })
        .unwrap();
        assert_eq!(profile(&db), None, "not a tier group");
        db.transaction(|tx| {
            tx.execute("UPDATE groups SET tier = ?", &[SqlValue::Integer(1)])
                .map(drop)
        })
        .unwrap();
        assert_eq!(profile(&db), Some(defaults.clone()), "no rule");
        db.transaction(|tx| {
            rule(tx, "rule-z", r#"{"restricted": {"no_such_limit": 1}}"#)?;
            connect(tx, "rule-z", "ac:v0:z")
        })
        .unwrap();
        assert_eq!(
            profile(&db),
            Some(defaults.clone()),
            "a stored value that isn't valid"
        );
        db.transaction(|tx| {
            rule(
                tx,
                "rule-b",
                r#"{"restricted": {"connection_messages_per_day": 9, "rule_messages_per_day": 5}}"#,
            )?;
            connect(tx, "rule-b", "ac:v0:a")?;
            rule(
                tx,
                "rule-a",
                r#"{"restricted": {"connection_messages_per_day": 3, "rule_messages_per_day": 50}}"#,
            )?;
            connect(tx, "rule-a", "ac:v0:b")
        })
        .unwrap();
        let mut tightest = defaults;
        tightest.insert("connection_messages_per_day", 3);
        tightest.insert("rule_messages_per_day", 5);
        assert_eq!(profile(&db), Some(tightest));
        let rules = db.transaction(|tx| tier_rules(tx, "g")).unwrap();
        assert_eq!(rules.into_iter().next().as_deref(), Some("rule-a"));
    }

    /// A rule whose stored caps aren't valid counts as the defaults, never
    /// as nothing: next to a rule allowing 900 a day it still holds the
    /// group to the default 100.
    #[test]
    fn an_invalid_rule_counts_as_the_defaults_never_as_nothing() {
        let db = MemoryStorage::new();
        crate::store::schema::prepare(&db).unwrap();
        db.transaction(|tx| {
            tx.execute(
                "INSERT INTO groups (group_id, name, purpose, adapter, created_at, \
                 last_own_commit_at, tier) VALUES ('g', 'n', 'p', 'a2a', 0, 0, 1)",
                &[],
            )?;
            rule(
                tx,
                "rule-bad",
                r#"{"restricted": {"connection_messages_per_day": "lots"}}"#,
            )?;
            connect(tx, "rule-bad", "ac:v0:a")?;
            rule(
                tx,
                "rule-loose",
                r#"{"restricted": {"connection_messages_per_day": 900}}"#,
            )?;
            connect(tx, "rule-loose", "ac:v0:b")
        })
        .unwrap();
        let profile = profile(&db).unwrap();
        assert_eq!(profile["connection_messages_per_day"], 100);
        assert_eq!(
            tier::restricted_limits(None).unwrap()["connection_messages_per_day"],
            100,
            "the default"
        );
    }
}
