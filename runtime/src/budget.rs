//! The restricted tier's daily budgets (ADR-007 Decision 6,
//! `Engine._tier_budget`): what each message takes from them, and the
//! notice to the human once one is used up.
//!
//! A tier group's received message takes from its connection's messages
//! (or task updates) and from its rule's messages and bytes; what this
//! instance sends takes from the endpoint's sends. The budgets are the
//! store's ([`crate::store::budgets`]), so a restart doesn't reset one, and
//! a day is a UTC day: one last used on another day starts again.

use std::collections::BTreeMap;

use serde_json::Value;

use crate::limits::TASK_UPDATE_KINDS;
use crate::policy::Budgeted;
use crate::send::Stop;
use crate::store::budgets::Item;

/// Seconds in a day (`DAY_SECS`).
pub const DAY_SECS: i64 = 86_400;

/// What [`tier_budget`] asks of the rest of the runtime.
pub trait BudgetHost {
    /// The clock, in unix seconds.
    fn now(&self) -> i64;

    /// A restricted tier's group's profile (`Engine.tier_limits`), or
    /// `None` for any other group.
    ///
    /// # Errors
    ///
    /// The store's.
    fn tier_limits(&self, group_id: &str) -> Result<Option<BTreeMap<&'static str, i64>>, Stop>;

    /// The rule a tier group's budgets count against (`_tier_rule`):
    /// `rule/{id}` of the rule that connected its stranger, else
    /// `group/{group}`.
    ///
    /// # Errors
    ///
    /// The store's.
    fn tier_rule(&self, group_id: &str) -> Result<String, Stop>;

    /// Take `items` on `day`, all or none ([`crate::store::budgets::take`]).
    ///
    /// # Errors
    ///
    /// The store's.
    fn take(&self, items: &[Item], day: i64) -> Result<bool, Stop>;

    /// The store's value at `key`, if any.
    ///
    /// # Errors
    ///
    /// The store's.
    fn kv_get(&self, key: &str) -> Result<Option<String>, Stop>;

    /// Set the store's value at `key`.
    ///
    /// # Errors
    ///
    /// The store's.
    fn kv_set(&self, key: &str, value: &str) -> Result<(), Stop>;

    /// Record the human's `tier_budget_exhausted` event with `cause` and
    /// `data`, and tell it once recorded (`_record`, `_notify_soon`).
    ///
    /// # Errors
    ///
    /// The store's.
    fn exhausted(&self, group_id: &str, cause: &str, data: &Value) -> Result<(), Stop>;
}

fn limit(limits: &BTreeMap<&'static str, i64>, name: &str) -> i64 {
    // Every profile has every limit (`restricted_limits`).
    limits.get(name).copied().unwrap_or_default()
}

/// The budgets `m` takes from in a tier group with `limits`, counted
/// against `rule` (`_tier_budget`'s items).
#[must_use]
pub fn items(m: Budgeted<'_>, limits: &BTreeMap<&'static str, i64>, rule: &str) -> Vec<Item> {
    let item = |key: String, amount: i64, name: &str| Item {
        key,
        amount,
        limit: limit(limits, name),
    };
    match m {
        Budgeted::Out(m) => vec![item(
            format!("sends/{}", m.group_id),
            1,
            "endpoint_sends_per_day",
        )],
        Budgeted::In(m) => {
            let size = i64::try_from(m.size).unwrap_or(i64::MAX);
            let kind = m.inner.get("kind").and_then(Value::as_str);
            if kind.is_some_and(|k| TASK_UPDATE_KINDS.contains(&k)) {
                vec![
                    item(
                        format!("tasks/{}/{}", m.group_id, m.sender),
                        1,
                        "connection_task_updates_per_day",
                    ),
                    item(format!("{rule}/bytes"), size, "rule_bytes_per_day"),
                ]
            } else {
                vec![
                    item(
                        format!("messages/{}/{}", m.group_id, m.sender),
                        1,
                        "connection_messages_per_day",
                    ),
                    item(format!("{rule}/messages"), 1, "rule_messages_per_day"),
                    item(format!("{rule}/bytes"), size, "rule_bytes_per_day"),
                ]
            }
        }
    }
}

/// Whether a restricted tier's group's daily budgets take `m`, taking from
/// them if so (`Engine._tier_budget`). Any other group's message passes.
/// Used up: the human hears `tier_budget_exhausted` once per rule and day.
///
/// # Errors
///
/// The store's.
pub fn tier_budget<H: BudgetHost + ?Sized>(host: &H, m: Budgeted<'_>) -> Result<bool, Stop> {
    let group_id = m.group_id();
    let Some(limits) = host.tier_limits(group_id)? else {
        return Ok(true);
    };
    let rule = host.tier_rule(group_id)?;
    let day = host.now().div_euclid(DAY_SECS);
    if host.take(&items(m, &limits, &rule), day)? {
        return Ok(true);
    }
    let told = format!("tier/exhausted/{rule}");
    if host.kv_get(&told)?.as_deref() != Some(day.to_string().as_str()) {
        host.kv_set(&told, &day.to_string())?;
        let name = rule
            .strip_prefix("rule/")
            .map_or(Value::Null, |n| Value::String(n.to_owned()));
        let data = Value::Object([("rule".to_owned(), name)].into_iter().collect());
        host.exhausted(group_id, &format!("{told}/{day}"), &data)?;
    }
    Ok(false)
}
