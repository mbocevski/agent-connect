//! The daemon's one safety policy on the node (`SafetyPolicy`; SPEC §10):
//! built once when the node opens, from the configured defaults and the
//! store's readers, each over the caller's transaction, so what it reads
//! and writes (a tier budget taken or given back, the human's
//! `tier_budget_exhausted`) commits or rolls back with the message it
//! decides on. Also what the policy keeps besides: the audit log's limits
//! and the violation counters.
//!
//! - A group's overrides are the store's.
//! - A restricted tier's group's profile is [`tier_profile`]'s. One that
//!   can't be read clamps the settings to the restricted defaults, never
//!   "not a tier" (an error gives the strict answer); the budgets' reader
//!   stops instead, so the message waits.
//! - The held queue is the Python's (`hold_for_approval`,
//!   [`crate::held::hold_for_approval`]) on the caller's transaction: it
//!   declines a message (delivers it) only for a peer's task the human
//!   approved, within its window. A store failure there holds the message
//!   and stops the caller.
//! - A tier's daily budgets are taken, and given back, in the caller's
//!   transaction ([`budget::tier_budget`], [`budget::tier_refund`]).

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::sync::Arc;

use serde_json::Value;

use super::events::{flags, hidden, restricted};
use super::tier::{tier_profile, tier_rules};
use crate::budget::{self, BudgetHost, RefundHost};
use crate::config::{
    Config, DEFAULT_AUDIT_GROUP_ROWS, DEFAULT_AUDIT_RETENTION_DAYS, DEFAULT_AUDIT_SENDER_ROWS,
};
use crate::emit::{self, Recording};
use crate::inbound::Failure;
use crate::limits::MAX_PAYLOAD_DEPTH;
use crate::platform::{Clock, StorageError, Tx};
use crate::policy::Settings;
use crate::pyjson::{self, Json};
use crate::send::{Safety, Stop};
use crate::store::budgets::{self, Item};
use crate::store::policy::AuditKeep;
use crate::store::{self};
use crate::tier;
use crate::violations::MAX_AUDIT_ROWS;

/// A store failure, as the policy's readers report it.
#[allow(clippy::needless_pass_by_value)] // a `map_err` callback
fn stopped(e: StorageError) -> Stop {
    Stop::Error(e.to_string())
}

/// A `[policy]` integer of the config (`policy_<key>`); every one the
/// node reads has its default there.
fn policy_limit(config: &Config, key: &str) -> Option<i64> {
    config
        .policy_limits
        .iter()
        .find(|(k, _)| *k == key)
        .map(|(_, v)| *v)
}

/// What the policy keeps of the config besides its defaults: how many
/// audit rows to keep and for how long, and the transcript's bytes in all.
/// The one place the node reads these limits. A key the config lacks is
/// its default, never no limit: the config fills every one in, but an
/// `AuditKeep` of `None` would keep every row.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Kept {
    /// The audit log's limits (`audit_add`'s `keep`, `keep_group`,
    /// `keep_sender`).
    pub(super) audit: AuditKeep,
    /// How many days the audit log keeps a row (`audit_retention_days`).
    pub(super) audit_retention_days: i64,
    /// Every group's transcript bytes together (`transcript_max_bytes`).
    pub(super) transcript_bytes: i64,
}

impl Kept {
    pub(super) fn of(config: &Config) -> Self {
        Self {
            audit: AuditKeep {
                total: Some(MAX_AUDIT_ROWS),
                group: Some(
                    policy_limit(config, "audit_max_rows_per_group")
                        .unwrap_or(DEFAULT_AUDIT_GROUP_ROWS),
                ),
                sender: Some(
                    policy_limit(config, "audit_max_rows_per_sender")
                        .unwrap_or(DEFAULT_AUDIT_SENDER_ROWS),
                ),
            },
            audit_retention_days: policy_limit(config, "audit_retention_days")
                .unwrap_or(DEFAULT_AUDIT_RETENTION_DAYS),
            transcript_bytes: policy_limit(config, "transcript_max_bytes").unwrap_or(0),
        }
    }
}

/// The daemon's safety policy (`SafetyPolicy`), over `clock`.
pub(super) fn safety(config: &Config, clock: Arc<dyn Clock>) -> Safety {
    let knobs: serde_json::Map<String, Value> = config
        .policy_knobs
        .iter()
        .map(|(k, v)| ((*k).to_owned(), v.clone()))
        .collect();
    let (take_clock, refund_clock) = (Arc::clone(&clock), Arc::clone(&clock));
    let hold_clock = Arc::clone(&clock);
    Safety::new(
        Settings::default().merged(&knobs),
        clock,
        Box::new(|tx, group_id| store::policy::safety_overrides(tx, group_id).map_err(stopped)),
        Box::new(tier_limits),
        Box::new(move |tx, r| {
            let now = i64::try_from(hold_clock.unix_millis() / 1000).unwrap_or(i64::MAX);
            crate::held::hold_for_approval(tx, now, r).map_err(stopped)
        }),
        Box::new(move |tx, m| budget::tier_budget(&TxBudget::new(tx, take_clock.as_ref()), m)),
        Box::new(move |tx, m| budget::tier_refund(&TxBudget::new(tx, refund_clock.as_ref()), m)),
    )
}

/// A restricted tier's group's profile for its settings: one that can't be
/// read is the restricted defaults, never "not a tier".
fn tier_limits(tx: &dyn Tx, group_id: &str) -> Option<BTreeMap<&'static str, i64>> {
    tier_profile(tx, group_id).unwrap_or_else(|_| {
        let group = crate::log::hid_str(Some(group_id));
        tracing::warn!(group = %group, "tier_limits_unread");
        tier::restricted_limits(None).ok()
    })
}

/// A tier's budgets over the caller's transaction.
struct TxBudget<'t> {
    tx: RefCell<&'t mut dyn Tx>,
    now: i64,
}

impl<'t> TxBudget<'t> {
    fn new(tx: &'t mut dyn Tx, clock: &dyn Clock) -> Self {
        Self {
            tx: RefCell::new(tx),
            now: i64::try_from(clock.unix_millis() / 1000).unwrap_or(i64::MAX),
        }
    }

    fn stored<R>(&self, f: impl FnOnce(&mut dyn Tx) -> Result<R, StorageError>) -> Result<R, Stop> {
        let mut tx = self.tx.borrow_mut();
        f(&mut **tx).map_err(stopped)
    }

    fn recorded<R>(
        &self,
        f: impl FnOnce(&mut dyn Tx) -> Result<R, StorageError>,
    ) -> Result<R, Failure> {
        let mut tx = self.tx.borrow_mut();
        f(&mut **tx).map_err(|e| Failure::of_storage(&e))
    }
}

impl BudgetHost for TxBudget<'_> {
    fn now(&self) -> i64 {
        self.now
    }

    /// The profile, or a stop: a budget is never taken against a profile
    /// that wasn't read.
    fn tier_limits(&self, group_id: &str) -> Result<Option<BTreeMap<&'static str, i64>>, Stop> {
        self.stored(|tx| tier_profile(tx, group_id))
    }

    /// The rule a tier group's budgets count against (`_tier_rule`): its
    /// stranger's; with several (see [`tier_profile`]), the first by name.
    fn tier_rule(&self, group_id: &str) -> Result<String, Stop> {
        let first = self
            .stored(|tx| tier_rules(tx, group_id))?
            .into_iter()
            .next();
        Ok(first.map_or_else(
            || format!("group/{group_id}"),
            |rule| format!("rule/{rule}"),
        ))
    }

    fn take(&self, items: &[Item], day: i64) -> Result<bool, Stop> {
        self.stored(|tx| budgets::take(tx, items, day))
    }

    fn kv_get(&self, key: &str) -> Result<Option<String>, Stop> {
        self.stored(|tx| store::kv::get(tx, key))
    }

    fn kv_set(&self, key: &str, value: &str) -> Result<(), Stop> {
        self.stored(|tx| store::kv::set(tx, key, value))
    }

    /// Recorded in the caller's transaction, for the human alone: it is
    /// read from the events table once that commits.
    fn exhausted(&self, group_id: &str, cause: &str, data: &Value) -> Result<(), Stop> {
        let data = pyjson::loads(data.to_string().as_bytes(), MAX_PAYLOAD_DEPTH)
            .map_err(|_| Stop::Error("tier_budget_exhausted data".into()))?;
        // A cause is given, so the id never draws on this randomness.
        let unused = agentconnect_core::rng::Rng::from_u64(0);
        emit::emit(
            self,
            Some(group_id),
            "tier_budget_exhausted",
            Some(cause),
            &data,
            &mut emit::Causes::default(),
            &unused,
            None,
        )
        .map_err(|f| Stop::Error(f.reason))
    }
}

impl RefundHost for TxBudget<'_> {
    fn give_back(&self, items: &[Item], day: i64) -> Result<(), Stop> {
        self.stored(|tx| budgets::give_back(tx, items, day))
    }
}

impl Recording for TxBudget<'_> {
    fn now(&self) -> i64 {
        self.now
    }

    fn hidden_from_agent(&self, group_id: Option<&str>) -> Result<bool, Failure> {
        let Some(group_id) = group_id else {
            return Ok(false);
        };
        Ok(hidden(self.recorded(|tx| flags(tx, group_id))?))
    }

    fn visible_to_restricted(&self, group_id: &str) -> Result<bool, Failure> {
        Ok(restricted(self.recorded(|tx| flags(tx, group_id))?))
    }

    fn add_event(
        &self,
        group_id: Option<&str>,
        kind: &str,
        data: &Json,
        now: i64,
        event_id: &str,
        agent: bool,
        restricted: bool,
    ) -> Result<bool, Failure> {
        self.recorded(|tx| {
            store::events::add(tx, group_id, kind, data, now, event_id, agent, restricted)
        })
    }

    fn event_notified(&self, event_id: &str) -> Result<bool, Failure> {
        self.recorded(|tx| store::events::notified(tx, event_id))
    }

    fn agent_visible(&self, event_id: &str) -> Result<bool, Failure> {
        self.recorded(|tx| store::events::agent_visible(tx, event_id))
    }

    fn mark_notified(&self, event_id: &str) -> Result<(), Failure> {
        self.recorded(|tx| store::events::mark_notified(tx, event_id))
    }

    /// A human's event never wakes the events worker.
    fn wake_events(&self) {}

    fn pulse(&self) {}
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;
    use crate::node::test_support::{Native, node};
    use crate::platform::{FakeClock, Storage as _};
    use crate::policy::{Budgeted, Inbound};
    use crate::store::trust;

    fn store<R>(node: &Native, f: impl FnOnce(&mut dyn Tx) -> Result<R, StorageError>) -> R {
        node.databases().unwrap().store().transaction(f).unwrap()
    }

    fn inbound(group: &str) -> Inbound {
        let serde_json::Value::Object(inner) = json!({"v": 0, "kind": "a2a.message"}) else {
            unreachable!()
        };
        Inbound {
            group_id: group.into(),
            sender: "ac:v0:peer".into(),
            instance: "00".into(),
            inner,
            size: 10,
            owner: None,
            hop: 0,
            max_turns: 20,
            addressed: true,
            replayed: false,
            name_card: false,
            card_changed: false,
            card_held: false,
            card_problem: String::new(),
            requested: false,
            progress: false,
            trigger: false,
            admitted: false,
        }
    }

    fn clock() -> FakeClock {
        FakeClock::new(std::time::Duration::from_hours(482_136))
    }

    /// A tier group's profile that can't be read: its settings are clamped
    /// to the restricted defaults, never "not a tier", and its budgets'
    /// reader stops, so no budget is taken against a profile not read.
    #[tokio::test]
    async fn an_unread_tier_profile_clamps_the_settings_and_stops_the_budgets() {
        let (_dir, node, group) = node();
        store(&node, |tx| {
            tx.execute("UPDATE groups SET tier = 1", &[]).map(drop)
        });
        let loose = store(&node, |tx| {
            Ok(node
                .safety
                .settings(tx, &group)
                .map_err(|_| StorageError::Backend("s".into())))
        })
        .unwrap();
        store(&node, |tx| {
            tx.execute("DROP TABLE auto_connections", &[]).map(drop)
        });
        let unread = store(&node, |tx| {
            Ok(node
                .safety
                .settings(tx, &group)
                .map_err(|_| StorageError::Backend("s".into())))
        })
        .unwrap();
        assert_eq!(
            unread, loose,
            "the restricted defaults, as for a tier group with no rule"
        );
        let m = inbound(&group);
        let stopped = store(&node, |tx| {
            Ok(budget::tier_budget(
                &TxBudget::new(tx, &clock()),
                Budgeted::In(&m),
            ))
        });
        assert!(stopped.is_err());
    }

    /// The budgets count against the rule that connected the stranger, and
    /// a slot taken is given back.
    #[tokio::test]
    async fn a_tier_budget_counts_against_its_rule_and_a_slot_is_given_back() {
        let (_dir, node, group) = node();
        store(&node, |tx| {
            tx.execute("UPDATE groups SET tier = 1", &[])?;
            trust::add_auto(
                tx,
                &trust::AutoConnection {
                    group_id: group.clone(),
                    identity: "ac:v0:peer".into(),
                    rule: "rule-a".into(),
                    anchor: "a".into(),
                    via: "knock".into(),
                    request_id: "r-1".into(),
                    rule_hash: "h".into(),
                    ..trust::AutoConnection::default()
                },
            )
            .map(drop)
        });
        let m = inbound(&group);
        let used = |node: &Native| {
            store(node, |tx| {
                tx.query("SELECT key, used FROM tier_budgets ORDER BY key", &[])
            })
        };
        store(&node, |tx| {
            let budget = TxBudget::new(tx, &clock());
            assert_eq!(budget.tier_rule(&group).unwrap(), "rule/rule-a");
            assert!(budget::tier_budget(&budget, Budgeted::In(&m)).unwrap());
            Ok(())
        });
        assert!(
            used(&node)
                .iter()
                .any(|r| r[0] == crate::platform::SqlValue::Text("rule/rule-a/messages".into()))
        );
        store(&node, |tx| {
            budget::tier_refund(&TxBudget::new(tx, &clock()), Budgeted::In(&m))
                .map_err(|_| StorageError::Backend("refund".into()))
        });
        assert!(
            used(&node)
                .iter()
                .all(|r| r[1] == crate::platform::SqlValue::Integer(0)),
            "{:?}",
            used(&node)
        );
    }

    /// The human's events the budgets raise are recorded through the
    /// caller's transaction, and wake nobody.
    #[tokio::test]
    async fn the_budgets_events_are_recorded_through_the_callers_transaction() {
        let (_dir, node, group) = node();
        store(&node, |tx| {
            let budget = TxBudget::new(tx, &clock());
            assert!(!budget.hidden_from_agent(None).unwrap());
            assert!(
                !budget.hidden_from_agent(Some(&group)).unwrap(),
                "a group the human hid nothing of"
            );
            assert!(!budget.visible_to_restricted(&group).unwrap());
            budget
                .exhausted(&group, "cause-1", &json!({"rule": "r"}))
                .unwrap();
            let id = budget.recorded(|tx| {
                tx.query(
                    "SELECT event_id FROM events WHERE type = 'tier_budget_exhausted'",
                    &[],
                )
            });
            let crate::platform::SqlValue::Text(id) = &id.unwrap()[0][0] else {
                panic!("no event")
            };
            assert!(!budget.agent_visible(id).unwrap());
            budget.mark_notified(id).unwrap();
            assert!(budget.event_notified(id).unwrap());
            budget.wake_events();
            budget.pulse();
            Ok(())
        });
    }

    /// What the policy keeps comes from the config's `[policy]`; a key it
    /// lacks is the config's default, never no limit (an `AuditKeep` of
    /// `None` keeps every row): the node fails closed even if the config
    /// stops filling one in.
    #[test]
    fn what_the_policy_keeps_falls_back_to_the_defaults_never_to_no_limit() {
        let mut config = Config::from_tables(
            &serde_json::Map::new(),
            false,
            std::path::Path::new("/c/config.toml"),
            &std::collections::BTreeMap::new(),
        )
        .unwrap();
        let read = Kept::of(&config);
        config.policy_limits.clear();
        let missing = Kept::of(&config);
        assert_eq!(
            (missing.audit, missing.audit_retention_days),
            (read.audit, read.audit_retention_days),
            "the config fills in its defaults"
        );
        // The transcript's total falls back to keeping nothing.
        assert_eq!(missing.transcript_bytes, 0);
        assert_eq!(missing.audit.group, Some(20_000));
        assert_eq!(missing.audit.sender, Some(2000));
        assert_eq!(missing.audit_retention_days, 30);
        config.policy_limits = vec![
            ("audit_max_rows_per_group", 1000),
            ("audit_max_rows_per_sender", 100),
            ("audit_retention_days", 7),
            ("transcript_max_bytes", 4096),
        ];
        let set = Kept::of(&config);
        assert_eq!(
            (set.audit.group, set.audit.sender, set.audit_retention_days),
            (Some(1000), Some(100), 7)
        );
        assert_eq!(set.transcript_bytes, 4096);
    }
}
