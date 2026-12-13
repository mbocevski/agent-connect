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
//! - The held queue holds every message `require_approval` asks it to
//!   (`hold_for_approval`), never declines one: declining is the answer
//!   for a task the human approved, which delivers it, and the task
//!   decisions are the holds' port's. Holding then waits for that port
//!   (`Effects::hold`), so the message rolls back and waits.
//! - A tier's daily budgets are taken, and given back, in the caller's
//!   transaction ([`budget::tier_budget`], [`budget::tier_refund`]).

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::sync::Arc;

use serde_json::Value;

use super::events::{flags, hidden, restricted};
use super::tier::{tier_profile, tier_rules};
use crate::budget::{self, BudgetHost, RefundHost};
use crate::config::Config;
use crate::emit::{self, Recording};
use crate::inbound::Failure;
use crate::limits::MAX_PAYLOAD_DEPTH;
use crate::platform::{Clock, StorageError, Tx};
use crate::policy::{Decision, Settings};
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
/// audit rows to keep, and the transcript's bytes in all.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Kept {
    /// The audit log's limits (`audit_add`'s `keep`, `keep_group`,
    /// `keep_sender`).
    pub(super) audit: AuditKeep,
    /// Every group's transcript bytes together (`transcript_max_bytes`).
    pub(super) transcript_bytes: i64,
}

impl Kept {
    pub(super) fn of(config: &Config) -> Self {
        Self {
            audit: AuditKeep {
                total: Some(MAX_AUDIT_ROWS),
                group: policy_limit(config, "audit_max_rows_per_group"),
                sender: policy_limit(config, "audit_max_rows_per_sender"),
            },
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
    Safety::new(
        Settings::default().merged(&knobs),
        clock,
        Box::new(|tx, group_id| store::policy::safety_overrides(tx, group_id).map_err(stopped)),
        Box::new(tier_limits),
        Box::new(|_, _| Some(Decision::hold("require_approval"))),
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
