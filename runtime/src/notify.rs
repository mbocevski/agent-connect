//! Telling the adapters about recorded events, as the Python runtime does
//! (`Engine._start_event_workers`, `Engine._notify_group`; ADR-004, SPEC
//! §10.2): which (group, adapter) gets a worker, and what a worker hands
//! over, in which order, and records.
//!
//! - **A worker per group and adapter** with events it hasn't accepted, so
//!   an adapter that is slow or never returns holds up only its own events
//!   in that group. A group whose listed adapters all are missing waits for
//!   them.
//! - **Settled when the list changes.** When a group's adapter list
//!   changes, its events every adapter it now goes to has are marked
//!   notified; only then, not on every wake.
//! - **In order, per adapter.** A worker reads the group's events its
//!   adapter hasn't accepted, oldest first. A human-only event among them is
//!   marked notified and never handed over (SPEC §10.2). An event the
//!   adapter accepted is recorded for it, and notified once every adapter
//!   of the group has it. An adapter that raises is tried again after a
//!   backoff; one taken out of the group ends its worker.
//!
//! The store and the engine's answers are the [`Notifying`] trait; this is
//! their order. Running the workers is the runner's.

use std::collections::HashMap;
use std::time::Duration;

use agentconnect_core::clock::Clock;

use crate::backoff::Backoff;
use crate::delivery::Handlers;
use crate::emit::{Event, human_only};
use crate::inbound::{BoxFuture, Failure};
use crate::platform::Timer;
use crate::pyjson::Json;

/// An event an adapter hasn't accepted (`store.unnotified_for`'s rows).
#[derive(Clone, PartialEq)]
pub struct Row {
    /// Its stable id.
    pub event_id: String,
    /// Its type.
    pub kind: String,
    /// Its group, if any.
    pub group_id: Option<String>,
    /// Its data.
    pub data: Json,
}

crate::redact::redacting_debug!(Row {
    shown: [event_id, kind, group_id],
    hidden: [data],
});

/// What recording an accepted event reads and writes, in one transaction.
pub trait Marks {
    /// `adapter` accepted the event (`store.mark_event`).
    ///
    /// # Errors
    ///
    /// The store's failure.
    fn mark_event(&self, event_id: &str, adapter: &str) -> Result<(), Failure>;

    /// Whether `adapter` accepted the event (`store.event_marked`).
    ///
    /// # Errors
    ///
    /// The store's failure.
    fn event_marked(&self, event_id: &str, adapter: &str) -> Result<bool, Failure>;

    /// Mark the event notified (`store.mark_notified`).
    ///
    /// # Errors
    ///
    /// The store's failure.
    fn mark_notified(&self, event_id: &str) -> Result<(), Failure>;
}

/// The runtime's side of telling the adapters.
pub trait Notifying: Marks + Sync {
    /// The clock the adapters' handlers are timed by.
    type Clock: Clock + Send + Sync + 'static;
    /// The timer they wait on.
    type Timer: Timer + 'static;

    /// The groups (`None`: events of no group) with events not every
    /// adapter has yet (`store.unnotified_groups`).
    ///
    /// # Errors
    ///
    /// The store's failure.
    fn unnotified_groups(&self) -> Result<Vec<Option<String>>, Failure>;

    /// The adapters the group's events go to, in order (`adapter_names`).
    ///
    /// # Errors
    ///
    /// The store's failure.
    fn adapter_names(&self, group_id: Option<&str>) -> Result<Vec<String>, Failure>;

    /// The group's listed adapters when none of them runs (`unavailable`).
    ///
    /// # Errors
    ///
    /// The store's failure.
    fn unavailable(&self, group_id: Option<&str>) -> Result<Option<Vec<String>>, Failure>;

    /// Mark notified the group's events every one of `names` has; how many
    /// (`store.settle_events`).
    ///
    /// # Errors
    ///
    /// The store's failure.
    fn settle_events(&self, group_id: Option<&str>, names: &[String]) -> Result<i64, Failure>;

    /// The group's events `adapter` hasn't accepted, oldest first
    /// (`store.unnotified_for`).
    ///
    /// # Errors
    ///
    /// The store's failure.
    fn unnotified_for(&self, group_id: Option<&str>, adapter: &str) -> Result<Vec<Row>, Failure>;

    /// What the adapter learns about the group, if it still exists
    /// (`_view`).
    ///
    /// # Errors
    ///
    /// The store's failure.
    fn view(&self, group_id: &str) -> Result<Option<Json>, Failure>;

    /// The boundary to `adapter`, if this runtime runs it: an event reaches
    /// an adapter only through it ([`Handlers::hand_over_event`], with the
    /// handler timeout and the cancellation).
    fn handlers(&self, adapter: &str) -> Option<&Handlers<Self::Clock, Self::Timer>>;

    /// Run `body` in one transaction of the store.
    ///
    /// # Errors
    ///
    /// The store's failure, or the body's.
    fn transaction(
        &self,
        body: &mut dyn FnMut(&dyn Marks) -> Result<(), Failure>,
    ) -> Result<(), Failure>;

    /// Something changed (`_pulse`).
    fn pulse(&self);

    /// Wait out `delay` (`_sleep`).
    fn sleep(&self, delay: Duration) -> BoxFuture<'_, ()>;
}

/// The running event workers, one per (group, adapter), as [`start`]
/// sees them: the runner's.
pub trait Workers {
    /// Whether `adapter` has a worker for `group`'s events.
    fn running(&self, group_id: Option<&str>, adapter: &str) -> bool;

    /// Start a worker for `adapter` and `group`'s events ([`notify_group`]).
    fn start(&mut self, group_id: Option<&str>, adapter: &str);
}

/// What [`start`] keeps between wakes: each group's adapter list when its
/// events were last settled (`Engine._settled["events", group]`).
pub type Settled = HashMap<Option<String>, Vec<String>>;

/// A worker for every group and adapter with events it hasn't accepted
/// and none yet; a group's events settled when its adapter list changed
/// (`_start_event_workers`).
///
/// # Errors
///
/// The store's failure: the runner ends every worker then.
pub fn start<H: Notifying>(
    host: &H,
    settled: &mut Settled,
    workers: &mut (dyn Workers + Send),
) -> Result<(), Failure> {
    for group_id in host.unnotified_groups()? {
        let group = group_id.as_deref();
        let names = host.adapter_names(group)?;
        if names.is_empty() && host.unavailable(group)?.is_some() {
            continue; // held: they wait for the group's adapters
        }
        if settled.get(&group_id) != Some(&names) {
            settled.insert(group_id.clone(), names.clone());
            if host.settle_events(group, &names)? != 0 {
                host.pulse();
            }
        }
        for name in &names {
            if !workers.running(group, name) {
                workers.start(group, name);
            }
        }
    }
    Ok(())
}

/// Record that `adapter` accepted the event, and mark it notified once
/// every one of `names` has (the transaction in `_notify_group`).
fn accepted(
    marks: &dyn Marks,
    event_id: &str,
    adapter: &str,
    names: &[String],
) -> Result<(), Failure> {
    marks.mark_event(event_id, adapter)?;
    for name in names {
        if !marks.event_marked(event_id, name)? {
            return Ok(());
        }
    }
    marks.mark_notified(event_id)
}

/// One group's events for one adapter, in order, until it has them all; a
/// failure waits out `backoff` (`_notify_group`).
///
/// # Errors
///
/// The store's failure: the worker ends.
pub async fn notify_group<H: Notifying>(
    host: &H,
    group_id: Option<&str>,
    adapter: &str,
    backoff: &mut Backoff,
) -> Result<(), Failure> {
    loop {
        let rows = host.unnotified_for(group_id, adapter)?;
        if rows.is_empty() {
            return Ok(());
        }
        let mut failed = false;
        for row in rows {
            let names = host.adapter_names(group_id)?;
            if !names.iter().any(|n| n == adapter) {
                return Ok(());
            }
            let event = Event {
                kind: row.kind,
                group_id: row.group_id,
                data: row.data,
                event_id: row.event_id,
            };
            if human_only(&event.kind) {
                // Recorded notified already; never an adapter's (SPEC §10.2).
                host.mark_notified(&event.event_id)?;
                continue;
            }
            let view = match group_id {
                Some(group) => host.view(group)?,
                None => None,
            };
            // Through the boundary only; an adapter this runtime doesn't run
            // takes nothing, and is tried again after the backoff.
            let took = match host.handlers(adapter) {
                Some(handlers) => {
                    handlers
                        .hand_over_event(group_id, view.as_ref(), &event)
                        .await
                }
                None => false,
            };
            if !took {
                tracing::warn!(r#type = %event.kind, adapter, "adapter_event_failed");
                failed = true;
                break;
            }
            host.transaction(&mut |marks| accepted(marks, &event.event_id, adapter, &names))?;
            backoff.reset();
            host.pulse();
        }
        if failed {
            host.sleep(backoff.next_duration()).await;
        }
    }
}

#[cfg(test)]
mod tests;
