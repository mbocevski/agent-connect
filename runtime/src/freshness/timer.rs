//! Epoch freshness's timer and hooks (`FreshnessService`'s, SPEC 9.5,
//! ADR-009): this instance's own beacons, each group's freshness settled as
//! credits lapse, an anchored group's changes told, a merged commit's
//! newcomers and policy followed, and the epoch this instance entered.
//!
//! The node runs [`Timer::step`] as its timer, waking it when
//! [`TimerHost::wake`] is called and at the time `step` returns; it calls
//! [`after_commit`] after a commit merges (after succession and the floor),
//! [`entered_epoch`] wherever the group's stored epoch moves, and [`seal`]
//! as a beacon is sealed.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Mutex;

use serde_json::Value;

use super::{
    ANCHORED_KEY, BEACON, FreshHost, FreshRead, RETRY_SECS, Result, anchor_of, anchor_problem,
    data, identities, int, load, save, settings, settle, state_of, stored, tell, truncated, word,
};
use crate::inbound::Failure;
use crate::platform::StorageError;
use crate::pyjson::{self, Json};
use crate::store::GroupRow;

/// Why a beacon wasn't queued.
#[derive(Debug)]
pub enum SendError {
    /// The runtime refused it, with this code (`DaemonError`): not now.
    Refused(String),
    /// Anything else: the group's step failed.
    Failed(Failure),
}

/// What the timer needs from the runtime besides hearing beacons.
pub trait TimerHost: FreshHost {
    /// Wake the timer (`FreshnessService.wake`).
    fn wake(&self);
    /// The anchored group was looked at: if this instance came back to it by
    /// re-sync, its anchor may confirm it now.
    ///
    /// # Errors
    ///
    /// The store's, or the core's.
    fn anchor_seen(&self, _group_id: &str) -> std::result::Result<(), Failure> {
        Ok(())
    }
    /// The state of an outbox row by its `msg_id` (`outbox_state_of`).
    ///
    /// # Errors
    ///
    /// The store's.
    fn outbox_state_of(&self, msg_id: &str) -> Result<Option<String>>;
    /// Queue an internal message of `kind` with `body` in the group
    /// (`send_message(..., internal=True)`): its `msg_id`.
    ///
    /// # Errors
    ///
    /// [`SendError`].
    fn send_internal(
        &self,
        group_id: &str,
        kind: &str,
        body: &Json,
    ) -> std::result::Result<String, SendError>;
    /// A random point in `[low, high]` (`random.uniform`), from the
    /// runtime's backoff source.
    fn uniform(&self, low: f64, high: f64) -> f64;
}

/// A stored value that can't be what it is.
fn corrupt(what: &str) -> Failure {
    stored(StorageError::Corrupt(what.to_owned()))
}

/// This instance is in `epoch` now: the old-epoch allowance runs from here
/// (`entered_epoch`, SPEC 9.5). Called wherever the group's stored epoch
/// moves, a commit whose effects failed included, so the first-beacon
/// fallback of [`super::in_flight`] never stands in for a real entry.
/// Nothing for a group with no stored state, or one already in `epoch`;
/// otherwise one write.
///
/// # Errors
///
/// The store's, also for a stored state this runtime wouldn't write.
pub fn entered_epoch(host: &dyn FreshHost, group_id: &str, epoch: i64) -> Result<()> {
    let Some(mut state) = load(host, group_id)? else {
        return Ok(());
    };
    if state.entered.is_some_and(|(entered, _)| entered == epoch) {
        return Ok(());
    }
    state.entered = Some((epoch, host.now()));
    save(host, group_id, Some(&state))
}

/// After a merged commit (`after_commit`): its newcomers wait to count, and
/// a policy that turned `freshness` on or off starts or ends the state.
///
/// # Errors
///
/// The store's, or an event's; a summary without its epoch.
pub async fn after_commit(
    host: &dyn TimerHost,
    group_id: &str,
    summary: &Json,
    joined: &[String],
) -> std::result::Result<(), Failure> {
    let Some(group) = host.group(group_id).map_err(stored)? else {
        return Ok(());
    };
    let cfg = settings(&group.policy).map_err(stored)?;
    let me = host.me();
    let mut newcomers: BTreeSet<String> = joined.iter().filter(|j| **j != me).cloned().collect();
    host.wake(); // an anchored group may depend on this one
    if cfg.is_none() {
        if let Some(ended) = load(host, group_id).map_err(stored)? {
            // Turned off, or anchored now: the beacon state goes.
            save(host, group_id, None).map_err(stored)?;
            if ended.stale && anchor_of(&group.policy).map_err(stored)?.is_none() {
                let cause = format!("freshness/{group_id}/{}", ended.turns + 1);
                let off = data(vec![("reason", word("off"))]);
                host.emit(group_id, "group_fresh", &cause, off).await?;
                host.wake_outbox();
            }
        }
        return Ok(());
    }
    let started = load(host, group_id).map_err(stored)?.is_none();
    let mut state = state_of(host, group_id, &newcomers).map_err(stored)?;
    // Newcomers are the identities this commit joined that weren't members
    // before it (a new replica of a member isn't one). A reset while the
    // commit was being merged may have let one in: it goes back out, and
    // waits as any newcomer does.
    newcomers.retain(|n| !state.members.contains(n));
    let present = identities(host, group_id).map_err(stored)?;
    state.members.clone_from(&present);
    // Who left stops counting with the commit that took it out: added again
    // later, it waits as a newcomer.
    state
        .countable
        .retain(|c| present.contains(c) && !newcomers.contains(c));
    state.newcomers.retain(|n, _| present.contains(n));
    let Some(Json::Number(epoch)) = summary.get("epoch") else {
        return Err(corrupt("summary.epoch"));
    };
    let epoch = epoch.as_i64().ok_or_else(|| corrupt("summary.epoch"))?;
    if state.entered.is_none_or(|(entered, _)| entered != epoch) {
        state.entered = Some((epoch, host.now()));
    }
    for n in newcomers {
        state.newcomers.entry(n).or_insert((epoch, BTreeSet::new()));
    }
    if started {
        // Turned on now: stale from the start, and told.
        state.turns += 1;
        save(host, group_id, Some(&state)).map_err(stored)?;
        tell(host, &group, &state).await?;
        host.wake();
        return Ok(());
    }
    settle(host, &group, &mut state, host.now()).await?;
    host.wake();
    Ok(())
}

/// A beacon's body until it is sealed ([`seal`]).
#[must_use]
pub fn unsealed_beacon() -> Json {
    data(vec![("epoch", int(0)), ("at", int(0))])
}

/// Fill a beacon's body as it is sealed (`seal`): the epoch it goes in, and
/// this instance's clock now. Any other message is left as it is.
pub fn seal(host: &dyn FreshRead, inner: &mut Json, epoch: i64) {
    let Json::Object(fields) = inner else {
        return;
    };
    let beacon =
        |(k, v): &(String, Json)| k == "kind" && matches!(v, Json::String(s) if s == BEACON);
    if !fields.iter().any(beacon) {
        return;
    }
    let body = data(vec![
        ("epoch", int(epoch)),
        ("at", int(truncated(host.now()))),
    ]);
    match fields.iter_mut().find(|(k, _)| k == "body") {
        Some((_, old)) => *old = body,
        None => fields.push(("body".to_owned(), body)),
    }
}

/// An anchored group's problem as the Python built it, keys in its order
/// (the event's data).
fn ordered(v: &Value) -> Json {
    const ORDER: [&str; 7] = [
        "reason",
        "anchor",
        "anchor_k",
        "needed",
        "missing",
        "identity",
        "instance_id",
    ];
    match v {
        Value::Object(map) => {
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort_by_key(|k| ORDER.iter().position(|o| o == k).unwrap_or(ORDER.len()));
            Json::Object(
                keys.into_iter()
                    .map(|k| (k.clone(), ordered(&map[k])))
                    .collect(),
            )
        }
        Value::Array(items) => Json::Array(items.iter().map(ordered).collect()),
        other => Json::from(other),
    }
}

/// Tell of an anchored group's change of freshness (`_settle_anchored`).
/// Its gate asks [`anchor_problem`] itself; this only keeps the events.
///
/// # Errors
///
/// The store's, also for a stored record this runtime wouldn't write; an
/// event's.
pub async fn settle_anchored(
    host: &dyn FreshHost,
    group: &GroupRow,
) -> std::result::Result<(), Failure> {
    let gid = group.group_id.as_str();
    let problem = anchor_problem(host, group).map_err(stored)?;
    let key = format!("{ANCHORED_KEY}{gid}");
    let raw = host.kv_get(&key).map_err(stored)?.unwrap_or_default();
    let was: Option<Value> = if raw.is_empty() {
        None
    } else {
        Some(serde_json::from_str(&raw).map_err(|_| corrupt("freshness-anchored"))?)
    };
    let reason = problem
        .as_ref()
        .map_or(Value::Null, |p| p["reason"].clone());
    let problem_value = problem.clone().unwrap_or(Value::Null);
    let mut turns = 0;
    if let Some(was) = &was {
        let (Some(was_reason), Some(was_turns)) = (was.get("reason"), was.get("turns")) else {
            return Err(corrupt("freshness-anchored"));
        };
        turns = was_turns
            .as_i64()
            .ok_or_else(|| corrupt("freshness-anchored"))?;
        if *was_reason == reason && *was.get("problem").unwrap_or(&Value::Null) == problem_value {
            return Ok(());
        }
    }
    turns += 1;
    let record = Json::Object(vec![
        ("reason".to_owned(), Json::from(&reason)),
        ("problem".to_owned(), Json::from(&problem_value)),
        ("turns".to_owned(), int(turns)),
    ]);
    host.kv_set(&key, &pyjson::dumps_sorted(&record))
        .map_err(stored)?;
    let cause = format!("freshness/{gid}/anchored/{turns}");
    match problem {
        None => {
            if was.is_some() {
                let fresh = data(vec![("reason", word("anchor"))]);
                host.emit(gid, "group_fresh", &cause, fresh).await?;
                host.wake_outbox();
            }
            Ok(())
        }
        Some(problem) => {
            host.emit(gid, "group_stale", &cause, ordered(&problem))
                .await
        }
    }
}

/// This instance's own beacons (`FreshnessService`'s timer): when it next
/// beacons in each group, and the beacon it queued last (one waits at a
/// time).
#[derive(Debug, Default)]
pub struct Timer {
    next: Mutex<BTreeMap<String, f64>>,
    queued: Mutex<BTreeMap<String, String>>,
}

/// A [`Timer`]'s plan as it was ([`Timer::mark`]).
#[derive(Clone, Debug, PartialEq)]
pub struct Mark {
    next: BTreeMap<String, f64>,
    queued: BTreeMap<String, String>,
}

impl Timer {
    /// A timer that has planned nothing yet.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// When this instance next beacons in the group (unix seconds), once
    /// the timer has planned it (`next_beacon`).
    #[must_use]
    pub fn next_beacon(&self, group_id: &str) -> Option<f64> {
        self.next
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(group_id)
            .copied()
    }

    /// Where the plan is now: when each group next beacons, and the beacon
    /// each queued last. Taken before a pass, so a pass whose writes don't
    /// commit can be undone with [`Self::back_to`].
    #[must_use]
    pub fn mark(&self) -> Mark {
        let next = self
            .next
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        let queued = self
            .queued
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        Mark { next, queued }
    }

    /// Put the plan back to `mark`: a pass that rolled back leaves it as it
    /// was before, so a beacon it queued and lost is due again at once.
    pub fn back_to(&self, mark: Mark) {
        *self
            .next
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = mark.next;
        *self
            .queued
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = mark.queued;
    }

    fn plan(&self, group_id: &str, at: Option<f64>) {
        let mut next = self
            .next
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        match at {
            Some(at) => next.insert(group_id.to_owned(), at),
            None => next.remove(group_id),
        };
    }

    /// Send the beacons that are due and let credits lapse (`step`); when
    /// to come back. One group's failure stops neither the others' beacons
    /// nor their events: it is tried again in [`RETRY_SECS`].
    ///
    /// # Errors
    ///
    /// The store's, reading the groups.
    pub async fn step(&self, host: &dyn TimerHost) -> std::result::Result<Option<f64>, Failure> {
        let now = host.now();
        let mut due = Vec::new();
        for group in host.groups().map_err(stored)? {
            match self.step_group(host, &group, now).await {
                Ok(times) => due.extend(times),
                Err(f) => {
                    tracing::warn!(reason = %f.reason, "freshness_group_failed");
                    due.push(now + RETRY_SECS);
                }
            }
        }
        Ok(due.into_iter().reduce(f64::min))
    }

    /// [`Self::step`] for one group: the times to come back for it.
    async fn step_group(
        &self,
        host: &dyn TimerHost,
        group: &GroupRow,
        now: f64,
    ) -> std::result::Result<Vec<f64>, Failure> {
        let gid = group.group_id.as_str();
        let active = group.status == "active";
        if active && anchor_of(&group.policy).map_err(stored)?.is_some() {
            self.plan(gid, None); // it sends none of its own
            settle_anchored(host, group).await?;
            host.anchor_seen(gid)?;
            return Ok(Vec::new());
        }
        let cfg = if active {
            settings(&group.policy).map_err(stored)?
        } else {
            None
        };
        let Some((interval, _)) = cfg.filter(|_| !group.out_of_sync) else {
            self.plan(gid, None);
            return Ok(Vec::new());
        };
        #[allow(clippy::cast_precision_loss)] // seconds
        let interval = interval as f64;
        let mut state = if let Some(state) = load(host, gid).map_err(stored)? {
            state
        } else {
            let mut state = state_of(host, gid, &BTreeSet::new()).map_err(stored)?;
            state.turns += 1;
            save(host, gid, Some(&state)).map_err(stored)?;
            tell(host, group, &state).await?;
            state
        };
        // The first one soon after start or join, then at a random point in
        // each interval, never more than T apart.
        let mut next = match self.next_beacon(gid) {
            Some(next) => next,
            None => now + host.uniform(0.0, interval / 4.0),
        };
        if next <= now {
            self.beacon(host, group)?;
            next = now + host.uniform(interval / 2.0, interval);
        }
        self.plan(gid, Some(next));
        settle(host, group, &mut state, now).await?;
        let mut times = vec![next];
        times.extend(state.credits.values().filter(|until| **until > now));
        Ok(times)
    }

    /// Queue a beacon, unless the last one is still waiting to go
    /// (`_beacon`): its epoch and `at` are filled in when it is sealed
    /// ([`seal`]).
    fn beacon(&self, host: &dyn TimerHost, group: &GroupRow) -> std::result::Result<(), Failure> {
        let gid = group.group_id.as_str();
        let last = self
            .queued
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(gid)
            .cloned();
        if let Some(last) = last
            && host.outbox_state_of(&last).map_err(stored)?.as_deref() == Some("queued")
        {
            return Ok(());
        }
        match host.send_internal(gid, BEACON, &unsealed_beacon()) {
            Ok(msg_id) => {
                self.queued
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .insert(gid.to_owned(), msg_id);
                Ok(())
            }
            Err(SendError::Refused(code)) => {
                tracing::info!(code = %code, "beacon_not_sent");
                Ok(())
            }
            Err(SendError::Failed(f)) => Err(f),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A plan put back to a mark is the plan as it was then: what was
    /// planned or queued since is gone, and what was there is back.
    #[test]
    fn a_plan_put_back_to_its_mark_is_as_it_was() {
        let timer = Timer::new();
        timer.plan("g-1", Some(10.0));
        timer
            .queued
            .lock()
            .unwrap()
            .insert("g-1".into(), "m-1".into());
        let mark = timer.mark();
        timer.plan("g-1", Some(50.0));
        timer.plan("g-2", Some(20.0));
        timer
            .queued
            .lock()
            .unwrap()
            .insert("g-1".into(), "m-2".into());
        assert_ne!(timer.mark(), mark);
        timer.back_to(mark.clone());
        assert_eq!(timer.mark(), mark);
        assert_eq!(timer.next_beacon("g-1"), Some(10.0));
        assert_eq!(timer.next_beacon("g-2"), None);
        assert_eq!(
            timer.queued.lock().unwrap().get("g-1").map(String::as_str),
            Some("m-1")
        );
    }
}
