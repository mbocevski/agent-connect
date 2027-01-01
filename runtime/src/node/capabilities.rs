//! What this instance tells a group it accepts, its own Agent Card, and its
//! minimal name card (`{"name": ...}`), on the node ([`crate::capabilities`]).

use super::tx::InTx;
use super::{Node, lock};
use crate::capabilities::{
    self, AGENT_CARD, CONFIGURED_NAME_KEY, CardHost, UNCHOSEN_NAME, before_me_key, card_full_key,
    chosen_own_name, is_knock_origin, name_due_key, name_sent_at_key, name_told_key,
    older_replica_in_group,
};
use crate::delivery::Capabilities;
use crate::inbound::Failure;
use crate::platform::{StorageError, Timer, Transport, Tx};
use crate::pyjson::{self, Json};
use crate::recipients;
use crate::send::Message;
use crate::store::{GroupRow, MemberRow, groups, kv, leaves, members, membership, trust};

/// Why the host's news of an adapter's capabilities was refused.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum CapabilitiesError {
    /// The adapters haven't started: the snapshot is read from each adapter
    /// as it is registered.
    #[error("the adapters haven't started")]
    NotStarted,
    /// No adapter is registered under that name.
    #[error("no adapter is registered as that")]
    Unknown,
}

impl<T: Transport + 'static, M: Timer + 'static> Node<T, M> {
    /// The host's news that the adapter registered as `name` now has
    /// `capabilities` (the A2A adapter's card loaded, say): its snapshot is
    /// replaced whole. Nothing is sent for it unless an adapter dropped its
    /// full card after adapters started, in which case active groups hear this
    /// instance's fallback name once.
    ///
    /// # Errors
    ///
    /// [`CapabilitiesError`].
    pub fn set_capabilities(
        &self,
        name: &str,
        capabilities: Capabilities,
    ) -> Result<(), CapabilitiesError> {
        let running = self
            .adapters
            .running
            .get()
            .ok_or(CapabilitiesError::NotStarted)?;
        let entry = running
            .registry
            .get(name)
            .ok_or(CapabilitiesError::Unknown)?;
        let has_card = capabilities.agent_card.is_some();
        let was_full = lock(&entry.capabilities).agent_card.is_some();
        *lock(&entry.capabilities) = capabilities;
        tracing::info!(adapter = %name, has_card, "adapter_capabilities_set");
        if was_full && !has_card && self.are_adapters_ready() {
            self.on_adapters_ready();
        }
        Ok(())
    }

    /// Uniform random delay in `0..n` seconds (`0` for `n <= 1` or if the RNG
    /// refuses).
    pub(super) fn draw_name_delay(&self, n: usize) -> i64 {
        if n <= 1 {
            return 0;
        }
        let bound = u64::try_from(n).unwrap_or(1);
        let step = self
            .name_rng
            .array::<8>()
            .map_or(0, |b| u64::from_be_bytes(b) % bound);
        i64::try_from(step).unwrap_or(0)
    }

    /// Uniform random join-answer delay in `1..=n` seconds (`n >= 2`), so
    /// back-to-back joins in the same second share one answer while every
    /// newcomer hears within `n` seconds.
    pub(super) fn draw_join_delay(&self, n: usize) -> i64 {
        let bound = u64::try_from(n.max(1)).unwrap_or(1);
        let step = self
            .name_rng
            .array::<8>()
            .map_or(0, |b| u64::from_be_bytes(b) % bound);
        i64::try_from(step.saturating_add(1)).unwrap_or(1)
    }

    /// Sync `daemon.display_name` with active groups whose own name matched the
    /// last configured one, and schedule one name card (`0..N` seconds) in each
    /// active group that hasn't been told the current name (or where this
    /// instance dropped its full Agent Card).
    pub(super) fn on_adapters_ready(&self) {
        if !self.are_adapters_ready() {
            return;
        }
        if let Err(e) = self.transact(None, prepare_startup_names) {
            tracing::warn!(reason = %e.reason, "startup_names_failed");
        }
    }
}

/// The senders' host over the transaction under way.
struct Cards<'t, 'a, T: Transport + 'static, M: Timer + 'static>(&'t InTx<'a, T, M>);

impl<T: Transport + 'static, M: Timer + 'static> CardHost for Cards<'_, '_, T, M> {
    fn group_capabilities(&self, group_id: &str) -> Result<Vec<(String, Capabilities)>, Failure> {
        // Before the adapters start there are none, as a runtime with no
        // adapters has none.
        let Some(running) = self.0.node.adapters.running.get() else {
            return Ok(Vec::new());
        };
        self.0
            .stored(|tx| running.registry.capabilities_of(tx, group_id))
    }

    fn queue(
        &self,
        group_id: &str,
        kind: &str,
        body: &Json,
        to: Option<&[String]>,
    ) -> Result<Result<(), String>, Failure> {
        let message = Message {
            group_id: group_id.to_owned(),
            body: body.clone(),
            to: to.map(<[String]>::to_vec),
            kind: kind.to_owned(),
            origin: "agent".into(),
            reply_to: None,
            internal: true,
            addressee: None,
            floor_grant: false,
            daemon_control: false,
            instance: None,
        };
        Ok(match self.0.queue_message(&message)? {
            super::send::Queued::Done(..) => Ok(()),
            super::send::Queued::Refused(e) => Err(e.code),
        })
    }

    fn kv_get(&self, key: &str) -> Result<Option<String>, Failure> {
        self.0.stored(|tx| kv::get(tx, key))
    }

    fn kv_set(&self, key: &str, value: &str) -> Result<(), Failure> {
        self.0.stored(|tx| kv::set(tx, key, value))
    }

    fn kv_delete(&self, key: &str) -> Result<(), Failure> {
        self.0.stored(|tx| kv::delete(tx, key))
    }

    fn ending(&self, group_id: &str) -> Result<bool, Failure> {
        self.0
            .stored(|tx| trust::ending(tx, group_id))
            .map(|ending| !ending.is_empty())
    }

    fn warn(&self, event: &'static str, (key, value): (&'static str, &str)) {
        match (event, key) {
            ("capability_word_dropped", _) => {
                tracing::warn!(adapter = %value, "capability_word_dropped");
            }
            ("capabilities_not_sent", _) => tracing::warn!(code = %value, "capabilities_not_sent"),
            ("own_card_refused", _) => log_own_card_refused(value, None),
            _ => tracing::warn!(event, "capabilities_warning"),
        }
    }

    fn warn_card_limit(&self, over: crate::schemas::CardLimit) {
        log_own_card_refused("bad_request", Some(over));
    }

    fn full_card_queued(&self, group_id: &str) -> Result<(), Failure> {
        self.0.stored(|tx| {
            kv::set(tx, &card_full_key(group_id), "1")?;
            kv::delete(tx, &name_due_key(group_id))?;
            kv::delete(tx, &name_told_key(group_id))
        })
    }
}

fn log_own_card_refused(code: &str, over: Option<crate::schemas::CardLimit>) {
    let limit = over.map(|o| o.limit);
    let value = over.map(|o| o.value);
    let max = over.map(|o| o.max);
    tracing::warn!(code = %code, limit, value, max, "own_card_refused");
}

fn read_before_me(tx: &dyn Tx, group_id: &str) -> Result<Vec<String>, StorageError> {
    let Some(raw) = kv::get(tx, &before_me_key(group_id))? else {
        return Ok(Vec::new());
    };
    Ok(serde_json::from_str::<Vec<String>>(&raw).unwrap_or_default())
}

fn parse_sent_times(raw: Option<&str>) -> (Option<i64>, Option<i64>) {
    let Some(raw) = raw else {
        return (None, None);
    };
    match raw.split_once(',') {
        Some((a, b)) => (a.parse().ok(), b.parse().ok()),
        None => (None, raw.parse().ok()),
    }
}

fn is_pair(rows: &[MemberRow]) -> bool {
    rows.len() == 2 && rows.iter().map(|m| m.instances.len()).sum::<usize>() == 2
}

fn is_knock_pair(group: &GroupRow, rows: &[MemberRow]) -> bool {
    is_knock_origin(group.origin.as_ref()) && is_pair(rows)
}

struct Eligible {
    group: GroupRow,
    rows: Vec<MemberRow>,
    own_name: String,
    had_full: bool,
}

fn eligible<T: Transport + 'static, M: Timer + 'static>(
    t: &InTx<'_, T, M>,
    tx: &dyn Tx,
    gid: &str,
) -> Result<Option<Eligible>, StorageError> {
    let Some(group) = groups::get(tx, gid)? else {
        return Ok(None);
    };
    if group.status != "active"
        || group.out_of_sync
        || group.tier
        || leaves::agent_is_out(tx, gid)?
        || t.has_full_card(tx, gid)?
    {
        return Ok(None);
    }
    let rows = members::of(tx, gid)?;
    let (me, my_inst, my_mb) = t.my_ids();
    let Some(me_row) = rows.iter().find(|m| m.identity == me) else {
        return Ok(None);
    };
    let in_group = me_row
        .instances
        .iter()
        .any(|i| i.get("mailbox_id").and_then(serde_json::Value::as_str) == Some(&my_mb));
    if !in_group || rows.len() < 2 || is_knock_pair(&group, &rows) {
        return Ok(None);
    }
    let Some(own_name) = chosen_own_name(me_row.display_name.as_deref()) else {
        return Ok(None);
    };
    let had_full = kv::get(tx, &card_full_key(gid))?.is_some();
    if !had_full && older_replica_in_group(me_row, &my_inst, &my_mb, &read_before_me(tx, gid)?) {
        return Ok(None);
    }
    Ok(Some(Eligible {
        group,
        rows,
        own_name,
        had_full,
    }))
}

fn prepare_startup_names<T: Transport + 'static, M: Timer + 'static>(
    t: &InTx<'_, T, M>,
) -> Result<(), Failure> {
    let (me, _, _) = t.my_ids();
    let now = t.now_secs();
    let cfg_raw = &t.node.display_name;
    let now_clean = crate::names::clean(cfg_raw);
    let mut any_due = false;
    t.stored(|tx| {
        let prev_cfg = kv::get(tx, CONFIGURED_NAME_KEY)?;
        let all_groups = groups::all(tx)?;
        for g in all_groups.iter().filter(|g| g.status == "active") {
            let rows = members::of(tx, &g.group_id)?;
            let Some(me_row) = rows.iter().find(|m| m.identity == me) else {
                continue;
            };
            let current = me_row.display_name.as_deref();
            let update = match &prev_cfg {
                Some(prev) => {
                    let prev_opt = (!prev.is_empty()).then_some(prev.as_str());
                    current == prev_opt && prev_opt != now_clean.as_deref()
                }
                None => {
                    (current.is_none() || current == Some(UNCHOSEN_NAME))
                        && now_clean.is_some()
                        && now_clean.as_deref() != Some(UNCHOSEN_NAME)
                }
            };
            if update {
                membership::set_display_name(tx, &g.group_id, &me, cfg_raw)?;
            }
        }
        kv::set(
            tx,
            CONFIGURED_NAME_KEY,
            now_clean.as_deref().unwrap_or_default(),
        )?;

        for g in &all_groups {
            let gid = g.group_id.as_str();
            let Some(el) = eligible(t, tx, gid)? else {
                kv::delete(tx, &name_due_key(gid))?;
                continue;
            };
            if kv::get(tx, &name_due_key(gid))?.is_some() {
                any_due = true;
                continue;
            }
            if el.had_full || kv::get(tx, &name_told_key(gid))?.as_deref() != Some(&el.own_name) {
                let delay = t.node.draw_name_delay(el.rows.len());
                kv::set(
                    tx,
                    &name_due_key(gid),
                    &now.saturating_add(delay).to_string(),
                )?;
                any_due = true;
            }
        }
        Ok(())
    })?;
    if any_due {
        t.node.wake_groups();
    }
    Ok(())
}

impl<T: Transport + 'static, M: Timer + 'static> InTx<'_, T, M> {
    /// Tell `group_id` what this instance's adapters accept
    /// ([`capabilities::send_capabilities`]), in this transaction.
    ///
    /// # Errors
    ///
    /// The store's.
    pub(super) fn send_capabilities(&self, group_id: &str) -> Result<(), Failure> {
        capabilities::send_capabilities(&Cards(self), group_id)
    }

    /// Queue this instance's Agent Card in `group_id` to `to`
    /// ([`capabilities::queue_card`]), in this transaction.
    ///
    /// # Errors
    ///
    /// The store's.
    pub(super) fn send_card(&self, group_id: &str, to: &[String]) -> Result<(), Failure> {
        capabilities::queue_card(&Cards(self), group_id, to)
    }

    /// Send the Agent Card a hold kept back in `group_id`, once no
    /// connection there is ending ([`capabilities::card_after_hold`]).
    ///
    /// # Errors
    ///
    /// The store's.
    pub(super) fn card_after_hold(&self, group_id: &str) -> Result<(), Failure> {
        capabilities::card_after_hold(&Cards(self), group_id)
    }

    fn has_full_card(&self, tx: &dyn Tx, group_id: &str) -> Result<bool, StorageError> {
        let Some(running) = self.node.adapters.running.get() else {
            return Ok(false);
        };
        Ok(running
            .registry
            .capabilities_of(tx, group_id)?
            .into_iter()
            .any(|(_, c)| c.agent_card.is_some()))
    }

    fn my_ids(&self) -> (String, String, String) {
        (
            self.node.me(),
            format!("{:016x}", self.node.instance().instance_id()),
            self.node.mailbox(),
        )
    }

    /// Record pre-existing sibling replicas on Welcome, and schedule a name
    /// card if needed (in a pair, the approver already knows the joiner's name).
    pub(super) fn joined_name(&self, group_id: &str, returned: bool) -> Result<(), Failure> {
        let (me, _, my_mb) = self.my_ids();
        let now = self.now_secs();
        let mut scheduled = false;
        self.stored(|tx| {
            if !returned
                && let Some(me_row) = members::of(tx, group_id)?
                    .into_iter()
                    .find(|m| m.identity == me)
            {
                let others: Vec<Json> = me_row
                    .instances
                    .iter()
                    .filter_map(|i| i.get("mailbox_id").and_then(serde_json::Value::as_str))
                    .filter(|mb| !mb.is_empty() && *mb != my_mb)
                    .map(|mb| Json::String(mb.to_owned()))
                    .collect();
                if others.is_empty() {
                    kv::delete(tx, &before_me_key(group_id))?;
                } else {
                    kv::set(
                        tx,
                        &before_me_key(group_id),
                        &pyjson::dumps(&Json::Array(others)),
                    )?;
                }
            }
            let Some(el) = eligible(self, tx, group_id)? else {
                return Ok(());
            };
            if !returned && is_pair(&el.rows) {
                return kv::set(tx, &name_told_key(group_id), &el.own_name);
            }
            let delay = if returned && el.rows.len() >= 3 {
                self.node.draw_name_delay(el.rows.len())
            } else {
                0
            };
            kv::set(
                tx,
                &name_due_key(group_id),
                &now.saturating_add(delay).to_string(),
            )?;
            scheduled = true;
            Ok(())
        })?;
        if scheduled {
            self.node.wake_groups();
        }
        Ok(())
    }

    /// A knock Welcome joined a pair: mark the name told and send no name card.
    pub(super) fn knocked_name(&self, group_id: &str) -> Result<(), Failure> {
        let me = self.node.me();
        self.stored(|tx| {
            if !self.has_full_card(tx, group_id)?
                && let Some(me_row) = members::of(tx, group_id)?
                    .into_iter()
                    .find(|m| m.identity == me)
                && let Some(own_name) = chosen_own_name(me_row.display_name.as_deref())
            {
                kv::set(tx, &name_told_key(group_id), &own_name)?;
            }
            Ok(())
        })
    }

    /// Schedule a delayed name card (`0` in a pair, `1..=N` in larger groups,
    /// coalesced across joins) after a commit added another identity's leaf.
    pub(super) fn schedule_join_name(&self, group_id: &str) -> Result<(), Failure> {
        let now = self.now_secs();
        self.stored(|tx| {
            let Some(el) = eligible(self, tx, group_id)? else {
                return Ok(());
            };
            if kv::get(tx, &name_due_key(group_id))?.is_some() {
                return Ok(());
            }
            let recent = kv::get(tx, &name_sent_at_key(group_id))?;
            let (prev_at, last_at) = parse_sent_times(recent.as_deref());
            let same_name =
                kv::get(tx, &name_told_key(group_id))?.as_deref() == Some(el.own_name.as_str());
            let due = if is_pair(&el.rows) {
                match last_at.filter(|_| same_name) {
                    Some(last) => now.max(last.saturating_add(2)),
                    None => now,
                }
            } else {
                let n = el.rows.len();
                let n_i64 = i64::try_from(n).unwrap_or(50);
                let base = match last_at
                    .filter(|_| same_name && prev_at.is_some_and(|p| now < p.saturating_add(60)))
                {
                    Some(last) => now.max(last.saturating_add(n_i64)),
                    None => now,
                };
                base.saturating_add(self.node.draw_join_delay(n))
            };
            kv::set(tx, &name_due_key(group_id), &due.to_string())
        })
    }

    /// Flush a pending `name_due` in `m.group_id` right before queueing an own
    /// outbound message (`!m.internal`), unless `m`'s `to` wouldn't resolve.
    pub(super) fn flush_due_name_before(&self, m: &Message) -> Result<(), Failure> {
        if m.internal
            || m.daemon_control
            || m.floor_grant
            || m.kind == "control.pause"
            || m.kind == "control.resume"
            || !self.node.are_adapters_ready()
        {
            return Ok(());
        }
        let gid = m.group_id.as_str();
        let ready = self.stored(|tx| {
            if kv::get(tx, &name_due_key(gid))?.is_none() {
                return Ok(false);
            }
            let to = m.to.as_deref().unwrap_or_default();
            if to.len() > crate::limits::MAX_RECIPIENTS {
                return Ok(false);
            }
            if to.len() > 1 || !to.iter().all(|s| s == recipients::EVERYONE) {
                let members: Vec<String> = members::of(tx, gid)?
                    .into_iter()
                    .map(|r| r.identity)
                    .collect();
                let fp = |id: &str| crate::trust::identity_fingerprint(id).ok();
                if recipients::resolve(to, &members, fp).is_err() {
                    return Ok(false);
                }
            }
            Ok(true)
        })?;
        if ready {
            let _ = step_name_due_in(self, gid, true)?;
        }
        Ok(())
    }

    /// Flush a pending `name_due` in `group_id` before releasing an approved
    /// held outbound message.
    pub(super) fn flush_due_name_on_release(&self, group_id: &str) -> Result<(), Failure> {
        if self.node.are_adapters_ready()
            && self
                .stored(|tx| kv::get(tx, &name_due_key(group_id)))?
                .is_some()
        {
            let _ = step_name_due_in(self, group_id, true)?;
        }
        Ok(())
    }
}

enum DueAction {
    None,
    SleepUntil(i64),
    Send(String),
}

fn decide_due_name<T: Transport + 'static, M: Timer + 'static>(
    t: &InTx<'_, T, M>,
    tx: &mut dyn Tx,
    gid: &str,
    now: i64,
    force_now: bool,
) -> Result<DueAction, StorageError> {
    let Some(raw_due) = kv::get(tx, &name_due_key(gid))? else {
        return Ok(DueAction::None);
    };
    let Ok(due) = raw_due.parse::<i64>() else {
        kv::delete(tx, &name_due_key(gid))?;
        return Ok(DueAction::None);
    };
    let Some(el) = eligible(t, tx, gid)? else {
        kv::delete(tx, &name_due_key(gid))?;
        return Ok(DueAction::None);
    };
    if el.group.hidden
        || crate::groups::paused(tx, gid)?.is_some()
        || !trust::ending(tx, gid)?.is_empty()
        || membership::is_unconfirmed(tx, gid)?
    {
        return Ok(DueAction::None);
    }
    if !force_now && now < due {
        return Ok(DueAction::SleepUntil(due));
    }
    Ok(DueAction::Send(el.own_name))
}

/// Group-timer step for `gid`: send a due name card, return `Some(due)` while
/// waiting for its deadline, `None` while temporarily held back, and delete
/// `name_due` if the group is no longer eligible.
pub(super) fn step_name_due<T: Transport + 'static, M: Timer + 'static>(
    t: &InTx<'_, T, M>,
    gid: &str,
) -> Result<Option<i64>, Failure> {
    step_name_due_in(t, gid, false)
}

fn step_name_due_in<T: Transport + 'static, M: Timer + 'static>(
    t: &InTx<'_, T, M>,
    gid: &str,
    force_now: bool,
) -> Result<Option<i64>, Failure> {
    if !t.node.are_adapters_ready() {
        return Ok(None);
    }
    let now = t.now_secs();
    let own_name = match t.stored(|tx| decide_due_name(t, tx, gid, now, force_now))? {
        DueAction::None => return Ok(None),
        DueAction::SleepUntil(due) => return Ok(Some(due)),
        DueAction::Send(name) => name,
    };

    let body = Json::Object(vec![("name".into(), Json::String(own_name.clone()))]);
    let message = Message {
        group_id: gid.to_owned(),
        body,
        to: Some(vec![recipients::EVERYONE.to_owned()]),
        kind: AGENT_CARD.to_owned(),
        origin: "agent".into(),
        reply_to: None,
        internal: true,
        addressee: None,
        floor_grant: false,
        daemon_control: true,
        instance: None,
    };
    if matches!(t.queue_message(&message)?, super::send::Queued::Done(..)) {
        t.stored(|tx| {
            let prev = kv::get(tx, &name_sent_at_key(gid))?;
            let (_, last) = parse_sent_times(prev.as_deref());
            let stamped = match last {
                Some(last) => format!("{last},{now}"),
                None => now.to_string(),
            };
            kv::delete(tx, &name_due_key(gid))?;
            kv::delete(tx, &card_full_key(gid))?;
            kv::set(tx, &name_told_key(gid), &own_name)?;
            kv::set(tx, &name_sent_at_key(gid), &stamped)
        })?;
    }
    Ok(None)
}

#[cfg(test)]
mod tests;
