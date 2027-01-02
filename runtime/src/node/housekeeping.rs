//! The node's housekeeping pass (`Engine._housekeeping`, `Engine.expire`):
//! [`crate::expire::expire`] over the node's store, keystore and core,
//! before every inbound frame, as the Python's inbound worker runs it. A
//! pass that fails fails no frame: it is logged by its failure, and the
//! next frame's pass tries again.
//!
//! Each store call is its own short transaction, as the Python store
//! commits each. What a pass costs every frame: the open invites and the
//! pending joins are read (each a short query), the hops and the core
//! journal's tombstones past the hop memory and the join ledger's expired
//! entries are deleted, and the held messages past their window are
//! looked at. The safety policy's retention and the tables' trimming run at
//! most once a minute each ([`crate::violations::PURGE_EVERY_SECS`],
//! [`crate::retention::RETENTION_EVERY_SECS`]): their time is marked before
//! they run, so a burst of frames, or a store that fails, doesn't run them
//! again within the minute. Every time is the node's clock's.
//!
//! The mailbox is noted as read (`last_online`) at most once a minute from
//! here, and at once when a reconnect's drain completes
//! ([`Node::note_online`]). A node that stays connected and gets no frame
//! runs no pass, so an hourly worker ([`Node::online_worker`]) and the stop
//! note it too.
//!
//! The node parks no frame (a message for a group it doesn't hold is left
//! unacked), so the parked step has nothing to drop.

use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde_json::Value;
use tokio::sync::Notify;

use super::Node;
use super::inbound::{Reading, storage};
use crate::config::Config;
use crate::expire::{
    self, Expiring, Invite, JOIN_CLOSED_GRACE_SECS, KEPT_SECRETS, PendingJoin, Undeleted,
};
use crate::inbound::{BoxFuture, Failure};
use crate::joins::check::{CheckJoinsHost, check_joins};
use crate::platform::{
    KeyStoreError, SqlCipherStorage, Storage as _, StorageError, Timer, Transport, Tx,
};
use crate::pyjson::Json;
use crate::relay::RelayError;
use crate::retention::{self, Forgetting, Trimmed, Trimming};
use crate::store::held_times::Ran;
use crate::store::trusted::Trusted;
use crate::store::{
    asking, attempts, clocks, events, held_times, inbox, invites, kv, leaves, open_times, policy,
    running, savepoint, settled, trusted,
};
use crate::violations::{self, Purging};

/// How often, at most, a pass notes the mailbox as read
/// (`ONLINE_NOTE_SECS`).
pub(super) const ONLINE_NOTE_SECS: i64 = 60;

/// How often a connected node notes the mailbox as read whatever arrives:
/// how old, at most, the time is that a kill leaves behind.
const ONLINE_EVERY: Duration = Duration::from_hours(1);

/// Where the time the mailbox was last read is kept (`LAST_ONLINE`).
const LAST_ONLINE: &str = super::api::status::LAST_ONLINE;

/// A group's violation window its settings don't set.
const DEFAULT_WINDOW: i64 = super::failed::DEFAULT_WINDOW;

/// A group's transcript retention its settings don't set
/// (`transcript_retention_days`).
const DEFAULT_TRANSCRIPT_DAYS: i64 = crate::policy::DEFAULT_TRANSCRIPT_RETENTION_DAYS;

/// What the passes keep between them: when the tables were last trimmed,
/// when the mailbox was last noted as read, and how long events are kept.
pub(super) struct HousekeepingState {
    trimmed: Mutex<Trimmed>,
    online_noted: Mutex<i64>,
    /// Held by a count from its start to its end, and by whatever changes
    /// `counted` beside it: one at a time.
    counting: Mutex<()>,
    /// What [`Node::count_running`] keeps, from its first call. Only held to
    /// read or to set it, never while the store is waited for: it is asked for
    /// inside transactions.
    counted: Mutex<Option<Counted>>,
    event_retention_days: i64,
}

/// How far the running time is counted.
#[derive(Clone, Copy)]
struct Counted {
    /// The timer's running time then.
    since: Duration,
    /// The time retention goes by, then and as it was last stored.
    trusted: Trusted,
    saved: Trusted,
    /// The seconds counted for the held messages.
    ran: Ran,
    /// Those not stored yet for what is open ([`open_times::pass`]).
    unsaved: i64,
}

/// When a join whose invite was seen closed is next checked, in unix
/// seconds, and the wake of the worker that checks it
/// ([`Node::connect_worker`]).
#[derive(Default)]
pub(super) struct JoinsDue {
    at: Mutex<Option<i64>>,
    wake: Notify,
}

impl JoinsDue {
    fn at(&self) -> MutexGuard<'_, Option<i64>> {
        self.at.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl HousekeepingState {
    pub(super) fn of(config: &Config) -> Self {
        Self {
            trimmed: Mutex::new(Trimmed::default()),
            online_noted: Mutex::new(0),
            counting: Mutex::new(()),
            counted: Mutex::new(None),
            event_retention_days: config.event_retention_days,
        }
    }
}

impl<T: Transport + 'static, M: Timer + 'static> Node<T, M> {
    /// One housekeeping pass at the node's time (`_housekeeping`): a
    /// failure is logged, never answered.
    pub(super) async fn housekeep(&self) {
        self.count_running();
        let now = self.now_secs();
        if let Err(failure) = expire::expire(&Housekeeper(self), now).await {
            tracing::warn!(kind = ?failure.kind, reason = %failure.reason, "housekeeping_failed");
        }
        self.give_up_notices().await;
    }

    /// What follows each (re)connect (`Engine._on_connected`): a
    /// housekeeping pass, then the pending joins checked at the relay
    /// ([`check_joins`]), then the invites an earlier run left registering
    /// abandoned ([`crate::invites::abandon_unregistered_invites`]). Each
    /// logs its own failure by its kind and holds up nothing after it, so a
    /// check that fails never keeps an unregistered invite's secret to the
    /// next connect (where the Python's one `try` around the two does).
    pub(super) async fn on_connected(&self) {
        self.housekeep().await;
        self.check_joins(None).await;
        if let Err(e) = crate::invites::abandon_unregistered_invites(&self.invites_host()).await {
            // By its kind alone: its text may carry a relay's detail.
            let kind = match e {
                crate::groups::GroupError::Refused(_) => "Refused",
                crate::groups::GroupError::Failed(_) => "Failed",
                crate::groups::GroupError::Corrupt(_) => "Corrupt",
                crate::groups::GroupError::Locked => "Locked",
            };
            tracing::warn!(error = kind, "abandon_unregistered_failed");
        }
        // Last: nothing waits for its answer.
        self.ask_relay_time().await;
    }

    /// Check the pending joins at the relay ([`check_joins`]), and set when
    /// to check again. Those due by `ends` end. A failure is logged by its
    /// kind.
    pub(super) async fn check_joins(&self, ends: Option<i64>) {
        match check_joins(&Housekeeper(self), ends).await {
            Ok(due) => self.check_joins_at(due),
            Err(failure) => tracing::warn!(kind = ?failure.kind, "check_joins_failed"),
        }
    }

    /// Check the pending joins at `due` too, if it is before the time
    /// already set (`_check_joins_at`).
    pub(super) fn check_joins_at(&self, due: Option<i64>) {
        let Some(due) = due else { return };
        let mut at = self.joins_due.at();
        if at.is_none_or(|set| due < set) {
            *at = Some(due);
            self.joins_due.wake.notify_one();
        }
    }

    /// Wait for the time a pending join is due (`_joins_timer`), then for
    /// the drain, which may hold its Welcome ([`Self::drain_handled`]): the
    /// time every frame that had arrived by then is handled, `None` if the
    /// drain wasn't.
    async fn joins_due(&self) -> Option<i64> {
        loop {
            let due = *self.joins_due.at();
            let sleep = async {
                match due.map(|at| u64::try_from(at).unwrap_or(0)) {
                    Some(at) => {
                        let at = UNIX_EPOCH + Duration::from_secs(at);
                        self.timer.sleep_until(at).await;
                    }
                    None => std::future::pending().await,
                }
            };
            tokio::select! {
                () = self.joins_due.wake.notified() => {}
                () = sleep => {
                    let asked = self.now_secs();
                    return self.drain_handled().await.then_some(asked);
                }
            }
        }
    }

    /// Wait until a reconnect's drain is handled and so is every frame that
    /// had arrived by now (`_drain_handled`); `false` if they aren't within
    /// [`JOIN_CLOSED_GRACE_SECS`].
    async fn drain_handled(&self) -> bool {
        let (mark, _) = self.frames_counted();
        let end = u64::try_from(self.now_secs() + JOIN_CLOSED_GRACE_SECS).unwrap_or(0);
        let mut end = std::pin::pin!(
            self.timer
                .sleep_until(UNIX_EPOCH + Duration::from_secs(end))
        );
        loop {
            let mut pulsed = std::pin::pin!(self.pulsed());
            pulsed.as_mut().enable();
            if self.link_drained() && self.frames_counted().1 >= mark {
                return true;
            }
            tokio::select! {
                () = pulsed => {}
                () = &mut end => return false,
            }
        }
    }

    /// The connect worker: [`Node::on_connected`] once the link is up, and
    /// again each time it comes back. While it stays up, the joins whose
    /// invite was seen closed, or has expired, are checked again once their
    /// grace is over and the drain is handled, and end then if no Welcome
    /// came. A relay may never finish the drain, nor send a frame, so the
    /// joins whose Welcome it can't hold any more are ended meanwhile
    /// ([`Self::housekeep`]). While the link is down nothing is asked, and
    /// the next connect checks them.
    pub(super) async fn connect_worker(&self) {
        let mut link = self.link.connected_changes();
        loop {
            if *link.borrow_and_update() {
                self.on_connected().await;
            }
            loop {
                tokio::select! {
                    changed = link.changed() => {
                        // The link lives as long as the node: it never ends.
                        if changed.is_err() {
                            return;
                        }
                        break;
                    }
                    handled = self.joins_due() => {
                        if handled.is_some() {
                            *self.joins_due.at() = None;
                            self.check_joins(handled).await;
                        } else if self.link_connected() {
                            self.housekeep().await;
                        }
                    }
                }
            }
        }
    }

    /// Note the mailbox as read every [`ONLINE_EVERY`] while it is
    /// ([`Self::note_heard`]): without it, a node that was connected and
    /// idle for days, then killed or cut off, would count as offline since
    /// its last frame.
    pub(super) async fn online_worker(&self) {
        loop {
            // Sooner if the relay's clock can confirm ours by then.
            let confirms = super::lock(&self.housekeeping.counted)
                .and_then(|c| c.trusted.confirms_in())
                .and_then(|secs| u64::try_from(secs).ok())
                .map_or(ONLINE_EVERY, Duration::from_secs);
            self.timer
                .sleep_until(self.clock.now() + confirms.min(ONLINE_EVERY))
                .await;
            // Told first: a write that is saved ends what there is to tell.
            self.tell_unusable();
            self.note_heard();
            self.count_running();
            if self.retention_waits() {
                self.ask_relay_time().await;
            }
        }
    }

    /// Count the time that has really passed since the last call, for what
    /// runs from a time in the future ([`running::pass`]), noting what does
    /// now, for the leaves under way ([`leaves::pass`]), for the next notice of
    /// clocks that differ ([`clocks::pass`]), and for the time
    /// retention goes by ([`trusted`]). It writes only
    /// while there is something to count, and else once an hour. A failure is
    /// logged, and the time is counted by the next call.
    ///
    /// Never inside a store transaction: it opens its own, and another count may
    /// be waiting for the store.
    pub(super) fn count_running(&self) {
        if let Some(databases) = self.databases() {
            self.count_running_in(databases.store(), false);
        }
    }

    /// Whether retention doesn't believe the clock yet ([`trusted`]).
    pub(super) fn retention_waits(&self) -> bool {
        super::lock(&self.housekeeping.counted).is_some_and(|c| c.trusted.waits())
    }

    /// Take the relay's clock for retention, which waits for it, right after a
    /// count. If the two have agreed for long enough, the clock is believed and
    /// what is due is deleted ([`trusted`]).
    pub(super) async fn retention_heard(&self, relay: i64) {
        {
            let _one = super::lock(&self.housekeeping.counting);
            if let Some(counted) = super::lock(&self.housekeeping.counted).as_mut() {
                counted.trusted = counted.trusted.heard(relay);
            }
        }
        if self.retention_waits() {
            self.count_running();
        } else {
            self.housekeep().await;
        }
    }

    /// The time that retention deletes by: the clock's, unless that has just
    /// gone far ahead ([`trusted`]). Before anything was counted nothing is known
    /// of the clock: a time by which nothing is old.
    pub(super) fn retention_now(&self) -> i64 {
        self.counted_to(self.reading())
            .map_or(0, |(trusted, _)| trusted.at)
    }

    /// Whether the clock is believed ([`trusted`]), as far as is known: also
    /// while the store fails and nothing can be counted in it.
    pub(super) fn believes_clock(&self) -> bool {
        self.counted_to(self.reading())
            .is_some_and(|(trusted, _)| !trusted.waits())
    }

    /// What is counted, with the clock `at` then, and what has run since the last
    /// count.
    fn counted_to(&self, at: Reading) -> Option<(Trusted, Ran)> {
        let c = (*super::lock(&self.housekeeping.counted))?;
        let ran = at.running.saturating_sub(c.since).as_secs();
        let ran = i64::try_from(ran).unwrap_or(i64::MAX);
        let trusted = c.trusted.step(at.now, ran);
        Some((trusted, c.ran.after(c.trusted, trusted, ran)))
    }

    /// What the age of a held message goes by `at` then, in a transaction.
    pub(super) fn held_times(
        &self,
        tx: &dyn Tx,
        at: Reading,
    ) -> Result<held_times::Times, StorageError> {
        let now = at.now;
        let (trusted, ran) = if let Some(counted) = self.counted_to(at) {
            counted
        } else {
            // As the first count will have it.
            let before = trusted::load(tx)?;
            let trusted = before.map_or(Trusted::unknown(now), |t| t.step(now, 0));
            (trusted, held_from_store(tx, before, trusted, 0)?)
        };
        Ok(held_times::Times { now, trusted, ran })
    }

    /// Forget what is only in memory of the count, as a new process has.
    #[cfg(test)]
    pub(super) fn forget_count(&self) {
        *super::lock(&self.housekeeping.counted) = None;
    }

    /// Whether a count is under way, which may wait for the store.
    #[cfg(test)]
    pub(super) fn is_counting(&self) -> bool {
        self.housekeeping.counting.try_lock().is_err()
    }

    /// Believe the clock as it is: a test that moves it stands for time that
    /// has passed.
    #[cfg(test)]
    pub(super) fn believe_clock(&self) {
        let at = self.reading();
        let trusted = Trusted::clock(at.now);
        let ran = super::lock(&self.housekeeping.counted).map_or(Ran::default(), |c| c.ran);
        *super::lock(&self.housekeeping.counted) = Some(Counted {
            since: at.running,
            trusted,
            saved: trusted,
            ran,
            unsaved: 0,
        });
    }

    /// [`Self::count_running`] in `store`; the `stop`, which has taken it, stores
    /// all of it.
    pub(super) fn count_running_in(&self, store: &SqlCipherStorage, stop: bool) {
        let _one = super::lock(&self.housekeeping.counting);
        let last = *super::lock(&self.housekeeping.counted);
        let done = store.transaction(|tx| {
            // Not before the store was waited for: a message held meanwhile
            // would be noted later than it is counted to.
            let Reading { now, running } = self.reading();
            let since = last.map_or(running, |c| c.since);
            // Whole seconds; the rest is left for the next.
            let ran = running.saturating_sub(since).as_secs();
            let secs = i64::try_from(ran).unwrap_or(i64::MAX);
            let since = since + Duration::from_secs(ran);
            running::pass(tx, now, secs)?;
            let unsaved = last.map_or(0, |c| c.unsaved).saturating_add(secs);
            let stored = open_times::pass(tx, now, unsaved, stop)?;
            let counted = |trusted, saved, ran| Counted {
                since,
                trusted,
                saved,
                ran,
                unsaved: if stored { 0 } else { unsaved },
            };
            leaves::pass(tx, secs)?;
            asking::pass(tx, secs)?;
            clocks::pass(tx, secs)?;
            let stored = match last {
                Some(c) => Some((c.trusted, c.saved)),
                None => trusted::load(&*tx)?.map(|t| (t, t)),
            };
            let Some((before, saved)) = stored else {
                let trusted = Trusted::unknown(now);
                trusted::save(tx, trusted)?;
                let held = held_from_store(&*tx, None, trusted, secs)?;
                count_held(tx, held, now);
                return Ok(counted(trusted, trusted, held));
            };
            let trusted = before.step(now, secs);
            let held = match last {
                Some(c) => c.ran.after(before, trusted, secs),
                None => held_from_store(&*tx, Some(before), trusted, secs)?,
            };
            count_held(tx, held, now);
            if !trusted.differs(saved) {
                return Ok(counted(trusted, saved, held));
            }
            trusted::save(tx, trusted)?;
            Ok(counted(trusted, trusted, held))
        });
        match done {
            Ok(counted) => {
                *super::lock(&self.housekeeping.counted) = Some(counted);
            }
            Err(failure) => {
                tracing::warn!(error = %failure, "count_running_failed");
            }
        }
    }

    /// Note the mailbox as read until the relay was last heard, if the link
    /// is up and its reconnect's drain handled. Not until now: a machine that
    /// slept for days wakes with its link still up, and what the relay
    /// dropped meanwhile must be warned of. A failure is logged.
    pub(super) fn note_heard(&self) {
        if !self.link_drained() {
            return;
        }
        let Some(heard) = self.link.heard() else {
            return;
        };
        let at = unix_secs(heard);
        {
            let mut noted = self.online_noted();
            if at <= *noted {
                return;
            }
            *noted = at;
        }
        if let Err(failure) = self.tx(|tx| kv::set(tx, LAST_ONLINE, &at.to_string())) {
            tracing::warn!(reason = %failure.reason, "note_online_failed");
        }
    }

    /// The time last noted.
    fn online_noted(&self) -> MutexGuard<'_, i64> {
        self.housekeeping
            .online_noted
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    /// The join secrets' lock, for a sweep: a join being started is waited
    /// for.
    pub(super) fn sweeping_join_secrets(&self) -> MutexGuard<'_, ()> {
        match self.invites.join_secrets.try_lock() {
            Ok(held) => held,
            Err(std::sync::TryLockError::Poisoned(e)) => e.into_inner(),
            Err(std::sync::TryLockError::WouldBlock) => {
                #[cfg(test)]
                if let Some(blocked) = super::lock(&self.invites.hooks.blocked).as_ref() {
                    let _ = blocked.send("blocked");
                }
                super::lock(&self.invites.join_secrets)
            }
        }
    }

    /// Delete the secret `name`, unless it is a join's and that join is
    /// pending: the same invite was accepted again since the deletion was
    /// decided, and its new join keeps its secret under the same name.
    /// Whether it was deleted. The join is read and the secret deleted under
    /// the join secrets' lock, so a join being started is waited for.
    ///
    /// Only a join's name comes back: an invite's own (`invite/<id>`) is
    /// random, and its secret is kept once, when it is made.
    ///
    /// # Errors
    ///
    /// The store's; within, the keystore's.
    pub(super) fn delete_ended(&self, name: &str) -> Result<Result<bool, KeyStoreError>, Failure> {
        let Some(invite_id) = name.strip_prefix("join/") else {
            return Ok(self.keys().delete(name).map(|_| true));
        };
        let _sweeping = self.sweeping_join_secrets();
        match self.tx(|tx| invites::join_status(tx, invite_id))? {
            Some((status, _)) if status == "pending" => Ok(Ok(false)),
            _ => Ok(self.keys().delete(name).map(|_| true)),
        }
    }

    /// Delete the secrets of joins that ended (`_forget_join_secrets`,
    /// SPEC §6.3): each joined, failed or expired join's `join/<invite_id>`;
    /// a pending join's stays. One the keystore can't delete now is kept
    /// for a later pass ([`expire::forget_secret`]). The ended joins are
    /// read and their secrets deleted under the join secrets' lock, so a
    /// join being started meanwhile (an invite accepted again while its old
    /// join reads as ended) waits, or is waited for, and keeps its secret.
    ///
    /// # Errors
    ///
    /// The store's, or a name the keystore refuses (a bug): the secrets
    /// after it wait for the next call.
    pub(super) fn forget_join_secrets(&self) -> Result<(), Failure> {
        let _sweeping = self.sweeping_join_secrets();
        let host = Housekeeper(self);
        for invite_id in host.tx(|tx| invites::joined_invites(tx))? {
            expire::forget_secret(&host, &format!("join/{invite_id}"))?;
        }
        Ok(())
    }

    /// Note the mailbox as read (`_note_online`): at most once a
    /// [`ONLINE_NOTE_SECS`] unless `force`d (a reconnect's drain completed).
    /// Read until the relay was last heard, as in [`Self::note_heard`]: what
    /// came before the machine slept may be handled only once it is awake.
    /// Until now where the host can't tell.
    ///
    /// # Errors
    ///
    /// The store's failure.
    pub(super) fn note_online(&self, force: bool) -> Result<(), Failure> {
        let now = self.now_secs();
        let heard = self.link.heard().map(unix_secs);
        let now = heard.map_or(now, |at| at.min(now));
        {
            let mut noted = self.online_noted();
            if !force && now - *noted < ONLINE_NOTE_SECS {
                return Ok(());
            }
            *noted = now;
        }
        self.tx(|tx| kv::set(tx, LAST_ONLINE, &now.to_string()))
    }
}

/// The count for the held messages after a start: as it was stored, and what has
/// passed since that, `before` being the trusted time that was stored.
fn held_from_store(
    tx: &dyn Tx,
    before: Option<Trusted>,
    trusted: Trusted,
    secs: i64,
) -> Result<Ran, StorageError> {
    let (ran, clock) = held_times::stored(tx)?;
    // Nothing known of the clock: it isn't believed.
    let before = before.unwrap_or(trusted);
    // Without a count there is nothing it could have been counted from.
    let before = clock.map_or(trusted, |clock| before.at_clock(clock));
    let ran = ran.after(before, trusted, secs);
    // Put back since: how long it was off can't be told.
    if clock.is_some_and(|clock| trusted.was_put_back(clock)) {
        return Ok(ran.after_unknown());
    }
    Ok(ran)
}

/// Store the count for the held messages, in a step of its own: messages that
/// can't be read keep no permission from being counted.
fn count_held(tx: &mut dyn Tx, ran: Ran, now: i64) {
    if let Err(failure) = savepoint(tx, |tx| held_times::count(tx, ran, now)) {
        tracing::warn!(error = %failure, "count_held_failed");
    }
}

/// `at` in unix seconds.
fn unix_secs(at: SystemTime) -> i64 {
    let at = at.duration_since(UNIX_EPOCH).unwrap_or_default();
    i64::try_from(at.as_secs()).unwrap_or(i64::MAX)
}

/// The pass's host over the node.
struct Housekeeper<'n, T: Transport + 'static, M: Timer + 'static>(&'n Node<T, M>);

impl<T: Transport + 'static, M: Timer + 'static> Housekeeper<'_, T, M> {
    fn tx<R>(&self, f: impl FnOnce(&mut dyn Tx) -> Result<R, StorageError>) -> Result<R, Failure> {
        self.0.tx(f)
    }

    /// A setting of the group's safety policy, else `default`; the default
    /// too for a group whose settings can't be read, so one group's can't
    /// keep the others' retention from running.
    fn knob(&self, group_id: &str, name: &str, default: i64) -> i64 {
        self.0
            .tx(|tx| {
                self.0
                    .safety
                    .settings(tx, group_id)
                    .map_err(|_| StorageError::Backend("settings".into()))
            })
            .map_or(default, |settings| {
                super::failed::knob(&settings, name, default)
            })
    }
}

impl<T: Transport + 'static, M: Timer + 'static> CheckJoinsHost for Housekeeper<'_, T, M> {
    fn now(&self) -> i64 {
        self.0.now_secs()
    }

    fn kv_get(&self, key: &str) -> Result<Option<String>, Failure> {
        self.tx(|tx| kv::get(tx, key))
    }

    fn kv_set(&self, key: &str, value: &str) -> Result<(), Failure> {
        self.tx(|tx| kv::set(tx, key, value))
    }

    fn pending_joins(&self) -> Result<Vec<PendingJoin>, Failure> {
        Expiring::pending_joins(self)
    }

    fn invite_meta<'a>(&'a self, invite_id: &'a str) -> BoxFuture<'a, Result<Json, RelayError>> {
        Box::pin(async move {
            let meta = self.0.rest().invite_meta(invite_id).await?;
            Ok(Json::from(&meta))
        })
    }

    fn join_status(&self, invite_id: &str) -> Result<Option<(String, Option<String>)>, Failure> {
        self.tx(|tx| invites::join_status(tx, invite_id))
    }

    fn fail_join(&self, invite_id: &str, status: &str, data: Json) -> Result<bool, Failure> {
        self.end_join(invite_id, status, &data)
    }

    /// Not under the join secrets' lock: the relay answers this invite as
    /// closed or it expired, so no accept of it again reaches the join's
    /// start.
    fn forget_secret(&self, name: &str) -> Result<(), Failure> {
        expire::forget_secret(self, name)
    }
}

impl<T: Transport + 'static, M: Timer + 'static> Housekeeper<'_, T, M> {
    /// End a join that is still pending, and tell the human, in one
    /// transaction. Whether it was pending.
    fn end_join(&self, invite_id: &str, status: &str, data: &Json) -> Result<bool, Failure> {
        self.0.transact(None, |t| {
            let pending = t.stored(|tx| invites::end_pending_join(tx, invite_id, status))?;
            if pending {
                t.emit(None, "join_failed", None, data)?;
            }
            t.failpoints("join_end")?;
            Ok(pending)
        })
    }
}

impl<T: Transport + 'static, M: Timer + 'static> Expiring for Housekeeper<'_, T, M> {
    fn connected(&self) -> bool {
        self.0.link_connected()
    }

    fn note_online(&self) -> Result<(), Failure> {
        self.0.note_online(false)
    }

    fn kv_get(&self, key: &str) -> Result<Option<String>, Failure> {
        self.tx(|tx| kv::get(tx, key))
    }

    fn kv_set(&self, key: &str, value: &str) -> Result<(), Failure> {
        self.tx(|tx| kv::set(tx, key, value))
    }

    /// A name the keystore refuses is a bug; any other failure is its
    /// state, and the secret is kept for a later pass
    /// (`_deletion_deferred`).
    fn delete_secret(&self, name: &str) -> Result<(), Undeleted> {
        match self.0.keys().delete(name) {
            Ok(_) => Ok(()),
            Err(KeyStoreError::Name) => Err(Undeleted::Refused),
            Err(KeyStoreError::Backend(_) | KeyStoreError::Unwritten) => Err(Undeleted::Deferred),
        }
    }

    fn delete_kept(&self, name: &str) -> Result<bool, Undeleted> {
        match self.0.delete_ended(name) {
            Ok(Ok(deleted)) => Ok(deleted),
            Ok(Err(KeyStoreError::Name)) => Err(Undeleted::Refused),
            Ok(Err(KeyStoreError::Backend(_) | KeyStoreError::Unwritten)) => {
                Err(Undeleted::Deferred)
            }
            Err(_) => {
                // Not known whether a join needs it: it stays on the list.
                tracing::warn!(error = "StorageError", "kept_secret_not_deleted");
                Ok(false)
            }
        }
    }

    fn change_kept(&self, change: &dyn Fn(&mut Vec<String>)) -> Result<(), Failure> {
        self.tx(|tx| {
            let mut names = expire::names_in(kv::get(tx, KEPT_SECRETS)?)
                .map_err(|_| StorageError::Corrupt(format!("kv.{KEPT_SECRETS}")))?;
            change(&mut names);
            kv::set(tx, KEPT_SECRETS, &expire::names_json(&names))
        })
    }

    fn open_invites(&self) -> Result<Vec<Invite>, Failure> {
        Ok(self
            .tx(|tx| invites::invites(tx, "open"))?
            .into_iter()
            .map(|i| Invite {
                invite_id: i.invite_id,
                expires_at: i.expires_at,
            })
            .collect())
    }

    fn expire_invite(&self, invite_id: &str) -> Result<(), Failure> {
        self.tx(|tx| invites::set_invite_status(tx, invite_id, "expired"))
    }

    /// Their rows go, then the ledger in memory is read again if any went
    /// (`_forget_invite_requests`).
    fn forget_invite_requests(&self, invite_ids: &[String]) -> Result<(), Failure> {
        let mut forgotten = 0;
        let mut failed = None;
        for invite_id in invite_ids {
            match self.tx(|tx| invites::join_ledger_forget(tx, invite_id)) {
                Ok(n) => forgotten += n,
                Err(e) => {
                    failed = Some(e);
                    break;
                }
            }
        }
        // Even after a failure: what went before it is gone from the store.
        if forgotten > 0 {
            self.0.joins.reload();
        }
        failed.map_or(Ok(()), Err)
    }

    fn pending_joins(&self) -> Result<Vec<PendingJoin>, Failure> {
        Ok(self
            .tx(|tx| invites::pending_joins(tx))?
            .into_iter()
            .map(|j| PendingJoin {
                expires_at: j.meta.get("expires_at").map(Value::from),
                invite_id: j.invite_id,
            })
            .collect())
    }

    fn expire_join(&self, invite_id: &str) -> Result<(), Failure> {
        let data = Json::Object(vec![
            ("invite_id".into(), Json::String(invite_id.to_owned())),
            ("reason".into(), Json::String("expired".into())),
        ]);
        self.end_join(invite_id, "expired", &data).map(drop)
    }

    fn check_joins_at(&self, due: i64) {
        self.0.check_joins_at(Some(due));
    }

    /// Whether frames are parked for a Welcome that may come.
    fn parked(&self) -> bool {
        self.0.any_parked()
    }

    fn may_join(&self) -> Result<bool, Failure> {
        Ok(crate::receive::Lookups::may_join(self.0))
    }

    /// No join can come any more: the parked frames go, unacked, for the
    /// relay to deliver again.
    fn clear_parked(&self) {
        self.0.clear_parked();
    }

    // These four delete by the time that a jump of the clock doesn't move.
    fn forget_old(&self, _now: i64) -> Result<(), Failure> {
        retention::forget(self, self.0.retention_now())
    }

    /// The store's expired entries, and the ledger's in memory with them,
    /// under its lock: no request sees one without the other.
    fn purge_join_ledger(&self, _now: i64) -> Result<(), Failure> {
        let now = self.0.retention_now();
        self.tx(|tx| self.0.joins.purge(tx, now))
    }

    fn expire_held(&self) -> BoxFuture<'_, Result<(), Failure>> {
        Box::pin(std::future::ready(self.0.expire_held()))
    }

    /// At most once a minute (`SafetyPolicy.purge`).
    fn purge_safety(&self) -> Result<(), Failure> {
        let now = self.0.now_secs();
        // Also what "a minute ago" is measured by: a wait that ends is due.
        let kept_from = self.0.retention_now();
        let days = self.0.kept.audit_retention_days;
        // The counters' lock is never held across a store transaction: a
        // message's transaction takes it inside its own (store, then lock).
        // The groups' windows are read between the two holds; a group
        // counted meanwhile is pruned by the default window, which keeps
        // what it just counted.
        let counters = self.0.violations();
        let groups = {
            let mut held = counters.lock().unwrap_or_else(PoisonError::into_inner);
            if !held.purge_due(kept_from) {
                return Ok(());
            }
            held.groups()
        };
        let windows: std::collections::BTreeMap<String, i64> = groups
            .into_iter()
            .map(|g| {
                let window = self.window(&g);
                (g, window)
            })
            .collect();
        counters
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .prune(now, &|group| {
                windows.get(group).copied().unwrap_or(DEFAULT_WINDOW)
            });
        violations::purge_stored(kept_from, days, self)
    }

    /// At most once a minute (`_trim_tables`).
    fn trim_tables(&self, _now: i64) -> Result<(), Failure> {
        let now = self.0.retention_now();
        let days = self.0.housekeeping.event_retention_days;
        let mut trimmed = self
            .0
            .housekeeping
            .trimmed
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        retention::trim(self, now, days, &mut trimmed).map(drop)
    }
}

impl<T: Transport + 'static, M: Timer + 'static> Forgetting for Housekeeper<'_, T, M> {
    fn forget_hops(&self, before: i64) -> Result<(), Failure> {
        self.tx(|tx| inbox::forget_hops(tx, before))
    }

    fn journal_purge(&self, before: i64) -> agentconnect_core::Result<u64> {
        let databases = self
            .0
            .databases()
            .ok_or(agentconnect_core::Error::Internal("stopped"))?;
        let client = databases
            .client()
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        client.journal_purge(u64::try_from(before).unwrap_or(0))
    }
}

impl<T: Transport + 'static, M: Timer + 'static> Trimming for Housekeeper<'_, T, M> {
    fn events_purge(&self, before: i64, keep: i64) -> Result<(), Failure> {
        self.tx(|tx| events::purge(tx, before, keep))
    }

    fn attempts_purge(&self, before: i64) -> Result<(), Failure> {
        self.tx(|tx| attempts::purge(tx, before))
    }

    fn journal_keys(&self) -> Option<Vec<String>> {
        let databases = self.0.databases()?;
        let client = databases
            .client()
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let entries = client
            .journal_pending()
            .inspect_err(|e| tracing::warn!(error = e.kind().as_str(), "inbox_purge_skipped"))
            .ok()?;
        Some(entries.into_iter().map(|e| e.key).collect())
    }

    fn purge_settled_inbox(&self, before: i64, keep: &[String]) -> Result<(), Failure> {
        self.tx(|tx| inbox::purge_settled(tx, before, keep).map(drop))
    }

    fn purge_settled(&self, before: i64) -> Result<(), Failure> {
        self.tx(|tx| settled::purge(tx, before))
    }

    fn checkpoint(&self) -> Result<bool, Failure> {
        let databases = self.0.databases().ok_or_else(|| storage("stopped"))?;
        databases.store().checkpoint().map_err(storage)
    }
}

impl<T: Transport + 'static, M: Timer + 'static> Purging for Housekeeper<'_, T, M> {
    fn window(&self, group_id: &str) -> i64 {
        self.knob(group_id, "violation_window_secs", DEFAULT_WINDOW)
    }

    fn transcript_retention_days(&self, group_id: &str) -> i64 {
        self.knob(
            group_id,
            "transcript_retention_days",
            DEFAULT_TRANSCRIPT_DAYS,
        )
    }

    fn task_states_purge(&self, before: i64) -> Result<(), Failure> {
        self.tx(|tx| policy::task_states_purge(tx, before))
    }

    fn audit_purge(&self, before: i64, keep: i64) -> Result<(), Failure> {
        self.tx(|tx| policy::audit_purge(tx, before, keep))
    }

    fn transcript_groups(&self) -> Result<Vec<String>, Failure> {
        self.tx(|tx| policy::transcript_groups(tx))
    }

    fn transcript_purge(&self, group_id: &str, before: i64) -> Result<(), Failure> {
        self.tx(|tx| policy::transcript_purge(tx, group_id, before))
    }
}

#[cfg(test)]
pub(super) mod tests;
