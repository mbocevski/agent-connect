//! Held messages on the node (ADR-011 phase 2g; the engine's holds): the
//! host of [`crate::held`] over one of the node's transactions, and a
//! received message held for the human ([`hold_inbound`], from the
//! message's effects).
//!
//! What a hold writes (its row, `message_held`) is in that transaction, so
//! it commits or rolls back with the message; the event is handed to the
//! adapters once it commits.
//!
//! The held-items timer ([`Node::held_worker`]) drops what is past its
//! window ([`Node::expire_held`]), traffic or not, so a held message's
//! plaintext doesn't outlive it.
//!
//! The human's routes ([`super::api::held`]) decide a held item in one of
//! these transactions too: an approved message goes back to the adapters'
//! queue, and an approved send to the outbox.

use std::future::ready;
use std::sync::Arc;
use std::time::{Duration, UNIX_EPOCH};

use serde_json::Value;

use super::Node;
use super::inbound::{Stored, storage};
use super::tx::InTx;
use crate::admissions::{Admissions, Instance};
use crate::deliver::Checked;
use crate::held::{self, Held, HeldRoutes, Holding, ToHold};
use crate::inbound::{BoxFuture, Failure};
use crate::platform::{StorageError, Timer, Transport, Tx};
use crate::policy::HOLDABLE_KINDS;
use crate::pyjson::Json;
use crate::store::held::{self as table, HeldPartial, HeldRow};
use crate::store::policy::{AuditRow, audit_add};
use crate::store::{self, groups, held_times, inbox, outbox, tasks};

/// How often, at most, the running time is stored for the held messages while
/// their age goes by it.
const COUNT_EVERY_SECS: i64 = 60;

/// The held messages' host over one of the node's transactions.
pub(super) struct NodeHolds<'b, 'a, T: Transport + 'static, M: Timer + 'static> {
    t: &'b InTx<'a, T, M>,
    /// Why, in the audit rows of what it drops.
    reason: &'static str,
}

impl<'b, 'a, T: Transport + 'static, M: Timer + 'static> NodeHolds<'b, 'a, T, M> {
    /// Over `t`.
    pub(super) fn new(t: &'b InTx<'a, T, M>) -> Self {
        Self { t, reason: "" }
    }

    /// Over `t`, with `reason` in the audit rows.
    pub(super) fn because(t: &'b InTx<'a, T, M>, reason: &'static str) -> Self {
        Self { t, reason }
    }

    fn stored<R>(
        &self,
        f: impl FnOnce(&mut dyn crate::platform::Tx) -> Result<R, StorageError>,
    ) -> Result<R, Failure> {
        self.t.stored(f)
    }

    /// `rows` with the end of each window by the clock as it is now
    /// ([`held_times::end`]). Every held row is read through here, so that what is
    /// shown, approved and dropped agrees.
    fn ending(&self, rows: Vec<HeldRow>) -> Result<Vec<HeldRow>, Failure> {
        self.stored(|tx| self.t.node.held_ending(&*tx, self.t.now_secs(), rows))
    }

    /// Whether nobody knows if the window of `hold_id` has passed
    /// ([`held_times::unsure`]).
    fn is_unsure(&self, hold_id: &str) -> Result<bool, Failure> {
        let now = self.t.now_secs();
        self.stored(|tx| {
            let times = self.t.node.held_times(&*tx, now)?;
            match table::held(tx, hold_id)? {
                Some(row) => held_times::unsure(&*tx, &row, &times),
                None => Ok(false),
            }
        })
    }

    /// The human's list or view of held messages, `shown`, with
    /// `group_ended: true` on each of a group that this instance is no longer
    /// in, and `clock_unsure: true` on each that can't be approved for now
    /// ([`held_times::unsure`]), and with who sent it ([`Self::with_senders`]).
    pub(super) fn marked(&self, shown: &mut [Json]) -> Result<(), Failure> {
        self.with_senders(shown)?;
        for item in shown {
            let Json::Object(fields) = item else { continue };
            if let Some((_, Json::String(group))) = fields.iter().find(|(k, _)| k == "group_id")
                && !HeldRoutes::group_active(self, group)?
            {
                fields.push(("group_ended".into(), Json::Bool(true)));
            }
            let Some((_, Json::String(id))) = fields.iter().find(|(k, _)| k == "hold_id") else {
                continue;
            };
            if self.stored(|tx| table::held_status(tx, id))?.as_deref() == Some("pending")
                && self.is_unsure(id)?
            {
                fields.push(("clock_unsure".into(), Json::Bool(true)));
            }
        }
        Ok(())
    }

    /// The held messages `shown`, each with who sent it and in which state that
    /// device is.
    pub(super) fn with_senders(&self, shown: &mut [Json]) -> Result<(), Failure> {
        for item in shown {
            let Json::Object(fields) = item else { continue };
            let from = self.sent_from(fields)?;
            fields.extend(from);
        }
        Ok(())
    }

    /// Who sent the held item with these `fields`, as its delivery says it
    /// ([`super::deliveries::known_sender`]), and whether the device that sent
    /// it is gone from the group. The device goes by its mailbox too: whoever
    /// holds the identity's key can choose the `instance` that an item names.
    /// One whose mailbox isn't known, as of an item set aside, isn't verified.
    /// Nothing for an item whose sender couldn't be read.
    fn sent_from(&self, fields: &[(String, Json)]) -> Result<Vec<(String, Json)>, Failure> {
        let text = |key: &str| text_of(fields.iter().find(|(k, _)| k == key).map(|(_, v)| v));
        let (id, group, identity) = (text("hold_id"), text("group_id"), text("sender"));
        if identity.is_empty() {
            return Ok(Vec::new());
        }
        let me = self.t.node.me();
        let active = HeldRoutes::group_active(self, group)?;
        self.stored(|tx| {
            let row = match table::held_status(tx, id)?.as_deref() {
                Some("pending") => table::held(tx, id)?.and_then(|row| row.inbox_seq),
                _ => None,
            };
            let row = match row.map_or(Ok(None), |seq| inbox::get(tx, seq)) {
                // One damaged row hides no other held message.
                Err(StorageError::Corrupt(_)) => None,
                row => row?,
            };
            let (mailbox, delivery) = match row {
                Some(row) => (Some(row.sender), row.delivery),
                None => (None, None),
            };
            // An own send names no instance: it is this one's.
            let own = text("direction") == "out";
            let from = Instance {
                identity: identity.to_owned(),
                instance_id: if own {
                    self.t.node.instance().cert().instance_id_hex()
                } else {
                    text("instance").to_owned()
                },
                mailbox_id: if own {
                    self.t.node.mailbox()
                } else {
                    mailbox.clone().unwrap_or_default()
                },
            };
            let known = super::deliveries::known_sender(tx, group, &from, &me)?;
            let verified = known.as_ref().is_some_and(|m| m.verified);
            let new = known.as_ref().map_or(Some(false), |m| m.new_since_verified);
            let (name, name_when_verified, verified_name_recorded) = match known {
                Some(known) => (
                    known.display_name,
                    known.name_when_verified,
                    known.verified_name_recorded,
                ),
                None => (
                    match delivery
                        .as_ref()
                        .and_then(|d| d.get("sender")?.get("display_name"))
                    {
                        Some(Json::String(name)) => Some(name.clone()),
                        _ => None,
                    },
                    None,
                    true,
                ),
            };
            let gone = held::is_gone(id)
                || (active
                    && !own
                    && mailbox.is_some()
                    && !store::admissions::load(tx, group)?.in_group(&from));
            let (trust, anchor) = super::decide::trust_of(tx, group, identity, verified)?;
            let name = name.as_deref().and_then(crate::names::clean);
            let short_id = crate::names::identity_short_id(identity).unwrap_or_default();
            let mut out: Vec<(String, Json)> = [
                ("display_name", name.map_or(Json::Null, Json::String)),
                ("short_id", Json::String(short_id)),
                ("self", Json::Bool(identity == me)),
                ("verified", Json::Bool(verified)),
                ("trust", Json::String(trust)),
                ("anchor", anchor.map_or(Json::Null, Json::String)),
                ("new_since_verified", new.map_or(Json::Null, Json::Bool)),
                ("device_gone", Json::Bool(gone)),
            ]
            .map(|(key, value)| (key.to_owned(), value))
            .into();
            if !gone {
                if let Some(was) = name_when_verified {
                    out.push(("name_when_verified".into(), Json::String(was)));
                }
                if !verified_name_recorded {
                    out.push(("verified_name_recorded".into(), Json::Bool(false)));
                }
            }
            Ok(out)
        })
    }
}

impl<T: Transport + 'static, M: Timer + 'static> Node<T, M> {
    /// `rows`, pending ones, with the end of each window by the clock at `now`.
    pub(super) fn held_ending(
        &self,
        tx: &dyn Tx,
        now: i64,
        mut rows: Vec<HeldRow>,
    ) -> Result<Vec<HeldRow>, StorageError> {
        let times = self.held_times(tx, now)?;
        for item in &mut rows {
            item.expires_at = held_times::end(tx, item, &times)?;
        }
        Ok(rows)
    }
}

/// A step's failure, so a savepoint can report its own as the store's.
struct Step(Failure);

impl From<StorageError> for Step {
    fn from(e: StorageError) -> Self {
        Self(e.failure())
    }
}

impl<T: Transport + 'static, M: Timer + 'static> Holding for NodeHolds<'_, '_, T, M> {
    fn now(&self) -> i64 {
        self.t.now_secs()
    }

    /// A savepoint in the message's transaction.
    fn in_transaction(
        &self,
        body: &mut dyn FnMut() -> Result<Vec<Json>, Failure>,
    ) -> Result<Vec<Json>, Failure> {
        store::borrowed_savepoint(|op| op(&mut **self.t.lend()), || body().map_err(Step))
            .map_err(|Step(f)| f)
    }

    fn held_items(&self) -> Result<Vec<Held>, Failure> {
        Ok(self.held_rows()?.iter().map(held::held_of).collect())
    }

    fn held_read(&self) -> Result<(Vec<Held>, Vec<HeldPartial>), Failure> {
        let read = self.stored(|tx| table::held_read(tx, "pending"))?;
        let rows = self.ending(read.rows)?;
        Ok((rows.iter().map(held::held_of).collect(), read.unreadable))
    }

    fn set_held_status(&self, hold_id: &str, status: &str) -> Result<bool, Failure> {
        self.stored(|tx| table::set_held_status(tx, hold_id, status))
    }

    fn inbox_state(&self, seq: i64) -> Result<Option<String>, Failure> {
        self.stored(|tx| inbox::row_state(tx, seq))
    }

    fn set_inbox_state(&self, seq: i64, state: &str) -> Result<(), Failure> {
        self.stored(|tx| inbox::set_state(tx, seq, state))
    }

    /// Nothing for a group that has ended: no update of the task follows.
    fn reject_task(&self, group_id: &str, sender: &str, task_id: &str) -> Result<(), Failure> {
        if !HeldRoutes::group_active(self, group_id)? {
            return Ok(());
        }
        let now = self.t.now_secs();
        self.stored(|tx| tasks::set_task_state(tx, group_id, sender, task_id, "rejected", now))
    }

    /// `_audit_hold`: a metadata-only row, with this host's reason if any.
    fn audit(&self, item: &Held, decision: &str) -> Result<(), Failure> {
        let row = AuditRow {
            group_id: &item.group_id,
            at: self.t.now_secs(),
            direction: &item.direction,
            sender: &item.sender,
            msg_id: &item.msg_id,
            kind: &item.kind,
            size: item.size,
            decision,
            reason: self.reason,
            names: None,
        };
        let keep = self.t.node.kept.audit;
        self.stored(|tx| audit_add(tx, &row, keep))
    }

    /// Recorded in the transaction and handed on once it commits: nothing
    /// is left for the caller to tell.
    fn record(
        &self,
        group_id: Option<&str>,
        kind: &str,
        cause: &str,
        data: &Json,
    ) -> Result<Option<Json>, Failure> {
        let mut tx = self.t.lend();
        self.t
            .emit_with(&mut **tx, group_id, kind, Some(cause), data)?;
        Ok(None)
    }

    /// Once the transaction commits: a hold rolled back wakes nothing.
    fn wake(&self) {
        let wake = Arc::clone(&self.t.node.held_wake);
        crate::after_commit::after_commit(Box::new(move || wake.notify_one()));
    }

    /// Once the outermost transaction commits (`_checkpoint_decided`): the
    /// decided content doesn't stay in the store's write-ahead log. Best
    /// effort, never waiting for another connection; a failure is logged
    /// by its kind only, and the decision stands.
    fn checkpoint(&self) {
        // The transaction under way holds the databases: they are there.
        let databases = self.t.node.databases();
        crate::after_commit::after_commit(Box::new(move || {
            if databases.is_some_and(|d| d.store().checkpoint().is_err()) {
                tracing::warn!(error = "StorageError", "held_checkpoint_failed");
            }
        }));
    }

    /// Never asked: [`Holding::record`] leaves nothing to tell.
    fn notify<'a>(&'a self, _: &'a Json) -> BoxFuture<'a, Result<(), Failure>> {
        Box::pin(ready(Ok(())))
    }
}

impl<T: Transport + 'static, M: Timer + 'static> HeldRoutes for NodeHolds<'_, '_, T, M> {
    fn held_row(&self, hold_id: &str) -> Result<Option<HeldRow>, Failure> {
        let row = self.stored(|tx| table::held(tx, hold_id))?;
        Ok(self.ending(row.into_iter().collect())?.pop())
    }

    fn held_rows(&self) -> Result<Vec<HeldRow>, Failure> {
        let rows = self.stored(|tx| table::held_items(tx, "pending"))?;
        self.ending(rows)
    }

    fn held_status(&self, hold_id: &str) -> Result<Option<String>, Failure> {
        self.stored(|tx| table::held_status(tx, hold_id))
    }

    fn set_aside_rows(&self) -> Result<Vec<HeldPartial>, Failure> {
        self.stored(|tx| table::held_listed(tx, "failed"))
    }

    fn add_held(&self, item: &HeldRow) -> Result<(), Failure> {
        let now = self.t.now_secs();
        self.stored(|tx| {
            table::add_held(tx, item)?;
            let ran = self.t.node.held_times(&*tx, now)?.ran;
            held_times::note(tx, &item.hold_id, ran, now)
        })
    }

    /// Asked before an approval: a lost note is made again first
    /// ([`held_times::renote`]).
    fn unsure(&self, hold_id: &str) -> Result<bool, Failure> {
        let now = self.t.now_secs();
        self.stored(|tx| {
            let times = self.t.node.held_times(&*tx, now)?;
            match table::held(tx, hold_id)? {
                Some(row) => held_times::renote(tx, &row, &times),
                None => Ok(()),
            }
        })?;
        self.is_unsure(hold_id)
    }

    /// The group's safety settings' `approval_ttl_secs`.
    fn approval_ttl(&self, group_id: &str) -> Result<i64, Failure> {
        let tx = self.t.lend();
        let settings = self
            .t
            .node
            .safety
            .settings(&**tx, group_id)
            .map_err(|_| "settings".failure())?;
        Ok(settings
            .get("approval_ttl_secs")
            .and_then(Value::as_i64)
            .unwrap_or_default())
    }

    fn group_active(&self, group_id: &str) -> Result<bool, Failure> {
        let group = self.stored(|tx| groups::get(tx, group_id))?;
        Ok(group.is_some_and(|g| g.status == "active"))
    }

    /// An own send needs its group. A received message doesn't: it is
    /// released after the group's end too, but not if it came over a
    /// connection that was ended, nor if its sender is in the group no more
    /// and is blocked.
    fn barred(&self, item: &HeldRow) -> Result<Option<(&'static str, &'static str)>, Failure> {
        let group = item.group_id.as_str();
        if item.direction != "in" {
            let active = HeldRoutes::group_active(self, group)?;
            return Ok((!active).then_some(("not_found", "the group is no longer active")));
        }
        self.stored(|tx| {
            if super::decide::ending(tx, group, &item.sender, &item.instance)? {
                return Ok(Some((
                    "connection_ended",
                    "the connection that this message came over was ended: reject the message",
                )));
            }
            let member = store::members::of(tx, group)?
                .iter()
                .any(|m| m.identity == item.sender);
            Ok(
                (!member && store::knockers::blocked(tx, &item.sender)?).then_some((
                    "blocked",
                    "you block the sender of this message: reject the message, or end the block first",
                )),
            )
        })
    }

    /// A received message does, unless it came over a connection that is being
    /// ended: the record of that goes with the group.
    fn outlives_group(&self, item: &Held) -> Result<bool, Failure> {
        if item.direction != "in" {
            return Ok(false);
        }
        self.stored(|tx| {
            let Some(row) = table::held(tx, &item.hold_id)? else {
                return Ok(false);
            };
            // One that has ended keeps its record: the approval names it.
            Ok(
                !store::trust::ending(tx, &item.group_id)?.contains(&item.sender)
                    || !super::decide::ending(tx, &item.group_id, &item.sender, &row.instance)?,
            )
        })
    }

    fn inbox_inner(&self, seq: i64) -> Result<Option<Json>, Failure> {
        let row = self.stored(|tx| inbox::get(tx, seq))?;
        Ok(row
            .and_then(|r| r.delivery)
            .and_then(|d| d.get("inner").cloned()))
    }

    /// `_release_inbound`: the inbox row still held goes back to the
    /// adapters' queue, before the newer ones they took meanwhile, sets this instance's trigger if it addressed it, as
    /// it would have when it arrived, and goes into the transcript. A row
    /// gone, decided, or without its message is left alone. In a group that
    /// has ended nothing is triggered: there is nothing left to answer in.
    fn release_inbound(&self, item: &HeldRow) -> Result<(), Failure> {
        let row = self.stored(|tx| inbox::get(tx, item.inbox_seq.unwrap_or(0)))?;
        let Some((seq, delivery)) = row
            .filter(|r| r.state == "held")
            .and_then(|r| Some((r.seq, r.delivery?)))
        else {
            return Ok(());
        };
        self.stored(|tx| inbox::set_state(tx, seq, "pending"))?;
        self.t.rewind_delivery(&item.group_id);
        if held::is_gone(&item.hold_id) {
            // It triggered this instance and went into the transcript when
            // it arrived.
            return Ok(());
        }
        let mut addressed = delivery.get("addressed_to_me") == Some(&Json::Bool(true));
        if addressed && item.kind == crate::capabilities::AGENT_CARD {
            // An earlier version held a card as one that triggers this agent.
            self.stored(|tx| inbox::not_addressed(tx, seq))?;
            addressed = false;
        }
        if addressed && HeldRoutes::group_active(self, &item.group_id)? {
            // The delivery's hop, as the decision wrote it: a whole number.
            let mut hop = Value::from(&delivery)["hop"].as_u64().unwrap_or(0);
            // A person's resume came while it was held: it counts no more.
            if self.stored(|tx| inbox::only_from_before(tx, &item.group_id, &[&item.msg_id]))? {
                hop = 0;
            }
            super::decide::triggered(self.t, &item.group_id, hop, &item.msg_id, &item.sender)?;
        }
        let inner = delivery.get("inner").unwrap_or(&Json::Null);
        super::apply::transcribe(
            self.t,
            &item.group_id,
            ("in", &item.sender, &item.msg_id),
            inner,
        )
    }

    /// The approved send back in the outbox (`_enqueue("app")`), with its
    /// transcript row, in the approval's transaction; the outbox wakes once
    /// it commits.
    fn enqueue_send(&self, group_id: &str, payload: &Json) -> Result<(), Failure> {
        self.t.flush_due_name(group_id)?;
        let now = self.t.now_secs();
        let text = |k: &str| match payload.get(k) {
            Some(Json::String(v)) => v.clone(),
            _ => String::new(),
        };
        let inner = payload.get("inner").cloned().unwrap_or(Json::Null);
        let mut tx = self.t.lend();
        outbox::enqueue(&mut **tx, "app", Some(group_id), payload, now).map_err(storage)?;
        super::send::transcribe_out(self.t, &mut **tx, group_id, &text("msg_id"), &inner)
            // Its settings or its row: the store's, as the approval's other
            // steps fail.
            .map_err(|_| storage(StorageError::Backend("transcript".into())))?;
        drop(tx);
        self.t.wake_outbox();
        Ok(())
    }

    /// Nothing for a group that has ended: no update of the task follows.
    fn approve_task(&self, group_id: &str, sender: &str, task_id: &str) -> Result<(), Failure> {
        if !HeldRoutes::group_active(self, group_id)? {
            return Ok(());
        }
        let now = self.t.now_secs();
        self.stored(|tx| tasks::set_task_state(tx, group_id, sender, task_id, "approved", now))
    }

    /// Once the approval commits: the delivery workers for what it
    /// released, and the held-items timer.
    fn released(&self) {
        self.t.wake_delivery();
        self.wake();
    }
}

impl<T: Transport + 'static, M: Timer + 'static> Node<T, M> {
    /// Drop the held items past their approval window (`expire_held`): each
    /// in a transaction of its own, as the Python's `_drop_hold` opens one,
    /// so an item dropped stays dropped whatever happens to the next. The
    /// peer isn't told; the human hears `held_expired`, the agent
    /// `send_failed` for its own send.
    ///
    /// Every item due is tried, whatever happens to another, as
    /// [`held::expire_held`] does: a row that can't be read, and an item
    /// whose drop met a row the store can't read, are set aside
    /// ([`held::set_aside`], each in a transaction of its own); any other
    /// failure (a row the store refuses to change, a lock-order bug) leaves
    /// the item pending, to be tried again on the next pass, and holds up
    /// no other.
    ///
    /// # Errors
    ///
    /// The store's failure to list the items; else the first failure that
    /// may pass, once every item was tried. What was done stays done.
    pub fn expire_held(&self) -> Result<(), Failure> {
        let (items, unreadable) = self.transact(None, |t| NodeHolds::new(t).held_read())?;
        // The pass is the one `held::expire_pass` holds; each of its steps
        // here is a transaction of its own, done before its future is made,
        // so the pass runs to its end without suspending.
        let pass = held::expire_pass(
            self.now_secs(),
            &items,
            &unreadable,
            |item| {
                ready(self.transact(None, |t| {
                    held::drop_hold(&NodeHolds::new(t), item, "expired", "expired").map(drop)
                }))
            },
            |aside, failure| {
                ready(self.transact(None, |t| {
                    held::set_aside(&NodeHolds::new(t), &aside, failure).map(drop)
                }))
            },
        );
        super::apply::run_to_end(pass).unwrap_or_else(|| {
            Err(Failure {
                kind: crate::inbound::Kind::Transient,
                group_id: None,
                reason: "BodySuspendedError".into(),
            })
        })
    }

    /// One pass of the held-items timer (`_held_timer_step`): what is due
    /// dropped, and when the next item is due, if one is held.
    ///
    /// # Errors
    ///
    /// As [`Node::expire_held`].
    pub fn held_step(&self) -> Result<Option<i64>, Failure> {
        self.count_running();
        self.expire_held()?;
        let items = self.transact(None, |t| NodeHolds::new(t).held_rows())?;
        let due = items.iter().map(|i| i.expires_at).min();
        // Sooner while only the count says how old an item is: what has run is
        // lost if the runtime is killed before it is stored.
        let now = self.now_secs();
        let counts = !self.believes_clock() || items.iter().any(|i| i.created_at > now);
        Ok(due.map(|due| {
            if counts {
                due.min(now.saturating_add(COUNT_EVERY_SECS))
            } else {
                due
            }
        }))
    }

    /// The held-items timer (`_held_timer`): a pass when an item is due or
    /// a hold or decision wakes it, until the node stops. A pass that fails
    /// is logged by its kind only and tried again after a backoff (1 s up
    /// to 300 s); the timer keeps running.
    pub(super) async fn held_worker(&self) {
        let mut backoff = crate::backoff::Backoff::new(
            1.0,
            300.0,
            crate::backoff::Backoff::DEFAULT_FACTOR,
            super::child(&self.backoff_rng),
        )
        .expect("constant settings");
        loop {
            let woken = self.held_wake.notified();
            let due = match self.held_step() {
                Ok(due) => {
                    backoff.reset();
                    due
                }
                Err(failure) => {
                    tracing::warn!(reason = %failure.reason, "held_timer_failed");
                    let until = self.clock.now() + backoff.next_duration();
                    self.timer.sleep_until(until).await;
                    continue;
                }
            };
            match due {
                Some(at) => {
                    let at = UNIX_EPOCH + Duration::from_secs(u64::try_from(at).unwrap_or(0));
                    tokio::select! {
                        () = self.timer.sleep_until(at) => {}
                        () = woken => {}
                    }
                }
                None => woken.await,
            }
        }
    }
}

/// Hold a received message for the human (`_hold_inbound`), in its
/// effects' transaction, after its inbox row was recorded `held`: the row
/// keeps the message, and this records the held item and `message_held`.
/// `mailbox` and `msg_id` are the envelope's, which key its inbox row.
///
/// # Errors
///
/// The store's failure, or a stored hold of another message under its id.
pub(super) fn hold_inbound<T: Transport + 'static, M: Timer + 'static>(
    t: &InTx<'_, T, M>,
    group_id: &str,
    (mailbox, msg_id): (&str, &str),
    delivery: &Json,
    size: usize,
) -> Result<(), Failure> {
    let host = NodeHolds::new(t);
    let inbox_seq = host.stored(|tx| inbox::seq(tx, mailbox, msg_id))?;
    let sender = delivery.get("sender");
    let text = |k: &str| match sender.and_then(|s| s.get(k)) {
        Some(Json::String(v)) => v.as_str(),
        _ => "",
    };
    let inner = delivery.get("inner").cloned().unwrap_or(Json::Null);
    let m = ToHold {
        group_id,
        direction: "in",
        inner: &inner,
        sender: text("identity"),
        instance: text("instance_id"),
        msg_id,
        size: i64::try_from(size).unwrap_or(i64::MAX),
        inbox_seq,
        payload: None,
    };
    held::hold(&host, &m).map(drop)
}

/// The approval window of `hold_id` starts again, as if its message were held
/// now.
///
/// # Errors
///
/// The store's failure.
pub(super) fn renew<T: Transport + 'static, M: Timer + 'static>(
    t: &InTx<'_, T, M>,
    group_id: &str,
    hold_id: &str,
) -> Result<(), Failure> {
    let host = NodeHolds::new(t);
    let now = t.now_secs();
    let until = now.saturating_add(host.approval_ttl(group_id)?);
    host.stored(|tx| {
        table::renew(tx, hold_id, now, until)?;
        let ran = t.node.held_times(&*tx, now)?.ran;
        held_times::note_again(tx, hold_id, ran, now)
    })
}

/// Every message of `group_id` that waits for the agent and whose sender's
/// device is gone becomes a held one (SPEC §10.4), except one the human
/// released already. A control or an Agent Card is dropped: it gives the
/// human nothing to decide. What is over the limits is dropped too, with one
/// `held_dropped` that says how many. What the inbox row `asked` came to: a
/// row that doesn't wait any more isn't to be handed out.
///
/// A group that has ended has no device in it: all that waits there becomes
/// held.
///
/// # Errors
///
/// The store's failure.
pub(super) fn hold_gone<T: Transport + 'static, M: Timer + 'static>(
    t: &InTx<'_, T, M>,
    group_id: &str,
    asked: i64,
) -> Result<Checked, Failure> {
    let host = NodeHolds::new(t);
    let ended = !HeldRoutes::group_active(&host, group_id)?;
    let gone = host.stored(|tx| {
        // It may have been held or settled since it was read as waiting.
        if inbox::row_state(tx, asked)?.as_deref() != Some("pending") {
            return Ok(None);
        }
        // The one row first: this runs for every message handed over, and
        // the whole queue is read only when a device in it is gone.
        let known = if ended {
            Admissions::default()
        } else {
            store::admissions::load(tx, group_id)?
        };
        if gone_rows(tx, group_id, &known, Some(asked), ended)?.is_empty() {
            return Ok(Some(Vec::new()));
        }
        gone_rows(tx, group_id, &known, None, ended).map(Some)
    })?;
    match gone {
        None => Ok(Checked::Held),
        Some(gone) if gone.is_empty() => Ok(Checked::Passes),
        Some(gone) => {
            hold_rows(t, group_id, &gone)?;
            Ok(Checked::Held)
        }
    }
}

/// The group `group_id` ends for this instance, before anything of it is
/// deleted: what waits for the agent in a group that asked for verified
/// members becomes held messages, since nobody can be verified in it any more
/// (SPEC §10.4). What came over a connection that is being ended is dropped,
/// whatever the group asked for. Nothing for a group that is active.
///
/// # Errors
///
/// The store's failure.
pub(super) fn group_ends<T: Transport + 'static, M: Timer + 'static>(
    t: &InTx<'_, T, M>,
    group_id: &str,
) -> Result<(), Failure> {
    let Some(group) = t
        .stored(|tx| groups::get(tx, group_id))?
        .filter(|g| g.status != "active")
    else {
        return Ok(());
    };
    // What the human approved by `require_approval` before the end counts for
    // that alone, as while the group is active.
    let waiting = t.stored(|tx| gone_rows(tx, group_id, &Admissions::default(), None, false))?;
    let mut left = Vec::new();
    for g in waiting {
        let from = &g.from;
        if !t.stored(|tx| super::decide::ending(tx, group_id, &from.identity, &from.instance_id))? {
            left.push(g);
            continue;
        }
        let audited = AuditRow {
            group_id,
            at: t.now_secs(),
            direction: "in",
            sender: &from.identity,
            msg_id: &g.msg_id,
            kind: text_of(g.delivery.get("kind")),
            size: g.size(),
            decision: "drop",
            reason: "connection_ending",
            names: None,
        };
        t.stored(|tx| {
            inbox::set_state(tx, g.seq, "dropped")?;
            audit_add(tx, &audited, t.node.kept.audit)
        })?;
    }
    if crate::gated::requires_verified(&group, || None) {
        hold_rows(t, group_id, &left)?;
    }
    Ok(())
}

/// Each of `adapters` has taken the message of row `seq`, which was in hand
/// when it became a held one: the agent has it, so there is nothing left to
/// decide. Nothing for any other row.
///
/// # Errors
///
/// The store's failure.
pub(super) fn taken<T: Transport + 'static, M: Timer + 'static>(
    t: &InTx<'_, T, M>,
    seq: i64,
    adapters: &[&str],
) -> Result<(), Failure> {
    if t.stored(|tx| inbox::row_state(tx, seq))?.as_deref() != Some("held") {
        return Ok(());
    }
    for adapter in adapters {
        if !t.stored(|tx| inbox::delivered_to(tx, seq, adapter))? {
            return Ok(());
        }
    }
    let host = NodeHolds::because(t, "delivered");
    for item in host.held_items()? {
        if item.inbox_seq == Some(seq) && held::is_gone(&item.hold_id) {
            t.stored(|tx| inbox::set_state(tx, seq, "done"))?;
            held::drop_hold(&host, &item, "cancelled", "")?;
        }
    }
    Ok(())
}

/// The messages `gone` become held ones, within the group's limits.
fn hold_rows<T: Transport + 'static, M: Timer + 'static>(
    t: &InTx<'_, T, M>,
    group_id: &str,
    gone: &[Gone],
) -> Result<(), Failure> {
    let Some(first) = gone.first() else {
        return Ok(());
    };
    let host = NodeHolds::new(t);
    let settings = {
        let tx = t.lend();
        t.node.safety.settings(&**tx, group_id)
    }
    .map_err(|_| storage("settings"))?;
    let knob = |name: &str| settings.get(name).and_then(Value::as_i64).unwrap_or(0);
    let mut dropped = 0_i64;
    for g in gone {
        let inner = g.delivery.get("inner").unwrap_or(&Json::Null);
        let size = g.size();
        let kind = text_of(inner.get("kind"));
        let content = HOLDABLE_KINDS.contains(&kind);
        let (items, ours, bytes) =
            host.stored(|tx| table::gone_load(tx, group_id, &g.from.identity))?;
        let full = items >= knob("max_held_per_group")
            || ours >= knob("max_held_per_sender")
            || bytes.saturating_add(size) > knob("max_held_bytes");
        let (state, decision, reason) = if !content {
            ("dropped", "drop", "device_gone")
        } else if full {
            ("dropped", "drop", "hold_overflow")
        } else {
            ("held", "hold_for_approval", "device_gone")
        };
        let audited = AuditRow {
            group_id,
            at: t.now_secs(),
            direction: "in",
            sender: &g.from.identity,
            msg_id: &g.msg_id,
            kind,
            size,
            decision,
            reason,
            names: None,
        };
        host.stored(|tx| {
            inbox::set_state(tx, g.seq, state)?;
            audit_add(tx, &audited, t.node.kept.audit)
        })?;
        if state == "dropped" {
            dropped += i64::from(content);
            continue;
        }
        let m = ToHold {
            group_id,
            direction: "in",
            inner,
            sender: &g.from.identity,
            instance: &g.from.instance_id,
            msg_id: &g.msg_id,
            size,
            inbox_seq: Some(g.seq),
            payload: None,
        };
        held::hold_gone(&host, &g.from.mailbox_id, &m)?;
    }
    if dropped > 0 {
        let data = crate::json_object! {"count": dropped, "reason": "device_gone"};
        t.emit(
            Some(group_id),
            "held_dropped",
            Some(&format!("gone={}", first.seq)),
            &data,
        )?;
    }
    Ok(())
}

fn text_of(v: Option<&Json>) -> &str {
    match v {
        Some(Json::String(s)) => s,
        _ => "",
    }
}

/// A waiting message whose sender's device is gone.
struct Gone {
    seq: i64,
    msg_id: String,
    from: Instance,
    delivery: Json,
}

impl Gone {
    /// The bytes of its inner message.
    fn size(&self) -> i64 {
        let inner = self.delivery.get("inner").unwrap_or(&Json::Null);
        i64::try_from(crate::pyjson::dumps(inner).len()).unwrap_or(i64::MAX)
    }
}

/// Those of the group's waiting messages, or of the row `only` alone, whose
/// sender isn't in `known` and that the human didn't release. In a group that
/// has `ended`, an approval by `require_approval` is such a release too: it is
/// all that there is to decide.
fn gone_rows(
    tx: &dyn Tx,
    group_id: &str,
    known: &Admissions,
    only: Option<i64>,
    ended: bool,
) -> Result<Vec<Gone>, StorageError> {
    let mut gone = Vec::new();
    let after = only.map_or(0, |seq| seq - 1);
    for row in inbox::pending(tx, Some(group_id), only.map(|_| 1), None, after)? {
        if only.is_some_and(|seq| row.seq != seq) {
            continue; // it doesn't wait any more: this is the next one
        }
        let Some(delivery) = row.delivery else {
            continue;
        };
        let text = |k: &str| {
            let of = delivery.get("sender").and_then(|s| s.get(k));
            text_of(of).to_owned()
        };
        let from = Instance {
            identity: text("identity"),
            instance_id: text("instance_id"),
            mailbox_id: row.sender,
        };
        if known.in_group(&from) {
            continue;
        }
        let id = held::gone_hold_id(group_id, &from.mailbox_id, &row.msg_id);
        if table::held_status(tx, &id)?.as_deref() == Some("approved") {
            continue;
        }
        if ended
            && table::held(tx, &held::hold_id(group_id, "in", &row.msg_id))?
                .is_some_and(|h| h.status == "approved" && h.inbox_seq == Some(row.seq))
        {
            continue;
        }
        gone.push(Gone {
            seq: row.seq,
            msg_id: row.msg_id,
            from,
            delivery,
        });
    }
    Ok(gone)
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;
    use crate::inbound::Kind;
    use crate::node::test_support::{Native, node};
    use crate::platform::{SqlValue, Storage as _};

    /// A store error inside a hold's savepoint is reported as the store's
    /// failure: a row that can't be read fails alone, anything else may
    /// pass.
    #[test]
    fn a_steps_store_error_is_the_stores_failure() {
        let Step(corrupt) = StorageError::Corrupt("held.body".into()).into();
        assert_eq!(corrupt.kind, Kind::Fails);
        let Step(backend) = StorageError::Backend("busy".into()).into();
        assert_eq!(backend.kind, Kind::Transient);
    }

    fn count<M: Timer + 'static>(
        node: &Node<crate::platform::NativeTransport, M>,
        sql: &str,
    ) -> SqlValue {
        node.databases()
            .unwrap()
            .store()
            .transaction(|tx| tx.query(sql, &[]))
            .unwrap()
            .remove(0)
            .remove(0)
    }

    /// A received message's delivery, as the decision makes it.
    fn delivery() -> Json {
        Json::from(&json!({
            "msg_id": "m-1",
            "sender": {"identity": "ac:v0:peer", "instance_id": "00000000000000aa"},
            "inner": {"kind": "a2a.message", "body": {"parts": [{"text": "hi"}]}},
        }))
    }

    /// The host's own answers over the fixture's group: the held rows, the
    /// inbox rows, the task decisions, the audit row and the event, all in
    /// the transaction; an approved send's queueing, a seam that fails.
    #[tokio::test]
    async fn the_host_answers_for_the_node() {
        let (_dir, node, group) = node();
        node.transact(None, |t| {
            let host = NodeHolds::new(t);
            let now = host.now();
            t.stored(|tx| {
                inbox::record(
                    tx,
                    "mb-peer",
                    "m-1",
                    Some(&group),
                    "held",
                    now,
                    Some(&delivery()),
                    None,
                )
            })?;
            let seq = host.stored(|tx| inbox::seq(tx, "mb-peer", "m-1"))?.unwrap();
            assert_eq!(host.inbox_state(seq)?.as_deref(), Some("held"));
            assert_eq!(host.inbox_inner(seq)?, delivery().get("inner").cloned());
            host.set_inbox_state(seq, "dropped")?;
            assert_eq!(host.inbox_state(seq)?.as_deref(), Some("dropped"));
            assert_eq!(host.inbox_inner(seq + 1000)?, None);
            assert_eq!(host.approval_ttl(&group)?, 3600);
            assert!(host.group_active(&group)?);
            assert!(!host.group_active("nobody")?);
            let row = HeldRow {
                hold_id: "h-1".into(),
                group_id: group.clone(),
                direction: "in".into(),
                sender: "ac:v0:peer".into(),
                instance: "00000000000000aa".into(),
                msg_id: "m-1".into(),
                kind: "a2a.message".into(),
                size: 10,
                task_id: None,
                inbox_seq: Some(seq),
                payload: None,
                created_at: now,
                expires_at: now + 3600,
                status: "pending".into(),
            };
            host.add_held(&row)?;
            assert_eq!(host.held_row("h-1")?.map(|r| r.msg_id), Some("m-1".into()));
            assert_eq!(host.held_rows()?.len(), 1);
            let items = host.held_items()?;
            assert_eq!(items.len(), 1);
            host.audit(&items[0], "expired")?;
            assert!(host.set_held_status("h-1", "expired")?);
            assert!(!host.set_held_status("h-1", "expired")?);
            host.reject_task(&group, "ac:v0:peer", "t-1")?;
            host.approve_task(&group, "ac:v0:peer", "t-2")?;
            let data = Json::Object(Vec::new());
            assert_eq!(
                host.record(Some(&group), "held_expired", "hold=h-1", &data)?,
                None
            );
            host.wake();
            host.released();
            // Queued for after the commit: best effort, never waiting.
            host.checkpoint();
            // Its inbox row was dropped above: nothing to release.
            host.release_inbound(&row)?;
            host.enqueue_send(&group, &Json::Null)?;
            assert!(t.outbox_woken(), "the outbox wakes once it commits");
            Ok(())
        })
        .unwrap();
        assert_eq!(
            count(
                &node,
                "SELECT COUNT(*) FROM audit WHERE decision = 'expired'"
            ),
            SqlValue::Integer(1)
        );
        assert_eq!(
            count(&node, "SELECT group_concat(state) FROM task_decisions"),
            SqlValue::Text("rejected,approved".into())
        );
        assert_eq!(
            count(
                &node,
                "SELECT COUNT(*) FROM events WHERE type = 'held_expired'"
            ),
            SqlValue::Integer(1)
        );
    }

    /// A step runs in a savepoint of the message's transaction: kept when it
    /// succeeds, gone when it fails, whatever the transaction then does.
    /// So a hold whose event can't be recorded keeps no held row.
    #[tokio::test]
    async fn a_hold_is_all_or_nothing_in_its_savepoint() {
        let (_dir, node, group) = node();
        node.transact(None, |t| {
            let host = NodeHolds::new(t);
            let rows = |host: &NodeHolds<'_, '_, _, _>| host.held_rows().map(|r| r.len());
            let kept = host.in_transaction(&mut || Ok(vec![Json::Null]))?;
            assert_eq!(kept, vec![Json::Null]);
            t.stored(|tx| tx.execute("DROP TABLE events", &[]).map(drop))?;
            let failed = hold_inbound(t, &group, ("mb-peer", "m-1"), &delivery(), 10);
            assert!(failed.is_err());
            assert_eq!(rows(&host)?, 0, "no held row without its event");
            Ok(())
        })
        .unwrap();
        // Never asked on the node (its events go with the transaction), and
        // it answers at once.
        assert!(notified_is_ready(&node));
    }

    fn notified_is_ready(node: &Native) -> bool {
        node.transact(None, |t| {
            let host = NodeHolds::new(t);
            let mut told = host.notify(&Json::Null);
            let waker = std::task::Waker::noop();
            let ready = told
                .as_mut()
                .poll(&mut std::task::Context::from_waker(waker))
                .is_ready();
            Ok(ready)
        })
        .unwrap()
    }

    /// A step is a store step and an after-commit step at once: one rolled
    /// back drops what it left for after the commit and runs its own undos,
    /// while the outer transaction still commits; one kept leaves both to
    /// the outer transaction.
    #[tokio::test]
    async fn a_step_rolled_back_drops_its_after_commit_actions_and_runs_its_undos() {
        use std::sync::{Arc, Mutex};
        let (_dir, node, _group) = node();
        let ran: Arc<Mutex<Vec<&str>>> = Arc::default();
        let leave = |what: &'static str| {
            let ran = Arc::clone(&ran);
            crate::after_commit::after_commit(Box::new(move || ran.lock().unwrap().push(what)));
        };
        let undo = |what: &'static str| {
            let ran = Arc::clone(&ran);
            crate::after_commit::on_rollback(Box::new(move || ran.lock().unwrap().push(what)));
        };
        node.transact(None, |t| {
            let host = NodeHolds::new(t);
            let failed = host.in_transaction(&mut || {
                leave("rolled back");
                undo("undone");
                Err("stopped".failure())
            });
            assert!(failed.is_err());
            assert_eq!(*ran.lock().unwrap(), vec!["undone"], "its undo ran at once");
            host.in_transaction(&mut || {
                leave("kept");
                undo("never");
                Ok(Vec::new())
            })?;
            Ok(())
        })
        .unwrap();
        assert_eq!(*ran.lock().unwrap(), vec!["undone", "kept"]);
    }

    /// A delivery whose sender isn't text is held under an empty sender, as
    /// nothing the Python's typed delivery could carry; and a group whose
    /// stored safety overrides can't be read has no approval window to give.
    #[tokio::test]
    async fn a_delivery_without_its_sender_and_unreadable_overrides() {
        let (_dir, node, group) = node();
        let bare = Json::from(&json!({"inner": {"kind": "a2a.message"}}));
        node.transact(None, |t| {
            hold_inbound(t, &group, ("mb-peer", "m-bare"), &bare, 1)
        })
        .unwrap();
        assert_eq!(
            count(&node, "SELECT sender || '|' || instance FROM held"),
            SqlValue::Text("|".into())
        );
        node.databases()
            .unwrap()
            .store()
            .transaction(|tx| {
                tx.execute(
                    "INSERT OR REPLACE INTO group_safety (group_id, settings) VALUES (?, 'not json')",
                    &[SqlValue::Text(group.clone())],
                )
                .map(drop)
            })
            .unwrap();
        node.transact(None, |t| {
            assert!(NodeHolds::new(t).approval_ttl(&group).is_err());
            Ok(())
        })
        .unwrap();
    }

    /// Settings without the task window read it as no window: an approved
    /// task's next update is held again, never let through for good.
    #[tokio::test]
    async fn a_missing_task_window_never_lets_an_approved_task_through() {
        use crate::policy::{HoldRequest, Settings};
        let (_dir, node, group) = node();
        let settings =
            Settings::default().replaced("task_approval_window_secs", serde_json::Value::Null);
        let inner = json!({"kind": "a2a.task_status",
            "body": {"taskId": "t-1", "status": {"state": "w"}}});
        let got = node.transact(None, |t| {
            let now = t.now_secs();
            t.stored(|tx| {
                tasks::set_task_state(tx, &group, "ac:v0:peer", "t-1", "approved", now)?;
                let request = HoldRequest {
                    group_id: &group,
                    sender: "ac:v0:peer",
                    instance: "00000000000000aa",
                    inner: inner.as_object().unwrap(),
                    size: 10,
                    settings: &settings,
                    trigger: false,
                    direction: "in",
                };
                held::hold_for_approval(tx, now, &request)
            })
        });
        assert_eq!(
            got.unwrap().map(|d| d.reason),
            Some("require_approval".into())
        );
    }

    /// An approval stored while the clock was ahead has ended once it is
    /// right again: the human is asked, and the window counts from then. One
    /// stored in the past still holds for its window.
    #[tokio::test]
    async fn a_task_approved_in_the_future_is_held_again() {
        use crate::policy::{HoldRequest, Settings};
        let (_dir, node, group) = node();
        let settings = Settings::default();
        let inner = json!({"kind": "a2a.task_status",
            "body": {"taskId": "t-1", "status": {"state": "w"}}});
        let update = |approved_after: i64| {
            node.transact(None, |t| {
                let now = t.now_secs();
                t.stored(|tx| {
                    let at = now + approved_after;
                    tasks::set_task_state(tx, &group, "ac:v0:peer", "t-1", "approved", at)?;
                    let request = HoldRequest {
                        group_id: &group,
                        sender: "ac:v0:peer",
                        instance: "00000000000000aa",
                        inner: inner.as_object().unwrap(),
                        size: 10,
                        settings: &settings,
                        trigger: false,
                        direction: "in",
                    };
                    let held = held::hold_for_approval(tx, now, &request)?.map(|d| d.reason);
                    let (state, at) =
                        tasks::task_decision(&*tx, &group, "ac:v0:peer", "t-1")?.unwrap();
                    Ok((held, state, at - now))
                })
            })
            .unwrap()
        };
        assert_eq!(update(0), (None, "approved".into(), 0));
        assert_eq!(update(-599), (None, "approved".into(), -599));
        let asked = (Some("require_approval".into()), "pending".into(), 0);
        for ahead in [1, 600, 86_400] {
            assert_eq!(update(ahead), asked, "{ahead} s ahead");
        }
    }

    /// Hold `msg_id` from the peer in `group`, as a received message is:
    /// its inbox row recorded held, then the hold.
    fn hold_one<M: Timer + 'static>(
        node: &Node<crate::platform::NativeTransport, M>,
        group: &str,
        msg_id: &str,
    ) {
        node.transact(None, |t| {
            let now = t.now_secs();
            let delivery = delivery();
            t.stored(|tx| {
                inbox::record(
                    tx,
                    "mb-peer",
                    msg_id,
                    Some(group),
                    "held",
                    now,
                    Some(&delivery),
                    None,
                )
            })?;
            hold_inbound(t, group, ("mb-peer", msg_id), &delivery, 10)
        })
        .unwrap();
    }

    /// Held items past their window are dropped, each in a transaction of
    /// its own, and the human hears `held_expired`; one still in its window
    /// stays. The peer isn't told: nothing goes out.
    #[tokio::test]
    async fn the_items_past_their_window_expire() {
        use crate::platform::FakeClock;
        let clock = Arc::new(FakeClock::new(Duration::from_hours(482_136)));
        let (dir, node, group) = crate::node::test_support::node_on(
            Arc::clone(&clock),
            Arc::new(crate::platform::TokioTimer),
        );
        node.believe_clock();
        hold_one(&node, &group, "m-1");
        clock.advance(Duration::from_mins(30));
        hold_one(&node, &group, "m-2");
        assert_eq!(
            node.held_step().unwrap(),
            Some(node.now_secs() + 1800),
            "m-1 is due next"
        );
        clock.advance(Duration::from_mins(30));
        assert_eq!(
            node.held_step().unwrap(),
            Some(node.now_secs() + 1800),
            "m-2 is next"
        );
        // What was dropped doesn't stay in the write-ahead log: the log is
        // emptied after the drop, and holds only what was written since (a
        // few pages at most, where the whole test's writes are many more).
        let wal = dir
            .path()
            .join(format!("{}-wal", crate::data_dir::DAEMON_DB));
        let logged = std::fs::metadata(wal).unwrap().len();
        assert!(logged < 4 * 4_096, "{logged} bytes left in the log");
        assert_eq!(
            count(
                &node,
                "SELECT group_concat(msg_id || ':' || status) FROM held"
            ),
            SqlValue::Text("m-1:expired,m-2:pending".into())
        );
        assert_eq!(
            count(&node, "SELECT state FROM inbox WHERE msg_id = 'm-1'"),
            SqlValue::Text("dropped".into())
        );
        assert_eq!(
            count(
                &node,
                "SELECT COUNT(*) FROM events WHERE type = 'held_expired'"
            ),
            SqlValue::Integer(1)
        );
        clock.advance(Duration::from_mins(30));
        assert_eq!(node.held_step().unwrap(), None, "nothing left held");
    }

    /// One item whose drop fails every time (here a trigger that refuses its
    /// update) stops no other: every item due is tried, each in its own
    /// transaction, and the first failure is still answered, so the timer
    /// tries the failing one again.
    #[tokio::test]
    async fn an_item_that_cant_expire_holds_up_no_other() {
        use crate::platform::FakeClock;
        let clock = Arc::new(FakeClock::new(Duration::from_hours(482_136)));
        let (_dir, node, group) = crate::node::test_support::node_on(
            Arc::clone(&clock),
            Arc::new(crate::platform::TokioTimer),
        );
        node.believe_clock();
        hold_one(&node, &group, "m-1");
        hold_one(&node, &group, "m-2");
        clock.advance(Duration::from_hours(2));
        // The item the pass reaches first is the one that can't expire.
        let items = node
            .transact(None, |t| NodeHolds::new(t).held_items())
            .unwrap();
        let (first, other) = (items[0].msg_id.clone(), items[1].msg_id.clone());
        let stuck = format!(
            "CREATE TRIGGER stuck BEFORE UPDATE ON held WHEN old.msg_id = '{first}' \
             BEGIN SELECT RAISE(ABORT, 'stuck'); END"
        );
        node.databases()
            .unwrap()
            .store()
            .transaction(|tx| tx.execute(&stuck, &[]).map(drop))
            .unwrap();
        assert!(node.expire_held().is_err(), "the first failure is answered");
        let status = |msg_id: &str| {
            count(
                &node,
                &format!("SELECT status FROM held WHERE msg_id = '{msg_id}'"),
            )
        };
        assert_eq!(status(&first), SqlValue::Text("pending".into()));
        assert_eq!(
            status(&other),
            SqlValue::Text("expired".into()),
            "tried all the same"
        );
        node.databases()
            .unwrap()
            .store()
            .transaction(|tx| tx.execute("DROP TRIGGER stuck", &[]).map(drop))
            .unwrap();
        node.expire_held().unwrap();
        assert_eq!(status(&first), SqlValue::Text("expired".into()));
    }

    /// A node with a clock that a test sets, and what has run.
    struct Held {
        _dir: tempfile::TempDir,
        node: Node<crate::platform::NativeTransport, Arc<crate::platform::ManualTimer>>,
        group: String,
        timer: Arc<crate::platform::ManualTimer>,
    }

    const HOUR: i64 = 3600;
    const DAY: i64 = 86_400;

    impl Held {
        /// The clock is believed.
        fn new() -> Self {
            use crate::platform::{FakeClock, ManualTimer};
            let clock = Arc::new(FakeClock::new(Duration::from_hours(482_136)));
            let timer = Arc::new(ManualTimer::new(Arc::clone(&clock)));
            let (dir, node, group) =
                crate::node::test_support::node_on(clock, Arc::new(Arc::clone(&timer)));
            node.count_running();
            node.believe_clock();
            let w = Self {
                _dir: dir,
                node,
                group,
                timer,
            };
            // Stored within the hour.
            w.run(HOUR);
            w.node.count_running();
            w
        }

        fn run(&self, secs: i64) {
            self.timer
                .advance(Duration::from_secs(u64::try_from(secs).unwrap()));
        }

        /// Set the clock by `secs`; nothing has run.
        fn set(&self, secs: i64) {
            let by = Duration::from_secs(secs.unsigned_abs());
            let now = self.timer.now();
            self.timer
                .set_clock(if secs < 0 { now - by } else { now + by });
        }

        /// The runtime is killed, off for `secs`, and started.
        fn off(&self, secs: i64) {
            self.set(secs);
            self.node.forget_count();
            self.node.count_running();
        }

        /// Hold a peer's message and a send of the agent's, for an hour each.
        fn hold(&self) {
            hold_one(&self.node, &self.group, "m-in");
            self.node
                .transact(None, |t| self.hold_in(&NodeHolds::new(t)))
                .unwrap();
        }

        /// Hold a send of the agent's for an hour, in a transaction.
        fn hold_in<M: Timer + 'static>(
            &self,
            host: &NodeHolds<'_, '_, crate::platform::NativeTransport, M>,
        ) -> Result<(), Failure> {
            let now = host.now();
            host.add_held(&HeldRow {
                hold_id: "h-out".into(),
                group_id: self.group.clone(),
                direction: "out".into(),
                sender: "ac:v0:me".into(),
                instance: String::new(),
                msg_id: "m-out".into(),
                kind: "a2a.message".into(),
                size: 1,
                task_id: None,
                inbox_seq: None,
                payload: Some(Json::Object(Vec::new())),
                created_at: now,
                expires_at: now + HOUR,
                status: "pending".into(),
            })
        }

        /// How many wait after a pass of the timer.
        fn waiting(&self) -> i64 {
            self.node.held_step().unwrap();
            let sql = "SELECT COUNT(*) FROM held WHERE status = 'pending'";
            let SqlValue::Integer(n) = count(&self.node, sql) else {
                panic!("a count")
            };
            n
        }

        fn execute(&self, sql: &str) {
            let databases = self.node.databases().unwrap();
            databases
                .store()
                .transaction(|tx| tx.execute(sql, &[]).map(drop))
                .unwrap();
        }

        /// What each reader says of the waiting messages, with no count before:
        /// how many the list and the status show, whether the view, an approval
        /// (undone again) and the release of a task let one through, and whether
        /// the pass would leave them.
        fn readers(&self) -> (usize, i64, bool, bool, bool) {
            let digest = crate::tokens::HumanDigest::for_tests("human token");
            let human = digest.admit("human token").unwrap();
            let mut said = None;
            let undone = self.node.transact(None, |t| {
                let host = NodeHolds::new(t);
                let listed = held::held_messages(&host, &human, None)
                    .map_err(|_| "list".failure())?
                    .len();
                let view = held::held_message(&host, &human, "h-out").is_ok();
                let left = host.held_items()?.iter().all(|i| host.now() < i.expires_at);
                let approved = held::approve_message(&host, &human, "h-out").is_ok();
                said = Some((listed, view, approved, left));
                Err::<(), _>("undone".failure())
            });
            assert!(undone.is_err());
            let (listed, view, approved, left) = said.unwrap();
            let status = self
                .node
                .status(&crate::node::api::Caller::Human(human))
                .unwrap();
            let shown = Value::from(&status)["held_messages"].as_i64().unwrap();
            (listed, shown, view, approved, left)
        }
    }

    /// A clock that is ahead for one pass ends no held message, in either
    /// direction. Each still ends once its window has run.
    #[tokio::test]
    async fn a_clock_ahead_for_a_pass_ends_no_held_message() {
        let w = Held::new();
        w.hold();
        w.run(10 * 60);
        w.set(8 * DAY);
        assert_eq!(w.waiting(), 2, "ahead");
        w.run(10 * 60);
        assert_eq!(w.waiting(), 2, "still ahead");
        w.set(-8 * DAY);
        assert_eq!(w.waiting(), 2, "right again");
        w.run(40 * 60 - 1);
        assert_eq!(w.waiting(), 2, "a second is left");
        w.run(1);
        assert_eq!(w.waiting(), 0, "its hour has run");
        let told = "SELECT group_concat(type) FROM (SELECT type FROM events WHERE type IN \
                    ('held_expired', 'send_failed') ORDER BY type)";
        let told = count(&w.node, told);
        assert_eq!(
            told,
            SqlValue::Text("held_expired,held_expired,send_failed".into())
        );
    }

    /// A clock that stays ahead: the window ends once it has run.
    #[tokio::test]
    async fn a_window_ends_by_what_has_run_while_the_clock_is_ahead() {
        for ahead in [8 * DAY, 400 * DAY] {
            let w = Held::new();
            w.hold();
            w.set(ahead);
            w.run(HOUR - 1);
            assert_eq!(w.waiting(), 2, "{ahead}");
            w.run(1);
            assert_eq!(w.waiting(), 0, "{ahead}");
        }
    }

    /// A message held while the clock was ahead gets no longer window once it
    /// is right: by a jump that is believed, and by one that isn't.
    #[tokio::test]
    async fn a_message_held_by_a_clock_that_was_ahead_ends_on_time() {
        for ahead in [30 * 60, 20 * HOUR, 8 * DAY] {
            let w = Held::new();
            w.set(ahead);
            w.node.count_running();
            w.hold();
            w.run(10 * 60);
            w.set(-ahead);
            assert_eq!(w.waiting(), 2, "{ahead}");
            w.run(50 * 60 - 1);
            assert_eq!(w.waiting(), 2, "{ahead}");
            w.run(1);
            assert_eq!(w.waiting(), 0, "{ahead}");
        }
    }

    /// After a break of more than a day a message has what was left of its
    /// window, and one held then has its own, not until the clock is believed.
    /// A shorter break counts, as before.
    #[tokio::test]
    async fn a_break_leaves_what_was_left_of_a_window() {
        let w = Held::new();
        w.hold();
        w.run(20 * 60);
        w.node.count_running();
        w.off(3 * DAY);
        assert_eq!(w.waiting(), 2);
        w.run(40 * 60 - 1);
        assert_eq!(w.waiting(), 2);
        w.run(1);
        assert_eq!(w.waiting(), 0);
        w.execute("DELETE FROM held");
        w.node.count_running();
        w.hold();
        w.run(HOUR - 1);
        assert_eq!(w.waiting(), 2, "held while the clock isn't believed");
        w.run(1);
        assert_eq!(w.waiting(), 0);

        let w = Held::new();
        w.hold();
        w.off(2 * HOUR);
        assert_eq!(w.waiting(), 0, "a break that is believed");
    }

    /// What can't be approved while the clock isn't believed: only what has
    /// passed by it. It is shown as such, it can be rejected, and approved once the
    /// clock is right.
    #[tokio::test]
    async fn an_unsure_window_lets_a_message_be_rejected_only() {
        let digest = crate::tokens::HumanDigest::for_tests("human token");
        let human = digest.admit("human token").unwrap();
        let w = Held::new();
        w.hold();
        let unsure = |w: &Held| {
            let listed = Value::from(&w.node.held_messages(&human, None).unwrap());
            let marked = |m: &Value| m.get("clock_unsure") == Some(&json!(true));
            listed
                .as_array()
                .unwrap()
                .iter()
                .filter(|m| marked(m))
                .count()
        };
        assert_eq!(unsure(&w), 0);
        w.set(8 * DAY);
        assert_eq!(unsure(&w), 2);
        let refused = w.node.approve_message(&human, "h-out").unwrap_err();
        assert_eq!(
            (refused.status, refused.code.as_str()),
            (409, "clock_unsure")
        );
        let SqlValue::Text(inbound) =
            count(&w.node, "SELECT hold_id FROM held WHERE direction = 'in'")
        else {
            panic!("a hold id")
        };
        w.node.reject_message(&human, &inbound).unwrap();
        w.set(-8 * DAY);
        assert_eq!(unsure(&w), 0);
        w.node.approve_message(&human, "h-out").unwrap();
    }

    /// A message held while the clock was ahead, which was put right: each night
    /// that the computer is off counts, as the clock is believed.
    #[tokio::test]
    async fn nights_count_for_a_message_from_the_future() {
        for killed in [true, false] {
            let w = Held::new();
            w.set(20 * HOUR);
            w.node.count_running();
            w.hold();
            w.run(10 * 60);
            w.set(-20 * HOUR);
            assert_eq!(w.waiting(), 2);
            if killed {
                w.off(49 * 60);
            } else {
                w.set(49 * 60);
            }
            assert_eq!(w.waiting(), 2, "a minute is left; killed: {killed}");
            w.run(60);
            assert_eq!(w.waiting(), 0, "killed: {killed}");
        }
    }

    /// A restart in the middle of a window goes on counting.
    #[tokio::test]
    async fn a_restart_goes_on_with_a_window() {
        let w = Held::new();
        w.set(8 * DAY);
        w.node.count_running();
        w.hold();
        for _ in 0..5 {
            w.run(10 * 60);
            assert_eq!(w.waiting(), 2);
            w.off(8 * DAY);
        }
        w.run(10 * 60 - 1);
        assert_eq!(w.waiting(), 2);
        w.run(1);
        assert_eq!(w.waiting(), 0);
    }

    /// Everyone who reads the end of a window agrees, to the second and with no
    /// count in between: with a clock that is right, ahead, and put right.
    #[tokio::test]
    async fn every_reader_agrees_on_the_end_of_a_window() {
        let sets: [(i64, i64); 4] = [(0, 0), (0, 8 * DAY), (8 * DAY, -8 * DAY), (0, -30 * 60)];
        for (before, after) in sets {
            // Ahead by more than a day since the hold: kept, and not approved.
            let sure = after <= DAY;
            let w = Held::new();
            w.set(before);
            w.node.count_running();
            w.hold();
            w.set(after);
            w.run(HOUR - 1);
            assert_eq!(w.readers(), (2, 2, true, sure, true), "{before} {after}");
            w.run(1);
            let ended = (0, 0, false, false, false);
            assert_eq!(w.readers(), ended, "{before} {after}");
        }
    }

    /// A message held while the clock was ahead, the clock put right, then off for
    /// longer than its window, or often. The clock can't tell its age, so it is kept,
    /// and rejected only, until its window has run.
    #[tokio::test]
    async fn a_break_after_the_clock_was_put_right_leaves_no_approval() {
        let unsure = (2, 2, true, false, true);
        for (ahead, off, times) in [
            (8 * DAY, 10 * HOUR, 1),
            (8 * DAY, 7 * DAY, 1),
            (30 * DAY, 25 * DAY, 1),
            (30 * DAY, 3 * DAY, 8),
            (30 * DAY, 20 * 60, 3),
            // The clock has passed the time of the hold meanwhile.
            (8 * DAY, 8 * DAY + 30 * 60, 1),
        ] {
            let case = format!("{ahead} {off} {times}");
            let w = Held::new();
            w.set(ahead);
            w.node.count_running();
            w.hold();
            w.set(-ahead);
            assert_eq!(w.waiting(), 2, "{case}");
            assert_eq!(w.readers(), (2, 2, true, true, true), "{case}");
            for _ in 0..times {
                w.off(off);
                w.run(60);
                assert_eq!(w.waiting(), 2, "{case}");
            }
            assert_eq!(w.readers(), unsure, "{case}");
            w.run(HOUR - 60 * times);
            assert_eq!(w.waiting(), 0, "{case}");
        }
    }

    /// A lost note of a message from the future says so again: made by a count, or
    /// by an approval if the count failed. Else the message would look fresh once
    /// the clock has passed its time in a break.
    #[tokio::test]
    async fn a_note_made_again_keeps_that_the_clock_was_ahead() {
        for by_approval in [false, true] {
            let w = Held::new();
            w.set(8 * DAY);
            w.node.count_running();
            w.hold();
            w.set(-8 * DAY);
            w.node.count_running();
            w.execute("DELETE FROM kv WHERE key LIKE 'held-from:%'");
            if by_approval {
                w.node
                    .transact(None, |t| {
                        let host = NodeHolds::new(t);
                        for item in host.held_rows()? {
                            assert!(!host.unsure(&item.hold_id)?);
                        }
                        Ok(())
                    })
                    .unwrap();
            } else {
                w.node.count_running();
            }
            w.off(8 * DAY + 30 * 60);
            assert_eq!(w.waiting(), 2, "{by_approval}");
            assert_eq!(
                w.readers(),
                (2, 2, true, false, true),
                "{by_approval}: off for 8 days"
            );
        }
    }

    /// The clock is put right while the runtime is off, or right before it is
    /// killed: how long it was off can't be told, so a message from the future can
    /// only be rejected until its window has run.
    #[tokio::test]
    async fn a_clock_right_again_at_a_start_leaves_no_approval() {
        for (ahead, off) in [
            (8 * DAY, 60),
            (8 * DAY, 10 * HOUR),
            (8 * DAY, 5 * DAY),
            (30 * DAY, 25 * DAY),
            (20 * HOUR, 10 * HOUR),
        ] {
            for put_right_first in [false, true] {
                let case = format!("{ahead} {off} {put_right_first}");
                let w = Held::new();
                w.set(ahead);
                w.node.count_running();
                w.hold();
                w.run(60);
                w.node.count_running();
                if put_right_first {
                    w.set(-ahead);
                    w.off(off);
                } else {
                    w.off(off - ahead);
                }
                assert_eq!(w.waiting(), 2, "{case}");
                assert_eq!(w.readers(), (2, 2, true, false, true), "{case}");
                w.run(HOUR);
                assert_eq!(w.waiting(), 0, "{case}");
            }
        }
    }

    /// Such a start leaves a message alone that was held by the right clock, and
    /// one that is held after it.
    #[tokio::test]
    async fn a_clock_right_again_at_a_start_leaves_other_messages_approvable() {
        let approvable = (2, 2, true, true, true);
        let w = Held::new();
        w.hold();
        w.set(8 * DAY);
        w.node.count_running();
        w.off(-8 * DAY + 60);
        assert_eq!(w.waiting(), 2);
        assert_eq!(w.readers(), approvable, "held before");

        let w = Held::new();
        w.set(8 * DAY);
        w.node.count_running();
        w.off(-8 * DAY + 60);
        w.hold();
        w.run(10 * 60);
        assert_eq!(w.waiting(), 2);
        assert_eq!(w.readers(), approvable, "held after");
    }

    /// A small correction of the clock after a hold isn't a clock that was ahead.
    #[tokio::test]
    async fn a_small_correction_keeps_a_message_approvable() {
        let w = Held::new();
        w.hold();
        w.set(-60);
        w.node.count_running();
        w.set(8 * DAY);
        w.node.count_running();
        w.set(-8 * DAY + 60);
        assert_eq!(w.waiting(), 2);
        assert_eq!(w.readers(), (2, 2, true, true, true));
    }

    /// The clock put right is stored with the count although nothing has run
    /// since: a runtime killed at once still counts the time off.
    #[tokio::test]
    async fn time_off_counts_after_a_kill_right_after_the_clock_was_set() {
        let w = Held::new();
        w.set(20 * HOUR);
        w.node.count_running();
        w.hold();
        w.run(60);
        w.node.count_running();
        w.set(-20 * HOUR);
        w.node.count_running();
        w.off(10 * HOUR);
        assert_eq!(w.waiting(), 0);
    }

    /// A count or note that can't be read deletes nothing. With a clock that is
    /// believed it isn't needed; else the window starts again, once.
    #[tokio::test]
    async fn an_unreadable_count_starts_a_window_again() {
        let damage = [
            "UPDATE kv SET value = 'x' WHERE key LIKE 'held-from:%'",
            "UPDATE kv SET value = x'00ff' WHERE key LIKE 'held-from:%'",
            "DELETE FROM kv WHERE key LIKE 'held-from:%'",
            "UPDATE kv SET value = '999999999/999999999' WHERE key LIKE 'held-from:%'",
            "UPDATE kv SET value = 'x' WHERE key = 'held-ran'",
        ];
        for sql in damage {
            let w = Held::new();
            w.hold();
            w.run(10 * 60);
            w.execute(sql);
            w.off(0);
            assert_eq!(w.waiting(), 2, "{sql}");
            w.run(50 * 60);
            assert_eq!(w.waiting(), 0, "believed: {sql}");

            let w = Held::new();
            w.set(8 * DAY);
            w.node.count_running();
            w.hold();
            w.run(10 * 60);
            w.execute(sql);
            w.off(0);
            assert_eq!(w.waiting(), 2, "{sql}");
            assert_eq!(w.readers(), (2, 2, true, true, true), "{sql}");
            w.run(HOUR);
            assert_eq!(w.waiting(), 0, "not believed: {sql}");
        }
    }

    /// A message is held while a count waits for the store, and the human lists and
    /// approves: nobody waits for the other.
    #[test]
    fn a_message_held_beside_a_count_has_its_whole_window() {
        let w = Held::new();
        let (done, finished) = std::sync::mpsc::channel();
        let both = std::thread::spawn(move || {
            std::thread::scope(|s| {
                w.node
                    .transact(None, |t| {
                        let count = s.spawn(|| w.node.count_running());
                        while !w.node.is_counting() {
                            std::thread::yield_now();
                        }
                        w.run(10 * 60);
                        w.hold_in(&NodeHolds::new(t))?;
                        Ok(count)
                    })
                    .unwrap()
                    .join()
                    .unwrap();
            });
            w.set(8 * DAY);
            w.set(-8 * DAY);
            // Of its hour, 10 minutes passed before its transaction ended.
            w.run(50 * 60 - 1);
            assert_eq!(w.readers(), (1, 1, true, true, true));
            assert_eq!(w.waiting(), 1);
            w.run(1);
            assert_eq!(w.waiting(), 0);
            done.send(()).unwrap();
        });
        let answer = finished.recv_timeout(Duration::from_secs(20));
        // With a wrong order of the locks the thread never ends. Else it is waited
        // for: the process may not exit while it closes the databases.
        assert!(
            answer.is_ok(),
            "each waits for the other, or it ended early"
        );
        both.join().unwrap();
    }

    /// The human approves while the timer counts and passes on another thread, many
    /// times: a count inside a route's own transaction would wait for ever.
    #[test]
    fn approvals_and_passes_at_the_same_time_all_end() {
        const ROUNDS: usize = 200;
        let w = Held::new();
        let (done, finished) = std::sync::mpsc::channel();
        let both = std::thread::spawn(move || {
            let digest = crate::tokens::HumanDigest::for_tests("human token");
            let human = digest.admit("human token").unwrap();
            let start = std::sync::Barrier::new(2);
            std::thread::scope(|s| {
                s.spawn(|| {
                    start.wait();
                    for _ in 0..ROUNDS {
                        w.node.count_running();
                        w.node.held_step().unwrap();
                    }
                });
                start.wait();
                for round in 0..ROUNDS {
                    w.execute("DELETE FROM held");
                    w.node
                        .transact(None, |t| w.hold_in(&NodeHolds::new(t)))
                        .unwrap();
                    let approved = w.node.approve_message(&human, "h-out");
                    assert!(approved.is_ok(), "round {round}: {approved:?}");
                }
            });
            drop(w);
            done.send(()).unwrap();
        });
        let answer = finished.recv_timeout(Duration::from_secs(60));
        assert!(
            !matches!(answer, Err(std::sync::mpsc::RecvTimeoutError::Timeout)),
            "each waits for the other"
        );
        both.join().unwrap();
    }

    /// A lost note that can't be made again: no approval, which would else find a
    /// new window at every look. The list answers, and once the note can be made,
    /// the message can be approved.
    #[tokio::test]
    async fn no_approval_without_a_note() {
        let digest = crate::tokens::HumanDigest::for_tests("human token");
        let human = digest.admit("human token").unwrap();
        let w = Held::new();
        w.set(20 * HOUR);
        w.node.count_running();
        w.hold();
        w.set(-20 * HOUR);
        w.execute("DELETE FROM kv WHERE key LIKE 'held-from:%'");
        w.execute(
            "CREATE TRIGGER refuse BEFORE INSERT ON kv WHEN NEW.key LIKE 'held-from:%' \
             BEGIN SELECT RAISE(ABORT, 'no'); END",
        );
        assert_eq!(
            w.node.approve_message(&human, "h-out").unwrap_err().status,
            500
        );
        assert!(w.node.held_messages(&human, None).is_ok());
        assert_eq!(w.waiting(), 2);
        w.execute("DROP TRIGGER refuse");
        w.node.approve_message(&human, "h-out").unwrap();
    }

    /// What is noted of a message goes with it.
    #[tokio::test]
    async fn no_note_outlives_its_message() {
        let w = Held::new();
        w.hold();
        let notes = |w: &Held| {
            count(
                &w.node,
                "SELECT COUNT(*) FROM kv WHERE key LIKE 'held-from:%'",
            )
        };
        assert_eq!(notes(&w), SqlValue::Integer(2));
        w.run(HOUR);
        assert_eq!(w.waiting(), 0);
        w.node.count_running();
        assert_eq!(notes(&w), SqlValue::Integer(0));
    }

    /// The timer asleep until an item is due wakes once its window has run, also
    /// if the clock is set meanwhile.
    #[tokio::test]
    async fn the_timer_wakes_on_time_after_the_clock_was_set() {
        for set in [8 * DAY, 2 * DAY, -30 * 60, -8 * DAY] {
            let w = Held::new();
            w.hold();
            let node = Arc::new(w.node);
            let worker = tokio::spawn({
                let node = Arc::clone(&node);
                async move { node.held_worker().await }
            });
            let asleep = async || {
                for _ in 0..10_000 {
                    if w.timer.waiting() == 1 {
                        return;
                    }
                    tokio::task::yield_now().await;
                }
                panic!("not asleep");
            };
            let pending = || {
                let sql = "SELECT COUNT(*) FROM held WHERE status = 'pending'";
                count(&*node, sql)
            };
            asleep().await;
            let now = w.timer.now();
            let by = Duration::from_secs(set.unsigned_abs());
            w.timer.set_clock(if set < 0 { now - by } else { now + by });
            for _ in 0..59 {
                w.timer.advance(Duration::from_mins(1));
                asleep().await;
            }
            assert_eq!(pending(), SqlValue::Integer(2), "{set}");
            w.timer.advance(Duration::from_mins(1));
            for _ in 0..10_000 {
                if pending() == SqlValue::Integer(0) {
                    break;
                }
                tokio::task::yield_now().await;
            }
            assert_eq!(pending(), SqlValue::Integer(0), "{set}");
            worker.abort();
        }
    }

    /// The human's listing, and the code `hold_id`'s view is refused with.
    fn listing_and_view<M: Timer + 'static>(
        node: &Node<crate::platform::NativeTransport, M>,
        hold_id: &str,
    ) -> (Vec<Json>, String) {
        let digest = crate::tokens::HumanDigest::for_tests("human token");
        let human = digest.admit("human token").unwrap();
        node.transact(None, |t| {
            let host = NodeHolds::new(t);
            let listed = held::held_messages(&host, &human, None).map_err(|_| "list".failure())?;
            let refused = match held::held_message(&host, &human, hold_id) {
                Err(held::RouteError::Refused(e)) => e.code,
                other => panic!("{other:?}"),
            };
            Ok((listed, refused))
        })
        .unwrap()
    }

    /// One held row that can't be read (its size isn't a number), among
    /// good ones past their window: the good ones expire, the unreadable one
    /// is set aside (status `failed`, its inbox row dropped) and the human
    /// hears `held_set_aside`, metadata only; the pass doesn't fail, the
    /// next due ignores the item set aside, and a second pass changes
    /// nothing. One whose drop meets a row the store can't read (its inbox
    /// row's state) is set aside the same way.
    #[tokio::test]
    async fn a_held_row_that_cant_be_read_is_set_aside_and_every_other_expires() {
        use crate::platform::FakeClock;
        let clock = Arc::new(FakeClock::new(Duration::from_hours(482_136)));
        let (_dir, node, group) = crate::node::test_support::node_on(
            Arc::clone(&clock),
            Arc::new(crate::platform::TokioTimer),
        );
        node.believe_clock();
        for msg_id in ["m-1", "m-2", "m-3", "m-4"] {
            hold_one(&node, &group, msg_id);
        }
        clock.advance(Duration::from_mins(30));
        hold_one(&node, &group, "m-5");
        let sql = |q: &str| {
            node.databases()
                .unwrap()
                .store()
                .transaction(|tx| tx.execute(q, &[]).map(drop))
                .unwrap();
        };
        sql("UPDATE held SET size = 'big' WHERE msg_id = 'm-2'");
        // The drop reads m-4's inbox row's state, which isn't text.
        sql("UPDATE inbox SET state = X'00' WHERE msg_id = 'm-4'");
        clock.advance(Duration::from_mins(30));
        assert_eq!(
            node.held_step().unwrap(),
            Some(node.now_secs() + 1800),
            "m-5 is next, the items set aside aren't"
        );
        assert_eq!(
            count(
                &node,
                "SELECT group_concat(msg_id || ':' || status || ':' || (payload IS NULL), ',') \
                 FROM (SELECT * FROM held ORDER BY msg_id)"
            ),
            SqlValue::Text(
                "m-1:expired:1,m-2:failed:1,m-3:expired:1,m-4:failed:1,m-5:pending:1".into()
            )
        );
        assert_eq!(
            count(&node, "SELECT state FROM inbox WHERE msg_id = 'm-2'"),
            SqlValue::Text("dropped".into()),
            "its message goes with it"
        );
        let hold = |msg_id: &str| {
            count(
                &node,
                &format!("SELECT hold_id FROM held WHERE msg_id = '{msg_id}'"),
            )
        };
        let SqlValue::Text(m2) = hold("m-2") else {
            panic!("no hold id")
        };
        let SqlValue::Text(m4) = hold("m-4") else {
            panic!("no hold id")
        };
        let set_aside = || {
            count(
                &node,
                "SELECT group_concat(group_id || '|' || data, ',') FROM \
                 (SELECT * FROM events WHERE type = 'held_set_aside' ORDER BY seq)",
            )
        };
        let want = format!(
            "{group}|{{\"hold_id\": \"{m2}\", \"group_id\": \"{group}\", \"direction\": \"in\", \
             \"failure\": \"unreadable\"}},{group}|{{\"hold_id\": \"{m4}\", \"group_id\": \
             \"{group}\", \"direction\": \"in\", \"failure\": \"fails\"}}"
        );
        assert_eq!(set_aside(), SqlValue::Text(want.clone()));
        assert_eq!(
            count(
                &node,
                "SELECT COUNT(*) FROM events WHERE type = 'held_expired'"
            ),
            SqlValue::Integer(2)
        );
        node.expire_held().unwrap();
        assert_eq!(set_aside(), SqlValue::Text(want), "set aside once");
        // The human's listing shows them, not approvable; reading one is
        // refused.
        let (listed, refused) = listing_and_view(&node, &m2);
        assert_eq!(refused, "set_aside");
        let approvable: Vec<_> = listed
            .iter()
            .map(|m| m.get("approvable").cloned())
            .collect();
        assert_eq!(
            approvable,
            [None, Some(Json::Bool(false)), Some(Json::Bool(false))]
        );
        assert!(
            listed[1].get("size").is_none(),
            "what couldn't be read is left out"
        );
    }

    /// The timer sleeps until the next item is due, or until a hold wakes
    /// it once its transaction commits; a pass that fails is tried again
    /// after a backoff, and the timer goes on.
    #[tokio::test]
    async fn the_timer_expires_what_is_due_and_wakes_on_a_new_hold() {
        use crate::platform::{FakeClock, ManualTimer};
        let clock = Arc::new(FakeClock::new(Duration::from_hours(482_136)));
        let timer = Arc::new(ManualTimer::new(Arc::clone(&clock)));
        let (_dir, node, group) =
            crate::node::test_support::node_on(Arc::clone(&clock), Arc::clone(&timer));
        let node = Arc::new(node);
        let worker = tokio::spawn({
            let node = Arc::clone(&node);
            async move { node.held_worker().await }
        });
        let pending =
            |node: &Node<_, _>| count(node, "SELECT COUNT(*) FROM held WHERE status = 'pending'");
        // Nothing held: it waits to be woken, not on the timer.
        for _ in 0..100 {
            tokio::task::yield_now().await;
        }
        assert_eq!(timer.waiting(), 0);
        // A hold wakes it, and it sleeps until the hold's window ends.
        hold_one(&*node, &group, "m-1");
        for _ in 0..10_000 {
            if timer.waiting() == 1 {
                break;
            }
            tokio::task::yield_now().await;
        }
        assert_eq!(timer.waiting(), 1, "asleep until m-1 is due");
        timer.advance(Duration::from_hours(1));
        for _ in 0..10_000 {
            if pending(&*node) == SqlValue::Integer(0) {
                break;
            }
            tokio::task::yield_now().await;
        }
        assert_eq!(pending(&*node), SqlValue::Integer(0), "expired");
        // A pass that fails (the held table gone) backs off and goes on.
        node.databases()
            .unwrap()
            .store()
            .transaction(|tx| tx.execute("DROP TABLE held", &[]).map(drop))
            .unwrap();
        node.held_wake.notify_one();
        for _ in 0..10_000 {
            if timer.waiting() == 1 {
                break;
            }
            tokio::task::yield_now().await;
        }
        assert_eq!(timer.waiting(), 1, "backing off");
        timer.advance(Duration::from_mins(5));
        for _ in 0..1_000 {
            tokio::task::yield_now().await;
        }
        assert!(!worker.is_finished(), "still running");
        worker.abort();
    }

    /// A hold wakes the timer only once its transaction commits: one rolled
    /// back wakes nothing.
    #[tokio::test]
    async fn a_hold_rolled_back_wakes_nothing() {
        let (_dir, node, group) = node();
        let rolled_back = node.transact(None, |t| {
            let now = t.now_secs();
            let delivery = delivery();
            t.stored(|tx| {
                inbox::record(
                    tx,
                    "mb-peer",
                    "m-1",
                    Some(&group),
                    "held",
                    now,
                    Some(&delivery),
                    None,
                )
            })?;
            hold_inbound(t, &group, ("mb-peer", "m-1"), &delivery, 10)?;
            Err::<(), _>("stopped".failure())
        });
        assert!(rolled_back.is_err());
        let woken = node.held_wake.notified();
        tokio::pin!(woken);
        let waker = std::task::Waker::noop();
        let mut cx = std::task::Context::from_waker(waker);
        assert!(woken.as_mut().poll(&mut cx).is_pending(), "not woken");
        hold_one(&node, &group, "m-2");
        assert!(
            woken.as_mut().poll(&mut cx).is_ready(),
            "woken once it committed"
        );
    }
}
