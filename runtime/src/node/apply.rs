//! A processed group message's effects on the node, in one transaction
//! (`Engine._apply`, `_effects`, ADR-004): the host of
//! [`effects::effects`] over that transaction.
//!
//! The effects are recorded in one transaction of the runtime database
//! ([`Node::transact`]): what any piece defers runs only once it commits,
//! and is dropped if it rolls back.
//! The effects must not suspend (they touch the store and the core and emit
//! events, which are batched), so they are polled once inside the
//! transaction; one that suspends rolls it back (`_run_to_end`,
//! `BodySuspendedError`). The events they raise are recorded in the
//! transaction, under the message's `/apply` scope, and handed to the
//! events worker once it commits; the delivery workers are woken then.
//!
//! The delivery and its decision ([`super::decide`]), the audit row, the
//! violation counters and the transcript are written in the transaction,
//! and so is what a commit, a removal or a leave proposal does to the
//! groups ([`super::groups`]), a beacon's credit ([`super::fresh`]) and
//! the loop guard's trip ([`super::guard`]).
//! What the node doesn't run yet fails closed, each naming its port, so the
//! transaction rolls back and the message waits unacked: the floor, a
//! hold (the holds), and the services the groups' follow-up reaches that
//! other ports own ([`super::groups`] names each).

use std::cell::{Cell, RefCell, RefMut};
use std::future::Future;
use std::pin::pin;
use std::task::{Context, Poll, Waker};

use serde_json::Value;

use super::Node;
use super::groups::GroupsHost;
use super::inbound::{not_ported, storage};
use super::introductions::IntroHost;
use super::tx::InTx;
use crate::commit::own_confirmed_key;
use crate::effects::{self, Effects};
use crate::emit::{Scope, Step};
use crate::envelope;
use crate::forkwatch::{self, ForkHost};
use crate::freshness;
use crate::groups::{self, GroupError, PolicyHost};
use crate::inbound::{BoxFuture, Failure, Kind};
use crate::introductions::Sender;
use crate::journal;
use crate::limits::{self, MAX_PAYLOAD_DEPTH};
use crate::make::Made;
use crate::platform::{StorageError, Tx};
use crate::platform::{Timer, Transport};
use crate::policy::{Decision, Settings};
use crate::pyjson;
use crate::pyjson::Json;
use crate::sas::SAS_KINDS;
use crate::store::policy::{AuditRow, TranscriptKeep, TranscriptRow, audit_add, transcript_add};
use crate::store::{MemberRow, groups as groups_store, inbox, kv, members, membership};
use crate::violations::VIOLATIONS;
use crate::{last_heard, silent};

fn text<'a>(v: &'a Value, key: &str) -> &'a str {
    v.get(key).and_then(Value::as_str).unwrap_or_default()
}

/// A text field of an event's `sender` as MLS authenticated it, or empty.
fn sender_text(sender: &Value, key: &str) -> String {
    text(sender, key).to_owned()
}

/// Drive `future` to its end without suspending (`_run_to_end`): `None` if
/// it would suspend.
pub(super) fn run_to_end<F: Future>(future: F) -> Option<F::Output> {
    let mut future = pin!(future);
    match future
        .as_mut()
        .poll(&mut Context::from_waker(Waker::noop()))
    {
        Poll::Ready(output) => Some(output),
        Poll::Pending => None,
    }
}

fn ready<'a, T: Send + 'a>(value: T) -> BoxFuture<'a, T> {
    Box::pin(async move { value })
}

/// The full message, if `group_id` keeps a transcript
/// (`SafetyPolicy.transcribe`), written with its trims in `t`'s
/// transaction: `(direction, sender, msg_id)` and its `inner`. A received
/// message as it is applied, and an approved held one once it is released.
///
/// # Errors
///
/// The store's failure.
pub(super) fn transcribe<T: Transport + 'static, M: Timer + 'static>(
    t: &InTx<'_, T, M>,
    group_id: &str,
    (direction, sender, msg_id): (&str, &str, &str),
    inner: &Json,
) -> Result<(), Failure> {
    let settings = {
        let tx = t.lend();
        t.node
            .safety
            .settings(&**tx, group_id)
            .map_err(|_| storage("settings"))?
    };
    if settings
        .get("transcript")
        .and_then(serde_json::Value::as_bool)
        != Some(true)
    {
        return Ok(());
    }
    let knob = |name: &str| {
        settings
            .get(name)
            .and_then(serde_json::Value::as_i64)
            .unwrap_or(0)
    };
    let kind = match inner.get("kind") {
        Some(Json::String(kind)) => kind.as_str(),
        _ => "None",
    };
    let row = TranscriptRow {
        group_id,
        at: t.now_secs(),
        direction,
        sender,
        msg_id,
        kind,
        inner,
    };
    let keep = TranscriptKeep {
        rows: knob("transcript_max_rows"),
        sender_rows: knob("transcript_max_rows_per_sender"),
        group_bytes: knob("transcript_max_group_bytes"),
        total_bytes: t.node.kept.transcript_bytes,
    };
    t.stored(|tx| transcript_add(tx, &row, keep))
}

/// One message's effects, over the transaction recording them.
pub(super) struct Applying<'a, 't, T: Transport + 'static, M: Timer + 'static> {
    t: &'a InTx<'t, T, M>,
    /// The message's envelope.
    env: &'a Value,
    /// Whether it came from the relay, not the journal after a restart.
    from_relay: bool,
    group_id: &'a str,
    sender: &'a str,
    msg_id: &'a str,
    /// The loop guard's limit the decision read.
    max_turns: Cell<u64>,
    /// The message's `reply_to` ids, for the loop guard's record.
    reply_to: RefCell<Vec<String>>,
}

impl<T: Transport + 'static, M: Timer + 'static> Effects for Applying<'_, '_, T, M> {
    fn record(
        &self,
        state: &str,
        delivery: Option<&Json>,
        hop: Option<u64>,
    ) -> Result<(), Failure> {
        let hop = hop.and_then(|h| i64::try_from(h).ok());
        let now = self.t.now_secs();
        self.t.stored(|tx| {
            inbox::record(
                tx,
                self.sender,
                self.msg_id,
                Some(self.group_id),
                state,
                now,
                delivery,
                hop,
            )
        })
    }

    fn emit<'a>(&'a self, kind: &'a str, data: Json) -> BoxFuture<'a, Result<(), Failure>> {
        ready(self.t.emit(Some(self.group_id), kind, None, &data))
    }

    fn bump_messages(&self) -> Result<(), Failure> {
        self.t
            .stored(|tx| membership::bump_messages(tx, self.group_id))
    }

    /// The fork watch hears the message's sender in its epoch
    /// (`forks.heard`), over the message's transaction: the watch's row and
    /// any `relay_misbehaviour` it raises commit with the effects. The
    /// mailbox is the core-verified MLS sender's, from the event, never the
    /// envelope's.
    fn heard<'a>(
        &'a self,
        mailbox_id: &'a str,
        epoch: u64,
        replayed: bool,
    ) -> BoxFuture<'a, Result<(), Failure>> {
        let mut forks = Forks::new(self.t);
        let heard = forkwatch::heard(&mut forks, self.group_id, mailbox_id, epoch, replayed)
            .map_err(|e| fork_failure(self.group_id, &e));
        drop(forks);
        ready(heard.and_then(|()| {
            self.t.stored(|tx| {
                last_heard::heard(tx, self.group_id, mailbox_id, epoch)?;
                silent::heard(tx, self.group_id, mailbox_id)
            })?;
            super::renewal::heard(self.t, self.group_id)
        }))
    }

    /// A message the daemon keeps to itself, never delivered to an adapter
    /// (`_daemon_only`): an introduction, a succession vote or a SAS
    /// ceremony message, each only within the SPEC §7.2 bounds (one outside
    /// them is any other message, which the delivery drops as malformed).
    /// An introduction goes to the introductions, a succession vote to the
    /// succession, and a ceremony message to the SAS runs; none is answered
    /// "not the daemon's". A replayed one is handled too: the effects run
    /// only for a message with no inbox row, which is written in the same
    /// transaction as the handling, so a replay here is one whose earlier
    /// handling rolled back (a transient failure, a seam), never one
    /// handled already.
    fn daemon_only(&self, event: &Value) -> Result<bool, Failure> {
        let plaintext = super::event::plaintext(event);
        let Some(inner) = limits::parse_inner(&plaintext) else {
            return Ok(false);
        };
        if limits::inner_problem(&inner).is_some() {
            return Ok(false);
        }
        let kind = inner
            .get("kind")
            .and_then(Value::as_str)
            .unwrap_or_default();
        let daemons = match kind {
            "control.introduction" => DaemonOnly::Introduction,
            "control.succession_vote" => DaemonOnly::SuccessionVote,
            k if SAS_KINDS.contains(&k) => DaemonOnly::Ceremony,
            _ => return Ok(false),
        };
        match daemons {
            DaemonOnly::Introduction => self.introduction(event, &plaintext)?,
            DaemonOnly::SuccessionVote => self.succession_vote(event, &plaintext)?,
            DaemonOnly::Ceremony => {
                self.t
                    .node
                    .sas_message(self.t, self.group_id, event, &inner)?;
            }
        }
        Ok(true)
    }

    /// The delivery and its decision, over the message's transaction
    /// ([`super::decide`]).
    fn make_delivery(&self, event: &Value, replayed: bool) -> Result<Made, Failure> {
        let refs = serde_json::from_slice::<Value>(&super::event::plaintext(event))
            .ok()
            .and_then(|v| {
                v.get("reply_to")?.as_array().map(|a| {
                    a.iter()
                        .filter_map(|x| x.as_str().map(str::to_owned))
                        .collect::<Vec<_>>()
                })
            })
            .unwrap_or_default();
        *self.reply_to.borrow_mut() = refs;
        let (made, turns) = super::decide::decide(
            self.t,
            self.group_id,
            self.sender,
            self.msg_id,
            event,
            replayed,
        )?;
        self.max_turns.set(turns);
        Ok(made)
    }

    /// One metadata-only audit row, never the body (`SafetyPolicy.audit`),
    /// written with its trims in the transaction.
    fn audit(
        &self,
        identity: &str,
        kind: &str,
        size: usize,
        decision: &Decision,
    ) -> Result<(), Failure> {
        let row = AuditRow {
            group_id: self.group_id,
            at: self.t.now_secs(),
            direction: "in",
            sender: identity,
            msg_id: self.msg_id,
            kind,
            size: i64::try_from(size).unwrap_or(i64::MAX),
            decision: decision.verdict.as_str(),
            reason: &decision.reason,
        };
        let keep = self.t.node.kept.audit;
        self.t.stored(|tx| audit_add(tx, &row, keep))
    }

    /// The limit the decision read; asked only once it was made. Before,
    /// 0: the loop guard (a seam) would trip on any hop.
    fn max_turns(&self) -> u64 {
        self.max_turns.get()
    }

    /// The loop guard's trip pauses the group once, with a `control.pause`
    /// the node's send path queues in the message's transaction
    /// ([`super::guard`]).
    fn loop_guard<'a>(&'a self, identity: &'a str, hop: u64) -> BoxFuture<'a, Result<(), Failure>> {
        let refs = self.reply_to.borrow().clone();
        ready(self.t.trip_loop_guard_with_refs(
            self.group_id,
            self.msg_id,
            identity,
            hop,
            self.max_turns(),
            &refs,
        ))
    }

    /// A beacon goes to freshness (`freshness.on_beacon`), over the
    /// message's transaction ([`super::fresh::FreshTx`]), with the group as
    /// the transaction holds it. It may confirm the group, too, whether or not
    /// the group's policy asks for beacons.
    fn on_beacon<'a>(
        &'a self,
        identity: &'a str,
        mailbox: &'a str,
        epoch: u64,
        body: &'a Json,
    ) -> BoxFuture<'a, Result<(), Failure>> {
        let heard = (|| {
            let Some(group) = self.t.stored(|tx| groups_store::get(tx, self.group_id))? else {
                return Ok(());
            };
            let message = (self.sender, self.msg_id);
            super::way_back::heard(self.t, self.group_id, mailbox, message, epoch)?;
            let epoch = i64::try_from(epoch).unwrap_or(i64::MAX);
            let host = super::fresh::FreshTx::new(self.t);
            run_to_end(freshness::on_beacon(&host, &group, identity, epoch, body))
                .unwrap_or_else(|| Err(storage("suspended")))
        })();
        ready(heard)
    }

    /// The grant the message carries, if it is a `control.floor` within
    /// the SPEC §7.2 bounds (`_floor_inner`).
    fn floor_grant(&self, event: &Value) -> Option<Value> {
        super::floor::floor_inner(event).map(Value::Object)
    }

    /// A valid grant moves the group's floor register (SPEC §9.3), in the
    /// message's transaction.
    fn accept_floor<'a>(
        &'a self,
        event: &'a Value,
        grant: Value,
    ) -> BoxFuture<'a, Result<(), Failure>> {
        let Value::Object(inner) = grant else {
            return ready(Ok(()));
        };
        ready(super::floor::accept(self.t, self.group_id, event, &inner))
    }

    fn agent_is_out(&self) -> Result<bool, Failure> {
        self.t
            .stored(|tx| crate::store::leaves::agent_is_out(tx, self.group_id))
    }

    /// A drop counts against its sender (`SafetyPolicy.violation`): the
    /// `repeated_violations` alert's data when the count reaches the
    /// group's threshold, at most once per window and sender. The count and
    /// the alert mark are part of the transaction: given back if it rolls
    /// back.
    fn violation(&self, identity: &str, reason: &str) -> Result<Option<Json>, Failure> {
        if !VIOLATIONS.contains(&reason) {
            return Ok(None);
        }
        let settings = self.settings()?;
        Ok(super::failed::count_violation(
            self.t,
            &settings,
            self.group_id,
            identity,
            reason,
        ))
    }

    /// The message held for the human (`_hold_inbound`), in the message's
    /// transaction.
    fn hold<'a>(&'a self, delivery: &'a Json, size: usize) -> BoxFuture<'a, Result<(), Failure>> {
        ready(super::holds::hold_inbound(
            self.t,
            self.group_id,
            (self.sender, self.msg_id),
            delivery,
            size,
        ))
    }

    /// [`transcribe`]: a received message.
    fn transcribe(&self, identity: &str, delivery: &Json) -> Result<(), Failure> {
        let inner = delivery.get("inner").unwrap_or(&Json::Null);
        transcribe(self.t, self.group_id, ("in", identity, self.msg_id), inner)
    }

    fn defer_wake(&self) {
        self.t.wake_delivery();
    }

    /// `close_pending/{group}` is the message's id until the human answers.
    fn close_pending(&self) -> Result<(), Failure> {
        let key = format!("close_pending/{}", self.group_id);
        self.t.stored(|tx| kv::set(tx, &key, self.msg_id))
    }

    fn own_confirmed(&self) -> Result<(), Failure> {
        let key = own_confirmed_key(self.group_id);
        self.t.stored(|tx| kv::set(tx, &key, self.msg_id))?;
        // Reported as failed, and landed all the same.
        self.t
            .stored(|tx| crate::store::outbox::landed(tx, self.group_id, self.msg_id))
    }

    /// What a merged commit does to the group (`GroupService.after_commit`),
    /// over the message's transaction: the envelope's routing and epoch
    /// hints are checked only for a message that came from the relay.
    fn after_commit<'a>(
        &'a self,
        event: &'a Value,
        own: bool,
    ) -> BoxFuture<'a, Result<(), Failure>> {
        // Messages that waited for this commit may go, and so may deliveries:
        // it may have ended what `require_verified` waits for (SPEC §10.4).
        self.t.wake_outbox();
        self.t.wake_delivery();
        let merged = own.then_some(self.msg_id);
        if let Err(e) = self
            .t
            .stored(|tx| crate::store::outbox::end_refused(tx, self.group_id, merged))
        {
            return ready(Err(e));
        }
        let env = self.relay_env();
        let summary = Json::from(event);
        let done = self.groups(|host| {
            run_to_end(async {
                groups::forget_leaves(host, self.group_id, &summary)?;
                groups::after_commit(host, self.group_id, &summary, env.as_ref(), own).await
            })
        });
        ready(done.and_then(|()| {
            let now = self.t.now_secs();
            let added = self.t.stored(|tx| {
                last_heard::after_commit(tx, self.group_id, event)?;
                silent::after_commit(tx, self.group_id, event, own, now)
            })?;
            if added {
                self.t.node.wake_groups(); // it names them when their time is up
            }
            self.owner_in_browser(&event["epoch"])
        }))
    }

    /// This instance's removal (`GroupService.on_removed`); a summary an
    /// older daemon journalled may lack `left`
    /// ([`journal::older_daemon`]).
    fn removed<'a>(&'a self, event: &'a Value) -> BoxFuture<'a, Result<(), Failure>> {
        if event[super::event::RETURNS] == true {
            return ready(super::way_back::replaced_in(self.t, self.group_id));
        }
        // Messages that waited for a commit end with the group.
        self.t.wake_outbox();
        if let Err(e) = self
            .t
            .stored(|tx| crate::store::outbox::end_refused(tx, self.group_id, None))
        {
            return ready(Err(e));
        }
        let legacy = self.older_daemon();
        ready(legacy.and_then(|legacy| {
            self.groups(|host| {
                run_to_end(groups::on_removed(
                    host,
                    self.group_id,
                    &Json::from(event),
                    legacy,
                ))
            })
        }))
    }

    /// Another member's leave proposal (`GroupService.on_leave_proposed`).
    fn leave_proposed<'a>(&'a self, event: &'a Value) -> BoxFuture<'a, Result<(), Failure>> {
        let member = Json::from(event.get("member").unwrap_or(&Value::Null));
        let mailbox = event["member"]["mailbox_id"].as_str().unwrap_or_default();
        let done =
            self.groups(|host| run_to_end(groups::on_leave_proposed(host, self.group_id, &member)));
        ready(done.and_then(|()| {
            self.t.stored(|tx| {
                last_heard::proposed(tx, self.group_id, mailbox)?;
                silent::heard(tx, self.group_id, mailbox)
            })
        }))
    }
}

/// The kinds of message the daemon keeps to itself.
enum DaemonOnly {
    Introduction,
    SuccessionVote,
    Ceremony,
}

impl<T: Transport + 'static, M: Timer + 'static> Applying<'_, '_, T, M> {
    /// Whether the group is active, read in the transaction.
    fn group_active(&self) -> Result<bool, Failure> {
        let group = self
            .t
            .stored(|tx| crate::store::groups::get(tx, self.group_id))?;
        Ok(group.is_some_and(|g| g.status == "active"))
    }

    /// The message recorded dropped, and nothing else of it.
    fn dropped(&self) -> Result<String, Failure> {
        self.record("dropped", None, None)?;
        Ok("dropped".into())
    }

    /// The group's safety settings, read in the transaction.
    fn settings(&self) -> Result<Settings, Failure> {
        let tx = self.t.lend();
        self.t
            .node
            .safety
            .settings(&**tx, self.group_id)
            .map_err(|_| storage("settings"))
    }

    /// The envelope, for a message that came from the relay (`env if
    /// from_relay else None`).
    fn relay_env(&self) -> Option<Json> {
        self.from_relay.then(|| Json::from(self.env))
    }

    /// `body` over the groups' host; a seam it hit rolls the message back
    /// whatever the groups answered, and a body that would suspend fails.
    fn groups(
        &self,
        body: impl FnOnce(&GroupsHost<'_, '_, T, M>) -> Option<Result<(), GroupError>>,
    ) -> Result<(), Failure> {
        let host = GroupsHost::new(self.t);
        let Some(answer) = body(&host) else {
            return Err(Failure {
                kind: Kind::Fails,
                group_id: Some(self.group_id.to_owned()),
                reason: "BodySuspendedError".into(),
            });
        };
        let answer = match (answer, host.seam()) {
            (_, Some(port)) => Err(GroupError::Failed(format!("not_ported: {port}"))),
            (answer, None) => answer,
        };
        host.settled(answer)
            .map_err(|e| host.failure(self.group_id, e))
    }

    /// A browser member that owns the group with no instance elsewhere tells
    /// its application, whose calls are the agent's, that nobody can act as
    /// the owner, and what helps: once for each time it comes to that. The
    /// others refuse to make it so (`groups::owner_in_browser`), but an older
    /// version doesn't ask, and a native instance may leave.
    fn owner_in_browser(&self, epoch: &Value) -> Result<(), Failure> {
        if self.t.node.may_own {
            return Ok(());
        }
        // Whether it is so, and then whether the policy has succession on.
        let mut stuck = None;
        self.groups(|host| {
            Some((|| {
                let policy = host.policy(self.group_id)?;
                let me = self.t.node.me();
                if policy.get("owner") == Some(&Json::String(me.clone()))
                    && host.only_in_browsers(self.group_id, &me)?
                {
                    let on = policy.get("succession").is_some_and(|s| *s != Json::Null);
                    stuck = Some(on);
                }
                Ok(())
            })())
        })?;
        let key = format!("owner-in-browser/{}", self.group_id);
        let told = self.t.stored(|tx| kv::get(tx, &key))?.is_some();
        let Some(succession) = stuck else {
            if told {
                self.t.stored(|tx| kv::delete(tx, &key))?;
            }
            return Ok(());
        };
        if told {
            return Ok(());
        }
        self.t.stored(|tx| kv::set(tx, &key, "told"))?;
        let warning = if succession {
            groups::OWNER_IN_BROWSER_SUCCESSION
        } else {
            groups::OWNER_IN_BROWSER
        };
        let data = Json::Object(vec![
            ("epoch".into(), Json::from(epoch)),
            ("succession".into(), Json::Bool(succession)),
            ("warning".into(), Json::String(warning.into())),
        ]);
        self.t
            .emit(Some(self.group_id), "owner_in_browser", None, &data)
    }

    /// Whether this message's journal entry was written by a daemon from
    /// before summaries reported leaves (`_journalled_by_an_older_daemon`).
    fn older_daemon(&self) -> Result<bool, Failure> {
        let databases = self.t.node.databases().ok_or_else(|| storage("stopped"))?;
        let client = databases
            .client()
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let pending = client
            .journal_pending()
            .map_err(|e| storage(e.to_string()))?;
        let key = envelope::journal_key(self.sender, self.msg_id);
        Ok(journal::older_daemon(
            pending
                .iter()
                .map(|e| (e.key.as_str(), e.context.as_slice())),
            &key,
        ))
    }

    /// The daemon message's inner, as JSON: one the bounds took but this
    /// parse doesn't fails the message alone (`ValueError`).
    fn daemon_inner(&self, plaintext: &[u8]) -> Result<Json, Failure> {
        pyjson::loads(plaintext, MAX_PAYLOAD_DEPTH).map_err(|_| Failure {
            kind: Kind::Fails,
            group_id: Some(self.group_id.to_owned()),
            reason: "ValueError".into(),
        })
    }

    /// A received `control.introduction` (`introductions.on_message`), over
    /// the message's transaction; its sender as MLS authenticated it.
    fn introduction(&self, event: &Value, plaintext: &[u8]) -> Result<(), Failure> {
        let sender = &event["sender"];
        let sender = Sender {
            identity: sender_text(sender, "identity"),
            instance_id_hex: sender_text(sender, "instance_id_hex"),
            signature_key: sender
                .get("signature_key")
                .and_then(Value::as_str)
                .and_then(|k| agentconnect_core::encoding::b64_decode(k, "signature_key").ok()),
        };
        let inner = self.daemon_inner(plaintext)?;
        let host = IntroHost::new(self.t);
        let mut tx = self.t.lend();
        let (handled, taken) = {
            let mut introductions = self.t.node.introductions();
            let handled =
                introductions.on_message(&host, &mut **tx, self.group_id, &sender, &inner);
            (handled, introductions.taken())
        };
        // What it counted is the message's transaction's: given back unless
        // that commits, so a message tried again isn't counted twice.
        if !taken.is_empty() {
            let shared = self.t.node.introductions_state();
            crate::after_commit::on_rollback(Box::new(move || {
                // Counts left poisoned aren't decided on again.
                let _ = shared.lock().map(|mut i| i.give_back(&taken));
            }));
        }
        // A seam the service hit rolls it back whatever it answered: a
        // value-returning stub lets it carry on, on a placeholder.
        match (handled, host.seam()) {
            (_, Some(port)) => Err(not_ported(port)),
            (Ok(()), None) => Ok(()),
            (Err(e), None) => Err(storage(e)),
        }
    }

    /// A received `control.succession_vote` (`succession.on_message`),
    /// over the message's transaction; its sender as MLS authenticated it.
    fn succession_vote(&self, event: &Value, plaintext: &[u8]) -> Result<(), Failure> {
        let identity = sender_text(&event["sender"], "identity");
        let inner = self.daemon_inner(plaintext)?;
        super::succession::on_vote(self.t, self.group_id, &identity, &inner)
    }
}

/// The fork watch's host over the message's transaction, lent whole.
pub(super) struct Forks<'b, 'a, T: Transport + 'static, M: Timer + 'static> {
    t: &'b InTx<'a, T, M>,
    tx: RefMut<'b, &'a mut dyn Tx>,
    mailbox: String,
}

impl<'b, 'a, T: Transport + 'static, M: Timer + 'static> Forks<'b, 'a, T, M> {
    /// The watch over `t`, which it borrows whole until dropped.
    pub(super) fn new(t: &'b InTx<'a, T, M>) -> Self {
        Self {
            t,
            tx: t.lend(),
            mailbox: t.node.mailbox(),
        }
    }
}

impl<T: Transport + 'static, M: Timer + 'static> ForkHost for Forks<'_, '_, T, M> {
    fn tx(&mut self) -> &mut dyn Tx {
        &mut **self.tx
    }

    fn now(&self) -> i64 {
        self.t.now_secs()
    }

    fn mailbox(&self) -> &str {
        &self.mailbox
    }

    fn drained(&self) -> bool {
        self.t.node.link_drained()
    }

    fn members(&mut self, group_id: &str) -> Result<Vec<MemberRow>, forkwatch::Error> {
        members::of(&**self.tx, group_id).map_err(forkwatch::Error::Storage)
    }

    fn emit(
        &mut self,
        group_id: &str,
        kind: &str,
        cause: &str,
        data: Json,
    ) -> Result<(), forkwatch::Error> {
        self.t
            .emit_with(&mut **self.tx, Some(group_id), kind, Some(cause), &data)
            .map_err(|f| forkwatch::Error::Storage(StorageError::Backend(f.reason)))
    }
}

/// What a fork watch failure means for the message: a store failure is
/// retried; a stored watch that isn't the Python's shape fails the message
/// alone (never read as no watch).
fn fork_failure(group_id: &str, e: &forkwatch::Error) -> Failure {
    Failure {
        kind: if e.transient() {
            Kind::Transient
        } else {
            Kind::Fails
        },
        group_id: Some(group_id.to_owned()),
        reason: if e.transient() {
            "StorageError".into()
        } else {
            "ForkWatchState".into()
        },
    }
}

impl<T: Transport + 'static, M: Timer + 'static> Node<T, M> {
    /// `_apply` of a message's effects: `body` in one transaction, under
    /// the message's `/apply` scope; `None` from it (the effects would
    /// suspend) rolls it back (`BodySuspendedError`). A message recorded
    /// already keeps its state, and `body` doesn't run.
    fn apply(
        &self,
        path: &str,
        env: &Value,
        from_relay: bool,
        body: impl FnOnce(&Applying<'_, '_, T, M>) -> Option<Result<String, Failure>>,
    ) -> Result<String, Failure> {
        let (group_id, sender, msg_id) = (
            text(env, "group_id"),
            text(env, "sender"),
            text(env, "msg_id"),
        );
        let scope = Scope::new(sender, msg_id, Step::Apply);
        self.transact(Some(&scope), |t| {
            // Recorded since the caller looked: the outbox and the inbound
            // worker may both finish an own commit. Its effects are in.
            if let Some(state) = t.stored(|tx| inbox::state(tx, sender, msg_id))? {
                return Ok(state);
            }
            let applying = Applying {
                t,
                env,
                from_relay,
                group_id,
                sender,
                msg_id,
                max_turns: Cell::new(0),
                reply_to: RefCell::default(),
            };
            let done = body(&applying).unwrap_or_else(|| {
                tracing::error!(path, "transaction_body_suspended");
                Err(Failure {
                    kind: Kind::Fails,
                    group_id: Some(group_id.to_owned()),
                    reason: "BodySuspendedError".into(),
                })
            })?;
            t.failpoints(path)?;
            Ok(done)
        })
    }

    /// [`Node::apply`] for the message `msg_id` of the peer's mailbox
    /// `mb-peer` in `group_id`, for the node's own tests.
    #[cfg(test)]
    pub(super) fn apply_for_test(
        &self,
        group_id: &str,
        msg_id: &str,
        body: impl FnOnce(&Applying<'_, '_, T, M>) -> Option<Result<String, Failure>>,
    ) -> Result<String, Failure> {
        let env = serde_json::json!({"group_id": group_id, "sender": "mb-peer", "msg_id": msg_id});
        self.apply("receive", &env, false, body)
    }

    /// A message's effects (`_effects`) in one transaction (`_apply`). The
    /// group may have ended since the caller looked, on another thread: then
    /// the message is recorded dropped, as [`Node::apply_dropped`] does.
    pub(super) fn apply_effects(
        &self,
        path: &str,
        env: &Value,
        event: &Value,
        from_relay: bool,
    ) -> Result<String, Failure> {
        let size = super::event::plaintext(event).len();
        self.apply(path, env, from_relay, |applying| {
            match applying.group_active() {
                Ok(true) => run_to_end(effects::effects(applying, env, event, size)),
                Ok(false) => Some(applying.dropped()),
                Err(failure) => Some(Err(failure)),
            }
        })
    }

    /// A message whose group is no longer active: recorded dropped, in its
    /// own transaction (`_finish`'s `dropped`).
    pub(super) fn apply_dropped(&self, path: &str, env: &Value) -> Result<String, Failure> {
        self.apply(path, env, false, |applying| Some(applying.dropped()))
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;
    use crate::emit;
    use crate::node::test_support::{Native, node, query};
    use crate::platform::Storage as _;
    use crate::platform::{NativeTransport, SqlValue, TokioTimer};

    fn env(group: &str, msg_id: &str) -> Value {
        json!({"group_id": group, "sender": "mb-peer", "msg_id": msg_id})
    }

    /// A daemon message whose inner the bounds took but isn't JSON fails
    /// alone, in its group, as the Python's `ValueError`.
    #[test]
    fn a_daemon_inner_that_isnt_json_fails_alone() {
        let (_dir, node, group) = node();
        let env = json!({});
        let failure = node
            .transact(None, |t| {
                let applying = Applying {
                    t,
                    env: &env,
                    from_relay: true,
                    group_id: &group,
                    sender: "ac:v0:peer",
                    msg_id: "m1",
                    max_turns: Cell::new(0),
                    reply_to: RefCell::default(),
                };
                applying.daemon_inner(b"{not json")
            })
            .unwrap_err();
        assert_eq!(
            (
                failure.kind,
                failure.group_id.as_deref(),
                failure.reason.as_str()
            ),
            (Kind::Fails, Some(group.as_str()), "ValueError")
        );
    }

    /// What the effects record commits together, and only then are the
    /// events handed on and the delivery workers woken.
    #[tokio::test]
    async fn what_the_effects_record_commits_then_is_handed_on() {
        let (_dir, node, group) = node();
        let (wakes, notified) = (node.event_wakes(), node.delivery_wakes());
        let state = node
            .apply("receive", &env(&group, "m-1"), false, |a| {
                let reason = Json::Object(vec![("reason".into(), Json::String("r".into()))]);
                Some(
                    run_to_end(a.emit("relay_misbehaviour", reason))
                        .unwrap()
                        .and_then(|()| a.close_pending())
                        .and_then(|()| a.own_confirmed())
                        .and_then(|()| a.record("pending", None, Some(1)))
                        .map(|()| {
                            a.defer_wake();
                            "pending".to_owned()
                        }),
                )
            })
            .unwrap();
        assert_eq!(state, "pending");
        assert_eq!(
            query(&node, "SELECT sender, msg_id, state, hop FROM inbox"),
            [vec![
                SqlValue::Text("mb-peer".into()),
                SqlValue::Text("m-1".into()),
                SqlValue::Text("pending".into()),
                SqlValue::Integer(1),
            ]]
        );
        assert_eq!(
            query(
                &node,
                "SELECT key, value FROM kv WHERE key LIKE 'close_pending/%' \
                 OR key LIKE 'own-commit-confirmed/%' ORDER BY key"
            ),
            [
                vec![
                    SqlValue::Text(format!("close_pending/{group}")),
                    SqlValue::Text("m-1".into())
                ],
                vec![
                    SqlValue::Text(format!("own-commit-confirmed/{group}")),
                    SqlValue::Text("m-1".into())
                ],
            ]
        );
        // Its event, under the message's /apply scope, then handed on.
        let event = query(
            &node,
            "SELECT type, event_id FROM events WHERE type = 'relay_misbehaviour'",
        );
        let mut causes = emit::Causes::default();
        causes.enter(Scope::new("mb-peer", "m-1", Step::Apply).as_str());
        let reason = Json::Object(vec![("reason".into(), Json::String("r".into()))]);
        let id = emit::event_id(
            Some(&group),
            "relay_misbehaviour",
            None,
            &reason,
            &mut causes,
            &agentconnect_core::rng::Rng::for_test("unused"),
        )
        .unwrap();
        assert_eq!(
            event,
            [vec![
                SqlValue::Text("relay_misbehaviour".into()),
                SqlValue::Text(id)
            ]]
        );
        assert_eq!(
            node.event_wakes(),
            wakes + 2,
            "the events worker is told when it is recorded, and when handed on"
        );
        assert_eq!(
            node.delivery_wakes(),
            notified + 1,
            "the delivery workers wake"
        );
    }

    /// Nothing deferred, nobody woken; an event of a group hidden from the
    /// agent is the human's, read in the same transaction.
    #[tokio::test]
    async fn a_hidden_groups_event_is_the_humans_and_nothing_deferred_wakes_nobody() {
        let (_dir, node, group) = node();
        let notified = node.delivery_wakes();
        node.databases()
            .unwrap()
            .store()
            .transaction(|tx| tx.execute("UPDATE groups SET hidden = 1", &[]).map(drop))
            .unwrap();
        node.apply("receive", &env(&group, "m-4"), false, |a| {
            let reason = Json::Object(vec![("reason".into(), Json::String("h".into()))]);
            Some(
                run_to_end(a.emit("relay_misbehaviour", reason))
                    .unwrap()
                    .map(|()| "done".into()),
            )
        })
        .unwrap();
        assert_eq!(node.delivery_wakes(), notified, "nothing deferred");
        assert_eq!(
            query(
                &node,
                r#"SELECT agent_seq IS NULL, notified FROM events WHERE data = '{"reason": "h"}'"#
            ),
            [vec![SqlValue::Integer(1), SqlValue::Integer(1)]]
        );
    }

    /// A host that asks for the transaction whole borrows it ([`InTx::lend`])
    /// and raises events through it ([`InTx::emit_with`]): they commit with
    /// what it wrote, and roll back with it.
    #[tokio::test]
    async fn events_raised_through_a_lent_transaction_follow_it() {
        let (_dir, node, group) = node();
        let reason = Json::Object(vec![("reason".into(), Json::String("lent".into()))]);
        let raise = |t: &InTx<'_, NativeTransport, TokioTimer>, key: &str| {
            let mut tx = t.lend();
            kv::set(&mut **tx, key, "v").unwrap();
            t.emit_with(
                &mut **tx,
                Some(&group),
                "relay_misbehaviour",
                Some(key),
                &reason,
            )
        };
        let wakes = node.event_wakes();
        node.transact(None, |t| raise(t, "lent/kept")).unwrap();
        let failed = node
            .transact(None, |t| {
                raise(t, "lent/rolled-back")?;
                Err::<(), _>(not_ported("test"))
            })
            .unwrap_err();
        assert_eq!(failed.reason, "not_ported:test");
        assert_eq!(
            query(&node, "SELECT key FROM kv WHERE key LIKE 'lent/%'"),
            [vec![SqlValue::Text("lent/kept".into())]]
        );
        // Its id from the cause given (`Engine._record`).
        let id = emit::event_id(
            Some(&group),
            "relay_misbehaviour",
            Some("lent/kept"),
            &reason,
            &mut emit::Causes::default(),
            &agentconnect_core::rng::Rng::for_test("unused"),
        )
        .unwrap();
        assert_eq!(
            query(
                &node,
                r#"SELECT event_id FROM events WHERE data = '{"reason": "lent"}'"#
            ),
            [vec![SqlValue::Text(id)]]
        );
        assert_eq!(
            node.event_wakes(),
            wakes + 3,
            "recorded twice, handed on once"
        );
    }

    /// The fork watch hears a message's sender over its transaction: a
    /// survivor heard in the watched epoch leaves the watch, committed with
    /// the effects; a stored watch that isn't the Python's shape fails the
    /// message alone, never read as no watch.
    #[tokio::test]
    async fn the_fork_watch_hears_over_the_messages_transaction() {
        let (_dir, node, group) = node();
        let watch = |text: &str| {
            node.databases()
                .unwrap()
                .store()
                .transaction(|tx| kv::set(tx, &forkwatch::key(&group), text))
                .unwrap();
        };
        watch(
            r#"{"alerted": false, "epoch": 1, "since": 0, "survivors": {"mb-a": null, "mb-b": null}}"#,
        );
        node.apply("receive", &env(&group, "m-1"), false, |a| {
            Some(
                run_to_end(a.heard("mb-a", 1, false))
                    .unwrap()
                    .map(|()| "done".into()),
            )
        })
        .unwrap();
        assert_eq!(
            query(&node, "SELECT value FROM kv WHERE key LIKE 'fork-watch/%'"),
            [vec![SqlValue::Text(
                r#"{"alerted": false, "epoch": 1, "since": 0, "survivors": {"mb-b": null}}"#.into()
            )]]
        );
        watch("{}");
        let failed = node
            .apply("receive", &env(&group, "m-2"), false, |a| {
                Some(
                    run_to_end(a.heard("mb-b", 1, false))
                        .unwrap()
                        .map(|()| "done".into()),
                )
            })
            .unwrap_err();
        assert_eq!(failed.kind, Kind::Fails);
        assert_eq!(failed.reason, "ForkWatchState");
    }

    /// An application event from a peer, its inner message `inner`.
    fn event_of(inner: &Value, replayed: bool) -> Value {
        let plaintext = serde_json::to_vec(inner).unwrap();
        json!({"type": "application", "epoch": 0, "replayed": replayed,
            "sender": {"identity": "ac:v0:peer", "instance_id_hex": "00", "mailbox_id": "mb-peer"},
            "plaintext": agentconnect_core::encoding::b64(&plaintext)})
    }

    /// An identity of a key derived from the per-run seed.
    fn identity_for(label: &str) -> String {
        agentconnect_core::Identity::generate(&agentconnect_core::Rng::for_test(label))
            .unwrap()
            .id()
    }

    fn inner_of(kind: &str, body: &Value) -> Value {
        json!({"v": 0, "seq": 1, "sender": "ac:v0:peer", "instance_id": "00", "to": ["*"],
            "hop": 0, "origin": "agent", "kind": kind, "body": body})
    }

    /// A received `control.floor` within the bounds is a grant, and a
    /// valid one moves the group's floor register in the message's
    /// transaction (SPEC §9.3); one from a sender who may not grant moves
    /// nothing, and nothing else is a grant.
    #[tokio::test]
    async fn a_floor_grant_moves_the_register() {
        let (_dir, node, group) = node();
        let (me, instance) = (node.me(), format!("{:016x}", node.instance().instance_id()));
        // The register's facts for epoch 0 say moderated: its owner (this
        // instance) may grant.
        node.databases()
            .unwrap()
            .store()
            .transaction(|tx| {
                tx.execute(
                    "UPDATE floor_state SET state = \
                     json_set(state, '$.facts.0.mode', 'moderated') WHERE group_id = ?",
                    &[SqlValue::Text(group.clone())],
                )
                .map(drop)
            })
            .unwrap();
        let grant = |sender: &str, kind: &str, hop: u64| {
            let inner = json!({"v": 0, "seq": 1, "sender": sender, "instance_id": instance,
                "to": ["*"], "hop": hop, "origin": "agent", "kind": kind,
                "body": {"holder": me, "counter": 1}});
            let plaintext = serde_json::to_vec(&inner).unwrap();
            json!({"type": "application", "epoch": 0, "replayed": false,
                "sender": {"identity": sender, "instance_id_hex": instance, "mailbox_id": "mb"},
                "plaintext": agentconnect_core::encoding::b64(&plaintext)})
        };
        let accept = |event: &Value| {
            node.apply("receive", &env(&group, "m"), false, |a| {
                let Some(grant) = a.floor_grant(event) else {
                    return Some(Ok("none".into()));
                };
                Some(run_to_end(a.accept_floor(event, grant))?.map(|()| "done".into()))
            })
            .unwrap()
        };
        let holder = || query(&node, "SELECT holder FROM floor_state")[0][0].clone();
        assert_eq!(holder(), SqlValue::Null);
        let stranger = format!("ac:v0:{}", "S".repeat(43));
        assert_eq!(accept(&grant(&stranger, "control.floor", 0)), "done");
        assert_eq!(holder(), SqlValue::Null, "a sender who may not grant");
        assert_eq!(accept(&grant(&me, "a2a.message", 0)), "none");
        assert_eq!(
            accept(&grant(&me, "control.floor", u64::MAX)),
            "none",
            "outside the bounds"
        );
        assert_eq!(holder(), SqlValue::Null);
        assert_eq!(accept(&grant(&me, "control.floor", 0)), "done");
        assert_eq!(holder(), SqlValue::Text(me.clone()));
        // Told, once the transaction committed.
        let changed = query(
            &node,
            "SELECT COUNT(*) FROM events WHERE type = 'floor_changed'",
        );
        assert_eq!(changed[0][0], SqlValue::Integer(1));
    }

    /// A peer's commitment, received in a message whose effects commit,
    /// is the SAS runs': a start with that peer then pairs with its
    /// instance at once. In effects that roll back, it is never held.
    #[tokio::test]
    async fn a_ceremony_message_reaches_the_sas_runs() {
        use crate::node::sas::tests::{peer, with_peer};
        use crate::sas::run::{self, RunError};
        let instance = "00000000000000aa";
        let commitment = agentconnect_core::rng::Rng::for_test("node/sas commitment")
            .array::<32>()
            .unwrap();
        let token = "human token";
        let human = crate::tokens::HumanDigest::for_tests(token);
        let human = human.admit(token).unwrap();
        for commit in [false, true] {
            let (_dir, node, group) = node();
            with_peer(&node, &group);
            let inner = json!({"v": 0, "seq": 1, "sender": peer(), "instance_id": instance,
                "to": [node.me()], "hop": 0, "origin": "human", "kind": "control.sas_commit",
                "body": {"commitment": agentconnect_core::encoding::b64(&commitment),
                    "epoch": 0, "peer": node.me()}});
            let plaintext = serde_json::to_vec(&inner).unwrap();
            let event = json!({"type": "application", "epoch": 0, "replayed": false,
                "sender": {"identity": peer(), "instance_id_hex": instance, "mailbox_id": "mb-peer"},
                "plaintext": agentconnect_core::encoding::b64(&plaintext)});
            let got = node.apply("receive", &env(&group, "m"), false, |a| {
                let handled = a.daemon_only(&event);
                Some(if commit {
                    handled.map(|_| String::new())
                } else {
                    Err(not_ported("test roll back"))
                })
            });
            assert_eq!(got.is_ok(), commit);
            let view = node
                .transact(None, |t| {
                    node.with_runs(t, Some(&group), |h, runs| {
                        run::start(&human, h, runs, &group, &peer(), None, false).map_err(|e| {
                            match e {
                                RunError::Failed(e) => e,
                                RunError::Refused(r) => panic!("refused: {}", r.message),
                            }
                        })
                    })
                })
                .unwrap();
            let view = Value::from(&view);
            let paired = if commit { json!(instance) } else { Value::Null };
            assert_eq!(view["peer_instance"], paired, "{view}");
        }
    }

    /// What the daemon keeps to itself, by kind, within the SPEC §7.2
    /// bounds: an introduction goes to the introductions (which drop it,
    /// with its audit row, here), a succession vote to the succession (which
    /// drops it, audited), and a SAS ceremony message to the SAS runs (which
    /// keep one that isn't shaped as a ceremony message to themselves, and
    /// drop it); replayed, each is handled the same way (its earlier
    /// handling rolled back). Nothing else is the daemon's: an agent message, one whose body names
    /// a daemon kind, a daemon kind outside the bounds (the
    /// delivery drops it as malformed), or a kind spelled differently.
    #[tokio::test]
    async fn the_daemon_keeps_its_own_messages_by_kind() {
        let (_dir, node, group) = node();
        let daemon_only = |inner: Value, replayed: bool| {
            let event = event_of(&inner, replayed);
            let mut answer = None;
            let _ = node.apply("receive", &env(&group, "m"), false, |a| {
                answer = Some(a.daemon_only(&event));
                Some(Err(not_ported("test roll back")))
            });
            answer.unwrap()
        };
        let intro = inner_of("control.introduction", &json!({"introduced": "ac:v0:x"}));
        assert!(
            daemon_only(intro.clone(), false).unwrap(),
            "the introductions'"
        );
        assert!(
            daemon_only(intro, true).unwrap(),
            "replayed: the introductions' too"
        );
        let vote = inner_of("control.succession_vote", &json!({}));
        assert!(
            daemon_only(vote.clone(), false).unwrap(),
            "the succession's"
        );
        assert!(daemon_only(vote, true).unwrap());
        for kind in crate::sas::SAS_KINDS {
            let ceremony = inner_of(kind, &json!({}));
            assert!(daemon_only(ceremony.clone(), false).unwrap(), "SAS");
            assert!(daemon_only(ceremony, true).unwrap(), "SAS, replayed too");
        }
        let agent = inner_of("a2a.message", &json!({"kind": "control.introduction"}));
        assert!(!daemon_only(agent, false).unwrap(), "an agent message");
        let mut outside = inner_of("control.introduction", &json!({}));
        outside["to"] = json!("not a list");
        assert!(!daemon_only(outside, false).unwrap(), "outside the bounds");
        let spelled = inner_of("Control.Introduction", &json!({}));
        assert!(!daemon_only(spelled, false).unwrap(), "another kind");
        assert!(!daemon_only(json!("not an object"), false).unwrap());
    }

    /// The effects a port decides on answer the least trusting value until
    /// the decision is made: before it, the loop guard would trip on any
    /// hop, and no grant moves the floor register.
    #[tokio::test]
    async fn the_effects_answer_the_least_trusting_value_before_the_decision() {
        let (_dir, node, group) = node();
        node.apply("receive", &env(&group, "values"), false, |a| {
            assert_eq!(a.max_turns(), 0, "the loop guard would trip on any hop");
            assert_eq!(a.floor_grant(&json!({})), None);
            // Only a grant that is an object moves the register.
            assert_eq!(
                run_to_end(a.accept_floor(&json!({}), Value::Null)),
                Some(Ok(()))
            );
            Some(Err(not_ported("test")))
        })
        .unwrap_err();
    }

    fn data_of(node: &Native, kind: &str) -> Vec<Value> {
        query(
            node,
            &format!("SELECT data FROM events WHERE type = '{kind}' ORDER BY seq"),
        )
        .iter()
        .map(|row| match &row[0] {
            SqlValue::Text(t) => serde_json::from_str(t).unwrap(),
            other => panic!("{other:?}"),
        })
        .collect()
    }

    /// The loop guard trips in the message's transaction, for the message
    /// and at the limit its decision read (`_loop_guard`): the `loop_guard`
    /// event and the group's `control.pause`, replying to it, commit with
    /// the message's record; a body that fails after the trip keeps none
    /// of it, and the guard isn't paused.
    #[tokio::test]
    async fn the_loop_guard_trips_with_the_message_or_not_at_all() {
        let (_dir, node, group) = node();
        let pauses = |node: &Native| {
            query(
                node,
                "SELECT json_extract(payload, '$.inner.reply_to') FROM outbox \
                 WHERE json_extract(payload, '$.inner.kind') = 'control.pause'",
            )
        };
        node.apply("receive", &env(&group, "m-back"), false, |a| {
            a.record("done", None, None).unwrap();
            run_to_end(a.loop_guard("ac:v0:peer", 9)).unwrap().unwrap();
            Some(Err(not_ported("test")))
        })
        .unwrap_err();
        assert_eq!(data_of(&node, "loop_guard"), Vec::<Value>::new());
        assert_eq!(pauses(&node), Vec::<Vec<SqlValue>>::new());
        assert_eq!(
            query(
                &node,
                "SELECT COUNT(*) FROM kv WHERE key LIKE 'loop_paused/%'"
            ),
            vec![vec![SqlValue::Integer(0)]]
        );
        let state = node
            .apply("receive", &env(&group, "m-loop"), false, |a| {
                a.record("done", None, None).unwrap();
                Some(
                    run_to_end(a.loop_guard("ac:v0:peer", 9))
                        .unwrap()
                        .map(|()| "done".to_owned()),
                )
            })
            .unwrap();
        assert_eq!(state, "done");
        assert_eq!(
            data_of(&node, "loop_guard"),
            vec![json!({"msg_id": "m-loop", "sender": "ac:v0:peer", "hop": 9,
                "max_agent_turns": 0})]
        );
        assert_eq!(
            pauses(&node),
            vec![vec![SqlValue::Text(r#"["m-loop"]"#.into())]]
        );
    }

    /// A beacon goes to freshness over the message's transaction
    /// (`freshness.on_beacon`): one dated ahead of this clock by more than
    /// half the interval is told to the human once, with the message.
    #[tokio::test]
    async fn a_beacon_goes_to_freshness_in_the_messages_transaction() {
        let (_dir, node, group) = node();
        node.databases()
            .unwrap()
            .store()
            .transaction(|tx| {
                tx.execute(
                    "UPDATE groups SET policy = json_set(policy, '$.freshness', \
                     json('{\"interval\": 60, \"identities\": 1}')) WHERE group_id = ?",
                    &[SqlValue::Text(group.clone())],
                )
            })
            .unwrap();
        let epoch = node
            .databases()
            .unwrap()
            .store()
            .transaction(|tx| groups_store::get(tx, &group))
            .unwrap()
            .unwrap()
            .epoch;
        let epoch = u64::try_from(epoch).unwrap();
        let ahead = node.now_secs() + 3_600;
        let body = pyjson::loads(
            json!({"epoch": epoch, "at": ahead}).to_string().as_bytes(),
            MAX_PAYLOAD_DEPTH,
        )
        .unwrap();
        for msg_id in ["m-b1", "m-b2"] {
            node.apply("receive", &env(&group, msg_id), false, |a| {
                Some(
                    run_to_end(a.on_beacon("ac:v0:peer", "mb-peer", epoch, &body))
                        .unwrap()
                        .map(|()| "done".to_owned()),
                )
            })
            .unwrap();
        }
        let told = data_of(&node, "beacon_clock_ahead");
        assert_eq!(told.len(), 1, "{told:?}");
        assert_eq!(told[0]["identity"], "ac:v0:peer");
        // A group the transaction doesn't hold earns nothing, and fails
        // nothing.
        node.apply("receive", &env("no-such-group", "m-b3"), false, |a| {
            Some(
                run_to_end(a.on_beacon("ac:v0:peer", "mb-peer", epoch, &body))
                    .unwrap()
                    .map(|()| "done".to_owned()),
            )
        })
        .unwrap();
    }

    /// Safety settings the store can't read stop the message's effects as
    /// the store's failure, retried: the transcript and the decision both
    /// read them in the transaction.
    #[tokio::test]
    async fn settings_the_store_cant_read_stop_the_effects() {
        let (_dir, node, group) = node();
        node.databases()
            .unwrap()
            .store()
            .transaction(|tx| {
                tx.execute(
                    "INSERT INTO group_safety (group_id, settings) VALUES (?, 'not json')",
                    &[SqlValue::Text(group.clone())],
                )
            })
            .unwrap();
        node.apply("receive", &env(&group, "m-s"), false, |a| {
            let unread = a.settings().unwrap_err();
            assert_eq!(
                (unread.kind, unread.reason.as_str()),
                (Kind::Transient, "StorageError")
            );
            let unread =
                transcribe(a.t, &group, ("in", "ac:v0:peer", "m-s"), &Json::Null).unwrap_err();
            assert_eq!(unread.kind, Kind::Transient);
            Some(Err(not_ported("test")))
        })
        .unwrap_err();
    }

    fn peer() -> Value {
        json!({
            "identity": "ac:v0:peer",
            "instance_id_hex": "0101010101010101",
            "mailbox_id": "mb-peer",
            "leaf_index": 1,
        })
    }

    /// What the groups do with a commit, on the node's transaction: every
    /// service that follows a commit runs in it (the rule connections'
    /// `instances_gone`, freshness, the SAS runs, the floor, the
    /// succession), so a peer's commit, received or relayed, is followed to
    /// its end and recorded.
    #[tokio::test]
    async fn a_commit_is_followed_to_its_end() {
        let (_dir, node, group) = node();
        let inbox = |node: &Native| query(node, "SELECT COUNT(*) FROM inbox");
        let commit = json!({
            "type": "commit", "epoch": 1, "committer": peer(), "added": [], "removed": [],
            "left": [], "routing": {"add": [], "remove": []}, "policy_changed": false,
        });
        for (name, from_relay) in [("commit", false), ("relayed", true)] {
            let done = node
                .apply("receive", &env(&group, name), from_relay, |a| {
                    a.record("done", None, None).unwrap();
                    let applied = run_to_end(a.after_commit(&commit, false));
                    Some(applied.unwrap().map(|()| "done".to_owned()))
                })
                .unwrap();
            assert_eq!(done, "done", "{name}");
            assert_eq!(
                query(
                    &node,
                    &format!("SELECT state FROM inbox WHERE msg_id = '{name}'")
                ),
                [vec![SqlValue::Text("done".into())]],
                "{name}: recorded"
            );
        }
        let before = inbox(&node);
        // A summary whose epoch is negative or missing is corrupt: it fails
        // the message alone, before any port, never retried.
        let negative = {
            let mut c = commit.clone();
            c["epoch"] = json!(-1);
            c
        };
        let missing = {
            let mut c = commit.clone();
            c.as_object_mut().unwrap().remove("epoch");
            c
        };
        for (name, corrupt) in [("negative", negative), ("missing", missing)] {
            let failed = node
                .apply("receive", &env(&group, name), false, |a| {
                    Some(
                        run_to_end(a.after_commit(&corrupt, false))
                            .unwrap()
                            .map(|()| String::new()),
                    )
                })
                .unwrap_err();
            assert_eq!(
                (failed.kind, failed.reason.as_str()),
                (Kind::Fails, "CorruptRow"),
                "{name}"
            );
            assert_eq!(inbox(&node), before, "{name}");
        }
    }

    /// A browser member that owns the group and has no instance elsewhere
    /// tells its application, whose calls are the agent's: once when it comes
    /// to that, and again only after a native instance was there meanwhile.
    /// A native node tells nothing.
    #[tokio::test]
    async fn an_owner_only_in_browsers_tells_its_application_once() {
        use crate::node::test_support::{core_in_a_browser, join_core, leave_core};

        let (_dir, mut node, group) = node();
        let mut epoch = 0;
        let mut commit = |node: &Native| {
            epoch += 1;
            let commit = json!({
                "type": "commit", "epoch": epoch, "committer": peer(), "added": [],
                "removed": [], "left": [], "routing": {"add": [], "remove": []},
                "policy_changed": false,
            });
            node.apply("receive", &env(&group, &format!("c-{epoch}")), false, |a| {
                a.record("done", None, None).unwrap();
                let applied = run_to_end(a.after_commit(&commit, false));
                Some(applied.unwrap().map(|()| "done".to_owned()))
            })
            .unwrap();
            query(
                node,
                "SELECT data FROM events WHERE type = 'owner_in_browser' ORDER BY rowid",
            )
        };
        assert_eq!(commit(&node).len(), 0, "a native owner");
        node.may_own = false;
        core_in_a_browser(&node, &group);
        let told = commit(&node);
        let [row] = told.as_slice() else {
            panic!("{told:?}")
        };
        let SqlValue::Text(text) = &row[0] else {
            panic!("{row:?}")
        };
        let data: Value = serde_json::from_str(text).unwrap();
        assert_eq!(data["succession"], false);
        let warning = data["warning"].as_str().unwrap();
        assert!(warning.contains("isn't in a browser"), "{warning}");
        assert!(!crate::emit::human_only("owner_in_browser"));
        assert_eq!(commit(&node).len(), 1, "told once");
        // An instance elsewhere can act; when it leaves, it is told again.
        let me = &node.identity;
        let native = join_core(&node, &group, me, "owner-in-browser-native", false);
        assert_eq!(commit(&node).len(), 1, "a native instance is there");
        leave_core(&node, &group, &native);
        assert_eq!(commit(&node).len(), 2, "the native instance left");
    }

    /// A group a rule made for a knock closes on the node when the removal
    /// that ends its only connection leaves this instance alone (ADR-007
    /// Decision 8): in the commit's own transaction, with its release at the
    /// relay, and once. A commit that rolls back (a crash before it) closes
    /// nothing, and the next try closes it. An invite the human has open or
    /// is registering keeps the group, and so does a group a human made.
    #[tokio::test]
    async fn a_rules_group_closes_with_the_removal_that_leaves_this_instance_alone() {
        let text = |s: &str| SqlValue::Text(s.into());
        let run = |node: &Native, sql: &str, params: &[SqlValue]| {
            node.databases()
                .unwrap()
                .store()
                .transaction(|tx| tx.execute(sql, params).map(drop))
                .unwrap();
        };
        // The group's status, how often `left` was told and the relay asked
        // to release the group, and whether the connection ended.
        let state = |node: &Native| {
            query(
                node,
                "SELECT (SELECT status FROM groups), \
                 (SELECT COUNT(*) FROM events WHERE type = 'left'), \
                 (SELECT COUNT(*) FROM outbox \
                  WHERE json_extract(payload, '$.frame.t') = 'group.delete'), \
                 (SELECT ended_at IS NOT NULL FROM auto_connections)",
            )
            .remove(0)
        };
        let shown = |status: &str, closed: i64, ended: i64| {
            let n = SqlValue::Integer;
            vec![text(status), n(closed), n(closed), n(ended)]
        };
        let removal = json!({
            "type": "commit", "epoch": 1, "committer": peer(), "added": [], "removed": [peer()],
            "left": [], "routing": {"add": [], "remove": ["mb-peer"]}, "policy_changed": false,
        });
        for (case, origin, invite, closes) in [
            ("a knock's", r#"{"kind": "knock"}"#, None, true),
            ("a human's", r#"{"kind": "created"}"#, None, false),
            ("invited", r#"{"kind": "knock"}"#, Some("open"), false),
            (
                "inviting",
                r#"{"kind": "knock"}"#,
                Some("registering"),
                false,
            ),
            // Revoked, maybe while it was being registered: it takes nobody
            // in, and the group timer ends it at the relay.
            ("revoked", r#"{"kind": "knock"}"#, Some("revoking"), true),
        ] {
            let (_dir, node, group) = node();
            run(&node, "UPDATE groups SET origin = ?", &[text(origin)]);
            run(
                &node,
                "INSERT INTO members (group_id, identity, role, instances) VALUES (?, \
                 'ac:v0:peer', 'member', '[{\"instance_id\": \"0101010101010101\", \
                 \"mailbox_id\": \"mb-peer\"}]')",
                &[text(&group)],
            );
            run(
                &node,
                "INSERT INTO auto_connections (group_id, identity, rule, anchor, via, request_id, \
                 rule_hash, approved_at, mailbox_id, ending, instances) VALUES (?, 'ac:v0:peer', \
                 'partners', 'pinned', 'knock', 'kn-1', 'h', 1, 'mb-peer', 'revoked', \
                 '[\"0101010101010101\"]')",
                &[text(&group)],
            );
            if let Some(status) = invite {
                run(
                    &node,
                    "INSERT INTO invites (invite_id, group_id, expires_at, max_uses, created_at, status) \
                     VALUES ('i-1', ?, 9999999999, 1, 1, ?)",
                    &[text(&group), text(status)],
                );
            }
            let follow = |msg_id: &str, commit: &Value, roll_back: bool| {
                node.apply("receive", &env(&group, msg_id), false, |a| {
                    a.record("done", None, None).unwrap();
                    let done = run_to_end(a.after_commit(commit, false)).unwrap();
                    Some(if roll_back {
                        Err(not_ported("test roll back"))
                    } else {
                        done.map(|()| "done".to_owned())
                    })
                })
            };
            follow("m-1", &removal, true).unwrap_err();
            assert_eq!(state(&node), shown("active", 0, 0), "{case}: rolled back");
            follow("m-1", &removal, false).unwrap();
            let after = if closes {
                shown("left", 1, 1)
            } else {
                shown("active", 0, 1)
            };
            assert_eq!(state(&node), after, "{case}");
        }
    }

    /// A commit can end what the group's deliveries wait for (SPEC §10.4), so
    /// each one wakes them, own or not, once its transaction is stored.
    #[tokio::test]
    async fn a_commit_wakes_the_deliveries_once_it_is_stored() {
        let removal = json!({
            "type": "commit", "epoch": 1, "committer": peer(), "added": [], "removed": [peer()],
            "left": [], "routing": {"add": [], "remove": ["mb-peer"]}, "policy_changed": false,
        });
        for own in [false, true] {
            let (_dir, node, group) = node();
            let before = node.delivery_wakes();
            let follow = |roll_back: bool| {
                node.apply("receive", &env(&group, "m-1"), false, |a| {
                    a.record("done", None, None).unwrap();
                    let done = run_to_end(a.after_commit(&removal, own)).unwrap();
                    assert_eq!(node.delivery_wakes(), before, "own {own}: not yet stored");
                    Some(if roll_back {
                        Err(not_ported("test roll back"))
                    } else {
                        done.map(|()| "done".to_owned())
                    })
                })
            };
            follow(true).unwrap_err();
            assert_eq!(node.delivery_wakes(), before, "own {own}: rolled back");
            follow(false).unwrap();
            assert!(node.delivery_wakes() > before, "own {own}");
        }
    }

    /// When a leave was first seen goes in the transaction of the commit that
    /// removes the leaver, own or not: it stays if that rolls back, and the
    /// group timer doesn't have to look first.
    #[tokio::test]
    async fn a_removal_forgets_when_its_leave_was_first_seen_in_its_transaction() {
        let removal = json!({
            "type": "commit", "epoch": 1, "committer": peer(), "added": [], "removed": [peer()],
            "left": [peer()], "routing": {"add": [], "remove": ["mb-peer"]},
            "policy_changed": false,
        });
        for own in [false, true] {
            let (_dir, node, group) = node();
            let key = format!("leave_seen/{group}");
            let seen = r#"{"epoch": 1, "first": {"mb-peer": 7, "mb-other": 8}}"#;
            node.stored(|tx| kv::set(tx, &key, seen)).unwrap();
            let follow = |roll_back: bool| {
                node.apply("receive", &env(&group, "m-1"), false, |a| {
                    a.record("done", None, None).unwrap();
                    let done = run_to_end(a.after_commit(&removal, own)).unwrap();
                    Some(if roll_back {
                        Err(not_ported("test roll back"))
                    } else {
                        done.map(|()| "done".to_owned())
                    })
                })
            };
            let kept = || node.stored(|tx| kv::get(tx, &key)).unwrap().unwrap();
            follow(true).unwrap_err();
            assert_eq!(kept(), seen, "own {own}: rolled back");
            follow(false).unwrap();
            assert_eq!(
                kept(),
                r#"{"epoch": 1, "first": {"mb-other": 8}}"#,
                "own {own}"
            );
        }
    }

    /// A removal ends the group on the node (`gone`), and the agent's own
    /// held send fails with `group_gone` in the removal's transaction
    /// (`_drop_group_holds`), audited `dropped`. A received message stays
    /// held, for the human to decide, and so do another group's held items. A
    /// removal that rolls back drops nothing.
    #[tokio::test]
    async fn a_removal_drops_the_groups_own_held_sends_in_its_transaction() {
        const OTHER: &str = "b3RoZXIgZ3JvdXAgaWQ";
        let (_dir, node, group) = node();
        let delivery = Json::from(&json!({
            "msg_id": "m-in",
            "sender": {"identity": "ac:v0:peer", "instance_id": "00000000000000aa"},
            "inner": {"kind": "a2a.message", "body": {"parts": [{"text": "hi"}]}},
        }));
        node.transact(None, |t| {
            let now = t.now_secs();
            t.stored(|tx| {
                crate::store::inbox::record(
                    tx,
                    "mb-peer",
                    "m-in",
                    Some(&group),
                    "held",
                    now,
                    Some(&delivery),
                    None,
                )
            })?;
            crate::node::holds::hold_inbound(t, &group, ("mb-peer", "m-in"), &delivery, 10)?;
            let inner = Json::from(&json!({"kind": "a2a.message", "body": {}}));
            let payload = Json::from(&json!({}));
            for (group_id, msg_id) in [(group.as_str(), "m-out"), (OTHER, "m-elsewhere")] {
                let out = crate::held::ToHold {
                    group_id,
                    direction: "out",
                    inner: &inner,
                    sender: "ac:v0:me",
                    instance: "",
                    msg_id,
                    size: 10,
                    inbox_seq: None,
                    payload: Some(&payload),
                };
                crate::held::hold(&crate::node::holds::NodeHolds::new(t), &out)?;
            }
            Ok(())
        })
        .unwrap();
        let text = |s: &str| SqlValue::Text(s.into());
        let dropped = |node: &Native| {
            query(
                node,
                "SELECT msg_id FROM audit WHERE decision = 'dropped' ORDER BY msg_id",
            )
        };
        let gone = |node: &Native| {
            query(
                node,
                "SELECT json_extract(data, '$.msg_id'), json_extract(data, '$.code') \
                 FROM events WHERE type = 'send_failed'",
            )
        };
        let removal = json!({"type": "removed", "committer": peer(), "left": []});
        let remove = |msg_id: &str, roll_back: bool| {
            node.apply("receive", &env(&group, msg_id), false, |a| {
                a.record("done", None, None).unwrap();
                let removed = run_to_end(a.removed(&removal)).unwrap();
                Some(if roll_back {
                    Err(crate::node::inbound::not_ported("test roll back"))
                } else {
                    removed.map(|()| "done".to_owned())
                })
            })
        };
        remove("m-1", true).unwrap_err();
        assert_eq!(dropped(&node), Vec::<Vec<SqlValue>>::new(), "rolled back");
        assert_eq!(gone(&node), Vec::<Vec<SqlValue>>::new(), "rolled back");
        remove("m-2", false).unwrap();
        assert_eq!(dropped(&node), [[text("m-out")]]);
        assert_eq!(gone(&node), [[text("m-out"), text("group_gone")]]);
        assert_eq!(
            query(&node, "SELECT status FROM groups"),
            [[text("removed")]]
        );
        assert_eq!(
            query(&node, "SELECT group_id, msg_id, status FROM held"),
            [
                [text(&group), text("m-in"), text("pending")],
                [text(OTHER), text("m-elsewhere"), text("pending")]
            ],
        );
        assert_eq!(
            query(&node, "SELECT state FROM inbox WHERE msg_id = 'm-in'"),
            [[text("held")]]
        );
    }

    /// A follow-up that answers as if it went through after a service it
    /// reached was a seam still waits for that port, nothing kept.
    #[tokio::test]
    async fn a_seam_hit_on_the_way_wins_over_an_answer_that_went_through() {
        let (_dir, node, group) = node();
        let failed = node
            .apply("receive", &env(&group, "m"), false, |a| {
                a.record("done", None, None).unwrap();
                Some(
                    a.groups(|h| {
                        let _ = h.hit_for_tests();
                        Some(Ok(()))
                    })
                    .map(|()| "done".to_owned()),
                )
            })
            .unwrap_err();
        assert_eq!(failed.kind, Kind::NotServed);
        assert!(failed.reason.contains("tests"), "{}", failed.reason);
    }

    /// A groups' follow-up that would suspend inside the transaction fails
    /// the message (`BodySuspendedError`), as any effect that suspends does.
    #[tokio::test]
    async fn a_groups_follow_up_that_would_suspend_fails_the_message() {
        let (_dir, node, group) = node();
        let failed = node
            .apply("receive", &env(&group, "m"), false, |a| {
                Some(a.groups(|_| None).map(|()| String::new()))
            })
            .unwrap_err();
        assert_eq!(
            (failed.kind, failed.reason.as_str()),
            (Kind::Fails, "BodySuspendedError")
        );
    }

    /// The envelope's routing and epoch hints are the groups' to check only
    /// for a message from the relay, never one the journal gave back.
    #[tokio::test]
    async fn the_envelope_is_checked_only_for_a_message_from_the_relay() {
        let (_dir, node, group) = node();
        for from_relay in [true, false] {
            node.apply("receive", &env(&group, "m"), from_relay, |a| {
                assert_eq!(
                    a.relay_env(),
                    from_relay.then(|| Json::from(&env(&group, "m"))),
                    "{from_relay}"
                );
                Some(Err(not_ported("test roll back")))
            })
            .unwrap_err();
        }
    }

    /// Another member's leave proposal runs whole on the node: the human
    /// hears who is leaving, in the message's transaction.
    #[tokio::test]
    async fn a_leave_proposal_is_told_and_committed_with_the_message() {
        let (_dir, node, group) = node();
        let event = json!({"type": "leave_proposed", "member": peer()});
        let state = node
            .apply("receive", &env(&group, "m-leave"), true, |a| {
                Some(
                    run_to_end(a.leave_proposed(&event))
                        .unwrap()
                        .and_then(|()| a.record("done", None, None))
                        .map(|()| "done".to_owned()),
                )
            })
            .unwrap();
        assert_eq!(state, "done");
        let told = query(
            &node,
            "SELECT data FROM events WHERE type = 'member_leaving'",
        );
        assert_eq!(
            told,
            [[SqlValue::Text(
                r#"{"identity": "ac:v0:peer", "instance_id": "0101010101010101"}"#.into()
            )]]
        );
        // A proposal whose member can't be read fails the message alone.
        let failed = node
            .apply("receive", &env(&group, "m-bad"), true, |a| {
                Some(
                    run_to_end(a.leave_proposed(&json!({})))
                        .unwrap()
                        .map(|()| String::new()),
                )
            })
            .unwrap_err();
        assert_eq!(
            (failed.kind, failed.reason.as_str()),
            (Kind::Fails, "CorruptRow")
        );
    }

    /// The introduction's parser allows deeper nesting than the inner
    /// message's bound (`MAX_PAYLOAD_DEPTH` over `MAX_DEPTH`), so whatever
    /// the bound lets through reaches the introductions, never the parse
    /// error after it: an introduction at the deepest nesting allowed goes
    /// to the service (which drops it, with its audit row), and one a level
    /// deeper isn't the daemon's at all (the delivery drops it).
    #[tokio::test]
    async fn the_deepest_introduction_the_bound_allows_reaches_the_service() {
        const { assert!(MAX_PAYLOAD_DEPTH > limits::MAX_DEPTH) };
        let (_dir, node, group) = node();
        // The inner object is one level; its body adds `levels` more.
        let nested = |levels: usize| {
            let mut body = json!("x");
            for _ in 0..levels {
                body = json!({"n": body});
            }
            inner_of("control.introduction", &body)
        };
        let deepest = nested(limits::MAX_DEPTH - 1);
        assert!(limits::parse_inner(&serde_json::to_vec(&deepest).unwrap()).is_some());
        let event = event_of(&deepest, false);
        let done = node
            .apply("receive", &env(&group, "m-deep"), false, |a| {
                Some(a.daemon_only(&event).map(|_| "done".to_owned()))
            })
            .unwrap();
        // The service's drop, audited; not the parse error (`Fails`,
        // `ValueError`).
        assert_eq!(done, "done");
        let deeper = nested(limits::MAX_DEPTH);
        assert!(limits::parse_inner(&serde_json::to_vec(&deeper).unwrap()).is_none());
        let event = event_of(&deeper, false);
        node.apply("receive", &env(&group, "m-deeper"), false, |a| {
            assert!(!a.daemon_only(&event).unwrap(), "not the daemon's");
            Some(Err(not_ported("test")))
        })
        .unwrap_err();
    }

    /// A received introduction whose store can't be read fails as the
    /// store's failure (retried), its transaction rolled back: no seam was
    /// hit, so it isn't taken as waiting for a port.
    #[tokio::test]
    async fn an_introduction_whose_store_fails_is_retried() {
        let (_dir, node, group) = node();
        node.databases()
            .unwrap()
            .store()
            .transaction(|tx| tx.execute("DROP TABLE members", &[]).map(drop))
            .unwrap();
        let inner = inner_of("control.introduction", &json!({"introduced": "ac:v0:x"}));
        let event = event_of(&inner, false);
        let failed = node
            .apply("receive", &env(&group, "m-intro"), false, |a| {
                Some(a.daemon_only(&event).map(|_| "done".to_owned()))
            })
            .unwrap_err();
        assert_eq!(failed.kind, Kind::Transient);
        assert_eq!(failed.reason, "StorageError");
    }

    /// The introductions' host: the receive side reads the transaction and
    /// records what it tells the human, and the audit row of a drop, in it;
    /// the sending side is a seam, the first one hit named, each refusing
    /// or answering a placeholder.
    #[tokio::test]
    async fn the_introductions_host_reads_the_transaction_and_names_its_seams() {
        use crate::introductions::{DecidingHost, IntroductionsHost};
        let (_dir, node, group) = node();
        node.transact(None, |t| {
            let host = IntroHost::new(t);
            let mut tx = t.lend();
            assert!(!host.rules_active());
            assert_eq!(host.me(), node.me());
            assert_eq!(host.now(), t.now_secs());
            assert_eq!(
                host.group_status(&**tx, &group).unwrap().as_deref(),
                Some("active")
            );
            assert_eq!(host.group_status(&**tx, "no such group").unwrap(), None);
            assert_ne!(host.members(&**tx, &group).unwrap().len(), 0);
            let data = Json::Object(vec![("k".into(), Json::String("v".into()))]);
            assert_eq!(
                host.told(&mut **tx, "introduction_dropped", "c-1", &data)
                    .unwrap(),
                None
            );
            host.notify_soon(Vec::new());
            assert_eq!(host.seam(), None);
            let audited = |tx: &dyn Tx| tx.query("SELECT 1 FROM audit", &[]).unwrap().len();
            let before = audited(&**tx);
            host.audit_drop(&mut **tx, &group, "ac:v0:p", "r").unwrap();
            assert_eq!(audited(&**tx), before + 1, "its audit row");
            assert_eq!(host.seam(), None);
            drop(tx);
            Err::<(), _>(not_ported("test"))
        })
        .unwrap_err();
        assert_eq!(super::super::introductions::instance_id(&json!({})), "None");
        assert_eq!(
            super::super::introductions::instance_id(&json!({"instance_id": 5})),
            "5"
        );
    }

    /// The introductions' sending side over a route's transaction: the
    /// group to send to, the core's signed introduction, the inner message
    /// and its seq, a savepoint per transaction and the queued message.
    /// What isn't ported is a seam, the first one hit named.
    #[tokio::test]
    async fn the_introductions_host_sends_over_the_routes_transaction() {
        use crate::introductions::IntroductionsHost;
        let (_dir, node, group) = node();
        node.transact(None, |t| {
            let host = IntroHost::new(t);
            // The sending side: the group to send to is an active one.
            host.refuse_if_ending(&group).unwrap();
            assert_eq!(host.refuse_if_ending("nope").unwrap_err().code, "not_found");
            assert_eq!(host.seam(), None);
            // The core signs the introduction.
            let gid = agentconnect_core::encoding::b64_decode(&group, "g").unwrap();
            let someone = identity_for("someone");
            let signed = host
                .create_introduction(
                    &gid,
                    &someone,
                    &identity_for("introduced"),
                    1_735_689_600,
                    60,
                    agentconnect_core::introduction::Origin::Human,
                )
                .unwrap();
            let signed = crate::pyjson::loads(&signed, 64).unwrap();
            assert!(matches!(signed.get("intro_id"), Some(Json::String(_))));
            let origin = agentconnect_core::introduction::Origin::Human;
            assert!(
                host.create_introduction(b"g", "r", "i", 0, 0, origin)
                    .is_err()
            );
            // The inner message, its seq the next one.
            let to = [someone.clone()];
            let body = Json::Object(vec![("k".into(), Json::Null)]);
            let first = host.inner("control.introduction", &body, &to, "human", 0);
            let second = host.inner("control.introduction", &body, &to, "human", 0);
            let seq = |m: &Json| match m.get("seq") {
                Some(Json::Number(n)) => n.as_i64().unwrap(),
                other => panic!("{other:?}"),
            };
            assert_eq!(seq(&second), seq(&first) + 1);
            assert_eq!(first.get("sender"), Some(&Json::String(node.me())));
            assert_eq!(
                first.get("kind"),
                Some(&Json::String("control.introduction".into()))
            );
            assert_eq!(first.get("origin"), Some(&Json::String("human".into())));
            assert_eq!(first.get("body"), Some(&body));
            assert_eq!(host.msg_id().len(), 22);
            // A transaction is a savepoint: what failed is gone, what went
            // through stays.
            let failed = host.transaction(&mut |tx| {
                kv::set(tx, "k/x", "v")?;
                Err(StorageError::Backend("no".into()))
            });
            assert!(failed.is_err());
            host.transaction(&mut |tx| {
                assert_eq!(kv::get(tx, "k/x")?, None);
                host.enqueue_app(tx, &group, &first, "m-1")
            })
            .unwrap();
            // Nothing is sent to a group whose connections are all ending.
            t.stored(|tx| {
                crate::store::trust::add_auto(
                    tx,
                    &crate::store::trust::AutoConnection {
                        group_id: group.clone(),
                        identity: someone.clone(),
                        rule: "r".into(),
                        anchor: "pinned".into(),
                        via: "join".into(),
                        request_id: "q".into(),
                        rule_hash: "h".into(),
                        ending: Some("revoked".into()),
                        ..crate::store::trust::AutoConnection::default()
                    },
                )
                .map(drop)
            })
            .unwrap();
            assert_eq!(host.refuse_if_ending(&group).unwrap_err().code, "not_sent");
            // A group without freshness is never stale; whether one is, is
            // freshness's, read on the route's transaction.
            assert!(!host.is_stale(&group));
            // Rules aren't active on this node: refused, not a seam.
            assert_eq!(host.require_rules_active().unwrap_err().status, 409);
            assert_eq!(host.seam(), None);
            Err::<(), _>(not_ported("test"))
        })
        .unwrap_err();
    }

    /// An agent's introduction, where the human allowed it, in a group of
    /// two: signed, queued with the transaction and the outbox woken once
    /// it commits. Its inner message's `seq` that couldn't be read fails
    /// the queueing.
    /// A human's introduction in a stale group (SPEC 9.5: its freshness set,
    /// no peer heard) is refused `409 stale` with nothing queued, unless
    /// confirmed: then it goes, its answer `stale` with the warning. A group
    /// whose freshness can't be read is stale, never fresh. The agent's
    /// isn't asked about it: it waits in the outbox as its content does.
    #[tokio::test]
    async fn a_humans_introduction_in_a_stale_group_needs_confirming() {
        use crate::introductions::Asker;
        let (_dir, node, group) = node();
        let (peer, introduced) = (identity_for("peer"), identity_for("introduced"));
        let write = |sql: &str| {
            node.transact(None, |t| t.stored(|tx| tx.execute(sql, &[]).map(drop)))
                .unwrap();
        };
        write(&format!(
            "INSERT INTO members (group_id, identity, role, verified, instances) \
             VALUES ('{group}', '{peer}', 'member', 0, '[]')"
        ));
        write(&format!(
            "INSERT INTO kv (key, value) VALUES ('introductions/agent_allowed', '[\"{group}\"]')"
        ));
        write(
            "UPDATE groups SET policy = json_set(policy, '$.freshness', \
             json('{\"interval\": 60, \"identities\": 1}'))",
        );
        let introductions = || {
            query(
                &node,
                "SELECT COUNT(*) FROM outbox WHERE payload LIKE '%control.introduction%'",
            )
        };
        let digest = crate::tokens::HumanDigest::for_tests("human token");
        let human = digest.admit("human token").unwrap();
        let refused = node
            .introduce(Asker::Human(&human), &group, &introduced, false)
            .unwrap_err();
        assert_eq!((refused.status, refused.code.as_str()), (409, "stale"));
        assert_eq!(introductions(), [[SqlValue::Integer(0)]], "nothing queued");
        let sent = node
            .introduce(Asker::Human(&human), &group, &introduced, true)
            .unwrap();
        assert_eq!(sent.get("stale"), Some(&Json::Bool(true)));
        assert!(sent.get("warning").is_some());
        assert_eq!(introductions(), [[SqlValue::Integer(1)]]);
        let agents = node
            .introduce(Asker::Agent, &group, &introduced, false)
            .unwrap();
        assert_eq!(agents.get("stale"), None, "the agent's isn't asked");
        assert_eq!(introductions(), [[SqlValue::Integer(2)]]);
        // Freshness that can't be read is stale.
        write("UPDATE groups SET policy = json_set(policy, '$.freshness', 5)");
        let refused = node
            .introduce(Asker::Human(&human), &group, &introduced, false)
            .unwrap_err();
        assert_eq!((refused.status, refused.code.as_str()), (409, "stale"));
    }

    #[tokio::test]
    async fn an_introduction_is_signed_and_queued_on_the_routes_transaction() {
        use crate::introductions::{self, Asker, IntroductionsHost};
        let (_dir, node, group) = node();
        let peer = identity_for("peer");
        let introduced = identity_for("introduced");
        let wakes = node.outbox_wakes();
        let out = node
            .transact(None, |t| {
                t.stored(|tx| {
                    kv::set(tx, "introductions/agent_allowed", &format!("[\"{group}\"]"))?;
                    tx.execute(
                        "INSERT INTO members (group_id, identity, role, verified, instances) \
                         VALUES (?, ?, 'member', 0, '[]')",
                        &[SqlValue::Text(group.clone()), SqlValue::Text(peer.clone())],
                    )
                    .map(drop)
                })?;
                let host = IntroHost::new(t);
                let out = introductions::introduce(&host, Asker::Agent, &group, &introduced, false)
                    .unwrap();
                assert_eq!(host.seam(), None);
                Ok(out)
            })
            .unwrap();
        assert_eq!(out.get("recipient"), Some(&Json::String(peer.clone())));
        assert_eq!(
            out.get("introduced"),
            Some(&Json::String(introduced.clone()))
        );
        // The data directory's own rows stay; one more is the introduction.
        let rows = query(
            &node,
            "SELECT kind, group_id, json_extract(payload, '$.inner.kind'), \
             json_extract(payload, '$.inner.to') FROM outbox \
             WHERE payload LIKE '%control.introduction%'",
        );
        assert_eq!(
            rows,
            [vec![
                SqlValue::Text("app".into()),
                SqlValue::Text(group.clone()),
                SqlValue::Text("control.introduction".into()),
                SqlValue::Text(format!("[\"{peer}\"]")),
            ]]
        );
        assert_eq!(node.outbox_wakes(), wakes + 1, "woken once it committed");
        // The seq can't be read: nothing is queued.
        node.transact(None, |t| {
            t.stored(|tx| tx.execute("DROP TABLE kv", &[]).map(drop))?;
            let host = IntroHost::new(t);
            let inner = host.inner("k", &Json::Null, &[], "agent", 0);
            let queued = host.transaction(&mut |tx| host.enqueue_app(tx, &group, &inner, "m-2"));
            assert!(queued.is_err());
            Err::<(), _>(not_ported("test roll back"))
        })
        .unwrap_err();
        // The core refuses to sign an introduction with no lifetime; a store that
        // can't read the group is an internal error; an agent's day of
        // introductions that can't be read is corrupt, and refuses.
        node.transact(None, |t| {
            let host = IntroHost::new(t);
            let unknown = [7; 16];
            let origin = agentconnect_core::introduction::Origin::Human;
            let someone = identity_for("someone");
            let core = host.create_introduction(&unknown, &someone, &introduced, 0, 0, origin);
            assert!(core.is_err());
            t.stored(|tx| kv::set(tx, &format!("introductions/agent_sent/{group}"), "{}"))?;
            let corrupt = introductions::introduce(&host, Asker::Agent, &group, &introduced, false);
            assert!(corrupt.is_err());
            t.stored(|tx| tx.execute("DROP TABLE groups", &[]).map(drop))?;
            assert_eq!(host.refuse_if_ending(&group).unwrap_err().status, 500);
            Err::<(), _>(not_ported("test roll back"))
        })
        .unwrap_err();
        // A message id the random source couldn't make: the id is empty, and
        // the queueing fails, so nothing goes out under it.
        node.transact(None, |t| {
            let host = IntroHost::new(t);
            assert_eq!(host.msg_id().len(), 22, "the random source works");
            let inner = host.inner("k", &Json::Null, &[], "agent", 0);
            assert_eq!(host.no_msg_id(), "");
            assert_eq!(host.msg_id_of(None), "", "none from the random source");
            let queued = host.transaction(&mut |tx| host.enqueue_app(tx, &group, &inner, ""));
            assert!(queued.is_err());
            Err::<(), _>(not_ported("test roll back"))
        })
        .unwrap_err();
    }

    /// What a received introduction counted is given back when its
    /// transaction rolls back, so the message tried again isn't counted
    /// twice; one that commits stays counted.
    #[tokio::test]
    async fn a_rolled_back_introduction_leaves_the_counts_as_they_were() {
        let (_dir, node, group) = node();
        let inner = inner_of("control.introduction", &json!({"introduced": "ac:v0:x"}));
        let event = event_of(&inner, false);
        for _ in 0..crate::introductions::INTRODUCTIONS_PER_MINUTE + 2 {
            node.apply("receive", &env(&group, "m-intro"), false, |a| {
                a.daemon_only(&event).unwrap();
                Some(Err(not_ported("test roll back")))
            })
            .unwrap_err();
        }
        assert_eq!(node.introductions().arrived("ac:v0:peer"), 0);
        node.apply("receive", &env(&group, "m-intro"), false, |a| {
            Some(a.daemon_only(&event).map(|_| "done".to_owned()))
        })
        .unwrap();
        assert_eq!(node.introductions().arrived("ac:v0:peer"), 1);
        // Past the sender's minute, an introduction is dropped and commits;
        // once its drop's audit row is stamped, the next one counts nothing,
        // and there is nothing to give back.
        let limit = crate::introductions::INTRODUCTIONS_PER_MINUTE;
        for _ in 0..=limit {
            node.apply("receive", &env(&group, "m-intro"), false, |a| {
                Some(a.daemon_only(&event).map(|_| "done".to_owned()))
            })
            .unwrap();
        }
        assert_eq!(node.introductions().arrived("ac:v0:peer"), limit);
    }

    /// The fork watch's host over the lent transaction: its clock, this
    /// instance's mailbox, whether the drain is done, the members, and its
    /// report raised through the transaction. A store failure is retried.
    #[tokio::test]
    async fn the_fork_watchs_host_works_over_the_lent_transaction() {
        let (_dir, node, group) = node();
        node.transact(None, |t| {
            let mut forks = Forks {
                t,
                tx: t.lend(),
                mailbox: node.mailbox(),
            };
            assert_eq!(ForkHost::now(&forks), t.now_secs());
            assert_eq!(forks.mailbox(), node.mailbox());
            assert!(!forks.drained(), "not connected");
            assert_ne!(forks.members(&group).unwrap().len(), 0);
            let data = Json::Object(vec![("reason".into(), Json::String("r".into()))]);
            forks
                .emit(&group, "relay_misbehaviour", "c-fork", data)
                .unwrap();
            let _ = forks.tx();
            Ok(())
        })
        .unwrap();
        // A report that can't be recorded is the store's failure.
        node.transact(None, |t| {
            let mut forks = Forks {
                t,
                tx: t.lend(),
                mailbox: node.mailbox(),
            };
            forks.tx().execute("DROP TABLE events", &[]).unwrap();
            let data = Json::Object(Vec::new());
            let failed = forks.emit(&group, "relay_misbehaviour", "c-fork-2", data);
            assert!(
                matches!(failed, Err(forkwatch::Error::Storage(_))),
                "{failed:?}"
            );
            Ok(())
        })
        .unwrap();
        let failure = fork_failure(
            &group,
            &forkwatch::Error::Storage(StorageError::Backend("x".into())),
        );
        assert_eq!(
            (failure.kind, failure.reason.as_str()),
            (Kind::Transient, "StorageError")
        );
    }

    /// What recording an event reads and writes goes through the
    /// transaction, lent or not: who may see it, whether it is the agent's
    /// or notified, marking it notified.
    #[tokio::test]
    async fn recording_reads_and_writes_through_the_transaction() {
        use crate::emit::{HUMAN_EVENTS, Recording};
        let (_dir, node, group) = node();
        let data = Json::Object(Vec::new());
        node.transact(None, |t| {
            t.emit(None, HUMAN_EVENTS[0], Some("c-human"), &data)?;
            t.emit(None, HUMAN_EVENTS[0], Some("c-human"), &data)?;
            let id = "an-event";
            Recording::add_event(t, Some(&group), "k", &data, 0, id, true, false)?;
            assert!(Recording::agent_visible(t, id)?);
            assert!(!Recording::event_notified(t, id)?);
            Recording::mark_notified(t, id)?;
            assert!(Recording::event_notified(t, id)?);
            Recording::pulse(t);
            assert!(!Recording::hidden_from_agent(t, None)?);
            assert!(!Recording::hidden_from_agent(t, Some(&group))?);
            assert!(!Recording::visible_to_restricted(t, &group)?);
            assert_eq!(Recording::now(t), t.now_secs());
            Recording::wake_events(t);
            let mut tx = t.lend();
            t.emit_with(&mut **tx, None, HUMAN_EVENTS[0], Some("c-lent"), &data)?;
            Ok(())
        })
        .unwrap();
        // Settling a message the journal has no entry for leaves nothing.
        let settled = env(&group, "m-settle");
        crate::receive::Finishing::settle_recorded(&node, &settled)
            .await
            .unwrap();
        assert_eq!(
            query(
                &node,
                "SELECT COUNT(*) FROM inbox WHERE msg_id = 'm-settle'"
            ),
            [vec![SqlValue::Integer(0)]]
        );
    }

    /// A failure, or a body that would suspend, rolls the whole of it back:
    /// nothing it recorded is kept, and nothing is handed on.
    #[tokio::test]
    async fn a_failed_or_suspended_body_rolls_back() {
        let (_dir, node, group) = node();
        let notified = node.delivery_wakes();
        let failed = node
            .apply("receive", &env(&group, "m-2"), false, |a| {
                a.record("done", None, None).unwrap();
                a.defer_wake();
                Some(Err(not_ported("test")))
            })
            .unwrap_err();
        assert_eq!(failed.kind, Kind::NotServed);
        let suspended = node
            .apply("receive", &env(&group, "m-3"), false, |a| {
                a.record("done", None, None).unwrap();
                run_to_end(std::future::pending::<Result<String, Failure>>())
            })
            .unwrap_err();
        assert_eq!(suspended.kind, Kind::Fails);
        assert_eq!(suspended.reason, "BodySuspendedError");
        assert_eq!(
            query(&node, "SELECT COUNT(*) FROM inbox"),
            [vec![SqlValue::Integer(0)]]
        );
        assert_eq!(node.delivery_wakes(), notified, "nobody woken");
    }
}
