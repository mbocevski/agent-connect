//! A message that fails alone on the node (`Engine._fail_message`, SPEC
//! 7.2): its handling failed for a reason that would repeat on every try.
//!
//! In one transaction, under the failure's cause: the inbox marks it
//! failed (so a redelivery is only acked), the audit log gets a `drop` row
//! with reason `processing_failed`, the failure counts against its sender
//! as a violation, and the human hears of it (`message_failed`) at most
//! once per group, sender and violation window. The caller then consumes
//! the journal entry and acks the relay.
//!
//! A sender the core never checked is named by nothing a peer controls: the
//! failure counts against `unverified`, never the sender it claims
//! ([`crate::failed::sender`]), and a sender no record should keep is never
//! recorded as it came ([`crate::failed::sanitized`]).
//!
//! A joined Welcome that fails records its group out of sync
//! ([`super::joined`]). What the groups port does after a commit that fails
//! (the group marked out of sync and its invites closed) isn't on the node
//! yet: such a failure is a seam, and the message waits unacked for its
//! port, as before. The loop guard decides on
//! the failed message's hop ([`super::guard`]).

use std::sync::PoisonError;

use agentconnect_core::encoding::b64_decode;
use serde_json::Value;

use crate::emit::{Scope, Step};
use crate::envelope;
use crate::expire::WELCOME_WAITING;
use crate::failed;
use crate::inbound::Failure;
use crate::platform::{Timer, Transport};
use crate::policy::Settings;
use crate::pyjson::Json;
use crate::receive::Grouping as _;
use crate::store::policy::{AuditRow, audit_add};
use crate::store::{self, groups, inbox};

use super::Node;
use super::inbound::storage;
use super::tx::InTx;

/// Whom a failure counts against, and its reason, as a violation.
const PROCESSING_FAILED: &str = "processing_failed";

/// Why a group is out of sync: the bookkeeping of a commit of it never ran.
const UNAPPLIED: &str = "commit_unapplied";

/// A string member of `env`.
fn text<'v>(env: &'v Value, key: &str) -> Option<&'v str> {
    env.get(key).and_then(Value::as_str)
}

/// The violation window a group's settings don't set
/// (`violation_window_secs`).
pub(super) const DEFAULT_WINDOW: i64 = crate::policy::DEFAULT_VIOLATION_WINDOW_SECS;

/// A setting of the group's safety policy, else its default.
pub(super) fn knob(settings: &Settings, name: &str, default: i64) -> i64 {
    settings
        .get(name)
        .and_then(Value::as_i64)
        .unwrap_or(default)
}

/// A violation by `identity` in `group_id` (`SafetyPolicy.violation`): the
/// `repeated_violations` alert's data when its count reaches the group's
/// threshold, at most once per window and sender. The count and the alert
/// mark are part of the transaction: given back if it rolls back, so its
/// replay counts it again and raises the alert the rollback lost.
pub(super) fn count_violation<T: Transport + 'static, M: Timer + 'static>(
    t: &InTx<'_, T, M>,
    settings: &Settings,
    group_id: &str,
    identity: &str,
    reason: &str,
) -> Option<Json> {
    counted(
        t.node.violations(),
        t.now_secs(),
        settings,
        group_id,
        identity,
        reason,
    )
}

/// [`count_violation`] on the node's counters at `now`: one copy for every
/// node, whatever its transport and timer.
fn counted(
    violations: &std::sync::Arc<std::sync::Mutex<crate::violations::Violations>>,
    now: i64,
    settings: &Settings,
    group_id: &str,
    identity: &str,
    reason: &str,
) -> Option<Json> {
    let threshold = knob(
        settings,
        "violation_threshold",
        crate::policy::DEFAULT_VIOLATION_THRESHOLD,
    );
    let window = knob(settings, "violation_window_secs", DEFAULT_WINDOW);
    let (alert, taken) = violations
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .counted(group_id, identity, reason, now, threshold, window);
    if let Some(taken) = taken {
        let violations = std::sync::Arc::clone(violations);
        crate::after_commit::on_rollback(Box::new(move || {
            violations
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .give_back(&taken);
        }));
    }
    alert.map(|a| {
        Json::Object(vec![
            ("sender".into(), Json::String(a.sender)),
            ("count".into(), Json::Number(a.count.into())),
            ("threshold".into(), Json::Number(a.threshold.into())),
            ("window_secs".into(), Json::Number(a.window_secs.into())),
            ("last_reason".into(), Json::String(a.last_reason)),
        ])
    })
}

/// The log line of a message that fails alone, once its failure is
/// recorded: the group by its tag, the kind and the error's type, nothing of
/// the message or its sender.
fn log_failed(group_id: Option<&str>, kind: &str, reason: &str) {
    tracing::warn!(
        group = %crate::log::hid_str(group_id),
        kind,
        error = reason,
        "message_failed"
    );
}

/// `data` with the sender a failure only claims, when the core never
/// checked it (`**claimed`).
fn with_claimed(data: Json, claimed: Option<&str>) -> Json {
    match (data, claimed) {
        (Json::Object(mut members), Some(claimed)) => {
            members.push(("claimed_sender".into(), Json::String(claimed.to_owned())));
            Json::Object(members)
        }
        (data, _) => data,
    }
}

impl<T: Transport + 'static, M: Timer + 'static> Node<T, M> {
    /// A message to the group `group_id` that fails alone, as a fault in the
    /// runtime makes one: no peer can cause it at will.
    ///
    /// # Errors
    ///
    /// As when any message fails alone.
    #[cfg(feature = "testing")]
    pub fn fail_a_message_for_testing(&self, group_id: &str) -> Result<String, Failure> {
        let env = serde_json::json!({"v": 0, "kind": "application", "msg_id": "m-failed",
            "sender": "mbox-any", "group_id": group_id, "epoch": 0, "ct": ""});
        let failure = Failure {
            kind: crate::inbound::Kind::Fails,
            group_id: Some(group_id.to_owned()),
            reason: "ForTesting".into(),
        };
        self.fail_message(&env, &failure, None, None, false)
    }

    /// Record a message that fails alone (`_fail_message`); the state
    /// recorded. `event` is the core's result for it, if it has one;
    /// `joined`, the group and invite of a Welcome the core joined;
    /// `checked`, whether the core checked its sender (it journalled it).
    ///
    /// # Errors
    ///
    /// The store's failure, or a seam's (the groups port, the loop guard):
    /// nothing is kept, and the message waits.
    pub(super) fn fail_message(
        &self,
        env: &Value,
        failure: &Failure,
        event: Option<&Value>,
        joined: Option<&(String, Option<String>)>,
        checked: bool,
    ) -> Result<String, Failure> {
        let labels = failed::labels(env, event);
        let clean = failed::sanitized(env);
        let env = clean.as_ref();
        let msg_id = text(env, "msg_id").unwrap_or_default().to_owned();
        let own = envelope::inbox_sender(env);
        let row = if checked {
            own.clone()
        } else {
            envelope::unchecked_sender(env)
        };
        let scope = Scope::new(&row, &msg_id, Step::Failed);
        let cause = scope.as_str();
        self.transact(Some(&scope), |t| {
            let recorded = t.stored(|tx| {
                Ok(match inbox::state(tx, &own, &msg_id)? {
                    Some(state) => Some(state),
                    None => inbox::state(tx, &row, &msg_id)?,
                })
            })?;
            if let Some(state) = recorded {
                return Ok(state);
            }
            self.record_failed(
                t, env, &labels, failure, event, joined, checked, &row, &msg_id, cause,
            )
        })
    }

    /// [`Node::fail_message`]'s records, in its transaction: `env` with its
    /// sender as recorded, `labels` from the envelope as it came.
    #[allow(clippy::too_many_arguments)] // `_fail_message`'s own inputs
    fn record_failed(
        &self,
        t: &InTx<'_, T, M>,
        env: &Value,
        labels: &failed::Labels,
        failure: &Failure,
        event: Option<&Value>,
        joined: Option<&(String, Option<String>)>,
        checked: bool,
        row: &str,
        msg_id: &str,
        cause: &str,
    ) -> Result<String, Failure> {
        let group_id: Option<String> = match joined {
            Some((group_id, _)) => Some(group_id.clone()),
            None => text(env, "group_id").map(str::to_owned),
        };
        let group = match &group_id {
            Some(g) => t.stored(|tx| groups::get(tx, g))?,
            None => None,
        };
        let etype = event.and_then(|e| e.get("type")).and_then(Value::as_str);
        let who = failed::sender(&labels.identity, checked);
        // The failure's kind only: its text may quote what it handled.
        let reason = crate::inbound::reported(&failure.reason);
        {
            // Said once it is recorded: a failure that waits on a seam and
            // rolls back isn't one yet.
            let (group, kind, error) = (group_id.clone(), labels.kind.clone(), reason.to_owned());
            crate::after_commit::after_commit(Box::new(move || {
                log_failed(group.as_deref(), &kind, &error);
            }));
        }
        let scope = group_id.clone().unwrap_or_default();
        let active = group.as_ref().is_some_and(|g| g.status == "active");
        // The core's epoch read strictly: a read that may pass retries the
        // failure, rolled back, never judged against epoch 0.
        let behind = match env.get("epoch").and_then(Value::as_u64) {
            Some(epoch) if active && text(env, "kind") == Some("commit") && etype.is_none() => {
                let gid = b64_decode(&scope, "group_id").unwrap_or_default();
                epoch >= self.core_epoch(&gid)?
            }
            _ => false,
        };
        let merged = matches!(etype, Some("commit" | "own_commit_confirmed" | "removed"));
        let settings = {
            let tx = t.lend();
            self.safety
                .settings(&**tx, &scope)
                .map_err(|_| storage("settings"))?
        };
        let window = knob(&settings, "violation_window_secs", DEFAULT_WINDOW);
        let count = self
            .failed
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .report(&scope, &who.identity, t.now_secs(), window);
        let now = t.now_secs();
        t.stored(|tx| {
            inbox::record(
                tx,
                row,
                msg_id,
                group_id.as_deref(),
                "failed",
                now,
                None,
                None,
            )?;
            audit_add(
                tx,
                &AuditRow {
                    group_id: &scope,
                    at: now,
                    direction: "in",
                    sender: &who.audited,
                    msg_id,
                    kind: &labels.kind,
                    size: i64::try_from(labels.size).unwrap_or(i64::MAX),
                    decision: "drop",
                    reason: PROCESSING_FAILED,
                    names: None,
                },
                self.kept.audit,
            )?;
            if text(env, "kind") == Some("welcome_wrapped")
                && !store::kv::get(tx, WELCOME_WAITING)?
                    .unwrap_or_default()
                    .is_empty()
            {
                // It waits no more (`_welcome_done`).
                store::kv::set(tx, WELCOME_WAITING, "")?;
            }
            Ok(())
        })?;
        if let Some((group_id, invite_id)) = joined {
            // A joined Welcome's group recorded out of sync (`_joined_out_of_sync`).
            self.joined_out_of_sync(t, group_id, invite_id.as_deref())?;
        } else if let Some(group) = group.as_ref().filter(|_| active) {
            if checked {
                t.stored(|tx| crate::last_heard::failed(tx, &group.group_id, event))?;
            }
            let who = (msg_id, who.identity.as_str());
            self.follow_failed(t, group, labels, event, merged || behind, who)?;
        }
        self.report_failed(
            t,
            env,
            labels,
            &who,
            &settings,
            group_id.as_deref(),
            scope,
            count,
            reason,
            msg_id,
            cause,
            checked,
        )?;
        Ok("failed".into())
    }

    /// A failure in an active group: a commit whose bookkeeping never ran
    /// (`unapplied`: merged by the core, or this member behind) marks the
    /// group out of sync and closes its invites, a merged commit ends the
    /// earlier epoch's SAS runs, and the loop guard decides on the
    /// message's hop. `who`: the message's id and its sender as reported.
    fn follow_failed(
        &self,
        t: &InTx<'_, T, M>,
        group: &store::GroupRow,
        labels: &failed::Labels,
        event: Option<&Value>,
        unapplied: bool,
        (msg_id, identity): (&str, &str),
    ) -> Result<(), Failure> {
        let etype = event.and_then(|e| e.get("type")).and_then(Value::as_str);
        let merged = matches!(etype, Some("commit" | "own_commit_confirmed" | "removed"));
        if unapplied && !group.out_of_sync {
            // Merged, the bookkeeping that follows a commit was skipped; not
            // merged, this member is behind the group. Either way its view
            // can't be trusted, nor can its commits land, so its invites
            // close.
            Self::mark_out_of_sync(t, &group.group_id, UNAPPLIED, None, Vec::new())?;
            Self::close_unapplied(t, &group.group_id)?;
        }
        if merged && etype != Some("removed") {
            // SPEC 11.3: the earlier epoch's SAS runs end with it.
            let committer = event
                .and_then(|e| e.get("committer"))
                .and_then(|c| c.get("identity"))
                .and_then(Value::as_str);
            self.sas_epoch_changed(t, &group.group_id, committer)?;
        }
        if let Some(inner) = labels
            .inner
            .as_ref()
            .filter(|i| i.get("origin").and_then(Value::as_str) != Some("human"))
        {
            guard_failed(t, group, msg_id, identity, inner);
        }
        Ok(())
    }

    /// The invites of `group_id` close, as the bookkeeping of a commit of it
    /// never ran.
    fn close_unapplied(t: &InTx<'_, T, M>, group_id: &str) -> Result<(), Failure> {
        let host = super::groups::GroupsHost::new(t);
        crate::groups::close_invites(&host, group_id, false).map_err(|e| host.failure(group_id, e))
    }

    /// The invites of the groups that [`Node::bare_commit`] marked close, once
    /// that is recorded: a failure here is logged, and undoes nothing.
    pub(super) fn close_after_bare(&self, group_ids: &[String]) {
        for group_id in group_ids {
            if let Err(e) = self.transact(None, |t| Self::close_unapplied(t, group_id)) {
                tracing::error!(
                    group = %crate::log::hid_str(Some(group_id)),
                    kind = ?e.kind,
                    "invites_not_closed"
                );
            }
        }
    }

    /// [`Write::CommitUnapplied`](crate::journal::Write::CommitUnapplied), for
    /// a commit settled bare: nothing for a group that is over or out of sync
    /// already, nor for an `unmerged` one of an epoch that has passed. Whether
    /// the group was marked; its invites are closed after it
    /// ([`Node::close_after_bare`]).
    ///
    /// # Errors
    ///
    /// The store's failure, or the core's when its epoch can't be read.
    pub(super) fn bare_commit(
        &self,
        t: &InTx<'_, T, M>,
        group_id: &str,
        unmerged: Option<u64>,
    ) -> Result<bool, Failure> {
        let group = t.stored(|tx| groups::get(tx, group_id))?;
        if !group.is_some_and(|g| g.status == "active" && !g.out_of_sync) {
            return Ok(false);
        }
        if let Some(epoch) = unmerged {
            let gid = b64_decode(group_id, "group_id").unwrap_or_default();
            if epoch < self.core_epoch(&gid)? {
                return Ok(false);
            }
        }
        Self::mark_out_of_sync(t, group_id, UNAPPLIED, None, Vec::new())?;
        Ok(true)
    }

    /// What follows a failure's records (`_fail_message`'s end): the
    /// violation and its alert, the `message_failed` report when its window
    /// allows one, and the window counted once the transaction commits.
    #[allow(clippy::too_many_arguments)] // `_fail_message`'s own values
    fn report_failed(
        &self,
        t: &InTx<'_, T, M>,
        env: &Value,
        labels: &failed::Labels,
        who: &failed::Reported,
        settings: &Settings,
        group_id: Option<&str>,
        scope: String,
        count: Option<u64>,
        reason: &str,
        msg_id: &str,
        cause: &str,
        checked: bool,
    ) -> Result<(), Failure> {
        let now = t.now_secs();
        // Like a malformed message: held against its sender (SPEC 10.2),
        // unless that is this instance (its own commit, confirmed).
        let own = checked && text(env, "sender") == Some(self.mailbox().as_str());
        let alert = if own {
            None
        } else {
            count_violation(t, settings, &scope, &who.identity, PROCESSING_FAILED)
        };
        if let Some(alert) = alert {
            t.emit(
                group_id,
                "repeated_violations",
                None,
                &with_claimed(alert, who.claimed.as_deref()),
            )?;
        }
        if let Some(count) = count {
            let data = crate::json_object! {
                "sender": who.identity.as_str(),
                "msg_id": msg_id,
                "message_kind": labels.kind.as_str(),
                "reason": reason,
                "count": count,
            };
            // Its id from the failure's cause (`emit(..., cause=cause)`).
            t.emit(
                group_id,
                "message_failed",
                Some(cause),
                &with_claimed(data, who.claimed.as_deref()),
            )?;
        }
        let (failed, identity) = (std::sync::Arc::clone(&self.failed), who.identity.clone());
        let reported = count.is_some();
        crate::after_commit::after_commit(Box::new(move || {
            failed
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .counted(&scope, &identity, now, reported);
        }));
        Ok(())
    }
}

/// SPEC 10.3 for a message that failed (`_guard_failed`): the pause is
/// decided on its hop alone, which is remembered, as for any other, and the guard trips past the
/// group's limit ([`InTx::trip_loop_guard`]), in a step of the failure's
/// transaction. Whatever fails here (a hop that can't be read, the trip) is
/// logged and leaves nothing, so it never keeps the message from failing
/// alone.
pub(super) fn guard_failed<T: Transport + 'static, M: Timer + 'static>(
    t: &InTx<'_, T, M>,
    group: &store::GroupRow,
    msg_id: &str,
    identity: &str,
    inner: &serde_json::Map<String, Value>,
) {
    if crate::policy::is_no_turn(inner) || crate::limits::inner_problem(inner).is_some() {
        return;
    }
    let tripped = t.step(|| {
        let now = t.now_secs();
        let (hop, max_turns, late, reused) = t.stored(|tx| {
            let hop = super::decide::received_hop(tx, &group.group_id, inner)?;
            let max_turns = super::decide::max_turns(tx, group);
            let late = super::decide::late(tx, &group.group_id, inner, hop, max_turns)?;
            let reused = inbox::known(tx, &group.group_id, msg_id)?;
            let known = crate::groups::remembered(inner, hop, late);
            inbox::record_hop(tx, &group.group_id, msg_id, known, now)?;
            Ok((hop, max_turns, late, reused))
        })?;
        if hop > max_turns && !late {
            t.trip_loop_guard(&group.group_id, msg_id, identity, hop, max_turns, reused)?;
        }
        Ok(())
    });
    if tripped.is_err() {
        tracing::warn!(
            group = %crate::log::hid_str(Some(&group.group_id)),
            "loop_guard_failed"
        );
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;
    use crate::inbound::Kind;
    use crate::node::test_support::{Native, node};
    use crate::platform::{SqlValue, Storage as _};

    fn failure() -> Failure {
        Failure {
            kind: Kind::Fails,
            group_id: None,
            reason: "ValueError".into(),
        }
    }

    fn query(node: &Native, sql: &str) -> Vec<Vec<SqlValue>> {
        node.databases()
            .unwrap()
            .store()
            .transaction(|tx| tx.query(sql, &[]))
            .unwrap()
    }

    fn text(v: &str) -> SqlValue {
        SqlValue::Text(v.into())
    }

    /// An application message from `sender`, and the core's event for it.
    fn application(group: &str, sender: &str, msg_id: &str, inner: &Value) -> (Value, Value) {
        let env = json!({"v": 0, "kind": "application", "msg_id": msg_id, "sender": sender,
            "group_id": group, "epoch": 0, "ct": "Y3Q"});
        let plaintext = agentconnect_core::encoding::b64(inner.to_string().as_bytes());
        let event = json!({"type": "application", "sender": {"identity": "ac:v0:peer"},
            "plaintext": plaintext});
        (env, event)
    }

    /// The events of a kind, their data as written.
    fn events(node: &Native, kind: &str) -> Vec<Value> {
        query(
            node,
            &format!("SELECT data FROM events WHERE type = '{kind}' ORDER BY seq"),
        )
        .into_iter()
        .map(|row| match &row[0] {
            SqlValue::Text(data) => serde_json::from_str(data).unwrap(),
            other => panic!("{other:?}"),
        })
        .collect()
    }

    /// A message whose sender the core checked fails alone: marked failed
    /// in the inbox under its own key, a `processing_failed` drop in the
    /// audit log with its kind and size, a violation against its sender,
    /// and the human hears once with the count. Recorded already, it is
    /// only answered.
    #[test]
    fn a_checked_failure_is_recorded_audited_counted_and_reported() {
        let (_dir, node, group) = node();
        let inner = json!({"v": 1, "kind": "a2a.message", "body": {"text": "secret words"}});
        let (env, event) = application(&group, "mbox-peer", "m-1", &inner);
        let state = node
            .fail_message(&env, &failure(), Some(&event), None, true)
            .unwrap();
        assert_eq!(state, "failed");
        assert_eq!(
            query(&node, "SELECT sender, msg_id, group_id, state FROM inbox"),
            [vec![
                text(&envelope::inbox_sender(&env)),
                text("m-1"),
                text(&group),
                text("failed")
            ]]
        );
        assert_eq!(
            query(
                &node,
                "SELECT sender, kind, decision, reason FROM audit WHERE msg_id = 'm-1'"
            ),
            [vec![
                text("ac:v0:peer"),
                text("a2a.message"),
                text("drop"),
                text("processing_failed")
            ]]
        );
        let reported = events(&node, "message_failed");
        assert_eq!(reported.len(), 1);
        assert_eq!(reported[0]["sender"], "ac:v0:peer");
        assert_eq!(reported[0]["message_kind"], "a2a.message");
        assert_eq!(reported[0]["reason"], "ValueError");
        assert_eq!(reported[0]["count"], 1);
        assert!(reported[0].get("claimed_sender").is_none());
        assert!(
            !reported[0].to_string().contains("secret words"),
            "nothing of the body"
        );
        let now = node.now_secs();
        let counted = node
            .violations()
            .lock()
            .unwrap()
            .violations(&group, "ac:v0:peer", now, 600);
        assert_eq!(counted, 1);
        // Recorded already: answered, nothing more written.
        let again = node
            .fail_message(&env, &failure(), Some(&event), None, true)
            .unwrap();
        assert_eq!(again, "failed");
        assert_eq!(events(&node, "message_failed").len(), 1);
        // Another failure within the window is counted toward the next
        // report, not reported now.
        let (env, event) = application(&group, "mbox-peer", "m-2", &inner);
        node.fail_message(&env, &failure(), Some(&event), None, true)
            .unwrap();
        assert_eq!(events(&node, "message_failed").len(), 1);
    }

    /// A recorded failure is logged once, by its group's tag, the message's
    /// kind and the error's type: nothing of the body or the sender.
    #[test]
    fn a_recorded_failure_is_logged_by_its_group_tag_kind_and_error_only() {
        let records = crate::node::test_support::log_records();
        let (_dir, node, group) = node();
        let tag = crate::log::hid_str(Some(&group));
        let inner = json!({"v": 1, "kind": "a2a.message", "body": {"text": "secret words"}});
        let (env, event) = application(&group, "mbox-peer", "m-log", &inner);
        let logged = || -> Vec<crate::log::Record> {
            records
                .lock()
                .unwrap()
                .iter()
                .filter(|r| r.event == "message_failed")
                .filter(|r| r.fields.iter().any(|(k, v)| k == "group" && *v == tag))
                .cloned()
                .collect()
        };
        node.fail_message(&env, &failure(), Some(&event), None, true)
            .unwrap();
        let once = logged();
        assert_eq!(once.len(), 1, "{once:?}");
        assert_eq!(once[0].level, tracing::Level::WARN);
        assert_eq!(
            once[0].fields,
            [
                ("group".to_owned(), json!(tag)),
                ("kind".to_owned(), json!("a2a.message")),
                ("error".to_owned(), json!("ValueError")),
            ]
        );
        let line = once[0].line("t");
        assert!(
            !line.contains("secret") && !line.contains("mbox-peer"),
            "{line}"
        );
        // Answered from its row: not logged again.
        node.fail_message(&env, &failure(), Some(&event), None, true)
            .unwrap();
        assert_eq!(logged().len(), 1);
    }

    /// A message whose sender the core never checked counts against no
    /// member: its row is in the unchecked key space, its audit sender and
    /// its reports name `unverified`, with the claimed sender a detail, and
    /// its violations count against `unverified`, however many there are:
    /// a peer can't make the human blame another member.
    #[test]
    fn an_unchecked_failure_never_counts_against_the_sender_it_claims() {
        let (_dir, node, group) = node();
        let env = |i: usize| {
            json!({"v": 0, "kind": "application", "msg_id": format!("m-{i}"),
                "sender": "mbox-victim", "group_id": group, "epoch": 0, "ct": "Y3Q"})
        };
        for i in 0..12 {
            node.fail_message(&env(i), &failure(), None, None, false)
                .unwrap();
        }
        let first = env(0);
        assert_eq!(
            query(&node, "SELECT sender FROM inbox WHERE msg_id = 'm-0'"),
            [vec![text(&envelope::unchecked_sender(&first))]]
        );
        assert_eq!(
            query(
                &node,
                "SELECT DISTINCT sender FROM audit WHERE msg_id LIKE 'm-%'"
            ),
            [vec![text("unverified:mailbox:mbox-victim")]]
        );
        let reported = events(&node, "message_failed");
        assert_eq!(reported[0]["sender"], "unverified");
        assert_eq!(reported[0]["claimed_sender"], "mailbox:mbox-victim");
        let alerts = events(&node, "repeated_violations");
        assert_eq!(alerts.len(), 1, "the threshold (10) is reached once");
        assert_eq!(alerts[0]["sender"], "unverified");
        assert_eq!(alerts[0]["claimed_sender"], "mailbox:mbox-victim");
        let now = node.now_secs();
        let violations = node.violations().lock().unwrap();
        assert_eq!(
            violations.violations(&group, "mailbox:mbox-victim", now, 600),
            0
        );
        assert_eq!(violations.violations(&group, "unverified", now, 600), 12);
    }

    /// A hostile sender (too long, with a line break and a control
    /// character) is never recorded as it came: its row names its digest,
    /// so its redelivery is answered from the row, and its reports name
    /// `invalid`. Nothing of it reaches the store or the events.
    #[test]
    fn a_hostile_sender_is_recorded_by_its_digest_only() {
        let (_dir, node, group) = node();
        let hostile = format!("{}\nforged: line\u{0}", "x".repeat(5000));
        let env = json!({"v": 0, "kind": "application", "msg_id": "m-h", "sender": hostile,
            "group_id": group, "epoch": 0, "ct": "Y3Q"});
        assert_eq!(
            node.fail_message(&env, &failure(), None, None, false)
                .unwrap(),
            "failed"
        );
        let rows = query(&node, "SELECT sender FROM inbox WHERE msg_id = 'm-h'");
        let SqlValue::Text(row) = &rows[0][0] else {
            panic!("{rows:?}")
        };
        assert!(
            row.starts_with("unchecked:invalid:") && row.len() < 64,
            "{row}"
        );
        assert_eq!(
            query(&node, "SELECT sender FROM audit WHERE msg_id = 'm-h'"),
            [vec![text("unverified:invalid")]]
        );
        let reported = events(&node, "message_failed");
        assert_eq!(reported[0]["claimed_sender"], "invalid");
        let everything = format!(
            "{:?}{:?}",
            query(&node, "SELECT * FROM inbox"),
            query(&node, "SELECT data FROM events")
        );
        assert!(!everything.contains("forged") && !everything.contains("xxxxxxxx"));
        // Its redelivery is answered from its row.
        assert_eq!(
            node.fail_message(&env, &failure(), None, None, false)
                .unwrap(),
            "failed"
        );
        assert_eq!(
            query(&node, "SELECT COUNT(*) FROM inbox")[0][0],
            SqlValue::Integer(1)
        );
    }

    /// A hostile sender settled bare, its handlings exhausted and its full
    /// record impossible (here: the audit log is away), is keyed by its
    /// digest too: the bare record keeps nothing of it.
    #[tokio::test]
    async fn a_hostile_sender_settled_bare_is_keyed_by_its_digest() {
        use crate::inbound::{Cause, Frames};
        let (_dir, node, group) = node();
        let sql = |sql: &str| {
            node.databases()
                .unwrap()
                .store()
                .transaction(|tx| tx.execute(sql, &[]).map(drop))
                .unwrap();
        };
        sql("ALTER TABLE audit RENAME TO audit_away");
        let hostile = format!("{}\nforged", "x".repeat(300));
        let env = json!({"v": 0, "kind": "application", "msg_id": "m-b", "sender": hostile,
            "group_id": group, "epoch": 0, "ct": "Y3Q"});
        let frame = json!({"t": "deliver", "env": env});
        assert!(
            node.fail_frame(&frame, Cause::Failed(failure()), true)
                .await
        );
        sql("ALTER TABLE audit_away RENAME TO audit");
        let rows = query(&node, "SELECT sender FROM inbox WHERE msg_id = 'm-b'");
        let clean = failed::sanitized(&env);
        assert_eq!(rows, [vec![text(&envelope::unchecked_sender(&clean))]]);
        assert!(!format!("{rows:?}").contains("forged"));
    }

    /// The human reads why by a code: an error's own text, which can quote
    /// what it handled, never gets into the event.
    #[test]
    fn a_failures_own_text_never_reaches_the_event() {
        let (_dir, node, group) = node();
        let inner = json!({"v": 1, "kind": "a2a.message", "body": {}});
        let (env, event) = application(&group, "mbox-peer", "m-1", &inner);
        let quoting = Failure {
            reason: "near \"secret words\": syntax error".into(),
            ..failure()
        };
        node.fail_message(&env, &quoting, Some(&event), None, true)
            .unwrap();
        assert_eq!(
            events(&node, "message_failed")[0]["reason"],
            "InternalError"
        );
    }

    /// A row of the store as JSON, the way the vectors write it.
    fn json_of(value: &SqlValue) -> Value {
        match value {
            SqlValue::Null => Value::Null,
            SqlValue::Integer(i) => json!(i),
            SqlValue::Text(t) => json!(t),
            other => panic!("{other:?}"),
        }
    }

    /// Contract vector `testdata/runtime-failed-records.json`: each case
    /// recorded by a real Python engine on a copy of the data-directory
    /// fixture leaves the same answers, inbox and audit rows, events,
    /// Welcome-waiting mark and violation counts when the node records it
    /// on the same fixture, seed and clock.
    #[tokio::test]
    async fn a_failure_leaves_what_the_python_engine_leaves() {
        use crate::inbound::{Cause, Frames};
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../testdata/runtime-failed-records.json");
        let v: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
        for case in v["cases"].as_array().unwrap() {
            let name = case["name"].as_str().unwrap();
            let (_dir, node, group) = node();
            assert_eq!(json!(group), v["group"]);
            assert_eq!(node.now_secs(), v["start"].as_i64().unwrap(), "{name}");
            if case.get("welcome_waiting").is_some() {
                node.databases()
                    .unwrap()
                    .store()
                    .transaction(|tx| {
                        store::kv::set(tx, WELCOME_WAITING, &node.now_secs().to_string())
                    })
                    .unwrap();
            }
            let before = match &query(&node, "SELECT COALESCE(MAX(seq), 0) FROM events")[0][0] {
                SqlValue::Integer(seq) => *seq,
                other => panic!("{other:?}"),
            };
            let mut answers = Vec::new();
            for f in case["failures"].as_array().unwrap() {
                let env = &f["env"];
                if f["path"] == "message" {
                    let event = f.get("event").filter(|e| !e.is_null());
                    answers.push(json!(
                        node.fail_message(env, &failure(), event, None, true)
                            .unwrap()
                    ));
                } else {
                    let frame = json!({"t": "deliver", "env": env});
                    answers.push(json!(
                        node.fail_frame(&frame, Cause::Failed(failure()), false)
                            .await
                    ));
                }
            }
            let recorded = &case["recorded"];
            assert_eq!(json!(answers), recorded["answers"], "{name}: answers");
            let rows = |sql: &str| -> Value {
                json!(
                    query(&node, sql)
                        .iter()
                        .map(|r| r.iter().map(json_of).collect::<Vec<_>>())
                        .collect::<Vec<_>>()
                )
            };
            assert_eq!(
                rows(
                    "SELECT sender, msg_id, group_id, state, received_at FROM inbox WHERE msg_id LIKE 'f-%' ORDER BY seq"
                ),
                recorded["inbox"],
                "{name}: inbox"
            );
            assert_eq!(
                rows(
                    "SELECT group_id, direction, sender, msg_id, kind, size, decision, reason, at FROM audit WHERE msg_id LIKE 'f-%' ORDER BY seq"
                ),
                recorded["audit"],
                "{name}: audit"
            );
            let events: Vec<Value> = query(
                &node,
                &format!("SELECT group_id, type, data, at, event_id FROM events WHERE seq > {before} ORDER BY seq"),
            )
            .iter()
            .map(|r| {
                let data = match &r[2] {
                    SqlValue::Text(d) => serde_json::from_str::<Value>(d).unwrap(),
                    other => panic!("{other:?}"),
                };
                json!([json_of(&r[0]), json_of(&r[1]), data, json_of(&r[3]), json_of(&r[4])])
            })
            .collect();
            assert_eq!(json!(events), recorded["events"], "{name}: events");
            let waiting = query(
                &node,
                &format!("SELECT value FROM kv WHERE key = '{WELCOME_WAITING}'"),
            );
            let waiting = waiting.first().map_or(Value::Null, |r| json_of(&r[0]));
            assert_eq!(
                waiting, recorded["welcome_waiting"],
                "{name}: welcome waiting"
            );
            let now = node.now_secs();
            let violations = node.violations().lock().unwrap();
            for pair in case["count"].as_array().unwrap() {
                let (g, who) = (pair[0].as_str().unwrap(), pair[1].as_str().unwrap());
                assert_eq!(
                    json!(violations.violations(g, who, now, 600)),
                    recorded["violations"][who],
                    "{name}: violations of {who}"
                );
            }
        }
    }

    /// This instance's own confirmed commit that fails alone counts against
    /// nobody.
    #[test]
    fn this_instances_own_failure_is_no_violation() {
        let (_dir, node, group) = node();
        let env = json!({"v": 0, "kind": "proposal", "msg_id": "m-own", "sender": node.mailbox(),
            "group_id": group, "epoch": 0, "ct": "Y3Q"});
        node.fail_message(&env, &failure(), None, None, true)
            .unwrap();
        assert_eq!(events(&node, "repeated_violations"), Vec::<Value>::new());
        let now = node.now_secs();
        let identity = format!("mailbox:{}", node.mailbox());
        assert_eq!(
            node.violations()
                .lock()
                .unwrap()
                .violations(&group, &identity, now, 600),
            0
        );
    }

    /// The other paths of a failure: one with no group (a join request) is
    /// recorded against no group; a Welcome that fails ends the wait for
    /// it; a merged commit of a group already out of sync ends the earlier
    /// epoch's SAS runs and is recorded; an inner message with a problem
    /// isn't judged by the loop guard.
    #[test]
    fn a_failure_without_a_group_a_welcome_and_a_known_unsynced_commit_are_recorded() {
        let (_dir, node, group) = node();
        let join = json!({"v": 0, "kind": "join_request", "msg_id": "m-j", "sender": "mbox-peer",
            "ct": "Y3Q"});
        assert_eq!(
            node.fail_message(&join, &failure(), None, None, false)
                .unwrap(),
            "failed"
        );
        assert_eq!(
            query(&node, "SELECT group_id FROM inbox WHERE msg_id = 'm-j'"),
            [vec![SqlValue::Null]]
        );
        node.databases()
            .unwrap()
            .store()
            .transaction(|tx| store::kv::set(tx, WELCOME_WAITING, "1700000000"))
            .unwrap();
        let welcome = json!({"v": 0, "kind": "welcome_wrapped", "msg_id": "m-w",
            "sender": "mbox-peer", "ct": "Y3Q"});
        node.fail_message(&welcome, &failure(), None, None, true)
            .unwrap();
        assert_eq!(
            query(
                &node,
                &format!("SELECT value FROM kv WHERE key = '{WELCOME_WAITING}'")
            ),
            [vec![text("")]],
            "it waits no more"
        );
        node.databases()
            .unwrap()
            .store()
            .transaction(|tx| {
                tx.execute("UPDATE groups SET out_of_sync = 1", &[])
                    .map(drop)
            })
            .unwrap();
        let commit = json!({"v": 0, "kind": "commit", "msg_id": "m-c", "sender": "mbox-peer",
            "group_id": group, "epoch": 0, "ct": "Y3Q"});
        let merged = json!({"type": "commit", "committer": {"identity": "ac:v0:peer"}});
        assert_eq!(
            node.fail_message(&commit, &failure(), Some(&merged), None, true)
                .unwrap(),
            "failed",
            "already out of sync: recorded, its SAS runs ended"
        );
        node.databases()
            .unwrap()
            .store()
            .transaction(|tx| {
                tx.execute("UPDATE groups SET out_of_sync = 0", &[])
                    .map(drop)
            })
            .unwrap();
        let inner = json!({"v": 1, "kind": "a2a.message", "hop": "not a number", "body": {}});
        let (odd, event) = application(&group, "mbox-peer", "m-o", &inner);
        assert_eq!(
            node.fail_message(&odd, &failure(), Some(&event), None, true)
                .unwrap(),
            "failed",
            "an inner message with a problem isn't judged by the loop guard"
        );
    }

    /// A failure whose transaction rolls back after it was counted (here:
    /// its report can't be written) gives the count back: its retry counts
    /// it once.
    #[test]
    fn a_failure_that_rolls_back_gives_its_violation_back() {
        let (_dir, node, group) = node();
        node.databases()
            .unwrap()
            .store()
            .transaction(|tx| {
                // The report is its last write: refused after the count.
                tx.execute(
                    "CREATE TRIGGER no_events BEFORE INSERT ON events \
                     BEGIN SELECT RAISE(ABORT, 'no'); END",
                    &[],
                )
                .map(drop)
            })
            .unwrap();
        let inner = json!({"v": 1, "kind": "a2a.message", "body": {}});
        let (env, event) = application(&group, "mbox-peer", "m-r", &inner);
        assert!(
            node.fail_message(&env, &failure(), Some(&event), None, true)
                .is_err()
        );
        let now = node.now_secs();
        assert_eq!(
            node.violations()
                .lock()
                .unwrap()
                .violations(&group, "ac:v0:peer", now, 600),
            0,
            "given back"
        );
        assert_eq!(
            query(&node, "SELECT COUNT(*) FROM inbox")[0][0],
            SqlValue::Integer(0)
        );
        // A group whose safety settings can't be read can't have its failure
        // recorded either: nothing is written, and the error is answered.
        node.databases()
            .unwrap()
            .store()
            .transaction(|tx| {
                tx.execute(
                    "INSERT INTO group_safety (group_id, settings) VALUES (?, '[]')",
                    &[SqlValue::Text(group.clone())],
                )
                .map(drop)
            })
            .unwrap();
        let (env, event) = application(&group, "mbox-peer", "m-s", &inner);
        assert!(
            node.fail_message(&env, &failure(), Some(&event), None, true)
                .is_err()
        );
        assert_eq!(
            query(&node, "SELECT COUNT(*) FROM inbox")[0][0],
            SqlValue::Integer(0)
        );
    }

    /// A hop the store can't read never keeps a message from failing alone
    /// (`_guard_failed` logs it): the loop guard lets it pass.
    #[test]
    fn a_hop_that_cant_be_read_lets_the_failure_through() {
        let (_dir, node, group) = node();
        let row = node
            .databases()
            .unwrap()
            .store()
            .transaction(|tx| groups::get(tx, &group))
            .unwrap()
            .unwrap();
        let inner = json!({"v": 1, "kind": "a2a.message", "reply_to": ["AAAAAAAAAAAAAAAAAAAAAA"], "body": {}})
            .as_object()
            .unwrap()
            .clone();
        let passed = node.transact(None, |t| {
            t.stored(|tx| {
                tx.execute("ALTER TABLE hops RENAME TO hops_away", &[])
                    .map(drop)
            })?;
            guard_failed(t, &row, "m-h", "ac:v0:peer", &inner);
            t.stored(|tx| {
                tx.execute("ALTER TABLE hops_away RENAME TO hops", &[])
                    .map(drop)
            })
        });
        assert_eq!(passed, Ok(()));
        assert_eq!(events(&node, "loop_guard"), Vec::<Value>::new());
    }

    /// A failed message whose hop is past the group's limit trips the loop
    /// guard as any other (`_guard_failed`): the message fails alone, the
    /// human hears `loop_guard`, the group's `control.pause` is queued
    /// replying to it, and the guard is paused, all in the failure's
    /// transaction.
    #[test]
    fn a_failed_message_past_the_limit_trips_the_loop_guard() {
        let (_dir, node, group) = crate::node::test_support::node_caught_up();
        let inner = json!({"v": 1, "kind": "a2a.message", "hop": 999, "body": {}});
        // Not a card: it is no turn.
        let card = json!({"v": 1, "kind": "a2a.agent_card", "hop": 999, "body": {}});
        let (env, event) = application(&group, "mbox-peer", "m-c", &card);
        node.fail_message(&env, &failure(), Some(&event), None, true)
            .unwrap();
        assert_eq!(events(&node, "loop_guard"), Vec::<Value>::new());
        let known = "SELECT 1 FROM hops WHERE msg_id = 'm-c'";
        assert_eq!(query(&node, known), Vec::<Vec<SqlValue>>::new());
        let (looping, looped) = application(&group, "mbox-peer", "m-l", &inner);
        let state = node
            .fail_message(&looping, &failure(), Some(&looped), None, true)
            .unwrap();
        assert_eq!(state, "failed");
        let tripped = events(&node, "loop_guard");
        assert_eq!(tripped.len(), 1, "{tripped:?}");
        assert_eq!(tripped[0]["msg_id"], "m-l");
        assert_eq!(tripped[0]["hop"], 999);
        assert_eq!(tripped[0]["max_agent_turns"], 20);
        assert_eq!(events(&node, "message_failed").len(), 1);
        assert_eq!(
            query(
                &node,
                "SELECT json_extract(payload, '$.inner.kind'), \
                 json_extract(payload, '$.inner.reply_to') FROM outbox \
                 WHERE json_extract(payload, '$.inner.kind') = 'control.pause'"
            ),
            vec![vec![
                SqlValue::Text("control.pause".into()),
                SqlValue::Text(r#"["m-l"]"#.into())
            ]]
        );
        assert_eq!(
            query(
                &node,
                &format!("SELECT value FROM kv WHERE key = 'loop_paused/{group}'")
            ),
            vec![vec![SqlValue::Text("1".into())]]
        );
    }

    /// A failed message or pause of an episode that a person's resume ended
    /// trips nothing.
    #[test]
    fn a_failed_late_message_or_pause_trips_nothing() {
        let (_dir, node, group) = crate::node::test_support::node_caught_up();
        node.databases()
            .unwrap()
            .store()
            .transaction(|tx| {
                crate::store::inbox::record_hop(tx, &group, "m-old", 21, 0)?;
                crate::groups::reset_loop_guard(tx, &group, &[])
            })
            .unwrap();
        let fail = |msg_id: &str, kind: &str, refs: &str| {
            let inner = json!({"v": 1, "kind": kind, "hop": 22, "reply_to": [refs],
                "body": {"reason": "loop_guard"}});
            let (env, event) = application(&group, "mbox-peer", msg_id, &inner);
            node.fail_message(&env, &failure(), Some(&event), None, true)
                .unwrap();
            events(&node, "loop_guard").len()
        };
        assert_eq!(fail("m-late", "a2a.message", "m-old"), 0);
        assert_eq!(fail("m-pause", "control.pause", "m-old"), 0);
        assert_eq!(fail("m-new", "control.pause", "m-other"), 1);
    }

    /// A trip that fails (here the pause can't be queued) never keeps the
    /// message from failing alone (`_guard_failed` logs it), and leaves
    /// nothing of itself: no pause, no `loop_guard` event, the guard not
    /// paused.
    #[test]
    fn a_trip_that_fails_leaves_nothing_and_the_message_fails_alone() {
        let records = crate::node::test_support::log_records();
        let (_dir, node, group) = crate::node::test_support::node_caught_up();
        node.databases()
            .unwrap()
            .store()
            .transaction(|tx| tx.execute("ALTER TABLE outbox RENAME TO outbox_away", &[]))
            .unwrap();
        let inner = json!({"v": 1, "kind": "a2a.message", "hop": 999, "body": {}});
        let (looping, looped) = application(&group, "mbox-peer", "m-l", &inner);
        let state = node
            .fail_message(&looping, &failure(), Some(&looped), None, true)
            .unwrap();
        assert_eq!(state, "failed");
        assert_eq!(events(&node, "loop_guard"), Vec::<Value>::new());
        assert_eq!(events(&node, "message_failed").len(), 1);
        assert_eq!(
            query(
                &node,
                &format!("SELECT COUNT(*) FROM kv WHERE key = 'loop_paused/{group}'")
            ),
            vec![vec![SqlValue::Integer(0)]]
        );
        // Logged by the group's tag only (`_guard_failed`).
        let tag = crate::log::hid_str(Some(&group));
        assert!(records.lock().unwrap().iter().any(|r| {
            r.event == "loop_guard_failed"
                && r.fields.iter().any(|(k, v)| k == "group" && *v == tag)
        }));
    }

    /// A commit the core merged, or one this member is behind on, that
    /// fails alone (`commit_unapplied`): its group is marked out of sync
    /// and its open invites close (`revoking`, the replica ones too), with
    /// the failure's record, in one transaction. A group already out of
    /// sync is neither marked again nor its invites closed.
    #[test]
    fn a_commit_left_unapplied_marks_its_group_and_closes_its_invites() {
        let (_dir, node, group) = node();
        let add = |invite_id: &str, group_id: &str, replica: bool| {
            node.databases()
                .unwrap()
                .store()
                .transaction(|tx| {
                    store::invites::add_invite(
                        tx,
                        &store::invites::NewInvite {
                            invite_id,
                            group_id,
                            expires_at: 1_900_000_000,
                            max_uses: 1,
                            status: "open",
                            replica,
                            instance: None,
                            pinned_only: false,
                            no_fallback: false,
                            or_introduced: false,
                        },
                        0,
                    )
                })
                .unwrap();
        };
        add("inv-a", &group, false);
        add("inv-r", &group, true);
        add("inv-other", "b3RoZXItZ3JvdXAtaWQtaGVyZQ", false);
        let statuses = || {
            query(
                &node,
                "SELECT invite_id, status FROM invites ORDER BY invite_id",
            )
        };
        let commit = json!({"v": 0, "kind": "commit", "msg_id": "m-c", "sender": "mbox-peer",
            "group_id": group, "epoch": 0, "ct": "Y3Q"});
        let merged = json!({"type": "commit", "committer": {"identity": "ac:v0:peer"}});
        assert_eq!(
            node.fail_message(&commit, &failure(), Some(&merged), None, true),
            Ok("failed".into())
        );
        assert_eq!(
            query(&node, "SELECT out_of_sync, out_of_sync_reason FROM groups"),
            [vec![SqlValue::Integer(1), text("commit_unapplied")]]
        );
        assert_eq!(
            events(&node, "out_of_sync"),
            [json!({"reason": "commit_unapplied"})]
        );
        assert_eq!(
            statuses(),
            [
                vec![text("inv-a"), text("revoking")],
                vec![text("inv-other"), text("open")],
                vec![text("inv-r"), text("revoking")],
            ]
        );
        assert_eq!(
            query(&node, "SELECT state FROM inbox WHERE msg_id = 'm-c'"),
            [vec![text("failed")]]
        );

        // Out of sync already: the next one is only recorded.
        add("inv-b", &group, false);
        let again = json!({"v": 0, "kind": "commit", "msg_id": "m-c2", "sender": "mbox-peer",
            "group_id": group, "epoch": 0, "ct": "Y3Q"});
        assert_eq!(
            node.fail_message(&again, &failure(), Some(&merged), None, true),
            Ok("failed".into())
        );
        assert_eq!(events(&node, "out_of_sync").len(), 1);
        assert_eq!(statuses()[1], [text("inv-b"), text("open")]);
    }

    /// A commit settled bare, journalled or not, marks its group as well, with
    /// its record. Nothing is marked for another message, a commit of an epoch
    /// that has passed, or one that was recorded before; and if the mark fails,
    /// nothing is recorded.
    #[tokio::test]
    async fn a_commit_settled_bare_marks_its_group() {
        let message = |group: &str, kind: &str, epoch: u64| {
            json!({"v": 0, "kind": kind, "msg_id": "m-c", "sender": "mbox-peer",
                "group_id": group, "epoch": epoch, "ct": "Y3Q"})
        };
        let entry = |env: &Value| agentconnect_core::journal::JournalEntry {
            group_id: b64_decode(env["group_id"].as_str().unwrap(), "group").unwrap(),
            key: envelope::journal_key("mbox-peer", "m-c"),
            welcome: false,
            context: crate::journal::context(env, true, None, None),
            event: None,
        };
        let marked = |node: &Native| {
            let sql = "SELECT count(*) FROM groups WHERE out_of_sync = 1 \
                       AND out_of_sync_reason = 'commit_unapplied'";
            query(node, sql) == [[SqlValue::Integer(1)]]
        };
        for (kind, epoch, bare, journalled) in [
            ("commit", 1, true, true),
            ("commit", 0, false, true),
            ("application", 1, false, false),
        ] {
            let (_dir, node, group) = node();
            let env = message(&group, kind, epoch);
            // The group's epoch is 1.
            {
                let databases = node.databases().unwrap();
                let client = databases.client().lock().unwrap();
                let raw = b64_decode(&group, "group").unwrap();
                let mut g = client.load_group(&raw).unwrap().unwrap();
                let out = g.update(&client).unwrap();
                g.confirm_pending_commit(&client, &out.msg_id).unwrap();
            }
            assert!(crate::settle::fail_bare(&node, &env).await);
            assert_eq!(marked(&node), bare, "{kind} {epoch}, not journalled");
            assert_eq!(events(&node, "out_of_sync").len(), usize::from(bare));

            let (_dir, node, group) = self::node();
            let env = message(&group, kind, epoch);
            assert!(crate::journal::fail_entry_bare(&node, &entry(&env)).await);
            assert_eq!(marked(&node), journalled, "{kind} {epoch}, journalled");
        }

        let (_dir, node, group) = node();
        let env = message(&group, "commit", 0);
        let run = |sql: &str| {
            node.databases()
                .unwrap()
                .store()
                .transaction(|tx| tx.execute(sql, &[]).map(drop))
                .unwrap();
        };
        run(
            "CREATE TRIGGER no_mark BEFORE UPDATE OF out_of_sync ON groups \
             BEGIN SELECT RAISE(ABORT, 'no'); END",
        );
        assert!(!crate::journal::fail_entry_bare(&node, &entry(&env)).await);
        let recorded = query(&node, "SELECT count(*) FROM inbox");
        assert_eq!(recorded, [[SqlValue::Integer(0)]]);
        run("DROP TRIGGER no_mark");
        run("INSERT INTO inbox (sender, msg_id, state, received_at) \
             VALUES ('mbox-peer', 'm-c', 'done', 0)");
        assert!(crate::journal::fail_entry_bare(&node, &entry(&env)).await);
        assert!(!marked(&node), "its effects are applied");
    }

    /// The group of a commit settled bare is marked and the commit recorded,
    /// whether or not its open invites can be closed.
    #[tokio::test]
    async fn a_commit_settled_bare_closes_the_invites_if_it_can() {
        for closes in [true, false] {
            let (_dir, node, group) = node();
            let write = |sql: &str| {
                node.databases()
                    .unwrap()
                    .store()
                    .transaction(|tx| tx.execute(sql, &[]).map(drop))
                    .unwrap();
            };
            let invite = store::invites::NewInvite {
                invite_id: "inv-a",
                group_id: &group,
                expires_at: 1_900_000_000,
                max_uses: 1,
                status: "open",
                replica: false,
                instance: None,
                pinned_only: false,
                no_fallback: false,
                or_introduced: false,
            };
            node.databases()
                .unwrap()
                .store()
                .transaction(|tx| store::invites::add_invite(tx, &invite, 0))
                .unwrap();
            if !closes {
                write(
                    "CREATE TRIGGER no_close BEFORE UPDATE ON invites \
                     BEGIN SELECT RAISE(ABORT, 'no'); END",
                );
            }
            let env = json!({"v": 0, "kind": "commit", "msg_id": "m-c", "sender": "mbox-peer",
                "group_id": group, "epoch": 0, "ct": "Y3Q"});
            assert!(crate::settle::fail_bare(&node, &env).await);
            assert_eq!(
                query(&node, "SELECT out_of_sync, out_of_sync_reason FROM groups"),
                [vec![SqlValue::Integer(1), text("commit_unapplied")]]
            );
            assert_eq!(events(&node, "out_of_sync").len(), 1);
            assert_eq!(query(&node, "SELECT state FROM inbox"), [[text("failed")]]);
            let status = if closes { "revoking" } else { "open" };
            assert_eq!(query(&node, "SELECT status FROM invites"), [[text(status)]]);
        }
    }

    /// A commit the core didn't merge, sealed in the group's epoch or a
    /// later one, leaves this member behind the group (`_fail_message`'s
    /// `behind`): its group is marked out of sync as for a merged commit
    /// whose bookkeeping was skipped. One whose epoch isn't a number isn't.
    #[test]
    fn a_failed_commit_the_core_didnt_merge_leaves_the_group_behind() {
        let (_dir, node, group) = node();
        let unreadable = json!({"v": 0, "kind": "commit", "msg_id": "m-x", "sender": "mbox-peer",
            "group_id": group, "epoch": "zero", "ct": "Y3Q"});
        assert_eq!(
            node.fail_message(&unreadable, &failure(), None, None, true),
            Ok("failed".into())
        );
        assert_eq!(events(&node, "out_of_sync"), Vec::<Value>::new());
        let commit = json!({"v": 0, "kind": "commit", "msg_id": "m-c", "sender": "mbox-peer",
            "group_id": group, "epoch": 0, "ct": "Y3Q"});
        assert_eq!(
            node.fail_message(&commit, &failure(), None, None, true),
            Ok("failed".into())
        );
        assert_eq!(
            query(&node, "SELECT out_of_sync, out_of_sync_reason FROM groups"),
            [vec![SqlValue::Integer(1), text("commit_unapplied")]]
        );
    }

    /// The core's epoch, read to judge whether a failed commit leaves the
    /// group behind, is read strictly: a read that fails as the core's
    /// store does (its group tables gone under the open node) retries the
    /// failure, with nothing kept and the group not marked, never judging
    /// the commit against epoch 0.
    #[test]
    fn a_failed_commit_whose_epoch_cant_be_read_is_retried() {
        use std::sync::Arc;

        use crate::platform::{FakeClock, MemoryKeyStore, TokioTimer};

        let keys = Arc::new(MemoryKeyStore::new());
        let clock = Arc::new(FakeClock::new(std::time::Duration::from_hours(482_136)));
        let (dir, node, group) =
            crate::node::test_support::node_on_keys(clock, Arc::new(TokioTimer), keys.clone());
        crate::node::test_support::fail_core_store(dir.path(), keys.as_ref());
        let commit = json!({"v": 0, "kind": "commit", "msg_id": "m-c", "sender": "mbox-peer",
            "group_id": group, "epoch": 0, "ct": "Y3Q"});
        let retried = node
            .fail_message(&commit, &failure(), None, None, true)
            .unwrap_err();
        assert_eq!(retried.kind, Kind::Transient);
        assert_eq!(
            query(&node, "SELECT out_of_sync FROM groups"),
            [vec![SqlValue::Integer(0)]]
        );
        assert_eq!(
            query(&node, "SELECT COUNT(*) FROM inbox WHERE msg_id = 'm-c'"),
            [vec![SqlValue::Integer(0)]]
        );
        assert_eq!(
            query(&node, "SELECT COUNT(*) FROM audit WHERE msg_id = 'm-c'"),
            [vec![SqlValue::Integer(0)]]
        );
    }
}
