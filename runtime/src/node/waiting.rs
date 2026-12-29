//! The watch over changes that wait: a change the human made has neither
//! landed nor failed after [`WAITING_SECS`], because the relay can't be
//! reached, doesn't answer or only says "not now". The human hears of it once
//! (`change_waiting`); the change goes on. Of a change the runtime made by
//! itself they hear only if messages of the group wait for it.
//!
//! What waits because the group isn't confirmed after a return is told at once
//! (`messages_waiting`), and that it isn't confirmed (`group_unconfirmed`) at
//! once if only the human can do that, else after an hour, and then once a week.

use std::collections::BTreeSet;
use std::time::{Duration, UNIX_EPOCH};

use super::Node;
use super::way_back::confirm;
use crate::commit::OWN_INTENTS;
use crate::emit::caused_id;
use crate::inbound::Failure;
use crate::json_object;
use crate::platform::{Timer, Transport};
use crate::pyjson::Json;
use crate::store::{events, groups, membership, outbox};
use crate::worker::UNDOES_JOIN;

/// How long a change waits before the human hears of it.
const WAITING_SECS: i64 = 600;

/// How long the other members have to confirm a group before the human hears
/// that it isn't.
const UNCONFIRMED_SECS: i64 = 3600;

/// How long until they hear it again.
const REMIND_SECS: i64 = 7 * 24 * 3600;

/// How long a pass that failed waits for the next.
const AGAIN_SECS: i64 = 60;

impl<T: Transport + 'static, M: Timer + 'static> Node<T, M> {
    /// A pass, then a wait for a new row or for the next change to be due.
    pub(super) async fn change_watch(&self) {
        loop {
            let due = self.tell_waiting_changes().unwrap_or_else(|failure| {
                tracing::warn!(reason = ?failure.kind, "change_watch_failed");
                Some(self.now_secs() + AGAIN_SECS)
            });
            let sleep = async {
                match due {
                    Some(at) => {
                        let at = UNIX_EPOCH + Duration::from_secs(at.unsigned_abs());
                        self.timer.guard_until(at).await;
                    }
                    None => std::future::pending().await,
                }
            };
            tokio::select! {
                () = self.changes_woken() => {}
                () = sleep => {}
            }
        }
    }

    /// Tell each change that has waited too long, and when the next will
    /// have (unix seconds). The human hears of a change once, and once if
    /// messages wait for it, which is all that is told of the runtime's own.
    pub(super) fn tell_waiting_changes(&self) -> Result<Option<i64>, Failure> {
        self.tell_unconfirmed()?;
        let now = self.now_secs();
        let mut next = self.remind_unconfirmed(now)?;
        next = next.into_iter().chain(self.look_at_asking(now)?).min();
        for change in self.waiting_changes()? {
            let due = change.since.saturating_add(WAITING_SECS);
            if due > now {
                next = Some(next.map_or(due, |n| n.min(due)));
                continue;
            }
            let group_id = Some(change.group_id.as_str());
            let alone = format!("outbox/{}", change.seq);
            let held = format!("{alone}/messages");
            self.transact(None, |t| {
                let told = |cause: &str| {
                    let id = caused_id(group_id, "change_waiting", cause);
                    t.stored(|tx| events::recorded(tx, &id))
                };
                let cause = if told(&held)? {
                    return Ok(());
                } else if change.messages > 0 {
                    &held
                } else if change.asked && !told(&alone)? {
                    &alone
                } else {
                    return Ok(());
                };
                let number = |n: i64| Json::Number(n.into());
                let data = Json::Object(vec![
                    ("intent".into(), Json::String(change.kind.clone())),
                    ("since".into(), number(change.since)),
                    ("messages_waiting".into(), number(change.messages)),
                ]);
                t.emit(group_id, "change_waiting", Some(cause), &data)
            })?;
        }
        Ok(next)
    }

    /// Tell of each group that messages or changes wait for it to be confirmed,
    /// or for a removal to land first, each once for each return.
    fn tell_unconfirmed(&self) -> Result<(), Failure> {
        let waiting = self.tx(|tx| {
            let mut found = Vec::new();
            for group in groups::all(tx)? {
                let there = group.status == "active" && !group.out_of_sync;
                let id = &group.group_id;
                if !there || !outbox::waits_after_return(tx, id)? {
                    continue;
                }
                if let Some(since) = membership::unconfirmed_since(tx, id)? {
                    found.push((group.group_id, "group_unconfirmed", since));
                } else if let Some(since) = membership::confirmed_at(tx, id)? {
                    found.push((group.group_id, "removal_first", since));
                }
            }
            Ok(found)
        })?;
        for (group_id, reason, since) in waiting {
            let cause = match reason {
                "group_unconfirmed" => format!("return/{since}"),
                _ => format!("{reason}/{since}"),
            };
            let data = Json::Object(vec![
                ("reason".into(), Json::String(reason.into())),
                ("since".into(), Json::Number(since.into())),
            ]);
            self.transact(None, |t| {
                t.emit(Some(&group_id), "messages_waiting", Some(&cause), &data)
            })?;
        }
        Ok(())
    }

    /// Tell of each group that isn't confirmed: at once if waiting for the
    /// others is no use, else after [`UNCONFIRMED_SECS`], and every
    /// [`REMIND_SECS`] from then on. When the next is due (unix seconds).
    fn remind_unconfirmed(&self, now: i64) -> Result<Option<i64>, Failure> {
        let open = self.tx(|tx| {
            let mut open = Vec::new();
            for group in groups::all(tx)? {
                if group.status == "active"
                    && !group.out_of_sync
                    && membership::is_unconfirmed(tx, &group.group_id)?
                {
                    open.push(group.group_id);
                }
            }
            Ok(open)
        })?;
        let mut next: Option<i64> = None;
        for group_id in open {
            let due = self.transact(None, |t| {
                let Some(view) = confirm::view(t, &group_id, &BTreeSet::new())? else {
                    return Ok(None);
                };
                let since = view.kept.since;
                let first = since.saturating_add(UNCONFIRMED_SECS);
                // The clock may be behind the return.
                let weeks = (now - first).max(0) / REMIND_SECS;
                let cause = if weeks > 0 {
                    format!("return/{since}/{weeks}")
                } else {
                    format!("return/{since}")
                };
                if now >= first || !view.ways.others_can {
                    let data = json_object! {
                        "since": since,
                        "ways": Json::Array(view.ways.names().into_iter().map(Json::from).collect()),
                        "hint": view.ways.hint().map_or(Json::Null, Json::from),
                        "others_wait": view.others_wait,
                    };
                    t.emit(Some(&group_id), "group_unconfirmed", Some(&cause), &data)?;
                }
                Ok(Some(if now < first && view.ways.others_can {
                    first
                } else {
                    first + (weeks + 1) * REMIND_SECS
                }))
            })?;
            next = next.into_iter().chain(due).min();
        }
        Ok(next)
    }

    /// The queued changes of the groups this instance is in and in sync with.
    fn waiting_changes(&self) -> Result<Vec<Change>, Failure> {
        self.tx(|tx| {
            let mut found = Vec::new();
            for (row, since) in outbox::queued_changes(tx)? {
                let kind = row.payload.get("intent").and_then(|i| i.get("type"));
                let (Some(group_id), Some(Json::String(kind))) = (row.group_id.clone(), kind)
                else {
                    continue;
                };
                let has = |key| row.payload.get(key).is_some();
                let there = groups::get(tx, &group_id)?
                    .is_some_and(|g| g.status == "active" && !g.out_of_sync);
                // What waits for the group to be confirmed, or for a removal,
                // doesn't wait for the relay, which has no say in it before that.
                let waits = membership::is_unconfirmed(tx, &group_id)?
                    || membership::holds(tx, &group_id, &row)?;
                if has("confirmed") || !there || waits {
                    continue;
                }
                let since =
                    membership::confirmed_at(tx, &group_id)?.map_or(since, |at| since.max(at));
                let own = OWN_INTENTS.contains(&kind.as_str())
                    || kind == "succession"
                    || has(UNDOES_JOIN);
                // Only a commit that may have been sent holds messages up.
                let messages = if has("env") {
                    outbox::unsealed_count(tx, &group_id)?
                } else {
                    0
                };
                found.push(Change {
                    seq: row.seq,
                    kind: kind.clone(),
                    group_id,
                    since,
                    asked: !own,
                    messages,
                });
            }
            Ok(found)
        })
    }
}

/// A change that waits.
struct Change {
    /// Its outbox row.
    seq: i64,
    group_id: String,
    kind: String,
    /// When it was queued (unix seconds).
    since: i64,
    /// Not one the runtime makes by itself.
    asked: bool,
    /// How many messages wait for the relay's answer to its commit.
    messages: i64,
}

#[cfg(test)]
mod tests {
    use std::pin::pin;
    use std::sync::Arc;
    use std::task::{Context, Waker};

    use agentconnect_core::clock::FakeClock;

    use super::*;
    use crate::node::test_support::node_on_keys;
    use crate::platform::{ManualTimer, MemoryKeyStore, SqlValue};
    use crate::pyjson;

    /// A change of the human's that waits is told after ten minutes, once,
    /// with no relay in reach. The runtime's own changes, one that landed,
    /// and those of a group that is out of sync aren't.
    #[tokio::test(flavor = "current_thread")]
    async fn a_change_that_waits_ten_minutes_is_told_once() {
        let clock = Arc::new(FakeClock::new(Duration::from_hours(482_136)));
        let timer = Arc::new(ManualTimer::new(Arc::clone(&clock)));
        let (_dir, node, group) = node_on_keys(
            clock,
            Arc::clone(&timer),
            Arc::new(MemoryKeyStore::default()),
        );
        let start = node.now_secs();
        let queue = |payload: &str, at: i64| {
            let payload = pyjson::loads(payload.as_bytes(), 8).unwrap();
            node.stored(|tx| outbox::enqueue(tx, "commit", Some(&group), &payload, at))
                .unwrap();
            node.wake_outbox();
        };
        let told = || {
            node.stored(|tx| {
                tx.query(
                    "SELECT data FROM events WHERE type = 'change_waiting' ORDER BY seq",
                    &[],
                )
            })
            .unwrap()
        };
        let data = |kind: &str, at: i64| {
            [SqlValue::Text(format!(
                r#"{{"intent": "{kind}", "since": {at}, "messages_waiting": 0}}"#
            ))]
        };
        let mut watch = pin!(node.change_watch());
        let mut run = || {
            let mut cx = Context::from_waker(Waker::noop());
            assert!(watch.as_mut().poll(&mut cx).is_pending());
        };
        run();
        for quiet in [
            r"{}",
            r#"{"intent": {"type": "update"}}"#,
            r#"{"intent": {"type": "succession"}}"#,
            r#"{"intent": {"type": "remove"}, "undoes_join": true}"#,
            r#"{"intent": {"type": "add"}, "confirmed": true}"#,
        ] {
            queue(quiet, start);
        }
        queue(r#"{"intent": {"type": "remove"}}"#, start);
        queue(r#"{"intent": {"type": "policy"}}"#, start + 100);
        run();
        timer.advance(Duration::from_secs(539));
        // A pass that fails is made again a minute later.
        let rename = |sql: &str| node.stored(|tx| tx.execute(sql, &[])).unwrap();
        rename("ALTER TABLE outbox RENAME TO out_of_reach");
        node.wake_outbox();
        run();
        rename("ALTER TABLE out_of_reach RENAME TO outbox");
        timer.advance(Duration::from_secs(60));
        run();
        assert_eq!(told(), [[]; 0] as [[SqlValue; 0]; 0]);
        timer.advance(Duration::from_secs(1));
        run();
        assert_eq!(told(), [data("remove", start)]);
        timer.advance(Duration::from_secs(100));
        run();
        node.wake_outbox();
        run();
        let both = [data("remove", start), data("policy", start + 100)];
        assert_eq!(told(), both);

        node.stored(|tx| tx.execute("UPDATE groups SET out_of_sync = 1", &[]))
            .unwrap();
        queue(r#"{"intent": {"type": "role"}}"#, start);
        run();
        assert_eq!(told(), both);
    }

    /// Messages wait for a commit the relay gives no final answer to: the
    /// human hears it once, also if the runtime made the commit by itself,
    /// and also after hearing of the change alone. A commit never built holds
    /// nothing up, nor does one that was refused.
    #[tokio::test(flavor = "current_thread")]
    async fn messages_that_wait_for_a_commit_are_told_once() {
        let clock = Arc::new(FakeClock::new(Duration::from_hours(482_136)));
        let timer = Arc::new(ManualTimer::new(Arc::clone(&clock)));
        let keys = Arc::new(MemoryKeyStore::default());
        let (_dir, node, group) = node_on_keys(clock, timer, keys);
        let old = node.now_secs() - WAITING_SECS;
        let queue = |kind: &str, payload: &str| {
            let payload = pyjson::loads(payload.as_bytes(), 8).unwrap();
            node.stored(|tx| outbox::enqueue(tx, kind, Some(&group), &payload, old))
                .unwrap()
        };
        let run = || -> Vec<String> {
            let sql = "SELECT json_extract(data, '$.intent') || ' ' || \
                       json_extract(data, '$.messages_waiting') FROM events \
                       WHERE type = 'change_waiting' ORDER BY seq";
            node.tell_waiting_changes().unwrap();
            let rows = node.stored(|tx| tx.query(sql, &[])).unwrap();
            rows.into_iter()
                .map(|r| match &r[0] {
                    SqlValue::Text(s) => s.clone(),
                    other => panic!("{other:?}"),
                })
                .collect()
        };
        node.stored(|tx| tx.execute("DELETE FROM outbox", &[]))
            .unwrap();
        let update = queue("commit", r#"{"intent": {"type": "update"}, "env": {}}"#);
        let remove = queue("commit", r#"{"intent": {"type": "remove"}}"#);
        queue("app", r#"{"inner": {"kind": "a2a.message"}, "env": {}}"#);
        queue("app", r#"{"inner": {"kind": "control.sas_commit"}}"#);
        assert_eq!(run(), ["remove 0"]);
        queue("app", r#"{"inner": {"kind": "a2a.message"}}"#);
        queue("app", r#"{"inner": {"kind": "control.pause"}}"#);
        assert_eq!(run(), ["remove 0", "update 2"]);
        queue("app", r#"{"inner": {"kind": "a2a.message"}}"#);
        assert_eq!(run(), ["remove 0", "update 2"]);

        node.stored(|tx| {
            let sent = pyjson::loads(br#"{"intent": {"type": "remove"}, "env": {}}"#, 8).unwrap();
            outbox::update(tx, update, None, Some("failed"))?;
            outbox::update(tx, remove, Some(&sent), None)
        })
        .unwrap();
        assert_eq!(run(), ["remove 0", "update 2", "remove 3"]);
        assert_eq!(run().len(), 3);
    }
}
