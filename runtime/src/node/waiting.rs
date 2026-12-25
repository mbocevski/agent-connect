//! The watch over changes that wait: a change the human made has neither
//! landed nor failed after [`WAITING_SECS`], because the relay can't be
//! reached, doesn't answer or only says "not now". The human hears of it once
//! (`change_waiting`); the change goes on.

use std::time::{Duration, UNIX_EPOCH};

use super::Node;
use super::commits::OWN_INTENTS;
use crate::inbound::Failure;
use crate::platform::{Timer, Transport};
use crate::pyjson::Json;
use crate::store::{groups, outbox};
use crate::worker::UNDOES_JOIN;

/// How long a change waits before the human hears of it.
const WAITING_SECS: i64 = 600;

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
    /// have (unix seconds). The event's id comes from its row, so it is
    /// recorded once however often this runs.
    fn tell_waiting_changes(&self) -> Result<Option<i64>, Failure> {
        let now = self.now_secs();
        let mut next: Option<i64> = None;
        for (seq, group_id, kind, since) in self.waiting_changes()? {
            let due = since.saturating_add(WAITING_SECS);
            if due > now {
                next = Some(next.map_or(due, |n| n.min(due)));
                continue;
            }
            let data = Json::Object(vec![
                ("intent".into(), Json::String(kind)),
                ("since".into(), Json::Number(since.into())),
            ]);
            let cause = format!("outbox/{seq}");
            self.transact(None, |t| {
                t.emit(Some(&group_id), "change_waiting", Some(&cause), &data)
            })?;
        }
        Ok(next)
    }

    /// The queued changes that aren't the runtime's own, in groups this
    /// instance is in and in sync with: row, group, kind and time queued.
    fn waiting_changes(&self) -> Result<Vec<(i64, String, String, i64)>, Failure> {
        self.tx(|tx| {
            let mut found = Vec::new();
            for (row, since) in outbox::queued_changes(tx)? {
                let Some(group_id) = row.group_id else {
                    continue;
                };
                let kind = match row.payload.get("intent").and_then(|i| i.get("type")) {
                    Some(Json::String(k)) if !OWN_INTENTS.contains(&k.as_str()) => k.clone(),
                    _ => continue,
                };
                let landed = row.payload.get("confirmed").is_some();
                if landed || kind == "succession" || row.payload.get(UNDOES_JOIN).is_some() {
                    continue;
                }
                if groups::get(tx, &group_id)?
                    .is_some_and(|g| g.status == "active" && !g.out_of_sync)
                {
                    found.push((row.seq, group_id, kind, since));
                }
            }
            Ok(found)
        })
    }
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
                r#"{{"intent": "{kind}", "since": {at}}}"#
            ))]
        };
        let mut watch = pin!(node.change_watch());
        let mut run = || {
            let mut cx = Context::from_waker(Waker::noop());
            assert!(watch.as_mut().poll(&mut cx).is_pending());
        };
        run();
        for quiet in [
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
        timer.advance(Duration::from_secs(599));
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
}
