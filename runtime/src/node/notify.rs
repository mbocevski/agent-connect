//! The events worker on the node (`Engine._events`): recorded events handed
//! to the host's adapters, one worker per group and adapter, by
//! [`runner::Events`](crate::runner::Events) over [`notify`](crate::notify)'s
//! rules. This is the node's side: [`Notifying`] over its store and the
//! host's [`Adapters`]; [`Node::start_adapters`] starts it.

use std::sync::{Arc, Weak};
use std::time::Duration;

use super::adapters::{Adapters, Handler, store_failure, view};
use super::inbound::stopped;
use super::{ClockRef, Node};
use crate::inbound::{BoxFuture, Failure};
use crate::notify::{Marks, Notifying, Row};
use crate::platform::{StorageError, Timer, Transport, Tx};
use crate::pyjson::Json;
use crate::store::events;

/// How many of a group's events a worker reads at a time (`unnotified_for`'s
/// `limit`).
const PAGE: i64 = 100;

/// The events worker's host over the node.
pub(super) struct Host<T: Transport, M: Timer> {
    node: Weak<Node<T, M>>,
    adapters: Arc<Adapters<M>>,
}

impl<T: Transport + 'static, M: Timer + 'static> Host<T, M> {
    pub(super) fn new(node: Weak<Node<T, M>>, adapters: Arc<Adapters<M>>) -> Self {
        Self { node, adapters }
    }

    fn node(&self) -> Result<Arc<Node<T, M>>, Failure> {
        self.node.upgrade().ok_or_else(stopped)
    }

    fn tx<R>(&self, f: impl FnOnce(&mut dyn Tx) -> Result<R, StorageError>) -> Result<R, Failure> {
        self.node()?.tx(f)
    }
}

/// [`Marks`] over one transaction.
struct InTx<'t> {
    tx: std::cell::RefCell<&'t mut dyn Tx>,
}

impl Marks for InTx<'_> {
    fn mark_event(&self, event_id: &str, adapter: &str) -> Result<(), Failure> {
        events::mark(&mut **self.tx.borrow_mut(), event_id, adapter).map_err(|e| store_failure(&e))
    }
    fn event_marked(&self, event_id: &str, adapter: &str) -> Result<bool, Failure> {
        events::marked(&**self.tx.borrow(), event_id, adapter).map_err(|e| store_failure(&e))
    }
    fn mark_notified(&self, event_id: &str) -> Result<(), Failure> {
        events::mark_notified(&mut **self.tx.borrow_mut(), event_id).map_err(|e| store_failure(&e))
    }
}

impl<T: Transport + 'static, M: Timer + 'static> Marks for Host<T, M> {
    fn mark_event(&self, event_id: &str, adapter: &str) -> Result<(), Failure> {
        self.tx(|tx| events::mark(tx, event_id, adapter))
    }
    fn event_marked(&self, event_id: &str, adapter: &str) -> Result<bool, Failure> {
        self.tx(|tx| events::marked(tx, event_id, adapter))
    }
    fn mark_notified(&self, event_id: &str) -> Result<(), Failure> {
        self.tx(|tx| events::mark_notified(tx, event_id))
    }
}

impl<T: Transport + 'static, M: Timer + 'static> Notifying for Host<T, M> {
    type Clock = ClockRef;
    type Timer = Arc<M>;

    fn unnotified_groups(&self) -> Result<Vec<Option<String>>, Failure> {
        self.tx(|tx| events::unnotified_groups(tx))
    }

    fn adapter_names(&self, group_id: Option<&str>) -> Result<Vec<String>, Failure> {
        self.tx(|tx| self.adapters.adapter_names(tx, group_id))
    }

    fn unavailable(&self, group_id: Option<&str>) -> Result<Option<Vec<String>>, Failure> {
        self.tx(|tx| self.adapters.unavailable(tx, group_id))
    }

    fn settle_events(&self, group_id: Option<&str>, names: &[String]) -> Result<i64, Failure> {
        let names: Vec<&str> = names.iter().map(String::as_str).collect();
        self.tx(|tx| events::settle(tx, group_id, &names))
    }

    fn unnotified_for(&self, group_id: Option<&str>, adapter: &str) -> Result<Vec<Row>, Failure> {
        // An adapter reads only what its kind could see when each event was
        // recorded; the rest is passed for it, and settles with the group's
        // others, in the same transaction.
        let restricted = self.adapters.get(adapter).map(|e| e.restricted);
        let found = self.tx(|tx| {
            if let Some(restricted) = restricted
                && events::pass_unseen(tx, group_id, adapter, restricted)? != 0
            {
                let names = self.adapters.adapter_names(tx, group_id)?;
                let names: Vec<&str> = names.iter().map(String::as_str).collect();
                events::settle(tx, group_id, &names)?;
            }
            events::unnotified_for(tx, group_id, adapter, PAGE)
        })?;
        // A row with no id (an older schema's) can't be marked accepted, so
        // it isn't handed over.
        Ok(found
            .into_iter()
            .filter_map(|e| {
                Some(Row {
                    event_id: e.event_id?,
                    kind: e.kind,
                    group_id: e.group_id,
                    data: e.data,
                })
            })
            .collect())
    }

    /// Read as a group's event is about to be handed over: its failpoint
    /// before that is here.
    fn view(&self, group_id: &str) -> Result<Option<Json>, Failure> {
        self.node()?.failpoint("event", "after_record")?;
        self.tx(|tx| view(tx, group_id))
    }

    fn handlers(&self, adapter: &str) -> Option<&Handler<M>> {
        self.adapters.get(adapter).map(|e| e.handlers.as_ref())
    }

    /// An event the adapter took is marked in it: the failpoint between the
    /// two is here.
    fn transaction(
        &self,
        body: &mut dyn FnMut(&dyn Marks) -> Result<(), Failure>,
    ) -> Result<(), Failure> {
        self.node()?.failpoint("event", "after_notify")?;
        let mut failed = None;
        let out = self.tx(|tx| {
            let marks = InTx {
                tx: std::cell::RefCell::new(tx),
            };
            body(&marks).map_err(|f| {
                let reason = f.reason.clone();
                failed = Some(f);
                StorageError::Backend(reason)
            })
        });
        match (out, failed) {
            (_, Some(f)) | (Err(f), None) => Err(f),
            (Ok(()), None) => Ok(()),
        }
    }

    fn pulse(&self) {
        if let Some(node) = self.node.upgrade() {
            node.pulse_events();
        }
    }

    fn sleep(&self, delay: Duration) -> BoxFuture<'_, ()> {
        match self.node.upgrade() {
            Some(node) => {
                let timer = Arc::clone(&node.timer);
                let at = node.clock.now() + delay;
                Box::pin(async move { timer.sleep_until(at).await })
            }
            None => Box::pin(async {}),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use agentconnect_core::clock::FakeClock;

    use std::sync::Mutex;

    use super::*;
    use crate::delivery::{Adapter, Settings};
    use crate::delivery::{Handover, Outcome, View};
    use crate::emit::{self, Causes, Event, HUMAN_EVENTS};
    use crate::log::Record;
    use crate::node::lock;
    use crate::node::test_support::{node_on, open_at};
    use crate::platform::Spawn;
    use crate::platform::{ManualTimer, NativeTransport, SqlValue, TokioSpawn};

    type Native = Node<NativeTransport, ManualTimer>;

    #[derive(Clone, Copy, PartialEq)]
    enum Mode {
        Ack,
        /// Never answers: it stops only when cancelled.
        Never,
        /// Raises every time.
        Raise,
    }

    /// An adapter that records the events handed to it.
    struct Recorder {
        name: &'static str,
        mode: Mode,
        seen: Mutex<Vec<String>>,
        calls: AtomicUsize,
        /// How many times its forget ran.
        forgot: Arc<AtomicUsize>,
    }

    impl Recorder {
        fn new(name: &'static str, mode: Mode) -> Arc<Self> {
            Arc::new(Self {
                name,
                mode,
                seen: Mutex::new(Vec::new()),
                calls: AtomicUsize::new(0),
                forgot: Arc::default(),
            })
        }

        fn seen(&self) -> Vec<String> {
            lock(&self.seen).clone()
        }
    }

    impl Adapter for Recorder {
        fn name(&self) -> &str {
            self.name
        }
        fn deliver(&self, _: &View, _: &Json) -> Handover {
            unreachable!("the events worker delivers no messages")
        }
        fn on_event(&self, _: Option<&View>, event: &Event) -> Handover {
            self.calls.fetch_add(1, Ordering::SeqCst);
            let outcome = match self.mode {
                Mode::Ack => {
                    lock(&self.seen).push(event.event_id.clone());
                    Some(Outcome::Ack)
                }
                Mode::Raise => Some(Outcome::Retry),
                Mode::Never => None,
            };
            Handover {
                outcome: match outcome {
                    Some(o) => Box::pin(async move { o }),
                    None => Box::pin(std::future::pending()),
                },
                stopped: Box::pin(async {}),
            }
        }
        /// Keeps nothing after its ack: nothing to give back.
        fn withdraw(
            &self,
            _: &str,
            _: &str,
            _: Option<&std::collections::BTreeSet<String>>,
        ) -> Result<crate::delivery::Withdrawal, crate::delivery::WithdrawRefused> {
            // Nothing to give back; its forget counts that it ran.
            let forgot = Arc::clone(&self.forgot);
            Ok(crate::delivery::Withdrawal {
                gone: Vec::new(),
                forget: Some(Box::new(move || {
                    forgot.fetch_add(1, Ordering::SeqCst);
                })),
            })
        }

        fn idle(&self) -> crate::delivery::BoxFuture<()> {
            Box::pin(async {})
        }
    }

    const SETTINGS: Settings = Settings {
        timeout: Duration::from_secs(10),
        retry_base: Duration::from_secs(1),
        retry_cap: Duration::from_secs(4),
        cancel_grace: Duration::from_secs(5),
    };

    async fn settle() {
        for _ in 0..200 {
            tokio::task::yield_now().await;
        }
    }

    fn started(
        adapters: &[&Arc<Recorder>],
        config: &[&str],
    ) -> (tempfile::TempDir, Arc<Native>, String, Arc<ManualTimer>) {
        let clock = Arc::new(FakeClock::default());
        let timer = Arc::new(ManualTimer::new(Arc::clone(&clock)));
        let (dir, node, group) = node_on(clock, Arc::clone(&timer));
        let node = Arc::new(node);
        start(&node, adapters, config);
        (dir, node, group, timer)
    }

    fn start(node: &Arc<Native>, adapters: &[&Arc<Recorder>], config: &[&str]) {
        let spawn: Arc<dyn Spawn> = Arc::new(TokioSpawn::new(tokio::runtime::Handle::current()));
        let list = adapters
            .iter()
            .map(|a| Arc::clone(a) as Arc<dyn Adapter>)
            .collect();
        node.start_adapters(
            list,
            SETTINGS,
            config.iter().map(|s| (*s).to_owned()).collect(),
            &spawn,
        )
        .unwrap();
    }

    fn emit(node: &Native, group: &str, kind: &str, n: i64) {
        let data = Json::Object(vec![("n".into(), Json::Number(n.into()))]);
        node.emit_event(Some(group), kind, Some(&format!("cause-{n}")), &data)
            .unwrap();
    }

    fn unnotified(node: &Native) -> i64 {
        match node
            .tx(|tx| tx.query("SELECT COUNT(*) FROM events WHERE notified = 0", &[]))
            .unwrap()[0][0]
        {
            SqlValue::Integer(n) => n,
            _ => unreachable!(),
        }
    }

    /// Recorded events reach each adapter of the group, in order, and are
    /// notified once every adapter has them.
    #[tokio::test(flavor = "current_thread")]
    async fn recorded_events_reach_each_adapter_in_order() {
        let (a, b) = (Recorder::new("a", Mode::Ack), Recorder::new("b", Mode::Ack));
        let (_dir, node, group, _timer) = started(&[&a, &b], &["a", "b"]);
        for n in 0..3 {
            emit(&node, &group, "member_spoke", n);
        }
        settle().await;
        assert_eq!(a.seen().len(), 3);
        assert_eq!(a.seen(), b.seen(), "the same events, in the same order");
        assert_eq!(unnotified(&node), 0, "every adapter has them");
    }

    /// After a restart while only one of two adapters has heard of the
    /// events, the other one hears of them, and the first not again. A
    /// human-only event recorded before it reaches neither.
    #[tokio::test(flavor = "current_thread")]
    async fn a_restart_tells_only_the_adapter_that_hasnt_heard() {
        let (heard, busy) = (
            Recorder::new("a", Mode::Ack),
            Recorder::new("b", Mode::Never),
        );
        let (dir, node, group, _timer) = started(&[&heard, &busy], &["a", "b"]);
        emit(&node, &group, "member_spoke", 0);
        settle().await;
        assert_eq!(heard.seen().len(), 1);
        emit(&node, &group, "adapter_available", 1);
        node.stop_within(Some(Duration::ZERO)).await;
        drop(node);

        let clock = Arc::new(FakeClock::default());
        let timer = Arc::new(ManualTimer::new(Arc::clone(&clock)));
        let node = Arc::new(open_at(dir.path(), clock, timer).unwrap());
        let (a, b) = (Recorder::new("a", Mode::Ack), Recorder::new("b", Mode::Ack));
        start(&node, &[&a, &b], &["a", "b"]);
        settle().await;
        assert_eq!(a.seen(), [""; 0], "it has heard already");
        assert_eq!(b.seen(), heard.seen());
        assert_eq!(unnotified(&node), 0);
    }

    /// A human-only event is never handed over, and is notified at once.
    #[tokio::test(flavor = "current_thread")]
    async fn a_human_only_event_is_never_handed_over() {
        let a = Recorder::new("a", Mode::Ack);
        let (_dir, node, group, _timer) = started(&[&a], &["a"]);
        settle().await;
        let calls = a.calls.load(Ordering::SeqCst);
        emit(&node, &group, "adapter_available", 0);
        settle().await;
        assert_eq!(a.calls.load(Ordering::SeqCst), calls);
        assert_eq!(unnotified(&node), 0);
    }

    /// Record an event in a transaction of the node's, and nothing after it:
    /// what a crash right after the commit leaves. `keep` false rolls it
    /// back, as a crash inside the transaction does. Its id.
    fn record_only(node: &Native, group: &str, kind: &str, keep: bool) -> String {
        let mut id = None;
        let _ = node.tx(|tx| {
            let host = emit::InTx {
                tx: std::cell::RefCell::new(tx),
                engine: node,
                now: 1,
            };
            let event = emit::record(
                &host,
                Some(group),
                kind,
                Some("the message"),
                &Json::Object(Vec::new()),
                &mut Causes::default(),
                &agentconnect_core::rng::Rng::for_test("record-only"),
            )
            .unwrap();
            id = event.map(|e| e.event_id);
            if keep {
                Ok(())
            } else {
                Err(StorageError::Backend("cut off".into()))
            }
        });
        id.expect("a new event")
    }

    /// SPEC §10.2: the human's events reach no adapter, wherever a crash cut
    /// off the step that raised them. The node that opens next hands its
    /// adapters what the agent may see, also when the journal's replay raises
    /// the same events again.
    #[tokio::test(flavor = "current_thread")]
    async fn no_human_event_reaches_an_adapter_after_a_crash() {
        for committed in [false, true] {
            let clock = Arc::new(FakeClock::default());
            let timer = Arc::new(ManualTimer::new(Arc::clone(&clock)));
            let (dir, node, group) = node_on(Arc::clone(&clock), Arc::clone(&timer));
            let waiting = unnotified(&node);
            let humans: Vec<String> = HUMAN_EVENTS
                .iter()
                .map(|kind| record_only(&node, &group, kind, committed))
                .collect();
            assert_eq!(unnotified(&node), waiting, "none waits for an adapter");
            let agents = record_only(&node, &group, "member_spoke", committed);
            assert_eq!(unnotified(&node), waiting + i64::from(committed));
            drop(node);

            let node = Arc::new(open_at(dir.path(), clock, timer).unwrap());
            let (a, b) = (Recorder::new("a", Mode::Ack), Recorder::new("b", Mode::Ack));
            let spawn: Arc<dyn Spawn> =
                Arc::new(TokioSpawn::new(tokio::runtime::Handle::current()));
            node.start_adapters(
                vec![Arc::clone(&a) as _, Arc::clone(&b) as _],
                SETTINGS,
                vec!["a".into(), "b".into()],
                &spawn,
            )
            .unwrap();
            settle().await;
            for kind in HUMAN_EVENTS.iter().chain(&["member_spoke"]) {
                let data = Json::Object(Vec::new());
                node.emit_event(Some(&group), kind, Some("the message"), &data)
                    .unwrap();
            }
            settle().await;
            for adapter in [&a, &b] {
                let seen = adapter.seen();
                let told = seen.iter().filter(|id| **id == agents).count();
                assert_eq!(told, 1, "committed: {committed}");
                assert!(!seen.iter().any(|id| humans.contains(id)));
            }
            assert_eq!(unnotified(&node), 0);
        }
    }

    /// An adapter that never answers holds up only its own worker: the one
    /// beside it gets every event, and the stuck hand-over ends at the
    /// handlers' timeout and is tried again after the backoff.
    #[tokio::test(flavor = "current_thread")]
    async fn a_stuck_adapter_holds_up_only_itself() {
        let (ok, stuck) = (
            Recorder::new("ok", Mode::Ack),
            Recorder::new("stuck", Mode::Never),
        );
        let (_dir, node, group, timer) = started(&[&ok, &stuck], &["ok", "stuck"]);
        settle().await;
        for n in 0..3 {
            emit(&node, &group, "member_spoke", n);
        }
        settle().await;
        assert_eq!(ok.seen().len(), 3, "the healthy adapter has every event");
        let first = stuck.calls.load(Ordering::SeqCst);
        assert!(first >= 1, "the stuck adapter was handed its first event");
        timer.advance(SETTINGS.timeout);
        settle().await;
        timer.advance(SETTINGS.retry_cap);
        settle().await;
        assert!(
            stuck.calls.load(Ordering::SeqCst) > first,
            "tried again after the timeout"
        );
        assert!(
            unnotified(&node) > 0,
            "the stuck adapter's events wait for it"
        );
    }

    /// An adapter that raises is tried again, and logged by its name and the
    /// event's type only: nothing it raised reaches the log.
    #[tokio::test(flavor = "current_thread")]
    async fn a_raising_adapter_is_logged_by_name_only() {
        let records = crate::node::test_support::log_records();
        let bad = Recorder::new("bad", Mode::Raise);
        let (_dir, node, group, timer) = started(&[&bad], &["bad"]);
        emit(&node, &group, "member_spoke", 0);
        settle().await;
        timer.advance(SETTINGS.retry_cap);
        settle().await;
        assert!(bad.calls.load(Ordering::SeqCst) >= 2, "tried again");
        let failed: Vec<Record> = lock(records)
            .iter()
            .filter(|r| r.event == "adapter_event_failed")
            .filter(|r| r.fields.iter().any(|(k, v)| k == "adapter" && v == "bad"))
            .cloned()
            .collect();
        assert_ne!(failed.len(), 0, "the failure is logged");
        for r in failed {
            let names: Vec<&str> = r.fields.iter().map(|(k, _)| k.as_str()).collect();
            assert_eq!(names, ["type", "adapter"], "{r:?}");
        }
    }

    /// A group whose listed adapters all are missing is held: its events
    /// wait, and go out once it lists one that runs.
    #[tokio::test(flavor = "current_thread")]
    async fn a_held_groups_events_wait_for_its_adapters() {
        let a = Recorder::new("a", Mode::Ack);
        let (_dir, node, group, _timer) = started(&[&a], &["gone"]);
        settle().await;
        let before = a.seen().len();
        emit(&node, &group, "member_spoke", 0);
        settle().await;
        assert_eq!(a.seen().len(), before, "held: nothing handed over");
        node.tx(|tx| {
            tx.execute(
                "UPDATE groups SET adapters = '[\"a\"]' WHERE group_id = ?",
                &[SqlValue::Text(group.clone())],
            )
            .map(drop)
        })
        .unwrap();
        emit(&node, &group, "member_spoke", 1);
        settle().await;
        assert!(
            a.seen().len() >= before + 2,
            "both go out once it lists `a`"
        );
    }

    /// The node's stop closes the events worker: a hand-over under way gets
    /// the grace, then is cancelled, and the stop returns.
    #[tokio::test(flavor = "current_thread")]
    async fn the_nodes_stop_closes_the_events_worker() {
        let stuck = Recorder::new("stuck", Mode::Never);
        let (_dir, node, group, timer) = started(&[&stuck], &["stuck"]);
        emit(&node, &group, "member_spoke", 0);
        settle().await;
        let stopping = tokio::spawn({
            let node = Arc::clone(&node);
            async move { node.close_adapters(None).await }
        });
        settle().await;
        timer.advance(SETTINGS.timeout);
        settle().await;
        timer.advance(SETTINGS.cancel_grace);
        settle().await;
        assert!(stopping.await.unwrap(), "every handler stopped");
    }

    fn host(node: &Arc<Native>, config: &[&str]) -> Host<NativeTransport, ManualTimer> {
        Host::new(Arc::downgrade(node), Adapters::with_config(config))
    }

    /// The host's own reads and writes over the node: an event's marks, a
    /// transaction whose body fails (its failure as the body gave it, and
    /// nothing kept), a store failure inside one, the view of a group gone
    /// and of each floor a policy may hold, and the list of an event with no
    /// group (the config's).
    #[tokio::test(flavor = "current_thread")]
    async fn the_host_reads_and_writes_through_the_node() {
        let (_dir, node, group, _timer) = started(&[], &[]);
        let h = host(&node, &["x", "y"]);
        emit(&node, &group, "member_spoke", 0);
        let id = match &node
            .tx(|tx| tx.query("SELECT event_id FROM events", &[]))
            .unwrap()[0][0]
        {
            SqlValue::Text(id) => id.clone(),
            other => panic!("{other:?}"),
        };
        assert!(!h.event_marked(&id, "x").unwrap());
        h.mark_event(&id, "x").unwrap();
        assert!(h.event_marked(&id, "x").unwrap());
        h.mark_notified(&id).unwrap();
        assert_eq!(unnotified(&node), 0);

        let failed = h.transaction(&mut |m| {
            m.mark_event(&id, "y")?;
            Err(Failure::of_storage(&StorageError::Backend("body".into())))
        });
        assert_eq!(
            failed.unwrap_err().reason,
            Failure::of_storage(&StorageError::Backend("body".into())).reason
        );
        assert!(!h.event_marked(&id, "y").unwrap(), "rolled back");
        let kept = h.transaction(&mut |m| {
            assert!(!m.event_marked(&id, "y")?);
            m.mark_notified(&id)
        });
        assert!(kept.is_ok());

        assert_eq!(h.adapter_names(None).unwrap(), Vec::<String>::new());
        assert_eq!(
            h.unavailable(None).unwrap(),
            Some(vec!["x".into(), "y".into()])
        );
        assert_eq!(h.view("AAAAAAAAAAAAAAAAAAAAAA").unwrap(), None);
        let floor = |policy: &str| {
            node.tx(|tx| {
                tx.execute(
                    "UPDATE groups SET policy = ? WHERE group_id = ?",
                    &[SqlValue::Text(policy.into()), SqlValue::Text(group.clone())],
                )
                .map(drop)
            })
            .unwrap();
            h.view(&group).unwrap().unwrap().get("floor").cloned()
        };
        assert_eq!(floor("{}"), Some(Json::String("free".into())));
        assert_eq!(
            floor(r#"{"floor": "moderated"}"#),
            Some(Json::String("moderated".into()))
        );
        assert_eq!(floor(r#"{"floor": 3}"#), Some(Json::String("3".into())));
    }

    /// A store failure inside the host's transaction is the store's, and a
    /// host whose node is gone answers that it stopped, pulses nothing and
    /// sleeps through at once.
    #[tokio::test(flavor = "current_thread")]
    async fn a_failing_store_and_a_gone_node_answer_as_such() {
        let (_dir, node, _group, _timer) = started(&[], &[]);
        node.tx(|tx| {
            tx.execute("DROP TABLE event_acks", &[])?;
            tx.execute("DROP TABLE events", &[]).map(drop)
        })
        .unwrap();
        let h = host(&node, &[]);
        for step in 0..3 {
            let failed = h.transaction(&mut |m| match step {
                0 => m.mark_event("e", "x"),
                1 => m.event_marked("e", "x").map(drop),
                _ => m.mark_notified("e"),
            });
            assert!(failed.is_err(), "step {step}");
        }
        let gone = Host::<NativeTransport, ManualTimer>::new(
            std::sync::Weak::new(),
            Adapters::with_config(&[]),
        );
        assert_eq!(gone.unnotified_groups().unwrap_err().reason, "stopped");
        assert_eq!(
            gone.transaction(&mut |_| Ok(())).unwrap_err().reason,
            "stopped"
        );
        gone.pulse();
        gone.sleep(Duration::from_secs(60)).await;
    }

    /// A second start does nothing: one events worker runs.
    #[tokio::test(flavor = "current_thread")]
    async fn a_second_start_does_nothing() {
        let a = Recorder::new("a", Mode::Ack);
        let (_dir, node, group, _timer) = started(&[&a], &["a"]);
        let spawn: Arc<dyn Spawn> = Arc::new(TokioSpawn::new(tokio::runtime::Handle::current()));
        let b = Recorder::new("b", Mode::Ack);
        node.start_adapters(
            vec![b.clone() as Arc<dyn Adapter>],
            SETTINGS,
            vec!["b".into()],
            &spawn,
        )
        .unwrap();
        emit(&node, &group, "member_spoke", 0);
        settle().await;
        assert_eq!(a.seen().len(), 1);
        assert_eq!(b.calls.load(Ordering::SeqCst), 0, "never started");
    }

    /// A restricted tier's endpoint, wrapping a recorder.
    struct Restricted(Arc<Recorder>);

    impl Adapter for Restricted {
        fn name(&self) -> &str {
            self.0.name()
        }
        fn restricted(&self) -> bool {
            true
        }
        fn deliver(&self, view: &View, delivery: &Json) -> Handover {
            self.0.deliver(view, delivery)
        }
        fn on_event(&self, view: Option<&View>, event: &Event) -> Handover {
            self.0.on_event(view, event)
        }
        /// Keeps nothing after its ack: nothing to give back.
        fn withdraw(
            &self,
            _: &str,
            _: &str,
            _: Option<&std::collections::BTreeSet<String>>,
        ) -> Result<crate::delivery::Withdrawal, crate::delivery::WithdrawRefused> {
            Ok(crate::delivery::Withdrawal::none())
        }

        fn idle(&self) -> crate::delivery::BoxFuture<()> {
            self.0.idle()
        }
    }

    /// A connection's end asks every registered adapter what it kept, and
    /// each one's forget runs once the step commits, never if it rolls back.
    #[tokio::test(flavor = "current_thread")]
    async fn each_adapters_forget_runs_only_once_the_step_commits() {
        let (a, b) = (Recorder::new("a", Mode::Ack), Recorder::new("b", Mode::Ack));
        let (_dir, node, group, _timer) = started(&[&a, &b], &["a", "b"]);
        let forgot = || {
            (
                a.forgot.load(Ordering::SeqCst),
                b.forgot.load(Ordering::SeqCst),
            )
        };
        let rolled = node.transact(None, |t| {
            node.withdraw(*t.lend(), &group, "ac:v0:p", None).unwrap();
            Err::<(), _>(crate::node::inbound::not_ported("roll back"))
        });
        assert!(rolled.is_err());
        assert_eq!(forgot(), (0, 0), "a rolled-back step forgets nothing");
        node.transact(None, |t| {
            assert_eq!(
                node.withdraw(*t.lend(), &group, "ac:v0:p", None).unwrap(),
                Vec::new()
            );
            Ok(())
        })
        .unwrap();
        assert_eq!(forgot(), (1, 1), "each forgets once, after the commit");
        node.stop().await;
    }

    /// The events worker's test adapters keep nothing after their ack, as
    /// the withdraw contract checks: nothing of a sender's is held back or
    /// given, committed or not.
    #[test]
    fn the_test_adapters_keep_nothing() {
        use crate::delivery::conformance::{Takeable, check_withdraw};
        let nothing: Takeable = Arc::new(Vec::new);
        for commit in [true, false] {
            let plain = Recorder::new("hook", Mode::Ack);
            check_withdraw(&*plain, &nothing, "g", "ac:v0:p", None, &[], commit);
            let tier = Restricted(Recorder::new("tier", Mode::Ack));
            check_withdraw(&tier, &nothing, "g", "ac:v0:p", None, &[], commit);
        }
    }

    /// Two adapters registered under one name are refused before anything
    /// starts, whatever each is: a hand-over finds an adapter by its name, so
    /// a restricted endpoint and a plain adapter sharing "hook" would cross
    /// the tier boundary, a tier group's events reaching the plain one or a
    /// plain group's the endpoint, whichever came first. Both orders are
    /// refused, and so are two plain adapters with one name.
    #[tokio::test(flavor = "current_thread")]
    async fn two_adapters_with_one_name_are_refused() {
        let clock = Arc::new(FakeClock::default());
        let timer = Arc::new(ManualTimer::new(Arc::clone(&clock)));
        let (_dir, node, _group) = node_on(clock, timer);
        let node = Arc::new(node);
        let spawn: Arc<dyn Spawn> = Arc::new(TokioSpawn::new(tokio::runtime::Handle::current()));
        let plain = || Recorder::new("hook", Mode::Ack) as Arc<dyn Adapter>;
        let restricted =
            || Arc::new(Restricted(Recorder::new("hook", Mode::Ack))) as Arc<dyn Adapter>;
        for list in [
            vec![plain(), restricted()],
            vec![restricted(), plain()],
            vec![plain(), plain()],
        ] {
            let refused = node.start_adapters(list, SETTINGS, vec!["hook".into()], &spawn);
            assert_eq!(
                refused,
                Err(super::super::adapters::StartError::Duplicate("hook".into()))
            );
        }
        // Nothing started: a list with distinct names still starts.
        node.start_adapters(
            vec![
                plain(),
                Arc::new(Restricted(Recorder::new("tier", Mode::Ack))),
            ],
            SETTINGS,
            vec!["hook".into()],
            &spawn,
        )
        .unwrap();
    }

    /// The last event recorded: its id.
    fn last_event(node: &Native) -> String {
        match &node
            .tx(|tx| tx.query("SELECT event_id FROM events ORDER BY seq DESC LIMIT 1", &[]))
            .unwrap()[0][0]
        {
            SqlValue::Text(id) => id.clone(),
            other => unreachable!("{other:?}"),
        }
    }

    fn sql(node: &Native, statement: &str, value: &str) {
        node.tx(|tx| {
            tx.execute(statement, &[SqlValue::Text(value.to_owned())])
                .map(drop)
        })
        .unwrap();
    }

    /// What a group's adapters were handed after its row changed: its
    /// events are held (its list names no registered adapter) while one is
    /// recorded, `recorded` sets who could see that one, `now` changes the
    /// group's row, and a second event wakes the worker.
    struct Handed {
        _dir: tempfile::TempDir,
        node: Arc<Native>,
        plain: Arc<Recorder>,
        tier: Arc<Recorder>,
        first: String,
    }

    async fn handed(recorded: &str, now: &str) -> Handed {
        let clock = Arc::new(FakeClock::default());
        let manual = Arc::new(ManualTimer::new(Arc::clone(&clock)));
        let (dir, node, group) = node_on(clock, manual);
        let node = Arc::new(node);
        let spawn: Arc<dyn Spawn> = Arc::new(TokioSpawn::new(tokio::runtime::Handle::current()));
        let (plain, tier) = (
            Recorder::new("hook", Mode::Ack),
            Recorder::new("tier", Mode::Ack),
        );
        node.start_adapters(
            vec![
                Arc::clone(&plain) as Arc<dyn Adapter>,
                Arc::new(Restricted(Arc::clone(&tier))) as Arc<dyn Adapter>,
            ],
            SETTINGS,
            vec!["gone".into()],
            &spawn,
        )
        .unwrap();
        settle().await;
        emit(&node, &group, "member_spoke", 0);
        let first = last_event(&node);
        sql(
            &node,
            &format!("UPDATE events SET {recorded} WHERE event_id = ?"),
            &first,
        );
        sql(&node, now, &group);
        emit(&node, &group, "member_spoke", 1);
        settle().await;
        Handed {
            _dir: dir,
            node,
            plain,
            tier,
            first,
        }
    }

    /// An event recorded for the restricted tier only reaches no plain
    /// adapter, though its group is no tier group by the time it is handed
    /// over; it still settles.
    #[tokio::test(flavor = "current_thread")]
    async fn a_tier_only_event_reaches_no_plain_adapter_after_the_flag_is_cleared() {
        let h = handed(
            "restricted_seq = 1000000 + seq, agent_seq = NULL",
            "UPDATE groups SET tier = 0, adapters = '[\"hook\"]' WHERE group_id = ?",
        )
        .await;
        let seen = h.plain.seen();
        assert!(!seen.contains(&h.first), "the tier's event: {seen:?}");
        assert_eq!(seen.len(), 1, "the agent's next one still arrives");
        assert_eq!(unnotified(&h.node), 0, "both settle");
    }

    /// An event recorded for the agent only reaches no restricted endpoint,
    /// though its group is a tier group by the time it is handed over; it
    /// still settles.
    #[tokio::test(flavor = "current_thread")]
    async fn an_agent_only_event_reaches_no_restricted_endpoint_after_the_group_turns_tier() {
        let h = handed(
            "agent_seq = 1000000 + seq, restricted_seq = NULL",
            "UPDATE groups SET tier = 1, adapters = '[\"tier\"]' WHERE group_id = ?",
        )
        .await;
        let seen = h.tier.seen();
        assert!(!seen.contains(&h.first), "the agent's event: {seen:?}");
        assert_eq!(seen.len(), 1, "the tier's next one still arrives");
        assert_eq!(unnotified(&h.node), 0, "both settle");
    }
}
