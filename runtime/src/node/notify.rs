//! The events worker on the node (`Engine._events`): recorded events handed
//! to the host's adapters, one worker per group and adapter, by
//! [`runner::Events`](crate::runner::Events) over [`notify`](crate::notify)'s
//! rules. This is the node's side: [`Notifying`] over its store, the
//! adapters a group goes to ([`targets`](crate::targets)), the view an
//! adapter is shown, and the runner's start and close.
//!
//! An adapter that fails every time, or never returns, holds up only its
//! own worker: each (group, adapter) has a worker of its own, and a
//! hand-over that hangs ends at the handlers' timeout and is tried again
//! after the backoff. What an adapter raises never reaches this side as
//! text: its hand-over only answers that it should be tried again.

use std::collections::HashSet;
use std::sync::{Arc, Mutex, Weak};
use std::time::Duration;

use super::inbound::stopped;
use super::{ClockRef, Node, lock};
use crate::delivery::{Adapter, Gate, Handlers, Settings};
use crate::inbound::{BoxFuture, Failure};
use crate::notify::{Marks, Notifying, Row};
use crate::platform::{Spawn, StorageError, Timer, Transport, Tx};
use crate::pyjson::Json;
use crate::runner::Events;
use crate::store::{events, groups};
use crate::targets::{self, Registered};

/// How many of a group's events a worker reads at a time (`unnotified_for`'s
/// `limit`).
const PAGE: i64 = 100;

/// The node's handlers' clock and timer.
type Handler<M> = Handlers<ClockRef, Arc<M>>;

/// The events runner while it runs: what the node's stop closes.
pub(super) struct Running<T: Transport, M: Timer> {
    runner: Events<Host<T, M>, ClockRef, Arc<M>>,
    gate: Arc<Gate<ClockRef, Arc<M>>>,
    handlers: Vec<Arc<Handler<M>>>,
    grace: Duration,
}

/// The events worker's host over the node.
pub(super) struct Host<T: Transport, M: Timer> {
    node: Weak<Node<T, M>>,
    /// The adapters, in the order the host registered them.
    handlers: Vec<Arc<Handler<M>>>,
    restricted: Vec<bool>,
    /// The config's adapter list (`daemon.adapters`).
    config: Vec<String>,
    /// Listed adapters already warned about as not registered.
    warned: Mutex<HashSet<String>>,
}

fn store_failure(e: &StorageError) -> Failure {
    Failure::of_storage(e)
}

impl<T: Transport + 'static, M: Timer + 'static> Host<T, M> {
    fn node(&self) -> Result<Arc<Node<T, M>>, Failure> {
        self.node.upgrade().ok_or_else(stopped)
    }

    fn tx<R>(&self, f: impl FnOnce(&mut dyn Tx) -> Result<R, StorageError>) -> Result<R, Failure> {
        self.node()?.tx(f)
    }

    fn registered(&self) -> Vec<Registered<'_>> {
        self.handlers
            .iter()
            .zip(&self.restricted)
            .map(|(h, restricted)| Registered {
                name: h.name(),
                restricted: *restricted,
            })
            .collect()
    }

    /// The group's list as written and whether it is a tier group.
    fn listed(&self, group_id: Option<&str>) -> Result<(Vec<String>, bool), Failure> {
        let group = match group_id {
            Some(g) => self.tx(|tx| groups::get(tx, g))?,
            None => None,
        };
        let pinned = group.as_ref().and_then(|g| g.adapters.as_deref());
        let tier = group.as_ref().is_some_and(|g| g.tier);
        Ok((targets::listed(pinned, &self.config), tier))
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
        let (listed, tier) = self.listed(group_id)?;
        let registered = self.registered();
        for name in targets::unregistered(&registered, &listed, tier) {
            if lock(&self.warned).insert(name.clone()) {
                tracing::warn!(adapter = %name, "adapter_not_registered");
            }
        }
        Ok(targets::adapter_names(&registered, &listed, tier))
    }

    fn unavailable(&self, group_id: Option<&str>) -> Result<Option<Vec<String>>, Failure> {
        let (listed, tier) = self.listed(group_id)?;
        Ok(targets::unavailable(&self.registered(), &listed, tier))
    }

    fn settle_events(&self, group_id: Option<&str>, names: &[String]) -> Result<i64, Failure> {
        let names: Vec<&str> = names.iter().map(String::as_str).collect();
        self.tx(|tx| events::settle(tx, group_id, &names))
    }

    fn unnotified_for(&self, group_id: Option<&str>, adapter: &str) -> Result<Vec<Row>, Failure> {
        let found = self.tx(|tx| events::unnotified_for(tx, group_id, adapter, PAGE))?;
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

    fn view(&self, group_id: &str) -> Result<Option<Json>, Failure> {
        self.tx(|tx| view(tx, group_id))
    }

    fn handlers(&self, adapter: &str) -> Option<&Handler<M>> {
        self.handlers
            .iter()
            .find(|h| h.name() == adapter)
            .map(AsRef::as_ref)
    }

    fn transaction(
        &self,
        body: &mut dyn FnMut(&dyn Marks) -> Result<(), Failure>,
    ) -> Result<(), Failure> {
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

/// What an adapter learns about the group (`GroupView`), if it still
/// exists (`_view`): its id, name, purpose, epoch, floor mode and who holds
/// the floor as this instance sees it.
fn view(tx: &dyn Tx, group_id: &str) -> Result<Option<Json>, StorageError> {
    let Some(g) = groups::get(tx, group_id)? else {
        return Ok(None);
    };
    let floor = match g.policy.get("floor") {
        None => "free".to_owned(),
        Some(serde_json::Value::String(s)) => s.clone(),
        Some(other) => other.to_string(),
    };
    let holder = crate::store::floor::get(tx, group_id)?.and_then(|(holder, _)| holder);
    Ok(Some(Json::Object(vec![
        ("group_id".into(), Json::String(g.group_id)),
        ("name".into(), Json::String(g.name)),
        ("purpose".into(), Json::String(g.purpose)),
        ("epoch".into(), Json::Number(g.epoch.into())),
        ("floor".into(), Json::String(floor)),
        (
            "floor_holder".into(),
            holder.map_or(Json::Null, Json::String),
        ),
    ])))
}

impl<T: Transport + 'static, M: Timer + 'static> Node<T, M> {
    /// Start the events worker (`Engine._events`) for `adapters`, in the
    /// order the host registered them, with the handlers' timeout and
    /// backoff `settings`: the recorded events not every adapter has are
    /// handed over now, and each new one as it is recorded. A second start
    /// does nothing.
    ///
    /// # Errors
    ///
    /// The settings the handlers' backoff refuses.
    pub fn start_events(
        self: &Arc<Self>,
        adapters: Vec<Arc<dyn Adapter>>,
        settings: Settings,
        config_adapters: Vec<String>,
        spawn: &Arc<dyn Spawn>,
    ) -> Result<(), crate::backoff::BackoffError> {
        let gate = Gate::new(
            ClockRef(Arc::clone(&self.clock)),
            Arc::clone(&self.timer),
            settings,
        )?;
        let restricted = adapters.iter().map(|a| a.restricted()).collect();
        let handlers: Vec<Arc<Handler<M>>> = adapters
            .into_iter()
            .map(|a| Handlers::new(a, Arc::clone(&gate)))
            .collect();
        let host = Arc::new(Host {
            node: Arc::downgrade(self),
            handlers: handlers.clone(),
            restricted,
            config: config_adapters,
            warned: Mutex::new(HashSet::new()),
        });
        let rng = super::child(&self.backoff_rng);
        let runner = Events::new(host, Arc::clone(&gate), rng);
        let running = Running {
            runner,
            gate,
            handlers,
            grace: settings.cancel_grace,
        };
        if self.events_running.set(running).is_err() {
            return Ok(());
        }
        let Some(running) = self.events_running.get() else {
            return Ok(());
        };
        running.runner.start(Arc::clone(spawn));
        running.runner.wake();
        let node = Arc::downgrade(self);
        self.spawn_worker(&**spawn, "events_wake", move || {
            let node = node.clone();
            Box::pin(async move {
                let Some(node) = node.upgrade() else {
                    return;
                };
                loop {
                    node.events_woken().await;
                    if let Some(running) = node.events_running.get() {
                        running.runner.wake();
                    }
                }
            })
        });
        Ok(())
    }

    /// Close the events worker, if it runs: the hand-overs under way get
    /// the grace to finish, then are cancelled. Whether every handler
    /// stopped.
    pub(super) async fn close_events(&self) -> bool {
        match self.events_running.get() {
            Some(running) => running.gate.close(running.grace, &running.handlers).await,
            None => true,
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use agentconnect_core::clock::FakeClock;

    use super::*;
    use crate::delivery::{Handover, Outcome, View};
    use crate::emit::Event;
    use crate::log::Record;
    use crate::node::test_support::node_on;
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
    }

    impl Recorder {
        fn new(name: &'static str, mode: Mode) -> Arc<Self> {
            Arc::new(Self {
                name,
                mode,
                seen: Mutex::new(Vec::new()),
                calls: AtomicUsize::new(0),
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
        let spawn: Arc<dyn Spawn> = Arc::new(TokioSpawn::new(tokio::runtime::Handle::current()));
        let list = adapters
            .iter()
            .map(|a| Arc::clone(a) as Arc<dyn Adapter>)
            .collect();
        node.start_events(
            list,
            SETTINGS,
            config.iter().map(|s| (*s).to_owned()).collect(),
            &spawn,
        )
        .unwrap();
        (dir, node, group, timer)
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
            async move { node.close_events().await }
        });
        settle().await;
        timer.advance(SETTINGS.timeout);
        settle().await;
        timer.advance(SETTINGS.cancel_grace);
        settle().await;
        assert!(stopping.await.unwrap(), "every handler stopped");
    }

    fn host(node: &Arc<Native>, config: &[&str]) -> Host<NativeTransport, ManualTimer> {
        Host {
            node: Arc::downgrade(node),
            handlers: Vec::new(),
            restricted: Vec::new(),
            config: config.iter().map(|s| (*s).to_owned()).collect(),
            warned: Mutex::new(HashSet::new()),
        }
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
        let gone = Host::<NativeTransport, ManualTimer> {
            node: std::sync::Weak::new(),
            handlers: Vec::new(),
            restricted: Vec::new(),
            config: Vec::new(),
            warned: Mutex::new(HashSet::new()),
        };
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
        node.start_events(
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
}
