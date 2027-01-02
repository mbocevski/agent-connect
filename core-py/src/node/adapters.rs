//! Python adapters on the node: what [`Node::start`](super::Node::start)
//! registers for each adapter the host passes, under the rules the
//! delivery boundary keeps ([`crate::runtime`], ADR-011 §3):
//!
//! 1. **One batching dispatcher thread crosses into Python.** Every
//!    hand-over, cancellation and ignored-cancel notice goes to it; it takes
//!    the GIL once per batch and schedules the batch on the host's asyncio
//!    loop with one `call_soon_threadsafe`. No `tokio` worker takes the GIL.
//! 2. **No call into Python under the store lock.** The node's workers ask
//!    the adapter only for hand-overs, outside any transaction; what the
//!    node reads of an adapter (its name, whether it is the restricted
//!    tier's, whether it times its deliveries, its capabilities) is read once, at
//!    registration, on the host's
//!    thread.
//! 3. **Each hand-over runs on the loop thread**, started eagerly by the
//!    bridge's `Call`, which reports once and can be cancelled.
//! 4. **The node's stop waits for the handlers it cancelled**, up to the
//!    gate's deadlines on the node's own timer, so a handler that never
//!    returns can't hold the stop. Each adapter's `close` runs then, on the
//!    loop too, up to a limit of its own, and the dispatcher thread is
//!    joined. A loop that is closed isn't waited for, and one that doesn't
//!    run only for a moment ([`PAUSE`]).
//!
//! **What registers.** Only an adapter that keeps nothing: the node can't
//! take back what a Python adapter keeps after acknowledging it inside the
//! step that ends a connection (ADR-011's 2026-12-20 amendment). An adapter
//! with any hook for that ([`REFUSED`]) is refused with a `ValueError`
//! naming it and the hook. An adapter that waits before
//! it hands a delivery over gets the node's check of whether it is still due
//! ([`super::deliverable`]), through its face's `_bind_deliverable`; one that
//! keeps its events until a callback took them gets a queue of its own in the
//! node's store ([`super::events`]), through `_bind_events`. Events only: a
//! message it keeps is refused as before (`bind_store`). The A2A adapter keeps
//! messages, but in the node's store, through `_bind_a2a_store`
//! ([`super::a2a`]), where the node takes them back itself: its face has none
//! of the refused hooks. Each gets its send ([`super::send`]) at its own
//! start, the face's `_outbound(send)` ([`PyNodeAdapter::starts`]), after
//! those. No delivery or event is handed to any of them before the last of
//! those starts has returned: the node's workers run already, and an adapter
//! that isn't ready could acknowledge what it can't act on yet.
//!
//! The refusal goes by hook name only. An adapter that keeps deliveries some
//! other way (a list of its own, say) has none of those hooks and registers:
//! keeping nothing is its author's promise, which the node can't check. The
//! node never asks it to give anything back ([`Adapter::withdraw`] here
//! gives nothing), as the Python runtime asks nothing of an adapter without
//! `withdraw`.
//!
//! The adapter object is the host's face of it (`agentconnect._node_adapter`
//! in the daemon package): JSON text in and out, so the binding needs none
//! of the daemon's types. `deliver_json(view, delivery)` and
//! `event_json(view, event)` are coroutines; `deliver_json` answers `"ack"`
//! or `"retry"`, and an exception is a retry.

use std::collections::BTreeSet;
use std::ffi::CString;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError, Weak, mpsc};
use std::thread::JoinHandle;
use std::time::Duration;

use agentconnect_runtime::config::py_repr;
use agentconnect_runtime::delivery::{
    Adapter, BoxFuture, CARD_WAIT, Capabilities, Handover, Outcome, View, WithdrawRefused,
    Withdrawal,
};
use agentconnect_runtime::delivery_queue::ADAPTER_NAME;
use agentconnect_runtime::emit::Event;
use agentconnect_runtime::limits::MAX_DEPTH;
use agentconnect_runtime::pyjson::{self, Json};
use pyo3::exceptions::{PyRuntimeError, PyValueError};
use pyo3::prelude::*;
use pyo3::types::{PyCFunction, PyDict, PyList, PyTuple};
use tokio::sync::{Notify, oneshot, watch};
use tokio::time::{Instant, timeout_at};

use super::send::AdapterSend;

use crate::runtime::lock_attached;

const BRIDGE: &str = include_str!("../bridge.py");

/// The hooks of an adapter that keeps what it acknowledged: none can run
/// on the node yet. Each with why, for the refusal.
pub(super) const REFUSED: &[(&str, &str)] = &[
    (
        "withdraw",
        "keeps messages after acknowledging them, which the node can't take back from a Python adapter",
    ),
    (
        "bind_store",
        "keeps a durable feed, which the node can't take back from a Python adapter",
    ),
    (
        "bind_clock",
        "stamps what it keeps, which the node can't take back from a Python adapter",
    ),
];

/// What the host's face of an adapter must have.
const REQUIRED: &[&str] = &[
    "name",
    "capabilities_json",
    "deliver_json",
    "event_json",
    "_bind_deliverable",
    "_bind_a2a_store",
    "_bind_capabilities_changed",
    "_outbound",
    "_close",
    "_bind_events",
];

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Dispatcher threads running now, in this process: what the tests read
/// to see that a stop, a drop or a refused start leaves none behind.
static DISPATCHERS: AtomicUsize = AtomicUsize::new(0);

/// Counts its dispatcher thread while it runs, panics included.
struct Running;

impl Running {
    fn new() -> Self {
        DISPATCHERS.fetch_add(1, Ordering::SeqCst);
        Self
    }
}

impl Drop for Running {
    fn drop(&mut self) {
        DISPATCHERS.fetch_sub(1, Ordering::SeqCst);
    }
}

/// **Tests only**: the node adapters' dispatcher threads running now. Only
/// with the `test-hooks` feature, which the release wheel leaves off.
#[cfg(feature = "test-hooks")]
#[pyfunction]
pub(crate) fn _node_dispatchers_for_testing() -> usize {
    DISPATCHERS.load(Ordering::SeqCst)
}

/// What a handler reported: `ok` with its result, `cancelled`, or
/// `raised`.
type Reported = (String, Option<String>);

/// How long a stop waits for a host's loop that doesn't run to run again and
/// begin the closes: a host that runs it a step at a time is between two of
/// them for a moment, and one that is done with it never comes back.
const PAUSE: Duration = Duration::from_millis(500);

/// What one adapter's close met of the host's loop.
#[derive(Clone, Copy, PartialEq, Eq)]
enum HostLoop {
    /// It ran, as far as the dispatcher saw.
    Runs,
    /// It didn't run when the close was scheduled on it.
    Paused,
    /// The close began on it.
    Began,
    /// It didn't run in time: the close stays scheduled, and the stop goes
    /// on without it.
    Left,
    /// It is closed: nothing begins the close.
    Ended,
}

/// Resolves once a stop needn't wait for a close: the loop is closed, or
/// didn't run and hasn't begun the close by `until`, set by the first to
/// wait ([`PAUSE`]).
async fn given_up(host: &watch::Sender<HostLoop>, until: &OnceLock<Instant>) {
    let mut now = host.subscribe();
    if *host.borrow() == HostLoop::Paused {
        let until = *until.get_or_init(|| Instant::now() + PAUSE);
        let began = now.wait_for(|host| *host != HostLoop::Paused);
        if timeout_at(until, began).await.is_err() {
            // In one step: a close that begins now is waited for after all.
            let left = host.send_if_modified(|host| {
                let paused = *host == HostLoop::Paused;
                if paused {
                    *host = HostLoop::Left;
                }
                paused
            });
            if left {
                return;
            }
        }
    }
    let _ = now.wait_for(|host| *host == HostLoop::Ended).await;
}

/// The dispatcher's work.
enum Job {
    /// Prepare and start a hand-over on the loop: `method` of the adapter,
    /// called with `args`.
    Hand {
        adapter: Arc<Py<PyAny>>,
        method: &'static str,
        args: Vec<Option<String>>,
        label: String,
        /// A delivery's `(group, sender, instance, msg_id)`, checked at
        /// its start (`Boundary::deliverable`); `None` for an event.
        due: Option<[String; 4]>,
        /// An adapter's close the stop waits for: what it meets of the loop.
        closing: Option<Arc<watch::Sender<HostLoop>>>,
        reported: oneshot::Sender<Reported>,
        /// Sent (or dropped) once the handler's task has ended.
        stopped: oneshot::Sender<()>,
        call: oneshot::Sender<Py<PyAny>>,
    },
    /// Tell the adapter a handler of `group` ignored its cancellation
    /// (`ignored_cancel(group)`, if it has one, on the loop).
    Ignored {
        adapter: Arc<Py<PyAny>>,
        group: String,
    },
    /// Cancel a started hand-over (`Call.cancel`, on the loop).
    Cancel(Py<PyAny>),
}

/// Whether a delivery may still reach the agent, asked of the node at its
/// handler's start (`Node::deliverable`): `(group, sender, its instance,
/// msg_id)`; `Err` when the node can't tell (stopping, its store busy past
/// the wait), and the hand-over is retried.
pub(super) type Deliverable = Arc<dyn Fn(&str, &str, &str, &str) -> Result<bool, ()> + Send + Sync>;

/// What the dispatcher and the node's Python adapters share.
pub(super) struct Boundary {
    event_loop: Py<PyAny>,
    bridge: Py<PyModule>,
    /// The node's check, run at each delivery's start on the loop thread:
    /// a revoke that committed after the worker's own check, and withdrew
    /// nothing of it, keeps it from the handler.
    deliverable: Option<Deliverable>,
    dispatch: Mutex<Option<mpsc::Sender<Job>>>,
    thread: Mutex<Option<JoinHandle<()>>>,
    /// Handlers started and not yet reported (cancelled ones included).
    live: AtomicU64,
    live_zero: Notify,
    /// Every adapter's own start has returned: deliveries and events wait
    /// for it. Never set when one failed.
    ready: watch::Sender<bool>,
    /// The dispatcher thread stopped while the node ran.
    lost: AtomicBool,
    /// The host dropped the node: its adapters' closes are started and not
    /// waited for ([`Boundary::leave`]).
    left: AtomicBool,
    /// Until when a stop waits for a host's loop that doesn't run to begin
    /// its adapters' closes ([`PAUSE`]): one wait for them all.
    paused_until: OnceLock<Instant>,
}

impl Boundary {
    /// A boundary on the host's running asyncio loop, its dispatcher thread
    /// started.
    ///
    /// # Errors
    ///
    /// `RuntimeError` with no running loop, or a thread that can't start.
    pub(super) fn start(py: Python<'_>, deliverable: Option<Deliverable>) -> PyResult<Arc<Self>> {
        let event_loop = py
            .import("asyncio")?
            .call_method0("get_running_loop")
            .map_err(|_| {
                PyRuntimeError::new_err(
                    "adapters start from inside the host's running asyncio loop",
                )
            })?
            .unbind();
        let code = CString::new(BRIDGE).map_err(|e| PyRuntimeError::new_err(e.to_string()))?;
        let bridge = PyModule::from_code(
            py,
            &code,
            c"agentconnect_core/_bridge.py",
            c"agentconnect_core._node_bridge",
        )?
        .unbind();
        let (tx, rx) = mpsc::channel();
        let boundary = Arc::new(Self {
            event_loop,
            bridge,
            deliverable,
            dispatch: Mutex::new(Some(tx)),
            thread: Mutex::new(None),
            live: AtomicU64::new(0),
            live_zero: Notify::new(),
            ready: watch::Sender::new(false),
            lost: AtomicBool::new(false),
            left: AtomicBool::new(false),
            paused_until: OnceLock::new(),
        });
        let weak = Arc::downgrade(&boundary);
        // Counted from before it starts until it has ended.
        let running = Running::new();
        let thread = std::thread::Builder::new()
            .name("agentconnect-node-dispatch".into())
            .spawn(move || {
                let _running = running;
                dispatcher(&weak, &rx);
            })
            .map_err(|e| PyRuntimeError::new_err(e.to_string()))?;
        *lock(&boundary.thread) = Some(thread);
        Ok(boundary)
    }

    /// Hands `job` to the dispatcher. False once closed, or if the
    /// dispatcher thread has stopped: that is said once, on stderr (no
    /// Python call from a `tokio` worker, rule 1), and every hand-over
    /// after it is retried until the node stops.
    fn send(&self, job: Job) -> bool {
        let dispatch = lock(&self.dispatch);
        let Some(d) = dispatch.as_ref() else {
            return false;
        };
        if d.send(job).is_ok() {
            return true;
        }
        if !self.lost.swap(true, Ordering::SeqCst) {
            agentconnect_core::panic::write_stderr_line(
                "agentconnect: the node's adapter dispatcher has stopped; deliveries wait until the node stops",
            );
        }
        false
    }

    fn finished(&self) {
        if self.live.fetch_sub(1, Ordering::SeqCst) == 1 {
            self.live_zero.notify_waiters();
        }
    }

    /// The host's to await: each adapter's own start with its send, in
    /// order, ended by the error of the first to fail (the bridge's
    /// `start_adapters`). Once all have returned, the deliveries and events
    /// that waited are handed over.
    pub(super) fn starts<'py>(
        self: &Arc<Self>,
        py: Python<'py>,
        starts: Vec<Start>,
        node: Weak<super::Native>,
    ) -> PyResult<Bound<'py, PyAny>> {
        let weak = Arc::downgrade(self);
        let ready = PyCFunction::new_closure(py, None, None, move |args, _| {
            if let Some(boundary) = weak.upgrade() {
                boundary.ready.send_replace(true);
            }
            if let Some(node) = node.upgrade() {
                args.py().detach(|| node.mark_adapters_ready());
            }
        })?;
        self.bridge
            .bind(py)
            .call_method1("start_adapters", (starts, ready))
    }

    /// From now on an adapter's close is only started: the host dropped the
    /// node, maybe on the loop's own thread, where a close couldn't run
    /// while the drop waits for it.
    pub(super) fn leave(&self) {
        self.left.store(true, Ordering::SeqCst);
    }

    /// No more hand-overs, and the dispatcher thread joined once it has
    /// scheduled what it holds. Called once the node has stopped, without
    /// the GIL: the dispatcher takes it for its last batch.
    pub(super) fn close(&self) {
        drop(lock(&self.dispatch).take());
        if let Some(thread) = lock(&self.thread).take() {
            // A dispatcher that panicked has ended all the same.
            let _ = thread.join();
        }
    }
}

/// Asks the dispatcher to cancel a hand-over the workers stopped waiting
/// for (a timeout, or the stop), unless the handler reported first.
struct CancelOnDrop {
    call: Option<Py<PyAny>>,
    boundary: Arc<Boundary>,
}

impl Drop for CancelOnDrop {
    fn drop(&mut self) {
        if let Some(call) = self.call.take() {
            self.boundary.send(Job::Cancel(call));
        }
    }
}

/// An adapter's own start, still to run: the host's face of it, and the
/// send it gets.
pub(super) type Start = (Py<PyAny>, Py<AdapterSend>);

/// The adapters a start registers, in order.
#[derive(Default)]
pub(super) struct Registered {
    /// As the node takes them.
    pub(super) adapters: Vec<Arc<dyn Adapter>>,
    /// Each one's start ([`Boundary::starts`]).
    pub(super) starts: Vec<Start>,
}

/// A Python adapter on the node, by the host's face of it.
pub(super) struct PyNodeAdapter {
    name: String,
    restricted: bool,
    times_deliveries: bool,
    /// Its face can have its Agent Card tried (`_try_card`).
    tries_card: bool,
    capabilities: Capabilities,
    obj: Arc<Py<PyAny>>,
    boundary: Arc<Boundary>,
}

impl PyNodeAdapter {
    /// The adapter `obj`, read on the host's thread: refused, with a
    /// `ValueError` naming it and why, when it has a hook the node can't
    /// honour or lacks one it needs. With it, its start: the send there
    /// is this adapter's, by the name and the tier read here.
    pub(super) fn register(
        py: Python<'_>,
        obj: &Bound<'_, PyAny>,
        boundary: &Arc<Boundary>,
        node: &Weak<super::Native>,
    ) -> PyResult<(Self, Start)> {
        let name: String = obj
            .getattr("name")
            .and_then(|n| n.extract())
            .map_err(|_| PyValueError::new_err("an adapter's name is a string"))?;
        // Its events would be queued among the MCP host's messages.
        if name == ADAPTER_NAME {
            return Err(PyValueError::new_err(format!(
                "adapter {} has the name of the node's delivery queue",
                py_repr(&name)
            )));
        }
        for (hook, why) in REFUSED {
            if obj.hasattr(*hook)? {
                return Err(PyValueError::new_err(format!(
                    "adapter {} has {hook}: it {why}, so it can't run on the node",
                    py_repr(&name)
                )));
            }
        }
        for need in REQUIRED {
            if !obj.hasattr(*need)? {
                return Err(PyValueError::new_err(format!(
                    "adapter {} has no {need}: pass the host's node face of it",
                    py_repr(&name)
                )));
            }
        }
        // A waiting adapter's check of whether a delivery is still due, on
        // this node: the face hands it to the adapter, if it waits.
        obj.call_method1(
            "_bind_deliverable",
            (super::deliverable::DeliverableCheck { node: node.clone() },),
        )?;
        let flag = |name: &str| match obj.getattr(name) {
            Ok(set) => set.is_truthy(),
            Err(_) => Ok(false),
        };
        let restricted = flag("restricted")?;
        let times_deliveries = flag("times_deliveries")?;
        let text: String = obj.call_method0("capabilities_json")?.extract()?;
        let capabilities = capabilities(&text).ok_or_else(|| {
            PyValueError::new_err(format!(
                "adapter {}'s capabilities aren't a JSON object",
                py_repr(&name)
            ))
        })?;
        let send = Py::new(
            py,
            AdapterSend {
                node: node.clone(),
                adapter: name.clone(),
                restricted,
            },
        )?;
        let adapter = Self {
            name,
            restricted,
            times_deliveries,
            tries_card: obj.hasattr("_try_card")?,
            capabilities,
            obj: Arc::new(obj.clone().unbind()),
            boundary: Arc::clone(boundary),
        };
        Ok((adapter, (obj.clone().unbind(), send)))
    }

    /// Start `method(args)` on the loop through the dispatcher: the
    /// handler's outcome by `outcome_of` its report, and when it stopped. A
    /// `closing` that is [`given_up`] on stays scheduled, never cancelled: a
    /// loop that runs again later still closes the adapter.
    #[allow(clippy::too_many_arguments)]
    fn hand(
        &self,
        method: &'static str,
        args: Vec<Option<String>>,
        label: String,
        due: Option<[String; 4]>,
        waits: bool,
        closing: Option<Arc<watch::Sender<HostLoop>>>,
        outcome_of: fn(&Reported) -> Outcome,
    ) -> Handover {
        let (reported_tx, reported_rx) = oneshot::channel();
        let (stopped_tx, stopped_rx) = oneshot::channel();
        let (call_tx, call_rx) = oneshot::channel();
        let job = Job::Hand {
            adapter: Arc::clone(&self.obj),
            method,
            args,
            label,
            due,
            closing: closing.clone(),
            reported: reported_tx,
            stopped: stopped_tx,
            call: call_tx,
        };
        let boundary = Arc::clone(&self.boundary);
        let outcome = Box::pin(async move {
            // Dropped while it waits (a timeout, the stop), the job goes
            // with it: nothing started, and the delivery is retried.
            if waits && boundary.ready.subscribe().wait_for(|r| *r).await.is_err() {
                return Outcome::Retry;
            }
            if !boundary.send(job) {
                return Outcome::Retry;
            }
            let Ok(call) = call_rx.await else {
                return Outcome::Retry;
            };
            let mut guard = CancelOnDrop {
                call: Some(call),
                boundary: Arc::clone(&boundary),
            };
            let reported = match &closing {
                None => reported_rx.await.ok(),
                Some(host) => tokio::select! {
                    biased;
                    reported = reported_rx => reported.ok(),
                    () = given_up(host, &boundary.paused_until) => None,
                },
            };
            // With the handler's task, and whatever that holds.
            guard.call = None;
            crate::exit::release_dropped();
            reported.map_or(Outcome::Retry, |r| outcome_of(&r))
        });
        Handover {
            outcome,
            stopped: Box::pin(async move {
                let _ = stopped_rx.await;
            }),
        }
    }
}

/// A delivery's outcome: acked only on the adapter's `"ack"`; anything
/// else, an exception or a cancellation included, is a retry.
fn delivered(r: &Reported) -> Outcome {
    match (r.0.as_str(), r.1.as_deref()) {
        ("ok", Some("ack")) => Outcome::Ack,
        // The start check refused it: its row was dropped, nothing to do.
        ("dropped", _) => Outcome::Ack,
        _ => Outcome::Retry,
    }
}

/// An event's outcome: taken once the handler returned, retried if it
/// raised or was cancelled.
fn notified(r: &Reported) -> Outcome {
    if r.0 == "ok" {
        Outcome::Ack
    } else {
        Outcome::Retry
    }
}

fn parse_card_unavailable(
    fields: Vec<(String, Json)>,
) -> Option<agentconnect_runtime::capabilities::CardUnavailable> {
    use agentconnect_runtime::capabilities::{CardSetting, CardUnavailable, CardUnavailableReason};

    let mut endpoint = None;
    let mut reason = None;
    let mut setting = None;
    for (k, v) in fields {
        match (k.as_str(), v) {
            ("endpoint", Json::String(s)) => endpoint = Some(s),
            ("reason", Json::String(r)) => reason = Some(CardUnavailableReason::from_code(&r)?),
            ("setting", Json::String(s)) => setting = Some(CardSetting::from_name(&s)?),
            _ => return None,
        }
    }
    Some(CardUnavailable::new(&endpoint?, setting?, reason?))
}

/// The capabilities the host's face of an adapter gave as JSON text, as
/// the node reads them; Python's defaults for what it leaves out.
pub(super) fn capabilities(text: &str) -> Option<Capabilities> {
    let Json::Object(fields) = pyjson::loads(text.as_bytes(), MAX_DEPTH).ok()? else {
        return None;
    };
    let mut caps = Capabilities::default();
    for (key, value) in fields {
        match (key.as_str(), value) {
            ("accepts", Json::Array(kinds)) => {
                caps.accepts = kinds
                    .into_iter()
                    .map(|k| match k {
                        Json::String(s) => Some(s),
                        _ => None,
                    })
                    .collect::<Option<_>>()?;
            }
            ("agent_card", Json::Null) => caps.agent_card = None,
            ("agent_card", card @ Json::Object(_)) => caps.agent_card = Some(card),
            ("card_expected", Json::Bool(b)) => caps.card_expected = b,
            ("card_unavailable", Json::Null) => caps.card_unavailable = None,
            ("card_unavailable", Json::Object(obj)) => {
                caps.card_unavailable = Some(parse_card_unavailable(obj)?);
            }
            ("answers", Json::Bool(b)) => caps.answers = b,
            ("accepts" | "agent_card" | "card_expected" | "card_unavailable" | "answers", _) => {
                return None;
            }
            _ => {}
        }
    }
    Some(caps)
}

/// `event` as the Python's `Event` takes it, as JSON text.
fn event_text(event: &Event) -> String {
    pyjson::dumps(&Json::Object(vec![
        ("type".into(), Json::String(event.kind.clone())),
        (
            "group_id".into(),
            event.group_id.clone().map_or(Json::Null, Json::String),
        ),
        ("data".into(), event.data.clone()),
        ("event_id".into(), Json::String(event.event_id.clone())),
    ]))
}

impl Adapter for PyNodeAdapter {
    fn name(&self) -> &str {
        &self.name
    }

    fn restricted(&self) -> bool {
        self.restricted
    }

    fn times_deliveries(&self) -> bool {
        self.times_deliveries
    }

    fn capabilities(&self) -> Capabilities {
        self.capabilities.clone()
    }

    fn deliver(&self, view: &View, delivery: &Json) -> Handover {
        let text = |of: Option<&Json>| match of {
            Some(Json::String(s)) => s.clone(),
            _ => String::new(),
        };
        let msg_id = text(delivery.get("msg_id"));
        let sender = delivery.get("sender");
        let due = [
            text(view.get("group_id")),
            text(sender.and_then(|s| s.get("identity"))),
            text(sender.and_then(|s| s.get("instance_id"))),
            msg_id.clone(),
        ];
        let label = format!("{}:{msg_id}", self.name);
        let args = vec![Some(pyjson::dumps(view)), Some(pyjson::dumps(delivery))];
        self.hand(
            "deliver_json",
            args,
            label,
            Some(due),
            true,
            None,
            delivered,
        )
    }

    fn on_event(&self, view: Option<&View>, event: &Event) -> Handover {
        let label = format!("{}:{}", self.name, event.event_id);
        let args = vec![view.map(pyjson::dumps), Some(event_text(event))];
        self.hand("event_json", args, label, None, true, None, notified)
    }

    /// Not cancelled when nobody waits any more: the try goes on, within the
    /// adapter's own limit, and its news comes as the capabilities' change.
    fn try_card(&self, now: bool) -> Option<BoxFuture<()>> {
        if !self.tries_card {
            return None;
        }
        let (reported, done) = oneshot::channel();
        let sent = self.boundary.send(Job::Hand {
            adapter: Arc::clone(&self.obj),
            method: "_try_card",
            args: vec![now.then(|| "now".to_owned())],
            label: format!("{}:card", self.name),
            due: None,
            closing: None,
            reported,
            stopped: oneshot::channel().0,
            call: oneshot::channel().0,
        });
        let until = Instant::now() + CARD_WAIT;
        sent.then(|| -> BoxFuture<()> {
            Box::pin(async move {
                let _ = timeout_at(until, done).await;
            })
        })
    }

    fn close(&self) -> Option<Handover> {
        let label = format!("{}:close", self.name);
        if self.boundary.left.load(Ordering::SeqCst) {
            // Nobody waits for its report, or for the call to cancel it.
            let (reported, stopped, call) = (
                oneshot::channel().0,
                oneshot::channel().0,
                oneshot::channel().0,
            );
            self.boundary.send(Job::Hand {
                adapter: Arc::clone(&self.obj),
                method: "_close",
                args: Vec::new(),
                label,
                due: None,
                closing: None,
                reported,
                stopped,
                call,
            });
            return None;
        }
        let host = Arc::new(watch::Sender::new(HostLoop::Runs));
        let closing = Some(Arc::clone(&host));
        let Handover { outcome, stopped } =
            self.hand("_close", Vec::new(), label, None, false, closing, notified);
        let adapter = self.name.clone();
        let outcome = async move {
            let outcome = outcome.await;
            // A close that began and failed is the adapter's own failure.
            let reason = match *host.borrow() {
                HostLoop::Ended => "event_loop_ended",
                HostLoop::Left => "event_loop_not_running",
                HostLoop::Runs | HostLoop::Paused | HostLoop::Began => return outcome,
            };
            tracing::warn!(adapter, reason, "adapter_not_closed");
            // Said here: nothing failed, and nothing is left to end.
            Outcome::Ack
        };
        // The host's loop may have ended before it got to the close, and
        // would never report it: the exit doesn't wait for that.
        Some(Handover {
            outcome: Box::pin(async {
                tokio::select! {
                    biased;
                    outcome = outcome => outcome,
                    () = crate::exit::begun() => Outcome::Retry,
                }
            }),
            stopped: Box::pin(async {
                tokio::select! {
                    () = stopped => {}
                    () = crate::exit::begun() => {}
                }
            }),
        })
    }

    fn idle(&self) -> BoxFuture<()> {
        let boundary = Arc::clone(&self.boundary);
        Box::pin(async move {
            loop {
                let zero = boundary.live_zero.notified();
                if boundary.live.load(Ordering::SeqCst) == 0 {
                    return;
                }
                zero.await;
            }
        })
    }

    fn ignored_cancel(&self, group: &str) {
        self.boundary.send(Job::Ignored {
            adapter: Arc::clone(&self.obj),
            group: group.to_owned(),
        });
    }

    /// Nothing: an adapter with a hook for keeping is refused, and one that
    /// keeps nonetheless has promised not to.
    fn withdraw(
        &self,
        _: &str,
        _: &str,
        _: Option<&BTreeSet<String>>,
    ) -> Result<Withdrawal, WithdrawRefused> {
        Ok(Withdrawal::none())
    }
}

/// Builds one hand-over's `Call` (not started). Holds the GIL, called by
/// the dispatcher only.
#[allow(clippy::too_many_arguments)]
fn prepare<'py>(
    py: Python<'py>,
    boundary: &Arc<Boundary>,
    adapter: &Py<PyAny>,
    method: &str,
    args: Vec<Option<String>>,
    label: String,
    due: Option<[String; 4]>,
    closing: Option<Arc<watch::Sender<HostLoop>>>,
    reported: oneshot::Sender<Reported>,
    stopped: oneshot::Sender<()>,
) -> PyResult<Bound<'py, PyAny>> {
    let reported = Mutex::new(Some((reported, stopped)));
    let weak = Arc::downgrade(boundary);
    let done = PyCFunction::new_closure(
        py,
        None,
        None,
        move |a: &Bound<'_, PyTuple>, _k: Option<&Bound<'_, PyDict>>| -> PyResult<()> {
            if let Some(b) = weak.upgrade() {
                b.finished();
            }
            let kind: String = a.get_item(0)?.extract()?;
            let value = a.get_item(1)?;
            let value = if value.is_none() {
                None
            } else {
                Some(value.str()?.to_string())
            };
            let taken = lock_attached(a.py(), &reported).take();
            if let Some((tx, stopped)) = taken {
                let _ = tx.send((kind, value));
                let _ = stopped.send(());
            }
            Ok(())
        },
    )?;
    let handler = adapter.bind(py).getattr(method)?.unbind();
    let factory = PyCFunction::new_closure(
        py,
        None,
        None,
        move |a: &Bound<'_, PyTuple>, _k: Option<&Bound<'_, PyDict>>| -> PyResult<Py<PyAny>> {
            let py = a.py();
            if let Some(host) = &closing {
                host.send_if_modified(|host| {
                    let waited = *host != HostLoop::Left;
                    if waited {
                        *host = HostLoop::Began;
                    }
                    waited
                });
            }
            Ok(handler.bind(py).call1(PyTuple::new(py, &args)?)?.unbind())
        },
    )?;
    let check = match (due, &boundary.deliverable) {
        (Some(due), Some(deliverable)) => {
            let deliverable = Arc::clone(deliverable);
            PyCFunction::new_closure(
                py,
                None,
                None,
                move |a: &Bound<'_, PyTuple>, _k: Option<&Bound<'_, PyDict>>| -> PyResult<bool> {
                    let [group, sender, instance, msg_id] = &due;
                    // Rule 2: the GIL goes before the node's store is asked.
                    a.py()
                        .detach(|| deliverable(group, sender, instance, msg_id))
                        .map_err(|()| {
                            PyRuntimeError::new_err(
                                "the node couldn't tell whether it is still due",
                            )
                        })
                },
            )?
            .into_any()
        }
        _ => py.None().into_bound(py),
    };
    boundary
        .bridge
        .bind(py)
        .getattr("Call")?
        .call1((factory, done, check, label, true))
}

/// What the host's loop is now, for a close about to be scheduled on it. One
/// that can't say is taken to run.
fn host_loop(event_loop: &Bound<'_, PyAny>) -> HostLoop {
    let says = |method| {
        event_loop
            .call_method0(method)
            .and_then(|answer| answer.is_truthy())
            .ok()
    };
    if says("is_closed") == Some(true) {
        HostLoop::Ended
    } else if says("is_running") == Some(false) {
        HostLoop::Paused
    } else {
        HostLoop::Runs
    }
}

/// One batch, on the dispatcher thread with the GIL: each hand-over
/// prepared and counted, and the starts and cancellations scheduled on the
/// loop, one callback each.
fn run_batch(py: Python<'_>, boundary: &Arc<Boundary>, batch: Vec<Job>) {
    let starts = PyList::empty(py);
    let cancels = PyList::empty(py);
    let mut closes = Vec::new();
    for job in batch {
        match job {
            Job::Hand {
                adapter,
                method,
                args,
                label,
                due,
                closing,
                reported,
                stopped,
                call,
            } => {
                if let Some(host) = &closing {
                    // Before it is scheduled: its beginning comes after this.
                    let now = host_loop(boundary.event_loop.bind(py));
                    host.send_replace(now);
                    if now == HostLoop::Ended {
                        continue; // its senders dropped: the stop goes on
                    }
                    closes.push(Arc::clone(host));
                }
                match prepare(
                    py, boundary, &adapter, method, args, label, due, closing, reported, stopped,
                ) {
                    Ok(c) => {
                        if let Ok(start) = c.getattr("start") {
                            // Counted once it will start: its report takes it
                            // off again.
                            boundary.live.fetch_add(1, Ordering::SeqCst);
                            let _ = starts.append(start);
                            let _ = call.send(c.unbind());
                        }
                    }
                    // Its senders dropped: the hand-over is retried.
                    Err(e) => e.print(py),
                }
            }
            Job::Cancel(call) => {
                let _ = cancels.append(call);
            }
            Job::Ignored { adapter, group } => {
                if let Ok(hook) = adapter.bind(py).getattr("ignored_cancel") {
                    let lp = boundary.event_loop.bind(py);
                    let _ = lp.call_method1("call_soon_threadsafe", (hook, group));
                }
            }
        }
    }
    let bridge = boundary.bridge.bind(py);
    let lp = boundary.event_loop.bind(py);
    for (list, function) in [(&starts, "start_all"), (&cancels, "cancel_all")] {
        if !list.is_empty()
            && let Ok(f) = bridge.getattr(function)
            && let Err(e) = lp.call_method1("call_soon_threadsafe", (f, list))
        {
            // A closed loop: what was counted never starts or reports.
            for _ in 0..list.len() {
                if function == "start_all" {
                    boundary.finished();
                }
            }
            // The host's loop can end at any moment, before the node's stop
            // has too: no error of its own.
            let closed = lp.call_method0("is_closed").and_then(|c| c.is_truthy());
            if closed.unwrap_or(false) {
                for host in &closes {
                    host.send_replace(HostLoop::Ended);
                }
                tracing::warn!(function, "event_loop_closed");
            } else {
                e.print(py);
            }
        }
    }
}

/// The dispatcher thread (rule 1): drains what the workers asked for,
/// takes the GIL once per batch, and schedules it on the loop. It ends when
/// the boundary closes (every sender gone) or the node is gone. A batch
/// that panics is dropped, its hand-overs retried, and the thread goes on.
fn dispatcher(weak: &Weak<Boundary>, rx: &mpsc::Receiver<Job>) {
    while let Ok(first) = rx.recv() {
        let mut batch = vec![first];
        while batch.len() < 4096 {
            match rx.try_recv() {
                Ok(job) => batch.push(job),
                Err(_) => break,
            }
        }
        let Some(boundary) = weak.upgrade() else {
            return;
        };
        let ran = catch_unwind(AssertUnwindSafe(|| {
            // Not once the interpreter exits: what was asked for is dropped,
            // and its hand-overs retried after the next start.
            crate::exit::attach(crate::exit::Doing::Adapters, |py| {
                run_batch(py, &boundary, batch)
            });
        }));
        if ran.is_err() {
            agentconnect_core::panic::write_stderr_line(
                "agentconnect: a batch of the node's adapter dispatcher failed; it is retried",
            );
        }
    }
}

/// The adapters `objs` registered on `boundary`, in order: the first
/// refused stops the registration.
pub(super) fn register_all(
    py: Python<'_>,
    objs: &[Py<PyAny>],
    boundary: &Arc<Boundary>,
    node: &Weak<super::Native>,
) -> PyResult<Registered> {
    let mut registered = Registered::default();
    for obj in objs {
        let (adapter, start) = PyNodeAdapter::register(py, obj.bind(py), boundary, node)?;
        registered.adapters.push(Arc::new(adapter));
        registered.starts.push(start);
    }
    Ok(registered)
}

/// Give each adapter what goes by the name it registered with: its event
/// queue, the A2A adapter's store and the way to tell of new capabilities
/// (the face hands each only to an adapter that has its hook). No call on
/// them takes a name. Only once no two of them have one name, so an adapter
/// refused for its name never holds what is another's.
pub(super) fn bind_named(
    py: Python<'_>,
    registered: &Registered,
    node: &Weak<super::Native>,
) -> PyResult<()> {
    for (adapter, (face, _)) in registered.adapters.iter().zip(&registered.starts) {
        face.call_method1(
            py,
            "_bind_events",
            (super::events::EventQueue {
                node: node.clone(),
                adapter: adapter.name().to_owned(),
            },),
        )?;
        face.call_method1(
            py,
            "_bind_a2a_store",
            (super::a2a::A2AStore {
                node: node.clone(),
                adapter: adapter.name().to_owned(),
            },),
        )?;
        face.call_method1(
            py,
            "_bind_capabilities_changed",
            (super::a2a::CapabilitiesChanged {
                node: node.clone(),
                adapter: adapter.name().to_owned(),
            },),
        )?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn capabilities_take_pythons_defaults_and_refuse_a_wrong_type() {
        assert_eq!(capabilities("{}"), Some(Capabilities::default()));
        let caps = capabilities(
            r#"{"accepts": ["text"], "answers": false, "agent_card": null, "originates": true}"#,
        )
        .unwrap();
        assert_eq!(caps.accepts, vec!["text".to_owned()]);
        assert!(!caps.answers);
        assert_eq!(caps.agent_card, None);
        assert_eq!(capabilities(r#"{"accepts": "text"}"#), None);
        assert_eq!(capabilities(r#"{"answers": 1}"#), None);
        assert!(!caps.card_expected);
        assert!(
            capabilities(r#"{"card_expected": true}"#)
                .unwrap()
                .card_expected
        );
        assert_eq!(capabilities(r#"{"card_expected": 1}"#), None);
        let unavail = capabilities(
            r#"{"card_expected": true, "card_unavailable": {"endpoint": "http://u:p@127.0.0.1:9999/x", "reason": "refused", "setting": "a2a.local_agent_url"}}"#,
        )
        .unwrap()
        .card_unavailable
        .unwrap();
        assert_eq!(unavail.endpoint(), "http://127.0.0.1:9999");
        assert_eq!(unavail.reason.code(), "refused");
        assert_eq!(
            capabilities(r#"{"card_unavailable": null}"#)
                .unwrap()
                .card_unavailable,
            None
        );
        assert_eq!(capabilities(r#"{"card_unavailable": 1}"#), None);
        assert_eq!(
            capabilities(
                r#"{"card_unavailable": {"endpoint": "http://127.0.0.1:9", "reason": "nope", "setting": "a2a.local_agent_url"}}"#
            ),
            None
        );
        assert_eq!(
            capabilities(
                r#"{"card_unavailable": {"endpoint": "http://127.0.0.1:9", "reason": "refused", "setting": "a2a.local_agent_url", "extra": 1}}"#
            ),
            None
        );
        for setting in [r#""#, r#", "setting": "a2a.other""#] {
            let text = format!(
                r#"{{"card_unavailable": {{"endpoint": "http://127.0.0.1:9", "reason": "refused"{setting}}}}}"#
            );
            assert_eq!(capabilities(&text), None, "{setting}");
        }
        assert_eq!(capabilities("[]"), None);
    }

    #[test]
    fn only_an_ack_acks_a_delivery() {
        let r = |k: &str, v: Option<&str>| (k.to_owned(), v.map(str::to_owned));
        assert_eq!(delivered(&r("ok", Some("ack"))), Outcome::Ack);
        assert_eq!(delivered(&r("ok", Some("retry"))), Outcome::Retry);
        assert_eq!(delivered(&r("ok", None)), Outcome::Retry);
        assert_eq!(delivered(&r("raised", Some("ack"))), Outcome::Retry);
        assert_eq!(delivered(&r("cancelled", None)), Outcome::Retry);
        assert_eq!(notified(&r("ok", None)), Outcome::Ack);
        assert_eq!(notified(&r("raised", None)), Outcome::Retry);
    }
}
