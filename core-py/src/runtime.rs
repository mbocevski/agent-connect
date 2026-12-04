//! The Rust runtime as the Python hosts see it (ADR-011 §3): the boundary
//! through which `agentconnect_runtime::delivery` hands deliveries to
//! Python adapters, under the rules spike A set (`runtime/src/lib.rs`,
//! harness/CONTRACT.md):
//!
//! 1. **One batching dispatcher thread crosses into Python.** Every
//!    hand-over and every cancellation goes to it; it takes the GIL once per
//!    batch and schedules the batch on the loop with one
//!    `call_soon_threadsafe`. No `tokio` worker takes the GIL.
//! 2. **No call into Python under the store lock.** Methods Python calls
//!    release the GIL before they take the inbox lock, so the lock order is
//!    the GIL before the store lock everywhere.
//! 3. **The end of a connection and each hand-over run on the loop
//!    thread.** A hand-over starts with a check that its delivery is still
//!    pending, in the same loop step as the handler's eager start; the end
//!    of a connection (dropping pending rows, `withdraw` from every adapter)
//!    is one loop callback.
//! 4. **`aclose()` waits for the handlers it cancelled to stop**
//!    ([`Deliveries::close`]).
//!
//! The inbox here is in memory: phase 2a replaces it with the durable one
//! (ADR-004), behind the same `Inbox` trait.

use std::collections::{HashMap, HashSet};
use std::ffi::CString;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, Weak, mpsc};
use std::time::Duration;

use agentconnect_core::clock::SystemClock;
use agentconnect_core::rng::Rng;
use agentconnect_runtime::delivery::{
    Adapter, BoxFuture, Deliveries, Delivery, Handover, Inbox, Outcome, Settings,
};
use agentconnect_runtime::platform::{TokioSpawn, TokioTimer};
use pyo3::exceptions::PyRuntimeError;
use pyo3::prelude::*;
use pyo3::types::{PyCFunction, PyDict, PyList, PyTuple};
use tokio::sync::{Notify, oneshot};

const BRIDGE: &str = include_str!("bridge.py");

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

fn rt() -> &'static tokio::runtime::Runtime {
    pyo3_async_runtimes::tokio::get_runtime()
}

fn err(e: impl std::fmt::Display) -> PyErr {
    PyRuntimeError::new_err(e.to_string())
}

/// One row of the in-memory inbox.
struct Row {
    delivery: Delivery,
    /// Dropped (its sender's connection ended): never handed over.
    dropped: bool,
    /// The adapters that acked or dropped it.
    handled: HashMap<String, Outcome>,
}

/// The inbox until phase 2a: in memory, in arrival order. Clones share it.
#[derive(Clone, Default)]
struct MemoryInbox {
    rows: Arc<Mutex<Vec<Row>>>,
}

impl MemoryInbox {
    fn pending(&self, seq: u64) -> bool {
        lock(&self.rows)
            .iter()
            .any(|r| r.delivery.seq == seq && !r.dropped)
    }
}

impl Inbox for MemoryInbox {
    fn next(&self, group: &str, adapter: &str, after: u64) -> Option<Delivery> {
        lock(&self.rows)
            .iter()
            .find(|r| {
                r.delivery.group == group
                    && r.delivery.seq > after
                    && !r.dropped
                    && !r.handled.contains_key(adapter)
            })
            .map(|r| r.delivery.clone())
    }

    fn handled(&self, seq: u64, adapter: &str, outcome: Outcome) {
        if let Some(row) = lock(&self.rows).iter_mut().find(|r| r.delivery.seq == seq) {
            row.handled.insert(adapter.to_owned(), outcome);
        }
    }
}

/// What a handler reported: `ok` with its result, `dropped` (the start
/// check refused), `cancelled`, or `raised`.
type Reported = (String, Option<String>);

/// The dispatcher's work.
enum Job {
    /// Prepare and start a hand-over on the loop.
    Hand {
        adapter: Arc<Py<PyAny>>,
        name: String,
        delivery: Delivery,
        reported: oneshot::Sender<Reported>,
        /// Sent (or dropped) once the handler's task has ended.
        stopped: oneshot::Sender<()>,
        call: oneshot::Sender<Py<PyAny>>,
    },
    /// Tell the adapter a handler of `group` ignored its cancellation
    /// (`adapter.ignored_cancel(group)`, if it has one, on the loop).
    Ignored {
        adapter: Arc<Py<PyAny>>,
        group: String,
    },
    /// Cancel a started hand-over (`Call.cancel`, on the loop).
    Cancel(Py<PyAny>),
}

/// What the dispatcher and the adapters share.
struct Boundary {
    event_loop: Py<PyAny>,
    bridge: Py<PyModule>,
    inbox: MemoryInbox,
    dispatch: Mutex<Option<mpsc::Sender<Job>>>,
    /// Handlers started and not yet reported (cancelled ones included).
    live: AtomicU64,
    live_zero: Notify,
    batches: AtomicU64,
    handed: AtomicU64,
    /// The dispatcher thread stopped while the runtime was open.
    lost: AtomicBool,
}

impl Boundary {
    /// Hands `job` to the dispatcher. False once closed, or if the
    /// dispatcher thread has stopped: that is said once, on stderr (no
    /// Python call from a `tokio` worker, rule 1), and every hand-over
    /// after it is retried until close.
    fn send(&self, job: Job) -> bool {
        let dispatch = lock(&self.dispatch);
        let Some(d) = dispatch.as_ref() else {
            return false;
        };
        if d.send(job).is_ok() {
            return true;
        }
        if !self.lost.swap(true, Ordering::SeqCst) {
            eprintln!(
                "agentconnect: the runtime's dispatcher thread has stopped; deliveries wait until the runtime is closed"
            );
        }
        false
    }

    fn finished(&self) {
        if self.live.fetch_sub(1, Ordering::SeqCst) == 1 {
            self.live_zero.notify_waiters();
        }
    }
}

/// Builds one hand-over's `Call` (not started). Holds the GIL, called by
/// the dispatcher only.
fn prepare<'py>(
    py: Python<'py>,
    boundary: &Arc<Boundary>,
    adapter: &Py<PyAny>,
    name: &str,
    delivery: &Delivery,
    reported: oneshot::Sender<Reported>,
    stopped: oneshot::Sender<()>,
) -> PyResult<Bound<'py, PyAny>> {
    let d = PyDict::new(py);
    d.set_item("seq", delivery.seq)?;
    d.set_item("group", &delivery.group)?;
    d.set_item("sender", &delivery.sender)?;
    d.set_item("msg_id", &delivery.msg_id)?;
    d.set_item("payload", &delivery.payload)?;
    let reported = Mutex::new(Some((reported, stopped)));
    let weak = Arc::downgrade(boundary);
    let done = PyCFunction::new_closure(
        py,
        None,
        None,
        move |args: &Bound<'_, PyTuple>, _kw: Option<&Bound<'_, PyDict>>| -> PyResult<()> {
            if let Some(b) = weak.upgrade() {
                b.finished();
            }
            let kind: String = args.get_item(0)?.extract()?;
            let value = args.get_item(1)?;
            let value = if value.is_none() {
                None
            } else {
                Some(value.str()?.to_string())
            };
            if let Some((tx, stopped)) = lock(&reported).take() {
                let _ = tx.send((kind, value));
                let _ = stopped.send(());
            }
            Ok(())
        },
    )?;
    let deliver = adapter.bind(py).getattr("deliver")?.unbind();
    let payload = d.into_any().unbind();
    let factory = PyCFunction::new_closure(
        py,
        None,
        None,
        move |args: &Bound<'_, PyTuple>, _kw: Option<&Bound<'_, PyDict>>| -> PyResult<Py<PyAny>> {
            let py = args.py();
            Ok(deliver.bind(py).call1((payload.bind(py),))?.unbind())
        },
    )?;
    let (inbox, seq) = (boundary.inbox.clone(), delivery.seq);
    let check = PyCFunction::new_closure(
        py,
        None,
        None,
        move |a: &Bound<'_, PyTuple>, _k: Option<&Bound<'_, PyDict>>| -> PyResult<bool> {
            // Rule 2: the GIL goes before the inbox lock is taken.
            Ok(a.py().detach(|| inbox.pending(seq)))
        },
    )?;
    let label = format!("{name}:{}", delivery.seq);
    boundary
        .bridge
        .bind(py)
        .getattr("Call")?
        .call1((factory, done, check, label, true))
}

/// The dispatcher thread (rule 1): drains what the workers asked for,
/// takes the GIL once per batch, and schedules the batch's starts and
/// cancellations on the loop.
fn dispatcher(weak: Weak<Boundary>, rx: mpsc::Receiver<Job>) {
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
        boundary.batches.fetch_add(1, Ordering::SeqCst);
        Python::attach(|py| {
            let starts = PyList::empty(py);
            let cancels = PyList::empty(py);
            for job in batch {
                match job {
                    Job::Hand {
                        adapter,
                        name,
                        delivery,
                        reported,
                        stopped,
                        call,
                    } => {
                        match prepare(py, &boundary, &adapter, &name, &delivery, reported, stopped)
                        {
                            Ok(c) => {
                                if let Ok(start) = c.getattr("start") {
                                    // Counted once it will start: its
                                    // report takes it off again.
                                    boundary.live.fetch_add(1, Ordering::SeqCst);
                                    let _ = starts.append(start);
                                    boundary.handed.fetch_add(1, Ordering::SeqCst);
                                    let _ = call.send(c.unbind());
                                }
                            }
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
                {
                    let _ = lp.call_method1("call_soon_threadsafe", (f, list));
                }
            }
        });
    }
}

/// Asks the dispatcher to cancel a hand-over the worker stopped waiting
/// for (a timeout, or close), unless the handler reported first.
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

/// A Python adapter: an object with `async deliver(delivery) -> "ack" |
/// "retry" | "drop"` (an exception is a retry), and optionally
/// `withdraw(group, identity) -> list[msg_id]`.
struct PyAdapter {
    name: String,
    /// Shared, so a worker hands it over without taking the GIL (rule 1).
    obj: Arc<Py<PyAny>>,
    boundary: Arc<Boundary>,
}

impl Adapter for PyAdapter {
    fn name(&self) -> &str {
        &self.name
    }

    fn deliver(&self, delivery: Delivery) -> Handover {
        let (reported_tx, reported_rx) = oneshot::channel();
        let (stopped_tx, stopped_rx) = oneshot::channel();
        let (call_tx, call_rx) = oneshot::channel();
        let sent = self.boundary.send(Job::Hand {
            adapter: self.obj.clone(),
            name: self.name.clone(),
            delivery,
            reported: reported_tx,
            stopped: stopped_tx,
            call: call_tx,
        });
        let boundary = self.boundary.clone();
        let outcome = Box::pin(async move {
            if !sent {
                return Outcome::Retry;
            }
            let Ok(call) = call_rx.await else {
                return Outcome::Retry;
            };
            let mut guard = CancelOnDrop {
                call: Some(call),
                boundary,
            };
            let reported = reported_rx.await;
            guard.call = None;
            match reported {
                Ok((kind, value)) => match (kind.as_str(), value.as_deref()) {
                    ("ok", Some("ack")) => Outcome::Ack,
                    ("ok", Some("drop")) | ("dropped", _) => Outcome::Dropped,
                    _ => Outcome::Retry,
                },
                Err(_) => Outcome::Retry,
            }
        });
        Handover {
            outcome,
            stopped: Box::pin(async move {
                let _ = stopped_rx.await;
            }),
        }
    }

    fn ignored_cancel(&self, group: &str) {
        self.boundary.send(Job::Ignored {
            adapter: self.obj.clone(),
            group: group.to_owned(),
        });
    }

    fn idle(&self) -> BoxFuture<()> {
        let boundary = self.boundary.clone();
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
}

type Workers = Deliveries<MemoryInbox, SystemClock, TokioTimer>;

/// The Rust runtime, as the Python hosts drive it.
#[pyclass(module = "agentconnect_core._native")]
pub struct Runtime {
    boundary: Arc<Boundary>,
    deliveries: Arc<Workers>,
    adapters: Vec<(String, Py<PyAny>, bool)>,
    started: Mutex<HashSet<String>>,
    next_seq: AtomicU64,
}

impl Runtime {
    fn in_handler(&self, py: Python<'_>) -> PyResult<bool> {
        self.boundary
            .bridge
            .bind(py)
            .getattr("in_handler")?
            .call0()?
            .extract()
    }
}

#[pymethods]
impl Runtime {
    /// A runtime handing deliveries to `adapters`, on the running asyncio
    /// loop (made from inside it). `timeout` is a handler's limit before it
    /// is cancelled and retried; retries back off from `retry` to
    /// `retry_cap` seconds. A cancelled handler gets `cancel_grace` seconds
    /// to stop; one that doesn't is left running, and the adapter's
    /// `ignored_cancel(group)` is called, if it has one.
    #[new]
    #[pyo3(signature = (adapters, *, timeout=120.0, retry=1.0, retry_cap=300.0, cancel_grace=5.0))]
    fn new(
        py: Python<'_>,
        adapters: Vec<Py<PyAny>>,
        timeout: f64,
        retry: f64,
        retry_cap: f64,
        cancel_grace: f64,
    ) -> PyResult<Self> {
        let event_loop = py
            .import("asyncio")?
            .call_method0("get_running_loop")?
            .unbind();
        let code = CString::new(BRIDGE).map_err(err)?;
        let bridge = PyModule::from_code(
            py,
            &code,
            c"agentconnect_core/_bridge.py",
            c"agentconnect_core._bridge",
        )?
        .unbind();
        let (tx, rx) = mpsc::channel();
        let boundary = Arc::new(Boundary {
            event_loop,
            bridge,
            inbox: MemoryInbox::default(),
            dispatch: Mutex::new(Some(tx)),
            live: AtomicU64::new(0),
            live_zero: Notify::new(),
            batches: AtomicU64::new(0),
            handed: AtomicU64::new(0),
            lost: AtomicBool::new(false),
        });
        let weak = Arc::downgrade(&boundary);
        std::thread::Builder::new()
            .name("agentconnect-dispatch".into())
            .spawn(move || dispatcher(weak, rx))
            .map_err(err)?;
        let mut refs = Vec::new();
        let mut workers: Vec<Arc<dyn Adapter>> = Vec::new();
        for (i, a) in adapters.into_iter().enumerate() {
            let b = a.bind(py);
            let name: String = b
                .getattr("name")
                .and_then(|n| n.extract())
                .unwrap_or_else(|_| format!("adapter{i}"));
            let withdraws = b.hasattr("withdraw")?;
            workers.push(Arc::new(PyAdapter {
                name: name.clone(),
                obj: Arc::new(a.clone_ref(py)),
                boundary: boundary.clone(),
            }));
            refs.push((name, a, withdraws));
        }
        let settings = Settings {
            timeout: Duration::try_from_secs_f64(timeout).map_err(err)?,
            retry_base: Duration::try_from_secs_f64(retry).map_err(err)?,
            retry_cap: Duration::try_from_secs_f64(retry_cap).map_err(err)?,
            cancel_grace: Duration::try_from_secs_f64(cancel_grace).map_err(err)?,
        };
        let deliveries = Deliveries::new(
            boundary.inbox.clone(),
            workers,
            SystemClock,
            TokioTimer,
            settings,
            Rng::os().map_err(err)?,
        )
        .map_err(err)?;
        Ok(Self {
            boundary,
            deliveries: Arc::new(deliveries),
            adapters: refs,
            started: Mutex::new(HashSet::new()),
            next_seq: AtomicU64::new(1),
        })
    }

    /// A message received in `group` from `sender`: a pending delivery for
    /// every adapter, in arrival order. Returns its place in the inbox.
    fn receive(
        &self,
        py: Python<'_>,
        group: &str,
        sender: &str,
        msg_id: &str,
        payload: &str,
    ) -> PyResult<u64> {
        let seq = self.next_seq.fetch_add(1, Ordering::SeqCst);
        let delivery = Delivery {
            seq,
            group: group.to_owned(),
            sender: sender.to_owned(),
            msg_id: msg_id.to_owned(),
            payload: payload.to_owned(),
        };
        // Rule 2: the GIL goes before the inbox lock is taken.
        py.detach(|| {
            lock(&self.boundary.inbox.rows).push(Row {
                delivery,
                dropped: false,
                handled: HashMap::new(),
            });
            let new = lock(&self.started).insert(group.to_owned());
            if new {
                let _guard = rt().enter();
                let spawn = TokioSpawn::new(rt().handle().clone());
                self.deliveries.start_group(&spawn, group).map_err(err)?;
            }
            self.deliveries.wake(group);
            Ok::<_, PyErr>(())
        })?;
        Ok(seq)
    }

    /// Deliveries not yet handled by every adapter, nor dropped.
    fn pending(&self, py: Python<'_>) -> usize {
        let adapters = self.adapters.len();
        py.detach(|| {
            lock(&self.boundary.inbox.rows)
                .iter()
                .filter(|r| !r.dropped && r.handled.len() < adapters)
                .count()
        })
    }

    /// What each adapter made of each delivery: `(msg_id, adapter, "ack" |
    /// "drop")`, in the inbox's order.
    fn handled(&self, py: Python<'_>) -> Vec<(String, String, &'static str)> {
        py.detach(|| {
            let mut out = Vec::new();
            for row in lock(&self.boundary.inbox.rows).iter() {
                let mut by: Vec<_> = row.handled.iter().collect();
                by.sort_by(|a, b| a.0.cmp(b.0));
                for (adapter, outcome) in by {
                    let what = if *outcome == Outcome::Ack {
                        "ack"
                    } else {
                        "drop"
                    };
                    out.push((row.delivery.msg_id.clone(), adapter.clone(), what));
                }
            }
            out
        })
    }

    /// The end of `identity`'s connection to `group` (rule 3): as one loop
    /// callback, its pending deliveries are dropped and every adapter that
    /// can `withdraw` gives back what it kept. Resolves to the msg_ids
    /// dropped and withdrawn.
    fn end_connection<'py>(
        &self,
        py: Python<'py>,
        group: String,
        identity: String,
    ) -> PyResult<Bound<'py, PyAny>> {
        let fut = self
            .boundary
            .event_loop
            .bind(py)
            .call_method0("create_future")?;
        let handle = fut.clone().unbind();
        let inbox = self.boundary.inbox.clone();
        let adapters: Vec<(Py<PyAny>, bool)> = self
            .adapters
            .iter()
            .map(|(_, a, w)| (a.clone_ref(py), *w))
            .collect();
        let step = PyCFunction::new_closure(
            py,
            None,
            None,
            move |args: &Bound<'_, PyTuple>, _k: Option<&Bound<'_, PyDict>>| -> PyResult<()> {
                let py = args.py();
                let mut gone: Vec<String> = py.detach(|| {
                    let mut rows = lock(&inbox.rows);
                    rows.iter_mut()
                        .filter(|r| {
                            r.delivery.group == group
                                && r.delivery.sender == identity
                                && !r.dropped
                                && r.handled.is_empty()
                        })
                        .map(|r| {
                            r.dropped = true;
                            r.delivery.msg_id.clone()
                        })
                        .collect()
                });
                for (adapter, withdraws) in &adapters {
                    if *withdraws {
                        let back = adapter
                            .bind(py)
                            .call_method1("withdraw", (&group, &identity))?;
                        for m in back.cast::<PyList>()? {
                            let m: String = m.extract()?;
                            if !gone.contains(&m) {
                                gone.push(m);
                            }
                        }
                    }
                }
                let done = handle.bind(py);
                if !done.call_method0("done")?.extract::<bool>()? {
                    done.call_method1("set_result", (gone,))?;
                }
                Ok(())
            },
        )?;
        self.boundary
            .event_loop
            .bind(py)
            .call_method1("call_soon_threadsafe", (step,))?;
        Ok(fut)
    }

    /// Handlers started and not yet stopped (cancelled ones included).
    fn live_handlers(&self) -> u64 {
        self.boundary.live.load(Ordering::SeqCst)
    }

    /// How the dispatcher crossed into Python: `{"batches": n,
    /// "handed": n, "dispatcher_lost": bool}` (one GIL acquisition per
    /// batch, rule 1; whether the dispatcher thread stopped early).
    fn stats(&self, py: Python<'_>) -> PyResult<Py<PyDict>> {
        let d = PyDict::new(py);
        d.set_item("batches", self.boundary.batches.load(Ordering::SeqCst))?;
        d.set_item("handed", self.boundary.handed.load(Ordering::SeqCst))?;
        d.set_item("dispatcher_lost", self.boundary.lost.load(Ordering::SeqCst))?;
        Ok(d.unbind())
    }

    /// Stop handing deliveries over, give the handlers still running
    /// `grace` seconds to finish, cancel the rest and wait up to the cancel
    /// grace for them to stop (rule 4). Resolves whether every handler
    /// stopped. From inside a handler it only schedules that and resolves
    /// `False` at once: the handler must return for close to end
    /// (ADR-005).
    #[pyo3(signature = (grace=5.0))]
    fn aclose<'py>(&self, py: Python<'py>, grace: f64) -> PyResult<Bound<'py, PyAny>> {
        let from_handler = self.in_handler(py)?;
        let grace = Duration::try_from_secs_f64(grace).map_err(err)?;
        let (deliveries, boundary) = (self.deliveries.clone(), self.boundary.clone());
        let shutdown = async move {
            let stopped = deliveries.close(grace).await;
            lock(&boundary.dispatch).take();
            stopped
        };
        if from_handler {
            rt().spawn(shutdown);
            pyo3_async_runtimes::tokio::future_into_py(py, async { Ok(false) })
        } else {
            pyo3_async_runtimes::tokio::future_into_py(py, async move { Ok(shutdown.await) })
        }
    }
}
