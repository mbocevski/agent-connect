//! Spike A (ADR-011): an async Rust runtime driving Python adapters.
//!
//! A throwaway prototype. It keeps an in-memory inbox, one delivery worker
//! per (group, adapter) on a `tokio` runtime, handler timeouts and retries,
//! and the two #212 hooks: `deliverable` (an adapter re-checks after a
//! wait) and `withdraw` (the end of a connection takes back what an
//! adapter kept). Python adapters implement `async deliver(delivery)`
//! returning "ack" or "retry" (an exception is a retry), and optionally
//! `withdraw(group, identity) -> list[msg_id]` and
//! `bind_deliverable(check)`.
//!
//! Lock order: the GIL before the store mutex, never the other way round,
//! except in the `step_on_loop=False` variant, which exists to show what
//! goes wrong.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::ffi::CString;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use pyo3::exceptions::PyRuntimeError;
use pyo3::prelude::*;
use pyo3::types::{PyCFunction, PyDict, PyList, PyTuple};
use tokio::sync::{Notify, oneshot};

const BRIDGE: &str = include_str!("bridge.py");

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum State {
    Pending,
    Done,
    Dropped,
}

impl State {
    fn name(self) -> &'static str {
        match self {
            State::Pending => "pending",
            State::Done => "done",
            State::Dropped => "dropped",
        }
    }
}

struct Row {
    group: String,
    sender: String,
    instance: String,
    msg_id: String,
    body: Py<PyAny>,
    state: State,
    acks: HashSet<usize>,
    received: Instant,
}

#[derive(Default)]
struct Store {
    rows: BTreeMap<u64, Row>,
    /// Each group's rows, in order.
    by_group: HashMap<String, Vec<u64>>,
    next: u64,
    /// (group, identity) whose connection is ending or ended.
    ending: HashSet<(String, String)>,
    /// (msg_id, decision, reason, adapter)
    audit: Vec<(String, &'static str, &'static str, String)>,
    /// Each group's members: (identity, role).
    members: HashMap<String, Vec<(String, String)>>,
    /// Groups this machine left (or was removed from): nothing more is
    /// handed over from them.
    left: HashSet<String>,
    /// Runtime calls made through `op` (what a handler asked for).
    ops: Vec<(String, String)>,
}

impl Store {
    fn is_ending(&self, group: &str, sender: &str) -> bool {
        self.left.contains(group) || self.ending.contains(&(group.to_owned(), sender.to_owned()))
    }
}

/// Test-only pause points: `arm(name)`, then a worker that reaches it
/// waits until `release(name)`; `reached(name)` resolves once it got there.
#[derive(Default)]
struct Failpoint {
    reached: Notify,
    release: Notify,
    hit: AtomicBool,
}

struct Config {
    timeout: Duration,
    grace: Duration,
    retry_base: Duration,
    retry_cap: Duration,
    /// Run the end-of-connection step as a callback on the Python loop
    /// thread (the fix) instead of on a tokio thread with the GIL taken
    /// under the store lock.
    step_on_loop: bool,
    /// After an ACK of a row that was dropped meanwhile, withdraw again.
    late_ack_withdraw: bool,
    /// The bridge checks the row on the loop thread before starting the
    /// handler, and starts it eagerly.
    start_check: bool,
    /// `deliverable` releases the GIL while it waits for the store lock.
    detach_on_lock: bool,
    /// One dispatcher thread takes the GIL for hand-overs, in batches.
    batch: bool,
}

struct AdapterRef {
    name: String,
    obj: Py<PyAny>,
    withdraws: bool,
}

#[derive(Default)]
struct Stats {
    latencies_us: Vec<u64>,
    gil_wait_us: Vec<u64>,
    handed: u64,
    batches: Vec<u64>,
    retries: u64,
    timeouts: u64,
}

struct Inner {
    store: Mutex<Store>,
    adapters: Vec<AdapterRef>,
    event_loop: Py<PyAny>,
    bridge: Py<PyModule>,
    wakes: Mutex<HashMap<(String, usize), Arc<Notify>>>,
    closing: AtomicBool,
    closing_now: Notify,
    running: AtomicU64,
    idle: Notify,
    /// Handlers started on the Python side that haven't reported back yet.
    live: AtomicU64,
    live_zero: Notify,
    workers: Mutex<Vec<tokio::task::JoinHandle<()>>>,
    failpoints: Mutex<HashMap<String, Arc<Failpoint>>>,
    stats: Mutex<Stats>,
    /// Hand-overs go through the dispatcher thread (batched), when set.
    dispatch: Mutex<Option<std::sync::mpsc::Sender<Job>>>,
    cfg: Config,
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// Take the GIL from a tokio thread, recording how long that waited.
fn attach_timed<R>(inner: &Inner, f: impl FnOnce(Python<'_>) -> R) -> R {
    let asked = Instant::now();
    Python::attach(|py| {
        let waited = u64::try_from(asked.elapsed().as_micros()).unwrap_or(u64::MAX);
        lock(&inner.stats).gil_wait_us.push(waited);
        f(py)
    })
}

impl Inner {
    fn failpoint(&self, name: &str) -> Option<Arc<Failpoint>> {
        lock(&self.failpoints).get(name).cloned()
    }

    async fn hit(&self, name: &str) {
        if let Some(fp) = self.failpoint(name) {
            if !fp.hit.swap(true, Ordering::SeqCst) {
                fp.reached.notify_waiters();
                fp.reached.notify_one();
                fp.release.notified().await;
            }
        }
    }

    fn wake(&self, group: &str, adapter: usize) -> Arc<Notify> {
        lock(&self.wakes)
            .entry((group.to_owned(), adapter))
            .or_insert_with(|| Arc::new(Notify::new()))
            .clone()
    }

    /// Whether a delivery may still reach the agent: its row is pending and
    /// its sender's connection isn't ending.
    fn deliverable_locked(store: &Store, seq: u64) -> bool {
        store
            .rows
            .get(&seq)
            .is_some_and(|r| r.state == State::Pending && !store.is_ending(&r.group, &r.sender))
    }

    /// The end of a connection, as one step: mark it ending, drop the
    /// identity's pending rows, and withdraw from every adapter that keeps
    /// messages. Called with the GIL held (on the loop thread, or on a
    /// tokio thread in the `step_on_loop=False` variant).
    fn end_step(&self, py: Python<'_>, group: &str, identity: &str) -> PyResult<Vec<String>> {
        let mut store = lock(&self.store);
        store.ending.insert((group.to_owned(), identity.to_owned()));
        let mut dropped = Vec::new();
        for row in store.rows.values_mut() {
            if row.group == group && row.sender == identity && row.state == State::Pending {
                row.state = State::Dropped;
                dropped.push(row.msg_id.clone());
            }
        }
        for msg_id in &dropped {
            store.audit.push((msg_id.clone(), "drop", "connection_ending", String::new()));
        }
        let mut withdrawn = Vec::new();
        for a in self.adapters.iter().filter(|a| a.withdraws) {
            let out = a.obj.bind(py).call_method1("withdraw", (group, identity))?;
            for m in out.cast::<PyList>()?.iter() {
                let m: String = m.extract()?;
                store.audit.push((m.clone(), "drop", "connection_ending", a.name.clone()));
                withdrawn.push(m);
            }
        }
        Ok(withdrawn)
    }
}

impl Inner {
    /// The same step as a Rust thread would naturally write it: take the
    /// store lock, change the rows, then take the GIL to call `withdraw`
    /// while still holding the lock (store lock before GIL). Shown to
    /// deadlock against a Python caller that holds the GIL and waits for
    /// the store lock (`deliverable` with `detach_on_lock=False`).
    fn end_step_lock_first(&self, group: &str, identity: &str) -> PyResult<Vec<String>> {
        let mut store = lock(&self.store);
        store.ending.insert((group.to_owned(), identity.to_owned()));
        let mut dropped = Vec::new();
        for row in store.rows.values_mut() {
            if row.group == group && row.sender == identity && row.state == State::Pending {
                row.state = State::Dropped;
                dropped.push(row.msg_id.clone());
            }
        }
        for msg_id in &dropped {
            store.audit.push((msg_id.clone(), "drop", "connection_ending", String::new()));
        }
        let mut withdrawn = Vec::new();
        Python::attach(|py| -> PyResult<()> {
            for a in self.adapters.iter().filter(|a| a.withdraws) {
                let out = a.obj.bind(py).call_method1("withdraw", (group, identity))?;
                for m in out.cast::<PyList>()?.iter() {
                    let m: String = m.extract()?;
                    store.audit.push((m.clone(), "drop", "connection_ending", a.name.clone()));
                    withdrawn.push(m);
                }
            }
            Ok(())
        })?;
        Ok(withdrawn)
    }
}

/// What a hand-over came to.
enum Outcome {
    Ack,
    Retry,
    Timeout,
    /// The bridge's start-time check found the row no longer deliverable.
    Dropped,
    Cancelled,
}

/// Cancels the Python task when the Rust side stops waiting for it.
struct CancelOnDrop {
    call: Option<Py<PyAny>>,
    inner: Arc<Inner>,
}

impl CancelOnDrop {
    fn disarm(&mut self) {
        self.call = None;
    }
}

impl Drop for CancelOnDrop {
    fn drop(&mut self) {
        if let Some(call) = self.call.take() {
            Python::attach(|py| {
                if let Ok(cancel) = call.bind(py).getattr("cancel") {
                    let _ = self.inner.event_loop.bind(py).call_method1("call_soon_threadsafe", (cancel,));
                }
            });
        }
    }
}

type Reported = (String, Option<String>);

/// Build one hand-over's `Call` (not started yet). Holds the GIL.
fn prepare<'py>(
    py: Python<'py>,
    inner: &Arc<Inner>,
    adapter: usize,
    seq: u64,
    tx: oneshot::Sender<Reported>,
) -> PyResult<Bound<'py, PyAny>> {
        let delivery = {
            let store = lock(&inner.store);
            let Some(row) = store.rows.get(&seq) else {
                return Err(PyRuntimeError::new_err("no row"));
            };
            let d = PyDict::new(py);
            d.set_item("seq", seq)?;
            d.set_item("group", &row.group)?;
            d.set_item("sender", &row.sender)?;
            d.set_item("instance", &row.instance)?;
            d.set_item("msg_id", &row.msg_id)?;
            d.set_item("body", row.body.bind(py))?;
            d
        };
        let tx = Mutex::new(Some(tx));
        inner.live.fetch_add(1, Ordering::SeqCst);
        let live = Arc::downgrade(inner);
        let done = PyCFunction::new_closure(
            py,
            None,
            None,
            move |args: &Bound<'_, PyTuple>, _kw: Option<&Bound<'_, PyDict>>| -> PyResult<()> {
                if let Some(i) = live.upgrade() {
                    if i.live.fetch_sub(1, Ordering::SeqCst) == 1 {
                        i.live_zero.notify_waiters();
                    }
                }
                let kind: String = args.get_item(0)?.extract()?;
                let value = args.get_item(1)?;
                let value = if value.is_none() { None } else { Some(value.str()?.to_string()) };
                if let Some(tx) = lock(&tx).take() {
                    let _ = tx.send((kind, value));
                }
                Ok(())
            },
        )?;
        let obj = inner.adapters[adapter].obj.bind(py);
        let deliver = obj.getattr("deliver")?;
        let factory = PyCFunction::new_closure(
            py,
            None,
            None,
            {
                let deliver: Py<PyAny> = deliver.unbind();
                let delivery: Py<PyAny> = delivery.into_any().unbind();
                move |args: &Bound<'_, PyTuple>, _kw: Option<&Bound<'_, PyDict>>| -> PyResult<Py<PyAny>> {
                    let py = args.py();
                    Ok(deliver.bind(py).call1((delivery.bind(py),))?.unbind())
                }
            },
        )?;
        let check: Option<Bound<'_, PyAny>> = if inner.cfg.start_check {
            let weak = Arc::downgrade(inner);
            Some(
                PyCFunction::new_closure(
                    py,
                    None,
                    None,
                    move |_a: &Bound<'_, PyTuple>, _k: Option<&Bound<'_, PyDict>>| -> PyResult<bool> {
                        Ok(weak
                            .upgrade()
                            .is_some_and(|i| Inner::deliverable_locked(&lock(&i.store), seq)))
                    },
                )?
                .into_any(),
            )
        } else {
            None
        };
        let label = format!("{}:{}", inner.adapters[adapter].name, seq);
        let call = inner.bridge.bind(py).getattr("Call")?.call1((
            factory,
            done,
            check,
            label,
            inner.cfg.start_check,
        ))?;
        Ok(call)
}

/// A hand-over the dispatcher thread prepares and starts, in a batch.
struct Req {
    adapter: usize,
    seq: u64,
    tx: oneshot::Sender<Reported>,
    call: oneshot::Sender<Py<PyAny>>,
}

/// The one thread that takes the GIL for hand-overs: it drains what the
/// workers asked for, prepares the batch under one GIL acquisition and
/// starts it with one `call_soon_threadsafe`.
/// What a Rust-side call made from Python resolves to.
enum Value {
    Int(usize),
    Members(Vec<(String, String)>),
}

/// The dispatcher's work: a hand-over to start, or a Python future (a call
/// a handler made into Rust) to resolve.
enum Job {
    Hand(Req),
    Done(Py<PyAny>, Value),
}

fn dispatcher(weak: std::sync::Weak<Inner>, rx: std::sync::mpsc::Receiver<Job>) {
    while let Ok(first) = rx.recv() {
        let mut batch = vec![first];
        while batch.len() < 4096 {
            match rx.try_recv() {
                Ok(r) => batch.push(r),
                Err(_) => break,
            }
        }
        let Some(inner) = weak.upgrade() else { return };
        lock(&inner.stats).batches.push(batch.len() as u64);
        attach_timed(&inner, |py| {
            let starts = PyList::empty(py);
            let done = PyList::empty(py);
            for job in batch {
                match job {
                    Job::Hand(Req { adapter, seq, tx, call }) => {
                        if let Ok(c) = prepare(py, &inner, adapter, seq, tx) {
                            if let Ok(start) = c.getattr("start") {
                                let _ = starts.append(start);
                                let _ = call.send(c.unbind());
                            }
                        }
                    }
                    Job::Done(fut, value) => {
                        let v = match value {
                            Value::Int(n) => Ok(n.into_pyobject(py).map(|b| b.into_any()).unwrap_or_else(|e| match e {})),
                            Value::Members(m) => m.into_pyobject(py).map(|b| b.into_any()),
                        };
                        if let Ok(v) = v {
                            let _ = done.append((fut, v));
                        }
                    }
                }
            }
            let bridge = inner.bridge.bind(py);
            let lp = inner.event_loop.bind(py);
            if !starts.is_empty() {
                if let Ok(f) = bridge.getattr("start_all") {
                    let _ = lp.call_method1("call_soon_threadsafe", (f, starts));
                }
            }
            if !done.is_empty() {
                if let Ok(f) = bridge.getattr("resolve_all") {
                    let _ = lp.call_method1("call_soon_threadsafe", (f, done));
                }
            }
        });
    }
}

async fn hand_over(inner: &Arc<Inner>, adapter: usize, seq: u64) -> Outcome {
    let (tx, rx) = oneshot::channel::<Reported>();
    let dispatch = lock(&inner.dispatch).clone();
    let started: PyResult<Py<PyAny>> = if let Some(dispatch) = dispatch {
        let (ctx, crx) = oneshot::channel();
        if dispatch.send(Job::Hand(Req { adapter, seq, tx, call: ctx })).is_err() {
            return Outcome::Retry;
        }
        crx.await.map_err(|_| PyRuntimeError::new_err("not started"))
    } else {
        attach_timed(inner, |py| -> PyResult<Py<PyAny>> {
            let call = prepare(py, inner, adapter, seq, tx)?;
            let start = call.getattr("start")?;
            inner.event_loop.bind(py).call_method1("call_soon_threadsafe", (start,))?;
            Ok(call.unbind())
        })
    };
    let call = match started {
        Ok(c) => c,
        Err(_) => return Outcome::Retry,
    };
    let mut guard = CancelOnDrop { call: Some(call), inner: inner.clone() };
    let mut rx = rx;
    let reported = tokio::select! {
        r = &mut rx => Some(r),
        () = tokio::time::sleep(inner.cfg.timeout) => None,
    };
    let reported = match reported {
        Some(r) => r,
        None => {
            // Past the timeout: cancel the Python task and give it the grace
            // period to stop.
            drop(guard);
            lock(&inner.stats).timeouts += 1;
            let _ = tokio::time::timeout(inner.cfg.grace, rx).await;
            return Outcome::Timeout;
        }
    };
    guard.disarm();
    match reported {
        Ok((kind, value)) => match kind.as_str() {
            "ok" if value.as_deref() == Some("ack") => Outcome::Ack,
            "ok" => Outcome::Retry,
            "dropped" => Outcome::Dropped,
            "cancelled" => Outcome::Cancelled,
            _ => Outcome::Retry,
        },
        Err(_) => Outcome::Cancelled,
    }
}

/// The next pending row of a group at or after index `pos` of its rows,
/// oldest first; `pos` moves past rows that are no longer pending.
fn next_row(store: &Store, group: &str, adapter: usize, pos: &mut usize) -> Option<u64> {
    let seqs = store.by_group.get(group)?;
    while let Some(seq) = seqs.get(*pos) {
        let r = &store.rows[seq];
        if r.state == State::Pending && !r.acks.contains(&adapter) {
            return Some(*seq);
        }
        *pos += 1;
    }
    None
}

async fn worker(inner: Arc<Inner>, group: String, adapter: usize) {
    let wake = inner.wake(&group, adapter);
    let mut pos = 0_usize;
    let mut backoff = inner.cfg.retry_base;
    loop {
        if inner.closing.load(Ordering::SeqCst) {
            break;
        }
        let notified = wake.notified();
        let next = {
            let mut store = lock(&inner.store);
            let next = next_row(&store, &group, adapter, &mut pos);
            if let Some(seq) = next {
                // At receipt the engine already drops an ending sender's
                // messages; a row that became so meanwhile is dropped here.
                let row = &store.rows[&seq];
                if store.is_ending(&row.group, &row.sender) {
                    let msg_id = row.msg_id.clone();
                    if let Some(r) = store.rows.get_mut(&seq) {
                        r.state = State::Dropped;
                    }
                    store.audit.push((msg_id, "drop", "connection_ending", String::new()));
                    continue;
                }
            }
            next
        };
        let Some(seq) = next else {
            tokio::select! {
                () = notified => {}
                () = inner.closing_now.notified() => {}
            }
            continue;
        };
        inner.hit("before_hand_over").await;
        inner.running.fetch_add(1, Ordering::SeqCst);
        let outcome = hand_over(&inner, adapter, seq).await;
        if inner.running.fetch_sub(1, Ordering::SeqCst) == 1 {
            inner.idle.notify_waiters();
        }
        match outcome {
            Outcome::Ack | Outcome::Dropped => {
                let late = {
                    let mut store = lock(&inner.store);
                    let n_adapters = inner.adapters.len();
                    let (pending, group_, sender) = match store.rows.get(&seq) {
                        Some(r) => (r.state == State::Pending, r.group.clone(), r.sender.clone()),
                        None => (false, String::new(), String::new()),
                    };
                    if pending && matches!(outcome, Outcome::Ack) {
                        let row = store.rows.get_mut(&seq).expect("row");
                        row.acks.insert(adapter);
                        let latency = u64::try_from(row.received.elapsed().as_micros()).unwrap_or(u64::MAX);
                        let msg_id = row.msg_id.clone();
                        if row.acks.len() == n_adapters {
                            row.state = State::Done;
                        }
                        store.audit.push((msg_id, "deliver", "", inner.adapters[adapter].name.clone()));
                        let mut stats = lock(&inner.stats);
                        stats.latencies_us.push(latency);
                        stats.handed += 1;
                        None
                    } else if matches!(outcome, Outcome::Ack) && inner.cfg.late_ack_withdraw {
                        // Dropped while the adapter had it: whatever it kept
                        // goes back.
                        Some((group_, sender))
                    } else {
                        None
                    }
                };
                if let Some((g, s)) = late {
                    let a = &inner.adapters[adapter];
                    if a.withdraws {
                        let withdrawn = attach_timed(&inner, |py| -> PyResult<Vec<String>> {
                            let out = a.obj.bind(py).call_method1("withdraw", (g.as_str(), s.as_str()))?;
                            out.cast::<PyList>()?.iter().map(|m| m.extract()).collect()
                        });
                        if let Ok(ms) = withdrawn {
                            let mut store = lock(&inner.store);
                            for m in ms {
                                store.audit.push((m, "drop", "connection_ending", a.name.clone()));
                            }
                        }
                    }
                }
                backoff = inner.cfg.retry_base;
            }
            Outcome::Retry | Outcome::Timeout | Outcome::Cancelled => {
                lock(&inner.stats).retries += 1;
                if inner.closing.load(Ordering::SeqCst) {
                    break;
                }
                tokio::select! {
                    () = tokio::time::sleep(backoff) => {}
                    () = inner.closing_now.notified() => {}
                }
                backoff = (backoff * 2).min(inner.cfg.retry_cap);
            }
        }
    }
}

/// The Rust runtime, as Python sees it.
#[pyclass]
struct Runtime {
    inner: Arc<Inner>,
    started: Mutex<HashSet<(String, usize)>>,
}

fn rt() -> &'static tokio::runtime::Runtime {
    pyo3_async_runtimes::tokio::get_runtime()
}

impl Runtime {
    fn batched<'py>(
        &self,
        py: Python<'py>,
        work: impl FnOnce(&mut Store) -> Value + Send + 'static,
    ) -> PyResult<Bound<'py, PyAny>> {
        if self.inner.closing.load(Ordering::SeqCst) {
            return Err(PyRuntimeError::new_err("closed"));
        }
        let dispatch = lock(&self.inner.dispatch).clone().ok_or_else(|| PyRuntimeError::new_err("no dispatcher"))?;
        let fut = self.inner.event_loop.bind(py).call_method0("create_future")?;
        let handle = fut.clone().unbind();
        let inner = self.inner.clone();
        rt().spawn(async move {
            let value = work(&mut lock(&inner.store));
            let _ = dispatch.send(Job::Done(handle, value));
        });
        Ok(fut)
    }
}

#[pymethods]
impl Runtime {
    #[new]
    #[pyo3(signature = (adapters, *, timeout=5.0, grace=0.5, retry=0.01, retry_cap=0.5,
                        step_on_loop=true, late_ack_withdraw=true, start_check=true,
                        detach_on_lock=true, batch=true))]
    #[allow(clippy::too_many_arguments, clippy::fn_params_excessive_bools)]
    fn new(
        py: Python<'_>,
        adapters: Vec<Py<PyAny>>,
        timeout: f64,
        grace: f64,
        retry: f64,
        retry_cap: f64,
        step_on_loop: bool,
        late_ack_withdraw: bool,
        start_check: bool,
        detach_on_lock: bool,
        batch: bool,
    ) -> PyResult<Self> {
        let asyncio = py.import("asyncio")?;
        let event_loop = asyncio.call_method0("get_running_loop")?.unbind();
        let code = CString::new(BRIDGE).expect("no NUL");
        let bridge = PyModule::from_code(py, &code, c"boundary_spike/bridge.py", c"boundary_spike._bridge")?;
        let mut refs = Vec::new();
        for (i, a) in adapters.into_iter().enumerate() {
            let b = a.bind(py);
            let name = b.getattr("name").and_then(|n| n.extract()).unwrap_or_else(|_| format!("a{i}"));
            let withdraws = b.hasattr("withdraw")?;
            refs.push(AdapterRef { name, obj: a, withdraws });
        }
        let inner = Arc::new(Inner {
            store: Mutex::new(Store::default()),
            adapters: refs,
            event_loop,
            bridge: bridge.unbind(),
            wakes: Mutex::new(HashMap::new()),
            closing: AtomicBool::new(false),
            closing_now: Notify::new(),
            running: AtomicU64::new(0),
            idle: Notify::new(),
            live: AtomicU64::new(0),
            live_zero: Notify::new(),
            workers: Mutex::new(Vec::new()),
            failpoints: Mutex::new(HashMap::new()),
            stats: Mutex::new(Stats::default()),
            dispatch: Mutex::new(None),
            cfg: Config {
                timeout: Duration::from_secs_f64(timeout),
                grace: Duration::from_secs_f64(grace),
                retry_base: Duration::from_secs_f64(retry),
                retry_cap: Duration::from_secs_f64(retry_cap),
                step_on_loop,
                late_ack_withdraw,
                start_check,
                detach_on_lock,
                batch,
            },
        });
        if batch {
            let (dtx, drx) = std::sync::mpsc::channel();
            *lock(&inner.dispatch) = Some(dtx);
            let weak = Arc::downgrade(&inner);
            std::thread::Builder::new()
                .name("boundary-dispatch".into())
                .spawn(move || dispatcher(weak, drx))
                .map_err(|e| PyRuntimeError::new_err(e.to_string()))?;
        }
        let rt = Runtime { inner, started: Mutex::new(HashSet::new()) };
        // bind_deliverable: adapters that wait get the check.
        for a in &rt.inner.adapters {
            let b = a.obj.bind(py);
            if b.hasattr("bind_deliverable")? {
                let check = rt.deliverable_fn(py)?;
                b.call_method1("bind_deliverable", (check,))?;
            }
        }
        Ok(rt)
    }

    /// A message received in `group`: a pending row, handed to every adapter.
    fn receive(&self, py: Python<'_>, group: &str, sender: &str, instance: &str, msg_id: &str, body: Py<PyAny>) -> PyResult<u64> {
        if self.inner.closing.load(Ordering::SeqCst) {
            return Err(PyRuntimeError::new_err("closing"));
        }
        let inner = self.inner.clone();
        let (group_, sender_, instance_, msg_id_) =
            (group.to_owned(), sender.to_owned(), instance.to_owned(), msg_id.to_owned());
        let seq = py.detach(move || {
            let mut store = lock(&inner.store);
            store.next += 1;
            let seq = store.next;
            let ending = store.is_ending(&group_, &sender_);
            if ending {
                store.audit.push((msg_id_.clone(), "drop", "connection_ending", String::new()));
            }
            store.by_group.entry(group_.clone()).or_default().push(seq);
            store.rows.insert(
                seq,
                Row {
                    group: group_,
                    sender: sender_,
                    instance: instance_,
                    msg_id: msg_id_,
                    body,
                    state: if ending { State::Dropped } else { State::Pending },
                    acks: HashSet::new(),
                    received: Instant::now(),
                },
            );
            seq
        });
        for adapter in 0..self.inner.adapters.len() {
            let key = (group.to_owned(), adapter);
            let new = lock(&self.started).insert(key);
            if new {
                let inner = self.inner.clone();
                let g = group.to_owned();
                let handle = rt().spawn(worker(inner, g, adapter));
                lock(&self.inner.workers).push(handle);
            }
            self.inner.wake(group, adapter).notify_one();
        }
        Ok(seq)
    }

    /// The check an adapter that waits calls before handing over
    /// (`bind_deliverable`): `check(delivery) -> bool`.
    fn deliverable_fn<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyAny>> {
        let weak = Arc::downgrade(&self.inner);
        let f = PyCFunction::new_closure(
            py,
            None,
            None,
            move |args: &Bound<'_, PyTuple>, _k: Option<&Bound<'_, PyDict>>| -> PyResult<bool> {
                let py = args.py();
                let seq: u64 = args.get_item(0)?.get_item("seq")?.extract()?;
                let Some(inner) = weak.upgrade() else { return Ok(false) };
                if inner.cfg.detach_on_lock {
                    Ok(py.detach(|| Inner::deliverable_locked(&lock(&inner.store), seq)))
                } else {
                    Ok(Inner::deliverable_locked(&lock(&inner.store), seq))
                }
            },
        )?;
        Ok(f.into_any())
    }

    /// End a connection: an awaitable that resolves to the msg_ids the
    /// adapters withdrew.
    fn end_connection<'py>(&self, py: Python<'py>, group: String, identity: String) -> PyResult<Bound<'py, PyAny>> {
        let inner = self.inner.clone();
        pyo3_async_runtimes::tokio::future_into_py(py, async move {
            if inner.cfg.step_on_loop {
                let (tx, rx) = oneshot::channel::<PyResult<Vec<String>>>();
                Python::attach(|py| -> PyResult<()> {
                    let inner2 = inner.clone();
                    let tx = Mutex::new(Some(tx));
                    let (g, i) = (group.clone(), identity.clone());
                    let step = PyCFunction::new_closure(
                        py,
                        None,
                        None,
                        move |args: &Bound<'_, PyTuple>, _k: Option<&Bound<'_, PyDict>>| -> PyResult<()> {
                            let out = inner2.end_step(args.py(), &g, &i);
                            if let Some(tx) = lock(&tx).take() {
                                let _ = tx.send(out);
                            }
                            Ok(())
                        },
                    )?;
                    inner.event_loop.bind(py).call_method1("call_soon_threadsafe", (step,))?;
                    Ok(())
                })?;
                inner.hit("end_step_scheduled").await;
                rx.await.map_err(|_| PyRuntimeError::new_err("loop stopped"))?
            } else {
                inner.hit("end_step_scheduled").await;
                let inner2 = inner.clone();
                tokio::task::spawn_blocking(move || inner2.end_step_lock_first(&group, &identity))
                    .await
                    .map_err(|e| PyRuntimeError::new_err(e.to_string()))?
            }
        })
    }

    fn set_members(&self, py: Python<'_>, group: String, members: Vec<(String, String)>) {
        let inner = self.inner.clone();
        py.detach(move || {
            lock(&inner.store).members.insert(group, members);
        });
    }

    /// A store read, synchronous across the boundary (what a handler's
    /// `human_group` needs): the group's members.
    fn info(&self, py: Python<'_>, group: String) -> Vec<(String, String)> {
        let inner = self.inner.clone();
        py.detach(move || lock(&inner.store).members.get(&group).cloned().unwrap_or_default())
    }

    /// The same read as a Rust future Python awaits (a round trip through
    /// tokio, the way a call that does I/O would cross).
    fn info_async<'py>(&self, py: Python<'py>, group: String) -> PyResult<Bound<'py, PyAny>> {
        let inner = self.inner.clone();
        pyo3_async_runtimes::tokio::future_into_py(py, async move {
            Ok(lock(&inner.store).members.get(&group).cloned().unwrap_or_default())
        })
    }

    /// A runtime call that changes state (a send, an approval, a role):
    /// recorded, synchronous.
    fn op(&self, py: Python<'_>, name: String, group: String) -> PyResult<usize> {
        if self.inner.closing.load(Ordering::SeqCst) {
            return Err(PyRuntimeError::new_err("closed"));
        }
        let inner = self.inner.clone();
        Ok(py.detach(move || {
            let mut store = lock(&inner.store);
            store.ops.push((name, group));
            store.ops.len()
        }))
    }

    /// The same call as a Rust future.
    fn op_async<'py>(&self, py: Python<'py>, name: String, group: String) -> PyResult<Bound<'py, PyAny>> {
        if self.inner.closing.load(Ordering::SeqCst) {
            return Err(PyRuntimeError::new_err("closed"));
        }
        let inner = self.inner.clone();
        pyo3_async_runtimes::tokio::future_into_py(py, async move {
            let mut store = lock(&inner.store);
            store.ops.push((name, group));
            Ok(store.ops.len())
        })
    }

    /// `op_async` with its completion batched through the dispatcher: an
    /// asyncio future made on the loop, resolved with others in one
    /// callback, instead of a GIL acquisition per completion on a tokio
    /// thread.
    fn op_batched<'py>(&self, py: Python<'py>, name: String, group: String) -> PyResult<Bound<'py, PyAny>> {
        self.batched(py, move |store| {
            store.ops.push((name, group));
            Value::Int(store.ops.len())
        })
    }

    fn info_batched<'py>(&self, py: Python<'py>, group: String) -> PyResult<Bound<'py, PyAny>> {
        self.batched(py, move |store| Value::Members(store.members.get(&group).cloned().unwrap_or_default()))
    }

    fn ops(&self, py: Python<'_>) -> Vec<(String, String)> {
        let inner = self.inner.clone();
        py.detach(move || lock(&inner.store).ops.clone())
    }

    /// This machine leaves `group` (or was removed): its pending rows are
    /// dropped and nothing more from it is handed over. Synchronous and
    /// safe from inside that group's own handler: it never waits for the
    /// group's worker.
    fn leave(&self, py: Python<'_>, group: String) -> usize {
        let inner = self.inner.clone();
        py.detach(move || {
            let mut store = lock(&inner.store);
            store.left.insert(group.clone());
            let mut dropped = Vec::new();
            for row in store.rows.values_mut() {
                if row.group == group && row.state == State::Pending {
                    row.state = State::Dropped;
                    dropped.push(row.msg_id.clone());
                }
            }
            let n = dropped.len();
            for m in dropped {
                store.audit.push((m, "drop", "left", String::new()));
            }
            n
        })
    }

    /// Handlers started and not finished (cancelled ones included until
    /// they stop).
    fn live_handlers(&self) -> u64 {
        self.inner.live.load(Ordering::SeqCst)
    }

    /// Whether the caller is a handler this runtime started.
    fn in_handler(&self, py: Python<'_>) -> PyResult<bool> {
        self.inner.bridge.bind(py).getattr("in_handler")?.call0()?.extract()
    }

    /// Stop: no new hand-overs, running handlers get `flush` seconds, then
    /// they are cancelled and the workers stop. From inside a handler it
    /// only schedules that and returns (ADR-005).
    #[pyo3(signature = (flush=1.0))]
    fn aclose<'py>(&self, py: Python<'py>, flush: f64) -> PyResult<Bound<'py, PyAny>> {
        let from_handler = self.in_handler(py)?;
        let inner = self.inner.clone();
        let shutdown = async move {
            inner.closing.store(true, Ordering::SeqCst);
            inner.closing_now.notify_waiters();
            let deadline = Instant::now() + Duration::from_secs_f64(flush);
            while inner.running.load(Ordering::SeqCst) > 0 && Instant::now() < deadline {
                let idle = inner.idle.notified();
                let _ = tokio::time::timeout(Duration::from_millis(10), idle).await;
            }
            let handles: Vec<_> = lock(&inner.workers).drain(..).collect();
            for h in &handles {
                h.abort();
            }
            for h in handles {
                let _ = h.await;
            }
            // The cancelled handlers have to have stopped: aclose() never
            // returns while one still runs and could call back in.
            while inner.live.load(Ordering::SeqCst) > 0 {
                let zero = inner.live_zero.notified();
                let _ = tokio::time::timeout(Duration::from_millis(10), zero).await;
            }
        };
        if from_handler {
            rt().spawn(shutdown);
            pyo3_async_runtimes::tokio::future_into_py(py, async { Ok(false) })
        } else {
            pyo3_async_runtimes::tokio::future_into_py(py, async move {
                shutdown.await;
                Ok(true)
            })
        }
    }

    /// A Rust future Python can await and cancel: sleeps `secs` and returns
    /// "slept"; cancelled from Python, `dropped()` turns true.
    fn rust_sleep<'py>(&self, py: Python<'py>, secs: f64, flag: Py<RustFlag>) -> PyResult<Bound<'py, PyAny>> {
        struct SetOnDrop(Arc<AtomicBool>, bool);
        impl Drop for SetOnDrop {
            fn drop(&mut self) {
                if !self.1 {
                    self.0.store(true, Ordering::SeqCst);
                }
            }
        }
        let f = flag.borrow(py).0.clone();
        pyo3_async_runtimes::tokio::future_into_py(py, async move {
            let mut g = SetOnDrop(f, false);
            tokio::time::sleep(Duration::from_secs_f64(secs)).await;
            g.1 = true;
            Ok("slept")
        })
    }

    fn state(&self, py: Python<'_>, seq: u64) -> Option<&'static str> {
        py.detach(|| lock(&self.inner.store).rows.get(&seq).map(|r| r.state.name()))
    }

    fn audit(&self, py: Python<'_>) -> Vec<(String, &'static str, &'static str, String)> {
        py.detach(|| lock(&self.inner.store).audit.clone())
    }

    fn pending(&self, py: Python<'_>) -> usize {
        py.detach(|| lock(&self.inner.store).rows.values().filter(|r| r.state == State::Pending).count())
    }

    /// {latencies_us, gil_wait_us, handed, retries, timeouts}
    fn stats(&self, py: Python<'_>) -> PyResult<Py<PyDict>> {
        let (lat, gil, handed, retries, timeouts, batches) = py.detach(|| {
            let s = lock(&self.inner.stats);
            (s.latencies_us.clone(), s.gil_wait_us.clone(), s.handed, s.retries, s.timeouts, s.batches.clone())
        });
        let d = PyDict::new(py);
        d.set_item("latencies_us", lat)?;
        d.set_item("gil_wait_us", gil)?;
        d.set_item("handed", handed)?;
        d.set_item("retries", retries)?;
        d.set_item("timeouts", timeouts)?;
        d.set_item("batches", batches)?;
        Ok(d.unbind())
    }

    fn arm(&self, name: &str) {
        lock(&self.inner.failpoints).insert(name.to_owned(), Arc::new(Failpoint::default()));
    }

    fn reached<'py>(&self, py: Python<'py>, name: String) -> PyResult<Bound<'py, PyAny>> {
        let fp = self.inner.failpoint(&name).ok_or_else(|| PyRuntimeError::new_err("not armed"))?;
        pyo3_async_runtimes::tokio::future_into_py(py, async move {
            let notified = fp.reached.notified();
            if !fp.hit.load(Ordering::SeqCst) {
                notified.await;
            }
            Ok(())
        })
    }

    fn release(&self, name: &str) {
        if let Some(fp) = self.inner.failpoint(name) {
            fp.release.notify_one();
        }
    }
}

/// A flag a Rust future sets when it is dropped before finishing.
#[pyclass]
struct RustFlag(Arc<AtomicBool>);

#[pymethods]
impl RustFlag {
    #[new]
    fn new() -> Self {
        RustFlag(Arc::new(AtomicBool::new(false)))
    }

    fn dropped(&self) -> bool {
        self.0.load(Ordering::SeqCst)
    }
}

#[pymodule]
fn boundary_spike(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_class::<Runtime>()?;
    m.add_class::<RustFlag>()?;
    Ok(())
}
