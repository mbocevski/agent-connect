//! The binding's threads and Python's exit.
//!
//! Python doesn't know the threads of the binding's runtime, so its exit
//! doesn't wait for them. Up to Python 3.13 one that asks for the GIL once
//! the interpreter finalises is ended where it stands: its frames unwind,
//! dropping Python objects without the GIL, and the process crashes. Later
//! versions stop the thread there for good, with whatever it holds.
//!
//! So each of them enters Python through [`attach`], and an `atexit`
//! callback ([`leave`]), which runs before Python finalises, waits for
//! those inside and lets no more in. A Python object one of them drops
//! later goes to `PyO3`'s list of objects to release, which touches no
//! interpreter.
//!
//! `PyO3` works that list off when something next enters the binding, which
//! an idle host may not do for long, while the objects may hold what others
//! wait for: a batch of messages, say. So what drops one without the GIL has
//! the list worked off right away ([`release_dropped`]).
//!
//! The callback then stops every node the host left open, and waits for the
//! stops under way, one whose awaitable was cancelled included: whatever
//! ended the host, its nodes let go of their data directories first.
//!
//! Both waits have a limit, so nothing holds the exit for good:
//!
//! - A stop that takes longer than [`STOPS`] is left behind, as a kill would
//!   leave it: the store is made for that.
//! - A thread still inside Python after [`THREADS`] (a log writer that
//!   blocks) is named on stderr, and the exit goes on: the host's own exit
//!   handlers, its output and its status count for more. Until Python 3.13 a
//!   crash is still possible then, if the thread comes back to Python in the
//!   moment the interpreter takes to finalise. By then the nodes are stopped.
//!   From 3.14 on Python leaves such a thread where it is.
//!
//! A process forked from the host has none of these threads, so its exit
//! waits for nothing and stops nothing ([`HOME`]).

use std::future::Future;
use std::pin::{Pin, pin};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Condvar, Mutex, MutexGuard, PoisonError, mpsc};
use std::time::Duration;

use pyo3::exceptions::PyRuntimeError;
use pyo3::prelude::*;
use pyo3::types::{PyDict, PyTuple, PyWeakrefReference};
use pyo3_async_runtimes::TaskLocals;
use pyo3_async_runtimes::generic::{self, ContextExt, Runtime};
use pyo3_async_runtimes::tokio::get_runtime;
use tokio::sync::Notify;

use crate::node::Node;
use crate::runtime::lock_attached;

/// How long the exit waits for the threads inside Python.
const THREADS: Duration = Duration::from_secs(5);

/// How long it waits for the nodes' stops after that: more than a stop
/// gives a handler that ignores its cancellation.
const STOPS: Duration = Duration::from_secs(10);

/// How long the exit waits at most for its line on stderr.
const LAST_WORDS: Duration = Duration::from_secs(1);

/// What a thread of the binding does in Python.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Doing {
    /// Hands deliveries and cancellations to the host's adapters.
    Adapters,
    /// Writes the nodes' log records to the host's logger.
    Logs,
    /// Reports an awaitable's end to its event loop.
    Reports,
    /// Releases the objects dropped without the GIL.
    Releases,
}

impl Doing {
    fn name(self) -> &'static str {
        match self {
            Self::Adapters => "the adapters' dispatcher",
            Self::Logs => "the log writer",
            Self::Reports => "an awaitable's report",
            Self::Releases => "the release of dropped objects",
        }
    }
}

struct Gate {
    state: Mutex<State>,
    left: Condvar,
}

struct State {
    /// The exit has begun: no thread enters any more.
    closed: bool,
    /// What the threads inside Python, or waiting for the GIL to be, do.
    inside: Vec<Doing>,
    /// The nodes' stops under way.
    stopping: usize,
}

static GATE: Gate = Gate::new();

/// Told once the gate closes, for [`begun`].
static BEGUN: Notify = Notify::const_new();

/// The process whose runtime has the binding's threads, by its id: the first
/// to open a node or to await the binding. 0 until then.
static HOME: AtomicU32 = AtomicU32::new(0);

/// The nodes opened, those gone since included until the next one opens.
static NODES: Mutex<Vec<Py<PyWeakrefReference>>> = Mutex::new(Vec::new());

impl Gate {
    const fn new() -> Self {
        Self {
            state: Mutex::new(State {
                closed: false,
                inside: Vec::new(),
                stopping: 0,
            }),
            left: Condvar::new(),
        }
    }

    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn enter(&self, doing: Doing) -> Option<Inside<'_>> {
        let mut state = self.state();
        if state.closed {
            return None;
        }
        state.inside.push(doing);
        Some(Inside(self, doing))
    }

    /// Lets no thread in from now on; whether those inside left `within`
    /// that time.
    fn close(&self, within: Duration) -> bool {
        self.state().closed = true;
        self.wait(within, |state| !state.inside.is_empty())
    }

    /// Whether every stop under way ended `within` that time.
    fn stopped(&self, within: Duration) -> bool {
        self.wait(within, |state| state.stopping > 0)
    }

    /// The names of what is still done inside Python, each once.
    fn busy(&self) -> Vec<&'static str> {
        let mut names: Vec<_> = self.state().inside.iter().map(|d| d.name()).collect();
        names.sort_unstable();
        names.dedup();
        names
    }

    fn wait(&self, within: Duration, busy: impl Fn(&State) -> bool) -> bool {
        let (_state, waited) = self
            .left
            .wait_timeout_while(self.state(), within, |state| busy(state))
            .unwrap_or_else(PoisonError::into_inner);
        !waited.timed_out()
    }

    fn stopping(&self) -> Stopping<'_> {
        self.state().stopping += 1;
        Stopping(self)
    }
}

/// A thread counted as inside, until this goes, by a panic too.
struct Inside<'a>(&'a Gate, Doing);

impl Drop for Inside<'_> {
    fn drop(&mut self) {
        let mut state = self.0.state();
        if let Some(i) = state.inside.iter().position(|d| *d == self.1) {
            state.inside.swap_remove(i);
        }
        drop(state);
        self.0.left.notify_all();
    }
}

/// A node's stop under way, until this goes: the exit waits for it.
pub(crate) struct Stopping<'a>(&'a Gate);

impl Drop for Stopping<'_> {
    fn drop(&mut self) {
        self.0.state().stopping -= 1;
        self.0.left.notify_all();
    }
}

/// Resolves once the interpreter is exiting: what waits for the host's event
/// loop needn't any more, as no loop runs by then.
pub(crate) async fn begun() {
    let mut told = pin!(BEGUN.notified());
    // Waiting before the look, so an exit that begins in between is heard.
    told.as_mut().enable();
    if !GATE.state().closed {
        told.await;
    }
}

/// Notes that this process starts the binding's threads, unless one did.
fn settle() {
    let id = std::process::id();
    let _ = HOME.compare_exchange(0, id, Ordering::Relaxed, Ordering::Relaxed);
}

/// Counts a node's stop as under way.
pub(crate) fn stopping() -> Stopping<'static> {
    GATE.stopping()
}

/// `node` as its host gets it, which the exit stops if the host doesn't.
pub(crate) fn opened(py: Python<'_>, node: Node) -> PyResult<Bound<'_, Node>> {
    settle();
    let node = Bound::new(py, node)?;
    let weak = PyWeakrefReference::new(&node)?.unbind();
    let mut nodes = lock_attached(py, &NODES);
    nodes.retain(|n| n.bind(py).upgrade().is_some());
    nodes.push(weak);
    drop(nodes);
    Ok(node)
}

/// Runs `f` in Python on one of the binding's own threads; `None`, with `f`
/// dropped, once the interpreter is exiting.
pub(crate) fn attach<R>(doing: Doing, f: impl FnOnce(Python<'_>) -> R) -> Option<R> {
    let _inside = GATE.enter(doing)?;
    Some(Python::attach(f))
}

/// Has the Python objects dropped so far without the GIL released, on a
/// thread of the runtime that may wait for it. Not once the interpreter is
/// exiting: they end with it.
pub(crate) fn release_dropped() {
    // Entering Python is what has `PyO3` release them.
    get_runtime().spawn_blocking(|| attach(Doing::Releases, |_| ()));
}

/// The `atexit` callback. Without the GIL while it waits: the threads
/// inside need it to leave.
#[pyfunction]
fn leave(py: Python<'_>) -> PyResult<()> {
    // Before any lock, which a thread may have held at the fork.
    if ![0, std::process::id()].contains(&HOME.load(Ordering::Relaxed)) {
        return Ok(());
    }
    let limits = limits();
    // First of all, so that a stop under way needn't wait for a loop.
    GATE.close(Duration::ZERO);
    BEGUN.notify_waiters();
    py.detach(|| GATE.close(limits.0));
    // Taken off the list first: what follows calls into Python.
    let nodes = std::mem::take(&mut *lock_attached(py, &NODES));
    for node in nodes {
        if let Some(node) = node.bind(py).upgrade_as::<Node>()? {
            node.borrow().stop_at_exit(py);
        }
    }
    py.detach(|| GATE.stopped(limits.1));
    // Those that left while the nodes stopped are out too.
    let stuck = GATE.busy();
    if !stuck.is_empty() {
        say_stuck(py, stuck.join(", "));
    }
    Ok(())
}

/// Says which threads the exit goes on without. On a thread of its own: the
/// stuck one may be what holds stderr.
fn say_stuck(py: Python<'_>, kinds: String) {
    let (said, all) = mpsc::channel::<()>();
    let _ = std::thread::Builder::new().spawn(move || {
        agentconnect_core::panic::write_stderr_line(&format!(
            "agentconnect: Python exits while a thread is still busy in it: {kinds}"
        ));
        drop(said);
    });
    py.detach(move || {
        let _ = all.recv_timeout(LAST_WORDS);
    });
}

/// The two waits' limits, which a test shortens.
fn limits() -> (Duration, Duration) {
    #[cfg(feature = "test-hooks")]
    if let Some(limit) = *LIMIT.lock().unwrap_or_else(PoisonError::into_inner) {
        return (limit, STOPS);
    }
    (THREADS, STOPS)
}

#[cfg(feature = "test-hooks")]
static LIMIT: Mutex<Option<Duration>> = Mutex::new(None);

/// **Tests only**: have the exit wait `secs` for the threads inside Python,
/// not [`THREADS`], so a test of a stuck one needn't wait it out. Only with
/// the `test-hooks` feature, which the release wheel leaves off.
#[cfg(feature = "test-hooks")]
#[pyfunction]
pub(crate) fn _exit_limit_for_testing(py: Python<'_>, secs: f64) {
    *lock_attached(py, &LIMIT) = Duration::try_from_secs_f64(secs).ok();
}

/// **Tests only**: an awaitable whose task outlives its report, which is
/// otherwise a matter of the threads' timing. Only with the `test-hooks`
/// feature, which the release wheel leaves off.
#[cfg(feature = "test-hooks")]
pub(crate) mod late {
    use std::future::{Future, poll_fn};
    use std::path::PathBuf;
    use std::pin::pin;
    use std::sync::{Mutex, PoisonError};
    use std::task::Poll;

    use pyo3::prelude::*;
    use pyo3_async_runtimes::tokio::get_runtime;

    use crate::runtime::lock_attached;

    /// What the next awaitable's task waits for.
    static UNTIL: Mutex<Option<PathBuf>> = Mutex::new(None);

    /// Have the task of the next awaitable made end only once something is
    /// written to the named pipe `fifo`: a test says so without a call into
    /// the binding, which would itself release what is due.
    #[pyfunction]
    pub(crate) fn _end_late_for_testing(py: Python<'_>, fifo: PathBuf) {
        *lock_attached(py, &UNTIL) = Some(fifo);
    }

    /// `fut`, held after its first step, which starts the awaitable's work,
    /// if one was asked for.
    pub(super) fn held<F: Future<Output = ()>>(fut: F) -> impl Future<Output = ()> {
        let until = UNTIL.lock().unwrap_or_else(PoisonError::into_inner).take();
        async move {
            let mut fut = pin!(fut);
            if let Some(fifo) = until {
                let first = poll_fn(|cx| Poll::Ready(fut.as_mut().poll(cx))).await;
                if first.is_ready() {
                    return;
                }
                let _ = get_runtime().spawn_blocking(|| std::fs::read(fifo)).await;
            }
            fut.await;
        }
    }
}

/// Have the interpreter's exit wait. Registered as the module loads, so it
/// runs after the callbacks of a host that imported it first.
pub(crate) fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    let leave = wrap_pyfunction!(leave, m)?;
    m.py()
        .import("atexit")?
        .call_method1("register", (leave,))
        .map(drop)
}

/// The binding's `tokio` runtime, whose blocking threads, the ones that
/// report an awaitable's end to the event loop, are counted as inside.
struct Reporting;

tokio::task_local! {
    /// The event loop and context of the awaitable a task runs for.
    static LOCALS: TaskLocals;
    /// Set in an awaitable's own task, which starts the one its work runs in.
    static OWN: ();
}

impl Runtime for Reporting {
    type JoinError = tokio::task::JoinError;
    type JoinHandle = tokio::task::JoinHandle<()>;

    /// An awaitable has two tasks, its own and the one it starts for the
    /// work. Its own ends last and drops its references to the awaitable
    /// without the GIL, maybe after the report was the last to enter Python:
    /// the awaitable, with its result, would stay until something else does.
    fn spawn<F>(fut: F) -> Self::JoinHandle
    where
        F: Future<Output = ()> + Send + 'static,
    {
        if OWN.try_with(|()| ()).is_ok() {
            return get_runtime().spawn(fut);
        }
        #[cfg(feature = "test-hooks")]
        let fut = late::held(fut);
        get_runtime().spawn(async move {
            OWN.scope((), fut).await;
            release_dropped();
        })
    }

    fn spawn_blocking<F>(f: F) -> Self::JoinHandle
    where
        F: FnOnce() + Send + 'static,
    {
        get_runtime().spawn_blocking(move || {
            if let Some(_inside) = GATE.enter(Doing::Reports) {
                f();
            }
        })
    }
}

impl ContextExt for Reporting {
    fn scope<F, R>(locals: TaskLocals, fut: F) -> Pin<Box<dyn Future<Output = R> + Send>>
    where
        F: Future<Output = R> + Send + 'static,
    {
        Box::pin(LOCALS.scope(locals, fut))
    }

    fn get_task_locals() -> Option<TaskLocals> {
        LOCALS.try_with(TaskLocals::clone).ok()
    }
}

/// The host's event loop as an awaitable's report sees it.
///
/// A host may close its loop before the work it no longer waits for ends:
/// nobody is left to have the result. The library would print the loop's
/// refusal as an error.
#[pyclass(frozen)]
struct HostLoop(Py<PyAny>);

#[pymethods]
impl HostLoop {
    fn create_future<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyAny>> {
        self.0.bind(py).call_method0("create_future")
    }

    /// What the loop's own method does, but for a closed loop's refusal,
    /// which is passed over. Any other is raised.
    #[pyo3(signature = (*args, **kwargs))]
    fn call_soon_threadsafe(
        &self,
        args: &Bound<'_, PyTuple>,
        kwargs: Option<&Bound<'_, PyDict>>,
    ) -> PyResult<()> {
        let py = args.py();
        let lp = self.0.bind(py);
        let Err(e) = lp.call_method("call_soon_threadsafe", args, kwargs) else {
            return Ok(());
        };
        let closed = || lp.call_method0("is_closed")?.is_truthy();
        if e.is_instance_of::<PyRuntimeError>(py) && closed().unwrap_or(false) {
            return Ok(());
        }
        Err(e)
    }
}

/// `fut` as an awaitable of the running event loop, whose end is reported
/// before the interpreter may exit. `RuntimeError` once it is exiting: the
/// end could never be reported.
pub(crate) fn future_into_py<F, T>(py: Python<'_>, fut: F) -> PyResult<Bound<'_, PyAny>>
where
    F: Future<Output = PyResult<T>> + Send + 'static,
    T: for<'py> IntoPyObject<'py> + Send + 'static,
{
    if GATE.state().closed {
        return Err(PyRuntimeError::new_err("the interpreter is exiting"));
    }
    settle();
    let host = HostLoop(pyo3_async_runtimes::get_running_loop(py)?.unbind());
    let locals = TaskLocals::new(Bound::new(py, host)?.into_any());
    generic::future_into_py_with_locals::<Reporting, _, T>(py, locals, fut)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_closed_gate_lets_no_thread_in() {
        let gate = Gate::new();
        drop(gate.enter(Doing::Logs).unwrap());
        assert!(gate.close(Duration::ZERO));
        assert!(gate.enter(Doing::Logs).is_none());
    }

    #[test]
    fn a_thread_that_stays_is_given_up_on() {
        let gate = Gate::new();
        let logs = gate.enter(Doing::Logs).unwrap();
        let reports = [(); 2].map(|()| gate.enter(Doing::Reports).unwrap());
        assert!(!gate.close(Duration::ZERO));
        assert_eq!(gate.busy(), ["an awaitable's report", "the log writer"]);
        drop(reports);
        assert_eq!(gate.busy(), ["the log writer"]);
        drop(logs);
        assert!(gate.close(Duration::ZERO));
        assert!(gate.busy().is_empty());
    }

    #[test]
    fn a_stop_under_way_is_waited_for_after_the_gate_closed() {
        let gate = Gate::new();
        let stop = gate.stopping();
        assert!(gate.close(Duration::ZERO), "a stop isn't inside Python");
        assert!(!gate.stopped(Duration::ZERO));
        drop(stop);
        assert!(gate.stopped(Duration::ZERO));
    }

    #[test]
    fn a_thread_that_panics_inside_is_counted_out() {
        let gate = Gate::new();
        let ran = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _inside = gate.enter(Doing::Reports).unwrap();
            panic!("inside");
        }));
        assert!(ran.is_err());
        assert!(gate.close(Duration::ZERO));
    }
}
