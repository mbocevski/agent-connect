//! The watch on a stop, on the fake clock: each wait without a limit of its
//! own is held open, named, and given up on, and the stop ends once it goes.

use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use agentconnect_core::clock::FakeClock;
use tokio::task::JoinHandle;

use super::*;
use crate::data_dir::{DataDirLock, Holder};
use crate::log::{Collector, Record};
use crate::node::test_support::node_on;
use crate::platform::{ManualTimer, NativeTransport, TokioSpawn};

type Native = Node<NativeTransport, ManualTimer>;

async fn settle() {
    for _ in 0..100 {
        tokio::task::yield_now().await;
    }
}

fn just_before(limit: Duration) -> Duration {
    limit.checked_sub(Duration::from_millis(1)).unwrap()
}

/// A node whose stop is watched.
struct Watched {
    dir: tempfile::TempDir,
    node: Arc<Native>,
    timer: Arc<ManualTimer>,
    overdue: JoinHandle<String>,
    records: Arc<Mutex<Vec<Record>>>,
    _logged: tracing::subscriber::DefaultGuard,
}

fn watched() -> Watched {
    let records = Arc::new(Mutex::new(Vec::new()));
    let kept = Arc::clone(&records);
    let logged =
        tracing::subscriber::set_default(Collector::new(tracing::Level::INFO, move |record| {
            lock(&kept).push(record);
        }));
    let clock = Arc::new(FakeClock::new(Duration::from_secs(1_000)));
    let timer = Arc::new(ManualTimer::new(Arc::clone(&clock)));
    let (dir, node, _group) = node_on(clock, Arc::clone(&timer));
    let node = Arc::new(node);
    let overdue = tokio::spawn(node.stop_watch().overdue());
    Watched {
        dir,
        node,
        timer,
        overdue,
        records,
        _logged: logged,
    }
}

impl Watched {
    fn stop(&self) -> JoinHandle<()> {
        let node = Arc::clone(&self.node);
        tokio::spawn(async move { node.stop().await })
    }

    /// The lines named `event`.
    fn logged(&self, event: &str) -> usize {
        lock(&self.records)
            .iter()
            .filter(|r| r.event == event)
            .count()
    }

    /// The stop waits for `what`, and the watch says so in time.
    async fn names(&mut self, what: &str) {
        settle().await;
        self.timer.advance(just_before(STOP_WARN));
        settle().await;
        assert_eq!(self.logged("stop_waiting"), 0, "not before");
        self.timer.advance(Duration::from_millis(1));
        settle().await;
        assert_eq!(self.logged("stop_waiting"), 1, "warned once");
        assert!(!self.overdue.is_finished());
        self.timer
            .advance(STOP_GIVE_UP.checked_sub(STOP_WARN).unwrap());
        settle().await;
        assert_eq!(self.logged("stop_waiting"), 1);
        assert_eq!(self.logged("stop_overdue"), 1, "given up on");
        assert_eq!((&mut self.overdue).await.unwrap(), what);
    }
}

fn is_locked(dir: &Path) -> bool {
    DataDirLock::acquire(dir, Holder::Daemon, true).is_err()
}

/// A worker that doesn't end is named, the directory stays locked until it
/// does, and the stop then ends as any other.
#[tokio::test(flavor = "current_thread")]
async fn a_worker_that_holds_the_stop_is_named_and_the_directory_stays_locked() {
    let mut w = watched();
    // Counted, and deaf to the stop, as a worker blocked in one step is.
    let other = w.node.track_as("outbox").unwrap();
    let held = w.node.track_as("inbound").unwrap();
    let stopping = w.stop();
    w.names("the workers (inbound, outbox)").await;
    assert!(!stopping.is_finished(), "the stop goes on");
    assert!(is_locked(w.dir.path()));
    drop((other, held));
    settle().await;
    assert!(stopping.is_finished());
    assert!(!is_locked(w.dir.path()));
}

/// A call that has the databases, and doesn't let go of them.
#[tokio::test(flavor = "current_thread")]
async fn a_call_inside_the_store_is_named_and_the_directory_stays_locked() {
    let mut w = watched();
    let node = Arc::clone(&w.node);
    let lent = node.lend().unwrap();
    let stopping = w.stop();
    w.names("the calls inside the store").await;
    assert!(!stopping.is_finished(), "the stop goes on");
    assert!(is_locked(w.dir.path()));
    drop(lent);
    settle().await;
    assert!(stopping.is_finished());
    assert!(!is_locked(w.dir.path()));
}

/// A host's own step gets the time it has by itself first.
#[tokio::test(flavor = "current_thread")]
async fn a_step_with_a_limit_of_its_own_is_late_only_past_it() {
    let mut w = watched();
    w.node.stop_step(step::API_SERVER, Duration::from_secs(20));
    settle().await;
    w.timer.advance(Duration::from_secs(20));
    w.names(step::API_SERVER).await;
}

/// Steps that end in time, however many, are no reason to say anything. Nor
/// is a limit past what the clock can tell.
#[tokio::test(flavor = "current_thread")]
async fn steps_that_end_in_time_are_not_told_of() {
    let w = watched();
    settle().await;
    w.timer.advance(Duration::from_secs(3_600)); // no stop yet
    for _ in 0..10 {
        w.node.stop_step(step::HOST_CALLS, Duration::ZERO);
        settle().await;
        w.timer.advance(just_before(STOP_WARN));
        settle().await;
    }
    w.node.stop_step(step::FLUSH, Duration::MAX);
    settle().await;
    w.timer.advance(Duration::from_secs(3_600));
    settle().await;
    assert!(!w.overdue.is_finished());
    assert_eq!(w.logged("stop_waiting"), 0);
}

/// The names go with the work: what has ended isn't named.
#[tokio::test(flavor = "current_thread")]
async fn work_that_has_ended_is_not_named() {
    let w = watched();
    let spawn = TokioSpawn::new(tokio::runtime::Handle::current());
    w.node
        .spawn_worker(&spawn, "sas", || Box::pin(std::future::pending()));
    drop(w.node.track_as("flush"));
    assert_eq!(
        lock(&w.node.stopping.names).keys().collect::<Vec<_>>(),
        [&"sas"]
    );
    w.stop().await.unwrap();
    settle().await;
    w.timer.advance(Duration::from_secs(3_600));
    settle().await;
    assert!(!w.overdue.is_finished(), "the stop has ended");
    assert!(lock(&w.node.stopping.names).is_empty());
}

/// A stop that blocks its thread is given back once it is overdue, and
/// ends once it can; also on a runtime with a single worker.
#[test]
fn a_stop_that_blocks_is_given_back_once_overdue() {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(1)
        .build()
        .unwrap();
    let (under_way, mut began) = watch::channel(false);
    let (answer, disk) = std::sync::mpsc::channel::<()>();
    let stop = apart(runtime.handle(), async move {
        under_way.send_replace(true);
        disk.recv().unwrap();
    });
    // Its watch, in a task of its own as `Node.stop` has it.
    let watch = runtime.spawn(async move { began.wait_for(|b| *b).await.map(drop) });
    let stop = runtime
        .block_on(unless_overdue(stop, watch))
        .expect("still blocked");
    assert!(!stop.is_finished());
    answer.send(()).unwrap();
    let never = std::future::pending::<()>();
    assert!(runtime.block_on(unless_overdue(stop, never)).is_none());
}
