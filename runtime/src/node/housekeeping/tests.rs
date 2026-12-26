//! The node's housekeeping pass: the Python engine's passes replayed
//! (`testdata/runtime-housekeeping.json`), and what the pass holds to on
//! its own: its gates, the last-online note, the join ledger in memory,
//! and a failing step that fails no frame. The clock is fake; the
//! keystore's secrets are generated from the run's seed.

use std::collections::BTreeSet;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{Duration, UNIX_EPOCH};

use serde_json::Value;
use zeroize::Zeroizing;

use crate::node::test_support::{Native, node_on_keys, node_with, query};
use crate::platform::{
    FakeClock, KeyStore, KeyStoreError, ManualTimer, MemoryKeyStore, MemoryTransport, Peer,
    SqlValue, Storage as _, TokioSpawn, TokioTimer, TransportError,
};
use crate::relay::LOOK_EVERY;

/// The fixture's clock (`gen.START`).
const START: Duration = Duration::from_hours(482_136);

/// A keystore that can't delete the names in `deferred` now, as a locked
/// one can't.
#[derive(Default)]
struct Deferring {
    keys: MemoryKeyStore,
    deferred: Mutex<BTreeSet<String>>,
    /// Names it refuses outright, as a bad name is refused.
    refused: Mutex<BTreeSet<String>>,
    /// Runs once, inside the next deletion.
    deleting: Mutex<Option<Box<dyn FnOnce() + Send>>>,
}

impl KeyStore for Deferring {
    fn get(&self, name: &str) -> Result<Option<Zeroizing<Vec<u8>>>, KeyStoreError> {
        self.keys.get(name)
    }
    fn put(&self, name: &str, secret: &[u8]) -> Result<(), KeyStoreError> {
        self.keys.put(name, secret)
    }
    fn put_new(&self, name: &str, secret: &[u8]) -> Result<bool, KeyStoreError> {
        self.keys.put_new(name, secret)
    }
    fn delete(&self, name: &str) -> Result<bool, KeyStoreError> {
        let deleting = self.deleting.lock().unwrap().take();
        if let Some(run) = deleting {
            run();
        }
        if self.deferred.lock().unwrap().contains(name) {
            return Err(KeyStoreError::Backend("locked".into()));
        }
        if self.refused.lock().unwrap().contains(name) {
            return Err(KeyStoreError::Name);
        }
        self.keys.delete(name)
    }
}

struct World {
    dir: tempfile::TempDir,
    node: Native,
    group: String,
    clock: Arc<FakeClock>,
    keys: Arc<Deferring>,
}

fn world() -> World {
    let clock = Arc::new(FakeClock::new(START));
    let keys = Arc::new(Deferring::default());
    let (dir, node, group) = node_on_keys(
        Arc::clone(&clock),
        Arc::new(TokioTimer),
        Arc::clone(&keys) as Arc<dyn KeyStore>,
    );
    World {
        dir,
        node,
        group,
        clock,
        keys,
    }
}

impl World {
    /// The clock at `at`, in unix seconds, the time until then having passed.
    fn at(&self, at: i64) {
        self.jump(at);
        self.node.believe_clock();
    }

    /// The clock set to `at`, with no time having passed.
    fn jump(&self, at: i64) {
        self.clock
            .set(UNIX_EPOCH + Duration::from_secs(u64::try_from(at).unwrap()));
    }

    fn execute(&self, sql: &str, args: &[SqlValue]) {
        self.node.tx(|tx| tx.execute(sql, args).map(drop)).unwrap();
    }

    /// Every row of every table, to tell a pass that wrote nothing.
    fn everything(&self) -> Vec<(String, Vec<Vec<SqlValue>>)> {
        let tables: Vec<String> = query(
            &self.node,
            "SELECT name FROM sqlite_master WHERE type = 'table' ORDER BY 1",
        )
        .into_iter()
        .map(|r| match &r[0] {
            SqlValue::Text(t) => t.clone(),
            other => panic!("{other:?}"),
        })
        .collect();
        tables
            .into_iter()
            .map(|t| {
                let rows = query(&self.node, &format!("SELECT * FROM \"{t}\""));
                (t, rows)
            })
            .collect()
    }
}

fn json_of(v: &SqlValue) -> Value {
    match v {
        SqlValue::Null => Value::Null,
        SqlValue::Integer(n) => Value::from(*n),
        SqlValue::Real(f) => Value::from(*f),
        SqlValue::Text(t) => Value::from(t.as_str()),
        SqlValue::Blob(b) => Value::from(b.clone()),
    }
}

fn sql_of(v: &Value) -> SqlValue {
    match v {
        Value::Null => SqlValue::Null,
        Value::Number(n) => SqlValue::Integer(n.as_i64().unwrap()),
        Value::String(s) => SqlValue::Text(s.clone()),
        other => panic!("{other}"),
    }
}

fn seed(w: &World, statements: &Value) {
    for statement in statements.as_array().unwrap() {
        let args: Vec<SqlValue> = statement[1]
            .as_array()
            .unwrap()
            .iter()
            .map(sql_of)
            .collect();
        w.execute(statement[0].as_str().unwrap(), &args);
    }
}

/// The Python engine's passes, replayed on the node over the same fixture,
/// seed statements and clock: each pass reads back the same rows, leaves
/// the same secrets, and writes nothing where the Python's wrote nothing.
#[tokio::test(flavor = "current_thread")]
async fn the_passes_are_the_pythons() {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../testdata/runtime-housekeeping.json");
    let vectors: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    for case in vectors["cases"].as_array().unwrap() {
        let name = case["name"].as_str().unwrap();
        let w = world();
        assert_eq!(w.group, vectors["group"].as_str().unwrap());
        let secrets: Vec<&str> = case["secrets"].as_array().map_or_else(Vec::new, |s| {
            s.iter().map(|n| n.as_str().unwrap()).collect()
        });
        for secret in &secrets {
            w.keys
                .put(secret, &w.node.event_rng().array::<32>().unwrap())
                .unwrap();
        }
        *w.keys.deferred.lock().unwrap() =
            case["deferred"].as_array().map_or_else(BTreeSet::new, |d| {
                d.iter().map(|n| n.as_str().unwrap().to_owned()).collect()
            });
        if let Some(statements) = case.get("seed") {
            seed(&w, statements);
        }
        let recorded = &case["recorded"];
        let passes = case["passes"].as_array().unwrap();
        for (n, (pass, want)) in passes
            .iter()
            .zip(recorded["passes"].as_array().unwrap())
            .enumerate()
        {
            w.at(pass["at"].as_i64().unwrap());
            seed(&w, &pass["seed"]);
            let before = w.everything();
            w.node.housekeep().await;
            let unchanged = before == w.everything();
            assert_eq!(
                unchanged,
                want["unchanged"].as_bool().unwrap(),
                "{name} pass {n}: wrote nothing"
            );
            for q in recorded["queries"].as_array().unwrap() {
                let (table, sql) = (q[0].as_str().unwrap(), q[1].as_str().unwrap());
                let got: Vec<Vec<Value>> = query(&w.node, sql)
                    .iter()
                    .map(|r| r.iter().map(json_of).collect())
                    .collect();
                assert_eq!(
                    Value::from(got),
                    want["read"][table],
                    "{name} pass {n}: {table}"
                );
            }
            let held: Vec<&str> = secrets
                .iter()
                .copied()
                .filter(|s| w.keys.get(s).unwrap().is_some())
                .collect();
            assert_eq!(
                Value::from(held),
                want["secrets"],
                "{name} pass {n}: secrets"
            );
        }
        w.node.stop().await;
    }
}

fn attempts(w: &World) -> Vec<Vec<SqlValue>> {
    query(&w.node, "SELECT key FROM attempts WHERE key LIKE 'gate%'")
}

/// A burst of frames runs the trimming once a minute at most: a row past
/// the horizon stays through every pass within the minute, and the first
/// pass after it removes it. The ungated steps run every pass.
#[tokio::test(flavor = "current_thread")]
async fn a_burst_of_frames_trims_once_a_minute() {
    let w = world();
    let now = w.node.now_secs() + 30 * 86_400;
    w.at(now);
    w.node.housekeep().await;
    let old = now - crate::retention::HOP_MEMORY_SECS;
    w.execute(
        "INSERT INTO attempts (key, n, at) VALUES ('gate-old', 1, ?)",
        &[SqlValue::Integer(old - 1)],
    );
    w.execute(
        "INSERT INTO hops (group_id, msg_id, hop, at) VALUES (?, 'gate-hop', 1, ?)",
        &[SqlValue::Text(w.group.clone()), SqlValue::Integer(old)],
    );
    for second in 1..60 {
        w.at(now + second);
        w.node.housekeep().await;
        assert_eq!(attempts(&w).len(), 1, "within the minute: {second}");
    }
    assert_eq!(
        query(
            &w.node,
            "SELECT COUNT(*) FROM hops WHERE msg_id = 'gate-hop'"
        ),
        [[SqlValue::Integer(0)]],
        "hops go every pass"
    );
    w.at(now + 60);
    w.node.housekeep().await;
    assert_eq!(attempts(&w), Vec::<Vec<SqlValue>>::new(), "a minute on");
    w.node.stop().await;
}

/// A pass while the link is down doesn't note the mailbox as read; a
/// reconnect's drain notes it at once, and passes then note it at most once
/// a minute.
#[tokio::test(flavor = "current_thread")]
async fn the_mailbox_is_noted_as_read_at_most_once_a_minute() {
    let w = world();
    let last = || query(&w.node, "SELECT value FROM kv WHERE key = 'last_online'");
    let before = last();
    w.node.housekeep().await;
    assert_eq!(last(), before, "offline: not noted");
    let now = w.node.now_secs();
    w.node.note_online(true).unwrap();
    assert_eq!(last(), [[SqlValue::Text(now.to_string())]]);
    w.at(now + 30);
    w.node.note_online(false).unwrap();
    assert_eq!(
        last(),
        [[SqlValue::Text(now.to_string())]],
        "within the minute"
    );
    w.at(now + 60);
    w.node.note_online(false).unwrap();
    assert_eq!(last(), [[SqlValue::Text((now + 60).to_string())]]);
    w.node.stop().await;
}

/// While the link is up, the pass before a frame notes the mailbox as read
/// itself, at most once a minute: a node that stays connected has no
/// reconnect to note it.
#[tokio::test]
async fn a_pass_while_connected_notes_the_mailbox_once_a_minute() {
    use crate::inbound::Frames;
    use crate::node::outbox::tests::{incoming_peer, query};

    let clock = Arc::new(FakeClock::new(START));
    let (transport, mut incoming) =
        MemoryTransport::new(|_| Err(TransportError::Request("none".into())));
    let timer = Arc::new(ManualTimer::new(Arc::clone(&clock)));
    let (_dir, node, _group) = node_with(Arc::clone(&clock), timer, Arc::new(transport));
    let _peer = incoming_peer(&node, &mut incoming).await;
    let last = || query(&node, "SELECT value FROM kv WHERE key = 'last_online'");
    let at = |secs: i64| [[SqlValue::Text(secs.to_string())]];

    node.note_online(true).unwrap();
    let noted = node.now_secs();
    clock.advance(Duration::from_secs(59));
    Frames::housekeeping(&node).await;
    assert_eq!(last(), at(noted), "within the minute");
    clock.advance(Duration::from_secs(1));
    Frames::housekeeping(&node).await;
    assert_eq!(last(), at(noted + 60), "a minute on");
    node.stop().await;
}

/// A node on a clock and a timer the test moves, connected over a link that
/// can ping, its mailbox noted as read at [`START`] and, if `drained`, the
/// reconnect's drain handled. The relay's end comes last: it ends the link
/// when dropped.
async fn online(
    drained: bool,
) -> (
    tempfile::TempDir,
    Arc<crate::node::outbox::tests::Memory>,
    Arc<ManualTimer>,
    Peer,
) {
    let clock = Arc::new(FakeClock::new(START));
    let (transport, mut incoming) =
        MemoryTransport::new(|_| Err(TransportError::Request("none".into())));
    let timer = Arc::new(ManualTimer::new(Arc::clone(&clock)));
    let transport = Arc::new(transport.with_pings());
    let (dir, node, _group) = node_with(clock, Arc::clone(&timer), transport);
    let peer = crate::node::outbox::tests::incoming_peer(&node, &mut incoming).await;
    node.note_online(true).unwrap();
    if drained {
        crate::receive::Dispatching::caught_up(&node, node.link.connections());
    }
    assert_eq!(node.link_drained(), drained);
    (dir, Arc::new(node), timer, peer)
}

/// When `databases` say the mailbox was last read, in seconds after
/// [`START`].
fn online_after_start(databases: &crate::node::Databases) -> i64 {
    let rows = databases
        .store()
        .transaction(|tx| tx.query("SELECT value FROM kv WHERE key = 'last_online'", &[]))
        .unwrap();
    let SqlValue::Text(at) = &rows[0][0] else {
        panic!("{rows:?}")
    };
    at.parse::<i64>().unwrap() - i64::try_from(START.as_secs()).unwrap()
}

/// Let the tasks on this thread (the link, a node's workers) go on.
async fn settle() {
    for _ in 0..20 {
        tokio::task::yield_now().await;
    }
}

/// `secs` pass in which the relay answers the link's pings and sends nothing
/// else.
pub(in crate::node) async fn idle(timer: &ManualTimer, peer: &mut Peer, secs: u64) {
    for _ in 0..secs / LOOK_EVERY.as_secs() {
        settle().await;
        if peer.pings.try_recv().is_ok() {
            peer.traffic.add_received(1);
        }
        timer.advance(LOOK_EVERY);
    }
    settle().await;
}

/// Whether `noted` is a time the relay was heard shortly before `at`: a ping
/// goes out after 20 s of silence.
fn shortly_before(noted: i64, at: i64) -> bool {
    (at - 30..=at).contains(&noted)
}

/// Poll `worker` once: whether it still runs.
pub(in crate::node) fn runs<F: Future<Output = ()>>(worker: std::pin::Pin<&mut F>) -> bool {
    let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
    worker.poll(&mut cx).is_pending()
}

/// A node that stays connected and gets nothing notes the mailbox as read
/// every hour all the same: a kill leaves a time at most that old.
#[tokio::test(flavor = "current_thread")]
async fn an_idle_connected_node_notes_the_mailbox_every_hour() {
    let (_dir, node, timer, mut relay) = online(true).await;
    let databases = node.databases().unwrap();
    let mut worker = std::pin::pin!(node.online_worker());
    assert!(runs(worker.as_mut()));
    idle(&timer, &mut relay, 3595).await;
    assert!(runs(worker.as_mut()));
    assert_eq!(online_after_start(&databases), 0, "within the hour");
    for hour in 1..=2 {
        idle(&timer, &mut relay, 5).await;
        assert!(runs(worker.as_mut()));
        let noted = online_after_start(&databases);
        assert!(shortly_before(noted, hour * 3600), "hour {hour}: {noted}");
        idle(&timer, &mut relay, 3595).await;
    }
    assert_eq!(node.link.connections(), 1, "one connection all along");
}

/// [`Node::start`] runs that worker: a started node, connected and idle,
/// has the note in its store without having been stopped.
#[tokio::test(flavor = "current_thread")]
async fn a_started_idle_node_has_its_note_before_any_stop() {
    use crate::node::outbox::tests::{greeted, say};

    let clock = Arc::new(FakeClock::new(START));
    let (transport, mut incoming) =
        MemoryTransport::new(|_| Err(TransportError::Request("none".into())));
    let timer = Arc::new(ManualTimer::new(Arc::clone(&clock)));
    let transport = Arc::new(transport.with_pings());
    let (_dir, node, _group) = node_with(clock, Arc::clone(&timer), transport);
    let node = Arc::new(node);
    let databases = node.databases().unwrap();
    node.start(&TokioSpawn::new(tokio::runtime::Handle::current()));
    let (_, relay) = incoming.recv().await.unwrap();
    let mut relay = greeted(&node, relay).await;
    say(&relay, &serde_json::json!({"t": "drained"}));
    // The workers run on this thread: each yield lets them go on.
    for _ in 0..1000 {
        if node.link_drained() {
            break;
        }
        tokio::task::yield_now().await;
    }
    assert_eq!(online_after_start(&databases), 0, "the drain's note");
    idle(&timer, &mut relay, 3600).await;
    let noted = online_after_start(&databases);
    assert!(shortly_before(noted, 3600), "{noted}");
    node.stop().await;
}

/// A connection whose drain isn't handled hasn't read the mailbox: neither
/// the hour nor the stop notes it.
#[tokio::test(flavor = "current_thread")]
async fn an_undrained_mailbox_isnt_noted_as_read() {
    let (_dir, node, timer, mut relay) = online(false).await;
    let databases = node.databases().unwrap();
    {
        let mut worker = std::pin::pin!(node.online_worker());
        assert!(runs(worker.as_mut()));
        idle(&timer, &mut relay, 3600).await;
        assert!(runs(worker.as_mut()));
    }
    assert_eq!(online_after_start(&databases), 0, "the hour");
    node.stop().await;
    assert_eq!(online_after_start(&databases), 0, "the stop");
}

/// A machine that slept for days wakes with its link still up. The relay
/// wasn't heard meanwhile, so neither the worker, long due, nor a stop notes
/// the mailbox as read; once the relay answers, the next hour does.
#[tokio::test(flavor = "current_thread")]
async fn a_sleep_isnt_noted_as_online() {
    const DAYS: i64 = 8 * 86_400;
    for answers in [false, true] {
        let (_dir, node, timer, mut relay) = online(true).await;
        let databases = node.databases().unwrap();
        {
            let mut worker = std::pin::pin!(node.online_worker());
            assert!(runs(worker.as_mut()));
            settle().await;
            // Received just before the sleep, and seen only after it.
            relay.traffic.add_received(1);
            timer.advance(Duration::from_secs(DAYS.unsigned_abs()));
            settle().await;
            assert!(node.link_connected(), "nothing closed the link");
            assert!(runs(worker.as_mut()));
            assert_eq!(online_after_start(&databases), 0, "the worker");
            if answers {
                idle(&timer, &mut relay, 3600).await;
                assert!(runs(worker.as_mut()));
                let noted = online_after_start(&databases);
                assert!(shortly_before(noted, DAYS + 3600), "heard again: {noted}");
            }
        }
        node.stop().await;
        assert_eq!(online_after_start(&databases) > 0, answers, "the stop");
    }
}

/// What came before a machine slept for days, but is handled only once it is
/// awake, says that the relay was heard before the sleep, not after it: the
/// end of the reconnect's drain, and a frame on a connection long up.
#[tokio::test(flavor = "current_thread")]
async fn what_came_before_a_sleep_isnt_noted_as_online_after_it() {
    use crate::node::outbox::tests::{greeted, say};

    for drained_before in [true, false] {
        let clock = Arc::new(FakeClock::new(START));
        let (transport, mut incoming) =
            MemoryTransport::new(|_| Err(TransportError::Request("none".into())));
        let timer = Arc::new(ManualTimer::new(Arc::clone(&clock)));
        let transport = Arc::new(transport.with_pings());
        let (_dir, node, _group) = node_with(clock, Arc::clone(&timer), transport);
        let node = Arc::new(node);
        let databases = node.databases().unwrap();
        node.start(&TokioSpawn::new(tokio::runtime::Handle::current()));
        let (_, relay) = incoming.recv().await.unwrap();
        let mut relay = greeted(&node, relay).await;
        let drained = serde_json::json!({"t": "drained"});
        if drained_before {
            say(&relay, &drained);
            idle(&timer, &mut relay, 300).await;
            assert!(node.link_drained());
            say(&relay, &serde_json::json!({"t": "unknown"}));
        } else {
            settle().await;
            say(&relay, &drained);
        }
        relay.traffic.add_received(1);
        let asleep = node.now_secs() - i64::try_from(START.as_secs()).unwrap();
        timer.advance(Duration::from_hours(8 * 24));
        for _ in 0..1000 {
            tokio::task::yield_now().await;
        }
        assert!(node.link_drained(), "nothing closed the link");
        let noted = online_after_start(&databases);
        assert!(
            shortly_before(noted, asleep),
            "drained before: {drained_before}, asleep at {asleep}: {noted}"
        );
        node.stop().await;
    }
}

/// A node that keeps getting frames never has to ping, and its
/// mailbox is noted as read all the same; also on a host that can't ping,
/// where the link doesn't know when the relay was last heard.
#[tokio::test(flavor = "current_thread")]
async fn a_busy_node_notes_the_mailbox_as_it_goes() {
    use crate::node::outbox::tests::{greeted, say};

    for pings in [true, false] {
        let clock = Arc::new(FakeClock::new(START));
        let (transport, mut incoming) =
            MemoryTransport::new(|_| Err(TransportError::Request("none".into())));
        let timer = Arc::new(ManualTimer::new(Arc::clone(&clock)));
        let transport = if pings {
            transport.with_pings()
        } else {
            transport
        };
        let (_dir, node, _group) = node_with(clock, Arc::clone(&timer), Arc::new(transport));
        let node = Arc::new(node);
        let databases = node.databases().unwrap();
        node.start(&TokioSpawn::new(tokio::runtime::Handle::current()));
        let (_, relay) = incoming.recv().await.unwrap();
        let mut relay = greeted(&node, relay).await;
        say(&relay, &serde_json::json!({"t": "drained"}));
        for _ in 0..360 {
            settle().await;
            say(&relay, &serde_json::json!({"t": "unknown"}));
            relay.traffic.add_received(1);
            settle().await;
            timer.advance(LOOK_EVERY);
        }
        settle().await;
        assert!(relay.pings.try_recv().is_err(), "no need to ask");
        let noted = online_after_start(&databases);
        assert!(
            (1800 - 90..=1800).contains(&noted),
            "pings: {pings}: {noted}"
        );
        node.stop().await;
        let late = if pings { 30 } else { 90 };
        let noted = online_after_start(&databases);
        assert!((1800 - late..=1800).contains(&noted), "the stop: {noted}");
    }
}

/// A clean stop notes the mailbox as read, however long ago the last frame
/// came; a second stop, its link down, notes nothing.
#[tokio::test(flavor = "current_thread")]
async fn a_stop_notes_the_mailbox_as_read() {
    let (_dir, node, timer, mut relay) = online(true).await;
    let databases = node.databases().unwrap();
    idle(&timer, &mut relay, 3000).await;
    node.stop().await;
    let noted = online_after_start(&databases);
    assert!(shortly_before(noted, 3000), "{noted}");
    timer.advance(Duration::from_mins(5));
    node.stop().await;
    assert_eq!(online_after_start(&databases), noted, "already stopped");
}

/// The join ledger's expired entries go from the ledger held in memory
/// too, under its lock: a request id remembered until a time past no
/// longer counts as seen.
#[tokio::test(flavor = "current_thread")]
async fn the_join_ledger_in_memory_is_purged_with_the_store() {
    let w = world();
    let now = w.node.now_secs();
    let kp_ref = || {
        SqlValue::Text(agentconnect_core::encoding::b64(
            &w.node.event_rng().array::<32>().unwrap(),
        ))
    };
    w.execute(
        "INSERT INTO join_ledger (request_id, invite_id, kp_ref, forget_after) \
         VALUES ('gone', 'inv', ?, ?), ('kept', 'inv', ?, ?)",
        &[
            kp_ref(),
            SqlValue::Integer(now + 5),
            kp_ref(),
            SqlValue::Integer(now + 500),
        ],
    );
    let seen = |id: &str| {
        let databases = w.node.databases().unwrap();
        databases
            .store()
            .transaction(|tx| {
                w.node
                    .joins
                    .with_ledger(&*tx, |l| {
                        agentconnect_core::ledger::ReplayLedger::seen(l, id.as_bytes(), b"none")
                            .unwrap()
                    })
                    .map_err(|e| crate::platform::StorageError::Backend(format!("{e:?}")))
            })
            .unwrap()
    };
    assert!(seen("gone") && seen("kept"), "read from the store");
    w.at(now + 10);
    w.node.housekeep().await;
    assert!(!seen("gone"), "purged in memory");
    assert!(seen("kept"));
    assert_eq!(
        query(
            &w.node,
            "SELECT request_id FROM join_ledger WHERE invite_id = 'inv'"
        ),
        [[SqlValue::Text("kept".into())]]
    );
    w.node.stop().await;
}

/// The safety policy's retention prunes each group's violation counters by
/// that group's own window, read from its settings: a violation an hour's
/// window still holds stays past the default window, and goes past its
/// own.
#[tokio::test(flavor = "current_thread")]
async fn violations_are_pruned_by_their_groups_window() {
    let w = world();
    let now = w.node.now_secs();
    let mut hour = serde_json::Map::new();
    hour.insert("violation_window_secs".into(), Value::from(3600));
    let group = w.group.clone();
    w.node
        .tx(|tx| crate::store::policy::set_safety_overrides(tx, &group, &hour))
        .unwrap();
    w.node.violations().lock().unwrap().counted(
        &w.group,
        "ac:v0:peer",
        "rate_limited",
        now,
        10,
        3600,
    );
    let held = || w.node.violations().lock().unwrap().snapshot().len();
    w.at(now + 700);
    w.node.housekeep().await;
    assert_eq!(held(), 1, "past the default window, inside the group's");
    w.at(now + 3600);
    w.node.housekeep().await;
    assert_eq!(held(), 0, "past the group's window");
    w.node.stop().await;
}

/// A step that fails holds up no other: with the kept secrets' list
/// unreadable, an expired invite still expires, and the pass ends without
/// a failure for its caller to meet.
#[tokio::test(flavor = "current_thread")]
async fn a_failing_step_holds_up_no_other() {
    let w = world();
    let now = w.node.now_secs();
    w.execute(
        "INSERT INTO kv (key, value) VALUES ('secrets/kept', 'not a list')",
        &[],
    );
    w.execute(
        "INSERT INTO invites (invite_id, group_id, expires_at, max_uses, created_at) \
         VALUES ('gone', ?, ?, 1, ?)",
        &[
            SqlValue::Text(w.group.clone()),
            SqlValue::Integer(now - 1),
            SqlValue::Integer(now - 100),
        ],
    );
    w.node.housekeep().await;
    assert_eq!(
        query(
            &w.node,
            "SELECT status FROM invites WHERE invite_id = 'gone'"
        ),
        [[SqlValue::Text("expired".into())]]
    );
    w.node.stop().await;
}

/// A secret's name the keystore refuses is a bug: its invite doesn't end,
/// and its secret isn't kept for a later pass, which would refuse it again.
#[tokio::test(flavor = "current_thread")]
async fn a_refused_secret_name_ends_nothing() {
    let w = world();
    let now = w.node.now_secs();
    w.execute(
        "INSERT INTO invites (invite_id, group_id, expires_at, max_uses, created_at) \
         VALUES ('refused', ?, ?, 1, ?)",
        &[
            SqlValue::Text(w.group.clone()),
            SqlValue::Integer(now - 1),
            SqlValue::Integer(now - 100),
        ],
    );
    w.keys
        .refused
        .lock()
        .unwrap()
        .insert("invite/refused".into());
    w.node.housekeep().await;
    assert_eq!(
        query(
            &w.node,
            "SELECT status FROM invites WHERE invite_id = 'refused'"
        ),
        [[SqlValue::Text("open".into())]]
    );
    assert_eq!(
        query(
            &w.node,
            "SELECT COUNT(*) FROM kv WHERE key = 'secrets/kept'"
        ),
        [[SqlValue::Integer(0)]]
    );
    w.node.stop().await;
}

/// An ended invite's requests that can't be forgotten fail the step: the
/// invite has ended (its secret went), and the next pass forgets them.
#[tokio::test(flavor = "current_thread")]
async fn requests_that_cant_be_forgotten_fail_the_step_alone() {
    let w = world();
    let now = w.node.now_secs();
    w.execute(
        "INSERT INTO invites (invite_id, group_id, expires_at, max_uses, created_at) \
         VALUES ('ended', ?, ?, 1, ?)",
        &[
            SqlValue::Text(w.group.clone()),
            SqlValue::Integer(now - 1),
            SqlValue::Integer(now - 100),
        ],
    );
    w.execute("ALTER TABLE join_ledger RENAME TO join_ledger_away", &[]);
    w.node.housekeep().await;
    assert_eq!(
        query(
            &w.node,
            "SELECT status FROM invites WHERE invite_id = 'ended'"
        ),
        [[SqlValue::Text("expired".into())]]
    );
    w.node.stop().await;
}

/// The node parks no frame: the parked step finds none, and dropping them
/// changes nothing; whether a Welcome may still come is the node's answer.
#[tokio::test(flavor = "current_thread")]
async fn the_node_parks_nothing() {
    use crate::expire::Expiring as _;

    let w = world();
    let host = super::Housekeeper(&w.node);
    assert!(!host.parked());
    host.clear_parked();
    assert_eq!(
        host.may_join().unwrap(),
        crate::receive::Lookups::may_join(&w.node)
    );
    w.node.stop().await;
}

/// A group whose safety settings can't be read is pruned by the default
/// window, and the others' retention runs.
#[tokio::test(flavor = "current_thread")]
async fn unreadable_settings_take_the_defaults() {
    use crate::violations::Purging as _;

    let w = world();
    w.execute(
        "INSERT INTO group_safety (group_id, settings) VALUES (?, 'not json')",
        &[SqlValue::Text(w.group.clone())],
    );
    let host = super::Housekeeper(&w.node);
    assert_eq!(host.window(&w.group), super::DEFAULT_WINDOW);
    assert_eq!(
        host.transcript_retention_days(&w.group),
        super::DEFAULT_TRANSCRIPT_DAYS
    );
    w.node.stop().await;
}

/// A reconnect's drain notes the mailbox as read; one the store can't
/// write is logged and holds up nothing.
#[tokio::test(flavor = "current_thread")]
async fn a_drains_online_note_that_cant_be_written_is_logged() {
    let w = world();
    w.execute("ALTER TABLE kv RENAME TO kv_away", &[]);
    crate::receive::Dispatching::note_online(&w.node);
    w.execute("ALTER TABLE kv_away RENAME TO kv", &[]);
    crate::receive::Dispatching::note_online(&w.node);
    assert_eq!(
        query(&w.node, "SELECT COUNT(*) FROM kv WHERE key = 'last_online'"),
        [[SqlValue::Integer(1)]]
    );
    w.node.stop().await;
}

/// Joins `ended` (ended as each status says) and `pending`, each with its
/// secret in the keystore, generated from the run's seed.
fn joins_with_secrets(w: &World, joins: &[(&str, &str)]) {
    joins_with_secrets_in(&w.node, &w.keys, joins);
}

fn joins_with_secrets_in(node: &Native, keys: &Deferring, joins: &[(&str, &str)]) {
    let now = node.now_secs();
    for (invite_id, status) in joins {
        node.tx(|tx| {
            tx.execute(
                "INSERT INTO joins (invite_id, meta, display_name, created_at, status) \
             VALUES (?, '{}', 'Bob', ?, ?)",
                &[
                    SqlValue::Text((*invite_id).into()),
                    SqlValue::Integer(now),
                    SqlValue::Text((*status).into()),
                ],
            )
            .map(drop)
        })
        .unwrap();
        keys.put(
            &format!("join/{invite_id}"),
            &node.event_rng().array::<32>().unwrap(),
        )
        .unwrap();
    }
}

fn has_secret(w: &World, name: &str) -> bool {
    w.keys.get(name).unwrap().is_some()
}

fn kept_secrets(w: &World) -> Vec<Vec<SqlValue>> {
    query(&w.node, "SELECT value FROM kv WHERE key = 'secrets/kept'")
}

/// The secrets of joins that ended go (`_forget_join_secrets`, SPEC §6.3):
/// a joined, a failed and an expired join's. A pending join's stays, so
/// its Welcome can still be opened. Regression: the node answered the
/// joins' seam and deleted none.
#[tokio::test(flavor = "current_thread")]
async fn the_secrets_of_ended_joins_go_and_a_pending_joins_stays() {
    let w = world();
    joins_with_secrets(
        &w,
        &[
            ("joined", "joined"),
            ("failed", "failed"),
            ("expired", "expired"),
            ("pending", "pending"),
        ],
    );
    crate::journal::Bare::forget_join_secrets(&w.node).unwrap();
    for ended in ["joined", "failed", "expired"] {
        assert!(!has_secret(&w, &format!("join/{ended}")), "{ended}: gone");
    }
    assert!(has_secret(&w, "join/pending"), "a pending join's stays");
    assert_eq!(kept_secrets(&w), Vec::<Vec<SqlValue>>::new());
    w.node.stop().await;
}

/// A secret the keystore can't delete now (locked, unavailable) is kept
/// for a later housekeeping pass, in `secrets/kept`, and the others still
/// go; that pass deletes it once the keystore can. A name the keystore
/// refuses is a bug: it is answered, as `_forget_secret` raises it.
#[tokio::test(flavor = "current_thread")]
async fn an_ended_joins_secret_the_keystore_cant_delete_is_kept_for_later() {
    let w = world();
    joins_with_secrets(&w, &[("locked", "joined"), ("other", "failed")]);
    w.keys.deferred.lock().unwrap().insert("join/locked".into());
    crate::journal::Bare::forget_join_secrets(&w.node).unwrap();
    assert!(has_secret(&w, "join/locked"), "kept in the keystore");
    assert!(!has_secret(&w, "join/other"), "the other goes");
    assert_eq!(
        kept_secrets(&w),
        [[SqlValue::Text(r#"["join/locked"]"#.into())]]
    );

    w.keys.deferred.lock().unwrap().clear();
    w.node.housekeep().await;
    assert!(!has_secret(&w, "join/locked"), "the later pass deletes it");
    assert_eq!(kept_secrets(&w), [[SqlValue::Text("[]".into())]]);

    joins_with_secrets(&w, &[("refused", "joined")]);
    w.keys.refused.lock().unwrap().insert("join/refused".into());
    assert!(crate::journal::Bare::forget_join_secrets(&w.node).is_err());
    assert_eq!(kept_secrets(&w), [[SqlValue::Text("[]".into())]]);
    w.node.stop().await;
}

/// A name kept for later whose join can't be read stays on the list, with
/// its secret: a join may need it. An invite's own name needs no join.
#[tokio::test(flavor = "current_thread")]
async fn a_kept_secret_whose_join_cant_be_read_stays() {
    let w = world();
    joins_with_secrets(&w, &[("ended", "failed")]);
    w.keys
        .put("invite/ended", &w.node.event_rng().array::<32>().unwrap())
        .unwrap();
    w.execute(
        "INSERT INTO kv (key, value) VALUES ('secrets/kept', ?)",
        &[SqlValue::Text(r#"["invite/ended", "join/ended"]"#.into())],
    );
    w.execute("ALTER TABLE joins RENAME TO joins_away", &[]);
    w.node.housekeep().await;
    w.execute("ALTER TABLE joins_away RENAME TO joins", &[]);
    assert!(has_secret(&w, "join/ended"));
    assert!(!has_secret(&w, "invite/ended"));
    assert_eq!(
        kept_secrets(&w),
        [[SqlValue::Text(r#"["join/ended"]"#.into())]]
    );
    w.node.housekeep().await;
    assert!(!has_secret(&w, "join/ended"));
    assert_eq!(kept_secrets(&w), [[SqlValue::Text("[]".into())]]);
    w.node.stop().await;
}

/// A name another worker keeps while a pass deletes the ones before it stays
/// on the list. Regression: the pass wrote back the list it had read, and
/// the new name's secret was never deleted.
#[tokio::test(flavor = "current_thread")]
async fn a_name_kept_during_a_pass_isnt_lost() {
    let w = world();
    let node = Arc::new(w.node);
    joins_with_secrets_in(&node, &w.keys, &[("first", "failed")]);
    node.tx(|tx| crate::store::kv::set(tx, "secrets/kept", r#"["join/first"]"#))
        .unwrap();
    w.keys.deferred.lock().unwrap().insert("invite/late".into());
    let other = Arc::clone(&node);
    *w.keys.deleting.lock().unwrap() = Some(Box::new(move || {
        other.forget_secret("invite/late").unwrap();
    }));
    node.housekeep().await;
    assert_eq!(
        query(&node, "SELECT value FROM kv WHERE key = 'secrets/kept'"),
        [[SqlValue::Text(r#"["invite/late"]"#.into())]]
    );
    node.stop().await;
}

/// The connect worker runs what follows a connect once the link is up:
/// here its housekeeping pass, which closes an open invite past its
/// expiry. Its relay answers no REST call, so the joins' check and the
/// abandoning ask and change nothing.
#[tokio::test(flavor = "current_thread")]
async fn the_connect_worker_runs_once_the_link_is_up() {
    let (_dir, node, group, _peer) = crate::node::outbox::tests::connected().await;
    let now = node.now_secs();
    node.tx(|tx| {
        tx.execute(
            "INSERT INTO invites (invite_id, group_id, expires_at, max_uses, created_at) \
             VALUES ('old', ?, ?, 1, ?)",
            &[
                SqlValue::Text(group.clone()),
                SqlValue::Integer(now - 1),
                SqlValue::Integer(now - 100),
            ],
        )
        .map(drop)
    })
    .unwrap();
    let node = std::sync::Arc::new(node);
    let worker = {
        let node = std::sync::Arc::clone(&node);
        tokio::spawn(async move { node.connect_worker().await })
    };
    let expired = || {
        crate::node::outbox::tests::query(
            &node,
            "SELECT status FROM invites WHERE invite_id = 'old'",
        ) == [[SqlValue::Text("expired".into())]]
    };
    // The worker runs on this thread: each yield lets it go on.
    for _ in 0..1000 {
        if expired() {
            break;
        }
        tokio::task::yield_now().await;
    }
    assert!(expired(), "the connect's housekeeping ran");
    worker.abort();
}

/// The relay answers every invite `exhausted`, first seen closed at `seen` if
/// the store keeps no time; the rest is the node's own, except that `join_status` lets a Welcome commit
/// the join (on the inbound worker, as on a reconnect's drain) right after
/// it read it, when `racing`.
struct Closed<'a> {
    host: super::Housekeeper<'a, crate::platform::NativeTransport, TokioTimer>,
    seen: &'a str,
    racing: bool,
}

impl crate::joins::check::CheckJoinsHost for Closed<'_> {
    fn now(&self) -> i64 {
        self.host.now()
    }
    fn kv_get(&self, key: &str) -> Result<Option<String>, crate::inbound::Failure> {
        let kept = self.host.kv_get(key)?;
        if kept.is_none() && key.starts_with("join_closed/") {
            return Ok(Some(self.seen.into()));
        }
        Ok(kept)
    }
    fn kv_set(&self, key: &str, value: &str) -> Result<(), crate::inbound::Failure> {
        self.host.kv_set(key, value)
    }
    fn pending_joins(&self) -> Result<Vec<crate::expire::PendingJoin>, crate::inbound::Failure> {
        crate::joins::check::CheckJoinsHost::pending_joins(&self.host)
    }
    fn invite_meta<'a>(
        &'a self,
        _: &'a str,
    ) -> crate::inbound::BoxFuture<'a, Result<crate::pyjson::Json, crate::relay::RelayError>> {
        let closed = crate::pyjson::Json::Object(vec![(
            "status".into(),
            crate::pyjson::Json::String("exhausted".into()),
        )]);
        Box::pin(async move { Ok(closed) })
    }
    fn join_status(
        &self,
        invite_id: &str,
    ) -> Result<Option<(String, Option<String>)>, crate::inbound::Failure> {
        let read = self.host.join_status(invite_id);
        if self.racing {
            self.host
                .0
                .tx(|tx| crate::store::invites::finish_join(tx, invite_id, "joined", Some("g-1")))
                .unwrap();
        }
        read
    }
    fn fail_join(
        &self,
        invite_id: &str,
        status: &str,
        data: crate::pyjson::Json,
    ) -> Result<bool, crate::inbound::Failure> {
        self.host.fail_join(invite_id, status, data)
    }
    fn forget_secret(&self, name: &str) -> Result<(), crate::inbound::Failure> {
        self.host.forget_secret(name)
    }
}

fn pending_join(node: &Native, keys: &MemoryKeyStore, id: &str) {
    node.tx(|tx| crate::store::invites::add_join(tx, id, &crate::pyjson::Json::Null, "me", 1))
        .unwrap();
    let secret = agentconnect_core::rng::Rng::for_test(&format!("join-secret/{id}"))
        .array::<32>()
        .unwrap();
    keys.put(&format!("join/{id}"), &secret).unwrap();
}

/// A Welcome that joins the group between the check's read of the join and
/// its fail (the inbound worker draining it on the same reconnect) wins:
/// the join stays joined with its group, its secret isn't forgotten by the
/// check, and the human isn't told it failed. Regression: the fail was an
/// unconditional update, so a joined join became failed with no group and
/// the human got the already-used warning about a group they are in.
#[tokio::test(flavor = "current_thread")]
async fn a_welcome_between_the_checks_read_and_its_fail_wins() {
    let keys = Arc::new(MemoryKeyStore::new());
    let (_dir, node, _) = node_on_keys(
        Arc::new(FakeClock::new(START)),
        Arc::new(TokioTimer),
        Arc::clone(&keys) as Arc<dyn KeyStore>,
    );
    pending_join(&node, &keys, "inv-x");
    let racing = Closed {
        host: super::Housekeeper(&node),
        seen: "0",
        racing: true,
    };
    let now = node.now_secs();
    crate::joins::check::check_joins(&racing, Some(now))
        .await
        .unwrap();
    assert_eq!(
        query(
            &node,
            "SELECT status, group_id FROM joins WHERE invite_id = 'inv-x'"
        ),
        [[
            SqlValue::Text("joined".into()),
            SqlValue::Text("g-1".into())
        ]]
    );
    assert_eq!(
        query(
            &node,
            "SELECT COUNT(*) FROM events WHERE type = 'join_failed'"
        ),
        [[SqlValue::Integer(0)]]
    );
    assert!(
        keys.get("join/inv-x").unwrap().is_some(),
        "not the check's to forget"
    );
}

/// The joins that failed, and what the human was told of the last one.
fn failed_joins(node: &Native) -> (Vec<String>, serde_json::Value) {
    let texts = |sql: &str| -> Vec<String> {
        query(node, sql)
            .into_iter()
            .map(|row| match &row[0] {
                SqlValue::Text(text) => text.clone(),
                other => panic!("a text: {other:?}"),
            })
            .collect()
    };
    let failed = texts("SELECT invite_id FROM joins WHERE status = 'failed' ORDER BY invite_id");
    let told = texts("SELECT data FROM events WHERE type = 'join_failed' ORDER BY rowid");
    assert_eq!(told.len(), failed.len(), "each is told of once");
    let last = told
        .last()
        .map_or_default(|data| serde_json::from_str(data).unwrap());
    (failed, last)
}

/// A kept first sight that can't be right counts as first seen closed now: one
/// that isn't a number (store damage), and one in the future (the clock was
/// ahead when it was kept, and was put right since). The join ends 60 seconds
/// later and not before, and the human gets the warning that its invite was
/// already used (SPEC §4.3). The joins after it are checked as ever.
/// Regression: every check skipped the first, and the second waited for a time
/// that didn't come, so the join ended as expired much later, with no warning.
#[tokio::test(flavor = "current_thread")]
async fn a_wrong_kept_time_counts_from_now_and_the_human_is_warned() {
    let next_year = (START + Duration::from_hours(24 * 365)).as_secs();
    let a_second_on = START.as_secs() + 1;
    for kept in ["soon", &next_year.to_string(), &a_second_on.to_string()] {
        let keys = Arc::new(MemoryKeyStore::new());
        let clock = Arc::new(FakeClock::new(START));
        let (_dir, node, _) = node_on_keys(
            Arc::clone(&clock),
            Arc::new(TokioTimer),
            Arc::clone(&keys) as Arc<dyn KeyStore>,
        );
        pending_join(&node, &keys, "bad");
        pending_join(&node, &keys, "good");
        node.tx(|tx| crate::store::kv::set(tx, "join_closed/bad", kept))
            .unwrap();
        let host = Closed {
            host: super::Housekeeper(&node),
            seen: "0",
            racing: false,
        };
        let start = node.now_secs();
        for (passed, due, ended) in [
            (0, Some(start + 60), vec!["good"]),
            (59, Some(start + 60), vec!["good"]),
            (1, None, vec!["bad", "good"]),
        ] {
            clock.advance(Duration::from_secs(passed));
            let now = node.now_secs();
            let after = now - start;
            let again = crate::joins::check::check_joins(&host, Some(now))
                .await
                .unwrap();
            assert_eq!(again, due, "{kept}: when to check again, {after} s on");
            assert_eq!(failed_joins(&node).0, ended, "{kept}: {after} s on");
        }
        assert!(keys.get("join/bad").unwrap().is_none(), "its secret went");
        let told = failed_joins(&node).1;
        assert_eq!(told["invite_id"], "bad");
        assert_eq!(told["reason"], "invite_used");
        assert_eq!(
            told["warning"],
            "This invite was already used or revoked. If you didn't expect this, the link may \
             have been intercepted. Tell the sender."
        );
    }
}

/// The same holds where the relay refuses a join sent again: a kept time that
/// can be right stays, and any other is kept anew.
#[tokio::test(flavor = "current_thread")]
async fn a_refused_join_waits_from_a_kept_time_that_can_be_right() {
    let keys = Arc::new(MemoryKeyStore::new());
    let (_dir, node, _) = node_on_keys(
        Arc::new(FakeClock::new(START)),
        Arc::new(TokioTimer),
        Arc::clone(&keys) as Arc<dyn KeyStore>,
    );
    pending_join(&node, &keys, "inv-x");
    let now = node.now_secs();
    for (kept, since) in [
        ("soon".to_owned(), now),
        ((now + 1).to_string(), now),
        (now.to_string(), now),
        ((now - 1).to_string(), now - 1),
    ] {
        let (due, stored) = node
            .tx(|tx| {
                crate::store::kv::set(tx, "join_closed/inv-x", &kept)?;
                let due = crate::joins::check::await_welcome(tx, "inv-x", now)?;
                Ok((due, crate::store::kv::get(tx, "join_closed/inv-x")?))
            })
            .unwrap();
        assert_eq!(due, Some(since + 60), "kept {kept}");
        assert_eq!(stored, Some(since.to_string()), "kept {kept}");
    }
}

/// A clock put back by two seconds while a join waits, as time synchronisation
/// does, starts its 60 seconds again, once: they run from then on, and the join
/// ends.
#[tokio::test(flavor = "current_thread")]
async fn a_clock_put_back_a_little_doesnt_keep_a_join_from_ending() {
    let keys = Arc::new(MemoryKeyStore::new());
    let clock = Arc::new(FakeClock::new(START));
    let (_dir, node, _) = node_on_keys(
        Arc::clone(&clock),
        Arc::new(TokioTimer),
        Arc::clone(&keys) as Arc<dyn KeyStore>,
    );
    pending_join(&node, &keys, "inv-x");
    let start = node.now_secs();
    node.tx(|tx| crate::store::kv::set(tx, "join_closed/inv-x", &start.to_string()))
        .unwrap();
    let host = Closed {
        host: super::Housekeeper(&node),
        seen: "0",
        racing: false,
    };
    // Back by two seconds right after it was kept, then on: it ends 60 s after
    // the first check that saw the clock put back.
    for (at, due) in [
        (-2, Some(start + 58)),
        (0, Some(start + 58)),
        (30, Some(start + 58)),
        (57, Some(start + 58)),
        (58, None),
    ] {
        let now = u64::try_from(start + at).unwrap();
        clock.set(std::time::UNIX_EPOCH + Duration::from_secs(now));
        let again = crate::joins::check::check_joins(&host, Some(start + at))
            .await
            .unwrap();
        assert_eq!(again, due, "{at} s on");
        assert_eq!(failed_joins(&node).0.is_empty(), due.is_some(), "{at} s on");
    }
}

/// The expiry pass ends a join only while it is still pending: one a
/// Welcome joined after the pass listed it (on the inbound worker, now that
/// a connect runs the pass on its own worker) keeps its status and group,
/// and nothing failed is told of it.
#[tokio::test(flavor = "current_thread")]
async fn the_expiry_pass_leaves_a_join_a_welcome_ended_meanwhile() {
    use crate::expire::Expiring as _;
    let keys = Arc::new(MemoryKeyStore::new());
    let (_dir, node, _) = node_on_keys(
        Arc::new(FakeClock::new(START)),
        Arc::new(TokioTimer),
        Arc::clone(&keys) as Arc<dyn KeyStore>,
    );
    pending_join(&node, &keys, "inv-x");
    pending_join(&node, &keys, "inv-y");
    node.tx(|tx| crate::store::invites::finish_join(tx, "inv-x", "joined", Some("g-1")))
        .unwrap();
    let host = super::Housekeeper(&node);
    let told = || query(&node, "SELECT data FROM events WHERE type = 'join_failed'").len();
    host.expire_join("inv-x").unwrap();
    assert_eq!(told(), 0, "joined meanwhile");
    host.expire_join("inv-y").unwrap();
    assert_eq!(told(), 1);
    assert_eq!(
        query(
            &node,
            "SELECT invite_id, status, group_id FROM joins ORDER BY invite_id"
        ),
        [
            [
                SqlValue::Text("inv-x".into()),
                SqlValue::Text("joined".into()),
                SqlValue::Text("g-1".into())
            ],
            [
                SqlValue::Text("inv-y".into()),
                SqlValue::Text("expired".into()),
                SqlValue::Null
            ]
        ]
    );
}

/// A connect whose joins can't be checked still goes on to the invites an
/// earlier run left registering, and one whose invites can't be read
/// either still ran its housekeeping: each failure is logged by its kind
/// alone and holds up nothing after it.
#[tokio::test]
async fn a_connects_failing_check_holds_up_nothing_after_it() {
    let records = crate::node::test_support::log_records();
    let w = world();
    let now = w.node.now_secs();
    w.execute(
        "INSERT INTO invites (invite_id, group_id, expires_at, max_uses, created_at) \
         VALUES ('ended', ?, ?, 1, ?)",
        &[
            SqlValue::Text(w.group.clone()),
            SqlValue::Integer(now - 1),
            SqlValue::Integer(now - 100),
        ],
    );
    // A row of its registering invites that doesn't read.
    w.execute(
        "INSERT INTO invites (invite_id, group_id, expires_at, max_uses, created_at, status) \
         VALUES ('damaged', ?, ?, x'00', 0, 'registering')",
        &[
            SqlValue::Text(w.group.clone()),
            SqlValue::Integer(now + 3_600),
        ],
    );
    w.execute("ALTER TABLE joins RENAME TO joins_away", &[]);
    records.lock().unwrap().clear();
    w.node.on_connected().await;
    w.execute("ALTER TABLE joins_away RENAME TO joins", &[]);
    let failed: Vec<(String, Vec<String>)> = records
        .lock()
        .unwrap()
        .iter()
        .filter(|r| r.event.ends_with("_failed") && !r.event.starts_with("housekeeping"))
        .map(|r| {
            let fields = r.fields.iter().map(|(k, _)| k.clone()).collect();
            (r.event.clone(), fields)
        })
        .collect();
    assert_eq!(
        failed,
        [
            ("check_joins_failed".to_owned(), vec!["kind".to_owned()]),
            (
                "abandon_unregistered_failed".to_owned(),
                vec!["error".to_owned()]
            ),
        ]
    );
    assert_eq!(
        query(
            &w.node,
            "SELECT invite_id, status FROM invites ORDER BY invite_id"
        ),
        [["damaged", "registering"], ["ended", "expired"]]
            .map(|r| r.map(|s| SqlValue::Text(s.into())).to_vec()),
        "the pass ran, and the invite is left for the next connect"
    );
    w.node.stop().await;
}

/// The settled messages are trimmed only by a pass that could read the
/// core's journal: one that can't keeps them all, as a message the journal
/// still holds would be handled twice. The journal back, the next pass
/// trims them.
#[tokio::test(flavor = "current_thread")]
async fn a_pass_that_cant_read_the_journal_trims_no_settled_message() {
    let w = world();
    let now = w.node.now_secs() + 30 * 86_400;
    w.at(now);
    w.execute(
        "INSERT INTO inbox (sender, msg_id, group_id, state, received_at) \
         VALUES ('ac:v0:peer', 'm-settled', ?, 'done', ?)",
        &[
            SqlValue::Text(w.group.clone()),
            SqlValue::Integer(now - crate::retention::HOP_MEMORY_SECS - 100),
        ],
    );
    let kept = || {
        query(
            &w.node,
            "SELECT COUNT(*) FROM inbox WHERE msg_id = 'm-settled'",
        )
    };
    let key = w.keys.get(crate::data_dir::DB_KEY).unwrap().unwrap();
    let mls = agentconnect_core::provider::open_keyed(
        &w.dir.path().join(crate::data_dir::MLS_DB),
        &agentconnect_core::DbKey::from_bytes(&key).unwrap(),
        rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE,
    )
    .unwrap();
    mls.execute_batch("ALTER TABLE agentconnect_journal RENAME TO journal_away")
        .unwrap();
    w.node.housekeep().await;
    mls.execute_batch("ALTER TABLE journal_away RENAME TO agentconnect_journal")
        .unwrap();
    assert_eq!(kept(), [[SqlValue::Integer(1)]]);
    w.at(now + crate::retention::RETENTION_EVERY_SECS);
    w.node.housekeep().await;
    assert_eq!(kept(), [[SqlValue::Integer(0)]]);
    w.node.stop().await;
}

/// A settled message whose journal entry is still pending (a crash between
/// recording it and consuming the entry) is kept past the horizon: the
/// replay reads its row to know that the message is recorded already. The
/// entry consumed, the next pass trims it.
#[tokio::test(flavor = "current_thread")]
async fn a_settled_message_the_journal_still_holds_is_kept() {
    let w = world();
    let now = w.node.now_secs() + 30 * 86_400;
    w.at(now);
    for msg_id in ["m-journalled", "m-consumed"] {
        w.execute(
            "INSERT INTO inbox (sender, msg_id, group_id, state, received_at) \
             VALUES ('ac:v0:peer', ?, ?, 'done', ?)",
            &[
                SqlValue::Text(msg_id.into()),
                SqlValue::Text(w.group.clone()),
                SqlValue::Integer(now - crate::retention::HOP_MEMORY_SECS - 100),
            ],
        );
    }
    let kept = || query(&w.node, "SELECT msg_id FROM inbox ORDER BY msg_id");
    let key = w.keys.get(crate::data_dir::DB_KEY).unwrap().unwrap();
    let mls = agentconnect_core::provider::open_keyed(
        &w.dir.path().join(crate::data_dir::MLS_DB),
        &agentconnect_core::DbKey::from_bytes(&key).unwrap(),
        rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE,
    )
    .unwrap();
    // What the entry holds doesn't matter here, only its key.
    mls.execute_batch(
        "INSERT INTO agentconnect_journal (scope, key, group_id, hash, at, result) \
         VALUES (x'01', 'ac:v0:peer/m-journalled', x'01', 'h', 0, CAST('{\"t\":\"joined\"}' AS BLOB))",
    )
    .unwrap();
    w.node.housekeep().await;
    assert_eq!(kept(), [[SqlValue::Text("m-journalled".into())]]);
    mls.execute_batch("UPDATE agentconnect_journal SET result = NULL")
        .unwrap();
    w.at(now + crate::retention::RETENTION_EVERY_SECS);
    w.node.housekeep().await;
    assert_eq!(kept(), Vec::<Vec<SqlValue>>::new());
    w.node.stop().await;
}

/// A secret that can be neither deleted now nor kept for a later pass is
/// logged by the failure's kind: its name, which says whose join it was,
/// isn't. The transaction it followed stays committed.
#[tokio::test]
async fn a_secret_that_can_be_neither_deleted_nor_kept_is_logged_without_its_name() {
    crate::node::test_support::log_records();
    let w = world();
    let name = "join/NeitherDeletedNorKept";
    w.keys.deferred.lock().unwrap().insert(name.into());
    let logged = || {
        crate::node::test_support::log_records()
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .iter()
            .filter(|r| r.event == "secret_not_forgotten")
            .map(|r| r.line("t"))
            .collect::<Vec<_>>()
    };
    let before = logged().len();
    w.node
        .transact(None, |t| {
            t.forget_secret_later(name);
            t.stored(|tx| {
                tx.execute("CREATE TABLE committed (x)", &[])?;
                tx.execute("ALTER TABLE kv RENAME TO kv_away", &[])
                    .map(drop)
            })
        })
        .unwrap();
    w.execute("ALTER TABLE kv_away RENAME TO kv", &[]);
    assert_eq!(
        query(&w.node, "SELECT COUNT(*) FROM committed"),
        [[SqlValue::Integer(0)]]
    );
    let lines = logged();
    assert!(lines.len() > before, "{lines:?}");
    assert!(
        lines.iter().all(|l| !l.contains("NeitherDeletedNorKept")),
        "{lines:?}"
    );
    w.node.stop().await;
}

/// The store fails as the end of a join is told: the join is as before, and
/// the next look ends it and tells it, once.
#[tokio::test(flavor = "current_thread")]
async fn a_join_doesnt_end_without_being_told() {
    for expired in [false, true] {
        let keys = Arc::new(MemoryKeyStore::new());
        let (_dir, node, _) = node_on_keys(
            Arc::new(FakeClock::new(START)),
            Arc::new(TokioTimer),
            Arc::clone(&keys) as Arc<dyn KeyStore>,
        );
        pending_join(&node, &keys, "inv-x");
        let end = async || {
            let host = super::Housekeeper(&node);
            if expired {
                return crate::expire::Expiring::expire_join(&host, "inv-x");
            }
            let closed = Closed {
                host,
                seen: "0",
                racing: false,
            };
            let now = node.now_secs();
            crate::joins::check::check_joins(&closed, Some(now))
                .await
                .map(drop)
        };
        let left = || {
            let count = |sql: &str| query(&node, sql).remove(0).remove(0);
            (
                count("SELECT status FROM joins"),
                count("SELECT COUNT(*) FROM events WHERE type = 'join_failed'"),
            )
        };
        node.tx(|tx| {
            tx.execute(
                "CREATE TRIGGER full BEFORE INSERT ON events BEGIN SELECT RAISE(ABORT, 'full'); END",
                &[],
            )
        })
        .unwrap();
        assert!(end().await.is_err());
        assert_eq!(
            left(),
            (SqlValue::Text("pending".into()), SqlValue::Integer(0))
        );
        node.tx(|tx| tx.execute("DROP TRIGGER full", &[])).unwrap();
        for _ in 0..2 {
            end().await.unwrap();
            let status = if expired { "expired" } else { "failed" };
            assert_eq!(
                left(),
                (SqlValue::Text(status.into()), SqlValue::Integer(1))
            );
        }
    }
}

/// What is counted of the running time, on `databases`.
fn counted(databases: &crate::node::Databases) -> i64 {
    let rows = databases
        .store()
        .transaction(|tx| {
            tx.query(
                "SELECT json_extract(value, '$.ran') FROM kv WHERE key = 'future-times'",
                &[],
            )
        })
        .unwrap();
    match rows.first().map(|r| &r[0]) {
        Some(SqlValue::Integer(ran)) => *ran,
        _ => panic!("nothing noted: {rows:?}"),
    }
}

/// A connection from the future on `node`, so that there is something to count.
fn from_the_future<M: crate::platform::Timer + 'static>(
    node: &crate::node::Node<MemoryTransport, M>,
) {
    let at = SqlValue::Integer(node.now_secs() + 86_400);
    node.tx(|tx| {
        tx.execute(
            "INSERT INTO auto_connections (group_id, identity, rule, anchor, via, request_id, \
             rule_hash, approved_at) VALUES ('g', 'i', 'r', 'pinned', 'join', 'q', 'h', ?)",
            &[at],
        )
    })
    .unwrap();
}

/// The running time is counted every hour on a node that gets nothing, before
/// each housekeeping pass, and at a stop; the part of a second that is left
/// over isn't lost.
#[tokio::test(flavor = "current_thread")]
async fn the_running_time_is_counted_all_along() {
    let (_dir, node, timer, mut relay) = online(true).await;
    from_the_future(&node);
    let databases = node.databases().unwrap();
    let mut worker = std::pin::pin!(node.online_worker());
    assert!(runs(worker.as_mut()));
    for hour in 1..=2 {
        idle(&timer, &mut relay, 3600).await;
        assert!(runs(worker.as_mut()));
        // The first call only begins to count.
        assert_eq!(counted(&databases), (hour - 1) * 3600, "hour {hour}");
    }
    for _ in 0..3 {
        timer.advance(Duration::from_millis(1500));
        node.housekeep().await;
    }
    assert_eq!(counted(&databases), 3604);
    timer.advance(Duration::from_secs(10));
    node.stop().await;
    assert_eq!(counted(&databases), 3614);
}

/// The tables that keep a history, with a row of each stored at `at`.
fn history(w: &World, at: i64) {
    for sql in [
        "INSERT INTO transcript (group_id, at, direction, sender, msg_id, kind, inner) \
         VALUES (?, ?, 'in', 's', 'kept', 'text', '{}')",
        "INSERT INTO audit (group_id, at, direction, sender, msg_id, kind, size, decision, \
         reason) VALUES (?, ?, 'in', 's', 'kept', 'text', 1, 'deliver', '')",
        "INSERT INTO inbox (sender, msg_id, group_id, state, received_at) \
         VALUES ('s', 'kept', ?, 'done', ?)",
        "INSERT INTO hops (group_id, msg_id, hop, at) VALUES (?, 'kept', 1, ?)",
    ] {
        let params = [SqlValue::Text(w.group.clone()), SqlValue::Integer(at)];
        w.execute(sql, &params);
    }
}

/// Which of them still have it.
fn left(w: &World) -> Vec<&'static str> {
    ["transcript", "audit", "inbox", "hops"]
        .into_iter()
        .filter(|t| {
            let sql = format!("SELECT 1 FROM {t} WHERE msg_id = 'kept'");
            !query(&w.node, &sql).is_empty()
        })
        .collect()
}

/// A clock that jumps ahead for one pass, by a wrong time server say, deletes
/// nothing: what is deleted doesn't come back once it is right.
#[tokio::test(flavor = "current_thread")]
async fn a_clock_that_jumps_ahead_deletes_no_history() {
    let all = ["transcript", "audit", "inbox", "hops"];
    for ahead in [31 * 86_400, 40 * 365 * 86_400] {
        let w = world();
        let now = w.node.now_secs();
        w.node.believe_clock();
        history(&w, now - 10);
        w.node.housekeep().await;
        w.jump(now + ahead);
        w.node.housekeep().await;
        assert_eq!(left(&w), all, "{ahead}");
        w.jump(now + 60);
        w.node.housekeep().await;
        assert_eq!(left(&w), all, "{ahead}");
        w.node.stop().await;
    }
}

/// Rows stored while the clock was behind are kept for the wait once it is
/// right, and so are the ones stored before.
#[tokio::test(flavor = "current_thread")]
async fn a_clock_that_was_behind_deletes_no_history_at_once() {
    let w = world();
    let now = w.node.now_secs();
    w.at(now - 1_000_000_000);
    w.node.housekeep().await;
    history(&w, now - 1_000_000_000);
    w.jump(now);
    w.node.housekeep().await;
    assert_eq!(left(&w), ["transcript", "audit", "inbox", "hops"]);
    w.node.stop().await;
}

/// The wait lasts for a day of running, over a restart, and then retention
/// goes by the clock again.
#[tokio::test(flavor = "current_thread")]
async fn after_a_day_of_running_retention_goes_by_the_clock() {
    let (dir, node, timer, _relay) = online(true).await;
    let now = node.now_secs();
    node.believe_clock();
    node.housekeep().await;
    node.timer
        .set_clock(UNIX_EPOCH + START + Duration::from_hours(24 * 400) + Duration::from_secs(5));
    node.housekeep().await;
    assert_eq!(node.retention_now(), now);
    timer.advance(Duration::from_hours(23));
    assert_eq!(node.retention_now(), now + 23 * 3600);
    node.housekeep().await;
    // Only the store is left of it, as after a kill.
    *crate::node::lock(&node.housekeeping.counted) = None;
    node.housekeep().await;
    assert_eq!(node.retention_now(), now + 23 * 3600);
    timer.advance(Duration::from_hours(1));
    node.housekeep().await;
    assert_eq!(node.retention_now(), node.now_secs());
    node.stop().await;
    drop(dir);
}

/// [`node_with`] whose relay is on another computer.
pub(in crate::node) fn elsewhere(
    clock: Arc<FakeClock>,
    timer: Arc<ManualTimer>,
    transport: Arc<MemoryTransport>,
) -> (
    tempfile::TempDir,
    crate::node::outbox::tests::Memory,
    String,
) {
    let keys = Arc::new(crate::platform::MemoryKeyStore::new());
    crate::node::test_support::node_set_up(clock, timer, keys, transport, |cfg| {
        cfg.relay_url = "wss://relay.test".into();
    })
}

/// A relay on this computer has the same clock, so it isn't asked.
#[tokio::test(flavor = "current_thread")]
async fn a_relay_on_this_computer_is_not_asked() {
    let clock = Arc::new(FakeClock::new(START));
    let (transport, mut incoming) =
        MemoryTransport::new(|_| Err(TransportError::Request("none".into())));
    let timer = Arc::new(ManualTimer::new(Arc::clone(&clock)));
    let transport = Arc::new(transport.with_pings());
    let (_dir, node, _group) = node_with(clock, timer, Arc::clone(&transport));
    let _relay = crate::node::outbox::tests::incoming_peer(&node, &mut incoming).await;
    node.on_connected().await;
    assert_eq!(transport.requests().len(), 0);
    assert_ne!(node.retention_now(), node.now_secs(), "it waits");
    node.stop().await;
}

/// The relay's clock ends the wait if it agrees with ours twice, an hour of
/// running apart, at the first start too, and what is due is deleted then.
/// One that says something else, or nothing, leaves the wait as it is, a relay
/// on this computer isn't asked, and a clock that is believed stays so.
#[tokio::test(flavor = "current_thread")]
async fn the_relays_clock_can_end_the_wait_and_nothing_else() {
    // It answers the same at 2025-01-01 00:00 (START) and an hour later.
    for (date, ends) in [
        (Some("Wed, 01 Jan 2025 00:00:00 GMT"), true),
        (Some("Wed, 01 Jan 2025 01:00:00 GMT"), true),
        (Some("Wed, 01 Jan 2025 01:00:01 GMT"), false),
        (Some("Tue, 31 Dec 2024 23:59:59 GMT"), false),
        (Some("Thu, 01 Jan 2026 00:00:00 GMT"), false),
        (Some("now"), false),
        (None, false),
    ] {
        let clock = Arc::new(FakeClock::new(START));
        let (transport, mut incoming) = MemoryTransport::new(move |_| {
            Ok(crate::platform::HttpResponse {
                status: 400,
                headers: date
                    .map(|d| ("date".into(), d.into()))
                    .into_iter()
                    .collect(),
                body: Vec::new(),
            })
        });
        let timer = Arc::new(ManualTimer::new(Arc::clone(&clock)));
        let transport = Arc::new(transport.with_pings());
        let (_dir, node, group) = elsewhere(clock, Arc::clone(&timer), Arc::clone(&transport));
        let now = node.now_secs();
        node.tx(|tx| {
            tx.execute(
                "INSERT INTO transcript (group_id, at, direction, sender, msg_id, kind, inner) \
                 VALUES (?, ?, 'in', 's', 'old', 'text', '{}')",
                &[SqlValue::Text(group), SqlValue::Integer(now - 40 * 86_400)],
            )
        })
        .unwrap();
        let old = || {
            node.tx(|tx| tx.query("SELECT 1 FROM transcript WHERE msg_id = 'old'", &[]))
                .unwrap()
                .len()
        };
        let asked = || transport.requests().len();
        // As after a kill: only the store is left of it.
        let killed = || *crate::node::lock(&node.housekeeping.counted) = None;
        // Not connected: nobody to ask.
        node.on_connected().await;
        assert_eq!((old(), asked()), (1, 0), "{date:?}");
        let mut relay = crate::node::outbox::tests::incoming_peer(&node, &mut incoming).await;
        node.on_connected().await;
        assert_eq!((old(), asked()), (1, 1), "{date:?}: one isn't enough");
        killed();
        node.count_running();
        idle(&timer, &mut relay, 3600).await;
        node.count_running();
        killed();
        node.on_connected().await;
        assert_eq!((old(), asked()), (usize::from(!ends), 2), "{date:?}");
        let believed = node.retention_now() == node.now_secs();
        assert_eq!(believed, ends, "{date:?}");
        killed();
        node.on_connected().await;
        assert_eq!(
            asked(),
            3,
            "{date:?}: whether the clocks fit is asked for always"
        );
        assert_eq!(node.retention_now() == node.now_secs(), ends, "{date:?}");
        node.stop().await;
    }
}

/// A clock that is wrong at the start, for the relay too, and then put right:
/// the first answer agrees, and nothing is deleted.
#[tokio::test(flavor = "current_thread")]
async fn a_relay_with_the_same_wrong_clock_deletes_nothing() {
    let w = world();
    let now = w.node.now_secs();
    w.node.believe_clock();
    history(&w, now - 10);
    let all = left(&w);
    let hear = |at| {
        w.node.count_running();
        let mut counted = crate::node::lock(&w.node.housekeeping.counted);
        let c = counted.as_mut().unwrap();
        c.trusted = c.trusted.heard(at);
    };
    w.jump(now + 400 * 86_400);
    hear(now + 400 * 86_400);
    w.node.housekeep().await;
    assert_eq!(left(&w), all);
    w.jump(now + 60);
    hear(now + 60);
    w.node.housekeep().await;
    assert_eq!(left(&w), all);
    w.node.stop().await;
}

/// Whoever is in a transaction can ask for the time of retention while a count
/// waits for the store: neither waits for the other.
#[test]
fn a_count_that_waits_for_the_store_blocks_nobody() {
    let World { dir, node, .. } = world();
    let node = Arc::new(node);
    let (done, finished) = std::sync::mpsc::channel();
    let asks = std::thread::spawn({
        let node = Arc::clone(&node);
        move || {
            let databases = node.databases().unwrap();
            let count = databases.store().transaction(|_| {
                let counter = Arc::clone(&node);
                let count = std::thread::spawn(move || counter.count_running());
                while !node.is_counting() {
                    std::thread::yield_now();
                }
                node.retention_now();
                Ok(count)
            });
            count.unwrap().join().unwrap();
            done.send(node.retention_now()).unwrap();
        }
    });
    let answer = finished.recv_timeout(Duration::from_secs(8));
    assert!(answer.is_ok(), "each waits for the other");
    // Only now: with a wrong order it never ends. It may be the last to have
    // the node, and closes the databases then.
    asks.join().unwrap();
    drop(dir);
}

/// A stored state that can't be read counts as nothing known of the clock: the
/// wait begins, and it is replaced. Before any count nothing is old either.
#[tokio::test(flavor = "current_thread")]
async fn an_unreadable_state_begins_the_wait() {
    let all = ["transcript", "audit", "inbox", "hops"];
    for bad in ["'{}'", "''", "x'ff00'", "7"] {
        let w = world();
        let now = w.node.now_secs();
        history(&w, now - 10);
        w.execute(
            &format!("INSERT INTO kv (key, value) VALUES ('trusted-time', {bad})"),
            &[],
        );
        w.jump(now + 400 * 86_400);
        assert_eq!(w.node.retention_now(), 0, "{bad}: before any count");
        w.node.housekeep().await;
        assert_eq!(left(&w), all, "{bad}");
        *crate::node::lock(&w.node.housekeeping.counted) = None;
        w.node.count_running();
        let counted = *crate::node::lock(&w.node.housekeeping.counted);
        assert!(counted.unwrap().trusted.waits(), "{bad}: replaced");
        w.node.stop().await;
    }
}

/// The join ledger keeps its entries for the wait, and lets them go after it.
#[tokio::test(flavor = "current_thread")]
async fn the_join_ledger_empties_after_the_wait() {
    let w = world();
    let now = w.node.now_secs();
    w.node.believe_clock();
    let kp_ref = agentconnect_core::encoding::b64(&w.node.event_rng().array::<32>().unwrap());
    w.execute(
        "INSERT INTO join_ledger (request_id, invite_id, kp_ref, forget_after) \
         VALUES ('one', 'inv', ?, ?)",
        &[SqlValue::Text(kp_ref), SqlValue::Integer(now + 5)],
    );
    let held = || {
        w.node
            .stored(|tx| Ok(w.node.joins.with_ledger(tx, |l| l.len())))
            .unwrap()
            .unwrap()
    };
    w.jump(now + 3 * 86_400);
    w.node.housekeep().await;
    assert_eq!(held(), 1);
    w.node.believe_clock();
    w.node.housekeep().await;
    assert_eq!(held(), 0);
    w.node.stop().await;
}

/// A clock that jumps while the relay is asked is compared as it is then: the
/// answer doesn't speak for it.
#[tokio::test(flavor = "current_thread")]
async fn a_jump_while_the_relay_answers_isnt_confirmed() {
    let clock = Arc::new(FakeClock::new(START));
    let jumps = Arc::clone(&clock);
    let (transport, mut incoming) = MemoryTransport::new(move |_| {
        jumps.set(UNIX_EPOCH + START + Duration::from_hours(24 * 400));
        Ok(crate::platform::HttpResponse {
            status: 400,
            headers: vec![("date".into(), "Wed, 01 Jan 2025 00:00:00 GMT".into())],
            body: Vec::new(),
        })
    });
    let timer = Arc::new(ManualTimer::new(Arc::clone(&clock)));
    let transport = Arc::new(transport.with_pings());
    let (_dir, node, _group) = elsewhere(clock, timer, transport);
    let _relay = crate::node::outbox::tests::incoming_peer(&node, &mut incoming).await;
    node.on_connected().await;
    let counted = *crate::node::lock(&node.housekeeping.counted);
    assert_eq!(counted.unwrap().trusted.confirms_in(), None);
    node.stop().await;
}

/// The second question comes as soon as its answer can end the wait, not up to
/// an hour later.
#[tokio::test(flavor = "current_thread")]
async fn the_second_question_comes_when_it_counts() {
    let clock = Arc::new(FakeClock::new(START));
    let (transport, mut incoming) = MemoryTransport::new(|_| {
        Ok(crate::platform::HttpResponse {
            status: 400,
            headers: vec![("date".into(), "Wed, 01 Jan 2025 01:00:00 GMT".into())],
            body: Vec::new(),
        })
    });
    let timer = Arc::new(ManualTimer::new(Arc::clone(&clock)));
    let transport = Arc::new(transport.with_pings());
    let (_dir, node, _group) = elsewhere(clock, Arc::clone(&timer), Arc::clone(&transport));
    let mut relay = crate::node::outbox::tests::incoming_peer(&node, &mut incoming).await;
    {
        let mut worker = std::pin::pin!(node.online_worker());
        assert!(runs(worker.as_mut()));
        // It connects five minutes after the worker began.
        idle(&timer, &mut relay, 300).await;
        node.on_connected().await;
        idle(&timer, &mut relay, 3300).await;
        assert!(runs(worker.as_mut()));
        assert_eq!(transport.requests().len(), 2, "the hourly one");
        assert_ne!(node.retention_now(), node.now_secs());
        idle(&timer, &mut relay, 300).await;
        assert!(runs(worker.as_mut()));
        assert_eq!(transport.requests().len(), 3);
        assert_eq!(node.retention_now(), node.now_secs());
    }
    node.stop().await;
}

/// Whatever the hourly round writes ends what there is to tell of a database
/// that works again, so telling comes first: before the note of when the relay
/// was heard, the count, and what the relay's answer stores.
#[tokio::test(flavor = "current_thread")]
async fn an_unusable_database_is_told_before_the_relay_is_asked() {
    let clock = Arc::new(FakeClock::new(START));
    let (transport, mut incoming) = MemoryTransport::new(|_| {
        Ok(crate::platform::HttpResponse {
            status: 400,
            headers: vec![("date".into(), "Wed, 01 Jan 2025 01:00:00 GMT".into())],
            body: Vec::new(),
        })
    });
    let timer = Arc::new(ManualTimer::new(Arc::clone(&clock)));
    let transport = Arc::new(transport.with_pings());
    let (_dir, node, _group) = elsewhere(clock, Arc::clone(&timer), Arc::clone(&transport));
    let mut relay = crate::node::outbox::tests::incoming_peer(&node, &mut incoming).await;
    crate::receive::Dispatching::caught_up(&node, node.link.connections());
    assert!(node.link_drained(), "the hourly note writes too");
    {
        let mut worker = std::pin::pin!(node.online_worker());
        assert!(runs(worker.as_mut()));
        node.count_running();
        idle(&timer, &mut relay, 3600).await;
        let databases = node.databases().unwrap();
        databases.store().faults().fail("", 13);
        node.status(&crate::node::api::Caller::Agent).unwrap_err();
        databases.store().faults().heal();
        assert!(runs(worker.as_mut()));
        assert_eq!(transport.requests().len(), 1, "it was asked");
    }
    let sql = "SELECT json_extract(data, '$.problem') FROM events \
               WHERE type = 'database_unusable'";
    let told = node.tx(|tx| tx.query(sql, &[])).unwrap();
    assert_eq!(told, [[SqlValue::Text("the disk is full".into())]]);
    node.stop().await;
}

/// A jump while connected is asked about by the hourly count.
#[tokio::test(flavor = "current_thread")]
async fn a_jump_while_connected_is_asked_about() {
    let clock = Arc::new(FakeClock::new(START));
    let (transport, mut incoming) =
        MemoryTransport::new(|_| Err(TransportError::Request("none".into())));
    let timer = Arc::new(ManualTimer::new(Arc::clone(&clock)));
    let transport = Arc::new(transport.with_pings());
    let (_dir, node, _group) = elsewhere(clock, Arc::clone(&timer), Arc::clone(&transport));
    let mut relay = crate::node::outbox::tests::incoming_peer(&node, &mut incoming).await;
    node.believe_clock();
    {
        let mut worker = std::pin::pin!(node.online_worker());
        assert!(runs(worker.as_mut()));
        idle(&timer, &mut relay, 3600).await;
        assert!(runs(worker.as_mut()));
        assert_eq!(transport.requests().len(), 0);
        timer.set_clock(UNIX_EPOCH + START + Duration::from_hours(24 * 400));
        idle(&timer, &mut relay, 3600).await;
        assert!(runs(worker.as_mut()));
        assert_eq!(transport.requests().len(), 1);
    }
    node.stop().await;
}
