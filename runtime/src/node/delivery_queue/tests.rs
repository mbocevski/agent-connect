//! The node's delivery queue against the Python queue's recorded steps
//! (`testdata/runtime-delivery-queue.json`), the withdraw contract in the
//! step's transaction, and what the recording can't show: waiting, being
//! woken, closing, and a take dropped while it waits.

use std::collections::{BTreeSet, HashMap};
use std::sync::Arc;
use std::time::Duration;

use serde_json::{Value, json};

use super::*;
use crate::delivery::conformance::{Takeable, check_withdraw_in};
use crate::delivery::{Adapter, Outcome};
use crate::delivery_queue::{
    ADAPTER_NAME, Ask, Batch, HOLDER_KEEP_SECS, LEASE_SECS, MAX_BATCH, MAX_WAIT_SECS, QUEUE_KEEP,
    Taken, WAITING_LIMIT, WaitingRead,
};
use crate::node::api::Caller;
use crate::node::test_support::{node_on, open_at, without_instance_mark};
use crate::platform::{FakeClock, ManualTimer, NativeTransport, SqlValue};
use crate::pyjson::Json;

type Queue = DeliveryQueue<ManualTimer>;
type TestNode = Node<NativeTransport, ManualTimer>;

fn load() -> Value {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../testdata/runtime-delivery-queue.json");
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

/// A node over the data-directory fixture, its clock at `start`, its
/// queue, and its timer.
fn queue_at(
    start: u64,
) -> (
    tempfile::TempDir,
    Arc<TestNode>,
    Arc<Queue>,
    Arc<ManualTimer>,
) {
    let clock = Arc::new(FakeClock::new(Duration::from_secs(start)));
    let timer = Arc::new(ManualTimer::new(Arc::clone(&clock)));
    let (dir, node, _) = node_on(clock, Arc::clone(&timer));
    let node = Arc::new(node);
    let queue = node.delivery_queue();
    (dir, node, queue, timer)
}

/// Run `f` in one transaction of the node's store, committed if it
/// returns `Ok`.
fn in_store(
    node: &TestNode,
    f: &mut dyn FnMut(&mut dyn Tx) -> Result<(), StorageError>,
) -> Result<(), StorageError> {
    node.databases().unwrap().store().transaction(|tx| f(tx))
}

/// The rows `sql` reads from the node's store.
fn query(node: &TestNode, sql: &str) -> Vec<Vec<SqlValue>> {
    node.databases()
        .unwrap()
        .store()
        .transaction(|tx| tx.query(sql, &[]))
        .unwrap()
}

fn text(v: &SqlValue) -> String {
    match v {
        SqlValue::Text(t) => t.clone(),
        SqlValue::Integer(n) => n.to_string(),
        SqlValue::Null => "null".into(),
        other => panic!("{other:?}"),
    }
}

fn int(v: &SqlValue) -> i64 {
    match v {
        SqlValue::Integer(n) => *n,
        other => panic!("{other:?}"),
    }
}

/// The queue's rows and the handled keys, as the recording keeps them.
fn snapshot(node: &TestNode) -> Value {
    let rows = query(
        node,
        "SELECT seq, event_id, group_id, addressed, payload FROM adapter_events \
         WHERE adapter = 'mcp' ORDER BY seq",
    );
    let handled = query(node, "SELECT key FROM handled ORDER BY seq");
    json!({
        "queued": rows.iter().map(|r| json!({
            "seq": int(&r[0]),
            "event_id": text(&r[1]),
            "group_id": match &r[2] { SqlValue::Null => Value::Null, v => Value::from(text(v)) },
            "addressed": int(&r[3]),
            "payload": without_queued_at_text(&text(&r[4])),
        })).collect::<Vec<_>>(),
        "handled": handled.iter().map(|r| text(&r[0])).collect::<Vec<_>>(),
    })
}

/// A stored payload without the queue's own `queued_at`, as the Python
/// queue recorded it: the Rust queue adds it on insert.
fn without_queued_at_text(raw: &str) -> String {
    let Ok(Json::Object(mut fields)) = crate::pyjson::loads(raw.as_bytes(), 64) else {
        return raw.to_owned();
    };
    fields.retain(|(k, _)| k != "queued_at");
    crate::pyjson::dumps_sorted(&Json::Object(fields))
}

/// The seq of msg-N's row (`dN`), or `-N` when none is queued; `all`, what
/// the lease took.
fn ids(node: &TestNode, step: &Value, taken: &HashMap<String, Vec<i64>>) -> Vec<i64> {
    let spec = step["ids"].as_str().unwrap();
    if spec == "all" {
        return taken
            .get(step["lease"].as_str().unwrap())
            .cloned()
            .unwrap_or_default();
    }
    let n: i64 = spec[1..].parse().unwrap();
    let rows = query(
        node,
        &format!(
            "SELECT seq FROM adapter_events WHERE adapter = 'mcp' \
             AND json_extract(payload, '$.msg_id') = 'msg-{n}'"
        ),
    );
    let found: Vec<i64> = rows.iter().map(|r| int(&r[0])).collect();
    if found.is_empty() { vec![-n] } else { found }
}

fn batch_json(batch: &Batch, name: &str) -> Value {
    json!({
        "lease": name,
        "items": batch.items.iter().map(|t| json!({
            "delivery_id": t.delivery_id,
            "payload": Value::from(&t.payload),
        })).collect::<Vec<_>>(),
        "more": batch.more,
    })
}

/// The Python queue's constants are the queue's.
#[test]
fn the_queues_limits_are_the_pythons() {
    let c = &load()["constants"];
    assert_eq!(c["queue_keep"].as_i64(), Some(QUEUE_KEEP));
    assert_eq!(c["max_batch"].as_u64(), Some(MAX_BATCH as u64));
    assert_eq!(c["lease_secs"].as_f64(), Some(LEASE_SECS));
    assert_eq!(c["max_wait_secs"].as_f64(), Some(MAX_WAIT_SECS));
    assert_eq!(c["holder_keep_secs"].as_f64(), Some(HOLDER_KEEP_SECS));
    assert_eq!(ADAPTER_NAME, "mcp");
}

/// Every recorded step, in order, answers and leaves the queue as the
/// Python queue's did: deliveries kept or not, takes, acks, releases, the
/// clock past a lease and a holder's hour, and withdrawals.
#[tokio::test(flavor = "current_thread")]
async fn the_queue_keeps_its_rows_as_the_python_queue_does() {
    let file = load();
    let (_dir, node, queue, timer) = queue_at(file["start"].as_u64().unwrap());
    let mut leases: HashMap<String, String> = HashMap::new();
    let mut taken: HashMap<String, Vec<i64>> = HashMap::new();
    for (n, step) in file["steps"].as_array().unwrap().iter().enumerate() {
        let label = format!("step {n} ({})", step["op"].as_str().unwrap());
        let got = match step["op"].as_str().unwrap() {
            "deliver" => {
                let view = Json::from(&step["view"]);
                let delivery = Json::from(&step["delivery"]);
                pending_row(&node, &delivery);
                let outcome = queue.deliver(&view, &delivery).outcome.await;
                assert_eq!(outcome, Outcome::Ack, "{label}");
                json!("ack")
            }
            "take" => {
                let ask = Ask {
                    group: step["group"].as_str().map(str::to_owned),
                    addressed_only: step["addressed_only"].as_bool().unwrap_or(false),
                    wait_secs: 0.0,
                    limit: step["limit"]
                        .as_u64()
                        .map_or(MAX_BATCH, |l| usize::try_from(l).unwrap()),
                };
                let batch = queue.take(&ask, std::future::pending()).await.unwrap();
                let mut name = String::new();
                if !batch.lease.is_empty() {
                    name = format!("L{}", leases.len() + 1);
                    leases.insert(name.clone(), batch.lease.clone());
                    taken.insert(
                        name.clone(),
                        batch.items.iter().map(|t| t.delivery_id).collect(),
                    );
                }
                batch_json(&batch, &name)
            }
            "ack" => {
                let lease = leases
                    .get(step["lease"].as_str().unwrap())
                    .cloned()
                    .unwrap_or_default();
                json!(queue.ack(&lease, &ids(&node, step, &taken)).unwrap())
            }
            "release" => {
                let lease = leases
                    .get(step["lease"].as_str().unwrap())
                    .cloned()
                    .unwrap_or_default();
                queue.release(&lease, &ids(&node, step, &taken));
                Value::Null
            }
            "advance" => {
                timer.advance(Duration::from_secs_f64(step["secs"].as_f64().unwrap()));
                Value::Null
            }
            "withdraw" => {
                let instances: Option<BTreeSet<String>> = step["instances"]
                    .as_array()
                    .map(|i| i.iter().map(|v| v.as_str().unwrap().to_owned()).collect());
                let group = step["group"].as_str().unwrap();
                let identity = step["identity"].as_str().unwrap();
                let mut gone = Vec::new();
                crate::after_commit::transaction(|| {
                    in_store(&node, &mut |tx| {
                        let w = queue
                            .withdraw_in(tx, group, identity, instances.as_ref())
                            .unwrap();
                        gone = w.gone.clone();
                        if let Some(forget) = w.forget {
                            crate::after_commit::after_commit(forget);
                        }
                        Ok(())
                    })
                })
                .unwrap();
                json!(
                    gone.iter()
                        .map(|w| json!({"msg_id": w.msg_id, "kind": w.kind, "size": w.size}))
                        .collect::<Vec<_>>()
                )
            }
            other => panic!("{label}: {other}"),
        };
        assert_eq!(without_instance_mark(got), step["result"], "{label}");
        assert_eq!(
            without_instance_mark(snapshot(&node)),
            step["after"],
            "{label}: the queue after"
        );
    }
}

fn view(group: &str) -> Json {
    Json::from(&json!({
        "group_id": group, "name": "g", "purpose": "p", "epoch": 1,
        "floor": "open", "floor_holder": null,
    }))
}

fn message(n: u32, group: &str, sender: &str, instance: &str) -> Json {
    Json::from(&json!({
        "group_id": group, "msg_id": format!("msg-{n}"), "kind": "a2a.message",
        "body": {"parts": [{"text": format!("t{n}")}]},
        "sender": {"identity": sender, "instance_id": instance, "display_name": null,
                   "verified": false, "trust": "unverified", "anchor": null},
        "to": ["*"], "addressed_to_me": false, "scope": "g", "trust_state": {},
        "origin": "agent", "hop": 0, "inner": {}, "untrusted": true, "frame_text": true,
        "tier": null,
    }))
}

const GROUP: &str = "fIdXQ_h9VnIUKzSKeIp6xw";

/// The pending inbox row a worker hands `delivery` over from: the queue
/// takes a delivery in only while its row is pending and its sender's
/// connection isn't ending (`deliverable_in`).
fn pending_row(node: &TestNode, delivery: &Json) {
    let text = |v: Option<&Json>| match v {
        Some(Json::String(s)) => SqlValue::Text(s.clone()),
        _ => SqlValue::Null,
    };
    let sender = delivery.get("sender");
    let row = [
        text(sender.and_then(|s| s.get("identity"))),
        text(delivery.get("msg_id")),
        text(delivery.get("group_id")),
        SqlValue::Text(crate::pyjson::dumps(delivery)),
    ];
    in_store(node, &mut |tx| {
        tx.execute(
            "INSERT INTO inbox (sender, msg_id, group_id, delivery, state, received_at) \
             VALUES (?, ?, ?, ?, 'pending', 0) \
             ON CONFLICT (sender, msg_id) DO UPDATE SET state = 'pending'",
            &row,
        )
        .map(drop)
    })
    .unwrap();
}

async fn put(node: &TestNode, queue: &Queue, n: u32, sender: &str, instance: &str) {
    let delivery = message(n, GROUP, sender, instance);
    pending_row(node, &delivery);
    let outcome = queue.deliver(&view(GROUP), &delivery).outcome.await;
    assert_eq!(outcome, Outcome::Ack);
}

/// What the agent could take now, by msg id: every queued row no lease
/// hides, as a take would see them, read in a transaction of its own.
fn takeable(node: &Arc<TestNode>, queue: &Arc<Queue>) -> Takeable {
    let (node, queue) = (Arc::clone(node), Arc::clone(queue));
    Arc::new(move || {
        let leased = queue.leased_now();
        query(
            &node,
            "SELECT seq, json_extract(payload, '$.msg_id') FROM adapter_events \
             WHERE adapter = 'mcp' ORDER BY seq",
        )
        .iter()
        .filter(|r| !leased.contains(&int(&r[0])))
        .map(|r| text(&r[1]))
        .collect()
    })
}

/// The withdraw contract in the step's transaction: committed, the
/// sender's messages are gone and can't be taken between the commit and
/// the forget nor after; rolled back, they can all be taken again and the
/// forget never runs; another sender's stay throughout. The plain withdraw
/// is refused. (A lease over a withdrawn row: the two tests after.)
#[tokio::test(flavor = "current_thread")]
async fn a_withdrawal_in_the_step_keeps_the_contract() {
    for commit in [true, false] {
        let (_dir, node, queue, _timer) = queue_at(1_735_689_600);
        put(&node, &queue, 1, "ac:v0:peer", "p1").await;
        put(&node, &queue, 2, "ac:v0:other", "o1").await;
        put(&node, &queue, 3, "ac:v0:peer", "p2").await;
        let all = takeable(&node, &queue);
        let n2 = Arc::clone(&node);
        let in_tx =
            move |f: &mut dyn FnMut(&mut dyn Tx) -> Result<(), StorageError>| in_store(&n2, f);
        let adapter: &dyn Adapter = &*queue;
        check_withdraw_in(
            adapter,
            &all,
            &in_tx,
            GROUP,
            "ac:v0:peer",
            None,
            &["msg-1", "msg-3"],
            commit,
        );
        assert!(
            adapter.withdraw(GROUP, "ac:v0:peer", None).is_err(),
            "only in the step"
        );
    }
}

/// A rolled-back withdrawal leaves a lease as it was: its holder still
/// acks what it took, and nobody else can take it meanwhile.
#[tokio::test(flavor = "current_thread")]
async fn a_rolled_back_withdrawal_leaves_the_lease_acking() {
    let (_dir, node, queue, _timer) = queue_at(1_735_689_600);
    put(&node, &queue, 1, "ac:v0:peer", "p1").await;
    let batch = queue
        .take(&Ask::default(), std::future::pending())
        .await
        .unwrap();
    let ids: Vec<i64> = batch.items.iter().map(|t| t.delivery_id).collect();
    let rolled: Result<(), ()> = crate::after_commit::transaction(|| {
        let _ = in_store(&node, &mut |tx| {
            let w = queue.withdraw_in(tx, GROUP, "ac:v0:peer", None).unwrap();
            assert_eq!(w.gone.len(), 1);
            if let Some(forget) = w.forget {
                crate::after_commit::after_commit(forget);
            }
            Err(StorageError::Backend("roll back".into()))
        });
        Err(())
    });
    assert!(rolled.is_err());
    let other = queue
        .take(&Ask::default(), std::future::pending())
        .await
        .unwrap();
    assert!(other.items.is_empty(), "still leased: nobody else takes it");
    assert_eq!(queue.ack(&batch.lease, &ids).unwrap(), ids);
}

/// A batch's `Debug` shows neither its lease, which acknowledges what it
/// holds, nor a message's payload.
#[tokio::test(flavor = "current_thread")]
async fn a_batchs_debug_shows_no_lease_or_payload() {
    let (_dir, node, queue, _timer) = queue_at(1_735_689_600);
    put(&node, &queue, 7, "ac:v0:peer", "p1").await;
    let batch = queue
        .take(&Ask::default(), std::future::pending())
        .await
        .unwrap();
    let shown = format!("{batch:?}");
    assert!(
        !batch.lease.is_empty() && !shown.contains(&batch.lease),
        "{shown}"
    );
    assert!(
        !shown.contains("t7") && shown.contains("[redacted]"),
        "{shown}"
    );
}

/// The queue keeps the newest 10,000 messages: the one that fills it drops
/// nothing, the next drops the oldest.
#[tokio::test(flavor = "current_thread")]
async fn a_full_queue_drops_its_oldest_message() {
    let (_dir, node, queue, _timer) = queue_at(1_735_689_600);
    in_store(&node, &mut |tx| {
        tx.execute("DELETE FROM adapter_events", &[])?;
        tx.execute(
            "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 9999) \
             INSERT INTO adapter_events (adapter, event_id, payload) \
             SELECT ?, 'old-' || i, '{}' FROM n",
            &[SqlValue::Text(ADAPTER_NAME.into())],
        )?;
        Ok(())
    })
    .unwrap();
    let kept = || {
        let rows = query(
            &node,
            "SELECT COUNT(*), SUM(event_id = 'old-1'), SUM(event_id = 'old-2') FROM adapter_events",
        );
        rows[0].iter().map(int).collect::<Vec<_>>()
    };
    put(&node, &queue, 1, "ac:v0:peer", "p1").await;
    assert_eq!(kept(), [10_000, 1, 1]);
    put(&node, &queue, 2, "ac:v0:peer", "p1").await;
    assert_eq!(kept(), [10_000, 0, 1]);
}

/// A committed withdrawal leaves its holder nothing to ack.
#[tokio::test(flavor = "current_thread")]
async fn a_committed_withdrawal_leaves_its_holder_nothing() {
    let (_dir, node, queue, _timer) = queue_at(1_735_689_600);
    put(&node, &queue, 1, "ac:v0:peer", "p1").await;
    let batch = queue
        .take(&Ask::default(), std::future::pending())
        .await
        .unwrap();
    let ids: Vec<i64> = batch.items.iter().map(|t| t.delivery_id).collect();
    crate::after_commit::transaction(|| {
        in_store(&node, &mut |tx| {
            let w = queue.withdraw_in(tx, GROUP, "ac:v0:peer", None).unwrap();
            if let Some(forget) = w.forget {
                crate::after_commit::after_commit(forget);
            }
            Ok(())
        })
    })
    .unwrap();
    assert_eq!(queue.ack(&batch.lease, &ids).unwrap(), Vec::<i64>::new());
}

/// A take waits on the runtime's clock for a message, and a delivery wakes
/// it; with none, it answers empty at its deadline, which is capped at
/// `MAX_WAIT_SECS`.
#[tokio::test(flavor = "current_thread")]
async fn a_take_waits_for_a_message_until_its_deadline() {
    let (_dir, node, queue, timer) = queue_at(1_735_689_600);
    let ask = Ask {
        wait_secs: 30.0,
        ..Ask::default()
    };
    let q = Arc::clone(&queue);
    let waiting = tokio::spawn(async move { q.take(&ask, std::future::pending()).await });
    while queue.waiting() == 0 {
        tokio::task::yield_now().await;
    }
    put(&node, &queue, 1, "ac:v0:peer", "p1").await;
    let batch = waiting.await.unwrap().unwrap();
    assert_eq!(batch.items.len(), 1, "woken by the delivery");
    // Nothing queued: it answers empty at its deadline, never past
    // MAX_WAIT_SECS however long it asked for.
    let long = Ask {
        wait_secs: MAX_WAIT_SECS * 10.0,
        ..Ask::default()
    };
    let q = Arc::clone(&queue);
    let a2 = long.clone();
    let waiting = tokio::spawn(async move { q.take(&a2, std::future::pending()).await });
    while queue.waiting() == 0 {
        tokio::task::yield_now().await;
    }
    // The lease ends first (LEASE_SECS): the take wakes, finds the row
    // again and leases it.
    timer.advance(Duration::from_secs_f64(LEASE_SECS - 1.0));
    tokio::task::yield_now().await;
    assert!(
        !waiting.is_finished(),
        "a lease hides the row until it ends"
    );
    timer.advance(Duration::from_secs(1));
    let again = waiting.await.unwrap().unwrap();
    assert_eq!(again.items.len(), 1, "taken again once its lease ended");
    let ids: Vec<i64> = again.items.iter().map(|t| t.delivery_id).collect();
    assert_eq!(queue.ack(&again.lease, &ids).unwrap(), ids);
    let q = Arc::clone(&queue);
    let a2 = long.clone();
    let waiting = tokio::spawn(async move { q.take(&a2, std::future::pending()).await });
    while queue.waiting() == 0 {
        tokio::task::yield_now().await;
    }
    timer.advance(Duration::from_secs_f64(MAX_WAIT_SECS - 1.0));
    tokio::task::yield_now().await;
    assert!(!waiting.is_finished(), "it waits up to MAX_WAIT_SECS");
    timer.advance(Duration::from_secs(1));
    let empty = waiting.await.unwrap().unwrap();
    assert!(empty.lease.is_empty() && empty.items.is_empty());
}

/// The rounds a race is run for.
const ROUNDS: u32 = 200;

/// One take, answered now.
async fn take_now(queue: &Queue) -> Batch {
    queue
        .take(&Ask::default(), std::future::pending())
        .await
        .unwrap()
}

/// `race` against `TAKERS` takes, all let go at once: the takes' batches
/// that hold something.
fn against_takes(queue: &Queue, race: impl FnOnce() + Send) -> Vec<Batch> {
    const TAKERS: usize = 4;
    let start = std::sync::Barrier::new(TAKERS + 1);
    let mut taken: Vec<Batch> = std::thread::scope(|threads| {
        let takers: Vec<_> = (0..TAKERS)
            .map(|_| {
                threads.spawn(|| {
                    let rt = tokio::runtime::Builder::new_current_thread()
                        .build()
                        .unwrap();
                    start.wait();
                    rt.block_on(take_now(queue))
                })
            })
            .collect();
        start.wait();
        race();
        takers.into_iter().map(|t| t.join().unwrap()).collect()
    });
    taken.retain(|b| !b.items.is_empty());
    taken
}

/// Takes at once, on threads of their own, never get one message twice.
#[tokio::test(flavor = "current_thread")]
async fn takes_at_once_never_share_a_message() {
    let (_dir, node, queue, _timer) = queue_at(1_735_689_600);
    put(&node, &queue, 1, "ac:v0:peer", "p1").await;
    for round in 0..ROUNDS {
        let taken = against_takes(&queue, || ());
        assert_eq!(taken.len(), 1, "one take gets it (round {round})");
        let ids = [taken[0].items[0].delivery_id];
        assert_eq!(queue.leased_now(), ids);
        queue.release(&taken[0].lease, &ids);
    }
}

/// A message is never offered again while its ack is under way.
#[tokio::test(flavor = "current_thread")]
async fn a_take_never_gets_a_message_being_acked() {
    let (_dir, node, queue, _timer) = queue_at(1_735_689_600);
    for round in 0..ROUNDS {
        put(&node, &queue, round, "ac:v0:peer", "p1").await;
        let mine = take_now(&queue).await;
        let ids = [mine.items[0].delivery_id];
        let taken = against_takes(&queue, || {
            assert_eq!(queue.ack(&mine.lease, &ids).unwrap(), ids);
        });
        assert!(taken.is_empty(), "acked, yet offered again (round {round})");
    }
}

/// A release that comes after its lease ran out leaves the next holder's
/// lease alone: the message stays hidden, whichever comes first.
#[tokio::test(flavor = "current_thread")]
async fn a_late_release_never_ends_the_next_lease() {
    let (_dir, node, queue, timer) = queue_at(1_735_689_600);
    put(&node, &queue, 1, "ac:v0:peer", "p1").await;
    let mut mine = take_now(&queue).await;
    for round in 0..ROUNDS {
        let ids = [mine.items[0].delivery_id];
        timer.advance(Duration::from_secs_f64(LEASE_SECS));
        let mut taken = against_takes(&queue, || queue.release(&mine.lease, &ids));
        assert_eq!(taken.len(), 1, "one take gets it (round {round})");
        assert_eq!(queue.leased_now(), ids, "and holds it (round {round})");
        mine = taken.remove(0);
    }
}

/// What a lease holds now: nothing once it ran out or the queue closed.
#[tokio::test(flavor = "current_thread")]
async fn a_lease_holds_until_it_ends_or_the_queue_closes() {
    let (_dir, node, queue, timer) = queue_at(1_735_689_600);
    put(&node, &queue, 1, "ac:v0:peer", "p1").await;
    let ask = Ask::default();
    let take = || queue.take(&ask, std::future::pending());
    let first = take().await.unwrap();
    let ids = [first.items[0].delivery_id];
    assert_eq!(queue.held_now(&first.lease, &ids), ids);
    assert_eq!(queue.held_now("another", &ids), Vec::<i64>::new());
    timer.advance(Duration::from_secs_f64(LEASE_SECS));
    assert_eq!(queue.held_now(&first.lease, &ids), Vec::<i64>::new());
    let second = take().await.unwrap();
    assert_eq!(queue.held_now(&first.lease, &ids), Vec::<i64>::new());
    assert_eq!(queue.held_now(&second.lease, &ids), ids);
    queue.close();
    assert_eq!(queue.held_now(&second.lease, &ids), Vec::<i64>::new());
}

/// Closing the queue wakes every waiting take, each answering empty; its
/// stop does the same for one take; a take dropped while it waits leases
/// nothing and isn't counted as waiting any more.
#[tokio::test(flavor = "current_thread")]
async fn close_stop_and_a_dropped_take_lease_nothing() {
    let (_dir, node, queue, _timer) = queue_at(1_735_689_600);
    let ask = Ask {
        wait_secs: 60.0,
        ..Ask::default()
    };
    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    let q = Arc::clone(&queue);
    let a2 = ask.clone();
    let one = tokio::spawn(async move {
        q.take(&a2, async {
            let _ = stopped.await;
        })
        .await
    });
    let q = Arc::clone(&queue);
    let a2 = ask.clone();
    let dropped = tokio::spawn(async move { q.take(&a2, std::future::pending()).await });
    while queue.waiting() < 2 {
        tokio::task::yield_now().await;
    }
    stop.send(()).unwrap();
    assert_eq!(
        one.await.unwrap().unwrap(),
        Batch {
            lease: String::new(),
            items: Vec::new(),
            more: false
        }
    );
    dropped.abort();
    let _ = dropped.await;
    assert_eq!(queue.waiting(), 0, "a dropped take isn't waiting");
    put(&node, &queue, 1, "ac:v0:peer", "p1").await;
    assert_eq!(queue.leased_now(), Vec::<i64>::new(), "nothing leased");
    let mut waiters = Vec::new();
    for _ in 0..3 {
        let q = Arc::clone(&queue);
        let a2 = Ask {
            group: Some("nowhere".into()),
            ..ask.clone()
        };
        waiters.push(tokio::spawn(async move {
            q.take(&a2, std::future::pending()).await
        }));
    }
    while queue.waiting() < 3 {
        tokio::task::yield_now().await;
    }
    queue.close();
    for waiter in waiters {
        let batch = waiter.await.unwrap().unwrap();
        assert!(batch.items.is_empty(), "every waiter answers, empty");
    }
}

/// A wait that isn't a number of seconds the queue can wait is the
/// Python's `max(0.0, min(wait, MAX_WAIT_SECS))`: NaN and a negative wait
/// answer at once, and an infinite one waits `MAX_WAIT_SECS`. A take that
/// answers at once reads the store once, never in a loop.
#[tokio::test(flavor = "current_thread")]
async fn a_wait_that_isnt_a_number_of_seconds_answers_as_pythons_does() {
    let (_dir, _node, queue, timer) = queue_at(1_735_689_600);
    for wait in [f64::NAN, -f64::NAN, -1.0, f64::NEG_INFINITY] {
        let ask = Ask {
            wait_secs: wait,
            ..Ask::default()
        };
        let batch = queue.take(&ask, std::future::pending()).await.unwrap();
        assert!(batch.lease.is_empty() && batch.items.is_empty(), "{wait}");
        assert_eq!(timer.waiting(), 0, "{wait}: it never waited");
    }
    let ask = Ask {
        wait_secs: f64::INFINITY,
        ..Ask::default()
    };
    let q = Arc::clone(&queue);
    let waiting = tokio::spawn(async move { q.take(&ask, std::future::pending()).await });
    while queue.waiting() == 0 {
        tokio::task::yield_now().await;
    }
    timer.advance(Duration::from_secs_f64(MAX_WAIT_SECS - 1.0));
    tokio::task::yield_now().await;
    assert!(
        !waiting.is_finished(),
        "an infinite wait waits MAX_WAIT_SECS"
    );
    timer.advance(Duration::from_secs(1));
    assert_eq!(
        waiting.await.unwrap().unwrap().items.len(),
        0,
        "and answers empty"
    );
}

/// A take of what is addressed to the agent waits while only other messages
/// are queued. The one that ends the wait comes with those, oldest first.
#[tokio::test(flavor = "current_thread")]
async fn an_addressed_take_waits_and_brings_the_context_in_order() {
    let (_dir, node, queue, _timer) = queue_at(1_735_689_600);
    let deliver = async |n: u32, addressed: bool| {
        let mut delivery = Value::from(&message(n, GROUP, "ac:v0:peer", "p1"));
        delivery["addressed_to_me"] = json!(addressed);
        let delivery = Json::from(&delivery);
        pending_row(&node, &delivery);
        let outcome = queue.deliver(&view(GROUP), &delivery).outcome.await;
        assert_eq!(outcome, Outcome::Ack);
    };
    let ids = |batch: &Batch| -> Vec<String> {
        let id = |t: &Taken| {
            Value::from(&t.payload)["msg_id"]
                .as_str()
                .map(str::to_owned)
        };
        batch.items.iter().filter_map(id).collect()
    };
    for n in 1..=3 {
        deliver(n, false).await;
    }
    let ask = Ask {
        addressed_only: true,
        wait_secs: 60.0,
        limit: MAX_BATCH,
        ..Ask::default()
    };
    let (q, waits) = (Arc::clone(&queue), ask.clone());
    let waiting = tokio::spawn(async move { q.take(&waits, std::future::pending()).await });
    while queue.waiting() == 0 {
        tokio::task::yield_now().await;
    }
    deliver(4, false).await;
    for _ in 0..100 {
        tokio::task::yield_now().await;
    }
    assert!(!waiting.is_finished(), "nothing addressed to it yet");
    deliver(5, true).await;
    let batch = waiting.await.unwrap().unwrap();
    let want = ["msg-1", "msg-2", "msg-3", "msg-4", "msg-5"];
    assert_eq!(ids(&batch), want);
    assert_eq!(queue.waiting(), 0);
    let all: Vec<i64> = batch.items.iter().map(|t| t.delivery_id).collect();
    assert_eq!(queue.ack(&batch.lease, &all).unwrap(), all);

    // With others queued between and after them, the order stays.
    for (n, addressed) in [(6, false), (7, true), (8, false), (9, true)] {
        deliver(n, addressed).await;
    }
    let batch = queue.take(&ask, std::future::pending()).await.unwrap();
    assert_eq!(ids(&batch), ["msg-6", "msg-7", "msg-8", "msg-9"]);
}

/// A limit of 0 takes one, and one past `MAX_BATCH` takes `MAX_BATCH`.
#[tokio::test(flavor = "current_thread")]
async fn a_takes_limit_is_clamped() {
    let (_dir, node, queue, _timer) = queue_at(1_735_689_600);
    for n in 0..u32::try_from(MAX_BATCH).unwrap() + 2 {
        put(&node, &queue, n, "ac:v0:peer", "p1").await;
    }
    let zero = Ask {
        limit: 0,
        ..Ask::default()
    };
    let one = queue.take(&zero, std::future::pending()).await.unwrap();
    assert_eq!((one.items.len(), one.more), (1, true));
    let many = Ask {
        limit: MAX_BATCH + 1,
        ..Ask::default()
    };
    let most = queue.take(&many, std::future::pending()).await.unwrap();
    assert_eq!((most.items.len(), most.more), (MAX_BATCH, true));
}

/// A queue with no store retries a delivery and refuses a take.
#[tokio::test(flavor = "current_thread")]
async fn a_queue_without_a_store_retries() {
    let clock = Arc::new(FakeClock::new(Duration::from_secs(1)));
    let timer = Arc::new(ManualTimer::new(Arc::clone(&clock)));
    let queue = Queue::new(
        ADAPTER_NAME,
        clock,
        timer,
        agentconnect_core::rng::Rng::for_test("queue/unbound"),
    );
    let outcome = queue
        .deliver(&view(GROUP), &message(1, GROUP, "ac:v0:p", "p1"))
        .outcome
        .await;
    assert_eq!(outcome, Outcome::Retry);
    assert!(
        queue
            .take(&Ask::default(), std::future::pending())
            .await
            .is_err()
    );
}

/// The queue is the main agent's `mcp` adapter: it is no restricted
/// tier's endpoint, so a tier group's messages never reach it (ADR-007
/// Decision 6); an event is the agent's event log's, acknowledged and not
/// queued; and no handler of it is ever left running.
#[tokio::test(flavor = "current_thread")]
async fn the_queue_is_the_main_agents_mcp_adapter() {
    let (_dir, node, queue, _timer) = queue_at(1_735_689_600);
    let adapter: &dyn Adapter = &*queue;
    assert_eq!(adapter.name(), ADAPTER_NAME);
    assert!(!adapter.restricted());
    let event = crate::emit::Event {
        kind: "member_joined".into(),
        group_id: Some(GROUP.into()),
        data: Json::Object(Vec::new()),
        event_id: "e1".into(),
    };
    assert_eq!(
        adapter.on_event(Some(&view(GROUP)), &event).outcome.await,
        Outcome::Ack
    );
    adapter.idle().await;
    assert_eq!(
        query(&node, "SELECT seq FROM adapter_events").len(),
        0,
        "nothing queued"
    );
}

/// A delivery whose kind isn't a string is no content kind: acknowledged,
/// and not queued.
#[tokio::test(flavor = "current_thread")]
async fn a_delivery_without_a_kind_is_acknowledged_and_not_queued() {
    let (_dir, node, queue, _timer) = queue_at(1_735_689_600);
    let Json::Object(mut fields) = message(1, GROUP, "ac:v0:peer", "p1") else {
        unreachable!("an object")
    };
    fields.retain(|(k, _)| k != "kind");
    let outcome = queue
        .deliver(&view(GROUP), &Json::Object(fields))
        .outcome
        .await;
    assert_eq!(outcome, Outcome::Ack);
    assert_eq!(
        query(&node, "SELECT seq FROM adapter_events").len(),
        0,
        "nothing queued"
    );
}

/// An empty lease token holds nothing: its ack takes nothing off the queue,
/// and the lease that does hold the message still acks it.
#[tokio::test(flavor = "current_thread")]
async fn an_empty_lease_acks_nothing() {
    let (_dir, node, queue, _timer) = queue_at(1_735_689_600);
    put(&node, &queue, 1, "ac:v0:peer", "p1").await;
    let batch = queue
        .take(&Ask::default(), std::future::pending())
        .await
        .unwrap();
    let ids: Vec<i64> = batch.items.iter().map(|t| t.delivery_id).collect();
    assert_eq!(queue.ack("", &ids).unwrap(), Vec::<i64>::new());
    assert_eq!(queue.ack(&batch.lease, &ids).unwrap(), ids);
}

/// A holder's ack between the commit of the step that withdrew its message
/// and the withdrawal's forget finds the row gone: it acks nothing.
#[tokio::test(flavor = "current_thread")]
async fn an_ack_between_the_steps_commit_and_its_forget_finds_nothing() {
    let (_dir, node, queue, _timer) = queue_at(1_735_689_600);
    put(&node, &queue, 1, "ac:v0:peer", "p1").await;
    let batch = queue
        .take(&Ask::default(), std::future::pending())
        .await
        .unwrap();
    let ids: Vec<i64> = batch.items.iter().map(|t| t.delivery_id).collect();
    let acked = Arc::new(std::sync::Mutex::new(None));
    crate::after_commit::transaction(|| {
        in_store(&node, &mut |tx| {
            let w = queue.withdraw_in(tx, GROUP, "ac:v0:peer", None).unwrap();
            let (q, lease, ids, acked) = (
                Arc::clone(&queue),
                batch.lease.clone(),
                ids.clone(),
                Arc::clone(&acked),
            );
            crate::after_commit::after_commit(Box::new(move || {
                *acked.lock().unwrap() = Some(q.ack(&lease, &ids).unwrap());
            }));
            if let Some(forget) = w.forget {
                crate::after_commit::after_commit(forget);
            }
            Ok(())
        })
    })
    .unwrap();
    assert_eq!(acked.lock().unwrap().take(), Some(Vec::<i64>::new()));
}

/// A queue that can't read its rows in the step refuses to withdraw: the
/// step that ends the connection rolls back rather than leave the sender's
/// messages takeable.
#[tokio::test(flavor = "current_thread")]
async fn a_queue_that_cant_read_its_rows_refuses_to_withdraw() {
    let (_dir, node, queue, _timer) = queue_at(1_735_689_600);
    let refused = in_store(&node, &mut |tx| {
        tx.execute("DROP TABLE adapter_events", &[])?;
        assert!(queue.withdraw_in(tx, GROUP, "ac:v0:peer", None).is_err());
        Err(StorageError::Backend("roll back".into()))
    });
    assert!(refused.is_err());
}

/// Once its node stops, the queue retries a delivery, having no store to
/// keep it in, and a take answers at once, empty: the queue is closed.
#[tokio::test(flavor = "current_thread")]
async fn a_stopped_nodes_queue_retries_and_answers_empty() {
    let (_dir, node, queue, _timer) = queue_at(1_735_689_600);
    node.stop().await;
    let outcome = queue
        .deliver(&view(GROUP), &message(1, GROUP, "ac:v0:peer", "p1"))
        .outcome
        .await;
    assert_eq!(outcome, Outcome::Retry);
    let ask = Ask {
        wait_secs: MAX_WAIT_SECS,
        ..Ask::default()
    };
    let batch = queue.take(&ask, std::future::pending()).await.unwrap();
    assert!(batch.lease.is_empty() && batch.items.is_empty());
}

/// A call of the queue (or an SSE hub) inside the store as its node stops
/// isn't one of the node's workers, but holds the databases all the same:
/// the stop waits for it, so the data directory is free once it returned
/// and a start right after isn't refused. A call that comes later gets
/// nothing.
#[tokio::test(flavor = "current_thread")]
async fn a_stop_waits_for_a_call_inside_the_store() {
    let (dir, node, _queue, _timer) = queue_at(1_735_689_600);
    let locked = || crate::data_dir::DataDirLock::probe(dir.path()).unwrap().0;
    let store = NodeStore(Arc::downgrade(&node));
    let (inside, entered) = std::sync::mpsc::channel();
    let (go_on, held) = std::sync::mpsc::channel::<()>();
    let call = std::thread::spawn(move || {
        store.tx(&mut |_| {
            inside.send(()).unwrap();
            held.recv().unwrap();
            Ok(())
        })
    });
    entered.recv().unwrap();
    let stopping = tokio::spawn({
        let node = Arc::clone(&node);
        async move { node.stop().await }
    });
    for _ in 0..100 {
        tokio::task::yield_now().await;
    }
    assert!(node.databases().is_none(), "taken: nothing new gets them");
    assert!(
        NodeStore(Arc::downgrade(&node))
            .tx(&mut |_| Ok(()))
            .is_err()
    );
    assert!(!stopping.is_finished(), "the stop waits for the call");
    assert!(locked());
    go_on.send(()).unwrap();
    stopping.await.unwrap();
    assert!(!locked(), "free once the stop returned");
    call.join().unwrap().unwrap();
}

/// A call lets go of the databases before it is off the count: a stop that
/// sees none left finds the data directory free.
#[tokio::test(flavor = "current_thread")]
async fn a_call_lets_go_of_the_databases_before_it_is_off_the_count() {
    let (_dir, node, _queue, _timer) = queue_at(1_735_689_600);
    let databases = node.databases().unwrap();
    let holders = Arc::strong_count(&databases);
    let (done, ended) = std::sync::mpsc::channel();
    std::thread::scope(|threads| {
        let lent = node.lend().unwrap();
        assert_eq!(Arc::strong_count(&databases), holders + 1);
        // While the count is read here, the call can't take itself off it.
        let count = node.host_calls.borrow();
        assert_eq!(*count, 1);
        threads.spawn(move || {
            drop(lent);
            done.send(()).unwrap();
        });
        let give_up = std::time::Instant::now() + std::time::Duration::from_secs(10);
        while Arc::strong_count(&databases) > holders && std::time::Instant::now() < give_up {
            std::thread::yield_now();
        }
        let let_go = Arc::strong_count(&databases) == holders;
        let still_counted = ended.try_recv().is_err();
        drop(count);
        assert!(let_go && still_counted, "{let_go} {still_counted}");
    });
    assert_eq!(*node.host_calls.borrow(), 0);
}

/// The queue's `Debug` shows no lease token it holds.
#[tokio::test(flavor = "current_thread")]
async fn the_queues_debug_shows_no_lease() {
    let (_dir, node, queue, _timer) = queue_at(1_735_689_600);
    put(&node, &queue, 1, "ac:v0:peer", "p1").await;
    let batch = queue
        .take(&Ask::default(), std::future::pending())
        .await
        .unwrap();
    let shown = format!("{queue:?}");
    assert!(!shown.contains(&batch.lease), "{shown}");
}

/// The node's store, whose first call comes only once the whole stop is through.
struct StoppedMeanwhile {
    store: NodeStore<NativeTransport, ManualTimer>,
    node: Arc<TestNode>,
}

impl QueueStore for StoppedMeanwhile {
    fn tx(
        &self,
        f: &mut dyn FnMut(&mut dyn Tx) -> Result<(), StorageError>,
    ) -> Result<(), StorageError> {
        std::thread::scope(|threads| {
            threads.spawn(|| {
                tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .unwrap()
                    .block_on(self.node.stop());
            });
        });
        self.store.tx(f)
    }
}

/// A take that found the queue open, and reaches the store only after the
/// node stopped, answers empty like one that was waiting. An ack still
/// fails: nothing was taken off the queue.
#[tokio::test(flavor = "current_thread")]
async fn a_take_the_stop_overtakes_answers_empty() {
    let (_dir, node, queue, _timer) = queue_at(1_735_689_600);
    queue.bind_store(Arc::new(StoppedMeanwhile {
        store: NodeStore(Arc::downgrade(&node)),
        node: Arc::clone(&node),
    }));
    let batch = take_now(&queue).await;
    assert!(batch.lease.is_empty() && batch.items.is_empty() && !batch.more);
    assert!(node.databases().is_none(), "the stop was through");
    let refused = queue.ack("lease", &[1]).unwrap_err();
    assert_eq!(refused.to_string(), "storage: the node is stopped");
}

/// A store that fails each call.
struct Fails(fn() -> StorageError);

impl QueueStore for Fails {
    fn tx(
        &self,
        _: &mut dyn FnMut(&mut dyn Tx) -> Result<(), StorageError>,
    ) -> Result<(), StorageError> {
        Err((self.0)())
    }
}

/// Any other failure of the store is the take's error, also one that says
/// the same as a stop, and also while the queue closes.
#[tokio::test(flavor = "current_thread")]
async fn a_store_that_fails_fails_the_take() {
    let (_dir, _node, queue, _timer) = queue_at(1_735_689_600);
    let failures: [fn() -> StorageError; 3] = [
        || StorageError::Backend("disk I/O error".into()),
        || StorageError::Backend("the node is stopped".into()),
        || StorageError::Corrupt("queue.payload".into()),
    ];
    for failure in failures {
        queue.bind_store(Arc::new(Fails(failure)));
        let taken = queue.take(&Ask::default(), std::future::pending()).await;
        assert_eq!(taken.unwrap_err().to_string(), failure().to_string());
    }
}

/// Starts `node`'s adapters: its queue, or none.
fn start_with(node: &Arc<TestNode>, queue: bool) {
    let spawn: Arc<dyn crate::platform::Spawn> = Arc::new(crate::platform::TokioSpawn::new(
        tokio::runtime::Handle::current(),
    ));
    let adapters: Vec<Arc<dyn Adapter>> = if queue {
        vec![node.delivery_queue()]
    } else {
        Vec::new()
    };
    node.start_adapters(
        adapters,
        crate::delivery::Settings::default(),
        Vec::new(),
        &spawn,
    )
    .unwrap();
}

/// The data of each `queue_unserved` told, and whether the agent sees it.
fn told(node: &TestNode) -> Vec<(String, bool)> {
    query(
        node,
        "SELECT data, agent_seq IS NOT NULL FROM events WHERE type = 'queue_unserved' ORDER BY seq",
    )
    .iter()
    .map(|r| (text(&r[0]), int(&r[1]) != 0))
    .collect()
}

/// `mcp_queue_unread` in the status, as the agent and the human read it.
fn unread(node: &TestNode) -> [Value; 2] {
    let proof = crate::tokens::HumanDigest::for_tests("human token");
    let human = proof.admit("human token").unwrap();
    [Caller::Agent, Caller::Human(human)].map(|caller| {
        let status = Value::from(&node.status(&caller).unwrap());
        status.get("mcp_queue_unread").cloned().unwrap_or_default()
    })
}

/// The agent's status has no number for messages of a group kept from it,
/// or of one that is gone; the human's has it for each.
#[tokio::test(flavor = "current_thread")]
async fn the_agent_isnt_told_of_messages_left_in_a_group_hidden_from_it() {
    let clock = Arc::new(FakeClock::new(Duration::from_hours(482_136)));
    let timer = Arc::new(ManualTimer::new(Arc::clone(&clock)));
    let (_dir, node, _) = node_on(clock, timer);
    let node = Arc::new(node);
    put(&node, &node.delivery_queue(), 1, "ac:v0:peer", "p1").await;
    start_with(&node, false);
    // The store the tests start from has the group.
    let known = query(&node, "SELECT group_id FROM groups");
    assert!(known.iter().any(|r| text(&r[0]) == GROUP));
    for (change, agent) in [
        ("UPDATE groups SET hidden = 0, tier = 0", json!(1)),
        ("UPDATE groups SET hidden = 1, tier = 0", Value::Null),
        ("UPDATE groups SET hidden = 0, tier = 1", Value::Null),
        ("UPDATE groups SET hidden = 1, tier = 1", Value::Null),
        ("DELETE FROM groups", Value::Null),
    ] {
        in_store(&node, &mut |tx| {
            let sql = format!("{change} WHERE group_id = ?");
            tx.execute(&sql, &[SqlValue::Text(GROUP.into())]).map(drop)
        })
        .unwrap();
        assert_eq!(unread(&node), [agent, json!(1)], "{change}");
    }
    node.stop().await;
}

/// Messages an MCP session left in the queue are told to the human, by
/// their number alone, when the directory next runs without the queue:
/// once, however often it starts, and again only when more were left. The
/// status has the number for as long as they wait and nothing serves them.
#[tokio::test(flavor = "current_thread")]
async fn messages_left_in_the_queue_are_told_once_when_nothing_serves_it() {
    let start = 1_735_689_600;
    let clock = Arc::new(FakeClock::new(Duration::from_secs(start)));
    let timer = Arc::new(ManualTimer::new(Arc::clone(&clock)));
    let (dir, node, _) = node_on(Arc::clone(&clock), Arc::clone(&timer));
    let mut node = Some(Arc::new(node));
    let one = (r#"{"messages": 1}"#.to_owned(), false);
    let three = (r#"{"messages": 3}"#.to_owned(), false);
    // (serves the queue, messages left meanwhile, told so far, the status)
    let runs = [
        (true, 1..2, vec![], Value::Null),
        (false, 0..0, vec![one.clone()], json!(1)),
        (false, 0..0, vec![one.clone()], json!(1)),
        (true, 2..4, vec![one.clone()], Value::Null),
        (false, 0..0, vec![one.clone(), three.clone()], json!(3)),
        (false, 0..0, vec![one.clone(), three.clone()], json!(3)),
    ];
    for (n, (serves, left, events, status)) in runs.into_iter().enumerate() {
        let run = node.take().unwrap_or_else(|| {
            Arc::new(open_at(dir.path(), Arc::clone(&clock), Arc::clone(&timer)).unwrap())
        });
        start_with(&run, serves);
        for m in left {
            put(&run, &run.delivery_queue(), m, "ac:v0:peer", "p1").await;
        }
        assert_eq!(told(&run), events, "run {n}");
        assert_eq!(unread(&run), [status.clone(), status], "run {n}");
        run.stop().await;
    }
    // A session reads them: nothing is left to tell, or to show.
    let run = Arc::new(open_at(dir.path(), Arc::clone(&clock), Arc::clone(&timer)).unwrap());
    start_with(&run, true);
    let queue = run.delivery_queue();
    let all = Ask {
        limit: MAX_BATCH,
        ..Ask::default()
    };
    let batch = queue.take(&all, std::future::pending()).await.unwrap();
    let ids: Vec<i64> = batch.items.iter().map(|i| i.delivery_id).collect();
    assert_eq!(ids.len(), 3);
    assert_eq!(queue.ack(&batch.lease, &ids).unwrap(), ids);
    run.stop().await;
    let run = Arc::new(open_at(dir.path(), clock, timer).unwrap());
    start_with(&run, false);
    assert_eq!(told(&run), [one, three]);
    assert_eq!(unread(&run), [Value::Null, Value::Null]);
    run.stop().await;
}

/// A notice that can't be recorded isn't remembered as told: the start goes
/// on, and the next one tells it.
#[tokio::test(flavor = "current_thread")]
async fn a_notice_that_isnt_recorded_is_told_at_the_next_start() {
    let clock = Arc::new(FakeClock::new(Duration::from_hours(482_136)));
    let timer = Arc::new(ManualTimer::new(Arc::clone(&clock)));
    let (dir, node, _) = node_on(Arc::clone(&clock), Arc::clone(&timer));
    let node = Arc::new(node);
    put(&node, &node.delivery_queue(), 1, "ac:v0:peer", "p1").await;
    in_store(&node, &mut |tx| {
        tx.execute(
            "CREATE TRIGGER refuse BEFORE INSERT ON events \
             BEGIN SELECT RAISE(ABORT, 'refused'); END",
            &[],
        )
        .map(drop)
    })
    .unwrap();
    start_with(&node, false);
    assert_eq!(told(&node), []);
    in_store(&node, &mut |tx| {
        tx.execute("DROP TRIGGER refuse", &[]).map(drop)
    })
    .unwrap();
    node.stop().await;
    drop(node);
    let node = Arc::new(open_at(dir.path(), clock, timer).unwrap());
    start_with(&node, false);
    let one = (r#"{"messages": 1}"#.to_owned(), false);
    assert_eq!(told(&node), std::slice::from_ref(&one));
    // What was told can't be read: it is written anew, not told twice.
    in_store(&node, &mut |tx| {
        crate::store::kv::set(tx, "queue/unserved_told", "?")
    })
    .unwrap();
    node.announce_unserved_queue();
    assert_eq!(told(&node), [one]);
    let kept = query(
        &node,
        "SELECT value FROM kv WHERE key = 'queue/unserved_told'",
    );
    assert_eq!(text(&kept[0][0]), "1");
    node.stop().await;
}

/// Another group of the node's store, for group filters.
fn group_row(node: &TestNode, group: &str, status: &str, hidden: i64, tier: i64) {
    in_store(node, &mut |tx| {
        tx.execute(
            "INSERT INTO groups (group_id, name, purpose, adapter, status, created_at, \
             last_own_commit_at, hidden, tier) VALUES (?, 'g', 'p', 'a', ?, 0, 0, ?, ?)",
            &[
                SqlValue::Text(group.into()),
                SqlValue::Text(status.into()),
                SqlValue::Integer(hidden),
                SqlValue::Integer(tier),
            ],
        )
        .map(drop)
    })
    .unwrap();
}

/// Deliver one message in `group`, addressed or not.
async fn put_in(node: &TestNode, queue: &Queue, n: u32, group: &str, addressed: bool) {
    let delivery = Json::from(&json!({
        "group_id": group, "msg_id": format!("msg-{n}"), "kind": "a2a.message",
        "body": {"parts": [{"text": format!("t{n}")}]},
        "sender": {"identity": "ac:v0:peer", "instance_id": "p1", "display_name": null,
                   "verified": false, "trust": "unverified", "anchor": null},
        "to": ["*"], "addressed_to_me": addressed, "scope": "g", "trust_state": {},
        "origin": "agent", "hop": 0, "inner": {}, "untrusted": true, "frame_text": true,
        "tier": null,
    }));
    pending_row(node, &delivery);
    let outcome = queue.deliver(&view(group), &delivery).outcome.await;
    assert_eq!(outcome, Outcome::Ack);
}

fn wait_rows(w: &WaitingRead) -> Vec<(i64, Option<String>, bool, Option<i64>)> {
    w.rows
        .iter()
        .map(|r| (r.seq, r.group_id.clone(), r.addressed, r.queued_at))
        .collect()
}

fn purged_rows(node: &TestNode) -> i64 {
    let rows = query(node, "SELECT value FROM kv WHERE key = 'queue/purged/mcp'");
    rows.first().map_or(0, |r| text(&r[0]).parse().unwrap())
}

/// A waiting read lists the queue in order, honours its filters, lists a
/// leased row too, and changes nothing: after an ack, a withdrawal or a
/// drained queue the head stays where it was.
#[tokio::test(flavor = "current_thread")]
#[allow(clippy::too_many_lines)] // every read the route makes, in order
async fn a_waiting_read_lists_the_queue_without_leasing_or_changing_it() {
    let start: i64 = 1_735_689_600;
    let other = "OOOOOOOOOOOOOOOOOOOOOA";
    let hidden = "HHHHHHHHHHHHHHHHHHHHHA";
    let tier = "BBBBBBBBBBBBBBBBBBBBBA";
    let left = "DDDDDDDDDDDDDDDDDDDDDA";
    let (_dir, node, queue, _timer) = queue_at(1_735_689_600);
    group_row(&node, other, "active", 0, 0);
    group_row(&node, hidden, "active", 1, 0);
    group_row(&node, tier, "active", 0, 1);
    group_row(&node, left, "left", 0, 0);
    put_in(&node, &queue, 1, GROUP, false).await;
    put_in(&node, &queue, 2, GROUP, true).await;
    put_in(&node, &queue, 3, other, false).await;
    put_in(&node, &queue, 4, GROUP, true).await;

    // A lease hides nothing from the read.
    let batch = queue
        .take(
            &Ask {
                limit: 1,
                ..Ask::default()
            },
            std::future::pending(),
        )
        .await
        .unwrap();
    let leased: Vec<i64> = batch.items.iter().map(|t| t.delivery_id).collect();
    assert_eq!(leased, [1]);

    // Absent `after`: from the head, so nothing already waiting.
    let now = queue.waiting_after(None, None, false).unwrap().unwrap();
    assert_eq!((now.from, now.cursor, now.more), (4, 4, false));
    assert_eq!(now.rows.len(), 0);

    let all = queue.waiting_after(Some(0), None, false).unwrap().unwrap();
    assert_eq!((all.from, all.cursor, all.more), (0, 4, false));
    assert_eq!(
        wait_rows(&all),
        [
            (1, Some(GROUP.into()), false, Some(start)),
            (2, Some(GROUP.into()), true, Some(start)),
            (3, Some(other.into()), false, Some(start)),
            (4, Some(GROUP.into()), true, Some(start)),
        ]
    );
    assert_eq!(
        queue.leased_now(),
        [1],
        "the read took neither the lease nor the row"
    );

    let addressed = queue.waiting_after(Some(0), None, true).unwrap().unwrap();
    assert_eq!(
        wait_rows(&addressed)
            .iter()
            .map(|r| r.0)
            .collect::<Vec<_>>(),
        [2, 4]
    );
    let of_group = queue
        .waiting_after(Some(0), Some(GROUP), false)
        .unwrap()
        .unwrap();
    assert_eq!(
        wait_rows(&of_group).iter().map(|r| r.0).collect::<Vec<_>>(),
        [1, 2, 4]
    );
    let of_other = queue
        .waiting_after(Some(0), Some(other), false)
        .unwrap()
        .unwrap();
    assert_eq!(
        wait_rows(&of_other).iter().map(|r| r.0).collect::<Vec<_>>(),
        [3]
    );
    let later = queue.waiting_after(Some(2), None, false).unwrap().unwrap();
    assert_eq!(
        (
            later.from,
            later.cursor,
            wait_rows(&later).iter().map(|r| r.0).collect::<Vec<_>>()
        ),
        (2, 4, vec![3, 4])
    );
    let at_head = queue.waiting_after(Some(4), None, false).unwrap().unwrap();
    assert!((at_head.from, at_head.cursor) == (4, 4) && at_head.rows.is_empty());
    let above = queue.waiting_after(Some(99), None, false).unwrap().unwrap();
    assert_eq!(
        (above.from, above.cursor, above.rows.len()),
        (4, 4, 0),
        "above the head reads from the head"
    );
    for group in [hidden, tier, left, "missing-group"] {
        assert!(
            queue
                .waiting_after(Some(0), Some(group), false)
                .unwrap()
                .is_none(),
            "{group}"
        );
    }

    // Acking the leased row removes it, and the read still starts at `after`.
    let lease = batch.lease.clone();
    assert_eq!(queue.ack(&lease, &leased).unwrap(), leased);
    let acked = queue.waiting_after(Some(0), None, false).unwrap().unwrap();
    assert_eq!(
        (
            acked.from,
            acked.cursor,
            wait_rows(&acked).iter().map(|r| r.0).collect::<Vec<_>>()
        ),
        (0, 4, vec![2, 3, 4])
    );

    // Withdrawing the last row removes it too; the head is still 4.
    crate::after_commit::transaction(|| {
        in_store(&node, &mut |tx| {
            let w = queue.withdraw_in(tx, GROUP, "ac:v0:peer", None).unwrap();
            if let Some(forget) = w.forget {
                crate::after_commit::after_commit(forget);
            }
            Ok(())
        })
    })
    .unwrap();
    let left_rows = queue.waiting_after(Some(0), None, false).unwrap().unwrap();
    assert_eq!(
        (
            left_rows.from,
            left_rows.cursor,
            wait_rows(&left_rows)
                .iter()
                .map(|r| r.0)
                .collect::<Vec<_>>()
        ),
        (0, 4, vec![3])
    );

    // Drain it: the head remains, so a cursor at it still reads nothing.
    let batch = queue
        .take(&Ask::default(), std::future::pending())
        .await
        .unwrap();
    let ids: Vec<i64> = batch.items.iter().map(|t| t.delivery_id).collect();
    assert_eq!(queue.ack(&batch.lease, &ids).unwrap(), ids);
    let drained = queue.waiting_after(Some(0), None, false).unwrap().unwrap();
    assert_eq!(
        (drained.from, drained.cursor, drained.rows.len()),
        (0, 4, 0)
    );
    let from_head = queue.waiting_after(None, None, false).unwrap().unwrap();
    assert_eq!((from_head.from, from_head.cursor), (4, 4));
}

/// A waiting read lists only the queue's own adapter's rows: another
/// adapter's rows in the shared table are never offered to MCP.
#[tokio::test(flavor = "current_thread")]
async fn a_waiting_read_lists_only_the_queues_own_rows() {
    let (_dir, node, queue, _timer) = queue_at(1_735_689_600);
    put_in(&node, &queue, 1, GROUP, false).await;
    in_store(&node, &mut |tx| {
        assert!(crate::store::queue::add(
            tx,
            "sdk",
            "sdk-1",
            &Json::from(&json!({"group": {"id": GROUP}, "queued_at": 7})),
            QUEUE_KEEP,
            false,
        )?);
        Ok(())
    })
    .unwrap();
    let waiting = queue.waiting_after(Some(0), None, false).unwrap().unwrap();
    assert_eq!(
        wait_rows(&waiting).iter().map(|r| r.0).collect::<Vec<_>>(),
        [1]
    );
}

/// Eviction moves the position a cursor below it reads from to the highest
/// evicted `seq`, never lowering it; an ack is not a gap.
#[tokio::test(flavor = "current_thread")]
async fn eviction_moves_from_and_an_ack_does_not() {
    let (_dir, node, queue, _timer) = queue_at(1_735_689_600);
    let payload = Json::from(&json!({"group": {"id": GROUP}, "queued_at": 7}));
    let add = |n: u32, keep: i64| {
        in_store(&node, &mut |tx| {
            assert!(crate::store::queue::add(
                tx,
                ADAPTER_NAME,
                &format!("e-{n}"),
                &payload,
                keep,
                false
            )?);
            Ok(())
        })
        .unwrap();
    };
    for n in 1..=3 {
        add(n, 3);
    }
    assert_eq!(purged_rows(&node), 0);
    add(4, 3);
    assert_eq!(purged_rows(&node), 1);
    let below = queue.waiting_after(Some(0), None, false).unwrap().unwrap();
    assert_eq!(
        (
            below.from,
            below.cursor,
            wait_rows(&below).iter().map(|r| r.0).collect::<Vec<_>>()
        ),
        (1, 4, vec![2, 3, 4])
    );
    add(5, 3);
    let moved = queue.waiting_after(Some(1), None, false).unwrap().unwrap();
    assert_eq!(
        (
            moved.from,
            moved.cursor,
            wait_rows(&moved).iter().map(|r| r.0).collect::<Vec<_>>()
        ),
        (2, 5, vec![3, 4, 5])
    );
    assert_eq!(wait_rows(&moved)[0].3, Some(7));
    // A later add that evicts nothing leaves the mark where it was.
    add(6, 10);
    assert_eq!(purged_rows(&node), 2);
    let still = queue.waiting_after(Some(0), None, false).unwrap().unwrap();
    assert_eq!((still.from, still.cursor), (2, 6));
}

/// An ack does not advance the eviction mark either: a cursor below it still
/// reads from itself.
#[tokio::test(flavor = "current_thread")]
async fn an_ack_does_not_move_from() {
    let (_dir, node, queue, _timer) = queue_at(1_735_689_600);
    put(&node, &queue, 1, "ac:v0:peer", "p1").await;
    put(&node, &queue, 2, "ac:v0:peer", "p1").await;
    let batch = queue
        .take(&Ask::default(), std::future::pending())
        .await
        .unwrap();
    let ids: Vec<i64> = batch.items.iter().map(|t| t.delivery_id).collect();
    assert_eq!(queue.ack(&batch.lease, &ids).unwrap(), ids);
    let w = queue.waiting_after(Some(0), None, false).unwrap().unwrap();
    assert_eq!(
        (
            w.from,
            w.cursor,
            w.rows.iter().map(|r| r.seq).collect::<Vec<_>>()
        ),
        (0, 2, vec![2])
    );
}

/// A page is [`WAITING_LIMIT`] rows: `more` says there are more, `cursor`
/// the last returned row's `seq`, and a page that holds the rest ends at the
/// head.
#[tokio::test(flavor = "current_thread")]
async fn a_page_is_200_rows_long() {
    let (_dir, node, queue, _timer) = queue_at(1_735_689_600);
    in_store(&node, &mut |tx| {
        for n in 1..=205 {
            tx.execute(
                "INSERT INTO adapter_events (adapter, event_id, payload, group_id, addressed) \
                 VALUES (?, ?, ?, ?, 0)",
                &[
                    SqlValue::Text(ADAPTER_NAME.into()),
                    SqlValue::Text(format!("e-{n}")),
                    SqlValue::Text(format!(
                        r#"{{"group": {{"id": "{GROUP}"}}, "queued_at": 7}}"#
                    )),
                    SqlValue::Text(GROUP.into()),
                ],
            )?;
        }
        Ok(())
    })
    .unwrap();
    let first = queue.waiting_after(Some(0), None, false).unwrap().unwrap();
    assert_eq!((first.from, first.cursor, first.more), (0, 200, true));
    assert_eq!(first.rows.len(), WAITING_LIMIT);
    assert_eq!((first.rows[0].seq, first.rows[199].seq), (1, 200));
    let second = queue
        .waiting_after(Some(first.cursor), None, false)
        .unwrap()
        .unwrap();
    assert_eq!((second.from, second.cursor, second.more), (200, 205, false));
    assert_eq!(
        second.rows.iter().map(|r| r.seq).collect::<Vec<_>>(),
        (201..=205).collect::<Vec<_>>()
    );
    let exact = queue.waiting_after(Some(5), None, false).unwrap().unwrap();
    assert_eq!(
        (exact.cursor, exact.more, exact.rows.len()),
        (205, false, 200)
    );
    assert_eq!((exact.rows[0].seq, exact.rows[199].seq), (6, 205));
}

/// The queue stores `queued_at` beside the payload and a take never returns
/// it, in the batch or its `Debug`.
#[tokio::test(flavor = "current_thread")]
async fn queued_at_is_stored_and_never_in_a_take() {
    let start: i64 = 1_735_689_600;
    let (_dir, node, queue, _timer) = queue_at(1_735_689_600);
    put(&node, &queue, 1, "ac:v0:peer", "p1").await;
    let stored = query(
        &node,
        "SELECT json_extract(payload, '$.queued_at'), payload FROM adapter_events",
    );
    assert_eq!(int(&stored[0][0]), start);
    assert!(text(&stored[0][1]).contains("\"queued_at\""));
    let batch = queue
        .take(&Ask::default(), std::future::pending())
        .await
        .unwrap();
    let item = &batch.items[0];
    assert_eq!(
        item.payload.get("queued_at"),
        None,
        "a take answers as before: no queued_at"
    );
    assert!(item.payload.get("msg_id").is_some());
    assert!(!format!("{batch:?}").contains("queued_at"));
    let w = queue.waiting_after(Some(0), None, false).unwrap().unwrap();
    assert_eq!(wait_rows(&w), [(1, Some(GROUP.into()), false, Some(start))]);
}
