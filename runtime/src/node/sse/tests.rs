//! The node's SSE hubs against the Python hub's recorded steps
//! (`testdata/runtime-sse-hub.json`), and the withdraw contract in the
//! step's transaction, for the feed and what subscribers haven't read.

use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::Duration;

use serde_json::{Value, json};

use crate::delivery::conformance::{Takeable, check_withdraw_in};
use crate::delivery::{Adapter, Outcome};
use crate::emit::Event;
use crate::node::Node;
use crate::node::delivery_queue::NodeStore;
use crate::node::test_support::{node_on, without_instance_mark};
use crate::platform::{
    FakeClock, ManualTimer, NativeTransport, SqlValue, Storage as _, StorageError, Tx,
};
use crate::pyjson::Json;
use crate::sse::{Item, SseHub, Subscription};

type TestNode = Node<NativeTransport, ManualTimer>;

fn load() -> Value {
    let path =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../testdata/runtime-sse-hub.json");
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

/// A node over the data-directory fixture, its clock at `start`, and its
/// timer.
fn node_at(
    start: u64,
) -> (
    tempfile::TempDir,
    Arc<TestNode>,
    Arc<FakeClock>,
    Arc<ManualTimer>,
) {
    let clock = Arc::new(FakeClock::new(Duration::from_secs(start)));
    let timer = Arc::new(ManualTimer::new(Arc::clone(&clock)));
    let (dir, node, _) = node_on(Arc::clone(&clock), Arc::clone(&timer));
    (dir, Arc::new(node), clock, timer)
}

fn in_store(
    node: &TestNode,
    f: &mut dyn FnMut(&mut dyn Tx) -> Result<(), StorageError>,
) -> Result<(), StorageError> {
    node.databases().unwrap().store().transaction(|tx| f(tx))
}

/// The pending inbox row a worker hands `delivery` over from: the hub
/// appends a message only while its row is pending and its sender's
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

fn query(node: &TestNode, sql: &str) -> Vec<Vec<SqlValue>> {
    node.databases()
        .unwrap()
        .store()
        .transaction(|tx| tx.query(sql, &[]))
        .unwrap()
}

fn cell(v: &SqlValue) -> Value {
    match v {
        SqlValue::Null => Value::Null,
        SqlValue::Integer(n) => json!(n),
        SqlValue::Text(t) => json!(t),
        other => panic!("{other:?}"),
    }
}

/// Both feeds' rows, their purge marks, and each subscription's unread
/// items, as the recording keeps them.
fn snapshot(
    node: &TestNode,
    hubs: &[Arc<SseHub>; 2],
    subs: &[(String, Arc<Subscription>)],
) -> Value {
    let mut feeds = serde_json::Map::new();
    for table in ["feed", "feed_restricted"] {
        let rows = query(
            node,
            &format!("SELECT seq, key, group_id, payload, at FROM {table} ORDER BY seq"),
        );
        feeds.insert(
            table.into(),
            rows.iter()
                .map(|r| Value::Array(r.iter().map(cell).collect()))
                .collect(),
        );
    }
    let mark = |key: &str| {
        query(node, &format!("SELECT value FROM kv WHERE key = '{key}'"))
            .first()
            .map_or(Value::Null, |r| cell(&r[0]))
    };
    let subs: serde_json::Map<String, Value> = subs
        .iter()
        .map(|(name, sub)| {
            (
                name.clone(),
                json!({
                    "unread": sub.unread(),
                    "listening": hubs.iter().any(|h| h.is_listening(sub)),
                    "overflowed": sub.overflowed(),
                }),
            )
        })
        .collect();
    json!({
        "feeds": feeds,
        "purged": {
            "feed_purged": mark("feed_purged"),
            "feed_purged_restricted": mark("feed_purged_restricted"),
        },
        "subs": subs,
    })
}

/// The subscription a step names (`S1` for the first made).
fn by_name(subs: &[(String, Arc<Subscription>)], name: &str) -> Arc<Subscription> {
    Arc::clone(&subs.iter().find(|(n, _)| n == name).unwrap().1)
}

fn item_json(item: &Item) -> Value {
    json!({
        "id": item.seq.to_string(),
        "group_id": item.group_id,
        "payload": Value::from(&item.payload),
        "frame": String::from_utf8(item.frame()).unwrap(),
    })
}

fn event(e: &Value) -> Event {
    Event {
        kind: e["type"].as_str().unwrap().into(),
        group_id: e["group_id"].as_str().map(str::to_owned),
        data: Json::from(&e["data"]),
        event_id: e["event_id"].as_str().unwrap().into(),
    }
}

/// The recorded steps, one after another: deliveries with and without a
/// listener, events, repeats, subscriptions and their resumes, reads, a
/// subscriber too slow, the clock past the retention, purges, and
/// withdrawals, on both audiences' hubs.
#[allow(clippy::too_many_lines)] // one arm per recorded op
#[tokio::test(flavor = "current_thread")]
async fn the_hubs_keep_their_feeds_as_the_python_hub_does() {
    let file = load();
    let constants = &file["constants"];
    let (_dir, node, clock, timer) = node_at(file["start"].as_u64().unwrap());
    let retention = constants["retention_secs"].as_i64().unwrap();
    let queue = usize::try_from(constants["subscriber_queue"].as_u64().unwrap()).unwrap();
    // Hubs as the node makes them, with the recording's retention and
    // queue size, bound to the node's store as the node binds its own.
    let hubs: [Arc<SseHub>; 2] = [false, true].map(|restricted| {
        let clock: Arc<dyn agentconnect_core::clock::Clock> = clock.clone();
        let hub = Arc::new(SseHub::new(restricted, clock, retention).with_subscriber_queue(queue));
        hub.bind_store(Arc::new(NodeStore(Arc::downgrade(&node))));
        hub
    });
    let hub_of = |step: &Value| match step["hub"].as_str().unwrap() {
        "main" => &hubs[0],
        "restricted" => &hubs[1],
        other => panic!("{other}"),
    };
    let mut subs: Vec<(String, Arc<Subscription>)> = Vec::new();
    for (n, step) in file["steps"].as_array().unwrap().iter().enumerate() {
        let label = format!("step {n} ({})", step["op"].as_str().unwrap());
        let got = match step["op"].as_str().unwrap() {
            "deliver" => {
                let view = Json::from(&step["view"]);
                let delivery = Json::from(&step["delivery"]);
                pending_row(&node, &delivery);
                match hub_of(step).deliver(&view, &delivery).outcome.await {
                    Outcome::Ack => json!("ack"),
                    Outcome::Retry => json!("retry"),
                }
            }
            "event" => {
                let view = (!step["view"].is_null()).then(|| Json::from(&step["view"]));
                let outcome = hub_of(step)
                    .on_event(view.as_ref(), &event(&step["event"]))
                    .outcome
                    .await;
                assert_eq!(outcome, Outcome::Ack, "{label}");
                Value::Null
            }
            "subscribe" => {
                let sub = hub_of(step)
                    .subscribe(step["group"].as_str(), step["last_event_id"].as_str())
                    .unwrap();
                let name = format!("S{}", subs.len() + 1);
                subs.push((name.clone(), sub));
                json!(name)
            }
            "read" => {
                let sub = by_name(&subs, step["sub"].as_str().unwrap());
                let items: Vec<Value> = sub.drain().iter().map(item_json).collect();
                json!({"items": items, "overflowed": sub.overflowed()})
            }
            "unsubscribe" => {
                let sub = by_name(&subs, step["sub"].as_str().unwrap());
                for hub in &hubs {
                    hub.unsubscribe(&sub);
                }
                Value::Null
            }
            "withdraw" => {
                let instances: Option<BTreeSet<String>> = step["instances"]
                    .as_array()
                    .map(|i| i.iter().map(|v| v.as_str().unwrap().to_owned()).collect());
                let (group, identity) = (
                    step["group"].as_str().unwrap(),
                    step["identity"].as_str().unwrap(),
                );
                let hub = hub_of(step);
                let mut gone = Vec::new();
                crate::after_commit::transaction(|| {
                    in_store(&node, &mut |tx| {
                        let w = hub
                            .withdraw_in(tx, group, identity, instances.as_ref())
                            .unwrap();
                        assert!(
                            w.forget.is_none(),
                            "nothing left to forget after the commit"
                        );
                        gone = w.gone;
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
            "advance" => {
                timer.advance(Duration::from_secs_f64(step["secs"].as_f64().unwrap()));
                Value::Null
            }
            "purge" => json!(hub_of(step).purge().unwrap()),
            other => panic!("{label}: {other}"),
        };
        assert_eq!(without_instance_mark(got), step["result"], "{label}");
        assert_eq!(
            without_instance_mark(snapshot(&node, &hubs, &subs)),
            step["after"],
            "{label}: after"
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

async fn put(node: &TestNode, hub: &SseHub, n: u32, sender: &str, instance: &str) {
    let delivery = message(n, GROUP, sender, instance);
    pending_row(node, &delivery);
    let outcome = hub.deliver(&view(GROUP), &delivery).outcome.await;
    assert_eq!(outcome, Outcome::Ack);
}

/// What a consumer could read now, by msg id: what a resume from the
/// start would replay, and what each subscriber has unread.
fn readable(node: &Arc<TestNode>, subs: Vec<Arc<Subscription>>) -> Takeable {
    let node = Arc::clone(node);
    Arc::new(move || {
        let id = |payload: &Json| match payload.get("msg_id") {
            Some(Json::String(id)) => id.clone(),
            other => panic!("{other:?}"),
        };
        let mut ids: Vec<String> =
            query(&node, "SELECT json_extract(payload, '$.msg_id') FROM feed")
                .iter()
                .map(|r| match &r[0] {
                    SqlValue::Text(t) => t.clone(),
                    other => panic!("{other:?}"),
                })
                .collect();
        ids.extend(subs.iter().flat_map(|s| s.peek()).map(|i| id(&i.payload)));
        ids.sort();
        ids.dedup();
        ids
    })
}

/// The feed keeps the newest 10,000 items: the one that fills it drops
/// nothing, the next drops the oldest.
#[tokio::test(flavor = "current_thread")]
async fn a_full_feed_drops_its_oldest_item() {
    let (_dir, node, _clock, _timer) = node_at(1_735_689_600);
    let hub = node.sse_hub(false);
    let _reader = hub.subscribe(None, None).unwrap();
    in_store(&node, &mut |tx| {
        tx.execute("DELETE FROM feed", &[])?;
        tx.execute(
            "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 9999) \
             INSERT INTO feed (key, payload, at) SELECT 'old-' || i, '{}', 1735689600 FROM n",
            &[],
        )?;
        Ok(())
    })
    .unwrap();
    let kept = || {
        let rows = query(
            &node,
            "SELECT COUNT(*), SUM(key = 'old-1'), SUM(key = 'old-2') FROM feed",
        );
        rows[0]
            .iter()
            .map(|v| match v {
                SqlValue::Integer(n) => *n,
                other => panic!("{other:?}"),
            })
            .collect::<Vec<_>>()
    };
    put(&node, &hub, 1, "ac:v0:peer", "p1").await;
    assert_eq!(kept(), [10_000, 1, 1]);
    put(&node, &hub, 2, "ac:v0:peer", "p1").await;
    assert_eq!(kept(), [10_000, 0, 1]);
}

/// The withdraw contract in the step's transaction, for the feed and a
/// subscriber's unread items alike: committed, the sender's items are gone
/// from both and can't be read between the commit and the forget nor
/// after; rolled back, all of them can be read again; another sender's stay
/// throughout. The plain withdraw is refused.
#[tokio::test(flavor = "current_thread")]
async fn a_withdrawal_in_the_step_keeps_the_contract() {
    for commit in [true, false] {
        let (_dir, node, _clock, _timer) = node_at(1_735_689_600);
        let hub = node.sse_hub(false);
        let sub = hub.subscribe(None, None).unwrap();
        put(&node, &hub, 1, "ac:v0:peer", "p1").await;
        put(&node, &hub, 2, "ac:v0:other", "o1").await;
        put(&node, &hub, 3, "ac:v0:peer", "p2").await;
        let all = readable(&node, vec![Arc::clone(&sub)]);
        let n2 = Arc::clone(&node);
        let in_tx =
            move |f: &mut dyn FnMut(&mut dyn Tx) -> Result<(), StorageError>| in_store(&n2, f);
        let adapter: &dyn Adapter = &*hub;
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
        // What the subscriber reads matches: the other sender's always, the
        // peer's back in order after a rollback.
        let left: Vec<i64> = sub.unread();
        assert_eq!(left.len(), if commit { 1 } else { 3 }, "commit {commit}");
        assert!(left.windows(2).all(|w| w[0] < w[1]), "in order: {left:?}");
        assert!(
            adapter.withdraw(GROUP, "ac:v0:peer", None).is_err(),
            "only in the step"
        );
    }
}

/// A reader waits for its next item and gets it once it is published; one
/// that overflowed gets what it had unread, then `None`: its consumer
/// resumes with the last id it handled.
#[tokio::test(flavor = "current_thread")]
async fn a_subscriber_waits_for_its_next_item_and_ends_once_it_overflowed() {
    let (_dir, node, clock, _timer) = node_at(1_735_689_600);
    let clock: Arc<dyn agentconnect_core::clock::Clock> = clock;
    let hub = Arc::new(SseHub::new(false, clock, 3600).with_subscriber_queue(1));
    hub.bind_store(Arc::new(NodeStore(Arc::downgrade(&node))));
    let sub = hub.subscribe(None, None).unwrap();
    let reader = Arc::clone(&sub);
    let waiting = tokio::spawn(async move { reader.next().await });
    tokio::task::yield_now().await;
    assert!(!waiting.is_finished(), "nothing to read yet");
    put(&node, &hub, 1, "ac:v0:peer", "p1").await;
    let first = waiting.await.unwrap().expect("the item published");
    assert_eq!(
        first.payload.get("msg_id"),
        Some(&Json::String("msg-1".into()))
    );
    // Its cap is 1 live item past the replay and the gap's place: the
    // third unread drops it.
    for n in 2..=4 {
        put(&node, &hub, n, "ac:v0:peer", "p1").await;
    }
    assert!(sub.overflowed());
    assert!(!hub.is_listening(&sub));
    let mut read = Vec::new();
    while let Some(item) = sub.next().await {
        read.push(item.seq);
    }
    assert_eq!(read.len(), 2, "what it had unread, then the end");
}

/// A node that started with its main hub serves it (and not the
/// restricted tier's, which wasn't registered), and its retention timer
/// purges the feed once an item is past the retention, with no traffic to
/// trigger it.
#[tokio::test(flavor = "current_thread")]
async fn the_served_hubs_feed_is_purged_on_a_timer() {
    use crate::delivery::Settings;
    use crate::platform::{Spawn, TokioSpawn};
    let (_dir, node, _clock, timer) = node_at(1_735_689_600);
    let hub = node.sse_hub(false);
    let spawn: Arc<dyn Spawn> = Arc::new(TokioSpawn::new(tokio::runtime::Handle::current()));
    node.start_adapters(
        vec![Arc::clone(&hub) as Arc<dyn Adapter>],
        Settings::default(),
        vec!["sse".into()],
        &spawn,
    )
    .unwrap();
    assert!(node.served_sse(false).is_some());
    assert!(
        node.served_sse(true).is_none(),
        "the tier's hub wasn't registered"
    );
    // An event, appended whether anyone listens or not: a message would
    // need a pending inbox row, which the node's own delivery worker
    // would hand over again after the purge.
    let event = Event {
        kind: "member_joined".into(),
        group_id: None,
        data: Json::Null,
        event_id: "e1".into(),
    };
    assert_eq!(hub.on_event(None, &event).outcome.await, Outcome::Ack);
    let feed = |node: &TestNode| query(node, "SELECT seq FROM feed").len();
    assert_eq!(feed(&node), 1);
    // Past the retention (the config's default, an hour), and the timer's
    // next minute.
    timer.advance(Duration::from_mins(61));
    for _ in 0..200 {
        if feed(&node) == 0 {
            break;
        }
        tokio::task::yield_now().await;
    }
    assert_eq!(feed(&node), 0, "purged on the timer");

    // A purge the store fails is tried at the next interval: the timer
    // goes on.
    let rename = |from: &str, to: &str| {
        in_store(&node, &mut |tx| {
            tx.execute(&format!("ALTER TABLE {from} RENAME TO {to}"), &[])
                .map(drop)
        })
        .unwrap();
    };
    let next = Event {
        event_id: "e2".into(),
        ..event
    };
    assert_eq!(hub.on_event(None, &next).outcome.await, Outcome::Ack);
    rename("feed", "feed_away");
    timer.advance(Duration::from_mins(61));
    for _ in 0..200 {
        tokio::task::yield_now().await;
    }
    rename("feed_away", "feed");
    assert_eq!(feed(&node), 1, "the failed purge removed nothing");
    timer.advance(Duration::from_mins(61));
    for _ in 0..200 {
        if feed(&node) == 0 {
            break;
        }
        tokio::task::yield_now().await;
    }
    assert_eq!(feed(&node), 0, "purged at a later interval");
    node.stop().await;
}

/// A listener on another group doesn't take a group's message: it is handed
/// over again until somebody listens to that group or to all of them.
#[tokio::test(flavor = "current_thread")]
async fn a_listener_on_another_group_takes_nothing() {
    let (_dir, node, _clock, _timer) = node_at(1_735_689_600);
    let hub = node.sse_hub(false);
    let elsewhere = hub.subscribe(Some("g2"), None).unwrap();
    let delivery = message(1, GROUP, "ac:v0:peer", "p1");
    pending_row(&node, &delivery);
    let outcome = hub.deliver(&view(GROUP), &delivery).outcome.await;
    assert_eq!(outcome, Outcome::Retry);
    let here = hub.subscribe(Some(GROUP), None).unwrap();
    let outcome = hub.deliver(&view(GROUP), &delivery).outcome.await;
    assert_eq!(outcome, Outcome::Ack);
    assert_eq!(here.unread().len(), 1);
    assert_eq!(elsewhere.unread().len(), 0);
}

/// A feed the store can't write acknowledges nothing: a message and an
/// event are to be handed over again, no subscriber sees them, and a
/// withdrawal that can't read the feed is refused, so the step that asked
/// for it rolls back. The feed back, the same message goes through.
#[tokio::test(flavor = "current_thread")]
async fn a_feed_the_store_cant_reach_acknowledges_nothing() {
    let (_dir, node, clock, _timer) = node_at(1_735_689_600);
    let clock: Arc<dyn agentconnect_core::clock::Clock> = clock;
    let hub = SseHub::new(false, clock, 3_600);
    hub.bind_store(Arc::new(NodeStore(Arc::downgrade(&node))));
    let sub = hub.subscribe(Some("g"), None).unwrap();
    assert_eq!(sub.group(), Some("g"));
    let delivery = message(1, "g", "ac:v0:peer", "i-1");
    pending_row(&node, &delivery);
    let told = event(&json!({"type": "joined", "group_id": "g", "data": {}, "event_id": "e-1"}));
    let rename = |from: &str, to: &str| {
        in_store(&node, &mut |tx| {
            tx.execute(&format!("ALTER TABLE {from} RENAME TO {to}"), &[])
                .map(drop)
        })
        .unwrap();
    };
    rename("feed", "feed_away");
    assert_eq!(
        hub.deliver(&view("g"), &delivery).outcome.await,
        Outcome::Retry
    );
    assert_eq!(
        hub.on_event(Some(&view("g")), &told).outcome.await,
        Outcome::Retry
    );
    let withdrawn = crate::after_commit::transaction(|| {
        let mut refused = None;
        in_store(&node, &mut |tx| {
            refused = hub.withdraw_in(tx, "g", "ac:v0:peer", None).err();
            Ok(())
        })
        .map(|()| refused)
    })
    .unwrap();
    assert!(
        withdrawn.is_some(),
        "refused, not read as nothing to withdraw"
    );
    rename("feed_away", "feed");
    assert_eq!(sub.drain(), []);
    assert_eq!(
        hub.deliver(&view("g"), &delivery).outcome.await,
        Outcome::Ack
    );
    let got = sub.drain();
    assert_eq!(got.len(), 1);
    assert_eq!(item_json(&got[0])["payload"]["msg_id"], "msg-1");
}
