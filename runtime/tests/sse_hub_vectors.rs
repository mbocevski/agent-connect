//! Contract vector `testdata/runtime-sse-hub.json`: the node's SSE hubs step
//! by step (`TESTING.md`).
#![cfg(feature = "native")]

#[path = "common/replay.rs"]
mod replay;

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use agentconnect_runtime::config::Config;
use agentconnect_runtime::data_dir::{DAEMON_DB, DB_KEY, MLS_DB};
use agentconnect_runtime::delivery::{Adapter, Outcome};
use agentconnect_runtime::emit::Event;
use agentconnect_runtime::identity::Seeded;
use agentconnect_runtime::node::{Node, Options};
use agentconnect_runtime::platform::{
    Clock, FakeClock, KeyStore, ManualTimer, MemoryKeyStore, NativeTransport, SqlValue,
    Storage as _, StorageError, Tx,
};
use agentconnect_runtime::pyjson::{self, Json};
use agentconnect_runtime::sse::{Item, SseHub, Subscription};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

const FILE: &str = "runtime-sse-hub.json";

type TestNode = Node<NativeTransport, ManualTimer>;

fn open_at(start: u64) -> (tempfile::TempDir, Arc<TestNode>, Arc<ManualTimer>) {
    let testdata = Path::new(env!("CARGO_MANIFEST_DIR")).join("../testdata");
    let expected: Value =
        serde_json::from_str(&std::fs::read_to_string(testdata.join("data-dir.json")).unwrap())
            .unwrap();
    let seed = expected["seed"].as_u64().unwrap();
    let dir = tempfile::tempdir().unwrap();
    for name in [MLS_DB, DAEMON_DB] {
        std::fs::copy(testdata.join("data-dir").join(name), dir.path().join(name)).unwrap();
    }
    let keys: Arc<dyn KeyStore> = Arc::new(MemoryKeyStore::new());
    keys.put(
        DB_KEY,
        &Sha256::digest(b"agentconnect/test/data-dir-db-key"),
    )
    .unwrap();
    let mut cfg = Config::from_tables(
        &serde_json::Map::new(),
        false,
        Path::new("/c/config.toml"),
        &BTreeMap::new(),
    )
    .unwrap();
    cfg.data_dir = dir.path().to_owned();
    cfg.relay_url = "ws://127.0.0.1:9".into();
    cfg.relay_host = "relay.test".into();
    let clock = Arc::new(FakeClock::new(Duration::from_secs(start)));
    let timer = Arc::new(ManualTimer::new(Arc::clone(&clock)));
    let node = Node::open(
        &cfg,
        keys,
        clock as Arc<dyn Clock>,
        Arc::clone(&timer),
        Arc::new(NativeTransport::new().unwrap()),
        Options {
            testing: Some(Seeded::new(seed)),
            ..Options::default()
        },
    )
    .unwrap();
    (dir, Arc::new(node), timer)
}

fn in_store(
    node: &TestNode,
    f: &mut dyn FnMut(&mut dyn Tx) -> Result<(), StorageError>,
) -> Result<(), StorageError> {
    node.databases().unwrap().store().transaction(|tx| f(tx))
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
        SqlValue::Text(pyjson::dumps(delivery)),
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

fn to_event(e: &Value) -> Event {
    Event {
        kind: e["type"].as_str().unwrap().into(),
        group_id: e["group_id"].as_str().map(str::to_owned),
        data: Json::from(&e["data"]),
        event_id: e["event_id"].as_str().unwrap().into(),
    }
}

#[test]
fn sse_hub_steps_match_recorded_vectors() {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../testdata")
        .join(FILE);
    let file: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    let constants = &file["constants"];
    let retention = constants["retention_secs"].as_i64().unwrap();
    let queue_len = usize::try_from(constants["subscriber_queue"].as_u64().unwrap()).unwrap();
    let (_dir, node, timer) = open_at(file["start"].as_u64().unwrap());
    let hubs: [Arc<SseHub>; 2] =
        [false, true].map(|restricted| node.sse_hub_for_testing(restricted, retention, queue_len));
    let hub_of = |step: &Value| match step["hub"].as_str().unwrap() {
        "main" => &hubs[0],
        "restricted" => &hubs[1],
        other => panic!("{other}"),
    };
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let mut subs: Vec<(String, Arc<Subscription>)> = Vec::new();
    replay::check(FILE, &["result", "after"], |step| {
        let got = runtime.block_on(async {
            match step["op"].as_str().unwrap() {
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
                        .on_event(view.as_ref(), &to_event(&step["event"]))
                        .outcome
                        .await;
                    assert_eq!(outcome, Outcome::Ack);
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
                    agentconnect_runtime::after_commit::transaction(|| {
                        in_store(&node, &mut |tx| {
                            let w = hub
                                .withdraw_in(tx, group, identity, instances.as_ref())
                                .unwrap();
                            assert!(w.forget.is_none());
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
                other => panic!("{other}"),
            }
        });
        json!({"result": got, "after": snapshot(&node, &hubs, &subs)})
    });
}
