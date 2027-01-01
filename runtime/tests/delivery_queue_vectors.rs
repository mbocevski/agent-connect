//! Contract vector `testdata/runtime-delivery-queue.json`: the node's
//! delivery queue step by step (`TESTING.md`).
#![cfg(feature = "native")]

#[path = "common/replay.rs"]
mod replay;

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use agentconnect_runtime::config::Config;
use agentconnect_runtime::data_dir::{DAEMON_DB, DB_KEY, MLS_DB};
use agentconnect_runtime::delivery::{Adapter, Outcome};
use agentconnect_runtime::delivery_queue::{Ask, Batch, MAX_BATCH};
use agentconnect_runtime::identity::Seeded;
use agentconnect_runtime::node::{Node, Options};
use agentconnect_runtime::platform::{
    Clock, FakeClock, KeyStore, ManualTimer, MemoryKeyStore, NativeTransport, SqlValue,
    Storage as _, StorageError, Tx,
};
use agentconnect_runtime::pyjson::{self, Json};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

const FILE: &str = "runtime-delivery-queue.json";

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

fn pending_row(node: &TestNode, delivery: &Json) {
    let sql_text = |v: Option<&Json>| match v {
        Some(Json::String(s)) => SqlValue::Text(s.clone()),
        _ => SqlValue::Null,
    };
    let sender = delivery.get("sender");
    let row = [
        sql_text(sender.and_then(|s| s.get("identity"))),
        sql_text(delivery.get("msg_id")),
        sql_text(delivery.get("group_id")),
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

fn without_queued_at_text(raw: &str) -> String {
    let Ok(Json::Object(mut fields)) = pyjson::loads(raw.as_bytes(), 64) else {
        return raw.to_owned();
    };
    fields.retain(|(k, _)| k != "queued_at");
    pyjson::dumps_sorted(&Json::Object(fields))
}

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

#[test]
fn delivery_queue_steps_match_recorded_vectors() {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../testdata")
        .join(FILE);
    let file: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    let (_dir, node, timer) = open_at(file["start"].as_u64().unwrap());
    let queue = node.delivery_queue();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let mut leases: HashMap<String, String> = HashMap::new();
    let mut taken: HashMap<String, Vec<i64>> = HashMap::new();
    replay::check(FILE, &["result", "after"], |step| {
        let got = runtime.block_on(async {
            match step["op"].as_str().unwrap() {
                "deliver" => {
                    let view = Json::from(&step["view"]);
                    let delivery = Json::from(&step["delivery"]);
                    pending_row(&node, &delivery);
                    let outcome = queue.deliver(&view, &delivery).outcome.await;
                    assert_eq!(outcome, Outcome::Ack);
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
                    agentconnect_runtime::after_commit::transaction(|| {
                        in_store(&node, &mut |tx| {
                            let w = queue
                                .withdraw_in(tx, group, identity, instances.as_ref())
                                .unwrap();
                            gone = w.gone.clone();
                            if let Some(forget) = w.forget {
                                agentconnect_runtime::after_commit::after_commit(forget);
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
                other => panic!("{other}"),
            }
        });
        json!({"result": got, "after": snapshot(&node)})
    });
}
