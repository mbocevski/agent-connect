//! Contract vector `testdata/runtime-freshness.json`: epoch freshness's
//! rules and its hearing of a beacon (`freshness`) answer, write, tell and
//! wake as the Python `FreshnessService` does, step by step on the same
//! scripted world. The Python side is
//! `scripts/runtime_vector_sections/freshness.py`.

use std::path::Path;
use std::sync::Mutex;
use std::sync::atomic::{AtomicI64, Ordering};

use agentconnect_runtime::freshness::{self, FreshHost, FreshRead, WarningError};
use agentconnect_runtime::inbound::{BoxFuture, Failure};
use agentconnect_runtime::platform::StorageError;
use agentconnect_runtime::pyjson::Json;
use agentconnect_runtime::store::outbox::OutboxRow;
use agentconnect_runtime::store::{GroupRow, MemberRow};
use serde_json::{Map, Value, json};

fn vectors() -> Value {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../testdata/runtime-freshness.json");
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

/// The world a case scripts, and what its steps write, tell and wake.
struct World {
    now_ms: AtomicI64,
    groups: Vec<GroupRow>,
    members: Map<String, Value>,
    kv: Mutex<Map<String, Value>>,
    log: Mutex<Vec<Value>>,
}

fn group_row(g: &Value) -> GroupRow {
    GroupRow {
        group_id: g["group_id"].as_str().unwrap().into(),
        name: String::new(),
        purpose: String::new(),
        policy: g["policy"].clone(),
        adapter: String::new(),
        status: g["status"].as_str().unwrap().into(),
        out_of_sync: g["out_of_sync"].as_bool().unwrap(),
        out_of_sync_reason: None,
        epoch: g["epoch"].as_i64().unwrap(),
        created_at: 0,
        last_own_commit_at: 0,
        msgs_since_commit: 0,
        hidden: false,
        origin: None,
        adapters: None,
        tier: false,
    }
}

impl World {
    fn new(w: &Value) -> Self {
        Self {
            now_ms: AtomicI64::new(w["now_ms"].as_i64().unwrap()),
            groups: w["groups"]
                .as_array()
                .unwrap()
                .iter()
                .map(group_row)
                .collect(),
            members: w["members"].as_object().unwrap().clone(),
            kv: Mutex::new(w["kv"].as_object().unwrap().clone()),
            log: Mutex::new(Vec::new()),
        }
    }
}

impl FreshRead for World {
    fn kv_get(&self, key: &str) -> Result<Option<String>, StorageError> {
        Ok(self
            .kv
            .lock()
            .unwrap()
            .get(key)
            .map(|v| v.as_str().unwrap().to_owned()))
    }
    fn group(&self, group_id: &str) -> Result<Option<GroupRow>, StorageError> {
        Ok(self.groups.iter().find(|g| g.group_id == group_id).cloned())
    }
    fn groups(&self) -> Result<Vec<GroupRow>, StorageError> {
        Ok(self.groups.clone())
    }
    fn members(&self, group_id: &str) -> Result<Vec<MemberRow>, StorageError> {
        Ok(self.members.get(group_id).map_or(Vec::new(), |list| {
            list.as_array()
                .unwrap()
                .iter()
                .map(|m| MemberRow {
                    identity: m["identity"].as_str().unwrap().into(),
                    display_name: None,
                    role: "member".into(),
                    verified: false,
                    instances: m["instances"].as_array().unwrap().clone(),
                    verified_epoch: None,
                })
                .collect()
        }))
    }
    fn me(&self) -> String {
        "ac:v0:me".into()
    }
    fn instance_id_hex(&self) -> String {
        "00000000000000aa".into()
    }
    #[allow(clippy::cast_precision_loss)] // milliseconds since 1970
    fn now(&self) -> f64 {
        self.now_ms.load(Ordering::Relaxed) as f64 / 1000.0
    }
}

impl FreshHost for World {
    fn kv_set(&self, key: &str, value: &str) -> Result<(), StorageError> {
        self.log.lock().unwrap().push(json!(["kv_set", key, value]));
        self.kv.lock().unwrap().insert(key.into(), json!(value));
        Ok(())
    }
    fn emit<'a>(
        &'a self,
        group_id: &'a str,
        kind: &'a str,
        cause: &'a str,
        data: Json,
    ) -> BoxFuture<'a, Result<(), Failure>> {
        let data = Value::from(&data);
        self.log
            .lock()
            .unwrap()
            .push(json!(["emit", group_id, kind, cause, data]));
        Box::pin(async { Ok(()) })
    }
    fn wake_outbox(&self) {
        self.log.lock().unwrap().push(json!(["wake_outbox"]));
    }
}

fn sorted(set: std::collections::BTreeSet<String>) -> Value {
    json!(set.into_iter().collect::<Vec<_>>())
}

async fn run(w: &World, step: &Value) -> Result<Value, Value> {
    let gid = step["group_id"].as_str().unwrap();
    let group = w.group(gid).unwrap().unwrap();
    Ok(match step["op"].as_str().unwrap() {
        "is_stale" => json!(freshness::is_stale(w, &group).unwrap()),
        "stale" => sorted(freshness::stale(w).unwrap()),
        "anchor_problem" => freshness::anchor_problem(w, &group)
            .unwrap()
            .unwrap_or(Value::Null),
        "anchor_warning" => match freshness::anchor_warning(w, gid, &step["fields"]) {
            Ok(warning) => json!(warning),
            Err(WarningError::Api(e)) => {
                return Err(json!({"code": e.code, "message": e.message}));
            }
            Err(e) => panic!("{e}"),
        },
        "countable" => sorted(freshness::countable(w, gid).unwrap()),
        "counted" => sorted(freshness::counted(w, gid).unwrap()),
        "credited" => sorted(freshness::credited(w, gid).unwrap()),
        "holds" => {
            let row = OutboxRow {
                seq: 1,
                kind: step["row"]["kind"].as_str().unwrap().into(),
                group_id: Some(gid.into()),
                payload: Json::from(&step["row"]["payload"]),
                state: "queued".into(),
            };
            json!(freshness::holds(w, &row, &group).unwrap())
        }
        "would_hold" => {
            let origin = (!step["origin"].is_null()).then(|| Json::from(&step["origin"]));
            let kind = step["kind"].as_str().unwrap();
            json!(freshness::would_hold(w, kind, origin.as_ref(), &group).unwrap())
        }
        "on_beacon" => {
            let identity = step["identity"].as_str().unwrap();
            let epoch = step["epoch"].as_i64().unwrap();
            let body = Json::from(&step["body"]);
            freshness::on_beacon(w, &group, identity, epoch, &body)
                .await
                .unwrap();
            Value::Null
        }
        other => panic!("no step {other}"),
    })
}

#[tokio::test]
async fn freshness_answers_writes_and_tells_as_the_python_does() {
    let v = vectors();
    for (c, case) in v["cases"].as_array().unwrap().iter().enumerate() {
        let w = World::new(&case["world"]);
        for (i, step) in case["steps"].as_array().unwrap().iter().enumerate() {
            w.now_ms
                .store(step["now_ms"].as_i64().unwrap(), Ordering::Relaxed);
            w.log.lock().unwrap().clear();
            match (run(&w, step).await, step.get("error")) {
                (Ok(got), None) => assert_eq!(got, step["result"], "case {c} step {i}: {step}"),
                (Err(got), Some(want)) => assert_eq!(&got, want, "case {c} step {i}"),
                (got, want) => panic!("case {c} step {i}: got {got:?}, the Python {want:?}"),
            }
            let log = Value::Array(w.log.lock().unwrap().clone());
            assert_eq!(log, step["log"], "case {c} step {i}: what it wrote: {step}");
        }
    }
}
