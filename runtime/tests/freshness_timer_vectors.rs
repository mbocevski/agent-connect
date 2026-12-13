//! Contract vector `testdata/runtime-freshness-timer.json`: epoch
//! freshness's timer and hooks (`freshness::Timer`, `after_commit`,
//! `entered_epoch`, `settle_anchored`, `seal`) answer, write, tell, send,
//! draw and wake as the Python `FreshnessService` does, step by step on the
//! same scripted world. Answers and what each step did compare as text, keys
//! in order. The Python side is
//! `scripts/runtime_vector_sections/freshness_timer.py`.

use std::path::Path;
use std::sync::Mutex;
use std::sync::atomic::{AtomicI64, AtomicU32, Ordering};

use agentconnect_runtime::freshness::{self, FreshHost, FreshRead, SendError, Timer, TimerHost};
use agentconnect_runtime::inbound::{BoxFuture, Failure, Kind};
use agentconnect_runtime::platform::StorageError;
use agentconnect_runtime::pyjson::{self, Json};
use agentconnect_runtime::store::{GroupRow, MemberRow};
use serde_json::{Map, Value};

/// The vectors, as values and as text read keys in order.
fn vectors() -> (Value, Json) {
    let path =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../testdata/runtime-freshness-timer.json");
    let text = std::fs::read(path).unwrap();
    (
        serde_json::from_slice(&text).unwrap(),
        pyjson::loads(&text, 1 << 24).unwrap(),
    )
}

fn field<'a>(v: &'a Json, key: &str) -> &'a Json {
    match v {
        Json::Object(fields) => fields
            .iter()
            .find(|(k, _)| k == key)
            .map_or(&Json::Null, |(_, v)| v),
        other => panic!("not an object: {other:?}"),
    }
}

fn item(v: &Json, i: usize) -> &Json {
    match v {
        Json::Array(items) => &items[i],
        other => panic!("not a list: {other:?}"),
    }
}

fn text(s: &str) -> Json {
    Json::String(s.to_owned())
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

/// The world a case scripts, and what its steps do, logged as the Python
/// logs it.
struct World {
    now_ms: AtomicI64,
    groups: Mutex<Vec<GroupRow>>,
    members: Mutex<Map<String, Value>>,
    kv: Mutex<Map<String, Value>>,
    outbox: Mutex<Map<String, Value>>,
    refuse: Mutex<Option<String>>,
    send_fails: Mutex<bool>,
    sent: AtomicU32,
    /// The step's draws, as the Python logged them, in order.
    draws: Mutex<Vec<Json>>,
    log: Mutex<Vec<Json>>,
}

impl World {
    fn new(w: &Value) -> Self {
        Self {
            now_ms: AtomicI64::new(w["now_ms"].as_i64().unwrap()),
            groups: Mutex::new(
                w["groups"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(group_row)
                    .collect(),
            ),
            members: Mutex::new(w["members"].as_object().unwrap().clone()),
            kv: Mutex::new(w["kv"].as_object().unwrap().clone()),
            outbox: Mutex::new(w["outbox"].as_object().unwrap().clone()),
            refuse: Mutex::new(None),
            send_fails: Mutex::new(false),
            sent: AtomicU32::new(0),
            draws: Mutex::new(Vec::new()),
            log: Mutex::new(Vec::new()),
        }
    }
    fn log(&self, entry: Vec<Json>) {
        self.log.lock().unwrap().push(Json::Array(entry));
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
        Ok(self
            .groups
            .lock()
            .unwrap()
            .iter()
            .find(|g| g.group_id == group_id)
            .cloned())
    }
    fn groups(&self) -> Result<Vec<GroupRow>, StorageError> {
        Ok(self.groups.lock().unwrap().clone())
    }
    fn members(&self, group_id: &str) -> Result<Vec<MemberRow>, StorageError> {
        Ok(self
            .members
            .lock()
            .unwrap()
            .get(group_id)
            .map_or(Vec::new(), |list| {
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
        self.log(vec![text("kv_set"), text(key), text(value)]);
        self.kv
            .lock()
            .unwrap()
            .insert(key.into(), Value::String(value.into()));
        Ok(())
    }
    fn emit<'a>(
        &'a self,
        group_id: &'a str,
        kind: &'a str,
        cause: &'a str,
        data: Json,
    ) -> BoxFuture<'a, Result<(), Failure>> {
        self.log(vec![
            text("emit"),
            text(group_id),
            text(kind),
            text(cause),
            data,
        ]);
        Box::pin(async { Ok(()) })
    }
    fn wake_outbox(&self) {
        self.log(vec![text("wake_outbox")]);
    }
}

impl TimerHost for World {
    fn wake(&self) {
        self.log(vec![text("wake")]);
    }
    fn outbox_state_of(&self, msg_id: &str) -> Result<Option<String>, StorageError> {
        Ok(self
            .outbox
            .lock()
            .unwrap()
            .get(msg_id)
            .map(|s| s.as_str().unwrap().to_owned()))
    }
    fn send_internal(&self, group_id: &str, kind: &str, body: &Json) -> Result<String, SendError> {
        self.log(vec![
            text("send"),
            text(group_id),
            body.clone(),
            text(kind),
            Json::Bool(true),
        ]);
        if let Some(code) = self.refuse.lock().unwrap().clone() {
            return Err(SendError::Refused(code));
        }
        if *self.send_fails.lock().unwrap() {
            return Err(SendError::Failed(Failure {
                kind: Kind::Transient,
                group_id: Some(group_id.into()),
                reason: "RuntimeError".into(),
            }));
        }
        let msg_id = format!("beacon-{}", self.sent.fetch_add(1, Ordering::Relaxed) + 1);
        self.outbox
            .lock()
            .unwrap()
            .insert(msg_id.clone(), Value::String("queued".into()));
        Ok(msg_id)
    }
    fn uniform(&self, low: f64, high: f64) -> f64 {
        // The Python's draw: its bounds checked, its value answered.
        let drawn = self.draws.lock().unwrap().remove(0);
        let number = |i: usize| match item(&drawn, i) {
            Json::Number(n) => n.as_f64().unwrap(),
            other => panic!("not a number: {other:?}"),
        };
        assert_eq!((number(1), number(2)), (low, high), "the draw's bounds");
        let value = number(3);
        self.log.lock().unwrap().push(drawn);
        value
    }
}

/// A float answer as the Python's `json.dumps` spells it.
fn float(f: f64) -> Json {
    Json::Number(serde_json::Number::from_f64(f).unwrap())
}

/// One step; `want` is the same step read keys in order (its inputs too).
async fn run(w: &World, timer: &Timer, step: &Value, want: &Json) -> Result<Json, Failure> {
    let gid = step["group_id"].as_str().unwrap();
    Ok(match step["op"].as_str().unwrap() {
        "step" => timer.step(w).await?.map_or(Json::Null, float),
        "entered_epoch" => {
            freshness::entered_epoch(w, gid, step["epoch"].as_i64().unwrap()).unwrap();
            Json::Null
        }
        "after_commit" => {
            let row = group_row(&step["group"]);
            for g in w.groups.lock().unwrap().iter_mut() {
                if g.group_id == gid {
                    *g = row.clone();
                }
            }
            w.members
                .lock()
                .unwrap()
                .insert(gid.into(), step["members"].clone());
            let summary = Json::Object(vec![("epoch".into(), Json::from(&step["group"]["epoch"]))]);
            let joined: Vec<String> = step["joined"]
                .as_array()
                .unwrap()
                .iter()
                .map(|j| j.as_str().unwrap().to_owned())
                .collect();
            freshness::after_commit(w, gid, &summary, &joined).await?;
            Json::Null
        }
        "seal" => {
            let mut inner = field(want, "inner").clone();
            freshness::seal(w, &mut inner, step["epoch"].as_i64().unwrap());
            inner
        }
        "sent" => {
            let mut outbox = w.outbox.lock().unwrap();
            if let Some(state) = outbox.get_mut(step["msg_id"].as_str().unwrap()) {
                *state = Value::String("sent".into());
            }
            Json::Null
        }
        "on_beacon" => {
            let group = w.group(gid).unwrap().unwrap();
            let identity = step["identity"].as_str().unwrap();
            let epoch = step["epoch"].as_i64().unwrap();
            let body = Json::from(&step["body"]);
            freshness::on_beacon(w, &group, identity, epoch, &body).await?;
            Json::Null
        }
        other => panic!("no step {other}"),
    })
}

#[tokio::test]
async fn the_timer_and_hooks_answer_write_and_tell_as_the_python_does() {
    let (v, text_v) = vectors();
    let cases = field(&text_v, "cases");
    for (c, case) in v["cases"].as_array().unwrap().iter().enumerate() {
        let w = World::new(&case["world"]);
        let timer = Timer::new();
        let want_steps = field(item(cases, c), "steps");
        for (i, step) in case["steps"].as_array().unwrap().iter().enumerate() {
            let want = item(want_steps, i);
            w.now_ms
                .store(step["now_ms"].as_i64().unwrap(), Ordering::Relaxed);
            *w.refuse.lock().unwrap() = step["refuse"].as_str().map(str::to_owned);
            *w.send_fails.lock().unwrap() = step["send_fails"] == true;
            w.log.lock().unwrap().clear();
            let log = field(want, "log");
            *w.draws.lock().unwrap() = (0..step["log"].as_array().unwrap().len())
                .map(|j| item(log, j).clone())
                .filter(|e| matches!(item(e, 0), Json::String(k) if k == "uniform"))
                .collect();
            let got = run(&w, &timer, step, want).await;
            assert!(step.get("error").is_none(), "no step errs");
            let got = got.unwrap_or_else(|f| panic!("case {c} step {i}: {f:?}"));
            assert_eq!(
                pyjson::dumps(&got),
                pyjson::dumps(field(want, "result")),
                "case {c} step {i}: {step}"
            );
            assert_eq!(
                pyjson::dumps(&Json::Array(w.log.lock().unwrap().clone())),
                pyjson::dumps(log),
                "case {c} step {i}: what it did: {step}"
            );
            assert!(
                w.draws.lock().unwrap().is_empty(),
                "case {c} step {i}: every draw"
            );
        }
    }
}

// -- what the vectors can't reach ------------------------------------------------

/// g-a with `freshness` (one identity, heard), and g-b anchored to it, with
/// every instance of g-b in g-a; `kv` as given.
fn anchored(kv: &Value) -> World {
    let now_ms = 1_735_689_700_000_i64;
    let ann = serde_json::json!({"identity": "ac:v0:ann", "instances": [{"instance_id": "01"}]});
    let me = serde_json::json!({"identity": "ac:v0:me", "instances": [{"instance_id": "00000000000000aa"}]});
    let state = serde_json::json!({
        "countable": ["ac:v0:ann"], "members": ["ac:v0:ann"], "newcomers": {},
        "credits": {"ac:v0:ann": 1_735_689_800.0}, "stale": false,
    });
    let mut store = kv.as_object().unwrap().clone();
    store.insert("freshness/g-a".into(), Value::String(state.to_string()));
    World::new(&serde_json::json!({
        "now_ms": now_ms,
        "groups": [
            {"group_id": "g-a", "status": "active", "out_of_sync": false, "epoch": 2,
             "policy": {"freshness": {"interval": 60, "identities": 1}}},
            {"group_id": "g-b", "status": "active", "out_of_sync": false, "epoch": 1,
             "policy": {"freshness": {"anchor": "g-a", "identities": 1}}},
        ],
        "members": {"g-a": [me, ann], "g-b": [me, ann]},
        "kv": store,
        "outbox": {},
    }))
}

fn told(w: &World) -> Vec<String> {
    w.log.lock().unwrap().iter().map(pyjson::dumps).collect()
}

/// An anchored group fresh from the start: its record is kept, and nothing
/// is told (it was never stale here).
#[tokio::test]
async fn an_anchored_group_fresh_from_the_start_is_kept_untold() {
    let w = anchored(&serde_json::json!({}));
    let group = w.group("g-b").unwrap().unwrap();
    freshness::settle_anchored(&w, &group).await.unwrap();
    assert_eq!(
        told(&w),
        vec![
            r#"["kv_set", "freshness-anchored/g-b", "{\"problem\": null, \"reason\": null, \"turns\": 1}"]"#
        ]
    );
}

/// A stored record this runtime wouldn't write fails the group's step as a
/// row that can't be read, never as "fresh".
#[tokio::test]
async fn a_corrupt_anchored_record_fails_closed() {
    for raw in [
        "not json",
        r#"{"turns": 1}"#,
        r#"{"reason": null}"#,
        r#"{"reason": null, "turns": "1"}"#,
    ] {
        let w = anchored(&serde_json::json!({"freshness-anchored/g-b": raw}));
        let group = w.group("g-b").unwrap().unwrap();
        let f = freshness::settle_anchored(&w, &group).await.unwrap_err();
        assert_eq!(f.kind, Kind::Fails, "{raw}");
        assert!(told(&w).is_empty(), "{raw}");
    }
}

/// A commit for a group gone meanwhile does nothing; a summary without its
/// epoch fails as one that can't be read.
#[tokio::test]
async fn a_commit_for_a_group_gone_or_without_its_epoch() {
    let w = anchored(&serde_json::json!({}));
    freshness::after_commit(&w, "g-gone", &Json::Object(Vec::new()), &[])
        .await
        .unwrap();
    assert!(told(&w).is_empty());
    let f = freshness::after_commit(&w, "g-a", &Json::Object(Vec::new()), &[])
        .await
        .unwrap_err();
    assert_eq!(f.kind, Kind::Fails);
}

/// Only a beacon object is sealed.
#[test]
fn only_a_beacon_is_sealed() {
    let w = anchored(&serde_json::json!({}));
    for raw in [
        r#"["control.beacon"]"#,
        r#"{"kind": 5}"#,
        r#""control.beacon""#,
    ] {
        let mut inner = pyjson::loads(raw.as_bytes(), 1 << 10).unwrap();
        freshness::seal(&w, &mut inner, 3);
        assert_eq!(
            pyjson::dumps(&inner),
            pyjson::dumps(&pyjson::loads(raw.as_bytes(), 1 << 10).unwrap())
        );
    }
}

/// An anchored group fresh again after a problem: told, and the outbox
/// may send again.
#[tokio::test]
async fn an_anchored_group_fresh_again_is_told() {
    let was = r#"{"problem": {"anchor": "g-a", "reason": "anchor_stale"}, "reason": "anchor_stale", "turns": 2}"#;
    let w = anchored(&serde_json::json!({"freshness-anchored/g-b": was}));
    let group = w.group("g-b").unwrap().unwrap();
    freshness::settle_anchored(&w, &group).await.unwrap();
    assert_eq!(
        told(&w),
        vec![
            r#"["kv_set", "freshness-anchored/g-b", "{\"problem\": null, \"reason\": null, \"turns\": 3}"]"#,
            r#"["emit", "g-b", "group_fresh", "freshness/g-b/anchored/3", {"reason": "anchor"}]"#,
            r#"["wake_outbox"]"#,
        ]
    );
}
