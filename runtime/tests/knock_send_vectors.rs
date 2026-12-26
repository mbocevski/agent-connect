//! Contract vector `testdata/runtime-knock-send.json`: the knocker's knocks in
//! the Rust runtime (`knocks::knocker::Knocks`: `knock`, the owner-domain
//! claim, `send_frame` and the knock's end) answer what the Python runtime's
//! `KnockService` answers, case by case on the same copy of the data-directory
//! fixture, with the directory, the owner-file fetch, the core's knock and the
//! relay's answer scripted. Each step compares the answer or the error, the
//! calls made, the events recorded and the knocks, outbox and claim rows
//! after.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::{Arc, Mutex};

use agentconnect_core::clock::FakeClock;
use agentconnect_core::encoding::{b64, b64_decode};
use agentconnect_core::knock::{Door, Knock};
use agentconnect_core::rng::Rng;
use agentconnect_core::{Client, Error as CoreError, Identity, MemoryStore};
use agentconnect_runtime::config::DirectoryConfig;
use agentconnect_runtime::data_dir::{DB_KEY, DataDir};
use agentconnect_runtime::directory::DirectoryError;
use agentconnect_runtime::emit::{Event, Recording};
use agentconnect_runtime::inbound::Failure;
use agentconnect_runtime::knocks::knocker::{KnockOptions, KnockSender, Knocks, Sent};
use agentconnect_runtime::knocks::{KnockerHost, LookupError, Lookups};
use agentconnect_runtime::ownerfile::OwnerFetch;
use agentconnect_runtime::platform::{
    FailpointError, KeyStore, MemoryKeyStore, SqlCipherStorage, SqlValue, Tx,
};
use agentconnect_runtime::pyjson::{self, Json};
use agentconnect_runtime::relay::RelayError;
use agentconnect_runtime::send::{BoxFuture, Stop};
use agentconnect_runtime::store::Store;
use agentconnect_runtime::tokens::{Human, HumanDigest};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};

fn testdata(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../testdata")
        .join(name)
}

/// The vectors, as values (for the tables and the calls) and as text read
/// keys in order (for the answers).
fn vectors() -> (Value, Json) {
    let text = std::fs::read(testdata("runtime-knock-send.json")).unwrap();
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
        _ => &Json::Null,
    }
}

fn item(v: &Json, i: usize) -> &Json {
    match v {
        Json::Array(items) => &items[i],
        other => panic!("not a list: {other:?}"),
    }
}

fn open() -> (tempfile::TempDir, Store<SqlCipherStorage>) {
    let dir = tempfile::tempdir().unwrap();
    for name in ["mls.sqlite3", "daemon.sqlite3"] {
        std::fs::copy(testdata("data-dir").join(name), dir.path().join(name)).unwrap();
    }
    let keys = MemoryKeyStore::new();
    keys.put(
        DB_KEY,
        &Sha256::digest(b"agentconnect/test/data-dir-db-key"),
    )
    .unwrap();
    let data = DataDir::open(dir.path(), &keys).unwrap();
    (dir, Store::new(data.daemon))
}

fn bytes_of(v: &Value) -> Vec<u8> {
    b64_decode(v.as_str().unwrap(), "bytes").unwrap()
}

fn directories(context: &Value) -> Vec<DirectoryConfig> {
    context["directories"]
        .as_array()
        .unwrap()
        .iter()
        .map(|d| DirectoryConfig {
            host: d["host"].as_str().unwrap().to_owned(),
            keys: d["keys"]
                .as_array()
                .unwrap()
                .iter()
                .map(|k| bytes_of(k).try_into().unwrap())
                .collect(),
            url: String::new(),
        })
        .collect()
}

fn error(answer: &Value) -> Option<DirectoryError> {
    let a = answer.as_array()?;
    let status = u16::try_from(a[1].as_u64().unwrap()).unwrap();
    Some(DirectoryError::new(
        a[0].as_str().unwrap(),
        status,
        a[2].as_str().unwrap(),
    ))
}

/// A knock the core made, for the script to dress as the step's: its own
/// welcome secret and KeyPackage, the script's id and time.
fn template() -> Knock {
    let clock = Arc::new(FakeClock::default());
    let rng = Rng::for_test("knock-send-knocker");
    let id = Identity::generate(&rng).unwrap();
    let instance = id.create_instance(&rng, &*clock).unwrap();
    let client = Client::new(MemoryStore::new(), rng, instance, clock).unwrap();
    let door = Door::generate(&Rng::for_test("knock-send-door"), 1 << 40).unwrap();
    client
        .create_knock(door.id(), door.public_key(), "template", None)
        .unwrap()
        .1
}

/// The events worker's side, never asked of a knock's events (they have
/// no group).
struct Engine;

impl Recording for Engine {
    fn now(&self) -> i64 {
        unreachable!("the transaction's own")
    }
    fn hidden_from_agent(&self, _: Option<&str>) -> Result<bool, Failure> {
        unreachable!("a knock's events have no group")
    }
    fn visible_to_restricted(&self, _: &str) -> Result<bool, Failure> {
        unreachable!("a knock's events have no group")
    }
    fn add_event(
        &self,
        _: Option<&str>,
        _: &str,
        _: &Json,
        _: i64,
        _: &str,
        _: bool,
        _: bool,
    ) -> Result<bool, Failure> {
        unreachable!("the transaction's own")
    }
    fn event_notified(&self, _: &str) -> Result<bool, Failure> {
        unreachable!("the transaction's own")
    }
    fn agent_visible(&self, _: &str) -> Result<bool, Failure> {
        unreachable!("the transaction's own")
    }
    fn mark_notified(&self, _: &str) -> Result<(), Failure> {
        unreachable!("the transaction's own")
    }
    fn wake_events(&self) {}
    fn pulse(&self) {}
}

/// The engine around one case: the store, and the directory, the owner
/// fetch, the core and the relay answering as the current step says.
struct Host {
    store: Store<SqlCipherStorage>,
    context: Value,
    directories: Vec<DirectoryConfig>,
    step: Mutex<Value>,
    calls: Mutex<Vec<Value>>,
    template: Knock,
    made: AtomicU8,
    ids: Mutex<u32>,
    engine: Engine,
    rng: Rng,
}

impl Host {
    fn step(&self, key: &str) -> Value {
        self.step.lock().unwrap()[key].clone()
    }

    fn call(&self, call: Value) {
        self.calls.lock().unwrap().push(call);
    }
}

impl KnockerHost for Host {
    type Storage = SqlCipherStorage;

    fn store(&self) -> &Store<SqlCipherStorage> {
        &self.store
    }

    fn directory_marks_full(&self, directory: &str) {
        self.call(json!(["directory_marks_full", directory]));
    }

    fn now(&self) -> i64 {
        self.step("at")
            .as_i64()
            .unwrap_or_else(|| self.context["now"].as_i64().unwrap())
    }

    fn me(&self) -> String {
        self.step("me")
            .as_str()
            .unwrap_or_else(|| self.context["knocker"].as_str().unwrap())
            .to_owned()
    }

    fn relay_host(&self) -> &str {
        self.context["relay"].as_str().unwrap()
    }

    fn directories(&self) -> &[DirectoryConfig] {
        &self.directories
    }

    fn domain_check(&self) -> bool {
        true
    }

    async fn fetch_listing(
        &self,
        directory: &DirectoryConfig,
        name: &str,
    ) -> Result<Vec<u8>, DirectoryError> {
        self.call(json!(["fetch_listing", directory.host, name]));
        let mut served = self.step("served");
        if served.is_object() {
            // Knocks started together: a listing each, by name.
            served = served[name].clone();
        }
        if self.step("together") == true {
            // Every knock gets this far before any is counted.
            tokio::task::yield_now().await;
        }
        if let Some(e) = error(&served) {
            return Err(e);
        }
        Ok(bytes_of(
            &self.context["listings"][served.as_str().unwrap()],
        ))
    }

    async fn search(
        &self,
        _: &DirectoryConfig,
        _: Option<&str>,
        _: Option<&str>,
    ) -> Result<Map<String, Value>, DirectoryError> {
        unreachable!("nothing is searched here")
    }

    async fn fetch_owner(&self, domain: &str) -> OwnerFetch {
        self.call(json!(["fetch_owner", domain]));
        match self
            .step("owner")
            .as_str()
            .and_then(|n| self.context["owner_files"].get(n))
        {
            Some(file) => OwnerFetch {
                data: Some(bytes_of(file)),
                failure: None,
            },
            None => OwnerFetch {
                data: None,
                failure: Some("unreachable"),
            },
        }
    }
}

impl KnockSender for Host {
    fn agent_may_knock(&self) -> bool {
        self.step("agent_may_knock") == true
    }
    fn max_outgoing(&self) -> i64 {
        self.step("max_outgoing")
            .as_i64()
            .unwrap_or_else(|| self.context["config"]["max_outgoing"].as_i64().unwrap())
    }
    fn per_hour(&self) -> i64 {
        self.step("per_hour")
            .as_i64()
            .unwrap_or_else(|| self.context["config"]["per_hour"].as_i64().unwrap())
    }
    fn display_name(&self) -> String {
        self.context["config"]["display_name"]
            .as_str()
            .unwrap()
            .to_owned()
    }
    fn mailbox(&self) -> String {
        self.context["mailbox"].as_str().unwrap().to_owned()
    }
    fn new_msg_id(&self) -> String {
        let mut ids = self.ids.lock().unwrap();
        *ids += 1;
        format!("msg-{}-{}", self.now(), *ids)
    }
    fn create_knock(
        &self,
        (door_id, _): (&[u8; 16], &[u8]),
        display_name: &str,
        note: Option<&str>,
        ts: u64,
        owner_domain: Option<&str>,
    ) -> Result<(Vec<u8>, Knock), CoreError> {
        self.call(json!([
            "create_knock",
            b64(door_id),
            display_name,
            note,
            ts,
            owner_domain
        ]));
        let failed = self.step("create");
        match failed["kind"].as_str() {
            Some("bad_door_key") => return Err(CoreError::InvalidKnock("door key does not seal")),
            Some("invalid_knock") => return Err(CoreError::InvalidKnock("note")),
            Some(other) => panic!("no scripted refusal {other}"),
            None => {}
        }
        let made = self.made.fetch_add(1, Ordering::Relaxed) + 1;
        let mut knock = self.template.clone();
        knock.knock_id = [0x50 + made; 16];
        knock.ts = ts;
        knock.display_name = display_name.to_owned();
        knock.note = note.map(str::to_owned);
        knock.owner_domain = owner_domain.map(str::to_owned);
        Ok((format!("sealed-{made}").into_bytes(), knock))
    }
    fn forget_knock(&self, knock: &Knock) -> Result<(), CoreError> {
        let _ = knock;
        self.call(json!(["forget_knock"]));
        Ok(())
    }
    fn failpoint(&self, name: &str) -> Result<(), FailpointError> {
        if self.step("failpoint") == name {
            self.call(json!(["failpoint", name]));
            return Err(FailpointError(name.to_owned()));
        }
        Ok(())
    }
    fn events(&self) -> &dyn Recording {
        &self.engine
    }
    fn rng(&self) -> &Rng {
        &self.rng
    }
    fn notify_soon(&self, events: Vec<Event>) {
        if !events.is_empty() {
            let kinds: Vec<String> = events.into_iter().map(|e| e.kind).collect();
            self.call(json!(["notify", kinds]));
        }
    }
    fn wake_outbox(&self) {
        self.call(json!(["wake_outbox"]));
    }
    fn wake(&self) {
        self.call(json!(["wake"]));
    }
    fn pulse(&self) {
        self.call(json!(["pulse"]));
    }
    fn request<'a>(
        &'a self,
        frame: Value,
        msg_id: &'a str,
        on_sent: Box<dyn FnOnce() + Send + 'a>,
    ) -> BoxFuture<'a, Result<(), RelayError>> {
        self.call(json!(["request", frame, msg_id]));
        if self.step("down") == true {
            // The link went down before the frame reached the socket.
            return Box::pin(async { Err(RelayError::NotConnected("down".into())) });
        }
        if self.step("unsent") != true {
            on_sent();
        }
        let refused = self.step("refuse");
        Box::pin(async move {
            match refused.as_array() {
                Some(r) => Err(RelayError::answered(
                    r[0].as_str().unwrap(),
                    r[1].as_str().unwrap(),
                )),
                None => Ok(()),
            }
        })
    }
    fn unwrap_welcome(&self, _: &Knock, _: &[u8]) -> Result<(), CoreError> {
        unreachable!("no Welcome comes here")
    }
    fn join_knock(
        &self,
        _: &Knock,
        _: (&str, &str),
        _: &[u8],
        _: (&str, &[u8]),
        _: &[Vec<u8>],
    ) -> Result<Vec<u8>, CoreError> {
        unreachable!("no Welcome comes here")
    }
    fn group_meta(&self, _: &[u8]) -> Result<(String, String), CoreError> {
        unreachable!("no Welcome comes here")
    }
    fn group_epoch(&self, _: &[u8]) -> Result<i64, CoreError> {
        unreachable!("no Welcome comes here")
    }
    fn default_adapter(&self) -> String {
        unreachable!("no Welcome comes here")
    }
    fn apply(
        &self,
        _: Option<&agentconnect_runtime::emit::Scope>,
        _: &mut dyn FnMut(&dyn agentconnect_runtime::welcome::JoinTx) -> Result<(), Failure>,
    ) -> Result<(), Failure> {
        unreachable!("no Welcome comes here")
    }
    fn journal_consume(&self, _: &str) -> Result<(), Failure> {
        unreachable!("no Welcome comes here")
    }
    fn ack(&self, _: &str) {
        unreachable!("no Welcome comes here")
    }
    fn journal_pending_knocks(&self) -> Result<Vec<String>, CoreError> {
        unreachable!("nothing lapses here")
    }
}

fn cell(v: &SqlValue) -> Value {
    match v {
        SqlValue::Null => Value::Null,
        SqlValue::Integer(n) => json!(n),
        SqlValue::Text(s) => json!(s),
        SqlValue::Blob(b) => json!({"blob": b64(b)}),
        SqlValue::Real(_) => panic!("no column here holds a float"),
    }
}

fn rows(tx: &dyn Tx, sql: &str) -> Value {
    Value::Array(
        tx.query(sql, &[])
            .unwrap()
            .iter()
            .map(|r| Value::Array(r.iter().map(cell).collect()))
            .collect(),
    )
}

fn tables(tx: &dyn Tx) -> Value {
    json!({
        "knocks": rows(
            tx,
            "SELECT knock_id, directory, name, identity, door_id, listing_sha256, owner_domain, \
             owner_state, display_name, msg_id, ts, gives_up_at, created_at, sent_once, status, \
             reason, group_id, ended_at, secret IS NOT NULL FROM knocks ORDER BY created_at, \
             knock_id",
        ),
        "outbox": rows(
            tx,
            "SELECT seq, kind, group_id, payload FROM outbox WHERE seq > 2 ORDER BY seq",
        ),
        "claim": rows(tx, "SELECT value FROM kv WHERE key = 'knock/owner_domain'"),
    })
}

/// The events recorded after `seq`: type and data as stored.
fn events_after(tx: &dyn Tx, seq: i64) -> Vec<(String, String)> {
    tx.query(
        "SELECT type, data FROM events WHERE seq > ? ORDER BY seq",
        &[SqlValue::Integer(seq)],
    )
    .unwrap()
    .iter()
    .map(|r| match (&r[0], &r[1]) {
        (SqlValue::Text(k), SqlValue::Text(d)) => (k.clone(), d.clone()),
        other => panic!("{other:?}"),
    })
    .collect()
}

fn last_seq(tx: &dyn Tx) -> i64 {
    match &tx
        .query("SELECT COALESCE(MAX(seq), 0) FROM events", &[])
        .unwrap()[0][0]
    {
        SqlValue::Integer(n) => *n,
        other => panic!("{other:?}"),
    }
}

fn human() -> Human<'static> {
    static DIGEST: std::sync::LazyLock<HumanDigest> =
        std::sync::LazyLock::new(|| HumanDigest::for_tests("the human's token"));
    DIGEST.admit("the human's token").unwrap()
}

type Answer = Result<Json, Value>;

fn lookup_error(e: LookupError) -> Value {
    match e {
        LookupError::Api(e) => json!({"status": e.status, "code": e.code, "message": e.message}),
        LookupError::Storage(_) => json!({"raised": "RuntimeError"}),
    }
}

async fn run(knocks: &Knocks<Host>, step: &Value) -> Answer {
    let host = knocks.lookups().host();
    let human = human();
    match step["op"].as_str().unwrap() {
        "inspect" => knocks
            .lookups()
            .inspect(
                step["ref"].as_str().unwrap(),
                step["domain_check"].as_bool(),
                None,
            )
            .await
            .map(|v| Json::from(&v))
            .map_err(lookup_error),
        "knock" => {
            let options = KnockOptions {
                listing_sha256: step["sha"].as_str(),
                display_name: step["display_name"].as_str(),
                note: step["note"].as_str(),
                domain_check: step["domain_check"].as_bool(),
                owner_domain: step["owner_domain"].as_str(),
            };
            let who = (step["human"] != false).then_some(&human);
            knocks
                .knock(who, step["ref"].as_str().unwrap(), &options)
                .await
                .map_err(lookup_error)
        }
        "knock_all" => {
            // Knocks the human started together, each on its own listing:
            // what each answered, in the order they were started.
            let options = KnockOptions {
                listing_sha256: None,
                display_name: None,
                note: None,
                domain_check: None,
                owner_domain: None,
            };
            let refs: Vec<&str> = step["refs"]
                .as_array()
                .unwrap()
                .iter()
                .map(|r| r.as_str().unwrap())
                .collect();
            let answers = futures_util::future::join_all(
                refs.iter().map(|r| knocks.knock(Some(&human), r, &options)),
            )
            .await;
            Ok(Json::Array(
                answers
                    .into_iter()
                    .map(|answer| match answer {
                        Ok(queued) => queued,
                        Err(LookupError::Api(e)) => Json::Object(vec![
                            ("status".into(), Json::Number(e.status.into())),
                            ("code".into(), Json::String(e.code)),
                        ]),
                        Err(other) => panic!("{other:?}"),
                    })
                    .collect(),
            ))
        }
        "claim" => knocks
            .claim_domain(&human, step["domain"].as_str())
            .map(|v| Json::from(&v))
            .map_err(lookup_error),
        "claimed" => Ok(Json::from(&knocks.claimed_domain(&human).unwrap())),
        "knocks" => Ok(knocks.knocks().unwrap()),
        "end" => {
            // The newest knock ends (as a lapse, say) before its frame runs.
            host.store
                .transaction(|tx| {
                    let rows = tx.query(
                        "SELECT knock_id FROM knocks ORDER BY created_at DESC LIMIT 1",
                        &[],
                    )?;
                    let SqlValue::Text(knock_id) = &rows[0][0] else {
                        panic!("{:?}", rows[0][0]);
                    };
                    agentconnect_runtime::store::sent::end(
                        tx,
                        knock_id,
                        step["status"].as_str().unwrap(),
                        step["at"].as_i64().unwrap(),
                        None,
                        None,
                    )
                })
                .unwrap();
            Ok(Json::Null)
        }
        "send" => {
            let seq = step["seq"].as_i64().unwrap();
            let payload = host
                .store
                .transaction(|tx| {
                    let rows = tx.query(
                        "SELECT payload FROM outbox WHERE seq = ?",
                        &[SqlValue::Integer(seq)],
                    )?;
                    Ok(match &rows[0][0] {
                        SqlValue::Text(t) => t.clone(),
                        other => panic!("{other:?}"),
                    })
                })
                .unwrap();
            let payload = pyjson::loads(payload.as_bytes(), 64).unwrap();
            match knocks.send_frame(&payload).await {
                Ok(Sent::Done) => Ok(Json::String("done".into())),
                Ok(Sent::Failed) => Ok(Json::String("failed".into())),
                Err(Stop::RateLimited) => Err(json!({"stop": "RateLimitedError"})),
                Err(Stop::NotConnected) => Err(json!({"stop": "NotConnectedError"})),
                Err(other) => panic!("{other:?}"),
            }
        }
        "waiting" => Ok(Json::Bool(knocks.waiting().unwrap())),
        other => panic!("unknown step {other}"),
    }
}

#[tokio::test]
async fn the_knockers_knocks_answer_as_the_pythons_do() {
    let (v, text) = vectors();
    let context = &v["context"];
    let template = template();
    for (c, case) in v["cases"].as_array().unwrap().iter().enumerate() {
        let name = case["name"].as_str().unwrap();
        let (_dir, store) = open();
        let host = Host {
            store,
            context: context.clone(),
            directories: directories(context),
            step: Mutex::new(Value::Null),
            calls: Mutex::new(Vec::new()),
            template: template.clone(),
            made: AtomicU8::new(0),
            ids: Mutex::new(0),
            engine: Engine,
            rng: Rng::seeded([7; 32]),
        };
        let knocks = Knocks::new(Lookups::new(host));
        let want_steps = field(item(field(&text, "cases"), c), "steps");
        for (i, step) in case["steps"].as_array().unwrap().iter().enumerate() {
            let want_step = item(want_steps, i);
            let host = knocks.lookups().host();
            *host.step.lock().unwrap() = step.clone();
            *host.ids.lock().unwrap() = 0;
            host.calls.lock().unwrap().clear();
            let seq = host.store.transaction(|tx| Ok(last_seq(tx))).unwrap();
            match (run(&knocks, step).await, step.get("error")) {
                // A lookup's answer is a value, its keys sorted: compared as one.
                (Ok(got), None) if step["op"] == "inspect" => {
                    assert_eq!(Value::from(&got), step["result"], "{name} step {i}");
                }
                (Ok(got), None) => assert_eq!(
                    pyjson::dumps(&got),
                    pyjson::dumps(field(want_step, "result")),
                    "{name} step {i}"
                ),
                (Err(got), Some(want)) => assert_eq!(&got, want, "{name} step {i}"),
                (got, want) => panic!("{name} step {i}: got {got:?}, the Python {want:?}"),
            }
            let want: Vec<&Value> = step["calls"]
                .as_array()
                .unwrap()
                .iter()
                .filter(|e| e[0] != "emit")
                .collect();
            let got = host.calls.lock().unwrap().clone();
            assert_eq!(
                got.iter().collect::<Vec<_>>(),
                want,
                "{name} step {i}: the calls"
            );
            let emitted: Vec<&Value> = step["calls"]
                .as_array()
                .unwrap()
                .iter()
                .filter(|e| e[0] == "emit")
                .collect();
            let events = host
                .store
                .transaction(|tx| Ok(events_after(tx, seq)))
                .unwrap();
            assert_eq!(events.len(), emitted.len(), "{name} step {i}: the events");
            for ((kind, data), want) in events.iter().zip(&emitted) {
                assert_eq!(kind, want[1].as_str().unwrap(), "{name} step {i}");
                let data: Value = serde_json::from_str(data).unwrap();
                assert_eq!(data, want[3], "{name} step {i}: the event's data");
            }
            let got = host.store.transaction(|tx| Ok(tables(tx))).unwrap();
            assert_eq!(got, step["tables"], "{name} step {i}: the tables");
        }
    }
}

/// A knock that names the version it was shown contacts no owner domain
/// that only a newer version names, also when the inspection is no longer
/// kept (here, by a runtime that made none).
#[tokio::test]
async fn a_knock_on_a_changed_listing_contacts_no_domain() {
    let context = vectors().0["context"].clone();
    let shown = agentconnect_core::listing::SignedListing::from_bytes(&bytes_of(
        &context["listings"]["plain"],
    ))
    .unwrap();
    let step = json!({
        "op": "knock", "ref": "directory.example.org/a/planner", "served": "owned",
        "owner": "vouches", "domain_check": true,
        "sha": agentconnect_core::encoding::hex(&shown.sha256()),
    });
    let (_dir, store) = open();
    let knocks = Knocks::new(Lookups::new(Host {
        store,
        directories: directories(&context),
        context,
        step: Mutex::new(step.clone()),
        calls: Mutex::new(Vec::new()),
        template: template(),
        made: AtomicU8::new(0),
        ids: Mutex::new(0),
        engine: Engine,
        rng: Rng::seeded([7; 32]),
    }));
    assert_eq!(
        run(&knocks, &step).await.unwrap_err()["code"],
        "listing_changed"
    );
    let calls = knocks.lookups().host().calls.lock().unwrap().clone();
    assert_eq!(
        calls,
        [json!(["fetch_listing", "directory.example.org", "planner"])]
    );
}
