//! Contract vector `testdata/runtime-knock-welcome.json`: a knock's Welcome
//! in the Rust runtime (`knocks::knocker::Knocks`: `knock`, the owner-domain
//! claim, `send_frame` and the knock's end) answer what the Python
//! runtime's `KnockService` answers, case by case on the same copy of the
//! data-directory fixture, with the directory, the owner-file fetch, the
//! core's knock and the relay's answer scripted. Each step compares the
//! answer or the error, the calls made, the events recorded and the knocks,
//! outbox and claim rows after. The Python side is
//! `daemon/tests/test_discovery_vectors.py`.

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
use agentconnect_runtime::groups::rejoin::Before;
use agentconnect_runtime::inbound::Failure;
use agentconnect_runtime::knocks::knocker::{KnockOptions, KnockSender, Knocks, Sent};
use agentconnect_runtime::knocks::{KnockerHost, LookupError, Lookups};
use agentconnect_runtime::ownerfile::OwnerFetch;
use agentconnect_runtime::platform::{
    FailpointError, KeyStore, MemoryKeyStore, SqlCipherStorage, SqlValue, StorageError, Tx,
};
use agentconnect_runtime::pyjson::{self, Json};
use agentconnect_runtime::relay::RelayError;
use agentconnect_runtime::send::{BoxFuture, Stop};
use agentconnect_runtime::store::{Store, events};
use agentconnect_runtime::tokens::{Human, HumanDigest};
use agentconnect_runtime::welcome::{GroupMeta, JoinTx};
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
    let text = std::fs::read(testdata("runtime-knock-welcome.json")).unwrap();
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

/// A core refusal of the kind the script names.
fn scripted(kind: &str) -> CoreError {
    match kind {
        "welcome_mismatch" => CoreError::KnockWelcome("not the listed identity's group"),
        "group_id_in_use" => CoreError::GroupIdInUse,
        "duplicate" => CoreError::Duplicate,
        "expired" => CoreError::InvalidKnock("lapsed"),
        "transient" => CoreError::Internal("scripted"),
        other => panic!("no scripted refusal {other}"),
    }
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
    rng: Rng,
    /// Holds one thread where it is told to (a failpoint or a call of the
    /// host's), and says when the other waits for it at a failpoint.
    gate: Option<Gate>,
}

struct Gate {
    /// Where the first thread is held: it says it is there, then waits to
    /// be let go.
    hold: &'static str,
    there: std::sync::mpsc::SyncSender<()>,
    go: Mutex<std::sync::mpsc::Receiver<()>>,
    /// The failpoint the other thread hits when it waits for the first.
    waits_at: &'static str,
    waits: std::sync::mpsc::SyncSender<()>,
}

impl Host {
    /// The gate, at `point`.
    fn at(&self, point: &str) {
        if let Some(gate) = &self.gate {
            if point == gate.hold {
                gate.there.send(()).unwrap();
                gate.go.lock().unwrap().recv().unwrap();
            }
            if point == gate.waits_at {
                gate.waits.send(()).unwrap();
            }
        }
    }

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
        let served = self.step("served");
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

fn stored(e: StorageError) -> Failure {
    Failure {
        kind: agentconnect_runtime::inbound::Kind::Transient,
        group_id: None,
        reason: e.to_string(),
    }
}

/// The engine's events over the case's store: a group's are the agent's.
impl Recording for Host {
    fn now(&self) -> i64 {
        KnockerHost::now(self)
    }
    fn hidden_from_agent(&self, _: Option<&str>) -> Result<bool, Failure> {
        Ok(false)
    }
    fn visible_to_restricted(&self, _: &str) -> Result<bool, Failure> {
        Ok(false)
    }
    fn add_event(
        &self,
        group_id: Option<&str>,
        kind: &str,
        data: &Json,
        now: i64,
        event_id: &str,
        agent: bool,
        restricted: bool,
    ) -> Result<bool, Failure> {
        self.store
            .transaction(|tx| {
                events::add(tx, group_id, kind, data, now, event_id, agent, restricted)
            })
            .map_err(stored)
    }
    fn event_notified(&self, event_id: &str) -> Result<bool, Failure> {
        self.store
            .transaction(|tx| events::notified(tx, event_id))
            .map_err(stored)
    }
    fn agent_visible(&self, event_id: &str) -> Result<bool, Failure> {
        self.store
            .transaction(|tx| events::agent_visible(tx, event_id))
            .map_err(stored)
    }
    fn mark_notified(&self, event_id: &str) -> Result<(), Failure> {
        self.store
            .transaction(|tx| events::mark_notified(tx, event_id))
            .map_err(stored)
    }
    fn wake_events(&self) {}
    fn pulse(&self) {}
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
        self.context["config"]["per_hour"].as_i64().unwrap()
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
        format!("msg-{}-{}", KnockerHost::now(self), *ids)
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
        self.at(name);
        if self.step("failpoint") == name {
            self.call(json!(["failpoint", name]));
            return Err(FailpointError(name.to_owned()));
        }
        Ok(())
    }
    fn events(&self) -> &dyn Recording {
        self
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
        if self.step("unsent") != true {
            on_sent();
        }
        let refused = self.step("refuse");
        Box::pin(async move {
            match refused.as_array() {
                Some(r) => Err(RelayError::Refused {
                    code: r[0].as_str().unwrap().to_owned(),
                    detail: r[1].as_str().unwrap().to_owned(),
                    current_epoch: None,
                    retry_after: None,
                }),
                None => Ok(()),
            }
        })
    }
    fn unwrap_welcome(&self, knock: &Knock, wrapped: &[u8]) -> Result<(), CoreError> {
        if wrapped == format!("welcome-{}", b64(&knock.knock_id)).as_bytes() {
            Ok(())
        } else {
            Err(CoreError::WelcomeAuth)
        }
    }
    fn join_knock(
        &self,
        knock: &Knock,
        (identity, name): (&str, &str),
        _: &[u8],
        (key, context): (&str, &[u8]),
        known: &[Vec<u8>],
    ) -> Result<Vec<u8>, CoreError> {
        let mut known: Vec<String> = known.iter().map(|g| b64(g)).collect();
        known.sort();
        let context: Value = serde_json::from_slice(context).unwrap();
        self.call(json!([
            "join_knock",
            b64(&knock.knock_id),
            identity,
            name,
            key,
            context,
            known
        ]));
        match self.step("join").as_str() {
            Some(kind) => Err(scripted(kind)),
            None => Ok(bytes_of(&self.context["welcome"]["group"])),
        }
    }
    fn group_meta(&self, _: &[u8]) -> Result<(String, String), CoreError> {
        self.at("group_meta");
        let meta = &self.context["welcome"]["meta"];
        Ok((
            meta["name"].as_str().unwrap().to_owned(),
            meta["purpose"].as_str().unwrap().to_owned(),
        ))
    }
    fn group_epoch(&self, _: &[u8]) -> Result<i64, CoreError> {
        Ok(1)
    }
    fn default_adapter(&self) -> String {
        "a2a".into()
    }
    /// One store transaction, as `_apply`: the join's events written in it
    /// and told once it commits; none of it if the body fails.
    fn apply(
        &self,
        _: Option<&str>,
        body: &mut dyn FnMut(&dyn JoinTx) -> Result<(), Failure>,
    ) -> Result<(), Failure> {
        let told = std::cell::RefCell::new(Vec::new());
        let mut failure = None;
        let done = self.store.transaction(|tx| {
            told.borrow_mut().clear();
            let t = KnockJoin {
                host: self,
                tx: std::cell::RefCell::new(tx),
                told: &told,
            };
            body(&t).map_err(|f| {
                failure = Some(f);
                StorageError::Backend("rolled back".into())
            })
        });
        if let Some(f) = failure {
            return Err(f);
        }
        done.map_err(stored)?;
        let kinds = told.take();
        if !kinds.is_empty() {
            self.call(json!(["notify", kinds]));
        }
        Ok(())
    }
    fn journal_consume(&self, key: &str) {
        self.call(json!(["journal_consume", key]));
    }
    fn ack(&self, msg_id: &str) {
        self.call(json!(["ack", msg_id]));
    }
    fn journal_pending_knocks(&self) -> Result<Vec<String>, CoreError> {
        self.at("journal_pending_knocks");
        Ok(self
            .step("journalled")
            .as_array()
            .map_or(Vec::new(), |ids| {
                ids.iter().map(|i| i.as_str().unwrap().to_owned()).collect()
            }))
    }
}

/// A knock join's transaction in the case's store: the refresh writes the
/// two members the core would hold, and the events are written in it.
struct KnockJoin<'h, 't> {
    host: &'h Host,
    tx: std::cell::RefCell<&'t mut dyn Tx>,
    told: &'h std::cell::RefCell<Vec<String>>,
}

impl JoinTx for KnockJoin<'_, '_> {
    fn stored(
        &self,
        f: &mut dyn FnMut(&mut dyn Tx) -> Result<(), StorageError>,
    ) -> Result<(), Failure> {
        f(&mut **self.tx.borrow_mut()).map_err(stored)
    }
    fn emit(&self, group_id: Option<&str>, kind: &str, data: &Json) -> Result<(), Failure> {
        let id = format!("e-{}", self.told.borrow().len());
        let now = KnockerHost::now(self.host);
        events::add(
            &mut **self.tx.borrow_mut(),
            group_id,
            kind,
            data,
            now,
            &id,
            true,
            false,
        )
        .map_err(stored)?;
        self.told.borrow_mut().push(kind.to_owned());
        Ok(())
    }
    fn rejoined(&self, _: &str, _: &GroupMeta) -> Result<Before, Failure> {
        unreachable!("a knock makes a new group")
    }
    fn tell_rejoined(&self, _: &str, _: &Before, _: &str) -> Result<(), Failure> {
        unreachable!("a knock makes a new group")
    }
    fn refresh(&self, group_id: &str) -> Result<(), Failure> {
        self.host.call(json!(["refresh", group_id]));
        let owner = self.host.context["welcome"]["owner"]
            .as_str()
            .unwrap()
            .to_owned();
        for identity in [KnockerHost::me(self.host), owner] {
            self.tx
                .borrow_mut()
                .execute(
                    "INSERT OR IGNORE INTO members (group_id, identity, display_name, role, \
                     verified, instances) VALUES (?, ?, NULL, 'member', 0, '[]')",
                    &[
                        SqlValue::Text(group_id.to_owned()),
                        SqlValue::Text(identity),
                    ],
                )
                .map_err(stored)?;
        }
        Ok(())
    }
    fn forget_secret_later(&self, _: &str) {
        unreachable!("a knock's secret goes with its row")
    }
    fn wake_freshness_later(&self) {
        unreachable!("not a knock's")
    }
    fn send_capabilities(&self, group_id: &str) -> Result<(), Failure> {
        self.host.call(json!(["send_capabilities", group_id]));
        Ok(())
    }
    fn send_card(&self, group_id: &str, to: &[&str]) -> Result<(), Failure> {
        self.host.call(json!(["send_card", group_id, to]));
        Ok(())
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
        "groups": rows(
            tx,
            "SELECT group_id, name, purpose, adapter, status, epoch, hidden FROM groups \
             WHERE group_id != 'fIdXQ_h9VnIUKzSKeIp6xw' ORDER BY group_id",
        ),
        "members": rows(
            tx,
            "SELECT group_id, identity, display_name FROM members \
             WHERE group_id != 'fIdXQ_h9VnIUKzSKeIp6xw' ORDER BY group_id, identity",
        ),
        "listed_peers": rows(tx, "SELECT * FROM listed_peers ORDER BY group_id, identity"),
        "inbox": rows(
            tx,
            "SELECT sender, msg_id, group_id, state FROM inbox WHERE msg_id LIKE 'w-%' \
             ORDER BY sender, msg_id",
        ),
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
        "claim" => knocks
            .claim_domain(&human, step["domain"].as_str())
            .map(|v| Json::from(&v))
            .map_err(lookup_error),
        "claimed" => Ok(Json::from(&knocks.claimed_domain(&human).unwrap())),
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
                Err(other) => panic!("{other:?}"),
            }
        }
        "waiting" => Ok(Json::Bool(knocks.waiting().unwrap())),
        "knocks" => Ok(knocks.knocks().unwrap()),
        "lapse" => knocks
            .lapse_due()
            .map(|()| Json::Null)
            .map_err(|f| json!({"transient": f.reason})),
        "welcome" | "finish" => {
            let env = json!({
                "t": "deliver",
                "v": 0,
                "kind": "welcome",
                "sender": step["sender"].as_str().unwrap_or("mb-owner"),
                "msg_id": step["msg_id"],
                "ct": "d2VsY29tZQ",
            });
            let done = if step["op"] == "welcome" {
                knocks
                    .on_welcome(&env, step["wrapped"].as_str().unwrap().as_bytes())
                    .map(|g| g.map_or(Json::Null, Json::String))
            } else {
                // The journal replay's way in (`_replay_entry` calls
                // `finish_welcome`): under the Welcome-and-lapse lock.
                knocks
                    .replay_welcome(
                        &env,
                        step["knock_id"].as_str().unwrap(),
                        &bytes_of(&step["gid"]),
                        None,
                    )
                    .map(Json::String)
            };
            done.map_err(|f| json!({"transient": f.reason}))
        }
        other => panic!("unknown step {other}"),
    }
}

#[tokio::test]
async fn the_knockers_knocks_answer_as_the_pythons_do() {
    let (v, text) = vectors();
    let mut context = v["context"].clone();
    context["welcome"] = v["welcome"].clone();
    let context = &context;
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
            rng: Rng::seeded([7; 32]),
            gate: None,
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

/// In the second a knock gives up (`now == gives_up_at`) its Welcome is
/// still taken while the knock timer would lapse it. The two run one at a
/// time: a lapse waits for the join under way, and the knock is joined,
/// never told lapsed as well. A lapse that didn't wait, or two that wait on
/// each other, fail the bounded receives instead of hanging the suite.
#[tokio::test]
async fn a_lapse_waits_for_a_welcome_being_joined() {
    let (v, _) = vectors();
    let mut context = v["context"].clone();
    context["welcome"] = v["welcome"].clone();
    let case = v["cases"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["name"] == "joined")
        .unwrap();
    let (knock, mut welcome) = (case["steps"][0].clone(), case["steps"][1].clone());
    let (_dir, store) = open();
    let (there, at_join) = std::sync::mpsc::sync_channel(1);
    let (go, released) = std::sync::mpsc::sync_channel(1);
    let (lapse_waits, lapse_waiting) = std::sync::mpsc::sync_channel(1);
    let host = Host {
        store,
        directories: directories(&context),
        context,
        step: Mutex::new(Value::Null),
        calls: Mutex::new(Vec::new()),
        template: template(),
        made: AtomicU8::new(0),
        ids: Mutex::new(0),
        rng: Rng::seeded([7; 32]),
        gate: Some(Gate {
            hold: "knock_welcome.after_core",
            there,
            go: Mutex::new(released),
            waits_at: "knock_lapse.waiting",
            waits: lapse_waits,
        }),
    };
    let knocks = Knocks::new(Lookups::new(host));
    *knocks.lookups().host().step.lock().unwrap() = knock.clone();
    run(&knocks, &knock).await.unwrap();
    let gives_up_at = knocks
        .lookups()
        .host()
        .store
        .transaction(|tx| Ok(rows(tx, "SELECT gives_up_at FROM knocks")))
        .unwrap()[0][0]
        .as_i64()
        .unwrap();
    welcome["at"] = json!(gives_up_at);
    *knocks.lookups().host().step.lock().unwrap() = welcome.clone();
    let (lapsed_tx, lapsed) = std::sync::mpsc::channel();
    std::thread::scope(|s| {
        let joining = s.spawn(|| {
            tokio::runtime::Builder::new_current_thread()
                .build()
                .unwrap()
                .block_on(run(&knocks, &welcome))
        });
        // Bounds, never expected to pass: each signal comes as soon as its
        // thread gets there.
        let bound = std::time::Duration::from_secs(10);
        at_join
            .recv_timeout(bound)
            .expect("the Welcome reaches its join");
        s.spawn(|| lapsed_tx.send(knocks.lapse_due()).unwrap());
        // The lapse waits for the join held mid-way, and says so.
        let waited = lapse_waiting.recv_timeout(bound);
        go.send(()).unwrap();
        assert!(
            waited.is_ok(),
            "a lapse ran while the knock's Welcome was being joined"
        );
        joining.join().unwrap().unwrap();
        lapsed
            .recv_timeout(bound)
            .expect("the lapse runs once the join is done")
            .unwrap();
    });
    let host = knocks.lookups().host();
    let kinds: Vec<String> = host
        .store
        .transaction(|tx| Ok(events_after(tx, 0)))
        .unwrap()
        .into_iter()
        .map(|(kind, _)| kind)
        .collect();
    assert!(!kinds.iter().any(|k| k == "knock_lapsed"), "{kinds:?}");
}

/// A replayed knock join (the journal replay's `finish_welcome`) and a lapse
/// take the Welcome-and-lapse lock in turn, in either order: the join is
/// recorded once, the knock never lapses, and its KeyPackage is forgotten
/// once, after the join commits. Without the lock a lapse could read the
/// journal after the replay consumed the entry and the knock before the
/// join committed, and lapse a knock that joined.
#[tokio::test]
async fn a_replayed_join_and_a_lapse_take_turns() {
    // (where the first is held, the failpoint the second waits at, the
    // journal the lapse reads, whether the replay goes first)
    for (hold, waits_at, journalled, replay_first) in [
        ("group_meta", "knock_lapse.waiting", false, true),
        (
            "journal_pending_knocks",
            "knock_welcome.replay_waiting",
            true,
            false,
        ),
    ] {
        let (v, _) = vectors();
        let mut context = v["context"].clone();
        context["welcome"] = v["welcome"].clone();
        let case = v["cases"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["name"] == "finished_again")
            .unwrap();
        let (knock, mut finish) = (case["steps"][0].clone(), case["steps"][2].clone());
        let (_dir, store) = open();
        let (there, at_hold) = std::sync::mpsc::sync_channel(1);
        let (go, released) = std::sync::mpsc::sync_channel(1);
        let (waits, waiting) = std::sync::mpsc::sync_channel(1);
        let host = Host {
            store,
            directories: directories(&context),
            context,
            step: Mutex::new(Value::Null),
            calls: Mutex::new(Vec::new()),
            template: template(),
            made: AtomicU8::new(0),
            ids: Mutex::new(0),
            rng: Rng::seeded([7; 32]),
            gate: Some(Gate {
                hold,
                there,
                go: Mutex::new(released),
                waits_at,
                waits,
            }),
        };
        let knocks = Knocks::new(Lookups::new(host));
        *knocks.lookups().host().step.lock().unwrap() = knock.clone();
        run(&knocks, &knock).await.unwrap();
        let knock_id = finish["knock_id"].as_str().unwrap().to_owned();
        let gives_up_at = knocks
            .lookups()
            .host()
            .store
            .transaction(|tx| Ok(rows(tx, "SELECT gives_up_at FROM knocks")))
            .unwrap()[0][0]
            .as_i64()
            .unwrap();
        // Past the deadline, with the journal as the lapse reads it.
        finish["at"] = json!(gives_up_at);
        finish["journalled"] = if journalled {
            json!([knock_id])
        } else {
            json!([])
        };
        *knocks.lookups().host().step.lock().unwrap() = finish.clone();
        knocks.lookups().host().calls.lock().unwrap().clear();
        let replay = || {
            tokio::runtime::Builder::new_current_thread()
                .build()
                .unwrap()
                .block_on(run(&knocks, &finish))
        };
        std::thread::scope(|s| {
            let bound = std::time::Duration::from_secs(10);
            let (first, second) = if replay_first {
                let first = s.spawn(|| replay().map(drop));
                at_hold.recv_timeout(bound).expect("the replay is held");
                (
                    first,
                    s.spawn(|| knocks.lapse_due().map_err(|f| json!(f.reason))),
                )
            } else {
                let first = s.spawn(|| knocks.lapse_due().map_err(|f| json!(f.reason)));
                at_hold.recv_timeout(bound).expect("the lapse is held");
                (first, s.spawn(|| replay().map(drop)))
            };
            let waited = waiting.recv_timeout(bound);
            go.send(()).unwrap();
            assert!(waited.is_ok(), "{hold}: the two overlapped");
            first.join().unwrap().unwrap();
            second.join().unwrap().unwrap();
        });
        let host = knocks.lookups().host();
        let kinds: Vec<String> = host
            .store
            .transaction(|tx| Ok(events_after(tx, 0)))
            .unwrap()
            .into_iter()
            .map(|(kind, _)| kind)
            .collect();
        assert!(
            !kinds.iter().any(|k| k == "knock_lapsed"),
            "{hold}: {kinds:?}"
        );
        assert_eq!(
            kinds.iter().filter(|k| *k == "joined").count(),
            1,
            "{hold}: {kinds:?}"
        );
        let status = host
            .store
            .transaction(|tx| Ok(rows(tx, "SELECT status FROM knocks")))
            .unwrap();
        assert_eq!(status, json!([["joined"]]), "{hold}");
        let calls: Vec<String> = host
            .calls
            .lock()
            .unwrap()
            .iter()
            .map(|c| c[0].as_str().unwrap().to_owned())
            .collect();
        let at = |name: &str| calls.iter().position(|c| c == name);
        assert_eq!(
            calls.iter().filter(|c| *c == "forget_knock").count(),
            1,
            "{hold}: {calls:?}"
        );
        assert!(
            at("notify") < at("forget_knock"),
            "{hold}: after the commit: {calls:?}"
        );
    }
}
