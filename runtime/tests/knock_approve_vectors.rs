//! Contract vector `testdata/runtime-knock-approve.json`: the door owner's
//! approval of a knock (`knocks::owner`'s approvals, `approve`,
//! `approve_auto`, `approve_soon`, `expire_due` and `add_failed`) answers as
//! the Python `KnockService` does, step by step on the same copy of the
//! data-directory fixture, with the same calls to the runtime around it in the
//! same order. Answers and events compare as text, keys in order.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicI64, AtomicU8, AtomicU32, Ordering};
use std::sync::{Arc, Mutex};

use agentconnect_core::Error as CoreError;
use agentconnect_core::encoding::b64;
use agentconnect_core::rng::Rng;
use agentconnect_runtime::after_commit;
use agentconnect_runtime::data_dir::{DB_KEY, DataDir};
use agentconnect_runtime::emit::{self, Causes, Event, Recording};
use agentconnect_runtime::evaluation::Decision;
use agentconnect_runtime::inbound::{Failure, Kind};
use agentconnect_runtime::knocks::owner::{
    self, KnockAudit, KnockOwnerHost, Knocked, OwnerError, OwnerKnocks, OwnerLimits,
};
use agentconnect_runtime::owner_domains::Rule;
use agentconnect_runtime::platform::{
    FailpointError, KeyStore, MemoryKeyStore, SqlCipherStorage, SqlValue, StorageError, Tx,
};
use agentconnect_runtime::pyjson::{self, Json};
use agentconnect_runtime::store::Store;
use agentconnect_runtime::store::{doors, groups, knocks, trust};
use agentconnect_runtime::tokens::{Human, HumanDigest};
use agentconnect_runtime::trust::{Introduced, Request};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

fn testdata(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../testdata")
        .join(name)
}

/// The vectors, as values (for the tables and the calls) and as text read
/// keys in order (for the answers and the events).
fn vectors() -> (Value, Json) {
    let text = std::fs::read(testdata("runtime-knock-approve.json")).unwrap();
    (
        serde_json::from_slice(&text).unwrap(),
        pyjson::loads(&text, 1 << 24).unwrap(),
    )
}

/// `key` of a JSON object read keys in order.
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

/// No knock is received here.
struct Never;

impl Knocked for Never {
    fn identity(&self) -> &str {
        unreachable!()
    }
    fn knock_id(&self) -> &[u8; 16] {
        unreachable!()
    }
    fn key_package_ref(&self) -> &[u8] {
        unreachable!()
    }
    fn forget_after(&self) -> u64 {
        unreachable!()
    }
    fn remember_in(
        &self,
        _: &mut agentconnect_core::ledger::MemoryLedger,
    ) -> Result<(), CoreError> {
        unreachable!()
    }
    fn mailbox_id(&self) -> &str {
        unreachable!()
    }
    fn display_name(&self) -> &str {
        unreachable!()
    }
    fn note(&self) -> Option<&str> {
        unreachable!()
    }
    fn ts(&self) -> u64 {
        unreachable!()
    }
    fn lapses_at(&self) -> u64 {
        unreachable!()
    }
    fn owner_domain(&self) -> Option<&str> {
        unreachable!()
    }
    fn fingerprint(&self) -> String {
        unreachable!()
    }
    fn to_secret_bytes(&self) -> Zeroizing<Vec<u8>> {
        unreachable!()
    }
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

/// The data-directory fixture's group.
const FIXTURE_GROUP: &str = "fIdXQ_h9VnIUKzSKeIp6xw";

/// A knock's row as the vectors keep it: whether its secret is kept, not
/// its bytes.
const KNOCK_ROWS: &str = "SELECT request_id, knock_id, door_id, directory, name, identity, mailbox_id, kp_ref, display_name, note, ts, lapses_at, received_at, status, group_id, purpose, decided_at, rule, anchor, rule_hash, owner_domain, owner_check, intro_id, knock IS NOT NULL FROM knock_requests ORDER BY request_id";

type Log = Arc<Mutex<Vec<Value>>>;

/// The runtime around the owner's approvals: the step's script, and every
/// call logged as the Python generator logs it; what waits for a commit is
/// logged when it runs.
struct Host {
    store: Store<SqlCipherStorage>,
    now: AtomicI64,
    me: String,
    config: Value,
    step: Mutex<Value>,
    log: Log,
    made: AtomicU8,
    msg_ids: AtomicU32,
    engine: Engine,
    rng: Rng,
}

impl Host {
    fn log(&self, entry: Value) {
        self.log.lock().unwrap().push(entry);
    }
    fn step(&self, key: &str) -> Value {
        self.step.lock().unwrap()[key].clone()
    }
    /// Log `entry` once the transaction under way commits.
    fn log_after_commit(&self, entry: Value) {
        let log = Arc::clone(&self.log);
        after_commit::after_commit(Box::new(move || log.lock().unwrap().push(entry)));
    }
}

fn request_json(r: &Request) -> Value {
    json!({
        "via": r.via, "identity": r.identity, "directory": r.directory, "name": r.name,
        "invite_id": r.invite_id, "group_id": r.group_id, "pinned_only": r.pinned_only,
        "owner_domain": r.owner_domain, "owner_check": r.owner_check,
        "or_introduced": r.or_introduced,
        "introductions": r.introductions.iter().map(|i| json!({
            "intro_id": i.intro_id, "introducer": i.introducer, "origin": i.origin,
            "verified": i.verified, "eligible": i.eligible,
        })).collect::<Vec<_>>(),
    })
}

/// The core's refusal of a group, as the Python's message names it.
fn refused(message: &str) -> CoreError {
    let e = match message {
        "malformed purpose" => CoreError::Malformed("purpose"),
        "malformed name" => CoreError::Malformed("name"),
        other => panic!("no scripted refusal {other}"),
    };
    assert_eq!(e.to_string(), message);
    e
}

impl KnockOwnerHost for Host {
    type Storage = SqlCipherStorage;
    type Opened = ();
    type Verified = Never;

    fn store(&self) -> &Store<SqlCipherStorage> {
        &self.store
    }
    fn now(&self) -> i64 {
        self.now.load(Ordering::Relaxed)
    }
    fn me(&self) -> String {
        self.me.clone()
    }
    fn instance_id_hex(&self) -> String {
        self.config["instance_id_hex"].as_str().unwrap().to_owned()
    }
    fn limits(&self) -> OwnerLimits {
        OwnerLimits {
            failures_per_hour: 2,
            opened_per_minute: 3,
            max_pending: 4,
            ledger_capacity: 16,
        }
    }
    fn has_door(&self, _: &str) -> bool {
        unreachable!("no knock is received here")
    }
    fn open_knock(&self, _: &str, _: &[u8], _: i64) -> Option<Result<(), CoreError>> {
        unreachable!("no knock is received here")
    }
    fn verify_knock(&self, (): ()) -> Result<Never, CoreError> {
        unreachable!("no knock is received here")
    }
    fn audit_knock(&self, _: &mut dyn Tx, a: &KnockAudit<'_>) -> Result<(), StorageError> {
        self.log(json!([
            "audit", a.sender, a.msg_id, a.size, a.decision, a.reason
        ]));
        Ok(())
    }
    fn failpoint(&self, name: &str) -> Result<(), FailpointError> {
        if self.step("failpoint") == name {
            self.log(json!(["failpoint", name]));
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
            self.log_after_commit(json!(["notify", kinds]));
        }
    }
    async fn ack(&self, _: &str) {
        unreachable!("no knock is received here")
    }
    fn wake(&self) {
        self.log(json!(["wake"]));
    }
    async fn tell_capped(&self, _: &[(String, &'static str)]) {
        unreachable!("no knock is received here")
    }
    fn approve_soon(&self, _: &str) {
        unreachable!("no knock is received here")
    }
    fn rules_active(&self) -> bool {
        true
    }
    fn owner_domain_rules(&self, _: &dyn Tx) -> Result<Vec<Rule>, StorageError> {
        unreachable!("no knock is received here")
    }
    fn decide(&self, _: &mut dyn Tx, _: &Request, _: i64) -> Result<Decision, StorageError> {
        unreachable!("no knock is received here")
    }
    fn still_approves(
        &self,
        _: &dyn Tx,
        request: &Request,
        rule: &str,
        digest: &str,
    ) -> Result<bool, StorageError> {
        self.log(json!([
            "still_approves",
            request_json(request),
            rule,
            digest
        ]));
        Ok(self.step("stands") == true)
    }
    fn add_rule_use(&self, _: &mut dyn Tx, _: &str, _: i64) -> Result<(), StorageError> {
        unreachable!("no knock is received here")
    }
    fn add_open_identity(
        &self,
        _: &mut dyn Tx,
        _: &str,
        _: &str,
        _: i64,
    ) -> Result<(), StorageError> {
        unreachable!("no knock is received here")
    }
    fn introductions(
        &self,
        _: &dyn Tx,
        _: &str,
        _: i64,
        _: i64,
    ) -> Result<Vec<Introduced>, StorageError> {
        unreachable!("no knock is received here")
    }
    fn pick_introduction(
        &self,
        _: &dyn Tx,
        _: &str,
        _: &[Introduced],
    ) -> Result<Option<Introduced>, StorageError> {
        unreachable!("no knock is received here")
    }
    fn use_introduction(
        &self,
        _: &mut dyn Tx,
        _: &Introduced,
        _: &str,
    ) -> Result<String, StorageError> {
        unreachable!("no knock is received here")
    }
    fn introductions_used_by(
        &self,
        _: &dyn Tx,
        intro_id: Option<&str>,
    ) -> Result<Vec<Introduced>, StorageError> {
        self.log(json!(["used_by", intro_id]));
        Ok(Vec::new())
    }
    fn auto_connection_end(
        &self,
        _: &dyn Tx,
        _: &str,
        _: &str,
    ) -> Result<Option<(Option<i64>, Option<i64>)>, StorageError> {
        unreachable!("no Add is confirmed here")
    }
    fn create_group(&self, name: &str, purpose: &str) -> Result<Vec<u8>, CoreError> {
        self.log(json!(["create_group", name, purpose]));
        let failed = self.step("create");
        if let Some(message) = failed["message"].as_str() {
            return Err(refused(message));
        }
        let made = self.made.fetch_add(1, Ordering::Relaxed) + 1;
        Ok(vec![0xA0 + made; 16])
    }
    fn delete_group(&self, group_id: &[u8]) {
        self.log(json!(["delete_group", b64(group_id)]));
    }
    fn delete_group_soon(&self, _: &mut dyn Tx, group_id: &[u8]) -> Result<(), StorageError> {
        self.log_after_commit(json!(["delete_group", b64(group_id)]));
        Ok(())
    }
    fn refresh(&self, tx: &mut dyn Tx, group_id: &str) -> Result<(), StorageError> {
        self.log(json!(["refresh", group_id]));
        // What the tests below have happen meanwhile, in the same transaction.
        if let Some(sql) = self.step("meanwhile").as_str() {
            tx.execute(sql, &[SqlValue::Text(group_id.to_owned())])?;
        }
        Ok(())
    }
    fn default_adapter(&self) -> String {
        self.config["default_adapter"].as_str().unwrap().to_owned()
    }
    fn display_name(&self) -> String {
        self.config["display_name"].as_str().unwrap().to_owned()
    }
    fn new_msg_id(&self) -> String {
        format!("msg-{}", self.msg_ids.fetch_add(1, Ordering::Relaxed) + 1)
    }
    fn enqueue_removal(
        &self,
        tx: &mut dyn Tx,
        group_id: &str,
        payload: &Json,
        now: i64,
    ) -> Result<bool, StorageError> {
        agentconnect_runtime::store::outbox::enqueue(tx, "commit", Some(group_id), payload, now)?;
        self.wake_outbox();
        Ok(true)
    }
    fn wake_outbox(&self) {
        self.log(json!(["wake_outbox"]));
    }
    fn wake_invites(&self) {
        self.log(json!(["wake_invites"]));
    }
    fn rule_approved(
        &self,
        _: &mut dyn Tx,
        group_id: &str,
        request_id: &str,
    ) -> Result<Vec<Event>, StorageError> {
        self.log(json!(["approved", group_id, "knock", request_id]));
        Ok(Vec::new())
    }
    // An approved knock's Add: runtime/tests/knock_add_vectors.rs.
    fn add_knock(
        &self,
        _: &[u8],
        _: &[u8],
    ) -> Result<agentconnect_runtime::commit::Built, CoreError> {
        unreachable!("no Add is built here")
    }
    fn mailbox(&self) -> String {
        unreachable!("no Add is built here")
    }
    fn request<'a>(
        &'a self,
        _: Json,
        _: &'a str,
    ) -> agentconnect_runtime::send::BoxFuture<
        'a,
        Result<Result<(), agentconnect_runtime::commit::Refusal>, agentconnect_runtime::send::Stop>,
    > {
        unreachable!("no Add is built here")
    }
    fn reveal_to_agent(&self, _: &mut dyn Tx, _: &str) -> Result<Vec<Event>, StorageError> {
        unreachable!("no Add is built here")
    }
    async fn fetch_due(&self, _: i64) -> Result<Vec<String>, Failure> {
        unreachable!("no pass runs here")
    }
    fn end_due(&self) -> Result<(), StorageError> {
        unreachable!("no pass runs here")
    }
    fn next_end(&self) -> Result<Option<i64>, StorageError> {
        unreachable!("no pass runs here")
    }
    async fn recheck_owner_domains(&self, _: &[String]) -> Result<(), Failure> {
        unreachable!("no pass runs here")
    }
    fn audit_retention_days(&self) -> Option<i64> {
        unreachable!("no pass runs here")
    }
    fn lapse_sent(&self) -> Result<(), Failure> {
        unreachable!("no pass runs here")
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
        // The knock's secret kept, or not; never its bytes.
        "knock_requests": rows(tx, KNOCK_ROWS),
        // The fixture's own group and the two rows it queued aside.
        "groups": rows(
            tx,
            &format!("SELECT * FROM groups WHERE group_id != '{FIXTURE_GROUP}' ORDER BY group_id"),
        ),
        "members": rows(
            tx,
            &format!(
                "SELECT * FROM members WHERE group_id != '{FIXTURE_GROUP}' \
                 ORDER BY group_id, identity"
            ),
        ),
        "outbox": rows(tx, "SELECT * FROM outbox WHERE seq > 2 ORDER BY seq"),
        "auto_connections": rows(
            tx,
            "SELECT * FROM auto_connections ORDER BY group_id, identity",
        ),
        "invites": rows(
            tx,
            "SELECT invite_id, group_id, status FROM invites ORDER BY invite_id",
        ),
    })
}

/// The events recorded after `seq`: id, type, and data as stored.
fn events_after(tx: &dyn Tx, seq: i64) -> Vec<(String, String, String)> {
    tx.query(
        "SELECT event_id, type, data FROM events WHERE seq > ? ORDER BY seq",
        &[SqlValue::Integer(seq)],
    )
    .unwrap()
    .iter()
    .map(|r| {
        let text = |i: usize| match &r[i] {
            SqlValue::Text(s) => s.clone(),
            other => panic!("not text: {other:?}"),
        };
        (text(0), text(1), text(2))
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

/// The doors and the owner-domain rule the owner's world starts with.
fn setup(store: &Store<SqlCipherStorage>, v: &Value) {
    let now = v["now"].as_i64().unwrap();
    store
        .transaction(|tx| {
            for door in v["doors"].as_object().unwrap().values() {
                let d: Vec<&str> = door
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|x| x.as_str().unwrap())
                    .collect();
                doors::add(tx, d[0], d[1], d[2], &[7; 8], now + 30 * 86_400, now)?;
            }
            let fields = pyjson::loads(br#"{"domains": ["example.com"]}"#, 1 << 10).unwrap();
            trust::put_rule(
                tx,
                &trust::RuleRow {
                    name: "od".into(),
                    kind: "owner_domain".into(),
                    enabled: true,
                    created_at: now,
                    changed_at: now,
                    caps: pyjson::loads(b"{}", 16).unwrap(),
                    profile: "default".into(),
                    purpose: None,
                    fields,
                },
            )
        })
        .unwrap();
}

fn host(store: Store<SqlCipherStorage>, setup: &Value) -> Host {
    Host {
        store,
        now: AtomicI64::new(setup["now"].as_i64().unwrap()),
        me: setup["ids"]["me"].as_str().unwrap().to_owned(),
        config: {
            let mut config = setup["config"].clone();
            config["instance_id_hex"] = setup["instance_id_hex"].clone();
            config
        },
        step: Mutex::new(Value::Null),
        log: Arc::new(Mutex::new(Vec::new())),
        made: AtomicU8::new(0),
        msg_ids: AtomicU32::new(0),
        engine: Engine,
        rng: Rng::seeded([7; 32]),
    }
}

/// The human's proof, as the local API admits it with the human's token.
fn human() -> Human<'static> {
    static DIGEST: std::sync::LazyLock<HumanDigest> =
        std::sync::LazyLock::new(|| HumanDigest::for_tests("the human's token"));
    DIGEST.admit("the human's token").unwrap()
}

/// A `sql` step's parameter: `{"blob": <b64>}` for a BLOB.
fn param(v: &Value) -> SqlValue {
    match v {
        Value::Null => SqlValue::Null,
        Value::Number(n) => SqlValue::Integer(n.as_i64().unwrap()),
        Value::String(s) => SqlValue::Text(s.clone()),
        Value::Object(o) => SqlValue::Blob(
            agentconnect_core::encoding::b64_decode(o["blob"].as_str().unwrap(), "blob").unwrap(),
        ),
        other => panic!("no parameter {other}"),
    }
}

/// An answer, or an error as the Python records it.
type Answer = Result<Json, Value>;

fn owner_error(e: OwnerError) -> Value {
    match e {
        OwnerError::Api(e) => json!({"code": e.code, "message": e.message}),
        OwnerError::Failed(f) => json!({"raised": f.reason}),
    }
}

fn failure(f: Failure) -> Value {
    json!({"raised": f.reason})
}

fn done(r: Result<(), Failure>) -> Answer {
    r.map(|()| Json::Null).map_err(failure)
}

fn run(owner: &OwnerKnocks<Host>, step: &Value) -> Answer {
    let host = owner.host();
    let id = step["request_id"].as_str().unwrap_or_default();
    match step["op"].as_str().unwrap() {
        "sql" => {
            let params: Vec<SqlValue> = step["params"]
                .as_array()
                .unwrap()
                .iter()
                .map(param)
                .collect();
            host.store
                .transaction(|tx| tx.execute(step["sql"].as_str().unwrap(), &params))
                .unwrap();
            Ok(Json::Null)
        }
        "approvals" => owner.approvals(&human()).map(Json::Array).map_err(failure),
        "pending" => owner
            .pending()
            .map(|n| Json::Number(i64::try_from(n).unwrap().into()))
            .map_err(failure),
        "approve" => owner
            .approve(&human(), id, step["purpose"].as_str())
            .map_err(owner_error),
        "approve_auto" => done(owner.approve_auto(id)),
        "approve_soon" => {
            owner.approve_soon(id);
            Ok(Json::Null)
        }
        "expire_due" => done(owner.expire_due(step["force"].as_str())),
        "add_failed" => {
            let code = step["code"].as_str().unwrap();
            let r = after_commit::transaction(|| {
                host.store
                    .transaction(|tx| owner::add_failed(host, tx, id, code))
            });
            r.unwrap();
            Ok(Json::Null)
        }
        "add_failed_rolled_back" => {
            let code = step["code"].as_str().unwrap();
            let r: Result<(), StorageError> = after_commit::transaction(|| {
                host.store.transaction(|tx| {
                    owner::add_failed(host, tx, id, code)?;
                    Err(StorageError::Backend("the caller failed".into()))
                })
            });
            assert!(r.is_err());
            Ok(Json::Null)
        }
        other => panic!("unknown step {other}"),
    }
}

#[test]
fn the_owner_approves_knocks_as_the_python_does() {
    let (v, text) = vectors();
    let (_dir, store) = open();
    setup(&store, &v["setup"]);
    let owner = OwnerKnocks::new(host(store, &v["setup"])).unwrap();
    let steps = field(&text, "steps");
    let mut expected = serde_json::Map::new();
    for (i, step) in v["steps"].as_array().unwrap().iter().enumerate() {
        let want_step = item(steps, i);
        let host = owner.host();
        if let Some(at) = step["at"].as_i64() {
            host.now.store(at, Ordering::Relaxed);
        }
        *host.step.lock().unwrap() = step.clone();
        host.log.lock().unwrap().clear();
        let seq = host.store.transaction(|tx| Ok(last_seq(tx))).unwrap();
        match (run(&owner, step), step.get("error")) {
            (Ok(got), None) => assert_eq!(
                pyjson::dumps(&got),
                pyjson::dumps(field(want_step, "result")),
                "step {i}: {step}"
            ),
            (Err(got), Some(want)) if want.get("raised").is_some() => {
                assert!(got.get("raised").is_some(), "step {i}: {got}");
            }
            (Err(got), Some(want)) => assert_eq!(&got, want, "step {i}"),
            (got, want) => panic!("step {i}: got {got:?}, the Python {want:?}"),
        }
        // The calls to the runtime, in order; the events are in the store.
        let want: Vec<&Value> = step["log"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|e| e[0] != "emit")
            .collect();
        let got = host.log.lock().unwrap().clone();
        assert_eq!(
            got.iter().collect::<Vec<_>>(),
            want,
            "step {i}: the calls: {step}"
        );
        let log = field(want_step, "log");
        let emitted: Vec<&Json> = (0..step["log"].as_array().unwrap().len())
            .map(|j| item(log, j))
            .filter(|e| matches!(item(e, 0), Json::String(k) if k == "emit"))
            .collect();
        let events = host
            .store
            .transaction(|tx| Ok(events_after(tx, seq)))
            .unwrap();
        // A caller that rolls back keeps none of the events; an error after
        // a forced expiry keeps that expiry's.
        if step["op"] == "add_failed_rolled_back" {
            assert!(events.is_empty(), "step {i}: rolled back");
        } else {
            assert_eq!(events.len(), emitted.len(), "step {i}: the events");
            for ((event_id, kind, data), want) in events.iter().zip(&emitted) {
                assert_eq!(
                    pyjson::dumps(item(want, 1)),
                    format!("\"{kind}\""),
                    "step {i}"
                );
                assert_eq!(data, &pyjson::dumps(item(want, 3)), "step {i}");
                let cause = match item(want, 2) {
                    Json::String(c) => Some(c.as_str()),
                    _ => None,
                };
                let id = emit::event_id(
                    None,
                    kind,
                    cause,
                    item(want, 3),
                    &mut Causes::default(),
                    &host.rng,
                )
                .unwrap();
                assert_eq!(event_id, &id, "step {i}: the event's id is its cause's");
            }
        }
        // A step records only the tables it changed: the rest are as the
        // step before left them, and every one is compared.
        for (k, v) in step["tables"].as_object().unwrap() {
            expected.insert(k.clone(), v.clone());
        }
        let got = host.store.transaction(|tx| Ok(tables(tx))).unwrap();
        assert_eq!(got, Value::Object(expected.clone()), "step {i}: the tables");
    }
}

// -- an approval that fails, all of it or none ---------------------------------

/// The caller's transaction, failing its `fail_on`th write (savepoint
/// statements aside); `writes` counts what the helper wrote.
struct Failing<'a> {
    inner: &'a mut dyn Tx,
    fail_on: usize,
    writes: usize,
}

fn bookkeeping(sql: &str) -> bool {
    let s = sql.trim_start();
    s.starts_with("SAVEPOINT") || s.starts_with("RELEASE") || s.starts_with("ROLLBACK")
}

impl Tx for Failing<'_> {
    fn query(
        &self,
        sql: &str,
        params: &[SqlValue],
    ) -> Result<agentconnect_runtime::platform::Rows, StorageError> {
        self.inner.query(sql, params)
    }
    fn execute(
        &mut self,
        sql: &str,
        params: &[SqlValue],
    ) -> Result<agentconnect_runtime::platform::Executed, StorageError> {
        if !bookkeeping(sql) {
            self.writes += 1;
            if self.writes == self.fail_on {
                return Err(StorageError::Backend("injected".into()));
            }
        }
        self.inner.execute(sql, params)
    }
    fn poison(&mut self) {
        self.inner.poison();
    }
}

/// Every table of the store, each in its rows' order.
fn every_table(tx: &dyn Tx) -> Vec<Value> {
    let names = tx
        .query(
            "SELECT name FROM sqlite_master WHERE type = 'table' ORDER BY name",
            &[],
        )
        .unwrap();
    names
        .iter()
        .map(|r| {
            let SqlValue::Text(name) = &r[0] else {
                panic!("a table's name")
            };
            let sql = format!("SELECT * FROM \"{name}\"");
            let mut all: Vec<Value> = tx
                .query(&sql, &[])
                .unwrap()
                .iter()
                .map(|r| Value::Array(r.iter().map(cell).collect()))
                .collect();
            all.sort_by_key(ToString::to_string);
            Value::Array(all)
        })
        .collect()
}

/// An approval that fails writes the decision, the group's end, its
/// invites closed and the event; whichever write fails, the caller that
/// goes on keeps none of them, and the core's delete and the notice never
/// go out.
///
/// One store for every attempt: each runs in a transaction rolled back
/// afterwards, the tables compared inside it as the caller would commit
/// them; its after-commit scope still ends as committed, so anything the
/// approval left to tell would be told. The last attempt, every write
/// passing, commits for real.
#[test]
fn an_approval_that_fails_is_all_or_nothing() {
    // Alice's knock approved: a group nobody else is in, with an invite.
    let (_dir, owner, setup) = fresh();
    seed(
        &owner,
        setup["ids"]["alice"].as_str().unwrap(),
        "pending",
        None,
        "",
    );
    script(&owner, json!({}));
    let approved = owner.approve(&human(), "kn-1", Some("Plans")).unwrap();
    let Json::String(group_id) = field(&approved, "group_id") else {
        panic!("a group")
    };
    execute(
        &owner,
        "INSERT INTO invites (invite_id, group_id, expires_at, max_uses, created_at) \
         VALUES ('inv-1', ?, 0, 1, 0)",
        &[text(group_id)],
    );
    let host = owner.host();
    let (id, code) = ("kn-1", "relay_refused");
    let attempt = |fail_on: usize, keep: bool| {
        script(&owner, json!({}));
        let mut seen = None;
        after_commit::transaction(|| {
            let done = host.store.transaction(|tx| {
                let before = every_table(tx);
                let mut failing = Failing {
                    inner: tx,
                    fail_on,
                    writes: 0,
                };
                let failed = owner::add_failed(host, &mut failing, id, code).is_err();
                let writes = failing.writes;
                // The caller goes on: what it would commit.
                seen = Some((writes, failed, every_table(tx) == before));
                if keep {
                    Ok(())
                } else {
                    Err(StorageError::Backend("the next attempt".into()))
                }
            });
            assert_eq!(done.is_ok(), keep);
            Ok::<(), ()>(())
        })
        .unwrap();
        let (writes, failed, same) = seen.unwrap();
        (writes, failed, same, host.log.lock().unwrap().clone())
    };
    let (count, failed, same, _) = attempt(usize::MAX, false);
    assert!(!failed && !same, "it writes");
    assert!(count > 3, "add_failed writes more than once: {count}");
    for fail_on in 1..=count {
        let (_, failed, same, log) = attempt(fail_on, false);
        assert!(failed, "write {fail_on} fails");
        assert!(same, "write {fail_on} failed, nothing kept");
        assert!(
            !log.iter()
                .any(|e| e[0] == "notify" || e[0] == "delete_group"),
            "write {fail_on} failed, nothing told: {log:?}"
        );
    }
    let (_, failed, _, log) = attempt(usize::MAX, true);
    assert!(!failed);
    assert!(log.contains(&json!(["notify", ["knock_approval_failed"]])));
    assert!(log.iter().any(|e| e[0] == "delete_group"), "{log:?}");
}

// -- what the vectors can't reach ------------------------------------------------

/// The owner over the vectors' setup, with no step scripted yet.
fn fresh() -> (tempfile::TempDir, OwnerKnocks<Host>, Value) {
    let (v, _) = vectors();
    let (dir, store) = open();
    setup(&store, &v["setup"]);
    let owner = OwnerKnocks::new(host(store, &v["setup"])).unwrap();
    let now = v["setup"]["now"].as_i64().unwrap();
    owner.host().now.store(now, Ordering::Relaxed);
    (dir, owner, v["setup"].clone())
}

fn script(owner: &OwnerKnocks<Host>, step: Value) {
    *owner.host().step.lock().unwrap() = step;
    owner.host().log.lock().unwrap().clear();
}

fn execute(owner: &OwnerKnocks<Host>, sql: &str, params: &[SqlValue]) {
    owner
        .host()
        .store
        .transaction(|tx| tx.execute(sql, params))
        .unwrap();
}

fn text(s: &str) -> SqlValue {
    SqlValue::Text(s.to_owned())
}

/// A knock request on alice's listing, in `status`; `rule` names the rule
/// that decided it, with its anchor and hash unless `missing` names one.
fn seed(
    owner: &OwnerKnocks<Host>,
    identity: &str,
    status: &str,
    rule: Option<&str>,
    missing: &str,
) {
    let now = owner.host().now();
    let col = |name: &str, value: &str| match rule {
        Some(_) if name != missing => text(value),
        _ => SqlValue::Null,
    };
    execute(
        owner,
        "INSERT INTO knock_requests (request_id, knock_id, door_id, directory, name, identity, \
         mailbox_id, kp_ref, ts, lapses_at, received_at, status, rule, anchor, rule_hash, knock) \
         VALUES ('kn-1', 'k-1', 'door-a', 'directory.example.org', 'alice', ?, 'mb-1', 'kp-1', \
         ?, ?, ?, ?, ?, ?, ?, ?)",
        &[
            text(identity),
            SqlValue::Integer(now - 5),
            SqlValue::Integer(now + 3_600),
            SqlValue::Integer(now),
            text(status),
            col("rule", rule.unwrap_or_default()),
            col("anchor", "owner_domain"),
            col("rule_hash", "h-od"),
            SqlValue::Blob(vec![9; 40]),
        ],
    );
}

fn status(owner: &OwnerKnocks<Host>) -> String {
    owner
        .host()
        .store
        .transaction(|tx| Ok(knocks::get(tx, "kn-1")?.unwrap().status))
        .unwrap()
}

fn group_rows(owner: &OwnerKnocks<Host>) -> usize {
    let got = owner.host().store.transaction(|tx| Ok(tables(tx))).unwrap();
    got["groups"].as_array().unwrap().len()
}

/// A listing whose content isn't an object with a text description fails
/// the approval as a row that can't be read, never retried; one with no
/// description gives the group no purpose.
#[test]
fn a_listing_that_cant_be_read_fails_the_approval() {
    for (content, ok) in [
        ("[]", false),
        (r#"{"description": 5}"#, false),
        ("not json", false),
        ("{}", true),
    ] {
        let (_dir, owner, setup) = fresh();
        let alice = setup["ids"]["alice"].as_str().unwrap();
        seed(&owner, alice, "pending", None, "");
        execute(
            &owner,
            "INSERT INTO listings (directory, name, state, content, token, token_expires_at, \
             created_at, updated_at) VALUES ('directory.example.org', 'alice', 'published', ?, \
             'token', 0, 0, 0)",
            &[text(content)],
        );
        script(&owner, json!({}));
        match owner.approve(&human(), "kn-1", None) {
            Ok(_) => {
                assert!(ok, "{content}");
                let log = owner.host().log.lock().unwrap().clone();
                assert_eq!(log[0], json!(["create_group", "alice", ""]));
            }
            Err(OwnerError::Failed(f)) => {
                assert!(!ok, "{content}");
                assert_eq!(f.kind, Kind::Fails, "{content}");
                assert_eq!(status(&owner), "pending");
            }
            Err(OwnerError::Api(e)) => panic!("{content}: {}", e.code),
        }
    }
}

/// A stored identity that isn't one fails the human's list as a row that
/// can't be read.
#[test]
fn a_stored_identity_that_is_not_one_fails_the_list() {
    let (_dir, owner, _) = fresh();
    seed(&owner, "not an identity", "pending", None, "");
    script(&owner, json!({}));
    let f = owner.approvals(&human()).unwrap_err();
    assert_eq!(f.kind, Kind::Fails);
}

/// A request decided meanwhile (a rejection that won): nothing of the
/// approval is kept, and the core's new group goes again.
#[test]
fn an_approval_decided_meanwhile_is_not_found() {
    let (_dir, owner, setup) = fresh();
    seed(
        &owner,
        setup["ids"]["alice"].as_str().unwrap(),
        "pending",
        None,
        "",
    );
    script(
        &owner,
        json!({"meanwhile": "UPDATE knock_requests SET status = 'rejected' WHERE ? IS NOT NULL"}),
    );
    let Err(OwnerError::Api(e)) = owner.approve(&human(), "kn-1", Some("Plans")) else {
        panic!("not found");
    };
    assert_eq!((e.status, e.code.as_str()), (404, "not_found"));
    let log = owner.host().log.lock().unwrap().clone();
    assert_eq!(log.last().unwrap()[0], "delete_group");
    assert_eq!(status(&owner), "pending", "rolled back");
    assert_eq!(group_rows(&owner), 0);
}

/// A rule's connection still open in the group (its hold, lifetime and
/// revocation would be lost): the approval isn't made, and the core's new
/// group goes again.
#[test]
fn an_open_connection_stops_a_rules_approval() {
    let (_dir, owner, setup) = fresh();
    let alice = setup["ids"]["alice"].as_str().unwrap();
    seed(&owner, alice, "auto", Some("od"), "");
    let open = format!(
        "INSERT INTO auto_connections (group_id, identity, rule, anchor, via, request_id, \
         rule_hash, approved_at) VALUES (?, '{alice}', 'od', 'owner_domain', 'knock', 'kn-0', \
         'h-od', 0)"
    );
    script(&owner, json!({"stands": true, "meanwhile": open}));
    assert!(owner.approve_auto("kn-1").is_err());
    let log = owner.host().log.lock().unwrap().clone();
    assert_eq!(log.last().unwrap()[0], "delete_group");
    assert_eq!(status(&owner), "auto");
    assert_eq!(group_rows(&owner), 0);
}

/// A rule's knock stored without its rule, anchor or hash fails as a row
/// that can't be read; without its rule it would be the restricted tier's.
#[test]
fn a_rules_knock_without_its_rule_fails() {
    for missing in ["rule", "anchor", "rule_hash"] {
        let (_dir, owner, setup) = fresh();
        seed(
            &owner,
            setup["ids"]["alice"].as_str().unwrap(),
            "auto",
            Some("od"),
            missing,
        );
        script(&owner, json!({"stands": true}));
        let f = owner.approve_auto("kn-1").unwrap_err();
        assert_eq!(f.kind, Kind::Fails, "{missing}");
        assert_eq!(status(&owner), "auto", "{missing}");
    }
}

/// A rule's decision carried out at once: nothing left for the timer.
#[test]
fn a_rules_decision_carried_out_soon_needs_no_timer() {
    let (_dir, owner, setup) = fresh();
    seed(
        &owner,
        setup["ids"]["alice"].as_str().unwrap(),
        "auto",
        Some("od"),
        "",
    );
    script(&owner, json!({"stands": true}));
    owner.approve_soon("kn-1");
    assert_eq!(status(&owner), "approving");
    let log = owner.host().log.lock().unwrap().clone();
    let wakes = log.iter().filter(|e| e[0] == "wake").count();
    assert_eq!(wakes, 1, "the approval's own: {log:?}");
}

/// The deadlines are the core's: a knock's lifetime and the clock skew it
/// allows.
#[test]
fn the_deadlines_are_the_cores() {
    use agentconnect_core::knock::{KNOCK_FUTURE_SECS, KNOCK_LIFETIME_SECS};
    assert_eq!(
        owner::GIVE_UP_SECS,
        i64::try_from(KNOCK_LIFETIME_SECS + KNOCK_FUTURE_SECS).unwrap()
    );
    assert_eq!(owner::ADD_MARGIN_SECS, 60);
}

/// A stored group id that isn't one is a row that can't be read: the approval
/// fails and the human is told, but the group is kept, and the core's is never
/// asked to go.
#[test]
fn a_stored_group_id_that_is_not_one_fails_closed() {
    let (_dir, owner, setup) = fresh();
    seed(
        &owner,
        setup["ids"]["alice"].as_str().unwrap(),
        "approving",
        None,
        "",
    );
    execute(
        &owner,
        "UPDATE knock_requests SET group_id = 'not one!'",
        &[],
    );
    execute(
        &owner,
        "INSERT INTO groups (group_id, name, purpose, policy, adapter, status, out_of_sync, \
         epoch, created_at, last_own_commit_at, msgs_since_commit, hidden, tier) \
         VALUES ('not one!', 'alice', '', '{}', 'a2a', 'active', 0, 0, 0, 0, 0, 1, 0)",
        &[],
    );
    script(&owner, json!({}));
    let host = owner.host();
    let r = after_commit::transaction(|| {
        host.store
            .transaction(|tx| Ok(owner::add_failed(host, tx, "kn-1", "lapsed")))
    })
    .unwrap();
    assert!(r.is_ok(), "{r:?}");
    assert_eq!(status(&owner), "failed");
    let log = host.log.lock().unwrap().clone();
    assert!(!log.iter().any(|e| e[0] == "delete_group"), "{log:?}");
    let told = log.iter().filter(|e| e[0] == "notify").count();
    assert_eq!(told, 1, "{log:?}");
    let kept = host.store.transaction(|tx| groups::get(tx, "not one!"));
    assert!(kept.unwrap().is_some(), "the group's row");
}

/// A rule gone since it decided (its re-check scripted to stand): its knock's
/// group is the restricted tier's, never the main agent's.
#[test]
fn a_gone_rules_knock_is_the_restricted_tiers() {
    let (_dir, owner, setup) = fresh();
    seed(
        &owner,
        setup["ids"]["alice"].as_str().unwrap(),
        "auto",
        Some("no-such-rule"),
        "",
    );
    script(&owner, json!({"stands": true}));
    owner.approve_auto("kn-1").unwrap();
    assert_eq!(status(&owner), "approving");
    let tiers = owner
        .host()
        .store
        .transaction(|tx| Ok(rows(tx, "SELECT tier FROM groups WHERE hidden = 1")))
        .unwrap();
    assert_eq!(tiers, json!([[1]]));
}

/// An approval that fails inside a step of the caller's that is rolled back:
/// nothing of it is kept, and neither the core's delete nor the notice goes
/// out.
#[test]
fn an_approval_failed_in_a_step_rolled_back_tells_nothing() {
    let (_dir, owner, setup) = fresh();
    seed(
        &owner,
        setup["ids"]["alice"].as_str().unwrap(),
        "pending",
        None,
        "",
    );
    script(&owner, json!({}));
    owner.approve(&human(), "kn-1", Some("Plans")).unwrap();
    script(&owner, json!({}));
    let host = owner.host();
    after_commit::transaction(|| {
        host.store.transaction(|tx| {
            let step: Result<(), StorageError> = agentconnect_runtime::store::savepoint(tx, |tx| {
                owner::add_failed(host, tx, "kn-1", "relay_refused")?;
                Err(StorageError::Backend("the caller's later write".into()))
            });
            assert!(step.is_err());
            Ok(())
        })
    })
    .unwrap();
    assert_eq!(status(&owner), "approving");
    let log = host.log.lock().unwrap().clone();
    assert!(
        !log.iter()
            .any(|e| e[0] == "delete_group" || e[0] == "notify"),
        "{log:?}"
    );
}
