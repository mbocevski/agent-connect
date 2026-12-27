//! Contract vector `testdata/runtime-knock-add.json`: an approved knock's Add
//! (`knocks::owner`'s `build_add`, `after_add` and `refused_after_add`)
//! answers as the Python `KnockService` does, step by step on the same copy of
//! the data-directory fixture, with the same calls to the runtime around it in
//! the same order. Answers and events compare as text, keys in order.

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
use agentconnect_runtime::inbound::Failure;
use agentconnect_runtime::knocks::owner::{
    BuildError, KnockAudit, KnockOwnerHost, Knocked, OwnerError, OwnerKnocks, OwnerLimits,
};
use agentconnect_runtime::owner_domains::Rule;
use agentconnect_runtime::platform::{
    FailpointError, KeyStore, MemoryKeyStore, SqlCipherStorage, SqlValue, StorageError, Tx,
};
use agentconnect_runtime::pyjson::{self, Json};
use agentconnect_runtime::send::Stop;
use agentconnect_runtime::store::Store;
use agentconnect_runtime::store::{doors, knocks, outbox, trust};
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
    let text = std::fs::read(testdata("runtime-knock-add.json")).unwrap();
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
    /// The approval world's instance (`APPROVE_INSTANCE` in the generator),
    /// which the Add's world inherits.
    fn instance_id_hex(&self) -> String {
        "00000000000000aa".into()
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
        tx: &dyn Tx,
        group_id: &str,
        identity: &str,
    ) -> Result<Option<(Option<i64>, Option<i64>)>, StorageError> {
        // The stored connection, as the Python reads it; its end scripted.
        let Some(row) = trust::autos(tx, group_id)?.remove(identity) else {
            return Ok(None);
        };
        self.log(json!(["ends_at", group_id, identity]));
        Ok(Some((row.ended_at, self.step("ends_at").as_i64())))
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
    fn add_knock(
        &self,
        group_id: &[u8],
        secret: &[u8],
    ) -> Result<agentconnect_runtime::commit::Built, CoreError> {
        self.log(json!(["add_knock", b64(group_id), secret.len()]));
        if let Some(kind) = self.step("core").as_str() {
            return Err(core_error(kind));
        }
        let built = self.step("built");
        let bytes = |k: &str| {
            agentconnect_core::encoding::b64_decode(built[k].as_str().unwrap(), "built").unwrap()
        };
        Ok(agentconnect_runtime::commit::Built {
            epoch: built["epoch"].as_u64().unwrap(),
            msg_id: built["msg_id"].as_str().unwrap().into(),
            routing: Json::from(&built["routing"]),
            commit: bytes("commit"),
            welcome: built.get("welcome").map(|_| bytes("welcome")),
        })
    }
    fn mailbox(&self) -> String {
        self.config["mailbox"].as_str().unwrap().to_owned()
    }
    fn request<'a>(
        &'a self,
        frame: Json,
        msg_id: &'a str,
    ) -> agentconnect_runtime::send::BoxFuture<
        'a,
        Result<Result<(), agentconnect_runtime::commit::Refusal>, agentconnect_runtime::send::Stop>,
    > {
        self.log(json!(["request", Value::from(&frame), msg_id]));
        let refused =
            self.step("refuse")
                .as_str()
                .map(|code| agentconnect_runtime::commit::Refusal {
                    code: code.into(),
                    current_epoch: None,
                });
        Box::pin(async move { Ok(refused.map_or(Ok(()), Err)) })
    }
    fn reveal_to_agent(&self, _: &mut dyn Tx, group_id: &str) -> Result<Vec<Event>, StorageError> {
        self.log(json!(["reveal", group_id]));
        Ok(Vec::new())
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
        "knock_requests": rows(
            tx,
            "SELECT request_id, knock_id, door_id, directory, name, identity, mailbox_id, kp_ref, \
             display_name, note, ts, lapses_at, received_at, status, group_id, purpose, decided_at, \
             rule, anchor, rule_hash, owner_domain, owner_check, intro_id, knock IS NOT NULL \
             FROM knock_requests ORDER BY request_id",
        ),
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
        config: setup["config"].clone(),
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

/// The core's refusal of a knock, by its kind.
fn core_error(kind: &str) -> CoreError {
    let e = match kind {
        "key_package_reused" => CoreError::KeyPackageReused,
        other => panic!("no scripted error of kind {other}"),
    };
    assert_eq!(e.kind().as_str(), kind);
    e
}

/// An answer, or an error as the Python records it.
type Answer = Result<Json, Value>;

fn owner_error(e: OwnerError) -> Value {
    match e {
        OwnerError::Api(e) => json!({"code": e.code, "message": e.message}),
        OwnerError::Failed(f) => json!({"raised": f.reason}),
    }
}

fn built_json(b: &agentconnect_runtime::commit::Built) -> Json {
    let mut fields = vec![
        ("epoch".to_owned(), Json::Number(b.epoch.into())),
        ("msg_id".to_owned(), Json::String(b.msg_id.clone())),
        ("routing".to_owned(), b.routing.clone()),
        ("commit".to_owned(), Json::String(b64(&b.commit))),
    ];
    if let Some(w) = &b.welcome {
        fields.push(("welcome".to_owned(), Json::String(b64(w))));
    }
    Json::Object(fields)
}

fn stopped(s: Stop) -> Value {
    match s {
        Stop::RateLimited => json!({"stop": "RateLimitedError"}),
        Stop::Transient => json!({"stop": "TransientError"}),
        Stop::ProposalPending => json!({"stop": "ProposalPendingError"}),
        Stop::NotConnected => json!({"stop": "NotConnectedError"}),
        Stop::LeftMeanwhile => json!({"stop": "LeftMeanwhileError"}),
        Stop::Behind => json!({"stop": "behind"}),
        Stop::Error(reason) => json!({"raised": reason}),
    }
}

async fn run(owner: &OwnerKnocks<Host>, step: &Value) -> Answer {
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
        "approve" => owner
            .approve(&human(), id, step["purpose"].as_str())
            .map_err(owner_error),
        "approve_auto" => owner
            .approve_auto(id)
            .map(|()| Json::Null)
            .map_err(|f| json!({"raised": f.reason})),
        "build_add" => {
            let gid = agentconnect_core::encoding::b64_decode(
                step["group_id"].as_str().unwrap(),
                "group_id",
            )
            .unwrap();
            let intent = Json::Object(vec![("request_id".into(), Json::String(id.into()))]);
            match owner.build_add(&gid, &intent) {
                Ok(b) => Ok(built_json(&b)),
                Err(BuildError::Gone(message)) => Err(json!({"code": "gone", "message": message})),
                Err(BuildError::Core(e)) => Err(json!({"core": e.kind().as_str()})),
                Err(BuildError::Failed(f)) => Err(json!({"raised": f.reason})),
            }
        }
        "refused_after_add" => {
            let row = host
                .store
                .transaction(|tx| knocks::get(tx, id))
                .unwrap()
                .unwrap();
            let refused = owner.refused_after_add(&row).unwrap();
            Ok(refused.map_or(Json::Null, Json::String))
        }
        "after_add" => {
            let seq = step["seq"].as_i64().unwrap();
            let gid = step["group_id"].as_str().unwrap();
            let (row, group) = host
                .store
                .transaction(|tx| {
                    Ok((
                        outbox::get(tx, seq)?.unwrap(),
                        agentconnect_runtime::store::groups::get(tx, gid)?,
                    ))
                })
                .unwrap();
            // A group gone since (a failed approval deleted it): the Python
            // passes no row, and nothing reads it once the knock isn't approving.
            let group = group.unwrap_or_else(|| gone_group(gid));
            let intent = row.payload.get("intent").cloned().unwrap();
            owner
                .after_add(seq, &group, &intent, &row.payload)
                .await
                .map(|()| Json::Null)
                .map_err(stopped)
        }
        other => panic!("unknown step {other}"),
    }
}

#[tokio::test]
async fn an_approved_knocks_add_is_the_pythons() {
    let (v, text) = vectors();
    let (_dir, store) = open();
    setup(&store, &v["setup"]);
    let mut setup_v = v["setup"].clone();
    setup_v["config"]["mailbox"] = setup_v["mailbox"].clone();
    let owner = OwnerKnocks::new(host(store, &setup_v)).unwrap();
    let steps = field(&text, "steps");
    for (i, step) in v["steps"].as_array().unwrap().iter().enumerate() {
        let want_step = item(steps, i);
        let host = owner.host();
        if let Some(at) = step["at"].as_i64() {
            host.now.store(at, Ordering::Relaxed);
        }
        *host.step.lock().unwrap() = step.clone();
        host.log.lock().unwrap().clear();
        let seq = host.store.transaction(|tx| Ok(last_seq(tx))).unwrap();
        match (run(&owner, step).await, step.get("error")) {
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
        let got = host.store.transaction(|tx| Ok(tables(tx))).unwrap();
        assert_eq!(got, step["tables"], "step {i}: the tables");
    }
}

/// A stand-in row for a group that is gone.
fn gone_group(group_id: &str) -> agentconnect_runtime::store::GroupRow {
    agentconnect_runtime::store::GroupRow {
        group_id: group_id.into(),
        name: String::new(),
        purpose: String::new(),
        policy: Value::Null,
        adapter: String::new(),
        status: "gone".into(),
        out_of_sync: false,
        out_of_sync_reason: None,
        epoch: 0,
        created_at: 0,
        last_own_commit_at: 0,
        msgs_since_commit: 0,
        hidden: true,
        origin: None,
        adapters: None,
        tier: false,
    }
}
