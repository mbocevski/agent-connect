//! Contract vector `testdata/runtime-knock-owner.json`: the door owner's side
//! of knocking (`knocks::owner`) receives, drops, holds and decides knocks as
//! the Python `KnockService` does, step by step on the same copy of the
//! data-directory fixture, with the same calls to the runtime around it in the
//! same order.

use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicI64, Ordering};

use agentconnect_core::Error as CoreError;
use agentconnect_core::encoding::b64;
use agentconnect_core::ledger::{MemoryLedger, ReplayLedger};
use agentconnect_core::rng::Rng;
use agentconnect_runtime::data_dir::{DB_KEY, DataDir};
use agentconnect_runtime::emit::{self, Causes, Event, Recording};
use agentconnect_runtime::evaluation::{Approval, Decision};
use agentconnect_runtime::inbound::Failure;
use agentconnect_runtime::knocks::owner::{
    KnockAudit, KnockOwnerHost, Knocked, OwnerError, OwnerKnocks, OwnerLimits,
};
use agentconnect_runtime::owner_domains::Rule;
use agentconnect_runtime::platform::{
    FailpointError, KeyStore, MemoryKeyStore, SqlCipherStorage, SqlValue, StorageError, Tx,
};
use agentconnect_runtime::pyjson::{self, Json};
use agentconnect_runtime::store::Store;
use agentconnect_runtime::store::knocks::{self, KnockRequestRow};
use agentconnect_runtime::store::{doors, owner_domains, trust};
use agentconnect_runtime::tokens::{Human, HumanDigest};
use agentconnect_runtime::trust::{Introduced, Request};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

fn testdata(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../testdata")
        .join(name)
}

fn vectors() -> Value {
    let text = std::fs::read_to_string(testdata("runtime-knock-owner.json")).unwrap();
    serde_json::from_str(&text).unwrap()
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

fn n(v: &Value) -> u64 {
    v.as_u64().unwrap()
}

/// A knock that passed the core's checks, as the case gives it: its ids
/// made as the Python generator makes them, and remembered as the core does
/// (`seen`, then `insert`).
struct Verified {
    f: Value,
    knock_id: [u8; 16],
    kp_ref: Vec<u8>,
}

impl Verified {
    fn new(f: &Value) -> Self {
        let i = n(&f["n"]);
        let mut knock_id = [u8::try_from(i % 256).unwrap(); 16];
        knock_id[15] = u8::try_from(i / 256).unwrap();
        let kp = u8::try_from(100 + n(&f["kp"]) % 100).unwrap();
        Self {
            f: f.clone(),
            knock_id,
            kp_ref: vec![kp; 32],
        }
    }
}

impl Knocked for Verified {
    fn identity(&self) -> &str {
        self.f["identity"].as_str().unwrap()
    }
    fn knock_id(&self) -> &[u8; 16] {
        &self.knock_id
    }
    fn key_package_ref(&self) -> &[u8] {
        &self.kp_ref
    }
    fn forget_after(&self) -> u64 {
        n(&self.f["forget_after"])
    }
    fn remember_in(&self, ledger: &mut MemoryLedger) -> Result<(), CoreError> {
        if ledger.seen(&self.knock_id, &self.kp_ref)? {
            return Err(CoreError::Replayed);
        }
        ledger.insert(
            self.knock_id.to_vec(),
            self.kp_ref.clone(),
            self.forget_after(),
        )
    }
    fn mailbox_id(&self) -> &str {
        self.f["mailbox_id"].as_str().unwrap()
    }
    fn display_name(&self) -> &str {
        self.f["display_name"].as_str().unwrap()
    }
    fn note(&self) -> Option<&str> {
        self.f["note"].as_str()
    }
    fn ts(&self) -> u64 {
        n(&self.f["ts"])
    }
    fn lapses_at(&self) -> u64 {
        n(&self.f["lapses_at"])
    }
    fn owner_domain(&self) -> Option<&str> {
        self.f["owner_domain"].as_str()
    }
    fn fingerprint(&self) -> String {
        self.f["fingerprint"].as_str().unwrap().to_owned()
    }
    fn to_secret_bytes(&self) -> Zeroizing<Vec<u8>> {
        Zeroizing::new(vec![u8::try_from(n(&self.f["n"]) % 256).unwrap(); 40])
    }
}

/// The error the core raises of a kind.
fn core_error(kind: &str) -> CoreError {
    let e = match kind {
        "malformed" => CoreError::Malformed("scripted"),
        "key_package_reused" => CoreError::KeyPackageReused,
        "credential_mismatch" => CoreError::CredentialMismatch("scripted"),
        "transient" => CoreError::Storage("scripted".into()),
        "other" => CoreError::NotMember,
        other => panic!("no scripted error of kind {other}"),
    };
    assert_eq!(e.kind().as_str(), kind);
    e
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

/// The runtime around the owner's side: the step's script, and every call
/// logged as the Python generator logs it.
struct Host {
    store: Store<SqlCipherStorage>,
    now: AtomicI64,
    me: String,
    limits: OwnerLimits,
    step: Mutex<Value>,
    log: Mutex<Vec<Value>>,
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
}

fn request_json(r: &Request) -> Value {
    json!({
        "via": r.via, "identity": r.identity, "directory": r.directory, "name": r.name,
        "invite_id": r.invite_id, "group_id": r.group_id, "pinned_only": r.pinned_only,
        "owner_domain": r.owner_domain, "owner_check": r.owner_check,
        "or_introduced": r.or_introduced,
        "introductions": r.introductions.iter().map(intro_json).collect::<Vec<_>>(),
    })
}

fn intro_json(i: &Introduced) -> Value {
    json!({
        "intro_id": i.intro_id, "introducer": i.introducer, "origin": i.origin,
        "verified": i.verified, "eligible": i.eligible,
    })
}

fn intros(v: &Value) -> Vec<Introduced> {
    v.as_array().map_or(Vec::new(), |list| {
        list.iter()
            .map(|i| Introduced {
                intro_id: i["intro_id"].as_str().unwrap().into(),
                introducer: i["introducer"].as_str().unwrap().into(),
                origin: i["origin"].as_str().unwrap().into(),
                verified: i["verified"].as_bool().unwrap(),
                eligible: i["eligible"].as_bool().unwrap(),
            })
            .collect()
    })
}

fn capped(v: &Value) -> Vec<(String, &'static str)> {
    v.as_array().map_or(Vec::new(), |list| {
        list.iter()
            .map(|c| {
                let cap: &'static str = match c[1].as_str().unwrap() {
                    "per_day" => "per_day",
                    other => panic!("no cap {other}"),
                };
                (c[0].as_str().unwrap().to_owned(), cap)
            })
            .collect()
    })
}

impl KnockOwnerHost for Host {
    type Storage = SqlCipherStorage;
    type Opened = ();
    type Verified = Verified;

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
        unreachable!("no approval fails here")
    }
    fn limits(&self) -> OwnerLimits {
        self.limits
    }
    fn has_door(&self, _: &str) -> bool {
        self.step("door").as_bool().unwrap_or(true)
    }
    fn open_knock(&self, door_id: &str, sealed: &[u8], now: i64) -> Option<Result<(), CoreError>> {
        if self.step("vanished") == true {
            return None;
        }
        self.log(json!(["open_knock", door_id, sealed.len(), now]));
        Some(match self.step("opened").as_str() {
            None | Some("ok") => Ok(()),
            Some(kind) => Err(core_error(kind)),
        })
    }
    fn verify_knock(&self, (): ()) -> Result<Verified, CoreError> {
        match self.step("verify").as_str() {
            None | Some("ok") => Ok(Verified::new(&self.step("knock"))),
            Some(kind) => Err(core_error(kind)),
        }
    }
    fn audit_knock(&self, _: &mut dyn Tx, a: &KnockAudit<'_>) -> Result<(), StorageError> {
        self.log(json!([
            "audit", a.sender, a.msg_id, a.size, a.decision, a.reason
        ]));
        Ok(())
    }
    fn failpoint(&self, name: &str) -> Result<(), FailpointError> {
        if self.step("fail_in_tx") == true {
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
            let kinds: Vec<&str> = events.iter().map(|e| e.kind.as_str()).collect();
            self.log(json!(["notify", kinds]));
        }
    }
    async fn ack(&self, msg_id: &str) {
        self.log(json!(["ack", msg_id]));
    }
    fn wake(&self) {
        self.log(json!(["wake"]));
    }
    async fn tell_capped(&self, capped: &[(String, &'static str)]) {
        let list: Vec<Value> = capped.iter().map(|(r, c)| json!([r, c])).collect();
        self.log(json!(["tell_capped", list]));
    }
    fn approve_soon(&self, request_id: &str) {
        self.log(json!(["approve_soon", request_id]));
    }
    fn rules_active(&self) -> bool {
        self.step("active").as_bool().unwrap_or(true)
    }
    fn owner_domain_rules(&self, tx: &dyn Tx) -> Result<Vec<Rule>, StorageError> {
        Ok(trust::rules(tx)?
            .into_iter()
            .map(|r| {
                let fields = Value::from(&r.fields);
                let domains = fields["domains"].as_array().map_or(Vec::new(), |d| {
                    d.iter().map(|x| x.as_str().unwrap().to_owned()).collect()
                });
                Rule {
                    name: r.name,
                    kind: r.kind,
                    enabled: r.enabled,
                    domains,
                }
            })
            .collect())
    }
    fn decide(
        &self,
        _: &mut dyn Tx,
        request: &Request,
        now: i64,
    ) -> Result<Decision, StorageError> {
        self.log(json!(["decide", request_json(request), now]));
        let d = self.step("decision");
        let approval = d["approval"].as_object().map(|a| Approval {
            rule: a["rule"].as_str().unwrap().into(),
            anchor: a["anchor"].as_str().unwrap().into(),
            hash: a["hash"].as_str().unwrap().into(),
        });
        Ok(Decision {
            approval,
            drop: d["drop"] == true,
            capped: capped(&d["capped"]),
            pending: d["pending"] == true,
        })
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
    fn add_rule_use(&self, _: &mut dyn Tx, rule: &str, now: i64) -> Result<(), StorageError> {
        self.log(json!(["add_rule_use", rule, now]));
        Ok(())
    }
    fn add_open_identity(
        &self,
        _: &mut dyn Tx,
        rule: &str,
        identity: &str,
        now: i64,
    ) -> Result<(), StorageError> {
        self.log(json!(["add_open_identity", rule, identity, now]));
        Ok(())
    }
    fn introductions(
        &self,
        _: &dyn Tx,
        identity: &str,
        now: i64,
        since: i64,
    ) -> Result<Vec<Introduced>, StorageError> {
        self.log(json!(["candidates", identity, now, since]));
        Ok(intros(&self.step("introductions")))
    }
    fn pick_introduction(
        &self,
        _: &dyn Tx,
        rule: &str,
        introductions: &[Introduced],
    ) -> Result<Option<Introduced>, StorageError> {
        let ids: Vec<&str> = introductions.iter().map(|i| i.intro_id.as_str()).collect();
        self.log(json!(["pick", rule, ids]));
        let picked = self.step("pick");
        Ok(introductions
            .iter()
            .find(|i| picked.as_str() == Some(i.intro_id.as_str()))
            .cloned())
    }
    fn use_introduction(
        &self,
        _: &mut dyn Tx,
        intro: &Introduced,
        request_id: &str,
    ) -> Result<String, StorageError> {
        self.log(json!(["use", intro.intro_id, request_id]));
        Ok(intro.intro_id.clone())
    }
    fn introductions_used_by(
        &self,
        _: &dyn Tx,
        intro_id: Option<&str>,
    ) -> Result<Vec<Introduced>, StorageError> {
        self.log(json!(["used_by", intro_id]));
        Ok(intros(&self.step("used_by")))
    }
    fn auto_connection_end(
        &self,
        _: &dyn Tx,
        group_id: &str,
        identity: &str,
    ) -> Result<Option<(Option<i64>, Option<i64>)>, StorageError> {
        let connection = self.step("connection");
        if connection.is_null() {
            return Ok(None);
        }
        self.log(json!(["ends_at", group_id, identity]));
        Ok(Some((
            connection["ended_at"].as_i64(),
            self.step("ends_at").as_i64(),
        )))
    }
    // Approving a knock: runtime/tests/knock_approve_vectors.rs.
    fn create_group(&self, _: &str, _: &str) -> Result<Vec<u8>, CoreError> {
        unreachable!("no knock is approved here")
    }
    fn delete_group(&self, _: &[u8]) {
        unreachable!("no knock is approved here")
    }
    fn delete_group_soon(&self, _: &mut dyn Tx, _: &[u8]) -> Result<(), StorageError> {
        unreachable!("no knock is approved here")
    }
    fn refresh(&self, _: &mut dyn Tx, _: &str) -> Result<(), StorageError> {
        unreachable!("no knock is approved here")
    }
    fn default_adapter(&self) -> String {
        unreachable!("no knock is approved here")
    }
    fn display_name(&self) -> String {
        unreachable!("no knock is approved here")
    }
    fn new_msg_id(&self) -> String {
        unreachable!("no knock is approved here")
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
        unreachable!("no knock is approved here")
    }
    fn wake_invites(&self) {
        unreachable!("no knock is approved here")
    }
    fn rule_approved(&self, _: &mut dyn Tx, _: &str, _: &str) -> Result<Vec<Event>, StorageError> {
        unreachable!("no knock is approved here")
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
        "knock_requests": rows(tx, "SELECT * FROM knock_requests ORDER BY request_id"),
        "inbox": rows(
            tx,
            "SELECT sender, msg_id, group_id, state, received_at FROM inbox \
             WHERE sender LIKE 'knock:%' OR msg_id LIKE 'm-%' ORDER BY sender, msg_id",
        ),
        "knock_ledger": rows(tx, "SELECT * FROM knock_ledger ORDER BY knock_id"),
    })
}

fn events_after(tx: &dyn Tx, seq: i64) -> Vec<(String, String, Value)> {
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
        let data: Value = serde_json::from_str(&text(2)).unwrap();
        (text(0), text(1), data)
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

fn row_of(v: &Map<String, Value>) -> KnockRequestRow {
    let text = |k: &str| v.get(k).and_then(Value::as_str).map(str::to_owned);
    let int = |k: &str| v.get(k).and_then(Value::as_i64);
    KnockRequestRow {
        request_id: text("request_id").unwrap(),
        knock_id: text("knock_id").unwrap(),
        door_id: text("door_id").unwrap(),
        directory: text("directory").unwrap(),
        name: text("name").unwrap(),
        identity: text("identity").unwrap(),
        mailbox_id: text("mailbox_id").unwrap(),
        kp_ref: text("kp_ref").unwrap(),
        ts: int("ts").unwrap(),
        lapses_at: int("lapses_at").unwrap(),
        received_at: int("received_at").unwrap(),
        status: text("status").unwrap(),
        group_id: text("group_id"),
        ..KnockRequestRow::default()
    }
}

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

fn limits(v: &Value) -> OwnerLimits {
    let at = |k: &str| usize::try_from(v[k].as_u64().unwrap()).unwrap();
    OwnerLimits {
        failures_per_hour: at("failures"),
        opened_per_minute: at("opened"),
        max_pending: v["max_pending"].as_u64().unwrap(),
        ledger_capacity: at("ledger"),
    }
}

fn host(store: Store<SqlCipherStorage>, setup: &Value) -> Host {
    Host {
        store,
        now: AtomicI64::new(setup["now"].as_i64().unwrap()),
        me: setup["ids"]["me"].as_str().unwrap().to_owned(),
        limits: limits(&setup["limits"]),
        step: Mutex::new(Value::Null),
        log: Mutex::new(Vec::new()),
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

/// What the step answered, as the Python records it.
async fn run(owner: &OwnerKnocks<Host>, step: &Value) -> (Value, Option<Value>) {
    let store = owner.host().store();
    let get = |id: &str| {
        store
            .transaction(|tx| knocks::get(tx, id))
            .unwrap()
            .unwrap()
    };
    let id = step["request_id"].as_str().unwrap_or_default();
    let failed = |f: Failure| {
        if f.reason == "AgentConnectError" {
            json!({"transient": f.reason})
        } else {
            json!({"raised": f.reason})
        }
    };
    match step["op"].as_str().unwrap() {
        "knock" => match owner.on_knock(&step["env"]).await {
            Ok(()) => (Value::Null, None),
            Err(f) => (Value::Null, Some(failed(f))),
        },
        "fetch" => {
            store
                .transaction(|tx| {
                    owner_domains::put_fetch(
                        tx,
                        step["domain"].as_str().unwrap(),
                        step["fetched_at"].as_i64().unwrap(),
                        None,
                        step["failure"].as_str(),
                    )
                })
                .unwrap();
            (Value::Null, None)
        }
        "seed" => {
            let row = row_of(step["row"].as_object().unwrap());
            store
                .transaction(|tx| knocks::add(tx, &row, &[9; 40]))
                .unwrap();
            (Value::Null, None)
        }
        "reject" => match owner.reject(&human(), id) {
            Ok(v) => (v, None),
            Err(OwnerError::Api(e)) => (
                Value::Null,
                Some(json!({"code": e.code, "message": e.message})),
            ),
            Err(OwnerError::Failed(f)) => panic!("{f:?}"),
        },
        "decide" => {
            let status = step["status"].as_str().unwrap();
            owner
                .decide_for_tests(&get(id), status, step["kind"].as_str().unwrap())
                .unwrap();
            (Value::Null, None)
        }
        "to_human" => {
            owner.to_human_for_tests(&get(id)).unwrap();
            (Value::Null, None)
        }
        "request_of" => {
            let row = get(id);
            let r = store.transaction(|tx| owner.request_of(tx, &row)).unwrap();
            (request_json(&r), None)
        }
        "rule_stands" => {
            let row = get(id);
            let r = store.transaction(|tx| owner.rule_stands(tx, &row)).unwrap();
            (json!(r), None)
        }
        "expired" => {
            let row = get(id);
            let r = store.transaction(|tx| owner.expired(tx, &row)).unwrap();
            (json!(r), None)
        }
        other => panic!("unknown step {other}"),
    }
}

#[tokio::test]
async fn the_owner_receives_and_decides_knocks_as_the_python_does() {
    let v = vectors();
    let (_dir, store) = open();
    setup(&store, &v["setup"]);
    let owner = OwnerKnocks::new(host(store, &v["setup"])).unwrap();
    for (i, step) in v["steps"].as_array().unwrap().iter().enumerate() {
        let host = owner.host();
        if let Some(at) = step["at"].as_i64() {
            host.now.store(at, Ordering::Relaxed);
        }
        *host.step.lock().unwrap() = step.clone();
        host.log.lock().unwrap().clear();
        let seq = host.store.transaction(|tx| Ok(last_seq(tx))).unwrap();
        let (result, error) = run(&owner, step).await;
        match (&error, step.get("error")) {
            (None, None) => assert_eq!(result, step["result"], "step {i}: {step}"),
            (Some(got), Some(want)) if want.get("raised").is_some() => {
                assert!(got.get("raised").is_some(), "step {i}: {got}");
            }
            (Some(got), Some(want)) => assert_eq!(got, want, "step {i}"),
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
        let emitted: Vec<&Value> = step["log"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|e| e[0] == "emit")
            .collect();
        let events = host
            .store
            .transaction(|tx| Ok(events_after(tx, seq)))
            .unwrap();
        if step.get("error").is_some() {
            assert!(events.is_empty(), "step {i}: rolled back");
        } else {
            assert_eq!(events.len(), emitted.len(), "step {i}: the events");
            for ((event_id, kind, data), want) in events.iter().zip(&emitted) {
                assert_eq!(kind, &want[1], "step {i}");
                assert_eq!(data, &want[3], "step {i}");
                let id = emit::event_id(
                    None,
                    kind,
                    want[2].as_str(),
                    &Json::from(&want[3]),
                    &mut Causes::default(),
                    &host.rng,
                )
                .unwrap();
                assert_eq!(event_id, &id, "step {i}: the event's id is its cause's");
            }
        }
        assert_eq!(
            owner.dropped(),
            step["dropped"].as_u64().unwrap(),
            "step {i}"
        );
        let got = host.store.transaction(|tx| Ok(tables(tx))).unwrap();
        assert_eq!(got, step["tables"], "step {i}: the tables");
    }
}

// -- what the vectors can't reach ------------------------------------------------

/// The owner over the vectors' setup, with no step scripted yet.
fn owner_of(store: Store<SqlCipherStorage>) -> OwnerKnocks<Host> {
    let v = vectors();
    setup(&store, &v["setup"]);
    OwnerKnocks::new(host(store, &v["setup"])).unwrap()
}

/// The vectors' first knock held for the human, on `door_id`.
fn held_knock(door_id: &str) -> Value {
    let v = vectors();
    let mut step = v["steps"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["op"] == "knock" && s["env"]["msg_id"] == "m-20")
        .unwrap()
        .clone();
    step["env"]["door_id"] = json!(door_id);
    step
}

fn script(owner: &OwnerKnocks<Host>, step: &Value) {
    *owner.host().step.lock().unwrap() = step.clone();
    owner.host().log.lock().unwrap().clear();
}

fn statuses(owner: &OwnerKnocks<Host>) -> Value {
    owner
        .host()
        .store
        .transaction(|tx| {
            Ok(rows(
                tx,
                "SELECT request_id, status FROM knock_requests ORDER BY request_id",
            ))
        })
        .unwrap()
}

fn exec(owner: &OwnerKnocks<Host>, sql: &str) {
    owner
        .host()
        .store
        .transaction(|tx| tx.execute(sql, &[]).map(drop))
        .unwrap();
}

fn door_a() -> String {
    vectors()["setup"]["doors"]["a"][0]
        .as_str()
        .unwrap()
        .to_owned()
}

/// A request row as a rule left it, for the decisions.
fn seed(owner: &OwnerKnocks<Host>, request_id: &str, identity: &str, status: &str) {
    let row = KnockRequestRow {
        request_id: request_id.into(),
        knock_id: format!("k-{request_id}"),
        door_id: door_a(),
        directory: "directory.example.org".into(),
        name: "alice".into(),
        identity: identity.into(),
        mailbox_id: "mb-x".into(),
        kp_ref: format!("kp-{request_id}"),
        ts: 1,
        lapses_at: i64::MAX,
        received_at: 1,
        status: status.into(),
        ..KnockRequestRow::default()
    };
    owner
        .host()
        .store
        .transaction(|tx| knocks::add(tx, &row, &[9; 40]))
        .unwrap();
}

/// A knock the core opened and verified reads, through [`Knocked`], as the
/// core has it, and is remembered in the ledger once.
#[test]
fn a_verified_knock_reads_as_the_core_has_it() {
    use std::sync::Arc;

    use agentconnect_core::clock::{Clock, FakeClock};
    use agentconnect_core::knock::{Door, VerifiedKnock};
    use agentconnect_core::{Client, Identity, MemoryStore};

    let clock = Arc::new(FakeClock::default());
    let client = |label: &str| {
        let rng = Rng::for_test(label);
        let id = Identity::generate(&rng).unwrap();
        let instance = id.create_instance(&rng, &*clock).unwrap();
        Client::new(MemoryStore::new(), rng, instance, clock.clone()).unwrap()
    };
    let (owner, knocker) = (client("owner-knock-owner"), client("owner-knock-knocker"));
    let now = clock.unix_millis() / 1000;
    let door = Door::generate(&Rng::for_test("owner-knock-door"), now + 86_400).unwrap();
    let (sealed, sent) = knocker
        .create_knock(door.id(), door.public_key(), "bob's agent", Some("hello"))
        .unwrap();
    let opened = door.open_knock(door.id(), &sealed, now).unwrap();
    let v: VerifiedKnock = owner.verify_knock(opened).unwrap();
    let k: &dyn Knocked = &v;
    assert_eq!(k.identity(), v.identity());
    assert_eq!(k.knock_id(), &sent.knock_id);
    assert_eq!(k.key_package_ref(), v.key_package_ref());
    assert_eq!(k.forget_after(), v.forget_after());
    assert_eq!(k.mailbox_id(), sent.mailbox_id);
    assert_eq!(k.display_name(), "bob's agent");
    assert_eq!(k.note(), Some("hello"));
    assert_eq!(k.ts(), sent.ts);
    assert_eq!(k.lapses_at(), sent.lapses_at());
    assert_eq!(k.owner_domain(), None);
    assert_eq!(k.fingerprint(), v.fingerprint());
    assert_eq!(*k.to_secret_bytes(), *v.to_secret_bytes());
    let mut ledger = MemoryLedger::with_capacity(4);
    k.remember_in(&mut ledger).unwrap();
    assert!(k.remember_in(&mut ledger).is_err(), "a replay");
}

/// A ledger the runtime can't read stops it from starting: a row the core
/// refuses, or no table.
#[test]
fn an_unreadable_ledger_stops_the_start() {
    let (_dir, store) = open();
    store
        .transaction(|tx| {
            tx.execute(
                "INSERT INTO knock_ledger (knock_id, kp_ref, forget_after) VALUES (?, ?, ?)",
                &[
                    SqlValue::Text(b64(&[1; 8])),
                    SqlValue::Text(b64(&[2; 32])),
                    SqlValue::Integer(i64::MAX),
                ],
            )
            .map(drop)
        })
        .unwrap();
    let setup = &vectors()["setup"];
    assert!(OwnerKnocks::new(host(store, setup)).is_err());
    let (_dir, store) = open();
    store
        .transaction(|tx| tx.execute("DROP TABLE knock_ledger", &[]).map(drop))
        .unwrap();
    assert!(OwnerKnocks::new(host(store, setup)).is_err());
}

/// A door withdrawn between the lookup and the opening is a door this
/// runtime doesn't keep; one whose row is gone too.
#[tokio::test]
async fn a_door_gone_meanwhile_is_unknown() {
    let (_dir, store) = open();
    let owner = owner_of(store);
    let mut step = held_knock(&door_a());
    step["vanished"] = json!(true);
    script(&owner, &step);
    owner.on_knock(&step["env"]).await.unwrap();
    let log = owner.host().log.lock().unwrap().clone();
    assert_eq!(log[0][5], "knock_check:unknown_door");
    assert_eq!(
        log[0][1],
        format!("mailbox:{}", step["env"]["sender"].as_str().unwrap())
    );
    let missing = b64(&[9; 16]);
    let step = held_knock(&missing);
    script(&owner, &step);
    owner.on_knock(&step["env"]).await.unwrap();
    let log = owner.host().log.lock().unwrap().clone();
    let audit = log.iter().find(|e| e[0] == "audit").unwrap();
    assert_eq!(audit[5], "knock_check:unknown_door");
    assert_eq!(owner.dropped(), 2);
    assert_eq!(statuses(&owner), json!([]));
}

/// A store failure in the knock's transaction stores nothing, isn't acked,
/// and is retried; the ledger is loaded again (here it can't be, and the
/// owner carries on with what it had).
#[tokio::test]
async fn a_store_failure_rolls_the_knock_back() {
    let (_dir, store) = open();
    let owner = owner_of(store);
    exec(&owner, "DROP TABLE knock_ledger");
    let step = held_knock(&door_a());
    script(&owner, &step);
    assert!(owner.on_knock(&step["env"]).await.is_err());
    assert!(
        !owner
            .host()
            .log
            .lock()
            .unwrap()
            .iter()
            .any(|e| e[0] == "ack")
    );
    assert_eq!(statuses(&owner), json!([]));
}

/// An event that can't be recorded rolls its decision back.
#[test]
fn a_failed_event_rolls_the_decision_back() {
    let (_dir, store) = open();
    let owner = owner_of(store);
    let me = owner.host().me.clone();
    seed(&owner, "kn-held", &me, "pending");
    exec(&owner, "DROP TABLE events");
    script(&owner, &json!({}));
    assert!(matches!(
        owner.reject(&human(), "kn-held"),
        Err(OwnerError::Failed(_))
    ));
    assert_eq!(statuses(&owner), json!([["kn-held", "pending"]]));
}

/// A stored identity that isn't one can't be shown to the human: the
/// knock stays the rule's, and the row is unreadable, so what reads it
/// fails alone (`CorruptRow`), never retried.
#[test]
fn a_stored_identity_that_is_not_one_stays_the_rules() {
    let (_dir, store) = open();
    let owner = owner_of(store);
    seed(&owner, "kn-odd", "not-an-identity", "auto");
    script(&owner, &json!({}));
    let row = owner
        .host()
        .store
        .transaction(|tx| knocks::get(tx, "kn-odd"))
        .unwrap()
        .unwrap();
    let failed = owner.to_human_for_tests(&row).unwrap_err();
    assert_eq!(
        (failed.kind, failed.reason.as_str()),
        (agentconnect_runtime::inbound::Kind::Fails, "CorruptRow")
    );
    assert_eq!(statuses(&owner), json!([["kn-odd", "auto"]]));
}

/// Only the human rejects a knock: the local API admits the proof with the
/// human's token alone, and `reject` takes it.
#[test]
fn only_the_humans_proof_rejects_a_knock() {
    let (_dir, store) = open();
    let owner = owner_of(store);
    let me = owner.host().me.clone();
    seed(&owner, "kn-held", &me, "pending");
    let digest = HumanDigest::for_tests("the human's token");
    assert!(digest.admit("an agent's token").is_none());
    let human = digest.admit("the human's token").unwrap();
    script(&owner, &json!({}));
    assert_eq!(
        owner.reject(&human, "kn-held").unwrap(),
        json!({"status": "rejected"})
    );
    assert_eq!(statuses(&owner), json!([["kn-held", "rejected"]]));
}
