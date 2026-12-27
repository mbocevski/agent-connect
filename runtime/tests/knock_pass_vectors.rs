//! Contract vector `testdata/runtime-knock-pass.json`: the knock timer's pass
//! on the door owner's side (`knocks::owner`'s `settle`, `owner_domain_pass`,
//! `purge`, `next_due` and `step`) answers as the Python `KnockService` does,
//! step by step on the same copy of the data-directory fixture, with the same
//! calls to the runtime around it in the same order. Answers and events
//! compare as text, keys in order.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicI64, AtomicU8, AtomicU32, Ordering};
use std::sync::{Arc, Mutex};

use agentconnect_core::Error as CoreError;
use agentconnect_core::encoding::b64;
use agentconnect_core::rng::Rng;
use agentconnect_runtime::after_commit;
use agentconnect_runtime::data_dir::{DB_KEY, DataDir};
use agentconnect_runtime::emit::{self, Causes, Event, Recording};
use agentconnect_runtime::evaluation::{Approval, Decision};
use agentconnect_runtime::inbound::Failure;
use agentconnect_runtime::knocks::owner::{
    KnockAudit, KnockOwnerHost, Knocked, OwnerKnocks, OwnerLimits,
};
use agentconnect_runtime::owner_domains::Rule;
use agentconnect_runtime::platform::{
    FailpointError, KeyStore, MemoryKeyStore, SqlCipherStorage, SqlValue, StorageError, Tx,
};
use agentconnect_runtime::pyjson::{self, Json};
use agentconnect_runtime::store::Store;
use agentconnect_runtime::store::{doors, knocks, trust};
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
    let text = std::fs::read(testdata("runtime-knock-pass.json")).unwrap();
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
    audit_days: i64,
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
                    "new_per_hour" => "new_per_hour",
                    "new_per_day" => "new_per_day",
                    other => panic!("no cap {other}"),
                };
                (c[0].as_str().unwrap().to_owned(), cap)
            })
            .collect()
    })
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
    /// The Python world's instance (`APPROVE_INSTANCE`).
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
    async fn tell_capped(&self, capped: &[(String, &'static str)]) {
        let list: Vec<Value> = capped.iter().map(|(r, c)| json!([r, c])).collect();
        self.log(json!(["tell_capped", list]));
    }
    fn approve_soon(&self, request_id: &str) {
        self.log(json!(["approve_soon", request_id]));
    }
    fn rules_active(&self) -> bool {
        true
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
    fn fetch_due(&self, now: i64) -> impl Future<Output = Result<Vec<String>, Failure>> + Send {
        let fetched: Vec<String> = self.step("fetched").as_array().map_or(Vec::new(), |d| {
            d.iter().map(|x| x.as_str().unwrap().to_owned()).collect()
        });
        self.log(json!(["fetch_due", now, fetched]));
        std::future::ready(Ok(fetched))
    }
    fn end_due(&self) -> Result<(), StorageError> {
        self.log(json!(["end_due"]));
        Ok(())
    }
    fn next_end(&self) -> Result<Option<i64>, StorageError> {
        self.log(json!(["next_end"]));
        Ok(self.step("next_end").as_i64())
    }
    fn recheck_owner_domains(
        &self,
        fetched: &[String],
    ) -> impl Future<Output = Result<(), Failure>> + Send {
        let mut sorted = fetched.to_vec();
        sorted.sort();
        self.log(json!(["recheck_owner_domains", sorted]));
        std::future::ready(Ok(()))
    }
    fn audit_retention_days(&self) -> Option<i64> {
        Some(self.audit_days)
    }
    fn lapse_sent(&self) -> Result<(), Failure> {
        // The world has no knocks of its own: nothing lapses.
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
        "knock_ledger": rows(tx, "SELECT * FROM knock_ledger ORDER BY knock_id"),
        "rule_uses": rows(tx, "SELECT rule, at FROM rule_uses ORDER BY rule, at"),
        "open_identities": rows(
            tx,
            "SELECT rule, mac, at FROM open_identities ORDER BY rule, at",
        ),
        "tier_budgets": rows(tx, "SELECT * FROM tier_budgets ORDER BY key"),
        "introductions": rows(
            tx,
            "SELECT intro_id, status FROM introductions ORDER BY intro_id",
        ),
        "owner_domain_history": rows(
            tx,
            "SELECT * FROM owner_domain_history ORDER BY 1, 2",
        ),
        "knocks": rows(
            tx,
            "SELECT knock_id, status, ended_at FROM knocks ORDER BY knock_id",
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
        audit_days: setup["audit_retention_days"].as_i64().unwrap(),
    }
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

fn failure(f: Failure) -> Value {
    json!({"raised": f.reason})
}

fn done(r: Result<(), Failure>) -> Answer {
    r.map(|()| Json::Null).map_err(failure)
}

/// When the next pass is due, as the Python's float.
#[allow(clippy::cast_precision_loss, reason = "seconds well under 2^53")]
fn due(at: Option<i64>) -> Json {
    at.map_or(Json::Null, |t| {
        Json::Number(serde_json::Number::from_f64(t as f64).unwrap())
    })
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
        "settle" => {
            let row = host
                .store
                .transaction(|tx| knocks::get(tx, id))
                .unwrap()
                .unwrap();
            let mut capped = Vec::new();
            let outcome = owner.settle(&row, &mut capped).map_err(failure)?;
            let capped = capped
                .iter()
                .map(|(r, c)| Json::Array(vec![Json::String(r.clone()), Json::String((*c).into())]))
                .collect();
            Ok(Json::Object(vec![
                (
                    "outcome".into(),
                    outcome.map_or(Json::Null, |o| Json::String(o.as_str().into())),
                ),
                ("capped".into(), Json::Array(capped)),
            ]))
        }
        "owner_domain_pass" => done(owner.owner_domain_pass().await),
        "purge" => done(owner.purge()),
        "next_due" => owner.next_due().map(due).map_err(failure),
        "pass" => owner.step().await.map(due).map_err(failure),
        other => panic!("unknown step {other}"),
    }
}

#[tokio::test]
async fn the_knock_timer_passes_as_the_python_does() {
    let (v, text) = vectors();
    let (_dir, store) = open();
    setup(&store, &v["setup"]);
    let owner = OwnerKnocks::new(host(store, &v["setup"])).unwrap();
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
        // A caller that rolls back keeps none of the events; an error after
        // a forced expiry keeps that expiry's.
        {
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
        let got = host.store.transaction(|tx| Ok(tables(tx))).unwrap();
        assert_eq!(got, step["tables"], "step {i}: the tables");
    }
}
