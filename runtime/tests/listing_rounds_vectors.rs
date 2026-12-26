//! Contract vector `testdata/runtime-listing-rounds.json`: one round of the
//! owner's listing in the Rust runtime (`listing::manager`) does what the
//! Python runtime's `ListingManager._round` does, case by case on the same
//! copy of the data-directory fixture, with the relay's and the directory's
//! answers scripted. Each case compares the calls made, the fresh doors, the
//! `listings` and `doors` tables after, the events recorded (with their ids),
//! the door keys kept, the close backoff, and the outcome or the error.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicI64, Ordering};

use agentconnect_core::Identity;
use agentconnect_core::encoding::{b64, b64_decode};
use agentconnect_core::knock::Door;
use agentconnect_core::listing::Withdrawal;
use agentconnect_core::rng::Rng;
use agentconnect_runtime::config::DirectoryConfig;
use agentconnect_runtime::data_dir::{DB_KEY, DataDir};
use agentconnect_runtime::directory::DirectoryError;
use agentconnect_runtime::emit::Recording;
use agentconnect_runtime::inbound::Failure;
use agentconnect_runtime::listing::manager::{ListingError, ListingHost, ListingManager};
use agentconnect_runtime::platform::{
    FailpointError, KeyStore, MemoryKeyStore, SqlCipherStorage, SqlValue, StorageError, Tx,
};
use agentconnect_runtime::pyjson::Json;
use agentconnect_runtime::relay::{RelayCode, RelayError};
use agentconnect_runtime::store::events;
use agentconnect_runtime::store::{Store, listings};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};

const TABLES: [(&str, &str); 2] = [("listings", "directory, name"), ("doors", "door_id")];

fn testdata(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../testdata")
        .join(name)
}

fn vectors() -> Value {
    let text = std::fs::read_to_string(testdata("runtime-listing-rounds.json")).unwrap();
    serde_json::from_str(&text).unwrap()
}

fn open() -> (tempfile::TempDir, Store<SqlCipherStorage>) {
    let dir = tempfile::tempdir().unwrap();
    for name in ["mls.sqlite3", "daemon.sqlite3"] {
        std::fs::copy(testdata("data-dir").join(name), dir.path().join(name)).unwrap();
    }
    let store = reopen(dir.path());
    (dir, store)
}

/// The store kept in the data directory `dir`.
fn reopen(dir: &std::path::Path) -> Store<SqlCipherStorage> {
    let keys = MemoryKeyStore::new();
    keys.put(
        DB_KEY,
        &Sha256::digest(b"agentconnect/test/data-dir-db-key"),
    )
    .unwrap();
    let data = DataDir::open(dir, &keys).unwrap();
    Store::new(data.daemon)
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

fn sql(v: &Value) -> SqlValue {
    match v {
        Value::Null => SqlValue::Null,
        Value::Number(n) => SqlValue::Integer(n.as_i64().unwrap()),
        Value::String(s) => SqlValue::Text(s.clone()),
        Value::Object(o) => {
            SqlValue::Blob(b64_decode(o["blob"].as_str().unwrap(), "blob").unwrap())
        }
        _ => panic!("not a cell: {v}"),
    }
}

fn tables(tx: &dyn Tx) -> Value {
    let mut out = Map::new();
    for (table, order) in TABLES {
        let rows = tx
            .query(&format!("SELECT * FROM {table} ORDER BY {order}"), &[])
            .unwrap();
        let rows = rows
            .iter()
            .map(|r| Value::Array(r.iter().map(cell).collect()))
            .collect();
        out.insert(table.into(), Value::Array(rows));
    }
    Value::Object(out)
}

/// Put the tables back as the case found them.
fn restore(tx: &mut dyn Tx, before: &Value) {
    for (table, _) in TABLES {
        tx.execute(&format!("DELETE FROM {table}"), &[]).unwrap();
        for row in before[table].as_array().unwrap() {
            let cells: Vec<SqlValue> = row.as_array().unwrap().iter().map(sql).collect();
            let marks = vec!["?"; cells.len()].join(", ");
            tx.execute(&format!("INSERT INTO {table} VALUES ({marks})"), &cells)
                .unwrap();
        }
    }
}

/// The engine around one case: the store and the clock, and the relay and
/// the directory answering as the case's script says.
struct Host {
    store: Store<SqlCipherStorage>,
    now: AtomicI64,
    lifetime: i64,
    relay: String,
    identity: Identity,
    directories: Vec<DirectoryConfig>,
    rng: Rng,
    doors: Mutex<Vec<Value>>,
    answers: Mutex<HashMap<String, Vec<Value>>>,
    calls: Mutex<Vec<Value>>,
    made: Mutex<Vec<Value>>,
    /// The failpoint armed to fail, if any.
    fail: Option<&'static str>,
    /// The events handed to the adapters: the ids `emit::queue` asked
    /// about after the commit (inside it, the round's own `Recording`
    /// answers).
    queued: Mutex<Vec<String>>,
    /// The worker's passes so far.
    pulses: AtomicI64,
    /// Held by a test to keep a publish waiting for the directory.
    hold: tokio::sync::Mutex<()>,
}

impl Host {
    fn answer(&self, method: &str, call: Vec<Value>) -> Value {
        let mut line = vec![json!(method)];
        line.extend(call);
        self.calls.lock().unwrap().push(Value::Array(line));
        let mut answers = self.answers.lock().unwrap();
        match answers.get_mut(method) {
            Some(queue) if !queue.is_empty() => queue.remove(0),
            _ => Value::Null,
        }
    }

    fn relay(answer: &Value) -> Result<(), RelayError> {
        match answer {
            Value::Null => Ok(()),
            a if a[0] == "relay_unreachable" => Err(RelayError::Refused {
                code: RelayCode::UNREACHABLE,
                why: None,
                current_epoch: None,
                retry_after: None,
            }),
            a if a[0] == "ts_not_kept" => Err(RelayError::TsNotKept(a[1].as_str().unwrap().into())),
            a => Err(RelayError::answered(
                a[0].as_str().unwrap(),
                a[1].as_str().unwrap(),
            )),
        }
    }

    fn directory(answer: &Value) -> Option<DirectoryError> {
        let a = answer.as_array()?;
        let status = u16::try_from(a[1].as_u64().unwrap()).unwrap();
        Some(DirectoryError::new(
            a[0].as_str().unwrap(),
            status,
            a[2].as_str().unwrap(),
        ))
    }
}

fn storage(e: impl std::fmt::Display) -> Failure {
    panic!("store: {e}")
}

impl Recording for Host {
    fn now(&self) -> i64 {
        self.now.load(Ordering::SeqCst)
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
            .map_err(storage)
    }

    fn event_notified(&self, event_id: &str) -> Result<bool, Failure> {
        self.store
            .transaction(|tx| events::notified(tx, event_id))
            .map_err(storage)
    }

    fn agent_visible(&self, event_id: &str) -> Result<bool, Failure> {
        self.queued.lock().unwrap().push(event_id.to_owned());
        self.store
            .transaction(|tx| events::agent_visible(tx, event_id))
            .map_err(storage)
    }

    fn mark_notified(&self, event_id: &str) -> Result<(), Failure> {
        self.queued.lock().unwrap().push(event_id.to_owned());
        self.store
            .transaction(|tx| events::mark_notified(tx, event_id))
            .map_err(storage)
    }

    fn wake_events(&self) {}

    fn pulse(&self) {
        self.pulses.fetch_add(1, Ordering::SeqCst);
    }
}

impl ListingHost for Host {
    type Storage = SqlCipherStorage;

    fn store(&self) -> &Store<SqlCipherStorage> {
        &self.store
    }

    fn now(&self) -> i64 {
        self.now.load(Ordering::SeqCst)
    }

    fn identity(&self) -> &Identity {
        &self.identity
    }

    fn relay_host(&self) -> &str {
        &self.relay
    }

    fn directories(&self) -> &[DirectoryConfig] {
        &self.directories
    }

    fn door_lifetime_secs(&self) -> i64 {
        self.lifetime
    }

    fn rng(&self) -> &Rng {
        &self.rng
    }

    fn generate_door(&self, expires_at: u64) -> Result<Door, agentconnect_core::Error> {
        let mut scripted = self.doors.lock().unwrap();
        if scripted.is_empty() {
            // Past the case's script (the concurrency tests): a seeded door.
            return Door::generate(&self.rng, expires_at);
        }
        let made = scripted.remove(0);
        drop(scripted);
        assert_eq!(made[2], json!(expires_at), "the door's expiry");
        self.made.lock().unwrap().push(made.clone());
        let id: [u8; 16] = b64_decode(made[0].as_str().unwrap(), "id")
            .unwrap()
            .try_into()
            .unwrap();
        let ikm: [u8; 32] = b64_decode(made[1].as_str().unwrap(), "ikm")
            .unwrap()
            .try_into()
            .unwrap();
        Door::derive(id, &ikm, expires_at)
    }

    fn failpoint(&self, name: &str) -> Result<(), FailpointError> {
        match self.fail {
            Some(armed) if armed == name => Err(FailpointError(name.into())),
            _ => Ok(()),
        }
    }

    fn events(&self) -> &dyn Recording {
        self
    }

    async fn create_door(&self, door_id: &str, expires_at: u64) -> Result<(), RelayError> {
        Self::relay(&self.answer("create_door", vec![json!(door_id), json!(expires_at)]))
    }

    async fn close_door(&self, door_id: &str) -> Result<(), RelayError> {
        Self::relay(&self.answer("close_door", vec![json!(door_id)]))
    }

    async fn publish(
        &self,
        _: &DirectoryConfig,
        listing: &[u8],
    ) -> Result<Map<String, Value>, DirectoryError> {
        let sha: String = Sha256::digest(listing)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        let answer = self.answer("publish", vec![json!(sha)]);
        drop(self.hold.lock().await);
        match Self::directory(&answer) {
            Some(e) => Err(e),
            None => Ok(answer.as_object().cloned().unwrap_or_default()),
        }
    }

    async fn withdraw(
        &self,
        _: &DirectoryConfig,
        withdrawal: &[u8],
    ) -> Result<Map<String, Value>, DirectoryError> {
        let signed = Withdrawal::from_json(withdrawal).unwrap();
        let answer = self.answer("withdraw", vec![json!(signed.seq), json!(signed.ts)]);
        drop(self.hold.lock().await);
        match Self::directory(&answer) {
            Some(e) => Err(e),
            None => Ok(answer.as_object().cloned().unwrap_or_default()),
        }
    }

    fn active_groups(&self) -> Result<usize, StorageError> {
        let rows = self.store.transaction(|tx| {
            tx.query("SELECT COUNT(*) FROM groups WHERE status = 'active'", &[])
        })?;
        Ok(match rows[0][0] {
            SqlValue::Integer(n) => usize::try_from(n).unwrap(),
            _ => 0,
        })
    }

    fn rules_enabled(&self) -> Result<bool, StorageError> {
        let rows = self.store.transaction(|tx| {
            tx.query("SELECT COUNT(*) FROM trust_rules WHERE enabled != 0", &[])
        })?;
        Ok(!matches!(rows[0][0], SqlValue::Integer(0)))
    }

    fn backoff_rng(&self) -> Rng {
        Rng::from_u64(2)
    }

    async fn sleep_until(&self, _: f64) {
        std::future::pending::<()>().await;
    }

    async fn fetch_listing(
        &self,
        directory: &DirectoryConfig,
        name: &str,
    ) -> Result<Vec<u8>, DirectoryError> {
        let answer = self.answer("fetch_listing", vec![json!(name)]);
        if let Some(e) = Self::directory(&answer) {
            return Err(e);
        }
        if let Some(blob) = answer.get("blob") {
            return Ok(b64_decode(blob.as_str().unwrap(), "listing").unwrap());
        }
        if answer != "pending" {
            return Ok(b"another listing".to_vec());
        }
        let row = self
            .store
            .transaction(|tx| listings::get(tx, &directory.host, name))
            .unwrap()
            .unwrap();
        Ok(row.pending.unwrap_or_default())
    }
}

fn directories(v: &Value) -> Vec<DirectoryConfig> {
    v["directories"]
        .as_array()
        .unwrap()
        .iter()
        .map(|d| DirectoryConfig {
            host: d["host"].as_str().unwrap().to_owned(),
            keys: d["keys"]
                .as_array()
                .unwrap()
                .iter()
                .map(|k| {
                    b64_decode(k.as_str().unwrap(), "key")
                        .unwrap()
                        .try_into()
                        .unwrap()
                })
                .collect(),
            url: String::new(),
        })
        .collect()
}

fn max_event(tx: &dyn Tx) -> i64 {
    let rows = tx
        .query("SELECT COALESCE(MAX(rowid), 0) FROM events", &[])
        .unwrap();
    match rows[0][0] {
        SqlValue::Integer(n) => n,
        _ => 0,
    }
}

#[tokio::test]
async fn a_round_goes_as_the_python_round_goes() {
    replay(&vectors()).await;
}

/// The human's publish: its checks, a first publish and a republish, and
/// the directory's answers.
#[tokio::test]
async fn the_human_publish_goes_as_the_pythons_goes() {
    let text = std::fs::read_to_string(testdata("runtime-listing-publish.json")).unwrap();
    replay(&serde_json::from_str(&text).unwrap()).await;
}

/// The withdrawal's checks and answers, and the worker's passes.
#[tokio::test]
async fn the_withdrawal_and_the_worker_go_as_the_pythons_go() {
    let text = std::fs::read_to_string(testdata("runtime-listing-worker.json")).unwrap();
    replay(&serde_json::from_str(&text).unwrap()).await;
}

async fn replay(v: &Value) {
    let context = &v["context"];
    for case in v["cases"].as_array().unwrap() {
        let name = case["name"].as_str().unwrap();
        let (_dir, store) = open();
        let events_before = store
            .transaction(|tx| {
                restore(tx, &case["before"]);
                Ok(max_event(tx))
            })
            .unwrap();
        let host = host(case, context, store, None);
        let manager = ListingManager::new(host);
        manager.load_doors().unwrap();
        let row = || {
            let r = &case["before"]["listings"][0];
            let (directory, listing) = (r[0].as_str().unwrap(), r[1].as_str().unwrap());
            manager
                .host()
                .store
                .transaction(|tx| listings::get(tx, directory, listing))
                .unwrap()
                .unwrap()
        };
        let interactive = case["interactive"].as_bool().unwrap();
        let done = match case["op"].as_str().unwrap() {
            "round" => manager.round(&row(), interactive).await.map(|outcome| {
                assert_eq!(json!(outcome.as_str()), case["outcome"], "{name}");
            }),
            "publish" => manager
                .publish(case["body"].as_object().unwrap())
                .await
                .map(|answer| assert_eq!(answer, case["answer"], "{name}")),
            "withdraw" => {
                let (force, human) = (case["force"] == true, case["human"] == true);
                manager.withdraw(force, human).await.map(|w| {
                    let answer = json!({
                        "directory": w.directory,
                        "name": w.name,
                        "seq": w.seq,
                        "state": w.state,
                        "doors_closed": w.doors_closed,
                        "doors_close_pending": w.doors_close_pending,
                        "forced": w.forced,
                    });
                    assert_eq!(answer, case["answer"], "{name}");
                })
            }
            _ => {
                let mut dues = Vec::new();
                let mut failed = None;
                for t in case["times"].as_array().unwrap() {
                    manager
                        .host()
                        .now
                        .store(t.as_i64().unwrap(), Ordering::SeqCst);
                    match manager.step().await {
                        Ok(due) => dues.push(due),
                        Err(e) => {
                            failed = Some(e);
                            break;
                        }
                    }
                }
                assert_eq!(json!(dues), case["dues"], "{name}");
                match failed {
                    Some(e) => Err(e),
                    None if case["then_withdraw"] == true => {
                        manager.withdraw(false, false).await.map(|w| {
                            assert_eq!(json!(w.state), case["answer"]["state"], "{name}");
                            assert_eq!(json!(w.doors_closed), case["answer"]["doors_closed"]);
                        })
                    }
                    None => Ok(()),
                }
            }
        };
        match done {
            Ok(()) => {}
            Err(ListingError::Api(e)) => assert_eq!(
                json!({"status": e.status, "code": e.code, "message": e.message}),
                case["error"],
                "{name}"
            ),
            Err(ListingError::Storage(_)) => {
                assert_eq!(json!({"storage": true}), case["error"], "{name}");
            }
            Err(e) => panic!("{name}: {e}"),
        }
        let host = manager.host();
        assert_eq!(
            json!(*host.calls.lock().unwrap()),
            case["calls"],
            "{name}: calls"
        );
        assert_eq!(
            json!(*host.made.lock().unwrap()),
            case["doors_made"],
            "{name}: doors"
        );
        let (after, recorded) = host
            .store
            .transaction(|tx| {
                let rows = tx.query(
                    "SELECT type, data, event_id FROM events WHERE rowid > ? ORDER BY rowid",
                    &[SqlValue::Integer(events_before)],
                )?;
                let recorded: Vec<Value> = rows
                    .iter()
                    .map(|r| Value::Array(r.iter().map(cell).collect()))
                    .collect();
                Ok((tables(tx), recorded))
            })
            .unwrap();
        assert_eq!(after, case["after"], "{name}: tables");
        assert_eq!(Value::Array(recorded), case["events"], "{name}: events");
        // Each event committed went to the adapters after the commit.
        let mut queued = manager.host().queued.lock().unwrap().clone();
        queued.dedup();
        let ids: Vec<Value> = case["events"]
            .as_array()
            .unwrap()
            .iter()
            .map(|e| e[2].clone())
            .collect();
        assert_eq!(json!(queued), json!(ids), "{name}: queued");
        assert_eq!(
            json!(manager.kept().unwrap()),
            case["kept"],
            "{name}: keys kept"
        );
        let retries: Map<String, Value> = manager
            .close_retries()
            .into_iter()
            .map(|(id, (at, n))| (id, json!([at, n])))
            .collect();
        assert_eq!(
            Value::Object(retries),
            case["close_retry"],
            "{name}: close backoff"
        );
    }
}

/// The host for `case`, on `store`, with the failpoint `fail` armed.
fn host(
    case: &Value,
    context: &Value,
    store: Store<SqlCipherStorage>,
    fail: Option<&'static str>,
) -> Host {
    let seed = context["seeds"]["identity"].as_u64().unwrap();
    Host {
        store,
        now: AtomicI64::new(context["now"].as_i64().unwrap()),
        lifetime: context["lifetime"].as_i64().unwrap(),
        relay: context["relay"].as_str().unwrap().to_owned(),
        identity: Identity::generate(&Rng::from_u64(seed)).unwrap(),
        directories: directories(context),
        rng: Rng::from_u64(1),
        doors: Mutex::new(case["doors_made"].as_array().unwrap().clone()),
        answers: Mutex::new(script(case)),
        calls: Mutex::new(Vec::new()),
        made: Mutex::new(Vec::new()),
        fail,
        queued: Mutex::new(Vec::new()),
        pulses: AtomicI64::new(0),
        hold: tokio::sync::Mutex::new(()),
    }
}

fn script(case: &Value) -> HashMap<String, Vec<Value>> {
    case.get("script")
        .and_then(Value::as_object)
        .map(|s| {
            s.iter()
                .map(|(k, v)| (k.clone(), v.as_array().unwrap().clone()))
                .collect()
        })
        .unwrap_or_default()
}

#[test]
fn the_limits_and_tables_are_the_pythons() {
    use agentconnect_runtime::listing::manager::{
        EXPIRY_SLACK_SECS, MIN_TOKEN_LEFT_SECS, NOT_REGISTERED, PENDING_DOOR, STOP_RENEWING,
        refusal_status,
    };
    let v = vectors();
    let c = &v["context"];
    for (code, status) in c["refusal_status"].as_object().unwrap() {
        assert_eq!(json!(refusal_status(code)), *status, "{code}");
    }
    assert_eq!(refusal_status("bad_card"), None);
    let sorted = |a: &[&str]| {
        let mut a = a.to_vec();
        a.sort_unstable();
        json!(a)
    };
    assert_eq!(sorted(&STOP_RENEWING), c["stop_renewing"]);
    assert_eq!(sorted(&NOT_REGISTERED), c["not_registered"]);
    assert_eq!(sorted(&PENDING_DOOR), c["pending_door"]);
    assert_eq!(json!(MIN_TOKEN_LEFT_SECS), c["min_token_left_secs"]);
    assert_eq!(json!(EXPIRY_SLACK_SECS), c["expiry_slack_secs"]);
}

/// A failpoint that fails inside the transaction rolls the row and its
/// events back; one after the door is registered, or after the post, stops
/// the round there with nothing published.
#[tokio::test]
async fn a_failed_step_leaves_the_row_as_it_was() {
    let v = vectors();
    let context = &v["context"];
    let case = v["cases"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["name"] == "publish")
        .unwrap();
    let get = |m: &ListingManager<Host>| {
        m.host()
            .store
            .transaction(|tx| listings::get(tx, "directory.example.org", "planner"))
            .unwrap()
            .unwrap()
    };
    for fail in ["listing.in_tx", "door.after_register", "listing.after_post"] {
        let (_dir, store) = open();
        store
            .transaction(|tx| {
                restore(tx, &case["before"]);
                Ok(())
            })
            .unwrap();
        let manager = ListingManager::new(host(case, context, store, Some(fail)));
        let row = get(&manager);
        let err = manager.round(&row, true).await.unwrap_err();
        assert!(matches!(err, ListingError::Failpoint(_)), "{fail}: {err}");
        let after = get(&manager);
        assert_eq!(after.state, "publishing", "{fail}");
        assert_eq!(after.published, None, "{fail}");
    }
}

/// The worker runs a pass, waits (nothing is due), and runs another when
/// woken.
#[tokio::test]
async fn the_worker_runs_a_pass_when_woken() {
    let text = std::fs::read_to_string(testdata("runtime-listing-worker.json")).unwrap();
    let v: Value = serde_json::from_str(&text).unwrap();
    let case = v["cases"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["name"] == "step_refused")
        .unwrap();
    let (_dir, store) = open();
    store
        .transaction(|tx| {
            restore(tx, &case["before"]);
            Ok(())
        })
        .unwrap();
    let manager = std::sync::Arc::new(ListingManager::new(host(case, &v["context"], store, None)));
    let pulses = |m: &ListingManager<Host>| m.host().pulses.load(Ordering::SeqCst);
    let worker = tokio::spawn({
        let manager = manager.clone();
        async move { manager.run().await }
    });
    for want in [1, 2, 3] {
        for _ in 0..10_000 {
            if pulses(&manager) >= want {
                break;
            }
            tokio::task::yield_now().await;
        }
        assert_eq!(pulses(&manager), want);
        if want < 3 {
            manager.wake();
        } else {
            // A withdrawal wakes the worker too.
            manager.withdraw(false, false).await.unwrap();
        }
    }
    for _ in 0..10_000 {
        if pulses(&manager) >= 4 {
            break;
        }
        tokio::task::yield_now().await;
    }
    assert_eq!(pulses(&manager), 4);
    worker.abort();
}

/// A wake-up while a pass runs isn't lost: another pass follows it.
#[tokio::test]
async fn a_wake_during_a_pass_runs_another() {
    let text = std::fs::read_to_string(testdata("runtime-listing-worker.json")).unwrap();
    let v: Value = serde_json::from_str(&text).unwrap();
    let case = v["cases"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["name"] == "step_renews")
        .unwrap();
    let (_dir, store) = open();
    store
        .transaction(|tx| {
            restore(tx, &case["before"]);
            Ok(())
        })
        .unwrap();
    let manager = std::sync::Arc::new(ListingManager::new(host(case, &v["context"], store, None)));
    manager.load_doors().unwrap();
    let held = manager.host().hold.lock().await;
    let worker = tokio::spawn({
        let manager = manager.clone();
        async move { manager.run().await }
    });
    while manager.host().calls.lock().unwrap().len() < 2 {
        tokio::task::yield_now().await;
    }
    // The pass waits for the directory; no one waits for a wake-up yet.
    manager.wake();
    drop(held);
    let pulses = |m: &ListingManager<Host>| m.host().pulses.load(Ordering::SeqCst);
    for _ in 0..10_000 {
        if pulses(&manager) >= 2 {
            break;
        }
        tokio::task::yield_now().await;
    }
    assert_eq!(pulses(&manager), 2);
    worker.abort();
}

/// A withdrawal asked for while a renewal waits for the directory waits for
/// it, and then wins: the listing ends withdrawn, its doors closed, and no
/// renewal follows.
#[tokio::test]
async fn a_withdrawal_waits_for_a_renewal_in_flight_and_wins() {
    let text = std::fs::read_to_string(testdata("runtime-listing-worker.json")).unwrap();
    let v: Value = serde_json::from_str(&text).unwrap();
    let case = v["cases"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["name"] == "step_renews")
        .unwrap();
    let (_dir, store) = open();
    store
        .transaction(|tx| {
            restore(tx, &case["before"]);
            Ok(())
        })
        .unwrap();
    let manager = std::sync::Arc::new(ListingManager::new(host(case, &v["context"], store, None)));
    manager.load_doors().unwrap();
    let held = manager.host().hold.lock().await;
    let renewal = tokio::spawn({
        let manager = manager.clone();
        async move { manager.step().await.map(drop) }
    });
    let methods = |m: &ListingManager<Host>| -> Vec<String> {
        let calls = m.host().calls.lock().unwrap();
        calls
            .iter()
            .map(|c| c[0].as_str().unwrap().to_owned())
            .collect()
    };
    while methods(&manager) != ["create_door", "publish"] {
        tokio::task::yield_now().await;
    }
    let withdrawal = tokio::spawn({
        let manager = manager.clone();
        async move { manager.withdraw(false, false).await }
    });
    for _ in 0..1000 {
        tokio::task::yield_now().await;
    }
    assert!(!withdrawal.is_finished());
    assert_eq!(methods(&manager), ["create_door", "publish"]);
    drop(held);
    renewal.await.unwrap().unwrap();
    let answer = withdrawal.await.unwrap().unwrap();
    assert_eq!(answer.state, "withdrawn");
    assert_eq!(
        methods(&manager),
        [
            "create_door",
            "publish",
            "close_door",
            "close_door",
            "withdraw"
        ]
    );
    // The next pass leaves it withdrawn.
    manager.step().await.unwrap();
    let row = manager
        .host()
        .store
        .transaction(|tx| listings::get(tx, "directory.example.org", "planner"))
        .unwrap()
        .unwrap();
    assert_eq!(row.state, "withdrawn");
    assert_eq!(methods(&manager).len(), 5);
}

/// The worker case `name`, set up on a fresh copy of the fixture.
fn worker_case(name: &str) -> (tempfile::TempDir, ListingManager<Host>) {
    worker_case_failing(name, None)
}

/// [`worker_case`] with the failpoint `fail` armed.
fn worker_case_failing(
    name: &str,
    fail: Option<&'static str>,
) -> (tempfile::TempDir, ListingManager<Host>) {
    let text = std::fs::read_to_string(testdata("runtime-listing-worker.json")).unwrap();
    let v: Value = serde_json::from_str(&text).unwrap();
    let case = v["cases"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["name"] == name)
        .unwrap()
        .clone();
    let (dir, store) = open();
    store
        .transaction(|tx| {
            restore(tx, &case["before"]);
            Ok(())
        })
        .unwrap();
    let manager = ListingManager::new(host(&case, &v["context"], store, fail));
    manager.load_doors().unwrap();
    (dir, manager)
}

/// The manager of the next start: over the store kept in `dir`, with the
/// relay and the directory taking everything.
fn restarted(dir: &tempfile::TempDir) -> ListingManager<Host> {
    restarted_with(dir, |_| ())
}

/// [`restarted`], with the host changed by `change` first.
fn restarted_with(dir: &tempfile::TempDir, change: impl FnOnce(&mut Host)) -> ListingManager<Host> {
    let manager = unloaded(reopen(dir.path()), change);
    manager.load_doors().unwrap();
    manager
}

/// [`restarted_with`] over `store`, its doors not loaded yet.
fn unloaded(
    store: Store<SqlCipherStorage>,
    change: impl FnOnce(&mut Host),
) -> ListingManager<Host> {
    let text = std::fs::read_to_string(testdata("runtime-listing-worker.json")).unwrap();
    let v: Value = serde_json::from_str(&text).unwrap();
    let case = json!({"doors_made": []});
    let mut host = host(&case, &v["context"], store, None);
    change(&mut host);
    ListingManager::new(host)
}

/// A renewal that waits for the directory until `held` is dropped, and a
/// withdrawal asked for meanwhile, which waits for it.
async fn withdraw_behind_a_renewal(
    manager: &std::sync::Arc<ListingManager<Host>>,
) -> [tokio::task::JoinHandle<bool>; 2] {
    let renewal = tokio::spawn({
        let manager = manager.clone();
        async move { manager.step().await.is_ok() }
    });
    while methods(manager) != ["create_door", "publish"] {
        tokio::task::yield_now().await;
    }
    let withdrawal = tokio::spawn({
        let manager = manager.clone();
        async move { manager.withdraw(false, false).await.is_ok() }
    });
    for _ in 0..1000 {
        tokio::task::yield_now().await;
    }
    assert!(!withdrawal.is_finished());
    [renewal, withdrawal]
}

/// A withdrawal is stored when it is asked for: cut off while it waits for
/// a renewal, by a stop, or by a crash once the directory took the renewal
/// and nothing here recorded it, the next start withdraws the listing.
#[tokio::test]
async fn a_withdrawal_cut_off_behind_a_renewal_is_finished_by_the_next_start() {
    for crash in [false, true] {
        let (dir, manager) =
            worker_case_failing("step_renews", crash.then_some("listing.after_post"));
        let manager = std::sync::Arc::new(manager);
        let held = manager.host().hold.lock().await;
        let [renewal, withdrawal] = withdraw_behind_a_renewal(&manager).await;
        withdrawal.abort();
        assert!(withdrawal.await.unwrap_err().is_cancelled());
        if crash {
            drop(held);
            assert!(!renewal.await.unwrap(), "the process ended here");
        } else {
            renewal.abort();
            assert!(renewal.await.unwrap_err().is_cancelled());
            drop(held);
        }
        drop(std::sync::Arc::into_inner(manager).unwrap());

        let manager = restarted(&dir);
        manager.step().await.unwrap();
        assert_eq!(listing_row(&manager, "planner").state, "withdrawn");
        assert_eq!(withdrawn_events(&manager), 1);
        assert_eq!(methods(&manager).last().unwrap(), "withdraw");
    }
}

/// Without a restart: the caller of a waiting withdrawal goes away, and
/// the worker, woken for it, withdraws once the renewal ends.
#[tokio::test]
async fn a_withdrawal_whose_caller_went_away_is_the_workers() {
    let (_dir, manager) = worker_case("step_renews");
    let manager = std::sync::Arc::new(manager);
    let held = manager.host().hold.lock().await;
    let [renewal, withdrawal] = withdraw_behind_a_renewal(&manager).await;
    let worker = tokio::spawn({
        let manager = manager.clone();
        async move { manager.run().await }
    });
    for _ in 0..1000 {
        tokio::task::yield_now().await;
    }
    withdrawal.abort();
    assert!(withdrawal.await.unwrap_err().is_cancelled());
    drop(held);
    assert!(renewal.await.unwrap());
    for _ in 0..10_000 {
        if withdrawn_events(&manager) == 1 {
            break;
        }
        tokio::task::yield_now().await;
    }
    assert_eq!(listing_row(&manager, "planner").state, "withdrawn");
    worker.abort();
}

/// The later word wins: a publish asked for after a withdrawal that was cut
/// off stands, and one that was waiting before the withdrawal was asked for
/// doesn't bring the listing back.
#[tokio::test]
async fn a_withdrawal_that_was_cut_off_keeps_its_place_among_publishes() {
    for publish_first in [false, true] {
        let (_dir, manager) = worker_case("step_renews");
        let manager = std::sync::Arc::new(manager);
        let held = manager.host().hold.lock().await;
        let renewal = tokio::spawn({
            let manager = manager.clone();
            async move { manager.step().await.is_ok() }
        });
        while methods(&manager) != ["create_door", "publish"] {
            tokio::task::yield_now().await;
        }
        let publish = || {
            let manager = manager.clone();
            tokio::spawn(async move { manager.publish(&publish_body()).await.is_ok() })
        };
        let mut published = publish_first.then(publish);
        for _ in 0..1000 {
            tokio::task::yield_now().await;
        }
        let withdrawal = tokio::spawn({
            let manager = manager.clone();
            async move { manager.withdraw(false, false).await.is_ok() }
        });
        for _ in 0..1000 {
            tokio::task::yield_now().await;
        }
        withdrawal.abort();
        assert!(withdrawal.await.unwrap_err().is_cancelled());
        let published = published.take().unwrap_or_else(publish);
        for _ in 0..1000 {
            tokio::task::yield_now().await;
        }
        drop(held);
        assert!(renewal.await.unwrap());
        assert!(published.await.unwrap());
        manager.step().await.unwrap();
        let state = listing_row(&manager, "planner").state;
        let want = if publish_first {
            "withdrawn"
        } else {
            "published"
        };
        assert_eq!(state, want, "publish first: {publish_first}");
    }
}

/// Withdrawn, then published again on purpose: nothing left over from the
/// withdrawal takes the new listing back, after a restart either.
#[tokio::test]
async fn no_withdrawal_request_outlives_its_withdrawal() {
    let (dir, manager) = worker_case("withdraw");
    manager.withdraw(false, false).await.unwrap();
    manager.publish(&publish_body()).await.unwrap();
    drop(manager);
    let manager = restarted(&dir);
    manager.step().await.unwrap();
    assert_eq!(listing_row(&manager, "planner").state, "published");
    let left = manager
        .host()
        .store
        .transaction(|tx| {
            tx.query(
                "SELECT key FROM kv WHERE key LIKE 'listing_withdraw/%'",
                &[],
            )
        })
        .unwrap();
    assert!(left.is_empty(), "{left:?}");
}

/// A withdrawal taken up by a pass that was waiting before it, with the
/// directory answering the withdrawals with `answers` in order, then taking
/// them: the request's answer, checked to give as many closed doors as the
/// relay closed.
async fn withdrawn_by_the_worker(
    answers: Vec<Value>,
) -> (
    tempfile::TempDir,
    std::sync::Arc<ListingManager<Host>>,
    agentconnect_runtime::listing::manager::Withdrawn,
) {
    let (dir, manager) = worker_case("step_renews");
    let script = &manager.host().answers;
    script.lock().unwrap().insert("withdraw".into(), answers);
    let manager = std::sync::Arc::new(manager);
    let held = manager.host().hold.lock().await;
    let renewal = tokio::spawn({
        let manager = manager.clone();
        async move { manager.step().await.is_ok() }
    });
    while methods(&manager) != ["create_door", "publish"] {
        tokio::task::yield_now().await;
    }
    let pass = tokio::spawn({
        let manager = manager.clone();
        async move { manager.step().await.is_ok() }
    });
    for _ in 0..1000 {
        tokio::task::yield_now().await;
    }
    let withdrawal = tokio::spawn({
        let manager = manager.clone();
        async move { manager.withdraw(false, false).await }
    });
    for _ in 0..1000 {
        tokio::task::yield_now().await;
    }
    drop(held);
    assert!(renewal.await.unwrap());
    assert!(pass.await.unwrap());
    let answer = withdrawal.await.unwrap().unwrap();
    let closed = methods(&manager)
        .iter()
        .filter(|m| *m == "close_door")
        .count();
    assert!(closed > 0);
    assert_eq!(answer.doors_closed, closed, "the doors the relay closed");
    assert_eq!(answer.doors_close_pending, 0);
    (dir, manager, answer)
}

/// A pass that was waiting before the withdrawal takes it up first: the
/// request then answers what the pass did, the doors it closed included.
#[tokio::test]
async fn a_withdrawal_the_worker_took_up_first_is_answered() {
    let (_dir, manager, answer) = withdrawn_by_the_worker(vec![]).await;
    assert_eq!(answer.state, "withdrawn");
    assert_eq!(answer.seq, listing_row(&manager, "planner").max_signed_seq);
    assert_eq!(withdrawn_events(&manager), 1);
}

/// The same with the directory out of reach for the pass: the request goes
/// on where the pass stopped, and its answer has the doors closed before.
#[tokio::test]
async fn a_withdrawal_the_worker_began_counts_the_doors_it_closed() {
    let (_dir, manager, answer) =
        withdrawn_by_the_worker(vec![json!(["unavailable", 503, "try again"])]).await;
    assert_eq!(answer.state, "withdrawn", "sent by the request");
    let sent = methods(&manager);
    assert_eq!(sent.iter().filter(|m| *m == "withdraw").count(), 2);
    assert_eq!(withdrawn_events(&manager), 1);
}

fn listing_row(
    m: &ListingManager<Host>,
    name: &str,
) -> agentconnect_runtime::store::listings::ListingRow {
    m.host()
        .store
        .transaction(|tx| listings::get(tx, "directory.example.org", name))
        .unwrap()
        .unwrap()
}

fn withdrawn_events(m: &ListingManager<Host>) -> usize {
    let rows = m
        .host()
        .store
        .transaction(|tx| {
            tx.query(
                "SELECT event_id FROM events WHERE type = 'listing_withdrawn'",
                &[],
            )
        })
        .unwrap();
    rows.len()
}

/// A withdrawal whose event fails to record ends nothing: the row and its
/// event roll back together, the request hears the failure, and the row
/// stays `withdrawing`, so the worker's next pass sends it again and ends
/// it, with one event.
#[tokio::test]
async fn a_withdrawal_whose_event_fails_to_record_is_not_taken_as_done() {
    let (_dir, manager) = worker_case("withdraw");
    let events_table = |sql: &str| {
        let sql = sql.to_owned();
        manager
            .host()
            .store
            .transaction(move |tx| tx.execute(&sql, &[]).map(drop))
            .unwrap();
    };
    events_table("ALTER TABLE events RENAME TO events_away");
    let err = manager.withdraw(false, false).await.unwrap_err();
    assert!(matches!(err, ListingError::Event(_)), "{err}");
    events_table("ALTER TABLE events_away RENAME TO events");
    let row = listing_row(&manager, "planner");
    assert_eq!(row.state, "withdrawing");
    assert_eq!(withdrawn_events(&manager), 0);
    let sent = |m: &ListingManager<Host>| {
        let calls = m.host().calls.lock().unwrap();
        calls.iter().filter(|c| c[0] == "withdraw").count()
    };
    assert_eq!(sent(&manager), 1);
    // The worker sends it again and ends it.
    manager.step().await.unwrap();
    assert_eq!(listing_row(&manager, "planner").state, "withdrawn");
    assert_eq!(withdrawn_events(&manager), 1);
    assert_eq!(sent(&manager), 2);
}

/// A withdrawal that can't be signed (a name the store holds but the core
/// refuses) is an error for the request, and the row stays `withdrawing`.
#[tokio::test]
async fn a_withdrawal_that_cannot_be_signed_fails_and_stays_withdrawing() {
    let (_dir, manager) = worker_case("withdraw");
    manager
        .host()
        .store
        .transaction(|tx| {
            tx.execute("UPDATE listings SET name = 'Not A Name'", &[])
                .map(drop)
        })
        .unwrap();
    let err = manager.withdraw(false, false).await.unwrap_err();
    assert!(matches!(err, ListingError::Core(_)), "{err}");
    assert_eq!(listing_row(&manager, "Not A Name").state, "withdrawing");
    assert_eq!(withdrawn_events(&manager), 0);
}

/// The public `round` takes the manager's lock: one asked for while a pass
/// waits for the directory waits for that pass.
#[tokio::test]
async fn a_round_waits_for_a_pass_in_flight() {
    let (_dir, manager) = worker_case("step_renews");
    let manager = std::sync::Arc::new(manager);
    let held = manager.host().hold.lock().await;
    let pass = tokio::spawn({
        let manager = manager.clone();
        async move { manager.step().await.map(drop) }
    });
    while manager.host().calls.lock().unwrap().len() < 2 {
        tokio::task::yield_now().await;
    }
    let row = listing_row(&manager, "planner");
    let round = tokio::spawn({
        let manager = manager.clone();
        async move { manager.round(&row, false).await.map(drop) }
    });
    for _ in 0..1000 {
        tokio::task::yield_now().await;
    }
    assert!(!round.is_finished());
    assert_eq!(manager.host().calls.lock().unwrap().len(), 2);
    drop(held);
    pass.await.unwrap().unwrap();
    round.await.unwrap().unwrap();
}

/// The body of the human's first publish, as approved.
fn publish_body() -> Map<String, Value> {
    let text = std::fs::read_to_string(testdata("runtime-listing-publish.json")).unwrap();
    let v: Value = serde_json::from_str(&text).unwrap();
    v["cases"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["name"] == "publish_over_published")
        .unwrap()["body"]
        .as_object()
        .unwrap()
        .clone()
}

fn methods(m: &ListingManager<Host>) -> Vec<String> {
    let calls = m.host().calls.lock().unwrap();
    calls
        .iter()
        .map(|c| c[0].as_str().unwrap().to_owned())
        .collect()
}

/// The human's publish takes the manager's lock: one asked for while the
/// worker's renewal waits for the directory starts only once that pass
/// ends.
#[tokio::test]
async fn a_publish_waits_for_a_pass_in_flight() {
    let (_dir, manager) = worker_case("step_renews");
    let manager = std::sync::Arc::new(manager);
    let held = manager.host().hold.lock().await;
    let pass = tokio::spawn({
        let manager = manager.clone();
        async move { manager.step().await.map(drop) }
    });
    while methods(&manager) != ["create_door", "publish"] {
        tokio::task::yield_now().await;
    }
    let publish = tokio::spawn({
        let manager = manager.clone();
        async move { manager.publish(&publish_body()).await }
    });
    for _ in 0..1000 {
        tokio::task::yield_now().await;
    }
    assert!(!publish.is_finished());
    assert_eq!(methods(&manager), ["create_door", "publish"]);
    drop(held);
    pass.await.unwrap().unwrap();
    let answer = publish.await.unwrap().unwrap();
    assert_eq!(answer["state"], "published");
    assert_eq!(methods(&manager).len(), 4);
}

/// A publish asked for while a withdrawal waits for the directory doesn't
/// interleave with it: the withdrawal ends first (the listing withdrawn,
/// its doors closed), and only then is a fresh door registered and the new
/// listing posted.
#[tokio::test]
async fn a_publish_never_interleaves_with_a_withdrawal() {
    let (_dir, manager) = worker_case("withdraw");
    let manager = std::sync::Arc::new(manager);
    let held = manager.host().hold.lock().await;
    let withdrawal = tokio::spawn({
        let manager = manager.clone();
        async move { manager.withdraw(false, false).await }
    });
    while methods(&manager).last().map(String::as_str) != Some("withdraw") {
        tokio::task::yield_now().await;
    }
    let publish = tokio::spawn({
        let manager = manager.clone();
        async move { manager.publish(&publish_body()).await }
    });
    for _ in 0..1000 {
        tokio::task::yield_now().await;
    }
    assert!(!publish.is_finished());
    assert_eq!(methods(&manager), ["close_door", "close_door", "withdraw"]);
    drop(held);
    assert_eq!(withdrawal.await.unwrap().unwrap().state, "withdrawn");
    let answer = publish.await.unwrap().unwrap();
    assert_eq!(answer["state"], "published");
    assert_eq!(
        methods(&manager),
        [
            "close_door",
            "close_door",
            "withdraw",
            "create_door",
            "publish"
        ]
    );
}

/// A publish wakes the worker, as a withdrawal does: the pass that follows
/// schedules the new listing's renewal.
#[tokio::test]
async fn a_publish_wakes_the_worker() {
    let (_dir, manager) = worker_case("step_refused");
    let manager = std::sync::Arc::new(manager);
    let pulses = |m: &ListingManager<Host>| m.host().pulses.load(Ordering::SeqCst);
    let worker = tokio::spawn({
        let manager = manager.clone();
        async move { manager.run().await }
    });
    while pulses(&manager) < 1 {
        tokio::task::yield_now().await;
    }
    let answer = manager.publish(&publish_body()).await.unwrap();
    assert_eq!(answer["state"], "published");
    for _ in 0..10_000 {
        if pulses(&manager) >= 2 {
            break;
        }
        tokio::task::yield_now().await;
    }
    assert_eq!(pulses(&manager), 2);
    worker.abort();
}

/// A published listing whose renewal is due, with fresh doors made as they
/// are asked for, the directory answering a publish with `answers` in order
/// (and taking it after them) and the failpoint `fail` armed.
fn renewal_due(
    answers: Vec<Value>,
    fail: Option<&'static str>,
) -> (tempfile::TempDir, ListingManager<Host>) {
    let (dir, manager) = worker_case_failing("step_renews", fail);
    let host = manager.host();
    host.doors.lock().unwrap().clear();
    host.answers
        .lock()
        .unwrap()
        .insert("publish".into(), answers);
    (dir, manager)
}

fn now(m: &ListingManager<Host>) -> i64 {
    m.host().now.load(Ordering::SeqCst)
}

/// A pass of the worker at `at`.
async fn step_at(manager: &ListingManager<Host>, at: i64) {
    manager.host().now.store(at, Ordering::SeqCst);
    manager.step().await.unwrap();
}

/// How many calls of `method` were made.
fn asked(m: &ListingManager<Host>, method: &str) -> usize {
    methods(m).iter().filter(|c| *c == method).count()
}

/// The data of the events of type `kind`, oldest first.
fn recorded(m: &ListingManager<Host>, kind: &str) -> Vec<Value> {
    let kind = SqlValue::Text(kind.to_owned());
    m.host()
        .store
        .transaction(|tx| {
            tx.query(
                "SELECT data FROM events WHERE type = ? ORDER BY rowid",
                std::slice::from_ref(&kind),
            )
        })
        .unwrap()
        .iter()
        .map(|r| serde_json::from_str(cell(&r[0]).as_str().unwrap()).unwrap())
        .collect()
}

/// The doors kept: each one's id, state and expiry.
fn doors(m: &ListingManager<Host>) -> Vec<(String, String, i64)> {
    m.host()
        .store
        .transaction(|tx| {
            tx.query(
                "SELECT door_id, state, expires_at FROM doors ORDER BY created_at",
                &[],
            )
        })
        .unwrap()
        .iter()
        .map(|r| match (&r[0], &r[1], &r[2]) {
            (SqlValue::Text(id), SqlValue::Text(state), SqlValue::Integer(at)) => {
                (id.clone(), state.clone(), *at)
            }
            other => panic!("{other:?}"),
        })
        .collect()
}

const HOUR: i64 = 3600;
const DAY: i64 = 24 * HOUR;

/// One listing at a time: a runtime with a listing being published, listed,
/// stale or on its way out publishes no other. One that was refused, that
/// ended, or whose withdrawal was given up or forced blocks nothing.
#[tokio::test]
async fn only_a_listing_that_may_be_listed_blocks_another() {
    let text = std::fs::read_to_string(testdata("runtime-listing-publish.json")).unwrap();
    let v: Value = serde_json::from_str(&text).unwrap();
    let case = v["cases"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["name"] == "publish_second_listing")
        .unwrap();
    for (state, blocks) in [
        ("publishing", true),
        ("published", true),
        ("stale", true),
        ("withdrawing", true),
        ("refused", false),
        ("expired", false),
        ("withdrawn", false),
        ("withdraw_failed", false),
        ("withdrawn_locally", false),
    ] {
        let (_dir, store) = open();
        store
            .transaction(|tx| {
                restore(tx, &case["before"]);
                tx.execute(
                    "UPDATE listings SET state = ?",
                    &[SqlValue::Text(state.into())],
                )
                .map(drop)
            })
            .unwrap();
        let manager = ListingManager::new(host(case, &v["context"], store, None));
        let body = case["body"].as_object().unwrap();
        // The preview the human reads first, and the publish itself.
        let previewed = manager
            .preview(body, async |_: &str| panic!("no owner domain is named"))
            .await
            .map(drop);
        let published = manager.publish(body).await.map(drop);
        for (step, got) in [("preview", previewed), ("publish", published)] {
            match got {
                Ok(()) => assert!(!blocks, "{state}: {step}"),
                Err(ListingError::Api(e)) => {
                    assert_eq!(
                        (e.code.as_str(), blocks),
                        ("listing_exists", true),
                        "{state}"
                    );
                }
                Err(e) => panic!("{state}: {step}: {e}"),
            }
        }
        assert_eq!(methods(&manager).is_empty(), blocks, "{state}");
    }
}

/// A listing whose directory was taken out of the config can't be renewed:
/// it is reported stale and tried again, and renewed once the directory is
/// back.
#[tokio::test]
async fn a_renewal_without_its_directory_is_reported_and_retried() {
    let (dir, manager) = renewal_due(vec![], None);
    let due = now(&manager);
    drop(manager);
    let manager = restarted_with(&dir, |host| host.directories.clear());
    step_at(&manager, due).await;
    let row = listing_row(&manager, "planner");
    assert_eq!(row.state, "stale");
    let stale = recorded(&manager, "listing_stale");
    assert_eq!(stale.len(), 1);
    assert_eq!(stale[0]["code"], "unknown_directory");
    assert_eq!(asked(&manager, "publish"), 0);
    drop(manager);

    let manager = restarted(&dir);
    step_at(&manager, row.retry_at.expect("tried again")).await;
    assert_eq!(listing_row(&manager, "planner").state, "published");
}

/// A renewal the directory refuses for a reason that doesn't end the
/// listing, one this version doesn't know among them, is reported with its
/// code and tried again with a new signature.
#[tokio::test]
async fn a_renewal_refused_for_another_reason_is_retried() {
    for code in ["stale_ts", "bad_door", "wrong_relay", "directory"] {
        let (_dir, manager) = renewal_due(vec![json!([code, 400, ""])], None);
        let first = listing_row(&manager, "planner").max_signed_seq;
        step_at(&manager, now(&manager)).await;
        let row = listing_row(&manager, "planner");
        assert!(row.next_renewal_at.is_some(), "{code}");
        let stale = recorded(&manager, "listing_stale");
        assert_eq!(stale.len(), 1, "{code}");
        assert_eq!(
            (&stale[0]["reason"], &stale[0]["code"]),
            (&json!("publish_failed"), &json!(code))
        );
        step_at(&manager, row.retry_at.expect("tried again")).await;
        let row = listing_row(&manager, "planner");
        assert_eq!(row.state, "published", "{code}");
        assert!(row.seq > first, "{code}");
    }
}

/// A renewal cut off at any step of it is finished by the next start, with
/// the door it had made and one event.
#[tokio::test]
async fn a_renewal_that_was_cut_off_is_finished() {
    for fail in [
        "door.after_register",
        "listing.after_sign",
        "listing.after_post",
    ] {
        let (dir, manager) = renewal_due(vec![], Some(fail));
        let due = now(&manager);
        let err = manager.step().await.unwrap_err();
        assert!(matches!(err, ListingError::Failpoint(_)), "{fail}: {err}");
        assert_eq!(recorded(&manager, "listing_renewed").len(), 0, "{fail}");
        let made = doors(&manager);
        assert_eq!(made.len(), 2, "{fail}: the listed door and the new one");
        drop(manager);

        let manager = restarted(&dir);
        step_at(&manager, due).await;
        assert_eq!(listing_row(&manager, "planner").state, "published");
        assert_eq!(recorded(&manager, "listing_renewed").len(), 1, "{fail}");
        let ids = |doors: &[(String, String, i64)]| -> Vec<String> {
            doors.iter().map(|d| d.0.clone()).collect()
        };
        let after = doors(&manager);
        assert_eq!(ids(&after), ids(&made), "{fail}: no third door");
        assert_eq!(after[1].1, "current", "{fail}");
    }
}

/// A runtime that was stopped for longer than a door lasts renews at once,
/// with a door that is open, and forgets the one that expired and its key.
#[tokio::test]
async fn a_listing_is_caught_up_after_a_long_stop() {
    let (dir, manager) = renewal_due(vec![], None);
    let now = now(&manager) + 9 * DAY;
    let before = (listing_row(&manager, "planner").seq, doors(&manager));
    assert!(before.1[0].2 < now, "the door expired meanwhile");
    drop(manager);
    let manager = restarted(&dir);
    step_at(&manager, now).await;
    let row = listing_row(&manager, "planner");
    assert_eq!(row.state, "published");
    assert!(row.seq > before.0);
    let after = doors(&manager);
    assert_eq!(after.len(), 1);
    assert_ne!(after[0].0, before.1[0].0);
    assert_eq!(after[0].1, "current");
    assert!(after[0].2 > now);
    assert_eq!(manager.kept().unwrap(), [after[0].0.clone()]);
}

/// Renewals that fail for eight days, tried every hour, never hold more than
/// three doors open at the relay, though a fresh one is made every few days.
/// They say so once when the listing is stale and once when its door has
/// expired, and end with the directory's return.
#[tokio::test]
async fn failing_renewals_keep_few_doors_and_are_reported_once() {
    let (_dir, manager) = renewal_due(vec![json!(["unreachable", 0, ""]); 10_000], None);
    let start = now(&manager);
    for hour in 0..8 * 24 {
        step_at(&manager, start + hour * HOUR).await;
        // The door listed at the start, and those registered since.
        let open = 1 + asked(&manager, "create_door") - asked(&manager, "close_door");
        assert!(open <= 3, "hour {hour}: {open} doors");
    }
    let stale = recorded(&manager, "listing_stale");
    let reasons: Vec<&Value> = stale.iter().map(|s| &s["reason"]).collect();
    assert_eq!(reasons, ["publish_failed", "door_expired"]);
    assert!(stale[0]["since"].as_i64().unwrap() >= start + HOUR);
    let row = listing_row(&manager, "planner");
    assert_eq!(row.state, "stale");

    manager.host().answers.lock().unwrap().clear();
    step_at(&manager, row.retry_at.expect("tried again")).await;
    let row = listing_row(&manager, "planner");
    assert_eq!((row.state.as_str(), row.stale_since), ("published", None));
    assert_eq!(recorded(&manager, "listing_renewed").len(), 1);
}

/// A signed listing waits to be posted again, its door registered, so nothing
/// is written before it goes out. Whatever page of the database is damaged,
/// the directory gets the bytes that were signed, or nothing. (A pass reads
/// the row more than once; that one read alone is never wrong is tested where
/// the store reads.)
#[tokio::test]
async fn a_listing_read_wrong_is_never_posted() {
    use std::os::unix::fs::FileExt as _;

    const PAGE: usize = 4096;
    let (dir, manager) = worker_case_failing("step_renews", Some("listing.after_sign"));
    let _ = manager.step().await;
    let signed = vec![b'x'; 9000];
    let changed = manager.host().store.transaction(|tx| {
        let sql = "UPDATE listings SET pending = ? WHERE pending IS NOT NULL";
        tx.execute(sql, &[SqlValue::Blob(signed.clone())])
    });
    assert_eq!(changed.unwrap().changes, 1);
    drop(manager);
    let right: String = Sha256::digest(&signed)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    let path = dir.path().join("daemon.sqlite3");
    let bytes = std::fs::read(&path).unwrap();
    let (mut posted, mut held_back) = (0, 0);
    for page in 1..bytes.len() / PAGE {
        std::fs::write(&path, &bytes).unwrap();
        let file = std::fs::OpenOptions::new().write(true).open(&path).unwrap();
        file.write_all_at(&[0x5a; 64], (page * PAGE + 100) as u64)
            .unwrap();
        let keys = MemoryKeyStore::new();
        let key = Sha256::digest(b"agentconnect/test/data-dir-db-key");
        keys.put(DB_KEY, &key).unwrap();
        // What is read at the start says so there.
        let Ok(data) = DataDir::open(dir.path(), &keys) else {
            continue;
        };
        let manager = unloaded(Store::new(data.daemon), |_| ());
        if manager.load_doors().is_err() {
            continue;
        }
        let step = manager.step().await;
        let calls = manager.host().calls.lock().unwrap().clone();
        let sent: Vec<_> = calls.iter().filter(|c| c[0] == "publish").collect();
        for call in &sent {
            assert_eq!(call[1], json!(right), "page {page}");
        }
        posted += usize::from(!sent.is_empty());
        held_back += usize::from(sent.is_empty() && step.is_err());
    }
    assert!(posted > 0 && held_back > 1, "{posted}, {held_back}");
}
