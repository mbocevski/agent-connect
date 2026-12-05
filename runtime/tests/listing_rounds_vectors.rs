//! Contract vector `testdata/runtime-listing-rounds.json`: one round of the
//! owner's listing in the Rust runtime (`listing::manager`) does what the
//! Python runtime's `ListingManager._round` does, case by case on the same
//! copy of the data-directory fixture, with the relay's and the directory's
//! answers scripted. Each case compares the calls made, the fresh doors, the
//! `listings` and `doors` tables after, the events recorded (with their
//! ids), the door keys kept, the close backoff, and the outcome or the
//! error. The Python side is `daemon/tests/test_discovery_vectors.py`.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use agentconnect_core::Identity;
use agentconnect_core::encoding::{b64, b64_decode};
use agentconnect_core::knock::Door;
use agentconnect_core::rng::Rng;
use agentconnect_runtime::config::DirectoryConfig;
use agentconnect_runtime::data_dir::{DB_KEY, DataDir};
use agentconnect_runtime::directory::DirectoryError;
use agentconnect_runtime::emit::Recording;
use agentconnect_runtime::inbound::Failure;
use agentconnect_runtime::listing::manager::{ListingError, ListingHost, ListingManager};
use agentconnect_runtime::platform::{
    FailpointError, KeyStore, MemoryKeyStore, SqlCipherStorage, SqlValue, Tx,
};
use agentconnect_runtime::pyjson::Json;
use agentconnect_runtime::relay::RelayError;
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
    let keys = MemoryKeyStore::new();
    keys.put(
        DB_KEY,
        &Sha256::digest(b"agentconnect/test/data-dir-db-key"),
    )
    .unwrap();
    let data = DataDir::open(dir.path(), &keys).unwrap();
    (dir, Store::new(data.daemon))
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
    now: i64,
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
            a if a[0] == "not_connected" => {
                Err(RelayError::NotConnected(a[1].as_str().unwrap().into()))
            }
            a => Err(RelayError::Refused {
                code: a[0].as_str().unwrap().into(),
                detail: a[1].as_str().unwrap().into(),
                current_epoch: None,
                retry_after: None,
            }),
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
        self.now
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

    fn pulse(&self) {}
}

impl ListingHost for Host {
    type Storage = SqlCipherStorage;

    fn store(&self) -> &Store<SqlCipherStorage> {
        &self.store
    }

    fn now(&self) -> i64 {
        self.now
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
        let made = self.doors.lock().unwrap().remove(0);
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
        match Self::directory(&answer) {
            Some(e) => Err(e),
            None => Ok(answer.as_object().cloned().unwrap_or_default()),
        }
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
    let v = vectors();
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
        let (directory, listing) = match &case["before"]["listings"][0] {
            Value::Array(r) => (r[0].as_str().unwrap(), r[1].as_str().unwrap()),
            _ => panic!("{name}: no listing"),
        };
        let row = manager
            .host()
            .store
            .transaction(|tx| listings::get(tx, directory, listing))
            .unwrap()
            .unwrap();
        let interactive = case["interactive"].as_bool().unwrap();
        match manager.round(&row, interactive).await {
            Ok(outcome) => assert_eq!(json!(outcome.as_str()), case["outcome"], "{name}"),
            Err(ListingError::Api(e)) => assert_eq!(
                json!({"status": e.status, "code": e.code, "message": e.message}),
                case["error"],
                "{name}"
            ),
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
        assert_eq!(json!(manager.kept()), case["kept"], "{name}: keys kept");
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
        now: context["now"].as_i64().unwrap(),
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
