//! Contract vector `testdata/runtime-introductions.json`: the Python runtime's
//! `IntroductionService` (`agentconnect.runtime.introductions`, ADR-007
//! Decision 5) and `agentconnect_runtime::introductions` answer the same, make
//! the same calls to the rest of the runtime in the same order, and leave the
//! same `introductions` and `introductions/` kv rows, step by step, on the
//! same copy of the data-directory fixture, with introductions signed by real
//! clients. The host here answers each call as the Python's stand-in did, and
//! refuses one it didn't make.

use std::collections::VecDeque;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use agentconnect_core::encoding::b64;
use agentconnect_core::introduction::Origin;
use agentconnect_core::rng::Rng;
use agentconnect_runtime::admissions::Instance;
use agentconnect_runtime::data_dir::{DB_KEY, DataDir};
use agentconnect_runtime::errors::ApiError;
use agentconnect_runtime::introductions::{
    self, Asker, DecidingHost, IntroductionError, Introductions, IntroductionsHost, Kept, Leaf,
    Member, Sender,
};
use agentconnect_runtime::platform::{
    KeyStore, MemoryKeyStore, SqlCipherStorage, SqlValue, StorageError, Tx,
};
use agentconnect_runtime::pyjson::Json;
use agentconnect_runtime::store::Store;
use agentconnect_runtime::tokens::{Human, HumanDigest};
use agentconnect_runtime::trust::Introduced;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

const TABLES: [(&str, &str); 2] = [
    ("introductions", "ORDER BY intro_id"),
    ("kv", "WHERE key LIKE 'introductions/%' ORDER BY key"),
];

fn testdata(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../testdata")
        .join(name)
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

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn cell(v: &SqlValue) -> Value {
    match v {
        SqlValue::Null => Value::Null,
        SqlValue::Integer(n) => json!(n),
        SqlValue::Text(s) => json!(s),
        SqlValue::Blob(b) => json!({"hex": hex(b)}),
        other => panic!("a column these tables don't hold: {other:?}"),
    }
}

fn sql_value(v: &Value) -> SqlValue {
    match v {
        Value::Null => SqlValue::Null,
        Value::Bool(b) => SqlValue::Integer(i64::from(*b)),
        Value::Number(n) => SqlValue::Integer(n.as_i64().unwrap()),
        Value::String(s) => SqlValue::Text(s.clone()),
        other => panic!("a setup value: {other}"),
    }
}

fn tables(tx: &dyn Tx) -> Value {
    let mut out = serde_json::Map::new();
    for (table, rest) in TABLES {
        let rows = tx
            .query(&format!("SELECT * FROM {table} {rest}"), &[])
            .unwrap();
        out.insert(
            table.into(),
            Value::Array(
                rows.iter()
                    .map(|r| Value::Array(r.iter().map(cell).collect()))
                    .collect(),
            ),
        );
    }
    Value::Object(out)
}

/// The tables' SHA-256 as the Python takes it: over their compact JSON,
/// keys sorted, non-ASCII escaped.
fn digest(tables: &Value) -> Value {
    let mut names: Vec<&String> = tables.as_object().unwrap().keys().collect();
    names.sort();
    let body: Vec<String> = names
        .iter()
        .map(|n| format!("{}:{}", json!(n), tables[n.as_str()]))
        .collect();
    let text = format!("{{{}}}", body.join(","));
    let ascii: String = text
        .chars()
        .flat_map(|c| {
            if c.is_ascii() {
                vec![c.to_string()]
            } else {
                let mut units = [0_u16; 2];
                c.encode_utf16(&mut units)
                    .iter()
                    .map(|u| format!("\\u{u:04x}"))
                    .collect()
            }
        })
        .collect();
    let hash = Sha256::digest(ascii.as_bytes());
    json!(hex(&hash))
}

fn s(v: &Value) -> String {
    v.as_str().unwrap().to_owned()
}

fn api(v: &Value) -> ApiError {
    ApiError::new(
        u16::try_from(v["status"].as_u64().unwrap()).unwrap(),
        v["code"].as_str().unwrap(),
        "refused",
    )
}

/// The host: each call answered as the Python's stand-in answered it, in
/// the order it was made.
struct Replay {
    store: Store<SqlCipherStorage>,
    me: String,
    now: Mutex<i64>,
    active: Mutex<bool>,
    calls: Mutex<VecDeque<Value>>,
}

impl Replay {
    fn call(&self, op: &str, args: Value) -> Value {
        let expected = self
            .calls
            .lock()
            .unwrap()
            .pop_front()
            .unwrap_or_else(|| panic!("a call the Python didn't make: {op} {args}"));
        assert_eq!(
            (expected[0].as_str().unwrap(), &expected[1]),
            (op, &args),
            "the call made, against the Python's"
        );
        expected[2].clone()
    }
}

impl DecidingHost for Replay {
    fn now(&self) -> i64 {
        *self.now.lock().unwrap()
    }

    fn me(&self) -> String {
        self.me.clone()
    }

    fn rules_active(&self) -> bool {
        *self.active.lock().unwrap()
    }

    fn members(&self, _: &dyn Tx, group_id: &str) -> Result<Vec<Member>, StorageError> {
        let rows = self.call("members", json!([group_id]));
        Ok(rows
            .as_array()
            .unwrap()
            .iter()
            .map(|m| Member {
                identity: s(&m["identity"]),
                instances: m["instances"].as_array().unwrap().iter().map(s).collect(),
            })
            .collect())
    }

    /// The Python asked whether the identity is verified, and the recorded
    /// members say so of each.
    fn confirmed(
        &self,
        _: &dyn Tx,
        group_id: &str,
        instance: &Instance,
    ) -> Result<bool, StorageError> {
        let rows = self.call("members", json!([group_id]));
        Ok(rows
            .as_array()
            .unwrap()
            .iter()
            .any(|m| m["identity"] == instance.identity.as_str() && m["verified"] == true))
    }

    fn group_status(&self, _: &dyn Tx, group_id: &str) -> Result<Option<String>, StorageError> {
        Ok(self
            .call("group_status", json!([group_id]))
            .as_str()
            .map(str::to_owned))
    }

    fn told(
        &self,
        _: &mut dyn Tx,
        kind: &str,
        cause: &str,
        data: &Json,
    ) -> Result<Option<Json>, StorageError> {
        let event = self.call("told", json!([kind, cause, Value::from(data)]));
        Ok((!event.is_null()).then(|| Json::from(&event)))
    }

    fn notify_soon(&self, events: Vec<Json>) {
        let events: Vec<Value> = events.iter().map(Value::from).collect();
        self.call("notify_soon", json!([events]));
    }
}

impl IntroductionsHost for Replay {
    fn audit_drop(
        &self,
        _: &mut dyn Tx,
        group_id: &str,
        sender: &str,
        reason: &str,
    ) -> Result<(), StorageError> {
        self.call("audit_drop", json!([group_id, sender, reason]));
        Ok(())
    }

    fn refuse_if_ending(&self, group_id: &str) -> Result<(), ApiError> {
        let refused = self.call("refuse_if_ending", json!([group_id]));
        if refused.is_null() {
            Ok(())
        } else {
            Err(api(&refused))
        }
    }

    fn is_stale(&self, group_id: &str) -> bool {
        self.call("is_stale", json!([group_id])).as_bool().unwrap()
    }

    fn require_rules_active(&self) -> Result<(), ApiError> {
        let refused = self.call("require_rules_active", json!([]));
        if refused.is_null() {
            Ok(())
        } else {
            Err(api(&refused))
        }
    }

    fn create_introduction(
        &self,
        group_id: &[u8],
        recipient: &str,
        introduced: &str,
        issued_at: u64,
        lifetime_secs: u64,
        origin: Origin,
    ) -> Result<Vec<u8>, String> {
        let made = self.call(
            "create_introduction",
            json!([
                b64(group_id),
                recipient,
                introduced,
                issued_at,
                lifetime_secs,
                origin.as_str()
            ]),
        );
        match made["hex"].as_str() {
            Some(h) => Ok(unhex(h)),
            None => Err(made["kind"].as_str().unwrap().to_owned()),
        }
    }

    fn inner(&self, kind: &str, body: &Json, to: &[String], origin: &str, hop: i64) -> Json {
        Json::from(&self.call("inner", json!([kind, Value::from(body), to, origin, hop])))
    }

    fn msg_id(&self) -> String {
        s(&self.call("msg_id", json!([])))
    }

    fn enqueue_app(
        &self,
        _: &mut dyn Tx,
        group_id: &str,
        inner: &Json,
        msg_id: &str,
    ) -> Result<(), StorageError> {
        self.call("enqueue_app", json!([group_id, Value::from(inner), msg_id]));
        Ok(())
    }

    fn transaction(
        &self,
        f: &mut dyn FnMut(&mut dyn Tx) -> Result<(), StorageError>,
    ) -> Result<(), StorageError> {
        self.store.transaction(|tx| f(tx))
    }
}

fn introduced(v: &Value) -> Introduced {
    Introduced {
        intro_id: s(&v["intro_id"]),
        introducer: s(&v["introducer"]),
        origin: s(&v["origin"]),
        verified: v["verified"].as_bool().unwrap(),
        eligible: v["eligible"].as_bool().unwrap(),
    }
}

fn introduced_out(i: &Introduced) -> Value {
    json!({
        "intro_id": i.intro_id,
        "introducer": i.introducer,
        "origin": i.origin,
        "verified": i.verified,
        "eligible": i.eligible,
    })
}

fn kept_out(k: Option<Kept>) -> Value {
    k.map_or(json!({}), |k| {
        json!({"introducer": k.introducer, "intro_id": k.intro_id, "intro_group": k.intro_group})
    })
}

/// How a step stopped: refused as the local API refuses, or otherwise.
#[derive(Debug)]
enum Failed {
    Api(u16, String, String),
    Other(#[allow(dead_code, reason = "shown when a step fails")] StorageError),
}

impl From<StorageError> for Failed {
    fn from(e: StorageError) -> Self {
        Self::Other(e)
    }
}

impl From<IntroductionError> for Failed {
    fn from(e: IntroductionError) -> Self {
        match e {
            IntroductionError::Api(e) => Self::Api(e.status, e.code, e.message),
            IntroductionError::Storage(e) => Self::Other(e),
        }
    }
}

fn in_tx<R>(
    h: &Replay,
    f: impl FnOnce(&mut dyn Tx) -> Result<R, StorageError>,
) -> Result<R, StorageError> {
    h.store.transaction(f)
}

/// One step through the Rust, and what it answered as the vectors keep it.
fn step(
    h: &Replay,
    intros: &mut Introductions,
    human: &Human<'_>,
    st: &Value,
) -> Result<Value, Failed> {
    let a = &st["args"];
    let text = |i: usize| a[i].as_str().unwrap();
    Ok(match st["op"].as_str().unwrap() {
        "tick" | "end" => Value::Null,
        "world" => {
            *h.active.lock().unwrap() = a[0].as_bool().unwrap();
            Value::Null
        }
        "sql" => {
            let params: Vec<SqlValue> = a[1].as_array().unwrap().iter().map(sql_value).collect();
            in_tx(h, |tx| tx.execute(text(0), &params).map(drop))?;
            Value::Null
        }
        "receive" => {
            let sender = Sender {
                identity: s(&a[1]["identity"]),
                instance_id_hex: s(&a[1]["instance_id_hex"]),
                signature_key: a[1]["signature_key"]["hex"].as_str().map(unhex),
            };
            let inner = Json::from(&a[2]);
            in_tx(h, |tx| intros.on_message(h, tx, text(0), &sender, &inner))?;
            // What a call counted is its own, never earlier calls' too,
            // collected or not: one arrival and one audit stamp at most.
            assert!(intros.taken().len() <= 2);
            Value::Null
        }
        "candidates" => {
            let got = in_tx(h, |tx| {
                introductions::candidates(
                    h,
                    tx,
                    text(0),
                    a[1].as_i64().unwrap(),
                    a[2].as_i64().unwrap(),
                )
            })?;
            Value::Array(got.iter().map(introduced_out).collect())
        }
        "used_by" => {
            let got = in_tx(h, |tx| introductions::used_by(h, tx, a[0].as_str()))?;
            Value::Array(got.iter().map(introduced_out).collect())
        }
        "pick" => {
            let shown: Vec<Introduced> = a[1].as_array().unwrap().iter().map(introduced).collect();
            in_tx(h, |tx| introductions::pick(tx, text(0), &shown))?
                .as_ref()
                .map_or(Value::Null, introduced_out)
        }
        "use" => {
            let intro = introduced(&a[0]);
            kept_out(Some(in_tx(h, |tx| {
                introductions::use_introduction(h, tx, &intro, text(1))
            })?))
        }
        "kept" => kept_out(in_tx(h, |tx| introductions::kept(tx, a[0].as_str()))?),
        "void_instances" => {
            let leaves: Vec<Leaf> = a[1]
                .as_array()
                .unwrap()
                .iter()
                .map(|l| Leaf {
                    identity: s(&l["identity"]),
                    instance_id_hex: s(&l["instance_id_hex"]),
                })
                .collect();
            in_tx(h, |tx| introductions::void_instances(tx, text(0), &leaves))?;
            Value::Null
        }
        "void_from" => json!(in_tx(h, |tx| introductions::void_from(
            tx,
            text(0),
            text(1)
        ))?),
        "purge" => {
            in_tx(h, |tx| introductions::purge(tx, a[0].as_i64().unwrap()))?;
            Value::Null
        }
        "agent_allowed" => json!(in_tx(h, |tx| introductions::agent_allowed(tx, text(0)))?),
        "allow_agent" => Value::from(&introductions::allow_agent(
            human,
            h,
            text(0),
            a[1].as_bool().unwrap(),
        )?),
        "introduce" => {
            let asker = match text(2) {
                "human" => Asker::Human(human),
                _ => Asker::Agent,
            };
            Value::from(&introductions::introduce(
                h,
                asker,
                text(0),
                text(1),
                a[3].as_bool().unwrap(),
            )?)
        }
        other => panic!("an operation the vectors don't have: {other}"),
    })
}

#[test]
fn the_introductions_are_the_pythons_step_by_step() {
    let v: Value = serde_json::from_str(
        &std::fs::read_to_string(testdata("runtime-introductions.json")).unwrap(),
    )
    .unwrap();
    let (_dir, store) = open();
    store
        .transaction(|tx| {
            for row in v["setup"].as_array().unwrap() {
                let params: Vec<SqlValue> =
                    row[1].as_array().unwrap().iter().map(sql_value).collect();
                tx.execute(row[0].as_str().unwrap(), &params)?;
            }
            Ok(())
        })
        .unwrap();
    let host = Replay {
        store,
        me: s(&v["me"]),
        now: Mutex::new(v["start"].as_i64().unwrap()),
        active: Mutex::new(true),
        calls: Mutex::new(VecDeque::new()),
    };
    let token = b64(&Rng::for_test("introductions/human").array::<32>().unwrap());
    let human = HumanDigest::for_tests(&token).admit(&token).unwrap();
    let mut intros = Introductions::new();
    let steps = v["steps"].as_array().unwrap();
    assert!(steps.len() > 200);
    for (i, st) in steps.iter().enumerate() {
        *host.now.lock().unwrap() = st["now"].as_i64().unwrap();
        *host.calls.lock().unwrap() = st["calls"].as_array().unwrap().iter().cloned().collect();
        let got = step(&host, &mut intros, &human, st);
        match (&got, st["error"].as_str()) {
            (Ok(value), None) => assert_eq!(value, &st["result"], "step {i}: {st}"),
            (Err(Failed::Api(status, code, message)), Some("ApiError")) => {
                assert_eq!(
                    (u64::from(*status), code.as_str()),
                    (st["status"].as_u64().unwrap(), st["code"].as_str().unwrap()),
                    "step {i}: {st}"
                );
                // A core refusal's answer names its kind, never its text.
                if let Some(want) = st["message"].as_str() {
                    assert_eq!(message, want, "step {i}: {st}");
                }
            }
            (Err(Failed::Other(_)), Some(e)) if e != "ApiError" => {}
            (got, want) => panic!("step {i}: {got:?}, the Python: {want:?}: {st}"),
        }
        let left: Vec<Value> = host.calls.lock().unwrap().drain(..).collect();
        assert!(
            left.is_empty(),
            "step {i}: calls the Rust didn't make: {left:?}"
        );
        let rows = host.store.transaction(|tx| Ok(tables(tx))).unwrap();
        assert_eq!(digest(&rows), st["digest"], "step {i}: the tables' digest");
        if let Some(expected) = st.get("tables") {
            assert_eq!(&rows, expected, "step {i}: tables");
        }
    }
}
