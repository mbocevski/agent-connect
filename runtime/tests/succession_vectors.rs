//! Contract vector `testdata/runtime-succession.json`: the Python runtime's
//! `SuccessionService` (`agentconnect.runtime.succession`, ADR-008) and
//! `agentconnect_runtime::succession` answer the same, make the same calls to
//! the rest of the runtime in the same order, and leave the same
//! `succession_votes` and `succession/` kv rows, step by step, on the same
//! copy of the data-directory fixture, with votes signed by real identities
//! under real policies. The host here answers each call as the Python's
//! stand-in did, and refuses one it didn't make.

use std::collections::VecDeque;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use agentconnect_core::encoding::b64;
use agentconnect_core::rng::Rng;
use agentconnect_runtime::data_dir::{DB_KEY, DataDir};
use agentconnect_runtime::errors::ApiError;
use agentconnect_runtime::platform::{
    KeyStore, MemoryKeyStore, SqlCipherStorage, SqlValue, StorageError, Tx,
};
use agentconnect_runtime::pyjson::Json;
use agentconnect_runtime::store::Store;
use agentconnect_runtime::succession::{self, Sender, Succession, SuccessionError, SuccessionHost};
use agentconnect_runtime::tokens::{Human, HumanDigest};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

const TABLES: [(&str, &str); 2] = [
    ("succession_votes", "ORDER BY group_id, voter, old_owner"),
    ("kv", "WHERE key LIKE 'succession/%' ORDER BY key"),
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
/// keys sorted (the rows are arrays, so only the table names are keys).
fn digest(tables: &Value) -> Value {
    let mut names: Vec<&String> = tables.as_object().unwrap().keys().collect();
    names.sort();
    let body: Vec<String> = names
        .iter()
        .map(|n| format!("{}:{}", json!(n), tables[n.as_str()]))
        .collect();
    let text = format!("{{{}}}", body.join(","));
    json!(hex(&Sha256::digest(text.as_bytes())))
}

fn api(v: &Value) -> ApiError {
    ApiError::new(
        u16::try_from(v["status"].as_u64().unwrap()).unwrap(),
        v["code"].as_str().unwrap(),
        v["message"].as_str().unwrap(),
    )
}

/// The host: each call answered as the Python's stand-in answered it, in
/// the order it was made.
struct Replay {
    store: Store<SqlCipherStorage>,
    me: String,
    instance: String,
    now: Mutex<i64>,
    calls: Mutex<VecDeque<Value>>,
    /// The votes whose voter was told that they no longer count, which the
    /// Python never told: by the step they ended in.
    voided: Mutex<Vec<Value>>,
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

    fn refusal(&self, op: &str, args: Value) -> Result<(), ApiError> {
        let refused = self.call(op, args);
        if refused.is_null() {
            Ok(())
        } else {
            Err(api(&refused))
        }
    }
}

impl SuccessionHost for Replay {
    fn now(&self) -> i64 {
        *self.now.lock().unwrap()
    }

    fn me(&self) -> String {
        self.me.clone()
    }

    fn instance_id_hex(&self) -> String {
        self.instance.clone()
    }

    fn policy(&self, group_id: &str) -> Result<Vec<u8>, StorageError> {
        Ok(self
            .call("policy", json!([group_id]))
            .as_str()
            .unwrap()
            .as_bytes()
            .to_vec())
    }

    // Not in the recorded calls: nobody in the cases is in a browser.
    fn only_in_browsers(&self, _: &str, _: &str) -> Result<bool, StorageError> {
        Ok(false)
    }

    fn audit(
        &self,
        _: &mut dyn Tx,
        group_id: &str,
        sender: &str,
        decision: &str,
        reason: &str,
    ) -> Result<(), StorageError> {
        self.call("audit", json!([group_id, sender, decision, reason]));
        Ok(())
    }

    fn told(
        &self,
        _: &mut dyn Tx,
        group_id: &str,
        kind: &str,
        cause: &str,
        data: &Json,
    ) -> Result<Option<Json>, StorageError> {
        if kind == succession::VOID {
            self.voided.lock().unwrap().push(Value::from(data));
            return Ok(None);
        }
        let event = self.call("told", json!([group_id, kind, cause, Value::from(data)]));
        Ok((!event.is_null()).then(|| Json::from(&event)))
    }

    fn notify_soon(&self, events: Vec<Json>) {
        let events: Vec<Value> = events.iter().map(Value::from).collect();
        self.call("notify_soon", json!([events]));
    }

    fn emit(&self, group_id: &str, kind: &str, data: &Json) -> Result<(), StorageError> {
        self.call("emit", json!([group_id, kind, Value::from(data)]));
        Ok(())
    }

    fn wake_groups(&self) {
        self.call("wake_groups", json!([]));
    }

    fn enqueue_commit(
        &self,
        _: &mut dyn Tx,
        group_id: &str,
        intent: &Json,
    ) -> Result<(), StorageError> {
        self.call("enqueue_commit", json!([group_id, Value::from(intent)]));
        Ok(())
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

    fn msg_id(&self) -> String {
        self.call("msg_id", json!([])).as_str().unwrap().to_owned()
    }

    fn inner(&self, kind: &str, body: &Json, to: &[String], origin: &str, hop: i64) -> Json {
        Json::from(&self.call("inner", json!([kind, Value::from(body), to, origin, hop])))
    }

    fn refuse_if_ending(&self, group_id: &str) -> Result<(), ApiError> {
        self.refusal("refuse_if_ending", json!([group_id]))
    }

    fn group_or_raise(&self, group_id: &str) -> Result<(), ApiError> {
        self.refusal("group_or_raise", json!([group_id]))
    }

    fn sign_vote(
        &self,
        policy: &[u8],
        group_id: &[u8],
        new_owner: &str,
        issued_at: u64,
        lifetime_secs: u64,
    ) -> Result<Vec<u8>, String> {
        let signed = self.call(
            "sign_vote",
            json!([
                String::from_utf8(policy.to_vec()).unwrap(),
                b64(group_id),
                new_owner,
                issued_at,
                lifetime_secs
            ]),
        );
        match signed["hex"].as_str() {
            Some(h) => Ok(unhex(h)),
            None => Err(signed["error"].as_str().unwrap().to_owned()),
        }
    }

    fn transaction(
        &self,
        f: &mut dyn FnMut(&mut dyn Tx) -> Result<(), StorageError>,
    ) -> Result<(), StorageError> {
        self.store.transaction(|tx| f(tx))
    }
}

/// How a step stopped: refused as the local API refuses, nothing to commit,
/// or otherwise.
#[derive(Debug)]
enum Failed {
    Api(u16, String, String),
    Unchanged,
    Other(#[allow(dead_code, reason = "shown when a step fails")] StorageError),
}

impl From<StorageError> for Failed {
    fn from(e: StorageError) -> Self {
        Self::Other(e)
    }
}

impl From<SuccessionError> for Failed {
    fn from(e: SuccessionError) -> Self {
        match e {
            SuccessionError::Api(e) => Self::Api(e.status, e.code, e.message),
            SuccessionError::Storage(e) => Self::Other(e),
        }
    }
}

fn in_tx<R>(
    h: &Replay,
    f: impl FnOnce(&mut dyn Tx) -> Result<R, StorageError>,
) -> Result<R, StorageError> {
    h.store.transaction(f)
}

fn votes_out(rows: &[agentconnect_runtime::store::succession::VoteRow]) -> Value {
    Value::Array(
        rows.iter()
            .map(|r| {
                json!({
                    "group_id": r.group_id,
                    "voter": r.voter,
                    "old_owner": r.old_owner,
                    "new_owner": r.new_owner,
                    "round": r.round,
                    "seq": r.seq,
                    "expires_at": r.expires_at,
                    "vote": {"hex": hex(&r.vote)},
                    "received_at": r.received_at,
                })
            })
            .collect(),
    )
}

#[allow(
    clippy::cast_precision_loss,
    reason = "a time in seconds, as the Python's float() of it"
)]
fn as_float(at: Option<i64>) -> Value {
    at.map_or(Value::Null, |t| json!(t as f64))
}

/// One step through the Rust, and what it answered as the vectors keep it.
fn step(h: &Replay, s: &mut Succession, human: &Human<'_>, st: &Value) -> Result<Value, Failed> {
    let a = &st["args"];
    let text = |i: usize| a[i].as_str().unwrap();
    Ok(match st["op"].as_str().unwrap() {
        "tick" | "end" | "world" => Value::Null,
        "sql" => {
            let params: Vec<SqlValue> = a[1]
                .as_array()
                .unwrap()
                .iter()
                .map(|v| SqlValue::Text(v.as_str().unwrap().to_owned()))
                .collect();
            in_tx(h, |tx| tx.execute(text(0), &params).map(drop))?;
            Value::Null
        }
        "receive" => {
            let sender = Sender {
                identity: text(1).to_owned(),
            };
            let inner = Json::from(&a[2]);
            in_tx(h, |tx| s.on_message(h, tx, text(0), &sender, &inner))?;
            Value::Null
        }
        "vote" => Value::from(&succession::vote(
            human,
            h,
            text(0),
            text(1),
            a[2].as_str(),
        )?),
        "withdraw" => json!(succession::withdraw(human, h, text(0))?),
        "present" => json!(succession::present(human, h, text(0))?),
        "status" => Value::from(&succession::status(human, h, text(0))?),
        // The Python answers these two as floats: `float(due)`.
        "check" => as_float(in_tx(h, |tx| succession::check(h, tx, text(0)))?),
        "quorum" => in_tx(h, |tx| succession::quorum(h, tx, text(0), None))?
            .map_or(Value::Null, |rows| votes_out(&rows)),
        "build_commit" => {
            let votes = in_tx(h, |tx| {
                succession::commit_votes(h, tx, text(0), &Json::from(&a[1]))
            })?
            .ok_or(Failed::Unchanged)?;
            json!({
                "group_id": text(0),
                "votes": votes.iter().map(|v| json!({"hex": hex(v)})).collect::<Vec<_>>(),
            })
        }
        "commit_failed" => json!(in_tx(h, |tx| {
            succession::commit_failed(h, tx, text(0), &Json::from(&a[1]))
        })?),
        "recover" => {
            in_tx(h, |tx| succession::recover(tx))?;
            Value::Null
        }
        "after_commit" => {
            succession::after_commit(h, text(0), &a[1])?;
            Value::Null
        }
        "next_expiry" => as_float(in_tx(h, |tx| succession::next_expiry(tx))?),
        "purge" => {
            in_tx(h, |tx| succession::purge(tx, a[0].as_i64().unwrap()))?;
            Value::Null
        }
        other => panic!("an operation the vectors don't have: {other}"),
    })
}

#[test]
fn the_succession_is_the_pythons_step_by_step() {
    let v: Value = serde_json::from_str(
        &std::fs::read_to_string(testdata("runtime-succession.json")).unwrap(),
    )
    .unwrap();
    let (_dir, store) = open();
    let host = Replay {
        store,
        me: v["me"].as_str().unwrap().to_owned(),
        instance: v["instance"].as_str().unwrap().to_owned(),
        now: Mutex::new(v["start"].as_i64().unwrap()),
        calls: Mutex::new(VecDeque::new()),
        voided: Mutex::new(Vec::new()),
    };
    let token = b64(&Rng::for_test("succession/human").array::<32>().unwrap());
    let human = HumanDigest::for_tests(&token).admit(&token).unwrap();
    let mut s = Succession::new();
    let (mut told, mut later, mut rounds) = (Vec::new(), Vec::new(), json!({}));
    let steps = v["steps"].as_array().unwrap();
    assert!(steps.len() > 200);
    for (i, st) in steps.iter().enumerate() {
        *host.now.lock().unwrap() = st["now"].as_i64().unwrap();
        *host.calls.lock().unwrap() = st["calls"].as_array().unwrap().iter().cloned().collect();
        let got = step(&host, &mut s, &human, st);
        match (&got, st["error"].as_str()) {
            (Ok(value), None) => assert_eq!(value, &st["result"], "step {i}: {st}"),
            (Err(Failed::Api(status, code, message)), Some("ApiError")) => assert_eq!(
                (u64::from(*status), code.as_str(), message.as_str()),
                (
                    st["status"].as_u64().unwrap(),
                    st["code"].as_str().unwrap(),
                    st["message"].as_str().unwrap()
                ),
                "step {i}: {st}"
            ),
            (Err(Failed::Unchanged), Some("DaemonError")) => {}
            (Err(Failed::Other(_)), Some(e)) if e != "ApiError" && e != "DaemonError" => {}
            (got, want) => panic!("step {i}: {got:?}, the Python: {want:?}: {st}"),
        }
        for vote in host.voided.lock().unwrap().drain(..) {
            let previous = st["args"][1]["previous_policy"].as_str().unwrap();
            let previous: Value = serde_json::from_str(previous).unwrap();
            assert_eq!(vote["old_owner"], previous["owner"]);
            told.push(i);
        }
        let left: Vec<Value> = host.calls.lock().unwrap().drain(..).collect();
        assert!(
            left.is_empty(),
            "step {i}: calls the Rust didn't make: {left:?}"
        );
        if st["op"] == "world" {
            rounds = st["args"][1].clone();
        }
        let mut rows = host.store.transaction(|tx| Ok(tables(tx))).unwrap();
        if digest(&rows) != st["digest"] {
            // This identity's votes whose round ended go once the commit's
            // follow-up told the human, not at the next look as the Python's.
            for (group, policy) in rounds.as_object().unwrap() {
                let ended = [
                    SqlValue::Text(group.clone()),
                    SqlValue::Text(host.me.clone()),
                    SqlValue::Integer(policy["succession_round"].as_i64().unwrap_or(0)),
                ];
                let sql = "DELETE FROM succession_votes \
                           WHERE group_id = ? AND voter = ? AND round < ?";
                host.store
                    .transaction(|tx| tx.execute(sql, &ended))
                    .unwrap();
            }
            rows = host.store.transaction(|tx| Ok(tables(tx))).unwrap();
            later.push(i);
        }
        assert_eq!(digest(&rows), st["digest"], "step {i}: the tables' digest");
        if let Some(expected) = st.get("tables") {
            assert_eq!(&rows, expected, "step {i}: tables");
        }
    }
    // The owner's commit, and the owner's that hands the group over. Not the
    // successions, nor the round that a new world begins without a commit.
    assert_eq!(told, [161, 191]);
    assert_eq!(later, [230]);
}

/// A clock before 1970 is an error, as the Python's binding raises on it:
/// read as 0, every vote would look unexpired. Receiving a vote and checking
/// the kept ones again both stop, and nothing kept is dropped.
#[test]
fn a_clock_before_1970_is_an_error_not_an_unexpired_vote() {
    let v: Value = serde_json::from_str(
        &std::fs::read_to_string(testdata("runtime-succession.json")).unwrap(),
    )
    .unwrap();
    let (_dir, store) = open();
    let host = Replay {
        store,
        me: v["me"].as_str().unwrap().to_owned(),
        instance: v["instance"].as_str().unwrap().to_owned(),
        now: Mutex::new(v["start"].as_i64().unwrap()),
        calls: Mutex::new(VecDeque::new()),
        voided: Mutex::new(Vec::new()),
    };
    let token = b64(&Rng::for_test("succession/human").array::<32>().unwrap());
    let human = HumanDigest::for_tests(&token).admit(&token).unwrap();
    let mut s = Succession::new();
    let kept = |h: &Replay| {
        h.store
            .transaction(|tx| {
                let rows = tx.query("SELECT COUNT(*) FROM succession_votes", &[])?;
                Ok(matches!(rows[0][0], SqlValue::Integer(n) if n > 0))
            })
            .unwrap()
    };
    // The run until the first vote is kept.
    let steps = v["steps"].as_array().unwrap();
    let accepted = steps
        .iter()
        .find(|st| {
            *host.now.lock().unwrap() = st["now"].as_i64().unwrap();
            *host.calls.lock().unwrap() = st["calls"].as_array().unwrap().iter().cloned().collect();
            let _ = step(&host, &mut s, &human, st);
            st["op"] == "receive" && kept(&host)
        })
        .expect("a vote is kept");
    let group = accepted["args"][0].as_str().unwrap();
    let policy = accepted["calls"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c[0] == "policy")
        .unwrap()
        .clone();
    *host.now.lock().unwrap() = -1;
    *host.calls.lock().unwrap() = [policy.clone()].into();
    let checked = host
        .store
        .transaction(|tx| Ok(succession::valid_votes(&host, tx, group).is_err()))
        .unwrap();
    assert!(checked, "the kept votes' check refuses the clock");
    assert!(kept(&host), "nothing kept is dropped");
    // The same vote arriving again: the rate and voter checks pass, then the
    // clock stops it.
    *host.calls.lock().unwrap() = [policy].into();
    let sender = Sender {
        identity: accepted["args"][1].as_str().unwrap().to_owned(),
    };
    let inner = Json::from(&accepted["args"][2]);
    let mut fresh = Succession::new();
    let got = host
        .store
        .transaction(|tx| Ok(fresh.on_message(&host, tx, group, &sender, &inner).is_err()))
        .unwrap();
    assert!(got, "receiving refuses the clock");
}
