//! Contract vectors `testdata/runtime-rule-connections.json` and
//! `testdata/runtime-rule-revoke.json`: the rule service's connection paths,
//! revokes, owner-domain re-checks and caps
//! (`agentconnect.runtime.trust.RuleService`, ADR-007) and
//! `agentconnect_runtime::rules::{connections, revoke}` answer the same, make
//! the same calls to the rest of the runtime in the same order, and leave the
//! same tables, step by step, on the same copy of the data-directory fixture.
//! The host here answers each call as the Python's stand-in did, and refuses
//! one it didn't make.

use std::collections::{BTreeSet, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use agentconnect_core::encoding::b64;
use agentconnect_core::rng::Rng;
use agentconnect_runtime::data_dir::{DB_KEY, DataDir};
use agentconnect_runtime::platform::{
    KeyStore, MemoryKeyStore, SqlCipherStorage, SqlValue, StorageError, Tx,
};
use agentconnect_runtime::pyjson::Json;
use agentconnect_runtime::rules::connections::{
    self, Audit, ConnectionsHost, Instance, JoinApproval, Leaf, Member,
};
use agentconnect_runtime::rules::revoke::{self, QueuedRemoval, RevokeError, RevokeHost};
use agentconnect_runtime::store::Store;
use agentconnect_runtime::store::trust;
use agentconnect_runtime::tokens::{Human, HumanDigest};
use agentconnect_runtime::trust::Introduced;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

/// Each table the vectors digest, with the rest of its query.
const TABLES: &[(&str, &str)] = &[
    ("trust_rules", "ORDER BY name"),
    ("auto_connections", "ORDER BY group_id, identity"),
];

const REVOKE_TABLES: &[(&str, &str)] = &[
    ("trust_rules", "ORDER BY name"),
    ("auto_connections", "ORDER BY group_id, identity"),
    ("owner_domain_fetches", "ORDER BY domain"),
    (
        "owner_domain_history",
        "ORDER BY domain, identity, directory, name",
    ),
    ("kv", "WHERE key LIKE 'rules/%' ORDER BY key"),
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

fn cell(v: &SqlValue) -> Value {
    match v {
        SqlValue::Null => Value::Null,
        SqlValue::Integer(n) => json!(n),
        SqlValue::Text(s) => json!(s),
        SqlValue::Blob(b) => {
            json!({"hex": b.iter().map(|x| format!("{x:02x}")).collect::<String>()})
        }
        other => panic!("a column these tables don't hold: {other:?}"),
    }
}

fn sql_value(v: &Value) -> SqlValue {
    match v {
        Value::Null => SqlValue::Null,
        Value::Bool(b) => SqlValue::Integer(i64::from(*b)),
        Value::Number(n) => SqlValue::Integer(n.as_i64().unwrap()),
        Value::String(s) => SqlValue::Text(s.clone()),
        Value::Object(o) => {
            let hex = o["hex"].as_str().unwrap();
            SqlValue::Blob(
                (0..hex.len())
                    .step_by(2)
                    .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
                    .collect(),
            )
        }
        other => panic!("a setup value: {other}"),
    }
}

fn tables(tx: &dyn Tx, which: &[(&str, &str)]) -> Value {
    let mut out = serde_json::Map::new();
    for (table, rest) in which {
        let rows = tx
            .query(&format!("SELECT * FROM {table} {rest}"), &[])
            .unwrap();
        out.insert(
            (*table).into(),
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
    let hash = Sha256::digest(text.as_bytes());
    json!(hash.iter().map(|b| format!("{b:02x}")).collect::<String>())
}

/// The host: each call answered as the Python's stand-in answered it, in
/// the order it was made.
struct Replay {
    store: Store<SqlCipherStorage>,
    now: Mutex<i64>,
    calls: Mutex<VecDeque<Value>>,
    retention: i64,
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

fn s(v: &Value) -> Option<String> {
    v.as_str().map(str::to_owned)
}

impl ConnectionsHost for Replay {
    fn now(&self) -> i64 {
        *self.now.lock().unwrap()
    }

    fn transaction(
        &self,
        f: &mut dyn FnMut(&mut dyn Tx) -> Result<(), StorageError>,
    ) -> Result<(), StorageError> {
        self.store.transaction(|tx| f(tx))
    }

    fn members(&self, _: &dyn Tx, group_id: &str) -> Result<Vec<Member>, StorageError> {
        let rows = self.call("members", json!([group_id]));
        Ok(rows
            .as_array()
            .unwrap()
            .iter()
            .map(|m| Member {
                identity: s(&m["identity"]).unwrap(),
                verified: m["verified"].as_bool().unwrap(),
                instances: m["instances"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|i| Instance {
                        instance_id: s(&i["instance_id"]).unwrap(),
                        mailbox_id: s(&i["mailbox_id"]),
                    })
                    .collect(),
            })
            .collect())
    }

    fn approval(&self, _: &dyn Tx, request_id: &str) -> Result<Option<JoinApproval>, StorageError> {
        let a = self.call("approval", json!([request_id]));
        Ok((!a.is_null()).then(|| JoinApproval {
            status: s(&a["status"]).unwrap(),
            instance_id: s(&a["instance_id"]),
            invite_id: s(&a["invite_id"]),
        }))
    }

    fn set_approval_status(
        &self,
        _: &mut dyn Tx,
        request_id: &str,
        status: &str,
    ) -> Result<(), StorageError> {
        self.call("set_approval_status", json!([request_id, status]));
        Ok(())
    }

    fn fail_queued_add(&self, _: &mut dyn Tx, request_id: &str) -> Result<(), StorageError> {
        self.call("fail_queued_add", json!([request_id]));
        Ok(())
    }

    fn knock_mailbox(&self, _: &dyn Tx, request_id: &str) -> Result<Option<String>, StorageError> {
        Ok(s(&self.call("knock_mailbox", json!([request_id]))))
    }

    fn queued_commits(&self, _: &dyn Tx) -> Result<Vec<(String, Json)>, StorageError> {
        let rows = self.call("queued_commits", json!([]));
        Ok(rows
            .as_array()
            .unwrap()
            .iter()
            .map(|r| (s(&r[0]).unwrap(), Json::from(&r[1])))
            .collect())
    }

    fn enqueue_commit(
        &self,
        _: &mut dyn Tx,
        group_id: &str,
        intent: &Json,
    ) -> Result<bool, StorageError> {
        self.call("enqueue_commit", json!([group_id, Value::from(intent)]));
        Ok(true)
    }

    fn drop_pending_from(
        &self,
        _: &mut dyn Tx,
        group_id: &str,
        identity: &str,
        held: Option<&BTreeSet<String>>,
    ) -> Result<(), StorageError> {
        self.call("drop_pending_from", json!([group_id, identity, held]));
        Ok(())
    }

    fn card_after_hold(&self, _: &mut dyn Tx, group_id: &str) -> Result<(), StorageError> {
        self.call("card_after_hold", json!([group_id]));
        Ok(())
    }

    fn audit(&self, _: &mut dyn Tx, e: &Audit) -> Result<(), StorageError> {
        self.call(
            "audit",
            json!([
                e.group_id,
                e.direction,
                e.sender,
                e.msg_id,
                e.kind,
                e.size,
                e.decision,
                e.reason
            ]),
        )
        .get("fail")
        // A scripted failure; the Python's audit never fails in the vectors.
        .map_or(Ok(()), |why| {
            Err(StorageError::Backend(why.as_str().unwrap().to_owned()))
        })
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

    fn void_instances(
        &self,
        _: &mut dyn Tx,
        group_id: &str,
        leaves: &[Leaf],
    ) -> Result<(), StorageError> {
        let leaves: Vec<Value> = leaves
            .iter()
            .map(|l| {
                json!({
                    "identity": l.identity,
                    "instance_id_hex": l.instance.instance_id,
                    "mailbox_id": l.instance.mailbox_id,
                })
            })
            .collect();
        self.call("void_instances", json!([group_id, leaves]));
        Ok(())
    }

    fn tier_lifetime(&self, _: &dyn Tx, group_id: &str) -> Result<Option<i64>, StorageError> {
        Ok(self.call("tier_lifetime", json!([group_id])).as_i64())
    }

    fn add_failed(
        &self,
        _: &mut dyn Tx,
        request_id: &str,
        reason: &str,
    ) -> Result<(), StorageError> {
        self.call("add_failed", json!([request_id, reason]));
        Ok(())
    }

    fn audit_retention_days(&self) -> i64 {
        self.retention
    }
}

impl RevokeHost for Replay {
    fn pinned_only(&self, _: &dyn Tx, invite_id: &str) -> Result<bool, StorageError> {
        Ok(self
            .call("pinned_only", json!([invite_id]))
            .as_bool()
            .unwrap())
    }

    fn introduction_candidates(
        &self,
        _: &dyn Tx,
        identity: &str,
        now: i64,
    ) -> Result<Vec<Introduced>, StorageError> {
        let rows = self.call("introduction_candidates", json!([identity, now]));
        Ok(rows
            .as_array()
            .unwrap()
            .iter()
            .map(|i| Introduced {
                intro_id: s(&i["intro_id"]).unwrap(),
                introducer: s(&i["introducer"]).unwrap(),
                origin: s(&i["origin"]).unwrap(),
                verified: i["verified"].as_bool().unwrap(),
                eligible: i["eligible"].as_bool().unwrap(),
            })
            .collect())
    }

    /// The Python runtime didn't ask.
    fn removal_may_land(&self, _: &dyn Tx, _: &str, _: &str) -> Result<bool, StorageError> {
        Ok(false)
    }

    fn queued_removals(
        &self,
        _: &dyn Tx,
        group_id: &str,
        identity: &str,
    ) -> Result<Vec<QueuedRemoval>, StorageError> {
        let rows = self.call("queued_removals", json!([group_id, identity]));
        Ok(rows
            .as_array()
            .unwrap()
            .iter()
            .map(|r| QueuedRemoval {
                seq: r[0].as_i64().unwrap(),
                built: r[1].as_bool().unwrap(),
            })
            .collect())
    }

    fn fail_outbox(&self, _: &mut dyn Tx, seq: i64) -> Result<(), StorageError> {
        self.call("fail_outbox", json!([seq]));
        Ok(())
    }

    fn void_from(
        &self,
        _: &mut dyn Tx,
        group_id: &str,
        introducer: &str,
    ) -> Result<(), StorageError> {
        self.call("void_from", json!([group_id, introducer]));
        Ok(())
    }

    fn void_introductions(&self, _: &mut dyn Tx, introducer: &str) -> Result<(), StorageError> {
        self.call("void_introductions", json!([introducer]));
        Ok(())
    }

    fn emit(&self, kind: &str, data: &Json) -> Result<(), StorageError> {
        self.call("emit", json!([kind, Value::from(data)]));
        Ok(())
    }
}

fn leaves(v: &Value) -> Vec<Leaf> {
    v.as_array()
        .unwrap()
        .iter()
        .map(|l| Leaf {
            identity: s(&l["identity"]).unwrap(),
            instance: Instance {
                instance_id: s(&l["instance_id_hex"]).unwrap(),
                mailbox_id: s(&l["mailbox_id"]),
            },
        })
        .collect()
}

fn connection(tx: &dyn Tx, group_id: &Value, identity: &Value) -> trust::AutoConnection {
    trust::autos(tx, group_id.as_str().unwrap())
        .unwrap()
        .remove(identity.as_str().unwrap())
        .unwrap()
}

/// The human's proof, from a token derived from the run's seed: the
/// revokes are human-only.
fn human() -> Human<'static> {
    static TOKEN: std::sync::LazyLock<String> = std::sync::LazyLock::new(|| {
        b64(&Rng::for_test("rule-revoke/human").array::<32>().unwrap())
    });
    HumanDigest::for_tests(&TOKEN).admit(&TOKEN).unwrap()
}

/// How a step stopped: refused as the local API refuses, or otherwise.
#[derive(Debug)]
enum Failed {
    Api(u16, String),
    Other(#[allow(dead_code, reason = "shown when a step fails")] StorageError),
}

impl From<StorageError> for Failed {
    fn from(e: StorageError) -> Self {
        Self::Other(e)
    }
}

/// One step through the Rust: what it answered, as the vectors keep it.
fn step(h: &Replay, s: &Value) -> Result<Value, Failed> {
    let a = &s["args"];
    let text = |i: usize| a[i].as_str().unwrap();
    let in_tx = |f: &mut dyn FnMut(&mut dyn Tx) -> Result<Value, StorageError>| {
        let mut out = Value::Null;
        h.transaction(&mut |tx| {
            out = f(tx)?;
            Ok(())
        })?;
        Ok::<_, StorageError>(out)
    };
    let events = |e: Vec<Json>| Value::Array(e.iter().map(Value::from).collect());
    let strings = |v: &Value| -> Vec<String> {
        v.as_array()
            .unwrap()
            .iter()
            .map(|x| x.as_str().unwrap().to_owned())
            .collect()
    };
    let answer = |r: Result<agentconnect_runtime::pyjson::Json, RevokeError>| match r {
        Ok(j) => Ok(Value::from(&j)),
        Err(RevokeError::Api(e)) => Err(Failed::Api(e.status, e.code)),
        Err(RevokeError::Storage(e)) => Err(Failed::Other(e)),
    };
    Ok(match s["op"].as_str().unwrap() {
        "revoke" => {
            return answer(revoke::revoke(
                &human(),
                h,
                text(0),
                a[1].as_str(),
                a[2].as_bool().unwrap(),
                a[3].as_bool().unwrap(),
            ));
        }
        "revoke_introduced" => {
            return answer(revoke::revoke_introduced(
                &human(),
                h,
                text(0),
                &strings(&a[1]),
            ));
        }
        "introduced_by" => Value::Array(
            revoke::introduced_by(&human(), h, text(0))?
                .iter()
                .map(Value::from)
                .collect(),
        ),
        "recheck" => {
            revoke::recheck_owner_domains(h, &strings(&a[0]).into_iter().collect())?;
            Value::Null
        }
        "quota" => {
            revoke::relay_quota_reached(h, text(0))?;
            Value::Null
        }
        "capped" => {
            let capped: Vec<(String, String)> = a[0]
                .as_array()
                .unwrap()
                .iter()
                .map(|x| {
                    (
                        x[0].as_str().unwrap().to_owned(),
                        x[1].as_str().unwrap().to_owned(),
                    )
                })
                .collect();
            revoke::tell_capped(h, &capped)?;
            Value::Null
        }
        op => connection_step(h, s, op, &in_tx, &events)?,
    })
}

/// Run `f` in a transaction of the host's, and what it answered.
type InTx<'a> = dyn Fn(&mut dyn FnMut(&mut dyn Tx) -> Result<Value, StorageError>) -> Result<Value, StorageError>
    + 'a;

/// A connection path's step.
fn connection_step(
    h: &Replay,
    s: &Value,
    op: &str,
    in_tx: &InTx<'_>,
    events: &dyn Fn(Vec<Json>) -> Value,
) -> Result<Value, StorageError> {
    let a = &s["args"];
    let text = |i: usize| a[i].as_str().unwrap();
    match op {
        "tick" | "end" => Ok(Value::Null),
        "sql" => {
            let params: Vec<SqlValue> = a[1].as_array().unwrap().iter().map(sql_value).collect();
            in_tx(&mut |tx| tx.execute(text(0), &params).map(|_| Value::Null))
        }
        "approved" => {
            in_tx(&mut |tx| connections::approved(h, tx, text(0), text(1), text(2)).map(events))
        }
        "ended" => in_tx(&mut |tx| {
            connections::connection_ended(h, tx, text(0), text(1), text(2)).map(events)
        }),
        "gone" => {
            in_tx(&mut |tx| connections::instances_gone(h, tx, text(0), &leaves(&a[1])).map(events))
        }
        "end_now" => in_tx(&mut |tx| {
            let c = connection(tx, &a[0], &a[1]);
            connections::end_now(h, tx, &c, text(2), a[3].as_bool().unwrap()).map(|()| Value::Null)
        }),
        "failed" => in_tx(&mut |tx| {
            connections::removal_failed(h, tx, text(0), text(1), text(2)).map(|()| Value::Null)
        }),
        "withdraw" => in_tx(&mut |tx| {
            connections::withdraw_join(h, tx, text(0), text(1), text(2)).map(|()| Value::Null)
        }),
        "detail" => in_tx(&mut |tx| connections::detail(tx, text(0), text(1)).map(|d| json!(d))),
        "expiry" => in_tx(&mut |tx| {
            connections::expiry(tx, text(0), a[1].as_i64().unwrap()).map(|e| json!(e))
        }),
        "ends_at" => in_tx(&mut |tx| {
            let c = connection(tx, &a[0], &a[1]);
            connections::ends_at(h, tx, &c).map(|e| json!(e))
        }),
        "next_end" => connections::next_end(h).map(|e| json!(e)),
        "end_due" => connections::end_due(h).map(|()| Value::Null),
        "automatic" => connections::automatic(h)
            .map(|rows| Value::Array(rows.iter().map(Value::from).collect())),
        other => panic!("an operation the vectors don't have: {other}"),
    }
}

/// Replay the vectors in `file`, digesting `which` tables after each step.
fn replay(file: &str, which: &'static [(&str, &str)]) {
    let v: Value = serde_json::from_str(&std::fs::read_to_string(testdata(file)).unwrap()).unwrap();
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
        now: Mutex::new(v["start"].as_i64().unwrap()),
        calls: Mutex::new(VecDeque::new()),
        retention: v["retention_days"].as_i64().unwrap(),
    };
    let steps = v["steps"].as_array().unwrap();
    assert!(steps.len() > 300);
    let (mut refused, mut answered) = (0, 0);
    for (i, s) in steps.iter().enumerate() {
        *host.now.lock().unwrap() = s["now"].as_i64().unwrap();
        *host.calls.lock().unwrap() = s["calls"].as_array().unwrap().iter().cloned().collect();
        let got = step(&host, s);
        match (&got, s["error"].as_str()) {
            (Ok(value), None) => assert_eq!(value, &s["result"], "step {i}: {s}"),
            (Err(Failed::Api(status, code)), Some("ApiError")) => {
                assert_eq!(
                    (status, code.as_str()),
                    (
                        &s["status"].as_u64().unwrap().try_into().unwrap(),
                        s["code"].as_str().unwrap()
                    ),
                    "step {i}: {s}"
                );
                answered += 1;
            }
            (Err(Failed::Other(_)), Some(e)) if e != "ApiError" => refused += 1,
            (got, want) => panic!("step {i}: {got:?}, the Python: {want:?}: {s}"),
        }
        let left: Vec<Value> = host.calls.lock().unwrap().drain(..).collect();
        assert!(
            left.is_empty(),
            "step {i}: calls the Rust didn't make: {left:?}"
        );
        let rows = host.store.transaction(|tx| Ok(tables(tx, which))).unwrap();
        assert_eq!(digest(&rows), s["digest"], "step {i}: the tables' digest");
        if let Some(expected) = s.get("tables") {
            assert_eq!(&rows, expected, "step {i}: tables");
        }
    }
    assert!(refused > 0, "no step reads a row the store wouldn't write");
    if which == REVOKE_TABLES {
        assert!(answered > 0, "no step is refused as the API refuses it");
    }
}

#[test]
fn the_connection_paths_are_the_pythons_step_by_step() {
    replay("runtime-rule-connections.json", TABLES);
}

#[test]
fn the_revokes_rechecks_and_caps_are_the_pythons_step_by_step() {
    replay("runtime-rule-revoke.json", REVOKE_TABLES);
}

/// A host for the lifetime cases: no tier, and each call as `Replay` takes
/// it.
fn lifetime_host(caps: &str) -> (tempfile::TempDir, Replay) {
    let (dir, store) = open();
    store
        .transaction(|tx| {
            tx.execute(
                "INSERT INTO trust_rules (name, kind, enabled, created_at, changed_at, caps, \
                 profile, purpose, fields) VALUES ('pinned', 'pinned', 1, 0, 0, ?, 'standard', \
                 NULL, '{\"entries\": []}')",
                &[SqlValue::Text(caps.into())],
            )?;
            tx.execute(
                "INSERT INTO auto_connections (group_id, identity, rule, anchor, via, \
                 request_id, rule_hash, approved_at) VALUES ('g', 'ac:v0:x', 'pinned', \
                 'pinned', 'knock', 'req', 'h', 1000)",
                &[],
            )
            .map(|_| ())
        })
        .unwrap();
    let host = Replay {
        store,
        now: Mutex::new(1000),
        calls: Mutex::new(VecDeque::new()),
        retention: 30,
    };
    (dir, host)
}

/// A lifetime past `i64::MAX` from now is never: the Python's integers
/// don't overflow, and its end is never due. Wrapping would make it due at
/// once, and remove every peer the rule connected.
#[test]
fn a_lifetime_too_long_to_add_never_ends() {
    let (_dir, h) = lifetime_host(&format!("{{\"lifetime_secs\": {}}}", i64::MAX));
    *h.calls.lock().unwrap() = [json!(["tier_lifetime", ["g"], null])].into();
    let got = h
        .store
        .transaction(|tx| {
            let c = trust::autos(tx, "g")?.remove("ac:v0:x").unwrap();
            Ok((
                connections::expiry(tx, "pinned", 1000)?,
                connections::ends_at(&h, tx, &c)?,
            ))
        })
        .unwrap();
    assert_eq!(got, (Some(i64::MAX), Some(i64::MAX)));
}

/// A lifetime Python's `int()` can't read is an unreadable row, never "no
/// lifetime": that would keep the connection open for good.
#[test]
fn a_lifetime_that_isnt_an_integer_is_refused() {
    for bad in ["\"six hundred\"", "[600]", "{\"n\": 600}", "\"\""] {
        let (_dir, h) = lifetime_host(&format!("{{\"lifetime_secs\": {bad}}}"));
        let got = h
            .store
            .transaction(|tx| connections::expiry(tx, "pinned", 1000));
        assert_eq!(got, Err(corrupt("trust_rules.caps")), "{bad}");
    }
}

/// One it can read is read as it reads it: a string of digits, a float
/// truncated, a bool as 0 or 1.
#[test]
fn a_lifetime_is_read_as_pythons_int_reads_it() {
    for (raw, want) in [("\"600\"", 1600), ("600.9", 1600), ("true", 1001)] {
        let (_dir, h) = lifetime_host(&format!("{{\"lifetime_secs\": {raw}}}"));
        let got = h
            .store
            .transaction(|tx| connections::expiry(tx, "pinned", 1000))
            .unwrap();
        assert_eq!(got, Some(want), "{raw}");
    }
}

/// The tier's lifetime saturates too: a tier past `i64::MAX` from the
/// approval is never.
#[test]
fn a_tier_lifetime_too_long_to_add_never_ends() {
    let (_dir, h) = lifetime_host("{}");
    *h.calls.lock().unwrap() = [json!(["tier_lifetime", ["g"], i64::MAX])].into();
    let got = h
        .store
        .transaction(|tx| {
            let c = trust::autos(tx, "g")?.remove("ac:v0:x").unwrap();
            connections::ends_at(&h, tx, &c)
        })
        .unwrap();
    assert_eq!(got, Some(i64::MAX));
}

/// Caps that aren't an object are an unreadable row, never "no lifetime".
#[test]
fn caps_that_arent_an_object_are_refused() {
    for bad in ["[]", "600", "\"caps\"", "null"] {
        let (_dir, h) = lifetime_host(bad);
        let got = h
            .store
            .transaction(|tx| connections::expiry(tx, "pinned", 1000));
        assert_eq!(got, Err(corrupt("trust_rules.caps")), "{bad}");
    }
}

/// An approval whose audit row can't be written is the store's failure,
/// and tells the human nothing: no event comes back to notify.
#[test]
fn an_approval_whose_audit_fails_tells_no_one() {
    let (_dir, h) = lifetime_host("{}");
    *h.calls.lock().unwrap() = [json!([
        "audit",
        ["g", "in", "ac:v0:x", "req", "join", 0, "auto_approved", "pinned"],
        {"fail": "injected"}
    ])]
    .into();
    let got = h
        .store
        .transaction(|tx| Ok(connections::approved(&h, tx, "g", "join", "req")))
        .unwrap();
    assert!(
        matches!(&got, Err(StorageError::Backend(why)) if why == "injected"),
        "{got:?}"
    );
    assert!(
        h.calls.lock().unwrap().is_empty(),
        "the audit was asked for"
    );
}

/// A rule whose fields aren't its kind's shape (an empty pin list) fails
/// the list of rules that still match a connection, as the Python's
/// `match` raises on it: never a rule left out of what the human is told.
/// The row is unreadable, named by where it is, so its reader fails alone.
#[test]
fn a_rule_whose_fields_arent_its_kinds_shape_fails_the_still_matching_list() {
    let (_dir, h) = lifetime_host("{}");
    *h.calls.lock().unwrap() = [json!(["introduction_candidates", ["ac:v0:x", 1000], []])].into();
    let got = h
        .store
        .transaction(|tx| {
            let c = trust::autos(tx, "g")?.remove("ac:v0:x").unwrap();
            Ok(revoke::still_matching(&h, tx, &c))
        })
        .unwrap();
    assert!(
        matches!(&got, Err(StorageError::Corrupt(why)) if why == "trust_rules.fields"),
        "{got:?}"
    );
}

fn corrupt(what: &str) -> StorageError {
    StorageError::Corrupt(what.into())
}

/// A connection's stored identity, introducer or instances that aren't
/// one are unreadable rows, named by their column and never their value,
/// so what reads them fails alone instead of being retried.
#[test]
fn a_connections_unreadable_columns_are_unreadable_rows() {
    // The host's connection is to `ac:v0:x`, which isn't an identity key.
    let (_dir, h) = lifetime_host("{}");
    let script = |calls: &[Value]| *h.calls.lock().unwrap() = calls.iter().cloned().collect();
    script(&[json!(["members", ["g"], []])]);
    assert_eq!(
        connections::automatic(&h),
        Err(corrupt("auto_connections.identity"))
    );
    let set = |sql: &str| {
        h.store
            .transaction(|tx| tx.execute(sql, &[]).map(drop))
            .unwrap();
    };
    set("UPDATE auto_connections SET anchor = 'introduction', introducer = 'ac:v0:y'");
    script(&[json!(["members", ["g"], []])]);
    assert_eq!(
        connections::automatic(&h),
        Err(corrupt("auto_connections.introducer"))
    );
    set("UPDATE auto_connections SET ending = 'removing', instances = 'not json'");
    script(&[json!(["members", ["g"], []])]);
    let got = h.store.transaction(|tx| {
        let c = trust::autos(tx, "g")?.remove("ac:v0:x").unwrap();
        Ok(connections::end_now(&h, tx, &c, "removed", false))
    });
    assert_eq!(got, Ok(Err(corrupt("auto_connections.instances"))));
}

/// A kept cap notice that isn't one is an unreadable `kv` value, named by
/// its key's first segments and never the rule's name.
#[test]
fn an_unreadable_cap_notice_is_an_unreadable_row() {
    let (_dir, h) = lifetime_host("{}");
    for raw in [
        "not json",
        "[]",
        r#"{"told": null, "dropped": "one"}"#,
        r#"{"dropped": 0}"#,
        r#"{"told": "then", "dropped": 0}"#,
    ] {
        h.store
            .transaction(|tx| {
                tx.execute(
                    "INSERT OR REPLACE INTO kv (key, value) \
                     VALUES ('rules/cap_told/pinned/new_per_hour', ?)",
                    &[SqlValue::Text(raw.into())],
                )
                .map(drop)
            })
            .unwrap();
        let got = revoke::tell_capped(&h, &[("pinned".into(), "new_per_hour".into())]);
        assert_eq!(got, Err(corrupt("kv.rules/cap_told")), "{raw}");
    }
}

/// An owner-domain rule without its `on_revoke` is an unreadable row: the
/// re-check stops with nothing told, never reading the rule as `leave`.
#[test]
fn an_owner_domain_rule_without_on_revoke_is_an_unreadable_row() {
    use agentconnect_runtime::store::owner_domains::{OwnerDomainHistory, put_history};
    let (_dir, h) = lifetime_host("{}");
    h.store
        .transaction(|tx| {
            tx.execute(
                "UPDATE trust_rules SET kind = 'owner_domain', \
                 fields = '{\"domains\": [\"example.org\"]}'",
                &[],
            )?;
            tx.execute(
                "UPDATE auto_connections SET owner_domain = 'example.org', \
                 anchor = 'owner_domain'",
                &[],
            )?;
            // An active group: the re-check reads live connections only.
            tx.execute(
                "INSERT INTO groups (group_id, name, purpose, adapter, created_at, \
                 last_own_commit_at, status) VALUES ('g', 'n', 'p', 'a2a', 0, 0, 'active')",
                &[],
            )?;
            let revoked = OwnerDomainHistory {
                last_negative_at: Some(900),
                last_negative: Some("revoked".into()),
                latest_at: Some(900),
                latest: Some("revoked".into()),
                ..OwnerDomainHistory::default()
            };
            put_history(tx, ("example.org", "ac:v0:x", "None", "None"), &revoked)
        })
        .unwrap();
    *h.calls.lock().unwrap() = [json!(["notify_soon", [[]], null])].into();
    let fetched = ["example.org".to_owned()].into_iter().collect();
    assert_eq!(
        revoke::recheck_owner_domains(&h, &fetched),
        Err(corrupt("trust_rules.fields"))
    );
}
