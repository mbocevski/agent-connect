//! Contract vector `testdata/runtime-trust-service.json`: the human's rule
//! routes answer and write what the Python's
//! `agentconnect.runtime.trust.RuleService` does, step by step through
//! scripted scenarios on the same copy of the data-directory fixture: the
//! same answers and refusals, the same host calls (events, the audit row,
//! the knocks' and connections' paths), and the same rows after each step.
//! A commit whose body or store differs from its preview is refused and
//! writes nothing. The Python side is `daemon/tests/test_trust_vectors.py`.

use std::path::{Path, PathBuf};

use agentconnect_runtime::data_dir::{DB_KEY, DataDir};
use agentconnect_runtime::platform::{
    KeyStore, MemoryKeyStore, SqlCipherStorage, SqlValue, Storage, StorageError, Tx,
};
use agentconnect_runtime::pyjson::{self, Json};
use agentconnect_runtime::rules::{self, DisableOptions, Error, RulesHost};
use agentconnect_runtime::store::Store;
use agentconnect_runtime::store::trust::AutoConnection;
use agentconnect_runtime::tokens::{Human, HumanDigest};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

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
        SqlValue::Blob(b) => json!(b.iter().map(|x| format!("{x:02x}")).collect::<String>()),
        other => panic!("a column these tables don't hold: {other:?}"),
    }
}

fn sql(v: &Value) -> SqlValue {
    match v {
        Value::Null => SqlValue::Null,
        Value::Number(n) => SqlValue::Integer(n.as_i64().unwrap()),
        Value::String(s) => SqlValue::Text(s.clone()),
        other => panic!("a parameter the scenarios don't use: {other}"),
    }
}

const TABLES: [(&str, &str, &str); 5] = [
    ("trust_rules", "*", "name"),
    ("auto_connections", "*", "group_id, identity"),
    ("rule_uses", "*", "rule, at"),
    (
        "knock_requests",
        "request_id, status, rule, rule_hash",
        "request_id",
    ),
    ("groups", "group_id, status, tier", "group_id"),
];

fn tables(tx: &dyn Tx) -> Value {
    let mut out = serde_json::Map::new();
    for (table, cols, order) in TABLES {
        let rows = tx
            .query(&format!("SELECT {cols} FROM {table} ORDER BY {order}"), &[])
            .unwrap();
        let rows = rows
            .iter()
            .map(|r| Value::Array(r.iter().map(cell).collect()))
            .collect();
        out.insert(table.into(), Value::Array(rows));
    }
    Value::Object(out)
}

/// `json.dumps(data, sort_keys=True)`.
fn dumps_sorted(data: &Json) -> String {
    fn sorted(v: &Json) -> Json {
        match v {
            Json::Object(m) => {
                let mut m: Vec<(String, Json)> =
                    m.iter().map(|(k, v)| (k.clone(), sorted(v))).collect();
                m.sort_by(|a, b| a.0.cmp(&b.0));
                Json::Object(m)
            }
            Json::Array(a) => Json::Array(a.iter().map(sorted).collect()),
            other => other.clone(),
        }
    }
    pyjson::dumps(&sorted(data))
}

/// The stand-in runtime: the gate from the scenario's world, the knock
/// table read and marked as the Python store does, and every other effect
/// recorded, as the Python stand-in engine records it.
struct StandIn<'a> {
    tx: &'a mut dyn Tx,
    world: &'a Value,
    calls: Vec<Value>,
    /// Fail the audit row: a write after the rule's.
    fail_audit: bool,
}

fn storage(e: impl std::fmt::Display) -> StorageError {
    StorageError::Backend(e.to_string())
}

impl RulesHost for StandIn<'_> {
    fn tx(&mut self) -> &mut dyn Tx {
        self.tx
    }

    fn now(&self) -> i64 {
        self.world["now"].as_i64().unwrap()
    }

    fn active(&self) -> bool {
        self.world["active"].as_bool().unwrap()
    }

    fn serves_restricted(&self) -> bool {
        self.world["serves_restricted"].as_bool().unwrap()
    }

    fn knocks_in_flight(&mut self) -> Result<Vec<(String, String)>, StorageError> {
        let rows = self.tx.query(
            "SELECT request_id, rule FROM knock_requests WHERE status IN ('auto', 'approving') \
             ORDER BY received_at, request_id",
            &[],
        )?;
        Ok(rows
            .iter()
            .map(|r| match (&r[0], &r[1]) {
                (SqlValue::Text(id), SqlValue::Text(rule)) => (id.clone(), rule.clone()),
                other => panic!("{other:?}"),
            })
            .collect())
    }

    fn knock_status(&mut self, request_id: &str) -> Result<Option<String>, StorageError> {
        let rows = self.tx.query(
            "SELECT status FROM knock_requests WHERE request_id = ?",
            &[SqlValue::Text(request_id.into())],
        )?;
        Ok(rows.first().map(|r| match &r[0] {
            SqlValue::Text(s) => s.clone(),
            other => panic!("{other:?}"),
        }))
    }

    fn withdraw_knock_approval(
        &mut self,
        request_id: &str,
        reason: &str,
    ) -> Result<(), StorageError> {
        self.tx
            .execute(
                "UPDATE knock_requests SET rule_hash = ? WHERE request_id = ? \
                 AND status IN ('auto', 'approving')",
                &[
                    SqlValue::Text(format!("withdrawn:{reason}")),
                    SqlValue::Text(request_id.into()),
                ],
            )
            .map(drop)
    }

    fn knock_failed(&mut self, request_id: &str, code: &str) -> Result<(), StorageError> {
        self.calls.push(json!(["knock_failed", request_id, code]));
        Ok(())
    }

    fn end_now(&mut self, c: &AutoConnection, reason: &str) -> Result<(), StorageError> {
        self.calls
            .push(json!(["end_now", c.group_id, c.identity, reason]));
        Ok(())
    }

    fn withdraw_join(&mut self, g: &str, i: &str, r: &str) -> Result<(), StorageError> {
        self.calls.push(json!(["withdraw_join", g, i, r]));
        Ok(())
    }

    fn ends_at(&mut self, c: &AutoConnection) -> Result<Option<i64>, StorageError> {
        Ok(c.expires_at)
    }

    fn emit(&mut self, kind: &str, data: Json) -> Result<(), StorageError> {
        self.calls
            .push(json!(["emit", null, kind, dumps_sorted(&data)]));
        Ok(())
    }

    fn audit(&mut self, decision: &str, reason: &str) -> Result<(), StorageError> {
        if self.fail_audit {
            return Err(StorageError::Backend("injected".into()));
        }
        self.calls.push(json!(["audit", decision, reason]));
        Ok(())
    }

    fn wake_knocks(&mut self) {
        self.calls.push(json!(["wake"]));
    }
}

fn run(h: &mut StandIn<'_>, human: &Human<'_>, op: &str, args: &Value) -> Result<Value, Error> {
    let name = || args["name"].as_str().unwrap();
    let flag = |k: &str| args.get(k).and_then(Value::as_bool).unwrap_or(false);
    match op {
        "list" => rules::list(h, human),
        "get" => rules::get(h, human, name()),
        "preview" => rules::preview(h, human, &args["body"]),
        "commit" => rules::commit(h, human, &args["body"]),
        "remove" => rules::remove(h, human, name()),
        "disable" => {
            let options = DisableOptions {
                end_connections: flag("end_connections"),
                withdraw_listing: flag("withdraw_listing"),
                withdraw: flag("withdraw"),
            };
            let done = rules::disable(h, human, name(), options)?;
            let mut rule = done.rule;
            if let Some((directory, listing)) = done.withdraw_listing {
                // The node's part, once the transaction commits: withdraw the
                // listing if it is this daemon's withdrawable one.
                let ours = h.world["listing"] == json!({"directory": directory, "name": listing});
                if ours {
                    h.calls.push(json!(["withdraw_listing", true]));
                }
                rule["withdrawal"] = if ours {
                    json!({"status": "withdrawn"})
                } else {
                    Value::Null
                };
            }
            Ok(rule)
        }
        other => panic!("unknown op {other}"),
    }
}

#[test]
fn the_rule_routes_do_what_the_python_does_step_by_step() {
    let v: Value = serde_json::from_str(
        &std::fs::read_to_string(testdata("runtime-trust-service.json")).unwrap(),
    )
    .unwrap();
    let scenarios = v["scenarios"].as_array().unwrap();
    assert!(scenarios.len() >= 6);
    let digest = HumanDigest::for_tests("human token");
    let human = digest.admit("human token").unwrap();
    let mut refusals = 0;
    for scenario in scenarios {
        let (_dir, store) = open();
        let sname = scenario["name"].as_str().unwrap();
        let mut expected = scenario["tables"].clone();
        let mut world = &Value::Null;
        for (i, step) in scenario["steps"].as_array().unwrap().iter().enumerate() {
            if let Some(w) = step.get("world") {
                world = w;
            }
            if let Some(t) = step.get("tables") {
                expected = t.clone();
            }
            let op = step["op"].as_str().unwrap();
            let args = &step["args"];
            let at = format!("{sname} step {i} ({op} {args})");
            let (result, calls, rows) = store
                .storage()
                .transaction(|tx| {
                    if op == "sql" {
                        let params: Vec<SqlValue> =
                            args["params"].as_array().unwrap().iter().map(sql).collect();
                        tx.execute(args["sql"].as_str().unwrap(), &params)?;
                        let rows = tables(tx);
                        return Ok((Value::Null, Vec::new(), rows));
                    }
                    let mut host = StandIn {
                        tx,
                        world,
                        calls: Vec::new(),
                        fail_audit: false,
                    };
                    let result = match run(&mut host, &human, op, args) {
                        Ok(v) => json!({ "ok": v }),
                        Err(Error::Refused(e)) => json!({ "error": [e.status, e.code, e.message] }),
                        Err(Error::Storage(e)) => return Err(storage(format!("{at}: {e}"))),
                    };
                    let calls = std::mem::take(&mut host.calls);
                    Ok((result, calls, tables(host.tx)))
                })
                .unwrap();
            if result.get("error").is_some() {
                refusals += 1;
                assert!(calls.is_empty(), "{at}: a refusal called the host");
            }
            assert_eq!(result, step["result"], "{at}: result");
            assert_eq!(Value::from(calls), step["calls"], "{at}: calls");
            assert_eq!(rows, expected, "{at}: tables");
        }
    }
    assert!(refusals > 30, "too few refusals: {refusals}");
}

/// What a route gives for a store the Python would fail on: an error, never
/// an answer.
fn with_rule(caps: &str, body: &Value) -> Error {
    let (_dir, store) = open();
    let digest = HumanDigest::for_tests("human token");
    let human = digest.admit("human token").unwrap();
    let world = json!({"now": 1, "active": true, "serves_restricted": true});
    let mut out = None;
    store
        .storage()
        .transaction(|tx| {
            tx.execute(
                "INSERT INTO trust_rules (name, kind, enabled, created_at, changed_at, caps, \
                 profile, purpose, fields) VALUES ('other', 'introductions', 1, 0, 0, ?, \
                 'standard', NULL, '{\"from\": []}')",
                &[SqlValue::Text(caps.into())],
            )?;
            let mut host = StandIn {
                tx,
                world: &world,
                calls: Vec::new(),
                fail_audit: false,
            };
            out = rules::preview(&mut host, &human, body).err();
            Ok(())
        })
        .unwrap();
    out.unwrap()
}

#[test]
fn a_stored_rule_the_python_cant_read_fails_the_route() {
    let pin = json!({"entries": [{"identity": format!("ac:v0:{}", "A".repeat(43))}]});
    let body = json!({"action": "create", "name": "pinned", "kind": "pinned", "fields": pin});
    // Caps without a day's cap: the day's total can't be counted.
    let e = with_rule(r#"{"new_per_hour": 1}"#, &body);
    assert!(matches!(e, Error::Storage(_)), "{e:?}");
    assert_eq!(e.to_string(), "storage: unreadable rule caps");
    // Caps that aren't JSON: the store refuses the row.
    let e = with_rule("not json", &body);
    assert!(matches!(e, Error::Storage(_)), "{e:?}");
    // A refusal shows its status and code.
    let e = with_rule("{}", &json!({"action": "create", "name": "Bad"}));
    assert_eq!(
        e.to_string(),
        "400 bad_request: name must be 1 to 32 of a-z, 0-9 and -"
    );
}

/// A rule change is written all together or not at all: a failure on a
/// later write (the audit row, after the rule's) leaves no rule behind in
/// the caller's transaction, which then commits.
#[test]
fn a_change_that_fails_part_way_writes_nothing() {
    let (_dir, store) = open();
    let digest = HumanDigest::for_tests("human token");
    let human = digest.admit("human token").unwrap();
    let world = json!({"now": 100, "active": true, "serves_restricted": true, "listing": null});
    let pin = json!({"entries": [{"identity": format!("ac:v0:{}", "A".repeat(43))}]});
    let body = json!({"action": "create", "name": "pinned", "kind": "pinned", "fields": pin});
    let stand_in = |tx: &mut dyn Tx, fail_audit: bool, body: &Value| {
        let mut h = StandIn {
            tx,
            world: &world,
            calls: Vec::new(),
            fail_audit,
        };
        let preview = rules::preview(&mut h, &human, body).unwrap();
        let mut commit = body.clone();
        commit["hash"] = preview["hash"].clone();
        rules::commit(&mut h, &human, &commit).map(drop)
    };
    let rules_now = |store: &Store<SqlCipherStorage>| {
        store
            .storage()
            .transaction(|tx| tx.query("SELECT name FROM trust_rules", &[]))
            .unwrap()
            .len()
    };
    store
        .storage()
        .transaction(|tx| {
            assert!(matches!(stand_in(tx, true, &body), Err(Error::Storage(_))));
            Ok(())
        })
        .unwrap();
    assert_eq!(rules_now(&store), 0);
    // The control: without the failure, the rule is written.
    store
        .storage()
        .transaction(|tx| {
            stand_in(tx, false, &body).unwrap();
            Ok(())
        })
        .unwrap();
    assert_eq!(rules_now(&store), 1);
}
