//! Contract vector `testdata/runtime-floor-register.json`: the Rust floor
//! register does what the Python `FloorService` does
//! (`agentconnect.runtime.floor`, SPEC §9.3), step by step through seeded
//! scenarios of grants received and sealed, confirmed and taken back,
//! copies, commits and the start-up reconcile: the same answers, the same
//! events told and recorded and copies queued (their JSON text byte for
//! byte), and the same `floor_state` and `floor_writes` rows after each
//! step, on the same copy of the data-directory fixture. The Python side is
//! `daemon/tests/test_floor_vectors.py`.

use std::path::{Path, PathBuf};

use agentconnect_runtime::data_dir::{DB_KEY, DataDir};
use agentconnect_runtime::errors::ApiError;
use agentconnect_runtime::floor::register::{self, ClientMember, Error, GrantError, Host};
use agentconnect_runtime::floor::{FLOOR_KIND, Key};
use agentconnect_runtime::platform::{
    KeyStore, MemoryKeyStore, SqlCipherStorage, SqlValue, Storage, Tx,
};
use agentconnect_runtime::pyjson::{self, Json};
use agentconnect_runtime::store::{MemberRow, Store};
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
        other => panic!("a column the floor tables don't hold: {other:?}"),
    }
}

fn tables(tx: &dyn Tx, group: &str) -> Value {
    let rows = |sql: &str| -> Value {
        let rows = tx.query(sql, &[SqlValue::Text(group.into())]).unwrap();
        Value::Array(
            rows.iter()
                .map(|r| Value::Array(r.iter().map(cell).collect()))
                .collect(),
        )
    };
    json!({
        "state": rows("SELECT holder, state FROM floor_state WHERE group_id = ?"),
        "writes": rows(
            "SELECT epoch, counter, sender, instance, kind, holder FROM floor_writes \
             WHERE group_id = ? ORDER BY epoch, counter, sender, instance"
        ),
    })
}

fn json(v: &Value) -> Json {
    serde_json::from_value(v.clone()).unwrap()
}

fn text(v: &Value) -> Json {
    let s = v.as_str().unwrap();
    pyjson::loads(s.as_bytes(), s.len()).unwrap()
}

/// The stand-in engine: answers from the scenario's world, records what
/// the register tells and queues, as the Python stand-in does.
struct StandIn<'a> {
    tx: &'a mut dyn Tx,
    start: &'a Value,
    world: &'a Value,
    outbox: &'a Value,
    calls: Vec<Value>,
    queued: &'a mut u64,
    /// The send path's refusal of a grant: `[code, message]`.
    refuse: Option<(String, String)>,
}

impl StandIn<'_> {
    fn group(&self) -> &str {
        self.start["group_id"].as_str().unwrap()
    }

    fn ours(&self, group_id: &str) {
        assert_eq!(group_id, self.group(), "a call about another group");
    }
}

impl Host for StandIn<'_> {
    fn tx(&mut self) -> &mut dyn Tx {
        self.tx
    }

    fn me(&self) -> &str {
        self.start["me"].as_str().unwrap()
    }

    fn instance(&self) -> &str {
        self.start["instance"].as_str().unwrap()
    }

    fn mailbox(&self) -> &str {
        self.start["mailbox"].as_str().unwrap()
    }

    fn policy(&mut self, group_id: &str) -> Result<Json, Error> {
        self.ours(group_id);
        Ok(text(&self.world["policy"]))
    }

    fn client_members(&mut self, group_id: &str) -> Result<Vec<ClientMember>, Error> {
        self.ours(group_id);
        Ok(self.world["client_members"]
            .as_array()
            .unwrap()
            .iter()
            .map(|m| ClientMember {
                identity: m["identity"].as_str().unwrap().into(),
                mailbox_id: m["mailbox_id"].as_str().unwrap().into(),
                leaf_index: m["leaf_index"].as_u64().unwrap(),
            })
            .collect())
    }

    fn epoch(&mut self, group_id: &str) -> Result<u64, Error> {
        self.ours(group_id);
        Ok(self.world["epoch"].as_u64().unwrap())
    }

    fn members(&mut self, group_id: &str) -> Result<Vec<MemberRow>, Error> {
        if group_id != self.group() {
            return Ok(Vec::new());
        }
        Ok(self.world["members"]
            .as_array()
            .unwrap()
            .iter()
            .map(|m| MemberRow {
                identity: m["identity"].as_str().unwrap().into(),
                display_name: None,
                role: "member".into(),
                verified: false,
                instances: m["instances"].as_array().unwrap().clone(),
                verified_epoch: None,
            })
            .collect())
    }

    // A `null` status: the store no longer has the group.
    fn group_status(&mut self, group_id: &str) -> Result<Option<String>, Error> {
        if group_id != self.group() {
            return Ok(None);
        }
        Ok(self.world["status"].as_str().map(str::to_owned))
    }

    fn groups(&mut self) -> Result<Vec<(String, String)>, Error> {
        Ok(self.world["status"]
            .as_str()
            .map(|status| (self.group().to_owned(), status.to_owned()))
            .into_iter()
            .collect())
    }

    fn outbox_state(&mut self, msg_id: &str) -> Result<Option<String>, Error> {
        Ok(self
            .outbox
            .get(msg_id)
            .and_then(Value::as_str)
            .map(str::to_owned))
    }

    fn emit(&mut self, group_id: &str, kind: &str, data: Json) -> Result<(), Error> {
        self.calls
            .push(json!(["emit", group_id, kind, pyjson::dumps(&data)]));
        Ok(())
    }

    fn record(
        &mut self,
        group_id: &str,
        kind: &str,
        cause: &str,
        data: Json,
    ) -> Result<Value, Error> {
        self.calls.push(json!([
            "record",
            group_id,
            kind,
            cause,
            pyjson::dumps(&data)
        ]));
        Ok(json!({ "recorded": cause }))
    }

    fn queue_copy(&mut self, group_id: &str, body: Json, to: Vec<String>) -> Result<String, Error> {
        *self.queued += 1;
        let msg_id = format!("q{}", self.queued);
        self.calls.push(json!([
            "queue",
            group_id,
            pyjson::dumps(&body),
            to,
            FLOOR_KIND,
            Value::Null,
            ["daemon_control"],
            msg_id
        ]));
        Ok(msg_id)
    }

    fn queue_grant(
        &mut self,
        group_id: &str,
        body: Json,
        origin: &str,
    ) -> Result<String, GrantError> {
        *self.queued += 1;
        let msg_id = format!("q{}", self.queued);
        self.calls.push(json!([
            "queue",
            group_id,
            pyjson::dumps(&body),
            Value::Null,
            FLOOR_KIND,
            origin,
            ["floor_grant"],
            msg_id
        ]));
        match &self.refuse {
            Some((code, message)) => Err(GrantError::Refused(ApiError::new(
                agentconnect_runtime::errors::status_for(code),
                code,
                message.clone(),
            ))),
            None => Ok(msg_id),
        }
    }
}

fn key_json(k: &Key) -> Value {
    json!([k.epoch, k.counter, k.sender, k.instance])
}

fn run(h: &mut StandIn<'_>, op: &str, args: &Value) -> Result<Value, Error> {
    let group = h.group().to_owned();
    let g = group.as_str();
    let inner = || args["inner"].as_object().unwrap().clone();
    let u = |name: &str| args[name].as_u64().unwrap();
    let s = |name: &str| args[name].as_str().unwrap().to_owned();
    Ok(match op {
        "accept" => {
            register::accept(h, g, u("epoch"), &s("sender"), &s("instance"), &inner())?;
            Value::Null
        }
        "judge" => register::judge(h, g, u("epoch"), &s("sender"), &s("instance"), &inner())?
            .map_or(Value::Null, |(k, holder)| json!([key_json(&k), holder])),
        "seal" => {
            let payload = &args["payload"];
            let mut inner = json(&payload["inner"]);
            let msg_id = payload["msg_id"].as_str().unwrap();
            let event = register::seal(h, g, &mut inner, msg_id, u("epoch"))?;
            let counter = inner.get("body").and_then(|b| b.get("counter")).cloned();
            json!({ "event": event, "counter": counter.map(|c| Value::from(&c)) })
        }
        "after_commit" => {
            let joined: Vec<String> = serde_json::from_value(args["joined"].clone()).unwrap();
            register::after_commit(h, g, &args["summary"], &joined)?;
            Value::Null
        }
        "confirmed" => {
            register::confirmed(h, g, &s("msg_id"))?;
            Value::Null
        }
        "unsent" => register::unsent(h, g, &s("msg_id"))?.unwrap_or(Value::Null),
        "reconcile" => Value::from(register::reconcile(h)?),
        "ensure" => {
            register::ensure(h, g)?;
            Value::Null
        }
        "holder" => register::holder(h, g)?.map_or(Value::Null, Value::String),
        "triggers" => {
            let policy = text(&h.world["policy"]);
            let (moderator, holder) = register::triggers(h, g, &policy)?;
            json!([moderator, holder])
        }
        "view" => {
            let policy = json(&args["policy"]);
            let active = args["active"].as_bool().unwrap();
            Value::from(&register::view(h, g, &policy, active)?)
        }
        other => panic!("unknown op {other}"),
    })
}

#[test]
fn the_register_does_what_the_python_does_step_by_step() {
    let v: Value = serde_json::from_str(
        &std::fs::read_to_string(testdata("runtime-floor-register.json")).unwrap(),
    )
    .unwrap();
    let scenarios = v["scenarios"].as_array().unwrap();
    assert!(scenarios.len() > 10);
    let none = json!({});
    let mut corrupt_refused = 0;
    for (n, scenario) in scenarios.iter().enumerate() {
        let (_dir, store) = open();
        let start = &scenario["start"];
        let group = start["group_id"].as_str().unwrap();
        let mut world = &Value::Null;
        let mut expected_tables = scenario["tables"].clone();
        let mut queued = 0;
        // The Python ensured the row (or not) before the first step.
        if !expected_tables["state"].as_array().unwrap().is_empty() {
            store
                .storage()
                .transaction(|tx| {
                    let row = &expected_tables["state"][0];
                    tx.execute(
                        "INSERT INTO floor_state (group_id, holder, state) VALUES (?, ?, ?)",
                        &[
                            SqlValue::Text(group.into()),
                            row[0]
                                .as_str()
                                .map_or(SqlValue::Null, |h| SqlValue::Text(h.into())),
                            SqlValue::Text(row[1].as_str().unwrap().into()),
                        ],
                    )?;
                    Ok(())
                })
                .unwrap();
        }
        for (i, step) in scenario["steps"].as_array().unwrap().iter().enumerate() {
            if let Some(w) = step.get("world") {
                world = w;
            }
            if let Some(t) = step.get("tables") {
                expected_tables = t.clone();
            }
            let op = step["op"].as_str().unwrap();
            let args = &step["args"];
            let outbox = args.get("outbox").unwrap_or(&none);
            if op == "accept" {
                corrupt_refused += refused_with_corrupt_joined_epoch(&store, start, world, args);
            }
            let (result, calls, rows) = store
                .transaction(|tx| {
                    let mut host = StandIn {
                        tx,
                        start,
                        world,
                        outbox,
                        calls: Vec::new(),
                        queued: &mut queued,
                        refuse: None,
                    };
                    let result = run(&mut host, op, args)
                        .unwrap_or_else(|e| panic!("scenario {n} step {i}: {e}"));
                    let calls = std::mem::take(&mut host.calls);
                    Ok((result, calls, tables(host.tx, group)))
                })
                .unwrap();
            let at = format!("scenario {n} step {i} ({op} {args})");
            assert_eq!(result, step["result"], "{at}: result");
            assert_eq!(Value::from(calls), step["calls"], "{at}: calls");
            assert_eq!(rows, expected_tables, "{at}: tables");
        }
    }
    assert!(
        corrupt_refused > 0,
        "no accept read this instance's joined_epoch"
    );
}

/// Run an `accept` step again, rolled back, with this instance's
/// `joined_epoch` corrupt (text, negative, a float, `null`): wherever the
/// accept reads it (a copy's snapshot) it fails closed with
/// `Error::State`, never reading it as 0. How many of the four did.
fn refused_with_corrupt_joined_epoch(
    store: &Store<SqlCipherStorage>,
    start: &Value,
    world: &Value,
    args: &Value,
) -> usize {
    let mailbox = start["mailbox"].as_str().unwrap();
    let mut refused = 0;
    for odd in [json!("4"), json!(-1), json!(4.5), Value::Null] {
        let mut corrupt = world.clone();
        for m in corrupt["members"].as_array_mut().unwrap() {
            for i in m["instances"].as_array_mut().unwrap() {
                if i["mailbox_id"] == mailbox {
                    i["joined_epoch"] = odd.clone();
                }
            }
        }
        let mut queued = 0;
        let mut got = None;
        // Rolled back: the step then runs as recorded.
        let _ = store.transaction(|tx| {
            let mut host = StandIn {
                tx,
                start,
                world: &corrupt,
                outbox: &json!({}),
                calls: Vec::new(),
                queued: &mut queued,
                refuse: None,
            };
            got = Some(run(&mut host, "accept", args));
            Err::<(), _>(agentconnect_runtime::platform::StorageError::Backend(
                "rollback".into(),
            ))
        });
        match got.unwrap() {
            Err(Error::State("joined_epoch")) => refused += 1,
            Err(e) => panic!("{odd}: {e}"),
            Ok(_) => {}
        }
    }
    assert!(
        refused == 0 || refused == 4,
        "only {refused} of the four refused"
    );
    refused
}

#[test]
fn a_grant_is_checked_and_queued_as_the_python_does() {
    let v: Value = serde_json::from_str(
        &std::fs::read_to_string(testdata("runtime-floor-grant.json")).unwrap(),
    )
    .unwrap();
    let cases = v["cases"].as_array().unwrap();
    assert!(cases.len() > 100);
    let none = json!({});
    let (_dir, store) = open();
    for (n, case) in cases.iter().enumerate() {
        let mut queued = 0;
        let refuse = case["refuse"].as_array().map(|r| {
            (
                r[0].as_str().unwrap().to_owned(),
                r[1].as_str().unwrap().to_owned(),
            )
        });
        let (result, calls) = store
            .transaction(|tx| {
                let mut host = StandIn {
                    tx,
                    start: &case["start"],
                    world: &case["world"],
                    outbox: &none,
                    calls: Vec::new(),
                    queued: &mut queued,
                    refuse,
                };
                let group = host.group().to_owned();
                let got = register::grant(
                    &mut host,
                    &group,
                    case["holder"].as_str(),
                    case["origin"].as_str().unwrap(),
                );
                let result = match got {
                    Ok(answer) => Value::String(pyjson::dumps(&answer)),
                    Err(GrantError::Refused(e)) => {
                        json!({ "error": [e.status, e.code, e.message] })
                    }
                    Err(GrantError::Failed(e)) => panic!("case {n}: {e}"),
                };
                Ok((result, std::mem::take(&mut host.calls)))
            })
            .unwrap();
        assert_eq!(result, case["result"], "case {n}: {case}");
        assert_eq!(Value::from(calls), case["calls"], "case {n}: calls");
    }
}
