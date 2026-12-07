//! Contract vector `testdata/runtime-forkwatch.json`: the fork watch
//! (`forkwatch::others`, `after_commit`, `heard`) keeps, answers and
//! reports what the Python runtime's `ForkWatch` does, step by step, on a
//! copy of the data-directory fixture: the same `kv` row text after each
//! step, the same other instances, and the same `relay_misbehaviour`
//! events. The Python side is `daemon/tests/test_forkwatch_vectors.py`.

use std::path::{Path, PathBuf};

use agentconnect_runtime::data_dir::{DB_KEY, DataDir};
use agentconnect_runtime::forkwatch::{self, Error, ForkHost, GRACE_SECS};
use agentconnect_runtime::platform::{
    KeyStore, MemoryKeyStore, SqlCipherStorage, StorageError, Tx,
};
use agentconnect_runtime::pyjson::{self, Json};
use agentconnect_runtime::store::{MemberRow, Store, kv};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

const GROUP: &str = "gFORKAAAAAAAAAAAAAAAAA";
const ME: &str = "mb-me";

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

/// The Python stand-in engine: the world's members, clock and drain.
struct Host<'a> {
    tx: &'a mut dyn Tx,
    world: &'a Value,
    events: Vec<Value>,
}

fn members_of(world: &Value) -> Vec<MemberRow> {
    world["members"]
        .as_object()
        .unwrap()
        .iter()
        .map(|(identity, mailboxes)| MemberRow {
            identity: identity.clone(),
            display_name: None,
            role: "member".into(),
            verified: false,
            instances: mailboxes
                .as_array()
                .unwrap()
                .iter()
                .map(|m| match m {
                    // An instance stored without a mailbox id.
                    Value::String(m) if m == "<none>" => json!({"instance_id": "i-none"}),
                    Value::String(m) => json!({"mailbox_id": m, "instance_id": format!("i-{m}")}),
                    // One that isn't text, named as Python's f-string names it.
                    Value::Null => json!({"mailbox_id": null, "instance_id": "i-None"}),
                    Value::Bool(b) => json!({
                        "mailbox_id": b,
                        "instance_id": if *b { "i-True" } else { "i-False" },
                    }),
                    other => json!({"mailbox_id": other, "instance_id": format!("i-{other}")}),
                })
                .collect(),
            verified_epoch: None,
        })
        .collect()
}

impl ForkHost for Host<'_> {
    fn tx(&mut self) -> &mut dyn Tx {
        self.tx
    }

    fn now(&self) -> i64 {
        self.world["now"].as_i64().unwrap()
    }

    fn mailbox(&self) -> &str {
        ME
    }

    fn drained(&self) -> bool {
        self.world["drained"].as_bool().unwrap()
    }

    fn members(&mut self, group_id: &str) -> Result<Vec<MemberRow>, Error> {
        assert_eq!(group_id, GROUP);
        Ok(members_of(self.world))
    }

    fn emit(&mut self, group_id: &str, kind: &str, cause: &str, data: Json) -> Result<(), Error> {
        self.events
            .push(json!([group_id, kind, cause, pyjson::dumps(&data)]));
        Ok(())
    }
}

/// One step on `tx`: its answer and events.
fn step(
    tx: &mut dyn Tx,
    world: &Value,
    op: &str,
    args: &Value,
) -> Result<(Value, Vec<Value>), Error> {
    if op == "commit" {
        // Its world is the one before the commit, then the one after.
        let before = {
            let mut h = Host {
                tx: &mut *tx,
                world: &world["before"],
                events: Vec::new(),
            };
            forkwatch::others(&mut h, GROUP)?
        };
        let listed: Vec<&str> = before.iter().map(String::as_str).collect();
        assert_eq!(json!(listed), args["before"], "others before the commit");
        let mut h = Host {
            tx,
            world: &world["after"],
            events: Vec::new(),
        };
        let epoch = args["epoch"].as_u64().unwrap();
        forkwatch::after_commit(
            &mut h,
            GROUP,
            epoch,
            args["own"].as_bool().unwrap(),
            &before,
        )?;
        return Ok((Value::Null, h.events));
    }
    let mut h = Host {
        tx,
        world,
        events: Vec::new(),
    };
    let result = match op {
        "others" => json!(forkwatch::others(&mut h, GROUP)?),
        "heard" => {
            let mailbox = args["mailbox"].as_str().unwrap();
            let epoch = args["epoch"].as_u64().unwrap();
            forkwatch::heard(
                &mut h,
                GROUP,
                mailbox,
                epoch,
                args["replayed"].as_bool().unwrap(),
            )?;
            Value::Null
        }
        other => panic!("unknown op {other}"),
    };
    Ok((result, h.events))
}

#[test]
fn the_watch_keeps_and_reports_what_the_python_does() {
    let v: Value =
        serde_json::from_str(&std::fs::read_to_string(testdata("runtime-forkwatch.json")).unwrap())
            .unwrap();
    assert_eq!(v["grace_secs"][0], GRACE_SECS);
    let scenarios = v["scenarios"].as_array().unwrap();
    let reports: usize = scenarios
        .iter()
        .flat_map(|s| s["steps"].as_array().unwrap())
        .map(|s| s["events"].as_array().unwrap().len())
        .sum();
    assert!(reports >= 3, "{reports}");
    for scenario in scenarios {
        let name = scenario["name"].as_str().unwrap();
        let (_dir, store) = open();
        let mut world = Value::Null;
        for (i, st) in scenario["steps"].as_array().unwrap().iter().enumerate() {
            if let Some(w) = st.get("world") {
                world = w.clone();
            }
            let op = st["op"].as_str().unwrap();
            let at = format!("{name} step {i} ({op} {})", st["args"]);
            let (result, events, row) = store
                .transaction(|tx| {
                    let (result, events) = step(tx, &world, op, &st["args"])
                        .map_err(|e| StorageError::Backend(format!("{at}: {e}")))?;
                    Ok((result, events, kv::get(tx, &forkwatch::key(GROUP))?))
                })
                .unwrap();
            assert_eq!(result, st["result"], "{at}: result");
            assert_eq!(Value::from(events), st["events"], "{at}: events");
            assert_eq!(json!(row), st["kv"], "{at}: kv");
        }
    }
}

/// A stored watch that isn't the Python's shape fails the message (a state
/// error, not retried), and is never read as no watch: a corrupt row must
/// not end a watch, or report, silently.
#[test]
fn a_stored_watch_that_isnt_the_pythons_is_refused() {
    let (_dir, store) = open();
    let world = json!({"now": 0, "drained": true, "members": {}});
    let good = r#"{"alerted": false, "epoch": 5, "since": 0, "survivors": {"mb-a1": null}}"#;
    for odd in [
        "not json",
        "[]",
        r#"{"alerted": false, "epoch": 5, "since": 0}"#,
        r#"{"alerted": false, "epoch": "5", "since": 0, "survivors": {}}"#,
        r#"{"alerted": false, "epoch": 5, "since": "0", "survivors": {}}"#,
        r#"{"alerted": 0, "epoch": 5, "since": 0, "survivors": {}}"#,
        r#"{"alerted": false, "epoch": 5, "since": 0, "survivors": []}"#,
        r#"{"alerted": false, "epoch": 5, "since": 0, "survivors": {"mb-a1": "x"}}"#,
    ] {
        let failed = store
            .transaction(|tx| {
                kv::set(tx, &forkwatch::key(GROUP), odd)?;
                let mut h = Host {
                    tx,
                    world: &world,
                    events: Vec::new(),
                };
                Ok(forkwatch::heard(&mut h, GROUP, "mb-a1", 4, false).err())
            })
            .unwrap();
        let e = failed.unwrap_or_else(|| panic!("{odd}: read"));
        assert!(matches!(e, Error::State(_)) && !e.transient(), "{odd}: {e}");
        // The row is left as it was.
        let row = store
            .transaction(|tx| kv::get(tx, &forkwatch::key(GROUP)))
            .unwrap();
        assert_eq!(row.as_deref(), Some(odd));
    }
    // The well-formed row reads.
    store
        .transaction(|tx| {
            kv::set(tx, &forkwatch::key(GROUP), good)?;
            let mut h = Host {
                tx,
                world: &world,
                events: Vec::new(),
            };
            forkwatch::heard(&mut h, GROUP, "mb-a1", 4, false).unwrap();
            Ok(())
        })
        .unwrap();
}

/// A watch row the store can't read at all (a blob where its text goes)
/// isn't retried either: reading it again finds the same.
#[test]
fn a_watch_row_the_store_cant_read_is_not_retried() {
    use agentconnect_runtime::platform::SqlValue;
    let (_dir, store) = open();
    let world = json!({"now": 0, "drained": true, "members": {}});
    let failed = store
        .transaction(|tx| {
            tx.execute(
                "INSERT INTO kv (key, value) VALUES (?, X'00')",
                &[SqlValue::Text(forkwatch::key(GROUP))],
            )?;
            let mut h = Host {
                tx,
                world: &world,
                events: Vec::new(),
            };
            Ok(forkwatch::heard(&mut h, GROUP, "mb-a1", 4, false).err())
        })
        .unwrap();
    let e = failed.expect("a read that fails");
    assert!(matches!(&e, Error::Storage(s) if s.is_corrupt()), "{e}");
    assert!(!e.transient());
}

/// A storage failure is transient (retried); a state error isn't.
#[test]
fn a_storage_failure_is_retried_and_shown() {
    let e = Error::from(StorageError::Backend("x".into()));
    assert!(e.transient());
    assert!(!e.to_string().is_empty());
    assert!(Error::State("epoch").to_string().contains("epoch"));
}
