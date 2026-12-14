//! Which of a group's adapters a message triggers, on the Rust runtime, as
//! the Python engine decides it (`runtime-triggered.json`): the group's
//! adapters (`targets`), a reference steering only to one of them that sent
//! the message in this group, a task update to the request that granted the
//! task to its sender, else the first that answers, else none.

use std::path::{Path, PathBuf};

use agentconnect_runtime::data_dir::{DB_KEY, DataDir};
use agentconnect_runtime::platform::{KeyStore, MemoryKeyStore, SqlValue, Storage as _};
use agentconnect_runtime::policy::task_of;
use agentconnect_runtime::store::{groups, tasks};
use agentconnect_runtime::targets::{self, Registered};
use agentconnect_runtime::triggered::{refs, triggered_adapter};
use serde_json::Value;
use sha2::{Digest, Sha256};

fn testdata(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../testdata")
        .join(name)
}

fn sql_value(v: &Value) -> SqlValue {
    match v {
        Value::Null => SqlValue::Null,
        Value::Number(n) => SqlValue::Integer(n.as_i64().unwrap()),
        Value::String(s) => SqlValue::Text(s.clone()),
        other => panic!("a parameter the seed doesn't use: {other}"),
    }
}

fn strings(v: &Value) -> Vec<String> {
    v.as_array()
        .unwrap()
        .iter()
        .map(|s| s.as_str().unwrap().to_owned())
        .collect()
}

#[test]
fn the_trigger_goes_where_the_pythons_does() {
    let vectors: Value =
        serde_json::from_str(&std::fs::read_to_string(testdata("runtime-triggered.json")).unwrap())
            .unwrap();
    let keys = MemoryKeyStore::new();
    keys.put(
        DB_KEY,
        &Sha256::digest(b"agentconnect/test/data-dir-db-key"),
    )
    .unwrap();
    let (mut steered, mut none, mut ordered, mut ungranted) = (0, 0, 0, 0);
    for (c, case) in vectors["cases"].as_array().unwrap().iter().enumerate() {
        let dir = tempfile::tempdir().unwrap();
        for f in ["mls.sqlite3", "daemon.sqlite3"] {
            std::fs::copy(testdata("data-dir").join(f), dir.path().join(f)).unwrap();
        }
        let store = DataDir::open(dir.path(), &keys).unwrap().daemon;
        store
            .transaction(|tx| {
                for s in case["seed_sql"].as_array().unwrap() {
                    let params: Vec<SqlValue> =
                        s[1].as_array().unwrap().iter().map(sql_value).collect();
                    tx.execute(s[0].as_str().unwrap(), &params)?;
                }
                Ok(())
            })
            .unwrap();
        let registered_json = case["registered"].as_array().unwrap();
        let registered: Vec<Registered<'_>> = registered_json
            .iter()
            .map(|r| Registered {
                name: r["name"].as_str().unwrap(),
                restricted: r["restricted"].as_bool().unwrap(),
            })
            .collect();
        let answers = |name: &str| {
            registered_json
                .iter()
                .any(|r| r["name"] == name && r["answers"] == true)
        };
        let config = strings(&case["config"]);
        for answer in case["answers"].as_array().unwrap() {
            let group = answer["group_id"].as_str().unwrap();
            let row = store
                .transaction(|tx| groups::get(tx, group))
                .unwrap()
                .unwrap();
            let listed = targets::listed(row.adapters.as_deref(), &config);
            let names = targets::adapter_names(&registered, &listed, row.tier);
            assert_eq!(names, strings(&answer["names"]), "case {c}, {answer}");
            let inner = answer["inner"].as_object().unwrap();
            let sender = answer["sender"].as_str().unwrap();
            let got = store
                .transaction(|tx| {
                    triggered_adapter(
                        &names,
                        answers,
                        inner,
                        sender,
                        |refs, responder, task| {
                            tasks::granting_request(tx, group, refs, responder, task)
                        },
                        |msg_id| tasks::sent_via(tx, group, msg_id),
                    )
                })
                .unwrap();
            let want = answer["triggered"].as_str().map(str::to_owned);
            let first = names.iter().find(|n| answers(n)).cloned();
            assert_eq!(got, want, "case {c}, {answer}");
            // A task update naming this group's message an adapter of it
            // sent, but no request that granted the task to its sender:
            // the reference doesn't steer.
            let task = task_of(inner);
            if let Some(task) = task
                && refs(inner).iter().any(|r| {
                    store
                        .transaction(|tx| tasks::sent_via(tx, group, r))
                        .unwrap()
                        .is_some_and(|via| names.contains(&via) && Some(&via) != first.as_ref())
                })
                && store
                    .transaction(|tx| {
                        tasks::granting_request(tx, group, &refs(inner), sender, task)
                    })
                    .unwrap()
                    .is_none()
            {
                assert_eq!(got, first, "case {c}, {answer}");
                ungranted += 1;
            }
            // Two references that each name one of the group's adapters,
            // different ones: the first in order steers (Python's loop).
            if task.is_none() {
                let matched: Vec<String> = refs(inner)
                    .iter()
                    .filter_map(|r| {
                        store
                            .transaction(|tx| tasks::sent_via(tx, group, r))
                            .unwrap()
                            .filter(|via| names.contains(via))
                    })
                    .collect();
                if let [first, rest @ ..] = matched.as_slice()
                    && rest.iter().any(|v| v != first)
                {
                    assert_eq!(got.as_ref(), Some(first), "case {c}, {answer}");
                    ordered += 1;
                }
            }
            steered += usize::from(got != first);
            none += usize::from(got.is_none());
        }
    }
    assert!(steered > 0, "a reference steers in some");
    assert!(none > 0, "none answers in some");
    assert!(ordered > 0, "two references steer by the first in some");
    assert!(
        ungranted > 0,
        "a task update's ungranted reference steers nothing in some"
    );
}
