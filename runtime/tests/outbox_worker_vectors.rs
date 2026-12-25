//! Contract vector `testdata/runtime-outbox-worker.json`: the outbox worker's
//! turns ask the same of the runtime, in the same order, as the Python
//! engine's own `_outbox`, `_run_row` and `_row_failed` do over the same
//! scripted rows and outcomes: which runner a row goes to, how a stopped run
//! is taken (a dropped link, a pause, a postponement, a failure), the row's
//! end, a floor grant taken back, and who hears of a row that failed.
//!
//! Also here, the Rust runtime's own rule for a row it can't read (no
//! Python counterpart: the Python runtime sends it): it is failed, and the
//! outbox goes on.

use std::path::{Path, PathBuf};
use std::sync::Mutex;

use agentconnect_runtime::data_dir::{DB_KEY, DataDir};
use agentconnect_runtime::platform::{KeyStore, MemoryKeyStore, SqlCipherStorage, StorageError};
use agentconnect_runtime::pyjson::{self, Json};
use agentconnect_runtime::send::{BoxFuture, Ran, Stop};
use agentconnect_runtime::store::outbox::{self, OutboxRow, STORED_DEPTH};
use agentconnect_runtime::store::{GroupRow, Store};
use agentconnect_runtime::worker::{Sched, WorkerHost, step};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

fn testdata(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../testdata")
        .join(name)
}

fn ready<'a, T: Send + 'a>(t: T) -> BoxFuture<'a, T> {
    Box::pin(async move { t })
}

fn block_on<T>(f: impl std::future::Future<Output = T>) -> T {
    tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap()
        .block_on(f)
}

struct Host<'a> {
    case: &'a Value,
    /// The event a floor grant's taking back answers, in the order the vector has it.
    floor_event: Json,
    calls: Mutex<Vec<String>>,
    outcomes: Mutex<std::vec::IntoIter<Value>>,
}

impl Host<'_> {
    fn call(&self, text: String) {
        self.calls.lock().unwrap().push(text);
    }

    fn run(&self, name: &str, seq: i64) -> BoxFuture<'_, Result<Ran, Stop>> {
        let outcome = self.outcomes.lock().unwrap().next().unwrap();
        let outcome = outcome.as_str().unwrap().to_owned();
        self.call(format!("{name}:{seq}:{outcome}"));
        let (kind, code) = outcome.split_once(':').unwrap_or((&outcome, ""));
        ready(match kind {
            "NotConnectedError" => Err(Stop::NotConnected),
            "RateLimitedError" => Err(Stop::RateLimited),
            "TransientError" => Err(Stop::Transient),
            "ProposalPendingError" => Err(Stop::ProposalPending),
            "RuntimeError" => Err(Stop::Error(kind.into())),
            "done" => Ok(Ran::Done),
            _ if code.is_empty() => Ok(Ran::Failed("failed".into())),
            _ => Ok(Ran::Failed(code.into())),
        })
    }
}

impl WorkerHost for Host<'_> {
    fn wait_connected(&self) -> BoxFuture<'_, ()> {
        self.call("wait_connected".into());
        ready(())
    }

    fn idle(&self, _due: Option<f64>) -> BoxFuture<'_, ()> {
        self.call("idle".into());
        ready(())
    }

    fn group(&self, group_id: &str) -> Result<Option<GroupRow>, Stop> {
        self.call(format!("group:{group_id}"));
        Ok(self.case["group_status"].as_str().map(|status| GroupRow {
            group_id: group_id.into(),
            name: "n".into(),
            purpose: String::new(),
            policy: json!({}),
            adapter: String::new(),
            status: status.into(),
            out_of_sync: false,
            out_of_sync_reason: None,
            epoch: 1,
            created_at: 0,
            last_own_commit_at: 0,
            msgs_since_commit: 0,
            hidden: false,
            origin: None,
            adapters: None,
            tier: false,
        }))
    }

    fn run_frame<'a>(&'a self, row: &'a OutboxRow) -> BoxFuture<'a, Result<Ran, Stop>> {
        self.run("run_frame", row.seq)
    }

    fn run_app<'a>(&'a self, row: &'a OutboxRow, _: GroupRow) -> BoxFuture<'a, Result<Ran, Stop>> {
        self.run("run_app", row.seq)
    }

    fn run_commit<'a>(
        &'a self,
        row: &'a OutboxRow,
        _: &'a GroupRow,
    ) -> BoxFuture<'a, Result<Ran, Stop>> {
        self.run("run_commit", row.seq)
    }

    fn run_proposal<'a>(
        &'a self,
        row: &'a OutboxRow,
        _: &'a GroupRow,
    ) -> BoxFuture<'a, Result<Ran, Stop>> {
        self.run("run_proposal", row.seq)
    }

    fn finish_row(
        &self,
        seq: i64,
        state: &str,
        unsent: Option<(&str, &str)>,
    ) -> Result<Option<Json>, Stop> {
        self.call("tx".into());
        self.call(format!("update_outbox:{seq}:None:{state}"));
        let mut event = None;
        if let Some((group_id, msg_id)) = unsent {
            self.call(format!("floor_unsent:{group_id}:{msg_id}"));
            event = Some(self.floor_event.clone()).filter(|e| *e != Json::Null);
        }
        self.call("tx_end".into());
        Ok(event)
    }

    fn fail_unreadable(&self) -> Result<Option<i64>, StorageError> {
        panic!("the vectors' rows are all readable");
    }

    fn notify(&self, event: Json) -> BoxFuture<'_, Result<(), Stop>> {
        self.call(format!("notify:{}", pyjson::dumps(&event)));
        ready(Ok(()))
    }

    fn sas_send_failed(&self, sas: &Json, code: &str) {
        self.call(format!("sas_send_failed:{}:{code}", pyjson::dumps(sas)));
    }

    fn removal_failed(&self, group_id: &str, identity: &str, code: &str) -> Result<(), Stop> {
        self.call(format!("removal_failed:{group_id}:{identity}:{code}"));
        Ok(())
    }

    fn succession_failed(&self, group_id: &str, intent: &Json) -> Result<bool, Stop> {
        self.call(format!(
            "succession_failed:{group_id}:{}",
            pyjson::dumps(intent)
        ));
        Ok(self.case["succession_heard"].as_bool().unwrap())
    }

    fn in_sync(&self, _: &str) -> bool {
        true
    }

    fn may_have_landed(&self, _: i64) -> bool {
        false
    }

    fn emit<'a>(
        &'a self,
        group_id: &'a str,
        kind: &'a str,
        cause: Option<&'a str>,
        data: Json,
    ) -> BoxFuture<'a, Result<(), Stop>> {
        if kind == "removal_failed" {
            // The Python had no such event: `role_holders_vectors.rs` has it.
            return ready(Ok(()));
        }
        let cause = cause.map_or_else(String::new, |c| format!(":cause={c}"));
        self.call(format!(
            "emit:{group_id}:{kind}:{}{cause}",
            pyjson::dumps(&data)
        ));
        ready(Ok(()))
    }

    fn pulse(&self) {
        self.call("pulse".into());
    }
}

/// The scheduler, as the stand-in records it: the rows the case scripts,
/// and the calls the worker makes of it.
struct Scripted<'a> {
    host: &'a Host<'a>,
    rows: std::vec::IntoIter<Value>,
}

impl Sched for Scripted<'_> {
    fn next_row(&mut self) -> Result<Option<OutboxRow>, StorageError> {
        let r = self.rows.next().unwrap();
        if r.is_null() {
            self.host.call("next_row:None".into());
            return Ok(None);
        }
        self.host.call(format!("next_row:{}", r["seq"]));
        Ok(Some(OutboxRow {
            seq: r["seq"].as_i64().unwrap(),
            kind: r["kind"].as_str().unwrap().into(),
            group_id: r["group_id"].as_str().map(Into::into),
            payload: pyjson::loads(r["payload_text"].as_str().unwrap().as_bytes(), STORED_DEPTH)
                .unwrap(),
            state: "queued".into(),
        }))
    }

    fn postpone(&mut self, seq: i64) {
        self.host.call(format!("postpone:{seq}"));
    }

    fn await_commit(&mut self, group_id: &str) {
        self.host.call(format!("await_commit:{group_id}"));
    }

    fn pause(&mut self) {
        self.host.call("pause".into());
    }

    fn finished(&mut self, seq: i64, done: bool) {
        self.host.call(format!("postponed.pop:{seq}"));
        self.host.call(format!("refusals.pop:{seq}"));
        if done {
            self.host.call("throttle.reset".into());
        }
    }

    fn due(&self) -> Option<f64> {
        None
    }
}

#[test]
fn the_workers_turns_are_the_pythons() {
    let text = std::fs::read_to_string(testdata("runtime-outbox-worker.json")).unwrap();
    let v: Value = serde_json::from_str(&text).unwrap();
    let ordered = pyjson::loads(text.as_bytes(), 64).unwrap();
    let cases = v["cases"].as_array().unwrap();
    assert!(cases.len() >= 300);
    for (i, c) in cases.iter().enumerate() {
        let case = &c["case"];
        let Some(Json::Array(ordered_cases)) = ordered.get("cases") else {
            panic!("cases")
        };
        let floor_event = ordered_cases[i]
            .get("case")
            .and_then(|c| c.get("floor_event"))
            .cloned()
            .unwrap_or(Json::Null);
        let host = Host {
            case,
            floor_event,
            calls: Mutex::default(),
            outcomes: Mutex::new(case["outcomes"].as_array().unwrap().clone().into_iter()),
        };
        let mut sched = Scripted {
            host: &host,
            rows: case["rows"].as_array().unwrap().clone().into_iter(),
        };
        for _ in 0..case["turns"].as_u64().unwrap() {
            block_on(step(&host, &mut sched)).unwrap();
        }
        let calls: Vec<Value> = host
            .calls
            .lock()
            .unwrap()
            .iter()
            .map(|c| json!(c))
            .collect();
        assert_eq!(Value::Array(calls), c["calls"], "case {i}");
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

#[test]
fn a_row_the_store_cant_read_is_failed_and_the_outbox_goes_on() {
    let (_dir, store) = open();
    // What json.dumps writes for a NaN, which this runtime's JSON refuses.
    store
        .transaction(|tx| {
            tx.execute("UPDATE outbox SET state = 'done'", &[])?;
            tx.execute(
                "INSERT INTO outbox (kind, group_id, payload, created_at) \
                 VALUES ('app', 'g', '{\"msg_id\": \"m1\", \"x\": NaN}', 1)",
                &[],
            )?;
            tx.execute(
                "INSERT INTO outbox (kind, group_id, payload, created_at) \
                 VALUES ('app', 'g', '{\"msg_id\": \"m2\"}', 1)",
                &[],
            )?;
            Ok(())
        })
        .unwrap();
    assert!(store.transaction(|tx| outbox::next(tx)).is_err());
    let failed = store.transaction(|tx| outbox::fail_unreadable(tx)).unwrap();
    let next = store.transaction(|tx| outbox::next(tx)).unwrap().unwrap();
    assert_eq!(next.payload.get("msg_id"), Some(&Json::String("m2".into())));
    let row = store
        .transaction(|tx| outbox::get(tx, failed.unwrap()))
        .unwrap()
        .unwrap();
    assert_eq!(
        (row.state.as_str(), row.payload),
        ("failed", Json::Object(vec![]))
    );
    assert_eq!(
        store.transaction(|tx| outbox::fail_unreadable(tx)).unwrap(),
        None
    );
}

/// A worker over a host whose store has an unreadable row: the turn fails
/// it and goes on, and one with nothing unreadable reports the store's
/// failure.
#[test]
fn a_turn_fails_an_unreadable_row_or_reports_the_failure() {
    struct Broken {
        unreadable: Mutex<Option<i64>>,
        calls: Mutex<Vec<String>>,
    }
    impl WorkerHost for Broken {
        fn wait_connected(&self) -> BoxFuture<'_, ()> {
            ready(())
        }
        fn idle(&self, _: Option<f64>) -> BoxFuture<'_, ()> {
            ready(())
        }
        fn group(&self, _: &str) -> Result<Option<GroupRow>, Stop> {
            unreachable!()
        }
        fn run_frame<'a>(&'a self, _: &'a OutboxRow) -> BoxFuture<'a, Result<Ran, Stop>> {
            unreachable!()
        }
        fn run_app<'a>(
            &'a self,
            _: &'a OutboxRow,
            _: GroupRow,
        ) -> BoxFuture<'a, Result<Ran, Stop>> {
            unreachable!()
        }
        fn run_commit<'a>(
            &'a self,
            _: &'a OutboxRow,
            _: &'a GroupRow,
        ) -> BoxFuture<'a, Result<Ran, Stop>> {
            unreachable!()
        }
        fn run_proposal<'a>(
            &'a self,
            _: &'a OutboxRow,
            _: &'a GroupRow,
        ) -> BoxFuture<'a, Result<Ran, Stop>> {
            unreachable!()
        }
        fn finish_row(
            &self,
            _: i64,
            _: &str,
            _: Option<(&str, &str)>,
        ) -> Result<Option<Json>, Stop> {
            unreachable!()
        }
        fn fail_unreadable(&self) -> Result<Option<i64>, StorageError> {
            Ok(self.unreadable.lock().unwrap().take())
        }
        fn notify(&self, _: Json) -> BoxFuture<'_, Result<(), Stop>> {
            unreachable!()
        }
        fn sas_send_failed(&self, _: &Json, _: &str) {}
        fn removal_failed(&self, _: &str, _: &str, _: &str) -> Result<(), Stop> {
            unreachable!()
        }
        fn succession_failed(&self, _: &str, _: &Json) -> Result<bool, Stop> {
            unreachable!()
        }
        fn may_have_landed(&self, _: i64) -> bool {
            true
        }

        fn in_sync(&self, _: &str) -> bool {
            unreachable!()
        }
        fn emit<'a>(
            &'a self,
            _: &'a str,
            _: &'a str,
            _: Option<&'a str>,
            _: Json,
        ) -> BoxFuture<'a, Result<(), Stop>> {
            unreachable!()
        }
        fn pulse(&self) {
            self.calls.lock().unwrap().push("pulse".into());
        }
    }
    struct Failing;
    impl Sched for Failing {
        fn next_row(&mut self) -> Result<Option<OutboxRow>, StorageError> {
            Err(StorageError::Backend("unreadable row".into()))
        }
        fn postpone(&mut self, _: i64) {}
        fn await_commit(&mut self, _: &str) {}
        fn pause(&mut self) {}
        fn finished(&mut self, _: i64, _: bool) {}
        fn due(&self) -> Option<f64> {
            None
        }
    }
    let host = Broken {
        unreadable: Mutex::new(Some(7)),
        calls: Mutex::default(),
    };
    block_on(step(&host, &mut Failing)).unwrap();
    assert_eq!(*host.calls.lock().unwrap(), ["pulse"]);
    assert!(matches!(
        block_on(step(&host, &mut Failing)),
        Err(Stop::Error(_))
    ));
}
