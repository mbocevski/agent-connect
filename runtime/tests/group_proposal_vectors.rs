//! Contract vector `testdata/runtime-group-proposals.json`: a leave
//! proposal's outbox row runs as `GroupService.run_proposal` runs it. Over
//! the same scripted world (the core's epochs, the leave under way or
//! ended, the owner's hand-over, the members and pending leaves, the
//! core's and the relay's answers), the Rust runtime asks the same, in the
//! same order, and answers the same. The Python side is
//! `daemon/tests/test_runtime_vectors.py`.

use std::path::{Path, PathBuf};
use std::sync::Mutex;

use agentconnect_runtime::commit::Refusal;
use agentconnect_runtime::groups::proposal::{ProposalHost, run_proposal};
use agentconnect_runtime::outbox::Refused;
use agentconnect_runtime::pyjson::{self, Json};
use agentconnect_runtime::send::{BoxFuture, Ran, Stop};
use agentconnect_runtime::store::GroupRow;
use agentconnect_runtime::store::outbox::OutboxRow;
use serde_json::Value;

fn testdata(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../testdata")
        .join(name)
}

fn block_on<T>(f: impl std::future::Future<Output = T>) -> T {
    tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap()
        .block_on(f)
}

fn json(v: &Value) -> Json {
    pyjson::loads(v.to_string().as_bytes(), 64).unwrap()
}

/// Python's `str()` of a bool.
fn py_bool(b: bool) -> &'static str {
    if b { "True" } else { "False" }
}

struct Host<'a> {
    case: &'a Value,
    mailbox: String,
    group_id: String,
    calls: Mutex<Vec<String>>,
    taken: Mutex<std::collections::BTreeMap<&'static str, usize>>,
}

impl Host<'_> {
    fn call(&self, text: String) {
        self.calls.lock().unwrap().push(text);
    }

    /// The next of the case's answers under `key`, the last one again
    /// once they run out.
    fn next(&self, key: &'static str) -> &Value {
        let mut taken = self.taken.lock().unwrap();
        let i = taken.entry(key).or_insert(0);
        let answers = self.case[key].as_array().unwrap();
        let answer = &answers[(*i).min(answers.len() - 1)];
        *i += 1;
        answer
    }
}

impl ProposalHost for Host<'_> {
    fn mailbox(&self) -> &str {
        &self.mailbox
    }

    fn epoch(&self, group_id: &str) -> Result<i64, Stop> {
        let e = self.next("epochs").as_i64().unwrap();
        self.call(format!("epoch:{group_id}:{e}"));
        Ok(e)
    }

    fn leaving(&self, group_id: &str) -> Result<bool, Stop> {
        let leaving = self.case["leaving"].as_bool().unwrap();
        self.call(format!("leaving:{group_id}:{}", py_bool(leaving)));
        Ok(leaving)
    }

    fn owner_must_transfer(&self, group_id: &str) -> Result<bool, Stop> {
        let must = self.next("owner_must_transfer").as_bool().unwrap();
        self.call(format!("owner_must_transfer:{group_id}:{}", py_bool(must)));
        Ok(must)
    }

    fn blocked<'a>(&'a self, group_id: &'a str) -> BoxFuture<'a, Result<(), Stop>> {
        self.call(format!("blocked:{group_id}"));
        Box::pin(async { Ok(()) })
    }

    fn members(&self, group_id: &str) -> Result<Vec<Json>, Stop> {
        self.call(format!("members:{group_id}"));
        Ok(self.case["members"]
            .as_array()
            .unwrap()
            .iter()
            .map(json)
            .collect())
    }

    fn pending_leaves(&self, group_id: &str) -> Result<Vec<Json>, Stop> {
        self.call(format!("pending_leaves:{group_id}"));
        Ok(self.case["pending_leaves"]
            .as_array()
            .unwrap()
            .iter()
            .map(json)
            .collect())
    }

    fn propose_leave(&self, group_id: &str) -> Result<Option<(Vec<u8>, i64)>, Stop> {
        self.call(format!("propose_leave:{group_id}"));
        match self.case["propose"].as_str().unwrap() {
            "refused" => Ok(None),
            "transient" => Err(Stop::Transient),
            _ => {
                let proposal = agentconnect_core::encoding::b64_decode(
                    self.case["proposal"].as_str().unwrap(),
                    "proposal",
                )
                .unwrap();
                // The Python reads the epoch next, with nothing in between.
                Ok(Some((proposal, self.epoch(group_id)?)))
            }
        }
    }

    /// Never on the Python's one loop: `node/mismatch_leave/tests.rs` has it.
    fn left_epoch(&self, _group_id: &str, _epoch: i64) -> Result<bool, Stop> {
        Ok(false)
    }

    fn new_msg_id(&self) -> Result<String, Stop> {
        let id = self.next("msg_ids").as_str().unwrap().to_owned();
        self.call(format!("new_msg_id:{id}"));
        Ok(id)
    }

    fn update_outbox(&self, seq: i64, payload: &Json) -> Result<(), Stop> {
        self.call(format!("update_outbox:{seq}:{}", pyjson::dumps(payload)));
        Ok(())
    }

    fn request<'a>(
        &'a self,
        frame: Json,
        msg_id: &'a str,
    ) -> BoxFuture<'a, Result<Result<(), Refusal>, Stop>> {
        self.call(format!("request:{}:{msg_id}", pyjson::dumps(&frame)));
        let answer = &self.case["answer"];
        let out = if answer == "not_connected" {
            Err(Stop::NotConnected)
        } else if let Some(code) = answer.get("refused").and_then(Value::as_str) {
            Ok(Err(Refusal {
                code: code.into(),
                current_epoch: None,
            }))
        } else {
            Ok(Ok(()))
        };
        Box::pin(async move { out })
    }

    fn refused(&self, seq: i64, code: &str) -> Refused {
        self.call(format!("refused_for_now:{seq}:{}:{code}", self.group_id));
        Refused::Postpone
    }

    fn on_group_refused<'a>(
        &'a self,
        group_id: &'a str,
        code: &'a str,
    ) -> BoxFuture<'a, Result<(), Stop>> {
        self.call(format!("on_group_refused:{group_id}:{code}"));
        Box::pin(async { Ok(()) })
    }
}

/// The answer as the vector writes it.
fn outcome(ran: Result<Ran, Stop>) -> String {
    match ran {
        Ok(Ran::Done) => "done".into(),
        Ok(Ran::Failed(code)) => code,
        Err(Stop::NotConnected) => "raises:NotConnectedError".into(),
        // The core's `CoreError` and the relay's "not now"
        // (`TransientError`) are one here.
        Err(Stop::Transient) => "raises:transient".into(),
        Err(other) => format!("{other:?}"),
    }
}

/// An active group row named `group_id`.
fn group(group_id: &str) -> GroupRow {
    GroupRow {
        group_id: group_id.into(),
        name: "g".into(),
        purpose: String::new(),
        policy: Value::Object(serde_json::Map::new()),
        adapter: "a2a".into(),
        status: "active".into(),
        out_of_sync: false,
        out_of_sync_reason: None,
        epoch: 0,
        created_at: 0,
        last_own_commit_at: 0,
        msgs_since_commit: 0,
        hidden: false,
        origin: None,
        adapters: None,
        tier: false,
    }
}

#[test]
fn a_leave_proposal_runs_as_the_python_runs_it() {
    let raw = std::fs::read_to_string(testdata("runtime-group-proposals.json")).unwrap();
    let v: Value = serde_json::from_str(&raw).unwrap();
    let group_id = v["group"].as_str().unwrap();
    let cases = v["cases"].as_array().unwrap();
    // The payloads as stored, their keys in order.
    let ordered = pyjson::loads(raw.as_bytes(), 64).unwrap();
    let Some(Json::Array(ordered)) = ordered.get("cases") else {
        panic!("no cases")
    };
    assert!(cases.len() >= 100);
    for (case, ordered) in cases.iter().zip(ordered) {
        let host = Host {
            case: &case["case"],
            mailbox: v["mailbox"].as_str().unwrap().to_owned(),
            group_id: group_id.into(),
            calls: Mutex::default(),
            taken: Mutex::default(),
        };
        let row = OutboxRow {
            seq: v["seq"].as_i64().unwrap(),
            kind: "proposal".into(),
            group_id: Some(group_id.into()),
            payload: ordered
                .get("case")
                .and_then(|c| c.get("payload"))
                .unwrap()
                .clone(),
            state: "queued".into(),
        };
        let group = group(group_id);
        let ran = block_on(run_proposal(&host, &row, &group));
        let want: Vec<String> = case["calls"]
            .as_array()
            .unwrap()
            .iter()
            .map(|c| c.as_str().unwrap().to_owned())
            .collect();
        assert_eq!(*host.calls.lock().unwrap(), want, "{case}");
        let want = match case["outcome"].as_str().unwrap() {
            "raises:CoreError" | "raises:TransientError" => "raises:transient",
            other => other,
        };
        assert_eq!(outcome(ran), want, "{case}");
    }
}

/// A stored payload the Python never writes: one that isn't an object has
/// no proposal to send, so the row builds one (here, with no leave under
/// way, it fails); a stored envelope whose message id isn't text goes out
/// under that value's text.
#[test]
fn an_odd_stored_payload_is_read_as_the_python_reads_it() {
    let case = serde_json::json!({
        "epochs": [3], "leaving": false, "answer": "taken",
    });
    let host = Host {
        case: &case,
        mailbox: "mbox".into(),
        group_id: "g".into(),
        calls: Mutex::default(),
        taken: Mutex::default(),
    };
    let row = |payload: Json| OutboxRow {
        seq: 1,
        kind: "proposal".into(),
        group_id: Some("g".into()),
        payload,
        state: "queued".into(),
    };
    let ran = block_on(run_proposal(&host, &row(Json::Null), &group("g")));
    assert_eq!(outcome(ran), "failed");
    assert_eq!(*host.calls.lock().unwrap(), ["leaving:g:False"]);
    host.calls.lock().unwrap().clear();
    let stored = pyjson::loads(br#"{"env": {"epoch": 3, "msg_id": 7}}"#, 8).unwrap();
    let ran = block_on(run_proposal(&host, &row(stored), &group("g")));
    assert_eq!(outcome(ran), "done");
    let calls = host.calls.lock().unwrap();
    assert_eq!(calls[0], "epoch:g:3");
    assert!(calls[1].ends_with(":7"), "{calls:?}");
}
