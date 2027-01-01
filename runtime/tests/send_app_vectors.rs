//! Contract vector `testdata/runtime-send-app.json`: sealing and sending an
//! application message's row asks the same of the runtime, in the same order,
//! with the same arguments, and ends the same way, as the Python engine's own
//! `_run_app` does, over the same scripted answers: the cadence Update and its
//! row, the ceremony message checks, the seal transaction (the floor and
//! beacon fills, the exact plaintext sealed, the stored payload), each relay
//! answer and the row's "not now" count.

use std::path::{Path, PathBuf};
use std::sync::Mutex;

use agentconnect_runtime::commit::Refusal;
use agentconnect_runtime::outbox::{Conflict, MAX_COMMIT_ATTEMPTS, Refused, Scheduler};
use agentconnect_runtime::pyjson::{self, Json};
use agentconnect_runtime::send::{AppHost, BoxFuture, Ran, SealSteps, SealTx, Stop, run_app};
use agentconnect_runtime::store::GroupRow;
use agentconnect_runtime::store::outbox::{OutboxRow, SENT_BEFORE, STORED_DEPTH};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

/// The payload's text, without the mark of an envelope that was sent and
/// dropped, which the Python didn't keep.
fn as_the_python(payload: &Json) -> String {
    let mut payload = payload.clone();
    if let Json::Object(members) = &mut payload {
        members.retain(|(key, _)| key != SENT_BEFORE);
    }
    pyjson::dumps(&payload)
}

const GROUP: &str = "fIdXQ_h9VnIUKzSKeIp6xw";
const START: i64 = 1_735_689_600;

fn testdata(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../testdata")
        .join(name)
}

fn loads(text: &str) -> Json {
    pyjson::loads(text.as_bytes(), STORED_DEPTH).unwrap()
}

fn py(b: bool) -> &'static str {
    if b { "True" } else { "False" }
}

fn group(g: &Value) -> GroupRow {
    GroupRow {
        group_id: GROUP.into(),
        name: "n".into(),
        purpose: String::new(),
        policy: json!({}),
        adapter: String::new(),
        status: "active".into(),
        out_of_sync: g["out_of_sync"].as_bool().unwrap(),
        out_of_sync_reason: None,
        epoch: g["epoch"].as_i64().unwrap(),
        created_at: 0,
        last_own_commit_at: 0,
        msgs_since_commit: 0,
        hidden: false,
        origin: None,
        adapters: None,
        tier: false,
    }
}

/// Set `key` in an object as a Python dict does.
fn set(obj: &mut Json, key: &str, value: Json) {
    if let Json::Object(m) = obj {
        match m.iter_mut().find(|(k, _)| k == key) {
            Some(member) => member.1 = value,
            None => m.push((key.to_owned(), value)),
        }
    }
}

struct Host<'a> {
    case: &'a Value,
    calls: Mutex<Vec<String>>,
    taken: Mutex<std::collections::BTreeMap<&'static str, usize>>,
    scheduler: Mutex<Scheduler>,
    last_epoch: Mutex<u64>,
    conflicts: Mutex<u32>,
}

impl Host<'_> {
    fn call(&self, text: String) {
        self.calls.lock().unwrap().push(text);
    }

    /// The case's next answer under `key`, the last one again once used up.
    fn next(&self, key: &'static str) -> Value {
        let mut taken = self.taken.lock().unwrap();
        let i = taken.entry(key).or_insert(0);
        let answers = self.case[key].as_array().unwrap();
        let answer = answers[(*i).min(answers.len() - 1)].clone();
        *i += 1;
        answer
    }
}

struct Tx<'a, 'b>(&'a Host<'b>);

impl SealTx for Tx<'_, '_> {
    fn floor_seal(
        &mut self,
        group_id: &str,
        payload: &mut Json,
        epoch: u64,
    ) -> Result<Option<Json>, Stop> {
        self.0.call(format!(
            "floor_seal:{group_id}:{}:{epoch}",
            as_the_python(payload)
        ));
        if let Json::Object(m) = payload
            && let Some((_, inner)) = m.iter_mut().find(|(k, _)| k == "inner")
            && let Json::Object(im) = inner
            && let Some((_, body)) = im.iter_mut().find(|(k, _)| k == "body")
        {
            set(body, "counter", Json::Number((epoch + 1).into()));
        }
        let text = self.0.case["floor_event_text"].as_str().unwrap();
        let event = pyjson::loads(text.as_bytes(), 64).unwrap();
        Ok(Some(event).filter(|v| *v != Json::Null))
    }

    fn unsealed(&mut self, _: i64) -> Result<bool, Stop> {
        Ok(true)
    }

    // The hop has tests on the node (`outbox.rs`).
    fn hop_seal(&mut self, _: &str, _: &mut Json, _: &OutboxRow) -> Result<(), Stop> {
        Ok(())
    }

    fn freshness_seal(&mut self, inner: &mut Json, epoch: u64) {
        self.0
            .call(format!("freshness_seal:{}:{epoch}", pyjson::dumps(inner)));
        if inner.get("kind") == Some(&Json::String("beacon".into())) {
            set(
                inner,
                "body",
                Json::Object(vec![
                    ("epoch".into(), Json::Number(epoch.into())),
                    ("at".into(), Json::Number(START.into())),
                ]),
            );
        }
    }

    fn seal(
        &mut self,
        group_id: &str,
        plaintext: &[u8],
        _row: &OutboxRow,
    ) -> Result<(Vec<u8>, u64), Stop> {
        self.0.call(format!(
            "seal:{group_id}:{}",
            String::from_utf8(plaintext.to_vec()).unwrap()
        ));
        if self.0.case["seal_fails"].as_bool().unwrap() {
            return Err(Stop::Transient);
        }
        // The epoch the core is in when it seals: the one last read, moved
        // on by a commit merged meanwhile when the case says so.
        let moved = self.0.case["epoch_moves"].as_u64().unwrap_or(0);
        let epoch = *self.0.last_epoch.lock().unwrap() + moved;
        Ok((Sha256::digest(plaintext)[..8].to_vec(), epoch))
    }

    fn store_payload(&mut self, seq: i64, payload: &Json) -> Result<(), Stop> {
        self.0.call(format!(
            "update_outbox:{seq}:{}:None",
            as_the_python(payload)
        ));
        Ok(())
    }
}

fn ready<'a, T: Send + 'a>(t: T) -> BoxFuture<'a, T> {
    Box::pin(async move { t })
}

impl AppHost for Host<'_> {
    fn mailbox(&self) -> &str {
        "mbox-self"
    }

    fn now(&self) -> i64 {
        START
    }

    fn epoch(&self, group_id: &str) -> Result<u64, Stop> {
        let e = self.next("epochs").as_u64().unwrap();
        *self.last_epoch.lock().unwrap() = e;
        self.call(format!("epoch:{group_id}:{e}"));
        Ok(e)
    }

    fn update_due(&self, group: &GroupRow) -> bool {
        let due = self.next("update_due").as_bool().unwrap();
        self.call(format!(
            "update_due:{}:{}:{}",
            group.group_id,
            group.epoch,
            py(due)
        ));
        due
    }

    fn sas_defer(&self, group_id: &str) -> bool {
        let d = self.case["defer"].as_bool().unwrap();
        self.call(format!("sas_defer:{group_id}:{}", py(d)));
        d
    }

    fn sas_stale(&self, sas: &Json, epoch: u64) -> bool {
        let st = self.case["stale"].as_bool().unwrap();
        self.call(format!(
            "sas_stale:{}:{epoch}:{}",
            pyjson::dumps(sas),
            py(st)
        ));
        st
    }

    fn has_pending_proposals(&self, group_id: &str) -> Result<bool, Stop> {
        let p = self.case["pending"].as_bool().unwrap();
        self.call(format!("has_pending_proposals:{group_id}:{}", py(p)));
        Ok(p)
    }

    fn alone(&self, group_id: &str) -> Result<bool, Stop> {
        let alone = self.case["alone"].as_bool().unwrap();
        self.call(format!("alone:{group_id}:{}", py(alone)));
        Ok(alone)
    }

    fn sas_on_sealed(&self, sas: Option<&Json>) {
        self.call(format!(
            "sas_on_sealed:{}",
            pyjson::dumps(sas.unwrap_or(&Json::Null))
        ));
    }

    fn sas_on_sent(&self, sas: &Json) {
        self.call(format!("sas_on_sent:{}", pyjson::dumps(sas)));
    }

    fn floor_confirmed(&self, group_id: &str, msg_id: &str) -> Result<(), Stop> {
        self.call(format!("floor_confirmed:{group_id}:{msg_id}"));
        Ok(())
    }

    fn seal_tx(&self, f: &mut SealSteps<'_>) -> Result<Option<Json>, Stop> {
        self.call("tx".into());
        let out = f(&mut Tx(self));
        self.call(if out.is_ok() { "tx_end" } else { "tx_rollback" }.into());
        out
    }

    fn notify(&self, event: Json) -> BoxFuture<'_, Result<(), Stop>> {
        // The floor's event as the Python stand-in wrote it, keys in order.
        let text = self.case["floor_event_text"].as_str().unwrap();
        assert_eq!(pyjson::dumps(&event), text);
        self.call(format!("notify:{text}"));
        ready(Ok(()))
    }

    fn request<'a>(
        &'a self,
        frame: Json,
        msg_id: &'a str,
    ) -> BoxFuture<'a, Result<Result<(), Refusal>, Stop>> {
        let answer = self.next("answers").as_str().unwrap().to_owned();
        self.call(format!(
            "request:{}:{msg_id}:{answer}",
            pyjson::dumps(&frame)
        ));
        ready(match answer.as_str() {
            "not_connected" => Err(Stop::NotConnected),
            "ok" => Ok(Ok(())),
            code => Ok(Err(Refusal {
                code: code.into(),
                current_epoch: self.case["current_epoch"].as_u64(),
            })),
        })
    }

    /// As the Python runtime: sealed again at once, up to the last try. A
    /// case that `waits` does so when it may.
    fn conflicted(
        &self,
        seq: i64,
        payload: &Json,
        group_id: &str,
        sealed: u64,
        late: bool,
    ) -> Result<Conflict, Stop> {
        if self.case["waits"] == true {
            let payload = as_the_python(payload);
            self.call(format!(
                "conflicted:{seq}:{payload}:{group_id}:{sealed}:{late}"
            ));
            if late {
                return Ok(Conflict::Wait);
            }
        }
        let mut conflicts = self.conflicts.lock().unwrap();
        *conflicts += 1;
        Ok(if *conflicts < MAX_COMMIT_ATTEMPTS {
            Conflict::Again
        } else {
            Conflict::Fail
        })
    }

    fn refused(&self, seq: i64, code: &str) -> Refused {
        self.scheduler.lock().unwrap().refused(seq, code)
    }

    fn forget_refusals(&self, seq: i64) {
        self.scheduler.lock().unwrap().finished(seq, false);
    }

    fn on_group_refused<'a>(
        &'a self,
        group_id: &'a str,
        code: &'a str,
    ) -> BoxFuture<'a, Result<(), Stop>> {
        self.call(format!("on_group_refused:{group_id}:{code}"));
        ready(if self.case["refused_raises"].as_bool().unwrap_or(false) {
            Err(Stop::Transient)
        } else {
            Ok(())
        })
    }

    fn bump_messages(&self, group_id: &str) -> Result<(), Stop> {
        self.call(format!("bump_messages:{group_id}"));
        Ok(())
    }

    fn enqueue(&self, kind: &str, group_id: &str, payload: &Json, now: i64) -> Result<i64, Stop> {
        self.call(format!(
            "enqueue:{kind}:{group_id}:{}:{now}",
            as_the_python(payload)
        ));
        Ok(self.case["update_seq"].as_i64().unwrap())
    }

    fn update_outbox(
        &self,
        seq: i64,
        payload: Option<&Json>,
        state: Option<&str>,
    ) -> Result<(), Stop> {
        let payload = payload.map_or_else(|| "None".to_owned(), as_the_python);
        self.call(format!(
            "update_outbox:{seq}:{payload}:{}",
            state.unwrap_or("None")
        ));
        Ok(())
    }

    fn outbox_row(&self, seq: i64) -> Result<Option<OutboxRow>, Stop> {
        self.call(format!("outbox_row:{seq}"));
        Ok(self.case["update_state"].as_str().map(|state| OutboxRow {
            seq,
            kind: "commit".into(),
            group_id: Some(GROUP.into()),
            payload: loads(r#"{"intent": {"type": "update"}}"#),
            state: state.into(),
        }))
    }

    fn group(&self, group_id: &str) -> Result<Option<GroupRow>, Stop> {
        self.call(format!("group:{group_id}"));
        let after = &self.case["group_after"];
        Ok((!after.is_null()).then(|| group(after)))
    }

    fn run_commit<'a>(
        &'a self,
        row: &'a OutboxRow,
        g: &'a GroupRow,
    ) -> BoxFuture<'a, Result<String, Stop>> {
        let outcome = self.case["commit"].as_str().unwrap();
        self.call(format!("run_commit:{}:{}:{outcome}", row.seq, g.group_id));
        ready(if outcome == "transient" {
            Err(Stop::Transient)
        } else {
            Ok(outcome.to_owned())
        })
    }
}

fn block_on<T>(f: impl std::future::Future<Output = T>) -> T {
    tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap()
        .block_on(f)
}

fn ended(result: &Result<Ran, Stop>) -> Value {
    match result {
        Ok(Ran::Done) => json!({"state": "done", "code": null}),
        Ok(Ran::Failed(code)) => json!({"state": "failed", "code": code}),
        Ok(Ran::Refused(code)) => json!({"state": "refused", "code": code}),
        Err(Stop::RateLimited) => json!({"raised": "RateLimitedError"}),
        Err(Stop::Transient) => json!({"raised": "TransientError"}),
        Err(Stop::ProposalPending) => json!({"raised": "ProposalPendingError"}),
        Err(Stop::NotConnected) => json!({"raised": "NotConnectedError"}),
        Err(Stop::LeftMeanwhile) => json!({"raised": "LeftMeanwhileError"}),
        Err(Stop::Behind) => json!({"raised": "behind"}),
        Err(Stop::Error(e)) => json!({"raised": e}),
    }
}

fn cases() -> Vec<Value> {
    let text = std::fs::read_to_string(testdata("runtime-send-app.json")).unwrap();
    let v: Value = serde_json::from_str(&text).unwrap();
    v["cases"].as_array().unwrap().clone()
}

#[test]
fn an_application_message_is_sealed_and_sent_as_the_python_does() {
    let cases = cases();
    assert!(cases.len() >= 170);
    for (i, c) in cases.iter().enumerate() {
        let case = &c["case"];
        let mut scheduler = Scheduler::new(Box::new(|| 0.5));
        for r in case["refusals"].as_array().unwrap() {
            for _ in 0..r[1].as_i64().unwrap() {
                scheduler.refused(r[0].as_i64().unwrap(), "internal");
            }
        }
        let host = Host {
            case,
            calls: Mutex::default(),
            taken: Mutex::default(),
            scheduler: Mutex::new(scheduler),
            last_epoch: Mutex::new(0),
            conflicts: Mutex::new(0),
        };
        let row = OutboxRow {
            seq: 1,
            kind: "app".into(),
            group_id: Some(GROUP.into()),
            payload: loads(case["payload_text"].as_str().unwrap()),
            state: "queued".into(),
        };
        let result = block_on(run_app(&host, &row, group(&case["group"])));
        let calls: Vec<Value> = host
            .calls
            .lock()
            .unwrap()
            .iter()
            .map(|c| json!(c))
            .collect();
        assert_eq!(Value::Array(calls), c["calls"], "case {i}");
        assert_eq!(ended(&result), c["ended"], "case {i}");
        let refusals: Vec<Value> = host
            .scheduler
            .lock()
            .unwrap()
            .state()
            .refusals
            .iter()
            .map(|(s, n)| json!([s, n]))
            .collect();
        assert_eq!(Value::Array(refusals), c["refusals"], "case {i}");
    }
}

#[test]
fn the_vectors_end_every_way() {
    let cases = cases();
    for want in [
        json!({"state": "done", "code": null}),
        json!({"state": "failed", "code": "attempts_exhausted"}),
        json!({"state": "failed", "code": "out_of_sync"}),
        json!({"state": "failed", "code": "sas_stale"}),
        json!({"state": "failed", "code": "proposal_pending"}),
        json!({"state": "failed", "code": "no_recipients"}),
        json!({"state": "failed", "code": "unknown_group"}),
        json!({"raised": "ProposalPendingError"}),
        json!({"raised": "RateLimitedError"}),
        json!({"raised": "TransientError"}),
        json!({"raised": "NotConnectedError"}),
    ] {
        assert!(cases.iter().any(|c| c["ended"] == want), "{want}");
    }
    for call in [
        "run_commit",
        "floor_seal",
        "notify",
        "tx_rollback",
        "enqueue",
        "floor_confirmed",
        "sas_on_sent",
    ] {
        assert!(
            cases.iter().any(|c| c["calls"]
                .as_array()
                .unwrap()
                .iter()
                .any(|x| x.as_str().unwrap().starts_with(call))),
            "{call}"
        );
    }
}

#[test]
fn canonical_is_json_dumps_sorted_compact_and_unescaped() {
    let v = loads(r#"{"b": [1, 1.5, true, null], "a": "ü\n\"\u0001\u007f😀"}"#);
    assert_eq!(
        String::from_utf8(agentconnect_runtime::send::canonical(&v)).unwrap(),
        "{\"a\":\"ü\\n\\\"\\u0001\u{7f}😀\",\"b\":[1,1.5,true,null]}"
    );
}

/// A case with every answer a run may ask for: nothing due, no ceremony,
/// the relay takes it.
fn plain_case(payload: &str, answers: &[&str]) -> Value {
    json!({
        "payload_text": payload,
        "group": {"out_of_sync": false, "epoch": 1},
        "update_due": [true],
        "alone": false,
        "defer": false,
        "epochs": [1],
        "stale": false,
        "pending": false,
        "seal_fails": false,
        "floor_event_text": "null",
        "answers": answers,
        "refusals": [],
        "update_seq": 7,
        "update_state": null,
        "commit": "done",
        "group_after": null,
    })
}

fn run_plain(case: &Value) -> (Result<Ran, Stop>, Vec<String>) {
    let host = Host {
        case,
        calls: Mutex::default(),
        taken: Mutex::default(),
        scheduler: Mutex::new(Scheduler::new(Box::new(|| 0.5))),
        last_epoch: Mutex::new(0),
        conflicts: Mutex::new(0),
    };
    let row = OutboxRow {
        seq: 1,
        kind: "app".into(),
        group_id: Some(GROUP.into()),
        payload: loads(case["payload_text"].as_str().unwrap()),
        state: "queued".into(),
    };
    let result = block_on(run_app(&host, &row, group(&case["group"])));
    let calls = host.calls.lock().unwrap().clone();
    (result, calls)
}

#[test]
fn a_row_that_isnt_one_the_engine_queues_stops_with_an_error() {
    // An Update row that isn't a seq, a message with no inner message and
    // one with no msg_id: the Python engine raises on each.
    for payload in [
        r#"{"msg_id": "m", "inner": {}, "update_row": "x"}"#,
        r#"{"msg_id": "m", "inner": {}, "update_row": 1.5}"#,
        r#"{"msg_id": "m"}"#,
        r#"{"inner": {}}"#,
    ] {
        let (result, _) = run_plain(&plain_case(payload, &["ok"]));
        assert!(
            matches!(result, Err(Stop::Error(_))),
            "{payload}: {result:?}"
        );
    }
}

#[test]
fn a_msg_id_of_another_type_is_sent_as_python_prints_it() {
    for (msg_id, sent) in [
        ("true", "True"),
        ("false", "False"),
        ("[1]", "[1]"),
        ("null", "None"),
    ] {
        let payload = format!(r#"{{"msg_id": {msg_id}, "inner": {{}}, "update_row": 7}}"#);
        let (result, calls) = run_plain(&plain_case(&payload, &["ok"]));
        assert_eq!(result, Ok(Ran::Done), "{msg_id}");
        let request = calls.iter().find(|c| c.starts_with("request:")).unwrap();
        assert!(request.ends_with(&format!(":{sent}:ok")), "{request}");
    }
}

/// A message refused as of an epoch the relay is well past waits, handed over
/// without the envelope it won't send again. One refused as of an epoch the
/// relay should take, and a ceremony message, which a new epoch ends, don't.
#[test]
fn only_a_message_with_a_commit_on_its_way_waits_for_it() {
    let run = |payload: &str, current_epoch: Value| {
        let mut case = plain_case(payload, &["epoch_conflict", "ok"]);
        case["update_due"] = json!([false]);
        case["current_epoch"] = current_epoch;
        case["waits"] = json!(true);
        run_plain(&case)
    };
    let message = r#"{"msg_id": "m", "inner": {}}"#;
    for named in [json!(3), json!(null)] {
        let (result, calls) = run(message, named);
        assert_eq!(result, Err(Stop::Behind));
        assert_eq!(
            calls.last(),
            Some(&format!("conflicted:1:{message}:{GROUP}:1:true"))
        );
    }
    let ceremony = r#"{"msg_id": "m", "inner": {}, "sas": {"run": "r"}}"#;
    for (payload, named) in [(message, 2), (message, 0), (ceremony, 3)] {
        let (result, calls) = run(payload, json!(named));
        assert_eq!(result, Ok(Ran::Done), "{payload} {named}");
        assert!(calls.contains(&format!("conflicted:1:{payload}:{GROUP}:1:false")));
    }
}

#[test]
fn the_scheduler_prints_its_state() {
    let mut scheduler = Scheduler::new(Box::new(|| 0.0));
    scheduler.postpone(3, 10.0);
    let printed = format!("{scheduler:?}");
    assert!(
        printed.contains("postponed") && printed.contains("throttled_until"),
        "{printed}"
    );
}

#[test]
fn an_epoch_that_moves_between_its_read_and_the_seal_rolls_the_seal_back() {
    // A commit merged after the epoch was read and before the core sealed:
    // the floor's and the beacon's fills name the old epoch, so nothing is
    // stored, never sent with an envelope older than its ciphertext. It is
    // sealed again at once, and later if the epoch moves each time.
    let mut case = plain_case(r#"{"msg_id": "m", "inner": {"kind": "beacon"}}"#, &["ok"]);
    case["update_due"] = json!([false]);
    case["epoch_moves"] = json!(1);
    case["group_after"] = case["group"].clone();
    let (result, calls) = run_plain(&case);
    assert_eq!(result, Err(Stop::Transient));
    assert_eq!(calls.last().map(String::as_str), Some("tx_rollback"));
    assert!(
        !calls
            .iter()
            .any(|c| c.starts_with("request:") || c.starts_with("update_outbox:"))
    );
    // Without the move, the envelope names the epoch the core sealed in.
    case["epoch_moves"] = json!(0);
    let (result, calls) = run_plain(&case);
    assert_eq!(result, Ok(Ran::Done));
    let request = calls.iter().find(|c| c.starts_with("request:")).unwrap();
    assert!(request.contains(r#""epoch": 1,"#), "{request}");
}
