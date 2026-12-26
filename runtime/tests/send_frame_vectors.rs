//! Contract vector `testdata/runtime-send-frame.json`: sending a relay request
//! queued as a frame asks the same of the runtime, in the same order, and ends
//! the same way, as the Python engine's own `_run_frame` does, over the same
//! scripted answers.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use agentconnect_runtime::commit::Refusal;
use agentconnect_runtime::frame::{FrameHost, run_frame};
use agentconnect_runtime::outbox::{Refused, Scheduler};
use agentconnect_runtime::pyjson::{self, Json};
use agentconnect_runtime::send::{BoxFuture, Ran, Stop};
use agentconnect_runtime::store::invites::InviteRow;
use agentconnect_runtime::store::outbox::{OutboxRow, STORED_DEPTH};
use serde_json::{Value, json};

fn testdata(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../testdata")
        .join(name)
}

fn loads(text: &str) -> Json {
    pyjson::loads(text.as_bytes(), STORED_DEPTH).unwrap()
}

fn ready<'a, T: Send + 'a>(t: T) -> BoxFuture<'a, T> {
    Box::pin(async move { t })
}

struct Host<'a> {
    case: &'a Value,
    calls: Mutex<Vec<String>>,
    taken: Mutex<BTreeMap<&'static str, usize>>,
    scheduler: Mutex<Scheduler>,
}

impl Host<'_> {
    fn call(&self, text: String) {
        self.calls.lock().unwrap().push(text);
    }

    fn done<'a>(&'a self, text: String) -> BoxFuture<'a, Result<(), Stop>> {
        self.call(text);
        ready(Ok(()))
    }

    fn next(&self, key: &'static str) -> Value {
        let mut taken = self.taken.lock().unwrap();
        let i = taken.entry(key).or_insert(0);
        let answers = self.case[key].as_array().unwrap();
        let answer = answers[(*i).min(answers.len() - 1)].clone();
        *i += 1;
        answer
    }
}

impl FrameHost for Host<'_> {
    fn request<'a>(
        &'a self,
        frame: &'a Json,
        msg_id: &'a str,
    ) -> BoxFuture<'a, Result<Result<(), Refusal>, Stop>> {
        let answer = self.next("answers").as_str().unwrap().to_owned();
        self.call(format!(
            "request:{}:{msg_id}:{answer}",
            pyjson::dumps(frame)
        ));
        ready(Ok(if answer == "ok" {
            Ok(())
        } else {
            Err(Refusal {
                code: answer.as_str().into(),
                current_epoch: None,
            })
        }))
    }

    fn knock_send_frame<'a>(&'a self, payload: &'a Json) -> BoxFuture<'a, Result<Ran, Stop>> {
        self.call(format!("knock_send_frame:{}", pyjson::dumps(payload)));
        ready(Ok(if self.case["knock"] == "done" {
            Ran::Done
        } else {
            Ran::Failed("failed".into())
        }))
    }

    fn refused(&self, seq: i64, code: &str) -> Refused {
        self.scheduler.lock().unwrap().refused(seq, code)
    }

    fn on_group_create_refused<'a>(
        &'a self,
        group_id: &'a str,
        code: &'a str,
    ) -> BoxFuture<'a, Result<(), Stop>> {
        self.done(format!("on_group_create_refused:{group_id}:{code}"))
    }

    fn on_group_refused<'a>(
        &'a self,
        group_id: &'a str,
        code: &'a str,
    ) -> BoxFuture<'a, Result<(), Stop>> {
        self.done(format!("on_group_refused:{group_id}:{code}"))
    }

    fn keep_payload(&self, seq: i64, payload: &Json) -> Result<(), Stop> {
        self.call(format!("update_outbox:{seq}:{}", pyjson::dumps(payload)));
        Ok(())
    }

    fn await_welcome(&self, invite_id: &str) -> Result<(), Stop> {
        self.call(format!("await_welcome:{invite_id}"));
        Ok(())
    }

    fn finish_join(&self, invite_id: &str, status: &str) -> Result<(), Stop> {
        self.call(format!("finish_join:{invite_id}:{status}"));
        Ok(())
    }

    fn forget_secret(&self, name: &str) -> Result<(), Stop> {
        self.call(format!("forget_secret:{name}"));
        Ok(())
    }

    fn emit<'a>(&'a self, kind: &'a str, data: Json) -> BoxFuture<'a, Result<(), Stop>> {
        let data = pyjson::dumps(&data);
        self.done(format!("emit:None:{kind}:{data}"))
    }

    fn invite(&self, invite_id: &str) -> Result<Option<InviteRow>, Stop> {
        self.call(format!("invite:{invite_id}"));
        Ok(self.case["invite"].as_i64().map(|max_uses| InviteRow {
            invite_id: invite_id.into(),
            group_id: String::new(),
            expires_at: 0,
            max_uses,
            status: "open".into(),
            replica: false,
            instance: None,
            pinned_only: false,
            no_fallback: false,
            or_introduced: false,
        }))
    }

    fn approved_uses(&self, invite_id: &str) -> Result<i64, Stop> {
        self.call("approvals:approved".into());
        let n = self.case["approved"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|a| a.as_str() == Some(invite_id))
            .count();
        Ok(i64::try_from(n).unwrap())
    }

    fn set_invite_status(&self, invite_id: &str, status: &str) -> Result<(), Stop> {
        self.call(format!("set_invite_status:{invite_id}:{status}"));
        Ok(())
    }

    fn forget_invite_requests(&self, invite_id: &str) -> Result<(), Stop> {
        self.call(format!("forget_invite_requests:{invite_id}"));
        Ok(())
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
        // No fail code: the outbox loop's default.
        Ok(Ran::Failed(code)) if code == "failed" => json!({"state": "failed", "code": null}),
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
    let text = std::fs::read_to_string(testdata("runtime-send-frame.json")).unwrap();
    let v: Value = serde_json::from_str(&text).unwrap();
    v["cases"].as_array().unwrap().clone()
}

#[test]
fn a_frame_is_sent_as_the_python_sends_it() {
    let cases = cases();
    assert!(cases.len() >= 300);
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
        };
        let row = OutboxRow {
            seq: 1,
            kind: "frame".into(),
            group_id: None,
            payload: loads(case["payload_text"].as_str().unwrap()),
            state: "queued".into(),
        };
        let result = block_on(run_frame(&host, &row));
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
fn the_vectors_reach_every_path() {
    let cases = cases();
    for needle in [
        "on_group_create_refused",
        "on_group_refused",
        "finish_join",
        "update_outbox",
        "await_welcome",
        "emit:None:join_failed",
        "set_invite_status",
        "forget_invite_requests",
        "knock_send_frame",
    ] {
        assert!(
            cases.iter().any(|c| c["calls"]
                .as_array()
                .unwrap()
                .iter()
                .any(|x| x.as_str().unwrap().starts_with(needle))),
            "{needle}"
        );
    }
}

fn run_plain(
    payload: &str,
    answer: &str,
    refusals: i64,
    invite: Value,
) -> (Result<Ran, Stop>, Vec<String>) {
    let case = json!({
        "answers": [answer],
        "knock": "done",
        "invite": invite,
        "approved": ["inv1", "inv1"],
    });
    let mut scheduler = Scheduler::new(Box::new(|| 0.5));
    for _ in 0..refusals {
        scheduler.refused(1, "internal");
    }
    let host = Host {
        case: &case,
        calls: Mutex::default(),
        taken: Mutex::default(),
        scheduler: Mutex::new(scheduler),
    };
    let row = OutboxRow {
        seq: 1,
        kind: "frame".into(),
        group_id: None,
        payload: loads(payload),
        state: "queued".into(),
    };
    let result = block_on(run_frame(&host, &row));
    let calls = host.calls.lock().unwrap().clone();
    (result, calls)
}

#[test]
fn a_row_that_isnt_one_the_engine_queues_stops_with_an_error() {
    for payload in [
        r#"{"msg_id": "f"}"#,
        r#"{"frame": {"t": "join"}}"#,
        r#"{"frame": {"t": "invite.consume"}, "msg_id": "f"}"#,
    ] {
        let (result, _) = run_plain(payload, "ok", 0, Value::Null);
        assert!(
            matches!(result, Err(Stop::Error(_))),
            "{payload}: {result:?}"
        );
    }
}

#[test]
fn the_last_try_of_a_registration_or_a_release_ends_the_row() {
    // Seven "not now" answers before: the eighth uses up the row's tries.
    let (result, calls) = run_plain(
        r#"{"frame": {"t": "group.create", "group_id": "g"}, "msg_id": "f"}"#,
        "internal",
        7,
        Value::Null,
    );
    assert_eq!(result, Ok(Ran::Failed("failed".into())));
    assert!(calls.contains(&"on_group_create_refused:g:internal".to_owned()));
    let (result, _) = run_plain(
        r#"{"frame": {"t": "group.delete", "group_id": "g"}, "msg_id": "f"}"#,
        "internal",
        7,
        Value::Null,
    );
    assert_eq!(result, Ok(Ran::Failed("failed".into())));
}

#[test]
fn ids_of_other_types_are_printed_as_python_prints_them() {
    for (id, printed) in [("true", "True"), ("null", "None"), ("[1]", "[1]")] {
        let payload = format!(r#"{{"frame": {{"t": "join", "invite_id": {id}}}, "msg_id": {id}}}"#);
        let (result, calls) = run_plain(&payload, "bad_request", 0, Value::Null);
        assert_eq!(result, Ok(Ran::Failed("failed".into())), "{id}");
        assert!(
            calls.contains(&format!("finish_join:{printed}:failed")),
            "{id}: {calls:?}"
        );
        assert!(
            calls[1].ends_with(&format!(":{printed}:bad_request")),
            "{id}: {calls:?}"
        );
    }
}

/// The leave of a refused join (SPEC §9.1): whatever the relay answers is
/// about that entry, so the group on record hears of none of it. "Not now"
/// keeps the row, which holds the same bytes; anything else ends it.
#[tokio::test]
async fn an_answer_to_a_refused_joins_leave_never_reaches_the_group() {
    for (answer, ends) in [
        ("ok", Ok(Ran::Done)),
        ("not_member", Ok(Ran::Failed("failed".into()))),
        ("unknown_group", Ok(Ran::Failed("failed".into()))),
        ("epoch_conflict", Ok(Ran::Failed("failed".into()))),
        ("internal", Err(Stop::Transient)),
        ("rate_limited", Err(Stop::RateLimited)),
    ] {
        let case = json!({"answers": [answer], "invite": null, "knock": null});
        let host = Host {
            case: &case,
            calls: Mutex::default(),
            taken: Mutex::default(),
            scheduler: Mutex::new(Scheduler::new(Box::new(|| 0.5))),
        };
        let env = json!({"kind": "proposal", "group_id": "g", "msg_id": "m"});
        let mut row = OutboxRow {
            seq: 1,
            kind: "frame".into(),
            group_id: None,
            payload: loads(
                &json!({"frame": {"t": "send", "env": env}, "msg_id": "m", "refused_join": true})
                    .to_string(),
            ),
            state: "queued".into(),
        };
        assert_eq!(run_frame(&host, &row).await, ends, "{answer}");
        let calls = host.calls.lock().unwrap().clone();
        assert_eq!(calls.len(), 1, "{answer}: {calls:?}");
        assert!(calls[0].starts_with("request:"));
        // Without the mark, the same answer is the group's.
        if answer == "not_member" {
            row.payload =
                loads(&json!({"frame": {"t": "send", "env": env}, "msg_id": "m"}).to_string());
            run_frame(&host, &row).await.unwrap();
            let last = host.calls.lock().unwrap().last().cloned().unwrap();
            assert_eq!(last, "on_group_refused:g:not_member");
        }
    }
}
