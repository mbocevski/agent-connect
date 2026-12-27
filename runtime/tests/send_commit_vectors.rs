//! Contract vector `testdata/runtime-send-commit.json`: building, sending and
//! confirming a commit's row asks the same of the runtime, in the same order,
//! with the same arguments, and ends the same way, as the Python engine's own
//! `_run_commit` and the methods around it do, over the same scripted answers.
//! That pins whether an own commit merged (from the MLS state and the recorded
//! confirmation, never the envelope's keys), a refused commit that merged
//! anyway, an epoch conflict and its no-winner count, the Welcome and the
//! invite's use.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use agentconnect_core::encoding::{b64, b64_decode};
use agentconnect_runtime::commit::{
    Built, CONFIRM_WAIT_SECS, CommitHost, CoreError, Keep, NO_WINNER_LIMIT, NotBuilt,
    REBUILD_WAIT_SECS, Refusal, Room, run_commit,
};
use agentconnect_runtime::log::{Collector, Record, hid_str};
use agentconnect_runtime::outbox::{MAX_COMMIT_ATTEMPTS, Refused, Scheduler};
use agentconnect_runtime::pyjson::{self, Json};
use agentconnect_runtime::send::{BoxFuture, Ran, Stop};
use agentconnect_runtime::store::GroupRow;
use agentconnect_runtime::store::invites::Approval;
use agentconnect_runtime::store::outbox::{COMMIT_DROPPED, OutboxRow, STORED_DEPTH};
use serde_json::{Value, json};

#[path = "common/ordered.rs"]
mod ordered;
#[path = "common/replay.rs"]
mod replay;

const FILE: &str = "runtime-send-commit.json";
const GROUP: &str = "fIdXQ_h9VnIUKzSKeIp6xw";
const MAILBOX: &str = "mbox-self";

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

/// Python's `str()` of a scripted answer: a bool, a code, or a dict.
fn py_answer(v: &Value) -> String {
    match v {
        Value::Bool(b) => py(*b).into(),
        Value::String(s) => s.clone(),
        Value::Object(m) => {
            let items: Vec<String> = m.iter().map(|(k, v)| format!("'{k}': {v}")).collect();
            format!("{{{}}}", items.join(", "))
        }
        other => other.to_string(),
    }
}

fn group_row(g: &Value, epoch: i64) -> GroupRow {
    GroupRow {
        group_id: GROUP.into(),
        name: "n".into(),
        purpose: String::new(),
        policy: json!({}),
        adapter: String::new(),
        status: g["status"].as_str().unwrap_or("active").into(),
        out_of_sync: g["out_of_sync"].as_bool().unwrap_or(false),
        out_of_sync_reason: g["reason"].as_str().map(Into::into),
        epoch: g["epoch"].as_i64().unwrap_or(epoch),
        created_at: 0,
        last_own_commit_at: 0,
        msgs_since_commit: 0,
        hidden: false,
        origin: None,
        adapters: None,
        tier: false,
    }
}

fn core(answer: &Value) -> Result<bool, CoreError> {
    match answer {
        Value::Bool(b) => Ok(*b),
        Value::String(kind) if kind == "transient" || kind == "panic" => Err(CoreError::Transient),
        other => Err(CoreError::Other(other.to_string())),
    }
}

struct Host<'a> {
    case: &'a Value,
    /// The case as the file orders it (`null` for a case made here).
    ordered: Json,
    calls: Mutex<Vec<String>>,
    taken: Mutex<BTreeMap<&'static str, usize>>,
    kv: Mutex<BTreeMap<String, String>>,
    ids: Mutex<u32>,
    scheduler: Mutex<Scheduler>,
    /// The bytes of the last commit sent to the relay: a discard must be of
    /// these very bytes.
    sent: Mutex<Option<Vec<u8>>>,
}

fn ready<'a, T: Send + 'a>(t: T) -> BoxFuture<'a, T> {
    Box::pin(async move { t })
}

impl Host<'_> {
    fn call(&self, text: String) {
        self.calls.lock().unwrap().push(text);
    }

    fn next(&self, key: &'static str) -> Value {
        let mut taken = self.taken.lock().unwrap();
        let i = taken.entry(key).or_insert(0);
        let answers = self.case[key].as_array().unwrap();
        let answer = answers[(*i).min(answers.len() - 1)].clone();
        *i += 1;
        answer
    }

    /// [`Host::next`] with the answer's keys in the file's order.
    fn next_json(&self, key: &'static str) -> Json {
        let i = self.taken.lock().unwrap().get(key).copied().unwrap_or(0);
        let answer = self.next(key);
        match &self.ordered {
            Json::Null => Json::from(&answer),
            ordered => {
                let answers = ordered::items(ordered::at(ordered, key));
                answers[i.min(answers.len() - 1)].clone()
            }
        }
    }

    fn done<'a>(&'a self, text: String) -> BoxFuture<'a, Result<(), Stop>> {
        self.call(text);
        ready(Ok(()))
    }
}

fn approval_of(a: &Value) -> Approval {
    let s = |k: &str| a[k].as_str().unwrap().to_owned();
    Approval {
        request_id: s("request_id"),
        invite_id: s("invite_id"),
        group_id: s("group_id"),
        request: s("request"),
        identity: s("identity"),
        display_name: s("display_name"),
        mailbox_id: s("mailbox_id"),
        received_at: a["received_at"].as_i64().unwrap(),
        status: s("status"),
        instance_id: a["instance_id"].as_str().map(Into::into),
    }
}

impl CommitHost for Host<'_> {
    /// The human reports the mismatch while the commit's answer is waited
    /// for.
    fn left_by_mismatch(&self, _: &str) -> Result<bool, Stop> {
        Ok(self.case["reported"] == true && self.sent.lock().unwrap().is_some())
    }

    fn mailbox(&self) -> &str {
        MAILBOX
    }

    fn now(&self) -> i64 {
        self.case["now"].as_i64().unwrap()
    }

    fn gives_way(&self, _: &str) -> Result<bool, Stop> {
        Ok(false)
    }

    fn renewal_held(&self, _: &str, _: Option<&str>) -> Result<bool, Stop> {
        unreachable!()
    }

    /// No recorded row is one.
    fn renewal_lost(&self, _: &str) -> Result<bool, Stop> {
        unreachable!()
    }

    fn new_msg_id(&self) -> String {
        let mut n = self.ids.lock().unwrap();
        *n += 1;
        format!("new{n}")
    }

    fn group(&self, group_id: &str) -> Result<Option<GroupRow>, Stop> {
        let g = self.next("groups");
        self.call(format!("group:{group_id}"));
        Ok((!g.is_null()).then(|| group_row(&g, 0)))
    }

    fn outbox_row(&self, seq: i64) -> Result<Option<OutboxRow>, Stop> {
        self.call(format!("outbox_row:{seq}"));
        Ok(self.case["row_state"].as_str().map(|state| OutboxRow {
            seq,
            kind: "commit".into(),
            group_id: Some(GROUP.into()),
            payload: Json::Object(Vec::new()),
            state: state.into(),
        }))
    }

    fn store_payload(&self, seq: i64, payload: &Json) -> Result<(), Stop> {
        // The Python kept no mark of a removal's refused commit.
        let mut payload = payload.clone();
        if let Json::Object(members) = &mut payload {
            members.retain(|(key, _)| key != COMMIT_DROPPED);
        }
        let payload = &payload;
        self.call(format!(
            "update_outbox:{seq}:{}:None",
            pyjson::dumps(payload)
        ));
        Ok(())
    }

    fn kv_get(&self, key: &str) -> Result<Option<String>, Stop> {
        self.call(format!("kv_get:{key}"));
        Ok(self.kv.lock().unwrap().get(key).cloned())
    }

    fn kv_set(&self, key: &str, value: &str) -> Result<(), Stop> {
        self.call("tx".into());
        self.call(format!("kv_set:{key}:{value}"));
        self.call("tx_end".into());
        self.kv.lock().unwrap().insert(key.into(), value.into());
        Ok(())
    }

    fn inbox_state(&self, sender: &str, msg_id: &str) -> Result<Option<String>, Stop> {
        let state = self.next("inbox");
        self.call(format!("inbox_state:{sender}:{msg_id}"));
        Ok(state.as_str().map(Into::into))
    }

    fn approval(&self, request_id: &str) -> Result<Option<Approval>, Stop> {
        self.call(format!("approval:{request_id}"));
        let a = &self.case["approval"];
        Ok((!a.is_null()).then(|| approval_of(a)))
    }

    fn invite_expires_at(&self, invite_id: &str) -> Result<Option<i64>, Stop> {
        self.call(format!("invite:{invite_id}"));
        Ok(self.case["invite_expires"].as_i64())
    }

    fn set_approval_status(&self, request_id: &str, status: &str) -> Result<(), Stop> {
        self.call(format!("set_approval_status:{request_id}:{status}"));
        Ok(())
    }

    fn set_display_name(&self, group_id: &str, identity: &str, name: &str) -> Result<(), Stop> {
        self.call(format!("set_display_name:{group_id}:{identity}:{name}"));
        Ok(())
    }

    fn queue_consume(
        &self,
        invite_id: &str,
        consume_id: &str,
        seq: i64,
        payload: &Json,
    ) -> Result<(), Stop> {
        // The frame's keys in the order the Python writes them.
        let row = loads(&format!(
            r#"{{"frame": {{"t": "invite.consume", "invite_id": {}, "msg_id": {}}}, "msg_id": {}}}"#,
            json!(invite_id),
            json!(consume_id),
            json!(consume_id)
        ));
        self.call("tx".into());
        self.call(format!(
            "enqueue:frame:None:{}:{}",
            pyjson::dumps(&row),
            self.now()
        ));
        self.call(format!(
            "update_outbox:{seq}:{}:None",
            pyjson::dumps(payload)
        ));
        self.call("tx_end".into());
        Ok(())
    }

    fn wake_outbox(&self) {
        self.call("wake_outbox".into());
    }

    fn build(&self, group_id: &str, intent: &Json) -> Result<Built, NotBuilt> {
        // A case made here may give one answer per build, in order.
        let answer = match self.case.get("builds") {
            Some(builds) => {
                let mut taken = self.taken.lock().unwrap();
                let n = taken.entry("builds").or_insert(0);
                *n += 1;
                builds[*n - 1].as_str().unwrap()
            }
            None => self.case["build"].as_str().unwrap(),
        };
        self.call(format!(
            "build:{group_id}:{}:{answer}",
            pyjson::dumps(intent)
        ));
        match answer {
            "benign" | "unchanged" => Err(NotBuilt::Benign),
            "refused" | "not_permitted" => Err(NotBuilt::Refused),
            "other" => Err(NotBuilt::Other),
            "retry" => Err(NotBuilt::Retry(Stop::Transient)),
            // The core's transient kind and a panic may pass: the row runs
            // again, the intent kept, counted toward its tries.
            "transient" | "panic" => Err(NotBuilt::Transient),
            _ => {
                let msg_id = self.case["msg_id"].as_str().unwrap();
                Ok(Built {
                    epoch: self.case["built_epoch"].as_u64().unwrap(),
                    msg_id: msg_id.into(),
                    routing: loads(r#"{"to": ["mb2", "mb1"], "all": true}"#),
                    commit: format!("commit-{msg_id}").into_bytes(),
                    welcome: self.case["built_welcome"]
                        .as_bool()
                        .unwrap()
                        .then(|| b"welcome".to_vec()),
                })
            }
        }
    }

    fn change_landed(&self, _: i64, _: &GroupRow, _: &Json) -> Result<(), Stop> {
        unreachable!("no recorded row landed late")
    }

    fn invite_revoked(&self, _: &str) -> Result<bool, Stop> {
        unreachable!("no recorded row landed late")
    }

    fn make_room(&self, _: &OutboxRow, _: &GroupRow) -> Result<Room, Stop> {
        Ok(Room::Free)
    }

    fn discard_pending_commit(&self, group_id: &str) {
        self.call(format!("discard_pending_commit:{group_id}"));
    }

    fn keep_refused(&self, group_id: &str, msg_id: &str, commit: &[u8]) -> Result<Keep, CoreError> {
        assert_eq!(self.sent.lock().unwrap().as_deref(), Some(commit));
        if self.case["merges_before_discard"]
            .as_bool()
            .unwrap_or(false)
        {
            self.call(format!("keep_refused:{group_id}:{msg_id}:merged"));
            return Ok(Keep::Merged);
        }
        self.call(format!("keep_refused:{group_id}:{msg_id}"));
        Ok(Keep::Kept)
    }

    fn answer_open(&self, _: &str, _: &str) -> Result<(), CoreError> {
        Ok(())
    }

    fn own_commit_merged(&self, group_id: &str, commit: &[u8]) -> Result<bool, CoreError> {
        let answer = self.next("merged");
        self.call(format!(
            "own_commit_merged:{group_id}:{}:{}",
            b64(commit),
            py_answer(&answer)
        ));
        core(&answer)
    }

    /// Not in the recorded cases: the Python runtime had no such read.
    fn commit_landed(&self, env: &Json) -> Result<bool, Stop> {
        if self.case.get("rust_only").is_none() {
            return Ok(false);
        }
        agentconnect_runtime::commit::own_commit_landed(self, env)
    }

    fn has_pending_commit(&self, group_id: &str) -> Result<bool, CoreError> {
        let answer = self.next("pending_commit");
        self.call(format!(
            "has_pending_commit:{group_id}:{}",
            py_answer(&answer)
        ));
        core(&answer)
    }

    fn journal_confirms(&self, key: &str) -> Result<bool, CoreError> {
        let answer = self.next("journal");
        self.call(format!("journal_pending:{}", py_answer(&answer)));
        let mine = format!("{MAILBOX}/{}", self.case["msg_id"].as_str().unwrap());
        Ok(core(&answer)? && key == mine)
    }

    fn confirm_pending_commit(
        &self,
        group_id: &str,
        msg_id: &str,
        key: &str,
        _env: &Json,
    ) -> Result<Json, CoreError> {
        let answer = self.next_json("confirm");
        self.call(format!(
            "confirm_pending_commit:{group_id}:{msg_id}:{key}:{}",
            py_answer(&Value::from(&answer))
        ));
        match answer {
            Json::Object(_) => Ok(answer),
            other => {
                Err(core(&Value::from(&other))
                    .map_or_else(|e| e, |_| CoreError::Other(String::new())))
            }
        }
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
        // A Welcome goes out only once its commit was taken, so the last
        // send before a discard is the commit's.
        if frame.get("t") == Some(&Json::String("send".into()))
            && let Some(env) = frame.get("env")
            && let Some(Json::String(ct)) = env.get("ct")
        {
            *self.sent.lock().unwrap() = b64_decode(ct, "ct").ok();
        }
        ready(Ok(if answer == "ok" {
            Ok(())
        } else {
            let (code, current) = answer.split_once(':').unwrap_or((&answer, ""));
            Err(Refusal {
                code: code.into(),
                current_epoch: current.parse().ok(),
            })
        }))
    }

    fn refused(&self, seq: i64, code: &str) -> Refused {
        self.scheduler.lock().unwrap().refused(seq, code)
    }

    fn never_answered(&self, seq: i64, commit: &str) -> bool {
        // No time passes in a case.
        self.scheduler
            .lock()
            .unwrap()
            .never_answered(seq, commit, 0.0)
    }

    fn requeue(&self, seq: i64) -> Result<(), Stop> {
        self.call(format!("requeue:{seq}"));
        Ok(())
    }

    fn on_group_refused<'a>(
        &'a self,
        group_id: &'a str,
        code: &'a str,
    ) -> BoxFuture<'a, Result<(), Stop>> {
        self.done(format!("on_group_refused:{group_id}:{code}"))
    }

    fn emit<'a>(
        &'a self,
        group_id: &'a str,
        kind: &'a str,
        data: Json,
    ) -> BoxFuture<'a, Result<(), Stop>> {
        self.done(format!("emit:{group_id}:{kind}:{}", pyjson::dumps(&data)))
    }

    fn mark_out_of_sync<'a>(
        &'a self,
        group_id: &'a str,
        reason: &'a str,
        cause: &'a str,
    ) -> BoxFuture<'a, Result<(), Stop>> {
        self.done(format!("mark_out_of_sync:{group_id}:{reason}:{cause}"))
    }

    fn await_epoch<'a>(
        &'a self,
        group_id: &'a str,
        built_epoch: u64,
    ) -> BoxFuture<'a, Result<(), Stop>> {
        self.done(format!("await_epoch:{group_id}:{built_epoch}"))
    }

    fn drained(&self) -> bool {
        let d = self.case["drained"].as_bool().unwrap();
        self.call(format!("drained:{}", py(d)));
        d
    }

    fn await_earlier_frames<'a>(&'a self, group_id: &'a str) -> BoxFuture<'a, Result<(), Stop>> {
        let answer = self.next("frames").as_str().unwrap().to_owned();
        self.call(format!("await_earlier_frames:{group_id}:{answer}"));
        ready(if answer == "ok" {
            Ok(())
        } else {
            Err(Stop::Transient)
        })
    }

    fn settle_recorded<'a>(&'a self, env: &'a Json) -> BoxFuture<'a, Result<(), Stop>> {
        self.done(format!("settle_recorded:{}", pyjson::dumps(env)))
    }

    fn finish<'a>(&'a self, env: &'a Json, summary: Json) -> BoxFuture<'a, Result<(), Stop>> {
        self.done(format!(
            "finish:{}:{}:False:confirm",
            pyjson::dumps(env),
            pyjson::dumps(&summary)
        ))
    }

    fn knock_add_failed(&self, request_id: &str, code: &str) -> Result<(), Stop> {
        self.call(format!("knock_add_failed:{request_id}:{code}"));
        Ok(())
    }

    fn knock_after_add<'a>(
        &'a self,
        seq: i64,
        group: &'a GroupRow,
        intent: &'a Json,
        payload: &'a Json,
    ) -> BoxFuture<'a, Result<(), Stop>> {
        self.done(format!(
            "knock_after_add:{seq}:{}:{}:{}",
            group.group_id,
            pyjson::dumps(intent),
            pyjson::dumps(payload)
        ))
    }

    fn join_withdrawn(&self, group_id: &str, approval: &Approval) -> Result<bool, Stop> {
        let w = self.case["withdrawn"].as_bool().unwrap();
        self.call(format!(
            "join_withdrawn:{group_id}:{}:{}",
            approval.request_id,
            py(w)
        ));
        Ok(w)
    }

    fn undo_join(
        &self,
        seq: i64,
        group: &GroupRow,
        intent: &Json,
        approval: &Approval,
    ) -> Result<(), Stop> {
        self.call(format!(
            "undo_join:{seq}:{}:{}:{}",
            group.group_id,
            pyjson::dumps(intent),
            approval.request_id
        ));
        Ok(())
    }

    fn welcome_failed(
        &self,
        seq: i64,
        group: &GroupRow,
        intent: &Json,
        approval: &Approval,
    ) -> Result<(), Stop> {
        self.call(format!(
            "welcome_failed:{seq}:{}:{}:{}",
            group.group_id,
            pyjson::dumps(intent),
            approval.request_id
        ));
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
        Ok(Ran::Done) => json!({"state": "done"}),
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

/// How the Python run ended, as [`ended`] says it: a done row's code is
/// never read.
fn python_ended(v: &Value) -> Value {
    if v["state"] == "done" {
        json!({"state": "done"})
    } else {
        v.clone()
    }
}

fn cases() -> Vec<Value> {
    let (v, _) = ordered::load(testdata(FILE).to_str().unwrap());
    v["cases"].as_array().unwrap().clone()
}

fn ordered_cases() -> Vec<Json> {
    let (_, ordered) = ordered::load(testdata(FILE).to_str().unwrap());
    ordered::items(ordered::at(&ordered, "cases")).to_vec()
}

/// The commit runner's limits are the Python's: its tries, the misses that
/// mark a group out of sync, and how long it waits for a winning commit and
/// for the frames before its own confirmation.
#[test]
fn the_limits_are_the_pythons() {
    let (v, _) = ordered::load(testdata(FILE).to_str().unwrap());
    let limits = &v["limits"];
    assert_eq!(
        limits["CONFIRM_WAIT_SECS"],
        serde_json::json!(CONFIRM_WAIT_SECS)
    );
    assert_eq!(
        limits["MAX_COMMIT_ATTEMPTS"],
        serde_json::json!(MAX_COMMIT_ATTEMPTS)
    );
    assert_eq!(
        limits["NO_WINNER_LIMIT"],
        serde_json::json!(NO_WINNER_LIMIT)
    );
    assert_eq!(
        limits["REBUILD_WAIT_SECS"],
        serde_json::json!(REBUILD_WAIT_SECS)
    );
}

#[test]
fn a_commit_is_built_sent_and_confirmed_as_the_python_does() {
    let ordered_cases = ordered_cases();
    assert!(ordered_cases.len() >= 200);
    let mut names = ordered_cases.iter();
    replay::check(FILE, &["calls", "ended", "refusals"], |c| {
        let i = &c["name"];
        let case = &c["case"];
        // The cases come in the file's order.
        let ordered = ordered::at(names.next().unwrap(), "case").clone();
        let mut scheduler = Scheduler::new(Box::new(|| 0.5));
        for r in case["refusals"].as_array().unwrap() {
            for _ in 0..r[1].as_i64().unwrap() {
                scheduler.refused(r[0].as_i64().unwrap(), "internal");
            }
        }
        let kv = case["kv"]
            .as_array()
            .unwrap()
            .iter()
            .map(|p| (p[0].as_str().unwrap().into(), p[1].as_str().unwrap().into()))
            .collect();
        let host = Host {
            case,
            ordered,
            calls: Mutex::default(),
            taken: Mutex::default(),
            kv: Mutex::new(kv),
            ids: Mutex::new(0),
            scheduler: Mutex::new(scheduler),
            sent: Mutex::default(),
        };
        let row = OutboxRow {
            seq: 1,
            kind: "commit".into(),
            group_id: Some(GROUP.into()),
            payload: loads(case["payload_text"].as_str().unwrap()),
            state: "queued".into(),
        };
        let group = group_row(&json!({}), case["built_epoch"].as_i64().unwrap());
        let logged = Arc::new(Mutex::new(Vec::new()));
        let sink = Arc::clone(&logged);
        let logging =
            tracing::subscriber::set_default(Collector::new(tracing::Level::WARN, move |r| {
                sink.lock().unwrap().push(r)
            }));
        let result = block_on(run_commit(&host, &row, &group));
        drop(logging);
        let calls: Vec<Value> = host
            .calls
            .lock()
            .unwrap()
            .iter()
            .map(|c| json!(c))
            .collect();
        // Each time the winner of an epoch is missed is logged, with the
        // count it stored.
        let missed: Vec<Value> = logged
            .lock()
            .unwrap()
            .iter()
            .filter(|r: &&Record| r.event == "no_winning_commit")
            .map(|r| Value::Object(r.fields.iter().cloned().collect()))
            .collect();
        let stored: Vec<Value> = calls
            .iter()
            .filter_map(|c| c.as_str()?.strip_prefix("kv_set:no-winner/"))
            .map(|c| c.rsplit(':').next().unwrap().parse::<u64>().unwrap())
            .map(|count| json!({"group": hid_str(Some(GROUP)), "count": count}))
            .collect();
        assert_eq!(missed, stored, "case {i}");
        let ended = ended(&result);
        // As it is recorded, a done row's unread code included.
        let same = c.get("ended").filter(|old| python_ended(old) == ended);
        let ended = same.cloned().unwrap_or(ended);
        let refusals: Vec<Value> = host
            .scheduler
            .lock()
            .unwrap()
            .state()
            .refusals
            .iter()
            .map(|(s, n)| json!([s, n]))
            .collect();
        json!({"calls": calls, "ended": ended, "refusals": refusals})
    });
}

#[test]
fn the_vectors_reach_every_path() {
    let cases = cases();
    let called = |needle: &str| {
        cases.iter().any(|c| {
            c["calls"]
                .as_array()
                .unwrap()
                .iter()
                .any(|x| x.as_str().unwrap().contains(needle))
        })
    };
    for needle in [
        "refused_delivered_commit",
        "no_winning_commit",
        "own_commit_lost",
        "settle_recorded",
        "finish:",
        "knock_after_add",
        "undo_join",
        "welcome_failed",
        "wake_outbox",
        "kv_set:no-winner",
        "\"kind\": \"welcome_wrapped\"",
        "knock_add_failed",
        "set_approval_status:r1:failed",
    ] {
        assert!(called(needle), "{needle}");
    }
    for want in [
        json!({"state": "done", "code": null}),
        json!({"state": "done", "code": "benign"}),
        json!({"state": "failed", "code": "out_of_sync"}),
        json!({"state": "failed", "code": "benign"}),
        json!({"state": "failed", "code": "not_permitted"}),
        json!({"state": "failed", "code": "not_built"}),
        json!({"state": "failed", "code": "welcome_not_sent"}),
        json!({"raised": "RateLimitedError"}),
        json!({"raised": "TransientError"}),
    ] {
        assert!(cases.iter().any(|c| c["ended"] == want), "{want}");
    }
}

/// A case with every answer a run may ask for: an active group, a commit
/// that builds, and a relay that takes it.
fn plain_case(payload: &str, answers: &[&str]) -> Value {
    json!({
        "msg_id": "c1",
        "payload_text": payload,
        "groups": [{"status": "active", "out_of_sync": false, "reason": null, "epoch": 2}],
        "build": "ok",
        "built_epoch": 2,
        "built_welcome": false,
        "answers": answers,
        "merged": [false],
        "pending_commit": [true],
        "journal": [false],
        "inbox": [null],
        "frames": ["ok"],
        "confirm": [{"epoch": 3}],
        "discard_raises": false,
        "drained": true,
        "row_state": "queued",
        "kv": [],
        "refusals": [],
        "approval": null,
        "invite_expires": null,
        "now": 0,
        "withdrawn": false,
    })
}

fn run_plain(case: &Value) -> (Result<Ran, Stop>, Vec<String>) {
    let host = plain_host(case);
    let result = run_on(&host, case);
    let calls = host.calls.lock().unwrap().clone();
    (result, calls)
}

/// Row 1 of `case`, run once more on `host`, whose not-now counts are kept.
fn run_on(host: &Host<'_>, case: &Value) -> Result<Ran, Stop> {
    let row = OutboxRow {
        seq: 1,
        kind: "commit".into(),
        group_id: Some(GROUP.into()),
        payload: loads(case["payload_text"].as_str().unwrap()),
        state: "queued".into(),
    };
    let group = group_row(&json!({}), 2);
    block_on(run_commit(host, &row, &group))
}

fn plain_host(case: &Value) -> Host<'_> {
    let kv = case["kv"]
        .as_array()
        .unwrap()
        .iter()
        .map(|p| (p[0].as_str().unwrap().into(), p[1].as_str().unwrap().into()))
        .collect();
    Host {
        case,
        ordered: Json::Null,
        calls: Mutex::default(),
        taken: Mutex::default(),
        kv: Mutex::new(kv),
        ids: Mutex::new(0),
        scheduler: Mutex::new(Scheduler::new(Box::new(|| 0.5))),
        sent: Mutex::default(),
    }
}

#[test]
fn a_row_that_isnt_one_the_engine_queues_stops_with_an_error() {
    let ct = b64(b"commit-c1");
    for (why, payload, answers) in [
        ("no intent", r#"{"msg_id": "c1"}"#.to_owned(), vec!["ok"]),
        (
            "an envelope whose ct isn't base64url",
            r#"{"intent": {"type": "update"}, "env": {"group_id": "g", "epoch": 2, "msg_id": "c1", "ct": "!"}}"#.to_owned(),
            vec!["ok"],
        ),
        (
            "an envelope whose epoch isn't a number, refused for good",
            format!(r#"{{"intent": {{"type": "update"}}, "env": {{"group_id": "{GROUP}", "epoch": "x", "msg_id": "c1", "ct": "{ct}"}}}}"#),
            vec!["bad_request"],
        ),
    ] {
        let (result, _) = run_plain(&plain_case(&payload, &answers));
        assert!(matches!(result, Err(Stop::Error(_))), "{why}: {result:?}");
    }
}

/// How many frames `host` was asked to send.
fn requests(host: &Host<'_>) -> usize {
    let calls = host.calls.lock().unwrap();
    calls.iter().filter(|c| c.starts_with("request:")).count()
}

/// A person's change whose every commit loses its epoch to another member's,
/// at `now`, with what the relay `answers`; every read of the group is an
/// epoch later.
fn outrun_case(payload: &str, answers: &[&str], now: i64) -> Value {
    let mut case = plain_case(payload, answers);
    case["groups"] = (0..32)
        .map(|n| json!({"status": "active", "out_of_sync": false, "reason": null, "epoch": 3 + n}))
        .collect();
    case["now"] = json!(now);
    case
}

/// The row's payload as `host` stored it last.
fn stored(host: &Host<'_>) -> String {
    let calls = host.calls.lock().unwrap();
    let last = calls.iter().rfind(|c| c.starts_with("update_outbox:1:"));
    let last = last.unwrap().strip_prefix("update_outbox:1:").unwrap();
    last.strip_suffix(":None").unwrap().to_owned()
}

/// Eight others win their epochs from a person's change, one after the other:
/// it goes on, and gives the other groups' rows a turn. The runtime's own
/// changes end there, as does a change that has lost epochs for ten minutes.
/// Each run here is a new host, as after a restart.
#[test]
fn a_persons_change_outlasts_more_commits_than_it_has_tries() {
    let exhausted = Ok(Ran::Failed("attempts_exhausted".into()));
    let lost = ["epoch_conflict"; 8];
    for (kind, person) in [
        ("remove", true),
        ("remove_instances", true),
        ("role", true),
        ("policy", true),
        ("owner", true),
        ("knock_add", true),
        ("add", true),
        ("update", false),
        ("proposals", false),
        ("present", false),
        ("drop_roles", false),
    ] {
        let mut payload =
            format!(r#"{{"intent": {{"type": "{kind}", "request_id": "r1"}}, "outrun_times": 2}}"#);
        for (now, goes_on) in [(1000, person), (1059, person), (1659, false)] {
            let case = outrun_case(&payload, &lost, now);
            let host = plain_host(&case);
            let want = if goes_on {
                Err(Stop::Transient)
            } else {
                exhausted.clone()
            };
            assert_eq!(run_on(&host, &case), want, "{kind} {now}");
            assert_eq!(requests(&host), 8, "{kind} {now}");
            payload = stored(&host);
        }
    }
}

/// An outage between two lost epochs doesn't use the ten minutes up: they
/// begin again, three times in all.
#[test]
fn the_ten_minutes_of_a_change_begin_again_after_an_outage() {
    let mut payload = r#"{"intent": {"type": "remove", "identity": "x"}}"#.to_owned();
    let one = ["epoch_conflict", "internal"];
    let tries = |payload: &str| loads(payload).get("outrun_tries").map(pyjson::dumps);
    for (now, counted) in [
        (1000, None),
        (1059, None),
        // A minute without one: they begin again.
        (1119, None),
        (2000, None),
        (2059, None),
        (2599, None),
        (2600, Some("1")),
        (9000, Some("2")),
    ] {
        let case = outrun_case(&payload, &one, now);
        let host = plain_host(&case);
        assert_eq!(run_on(&host, &case), Err(Stop::Transient));
        payload = stored(&host);
        assert_eq!(tries(&payload).as_deref(), counted, "{now}: {payload}");
    }
}

/// After the ten minutes the tries add up over the runs: a member that starts
/// again and again doesn't get new ones. Nor does a clock that was set back
/// give it more time.
#[test]
fn the_tries_of_a_change_that_lost_epochs_outlive_a_restart() {
    for back in [false, true] {
        let mut payload =
            r#"{"intent": {"type": "remove", "identity": "x"}, "outrun_since": 1000}"#.to_owned();
        for run in 0..3 {
            let now = if back { 999 } else { 1600 };
            let answers = [
                "epoch_conflict",
                "epoch_conflict",
                "epoch_conflict",
                "internal",
            ];
            let case = outrun_case(&payload, &answers, now);
            let host = plain_host(&case);
            let ran = run_on(&host, &case);
            if run < 2 {
                assert_eq!((ran, requests(&host)), (Err(Stop::Transient), 4));
            } else {
                let exhausted = Ok(Ran::Failed("attempts_exhausted".into()));
                assert_eq!((ran, requests(&host)), (exhausted, 2));
            }
            payload = stored(&host);
        }
    }
}

/// The relay's word that the epoch ended isn't enough: with no commit that
/// this member merged, each refusal is a try.
#[test]
fn an_epoch_conflict_that_no_commit_follows_is_a_try() {
    let payload = r#"{"intent": {"type": "remove", "identity": "x"}}"#;
    let case = plain_case(payload, &["epoch_conflict"; 8]);
    let host = plain_host(&case);
    let given_up = Ok(Ran::Refused("attempts_exhausted".into()));
    assert_eq!(run_on(&host, &case), given_up);
    assert_eq!(requests(&host), 8);
}

/// A group out of sync: a queued commit that has merged already is finished,
/// without being sent again. One that hasn't, or that only an inbox row under
/// its message id (the relay chooses both) speaks for, fails, and so does one
/// that was never built.
#[test]
fn a_commit_that_merged_is_finished_in_a_group_out_of_sync() {
    let ct = b64(b"commit-c1");
    let built = format!(
        r#"{{"intent": {{"type": "remove", "identity": "x"}}, "env": {{"group_id": "{GROUP}", "epoch": 2, "msg_id": "c1", "ct": "{ct}"}}}}"#
    );
    let confirmed = json!([[format!("own-commit-confirmed/{GROUP}"), "c1"]]);
    let another = json!([[format!("own-commit-confirmed/{GROUP}"), "c0"]]);
    let failed = Ran::Failed("out_of_sync".into());
    for (what, payload, merged, kv, want) in [
        (
            "it started the epoch",
            built.as_str(),
            true,
            json!([]),
            Ran::Done,
        ),
        ("it merged earlier", &built, false, confirmed, Ran::Done),
        (
            "another merged earlier",
            &built,
            false,
            another,
            failed.clone(),
        ),
        (
            "only the inbox has it",
            &built,
            false,
            json!([]),
            failed.clone(),
        ),
        (
            "never built",
            r#"{"intent": {"type": "remove", "identity": "x"}}"#,
            true,
            json!([]),
            failed.clone(),
        ),
    ] {
        let mut case = plain_case(payload, &[]);
        case["rust_only"] = json!(true);
        case["groups"][0]["out_of_sync"] = json!(true);
        case["merged"] = json!([merged]);
        case["inbox"] = json!(["done"]);
        case["kv"] = kv;
        let (result, calls) = run_plain(&case);
        assert_eq!(result.unwrap(), want, "{what}");
        assert!(
            !calls.iter().any(|c| c.starts_with("request:")),
            "{what}: {calls:?}"
        );
    }
}

#[test]
fn a_no_winner_count_that_isnt_one_stops_with_an_error() {
    let mut case = plain_case(r#"{"intent": {"type": "update"}}"#, &["epoch_conflict:3"]);
    case["kv"] = json!([[format!("no-winner/{GROUP}"), "abc"]]);
    let (result, calls) = run_plain(&case);
    assert!(matches!(result, Err(Stop::Error(_))), "{result:?}");
    assert!(calls.iter().any(|c| c.starts_with("kv_get:no-winner/")));
}

#[test]
fn ids_of_other_types_are_printed_as_python_prints_them() {
    // An Add whose request id isn't a string: its approval is looked up
    // under Python's str() of it.
    for (id, printed) in [
        ("true", "True"),
        ("7", "7"),
        ("null", "None"),
        ("[1]", "[1]"),
    ] {
        let payload = format!(r#"{{"intent": {{"type": "add", "request_id": {id}}}}}"#);
        let mut case = plain_case(&payload, &["ok"]);
        case["build"] = json!("other");
        let (result, calls) = run_plain(&case);
        assert_eq!(result, Ok(Ran::Failed("not_built".into())), "{id}");
        assert!(
            calls.contains(&format!("approval:{printed}")),
            "{id}: {calls:?}"
        );
    }
}

#[test]
fn a_commit_that_merges_while_its_refusal_is_handled_is_finished_as_accepted() {
    // The relay refused the commit for good, the merge check found it not
    // merged, and its fan-out copy merged it before the discard: one host
    // step tells, so it is finished as accepted and reported, never
    // discarded and built again.
    let mut case = plain_case(r#"{"intent": {"type": "update"}}"#, &["bad_request"]);
    case["merges_before_discard"] = json!(true);
    let (result, calls) = run_plain(&case);
    assert_eq!(result, Ok(Ran::Done), "{calls:?}");
    assert!(calls.iter().any(|c| c.ends_with(":merged")));
    assert!(
        calls.iter().any(|c| c.contains("refused_delivered_commit")),
        "{calls:?}"
    );
    assert!(
        calls
            .iter()
            .any(|c| c.starts_with("confirm_pending_commit:"))
    );
    assert!(
        !calls
            .iter()
            .any(|c| c.starts_with("discard_pending_commit:"))
    );
    assert!(!calls.iter().any(|c| c.starts_with("on_group_refused:")));
}

#[test]
fn a_refused_commit_whose_stored_bytes_cant_be_read_stops() {
    // A case where the relay refuses the commit and it is discarded, with
    // its stored envelope's `ct` no longer base64 (a corrupt row): the run
    // stops with an error, as the Python's b64decode raises, and nothing is
    // discarded on bytes it couldn't read.
    let cases = cases();
    let ordered_cases = ordered_cases();
    let (i, c) = cases
        .iter()
        .enumerate()
        .find(|(_, c)| {
            let stored = loads(c["case"]["payload_text"].as_str().unwrap());
            stored.get("env").and_then(|e| e.get("ct")).is_some()
                && c["calls"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|x| x.as_str().unwrap().starts_with("discard_pending_commit:"))
        })
        .expect("a case that discards a refused commit");
    let case = &c["case"];
    let ordered = ordered::at(&ordered_cases[i], "case").clone();
    let mut payload = loads(case["payload_text"].as_str().unwrap());
    let Json::Object(members) = &mut payload else {
        panic!("an object");
    };
    let env = members
        .iter_mut()
        .find(|(k, _)| k == "env")
        .expect("a stored envelope");
    let Json::Object(env) = &mut env.1 else {
        panic!("an object");
    };
    env.iter_mut().find(|(k, _)| k == "ct").expect("its ct").1 = Json::String("!!".into());
    let kv = case["kv"]
        .as_array()
        .unwrap()
        .iter()
        .map(|p| (p[0].as_str().unwrap().into(), p[1].as_str().unwrap().into()))
        .collect();
    let host = Host {
        case,
        ordered,
        calls: Mutex::default(),
        taken: Mutex::default(),
        kv: Mutex::new(kv),
        ids: Mutex::new(0),
        scheduler: Mutex::new(Scheduler::new(Box::new(|| 0.5))),
        sent: Mutex::default(),
    };
    let row = OutboxRow {
        seq: 1,
        kind: "commit".into(),
        group_id: Some(GROUP.into()),
        payload,
        state: "queued".into(),
    };
    let group = group_row(&json!({}), case["built_epoch"].as_i64().unwrap());
    let result = block_on(run_commit(&host, &row, &group));
    assert!(
        matches!(&result, Err(Stop::Error(e)) if e.contains("ct")),
        "{result:?}"
    );
    assert!(
        !host
            .calls
            .lock()
            .unwrap()
            .iter()
            .any(|x| x.starts_with("discard_pending_commit:"))
    );
}

/// A builder that can't read the store now (a knock's Add whose row read
/// failed) postpones the row, uncounted: nothing is sent, the intent isn't
/// failed, and the row runs again. (The Python runtime's outbox fails a row
/// on such a store error; the Rust answer is the one kept.)
#[test]
fn a_commit_its_builder_cant_build_now_is_postponed_not_failed() {
    for intent in [
        r#"{"intent": {"type": "knock_add", "request_id": "kn-1"}}"#,
        r#"{"intent": {"type": "add", "request_id": "jr-1"}}"#,
    ] {
        let mut case = plain_case(intent, &["ok"]);
        case["build"] = json!("retry");
        let (result, calls) = run_plain(&case);
        assert_eq!(result, Err(Stop::Transient), "{intent}");
        assert!(
            !calls.iter().any(|c| c.starts_with("knock_add_failed")
                || c.starts_with("set_approval_status")
                || c.starts_with("request")
                || c.starts_with("update_outbox")),
            "{intent}: {calls:?}"
        );
    }
}

/// A build that fails in a way that may pass (the core's transient kind, or
/// a panic) runs the row again, nothing sent and the intent kept, and goes
/// through once it builds. One that recurs counts toward the row's tries,
/// as the relay's "not now" does, and the row fails, not built, once they
/// run out: it never holds the group's later commits for ever.
#[test]
fn a_build_that_may_pass_is_retried_until_the_rows_tries_run_out() {
    let mut once = plain_case(r#"{"intent": {"type": "update"}}"#, &["ok"]);
    once["builds"] = json!(["transient", "ok"]);
    let host = plain_host(&once);
    assert_eq!(run_on(&host, &once), Err(Stop::Transient));
    assert!(
        !host
            .calls
            .lock()
            .unwrap()
            .iter()
            .any(|c| c.starts_with("request"))
    );
    assert_ne!(
        run_on(&host, &once),
        Err(Stop::Transient),
        "built the second time"
    );
    assert!(
        host.calls
            .lock()
            .unwrap()
            .iter()
            .any(|c| c.starts_with("request"))
    );

    let mut always = plain_case(r#"{"intent": {"type": "update"}}"#, &["ok"]);
    always["build"] = json!("panic");
    let host = plain_host(&always);
    for attempt in 1..MAX_COMMIT_ATTEMPTS {
        assert_eq!(
            run_on(&host, &always),
            Err(Stop::Transient),
            "try {attempt}"
        );
    }
    assert_eq!(run_on(&host, &always), Ok(Ran::Failed("not_built".into())));
    let calls = host.calls.lock().unwrap();
    assert!(!calls.iter().any(|c| c.starts_with("request")), "{calls:?}");
}

/// The commit's fan-out copy is handled while its confirmation waits for
/// the frames delivered before the relay's answer: the copy confirmed it,
/// so the recorded copy is settled and the row is done, with no second
/// merge.
#[test]
fn a_fan_out_copy_handled_during_the_wait_confirms_the_commit() {
    let mut case = plain_case(r#"{"intent": {"type": "update"}}"#, &["ok"]);
    // No copy recorded before the wait, one after; its bytes are merged
    // when looked at again.
    case["inbox"] = json!([null, "done"]);
    case["merged"] = json!([false, true]);
    let (result, calls) = run_plain(&case);
    assert_eq!(result, Ok(Ran::Done));
    let wait = calls
        .iter()
        .position(|c| c.starts_with("await_earlier_frames"))
        .unwrap();
    let settle = calls
        .iter()
        .position(|c| c.starts_with("settle_recorded"))
        .unwrap();
    assert!(wait < settle, "{calls:?}");
    assert!(
        !calls
            .iter()
            .any(|c| c.starts_with("confirm_pending_commit")),
        "{calls:?}"
    );
}
