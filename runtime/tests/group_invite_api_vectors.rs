//! Contract vector `testdata/runtime-group-invite-api.json`: creating,
//! revoking, inspecting and accepting an invite, and revoking the invites a
//! stopped run left registering, ask the same of the runtime, in the same
//! order, and answer the same, as the Python runtime's own `Engine`
//! methods do over the same scripted store, core and relay answers. The
//! Python side is `daemon/tests/test_group_vectors.py`.

use std::path::Path;
use std::sync::Mutex;

use agentconnect_core::InviteLink;
use agentconnect_core::encoding::b64_decode;
use agentconnect_core::invite::{Invite, InviteSecret};
use agentconnect_runtime::errors::ApiError;
use agentconnect_runtime::groups::{GroupError, InviteHost, Revoked};
use agentconnect_runtime::invites::{
    CreateInvite, InviteApiHost, abandon_unregistered_invites, accept_invite, create_invite,
    inspect_invite, revoke_invite,
};
use agentconnect_runtime::pyjson::{self, Json};
use agentconnect_runtime::relay::RelayError;
use agentconnect_runtime::send::BoxFuture;
use agentconnect_runtime::store::GroupRow;
use agentconnect_runtime::store::invites::{InviteRow, NewInvite};
use agentconnect_runtime::tokens::{Human, HumanDigest};
use serde_json::{Value, json};

const START: i64 = 1_735_689_600;
const GROUP: &str = "fIdXQ_h9VnIUKzSKeIp6xw";
const ME: &str = "ac:v0:eFmS97jDD1DLH9VG0_TfU7_quqpcBnrUCQJKbD1bCbY";
const RELAY_HOST: &str = "relay.example.org";
const OWN_INSTANCE: &str = "00112233445566aa";

struct Host<'a> {
    case: &'a Value,
    calls: Mutex<Vec<String>>,
    answers: Mutex<Vec<String>>,
    group_reads: Mutex<u32>,
    registering: Mutex<Vec<String>>,
    ids: Mutex<u32>,
    /// Fail the fallible call with this index, counting from 0.
    fail_at: Option<usize>,
    steps: Mutex<usize>,
    /// An invite whose expiry is past what the store holds.
    huge_expiry: bool,
}

/// Python's `str()` of an optional string.
fn py_opt(v: Option<&str>) -> String {
    v.map_or_else(|| "None".into(), str::to_owned)
}

fn py_bool(b: bool) -> &'static str {
    if b { "True" } else { "False" }
}

impl Host<'_> {
    /// One fallible call: the store's or the core's error at `fail_at`.
    fn step(&self) -> Result<(), GroupError> {
        let mut steps = self.steps.lock().unwrap();
        let this = *steps;
        *steps += 1;
        if self.fail_at == Some(this) {
            return Err(GroupError::Failed("injected".into()));
        }
        Ok(())
    }

    fn call(&self, text: String) {
        self.calls.lock().unwrap().push(text);
    }

    fn answer(&self) -> String {
        let mut answers = self.answers.lock().unwrap();
        if answers.is_empty() {
            "ok".into()
        } else {
            answers.remove(0)
        }
    }

    /// The next relay answer, as the Python stand-in raises it.
    fn rest(&self, name: &str, arg: &str) -> Result<(), RelayError> {
        let answer = self.answer();
        self.call(format!("{name}:{arg}:{answer}"));
        match answer.as_str() {
            "ok" => Ok(()),
            "oserror" => Err(RelayError::NotConnected("connection reset".into())),
            other => {
                let (code, detail) = other.split_once(':').unwrap_or((other, ""));
                Err(RelayError::Refused {
                    code: code.into(),
                    detail: detail.into(),
                    current_epoch: None,
                    retry_after: None,
                })
            }
        }
    }

    fn opt(&self, key: &str) -> Option<&str> {
        self.case[key].as_str()
    }
}

fn ready<'a, T: Send + 'a>(t: T) -> BoxFuture<'a, T> {
    Box::pin(std::future::ready(t))
}

impl InviteHost for Host<'_> {
    fn now(&self) -> i64 {
        START
    }

    fn invites(&self, status: &str) -> Result<Vec<InviteRow>, GroupError> {
        self.step()?;
        self.call(format!("invites:{status}"));
        let rows = self.case["invites"].as_array().cloned().unwrap_or_default();
        Ok(rows
            .iter()
            .filter(|r| r["status"] == status)
            .map(|r| InviteRow {
                invite_id: r["invite_id"].as_str().unwrap().into(),
                group_id: GROUP.into(),
                expires_at: START + 600,
                max_uses: r["max_uses"].as_i64().unwrap(),
                status: status.into(),
                replica: false,
                instance: None,
                pinned_only: false,
                no_fallback: false,
                or_introduced: false,
            })
            .collect())
    }

    fn set_invite_status(&self, invite_id: &str, status: &str) -> Result<(), GroupError> {
        self.step()?;
        self.call(format!("set_invite_status:{invite_id}:{status}"));
        Ok(())
    }

    fn group(&self, group_id: &str) -> Result<Option<GroupRow>, GroupError> {
        self.step()?;
        let reads = {
            let mut reads = self.group_reads.lock().unwrap();
            *reads += 1;
            *reads
        };
        self.call(format!("group:{group_id}"));
        let g = &self.case["group"];
        if g.is_null() {
            return Ok(None);
        }
        let status = if reads > 1 && self.case["op"] == "create" {
            self.case["group_after"].as_str()
        } else {
            g["status"].as_str()
        };
        let Some(status) = status else {
            return Ok(None);
        };
        Ok(Some(GroupRow {
            group_id: group_id.into(),
            name: "Ops".into(),
            purpose: "plan".into(),
            policy: g["policy"].clone(),
            adapter: String::new(),
            status: status.into(),
            out_of_sync: g["out_of_sync"].as_bool().unwrap(),
            out_of_sync_reason: g["reason"].as_str().map(str::to_owned),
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

    fn forget_secret(&self, name: &str) -> Result<(), GroupError> {
        self.step()?;
        self.call(format!("forget_secret:{name}"));
        Ok(())
    }

    fn forget_invite_requests(&self, invite_id: &str) -> Result<(), GroupError> {
        self.step()?;
        self.call(format!("forget_invite_requests:{invite_id}"));
        Ok(())
    }

    fn forget_ended_invite(&self, _invite_id: &str) -> Result<(), GroupError> {
        unreachable!("not on these paths")
    }

    fn connected(&self) -> bool {
        unreachable!("not on these paths")
    }

    fn revoke_invite<'a>(&'a self, _invite_id: &'a str) -> Revoked<'a> {
        unreachable!("not on these paths")
    }

    fn wake(&self) {
        unreachable!("not on these paths")
    }
}

impl InviteApiHost for Host<'_> {
    fn me(&self) -> String {
        ME.into()
    }

    fn instance_id_hex(&self) -> String {
        OWN_INSTANCE.into()
    }

    fn mailbox(&self) -> String {
        "mb-me".into()
    }

    fn display_name(&self) -> String {
        "Me".into()
    }

    fn relay_host(&self) -> String {
        RELAY_HOST.into()
    }

    fn require_rules_active(&self) -> Result<(), ApiError> {
        self.call("require_rules_active".into());
        if self.case["rules_active"].as_bool().unwrap() {
            Ok(())
        } else {
            Err(ApiError::new(
                409,
                "needs_isolation",
                "standing rules need the separate-OS-user mode",
            ))
        }
    }

    fn join_ledger_per_invite(&self) -> i64 {
        self.case["per_invite"].as_i64().unwrap_or(64)
    }

    fn join_capacity(&self) -> i64 {
        self.case["capacity"].as_i64().unwrap_or(65_536)
    }

    fn new_invite(&self, ttl_secs: u64) -> Result<Invite, GroupError> {
        self.step()?;
        self.call(format!("new_invite:{RELAY_HOST}:{ttl_secs}"));
        let s = &self.case["secret"];
        let id: [u8; 16] = b64_decode(s["id"].as_str().unwrap(), "id")
            .unwrap()
            .try_into()
            .unwrap();
        let secret: [u8; 32] = b64_decode(s["secret"].as_str().unwrap(), "secret")
            .unwrap()
            .try_into()
            .unwrap();
        Ok(Invite::from_parts(
            RELAY_HOST.into(),
            InviteSecret::from_parts(id, &secret),
            if self.huge_expiry {
                u64::MAX
            } else {
                u64::try_from(START).unwrap() + ttl_secs
            },
        ))
    }

    fn member_count(&self, group_id: &str) -> Result<usize, GroupError> {
        self.step()?;
        self.call(format!("member_count:{group_id}"));
        Ok(usize::try_from(self.case["members"].as_u64().unwrap()).unwrap())
    }

    fn stored_members(&self, group_id: &str) -> Result<Vec<String>, GroupError> {
        self.step()?;
        self.call(format!("stored_members:{group_id}"));
        Ok(self.case["stored_members"]
            .as_array()
            .unwrap()
            .iter()
            .map(|i| i.as_str().unwrap().to_owned())
            .collect())
    }

    fn in_transaction(&self) -> bool {
        self.case["in_transaction"].as_bool().unwrap_or(false)
    }

    fn add_invite(&self, i: &NewInvite<'_>) -> Result<(), GroupError> {
        self.step()?;
        self.call(format!(
            "add_invite:{}:{}:{}:{}:{START}:instance={}:no_fallback={}:or_introduced={}:\
             pinned_only={}:replica={}:status={}",
            i.invite_id,
            i.group_id,
            i.expires_at,
            i.max_uses,
            py_opt(i.instance),
            py_bool(i.no_fallback),
            py_bool(i.or_introduced),
            py_bool(i.pinned_only),
            py_bool(i.replica),
            i.status,
        ));
        Ok(())
    }

    fn delete_invite(&self, invite_id: &str) -> Result<(), GroupError> {
        self.step()?;
        self.call(format!("delete_invite:{invite_id}"));
        Ok(())
    }

    fn invite(&self, invite_id: &str) -> Result<Option<InviteRow>, GroupError> {
        self.step()?;
        self.call(format!("invite:{invite_id}"));
        Ok(self.case["exists"].as_bool().unwrap().then(|| InviteRow {
            invite_id: invite_id.into(),
            group_id: GROUP.into(),
            expires_at: START,
            max_uses: 1,
            status: "open".into(),
            replica: false,
            instance: None,
            pinned_only: false,
            no_fallback: false,
            or_introduced: false,
        }))
    }

    fn put_secret(&self, name: &str, secret: &[u8]) -> Result<(), GroupError> {
        self.step()?;
        self.call(format!("put_secret:{name}:{}", secret.len()));
        Ok(())
    }

    fn set_registering(&self, invite_id: &str, registering: bool) {
        self.call(format!(
            "set_registering:{invite_id}:{}",
            py_bool(registering)
        ));
        let mut set = self.registering.lock().unwrap();
        set.retain(|i| i != invite_id);
        if registering {
            set.push(invite_id.into());
        }
    }

    fn registering(&self, invite_id: &str) -> bool {
        self.registering
            .lock()
            .unwrap()
            .iter()
            .any(|i| i == invite_id)
    }

    fn hit(&self, name: &str) -> Result<(), GroupError> {
        let answer = self.opt("failpoint").unwrap();
        self.call(format!("hit:{name}:{answer}"));
        if answer == "ok" {
            Ok(())
        } else {
            Err(GroupError::Failed(format!("failpoint {name}")))
        }
    }

    fn register_invite<'a>(&'a self, meta: &'a Json) -> BoxFuture<'a, Result<(), RelayError>> {
        ready(self.rest("register_invite", &pyjson::dumps(meta)))
    }

    fn relay_revoke<'a>(&'a self, invite_id: &'a str) -> BoxFuture<'a, Result<(), RelayError>> {
        ready(self.rest("relay_revoke", invite_id))
    }

    fn invite_meta<'a>(&'a self, invite_id: &'a str) -> BoxFuture<'a, Result<Json, RelayError>> {
        let meta = Json::Object(vec![
            (
                "status".into(),
                Json::String(self.opt("meta_status").unwrap().into()),
            ),
            ("group_name".into(), Json::String("Ops".into())),
        ]);
        ready(self.rest("invite_meta", invite_id).map(|()| meta))
    }

    fn kv_get(&self, key: &str) -> Result<Option<String>, GroupError> {
        self.step()?;
        self.call(format!("kv_get:{key}"));
        let field = if key.starts_with("group_creator/") {
            "creator"
        } else {
            "roster"
        };
        Ok(self.opt(field).map(str::to_owned))
    }

    fn kv_set(&self, key: &str, value: &str) -> Result<(), GroupError> {
        self.step()?;
        self.call(format!("kv_set:{key}:{value}"));
        Ok(())
    }

    fn create_join_request(
        &self,
        link: &InviteLink,
        display_name: &str,
    ) -> Result<Vec<u8>, String> {
        let answer = self.opt("join_request").unwrap();
        self.call(format!(
            "create_join_request:{}:{display_name}:{answer}",
            link.secret().id_b64()
        ));
        if answer == "ok" {
            Ok(b"join request".to_vec())
        } else {
            Err(answer.into())
        }
    }

    fn add_join(&self, invite_id: &str, meta: &Json, display_name: &str) -> Result<(), GroupError> {
        self.step()?;
        self.call(format!(
            "add_join:{invite_id}:{}:{display_name}:{START}",
            pyjson::dumps(meta)
        ));
        Ok(())
    }

    fn new_msg_id(&self) -> String {
        let mut n = self.ids.lock().unwrap();
        let id = format!("m{n}");
        *n += 1;
        id
    }

    fn enqueue_frame(&self, payload: Json) -> Result<(), GroupError> {
        self.step()?;
        self.call(format!("enqueue_frame:{}", pyjson::dumps(&payload)));
        Ok(())
    }
}

/// The human's proof: the Python vectors are the human's calls.
fn human() -> Human<'static> {
    HumanDigest::for_tests("human").admit("human").unwrap()
}

fn block_on<T>(f: impl std::future::Future<Output = T>) -> T {
    tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap()
        .block_on(f)
}

fn to_value(j: &Json) -> Value {
    serde_json::from_str(&pyjson::dumps(j)).unwrap()
}

fn ended<T>(r: Result<T, GroupError>, ok: impl FnOnce(T) -> Value) -> Value {
    match r {
        Ok(t) => json!({"ok": ok(t)}),
        Err(GroupError::Refused(e)) => json!({"refused": [e.status, e.code, e.message]}),
        // The Python's exception type isn't the Rust's: that it failed is
        // what must agree.
        Err(GroupError::Failed(_)) => json!({"failed": true}),
    }
}

fn python_ended(v: &Value) -> Value {
    if v.get("failed").is_some() {
        json!({"failed": true})
    } else {
        v.clone()
    }
}

fn run(host: &Host<'_>) -> Value {
    let case = host.case;
    match case["op"].as_str().unwrap() {
        "create" => {
            let n = &case["new"];
            let new = CreateInvite {
                group_id: GROUP.into(),
                ttl_secs: n["ttl_secs"].as_u64().unwrap(),
                max_uses: n["max_uses"].as_i64().unwrap(),
                inviter_name: n["inviter_name"].as_str().map(str::to_owned),
                replica: n["replica"].as_bool().unwrap(),
                instance: n["instance"].as_str().map(str::to_owned),
                pinned_only: n["pinned_only"].as_bool().unwrap(),
                no_fallback: n["no_fallback"].as_bool().unwrap(),
                or_introduced: n["or_introduced"].as_bool().unwrap(),
            };
            ended(
                block_on(create_invite(host, &new, Some(&human()))),
                |c| json!({"url": c.url.as_str(), "invite_id": c.invite_id, "expires_at": c.expires_at}),
            )
        }
        "revoke" => ended(block_on(revoke_invite(host, "inv0")), |()| Value::Null),
        "abandon" => ended(block_on(abandon_unregistered_invites(host)), |()| {
            Value::Null
        }),
        "inspect" => ended(
            block_on(inspect_invite(host, case["url"].as_str().unwrap())),
            |j| to_value(&j),
        ),
        "accept" => ended(
            block_on(accept_invite(
                host,
                case["url"].as_str().unwrap(),
                case["display_name"].as_str(),
                case["rejoin"].as_str(),
                Some(&human()),
            )),
            |j| to_value(&j),
        ),
        op => panic!("unknown op {op}"),
    }
}

fn cases() -> Vec<Value> {
    let path =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../testdata/runtime-group-invite-api.json");
    let v: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    v["cases"].as_array().unwrap().clone()
}

fn host(case: &Value) -> Host<'_> {
    Host {
        case,
        calls: Mutex::default(),
        answers: Mutex::new(
            case["answers"]
                .as_array()
                .unwrap()
                .iter()
                .map(|a| a.as_str().unwrap().to_owned())
                .collect(),
        ),
        group_reads: Mutex::default(),
        registering: Mutex::new(
            case["registering"]
                .as_array()
                .map(|r| r.iter().map(|i| i.as_str().unwrap().to_owned()).collect())
                .unwrap_or_default(),
        ),
        ids: Mutex::default(),
        fail_at: None,
        steps: Mutex::default(),
        huge_expiry: false,
    }
}

#[test]
fn invites_are_created_revoked_inspected_and_accepted_as_the_python_does() {
    let cases = cases();
    assert!(cases.len() >= 400);
    for (i, c) in cases.iter().enumerate() {
        let case = &c["case"];
        let host = host(case);
        let ended = run(&host);
        let calls: Vec<Value> = host
            .calls
            .lock()
            .unwrap()
            .iter()
            .map(|s| Value::String(s.clone()))
            .collect();
        assert_eq!(
            Value::Array(calls),
            c["calls"],
            "case {i}: the calls, for {case}"
        );
        assert_eq!(ended, python_ended(&c["ended"]), "case {i}: the answer");
    }
}

#[test]
fn the_vectors_reach_every_answer() {
    let cases = cases();
    let reached = |op: &str, code: &str| {
        cases.iter().any(|c| {
            c["case"]["op"] == op
                && match code {
                    "ok" => c["ended"].get("ok").is_some(),
                    "failed" => c["ended"].get("failed").is_some(),
                    code => c["ended"]["refused"][1] == code,
                }
        })
    };
    for (op, code) in [
        ("create", "ok"),
        ("create", "failed"),
        ("create", "bad_request"),
        ("create", "forbidden"),
        ("create", "needs_isolation"),
        ("create", "not_found"),
        ("create", "out_of_sync"),
        ("create", "relay"),
        ("create", "too_many_invites"),
        ("revoke", "ok"),
        ("revoke", "not_found"),
        ("revoke", "internal"),
        ("revoke", "failed"),
        ("abandon", "ok"),
        ("inspect", "ok"),
        ("inspect", "bad_request"),
        ("inspect", "wrong_relay"),
        ("inspect", "invite_not_open"),
        ("inspect", "failed"),
        ("accept", "ok"),
        ("accept", "bad_request"),
        ("accept", "invite_not_open"),
        ("accept", "not_rejoinable"),
        ("accept", "rejoin_unverifiable"),
        ("accept", "failed"),
    ] {
        assert!(reached(op, code), "no case of {op} ending {code}");
    }
}

#[test]
fn every_store_or_core_failure_fails_the_call() {
    // Each call that went through, run again with each of its store,
    // keystore and core calls failing in turn: the call fails, never goes
    // on as if it had worked.
    let mut runs = 0;
    for c in cases().iter().filter(|c| c["ended"].get("ok").is_some()) {
        let case = &c["case"];
        let clean = host(case);
        run(&clean);
        let steps = *clean.steps.lock().unwrap();
        for n in 0..steps {
            let failing = Host {
                fail_at: Some(n),
                ..host(case)
            };
            assert_eq!(run(&failing), json!({"failed": true}), "step {n} of {case}");
            runs += 1;
        }
    }
    assert!(runs > 100);
}

#[test]
fn an_invite_whose_expiry_the_store_cant_hold_isnt_registered() {
    let cases = cases();
    let c = cases
        .iter()
        .find(|c| c["case"]["op"] == "create" && c["ended"].get("ok").is_some())
        .unwrap();
    let host = Host {
        huge_expiry: true,
        ..host(&c["case"])
    };
    assert_eq!(run(&host), json!({"failed": true}));
    let calls = host.calls.lock().unwrap();
    assert!(
        !calls
            .iter()
            .any(|c| c.starts_with("add_invite:") || c.starts_with("register_invite:"))
    );
}

#[test]
fn an_agent_cant_make_the_humans_invites_or_rejoins() {
    // Without the human's proof, a replica or --pinned-only invite, and a
    // rejoin, are refused before anything is read or written.
    let cases = cases();
    let ok = |op: &str, rejoin: bool| {
        cases
            .iter()
            .find(|c| {
                c["case"]["op"] == op
                    && c["ended"].get("ok").is_some()
                    && (op != "accept" || c["case"]["rejoin"].is_null() != rejoin)
            })
            .unwrap()
    };
    let create = &ok("create", false)["case"];
    let plain = CreateInvite {
        group_id: GROUP.into(),
        ttl_secs: 600,
        max_uses: 1,
        inviter_name: None,
        replica: false,
        instance: None,
        pinned_only: false,
        no_fallback: false,
        or_introduced: false,
    };
    let pinned = "a --pinned-only invite needs the human token";
    let flagged = |f: fn(&mut CreateInvite)| {
        let mut new = plain.clone();
        f(&mut new);
        new
    };
    for (new, why) in [
        (
            flagged(|n| n.replica = true),
            "a replica invite needs the human token",
        ),
        (flagged(|n| n.pinned_only = true), pinned),
        (flagged(|n| n.no_fallback = true), pinned),
        (flagged(|n| n.or_introduced = true), pinned),
        (
            flagged(|n| {
                n.replica = true;
                n.pinned_only = true;
            }),
            pinned,
        ),
    ] {
        let host = host(create);
        let ended = ended(block_on(create_invite(&host, &new, None)), |_| Value::Null);
        assert_eq!(ended, json!({"refused": [403, "human_only", why]}));
        assert_eq!(*host.calls.lock().unwrap(), Vec::<String>::new());
    }
    // A plain invite is the agent's too.
    assert!(block_on(create_invite(&host(create), &plain, None)).is_ok());

    let rejoin = &ok("accept", true)["case"];
    let refused = host(rejoin);
    let url = rejoin["url"].as_str().unwrap();
    let ended = ended(
        block_on(accept_invite(
            &refused,
            url,
            None,
            rejoin["rejoin"].as_str(),
            None,
        )),
        |_| Value::Null,
    );
    assert_eq!(
        ended,
        json!({"refused": [403, "human_only", "a rejoin needs the human token"]})
    );
    assert_eq!(*refused.calls.lock().unwrap(), Vec::<String>::new());
    // A join that rejoins nothing is the agent's.
    let join = &ok("accept", false)["case"];
    let name = join["display_name"].as_str();
    let url = join["url"].as_str().unwrap();
    assert!(block_on(accept_invite(&host(join), url, name, None, None)).is_ok());
}
