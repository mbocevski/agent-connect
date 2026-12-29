//! Contract vector `testdata/runtime-group-invite-api.json`: creating,
//! revoking, inspecting and accepting an invite, and revoking the invites a
//! stopped run left registering, ask the same of the runtime, in the same
//! order, and answer the same, as the Python runtime's own `Engine` methods do
//! over the same scripted store, core and relay answers.

use std::path::Path;
use std::sync::Mutex;

use agentconnect_core::InviteLink;
use agentconnect_core::encoding::b64_decode;
use agentconnect_core::invite::{Invite, InviteSecret};
use agentconnect_runtime::device_key::{self, device_key};
use agentconnect_runtime::errors::ApiError;
use agentconnect_runtime::groups::{GroupError, InviteHost, InviteRevokeHost, Revoked};
use agentconnect_runtime::invites::{
    AgentInvite, CreateInvite, InviteApiHost, abandon_unregistered_invites, accept_invite,
    create_invite, create_invite_as_human, inspect_invite, rejoin_by_invite, revoke_invite,
};
use agentconnect_runtime::pyjson::{self, Json};
use agentconnect_runtime::relay::RelayError;
use agentconnect_runtime::send::BoxFuture;
use agentconnect_runtime::store::GroupRow;
use agentconnect_runtime::store::invites::{InviteRow, NewInvite};
use agentconnect_runtime::tokens::{Human, HumanDigest};
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};

const START: i64 = 1_735_689_600;
const GROUP: &str = "fIdXQ_h9VnIUKzSKeIp6xw";
const ME: &str = "ac:v0:eFmS97jDD1DLH9VG0_TfU7_quqpcBnrUCQJKbD1bCbY";
const RELAY_HOST: &str = "relay.example.org";
const OWN_INSTANCE: &str = "00112233445566aa";
/// The replica that the recorded cases pin.
const PINNED: &str = "0011223344556677";

/// The signing key that stands for a recorded instance id: the Python pinned
/// by id, this runtime pins by key.
fn key_of(instance: &str) -> [u8; 32] {
    Sha256::digest(format!("agentconnect/test/invite-api/{instance}").as_bytes()).into()
}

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
                let (code, _) = other.split_once(':').unwrap_or((other, ""));
                Err(RelayError::Refused {
                    code: code.into(),
                    why: None,
                    current_epoch: None,
                    retry_after: None,
                })
            }
        }
    }

    fn opt(&self, key: &str) -> Option<&str> {
        self.case[key].as_str()
    }

    /// What the invite is once the relay answered its registration.
    fn status_after(&self) -> &str {
        self.opt("status_after").unwrap_or("registering")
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

    fn wake(&self) {
        self.call("wake".into());
    }
}

impl InviteRevokeHost for Host<'_> {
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

    fn registering(&self, invite_id: &str) -> bool {
        self.registering
            .lock()
            .unwrap()
            .iter()
            .any(|i| i == invite_id)
    }

    fn revoke_invite<'a>(&'a self, _invite_id: &'a str) -> Revoked<'a> {
        unreachable!("not on these paths")
    }
}

impl InviteApiHost for Host<'_> {
    fn me(&self) -> String {
        ME.into()
    }

    fn signing_key(&self) -> [u8; 32] {
        key_of(OWN_INSTANCE)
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

    // Nothing changes its group between the check and this.
    /// Not in the vectors: the Python knew no return by re-sync.
    fn is_unconfirmed(&self, _: &str) -> Result<bool, GroupError> {
        Ok(false)
    }

    fn way_back(&self, _: &str) -> Result<agentconnect_runtime::resync::lost::WayBack, GroupError> {
        Ok(agentconnect_runtime::resync::lost::WayBack::Off)
    }

    fn add_invite(
        &self,
        i: &NewInvite<'_>,
        _allowed: &agentconnect_runtime::invites::Allowed<'_>,
    ) -> Result<(), GroupError> {
        self.step()?;
        self.call(format!(
            "add_invite:{}:{}:{}:{}:{START}:instance={}:no_fallback={}:or_introduced={}:\
             pinned_only={}:replica={}:status={}",
            i.invite_id,
            i.group_id,
            i.expires_at,
            i.max_uses,
            // By the id that its key stands for, as recorded.
            py_opt(i.instance.map(|pin| {
                let ids = [PINNED, OWN_INSTANCE];
                *ids.iter()
                    .find(|id| device_key(&key_of(id)) == pin)
                    .unwrap()
            })),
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
        // The abandoning reads an invite's status again before it revokes
        // it, which the Python, that was recorded, doesn't.
        if self.case["op"] != "abandon" {
            self.call(format!("invite:{invite_id}"));
        }
        let exists = self.case["op"] != "revoke" || self.case["exists"].as_bool().unwrap();
        Ok(exists.then(|| InviteRow {
            invite_id: invite_id.into(),
            group_id: GROUP.into(),
            expires_at: START,
            max_uses: 1,
            status: self.status_after().into(),
            replica: false,
            instance: None,
            pinned_only: false,
            no_fallback: false,
            or_introduced: false,
        }))
    }

    fn secrets_durable(&self) -> BoxFuture<'_, Result<(), GroupError>> {
        // As a native keystore's: durable once kept.
        Box::pin(std::future::ready(Ok(())))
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

    fn open_registered_invite(&self, invite_id: &str) -> Result<bool, GroupError> {
        self.step()?;
        self.call(format!("open_registered_invite:{invite_id}"));
        Ok(self.status_after() == "registering")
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
        let meta = Json::from(&self.case["relay_meta"]);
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
        Err(GroupError::Failed(_) | GroupError::Corrupt(_) | GroupError::Locked) => {
            json!({"failed": true})
        }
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
                instance: n["instance"].as_str().map(|id| match id {
                    PINNED | OWN_INSTANCE => device_key(&key_of(id)),
                    other => other.to_owned(),
                }),
                pinned_only: n["pinned_only"].as_bool().unwrap(),
                no_fallback: n["no_fallback"].as_bool().unwrap(),
                or_introduced: n["or_introduced"].as_bool().unwrap(),
            };
            ended(
                block_on(create_invite_as_human(host, &new, &human())),
                |c| json!({"url": c.url.as_str(), "invite_id": c.invite_id, "expires_at": c.expires_at}),
            )
        }
        "revoke" => ended(block_on(revoke_invite(host, "inv0")), Value::Bool),
        "abandon" => ended(block_on(abandon_unregistered_invites(host)), |()| {
            Value::Null
        }),
        "inspect" => ended(
            block_on(inspect_invite(host, case["url"].as_str().unwrap())),
            |j| to_value(&j),
        ),
        "accept" => {
            let url = case["url"].as_str().unwrap();
            let name = case["display_name"].as_str();
            // A rejoin is the human's; a plain join the agent's.
            let accepted = match case["rejoin"].as_str() {
                Some(group) => block_on(rejoin_by_invite(host, url, name, group, &human())),
                None => block_on(accept_invite(host, url, name)),
            };
            ended(accepted, |j| to_value(&j))
        }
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
        let mut want = python_ended(&c["ended"]);
        // The two refusals that name what a pin is.
        match want["refused"][2].as_str() {
            Some("instance must be 16 lowercase hex characters") => {
                want["refused"][2] = device_key::EXPECTED.into();
            }
            Some(m) if m.starts_with("that is this instance: pin the replica's") => {
                want["refused"][2] = "that is this host's device key: pin the replica's, which \
                                      `identity import` printed on its host"
                    .into();
            }
            // It says since what became of the group, and what helps there.
            Some(m) if m.starts_with("the group is out of sync (") => {
                let why = m.split(['(', ')']).nth(1).unwrap();
                let why = if why == "None" { "unknown" } else { why };
                let now = ended["refused"][2].as_str().unwrap();
                let begins =
                    format!("this device lost track of the group (out of sync: {why}), so ");
                assert!(now.starts_with(&begins), "case {i}");
                want["refused"][2] = now.into();
            }
            _ => {}
        }
        if case["op"] == "create"
            && let Some(url) = want.pointer_mut("/ok/url")
        {
            // A link asks for a sealed join request (SPEC §4.1), which the
            // Python's, that was recorded, didn't.
            let python = url.as_str().unwrap();
            assert_eq!(python.matches("#v=0&s=").count(), 1, "case {i}");
            *url = python.replace("#v=0&s=", "#v=0&j=1&s=").into();
        }
        assert_eq!(ended, want, "case {i}: the answer");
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
        ("create", "invite_revoked"),
        ("revoke", "ok"),
        ("revoke", "not_found"),
        ("revoke", "relay"),
        ("abandon", "ok"),
        ("inspect", "ok"),
        ("inspect", "bad_request"),
        ("inspect", "wrong_relay"),
        ("inspect", "invite_not_open"),
        ("inspect", "relay"),
        ("inspect", "failed"),
        ("accept", "ok"),
        ("accept", "bad_request"),
        ("accept", "invite_not_open"),
        ("accept", "bad_invite"),
        ("accept", "relay"),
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
fn an_agents_invite_is_a_plain_one() {
    // The agent's entry has no field for the human's flags (the
    // compile_fail doctest on `AgentInvite`): what it registers is the
    // plain invite the human's entry registers without them.
    let cases = cases();
    let c = cases
        .iter()
        .find(|c| {
            c["case"]["op"] == "create"
                && c["ended"].get("ok").is_some()
                && c["case"]["new"]["inviter_name"] == "Ann"
        })
        .unwrap();
    let case = &c["case"];
    let n = &case["new"];
    let agent = host(case);
    let new = AgentInvite {
        group_id: GROUP.into(),
        ttl_secs: n["ttl_secs"].as_u64().unwrap(),
        max_uses: n["max_uses"].as_i64().unwrap(),
        inviter_name: Some("Ann".into()),
    };
    assert!(block_on(create_invite(&agent, &new)).is_ok());
    let calls = agent.calls.lock().unwrap();
    let added = calls.iter().find(|c| c.starts_with("add_invite:")).unwrap();
    assert!(
        added.ends_with(
            ":instance=None:no_fallback=False:or_introduced=False:pinned_only=False:\
             replica=False:status=registering"
        ),
        "{added}"
    );
}
