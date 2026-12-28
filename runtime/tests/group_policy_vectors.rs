//! Contract vector `testdata/runtime-group-policy.json`: the policy's
//! arithmetic answers as the Python runtime's `agentconnect.runtime.groups`
//! does: the changes a request asks for, the policy an intent makes of the one
//! in force, and who may invite, remove or holds a role. Values travel as JSON
//! text, so their keys' order is pinned.

use std::cell::RefCell;
use std::path::{Path, PathBuf};

use agentconnect_runtime::errors::ApiError;
use agentconnect_runtime::groups::{
    CoreRefusal, GroupError, PolicyHost, build_policy_commit, change_policy, initial_policy,
    may_invite, may_remove, planned_policy, policy_changes, returned, role_holders, role_of,
    set_role, transfer_to,
};
use agentconnect_runtime::pyjson::{self, Json};
use agentconnect_runtime::store::{GroupRow, MemberRow};
use serde_json::{Value, json};

fn vectors() -> Value {
    let path: PathBuf =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../testdata/runtime-group-policy.json");
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

fn load(text: &Value) -> Json {
    pyjson::loads(text.as_str().unwrap().as_bytes(), 64).unwrap()
}

fn answer(out: Result<Json, ApiError>) -> Value {
    match out {
        Ok(v) => json!({"ok": pyjson::dumps(&v)}),
        Err(e) => json!({"error": e.code, "message": e.message}),
    }
}

fn expected(case: &Value) -> Value {
    match case.get("ok") {
        Some(ok) => json!({"ok": ok}),
        None => json!({"error": case["error"], "message": case["message"]}),
    }
}

#[test]
fn a_request_changes_the_policy_as_the_python_says() {
    let cases = vectors()["policy_changes"].as_array().unwrap().clone();
    assert!(cases.len() >= 100);
    for (i, case) in cases.iter().enumerate() {
        let out = policy_changes(&load(&case["fields"]));
        assert_eq!(answer(out), expected(case), "case {i}");
    }
}

#[test]
fn an_intent_plans_the_policy_as_the_python_does() {
    let cases = vectors()["planned_policy"].as_array().unwrap().clone();
    assert!(cases.len() >= 400);
    for (i, case) in cases.iter().enumerate() {
        let present: Vec<String> = case["present"]
            .as_array()
            .unwrap()
            .iter()
            .map(|p| p.as_str().unwrap().to_owned())
            .collect();
        let out = planned_policy(&load(&case["current"]), &load(&case["intent"]), &present);
        assert_eq!(answer(out), expected(case), "case {i}: {case}");
    }
}

#[test]
fn roles_read_as_the_python_reads_them() {
    let cases = vectors()["roles"].as_array().unwrap().clone();
    for (i, case) in cases.iter().enumerate() {
        let policy = load(&case["policy"]);
        let who = case["identity"].as_str().unwrap();
        let got = json!({
            "may_invite": may_invite(&policy, who),
            "may_remove": may_remove(&policy, who),
            "role": role_of(&policy, who),
            "holders": role_holders(&policy),
        });
        let want = json!({
            "may_invite": case["may_invite"],
            "may_remove": case["may_remove"],
            "role": case["role"],
            "holders": case["holders"],
        });
        assert_eq!(got, want, "case {i}: {case}");
    }
}

#[test]
fn the_vectors_reach_every_branch() {
    let v = vectors();
    let planned = v["planned_policy"].as_array().unwrap();
    for code in ["bad_intent", "not_permitted", "bad_request"] {
        assert!(planned.iter().any(|c| c["error"] == code), "{code}");
    }
    for kind in ["policy", "owner", "role", "drop_roles"] {
        assert!(
            planned.iter().any(|c| c.get("ok").is_some()
                && c["intent"]
                    .as_str()
                    .unwrap()
                    .contains(&format!("\"{kind}\""))),
            "{kind}"
        );
    }
}

// -- the policy operations, over a recording stand-in -------------------------

const ME: &str = "ac:v0:eFmS97jDD1DLH9VG0_TfU7_quqpcBnrUCQJKbD1bCbY";

struct Host<'a> {
    case: &'a Value,
    calls: RefCell<Vec<String>>,
}

impl Host<'_> {
    fn call(&self, text: String) {
        self.calls.borrow_mut().push(text);
    }
}

impl PolicyHost for Host<'_> {
    /// Not in the vectors: the Python knew no return by re-sync.
    fn is_unconfirmed(&self, _: &str) -> Result<bool, GroupError> {
        Ok(false)
    }

    fn way_back(&self, _: &str) -> Result<agentconnect_runtime::resync::lost::WayBack, GroupError> {
        Ok(agentconnect_runtime::resync::lost::WayBack::Off)
    }

    fn me(&self) -> &str {
        ME
    }

    fn group(&self, group_id: &str) -> Result<Option<GroupRow>, GroupError> {
        self.call(format!("group:{group_id}"));
        let Some(status) = self.case["status"].as_str() else {
            return Ok(None);
        };
        Ok(Some(GroupRow {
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

    fn policy(&self, group_id: &str) -> Result<Json, GroupError> {
        self.call(format!("policy:{group_id}"));
        Ok(load(&self.case["policy"]))
    }

    fn identities(&self, group_id: &str) -> Result<Vec<String>, GroupError> {
        self.call(format!("identities:{group_id}"));
        Ok(strings(&self.case["present"]))
    }

    // Not in the recorded calls: nobody in the cases is in a browser.
    fn only_in_browsers(&self, _: &str, _: &str) -> Result<bool, GroupError> {
        Ok(false)
    }

    fn check_policy_change(&self, group_id: &str, policy: &[u8]) -> Result<(), CoreRefusal> {
        self.call(format!(
            "check:{group_id}:{}",
            std::str::from_utf8(policy).unwrap()
        ));
        match self.case["core"].as_str() {
            None => Ok(()),
            Some(kind) => Err(CoreRefusal {
                kind: kind.into(),
                message: format!("the core says {kind}"),
            }),
        }
    }

    fn kv(&self, key: &str) -> Result<Option<String>, GroupError> {
        self.call(format!("kv:{key}"));
        Ok(self.case["kv"][key].as_str().map(Into::into))
    }

    fn members(&self, group_id: &str) -> Result<Vec<MemberRow>, GroupError> {
        self.call(format!("members:{group_id}"));
        Ok(self.case["members"]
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

    fn enqueue_commit(&self, group_id: &str, payload: &Json) -> Result<(), GroupError> {
        self.call(format!(
            "enqueue:commit:{group_id}:{}",
            pyjson::dumps(payload)
        ));
        Ok(())
    }
}

fn strings(v: &Value) -> Vec<String> {
    v.as_array()
        .unwrap()
        .iter()
        .map(|s| s.as_str().unwrap().to_owned())
        .collect()
}

fn ended(out: Result<Value, GroupError>) -> Value {
    match out {
        Ok(v) => json!({"ok": v}),
        Err(GroupError::Refused(e)) => json!({"error": e.code, "message": e.message}),
        Err(GroupError::Failed(f) | GroupError::Corrupt(f)) => json!({"failed": f}),
        Err(GroupError::Locked) => json!({"failed": "keystore"}),
    }
}

fn run(host: &Host<'_>, case: &Value) -> Result<Value, GroupError> {
    let gid = case["group_id"].as_str().unwrap();
    let text = |k: &str| case[k].as_str().unwrap();
    match text("op") {
        "change" => change_policy(host, gid, &load(&case["intent"])).map(|s| json!(s)),
        "build" => {
            let policy = build_policy_commit(host, gid, &load(&case["intent"]))?;
            let policy = String::from_utf8(policy).unwrap();
            // The node builds the commit with the core's set_policy.
            host.call(format!("set_policy:{gid}:{policy}"));
            Ok(json!(policy))
        }
        "set_role" => set_role(host, gid, text("identity"), text("role")).map(|s| json!(s)),
        "transfer" => transfer_to(
            host,
            gid,
            text("identity"),
            case["keep_admin"].as_bool().unwrap(),
        )
        .map(|s| json!(s)),
        "initial" => {
            // The core's defaults for this identity.
            let policy = agentconnect_core::GroupPolicy::default_for(ME);
            policy.validate().unwrap();
            let defaults = load(&json!(
                String::from_utf8(policy.to_json().unwrap()).unwrap()
            ));
            initial_policy(&defaults, &load(&case["fields"]))
                .map(|p| json!(String::from_utf8(p).unwrap()))
                .map_err(GroupError::Refused)
        }
        _ => {
            let mut out = returned(host, gid, &strings(&case["identities"]))?;
            out.sort();
            Ok(json!(out))
        }
    }
}

#[test]
fn the_policy_operations_ask_and_answer_as_the_python() {
    let v: Value = serde_json::from_str(
        &std::fs::read_to_string(
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../testdata/runtime-group-policy-ops.json"),
        )
        .unwrap(),
    )
    .unwrap();
    let cases = v["cases"].as_array().unwrap();
    assert!(cases.len() > 400);
    for (i, c) in cases.iter().enumerate() {
        let case = &c["case"];
        let host = Host {
            case,
            calls: RefCell::default(),
        };
        let out = ended(run(&host, case));
        if case["op"] == "set_role"
            && case["role"] == "member"
            && c["ended"]["message"] == "no such member"
        {
            // An identity that is gone: this runtime looks whether it still
            // holds a role to take, where the Python answers at once.
            let asked = host.calls.borrow();
            assert!(asked.len() > 2, "case {i}: {case}");
            assert_eq!(json!(asked[..2]), c["calls"], "case {i}: {case}");
            let policy = case["policy"].as_str().unwrap();
            if !policy.contains(case["identity"].as_str().unwrap()) {
                assert_eq!(out, c["ended"], "case {i}: {case}");
            }
            continue;
        }
        assert_eq!(
            json!(host.calls.borrow().clone()),
            c["calls"],
            "case {i}: {case}"
        );
        assert_eq!(out, c["ended"], "case {i}: {case}");
    }
}
