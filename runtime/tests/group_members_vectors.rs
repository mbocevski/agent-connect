//! Contract vector `testdata/runtime-group-members.json`: refreshing a group's
//! members from the core, its trust state, and following its policy after a
//! commit (closing invites it may no longer make, keeping the departed-role
//! record and queueing their cleanup) ask the same of the runtime, in the same
//! order, and answer the same, as the Python runtime's own `GroupService`
//! methods do over the same scripted core, store and services.

use std::collections::BTreeSet;
use std::path::Path;
use std::sync::Mutex;

use agentconnect_runtime::groups::{
    CoreRefusal, Followup, FollowupHost, GroupError, HandOverHost, InviteHost, InviteRevokeHost,
    LeaveTimeoutHost, MemberHost, MismatchHost, PolicyCommit, PolicyHost, Revoked, after_commit,
    check_leaves, follow_policy, forget_leaves, leave_timeout, on_leave_proposed, on_removed,
    refresh, sas_mismatch, trust_state,
};
use agentconnect_runtime::pyjson::{self, Json};
use agentconnect_runtime::send::BoxFuture;
use agentconnect_runtime::store::invites::InviteRow;
use agentconnect_runtime::store::outbox::OutboxRow;
use agentconnect_runtime::store::{GroupRow, MemberRow};
use agentconnect_runtime::tokens::HumanDigest;
use serde_json::{Value, json};

const ME: &str = "ac:v0:eFmS97jDD1DLH9VG0_TfU7_quqpcBnrUCQJKbD1bCbY";
const MAILBOX: &str = "m1";

fn load(v: &Value) -> Json {
    pyjson::loads(v.to_string().as_bytes(), 64).unwrap()
}

fn load_text(v: &Value) -> Json {
    pyjson::loads(v.as_str().unwrap().as_bytes(), 64).unwrap()
}

const START: i64 = 1_735_689_600;

struct Host<'a> {
    case: &'a Value,
    kv: Mutex<Vec<(String, String)>>,
    calls: Mutex<Vec<String>>,
    auto_reads: Mutex<usize>,
    /// Whether a pending commit was confirmed: the policy reads after it.
    confirmed: Mutex<bool>,
}

fn py(b: bool) -> &'static str {
    if b { "True" } else { "False" }
}

impl Host<'_> {
    fn call(&self, text: String) {
        self.calls.lock().unwrap().push(text);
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
        let Some(epoch) = self.case["stored_epoch"].as_i64() else {
            return Ok(None);
        };
        Ok(Some(GroupRow {
            group_id: group_id.into(),
            name: "n".into(),
            purpose: String::new(),
            policy: self.case.get("stored_policy").cloned().unwrap_or(json!({})),
            adapter: String::new(),
            status: self.case["status"].as_str().unwrap_or("active").into(),
            out_of_sync: self.case["out_of_sync"].as_bool().unwrap(),
            out_of_sync_reason: None,
            epoch,
            created_at: 0,
            last_own_commit_at: 0,
            msgs_since_commit: 0,
            hidden: false,
            origin: self.case.get("origin").filter(|o| !o.is_null()).cloned(),
            adapters: None,
            tier: false,
        }))
    }

    fn policy(&self, group_id: &str) -> Result<Json, GroupError> {
        self.call(format!("policy:{group_id}"));
        if !*self.confirmed.lock().unwrap() {
            return Ok(load_text(&self.case["policy"]));
        }
        match self.case["policy_after"].as_str() {
            Some("raise") => Err(GroupError::Failed("scripted policy".into())),
            _ => Ok(load_text(&self.case["policy_after"])),
        }
    }

    fn identities(&self, group_id: &str) -> Result<Vec<String>, GroupError> {
        Ok(self
            .leaves(group_id)?
            .iter()
            .map(|m| {
                m.get("identity")
                    .and_then(|i| match i {
                        Json::String(s) => Some(s.clone()),
                        _ => None,
                    })
                    .unwrap()
            })
            .collect())
    }

    // Not in the recorded calls: nobody in the cases is in a browser.
    fn only_in_browsers(&self, _: &str, _: &str) -> Result<bool, GroupError> {
        Ok(false)
    }

    fn check_policy_change(&self, _: &str, _: &[u8]) -> Result<(), CoreRefusal> {
        unreachable!("not asked here")
    }

    fn kv(&self, key: &str) -> Result<Option<String>, GroupError> {
        self.call(format!("kv:{key}"));
        Ok(self
            .kv
            .lock()
            .unwrap()
            .iter()
            .find(|(k, _)| k == key)
            .map(|(_, v)| v.clone()))
    }

    fn members(&self, group_id: &str) -> Result<Vec<MemberRow>, GroupError> {
        self.call(format!("members:{group_id}"));
        Ok(self.case["stored"]
            .as_array()
            .unwrap()
            .iter()
            .map(|m| MemberRow {
                identity: m["identity"].as_str().unwrap().into(),
                display_name: None,
                role: "member".into(),
                // The Python kept nothing of its own identity's instances,
                // and counted them as verified.
                verified: m["verified"].as_bool().unwrap() || m["identity"] == ME,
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

impl InviteHost for Host<'_> {
    fn now(&self) -> i64 {
        self.case
            .get("now")
            .and_then(Value::as_i64)
            .unwrap_or(START)
    }

    fn invites(&self, status: &str) -> Result<Vec<InviteRow>, GroupError> {
        self.call(format!("invites:{status}"));
        Ok(self.case["invites"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|i| i["status"] == status)
            .map(|i| InviteRow {
                invite_id: i["invite_id"].as_str().unwrap().into(),
                group_id: i["group_id"].as_str().unwrap().into(),
                expires_at: 0,
                max_uses: 1,
                status: status.into(),
                replica: i["replica"].as_bool().unwrap(),
                instance: None,
                pinned_only: false,
                no_fallback: false,
                or_introduced: false,
            })
            .collect())
    }

    fn set_invite_status(&self, invite_id: &str, status: &str) -> Result<(), GroupError> {
        self.call(format!("set_invite_status:{invite_id}:{status}"));
        Ok(())
    }

    fn group(&self, group_id: &str) -> Result<Option<GroupRow>, GroupError> {
        PolicyHost::group(self, group_id)
    }

    fn wake(&self) {
        self.call("defer:wake".into());
    }
}

impl InviteRevokeHost for Host<'_> {
    fn forget_secret(&self, _: &str) -> Result<(), GroupError> {
        unreachable!("not asked here")
    }

    fn forget_invite_requests(&self, _: &str) -> Result<(), GroupError> {
        unreachable!("not asked here")
    }

    fn forget_ended_invite(&self, _: &str) -> Result<(), GroupError> {
        unreachable!("not asked here")
    }

    fn connected(&self) -> bool {
        unreachable!("not asked here")
    }

    fn registering(&self, _: &str) -> bool {
        unreachable!("not asked here")
    }

    fn revoke_invite<'a>(&'a self, _: &'a str) -> Revoked<'a> {
        unreachable!("not asked here")
    }
}

impl MemberHost for Host<'_> {
    fn mailbox(&self) -> &str {
        MAILBOX
    }

    fn epoch(&self, group_id: &str) -> Result<i64, GroupError> {
        self.call(format!("epoch:{group_id}"));
        if self.case["epoch_fails"].as_bool() == Some(true) {
            return Err(GroupError::Failed("scripted epoch".into()));
        }
        Ok(self.case["epoch"].as_i64().unwrap())
    }

    fn leaves(&self, group_id: &str) -> Result<Vec<Json>, GroupError> {
        self.call(format!("leaves:{group_id}"));
        Ok(self.case["leaves"]
            .as_array()
            .unwrap()
            .iter()
            .map(load)
            .collect())
    }

    /// No call: the Python runtime has no such read.
    fn members_followed(&self, group_id: &str) -> Result<Vec<MemberRow>, GroupError> {
        let members = PolicyHost::members(self, group_id);
        self.calls.lock().unwrap().pop();
        members
    }

    /// No call: the Python runtime kept nothing for each instance.
    fn admissions_after_commit(&self, _group_id: &str, _summary: &Json) -> Result<(), GroupError> {
        Ok(())
    }

    fn set_members(
        &self,
        group_id: &str,
        members: &[(&str, &str, &Json)],
    ) -> Result<(Vec<String>, Vec<String>), GroupError> {
        let new = Json::Object(
            members
                .iter()
                .map(|(i, r, l)| {
                    (
                        (*i).to_owned(),
                        Json::Array(vec![Json::String((*r).into()), (*l).clone()]),
                    )
                })
                .collect(),
        );
        self.call(format!("set_members:{group_id}:{}", pyjson::dumps(&new)));
        let had: Vec<String> = self.case["stored"]
            .as_array()
            .unwrap()
            .iter()
            .map(|m| m["identity"].as_str().unwrap().to_owned())
            .collect();
        let now: Vec<String> = members.iter().map(|(i, _, _)| (*i).to_owned()).collect();
        let mut joined: Vec<String> = now.iter().filter(|i| !had.contains(i)).cloned().collect();
        let mut gone: Vec<String> = had.iter().filter(|i| !now.contains(i)).cloned().collect();
        joined.sort();
        joined.dedup();
        gone.sort();
        gone.dedup();
        Ok((joined, gone))
    }

    fn update_group(&self, group_id: &str, fields: &[(&str, Json)]) -> Result<(), GroupError> {
        let obj = Json::Object(
            fields
                .iter()
                .map(|(k, v)| ((*k).to_owned(), v.clone()))
                .collect(),
        );
        self.call(format!("update_group:{group_id}:{}", pyjson::dumps(&obj)));
        Ok(())
    }

    fn kv_set(&self, key: &str, value: &str) -> Result<(), GroupError> {
        self.call(format!("kv_set:{key}:{value}"));
        let mut kv = self.kv.lock().unwrap();
        match kv.iter_mut().find(|(k, _)| k == key) {
            Some(entry) => entry.1 = value.into(),
            None => kv.push((key.into(), value.into())),
        }
        Ok(())
    }

    fn kv_delete(&self, key: &str) -> Result<(), GroupError> {
        self.call(format!("kv_delete:{key}"));
        self.kv.lock().unwrap().retain(|(k, _)| k != key);
        Ok(())
    }

    fn freshness_entered_epoch(&self, group_id: &str, epoch: i64) -> Result<(), GroupError> {
        self.call(format!("entered_epoch:{group_id}:{epoch}"));
        Ok(())
    }

    fn connection_ended(
        &self,
        group_id: &str,
        identity: &str,
        why: &str,
    ) -> Result<Vec<Json>, GroupError> {
        self.call(format!("connection_ended:{group_id}:{identity}:{why}"));
        Ok(vec![Json::Object(vec![
            ("type".into(), Json::String("connection_ended".into())),
            ("identity".into(), Json::String(identity.into())),
        ])])
    }

    fn void_introductions(&self, group_id: &str, identity: &str) -> Result<(), GroupError> {
        self.call(format!("void_from:{group_id}:{identity}"));
        Ok(())
    }

    fn notify_soon(&self, events: Vec<Json>) {
        // The events as the Python's json.dumps writes them, keys in order.
        self.call(format!(
            "notify_soon:{}",
            pyjson::dumps(&Json::Array(events))
        ));
    }

    fn auto_connections(&self, group_id: &str) -> Result<Vec<(String, Json)>, GroupError> {
        self.call(format!("auto_connections:{group_id}"));
        // The connections before the commit, then after it.
        let mut reads = self.auto_reads.lock().unwrap();
        *reads += 1;
        let key = if *reads > 1 && self.case.get("auto_after").is_some() {
            "auto_after"
        } else {
            "auto"
        };
        Ok(self.case[key]
            .as_object()
            .unwrap()
            .iter()
            .map(|(k, v)| (k.clone(), load(v)))
            .collect())
    }

    fn outbox(&self) -> Result<Vec<OutboxRow>, GroupError> {
        self.call("outbox".into());
        let mut rows: Vec<OutboxRow> = self.case["outbox"]
            .as_array()
            .unwrap()
            .iter()
            .enumerate()
            .map(|(n, r)| OutboxRow {
                seq: i64::try_from(n).unwrap(),
                kind: r["kind"].as_str().unwrap().into(),
                group_id: r["group_id"].as_str().map(Into::into),
                payload: load(&r["payload"]),
                state: "queued".into(),
            })
            .collect();
        if self.case["proposal"].as_bool() == Some(true) {
            rows.push(OutboxRow {
                seq: 99,
                kind: "proposal".into(),
                group_id: Some(self.case["group_id"].as_str().unwrap().into()),
                payload: Json::Object(Vec::new()),
                state: "queued".into(),
            });
        }
        Ok(rows)
    }

    fn cleanup_departed_roles(&self) -> bool {
        self.case["cleanup"].as_bool().unwrap()
    }
}

impl FollowupHost for Host<'_> {
    /// The vectors know no return by re-sync: the policy in force.
    fn confirmed_policy(&self, group_id: &str) -> Result<Json, GroupError> {
        self.policy(group_id)
    }

    fn emit<'a>(
        &'a self,
        group_id: &'a str,
        kind: &'a str,
        cause: Option<&'a str>,
        data: Json,
    ) -> Followup<'a> {
        self.call(format!(
            "emit:{group_id}:{kind}:{}:{}",
            cause.unwrap_or("None"),
            pyjson::dumps(&data)
        ));
        Box::pin(async { Ok(()) })
    }

    fn forks_others(&self, group_id: &str) -> Result<BTreeSet<String>, GroupError> {
        self.call(format!("forks_others:{group_id}"));
        Ok(BTreeSet::from(["x".to_owned()]))
    }

    fn forks_after_commit(
        &self,
        group_id: &str,
        epoch: u64,
        own: bool,
        _: &BTreeSet<String>,
    ) -> Result<(), GroupError> {
        self.call(format!("forks_after_commit:{group_id}:{epoch}:{}", py(own)));
        Ok(())
    }

    /// Not in the vectors: the Python keeps these requests.
    fn end_join_requests(&self, _: &str, _: &[String]) -> Result<(), GroupError> {
        Ok(())
    }

    fn instances_gone(&self, group_id: &str, removed: &[Json]) -> Result<Vec<Json>, GroupError> {
        self.call(format!(
            "instances_gone:{group_id}:{}",
            pyjson::dumps(&Json::Array(removed.to_vec()))
        ));
        Ok(Vec::new())
    }

    fn send_card<'a>(&'a self, group_id: &'a str, to: Vec<String>) -> Followup<'a> {
        self.call(format!(
            "send_card:{group_id}:{}",
            pyjson::dumps(&Json::Array(to.into_iter().map(Json::String).collect()))
        ));
        Box::pin(async { Ok(()) })
    }

    fn succession_after_commit<'a>(&'a self, group_id: &'a str, _: &'a Json) -> Followup<'a> {
        self.call(format!("succession_after_commit:{group_id}"));
        Box::pin(async { Ok(()) })
    }

    fn floor_after_commit<'a>(
        &'a self,
        group_id: &'a str,
        _: &'a Json,
        joined: &'a [String],
    ) -> Followup<'a> {
        self.call(format!("floor_after_commit:{group_id}:{}", strings(joined)));
        Box::pin(async { Ok(()) })
    }

    fn freshness_after_commit<'a>(
        &'a self,
        group_id: &'a str,
        _: &'a Json,
        joined: &'a [String],
    ) -> Followup<'a> {
        self.call(format!(
            "freshness_after_commit:{group_id}:{}",
            strings(joined)
        ));
        Box::pin(async { Ok(()) })
    }

    fn sas_on_epoch_changed(&self, group_id: &str, committer: &str) -> Result<(), GroupError> {
        self.call(format!("sas_on_epoch_changed:{group_id}:{committer}"));
        Ok(())
    }

    fn drop_group_holds<'a>(&'a self, group_id: &'a str) -> Followup<'a> {
        self.call(format!("drop_group_holds:{group_id}"));
        Box::pin(async { Ok(()) })
    }

    fn delete_group_data(&self, group_id: &str) -> Result<(), GroupError> {
        self.call(format!("delete_group_data:{group_id}"));
        Ok(())
    }

    fn forget_group_later(&self, _: &str) {
        self.call("defer:forget".into());
    }

    fn forget_safety_later(&self, _: &str) {
        self.call("defer:forget_safety".into());
    }

    fn enqueue(
        &self,
        kind: &str,
        group_id: Option<&str>,
        payload: &Json,
    ) -> Result<(), GroupError> {
        self.call(format!(
            "enqueue:{kind}:{}:{}",
            group_id.unwrap_or("None"),
            pyjson::dumps(payload)
        ));
        Ok(())
    }

    fn new_msg_id(&self) -> String {
        "d1".into()
    }

    fn pending_leaves(&self, group_id: &str) -> Result<Vec<Json>, GroupError> {
        self.call(format!("pending_leaves:{group_id}"));
        Ok(self.case["pending_leaves"]
            .as_array()
            .unwrap()
            .iter()
            .map(|n| load(&json!({"leaf_index": n})))
            .collect())
    }

    /// None, and no call: the recorded cases know nothing of old keys.
    fn kept_leaf_keys(&self, _: &str) -> Result<usize, GroupError> {
        Ok(0)
    }

    fn pending_approval(&self, _: &str) -> Result<bool, GroupError> {
        self.call("approvals:pending".into());
        Ok(self.case["approvals"].as_bool().unwrap())
    }

    fn forks_heard(&self, group_id: &str, mailbox: &str, epoch: i64) -> Result<(), GroupError> {
        self.call(format!("heard:{group_id}:{mailbox}:{epoch}"));
        Ok(())
    }
}

impl MismatchHost for Host<'_> {
    fn drop_waiting(&self, group_id: &str) -> Result<(), GroupError> {
        self.call(format!("drop_waiting:{group_id}"));
        Ok(())
    }

    fn joined_again(&self, group_id: &str) -> bool {
        self.call(format!("joined_again:{group_id}"));
        false
    }

    fn set_policy(
        &self,
        group_id: &str,
        _over: &Json,
        policy: &[u8],
    ) -> Result<Option<PolicyCommit>, CoreRefusal> {
        self.call(format!(
            "set_policy:{group_id}:{}",
            String::from_utf8_lossy(policy)
        ));
        if self.case["set_policy"] == "raise" {
            return Err(CoreRefusal {
                kind: "not_permitted".into(),
                message: "scripted set_policy".into(),
            });
        }
        Ok(Some(PolicyCommit {
            epoch: self.case["epoch"].as_i64().unwrap() + 1,
            msg_id: "c1".into(),
            routing: load(&json!({"add": [], "remove": ["m2"]})),
            commit: b"commit".to_vec(),
        }))
    }

    fn begin_leave(&self, group_id: &str, since: i64) -> Result<(), GroupError> {
        self.call(format!("begin_leave:{group_id}:{since}"));
        Ok(())
    }
}

impl HandOverHost for Host<'_> {
    fn send_within<'a>(&'a self, env: &'a Json, msg_id: &'a str, secs: f64) -> BoxFuture<'a, bool> {
        let frame = Json::Object(vec![
            ("t".into(), Json::String("send".into())),
            ("env".into(), env.clone()),
        ]);
        self.call(format!("request:{msg_id}:{}", pyjson::dumps(&frame)));
        self.call(format!("sleep:{secs:?}"));
        let accepted = self.case["send"] == "ok";
        Box::pin(async move { accepted })
    }

    fn confirm_pending_commit(&self, group_id: &str, msg_id: &str) {
        self.call(format!("confirm:{group_id}:{msg_id}"));
        *self.confirmed.lock().unwrap() = true;
    }

    fn core_policy(&self, group_id: &str) -> Result<Json, GroupError> {
        PolicyHost::policy(self, group_id)
    }
}

impl LeaveTimeoutHost for Host<'_> {
    fn caught_up(&self) -> bool {
        self.case["caught_up"].as_bool().unwrap()
    }

    fn leave_timeout_secs(&self) -> i64 {
        self.case["timeout"].as_i64().unwrap()
    }

    /// It ran all the time.
    fn leave_ran(&self, _group_id: &str, since: &str) -> Result<i64, GroupError> {
        Ok(since
            .trim()
            .parse()
            .map_or(0, |at: i64| InviteHost::now(self) - at))
    }
}

fn strings(v: &[String]) -> String {
    pyjson::dumps(&Json::Array(v.iter().cloned().map(Json::String).collect()))
}

fn host_for<'a>(case: &'a Value) -> Host<'a> {
    let mut kv: Vec<(String, String)> = case["kv"]
        .as_object()
        .unwrap()
        .iter()
        .map(|(k, v)| (k.clone(), v.as_str().unwrap().to_owned()))
        .collect();
    if let Some(blocked) = case.get("leave_blocked").and_then(Value::as_str) {
        let gid = case["group_id"].as_str().unwrap();
        kv.push((format!("leave_blocked/{gid}"), blocked.into()));
        kv.push((format!("leaving_since/{gid}"), "7".into()));
    }
    Host {
        case,
        kv: Mutex::new(kv),
        calls: Mutex::default(),
        auto_reads: Mutex::new(0),
        confirmed: Mutex::new(false),
    }
}

fn block_on<T>(f: impl std::future::Future<Output = T>) -> T {
    tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap()
        .block_on(f)
}

#[test]
fn a_commit_and_a_removal_are_followed_as_the_python_does() {
    let path =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../testdata/runtime-group-followup.json");
    let v: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    let cases = v["cases"].as_array().unwrap();
    assert!(cases.len() >= 90);
    for (i, c) in cases.iter().enumerate() {
        let case = &c["case"];
        let host = host_for(case);
        let gid = case["group_id"].as_str().unwrap();
        let summary = load_text(&case["summary"]);
        if case["op"] == "after_commit" {
            let env = case.get("env").filter(|e| !e.is_null()).map(load);
            block_on(after_commit(
                &host,
                gid,
                &summary,
                env.as_ref(),
                case["own"].as_bool().unwrap(),
            ))
        } else {
            block_on(on_removed(
                &host,
                gid,
                &summary,
                case["legacy"].as_bool().unwrap(),
            ))
        }
        .unwrap();
        assert_eq!(
            json!(host.calls.lock().unwrap().clone()),
            c["calls"],
            "case {i}: {case}"
        );
    }
}

#[test]
fn member_state_follows_a_commit_as_the_python_does() {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../testdata/runtime-group-members.json");
    let v: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    let cases = v["cases"].as_array().unwrap();
    assert!(cases.len() >= 200);
    for (i, c) in cases.iter().enumerate() {
        let case = &c["case"];
        let host = host_for(case);
        let gid = case["group_id"].as_str().unwrap();
        let ended = match case["op"].as_str().unwrap() {
            "refresh" => refresh(&host, gid).map(|()| "null".to_owned()),
            "trust" => trust_state(&host, gid).map(|t| pyjson::dumps(&t)),
            _ => {
                follow_policy(&host, gid, &load_text(&case["summary"])).map(|()| "null".to_owned())
            }
        }
        .unwrap();
        assert_eq!(
            json!(host.calls.lock().unwrap().clone()),
            c["calls"],
            "case {i}: {case}"
        );
        assert_eq!(ended, c["ended"].as_str().unwrap(), "case {i}");
    }
}

#[test]
fn a_leave_proposal_and_the_commit_of_pending_leaves_are_followed_as_the_python_does() {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../testdata/runtime-group-leaves.json");
    let v: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    let cases = v["cases"].as_array().unwrap();
    assert!(cases.len() >= 120);
    let mut failed = 0;
    for (i, c) in cases.iter().enumerate() {
        let case = &c["case"];
        let host = host_for(case);
        let gid = case["group_id"].as_str().unwrap();
        let ended = if case["op"] == "check_leaves" {
            // Python's float(due).
            check_leaves(&host, gid).map(|due| due.map_or("null".to_owned(), |d| format!("{d}.0")))
        } else {
            block_on(on_leave_proposed(&host, gid, &load(&case["member"])))
                .map(|()| "null".to_owned())
        };
        assert_eq!(
            json!(host.calls.lock().unwrap().clone()),
            c["calls"],
            "case {i}: {case}"
        );
        let want = c["ended"].as_str().unwrap();
        match ended {
            Ok(ended) => assert_eq!(ended, want, "case {i}"),
            // What the Python raised fails here, after the same calls.
            // A member that can't be read fails as corrupt.
            Err(GroupError::Corrupt(_)) => {
                assert!(want.starts_with(r#"{"error": "#), "case {i}: {want}");
                failed += 1;
            }
            Err(e) => panic!("case {i}: {e:?}"),
        }
    }
    assert!(failed >= 4, "{failed}");
}

/// A summary without its epoch: the departed roles are recorded without
/// reading it, as the Python does, unless someone departed, when it is a
/// corrupt summary that fails alone (`int(summary["epoch"])`).
#[test]
fn a_summary_without_its_epoch_fails_only_where_the_departures_read_it() {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../testdata/runtime-group-members.json");
    let v: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    let (mut kept, mut corrupt) = (0, 0);
    for c in v["cases"].as_array().unwrap() {
        let case = &c["case"];
        if case["op"] != "follow" {
            continue;
        }
        let mut summary = load_text(&case["summary"]);
        let recorded = matches!(&summary, Json::Object(m) if m.iter().any(|(k, _)| k == "epoch"));
        assert!(recorded);
        if let Json::Object(m) = &mut summary {
            m.retain(|(k, _)| k != "epoch");
        }
        let host = host_for(case);
        match follow_policy(&host, case["group_id"].as_str().unwrap(), &summary) {
            Ok(()) => {
                assert_eq!(json!(host.calls.lock().unwrap().clone()), c["calls"]);
                kept += 1;
            }
            Err(GroupError::Corrupt(_)) => corrupt += 1,
            Err(e) => panic!("{e:?}"),
        }
    }
    assert!(kept > 5 && corrupt > 5, "{kept} {corrupt}");
}

#[test]
fn the_sas_mismatch_s_group_action_is_the_python_s() {
    let path =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../testdata/runtime-group-mismatch.json");
    let v: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    let cases = v["cases"].as_array().unwrap();
    assert!(cases.len() >= 100);
    let digest = HumanDigest::for_tests("human");
    let human = digest.admit("human").unwrap();
    let mut refused = 0;
    for (i, c) in cases.iter().enumerate() {
        let case = &c["case"];
        let host = host_for(case);
        let gid = case["group_id"].as_str().unwrap();
        let ended = match block_on(sas_mismatch(&human, &host, gid, case["run"].as_str())) {
            Ok(state) => format!("\"{state}\""),
            Err(GroupError::Refused(e)) => format!(r#"{{"error": "{}"}}"#, e.code),
            // What Python can't iterate is a corrupt policy: it fails alone.
            Err(GroupError::Corrupt(_)) => r#"{"failed": true}"#.to_owned(),
            Err(e) => panic!("case {i}: {e:?}"),
        };
        let calls = host.calls.lock().unwrap().clone();
        assert_eq!(json!(calls), c["calls"], "case {i}: {case}");
        assert_eq!(ended, c["ended"].as_str().unwrap(), "case {i}");
        // A group that isn't active is refused, and nothing else is done.
        if ended.contains("not_found") {
            assert_eq!(calls, [format!("group:{gid}")], "case {i}");
            refused += 1;
        }
    }
    assert!(refused > 10, "{refused}");
}

/// Contract vector `testdata/runtime-group-leave-timeout.json`: a leave no
/// commit completes ends as the Python's `_leave_timeout` ends it, over the
/// same recording stand-ins: not yet due, an owner's instance told once (and
/// once more at the timeout), one not caught up or no longer a member left
/// alone, and anyone else's group ended (`gone`, `left`); a
/// `leaving_since` Python's `int()` can't read raises, after the same calls.
#[test]
fn a_leave_no_commit_completes_times_out_as_the_python_does() {
    let path =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../testdata/runtime-group-leave-timeout.json");
    let v: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    let cases = v["cases"].as_array().unwrap();
    assert!(cases.len() >= 160);
    let (mut gone, mut told, mut raised) = (0, 0, 0);
    for (i, c) in cases.iter().enumerate() {
        let case = &c["case"];
        let host = host_for(case);
        let gid = case["group_id"].as_str().unwrap();
        let answer = match block_on(leave_timeout(&host, gid)) {
            // Python's float(due).
            Ok(due) => json!({"due": due.map(|d| d as f64)}),
            Err(GroupError::Corrupt(_)) => json!({"raises": "ValueError"}),
            Err(e) => panic!("case {i}: {e:?}"),
        };
        let mut calls = host.calls.lock().unwrap().clone();
        // Read here for whether the group is out of sync; the Python's caller did.
        calls.retain(|c| *c != format!("group:{gid}"));
        assert_eq!(json!(calls), c["calls"], "case {i}: {case}");
        assert_eq!(answer, c["answer"], "case {i}");
        gone += usize::from(calls.iter().any(|c| c.starts_with("update_group:")));
        told += usize::from(calls.iter().any(|c| c.contains(":leave_blocked:")));
        raised += usize::from(answer.get("raises").is_some());
    }
    assert!(
        gone >= 10 && told >= 10 && raised >= 10,
        "{gone} {told} {raised}"
    );
}

/// The first contract case where the owner's last instance hands over.
fn a_hand_over() -> Value {
    let path =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../testdata/runtime-group-mismatch.json");
    let v: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    let cases = v["cases"].as_array().unwrap();
    let hands_over = |c: &&Value| {
        let mut calls = c["calls"].as_array().unwrap().iter();
        calls.any(|call| call.as_str().unwrap().starts_with("set_policy:"))
    };
    cases.iter().find(hands_over).unwrap()["case"].clone()
}

/// A stored policy whose admins aren't a list (store damage) fails the
/// mismatch as a corrupt row before anything is written: no half-ended
/// group.
#[test]
fn a_mismatch_over_admins_that_dont_read_changes_nothing() {
    let digest = HumanDigest::for_tests("t");
    let human = digest.admit("t").unwrap();
    let mut case = a_hand_over();
    case["stored_policy"]["admins"] = json!(7);
    let host = host_for(&case);
    let gid = case["group_id"].as_str().unwrap();
    let ended = block_on(sas_mismatch(&human, &host, gid, None));
    assert!(matches!(ended, Err(GroupError::Corrupt(_))), "{ended:?}");
    let calls = host.calls.lock().unwrap().clone();
    let reads = ["group:", "epoch:", "leaves:"];
    assert!(
        calls.iter().all(|c| reads.iter().any(|r| c.starts_with(r))),
        "{calls:?}"
    );
}

/// An admin that the commit of epoch 3 brought back, and whose removal this
/// node hasn't recorded, is cleaned up as a departed one. An admin that was in
/// the group before, or that the commit itself made one, keeps the role.
#[test]
fn an_admin_a_commit_brought_back_is_cleaned_up() {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../testdata/runtime-group-members.json");
    let v: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    let mut base = v["cases"]
        .as_array()
        .unwrap()
        .iter()
        .rev()
        .map(|c| &c["case"])
        .find(|c| c["op"] == "follow" && c["cleanup"] == true && c["out_of_sync"] == false)
        .unwrap()
        .clone();
    let group = base["group_id"].as_str().unwrap().to_owned();
    let dave = json!({"identity": "ac:v0:dave", "instance_id_hex": "02", "mailbox_id": "m2",
        "leaf_index": 1});
    base["policy"] = json!(json!({"owner": ME, "admins": ["ac:v0:dave"]}).to_string());
    base["leaves"] = json!([{"identity": ME, "instance_id_hex": "00", "mailbox_id": MAILBOX,
        "leaf_index": 0}, dave]);
    base["kv"] = json!({});
    base["outbox"] = json!([]);
    let instance = |mailbox: &str, joined: i64| json!({"instance_id": "02", "mailbox_id": mailbox, "joined_epoch": joined});
    let gone = json!({"identity": "ac:v0:dave", "instance_id_hex": "09", "mailbox_id": "m9",
        "leaf_index": 1});
    let before = json!({"owner": ME, "admins": []}).to_string();
    let new = instance("m2", 3);
    for (what, instances, more, recorded) in [
        ("new", json!([new]), json!({}), Some(2)),
        // The store never saw it leave.
        (
            "the same instance",
            json!([instance("m2", 1)]),
            json!({}),
            Some(0),
        ),
        (
            "one more since",
            json!([new, instance("m3", 4)]),
            json!({}),
            Some(2),
        ),
        (
            "another before",
            json!([new, instance("m3", 2)]),
            json!({}),
            None,
        ),
        ("replaced", json!([new]), json!({"removed": [gone]}), None),
        (
            "granted",
            json!([new]),
            json!({"previous_policy": before}),
            None,
        ),
    ] {
        let mut case = base.clone();
        case["stored"] =
            json!([{"identity": "ac:v0:dave", "verified": false, "instances": instances}]);
        let mut summary = json!({"epoch": 3, "added": [dave], "removed": []});
        for (key, value) in more.as_object().unwrap() {
            summary[key] = value.clone();
        }
        let host = host_for(&case);
        follow_policy(&host, &group, &load(&summary)).unwrap();
        let calls = host.calls.lock().unwrap().clone();
        let queued = calls.iter().any(|c| c.contains("drop_roles"));
        let kept = host.kv(&format!("departed_roles/{group}")).unwrap();
        let expected = recorded.map(|since| format!("{{\"ac:v0:dave\": {since}}}"));
        assert_eq!(
            (kept, queued),
            (expected.clone(), expected.is_some()),
            "{what}"
        );
    }
}

/// Another member commits a pending leave first; this instance's turn is the
/// second. The leaver was seen leaving long ago. Removed and back before any
/// other look at the leaves, its next leave waits a whole turn. Without its
/// removal, a leave proposed again in a later epoch keeps its time, and is
/// committed now. Another member's time stays either way.
#[test]
fn a_leaver_that_was_removed_and_came_back_waits_its_turns_again() {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../testdata/runtime-group-leaves.json");
    let v: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    let mut case = v["cases"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| &c["case"])
        .find(|c| c["op"] == "check_leaves" && c["out_of_sync"] == false)
        .unwrap()
        .clone();
    let group = case["group_id"].as_str().unwrap().to_owned();
    let key = format!("leave_seen/{group}");
    let leaf = |who: &str, mailbox: &str, index: i64| json!({"identity": who, "instance_id_hex": "00", "mailbox_id": mailbox, "leaf_index": index});
    let dave = leaf("ac:v0:dave", "m2", 2);
    let carol = leaf("ac:v0:carol", "m3", 3);
    case["epoch"] = json!(5);
    case["now"] = json!(START);
    case["leaves"] = json!([
        leaf("ac:v0:bob", "m0", 0),
        leaf(ME, MAILBOX, 1),
        dave,
        carol
    ]);
    case["pending_leaves"] = json!([2]);
    case["outbox"] = json!([]);
    let (long_ago, carols) = (START - 600, START - 5);
    let record = |epoch: i64, first: &str| format!(r#"{{"epoch": {epoch}, "first": {{{first}}}}}"#);
    let before = record(3, &format!(r#""m2": {long_ago}, "m3": {carols}"#));
    case["kv"] = json!({ key.as_str(): before });

    for (what, removed, first, commits) in [
        ("removed", json!([dave]), START, false),
        ("still in the group", json!([]), long_ago, true),
    ] {
        let host = host_for(&case);
        let summary = load(&json!({"epoch": 4, "added": [], "removed": removed}));
        forget_leaves(&host, &group, &summary).unwrap();
        // Back in the group, and leaving, when the leaves are looked at.
        let due = check_leaves(&host, &group).unwrap();
        assert_eq!(due, Some(START + 60), "{what}");
        let queued = host
            .calls
            .lock()
            .unwrap()
            .iter()
            .any(|c| c.starts_with("enqueue:commit:"));
        assert_eq!(queued, commits, "{what}");
        let kept = host.kv(&key).unwrap().unwrap();
        let kept: Value = serde_json::from_str(&kept).unwrap();
        assert_eq!(kept["first"], json!({"m2": first, "m3": carols}), "{what}");
    }
    // Nobody's left: the record is empty. One that can't be read stays.
    let host = host_for(&case);
    let both = load(&json!({"epoch": 4, "removed": [dave, carol]}));
    forget_leaves(&host, &group, &both).unwrap();
    assert_eq!(host.kv(&key).unwrap().as_deref(), Some(""));
    for damaged in ["", "{", "[]", r#"{"first": 7}"#] {
        case["kv"] = json!({ key.as_str(): damaged });
        let host = host_for(&case);
        forget_leaves(&host, &group, &both).unwrap();
        assert_eq!(host.kv(&key).unwrap().as_deref(), Some(damaged));
    }
}
