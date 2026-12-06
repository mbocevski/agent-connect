//! Contract vector `testdata/runtime-group-members.json`: refreshing a
//! group's members from the core, its trust state, and following its
//! policy after a commit (closing invites it may no longer make, keeping
//! the departed-role record and queueing their cleanup) ask the same of the
//! runtime, in the same order, and answer the same, as the Python
//! runtime's own `GroupService` methods do over the same scripted core,
//! store and services. The Python side is `daemon/tests/test_group_vectors.py`.

use std::path::Path;
use std::sync::Mutex;

use agentconnect_runtime::groups::{
    CoreRefusal, GroupError, InviteHost, MemberHost, PolicyHost, Revoked, follow_policy, refresh,
    trust_state,
};
use agentconnect_runtime::pyjson::{self, Json};
use agentconnect_runtime::store::invites::InviteRow;
use agentconnect_runtime::store::outbox::OutboxRow;
use agentconnect_runtime::store::{GroupRow, MemberRow};
use serde_json::{Value, json};

const ME: &str = "ac:v0:eFmS97jDD1DLH9VG0_TfU7_quqpcBnrUCQJKbD1bCbY";
const MAILBOX: &str = "m1";

fn load(v: &Value) -> Json {
    pyjson::loads(v.to_string().as_bytes(), 64).unwrap()
}

fn load_text(v: &Value) -> Json {
    pyjson::loads(v.as_str().unwrap().as_bytes(), 64).unwrap()
}

struct Host<'a> {
    case: &'a Value,
    kv: Mutex<Vec<(String, String)>>,
    calls: Mutex<Vec<String>>,
}

impl Host<'_> {
    fn call(&self, text: String) {
        self.calls.lock().unwrap().push(text);
    }
}

impl PolicyHost for Host<'_> {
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
            policy: json!({}),
            adapter: String::new(),
            status: "active".into(),
            out_of_sync: self.case["out_of_sync"].as_bool().unwrap(),
            out_of_sync_reason: None,
            epoch,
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
        Ok(load_text(&self.case["policy"]))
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
                verified: m["verified"].as_bool().unwrap(),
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
        0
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

    fn revoke_invite<'a>(&'a self, _: &'a str) -> Revoked<'a> {
        unreachable!("not asked here")
    }

    fn wake(&self) {
        self.call("defer:wake".into());
    }
}

impl MemberHost for Host<'_> {
    fn mailbox(&self) -> &str {
        MAILBOX
    }

    fn epoch(&self, group_id: &str) -> Result<i64, GroupError> {
        self.call(format!("epoch:{group_id}"));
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
    ) -> Result<Vec<Value>, GroupError> {
        self.call(format!("connection_ended:{group_id}:{identity}:{why}"));
        Ok(vec![
            json!({"type": "connection_ended", "identity": identity}),
        ])
    }

    fn void_introductions(&self, group_id: &str, identity: &str) -> Result<(), GroupError> {
        self.call(format!("void_from:{group_id}:{identity}"));
        Ok(())
    }

    fn notify_soon(&self, events: Vec<Value>) {
        // As the Python writes them: `type` first.
        let shown: Vec<String> = events
            .iter()
            .map(|e| {
                format!(
                    r#"{{"type": "connection_ended", "identity": "{}"}}"#,
                    e["identity"].as_str().unwrap()
                )
            })
            .collect();
        self.call(format!("notify_soon:[{}]", shown.join(", ")));
    }

    fn auto_connections(&self, group_id: &str) -> Result<Vec<(String, Json)>, GroupError> {
        self.call(format!("auto_connections:{group_id}"));
        Ok(self.case["auto"]
            .as_object()
            .unwrap()
            .iter()
            .map(|(k, v)| (k.clone(), load(v)))
            .collect())
    }

    fn outbox(&self) -> Result<Vec<OutboxRow>, GroupError> {
        self.call("outbox".into());
        Ok(self.case["outbox"]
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
            .collect())
    }

    fn cleanup_departed_roles(&self) -> bool {
        self.case["cleanup"].as_bool().unwrap()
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
        let kv = case["kv"]
            .as_object()
            .unwrap()
            .iter()
            .map(|(k, v)| (k.clone(), v.as_str().unwrap().to_owned()))
            .collect();
        let host = Host {
            case,
            kv: Mutex::new(kv),
            calls: Mutex::default(),
        };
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
