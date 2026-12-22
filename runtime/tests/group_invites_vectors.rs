//! Contract vector `testdata/runtime-group-invites.json`: closing and
//! revoking a group's invites asks the same of the runtime, in the same
//! order, and answers the same, as the Python runtime's own
//! `GroupService.close_invites` and `revoke_closed_invites` do over the
//! same scripted store, relay answers and backoff. The Python side is
//! `daemon/tests/test_group_vectors.py`.

use std::path::Path;
use std::sync::Mutex;

use agentconnect_runtime::groups::{
    Delay, GroupError, InviteHost, InviteRevokeHost, RevokeFailure, Revoked, close_invites,
    revoke_closed_invites,
};
use agentconnect_runtime::store::GroupRow;
use agentconnect_runtime::store::invites::InviteRow;
use serde_json::{Value, json};

const START: i64 = 1_735_689_600;

struct Host<'a> {
    case: &'a Value,
    rows: Mutex<Vec<InviteRow>>,
    answers: Mutex<Vec<Value>>,
    calls: &'a Mutex<Vec<String>>,
}

impl Host<'_> {
    fn call(&self, text: String) {
        self.calls.lock().unwrap().push(text);
    }
}

struct Backoff<'a> {
    delays: Vec<f64>,
    calls: &'a Mutex<Vec<String>>,
}

impl Delay for Backoff<'_> {
    fn next(&mut self) -> f64 {
        let d = self.delays.remove(0);
        // Python's str() of a float.
        self.calls
            .lock()
            .unwrap()
            .push(format!("backoff_next:{d:?}"));
        d
    }

    fn reset(&mut self) {
        self.calls.lock().unwrap().push("backoff_reset".into());
    }
}

impl InviteHost for Host<'_> {
    fn now(&self) -> i64 {
        START
    }

    fn invites(&self, status: &str) -> Result<Vec<InviteRow>, GroupError> {
        self.call(format!("invites:{status}"));
        Ok(self
            .rows
            .lock()
            .unwrap()
            .iter()
            .filter(|r| r.status == status)
            .cloned()
            .collect())
    }

    fn set_invite_status(&self, invite_id: &str, status: &str) -> Result<(), GroupError> {
        self.call(format!("set_invite_status:{invite_id}:{status}"));
        for r in self.rows.lock().unwrap().iter_mut() {
            if r.invite_id == invite_id {
                r.status = status.into();
            }
        }
        Ok(())
    }

    fn group(&self, group_id: &str) -> Result<Option<GroupRow>, GroupError> {
        self.call(format!("group:{group_id}"));
        let Some(status) = self.case["groups"][group_id].as_str() else {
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

    fn wake(&self) {
        self.call("defer:wake".into());
    }
}

impl InviteRevokeHost for Host<'_> {
    fn forget_secret(&self, name: &str) -> Result<(), GroupError> {
        self.call(format!("forget_secret:{name}"));
        Ok(())
    }

    fn forget_invite_requests(&self, invite_id: &str) -> Result<(), GroupError> {
        self.call(format!("forget_invite_requests:{invite_id}"));
        Ok(())
    }

    fn forget_ended_invite(&self, invite_id: &str) -> Result<(), GroupError> {
        self.call(format!("forget_ended_invite:{invite_id}"));
        Ok(())
    }

    fn connected(&self) -> bool {
        self.case["connected"].as_bool().unwrap()
    }

    fn registering(&self, invite_id: &str) -> bool {
        self.case["registering"]
            .as_array()
            .is_some_and(|ids| ids.iter().any(|i| i == invite_id))
    }

    fn revoke_invite<'a>(&'a self, invite_id: &'a str) -> Revoked<'a> {
        Box::pin(async move {
            let answer = {
                let mut answers = self.answers.lock().unwrap();
                if answers.is_empty() {
                    Value::Null
                } else {
                    answers.remove(0)
                }
            };
            let shown = answer.as_str().unwrap_or("None");
            self.call(format!("revoke_invite:{invite_id}:{shown}"));
            match answer.as_str() {
                None => Ok(()),
                Some("oserror") => Err(RevokeFailure::Other("connection reset".into())),
                Some(code) => Err(RevokeFailure::Relay(code.into())),
            }
        })
    }
}

fn row(v: &Value) -> InviteRow {
    InviteRow {
        invite_id: v["invite_id"].as_str().unwrap().into(),
        group_id: v["group_id"].as_str().unwrap().into(),
        expires_at: v["expires_at"].as_i64().unwrap(),
        max_uses: v["max_uses"].as_i64().unwrap(),
        status: v["status"].as_str().unwrap().into(),
        replica: v["replica"].as_bool().unwrap(),
        instance: None,
        pinned_only: false,
        no_fallback: false,
        or_introduced: false,
    }
}

fn block_on<T>(f: impl std::future::Future<Output = T>) -> T {
    tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap()
        .block_on(f)
}

#[test]
fn invites_are_closed_and_revoked_as_the_python_does() {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../testdata/runtime-group-invites.json");
    let v: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    let cases = v["cases"].as_array().unwrap();
    assert!(cases.len() >= 300);
    for (i, c) in cases.iter().enumerate() {
        let case = &c["case"];
        let calls = Mutex::default();
        let host = Host {
            case,
            rows: Mutex::new(
                case["invites"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(row)
                    .collect(),
            ),
            answers: Mutex::new(case["answers"].as_array().unwrap().clone()),
            calls: &calls,
        };
        let mut backoff = Backoff {
            delays: vec![1.5, 3.25, 7.0],
            calls: &calls,
        };
        let ended = if case["op"] == "close" {
            close_invites(
                &host,
                case["group_id"].as_str().unwrap(),
                case["keep_replica"].as_bool().unwrap(),
            )
            .map(|()| Value::Null)
        } else {
            let mut due = Ok(None);
            for _ in 0..case["passes"].as_i64().unwrap_or(1) {
                due = block_on(revoke_closed_invites(&host, &mut backoff));
            }
            due.map(|due| json!(due))
        };
        let ended = match ended {
            Ok(v) => json!({"ok": v}),
            Err(GroupError::Failed(why) | GroupError::Corrupt(why)) => json!({"failed": why}),
            Err(GroupError::Locked) => json!({"failed": "keystore"}),
            Err(e) => panic!("case {i}: {e:?}"),
        };
        assert_eq!(
            json!(calls.lock().unwrap().clone()),
            c["calls"],
            "case {i}: {case}"
        );
        assert_eq!(ended, c["ended"], "case {i}: {case}");
    }
}
