//! A member's removal through the local API decides as the Python runtime's
//! (`runtime-group-remove-routes.json`): the route's request and member
//! checks, the removal's own (the group active, 1 to 50 instance ids as
//! Python's pattern takes them, the member and its instances known, never
//! this instance), and the commit queued.

use std::cell::RefCell;
use std::path::Path;

use agentconnect_runtime::group_routes::remove_request;
use agentconnect_runtime::groups::{self, CoreRefusal, GroupError, PolicyHost};
use agentconnect_runtime::pyjson::Json;
use agentconnect_runtime::store::{GroupRow, MemberRow};
use serde_json::{Value, json};

struct Host<'c> {
    case: &'c Value,
    queued: RefCell<Vec<Value>>,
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
        self.case["me"].as_str().unwrap()
    }

    fn group(&self, group_id: &str) -> Result<Option<GroupRow>, GroupError> {
        if group_id != "g-1" || self.case["active"] != true {
            return Ok(None);
        }
        Ok(Some(GroupRow {
            group_id: group_id.into(),
            name: "n".into(),
            purpose: String::new(),
            policy: json!({}),
            adapter: String::new(),
            status: "active".into(),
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

    fn policy(&self, _: &str) -> Result<Json, GroupError> {
        unreachable!("a removal reads no policy")
    }

    fn identities(&self, _: &str) -> Result<Vec<String>, GroupError> {
        unreachable!("a removal reads the store's members")
    }

    // Not in the recorded calls: nobody in the cases is in a browser.
    fn only_in_browsers(&self, _: &str, _: &str) -> Result<bool, GroupError> {
        Ok(false)
    }

    fn check_policy_change(&self, _: &str, _: &[u8]) -> Result<(), CoreRefusal> {
        unreachable!("a removal changes no policy")
    }

    fn kv(&self, _: &str) -> Result<Option<String>, GroupError> {
        unreachable!("a removal reads no flag")
    }

    fn members(&self, group_id: &str) -> Result<Vec<MemberRow>, GroupError> {
        if group_id != "g-1" {
            return Ok(Vec::new());
        }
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
        self.queued.borrow_mut().push(json!({
            "kind": "commit", "group_id": group_id, "payload": Value::from(payload),
        }));
        Ok(())
    }
}

/// Whether the case's ids include one Python's pattern takes only through
/// its trailing newline, and Python's answer came from a check after the
/// format's (so the Rust runtime's format check answers instead).
fn newline_past_the_format(case: &Value) -> bool {
    let earlier = [
        "no such member",
        "no such other member",
        "no such active group",
        "instances must be a list of instance ids",
    ];
    let ids = case["body"]["instances"]
        .as_array()
        .cloned()
        .unwrap_or_default();
    let hexes =
        |s: &str| s.len() == 16 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'));
    let python_valid = |v: &Value| {
        v.as_str()
            .is_some_and(|s| hexes(s.strip_suffix('\n').unwrap_or(s)))
    };
    !ids.is_empty()
        && ids.len() <= 50
        && ids.iter().all(python_valid)
        && ids
            .iter()
            .any(|v| v.as_str().is_some_and(|s| s.ends_with('\n')))
        && !case["refused"]["message"]
            .as_str()
            .is_some_and(|m| earlier.contains(&m))
}

#[test]
fn a_removal_decides_as_the_pythons() {
    let path =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../testdata/runtime-group-remove-routes.json");
    let vectors: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    let (mut queued, mut refused, mut newline) = (0, 0, 0);
    for (n, case) in vectors["cases"].as_array().unwrap().iter().enumerate() {
        let host = Host {
            case,
            queued: RefCell::new(Vec::new()),
        };
        let identity = case["identity"].as_str().unwrap();
        let answer = remove_request(&Json::from(&case["body"]))
            .map_err(GroupError::Refused)
            .and_then(|instances| {
                groups::remove(
                    &host,
                    "g-1",
                    identity,
                    instances.as_deref(),
                    host.me(),
                    case["instance"].as_str().unwrap(),
                )
            });
        let got = match answer {
            Ok(()) => {
                queued += 1;
                json!({"answer": {"status": "removing"}, "queued": *host.queued.borrow()})
            }
            Err(GroupError::Refused(e)) => {
                refused += 1;
                json!({"refused": {"status": e.status, "code": e.code, "message": e.message}})
            }
            Err(other) => panic!("case {n}: {other:?}"),
        };
        let mut want = json!({
            "answer": case.get("answer"),
            "queued": case.get("queued"),
            "refused": case.get("refused"),
        });
        if newline_past_the_format(case) {
            // A deliberate difference: Python's `$` lets an id with a
            // trailing newline past the format check, which then fails it
            // later; the Rust runtime refuses it as malformed.
            want = json!({"answer": null, "queued": null, "refused": {
                "status": 400, "code": "bad_request",
                "message": "instances must list 1 to 50 instance ids (16 hex characters)"}});
            newline += 1;
        }
        let got = json!({
            "answer": got.get("answer"),
            "queued": got.get("queued"),
            "refused": got.get("refused"),
        });
        assert_eq!(got, want, "case {n}: {case}");
    }
    assert!(
        queued > 0 && refused > 0,
        "{queued} queued, {refused} refused"
    );
    assert!(
        newline > 0,
        "an id with a trailing newline is refused in some"
    );
}
