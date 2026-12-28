//! The core's event for a processed group message in the shape the
//! runtime's effects read it: the dict core-py's `event()`
//! hands the Python engine, plus `replayed` (whether the journal gave it
//! back rather than the core processing it now).
//!
//! The bytes core-py passes as Python `bytes` are given here as JSON: a
//! policy as its JSON text (as `json.loads` reads it), a signature key and
//! an application message's `plaintext` as base64url ([`plaintext`] reads
//! it back).

use agentconnect_core::encoding::b64;
use agentconnect_core::group::{CommitSummary, Event, MemberInfo};
use serde_json::{Map, Value, json};

fn member(m: &MemberInfo) -> Value {
    json!({
        "leaf_index": m.leaf_index,
        "identity": m.identity,
        "instance_id": m.instance_id,
        "instance_id_hex": m.instance_id_hex(),
        "mailbox_id": m.mailbox_id,
        "signature_key": b64(&m.signature_key),
    })
}

fn members(ms: &[MemberInfo]) -> Value {
    Value::Array(ms.iter().map(member).collect())
}

fn policy(p: Option<&agentconnect_core::GroupPolicy>) -> Value {
    p.and_then(|p| p.to_json().ok())
        .and_then(|j| String::from_utf8(j).ok())
        .map_or(Value::Null, Value::String)
}

fn summary(kind: &str, s: &CommitSummary) -> Map<String, Value> {
    let routing = s.routing();
    let mut d = Map::new();
    d.insert("type".into(), kind.into());
    d.insert("epoch".into(), s.epoch.into());
    d.insert("committer".into(), member(&s.committer));
    d.insert("added".into(), members(&s.added));
    d.insert("removed".into(), members(&s.removed));
    d.insert("left".into(), members(&s.left));
    d.insert("policy_changed".into(), s.policy_changed.into());
    d.insert("previous_policy".into(), policy(s.previous_policy.as_ref()));
    d.insert("policy".into(), policy(s.policy.as_ref()));
    if !s.voters.is_empty() {
        d.insert("voters".into(), s.voters.clone().into());
    }
    if s.leaf_kept {
        d.insert("leaf_kept".into(), true.into());
    }
    d.insert(
        "discarded_own_pending".into(),
        s.discarded_own_pending.into(),
    );
    d.insert(
        "routing".into(),
        json!({"add": routing.add, "remove": routing.remove}),
    );
    d
}

/// In a `removed` event: the commit answers this instance's own request to come
/// back (ADR-014).
pub(super) const RETURNS: &str = "returns";

/// `event`, as core-py's `event()` gives it, with `replayed`.
#[must_use]
pub fn event_value(event: &Event, replayed: bool) -> Value {
    let mut d = match event {
        Event::Application(m) => {
            let mut d = Map::new();
            d.insert("type".into(), "application".into());
            d.insert("sender".into(), member(&m.sender));
            d.insert("epoch".into(), m.epoch.into());
            d.insert("plaintext".into(), b64(&m.plaintext).into());
            d
        }
        Event::Commit(s) => summary("commit", s),
        Event::OwnCommitConfirmed(s) => summary("own_commit_confirmed", s),
        Event::Removed(s) => {
            let mut d = summary("removed", s);
            if s.resynced.as_ref().is_some_and(|r| r.own_request) {
                // Out until the Welcome comes that goes with the commit.
                d.insert(RETURNS.into(), true.into());
            }
            d
        }
        Event::LeaveProposed(m) => {
            let mut d = Map::new();
            d.insert("type".into(), "leave_proposed".into());
            d.insert("member".into(), member(m));
            d
        }
        _ => {
            let mut d = Map::new();
            d.insert("type".into(), "own_echo".into());
            d
        }
    };
    d.insert("replayed".into(), replayed.into());
    Value::Object(d)
}

/// An application event's plaintext ([`event_value`] encodes it); empty
/// for any other event.
#[must_use]
pub fn plaintext(event: &Value) -> Vec<u8> {
    event
        .get("plaintext")
        .and_then(Value::as_str)
        .and_then(|p| agentconnect_core::encoding::b64_decode(p, "plaintext").ok())
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use agentconnect_core::GroupPolicy;
    use agentconnect_core::rng::Rng;

    use super::*;

    fn member(i: u32) -> MemberInfo {
        MemberInfo {
            leaf_index: i,
            identity: format!("ac:v0:m{i}"),
            instance_id: u64::from(i),
            mailbox_id: format!("mb-{i}"),
            signature_key: Rng::for_test(&format!("event-member-{i}"))
                .array::<32>()
                .unwrap()
                .to_vec(),
        }
    }

    fn summary_of(policy: Option<GroupPolicy>) -> CommitSummary {
        CommitSummary {
            epoch: 4,
            committer: member(0),
            added: vec![member(1)],
            removed: vec![member(2)],
            left: Vec::new(),
            policy_changed: policy.is_some(),
            previous_policy: None,
            policy,
            voters: Vec::new(),
            resynced: None,
            leaf_kept: false,
            discarded_own_pending: false,
        }
    }

    /// A commit's, a confirmed own commit's and a removal's summary, a leave
    /// proposal and an own echo, each in core-py's shape: members as dicts
    /// (the signature key base64url), a policy as its JSON text, the routing
    /// as the mailboxes added and removed.
    #[test]
    fn each_event_has_core_pys_shape() {
        let policy = GroupPolicy::default_for("ac:v0:m0");
        let text = String::from_utf8(policy.to_json().unwrap()).unwrap();
        for (event, kind) in [
            (Event::Commit(summary_of(Some(policy.clone()))), "commit"),
            (
                Event::OwnCommitConfirmed(summary_of(Some(policy.clone()))),
                "own_commit_confirmed",
            ),
            (Event::Removed(summary_of(None)), "removed"),
        ] {
            let v = event_value(&event, true);
            assert_eq!(v["type"], kind);
            assert_eq!(v["epoch"], 4);
            assert_eq!(v["replayed"], true);
            assert_eq!(v["committer"]["mailbox_id"], "mb-0");
            assert_eq!(
                v["committer"]["instance_id_hex"],
                member(0).instance_id_hex()
            );
            assert_eq!(
                v["committer"]["signature_key"],
                b64(&member(0).signature_key)
            );
            assert_eq!(v["added"][0]["identity"], "ac:v0:m1");
            assert_eq!(v["routing"], json!({"add": ["mb-1"], "remove": ["mb-2"]}));
            assert_eq!(v["previous_policy"], Value::Null);
            let want = if kind == "removed" {
                Value::Null
            } else {
                Value::String(text.clone())
            };
            assert_eq!(v["policy"], want);
        }
        let left = event_value(&Event::LeaveProposed(member(3)), false);
        assert_eq!(left["type"], "leave_proposed");
        assert_eq!(left["member"]["identity"], "ac:v0:m3");
        assert_eq!(left["replayed"], false);
        assert_eq!(
            event_value(&Event::OwnEcho, false),
            json!({"type": "own_echo", "replayed": false})
        );
        assert!(
            plaintext(&left).is_empty(),
            "no plaintext but an application's"
        );
    }
}
