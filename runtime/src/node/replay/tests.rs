use agentconnect_core::{ApplicationMessage, Event, MemberInfo};
use serde_json::json;

use super::*;
use crate::inbound::FrameFailing;
use crate::node::test_support::node;

fn application(group_id: &[u8]) -> JournalEntry {
    JournalEntry {
        group_id: group_id.to_vec(),
        key: "PeerMailbox-0000000000/m-1".into(),
        welcome: false,
        context: b"{}".to_vec(),
        event: Some(Event::Application(ApplicationMessage {
            sender: MemberInfo {
                leaf_index: 1,
                identity: "ac:v0:peer".into(),
                instance_id: 0x0101_0101_0101_0101,
                mailbox_id: "PeerMailbox-0000000000".into(),
                signature_key: Vec::new(),
            },
            epoch: 3,
            plaintext: br#"{"kind": "a2a.message"}"#.to_vec(),
        })),
    }
}

/// The event the core journalled reads as core-py's `event()` gives the
/// Python runtime its `entry["event"]`: flat, the sender at the top, with
/// no `replayed` of its own. Regression: the node read it in serde's
/// tagged form (`{"type", "data"}`), so a failed journalled message was
/// reported under its mailbox and an unknown kind, never its sender's
/// identity and inner kind.
#[test]
fn a_journalled_event_reads_as_core_py_gives_it() {
    let (_dir, node, group) = node();
    let gid = agentconnect_core::encoding::b64_decode(&group, "group_id").unwrap();
    let entry = application(&gid);
    let event = FrameFailing::event(&node, &entry);
    assert_eq!(event["type"], "application");
    assert_eq!(event["sender"]["identity"], "ac:v0:peer");
    assert_eq!(event["epoch"], 3);
    assert_eq!(event.get("replayed"), None);
    assert_eq!(event.get("data"), None);
    let labels = crate::failed::labels(
        &json!({"sender": "PeerMailbox-0000000000", "kind": "application"}),
        Some(&event),
    );
    assert_eq!(labels.identity, "ac:v0:peer");
    assert_eq!(labels.kind, "a2a.message");
    // A Welcome's entry has none.
    let welcome = JournalEntry {
        welcome: true,
        event: None,
        ..entry
    };
    assert_eq!(entry_event(&welcome), None);
}

/// A Welcome's entry, an invite's or a knock's, waits for the ports that
/// finish a join: it answers `not_ported`, is never failed, and stays in
/// the journal, the core having joined the group.
#[tokio::test]
async fn a_welcomes_entry_waits_for_its_port() {
    let (_dir, node, group) = node();
    let gid = agentconnect_core::encoding::b64_decode(&group, "group_id").unwrap();
    let entry = JournalEntry {
        welcome: true,
        event: None,
        ..application(&gid)
    };
    let env = serde_json::Map::new();
    for (step, port) in [
        (
            Step::Welcome {
                env: env.clone(),
                invite_id: "inv".into(),
                sender: "s".into(),
            },
            "2c joins",
        ),
        (
            Step::KnockWelcome {
                env: env.clone(),
                knock_id: "k".into(),
                sender: "s".into(),
            },
            "knock welcomes",
        ),
    ] {
        let waits = Journal::finish(&node, &entry, step).await.unwrap_err();
        assert_eq!(waits.kind, Kind::NotServed, "{port}");
        assert_eq!(waits.reason, format!("not_ported:{port}"));
    }
}
