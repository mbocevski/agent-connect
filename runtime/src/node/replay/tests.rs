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

/// A knock's Welcome entry waits for the knocker, which this node didn't
/// start (`unstarted`): it is never failed, and stays in the journal, the
/// core having joined the group. An invite's is finished, whether or not
/// the store holds its group (a rejoin forgets the old membership).
#[tokio::test]
async fn a_knocks_welcome_entry_waits_for_the_knocker() {
    let (_dir, node, group) = node();
    let gid = agentconnect_core::encoding::b64_decode(&group, "group_id").unwrap();
    let entry = JournalEntry {
        welcome: true,
        event: None,
        ..application(&gid)
    };
    let env = serde_json::Map::new();
    let step = Step::KnockWelcome {
        env: env.clone(),
        knock_id: "k".into(),
        sender: "s".into(),
    };
    let waits = node.finish_entry(&entry, step).await.unwrap_err();
    assert_eq!(waits.kind, Kind::NotServed);
    assert_eq!(waits.reason, "unstarted:knocker");
    let step = Step::Welcome {
        env,
        invite_id: "inv".into(),
        sender: "s".into(),
    };
    node.finish_entry(&entry, step).await.unwrap();
}

/// A copy of this instance's own commit changed nothing, so nothing is lost if
/// its entry's context can't be read, and the human hears of nothing.
#[tokio::test]
async fn an_own_echo_without_its_context_is_dropped_untold() {
    let (_dir, node, group) = node();
    let gid = agentconnect_core::encoding::b64_decode(&group, "group_id").unwrap();
    let events = || {
        let told = node.tx(|tx| tx.query("SELECT type FROM events", &[]));
        told.unwrap().len()
    };
    let before = events();
    let echo = JournalEntry {
        event: Some(Event::OwnEcho),
        ..application(&gid)
    };
    node.finish_entry(&echo, Step::Drop).await.unwrap();
    assert_eq!(events(), before);
    let lost = application(&gid);
    node.finish_entry(&lost, Step::Drop).await.unwrap();
    assert_eq!(events(), before + 1);
}

/// A replayed join as the knocker is given it: the envelope, the knock,
/// the group and the sender.
type Join = (Value, String, Vec<u8>, String);

/// A knocker that records the replayed joins it is given.
#[derive(Default)]
struct Replayed(std::sync::Mutex<Vec<Join>>);

impl crate::node::knocker::KnockerPort for Replayed {
    fn send_frame<'a>(
        &'a self,
        _: &'a crate::pyjson::Json,
    ) -> crate::send::BoxFuture<'a, Result<crate::send::Ran, crate::send::Stop>> {
        unreachable!()
    }
    fn on_welcome(&self, _: &Value, _: &[u8]) -> Result<Option<String>, Failure> {
        unreachable!()
    }
    fn replay_welcome(
        &self,
        env: &Value,
        knock_id: &str,
        gid: &[u8],
        sender: &str,
    ) -> Result<String, Failure> {
        self.0.lock().unwrap().push((
            env.clone(),
            knock_id.to_owned(),
            gid.to_vec(),
            sender.to_owned(),
        ));
        Ok(agentconnect_core::encoding::b64(gid))
    }
    fn waiting(&self) -> Result<bool, crate::platform::StorageError> {
        unreachable!()
    }
    fn search<'a>(
        &'a self,
        _: &'a crate::knocks::routes::Search,
    ) -> crate::send::BoxFuture<'a, Result<Value, crate::knocks::LookupError>> {
        unreachable!()
    }
    fn inspect<'a>(
        &'a self,
        _: &'a crate::knocks::routes::Inspect,
    ) -> crate::send::BoxFuture<'a, Result<Value, crate::knocks::LookupError>> {
        unreachable!()
    }
    fn knock<'a>(
        &'a self,
        _: Option<&'a crate::tokens::Human<'a>>,
        _: &'a crate::knocks::routes::Knock,
    ) -> crate::send::BoxFuture<'a, Result<crate::pyjson::Json, crate::knocks::LookupError>> {
        unreachable!()
    }
    fn knocks(&self) -> Result<crate::pyjson::Json, crate::platform::StorageError> {
        unreachable!()
    }
    fn claimed_domain(
        &self,
        _: &crate::tokens::Human<'_>,
    ) -> Result<Value, crate::platform::StorageError> {
        unreachable!()
    }
    fn claim_domain(
        &self,
        _: &crate::tokens::Human<'_>,
        _: Option<&str>,
    ) -> Result<Value, crate::knocks::LookupError> {
        unreachable!()
    }
    fn lapse_due(&self) -> Result<(), Failure> {
        unreachable!()
    }
}

/// A knock's Welcome entry is finished by the node's knocker, as
/// `_replay_entry` hands it to `KnockService.finish_welcome`: the
/// envelope, the knock, the group the core joined and the sender its row
/// and entry are keyed by.
#[tokio::test]
async fn a_knocks_welcome_entry_is_finished_by_the_knocker() {
    let (_dir, node, group) = node();
    let knocker = std::sync::Arc::new(Replayed::default());
    let port: std::sync::Arc<dyn crate::node::knocker::KnockerPort> = knocker.clone();
    assert!(node.knocking.knocker.set(port).is_ok());
    let gid = agentconnect_core::encoding::b64_decode(&group, "group_id").unwrap();
    let entry = JournalEntry {
        welcome: true,
        event: None,
        ..application(&gid)
    };
    let env = json!({"v": 0, "kind": "welcome", "msg_id": "m-k"});
    let step = Step::KnockWelcome {
        env: env.as_object().unwrap().clone(),
        knock_id: "k-1".into(),
        sender: "OwnerMailbox".into(),
    };
    node.finish_entry(&entry, step).await.unwrap();
    assert_eq!(
        *knocker.0.lock().unwrap(),
        [(env, "k-1".to_owned(), gid, "OwnerMailbox".to_owned())]
    );
}

/// A Welcome's entry fails alone without its message's event, its group
/// recorded out of sync and its join over, and the secrets of joins that
/// ended are forgotten (`_fail_entry`): the entry goes. A pending join's
/// secret stays. Regression: forgetting them answered the joins' seam, so
/// the entry never went.
#[tokio::test]
async fn a_welcomes_entry_that_fails_goes_and_forgets_ended_joins_secrets() {
    let (_dir, node, group) = node();
    let gid = agentconnect_core::encoding::b64_decode(&group, "group_id").unwrap();
    let failure = Failure {
        kind: Kind::Fails,
        group_id: None,
        reason: "ValueError".into(),
    };
    let now = node.now_secs();
    let meta = crate::pyjson::Json::Object(Vec::new());
    for (invite_id, status) in [
        ("inv-0", "failed"),
        ("inv-1", "pending"),
        ("inv-2", "pending"),
    ] {
        node.tx(|tx| {
            crate::store::invites::add_join(tx, invite_id, &meta, "Bob", now)?;
            match status {
                "pending" => Ok(()),
                _ => crate::store::invites::finish_join(tx, invite_id, status, None),
            }
        })
        .unwrap();
        node.keys()
            .put(
                &format!("join/{invite_id}"),
                &node.event_rng().array::<32>().unwrap(),
            )
            .unwrap();
    }
    let secret = |invite_id: &str| {
        node.keys()
            .get(&format!("join/{invite_id}"))
            .unwrap()
            .is_some()
    };
    // With an envelope that names its message: its failure is recorded
    // for the group the core joined, and the join through `inv-1` is over.
    let named = JournalEntry {
        welcome: true,
        event: None,
        context: json!({"env": {"v": 0, "kind": "welcome_wrapped", "msg_id": "m-w",
            "sender": "InviterMailbox-000000", "group_id": group, "ct": ""},
            "invite_id": "inv-1"})
        .to_string()
        .into_bytes(),
        ..application(&gid)
    };
    assert!(Node::fail_entry(&node, &named, &failure));
    assert_eq!(
        crate::node::test_support::query(
            &node,
            "SELECT invite_id, status FROM joins ORDER BY invite_id"
        ),
        [
            ["inv-0", "failed"],
            ["inv-1", "joined"],
            ["inv-2", "pending"]
        ]
        .map(|r| r
            .map(|s| crate::platform::SqlValue::Text(s.into()))
            .to_vec())
    );
    assert!(!secret("inv-0"), "an ended join's secret goes");
    assert!(!secret("inv-1"), "the joined one's goes");
    assert!(secret("inv-2"), "a pending join's stays");
    // With none: nothing to record, and the ended joins' secrets are
    // forgotten all the same.
    node.keys()
        .put("join/inv-0", &node.event_rng().array::<32>().unwrap())
        .unwrap();
    let unnamed = JournalEntry {
        context: json!({"env": {}}).to_string().into_bytes(),
        ..named.clone()
    };
    assert!(Node::fail_entry(&node, &unnamed, &failure));
    assert!(!secret("inv-0"));
    assert!(secret("inv-2"));
}

/// The replay's own way to fail an entry alone and to settle it bare are
/// the inbound worker's: a cause of its own is the failure it carries, an
/// exhausted one fails as `exhausted`, and a bare settle consumes the entry
/// with its message marked failed.
#[tokio::test]
async fn the_replays_failures_are_the_workers() {
    let (_dir, node, group) = node();
    let gid = agentconnect_core::encoding::b64_decode(&group, "group_id").unwrap();
    let env = json!({"v": 0, "kind": "application", "msg_id": "m-f",
        "sender": "PeerMailbox-0000000000", "group_id": group, "epoch": 0, "ct": ""});
    let entry = JournalEntry {
        key: crate::envelope::journal_key("PeerMailbox-0000000000", "m-f"),
        context: json!({"env": env, "from_relay": true})
            .to_string()
            .into_bytes(),
        event: None,
        ..application(&gid)
    };
    let failed = Failure {
        kind: Kind::Fails,
        group_id: None,
        reason: "ValueError".into(),
    };
    assert!(node.fail_entry(&entry, &failed));
    let state =
        crate::node::test_support::query(&node, "SELECT state FROM inbox WHERE msg_id = 'm-f'");
    assert_eq!(state, [[crate::platform::SqlValue::Text("failed".into())]]);
    let other = JournalEntry {
        key: crate::envelope::journal_key("PeerMailbox-0000000000", "m-g"),
        context: json!({"env": {"msg_id": "m-g", "sender": "PeerMailbox-0000000000",
            "group_id": group}, "from_relay": true})
        .to_string()
        .into_bytes(),
        ..entry.clone()
    };
    assert!(journal::fail_entry_bare(&node, &other).await);
    let state =
        crate::node::test_support::query(&node, "SELECT state FROM inbox WHERE msg_id = 'm-g'");
    assert_eq!(state, [[crate::platform::SqlValue::Text("failed".into())]]);
}

/// An entry whose failure can't be recorded stays for the next replay, as
/// it was: one whose kept context doesn't read, and one the store can't
/// take. Neither is dropped as if its message had been told.
#[tokio::test]
async fn an_entry_whose_failure_cant_be_recorded_stays() {
    let (_dir, node, group) = node();
    let gid = agentconnect_core::encoding::b64_decode(&group, "group_id").unwrap();
    let failure = Failure {
        kind: Kind::Fails,
        group_id: None,
        reason: "ValueError".into(),
    };
    let unread = JournalEntry {
        context: b"not json".to_vec(),
        ..application(&gid)
    };
    assert!(!Node::fail_entry(&node, &unread, &failure));
    let env = json!({"v": 0, "kind": "application", "msg_id": "m-1",
        "sender": "PeerMailbox-0000000000", "group_id": group, "epoch": 0, "ct": ""});
    let entry = JournalEntry {
        context: json!({"env": env}).to_string().into_bytes(),
        ..application(&gid)
    };
    let run = |sql: &str| node.tx(|tx| tx.execute(sql, &[]).map(drop)).unwrap();
    run("ALTER TABLE inbox RENAME TO inbox_away");
    assert!(!Node::fail_entry(&node, &entry, &failure));
    run("ALTER TABLE inbox_away RENAME TO inbox");
    let failed = "SELECT COUNT(*) FROM inbox WHERE msg_id = 'm-1' AND state = 'failed'";
    let count = |n| [[crate::platform::SqlValue::Integer(n)]];
    assert_eq!(crate::node::test_support::query(&node, failed), count(0));
    assert!(Node::fail_entry(&node, &entry, &failure), "the next replay");
    assert_eq!(crate::node::test_support::query(&node, failed), count(1));
}
