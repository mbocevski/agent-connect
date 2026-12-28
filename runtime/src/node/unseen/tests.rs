use std::sync::{Arc, PoisonError};
use std::time::Duration;

use agentconnect_core::encoding::b64_decode;
use agentconnect_core::{Client, CommitOut, Group, Identity, Rng, SqliteStore};
use serde_json::{Value, json};

use super::*;
use crate::effects::Effects as _;
use crate::node::Node;
use crate::node::api::Caller;
use crate::node::apply::run_to_end;
use crate::node::group_timer::tests::{core_member, told};
use crate::node::outbox::tests::{Memory, connected};
use crate::platform::{Peer, Spawn, SqlValue, TokioSpawn};

/// `f` over the core of the node, which keeps its old leaf keys.
fn core<T: Transport + 'static, M: Timer + 'static, R>(
    node: &Node<T, M>,
    group: &str,
    f: impl FnOnce(&mut Group, &Client<SqliteStore>) -> R,
) -> R {
    let databases = node.databases().unwrap();
    let mut client = databases
        .client()
        .lock()
        .unwrap_or_else(PoisonError::into_inner);
    client.keep_leaf_keys_for_testing(true);
    let gid = b64_decode(group, "group_id").unwrap();
    let mut group = client.load_group(&gid).unwrap().unwrap();
    f(&mut group, &client)
}

/// `n` own changes that the relay accepts.
fn change<T: Transport + 'static, M: Timer + 'static>(
    node: &Node<T, M>,
    group: &str,
    n: usize,
) -> Vec<CommitOut> {
    core(node, group, |g, c| {
        (0..n)
            .map(|_| {
                let out = g.update(c).unwrap();
                g.confirm_pending_commit(c, &out.msg_id).unwrap();
                out
            })
            .collect()
    })
}

/// What the group's details show the human. The agent sees the same, but not
/// who is silent.
async fn shown<T: Transport + 'static, M: Timer + 'static>(
    node: &Node<T, M>,
    group: &str,
) -> Value {
    let digest = crate::tokens::HumanDigest::for_tests("t");
    let human = Caller::Human(digest.admit("t").unwrap());
    let info = node.group_info(&human, group).await.unwrap();
    let mut seen = Value::from(&info)["changes_unseen"].clone();
    let all = seen.clone();
    if let Value::Object(fields) = &mut seen {
        assert!(fields.remove("not_heard").is_some());
    }
    let info = node.group_info(&Caller::Agent, group).await.unwrap();
    assert_eq!(Value::from(&info)["changes_unseen"], seen);
    all
}

fn events<T: Transport + 'static, M: Timer + 'static>(node: &Node<T, M>) -> Vec<Value> {
    told(node, EVENT)
        .into_iter()
        .map(|row| match &row[0] {
            SqlValue::Text(data) => serde_json::from_str(data).unwrap(),
            other => panic!("{other:?}"),
        })
        .collect()
}

/// A node with its adapters started, its group and the relay's end.
async fn started() -> (tempfile::TempDir, Arc<Memory>, String, Peer) {
    let (dir, node, group, peer) = connected().await;
    let node = Arc::new(node);
    let settings = crate::delivery::Settings {
        timeout: Duration::from_secs(10),
        retry_base: Duration::from_secs(1),
        retry_cap: Duration::from_secs(4),
        cancel_grace: Duration::from_secs(5),
    };
    let spawn: Arc<dyn Spawn> = Arc::new(TokioSpawn::new(tokio::runtime::Handle::current()));
    node.start_adapters(Vec::new(), settings, Vec::new(), &spawn)
        .unwrap();
    (dir, node, group, peer)
}

/// The human hears of it once at 64 leaf keys, only on a current view, and
/// again only for changes made after the others followed. The details show the
/// changes at any number.
#[tokio::test(flavor = "current_thread")]
async fn it_is_told_once_until_the_others_follow() {
    let (_dir, node, group, _relay) = started().await;
    let id = Identity::generate(&Rng::for_test("node/unseen peer")).unwrap();
    let (peer, mut theirs) = core_member(&node, &group, &id);
    let look = || node.transact(None, |t| tell(t, &group)).unwrap();
    let since = node.now_secs();
    assert_eq!(shown(&node, &group).await, Value::Null);

    // With the current one, 63 keys.
    let mut commits = change(&node, &group, QUIET_AT_KEYS - 2);
    let silent = json!([{
        "identity": id.id(), "instance_id": peer.instance().cert().instance_id_hex(),
    }]);
    let quiet = json!({"changes": QUIET_AT_KEYS - 2, "since": since, "not_heard": silent});
    assert_eq!(shown(&node, &group).await, quiet);
    assert_eq!(look(), None);
    commits.extend(change(&node, &group, 1));
    assert_eq!(look(), Some(since + AGAIN_SECS), "a sign of life may wait");
    assert_eq!(events(&node), [] as [Value; 0]);
    crate::receive::Dispatching::caught_up(&*node, node.link.connections());
    let mut revoke = node.timer_backoff();
    for _ in 0..2 {
        node.group_timer_step(&mut revoke).await.unwrap();
    }
    let first = json!({"changes": QUIET_AT_KEYS - 1, "since": since, "at_limit": false});
    assert_eq!(events(&node), std::slice::from_ref(&first));
    // Nor is it told at the lower number once it was at the limit.
    let key = format!("changes-unseen/{group}");
    let mark = || node.stored(|tx| kv::get(tx, &key)).unwrap();
    let full = mark().unwrap().replace("/64", "/256");
    node.stored(|tx| kv::set(tx, &key, &full)).unwrap();
    assert_eq!(look(), None);
    assert_eq!((events(&node).len(), mark()), (1, Some(full)));

    // The other member is seen to have followed.
    for out in &commits {
        theirs.process(&peer, &out.commit).unwrap();
    }
    let instance = peer.instance();
    let inner = json!({
        "v": 0, "seq": 1, "sender": instance.identity(),
        "instance_id": instance.cert().instance_id_hex(), "to": ["*"], "hop": 0,
        "origin": "agent", "kind": "a2a.message", "body": {"parts": [{"text": "hi"}]},
    });
    let ct = theirs.seal(&peer, inner.to_string().as_bytes()).unwrap();
    core(&node, &group, |g, c| g.process(c, &ct).map(drop)).unwrap();
    assert_eq!(shown(&node, &group).await, Value::Null);
    // Forgotten also if a change of before is left, whose epoch it names.
    assert_eq!((look(), mark()), (None, None));
    change(&node, &group, QUIET_AT_KEYS - 1);
    assert_eq!(look(), None);
    assert_eq!(events(&node), [first.clone(), first]);
    node.stop().await;
}

/// The human hears of it once more at 256 leaf keys, where the changes stop.
#[tokio::test(flavor = "current_thread")]
async fn it_is_told_once_more_at_the_limit() {
    let (_dir, node, group, _relay) = started().await;
    let id = Identity::generate(&Rng::for_test("node/unseen peer")).unwrap();
    core_member(&node, &group, &id);
    crate::receive::Dispatching::caught_up(&*node, node.link.connections());
    let look = || node.transact(None, |t| tell(t, &group)).unwrap();
    let since = node.now_secs();
    let told =
        |changes, at_limit| json!({"changes": changes, "since": since, "at_limit": at_limit});
    let mut expected = Vec::new();
    // To 255 keys, 256 and 258, the current one counted.
    for (n, event) in [
        (MAX_LEAVES - 2, Some(told(MAX_LEAVES - 2, false))),
        (1, Some(told(MAX_LEAVES - 1, true))),
        (2, None),
    ] {
        change(&node, &group, n);
        assert_eq!((look(), look()), (None, None));
        expected.extend(event);
        assert_eq!(events(&node), expected);
    }
    node.stop().await;
}

/// The timer, which looks at the count, is woken by an own commit that lands.
#[tokio::test(flavor = "current_thread")]
async fn an_own_commit_wakes_the_timer() {
    let (_dir, node, group) = crate::node::test_support::node();
    let me = json!({
        "identity": node.me(), "mailbox_id": node.mailbox(),
        "instance_id_hex": "00", "leaf_index": 0,
    });
    let summary = json!({
        "type": "commit", "epoch": 1, "committer": me, "added": [], "removed": [],
        "left": [], "routing": {"add": [], "remove": []}, "policy_changed": false,
    });
    node.apply_for_test(&group, "m-1", |a| {
        Some(run_to_end(a.after_commit(&summary, true))?.map(|()| "done".into()))
    })
    .unwrap();
    let wake = tokio::time::timeout(Duration::ZERO, node.group_wake.notified());
    assert!(wake.await.is_ok());
    node.stop().await;
}
