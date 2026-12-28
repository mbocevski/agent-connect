//! What a leaf that lists `ac_resync` needs of the key updates that the node
//! makes by itself, and when the human has to help (ADR-014, "Members on 0.2.x").

use std::time::Duration;

use agentconnect_core::encoding::{b64, b64_decode};
use serde_json::{Value, json};

use super::renewal_tests::{
    admin, arrives, check, due, ended, keeps, owner, run, started, stored, they_upgrade,
};
use super::*;
use crate::groups::renewal::RENEW_AFTER_SECS;
use crate::node::group_timer::tests::told;
use crate::node::mismatch_leave::tests::World;
use crate::node::outbox::tests::write;
use crate::node::resync_waits;
use crate::platform::SqlValue;
use crate::receive::Dispatching as _;

/// The timer leaves a group alone that is out of sync, so a message there would
/// wake it again and again.
#[tokio::test]
async fn a_message_wakes_nothing_while_the_group_is_out_of_sync() {
    let mut w = admin().await;
    keeps(&w, 255);
    check(&w);
    let theirs = w.update();
    arrives(&mut w, &theirs).await;
    check(&w);
    woken(&w).await;
    assert!(stored(&w).weekly);
    write(&w.node, "UPDATE groups SET out_of_sync = 1");
    for n in 1..3 {
        let hi = message(&mut w, n);
        arrives(&mut w, &hi).await;
        assert!(!woken(&w).await);
        check(&w);
    }
    // Few keys are left by now, so it is only that which holds it.
    write(&w.node, "UPDATE groups SET out_of_sync = 0");
    let hi = message(&mut w, 3);
    arrives(&mut w, &hi).await;
    assert!(woken(&w).await);
}

/// The node's leaves list `ac_resync` from now on, as after an upgrade.
fn upgrade(w: &World) {
    let databases = w.node.databases().unwrap();
    databases.client().lock().unwrap().list_resync_for_testing();
}

/// The update `seq` goes out, and the other member takes it.
async fn lands(w: &mut World, seq: i64) {
    let (ran, sent) = run(w, seq, 0).await;
    assert_eq!((ran, sent.len()), (Ok(Ran::Done), 1));
    let commit = b64_decode(sent[0]["env"]["ct"].as_str().unwrap(), "ct").unwrap();
    w.theirs.process(&w.them, &commit).unwrap();
    ended(w, seq);
}

/// Whether the node's leaf lists it, as the other member sees it.
fn listed(w: &World) -> bool {
    let me = w.node.mailbox();
    let without = w.theirs.members_without_resync().unwrap();
    without.iter().all(|m| m.mailbox_id != me)
}

/// A plain member renewed its leaf after the last upgrade. It does so once more
/// for this one, or nobody could come back into the group.
#[tokio::test]
async fn a_leaf_renewed_after_an_earlier_upgrade_is_renewed_again() {
    let mut w = World::upgraded().await;
    write(&w.node, "DELETE FROM outbox");
    check(&w);
    due(&w);
    check(&w);
    let seq = started(&w).expect("after the first upgrade");
    lands(&mut w, seq).await;
    let nothing = |w: &World| {
        let looked = (check(w), started(w));
        assert_eq!(looked, (None, None));
    };
    nothing(&w);
    // Long enough for any update of it to be late.
    write(
        &w.node,
        &format!("UPDATE groups SET last_own_commit_at = {}", 1),
    );
    let age = 2 * RENEW_AFTER_SECS.1;
    let mut renewal = stored(&w);
    (renewal.renewed_at, renewal.from) =
        (renewal.renewed_at.map(|at| at - age), renewal.from - age);
    super::renewal_tests::store(&w, &renewal);
    nothing(&w);

    upgrade(&w);
    let look = check(&w).expect("it is due again");
    let now = w.node.now_secs();
    assert!((now..=now + 3600).contains(&look), "at a time of its own");
    assert_eq!(started(&w), None);
    due(&w);
    check(&w);
    let seq = started(&w).expect("it is due");
    assert!(!listed(&w));
    lands(&mut w, seq).await;
    assert!(listed(&w));
    nothing(&w);
}

/// The other member says something in its present epoch.
fn message(w: &mut World, n: u8) -> Value {
    let me = w.them.instance();
    let inner = json!({
        "v": 0, "seq": 1, "sender": me.identity(),
        "instance_id": me.cert().instance_id_hex(), "to": ["*"], "hop": 0,
        "origin": "agent", "kind": "a2a.message", "body": {"parts": [{"text": "hi"}]},
    });
    let ct = w
        .theirs
        .seal(&w.them, inner.to_string().as_bytes())
        .unwrap();
    w.forwarded("application", w.theirs.epoch(), &b64(&[n; 16]), &ct)
}

/// Whether the group timer was woken since the last question.
async fn woken(w: &World) -> bool {
    let wake = w.node.group_wake.notified();
    tokio::time::timeout(Duration::ZERO, wake).await.is_ok()
}

/// A message shows that the others followed: the daily pace is back at once, not
/// at the next hourly look or an own commit.
#[tokio::test]
async fn a_message_that_leaves_few_old_keys_wakes_the_timer() {
    let mut w = admin().await;
    // One with few keys anyway wakes nothing.
    woken(&w).await;
    let hi = message(&mut w, 0);
    arrives(&mut w, &hi).await;
    assert!(!woken(&w).await);

    keeps(&w, 255);
    check(&w);
    assert!(stored(&w).weekly);
    // The old keys are of leaves up to the next epoch: that isn't seen yet.
    let theirs = w.update();
    arrives(&mut w, &theirs).await;
    check(&w);
    woken(&w).await;
    assert!(stored(&w).weekly);

    let hi = message(&mut w, 1);
    arrives(&mut w, &hi).await;
    assert!(woken(&w).await);
    let next = check(&w).unwrap();
    let daily = stored(&w);
    assert!(!daily.weekly);
    let renewed = daily.renewed_at.unwrap();
    let day = renewed + RENEW_AFTER_SECS.0..=renewed + RENEW_AFTER_SECS.1;
    assert!(
        day.contains(&daily.due()) && day.contains(&next),
        "{daily:?}"
    );
    let hi = message(&mut w, 2);
    arrives(&mut w, &hi).await;
    assert!(!woken(&w).await, "once");
}

fn notices(w: &World) -> Vec<Vec<SqlValue>> {
    told(&w.node, "resync_waits")
}

fn tell(w: &World) -> Option<i64> {
    w.node
        .transact(None, |t| resync_waits::tell(t, &w.id))
        .unwrap()
}

/// The owner's instance makes no update by itself while `succession` is set. Its
/// human hears once that a way back waits for them.
#[tokio::test]
async fn an_owner_with_succession_is_told_once_that_a_way_back_waits() {
    let mut w = owner().await;
    upgrade(&w);
    assert_eq!(
        (tell(&w), notices(&w).len()),
        (None, 0),
        "it seals the votes yet"
    );
    they_upgrade(&mut w).await;
    check(&w);
    due(&w);
    check(&w);
    let seq = started(&w).expect("it seals the votes");
    lands(&mut w, seq).await;
    assert!(listed(&w), "and brings this along");
    assert_eq!((tell(&w), notices(&w).len()), (None, 0));

    // The same upgrade, when the votes were sealed before it.
    let mut w = owner().await;
    they_upgrade(&mut w).await;
    check(&w);
    due(&w);
    check(&w);
    let seq = started(&w).expect("it seals the votes");
    lands(&mut w, seq).await;
    assert_eq!((tell(&w), notices(&w).len()), (None, 0), "no upgrade yet");
    upgrade(&w);
    assert!(!listed(&w));
    // What waits at the relay may switch succession off.
    w.node.caught_up(u64::MAX);
    assert!(tell(&w).is_some_and(|at| at > w.node.now_secs()));
    assert_eq!(notices(&w).len(), 0);
    w.node.caught_up(w.node.link.connections());
    for _ in 0..2 {
        assert_eq!((tell(&w), notices(&w).len()), (None, 1));
    }
    check(&w);
    assert_eq!(started(&w), None, "nor does it change anything");

    // Any change of theirs brings it, and then it is over.
    let seq = super::tests::queue_commit(&w.node, &w.id, r#"{"type": "present"}"#);
    lands(&mut w, seq).await;
    assert!(listed(&w));
    assert_eq!((tell(&w), notices(&w).len()), (None, 1));
    let kept = "SELECT 1 FROM kv WHERE key LIKE 'resync-waits/%'";
    assert_eq!(crate::node::outbox::tests::query(&w.node, kept).len(), 0);
}

/// Everyone else's instance lists it by its own update.
#[tokio::test]
async fn nobody_else_is_told_that_a_way_back_waits() {
    let w = admin().await;
    upgrade(&w);
    assert_eq!((tell(&w), notices(&w).len()), (None, 0));
}
