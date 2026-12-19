use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use serde_json::{Value, json};

use super::*;
use crate::groups::TRANSFER_TIMEOUT_SECS;
use crate::node::outbox::tests::{Memory, connected, next, query, say, write};
use crate::platform::SqlValue;
use crate::tokens::HumanDigest;

const TOKEN: &str = "the human's token";

/// A claim holds its group until it is dropped, however the action that
/// holds it ends: an answer, a panic, or its future dropped mid-wait.
#[tokio::test]
async fn a_claim_is_released_however_the_action_ends() {
    let m = Mismatches::default();
    let first = m.claim("g").expect("free");
    assert!(m.claim("g").is_none(), "one at a time");
    let other = m.claim("h").expect("another group is free");
    drop(first);
    assert!(!m.held("g"));
    assert!(m.held("h"));
    drop(other);
    let panicked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _claimed = m.claim("p").unwrap();
        panic!("an action that panics");
    }));
    assert!(panicked.is_err());
    assert!(!m.held("p"), "released by the unwind");
    let waiting = async {
        let _claimed = m.claim("f").unwrap();
        std::future::pending::<()>().await;
    };
    let mut waiting = Box::pin(waiting);
    tokio::select! {
        biased;
        () = &mut waiting => unreachable!(),
        () = std::future::ready(()) => {}
    }
    assert!(m.held("f"), "held while it waits");
    drop(waiting);
    assert!(!m.held("f"), "released with its future");
}

/// Add a peer to the fixture's group in the core, by a commit of this
/// instance's: the owner is then this group's last instance with someone
/// to hand over to. The peer's identity.
fn add_peer(node: &Memory, group: &str) -> String {
    use agentconnect_core::clock::FakeClock;
    use agentconnect_core::rng::Rng;
    use agentconnect_core::{Identity, Invite, MemoryStore};

    let gid = b64_decode(group, "group_id").unwrap();
    let databases = node.databases().unwrap();
    let client = databases.client().lock().unwrap();
    let rng = Rng::for_test("node/mismatch peer");
    let id = Identity::generate(&rng).unwrap();
    let inst = id.create_instance(&rng, client.clock()).unwrap();
    let joiner = Client::new(
        MemoryStore::new(),
        Rng::for_test("node/mismatch peer client"),
        inst,
        Arc::new(FakeClock::new(Duration::from_hours(482_136))),
    )
    .unwrap();
    let invite = Invite::create(
        client.rng(),
        client.clock(),
        "relay.example.org",
        Duration::from_secs(60),
    )
    .unwrap();
    let request = joiner.create_join_request(invite.secret(), "j").unwrap();
    let verified = client
        .verify_join_request(&request, &invite, &request.mailbox_id)
        .unwrap();
    let mut g = client.load_group(&gid).unwrap().unwrap();
    let out = g.add_member(&client, &verified, &invite, true).unwrap();
    g.confirm_pending_commit(&client, &out.msg_id).unwrap();
    joiner.instance().identity().to_owned()
}

fn text(s: &str) -> SqlValue {
    SqlValue::Text(s.into())
}

/// The group's status and why it is out of sync.
fn ended(node: &Memory) -> Vec<Vec<SqlValue>> {
    query(node, "SELECT status, out_of_sync_reason FROM groups")
}

/// The `sas_mismatch` event's data.
fn told(node: &Memory) -> Value {
    let rows = query(node, "SELECT data FROM events WHERE type = 'sas_mismatch'");
    assert_eq!(rows.len(), 1, "{rows:?}");
    let SqlValue::Text(data) = &rows[0][0] else {
        panic!("{rows:?}")
    };
    serde_json::from_str(data).unwrap()
}

/// The kinds of the frames queued for the relay: this instance's leave
/// proposal among them, once it is queued.
fn queued(node: &Memory) -> Vec<Vec<SqlValue>> {
    query(
        node,
        "SELECT json_extract(payload, '$.frame.env.kind') FROM outbox WHERE kind = 'frame' \
         ORDER BY seq",
    )
}

/// Wait until the action waits on the node's timer, then do `then`.
async fn once_waiting(node: &Memory, base: usize) {
    while node.timer.waiting() == base {
        tokio::task::yield_now().await;
    }
}

/// The owner's last instance hands ownership over to the other member and
/// the relay takes it: merged, written to the store, and then this instance
/// proposes its own leave and leaves, the group out of sync, the human told
/// whom it went to.
#[tokio::test]
async fn the_owners_last_instance_hands_over_then_leaves() {
    let (_dir, node, group, mut peer) = connected().await;
    let them = add_peer(&node, &group);
    let proof = HumanDigest::for_tests(TOKEN);
    let human = proof.admit(TOKEN).unwrap();
    let relay = async {
        let frame = next(&mut peer).await;
        assert_eq!(
            (&frame["t"], &frame["env"]["kind"]),
            (&json!("send"), &json!("commit"))
        );
        say(
            &peer,
            &json!({"t": "accepted", "msg_id": frame["env"]["msg_id"]}),
        );
    };
    let (answer, ()) = tokio::join!(node.sas_mismatch(&human, &group, Some("r1")), relay);
    assert_eq!(Value::from(&answer.unwrap()), json!({"status": "left"}));
    assert_eq!(ended(&node), [[text("left"), text("sas_mismatch")]]);
    assert_eq!(
        told(&node),
        json!({"epoch": 1, "run": "r1", "transfer": {"new_owner": them, "confirmed": true}})
    );
    assert_eq!(
        queued(&node),
        [[text("proposal")]],
        "its own leave proposed"
    );
    assert!(!node.sas_state.mismatches.held(&group));
}

/// A hand-over the relay never answers is waited for
/// `TRANSFER_TIMEOUT_SECS` on the node's clock and no longer: given up,
/// discarded, no leave proposed (this instance is still the owner), and the
/// group left all the same.
#[tokio::test]
async fn a_hand_over_the_relay_never_answers_is_given_up_at_its_timeout() {
    let (_dir, node, group, mut peer) = connected().await;
    let them = add_peer(&node, &group);
    let proof = HumanDigest::for_tests(TOKEN);
    let human = proof.admit(TOKEN).unwrap();
    let base = node.timer.waiting();
    let finished = AtomicBool::new(false);
    let action = async {
        let answer = node.sas_mismatch(&human, &group, None).await;
        finished.store(true, Ordering::SeqCst);
        answer
    };
    let silent = async {
        assert_eq!(next(&mut peer).await["env"]["kind"], "commit");
        once_waiting(&node, base).await;
        node.timer
            .advance(Duration::from_secs_f64(TRANSFER_TIMEOUT_SECS - 1.0));
        for _ in 0..16 {
            tokio::task::yield_now().await;
        }
        assert!(!finished.load(Ordering::SeqCst), "still waiting");
        node.timer.advance(Duration::from_secs(1));
    };
    let (answer, ()) = tokio::join!(action, silent);
    assert_eq!(Value::from(&answer.unwrap()), json!({"status": "left"}));
    assert_eq!(
        told(&node)["transfer"],
        json!({"new_owner": them, "confirmed": false})
    );
    assert_eq!(
        queued(&node),
        Vec::<Vec<SqlValue>>::new(),
        "no leave proposed"
    );
    assert_eq!(ended(&node), [[text("left"), text("sas_mismatch")]]);
}

/// While the hand-over waits, nothing is held: the store takes another
/// transaction and the core's client lock is free. A second mismatch for
/// the group is refused `409 mismatch_in_progress` and changes nothing;
/// once the first ends, the group is free again.
#[tokio::test]
async fn the_wait_holds_nothing_and_a_second_action_is_refused() {
    let (_dir, node, group, mut peer) = connected().await;
    add_peer(&node, &group);
    let proof = HumanDigest::for_tests(TOKEN);
    let human = proof.admit(TOKEN).unwrap();
    let tables = |node: &Memory| {
        [
            "SELECT * FROM groups",
            "SELECT * FROM events",
            "SELECT * FROM outbox",
        ]
        .map(|sql| query(node, sql))
    };
    let during = async {
        let frame = next(&mut peer).await;
        assert!(
            node.databases().unwrap().client().0.try_lock().is_ok(),
            "the client lock is free during the wait"
        );
        write(&node, "INSERT INTO kv (key, value) VALUES ('during', '1')");
        let before = tables(&node);
        let refused = node.sas_mismatch(&human, &group, None).await.unwrap_err();
        assert_eq!(
            (refused.status, refused.code.as_str()),
            (409, "mismatch_in_progress")
        );
        assert_eq!(tables(&node), before, "the refusal changed nothing");
        say(
            &peer,
            &json!({"t": "accepted", "msg_id": frame["env"]["msg_id"]}),
        );
    };
    let (answer, ()) = tokio::join!(node.sas_mismatch(&human, &group, None), during);
    assert_eq!(Value::from(&answer.unwrap()), json!({"status": "left"}));
    assert!(!node.sas_state.mismatches.held(&group), "released");
}

/// The leave failing after the hand-over landed answers `500 internal`;
/// the hand-over was written to the store, so the human's next try sees
/// this instance is no longer the owner: no second hand-over, only its own
/// leave proposed, and the group left.
#[tokio::test]
async fn a_retry_after_a_failed_leave_only_proposes_the_leave() {
    let (_dir, node, group, mut peer) = connected().await;
    let them = add_peer(&node, &group);
    let proof = HumanDigest::for_tests(TOKEN);
    let human = proof.admit(TOKEN).unwrap();
    write(
        &node,
        "CREATE TRIGGER leave_fails BEFORE UPDATE OF status ON groups \
         WHEN NEW.status = 'left' BEGIN SELECT RAISE(ABORT, 'the test fails it'); END",
    );
    let relay = async {
        let frame = next(&mut peer).await;
        say(
            &peer,
            &json!({"t": "accepted", "msg_id": frame["env"]["msg_id"]}),
        );
    };
    let (failed, ()) = tokio::join!(node.sas_mismatch(&human, &group, None), relay);
    let failed = failed.unwrap_err();
    assert_eq!((failed.status, failed.code.as_str()), (500, "internal"));
    assert!(
        !node.sas_state.mismatches.held(&group),
        "released on a failure"
    );
    assert_eq!(
        query(
            &node,
            "SELECT status, json_extract(policy, '$.owner') FROM groups"
        ),
        [[text("active"), text(&them)]],
        "the hand-over is the store's"
    );
    write(&node, "DROP TRIGGER leave_fails");
    let answer = node.sas_mismatch(&human, &group, None).await.unwrap();
    assert_eq!(Value::from(&answer), json!({"status": "left"}));
    assert!(
        peer.from_runtime.try_recv().is_err(),
        "no second hand-over sent"
    );
    assert_eq!(told(&node).get("transfer"), None);
    assert_eq!(queued(&node), [[text("proposal")]]);
    assert_eq!(ended(&node), [[text("left"), text("sas_mismatch")]]);
}

/// A sole member has no one to hand over to: it leaves at once, with
/// nothing sent.
#[tokio::test]
async fn a_sole_member_leaves_at_once() {
    let (_dir, node, group, peer) = connected().await;
    let proof = HumanDigest::for_tests(TOKEN);
    let human = proof.admit(TOKEN).unwrap();
    let answer = node.sas_mismatch(&human, &group, None).await.unwrap();
    assert_eq!(Value::from(&answer), json!({"status": "left"}));
    assert!(peer.from_runtime.is_empty(), "nothing sent");
    assert_eq!(told(&node), json!({"epoch": 0}));
    assert_eq!(ended(&node), [[text("left"), text("sas_mismatch")]]);
}

/// The action's future dropped mid-wait (its caller gone): the claim is
/// released and the core's pending hand-over discarded, so the group's
/// other commits can be built; the group stays as it was, and the human's
/// next try leaves.
#[tokio::test]
async fn an_action_dropped_mid_wait_discards_its_hand_over() {
    let (_dir, node, group, mut peer) = connected().await;
    add_peer(&node, &group);
    let proof = HumanDigest::for_tests(TOKEN);
    let human = proof.admit(TOKEN).unwrap();
    let pending = |node: &Memory| {
        let gid = b64_decode(&group, "group_id").unwrap();
        let databases = node.databases().unwrap();
        let client = databases.client().lock().unwrap();
        client
            .load_group(&gid)
            .unwrap()
            .unwrap()
            .has_pending_commit()
    };
    {
        let action = node.sas_mismatch(&human, &group, None);
        tokio::pin!(action);
        tokio::select! {
            biased;
            _ = &mut action => panic!("finished before the relay answered"),
            frame = next(&mut peer) => assert_eq!(frame["env"]["kind"], "commit"),
        }
        assert!(pending(&node), "the hand-over waits");
    }
    assert!(!node.sas_state.mismatches.held(&group), "released");
    assert!(!pending(&node), "discarded with the action");
    assert_eq!(ended(&node), [[text("active"), SqlValue::Null]]);
}
