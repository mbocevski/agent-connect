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

/// Whether a leave is under way (`node::mismatch_leave`).
fn leaving(node: &Memory) -> bool {
    !query(
        node,
        "SELECT 1 FROM kv WHERE key LIKE 'mismatch_leave/%' \
         AND json_extract(value, '$.state') = 'pending'",
    )
    .is_empty()
}

/// Whether the core still holds the group.
fn held_by_core(node: &Memory, group: &str) -> bool {
    let gid = b64_decode(group, "group_id").unwrap();
    let databases = node.databases().unwrap();
    let client = databases.client().lock().unwrap();
    client.load_group(&gid).unwrap().is_some()
}

/// Whether the core's group has a commit pending.
fn pending(node: &Memory, group: &str) -> bool {
    let gid = b64_decode(group, "group_id").unwrap();
    let databases = node.databases().unwrap();
    let client = databases.client().lock().unwrap();
    let group = client.load_group(&gid).unwrap().unwrap();
    group.has_pending_commit()
}

/// Wait until the action waits on the node's timer, then do `then`.
async fn once_waiting(node: &Memory, base: usize) {
    while node.timer.waiting() == base {
        tokio::task::yield_now().await;
    }
}

/// The owner's last instance hands ownership over to the other member and
/// the relay takes it: merged, written to the store, and then this instance
/// starts its own leave, the group left and out of sync, the human told whom
/// it went to.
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
    assert!(leaving(&node), "its own leave is under way");
    assert!(held_by_core(&node, &group), "its state is kept for it");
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
    assert!(!leaving(&node), "no leave started");
    assert!(!held_by_core(&node, &group), "nothing is kept");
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

/// A mismatch that can't be recorded answers `500 internal` with nothing
/// sent and nothing changed, and the human's next try leaves.
#[tokio::test]
async fn a_mismatch_that_cant_be_recorded_changes_nothing() {
    let (_dir, node, group, mut peer) = connected().await;
    add_peer(&node, &group);
    let proof = HumanDigest::for_tests(TOKEN);
    let human = proof.admit(TOKEN).unwrap();
    write(
        &node,
        "CREATE TRIGGER leave_fails BEFORE UPDATE OF status ON groups \
         WHEN NEW.status = 'left' BEGIN SELECT RAISE(ABORT, 'the test fails it'); END",
    );
    let failed = node.sas_mismatch(&human, &group, None).await.unwrap_err();
    assert_eq!((failed.status, failed.code.as_str()), (500, "internal"));
    assert!(!node.sas_state.mismatches.held(&group), "released");
    assert!(peer.from_runtime.try_recv().is_err(), "nothing sent");
    assert!(!pending(&node, &group), "no commit built");
    assert_eq!(ended(&node), [[text("active"), SqlValue::Null]]);
    write(&node, "DROP TRIGGER leave_fails");
    let relay = async {
        let frame = next(&mut peer).await;
        say(
            &peer,
            &json!({"t": "accepted", "msg_id": frame["env"]["msg_id"]}),
        );
    };
    let (answer, ()) = tokio::join!(node.sas_mismatch(&human, &group, None), relay);
    assert_eq!(Value::from(&answer.unwrap()), json!({"status": "left"}));
    assert_eq!(ended(&node), [[text("left"), text("sas_mismatch")]]);
}

/// The end failing after the wait undoes nothing: the group stays left, and
/// the next start tells the human and deletes the core's state.
#[tokio::test]
async fn an_end_that_fails_is_done_at_the_next_start() {
    let (_dir, node, group, mut peer) = connected().await;
    let them = add_peer(&node, &group);
    let proof = HumanDigest::for_tests(TOKEN);
    let human = proof.admit(TOKEN).unwrap();
    write(
        &node,
        "CREATE TRIGGER end_fails BEFORE INSERT ON events \
         WHEN NEW.type = 'sas_mismatch' BEGIN SELECT RAISE(ABORT, 'the test fails it'); END",
    );
    let relay = async {
        let frame = next(&mut peer).await;
        say(
            &peer,
            &json!({"t": "accepted", "msg_id": frame["env"]["msg_id"]}),
        );
    };
    let (answer, ()) = tokio::join!(node.sas_mismatch(&human, &group, Some("r1")), relay);
    assert_eq!(Value::from(&answer.unwrap()), json!({"status": "left"}));
    assert_eq!(ended(&node), [[text("left"), text("sas_mismatch")]]);
    assert!(held_by_core(&node, &group));
    write(&node, "DROP TRIGGER end_fails");
    node.finish_mismatches();
    assert_eq!(
        told(&node),
        json!({"epoch": 1, "run": "r1", "transfer": {"new_owner": them, "confirmed": false}})
    );
    assert!(!held_by_core(&node, &group), "its keys are gone");
    node.finish_mismatches();
    told(&node); // once
}

/// The mismatch is recorded before the relay is waited for: while the
/// hand-over waits the group is left and out of sync, so a send is refused.
#[tokio::test]
async fn the_mismatch_is_recorded_before_the_wait() {
    let (_dir, node, group, mut peer) = connected().await;
    add_peer(&node, &group);
    let proof = HumanDigest::for_tests(TOKEN);
    let human = proof.admit(TOKEN).unwrap();
    let action = node.sas_mismatch(&human, &group, None);
    tokio::pin!(action);
    tokio::select! {
        biased;
        _ = &mut action => panic!("finished before the relay answered"),
        frame = next(&mut peer) => assert_eq!(frame["env"]["kind"], "commit"),
    }
    assert_eq!(ended(&node), [[text("left"), text("sas_mismatch")]]);
}

/// A group joined again while the hand-over waits keeps its new membership:
/// the end finds its record gone and touches nothing.
#[tokio::test]
async fn an_end_leaves_a_group_joined_again_alone() {
    let (_dir, node, group, mut peer) = connected().await;
    add_peer(&node, &group);
    let proof = HumanDigest::for_tests(TOKEN);
    let human = proof.admit(TOKEN).unwrap();
    let relay = async {
        let frame = next(&mut peer).await;
        // What a rejoin leaves (`groups::rejoined`).
        write(&node, "DELETE FROM kv WHERE key LIKE 'sas_mismatch/%'");
        write(&node, "UPDATE groups SET status = 'active'");
        say(
            &peer,
            &json!({"t": "accepted", "msg_id": frame["env"]["msg_id"]}),
        );
    };
    let (answer, ()) = tokio::join!(node.sas_mismatch(&human, &group, None), relay);
    answer.unwrap();
    assert!(
        held_by_core(&node, &group),
        "the new membership's keys stay"
    );
    assert!(!leaving(&node), "no leave");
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

/// Whatever waits for the agent goes with the mismatch, in its transaction,
/// each message audited: pending deliveries, one that can't be read too,
/// and what every delivery queue, SSE feed and the A2A context keep,
/// registered now or not, from a former member as well. Another group's
/// stays, and so do the feed's events and the human's transcript.
#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn nothing_that_waits_for_the_agent_outlasts_the_mismatch() {
    // One seeded store, every place in it.
    const FORMER: &str = "ac:v0:former";
    const COUNTS: &str = "SELECT (SELECT count(*) FROM inbox WHERE state = 'pending'), \
         (SELECT count(*) FROM adapter_events), (SELECT count(*) FROM feed), \
         (SELECT count(*) FROM feed_restricted), (SELECT count(*) FROM a2a_context), \
         (SELECT count(*) FROM transcript)";
    let (_dir, node, group, _peer) = connected().await;
    let node = Arc::new(node);
    let now = 1_735_689_600;
    let seed = |g: &str, tag: &str| {
        let message = json!({
            "event": "message", "msg_id": format!("{tag}-kept"), "a2a": {},
            "group": {"id": g}, "sender": {"identity": FORMER, "instance_id": "00"},
        });
        let delivery = json!({
            "group_id": g, "msg_id": format!("{tag}-due"), "kind": "a2a.message", "body": {},
            "sender": {"identity": FORMER, "instance_id": "00", "verified": false},
            "to": [], "addressed_to_me": true, "scope": "s", "trust_state": {},
            "origin": "agent", "hop": 0, "inner": {},
        });
        for (msg_id, stored) in [("due", delivery), ("bad", json!({"sender": {}}))] {
            write(
                &node,
                &format!(
                    "INSERT INTO inbox (sender, msg_id, group_id, delivery, state, received_at) \
                 VALUES ('m', '{tag}-{msg_id}', '{g}', '{stored}', 'pending', {now})"
                ),
            );
        }
        for adapter in ["mcp", "not-registered"] {
            write(
                &node,
                &format!(
                    "INSERT INTO adapter_events (adapter, event_id, payload, group_id) \
                 VALUES ('{adapter}', '{tag}', '{message}', '{g}')"
                ),
            );
        }
        for feed in ["feed", "feed_restricted"] {
            write(
                &node,
                &format!(
                    "INSERT INTO {feed} (key, group_id, payload, at) \
                 VALUES ('{tag}-kept', '{g}', '{message}', {now}), \
                        ('{tag}-event', '{g}', '{{\"event\": \"joined\"}}', {now})"
                ),
            );
        }
        // The main agent's adapter and the restricted tier's keep their own.
        for adapter in ["a2a", "restricted-a2a"] {
            write(
                &node,
                &format!(
                    "INSERT INTO a2a_context (adapter, group_id, sender, instance, msg_id, entry) \
                 VALUES ('{adapter}', '{g}', '{FORMER}', '00', '{tag}-context', '{{}}')"
                ),
            );
        }
        write(
            &node,
            &format!(
                "INSERT INTO transcript (group_id, at, direction, sender, msg_id, kind, inner) \
             VALUES ('{g}', {now}, 'in', '{FORMER}', '{tag}-due', 'a2a.message', '{{}}')"
            ),
        );
    };
    seed(&group, "x");
    seed("another", "y");
    let counted = |n: [i64; 6]| [n.map(SqlValue::Integer)];
    assert_eq!(query(&node, COUNTS), counted([4, 4, 4, 4, 4, 2]));
    assert!(node.deliverable(&group, FORMER, "00", "x-due").unwrap());
    let proof = HumanDigest::for_tests(TOKEN);
    let human = proof.admit(TOKEN).unwrap();
    node.sas_mismatch(&human, &group, None).await.unwrap();
    assert_eq!(query(&node, COUNTS), counted([2, 2, 3, 3, 2, 2]));
    assert!(!node.deliverable(&group, FORMER, "00", "x-due").unwrap());
    let audited = query(
        &node,
        "SELECT msg_id, sender, reason, count(*) FROM audit WHERE decision = 'drop' \
         GROUP BY msg_id ORDER BY msg_id",
    );
    let row = |id: &str, who: &str, why: &str, n| {
        vec![text(id), text(who), text(why), SqlValue::Integer(n)]
    };
    assert_eq!(
        audited,
        [
            row("x-bad", "", "unreadable_delivery", 1),
            row("x-context", FORMER, "sas_mismatch", 2),
            row("x-due", FORMER, "sas_mismatch", 1),
            row("x-kept", FORMER, "sas_mismatch", 4),
        ]
    );
}

/// A mismatch that can't be recorded drops nothing.
#[tokio::test]
async fn a_mismatch_rolled_back_drops_nothing() {
    let (_dir, node, group, _peer) = connected().await;
    write(
        &node,
        &format!(
            "INSERT INTO a2a_context (adapter, group_id, sender, instance, msg_id, entry) \
         VALUES ('a2a', '{group}', 'ac:v0:p', '00', 'm', '{{}}')"
        ),
    );
    write(
        &node,
        "CREATE TRIGGER refuse BEFORE UPDATE ON groups WHEN NEW.status = 'left' \
                  BEGIN SELECT RAISE(ABORT, 'refused'); END",
    );
    let proof = HumanDigest::for_tests(TOKEN);
    let human = proof.admit(TOKEN).unwrap();
    assert!(node.sas_mismatch(&human, &group, None).await.is_err());
    assert_eq!(
        query(&node, "SELECT count(*) FROM a2a_context"),
        [[SqlValue::Integer(1)]]
    );
}

/// The action's future dropped mid-wait (its caller gone, or the node
/// stopping): the mismatch holds. The claim is released, the human told the
/// hand-over wasn't confirmed, and the core's state deleted, without a
/// restart.
#[tokio::test]
async fn an_action_dropped_mid_wait_still_leaves() {
    let (_dir, node, group, mut peer) = connected().await;
    let them = add_peer(&node, &group);
    let proof = HumanDigest::for_tests(TOKEN);
    let human = proof.admit(TOKEN).unwrap();
    {
        let action = node.sas_mismatch(&human, &group, None);
        tokio::pin!(action);
        tokio::select! {
            biased;
            _ = &mut action => panic!("finished before the relay answered"),
            frame = next(&mut peer) => assert_eq!(frame["env"]["kind"], "commit"),
        }
        assert!(pending(&node, &group), "the hand-over waits");
    }
    assert!(!node.sas_state.mismatches.held(&group), "released");
    assert_eq!(ended(&node), [[text("left"), text("sas_mismatch")]]);
    assert_eq!(
        told(&node)["transfer"],
        json!({"new_owner": them, "confirmed": false})
    );
    assert!(!held_by_core(&node, &group), "its keys are gone");
}

/// A kept mismatch that doesn't read ends nothing at the start: the group
/// stays left with the core's state, nothing is told, and once its record
/// reads the next start ends it.
#[tokio::test]
async fn a_kept_mismatch_that_doesnt_read_ends_nothing() {
    let (_dir, node, group, _peer) = connected().await;
    write(&node, "UPDATE groups SET status = 'left'");
    for damaged in ["not json", "[]", "{}", r#"{"transfer": {"new_owner": 7}}"#] {
        write(
            &node,
            &format!(
                "INSERT OR REPLACE INTO kv (key, value) \
                 VALUES ('sas_mismatch/{group}', '{damaged}')"
            ),
        );
        node.finish_mismatches();
        assert!(held_by_core(&node, &group), "{damaged}");
        assert_eq!(
            query(
                &node,
                "SELECT value FROM kv WHERE key LIKE 'sas_mismatch/%'"
            ),
            [[text(damaged)]],
            "kept"
        );
        assert_eq!(
            query(
                &node,
                "SELECT COUNT(*) FROM events WHERE type = 'sas_mismatch'"
            ),
            [[SqlValue::Integer(0)]],
            "{damaged}"
        );
    }
    write(
        &node,
        &format!(
            "UPDATE kv SET value = '{{\"epoch\": 1, \"transfer\": \
             {{\"new_owner\": \"ac:v0:peer\", \"confirmed\": false}}}}' \
             WHERE key = 'sas_mismatch/{group}'"
        ),
    );
    node.finish_mismatches();
    assert!(!held_by_core(&node, &group));
    assert_eq!(told(&node)["transfer"]["new_owner"], "ac:v0:peer");
}

/// While the hand-over waits, a message the relay sends again erases
/// nothing: the hand-over and the leave after it need the state.
#[tokio::test]
async fn a_repeated_message_leaves_a_waiting_hand_over_its_state() {
    use crate::receive::Dispatching as _;
    let (_dir, node, group, mut peer) = connected().await;
    add_peer(&node, &group);
    node.caught_up(node.link.connections());
    let proof = HumanDigest::for_tests(TOKEN);
    let human = proof.admit(TOKEN).unwrap();
    let (sender, msg_id) = (node.mailbox(), node.try_new_msg_id().unwrap());
    let env = json!({"v": 0, "kind": "application", "group_id": group, "epoch": 1,
        "msg_id": msg_id, "sender": sender, "ct": "bm90IG1scw"});
    write(
        &node,
        &format!(
            "INSERT INTO inbox (sender, msg_id, group_id, state, received_at) \
             VALUES ('{sender}', '{msg_id}', '{group}', 'done', 0)"
        ),
    );
    let relay = async {
        let mut frame = next(&mut peer).await;
        while frame["t"] != "send" {
            frame = next(&mut peer).await;
        }
        node.handle_env(&env).await.unwrap();
        assert!(held_by_core(&node, &group), "during the wait");
        say(
            &peer,
            &json!({"t": "accepted", "msg_id": frame["env"]["msg_id"]}),
        );
    };
    let (answer, ()) = tokio::join!(node.sas_mismatch(&human, &group, Some("r1")), relay);
    answer.unwrap();
    assert_eq!(told(&node)["transfer"]["confirmed"], json!(true));
    assert!(held_by_core(&node, &group), "the leave needs it");
}

/// A message of the group is on its way as the human reports the mismatch,
/// and the relay answers it "not now" while the hand-over waits for its own
/// answer: the hand-over's commit, which no outbox row holds, is left alone,
/// lands, and this instance's leave starts.
#[tokio::test]
async fn a_message_refused_during_the_hand_over_leaves_its_commit_alone() {
    use crate::node::outbox::tests::{queue, step};
    let (_dir, node, group, mut peer) = connected().await;
    let them = add_peer(&node, &group);
    queue(&node, &group);
    let proof = HumanDigest::for_tests(TOKEN);
    let human = proof.admit(TOKEN).unwrap();
    let (sent, reported) = tokio::sync::oneshot::channel();
    let (settled, message_over) = tokio::sync::oneshot::channel();
    let outbox = async {
        step(&node).await;
        settled.send(()).unwrap();
    };
    let action = async {
        reported.await.unwrap();
        node.sas_mismatch(&human, &group, None).await
    };
    let relay = async {
        let message = next(&mut peer).await;
        assert_eq!(message["env"]["kind"], "application");
        sent.send(()).unwrap();
        let commit = next(&mut peer).await;
        assert_eq!(commit["env"]["kind"], "commit");
        say(
            &peer,
            &json!({"t": "error", "msg_id": message["env"]["msg_id"], "code": "internal", "detail": ""}),
        );
        message_over.await.unwrap();
        say(
            &peer,
            &json!({"t": "accepted", "msg_id": commit["env"]["msg_id"]}),
        );
    };
    let ((), answer, ()) = tokio::join!(outbox, action, relay);
    assert_eq!(Value::from(&answer.unwrap()), json!({"status": "left"}));
    let landed = (told(&node)["transfer"].clone(), leaving(&node));
    assert_eq!(
        landed,
        (json!({"new_owner": them, "confirmed": true}), true),
        "the relay took the hand-over"
    );
}
