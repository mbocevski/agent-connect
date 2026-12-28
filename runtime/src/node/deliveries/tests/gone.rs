//! Messages that waited for the group to be verified, and whose sender's
//! device left it meanwhile (SPEC §10.4): the human decides, and nothing
//! behind them waits.

use super::*;
use crate::admissions::{Change, Instance};

const STAYS: &str = "mb-stays";
const NONE: [serde_json::Value; 0] = [];

fn device(identity: &str, mailbox: &str) -> Instance {
    Instance {
        identity: identity.into(),
        instance_id: format!("id-{mailbox}"),
        mailbox_id: mailbox.into(),
    }
}

/// A group that asks for verified members, with the peer's device
/// [`STAYS`], confirmed, in it.
fn verified_group() -> (tempfile::TempDir, Arc<Native>, String, Arc<ManualTimer>) {
    let (dir, node, group, timer) = opened();
    require_verified(&node, &group);
    set_member(
        &node,
        &group,
        &serde_json::json!([
            {"instance_id": format!("id-{STAYS}"), "mailbox_id": STAYS, "confirmed": true}
        ]),
    );
    (dir, node, group, timer)
}

/// The peer's leaves, as a commit's refresh writes them before anything is
/// said about who is confirmed.
fn leaves(node: &Native, of: &[&Instance]) {
    let all: Vec<_> = of
        .iter()
        .map(|i| serde_json::json!({"instance_id": i.instance_id, "mailbox_id": i.mailbox_id}))
        .collect();
    write(
        node,
        "UPDATE members SET instances = ? WHERE identity = ?",
        &[text(&serde_json::Value::from(all).to_string()), text(PEER)],
    );
}

/// `of` is removed from the group, by this instance.
fn remove(node: &Native, group: &str, of: &Instance) {
    node.tx(|tx| {
        let mut known = crate::store::admissions::load(tx, group)?;
        let me = known.all()[0].instance.clone();
        let change = Change {
            epoch: 9,
            committer: &me,
            added: &[],
            removed: std::slice::from_ref(of),
            left: &[],
            returned: &[],
        };
        known.settle(&change, &me);
        crate::store::admissions::save(tx, group, &known)
    })
    .unwrap();
}

/// A waiting message `msg_id` from `of`.
fn waits(node: &Native, group: &str, of: &Instance, msg_id: &str, body: &str) {
    waits_as(node, group, of, msg_id, ("a2a.message", body));
}

/// [`waits`], of another kind.
fn waits_as(node: &Native, group: &str, of: &Instance, msg_id: &str, (kind, body): (&str, &str)) {
    // Recorded under an id of its own first: two devices may use one id.
    record(node, group, ("new", "pending"), kind, body, &[]);
    write(
        node,
        "UPDATE inbox SET msg_id = ?1, sender = ?2, delivery = json_set(delivery, \
         '$.msg_id', ?1, '$.sender.identity', ?3, '$.sender.instance_id', ?4) \
         WHERE msg_id = 'new'",
        &[
            text(msg_id),
            text(&of.mailbox_id),
            text(&of.identity),
            text(&of.instance_id),
        ],
    );
}

fn events(node: &Native, kind: &str) -> Vec<serde_json::Value> {
    let sql = format!("SELECT data FROM events WHERE type = '{kind}' ORDER BY seq");
    query(node, &sql)
        .into_iter()
        .map(|r| match &r[0] {
            SqlValue::Text(s) => serde_json::from_str(s).unwrap(),
            other => panic!("{other:?}"),
        })
        .collect()
}

fn number(node: &Native, sql: &str) -> i64 {
    match query(node, sql)[0][0] {
        SqlValue::Integer(n) => n,
        ref other => panic!("{other:?}"),
    }
}

async fn wake(node: &Arc<Native>) {
    crate::settle::Settle::wake_delivery(&**node);
    settle().await;
}

/// The message of a device that is gone is held, and the one behind it goes
/// out. The human's release hands it over once, as not verified, without
/// setting off again what its arrival did.
#[tokio::test(flavor = "current_thread")]
async fn a_message_of_a_device_that_is_gone_is_held_and_the_next_goes_out() {
    let (_dir, node, group, _timer) = verified_group();
    let on = serde_json::json!({"transcript": true});
    node.tx(|tx| crate::store::policy::set_safety_overrides(tx, &group, on.as_object().unwrap()))
        .unwrap();
    let gone = device(PEER, "mb-gone");
    crate::node::test_support::let_in(&node, &group, &gone, true);
    waits(&node, &group, &gone, "m-gone", "{}");
    waits(&node, &group, &device(PEER, STAYS), "m-next", "{}");
    remove(&node, &group, &gone);
    let a = Recorder::new("a", Mode::Ack);
    start(&node, &[&a], &["a"]);
    settle().await;
    assert_eq!(a.msg_ids(), ["m-next"]);
    assert_eq!(state(&node, "m-gone"), "held");
    let told = events(&node, "message_held");
    assert_eq!(told.len(), 1);
    assert_eq!(told[0]["reason"], "device_gone");
    assert_eq!(told[0]["sender"], PEER);
    assert_eq!(events(&node, "held_dropped"), NONE);
    // The human's list says why it waits.
    let digest = crate::tokens::HumanDigest::for_tests("t");
    let human = digest.admit("t").unwrap();
    let listed = serde_json::Value::from(&node.held_messages(&human, None).unwrap());
    assert_eq!(listed[0]["hold_id"], told[0]["hold_id"]);
    assert_eq!(listed[0]["reason"], "device_gone");

    approve(&node, told[0]["hold_id"].as_str().unwrap());
    wake(&node).await;
    assert_eq!(a.msg_ids(), ["m-next", "m-gone"]);
    let seen = a.seen().pop().unwrap();
    assert_eq!(
        field(&seen, &["sender", "verified"]),
        Some(&Json::Bool(false))
    );
    assert_eq!(number(&node, "SELECT COUNT(*) FROM transcript"), 0);
    let triggers = "SELECT COUNT(*) FROM kv WHERE key LIKE 'trigger_%'";
    assert_eq!(number(&node, triggers), 0);
    wake(&node).await;
    assert_eq!(a.msg_ids().len(), 2, "once");
    assert_eq!(events(&node, "message_held").len(), 1);
}

/// A control of a device that is gone, or its card, isn't put before the
/// human: it goes with an audit row, and takes no place from its messages.
#[tokio::test(flavor = "current_thread")]
async fn a_control_of_a_device_that_is_gone_is_dropped() {
    let (_dir, node, group, _timer) = verified_group();
    let gone = device(PEER, "mb-gone");
    for n in 0..21 {
        let id = format!("c-{n}");
        waits_as(&node, &group, &gone, &id, ("control.leave", "{}"));
    }
    waits_as(&node, &group, &gone, "card", ("a2a.agent_card", "{}"));
    let cancel = ("a2a.task_cancel", r#"{"id": "t"}"#);
    waits_as(&node, &group, &gone, "m-cancel", cancel);
    waits(&node, &group, &device(PEER, STAYS), "m-next", "{}");
    let a = Recorder::new("a", Mode::Ack);
    start(&node, &[&a], &["a"]);
    settle().await;
    assert_eq!(a.msg_ids(), ["m-next"]);
    for id in ["c-0", "c-20", "card"] {
        assert_eq!(state(&node, id), "dropped");
    }
    assert_eq!(state(&node, "m-cancel"), "held");
    assert_eq!(events(&node, "message_held").len(), 1);
    assert_eq!(events(&node, "held_dropped"), NONE);
    let audited = "SELECT COUNT(*) FROM audit WHERE reason = 'device_gone' AND decision = 'drop'";
    assert_eq!(number(&node, audited), 22);
}

/// Without `require_verified`, a device may leave before its message is
/// handed out, as before.
#[tokio::test(flavor = "current_thread")]
async fn a_group_that_asks_for_nothing_holds_nothing_back() {
    let (_dir, node, group, _timer) = opened();
    waits(&node, &group, &device(PEER, "mb-gone"), "m-gone", "{}");
    let a = Recorder::new("a", Mode::Ack);
    start(&node, &[&a], &["a"]);
    settle().await;
    assert_eq!(a.msg_ids(), ["m-gone"]);
    assert_eq!(events(&node, "message_held"), NONE);
}

/// Two devices that are gone used one message id: each message has a hold of
/// its own, and a release of one leaves the other.
#[tokio::test(flavor = "current_thread")]
async fn two_senders_with_one_message_id_have_a_hold_each() {
    let (_dir, node, group, _timer) = verified_group();
    waits(&node, &group, &device(PEER, "mb-1"), "m", "{}");
    waits(&node, &group, &device("ac:v0:other", "mb-2"), "m", "{}");
    let a = Recorder::new("a", Mode::Ack);
    start(&node, &[&a], &["a"]);
    settle().await;
    let told = events(&node, "message_held");
    assert_eq!(told.len(), 2);
    assert_ne!(told[0]["hold_id"], told[1]["hold_id"]);
    approve(&node, told[1]["hold_id"].as_str().unwrap());
    wake(&node).await;
    let seen = a.seen();
    assert_eq!(seen.len(), 1);
    assert_eq!(
        field(&seen[0], &["sender", "identity"]),
        Some(&Json::String("ac:v0:other".into()))
    );
    assert_eq!(
        number(&node, "SELECT COUNT(*) FROM held WHERE status = 'pending'"),
        1
    );
}

/// Over the sender's limit the rest is dropped, with one notice that says
/// how many, and the message of another sender behind them goes out.
#[tokio::test(flavor = "current_thread")]
async fn what_is_over_a_senders_limit_is_dropped_with_one_notice() {
    let (_dir, node, group, _timer) = verified_group();
    let gone = device(PEER, "mb-gone");
    for n in 0..23 {
        waits(&node, &group, &gone, &format!("m-{n}"), "{}");
    }
    waits(&node, &group, &device(PEER, STAYS), "m-next", "{}");
    let a = Recorder::new("a", Mode::Ack);
    start(&node, &[&a], &["a"]);
    settle().await;
    assert_eq!(a.msg_ids(), ["m-next"]);
    assert_eq!(events(&node, "message_held").len(), 20);
    assert_eq!(
        events(&node, "held_dropped"),
        [serde_json::json!({"count": 3, "reason": "device_gone"})]
    );
    assert_eq!(state(&node, "m-19"), "held", "the oldest are the ones kept");
    assert_eq!(state(&node, "m-20"), "dropped");
}

/// Many senders that are gone, each within its own limit, share the
/// group's. They take no place from the messages held for another reason,
/// nor these from them.
#[tokio::test(flavor = "current_thread")]
async fn the_groups_limit_holds_for_all_devices_that_are_gone() {
    let (_dir, node, group, _timer) = verified_group();
    hold(&node, &group, "m-asks");
    for n in 0..104 {
        let from = device(&format!("ac:v0:p{n}"), &format!("mb-{n}"));
        waits(&node, &group, &from, &format!("m-{n}"), "{}");
    }
    let a = Recorder::new("a", Mode::Ack);
    start(&node, &[&a], &["a"]);
    settle().await;
    assert_eq!(number(&node, "SELECT COUNT(*) FROM held"), 101);
    assert_eq!(events(&node, "held_dropped")[0]["count"], 4);
    let load = node
        .tx(|tx| crate::store::held::held_load(tx, &group, "in", "id-mb-1", "ac:v0:p1"))
        .unwrap();
    assert_eq!((load.items, load.from_identity), (1, 0));
}

/// The approval window starts when the message becomes a held one, however
/// long it waited before that.
#[tokio::test(flavor = "current_thread")]
async fn the_window_starts_when_the_message_is_held() {
    let (_dir, node, group, _timer) = verified_group();
    waits(&node, &group, &device(PEER, "mb-gone"), "m-gone", "{}");
    write(&node, "UPDATE inbox SET received_at = 0", &[]);
    let a = Recorder::new("a", Mode::Ack);
    start(&node, &[&a], &["a"]);
    settle().await;
    let ends = events(&node, "message_held")[0]["expires_at"]
        .as_i64()
        .unwrap();
    assert!(ends > node.now_secs());
    node.expire_held().unwrap();
    assert_eq!(state(&node, "m-gone"), "held");
}

/// A release lets the message past the check of its own sender, not past
/// the group's: while another device in it is unconfirmed, it waits.
#[tokio::test(flavor = "current_thread")]
async fn a_released_message_still_waits_for_the_group() {
    let (_dir, node, group, _timer) = verified_group();
    waits(&node, &group, &device(PEER, "mb-gone"), "m-gone", "{}");
    let a = Recorder::new("a", Mode::Ack);
    start(&node, &[&a], &["a"]);
    settle().await;
    let (stays, new) = (device(PEER, STAYS), device(PEER, "mb-new"));
    leaves(&node, &[&stays, &new]);
    crate::node::test_support::let_in(&node, &group, &new, false);
    approve(
        &node,
        events(&node, "message_held")[0]["hold_id"]
            .as_str()
            .unwrap(),
    );
    wake(&node).await;
    assert_eq!(a.calls.load(Ordering::SeqCst), 0, "a device is unconfirmed");
    assert_eq!(state(&node, "m-gone"), "pending");
    leaves(&node, &[&stays]);
    remove(&node, &group, &new);
    wake(&node).await;
    assert_eq!(a.msg_ids(), ["m-gone"]);
}

/// A task's update is held and released on its own: the policy decided about
/// the task when the update arrived, and neither answer changes that.
#[tokio::test(flavor = "current_thread")]
async fn a_release_says_nothing_about_the_task() {
    let (_dir, node, group, _timer) = verified_group();
    let gone = device(PEER, "mb-gone");
    for msg_id in ["m-1", "m-2"] {
        let update = r#"{"taskId": "t-1", "status": {"state": "TASK_STATE_WORKING"}}"#;
        waits_as(&node, &group, &gone, msg_id, ("a2a.task_status", update));
    }
    let a = Recorder::new("a", Mode::Ack);
    start(&node, &[&a], &["a"]);
    settle().await;
    let told = events(&node, "message_held");
    assert_eq!(told.len(), 2);
    approve(&node, told[0]["hold_id"].as_str().unwrap());
    wake(&node).await;
    assert_eq!(a.msg_ids(), ["m-1"]);
    assert_eq!(state(&node, "m-2"), "held");
    assert_eq!(number(&node, "SELECT COUNT(*) FROM task_decisions"), 0);
}

/// The bytes of all that is held for devices that are gone have a limit
/// too, whoever sent them.
#[tokio::test(flavor = "current_thread")]
async fn the_bytes_held_for_devices_that_are_gone_are_limited() {
    let (_dir, node, group, _timer) = verified_group();
    let limit = serde_json::json!({"max_held_bytes": 1500});
    node.tx(|tx| {
        crate::store::policy::set_safety_overrides(tx, &group, limit.as_object().unwrap())
    })
    .unwrap();
    let long = serde_json::json!({"parts": [{"text": "x".repeat(600)}]}).to_string();
    for n in 0..3 {
        let from = device(&format!("ac:v0:p{n}"), &format!("mb-{n}"));
        waits(&node, &group, &from, &format!("m-{n}"), &long);
    }
    let a = Recorder::new("a", Mode::Ack);
    start(&node, &[&a], &["a"]);
    settle().await;
    assert_eq!(events(&node, "message_held").len(), 2);
    assert_eq!(state(&node, "m-2"), "dropped");
}

/// A message whose device is there is checked by itself: the rest of the
/// queue isn't read for it, however long it is. A row that can't be read
/// shows that.
#[tokio::test(flavor = "current_thread")]
async fn a_message_of_a_device_that_is_there_is_checked_alone() {
    let (_dir, node, group, _timer) = verified_group();
    let stays = device(PEER, STAYS);
    waits(&node, &group, &stays, "m-1", "{}");
    waits(&node, &group, &device(PEER, "mb-gone"), "m-2", "{}");
    let checked = |msg_id: &str| {
        let seq = number(
            &node,
            &format!("SELECT seq FROM inbox WHERE msg_id = '{msg_id}'"),
        );
        node.transact(None, |t| crate::node::holds::hold_gone(t, &group, seq))
    };
    let unread = "UPDATE inbox SET delivery = ? WHERE msg_id = 'm-2'";
    let kept = query(&node, "SELECT delivery FROM inbox WHERE msg_id = 'm-2'").remove(0);
    write(&node, unread, &[text("not json")]);
    assert_eq!(checked("m-1").unwrap(), Checked::Passes);
    write(&node, unread, &kept);
    assert_eq!(checked("m-2").unwrap(), Checked::Held);
    assert_eq!(checked("m-2").unwrap(), Checked::Passes, "it is held");
    assert_eq!(state(&node, "m-1"), "pending");
}

/// One adapter has the message in hand when another finds that its device
/// is gone. The first one's answer counts, and a release doesn't hand the
/// message to it again.
#[tokio::test(flavor = "current_thread")]
async fn an_adapter_that_had_the_message_in_hand_gets_it_once() {
    let (_dir, node, group, _timer) = verified_group();
    let gone = device(PEER, "mb-gone");
    crate::node::test_support::let_in(&node, &group, &gone, true);
    waits(&node, &group, &gone, "m-1", "{}");
    waits(&node, &group, &gone, "m-2", "{}");
    let (a, b) = (Recorder::new("a", Mode::Ack), Recorder::new("b", Mode::Ack));
    a.go.send_replace(false);
    b.go.send_replace(false);
    start(&node, &[&a, &b], &["a", "b"]);
    settle().await;
    remove(&node, &group, &gone);
    b.go.send_replace(true);
    settle().await;
    assert_eq!(state(&node, "m-1"), "held");
    a.go.send_replace(true);
    settle().await;
    let held = events(&node, "message_held");
    assert_eq!(held.len(), 2);
    for h in &held {
        approve(&node, h["hold_id"].as_str().unwrap());
    }
    wake(&node).await;
    assert_eq!(a.msg_ids(), ["m-1", "m-2"]);
    assert_eq!(b.msg_ids(), ["m-1", "m-2"]);
    for id in ["m-1", "m-2"] {
        assert_eq!(state(&node, id), "done");
    }
}

/// A message that another step has settled meanwhile isn't looked at, nor is
/// the next one taken for it. One whose content is no more is left alone, and
/// one without a kind is nothing a human could read: it is dropped.
#[tokio::test(flavor = "current_thread")]
async fn only_the_message_asked_about_is_looked_at() {
    let (_dir, node, group, _timer) = verified_group();
    let gone = device(PEER, "mb-gone");
    for id in ["m-settled", "m-empty", "m-odd"] {
        waits(&node, &group, &gone, id, "{}");
    }
    let checked = |msg_id: &str| {
        let seq = number(
            &node,
            &format!("SELECT seq FROM inbox WHERE msg_id = '{msg_id}'"),
        );
        node.transact(None, |t| crate::node::holds::hold_gone(t, &group, seq))
            .unwrap()
    };
    let set = |what: &str, msg_id: &str| {
        write(
            &node,
            &format!("UPDATE inbox SET {what} WHERE msg_id = ?"),
            &[text(msg_id)],
        );
    };
    set("state = 'done'", "m-settled");
    set("delivery = NULL", "m-empty");
    set("delivery = json_remove(delivery, '$.inner.kind')", "m-odd");
    assert_eq!(checked("m-settled"), Checked::Passes);
    assert_eq!(checked("m-empty"), Checked::Passes);
    assert_eq!(state(&node, "m-odd"), "pending", "it wasn't asked about");
    assert_eq!(checked("m-odd"), Checked::Held);
    assert_eq!(state(&node, "m-odd"), "dropped");
    assert_eq!(events(&node, "message_held"), NONE);
}

/// What the delivery is told about the message `msg_id`, once it is past the
/// gate.
fn past_the_gate(node: &Arc<Native>, group: &str, msg_id: &str) -> Checked {
    let host = Host::<NativeTransport, ManualTimer>::new(
        Arc::downgrade(node),
        Adapters::with_config(&[]),
        ClockRef(Arc::clone(&node.clock)),
        node.me(),
        Arc::default(),
    );
    let rows = deliver::Host::pending(&host, group, 10, None, 0).unwrap();
    let row = rows.iter().find(|r| r.msg_id == msg_id).unwrap();
    deliver::Host::hold_if_gone(&host, group, row).unwrap()
}

/// The core has no policy for the group any more, and the store didn't say yet
/// that it has ended: the message sent before is neither held nor handed out.
/// Once the end is stored, it goes out in a group that asked for nothing, and
/// nothing but the end wakes the delivery for it.
#[tokio::test(flavor = "current_thread")]
async fn a_message_waits_until_the_groups_end_is_stored() {
    // No group of the core's.
    const ENDING: &str = "AAAAAAAAAAAAAAAAAAAAAA";
    for removed in [true, false] {
        let (_dir, node, group, _timer) = opened();
        write(
            &node,
            "UPDATE groups SET group_id = ? WHERE group_id = ?",
            &[text(ENDING), text(&group)],
        );
        waits(&node, ENDING, &device(PEER, "mb-peer"), "m-before", "{}");
        let a = Recorder::new("a", Mode::Ack);
        start(&node, &[&a], &["a"]);
        settle().await;
        assert_eq!(past_the_gate(&node, ENDING, "m-before"), Checked::Waits);
        assert_eq!(state(&node, "m-before"), "pending");
        assert_eq!(a.calls.load(Ordering::SeqCst), 0, "no policy, no delivery");

        if removed {
            let env = serde_json::json!({
                "v": 0, "kind": "commit", "group_id": ENDING, "epoch": 1,
                "msg_id": "m-removal", "sender": "mb-peer", "ct": "AA",
            });
            let event = serde_json::json!({
                "type": "removed", "left": [],
                "committer": {"identity": PEER, "instance_id": "00", "mailbox_id": "mb-peer"},
            });
            crate::receive::finish(&*node, &env, &event, false, "receive")
                .await
                .unwrap();
        } else {
            node.transact(None, |t| {
                let host = crate::node::groups::GroupsHost::new(t);
                let left = crate::groups::end_leave(&host, ENDING, 1);
                crate::node::apply::run_to_end(left).unwrap().unwrap();
                Ok(())
            })
            .unwrap();
        }
        settle().await;
        assert_eq!(a.msg_ids(), ["m-before"], "removed: {removed}");
        assert_eq!(events(&node, "message_held"), NONE);
    }
}

/// In a group that asked for verified members, a message that is past the gate
/// when the group ends isn't held: the human couldn't release it. It waits
/// with the group's others.
#[tokio::test(flavor = "current_thread")]
async fn nothing_is_held_that_nobody_can_release() {
    let (_dir, node, group, _timer) = verified_group();
    waits(&node, &group, &device(PEER, "mb-gone"), "m-gone", "{}");
    write(
        &node,
        "UPDATE groups SET status = 'removed', policy = '{\"require_verified\": true}'",
        &[],
    );
    assert_eq!(past_the_gate(&node, &group, "m-gone"), Checked::Waits);
    // The end is stored after the group was read as active.
    let seq = number(&node, "SELECT seq FROM inbox WHERE msg_id = 'm-gone'");
    let checked = node.transact(None, |t| crate::node::holds::hold_gone(t, &group, seq));
    assert_eq!(checked.unwrap(), Checked::Waits);
    assert_eq!(state(&node, "m-gone"), "pending");
    assert_eq!(events(&node, "message_held"), NONE);
    assert_eq!(number(&node, "SELECT COUNT(*) FROM held"), 0);
}
