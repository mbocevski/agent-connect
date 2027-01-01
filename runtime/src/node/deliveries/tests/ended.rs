//! Messages that wait for the human, or for the group to be verified, when
//! the group ends for this instance (SPEC §10.4): the human still decides,
//! whether it was removed or left.

use super::gone::{
    NONE, STAYS, device, end, events, number, verified_group, waits, waits_as, wake,
};
use super::*;
use crate::admissions::Instance;
use crate::store::{knockers, trust};

/// [`verified_group`], as the store knows its policy.
fn asks_for_verified() -> (tempfile::TempDir, Arc<Native>, String, Arc<ManualTimer>) {
    let all = verified_group();
    let policy = "UPDATE groups SET policy = '{\"require_verified\": true}'";
    write(&all.1, policy, &[]);
    all
}

/// A message held because of `require_approval`; its hold.
fn held(node: &Native, group: &str, msg_id: &str) -> String {
    let delivery = record(node, group, (msg_id, "held"), "a2a.message", "{}", &[]);
    node.transact(None, |t| {
        crate::node::holds::hold_inbound(t, group, (PEER, msg_id), &delivery, 10)
    })
    .unwrap();
    hold_of(node, msg_id)
}

fn hold_of(node: &Native, msg_id: &str) -> String {
    let sql = format!("SELECT hold_id FROM held WHERE msg_id = '{msg_id}'");
    match &query(node, &sql)[..] {
        [row] => match &row[0] {
            SqlValue::Text(id) => id.clone(),
            other => panic!("{other:?}"),
        },
        rows => panic!("{} holds", rows.len()),
    }
}

/// The human's list of held messages.
fn listed(node: &Native) -> serde_json::Value {
    let digest = crate::tokens::HumanDigest::for_tests("t");
    let human = digest.admit("t").unwrap();
    serde_json::Value::from(&node.held_messages(&human, None).unwrap())
}

/// The code that the approval of `hold_id` is refused with.
fn refused(node: &Native, hold_id: &str) -> String {
    let digest = crate::tokens::HumanDigest::for_tests("t");
    let human = digest.admit("t").unwrap();
    node.approve_message(&human, hold_id).unwrap_err().code
}

/// The peer's connection by a rule, ending for `ending`, of `instances`.
fn connected(
    node: &Native,
    group: &str,
    ending: Option<&str>,
    instances: Option<&str>,
    ended_at: Option<i64>,
) {
    node.tx(|tx| {
        let row = trust::AutoConnection {
            group_id: group.into(),
            identity: PEER.into(),
            rule: "rule-a".into(),
            anchor: "pinned".into(),
            via: "knock".into(),
            request_id: "r-1".into(),
            rule_hash: "h".into(),
            ..trust::AutoConnection::default()
        };
        trust::add_auto(tx, &row).map(drop)
    })
    .unwrap();
    let or_null = |v: Option<&str>| v.map_or(SqlValue::Null, text);
    write(
        node,
        "UPDATE auto_connections SET ending = ?, instances = ?, ended_at = ?",
        &[
            or_null(ending),
            or_null(instances),
            ended_at.map_or(SqlValue::Null, SqlValue::Integer),
        ],
    );
}

/// What waited in a group that asked for verified members becomes a held
/// message when the group ends. Nothing goes to the agent before the human
/// approves it, also after the adapters start again, and then it goes once,
/// as from a sender that isn't verified.
#[tokio::test(flavor = "current_thread")]
async fn a_waiting_message_is_held_when_the_group_ends() {
    for removed in [true, false] {
        let (_dir, node, group, _timer) = asks_for_verified();
        waits(&node, &group, &device(PEER, STAYS), "m-1", "{}");
        waits_as(
            &node,
            &group,
            &device(PEER, STAYS),
            "c-1",
            ("control.leave", "{}"),
        );
        end(&node, &group, removed).await;
        assert_eq!(state(&node, "m-1"), "held", "removed: {removed}");
        assert_eq!(state(&node, "c-1"), "dropped");
        let told = events(&node, "message_held");
        assert_eq!(told.len(), 1);
        assert_eq!(told[0]["msg_id"], "m-1");
        assert_eq!(events(&node, "held_dropped"), NONE);
        let shown = listed(&node);
        assert_eq!(shown[0]["hold_id"], told[0]["hold_id"]);
        assert_eq!(shown[0]["group_ended"], true);

        let a = Recorder::new("a", Mode::Ack);
        start(&node, &[&a], &["a"]);
        wake(&node).await;
        assert_eq!(a.calls.load(Ordering::SeqCst), 0, "not before the approval");
        approve(&node, told[0]["hold_id"].as_str().unwrap());
        wake(&node).await;
        assert_eq!(a.msg_ids(), ["m-1"], "removed: {removed}");
        let verified = field(&a.seen()[0], &["sender", "verified"]).cloned();
        assert_eq!(verified, Some(Json::Bool(false)));
        assert_eq!(state(&node, "m-1"), "done");
        assert_eq!(events(&node, "message_held").len(), 1);
    }
}

/// A message that is held already stays so, with the time it had, and is the
/// human's to approve, whatever the group asked for. An approval says nothing
/// about the others.
#[tokio::test(flavor = "current_thread")]
async fn a_held_message_stays_held_when_the_group_ends() {
    for asks in [true, false] {
        for removed in [true, false] {
            let (_dir, node, group, _timer) = if asks { asks_for_verified() } else { opened() };
            let hold = held(&node, &group, "m-1");
            held(&node, &group, "m-2");
            let times = "SELECT hold_id, created_at, expires_at FROM held ORDER BY hold_id";
            let before = query(&node, times);
            end(&node, &group, removed).await;
            assert_eq!(query(&node, times), before);
            assert_eq!(events(&node, "message_held").len(), 2, "asked once each");
            let a = Recorder::new("a", Mode::Ack);
            start(&node, &[&a], &["a"]);
            settle().await;
            assert_eq!(a.calls.load(Ordering::SeqCst), 0);
            approve(&node, &hold);
            wake(&node).await;
            assert_eq!(a.msg_ids(), ["m-1"], "asks: {asks}, removed: {removed}");
            assert_eq!(state(&node, "m-2"), "held");
            // Of a group that is gone, there is nothing to answer in.
            let kept = "SELECT COUNT(*) FROM kv WHERE key LIKE 'trigger_%'";
            assert_eq!(number(&node, kept), 0);
        }
    }
}

/// Rejected, or left until its time is over: the message goes, and nothing of
/// it stays.
#[tokio::test(flavor = "current_thread")]
async fn a_message_not_approved_goes_after_the_groups_end() {
    let (_dir, node, group, timer) = asks_for_verified();
    waits(&node, &group, &device(PEER, STAYS), "m-1", "{}");
    waits(&node, &group, &device(PEER, STAYS), "m-2", "{}");
    end(&node, &group, true).await;
    let digest = crate::tokens::HumanDigest::for_tests("t");
    let human = digest.admit("t").unwrap();
    node.reject_message(&human, &hold_of(&node, "m-1")).unwrap();
    assert_eq!(state(&node, "m-1"), "dropped");
    timer.advance(Duration::from_hours(1));
    node.expire_held().unwrap();
    assert_eq!(state(&node, "m-2"), "dropped");
    assert_eq!(events(&node, "held_expired").len(), 1);
    let left = "SELECT COUNT(*) FROM inbox WHERE delivery IS NOT NULL";
    assert_eq!(number(&node, left), 0);
}

/// An approval is refused while the sender, who is in no group with this
/// instance any more, is blocked. The message stays, to be decided on.
#[tokio::test(flavor = "current_thread")]
async fn a_blocked_senders_message_is_not_approved_after_the_groups_end() {
    let (_dir, node, group, _timer) = asks_for_verified();
    waits(&node, &group, &device(PEER, STAYS), "m-1", "{}");
    end(&node, &group, true).await;
    let hold = hold_of(&node, "m-1");
    node.tx(|tx| knockers::block(tx, PEER, 1)).unwrap();
    assert_eq!(refused(&node, &hold), "blocked");
    assert_eq!(state(&node, "m-1"), "held");
    node.tx(|tx| knockers::unblock(tx, PEER)).unwrap();
    approve(&node, &hold);
    assert_eq!(state(&node, "m-1"), "pending");
}

/// Nor is one approved that came over a connection which was ended: before the
/// group's end or after it.
#[tokio::test(flavor = "current_thread")]
async fn a_message_over_an_ended_connection_is_not_approved() {
    for (group_ends, instances) in [(true, None), (false, None), (true, Some(r#"["00"]"#))] {
        let (_dir, node, group, _timer) = asks_for_verified();
        let hold = held(&node, &group, "m-1");
        connected(&node, &group, Some("revoked"), instances, Some(1));
        set_member(&node, &group, &serde_json::Value::Null);
        if group_ends {
            end(&node, &group, true).await;
        }
        assert_eq!(refused(&node, &hold), "connection_ended");
        assert_eq!(state(&node, "m-1"), "held");
    }
    // Another instance of the identity, which the connection didn't bring in.
    let (_dir, node, group, _timer) = asks_for_verified();
    let hold = held(&node, &group, "m-1");
    connected(&node, &group, Some("revoked"), Some(r#"["11"]"#), Some(1));
    end(&node, &group, true).await;
    approve(&node, &hold);
    assert_eq!(state(&node, "m-1"), "pending");
}

/// While a connection is being ended, the group ends: nothing that came over
/// it is kept for later, held or not.
#[tokio::test(flavor = "current_thread")]
async fn what_came_over_an_ending_connection_goes_with_the_group() {
    for asks in [true, false] {
        let (_dir, node, group, _timer) = if asks { asks_for_verified() } else { opened() };
        held(&node, &group, "m-held");
        waits(&node, &group, &device(PEER, STAYS), "m-waits", "{}");
        waits(
            &node,
            &group,
            &device("ac:v0:other", "mb-o"),
            "m-other",
            "{}",
        );
        connected(&node, &group, Some("revoked"), None, None);
        end(&node, &group, true).await;
        assert_eq!(state(&node, "m-held"), "dropped", "asks: {asks}");
        assert_eq!(state(&node, "m-waits"), "dropped", "asks: {asks}");
        let other = if asks { "held" } else { "pending" };
        assert_eq!(state(&node, "m-other"), other);
        let audited = "SELECT COUNT(*) FROM audit WHERE msg_id = 'm-waits' \
                       AND reason = 'connection_ending'";
        assert_eq!(number(&node, audited), 1);
    }
}

/// The limits of the group count when it ends too.
#[tokio::test(flavor = "current_thread")]
async fn no_more_is_held_at_the_end_than_the_group_allows() {
    let (_dir, node, group, _timer) = asks_for_verified();
    let limits = serde_json::json!({"max_held_per_sender": 1});
    node.tx(|tx| {
        crate::store::policy::set_safety_overrides(tx, &group, limits.as_object().unwrap())
    })
    .unwrap();
    for id in ["m-1", "m-2", "m-3"] {
        waits(&node, &group, &device(PEER, STAYS), id, "{}");
    }
    end(&node, &group, true).await;
    assert_eq!(state(&node, "m-1"), "held");
    assert_eq!(state(&node, "m-3"), "dropped");
    assert_eq!(events(&node, "held_dropped")[0]["count"], 2);
}

/// A group that ended before this was so: what still waits in it is held at
/// the next look, and handed out only once approved.
#[tokio::test(flavor = "current_thread")]
async fn what_waits_in_a_group_that_ended_earlier_is_held() {
    let (_dir, node, group, _timer) = asks_for_verified();
    waits(&node, &group, &device(PEER, STAYS), "m-1", "{}");
    write(&node, "UPDATE groups SET status = 'removed'", &[]);
    for table in ["members", "admissions"] {
        write(&node, &format!("DELETE FROM {table}"), &[]);
    }
    let a = Recorder::new("a", Mode::Ack);
    start(&node, &[&a], &["a"]);
    settle().await;
    assert_eq!(state(&node, "m-1"), "held");
    assert_eq!(a.calls.load(Ordering::SeqCst), 0);
    approve(&node, &hold_of(&node, "m-1"));
    wake(&node).await;
    assert_eq!(a.msg_ids(), ["m-1"]);
}

/// Codes that differ: nothing from the group can be approved from then on,
/// neither what was held before nor what waited, also once the group is
/// active again.
#[tokio::test(flavor = "current_thread")]
async fn nothing_is_approved_after_codes_that_differ() {
    for asks in [true, false] {
        let (_dir, node, group, _timer) = if asks { asks_for_verified() } else { opened() };
        let hold = held(&node, &group, "m-1");
        waits(&node, &group, &device(PEER, STAYS), "m-2", "{}");
        let digest = crate::tokens::HumanDigest::for_tests("t");
        let human = digest.admit("t").unwrap();
        // The report is recorded before a hand-over is waited for.
        tokio::select! {
            told = node.sas_mismatch(&human, &group, None) => { told.unwrap(); }
            () = settle() => {}
        }
        assert_eq!(listed(&node), serde_json::json!([]), "asks: {asks}");
        let audited = "SELECT decision FROM audit WHERE msg_id = 'm-1' AND reason = 'sas_mismatch'";
        assert_eq!(query(&node, audited), [[SqlValue::Text("dropped".into())]]);
        for back in [false, true] {
            if back {
                write(
                    &node,
                    "UPDATE groups SET status = 'active', policy = '{}'",
                    &[],
                );
            }
            assert_eq!(refused(&node, &hold), "not_found", "back: {back}");
            assert_eq!(state(&node, "m-1"), "dropped");
            assert_eq!(state(&node, "m-2"), "dropped");
        }
    }
}

/// A message that the adapter had in hand as the group ended: once it has
/// taken it, the human isn't asked about it any more. One that waited behind
/// it stays theirs.
#[tokio::test(flavor = "current_thread")]
async fn a_message_in_hand_as_the_group_ends_isnt_asked_about() {
    let (_dir, node, group, _timer) = asks_for_verified();
    waits(&node, &group, &device(PEER, STAYS), "m-1", "{}");
    waits(&node, &group, &device(PEER, STAYS), "m-2", "{}");
    let a = Recorder::new("a", Mode::Ack);
    a.go.send_replace(false);
    start(&node, &[&a], &["a"]);
    settle().await;
    assert_eq!(a.msg_ids(), ["m-1"], "in hand");
    end(&node, &group, true).await;
    let hold = hold_of(&node, "m-1");
    a.go.send_replace(true);
    settle().await;
    wake(&node).await;
    assert_eq!(state(&node, "m-1"), "done");
    assert_eq!(refused(&node, &hold), "not_found");
    let shown = listed(&node);
    assert_eq!(shown.as_array().unwrap().len(), 1);
    assert_eq!(shown[0]["msg_id"], "m-2");
    assert_eq!(a.msg_ids(), ["m-1"]);
}

/// Codes that differ, said once the group has ended: what still waits goes
/// then, held or queued, and nothing starts to leave it.
#[tokio::test(flavor = "current_thread")]
async fn codes_that_differ_after_the_groups_end_drop_what_waits() {
    for removed in [true, false] {
        let (_dir, node, group, _timer) = opened();
        let hold = held(&node, &group, "m-1");
        waits(&node, &group, &device(PEER, STAYS), "m-2", "{}");
        end(&node, &group, removed).await;
        assert_eq!(state(&node, "m-1"), "held", "removed: {removed}");
        assert_eq!(state(&node, "m-2"), "pending");
        let status = query(&node, "SELECT status FROM groups");
        let digest = crate::tokens::HumanDigest::for_tests("t");
        let human = digest.admit("t").unwrap();
        for _twice in 0..2 {
            let told = node.sas_mismatch(&human, &group, None).await.unwrap();
            assert_eq!(serde_json::Value::from(&told)["status"], "left");
            assert_eq!(state(&node, "m-1"), "dropped");
            assert_eq!(state(&node, "m-2"), "dropped");
            assert_eq!(refused(&node, &hold), "not_found");
            assert_eq!(query(&node, "SELECT status FROM groups"), status);
        }
        let unknown = node.sas_mismatch(&human, "bm8tc3VjaC1ncm91cA", None).await;
        assert_eq!(unknown.unwrap_err().code, "not_found");
    }
}

/// A message of the peer's that the core has opened, as its envelope and its
/// event.
fn arrives(group: &str, msg_id: &str) -> (serde_json::Value, serde_json::Value) {
    let instance = "00000000000000aa";
    let inner = serde_json::json!({
        "v": 0, "seq": 1, "sender": PEER, "instance_id": instance, "to": ["*"],
        "hop": 0, "origin": "human", "kind": "a2a.message",
        "body": {"message": {"messageId": msg_id, "role": "ROLE_USER", "parts": [{"text": "hi"}]}},
    });
    let env = serde_json::json!({
        "v": 0, "kind": "application", "group_id": group, "epoch": 0,
        "msg_id": msg_id, "sender": "mb-peer", "ct": "AA",
    });
    let event = serde_json::json!({
        "type": "application", "epoch": 0,
        "plaintext": agentconnect_core::encoding::b64(inner.to_string().as_bytes()),
        "sender": {"identity": PEER, "instance_id_hex": instance, "mailbox_id": "mb-peer"},
    });
    (env, event)
}

/// The human reports that short codes differ. The leave it starts isn't
/// waited for.
async fn codes_differ(node: &Arc<Native>, group: &str) {
    let digest = crate::tokens::HumanDigest::for_tests("t");
    let human = digest.admit("t").unwrap();
    tokio::select! {
        told = node.sas_mismatch(&human, group, None) => { told.unwrap(); }
        () = settle() => {}
    }
}

/// A message that couldn't be saved is tried again. Once the group has ended
/// meanwhile, nobody gets it.
#[tokio::test(flavor = "current_thread")]
async fn a_message_saved_only_after_the_groups_end_is_dropped() {
    for ends in ["codes differ", "removed", "left"] {
        let (_dir, node, group, _timer) = opened();
        let (env, event) = arrives(&group, "m-late");
        write(
            &node,
            "CREATE TRIGGER full BEFORE INSERT ON inbox BEGIN SELECT RAISE(ABORT, 'full'); END",
            &[],
        );
        crate::receive::finish(&*node, &env, &event, false, "receive")
            .await
            .unwrap_err();
        write(&node, "DROP TRIGGER full", &[]);
        assert_eq!(number(&node, "SELECT count(*) FROM inbox"), 0);
        match ends {
            "codes differ" => codes_differ(&node, &group).await,
            ends => end(&node, &group, ends == "removed").await,
        }
        crate::receive::finish(&*node, &env, &event, false, "receive")
            .await
            .unwrap();
        assert_eq!(state(&node, "m-late"), "dropped", "{ends}");
    }
}

/// The group ends on another thread after the message's step found it active:
/// the step sees it in its own transaction, and nobody gets the message.
#[tokio::test(flavor = "current_thread")]
async fn a_message_whose_group_ends_as_it_is_saved_is_dropped() {
    for ends in ["codes differ", "removed", "left"] {
        let (_dir, node, group, _timer) = opened();
        let (env, event) = arrives(&group, "m-late");
        match ends {
            "codes differ" => codes_differ(&node, &group).await,
            ends => end(&node, &group, ends == "removed").await,
        }
        let applied = node.apply_effects("receive", &env, &event, true);
        assert_eq!(applied.unwrap(), "dropped", "{ends}");
        assert_eq!(state(&node, "m-late"), "dropped", "{ends}");
        assert_eq!(listed(&node).as_array().unwrap().len(), 0, "{ends}");
    }
}

/// A group that was out of sync when it ended: what waits is the human's to
/// decide, whatever the group's rules were.
#[tokio::test(flavor = "current_thread")]
async fn a_group_that_ends_out_of_sync_holds_what_waits() {
    for removed in [true, false] {
        let (_dir, node, group, _timer) = opened();
        waits(&node, &group, &device(PEER, STAYS), "m-1", "{}");
        write(&node, "UPDATE groups SET out_of_sync = 1", &[]);
        let a = Recorder::new("a", Mode::Ack);
        end(&node, &group, removed).await;
        start(&node, &[&a], &["a"]);
        settle().await;
        assert_eq!(a.calls.load(Ordering::SeqCst), 0, "removed: {removed}");
        assert_eq!(state(&node, "m-1"), "held");
        approve(&node, &hold_of(&node, "m-1"));
        wake(&node).await;
        assert_eq!(a.msg_ids(), ["m-1"]);
    }
}

/// The human approved a message after the group's end, and this instance
/// joins the group again before the agent got it: the group's rules as they
/// are then decide, and the approval from before doesn't count for a sender
/// who isn't in it.
#[tokio::test(flavor = "current_thread")]
async fn an_approval_from_before_doesnt_count_in_the_group_joined_again() {
    let (_dir, node, group, _timer) = verified_group();
    let hold = held(&node, &group, "m-1");
    let known = node
        .tx(|tx| crate::store::admissions::load(tx, &group))
        .unwrap();
    // Not `end`: the core forgets the group with it, and the join needs it.
    write(&node, "UPDATE groups SET status = 'removed'", &[]);
    approve(&node, &hold);
    assert_eq!(state(&node, "m-1"), "pending");
    node.transact(None, |t| {
        let host = crate::node::groups::GroupsHost::new(t);
        let back = crate::groups::rejoin::rejoined(&host, &group, "Again", "");
        crate::node::apply::run_to_end(back).unwrap().unwrap();
        Ok(())
    })
    .unwrap();
    let a = Recorder::new("a", Mode::Ack);
    start(&node, &[&a], &["a"]);
    settle().await;
    assert_eq!(a.calls.load(Ordering::SeqCst), 0);
    assert_eq!(state(&node, "m-1"), "pending", "nobody is verified yet");
    // Everybody who is in it now is; the sender isn't in it.
    node.tx(|tx| crate::store::admissions::save(tx, &group, &known))
        .unwrap();
    set_member(
        &node,
        &group,
        &serde_json::json!([
            {"instance_id": format!("id-{STAYS}"), "mailbox_id": STAYS, "confirmed": true}
        ]),
    );
    wake(&node).await;
    assert_eq!(a.calls.load(Ordering::SeqCst), 0);
    assert_eq!(state(&node, "m-1"), "held", "asked about once more");
    let waits = "SELECT count(*) FROM held WHERE status = 'pending' AND msg_id = 'm-1'";
    assert_eq!(number(&node, waits), 1);
}

/// A held message says of the device that sent it what its delivery will say.
/// Another device of the member can have the same id, so the mailbox of the
/// message's row decides.
#[tokio::test(flavor = "current_thread")]
async fn a_held_message_says_which_device_sent_it() {
    let (_dir, node, group, _timer) = verified_group();
    held(&node, &group, "m-1");
    let id = format!("id-{STAYS}");
    write(&node, "UPDATE held SET instance = ?", &[text(&id)]);
    let from = |mailbox: &str| {
        write(&node, "UPDATE inbox SET sender = ?", &[text(mailbox)]);
        let item = listed(&node)[0].clone();
        [
            "display_name",
            "verified",
            "trust",
            "new_since_verified",
            "device_gone",
        ]
        .map(|key| item[key].clone())
    };
    let is = |said: serde_json::Value| -> [serde_json::Value; 5] {
        said.as_array().unwrap().clone().try_into().unwrap()
    };
    let (yes, no) = (true, false);
    let real = is(serde_json::json!(["Peer", yes, "verified", no, no]));
    assert_eq!(from(STAYS), real);
    let gone = is(serde_json::json!(["Peer", no, "unverified", null, yes]));
    assert_eq!(from("mb-copy"), gone);
    let copy = Instance {
        mailbox_id: "mb-copy".into(),
        ..device(PEER, STAYS)
    };
    crate::node::test_support::let_in(&node, &group, &copy, false);
    let there = is(serde_json::json!(["Peer", no, "unverified", yes, no]));
    assert_eq!(from("mb-copy"), there);

    // Of somebody who is no member any more, the name that the message has.
    write(
        &node,
        "DELETE FROM members WHERE identity = ?",
        &[text(PEER)],
    );
    let named = "UPDATE inbox SET delivery = json_set(delivery, '$.sender.display_name', 'Old')";
    write(&node, named, &[]);
    assert_eq!(from("mb-other")[0], "Old");
    // A row that can't be read hides no message, and nothing is claimed of it.
    write(&node, "UPDATE inbox SET delivery = '{'", &[]);
    let unknown = is(serde_json::json!([null, no, "unverified", no, no]));
    assert_eq!(from(STAYS), unknown);
}
