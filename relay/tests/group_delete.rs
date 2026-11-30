//! `group.delete` (SPEC §8.2, §8.3): a group's sole remaining member
//! releases it at once, as the idle sweep would after its idle period.

mod common;

use agentconnect_relay::proto::parse_client_frame;
use agentconnect_relay::store::Store;
use agentconnect_relay::{DEFAULT_FRAME_MAX, Relay, SqliteStore};
use common::{Harness, envelope, fresh_id, mailbox_of, signing_key};
use serde_json::{Value, json};

async fn frame_as(relay: &Relay<SqliteStore>, mailbox: &str, frame: &Value) -> Value {
    let parsed = parse_client_frame(&frame.to_string(), DEFAULT_FRAME_MAX).unwrap();
    serde_json::to_value(relay.handle(mailbox, parsed).await.unwrap()).unwrap()
}

fn mailbox(n: u8) -> String {
    mailbox_of(&signing_key(n))
}

async fn create(h: &Harness, who: &str, gid: &str) -> Value {
    frame_as(
        &h.relay,
        who,
        &json!({"t": "group.create", "group_id": gid, "epoch": 0}),
    )
    .await
}

async fn delete(h: &Harness, who: &str, gid: &str) -> Value {
    let frame = json!({"t": "group.delete", "group_id": gid, "msg_id": "del-1"});
    frame_as(&h.relay, who, &frame).await
}

async fn commit(h: &Harness, who: &str, gid: &str, epoch: u64, add: &[&str], remove: &[&str]) {
    let mut env = envelope("commit", Some(gid), Some(epoch), who);
    env["routing"] = json!({"add": add, "remove": remove});
    let r = frame_as(&h.relay, who, &json!({"t": "send", "env": env})).await;
    assert_eq!(r["t"], "accepted", "{r}");
}

async fn exists(h: &Harness, gid: &str) -> bool {
    h.relay.store().get_group(gid).await.unwrap().is_some()
}

#[tokio::test]
async fn the_sole_member_releases_its_group() {
    let h = Harness::start().await;
    let (a, c) = (mailbox(1), mailbox(3));
    let gid = fresh_id();
    assert_eq!(create(&h, &a, &gid).await["t"], "accepted");
    let r = delete(&h, &a, &gid).await;
    assert_eq!(
        (&r["t"], &r["msg_id"]),
        (&json!("accepted"), &json!("del-1")),
        "{r}"
    );
    assert!(!exists(&h, &gid).await);
    // As after the sweep: the group is unknown, and its id free again.
    let env = envelope("application", Some(&gid), Some(0), &a);
    let r = frame_as(&h.relay, &a, &json!({"t": "send", "env": env})).await;
    assert_eq!(r["code"], "unknown_group", "{r}");
    assert_eq!(create(&h, &c, &gid).await["t"], "accepted");
    let metrics = h.relay.metrics().render();
    assert!(
        metrics.contains("agentconnect_relay_groups_released_total 1"),
        "{metrics}"
    );
}

#[tokio::test]
async fn a_repeat_finds_the_group_gone() {
    let h = Harness::start().await;
    let a = mailbox(1);
    let gid = fresh_id();
    assert_eq!(create(&h, &a, &gid).await["t"], "accepted");
    assert_eq!(delete(&h, &a, &gid).await["t"], "accepted");
    // The `accepted` was lost, say: the repeat says the group is gone.
    let r = delete(&h, &a, &gid).await;
    assert_eq!(
        (&r["code"], &r["msg_id"]),
        (&json!("unknown_group"), &json!("del-1")),
        "{r}"
    );
}

#[tokio::test]
async fn a_group_with_another_member_stays() {
    let h = Harness::start().await;
    let (a, b) = (mailbox(1), mailbox(2));
    let gid = fresh_id();
    assert_eq!(create(&h, &a, &gid).await["t"], "accepted");
    commit(&h, &a, &gid, 0, &[&b], &[]).await;
    // b is added but hasn't confirmed its Welcome yet: it counts.
    let r = delete(&h, &a, &gid).await;
    assert_eq!(r["code"], "bad_request", "{r}");
    assert!(exists(&h, &gid).await);
    // Nor may b, while a is in it.
    assert_eq!(delete(&h, &b, &gid).await["code"], "bad_request");
    // Once a's commit removed b, a is alone and may.
    commit(&h, &a, &gid, 1, &[], &[&b]).await;
    assert_eq!(delete(&h, &a, &gid).await["t"], "accepted");
    assert!(!exists(&h, &gid).await);
}

#[tokio::test]
async fn a_non_member_cant_release_a_group() {
    let h = Harness::start().await;
    let (a, c) = (mailbox(1), mailbox(3));
    let gid = fresh_id();
    assert_eq!(create(&h, &a, &gid).await["t"], "accepted");
    assert_eq!(delete(&h, &c, &gid).await["code"], "not_member");
    assert!(exists(&h, &gid).await);
    assert_eq!(delete(&h, &c, &fresh_id()).await["code"], "unknown_group");
}

#[tokio::test]
async fn messages_already_queued_are_still_delivered() {
    // b was removed while away: the commit that removed it must still
    // reach it after a released the group, or b never learns it is out.
    let h = Harness::start().await;
    let (a, b) = (mailbox(1), mailbox(2));
    let gid = fresh_id();
    assert_eq!(create(&h, &a, &gid).await["t"], "accepted");
    commit(&h, &a, &gid, 0, &[&b], &[]).await;
    commit(&h, &a, &gid, 1, &[], &[&b]).await;
    assert_eq!(delete(&h, &a, &gid).await["t"], "accepted");
    let queued = h
        .relay
        .store()
        .pending(&b, 0, 100, u64::MAX, 0)
        .await
        .unwrap();
    // The commit that removed b (the one that added it went to a alone).
    assert_eq!(queued.len(), 1, "{queued:?}");
    let commit: Value = serde_json::from_str(&queued[0].json).unwrap();
    assert_eq!(commit["routing"]["remove"], json!([b]));
}

#[tokio::test]
async fn a_malformed_group_id_is_refused() {
    let h = Harness::start().await;
    let r = delete(&h, &mailbox(1), "not-an-id").await;
    assert_eq!(r["code"], "bad_request", "{r}");
}

#[tokio::test]
async fn a_member_can_make_itself_sole_by_its_hints_and_release_the_group() {
    // A documented residual (SPEC §8.3, §12): the relay's member set comes
    // from commits' routing hints, which any member writes, so b can drop a
    // from it, release the group and register its id again. a's daemon
    // keeps its own record of the group's id and refuses a Welcome for it
    // (SPEC §9.1).
    let h = Harness::start().await;
    let (a, b) = (mailbox(1), mailbox(2));
    let gid = fresh_id();
    assert_eq!(create(&h, &a, &gid).await["t"], "accepted");
    commit(&h, &a, &gid, 0, &[&b], &[]).await;
    commit(&h, &b, &gid, 1, &[], &[&a]).await;
    assert_eq!(delete(&h, &b, &gid).await["t"], "accepted");
    assert_eq!(create(&h, &b, &gid).await["t"], "accepted");
    let env = envelope("application", Some(&gid), Some(0), &a);
    let r = frame_as(&h.relay, &a, &json!({"t": "send", "env": env})).await;
    assert_eq!(r["code"], "not_member", "{r}");
}
