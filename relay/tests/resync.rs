//! The relay's part of a re-sync (ADR-014, SPEC §8.3): forwarding a
//! `resync_request`, its limits, and the commit and Welcome that answer it.

mod common;

use std::time::Duration;

use agentconnect_relay::proto::{MAX_RESYNC_CT, b64_encode, parse_client_frame};
use agentconnect_relay::store::Store;
use agentconnect_relay::{DEFAULT_FRAME_MAX, Limits};
use common::{
    Client, HOST, Harness, auth_frame, commit, envelope, fresh_id, mailbox_of, make_group, queued,
    raw_connect, raw_recv, raw_send, signing_key,
};
use serde_json::{Value, json};

const HOUR: Duration = Duration::from_hours(1);

fn request(c: &Client, gid: &str, epoch: u64) -> Value {
    c.envelope("resync_request", gid, epoch)
}

/// A, B and C at epoch 2, with nothing left to read.
async fn group_of_three(h: &Harness) -> (Client, Client, Client, String) {
    let mut a = h.client(1).await;
    let mut b = h.client(2).await;
    let mut c = h.client(3).await;
    let gid = make_group(&mut a, &[&b, &c]).await;
    let up = commit(&a, &gid, 1, &[], &[]);
    assert_eq!(a.send(&up).await["t"], "accepted");
    for client in [&mut a, &mut b, &mut c] {
        let mut got = String::new();
        while got != up["msg_id"] {
            got = client.deliver().await["msg_id"]
                .as_str()
                .unwrap()
                .to_owned();
            client.ack(&got).await;
        }
        client.ack_and_sync(&[]).await;
    }
    (a, b, c, gid)
}

fn ids(q: &[Value]) -> Vec<&str> {
    q.iter().map(|e| e["msg_id"].as_str().unwrap()).collect()
}

#[tokio::test]
async fn the_relay_says_at_sign_in_that_it_takes_requests() {
    let h = Harness::start().await;
    let mut ws = raw_connect(h.addr).await;
    let challenge = raw_recv(&mut ws).await.unwrap();
    let key = signing_key(1);
    let auth = auth_frame(&key, challenge["nonce"].as_str().unwrap(), HOST);
    raw_send(&mut ws, &auth).await;
    assert_eq!(
        raw_recv(&mut ws).await.unwrap(),
        json!({"t": "ready", "mailbox_id": mailbox_of(&key), "features": ["resync_request", "ping"]})
    );
}

#[tokio::test]
async fn a_request_goes_to_every_other_member_as_it_was_sent() {
    let h = Harness::start().await;
    let (_a, mut b, _c, gid) = group_of_three(&h).await;
    // The relay reads nothing of `ct`: this one is no request at all.
    let mut r = request(&b, &gid, 1);
    r["ct"] = json!(b64_encode(b"\x00not JSON\xff"));
    assert_eq!(
        b.send(&r).await,
        json!({"t": "accepted", "msg_id": r["msg_id"]})
    );
    for other in [1, 3] {
        assert_eq!(queued(&h, other).await, vec![r.clone()], "member {other}");
    }
    assert_eq!(queued(&h, 2).await, Vec::<Value>::new(), "no copy to B");

    // The epoch stays, and the same `msg_id` again goes to nobody.
    let state = h.relay.store().get_group(&gid).await.unwrap().unwrap();
    assert_eq!(state.current_epoch, 2);
    assert_eq!(b.send(&r).await["t"], "accepted");
    assert_eq!(queued(&h, 1).await.len(), 1);
}

#[tokio::test]
async fn a_request_names_an_epoch_before_the_current_one() {
    let h = Harness::start().await;
    let (_a, mut b, _c, gid) = group_of_three(&h).await;
    for epoch in [2, 3, u64::MAX] {
        let r = request(&b, &gid, epoch);
        let answer = b.send(&r).await;
        assert_eq!(answer["code"], "epoch_conflict", "epoch {epoch}");
        assert_eq!(answer["current_epoch"], 2);
        assert_eq!(answer["msg_id"], r["msg_id"]);
    }
    assert_eq!(queued(&h, 1).await, Vec::<Value>::new());
    for epoch in [0, 1] {
        assert_eq!(b.send(&request(&b, &gid, epoch)).await["t"], "accepted");
    }
}

#[tokio::test]
async fn only_a_member_asks() {
    let h = Harness::start().await;
    let (mut a, mut b, _c, gid) = group_of_three(&h).await;
    let mut stranger = h.client(9).await;
    let r = request(&stranger, &gid, 1);
    assert_eq!(stranger.send(&r).await["code"], "not_member");
    let r = request(&b, &fresh_id(), 0);
    assert_eq!(b.send(&r).await["code"], "unknown_group");

    // A removed instance learns that it needs an invite, also once it has
    // used up its requests.
    for _ in 0..10 {
        assert_eq!(b.send(&request(&b, &gid, 1)).await["t"], "accepted");
    }
    let out = commit(&a, &gid, 2, &[], &[&b.mailbox]);
    assert_eq!(a.send(&out).await["t"], "accepted");
    assert_eq!(b.send(&request(&b, &gid, 1)).await["code"], "not_member");
}

#[tokio::test]
async fn a_request_has_only_the_fields_of_its_kind() {
    let h = Harness::start().await;
    let (_a, mut b, _c, gid) = group_of_three(&h).await;
    let mut cases = vec![
        envelope("resync_request", None, Some(1), &b.mailbox),
        envelope("resync_request", Some(&gid), None, &b.mailbox),
    ];
    for (field, value) in [
        ("to", json!([mailbox_of(&signing_key(1))])),
        ("routing", json!({"add": [], "remove": []})),
        ("door_id", json!(fresh_id())),
    ] {
        let mut e = request(&b, &gid, 1);
        e[field] = value;
        cases.push(e);
    }
    for e in cases {
        assert_eq!(b.send(&e).await["code"], "bad_request", "{e}");
    }
    let mut e = request(&b, &gid, 1);
    e["sender"] = json!(mailbox_of(&signing_key(1)));
    assert_eq!(b.send(&e).await["code"], "bad_request");
    assert_eq!(queued(&h, 1).await, Vec::<Value>::new());
}

#[test]
fn a_ct_is_at_most_32_kib() {
    assert_eq!(MAX_RESYNC_CT, 32 * 1024);
    let sender = mailbox_of(&signing_key(1));
    let mut env = envelope("resync_request", Some(&fresh_id()), Some(0), &sender);
    let mut parsed = |len: usize| {
        env["ct"] = json!(b64_encode(&vec![7; len]));
        let frame = json!({"t": "send", "env": env}).to_string();
        parse_client_frame(&frame, DEFAULT_FRAME_MAX).map(|_| ())
    };
    parsed(MAX_RESYNC_CT).unwrap();
    let (code, _) = parsed(MAX_RESYNC_CT + 1).unwrap_err();
    assert_eq!(code.as_str(), "too_large");
}

#[tokio::test]
async fn a_mailbox_asks_ten_times_an_hour_in_a_group() {
    let h = Harness::start().await;
    let (mut a, mut b, mut c, gid) = group_of_three(&h).await;
    // Refused and repeated ones don't count.
    for _ in 0..20 {
        assert_eq!(
            b.send(&request(&b, &gid, 2)).await["code"],
            "epoch_conflict"
        );
    }
    let first = request(&b, &gid, 1);
    for _ in 0..20 {
        assert_eq!(b.send(&first).await["t"], "accepted");
    }
    for _ in 1..10 {
        assert_eq!(b.send(&request(&b, &gid, 1)).await["t"], "accepted");
    }
    let r = request(&b, &gid, 1);
    let answer = b.send(&r).await;
    // Not `rate_limited`: a client pauses all its sends for that one.
    assert_eq!(answer["code"], "quota_exceeded");
    assert_eq!(answer["msg_id"], r["msg_id"]);
    assert_eq!(queued(&h, 1).await.len(), 10);

    // Neither another member nor another group shares the limit, and
    // everything else goes out.
    assert_eq!(c.send(&request(&c, &gid, 1)).await["t"], "accepted");
    let other = make_group(&mut b, &[&a]).await;
    assert_eq!(b.send(&request(&b, &other, 0)).await["t"], "accepted");
    assert_eq!(
        b.send(&commit(&b, &gid, 2, &[], &[&c.mailbox])).await["t"],
        "accepted"
    );
    a.ack_and_sync(&[]).await;

    h.clock.advance(HOUR);
    assert_eq!(b.send(&r).await["t"], "accepted");
}

#[tokio::test]
async fn a_mailbox_asks_forty_times_a_day_in_a_group() {
    let h = Harness::start().await;
    let (_a, mut b, _c, gid) = group_of_three(&h).await;
    for _ in 0..4 {
        for _ in 0..10 {
            assert_eq!(b.send(&request(&b, &gid, 1)).await["t"], "accepted");
        }
        h.clock.advance(HOUR);
    }
    for _ in 4..24 {
        assert_eq!(
            b.send(&request(&b, &gid, 1)).await["code"],
            "quota_exceeded"
        );
        h.clock.advance(HOUR);
    }
    assert_eq!(b.send(&request(&b, &gid, 1)).await["t"], "accepted");
}

/// The room a removal needs is never taken by a request: neither in the
/// queue of a member that reads nothing, nor above the storage mark.
#[tokio::test]
async fn a_request_that_finds_no_room_is_dropped_without_a_marker() {
    let h = Harness::with_limits(Limits {
        queue_max_bytes: 3000,
        non_member_queue_max_bytes: 3000,
        sends_per_sec: 100_000,
        ..Limits::default()
    })
    .await;
    let (mut a, mut b, _c, gid) = group_of_three(&h).await;
    let is_request = |e: &Value| e["kind"] == "resync_request";
    let mut queue = Vec::new();
    for _ in 0..10 {
        assert_eq!(b.send(&request(&b, &gid, 1)).await["t"], "accepted");
        queue = queued(&h, 1).await;
    }
    assert!(
        !queue.is_empty() && queue.len() < 10,
        "the queue filled up: {}",
        queue.len()
    );
    assert!(queue.iter().all(is_request), "no marker for a request");
    assert!(
        h.relay
            .metrics()
            .render()
            .contains("queue_overflows_total 0")
    );

    // An episode that lost messages keeps its one marker, whatever requests
    // are dropped, or fit, in between.
    let markers = |q: &[Value]| q.iter().filter(|e| e["t"] == "queue_overflow").count();
    let m = b.envelope("application", &gid, 2);
    assert_eq!(b.send(&m).await["t"], "accepted");
    queue = queued(&h, 1).await;
    assert_eq!(markers(&queue), 1);
    let two: Vec<String> = ids(&queue)[..2].iter().map(ToString::to_string).collect();
    a.ack_and_sync(&two).await;
    let mut c = h.client(3).await;
    assert_eq!(c.send(&request(&c, &gid, 1)).await["t"], "accepted");
    let after = queued(&h, 1).await;
    assert!(is_request(after.last().unwrap()), "it fits again");
    let mut big = b.envelope("application", &gid, 2);
    big["ct"] = json!(b64_encode(&[7; 1200]));
    assert_eq!(b.send(&big).await["t"], "accepted");
    assert_eq!(
        markers(&queued(&h, 1).await),
        1,
        "still the same episode after a request that fitted"
    );

    // The removal still reaches the full member, from the reserve.
    let out = commit(&b, &gid, 2, &[], &[&c.mailbox]);
    assert_eq!(b.send(&out).await["t"], "accepted");
    let q = queued(&h, 1).await;
    assert_eq!(q.last().unwrap()["msg_id"], out["msg_id"]);
}

#[tokio::test]
async fn at_the_storage_mark_a_request_is_refused_and_a_removal_is_not() {
    let h = Harness::with_limits(Limits {
        storage_high_water: 0,
        sends_per_sec: 100_000,
        ..Limits::default()
    })
    .await;
    let mut a = h.client(1).await;
    let gid = make_group(&mut a, &[]).await;
    // Commits that add nobody use the reserve above the mark.
    assert_eq!(
        a.send(&commit(&a, &gid, 0, &[], &[])).await["t"],
        "accepted"
    );
    for _ in 0..20 {
        let r = a.send(&request(&a, &gid, 0)).await;
        assert_eq!(r["code"], "storage_full");
    }
    assert_eq!(
        a.send(&commit(&a, &gid, 1, &[], &[])).await["t"],
        "accepted"
    );
}

/// Requests that wait for members who read nothing leave half of the
/// sender's budget to everything else: a removal in a group without any
/// request still goes out.
#[tokio::test]
async fn requests_take_at_most_half_of_the_senders_budget() {
    let h = Harness::with_limits(Limits {
        sender_max_bytes: 20_000,
        sends_per_sec: 100_000,
        ..Limits::default()
    })
    .await;
    let mut b = h.client(2).await;
    let away = [h.client(20).await, h.client(21).await, h.client(22).await];
    let mut gids = Vec::new();
    for a in &away {
        gids.push(make_group(&mut b, &[a]).await);
    }
    let mut codes = Vec::new();
    for gid in &gids {
        for _ in 0..4 {
            let mut r = request(&b, gid, 0);
            r["ct"] = json!(b64_encode(&[7; 1000]));
            codes.push(b.send(&r).await["code"].clone());
        }
    }
    let sent = codes.iter().filter(|c| c.is_null()).count();
    assert!((4..8).contains(&sent), "{sent} requests: {codes:?}");
    assert!(
        codes[sent..].iter().all(|c| c == "over_budget"),
        "{codes:?}"
    );

    let c = h.client(3).await;
    let clean = make_group(&mut b, &[&c]).await;
    let mut removal = commit(&b, &clean, 1, &[], &[&c.mailbox]);
    removal["ct"] = json!(b64_encode(&[7; 6000]));
    assert_eq!(b.send(&removal).await["t"], "accepted");
}

/// The answer needs no rule of its own: a commit that removes and adds one
/// mailbox leaves it a member that is due one Welcome, from that sender.
#[tokio::test]
async fn a_commit_that_removes_and_adds_one_mailbox_lets_it_have_one_welcome() {
    let h = Harness::start().await;
    let (mut a, mut b, mut c, gid) = group_of_three(&h).await;
    assert_eq!(b.send(&request(&b, &gid, 1)).await["t"], "accepted");
    let answer = commit(&a, &gid, 2, &[&b.mailbox], &[&b.mailbox]);
    assert_eq!(a.send(&answer).await["t"], "accepted");
    let state = h.relay.store().get_group(&gid).await.unwrap().unwrap();
    assert_eq!(state.current_epoch, 3);
    let mut members = vec![a.mailbox.clone(), b.mailbox.clone(), c.mailbox.clone()];
    members.sort();
    assert_eq!(state.members, members);

    let welcome = |from: &Client| {
        let mut w = envelope("welcome_wrapped", Some(&gid), None, &from.mailbox);
        w["to"] = json!([b.mailbox]);
        w
    };
    let (from_c, from_a, again) = (welcome(&c), welcome(&a), welcome(&a));
    assert_eq!(c.send(&from_c).await["code"], "bad_request");
    assert_eq!(a.send(&from_a).await["t"], "accepted");
    assert_eq!(a.send(&again).await["code"], "bad_request");
    // B gets the commit that replaced its leaf, then its Welcome.
    let q = queued(&h, 2).await;
    assert_eq!(
        ids(&q),
        [
            answer["msg_id"].as_str().unwrap(),
            from_a["msg_id"].as_str().unwrap()
        ]
    );
    // It is a member again: it sends, and hears the others.
    let hello = b.envelope("application", &gid, 3);
    assert_eq!(b.send(&hello).await["t"], "accepted");
    assert_eq!(b.send(&request(&b, &gid, 2)).await["t"], "accepted");
}

/// A group whose only traffic is requests isn't idle.
#[tokio::test]
async fn a_request_keeps_the_group_from_going_idle() {
    let h = Harness::start().await;
    let (a, mut b, c, gid) = group_of_three(&h).await;
    h.clock.advance(HOUR * 24 * 20);
    assert_eq!(b.send(&request(&b, &gid, 1)).await["t"], "accepted");
    for client in [a, b, c] {
        client.disconnect().await;
    }
    common::settle_open(&h, 0).await;
    h.clock.advance(HOUR * 24 * 20);
    assert_eq!(h.relay.sweep_idle_groups().await.unwrap(), 0);
    h.clock.advance(HOUR * 24 * 11);
    assert_eq!(h.relay.sweep_idle_groups().await.unwrap(), 1);
}
