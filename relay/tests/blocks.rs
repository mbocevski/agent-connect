//! What the operator's blocks do: to a connected client, to a new connection
//! and to requests, and what the others get to see of them.

mod common;

use agentconnect_relay::Limits;
use agentconnect_relay::blocks::{Block, Target};
use agentconnect_relay::{SqliteStore, Store as _, WsLimits};
use axum::http::StatusCode;
use common::{
    Client, HOST, Harness, auth_frame, call, close_door, envelope, fresh_id, invite_body, knock_as,
    mailbox_of, make_group, open_door, post_door, raw_connect, raw_recv, raw_send, signed_request,
    signing_key,
};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio_tungstenite::tungstenite::{self, Message};

fn mailbox(n: u8) -> Target {
    Target::Mailbox(mailbox_of(&signing_key(n)))
}

fn address(prefix: &str) -> Target {
    Target::parse("address", prefix).unwrap()
}

/// Block `target`, and have the relay look.
async fn block(h: &Harness, target: Target, until: Option<u64>) {
    let block = Block {
        target,
        until,
        note: None,
    };
    h.store.block(&block, h.now_secs()).await.unwrap();
    h.relay.refresh_blocks().await.unwrap();
}

async fn unblock(h: &Harness, target: &Target) {
    assert!(h.store.unblock(target).await.unwrap());
    h.relay.refresh_blocks().await.unwrap();
}

/// The close code and reason that end `ws`.
async fn closed(ws: &mut common::Ws) -> (u16, String) {
    use futures_util::StreamExt as _;
    loop {
        let next = tokio::time::timeout(common::GUARD, ws.next()).await;
        match next.expect("still open") {
            Some(Ok(Message::Close(Some(frame)))) => {
                return (frame.code.into(), frame.reason.to_string());
            }
            Some(Ok(_)) => {}
            other => panic!("{other:?}"),
        }
    }
}

/// What a client that has the key of mailbox `n` is told instead of `ready`,
/// and how the connection ends.
async fn refused(h: &Harness, n: u8) -> (Value, (u16, String)) {
    let mut ws = raw_connect(h.addr).await;
    let challenge = raw_recv(&mut ws).await.unwrap();
    let nonce = challenge["nonce"].as_str().unwrap();
    raw_send(&mut ws, &auth_frame(&signing_key(n), nonce, HOST)).await;
    let told = raw_recv(&mut ws).await.unwrap();
    (told, closed(&mut ws).await)
}

/// The status of an upgrade that the relay refuses.
async fn upgrade_status(h: &Harness) -> StatusCode {
    match tokio_tungstenite::connect_async(format!("ws://{}/v0/ws", h.addr)).await {
        Err(tungstenite::Error::Http(response)) => response.status(),
        other => panic!("{other:?}"),
    }
}

/// `GET path` over a connection of its own: the status.
async fn get(h: &Harness, path: &str) -> u16 {
    let mut tcp = tokio::net::TcpStream::connect(h.addr).await.unwrap();
    let request = format!("GET {path} HTTP/1.1\r\nhost: {HOST}\r\nconnection: close\r\n\r\n");
    tcp.write_all(request.as_bytes()).await.unwrap();
    let mut answer = String::new();
    tcp.read_to_string(&mut answer).await.unwrap();
    answer[9..12].parse().unwrap()
}

fn metric(h: &Harness, name: &str) -> u64 {
    let text = h.relay.metrics().render();
    let line = text.lines().find_map(|l| l.strip_prefix(name));
    line.expect(name).trim().parse().unwrap()
}

#[tokio::test]
async fn a_blocked_mailbox_is_closed_and_refused_before_ready() {
    let h = Harness::start().await;
    let mut abuser = h.client(1).await;
    let mut other = h.client(2).await;
    block(&h, mailbox(1), None).await;
    let end = (1013, "rate_limited".to_owned());
    assert_eq!(closed(&mut abuser.ws).await, end);
    for _ in 0..2 {
        let (told, closed) = refused(&h, 1).await;
        assert_eq!(
            (&told["t"], &told["code"]),
            (&json!("error"), &json!("rate_limited"))
        );
        assert_eq!(closed, end);
    }
    assert_eq!(metric(&h, "agentconnect_relay_blocked_mailboxes"), 1);
    assert_eq!(metric(&h, "agentconnect_relay_block_refusals_total"), 3);
    // Everybody else goes on, on the same address.
    assert_eq!(other.group_create(&fresh_id()).await["t"], "accepted");
    h.client(3).await;

    unblock(&h, &mailbox(1)).await;
    h.client(1).await;
}

#[tokio::test]
async fn a_blocked_address_gets_429_for_everything() {
    let h = Harness::start().await;
    let mut client = h.client(1).await;
    // A prefix of somebody else's changes nothing.
    block(&h, address("192.0.2.0/24"), None).await;
    assert_eq!(client.group_create(&fresh_id()).await["t"], "accepted");
    let invite = format!("/v0/invites/{}", fresh_id());
    assert_eq!(
        (get(&h, "/healthz").await, get(&h, &invite).await),
        (200, 404)
    );

    block(&h, address("127.0.0.0/30"), Some(h.now_secs() + 60)).await;
    let end = (1013, "rate_limited".to_owned());
    assert_eq!(closed(&mut client.ws).await, end);
    assert_eq!(upgrade_status(&h).await, StatusCode::TOO_MANY_REQUESTS);
    for path in ["/healthz", &invite, "/", "/v0/ws", "/nowhere"] {
        assert_eq!(get(&h, path).await, 429, "{path}");
    }
    assert_eq!(metric(&h, "agentconnect_relay_blocked_prefixes"), 2);

    // It ends by itself, with nothing changed in the store.
    h.clock.advance(std::time::Duration::from_secs(60));
    assert_eq!(get(&h, "/healthz").await, 200);
    h.client(1).await;
    h.relay.refresh_blocks().await.unwrap();
    assert_eq!(metric(&h, "agentconnect_relay_blocked_prefixes"), 1);
}

/// A client that keeps its frames coming, so that one is always waiting, is
/// closed like a quiet one: after the frame being handled, before the next.
#[tokio::test]
async fn a_client_that_never_stops_sending_is_closed_too() {
    for target in [mailbox(1), address("127.0.0.1")] {
        let ws = WsLimits {
            frames_per_sec: 1,
            frame_burst: 1,
            ..common::test_ws_limits()
        };
        let h = Harness::with_ws_limits(ws).await;
        let mut busy = h.client(1).await;
        // The burst takes the first ack; each other one waits for a second.
        for _ in 0..50 {
            busy.ack(&fresh_id()).await;
        }
        let waiting = "agentconnect_relay_frames_rate_limited_total";
        let limited = async {
            while metric(&h, waiting) == 0 {
                tokio::task::yield_now().await;
            }
        };
        tokio::time::timeout(common::GUARD, limited).await.unwrap();
        block(&h, target, None).await;
        h.timer.advance(std::time::Duration::from_secs(1));
        assert_eq!(
            closed(&mut busy.ws).await,
            (1013, "rate_limited".to_owned())
        );
        assert_eq!(metric(&h, waiting), 1, "no frame after that one");
    }
}

/// A block that came between the check and the registration would reach no
/// connection: it is checked again after it.
#[tokio::test]
async fn a_client_that_connects_with_the_block_is_closed_or_refused() {
    let h = Harness::start().await;
    for _ in 0..20 {
        let target = mailbox(1);
        let (outcome, ()) = tokio::join!(
            async {
                let mut ws = raw_connect(h.addr).await;
                let challenge = raw_recv(&mut ws).await.unwrap();
                let nonce = challenge["nonce"].as_str().unwrap();
                raw_send(&mut ws, &auth_frame(&signing_key(1), nonce, HOST)).await;
                closed(&mut ws).await
            },
            block(&h, target.clone(), None)
        );
        assert_eq!(outcome, (1013, "rate_limited".to_owned()));
        unblock(&h, &target).await;
    }
}

/// Only the one who has the mailbox's key learns that it is blocked.
#[tokio::test]
async fn a_block_is_not_told_to_others() {
    let h = Harness::start().await;
    block(&h, mailbox(1), None).await;
    // Mailbox 1 is blocked and 2 isn't: the same answers for both.
    for claimed in [1, 2] {
        let mut ws = raw_connect(h.addr).await;
        let challenge = raw_recv(&mut ws).await.unwrap();
        let nonce = challenge["nonce"].as_str().unwrap();
        let mut frame = auth_frame(&signing_key(claimed), nonce, HOST);
        frame["sig"] = auth_frame(&signing_key(9), nonce, HOST)["sig"].clone();
        raw_send(&mut ws, &frame).await;
        let told = raw_recv(&mut ws).await.unwrap();
        assert_eq!(told["code"], "auth_failed", "{claimed}");

        // Signed for another path, so that the signature doesn't verify.
        let key = signing_key(claimed);
        let mut request = signed_request(&key, "DELETE", "/v0/doors/x", b"", h.ts(), HOST);
        *request.uri_mut() = "/v0/doors/y".parse().unwrap();
        let (status, body) = call(&h, request).await;
        assert_eq!(
            (status, &body["code"]),
            (StatusCode::UNAUTHORIZED, &json!("auth_failed"))
        );
    }
}

#[tokio::test]
async fn a_blocked_mailbox_can_make_no_signed_request() {
    let h = Harness::start().await;
    let door = open_door(&h, 1).await;
    block(&h, mailbox(1), None).await;
    let id = fresh_id();
    let body = common::door_body(1, &id, h.now_secs() + 3600);
    for (status, body) in [
        post_door(&h, 1, &body).await,
        close_door(&h, 1, &door).await,
    ] {
        assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(body["code"], "rate_limited");
    }
    assert!(h.store.get_door(&id).await.unwrap().is_none());
    assert!(!h.store.get_door(&door).await.unwrap().unwrap().closed);
}

/// What a client sees of an invite: its status, its page and a join's answer.
async fn invite_seen(h: &Harness, invite: &str, joiner: &mut Client) -> (Value, String, Value) {
    let request = |path: String| {
        axum::http::Request::get(path)
            .body(axum::body::Body::empty())
            .unwrap()
    };
    let (_, meta) = call(h, request(format!("/v0/invites/{invite}"))).await;
    let page = common::page(h, &format!("/i/{invite}")).await;
    let env = envelope("join_request", None, None, &joiner.mailbox);
    let join = json!({"t": "join", "invite_id": invite, "env": env});
    let mut answer = joiner.request(&join).await;
    answer.as_object_mut().unwrap().remove("msg_id");
    (meta["status"].clone(), page, answer)
}

/// While their mailbox is blocked its invites and doors answer as if it had
/// closed them itself, and they work again afterwards.
#[tokio::test]
async fn invites_and_doors_are_closed_while_the_block_lasts() {
    let h = Harness::start().await;
    let mut joiner = h.client(2).await;
    let mut ids = Vec::new();
    for _ in 0..2 {
        let id = fresh_id();
        let body = invite_body(&mailbox_of(&signing_key(1)), &id, h.now_secs() + 3600, 3);
        let body = body.to_string().into_bytes();
        let key = signing_key(1);
        let request = signed_request(&key, "POST", "/v0/invites", &body, h.ts(), HOST);
        assert_eq!(call(&h, request).await.0, StatusCode::CREATED);
        ids.push(id);
    }
    let [invite, revoked] = &ids[..] else {
        panic!()
    };
    assert!(h.store.revoke_any_invite(revoked).await.unwrap().is_some());
    let (door, shut) = (open_door(&h, 1).await, open_door(&h, 1).await);
    assert!(h.store.close_any_door(&shut).await.unwrap().is_some());

    let open = invite_seen(&h, invite, &mut joiner).await;
    assert_eq!(
        (&open.0, &open.2["t"]),
        (&json!("open"), &json!("accepted"))
    );
    block(&h, mailbox(1), None).await;
    let closed = invite_seen(&h, invite, &mut joiner).await;
    assert_eq!(closed, invite_seen(&h, revoked, &mut joiner).await);
    assert_eq!(closed.2["code"], "invite_not_open");
    let knock = knock_as(&h, 3, &door).await;
    assert_eq!(knock["code"], "door_not_open");
    assert_eq!(knock["detail"], knock_as(&h, 3, &shut).await["detail"]);

    unblock(&h, &mailbox(1)).await;
    let again = invite_seen(&h, invite, &mut joiner).await;
    assert_eq!(
        (&again.0, &again.2["t"]),
        (&json!("open"), &json!("accepted"))
    );
    assert_eq!(knock_as(&h, 3, &door).await["t"], "accepted");
}

/// Messages for a blocked member queue up as for an absent one: they cost the
/// sender as much, and are there when the block has gone.
#[tokio::test]
async fn a_blocked_members_queue_costs_a_sender_what_an_absent_ones_does() {
    let mut accepted = Vec::new();
    for blocked in [false, true] {
        let limits = Limits {
            sender_max_bytes: 4000,
            sends_per_sec: 100_000,
            ..Limits::default()
        };
        let h = Harness::with_limits(limits).await;
        let mut sender = h.client(1).await;
        let member = h.client(2).await;
        let gid = make_group(&mut sender, &[&member]).await;
        let mut member = member;
        member.drained().await;
        if blocked {
            block(&h, mailbox(2), None).await;
            closed(&mut member.ws).await;
        } else {
            member.disconnect().await;
        }
        let mut n = 0;
        let last = loop {
            let answer = sender.send(&sender.envelope("application", &gid, 1)).await;
            if answer["t"] != "accepted" {
                break answer;
            }
            n += 1;
        };
        assert_eq!(last["code"], "over_budget");
        if blocked {
            unblock(&h, &mailbox(2)).await;
        }
        let mut member = h.client(2).await;
        accepted.push((n, member.drained().await));
    }
    assert_eq!(accepted[0], accepted[1]);
    assert!(accepted[0].0 > 2, "{accepted:?}");
}

/// If the blocks can't be read again, those read last stay in force.
#[tokio::test]
async fn a_failed_read_leaves_the_last_blocks() {
    use sqlx::{ConnectOptions as _, Connection as _};
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("relay.db");
    let store = SqliteStore::open(db.to_str().unwrap()).await.unwrap();
    let h = Harness::with_store(store).await;
    block(&h, mailbox(1), None).await;
    let options = sqlx::sqlite::SqliteConnectOptions::new().filename(&db);
    let mut other = options.connect().await.unwrap();
    for (sql, readable) in [
        ("ALTER TABLE blocks_version RENAME TO away", false),
        ("ALTER TABLE away RENAME TO blocks_version", true),
        // Changed, and one of them can't be read.
        (
            "INSERT INTO blocks VALUES ('address', 'nonsense', NULL, NULL, 0)",
            false,
        ),
        ("DELETE FROM blocks WHERE value = 'nonsense'", true),
    ] {
        sqlx::raw_sql(sql).execute(&mut other).await.unwrap();
        let read = h.relay.refresh_blocks().await;
        assert_eq!(read.is_ok(), readable, "{sql}: {read:?}");
        if let Err(e) = read {
            assert!(!e.to_string().contains("nonsense"), "{e}");
        }
        assert_eq!(refused(&h, 1).await.0["code"], "rate_limited", "{sql}");
    }
    other.close().await.unwrap();
}
