//! The node's frame rows, sent over a link the test answers as the relay.

use std::pin::{Pin, pin};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use serde_json::{Value, json};

use super::Frames;
use crate::frame::FrameHost as _;
use crate::node::outbox::tests::{Memory, connected, incoming_peer, next, query, say, step, write};
use crate::node::test_support::node_with;
use crate::platform::{
    FakeClock, HttpResponse, ManualTimer, MemoryTransport, Peer, SqlValue, Storage as _,
    TransportError,
};
use crate::pyjson::{self, Json};
use crate::send::Ran;
use crate::store::invites::{self, NewApproval, NewInvite};
use crate::store::outbox as queue;

fn json(v: &Value) -> Json {
    pyjson::loads(v.to_string().as_bytes(), 64).unwrap()
}

/// Queue `frame` as Python's outbox writes a frame row; its `seq`.
fn frame_row(node: &Memory, frame: &Value, msg_id: &str) -> i64 {
    let payload = json(&json!({"frame": frame, "msg_id": msg_id}));
    let now = node.now_secs();
    node.databases()
        .unwrap()
        .store()
        .transaction(|tx| queue::enqueue(tx, "frame", None, &payload, now))
        .unwrap()
}

fn state(node: &Memory, seq: i64) -> String {
    match &query(node, &format!("SELECT state FROM outbox WHERE seq = {seq}"))[0][0] {
        SqlValue::Text(s) => s.clone(),
        other => panic!("{other:?}"),
    }
}

fn text(node: &Memory, sql: &str) -> Option<String> {
    query(node, sql)
        .into_iter()
        .next()
        .map(|mut r| match r.remove(0) {
            SqlValue::Text(s) => s,
            other => panic!("{other:?}"),
        })
}

/// A secret drawn from the test's seed, put in the node's keystore.
fn secret(node: &Memory, name: &str) {
    let bytes = agentconnect_core::rng::Rng::for_test(name)
        .array::<32>()
        .unwrap();
    node.keys().put(name, &bytes).unwrap();
}

fn has_secret(node: &Memory, name: &str) -> bool {
    node.keys().get(name).is_ok_and(|s| s.is_some())
}

/// The relay's end answers the next frame with `answer` (its `t` and
/// fields), the request's `msg_id` echoed; the frame it got.
async fn answer(peer: &mut Peer, answer: Value) -> Value {
    let frame = next(peer).await;
    let mut reply = answer;
    // A join's id is its envelope's; a control frame's its own.
    let msg_id = frame
        .get("env")
        .map_or(&frame["msg_id"], |env| &env["msg_id"]);
    reply["msg_id"] = msg_id.clone();
    say(peer, &reply);
    frame
}

fn refusal(code: &str) -> Value {
    json!({"t": "error", "code": code, "detail": ""})
}

fn invite(node: &Memory, group: &str, invite_id: &str, max_uses: i64, approved: usize) {
    let now = node.now_secs();
    node.databases()
        .unwrap()
        .store()
        .transaction(|tx| {
            invites::add_invite(
                tx,
                &NewInvite {
                    invite_id,
                    group_id: group,
                    expires_at: now + 3600,
                    max_uses,
                    status: "open",
                    replica: false,
                    instance: None,
                    pinned_only: false,
                    no_fallback: false,
                    or_introduced: false,
                },
                now,
            )?;
            for n in 0..approved {
                let request_id = format!("{invite_id}-r{n}");
                invites::add_approval(
                    tx,
                    &NewApproval {
                        request_id: &request_id,
                        invite_id,
                        group_id: group,
                        request: "{}",
                        identity: "ac:v0:joiner",
                        display_name: "joiner",
                        mailbox_id: "joiner-mailbox",
                        received_at: now,
                        kp_ref: None,
                        instance_id: None,
                    },
                )?;
            }
            Ok(())
        })
        .unwrap();
    write(node, "UPDATE approvals SET status = 'approved'");
}

fn join(node: &Memory, invite_id: &str) {
    join_with(node, invite_id, &json!({}));
}

fn join_with(node: &Memory, invite_id: &str, meta: &Value) {
    let now = node.now_secs();
    node.databases()
        .unwrap()
        .store()
        .transaction(|tx| invites::add_join(tx, invite_id, &json(meta), "me", now))
        .unwrap();
}

fn join_frame(invite_id: &str, msg_id: &str) -> Value {
    json!({"t": "join", "invite_id": invite_id, "env": {"v": 0, "kind": "join_request", "msg_id": msg_id}})
}

/// A join goes on the link as queued, and the relay's `accepted` ends the
/// row; the join itself waits for its Welcome.
#[tokio::test]
async fn a_join_is_sent_and_done_once_the_relay_takes_it() {
    let (_dir, node, _group, mut peer) = connected().await;
    join(&node, "inv-a");
    let seq = frame_row(&node, &join_frame("inv-a", "m-join"), "m-join");
    let relay = answer(&mut peer, json!({"t": "accepted"}));
    let ((), frame) = tokio::join!(step(&node), relay);
    assert_eq!(frame["t"], "join");
    assert_eq!(frame["invite_id"], "inv-a");
    assert_eq!(state(&node, seq), "done");
    assert_eq!(
        text(&node, "SELECT status FROM joins WHERE invite_id = 'inv-a'").as_deref(),
        Some("pending")
    );
}

/// A join the relay refuses for good fails the row and the join, forgets
/// the join's secret and tells the human (`join_failed`), as Python's
/// `_run_frame` does.
#[tokio::test]
async fn a_refused_join_fails_and_forgets_its_secret() {
    let (_dir, node, _group, mut peer) = connected().await;
    join(&node, "inv-b");
    secret(&node, "join/inv-b");
    let seq = frame_row(&node, &join_frame("inv-b", "m-join"), "m-join");
    let relay = answer(&mut peer, refusal("invite_not_open"));
    tokio::join!(step(&node), relay);
    assert_eq!(state(&node, seq), "failed");
    assert_eq!(
        text(&node, "SELECT status FROM joins WHERE invite_id = 'inv-b'").as_deref(),
        Some("failed")
    );
    assert!(!has_secret(&node, "join/inv-b"));
    let event = text(
        &node,
        "SELECT data FROM events WHERE type = 'join_failed' ORDER BY seq DESC",
    )
    .unwrap();
    let event: Value = serde_json::from_str(&event).unwrap();
    assert_eq!(event["invite_id"], "inv-b");
    assert_eq!(event["reason"], "invite_not_open");
}

/// Run the row's send until the relay's end has the frame, and cut it off
/// there, as a stop or a lost connection does; the frame.
async fn cut_off(node: &Memory, peer: &mut Peer) -> Value {
    tokio::select! {
        () = step(node) => panic!("the send waits for its answer"),
        frame = next(peer) => frame,
    }
}

/// One poll: how far the future gets without waiting.
fn poll<F: Future>(f: Pin<&mut F>) -> Poll<F::Output> {
    f.poll(&mut Context::from_waker(Waker::noop()))
}

fn join_state(node: &Memory, invite_id: &str) -> String {
    text(
        node,
        &format!("SELECT status FROM joins WHERE invite_id = '{invite_id}'"),
    )
    .unwrap()
}

/// A join whose answer was lost goes again, and the relay refuses it: its
/// invite is used, by this join itself maybe. The join stays pending, with
/// its secret, for its Welcome. None comes: once the grace is over the
/// joins are checked, again a grace later while the relay can't tell, and
/// the join ends with the warning, on the same connection.
#[tokio::test]
async fn a_join_refused_when_sent_again_ends_only_after_the_grace() {
    let closed = Arc::new(AtomicBool::new(false));
    let tells = Arc::clone(&closed);
    let (transport, mut incoming) = MemoryTransport::new(move |_| {
        if !tells.load(Ordering::SeqCst) {
            return Err(TransportError::Request("none".into()));
        }
        Ok(HttpResponse {
            status: 200,
            headers: Vec::new(),
            body: json!({"status": "exhausted"}).to_string().into_bytes(),
        })
    });
    let clock = Arc::new(FakeClock::new(Duration::from_hours(482_136)));
    let timer = Arc::new(ManualTimer::new(Arc::clone(&clock)));
    let (_dir, node, _group) = node_with(clock, Arc::clone(&timer), Arc::new(transport));
    let mut peer = incoming_peer(&node, &mut incoming).await;
    write(&node, "DELETE FROM outbox");
    join(&node, "inv-r");
    secret(&node, "join/inv-r");
    drain(&node);
    let mut worker = pin!(node.connect_worker());
    assert!(poll(worker.as_mut()).is_pending());

    let seq = frame_row(&node, &join_frame("inv-r", "m-join"), "m-join");
    let first = cut_off(&node, &mut peer).await;
    assert_eq!(state(&node, seq), "queued");
    let relay = answer(&mut peer, refusal("invite_not_open"));
    let ((), again) = tokio::join!(step(&node), relay);
    assert_eq!(again, first, "the same frame, the same msg_id");
    assert_eq!(state(&node, seq), "failed");
    assert_eq!(join_state(&node, "inv-r"), "pending");
    assert!(has_secret(&node, "join/inv-r"));

    assert!(poll(worker.as_mut()).is_pending());
    // The grace is over, but the relay's REST side doesn't answer.
    timer.advance(Duration::from_secs(60));
    assert!(poll(worker.as_mut()).is_pending());
    assert_eq!(join_state(&node, "inv-r"), "pending");
    closed.store(true, Ordering::SeqCst);
    timer.advance(Duration::from_secs(59));
    assert!(poll(worker.as_mut()).is_pending());
    assert_eq!(join_state(&node, "inv-r"), "pending");
    timer.advance(Duration::from_secs(1));
    assert!(poll(worker.as_mut()).is_pending());
    assert_eq!(join_state(&node, "inv-r"), "failed");
    assert!(!has_secret(&node, "join/inv-r"));
    let told = text(&node, "SELECT data FROM events WHERE type = 'join_failed'").unwrap();
    let told: Value = serde_json::from_str(&told).unwrap();
    assert_eq!(told["reason"], "invite_used");
    assert_eq!(told["warning"], crate::invites::INVITE_WARNING);
}

/// Handles the connection's drain, as the inbound worker would.
fn drain(node: &Memory) {
    while node.frames_counted().0 > node.frames_counted().1 {
        node.frame_done();
    }
    crate::receive::Dispatching::caught_up(node, node.link.connections());
    node.frame_done();
}

/// The relay reads the invite as used, never finishes the drain and sends
/// nothing: the join ends all the same, on the same connection, once the
/// invite is so long past its expiry that no Welcome can wait there.
#[tokio::test]
async fn a_drain_that_never_ends_holds_a_join_open_only_while_the_relay_keeps_messages() {
    let (transport, mut incoming) = MemoryTransport::new(|_| {
        Ok(HttpResponse {
            status: 200,
            headers: Vec::new(),
            body: json!({"status": "exhausted"}).to_string().into_bytes(),
        })
    });
    let clock = Arc::new(FakeClock::new(Duration::from_hours(482_136)));
    let timer = Arc::new(ManualTimer::new(Arc::clone(&clock)));
    let (_dir, node, _group) = node_with(clock, Arc::clone(&timer), Arc::new(transport));
    let _peer = incoming_peer(&node, &mut incoming).await;
    join_with(
        &node,
        "inv-r",
        &json!({"expires_at": node.now_secs() + 300}),
    );
    secret(&node, "join/inv-r");
    let mut worker = pin!(node.connect_worker());
    let kept = u64::try_from(crate::retention::HOP_MEMORY_SECS).unwrap();
    for secs in [360, kept - 60, 60] {
        assert!(poll(worker.as_mut()).is_pending());
        assert_eq!(join_state(&node, "inv-r"), "pending");
        timer.advance(Duration::from_secs(secs));
    }
    assert!(poll(worker.as_mut()).is_pending());
    assert_eq!(join_state(&node, "inv-r"), "expired");
    assert!(!has_secret(&node, "join/inv-r"));
    let told = text(&node, "SELECT data FROM events WHERE type = 'join_failed'").unwrap();
    assert!(told.contains("expired"), "{told}");
}

/// However many joins expired while the node was away, the pending joins'
/// bound for the agent is free again once the drain is handled.
#[tokio::test]
async fn joins_expired_while_away_free_the_agents_bound_after_the_drain() {
    let (transport, mut incoming) = MemoryTransport::new(|_| {
        Ok(HttpResponse {
            status: 200,
            headers: Vec::new(),
            body: json!({"status": "expired"}).to_string().into_bytes(),
        })
    });
    let clock = Arc::new(FakeClock::new(Duration::from_hours(482_136)));
    let timer = Arc::new(ManualTimer::new(Arc::clone(&clock)));
    let (_dir, node, _group) = node_with(clock, timer, Arc::new(transport));
    let _peer = incoming_peer(&node, &mut incoming).await;
    let past = json!({"expires_at": node.now_secs() - crate::expire::JOIN_CLOSED_GRACE_SECS});
    let ids: Vec<String> = (0..crate::invites::MAX_AGENT_PENDING_JOINS)
        .map(|n| format!("inv-{n}"))
        .collect();
    for id in &ids {
        join_with(&node, id, &past);
        secret(&node, &format!("join/{id}"));
    }
    let mut worker = pin!(node.connect_worker());
    assert!(poll(worker.as_mut()).is_pending());
    let pending = || {
        node.databases()
            .unwrap()
            .store()
            .transaction(|tx| invites::pending_joins(tx))
            .unwrap()
            .len()
    };
    assert_eq!(pending(), ids.len(), "the drain may hold a Welcome of each");
    drain(&node);
    assert!(poll(worker.as_mut()).is_pending());
    assert_eq!(pending(), 0);
    assert!(
        ids.iter()
            .all(|id| !has_secret(&node, &format!("join/{id}")))
    );
}

/// A join seen closed long ago doesn't end at the connect, nor on it before
/// the drain, which may hold its Welcome, is handled, nor while a frame
/// that came since is still to be handled. Then it does.
#[tokio::test]
async fn a_join_past_its_grace_waits_for_the_drain() {
    let (transport, mut incoming) = MemoryTransport::new(|_| {
        Ok(HttpResponse {
            status: 200,
            headers: Vec::new(),
            body: json!({"status": "exhausted"}).to_string().into_bytes(),
        })
    });
    let clock = Arc::new(FakeClock::new(Duration::from_hours(482_136)));
    let timer = Arc::new(ManualTimer::new(Arc::clone(&clock)));
    let (_dir, node, _group) = node_with(clock, timer, Arc::new(transport));
    let peer = incoming_peer(&node, &mut incoming).await;
    let queued = node.frames_counted().0;
    say(&peer, &json!({"t": "deliver", "env": {}}));
    while node.frames_counted().0 == queued {
        tokio::task::yield_now().await;
    }
    join(&node, "inv-r");
    secret(&node, "join/inv-r");
    write(
        &node,
        "INSERT INTO kv (key, value) VALUES ('join_closed/inv-r', '0')",
    );
    let mut worker = pin!(node.connect_worker());
    assert!(poll(worker.as_mut()).is_pending());
    assert_eq!(join_state(&node, "inv-r"), "pending");
    // Every frame that came is handled, but the drain's end hasn't come.
    while node.frames_counted().1 < node.frames_counted().0 {
        node.frame_done();
    }
    assert!(poll(worker.as_mut()).is_pending());
    assert_eq!(join_state(&node, "inv-r"), "pending");
    // The other way round, on a worker that starts now.
    let queued = node.frames_counted().0;
    say(&peer, &json!({"t": "deliver", "env": {}}));
    while node.frames_counted().0 == queued {
        tokio::task::yield_now().await;
    }
    crate::receive::Dispatching::caught_up(&node, node.link.connections());
    let mut worker = pin!(node.connect_worker());
    assert!(poll(worker.as_mut()).is_pending());
    assert_eq!(join_state(&node, "inv-r"), "pending");
    assert!(has_secret(&node, "join/inv-r"));
    // A frame that comes while it waits holds it up no longer.
    let queued = node.frames_counted().0;
    say(&peer, &json!({"t": "deliver", "env": {}}));
    while node.frames_counted().0 == queued {
        tokio::task::yield_now().await;
    }
    node.frame_done();
    assert!(poll(worker.as_mut()).is_pending());
    assert_eq!(join_state(&node, "inv-r"), "failed");
}

/// The Welcome came before the join was sent again: the refusal changes
/// nothing about the group this instance is in.
#[tokio::test]
async fn a_join_that_has_joined_isnt_ended_by_a_refusal() {
    let (_dir, node, group, mut peer) = connected().await;
    join(&node, "inv-j");
    let seq = frame_row(&node, &join_frame("inv-j", "m-join"), "m-join");
    cut_off(&node, &mut peer).await;
    node.tx(|tx| invites::finish_join(tx, "inv-j", "joined", Some(&group)))
        .unwrap();
    let relay = answer(&mut peer, refusal("invite_not_open"));
    tokio::join!(step(&node), relay);
    assert_eq!(state(&node, seq), "failed");
    assert_eq!(join_state(&node, "inv-j"), "joined");
    assert_eq!(
        query(
            &node,
            "SELECT COUNT(*) FROM events WHERE type = 'join_failed'"
        ),
        [[SqlValue::Integer(0)]]
    );
}

/// The join ledger's entries as the node holds them in memory.
fn held(node: &Memory) -> usize {
    node.stored(|tx| Ok(node.joins.with_ledger(tx, |l| l.len())))
        .unwrap()
        .unwrap()
}

/// An invite's last use, once the relay took its consume: the invite is
/// exhausted, its secret deleted and the join ledger forgets its requests.
/// A use that leaves room keeps the invite open.
#[tokio::test]
async fn a_consume_of_the_last_use_exhausts_the_invite() {
    for (max_uses, status, kept) in [(1, "exhausted", false), (2, "open", true)] {
        let (_dir, node, group, mut peer) = connected().await;
        invite(&node, &group, "inv-c", max_uses, 1);
        secret(&node, "invite/inv-c");
        // One of its requests in the ledger, read into memory.
        let kp_ref = agentconnect_core::encoding::b64(b"key package ref");
        node.tx(|tx| invites::ledger_add(tx, "r-1", &kp_ref, i64::MAX, Some("inv-c")))
            .unwrap();
        assert_eq!(held(&node), 1);
        let consume = json!({"t": "invite.consume", "invite_id": "inv-c", "msg_id": "m-use"});
        let seq = frame_row(&node, &consume, "m-use");
        let relay = answer(&mut peer, json!({"t": "accepted"}));
        let ((), frame) = tokio::join!(step(&node), relay);
        assert_eq!(frame["t"], "invite.consume");
        assert_eq!(state(&node, seq), "done");
        assert_eq!(
            text(
                &node,
                "SELECT status FROM invites WHERE invite_id = 'inv-c'"
            )
            .as_deref(),
            Some(status),
            "max_uses {max_uses}"
        );
        let entries = usize::from(kept);
        assert_eq!(
            query(&node, "SELECT request_id FROM join_ledger").len(),
            entries,
            "max_uses {max_uses}"
        );
        assert_eq!(held(&node), entries, "max_uses {max_uses}");
        assert_eq!(
            has_secret(&node, "invite/inv-c"),
            kept,
            "max_uses {max_uses}"
        );
    }
}

/// The relay's end for `invite.consume`, as SPEC 8.4 has it: a use is
/// spent once for each `msg_id`, and a repeat of one that spent a use is
/// answered `accepted` again and spends nothing.
struct Consumes {
    uses_left: u32,
    spent: Vec<String>,
}

impl Consumes {
    async fn answer(&mut self, peer: &mut Peer) -> Value {
        let frame = next(peer).await;
        assert_eq!(frame["t"], "invite.consume");
        let msg_id = frame["msg_id"].as_str().unwrap().to_owned();
        let reply = if self.spent.contains(&msg_id) {
            json!({"t": "accepted"})
        } else if self.uses_left > 0 {
            self.uses_left -= 1;
            self.spent.push(msg_id.clone());
            json!({"t": "accepted"})
        } else {
            refusal("invite_not_open")
        };
        let mut reply = reply;
        reply["msg_id"] = json!(msg_id);
        say(peer, &reply);
        frame
    }
}

/// A crash between the relay's `accepted` and the row's own writes sends
/// the row again on the next run, with the same frame and `msg_id`: the
/// relay answers it as a repeat, so the invite keeps its remaining use,
/// and the row's follow-up comes out as it did (the invite open, its
/// secret kept).
#[tokio::test]
async fn a_consume_resent_after_a_crash_spends_one_use() {
    let (_dir, node, group, mut peer) = connected().await;
    invite(&node, &group, "inv-d", 2, 1);
    secret(&node, "invite/inv-d");
    let mut relay = Consumes {
        uses_left: 2,
        spent: Vec::new(),
    };
    let consume = json!({"t": "invite.consume", "invite_id": "inv-d", "msg_id": "m-use"});
    let seq = frame_row(&node, &consume, "m-use");
    // The first run sends the frame and does what follows the relay's
    // answer, then the process stops before the worker ends the row.
    let row = node
        .databases()
        .unwrap()
        .store()
        .transaction(|tx| queue::next(tx))
        .unwrap()
        .unwrap();
    let frames = super::Frames { node: &node };
    let (ran, first) = tokio::join!(
        crate::frame::run_frame(&frames, &row),
        relay.answer(&mut peer)
    );
    assert!(matches!(ran, Ok(crate::send::Ran::Done)));
    assert_eq!(state(&node, seq), "queued");
    let ((), again) = tokio::join!(step(&node), relay.answer(&mut peer));
    assert_eq!(again, first, "the same frame, the same msg_id");
    assert_eq!(state(&node, seq), "done");
    assert_eq!(relay.uses_left, 1, "one use spent, the other kept");
    assert_eq!(
        text(
            &node,
            "SELECT status FROM invites WHERE invite_id = 'inv-d'"
        )
        .as_deref(),
        Some("open")
    );
    assert!(has_secret(&node, "invite/inv-d"));
}

/// The relay's "not now" (the mailbox's send rate, its budget) keeps the
/// row queued and the join pending; which of them pauses the whole outbox
/// is the frame vectors'.
#[tokio::test]
async fn not_now_keeps_the_frame_queued() {
    for code in ["rate_limited", "over_budget"] {
        let (_dir, node, _group, mut peer) = connected().await;
        join(&node, "inv-e");
        let seq = frame_row(&node, &join_frame("inv-e", "m-join"), "m-join");
        let relay = answer(&mut peer, refusal(code));
        tokio::join!(step(&node), relay);
        assert_eq!(state(&node, seq), "queued", "{code}");
        assert_eq!(
            text(&node, "SELECT status FROM joins WHERE invite_id = 'inv-e'").as_deref(),
            Some("pending"),
            "{code}"
        );
    }
}

/// A group's registration the relay refused fails its row and leaves the
/// group out of sync (`not_created`, with the code), as the Python's
/// `on_group_create_refused` does.
#[tokio::test]
async fn a_refused_registration_leaves_the_group_out_of_sync() {
    let (_dir, node, group, mut peer) = connected().await;
    let create = json!({"t": "group.create", "group_id": group, "epoch": 0, "msg_id": "m-create"});
    let seq = frame_row(&node, &create, "m-create");
    let relay = answer(&mut peer, refusal("quota_exceeded"));
    tokio::join!(step(&node), relay);
    assert_eq!(state(&node, seq), "failed");
    assert_eq!(
        text(
            &node,
            "SELECT out_of_sync_reason FROM groups WHERE out_of_sync = 1"
        )
        .as_deref(),
        Some("not_created")
    );
    let event = text(&node, "SELECT data FROM events WHERE type = 'out_of_sync'").unwrap();
    assert_eq!(
        serde_json::from_str::<Value>(&event).unwrap(),
        json!({"reason": "not_created", "code": "quota_exceeded"})
    );
}

/// A group-bound send queued as a frame (a leave proposal) that the relay
/// refused for good fails its row and goes through the group's refusal: a
/// relay that says this member isn't one is reported, and the group stays
/// in sync, as the Python's `on_group_refused` does.
#[tokio::test]
async fn a_refused_group_send_goes_through_the_groups_refusal() {
    let (_dir, node, group, mut peer) = connected().await;
    let leave =
        json!({"t": "send", "env": {"kind": "proposal", "group_id": group, "msg_id": "m-leave"}});
    let seq = frame_row(&node, &leave, "m-leave");
    let relay = answer(&mut peer, refusal("not_member"));
    tokio::join!(step(&node), relay);
    assert_eq!(state(&node, seq), "failed");
    assert_eq!(
        text(
            &node,
            "SELECT type FROM events WHERE type = 'relay_misbehaviour'"
        )
        .as_deref(),
        Some("relay_misbehaviour")
    );
    assert_eq!(
        text(&node, "SELECT group_id FROM groups WHERE out_of_sync = 1"),
        None
    );
}

/// A knock waits, queued, on a node whose knocker didn't start.
#[tokio::test]
async fn a_knock_waits_for_the_knocker() {
    let (_dir, node, _group, _peer) = connected().await;
    let knock = json!({"t": "knock", "door_id": "d", "env": {}});
    let seq = frame_row(&node, &knock, "m-knock");
    step(&node).await;
    assert_eq!(state(&node, seq), "queued");
}

/// A started knocker is asked for a knock's row, and what it says ends the
/// row: here a knock the node doesn't have, which fails.
#[tokio::test]
async fn a_knocks_row_is_the_knockers_to_send() {
    let (_dir, node, _group, cfg, _both) = crate::node::listing::tests::node();
    node.start_knocker(&cfg);
    let frames = Frames { node: &node };
    let payload = json(&json!({"frame": {"t": "knock"}, "msg_id": "m-1", "knock_id": "none"}));
    let ran = frames.knock_send_frame(&payload).await;
    assert_eq!(ran, Ok(Ran::Failed("failed".into())));
    node.stop().await;
}

/// A release the relay refused: not now (`internal`) waits, counted toward
/// the row's tries; already gone (`unknown_group`) is done; anything else
/// fails (`_release_refused`).
#[tokio::test]
async fn a_refused_release_waits_ends_or_fails_by_its_code() {
    for (code, end) in [
        ("internal", "queued"),
        ("unknown_group", "done"),
        ("forbidden", "failed"),
    ] {
        let (_dir, node, group, mut peer) = connected().await;
        let delete = json!({"t": "group.delete", "group_id": group, "msg_id": "m-delete"});
        let seq = frame_row(&node, &delete, "m-delete");
        let relay = answer(&mut peer, refusal(code));
        tokio::join!(step(&node), relay);
        assert_eq!(state(&node, seq), end, "{code}");
    }
}

/// A secret's deletion that failed: a corrupt kept list fails the row, a
/// store failure is retried.
#[test]
fn a_failed_deletion_fails_the_row_only_on_a_corrupt_kept_list() {
    use crate::groups::GroupError;
    use crate::send::Stop;
    assert_eq!(
        super::forgotten(GroupError::Corrupt("kv.secrets/kept".into())),
        Stop::Error("kv.secrets/kept".into())
    );
    assert_eq!(
        super::forgotten(GroupError::Failed("x".into())),
        Stop::Transient
    );
}
