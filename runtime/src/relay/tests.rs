use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use agentconnect_core::Identity;
use agentconnect_core::clock::FakeClock;
use agentconnect_core::rng::Rng;
use tokio::sync::mpsc::UnboundedReceiver;

use super::*;
use crate::platform::{HttpResponse, ManualTimer, MemoryTransport, Peer, TransportError};

const URL: &str = "wss://relay.example.org/v0/ws";
const HOST: &str = "relay.example.org";

struct World {
    clock: Arc<FakeClock>,
    timer: Arc<ManualTimer>,
    instance: Arc<Instance>,
    rng: Rng,
}

fn world(label: &str) -> World {
    let clock = Arc::new(FakeClock::new(Duration::from_hours(482_136)));
    let rng = Rng::for_test(label);
    let instance = Identity::generate(&rng)
        .unwrap()
        .create_instance(&rng, clock.as_ref())
        .unwrap();
    World {
        timer: Arc::new(ManualTimer::new(Arc::clone(&clock))),
        clock,
        instance: Arc::new(instance),
        rng,
    }
}

type Link = RelayLink<MemoryTransport, ManualTimer>;

/// A link on a memory transport, running; the connections it opens and the
/// frames it hands over.
fn running(w: &World) -> (Arc<Link>, UnboundedReceiver<(String, Peer)>, FrameReceiver) {
    running_for(w, HOST)
}

/// [`running`], for a relay host the link signs with.
fn running_for(
    w: &World,
    host: &str,
) -> (Arc<Link>, UnboundedReceiver<(String, Peer)>, FrameReceiver) {
    let (transport, incoming) =
        MemoryTransport::new(|_| Err(TransportError::Request("none".into())));
    let (frames_tx, frames) = frame_channel(FRAME_QUEUE, FRAME_QUEUE_BYTES);
    let backoff = Backoff::new(1.0, 8.0, 2.0, Rng::for_test("relay-backoff")).unwrap();
    let link = Arc::new(
        RelayLink::new(
            URL,
            host,
            Arc::clone(&w.instance),
            w.clock.clone(),
            Arc::clone(&w.timer),
            Arc::new(transport),
            backoff,
            frames_tx,
        )
        .unwrap(),
    );
    let runner = Arc::clone(&link);
    tokio::spawn(async move { runner.run().await });
    (link, incoming, frames)
}

fn nonce(rng: &Rng) -> String {
    let mut n = [0u8; NONCE_LEN];
    rng.fill(&mut n).unwrap();
    b64(&n)
}

async fn next(peer: &mut Peer) -> Value {
    serde_json::from_str(&peer.from_runtime.recv().await.unwrap()).unwrap()
}

fn say(peer: &Peer, frame: &Value) {
    peer.to_runtime.send(frame.to_string()).unwrap();
}

/// Accept the next connection and run the handshake to `ready`.
async fn accept(w: &World, incoming: &mut UnboundedReceiver<(String, Peer)>) -> Peer {
    accept_as(w, incoming, &json!({})).await
}

/// [`accept`], from a relay whose `ready` also has the fields of `more`.
async fn accept_as(
    w: &World,
    incoming: &mut UnboundedReceiver<(String, Peer)>,
    more: &Value,
) -> Peer {
    let (url, mut peer) = incoming.recv().await.unwrap();
    assert_eq!(url, URL);
    say(&peer, &json!({"t": "challenge", "nonce": nonce(&w.rng)}));
    let auth = next(&mut peer).await;
    assert_eq!(auth["t"], "auth");
    assert_eq!(auth["sig_key"], b64(&w.instance.public_key()));
    assert_eq!(
        b64_decode(auth["sig"].as_str().unwrap(), "sig")
            .unwrap()
            .len(),
        64
    );
    let mut ready = json!({"t": "ready", "mailbox_id": w.instance.mailbox_id()});
    let more = more.as_object().unwrap().clone();
    ready.as_object_mut().unwrap().extend(more);
    say(&peer, &ready);
    peer
}

#[tokio::test]
async fn it_authenticates_then_hands_frames_over_with_the_drain_flag() {
    let w = world("relay-auth");
    let (link, mut incoming, mut frames) = running(&w);
    let peer = accept(&w, &mut incoming).await;
    link.wait_connected().await;
    assert!(link.connected() && link.draining());
    assert_eq!(link.connections(), 1);

    say(&peer, &json!({"t": "deliver", "seq": 1}));
    say(&peer, &json!({"t": "drained"}));
    say(&peer, &json!({"t": "deliver", "seq": 2}));
    // Frames the relay can't send: dropped, not passed on.
    peer.to_runtime.send("[1]".into()).unwrap();
    peer.to_runtime.send("not json".into()).unwrap();
    say(&peer, &json!({"t": CAUGHT_UP}));
    say(&peer, &json!({"t": "deliver", "seq": 3}));

    assert_eq!(
        frames.recv().await.unwrap(),
        json!({"t": "deliver", "seq": 1, DRAIN_KEY: true, CONNECTION_KEY: 1})
    );
    assert_eq!(
        frames.recv().await.unwrap(),
        json!({"t": CAUGHT_UP, "connection": 1})
    );
    assert_eq!(
        frames.recv().await.unwrap(),
        json!({"t": "deliver", "seq": 2, DRAIN_KEY: false, CONNECTION_KEY: 1})
    );
    assert_eq!(
        frames.recv().await.unwrap(),
        json!({"t": "deliver", "seq": 3, DRAIN_KEY: false, CONNECTION_KEY: 1})
    );
    assert!(!link.draining());
    link.stop();
}

#[tokio::test]
async fn a_request_gets_its_own_answer_and_others_pass_on() {
    let w = world("relay-request");
    let (link, mut incoming, mut frames) = running(&w);
    let mut peer = accept(&w, &mut incoming).await;
    link.wait_connected().await;

    let sent = Arc::new(AtomicU64::new(0));
    let asking = Arc::clone(&link);
    let counter = Arc::clone(&sent);
    let ok = tokio::spawn(async move {
        asking
            .request(&json!({"t": "send", "msg_id": "m1"}), "m1", || {
                counter.fetch_add(1, Ordering::SeqCst);
            })
            .await
    });
    assert_eq!(next(&mut peer).await["msg_id"], "m1");
    // An answer for nobody waiting goes to the engine.
    say(&peer, &json!({"t": "accepted", "msg_id": "other"}));
    say(&peer, &json!({"t": "accepted", "msg_id": "m1"}));
    assert_eq!(ok.await.unwrap().unwrap()["msg_id"], "m1");
    assert_eq!(sent.load(Ordering::SeqCst), 1);
    assert_eq!(frames.recv().await.unwrap()["msg_id"], "other");

    let asking = Arc::clone(&link);
    let refused = tokio::spawn(async move {
        asking
            .request(&json!({"t": "send", "msg_id": "m2"}), "m2", || {})
            .await
    });
    next(&mut peer).await;
    say(
        &peer,
        &json!({"t": "error", "msg_id": "m2", "code": "epoch_conflict", "detail": "behind", "current_epoch": 7}),
    );
    assert_eq!(
        refused.await.unwrap(),
        Err(RelayError::Refused {
            code: "epoch_conflict".into(),
            why: None,
            current_epoch: Some(7),
            retry_after: None,
        })
    );
    link.stop();
}

#[tokio::test]
async fn a_dropped_link_fails_what_waits_then_reconnects_after_the_backoff() {
    let w = world("relay-drop");
    let (link, mut incoming, _frames) = running(&w);
    let mut peer = accept(&w, &mut incoming).await;
    link.wait_connected().await;

    let asking = Arc::clone(&link);
    let waiting = tokio::spawn(async move {
        asking
            .request(&json!({"t": "send", "msg_id": "m"}), "m", || {})
            .await
    });
    next(&mut peer).await;
    drop(peer); // the relay goes away
    assert!(matches!(
        waiting.await.unwrap(),
        Err(RelayError::NotConnected(_))
    ));
    assert!(!link.connected());
    assert!(matches!(
        link.send(&json!({"t": "ack"})).await,
        Err(RelayError::NotConnected(_))
    ));

    // Nothing reconnects before the backoff's delay.
    while w.timer.waiting() == 0 {
        tokio::task::yield_now().await;
    }
    assert!(incoming.try_recv().is_err());
    w.timer.advance(Duration::from_secs(1));
    let _peer = accept(&w, &mut incoming).await;
    link.wait_connected().await;
    assert_eq!(link.connections(), 2);
    assert!(link.draining(), "a new drain on every connection");
    link.stop();
}

/// A relay says at sign-in what else it takes. A client that knows none of
/// it signs in all the same (`testdata/relay-frames.json`).
#[tokio::test]
async fn it_signs_in_to_a_relay_with_and_without_features() {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../testdata/relay-frames.json");
    let vectors: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    for case in ["without_features", "with_features"] {
        let mut ready = vectors["ready"][case].clone();
        let w = world("relay-features");
        ready["mailbox_id"] = json!(w.instance.mailbox_id());
        let (link, mut incoming, _frames) = running(&w);
        let (_, mut peer) = incoming.recv().await.unwrap();
        say(&peer, &json!({"t": "challenge", "nonce": nonce(&w.rng)}));
        assert_eq!(next(&mut peer).await["t"], "auth");
        say(&peer, &ready);
        link.wait_connected().await;
        assert!(link.connected() && link.draining(), "{case}");
        let takes = link.supports(Feature::ResyncRequest);
        assert_eq!(takes, case == "with_features");
        link.stop();
    }
}

/// What the relay takes is known for this connection only: not once it is
/// lost, and not on the next one if that `ready` doesn't name it. Names that
/// aren't known, and a field that isn't a list of names, say nothing.
#[tokio::test]
async fn a_feature_counts_only_for_the_connection_that_named_it() {
    let w = world("relay-features-of-a-connection");
    let (link, mut incoming, _frames) = running(&w);
    assert!(!link.supports(Feature::ResyncRequest), "not connected yet");
    let known = "resync_request";
    let cases = [
        (json!([known]), true),
        (json!([]), false),
        (json!(["another", 7, null, known]), true),
        (json!(["another", "resync_request "]), false),
        (json!(known), false),
        (json!({ known: true }), false),
        (json!(null), false),
    ];
    for (features, takes) in cases {
        let (_, mut peer) = incoming.recv().await.unwrap();
        say(&peer, &json!({"t": "challenge", "nonce": nonce(&w.rng)}));
        assert_eq!(next(&mut peer).await["t"], "auth");
        let mailbox = w.instance.mailbox_id();
        say(
            &peer,
            &json!({"t": "ready", "mailbox_id": mailbox, "features": features}),
        );
        link.wait_connected().await;
        assert_eq!(link.supports(Feature::ResyncRequest), takes, "{features}");
        drop(peer);
        while w.timer.waiting() == 0 {
            tokio::task::yield_now().await;
        }
        assert!(!link.connected());
        assert!(!link.supports(Feature::ResyncRequest), "{features}: lost");
        w.timer.advance(Duration::from_secs(8));
    }
    link.stop();
}

#[tokio::test]
async fn a_bad_handshake_is_never_up_and_tries_again() {
    for bad in [
        json!({"t": "ready"}),
        json!({"t": "challenge"}),
        json!({"t": "challenge", "nonce": "***"}),
        json!({"t": "challenge", "nonce": b64(&[1, 2, 3])}),
        json!({"t": "challenge", "nonce": 7}),
    ] {
        let w = world("relay-bad-handshake");
        let (link, mut incoming, _frames) = running(&w);
        let (_, mut peer) = incoming.recv().await.unwrap();
        say(&peer, &bad);
        reconnects_before_the_answer_timeout(&w, &mut incoming).await;
        // Never signed: nothing went back on that connection.
        assert!(peer.from_runtime.try_recv().is_err(), "{bad}");
        assert!(!link.connected(), "{bad}");
        assert_eq!(link.connections(), 0);
        link.stop();
    }

    // A `ready` for another mailbox is a failed authentication.
    let w = world("relay-wrong-mailbox");
    let (link, mut incoming, _frames) = running(&w);
    let (_, mut peer) = incoming.recv().await.unwrap();
    say(&peer, &json!({"t": "challenge", "nonce": nonce(&w.rng)}));
    next(&mut peer).await;
    say(&peer, &json!({"t": "ready", "mailbox_id": "someone-else"}));
    reconnects_before_the_answer_timeout(&w, &mut incoming).await;
    assert!(!link.connected());
    assert_eq!(link.connections(), 0);
    link.stop();
}

/// The link opens a new connection within the backoff's cap: the refusal
/// ended the handshake, not [`REQUEST_TIMEOUT`] running out.
async fn reconnects_before_the_answer_timeout(
    w: &World,
    incoming: &mut UnboundedReceiver<(String, Peer)>,
) {
    for _ in 0..9 {
        for _ in 0..16 {
            tokio::task::yield_now().await;
        }
        if incoming.try_recv().is_ok() {
            return;
        }
        w.timer.advance(Duration::from_secs(1));
    }
    panic!("no new connection within the backoff's cap");
}

#[tokio::test]
async fn a_request_with_no_answer_times_out_as_not_connected() {
    let w = world("relay-timeout");
    let (link, mut incoming, _frames) = running(&w);
    let mut peer = accept(&w, &mut incoming).await;
    link.wait_connected().await;
    let sent = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let (asking, count) = (Arc::clone(&link), Arc::clone(&sent));
    let waiting = tokio::spawn(async move {
        asking
            .request(&json!({"t": "send", "msg_id": "m"}), "m", move || {
                count.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            })
            .await
    });
    next(&mut peer).await;
    while w.timer.waiting() == 0 {
        tokio::task::yield_now().await;
    }
    w.timer.advance(REQUEST_TIMEOUT);
    assert!(matches!(
        waiting.await.unwrap(),
        Err(RelayError::NotConnected(_))
    ));
    assert_eq!(
        sent.load(std::sync::atomic::Ordering::SeqCst),
        1,
        "on_sent once"
    );
    // The wait left no trace: the caller's resend of the same msg_id goes
    // out and gets its answer.
    let l = Arc::clone(&link);
    let again = tokio::spawn(async move {
        l.request(&json!({"t": "send", "msg_id": "m"}), "m", || {})
            .await
    });
    assert_eq!(next(&mut peer).await["msg_id"], "m");
    say(&peer, &json!({"t": "accepted", "msg_id": "m"}));
    assert_eq!(again.await.unwrap().unwrap()["t"], "accepted");
    link.stop();
}

#[tokio::test]
async fn kick_drops_the_connection_and_stop_ends_the_link() {
    let w = world("relay-kick");
    let (link, mut incoming, _frames) = running(&w);
    let _peer = accept(&w, &mut incoming).await;
    link.wait_connected().await;
    link.kick();
    while w.timer.waiting() == 0 {
        tokio::task::yield_now().await;
    }
    assert!(!link.connected());
    link.stop();
    w.timer.advance(Duration::from_secs(8));
    tokio::task::yield_now().await;
    assert!(incoming.try_recv().is_err(), "stopped: no new connection");
}

// -- REST -----------------------------------------------------------------

type Rest = RelayRest<MemoryTransport, ManualTimer>;

fn rest(
    w: &World,
    last_ts: u64,
    answer: impl Fn(&HttpRequest) -> Result<HttpResponse, TransportError> + Send + Sync + 'static,
) -> (Rest, Arc<Mutex<Vec<u64>>>) {
    let stored = Arc::new(Mutex::new(Vec::new()));
    let keep = Arc::clone(&stored);
    let (transport, _incoming) = MemoryTransport::new(answer);
    let r = RelayRest::new(
        "https://relay.example.org/",
        HOST,
        Arc::clone(&w.instance),
        w.clock.clone(),
        Arc::clone(&w.timer),
        Arc::new(transport),
        last_ts,
        Some(Box::new(move |ts| {
            keep.lock().unwrap().push(ts);
            Ok(())
        })),
    )
    .unwrap();
    (r, stored)
}

/// A `ts` `on_ts` couldn't store is never signed: the request isn't sent,
/// and the next `ts` is later still.
#[tokio::test]
async fn a_ts_that_isnt_stored_is_never_signed() {
    let w = world("rest-unkept");
    let now = unix_seconds(w.clock.as_ref());
    let failing = Arc::new(std::sync::atomic::AtomicBool::new(true));
    let fails = Arc::clone(&failing);
    let (transport, _incoming) = MemoryTransport::new(|_| json_answer(204, &json!({})));
    let r = RelayRest::new(
        "https://relay.example.org/",
        HOST,
        Arc::clone(&w.instance),
        w.clock.clone(),
        Arc::clone(&w.timer),
        Arc::new(transport),
        0,
        Some(Box::new(move |_| {
            if fails.load(std::sync::atomic::Ordering::SeqCst) {
                return Err("disk full".into());
            }
            Ok(())
        })),
    )
    .unwrap();
    assert_eq!(
        r.revoke_invite("i").await,
        Err(RelayError::TsNotKept("disk full".into()))
    );
    assert_eq!(
        r.authorization("GET", "/v0/x", b"").unwrap_err().code(),
        "ts_not_kept"
    );
    assert!(r.transport.requests().is_empty(), "nothing sent");
    failing.store(false, std::sync::atomic::Ordering::SeqCst);
    assert_eq!(r.next_ts(), Ok(now + 2), "never one it couldn't store");
    assert_eq!(r.revoke_invite("i").await, Ok(()));
    assert_eq!(r.transport.requests().len(), 1);
}

/// A `ts` is stored under the lock that hands it out: `on_ts` runs while
/// the next request waits, so two requests at once store theirs in the
/// order they took them, and a lower one never overwrites a higher one.
#[test]
fn a_ts_is_stored_before_the_next_is_handed_out() {
    let w = world("rest-ordered");
    let rest: Arc<std::sync::OnceLock<Arc<Rest>>> = Arc::new(std::sync::OnceLock::new());
    let seen = Arc::new(Mutex::new(Vec::new()));
    let (inside, log) = (Arc::clone(&rest), Arc::clone(&seen));
    let (transport, _incoming) = MemoryTransport::new(|_| json_answer(204, &json!({})));
    let r = Arc::new(
        RelayRest::new(
            "https://relay.example.org/",
            HOST,
            Arc::clone(&w.instance),
            w.clock.clone(),
            Arc::clone(&w.timer),
            Arc::new(transport),
            0,
            Some(Box::new(move |ts| {
                let r = inside.get().expect("set before any request");
                let held = r.last_ts.try_lock().is_err();
                log.lock().unwrap().push((ts, held));
                Ok(())
            })),
        )
        .unwrap(),
    );
    assert!(rest.set(Arc::clone(&r)).is_ok());
    let first = r.next_ts().unwrap();
    let second = r.next_ts().unwrap();
    assert_eq!(
        *seen.lock().unwrap(),
        [(first, true), (second, true)],
        "each stored while the lock is held"
    );
}

// A responder's answer: every responder returns a `Result`.
#[allow(clippy::unnecessary_wraps)]
fn json_answer(status: u16, body: &Value) -> Result<HttpResponse, TransportError> {
    Ok(HttpResponse {
        status,
        headers: Vec::new(),
        body: body.to_string().into_bytes(),
    })
}

#[test]
fn rest_ts_is_strictly_increasing_stored_and_reset_when_far_ahead() {
    let w = world("rest-ts");
    let now = unix_seconds(w.clock.as_ref());
    let (r, stored) = rest(&w, 0, |_| json_answer(200, &json!({})));
    assert_eq!(r.next_ts(), Ok(now));
    assert_eq!(r.next_ts(), Ok(now + 1), "never the same ts twice");
    assert_eq!(*stored.lock().unwrap(), [now, now + 1]);

    // A restart in the same second starts above the last one stored.
    let (r, _) = rest(&w, now + 5, |_| json_answer(200, &json!({})));
    assert_eq!(r.next_ts(), Ok(now + 6));
    // One far ahead of the clock (it was wrong once) is dropped.
    let (r, _) = rest(&w, now + REST_TS_LEAD_SECS + 10, |_| {
        json_answer(200, &json!({}))
    });
    assert_eq!(r.next_ts(), Ok(now));
}

#[tokio::test]
async fn rest_calls_are_signed_and_their_errors_mapped() {
    let w = world("rest-calls");
    let (r, _) = rest(&w, 0, |req| match req.method.as_str() {
        "POST" => json_answer(201, &json!({"status": "open"})),
        "GET" => json_answer(404, &json!({"code": "invite_not_open", "detail": "gone"})),
        _ => Ok(HttpResponse {
            status: 502,
            headers: Vec::new(),
            body: b"<html>".to_vec(),
        }),
    });
    let meta = Map::from_iter([("invite_id".to_owned(), json!("i"))]);
    assert_eq!(r.create_invite(meta).await.unwrap()["status"], "open");
    assert_eq!(
        r.invite_meta("i").await,
        Err(RelayError::answered("invite_not_open", "gone"))
    );
    assert_eq!(r.close_door("d").await.unwrap_err().code(), "internal");

    let sent = r.transport.requests();
    let posted = &sent[0];
    assert_eq!(posted.url, "https://relay.example.org/v0/invites");
    let auth = &posted
        .headers
        .iter()
        .find(|(k, _)| k == "authorization")
        .unwrap()
        .1;
    let parts: Vec<&str> = auth
        .strip_prefix("AgentConnect-Ed25519 ")
        .unwrap()
        .split('.')
        .collect();
    assert_eq!(parts[0], b64(&w.instance.public_key()));
    assert_eq!(b64_decode(parts[2], "sig").unwrap().len(), 64);
    let body: Value = serde_json::from_slice(&posted.body).unwrap();
    assert_eq!(body["inviter_mailbox"], w.instance.mailbox_id());
    // GET is unsigned.
    assert!(sent[1].headers.iter().all(|(k, _)| k != "authorization"));

    let (r, _) = rest(&w, 0, |_| Err(TransportError::Request("refused".into())));
    assert_eq!(
        r.revoke_invite("i").await.unwrap_err().code(),
        "relay_unreachable"
    );
    let (r, _) = rest(&w, 0, |_| {
        Ok(HttpResponse {
            status: 200,
            headers: Vec::new(),
            body: b"[]".to_vec(),
        })
    });
    assert_eq!(
        r.revoke_invite("i").await.unwrap_err().code(),
        "bad_response"
    );
}

#[tokio::test]
async fn a_restarting_relay_is_signed_again_once_after_its_wait() {
    let w = world("rest-restart");
    let calls = Arc::new(AtomicU64::new(0));
    let count = Arc::clone(&calls);
    let (r, stored) = rest(&w, 0, move |_| {
        if count.fetch_add(1, Ordering::SeqCst) == 0 {
            json_answer(429, &json!({"code": "rate_limited", "retry_after": 5}))
        } else {
            json_answer(201, &json!({"door_id": "d"}))
        }
    });
    let r = Arc::new(r);
    let calling = Arc::clone(&r);
    let door = tokio::spawn(async move { calling.create_door("d", 9).await });
    while w.timer.waiting() == 0 {
        tokio::task::yield_now().await;
    }
    assert_eq!(
        calls.load(Ordering::SeqCst),
        1,
        "waits before signing again"
    );
    w.timer.advance(Duration::from_secs(5));
    assert_eq!(door.await.unwrap().unwrap()["door_id"], "d");
    assert_eq!(calls.load(Ordering::SeqCst), 2);
    let ts = stored.lock().unwrap().clone();
    assert!(ts[1] > ts[0], "a fresh signature");

    // Too long a wait, or another code: no retry.
    for answer in [
        json!({"code": "rate_limited", "retry_after": RESTART_RETRY_MAX_SECS + 1}),
        json!({"code": "quota_exceeded", "retry_after": 5}),
    ] {
        let (r, _) = rest(&w, 0, move |_| json_answer(429, &answer));
        assert!(r.close_door("d").await.is_err());
        assert_eq!(r.transport.requests().len(), 1);
    }
}

#[tokio::test]
async fn a_handshake_that_goes_wrong_ends_the_connection() {
    // The relay says nothing: the handshake gives up after the timeout.
    let w = world("relay-silent");
    let (link, mut incoming, _frames) = running(&w);
    let (_, _silent) = incoming.recv().await.unwrap();
    while w.timer.waiting() == 0 {
        tokio::task::yield_now().await;
    }
    w.timer.advance(REQUEST_TIMEOUT);
    reconnects_before_the_answer_timeout(&w, &mut incoming).await;
    assert_eq!(link.connections(), 0);
    link.stop();

    // A first frame that isn't JSON, or isn't an object.
    for raw in ["not json", "[1]"] {
        let w = world("relay-unparsable");
        let (link, mut incoming, _frames) = running(&w);
        let (_, peer) = incoming.recv().await.unwrap();
        peer.to_runtime.send(raw.into()).unwrap();
        reconnects_before_the_answer_timeout(&w, &mut incoming).await;
        link.stop();
    }

    // The relay closes before the answer to its challenge.
    let w = world("relay-closed");
    let (link, mut incoming, _frames) = running(&w);
    let (
        _,
        Peer {
            to_runtime,
            from_runtime,
            ..
        },
    ) = incoming.recv().await.unwrap();
    drop(from_runtime);
    to_runtime
        .send(json!({"t": "challenge", "nonce": nonce(&w.rng)}).to_string())
        .unwrap();
    reconnects_before_the_answer_timeout(&w, &mut incoming).await;
    link.stop();

    // A relay host the core can't sign for.
    let w = world("relay-bad-host");
    let (link, mut incoming, _frames) = running_for(&w, "");
    let (_, peer) = incoming.recv().await.unwrap();
    say(&peer, &json!({"t": "challenge", "nonce": nonce(&w.rng)}));
    reconnects_before_the_answer_timeout(&w, &mut incoming).await;
    assert_eq!(link.connections(), 0);
    link.stop();
}

#[tokio::test]
async fn nobody_to_connect_to_is_a_broken_link_that_tries_again() {
    let w = world("relay-nobody");
    let (link, incoming, _frames) = running(&w);
    drop(incoming); // the memory transport now refuses every connect
    while w.timer.waiting() == 0 {
        tokio::task::yield_now().await;
    }
    assert!(!link.connected());
    assert!(matches!(
        link.request(&json!({"t": "send"}), "m", || {}).await,
        Err(RelayError::NotConnected(_))
    ));
    link.stop();
}

#[tokio::test]
async fn a_write_that_fails_takes_the_link_down() {
    let w = world("relay-write");
    let (link, mut incoming, _frames) = running(&w);
    let Peer {
        to_runtime,
        mut from_runtime,
        ..
    } = incoming.recv().await.unwrap().1;
    to_runtime
        .send(json!({"t": "challenge", "nonce": nonce(&w.rng)}).to_string())
        .unwrap();
    from_runtime.recv().await.unwrap();
    to_runtime
        .send(json!({"t": "ready", "mailbox_id": w.instance.mailbox_id()}).to_string())
        .unwrap();
    link.wait_connected().await;
    drop(from_runtime); // the relay's end stops reading
    assert!(matches!(
        link.send(&json!({"t": "ack"})).await,
        Err(RelayError::NotConnected(_))
    ));
    while link.connected() {
        tokio::task::yield_now().await;
    }
    link.stop();
}

#[tokio::test]
async fn an_error_frame_with_odd_fields_is_still_a_refusal() {
    let w = world("relay-odd-error");
    let (link, mut incoming, _frames) = running(&w);
    let mut peer = accept(&w, &mut incoming).await;
    link.wait_connected().await;
    let asking = Arc::clone(&link);
    let refused = tokio::spawn(async move {
        asking
            .request(&json!({"t": "send", "msg_id": "m"}), "m", || {})
            .await
    });
    next(&mut peer).await;
    say(
        &peer,
        &json!({"t": "error", "msg_id": "m", "code": 5, "detail": null}),
    );
    assert_eq!(refused.await.unwrap(), Err(RelayError::answered("5", "")));
    link.stop();
}

#[tokio::test]
async fn a_second_request_on_a_pending_msg_id_is_refused_and_the_first_still_gets_its_answer() {
    let w = world("relay-duplicate-pending");
    let (link, mut incoming, _frames) = running(&w);
    let mut peer = accept(&w, &mut incoming).await;
    link.wait_connected().await;
    let first = {
        let link = Arc::clone(&link);
        tokio::spawn(async move {
            link.request(&json!({"t": "send", "msg_id": "m"}), "m", || {})
                .await
        })
    };
    next(&mut peer).await;
    // The same id again, while the first waits: refused, and nothing is written.
    assert_eq!(
        link.request(&json!({"t": "send", "msg_id": "m"}), "m", || {})
            .await,
        Err(RelayError::Pending("m".into()))
    );
    // Another id is not in its way.
    let other = {
        let link = Arc::clone(&link);
        tokio::spawn(async move {
            link.request(&json!({"t": "send", "msg_id": "n"}), "n", || {})
                .await
        })
    };
    let written = next(&mut peer).await;
    assert_eq!(written["msg_id"], "n");
    say(&peer, &json!({"t": "accepted", "msg_id": "n"}));
    say(&peer, &json!({"t": "accepted", "msg_id": "m", "epoch": 3}));
    assert_eq!(first.await.unwrap().unwrap()["epoch"], 3);
    assert_eq!(other.await.unwrap().unwrap()["t"], "accepted");
    // Answered, the id is free again.
    let again = {
        let link = Arc::clone(&link);
        tokio::spawn(async move {
            link.request(&json!({"t": "send", "msg_id": "m"}), "m", || {})
                .await
        })
    };
    next(&mut peer).await;
    say(&peer, &json!({"t": "accepted", "msg_id": "m"}));
    assert!(again.await.unwrap().is_ok());
    link.stop();
}

#[tokio::test]
async fn a_request_that_ends_leaves_a_later_one_on_the_same_msg_id_alone() {
    let w = world("relay-own-entry");
    let (link, mut incoming, _frames) = running(&w);
    let mut peer = accept(&w, &mut incoming).await;
    link.wait_connected().await;
    let first = {
        let link = Arc::clone(&link);
        tokio::spawn(async move {
            link.request(&json!({"t": "send", "msg_id": "m"}), "m", || {})
                .await
        })
    };
    next(&mut peer).await;
    // The first request is told its answer won't come, but has not run yet
    // (as when the link went down): the caller's resend is already waiting
    // under the same id when it does.
    drop(link.link().pending.remove("m"));
    let (later, mut answer) = oneshot::channel();
    link.link().pending.insert(
        "m".into(),
        Waiter {
            mark: Duration::ZERO,
            request: u64::MAX,
            answer: later,
        },
    );
    assert!(matches!(
        first.await.unwrap(),
        Err(RelayError::NotConnected(_))
    ));
    // The first request's cleanup left the later entry in place.
    {
        let state = link.link();
        assert!(
            state
                .pending
                .get("m")
                .is_some_and(|w| w.request == u64::MAX),
            "the later entry is still waiting"
        );
    }
    assert!(answer.try_recv().is_err(), "nothing was sent to it");
    link.stop();
}

#[test]
fn errors_and_clients_say_little() {
    assert_eq!(RelayError::NotConnected("x".into()).code(), "not_connected");
    assert_eq!(RelayError::Pending("m".into()).code(), "request_pending");
    let w = world("relay-debug");
    let (link, _incoming, _frames) = {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let _guard = rt.enter();
        running(&w)
    };
    let shown = format!("{link:?}");
    assert!(
        shown.contains(URL) && !shown.contains(&w.instance.mailbox_id()),
        "{shown}"
    );
    let (r, _) = rest(&w, 0, |_| json_answer(200, &json!({})));
    let shown = format!("{r:?}");
    assert!(
        shown.contains("https://relay.example.org") && !shown.contains("Ed25519"),
        "{shown}"
    );
}

#[tokio::test]
async fn rest_edges_an_empty_body_a_host_it_cant_sign_for_and_no_answer() {
    let w = world("rest-edges");
    let (r, _) = rest(&w, 0, |_| {
        Ok(HttpResponse {
            status: 204,
            headers: Vec::new(),
            body: Vec::new(),
        })
    });
    assert_eq!(r.revoke_invite("i").await, Ok(()));

    let (transport, _incoming) = MemoryTransport::new(|_| json_answer(200, &json!({})));
    let unsignable = RelayRest::new(
        "https://relay.example.org",
        "",
        Arc::clone(&w.instance),
        w.clock.clone(),
        Arc::clone(&w.timer),
        Arc::new(transport),
        0,
        None,
    )
    .unwrap();
    assert_eq!(
        unsignable.close_door("d").await.unwrap_err().code(),
        "bad_request"
    );

    let hanging = RelayRest::new(
        "https://relay.example.org",
        HOST,
        Arc::clone(&w.instance),
        w.clock.clone(),
        Arc::clone(&w.timer),
        Arc::new(Hanging),
        0,
        None,
    )
    .unwrap();
    let hanging = Arc::new(hanging);
    let calling = Arc::clone(&hanging);
    let call = tokio::spawn(async move { calling.invite_meta("i").await });
    while w.timer.waiting() == 0 {
        tokio::task::yield_now().await;
    }
    w.timer.advance(REQUEST_TIMEOUT);
    assert_eq!(
        call.await.unwrap(),
        Err(RelayError::unanswered(RelayCode::UNREACHABLE))
    );
}

/// A transport whose requests are never answered.
struct Hanging;

impl crate::platform::Transport for Hanging {
    type Conn = crate::platform::MemoryConnection;

    fn connect(
        &self,
        _url: &str,
    ) -> impl std::future::Future<Output = Result<Self::Conn, TransportError>> + Send {
        std::future::pending()
    }

    fn request(
        &self,
        _request: HttpRequest,
    ) -> impl std::future::Future<Output = Result<HttpResponse, TransportError>> + Send {
        std::future::pending()
    }
}

#[test]
fn a_relay_url_is_secure_unless_the_relay_is_this_machine() {
    for ok in [
        "wss://relay.example.org/v0/ws",
        "wss://relay.example.org:8443/v0/ws",
        "wss://relay.example.org/a%20b/v0/ws",
        "ws://localhost:8080/v0/ws",
        "ws://127.0.0.1:8080/v0/ws",
        "ws://[::1]:8080/v0/ws",
    ] {
        assert_eq!(check_relay_url(ok, "wss", "ws"), Ok(()), "{ok}");
    }
    for bad in [
        "ws://relay.example.org/v0/ws",
        "ws://10.0.0.1/v0/ws",
        "ws://127.0.0.2/v0/ws",
        "ws://localhost.example.org/v0/ws",
        "https://relay.example.org/v0/ws",
        "wss:///v0/ws",
        "wss://user@relay.example.org:8443/v0/ws",
        "ws://user:pw@127.0.0.1:8080/v0/ws",
        "wss://user:12/pw@relay.example.org/v0/ws",
        "wss://user%3Apw%40relay.example.org/v0/ws",
        "wss://[fe80::1%25eth0]:8443/v0/ws",
        "relay.example.org",
    ] {
        assert_eq!(
            check_relay_url(bad, "wss", "ws").unwrap_err().code(),
            "bad_relay_url",
            "{bad}"
        );
    }
    assert_eq!(
        check_relay_url("http://127.0.0.1:8080", "https", "http"),
        Ok(())
    );
    assert!(check_relay_url("http://relay.example.org", "https", "http").is_err());

    // Neither client can be made for one.
    let w = world("relay-url");
    let (transport, _incoming) = MemoryTransport::new(|_| json_answer(200, &json!({})));
    let transport = Arc::new(transport);
    let (frames, _rx) = frame_channel(1, FRAME_QUEUE_BYTES);
    let link = RelayLink::new(
        "ws://relay.example.org/v0/ws",
        HOST,
        Arc::clone(&w.instance),
        w.clock.clone(),
        Arc::clone(&w.timer),
        Arc::clone(&transport),
        Backoff::new(1.0, 8.0, 2.0, Rng::for_test("relay-url-backoff")).unwrap(),
        frames,
    );
    assert_eq!(link.unwrap_err().code(), "bad_relay_url");
    let rest = RelayRest::new(
        "http://relay.example.org",
        HOST,
        Arc::clone(&w.instance),
        w.clock.clone(),
        Arc::clone(&w.timer),
        transport,
        0,
        None,
    );
    assert_eq!(rest.unwrap_err().code(), "bad_relay_url");
}

#[tokio::test]
async fn a_full_channel_holds_the_link_and_loses_nothing() {
    let w = world("relay-full");
    let (transport, mut incoming) =
        MemoryTransport::new(|_| Err(TransportError::Request("none".into())));
    let (frames_tx, mut frames) = frame_channel(2, FRAME_QUEUE_BYTES);
    let link = Arc::new(
        RelayLink::new(
            URL,
            HOST,
            Arc::clone(&w.instance),
            w.clock.clone(),
            Arc::clone(&w.timer),
            Arc::new(transport),
            Backoff::new(1.0, 8.0, 2.0, Rng::for_test("relay-full-backoff")).unwrap(),
            frames_tx,
        )
        .unwrap(),
    );
    let runner = Arc::clone(&link);
    let running = tokio::spawn(async move { runner.run().await });
    let peer = accept(&w, &mut incoming).await;
    link.wait_connected().await;
    assert!(frames.is_empty(), "nothing waits yet");
    for seq in 0..10 {
        say(&peer, &json!({"t": "deliver", "seq": seq}));
    }
    for _ in 0..32 {
        tokio::task::yield_now().await;
    }
    // Two wait in the channel; the link holds the third and reads no more.
    assert_eq!(frames.len(), 2);
    assert!(!frames.is_empty());
    for seq in 0..10 {
        assert_eq!(frames.recv().await.unwrap()["seq"], seq);
    }
    // And a link held by a full channel still stops.
    for seq in 0..5 {
        say(&peer, &json!({"t": "deliver", "seq": seq}));
    }
    for _ in 0..32 {
        tokio::task::yield_now().await;
    }
    link.stop();
    running.await.unwrap();
}

/// A frame text of exactly `len` bytes: a `deliver` frame whose envelope pads
/// out to it.
fn frame_of(len: usize, seq: usize) -> String {
    let head = format!(r#"{{"t":"deliver","seq":{seq},"env":""#);
    let tail = r#""}"#;
    format!("{head}{}{tail}", "a".repeat(len - head.len() - tail.len()))
}

#[test]
fn the_longest_frame_covers_the_longest_envelope_a_relay_takes() {
    // SPEC 8.3: 2 MiB of JSON text, in a `deliver` frame.
    assert_eq!(SPEC_FRAME_TEXT, 2 << 20);
    assert_eq!(DELIVER_WRAPPER, r#"{"t":"deliver","env":}"#.len());
    assert_eq!(MAX_FRAME, SPEC_FRAME_TEXT + DELIVER_WRAPPER);
    // The largest padded application message, base64url-encoded, with 64 KiB
    // for the envelope's other fields, is within what a relay takes.
    let bucket = *agentconnect_core::padding::BUCKETS.last().unwrap();
    assert!(bucket.div_ceil(3) * 4 + (64 << 10) <= SPEC_FRAME_TEXT);
    // The byte bound holds at least the longest frame.
    const { assert!(FRAME_QUEUE_BYTES >= MAX_FRAME) };
    // The transport reads a margin above what the spec's relay sends, so a
    // relay configured above it has its long frames dropped by the link, not
    // closed on by the WebSocket.
    const { assert!(crate::platform::MAX_WS_MESSAGE >= 4 * SPEC_FRAME_TEXT) };
    const { assert!(crate::platform::MAX_WS_MESSAGE > MAX_FRAME) };
}

/// The longest frame is handed to the engine; one byte more is dropped, and the
/// link goes on.
#[tokio::test]
async fn a_frame_one_byte_over_the_longest_is_dropped() {
    let w = world("relay-max-frame");
    let (link, mut incoming, mut frames) = running(&w);
    let peer = accept(&w, &mut incoming).await;
    link.wait_connected().await;
    peer.to_runtime.send(frame_of(MAX_FRAME, 1)).unwrap();
    peer.to_runtime.send(frame_of(MAX_FRAME + 1, 2)).unwrap();
    say(&peer, &json!({"t": "deliver", "seq": 3}));
    assert_eq!(frames.recv().await.unwrap()["seq"], 1);
    assert_eq!(frames.recv().await.unwrap()["seq"], 3);
    link.stop();
}

/// A channel smaller than one frame still delivers a full-size one: the byte
/// bound is raised to the longest frame, or no frame could ever be reserved.
#[tokio::test]
async fn a_byte_bound_below_one_frame_still_delivers_a_full_size_frame() {
    let w = world("relay-tiny-bound");
    let (transport, mut incoming) =
        MemoryTransport::new(|_| Err(TransportError::Request("none".into())));
    let (frames_tx, mut frames) = frame_channel(1, 1);
    let link = Arc::new(
        RelayLink::new(
            URL,
            HOST,
            Arc::clone(&w.instance),
            w.clock.clone(),
            Arc::clone(&w.timer),
            Arc::new(transport),
            Backoff::new(1.0, 8.0, 2.0, Rng::for_test("relay-tiny-backoff")).unwrap(),
            frames_tx,
        )
        .unwrap(),
    );
    let runner = Arc::clone(&link);
    let running = tokio::spawn(async move { runner.run().await });
    let peer = accept(&w, &mut incoming).await;
    link.wait_connected().await;
    peer.to_runtime.send(frame_of(MAX_FRAME, 1)).unwrap();
    assert_eq!(frames.recv().await.unwrap()["seq"], 1);
    link.stop();
    running.await.unwrap();
}

/// A frame longer than a relay sends is logged once per connection, by its
/// length alone.
#[tokio::test]
async fn a_dropped_long_frame_is_logged_once_by_its_length() {
    let records = Arc::new(Mutex::new(Vec::new()));
    let sink = Arc::clone(&records);
    let collector = crate::log::Collector::new(tracing::Level::WARN, move |r| {
        sink.lock().unwrap().push(r);
    });
    let _guard = tracing::subscriber::set_default(collector);
    let w = world("relay-long-log");
    let (link, mut incoming, mut frames) = running(&w);
    let peer = accept(&w, &mut incoming).await;
    link.wait_connected().await;
    for seq in 0..3 {
        peer.to_runtime
            .send(frame_of(MAX_FRAME + 1 + seq, seq))
            .unwrap();
    }
    say(&peer, &json!({"t": "deliver", "seq": 9}));
    assert_eq!(frames.recv().await.unwrap()["seq"], 9);
    link.stop();
    let logged = records.lock().unwrap();
    assert_eq!(logged.len(), 1, "{logged:?}");
    assert_eq!(logged[0].event, "relay_frame_too_long");
    assert_eq!(
        logged[0].fields,
        vec![
            ("length".into(), json!(MAX_FRAME + 1)),
            ("max".into(), json!(MAX_FRAME)),
        ]
    );
}

/// While the engine is slow, what the link has queued stays within the byte
/// bound, however many frames the count bound would allow; every frame is
/// delivered once the engine takes them, in order.
#[tokio::test]
async fn long_frames_wait_within_the_byte_bound_and_all_arrive() {
    const LEN: usize = 1 << 20;
    const BOUND: usize = 3 * MAX_FRAME;
    let w = world("relay-bytes");
    let (transport, mut incoming) =
        MemoryTransport::new(|_| Err(TransportError::Request("none".into())));
    let (frames_tx, mut frames) = frame_channel(FRAME_QUEUE, BOUND);
    let link = Arc::new(
        RelayLink::new(
            URL,
            HOST,
            Arc::clone(&w.instance),
            w.clock.clone(),
            Arc::clone(&w.timer),
            Arc::new(transport),
            Backoff::new(1.0, 8.0, 2.0, Rng::for_test("relay-bytes-backoff")).unwrap(),
            frames_tx,
        )
        .unwrap(),
    );
    let runner = Arc::clone(&link);
    let running = tokio::spawn(async move { runner.run().await });
    let peer = accept(&w, &mut incoming).await;
    link.wait_connected().await;
    for seq in 0..20 {
        peer.to_runtime.send(frame_of(LEN, seq)).unwrap();
    }
    for _ in 0..2000 {
        tokio::task::yield_now().await;
    }
    // What is queued is within the bound, and the link stopped reading because
    // room for the longest frame was no longer left, not before.
    let queued = frames.len();
    assert!(queued > 0, "the link stalled");
    assert!(queued * LEN <= BOUND, "{queued} frames queued");
    assert!(BOUND - queued * LEN < MAX_FRAME, "{queued} frames queued");
    assert!(queued < 20, "nothing held back");
    for seq in 0..20 {
        assert_eq!(frames.recv().await.unwrap()["seq"], seq);
    }
    link.stop();
    running.await.unwrap();
}

/// While the engine is full only the socket read waits: frames still go
/// out, and a request ends within [`REQUEST_TIMEOUT`] even when its answer
/// is stuck behind the full channel.
#[tokio::test]
async fn a_full_engine_holds_only_the_read() {
    let w = world("relay-full-writes");
    let (link, mut incoming, frames) = running(&w);
    let mut peer = accept(&w, &mut incoming).await;
    link.wait_connected().await;
    for n in 0..FRAME_QUEUE + 50 {
        say(&peer, &json!({"t": "deliver", "n": n}));
    }
    for _ in 0..2000 {
        tokio::task::yield_now().await;
    }
    assert_eq!(frames.len(), FRAME_QUEUE);

    // An ack is written at once.
    link.send(&json!({"t": "ack", "n": 0})).await.unwrap();
    assert_eq!(next(&mut peer).await["t"], "ack");

    // A request is written, and its answer waits behind the full channel:
    // it ends at the deadline all the same.
    let l = Arc::clone(&link);
    let req = tokio::spawn(async move {
        l.request(&json!({"t": "send", "msg_id": "m1"}), "m1", || {})
            .await
    });
    assert_eq!(next(&mut peer).await["msg_id"], "m1");
    say(&peer, &json!({"t": "accepted", "msg_id": "m1"}));
    for _ in 0..2000 {
        tokio::task::yield_now().await;
    }
    assert!(!req.is_finished());
    w.timer.advance(REQUEST_TIMEOUT);
    let got = req.await.unwrap();
    assert_eq!(
        got,
        Err(RelayError::NotConnected("no reply from relay".into()))
    );
    drop(frames);
    link.stop();
}

/// A posted frame (an ack) waits for nothing: on a link that is down it is
/// refused at once; on one whose queue to the engine is full it is queued
/// at once and reaches the relay, in order, while the engine reads
/// nothing.
#[tokio::test]
async fn a_posted_ack_waits_for_nothing_even_with_the_engines_queue_full() {
    let w = world("relay-post");
    let (link, mut incoming, frames) = running(&w);
    assert!(matches!(
        link.post(&json!({"t": "ack", "msg_id": "early"})),
        Err(RelayError::NotConnected(_))
    ));
    let mut peer = accept(&w, &mut incoming).await;
    link.wait_connected().await;
    for n in 0..FRAME_QUEUE + 50 {
        say(&peer, &json!({"t": "deliver", "n": n}));
    }
    for _ in 0..2000 {
        tokio::task::yield_now().await;
    }
    assert_eq!(frames.len(), FRAME_QUEUE, "the engine's queue is full");
    for n in 0..3 {
        link.post(&json!({"t": "ack", "msg_id": format!("m{n}")}))
            .unwrap();
    }
    for n in 0..3 {
        assert_eq!(next(&mut peer).await["msg_id"], format!("m{n}"));
    }
    assert_eq!(frames.len(), FRAME_QUEUE, "nothing was read meanwhile");
    drop(frames);
    link.stop();
}

/// A posted frame doesn't wait for a write that never finishes, where a
/// sent one waits until its deadline.
#[tokio::test]
async fn a_posted_ack_does_not_wait_for_a_stuck_write() {
    let w = world("relay-post-stuck");
    let (transport, mut incoming) =
        MemoryTransport::new(|_| Err(TransportError::Request("none".into())));
    let (frames_tx, _frames) = frame_channel(FRAME_QUEUE, FRAME_QUEUE_BYTES);
    let link = Arc::new(
        RelayLink::new(
            URL,
            HOST,
            Arc::clone(&w.instance),
            w.clock.clone(),
            Arc::clone(&w.timer),
            Arc::new(StuckTransport(transport)),
            Backoff::new(1.0, 8.0, 2.0, Rng::for_test("relay-post-stuck-backoff")).unwrap(),
            frames_tx,
        )
        .unwrap(),
    );
    let runner = Arc::clone(&link);
    tokio::spawn(async move { runner.run().await });
    let _peer = accept(&w, &mut incoming).await;
    link.wait_connected().await;
    let l = Arc::clone(&link);
    let sent = tokio::spawn(async move { l.send(&json!({"t": "ack", "msg_id": "s"})).await });
    for _ in 0..100 {
        tokio::task::yield_now().await;
    }
    assert!(!sent.is_finished(), "a sent ack waits on the stuck write");
    link.post(&json!({"t": "ack", "msg_id": "p"})).unwrap();
    w.timer.advance(REQUEST_TIMEOUT);
    assert!(sent.await.unwrap().is_err());
    link.stop();
}

/// An engine that acks each frame it takes, through a drain larger than
/// the channel: every frame is handled and every ack reaches the relay.
#[tokio::test]
async fn an_engine_that_acks_each_frame_handles_a_large_drain() {
    let w = world("relay-acking");
    let (link, mut incoming, mut frames) = running(&w);
    let mut peer = accept(&w, &mut incoming).await;
    link.wait_connected().await;
    let l = Arc::clone(&link);
    let handled = Arc::new(AtomicU64::new(0));
    let h = Arc::clone(&handled);
    let engine = tokio::spawn(async move {
        while let Some(f) = frames.recv().await {
            l.send(&json!({"t": "ack", "n": f["n"]})).await.unwrap();
            h.fetch_add(1, Ordering::SeqCst);
        }
    });
    for n in 0..1000 {
        say(&peer, &json!({"t": "deliver", "n": n}));
    }
    for n in 0..1000 {
        assert_eq!(next(&mut peer).await["n"], n);
    }
    assert_eq!(handled.load(Ordering::SeqCst), 1000);
    link.stop();
    engine.abort();
}

#[test]
fn a_refused_relay_url_shows_no_userinfo_path_or_query() {
    let err = check_relay_url("ws://user:pw@relay.example.org:8080/v0/ws?t=x", "wss", "ws")
        .unwrap_err()
        .to_string();
    assert!(err.ends_with(": ws://relay.example.org:8080"), "{err}");
    for hidden in ["user", "pw", "/v0", "t=x"] {
        assert!(!err.contains(hidden), "{err}");
    }
    let err = check_relay_url("wss://user:pw@relay.example.org", "wss", "ws")
        .unwrap_err()
        .to_string();
    assert_eq!(
        err,
        "bad_relay_url: a user name or password, or an @, isn't supported: wss://relay.example.org"
    );
    let err = check_relay_url("ws://user:pw/1@relay.example.org", "wss", "ws")
        .unwrap_err()
        .to_string();
    assert!(err.ends_with(": ws://<redacted>"), "{err}");
    // The @ written as %40, as when a login is encoded whole, or as a wide
    // one; also behind a password cut in two.
    for url in [
        "ws://user:pw%40relay.example.org",
        "ws://user:pw/1%40relay.example.org",
        "ws://user:pw?1%40relay.example.org",
        "ws://user:pw\u{ff20}relay.example.org",
        "ws://user:pw/1\u{fe6b}relay.example.org",
    ] {
        let err = check_relay_url(url, "wss", "ws").unwrap_err().to_string();
        assert!(err.ends_with(": ws://<redacted>"), "{err}");
    }
    let err = check_relay_url("user:pw@relay.example.org", "wss", "ws").unwrap_err();
    assert_eq!(err.to_string(), "bad_relay_url: not a URL");
}

/// An engine that dropped its end: its frames are dropped, and answers
/// still reach their requests.
#[tokio::test]
async fn a_gone_engine_drops_its_frames_and_answers_still_arrive() {
    let w = world("relay-engine-gone");
    let (link, mut incoming, frames) = running(&w);
    let mut peer = accept(&w, &mut incoming).await;
    link.wait_connected().await;
    drop(frames);
    // The first fills the slot the link already held; the second finds the
    // engine gone.
    say(&peer, &json!({"t": "deliver", "n": 0}));
    say(&peer, &json!({"t": "deliver", "n": 1}));
    let l = Arc::clone(&link);
    let req = tokio::spawn(async move {
        l.request(&json!({"t": "send", "msg_id": "m1"}), "m1", || {})
            .await
    });
    assert_eq!(next(&mut peer).await["msg_id"], "m1");
    say(&peer, &json!({"t": "accepted", "msg_id": "m1"}));
    assert_eq!(req.await.unwrap().unwrap()["t"], "accepted");
    link.stop();
}

/// A frame queued as the link stops is never written, and says so; a
/// request whose waiter another request for its `msg_id` replaced ends.
#[tokio::test]
async fn frames_the_link_drops_end_their_callers() {
    let w = world("relay-dropped");
    let (link, mut incoming, _frames) = running(&w);
    let mut peer = accept(&w, &mut incoming).await;
    link.wait_connected().await;

    let (l1, l2) = (Arc::clone(&link), Arc::clone(&link));
    let first = tokio::spawn(async move {
        l1.request(&json!({"t": "send", "msg_id": "m1"}), "m1", || {})
            .await
    });
    assert_eq!(next(&mut peer).await["msg_id"], "m1");
    // A second request on the same `msg_id` is refused, not written; the
    // first one stays.
    assert_eq!(
        l2.request(&json!({"t": "send", "msg_id": "m1"}), "m1", || {})
            .await,
        Err(RelayError::Pending("m1".into()))
    );
    say(&peer, &json!({"t": "accepted", "msg_id": "m1"}));
    assert!(first.await.unwrap().is_ok());
    let down = Err(RelayError::NotConnected("relay link is down".into()));

    // Queued, then stopped before the link runs again: the stop comes first.
    let frame = json!({"t": "ack"});
    let mut ack = Box::pin(link.send(&frame));
    let polled = std::future::poll_fn(|cx| std::task::Poll::Ready(ack.as_mut().poll(cx))).await;
    assert!(polled.is_pending());
    link.stop();
    assert_eq!(ack.await, down.map(|_: Value| ()));
}

/// A connection that writes the handshake, then never finishes a write:
/// a socket stuck under the relay's backpressure.
struct Stuck(crate::platform::MemoryConnection, usize);

impl Connection for Stuck {
    async fn send(&mut self, frame: String) -> Result<(), TransportError> {
        if self.1 == 0 {
            return std::future::pending().await;
        }
        self.1 -= 1;
        self.0.send(frame).await
    }

    async fn recv(&mut self) -> Result<Option<String>, TransportError> {
        self.0.recv().await
    }
}

struct StuckTransport(MemoryTransport);

impl Transport for StuckTransport {
    type Conn = Stuck;

    async fn connect(&self, url: &str) -> Result<Stuck, TransportError> {
        self.0.connect(url).await.map(|c| Stuck(c, 1))
    }

    async fn request(&self, request: HttpRequest) -> Result<HttpResponse, TransportError> {
        self.0.request(request).await
    }
}

/// A write the connection never finishes ends at the deadline: `send()`
/// never waits longer than [`REQUEST_TIMEOUT`].
#[tokio::test]
async fn a_write_that_never_finishes_ends_at_the_deadline() {
    let w = world("relay-stuck");
    let (transport, mut incoming) =
        MemoryTransport::new(|_| Err(TransportError::Request("none".into())));
    let (frames_tx, _frames) = frame_channel(FRAME_QUEUE, FRAME_QUEUE_BYTES);
    let link = Arc::new(
        RelayLink::new(
            URL,
            HOST,
            Arc::clone(&w.instance),
            w.clock.clone(),
            Arc::clone(&w.timer),
            Arc::new(StuckTransport(transport)),
            Backoff::new(1.0, 8.0, 2.0, Rng::for_test("relay-stuck-backoff")).unwrap(),
            frames_tx,
        )
        .unwrap(),
    );
    let runner = Arc::clone(&link);
    tokio::spawn(async move { runner.run().await });
    let _peer = accept(&w, &mut incoming).await;
    link.wait_connected().await;
    let l = Arc::clone(&link);
    let sent = tokio::spawn(async move { l.send(&json!({"t": "ack"})).await });
    for _ in 0..100 {
        tokio::task::yield_now().await;
    }
    assert!(!sent.is_finished());
    w.timer.advance(REQUEST_TIMEOUT);
    assert_eq!(
        sent.await.unwrap(),
        Err(RelayError::NotConnected("relay write timed out".into()))
    );
}

/// A request whose caller gives up (its future dropped: an outer timeout,
/// a shutdown, an aborted task) leaves no entry behind: a resend of the same
/// `msg_id` goes out and gets its answer.
#[tokio::test]
async fn a_dropped_request_leaves_its_msg_id_free_for_the_resend() {
    let w = world("relay-dropped-request");
    let (link, mut incoming, _frames) = running(&w);
    let mut peer = accept(&w, &mut incoming).await;
    link.wait_connected().await;
    let frame = json!({"t": "send", "msg_id": "m1"});
    let (l, f) = (Arc::clone(&link), frame.clone());
    let first = tokio::spawn(async move { l.request(&f, "m1", || {}).await });
    assert_eq!(next(&mut peer).await["msg_id"], "m1");
    first.abort();
    assert!(first.await.unwrap_err().is_cancelled());
    let (l, f) = (Arc::clone(&link), frame.clone());
    let again = tokio::spawn(async move { l.request(&f, "m1", || {}).await });
    assert_eq!(next(&mut peer).await["msg_id"], "m1");
    say(&peer, &json!({"t": "accepted", "msg_id": "m1"}));
    assert_eq!(again.await.unwrap().unwrap()["t"], "accepted");
}

/// A frame `levels` deep in a `deliver`'s envelope, as a relay could send it.
fn nested_deliver(levels: usize) -> String {
    format!(
        "{{\"t\": \"deliver\", \"env\": {}{}}}",
        "[".repeat(levels),
        "]".repeat(levels)
    )
}

/// A frame nested one level past [`MAX_PAYLOAD_DEPTH`] is dropped before it
/// is parsed, and so is one nested far past the parser's own limit; the
/// connection stays up and the next frame reaches the engine
/// (`test_a_deep_frame_is_dropped_before_it_is_parsed`,
/// `test_a_frame_nested_too_deep_to_parse_is_dropped`).
#[tokio::test]
async fn a_frame_nested_too_deep_is_dropped_and_the_link_stays_up() {
    let w = world("relay-deep");
    let (link, mut incoming, mut frames) = running(&w);
    let peer = accept(&w, &mut incoming).await;
    link.wait_connected().await;
    // The object is one level; its arrays fill the rest of the limit.
    let at_limit = MAX_PAYLOAD_DEPTH - 1;
    peer.to_runtime.send(nested_deliver(at_limit + 1)).unwrap();
    peer.to_runtime.send(nested_deliver(200_000)).unwrap();
    say(&peer, &json!({"t": "deliver", "seq": 1}));
    peer.to_runtime.send(nested_deliver(at_limit)).unwrap();
    let first = frames.recv().await.unwrap();
    assert_eq!(first["seq"], 1, "the deep frames went nowhere");
    let deepest_kept = frames.recv().await.unwrap();
    assert_eq!(
        deepest_kept["t"], "deliver",
        "one at the limit still arrives"
    );
    assert!(link.connected(), "the connection stays up");
    assert_eq!(link.connections(), 1);
    link.stop();
}

/// The rest of the handshakes that go wrong: a nonce that isn't a string,
/// one longer than a nonce is, something other than an object where
/// `ready` should be, and a relay that closes before it says anything.
/// Each is never up, and the link connects again after its backoff
/// (`test_link_retries_on_failed_authentication`).
#[tokio::test]
async fn more_handshakes_that_go_wrong_try_again() {
    for bad in [
        json!({"t": "challenge", "nonce": 5}),
        json!({"t": "challenge", "nonce": b64(&[7; NONCE_LEN + 1])}),
    ] {
        let w = world("relay-bad-nonce");
        let (link, mut incoming, _frames) = running(&w);
        let (_, peer) = incoming.recv().await.unwrap();
        say(&peer, &bad);
        reconnects_before_the_answer_timeout(&w, &mut incoming).await;
        assert!(!link.connected(), "{bad}");
        assert_eq!(link.connections(), 0);
        link.stop();
    }

    // Something other than an object in place of `ready`.
    let w = world("relay-ready-not-object");
    let (link, mut incoming, _frames) = running(&w);
    let (_, mut peer) = incoming.recv().await.unwrap();
    say(&peer, &json!({"t": "challenge", "nonce": nonce(&w.rng)}));
    next(&mut peer).await;
    peer.to_runtime.send("[1]".into()).unwrap();
    reconnects_before_the_answer_timeout(&w, &mut incoming).await;
    assert_eq!(link.connections(), 0);
    link.stop();

    // The relay closes before it sends anything.
    let w = world("relay-closed-first");
    let (link, mut incoming, _frames) = running(&w);
    let (_, peer) = incoming.recv().await.unwrap();
    drop(peer);
    reconnects_before_the_answer_timeout(&w, &mut incoming).await;
    assert_eq!(link.connections(), 0);
    link.stop();
}

/// A relay at its connection cap answers the authenticated link with
/// `rate_limited` and closes: the link is down, waits out its backoff and
/// connects on the next try (the close half of
/// `test_link_retries_after_the_relay_refuses_a_connection_at_a_cap`).
#[tokio::test]
async fn a_relay_at_its_cap_closes_and_the_link_tries_again_after_its_backoff() {
    let w = world("relay-cap");
    let (link, mut incoming, _frames) = running(&w);
    let peer = accept(&w, &mut incoming).await;
    link.wait_connected().await;
    say(&peer, &json!({"t": "error", "code": "rate_limited"}));
    drop(peer);
    while w.timer.waiting() == 0 {
        tokio::task::yield_now().await;
    }
    assert!(!link.connected());
    assert!(incoming.try_recv().is_err(), "nothing before the backoff");
    w.timer.advance(Duration::from_secs(1));
    let _peer = accept(&w, &mut incoming).await;
    link.wait_connected().await;
    assert_eq!(link.connections(), 2);
    link.stop();
}

/// A relay that refuses the authenticated link before `ready`, as it does a
/// client its operator blocked, is asked less and less often: only `ready`
/// takes the backoff back to its start.
#[tokio::test]
async fn a_link_refused_before_ready_waits_longer_each_time() {
    let (_guard, logged) = logging();
    let w = world("relay-blocked");
    let (link, mut incoming, _frames) = running(&w);
    let mut delays = Vec::new();
    for tries in 1..=6 {
        let (_, mut peer) = incoming.recv().await.unwrap();
        say(&peer, &json!({"t": "challenge", "nonce": nonce(&w.rng)}));
        next(&mut peer).await;
        say(&peer, &json!({"t": "error", "code": "rate_limited"}));
        drop(peer);
        while logged().len() < 2 * tries {
            tokio::task::yield_now().await;
        }
        until_waiting(&w).await;
        delays.push(delay_of(&logged()[2 * tries - 1]));
        w.timer.advance(Duration::from_secs(8));
    }
    assert_eq!(link.connections(), 0, "never up");
    // Drawn from the upper half of each step.
    for (delay, step) in delays.iter().zip([1.0, 2.0, 4.0, 8.0, 8.0, 8.0]) {
        assert!((step / 2.0..=step).contains(delay), "{delays:?}");
    }
    link.stop();
}

/// A REST answer holding an integer no runtime holds exactly (past 64 bits)
/// is a `bad_response`, never a number read some other way
/// (`test_rest_maps_transport_and_body_errors`).
#[tokio::test]
async fn a_rest_answer_with_an_integer_past_64_bits_is_a_bad_response() {
    let w = world("rest-big-int");
    let (r, _) = rest(&w, 0, |_| {
        Ok(HttpResponse {
            status: 200,
            headers: Vec::new(),
            body: br#"{"door_id": 12345678901234567890123}"#.to_vec(),
        })
    });
    assert_eq!(
        r.create_door("d", 9).await.unwrap_err().code(),
        "bad_response"
    );
}

/// A restarting relay is signed again once only: a second `rate_limited`
/// with its wait is returned, not waited for again; and `rate_limited` with
/// no `retry_after` isn't retried at all
/// (`test_rest_signs_again_once_when_a_restarted_relay_says_when`).
#[tokio::test]
async fn a_restarting_relay_is_retried_once_and_only_when_it_says_when() {
    let w = world("rest-restart-twice");
    let (r, _) = rest(&w, 0, |_| {
        json_answer(429, &json!({"code": "rate_limited", "retry_after": 5}))
    });
    let r = Arc::new(r);
    let calling = Arc::clone(&r);
    let door = tokio::spawn(async move { calling.create_door("d", 9).await });
    while w.timer.waiting() == 0 {
        tokio::task::yield_now().await;
    }
    w.timer.advance(Duration::from_secs(5));
    assert_eq!(door.await.unwrap().unwrap_err().code(), "rate_limited");
    assert_eq!(r.transport.requests().len(), 2, "signed again once only");

    let (r, _) = rest(&w, 0, |_| {
        json_answer(429, &json!({"code": "rate_limited"}))
    });
    assert_eq!(r.close_door("d").await.unwrap_err().code(), "rate_limited");
    assert_eq!(r.transport.requests().len(), 1, "no wait to retry after");
}

/// Only the codes SPEC 8.4 lists come out of a refusal: not the relay's
/// other text, nor a code the client or the runtime itself uses.
#[tokio::test]
async fn a_refusal_holds_no_text_of_the_relays() {
    let w = world("relay-text");
    let long = "marzipan".repeat(20_000);
    let own = ["relay_unreachable", "bad_response", "human_only", "relay"];
    let texts = ["marzipan \u{1b}[2J", "", "Internal", &long];
    for code in own.into_iter().chain(texts) {
        let body = json!({"code": code, "detail": "marzipan\u{1b}[2J", "retry_after": 1});
        let (r, _) = rest(&w, 0, move |_| json_answer(400, &body));
        let refused = r.invite_meta("i").await.unwrap_err();
        assert_eq!(refused.code(), "other");
        assert_eq!(refused.to_string(), "the relay refused the request (other)");
        assert!(!format!("{refused:?}").contains("marzipan"));
    }
    for code in RELAY_CODES {
        let body = json!({"code": code, "detail": "marzipan"});
        let (r, _) = rest(&w, 0, move |_| json_answer(400, &body));
        let refused = r.invite_meta("i").await.unwrap_err();
        assert_eq!(refused.code(), code);
        assert!(!format!("{refused:?} {refused}").contains("marzipan"));
    }
    // No code at all is the relay's failure.
    let (r, _) = rest(&w, 0, |_| json_answer(500, &json!({"code": 5})));
    assert_eq!(r.invite_meta("i").await.unwrap_err().code(), "internal");
    // What the client says of a relay that gave no answer names no URL.
    let (r, _) = rest(&w, 0, |_| {
        Err(TransportError::Request(
            "https://marzipan.example.org/".into(),
        ))
    });
    assert_eq!(
        r.invite_meta("i").await.unwrap_err().to_string(),
        "the relay can't be reached"
    );
}

/// What the runtime acts on in a detail, for the code it belongs to only.
#[test]
fn a_detail_is_read_for_its_meaning() {
    let why = |code, detail| match RelayError::answered(code, detail) {
        RelayError::Refused { why, .. } => why,
        _ => None,
    };
    for detail in ["frame rate exceeded", "send rate exceeded"] {
        assert_eq!(why("rate_limited", detail), Some(Why::NotProcessed));
        assert_eq!(why("internal", detail), None);
    }
    assert_eq!(why("rate_limited", "frame rate exceeded, too"), None);
    assert_eq!(
        why("bad_request", "door already exists"),
        Some(Why::AlreadyExists)
    );
    assert_eq!(
        why("bad_request", "expires_at must be in the future"),
        Some(Why::Expiry)
    );
    assert_eq!(why("quota_exceeded", "door already exists"), None);
}

/// A step that failed over the relay's certificate says why; any other names
/// the code, as the Python runtime does.
#[test]
fn a_failed_step_names_the_code_or_the_certificate() {
    let refused = |why| RelayError::Refused {
        code: RelayCode::UNREACHABLE,
        why,
        current_epoch: None,
        retry_after: None,
    };
    assert_eq!(refused(None).failing("no"), "no (relay_unreachable)");
    assert_eq!(
        refused(Some(Why::Certificate(CertificateRefusal::Expired))).failing("no"),
        "no: the relay's certificate was refused: it has expired"
    );
}

/// A refused certificate is logged once for each reason, and again only
/// after a connection got past it: a try that failed otherwise says nothing
/// of the certificate.
#[test]
fn a_refused_certificate_is_logged_once_until_one_is_accepted() {
    let (_guard, logged) = logging();
    let log = CertificateLog::default();
    let expired = TransportError::Certificate(CertificateRefusal::Expired);
    let other = TransportError::Certificate(CertificateRefusal::Other);
    for failure in [
        Some(&expired),
        Some(&expired),
        Some(&TransportError::TimedOut),
        Some(&expired),
        Some(&other),
        None,
        Some(&other),
    ] {
        log.tried("rest", failure);
    }
    let reasons: Vec<Value> = logged()
        .into_iter()
        .map(|r| r.2["reason"].clone())
        .collect();
    assert_eq!(reasons, ["expired", "other", "other"]);
}

/// What this test's thread logs, from here until the guard goes.
fn logging() -> (
    tracing::subscriber::DefaultGuard,
    impl Fn() -> Vec<(tracing::Level, String, Value)>,
) {
    let records = Arc::new(Mutex::new(Vec::new()));
    let sink = Arc::clone(&records);
    let guard = tracing::subscriber::set_default(crate::log::Collector::new(
        tracing::Level::INFO,
        move |r| sink.lock().unwrap().push(r),
    ));
    let read = move || {
        let records: Vec<crate::log::Record> = records.lock().unwrap().clone();
        records
            .into_iter()
            .map(|r| {
                (
                    r.level,
                    r.event,
                    Value::Object(r.fields.into_iter().collect()),
                )
            })
            .collect()
    };
    (guard, read)
}

/// The delay the link logged for its next try, checked against the timer.
fn delay_of(record: &(tracing::Level, String, Value)) -> f64 {
    assert_eq!(record.0, tracing::Level::INFO);
    assert_eq!(record.1, "relay_reconnect_scheduled");
    let delay = record.2["delay"].as_f64().unwrap();
    assert!(delay > 0.0 && delay <= 8.0, "{delay}");
    // To the millisecond, as the Python rounds it.
    assert!(
        (delay * 1000.0 - (delay * 1000.0).round()).abs() < 1e-6,
        "{delay}"
    );
    delay
}

async fn until_waiting(w: &World) {
    while w.timer.waiting() == 0 {
        tokio::task::yield_now().await;
    }
}

/// A link that comes up, is dropped and comes up again says each step, by
/// the Python runtime's names, levels and fields; a stop says nothing.
#[tokio::test]
async fn the_link_logs_its_connections_its_drops_and_its_next_try() {
    let (_guard, logged) = logging();
    let w = world("relay-log");
    let (link, mut incoming, _frames) = running(&w);
    let peer = accept(&w, &mut incoming).await;
    link.wait_connected().await;
    drop(peer);
    until_waiting(&w).await;
    let seen = logged();
    assert_eq!(seen.len(), 3, "{seen:?}");
    let info = tracing::Level::INFO;
    assert_eq!(
        seen[..2],
        [
            (info, "relay_connected".into(), json!({"connections": 1})),
            (
                info,
                "relay_disconnected".into(),
                json!({"reason": "closed"})
            ),
        ]
    );
    delay_of(&seen[2]);

    w.timer.advance(Duration::from_secs(1));
    let _peer = accept(&w, &mut incoming).await;
    link.wait_connected().await;
    assert_eq!(
        logged()[3..],
        [(info, "relay_connected".into(), json!({"connections": 2}))]
    );
    link.stop();
    while link.connected() {
        tokio::task::yield_now().await;
    }
    assert_eq!(logged().len(), 4, "a stop isn't a drop");
}

/// Why a link isn't up is a word of the runtime's own: a transport's error
/// text, which can hold a URL or a proxy's address, is never logged, and
/// neither is what the relay sent.
#[tokio::test]
async fn a_link_that_fails_says_why_without_the_errors_text() {
    const TEXT: &str = "wss://user:hunter2@relay.example.org/v0/ws?x=1";
    /// Refuses every connection, or opens one that breaks on its first read.
    struct Failing {
        opens: bool,
    }
    struct Breaks;
    impl Connection for Breaks {
        fn send(&mut self, _: String) -> impl Future<Output = Result<(), TransportError>> + Send {
            std::future::ready(Ok(()))
        }
        fn recv(&mut self) -> impl Future<Output = Result<Option<String>, TransportError>> + Send {
            std::future::ready(Err(TransportError::Connection(TEXT.into())))
        }
    }
    impl Transport for Failing {
        type Conn = Breaks;
        fn connect(&self, _: &str) -> impl Future<Output = Result<Breaks, TransportError>> + Send {
            std::future::ready(if self.opens {
                Ok(Breaks)
            } else {
                Err(TransportError::Connection(TEXT.into()))
            })
        }
        fn request(
            &self,
            _: HttpRequest,
        ) -> impl Future<Output = Result<HttpResponse, TransportError>> + Send {
            std::future::ready(Err(TransportError::Request(TEXT.into())))
        }
    }
    for (opens, reason) in [(false, "connect_failed"), (true, "handshake_failed")] {
        let (_guard, logged) = logging();
        let w = world("relay-log-why");
        let (frames_tx, _frames) = frame_channel(FRAME_QUEUE, FRAME_QUEUE_BYTES);
        let link = Arc::new(
            RelayLink::new(
                URL,
                HOST,
                Arc::clone(&w.instance),
                w.clock.clone(),
                Arc::clone(&w.timer),
                Arc::new(Failing { opens }),
                Backoff::new(1.0, 8.0, 2.0, Rng::for_test("relay-backoff")).unwrap(),
                frames_tx,
            )
            .unwrap(),
        );
        let runner = Arc::clone(&link);
        let running = tokio::spawn(async move { runner.run().await });
        until_waiting(&w).await;
        let seen = logged();
        assert_eq!(seen.len(), 2, "{seen:?}");
        assert_eq!(
            seen[0],
            (
                tracing::Level::INFO,
                "relay_disconnected".into(),
                json!({"reason": reason})
            )
        );
        delay_of(&seen[1]);
        let text = format!("{seen:?}");
        for part in ["hunter2", "relay.example.org", "wss", "v0/ws"] {
            assert!(!text.contains(part), "{part}: {text}");
        }
        link.stop();
        running.await.unwrap();
    }
}

/// A connection dropped on purpose, and one that never opens.
#[tokio::test]
async fn a_kick_and_a_connection_that_never_opens_have_their_reasons() {
    struct Silent;
    impl Transport for Silent {
        type Conn = crate::platform::MemoryConnection;
        async fn connect(&self, _: &str) -> Result<Self::Conn, TransportError> {
            std::future::pending().await
        }
        async fn request(&self, _: HttpRequest) -> Result<HttpResponse, TransportError> {
            std::future::pending().await
        }
    }
    let (_guard, logged) = logging();
    let w = world("relay-log-kick");
    let (link, mut incoming, _frames) = running(&w);
    let _peer = accept(&w, &mut incoming).await;
    link.wait_connected().await;
    link.kick();
    until_waiting(&w).await;
    assert_eq!(logged()[1].2, json!({"reason": "kicked"}));
    link.stop();

    let w = world("relay-log-silent");
    let (frames_tx, _frames) = frame_channel(FRAME_QUEUE, FRAME_QUEUE_BYTES);
    let before = logged().len();
    let link = RelayLink::new(
        URL,
        HOST,
        Arc::clone(&w.instance),
        w.clock.clone(),
        Arc::clone(&w.timer),
        Arc::new(Silent),
        Backoff::new(1.0, 8.0, 2.0, Rng::for_test("relay-backoff")).unwrap(),
        frames_tx,
    )
    .unwrap();
    let opening = async {
        until_waiting(&w).await;
        assert_eq!(logged().len(), before, "nothing before the time is up");
        w.timer.advance(OPEN_TIMEOUT);
        while logged().len() < before + 2 {
            tokio::task::yield_now().await;
        }
        link.stop();
    };
    tokio::join!(link.run(), opening);
    assert_eq!(logged()[before].2, json!({"reason": "connect_timeout"}));
}

/// However many frames that aren't JSON a relay sends, one line says so on
/// each connection, with nothing of what they held.
#[tokio::test]
async fn unparsable_frames_are_logged_once_per_connection() {
    let (_guard, logged) = logging();
    let w = world("relay-log-unparsable");
    let (link, mut incoming, mut frames) = running(&w);
    let count = || {
        logged()
            .into_iter()
            .filter(|r| r.1 == "relay_frame_unparsable")
            .collect::<Vec<_>>()
    };
    for connection in 1..=2 {
        let peer = accept(&w, &mut incoming).await;
        link.wait_connected().await;
        for _ in 0..50 {
            peer.to_runtime.send("{ marzipan".into()).unwrap();
        }
        say(&peer, &json!({"t": "deliver", "seq": connection}));
        assert_eq!(frames.recv().await.unwrap()["seq"], connection);
        assert_eq!(
            count(),
            vec![
                (
                    tracing::Level::WARN,
                    "relay_frame_unparsable".into(),
                    json!({})
                );
                connection
            ]
        );
        drop(peer);
        until_waiting(&w).await;
        w.timer.advance(Duration::from_secs(2));
    }
    link.stop();
}

/// A relay that ends the link after each bad frame gets a fresh connection
/// for the next one, but no fresh budget in the log.
#[tokio::test]
async fn reconnecting_doesnt_help_a_relay_fill_the_log() {
    const CONNECTIONS: usize = 250;
    let log = crate::log::Forwarder::new(10_000);
    let sink = Arc::clone(&log);
    let _guard = tracing::subscriber::set_default(crate::log::Collector::new(
        tracing::Level::INFO,
        move |r| sink.push_at(r, 0.0),
    ));
    let w = world("relay-log-reconnects");
    let (link, mut incoming, mut frames) = running(&w);
    for connection in 1..=CONNECTIONS {
        let peer = accept(&w, &mut incoming).await;
        link.wait_connected().await;
        peer.to_runtime.send("{ marzipan".into()).unwrap();
        say(&peer, &json!({"t": "deliver", "seq": connection}));
        assert_eq!(frames.recv().await.unwrap()["seq"], connection);
        drop(peer);
        until_waiting(&w).await;
        w.timer.advance(Duration::from_secs(8));
    }
    link.stop();
    let lines = log.take();
    for event in [
        "relay_connected",
        "relay_frame_unparsable",
        "relay_disconnected",
        "relay_reconnect_scheduled",
    ] {
        let logged = lines.iter().filter(|r| r.event == event).count();
        assert_eq!(logged, 200, "{event}");
    }
}

/// A REST call the relay answered says its method, status and time, never
/// its path (an invite's id is in it); a restarting relay's pause is said,
/// and so is a stored `ts` far ahead of the clock.
#[tokio::test]
async fn rest_calls_log_their_answers_and_never_their_paths() {
    let (_guard, logged) = logging();
    let w = world("rest-log");
    let calls = Arc::new(AtomicU64::new(0));
    let count = Arc::clone(&calls);
    let clock = Arc::clone(&w.clock);
    let ahead = unix_seconds(w.clock.as_ref()) + REST_TS_LEAD_SECS + 10;
    let (r, _) = rest(&w, ahead, move |_| {
        clock.advance(Duration::from_millis(40));
        if count.fetch_add(1, Ordering::SeqCst) == 0 {
            json_answer(429, &json!({"code": "rate_limited", "retry_after": 5}))
        } else {
            json_answer(200, &json!({"status": "closed"}))
        }
    });
    let r = Arc::new(r);
    let calling = Arc::clone(&r);
    let closed = tokio::spawn(async move { calling.close_door("marzipan").await });
    until_waiting(&w).await;
    w.timer.advance(Duration::from_secs(5));
    closed.await.unwrap().unwrap();
    let (info, warn) = (tracing::Level::INFO, tracing::Level::WARN);
    let seen = logged();
    assert_eq!(
        seen,
        [
            (
                warn,
                "relay_rest_ts_reset".into(),
                json!({"reason": "clock_behind_last_request"})
            ),
            (
                info,
                "relay_rest".into(),
                json!({"method": "DELETE", "status": 429, "ms": 40})
            ),
            (info, "relay_restarting_retry".into(), json!({"wait": 5})),
            (
                info,
                "relay_rest".into(),
                json!({"method": "DELETE", "status": 200, "ms": 40})
            ),
        ]
    );
}

/// A link whose connections can ping, with room for `room` frames.
fn pinging(
    w: &World,
    room: usize,
) -> (Arc<Link>, UnboundedReceiver<(String, Peer)>, FrameReceiver) {
    let (transport, incoming) =
        MemoryTransport::new(|_| Err(TransportError::Request("none".into())));
    let (link, frames) = running_on(w, transport.with_pings(), room);
    (link, incoming, frames)
}

fn running_on<T: Transport + 'static>(
    w: &World,
    transport: T,
    room: usize,
) -> (Arc<RelayLink<T, ManualTimer>>, FrameReceiver) {
    let (frames_tx, frames) = frame_channel(room, FRAME_QUEUE_BYTES);
    let link = Arc::new(
        RelayLink::new(
            URL,
            HOST,
            Arc::clone(&w.instance),
            w.clock.clone(),
            Arc::clone(&w.timer),
            Arc::new(transport),
            Backoff::new(1.0, 8.0, 2.0, Rng::for_test("relay-silent-backoff")).unwrap(),
            frames_tx,
        )
        .unwrap(),
    );
    let runner = Arc::clone(&link);
    tokio::spawn(async move { runner.run().await });
    (link, frames)
}

/// Let `looks` looks at the connection pass, [`LOOK_EVERY`] apart.
async fn looks(w: &World, looks: u32) {
    for _ in 0..looks {
        settle().await;
        w.timer.advance(LOOK_EVERY);
    }
    settle().await;
}

async fn settle() {
    for _ in 0..100 {
        tokio::task::yield_now().await;
    }
}

/// The network goes away and nothing closes the connection: the link asks
/// after 20 s, gives up 20 s later, says it is down, and connects again.
#[tokio::test]
async fn a_connection_that_went_silent_is_dropped_and_made_again() {
    let w = world("relay-silent");
    let (link, mut incoming, _frames) = pinging(&w, FRAME_QUEUE);
    let mut dead = accept(&w, &mut incoming).await;
    link.wait_connected().await;
    looks(&w, PING_AFTER - 1).await;
    assert!(dead.pings.try_recv().is_err(), "asked too early");
    looks(&w, 1).await;
    assert!(dead.pings.try_recv().is_ok(), "no ping");
    looks(&w, GONE_AFTER - 1).await;
    assert!(link.connected(), "given up too early");
    let l = Arc::clone(&link);
    let waiting = tokio::spawn(async move { l.request(&json!({"t": "send"}), "m1", || ()).await });
    looks(&w, 1).await;
    assert!(!link.connected(), "a dead connection is told as connected");
    assert!(matches!(
        waiting.await.unwrap(),
        Err(RelayError::NotConnected(_))
    ));
    w.timer.advance(Duration::from_secs(8));
    let _peer = accept(&w, &mut incoming).await;
    link.wait_connected().await;
    assert_eq!(link.connections(), 2);
}

/// Anything received keeps the connection: the ping's answer, another frame
/// without that answer, or part of a frame that is still arriving.
#[tokio::test]
async fn any_byte_received_keeps_the_connection() {
    let w = world("relay-alive");
    let (link, mut incoming, _frames) = pinging(&w, FRAME_QUEUE);
    let mut peer = accept(&w, &mut incoming).await;
    link.wait_connected().await;
    for turn in 0..12 {
        looks(&w, PING_AFTER + GONE_AFTER - 1).await;
        assert!(peer.pings.try_recv().is_ok(), "no ping in turn {turn}");
        if turn % 2 == 0 {
            peer.traffic.add_received(1);
        } else {
            say(&peer, &json!({"t": "deliver", "seq": turn}));
        }
    }
    assert!(link.connected());
    assert_eq!(link.connections(), 1);
}

/// A link on a host that sees whole frames only, as a page does.
fn on_a_page(w: &World) -> (Arc<Link>, UnboundedReceiver<(String, Peer)>, FrameReceiver) {
    let (transport, incoming) =
        MemoryTransport::new(|_| Err(TransportError::Request("none".into())));
    let (link, frames) = running_on(w, transport.with_pings_of_a_page(), FRAME_QUEUE);
    (link, incoming, frames)
}

/// What a relay that knows the frame `ping` adds to its `ready`.
fn names_ping() -> Value {
    json!({"features": ["resync_request", "ping"]})
}

/// A page can't see a long message while it arrives, so its link waits twice
/// as long for the answer: a dead connection is gone after a minute.
#[tokio::test]
async fn a_page_notices_a_dead_connection_within_a_minute() {
    let w = world("relay-page-silent");
    let (link, mut incoming, _frames) = on_a_page(&w);
    let mut dead = accept_as(&w, &mut incoming, &names_ping()).await;
    link.wait_connected().await;
    looks(&w, PING_AFTER).await;
    assert!(dead.pings.try_recv().is_ok(), "no ping");
    looks(&w, 2 * GONE_AFTER - 1).await;
    assert!(link.connected(), "given up too early");
    looks(&w, 1).await;
    assert!(!link.connected());
    assert!(LOOK_EVERY * (PING_AFTER + 2 * GONE_AFTER) <= Duration::from_mins(1));
}

/// A message that takes longer to arrive than the link waits for its answer:
/// each connection that ends over it gives the next one twice the time, so
/// it arrives in the end. An answer that came brings the first wait back.
#[tokio::test]
async fn a_long_message_on_a_slow_line_arrives_on_a_page_in_the_end() {
    let w = world("relay-page-slow");
    let (link, mut incoming, _frames) = on_a_page(&w);
    let needs = 5 * GONE_AFTER; // looks, from the ping on
    let mut given = Vec::new();
    let mut peer = loop {
        let peer = accept_as(&w, &mut incoming, &names_ping()).await;
        link.wait_connected().await;
        looks(&w, PING_AFTER).await;
        let mut waited = 0;
        while link.connected() && waited < needs {
            looks(&w, 1).await;
            waited += 1;
        }
        given.push(waited);
        if link.connected() {
            break peer;
        }
        w.timer.advance(Duration::from_secs(8));
    };
    assert_eq!(given, [2 * GONE_AFTER, 4 * GONE_AFTER, needs]);
    // All of it is there, and the connection dies later.
    say(&peer, &json!({"t": "deliver"}));
    looks(&w, 1).await;
    while peer.pings.try_recv().is_ok() {}
    looks(&w, PING_AFTER).await;
    assert!(peer.pings.try_recv().is_ok(), "no ping");
    looks(&w, 2 * GONE_AFTER).await;
    assert!(!link.connected(), "the longer wait stayed");
}

/// Looks after its ping until the link gives this connection up.
async fn patience(w: &World, link: &Link) -> u32 {
    let mut waited = 0;
    while link.connected() {
        looks(w, 1).await;
        waited += 1;
        assert!(waited < 200, "never given up");
    }
    waited
}

/// What `messages` large ones take at [`SLOWEST_UPLOAD`], in looks.
fn takes(messages: usize) -> u32 {
    u32::try_from((messages * LARGE).div_ceil(5 * (4 << 10))).unwrap()
}

/// A page's long upload hides the ping behind it, so the connection is kept
/// until all of it has arrived at the slowest. The line that died meanwhile is
/// given up then, and one without an upload as soon as ever. What is sent after
/// the ping doesn't hide it.
#[tokio::test]
async fn a_page_waits_for_its_upload_before_it_gives_the_connection_up() {
    for (before, after) in [(0, 0), (0, 2), (1, 0), (3, 1)] {
        let w = world("relay-page-upload");
        let (link, mut incoming, _frames) = on_a_page(&w);
        let mut peer = accept_as(&w, &mut incoming, &names_ping()).await;
        link.wait_connected().await;
        let ids = ["a", "b", "c", "d"];
        let sent: Vec<_> = (0..before)
            .map(|n| requested(&link, ids[n], LARGE))
            .collect();
        settle().await;
        looks(&w, PING_AFTER).await;
        assert!(peer.pings.try_recv().is_ok(), "no ping");
        let more: Vec<_> = (before..before + after)
            .map(|n| requested(&link, ids[n], LARGE))
            .collect();
        settle().await;
        let waited = PING_AFTER + patience(&w, &link).await;
        let usual = PING_AFTER + 2 * GONE_AFTER;
        let expected = takes(before).max(usual);
        assert!(
            (expected..=expected + 1).contains(&waited),
            "{before} before the ping, {after} after: {waited}, not {expected}"
        );
        for request in sent.into_iter().chain(more) {
            assert!(request.await.unwrap().is_err());
        }
    }
}

/// An answered message has arrived, and so has what was sent before it: a line
/// that dies later is given up as soon as ever.
#[tokio::test]
async fn an_answered_upload_gives_a_dead_line_no_time() {
    for page in [true, false] {
        let w = world("relay-page-uploaded");
        let (link, mut incoming, _frames) = if page { on_a_page(&w) } else { pinging(&w, 1) };
        let mut peer = accept_as(&w, &mut incoming, &names_ping()).await;
        link.wait_connected().await;
        for msg_id in ["a", "b"] {
            let sent = requested(&link, msg_id, LARGE);
            assert_eq!(next(&mut peer).await["msg_id"], msg_id);
            settle().await;
            say(&peer, &json!({"t": "accepted", "msg_id": msg_id}));
            assert!(sent.await.unwrap().is_ok());
        }
        let gone = if page { 2 * GONE_AFTER } else { GONE_AFTER };
        looks(&w, PING_AFTER + gone + 1).await;
        assert!(!link.connected(), "page {page}");
    }
}

/// An answer says nothing about what was handed over after its message, also
/// when an earlier answer came sooner than expected.
#[tokio::test]
async fn answers_of_overlapping_uploads_dont_count_for_a_later_one() {
    let w = world("relay-page-overlap");
    let (link, mut incoming, _frames) = on_a_page(&w);
    let mut peer = accept_as(&w, &mut incoming, &names_ping()).await;
    link.wait_connected().await;
    let accepted = |msg_id: &str| say(&peer, &json!({"t": "accepted", "msg_id": msg_id}));
    let first = requested(&link, "a", LARGE);
    settle().await;
    let second = requested(&link, "b", LARGE);
    settle().await;
    accepted("a");
    assert!(first.await.unwrap().is_ok());
    let third = requested(&link, "c", LARGE);
    settle().await;
    accepted("b");
    assert!(second.await.unwrap().is_ok());
    looks(&w, PING_AFTER + 1).await;
    assert!(peer.pings.try_recv().is_ok(), "no ping");
    let waited = PING_AFTER + 1 + patience(&w, &link).await;
    assert!((takes(1)..=takes(1) + 1).contains(&waited), "{waited}");
    assert!(third.await.unwrap().is_err());
}

/// How long a request waits is the node's own doing: neither the acks of all
/// that a relay delivers, nor large messages that it has, as its answer to a
/// ping shows, give a later request more time.
#[tokio::test]
async fn what_a_relay_has_or_makes_the_node_send_stretches_no_request() {
    for (page, acks, large) in [
        (true, 10_000, false),
        (false, 10_000, false),
        (true, 0, true),
        (false, 0, true),
    ] {
        let w = world("relay-stretch");
        let (link, mut incoming, _frames) = if page {
            on_a_page(&w)
        } else {
            pinging(&w, FRAME_QUEUE)
        };
        let mut peer = accept_as(&w, &mut incoming, &names_ping()).await;
        link.wait_connected().await;
        let before = large.then(|| requested(&link, "large", LARGE));
        for _ in 0..acks {
            link.post(&json!({"t": "ack", "msg_id": "m".repeat(22)}))
                .unwrap();
        }
        settle().await;
        if let Some(before) = before {
            looks(&w, PING_AFTER).await;
            assert!(peer.pings.try_recv().is_ok(), "no ping");
            answers_ping(&peer, page);
            looks(&w, DEADLINE - PING_AFTER).await;
            assert!(before.await.unwrap().is_err(), "the relay has it");
        }
        let small = requested(&link, "small", 10);
        let mut waited = 0;
        while !small.is_finished() {
            looks(&w, 1).await;
            say(&peer, &json!({"t": "something"}));
            peer.traffic.add_received(1);
            waited += 1;
            assert!(waited < 100, "never given up");
        }
        assert_eq!(waited, DEADLINE, "page {page}, {acks} acks, large {large}");
    }
}

/// However often nothing answers, the wait ends: it is doubled so many times
/// and no more.
#[tokio::test]
async fn the_wait_on_a_page_has_an_end() {
    let w = world("relay-page-end");
    let (link, mut incoming, _frames) = on_a_page(&w);
    let mut given = Vec::new();
    for _ in 0..8 {
        let _dead = accept_as(&w, &mut incoming, &names_ping()).await;
        link.wait_connected().await;
        looks(&w, PING_AFTER).await;
        let mut waited = 0;
        while link.connected() {
            looks(&w, 1).await;
            waited += 1;
        }
        given.push(waited);
        w.timer.advance(Duration::from_secs(8));
    }
    assert_eq!(given, [8, 16, 32, 64, 128, 128, 128, 128]);
}

/// A browser may run a hidden page's timers late, once a minute or after
/// hours. Late looks alone never end a connection that answers, and one very
/// late look asks first.
#[tokio::test]
async fn a_hidden_pages_late_timers_dont_end_its_connection() {
    let w = world("relay-page-hidden");
    let (link, mut incoming, _frames) = on_a_page(&w);
    let mut peer = accept_as(&w, &mut incoming, &names_ping()).await;
    link.wait_connected().await;
    let minute = Duration::from_mins(1);
    let late = [minute; 30]
        .into_iter()
        .chain([Duration::from_hours(9), minute, minute]);
    for late in late {
        w.timer.advance(late);
        settle().await;
        assert!(link.connected(), "dropped at a look {late:?} late");
        // The answer is read before the next look, however late that is.
        if peer.pings.try_recv().is_ok() {
            say(&peer, &json!({"t": "pong"}));
        }
        settle().await;
    }
    assert_eq!(link.connections(), 1);
    // Without answers it ends after as many looks as ever.
    looks(&w, PING_AFTER + 2 * GONE_AFTER + 1).await;
    assert!(!link.connected());
}

/// The answers to a page's `ping` stay with the link: the relay's `pong`, and
/// the refusal of a relay that doesn't know the frame, which names nothing it
/// refused. The same refusal with no `ping` out goes to the engine.
#[tokio::test]
async fn the_answers_to_a_pages_ping_go_no_further() {
    let w = world("relay-page-answers");
    let refusal = json!({"t": "error", "code": "bad_request", "detail": "malformed frame"});
    for (relay, after, answer) in [
        (names_ping(), PING_AFTER, json!({"t": "pong"})),
        (json!({}), PING_AFTER_UNNAMED, refusal.clone()),
    ] {
        let (link, mut incoming, mut frames) = on_a_page(&w);
        let mut peer = accept_as(&w, &mut incoming, &relay).await;
        link.wait_connected().await;
        looks(&w, after).await;
        assert!(peer.pings.try_recv().is_ok(), "no ping");
        say(&peer, &answer);
        looks(&w, 1).await;
        assert!(link.connected());
        assert!(frames.is_empty(), "{answer}");
        say(&peer, &refusal);
        settle().await;
        assert_eq!(frames.recv().await.unwrap()["code"], "bad_request");
        assert_eq!(link.connections(), 1);
        link.stop();
        settle().await;
    }
}

/// A relay that doesn't name `ping` counts each refusal as an error, so an
/// idle page asks it twelve times an hour at most. Each refusal keeps the
/// connection, and without one it is dropped all the same.
#[tokio::test]
async fn a_page_asks_a_relay_that_doesnt_know_ping_only_now_and_then() {
    let w = world("relay-page-old");
    let (link, mut incoming, _frames) = on_a_page(&w);
    let mut peer = accept(&w, &mut incoming).await;
    link.wait_connected().await;
    let mut asked = 0;
    for _ in 0..12 * PING_AFTER_UNNAMED {
        looks(&w, 1).await;
        if peer.pings.try_recv().is_ok() {
            asked += 1;
            say(
                &peer,
                &json!({"t": "error", "code": "bad_request", "detail": "malformed frame"}),
            );
        }
    }
    assert!((11..=12).contains(&asked), "asked {asked} times in an hour");
    assert_eq!((link.connected(), link.connections()), (true, 1));
    looks(&w, PING_AFTER_UNNAMED + 2 * GONE_AFTER).await;
    assert!(!link.connected());
}

/// `request` for a message of `bytes` bytes, `msg_id`, on a task of its own.
fn requested(
    link: &Arc<Link>,
    msg_id: &'static str,
    bytes: usize,
) -> tokio::task::JoinHandle<Result<Value, RelayError>> {
    let link = Arc::clone(link);
    tokio::spawn(async move {
        let frame = json!({"t": "send", "msg_id": msg_id, "env": "x".repeat(bytes)});
        link.request(&frame, msg_id, || {}).await
    })
}

/// A message of the longest text a member may send, sealed.
const LARGE: usize = 370_000;
const NO_REPLY: &str = "no reply from relay";
const DEADLINE: u32 = 6; // looks: REQUEST_TIMEOUT

/// The relay's sign of life after the ping: the pong, or on a page the frame.
fn answers_ping(peer: &Peer, page: bool) {
    if page {
        say(peer, &json!({"t": "pong"}));
    } else {
        peer.traffic.answered_up_to(peer.traffic.pings());
        peer.traffic.add_received(2);
    }
}

/// A message still going up a slow line isn't given up, so it isn't sent
/// again, and neither is a small one behind it: the relay answers the ping
/// that follows them only once it has them.
#[tokio::test]
async fn what_is_still_going_up_is_not_given_up() {
    for page in [false, true] {
        let w = world("relay-going-up");
        let (link, mut incoming, _frames) = if page { on_a_page(&w) } else { pinging(&w, 1) };
        let mut peer = accept_as(&w, &mut incoming, &names_ping()).await;
        link.wait_connected().await;
        // The answer to a ping sent before them says nothing about them.
        looks(&w, PING_AFTER).await;
        peer.pings.try_recv().expect("no ping");
        answers_ping(&peer, page);
        settle().await;
        let large = requested(&link, "large", LARGE);
        settle().await;
        let small = requested(&link, "small", 10);
        // Gives a page's connection no reason to end: that is another rule.
        for _ in 0..REQUEST_TIMEOUT.as_secs() * 7 / 2 / LOOK_EVERY.as_secs() {
            looks(&w, 1).await;
            peer.traffic.add_received(1); // the relay's own pings
            assert!(!large.is_finished() && !small.is_finished(), "page {page}");
        }
        assert!(peer.pings.try_recv().is_ok(), "never asked");
        for msg_id in ["large", "small"] {
            assert_eq!(next(&mut peer).await["msg_id"], msg_id);
            say(&peer, &json!({"t": "accepted", "msg_id": msg_id}));
        }
        answers_ping(&peer, page);
        assert_eq!(large.await.unwrap().unwrap()["msg_id"], "large");
        assert_eq!(small.await.unwrap().unwrap()["msg_id"], "small");
        assert!(peer.from_runtime.try_recv().is_err(), "sent again");
        assert_eq!(link.connections(), 1);
    }
}

/// A relay that has the message, as its answer to the ping shows, and says
/// nothing about it is given up after the usual time and one round trip.
#[tokio::test]
async fn a_relay_that_has_the_message_and_doesnt_answer_is_given_up() {
    for page in [false, true] {
        let w = world("relay-mute");
        let (link, mut incoming, _frames) = if page { on_a_page(&w) } else { pinging(&w, 1) };
        let mut peer = accept_as(&w, &mut incoming, &names_ping()).await;
        link.wait_connected().await;
        let large = requested(&link, "large", LARGE);
        settle().await;
        w.timer.advance(REQUEST_TIMEOUT);
        settle().await;
        assert!(!large.is_finished());
        assert!(peer.pings.try_recv().is_ok(), "never asked");
        // From here on no time passes: the answer itself ends it.
        answers_ping(&peer, page);
        assert_eq!(
            large.await.unwrap(),
            Err(RelayError::NotConnected(NO_REPLY.into()))
        );
        assert!(link.connected());
    }
}

/// A relay that never answers the ping either, but goes on sending, is given
/// up as well: after the time that the message takes at the slowest upload a
/// relay has to accept. A small message on an idle line has only the usual
/// time.
#[tokio::test]
async fn a_relay_that_withholds_every_answer_is_given_up() {
    let w = world("relay-withholds");
    let (link, mut incoming, _frames) = pinging(&w, 1);
    let peer = accept(&w, &mut incoming).await;
    link.wait_connected().await;
    for (msg_id, bytes, at_most) in [
        ("small", 10, 0),
        ("large", LARGE, LARGE / (4 << 10) / 5 + 1),
    ] {
        let request = requested(&link, msg_id, bytes);
        let mut waited = 0;
        while !request.is_finished() {
            looks(&w, 1).await;
            peer.traffic.add_received(1);
            waited += 1;
            assert!(waited < 100, "never given up");
        }
        let allowed = DEADLINE + u32::try_from(at_most).unwrap();
        assert!((DEADLINE..=allowed).contains(&waited), "{msg_id}: {waited}");
    }
}

/// A relay that doesn't know the frame `ping` counts each one as an error, so a
/// page doesn't ask it, and gives a message the usual time. A native node's
/// ping is a part of every WebSocket, whatever the relay names.
#[tokio::test]
async fn a_relay_that_doesnt_name_ping_is_asked_by_a_native_node_only() {
    for page in [false, true] {
        let w = world("relay-doesnt-name-ping");
        let (link, mut incoming, _frames) = if page { on_a_page(&w) } else { pinging(&w, 1) };
        let mut peer = accept(&w, &mut incoming).await;
        link.wait_connected().await;
        let large = requested(&link, "large", LARGE);
        for _ in 0..DEADLINE {
            looks(&w, 1).await;
            peer.traffic.add_received(1); // no silence to ask about
        }
        assert_eq!(large.is_finished(), page);
        assert_eq!(peer.pings.try_recv().is_ok(), !page, "page {page}");
    }
}

/// While the engine is full nothing is read, so no answer can come, and the
/// engine may be waiting for this request: it ends in the usual time, however
/// long the message is.
#[tokio::test]
async fn a_full_engine_gives_a_long_message_no_more_time() {
    let w = world("relay-full-long");
    let (link, mut incoming, _frames) = pinging(&w, 1);
    let peer = accept(&w, &mut incoming).await;
    link.wait_connected().await;
    for seq in 0..3 {
        say(&peer, &json!({"t": "deliver", "seq": seq}));
    }
    settle().await;
    let large = requested(&link, "large", LARGE);
    looks(&w, DEADLINE).await;
    assert!(large.is_finished());
}

/// A message under way fails as soon as its connection ends.
#[tokio::test]
async fn what_is_going_up_fails_with_its_connection() {
    let w = world("relay-going-down");
    let (link, mut incoming, _frames) = pinging(&w, 1);
    let peer = accept(&w, &mut incoming).await;
    link.wait_connected().await;
    let large = requested(&link, "large", LARGE);
    looks(&w, DEADLINE + 1).await;
    assert!(!large.is_finished());
    drop(peer);
    settle().await;
    assert!(large.is_finished());
}

/// While the engine is full the link reads nothing, so it can't tell silence:
/// it neither pings nor gives up, and starts counting again once it reads.
#[tokio::test]
async fn a_busy_engine_is_not_a_silent_relay() {
    let w = world("relay-busy-engine");
    let (link, mut incoming, mut frames) = pinging(&w, 1);
    let mut peer = accept(&w, &mut incoming).await;
    link.wait_connected().await;
    for seq in 0..3 {
        say(&peer, &json!({"t": "deliver", "seq": seq}));
    }
    looks(&w, 5 * (PING_AFTER + GONE_AFTER)).await;
    assert!(link.connected());
    assert!(peer.pings.try_recv().is_err());
    for seq in 0..3 {
        assert_eq!(frames.recv().await.unwrap()["seq"], seq);
    }
    looks(&w, GONE_AFTER).await;
    assert!(link.connected());
    looks(&w, PING_AFTER + GONE_AFTER + 1).await;
    assert!(!link.connected(), "the watch didn't start again");
}

/// A machine that slept asks at its first look after waking, and gives the
/// connection its whole time to answer.
#[tokio::test]
async fn after_a_sleep_it_asks_at_once_and_waits_for_the_answer() {
    let w = world("relay-slept");
    let (link, mut incoming, _frames) = pinging(&w, FRAME_QUEUE);
    let mut peer = accept(&w, &mut incoming).await;
    link.wait_connected().await;
    settle().await;
    w.timer.advance(Duration::from_hours(8));
    settle().await;
    assert!(peer.pings.try_recv().is_ok(), "no ping after waking");
    looks(&w, GONE_AFTER - 1).await;
    assert!(link.connected(), "no time to answer");
    looks(&w, 1).await;
    assert!(!link.connected());
}

/// The relay is last heard before a sleep, also by what was waiting for a
/// full engine and is read only once the machine is awake; what comes after
/// that is heard then. Frames that keep coming are heard without a ping.
#[tokio::test]
async fn what_waited_out_a_sleep_was_heard_before_it() {
    let w = world("relay-heard");
    let (link, mut incoming, mut frames) = pinging(&w, 1);
    assert_eq!(link.heard(), None, "never connected");
    let peer = accept(&w, &mut incoming).await;
    link.wait_connected().await;
    for seq in 0..3 {
        say(&peer, &json!({"t": "deliver", "seq": seq}));
    }
    looks(&w, 2).await;
    let asleep = w.timer.now();
    w.timer.advance(Duration::from_hours(8 * 24));
    settle().await;
    let awake = w.timer.now();
    peer.traffic.add_received(3);
    for seq in 0..3 {
        assert_eq!(frames.recv().await.unwrap()["seq"], seq);
    }
    looks(&w, 2).await;
    assert!(link.heard().unwrap() <= asleep, "heard while it slept");
    for seq in 3..20 {
        say(&peer, &json!({"t": "deliver", "seq": seq}));
        peer.traffic.add_received(1);
        assert_eq!(frames.recv().await.unwrap()["seq"], seq);
        looks(&w, 1).await;
    }
    let heard = link.heard().unwrap();
    assert!(heard > awake, "not heard since");
    assert!(w.timer.now().duration_since(heard).unwrap() <= 2 * LOOK_EVERY);
    assert!(link.connected());
}

/// A connection whose writes after the handshake wait for the test, which
/// moves them on byte by byte through the traffic.
struct Slow(
    crate::platform::MemoryConnection,
    bool,
    Arc<tokio::sync::Notify>,
);

impl Connection for Slow {
    async fn send(&mut self, frame: String) -> Result<(), TransportError> {
        if std::mem::replace(&mut self.1, true) {
            self.2.notified().await;
        }
        self.0.send(frame).await
    }

    async fn recv(&mut self) -> Result<Option<String>, TransportError> {
        self.0.recv().await
    }

    fn traffic(&self) -> Option<Traffic> {
        self.0.traffic()
    }

    async fn ping(&mut self) -> Result<(), TransportError> {
        self.0.ping().await
    }
}

struct SlowTransport(MemoryTransport, Arc<tokio::sync::Notify>);

impl Transport for SlowTransport {
    type Conn = Slow;

    async fn connect(&self, url: &str) -> Result<Slow, TransportError> {
        let conn = self.0.connect(url).await?;
        Ok(Slow(conn, false, Arc::clone(&self.1)))
    }

    async fn request(&self, request: HttpRequest) -> Result<HttpResponse, TransportError> {
        self.0.request(request).await
    }
}

/// A long frame on a slow line goes out however long it takes, as long as it
/// moves; one the network takes nothing of ends the connection.
#[tokio::test]
async fn a_slow_write_is_kept_while_it_moves_and_dropped_when_it_doesnt() {
    let w = world("relay-slow-write");
    let (transport, mut incoming) =
        MemoryTransport::new(|_| Err(TransportError::Request("none".into())));
    let done = Arc::new(tokio::sync::Notify::new());
    let transport = SlowTransport(transport.with_pings(), Arc::clone(&done));
    let (link, _frames) = running_on(&w, transport, FRAME_QUEUE);
    let mut peer = accept(&w, &mut incoming).await;
    link.wait_connected().await;
    link.post(&json!({"t": "send", "n": 1})).unwrap();
    for _ in 0..10 {
        looks(&w, PING_AFTER + GONE_AFTER - 1).await;
        peer.traffic.add_written(1);
    }
    assert!(link.connected());
    done.notify_one();
    assert_eq!(next(&mut peer).await["n"], 1);

    let ask = |link: &Arc<RelayLink<SlowTransport, ManualTimer>>| {
        let link = Arc::clone(link);
        tokio::spawn(async move {
            let frame = json!({"t": "send", "n": 2, "msg_id": "m2"});
            link.request(&frame, "m2", || ()).await
        })
    };
    let cut_off = ask(&link);
    looks(&w, PING_AFTER + GONE_AFTER - 1).await;
    assert!(link.connected(), "given up too early");
    looks(&w, 1).await;
    assert!(!link.connected());
    assert!(matches!(
        cut_off.await.unwrap(),
        Err(RelayError::NotConnected(_))
    ));
    assert!(peer.from_runtime.try_recv().is_err(), "the write went out");

    // On the next connection the same frame goes out under the same id.
    w.timer.advance(Duration::from_secs(8));
    let mut peer = accept(&w, &mut incoming).await;
    link.wait_connected().await;
    let again = ask(&link);
    settle().await;
    done.notify_one();
    assert_eq!(next(&mut peer).await["msg_id"], "m2");
    say(&peer, &json!({"t": "accepted", "msg_id": "m2"}));
    assert!(again.await.unwrap().is_ok());
}

/// A request whose frame the network is still taking isn't given up either,
/// and an engine that is full meanwhile is no reason to: nothing is read during
/// a write anyway.
#[tokio::test]
async fn a_request_is_kept_while_its_frame_is_being_written() {
    let w = world("relay-slow-request");
    let (transport, mut incoming) =
        MemoryTransport::new(|_| Err(TransportError::Request("none".into())));
    let done = Arc::new(tokio::sync::Notify::new());
    let transport = SlowTransport(transport.with_pings(), Arc::clone(&done));
    let (link, mut frames) = running_on(&w, transport, 1);
    let mut peer = accept(&w, &mut incoming).await;
    link.wait_connected().await;
    say(&peer, &json!({"t": "deliver", "seq": 1}));
    settle().await;
    let asking = Arc::clone(&link);
    let request = tokio::spawn(async move {
        let frame = json!({"t": "send", "msg_id": "m", "env": "x".repeat(LARGE)});
        asking.request(&frame, "m", || ()).await
    });
    for _ in 0..DEADLINE * 2 {
        looks(&w, 1).await;
        peer.traffic.add_written(1);
        assert!(!request.is_finished());
    }
    assert!(frames.recv().await.is_some());
    done.notify_one();
    assert_eq!(next(&mut peer).await["msg_id"], "m");
    say(&peer, &json!({"t": "accepted", "msg_id": "m"}));
    assert!(request.await.unwrap().is_ok());
}

/// A laptop's clocks: the wall clock goes on while the machine sleeps, the
/// monotonic one that waits are measured on (`tokio`'s, paused here) doesn't.
struct Laptop {
    started: tokio::time::Instant,
    booted: SystemTime,
    slept: Mutex<Duration>,
}

impl Laptop {
    fn new() -> Self {
        Self {
            started: tokio::time::Instant::now(),
            booted: UNIX_EPOCH + Duration::from_hours(482_136),
            slept: Mutex::new(Duration::ZERO),
        }
    }

    fn sleep(&self, by: Duration) {
        *self.slept.lock().unwrap() += by;
    }
}

impl Clock for Laptop {
    fn now(&self) -> SystemTime {
        self.booted + self.started.elapsed() + *self.slept.lock().unwrap()
    }
}

impl Timer for Laptop {
    fn now(&self) -> SystemTime {
        Clock::now(self)
    }

    fn running(&self) -> Duration {
        self.started.elapsed()
    }

    /// As the native timer: what is left by the wall clock, waited on the
    /// monotonic one.
    fn sleep_until(&self, at: SystemTime) -> impl Future<Output = ()> + Send {
        let left = at
            .duration_since(Clock::now(self))
            .unwrap_or(Duration::ZERO);
        tokio::time::sleep(left)
    }
}

/// A machine that slept for a night with the lid closed: its waits resume
/// where they were, so what is left of them says nothing about the night.
/// The link asks at its first look all the same. An answer keeps the
/// connection; without one it is dropped within half a minute of waking.
#[tokio::test(start_paused = true)]
async fn a_dead_connection_is_noticed_soon_after_waking() {
    let w = world("relay-laptop");
    let laptop = Arc::new(Laptop::new());
    let (transport, mut incoming) =
        MemoryTransport::new(|_| Err(TransportError::Request("none".into())));
    let (frames_tx, _frames) = frame_channel(FRAME_QUEUE, FRAME_QUEUE_BYTES);
    let link = Arc::new(
        RelayLink::new(
            URL,
            HOST,
            Arc::clone(&w.instance),
            Arc::clone(&laptop) as Arc<dyn Clock>,
            Arc::clone(&laptop),
            Arc::new(transport.with_pings()),
            Backoff::new(1.0, 8.0, 2.0, Rng::for_test("relay-laptop-backoff")).unwrap(),
            frames_tx,
        )
        .unwrap(),
    );
    let runner = Arc::clone(&link);
    tokio::spawn(async move { runner.run().await });
    let mut peer = accept(&w, &mut incoming).await;
    link.wait_connected().await;

    for night in ["answered", "dead"] {
        tokio::time::sleep(Duration::from_secs(2)).await;
        while peer.pings.try_recv().is_ok() {}
        laptop.sleep(Duration::from_hours(8));
        let woke = tokio::time::Instant::now();
        peer.pings.recv().await.unwrap();
        assert!(woke.elapsed() <= LOOK_EVERY, "asked late, {night}");
        if night == "answered" {
            peer.traffic.add_received(2);
            tokio::time::sleep(LOOK_EVERY * GONE_AFTER).await;
            assert!(link.connected(), "an answered connection was dropped");
            peer.traffic.add_received(2);
        } else {
            let mut up = link.connected_changes();
            up.wait_for(|up| !*up).await.unwrap();
            assert!(woke.elapsed() <= Duration::from_secs(30));
        }
    }
}

/// The engine was full and takes one frame, no more: that is enough for the
/// link to read again, and to notice that the connection died meanwhile.
#[tokio::test]
async fn a_connection_that_died_while_the_engine_was_full_is_noticed() {
    let w = world("relay-died-full");
    let (link, mut incoming, mut frames) = pinging(&w, 1);
    let peer = accept(&w, &mut incoming).await;
    link.wait_connected().await;
    say(&peer, &json!({"t": "deliver", "seq": 0}));
    looks(&w, 3 * (PING_AFTER + GONE_AFTER)).await;
    assert!(link.connected());
    assert_eq!(frames.recv().await.unwrap()["seq"], 0);
    looks(&w, PING_AFTER + GONE_AFTER + 1).await;
    assert!(!link.connected());
}

/// A ping the connection can't send any more ends it at once, without the
/// time a silent one is given.
#[tokio::test]
async fn a_ping_that_cant_be_sent_ends_the_connection() {
    let w = world("relay-ping-lost");
    let (link, mut incoming, _frames) = pinging(&w, FRAME_QUEUE);
    let mut broken = accept(&w, &mut incoming).await;
    link.wait_connected().await;
    broken.pings.close();
    looks(&w, PING_AFTER - 1).await;
    assert!(link.connected());
    looks(&w, 1).await;
    assert!(!link.connected(), "the failed ping changed nothing");
    link.stop();
}

/// A connection whose pings never go out.
struct StuckPings(crate::platform::MemoryConnection);

impl Connection for StuckPings {
    async fn send(&mut self, frame: String) -> Result<(), TransportError> {
        self.0.send(frame).await
    }

    async fn recv(&mut self) -> Result<Option<String>, TransportError> {
        self.0.recv().await
    }

    fn traffic(&self) -> Option<Traffic> {
        self.0.traffic()
    }

    async fn ping(&mut self) -> Result<(), TransportError> {
        std::future::pending().await
    }
}

struct StuckPingsTransport(MemoryTransport);

impl Transport for StuckPingsTransport {
    type Conn = StuckPings;

    async fn connect(&self, url: &str) -> Result<StuckPings, TransportError> {
        self.0.connect(url).await.map(StuckPings)
    }

    async fn request(&self, request: HttpRequest) -> Result<HttpResponse, TransportError> {
        self.0.request(request).await
    }
}

/// A kick doesn't wait for a ping that is stuck behind a full network.
#[tokio::test]
async fn a_stuck_ping_doesnt_hold_up_a_kick() {
    let w = world("relay-ping-stuck");
    let (transport, mut incoming) =
        MemoryTransport::new(|_| Err(TransportError::Request("none".into())));
    let transport = StuckPingsTransport(transport.with_pings());
    let (link, _frames) = running_on(&w, transport, FRAME_QUEUE);
    let _peer = accept(&w, &mut incoming).await;
    link.wait_connected().await;
    looks(&w, PING_AFTER).await;
    assert!(link.connected(), "waiting for the ping to go out");
    link.kick();
    settle().await;
    assert!(!link.connected());
    link.stop();
}

/// A stop and a kick don't wait for a write that is stuck.
#[tokio::test]
async fn a_stuck_write_holds_up_neither_a_kick_nor_a_stop() {
    let w = world("relay-stuck-stop");
    let (transport, mut incoming) =
        MemoryTransport::new(|_| Err(TransportError::Request("none".into())));
    let transport = SlowTransport(transport, Arc::new(tokio::sync::Notify::new()));
    let (link, _frames) = running_on(&w, transport, FRAME_QUEUE);
    let _first = accept(&w, &mut incoming).await;
    link.wait_connected().await;
    link.post(&json!({"t": "send", "n": 1})).unwrap();
    settle().await;
    link.kick();
    settle().await;
    assert!(!link.connected());

    w.timer.advance(Duration::from_secs(8));
    let mut second = accept(&w, &mut incoming).await;
    link.wait_connected().await;
    link.post(&json!({"t": "send", "n": 2})).unwrap();
    settle().await;
    link.stop();
    // The connection is let go: its end of the channel closes.
    assert_eq!(second.from_runtime.recv().await, None);
}

#[test]
fn http_dates_are_read() {
    for (date, secs) in [
        ("Sun, 06 Nov 1994 08:49:37 GMT", Some(784_111_777)),
        ("Thu, 01 Jan 1970 00:00:00 GMT", Some(0)),
        ("Tue, 29 Feb 2000 23:59:59 GMT", Some(951_868_799)),
        ("Wed, 01 Mar 2000 00:00:00 GMT", Some(951_868_800)),
        ("Sat, 26 Dec 2026 12:00:00 GMT", Some(1_798_286_400)),
        ("Sun, 06 Nov 1994 08:49:37 UTC", None),
        ("Sun, 06 Nov 1994 24:49:37 GMT", None),
        ("Sun, 06 Nov 1994 08:49 GMT", None),
        ("Sun, +6 Nov 1994 08:49:37 GMT", None),
        ("Sun, 6 Nov 1994 08:49:37 GMT", None),
        ("Sun, 06 nov 1994 08:49:37 GMT", None),
        ("Sunday, 06-Nov-94 08:49:37 GMT", None),
        ("784111777", None),
        ("", None),
    ] {
        assert_eq!(super::http_date(date), secs, "{date}");
    }
}

/// Which addresses say that the relay runs on this computer.
#[test]
fn a_relay_on_this_computer_is_told_by_its_address() {
    let w = world("relay-local");
    for (base, local) in [
        ("https://relay.example.org", false),
        ("https://relay.example.org:8443/x", false),
        ("https://localhost.example.org", false),
        ("http://localhost:8080", true),
        ("https://127.0.0.1", true),
        ("http://[::1]:8080/", true),
    ] {
        let (transport, _incoming) = MemoryTransport::new(|_| json_answer(204, &json!({})));
        let rest = RelayRest::new(
            base,
            HOST,
            Arc::clone(&w.instance),
            w.clock.clone(),
            Arc::clone(&w.timer),
            Arc::new(transport),
            0,
            None,
        )
        .unwrap();
        assert_eq!(rest.is_local(), local, "{base}");
    }
}

/// The relay's time is read from an answer of any status, but only from one
/// `Date`: of two, neither is taken.
#[tokio::test]
async fn the_relays_time_is_its_only_date() {
    let w = world("relay-time");
    let date = |s: &str| ("date".to_owned(), s.to_owned());
    let (one, two) = (
        "Sun, 06 Nov 1994 08:49:37 GMT",
        "Sun, 06 Nov 1994 08:49:38 GMT",
    );
    for (headers, time) in [
        (vec![date(one)], Some(784_111_777)),
        (vec![date(one), date(two)], None),
        (vec![("age".to_owned(), "1".to_owned())], None),
    ] {
        let (transport, _incoming) = MemoryTransport::new(move |_| {
            Ok(crate::platform::HttpResponse {
                status: 400,
                headers: headers.clone(),
                body: Vec::new(),
            })
        });
        let rest = RelayRest::new(
            "https://relay.example.org",
            HOST,
            Arc::clone(&w.instance),
            w.clock.clone(),
            Arc::clone(&w.timer),
            Arc::new(transport),
            0,
            None,
        )
        .unwrap();
        assert_eq!(rest.time().await, time);
    }
}
