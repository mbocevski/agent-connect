//! A group that this instance fell out of is asked for a way back, over a
//! relay that takes the request, and no more often than ADR-014 says.

use std::sync::Mutex;
use std::time::Duration;

use agentconnect_core::Rng;
use serde_json::{Value, json};

use super::*;
use crate::node::outbox::tests::{Memory, held_since_now, next, query, say, write};
use crate::node::test_support::node_with;
use crate::platform::{FakeClock, ManualTimer, MemoryTransport, Peer, SqlValue, TransportError};

mod asking;
mod back;

type Incoming = tokio::sync::mpsc::UnboundedReceiver<(String, Peer)>;

struct World {
    _dir: tempfile::TempDir,
    node: Memory,
    group: String,
    /// The fixture's own group, whose leaf lists no re-sync.
    old: String,
    clock: Arc<FakeClock>,
    timer: Arc<ManualTimer>,
    incoming: Incoming,
}

/// A node that keeps what a way back needs, alone in a group where its leaf
/// says so. The group is out of sync.
fn world() -> World {
    let clock = Arc::new(FakeClock::new(Duration::from_hours(482_136)));
    let (transport, incoming) =
        MemoryTransport::new(|_| Err(TransportError::Request("none".into())));
    let timer = Arc::new(ManualTimer::new(Arc::clone(&clock)));
    let (dir, node, fixture) =
        node_with(Arc::clone(&clock), Arc::clone(&timer), Arc::new(transport));
    let group = {
        let databases = node.databases().unwrap();
        let mut client = databases.client().lock().unwrap();
        client.list_resync_for_testing();
        client.keep_epoch_keys_for_testing(true);
        client.keep_leaf_keys_for_testing(true);
        // The seeded source's first id is the fixture group's.
        assert!(client.create_group("", "").is_err());
        let group = client.create_group("Trip", "Plan").unwrap();
        b64(group.group_id())
    };
    write(
        &node,
        &format!(
            "UPDATE groups SET group_id = '{group}', out_of_sync = 1, \
             out_of_sync_reason = 'queue_overflow' WHERE group_id = '{fixture}'"
        ),
    );
    World {
        _dir: dir,
        node,
        group,
        old: fixture,
        clock,
        timer,
        incoming,
    }
}

impl World {
    /// The next connection's handshake, with a relay that names `features`.
    async fn connect(&mut self, features: Value) -> Peer {
        let link = Arc::clone(&self.node.link);
        tokio::spawn(async move { link.run().await });
        let (_, mut peer) = self.incoming.recv().await.unwrap();
        let nonce = Rng::for_test("way-back-relay")
            .array::<{ crate::relay::NONCE_LEN }>()
            .unwrap();
        say(&peer, &json!({"t": "challenge", "nonce": b64(&nonce)}));
        assert_eq!(next(&mut peer).await["t"], "auth");
        let mailbox = self.node.mailbox();
        say(
            &peer,
            &json!({"t": "ready", "mailbox_id": mailbox, "features": features}),
        );
        self.node.link.wait_connected().await;
        peer
    }

    /// One pass, and what the relay is asked meanwhile, answered by `answer`:
    /// when the next pass is due from now, and what was sent.
    async fn pass(
        &self,
        peer: &mut Peer,
        connecting: bool,
        answer: impl Fn(&str) -> Value,
    ) -> (Option<i64>, Option<Value>) {
        let mut step = std::pin::pin!(self.node.ask_step(connecting, || 5.0));
        let mut sent = None;
        let (due, _) = loop {
            tokio::select! {
                biased;
                done = &mut step => break done.unwrap(),
                frame = next(peer) => {
                    assert!(sent.is_none(), "one request in a pass");
                    say(peer, &answer(frame["env"]["msg_id"].as_str().unwrap()));
                    sent = Some(frame);
                }
            }
        };
        #[allow(clippy::cast_possible_truncation)] // whole seconds
        let due = due.map(|at| at as i64 - self.node.now_secs());
        (due, sent)
    }

    fn keeps_epoch_keys(&self, keeps: bool) {
        let databases = self.node.databases().unwrap();
        let mut client = databases.client().lock().unwrap();
        client.keep_epoch_keys_for_testing(keeps);
    }

    fn live(&self) -> Option<Live> {
        let kept = self.node.tx(|tx| resyncs::get(tx, &self.group)).unwrap();
        kept.and_then(|k| k.live)
    }

    fn rows(&self) -> usize {
        query(&self.node, "SELECT 1 FROM resyncs").len()
    }
}

/// The events that this thread logs from now on, while the guard is held.
fn logged() -> (tracing::subscriber::DefaultGuard, Arc<Mutex<Vec<String>>>) {
    let events = Arc::new(Mutex::new(Vec::new()));
    let kept = Arc::clone(&events);
    let collector = crate::log::Collector::new(tracing::Level::INFO, move |r| {
        kept.lock().unwrap().push(r.event);
    });
    (tracing::subscriber::set_default(collector), events)
}

fn accepted(msg_id: &str) -> Value {
    json!({"t": "accepted", "msg_id": msg_id})
}

fn refused(code: &'static str) -> impl Fn(&str) -> Value {
    move |msg_id| json!({"t": "error", "msg_id": msg_id, "code": code, "detail": "no"})
}

const HOUR: i64 = 3600;

fn taken() -> Value {
    json!(["resync_request"])
}

/// The request goes out as SPEC §8.3 has it, and again after six hours: the
/// same bytes under a new `msg_id`.
#[tokio::test]
async fn a_group_out_of_sync_is_asked_for_a_way_back() {
    let mut w = world();
    let mut peer = w.connect(taken()).await;
    let (due, sent) = w.pass(&mut peer, true, accepted).await;
    let first = sent.unwrap();
    let live = w.live().unwrap();
    assert_eq!(first["t"], "send");
    let env = &first["env"];
    assert_eq!(
        *env,
        json!({
            "v": 0, "kind": "resync_request", "group_id": w.group, "epoch": live.epoch,
            "msg_id": env["msg_id"], "sender": w.node.mailbox(), "ct": b64(&live.ct),
        })
    );
    assert_eq!(live.expires_at, w.node.now_secs() + 7 * 24 * HOUR);
    assert_eq!(due, Some(6 * HOUR));

    let (due, sent) = w.pass(&mut peer, false, accepted).await;
    assert_eq!((due, sent), (Some(6 * HOUR), None), "nothing is due yet");

    w.clock.advance(Duration::from_hours(6));
    let (_, sent) = w.pass(&mut peer, false, accepted).await;
    let again = sent.unwrap();
    assert_eq!(again["env"]["ct"], env["ct"]);
    assert_ne!(again["env"]["msg_id"], env["msg_id"]);
    assert_eq!(w.live(), Some(live));

    // A day after the first one there is a new one.
    w.clock.advance(Duration::from_hours(18));
    let (_, sent) = w.pass(&mut peer, false, accepted).await;
    assert_ne!(sent.unwrap()["env"]["ct"], env["ct"]);
}

/// A relay that doesn't name the feature is sent nothing, and no request is
/// made for it. Nor is one without a connection.
#[tokio::test]
async fn an_older_relay_is_sent_nothing() {
    let mut w = world();
    let step = w.node.ask_step(true, || 5.0).await.unwrap();
    assert_eq!(step, (None, false), "not connected");
    let mut peer = w.connect(json!([])).await;
    assert_eq!(w.pass(&mut peer, true, accepted).await, (None, None));
    assert_eq!(w.rows(), 0);
}

/// The status names what the connected relay lacks, for as long as that connection
/// lasts, and nothing that the relay made up. What this node doesn't use isn't
/// missing.
#[tokio::test]
async fn the_status_names_what_the_relay_lacks() {
    let mut w = world();
    let missing = |w: &World| {
        let status = w.node.status(&crate::node::api::Caller::Agent).unwrap();
        let status: Value = serde_json::from_str(&crate::pyjson::dumps(&status)).unwrap();
        status["relay"]["missing_features"].clone()
    };
    assert_eq!(missing(&w), json!([]), "not connected");
    let (_guard, logged) = logged();
    let peer = w.connect(json!(["made\u{1b}[31m up"])).await;
    assert_eq!(missing(&w), json!(["resync_request"]));
    assert!(!format!("{logged:?}").contains("made"));
    w.keeps_epoch_keys(false);
    assert_eq!(missing(&w), json!([]), "it doesn't ask for a way back");
    w.keeps_epoch_keys(true);

    // Updated since: the next connection says so.
    drop(peer);
    while w.node.link.connected() {
        tokio::task::yield_now().await;
    }
    assert_eq!(missing(&w), json!([]), "not connected any more");
    let _peer = w.connect(taken()).await;
    assert_eq!(missing(&w), json!([]));
}

/// No version that is out keeps what a way back needs: it asks nobody.
#[tokio::test]
async fn an_instance_that_keeps_no_keys_asks_nobody() {
    let mut w = world();
    w.keeps_epoch_keys(false);
    let mut peer = w.connect(taken()).await;
    assert_eq!(w.pass(&mut peer, true, accepted).await, (None, None));
    assert_eq!(w.rows(), 0);
}

#[tokio::test]
async fn a_group_in_step_or_gone_isnt_asked() {
    for change in ["out_of_sync = 0", "status = 'left'"] {
        let mut w = world();
        write(&w.node, &format!("UPDATE groups SET {change}"));
        let mut peer = w.connect(taken()).await;
        assert_eq!(w.pass(&mut peer, true, accepted).await, (None, None));
        assert_eq!(w.rows(), 0, "{change}");
    }
}

/// "Not now" is tried again soon. Any other refusal waits for the next time:
/// the same bytes would be refused at once again.
#[tokio::test]
async fn a_refusal_for_now_is_tried_again_and_a_final_one_waits() {
    for (code, due) in [
        ("storage_full", 5),
        ("over_budget", 5),
        ("internal", 5),
        ("epoch_conflict", 6 * HOUR),
        ("quota_exceeded", 6 * HOUR),
        ("not_member", 6 * HOUR),
    ] {
        let mut w = world();
        let mut peer = w.connect(taken()).await;
        let (next_at, sent) = w.pass(&mut peer, true, refused(code)).await;
        assert_eq!(next_at, Some(due), "{code}");
        let live = w.live().unwrap();
        if due == 5 {
            let (_, again) = w.pass(&mut peer, false, accepted).await;
            assert_eq!(again.unwrap()["env"]["ct"], sent.unwrap()["env"]["ct"]);
        }
        assert_eq!(w.live(), Some(live), "{code}: the same request");
    }
}

/// A commit of this instance's that the relay may still answer ends first.
#[tokio::test]
async fn no_request_is_made_while_a_commit_may_be_under_way() {
    let mut w = world();
    let row = json!({"env": {}}).to_string();
    write(
        &w.node,
        &format!(
            "INSERT INTO outbox (kind, group_id, payload, state, created_at) \
             VALUES ('commit', '{}', '{row}', 'queued', 0)",
            w.group
        ),
    );
    let mut peer = w.connect(taken()).await;
    assert_eq!(w.pass(&mut peer, true, accepted).await, (Some(60), None));
    write(&w.node, "DELETE FROM outbox");
    // One that no row holds any more is discarded.
    {
        let databases = w.node.databases().unwrap();
        let client = databases.client().lock().unwrap();
        let gid = b64_decode(&w.group, "group_id").unwrap();
        let mut group = client.load_group(&gid).unwrap().unwrap();
        group.update(&client).unwrap();
    }
    let (_, sent) = w.pass(&mut peer, false, accepted).await;
    assert!(sent.is_some());
}

/// The fixture's leaf lists no re-sync, so nobody in its group would take a
/// request: none is made, and the look comes again a day later.
#[tokio::test]
async fn a_group_that_cant_answer_isnt_asked() {
    let mut w = world();
    write(
        &w.node,
        &format!("UPDATE groups SET group_id = '{}'", w.old),
    );
    let mut peer = w.connect(taken()).await;
    let (_guard, events) = logged();
    assert_eq!(
        w.pass(&mut peer, true, accepted).await,
        (Some(24 * HOUR), None)
    );
    assert!(
        events
            .lock()
            .unwrap()
            .contains(&"resync_not_possible".into())
    );
    let told = "SELECT type FROM events WHERE type LIKE 'resync%'";
    let told = query(&w.node, told);
    assert_eq!(told, [[SqlValue::Text("resync_unanswered".into())]]);
    assert_eq!(w.rows(), 0);
}

/// The worker by itself: a group that falls out of sync while it runs wakes it.
#[tokio::test]
async fn the_worker_asks_once_a_group_falls_out() {
    let mut w = world();
    write(&w.node, "UPDATE groups SET out_of_sync = 0");
    let mut peer = w.connect(taken()).await;
    let mut worker = std::pin::pin!(w.node.ask_worker());
    for _ in 0..50 {
        assert!(futures_util::poll!(&mut worker).is_pending());
        tokio::task::yield_now().await;
    }
    assert!(peer.from_runtime.try_recv().is_err());
    w.node
        .out_of_sync(&w.group, "queue_overflow", None, Vec::new())
        .unwrap();
    let frame = tokio::select! {
        () = &mut worker => unreachable!("it runs on"),
        frame = next(&mut peer) => frame,
    };
    assert_eq!(frame["env"]["kind"], "resync_request");
    let events = query(&w.node, "SELECT 1 FROM events WHERE type = 'out_of_sync'");
    assert_eq!(events.len(), 1);
    assert!(matches!(events[0][0], SqlValue::Integer(1)));
}

/// The agent's message, sealed before the group fell out, waits as long as the
/// node may come back, and a change of the group fails at once. With an older
/// relay, or in a group that can't answer, the message fails as before.
#[tokio::test]
async fn messages_wait_while_the_node_may_come_back() {
    for (what, features, old, waits) in [
        ("may come back", taken(), false, true),
        ("an older relay", json!([]), false, false),
        ("nobody could answer", taken(), true, false),
    ] {
        let mut w = world();
        if old {
            w.group.clone_from(&w.old);
            write(
                &w.node,
                &format!("UPDATE groups SET group_id = '{}'", w.old),
            );
        }
        let mut peer = w.connect(features).await;
        held_since_now(&w.node);
        w.clock.advance(Duration::from_secs(61));
        w.pass(&mut peer, true, accepted).await;
        write(&w.node, "DELETE FROM outbox");
        let inner = json!({"kind": "a2a.message", "body": {}});
        let sealed = json!({"inner": inner, "msg_id": "m-1", "env": {"epoch": 1}});
        let change = json!({"intent": {"type": "update"}});
        for (kind, payload) in [("app", sealed), ("commit", change)] {
            write(
                &w.node,
                &format!(
                    "INSERT INTO outbox (kind, group_id, payload, state, created_at) \
                     VALUES ('{kind}', '{}', '{payload}', 'queued', 0)",
                    w.group
                ),
            );
        }
        w.node.wake_outbox();
        let mut worker = std::pin::pin!(w.node.outbox_worker());
        for _ in 0..50 {
            assert!(futures_util::poll!(&mut worker).is_pending());
            tokio::task::yield_now().await;
        }
        assert!(peer.from_runtime.try_recv().is_err(), "{what}: sent");
        let rows = query(
            &w.node,
            "SELECT state, json_extract(payload, '$.env') IS NULL FROM outbox \
             WHERE created_at = 0 ORDER BY seq",
        );
        let state = |i: usize| rows[i][0].clone();
        let is = |s: &str| SqlValue::Text(s.into());
        assert_eq!(
            state(0),
            is(if waits { "queued" } else { "failed" }),
            "{what}"
        );
        assert_eq!(state(1), is("failed"), "{what}");
        if waits {
            assert_eq!(rows[0][1], SqlValue::Integer(1), "sealed anew then");
        }
    }
}

/// A message waits until it turns out that nobody can let the node back in,
/// and fails then, not at the worker's next look.
#[tokio::test]
async fn a_waiting_message_fails_once_no_request_can_be_made() {
    let mut w = world();
    w.group.clone_from(&w.old);
    let to_old = format!("UPDATE groups SET group_id = '{}'", w.old);
    write(&w.node, &to_old);
    let mut peer = w.connect(taken()).await;
    held_since_now(&w.node);
    w.clock.advance(Duration::from_secs(61));
    write(&w.node, "DELETE FROM outbox");
    let payload = json!({"inner": {"kind": "a2a.message", "body": {}}, "msg_id": "m-1"});
    let row = format!(
        "INSERT INTO outbox (kind, group_id, payload, state, created_at) \
         VALUES ('app', '{}', '{payload}', 'queued', 0)",
        w.group
    );
    write(&w.node, &row);
    w.node.wake_outbox();
    let mut worker = std::pin::pin!(w.node.outbox_worker());
    for expected in ["queued", "failed"] {
        for _ in 0..50 {
            assert!(futures_util::poll!(&mut worker).is_pending());
            tokio::task::yield_now().await;
        }
        let rows = query(&w.node, "SELECT state FROM outbox WHERE created_at = 0");
        assert_eq!(rows, [[SqlValue::Text(expected.into())]]);
        let (_, sent) = w.pass(&mut peer, false, accepted).await;
        assert!(sent.is_none());
    }
}

/// What a node's leaf and its core say of coming back: whether the leaf lists
/// it, and whether the keys for it are kept.
fn prepared(node: &Memory, group: &str) -> (bool, bool, bool) {
    let databases = node.databases().unwrap();
    let client = databases.client().lock().unwrap();
    let gid = b64_decode(group, "group_id").unwrap();
    let group = client.load_group(&gid).unwrap().unwrap();
    let lists = group.members_without_resync().unwrap().is_empty();
    let keeps_leaf_keys = group.own_leaf(&client).unwrap().keeps_keys;
    (lists, client.keeps_removals(), keeps_leaf_keys)
}

/// No release asks for a way back yet. Only the tests' switch makes a node do
/// it, all three parts at once, and not where its leaf doesn't list it.
#[test]
fn only_the_tests_switch_prepares_a_node_for_coming_back() {
    let clock = Arc::new(FakeClock::new(Duration::from_hours(482_136)));
    let timer = Arc::new(ManualTimer::new(Arc::clone(&clock)));
    let (transport, _) = MemoryTransport::new(|_| Err(TransportError::Request("none".into())));
    let (_dir, node, group) = node_with(clock, timer, Arc::new(transport));
    assert_eq!(prepared(&node, &group), (false, false, false));
    let refused = node.enable_resync_for_tests().unwrap_err();
    assert_eq!(refused, "a group was joined without re-sync");
    assert_eq!(prepared(&node, &group), (false, false, false));
    let another = |node: &Memory| {
        let databases = node.databases().unwrap();
        let client = databases.client().lock().unwrap();
        // The seeded source's first id is the fixture group's.
        let _ = client.create_group("", "");
        b64(client.create_group("Trip", "Plan").unwrap().group_id())
    };
    assert_eq!(prepared(&node, &another(&node)), (false, false, false));

    write(&node, "UPDATE groups SET status = 'left'");
    node.enable_resync_for_tests().unwrap();
    let made = another(&node);
    assert_eq!(prepared(&node, &made), (true, true, true));
    // On again after a restart: this group's leaf lists it.
    write(
        &node,
        &format!("UPDATE groups SET status = 'active', group_id = '{made}'"),
    );
    node.enable_resync_for_tests().unwrap();
}

/// The live request goes, or another takes its place, while the relay is asked:
/// what the relay says of the first isn't noted for the other.
#[tokio::test]
async fn an_answer_for_a_request_that_is_over_changes_nothing() {
    let mut w = world();
    let mut peer = w.connect(taken()).await;
    let gone = |id: &str| {
        write(&w.node, "DELETE FROM resyncs");
        accepted(id)
    };
    let (due, _) = w.pass(&mut peer, true, gone).await;
    assert_eq!(due, Some(0), "the next one goes out at once");
    let replaced = |id: &str| {
        write(&w.node, "DELETE FROM resyncs");
        assert!(matches!(w.node.look(&w.group, false), Ok(Found::Send(_))));
        accepted(id)
    };
    let (due, _) = w.pass(&mut peer, false, replaced).await;
    assert_eq!(due, Some(0));
    let kept = w.node.tx(|tx| resyncs::get(tx, &w.group)).unwrap();
    assert_eq!(kept.unwrap().asked.sent_at, None);
}

/// The store fails: the worker tries again after a pause. It also wakes by
/// itself when a request is due.
#[tokio::test]
async fn the_worker_goes_on_after_a_failure_and_when_a_request_is_due() {
    for (broken, mended) in [
        (
            "groups RENAME TO groups_away",
            "groups_away RENAME TO groups",
        ),
        (
            "resyncs RENAME TO resyncs_away",
            "resyncs_away RENAME TO resyncs",
        ),
    ] {
        let mut w = world();
        let mut peer = w.connect(taken()).await;
        let held = json!({"kind": "commit", "routing": {"add": [w.node.mailbox()],
            "remove": [w.node.mailbox()]}});
        write(&w.node, &format!("ALTER TABLE {broken}"));
        let (_guard, events) = logged();
        w.node.note_replaced(&w.group, &held);
        let mut worker = std::pin::pin!(w.node.ask_worker());
        for _ in 0..50 {
            assert!(futures_util::poll!(&mut worker).is_pending());
            tokio::task::yield_now().await;
        }
        assert!(peer.from_runtime.try_recv().is_err(), "{broken}");
        let told = events.lock().unwrap().clone();
        assert!(
            told.iter().any(|e| e == "resync_request_failed"),
            "{told:?}"
        );
        write(&w.node, &format!("ALTER TABLE {mended}"));
        // The first, and the same again six hours later.
        for wait in [Duration::from_mins(2), Duration::from_hours(6)] {
            w.timer.advance(wait);
            let frame = tokio::select! {
                () = &mut worker => unreachable!("it runs on"),
                frame = next(&mut peer) => frame,
            };
            assert_eq!(frame["env"]["kind"], "resync_request", "{broken}");
            say(&peer, &accepted(frame["env"]["msg_id"].as_str().unwrap()));
            for _ in 0..50 {
                assert!(futures_util::poll!(&mut worker).is_pending());
                tokio::task::yield_now().await;
            }
        }
    }
}

/// A request that can't be answered any more isn't sent again: a new one is.
#[tokio::test]
async fn a_request_that_expired_is_made_anew() {
    let mut w = world();
    let mut peer = w.connect(taken()).await;
    w.pass(&mut peer, true, accepted).await;
    let first = w.live().unwrap();
    write(&w.node, "UPDATE resyncs SET expires_at = 1");
    w.clock.advance(Duration::from_hours(6));
    let (_, sent) = w.pass(&mut peer, false, accepted).await;
    assert!(sent.is_some());
    assert_ne!(w.live().unwrap().digest, first.digest);
}

/// Whether the message that waits for the return still does, after the outbox
/// had its turn.
async fn still_waits(w: &World) -> bool {
    let mut worker = std::pin::pin!(w.node.outbox_worker());
    for _ in 0..50 {
        assert!(futures_util::poll!(&mut worker).is_pending());
        tokio::task::yield_now().await;
    }
    let state = query(
        &w.node,
        "SELECT state FROM outbox ORDER BY seq DESC LIMIT 1",
    );
    state == [[SqlValue::Text("queued".into())]]
}

fn queue_message(w: &World) {
    let payload = json!({"inner": {"kind": "a2a.message", "body": {}}, "msg_id": "m-1"});
    let row = format!(
        "INSERT INTO outbox (kind, group_id, payload, state, created_at) \
         VALUES ('app', '{}', '{payload}', 'queued', 0)",
        w.group
    );
    write(&w.node, &row);
    w.node.wake_outbox();
}

/// The relay says that this instance isn't in the group: messages don't wait
/// for a return that needs an invite. The relay may be wrong, so it is asked
/// again, and once it takes a request they wait again.
#[tokio::test]
async fn messages_fail_once_the_relay_says_that_the_node_is_no_member() {
    for code in ["not_member", "unknown_group"] {
        let mut w = world();
        let mut peer = w.connect(taken()).await;
        held_since_now(&w.node);
        w.clock.advance(Duration::from_secs(61));
        write(&w.node, "DELETE FROM outbox");
        queue_message(&w);
        assert!(still_waits(&w).await, "{code}: not asked yet");
        let (due, _) = w.pass(&mut peer, true, refused(code)).await;
        assert_eq!(due, Some(6 * HOUR), "{code}");
        assert!(!still_waits(&w).await, "{code}");
        w.clock.advance(Duration::from_hours(6));
        let (_, sent) = w.pass(&mut peer, false, accepted).await;
        assert!(sent.is_some(), "{code}");
        queue_message(&w);
        assert!(still_waits(&w).await, "{code}: it may be answered now");
    }
}

/// A group that ended, or is in step again, while the relay was asked for
/// another one: no request is made for it.
#[tokio::test]
async fn a_group_that_ended_meanwhile_isnt_asked() {
    for change in ["status = 'left'", "out_of_sync = 0"] {
        let w = world();
        write(&w.node, &format!("UPDATE groups SET {change}"));
        let now = w.node.now_secs();
        let found = w.node.look(&w.group, true).unwrap();
        assert!(matches!(found, Found::Wait(at) if at > now), "{change}");
        assert_eq!(w.rows(), 0, "{change}");
    }
}
