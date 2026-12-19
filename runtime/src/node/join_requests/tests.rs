//! A join request on the node, end to end through its routing: a joiner's
//! core client makes the requests, over the data-directory fixture's node
//! and its group. Keys, ids and secrets are generated from the run's seeded
//! randomness; the clock is fake.

use std::sync::Arc;

use agentconnect_core::encoding::b64;
use agentconnect_core::invite::{Invite, InviteSecret};
use agentconnect_core::provider::MemoryStore;
use agentconnect_core::{Client, Identity, Rng};
use serde_json::{Value, json};

use crate::envelope::inbox_sender;
use crate::node::test_support::{Native, node_configured, query};
use crate::platform::{FakeClock, SqlValue, TokioTimer};
use crate::store::invites::{self, NewInvite};

/// The fixture's clock.
const START: std::time::Duration = std::time::Duration::from_hours(482_136);

struct World {
    _dir: tempfile::TempDir,
    node: Native,
    group: String,
    clock: Arc<FakeClock>,
    rng: Rng,
    joiner: Client<MemoryStore>,
}

/// The node, `configure`d, and a joiner's client on its clock.
fn world(label: &str, configure: impl FnOnce(&mut crate::config::Config)) -> World {
    let clock = Arc::new(FakeClock::new(START));
    let (dir, node, group) = node_configured(Arc::clone(&clock), Arc::new(TokioTimer), configure);
    World {
        _dir: dir,
        node,
        group,
        joiner: joiner(&clock, &format!("node-join-request/{label}/joiner")),
        rng: Rng::for_test(&format!("node-join-request/{label}")),
        clock,
    }
}

fn joiner(clock: &Arc<FakeClock>, label: &str) -> Client<MemoryStore> {
    let rng = Rng::for_test(label);
    let id = Identity::generate(&rng).unwrap();
    let instance = id.create_instance(&rng, clock.as_ref()).unwrap();
    Client::new(
        MemoryStore::new(),
        Rng::for_test(&format!("{label}/client")),
        instance,
        Arc::clone(clock) as Arc<dyn crate::platform::Clock>,
    )
    .unwrap()
}

/// An open invite of the group with `max_uses`, its secret in the keystore.
fn invite(w: &World, max_uses: i64) -> InviteSecret {
    let secret = InviteSecret::generate(&w.rng).unwrap();
    w.node
        .keys()
        .put(&format!("invite/{}", secret.id_b64()), secret.secret())
        .unwrap();
    let (now, group, invite_id) = (w.node.now_secs(), w.group.clone(), secret.id_b64());
    w.node
        .tx(|tx| {
            invites::add_invite(
                tx,
                &NewInvite {
                    invite_id: &invite_id,
                    group_id: &group,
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
            )
        })
        .unwrap();
    secret
}

/// A `join_request` envelope carrying `raw`, from `sender`, under a fresh
/// request id.
fn envelope(w: &World, sender: &str, raw: &[u8]) -> Value {
    json!({
        "v": 0,
        "kind": "join_request",
        "sender": sender,
        "msg_id": b64(&w.rng.array::<16>().unwrap()),
        "ct": b64(raw),
    })
}

/// The joiner's request on `secret`, its bytes and its own mailbox.
fn request(joiner: &Client<MemoryStore>, secret: &InviteSecret) -> (Vec<u8>, String) {
    let request = joiner.create_join_request(secret, "Jo").unwrap();
    (request.to_json().unwrap(), request.mailbox_id.clone())
}

fn text(s: &str) -> SqlValue {
    SqlValue::Text(s.to_owned())
}

fn count(w: &World, sql: &str) -> i64 {
    match &query(&w.node, sql)[0][0] {
        SqlValue::Integer(n) => *n,
        other => panic!("{other:?}"),
    }
}

/// The events of `kind`, their data as JSON, oldest first.
fn events(w: &World, kind: &str) -> Vec<Value> {
    query(
        &w.node,
        &format!("SELECT data FROM events WHERE type = '{kind}' ORDER BY seq"),
    )
    .into_iter()
    .map(|r| match &r[0] {
        SqlValue::Text(t) => serde_json::from_str(t).unwrap(),
        other => panic!("{other:?}"),
    })
    .collect()
}

fn inbox_state(w: &World, env: &Value) -> Option<String> {
    let msg_id = env["msg_id"].as_str().unwrap();
    w.node
        .tx(|tx| crate::store::inbox::state(tx, &inbox_sender(env), msg_id))
        .unwrap()
}

/// A request that passes its checks is remembered in the ledger, waits for
/// the human as an approval with its event, is marked handled in the
/// inbox and acked. Approving it stays the human's.
#[tokio::test(flavor = "current_thread")]
async fn a_valid_request_waits_for_the_human() {
    let w = world("valid", |_| {});
    let secret = invite(&w, 1);
    let (raw, mailbox) = request(&w.joiner, &secret);
    let env = envelope(&w, &mailbox, &raw);
    let acks = w.node.acks_sent();
    w.node.route_env(&env).await.unwrap();
    assert_eq!(w.node.acks_sent(), acks + 1, "acked");
    let request_id = env["msg_id"].as_str().unwrap();
    assert_eq!(
        query(
            &w.node,
            "SELECT request_id, status, mailbox_id FROM approvals"
        ),
        [[text(request_id), text("pending"), text(&mailbox)]]
    );
    assert_eq!(
        query(&w.node, "SELECT request_id, invite_id FROM join_ledger"),
        [[text(request_id), text(&secret.id_b64())]]
    );
    assert_eq!(inbox_state(&w, &env).as_deref(), Some("done"));
    let pending = events(&w, "pending_approval");
    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0]["request_id"], request_id);
    assert_eq!(pending[0]["mailbox_id"], mailbox.as_str());
    assert_eq!(
        count(&w, "SELECT COUNT(*) FROM outbox WHERE kind = 'commit'"),
        0,
        "no Add queued"
    );
    w.node.stop().await;
}

/// With `auto_approve`, the request is approved in its transaction: its
/// Add is queued, and the outbox woken once it commits.
#[tokio::test(flavor = "current_thread")]
async fn auto_approve_queues_the_add() {
    let w = world("auto", |c| c.auto_approve = true);
    let secret = invite(&w, 1);
    let (raw, mailbox) = request(&w.joiner, &secret);
    let env = envelope(&w, &mailbox, &raw);
    let wakes = w.node.outbox_wakes();
    w.node.route_env(&env).await.unwrap();
    assert_eq!(
        query(&w.node, "SELECT status FROM approvals"),
        [[text("approving")]]
    );
    assert_eq!(w.node.outbox_wakes(), wakes + 1, "the outbox builds it");
    assert_eq!(
        count(&w, "SELECT COUNT(*) FROM outbox WHERE kind = 'commit'"),
        1
    );
    w.node.stop().await;
}

/// The same request again under another id is a replay: dropped with one
/// audit row and nothing else, no second approval or event.
#[tokio::test(flavor = "current_thread")]
async fn a_replayed_request_is_dropped_silently() {
    let w = world("replay", |_| {});
    let secret = invite(&w, 2);
    let (raw, mailbox) = request(&w.joiner, &secret);
    w.node
        .route_env(&envelope(&w, &mailbox, &raw))
        .await
        .unwrap();
    let again = envelope(&w, &mailbox, &raw);
    let acks = w.node.acks_sent();
    w.node.route_env(&again).await.unwrap();
    assert_eq!(w.node.acks_sent(), acks + 1, "acked");
    assert_eq!(count(&w, "SELECT COUNT(*) FROM approvals"), 1);
    assert_eq!(count(&w, "SELECT COUNT(*) FROM join_ledger"), 1);
    assert_eq!(events(&w, "pending_approval").len(), 1);
    assert_eq!(inbox_state(&w, &again).as_deref(), Some("dropped"));
    assert_eq!(
        query(
            &w.node,
            "SELECT decision, reason FROM audit WHERE kind = 'join_request'"
        ),
        [[text("drop"), text("join_replay")]]
    );
    w.node.stop().await;
}

/// The rows a failed request must not leave.
fn nothing_kept(w: &World) {
    assert_eq!(count(w, "SELECT COUNT(*) FROM approvals"), 0);
    assert_eq!(count(w, "SELECT COUNT(*) FROM join_ledger"), 0);
    assert_eq!(events(w, "pending_approval"), Vec::<Value>::new());
}

/// A request with a wrong invite MAC (made with another secret, naming
/// this invite) is only marked handled: no ledger or approval row. The
/// human hears of such requests at the policy's limit, once per window.
#[tokio::test(flavor = "current_thread")]
async fn a_wrong_mac_leaves_no_row_and_is_counted() {
    let w = world("mac", |c| {
        for (key, value) in &mut c.policy_limits {
            if *key == "max_failed_joins_per_invite" {
                *value = 2;
            }
        }
    });
    let secret = invite(&w, 1);
    let wrong = InviteSecret::from_parts(
        *secret.id(),
        InviteSecret::generate(&w.rng).unwrap().secret(),
    );
    let (raw, mailbox) = request(&w.joiner, &wrong);
    let first = envelope(&w, &mailbox, &raw);
    w.node.route_env(&first).await.unwrap();
    assert_eq!(inbox_state(&w, &first).as_deref(), Some("done"));
    nothing_kept(&w);
    assert!(events(&w, "invite_flooded").is_empty(), "under the limit");
    w.node
        .route_env(&envelope(&w, &mailbox, &raw))
        .await
        .unwrap();
    nothing_kept(&w);
    let flooded = events(&w, "invite_flooded");
    assert_eq!(flooded.len(), 1, "at the limit");
    assert_eq!(flooded[0]["reason"], "join_failures");
    assert_eq!(flooded[0]["invite_id"], secret.id_b64().as_str());
    assert!(
        flooded[0].get("cause").is_none(),
        "the cause is the event's id"
    );
    // More within the window: not told again.
    w.node
        .route_env(&envelope(&w, &mailbox, &raw))
        .await
        .unwrap();
    assert_eq!(events(&w, "invite_flooded").len(), 1);
    w.node.stop().await;
}

/// A request from a mailbox other than the one it names is forged unless
/// it is a copy of a request already taken, which the relay resent: both
/// counted on their own, neither leaving a row.
#[tokio::test(flavor = "current_thread")]
async fn forged_and_resent_requests_leave_no_row() {
    let w = world("forged", |c| {
        for (key, value) in &mut c.policy_limits {
            if *key == "max_failed_joins_per_invite" {
                *value = 1;
            }
        }
    });
    let secret = invite(&w, 2);
    let (raw, mailbox) = request(&w.joiner, &secret);
    let other = joiner(&w.clock, "node-join-request/forged/other");
    let elsewhere = other.instance().mailbox_id();
    let forged = envelope(&w, &elsewhere, &raw);
    w.node.route_env(&forged).await.unwrap();
    assert_eq!(inbox_state(&w, &forged).as_deref(), Some("done"));
    nothing_kept(&w);
    let flooded = events(&w, "invite_flooded");
    assert_eq!(flooded.len(), 1);
    assert_eq!(flooded[0]["reason"], "join_forged");
    // Taken from its own mailbox, then a copy from another: resent.
    w.node
        .route_env(&envelope(&w, &mailbox, &raw))
        .await
        .unwrap();
    assert_eq!(count(&w, "SELECT COUNT(*) FROM approvals"), 1);
    w.node
        .route_env(&envelope(&w, &elsewhere, &raw))
        .await
        .unwrap();
    assert_eq!(count(&w, "SELECT COUNT(*) FROM approvals"), 1);
    assert_eq!(count(&w, "SELECT COUNT(*) FROM join_ledger"), 1);
    let reasons: Vec<Value> = events(&w, "invite_flooded")
        .into_iter()
        .map(|e| e["reason"].clone())
        .collect();
    assert_eq!(reasons, [json!("join_forged"), json!("join_resent")]);
    w.node.stop().await;
}

/// A request's transaction that fails rolls everything back, the ledger
/// in memory included: the same request, delivered again, is taken as
/// new, not dropped as a replay of one that was never kept.
#[tokio::test(flavor = "current_thread")]
async fn a_rolled_back_request_leaves_no_phantom_ledger_entry() {
    let w = world("rollback", |_| {});
    let secret = invite(&w, 1);
    let (raw, mailbox) = request(&w.joiner, &secret);
    let env = envelope(&w, &mailbox, &raw);
    // Its event can't be written: the transaction fails after the ledger
    // remembered the request and its approval was added.
    let rename = |from: &str, to: &str| {
        let sql = format!("ALTER TABLE {from} RENAME TO {to}");
        w.node.tx(|tx| tx.execute(&sql, &[]).map(drop)).unwrap();
    };
    rename("events", "events_away");
    let acks = w.node.acks_sent();
    let failed = w.node.route_env(&env).await.unwrap_err();
    assert_eq!(failed.kind, crate::inbound::Kind::Transient, "{failed:?}");
    assert_eq!(w.node.acks_sent(), acks, "left unacked");
    assert_eq!(count(&w, "SELECT COUNT(*) FROM join_ledger"), 0);
    assert_eq!(inbox_state(&w, &env), None);
    assert_eq!(count(&w, "SELECT COUNT(*) FROM approvals"), 0);
    rename("events_away", "events");
    w.node.route_env(&env).await.unwrap();
    assert_eq!(
        query(&w.node, "SELECT status FROM approvals"),
        [[text("pending")]]
    );
    assert_eq!(events(&w, "pending_approval").len(), 1);
    w.node.stop().await;
}

/// A malformed join request is told to the human once per kind, invite
/// and hour, with no group, naming the invite only when it is this
/// instance's.
#[tokio::test(flavor = "current_thread")]
async fn a_malformed_join_request_is_told_once_per_window() {
    let w = world("malformed", |_| {});
    let secret = invite(&w, 1);
    let (raw, mailbox) = request(&w.joiner, &secret);
    // Padded: the relay's encoding is refused, the request still read.
    let mut env = envelope(&w, &mailbox, &raw);
    env["ct"] = json!(format!("{}==", b64(&raw)));
    let acks = w.node.acks_sent();
    w.node.route_env(&env).await.unwrap();
    assert_eq!(w.node.acks_sent(), acks + 1, "acked");
    let told = events(&w, "relay_misbehaviour");
    assert_eq!(told.len(), 1);
    assert_eq!(
        told[0],
        json!({"reason": "malformed_envelope", "problem": "ct",
               "message_kind": "join_request", "invite_id": secret.id_b64()})
    );
    assert_eq!(
        query(
            &w.node,
            "SELECT group_id FROM events WHERE type = 'relay_misbehaviour'"
        ),
        [[SqlValue::Null]]
    );
    nothing_kept(&w);
    // Again within the hour, under another id: nothing more.
    let mut again = envelope(&w, &mailbox, &raw);
    again["ct"] = env["ct"].clone();
    w.node.route_env(&again).await.unwrap();
    assert_eq!(events(&w, "relay_misbehaviour").len(), 1);
    // A request for an invite that isn't this instance's: not named.
    let stranger = InviteSecret::generate(&w.rng).unwrap();
    let (raw, _) = request(&w.joiner, &stranger);
    let mut theirs = envelope(&w, &mailbox, &raw);
    theirs["ct"] = json!(format!("{}==", b64(&raw)));
    w.node.route_env(&theirs).await.unwrap();
    let told = events(&w, "relay_misbehaviour");
    assert_eq!(told.len(), 2);
    assert!(told[1].get("invite_id").is_none());
    // The next hour: told again.
    w.clock.advance(std::time::Duration::from_hours(1));
    let mut later = envelope(&w, &mailbox, &[]);
    later["ct"] = env["ct"].clone();
    w.node.route_env(&later).await.unwrap();
    assert_eq!(events(&w, "relay_misbehaviour").len(), 3);
    w.node.stop().await;
}

/// A malformed Welcome names the pending join whose invite opens it.
#[tokio::test(flavor = "current_thread")]
async fn a_malformed_welcome_names_the_pending_join_it_opens() {
    let w = world("welcome", |_| {});
    let secret = InviteSecret::generate(&w.rng).unwrap();
    let invite_id = secret.id_b64();
    let url = Invite::from_parts("relay.example.org".into(), secret.clone(), 0).url();
    w.node
        .keys()
        .put(&format!("join/{invite_id}"), url.as_bytes())
        .unwrap();
    let now = w.node.now_secs();
    w.node
        .tx(|tx| invites::add_join(tx, &invite_id, &crate::pyjson::Json::Null, "Jo", now))
        .unwrap();
    let wrapped = secret.wrap_welcome(&w.rng, b"a welcome").unwrap();
    // No group: a Welcome's envelope must name one.
    let env = json!({
        "v": 0, "kind": "welcome_wrapped", "sender": w.joiner.instance().mailbox_id(),
        "msg_id": "m-welcome", "ct": b64(&wrapped),
    });
    w.node.route_env(&env).await.unwrap();
    let told = events(&w, "relay_misbehaviour");
    assert_eq!(
        told,
        [
            json!({"reason": "malformed_envelope", "problem": "group_id",
                "message_kind": "welcome_wrapped", "invite_id": invite_id})
        ]
    );
    w.node.stop().await;
}

/// A request's transaction that a panic unwinds through reads the ledger
/// again, as one that failed does: the inbound worker outlives the panic,
/// and the joiner's retry must not meet an entry the store never kept. A
/// request that ended well keeps the ledger.
#[test]
fn a_panic_through_a_request_reads_the_ledger_again() {
    let state = super::JoinState {
        ledger: std::sync::Mutex::new(Some(agentconnect_core::ledger::MemoryLedger::default())),
        failures: std::sync::Mutex::default(),
        max_failed: 1,
        max_pending: 1,
        per_invite: 1,
        auto_approve: false,
    };
    let held = || state.ledger.lock().unwrap().is_some();
    let unwound = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _guard = super::ReloadUnlessKept {
            joins: &state,
            kept: false,
        };
        panic!("in the request's transaction");
    }));
    assert!(unwound.is_err());
    assert!(!held(), "read again");
    *state.ledger.lock().unwrap() = Some(agentconnect_core::ledger::MemoryLedger::default());
    drop(super::ReloadUnlessKept {
        joins: &state,
        kept: true,
    });
    assert!(held(), "kept");
}

/// A ledger let go while a request's transaction runs (an invite's
/// requests forgotten meanwhile) fails the request as one that may pass:
/// it rolls back and waits unacked, and its retry reads the ledger again.
#[tokio::test(flavor = "current_thread")]
async fn a_ledger_let_go_mid_request_fails_it_as_one_that_may_pass() {
    use crate::joins::record::RecordHost as _;

    let w = world("let-go", |_| {});
    w.node.joins.reload();
    let seen = w
        .node
        .transact(None, |t| {
            Ok(super::TxJoins::new(t).ledger_seen(b"id", b"kp"))
        })
        .unwrap();
    let failure = super::join_failure(seen.unwrap_err());
    assert_eq!(failure.kind, crate::inbound::Kind::Transient, "{failure:?}");
    // The next request reads it again and passes.
    let secret = invite(&w, 1);
    let (raw, mailbox) = request(&w.joiner, &secret);
    w.node
        .route_env(&envelope(&w, &mailbox, &raw))
        .await
        .unwrap();
    assert_eq!(count(&w, "SELECT COUNT(*) FROM approvals"), 1);
    w.node.stop().await;
}
