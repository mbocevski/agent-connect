//! The delivery workers on a node over the fixture data directory: what
//! reaches the adapters, what holds it back, and what is recorded.

use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};

use agentconnect_core::clock::FakeClock;

use crate::delivery::{Adapter, Handover, Outcome, Settings, View};
use crate::emit::Event;
use crate::node::lock;
use crate::node::test_support::{node_on, open_at};
use crate::platform::{
    ManualTimer, NativeTransport, Spawn, SqlValue, Storage as _, TokioSpawn, TokioTimer,
};
use crate::pyjson::{self, Json};
use crate::store::{inbox, tasks, trust};

use super::super::Node;
use super::*;

mod ended;
mod gone;

type Native = Node<NativeTransport, ManualTimer>;

const PEER: &str = "ac:v0:peer";

#[derive(Clone, Copy, PartialEq)]
enum Mode {
    Ack,
    /// Never answers: it stops only when cancelled.
    Never,
    /// Acks, as one of the restricted tier's endpoints.
    Restricted,
    /// Acks its deliveries, and never answers an event.
    StuckInEvents,
}

/// An adapter that records the deliveries handed to it.
struct Recorder {
    name: &'static str,
    mode: Mode,
    /// Whether its agent answers the messages that trigger it.
    answers: bool,
    seen: Mutex<Vec<Json>>,
    calls: AtomicUsize,
    /// How many events it was handed.
    events: AtomicUsize,
    /// While `false`, [`Mode::Ack`] keeps the adapter's calls waiting: they
    /// have the delivery, and the node has no ack yet.
    go: tokio::sync::watch::Sender<bool>,
}

impl Recorder {
    fn new(name: &'static str, mode: Mode) -> Arc<Self> {
        Arc::new(Self {
            name,
            mode,
            answers: true,
            seen: Mutex::new(Vec::new()),
            calls: AtomicUsize::new(0),
            events: AtomicUsize::new(0),
            go: tokio::sync::watch::Sender::new(true),
        })
    }

    fn seen(&self) -> Vec<Json> {
        lock(&self.seen).clone()
    }

    fn msg_ids(&self) -> Vec<String> {
        self.seen()
            .iter()
            .map(|d| match d.get("msg_id") {
                Some(Json::String(s)) => s.clone(),
                other => panic!("a delivery without its msg_id: {other:?}"),
            })
            .collect()
    }
}

impl Adapter for Recorder {
    fn name(&self) -> &str {
        self.name
    }
    fn restricted(&self) -> bool {
        self.mode == Mode::Restricted
    }
    fn capabilities(&self) -> crate::delivery::Capabilities {
        crate::delivery::Capabilities {
            answers: self.answers,
            ..crate::delivery::Capabilities::default()
        }
    }
    fn deliver(&self, _: &View, delivery: &Json) -> Handover {
        self.calls.fetch_add(1, Ordering::SeqCst);
        let outcome = match self.mode {
            Mode::Ack | Mode::Restricted | Mode::StuckInEvents => {
                lock(&self.seen).push(delivery.clone());
                Some(Outcome::Ack)
            }
            Mode::Never => None,
        };
        Handover {
            outcome: match outcome {
                Some(o) => {
                    let mut go = self.go.subscribe();
                    Box::pin(async move {
                        let _ = go.wait_for(|go| *go).await;
                        o
                    })
                }
                None => Box::pin(std::future::pending()),
            },
            stopped: Box::pin(async {}),
        }
    }
    fn on_event(&self, _: Option<&View>, _: &Event) -> Handover {
        self.events.fetch_add(1, Ordering::SeqCst);
        Handover {
            outcome: if self.mode == Mode::StuckInEvents {
                Box::pin(std::future::pending())
            } else {
                Box::pin(async { Outcome::Ack })
            },
            stopped: Box::pin(async {}),
        }
    }
    /// Keeps nothing after its ack: nothing to give back.
    fn withdraw(
        &self,
        _: &str,
        _: &str,
        _: Option<&std::collections::BTreeSet<String>>,
    ) -> Result<crate::delivery::Withdrawal, crate::delivery::WithdrawRefused> {
        Ok(crate::delivery::Withdrawal::none())
    }

    fn idle(&self) -> crate::delivery::BoxFuture<()> {
        Box::pin(async {})
    }
}

const SETTINGS: Settings = Settings {
    timeout: Duration::from_secs(10),
    retry_base: Duration::from_secs(1),
    retry_cap: Duration::from_secs(4),
    cancel_grace: Duration::from_secs(5),
};

async fn settle() {
    for _ in 0..300 {
        tokio::task::yield_now().await;
    }
}

fn opened() -> (tempfile::TempDir, Arc<Native>, String, Arc<ManualTimer>) {
    let clock = Arc::new(FakeClock::default());
    let timer = Arc::new(ManualTimer::new(Arc::clone(&clock)));
    let (dir, node, group) = node_on(clock, Arc::clone(&timer));
    (dir, Arc::new(node), group, timer)
}

fn start(node: &Arc<Native>, adapters: &[&Arc<Recorder>], config: &[&str]) {
    let spawn: Arc<dyn Spawn> = Arc::new(TokioSpawn::new(tokio::runtime::Handle::current()));
    let list = adapters
        .iter()
        .map(|a| Arc::clone(a) as Arc<dyn Adapter>)
        .collect();
    node.start_adapters(
        list,
        SETTINGS,
        config.iter().map(|s| (*s).to_owned()).collect(),
        &spawn,
    )
    .unwrap();
}

fn write(node: &Native, sql: &str, params: &[SqlValue]) {
    node.tx(|tx| tx.execute(sql, params).map(drop)).unwrap();
}

fn query(node: &Native, sql: &str) -> Vec<Vec<SqlValue>> {
    node.tx(|tx| tx.query(sql, &[])).unwrap()
}

fn text(s: &str) -> SqlValue {
    SqlValue::Text(s.to_owned())
}

/// A pending delivery of `kind` from the peer's instance `00`, as the
/// receive path records it (`Delivery.to_json`), addressed to this
/// instance.
fn receive(node: &Native, group: &str, msg_id: &str, kind: &str, body: &str) {
    received(node, group, msg_id, kind, body, &[]);
}

/// [`receive`], replying to `reply_to`.
fn received(node: &Native, group: &str, msg_id: &str, kind: &str, body: &str, reply_to: &[&str]) {
    record(node, group, (msg_id, "pending"), kind, body, reply_to);
    crate::settle::Settle::wake_delivery(node);
}

/// The row of a delivery received, in `state`; the delivery.
fn record(
    node: &Native,
    group: &str,
    (msg_id, state): (&str, &str),
    kind: &str,
    body: &str,
    reply_to: &[&str],
) -> Json {
    let reply_to = serde_json::to_string(reply_to).unwrap();
    let text = format!(
        r#"{{"group_id": "{group}", "msg_id": "{msg_id}", "kind": "{kind}", "body": {body},
        "sender": {{"identity": "{PEER}", "instance_id": "00", "verified": false}}, "to": [],
        "addressed_to_me": true, "scope": "s", "trust_state": {{}}, "origin": "o",
        "hop": 0, "inner": {{"kind": "{kind}", "body": {body}, "reply_to": {reply_to}}}}}"#
    );
    let delivery = pyjson::loads(text.as_bytes(), 16).unwrap();
    node.tx(|tx| {
        inbox::record(
            tx,
            PEER,
            msg_id,
            Some(group),
            state,
            0,
            Some(&delivery),
            Some(0),
        )
    })
    .unwrap();
    delivery
}

/// Hold a message of the peer's for the human, as one received is; its
/// hold's id.
fn hold(node: &Native, group: &str, msg_id: &str) -> String {
    let delivery = record(node, group, (msg_id, "held"), "a2a.message", "{}", &[]);
    node.transact(None, |t| {
        crate::node::holds::hold_inbound(t, group, (PEER, msg_id), &delivery, 10)
    })
    .unwrap();
    crate::held::hold_id(group, "in", msg_id)
}

fn approve(node: &Native, hold_id: &str) {
    let digest = crate::tokens::HumanDigest::for_tests("human token");
    node.approve_message(&digest.admit("human token").unwrap(), hold_id)
        .unwrap();
}

fn state(node: &Native, msg_id: &str) -> String {
    match &query(
        node,
        &format!("SELECT state FROM inbox WHERE msg_id = '{msg_id}'"),
    )[0][0]
    {
        SqlValue::Text(s) => s.clone(),
        other => panic!("{other:?}"),
    }
}

fn member(node: &Native, group: &str, verified: bool) {
    set_member(
        node,
        group,
        &serde_json::json!([{"instance_id": "00", "mailbox_id": PEER, "confirmed": verified}]),
    );
}

fn field<'j>(delivery: &'j Json, path: &[&str]) -> Option<&'j Json> {
    path.iter().try_fold(delivery, |d, k| d.get(k))
}

/// Give the peer the instances that `member` lists (`null`: not a member).
fn set_member(node: &Native, group: &str, member: &serde_json::Value) {
    let known = |sql: &str| write(node, sql, &[text(PEER)]);
    known("DELETE FROM members WHERE identity = ?");
    known("DELETE FROM admissions WHERE identity = ?");
    let Some(instances) = member.as_array() else {
        return;
    };
    write(
        node,
        "INSERT INTO members (group_id, identity, display_name, instances) \
         VALUES (?, ?, 'Peer', ?)",
        &[text(group), text(PEER), text(&member.to_string())],
    );
    for i in instances {
        let field = |name: &str| i[name].as_str().unwrap().to_owned();
        let instance = crate::admissions::Instance {
            identity: PEER.into(),
            instance_id: field("instance_id"),
            mailbox_id: field("mailbox_id"),
        };
        let confirmed = i["confirmed"].as_bool().unwrap();
        crate::node::test_support::let_in(node, group, &instance, confirmed);
    }
}

/// A message says whether the instance that sent it is confirmed, and whether
/// another one of its identity is instead, for every case of
/// `testdata/runtime-instance-mark.json`, in the delivery and in the payload
/// made of it, whatever the stored row said.
#[tokio::test(flavor = "current_thread")]
async fn a_message_says_whether_its_instance_is_confirmed() {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../testdata/runtime-instance-mark.json"
    );
    let file: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    let cases = file["cases"].as_array().unwrap();
    assert_eq!(cases.len(), 9);
    let (_dir, node, group, _timer) = opened();
    let a = Recorder::new("a", Mode::Ack);
    start(&node, &[&a], &["a"]);
    for (n, case) in cases.iter().enumerate() {
        set_member(&node, &group, &case["member"]);
        let instance = case["sender"]["instance_id"].as_str().unwrap();
        let msg_id = format!("m-{n}");
        record(
            &node,
            &group,
            (&msg_id, "pending"),
            "a2a.message",
            "{}",
            &[],
        );
        write(
            &node,
            "UPDATE inbox SET delivery = json_set(delivery, '$.sender.instance_id', ?), \
             sender = ? WHERE msg_id = ?",
            &[
                text(instance),
                text(case["mailbox_id"].as_str().unwrap()),
                text(&msg_id),
            ],
        );
        crate::settle::Settle::wake_delivery(&*node);
        settle().await;
        assert_eq!(a.msg_ids().last(), Some(&msg_id), "{case}");
        let delivery = a.seen().pop().unwrap();
        let sender = |of: &Json| serde_json::Value::from(of.get("sender").unwrap());
        assert_eq!(sender(&delivery), case["sender"], "{case}");
        let payload = crate::payloads::message_payload(&Json::Null, &delivery);
        assert_eq!(sender(&payload), case["sender"], "{case}");
    }
}

/// Pending deliveries reach each adapter of the group in order, and are
/// done once every adapter has them; one received later follows.
#[tokio::test(flavor = "current_thread")]
async fn pending_deliveries_reach_each_adapter_in_order() {
    let (_dir, node, group, _timer) = opened();
    for n in 0..3 {
        receive(&node, &group, &format!("m-{n}"), "a2a.message", "{}");
    }
    let (a, b) = (Recorder::new("a", Mode::Ack), Recorder::new("b", Mode::Ack));
    start(&node, &[&a, &b], &["a", "b"]);
    settle().await;
    assert_eq!(a.msg_ids(), ["m-0", "m-1", "m-2"]);
    assert_eq!(a.msg_ids(), b.msg_ids(), "the same deliveries, in order");
    receive(&node, &group, "m-3", "a2a.message", "{}");
    settle().await;
    assert_eq!(a.msg_ids().last().map(String::as_str), Some("m-3"));
    for n in 0..4 {
        assert_eq!(state(&node, &format!("m-{n}")), "done");
    }
}

/// Regression: a held message approved after a newer one was delivered was
/// never handed over, as each worker went on after the last row it took. It
/// goes to every adapter, once, and what they have isn't handed over again;
/// the node's own queue, which a tool server reads, is one of them.
#[tokio::test(flavor = "current_thread")]
async fn an_approved_message_older_than_one_delivered_reaches_every_adapter_once() {
    let (_dir, node, group, _timer) = opened();
    let (a, b) = (Recorder::new("a", Mode::Ack), Recorder::new("b", Mode::Ack));
    let queue: Arc<dyn Adapter> = node.delivery_queue();
    let names = ["a", "b", crate::delivery_queue::ADAPTER_NAME];
    let spawn: Arc<dyn Spawn> = Arc::new(TokioSpawn::new(tokio::runtime::Handle::current()));
    node.start_adapters(
        vec![Arc::clone(&a) as _, Arc::clone(&b) as _, queue],
        SETTINGS,
        names.map(str::to_owned).to_vec(),
        &spawn,
    )
    .unwrap();
    let queued = || {
        query(
            &node,
            "SELECT json_extract(payload, '$.msg_id') FROM adapter_events ORDER BY rowid",
        )
    };
    let hid = hold(&node, &group, "m-0");
    receive(&node, &group, "m-1", "a2a.message", "{}");
    settle().await;
    assert_eq!(a.msg_ids(), ["m-1"], "the held one waits for the human");
    approve(&node, &hid);
    settle().await;
    assert_eq!(a.msg_ids(), ["m-1", "m-0"]);
    assert_eq!(b.msg_ids(), a.msg_ids());
    assert_eq!(queued(), [[text("m-1")], [text("m-0")]]);
    assert_eq!(state(&node, "m-0"), "done");
    receive(&node, &group, "m-2", "a2a.message", "{}");
    settle().await;
    assert_eq!(a.msg_ids(), ["m-1", "m-0", "m-2"]);
}

/// An agent that waits on the node's queue, as the tool server's wait does,
/// gets a message approved after it read a newer one: in its next wait, and
/// in one that is open already.
#[tokio::test(flavor = "current_thread")]
async fn a_wait_on_the_queue_returns_an_approved_older_message() {
    use crate::delivery_queue::{ADAPTER_NAME, Ask, Batch};
    let (_dir, node, group, _timer) = opened();
    let queue = node.delivery_queue();
    let spawn: Arc<dyn Spawn> = Arc::new(TokioSpawn::new(tokio::runtime::Handle::current()));
    node.start_adapters(
        vec![Arc::clone(&queue) as _],
        SETTINGS,
        vec![ADAPTER_NAME.to_owned()],
        &spawn,
    )
    .unwrap();
    let ids = |batch: &Batch| -> Vec<Option<Json>> {
        batch
            .items
            .iter()
            .map(|t| t.payload.get("msg_id").cloned())
            .collect()
    };
    let one = |msg_id: &str| vec![Some(Json::String(msg_id.to_owned()))];
    let now = Ask {
        limit: 10,
        ..Ask::default()
    };
    for (held, newer, open) in [("m-0", "m-1", false), ("m-2", "m-3", true)] {
        let hid = hold(&node, &group, held);
        receive(&node, &group, newer, "a2a.message", "{}");
        settle().await;
        let read = queue.take(&now, std::future::pending()).await.unwrap();
        assert_eq!(ids(&read), one(newer));
        let got = if open {
            let (queue, ask) = (
                Arc::clone(&queue),
                Ask {
                    wait_secs: 300.0,
                    ..now.clone()
                },
            );
            let waiting =
                tokio::spawn(async move { queue.take(&ask, std::future::pending()).await });
            settle().await;
            assert!(!waiting.is_finished(), "nothing to return yet");
            approve(&node, &hid);
            settle().await;
            assert!(waiting.is_finished(), "the approval ends the wait");
            waiting.await.unwrap().unwrap()
        } else {
            approve(&node, &hid);
            settle().await;
            queue.take(&now, std::future::pending()).await.unwrap()
        };
        assert_eq!(ids(&got), one(held));
    }
}

/// Approved while an adapter has a newer message in its hands: that call's
/// ack must not take the worker past the approved one, which comes next.
#[tokio::test(flavor = "current_thread")]
async fn a_message_approved_mid_delivery_comes_next() {
    let (_dir, node, group, _timer) = opened();
    let a = Recorder::new("a", Mode::Ack);
    a.go.send_replace(false);
    start(&node, &[&a], &["a"]);
    let hid = hold(&node, &group, "m-0");
    for msg_id in ["m-1", "m-2"] {
        receive(&node, &group, msg_id, "a2a.message", "{}");
    }
    settle().await;
    assert_eq!(a.msg_ids(), ["m-1"], "in its hands");
    approve(&node, &hid);
    settle().await;
    assert_eq!(a.msg_ids(), ["m-1"]);
    a.go.send_replace(true);
    settle().await;
    assert_eq!(a.msg_ids(), ["m-1", "m-0", "m-2"]);
}

/// A delivery is framed with the sender's trust now, not when it arrived:
/// a member the human verified since is `verified`, with its display name
/// and the group's trust state; and, its only adapter answering, the
/// message triggers it.
#[tokio::test(flavor = "current_thread")]
async fn a_delivery_is_framed_with_the_senders_trust_now() {
    let (_dir, node, group, _timer) = opened();
    member(&node, &group, true);
    receive(&node, &group, "m-0", "a2a.message", "{}");
    let a = Recorder::new("a", Mode::Ack);
    start(&node, &[&a], &["a"]);
    settle().await;
    let seen = a.seen();
    let d = &seen[0];
    assert_eq!(field(d, &["sender", "verified"]), Some(&Json::Bool(true)));
    assert_eq!(
        field(d, &["sender", "display_name"]),
        Some(&Json::String("Peer".into()))
    );
    assert_eq!(
        field(d, &["sender", "trust"]),
        Some(&Json::String("verified".into()))
    );
    assert!(matches!(
        field(d, &["trust_state", "verified_members"]),
        Some(Json::Number(_))
    ));
    assert_eq!(field(d, &["addressed_to_me"]), Some(&Json::Bool(true)));
    assert_eq!(field(d, &["tier"]), Some(&Json::Null), "not a tier group");
}

/// A restricted tier's group goes to its endpoint only, and says so on
/// every delivery.
#[tokio::test(flavor = "current_thread")]
async fn a_tier_groups_delivery_says_it_is_restricted() {
    let (_dir, node, group, _timer) = opened();
    write(
        &node,
        "UPDATE groups SET tier = 1 WHERE group_id = ?",
        &[text(&group)],
    );
    receive(&node, &group, "m-0", "a2a.message", "{}");
    let (a, tier) = (
        Recorder::new("a", Mode::Ack),
        Recorder::new("tier", Mode::Restricted),
    );
    start(&node, &[&a, &tier], &["a"]);
    settle().await;
    assert_eq!(a.calls.load(Ordering::SeqCst), 0, "never a plain adapter");
    let seen = tier.seen();
    assert_eq!(
        field(&seen[0], &["tier"]),
        Some(&Json::String("restricted".into()))
    );
}

/// SPEC §10.4 on the node: a group hidden from the agent holds its
/// deliveries, and they go out once it is shown.
#[tokio::test(flavor = "current_thread")]
async fn a_hidden_groups_deliveries_wait() {
    let (_dir, node, group, _timer) = opened();
    write(
        &node,
        "UPDATE groups SET hidden = 1 WHERE group_id = ?",
        &[text(&group)],
    );
    receive(&node, &group, "m-0", "a2a.message", "{}");
    let a = Recorder::new("a", Mode::Ack);
    start(&node, &[&a], &["a"]);
    settle().await;
    assert_eq!(a.calls.load(Ordering::SeqCst), 0, "held");
    assert_eq!(state(&node, "m-0"), "pending");
    write(
        &node,
        "UPDATE groups SET hidden = 0 WHERE group_id = ?",
        &[text(&group)],
    );
    crate::settle::Settle::wake_delivery(&*node);
    settle().await;
    assert_eq!(a.msg_ids(), ["m-0"]);
}

/// An active group whose policy the core can't read holds its deliveries:
/// the gate fails closed.
#[tokio::test(flavor = "current_thread")]
async fn a_group_the_core_cant_read_holds_its_deliveries() {
    let (_dir, node, _group, _timer) = opened();
    let unknown = "AAAAAAAAAAAAAAAAAAAAAA";
    write(
        &node,
        "INSERT INTO groups (group_id, name, purpose, policy, adapter, status, created_at, \
         last_own_commit_at) VALUES (?, 'g', '', '{}', 'none', 'active', 0, 0)",
        &[text(unknown)],
    );
    receive(&node, unknown, "m-0", "a2a.message", "{}");
    let a = Recorder::new("a", Mode::Ack);
    start(&node, &[&a], &["a"]);
    settle().await;
    assert_eq!(a.calls.load(Ordering::SeqCst), 0, "held");
    assert_eq!(state(&node, "m-0"), "pending");
}

/// A delivery from an instance whose connection is ending is dropped
/// before any adapter gets it, and audited as such, nothing of its body
/// kept.
#[tokio::test(flavor = "current_thread")]
async fn an_ending_connections_delivery_is_dropped_and_audited() {
    let (_dir, node, group, _timer) = opened();
    node.tx(|tx| {
        trust::add_auto(
            tx,
            &trust::AutoConnection {
                group_id: group.clone(),
                identity: PEER.into(),
                rule: "rule-a".into(),
                anchor: "a".into(),
                via: "knock".into(),
                request_id: "r-1".into(),
                rule_hash: "h".into(),
                ..trust::AutoConnection::default()
            },
        )?;
        trust::set_ending(tx, &group, PEER, "revoked", None).map(drop)
    })
    .unwrap();
    receive(&node, &group, "m-0", "a2a.message", "{}");
    let a = Recorder::new("a", Mode::Ack);
    start(&node, &[&a], &["a"]);
    settle().await;
    assert_eq!(a.calls.load(Ordering::SeqCst), 0);
    assert_eq!(state(&node, "m-0"), "dropped");
    let audit = query(
        &node,
        "SELECT direction, sender, msg_id, kind, decision, reason FROM audit \
         WHERE msg_id = 'm-0'",
    );
    assert_eq!(
        audit,
        [[
            "in",
            PEER,
            "m-0",
            "a2a.message",
            "drop",
            "connection_ending"
        ]
        .map(text)]
    );
}

/// A peer's Agent Card is kept once delivered, and the name in it becomes
/// the member's display name.
#[tokio::test(flavor = "current_thread")]
async fn an_agent_card_is_kept_with_its_name() {
    let (_dir, node, group, _timer) = opened();
    member(&node, &group, false);
    receive(
        &node,
        &group,
        "m-0",
        "a2a.agent_card",
        r#"{"name": "Scout"}"#,
    );
    let a = Recorder::new("a", Mode::Ack);
    start(&node, &[&a], &["a"]);
    settle().await;
    assert_eq!(a.msg_ids(), ["m-0"]);
    assert_eq!(
        query(
            &node,
            &format!("SELECT display_name FROM members WHERE identity = '{PEER}'"),
        ),
        [[text("Scout")]]
    );
    assert_eq!(
        query(
            &node,
            &format!("SELECT COUNT(*) FROM agent_cards WHERE identity = '{PEER}'"),
        ),
        [[SqlValue::Integer(1)]]
    );
}

#[tokio::test(flavor = "current_thread")]
async fn an_agent_card_keeps_its_bytes_and_cleans_the_members_name() {
    let (_dir, node, group, _timer) = opened();
    member(&node, &group, false);
    let raw = r#"{"name": "\u202e  Scout\u001b[2J\u2028bot  "}"#;
    receive(&node, &group, "m-0", "a2a.agent_card", raw);
    let a = Recorder::new("a", Mode::Ack);
    start(&node, &[&a], &["a"]);
    settle().await;
    assert_eq!(
        query(
            &node,
            &format!("SELECT display_name FROM members WHERE identity = '{PEER}'"),
        ),
        [[text("Scout [2J bot")]]
    );
    let card = query(
        &node,
        &format!("SELECT json_extract(card, '$.name') FROM agent_cards WHERE identity = '{PEER}'"),
    );
    assert_eq!(card, [[text("\u{202e}  Scout\x1b[2J\u{2028}bot  ")]]);

    receive(
        &node,
        &group,
        "m-1",
        "a2a.agent_card",
        r#"{"name": "ac:v0:other"}"#,
    );
    crate::settle::Settle::wake_delivery(&*node);
    settle().await;
    assert_eq!(
        query(
            &node,
            &format!("SELECT display_name FROM members WHERE identity = '{PEER}'"),
        ),
        [[SqlValue::Null]]
    );
}

#[tokio::test(flavor = "current_thread")]
async fn a_member_that_leaves_loses_its_stored_card() {
    let (_dir, node, group, _timer) = opened();
    member(&node, &group, false);
    receive(
        &node,
        &group,
        "m-0",
        "a2a.agent_card",
        r#"{"name": "Scout"}"#,
    );
    let a = Recorder::new("a", Mode::Ack);
    start(&node, &[&a], &["a"]);
    settle().await;
    node.tx(|tx| {
        crate::store::membership::set_members(tx, &group, &[])?;
        Ok(())
    })
    .unwrap();
    assert_eq!(
        query(
            &node,
            &format!("SELECT COUNT(*) FROM agent_cards WHERE identity = '{PEER}'"),
        ),
        [[SqlValue::Integer(0)]]
    );
}

#[tokio::test(flavor = "current_thread")]
async fn a_card_delivered_after_its_member_left_is_not_stored() {
    let (_dir, node, group, _timer) = opened();
    member(&node, &group, false);
    receive(
        &node,
        &group,
        "m-0",
        "a2a.agent_card",
        r#"{"name": "Scout"}"#,
    );
    node.tx(|tx| {
        crate::store::membership::set_members(tx, &group, &[])?;
        Ok(())
    })
    .unwrap();
    let a = Recorder::new("a", Mode::Ack);
    start(&node, &[&a], &["a"]);
    settle().await;
    assert_eq!(
        query(
            &node,
            &format!("SELECT COUNT(*) FROM agent_cards WHERE identity = '{PEER}'"),
        ),
        [[SqlValue::Integer(0)]]
    );
}

/// A group none of whose listed adapters runs holds its deliveries and
/// tells the human once (`adapter_unavailable`, flagged in the store);
/// listing one that runs sends them and tells the human it is available.
#[tokio::test(flavor = "current_thread")]
async fn a_group_without_a_running_adapter_is_flagged_and_told() {
    let (_dir, node, group, _timer) = opened();
    receive(&node, &group, "m-0", "a2a.message", "{}");
    let a = Recorder::new("a", Mode::Ack);
    start(&node, &[&a], &["gone"]);
    settle().await;
    assert_eq!(a.calls.load(Ordering::SeqCst), 0);
    let kinds = |node: &Native| {
        query(
            node,
            "SELECT type FROM events WHERE type LIKE 'adapter_%' ORDER BY rowid",
        )
    };
    assert_eq!(kinds(&node), [[text("adapter_unavailable")]]);
    assert!(
        matches!(&query(&node, "SELECT value FROM kv WHERE key = 'delivery/unavailable'")[..],
            [row] if matches!(&row[0], SqlValue::Text(t) if t.contains(&group))),
        "flagged"
    );
    write(
        &node,
        "UPDATE groups SET adapters = '[\"a\"]' WHERE group_id = ?",
        &[text(&group)],
    );
    crate::settle::Settle::wake_delivery(&*node);
    settle().await;
    assert_eq!(a.msg_ids(), ["m-0"]);
    assert_eq!(
        kinds(&node),
        [[text("adapter_unavailable")], [text("adapter_available")]]
    );
}

/// The human hears of a group none of whose listed adapters runs when the
/// node starts, not with the group's first message; once, however often it
/// starts, and once more when one runs again. A group that has ended, or
/// that has its adapters, is told nothing.
#[tokio::test(flavor = "current_thread")]
async fn a_missing_adapter_is_told_at_the_start() {
    let (dir, node, group, _timer) = opened();
    let gone: &[&str] = &["adapter_unavailable"];
    let back: &[&str] = &["adapter_unavailable", "adapter_available"];
    let mut node = Some(node);
    for (config, status, told) in [
        ("a", "active", &[][..]),
        ("gone", "left", &[]),
        ("gone", "active", gone),
        ("gone", "active", gone),
        ("a", "active", back),
        ("a", "active", back),
    ] {
        let running = node.take().unwrap_or_else(|| {
            let clock = Arc::new(FakeClock::default());
            let timer = Arc::new(ManualTimer::new(Arc::clone(&clock)));
            Arc::new(open_at(dir.path(), clock, timer).unwrap())
        });
        write(&running, "UPDATE groups SET status = ?", &[text(status)]);
        let a = Recorder::new("a", Mode::Ack);
        start(&running, &[&a], &[config]);
        settle().await;
        let sql = "SELECT type FROM events WHERE type LIKE 'adapter_%' AND group_id = ? \
                   ORDER BY rowid";
        let events = running.tx(|tx| tx.query(sql, &[text(&group)])).unwrap();
        let told: Vec<_> = told.iter().map(|kind| vec![text(kind)]).collect();
        assert_eq!(events, told, "{config}, {status}");
        assert_eq!(a.events.load(Ordering::SeqCst), 0, "the human's only");
        running.stop_within(Some(Duration::ZERO)).await;
    }
}

/// Groups that can't be checked at the start don't keep the adapters from
/// starting: messages are handed over once the store reads again.
#[tokio::test(flavor = "current_thread")]
async fn a_group_that_cant_be_checked_stops_no_adapter() {
    let records = crate::node::test_support::log_records();
    for (broken, mended) in [
        (
            "INSERT INTO kv (key, value) VALUES ('delivery/unavailable', 'cut')",
            "DELETE FROM kv WHERE key = 'delivery/unavailable'",
        ),
        (
            "UPDATE groups SET origin = 'cut'",
            "UPDATE groups SET origin = NULL",
        ),
    ] {
        let (_dir, node, group, _timer) = opened();
        write(&node, broken, &[]);
        let a = Recorder::new("a", Mode::Ack);
        start(&node, &[&a], &["a"]);
        let mut logged = std::mem::take(&mut *records.lock().unwrap());
        logged.retain(|r| r.event == "held_groups_unchecked");
        assert_eq!(logged.len(), 1, "{broken}: {logged:?}");
        write(&node, mended, &[]);
        receive(&node, &group, "m-0", "a2a.message", "{}");
        settle().await;
        assert_eq!(a.msg_ids(), ["m-0"], "{broken}");
    }
}

/// A message whose relay ack was kept back for its delivery is acked at
/// the relay once it is done, and once only; one that was acked when it
/// came is not acked again.
#[tokio::test(flavor = "current_thread")]
async fn a_message_kept_unacked_is_acked_once_it_is_delivered() {
    let (_dir, node, group, _timer) = opened();
    receive(&node, &group, "m-0", "a2a.message", "{}");
    node.tx(|tx| inbox::mark_unacked(tx, PEER, "m-0")).unwrap();
    let before = node.acks_sent();
    let a = Recorder::new("a", Mode::Ack);
    start(&node, &[&a], &["a"]);
    settle().await;
    assert_eq!(a.msg_ids(), ["m-0"]);
    assert_eq!(state(&node, "m-0"), "done");
    assert_eq!(node.acks_sent(), before + 1, "acked at the relay");
    assert_eq!(
        query(&node, "SELECT unacked FROM inbox WHERE msg_id = 'm-0'"),
        [[SqlValue::Integer(0)]]
    );
    receive(&node, &group, "m-1", "a2a.message", "{}");
    settle().await;
    assert_eq!(state(&node, "m-1"), "done");
    assert_eq!(node.acks_sent(), before + 1, "nothing more to ack");
}

/// The node's stop closes the delivery workers: a hand-over under way gets
/// the grace, then is cancelled, and the stop returns; the delivery stays
/// pending for the next start.
#[tokio::test(flavor = "current_thread")]
async fn the_nodes_stop_closes_the_delivery_workers() {
    let (_dir, node, group, timer) = opened();
    receive(&node, &group, "m-0", "a2a.message", "{}");
    let stuck = Recorder::new("stuck", Mode::Never);
    start(&node, &[&stuck], &["stuck"]);
    settle().await;
    assert_eq!(stuck.calls.load(Ordering::SeqCst), 1);
    let stopping = tokio::spawn({
        let node = Arc::clone(&node);
        async move { node.close_adapters(None).await }
    });
    settle().await;
    timer.advance(SETTINGS.timeout);
    settle().await;
    timer.advance(SETTINGS.cancel_grace);
    settle().await;
    assert!(stopping.await.unwrap(), "every handler stopped");
    assert_eq!(state(&node, "m-0"), "pending");
}

/// A spawn whose first two tasks, the events and deliveries runners'
/// supervisors as `start_adapters` starts them, hold the node's databases,
/// and don't run, until the test lets them go: as a runner's task inside a
/// transaction holds the databases when the stop comes. The rest run.
struct Holding {
    inner: TokioSpawn,
    databases: std::sync::Weak<crate::node::Databases>,
    release: tokio::sync::watch::Receiver<bool>,
    spawned: AtomicUsize,
}

impl Spawn for Holding {
    fn spawn(&self, task: crate::platform::Task) {
        if self.spawned.fetch_add(1, Ordering::SeqCst) >= 2 {
            self.inner.spawn(task);
            return;
        }
        let held = self.databases.upgrade();
        let mut release = self.release.clone();
        self.inner.spawn(Box::pin(async move {
            let _ = release.wait_for(|r| *r).await;
            drop(held);
            task.await;
        }));
    }
}

/// The node's stop waits for every task the adapters' runners spawned, so
/// the data directory's lock is free once it returns: a runner's task
/// still holding the databases holds the stop, not the lock past it.
#[tokio::test(flavor = "current_thread")]
async fn the_nodes_stop_waits_for_the_runners_before_releasing_the_data_directory() {
    let (dir, node, _group, _timer) = opened();
    let (release, released) = tokio::sync::watch::channel(false);
    let databases = Arc::downgrade(&node.databases().unwrap());
    let holding: Arc<dyn Spawn> = Arc::new(Holding {
        inner: TokioSpawn::new(tokio::runtime::Handle::current()),
        databases,
        release: released,
        spawned: AtomicUsize::new(0),
    });
    let quiet = Recorder::new("quiet", Mode::Ack);
    node.start_adapters(
        vec![Arc::clone(&quiet) as Arc<dyn Adapter>],
        SETTINGS,
        vec!["quiet".to_owned()],
        &holding,
    )
    .unwrap();
    settle().await;
    let stopping = tokio::spawn({
        let node = Arc::clone(&node);
        async move { node.stop().await }
    });
    settle().await;
    assert!(
        !stopping.is_finished(),
        "the stop waits for the runners' tasks"
    );
    release.send_replace(true);
    stopping.await.unwrap();
    let lock =
        crate::data_dir::DataDirLock::acquire(dir.path(), crate::data_dir::Holder::Daemon, true);
    assert!(
        lock.is_ok(),
        "the data directory is free once the stop returns"
    );
}

/// A runner stuck in a hand-over that never answers doesn't hold the
/// node's stop for good: the hand-over gets the grace and is cancelled, and
/// the stop returns.
#[tokio::test(flavor = "current_thread")]
async fn the_nodes_stop_ends_with_a_runner_stuck_mid_hand_over() {
    let (_dir, node, group, timer) = opened();
    receive(&node, &group, "m-0", "a2a.message", "{}");
    let stuck = Recorder::new("stuck", Mode::Never);
    start(&node, &[&stuck], &["stuck"]);
    settle().await;
    assert_eq!(stuck.calls.load(Ordering::SeqCst), 1);
    let stopping = tokio::spawn({
        let node = Arc::clone(&node);
        async move { node.stop().await }
    });
    settle().await;
    assert!(!stopping.is_finished(), "the hand-over gets its grace");
    timer.advance(SETTINGS.timeout);
    settle().await;
    timer.advance(SETTINGS.cancel_grace);
    settle().await;
    assert!(
        stopping.is_finished(),
        "cancelled, the runner ends and the stop returns"
    );
    stopping.await.unwrap();
}

/// On a manual timer, a stop with a hand-over that never answers waits for
/// the test to move the clock past the graces; driven by the timer, as a
/// test's teardown stops a node, it ends without anyone moving it.
#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn a_driven_stop_ends_with_a_handler_that_never_answers() {
    let (_dir, node, group, timer) = opened();
    receive(&node, &group, "m-0", "a2a.message", "{}");
    let stuck = Recorder::new("stuck", Mode::Never);
    start(&node, &[&stuck], &["stuck"]);
    settle().await;
    assert_eq!(stuck.calls.load(Ordering::SeqCst), 1);
    let undriven = tokio::time::timeout(Duration::from_secs(3600), node.stop()).await;
    assert!(
        undriven.is_err(),
        "undriven, the stop waits on the test clock"
    );
    timer.drive(node.stop(), Duration::from_millis(10)).await;
}

/// A waiting adapter's check on the node: a pending delivery is due; once
/// the node stops, the check answers with an error (one that may pass),
/// never "not due", which the adapter would take as dropped.
#[tokio::test(flavor = "current_thread")]
async fn a_pending_delivery_is_due_until_the_node_stops() {
    let (_dir, node, group, _timer) = opened();
    receive(&node, &group, "m-0", "a2a.message", "{}");
    assert!(node.deliverable(&group, PEER, "00", "m-0").unwrap());
    assert!(!node.deliverable(&group, PEER, "00", "never").unwrap());
    assert!(
        !node
            .deliverable(&group, "ac:v0:other", "00", "m-0")
            .unwrap()
    );
    node.stop().await;
    let stopped = node.deliverable(&group, PEER, "00", "m-0").unwrap_err();
    assert!(stopped.to_string().contains("stopping"), "{stopped}");
}

/// A check while the node is stopping, its databases still open, answers
/// with the error too, never "not due": the adapter would take that as
/// dropped and acknowledge a message still due.
#[tokio::test(flavor = "current_thread")]
async fn a_check_during_the_stop_answers_with_an_error_never_not_due() {
    let (_dir, node, group, _timer) = opened();
    receive(&node, &group, "m-0", "a2a.message", "{}");
    // Other work the stop waits for keeps it under way.
    let other = node.track().unwrap();
    let stopping = tokio::spawn({
        let node = Arc::clone(&node);
        async move { node.stop().await }
    });
    settle().await;
    assert!(!stopping.is_finished(), "the stop is under way");
    assert!(node.databases().is_some(), "with the databases still open");
    let during = node.deliverable(&group, PEER, "00", "m-0").unwrap_err();
    assert!(during.to_string().contains("stopping"), "{during}");
    drop(other);
    stopping.await.unwrap();
}

/// The check waits for a store another thread holds at most its limit,
/// then is refused as busy instead of blocking the host's loop.
#[tokio::test(flavor = "current_thread")]
async fn the_check_gives_up_on_a_store_held_past_its_limit() {
    let (_dir, node, group, _timer) = opened();
    receive(&node, &group, "m-0", "a2a.message", "{}");
    let (held, holding) = std::sync::mpsc::channel();
    let (release, released) = std::sync::mpsc::channel::<()>();
    let holder = std::thread::spawn({
        let databases = node.databases().unwrap();
        move || {
            databases
                .store()
                .transaction(|_| {
                    held.send(()).unwrap();
                    released.recv().unwrap();
                    Ok(())
                })
                .unwrap();
        }
    });
    holding.recv().unwrap();
    let short = Duration::from_millis(20);
    let busy = node
        .deliverable_within(short, &group, PEER, "00", "m-0")
        .unwrap_err();
    assert!(busy.to_string().contains("busy"), "{busy}");
    release.send(()).unwrap();
    holder.join().unwrap();
    assert!(
        node.deliverable_within(short, &group, PEER, "00", "m-0")
            .unwrap()
    );
}

/// The core's `require_verified` as Python's `_gated` reads it: its
/// truthiness, and `None` (the gate holds) where Python's read raises.
#[test]
fn the_cores_require_verified_is_read_as_the_pythons() {
    for (text, want) in [
        (r#"{"require_verified": true}"#, Some(true)),
        (r#"{"require_verified": false}"#, Some(false)),
        (r#"{"require_verified": 0}"#, Some(false)),
        (r#"{"require_verified": "yes"}"#, Some(true)),
        (r#"{"require_verified": []}"#, Some(false)),
        ("{}", None),
        ("not json", None),
    ] {
        assert_eq!(super::required_of(text.as_bytes()), want, "{text}");
    }
}

/// The node reads the group's policy from its core; a group the core
/// doesn't hold, or a node that stopped, reads as `None`.
#[tokio::test(flavor = "current_thread")]
async fn the_cores_policy_is_read_for_the_gate() {
    let (_dir, node, group, _timer) = opened();
    let host = Host::new(
        Arc::downgrade(&node),
        Adapters::with_config(&[]),
        ClockRef(Arc::clone(&node.clock)),
        node.me(),
        Arc::default(),
    );
    assert!(host.core_required(&group).is_some(), "the fixture group's");
    assert_eq!(host.core_required("AAAAAAAAAAAAAAAAAAAAAA"), None);
    assert_eq!(host.core_required("not base64!"), None);
    let gone = Host::<NativeTransport, ManualTimer>::new(
        Weak::new(),
        Adapters::with_config(&[]),
        ClockRef(Arc::clone(&node.clock)),
        node.me(),
        Arc::default(),
    );
    assert_eq!(gone.core_required(&group), None, "stopped");
}

fn addressed(adapter: &Recorder) -> Vec<bool> {
    adapter
        .seen()
        .iter()
        .map(|d| field(d, &["addressed_to_me"]) == Some(&Json::Bool(true)))
        .collect()
}

fn sent_via(node: &Native, group: &str, msg_id: &str, adapter: &str) {
    write(
        node,
        "INSERT INTO sent_via (group_id, msg_id, adapter, at) VALUES (?, ?, ?, 0)",
        &[text(group), text(msg_id), text(adapter)],
    );
}

/// A message that triggers goes to one of the group's adapters: the one
/// that sent the message it replies to, else the first that answers; the
/// others get it as context. A reference to another group's message, or to
/// one sent through an adapter the group doesn't go to, steers nothing.
#[tokio::test(flavor = "current_thread")]
async fn a_reply_triggers_the_adapter_that_sent_what_it_answers() {
    let (_dir, node, group, _timer) = opened();
    let other = "AAAAAAAAAAAAAAAAAAAAAA";
    sent_via(&node, &group, "out-b", "b");
    sent_via(&node, other, "out-elsewhere", "b");
    sent_via(&node, &group, "out-unlisted", "c");
    received(&node, &group, "m-0", "a2a.message", "{}", &["out-b"]);
    received(&node, &group, "m-1", "a2a.message", "{}", &[]);
    received(
        &node,
        &group,
        "m-2",
        "a2a.message",
        "{}",
        &["out-elsewhere"],
    );
    received(&node, &group, "m-3", "a2a.message", "{}", &["out-unlisted"]);
    let (a, b, c) = (
        Recorder::new("a", Mode::Ack),
        Recorder::new("b", Mode::Ack),
        Recorder::new("c", Mode::Ack),
    );
    start(&node, &[&a, &b, &c], &["a", "b"]);
    settle().await;
    assert_eq!(a.msg_ids(), ["m-0", "m-1", "m-2", "m-3"]);
    assert_eq!(addressed(&a), [false, true, true, true]);
    assert_eq!(addressed(&b), [true, false, false, false]);
    assert_eq!(c.calls.load(Ordering::SeqCst), 0, "not the group's");
}

/// A task update triggers the adapter whose request granted the task, not
/// the one that sent another message it names first, which asked somebody
/// else (SPEC 9.3).
#[tokio::test(flavor = "current_thread")]
async fn a_task_update_triggers_the_adapter_whose_request_granted_it() {
    let (_dir, node, group, _timer) = opened();
    sent_via(&node, &group, "out-a", "a");
    sent_via(&node, &group, "out-b", "b");
    node.tx(|tx| {
        tasks::record_request(tx, &group, "out-a", None, &["ac:v0:other"], None, 0)?;
        tasks::record_request(tx, &group, "out-b", None, &[PEER], None, 0)?;
        tasks::grant_task(tx, &group, &["out-a", "out-b"], PEER, "00", "t-1", 0)
    })
    .unwrap();
    received(
        &node,
        &group,
        "u-1",
        "a2a.task_status",
        r#"{"taskId": "t-1", "status": {"state": "completed"}}"#,
        &["out-a", "out-b"],
    );
    let (a, b) = (Recorder::new("a", Mode::Ack), Recorder::new("b", Mode::Ack));
    start(&node, &[&a, &b], &["a", "b"]);
    settle().await;
    assert_eq!(addressed(&a), [false]);
    assert_eq!(addressed(&b), [true], "the adapter that asked");
}

/// An adapter's send records that adapter in the send's own transaction,
/// so a reply to its message triggers it, not the first that answers.
#[tokio::test(flavor = "current_thread")]
async fn a_reply_to_an_adapters_send_triggers_that_adapter() {
    let (_dir, node, group, _timer) = opened();
    let receipt = node
        .adapter_send(
            "b",
            false,
            &group,
            crate::json_object! {"text": "from b"},
            None,
            "a2a.message",
            None,
            None,
            None,
        )
        .unwrap();
    assert!(!receipt.held);
    assert_eq!(receipt.hold_id, None);
    let via = query(
        &node,
        &format!(
            "SELECT adapter FROM sent_via WHERE group_id = '{group}' AND msg_id = '{}'",
            receipt.msg_id
        ),
    );
    assert_eq!(via, [[text("b")]]);
    received(
        &node,
        &group,
        "m-0",
        "a2a.message",
        "{}",
        &[&receipt.msg_id],
    );
    let (a, b) = (Recorder::new("a", Mode::Ack), Recorder::new("b", Mode::Ack));
    start(&node, &[&a, &b], &["a", "b"]);
    settle().await;
    assert_eq!(addressed(&a), [false]);
    assert_eq!(addressed(&b), [true], "the adapter that sent it");
}

/// An adapter's send goes through the agent's policy: a group that holds
/// the agent's sends for the human holds it too, and the receipt names the
/// hold, which the adapter can withdraw (cancelled, once).
#[tokio::test(flavor = "current_thread")]
async fn an_adapters_send_is_held_as_the_agents_and_can_be_withdrawn() {
    let (_dir, node, group, _timer) = opened();
    node.databases()
        .unwrap()
        .store()
        .transaction(|tx| {
            crate::store::policy::set_safety_overrides(
                tx,
                &group,
                serde_json::json!({"require_approval": "outbound"})
                    .as_object()
                    .unwrap(),
            )
        })
        .unwrap();
    let receipt = node
        .adapter_send(
            "a",
            false,
            &group,
            crate::json_object! {"text": "needs the human"},
            None,
            "a2a.message",
            None,
            None,
            None,
        )
        .unwrap();
    assert!(receipt.held, "held as the agent's own send is");
    let hold_id = receipt.hold_id.unwrap();
    let status = |node: &Native| {
        query(
            node,
            &format!("SELECT status FROM held WHERE hold_id = '{hold_id}'"),
        )
    };
    assert_eq!(status(&node), [[text("pending")]]);
    node.withdraw_send(&hold_id).unwrap();
    assert_eq!(status(&node), [[text("cancelled")]]);
    // Again, or a hold that isn't a pending send: nothing.
    node.withdraw_send(&hold_id).unwrap();
    node.withdraw_send("no-such-hold").unwrap();
    assert_eq!(status(&node), [[text("cancelled")]]);
}

/// A restricted tier's endpoint sends to its tier's groups only: another
/// group, as one the agent alone sees, is no such group, and nothing is
/// queued or recorded.
#[tokio::test(flavor = "current_thread")]
async fn a_restricted_adapter_sends_to_its_tiers_groups_only() {
    let (_dir, node, group, _timer) = opened();
    let refused = node
        .adapter_send(
            "r1",
            true,
            &group,
            crate::json_object! {"text": "out of my tier"},
            None,
            "a2a.message",
            None,
            None,
            None,
        )
        .unwrap_err();
    assert_eq!((refused.status, refused.code.as_str()), (404, "not_found"));
    assert_eq!(
        query(&node, "SELECT 1 FROM sent_via"),
        Vec::<Vec<SqlValue>>::new()
    );
    write(
        &node,
        "UPDATE groups SET tier = 1 WHERE group_id = ?",
        &[text(&group)],
    );
    node.adapter_send(
        "r1",
        true,
        &group,
        crate::json_object! {"text": "in my tier"},
        None,
        "a2a.message",
        None,
        None,
        None,
    )
    .unwrap();
    let hidden = node
        .adapter_send(
            "a",
            false,
            &group,
            crate::json_object! {"text": "the agent's"},
            None,
            "a2a.message",
            None,
            None,
            None,
        )
        .unwrap_err();
    assert_eq!(
        hidden.code, "not_found",
        "a tier's group, hidden from the agent"
    );
}

/// The stop gives a handler still running its grace, and records the message
/// it then acks as handled. What it sends meanwhile, its answer, is queued,
/// or taken back, as ever: refused, the answer would be lost, since the
/// message doesn't come again.
#[tokio::test(flavor = "current_thread")]
async fn a_handler_the_stop_waits_for_can_still_send_its_answer() {
    let (dir, node, group, _timer) = opened();
    let agent = Recorder::new("a", Mode::Ack);
    agent.go.send_replace(false);
    start(&node, &[&agent], &["a"]);
    receive(&node, &group, "m-0", "a2a.message", "{}");
    settle().await;
    assert_eq!(agent.msg_ids(), ["m-0"], "the handler has it");
    let stopping = tokio::spawn({
        let node = Arc::clone(&node);
        async move { node.stop().await }
    });
    settle().await;
    assert!(!stopping.is_finished(), "the stop waits for the handler");
    let answer = node
        .adapter_send(
            "a",
            false,
            &group,
            crate::json_object! {"text": "the answer"},
            None,
            "a2a.message",
            Some(vec!["m-0".to_owned()]),
            None,
            None,
        )
        .unwrap();
    node.withdraw_send("no-such-hold").unwrap();
    agent.go.send_replace(true);
    stopping.await.unwrap();
    drop(node);
    let again = open_at(
        dir.path(),
        Arc::new(FakeClock::default()),
        Arc::new(TokioTimer),
    )
    .unwrap();
    let queued = again
        .tx(|tx| {
            tx.query(
                "SELECT 1 FROM outbox WHERE instr(payload, ?) > 0",
                &[text(&answer.msg_id)],
            )
        })
        .unwrap();
    assert_eq!(queued.len(), 1, "it goes out after the next start");
    let handled = again
        .tx(|tx| tx.query("SELECT state FROM inbox WHERE msg_id = 'm-0'", &[]))
        .unwrap();
    assert_ne!(handled, [[text("pending")]], "and the message is done");
}

/// A stop told to give no grace cancels a handler still running at once,
/// where one that isn't told waits for the clock. The message isn't done: it
/// comes again after the next start.
#[tokio::test(flavor = "current_thread")]
async fn a_stop_without_a_grace_cancels_a_running_handler_at_once() {
    for (grace, at_once) in [(Some(Duration::ZERO), true), (None, false)] {
        let (dir, node, group, _timer) = opened();
        let agent = Recorder::new("a", Mode::Ack);
        agent.go.send_replace(false);
        start(&node, &[&agent], &["a"]);
        receive(&node, &group, "m-0", "a2a.message", "{}");
        settle().await;
        assert_eq!(agent.msg_ids(), ["m-0"], "the handler has it");
        let stopping = tokio::spawn({
            let node = Arc::clone(&node);
            async move { node.stop_within(grace).await }
        });
        settle().await; // the clock stands still
        assert_eq!(stopping.is_finished(), at_once, "{grace:?}");
        if !at_once {
            stopping.abort();
            continue;
        }
        stopping.await.unwrap();
        drop(node);
        let clock = Arc::new(FakeClock::default());
        let again = open_at(dir.path(), clock, Arc::new(TokioTimer)).unwrap();
        let kept = again
            .tx(|tx| tx.query("SELECT state FROM inbox WHERE msg_id = 'm-0'", &[]))
            .unwrap();
        assert_eq!(kept, [[text("pending")]], "it comes again");
    }
}

/// Once the node has stopped, an adapter's send and withdrawal answer busy
/// and touch nothing.
#[tokio::test(flavor = "current_thread")]
async fn an_adapters_send_after_the_stop_answers_busy() {
    let (_dir, node, group, _timer) = opened();
    node.stop().await;
    let late = node
        .adapter_send(
            "a",
            false,
            &group,
            crate::json_object! {"text": "late"},
            None,
            "a2a.message",
            None,
            None,
            None,
        )
        .unwrap_err();
    assert_eq!((late.status, late.code.as_str()), (503, "busy"));
    let withdrawn = node.withdraw_send("any").unwrap_err();
    assert_eq!(withdrawn.code, "busy");
}

/// An adapter whose agent doesn't answer is never the one triggered by a
/// message that replies to nothing: the first that answers is.
#[tokio::test(flavor = "current_thread")]
async fn an_adapter_that_doesnt_answer_gets_context_only() {
    let (_dir, node, group, _timer) = opened();
    receive(&node, &group, "m-0", "a2a.message", "{}");
    let quiet = Arc::new(Recorder {
        name: "quiet",
        mode: Mode::Ack,
        answers: false,
        seen: Mutex::new(Vec::new()),
        calls: AtomicUsize::new(0),
        events: AtomicUsize::new(0),
        go: tokio::sync::watch::Sender::new(true),
    });
    let b = Recorder::new("b", Mode::Ack);
    start(&node, &[&quiet, &b], &["quiet", "b"]);
    settle().await;
    assert_eq!(addressed(&quiet), [false]);
    assert_eq!(addressed(&b), [true]);
}

/// A delivery no adapter can write out is reported (`message_failed`)
/// through the node's one report window, shared with the receive path:
/// once per group, sender and violation window, the failures in between
/// counted toward the next report.
#[tokio::test(flavor = "current_thread")]
async fn a_failed_delivery_is_reported_once_per_window() {
    use crate::deliver::Host as _;
    let clock = Arc::new(FakeClock::default());
    let timer = Arc::new(ManualTimer::new(Arc::clone(&clock)));
    let (_dir, node, group) = node_on(Arc::clone(&clock), timer);
    let node = Arc::new(node);
    let host = Host::new(
        Arc::downgrade(&node),
        Adapters::with_config(&[]),
        ClockRef(Arc::clone(&node.clock)),
        node.me(),
        Arc::default(),
    );
    assert_eq!(host.failed_report(&group, PEER), Some(1), "the first");
    host.failed_counted(&group, PEER, true);
    assert_eq!(host.failed_report(&group, PEER), None, "within the window");
    host.failed_counted(&group, PEER, false);
    host.failed_counted(&group, PEER, false);
    clock.advance(Duration::from_secs(600));
    assert_eq!(
        host.failed_report(&group, PEER),
        Some(3),
        "the two counted, and this one"
    );
    // The group's own window: an hour.
    let hour = serde_json::json!({"violation_window_secs": 3600});
    node.tx(|tx| crate::store::policy::set_safety_overrides(tx, &group, hour.as_object().unwrap()))
        .unwrap();
    host.failed_counted(&group, PEER, true);
    clock.advance(Duration::from_secs(600));
    assert_eq!(
        host.failed_report(&group, PEER),
        None,
        "within the group's hour"
    );
    host.emit(&group, "message_failed", "cause-1", Json::Null)
        .await
        .unwrap();
    assert_eq!(
        query(
            &node,
            "SELECT COUNT(*) FROM events WHERE type = 'message_failed'"
        ),
        [[SqlValue::Integer(1)]]
    );
    let gone = Host::<NativeTransport, ManualTimer>::new(
        Weak::new(),
        Adapters::with_config(&[]),
        ClockRef(Arc::clone(&node.clock)),
        node.me(),
        Arc::default(),
    );
    assert_eq!(gone.failed_report(&group, PEER), None);
    gone.failed_counted(&group, PEER, true);
    assert!(
        gone.emit(&group, "message_failed", "c", Json::Null)
            .await
            .is_err()
    );
}

/// Set the fixture group's policy in its core to `require_verified`, by a
/// policy commit of its own.
fn require_verified(node: &Native, group: &str) {
    let databases = node.databases().unwrap();
    let client = databases.client().lock().unwrap();
    let raw = agentconnect_core::encoding::b64_decode(group, "group").unwrap();
    let mut g = client.load_group(&raw).unwrap().unwrap();
    let mut policy = g.policy().unwrap();
    policy.require_verified = true;
    let out = g.set_policy(&client, &policy).unwrap();
    g.confirm_pending_commit(&client, &out.msg_id).unwrap();
}

/// SPEC §10.4 on the node, read from the core: an active group whose core
/// policy requires verification holds its deliveries while a member isn't
/// verified, whatever the stored row says, and hands them over once the
/// human verified it.
#[tokio::test(flavor = "current_thread")]
async fn the_cores_require_verified_holds_until_the_group_is_verified() {
    let (_dir, node, group, _timer) = opened();
    require_verified(&node, &group);
    // The row's own policy says nothing: the core's is the one that counts.
    write(
        &node,
        "UPDATE groups SET policy = '{}' WHERE group_id = ?",
        &[text(&group)],
    );
    member(&node, &group, false);
    receive(&node, &group, "m-0", "a2a.message", "{}");
    let a = Recorder::new("a", Mode::Ack);
    start(&node, &[&a], &["a"]);
    settle().await;
    assert_eq!(a.calls.load(Ordering::SeqCst), 0, "held: not verified");
    assert_eq!(state(&node, "m-0"), "pending");
    write(
        &node,
        "UPDATE members SET verified = 1 WHERE group_id = ? AND identity = ?",
        &[text(&group), text(PEER)],
    );
    crate::settle::Settle::wake_delivery(&*node);
    settle().await;
    assert_eq!(a.msg_ids(), ["m-0"], "verified: handed over");
}

/// A group is stalled by the age of its oldest pending message alone, once
/// it is older than the relay keeps one: what comes next isn't acked early,
/// and the human hears which adapter is behind.
#[tokio::test(flavor = "current_thread")]
async fn a_message_older_than_the_relay_keeps_one_stalls_its_group() {
    let (_dir, node, group, timer) = opened();
    let (a, stuck) = (
        Recorder::new("a", Mode::Ack),
        Recorder::new("stuck", Mode::Never),
    );
    start(&node, &[&a, &stuck], &["a", "stuck"]);
    receive(&node, &group, "m-0", "a2a.message", "{}");
    write(
        &node,
        "UPDATE inbox SET received_at = ? WHERE msg_id = 'm-0'",
        &[SqlValue::Integer(node.now_secs())],
    );
    settle().await;
    assert_eq!(a.msg_ids(), ["m-0"]);
    let stalled = || {
        query(
            &node,
            "SELECT json_extract(data, '$.adapters') FROM events WHERE type = 'delivery_stalled'",
        )
    };
    let age = u64::try_from(deliver::PENDING_MAX_AGE_SECS).unwrap();
    for (step, over) in [(age, false), (1, true)] {
        timer.advance(Duration::from_secs(step));
        crate::settle::Settle::wake_delivery(&*node);
        settle().await;
        assert_eq!(
            crate::receive::Finishing::pending_over(&*node, &group),
            over
        );
        let told: &[_] = if over { &[[text("[\"stuck\"]")]] } else { &[] };
        assert_eq!(stalled(), told);
    }
}

/// After a restart while only one of two adapters has a message, the other
/// one gets it, and the one that took it doesn't get it again.
#[tokio::test(flavor = "current_thread")]
async fn a_restart_hands_a_message_only_to_the_adapter_that_hasnt_taken_it() {
    let (dir, node, group, _timer) = opened();
    let (took, busy) = (Recorder::new("a", Mode::Ack), Recorder::new("b", Mode::Ack));
    busy.go.send_replace(false);
    start(&node, &[&took, &busy], &["a", "b"]);
    receive(&node, &group, "m-0", "a2a.message", "{}");
    settle().await;
    assert_eq!(took.msg_ids(), ["m-0"]);
    assert_eq!(busy.msg_ids(), ["m-0"], "it has it, and hasn't answered");
    node.stop_within(Some(Duration::ZERO)).await;
    drop(node);

    let clock = Arc::new(FakeClock::default());
    let timer = Arc::new(ManualTimer::new(Arc::clone(&clock)));
    let node = Arc::new(open_at(dir.path(), clock, timer).unwrap());
    let (a, b) = (Recorder::new("a", Mode::Ack), Recorder::new("b", Mode::Ack));
    start(&node, &[&a, &b], &["a", "b"]);
    settle().await;
    assert_eq!(a.msg_ids(), [""; 0], "it has it already");
    assert_eq!(b.msg_ids(), ["m-0"]);
    assert_eq!(state(&node, "m-0"), "done");
}

/// Past the size its pending messages may have, a group's next ones aren't
/// acked early: their copies stay at the relay.
#[tokio::test(flavor = "current_thread")]
async fn a_group_past_its_pending_size_keeps_its_copies_at_the_relay() {
    let (_dir, node, group, _timer) = opened();
    record(&node, &group, ("m-0", "pending"), "a2a.message", "{}", &[]);
    write(
        &node,
        "UPDATE inbox SET received_at = ?",
        &[SqlValue::Integer(node.now_secs())],
    );
    for (bytes, over) in [
        (deliver::PENDING_MAX_BYTES, false),
        (deliver::PENDING_MAX_BYTES + 1, true),
    ] {
        write(
            &node,
            "UPDATE inbox_pending_bytes SET bytes = ?",
            &[SqlValue::Integer(bytes)],
        );
        assert_eq!(
            crate::receive::Finishing::pending_over(&*node, &group),
            over
        );
    }
}

/// An adapter that never returns from an event holds up no message: its own
/// come through beside the event, and another adapter's.
#[tokio::test(flavor = "current_thread")]
async fn an_adapter_stuck_in_an_event_still_gets_its_messages() {
    let (_dir, node, group, _timer) = opened();
    let (hole, a) = (
        Recorder::new("hole", Mode::StuckInEvents),
        Recorder::new("a", Mode::Ack),
    );
    start(&node, &[&hole, &a], &["hole", "a"]);
    let data = Json::Object(Vec::new());
    node.emit_event(Some(&group), "member_spoke", Some("cause"), &data)
        .unwrap();
    settle().await;
    assert_eq!(hole.events.load(Ordering::SeqCst), 1, "it is in the event");
    for msg_id in ["m-0", "m-1"] {
        receive(&node, &group, msg_id, "a2a.message", "{}");
    }
    settle().await;
    assert_eq!(hole.msg_ids(), ["m-0", "m-1"]);
    assert_eq!(a.msg_ids(), hole.msg_ids());
    assert_eq!(hole.events.load(Ordering::SeqCst), 1, "and still is");
}

/// A card delivered after a newer one of its device doesn't come back, nor
/// does one that a name card replaced.
#[tokio::test(flavor = "current_thread")]
async fn a_late_older_card_is_delivered_and_not_kept() {
    let (_dir, node, group, _timer) = opened();
    member(&node, &group, false);
    let kept = || {
        let rows = query(
            &node,
            "SELECT json_extract(card, '$.name') FROM agent_cards",
        );
        let named = format!("SELECT display_name FROM members WHERE identity = '{PEER}'");
        (rows, query(&node, &named).remove(0).remove(0))
    };
    let card = |msg_id: &str, state: &str, name: &str| {
        let body = format!(r#"{{"name": "{name}"}}"#);
        record(&node, &group, (msg_id, state), "a2a.agent_card", &body, &[]);
    };
    let release = || {
        write(
            &node,
            "UPDATE inbox SET state = 'pending' WHERE state = 'held'",
            &[],
        );
        node.transact(None, |t| {
            t.rewind_delivery(&group);
            Ok(())
        })
        .unwrap();
        crate::settle::Settle::wake_delivery(&*node);
    };
    card("old", "held", "Old");
    card("new", "pending", "New");
    let a = Recorder::new("a", Mode::Ack);
    start(&node, &[&a], &["a"]);
    settle().await;
    assert_eq!(kept(), (vec![vec![text("New")]], text("New")));
    release();
    settle().await;
    assert_eq!(a.msg_ids(), ["new", "old"]);
    assert_eq!(kept(), (vec![vec![text("New")]], text("New")));

    card("newest", "held", "Newest");
    let sender = crate::admissions::Instance {
        identity: PEER.into(),
        instance_id: "00".into(),
        mailbox_id: PEER.into(),
    };
    node.tx(|tx| crate::store::cards::received(tx, &group, &sender, "n", "Name", false))
        .unwrap();
    release();
    settle().await;
    assert_eq!(a.msg_ids(), ["new", "old", "newest"]);
    assert_eq!(kept(), (vec![], text("Name")));
}

#[tokio::test(flavor = "current_thread")]
async fn framed_deliveries_include_renamed_and_unrecorded_verified_fields() {
    let (_dir, node, group, _timer) = opened();
    member(&node, &group, false);
    let sender = crate::admissions::Instance {
        identity: PEER.into(),
        instance_id: "00".into(),
        mailbox_id: PEER.into(),
    };
    crate::node::test_support::let_in(&node, &group, &sender, true);
    node.tx(|tx| {
        crate::store::membership::set_display_name(tx, &group, PEER, "Priya")?;
        crate::store::admissions::confirm(tx, &group, PEER, ("00", 0), Some("Priya"))?;
        crate::store::cards::received(tx, &group, &sender, "nc-1", "Marko", false)
    })
    .unwrap();
    receive(&node, &group, "m-1", "a2a.message", "{}");
    let a = Recorder::new("a", Mode::Ack);
    start(&node, &[&a], &["a"]);
    settle().await;
    let first = serde_json::Value::from(&a.seen()[0]);
    assert_eq!(first["sender"]["name_when_verified"], "Priya");

    node.tx(|tx| crate::store::kv::delete(tx, &format!("name/{group}/{PEER}")))
        .unwrap();
    receive(&node, &group, "m-2", "a2a.message", "{}");
    crate::settle::Settle::wake_delivery(&*node);
    settle().await;
    let second = serde_json::Value::from(&a.seen()[1]);
    assert_eq!(second["sender"]["verified_name_recorded"], false);
}
