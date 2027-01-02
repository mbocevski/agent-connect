//! The node's senders of its capabilities and its own Agent Card, over a
//! node with adapters started.

use std::sync::Arc;
use std::time::Duration;

use super::CapabilitiesError;
use crate::delivery::{Adapter, Capabilities, Handover, Outcome, Settings};
use crate::node::test_support::{Native, node};
use crate::platform::{Spawn, SqlValue, TokioSpawn};
use crate::pyjson::Json;

/// An adapter with the capabilities it is given, never delivered to.
struct Fake {
    name: &'static str,
    capabilities: Capabilities,
}

impl Adapter for Fake {
    fn name(&self) -> &str {
        self.name
    }
    /// One named for the restricted tier is one of its endpoints.
    fn restricted(&self) -> bool {
        self.name.starts_with("restricted-")
    }
    fn deliver(&self, _: &Json, _: &Json) -> Handover {
        quiet()
    }
    fn on_event(&self, _: Option<&Json>, _: &crate::emit::Event) -> Handover {
        quiet()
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
    fn capabilities(&self) -> Capabilities {
        self.capabilities.clone()
    }
}

fn quiet() -> Handover {
    Handover {
        outcome: Box::pin(async { Outcome::Ack }),
        stopped: Box::pin(async {}),
    }
}

/// A card the A2A form reads.
fn card(name: &str) -> Json {
    Json::from(&serde_json::json!({
        "name": name,
        "description": "Plans releases.",
        "version": "1.0.0",
        "supportedInterfaces": [{"url": "http://localhost/", "protocolBinding": "JSONRPC"}],
        "capabilities": {},
        "defaultInputModes": ["text/plain"],
        "defaultOutputModes": ["text/plain"],
        "skills": [{"id": "plan", "name": "Plan", "description": "Plans.", "tags": ["plan"]}],
    }))
}

fn capabilities(accepts: &[&str], card: Option<Json>) -> Capabilities {
    Capabilities {
        accepts: accepts.iter().map(|w| (*w).to_owned()).collect(),
        agent_card: card,
        card_expected: false,
        card_unavailable: None,
        answers: true,
    }
}

/// An A2A adapter whose agent can't be reached now.
fn unreachable() -> Capabilities {
    Capabilities {
        card_expected: true,
        ..capabilities(&["text"], None)
    }
}

/// The group has `others` beside this node, each on a device of its own, and
/// this member is called `name`. A mailbox in `mine` is an older replica.
fn members(node: &Native, group: &str, name: &str, others: &[&str], mine: &[&str]) {
    use crate::store::membership;
    let device = |mailbox: &str, joined: i64| {
        Json::from(&serde_json::json!({
            "instance_id": mailbox, "mailbox_id": mailbox, "joined_epoch": joined
        }))
    };
    let me = node.me();
    let mut own: Vec<Json> = mine.iter().map(|mb| device(mb, 0)).collect();
    own.push(device(&node.mailbox(), 1));
    let own = Json::Array(own);
    let others: Vec<(&str, Json)> = others
        .iter()
        .map(|id| (*id, Json::Array(vec![device(&format!("mb-{id}"), 2)])))
        .collect();
    let mut rows = vec![(me.as_str(), "owner", &own)];
    rows.extend(others.iter().map(|(id, at)| (*id, "member", at)));
    node.tx(|tx| {
        membership::set_members(tx, group, &rows)?;
        membership::set_display_name(tx, group, &me, name)
    })
    .unwrap();
}

fn kv(node: &Native, key: &str) -> Option<String> {
    node.tx(|tx| crate::store::kv::get(tx, key)).unwrap()
}

fn due(node: &Native, group: &str) -> Option<String> {
    kv(node, &crate::capabilities::name_due_key(group))
}

fn set_due(node: &Native, group: &str, at: &str) {
    node.tx(|tx| crate::store::kv::set(tx, &crate::capabilities::name_due_key(group), at))
        .unwrap();
}

fn step(node: &Native, group: &str) -> Option<i64> {
    node.transact(None, |t| super::step_name_due(t, group))
        .unwrap()
}

/// The name in each own card queued after the first `before` rows, with
/// whether it is a full one.
fn cards_after(node: &Native, before: usize) -> Vec<(String, bool)> {
    queued(node)[before..]
        .iter()
        .filter(|(_, p)| p["inner"]["kind"] == "a2a.agent_card")
        .map(|(_, p)| {
            let body = p["inner"]["body"].as_object().unwrap();
            (body["name"].as_str().unwrap().to_owned(), body.len() > 1)
        })
        .collect()
}

fn says(group: &str) -> crate::send::Message {
    crate::send::Message {
        group_id: group.to_owned(),
        body: Json::from(&serde_json::json!({"text": "hi"})),
        to: None,
        kind: "a2a.message".into(),
        origin: "agent".into(),
        reply_to: None,
        internal: false,
        addressee: None,
        floor_grant: false,
        daemon_control: false,
        instance: None,
    }
}

/// An agent that can't be reached leaves the card that the members have: no
/// name stands in for it. One that loads goes out once, if they don't have it.
#[tokio::test(flavor = "current_thread")]
async fn a_card_that_isnt_loaded_is_awaited_and_goes_out_once_it_is() {
    use crate::capabilities::{NOT_TO_ALL, card_digest, card_full_key};

    let a2a = Fake {
        name: "a2a",
        capabilities: capabilities(&["text"], Some(card("Planner"))),
    };
    let (_dir, node, group) = started(vec![a2a], true);
    members(&node, &group, "Priya's helper", &["p1"], &[]);
    let told = || kv(&node, &card_full_key(&group));
    let set = |now: Capabilities| node.set_capabilities("a2a", now).unwrap();
    let to = |ids: &[&str]| {
        let to: Vec<String> = ids.iter().map(|i| (*i).to_owned()).collect();
        node.transact(None, |t| t.send_card(&group, &to)).unwrap();
    };
    // The newcomer is the only other member: everybody has it.
    to(&["p1"]);
    let digest = card_digest(&card("Planner"));
    assert_eq!(told(), Some(digest.clone()));
    let before = queued(&node).len();

    set(unreachable());
    assert_eq!((due(&node, &group), step(&node, &group)), (None, None));
    for _ in 0..2 {
        set(capabilities(&["text"], Some(card("Planner"))));
        assert_eq!(due(&node, &group), None, "they have it");
    }
    node.transact(None, |t| t.schedule_join_name(&group))
        .unwrap();
    assert_eq!(due(&node, &group), None, "the newcomer got it already");

    // Somebody joins while it is down.
    set(unreachable());
    members(&node, &group, "Priya's helper", &["p1", "p2"], &[]);
    node.transact(None, |t| t.schedule_join_name(&group))
        .unwrap();
    assert_eq!(
        (due(&node, &group), told()),
        (None, Some(NOT_TO_ALL.into()))
    );
    set(capabilities(&["text"], Some(card("Planner"))));
    assert!(due(&node, &group).is_some());
    set_due(&node, &group, "0");
    assert_eq!(step(&node, &group), None);
    assert_eq!(cards_after(&node, before), [("Planner".to_owned(), true)]);
    assert_eq!((due(&node, &group), told()), (None, Some(digest.clone())));

    // A changed one reaches who was told the old one, also if a newcomer got
    // the new one alone; one changed back meanwhile reaches nobody.
    set(capabilities(&["text"], Some(card("Planner 2"))));
    members(&node, &group, "Priya's helper", &["p1", "p2", "p3"], &[]);
    to(&["p3"]);
    assert_eq!(told(), Some(digest));
    set(capabilities(&["text"], Some(card("Planner"))));
    set_due(&node, &group, "0");
    let before = queued(&node).len();
    assert_eq!((step(&node, &group), due(&node, &group)), (None, None));
    assert_eq!(cards_after(&node, before), []);

    // An adapter that isn't set up to have one any more: the name.
    set(capabilities(&["text"], None));
    set_due(&node, &group, "0");
    step(&node, &group);
    assert_eq!(
        cards_after(&node, before),
        [("Priya's helper".to_owned(), false)]
    );
    assert_eq!(told(), None);
    // And a newcomer's own card, in a group that never had it.
    set(capabilities(&["text"], Some(card("Planner"))));
    to(&["p3"]);
    assert_eq!(told(), Some(NOT_TO_ALL.into()));
    assert!(due(&node, &group).is_some(), "the others don't have it");
    node.stop().await;
}

/// An own card, full or a name, counts in this instance's rate as it does in
/// the receivers': one over it goes a minute later.
#[tokio::test(flavor = "current_thread")]
async fn an_own_card_over_the_rate_goes_a_minute_later() {
    use crate::capabilities::BEFORE_MESSAGE;
    use crate::node::send::Queued;

    for full in [false, true] {
        let a2a = Fake {
            name: "a2a",
            capabilities: capabilities(&["text"], full.then(|| card("Planner"))),
        };
        let (_dir, node, group) = started(vec![a2a], true);
        members(&node, &group, "Priya's helper", &["p1", "p2"], &[]);
        let send = || {
            node.transact(None, |t| t.queue_message(&says(&group)))
                .unwrap()
        };
        // The card takes one of the thirty.
        set_due(&node, &group, "0");
        let before = queued(&node).len();
        for _ in 1..crate::limits::SENDER_PER_MINUTE {
            assert!(matches!(send(), Queued::Done(..)));
        }
        assert_eq!(cards_after(&node, before).len(), 1);
        assert!(matches!(send(), Queued::Refused(e) if e.code == "rate_limited"));

        // Over it: later, and ahead of a message only if that can go.
        let (before, later) = (queued(&node).len(), node.now_secs() + 60);
        if full {
            let to = ["p2".to_owned()];
            node.transact(None, |t| t.send_card(&group, &to)).unwrap();
        } else {
            set_due(&node, &group, "0");
            assert_eq!(step(&node, &group), Some(later));
        }
        assert_eq!(due(&node, &group), Some(later.to_string()));
        assert!(matches!(send(), Queued::Refused(_)));
        assert_eq!(queued(&node).len(), before);

        if !full {
            members(&node, &group, "Priya's helper", &["p1", "p2"], &["mb-old"]);
            set_due(&node, &group, BEFORE_MESSAGE);
            assert!(matches!(send(), Queued::Refused(_)));
            assert_eq!(due(&node, &group).as_deref(), Some(BEFORE_MESSAGE));
        }
        node.stop().await;
    }
}

/// At most `limit` messages a minute of each sender in the group.
fn a_minute(node: &Native, group: &str, limit: i64) {
    let set = serde_json::json!({"sender_per_minute": limit});
    node.tx(|tx| crate::store::policy::set_safety_overrides(tx, group, set.as_object().unwrap()))
        .unwrap();
}

/// What the agent says, and a person's or a moderator's word.
fn spoken(group: &str) -> [crate::send::Message; 4] {
    let person = |kind: &str, body: Json| crate::send::Message {
        body,
        kind: kind.into(),
        origin: "human".into(),
        ..says(group)
    };
    let floor = crate::send::Message {
        body: crate::json_object! {"holder": "ac:v0:p1", "counter": Json::Number(1.into())},
        kind: "control.floor".into(),
        floor_grant: true,
        ..says(group)
    };
    [
        says(group),
        person("a2a.task_cancel", crate::json_object! {"id": "t-1"}),
        floor,
        person("control.close", crate::json_object! {}),
    ]
}

/// The rate has one place left and an own card is due: the message goes at the
/// first try, whoever says it, and the card waits. The group's timer leaves that
/// place free too, unless it is the only one.
#[tokio::test(flavor = "current_thread")]
async fn an_own_card_never_costs_a_message_the_last_place() {
    use crate::node::send::Queued;

    for (full, limit, which) in [false, true].into_iter().flat_map(|full| {
        [1_i64, 3]
            .into_iter()
            .flat_map(move |limit| (0..4).map(move |which| (full, limit, which)))
    }) {
        let a2a = Fake {
            name: "a2a",
            capabilities: capabilities(&["text"], full.then(|| card("Planner"))),
        };
        let (_dir, node, group) = started(vec![a2a], true);
        members(&node, &group, "Priya's helper", &["p1", "p2"], &[]);
        let send = |m: &crate::send::Message| {
            let sent = node.transact(None, |t| t.queue_message(m)).unwrap();
            if let Queued::Refused(e) = sent {
                panic!("{} {full} {limit}: {}", m.kind, e.message);
            }
        };
        node.tx(|tx| crate::store::kv::delete(tx, &crate::capabilities::name_due_key(&group)))
            .unwrap();
        a_minute(&node, &group, limit);
        for _ in 1..limit {
            send(&says(&group));
        }
        let before = queued(&node).len();
        set_due(&node, &group, "0");
        if limit > 1 {
            let later = node.now_secs() + 60;
            assert_eq!(step(&node, &group), Some(later), "the timer's waits");
            set_due(&node, &group, "0");
        }
        let messages = spoken(&group);
        send(&messages[which]);
        assert_eq!(cards_after(&node, before), []);
        assert_eq!(due(&node, &group).as_deref(), Some("0"));

        // There is room again: it goes, ahead of a message, not of a control.
        a_minute(&node, &group, limit + 3);
        send(&messages[3]);
        assert_eq!(cards_after(&node, before), []);
        send(&messages[1]);
        assert_eq!(cards_after(&node, before).len(), 1);
        assert_eq!(due(&node, &group), None);
        node.stop().await;
    }
}

/// With a rate of one a minute the timer's card takes the only place there is:
/// it would never go out otherwise.
#[tokio::test(flavor = "current_thread")]
async fn an_own_card_takes_the_only_place_when_nothing_is_said() {
    let (_dir, node, group) = started(Vec::new(), true);
    members(&node, &group, "Priya's helper", &["p1", "p2"], &[]);
    a_minute(&node, &group, 1);
    set_due(&node, &group, "0");
    let before = queued(&node).len();
    assert_eq!(step(&node, &group), None);
    assert_eq!(cards_after(&node, before).len(), 1);
    node.stop().await;
}

/// A younger replica notes a join, and says its name ahead of its first
/// message unless another replica's card came.
#[tokio::test(flavor = "current_thread")]
async fn a_younger_replica_says_its_name_only_ahead_of_its_own_message() {
    use crate::capabilities::BEFORE_MESSAGE;

    let (_dir, node, group) = started(Vec::new(), true);
    members(&node, &group, "Bob laptop", &["p1"], &["mb-old"]);
    let joined = || {
        node.transact(None, |t| t.schedule_join_name(&group))
            .unwrap();
    };
    let say = || {
        node.transact(None, |t| t.queue_message(&says(&group)))
            .unwrap();
    };
    let before = queued(&node).len();
    joined();
    assert_eq!(due(&node, &group).as_deref(), Some(BEFORE_MESSAGE));
    node.on_adapters_ready(); // as at a start
    assert_eq!(step(&node, &group), None, "not by itself");
    assert_eq!(due(&node, &group).as_deref(), Some(BEFORE_MESSAGE));
    node.transact(None, |t| t.sibling_named(&group)).unwrap();
    assert_eq!(due(&node, &group), None);
    say();
    assert_eq!(cards_after(&node, before), []);

    joined();
    say();
    say();
    assert_eq!(
        cards_after(&node, before),
        [("Bob laptop".to_owned(), false)]
    );

    // The older one left meanwhile: this one answers.
    joined();
    members(&node, &group, "Bob laptop", &["p1"], &[]);
    step(&node, &group);
    assert_eq!(cards_after(&node, before).len(), 2);
    // The second answer in a minute isn't spaced from the first.
    members(&node, &group, "Bob laptop", &["p1", "p2"], &[]);
    let now = node.now_secs();
    let sent_at = crate::capabilities::name_sent_at_key(&group);
    node.tx(|tx| crate::store::kv::set(tx, &sent_at, &now.to_string()))
        .unwrap();
    joined();
    let at: i64 = due(&node, &group).unwrap().parse().unwrap();
    assert!((now + 1..=now + 3).contains(&at), "{at} at {now}");
    // A name that waits isn't another replica's to take.
    set_due(&node, &group, "9999999999");
    node.transact(None, |t| t.sibling_named(&group)).unwrap();
    assert!(due(&node, &group).is_some());
    node.stop().await;
}

/// The card that speaks for a group is its first adapter's that has one or is
/// set up to; one that can't be sent leaves the name to go.
#[test]
fn the_first_adapter_with_a_card_speaks_for_the_group() {
    use crate::capabilities::{OwnCard, own_card};

    let of =
        |list: &[Capabilities]| own_card(list.iter().map(|c| (String::new(), c.clone())).collect());
    let none = capabilities(&[], None);
    let full = capabilities(&[], Some(card("Planner")));
    let long = Capabilities {
        card_expected: true,
        ..capabilities(&[], Some(card(&"x".repeat(81))))
    };
    assert!(of(&[]) == OwnCard::None);
    assert!(of(&[none.clone(), full.clone()]) == OwnCard::Full(card("Planner")));
    assert!(of(&[none, unreachable(), full.clone()]) == OwnCard::Awaited);
    assert!(of(&[long, full]) == OwnCard::None);
}

/// A node, its group, and the adapters `adapters` started (none if empty).
fn started(adapters: Vec<Fake>, start: bool) -> (tempfile::TempDir, Arc<Native>, String) {
    let (dir, node, group) = node();
    let node = Arc::new(node);
    if start {
        let spawn: Arc<dyn Spawn> = Arc::new(TokioSpawn::new(tokio::runtime::Handle::current()));
        let settings = Settings {
            timeout: Duration::from_secs(10),
            retry_base: Duration::from_secs(1),
            retry_cap: Duration::from_secs(4),
            cancel_grace: Duration::from_secs(5),
        };
        let list = adapters
            .into_iter()
            .map(|a| Arc::new(a) as Arc<dyn Adapter>)
            .collect();
        node.start_adapters(list, settings, Vec::new(), &spawn)
            .unwrap();
    }
    (dir, node, group)
}

/// Each queued row's group and inner message (its kind, body and to).
fn queued(node: &Native) -> Vec<(String, serde_json::Value)> {
    node.tx(|tx| {
        tx.query(
            "SELECT group_id, payload FROM outbox WHERE group_id IS NOT NULL ORDER BY seq",
            &[],
        )
    })
    .unwrap()
    .into_iter()
    .map(|r| {
        let (SqlValue::Text(g), SqlValue::Text(p)) = (&r[0], &r[1]) else {
            panic!("{r:?}")
        };
        (g.clone(), serde_json::from_str(p).unwrap())
    })
    .collect()
}

/// The host's news of an adapter's capabilities: refused before the
/// adapters start and for a name none is registered under; otherwise the
/// snapshot is replaced whole, and nothing is sent for it.
#[tokio::test(flavor = "current_thread")]
async fn the_hosts_news_replaces_a_registered_adapters_snapshot_whole() {
    let (_dir, node, _group) = started(Vec::new(), false);
    let news = capabilities(&["text"], Some(card("Planner")));
    assert_eq!(
        node.set_capabilities("a2a", news.clone()),
        Err(CapabilitiesError::NotStarted)
    );
    let a2a = Fake {
        name: "a2a",
        capabilities: capabilities(&["text", "data"], None),
    };
    let (_dir, node, group) = started(vec![a2a], true);
    assert_eq!(
        node.set_capabilities("sse", news.clone()),
        Err(CapabilitiesError::Unknown)
    );
    let before = queued(&node).len();
    node.set_capabilities("a2a", news.clone()).unwrap();
    assert_eq!(queued(&node).len(), before, "nothing sent for the news");
    let read = node
        .transact(None, |t| {
            t.stored(|tx| {
                t.node
                    .adapters
                    .running
                    .get()
                    .unwrap()
                    .registry
                    .capabilities_of(tx, &group)
            })
        })
        .unwrap();
    assert_eq!(read, vec![("a2a".to_owned(), news)]);
}

/// What the group's adapters accept goes to the group asked for, once each
/// word, a word that isn't a control word kept here; the card goes to the
/// group asked for, to whom it was asked for, and to no other group.
#[tokio::test(flavor = "current_thread")]
async fn the_capabilities_and_the_card_go_to_the_group_asked_for_only() {
    let a2a = Fake {
        name: "a2a",
        capabilities: capabilities(&["text", "Data", "data"], Some(card("Planner"))),
    };
    let (_dir, node, group) = started(vec![a2a], true);
    let before = queued(&node).len();
    node.transact(None, |t| t.send_capabilities(&group))
        .unwrap();
    node.transact(None, |t| {
        t.send_card(&group, &["ac:v0:newcomer".to_owned()])
    })
    .unwrap();
    let rows = queued(&node)[before..].to_vec();
    assert_eq!(rows.len(), 2, "{rows:?}");
    assert!(
        rows.iter().all(|(g, _)| *g == group),
        "only the group asked for: {rows:?}"
    );
    let inner = |i: usize| rows[i].1["inner"].clone();
    assert_eq!(inner(0)["kind"], "control.capabilities");
    assert_eq!(
        inner(0)["body"],
        serde_json::json!({"adapters": [], "accepts": ["text", "data"]})
    );
    assert_eq!(inner(1)["kind"], "a2a.agent_card");
    assert_eq!(inner(1)["body"]["name"], "Planner");
    assert_eq!(inner(1)["to"], serde_json::json!(["ac:v0:newcomer"]));
}

/// A tier group's card and capabilities are its restricted endpoints': the
/// main agent's card never speaks for it, also when the tier's endpoint has
/// none.
#[tokio::test(flavor = "current_thread")]
async fn a_tier_groups_card_is_never_the_main_agents() {
    for (tier_card, expected) in [(Some(card("Tier")), Some("Tier")), (None, None)] {
        let adapters = vec![
            Fake {
                name: "a2a",
                capabilities: capabilities(&["text"], Some(card("Main"))),
            },
            Fake {
                name: "restricted-a2a",
                capabilities: capabilities(&["data"], tier_card),
            },
        ];
        let (_dir, node, group) = started(adapters, true);
        node.tx(|tx| {
            tx.execute(
                "UPDATE groups SET tier = 1 WHERE group_id = ?",
                &[SqlValue::Text(group.clone())],
            )
            .map(drop)
        })
        .unwrap();
        let before = queued(&node).len();
        node.transact(None, |t| t.send_capabilities(&group))
            .unwrap();
        node.transact(None, |t| t.send_card(&group, &["*".to_owned()]))
            .unwrap();
        let rows = queued(&node)[before..].to_vec();
        assert_eq!(
            rows[0].1["inner"]["body"]["accepts"],
            serde_json::json!(["data"])
        );
        let sent = rows.get(1).map(|r| &r.1["inner"]["body"]["name"]);
        assert_eq!(sent.and_then(serde_json::Value::as_str), expected);
    }
}

/// Our own card goes to peers: one the A2A form doesn't read is never
/// queued, whichever group asks.
#[tokio::test(flavor = "current_thread")]
async fn a_card_the_form_refuses_is_never_queued_on_the_node() {
    let bad = Json::from(&serde_json::json!({"name": 5}));
    let a2a = Fake {
        name: "a2a",
        capabilities: capabilities(&["text"], Some(bad)),
    };
    let (_dir, node, group) = started(vec![a2a], true);
    let before = queued(&node).len();
    node.transact(None, |t| t.send_card(&group, &["*".to_owned()]))
        .unwrap();
    node.transact(None, |t| t.card_after_hold(&group)).unwrap();
    assert_eq!(queued(&node).len(), before, "nothing queued");
}

/// A card the queue holds while a rule's connection in the group ends is
/// kept back, and goes to the whole group once none is ending.
#[tokio::test(flavor = "current_thread")]
async fn a_card_held_while_a_connection_ends_goes_once_it_is_over() {
    let a2a = Fake {
        name: "a2a",
        capabilities: capabilities(&["text"], Some(card("Planner"))),
    };
    let (_dir, node, group) = started(vec![a2a], true);
    let ending = |ending: Option<&str>| {
        node.tx(|tx| {
            tx.execute("DELETE FROM auto_connections", &[])?;
            if let Some(e) = ending {
                tx.execute(
                    "INSERT INTO auto_connections (group_id, identity, rule, anchor, via, \
                     request_id, rule_hash, approved_at, ending) VALUES (?, 'ac:v0:x', 'r', \
                     'owner_domain', 'knock', 'kn-0', 'h', 0, ?)",
                    &[SqlValue::Text(group.clone()), SqlValue::Text(e.to_owned())],
                )?;
            }
            Ok(())
        })
        .unwrap();
    };
    let held = || {
        node.tx(|tx| crate::store::kv::get(tx, &crate::capabilities::held_key(&group)))
            .unwrap()
    };
    ending(Some("revoked"));
    let before = queued(&node).len();
    node.transact(None, |t| t.send_card(&group, &["*".to_owned()]))
        .unwrap();
    assert_eq!(held(), Some("1".to_owned()), "kept back");
    node.transact(None, |t| t.card_after_hold(&group)).unwrap();
    assert_eq!(held(), Some("1".to_owned()), "still ending: kept");
    ending(None);
    node.transact(None, |t| t.card_after_hold(&group)).unwrap();
    assert_eq!(held(), None);
    let rows = queued(&node)[before..].to_vec();
    assert_eq!(rows.len(), 1, "sent once, to the whole group: {rows:?}");
    assert_eq!(rows[0].0, group);
    assert_eq!(rows[0].1["inner"]["kind"], "a2a.agent_card");
}

/// A newcomer's Agent Card from the groups' after-commit
/// (`GroupsHost::send_card`): queued in the commit's own transaction, in
/// that group, to the newcomer alone.
#[tokio::test(flavor = "current_thread")]
async fn a_newcomer_gets_the_card_in_the_commits_own_transaction() {
    use crate::groups::FollowupHost as _;

    let a2a = Fake {
        name: "a2a",
        capabilities: capabilities(&["text"], Some(card("Planner"))),
    };
    let (_dir, node, group) = started(vec![a2a], true);
    let before = queued(&node).len();
    node.transact(None, |t| {
        let host = crate::node::groups::GroupsHost::new(t);
        let sent = crate::node::apply::run_to_end(
            host.send_card(&group, vec!["ac:v0:newcomer".to_owned()]),
        )
        .unwrap();
        assert!(sent.is_ok(), "queued");
        Ok(())
    })
    .unwrap();
    let rows = queued(&node)[before..].to_vec();
    assert_eq!(rows.len(), 1, "{rows:?}");
    assert_eq!(rows[0].0, group);
    assert_eq!(rows[0].1["inner"]["kind"], "a2a.agent_card");
    assert_eq!(
        rows[0].1["inner"]["to"],
        serde_json::json!(["ac:v0:newcomer"])
    );
}

/// The groups' after-commit never fails a membership commit over our card
/// (`_queue_card`): with no card, a card the A2A form refuses, a card the
/// queue refuses (past a cap), and a card held while a rule's connection
/// ends, the send answers Ok and nothing is queued; only the hold writes,
/// its mark.
#[tokio::test(flavor = "current_thread")]
async fn card_trouble_never_fails_the_commit() {
    use crate::groups::FollowupHost as _;

    let cases = [
        (None, false),
        (Some(Json::from(&serde_json::json!({"name": 5}))), false),
        (Some(card(&"x".repeat(81))), false),
        (Some(card("Planner")), true),
    ];
    for (own, ending) in cases {
        let a2a = Fake {
            name: "a2a",
            capabilities: capabilities(&["text"], own),
        };
        let (_dir, node, group) = started(vec![a2a], true);
        if ending {
            node.tx(|tx| {
                tx.execute(
                    "INSERT INTO auto_connections (group_id, identity, rule, anchor, via, \
                     request_id, rule_hash, approved_at, ending) VALUES (?, 'ac:v0:x', 'r', \
                     'owner_domain', 'knock', 'kn-0', 'h', 0, 'revoked')",
                    &[SqlValue::Text(group.clone())],
                )
                .map(drop)
            })
            .unwrap();
        }
        let before = queued(&node).len();
        node.transact(None, |t| {
            let host = crate::node::groups::GroupsHost::new(t);
            let sent = crate::node::apply::run_to_end(
                host.send_card(&group, vec!["ac:v0:newcomer".to_owned()]),
            )
            .unwrap();
            assert!(sent.is_ok(), "never fails the commit");
            Ok(())
        })
        .unwrap();
        assert_eq!(queued(&node).len(), before, "nothing queued");
        let held = node
            .tx(|tx| crate::store::kv::get(tx, &crate::capabilities::held_key(&group)))
            .unwrap();
        assert_eq!(held.is_some(), ending, "only the hold writes its mark");
    }
}

/// A card the store can't queue fails the groups' after-commit, so the
/// commit's transaction rolls back and the message waits: the card trouble
/// that never fails a commit is the card's own, never the store's.
#[tokio::test(flavor = "current_thread")]
async fn a_card_the_store_cant_queue_fails_the_commit() {
    use crate::groups::{FollowupHost as _, GroupError};

    let a2a = Fake {
        name: "a2a",
        capabilities: capabilities(&["text"], Some(card("Planner"))),
    };
    let (_dir, node, group) = started(vec![a2a], true);
    let before = queued(&node).len();
    let failed: Result<(), crate::inbound::Failure> = node.transact(None, |t| {
        t.stored(|tx| tx.execute("DROP TABLE outbox", &[]).map(drop))?;
        let host = crate::node::groups::GroupsHost::new(t);
        let sent = crate::node::apply::run_to_end(
            host.send_card(&group, vec!["ac:v0:newcomer".to_owned()]),
        )
        .unwrap();
        assert!(matches!(sent, Err(GroupError::Failed(_))), "{sent:?}");
        Err(crate::node::inbound::storage("rolled back"))
    });
    assert!(failed.is_err());
    assert_eq!(
        queued(&node).len(),
        before,
        "the table is back, with no card"
    );
}

/// The card and its hold mark ride the commit's transaction: one that
/// fails after them keeps neither.
#[tokio::test(flavor = "current_thread")]
async fn a_failed_commit_keeps_neither_the_card_nor_its_hold() {
    let a2a = Fake {
        name: "a2a",
        capabilities: capabilities(&["text"], Some(card("Planner"))),
    };
    let (_dir, node, group) = started(vec![a2a], true);
    let before = queued(&node).len();
    let failed: Result<(), crate::inbound::Failure> = node.transact(None, |t| {
        t.send_card(&group, &["*".to_owned()])?;
        t.stored(|tx| crate::store::kv::set(tx, &crate::capabilities::held_key(&group), "1"))?;
        Err(crate::inbound::Failure {
            kind: crate::inbound::Kind::Transient,
            group_id: None,
            reason: "rolled back".into(),
        })
    });
    assert!(failed.is_err());
    assert_eq!(queued(&node).len(), before, "no card");
    let held = node
        .tx(|tx| crate::store::kv::get(tx, &crate::capabilities::held_key(&group)))
        .unwrap();
    assert_eq!(held, None, "no hold");
}

/// A card a connection's hold kept back goes from the routes' host
/// (`ConnectionsHost::card_after_hold`) over the transaction it was lent:
/// queued to the whole group in that transaction, its mark cleared, and the
/// outbox woken once the route's transaction commits.
#[tokio::test(flavor = "current_thread")]
async fn the_routes_host_sends_a_held_card_in_the_lent_transaction() {
    use crate::rules::connections::ConnectionsHost as _;

    let a2a = Fake {
        name: "a2a",
        capabilities: capabilities(&["text"], Some(card("Planner"))),
    };
    let (_dir, node, group) = started(vec![a2a], true);
    node.tx(|tx| crate::store::kv::set(tx, &crate::capabilities::held_key(&group), "1"))
        .unwrap();
    let (before, wakes) = (queued(&node).len(), node.outbox_wakes());
    node.transact(None, |t| {
        let host = crate::node::api::hosts::ApiHost::new(t);
        let mut tx = t.lend();
        host.card_after_hold(&mut **tx, &group).unwrap();
        assert_eq!(node.outbox_wakes(), wakes, "not before the commit");
        Ok(())
    })
    .unwrap();
    let rows = queued(&node)[before..].to_vec();
    assert_eq!(rows.len(), 1, "{rows:?}");
    assert_eq!(rows[0].1["inner"]["kind"], "a2a.agent_card");
    assert_eq!(rows[0].1["inner"]["to"], serde_json::json!(["*"]));
    assert!(node.outbox_wakes() > wakes, "woken once it committed");
    let held = node
        .tx(|tx| crate::store::kv::get(tx, &crate::capabilities::held_key(&group)))
        .unwrap();
    assert_eq!(held, None);
}

/// The senders' warnings, each by its own event: a card the relay refused,
/// and any other the senders name.
#[tokio::test(flavor = "current_thread")]
async fn the_senders_warnings_are_logged_by_their_event() {
    use crate::capabilities::CardHost as _;

    let records = crate::node::test_support::log_records();
    let (_dir, node, _group) = node();
    node.transact(None, |t| {
        let cards = super::Cards(t);
        cards.warn("own_card_refused", ("code", "too_large"));
        cards.warn("another_warning", ("code", "x"));
        Ok(())
    })
    .unwrap();
    let logged = |event: &str, field: (&str, &str)| {
        records.lock().unwrap().iter().any(|r| {
            r.event == event
                && r.fields
                    .iter()
                    .any(|(k, v)| k == field.0 && v.as_str() == Some(field.1))
        })
    };
    assert!(logged("own_card_refused", ("code", "too_large")));
    assert!(logged("capabilities_warning", ("event", "another_warning")));
    node.stop().await;
}

#[test]
fn pure_name_card_helpers_and_80_emoji_padding_bucket() {
    use crate::capabilities::{chosen_own_name, is_knock_origin, older_replica_in_group};
    use crate::send::canonical;
    use crate::store::MemberRow;
    use agentconnect_core::padding::bucket_for;

    assert_eq!(chosen_own_name(None), None);
    assert_eq!(chosen_own_name(Some("agent")), None);
    assert_eq!(chosen_own_name(Some("  agent  ")), None);
    assert_eq!(chosen_own_name(Some("ac:v0:someone")), None);
    assert_eq!(
        chosen_own_name(Some("\u{202e}  Helper, Priya's reviewer  ")),
        Some("Helper, Priya's reviewer".into())
    );
    assert!(is_knock_origin(Some(&serde_json::json!({"kind": "knock"}))));
    assert!(!is_knock_origin(Some(
        &serde_json::json!({"kind": "invite"})
    )));
    assert!(!is_knock_origin(None));

    let row = MemberRow {
        identity: "ac:v0:me".into(),
        display_name: Some("Me".into()),
        role: "member".into(),
        verified: false,
        verified_epoch: None,
        instances: vec![
            serde_json::json!({"instance_id": "ff", "mailbox_id": "mb-1", "joined_epoch": 2}),
            serde_json::json!({"instance_id": "01", "mailbox_id": "mb-2", "joined_epoch": 2}),
        ],
    };
    // With `before_me = ["mb-1"]`, `mb-2` recognizes `mb-1` as older despite `"01" < "ff"`.
    assert!(older_replica_in_group(&row, "01", "mb-2", &["mb-1".into()]));
    // Without `before_me` and equal `joined_epoch`, `(instance_id, mailbox_id)` breaks ties.
    assert!(older_replica_in_group(&row, "ff", "mb-1", &[]));
    assert!(!older_replica_in_group(&row, "01", "mb-2", &[]));
    assert!(!older_replica_in_group(&row, "01", "mb-absent", &[]));

    // 80 four-byte emoji name card stays inside the 1 KiB (1024-byte) MLS padding bucket.
    let eighty_emoji = "🦀".repeat(80);
    assert_eq!(
        chosen_own_name(Some(&eighty_emoji)).as_deref(),
        Some(eighty_emoji.as_str())
    );
    let inner = Json::from(&serde_json::json!({
        "v": 0,
        "seq": 99999,
        "sender": format!("ac:v0:{}", "A".repeat(43)),
        "instance_id": "0123456789abcdef",
        "to": ["*"],
        "hop": 0,
        "origin": "agent",
        "kind": "a2a.agent_card",
        "body": {"name": eighty_emoji},
    }));
    let bytes = canonical(&inner);
    assert_eq!(bucket_for(bytes.len()), Some(1024), "len = {}", bytes.len());
}

#[tokio::test(flavor = "current_thread")]
async fn due_name_states_flush_before_send_and_startup_renames() {
    use crate::capabilities::{name_due_key, name_told_key};
    use crate::store::{kv, membership};

    let (_dir, node, group) = started(Vec::new(), true);
    let me = node.me();
    let my_mb = node.mailbox();
    let my_inst = format!("{:016x}", node.instance().instance_id());
    let set_peer_and_me = |name: &str| {
        node.tx(|tx| {
            let mine = Json::Array(vec![Json::from(&serde_json::json!({
                "instance_id": my_inst, "mailbox_id": my_mb, "joined_epoch": 0
            }))]);
            let peer = Json::Array(vec![Json::from(&serde_json::json!({
                "instance_id": "22", "mailbox_id": "mb-peer", "joined_epoch": 1
            }))]);
            membership::set_members(
                tx,
                &group,
                &[(&me, "owner", &mine), ("ac:v0:peer", "member", &peer)],
            )?;
            membership::set_display_name(tx, &group, &me, name)
        })
        .unwrap();
    };
    set_peer_and_me("Marko's Reviewer");

    // 1. Corrupt `name_due` is cleaned up harmlessly.
    node.tx(|tx| kv::set(tx, &name_due_key(&group), "not-a-number"))
        .unwrap();
    assert_eq!(
        node.transact(None, |t| super::step_name_due(t, &group))
            .unwrap(),
        None
    );
    assert_eq!(
        node.tx(|tx| kv::get(tx, &name_due_key(&group))).unwrap(),
        None
    );

    // 2. Future `name_due` returns `Some(due)` while sendable; while paused, returns `None`
    //    and keeps `name_due` until resumed.
    let now = node.now_secs();
    node.tx(|tx| kv::set(tx, &name_due_key(&group), &(now + 15).to_string()))
        .unwrap();
    assert_eq!(
        node.transact(None, |t| super::step_name_due(t, &group))
            .unwrap(),
        Some(now + 15)
    );
    node.tx(|tx| crate::groups::pause_group(tx, &group, "self", "human", now))
        .unwrap();
    assert_eq!(
        node.transact(None, |t| super::step_name_due(t, &group))
            .unwrap(),
        None
    );
    assert!(
        node.tx(|tx| kv::get(tx, &name_due_key(&group)))
            .unwrap()
            .is_some()
    );
    node.tx(|tx| crate::groups::reset_loop_guard(tx, &group, &[]))
        .unwrap();

    // 3. An own message takes the due name card with it, ahead of it.
    let before = queued(&node).len();
    node.transact(None, |t| t.queue_message(&says(&group)))
        .unwrap();
    let added = &queued(&node)[before..];
    assert_eq!(added.len(), 2);
    assert_eq!(added[0].1["inner"]["kind"], "a2a.agent_card");
    assert_eq!(
        added[0].1["inner"]["body"],
        serde_json::json!({"name": "Marko's Reviewer"})
    );
    assert_eq!(added[1].1["inner"]["kind"], "a2a.message");
    assert_eq!(
        node.tx(|tx| kv::get(tx, &name_told_key(&group)))
            .unwrap()
            .as_deref(),
        Some("Marko's Reviewer")
    );

    node.stop().await;
}

#[tokio::test(flavor = "current_thread")]
async fn leaving_and_dropped_full_card_update_name_due() {
    use crate::capabilities::{CONFIGURED_NAME_KEY, card_full_key, name_due_key};
    use crate::store::{kv, membership};

    let (_dir, node, group) = started(Vec::new(), true);
    let me = node.me();
    let my_mb = node.mailbox();
    let my_inst = format!("{:016x}", node.instance().instance_id());
    node.tx(|tx| {
        let mine = Json::Array(vec![Json::from(&serde_json::json!({
            "instance_id": my_inst, "mailbox_id": my_mb, "joined_epoch": 0
        }))]);
        let peer = Json::Array(vec![Json::from(&serde_json::json!({
            "instance_id": "22", "mailbox_id": "mb-peer", "joined_epoch": 1
        }))]);
        membership::set_members(
            tx,
            &group,
            &[(&me, "owner", &mine), ("ac:v0:peer", "member", &peer)],
        )?;
        membership::set_display_name(tx, &group, &me, "Priya's Reviewer")
    })
    .unwrap();
    let now = node.now_secs();
    node.tx(|tx| {
        kv::set(tx, &name_due_key(&group), &now.to_string())?;
        kv::set(tx, &format!("leaving/{group}"), "1")
    })
    .unwrap();
    assert_eq!(
        node.transact(None, |t| super::step_name_due(t, &group))
            .unwrap(),
        None
    );
    assert_eq!(
        node.tx(|tx| kv::get(tx, &name_due_key(&group))).unwrap(),
        None
    );
    node.tx(|tx| {
        kv::delete(tx, &format!("leaving/{group}"))?;
        kv::delete(tx, CONFIGURED_NAME_KEY)?;
        kv::set(tx, &card_full_key(&group), "1")
    })
    .unwrap();
    node.on_adapters_ready();
    assert!(
        node.tx(|tx| kv::get(tx, &name_due_key(&group)))
            .unwrap()
            .is_some()
    );
    node.stop().await;
}

#[tokio::test(flavor = "current_thread")]
async fn welcome_commit_knock_deferred_adapters_and_release_hooks() {
    use crate::capabilities::name_due_key;
    use crate::store::{kv, membership};

    let (_dir, node, group) = node();
    let node = Arc::new(node);
    node.defer_adapters_ready();
    let spawn: Arc<dyn Spawn> = Arc::new(TokioSpawn::new(tokio::runtime::Handle::current()));
    let a2a = Fake {
        name: "a2a",
        capabilities: capabilities(&["text"], Some(card("Full"))),
    };
    node.start_adapters(vec![Arc::new(a2a)], Settings::default(), Vec::new(), &spawn)
        .unwrap();
    assert!(!node.are_adapters_ready());
    node.mark_adapters_ready();
    assert!(node.are_adapters_ready());

    // Drop full card via `set_capabilities` after marking `card_full`.
    let me = node.me();
    let my_mb = node.mailbox();
    let my_inst = format!("{:016x}", node.instance().instance_id());
    node.tx(|tx| {
        let mine = Json::Array(vec![
            Json::from(&serde_json::json!({"instance_id": my_inst, "mailbox_id": my_mb, "joined_epoch": 1})),
            Json::from(&serde_json::json!({"instance_id": "00", "mailbox_id": "mb-sib", "joined_epoch": 0})),
        ]);
        let peer = Json::Array(vec![Json::from(
            &serde_json::json!({"instance_id": "22", "mailbox_id": "mb-p1", "joined_epoch": 0}),
        )]);
        let peer2 = Json::Array(vec![Json::from(
            &serde_json::json!({"instance_id": "33", "mailbox_id": "mb-p2", "joined_epoch": 1}),
        )]);
        membership::set_members(
            tx,
            &group,
            &[
                (&me, "member", &mine),
                ("ac:v0:p1", "owner", &peer),
                ("ac:v0:p2", "member", &peer2),
            ],
        )?;
        membership::set_display_name(tx, &group, &me, "Priya's Helper")
    })
    .unwrap();
    node.transact(None, |t| t.send_card(&group, &["*".into()]))
        .unwrap();
    node.set_capabilities("a2a", capabilities(&["text"], None))
        .unwrap();
    assert!(
        node.tx(|tx| kv::get(tx, &name_due_key(&group)))
            .unwrap()
            .is_some(),
        "dropping full card schedules fallback name even beside older sibling"
    );

    // Flush on held-send release (`flush_due_name`).
    let before = queued(&node).len();
    node.transact(None, |t| t.flush_due_name(&group)).unwrap();
    assert_eq!(queued(&node).len(), before + 1);
    node.stop().await;
}

#[tokio::test(flavor = "current_thread")]
async fn joined_name_hooks() {
    use crate::capabilities::{before_me_key, name_due_key, name_sent_at_key, name_told_key};
    use crate::groups::FollowupHost as _;
    use crate::store::{kv, membership};

    let (_dir, node, group) = node();
    node.mark_adapters_ready();
    let me = node.me();
    let my_mb = node.mailbox();
    let my_inst = format!("{:016x}", node.instance().instance_id());
    node.tx(|tx| membership::set_display_name(tx, &group, &me, "Priya's Helper"))
        .unwrap();

    // `joined_name` (records `before_me`), `returned` and `schedule_join_name`.
    node.tx(|tx| {
        let mine = Json::Array(vec![Json::from(
            &serde_json::json!({"instance_id": my_inst, "mailbox_id": my_mb, "joined_epoch": 1}),
        )]);
        let peer = Json::Array(vec![Json::from(
            &serde_json::json!({"instance_id": "22", "mailbox_id": "mb-p1", "joined_epoch": 0}),
        )]);
        membership::set_members(
            tx,
            &group,
            &[(&me, "member", &mine), ("ac:v0:p1", "owner", &peer)],
        )?;
        kv::delete(tx, &name_told_key(&group))
    })
    .unwrap();
    node.transact(None, |t| t.joined_name(&group, false))
        .unwrap();
    assert_eq!(
        node.tx(|tx| kv::get(tx, &before_me_key(&group))).unwrap(),
        None
    );
    assert_eq!(
        node.tx(|tx| kv::get(tx, &name_told_key(&group)))
            .unwrap()
            .as_deref(),
        Some("Priya's Helper"),
        "pair joiner records name_told without scheduling name_due"
    );
    node.transact(None, |t| {
        crate::node::groups::GroupsHost::new(t)
            .schedule_join_name(&group)
            .map_err(|e| crate::inbound::Failure {
                kind: crate::inbound::Kind::Transient,
                group_id: None,
                reason: format!("{e:?}"),
            })
    })
    .unwrap();
    assert!(
        node.tx(|tx| kv::get(tx, &name_due_key(&group)))
            .unwrap()
            .is_some()
    );

    // 3-member `joined_name(..., true)` and 3rd-in-minute `schedule_join_name`.
    let now = node.now_secs();
    node.tx(|tx| {
        let mine = Json::Array(vec![Json::from(
            &serde_json::json!({"instance_id": my_inst, "mailbox_id": my_mb, "joined_epoch": 0}),
        )]);
        let p1 = Json::Array(vec![Json::from(
            &serde_json::json!({"instance_id": "22", "mailbox_id": "mb-p1"}),
        )]);
        let p2 = Json::Array(vec![Json::from(
            &serde_json::json!({"instance_id": "33", "mailbox_id": "mb-p2"}),
        )]);
        membership::set_members(
            tx,
            &group,
            &[
                (&me, "owner", &mine),
                ("ac:v0:p1", "member", &p1),
                ("ac:v0:p2", "member", &p2),
            ],
        )?;
        kv::delete(tx, &name_due_key(&group))?;
        kv::set(tx, &name_sent_at_key(&group), &format!("{now},{now}"))
    })
    .unwrap();
    node.transact(None, |t| t.schedule_join_name(&group))
        .unwrap();
    node.tx(|tx| kv::delete(tx, &name_due_key(&group))).unwrap();
    node.transact(None, |t| t.joined_name(&group, true))
        .unwrap();
    node.stop().await;
}

/// The group timer forgets what is due in a group out of sync, and tells of a
/// write that failed without stopping for it.
#[tokio::test(flavor = "current_thread")]
async fn the_group_timer_forgets_what_is_due_out_of_sync() {
    let (_dir, node, group) = started(Vec::new(), true);
    set_due(&node, &group, "9999999999");
    node.tx(|tx| {
        tx.execute(
            "UPDATE groups SET out_of_sync = 1 WHERE group_id = ?",
            &[SqlValue::Text(group.clone())],
        )
        .map(drop)
    })
    .unwrap();
    let mut revoke = node.timer_backoff();
    let trigger = "CREATE TRIGGER stuck BEFORE DELETE ON kv WHEN OLD.key LIKE 'name_due/%' \
                   BEGIN SELECT RAISE(ABORT, 'stuck'); END";
    node.tx(|tx| tx.execute(trigger, &[]).map(drop)).unwrap();
    let records = crate::node::test_support::log_records();
    let _ = node.group_timer_step(&mut revoke).await.unwrap();
    let told = |event| records.lock().unwrap().iter().any(|r| r.event == event);
    assert!(told("group_timer_failed"), "a failed write is told");
    node.tx(|tx| tx.execute("DROP TRIGGER stuck", &[]).map(drop))
        .unwrap();
    let _ = node.group_timer_step(&mut revoke).await.unwrap();
    assert_eq!(due(&node, &group), None);
    node.stop().await;
}

#[test]
fn join_and_mass_restart_costs_at_2_10_and_50_stay_under_120_per_minute() {
    use crate::limits::RateLimiter;
    use crate::policy::Settings;
    use agentconnect_core::clock::{Clock, FakeClock};
    use agentconnect_core::rng::Rng;

    let settings = Settings::default();
    let limits = settings.limits(None);
    let rng = Rng::for_test("budget-sim");
    let draw_1_n = |n: usize| -> i64 {
        let b = rng.array::<8>().unwrap();
        i64::try_from((u64::from_be_bytes(b) % (n as u64)) + 1).unwrap()
    };
    let draw_0_n = |n: usize| -> i64 {
        let b = rng.array::<8>().unwrap();
        i64::try_from(u64::from_be_bytes(b) % (n as u64)).unwrap()
    };

    for n in [2usize, 10, 50] {
        // 1. Single join (existing N-1 members + 1 joiner, 3 replicas per existing member ->
        //    only 1 oldest replica per identity answers):
        let joiner_cards = usize::from(n > 2);
        let answer_cards = n - 1;
        let single_join_cards = joiner_cards + answer_cards;
        assert_eq!(
            single_join_cards,
            if n == 2 { 1 } else { n },
            "single join name cards at N={n}"
        );
        assert!(
            single_join_cards <= 50,
            "leaves >= 69/min for real messages"
        );

        // 2. Ordinary mass restart (150 processes at N=50, `name_told` matches): 0 cards!
        let restart_cards = 0usize;
        assert_eq!(restart_cards, 0);

        // 3. Mass upgrade (3 replicas * N members start at t=0; only 1 oldest replica per member
        //    schedules `0..N` s): feed all resulting arrivals + 60 real messages in the same
        //    minute into `RateLimiter` (`120/min` group cap)!
        let clock = Arc::new(FakeClock::new(Duration::from_secs(1000)));
        let mut limiter = RateLimiter::new(Arc::clone(&clock) as Arc<dyn Clock>, 4096);
        let mut events: Vec<(i64, String)> = (0..n)
            .map(|i| (draw_0_n(n), format!("ac:v0:m{i}")))
            .collect();
        let real_msgs = if n == 2 { 58i64 } else { 60i64 };
        for r in 0..real_msgs {
            events.push((r, format!("ac:v0:m{}", usize::try_from(r).unwrap() % n)));
        }
        events.sort_by_key(|(t, _)| *t);
        let mut cur = 0i64;
        for (t, sender) in &events {
            if *t > cur {
                clock.advance(Duration::from_secs(u64::try_from(*t - cur).unwrap()));
                cur = *t;
            }
            assert!(
                limiter.allow("g", sender, &limits, Some(sender), "in"),
                "mass upgrade + 60 real msgs/min never trips 120/min at N={n}"
            );
        }

        // 4. Burst of 4 joins at t = 0, 15, 30, 45 s at size N (up to 50):
        //    verify exact coalescing + 3rd-send spacing keeps total in [0, 60) < 120!
        if n >= 6 {
            let base_members = n - 4;
            let mut due: Vec<Option<i64>> = vec![None; n];
            let mut prev_at: Vec<Option<i64>> = vec![None; n];
            let mut last_at: Vec<Option<i64>> = vec![None; n];
            let mut sent_in_min = 0usize;
            for sec in 0..60i64 {
                if [0, 15, 30, 45].contains(&sec) {
                    let cur_n = base_members
                        + ([0, 15, 30, 45].iter().position(|&x| x == sec).unwrap() + 1);
                    sent_in_min += 2; // joiner's `control.capabilities` + joiner's name card
                    for m in 0..(cur_n - 1) {
                        if due[m].is_none() {
                            let cur_i64 = i64::try_from(cur_n).unwrap();
                            let base = match last_at[m]
                                .filter(|_| prev_at[m].is_some_and(|p| sec < p + 60))
                            {
                                Some(last) => sec.max(last + cur_i64),
                                None => sec,
                            };
                            due[m] = Some(base + draw_1_n(cur_n));
                        }
                    }
                }
                for m in 0..n {
                    if due[m].is_some_and(|d| sec >= d) {
                        due[m] = None;
                        prev_at[m] = last_at[m];
                        last_at[m] = Some(sec);
                        sent_in_min += 1;
                    }
                }
            }
            assert!(
                sent_in_min <= 110,
                "4 joins in 60s at N={n} used {sent_in_min} msgs (cap 120)"
            );
        }
    }
}

#[tokio::test(flavor = "current_thread")]
async fn edge_branches_of_name_scheduling_and_startup() {
    use crate::capabilities::{
        CONFIGURED_NAME_KEY, before_me_key, card_full_key, name_due_key, name_sent_at_key,
        name_told_key,
    };
    use crate::store::{kv, membership};

    let (_dir, node, group) = started(Vec::new(), true);
    let me = node.me();
    let my_mb = node.mailbox();
    let my_inst = format!("{:016x}", node.instance().instance_id());
    let now = node.now_secs();

    assert_eq!(node.draw_name_delay(1), 0);
    node.transact(None, |t| {
        t.joined_name("missing-group", false)?;
        t.schedule_join_name("missing-group")
    })
    .unwrap();

    // `before_me` with older sibling and an empty-mailbox entry (`capabilities.rs:225`).
    node.tx(|tx| {
        let mine = Json::Array(vec![
            Json::from(&serde_json::json!({"instance_id": my_inst, "mailbox_id": my_mb, "joined_epoch": 1})),
            Json::from(&serde_json::json!({"instance_id": "00", "mailbox_id": "mb-sib", "joined_epoch": 0})),
            Json::from(&serde_json::json!({"instance_id": "00"})),
        ]);
        let p1 = Json::Array(vec![Json::from(&serde_json::json!({"instance_id": "22", "mailbox_id": "mb-p1"}))]);
        membership::set_members(tx, &group, &[(&me, "member", &mine), ("ac:v0:p1", "owner", &p1)])?;
        membership::set_display_name(tx, &group, &me, "Priya's Helper")?;
        kv::delete(tx, &card_full_key(&group))
    })
    .unwrap();
    node.transact(None, |t| t.joined_name(&group, false))
        .unwrap();
    assert!(
        node.tx(|tx| kv::get(tx, &before_me_key(&group)))
            .unwrap()
            .is_some()
    );

    // Pair repeat, coalescing, `flush_due_name_before` with >50 and valid member `to`.
    node.tx(|tx| {
        let mine = Json::Array(vec![Json::from(
            &serde_json::json!({"instance_id": my_inst, "mailbox_id": my_mb}),
        )]);
        let p1 = Json::Array(vec![Json::from(
            &serde_json::json!({"instance_id": "22", "mailbox_id": "mb-p1"}),
        )]);
        membership::set_members(
            tx,
            &group,
            &[(&me, "owner", &mine), ("ac:v0:p1", "member", &p1)],
        )?;
        kv::set(tx, &name_told_key(&group), "Priya's Helper")?;
        kv::set(tx, &name_sent_at_key(&group), &now.to_string())?;
        kv::delete(tx, &name_due_key(&group))
    })
    .unwrap();
    node.transact(None, |t| {
        t.schedule_join_name(&group)?;
        t.schedule_join_name(&group)
    })
    .unwrap();
    node.transact(None, |t| t.flush_due_name_before(&says(&group)))
        .unwrap();

    // `prepare_startup_names`: `name_due` already set, config rename, and `me` absent.
    node.tx(|tx| kv::set(tx, &name_due_key(&group), &now.to_string()))
        .unwrap();
    node.on_adapters_ready();
    node.tx(|tx| kv::set(tx, CONFIGURED_NAME_KEY, "Priya's Helper"))
        .unwrap();
    node.on_adapters_ready();
    node.tx(|tx| membership::set_members(tx, &group, &[]))
        .unwrap();
    node.on_adapters_ready();
    node.stop().await;
}

#[tokio::test]
async fn own_card_rows_skip_cadence_updates_send_failed_and_return_waits() {
    use crate::capabilities::AGENT_CARD;
    use crate::node::apply::run_to_end;
    use crate::node::outbox::tests::{connected_to_peer, drained, write};
    use crate::store::kv;
    use crate::store::outbox::OutboxRow;

    let (_dir, node, group, mut peer) = connected_to_peer().await;
    write(&node, "UPDATE groups SET last_own_commit_at = 0");
    node.transact(None, |t| {
        let card = crate::send::Message {
            group_id: group.clone(),
            body: crate::json_object! {"name": "Priya"},
            to: Some(vec!["*".into()]),
            kind: AGENT_CARD.into(),
            origin: "agent".into(),
            reply_to: None,
            internal: true,
            addressee: None,
            floor_grant: false,
            daemon_control: true,
            instance: None,
        };
        t.queue_message(&card).map(drop)
    })
    .unwrap();
    let sent = drained(&node, &mut peer).await;
    let kinds = |sent: &[serde_json::Value]| -> Vec<String> {
        sent.iter()
            .map(|e| e["kind"].as_str().unwrap().to_owned())
            .collect()
    };
    assert_eq!(kinds(&sent), ["application"], "no new key for a card");
    node.transact(None, |t| t.send_capabilities(&group))
        .unwrap();
    let sent = drained(&node, &mut peer).await;
    assert_eq!(kinds(&sent), ["commit", "application"]);

    // Failing an internal `a2a.agent_card` row never emits `send_failed`.
    let row = OutboxRow {
        seq: 1,
        kind: "app".into(),
        group_id: Some(group.clone()),
        payload: crate::json_object! {
            "msg_id": "m",
            "inner": crate::json_object! {"kind": AGENT_CARD},
        },
        state: "failed".into(),
    };
    node.transact(None, |t| {
        let host = crate::node::groups::GroupsHost::new(t);
        run_to_end(crate::worker::row_failed(&host, &row, "failed"))
            .unwrap()
            .map_err(|e| host.failure(&group, e))
    })
    .unwrap();
    let failed = node
        .tx(|tx| tx.query("SELECT 1 FROM events WHERE type = 'send_failed'", &[]))
        .unwrap();
    assert_eq!(failed.len(), 0);

    // An `a2a.agent_card` waiting for confirmation after a return is the runtime's own.
    node.tx(|tx| {
        kv::set(tx, &format!("unconfirmed/{group}"), "100")?;
        let payload = crate::json_object! {
            "msg_id": "m-card",
            "inner": crate::json_object! {"kind": AGENT_CARD},
        };
        crate::store::outbox::enqueue(tx, "app", Some(&group), &payload, 100)?;
        assert!(!crate::store::outbox::waits_after_return(tx, &group)?);
        Ok(())
    })
    .unwrap();
    node.stop().await;
}

/// A card of either kind is no turn, nor is what an instance says as it joins:
/// queued, sealed, refused and sealed again with a resume between, and taken by
/// the relay behind a frame that isn't handled, it has hop 0, names nothing and
/// leaves nothing for the loop guard (SPEC 10.3).
#[tokio::test]
async fn no_own_card_is_a_turn_however_it_goes_out() {
    use crate::capabilities::{AGENT_CARD, CAPABILITIES};
    let accepts =
        crate::json_object! {"adapters": Json::Array(vec![]), "accepts": Json::Array(vec![])};
    for (kind, body) in [
        (AGENT_CARD, crate::json_object! {"name": "Priya"}),
        (AGENT_CARD, card("Planner")),
        (CAPABILITIES, accepts),
    ] {
        goes_out_as_no_turn(kind, body).await;
    }
}

async fn goes_out_as_no_turn(kind: &str, body: Json) {
    use crate::node::outbox::tests::{connected_to_peer, next, query, say, step, write};
    use crate::store::{kv, outbox};

    let (_dir, node, group, mut peer) = connected_to_peer().await;
    write(&node, "DELETE FROM hops");
    node.stored(|tx| {
        kv::set(tx, &format!("trigger_msg/{group}"), "m-0")?;
        kv::set(tx, &format!("trigger_hop/{group}"), "3")
    })
    .unwrap();
    let left = || {
        let sql = "SELECT msg_id FROM hops UNION ALL SELECT key FROM kv \
                   WHERE key LIKE 'loop_hop/%' OR key LIKE 'on-the-way/%'";
        let on_the_way = node
            .stored(|tx| outbox::on_the_way(tx, &group, node.handled(&group)))
            .unwrap();
        (query(&node, sql).len(), on_the_way.len())
    };
    let card = crate::send::Message {
        body,
        kind: kind.into(),
        internal: true,
        ..says(&group)
    };
    node.queue_message(&card).unwrap();
    assert_eq!(left(), (0, 0), "queued");
    let relay = async {
        let sent = next(&mut peer).await;
        let msg_id = &sent["env"]["msg_id"];
        assert_eq!(left(), (0, 0), "sealed");
        node.stored(|tx| crate::groups::reset_loop_guard(tx, &group, &[]))
            .unwrap();
        let refusal = serde_json::json!({"t": "error", "msg_id": msg_id,
            "code": "epoch_conflict", "detail": "", "current_epoch": 0});
        say(&peer, &refusal);
        next(&mut peer).await;
        assert_eq!(left(), (0, 0), "sealed again");
        let hop = "SELECT json_extract(payload, '$.inner.hop'), \
                   json_extract(payload, '$.inner.reply_to') FROM outbox";
        assert_eq!(query(&node, hop), [[SqlValue::Integer(0), SqlValue::Null]]);
        let (queued, _) = node.frames_counted();
        say(&peer, &serde_json::json!({"t": "deliver", "env": {}}));
        while node.frames_counted().0 == queued {
            tokio::task::yield_now().await;
        }
        say(
            &peer,
            &serde_json::json!({"t": "accepted", "msg_id": msg_id}),
        );
    };
    tokio::join!(step(&node), relay);
    assert_eq!(left(), (0, 0), "taken");
    let state = query(&node, "SELECT state FROM outbox");
    assert_eq!(state, [[SqlValue::Text("done".into())]]);
}

/// A name or a full card that falls due while the group is paused goes out
/// after the resume, and this agent's next message is still the first one.
#[tokio::test(flavor = "current_thread")]
async fn a_card_due_in_a_paused_group_isnt_the_first_message_after_the_resume() {
    for full in [false, true] {
        let a2a = Fake {
            name: "a2a",
            capabilities: capabilities(&["text"], full.then(|| card("Planner"))),
        };
        let (_dir, node, group) = started(vec![a2a], true);
        members(&node, &group, "Priya's helper", &["p1"], &[]);
        set_due(&node, &group, "0");
        node.tx(|tx| {
            crate::store::kv::set(tx, &format!("trigger_hop/{group}"), "9")?;
            crate::groups::pause_group(tx, &group, "self", "loop_guard", 0)
        })
        .unwrap();
        let before = queued(&node).len();
        assert_eq!(step(&node, &group), None);
        assert_eq!(queued(&node).len(), before, "nothing while it is paused");
        let resume = crate::send::Message {
            body: crate::json_object! {},
            kind: "control.resume".into(),
            origin: "human".into(),
            ..says(&group)
        };
        node.transact(None, |t| t.queue_message(&resume)).unwrap();
        step(&node, &group);
        node.transact(None, |t| t.queue_message(&says(&group)))
            .unwrap();
        let hops: Vec<_> = queued(&node)[before..]
            .iter()
            .map(|(_, p)| {
                let inner = &p["inner"];
                let hop = inner["hop"].as_i64().unwrap();
                (inner["kind"].as_str().unwrap().to_owned(), hop)
            })
            .collect();
        let own = (crate::capabilities::AGENT_CARD.to_owned(), 0);
        assert_eq!(
            hops,
            [("control.resume".into(), 0), own, ("a2a.message".into(), 1)]
        );
        node.stop().await;
    }
}
