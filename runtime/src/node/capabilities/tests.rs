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
        answers: true,
    }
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
