use std::sync::Arc;
use std::time::Duration;

use serde_json::Value;

use super::super::{Access, Peer};
use crate::delivery::{Adapter, Handover, Settings, View};
use crate::emit::Event;
use crate::errors::ApiError;
use crate::node::test_support::{Native, node, query};
use crate::platform::{FakeClock, Spawn, SqlValue, TokioSpawn, TokioTimer};
use crate::pyjson::Json;
use crate::tokens::HumanDigest;

/// An adapter that is only registered: nothing is handed to it.
struct Stub {
    name: &'static str,
    restricted: bool,
}

impl Adapter for Stub {
    fn name(&self) -> &str {
        self.name
    }
    fn restricted(&self) -> bool {
        self.restricted
    }
    fn deliver(&self, _: &View, _: &Json) -> Handover {
        pending()
    }
    fn on_event(&self, _: Option<&View>, _: &Event) -> Handover {
        pending()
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

fn pending() -> Handover {
    Handover {
        outcome: Box::pin(std::future::pending()),
        stopped: Box::pin(async {}),
    }
}

const SETTINGS: Settings = Settings {
    timeout: Duration::from_secs(10),
    retry_base: Duration::from_secs(1),
    retry_cap: Duration::from_secs(4),
    cancel_grace: Duration::from_secs(5),
};

/// The vectors' runtime: `a2a`, `webhook` and `tier-webhook` (a restricted
/// tier's endpoint), in that order.
const REGISTERED: [(&str, bool); 3] = [("a2a", false), ("webhook", false), ("tier-webhook", true)];

/// A node at `now`, its adapters started with the config's list `config`.
fn started(now: i64, config: &[String]) -> (tempfile::TempDir, Arc<Native>, String) {
    let clock = Arc::new(FakeClock::new(Duration::from_secs(
        u64::try_from(now).unwrap(),
    )));
    let (dir, node, group) = crate::node::test_support::node_on(clock, Arc::new(TokioTimer));
    let node = Arc::new(node);
    let spawn: Arc<dyn Spawn> = Arc::new(TokioSpawn::new(tokio::runtime::Handle::current()));
    let adapters = REGISTERED
        .iter()
        .map(|&(name, restricted)| Arc::new(Stub { name, restricted }) as Arc<dyn Adapter>)
        .collect();
    node.start_adapters(adapters, SETTINGS, config.to_vec(), &spawn)
        .unwrap();
    (dir, node, group)
}

fn human_token() -> HumanDigest {
    HumanDigest::for_tests("human token")
}

fn body(text: &str) -> Json {
    crate::pyjson::loads(text.as_bytes(), 64).unwrap()
}

fn cell(v: &SqlValue) -> Value {
    match v {
        SqlValue::Null => Value::Null,
        SqlValue::Text(s) => Value::String(s.clone()),
        SqlValue::Integer(n) => Value::from(*n),
        other => panic!("a column this route doesn't write: {other:?}"),
    }
}

fn rows(node: &Native, sql: &str) -> Value {
    Value::Array(
        query(node, sql)
            .iter()
            .map(|r| Value::Array(r.iter().map(cell).collect()))
            .collect(),
    )
}

/// What the vectors record after each step.
fn state(node: &Native) -> Value {
    let held = query(
        node,
        "SELECT value FROM kv WHERE key = 'delivery/unavailable'",
    );
    serde_json::json!({
        "adapters": rows(
            node,
            "SELECT group_id, adapters FROM groups \
             WHERE group_id IN ('gA', 'gH', 'gT', 'gL') ORDER BY group_id",
        ),
        "held": held.first().map_or(Value::Null, |r| cell(&r[0])),
        "events": rows(
            node,
            "SELECT group_id, type, data, at, event_id, agent_seq IS NOT NULL, \
             restricted_seq IS NOT NULL FROM events \
             WHERE type IN ('adapter_available', 'adapter_unavailable') ORDER BY seq",
        ),
    })
}

fn sql_value(v: &Value) -> SqlValue {
    match v {
        Value::Null => SqlValue::Null,
        Value::Number(n) => SqlValue::Integer(n.as_i64().unwrap()),
        Value::String(s) => SqlValue::Text(s.clone()),
        other => panic!("a parameter the seed doesn't use: {other}"),
    }
}

fn answer(got: Result<Json, ApiError>) -> Value {
    match got {
        Ok(json) => serde_json::json!({ "ok": Value::from(&json) }),
        Err(e) => serde_json::json!({"status": e.status, "code": e.code, "message": e.message}),
    }
}

fn seed(node: &Native, sql: &Value) {
    node.tx(|tx| {
        for s in sql.as_array().unwrap() {
            let params: Vec<SqlValue> = s[1].as_array().unwrap().iter().map(sql_value).collect();
            tx.execute(s[0].as_str().unwrap(), &params)?;
        }
        Ok(())
    })
    .unwrap();
}

/// The group's pinned adapters, as stored.
fn pinned(node: &Native, group: &str) -> Value {
    rows(
        node,
        &format!("SELECT adapters FROM groups WHERE group_id = '{group}'"),
    )
}

/// The route answers and stores as the Python's
/// (`runtime-adapters-route.json`), one call after another, in each run:
/// each call's answer or refusal, and after it the groups' pinned adapters,
/// the held groups and the held check's events.
#[tokio::test]
async fn the_route_answers_and_stores_as_the_pythons() {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../testdata/runtime-adapters-route.json"
    );
    let text = std::fs::read_to_string(path).unwrap();
    let v: Value = serde_json::from_str(&text).unwrap();
    // The bodies as written: a list's names are checked in order.
    let ordered = crate::pyjson::loads(text.as_bytes(), 64).unwrap();
    let Some(Json::Array(ordered_runs)) = ordered.get("runs") else {
        panic!("no runs")
    };
    let proof = human_token();
    let human = proof.admit("human token").unwrap();
    let (mut pinned_ok, mut refused, mut events) = (0, 0, 0);
    for (r, (run, ordered_run)) in v["runs"]
        .as_array()
        .unwrap()
        .iter()
        .zip(ordered_runs)
        .enumerate()
    {
        let config: Vec<String> = serde_json::from_value(run["config"].clone()).unwrap();
        let (_dir, node, _) = started(run["now"].as_i64().unwrap(), &config);
        // The fixture's own group, which the vectors' store doesn't have, was
        // checked as the adapters started.
        for sql in [
            "DELETE FROM events WHERE type = 'adapter_unavailable'",
            "DELETE FROM kv WHERE key = 'delivery/unavailable'",
        ] {
            node.tx(|tx| tx.execute(sql, &[]).map(drop)).unwrap();
        }
        seed(&node, &run["seed_sql"]);
        let Some(Json::Array(ordered_steps)) = ordered_run.get("steps") else {
            panic!("no steps")
        };
        for (i, (step, ordered_step)) in run["steps"]
            .as_array()
            .unwrap()
            .iter()
            .zip(ordered_steps)
            .enumerate()
        {
            let g = step["group_id"].as_str().unwrap();
            let at = format!("run {r} step {i}: {g} {}", step["body"]);
            let got = answer(node.set_adapters(&human, g, ordered_step.get("body").unwrap()));
            assert_eq!(got, step["answer"], "{at}");
            if got.get("status").is_some() {
                refused += 1;
            } else {
                pinned_ok += 1;
            }
            let after = state(&node);
            assert_eq!(after, step["state"], "{at}");
            events = events.max(after["events"].as_array().unwrap().len());
        }
        node.stop().await;
    }
    assert!(
        pinned_ok > 8 && refused > 20 && events > 3,
        "{pinned_ok} pinned, {refused} refused, {events} events"
    );
}

/// A change wakes the delivery workers and the events worker once it
/// commits; a refusal wakes neither.
#[tokio::test]
async fn a_change_wakes_the_workers_and_a_refusal_doesnt() {
    let (_dir, node, group) = started(0, &["a2a".into()]);
    let proof = human_token();
    let human = proof.admit("human token").unwrap();
    let wakes = (node.delivery_wakes(), node.event_wakes());
    node.set_adapters(&human, &group, &body(r#"{"adapters": ["sse"]}"#))
        .unwrap_err();
    assert_eq!(
        (node.delivery_wakes(), node.event_wakes()),
        wakes,
        "refused"
    );
    node.set_adapters(&human, &group, &body(r#"{"adapters": ["webhook"]}"#))
        .unwrap();
    assert!(node.delivery_wakes() > wakes.0, "the deliveries woken");
    assert!(node.event_wakes() > wakes.1, "the events woken");
    node.stop().await;
}

/// A pin and its removal are logged by the group's tag and whether a list
/// is pinned: never the adapters' names.
#[tokio::test]
async fn a_pin_is_logged_by_the_groups_tag_and_whether_it_pins() {
    let records = crate::node::test_support::log_records();
    let (_dir, node, group) = started(0, &["a2a".into()]);
    let tag = crate::log::hid_str(Some(&group));
    let proof = human_token();
    let human = proof.admit("human token").unwrap();
    node.set_adapters(&human, &group, &body(r#"{"adapters": ["webhook"]}"#))
        .unwrap();
    // A refusal pins nothing, so says nothing.
    node.set_adapters(&human, &group, &body(r#"{"adapters": ["sse"]}"#))
        .unwrap_err();
    node.set_adapters(&human, &group, &body(r#"{"adapters": null}"#))
        .unwrap();
    let logged: Vec<_> = records
        .lock()
        .unwrap()
        .iter()
        .filter(|r| r.event == "group_adapters_set")
        .filter(|r| r.fields.iter().any(|(k, v)| k == "group" && *v == tag))
        .map(|r| (r.level, r.fields.clone()))
        .collect();
    let line = |pinned: bool| {
        (
            tracing::Level::INFO,
            vec![
                ("group".to_owned(), Value::String(tag.clone())),
                ("pinned".to_owned(), Value::Bool(pinned)),
            ],
        )
    };
    assert_eq!(logged, [line(true), line(false)]);
    node.stop().await;
}

/// A store that fails after the pin was written answers 500 and keeps
/// nothing: the pin, the held groups and the event roll back with the
/// route's one transaction, and nobody is woken.
#[tokio::test]
async fn a_store_that_fails_after_the_pin_keeps_nothing() {
    let (_dir, node, group) = started(0, &["gone".into()]);
    let proof = human_token();
    let human = proof.admit("human token").unwrap();
    node.set_adapters(&human, &group, &body(r#"{"adapters": ["webhook"]}"#))
        .unwrap();
    let before = (pinned(&node, &group), state(&node));
    // Following the config again holds the group: the held check's write
    // fails after the pin was written.
    node.tx(|tx| {
        tx.execute(
            "CREATE TRIGGER spoil BEFORE INSERT ON kv WHEN NEW.key = 'delivery/unavailable' \
             BEGIN SELECT RAISE(ABORT, 'spoilt'); END",
            &[],
        )
        .map(drop)
    })
    .unwrap();
    let wakes = (node.delivery_wakes(), node.event_wakes());
    let refused = node
        .set_adapters(&human, &group, &body(r#"{"adapters": null}"#))
        .unwrap_err();
    assert_eq!((refused.status, refused.code.as_str()), (500, "internal"));
    assert_eq!((pinned(&node, &group), state(&node)), before, "rolled back");
    assert_eq!(
        (node.delivery_wakes(), node.event_wakes()),
        wakes,
        "nobody woken"
    );
    node.stop().await;
}

/// Before the host started its adapters the node can't check a list
/// against them: the route answers 500 and pins nothing.
#[tokio::test]
async fn before_the_adapters_start_nothing_is_pinned() {
    let (_dir, node, group) = node();
    let proof = human_token();
    let human = proof.admit("human token").unwrap();
    let before = pinned(&node, &group);
    for text in [r#"{"adapters": ["a2a"]}"#, r#"{"adapters": null}"#] {
        let refused = node.set_adapters(&human, &group, &body(text)).unwrap_err();
        assert_eq!((refused.status, refused.code.as_str()), (500, "internal"));
    }
    assert_eq!(pinned(&node, &group), before);
}

/// A store the route can't read answers 500.
#[tokio::test]
async fn a_store_the_route_cant_read_answers_500() {
    let (_dir, node, group) = started(0, &["a2a".into()]);
    let proof = human_token();
    let human = proof.admit("human token").unwrap();
    node.tx(|tx| tx.execute("DROP TABLE groups", &[]).map(drop))
        .unwrap();
    let refused = node
        .set_adapters(&human, &group, &body(r#"{"adapters": null}"#))
        .unwrap_err();
    assert_eq!((refused.status, refused.code.as_str()), (500, "internal"));
    node.stop().await;
}

/// Only the human reaches the route: the agent's token isn't admitted to
/// a human route, so it has no [`Human`](crate::tokens::Human) to call it
/// with (and a call without one doesn't compile: the method's doc test).
#[tokio::test]
async fn the_agents_token_cant_reach_the_route() {
    let (dir, node, _) = node();
    let agent = std::fs::read_to_string(dir.path().join(crate::tokens::API_TOKEN_FILE)).unwrap();
    let presented = crate::tokens::Presented::new(agent.trim().to_owned());
    let access = Access {
        human: true,
        restricted: false,
    };
    let peer = Peer {
        restricted_socket: false,
        human_allowed: true,
        restricted_allowed: false,
    };
    let refused = node.admit(Some(&presented), access, peer).unwrap_err();
    assert_eq!((refused.status, refused.code.as_str()), (403, "human_only"));
}
