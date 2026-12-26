//! Creating a group through the node's route, over the fixture data
//! directory.

use std::time::Duration;

use serde_json::{Value, json};

use super::*;
use crate::node::test_support::{
    Native, let_core_delete, node, node_on, query, refuse_core_delete,
};
use crate::platform::{FakeClock, ManualTimer, SqlValue};
use crate::tokens::HumanDigest;

const TOKEN: &str = "human token";

fn body(v: &Value) -> Json {
    Json::from(v)
}

/// The fixture node, past its seeded random source's first group id: that
/// is the fixture's own group's, so a create there would collide.
fn fresh() -> (tempfile::TempDir, Native) {
    let (dir, node, _group) = node();
    {
        let databases = node.databases().unwrap();
        let client = databases.client().lock().unwrap();
        assert!(client.create_group("", "").is_err(), "the fixture's id");
    }
    (dir, node)
}

fn core_policy(node: &Native, group_id: &str) -> Option<Value> {
    let databases = node.databases().unwrap();
    let client = databases.client().lock().unwrap();
    let gid = agentconnect_core::encoding::b64_decode(group_id, "group_id").unwrap();
    let group = client.load_group(&gid).unwrap()?;
    Some(serde_json::from_slice(&group.policy().unwrap().to_json().unwrap()).unwrap())
}

fn texts(rows: &[Vec<SqlValue>]) -> Vec<Vec<String>> {
    rows.iter()
        .map(|r| {
            r.iter()
                .map(|v| match v {
                    SqlValue::Text(t) => t.clone(),
                    SqlValue::Integer(n) => n.to_string(),
                    other => format!("{other:?}"),
                })
                .collect()
        })
        .collect()
}

/// The human creates a group: the core holds it with the defaults, and the
/// store records it (active, the config's adapter, this identity a member
/// under its display name), with the relay's `group.create` frame queued.
#[tokio::test]
async fn a_created_group_is_in_the_core_and_recorded() {
    let (_dir, node) = fresh();
    let proof = HumanDigest::for_tests(TOKEN);
    let human = Caller::Human(proof.admit(TOKEN).unwrap());
    let answer = node
        .create_group(&human, &body(&json!({"name": "Ops", "purpose": "deploys"})))
        .unwrap();
    let group_id = Value::from(&answer)["group_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let policy = core_policy(&node, &group_id).expect("the core holds it");
    assert_eq!(policy["owner"], node.me());
    let row = query(
        &node,
        &format!("SELECT name, purpose, status FROM groups WHERE group_id = '{group_id}'"),
    );
    assert_eq!(texts(&row), [["Ops", "deploys", "active"]]);
    let me = query(
        &node,
        &format!(
            "SELECT identity FROM members WHERE group_id = '{group_id}' AND identity = '{}'",
            node.me()
        ),
    );
    assert_eq!(me.len(), 1, "refreshed from the core");
    let frames = query(&node, "SELECT payload FROM outbox WHERE kind = 'frame'");
    assert!(
        frames.iter().any(|r| matches!(&r[0],
            SqlValue::Text(t) if t.contains("group.create") && t.contains(&group_id))),
        "the frame: {frames:?}"
    );
}

/// A created group has what the Python's `_refresh` gives it: its creator,
/// which a later rejoin is checked against (SPEC 9.1), and a floor row that
/// nobody holds.
#[tokio::test]
async fn a_created_group_keeps_its_creator_and_a_floor_row() {
    let (_dir, node) = fresh();
    let proof = HumanDigest::for_tests(TOKEN);
    let human = Caller::Human(proof.admit(TOKEN).unwrap());
    let answer = node
        .create_group(&human, &body(&json!({"name": "Ops"})))
        .unwrap();
    let group_id = Value::from(&answer)["group_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let creator = query(
        &node,
        &format!("SELECT value FROM kv WHERE key = 'group_creator/{group_id}'"),
    );
    assert_eq!(texts(&creator), [[node.me()]]);
    let floor = query(
        &node,
        &format!("SELECT holder FROM floor_state WHERE group_id = '{group_id}'"),
    );
    assert_eq!(floor, [[SqlValue::Null]]);
}

/// The policy asked for is set in the first epoch: the human's fields, the
/// agent's `require_verified` only; anything more from the agent, or
/// succession at creation, is refused, and the core holds nothing new.
#[tokio::test]
async fn the_policy_asked_for_is_set_at_creation() {
    let (_dir, node) = fresh();
    let proof = HumanDigest::for_tests(TOKEN);
    let human = Caller::Human(proof.admit(TOKEN).unwrap());
    let moderated = node
        .create_group(
            &human,
            &body(&json!({"name": "g", "policy": {"floor": "moderated"}})),
        )
        .unwrap();
    let id = Value::from(&moderated)["group_id"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_eq!(core_policy(&node, &id).unwrap()["floor"], "moderated");
    let verified = node
        .create_group(
            &Caller::Agent,
            &body(&json!({"name": "g", "policy": {"require_verified": true}})),
        )
        .unwrap();
    let id = Value::from(&verified)["group_id"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_eq!(core_policy(&node, &id).unwrap()["require_verified"], true);
    for (caller, b, want) in [
        (
            &Caller::Agent,
            json!({"name": "g", "policy": {"floor": "moderated"}}),
            (403, "human_only"),
        ),
        (
            &human,
            json!({"name": "g", "policy": {"succession": {"quorum": 1}}}),
            (400, "bad_request"),
        ),
    ] {
        let refused = node.create_group(caller, &body(&b)).unwrap_err();
        assert_eq!((refused.status, refused.code.as_str()), want, "{b}");
    }
}

/// A name or purpose the core refuses for a group (too long, or not text)
/// is the caller's `400 bad_request`, in the core's words, and nothing is
/// made or recorded.
#[tokio::test]
async fn a_name_or_purpose_the_core_refuses_is_a_bad_request() {
    let (_dir, node) = fresh();
    let proof = HumanDigest::for_tests(TOKEN);
    let human = Caller::Human(proof.admit(TOKEN).unwrap());
    let groups_before = query(&node, "SELECT COUNT(*) FROM groups");
    let long = "n".repeat(agentconnect_core::policy::MAX_NAME_CHARS + 1);
    for (b, why) in [
        (json!({"name": long}), "group name too long"),
        (json!({"name": "g", "purpose": "a\u{1}b"}), "purpose text"),
        (
            json!({"name": long, "policy": {"floor": "moderated"}}),
            "group name too long",
        ),
    ] {
        super::MADE.with(|m| *m.borrow_mut() = None);
        let refused = node.create_group(&human, &body(&b)).unwrap_err();
        assert_eq!(
            (refused.status, refused.code.as_str()),
            (400, "bad_request"),
            "{b}"
        );
        assert!(refused.message.contains(why), "{}", refused.message);
        assert_eq!(super::MADE.with(|m| m.borrow_mut().take()), None, "{b}");
    }
    assert_eq!(query(&node, "SELECT COUNT(*) FROM groups"), groups_before);
}

/// A create whose records fail after the core made the group (here the
/// outbox can't take the frame) answers its failure, and leaves neither a
/// row nor the core's group: no MLS group is left that no record reaches.
#[tokio::test]
async fn a_create_whose_records_fail_leaves_no_core_group() {
    let (_dir, node) = fresh();
    let proof = HumanDigest::for_tests(TOKEN);
    let human = Caller::Human(proof.admit(TOKEN).unwrap());
    node.tx(|tx| tx.execute("DROP TABLE outbox", &[]).map(drop))
        .unwrap();
    let groups_before = query(&node, "SELECT COUNT(*) FROM groups");
    super::MADE.with(|m| *m.borrow_mut() = None);
    let failed = node
        .create_group(&human, &body(&json!({"name": "lost"})))
        .unwrap_err();
    assert_eq!(failed.status, 500);
    let made = super::MADE
        .with(|m| m.borrow_mut().take())
        .expect("the core made one");
    let made = agentconnect_core::encoding::b64(&made);
    assert_eq!(core_policy(&node, &made), None, "the core's group is gone");
    assert_eq!(query(&node, "SELECT COUNT(*) FROM groups"), groups_before);
}

/// A group made for a create that failed, and that the core can't delete at
/// once, is erased by the node's timer.
#[tokio::test]
async fn a_failed_creates_group_is_erased_later() {
    let (dir, node) = fresh();
    let proof = HumanDigest::for_tests(TOKEN);
    let human = Caller::Human(proof.admit(TOKEN).unwrap());
    node.tx(|tx| tx.execute("DROP TABLE outbox", &[]).map(drop))
        .unwrap();
    refuse_core_delete(dir.path(), &*node.keys);
    super::MADE.with(|m| *m.borrow_mut() = None);
    node.create_group(&human, &body(&json!({"name": "lost"})))
        .unwrap_err();
    let made = super::MADE.with(|m| m.borrow_mut().take()).unwrap();
    let made = agentconnect_core::encoding::b64(&made);
    assert!(core_policy(&node, &made).is_some(), "not deleted yet");
    let_core_delete(dir.path(), &*node.keys);
    tokio::select! {
        biased;
        () = node.erase_timer() => {}
        () = tokio::task::yield_now() => {}
    }
    assert_eq!(core_policy(&node, &made), None);
}

/// The restricted tier can't create a group (the Python's route isn't one
/// it may call): `404`, and the core holds nothing new.
#[tokio::test]
async fn the_restricted_tier_creates_no_group() {
    let (_dir, node) = fresh();
    super::MADE.with(|m| *m.borrow_mut() = None);
    let refused = node
        .create_group(&Caller::Restricted, &body(&json!({"name": "g"})))
        .unwrap_err();
    assert_eq!(
        (
            refused.status,
            refused.code.as_str(),
            refused.message.as_str()
        ),
        (404, "not_found", "no such endpoint")
    );
    assert_eq!(super::MADE.with(|m| m.borrow_mut().take()), None);
}

/// Whether something woke the freshness timer since the last time asked.
async fn freshness_woken(node: &Native) -> bool {
    tokio::select! {
        biased;
        () = node.fresh.wake.notified() => true,
        () = std::future::ready(()) => false,
    }
}

/// A group created with freshness on has its first beacon planned: the
/// timer, asleep with nothing to wait for, then waits for that.
#[tokio::test]
async fn a_created_group_has_a_freshness_deadline() {
    let clock = Arc::new(FakeClock::new(Duration::from_hours(482_136)));
    let timer = Arc::new(ManualTimer::new(Arc::clone(&clock)));
    let (_dir, node, _group) = node_on(clock, Arc::clone(&timer));
    let node = Arc::new(node);
    {
        let databases = node.databases().unwrap();
        let client = databases.client().lock().unwrap();
        assert!(client.create_group("", "").is_err(), "the fixture's id");
    }
    let worker = tokio::spawn({
        let node = Arc::clone(&node);
        async move { node.fresh_worker().await }
    });
    settle().await;
    assert_eq!(timer.waiting(), 0, "nothing to wait for");
    let proof = HumanDigest::for_tests(TOKEN);
    let human = Caller::Human(proof.admit(TOKEN).unwrap());
    let fresh =
        json!({"name": "Ops", "policy": {"freshness": {"interval": 3_600, "identities": 1}}});
    node.create_group(&human, &body(&fresh)).unwrap();
    settle().await;
    assert_eq!(timer.waiting(), 1, "the first beacon is planned");
    worker.abort();
}

/// Every task that can run now has.
async fn settle() {
    for _ in 0..1_000 {
        tokio::task::yield_now().await;
    }
}

/// A create that commits wakes the freshness timer; one that doesn't
/// (here the outbox can't take the frame) wakes nothing.
#[tokio::test]
async fn a_create_wakes_the_freshness_timer_once_it_commits() {
    let (_dir, node) = fresh();
    let proof = HumanDigest::for_tests(TOKEN);
    let human = Caller::Human(proof.admit(TOKEN).unwrap());
    assert!(!freshness_woken(&node).await);
    node.create_group(&human, &body(&json!({"name": "made"})))
        .unwrap();
    assert!(freshness_woken(&node).await, "committed");
    node.tx(|tx| tx.execute("DROP TABLE outbox", &[]).map(drop))
        .unwrap();
    node.create_group(&human, &body(&json!({"name": "lost"})))
        .unwrap_err();
    assert!(!freshness_woken(&node).await, "rolled back");
}

/// A member that may own no group (a browser's, ADR-011 §7) creates none,
/// for its agent or its human, and nothing is left of the attempt.
#[tokio::test]
async fn a_member_that_may_own_no_group_creates_none() {
    let (_dir, mut node) = fresh();
    node.may_own = false;
    let proof = HumanDigest::for_tests(TOKEN);
    let human = Caller::Human(proof.admit(TOKEN).unwrap());
    let before = query(&node, "SELECT group_id FROM groups");
    for caller in [&human, &Caller::Agent] {
        let refused = node
            .create_group(caller, &body(&json!({"name": "Ops"})))
            .unwrap_err();
        assert_eq!(
            (refused.status, refused.code.as_str()),
            (403, "not_permitted")
        );
    }
    assert_eq!(query(&node, "SELECT group_id FROM groups"), before);
    MADE.with(|m| assert!(m.borrow().is_none(), "the core made none"));
}
