//! The routes over a store that can't be read or written: each answers
//! `500 internal`, names nothing of the store, changes nothing, and works
//! again once the store does.

use std::sync::Arc;
use std::time::Duration;

use agentconnect_core::commit_check::{COMMIT, COMMIT_SAVED, COMMIT_UNREADABLE};
use agentconnect_core::encoding::b64_decode;
use agentconnect_core::provider::Trouble;
use serde_json::json;

use super::Caller;
use crate::errors::ApiError;
use crate::introductions::Asker;
use crate::node::test_support::{Native, node, open_at, query};
use crate::platform::{
    FakeClock, Spawn, SqlValue, Storage as _, StorageError, TokioSpawn, TokioTimer,
};
use crate::pyjson::Json;
use crate::tokens::HumanDigest;

/// `SQLite`'s code for a disk I/O error.
const IOERR: i32 = 10;

fn execute(node: &Native, sql: &str, params: &[SqlValue]) {
    node.tx(|tx| tx.execute(sql, params).map(drop)).unwrap();
}

/// Every row of every table.
fn everything(node: &Native) -> Vec<(String, Vec<Vec<SqlValue>>)> {
    query(
        node,
        "SELECT name FROM sqlite_master WHERE type = 'table' ORDER BY 1",
    )
    .into_iter()
    .map(|row| match &row[0] {
        SqlValue::Text(table) => {
            let rows = query(node, &format!("SELECT * FROM \"{table}\""));
            (table.clone(), rows)
        }
        other => panic!("{other:?}"),
    })
    .collect()
}

/// `call` while `table` is away: its refusal, with the store as it was.
fn without<R: std::fmt::Debug>(
    node: &Native,
    table: &str,
    call: impl FnOnce() -> Result<R, ApiError>,
) -> ApiError {
    let before = everything(node);
    execute(
        node,
        &format!("ALTER TABLE {table} RENAME TO {table}_away"),
        &[],
    );
    let answer = call();
    execute(
        node,
        &format!("ALTER TABLE {table}_away RENAME TO {table}"),
        &[],
    );
    assert_eq!(everything(node), before, "without {table}: nothing changed");
    answer.expect_err(table)
}

/// What every one of them answers: no table's name, no error of the
/// store's.
fn internal() -> ApiError {
    ApiError::new(500, "internal", "internal error")
}

/// The group's routes: a group whose flags can't be read is never taken as
/// one the caller sees, and a send whose row can't be written isn't
/// answered as sent.
#[tokio::test]
async fn a_groups_routes_fail_closed_on_a_store_that_cant_be_read() {
    let (_dir, node, group) = node();
    let node = Arc::new(node);
    let body = Json::from(&json!({"body": {"text": "hi"}}));
    let send = || node.send_message(&Caller::Agent, &group, &body);
    let adapter_send = || {
        node.adapter_send(
            "a2a",
            false,
            &group,
            Json::from(&json!({"text": "hi"})),
            None,
            "a2a.message",
            None,
            None,
            None,
        )
    };
    for table in ["groups", "outbox"] {
        assert_eq!(without(&node, table, send), internal(), "send, {table}");
        assert_eq!(
            without(&node, table, adapter_send),
            internal(),
            "adapter_send, {table}"
        );
    }
    // Which adapter sent it is part of the send.
    assert_eq!(without(&node, "sent_via", adapter_send), internal());
    assert_eq!(
        without(&node, "groups", || {
            node.introduce(Asker::Agent, &group, "ac:v0:peer", false)
        }),
        internal()
    );
    assert_eq!(
        without(&node, "groups", || node
            .safety_settings(&Caller::Agent, &group)),
        internal()
    );
    assert_eq!(
        without(&node, "groups", || node.approvals_list(&Caller::Agent)),
        internal()
    );
    // The store back, both sends go.
    send().unwrap();
    adapter_send().unwrap();
    node.stop().await;
}

/// The human's approvals: a list that can't be read whole fails rather
/// than leaving out what waits, and a decision on a knock that can't be
/// recorded leaves the knock waiting, for the human to decide again.
#[test]
fn an_approval_that_cant_be_recorded_leaves_the_knock_waiting() {
    let (_dir, node, _group) = node();
    let node = Arc::new(node);
    let knocker = agentconnect_core::Identity::generate(&agentconnect_core::rng::Rng::for_test(
        "api-unreadable",
    ))
    .unwrap()
    .id();
    let now = node.now_secs();
    execute(
        &node,
        "INSERT INTO knock_requests (request_id, knock_id, door_id, directory, name, identity, \
         mailbox_id, kp_ref, display_name, ts, lapses_at, received_at, status, knock) \
         VALUES ('kn-1', 'k-1', 'door-a', 'directory.example.org', 'alice', ?, 'mb-k', 'kp-1', \
         'Knocker', ?, ?, ?, 'pending', x'09')",
        &[
            SqlValue::Text(knocker),
            SqlValue::Integer(now - 5),
            SqlValue::Integer(now + 3_600),
            SqlValue::Integer(now),
        ],
    );
    node.start_knocks();
    {
        // The fixture's seeded core draws the fixture group's id first.
        let databases = node.databases().unwrap();
        let client = databases.client().lock().unwrap();
        assert!(client.create_group("spent", "").is_err());
    }
    // The first count notes the clock, whatever becomes of the call.
    node.count_running();
    let digest = HumanDigest::for_tests("t");
    let human = digest.admit("t").unwrap();
    let as_human = Caller::Human(digest.admit("t").unwrap());
    for table in ["approvals", "knock_requests", "held"] {
        assert_eq!(
            without(&node, table, || node.approvals_list(&as_human)),
            internal(),
            "approvals, {table}"
        );
    }
    assert_eq!(
        without(&node, "knock_requests", || node.knock_approvals(&human)),
        internal()
    );
    assert_eq!(
        without(&node, "listings", || node.listing_status(&Caller::Agent)),
        internal()
    );
    assert_eq!(
        without(&node, "audit", || node.knock_reject(&human, "kn-1")),
        internal()
    );
    assert_eq!(
        without(&node, "outbox", || node.knock_approve(&human, "kn-1", None)),
        internal()
    );
    let waiting = node.knock_approvals(&human).unwrap();
    assert_eq!(
        serde_json::Value::from(&waiting)[0]["request_id"],
        "kn-1",
        "still the human's to decide"
    );
    let rejected = node.knock_reject(&human, "kn-1").unwrap().unwrap();
    assert_eq!(
        serde_json::Value::from(&rejected),
        json!({"status": "rejected"})
    );
}

/// An agent's accept of an invite counts the joins that wait first: a count
/// that can't be read refuses it, before a secret is kept.
#[tokio::test]
async fn an_accept_whose_waiting_joins_cant_be_counted_is_refused() {
    let (_dir, node, _group) = node();
    let clock = agentconnect_core::clock::FakeClock::new(Duration::from_hours(482_136));
    let invite = agentconnect_core::Invite::create(
        &agentconnect_core::rng::Rng::for_test("api-unreadable-invite"),
        &clock,
        "relay.test",
        Duration::from_secs(60),
    )
    .unwrap();
    let body = Json::from(&json!({
        "url": invite.url(), "display_name": "Me"
    }));
    execute(&node, "ALTER TABLE joins RENAME TO joins_away", &[]);
    let refused = node.accept_invite(&Caller::Agent, &body).await.unwrap_err();
    execute(&node, "ALTER TABLE joins_away RENAME TO joins", &[]);
    assert_eq!(refused, internal());
    assert_eq!(
        query(&node, "SELECT COUNT(*) FROM joins"),
        [[SqlValue::Integer(0)]]
    );
    node.stop().await;
}

/// A group made from a knock shows the listing its peer was found by, with
/// a `null` owner domain where the listing claimed none; an owner domain
/// that doesn't read fails the view, never shown as none claimed.
#[tokio::test]
async fn a_listed_peers_owner_domain_that_doesnt_read_isnt_shown_as_none() {
    let (_dir, node, group) = node();
    let node = Arc::new(node);
    let spawn: Arc<dyn Spawn> = Arc::new(TokioSpawn::new(tokio::runtime::Handle::current()));
    let settings = crate::delivery::Settings {
        timeout: Duration::from_secs(10),
        retry_base: Duration::from_secs(1),
        retry_cap: Duration::from_secs(4),
        cancel_grace: Duration::from_secs(5),
    };
    node.start_adapters(Vec::new(), settings, Vec::new(), &spawn)
        .unwrap();
    execute(
        &node,
        "INSERT INTO listed_peers (group_id, identity, directory, name, owner_domain, \
         owner_state, listing_sha256, recorded_at) \
         VALUES (?, ?, 'directory.example.org', 'alice', NULL, 'unclaimed', 'sha', 0)",
        &[SqlValue::Text(group.clone()), SqlValue::Text(node.me())],
    );
    let shown = node.group_info(&Caller::Agent, &group).await.unwrap();
    let shown = serde_json::Value::from(&shown);
    assert_eq!(
        shown["members"][0]["listed_as"],
        json!({"directory": "directory.example.org", "name": "alice", "owner_domain": null,
            "owner_state": "unclaimed"}),
        "{shown}"
    );
    execute(&node, "UPDATE listed_peers SET owner_domain = x'00'", &[]);
    assert_eq!(
        node.group_info(&Caller::Agent, &group).await.unwrap_err(),
        internal()
    );
    node.stop().await;
}

/// A node whose databases ask what became of a commit that failed, as a
/// browser's do.
fn asking() -> (tempfile::TempDir, Arc<Native>, String) {
    let (dir, node, group) = node();
    let databases = node.databases().unwrap();
    databases.store().faults().set_lone();
    let core = databases.client().lock().unwrap().store_faults();
    core.set_lone();
    (dir, Arc::new(node), group)
}

/// How many sends are queued since the fixture's own two.
fn queued(node: &Native) -> i64 {
    match query(node, "SELECT COUNT(*) FROM outbox")[0][0] {
        SqlValue::Integer(n) => n - 2,
        ref other => panic!("{other:?}"),
    }
}

/// A send whose commit was saved and reports an error is answered as
/// queued, and wakes the outbox: the caller doesn't repeat it, and it goes
/// out now. One that wasn't saved is refused, and queued when repeated.
#[tokio::test]
async fn a_send_whose_commit_was_saved_is_queued_once() {
    let (_dir, node, group) = asking();
    let body = Json::from(&json!({"body": {"text": "hi"}}));
    let faults = node.databases().unwrap().store().faults().clone();
    assert_eq!(queued(&node), 0);

    faults.fail(COMMIT_SAVED, IOERR);
    let wakes = node.outbox_wakes();
    node.send_message(&Caller::Agent, &group, &body).unwrap();
    assert_eq!(node.outbox_wakes(), wakes + 1, "it goes out now");
    faults.heal();
    assert_eq!(queued(&node), 1);

    faults.fail(COMMIT, IOERR);
    let refused = node.send_message(&Caller::Agent, &group, &body);
    faults.heal();
    assert_eq!(refused.unwrap_err(), internal());
    assert_eq!(queued(&node), 1);
    node.send_message(&Caller::Agent, &group, &body).unwrap();
    assert_eq!(queued(&node), 2);
    assert!(!node.outcome_unknown());
}

/// Nobody can tell whether an adapter's send was saved: it hears so, a later
/// one that did nothing, and the node ends: neither database takes a step
/// and no more work begins on it. Stopped and opened again, it has the send.
#[tokio::test]
async fn a_send_of_unknown_outcome_ends_the_node() {
    let (dir, node, group) = asking();
    let send = || {
        let body = Json::from(&json!({"text": "hi"}));
        let refused = node
            .adapter_send(
                "a2a",
                false,
                &group,
                body,
                None,
                "a2a.message",
                None,
                None,
                None,
            )
            .unwrap_err();
        (refused.status, refused.code)
    };
    let databases = node.databases().unwrap();
    let faults = databases.store().faults().clone();
    faults.fail(COMMIT_UNREADABLE, IOERR);
    assert_eq!(send(), (503, "interrupted".into()));
    faults.heal();
    assert!(node.outcome_unknown());
    assert_eq!(send(), (503, "busy".into()), "it did nothing");
    assert!(node.track().is_none(), "no more work");
    {
        let client = databases.client().lock().unwrap();
        let mut other = client
            .load_group(&b64_decode(&group, "group id").unwrap())
            .unwrap();
        let step = other.as_mut().unwrap().update(&client);
        assert_eq!(
            step.unwrap_err(),
            agentconnect_core::Error::OutcomeUnknown,
            "the core's store ends with it"
        );
    }
    drop(databases);
    node.stop().await;
    assert_eq!(send(), (503, "busy".into()));
    drop(node);
    let clock = Arc::new(FakeClock::new(Duration::from_hours(482_136)));
    let node = open_at(dir.path(), clock, Arc::new(TokioTimer)).unwrap();
    assert_eq!(queued(&node), 1);
    assert!(!node.outcome_unknown());
    node.send_message(
        &Caller::Agent,
        &group,
        &Json::from(&json!({"body": {"text": "hi"}})),
    )
    .unwrap();
}

/// When nobody can tell whether a step of the core's was saved, the node ends
/// the same way: the runtime's database takes no step either.
#[tokio::test]
async fn a_core_step_of_unknown_outcome_ends_the_node() {
    let (_dir, node, group) = asking();
    let databases = node.databases().unwrap();
    {
        let client = databases.client().lock().unwrap();
        let mut held = client
            .load_group(&b64_decode(&group, "group id").unwrap())
            .unwrap()
            .unwrap();
        let faults = client.store_faults();
        faults.fail(COMMIT_UNREADABLE, IOERR);
        assert_eq!(
            held.update(&client).unwrap_err(),
            agentconnect_core::Error::OutcomeUnknown
        );
        faults.heal();
    }
    assert!(node.outcome_unknown());
    assert!(node.track().is_none(), "no more work");
    assert_eq!(
        databases.store().transaction(|_| Ok(())),
        Err(StorageError::Stopped),
        "the runtime's store ends with it"
    );
}

/// Whoever waits for a node to end by itself hears what was wrong with the
/// database, of either, and nothing when its host stopped it. The wait keeps
/// nothing of the node.
#[tokio::test]
async fn a_node_that_ends_by_itself_says_why() {
    const FULL: i32 = 13;
    for (in_core, code, why) in [(false, FULL, Trouble::Full), (true, IOERR, Trouble::Io)] {
        let (_dir, node, group) = asking();
        let ended = node.ended_by_itself();
        let databases = node.databases().unwrap();
        let faults = if in_core {
            databases.core_faults.clone()
        } else {
            databases.store().faults().clone()
        };
        faults.fail(COMMIT_UNREADABLE, code);
        if in_core {
            let client = databases.client().lock().unwrap();
            let group = b64_decode(&group, "group id").unwrap();
            let mut held = client.load_group(&group).unwrap().unwrap();
            held.update(&client).unwrap_err();
        } else {
            databases
                .store()
                .transaction(|tx| tx.execute("DELETE FROM groups", &[]).map(|_| ()))
                .unwrap_err();
        }
        assert_eq!(ended.await, Some(why), "in the core: {in_core}");
    }
    let (_dir, node, _group) = asking();
    let ended = node.ended_by_itself();
    node.stop().await;
    drop(node);
    assert_eq!(ended.await, None);
}

/// A group whose creation nobody can tell was saved keeps its core state:
/// the node opened again finds both, or neither, never a group without keys.
#[tokio::test]
async fn a_group_whose_creation_is_of_unknown_outcome_keeps_its_keys() {
    let (dir, node, _group) = asking();
    let databases = node.databases().unwrap();
    // The seeded source gives the fixture's own group id first.
    let first = databases.client().lock().unwrap().create_group("g", "p");
    first.unwrap_err();
    let groups = |node: &Native| query(node, "SELECT group_id FROM groups ORDER BY group_id");
    let before = groups(&node);
    let faults = databases.store().faults().clone();
    faults.fail(COMMIT_UNREADABLE, IOERR);
    let body = Json::from(&json!({"name": "g", "purpose": "p"}));
    node.create_group(&Caller::Agent, &body).unwrap_err();
    drop(databases);
    node.stop().await;
    drop(node);
    let clock = Arc::new(FakeClock::new(Duration::from_hours(482_136)));
    let node = open_at(dir.path(), clock, Arc::new(TokioTimer)).unwrap();
    let made: Vec<_> = groups(&node)
        .into_iter()
        .filter(|g| !before.contains(g))
        .collect();
    let [made] = made.as_slice() else {
        panic!("saved: {made:?}");
    };
    let SqlValue::Text(id) = &made[0] else {
        panic!("{made:?}");
    };
    let databases = node.databases().unwrap();
    let client = databases.client().lock().unwrap();
    let id = b64_decode(id, "group id").unwrap();
    assert!(client.load_group(&id).unwrap().is_some(), "with its keys");
}

/// A native node never asks, so nobody's daemon ends for want of an answer: a
/// commit that fails is a failure like any other, and the node goes on.
#[tokio::test]
async fn a_native_node_goes_on_after_a_failed_commit() {
    let (_dir, node, group) = node();
    let databases = node.databases().unwrap();
    let core = databases.client().lock().unwrap().store_faults();
    let store = databases.store().faults().clone();
    assert!(!core.lone() && !store.lone());
    let send = || {
        let body = Json::from(&json!({"body": {"text": "hi"}}));
        node.send_message(&Caller::Agent, &group, &body)
    };
    store.fail(COMMIT, IOERR);
    assert_eq!(send().unwrap_err(), internal());
    store.heal();
    assert!(!node.outcome_unknown());
    send().unwrap();
    assert_eq!(queued(&node), 1);
}
