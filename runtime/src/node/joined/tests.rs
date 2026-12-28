use serde_json::{Value, json};

use super::*;
use crate::inbound::Kind;
use crate::node::test_support::{Native, node, query};
use crate::platform::{SqlValue, Storage as _};

fn failure() -> Failure {
    Failure {
        kind: Kind::Fails,
        group_id: None,
        reason: "ValueError".into(),
    }
}

fn welcome(msg_id: &str) -> Value {
    json!({"v": 0, "kind": "welcome_wrapped", "msg_id": msg_id,
        "sender": "InviterMailbox-000000", "ct": "Y3Q"})
}

fn exec(node: &Native, sql: &str, params: &[SqlValue]) {
    node.databases()
        .unwrap()
        .store()
        .transaction(|tx| tx.execute(sql, params))
        .unwrap();
}

fn text(s: &str) -> SqlValue {
    SqlValue::Text(s.into())
}

/// A pending join through `invite_id`, its secret in the keystore.
fn pending_join(node: &Native, invite_id: &str) {
    exec(
        node,
        "INSERT INTO joins (invite_id, meta, display_name, created_at) VALUES (?, '{}', 'Bob', 0)",
        &[text(invite_id)],
    );
    node.keys()
        .put(
            &format!("join/{invite_id}"),
            b"https://relay.example.org/i/x",
        )
        .unwrap();
}

fn joins(node: &Native) -> Vec<Vec<SqlValue>> {
    query(
        node,
        "SELECT invite_id, status, group_id FROM joins ORDER BY invite_id",
    )
}

fn out_of_sync_events(node: &Native) -> Vec<Vec<SqlValue>> {
    query(
        node,
        "SELECT group_id, data FROM events WHERE type = 'out_of_sync' ORDER BY seq",
    )
}

/// A joined Welcome whose bookkeeping failed, for a group the store doesn't
/// hold (`_joined_out_of_sync`): the group is recorded out of sync
/// (`welcome_failed`) from what the core holds of it (its name, purpose
/// and epoch, then its policy and members by the refresh), the human hears `out_of_sync`, the join is over and its
/// secret deleted once the failure commits, and the message is recorded
/// failed.
#[test]
fn a_joined_welcomes_group_is_recorded_out_of_sync_from_the_core() {
    let (_dir, node, group) = node();
    // The fixture's group is in the core; the store forgets it, as a
    // Welcome's join whose bookkeeping never ran leaves it.
    exec(
        &node,
        "DELETE FROM groups WHERE group_id = ?",
        &[text(&group)],
    );
    pending_join(&node, "inv-1");
    let joined = (group.clone(), Some("inv-1".to_owned()));
    let state = node
        .fail_message(&welcome("m-jw"), &failure(), None, Some(&joined), true)
        .unwrap();
    assert_eq!(state, "failed");
    let expected: Value = serde_json::from_str(
        &std::fs::read_to_string(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../testdata/data-dir.json"),
        )
        .unwrap(),
    )
    .unwrap();
    assert_eq!(
        query(
            &node,
            &format!(
                "SELECT name, purpose, status, out_of_sync, out_of_sync_reason, epoch, \
                 json_extract(policy, '$.owner') FROM groups WHERE group_id = '{group}'"
            )
        ),
        [[
            text(expected["name"].as_str().unwrap()),
            text(expected["purpose"].as_str().unwrap()),
            text("active"),
            SqlValue::Integer(1),
            text("welcome_failed"),
            SqlValue::Integer(expected["epoch"].as_i64().unwrap()),
            // The refresh read the policy from the core.
            text(expected["identity"].as_str().unwrap()),
        ]]
    );
    assert_eq!(
        out_of_sync_events(&node),
        [[text(&group), text(r#"{"reason": "welcome_failed"}"#)]]
    );
    assert_eq!(
        joins(&node),
        [[text("inv-1"), text("joined"), text(&group)]]
    );
    assert_eq!(
        node.keys().get("join/inv-1").unwrap(),
        None,
        "the secret goes"
    );
    assert_eq!(
        query(&node, "SELECT state FROM inbox WHERE msg_id = 'm-jw'"),
        [[text("failed")]]
    );
}

/// A group the core can't read: recorded with an empty name and purpose and
/// epoch 0, out of sync, as the Python's suppressed `meta` and
/// `_core_epoch` leave it. A knock's Welcome names no invite, so no join
/// ends.
#[test]
fn a_group_the_core_cant_read_is_recorded_empty() {
    let (_dir, node, _group) = node();
    let unknown = "bm90LWhlbGQtYnktdGhlLXN0b3Jl";
    let joined = (unknown.to_owned(), None);
    let heard = format!("INSERT INTO kv VALUES ('last-heard/{unknown}', '{{}}')");
    exec(&node, &heard, &[]);
    node.fail_message(&welcome("m-k"), &failure(), None, Some(&joined), true)
        .unwrap();
    // Nobody is let back into it on what was heard before.
    let heard = format!("SELECT value FROM kv WHERE key = 'last-heard/{unknown}'");
    assert_eq!(query(&node, &heard), Vec::<Vec<SqlValue>>::new());
    assert_eq!(
        query(
            &node,
            &format!(
                "SELECT name, purpose, out_of_sync_reason, epoch FROM groups \
                 WHERE group_id = '{unknown}'"
            )
        ),
        [[
            text(""),
            text(""),
            text("welcome_failed"),
            SqlValue::Integer(0)
        ]]
    );
    assert_eq!(
        out_of_sync_events(&node),
        [[text(unknown), text(r#"{"reason": "welcome_failed"}"#)]]
    );
}

/// A group the store holds already is marked out of sync (`mark_out_of_sync`),
/// its row kept: no second row, its name unchanged.
#[test]
fn a_group_the_store_holds_is_marked_out_of_sync() {
    let (_dir, node, group) = node();
    pending_join(&node, "inv-2");
    let before = query(
        &node,
        &format!("SELECT name, purpose FROM groups WHERE group_id = '{group}'"),
    );
    let joined = (group.clone(), Some("inv-2".to_owned()));
    node.fail_message(&welcome("m-h"), &failure(), None, Some(&joined), true)
        .unwrap();
    assert_eq!(
        query(
            &node,
            &format!(
                "SELECT name, purpose FROM groups WHERE group_id = '{group}' AND out_of_sync = 1 \
                 AND out_of_sync_reason = 'welcome_failed'"
            )
        ),
        before
    );
    assert_eq!(
        out_of_sync_events(&node),
        [[text(&group), text(r#"{"reason": "welcome_failed"}"#)]]
    );
    assert_eq!(
        joins(&node),
        [[text("inv-2"), text("joined"), text(&group)]]
    );
    assert_eq!(node.keys().get("join/inv-2").unwrap(), None);
}

/// A join's end commits with its transaction: one that rolls back leaves
/// the join pending and its secret in the keystore; inside a step that
/// fails, the same.
#[test]
fn a_joins_end_and_its_secret_go_with_the_transaction() {
    let (_dir, node, group) = node();
    pending_join(&node, "inv-3");
    let rolled = node.transact(None, |t| {
        t.join_over("inv-3", &group)?;
        Err::<(), _>(failure())
    });
    assert!(rolled.is_err());
    node.transact(None, |t| {
        let stepped = t.step(|| {
            t.join_over("inv-3", &group)?;
            Err::<(), _>(failure())
        });
        assert!(stepped.is_err());
        assert!(t.raised_nothing(), "the step's secret isn't deleted");
        Ok(())
    })
    .unwrap();
    assert_eq!(
        joins(&node),
        [[text("inv-3"), text("pending"), SqlValue::Null]]
    );
    assert!(node.keys().get("join/inv-3").unwrap().is_some(), "kept");
    node.transact(None, |t| t.join_over("inv-3", &group))
        .unwrap();
    assert_eq!(
        joins(&node),
        [[text("inv-3"), text("joined"), text(&group)]]
    );
    assert_eq!(node.keys().get("join/inv-3").unwrap(), None);
}

fn json_cell(v: &SqlValue) -> Value {
    match v {
        SqlValue::Null => Value::Null,
        SqlValue::Integer(n) => json!(n),
        SqlValue::Text(s) => json!(s),
        other => panic!("{other:?}"),
    }
}

fn rows(node: &Native, sql: &str) -> Value {
    Value::Array(
        query(node, sql)
            .iter()
            .map(|r| Value::Array(r.iter().map(json_cell).collect()))
            .collect(),
    )
}

/// A stored JSON text, parsed, so that the Python's spelling and the
/// node's compare as values.
fn parsed(v: &Value) -> Value {
    match v {
        Value::String(s) => serde_json::from_str(s).unwrap_or_else(|_| v.clone()),
        other => other.clone(),
    }
}

/// A vector case's store rows, and its join's secret when it names an
/// invite.
fn seed_case(node: &Native, case: &Value) {
    for seed in case["seed_sql"].as_array().unwrap() {
        let params: Vec<SqlValue> = seed[1]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| text(v.as_str().unwrap()))
            .collect();
        exec(node, seed[0].as_str().unwrap(), &params);
    }
    if let Some(invite) = case["invite"].as_str() {
        node.keys()
            .put(&format!("join/{invite}"), b"https://relay.example.org/i/x")
            .unwrap();
    }
}

/// Contract vector `testdata/runtime-joined-out-of-sync.json`: the node
/// records a joined Welcome's group as the Python's `_joined_out_of_sync`
/// does, over the same fixture's core, for every combination of the store
/// holding the group or not, the core holding it or not, and the join's
/// invite or none: the same row (the columns the record writes), the same
/// creator and floor row (the refresh's), the same joins and events, and
/// the join's secret deleted after the commit.
#[test]
fn a_joined_welcomes_group_is_recorded_as_the_python_records_it() {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../testdata/runtime-joined-out-of-sync.json");
    let vectors: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    let cases = vectors["cases"].as_array().unwrap();
    assert_eq!(cases.len(), 8);
    for (i, case) in cases.iter().enumerate() {
        let (_dir, node, _fixture) = node();
        seed_case(&node, case);
        let invite = case["invite"].as_str();
        let group_id = case["group_id"].as_str().unwrap();
        let SqlValue::Integer(before) =
            query(&node, "SELECT COALESCE(MAX(seq), 0) FROM events")[0][0]
        else {
            panic!()
        };
        node.transact(None, |t| node.joined_out_of_sync(t, group_id, invite))
            .unwrap();
        let at = |what: &str| format!("case {i}: {what}");
        assert_eq!(
            rows(
                &node,
                &format!(
                    "SELECT name, purpose, status, out_of_sync, out_of_sync_reason, epoch, \
                     adapter FROM groups WHERE group_id = '{group_id}'"
                )
            ),
            case["group"],
            "{}",
            at("the group")
        );
        assert_eq!(
            rows(
                &node,
                &format!("SELECT value FROM kv WHERE key = 'group_creator/{group_id}'")
            ),
            case["creator"],
            "{}",
            at("the creator")
        );
        let floor = |v: &Value| -> Vec<(Value, Value)> {
            v.as_array()
                .unwrap()
                .iter()
                .map(|r| (r[0].clone(), parsed(&r[1])))
                .collect()
        };
        assert_eq!(
            floor(&rows(
                &node,
                &format!("SELECT holder, state FROM floor_state WHERE group_id = '{group_id}'")
            )),
            floor(&case["floor"]),
            "{}",
            at("the floor row")
        );
        assert_eq!(
            rows(
                &node,
                "SELECT invite_id, status, group_id FROM joins ORDER BY invite_id"
            ),
            case["joins"],
            "{}",
            at("the joins")
        );
        let events = |v: &Value| -> Vec<Vec<Value>> {
            v.as_array()
                .unwrap()
                .iter()
                .map(|r| r.as_array().unwrap().iter().map(parsed).collect())
                .collect()
        };
        assert_eq!(
            events(&rows(
                &node,
                &format!(
                    "SELECT group_id, type, data FROM events WHERE seq > {before} ORDER BY seq"
                )
            )),
            events(&case["events"]),
            "{}",
            at("the events")
        );
        let kept = invite.is_some_and(|invite| {
            node.keys()
                .get(&format!("join/{invite}"))
                .unwrap()
                .is_some()
        });
        assert_eq!(json!(kept), case["secret_kept"], "{}", at("the secret"));
    }
}

/// A keystore whose deletions fail, as a locked one's do.
#[derive(Default)]
struct NoDeletes(crate::platform::MemoryKeyStore);

impl crate::platform::KeyStore for NoDeletes {
    fn get(
        &self,
        name: &str,
    ) -> Result<Option<zeroize::Zeroizing<Vec<u8>>>, crate::platform::KeyStoreError> {
        self.0.get(name)
    }
    fn put(&self, name: &str, secret: &[u8]) -> Result<(), crate::platform::KeyStoreError> {
        self.0.put(name, secret)
    }
    fn put_new(&self, name: &str, secret: &[u8]) -> Result<bool, crate::platform::KeyStoreError> {
        self.0.put_new(name, secret)
    }
    fn delete(&self, _: &str) -> Result<bool, crate::platform::KeyStoreError> {
        Err(crate::platform::KeyStoreError::Backend("locked".into()))
    }
}

/// A join's secret the keystore can't delete once the join commits is
/// kept for housekeeping to retry (`secrets/kept`); one whose keeping
/// fails too is logged by the error's kind, never its name, and the join
/// stays committed and answered.
#[test]
fn a_secret_the_keystore_cant_delete_is_kept_or_logged() {
    let records = crate::node::test_support::log_records();
    let clock = std::sync::Arc::new(agentconnect_core::clock::FakeClock::new(
        std::time::Duration::from_hours(482_136),
    ));
    let (_dir, node, group) = crate::node::test_support::node_on_keys(
        clock,
        std::sync::Arc::new(crate::platform::TokioTimer),
        std::sync::Arc::new(NoDeletes::default()),
    );
    pending_join(&node, "inv-k");
    node.transact(None, |t| t.join_over("inv-k", &group))
        .unwrap();
    assert_eq!(
        joins(&node),
        [[text("inv-k"), text("joined"), text(&group)]]
    );
    assert!(node.keys().get("join/inv-k").unwrap().is_some());
    assert_eq!(
        query(
            &node,
            &format!(
                "SELECT value FROM kv WHERE key = '{}'",
                crate::expire::KEPT_SECRETS
            )
        ),
        [[text(r#"["join/inv-k"]"#)]]
    );

    // The kept list can't be written either: logged, the join answered.
    pending_join(&node, "inv-l");
    let answered = node.transact(None, |t| {
        t.join_over("inv-l", &group)?;
        t.stored(|tx| {
            tx.execute("ALTER TABLE kv RENAME TO kv_away", &[])
                .map(drop)
        })
    });
    assert_eq!(answered, Ok(()));
    assert_eq!(
        joins(&node)[1],
        [text("inv-l"), text("joined"), text(&group)]
    );
    let logged: Vec<_> = records
        .lock()
        .unwrap()
        .iter()
        .filter(|r| r.event == "secret_not_forgotten")
        .map(|r| r.fields.clone())
        .collect();
    assert_eq!(
        logged,
        [vec![("error".to_owned(), Value::from("StorageError"))]]
    );
}

/// A joined Welcome's journal entry settled bare (`_fail_entry_bare`, the
/// last resort): in one transaction its message is marked failed and its
/// group recorded out of sync (`_joined_out_of_sync`), so the human can
/// see and leave it; the join is over, the entry consumed and the ended
/// joins' secrets forgotten. For a group the store doesn't hold, the group
/// is recorded from the core; for one it holds, marked. Regression: the
/// node answered the joins' seam and the entry was never settled.
#[tokio::test]
async fn a_joined_welcomes_entry_settled_bare_records_its_group_out_of_sync() {
    let (_dir, node, group) = node();
    let gid = agentconnect_core::encoding::b64_decode(&group, "group_id").unwrap();
    for (held, invite_id, msg_id) in [(false, "inv-b1", "m-b1"), (true, "inv-b2", "m-b2")] {
        if !held {
            exec(
                &node,
                "DELETE FROM groups WHERE group_id = ?",
                &[text(&group)],
            );
        }
        pending_join(&node, invite_id);
        let entry = bare_welcome(&gid, msg_id, invite_id);
        assert!(
            crate::journal::fail_entry_bare(&node, &entry).await,
            "{msg_id}"
        );
        assert_eq!(
            query(
                &node,
                &format!("SELECT state FROM inbox WHERE msg_id = '{msg_id}'")
            ),
            [[text("failed")]],
            "{msg_id}"
        );
        assert_eq!(
            query(
                &node,
                &format!(
                    "SELECT out_of_sync, out_of_sync_reason FROM groups WHERE group_id = '{group}'"
                )
            ),
            [[SqlValue::Integer(1), text("welcome_failed")]],
            "{msg_id}"
        );
        assert_eq!(
            query(
                &node,
                &format!("SELECT status FROM joins WHERE invite_id = '{invite_id}'")
            ),
            [[text("joined")]]
        );
        assert_eq!(node.keys().get(&format!("join/{invite_id}")).unwrap(), None);
    }
    assert_eq!(out_of_sync_events(&node).len(), 2, "told each time");
}

/// The group recorded out of sync and the message's failed mark are one
/// transaction: if the group can't be recorded, the message isn't marked
/// either (a later sight of it would take it as recorded and consume the
/// entry with no group), the join stays pending with its secret, and the
/// entry isn't settled.
#[tokio::test]
async fn a_bare_settle_whose_group_cant_be_recorded_keeps_nothing() {
    let (_dir, node, group) = node();
    let gid = agentconnect_core::encoding::b64_decode(&group, "group_id").unwrap();
    pending_join(&node, "inv-b3");
    exec(&node, "ALTER TABLE events RENAME TO events_away", &[]);
    let entry = bare_welcome(&gid, "m-b3", "inv-b3");
    assert!(!crate::journal::fail_entry_bare(&node, &entry).await);
    exec(&node, "ALTER TABLE events_away RENAME TO events", &[]);
    assert_eq!(
        query(&node, "SELECT COUNT(*) FROM inbox WHERE msg_id = 'm-b3'"),
        [[SqlValue::Integer(0)]]
    );
    assert_eq!(
        query(&node, "SELECT status FROM joins WHERE invite_id = 'inv-b3'"),
        [[text("pending")]]
    );
    assert!(node.keys().get("join/inv-b3").unwrap().is_some());
}

/// A Welcome's journal entry for `gid` through `invite_id`, its envelope
/// naming `msg_id`.
fn bare_welcome(
    gid: &[u8],
    msg_id: &str,
    invite_id: &str,
) -> agentconnect_core::journal::JournalEntry {
    agentconnect_core::journal::JournalEntry {
        group_id: gid.to_vec(),
        key: crate::envelope::journal_key("InviterMailbox-000000", msg_id),
        welcome: true,
        context: json!({"env": welcome(msg_id), "invite_id": invite_id})
            .to_string()
            .into_bytes(),
        event: None,
    }
}

/// A joined Welcome that fails for good while the core's database can't work:
/// nothing is recorded, as what the core holds of the group isn't known. The
/// join waits with its secret, and the group is recorded with its name once
/// the core can be read.
#[test]
fn a_core_that_cant_be_read_records_no_empty_group() {
    let (_dir, node, group) = node();
    let recorded = || rows(&node, "SELECT name, status FROM groups");
    let known = recorded();
    exec(
        &node,
        "DELETE FROM groups WHERE group_id = ?",
        &[text(&group)],
    );
    pending_join(&node, "inv-1");
    let joined = (group.clone(), Some("inv-1".to_owned()));
    let fail = || node.fail_message(&welcome("m-jw"), &failure(), None, Some(&joined), true);
    let databases = node.databases().unwrap();
    databases.core_faults().fail("", 11);
    fail().unwrap_err();
    assert_eq!(recorded(), json!([]));
    assert_eq!(
        rows(&node, "SELECT status FROM joins"),
        json!([["pending"]])
    );
    assert!(node.keys().get("join/inv-1").unwrap().is_some());
    databases.core_faults().heal();
    fail().unwrap();
    assert_eq!(recorded(), known);
    assert_eq!(rows(&node, "SELECT status FROM joins"), json!([["joined"]]));
}

/// A joined group whose policy the core's database can't give now isn't
/// recorded without one; a group that the core refuses to show still is.
#[test]
fn a_group_isnt_kept_without_the_policy_a_database_couldnt_give() {
    let (_dir, node, group) = node();
    let refresh = |group: &str| node.transact(None, |t| Node::refresh_joined(t, group));
    let databases = node.databases().unwrap();
    databases.core_faults().fail("", 11);
    refresh(&group).unwrap_err();
    databases.core_faults().heal();
    refresh(&group).unwrap();
    refresh("AAAAAAAAAAAAAAAAAAAAAA").unwrap();
}

/// The other rejoins of a group joined that way take only newer Welcomes. A
/// database that can't say the epoch now refuses none of them for good.
#[test]
fn a_core_that_cant_be_read_refuses_no_other_rejoin() {
    let (_dir, node, group) = node();
    pending_join(&node, "inv-2");
    let key = format!("{}/inv-2", crate::invites::REJOIN_KEY);
    let target = json!({"group_id": group});
    exec(
        &node,
        "INSERT INTO kv (key, value) VALUES (?, ?)",
        &[text(&key), text(&target.to_string())],
    );
    let kept = || {
        let value = rows(&node, &format!("SELECT value FROM kv WHERE key = '{key}'"));
        parsed(&value[0][0])
    };
    let joined = (group.clone(), None);
    let fail = || node.fail_message(&welcome("m-jw"), &failure(), None, Some(&joined), true);
    let databases = node.databases().unwrap();
    databases.core_faults().fail("", 11);
    fail().unwrap_err();
    assert_eq!(kept(), target);
    databases.core_faults().heal();
    fail().unwrap();
    let epoch = rows(&node, "SELECT epoch FROM groups")[0][0].clone();
    assert_eq!(kept(), json!({"group_id": group, "joined_at": epoch}));
}

/// The runtime stops as a failed Welcome's group is looked up: nothing is
/// known of it, and nothing can be recorded of it either, so the relay's next
/// delivery finds it as it was.
#[tokio::test]
async fn a_stopped_runtime_records_no_joined_group() {
    let (_dir, node, group) = node();
    let gid = b64_decode(&group, "group_id").unwrap();
    assert!(node.core_joined(&gid).unwrap().2.is_some());
    node.stop().await;
    let unknown = (String::new(), String::new(), None);
    assert_eq!(node.core_joined(&gid).unwrap(), unknown);
    node.fail_message(
        &welcome("m-jw"),
        &failure(),
        None,
        Some(&(group.clone(), None)),
        true,
    )
    .unwrap_err();
}
