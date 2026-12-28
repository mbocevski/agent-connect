//! A rejoin on the node: the daemon's record of the old membership goes as
//! the Python engine lets it go, on the same fixture, seed and clock
//! (`testdata/runtime-group-rejoin.json`), and every member is unverified
//! again.

use serde_json::{Value, json};

use super::*;
use crate::groups::rejoin::{Before, rejoined, tell_rejoined, tell_roles_held};
use crate::node::test_support::{Native, node};
use crate::platform::{SqlValue, Storage as _};

fn vectors() -> Value {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../testdata/runtime-group-rejoin.json"
    );
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

fn value(v: &SqlValue) -> Value {
    match v {
        SqlValue::Null => Value::Null,
        SqlValue::Integer(n) => json!(n),
        SqlValue::Text(s) => json!(s),
        other => panic!("{other:?}"),
    }
}

fn param(v: &Value) -> SqlValue {
    match v {
        Value::Null => SqlValue::Null,
        Value::Number(n) => SqlValue::Integer(n.as_i64().unwrap()),
        Value::String(s) => SqlValue::Text(s.clone()),
        other => panic!("{other}"),
    }
}

fn rows(node: &Native, sql: &str, params: &[SqlValue]) -> Vec<Value> {
    node.databases()
        .unwrap()
        .store()
        .transaction(|tx| tx.query(sql, params))
        .unwrap()
        .iter()
        .map(|r| Value::Array(r.iter().map(value).collect()))
        .collect()
}

/// Run each of the case's setup statements, as the Python ran them.
fn set_up(node: &Native, setup: &Value) {
    node.databases()
        .unwrap()
        .store()
        .transaction(|tx| {
            for step in setup.as_array().unwrap() {
                let params: Vec<SqlValue> = step[1].as_array().unwrap().iter().map(param).collect();
                tx.execute(step[0].as_str().unwrap(), &params)?;
            }
            Ok(())
        })
        .unwrap();
}

/// `rejoined`, the refresh, then `tell_rejoined`, in one transaction, as
/// the join's finishing runs them.
fn rejoin(node: &Native, group: &str, name: &str, purpose: &str, inviter_name: &str) -> Before {
    node.transact(None, |t| {
        let host = GroupsHost::new(t);
        let fail = |e| host.failure(group, e);
        let before = run_to_end(rejoined(&host, group, name, purpose))
            .unwrap()
            .map_err(fail)?;
        crate::groups::refresh(&host, group).map_err(fail)?;
        let mut floor = super::super::floor::FloorHost::new(t);
        crate::floor::register::ensure(&mut floor, group).expect("a floor row");
        drop(floor);
        run_to_end(tell_rejoined(&host, group, &before, inviter_name))
            .unwrap()
            .map_err(fail)?;
        Ok(before)
    })
    .unwrap()
}

/// The security core of a rejoin (SPEC 9.1, "Rejoining"): a member of the
/// group could have given another group its id, its creator and its
/// members, so nobody verified before is taken as verified after. Every
/// member is unverified again, and the human hears so.
#[test]
fn a_rejoin_leaves_every_member_unverified() {
    let (_dir, node, group) = node();
    set_up(
        &node,
        &json!([
            [
                "UPDATE members SET verified = 1, verified_epoch = 0 WHERE group_id = ?",
                [group]
            ],
            [
                "INSERT INTO members (group_id, identity, role, verified, instances, verified_epoch) \
                 VALUES (?, 'ac:v0:peer-before', 'member', 1, '[]', 0)",
                [group]
            ]
        ]),
    );
    let verified = || {
        rows(
            &node,
            "SELECT COUNT(*) FROM members WHERE group_id = ? AND verified = 1 AND identity != ?",
            &[SqlValue::Text(group.clone()), SqlValue::Text(node.me())],
        )
    };
    assert_eq!(verified(), [json!([1])]);
    rejoin(&node, &group, "Again", "", "");
    assert_eq!(verified(), [json!([0])], "nobody else verified");
    let told = rows(
        &node,
        "SELECT json_extract(data, '$.verification') FROM events WHERE type = 'group_rejoined'",
        &[],
    );
    assert_eq!(told, [json!(["reset"])]);
    // Only the safety state is forgotten after the commit: the core's state
    // is the new membership's, and stays.
    let gid = b64_decode(&group, "group_id").unwrap();
    let databases = node.databases().unwrap();
    let client = databases.client().lock().unwrap();
    assert!(
        client.load_group(&gid).unwrap().is_some(),
        "the core keeps the group"
    );
}

/// An introduction received from a member of the old membership is that
/// membership's trust: after a rejoin it no longer satisfies an
/// `introductions` rule, so it can't let a knock or a join through.
#[test]
fn an_introduction_from_before_a_rejoin_no_longer_counts() {
    let (_dir, node, group) = node();
    let introduced = "ac:v0:introduced";
    let found = || {
        node.transact(None, |t| {
            let host = super::super::introductions::IntroHost::new(t);
            let now = t.now_secs();
            let tx = t.lend();
            Ok(crate::introductions::candidates(&host, &**tx, introduced, now, now).unwrap())
        })
        .unwrap()
        .len()
    };
    let now = node.transact(None, |t| Ok(t.now_secs())).unwrap();
    set_up(
        &node,
        &json!([[
            "INSERT INTO introductions (intro_id, group_id, introducer, instance_id, introduced, \
             issued_at, expires_at, origin, object, sig_key, received_at, status) \
             VALUES ('intro-old', ?, 'ac:v0:peer-before', '0011223344556677', ?, ?, ?, 'listed', \
             zeroblob(8), zeroblob(8), ?, 'unused')",
            [group, introduced, now, now + 86_400, now]
        ]]),
    );
    assert_eq!(found(), 1, "the introduction counts before");
    rejoin(&node, &group, "Again", "", "");
    assert_eq!(found(), 0, "and not after");
}

/// The agent's own send held in the old membership is dropped with it, and
/// that is told: deleting the row alone would drop it unseen.
#[test]
fn a_rejoin_tells_what_it_drops_from_the_held() {
    let (_dir, node, group) = node();
    set_up(
        &node,
        &json!([[
            "INSERT INTO held (hold_id, group_id, direction, sender, msg_id, kind, size, \
             created_at, expires_at) \
             VALUES ('held-old', ?, 'out', 'ac:v0:peer-before', 'm-old', 'a2a.message', 1, 0, \
             9999999999)",
            [group]
        ]]),
    );
    rejoin(&node, &group, "Again", "", "");
    let told = rows(
        &node,
        "SELECT COUNT(*) FROM events WHERE data LIKE '%group_gone%'",
        &[],
    );
    assert_eq!(told, [json!([1])]);
}

/// A received message that the human still has to decide on stays held over a
/// rejoin, with its content.
#[test]
fn a_rejoin_keeps_what_the_human_has_to_decide() {
    let (_dir, node, group) = node();
    set_up(
        &node,
        &json!([
            [
                "INSERT INTO inbox (sender, msg_id, group_id, delivery, state, received_at) \
                 VALUES ('mb-before', 'm-in', ?, '{}', 'held', 0)",
                [group]
            ],
            [
                "INSERT INTO held (hold_id, group_id, direction, sender, msg_id, kind, size, \
                 inbox_seq, created_at, expires_at) \
                 SELECT 'held-in', ?, 'in', 'ac:v0:peer-before', 'm-in', 'a2a.message', 1, \
                 seq, 0, 9999999999 FROM inbox WHERE msg_id = 'm-in'",
                [group]
            ]
        ]),
    );
    rejoin(&node, &group, "Again", "", "");
    let kept = rows(
        &node,
        "SELECT h.status, i.state, i.delivery FROM held h JOIN inbox i ON i.seq = h.inbox_seq",
        &[],
    );
    assert_eq!(kept, [json!(["pending", "held", "{}"])]);
}

/// A succession commit queued in the old membership fails with it, and the
/// human hears so.
#[test]
fn a_rejoin_fails_the_old_memberships_succession_commit() {
    let (_dir, node, group) = node();
    let intent = json!({"intent": {"type": "succession", "old_owner": "o", "new_owner": "n"}});
    set_up(
        &node,
        &json!([
            ["DELETE FROM outbox", []],
            [
                "INSERT INTO outbox (kind, group_id, payload, created_at) \
                 VALUES ('commit', ?, ?, 0)",
                [group, intent.to_string()]
            ]
        ]),
    );
    rejoin(&node, &group, "Again", "", "");
    let told = rows(
        &node,
        "SELECT json_extract(data, '$.intent'), json_extract(data, '$.code') FROM events \
         WHERE type = 'commit_failed'",
        &[],
    );
    assert_eq!(told, [json!(["succession", "rejoined"])]);
    let left = rows(&node, "SELECT kind, state FROM outbox", &[]);
    assert_eq!(left, [json!(["commit", "failed"])]);
}

/// So does the removal that was to undo a join in the old membership. Whether
/// its joiner is still a member of the old group isn't known here, so the
/// human hears of the failure alone.
#[test]
fn a_rejoin_fails_the_undo_of_an_old_join_and_names_nobody() {
    let (_dir, node, group) = node();
    let undo = json!({
        "intent": {"type": "remove_instances", "identity": "ac:v0:jo", "instances": ["jo-1"]},
        crate::worker::UNDOES_JOIN: true,
    });
    set_up(
        &node,
        &json!([
            ["DELETE FROM outbox", []],
            [
                "INSERT INTO outbox (kind, group_id, payload, created_at) \
                 VALUES ('commit', ?, ?, 0)",
                [group, undo.to_string()]
            ]
        ]),
    );
    rejoin(&node, &group, "Again", "", "");
    let told = rows(
        &node,
        "SELECT data FROM events WHERE type = 'commit_failed'",
        &[],
    );
    let failed = r#"{"intent": "remove_instances", "code": "rejoined"}"#;
    assert_eq!(told, [json!([failed])]);
}

/// A rejoin that can't store when that commit is due again fails whole: the
/// old membership's record and its queued commit stay.
#[test]
fn a_rejoin_that_cant_store_the_succession_changes_nothing() {
    let (_dir, node, group) = node();
    let intent = json!({"intent": {"type": "succession", "old_owner": "o", "new_owner": "n"}});
    set_up(
        &node,
        &json!([
            ["DELETE FROM outbox", []],
            [
                "INSERT INTO outbox (kind, group_id, payload, created_at) \
                 VALUES ('commit', ?, ?, 0)",
                [group, intent.to_string()]
            ],
            [
                "CREATE TRIGGER due_fails BEFORE INSERT ON kv \
                 WHEN NEW.key LIKE 'succession/due/%' \
                 BEGIN SELECT RAISE(ABORT, 'the test fails it'); END",
                []
            ]
        ]),
    );
    let record = || {
        rows(
            &node,
            "SELECT g.name, o.kind, o.state FROM groups g JOIN outbox o USING (group_id)",
            &[],
        )
    };
    let before = record();
    assert_eq!(before.len(), 1);
    let failed = node.transact(None, |t| {
        let host = GroupsHost::new(t);
        run_to_end(rejoined(&host, &group, "Again", ""))
            .unwrap()
            .map_err(|e| host.failure(&group, e))
    });
    assert!(failed.is_err());
    assert_eq!(record(), before);
}

/// The recorded members, but for this instance's own row: the Python said
/// nothing of its own instance, which counts as verified.
fn with_own_verified(recorded: &Value, me: &str) -> Value {
    let mut members = recorded.clone();
    for m in members.as_array_mut().unwrap() {
        if m[0] == me {
            m[2] = json!(1);
        }
    }
    members
}

/// Each case does to the group's record what the Python engine recorded.
#[test]
fn a_rejoin_does_what_the_python_records() {
    let v = vectors();
    let group = v["group"].as_str().unwrap();
    let other = v["other"].as_str().unwrap();
    for case in v["cases"].as_array().unwrap() {
        let name = case["name"].as_str().unwrap();
        let (_dir, node, fixture_group) = node();
        assert_eq!(fixture_group, group);
        assert_eq!(node.now_secs(), v["start"].as_i64().unwrap());
        set_up(&node, &case["setup"]);
        let before_seq = match &rows(&node, "SELECT COALESCE(MAX(seq), 0) FROM events", &[])[0][0] {
            Value::Number(n) => n.as_i64().unwrap(),
            other => panic!("{other}"),
        };
        let meta = &case["meta"];
        let before = rejoin(
            &node,
            group,
            meta["name"].as_str().unwrap(),
            meta["purpose"].as_str().unwrap(),
            case["inviter_name"].as_str().unwrap(),
        );
        let recorded = &case["recorded"];
        assert_eq!(
            json!({"owner": before.owner, "members": before.members}),
            recorded["before"],
            "{name}"
        );
        let g = SqlValue::Text(group.into());
        let all = |sql: &str| rows(&node, sql, std::slice::from_ref(&g));
        assert_eq!(
            Value::Array(all(
                "SELECT name, purpose, policy, status, out_of_sync, out_of_sync_reason, epoch, \
                 last_own_commit_at, msgs_since_commit, hidden FROM groups WHERE group_id = ?"
            )),
            recorded["group"],
            "{name}: the group's row"
        );
        assert_eq!(
            Value::Array(all(
                "SELECT identity, role, verified, verified_epoch FROM members WHERE group_id = ? \
                 ORDER BY identity"
            )),
            with_own_verified(&recorded["members"], &node.me()),
            "{name}: members"
        );
        for table in ["agent_cards", "floor_writes"] {
            assert_eq!(
                all(&format!("SELECT COUNT(*) FROM {table} WHERE group_id = ?"))[0][0],
                recorded["left"][table],
                "{name}: {table}"
            );
        }
        assert_eq!(
            Value::Array(all("SELECT holder FROM floor_state WHERE group_id = ?")),
            recorded["floor"],
            "{name}: floor"
        );
        let unbound = |sql: &str| Value::Array(rows(&node, sql, &[]));
        assert_eq!(
            unbound("SELECT invite_id, group_id, status FROM invites ORDER BY invite_id"),
            recorded["invites"],
            "{name}: invites"
        );
        assert_eq!(
            unbound("SELECT seq, kind, group_id, state FROM outbox ORDER BY seq"),
            recorded["outbox"],
            "{name}: outbox"
        );
        assert_eq!(
            Value::Array(rows(
                &node,
                "SELECT key, value FROM kv WHERE key LIKE ? OR key LIKE ? ORDER BY key",
                &[
                    SqlValue::Text(format!("%/{group}")),
                    SqlValue::Text(format!("%/{other}")),
                ],
            )),
            recorded["kv"],
            "{name}: keys"
        );
        assert_eq!(
            unbound("SELECT msg_id, state FROM inbox ORDER BY msg_id"),
            recorded["inbox"],
            "{name}: inbox"
        );
        assert_eq!(
            unbound("SELECT intro_id, group_id FROM introductions ORDER BY intro_id"),
            recorded["introductions"],
            "{name}: introductions"
        );
        assert_eq!(
            as_the_python_told(&events_since(&node, before_seq)),
            recorded["events"],
            "{name}: events"
        );
    }
}

/// `events` without what the Python runtime didn't tell: who holds a role, and
/// whom a failed removal was for.
fn as_the_python_told(events: &Value) -> Value {
    let mut told = events.as_array().unwrap().clone();
    told.retain(|e| e[1] != "removal_failed");
    for event in &mut told {
        if event[1] == "group_rejoined" {
            let roles = event[2].as_object_mut().unwrap().remove("roles");
            assert!(roles.is_some_and(|r| r.is_array()), "a role list");
        }
    }
    Value::Array(told)
}

/// The events written after `seq`, as the vector records them: an event's
/// id only as whether it has one.
fn events_since(node: &Native, seq: i64) -> Value {
    node.databases()
        .unwrap()
        .store()
        .transaction(|tx| {
            tx.query(
                "SELECT group_id, type, data, at, event_id FROM events WHERE seq > ? ORDER BY seq",
                &[SqlValue::Integer(seq)],
            )
        })
        .unwrap()
        .iter()
        .map(|r| {
            let data: Value = match &r[2] {
                SqlValue::Text(s) => serde_json::from_str(s).unwrap(),
                other => panic!("{other:?}"),
            };
            let id = match &r[4] {
                SqlValue::Null => Value::Null,
                _ => json!("<id>"),
            };
            json!([value(&r[0]), value(&r[1]), data, value(&r[3]), id])
        })
        .collect()
}

/// A roster kept as something other than a list of names fails the rejoin
/// alone, as a row no reader can use: nothing of the old membership is
/// forgotten on a guess.
#[test]
fn a_roster_that_isnt_a_list_fails_the_rejoin() {
    let (_dir, node, group) = node();
    set_up(
        &node,
        &json!([
            ["DELETE FROM members WHERE group_id = ?", [group]],
            [
                "INSERT INTO kv (key, value) VALUES (?, 'not a list')",
                [format!("group_roster/{group}")]
            ]
        ]),
    );
    let failed = node.transact(None, |t| {
        let host = GroupsHost::new(t);
        run_to_end(rejoined(&host, &group, "Again", ""))
            .unwrap()
            .map_err(|e| host.failure(&group, e))
    });
    assert_eq!(failed.unwrap_err().kind, crate::inbound::Kind::Fails);
}

/// A mismatch record that can't be read fails the rejoin the same way: the
/// alert it holds isn't dropped unseen, and the record stays.
#[test]
fn a_mismatch_record_that_cant_be_read_fails_the_rejoin() {
    let (_dir, node, group) = node();
    let key = format!("sas_mismatch/{group}");
    set_up(
        &node,
        &json!([["INSERT INTO kv (key, value) VALUES (?, 'not json')", [key]]]),
    );
    let failed = node.transact(None, |t| {
        let host = GroupsHost::new(t);
        run_to_end(rejoined(&host, &group, "Again", ""))
            .unwrap()
            .map_err(|e| host.failure(&group, e))
    });
    assert_eq!(failed.unwrap_err().kind, crate::inbound::Kind::Fails);
    let kept = rows(
        &node,
        "SELECT value FROM kv WHERE key = ?",
        &[SqlValue::Text(key)],
    );
    assert_eq!(kept, [json!(["not json"])]);
}

/// A new instance hears who holds a role only if the group is its own
/// identity's, and only if someone else holds one.
#[test]
fn only_the_owners_new_instance_hears_who_holds_a_role() {
    let (_dir, node, group) = node();
    let me = node.identity.id().clone();
    let told = |owner: &str, admins: Value, moderator: Value| {
        let policy = json!({"owner": owner, "admins": admins, "floor_moderator": moderator});
        set_up(
            &node,
            &json!([
                ["DELETE FROM events", []],
                [
                    "UPDATE groups SET policy = ? WHERE group_id = ?",
                    [policy.to_string(), group]
                ]
            ]),
        );
        node.transact(None, |t| {
            let host = GroupsHost::new(t);
            run_to_end(tell_roles_held(&host, &group))
                .unwrap()
                .map_err(|e| host.failure(&group, e))
        })
        .unwrap();
        let told = rows(
            &node,
            "SELECT data, agent_seq, notified FROM events WHERE type = 'roles_held'",
            &[],
        );
        told.into_iter()
            .map(|row| {
                assert_eq!((&row[1], &row[2]), (&Value::Null, &json!(1)), "the human's");
                let data: Value = serde_json::from_str(row[0].as_str().unwrap()).unwrap();
                let list = data["roles"].as_array().unwrap().clone();
                list.iter()
                    .map(|h| json!([h["identity"], h["roles"], h["seen"]]))
                    .collect::<Vec<_>>()
            })
            .collect::<Vec<_>>()
    };
    let silent: Vec<Vec<Value>> = Vec::new();
    assert_eq!(told(&me, json!([]), Value::Null), silent);
    assert_eq!(told(&me, json!([]), json!(me)), silent, "only its own");
    assert_eq!(
        told("ac:v0:owner", json!([me, "ac:v0:a"]), Value::Null),
        silent
    );
    assert_eq!(
        told(&me, json!(["ac:v0:a"]), json!(me)),
        [[
            json!(["ac:v0:a", ["admin"], "absent"]),
            json!([me, ["floor_moderator"], "unknown"]),
        ]]
    );
}

/// An instance that was removed kept only who was in the group: a role holder
/// from then is `unknown`, and one who wasn't there is new.
#[test]
fn after_a_removal_only_who_was_a_member_is_known() {
    let (_dir, node, group) = node();
    let me = node.identity.id().clone();
    let seen = |roster: Value| {
        set_up(
            &node,
            &json!([
                ["DELETE FROM events", []],
                ["DELETE FROM members WHERE group_id = ?", [group]],
                [
                    "INSERT OR REPLACE INTO kv (key, value) VALUES (?, ?)",
                    [format!("group_roster/{group}"), roster.to_string()]
                ]
            ]),
        );
        node.transact(None, |t| {
            let host = GroupsHost::new(t);
            let fail = |e| host.failure(&group, e);
            let before = run_to_end(rejoined(&host, &group, "Again", ""))
                .unwrap()
                .map_err(fail)?;
            crate::groups::refresh(&host, &group).map_err(fail)?;
            let policy = json!({"owner": "o", "admins": [me]}).to_string();
            t.stored(|tx| {
                tx.execute(
                    "UPDATE groups SET policy = ? WHERE group_id = ?",
                    &[SqlValue::Text(policy), SqlValue::Text(group.clone())],
                )
            })?;
            run_to_end(tell_rejoined(&host, &group, &before, ""))
                .unwrap()
                .map_err(fail)
        })
        .unwrap();
        let told = rows(
            &node,
            "SELECT json_extract(data, '$.roles[0].seen') FROM events \
             WHERE type = 'group_rejoined'",
            &[],
        );
        told[0][0].clone()
    };
    assert_eq!(seen(json!([me])), "unknown");
    assert_eq!(seen(json!(["ac:v0:peer-before"])), "new");
}

/// A join whose bookkeeping failed for good reads the members of the new
/// group, and nobody was told of them: they aren't known at the next rejoin,
/// whatever else took the group out of sync since.
#[test]
fn after_an_unfinished_join_nobody_is_known() {
    for (had, later) in [(true, None), (true, Some("missed")), (false, None)] {
        let (_dir, node, group) = node();
        let me = node.identity.id().clone();
        if had {
            set_up(
                &node,
                &json!([
                    ["UPDATE groups SET status = 'removed'", []],
                    ["DELETE FROM members", []],
                    [
                        "INSERT OR REPLACE INTO kv (key, value) VALUES (?, ?)",
                        [
                            format!("group_roster/{group}"),
                            json!(["ac:v0:peer-before"]).to_string()
                        ]
                    ]
                ]),
            );
        } else {
            set_up(
                &node,
                &json!([["DELETE FROM members", []], ["DELETE FROM groups", []]]),
            );
        }
        node.transact(None, |t| node.joined_out_of_sync(t, &group, None))
            .unwrap();
        if let Some(reason) = later {
            node.out_of_sync(&group, reason, None, Vec::new()).unwrap();
        }
        let again = || {
            node.transact(None, |t| {
                let host = GroupsHost::new(t);
                let fail = |e| host.failure(&group, e);
                let before = run_to_end(rejoined(&host, &group, "Again", ""))
                    .unwrap()
                    .map_err(fail)?;
                crate::groups::refresh(&host, &group).map_err(fail)?;
                let policy = json!({"owner": "o", "admins": [me]}).to_string();
                t.stored(|tx| {
                    tx.execute(
                        "UPDATE groups SET policy = ?",
                        &[SqlValue::Text(policy.clone())],
                    )
                })?;
                run_to_end(tell_rejoined(&host, &group, &before, ""))
                    .unwrap()
                    .map_err(fail)
            })
            .unwrap();
            let sql = "SELECT json_extract(data, '$.roles[0].seen') FROM events \
                       WHERE type = 'group_rejoined' ORDER BY seq DESC LIMIT 1";
            rows(&node, sql, &[])[0][0].clone()
        };
        assert_eq!(again(), "unknown", "{had} {later:?}");
        // The human has heard of them now.
        assert_eq!(again(), "known", "{had} {later:?}");
    }
}
