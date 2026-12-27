//! Every removal that this instance queues is noted in the core first.

use serde_json::{Value, json};

use super::*;
use crate::commit::CommitHost;
use crate::node::commits::Committer;
use crate::node::group_timer::tests::core_peer;
use crate::node::test_support::{Native, node, query};
use crate::platform::SqlValue;
use crate::rules::connections::ConnectionsHost;
use crate::store::invites::Approval;
use crate::tokens::HumanDigest;

const TOKEN: &str = "human token";

/// A node whose core keeps what a re-sync needs, and a member of its group:
/// identity, instance id and mailbox.
pub(in crate::node) struct World {
    dir: tempfile::TempDir,
    pub node: Native,
    pub group: String,
    pub peer: String,
    pub instance: String,
    pub mailbox: String,
}

pub(in crate::node) fn world() -> World {
    world_on(node())
}

/// [`world`], and what makes every read of its core fail from then on.
pub(in crate::node) fn world_with_a_core_to_fail() -> (World, impl Fn()) {
    use crate::node::test_support::{fail_core_store, node_on_keys};

    let keys = std::sync::Arc::new(crate::platform::MemoryKeyStore::new());
    let clock = agentconnect_core::clock::FakeClock::new(std::time::Duration::from_hours(482_136));
    let timer = std::sync::Arc::new(crate::platform::TokioTimer);
    let w = world_on(node_on_keys(
        std::sync::Arc::new(clock),
        timer,
        keys.clone(),
    ));
    let dir = w.dir.path().to_owned();
    (w, move || fail_core_store(&dir, keys.as_ref()))
}

fn world_on((dir, node, group): (tempfile::TempDir, Native, String)) -> World {
    node.databases()
        .unwrap()
        .client()
        .lock()
        .unwrap()
        .keep_epoch_keys_for_testing(true);
    let peer = core_peer(&node, &group);
    let (instance, mailbox) = in_core(&node, &group, |g, _| {
        let members = g.members().unwrap();
        let m = members.iter().find(|m| m.identity == peer).unwrap();
        (m.instance_id_hex(), m.mailbox_id.clone())
    });
    let instances = json!([{"instance_id": instance}]).to_string();
    node.tx(|tx| {
        tx.execute(
            "INSERT INTO members (group_id, identity, instances) VALUES (?, ?, ?)",
            &[&group, &peer, &instances].map(|v| SqlValue::Text(v.clone())),
        )
    })
    .unwrap();
    World {
        dir,
        node,
        group,
        peer,
        instance,
        mailbox,
    }
}

pub(in crate::node) fn in_core<R>(
    node: &Native,
    group: &str,
    f: impl FnOnce(
        &mut agentconnect_core::Group,
        &agentconnect_core::Client<agentconnect_core::SqliteStore>,
    ) -> R,
) -> R {
    let databases = node.databases().unwrap();
    let client = databases.client().lock().unwrap();
    let gid = b64_decode(group, "group_id").unwrap();
    f(&mut client.load_group(&gid).unwrap().unwrap(), &client)
}

impl World {
    /// The core's notes, and the removals in the outbox.
    pub fn state(&self) -> (Vec<(String, Option<String>)>, Vec<Value>) {
        let noted = in_core(&self.node, &self.group, |g, c| g.noted_removals(c).unwrap());
        let rows = query(
            &self.node,
            "SELECT json_extract(payload, '$.intent') FROM outbox WHERE kind = 'commit'",
        );
        let intents = rows.into_iter().map(|mut r| match r.remove(0) {
            SqlValue::Text(intent) => serde_json::from_str(&intent).unwrap(),
            other => panic!("{other:?}"),
        });
        (
            noted.into_iter().map(|n| (n.identity, n.mailbox)).collect(),
            intents.collect(),
        )
    }

    pub fn one(&self) -> Value {
        json!({"type": "remove_instances", "identity": self.peer, "instances": [self.instance]})
    }

    pub fn all(&self) -> Value {
        json!({"type": "remove", "identity": self.peer})
    }

    /// The peer owned the group, and is voted out.
    pub fn succession(&self) -> Value {
        json!({"type": "succession", "old_owner": self.peer, "new_owner": self.node.me()})
    }

    /// Exactly this instance is noted, and its removal queued.
    fn one_is_noted(&self) {
        let noted = vec![(self.peer.clone(), Some(self.mailbox.clone()))];
        assert_eq!(self.state(), (noted, vec![self.one()]));
    }
}

/// The human removes a member, or only one of its instances.
#[tokio::test]
async fn a_persons_removal_is_noted() {
    for body in [json!({}), json!({"instances": true})] {
        let w = world();
        let one = body["instances"] == true;
        let body = if one {
            json!({"instances": [w.instance]})
        } else {
            body
        };
        let proof = HumanDigest::for_tests(TOKEN);
        let human = proof.admit(TOKEN).unwrap();
        w.node
            .remove_member(&human, &w.group, &w.peer, &Json::from(&body))
            .unwrap();
        if one {
            w.one_is_noted();
        } else {
            assert_eq!(w.state(), (vec![(w.peer.clone(), None)], vec![w.all()]));
        }
    }
}

/// A rule's connection ends.
#[tokio::test]
async fn the_removal_that_ends_a_connection_is_noted() {
    let w = world();
    let intent = Json::from(&w.one());
    w.node
        .transact(None, |t| {
            let host = crate::node::api::hosts::ApiHost::new(t);
            t.stored(|tx| host.enqueue_commit(tx, &w.group, &intent))
        })
        .unwrap();
    w.one_is_noted();
}

/// A join is undone: its rule was withdrawn, or its Welcome can't be sent.
#[tokio::test]
async fn the_removal_that_undoes_a_join_is_noted() {
    for withdrawn in [true, false] {
        let w = world();
        let approval = Approval {
            request_id: "req-1".into(),
            invite_id: "i-1".into(),
            group_id: w.group.clone(),
            request: String::new(),
            identity: w.peer.clone(),
            display_name: "peer".into(),
            mailbox_id: w.mailbox.clone(),
            received_at: 0,
            status: "approving".into(),
            instance_id: Some(w.instance.clone()),
        };
        let group = w
            .node
            .tx(|tx| crate::store::groups::get(tx, &w.group))
            .unwrap()
            .unwrap();
        let c = Committer::new(&w.node);
        if withdrawn {
            c.undo_join(7, &group, &Json::Null, &approval).unwrap();
        } else {
            c.welcome_failed(7, &group, &Json::Null, &approval).unwrap();
        }
        w.one_is_noted();
    }
}

/// The transaction that queues the removal is rolled back, as by a crash: the
/// note is there, and never a row without one.
#[tokio::test]
async fn a_crash_leaves_a_note_too_many() {
    let w = world();
    let payload = Json::from(&json!({"intent": w.one()}));
    let databases = w.node.databases().unwrap();
    let done = w.node.tx(|tx| {
        enqueue_commit(&databases, tx, &w.group, &payload, 0)?;
        Err::<(), _>(StorageError::Backend("crash".into()))
    });
    assert!(done.is_err());
    let noted = vec![(w.peer.clone(), Some(w.mailbox.clone()))];
    assert_eq!(w.state(), (noted, vec![]));
}

impl World {
    /// A commit's row as an earlier version left it, with no note.
    pub fn old_row(&self, payload: &str, state: &str) {
        let row = [&self.group, payload, state].map(|v: &str| SqlValue::Text(v.to_owned()));
        let queue = "INSERT INTO outbox (kind, group_id, payload, state, created_at) \
             VALUES ('commit', ?, ?, ?, 0)";
        self.node.tx(|tx| tx.execute(queue, &row)).unwrap();
    }

    fn keep_notes(&self, on: bool) {
        let databases = self.node.databases().unwrap();
        let mut client = databases.client().lock().unwrap();
        client.keep_epoch_keys_for_testing(on);
    }

    pub fn noted(&self) -> Vec<Option<String>> {
        let noted = in_core(&self.node, &self.group, |g, c| g.noted_removals(c).unwrap());
        noted.into_iter().map(|n| n.mailbox).collect()
    }
}

/// Removals that were queued, or refused by the relay, before the core kept
/// notes are noted at the first start at which it does, not at one before it.
/// A row that can't be read keeps no other from it.
#[tokio::test]
async fn removals_from_before_the_notes_are_noted_at_the_start() {
    for state in ["queued", "refused"] {
        let w = world();
        w.old_row("{", state);
        w.old_row("{}", state);
        w.old_row(&json!({"intent": w.one()}).to_string(), state);
        w.keep_notes(false);
        w.node.recover();
        w.keep_notes(true);
        assert_eq!(w.noted(), [], "{state}: nothing is kept yet");
        w.node.recover();
        assert_eq!(w.noted(), [Some(w.mailbox.clone())], "{state}");
    }
}

/// The start can't record that it noted them: the next one does it again.
#[tokio::test]
async fn a_start_that_fails_to_note_them_is_followed_by_another() {
    let w = world();
    w.old_row(&json!({"intent": w.one()}).to_string(), "queued");
    let sql = |sql: &str| w.node.tx(|tx| tx.execute(sql, &[])).unwrap();
    let recorded = || {
        let sql = format!("SELECT 1 FROM kv WHERE key = '{NOTED}'");
        query(&w.node, &sql).len()
    };
    sql(&format!(
        "CREATE TRIGGER stuck BEFORE INSERT ON kv WHEN new.key = '{NOTED}' \
         BEGIN SELECT RAISE(ABORT, 'disk I/O error'); END"
    ));
    w.node.recover();
    assert_eq!(recorded(), 0);
    sql("DROP TRIGGER stuck");
    w.node.recover();
    assert_eq!(recorded(), 1);
    assert_eq!(w.noted(), [Some(w.mailbox.clone())]);
}

/// The core notes the old owner as it builds a succession. One that was built
/// before the notes began is noted at the start; one that isn't built yet is
/// noted when it is.
#[tokio::test]
async fn a_succession_built_before_the_notes_is_noted_at_the_start() {
    for state in ["queued", "refused"] {
        for built in [false, true] {
            let w = world();
            let mut row = json!({"intent": w.succession()});
            if built {
                row["env"] = json!({});
            }
            w.old_row(&row.to_string(), state);
            w.node.recover();
            let noted = if built { vec![None] } else { vec![] };
            assert_eq!(w.noted(), noted, "{state}, built: {built}");
        }
    }
}

/// A note that ended, as when the person took the removal back or added the
/// member again, doesn't come back at a later start: the refused row is still
/// there.
#[tokio::test]
async fn a_note_that_ended_stays_ended_after_a_restart() {
    let w = world();
    w.old_row(&json!({"intent": w.one()}).to_string(), "refused");
    w.node.recover();
    in_core(&w.node, &w.group, |g, c| {
        let mailboxes = [w.mailbox.clone()];
        g.withdraw_removal(c, &w.peer, Some(&mailboxes)).unwrap();
    });
    w.node.recover();
    assert_eq!(w.noted(), []);
}

/// Other commits note nobody. Nor does an instance that isn't in the group, or
/// a group the core doesn't have: the commit fails by itself later.
#[tokio::test]
async fn what_removes_nobody_is_queued_without_a_note() {
    let w = world();
    let gone = json!({
        "type": "remove_instances", "identity": w.peer, "instances": ["0000000000000000"],
    });
    let databases = w.node.databases().unwrap();
    // One that names nobody fails when its turn comes.
    let nobody = json!({"type": "remove"});
    for intent in [json!({"type": "update"}), gone, nobody] {
        let payload = Json::from(&json!({"intent": intent}));
        w.node
            .tx(|tx| enqueue_commit(&databases, tx, &w.group, &payload, 0))
            .unwrap();
    }
    let payload = Json::from(&json!({"intent": w.all()}));
    w.node
        .tx(|tx| enqueue_commit(&databases, tx, "bm9uZQ", &payload, 0))
        .unwrap();
    let (noted, queued) = w.state();
    assert_eq!((noted, queued.len()), (vec![], 4));
}

/// The approval of a knock fails once the knocker was added, or had failed
/// before the Add came in: their removal is noted. If the core can't note it,
/// the approval ends all the same, no removal is queued, and the human hears of
/// it once.
#[tokio::test]
async fn the_removal_after_a_failed_approval_is_noted() {
    use crate::node::knocks::{after_add, tests::seed};
    use crate::node::test_support::{fail_core_store, node_on_keys};

    // The state of the request, and what of it can't be read.
    let cases = [
        ("approving", "UPDATE auto_connections SET expires_at = 'x'"),
        ("approving", "UPDATE knock_requests SET lapses_at = 'x'"),
        ("failed", "UPDATE knock_requests SET lapses_at = 'x'"),
    ];
    for (state, damage) in cases {
        for noted in [true, false] {
            let what = format!("{state}, {damage}, {noted}");
            let keys = std::sync::Arc::new(crate::platform::MemoryKeyStore::new());
            let hours = std::time::Duration::from_hours(482_136);
            let clock = std::sync::Arc::new(agentconnect_core::clock::FakeClock::new(hours));
            let timer = std::sync::Arc::new(crate::platform::TokioTimer);
            let w = world_on(node_on_keys(clock, timer, keys.clone()));
            seed(&w.node, state, &w.group, Some("od"));
            w.node
                .tx(|tx| {
                    tx.execute(
                        "INSERT INTO auto_connections (group_id, identity, rule, anchor, via, \
                         request_id, rule_hash, approved_at) VALUES (?, ?, 'od', \
                         'owner_domain', 'knock', 'kn-1', 'h-od', 0)",
                        &[&w.group, &w.peer].map(|v| SqlValue::Text(v.clone())),
                    )?;
                    tx.execute(
                        "UPDATE knock_requests SET identity = ?",
                        &[SqlValue::Text(w.peer.clone())],
                    )?;
                    tx.execute(damage, &[])
                })
                .unwrap();
            if !noted {
                fail_core_store(w.dir.path(), keys.as_ref());
            }
            let row = w.node.tx(|tx| crate::store::groups::get(tx, &w.group));
            let row = row.unwrap().unwrap();
            let intent = Json::from(&json!({"type": "knock_add", "request_id": "kn-1"}));
            for _ in 0..2 {
                let sent = json!({"intent": {}, "welcome": "x", "welcome_sent": true});
                let mut payload = Json::from(&sent);
                let _ = after_add(&w.node, 1, &row, &intent, &mut payload).await;
            }
            let failed = "SELECT 1 FROM knock_requests WHERE status = 'failed'";
            assert_eq!(query(&w.node, failed).len(), 1, "{what}");
            let told = "SELECT json_extract(data, '$.code') FROM events \
                 WHERE type = 'knock_approval_failed'";
            let told = query(&w.node, told);
            let code = |code: &str| vec![vec![SqlValue::Text(code.into())]];
            if noted {
                let one = vec![(w.peer.clone(), None)];
                assert_eq!(w.state(), (one, vec![w.all()]), "{what}");
                let first = if state == "failed" {
                    vec![]
                } else {
                    code("failed")
                };
                assert_eq!(told, first, "{what}");
            } else {
                let queued = "SELECT 1 FROM outbox WHERE kind = 'commit'";
                assert_eq!(query(&w.node, queued).len(), 0, "{what}");
                assert_eq!(told, code("not_noted"), "{what}");
            }
        }
    }
}

/// Only this module queues a removal that a person asked for, or that undoes
/// what this instance added. A commit that is queued elsewhere is neither, and
/// is listed here with its kind: the core notes the old owner of a succession
/// when it builds the commit.
#[test]
fn every_removal_is_queued_through_its_note() {
    let known = [
        ("approvals.rs", 1),            // `add`
        ("knocks/owner/approve.rs", 1), // `knock_add`
        ("node/groups.rs", 1),          // `proposals`
        ("node/noted.rs", 1),           // every removal
        ("node/outbox.rs", 1),          // `update`
        ("node/send.rs", 1),            // messages
        ("node/succession.rs", 1),      // `succession`
    ];
    let src = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut dirs = vec![src.clone()];
    let mut found = std::collections::BTreeMap::new();
    while let Some(dir) = dirs.pop() {
        for entry in std::fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            let name = path.file_name().unwrap().to_str().unwrap();
            if path.is_dir() {
                dirs.push(path);
                continue;
            }
            if path.extension().is_none_or(|e| e != "rs") || name.ends_with("tests.rs") {
                continue;
            }
            let text = std::fs::read_to_string(&path).unwrap();
            let text = text.split("mod tests {").next().unwrap();
            let calls = text.split("outbox::enqueue(").skip(1).filter(|call| {
                let kind = call.split(',').nth(1).unwrap().trim();
                kind != "\"app\"" && kind != "\"frame\""
            });
            let calls = calls.count();
            if calls != 0 {
                let file = path.strip_prefix(&src).unwrap();
                found.insert(file.to_str().unwrap().replace('\\', "/"), calls);
            }
        }
    }
    let known = known.map(|(file, calls)| (file.to_owned(), calls));
    assert_eq!(found, known.into());
}

/// Two groups, each with a connection whose lifetime is over; `damage` runs on
/// the core's store, and with `refused` the first one can't be ended. After one pass of the knock timer: which connections
/// stopped, how many removals are queued, and the codes that the human is told.
fn two_due_connections(
    keeps: bool,
    damage: Option<&str>,
    refused: bool,
) -> (Vec<bool>, usize, Vec<Value>) {
    use crate::knocks::owner::KnockOwnerHost as _;
    use crate::node::test_support::{core_store, node_on_keys};

    let keys = std::sync::Arc::new(crate::platform::MemoryKeyStore::new());
    let clock = agentconnect_core::clock::FakeClock::new(std::time::Duration::from_hours(482_136));
    let timer = std::sync::Arc::new(crate::platform::TokioTimer);
    let (dir, node, group) = node_on_keys(std::sync::Arc::new(clock), timer, keys.clone());
    let peer = core_peer(&node, &group);
    let w = World {
        instance: String::new(),
        mailbox: String::new(),
        dir,
        node,
        group,
        peer,
    };
    w.keep_notes(true);
    let instance = in_core(&w.node, &w.group, |g, c| {
        // So that there is a record to damage.
        g.note_removal(c, "ac:v0:someone", None).unwrap();
        let members = g.members().unwrap();
        let m = members.iter().find(|m| m.identity == w.peer).unwrap();
        m.instance_id_hex()
    });
    let instances = json!([{"instance_id": instance, "mailbox_id": "mb-k"}]).to_string();
    let other = "bm9uZW5vbmVub25lbm9uZQ".to_owned();
    w.node
        .tx(|tx| {
            let texts = |v: &[&String]| -> Vec<SqlValue> {
                v.iter().map(|v| SqlValue::Text((*v).clone())).collect()
            };
            let columns = tx.query(
                "SELECT group_concat(name, ', ') FROM pragma_table_info('groups') \
                 WHERE name != 'group_id'",
                &[],
            )?;
            let SqlValue::Text(columns) = &columns[0][0] else {
                panic!("{columns:?}")
            };
            tx.execute(
                &format!(
                    "INSERT INTO groups (group_id, {columns}) SELECT ?, {columns} FROM groups \
                     WHERE group_id = ?"
                ),
                &texts(&[&other, &w.group]),
            )?;
            for (group, request) in [(&w.group, "kn-0"), (&other, "kn-1")] {
                tx.execute(
                    "INSERT INTO members (group_id, identity, instances) VALUES (?, ?, ?)",
                    &texts(&[group, &w.peer, &instances]),
                )?;
                tx.execute(
                    "INSERT INTO auto_connections (group_id, identity, rule, anchor, via, \
                     request_id, rule_hash, approved_at, expires_at, mailbox_id) \
                     VALUES (?, ?, 'od', 'owner_domain', 'knock', ?, 'h-od', 0, 1, 'mb-k')",
                    &texts(&[group, &w.peer, &request.to_owned()]),
                )?;
            }
            Ok(())
        })
        .unwrap();
    if let Some(damage) = damage {
        let core = core_store(w.dir.path(), keys.as_ref());
        assert_ne!(core.execute(damage, []).unwrap(), 0);
    }
    w.keep_notes(keeps);
    let host = crate::node::knocks::NodeKnockHost::new(&w.node).unwrap();
    if refused {
        let stuck = format!(
            "CREATE TRIGGER stuck BEFORE UPDATE ON auto_connections WHEN old.group_id = '{}' \
             BEGIN SELECT RAISE(ABORT, 'disk I/O error'); END",
            w.group
        );
        w.node.tx(|tx| tx.execute(&stuck, &[])).unwrap();
    }
    assert_eq!(host.end_due().is_err(), refused);
    let ending = "SELECT ending IS NOT NULL FROM auto_connections ORDER BY rowid";
    let stopped = query(&w.node, ending)
        .iter()
        .map(|r| r[0] == SqlValue::Integer(1))
        .collect();
    let queued = query(&w.node, "SELECT 1 FROM outbox WHERE kind = 'commit'").len();
    let told = "SELECT json_extract(data, '$.code') FROM events \
         WHERE type = 'auto_connection_end_failed'";
    let told = query(&w.node, told)
        .into_iter()
        .map(|mut r| match r.remove(0) {
            SqlValue::Text(code) => code.into(),
            other => panic!("{other:?}"),
        });
    (stopped, queued, told.collect())
}

/// Whom the removal is for can't be noted: delivery stops all the same, no
/// removal is queued without a note, and the human hears it. The connections
/// after that one end as ever.
#[tokio::test]
async fn a_connection_stops_also_if_its_removal_cant_be_noted() {
    let damage = "UPDATE agentconnect_records SET value = 'x' \
         WHERE instr(CAST(key AS TEXT), 'resync-standing') > 0";
    assert_eq!(
        two_due_connections(true, None, false),
        (vec![true, true], 2, vec![])
    );
    assert_eq!(
        two_due_connections(true, Some(damage), false),
        (vec![true, true], 1, vec![json!("not_noted")])
    );
}

/// The store refuses to end one connection: the pass fails and is tried again,
/// but the connections after that one have ended.
#[tokio::test]
async fn a_connection_that_cant_be_ended_keeps_no_other() {
    let ended = two_due_connections(true, None, true);
    assert_eq!(ended, (vec![false, true], 1, vec![]));
}

/// While the core keeps no notes, a removal is queued whatever state the group
/// is in there.
#[tokio::test]
async fn without_notes_a_removal_doesnt_need_the_core() {
    let damage = "UPDATE openmls_group_data SET group_data = 'x'";
    assert_eq!(
        two_due_connections(false, Some(damage), false),
        (vec![true, true], 2, vec![])
    );
}
