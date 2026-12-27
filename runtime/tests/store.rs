//! The typed store reads what the Python store wrote, in the data directory
//! the Python runtime made (`testdata/data-dir/`), writes rows the Python
//! store reads the same way, and names only columns the Python schema has
//! (ADR-011, phase 2: the schema stays the Python store's).

use std::path::{Path, PathBuf};

use agentconnect_core::db::DAEMON_DB_INFO;
use agentconnect_core::provider::DbKey;
use agentconnect_runtime::data_dir::{DB_KEY, DataDir};
use agentconnect_runtime::platform::{
    KeyStore, MemoryKeyStore, SqlCipherStorage, SqlValue, Storage, StorageError,
};
use agentconnect_runtime::store::queue::{self, Audience};
use agentconnect_runtime::store::schema::{SAS_RESET_NOTICE, SAS_RUN_MARKER};
use agentconnect_runtime::store::{Store, admissions, events, groups, inbox, kv, members};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

/// The fixture's database key is SHA-256 of this label.
const DB_KEY_LABEL: &[u8] = b"agentconnect/test/data-dir-db-key";

fn testdata(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../testdata")
        .join(name)
}

fn expected() -> Value {
    serde_json::from_str(&std::fs::read_to_string(testdata("data-dir.json")).unwrap()).unwrap()
}

/// The fixture's daemon database, a copy, behind the typed store.
fn open() -> (tempfile::TempDir, Store<SqlCipherStorage>) {
    let dir = tempfile::tempdir().unwrap();
    for name in ["mls.sqlite3", "daemon.sqlite3"] {
        std::fs::copy(testdata("data-dir").join(name), dir.path().join(name)).unwrap();
    }
    let store = Store::new(start(dir.path()).unwrap());
    (dir, store)
}

/// The daemon database in `dir`, opened as a start of the node opens it.
fn start(dir: &Path) -> Result<SqlCipherStorage, StorageError> {
    let keys = MemoryKeyStore::new();
    keys.put(DB_KEY, &Sha256::digest(DB_KEY_LABEL)).unwrap();
    DataDir::open(dir, &keys).map(|data| data.daemon)
}

fn columns(store: &Store<SqlCipherStorage>, table: &str) -> Vec<String> {
    store
        .transaction(|tx| tx.query(&format!("PRAGMA table_info({table})"), &[]))
        .unwrap()
        .into_iter()
        .map(|r| match &r[1] {
            SqlValue::Text(name) => name.clone(),
            other => panic!("{other:?}"),
        })
        .collect()
}

#[test]
fn every_column_read_is_in_the_python_schema() {
    let (_dir, store) = open();
    let have = columns(&store, "groups");
    // The groups row reads every column the Python store has, in its order.
    assert_eq!(have, groups::COLUMNS);
    let have = columns(&store, "members");
    for column in members::COLUMNS {
        assert!(have.iter().any(|c| c == column), "members.{column}");
    }
    assert_eq!(columns(&store, "kv"), ["key", "value"]);
}

#[test]
fn the_group_the_python_runtime_made_reads_as_its_row() {
    let (_dir, store) = open();
    let want = expected();
    let gid = want["group_id"].as_str().unwrap();
    let group = store.group(gid).unwrap().unwrap();
    assert_eq!(group.group_id, gid);
    assert_eq!(group.name, want["name"].as_str().unwrap());
    assert_eq!(group.purpose, want["purpose"].as_str().unwrap());
    assert_eq!(group.epoch, want["epoch"].as_i64().unwrap());
    assert_eq!(group.status, "active");
    assert!(!group.out_of_sync && !group.hidden && !group.tier);
    assert_eq!(group.policy["owner"], want["identity"]);
    assert_eq!(store.groups().unwrap(), vec![group]);
    assert_eq!(store.group("no-such-group").unwrap(), None);
    let members = store.members(gid).unwrap();
    let identities: Vec<_> = members.iter().map(|m| m.identity.as_str()).collect();
    assert_eq!(identities, [want["identity"].as_str().unwrap()]);
    assert_eq!(members[0].role, "owner");
}

#[test]
fn kv_rows_round_trip_and_a_transaction_keeps_all_or_nothing() {
    let (_dir, store) = open();
    assert_eq!(store.kv_get("phase2/test").unwrap(), None);
    store.kv_set("phase2/test", "one").unwrap();
    store.kv_set("phase2/test", "two").unwrap();
    assert_eq!(store.kv_get("phase2/test").unwrap().as_deref(), Some("two"));
    // Two writes in one transaction that fails: neither is kept.
    let failed: Result<(), StorageError> = store.transaction(|tx| {
        kv::set(tx, "phase2/a", "x")?;
        kv::set(tx, "phase2/b", "y")?;
        Err(StorageError::Aborted("test".into()))
    });
    assert!(failed.is_err());
    assert_eq!(store.kv_get("phase2/a").unwrap(), None);
    assert_eq!(store.kv_get("phase2/b").unwrap(), None);
}

/// Rows as the Python store writes them (JSON in TEXT, 0 and 1 for
/// booleans, NULL for absent options) read back as their types; one it
/// would never write is an error, never a guess.
#[test]
fn rows_decode_the_python_stores_encodings_and_refuse_others() {
    let (_dir, store) = open();
    let gid = expected()["group_id"].as_str().unwrap().to_owned();
    store
        .transaction(|tx| {
            tx.execute(
                "UPDATE groups SET hidden = 1, origin = ?, adapters = ?, out_of_sync = 1, \
                 out_of_sync_reason = 'welcome_failed' WHERE group_id = ?",
                &[
                    SqlValue::Text(r#"{"kind":"knock","directory":"d","name":"n"}"#.into()),
                    SqlValue::Text(r#"["a2a","sse"]"#.into()),
                    SqlValue::Text(gid.clone()),
                ],
            )?;
            tx.execute(
                "INSERT INTO members (group_id, identity, display_name, role, verified, \
                 instances, verified_epoch) VALUES (?, 'ac:v0:peer', NULL, 'member', 0, \
                 '[{\"instance_id\":\"00\"}]', 3)",
                &[SqlValue::Text(gid.clone())],
            )
            .map(drop)
        })
        .unwrap();
    let group = store.group(&gid).unwrap().unwrap();
    assert!(group.hidden && group.out_of_sync);
    assert_eq!(group.out_of_sync_reason.as_deref(), Some("welcome_failed"));
    assert_eq!(
        group.origin,
        Some(json!({"kind": "knock", "directory": "d", "name": "n"}))
    );
    assert_eq!(
        group.adapters,
        Some(vec!["a2a".to_owned(), "sse".to_owned()])
    );
    let peer = store
        .members(&gid)
        .unwrap()
        .into_iter()
        .find(|m| m.identity == "ac:v0:peer")
        .unwrap();
    // Unverified: no verified epoch, whatever the column holds (as Python).
    assert_eq!((peer.verified, peer.verified_epoch), (false, None));
    assert_eq!(peer.instances, [json!({"instance_id": "00"})]);

    for bad in [
        "hidden = 2",
        "policy = 'not json'",
        "adapters = '{\"a\":1}'",
        "epoch = 'x'",
        "name = X'41'",
    ] {
        let (_d, fresh) = open();
        fresh
            .transaction(|tx| {
                tx.execute(
                    &format!("UPDATE groups SET {bad} WHERE group_id = ?"),
                    &[SqlValue::Text(gid.clone())],
                )
                .map(drop)
            })
            .unwrap();
        assert!(
            matches!(fresh.group(&gid), Err(StorageError::Corrupt(_))),
            "{bad}"
        );
    }
}

#[test]
fn table_functions_compose_in_one_transaction() {
    let (_dir, store) = open();
    let gid = expected()["group_id"].as_str().unwrap().to_owned();
    let (group, owner) = store
        .transaction(|tx| {
            kv::set(tx, "phase2/seen", "1")?;
            let group = groups::get(tx, &gid)?;
            let members = members::of(tx, &gid)?;
            Ok((group, members))
        })
        .unwrap();
    assert!(group.is_some());
    assert_eq!(owner.len(), 1);
    assert_eq!(store.kv_get("phase2/seen").unwrap().as_deref(), Some("1"));
}

/// The one-time reset of verified flags (SPEC 11.8) and its marker are one
/// transaction: a start cut off between them leaves neither, so the next one
/// resets.
#[test]
fn a_reset_of_the_verified_flags_that_is_cut_off_is_done_at_the_next_start() {
    let (dir, store) = open();
    let gid = expected()["group_id"].as_str().unwrap().to_owned();
    let run = |db: &SqlCipherStorage, sql: &str| {
        db.transaction(|tx| tx.execute(sql, &[]).map(drop)).unwrap();
    };
    let flags = |db: &SqlCipherStorage| {
        db.transaction(|tx| {
            let verified = members::of(tx, &gid)?.iter().filter(|m| m.verified).count();
            let notice = kv::get(tx, SAS_RESET_NOTICE)?;
            Ok((verified, kv::get(tx, SAS_RUN_MARKER.0)?, notice))
        })
        .unwrap()
    };
    // A database from before the marker, with a verified member, in which
    // writing the marker fails.
    let db = store.storage();
    run(db, "UPDATE members SET verified = 1, verified_epoch = 3");
    run(
        db,
        "DELETE FROM kv WHERE key IN ('schema/sas_run', 'notice/sas_reset')",
    );
    run(
        db,
        "CREATE TRIGGER cut_off BEFORE INSERT ON kv WHEN NEW.key = 'schema/sas_run' \
         BEGIN SELECT RAISE(ABORT, 'cut off'); END",
    );
    let (verified, _, _) = flags(db);
    assert!(verified > 0);
    drop(store);

    assert!(start(dir.path()).is_err());

    let key = DbKey::from_bytes(&Sha256::digest(DB_KEY_LABEL))
        .unwrap()
        .derive(DAEMON_DB_INFO);
    let db = SqlCipherStorage::open(&dir.path().join("daemon.sqlite3"), &key).unwrap();
    assert_eq!(flags(&db), (verified, None, None));
    run(&db, "DROP TRIGGER cut_off");
    drop(db);

    let db = start(dir.path()).unwrap();
    let marked = Some(SAS_RUN_MARKER.1.to_owned());
    assert_eq!(flags(&db), (0, marked, Some(verified.to_string())));
}

/// The update that keeps "verified" for each device is one transaction with
/// its marker: a start cut off in it leaves the members as they were, with
/// nothing told, and the next one does it.
#[test]
fn an_update_to_verified_devices_that_is_cut_off_is_done_at_the_next_start() {
    let (dir, store) = open();
    let gid = expected()["group_id"].as_str().unwrap().to_owned();
    let run = |db: &SqlCipherStorage, sql: &str| {
        db.transaction(|tx| tx.execute(sql, &[]).map(drop)).unwrap();
    };
    let found = |db: &SqlCipherStorage| {
        db.transaction(|tx| {
            let verified = members::of(tx, &gid)?.iter().filter(|m| m.verified).count();
            let confirmed = admissions::load(tx, &gid)?;
            let confirmed = confirmed.all().iter().filter(|a| a.confirmed).count();
            Ok((verified, confirmed, admissions::notices(tx)?.len()))
        })
        .unwrap()
    };
    let db = store.storage();
    run(db, "DELETE FROM admissions");
    run(db, "DELETE FROM kv WHERE key LIKE '%/admissions%'");
    run(
        db,
        "INSERT OR REPLACE INTO members (group_id, identity, role, verified, verified_epoch, \
         instances) SELECT group_id, 'ac:v0:early', 'member', 1, 3, \
         '[{\"instance_id\": \"1\", \"mailbox_id\": \"1\", \"joined_epoch\": 1}, \
         {\"instance_id\": \"2\", \"mailbox_id\": \"2\", \"joined_epoch\": 4}]' FROM groups LIMIT 1",
    );
    run(
        db,
        "CREATE TRIGGER cut_off BEFORE INSERT ON kv WHEN NEW.key = 'schema/admissions' \
         BEGIN SELECT RAISE(ABORT, 'cut off'); END",
    );
    let (before, ..) = found(db);
    assert!(before > 0);
    drop(store);

    assert!(start(dir.path()).is_err());

    let key = DbKey::from_bytes(&Sha256::digest(DB_KEY_LABEL))
        .unwrap()
        .derive(DAEMON_DB_INFO);
    let db = SqlCipherStorage::open(&dir.path().join("daemon.sqlite3"), &key).unwrap();
    assert_eq!(found(&db), (before, 0, 0));
    run(&db, "DROP TRIGGER cut_off");
    drop(db);

    let db = start(dir.path()).unwrap();
    let (verified, confirmed, told) = found(&db);
    assert!(verified < before, "one device came later");
    assert_eq!((confirmed, told), (1, 1));
}

#[test]
fn a_verified_member_keeps_its_epoch_and_bad_instances_are_refused() {
    let (_dir, store) = open();
    let gid = expected()["group_id"].as_str().unwrap().to_owned();
    let add = |instances: &str| {
        store
            .storage()
            .transaction(|tx| {
                tx.execute(
                    "INSERT OR REPLACE INTO members (group_id, identity, role, verified, \
                     instances, verified_epoch) VALUES (?, 'ac:v0:v', 'member', 1, ?, 7)",
                    &[
                        SqlValue::Text(gid.clone()),
                        SqlValue::Text(instances.into()),
                    ],
                )
                .map(drop)
            })
            .unwrap();
    };
    add("[]");
    let verified = store
        .members(&gid)
        .unwrap()
        .into_iter()
        .find(|m| m.identity == "ac:v0:v")
        .unwrap();
    assert_eq!(
        (verified.verified, verified.verified_epoch),
        (true, Some(7))
    );
    add("{}");
    assert!(matches!(store.members(&gid), Err(StorageError::Corrupt(_))));
}

/// Inbox rows the Python store wouldn't write are refused, not misread: a
/// delivery that isn't JSON text (or holds what both runtimes can't hold
/// exactly), and a pending count or receipt time that isn't an integer.
#[test]
fn inbox_rows_the_python_store_wouldnt_write_are_refused() {
    let (_dir, store) = open();
    let gid = "g-refused";
    store
        .transaction(|tx| {
            inbox::record(tx, "ac:v0:a", "m1", Some(gid), "pending", 1, None, None)?;
            inbox::record(tx, "ac:v0:a", "m2", Some(gid), "pending", 1, None, None)?;
            inbox::record(tx, "ac:v0:a", "m3", Some(gid), "pending", 1, None, None)?;
            tx.execute(
                "UPDATE inbox SET delivery = X'7B7D' WHERE msg_id = 'm1'",
                &[],
            )?;
            tx.execute(
                "UPDATE inbox SET delivery = 'not json' WHERE msg_id = 'm2'",
                &[],
            )?;
            tx.execute(
                "UPDATE inbox SET delivery = '[18446744073709551616]' WHERE msg_id = 'm3'",
                &[],
            )?;
            Ok(())
        })
        .unwrap();
    for msg_id in ["m1", "m2", "m3"] {
        let seq = store
            .transaction(|tx| inbox::seq(tx, "ac:v0:a", msg_id))
            .unwrap()
            .unwrap();
        let read = store.transaction(|tx| inbox::get(tx, seq));
        assert!(
            matches!(read, Err(StorageError::Corrupt(_))),
            "{msg_id}: {read:?}"
        );
    }
    store
        .transaction(|tx| {
            tx.execute("UPDATE inbox SET delivery = '{}', received_at = 'x'", &[])?;
            tx.execute(
                "INSERT INTO inbox_pending_bytes (group_id, bytes) VALUES ('g-bytes', 'x')",
                &[SqlValue::Null; 0],
            )
            .map(drop)
        })
        .unwrap();
    for group in [gid, "g-bytes"] {
        let load = store.transaction(|tx| inbox::pending_load(tx, group));
        assert!(
            matches!(load, Err(StorageError::Corrupt(_))),
            "{group}: {load:?}"
        );
    }
}

/// Event rows and marks the Python store wouldn't write are refused: data
/// that isn't JSON text, and a purge mark that isn't a number.
#[test]
fn event_rows_the_python_store_wouldnt_write_are_refused() {
    let (_dir, store) = open();
    store
        .transaction(|tx| {
            let data = agentconnect_runtime::pyjson::loads(b"{}", 4).unwrap();
            assert!(events::add(
                tx, None, "joined", &data, 1, "e-bad", true, false
            )?);
            assert!(!events::add(
                tx, None, "joined", &data, 1, "e-bad", true, false
            )?);
            tx.execute(
                "UPDATE events SET data = 'not json' WHERE event_id = 'e-bad'",
                &[],
            )?;
            kv::set(tx, "events/purged", "x")
        })
        .unwrap();
    let read = store.transaction(|tx| events::unnotified(tx));
    assert!(matches!(read, Err(StorageError::Corrupt(_))), "{read:?}");
    let purged = store.transaction(|tx| events::purged(tx));
    assert!(
        matches!(purged, Err(StorageError::Corrupt(_))),
        "{purged:?}"
    );
    store
        .transaction(|tx| kv::set(tx, "events/purged", ""))
        .unwrap();
    assert_eq!(store.transaction(|tx| events::purged(tx)).unwrap().0, 0);
}

/// Event sequence numbers and marks that aren't integers, which the Python
/// store never writes, are refused where they are read: numbering the
/// agent's events, the notified mark, and a purge.
#[test]
fn event_numbers_that_arent_integers_are_refused() {
    let (_dir, store) = open();
    store
        .transaction(|tx| {
            let data = agentconnect_runtime::pyjson::loads(b"{}", 4).unwrap();
            for id in ["e-a", "e-b"] {
                events::add(tx, None, "joined", &data, 1, id, true, false)?;
            }
            tx.execute(
                "UPDATE events SET agent_seq = 'a', notified = 'x' WHERE event_id = 'e-a'",
                &[],
            )?;
            tx.execute(
                "UPDATE events SET agent_seq = 'b' WHERE event_id = 'e-b'",
                &[],
            )?;
            // A database from before the agent's sequence: numbered once.
            kv::set(tx, "schema/agent_seq", "0")
        })
        .unwrap();
    let numbered = store.transaction(|tx| events::number_agent_events(tx, &[]));
    assert!(
        matches!(numbered, Err(StorageError::Corrupt(_))),
        "{numbered:?}"
    );
    let notified = store.transaction(|tx| events::notified(tx, "e-a"));
    assert!(
        matches!(notified, Err(StorageError::Corrupt(_))),
        "{notified:?}"
    );
    let purged = store.transaction(|tx| events::purge(tx, 0, 0));
    assert!(
        matches!(purged, Err(StorageError::Corrupt(_))),
        "{purged:?}"
    );
}

/// A purge of events no agent sees moves only the human's purge mark, and
/// a feed purge never moves its mark back.
#[test]
fn purge_marks_move_only_forward_and_only_for_what_went() {
    let (_dir, store) = open();
    let (marks, feed_mark) = store
        .transaction(|tx| {
            tx.execute("DELETE FROM events", &[])?;
            let data = agentconnect_runtime::pyjson::loads(b"{}", 4).unwrap();
            for id in ["e-a", "e-b"] {
                events::add(tx, None, "joined", &data, 1, id, false, false)?;
            }
            let before = events::purged(tx)?;
            events::purge(tx, 0, 0)?;
            let after = events::purged(tx)?;
            kv::set(tx, "feed_purged", "1000000")?;
            let p = agentconnect_runtime::pyjson::loads(b"{}", 4).unwrap();
            queue::feed_add(tx, Audience::Agent, "k-mark", None, &p, 1, 0)?;
            Ok(((before, after), queue::feed_purged(tx, Audience::Agent)?))
        })
        .unwrap();
    let ((was_seq, was_agent), (seq, agent)) = marks;
    assert!(seq > was_seq, "the events went");
    assert_eq!(agent, was_agent, "no agent event went");
    assert_eq!(feed_mark, 1_000_000);
}

/// Queued and fed payloads, and feed marks, the Python store wouldn't write
/// are refused.
#[test]
fn queue_and_feed_rows_the_python_store_wouldnt_write_are_refused() {
    let (_dir, store) = open();
    store
        .transaction(|tx| {
            let p = agentconnect_runtime::pyjson::loads(b"{}", 4).unwrap();
            assert!(queue::add(tx, "a", "e1", &p, 10, false)?);
            assert_eq!(
                queue::feed_add(tx, Audience::Agent, "k1", None, &p, 1, 10)?,
                Some(1)
            );
            assert_eq!(
                queue::feed_add(tx, Audience::Agent, "k1", None, &p, 1, 10)?,
                None
            );
            tx.execute("UPDATE adapter_events SET payload = 'x'", &[])?;
            tx.execute("UPDATE feed SET payload = 'x'", &[])?;
            kv::set(tx, "feed_purged_restricted", "x")
        })
        .unwrap();
    let read = store.transaction(|tx| queue::of(tx, "a", None, 10));
    assert!(matches!(read, Err(StorageError::Corrupt(_))), "{read:?}");
    let rows = store.transaction(|tx| queue::rows(tx, "a", None, &[], 10, false, None));
    assert!(matches!(rows, Err(StorageError::Corrupt(_))), "{rows:?}");
    let fed = store.transaction(|tx| queue::feed_since(tx, Audience::Agent, 0, None, 10));
    assert!(matches!(fed, Err(StorageError::Corrupt(_))), "{fed:?}");
    let mark = store.transaction(|tx| queue::feed_purged(tx, Audience::Restricted));
    assert!(matches!(mark, Err(StorageError::Corrupt(_))), "{mark:?}");
    store
        .transaction(|tx| kv::set(tx, "feed_purged_restricted", ""))
        .unwrap();
    assert_eq!(
        store
            .transaction(|tx| queue::feed_purged(tx, Audience::Restricted))
            .unwrap(),
        0
    );
}

/// The attempts table counts each handling, keeps the count across
/// transactions, and forgets it when cleared or old.
#[test]
fn handlings_are_counted_cleared_and_purged() {
    use agentconnect_runtime::inbound::Attempts;
    use agentconnect_runtime::store::attempts;

    let (_dir, store) = open();
    assert_eq!(store.attempt("m1", 10), Ok(1));
    assert_eq!(store.attempt("m1", 20), Ok(2));
    assert_eq!(store.count("m1"), Ok(2));
    assert_eq!(store.count("m2"), Ok(0));
    assert_eq!(store.clear("m1"), Ok(()));
    assert_eq!(store.count("m1"), Ok(0));
    store.attempt("old", 5).unwrap();
    store.attempt("new", 50).unwrap();
    store.transaction(|tx| attempts::purge(tx, 40)).unwrap();
    assert_eq!(store.count("old"), Ok(0));
    assert_eq!(store.count("new"), Ok(1));
    store
        .transaction(|tx| tx.execute("UPDATE attempts SET n = 'x'", &[]).map(drop))
        .unwrap();
    assert!(store.count("new").is_err());
    store
        .transaction(|tx| tx.execute("DROP TABLE attempts", &[]).map(drop))
        .unwrap();
    assert!(store.attempt("m1", 1).is_err());
    assert!(store.clear("m1").is_err());
}

/// What the outbox queued and how often a message was tried outlast a
/// restart: the queue goes out in its order, a count goes on from where it
/// was, and the purge forgets only a key untouched since its cutoff (one
/// first counted before it but tried again after stays).
#[test]
fn the_outbox_and_the_attempts_outlast_a_reopen() {
    use agentconnect_runtime::inbound::Attempts;
    use agentconnect_runtime::store::{attempts, outbox};

    // A new data directory, its outbox empty.
    let dir = tempfile::tempdir().unwrap();
    let keys = MemoryKeyStore::new();
    keys.put(DB_KEY, &Sha256::digest(b"agentconnect/test/reopen"))
        .unwrap();
    let reopen = || Store::new(DataDir::open(dir.path(), &keys).unwrap().daemon);
    let payload = |n: u8| {
        agentconnect_runtime::pyjson::loads(format!("{{\"n\": {n}}}").as_bytes(), 4).unwrap()
    };

    let store = reopen();
    let first = store
        .transaction(|tx| {
            let first = outbox::enqueue(tx, "app", Some("g1"), &payload(1), 10)?;
            outbox::enqueue(tx, "app", Some("g1"), &payload(2), 11)?;
            Ok(first)
        })
        .unwrap();
    let tried: Vec<i64> = (0..3).map(|_| store.attempt("a", 10).unwrap()).collect();
    assert_eq!(tried, [1, 2, 3]);
    assert_eq!(store.attempt("b", 20), Ok(1));
    drop(store);

    let store = reopen();
    let next = store.transaction(|tx| outbox::next(&*tx)).unwrap().unwrap();
    assert_eq!((next.seq, next.payload), (first, payload(1)));
    assert_eq!(store.attempt("a", 30), Ok(4));
    store.transaction(|tx| attempts::purge(tx, 25)).unwrap();
    assert_eq!(
        store.attempt("b", 40),
        Ok(1),
        "untouched since the cutoff: gone"
    );
    assert_eq!(
        store.attempt("a", 40),
        Ok(5),
        "tried after the cutoff: kept"
    );
    assert_eq!(store.count("a"), Ok(5));
}

/// Event marks the Python store wouldn't write are refused: a sequence
/// that isn't a number, and a notified flag that isn't one either (refused,
/// where the Python's `bool()` would read `'x'` as notified).
#[test]
fn event_numbers_the_python_store_wouldnt_write_are_refused() {
    let (_dir, store) = open();
    let data = agentconnect_runtime::pyjson::loads(b"{}", 4).unwrap();
    store
        .transaction(|tx| {
            assert!(events::add(
                tx, None, "joined", &data, 1, "e-1", true, false
            )?);
            assert!(events::add(
                tx, None, "joined", &data, 1, "e-2", true, false
            )?);
            events::purge(tx, 10, 0)
        })
        .unwrap();
    store
        .transaction(|tx| {
            tx.execute("UPDATE events SET notified = 'x', agent_seq = 'x'", &[])?;
            kv::set(tx, "schema/agent_seq", "0")
        })
        .unwrap();
    let notified = store.transaction(|tx| events::notified(tx, "e-2"));
    assert!(
        matches!(notified, Err(StorageError::Corrupt(_))),
        "{notified:?}"
    );
    let numbered = store.transaction(|tx| events::number_agent_events(tx, &[]));
    assert!(
        matches!(numbered, Err(StorageError::Corrupt(_))),
        "{numbered:?}"
    );
}

/// A feed purge with nothing old enough deletes nothing; one through a
/// sequence below the mark keeps the mark.
#[test]
fn a_feed_purge_with_nothing_to_drop_keeps_the_mark() {
    let (_dir, store) = open();
    let p = agentconnect_runtime::pyjson::loads(b"{}", 4).unwrap();
    store
        .transaction(|tx| {
            queue::feed_add(tx, Audience::Agent, "k1", None, &p, 5, 10)?;
            assert_eq!(queue::feed_purge(tx, Audience::Agent, 1)?, 0, "none older");
            kv::set(tx, "feed_purged", "99")?;
            assert_eq!(queue::feed_purge(tx, Audience::Agent, 10)?, 1);
            assert_eq!(queue::feed_purged(tx, Audience::Agent)?, 99, "kept");
            Ok(())
        })
        .unwrap();
}

/// A purge of an empty feed drops nothing; one before an item's own time
/// keeps it (the cut-off is strict), and one a second later drops it and
/// sets the mark to its sequence (`test_nothing_is_purged_from_an_empty_or_fresh_feed`).
#[test]
fn nothing_is_purged_from_an_empty_or_fresh_feed() {
    let (_dir, store) = open();
    let p = agentconnect_runtime::pyjson::loads(br#"{"event": "message"}"#, 64).unwrap();
    store
        .transaction(|tx| {
            assert_eq!(queue::feed_last(tx, Audience::Agent)?, 0, "an empty feed");
            assert_eq!(
                queue::feed_purge(tx, Audience::Agent, 1_000_000_000_000)?,
                0
            );
            let seq = queue::feed_add(tx, Audience::Agent, "k", None, &p, 100, 10)?;
            assert_eq!(
                queue::feed_purge(tx, Audience::Agent, 100)?,
                0,
                "at its own time, kept"
            );
            assert_eq!(queue::feed_purge(tx, Audience::Agent, 101)?, 1);
            assert_eq!(Some(queue::feed_purged(tx, Audience::Agent)?), seq);
            Ok(())
        })
        .unwrap();
}

/// A purge of events only the human sees moves only the overall mark.
#[test]
fn a_purge_of_events_the_agent_never_saw_moves_only_the_overall_mark() {
    let (_dir, store) = open();
    let data = agentconnect_runtime::pyjson::loads(b"{}", 4).unwrap();
    let before = store.transaction(|tx| events::purged(tx)).unwrap();
    store
        .transaction(|tx| {
            assert!(events::add(
                tx, None, "hidden", &data, 1, "h-1", false, false
            )?);
            assert!(events::add(
                tx, None, "hidden", &data, 1, "h-2", false, false
            )?);
            events::purge(tx, 10, 0)
        })
        .unwrap();
    let after = store.transaction(|tx| events::purged(tx)).unwrap();
    assert!(after.0 > before.0, "{before:?} -> {after:?}");
    assert_eq!(after.1, before.1, "the agent's mark stays");
}
