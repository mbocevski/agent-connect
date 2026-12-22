//! The knock tables of the store: the knocks this runtime sent, and the
//! door owner's replay ledger against a reference model, over transactions
//! that roll back.

use std::collections::BTreeMap;
use std::path::Path;

use agentconnect_core::encoding::b64;
use agentconnect_core::ledger::{MemoryLedger, ReplayLedger as _};
use agentconnect_runtime::data_dir::{DB_KEY, DataDir};
use agentconnect_runtime::ledger::{self, Ledger};
use agentconnect_runtime::platform::{
    KeyStore as _, MemoryKeyStore, SqlCipherStorage, StorageError, Tx,
};
use agentconnect_runtime::store::sent::{self, SentKnock};
use agentconnect_runtime::store::{Store, knocks, ledger as rows};
use proptest::prelude::*;
use sha2::{Digest, Sha256};

fn open() -> (tempfile::TempDir, Store<SqlCipherStorage>) {
    let testdata = Path::new(env!("CARGO_MANIFEST_DIR")).join("../testdata");
    let dir = tempfile::tempdir().unwrap();
    for name in ["mls.sqlite3", "daemon.sqlite3"] {
        std::fs::copy(testdata.join("data-dir").join(name), dir.path().join(name)).unwrap();
    }
    let keys = MemoryKeyStore::new();
    keys.put(
        DB_KEY,
        &Sha256::digest(b"agentconnect/test/data-dir-db-key"),
    )
    .unwrap();
    let data = DataDir::open(dir.path(), &keys).unwrap();
    (dir, Store::new(data.daemon))
}

fn run<R>(
    store: &Store<SqlCipherStorage>,
    f: impl FnOnce(&mut dyn Tx) -> Result<R, StorageError>,
) -> R {
    store.transaction(|tx| f(tx)).unwrap()
}

/// A sent knock's secret is kept only while it waits: ending it, or joining
/// its group, wipes it; an ended knock ends once, a join is recorded in any
/// state, and the purge forgets the knocks that ended before its time.
#[test]
fn sent_knocks_lose_their_secret_when_they_end() {
    let (_dir, store) = open();
    let secret = Sha256::digest(b"a sent knock's secret").to_vec();
    let first = SentKnock {
        knock_id: "k1".into(),
        directory: "directory.example.org".into(),
        name: "release-planner".into(),
        identity: "ac:v0:alice".into(),
        door_id: "door".into(),
        listing: b"{}".to_vec(),
        listing_sha256: "00".into(),
        owner_state: "unclaimed".into(),
        display_name: "me".into(),
        msg_id: "m1".into(),
        ts: 100,
        gives_up_at: 4000,
        created_at: 100,
        status: "queued".into(),
        ..SentKnock::default()
    };
    let second = SentKnock {
        knock_id: "k2".into(),
        door_id: "d2".into(),
        created_at: 50,
        ..first.clone()
    };
    run(&store, |tx| {
        sent::add(tx, &first, &secret)?;
        sent::add(tx, &second, &secret)
    });
    let kept = |id: &str| run(&store, |tx| Ok(sent::secret(tx, id)?.map(|s| s.to_vec())));
    let status = |id: &str| run(&store, |tx| sent::get(tx, id)).map(|k| k.status);
    let all = || {
        run(&store, |tx| sent::in_states(tx, &[]))
            .into_iter()
            .map(|k| k.knock_id)
            .collect::<Vec<_>>()
    };
    assert_eq!(kept("k1"), Some(secret.clone()));
    assert_eq!(run(&store, |tx| sent::since(tx, 100, None)), 1);
    assert_eq!(run(&store, |tx| sent::since(tx, 0, Some("d2"))), 1);
    assert_eq!(all(), ["k2", "k1"], "oldest first");
    run(&store, |tx| {
        sent::set_status(tx, "k1", "sent")?;
        sent::set_sent_once(tx, "k1")
    });
    assert_eq!(
        run(&store, |tx| sent::in_states(tx, &["sent"])),
        [SentKnock {
            status: "sent".into(),
            sent_once: true,
            ..first.clone()
        }]
    );

    assert!(run(&store, |tx| sent::end(
        tx, "k1", "lapsed", 4000, None, None
    )));
    assert!(!run(&store, |tx| sent::end(
        tx, "k1", "failed", 4001, None, None
    )));
    assert_eq!((status("k1"), kept("k1")), (Some("lapsed".into()), None));
    assert_eq!(kept("k2"), Some(secret.clone()));
    run(&store, |tx| sent::joined(tx, "k2", "g", 4002));
    assert_eq!((status("k2"), kept("k2")), (Some("joined".into()), None));
    run(&store, |tx| knocks::purge_sent(tx, 4001));
    assert_eq!(all(), ["k2"]);
}

#[derive(Clone, Debug)]
enum Step {
    Remember { id: u8, kp: u8, lives: i64 },
    RolledBack { id: u8, kp: u8 },
    Purge { later: i64 },
    Restart { later: i64 },
}

fn step() -> impl Strategy<Value = Step> {
    prop_oneof![
        3 => (0..6u8, 0..6u8, 0..20i64)
            .prop_map(|(id, kp, lives)| Step::Remember { id, kp, lives }),
        1 => (0..6u8, 0..6u8).prop_map(|(id, kp)| Step::RolledBack { id, kp }),
        1 => (0..15i64).prop_map(|later| Step::Purge { later }),
        1 => (0..15i64).prop_map(|later| Step::Restart { later }),
    ]
}

fn knock_id(n: u8) -> [u8; 16] {
    [n; 16]
}

/// Remember a knock as the knock service does: in the ledger and its table,
/// in `tx`. Whether it was new.
fn remember(
    tx: &mut dyn Tx,
    core: &mut MemoryLedger,
    id: u8,
    kp: u8,
    until: i64,
) -> Result<bool, StorageError> {
    let refused = ledger::remember(
        tx,
        Ledger::Knock,
        core,
        &mut |l| {
            if l.seen(&knock_id(id), &[kp; 32])? {
                return Err(agentconnect_core::Error::Replayed);
            }
            let until = u64::try_from(until).unwrap();
            l.insert(knock_id(id).to_vec(), vec![kp; 32], until)
        },
        &b64(&knock_id(id)),
        &[kp; 32],
        until,
        None,
    )?;
    Ok(refused.is_none())
}

proptest! {
    #![proptest_config(ProptestConfig {
        cases: 64,
        failure_persistence: None,
        ..ProptestConfig::default()
    })]

    /// A knock id or KeyPackage ref remembered and not yet past its
    /// `forget_after` is refused, across restarts (the ledger read back from
    /// its table) and transactions that roll back (the same).
    #[test]
    fn the_knock_ledger_and_its_table_agree_with_a_reference(
        steps in prop::collection::vec(step(), 1..40)
    ) {
        let (_dir, store) = open();
        run(&store, |tx| tx.execute("DELETE FROM knock_ledger", &[]).map(drop));
        let load = || run(&store, |tx| Ok(ledger::load(tx, Ledger::Knock, 64).unwrap()));
        let mut core = load();
        // Knock id to KeyPackage ref and `forget_after`.
        let mut model: BTreeMap<u8, (u8, i64)> = BTreeMap::new();
        let mut now = 1;
        for step in steps {
            match step {
                Step::Remember { id, kp, lives } => {
                    let replay = model
                        .iter()
                        .any(|(i, (k, until))| *until >= now && (*i == id || *k == kp));
                    // The ledger is purged of what expired before it's asked.
                    run(&store, |tx| ledger::purge(tx, Ledger::Knock, &mut core, now));
                    model.retain(|_, (_, until)| *until >= now);
                    let new = run(&store, |tx| remember(tx, &mut core, id, kp, now + lives));
                    prop_assert_eq!(new, !replay);
                    if new {
                        model.insert(id, (kp, now + lives));
                    }
                }
                Step::RolledBack { id, kp } => {
                    let undone: Result<(), StorageError> = store.transaction(|tx| {
                        remember(tx, &mut core, id, kp, now + 10)?;
                        Err(StorageError::Backend("rolled back".into()))
                    });
                    prop_assert!(undone.is_err());
                    core = load();
                }
                Step::Purge { later } => {
                    now += later;
                    run(&store, |tx| ledger::purge(tx, Ledger::Knock, &mut core, now));
                }
                Step::Restart { later } => {
                    now += later;
                    core = load();
                }
            }
            let kept: BTreeMap<String, (String, i64)> = run(&store, |tx| rows::ledger_rows(tx, now))
                .into_iter()
                .map(|(id, kp, until)| (id, (kp, until)))
                .collect();
            let expected: BTreeMap<String, (String, i64)> = model
                .iter()
                .filter(|(_, (_, until))| *until >= now)
                .map(|(id, (kp, until))| (b64(&knock_id(*id)), (b64(&[*kp; 32]), *until)))
                .collect();
            prop_assert_eq!(kept, expected);
        }
    }
}
