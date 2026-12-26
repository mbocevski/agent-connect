//! A store with a damaged page, opened again after each failure
//! ([`crate::reopen`]).

use std::path::Path;

use super::*;
use crate::clock::FakeClock;
use crate::identity::Identity;
use crate::provider::{DbKey, SqliteStore};

const PAGE: usize = 4096;

fn open(path: &Path, key: &DbKey) -> Result<Client<SqliteStore>> {
    let rng = Rng::for_test("reopen");
    let clock = Arc::new(FakeClock::default());
    let instance = Identity::generate(&rng)?.create_instance(&rng, clock.as_ref())?;
    Client::new(SqliteStore::open(path, key)?, rng, instance, clock)
}

fn inner(c: &Client<SqliteStore>) -> Vec<u8> {
    serde_json::json!({"v": 0, "seq": 1, "sender": c.instance().identity(),
        "instance_id": c.instance().cert().instance_id_hex(), "to": ["*"], "hop": 0,
        "origin": "agent", "kind": "a2a.message", "body": {"parts": [{"text": "hi"}]}})
    .to_string()
    .into_bytes()
}

/// A message sealed in `group`, as the node does it: the database opened
/// again first if it has to be, and the group loaded for the step.
fn step(client: &mut Client<SqliteStore>, group: &[u8]) -> bool {
    let _ = client.reopen_if_broken();
    let loaded = client.load_group(group);
    loaded.is_ok_and(|g| g.is_some_and(|mut g| g.seal(client, &inner(client)).is_ok()))
}

/// Whatever page is damaged, a group's step that works on a database just
/// opened also works after another group's has failed on that page.
#[test]
fn a_damaged_page_stops_only_the_groups_that_need_it() {
    let dir = tempfile::tempdir().unwrap();
    let key = DbKey::generate(&Rng::for_test("reopen-db")).unwrap();
    let clean = dir.path().join("clean.sqlite3");
    let client = open(&clean, &key).unwrap();
    let mut ids = Vec::new();
    for name in ["good", "bad"] {
        let mut group = client.create_group(name, "p").unwrap();
        group.seal(&client, &inner(&client)).unwrap();
        ids.push(group.group_id().to_vec());
    }
    drop(client);
    let bytes = std::fs::read(&clean).unwrap();
    let damaged = |page: usize| {
        let path = dir.path().join("damaged.sqlite3");
        let mut bytes = bytes.clone();
        bytes[page * PAGE + 100..][..64].fill(0x5a);
        std::fs::write(&path, bytes).unwrap();
        open(&path, &key).ok()
    };
    let mut only_bad = 0;
    for page in 1..bytes.len() / PAGE {
        let Some(mut fresh) = damaged(page) else {
            continue;
        };
        let alone = [step(&mut fresh, &ids[0]), step(&mut fresh, &ids[0])];
        drop(fresh);
        let mut client = damaged(page).unwrap();
        let mut both = [false; 2];
        let mut bad = true;
        for good in &mut both {
            bad &= step(&mut client, &ids[1]) | step(&mut client, &ids[1]);
            *good = step(&mut client, &ids[0]);
        }
        assert!(both >= alone, "page {page}");
        only_bad += usize::from(both == [true; 2] && !bad);
    }
    assert!(only_bad > 0, "some page is the other group's alone");
}

/// Trying a write ends an outage that is over, says so of one that isn't, and
/// leaves nothing in the store.
#[test]
fn a_tried_write_says_whether_the_store_works_again() {
    let dir = tempfile::tempdir().unwrap();
    let key = DbKey::generate(&Rng::for_test("reopen-db")).unwrap();
    let client = open(&dir.path().join("mls.sqlite3"), &key).unwrap();
    let faults = crate::provider::sealed::Backend::faults(client.store()).unwrap();
    faults.fail(crate::commit_check::COMMIT, 13);
    client.try_a_write().unwrap_err();
    assert_eq!(faults.trouble(), Some(crate::provider::Trouble::Full));
    faults.heal();
    assert_eq!(faults.trouble(), Some(crate::provider::Trouble::Full));
    client.try_a_write().unwrap();
    assert_eq!(faults.trouble(), None);
}

/// A step that only reads writes nothing of its own either: on a full disk it
/// still works.
#[test]
fn a_step_that_only_reads_writes_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("mls.sqlite3");
    let key = DbKey::generate(&Rng::for_test("reopen-db")).unwrap();
    let client = open(&path, &key).unwrap();
    client.create_group("g", "p").unwrap();
    // Every page written is encrypted anew, so any write shows.
    let file = || std::fs::read(&path).unwrap();
    let before = file();
    let tx = Tx::begin(client.store()).unwrap();
    tx.commit().unwrap();
    assert!(file() == before);
    client.try_a_write().unwrap();
    assert!(file() != before);
}
