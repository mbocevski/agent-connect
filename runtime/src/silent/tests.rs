use std::path::Path;

use serde_json::json;
use sha2::{Digest, Sha256};

use super::*;
use crate::data_dir::{DB_KEY, DataDir};
use crate::platform::{KeyStore as _, MemoryKeyStore, SqlCipherStorage};
use crate::store::Store;

const G: &str = "g";
const T0: i64 = 1_000;

struct World {
    _dir: tempfile::TempDir,
    store: Store<SqlCipherStorage>,
}

impl World {
    fn tx<R>(&self, f: impl FnOnce(&mut dyn Tx) -> Result<R, StorageError>) -> R {
        self.store.transaction(f).unwrap()
    }

    /// A commit of `by` in `epoch`, at `now`.
    fn commit(&self, epoch: u64, by: &str, added: &[&str], removed: &[&str], now: i64) -> bool {
        let members = |names: &[&str]| names.iter().map(|n| member(n)).collect::<Vec<_>>();
        let summary = json!({
            "epoch": epoch, "committer": member(by),
            "added": members(added), "removed": members(removed),
        });
        self.tx(|tx| after_commit(tx, G, &summary, by == "me", now))
    }

    fn hears(&self, name: &str) {
        self.tx(|tx| heard(tx, G, &format!("mb-{name}")));
    }

    /// Whom `due` names at `now`, and when it wants to be asked again.
    fn due(&self, now: i64) -> (Vec<String>, Option<i64>) {
        let (notices, next) = self.tx(|tx| due(tx, G, now));
        let named = notices
            .iter()
            .map(|n| n.data.get("identity").unwrap())
            .map(|i| match i {
                Json::String(s) => s.clone(),
                other => panic!("{other:?}"),
            })
            .collect();
        (named, next)
    }

    fn row(&self) -> Option<String> {
        self.tx(|tx| kv::get(tx, &key(G)))
    }
}

fn member(name: &str) -> Value {
    json!({
        "identity": format!("id-{name}"),
        "mailbox_id": format!("mb-{name}"),
        "instance_id_hex": "00",
    })
}

fn world() -> World {
    let fixture = Path::new(env!("CARGO_MANIFEST_DIR")).join("../testdata/data-dir");
    let dir = tempfile::tempdir().unwrap();
    for name in ["mls.sqlite3", "daemon.sqlite3"] {
        std::fs::copy(fixture.join(name), dir.path().join(name)).unwrap();
    }
    let keys = MemoryKeyStore::new();
    keys.put(
        DB_KEY,
        &Sha256::digest(b"agentconnect/test/data-dir-db-key"),
    )
    .unwrap();
    let data = DataDir::open(dir.path(), &keys).unwrap();
    World {
        _dir: dir,
        store: Store::new(data.daemon),
    }
}

#[test]
fn an_added_instance_that_sends_nothing_is_named_once_after_a_day() {
    let w = world();
    assert!(w.commit(2, "me", &["b"], &[], T0));
    let up = T0 + AFTER_SECS;
    assert_eq!(w.due(up - 1), (vec![], Some(up)));
    assert_eq!(w.due(up), (vec!["id-b".into()], None));
    assert_eq!(w.due(up + AFTER_SECS), (vec![], None));
    assert_eq!(w.row(), None);
}

#[test]
fn anything_it_sends_ends_the_watch_and_only_its_own() {
    let w = world();
    w.commit(2, "me", &["b", "c", "d"], &[], T0);
    w.hears("b");
    // Its own commit is something it sent.
    assert!(!w.commit(3, "c", &["e"], &[], T0 + 5));
    assert_eq!(w.due(T0 + AFTER_SECS), (vec!["id-d".into()], None));
}

#[test]
fn only_an_own_commits_instances_are_watched_while_they_are_members() {
    let w = world();
    assert!(!w.commit(2, "x", &["b"], &[], T0));
    assert_eq!(w.row(), None);
    w.commit(3, "me", &["c"], &[], T0);
    w.commit(4, "x", &[], &["c"], T0 + 1);
    assert_eq!(w.row(), None);
}

#[test]
fn a_second_add_is_a_watch_and_an_event_of_its_own() {
    let w = world();
    w.commit(2, "me", &["b"], &[], T0);
    let (first, _) = w.tx(|tx| due(tx, G, T0 + AFTER_SECS));
    // Out and in again in one commit: the new entry counts.
    w.commit(3, "me", &["b"], &["b"], T0 + AFTER_SECS);
    let (second, _) = w.tx(|tx| due(tx, G, T0 + 2 * AFTER_SECS));
    assert_eq!((first.len(), second.len()), (1, 1));
    assert_ne!(first[0].cause, second[0].cause);
}

#[test]
fn a_row_that_doesnt_read_holds_nothing_up() {
    let w = world();
    w.tx(|tx| kv::set(tx, &key(G), "{\"mb-b\": 1}"));
    w.hears("b");
    assert_eq!(w.due(T0), (vec![], None));
    w.commit(2, "me", &["c"], &[], T0);
    assert_eq!(w.due(T0 + AFTER_SECS).0, ["id-c"]);
}

#[test]
fn the_watch_goes_with_the_groups_data() {
    let w = world();
    w.commit(2, "me", &["b"], &[], T0);
    w.tx(|tx| crate::store::membership::delete_data(tx, G));
    assert_eq!(w.row(), None);
}
