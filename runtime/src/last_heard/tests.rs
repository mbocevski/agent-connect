use std::path::Path;

use serde_json::json;
use sha2::{Digest, Sha256};

use super::*;
use crate::data_dir::{DB_KEY, DataDir};
use crate::platform::{KeyStore as _, MemoryKeyStore, SqlCipherStorage, SqlValue};
use crate::store::Store;

const G: &str = "g";

struct World {
    _dir: tempfile::TempDir,
    store: Store<SqlCipherStorage>,
}

fn mailbox(name: &str) -> String {
    format!("mb-{name}")
}

impl World {
    /// A group in `epoch` with these members, and no record yet.
    fn new(epoch: i64, names: &[&str]) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let keys = MemoryKeyStore::new();
        keys.put(DB_KEY, &Sha256::digest(b"last-heard")).unwrap();
        let store = Store::new(DataDir::open(Path::new(dir.path()), &keys).unwrap().daemon);
        let w = Self { _dir: dir, store };
        w.tx(|tx| {
            tx.execute(
                "INSERT INTO groups (group_id, name, purpose, policy, adapter, status, \
                 out_of_sync, epoch, created_at, last_own_commit_at, msgs_since_commit) \
                 VALUES (?, '', '', '{}', '', 'active', 0, ?, 0, 0, 0)",
                &[SqlValue::Text(G.into()), SqlValue::Integer(epoch)],
            )
        });
        for name in names {
            w.adds_member(name);
        }
        w
    }

    fn tx<R>(&self, f: impl FnOnce(&mut dyn Tx) -> Result<R, StorageError>) -> R {
        self.store.transaction(f).unwrap()
    }

    fn adds_member(&self, name: &str) {
        let instances = json!([{"mailbox_id": mailbox(name)}]).to_string();
        self.tx(|tx| {
            tx.execute(
                "INSERT INTO members (group_id, identity, role, instances) \
                 VALUES (?, ?, 'member', ?)",
                &[G, name, &instances].map(|s| SqlValue::Text(s.to_owned())),
            )
        });
    }

    fn removes_member(&self, name: &str) {
        self.tx(|tx| {
            tx.execute(
                "DELETE FROM members WHERE identity = ?",
                &[SqlValue::Text(name.to_owned())],
            )
        });
    }

    /// `by`'s commit made `epoch`.
    fn commit(&self, epoch: u64, by: &str, added: &[&str], removed: &[&str]) {
        let members = |names: &[&str]| {
            let all = names.iter().map(|n| json!({"mailbox_id": mailbox(n)}));
            all.collect::<Vec<_>>()
        };
        let summary = json!({
            "epoch": epoch, "committer": {"mailbox_id": mailbox(by)},
            "added": members(added), "removed": members(removed),
        });
        self.tx(|tx| {
            tx.execute(
                "UPDATE groups SET epoch = ?",
                &[SqlValue::Integer(i64::try_from(epoch).unwrap())],
            )?;
            after_commit(tx, G, &summary)
        });
    }

    fn hears(&self, name: &str, epoch: u64) {
        self.tx(|tx| heard(tx, G, &mailbox(name), epoch));
    }

    /// The answer to `name`, who says it last sent something in `last_sent`,
    /// while the group is in `epoch`.
    fn answer(&self, name: &str, last_sent: u64, epoch: u64) -> Answer {
        self.tx(|tx| answer(tx, G, &mailbox(name), (last_sent, epoch)))
    }

    fn row(&self) -> Option<String> {
        self.tx(|tx| kv::get(tx, &key(G)))
    }
}

/// Whoever was heard later than it says, or in the current epoch, isn't
/// answered. A commit is sealed in the epoch that it ends.
#[test]
fn an_instance_that_was_heard_later_isnt_answered() {
    let w = World::new(5, &["ann", "bob"]);
    w.tx(|tx| begin(tx, G, 5));
    w.hears("ann", 6);
    w.commit(8, "bob", &[], &[]);
    for (who, last_sent, epoch, want) in [
        ("ann", 5, 9, Answer::Never),
        ("ann", 6, 9, Answer::InTurn),
        // In step, whatever it says.
        ("ann", 99, 6, Answer::Never),
        ("bob", 6, 9, Answer::Never),
        ("bob", 7, 8, Answer::InTurn),
        ("bob", 99, 7, Answer::Never),
    ] {
        assert_eq!(w.answer(who, last_sent, epoch), want, "{who} {last_sent}");
    }
    // One that comes late, or once more, lowers nothing.
    let before = w.row();
    for epoch in [6, 5] {
        w.hears("ann", epoch);
        assert_eq!(w.row(), before);
    }
}

/// Nobody can say whether an instance sent something before the record began,
/// but for one whose Add came later: nothing of it is unknown.
#[test]
fn what_came_before_the_record_isnt_known() {
    let w = World::new(5, &["ann"]);
    assert_eq!(w.answer("ann", 9, 10), Answer::Never, "no record");
    w.tx(begin_missing);
    assert_eq!(w.answer("ann", 4, 10), Answer::Never);
    assert_eq!(w.answer("ann", 5, 10), Answer::InTurn);
    w.commit(6, "ann", &["cat"], &[]);
    assert_eq!(w.answer("cat", 0, 10), Answer::InTurn, "never sent a thing");
    w.adds_member("cat");
    w.hears("cat", 6);
    assert_eq!(w.answer("cat", 0, 10), Answer::Never);
    // A start changes nothing.
    let before = w.row();
    w.tx(begin_missing);
    assert_eq!(w.row(), before);
}

/// A record that wasn't begun at a start begins with what comes first: a
/// message in the group's epoch, a commit in the one that it ends.
#[test]
fn a_record_begins_by_itself() {
    let w = World::new(5, &["ann", "bob"]);
    // Sealed before the last commit: more may have been sent since.
    w.hears("ann", 4);
    assert_eq!(w.answer("ann", 4, 10), Answer::Never);
    assert_eq!(w.answer("ann", 5, 10), Answer::InTurn);
    let w = World::new(5, &["ann", "bob"]);
    w.commit(6, "ann", &[], &[]);
    assert_eq!(w.answer("bob", 4, 10), Answer::Never);
    assert_eq!(w.answer("bob", 5, 10), Answer::InTurn);
    // A leave is of the group's epoch.
    w.tx(|tx| proposed(tx, G, &mailbox("bob")));
    assert_eq!(w.answer("bob", 5, 10), Answer::Never);
    assert_eq!(w.answer("bob", 6, 10), Answer::InTurn);
}

/// A member that goes is forgotten. What it sent before and comes after that
/// doesn't bring it back, and once it is added again it starts anew.
#[test]
fn who_is_out_is_forgotten() {
    let w = World::new(5, &["ann", "bob"]);
    w.tx(|tx| begin(tx, G, 5));
    w.hears("bob", 5);
    w.commit(6, "ann", &[], &["bob"]);
    w.removes_member("bob");
    let before = w.row();
    w.hears("bob", 5);
    assert_eq!(w.row(), before);
    assert!(!before.unwrap().contains("mb-bob"));
    w.commit(8, "ann", &["bob"], &[]);
    assert_eq!(w.answer("bob", 0, 10), Answer::InTurn);
    // Out and in again in one commit.
    w.adds_member("bob");
    w.hears("bob", 8);
    w.commit(9, "ann", &["bob"], &["bob"]);
    assert_eq!(w.answer("bob", 0, 10), Answer::InTurn);
}

/// This instance was out of sync itself. What it heard up to the last epoch
/// that it shared with others still holds; what came after is of a fork, whose
/// epochs may be higher than the group's. Whoever may have been heard while it
/// was out is answered last, as nobody else may be left who could.
#[test]
fn a_return_keeps_what_was_shared() {
    let w = World::new(5, &["ann", "bob", "cat"]);
    w.tx(|tx| begin(tx, G, 5));
    w.hears("ann", 6);
    w.hears("bob", 7);
    w.hears("bob", 90); // In the fork.
    w.commit(91, "ann", &["dan"], &["cat"]);
    w.removes_member("bob");
    w.adds_member("bob");
    w.tx(|tx| returned(tx, G, Some(7), 20));
    for (who, last_sent, want) in [
        ("ann", 5, Answer::Last), // Heard in 90, which says nothing here.
        ("bob", 7, Answer::Last),
        ("cat", 6, Answer::Last),
        ("cat", 4, Answer::Never),
        ("dan", 0, Answer::Never),
        ("cat", 19, Answer::InTurn),
        ("bob", 25, Answer::InTurn),
    ] {
        assert_eq!(w.answer(who, last_sent, 30), want, "{who} {last_sent}");
    }
    w.hears("cat", 20);
    assert_eq!(w.answer("cat", 19, 30), Answer::Never);

    // Heard in an epoch that was shared: it stays so.
    let w = World::new(5, &["ann", "gone"]);
    w.tx(|tx| begin(tx, G, 5));
    w.hears("ann", 6);
    w.hears("gone", 6);
    w.removes_member("gone");
    w.tx(|tx| returned(tx, G, Some(7), 20));
    assert_eq!(w.answer("ann", 5, 30), Answer::Never);
    assert_eq!(w.answer("ann", 6, 30), Answer::Last);
    let row: Value = serde_json::from_str(&w.row().unwrap()).unwrap();
    let kept = ["ann", "gone"].map(|n| row["heard"].get(mailbox(n)).is_some());
    assert_eq!(kept, [true, false]);
}

/// A record that began in a fork, one that isn't there, and a return of which
/// the core no longer says what was shared.
#[test]
fn a_return_without_a_record_to_trust() {
    let w = World::new(90, &["ann"]);
    w.tx(|tx| begin(tx, G, 90));
    w.tx(|tx| returned(tx, G, Some(7), 20));
    assert_eq!(w.answer("ann", 6, 30), Answer::Never);
    assert_eq!(w.answer("ann", 7, 30), Answer::Last);
    assert_eq!(w.answer("ann", 19, 30), Answer::InTurn);

    let w = World::new(5, &["ann"]);
    w.tx(|tx| returned(tx, G, Some(7), 20));
    assert_eq!(w.answer("ann", 18, 30), Answer::Last);
    assert_eq!(w.answer("ann", 19, 30), Answer::InTurn);

    let w = World::new(5, &["ann"]);
    w.tx(|tx| begin(tx, G, 5));
    w.hears("ann", 6);
    w.tx(|tx| returned(tx, G, None, 20));
    assert_eq!(w.answer("ann", 5, 30), Answer::Last, "6 may be of a fork");
}

/// A row that doesn't read holds up no message: it begins anew, and answers
/// nobody it can't vouch for.
#[test]
fn an_unreadable_record_begins_anew() {
    let w = World::new(5, &["ann"]);
    for bad in ["", "7", "{}", r#"{"since": -1, "heard": {}}"#] {
        w.tx(|tx| kv::set(tx, &key(G), bad));
        assert_eq!(w.answer("ann", 9, 10), Answer::Never, "{bad}");
        w.hears("ann", 5);
        assert_eq!(w.answer("ann", 4, 10), Answer::Never, "{bad}");
        assert_eq!(w.answer("ann", 5, 10), Answer::InTurn, "{bad}");
    }
}

/// A group that is out of sync, or over, gets no record at a start: its epoch
/// isn't the group's.
#[test]
fn only_a_group_in_step_begins_at_a_start() {
    for set in ["out_of_sync = 1", "status = 'left'"] {
        let w = World::new(5, &["ann"]);
        w.tx(|tx| tx.execute(&format!("UPDATE groups SET {set}"), &[]));
        w.tx(begin_missing);
        assert_eq!(w.row(), None, "{set}");
    }
}

/// Two returns without a confirmation in between: the second begins with what
/// the first did, whatever was heard and whoever was removed or missing in the
/// group that nobody confirmed. Once it is confirmed, what was heard there counts.
#[test]
fn a_second_return_begins_with_what_the_first_did() {
    for what in ["silent", "heard", "removed", "missing"] {
        let w = World::new(5, &["ann", "bob"]);
        w.tx(|tx| begin(tx, G, 5));
        w.hears("ann", 6);
        if what == "missing" {
            w.removes_member("ann");
        }
        w.tx(|tx| returned(tx, G, Some(7), 20));
        match what {
            "heard" => w.hears("ann", 20),
            "removed" => {
                w.commit(21, "bob", &[], &["ann"]);
                w.removes_member("ann");
            }
            _ => {}
        }
        if ["missing", "removed"].contains(&what) {
            w.adds_member("ann");
        }
        w.tx(|tx| returned(tx, G, Some(7), 40));
        for (last_sent, want) in [
            (5, Answer::Never),
            (6, Answer::Last),
            (38, Answer::Last),
            (39, Answer::InTurn),
        ] {
            assert_eq!(w.answer("ann", last_sent, 50), want, "{what} {last_sent}");
        }
    }
    let w = World::new(5, &["ann"]);
    w.tx(|tx| begin(tx, G, 5));
    w.tx(|tx| returned(tx, G, Some(7), 20));
    w.hears("ann", 20);
    w.tx(|tx| returned(tx, G, Some(21), 40));
    assert_eq!(w.answer("ann", 19, 50), Answer::Never);
    assert_eq!(w.answer("ann", 20, 50), Answer::Last);
}

/// What failed for good was still sent. If nobody can say by whom or when, the
/// record begins again, and answers only what it can vouch for.
#[test]
fn what_failed_counts_as_heard() {
    let ann = json!({"mailbox_id": mailbox("ann")});
    for (event, before, after) in [
        (
            json!({"type": "application", "epoch": 7, "sender": ann}),
            6,
            7,
        ),
        (json!({"type": "leave_proposed", "member": ann}), 7, 8),
        (
            json!({"type": "commit", "epoch": 8, "committer": ann}),
            6,
            7,
        ),
    ] {
        let w = World::new(8, &["ann"]);
        w.tx(|tx| begin(tx, G, 5));
        w.tx(|tx| failed(tx, G, Some(&event)));
        assert_eq!(w.answer("ann", before, 10), Answer::Never, "{event}");
        assert_eq!(w.answer("ann", after, 10), Answer::InTurn, "{event}");
    }
    for event in [
        None,
        Some(json!({"type": "application", "sender": ann})),
        Some(json!({"type": "commit", "committer": ann})),
    ] {
        let w = World::new(8, &["ann", "bob"]);
        w.tx(|tx| begin(tx, G, 5));
        w.tx(|tx| failed(tx, G, event.as_ref()));
        assert_eq!(w.answer("ann", 9, 10), Answer::Never, "{event:?}");
        w.hears("bob", 8);
        assert_eq!(w.answer("ann", 7, 10), Answer::Never, "{event:?}");
        assert_eq!(w.answer("ann", 8, 10), Answer::InTurn, "{event:?}");
    }
    let w = World::new(8, &["ann"]);
    w.tx(|tx| begin(tx, G, 5));
    let before = w.row();
    w.tx(|tx| failed(tx, G, Some(&json!({"type": "removed"}))));
    assert_eq!(w.row(), before);
}
