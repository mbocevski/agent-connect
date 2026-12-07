//! The listings this runtime saw (`store::knocks::put_seen`) keep a
//! rollback mark (SPEC 13.2.2) for as long as a token it could be checked
//! against can still be live, and the count cap is each directory's own.
//! The Python store has the same tests
//! (`daemon/tests/test_store_discovery.py`).

use agentconnect_core::DbKey;
use agentconnect_core::listing::MAX_TOKEN_LIFETIME_SECS;
use agentconnect_runtime::platform::{SqlCipherStorage, Storage};
use agentconnect_runtime::store::knocks::{MAX_LISTINGS_SEEN, SeenRow, put_seen, seen};
use agentconnect_runtime::store::schema;
use sha2::{Digest, Sha256};

const NOW: i64 = 1_800_000_000;
const KEEP_SINCE: i64 = NOW - 90 * 86_400;

fn db() -> (tempfile::TempDir, SqlCipherStorage) {
    let dir = tempfile::tempdir().unwrap();
    let key = DbKey::from_bytes(&Sha256::digest(b"agentconnect/test/listings-seen")).unwrap();
    let db = SqlCipherStorage::create(&dir.path().join("daemon.sqlite3"), &key).unwrap();
    schema::prepare(&db).unwrap();
    (dir, db)
}

/// A listing this runtime inspected (none pinned), with the rollback mark
/// its token set, if any.
fn see(db: &SqlCipherStorage, directory: &str, name: &str, seen_at: i64, mark: Option<i64>) {
    let row = SeenRow {
        directory: directory.into(),
        name: name.into(),
        hw_issued_at: mark,
        seen_at,
        ..SeenRow::default()
    };
    db.transaction(|tx| put_seen(tx, &row, KEEP_SINCE, NOW))
        .unwrap();
}

fn kept(db: &SqlCipherStorage, directory: &str, name: &str) -> bool {
    db.transaction(|tx| seen(tx, directory, name))
        .unwrap()
        .is_some()
}

/// A listing seen yesterday, its token issued an hour before: 1024 listings
/// of another directory inspected today leave its mark.
#[test]
fn inspecting_other_directories_cant_evict_a_live_rollback_mark() {
    let (_dir, db) = db();
    see(
        &db,
        "dir.example",
        "victim",
        NOW - 86_400,
        Some(NOW - 3_600),
    );
    see(&db, "dir.example", "plain", NOW - 86_400, None);
    for i in 0..MAX_LISTINGS_SEEN {
        see(&db, "evil.example", &format!("filler-{i}"), NOW, None);
    }
    assert!(kept(&db, "dir.example", "victim"));
    // The cap is per directory: another directory's rows don't count.
    assert!(kept(&db, "dir.example", "plain"));
}

/// A mark whose token could still be live is never pruned; one whose token
/// can no longer be is, by the cap and by age.
#[test]
fn a_live_rollback_mark_outlasts_the_directory_cap_and_the_90_days() {
    let (_dir, db) = db();
    let lifetime = i64::try_from(MAX_TOKEN_LIFETIME_SECS).unwrap();
    see(&db, "d", "live", NOW - 100, Some(NOW - lifetime + 1));
    see(&db, "d", "dead", NOW - 99, Some(NOW - lifetime));
    see(&db, "d", "old-live", KEEP_SINCE - 1, Some(NOW - 60));
    see(&db, "d", "old-plain", KEEP_SINCE - 1, None);
    assert!(kept(&db, "d", "old-live"));
    assert!(!kept(&db, "d", "old-plain"));
    for i in 0..MAX_LISTINGS_SEEN {
        see(&db, "d", &format!("filler-{i}"), NOW, None);
    }
    assert!(kept(&db, "d", "live"));
    assert!(kept(&db, "d", "old-live"));
    assert!(!kept(&db, "d", "dead"));
    assert!(kept(&db, "d", "filler-0"));
}
