//! The listings this runtime saw (`store::knocks::put_seen`) keep a
//! rollback mark (SPEC 13.2.2) for as long as a token it could be checked
//! against can still be live, and the count cap is each directory's own.
//! The Python store has the same tests
//! (`daemon/tests/test_store_discovery.py`).

use agentconnect_core::DbKey;
use agentconnect_core::listing::MAX_TOKEN_LIFETIME_SECS;
use agentconnect_runtime::platform::{SqlCipherStorage, Storage};
use agentconnect_runtime::store::knocks::{
    MAX_LISTINGS_SEEN, SeenRow, put_seen, put_seen_limited, seen,
};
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

/// `put_seen_limited` for a listing with `mark`, at `limit` live marks per
/// directory: whether it was recorded.
fn see_limited(
    db: &SqlCipherStorage,
    directory: &str,
    name: &str,
    mark: Option<i64>,
    limit: i64,
) -> bool {
    let row = SeenRow {
        directory: directory.into(),
        name: name.into(),
        hw_issued_at: mark,
        seen_at: NOW,
        ..SeenRow::default()
    };
    db.transaction(|tx| put_seen_limited(tx, &row, KEEP_SINCE, NOW, limit))
        .unwrap()
}

/// Live marks are never pruned, so a directory at its limit has a new listing
/// refused: nothing is written or removed, a listing already recorded is
/// updated, and another directory is unaffected.
#[test]
fn a_directory_at_its_limit_of_live_marks_is_refused_and_none_is_evicted() {
    let (_dir, db) = db();
    let live = NOW - 3_600;
    for i in 0..5 {
        assert!(see_limited(
            &db,
            "evil.example",
            &format!("live-{i}"),
            Some(live),
            5
        ));
    }
    assert!(!see_limited(&db, "evil.example", "one-more", Some(live), 5));
    assert!(!kept(&db, "evil.example", "one-more"));
    for i in 0..5 {
        assert!(kept(&db, "evil.example", &format!("live-{i}")));
    }
    // Already recorded: updated at the limit.
    assert!(see_limited(
        &db,
        "evil.example",
        "live-0",
        Some(live + 60),
        5
    ));
    let row = db
        .transaction(|tx| seen(tx, "evil.example", "live-0"))
        .unwrap()
        .unwrap();
    assert_eq!(row.hw_issued_at, Some(live + 60));
    // Another directory is unaffected.
    assert!(see_limited(&db, "other.example", "fine", Some(live), 5));
}

/// A listing with no mark, or a spent one, takes nothing from the limit; a
/// listing a knock names is never refused for it.
#[test]
fn the_limit_counts_only_live_marks_that_nothing_pins() {
    let (_dir, db) = db();
    let live = NOW - 3_600;
    let lifetime = i64::try_from(MAX_TOKEN_LIFETIME_SECS).unwrap();
    for i in 0..3 {
        assert!(see_limited(&db, "d", &format!("live-{i}"), Some(live), 3));
    }
    assert!(see_limited(&db, "d", "unmarked", None, 3));
    assert!(see_limited(&db, "d", "spent", Some(NOW - lifetime), 3));
    assert!(!see_limited(&db, "d", "live-extra", Some(live), 3));
    // A knock on a listing pins it: its mark is recorded at the limit.
    db.transaction(|tx| {
        tx.execute(
            "INSERT INTO knocks (knock_id, directory, name, identity, door_id, listing, \
             listing_sha256, owner_domain, owner_state, display_name, msg_id, ts, \
             gives_up_at, created_at, status, secret) \
             VALUES ('k1', 'd', 'pinned', 'ac:v0:alice', 'door', x'7b7d', '00', NULL, \
             'unclaimed', 'me', 'm1', 100, 4000, 100, 'queued', x'73')",
            &[],
        )
        .map(drop)
    })
    .unwrap();
    assert!(see_limited(&db, "d", "pinned", Some(live), 3));
    assert!(kept(&db, "d", "pinned"));
}

/// A seen listing whose kept bytes aren't a blob (a row the Python store
/// never writes) is refused as corrupt: the rollback guard never compares
/// against something it can't read.
#[test]
fn a_seen_listing_whose_bytes_arent_a_blob_is_corrupt() {
    use agentconnect_runtime::platform::{SqlValue, StorageError};
    let (_dir, db) = db();
    see(&db, "dir.example", "odd", NOW, None);
    db.transaction(|tx| {
        tx.execute(
            "UPDATE listings_seen SET last = 'not a blob' WHERE name = ?",
            &[SqlValue::Text("odd".into())],
        )
        .map(drop)
    })
    .unwrap();
    assert_eq!(
        db.transaction(|tx| seen(tx, "dir.example", "odd")),
        Err(StorageError::Corrupt("listings_seen".into()))
    );
}
