//! What the store deletes doesn't stay in its write-ahead log for long:
//! `SqlCipherStorage::checkpoint` (the retention pass's last step) empties
//! the log, so a decided held message's content, dropped from its row when
//! the human decides, leaves the `-wal` file by the next pass. Another
//! connection holding the database makes it give up at once, never stall
//! the runtime's one connection; the next pass tries again.

use std::path::Path;
use std::sync::mpsc;
use std::time::{Duration, Instant};

use agentconnect_runtime::data_dir::{DAEMON_DB, DB_KEY, DataDir};
use agentconnect_runtime::platform::SqlValue;
use agentconnect_runtime::platform::{KeyStore, MemoryKeyStore, SqlCipherStorage, Storage};
use sha2::{Digest, Sha256};

fn wal(dir: &Path) -> u64 {
    std::fs::metadata(dir.join(format!("{DAEMON_DB}-wal"))).map_or(0, |m| m.len())
}

fn keys() -> MemoryKeyStore {
    let keys = MemoryKeyStore::new();
    keys.put(DB_KEY, &Sha256::digest(b"agentconnect/test/store-wal"))
        .unwrap();
    keys
}

/// A held send, then the human's decision, which drops its payload (the
/// queued send's content) from the row.
fn hold_and_decide(db: &SqlCipherStorage) {
    db.transaction(|tx| {
        tx.execute(
            "INSERT INTO held (hold_id, group_id, direction, sender, msg_id, kind, size, payload, \
             created_at, expires_at) VALUES ('h1', 'g', 'out', 'ac:v0:me', 'm1', 'a2a.message', \
             4096, ?, 0, 10)",
            &[SqlValue::Text(format!(
                "{{\"text\": \"{}\"}}",
                "x".repeat(4096)
            ))],
        )?;
        tx.execute(
            "UPDATE held SET status = 'approved', payload = NULL WHERE hold_id = 'h1'",
            &[],
        )?;
        Ok(())
    })
    .unwrap();
}

#[test]
fn a_decided_held_payload_leaves_the_log_at_the_checkpoint() {
    let dir = tempfile::tempdir().unwrap();
    let data = DataDir::open(dir.path(), &keys()).unwrap();
    hold_and_decide(&data.daemon);
    assert!(wal(dir.path()) > 0);
    assert!(data.daemon.checkpoint().unwrap());
    assert_eq!(wal(dir.path()), 0);
}

#[test]
fn another_connection_makes_it_give_up_at_once() {
    let dir = tempfile::tempdir().unwrap();
    let keys = keys();
    let data = DataDir::open(dir.path(), &keys).unwrap();
    let other = DataDir::open(dir.path(), &keys).unwrap();
    hold_and_decide(&data.daemon);
    let (held_open, open) = mpsc::channel();
    let (done, release) = mpsc::channel::<()>();
    let other = &other.daemon;
    let (gave_up, took, left) = std::thread::scope(|s| {
        s.spawn(move || {
            other
                .transaction(|tx| {
                    tx.query("SELECT COUNT(*) FROM held", &[])?;
                    held_open.send(()).unwrap();
                    release.recv().unwrap();
                    Ok(())
                })
                .unwrap();
        });
        open.recv().unwrap();
        let started = Instant::now();
        let gave_up = !data.daemon.checkpoint().unwrap();
        let took = started.elapsed();
        let left = wal(dir.path());
        // Release the other connection first: a failed assertion here must
        // not leave it waiting.
        done.send(()).unwrap();
        (gave_up, took, left)
    });
    // Never the busy timeout (5 s): the runtime has one connection, and it
    // mustn't stall.
    assert!(gave_up);
    assert!(took < Duration::from_secs(1), "{took:?}");
    assert!(left > 0);
    // The busy timeout is back: a write waits for another writer again.
    assert!(data.daemon.checkpoint().unwrap());
    assert_eq!(wal(dir.path()), 0);
}

/// Inside a transaction of the same store it answers `false` (the next pass
/// tries), never waits for the lock its own transaction holds. Run on a
/// thread of its own, so a checkpoint that did wait fails the test rather
/// than hang it.
#[test]
fn inside_a_transaction_it_waits_for_the_next_pass() {
    let dir = tempfile::tempdir().unwrap();
    let db = std::sync::Arc::new(DataDir::open(dir.path(), &keys()).unwrap().daemon);
    hold_and_decide(&db);
    let (done, finished) = mpsc::channel();
    let inner = std::sync::Arc::clone(&db);
    std::thread::spawn(move || {
        let inside = inner.transaction(|_tx| inner.checkpoint()).unwrap();
        done.send(inside).unwrap();
    });
    let inside = finished
        .recv_timeout(Duration::from_secs(5))
        .expect("the checkpoint waited for its own transaction's lock");
    assert!(!inside);
    assert!(wal(dir.path()) > 0);
    assert!(db.checkpoint().unwrap());
    assert_eq!(wal(dir.path()), 0);
}
