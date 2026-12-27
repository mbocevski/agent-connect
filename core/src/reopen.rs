//! Opening a database again on a connection that has broken.
//!
//! `SQLCipher` keeps an error on the connection after a page that it couldn't
//! read or decrypt, and answers every later call with it, whatever the call
//! is for. Two things bring that about: a disk that fails for a while, and a
//! damaged page. A new connection to the same file works again, but for what
//! is on the damaged page.
//!
//! The rules, each of which a test holds:
//!
//! - **Between transactions only.** The store calls it before it begins an
//!   outermost one, with the connection to itself. A transaction that met the
//!   error has failed; nothing of it goes on with the new connection.
//! - **The new connection first.** With a write-ahead log, it has read the
//!   database before the old one is closed. If the old one, as the last, were
//!   closed while the disk still fails, the log would be read afresh, and a
//!   commit reported as failed could be there again.
//! - **The same file.** One that is gone, or another in its place, is an
//!   error, and nothing is ever created. It is looked at by its path, never
//!   opened: closing any handle of ours to it would drop the locks that
//!   `SQLite` holds on it for the whole process.
//! - **Wrong content is an error.** A damaged page that continues a long value
//!   is read as zeros, without one ([`check`]).
//! - **Nothing is written** until the old connection is gone: it may still
//!   hold a transaction that couldn't be rolled back, and its lock.

use std::os::unix::fs::MetadataExt as _;
use std::path::{Path, PathBuf};

use rusqlite::{Connection, ErrorCode, OpenFlags};

use crate::provider::{DbKey, StoreFaults, check_key, drop_cached_pages, set_key};
use crate::{Error, Result};

/// What to open a store's database again with. It holds the key for as long
/// as the store is open, as `SQLCipher` does.
pub struct Reopen {
    path: PathBuf,
    key: DbKey,
    /// The device and inode of the file that was opened.
    file: (u64, u64),
    /// Whether it has a write-ahead log.
    wal: bool,
    /// Sets the connection up as at the first opening, and checks that its
    /// schema is one the store can use. It writes nothing.
    prepare: fn(&Connection) -> Result<()>,
}

impl std::fmt::Debug for Reopen {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Reopen")
    }
}

/// The file at `path`, without opening it.
fn file_at(path: &Path) -> Result<(u64, u64)> {
    std::fs::metadata(path)
        .map(|m| (m.dev(), m.ino()))
        .map_err(|e| Error::Storage(format!("the database file can't be found: {}", e.kind())))
}

impl Reopen {
    /// For the database just opened at `path` under `key`.
    ///
    /// # Errors
    ///
    /// [`Error::Storage`] if the file isn't there any more.
    pub fn new(
        path: &Path,
        key: &DbKey,
        wal: bool,
        prepare: fn(&Connection) -> Result<()>,
    ) -> Result<Self> {
        Ok(Self {
            path: path.to_owned(),
            key: key.clone(),
            file: file_at(path)?,
            wal,
            prepare,
        })
    }

    fn is_same_file(&self) -> bool {
        file_at(&self.path).is_ok_and(|file| file == self.file)
    }

    fn same_file(&self) -> Result<()> {
        if self.is_same_file() {
            return Ok(());
        }
        Err(Error::Storage(
            "the database's file is gone, or another is in its place".into(),
        ))
    }

    /// Replaces `conn` with a new connection to the same file, and notes in
    /// `faults` what came of it. No transaction that is to go on may be open
    /// on it.
    ///
    /// # Errors
    ///
    /// If the file isn't the one that was opened, or can't be used. `conn` is
    /// then still broken, whether or not it was replaced: try again.
    pub fn replace(&self, conn: &mut Connection, faults: &StoreFaults) -> Result<()> {
        let done = self.open_again(conn);
        faults.note_reopening(done.is_ok(), !self.is_same_file());
        done
    }

    fn open_again(&self, conn: &mut Connection) -> Result<()> {
        self.same_file()?;
        // Neither opening nor setting the key reads the file. Never created.
        let flags = OpenFlags::SQLITE_OPEN_READ_WRITE.union(OpenFlags::SQLITE_OPEN_NO_MUTEX);
        let new = crate::db::open_connection(&self.path, flags)
            .map_err(|e| Error::Storage(e.to_string()))?;
        set_key(&new, &self.key)?;
        if self.wal {
            self.ready(&new)?;
        }
        self.same_file()?;
        drop(std::mem::replace(conn, new));
        if self.wal {
            return Ok(());
        }
        // With a rollback journal the old one may hold a lock that no other
        // can read under. Its journal says what is undone, whoever reads it.
        self.ready(conn)
    }

    /// The first read of the file, with its key.
    fn ready(&self, conn: &Connection) -> Result<()> {
        check_key(conn)?;
        (self.prepare)(conn)
    }
}

/// Whether what was read on `conn` can be relied on. A page that can't be
/// decrypted comes as zeros. `SQLite` notices that for a page of a table or an
/// index, but not for one that continues a long value: the value is wrong in
/// part, and no call fails. `SQLCipher` remembers the error and only shows it
/// when it next reads or writes a page. So the schema's pages are read here,
/// which are cached until then.
///
/// Call it with no statement being read, and
///
/// - before the commit of a transaction that changed something, so that it is
///   undone if this fails. Its commit may say nothing: `SQLite` counts a row
///   that is set to what it already is, but writes no page for it. Page 1 stays
///   cached in a transaction, so the schema must need more than that one, as
///   those of both databases do (their tests fail otherwise).
///   With a rollback journal and an undone step in it, that isn't possible
///   yet: the store then writes a page itself, on which the commit fails.
/// - after any other transaction, and after a read outside one.
///
/// Another connection's lock isn't an error, so a read goes unlooked at while
/// another program holds the file. Any other is noted in `faults`.
///
/// # Errors
///
/// The connection has broken: nothing read on it since the last check counts.
pub fn check(conn: &Connection, faults: &StoreFaults) -> rusqlite::Result<()> {
    let read = drop_cached_pages(conn)
        .and_then(|()| conn.query_row("SELECT count(*) FROM sqlite_master", [], |_| Ok(())));
    match read {
        Err(e)
            if matches!(
                e.sqlite_error_code(),
                Some(ErrorCode::DatabaseBusy | ErrorCode::DatabaseLocked)
            ) =>
        {
            Ok(())
        }
        read => read.inspect_err(|e| faults.note(e)),
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::FileExt as _;

    use super::*;
    use crate::Rng;
    use crate::provider::sealed::Backend as _;
    use crate::provider::{JournalRow, SqliteStore, Trouble};

    fn key(label: &str) -> DbKey {
        DbKey::generate(&Rng::for_test(label)).unwrap()
    }

    fn overwrite(path: &Path, at: u64, bytes: &[u8]) {
        let file = std::fs::OpenOptions::new().write(true).open(path).unwrap();
        file.write_all_at(bytes, at).unwrap();
    }

    fn put(store: &SqliteStore, value: &[u8]) -> Result<()> {
        let tx = crate::journal::Tx::begin(store)?;
        store.put_record(b"k", Some(value))?;
        tx.commit()
    }

    /// The core's store works again once its file does, with what was
    /// committed; a step in between isn't half kept. What was wrong is known
    /// until something is written, not only until the file opens.
    #[test]
    fn a_store_works_again_once_its_file_does() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("mls.sqlite3");
        let mut store = SqliteStore::open(&path, &key("again")).unwrap();
        put(&store, b"1").unwrap();
        assert_eq!(store.reopen_if_broken(), Ok(false), "it works");
        let whole = std::fs::read(&path).unwrap();
        overwrite(&path, 0, &vec![0x5a; whole.len()]);
        drop_cached(&store);
        put(&store, b"2").unwrap_err();
        let faults = store.faults().unwrap().clone();
        assert_eq!(faults.trouble(), Some(Trouble::Damaged));
        store.reopen_if_broken().unwrap_err();
        put(&store, b"3").unwrap_err();

        overwrite(&path, 0, &whole);
        assert_eq!(store.reopen_if_broken(), Ok(true));
        assert_eq!((faults.broken(), faults.reopened()), (false, 1));
        assert_eq!(store.get_record(b"k").unwrap().as_deref(), Some(&b"1"[..]));
        assert_eq!(
            faults.trouble(),
            Some(Trouble::Damaged),
            "nothing written yet"
        );
        put(&store, b"4").unwrap();
        assert_eq!(
            faults.trouble(),
            Some(Trouble::Damaged),
            "that was another page"
        );
        faults.damage_over();
        assert_eq!(faults.trouble(), None);
        assert_eq!(store.reopen_if_broken(), Ok(false));
    }

    fn drop_cached(store: &SqliteStore) {
        crate::provider::drop_cached_pages(store.conn_for_testing()).unwrap();
    }

    /// A store is never opened again in a transaction, which would go on
    /// without what it did before.
    #[test]
    fn a_store_isnt_opened_again_in_a_transaction() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("mls.sqlite3");
        let mut store = SqliteStore::open(&path, &key("inside")).unwrap();
        store.begin().unwrap();
        store.put_record(b"k", Some(b"1")).unwrap();
        let broke = rusqlite::ffi::Error::new(rusqlite::ffi::SQLITE_NOTADB);
        store
            .faults()
            .unwrap()
            .note(&rusqlite::Error::SqliteFailure(broke, None));
        store.reopen_if_broken().unwrap_err();
        store.commit().unwrap();
        assert_eq!(store.reopen_if_broken(), Ok(true));
        assert_eq!(store.get_record(b"k").unwrap().as_deref(), Some(&b"1"[..]));
    }

    /// The old connection may hold a transaction that couldn't be rolled back,
    /// part of it in the files already, and the lock for it. The new one
    /// doesn't have what it did, and can write at once.
    #[test]
    fn an_open_transaction_of_the_old_connection_is_gone() {
        for wal in [true, false] {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("t.sqlite3");
            let k = key("open");
            let mut conn = crate::provider::open_keyed(&path, &k, OpenFlags::default()).unwrap();
            let mode = if wal { "WAL" } else { "DELETE" };
            conn.execute_batch(&format!(
                "PRAGMA journal_mode = {mode}; PRAGMA cache_size = 5; CREATE TABLE t (v); \
                 INSERT INTO t VALUES ('kept');"
            ))
            .unwrap();
            let again = Reopen::new(&path, &k, wal, |_| Ok(())).unwrap();
            let size = || std::fs::metadata(&path).unwrap().len();
            let log = path.with_extension("sqlite3-wal");
            let written = |before: u64| {
                size() > before || std::fs::metadata(&log).is_ok_and(|m| m.len() > 200_000)
            };
            let before = size();
            conn.execute_batch(
                "BEGIN IMMEDIATE; UPDATE t SET v = 'undone'; \
                 WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 400) \
                 INSERT INTO t SELECT hex(zeroblob(800)) FROM n;",
            )
            .unwrap();
            assert!(written(before), "{mode}: part of it is in the files");
            again.replace(&mut conn, &StoreFaults::default()).unwrap();
            assert!(conn.is_autocommit());
            let rows = |c: &Connection| -> (i64, String) {
                c.query_row("SELECT count(*), max(v) FROM t", [], |r| {
                    Ok((r.get(0)?, r.get(1)?))
                })
                .unwrap()
            };
            assert_eq!(rows(&conn), (1, "kept".into()), "{mode}");
            conn.busy_timeout(std::time::Duration::ZERO).unwrap();
            conn.execute_batch("UPDATE t SET v = 'next'").unwrap();
            assert_eq!(rows(&conn), (1, "next".into()), "{mode}");
            let whole: String = conn
                .query_row("PRAGMA integrity_check", [], |r| r.get(0))
                .unwrap();
            assert_eq!(whole, "ok", "{mode}");
        }
    }

    /// With a write-ahead log, the new connection reads it before the old one
    /// is closed. The last one to close would empty the log and remove it, or,
    /// if the disk fails then, leave it to be read afresh: a commit that was
    /// reported as failed could be there again.
    #[test]
    fn the_log_is_never_without_a_connection() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("t.sqlite3");
        let k = key("log");
        let mut conn = crate::provider::open_keyed(&path, &k, OpenFlags::default()).unwrap();
        conn.execute_batch("PRAGMA journal_mode = WAL; CREATE TABLE t (v)")
            .unwrap();
        let log = || {
            let log = std::fs::metadata(path.with_extension("sqlite3-wal")).unwrap();
            (log.ino(), log.len())
        };
        let before = log();
        assert!(before.1 > 0);
        let again = Reopen::new(&path, &k, true, |_| Ok(())).unwrap();
        again.replace(&mut conn, &StoreFaults::default()).unwrap();
        assert_eq!(log(), before);
    }

    /// A page is damaged while a transaction is under way, with a step undone
    /// in it or not. What the caller is told is what is in the file after.
    #[test]
    fn beside_a_damaged_page_the_caller_is_told_what_was_saved() {
        const PAGE: usize = 4096;
        let dir = tempfile::tempdir().unwrap();
        let (path, k) = (dir.path().join("mls.sqlite3"), key("told"));
        let long = vec![b'v'; 18000];
        let store = SqliteStore::open(&path, &k).unwrap();
        store.put_record(b"k", Some(&long)).unwrap();
        drop(store);
        let bytes = std::fs::read(&path).unwrap();
        let undone = |store: &SqliteStore| {
            store.begin()?;
            store.put_record(b"undone", Some(&[1; 6000]))?;
            store.rollback()
        };
        for undo in ["no", "before", "after"] {
            for read in [false, true] {
                let (mut saved, mut refused) = (0, 0);
                for page in 0..bytes.len() / PAGE {
                    let at = format!("page {page}, undone {undo}, read {read}");
                    let right = &bytes[page * PAGE..(page + 1) * PAGE];
                    let mut wrong = right.to_vec();
                    wrong[100..164].fill(0x5a);
                    std::fs::write(&path, &bytes).unwrap();
                    let store = SqliteStore::open(&path, &k).unwrap();
                    drop_cached(&store);
                    let mut seen = false;
                    let done = crate::journal::Tx::begin(&store).and_then(|tx| {
                        store.get_record(b"none")?;
                        overwrite(&path, (page * PAGE) as u64, &wrong);
                        if undo == "before" {
                            undone(&store)?;
                        }
                        store.put_record(b"other", Some(b"1"))?;
                        if read {
                            seen = store.get_record(b"k")?.as_ref() != Some(&long);
                        }
                        if undo == "after" {
                            undone(&store)?;
                        }
                        tx.commit()
                    });
                    drop(store);
                    assert!(!seen || done.is_err(), "{at}: a wrong value");
                    // Right again, unless the transaction wrote that page.
                    let now = std::fs::read(&path).unwrap();
                    if now[page * PAGE..(page + 1) * PAGE] == wrong[..] {
                        overwrite(&path, (page * PAGE) as u64, right);
                    }
                    let store = SqliteStore::open(&path, &k).unwrap();
                    let there = store.get_record(b"other").unwrap().is_some();
                    assert_eq!(there, done.is_ok(), "{at}");
                    assert!(store.get_record(b"undone").unwrap().is_none(), "{at}");
                    if there { saved += 1 } else { refused += 1 }
                }
                assert!(saved > 0 && refused > 0, "{saved}, {refused}");
            }
        }
    }

    /// A record is set to what it already is: a change is counted, but no page
    /// is written, so the commit says nothing of one that was read wrong.
    #[test]
    fn a_wrong_read_beside_an_unchanged_write_is_an_error() {
        const PAGE: usize = 4096;
        let dir = tempfile::tempdir().unwrap();
        let (path, k) = (dir.path().join("mls.sqlite3"), key("unchanged"));
        let long = vec![b'v'; 18000];
        let store = SqliteStore::open(&path, &k).unwrap();
        store.put_record(b"k", Some(&long)).unwrap();
        store.put_record(b"other", Some(b"same")).unwrap();
        drop(store);
        let bytes = std::fs::read(&path).unwrap();
        let mut wrong = 0;
        for page in 1..bytes.len() / PAGE {
            for (write_first, undo) in [(true, false), (false, false), (true, true)] {
                std::fs::write(&path, &bytes).unwrap();
                overwrite(&path, (page * PAGE + 100) as u64, &[0x5a; 64]);
                let Ok(store) = SqliteStore::open(&path, &k) else {
                    continue;
                };
                let mut seen = false;
                let done = crate::journal::Tx::begin(&store).and_then(|tx| {
                    if undo {
                        store.begin()?;
                        store.put_record(b"other", Some(b"same"))?;
                        store.rollback()?;
                    }
                    if write_first {
                        store.put_record(b"other", Some(b"same"))?;
                    }
                    seen = store.get_record(b"k")?.as_ref() != Some(&long);
                    if !write_first {
                        store.put_record(b"other", Some(b"same"))?;
                    }
                    tx.commit()
                });
                wrong += usize::from(seen);
                assert!(!seen || done.is_err(), "page {page}, {write_first}, {undo}");
            }
        }
        assert!(wrong > 0);
    }

    /// A page is damaged, the transaction that read it can't be undone, and the
    /// database can't be opened again: what is still cached of it is never
    /// given out. An unfinished step would look damaged, and be told as lost.
    /// Once the file opens again, the steps are all there.
    #[test]
    fn a_connection_known_to_be_broken_gives_nothing_out() {
        const PAGE: usize = 4096;
        let dir = tempfile::tempdir().unwrap();
        let (path, k) = (dir.path().join("mls.sqlite3"), key("cached"));
        let away = dir.path().join("away.sqlite3");
        // Each long enough for pages of its own, with no zero byte.
        let row = |n: usize| JournalRow {
            scope: b"scope".to_vec(),
            key: format!("m{n}"),
            group_id: b"g".to_vec(),
            hash: "h".into(),
            at: 1,
            result: Some(vec![b'r'; 3000 * n]),
            context: Some(vec![b'c'; 2500 * n]),
        };
        let steps = |store: &SqliteStore| -> Result<Vec<_>> {
            let rows = store.journal_pending()?;
            Ok(rows
                .into_iter()
                .map(|r| (r.key, r.result, r.context))
                .collect())
        };
        let store = SqliteStore::open(&path, &k).unwrap();
        for n in 1..=3 {
            store.journal_put(&row(n)).unwrap();
        }
        let whole = steps(&store).unwrap();
        assert_eq!(whole.len(), 3);
        drop(store);
        let bytes = std::fs::read(&path).unwrap();
        let (mut known, mut unknown, mut refused) = (0, 0, 0);
        let cases = (1..bytes.len() / PAGE).flat_map(|page| [(page, true), (page, false)]);
        for (page, noticed) in cases {
            std::fs::write(&path, &bytes).unwrap();
            let mut store = SqliteStore::open(&path, &k).unwrap();
            let faults = store.faults().unwrap().clone();
            drop_cached(&store);
            let at = (page * PAGE + 100) as u64;
            store.begin().unwrap();
            overwrite(&path, at, &[0x5a; 64]);
            let _ = steps(&store);
            if noticed {
                let _ = store.put_record(b"k", Some(&[b'v'; 9000]));
            }
            faults.fail(crate::provider::UNDO, rusqlite::ffi::SQLITE_IOERR);
            store.rollback().unwrap_err();
            std::fs::rename(&path, &away).unwrap();
            let broken = faults.broken();
            assert_eq!(store.reopen_if_broken().is_err(), broken, "page {page}");
            match steps(&store) {
                Ok(read) if read == whole => (),
                Ok(_) if broken => known += 1,
                Ok(_) => unknown += 1,
                Err(_) => refused += 1,
            }

            faults.heal();
            std::fs::rename(&away, &path).unwrap();
            overwrite(&path, at, &bytes[page * PAGE + 100..page * PAGE + 164]);
            if broken {
                assert_eq!(store.reopen_if_broken(), Ok(true), "page {page}");
                assert_eq!(steps(&store).unwrap(), whole, "page {page}");
            }
        }
        assert_eq!((known, unknown), (0, 0), "read wrong; {refused} refused");
        assert!(refused > 0);
    }

    /// Whatever page is damaged, or lost and read as zeros: each read of the
    /// store's own gives what was written, or an error that counts as an
    /// outage. In a transaction, the error may come only at its end, before
    /// anyone has the result. The journal hands out a context as it is, and
    /// drops an entry whose context it doesn't know.
    #[test]
    fn nothing_is_read_wrong() {
        type Read = fn(&SqliteStore) -> Result<Vec<Vec<u8>>>;

        const PAGE: usize = 4096;
        let dir = tempfile::tempdir().unwrap();
        let (path, k) = (dir.path().join("mls.sqlite3"), key("wrong"));
        // Each long enough for pages of its own, with no zero byte.
        let row = |n: usize| JournalRow {
            scope: b"scope".to_vec(),
            key: format!("m{n}"),
            group_id: b"g".to_vec(),
            hash: "h".into(),
            at: 1,
            result: Some(vec![b'r'; 3000 * n]),
            context: Some(vec![b'c'; 2500 * n]),
        };
        let store = SqliteStore::open(&path, &k).unwrap();
        let tx = crate::journal::Tx::begin(&store).unwrap();
        for n in 1..=3 {
            store.journal_put(&row(n)).unwrap();
        }
        store.put_record(b"k", Some(&vec![b'v'; 9000])).unwrap();
        tx.commit().unwrap();
        drop(store);
        let bytes = std::fs::read(&path).unwrap();
        let parts = |r: JournalRow| [r.result.unwrap_or_default(), r.context.unwrap_or_default()];
        let reads: [(&str, Read); 3] = [
            ("record", |s| Ok(s.get_record(b"k")?.into_iter().collect())),
            ("entry", |s| {
                let row = s.journal_get(b"scope", "m2")?;
                Ok(row
                    .into_iter()
                    .flat_map(|r| [r.result, r.context])
                    .flatten()
                    .collect())
            }),
            ("pending", |s| {
                let rows = s.journal_pending()?;
                Ok(rows
                    .into_iter()
                    .flat_map(|r| [r.result, r.context])
                    .flatten()
                    .collect())
            }),
        ];
        let right = [
            vec![vec![b'v'; 9000]],
            parts(row(2)).to_vec(),
            (1..=3).flat_map(|n| parts(row(n))).collect(),
        ];
        let mut refused = [0; 3];
        for page in 1..bytes.len() / PAGE {
            for damage in [vec![0x5a; 64], vec![0; PAGE]] {
                std::fs::write(&path, &bytes).unwrap();
                overwrite(
                    &path,
                    (page * PAGE + (PAGE - damage.len()) / 2) as u64,
                    &damage,
                );
                for (which, (name, read)) in reads.iter().enumerate() {
                    for in_transaction in [false, true] {
                        let Ok(store) = SqliteStore::open(&path, &k) else {
                            continue;
                        };
                        let before = store.faults().unwrap().outages();
                        let got = if in_transaction {
                            crate::journal::Tx::begin(&store).and_then(|tx| {
                                let got = read(&store)?;
                                tx.commit().map(|()| got)
                            })
                        } else {
                            read(&store)
                        };
                        if let Ok(got) = got {
                            assert!(got == right[which], "{name}, page {page}");
                        } else {
                            refused[which] += 1;
                            let outages = store.faults().unwrap().outages();
                            assert!(outages > before, "{name}, page {page}");
                        }
                    }
                }
            }
        }
        assert!(refused.iter().all(|n| *n > 4), "{refused:?}");
    }

    /// The file is looked at before and after it is opened: neither a new
    /// file nor another one in its place is taken up, and it is said so.
    #[test]
    fn only_the_same_file_is_opened_again() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("t.sqlite3");
        let k = key("same");
        let mut conn = crate::provider::open_keyed(&path, &k, OpenFlags::default()).unwrap();
        conn.execute_batch("CREATE TABLE t (v)").unwrap();
        let again = Reopen::new(&path, &k, true, |_| Ok(())).unwrap();
        let copy = dir.path().join("copy");
        std::fs::copy(&path, &copy).unwrap();
        for there in [false, true] {
            std::fs::remove_file(&path).ok();
            if there {
                std::fs::rename(&copy, &path).unwrap();
            }
            let faults = StoreFaults::default();
            again.replace(&mut conn, &faults).unwrap_err();
            assert_eq!(faults.trouble(), Some(Trouble::Moved));
            assert_eq!(path.exists(), there, "nothing created");
            conn.execute_batch("SELECT * FROM t").unwrap();
        }
        // Swapped as it is being opened, which only the second look sees.
        thread_local!(static AT: std::cell::RefCell<PathBuf> = const { std::cell::RefCell::new(PathBuf::new()) });
        AT.set(path.clone());
        let again = Reopen::new(&path, &k, true, |_| {
            AT.with_borrow(|path| {
                std::fs::copy(path, path.with_extension("new")).unwrap();
                std::fs::rename(path.with_extension("new"), path).unwrap();
            });
            Ok(())
        })
        .unwrap();
        let faults = StoreFaults::default();
        again.replace(&mut conn, &faults).unwrap_err();
        assert_eq!(faults.trouble(), Some(Trouble::Moved));
    }

    /// Another connection's lock is no failure of this one: the check lets it
    /// pass and notes nothing. Nothing of the key shows in what opens it again.
    #[test]
    fn a_lock_of_another_connection_is_no_failure() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("locked.sqlite3");
        let open = || {
            let conn = crate::db::open_connection(&path, OpenFlags::default()).unwrap();
            conn.busy_timeout(std::time::Duration::ZERO).unwrap();
            conn
        };
        let (conn, other) = (open(), open());
        conn.execute_batch("CREATE TABLE t (x)").unwrap();
        let faults = StoreFaults::default();
        other.execute_batch("BEGIN EXCLUSIVE").unwrap();
        let locked = conn.query_row("SELECT count(*) FROM t", [], |_| Ok(()));
        assert!(locked.is_err(), "it is locked out");
        check(&conn, &faults).unwrap();
        assert_eq!((faults.trouble(), faults.broken()), (None, false));
        other.execute_batch("COMMIT").unwrap();
        check(&conn, &faults).unwrap();

        let reopen = Reopen::new(&path, &key("lock"), false, |_| Ok(())).unwrap();
        assert_eq!(format!("{reopen:?}"), "Reopen");
    }
}
