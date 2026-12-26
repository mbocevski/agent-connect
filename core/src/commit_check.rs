//! Whether a commit that reported an error was saved after all.
//!
//! With `SQLite`'s rollback journal emptied at each commit
//! (`journal_mode = TRUNCATE`, the browser's stores) a commit is saved once
//! the journal is empty, and only then is that journal synced. If the sync
//! fails, `SQLite` reports the commit as failed although it is saved. Taken
//! for a rollback, it has the caller repeat what is done already, and leaves
//! what is in memory behind the database.
//!
//! So a transaction that wrote also writes a number (its mark), and
//! after an error the database is asked for it. The answer lasts: reading the
//! database again finishes what the commit left open.
//!
//! The native stores don't ask, as it would tell them nothing: a commit that
//! fails with a write-ahead log, or with `journal_mode = DELETE` and no
//! exclusive lock, is undone as long as the process runs. With a write-ahead
//! log it can be there again if the process dies before its next write, as
//! after a crash whose answer was lost.

use rusqlite::Connection;

use crate::provider::{StoreFaults, drop_cached_pages};

/// The name of a commit that fails and saves nothing, for
/// [`StoreFaults::fail`].
#[doc(hidden)]
pub const COMMIT: &str = "core.commit";

/// The name of a commit that is saved and reports an error.
#[doc(hidden)]
pub const COMMIT_SAVED: &str = "core.commit_saved";

/// The name of a commit that wrote, is saved and reports an error, in a
/// database that fails every call from then on, until [`StoreFaults::heal`].
#[doc(hidden)]
pub const COMMIT_UNREADABLE: &str = "core.commit_unreadable";

/// The name of a commit that wrote, fails and saves nothing, in a database that
/// fails every call from then on, until [`StoreFaults::heal`].
#[doc(hidden)]
pub const COMMIT_LOST: &str = "core.commit_lost";

/// The number a transaction writes, for whoever has to ask whether it was
/// saved: the database's `application_id`, which nothing else uses.
#[derive(Clone, Copy)]
struct Mark(i32);

impl Mark {
    /// Writes the next number, in the transaction open on `conn`.
    fn write(conn: &Connection) -> rusqlite::Result<Self> {
        let next = read(conn)?.wrapping_add(1);
        conn.execute_batch(&format!("PRAGMA application_id = {next}"))?;
        Ok(Self(next))
    }

    /// Whether the database holds this mark; `None` if it can't say.
    fn is_saved(self, conn: &Connection) -> Option<bool> {
        // Read in a transaction left open, it would be there either way.
        if !conn.is_autocommit() {
            conn.execute_batch("ROLLBACK").ok()?;
        }
        // It is on page 1, whose cached copy a rollback can leave wrong.
        drop_cached_pages(conn).ok()?;
        read(conn).ok().map(|found| found == self.0)
    }
}

fn read(conn: &Connection) -> rusqlite::Result<i32> {
    conn.query_row("PRAGMA application_id", [], |row| row.get(0))
}

/// A commit that isn't known to have gone through.
#[derive(Debug)]
pub enum CommitFailed {
    /// Nothing of the transaction is kept.
    Undone(rusqlite::Error),
    /// The database can't say whether it was saved: the store has ended
    /// ([`StoreFaults::end`]).
    Unknown,
}

/// Ends the outermost transaction open on `conn` with `commit`. In a store
/// that asks ([`StoreFaults::ask_after_commits`]), a transaction that wrote
/// since `changes` was [`Connection::total_changes`] is marked first, and if
/// its commit fails the database is asked for the mark. What fails is noted.
///
/// # Errors
///
/// [`CommitFailed`]; never for a commit that was saved.
pub fn commit(
    conn: &Connection,
    faults: &StoreFaults,
    changes: u64,
    commit: impl FnOnce() -> rusqlite::Result<()>,
) -> Result<(), CommitFailed> {
    let undone = |e| {
        faults.note(&e);
        CommitFailed::Undone(e)
    };
    let mark = (faults.asks() && conn.total_changes() != changes)
        .then(|| Mark::write(conn))
        .transpose()
        .map_err(undone)?;
    // Only what wrote can be saved or not.
    let unknown = |name| mark.and_then(|_| faults.injected(name));
    let lost = unknown(COMMIT_LOST);
    let is_lost = lost.is_some();
    let done = match faults.injected(COMMIT).or(lost) {
        Some(e) => Err(e),
        None => commit(),
    };
    let unreadable = unknown(COMMIT_UNREADABLE);
    let hidden = is_lost || unreadable.is_some();
    if hidden {
        faults.fail("", rusqlite::ffi::SQLITE_IOERR);
    }
    let done = done.and_then(|()| {
        unreadable
            .or_else(|| faults.injected(COMMIT_SAVED))
            .map_or(Ok(()), Err)
    });
    let Err(e) = done else {
        if conn.total_changes() != changes {
            faults.works();
        }
        return Ok(());
    };
    let Some(mark) = mark else {
        return Err(undone(e));
    };
    match mark.is_saved(conn).filter(|_| !hidden) {
        Some(true) => Ok(()),
        Some(false) => Err(undone(e)),
        None => {
            faults.note(&e);
            faults.end();
            Err(CommitFailed::Unknown)
        }
    }
}
