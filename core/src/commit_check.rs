//! Whether a commit that reported an error was saved after all.
//!
//! With `SQLite`'s rollback journal emptied at each commit
//! (`journal_mode = TRUNCATE`, the browser's stores) a commit is saved once
//! the journal is empty, and only then is that journal synced. If the sync
//! fails, `SQLite` reports the commit as failed although it is saved. Taken
//! for a rollback, it has the caller repeat what is done already, and leaves
//! what is in memory behind the database.
//!
//! So a transaction that wrote also writes a number ([`CommitMark`]), and
//! after an error the database is asked for it. The answer lasts: reading the
//! database again finishes what the commit left open.
//!
//! The native stores don't need it: a write-ahead log on the systems we
//! run on, and `journal_mode = DELETE` without an exclusive lock, never
//! report a saved commit as failed.

use rusqlite::Connection;

use crate::provider::{StoreFaults, drop_cached_pages};

/// The name of a commit that fails and saves nothing, for
/// [`StoreFaults::fail`].
#[doc(hidden)]
pub const COMMIT: &str = "core.commit";

/// The name of a commit that is saved and reports an error.
#[doc(hidden)]
pub const COMMIT_SAVED: &str = "core.commit_saved";

/// The name of a commit that is saved and reports an error, in a database
/// that can't be read afterwards.
#[doc(hidden)]
pub const COMMIT_UNREADABLE: &str = "core.commit_unreadable";

/// The number a transaction writes, for whoever has to ask whether it was
/// saved: the database's `application_id`, which nothing else uses.
#[derive(Clone, Copy, Debug)]
pub struct CommitMark(i32);

impl CommitMark {
    /// Writes the next number, in the transaction open on `conn`.
    ///
    /// # Errors
    ///
    /// `SQLite`'s.
    pub fn write(conn: &Connection) -> rusqlite::Result<Self> {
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

/// A commit that didn't go through, as far as anyone can say.
#[derive(Debug)]
pub enum CommitFailed {
    /// Nothing of the transaction is kept.
    Undone(rusqlite::Error),
    /// The database can't say whether it was saved.
    Unknown(rusqlite::Error),
}

/// Runs `commit`, and if it fails asks the database for `mark`. A
/// transaction without one wrote nothing, or is in a database that never
/// reports a saved commit as failed.
///
/// # Errors
///
/// [`CommitFailed`]; never for a commit that was saved.
pub fn commit(
    conn: &Connection,
    faults: &StoreFaults,
    mark: Option<CommitMark>,
    commit: impl FnOnce() -> rusqlite::Result<()>,
) -> Result<(), CommitFailed> {
    let done = match faults.injected(COMMIT) {
        Some(e) => Err(e),
        None => commit(),
    };
    let unreadable = faults.injected(COMMIT_UNREADABLE);
    let hidden = unreadable.is_some();
    let done = done.and_then(|()| {
        unreadable
            .or_else(|| faults.injected(COMMIT_SAVED))
            .map_or(Ok(()), Err)
    });
    let Err(e) = done else { return Ok(()) };
    let Some(mark) = mark else {
        return Err(CommitFailed::Undone(e));
    };
    match mark.is_saved(conn).filter(|_| !hidden) {
        Some(true) => Ok(()),
        Some(false) => Err(CommitFailed::Undone(e)),
        None => Err(CommitFailed::Unknown(e)),
    }
}
