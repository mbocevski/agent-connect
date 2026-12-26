//! Whether what a connection gave can be relied on: a damaged page can be read
//! as zeros without an error. What the store does about a connection that has
//! broken is another matter: natively it opens the database again
//! (`crate::reopen`), in the browser it ends ([`StoreFaults::end`]) and the
//! host starts anew.

use rusqlite::{Connection, ErrorCode};

use crate::provider::{StoreFaults, drop_cached_pages};

/// The name of [`check`], for [`StoreFaults::fail`].
#[doc(hidden)]
pub const READ_CHECK: &str = "core.read_check";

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
    let read = faults.injected(READ_CHECK).map_or_else(
        || {
            drop_cached_pages(conn)?;
            conn.query_row("SELECT count(*) FROM sqlite_master", [], |_| Ok(()))
        },
        Err,
    );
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
