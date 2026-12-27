//! The runtime's storage: its records, kept in transactions (ADR-003,
//! ADR-004).
//!
//! The seam is SQL. The daemon database is a relational schema the Python
//! store made (ADR-003), and the browser keeps that same schema in SQLite
//! on OPFS (ADR-011 §4, spike B), so the runtime reads and writes it with
//! statements on every platform.

#[cfg(feature = "native")]
use std::path::Path;
#[cfg(feature = "sqlite")]
use std::sync::TryLockError;
#[cfg(feature = "sqlite")]
use std::sync::{Mutex, MutexGuard, PoisonError};

#[cfg(feature = "sqlite")]
use agentconnect_core::DbKey;
#[cfg(feature = "sqlite")]
use agentconnect_core::commit_check::{self, CommitFailed};
pub use agentconnect_core::db::{Executed, SqlValue};
#[cfg(feature = "sqlite")]
use agentconnect_core::provider::StoreFaults;
#[cfg(feature = "sqlite")]
use rusqlite::{Connection, OpenFlags, Transaction, TransactionBehavior, params_from_iter};

/// A storage failure. A transaction that fails changes nothing.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum StorageError {
    /// The backend failed (I/O, a corrupt page, a SQL error).
    #[error("storage: {0}")]
    Backend(String),
    /// The node has stopped and let go of its store. Nothing is wrong with
    /// the store: nothing was read or written.
    #[error("storage: the node is stopped")]
    Stopped,
    /// A commit reported an error and the store can't say whether it was
    /// saved: what asked for it may or may not have been done. The store
    /// takes no further transaction ([`StorageError::Stopped`]), so the node
    /// has to be opened again.
    #[error("storage: it can't say whether the last step was saved")]
    OutcomeUnknown,
    /// The caller's transaction gave up; nothing it wrote is kept.
    #[error("transaction aborted: {0}")]
    Aborted(String),
    /// The key doesn't decrypt the file, or the file isn't an encrypted
    /// database.
    #[error("the database key doesn't open this file")]
    WrongKey,
    /// The file is at a schema version this runtime doesn't know: a newer
    /// build migrated it (a downgrade since). The message tells the human
    /// what happened and what to do.
    #[error(
        "the database was written by a newer AgentConnect (database schema {found}; this \
         version knows {known}): run the newer version. A copy of the data directory from \
         before the upgrade can be restored only if the newer version has sent and received \
         nothing and no group has changed since"
    )]
    UnknownSchema {
        /// The file's version (`PRAGMA user_version`).
        found: i64,
        /// The version this runtime reads and writes.
        known: i64,
    },
    /// The file is from a release whose databases this one doesn't take over
    /// (`store::schema::refuse_retired`). Nothing was written to it, so that
    /// release can still open it.
    #[error(
        "the database was written by AgentConnect 0.1.x (database schema {found}), and this \
         version doesn't take it over. Your data wasn't changed. To keep your identity, run \
         `agentconnect identity export`, then import it into a new data directory at another path"
    )]
    RetiredSchema {
        /// The file's version (`PRAGMA user_version`).
        found: i64,
    },
    /// The file is from such a release ([`StorageError::RetiredSchema`]), by
    /// its directory's missing keystore record, and its key isn't where this
    /// start looks. Nothing was written, no key either: a new identity here
    /// would be what an export takes.
    #[error(
        "the database was written by AgentConnect 0.1.x, and this version doesn't take it over. \
         Its keys aren't in {looked_in}, where this start looks for them: they may be in an OS \
         keyring that this session can't reach or that daemon.keystore rules out. Your data wasn't changed. To keep your identity, run \
         `agentconnect identity export` in a session that reaches the keys, then import it into a \
         new data directory at another path"
    )]
    RetiredKeys {
        /// The keystore this start would open: `key files` or `the OS keyring`.
        looked_in: &'static str,
    },
    /// Part of a data directory is gone, or its database key is: the member
    /// can't go on, and rejoins (`vfs_data_dir`). Nothing was created.
    #[error("lost state: {0}")]
    Lost(String),
    /// A stored value its reader can't interpret, as the Python store would
    /// never write it: the table and column (or `kv` key) it is in, never
    /// the value. Reading it again finds the same, so whatever reads it
    /// fails, and isn't retried.
    #[error("unreadable row: {0}")]
    Corrupt(String),
    /// A store transaction asked for under the core's client lock
    /// ([`UNDER_CORE_LOCK`]): a bug in the node's lock order, refused rather
    /// than waited for. Asking again meets the same lock, so it isn't
    /// retried.
    #[error("lock order: {0}")]
    LockOrder(String),
    /// A step another port owns isn't on this runtime yet: the port it
    /// names. Whatever reaches it waits for that port, as a path not ported
    /// does, rather than counting as a failure of the store.
    #[error("not ported: {0}")]
    NotPorted(&'static str),
}

impl StorageError {
    /// A stored value no retry can read ([`StorageError::Corrupt`]).
    #[must_use]
    pub fn is_corrupt(&self) -> bool {
        matches!(self, Self::Corrupt(_))
    }

    /// A failure no retry passes: a row no reader can interpret, or a lock
    /// order the node broke. Whatever meets it fails alone.
    #[must_use]
    pub fn is_permanent(&self) -> bool {
        matches!(self, Self::Corrupt(_) | Self::LockOrder(_))
    }
}

#[cfg(feature = "sqlite")]
fn backend(e: impl std::fmt::Display) -> StorageError {
    StorageError::Backend(e.to_string())
}

/// Rows of a query, each with one value per column.
pub type Rows = Vec<Vec<SqlValue>>;

/// The statements of one transaction.
pub trait Tx {
    /// Runs one statement and returns the rows it produces. `params` bind
    /// to `?` placeholders in order.
    ///
    /// # Errors
    ///
    /// [`StorageError::Backend`].
    fn query(&self, sql: &str, params: &[SqlValue]) -> Result<Rows, StorageError>;

    /// Runs one statement for its effect.
    ///
    /// # Errors
    ///
    /// [`StorageError::Backend`].
    fn execute(&mut self, sql: &str, params: &[SqlValue]) -> Result<Executed, StorageError>;

    /// Nothing this transaction wrote may be kept: its commit fails, with
    /// [`StorageError::Aborted`], and it rolls back. For a step inside it
    /// whose writes couldn't be undone ([`crate::store::savepoint`]). A
    /// wrapper passes it on to the transaction it wraps.
    fn poison(&mut self);
}

/// Where the runtime keeps its records. The processing journal (ADR-004)
/// relies on one property: what a transaction writes is kept all together
/// or not at all, whether the closure fails, panics, or the process dies
/// in it.
///
/// A transaction is a **synchronous** closure: it can't `await`, so the
/// store lock is never held across an await, and so never while waiting
/// on a call into Python (spike A, rule 2; the crate docs).
pub trait Storage: Send + Sync {
    /// Run `f` as one transaction: everything it wrote is kept if it
    /// returns `Ok`, nothing if it returns `Err` or panics.
    ///
    /// # Errors
    ///
    /// What `f` returned, or [`StorageError::Backend`].
    fn transaction<R>(
        &self,
        f: impl FnOnce(&mut dyn Tx) -> Result<R, StorageError>,
    ) -> Result<R, StorageError>;
}

thread_local! {
    /// The store transactions open on this thread ([`in_transaction`]).
    static OPEN: std::cell::Cell<u32> = const { std::cell::Cell::new(0) };
}

/// Whether a store transaction is open on this thread. A connection's lock
/// isn't reentrant: what would open another transaction (a store write a
/// callback makes) refuses on it rather than wait for itself.
#[must_use]
pub fn in_transaction() -> bool {
    OPEN.with(|open| open.get() > 0)
}

thread_local! {
    /// The core client locks held on this thread ([`core_client_held`]).
    static CORE: std::cell::Cell<u32> = const { std::cell::Cell::new(0) };
}

/// Why a store transaction is refused under the core's client lock.
pub const UNDER_CORE_LOCK: &str = "a store transaction under the core's client lock";

/// Why a store transaction is refused inside another on its thread: the
/// connection's lock isn't reentrant, so on the same store it would wait on
/// itself.
#[cfg(feature = "sqlite")]
const NESTED: &str = "a store transaction inside another on its thread";

/// Whether this thread holds the core's client lock ([`CoreHeld`]).
#[must_use]
pub fn core_client_held() -> bool {
    CORE.with(|held| held.get() > 0)
}

/// Marks the core's client lock held on this thread for as long as it
/// lives. The client lock is a leaf: nothing is taken while it is held, a
/// store transaction least of all (the order is a store transaction, then
/// the client lock). So a transaction asked for under it is refused at
/// once ([`StorageError::LockOrder`]; a debug build panics), where waiting
/// could deadlock against a thread that took them the right way round. Not `Send`: it stays on the
/// thread that counted it, as the guard it goes with does.
#[derive(Debug)]
pub struct CoreHeld(std::marker::PhantomData<*const ()>);

impl CoreHeld {
    /// Count the lock held from now on.
    #[must_use]
    pub fn enter() -> Self {
        CORE.with(|held| held.set(held.get() + 1));
        Self(std::marker::PhantomData)
    }
}

impl Drop for CoreHeld {
    fn drop(&mut self) {
        CORE.with(|held| held.set(held.get().saturating_sub(1)));
    }
}

/// Counts a transaction open on this thread for as long as it lives,
/// however its body ends (an error, a panic).
#[cfg(feature = "sqlite")]
struct Open;

#[cfg(feature = "sqlite")]
impl Open {
    fn enter() -> Self {
        OPEN.with(|open| open.set(open.get() + 1));
        Self
    }
}

#[cfg(feature = "sqlite")]
impl Drop for Open {
    fn drop(&mut self) {
        OPEN.with(|open| open.set(open.get().saturating_sub(1)));
    }
}

/// Why a poisoned transaction ([`Tx::poison`]) didn't commit.
pub const POISONED: &str = "a step's writes couldn't be rolled back, so nothing is kept";

/// One SQLite connection behind a lock: what both implementations are.
#[cfg(feature = "sqlite")]
struct Sql {
    conn: Mutex<Connection>,
    /// What failed in the store itself ([`StoreFaults`]).
    faults: StoreFaults,
    /// How to open it again; none for one in memory or in a VFS.
    #[cfg(feature = "native")]
    reopen: Option<agentconnect_core::reopen::Reopen>,
}

/// How the SQL that rolls a step back starts.
#[cfg(feature = "sqlite")]
const UNDO_STEP: &str = "ROLLBACK TO ";

#[cfg(feature = "sqlite")]
struct SqlTx<'c> {
    tx: &'c rusqlite::Transaction<'c>,
    faults: &'c StoreFaults,
    /// A step's writes couldn't be undone: the transaction won't commit.
    poisoned: bool,
    /// A step was rolled back ([`RolledBack`]).
    step_undone: bool,
}

#[cfg(feature = "sqlite")]
impl SqlTx<'_> {
    fn failed(&self, e: rusqlite::Error) -> StorageError {
        self.faults.note(&e);
        backend(e)
    }

    /// The failure a test asked for this call.
    fn injected(&self, name: &str) -> Result<(), StorageError> {
        match self.faults.injected(name) {
            Some(e) => Err(self.failed(e)),
            None => Ok(()),
        }
    }
}

#[cfg(feature = "sqlite")]
impl Tx for SqlTx<'_> {
    fn query(&self, sql: &str, params: &[SqlValue]) -> Result<Rows, StorageError> {
        self.injected("query")?;
        let mut stmt = self.tx.prepare_cached(sql).map_err(|e| self.failed(e))?;
        let width = stmt.column_count();
        let mut rows = stmt
            .query(params_from_iter(params))
            .map_err(|e| self.failed(e))?;
        let mut out = Vec::new();
        while let Some(row) = rows.next().map_err(|e| self.failed(e))? {
            out.push(
                (0..width)
                    .map(|i| row.get::<_, SqlValue>(i))
                    .collect::<rusqlite::Result<_>>()
                    .map_err(|e| self.failed(e))?,
            );
        }
        Ok(out)
    }

    fn execute(&mut self, sql: &str, params: &[SqlValue]) -> Result<Executed, StorageError> {
        // Every rollback of a step comes through here as SQL.
        self.step_undone |= sql.starts_with(UNDO_STEP);
        self.injected("execute")?;
        let mut stmt = self.tx.prepare_cached(sql).map_err(|e| self.failed(e))?;
        let mut rows = stmt
            .query(params_from_iter(params))
            .map_err(|e| self.failed(e))?;
        while rows.next().map_err(|e| self.failed(e))?.is_some() {}
        Ok(Executed {
            changes: self.tx.changes(),
            last_insert_rowid: self.tx.last_insert_rowid(),
        })
    }

    fn poison(&mut self) {
        self.poisoned = true;
    }
}

#[cfg(feature = "sqlite")]
impl Sql {
    fn new(conn: Connection) -> Self {
        Self {
            conn: Mutex::new(conn),
            faults: StoreFaults::default(),
            #[cfg(feature = "native")]
            reopen: None,
        }
    }

    fn lock(&self) -> MutexGuard<'_, Connection> {
        // A panic in an earlier transaction poisons the lock, but its
        // transaction rolled back as it unwound: the file is as the last
        // commit left it.
        self.conn.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// A transaction opened while another is open on this thread refuses
    /// at once: the connection's lock isn't reentrant, so on the same
    /// store it would wait for ever on its own thread, and no caller means
    /// to nest one store's transaction inside another's. A debug build
    /// panics, so the regression fails its tests; a release build answers
    /// the caller with a lock-order error, which fails what asked for it
    /// alone rather than retry a bug that recurs, and touches nothing.
    fn transaction<R>(
        &self,
        f: impl FnOnce(&mut dyn Tx) -> Result<R, StorageError>,
    ) -> Result<R, StorageError> {
        Self::may_open()?;
        let mut conn = self.lock();
        self.run(&mut conn, f)
    }

    /// Whether a transaction may open on this thread now.
    fn may_open() -> Result<(), StorageError> {
        // A debug build panics, so the regression fails its tests; a release
        // build refuses it as a lock-order bug, which fails what asked for
        // it alone instead of being retried.
        debug_assert!(!core_client_held(), "{UNDER_CORE_LOCK}");
        if core_client_held() {
            return Err(StorageError::LockOrder(UNDER_CORE_LOCK.into()));
        }
        // The same for a transaction already open on this thread: on the
        // same store it would wait on itself.
        debug_assert!(!in_transaction(), "{NESTED}");
        if in_transaction() {
            tracing::error!("store_transaction_nested");
            return Err(StorageError::LockOrder(NESTED.into()));
        }
        Ok(())
    }

    /// [`Sql::transaction`], waiting at most `limit` for the connection's
    /// lock, which another thread may hold for its own transaction; past
    /// it, refused as the store being busy, a failure that may pass. SQLite
    /// still waits for another connection only up to its busy timeout.
    ///
    /// The limit is the system's time (`Instant`), on purpose, not the
    /// node's clock or timer: it bounds threads waiting on a lock, not a
    /// protocol deadline, and a test's manual timer would never let it run
    /// out.
    #[cfg(feature = "native")]
    fn transaction_within<R>(
        &self,
        limit: std::time::Duration,
        f: impl FnOnce(&mut dyn Tx) -> Result<R, StorageError>,
    ) -> Result<R, StorageError> {
        Self::may_open()?;
        let deadline = std::time::Instant::now() + limit;
        let mut pause = std::time::Duration::from_millis(1);
        let mut conn = loop {
            match self.conn.try_lock() {
                // As `lock` takes a poisoned one: rolled back as it unwound.
                Ok(conn) => break conn,
                Err(TryLockError::Poisoned(poisoned)) => break poisoned.into_inner(),
                Err(TryLockError::WouldBlock) => {
                    let now = std::time::Instant::now();
                    if now >= deadline {
                        return Err(StorageError::Backend(format!(
                            "the store stayed busy for {limit:?}"
                        )));
                    }
                    std::thread::sleep(pause.min(deadline - now));
                    pause = (pause * 2).min(std::time::Duration::from_millis(10));
                }
            }
        };
        self.run(&mut conn, f)
    }

    /// The same where there is one thread: nothing can let the lock go while
    /// this waits, so a store in use is refused at once.
    #[cfg(not(feature = "native"))]
    fn transaction_within<R>(
        &self,
        _limit: std::time::Duration,
        f: impl FnOnce(&mut dyn Tx) -> Result<R, StorageError>,
    ) -> Result<R, StorageError> {
        Self::may_open()?;
        let mut conn = match self.conn.try_lock() {
            Ok(conn) => conn,
            // As `lock` takes a poisoned one: rolled back as it unwound.
            Err(TryLockError::Poisoned(poisoned)) => poisoned.into_inner(),
            Err(TryLockError::WouldBlock) => {
                return Err(StorageError::Backend("the store is busy".into()));
            }
        };
        self.run(&mut conn, f)
    }

    /// Run `f` in one transaction on `conn`, the connection's lock held.
    fn run<R>(
        &self,
        conn: &mut Connection,
        f: impl FnOnce(&mut dyn Tx) -> Result<R, StorageError>,
    ) -> Result<R, StorageError> {
        let _open = Open::enter();
        if self.faults.ended() {
            return Err(StorageError::Stopped);
        }
        #[cfg(feature = "native")]
        if let Some(reopen) = self.reopen.as_ref().filter(|_| self.faults.broken()) {
            reopen.replace(conn, &self.faults).map_err(backend)?;
        }
        let changes = conn.total_changes();
        let out = self.run_on(conn, f);
        // A read can have given wrong content without an error. If something
        // was changed, that was looked at before the commit. That a step may be
        // saved must be heard, whatever a look says then.
        if self.checks()
            && !self.faults.broken()
            && !matches!(out, Err(StorageError::OutcomeUnknown))
            && (out.is_err() || conn.total_changes() == changes)
        {
            agentconnect_core::read_check::check(conn, &self.faults).map_err(backend)?;
        }
        out
    }

    /// [`Sql::run`] on a connection that works.
    fn run_on<R>(
        &self,
        conn: &Connection,
        f: impl FnOnce(&mut dyn Tx) -> Result<R, StorageError>,
    ) -> Result<R, StorageError> {
        let changes = conn.total_changes();
        // IMMEDIATE: the write lock is taken at the start, so a transaction
        // never fails half-way for want of it. Dropped without a commit (an
        // error, a panic) it rolls back.
        let mut undone = RolledBack { conn, kept: false };
        // Declared after `undone`, so it rolls back before that is dropped.
        // `may_open` has refused a nested one.
        let tx = Transaction::new_unchecked(conn, TransactionBehavior::Immediate)
            .map_err(|e| self.failed(e))?;
        let mut sql_tx = SqlTx {
            tx: &tx,
            faults: &self.faults,
            poisoned: false,
            step_undone: false,
        };
        let out = f(&mut sql_tx)?;
        if sql_tx.poisoned {
            // Dropped: it rolls back.
            return Err(StorageError::Aborted(POISONED.into()));
        }
        let step_undone = sql_tx.step_undone;
        // In a browser's store an undone step can leave a wrong page 1 in the
        // cache until the transaction ends: a sound file would look damaged.
        // The mark its commit writes fails there instead (`commit_check`).
        let look_first = !(step_undone && self.faults.lone());
        if self.checks() && look_first && conn.total_changes() != changes {
            agentconnect_core::read_check::check(conn, &self.faults).map_err(backend)?;
        }
        commit_check::commit(conn, &self.faults, changes, || tx.commit()).map_err(|failed| {
            match failed {
                CommitFailed::Undone(e) => backend(e),
                CommitFailed::Unknown => StorageError::OutcomeUnknown,
            }
        })?;
        undone.kept = !step_undone;
        Ok(out)
    }

    fn failed(&self, e: rusqlite::Error) -> StorageError {
        self.faults.note(&e);
        backend(e)
    }

    /// Whether what is read is checked
    /// ([`read_check`](agentconnect_core::read_check)): in a database file,
    /// however it was opened.
    fn checks(&self) -> bool {
        #[cfg(feature = "native")]
        let again = self.reopen.is_some();
        #[cfg(not(feature = "native"))]
        let again = false;
        again || self.faults.lone()
    }
}

/// Drops the connection's cached pages when a transaction has ended that was
/// or may have been rolled back, all of it (an error, a panic) or one step: see
/// [`drop_cached_pages`](agentconnect_core::provider::drop_cached_pages).
/// The browser's stores need it, which keep a rollback journal; a write-ahead
/// log loses nothing by it.
#[cfg(feature = "sqlite")]
struct RolledBack<'a> {
    conn: &'a Connection,
    /// It committed, and no step in it was rolled back.
    kept: bool,
}

#[cfg(feature = "sqlite")]
impl Drop for RolledBack<'_> {
    fn drop(&mut self) {
        if !self.kept && agentconnect_core::provider::drop_cached_pages(self.conn).is_err() {
            tracing::warn!("cached_pages_kept");
        }
    }
}

/// An injected failure of `SqlCipherStorage::checkpoint`, compiled into
/// this crate's unit tests only (as `data_dir`'s `lock_faults`): the next
/// call on this thread fails instead of reaching the database.
#[cfg(all(test, feature = "native"))]
pub(crate) mod checkpoint_fault {
    use std::cell::Cell;

    use super::StorageError;

    thread_local! {
        static ARMED: Cell<bool> = const { Cell::new(false) };
    }

    /// Fail the next call on this thread.
    pub(crate) fn arm() {
        ARMED.set(true);
    }

    /// Whether the failure still waits for a call.
    pub(crate) fn armed() -> bool {
        ARMED.get()
    }

    pub(super) fn take() -> Result<(), StorageError> {
        if ARMED.replace(false) {
            return Err(StorageError::Backend("injected checkpoint failure".into()));
        }
        Ok(())
    }
}

/// Run `f` on `conn` with its busy timeout at 0, so it never waits for
/// another connection, and the timeout as it was after: restored however
/// `f` ends (an error, a panic). Left at 0, every write under contention
/// would fail at once. Only the checkpoint uses it.
#[cfg(feature = "sqlite")]
fn without_waiting<R>(
    conn: &Connection,
    f: impl FnOnce(&Connection) -> rusqlite::Result<R>,
) -> Result<R, StorageError> {
    /// Puts the busy timeout back when dropped.
    struct Restore<'c>(&'c Connection, std::time::Duration);

    impl Drop for Restore<'_> {
        fn drop(&mut self) {
            // Setting a timeout only stores it: it doesn't fail.
            let _ = self.0.busy_timeout(self.1);
        }
    }

    let millis: i64 = conn
        .query_row("PRAGMA busy_timeout", [], |r| r.get(0))
        .map_err(backend)?;
    let before = std::time::Duration::from_millis(u64::try_from(millis).unwrap_or_default());
    conn.busy_timeout(std::time::Duration::ZERO)
        .map_err(backend)?;
    let _restore = Restore(conn, before);
    f(conn).map_err(backend)
}

/// [`Storage`] in memory, for tests: an unencrypted SQLite database that
/// never touches the disk.
#[cfg(feature = "sqlite")]
pub struct MemoryStorage {
    sql: Sql,
}

#[cfg(feature = "sqlite")]
impl MemoryStorage {
    /// An empty database.
    ///
    /// # Panics
    ///
    /// If SQLite can't open an in-memory database.
    #[must_use]
    pub fn new() -> Self {
        Self {
            sql: Sql::new(
                agentconnect_core::db::open_memory().expect("an in-memory SQLite database"),
            ),
        }
    }
}

#[cfg(feature = "sqlite")]
impl Default for MemoryStorage {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(feature = "sqlite")]
impl std::fmt::Debug for MemoryStorage {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("MemoryStorage")
    }
}

#[cfg(feature = "sqlite")]
impl Storage for MemoryStorage {
    fn transaction<R>(
        &self,
        f: impl FnOnce(&mut dyn Tx) -> Result<R, StorageError>,
    ) -> Result<R, StorageError> {
        self.sql.transaction(f)
    }
}

/// [`Storage`] natively: a SQLCipher file, keyed as the Python store keys
/// it (ADR-003), in WAL mode with `synchronous=FULL` (a committed
/// transaction survives a power loss, ADR-004) and `secure_delete` on.
#[cfg(feature = "sqlite")]
pub struct SqlCipherStorage {
    sql: Sql,
    /// **Tests only**: whether a simulated crash ended it
    /// ([`Self::cut_off_for_tests`]).
    #[cfg(any(test, feature = "testing"))]
    cut_off: std::sync::atomic::AtomicBool,
}

#[cfg(feature = "sqlite")]
impl std::fmt::Debug for SqlCipherStorage {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SqlCipherStorage")
    }
}

/// Sets up a connection to a database opened again, as the first one was. It
/// has its write-ahead log already: setting that would write.
#[cfg(feature = "native")]
fn set_up_again(conn: &Connection) -> agentconnect_core::Result<()> {
    let failed = |e: rusqlite::Error| agentconnect_core::Error::Storage(e.to_string());
    conn.execute_batch("PRAGMA synchronous = FULL; PRAGMA secure_delete = ON;")
        .map_err(failed)?;
    let journal: String = conn
        .query_row("PRAGMA journal_mode", [], |r| r.get(0))
        .map_err(failed)?;
    let version: i64 = conn
        .query_row("PRAGMA user_version", [], |r| r.get(0))
        .map_err(failed)?;
    if journal != "wal" || version > crate::store::schema::SCHEMA_VERSION {
        return Err(agentconnect_core::Error::Storage(
            "the database is of another version".into(),
        ));
    }
    Ok(())
}

/// Create `path` empty if it is missing and make it 0600, its directory
/// (and parents) made 0700 (`keystore.private_file`).
#[cfg(feature = "native")]
pub(crate) fn private_file(path: &Path) -> std::io::Result<()> {
    use std::os::unix::fs::{DirBuilderExt as _, OpenOptionsExt as _, PermissionsExt as _};

    if let Some(dir) = path.parent().filter(|d| !d.as_os_str().is_empty()) {
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(dir)?;
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))?;
    }
    drop(
        std::fs::OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(false)
            .mode(0o600)
            .open(path)?,
    );
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
}

#[cfg(feature = "native")]
impl SqlCipherStorage {
    /// Opens the existing database at `path` under `key` (the file's own
    /// key, already derived). It never creates one: the Python store makes
    /// and migrates the file.
    ///
    /// # Errors
    ///
    /// - [`StorageError::WrongKey`] if `key` doesn't decrypt the file.
    /// - [`StorageError::Backend`] if there is no file, or SQLite fails.
    pub fn open(path: &Path, key: &DbKey) -> Result<Self, StorageError> {
        if !path.is_file() {
            return Err(StorageError::Backend(format!(
                "no database at {}",
                path.display()
            )));
        }
        let conn = agentconnect_core::provider::open_keyed(
            path,
            key,
            OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )
        .map_err(|e| match e {
            agentconnect_core::Error::StorageKey => StorageError::WrongKey,
            other => backend(other),
        })?;
        // As `store.py` and the core's `EncryptedDb` set them.
        conn.execute_batch(
            "PRAGMA journal_mode = WAL; PRAGMA synchronous = FULL; PRAGMA secure_delete = ON;",
        )
        .map_err(backend)?;
        let mut sql = Sql::new(conn);
        let again = agentconnect_core::reopen::Reopen::new(path, key, true, set_up_again);
        sql.reopen = Some(again.map_err(backend)?);
        Ok(Self::on(sql))
    }

    /// Opens the database at `path` under `key`, creating it first if it is
    /// missing: an empty file, mode 0600, in a directory made 0700, as the
    /// Python's `private_file` makes it (an existing file is made 0600 too).
    ///
    /// # Errors
    ///
    /// As [`SqlCipherStorage::open`], or [`StorageError::Backend`] if the
    /// file or its directory can't be made.
    pub fn create(path: &Path, key: &DbKey) -> Result<Self, StorageError> {
        private_file(path).map_err(backend)?;
        Self::open(path, key)
    }
}

#[cfg(feature = "sqlite")]
impl SqlCipherStorage {
    fn on(sql: Sql) -> Self {
        Self {
            sql,
            #[cfg(any(test, feature = "testing"))]
            cut_off: false.into(),
        }
    }

    /// **Tests only**: refuse every transaction from now on, as a crash ends
    /// them for every worker, whoever still holds the store. One that has begun
    /// goes on.
    #[cfg(any(test, feature = "testing"))]
    pub(crate) fn cut_off_for_tests(&self) {
        self.cut_off
            .store(true, std::sync::atomic::Ordering::SeqCst);
    }

    /// The failures of this store, counted as they happen.
    #[must_use]
    pub fn faults(&self) -> &StoreFaults {
        &self.sql.faults
    }

    /// Opens the existing database `name` in the SQLite VFS `vfs` under
    /// `key`: how the browser opens its files, which live in OPFS's VFS, not
    /// at a path (ADR-011 phase 4a). It never creates one.
    ///
    /// The connection holds the file alone, with a rollback journal emptied
    /// at each commit (`journal_mode = TRUNCATE`: a browser VFS's export
    /// refuses a database whose journal has bytes in it, and a lone
    /// connection keeps its journal file), `synchronous = FULL` and
    /// `secure_delete`:
    /// a browser VFS gives each database one connection and no shared
    /// memory, so no WAL. A file made natively in WAL mode is switched.
    ///
    /// A wrong key never changes the database's content. An open may first
    /// finish rolling back a transaction a writer that died left behind (a
    /// hot journal): SQLite does that before the key is read, by copying the
    /// journal's pages back as they are, so it is the same with any key.
    ///
    /// # Errors
    ///
    /// - [`StorageError::WrongKey`] if `key` doesn't decrypt the file.
    /// - [`StorageError::Backend`] if there is no such file, or SQLite fails.
    pub fn open_in(vfs: &str, name: &str, key: &DbKey) -> Result<Self, StorageError> {
        Self::keyed_in(vfs, name, key, OpenFlags::empty())
    }

    /// Opens the database `name` in the SQLite VFS `vfs` under `key`,
    /// creating it empty first if it is missing, as [`SqlCipherStorage::open_in`]
    /// runs it: the browser's [`SqlCipherStorage::create`]. The schema is
    /// `store::schema::prepare`'s to make.
    ///
    /// # Errors
    ///
    /// As [`SqlCipherStorage::open_in`].
    pub fn create_in(vfs: &str, name: &str, key: &DbKey) -> Result<Self, StorageError> {
        Self::keyed_in(vfs, name, key, OpenFlags::SQLITE_OPEN_CREATE)
    }

    fn keyed_in(
        vfs: &str,
        name: &str,
        key: &DbKey,
        create: OpenFlags,
    ) -> Result<Self, StorageError> {
        let conn = agentconnect_core::provider::open_keyed_in(
            name,
            vfs,
            key,
            OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX | create,
        )
        .map_err(|e| match e {
            agentconnect_core::Error::StorageKey => StorageError::WrongKey,
            agentconnect_core::Error::Storage(m) => StorageError::Backend(m),
            other => backend(other),
        })?;
        conn.execute_batch(
            "PRAGMA journal_mode = TRUNCATE; PRAGMA synchronous = FULL; PRAGMA secure_delete = ON;",
        )
        .map_err(backend)?;
        let sql = Sql::new(conn);
        // Such a journal can report a saved commit as failed.
        sql.faults.set_lone();
        Ok(Self::on(sql))
    }

    /// Runs `sql`, one statement or several, outside any transaction (the
    /// Python store's `executescript`): each statement commits as it runs.
    ///
    /// # Errors
    ///
    /// [`StorageError::Backend`]: the statements before the failing one
    /// stay done.
    pub fn execute_batch(&self, sql: &str) -> Result<(), StorageError> {
        let conn = self.sql.lock();
        // A statement that fails is rolled back.
        let mut undone = RolledBack {
            conn: &conn,
            kept: false,
        };
        conn.execute_batch(sql).map_err(backend)?;
        undone.kept = true;
        Ok(())
    }

    /// The file's schema version (`PRAGMA user_version`).
    ///
    /// # Errors
    ///
    /// [`StorageError::Backend`].
    pub fn schema_version(&self) -> Result<i64, StorageError> {
        self.sql
            .lock()
            .query_row("PRAGMA user_version", (), |r| r.get(0))
            .map_err(backend)
    }
}

#[cfg(feature = "sqlite")]
impl SqlCipherStorage {
    /// Empty the write-ahead log (`wal_checkpoint(TRUNCATE)`, as
    /// `Store.checkpoint` does), so what the store deleted, overwritten in
    /// the database (`secure_delete`), doesn't stay in the `-wal` file
    /// either. Whether it did. It never waits: another connection reading or
    /// writing makes it give up at once (`false`) rather than hold this one
    /// for the busy timeout; the next pass tries again. A database without a
    /// write-ahead log (the browser's) has nothing to empty. Called while
    /// the connection is in use (inside a transaction of this store, on
    /// this thread or another) it doesn't wait for it either: `false`, as
    /// the Python's does inside a transaction.
    ///
    /// # Errors
    ///
    /// [`StorageError::Backend`] if SQLite fails.
    pub fn checkpoint(&self) -> Result<bool, StorageError> {
        #[cfg(test)]
        checkpoint_fault::take()?;
        let conn = match self.sql.conn.try_lock() {
            Ok(conn) => conn,
            // As `lock`: the transaction that panicked rolled back.
            Err(TryLockError::Poisoned(p)) => p.into_inner(),
            Err(TryLockError::WouldBlock) => return Ok(false),
        };
        let busy: i64 = without_waiting(&conn, |c| {
            c.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |r| r.get(0))
        })?;
        Ok(busy == 0)
    }

    /// [`Storage::transaction`], waiting at most `limit` of the system's
    /// time for the store, which another thread may be using: for a caller
    /// that mustn't block long, such as a check a host calls on its event
    /// loop. Past the limit, refused as busy ([`StorageError::Backend`]).
    ///
    /// # Errors
    ///
    /// As [`Storage::transaction`]'s, and the store staying busy.
    pub fn transaction_within<R>(
        &self,
        limit: std::time::Duration,
        f: impl FnOnce(&mut dyn Tx) -> Result<R, StorageError>,
    ) -> Result<R, StorageError> {
        self.sql.transaction_within(limit, f)
    }
}

#[cfg(feature = "sqlite")]
impl Storage for SqlCipherStorage {
    fn transaction<R>(
        &self,
        f: impl FnOnce(&mut dyn Tx) -> Result<R, StorageError>,
    ) -> Result<R, StorageError> {
        self.sql.transaction(|tx| {
            // Not before: it may have waited for the store.
            #[cfg(any(test, feature = "testing"))]
            if self.cut_off.load(std::sync::atomic::Ordering::SeqCst) {
                return Err(StorageError::Backend("stopped".into()));
            }
            f(tx)
        })
    }
}

#[cfg(test)]
pub(crate) mod tests;
