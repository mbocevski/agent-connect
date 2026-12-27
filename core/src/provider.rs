//! Storage backends and the OpenMLS provider that combines them with
//! libcrux crypto and our [`Rng`].
//!
//! # Encryption at rest
//!
//! [`SqliteStore`] is a SQLCipher database (ADR-002): every page of the
//! file, its journal and its WAL is encrypted and authenticated under a
//! 32-byte [`DbKey`] that the daemon keeps in its keystore. There is no
//! unencrypted file mode. [`SqliteStore::open_in_memory`] and
//! [`MemoryStore`] never touch the disk and are for tests.
//!
//! Besides the OpenMLS state, a store keeps a few records of `core`'s own
//! (pending-commit confirmation data, consumed KeyPackage refs, the previous
//! epoch's members) in a small key-value table, and the processing journal
//! (ADR-004).
//!
//! # Transactions
//!
//! OpenMLS, `core`'s records and the journal share **one** SQLite
//! connection, so one transaction covers all of them: processing a message
//! changes the MLS state and writes its journal entry atomically, or not at
//! all. Transactions are SQLite savepoints, so they nest.

use std::collections::{BTreeMap, HashMap};
#[cfg(feature = "sqlite")]
use std::fmt::Write as _;
#[cfg(feature = "sqlite")]
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use hkdf::Hkdf;
use openmls_libcrux_crypto::CryptoProvider;
use openmls_memory_storage::MemoryStorage;
#[cfg(feature = "sqlite")]
use openmls_sqlite_storage::{Codec, Connection, SqliteStorageProvider};
use openmls_traits::OpenMlsProvider;
#[cfg(feature = "sqlite")]
use openmls_traits::storage::{CURRENT_VERSION, StorageProvider, traits};
#[cfg(feature = "sqlite")]
use rusqlite::{ErrorCode, OpenFlags, OptionalExtension as _};
use sha2::Sha256;
use zeroize::Zeroizing;

#[cfg(feature = "sqlite")]
use crate::commit_check::{self, CommitFailed};
use crate::error::{Error, Result, storage};
use crate::rng::Rng;

/// Length of a [`DbKey`] in bytes.
pub const DB_KEY_LEN: usize = 32;

/// The key that encrypts a [`SqliteStore`] at rest: 32 random bytes, used
/// as a raw SQLCipher key (no passphrase derivation). Zeroized on drop and
/// never printed.
#[derive(Clone)]
pub struct DbKey(Zeroizing<[u8; DB_KEY_LEN]>);

impl DbKey {
    /// A key from its 32 bytes (e.g. read from the daemon's keystore).
    ///
    /// # Errors
    ///
    /// [`Error::Malformed`] unless `bytes` is exactly 32 bytes long.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        let mut key = Zeroizing::new([0u8; DB_KEY_LEN]);
        if bytes.len() != DB_KEY_LEN {
            return Err(Error::Malformed("database key (must be 32 bytes)"));
        }
        key.copy_from_slice(bytes);
        Ok(Self(key))
    }

    /// A fresh random key.
    ///
    /// # Errors
    ///
    /// [`Error::Rng`] if the RNG fails.
    pub fn generate(rng: &Rng) -> Result<Self> {
        let mut key = Zeroizing::new([0u8; DB_KEY_LEN]);
        rng.fill(key.as_mut())?;
        Ok(Self(key))
    }

    /// The key bytes, for storing in a keystore.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; DB_KEY_LEN] {
        &self.0
    }

    /// A key for another database, derived from this one:
    /// HKDF-SHA256(ikm = this key, no salt, `info`, L = 32). Distinct `info`
    /// labels give independent keys, so one keystore entry can key several
    /// files without any two sharing a key (ADR-003).
    #[must_use]
    pub fn derive(&self, info: &[u8]) -> Self {
        let mut key = Zeroizing::new([0u8; DB_KEY_LEN]);
        // 32 bytes is far below HKDF-SHA256's 8160-byte limit, so this can't fail.
        if Hkdf::<Sha256>::new(None, self.0.as_slice())
            .expand(info, key.as_mut_slice())
            .is_err()
        {
            unreachable!("HKDF-SHA256 output of 32 bytes is always valid");
        }
        Self(key)
    }

    /// `PRAGMA <pragma> = "x'<hex>'";`, the raw-key form, in a buffer that
    /// is zeroized on drop.
    #[cfg(feature = "sqlite")]
    fn pragma(&self, pragma: &str) -> Zeroizing<String> {
        let mut sql = Zeroizing::new(String::with_capacity(32 + 2 * DB_KEY_LEN));
        sql.push_str("PRAGMA ");
        sql.push_str(pragma);
        sql.push_str(" = \"x'");
        for b in self.0.iter() {
            // Writing to a String can't fail.
            let _ = write!(sql, "{b:02X}");
        }
        sql.push_str("'\";");
        sql
    }
}

impl std::fmt::Debug for DbKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("DbKey(..)")
    }
}

pub(crate) mod sealed {
    /// One processing-journal entry (ADR-004). `result` and `context` are
    /// `None` once the entry is consumed: only the ids and the hash stay, to
    /// recognise a redelivery.
    #[derive(Clone, PartialEq, Eq)]
    pub struct JournalRow {
        /// The group for a group message; empty for a Welcome.
        pub scope: Vec<u8>,
        /// The caller's key (e.g. `sender/msg_id`).
        pub key: String,
        /// The group the entry belongs to (for a Welcome, the joined group).
        pub group_id: Vec<u8>,
        /// SHA-256 (hex) of the processed bytes.
        pub hash: String,
        /// When it was written (Unix seconds).
        pub at: u64,
        /// The processing result (JSON), until consumed.
        pub result: Option<Vec<u8>>,
        /// The caller's context bytes, until consumed.
        pub context: Option<Vec<u8>>,
    }

    impl std::fmt::Debug for JournalRow {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            // The result holds a message's plaintext.
            f.debug_struct("JournalRow")
                .field("key", &self.key)
                .field("at", &self.at)
                .field("consumed", &self.result.is_none())
                .finish_non_exhaustive()
        }
    }

    /// OpenMLS over a connection we own, so that `core`'s records and the
    /// journal share it (and its transactions).
    #[cfg(feature = "sqlite")]
    pub struct SqliteMls {
        pub(crate) conn: rusqlite::Connection,
        pub(crate) faults: super::StoreFaults,
        /// Whether what is read is checked ([`crate::read_check::check`]): in
        /// a database file, however it was opened.
        pub(crate) checks: bool,
        /// How many transactions are open, one inside the other. After an undo
        /// that failed there is none, though the connection still has one.
        pub(crate) depth: std::cell::Cell<usize>,
    }

    /// The OpenMLS storage behind a [`super::Store`], plus `core`'s own
    /// key-value records, the journal and transactions.
    pub trait Backend {
        /// The OpenMLS storage provider.
        type Inner: openmls::storage::StorageProvider;
        /// Borrows it.
        fn inner(&self) -> &Self::Inner;
        /// What failed in the store itself, for a store that can fail.
        fn faults(&self) -> Option<&super::StoreFaults> {
            None
        }
        /// Reads one of `core`'s records.
        fn get_record(&self, key: &[u8]) -> crate::Result<Option<Vec<u8>>>;
        /// Writes (`Some`) or deletes (`None`) one of `core`'s records.
        fn put_record(&self, key: &[u8], value: Option<&[u8]>) -> crate::Result<()>;
        /// The keys from `first` to `last`, both included, of `core`'s records.
        fn record_keys(&self, first: &[u8], last: &[u8]) -> crate::Result<Vec<Vec<u8>>>;
        /// Opens a (nested) transaction over everything in the store.
        fn begin(&self) -> crate::Result<()>;
        /// Commits the innermost open transaction.
        fn commit(&self) -> crate::Result<()>;
        /// Rolls back the innermost open transaction.
        fn rollback(&self) -> crate::Result<()>;
        /// One journal entry.
        fn journal_get(&self, scope: &[u8], key: &str) -> crate::Result<Option<JournalRow>>;
        /// Inserts or replaces a journal entry.
        fn journal_put(&self, row: &JournalRow) -> crate::Result<()>;
        /// Every entry not yet consumed, oldest first.
        fn journal_pending(&self) -> crate::Result<Vec<JournalRow>>;
        /// Deletes every entry of a group (with the group).
        fn journal_delete_group(&self, group_id: &[u8]) -> crate::Result<()>;
        /// Deletes consumed entries written before `before`; returns how many.
        fn journal_purge(&self, before: u64) -> crate::Result<u64>;
        /// Deletes every OpenMLS row still keyed by the group, after
        /// `MlsGroup::delete`. That deletes the HPKE key pairs of the
        /// current epoch only, so a member that merged its own removal kept
        /// the previous epoch's (SR-61).
        fn delete_group_mls_rows(&self, group_id: &[u8]) -> crate::Result<()>;
    }
}

pub(crate) use sealed::JournalRow;
#[cfg(feature = "sqlite")]
use sealed::SqliteMls;

/// The name of a read of `core`'s own records, for [`StoreFaults::fail`].
#[doc(hidden)]
pub const RECORD_READ: &str = "core.get_record";

/// The name of reading the journal's pending entries, for
/// [`StoreFaults::fail`].
#[doc(hidden)]
pub const JOURNAL_LIST: &str = "core.journal_list";

/// The name of undoing a transaction, for [`StoreFaults::fail`]: it stays
/// open while that fails.
#[doc(hidden)]
pub const UNDO: &str = "core.undo";

/// What is wrong with a database that can't work, for a person to read. It
/// says nothing of `SQLite`'s own text, which can quote a statement.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Trouble {
    /// No room.
    Full,
    /// Reading or writing the file fails.
    Io,
    /// What was read isn't what was written, or not under this key.
    Damaged,
    /// The file can't be opened or written by this process.
    Refused,
    /// Another connection holds the database.
    Busy,
    /// The file is gone, or another is in its place.
    Moved,
    /// Anything else, such as no memory.
    Other,
}

impl Trouble {
    #[cfg(feature = "sqlite")]
    fn of(e: &rusqlite::Error) -> Self {
        match e.sqlite_error_code() {
            Some(ErrorCode::DiskFull) => Self::Full,
            Some(ErrorCode::SystemIoFailure) => Self::Io,
            Some(ErrorCode::DatabaseCorrupt | ErrorCode::NotADatabase) => Self::Damaged,
            Some(ErrorCode::PermissionDenied | ErrorCode::ReadOnly | ErrorCode::CannotOpen) => {
                Self::Refused
            }
            Some(ErrorCode::DatabaseBusy | ErrorCode::DatabaseLocked) => Self::Busy,
            _ => Self::Other,
        }
    }
}

impl std::fmt::Display for Trouble {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Full => "the disk is full",
            Self::Io => "disk I/O error",
            Self::Damaged => "the file is damaged or can't be read",
            Self::Refused => "the file can't be opened or written",
            Self::Busy => "another program holds it",
            Self::Moved => "the file is gone or was replaced",
            Self::Other => "it doesn't work",
        })
    }
}

/// The failures of a store, noted where they happen.
///
/// OpenMLS hides some: it gives a read that failed as an error of the
/// message, or takes it for a missing key and calls the message bad. What it
/// returns can't tell a store that fails from a peer that sent a bad message,
/// so the store says it, and nothing a peer sends can: only an error of
/// SQLite's or of a stored row's is noted.
#[derive(Clone, Default)]
pub struct StoreFaults(Arc<Faults>);

/// Calls that fail for a test ([`StoreFaults::fail_some`]).
// Only the SQLite store fails on request.
#[cfg_attr(not(feature = "sqlite"), expect(dead_code))]
struct Injected {
    name: &'static str,
    code: i32,
    /// How many go well first.
    skip: usize,
    /// How many fail then.
    times: usize,
}

/// The last outage of a store ([`StoreFaults::last_failure`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Failed {
    /// What it was.
    pub trouble: Trouble,
    /// When, in seconds since the epoch, if the store was given a clock.
    pub at: Option<u64>,
}

#[derive(Default)]
struct Faults {
    /// Whether a call failed since [`StoreFaults::begin`].
    failed: AtomicBool,
    /// How many failed because the store couldn't work
    /// ([`StoreFaults::outages`]).
    outages: AtomicU64,
    /// Whether the connection may answer nothing any more
    /// ([`StoreFaults::broken`]).
    broken: AtomicBool,
    /// How often it was replaced.
    reopened: AtomicU64,
    /// What the last outage was, until something was written
    /// ([`StoreFaults::trouble`]).
    trouble: Mutex<Option<Trouble>>,
    /// What the last outage was and its time, whatever was written since
    /// ([`StoreFaults::last_failure`]).
    last: Mutex<Option<Failed>>,
    /// The clock that gives its time ([`StoreFaults::time_by`]).
    clock: std::sync::OnceLock<Arc<dyn crate::clock::Clock>>,
    /// Test-only: the calls that fail.
    injected: Mutex<Option<Injected>>,
    armed: AtomicBool,
    /// Whether the store is a browser's ([`StoreFaults::set_lone`]).
    lone: AtomicBool,
    /// Whether it takes no further transaction ([`StoreFaults::end`]).
    ended: AtomicBool,
    /// What to run then ([`StoreFaults::on_end`]).
    #[allow(clippy::type_complexity)]
    on_end: std::sync::OnceLock<Box<dyn Fn() + Send + Sync>>,
}

impl std::fmt::Debug for StoreFaults {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StoreFaults")
            .field("outages", &self.outages())
            .finish_non_exhaustive()
    }
}

impl StoreFaults {
    /// How many calls have failed because the store couldn't work
    /// ([`is_outage`]): a caller that compares two readings knows whether
    /// one did in between.
    #[must_use]
    pub fn outages(&self) -> u64 {
        self.0.outages.load(Ordering::SeqCst)
    }

    /// Makes the store fail with SQLite's result `code`: every call of
    /// OpenMLS's, or only the call `name` if it isn't empty (one of
    /// OpenMLS's, [`RECORD_READ`], [`JOURNAL_LIST`] or [`UNDO`]). **Tests only**; inert
    /// otherwise, at the cost of one relaxed load per call.
    #[doc(hidden)]
    pub fn fail(&self, name: &'static str, code: i32) {
        self.fail_some(name, code, 0, usize::MAX);
    }

    /// As [`StoreFaults::fail`], but `skip` calls go well first, and only the
    /// next `times` fail. **Tests only.**
    #[doc(hidden)]
    pub fn fail_some(&self, name: &'static str, code: i32, skip: usize, times: usize) {
        *self.lock() = Some(Injected {
            name,
            code,
            skip,
            times,
        });
        self.0.armed.store(true, Ordering::SeqCst);
    }

    /// Ends [`StoreFaults::fail`]. **Tests only.**
    #[doc(hidden)]
    pub fn heal(&self) {
        *self.lock() = None;
        self.0.armed.store(false, Ordering::SeqCst);
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Option<Injected>> {
        self.0
            .injected
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// The failure [`StoreFaults::fail`] asked for the call `name`.
    #[cfg(feature = "sqlite")]
    #[doc(hidden)]
    #[must_use]
    pub fn injected(&self, name: &str) -> Option<rusqlite::Error> {
        if !self.0.armed.load(Ordering::Relaxed) {
            return None;
        }
        let mut injected = self.lock();
        let calls = injected.as_mut()?;
        let every = calls.name.is_empty() && !name.starts_with("core.");
        if !every && calls.name != name {
            return None;
        }
        if calls.skip > 0 {
            calls.skip -= 1;
            return None;
        }
        calls.times = calls.times.checked_sub(1)?;
        let code = rusqlite::ffi::Error::new(calls.code);
        Some(rusqlite::Error::SqliteFailure(code, None))
    }

    /// Notes a call that failed with `e`.
    #[cfg(feature = "sqlite")]
    pub fn note(&self, e: &rusqlite::Error) {
        self.0.failed.store(true, Ordering::SeqCst);
        if is_outage(e) {
            let trouble = Trouble::of(e);
            // Once a page couldn't be read or decrypted, `SQLCipher` says the
            // file is damaged, or that it can't be written, whatever is asked.
            let broken = matches!(trouble, Trouble::Damaged | Trouble::Refused);
            if broken {
                self.0.broken.store(true, Ordering::SeqCst);
            }
            self.unusable(Some(trouble));
            if broken && self.lone() {
                self.end();
            }
        }
    }

    /// Counts an outage; `None` if it is the last one going on.
    #[cfg(feature = "sqlite")]
    fn unusable(&self, trouble: Option<Trouble>) {
        self.0.failed.store(true, Ordering::SeqCst);
        self.0.outages.fetch_add(1, Ordering::SeqCst);
        let mut last = self.trouble_lock();
        // What a connection says after it read a damaged page isn't the cause.
        if !(*last == Some(Trouble::Damaged)
            && matches!(trouble, None | Some(Trouble::Refused | Trouble::Other)))
        {
            *last = trouble.or(*last).or(Some(Trouble::Other));
        }
        let failed = last.map(|trouble| Failed {
            trouble,
            at: self.0.clock.get().map(|c| c.unix_millis() / 1000),
        });
        *self.last_lock() = failed;
    }

    fn last_lock(&self) -> std::sync::MutexGuard<'_, Option<Failed>> {
        self.0
            .last
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// The last outage, also once the store works again: whoever tells of it
    /// later says what it was.
    #[must_use]
    pub fn last_failure(&self) -> Option<Failed> {
        *self.last_lock()
    }

    /// Takes the times of the outages from `clock`. Only the first one set
    /// counts.
    pub fn time_by(&self, clock: Arc<dyn crate::clock::Clock>) {
        let _ = self.0.clock.set(clock);
    }

    fn trouble_lock(&self) -> std::sync::MutexGuard<'_, Option<Trouble>> {
        self.0
            .trouble
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// What keeps the database from working: what the last outage was, until a
    /// transaction that wrote is committed. That it opens again proves nothing:
    /// it does so with a damaged page, too. Of a damaged page a write proves
    /// nothing either, as it needs others: that is over once nothing has
    /// failed for a while, which the caller times
    /// ([`StoreFaults::damage_over`]).
    #[must_use]
    pub fn trouble(&self) -> Option<Trouble> {
        *self.trouble_lock()
    }

    /// Something was written and committed.
    #[cfg(feature = "sqlite")]
    pub(crate) fn works(&self) {
        let mut trouble = self.trouble_lock();
        if *trouble != Some(Trouble::Damaged) {
            *trouble = None;
        }
    }

    /// Nothing has failed for a while: a damaged file is taken for mended.
    pub fn damage_over(&self) {
        let mut trouble = self.trouble_lock();
        if *trouble == Some(Trouble::Damaged) {
            *trouble = None;
        }
    }

    /// Whether the connection may answer nothing any more, so that the store
    /// opens the database again before its next transaction, if it can
    /// ([`crate::reopen`]).
    #[must_use]
    pub fn broken(&self) -> bool {
        self.0.broken.load(Ordering::SeqCst)
    }

    /// How often the store has opened its database again.
    #[must_use]
    pub fn reopened(&self) -> u64 {
        self.0.reopened.load(Ordering::SeqCst)
    }

    /// Notes what came of opening the database again; `moved` if its file
    /// isn't there.
    #[cfg(all(feature = "sqlite", unix))]
    pub(crate) fn note_reopening(&self, worked: bool, moved: bool) {
        if worked {
            self.0.broken.store(false, Ordering::SeqCst);
            self.0.reopened.fetch_add(1, Ordering::SeqCst);
        } else {
            self.unusable(moved.then_some(Trouble::Moved));
        }
    }

    /// The store is a browser's: alone with its file in a VFS, with a
    /// rollback journal emptied at each commit. So it asks what became of a
    /// commit that failed ([`crate::commit_check`]), and it ends once its
    /// connection has broken, as it isn't opened again in place. Its opener
    /// says so before anyone uses the store; what fills or migrates the core's
    /// runs earlier, and if that fails the open does.
    pub fn set_lone(&self) {
        self.0.lone.store(true, Ordering::SeqCst);
    }

    /// Whether the store is a browser's ([`StoreFaults::set_lone`]).
    #[must_use]
    pub fn lone(&self) -> bool {
        self.0.lone.load(Ordering::SeqCst)
    }

    /// The store takes no further transaction. Nobody can tell whether a step
    /// was saved, so what is in memory may differ from it; or a browser's
    /// connection has broken, which gives nothing that can be relied on. Its
    /// host opens it anew. Runs [`StoreFaults::on_end`]'s action, once.
    pub fn end(&self) {
        if !self.0.ended.swap(true, Ordering::SeqCst)
            && let Some(told) = self.0.on_end.get()
        {
            told();
        }
    }

    /// Whether the store takes no further transaction.
    #[must_use]
    pub fn ended(&self) -> bool {
        self.0.ended.load(Ordering::SeqCst)
    }

    /// Runs `told` when the store ends. It is called with the store's
    /// connection in use, so it must not use the store. Only the first one
    /// set counts.
    pub fn on_end(&self, told: impl Fn() + Send + Sync + 'static) {
        let _ = self.0.on_end.set(Box::new(told));
    }

    /// Forgets what failed before: a new step begins.
    pub(crate) fn begin(&self) {
        self.0.failed.store(false, Ordering::SeqCst);
    }

    /// Whether a call failed since [`StoreFaults::begin`].
    pub(crate) fn failed(&self) -> bool {
        self.0.failed.load(Ordering::SeqCst)
    }
}

/// Whether `e` says that the database couldn't work (a full disk, an I/O
/// error, a damaged page, a lock, no memory), not that this statement or its
/// values were wrong. It passes, if it does, whatever the message was, so
/// waiting for it is safe: no message can bring one about by what is in it.
#[cfg(feature = "sqlite")]
#[must_use]
pub fn is_outage(e: &rusqlite::Error) -> bool {
    matches!(
        e.sqlite_error_code(),
        Some(
            ErrorCode::PermissionDenied
                | ErrorCode::DatabaseBusy
                | ErrorCode::DatabaseLocked
                | ErrorCode::OutOfMemory
                | ErrorCode::ReadOnly
                | ErrorCode::OperationInterrupted
                | ErrorCode::SystemIoFailure
                | ErrorCode::DatabaseCorrupt
                | ErrorCode::DiskFull
                | ErrorCode::CannotOpen
                | ErrorCode::FileLockingProtocolFailed
                | ErrorCode::NoLargeFileSupport
                | ErrorCode::NotADatabase
        )
    )
}

/// A storage backend for MLS state. Implemented by [`MemoryStore`] (tests)
/// and [`SqliteStore`] (daemons).
pub trait Store: sealed::Backend + Send {}

/// In-memory storage, for tests. A transaction snapshots the whole store
/// and a rollback restores it.
#[derive(Default)]
pub struct MemoryStore {
    mls: MemoryStorage,
    records: Mutex<HashMap<Vec<u8>, Vec<u8>>>,
    journal: Mutex<BTreeMap<(Vec<u8>, String), JournalRow>>,
    snapshots: Mutex<Vec<Snapshot>>,
}

impl std::fmt::Debug for MemoryStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Keys and plaintext are among what it holds.
        f.write_str("MemoryStore")
    }
}

type Snapshot = (
    HashMap<Vec<u8>, Vec<u8>>,
    HashMap<Vec<u8>, Vec<u8>>,
    BTreeMap<(Vec<u8>, String), JournalRow>,
);

fn locked<T>(m: &Mutex<T>) -> Result<std::sync::MutexGuard<'_, T>> {
    m.lock()
        .map_err(|_| Error::Storage("memory store lock poisoned".into()))
}

impl MemoryStore {
    /// An empty store.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// How many MLS values the store holds (key packages, keys, groups).
    #[cfg(test)]
    pub(crate) fn mls_value_count(&self) -> usize {
        self.mls.values.read().map_or(0, |v| v.len())
    }

    fn mls_values(&self) -> Result<std::sync::RwLockWriteGuard<'_, HashMap<Vec<u8>, Vec<u8>>>> {
        self.mls
            .values
            .write()
            .map_err(|_| Error::Storage("memory store lock poisoned".into()))
    }
}

impl sealed::Backend for MemoryStore {
    type Inner = MemoryStorage;
    fn inner(&self) -> &MemoryStorage {
        &self.mls
    }

    fn get_record(&self, key: &[u8]) -> Result<Option<Vec<u8>>> {
        Ok(locked(&self.records)?.get(key).cloned())
    }

    fn put_record(&self, key: &[u8], value: Option<&[u8]>) -> Result<()> {
        let mut records = locked(&self.records)?;
        match value {
            Some(v) => records.insert(key.to_vec(), v.to_vec()),
            None => records.remove(key),
        };
        Ok(())
    }

    fn record_keys(&self, first: &[u8], last: &[u8]) -> Result<Vec<Vec<u8>>> {
        let records = locked(&self.records)?;
        let within = |k: &&Vec<u8>| (first..=last).contains(&k.as_slice());
        Ok(records.keys().filter(within).cloned().collect())
    }

    fn begin(&self) -> Result<()> {
        let snap = (
            self.mls_values()?.clone(),
            locked(&self.records)?.clone(),
            locked(&self.journal)?.clone(),
        );
        locked(&self.snapshots)?.push(snap);
        Ok(())
    }

    fn commit(&self) -> Result<()> {
        locked(&self.snapshots)?
            .pop()
            .map(drop)
            .ok_or(Error::Internal("commit without a transaction"))
    }

    fn rollback(&self) -> Result<()> {
        let (mls, records, journal) = locked(&self.snapshots)?
            .pop()
            .ok_or(Error::Internal("rollback without a transaction"))?;
        *self.mls_values()? = mls;
        *locked(&self.records)? = records;
        *locked(&self.journal)? = journal;
        Ok(())
    }

    fn journal_get(&self, scope: &[u8], key: &str) -> Result<Option<JournalRow>> {
        Ok(locked(&self.journal)?
            .get(&(scope.to_vec(), key.to_owned()))
            .cloned())
    }

    fn journal_put(&self, row: &JournalRow) -> Result<()> {
        locked(&self.journal)?.insert((row.scope.clone(), row.key.clone()), row.clone());
        Ok(())
    }

    fn journal_pending(&self) -> Result<Vec<JournalRow>> {
        let mut rows: Vec<JournalRow> = locked(&self.journal)?
            .values()
            .filter(|r| r.result.is_some())
            .cloned()
            .collect();
        rows.sort_by_key(|r| r.at);
        Ok(rows)
    }

    fn journal_delete_group(&self, group_id: &[u8]) -> Result<()> {
        locked(&self.journal)?.retain(|_, r| r.group_id != group_id);
        Ok(())
    }

    fn journal_purge(&self, before: u64) -> Result<u64> {
        let mut journal = locked(&self.journal)?;
        let n = journal.len();
        journal.retain(|_, r| r.result.is_some() || r.at >= before);
        Ok((n - journal.len()) as u64)
    }

    fn delete_group_mls_rows(&self, group_id: &[u8]) -> Result<()> {
        // Every entry keyed by the group has its serialised id in the key.
        let key = mls_group_key(group_id)?;
        self.mls_values()?
            .retain(|k, _| !k.windows(key.len()).any(|w| w == key.as_slice()));
        Ok(())
    }
}

/// A group id as both OpenMLS stores encode it in their keys (JSON).
fn mls_group_key(group_id: &[u8]) -> Result<Vec<u8>> {
    serde_json::to_vec(&openmls::group::GroupId::from_slice(group_id)).map_err(storage)
}

impl Store for MemoryStore {}

/// JSON codec for the SQLite storage provider.
#[derive(Debug, Default)]
#[cfg(feature = "sqlite")]
pub struct JsonCodec;

#[cfg(feature = "sqlite")]
impl Codec for JsonCodec {
    type Error = serde_json::Error;

    fn to_vec<T: serde::Serialize>(value: &T) -> Result<Vec<u8>, Self::Error> {
        serde_json::to_vec(value)
    }

    fn from_slice<T: serde::de::DeserializeOwned>(slice: &[u8]) -> Result<T, Self::Error> {
        serde_json::from_slice(slice)
    }
}

/// Encrypted SQLite storage: a SQLCipher database with OpenMLS's schema, run
/// through its migrations.
///
/// OpenMLS, `core`'s records (table `agentconnect_records`) and the journal
/// (`agentconnect_journal`) share one connection, keyed before any other
/// statement runs, so one transaction covers all three.
#[cfg(feature = "sqlite")]
pub struct SqliteStore {
    mls: SqliteMls,
    /// A rollback since the last time no transaction was open: its cached
    /// pages go then ([`drop_cached_pages`]).
    rolled_back: std::cell::Cell<bool>,
    /// [`mls_group_tables`], read once when the store opened: only opening
    /// changes the schema, and a transaction with an inner rollback mustn't
    /// read it.
    group_tables: Vec<String>,
    /// An inner one couldn't be rolled back: the outermost won't commit.
    undo_all: std::cell::Cell<bool>,
    /// `total_changes` when the outermost transaction began.
    changes: std::cell::Cell<u64>,
    /// How to open it again; none for one in memory or in a VFS.
    #[cfg(unix)]
    reopen: Option<crate::reopen::Reopen>,
}

#[cfg(feature = "sqlite")]
const RECORDS_SCHEMA: &str = "CREATE TABLE IF NOT EXISTS agentconnect_records \
     (key BLOB PRIMARY KEY NOT NULL, value BLOB NOT NULL); \
     CREATE TABLE IF NOT EXISTS agentconnect_journal \
     (scope BLOB NOT NULL, key TEXT NOT NULL, group_id BLOB NOT NULL, \
      hash TEXT NOT NULL, at INTEGER NOT NULL, result BLOB, context BLOB, \
      PRIMARY KEY (scope, key)); \
     CREATE INDEX IF NOT EXISTS agentconnect_journal_group \
     ON agentconnect_journal (group_id);";

/// What every connection of the core's store is set to.
#[cfg(feature = "sqlite")]
const CONNECTION_PRAGMAS: &str = "PRAGMA synchronous = FULL; PRAGMA secure_delete = ON;";

#[cfg(feature = "sqlite")]
const JOURNAL_COLUMNS: &str = "scope, key, group_id, hash, at, result, context";

#[cfg(feature = "sqlite")]
fn journal_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<JournalRow> {
    Ok(JournalRow {
        scope: r.get(0)?,
        key: r.get(1)?,
        group_id: r.get(2)?,
        hash: r.get(3)?,
        at: r.get::<_, i64>(4)?.try_into().unwrap_or(0),
        result: r.get(5)?,
        context: r.get(6)?,
    })
}

/// The savepoint every [`sealed::Backend::begin`] opens.
#[cfg(feature = "sqlite")]
const SAVEPOINT: &str = "agentconnect_tx";

/// OpenMLS's SQLite provider over our connection, borrowed for one call.
#[cfg(feature = "sqlite")]
impl SqliteMls {
    fn provider(&self) -> SqliteStorageProvider<JsonCodec, &Connection> {
        SqliteStorageProvider::new(&self.conn)
    }

    /// Runs one call of OpenMLS's, `name`, and notes its failure: OpenMLS
    /// reports some as an error of the message it was processing, and reads
    /// others as "not there" ([`StoreFaults`]).
    fn noted<T>(
        &self,
        name: &'static str,
        call: impl FnOnce() -> rusqlite::Result<T>,
    ) -> rusqlite::Result<T> {
        let out = self.end_leftover().and_then(|()| {
            let injected = self.faults.injected(name);
            injected.map_or_else(call, Err)
        });
        self.checked(out)
    }

    /// Undoes a transaction that is over but couldn't be undone then. Called
    /// before anything is read or written: what it did would be read as if it
    /// were saved, and what is written would be undone with it.
    fn end_leftover(&self) -> rusqlite::Result<()> {
        if self.depth.get() > 0 || self.conn.is_autocommit() {
            return Ok(());
        }
        if let Some(e) = self.faults.injected(UNDO) {
            return Err(e);
        }
        self.conn.execute_batch("ROLLBACK")?;
        if self.conn.is_busy() {
            return Ok(());
        }
        drop_cached_pages(&self.conn)
    }

    /// Notes a failure, and lets nothing out that may have been read wrong
    /// ([`crate::read_check::check`]): every result of the store's passes here
    /// before anyone acts on it. In a transaction it is looked at when that
    /// ends ([`sealed::Backend::commit`]), as no result leaves it before.
    fn checked<T>(&self, out: rusqlite::Result<T>) -> rusqlite::Result<T> {
        if let Err(e) = &out {
            self.faults.note(e);
        }
        self.check()?;
        out
    }

    /// Fails if the connection has broken, whether a call has said so or not.
    /// Nothing is looked at in a transaction.
    fn check(&self) -> rusqlite::Result<()> {
        if self.checks && self.depth.get() == 0 {
            if self.faults.broken() {
                // What is cached of a damaged page may be read without an
                // error, until the database is opened again.
                self.faults.unusable(None);
                let code = rusqlite::ffi::Error::new(rusqlite::ffi::SQLITE_CORRUPT);
                let why = "the connection has broken".to_owned();
                return Err(rusqlite::Error::SqliteFailure(code, Some(why)));
            }
            // Also in a transaction that couldn't be undone: nothing else looks
            // at what is read in that.
            if !self.conn.is_busy() {
                crate::read_check::check(&self.conn, &self.faults)?;
            }
        }
        Ok(())
    }
}

#[cfg(feature = "sqlite")]
const V: u16 = CURRENT_VERSION;

/// Every method delegates to `openmls_sqlite_storage`'s provider over the
/// shared connection.
#[cfg(feature = "sqlite")]
impl StorageProvider<V> for SqliteMls {
    type Error = rusqlite::Error;

    fn write_mls_join_config<
        GroupId: traits::GroupId<V>,
        MlsGroupJoinConfig: traits::MlsGroupJoinConfig<V>,
    >(
        &self,
        group_id: &GroupId,
        config: &MlsGroupJoinConfig,
    ) -> Result<(), Self::Error> {
        self.noted("write_mls_join_config", || {
            self.provider()
                .write_mls_join_config::<GroupId, MlsGroupJoinConfig>(group_id, config)
        })
    }

    fn append_own_leaf_node<GroupId: traits::GroupId<V>, LeafNode: traits::LeafNode<V>>(
        &self,
        group_id: &GroupId,
        leaf_node: &LeafNode,
    ) -> Result<(), Self::Error> {
        self.noted("append_own_leaf_node", || {
            self.provider()
                .append_own_leaf_node::<GroupId, LeafNode>(group_id, leaf_node)
        })
    }

    fn queue_proposal<
        GroupId: traits::GroupId<V>,
        ProposalRef: traits::ProposalRef<V>,
        QueuedProposal: traits::QueuedProposal<V>,
    >(
        &self,
        group_id: &GroupId,
        proposal_ref: &ProposalRef,
        proposal: &QueuedProposal,
    ) -> Result<(), Self::Error> {
        self.noted("queue_proposal", || {
            self.provider()
                .queue_proposal::<GroupId, ProposalRef, QueuedProposal>(
                    group_id,
                    proposal_ref,
                    proposal,
                )
        })
    }

    fn write_tree<GroupId: traits::GroupId<V>, TreeSync: traits::TreeSync<V>>(
        &self,
        group_id: &GroupId,
        tree: &TreeSync,
    ) -> Result<(), Self::Error> {
        self.noted("write_tree", || {
            self.provider()
                .write_tree::<GroupId, TreeSync>(group_id, tree)
        })
    }

    fn write_interim_transcript_hash<
        GroupId: traits::GroupId<V>,
        InterimTranscriptHash: traits::InterimTranscriptHash<V>,
    >(
        &self,
        group_id: &GroupId,
        interim_transcript_hash: &InterimTranscriptHash,
    ) -> Result<(), Self::Error> {
        self.noted("write_interim_transcript_hash", || {
            self.provider()
                .write_interim_transcript_hash::<GroupId, InterimTranscriptHash>(
                    group_id,
                    interim_transcript_hash,
                )
        })
    }

    fn write_context<GroupId: traits::GroupId<V>, GroupContext: traits::GroupContext<V>>(
        &self,
        group_id: &GroupId,
        group_context: &GroupContext,
    ) -> Result<(), Self::Error> {
        self.noted("write_context", || {
            self.provider()
                .write_context::<GroupId, GroupContext>(group_id, group_context)
        })
    }

    fn write_confirmation_tag<
        GroupId: traits::GroupId<V>,
        ConfirmationTag: traits::ConfirmationTag<V>,
    >(
        &self,
        group_id: &GroupId,
        confirmation_tag: &ConfirmationTag,
    ) -> Result<(), Self::Error> {
        self.noted("write_confirmation_tag", || {
            self.provider()
                .write_confirmation_tag::<GroupId, ConfirmationTag>(group_id, confirmation_tag)
        })
    }

    fn write_group_state<GroupState: traits::GroupState<V>, GroupId: traits::GroupId<V>>(
        &self,
        group_id: &GroupId,
        group_state: &GroupState,
    ) -> Result<(), Self::Error> {
        self.noted("write_group_state", || {
            self.provider()
                .write_group_state::<GroupState, GroupId>(group_id, group_state)
        })
    }

    fn write_message_secrets<
        GroupId: traits::GroupId<V>,
        MessageSecrets: traits::MessageSecrets<V>,
    >(
        &self,
        group_id: &GroupId,
        message_secrets: &MessageSecrets,
    ) -> Result<(), Self::Error> {
        self.noted("write_message_secrets", || {
            self.provider()
                .write_message_secrets::<GroupId, MessageSecrets>(group_id, message_secrets)
        })
    }

    fn write_resumption_psk_store<
        GroupId: traits::GroupId<V>,
        ResumptionPskStore: traits::ResumptionPskStore<V>,
    >(
        &self,
        group_id: &GroupId,
        resumption_psk_store: &ResumptionPskStore,
    ) -> Result<(), Self::Error> {
        self.noted("write_resumption_psk_store", || {
            self.provider()
                .write_resumption_psk_store::<GroupId, ResumptionPskStore>(
                    group_id,
                    resumption_psk_store,
                )
        })
    }

    fn write_own_leaf_index<
        GroupId: traits::GroupId<V>,
        LeafNodeIndex: traits::LeafNodeIndex<V>,
    >(
        &self,
        group_id: &GroupId,
        own_leaf_index: &LeafNodeIndex,
    ) -> Result<(), Self::Error> {
        self.noted("write_own_leaf_index", || {
            self.provider()
                .write_own_leaf_index::<GroupId, LeafNodeIndex>(group_id, own_leaf_index)
        })
    }

    fn write_group_epoch_secrets<
        GroupId: traits::GroupId<V>,
        GroupEpochSecrets: traits::GroupEpochSecrets<V>,
    >(
        &self,
        group_id: &GroupId,
        group_epoch_secrets: &GroupEpochSecrets,
    ) -> Result<(), Self::Error> {
        self.noted("write_group_epoch_secrets", || {
            self.provider()
                .write_group_epoch_secrets::<GroupId, GroupEpochSecrets>(
                    group_id,
                    group_epoch_secrets,
                )
        })
    }

    fn write_signature_key_pair<
        SignaturePublicKey: traits::SignaturePublicKey<V>,
        SignatureKeyPair: traits::SignatureKeyPair<V>,
    >(
        &self,
        public_key: &SignaturePublicKey,
        signature_key_pair: &SignatureKeyPair,
    ) -> Result<(), Self::Error> {
        self.noted("write_signature_key_pair", || {
            self.provider()
                .write_signature_key_pair::<SignaturePublicKey, SignatureKeyPair>(
                    public_key,
                    signature_key_pair,
                )
        })
    }

    fn write_encryption_key_pair<
        EncryptionKey: traits::EncryptionKey<V>,
        HpkeKeyPair: traits::HpkeKeyPair<V>,
    >(
        &self,
        public_key: &EncryptionKey,
        key_pair: &HpkeKeyPair,
    ) -> Result<(), Self::Error> {
        self.noted("write_encryption_key_pair", || {
            self.provider()
                .write_encryption_key_pair::<EncryptionKey, HpkeKeyPair>(public_key, key_pair)
        })
    }

    fn write_encryption_epoch_key_pairs<
        GroupId: traits::GroupId<V>,
        EpochKey: traits::EpochKey<V>,
        HpkeKeyPair: traits::HpkeKeyPair<V>,
    >(
        &self,
        group_id: &GroupId,
        epoch: &EpochKey,
        leaf_index: u32,
        key_pairs: &[HpkeKeyPair],
    ) -> Result<(), Self::Error> {
        self.noted("write_encryption_epoch_key_pairs", || {
            self.provider()
                .write_encryption_epoch_key_pairs::<GroupId, EpochKey, HpkeKeyPair>(
                    group_id, epoch, leaf_index, key_pairs,
                )
        })
    }

    fn write_key_package<
        HashReference: traits::HashReference<V>,
        KeyPackage: traits::KeyPackage<V>,
    >(
        &self,
        hash_ref: &HashReference,
        key_package: &KeyPackage,
    ) -> Result<(), Self::Error> {
        self.noted("write_key_package", || {
            self.provider()
                .write_key_package::<HashReference, KeyPackage>(hash_ref, key_package)
        })
    }

    fn write_psk<PskId: traits::PskId<V>, PskBundle: traits::PskBundle<V>>(
        &self,
        psk_id: &PskId,
        psk: &PskBundle,
    ) -> Result<(), Self::Error> {
        self.noted("write_psk", || {
            self.provider().write_psk::<PskId, PskBundle>(psk_id, psk)
        })
    }

    fn mls_group_join_config<
        GroupId: traits::GroupId<V>,
        MlsGroupJoinConfig: traits::MlsGroupJoinConfig<V>,
    >(
        &self,
        group_id: &GroupId,
    ) -> Result<Option<MlsGroupJoinConfig>, Self::Error> {
        self.noted("mls_group_join_config", || {
            self.provider()
                .mls_group_join_config::<GroupId, MlsGroupJoinConfig>(group_id)
        })
    }

    fn own_leaf_nodes<GroupId: traits::GroupId<V>, LeafNode: traits::LeafNode<V>>(
        &self,
        group_id: &GroupId,
    ) -> Result<Vec<LeafNode>, Self::Error> {
        self.noted("own_leaf_nodes", || {
            self.provider()
                .own_leaf_nodes::<GroupId, LeafNode>(group_id)
        })
    }

    fn queued_proposal_refs<GroupId: traits::GroupId<V>, ProposalRef: traits::ProposalRef<V>>(
        &self,
        group_id: &GroupId,
    ) -> Result<Vec<ProposalRef>, Self::Error> {
        self.noted("queued_proposal_refs", || {
            self.provider()
                .queued_proposal_refs::<GroupId, ProposalRef>(group_id)
        })
    }

    fn queued_proposals<
        GroupId: traits::GroupId<V>,
        ProposalRef: traits::ProposalRef<V>,
        QueuedProposal: traits::QueuedProposal<V>,
    >(
        &self,
        group_id: &GroupId,
    ) -> Result<Vec<(ProposalRef, QueuedProposal)>, Self::Error> {
        self.noted("queued_proposals", || {
            self.provider()
                .queued_proposals::<GroupId, ProposalRef, QueuedProposal>(group_id)
        })
    }

    fn tree<GroupId: traits::GroupId<V>, TreeSync: traits::TreeSync<V>>(
        &self,
        group_id: &GroupId,
    ) -> Result<Option<TreeSync>, Self::Error> {
        self.noted("tree", || {
            self.provider().tree::<GroupId, TreeSync>(group_id)
        })
    }

    fn group_context<GroupId: traits::GroupId<V>, GroupContext: traits::GroupContext<V>>(
        &self,
        group_id: &GroupId,
    ) -> Result<Option<GroupContext>, Self::Error> {
        self.noted("group_context", || {
            self.provider()
                .group_context::<GroupId, GroupContext>(group_id)
        })
    }

    fn interim_transcript_hash<
        GroupId: traits::GroupId<V>,
        InterimTranscriptHash: traits::InterimTranscriptHash<V>,
    >(
        &self,
        group_id: &GroupId,
    ) -> Result<Option<InterimTranscriptHash>, Self::Error> {
        self.noted("interim_transcript_hash", || {
            self.provider()
                .interim_transcript_hash::<GroupId, InterimTranscriptHash>(group_id)
        })
    }

    fn confirmation_tag<
        GroupId: traits::GroupId<V>,
        ConfirmationTag: traits::ConfirmationTag<V>,
    >(
        &self,
        group_id: &GroupId,
    ) -> Result<Option<ConfirmationTag>, Self::Error> {
        self.noted("confirmation_tag", || {
            self.provider()
                .confirmation_tag::<GroupId, ConfirmationTag>(group_id)
        })
    }

    fn group_state<GroupState: traits::GroupState<V>, GroupId: traits::GroupId<V>>(
        &self,
        group_id: &GroupId,
    ) -> Result<Option<GroupState>, Self::Error> {
        self.noted("group_state", || {
            self.provider().group_state::<GroupState, GroupId>(group_id)
        })
    }

    fn message_secrets<GroupId: traits::GroupId<V>, MessageSecrets: traits::MessageSecrets<V>>(
        &self,
        group_id: &GroupId,
    ) -> Result<Option<MessageSecrets>, Self::Error> {
        self.noted("message_secrets", || {
            self.provider()
                .message_secrets::<GroupId, MessageSecrets>(group_id)
        })
    }

    fn resumption_psk_store<
        GroupId: traits::GroupId<V>,
        ResumptionPskStore: traits::ResumptionPskStore<V>,
    >(
        &self,
        group_id: &GroupId,
    ) -> Result<Option<ResumptionPskStore>, Self::Error> {
        self.noted("resumption_psk_store", || {
            self.provider()
                .resumption_psk_store::<GroupId, ResumptionPskStore>(group_id)
        })
    }

    fn own_leaf_index<GroupId: traits::GroupId<V>, LeafNodeIndex: traits::LeafNodeIndex<V>>(
        &self,
        group_id: &GroupId,
    ) -> Result<Option<LeafNodeIndex>, Self::Error> {
        self.noted("own_leaf_index", || {
            self.provider()
                .own_leaf_index::<GroupId, LeafNodeIndex>(group_id)
        })
    }

    fn group_epoch_secrets<
        GroupId: traits::GroupId<V>,
        GroupEpochSecrets: traits::GroupEpochSecrets<V>,
    >(
        &self,
        group_id: &GroupId,
    ) -> Result<Option<GroupEpochSecrets>, Self::Error> {
        self.noted("group_epoch_secrets", || {
            self.provider()
                .group_epoch_secrets::<GroupId, GroupEpochSecrets>(group_id)
        })
    }

    fn signature_key_pair<
        SignaturePublicKey: traits::SignaturePublicKey<V>,
        SignatureKeyPair: traits::SignatureKeyPair<V>,
    >(
        &self,
        public_key: &SignaturePublicKey,
    ) -> Result<Option<SignatureKeyPair>, Self::Error> {
        self.noted("signature_key_pair", || {
            self.provider()
                .signature_key_pair::<SignaturePublicKey, SignatureKeyPair>(public_key)
        })
    }

    fn encryption_key_pair<
        HpkeKeyPair: traits::HpkeKeyPair<V>,
        EncryptionKey: traits::EncryptionKey<V>,
    >(
        &self,
        public_key: &EncryptionKey,
    ) -> Result<Option<HpkeKeyPair>, Self::Error> {
        self.noted("encryption_key_pair", || {
            self.provider()
                .encryption_key_pair::<HpkeKeyPair, EncryptionKey>(public_key)
        })
    }

    fn encryption_epoch_key_pairs<
        GroupId: traits::GroupId<V>,
        EpochKey: traits::EpochKey<V>,
        HpkeKeyPair: traits::HpkeKeyPair<V>,
    >(
        &self,
        group_id: &GroupId,
        epoch: &EpochKey,
        leaf_index: u32,
    ) -> Result<Vec<HpkeKeyPair>, Self::Error> {
        self.noted("encryption_epoch_key_pairs", || {
            self.provider()
                .encryption_epoch_key_pairs::<GroupId, EpochKey, HpkeKeyPair>(
                    group_id, epoch, leaf_index,
                )
        })
    }

    fn key_package<KeyPackageRef: traits::HashReference<V>, KeyPackage: traits::KeyPackage<V>>(
        &self,
        hash_ref: &KeyPackageRef,
    ) -> Result<Option<KeyPackage>, Self::Error> {
        self.noted("key_package", || {
            self.provider()
                .key_package::<KeyPackageRef, KeyPackage>(hash_ref)
        })
    }

    fn psk<PskBundle: traits::PskBundle<V>, PskId: traits::PskId<V>>(
        &self,
        psk_id: &PskId,
    ) -> Result<Option<PskBundle>, Self::Error> {
        self.noted("psk", || self.provider().psk::<PskBundle, PskId>(psk_id))
    }

    fn remove_proposal<GroupId: traits::GroupId<V>, ProposalRef: traits::ProposalRef<V>>(
        &self,
        group_id: &GroupId,
        proposal_ref: &ProposalRef,
    ) -> Result<(), Self::Error> {
        self.noted("remove_proposal", || {
            self.provider()
                .remove_proposal::<GroupId, ProposalRef>(group_id, proposal_ref)
        })
    }

    fn delete_own_leaf_nodes<GroupId: traits::GroupId<V>>(
        &self,
        group_id: &GroupId,
    ) -> Result<(), Self::Error> {
        self.noted("delete_own_leaf_nodes", || {
            self.provider().delete_own_leaf_nodes::<GroupId>(group_id)
        })
    }

    fn delete_group_config<GroupId: traits::GroupId<V>>(
        &self,
        group_id: &GroupId,
    ) -> Result<(), Self::Error> {
        self.noted("delete_group_config", || {
            self.provider().delete_group_config::<GroupId>(group_id)
        })
    }

    fn delete_tree<GroupId: traits::GroupId<V>>(
        &self,
        group_id: &GroupId,
    ) -> Result<(), Self::Error> {
        self.noted("delete_tree", || {
            self.provider().delete_tree::<GroupId>(group_id)
        })
    }

    fn delete_confirmation_tag<GroupId: traits::GroupId<V>>(
        &self,
        group_id: &GroupId,
    ) -> Result<(), Self::Error> {
        self.noted("delete_confirmation_tag", || {
            self.provider().delete_confirmation_tag::<GroupId>(group_id)
        })
    }

    fn delete_group_state<GroupId: traits::GroupId<V>>(
        &self,
        group_id: &GroupId,
    ) -> Result<(), Self::Error> {
        self.noted("delete_group_state", || {
            self.provider().delete_group_state::<GroupId>(group_id)
        })
    }

    fn delete_context<GroupId: traits::GroupId<V>>(
        &self,
        group_id: &GroupId,
    ) -> Result<(), Self::Error> {
        self.noted("delete_context", || {
            self.provider().delete_context::<GroupId>(group_id)
        })
    }

    fn delete_interim_transcript_hash<GroupId: traits::GroupId<V>>(
        &self,
        group_id: &GroupId,
    ) -> Result<(), Self::Error> {
        self.noted("delete_interim_transcript_hash", || {
            self.provider()
                .delete_interim_transcript_hash::<GroupId>(group_id)
        })
    }

    fn delete_message_secrets<GroupId: traits::GroupId<V>>(
        &self,
        group_id: &GroupId,
    ) -> Result<(), Self::Error> {
        self.noted("delete_message_secrets", || {
            self.provider().delete_message_secrets::<GroupId>(group_id)
        })
    }

    fn delete_all_resumption_psk_secrets<GroupId: traits::GroupId<V>>(
        &self,
        group_id: &GroupId,
    ) -> Result<(), Self::Error> {
        self.noted("delete_all_resumption_psk_secrets", || {
            self.provider()
                .delete_all_resumption_psk_secrets::<GroupId>(group_id)
        })
    }

    fn delete_own_leaf_index<GroupId: traits::GroupId<V>>(
        &self,
        group_id: &GroupId,
    ) -> Result<(), Self::Error> {
        self.noted("delete_own_leaf_index", || {
            self.provider().delete_own_leaf_index::<GroupId>(group_id)
        })
    }

    fn delete_group_epoch_secrets<GroupId: traits::GroupId<V>>(
        &self,
        group_id: &GroupId,
    ) -> Result<(), Self::Error> {
        self.noted("delete_group_epoch_secrets", || {
            self.provider()
                .delete_group_epoch_secrets::<GroupId>(group_id)
        })
    }

    fn clear_proposal_queue<GroupId: traits::GroupId<V>, ProposalRef: traits::ProposalRef<V>>(
        &self,
        group_id: &GroupId,
    ) -> Result<(), Self::Error> {
        self.noted("clear_proposal_queue", || {
            self.provider()
                .clear_proposal_queue::<GroupId, ProposalRef>(group_id)
        })
    }

    fn delete_signature_key_pair<SignaturePublicKey: traits::SignaturePublicKey<V>>(
        &self,
        public_key: &SignaturePublicKey,
    ) -> Result<(), Self::Error> {
        self.noted("delete_signature_key_pair", || {
            self.provider()
                .delete_signature_key_pair::<SignaturePublicKey>(public_key)
        })
    }

    fn delete_encryption_key_pair<EncryptionKey: traits::EncryptionKey<V>>(
        &self,
        public_key: &EncryptionKey,
    ) -> Result<(), Self::Error> {
        self.noted("delete_encryption_key_pair", || {
            self.provider()
                .delete_encryption_key_pair::<EncryptionKey>(public_key)
        })
    }

    fn delete_encryption_epoch_key_pairs<
        GroupId: traits::GroupId<V>,
        EpochKey: traits::EpochKey<V>,
    >(
        &self,
        group_id: &GroupId,
        epoch: &EpochKey,
        leaf_index: u32,
    ) -> Result<(), Self::Error> {
        self.noted("delete_encryption_epoch_key_pairs", || {
            self.provider()
                .delete_encryption_epoch_key_pairs::<GroupId, EpochKey>(group_id, epoch, leaf_index)
        })
    }

    fn delete_key_package<KeyPackageRef: traits::HashReference<V>>(
        &self,
        hash_ref: &KeyPackageRef,
    ) -> Result<(), Self::Error> {
        self.noted("delete_key_package", || {
            self.provider()
                .delete_key_package::<KeyPackageRef>(hash_ref)
        })
    }

    fn delete_psk<PskKey: traits::PskId<V>>(&self, psk_id: &PskKey) -> Result<(), Self::Error> {
        self.noted("delete_psk", || {
            self.provider().delete_psk::<PskKey>(psk_id)
        })
    }
}

/// Maps "file is not a database", which is what SQLCipher reports for a
/// wrong key (or a file that isn't an encrypted database), to
/// [`Error::StorageKey`].
#[cfg(feature = "sqlite")]
fn keyed_err(e: rusqlite::Error) -> Error {
    match e.sqlite_error_code() {
        Some(ErrorCode::NotADatabase) => Error::StorageKey,
        _ => storage(e),
    }
}

/// Applies `key` to a fresh connection and checks that it decrypts the file.
/// An empty (new) file accepts any key; it is encrypted on first write.
#[cfg(feature = "sqlite")]
fn apply_key(conn: &Connection, key: &DbKey) -> Result<()> {
    set_key(conn, key)?;
    check_key(conn)
}

/// Sets `key` on `conn`, reading nothing of the file.
#[cfg(feature = "sqlite")]
pub(crate) fn set_key(conn: &Connection, key: &DbKey) -> Result<()> {
    // Fail closed if this build's SQLite isn't SQLCipher: without it,
    // `PRAGMA key` is silently ignored and the file would be plaintext.
    let cipher: Option<String> = conn
        .query_row("PRAGMA cipher_version", (), |r| r.get(0))
        .map_err(|_| Error::Internal("SQLite build without SQLCipher"))?;
    if cipher.is_none_or(|v| v.is_empty()) {
        return Err(Error::Internal("SQLite build without SQLCipher"));
    }
    conn.execute_batch(&key.pragma("key"))
        .map_err(key_setup_failed)
}

/// Reads the file: whether the key set on `conn` decrypts it.
#[cfg(feature = "sqlite")]
pub(crate) fn check_key(conn: &Connection) -> Result<()> {
    conn.query_row("SELECT count(*) FROM sqlite_master", (), |r| {
        r.get::<_, i64>(0)
    })
    .map_err(keyed_err)?;
    Ok(())
}

/// What a failed `PRAGMA key` says, with the result code SQLCipher gave.
///
/// The key is always 32 bytes here ([`DbKey`]), so it is never empty. But
/// SQLCipher answers every failure of its key setup (its own set-up not
/// finished, an allocation or an OpenSSL context that failed) with the one
/// message "PRAGMA key requires a key of one or more characters", which
/// reads as a problem with the key and hides what failed. The code says it.
#[cfg(feature = "sqlite")]
fn key_setup_failed(e: rusqlite::Error) -> Error {
    match &e {
        rusqlite::Error::SqliteFailure(failure, _) => Error::Storage(format!(
            "SQLCipher could not set up its key (a {}-byte key; result {:?}, extended code {}): {e}",
            crate::provider::DB_KEY_LEN,
            failure.code,
            failure.extended_code,
        )),
        _ => storage(e),
    }
}

/// The OpenMLS tables keyed by group id (every table of the provider's
/// schema with a `group_id` column), whatever its migrations added.
#[cfg(feature = "sqlite")]
fn mls_group_tables(conn: &Connection) -> rusqlite::Result<Vec<String>> {
    let mut stmt = conn.prepare(
        "SELECT m.name FROM sqlite_master m, pragma_table_info(m.name) c \
         WHERE m.type = 'table' AND c.name = 'group_id' \
         AND m.name NOT LIKE 'agentconnect!_%' ESCAPE '!' ORDER BY m.name",
    )?;
    stmt.query_map((), |r| r.get(0))?.collect()
}

/// The finished schema of a new store: what OpenMLS's migrations leave in an
/// empty database, and [`RECORDS_SCHEMA`].
#[cfg(feature = "sqlite")]
struct NewStore {
    /// The statements that make its tables, then its indexes.
    schema: Vec<String>,
    /// The migrations' history: version, name, time and checksum.
    migrations: Vec<(i64, String, String, String)>,
}

/// The migrations' history (its name is OpenMLS's).
#[cfg(feature = "sqlite")]
const MIGRATIONS_TABLE: &str = "openmls_sqlite_storage_migrations";

#[cfg(feature = "sqlite")]
impl NewStore {
    /// Runs the migrations once in memory, as OpenMLS doesn't expose them.
    fn get() -> Result<&'static Self> {
        static NEW: std::sync::OnceLock<NewStore> = std::sync::OnceLock::new();
        if let Some(new) = NEW.get() {
            return Ok(new);
        }
        let mut conn = crate::db::open_memory().map_err(storage)?;
        migrate(&mut conn)?;
        let new = Self::read(&conn).map_err(storage)?;
        Ok(NEW.get_or_init(|| new))
    }

    fn read(conn: &Connection) -> rusqlite::Result<Self> {
        let schema = conn
            .prepare(
                "SELECT sql FROM sqlite_master WHERE sql IS NOT NULL \
                 AND name NOT LIKE 'sqlite!_%' ESCAPE '!' ORDER BY type = 'table' DESC, rowid",
            )?
            .query_map((), |r| r.get(0))?
            .collect::<rusqlite::Result<_>>()?;
        let migrations = conn
            .prepare(&format!(
                "SELECT version, name, applied_on, checksum FROM {MIGRATIONS_TABLE} \
                 ORDER BY version"
            ))?
            .query_map((), |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))?
            .collect::<rusqlite::Result<_>>()?;
        Ok(Self { schema, migrations })
    }

    /// Makes the empty database of `store` such a store, in one transaction: a
    /// cut-off leaves it empty, and it costs one synced commit where the
    /// migrations cost one each. `after` is called after each statement.
    fn write(&self, store: &SqliteStore, after: impl FnMut() -> Result<()>) -> Result<()> {
        let tx = crate::journal::Tx::begin(store)?;
        self.run(store, after)?;
        tx.commit()
    }

    fn run(&self, store: &SqliteStore, mut after: impl FnMut() -> Result<()>) -> Result<()> {
        for sql in &self.schema {
            store.write(|c| c.execute(sql, ()))?;
            after()?;
        }
        for (version, name, applied_on, checksum) in &self.migrations {
            let sql = format!(
                "INSERT INTO {MIGRATIONS_TABLE} (version, name, applied_on, checksum) \
                 VALUES (?, ?, ?, ?)"
            );
            store.write(|c| c.execute(&sql, (version, name, applied_on, checksum)))?;
            after()?;
        }
        Ok(())
    }
}

/// Runs OpenMLS's migrations and makes our own tables.
#[cfg(feature = "sqlite")]
fn migrate(conn: &mut Connection) -> Result<()> {
    SqliteStorageProvider::<JsonCodec, &mut Connection>::new(conn)
        .run_migrations()
        .map_err(storage)?;
    conn.execute_batch(RECORDS_SCHEMA).map_err(storage)
}

/// Whether nothing was ever made in the database.
#[cfg(feature = "sqlite")]
fn is_empty(conn: &Connection) -> Result<bool> {
    conn.query_row("SELECT NOT EXISTS (SELECT 1 FROM sqlite_master)", (), |r| {
        r.get(0)
    })
    .map_err(storage)
}

/// Deletes the HPKE key pairs of groups that have no state left: what
/// deleting a group left behind before SR-61 was fixed. A group's state is
/// always written with its key pairs, so these belong to no group.
#[cfg(feature = "sqlite")]
fn sweep_orphan_epoch_keys(conn: &Connection) -> rusqlite::Result<()> {
    conn.execute(
        "DELETE FROM openmls_epoch_keys_pairs \
         WHERE group_id NOT IN (SELECT group_id FROM openmls_group_data)",
        (),
    )
    .map(drop)
}

/// Drops the connection's cached pages that aren't in use. To be called after
/// every rollback, once no transaction is open and no statement is being read.
///
/// SQLCipher (4.19 and 4.20) restores a page from the rollback journal into
/// the cache, works out the page's header, and only then decrypts it
/// (`pager_playback_one_pg`). The header of a page in use, which page 1 is in
/// any transaction, comes from encrypted bytes. About once in 5,000 rollbacks
/// they pass for a header, and it stays in the cache. Reading the schema then
/// fails as "database disk image is malformed" or gives a wrong answer; if it
/// fails in a transaction, that can't be written to or committed any more.
/// Changing the schema can damage the file. Dropped, the page is read and
/// decrypted afresh. A write-ahead log isn't affected.
///
/// # Errors
///
/// `SQLite`'s.
#[cfg(feature = "sqlite")]
pub fn drop_cached_pages(conn: &Connection) -> rusqlite::Result<()> {
    conn.execute_batch("PRAGMA shrink_memory")
}

/// Opens the SQLCipher file at `path` with `flags` and keys it with `key`,
/// before any other statement runs. The connection's schema is the
/// caller's: the runtime opens the daemon database this way (ADR-011).
///
/// # Errors
///
/// - [`Error::StorageKey`] if `key` doesn't decrypt the file.
/// - [`Error::Internal`] if this SQLite isn't SQLCipher.
/// - [`Error::Storage`] if the file can't be opened.
#[cfg(feature = "sqlite")]
pub fn open_keyed(path: &Path, key: &DbKey, flags: OpenFlags) -> Result<Connection> {
    let conn = crate::db::open_connection(path, flags).map_err(storage)?;
    apply_key(&conn, key)?;
    Ok(conn)
}

/// Opens the existing database `name` in the SQLite VFS `vfs` under `key`:
/// how the browser opens its files, which live in a VFS (OPFS's), not at a
/// path (ADR-011 phase 4a).
///
/// The connection holds the file alone (`locking_mode = EXCLUSIVE`), set
/// before the key's first read: a browser VFS gives each database one
/// connection and no shared memory, and only an exclusive connection opens
/// a WAL-mode file (one made natively) without it.
///
/// A wrong key never changes the database's content, but the open may first
/// finish rolling back a transaction a writer that died left (a hot
/// journal): SQLite copies the journal's pages back as they are before the
/// key is read, so that is the same with any key.
///
/// # Errors
///
/// [`Error::StorageKey`] if `key` doesn't decrypt the file, or a storage
/// error if there is no such file (`flags` without `SQLITE_OPEN_CREATE`) or
/// SQLite fails.
#[cfg(feature = "sqlite")]
pub fn open_keyed_in(name: &str, vfs: &str, key: &DbKey, flags: OpenFlags) -> Result<Connection> {
    let conn = crate::db::open_connection_in(name, flags, vfs).map_err(|e| {
        if e.sqlite_error_code() == Some(ErrorCode::CannotOpen) {
            Error::Storage(format!(
                "no database {name} in {vfs}, or it can't be opened"
            ))
        } else {
            storage(e)
        }
    })?;
    conn.execute_batch("PRAGMA locking_mode = EXCLUSIVE;")
        .map_err(storage)?;
    apply_key(&conn, key)?;
    Ok(conn)
}

/// What opening a store in a VFS needs that SQLite's own calls don't do: a
/// file whole. The browser's OPFS VFS implements it (ADR-011 phase 4a).
/// What it copies is the encrypted file, as it is on disk.
#[cfg(feature = "sqlite")]
pub trait VfsFiles {
    /// Whether `name` exists with content.
    ///
    /// # Errors
    ///
    /// The VFS's failure.
    fn has_content(&self, name: &str) -> Result<bool>;

    /// Copies `from` to `to` whole, replacing `to`, and returns once the
    /// copy is durable.
    ///
    /// # Errors
    ///
    /// The VFS's failure: then `to` may be partial.
    fn copy(&self, from: &str, to: &str) -> Result<()>;

    /// Removes `name`. A missing one is no error.
    ///
    /// # Errors
    ///
    /// The VFS's failure.
    fn remove(&self, name: &str) -> Result<()>;
}

/// Puts the backup back at `name` in `files`, with no rollback journal of
/// the file it replaces left beside it, then removes the backup. A page
/// that dies part-way leaves the backup, and the next open does it again.
#[cfg(feature = "sqlite")]
fn restore_in(files: &dyn VfsFiles, backup: &str, name: &str) -> Result<()> {
    files.remove(&format!("{name}-journal"))?;
    files.copy(backup, name)?;
    files.remove(backup)
}

/// The copy of a store taken while it is opened, before its migrations run:
/// `<file>.premigration`.
///
/// openmls#2322: OpenMLS's migration runner commits each migration and its
/// history row in two transactions, so a process that dies between them
/// leaves a store whose next open applies the migration again and fails,
/// for good. The copy puts the file back as it was when the migrations
/// fail, and on the next open if the process died during them.
#[cfg(all(
    feature = "sqlite",
    not(all(target_family = "wasm", target_os = "unknown"))
))]
fn premigration_path(path: &Path) -> std::path::PathBuf {
    with_suffix(path, ".premigration")
}

#[cfg(all(
    feature = "sqlite",
    not(all(target_family = "wasm", target_os = "unknown"))
))]
fn with_suffix(path: &Path, suffix: &str) -> std::path::PathBuf {
    let mut name = path.as_os_str().to_owned();
    name.push(suffix);
    name.into()
}

/// The latest OpenMLS storage migration `conn` has applied (0 for none).
#[cfg(feature = "sqlite")]
fn applied_migration(conn: &Connection) -> Result<i64> {
    let tracked: i64 = conn
        .query_row(
            "SELECT count(*) FROM sqlite_master WHERE type = 'table' \
             AND name = 'openmls_sqlite_storage_migrations'",
            [],
            |r| r.get(0),
        )
        .map_err(keyed_err)?;
    if tracked == 0 {
        return Ok(0);
    }
    conn.query_row(
        "SELECT coalesce(max(version), 0) FROM openmls_sqlite_storage_migrations",
        [],
        |r| r.get(0),
    )
    .map_err(keyed_err)
}

/// The latest migration this build's OpenMLS storage has: what a new
/// in-memory store reaches (the crate doesn't expose its runner).
#[cfg(feature = "sqlite")]
fn latest_migration() -> Result<i64> {
    static LATEST: std::sync::OnceLock<i64> = std::sync::OnceLock::new();
    if let Some(v) = LATEST.get() {
        return Ok(*v);
    }
    let v = applied_migration(SqliteStore::open_in_memory()?.unchecked_conn())?;
    Ok(*LATEST.get_or_init(|| v))
}

/// Flushes `path`'s directory, so a rename or removal in it is durable.
#[cfg(all(
    feature = "sqlite",
    not(all(target_family = "wasm", target_os = "unknown"))
))]
fn sync_dir(path: &Path) -> Result<()> {
    #[cfg(unix)]
    if let Some(dir) = path.parent() {
        let dir = if dir.as_os_str().is_empty() {
            Path::new(".")
        } else {
            dir
        };
        std::fs::File::open(dir)
            .and_then(|d| d.sync_all())
            .map_err(storage)?;
    }
    #[cfg(not(unix))]
    let _ = path;
    Ok(())
}

/// Copies the database at `path` to its backup: to a temporary name
/// first, flushed, then renamed, so a backup that exists is complete.
#[cfg(all(
    feature = "sqlite",
    not(all(target_family = "wasm", target_os = "unknown"))
))]
fn back_up(path: &Path, backup: &Path) -> Result<()> {
    let partial = with_suffix(backup, ".partial");
    std::fs::copy(path, &partial).map_err(storage)?;
    std::fs::File::open(&partial)
        .and_then(|f| f.sync_all())
        .map_err(storage)?;
    std::fs::rename(&partial, backup).map_err(storage)?;
    sync_dir(backup)
}

/// Puts the backup back at `path`, with no journal of the file it replaces
/// left beside it (SQLite would apply it to the restored file).
#[cfg(all(
    feature = "sqlite",
    not(all(target_family = "wasm", target_os = "unknown"))
))]
fn restore(backup: &Path, path: &Path) -> Result<()> {
    for side in ["-journal", "-wal", "-shm"] {
        match std::fs::remove_file(with_suffix(path, side)) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(storage(e)),
            _ => {}
        }
    }
    std::fs::rename(backup, path).map_err(storage)?;
    sync_dir(path)
}

#[cfg(feature = "sqlite")]
impl SqliteStore {
    /// Opens or creates the encrypted database at `path` under `key`.
    ///
    /// # Errors
    ///
    /// - [`Error::StorageKey`] if `key` doesn't decrypt the file (a wrong
    ///   key, or a file that isn't an encrypted store).
    /// - [`Error::Storage`] on any other SQLite or migration error.
    ///
    /// Opening runs OpenMLS's migrations; an empty file is made with their
    /// result in one transaction. An existing file with a migration
    /// pending is copied first and put back if they fail, or if the process
    /// dies during them (the next open finds the copy `<file>.premigration`):
    /// openmls#2322.
    #[cfg(not(all(target_family = "wasm", target_os = "unknown")))]
    pub fn open(path: &Path, key: &DbKey) -> Result<Self> {
        let backup = premigration_path(path);
        if backup.exists() {
            // The last open died before it finished: undo what it did.
            restore(&backup, path)?;
        }
        let existing = std::fs::metadata(path).is_ok_and(|m| m.len() > 0);
        // Only an existing file with a migration to run needs the copy: a
        // copy that can't be made (a full disk) then stops the open, since
        // the run couldn't be undone, and stops nothing otherwise. Reading
        // the version checks the key, and rolls back a hot journal, first.
        let migrating = existing && {
            let conn = open_keyed(path, key, OpenFlags::SQLITE_OPEN_READ_WRITE)?;
            applied_migration(&conn)? < latest_migration()?
        };
        if migrating {
            back_up(path, &backup)?;
        }
        let opened = open_keyed(path, key, OpenFlags::default()).and_then(Self::from_connection);
        if migrating {
            match opened {
                Ok(_) => {
                    // Gone before the store is used, or a later open would
                    // put an old copy back over its writes.
                    std::fs::remove_file(&backup).map_err(storage)?;
                    sync_dir(&backup)?;
                }
                Err(_) => restore(&backup, path)?,
            }
        }
        #[cfg(unix)]
        let opened = opened.and_then(|mut store| {
            let again = crate::reopen::Reopen::new(path, key, false, |conn| {
                conn.execute_batch(CONNECTION_PRAGMAS).map_err(storage)?;
                if applied_migration(conn)? != latest_migration()? {
                    return Err(storage("the database is at another version"));
                }
                Ok(())
            })?;
            store.reopen = Some(again);
            store.mls.checks = true;
            Ok(store)
        });
        opened
    }

    /// Opens or creates the encrypted store `name` in the SQLite VFS `vfs`
    /// under `key`: the browser's [`SqliteStore::open`] (ADR-011 phase 4a).
    /// It holds the file alone, with a rollback journal emptied at each
    /// commit (`journal_mode = TRUNCATE`), and guards its
    /// migrations as `open` does, with the copy made through `files`
    /// (`<name>.premigration`).
    ///
    /// # Errors
    ///
    /// - [`Error::StorageKey`] if `key` doesn't decrypt the file.
    /// - [`Error::Storage`] if a copy a pending migration needs can't be
    ///   made, the migrations fail (the store is put back as it was), or
    ///   SQLite or the VFS fails.
    pub fn open_in(vfs: &str, name: &str, key: &DbKey, files: &dyn VfsFiles) -> Result<Self> {
        let backup = format!("{name}.premigration");
        if files.has_content(&backup)? {
            // The last open died before it finished: undo what it did.
            restore_in(files, &backup, name)?;
        }
        // `union`, not `|`: the flags are disjoint, so `^` would do the same, and
        // a mutant that swaps them is one no test can tell from the original.
        let rw = OpenFlags::SQLITE_OPEN_READ_WRITE.union(OpenFlags::SQLITE_OPEN_NO_MUTEX);
        // As natively: only an existing file with a migration to run needs
        // the copy, and reading its version checks the key first.
        let migrating = files.has_content(name)? && {
            let conn = open_keyed_in(name, vfs, key, rw)?;
            applied_migration(&conn)? < latest_migration()?
        };
        if migrating {
            files.copy(name, &backup)?;
        }
        let opened = open_keyed_in(name, vfs, key, rw.union(OpenFlags::SQLITE_OPEN_CREATE))
            .and_then(|conn| {
                // No shared memory for WAL in a browser VFS, and a journal
                // with bytes in it would stop the VFS copying the file.
                conn.execute_batch("PRAGMA journal_mode = TRUNCATE;")
                    .map_err(storage)?;
                let mut store = Self::from_connection(conn)?;
                store.mls.faults.set_lone();
                store.mls.checks = true;
                Ok(store)
            });
        if migrating {
            match opened {
                // Gone before the store is used, or a later open would put an
                // old copy back over its writes.
                Ok(_) => files.remove(&backup)?,
                Err(_) => restore_in(files, &backup, name)?,
            }
        }
        opened
    }

    #[cfg(not(all(target_family = "wasm", target_os = "unknown")))]
    /// Re-encrypts the existing database at `path` from `old` to `new`
    /// (SQLCipher `PRAGMA rekey`). The store must not be open anywhere else
    /// while this runs. It's one transaction: if it fails, the file stays
    /// under `old`.
    ///
    /// # Errors
    ///
    /// - [`Error::StorageKey`] if `old` doesn't decrypt the file.
    /// - [`Error::Storage`] if the file doesn't exist or SQLite fails.
    pub fn rekey(path: &Path, old: &DbKey, new: &DbKey) -> Result<()> {
        let backup = premigration_path(path);
        if backup.exists() {
            // An open died during its migrations: put the file back as it was
            // (under `old`, as it was then), or the next open would restore
            // that old-key copy over the rekeyed file.
            restore(&backup, path)?;
        }
        let conn = open_keyed(path, old, OpenFlags::SQLITE_OPEN_READ_WRITE)?;
        conn.execute_batch(&new.pragma("rekey"))
            .map_err(keyed_err)?;
        drop(conn);
        // Confirm the file now opens under `new`.
        open_keyed(path, new, OpenFlags::SQLITE_OPEN_READ_ONLY).map(drop)
    }

    /// A private in-memory SQLite database. It never touches the disk and
    /// is not encrypted. **Tests only.**
    ///
    /// # Errors
    ///
    /// [`Error::Storage`] on any SQLite or migration error.
    pub fn open_in_memory() -> Result<Self> {
        Self::from_connection(crate::db::open_memory().map_err(storage)?)
    }

    fn from_connection(mut conn: Connection) -> Result<Self> {
        // Durable commits (a crash never loses a committed journal entry)
        // and removed rows (consumed plaintext) overwritten in the file.
        conn.execute_batch(CONNECTION_PRAGMAS).map_err(storage)?;
        let new = is_empty(&conn)?;
        if !new {
            migrate(&mut conn)?;
        }
        let mut store = Self::around(conn);
        if new {
            NewStore::get()?.write(&store, || Ok(()))?;
        }
        store.write(sweep_orphan_epoch_keys)?;
        store.group_tables = store.read(mls_group_tables)?;
        Ok(store)
    }

    /// A store on `conn`, whose tables may not be there yet.
    fn around(conn: Connection) -> Self {
        Self {
            mls: SqliteMls {
                conn,
                faults: StoreFaults::default(),
                checks: false,
                depth: std::cell::Cell::new(0),
            },
            group_tables: Vec::new(),
            undo_all: std::cell::Cell::new(false),
            rolled_back: std::cell::Cell::new(false),
            changes: std::cell::Cell::new(0),
            #[cfg(unix)]
            reopen: None,
        }
    }

    /// Opens the database again if its connection has broken
    /// ([`crate::reopen`]). Whether it did.
    ///
    /// # Errors
    ///
    /// If it can't be opened, or a transaction is open: nothing changed, and
    /// it can be tried again.
    #[cfg(unix)]
    pub fn reopen_if_broken(&mut self) -> Result<bool> {
        let Some(reopen) = self.reopen.as_ref().filter(|_| self.mls.faults.broken()) else {
            return Ok(false);
        };
        if self.mls.depth.get() > 0 {
            return Err(Error::Internal("reopened in a transaction"));
        }
        reopen.replace(&mut self.mls.conn, &self.mls.faults)?;
        // Of the old connection.
        self.rolled_back.set(false);
        self.undo_all.set(false);
        Ok(true)
    }

    /// The connection, for what begins and ends transactions. Whatever reads
    /// or writes gets it from [`Self::read`] or [`Self::write`]: past those a
    /// broken connection isn't noticed, and a row that was undone can be read.
    fn unchecked_conn(&self) -> &Connection {
        &self.mls.conn
    }

    /// The columns that hold `needle`: its bytes, or as the JSON codec, hex
    /// or b64url write them. **Tests only.**
    #[cfg(test)]
    pub(crate) fn holders_for_testing(&self, needle: &[u8]) -> Vec<String> {
        let json = serde_json::to_vec(needle).unwrap();
        let forms = [
            needle.to_vec(),
            json[1..json.len() - 1].to_vec(),
            crate::encoding::hex(needle).into_bytes(),
            crate::encoding::b64(needle).into_bytes(),
        ];
        let conn = self.unchecked_conn();
        let mut tables = conn
            .prepare(
                "SELECT m.name, c.name FROM sqlite_master m, pragma_table_info(m.name) c \
                 WHERE m.type = 'table'",
            )
            .unwrap();
        let columns: Vec<(String, String)> = tables
            .query_map((), |r| Ok((r.get(0)?, r.get(1)?)))
            .unwrap()
            .map(rusqlite::Result::unwrap)
            .collect();
        let holds = |(table, column): &(String, String)| {
            let sql = format!("SELECT CAST(\"{column}\" AS BLOB) FROM \"{table}\"");
            let mut rows = conn.prepare(&sql).unwrap();
            rows.query_map((), |r| r.get::<_, Option<Vec<u8>>>(0))
                .unwrap()
                .filter_map(rusqlite::Result::unwrap)
                .any(|v| {
                    forms
                        .iter()
                        .any(|f| v.windows(f.len()).any(|part| part == f))
                })
        };
        columns
            .into_iter()
            .filter(holds)
            .map(|(table, column)| format!("{table}.{column}"))
            .collect()
    }

    /// A statement of `core`'s own that failed, noted as OpenMLS's are.
    fn failed(&self, e: rusqlite::Error) -> Error {
        self.mls.faults.note(&e);
        storage(e)
    }

    /// A read of `core`'s own, checked as OpenMLS's are.
    fn read<T>(&self, read: impl FnOnce(&Connection) -> rusqlite::Result<T>) -> Result<T> {
        let out = self
            .mls
            .end_leftover()
            .and_then(|()| read(self.unchecked_conn()));
        self.mls.checked(out).map_err(storage)
    }

    /// A write of `core`'s own.
    fn write<T>(&self, write: impl FnOnce(&Connection) -> rusqlite::Result<T>) -> Result<T> {
        let out = self
            .mls
            .end_leftover()
            .and_then(|()| write(self.unchecked_conn()));
        out.map_err(|e| self.failed(e))
    }

    /// Rolls back whatever transaction is still open. If even that fails,
    /// whatever uses the store next tries again, and is refused until it works
    /// ([`SqliteMls::end_leftover`]).
    fn end_transaction(&self) -> Result<()> {
        if self.unchecked_conn().is_autocommit() {
            return Ok(());
        }
        self.rolled_back.set(true);
        self.mls.end_leftover().map_err(|e| self.failed(e))
    }

    /// Drops the cached pages if anything was rolled back since the last
    /// time, once no transaction is open and no statement is being read:
    /// page 1 is in use until then.
    fn drop_rolled_back_pages(&self) -> Result<()> {
        let unused = self.unchecked_conn().is_autocommit() && !self.unchecked_conn().is_busy();
        if self.rolled_back.get() && unused {
            drop_cached_pages(self.unchecked_conn()).map_err(|e| self.failed(e))?;
            self.rolled_back.set(false);
        }
        Ok(())
    }

    /// The connection, for a test to read every row.
    #[cfg(test)]
    pub(crate) fn conn_for_testing(&self) -> &Connection {
        self.unchecked_conn()
    }

    /// The store, asking after a failed commit as the browser's does.
    #[cfg(test)]
    pub(crate) fn asking_for_testing(self) -> Self {
        self.mls.faults.set_lone();
        self
    }
}

#[cfg(feature = "sqlite")]
impl std::fmt::Debug for SqliteStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SqliteStore")
    }
}

#[cfg(feature = "sqlite")]
impl sealed::Backend for SqliteStore {
    type Inner = SqliteMls;
    fn inner(&self) -> &Self::Inner {
        &self.mls
    }

    fn faults(&self) -> Option<&StoreFaults> {
        Some(&self.mls.faults)
    }

    fn begin(&self) -> Result<()> {
        if self.mls.depth.get() == 0 {
            if self.mls.faults.ended() {
                return Err(Error::OutcomeUnknown);
            }
            // A failed rollback may have left one open: what would be written
            // in it is lost at the next start.
            self.end_transaction()?;
            self.changes.set(self.unchecked_conn().total_changes());
        }
        self.unchecked_conn()
            .execute_batch(&format!("SAVEPOINT {SAVEPOINT}"))
            .map_err(|e| self.failed(e))?;
        self.mls.depth.set(self.mls.depth.get() + 1);
        Ok(())
    }

    fn commit(&self) -> Result<()> {
        if self.mls.depth.get() == 1 && self.undo_all.get() {
            return Err(storage("a step in the transaction couldn't be undone"));
        }
        let release = || {
            self.unchecked_conn()
                .execute_batch(&format!("RELEASE {SAVEPOINT}"))
        };
        let changed = self.unchecked_conn().total_changes() != self.changes.get();
        // After a step was undone the cache may give a wrong page 1 until the
        // transaction ends ([`drop_cached_pages`]): a sound file would look
        // damaged.
        let look_first = changed && !self.rolled_back.get();
        if self.mls.depth.get() == 1 {
            if self.mls.checks && look_first {
                crate::read_check::check(self.unchecked_conn(), &self.mls.faults)
                    .map_err(storage)?;
            }
            // With an undone step it can't be looked at yet, and once it is
            // committed it is too late to say that it failed. With a page
            // written here the commit itself fails if the connection has broken.
            if self.mls.checks && changed && !look_first {
                const KEY: &[u8] = b"ac/commit-writes";
                self.put_record(KEY, Some(b"1"))?;
                self.put_record(KEY, None)?;
            }
            commit_check::commit(
                self.unchecked_conn(),
                &self.mls.faults,
                self.changes.get(),
                release,
            )
            .map_err(|failed| match failed {
                CommitFailed::Undone(e) => storage(e),
                CommitFailed::Unknown => Error::OutcomeUnknown,
            })?;
        } else {
            release().map_err(|e| self.failed(e))?;
        }
        self.mls.depth.set(self.mls.depth.get().saturating_sub(1));
        // Committed, whatever becomes of the cache: a failure here isn't the
        // commit's, and the next transaction's end tries again.
        let _ = self.drop_rolled_back_pages();
        // One that only read says what it read, which may be wrong. One that
        // changed something was looked at above, while it could be undone.
        if self.mls.depth.get() == 0 && !changed {
            self.mls.check().map_err(storage)?;
        }
        Ok(())
    }

    fn rollback(&self) -> Result<()> {
        let Some(outer) = self.mls.depth.get().checked_sub(1) else {
            return Err(Error::Internal("rollback without a transaction"));
        };
        self.mls.depth.set(outer);
        self.rolled_back.set(true);
        let undone = self
            .mls
            .faults
            .injected(UNDO)
            .map_or_else(
                || {
                    self.unchecked_conn()
                        .execute_batch(&format!("ROLLBACK TO {SAVEPOINT}; RELEASE {SAVEPOINT}"))
                },
                Err,
            )
            .map_err(|e| self.failed(e));
        if outer > 0 {
            if undone.is_err() {
                self.undo_all.set(true);
                if self.unchecked_conn().is_autocommit() {
                    // SQLite rolled everything back by itself. What the outer
                    // ones still write must not be kept on its own.
                    let again = format!("SAVEPOINT {SAVEPOINT};").repeat(outer);
                    self.unchecked_conn()
                        .execute_batch(&again)
                        .map_err(|e| self.failed(e))?;
                }
            }
            return undone;
        }
        self.undo_all.set(false);
        // Also if that failed: a wrong page 1 can make it fail, and SQLite may
        // have rolled everything back by itself (a full disk), and the
        // savepoint with it.
        self.end_transaction()?;
        self.drop_rolled_back_pages()?;
        // It may have failed on what it read wrong. That is noted; what it
        // did is undone either way.
        let _ = self.mls.check();
        Ok(())
    }

    fn journal_get(&self, scope: &[u8], key: &str) -> Result<Option<JournalRow>> {
        self.read(|conn| {
            conn.query_row(
                &format!(
                    "SELECT {JOURNAL_COLUMNS} FROM agentconnect_journal \
                         WHERE scope = ?1 AND key = ?2"
                ),
                (scope, key),
                journal_row,
            )
            .optional()
        })
    }

    fn journal_put(&self, row: &JournalRow) -> Result<()> {
        self.write(|conn| {
            conn.execute(
                &format!(
                    "INSERT OR REPLACE INTO agentconnect_journal ({JOURNAL_COLUMNS}) \
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)"
                ),
                (
                    &row.scope,
                    &row.key,
                    &row.group_id,
                    &row.hash,
                    i64::try_from(row.at).unwrap_or(i64::MAX),
                    &row.result,
                    &row.context,
                ),
            )
        })
        .map(drop)
    }

    fn journal_pending(&self) -> Result<Vec<JournalRow>> {
        let rows = |conn: &Connection| {
            if let Some(e) = self.mls.faults.injected(JOURNAL_LIST) {
                return Err(e);
            }
            conn.prepare(&format!(
                "SELECT {JOURNAL_COLUMNS} FROM agentconnect_journal \
                     WHERE result IS NOT NULL ORDER BY at, rowid"
            ))?
            .query_map((), journal_row)?
            .collect::<rusqlite::Result<Vec<_>>>()
        };
        // Checked: a damaged page may read as zeros, and an entry that is only
        // read wrong mustn't be taken for a damaged one.
        self.read(rows)
    }

    fn journal_delete_group(&self, group_id: &[u8]) -> Result<()> {
        self.write(|conn| {
            conn.execute(
                "DELETE FROM agentconnect_journal WHERE group_id = ?1",
                (group_id,),
            )
        })
        .map(drop)
    }

    fn journal_purge(&self, before: u64) -> Result<u64> {
        self.write(|conn| {
            conn.execute(
                "DELETE FROM agentconnect_journal WHERE result IS NULL AND at < ?1",
                (i64::try_from(before).unwrap_or(i64::MAX),),
            )
        })
        .map(|n| n as u64)
    }

    fn delete_group_mls_rows(&self, group_id: &[u8]) -> Result<()> {
        let key = mls_group_key(group_id)?;
        for table in &self.group_tables {
            self.write(|conn| {
                conn.execute(
                    &format!("DELETE FROM \"{table}\" WHERE group_id = ?1"),
                    (&key,),
                )
            })?;
        }
        Ok(())
    }

    fn get_record(&self, key: &[u8]) -> Result<Option<Vec<u8>>> {
        if let Some(e) = self.mls.faults.injected(RECORD_READ) {
            return Err(self.failed(e));
        }
        let value = |conn: &Connection| {
            conn.prepare_cached("SELECT value FROM agentconnect_records WHERE key = ?1")?
                .query_row((key,), |row| row.get(0))
                .optional()
        };
        self.read(value)
    }

    fn put_record(&self, key: &[u8], value: Option<&[u8]>) -> Result<()> {
        self.write(|conn| match value {
            Some(v) => conn.execute(
                "INSERT INTO agentconnect_records (key, value) VALUES (?1, ?2) \
                 ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                (key, v),
            ),
            None => conn.execute("DELETE FROM agentconnect_records WHERE key = ?1", (key,)),
        })
        .map(drop)
    }

    fn record_keys(&self, first: &[u8], last: &[u8]) -> Result<Vec<Vec<u8>>> {
        self.read(|conn| {
            conn.prepare_cached("SELECT key FROM agentconnect_records WHERE key BETWEEN ?1 AND ?2")
                .and_then(|mut stmt| stmt.query_map((first, last), |r| r.get(0))?.collect())
        })
    }
}

#[cfg(feature = "sqlite")]
impl Store for SqliteStore {}

/// libcrux crypto + [`Rng`] + a [`Store`].
pub(crate) struct Provider<S: Store> {
    crypto: CryptoProvider,
    rand: Rng,
    store: S,
}

#[cfg(all(feature = "sqlite", unix))]
impl Provider<SqliteStore> {
    pub(crate) fn store_mut(&mut self) -> &mut SqliteStore {
        &mut self.store
    }
}

impl<S: Store> Provider<S> {
    pub(crate) fn new(store: S, rand: Rng) -> Result<Self> {
        Ok(Self {
            crypto: CryptoProvider::new().map_err(|_| Error::Rng)?,
            rand,
            store,
        })
    }

    pub(crate) fn rng(&self) -> &Rng {
        &self.rand
    }

    pub(crate) fn records(&self) -> &S {
        &self.store
    }
}

impl<S: Store> OpenMlsProvider for Provider<S> {
    type CryptoProvider = CryptoProvider;
    type RandProvider = Rng;
    type StorageProvider = S::Inner;

    fn storage(&self) -> &Self::StorageProvider {
        self.store.inner()
    }

    fn crypto(&self) -> &Self::CryptoProvider {
        &self.crypto
    }

    fn rand(&self) -> &Self::RandProvider {
        &self.rand
    }
}

#[cfg(test)]
mod tests {
    /// A failed `PRAGMA key` says which code SQLCipher gave, not only its
    /// generic "requires a key of one or more characters" for a key that is
    /// never empty here.
    #[cfg(feature = "sqlite")]
    #[test]
    fn a_failed_key_setup_names_the_result_code() {
        let failure = rusqlite::Error::SqliteFailure(
            rusqlite::ffi::Error::new(rusqlite::ffi::SQLITE_NOMEM),
            Some("An error occurred with PRAGMA key or rekey.".into()),
        );
        let Error::Storage(text) = key_setup_failed(failure) else {
            panic!("not a storage error");
        };
        assert!(text.contains("32-byte key"), "{text}");
        assert!(text.contains("OutOfMemory"), "{text}");
        assert!(text.contains("extended code 7"), "{text}");
    }

    use std::path::PathBuf;
    use std::time::Duration;

    use super::*;
    use crate::clock::FakeClock;

    #[cfg(feature = "sqlite")]
    fn sqlite_failure(code: i32) -> rusqlite::Error {
        rusqlite::Error::SqliteFailure(rusqlite::ffi::Error::new(code), None)
    }

    /// What is wrong with a database is named from SQLite's code, in fixed
    /// words. What damage brings about later doesn't hide it; anything else
    /// that fails after it is the news.
    #[cfg(feature = "sqlite")]
    #[test]
    fn an_outage_is_named_from_its_code() {
        use rusqlite::ffi;
        for (code, trouble, text) in [
            (ffi::SQLITE_FULL, Trouble::Full, "the disk is full"),
            (ffi::SQLITE_IOERR, Trouble::Io, "disk I/O error"),
            (
                ffi::SQLITE_CORRUPT,
                Trouble::Damaged,
                "the file is damaged or can't be read",
            ),
            (
                ffi::SQLITE_NOTADB,
                Trouble::Damaged,
                "the file is damaged or can't be read",
            ),
            (
                ffi::SQLITE_PERM,
                Trouble::Refused,
                "the file can't be opened or written",
            ),
            (
                ffi::SQLITE_READONLY,
                Trouble::Refused,
                "the file can't be opened or written",
            ),
            (
                ffi::SQLITE_CANTOPEN,
                Trouble::Refused,
                "the file can't be opened or written",
            ),
            (ffi::SQLITE_BUSY, Trouble::Busy, "another program holds it"),
            (
                ffi::SQLITE_LOCKED,
                Trouble::Busy,
                "another program holds it",
            ),
            (ffi::SQLITE_NOMEM, Trouble::Other, "it doesn't work"),
        ] {
            let faults = StoreFaults::default();
            assert_eq!(faults.trouble(), None);
            faults.note(&sqlite_failure(code));
            assert_eq!(faults.trouble(), Some(trouble), "{code}");
            assert_eq!(trouble.to_string(), text);

            let after_damage = StoreFaults::default();
            after_damage.note(&sqlite_failure(ffi::SQLITE_CORRUPT));
            after_damage.note(&sqlite_failure(code));
            let hidden = matches!(trouble, Trouble::Refused | Trouble::Other);
            let told = if hidden { Trouble::Damaged } else { trouble };
            assert_eq!(after_damage.trouble(), Some(told), "damage, then {code}");

            let after_full = StoreFaults::default();
            after_full.note(&sqlite_failure(ffi::SQLITE_FULL));
            after_full.note(&sqlite_failure(code));
            assert_eq!(after_full.trouble(), Some(trouble), "full, then {code}");
        }
        let faults = StoreFaults::default();
        faults.note(&sqlite_failure(ffi::SQLITE_ERROR));
        assert_eq!(faults.trouble(), None, "no outage");
    }

    /// An outage is over once something was written and committed, not once
    /// something was read; damage is over only when the caller says so. Each
    /// opening again is counted.
    #[cfg(all(feature = "sqlite", unix))]
    #[test]
    fn an_outage_is_over_once_something_was_written() {
        use rusqlite::ffi;
        use sealed::Backend as _;
        let store = SqliteStore::open_in_memory().unwrap();
        let faults = store.faults().unwrap().clone();
        let record = |value: Option<&[u8]>| {
            let tx = crate::journal::Tx::begin(&store).unwrap();
            if let Some(value) = value {
                store.put_record(b"k", Some(value)).unwrap();
            }
            store.get_record(b"k").unwrap();
            tx.commit().unwrap();
        };
        faults.note(&sqlite_failure(ffi::SQLITE_FULL));
        record(None);
        assert_eq!(faults.trouble(), Some(Trouble::Full), "only read");
        record(Some(b"1"));
        assert_eq!(faults.trouble(), None, "written");
        faults.note(&sqlite_failure(ffi::SQLITE_CORRUPT));
        record(Some(b"2"));
        assert_eq!(faults.trouble(), Some(Trouble::Damaged), "written");
        faults.damage_over();
        assert_eq!(faults.trouble(), None);

        for times in 0..3 {
            assert_eq!(faults.reopened(), times);
            faults.note_reopening(true, false);
        }
        faults.note_reopening(false, true);
        assert_eq!(
            (faults.reopened(), faults.trouble()),
            (3, Some(Trouble::Moved))
        );
    }

    /// The last outage is kept with its time once the store works again, until
    /// the next one. Without a clock it has no time.
    #[cfg(all(feature = "sqlite", unix))]
    #[test]
    fn the_last_outage_is_kept_with_its_time() {
        use rusqlite::ffi;
        let secs = std::time::Duration::from_secs;
        let failed = |trouble, at| Some(Failed { trouble, at });
        let faults = StoreFaults::default();
        assert_eq!(faults.last_failure(), None);
        faults.note(&sqlite_failure(ffi::SQLITE_FULL));
        assert_eq!(faults.last_failure(), failed(Trouble::Full, None));

        let clock = Arc::new(crate::clock::FakeClock::new(secs(5000)));
        faults.time_by(Arc::clone(&clock) as Arc<dyn crate::clock::Clock>);
        faults.note(&sqlite_failure(ffi::SQLITE_FULL));
        clock.advance(secs(60));
        faults.works();
        assert_eq!(faults.trouble(), None);
        assert_eq!(faults.last_failure(), failed(Trouble::Full, Some(5000)));
        faults.note(&sqlite_failure(ffi::SQLITE_LOCKED));
        assert_eq!(faults.last_failure(), failed(Trouble::Busy, Some(5060)));
    }

    /// Each statement of the store's own that SQLite refuses is a storage
    /// error and noted, so no step over a message takes it for the message's.
    /// A table that is gone isn't an outage: only what the machine does is.
    #[cfg(feature = "sqlite")]
    #[test]
    fn every_statement_that_fails_is_noted() {
        use sealed::Backend as _;

        type Call = fn(&SqliteStore) -> Result<()>;
        let calls: [(&str, Call); 11] = [
            ("journal_get", |s| s.journal_get(b"g", "k").map(drop)),
            ("journal_put", |s| {
                s.journal_put(&JournalRow {
                    scope: b"g".to_vec(),
                    key: "k".into(),
                    group_id: b"g".to_vec(),
                    hash: "hash".into(),
                    at: 12,
                    result: None,
                    context: None,
                })
            }),
            ("journal_pending", |s| s.journal_pending().map(drop)),
            ("journal_delete_group", |s| s.journal_delete_group(b"g")),
            ("journal_purge", |s| s.journal_purge(1).map(drop)),
            ("delete_group_mls_rows", |s| s.delete_group_mls_rows(b"g")),
            ("get_record", |s| s.get_record(b"k").map(drop)),
            ("put_record", |s| s.put_record(b"k", Some(b"v"))),
            ("delete_record", |s| s.put_record(b"k", None)),
            ("commit", |s| s.commit()),
            ("rollback", |s| {
                s.begin()?;
                s.begin()?;
                s.unchecked_conn().execute_batch("ROLLBACK").unwrap();
                s.rollback()
            }),
        ];
        let dir = tempfile::tempdir().unwrap();
        let key = DbKey::generate(&Rng::for_test("noted")).unwrap();
        let store = SqliteStore::open(&dir.path().join("core.db"), &key).unwrap();
        let tables: Vec<String> = store
            .unchecked_conn()
            .prepare(
                "SELECT name FROM sqlite_schema WHERE type = 'table' AND name NOT LIKE 'sqlite_%'",
            )
            .unwrap()
            .query_map((), |row| row.get(0))
            .unwrap()
            .collect::<rusqlite::Result<_>>()
            .unwrap();
        for table in tables {
            let drop = format!("DROP TABLE \"{table}\"");
            store.unchecked_conn().execute_batch(&drop).unwrap();
        }
        let faults = store.faults().unwrap();
        for (name, call) in calls {
            faults.begin();
            let refused = call(&store).unwrap_err();
            assert!(matches!(refused, Error::Storage(_)), "{name}: {refused:?}");
            assert!(faults.failed(), "{name}");
        }
        assert_eq!(faults.outages(), 0);
    }

    /// A test that asks for a failure gets it in the calls it named, and in no
    /// other: every call of OpenMLS's for an empty name, but not the core's
    /// own, or else only the one named.
    #[cfg(feature = "sqlite")]
    #[test]
    fn only_the_calls_asked_for_fail() {
        let faults = StoreFaults::default();
        let calls = ["read", "write", RECORD_READ, UNDO];
        let failing = || calls.map(|name| faults.injected(name).is_some());
        assert_eq!(failing(), [false; 4], "none asked for");
        for (asked, fail) in [
            ("", [true, true, false, false]),
            ("read", [true, false, false, false]),
            (UNDO, [false, false, false, true]),
        ] {
            faults.fail(asked, rusqlite::ffi::SQLITE_FULL);
            assert_eq!(failing(), fail, "{asked:?}");
        }
        faults.heal();
        assert_eq!(failing(), [false; 4], "healed");
    }

    /// A store in memory has no failures of its own to note.
    #[test]
    fn a_store_in_memory_notes_no_failures() {
        use sealed::Backend as _;
        assert!(MemoryStore::new().faults().is_none());
    }

    /// The journal keeps a message's decrypted result until it is consumed:
    /// neither its row nor the store in memory prints what they hold.
    #[test]
    fn neither_the_journal_nor_the_store_prints_what_it_holds() {
        let rng = Rng::for_test("journal-debug");
        let [result, context, record]: [[u8; 16]; 3] =
            std::array::from_fn(|_| rng.array().unwrap());
        let row = JournalRow {
            scope: b"scope".to_vec(),
            key: "sender/id".into(),
            group_id: b"group".to_vec(),
            hash: "hash".into(),
            at: 12,
            result: Some(result.to_vec()),
            context: Some(context.to_vec()),
        };
        let store = MemoryStore::new();
        sealed::Backend::journal_put(&store, &row).unwrap();
        sealed::Backend::put_record(&store, b"record", Some(&record)).unwrap();
        let shown = format!("{row:?} {store:?}");
        for held in [result, context, record] {
            let bytes = format!("{:?}", &held[..4]);
            assert!(!shown.contains(bytes.trim_matches(['[', ']'])), "{shown}");
        }
        assert!(shown.contains("sender/id") && shown.contains("at: 12"));
        assert!(shown.contains("consumed: false"));
        assert_eq!(format!("{store:?}"), "MemoryStore");
        let consumed = JournalRow {
            result: None,
            context: None,
            ..row
        };
        assert!(format!("{consumed:?}").contains("consumed: true"));
    }
    use crate::group::Client;
    use crate::identity::Identity;
    use crate::invite::{Invite, InviteMeta};

    const MESSAGE: &str = "PLAINTEXT-MARKER-at-rest-message";
    const DISPLAY_NAME: &str = "PLAINTEXT-MARKER-display-name";

    fn key(label: &str) -> DbKey {
        DbKey::generate(&Rng::for_test(label)).unwrap()
    }

    fn client<S: Store>(store: S, seed: &str, clock: &Arc<FakeClock>) -> Client<S> {
        let rng = Rng::for_test(seed);
        let inst = Identity::generate(&rng)
            .unwrap()
            .create_instance(&rng, clock.as_ref())
            .unwrap();
        Client::new(
            store,
            Rng::for_test(&format!("{seed}-client")),
            inst,
            clock.clone(),
        )
        .unwrap()
    }

    /// A creates a group in memory, B joins it with state in `store`, and A
    /// sends B a message. Returns the group id.
    fn populate<S: Store>(store: S) -> Vec<u8> {
        let clock = Arc::new(FakeClock::default());
        let a = client(MemoryStore::new(), "storage-a", &clock);
        let b = client(store, "storage-b", &clock);
        let mut ga = a.create_group("g", "p").unwrap();
        let inv = Invite::create(a.rng(), a.clock(), "r.example", Duration::from_secs(60)).unwrap();
        let req = b.create_join_request(inv.secret(), DISPLAY_NAME).unwrap();
        let v = a.verify_join_request(&req, &inv, &req.mailbox_id).unwrap();
        let out = ga.add_member(&a, &v, &inv, true).unwrap();
        ga.confirm_pending_commit(&a, &out.msg_id).unwrap();
        let meta = InviteMeta::expected(inv.secret().id(), "g", "p");
        let mut gb = b
            .join_from_wrapped_welcome(inv.secret(), &meta, out.welcome.as_ref().unwrap())
            .unwrap();
        let inner = serde_json::to_vec(&serde_json::json!({
            "v": 0,
            "seq": 1,
            "sender": a.instance().identity(),
            "instance_id": a.instance().cert().instance_id_hex(),
            "to": ["*"],
            "hop": 0,
            "origin": "agent",
            "kind": "a2a.message",
            "body": {"text": MESSAGE},
        }))
        .unwrap();
        let ct = ga.seal(&a, &inner).unwrap();
        assert_eq!(gb.open(&b, &ct).unwrap().plaintext, inner);
        gb.group_id().to_vec()
    }

    /// A keyed file in `dir`, with one table and one row.
    fn keyed_file(dir: &tempfile::TempDir, k: &DbKey) -> PathBuf {
        let path = dir.path().join("keyed.sqlite3");
        let conn = open_keyed(
            &path,
            k,
            OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_CREATE,
        )
        .unwrap();
        conn.execute_batch(
            "PRAGMA journal_mode = WAL; CREATE TABLE t (x); INSERT INTO t VALUES (1);",
        )
        .unwrap();
        path
    }

    #[test]
    fn open_keyed_in_opens_a_file_by_name_in_a_vfs_and_holds_it_alone() {
        let dir = tempfile::tempdir().unwrap();
        let k = key("vfs-open");
        let path = keyed_file(&dir, &k);
        let conn = open_keyed_in(
            path.to_str().unwrap(),
            "unix",
            &k,
            OpenFlags::SQLITE_OPEN_READ_WRITE,
        )
        .unwrap();
        // Exclusive before the first read: a WAL-mode file opens without
        // the shared-memory index a browser VFS doesn't have.
        let mode: String = conn
            .query_row("PRAGMA locking_mode", [], |r| r.get(0))
            .unwrap();
        assert_eq!(mode, "exclusive");
        let x: i64 = conn.query_row("SELECT x FROM t", [], |r| r.get(0)).unwrap();
        assert_eq!(x, 1);
    }

    #[test]
    fn open_keyed_in_refuses_a_wrong_key_and_a_missing_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = keyed_file(&dir, &key("vfs-right"));
        let name = path.to_str().unwrap();
        let flags = OpenFlags::SQLITE_OPEN_READ_WRITE;
        assert!(matches!(
            open_keyed_in(name, "unix", &key("vfs-wrong"), flags),
            Err(Error::StorageKey)
        ));
        let missing = dir.path().join("missing.sqlite3");
        assert!(matches!(
            open_keyed_in(missing.to_str().unwrap(), "unix", &key("vfs-right"), flags),
            Err(Error::Storage(m)) if m.starts_with("no database ")
        ));
        assert!(!missing.exists(), "a refused open made the file");
    }

    /// Every byte of every file in `dir` (database, journal, WAL).
    fn dir_bytes(dir: &Path) -> Vec<u8> {
        let mut all = Vec::new();
        for entry in std::fs::read_dir(dir).unwrap() {
            all.extend(std::fs::read(entry.unwrap().path()).unwrap());
        }
        all
    }

    fn contains(haystack: &[u8], needle: &[u8]) -> bool {
        haystack.windows(needle.len()).any(|w| w == needle)
    }

    /// The group id as the JSON codec writes it (`1,2,3`, without brackets).
    fn json_id(group_id: &[u8]) -> Vec<u8> {
        let a = serde_json::to_vec(group_id).unwrap();
        a[1..a.len() - 1].to_vec()
    }

    /// Byte patterns that give away the store's content when it's in the clear.
    fn markers(group_id: &[u8]) -> Vec<Vec<u8>> {
        vec![
            b"SQLite format 3".to_vec(),
            b"agentconnect_records".to_vec(),
            b"openmls".to_vec(),
            b"CREATE TABLE".to_vec(),
            MESSAGE.as_bytes().to_vec(),
            DISPLAY_NAME.as_bytes().to_vec(),
            group_id.to_vec(),
            json_id(group_id),
            crate::encoding::hex(group_id).into_bytes(),
            crate::encoding::b64(group_id).into_bytes(),
        ]
    }

    fn db(dir: &tempfile::TempDir) -> PathBuf {
        dir.path().join("state.db")
    }

    /// A journal that can't be removed would be applied to the restored file:
    /// only one that isn't there is passed over.
    #[test]
    fn a_restore_stops_at_a_journal_it_cant_remove() {
        let dir = tempfile::tempdir().unwrap();
        let (path, backup) = (db(&dir), dir.path().join("backup"));
        std::fs::write(&path, b"newer").unwrap();
        std::fs::write(&backup, b"older").unwrap();
        // A directory where the journal would be: removing it as a file fails.
        std::fs::create_dir(with_suffix(&path, "-journal")).unwrap();
        assert!(matches!(restore(&backup, &path), Err(Error::Storage(_))));
        assert_eq!(std::fs::read(&path).unwrap(), b"newer");
        assert_eq!(std::fs::read(&backup).unwrap(), b"older");
        std::fs::remove_dir(with_suffix(&path, "-journal")).unwrap();
        restore(&backup, &path).unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), b"older");
    }

    /// What a flush itself does can't be seen without a power cut; that it is
    /// tried, and its failure passed on, can.
    #[cfg(unix)]
    #[test]
    fn a_directory_that_cant_be_flushed_is_an_error() {
        let dir = tempfile::tempdir().unwrap();
        sync_dir(&db(&dir)).unwrap();
        // A bare name's directory is the current one.
        sync_dir(Path::new("store.db")).unwrap();
        let gone = dir.path().join("gone").join("store.db");
        assert!(matches!(sync_dir(&gone), Err(Error::Storage(_))));
    }

    // --- openmls#2322: an open that dies while migrating ---

    /// The handover fixture's MLS store (`testdata/data-dir/`), made by an
    /// older build, so its migrations stop before this build's.
    fn old_store(dir: &tempfile::TempDir) -> (PathBuf, DbKey) {
        let fixture =
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../testdata/data-dir/mls.sqlite3");
        let path = dir.path().join("mls.sqlite3");
        std::fs::copy(fixture, &path).unwrap();
        let key = <sha2::Sha256 as sha2::Digest>::digest(b"agentconnect/test/data-dir-db-key");
        (path, DbKey::from_bytes(&key).unwrap())
    }

    fn migrations(path: &Path, key: &DbKey) -> i64 {
        open_keyed(path, key, OpenFlags::SQLITE_OPEN_READ_ONLY)
            .unwrap()
            .query_row(
                "SELECT max(version) FROM openmls_sqlite_storage_migrations",
                [],
                |r| r.get(0),
            )
            .unwrap()
    }

    fn group_rows(path: &Path, key: &DbKey) -> i64 {
        open_keyed(path, key, OpenFlags::SQLITE_OPEN_READ_ONLY)
            .unwrap()
            .query_row("SELECT count(*) FROM openmls_group_data", [], |r| r.get(0))
            .unwrap()
    }

    /// All a new store holds but the times of its migrations.
    fn new_store_content(conn: &Connection) -> Vec<String> {
        let mut read = Vec::new();
        for sql in [
            "SELECT type || name || tbl_name || coalesce(sql, '') FROM sqlite_master \
             ORDER BY type, name",
            "SELECT version || name || checksum FROM openmls_sqlite_storage_migrations \
             ORDER BY version",
        ] {
            let mut rows = conn.prepare(sql).unwrap();
            let rows = rows.query_map((), |r| r.get(0)).unwrap();
            read.extend(rows.map(Result::unwrap));
        }
        read
    }

    /// A store made at once is the one the migrations make, and holds no
    /// other row.
    #[test]
    fn a_new_store_is_what_the_migrations_make() {
        let mut migrated = crate::db::open_memory().unwrap();
        migrate(&mut migrated).unwrap();
        let dir = tempfile::tempdir().unwrap();
        let store = SqliteStore::open(&db(&dir), &key("new")).unwrap();
        assert_eq!(
            new_store_content(store.unchecked_conn()),
            new_store_content(&migrated)
        );
        for conn in [store.unchecked_conn(), &migrated] {
            let tables: Vec<String> = conn
                .prepare("SELECT name FROM sqlite_master WHERE type = 'table'")
                .unwrap()
                .query_map((), |r| r.get(0))
                .unwrap()
                .map(Result::unwrap)
                .collect();
            for table in tables {
                let rows: i64 = conn
                    .query_row(&format!("SELECT count(*) FROM {table}"), (), |r| r.get(0))
                    .unwrap();
                assert_eq!(rows > 0, table == MIGRATIONS_TABLE, "{table}");
            }
        }
    }

    /// A process that dies while it makes a new store leaves an empty one,
    /// with a journal to roll back; the next open makes it. The copies taken
    /// after each statement are what such a kill leaves.
    #[test]
    fn a_new_store_cut_off_at_any_statement_is_made_by_the_next_open() {
        let dir = tempfile::tempdir().unwrap();
        let k = key("cut");
        let path = db(&dir);
        let conn = open_keyed(&path, &k, OpenFlags::default()).unwrap();
        // So small a cache that pages reach the file before the commit.
        conn.execute_batch("PRAGMA cache_size = 2").unwrap();
        let store = SqliteStore::around(conn);
        let copies = tempfile::tempdir().unwrap();
        let copy = |n: usize| copies.path().join(format!("{n}.sqlite3"));
        let journal = |of: &Path| with_suffix(of, "-journal");
        let mut n = 0;
        let mut spilled = 0;
        NewStore::get()
            .unwrap()
            .write(&store, || {
                std::fs::copy(&path, copy(n)).unwrap();
                std::fs::copy(journal(&path), journal(&copy(n))).unwrap();
                for file in [copy(n), journal(&copy(n))] {
                    let bytes = std::fs::read(file).unwrap();
                    for plain in [&b"SQLite format 3"[..], b"openmls", b"CREATE"] {
                        assert!(!bytes.windows(plain.len()).any(|w| w == plain));
                    }
                }
                spilled += usize::from(std::fs::metadata(copy(n)).unwrap().len() > 0);
                n += 1;
                Ok(())
            })
            .unwrap();
        assert!(n > 20 && spilled > 0, "{n} statements, {spilled} spilled");
        let made = new_store_content(store.unchecked_conn());
        for n in 0..n {
            let conn = open_keyed(&copy(n), &k, OpenFlags::default()).unwrap();
            assert!(is_empty(&conn).unwrap(), "statement {n}");
            drop(conn);
            let store = SqliteStore::open(&copy(n), &k).unwrap();
            assert_eq!(
                new_store_content(store.unchecked_conn()),
                made,
                "statement {n}"
            );
        }
    }

    /// A disk that fills up at any page leaves an empty store too, and the
    /// next open makes it.
    #[test]
    fn a_new_store_on_a_full_disk_stays_empty() {
        let dir = tempfile::tempdir().unwrap();
        let k = key("full");
        let path = db(&dir);
        let mut full = 0;
        loop {
            let conn = open_keyed(&path, &k, OpenFlags::default()).unwrap();
            conn.execute_batch(&format!("PRAGMA max_page_count = {}", full + 1))
                .unwrap();
            let store = SqliteStore::around(conn);
            let Err(e) = NewStore::get().unwrap().write(&store, || Ok(())) else {
                break;
            };
            assert!(e.to_string().contains("is full"), "{full} pages: {e}");
            assert!(is_empty(store.unchecked_conn()).unwrap(), "{full} pages");
            full += 1;
        }
        assert!(full > 10, "{full}");
        SqliteStore::open(&path, &k).unwrap();
    }

    /// One that fails partway leaves an empty store too.
    #[test]
    fn a_new_store_that_fails_partway_stays_empty() {
        let dir = tempfile::tempdir().unwrap();
        let conn = open_keyed(&db(&dir), &key("fails"), OpenFlags::default()).unwrap();
        let store = SqliteStore::around(conn);
        let mut left = 5;
        let failed = NewStore::get().unwrap().write(&store, || {
            left -= 1;
            if left == 0 {
                return Err(storage("cut off"));
            }
            Ok(())
        });
        assert!(failed.is_err());
        assert!(is_empty(store.unchecked_conn()).unwrap());
    }

    /// An earlier version ran the migrations on a new file one by one: one
    /// it was cut off in has some of them, and is migrated from there.
    #[test]
    fn a_store_cut_off_between_two_migrations_is_finished() {
        let dir = tempfile::tempdir().unwrap();
        let k = key("between");
        let path = db(&dir);
        let new = NewStore::get().unwrap();
        // The first step of the migrations: their history, still empty.
        let history = new.schema.iter().find(|s| s.contains(MIGRATIONS_TABLE));
        open_keyed(&path, &k, OpenFlags::default())
            .unwrap()
            .execute(history.unwrap(), ())
            .unwrap();
        let store = SqliteStore::open(&path, &k).unwrap();
        let mut migrated = crate::db::open_memory().unwrap();
        migrate(&mut migrated).unwrap();
        assert_eq!(
            new_store_content(store.unchecked_conn()),
            new_store_content(&migrated)
        );
    }

    /// A store an older build made is migrated when it is opened, and keeps
    /// its groups; no backup is left beside it.
    #[test]
    fn an_old_store_is_migrated_on_open() {
        let dir = tempfile::tempdir().unwrap();
        let (path, key) = old_store(&dir);
        let before = migrations(&path, &key);
        let groups = group_rows(&path, &key);
        assert!(groups > 0);
        drop(SqliteStore::open(&path, &key).unwrap());
        assert!(migrations(&path, &key) > before, "nothing was migrated");
        assert_eq!(group_rows(&path, &key), groups);
        assert!(!premigration_path(&path).exists());
    }

    /// openmls#2322: a migration whose SQL committed but whose history row
    /// didn't (a crash between the two) is applied again on the next open,
    /// and fails, so the store never opens again. Here the history row is
    /// refused (as #2322 reproduces it). The open fails, but the store is
    /// put back as it was, so once the cause is gone it opens, migrated,
    /// with its groups.
    #[test]
    fn an_interrupted_migration_leaves_the_store_as_it_was() {
        let dir = tempfile::tempdir().unwrap();
        let (path, key) = old_store(&dir);
        let before = migrations(&path, &key);
        let groups = group_rows(&path, &key);
        let interrupt = format!(
            "CREATE TRIGGER interrupt BEFORE INSERT ON openmls_sqlite_storage_migrations \
             WHEN NEW.version = {} BEGIN SELECT RAISE(ABORT, 'interrupted'); END;",
            before + 1
        );
        open_keyed(&path, &key, OpenFlags::default())
            .unwrap()
            .execute_batch(&interrupt)
            .unwrap();
        assert!(SqliteStore::open(&path, &key).is_err());
        assert_eq!(
            migrations(&path, &key),
            before,
            "the store was left half-migrated"
        );
        assert!(!premigration_path(&path).exists());
        open_keyed(&path, &key, OpenFlags::default())
            .unwrap()
            .execute_batch("DROP TRIGGER interrupt")
            .unwrap();
        drop(SqliteStore::open(&path, &key).unwrap());
        assert!(migrations(&path, &key) > before);
        assert_eq!(group_rows(&path, &key), groups);
    }

    /// A process that died during an open left its backup: the next open
    /// puts it back before anything else, so a half-migrated file is never
    /// used, and removes it.
    #[test]
    fn a_backup_left_by_a_crash_is_restored() {
        use super::sealed::Backend as _;

        let dir = tempfile::tempdir().unwrap();
        let k = key("crash");
        let path = db(&dir);
        let store = SqliteStore::open(&path, &k).unwrap();
        store.put_record(b"kept", Some(b"1")).unwrap();
        drop(store);
        // The copy an open took before dying during its migrations, and
        // what the migrations had written to the file since.
        std::fs::copy(&path, premigration_path(&path)).unwrap();
        open_keyed(&path, &k, OpenFlags::default())
            .unwrap()
            .execute(
                "INSERT INTO agentconnect_records (key, value) VALUES (x'6166746572', x'32')",
                [],
            )
            .unwrap();
        let store = SqliteStore::open(&path, &k).unwrap();
        assert_eq!(
            store.get_record(b"kept").unwrap().as_deref(),
            Some(&b"1"[..])
        );
        assert_eq!(store.get_record(b"after").unwrap(), None);
        assert!(!premigration_path(&path).exists());
    }

    /// F1: with no migration pending, the store doesn't need a copy, so a copy
    /// that can't be made (here a directory stands where it would go) doesn't
    /// stop it opening.
    #[test]
    fn a_migrated_store_opens_when_no_backup_can_be_made() {
        let dir = tempfile::tempdir().unwrap();
        let k = key("migrated");
        let path = db(&dir);
        drop(SqliteStore::open(&path, &k).unwrap());
        std::fs::create_dir(with_suffix(&premigration_path(&path), ".partial")).unwrap();
        drop(SqliteStore::open(&path, &k).unwrap());
        assert!(!premigration_path(&path).exists());
    }

    /// With a migration pending, the copy is what makes an interrupted run
    /// recoverable, so a copy that can't be made stops the open, and the
    /// store is left as it was.
    #[test]
    fn a_store_to_migrate_does_not_open_without_its_backup() {
        let dir = tempfile::tempdir().unwrap();
        let (path, key) = old_store(&dir);
        let before = migrations(&path, &key);
        std::fs::create_dir(with_suffix(&premigration_path(&path), ".partial")).unwrap();
        assert!(SqliteStore::open(&path, &key).is_err());
        assert_eq!(migrations(&path, &key), before);
    }

    /// A rekey first puts back a backup an interrupted open left, so the next
    /// open can't restore that old-key copy over the rekeyed file.
    #[test]
    fn a_rekey_puts_a_leftover_backup_back_first() {
        use super::sealed::Backend as _;

        let dir = tempfile::tempdir().unwrap();
        let (old, new) = (key("rekey-old"), key("rekey-new"));
        let path = db(&dir);
        let store = SqliteStore::open(&path, &old).unwrap();
        store.put_record(b"kept", Some(b"1")).unwrap();
        drop(store);
        std::fs::copy(&path, premigration_path(&path)).unwrap();
        open_keyed(&path, &old, OpenFlags::default())
            .unwrap()
            .execute(
                "INSERT INTO agentconnect_records (key, value) VALUES (x'6166746572', x'32')",
                [],
            )
            .unwrap();
        SqliteStore::rekey(&path, &old, &new).unwrap();
        assert!(!premigration_path(&path).exists());
        let store = SqliteStore::open(&path, &new).unwrap();
        assert_eq!(
            store.get_record(b"kept").unwrap().as_deref(),
            Some(&b"1"[..])
        );
        assert_eq!(store.get_record(b"after").unwrap(), None);
    }

    /// An empty file has nothing to undo: it is opened without a copy, so it
    /// opens even where one couldn't be made.
    #[test]
    fn an_empty_file_is_opened_without_a_backup() {
        let dir = tempfile::tempdir().unwrap();
        let path = db(&dir);
        std::fs::write(&path, b"").unwrap();
        let backup = premigration_path(&path);
        // A directory where the copy would be written.
        std::fs::create_dir(with_suffix(&backup, ".partial")).unwrap();
        drop(SqliteStore::open(&path, &key("empty")).unwrap());
        assert!(!backup.exists());
    }

    /// A wrong key fails as before, and leaves no backup.
    #[test]
    fn a_wrong_key_leaves_no_backup() {
        let dir = tempfile::tempdir().unwrap();
        let path = db(&dir);
        drop(SqliteStore::open(&path, &key("right")).unwrap());
        assert!(matches!(
            SqliteStore::open(&path, &key("wrong")),
            Err(Error::StorageKey)
        ));
        assert!(!premigration_path(&path).exists());
    }

    /// [`VfsFiles`] over SQLite's own VFS (`unix`), whose names are paths:
    /// what the browser's OPFS files do, on the disk.
    #[derive(Default)]
    struct DiskFiles {
        copies: std::cell::Cell<usize>,
        refuse_copies: bool,
    }

    impl VfsFiles for DiskFiles {
        fn has_content(&self, name: &str) -> Result<bool> {
            Ok(std::fs::metadata(name).is_ok_and(|m| m.len() > 0))
        }

        fn copy(&self, from: &str, to: &str) -> Result<()> {
            if self.refuse_copies {
                return Err(Error::Storage("no room for a copy".into()));
            }
            self.copies.set(self.copies.get() + 1);
            std::fs::copy(from, to).map(drop).map_err(storage)
        }

        fn remove(&self, name: &str) -> Result<()> {
            match std::fs::remove_file(name) {
                Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(storage(e)),
                _ => Ok(()),
            }
        }
    }

    fn name(path: &Path) -> &str {
        path.to_str().unwrap()
    }

    /// The browser's open of the MLS store, by name in a VFS: an old store is
    /// migrated and keeps its groups, through one copy that is gone after.
    #[test]
    fn an_old_store_is_migrated_on_open_in_a_vfs() {
        let dir = tempfile::tempdir().unwrap();
        let (path, key) = old_store(&dir);
        let before = migrations(&path, &key);
        let groups = group_rows(&path, &key);
        let files = DiskFiles::default();
        drop(SqliteStore::open_in("unix", name(&path), &key, &files).unwrap());
        assert!(migrations(&path, &key) > before, "nothing was migrated");
        assert_eq!(group_rows(&path, &key), groups);
        assert_eq!(files.copies.get(), 1);
        assert!(!premigration_path(&path).exists());
    }

    /// openmls#2322 in the browser: an interrupted migration leaves the store
    /// as it was, and once the cause is gone it opens, migrated.
    #[test]
    fn an_interrupted_migration_in_a_vfs_leaves_the_store_as_it_was() {
        let dir = tempfile::tempdir().unwrap();
        let (path, key) = old_store(&dir);
        let before = migrations(&path, &key);
        let groups = group_rows(&path, &key);
        open_keyed(&path, &key, OpenFlags::default())
            .unwrap()
            .execute_batch(&format!(
                "CREATE TRIGGER interrupt BEFORE INSERT ON openmls_sqlite_storage_migrations \
                 WHEN NEW.version = {} BEGIN SELECT RAISE(ABORT, 'interrupted'); END;",
                before + 1
            ))
            .unwrap();
        let files = DiskFiles::default();
        assert!(SqliteStore::open_in("unix", name(&path), &key, &files).is_err());
        assert_eq!(migrations(&path, &key), before, "left half-migrated");
        assert!(!premigration_path(&path).exists());
        open_keyed(&path, &key, OpenFlags::default())
            .unwrap()
            .execute_batch("DROP TRIGGER interrupt")
            .unwrap();
        drop(SqliteStore::open_in("unix", name(&path), &key, &files).unwrap());
        assert!(migrations(&path, &key) > before);
        assert_eq!(group_rows(&path, &key), groups);
    }

    /// A backup a page that died during an open left is put back first.
    #[test]
    fn a_backup_left_in_a_vfs_is_restored() {
        use super::sealed::Backend as _;

        let dir = tempfile::tempdir().unwrap();
        let k = key("vfs-crash");
        let path = db(&dir);
        let files = DiskFiles::default();
        let store = SqliteStore::open_in("unix", name(&path), &k, &files).unwrap();
        store.put_record(b"kept", Some(b"1")).unwrap();
        drop(store);
        std::fs::copy(&path, premigration_path(&path)).unwrap();
        open_keyed(&path, &k, OpenFlags::default())
            .unwrap()
            .execute(
                "INSERT INTO agentconnect_records (key, value) VALUES (x'6166746572', x'32')",
                [],
            )
            .unwrap();
        let store = SqliteStore::open_in("unix", name(&path), &k, &files).unwrap();
        assert_eq!(
            store.get_record(b"kept").unwrap().as_deref(),
            Some(&b"1"[..])
        );
        assert_eq!(store.get_record(b"after").unwrap(), None);
        assert!(!premigration_path(&path).exists());
    }

    /// Only a store with a migration to run is copied: a new one, and one
    /// already migrated, open where no copy can be made; one to migrate
    /// doesn't, and is left as it was.
    #[test]
    fn a_vfs_store_is_copied_only_to_migrate() {
        let dir = tempfile::tempdir().unwrap();
        let k = key("vfs-copy");
        let path = db(&dir);
        let refusing = DiskFiles {
            refuse_copies: true,
            ..DiskFiles::default()
        };
        drop(SqliteStore::open_in("unix", name(&path), &k, &refusing).unwrap());
        drop(SqliteStore::open_in("unix", name(&path), &k, &refusing).unwrap());
        let (old, key) = old_store(&dir);
        let before = migrations(&old, &key);
        assert!(SqliteStore::open_in("unix", name(&old), &key, &refusing).is_err());
        assert_eq!(migrations(&old, &key), before);
    }

    /// A new store is made, and keeps what was written to it; a wrong key
    /// fails and leaves no backup.
    #[test]
    fn a_new_vfs_store_keeps_its_records_and_refuses_a_wrong_key() {
        use super::sealed::Backend as _;

        let dir = tempfile::tempdir().unwrap();
        let k = key("vfs-new");
        let path = db(&dir);
        let files = DiskFiles::default();
        let store = SqliteStore::open_in("unix", name(&path), &k, &files).unwrap();
        store.put_record(b"kept", Some(b"1")).unwrap();
        // A rollback journal emptied at each commit: none with bytes in it is
        // left beside the store at rest.
        let mode: String = store
            .unchecked_conn()
            .query_row("PRAGMA journal_mode", [], |r| r.get(0))
            .unwrap();
        assert_eq!(mode, "truncate");
        drop(store);
        let store = SqliteStore::open_in("unix", name(&path), &k, &files).unwrap();
        assert_eq!(
            store.get_record(b"kept").unwrap().as_deref(),
            Some(&b"1"[..])
        );
        drop(store);
        assert!(matches!(
            SqliteStore::open_in("unix", name(&path), &key("vfs-wrong"), &files),
            Err(Error::StorageKey)
        ));
        assert!(!premigration_path(&path).exists());
        assert_eq!(files.copies.get(), 0);
    }

    /// A step over the store that writes `k`, whose commit goes as `fault`
    /// says.
    fn put_with(store: &SqliteStore, fault: &'static str, v: &[u8]) -> Result<()> {
        use super::sealed::Backend as _;

        store
            .faults()
            .unwrap()
            .fail(fault, rusqlite::ffi::SQLITE_IOERR);
        let put = crate::journal::Tx::begin(store).and_then(|tx| {
            store.put_record(b"k", Some(v))?;
            tx.commit()
        });
        store.faults().unwrap().heal();
        put
    }

    /// The browser's store asks what became of a commit that failed: a saved
    /// one is done, one that isn't fails, and the store goes on either way.
    #[test]
    fn a_vfs_store_tells_a_saved_commit_from_a_failed_one() {
        use super::sealed::Backend as _;
        use crate::commit_check::{COMMIT, COMMIT_SAVED};

        let dir = tempfile::tempdir().unwrap();
        let (k, path, files) = (key("asks"), db(&dir), DiskFiles::default());
        let open = || SqliteStore::open_in("unix", name(&path), &k, &files).unwrap();
        let store = open();
        for round in 0..3u8 {
            assert_eq!(put_with(&store, COMMIT_SAVED, &[round, 1]), Ok(()));
            assert_eq!(store.get_record(b"k").unwrap().unwrap(), [round, 1]);
            let failed = put_with(&store, COMMIT, &[round, 2]);
            assert!(matches!(failed, Err(Error::Storage(_))), "{failed:?}");
            assert_eq!(store.get_record(b"k").unwrap().unwrap(), [round, 1]);
        }
        drop(store);
        assert_eq!(open().get_record(b"k").unwrap().unwrap(), [2, 1]);
    }

    /// If the database can't say, the caller hears that and nothing else,
    /// and the store takes no further transaction until it is opened again.
    #[test]
    fn a_vfs_store_that_cant_say_takes_no_further_step() {
        use super::sealed::Backend as _;
        use crate::commit_check::COMMIT_UNREADABLE;

        let dir = tempfile::tempdir().unwrap();
        let (k, path, files) = (key("cant-say"), db(&dir), DiskFiles::default());
        let open = || SqliteStore::open_in("unix", name(&path), &k, &files).unwrap();
        let store = open();
        let unknown = put_with(&store, COMMIT_UNREADABLE, b"1");
        assert_eq!(unknown, Err(Error::OutcomeUnknown));
        assert_eq!(store.faults().unwrap().outages(), 1, "it counts as one");
        assert_eq!(store.begin(), Err(Error::OutcomeUnknown));
        assert_eq!(store.begin(), Err(Error::OutcomeUnknown), "for good");
        drop(store);
        let store = open();
        assert_eq!(store.get_record(b"k").unwrap().unwrap(), b"1");
        store.begin().unwrap();
        store.commit().unwrap();
    }

    /// So it is if the look at what was read fails as well.
    #[test]
    fn a_store_that_cant_say_isnt_taken_for_one_that_undid() {
        use super::sealed::Backend as _;
        use crate::commit_check::COMMIT_UNREADABLE;
        use crate::read_check::READ_CHECK;

        let dir = tempfile::tempdir().unwrap();
        let (k, path, files) = (key("cant-say-or-read"), db(&dir), DiskFiles::default());
        let store = SqliteStore::open_in("unix", name(&path), &k, &files).unwrap();
        let faults = store.faults().unwrap().clone();
        let armed = faults.clone();
        faults.on_end(move || armed.fail(READ_CHECK, rusqlite::ffi::SQLITE_IOERR));
        let unknown = put_with(&store, COMMIT_UNREADABLE, b"1");
        assert_eq!(unknown, Err(Error::OutcomeUnknown));
    }

    /// Whoever asked is told once that the store ended, and not before.
    #[test]
    fn the_end_of_a_store_is_told_once() {
        use super::sealed::Backend as _;

        let store = SqliteStore::open_in_memory().unwrap().asking_for_testing();
        let told = Arc::new(AtomicU64::new(0));
        let counts = Arc::clone(&told);
        let faults = store.faults().unwrap().clone();
        faults.on_end(move || {
            counts.fetch_add(1, Ordering::SeqCst);
        });
        put_with(&store, crate::commit_check::COMMIT, b"1").unwrap_err();
        assert_eq!(told.load(Ordering::SeqCst), 0, "undone, not unknown");
        put_with(&store, crate::commit_check::COMMIT_UNREADABLE, b"1").unwrap_err();
        assert_eq!(told.load(Ordering::SeqCst), 1);
        faults.end();
        assert_eq!(told.load(Ordering::SeqCst), 1, "once");
    }

    /// Only a transaction that wrote, in the browser's store, marks it: one
    /// that only reads, and any in a native store, writes nothing for it.
    #[test]
    fn only_a_vfs_store_marks_what_it_wrote() {
        use super::sealed::Backend as _;

        let mark = |s: &SqliteStore| -> i32 {
            s.unchecked_conn()
                .query_row("PRAGMA application_id", [], |r| r.get(0))
                .unwrap()
        };
        let step = |s: &SqliteStore, write: bool| {
            s.begin().unwrap();
            s.begin().unwrap();
            s.get_record(b"k").unwrap();
            if write {
                s.put_record(b"k", Some(b"v")).unwrap();
            }
            s.commit().unwrap();
            s.commit().unwrap();
        };
        let dir = tempfile::tempdir().unwrap();
        let (k, path, files) = (key("marks"), db(&dir), DiskFiles::default());
        let store = SqliteStore::open_in("unix", name(&path), &k, &files).unwrap();
        let before = mark(&store);
        step(&store, false);
        assert_eq!(mark(&store), before, "it wrote nothing");
        step(&store, true);
        assert_eq!(mark(&store), before + 1, "once, for both transactions");
        step(&store, false);
        assert_eq!(mark(&store), before + 1, "nor after one that wrote");
        // The number wraps around.
        store
            .unchecked_conn()
            .execute_batch(&format!("PRAGMA application_id = {}", i32::MAX))
            .unwrap();
        step(&store, true);
        assert_eq!(mark(&store), i32::MIN);
        drop(store);
        let native = SqliteStore::open(&path, &k).unwrap();
        step(&native, true);
        assert_eq!(mark(&native), i32::MIN);
    }

    /// A journal entry holding a decrypted event, consumed, then purged.
    fn consume_and_purge(store: &SqliteStore) {
        use super::sealed::Backend as _;

        let mut row = JournalRow {
            scope: b"g".to_vec(),
            key: "s/m".into(),
            group_id: b"g".to_vec(),
            hash: "00".into(),
            at: 1,
            result: Some(MESSAGE.repeat(64).into_bytes()),
            context: Some(b"ctx".to_vec()),
        };
        store.journal_put(&row).unwrap();
        row.result = None;
        row.context = None;
        store.journal_put(&row).unwrap();
        assert_eq!(store.journal_purge(u64::MAX).unwrap(), 1);
    }

    fn beside(path: &Path, suffix: &str) -> Option<u64> {
        std::fs::metadata(format!("{}{suffix}", path.display()))
            .ok()
            .map(|m| m.len())
    }

    fn journal_mode(store: &SqliteStore) -> String {
        store
            .unchecked_conn()
            .query_row("PRAGMA journal_mode", [], |r| r.get(0))
            .unwrap()
    }

    /// The MLS store keeps no write-ahead log: it runs with a rollback
    /// journal, removed (natively) or emptied (in the browser) at each
    /// commit, so what a consumed journal entry held (a decrypted event)
    /// doesn't linger in a file beside the store once it is purged; the
    /// database overwrites it (`secure_delete`). A switch to WAL would keep
    /// such pages in the `-wal` file until it is reset: it needs a
    /// `wal_checkpoint(TRUNCATE)` at the retention pass, as the daemon's
    /// store has, before this test may change.
    #[test]
    fn the_mls_store_keeps_no_write_ahead_log() {
        let dir = tempfile::tempdir().unwrap();
        let path = db(&dir);
        let store = SqliteStore::open(&path, &key("journal-mode")).unwrap();
        assert_eq!(journal_mode(&store), "delete");
        consume_and_purge(&store);
        assert_eq!(beside(&path, "-wal"), None);
        assert_eq!(beside(&path, "-journal"), None);

        let dir = tempfile::tempdir().unwrap();
        let path = db(&dir);
        let files = DiskFiles::default();
        let store =
            SqliteStore::open_in("unix", name(&path), &key("journal-mode-vfs"), &files).unwrap();
        assert_eq!(journal_mode(&store), "truncate");
        consume_and_purge(&store);
        assert_eq!(beside(&path, "-wal"), None);
        assert_eq!(beside(&path, "-journal").unwrap_or(0), 0);
    }

    fn unencrypted(dir: &tempfile::TempDir) -> SqliteStore {
        SqliteStore::from_connection(
            crate::db::open_connection(&db(dir), OpenFlags::default()).unwrap(),
        )
        .unwrap()
    }

    #[test]
    fn the_database_file_holds_no_plaintext() {
        let dir = tempfile::tempdir().unwrap();
        let k = key("db-key");
        let gid = populate(SqliteStore::open(&db(&dir), &k).unwrap());
        let bytes = dir_bytes(dir.path());
        assert!(bytes.len() > 4096, "the store was written");
        for m in markers(&gid) {
            assert!(!contains(&bytes, &m), "plaintext marker {m:?} on disk");
        }
        // The state is all there under the right key.
        let clock = Arc::new(FakeClock::default());
        let b = client(
            SqliteStore::open(&db(&dir), &k).unwrap(),
            "storage-b",
            &clock,
        );
        assert!(b.load_group(&gid).unwrap().is_some());
    }

    #[test]
    fn the_markers_do_show_up_in_an_unencrypted_file() {
        // Control for the test above: the same scenario on plain SQLite
        // connections leaves the markers on disk.
        let dir = tempfile::tempdir().unwrap();
        let gid = populate(unencrypted(&dir));
        let bytes = dir_bytes(dir.path());
        assert!(contains(&bytes, b"SQLite format 3"));
        assert!(contains(&bytes, b"agentconnect_records"));
        assert!(contains(&bytes, &json_id(&gid)));
    }

    #[test]
    fn a_wrong_key_fails_cleanly() {
        let dir = tempfile::tempdir().unwrap();
        populate(SqliteStore::open(&db(&dir), &key("right")).unwrap());
        assert_eq!(
            SqliteStore::open(&db(&dir), &key("wrong")).err(),
            Some(Error::StorageKey)
        );
        assert_eq!(
            SqliteStore::rekey(&db(&dir), &key("wrong"), &key("new")).err(),
            Some(Error::StorageKey)
        );
        // The failed attempts changed nothing.
        assert!(SqliteStore::open(&db(&dir), &key("right")).is_ok());
    }

    #[test]
    fn a_missing_key_fails_cleanly() {
        let dir = tempfile::tempdir().unwrap();
        populate(SqliteStore::open(&db(&dir), &key("right")).unwrap());
        // A reader that applies no key sees no database.
        let plain = crate::db::open_connection(&db(&dir), OpenFlags::default()).unwrap();
        let err = plain
            .query_row("SELECT count(*) FROM sqlite_master", (), |r| {
                r.get::<_, i64>(0)
            })
            .unwrap_err();
        assert_eq!(keyed_err(err), Error::StorageKey);
    }

    #[test]
    fn an_unencrypted_file_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        populate(unencrypted(&dir));
        assert_eq!(
            SqliteStore::open(&db(&dir), &key("any")).err(),
            Some(Error::StorageKey)
        );
    }

    #[test]
    fn rekey_moves_the_store_to_the_new_key() {
        let dir = tempfile::tempdir().unwrap();
        let (old, new) = (key("old"), key("new"));
        let gid = populate(SqliteStore::open(&db(&dir), &old).unwrap());
        SqliteStore::rekey(&db(&dir), &old, &new).unwrap();
        assert_eq!(
            SqliteStore::open(&db(&dir), &old).err(),
            Some(Error::StorageKey)
        );
        let clock = Arc::new(FakeClock::default());
        let b = client(
            SqliteStore::open(&db(&dir), &new).unwrap(),
            "storage-b",
            &clock,
        );
        assert!(b.load_group(&gid).unwrap().is_some());
        drop(b);
        let bytes = dir_bytes(dir.path());
        for m in markers(&gid) {
            assert!(!contains(&bytes, &m), "plaintext marker {m:?} after rekey");
        }
    }

    #[test]
    fn rekey_needs_an_existing_store() {
        let dir = tempfile::tempdir().unwrap();
        assert!(matches!(
            SqliteStore::rekey(&db(&dir), &key("a"), &key("b")),
            Err(Error::Storage(_))
        ));
    }

    #[test]
    fn other_sqlite_errors_stay_storage_errors() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir(db(&dir)).unwrap();
        assert!(matches!(
            SqliteStore::open(&db(&dir), &key("a")),
            Err(Error::Storage(_))
        ));
    }

    /// One test type that stands in for every OpenMLS storage key and entity.
    #[derive(Clone, Debug, PartialEq, serde::Serialize, serde::Deserialize)]
    struct T(Vec<u8>);

    impl openmls_traits::storage::Key<V> for T {}
    impl openmls_traits::storage::Entity<V> for T {}
    macro_rules! storable {
        ($($t:ident),*) => { $(impl traits::$t<V> for T {})* };
    }
    storable!(
        GroupId,
        SignaturePublicKey,
        HashReference,
        PskId,
        EncryptionKey,
        EpochKey,
        QueuedProposal,
        TreeSync,
        GroupContext,
        InterimTranscriptHash,
        ConfirmationTag,
        SignatureKeyPair,
        PskBundle,
        HpkeKeyPair,
        GroupState,
        GroupEpochSecrets,
        LeafNodeIndex,
        MessageSecrets,
        ResumptionPskStore,
        KeyPackage,
        MlsGroupJoinConfig,
        LeafNode,
        ProposalRef
    );

    #[test]
    fn every_storage_call_reaches_the_shared_connection() {
        // The delegating provider writes through to OpenMLS's own SQLite
        // provider over the one connection: what one writes, the other
        // reads, and a rolled-back transaction undoes it.
        use sealed::Backend as _;
        let store = SqliteStore::open_in_memory().unwrap();
        let s = store.inner();
        let (k, v) = (T(b"key".to_vec()), T(b"value".to_vec()));
        store.begin().unwrap();
        s.write_tree(&k, &v).unwrap();
        store.rollback().unwrap();
        assert_eq!(s.tree::<T, T>(&k).unwrap(), None);
        s.write_tree(&k, &v).unwrap();
        assert_eq!(
            SqliteStorageProvider::<JsonCodec, &Connection>::new(&store.mls.conn)
                .tree::<T, T>(&k)
                .unwrap(),
            Some(v.clone())
        );
    }

    /// Writes one value through every setter of the delegating provider.
    fn write_everything(s: &SqliteMls, k: &T, v: &T) {
        s.write_mls_join_config::<T, T>(k, v).unwrap();
        s.append_own_leaf_node::<T, T>(k, v).unwrap();
        s.queue_proposal::<T, T, T>(k, k, v).unwrap();
        s.write_tree::<T, T>(k, v).unwrap();
        s.write_interim_transcript_hash::<T, T>(k, v).unwrap();
        s.write_context::<T, T>(k, v).unwrap();
        s.write_confirmation_tag::<T, T>(k, v).unwrap();
        s.write_group_state::<T, T>(k, v).unwrap();
        s.write_message_secrets::<T, T>(k, v).unwrap();
        s.write_resumption_psk_store::<T, T>(k, v).unwrap();
        s.write_own_leaf_index::<T, T>(k, v).unwrap();
        s.write_group_epoch_secrets::<T, T>(k, v).unwrap();
        s.write_signature_key_pair::<T, T>(k, v).unwrap();
        s.write_encryption_key_pair::<T, T>(k, v).unwrap();
        s.write_encryption_epoch_key_pairs::<T, T, T>(k, k, 0, std::slice::from_ref(v))
            .unwrap();
        s.write_key_package::<T, T>(k, v).unwrap();
        s.write_psk::<T, T>(k, v).unwrap();
    }

    /// What every getter of the delegating provider returns for `k`, by
    /// getter name.
    fn read_everything(s: &SqliteMls, k: &T) -> Vec<(&'static str, Vec<T>)> {
        let one = |v: Option<T>| v.into_iter().collect::<Vec<_>>();
        vec![
            (
                "mls_group_join_config",
                one(s.mls_group_join_config::<T, T>(k).unwrap()),
            ),
            ("own_leaf_nodes", s.own_leaf_nodes::<T, T>(k).unwrap()),
            (
                "queued_proposal_refs",
                s.queued_proposal_refs::<T, T>(k).unwrap(),
            ),
            (
                "queued_proposals",
                s.queued_proposals::<T, T, T>(k)
                    .unwrap()
                    .into_iter()
                    .flat_map(|(r, p)| [r, p])
                    .collect(),
            ),
            ("tree", one(s.tree::<T, T>(k).unwrap())),
            ("group_context", one(s.group_context::<T, T>(k).unwrap())),
            (
                "interim_transcript_hash",
                one(s.interim_transcript_hash::<T, T>(k).unwrap()),
            ),
            (
                "confirmation_tag",
                one(s.confirmation_tag::<T, T>(k).unwrap()),
            ),
            ("group_state", one(s.group_state::<T, T>(k).unwrap())),
            (
                "message_secrets",
                one(s.message_secrets::<T, T>(k).unwrap()),
            ),
            (
                "resumption_psk_store",
                one(s.resumption_psk_store::<T, T>(k).unwrap()),
            ),
            ("own_leaf_index", one(s.own_leaf_index::<T, T>(k).unwrap())),
            (
                "group_epoch_secrets",
                one(s.group_epoch_secrets::<T, T>(k).unwrap()),
            ),
            (
                "signature_key_pair",
                one(s.signature_key_pair::<T, T>(k).unwrap()),
            ),
            (
                "encryption_key_pair",
                one(s.encryption_key_pair::<T, T>(k).unwrap()),
            ),
            (
                "encryption_epoch_key_pairs",
                s.encryption_epoch_key_pairs::<T, T, T>(k, k, 0).unwrap(),
            ),
            ("key_package", one(s.key_package::<T, T>(k).unwrap())),
            ("psk", one(s.psk::<T, T>(k).unwrap())),
        ]
    }

    #[test]
    fn every_value_written_reads_back() {
        let store = SqliteStore::open_in_memory().unwrap();
        let s = &store.mls;
        let (k, v) = (T(b"key".to_vec()), T(b"value".to_vec()));
        write_everything(s, &k, &v);
        for (getter, got) in read_everything(s, &k) {
            let want = if getter == "queued_proposal_refs" {
                vec![k.clone()]
            } else if getter == "queued_proposals" {
                vec![k.clone(), v.clone()]
            } else {
                vec![v.clone()]
            };
            assert_eq!(got, want, "{getter}");
        }
        // Another key reads nothing.
        let other = T(b"other".to_vec());
        for (getter, got) in read_everything(s, &other) {
            assert!(got.is_empty(), "{getter} for another key");
        }
    }

    /// Every delete and remove of the delegating provider, with the getters
    /// that must read nothing after it.
    const REMOVALS: [(&str, &[&str]); 19] = [
        (
            "remove_proposal",
            &["queued_proposal_refs", "queued_proposals"],
        ),
        (
            "clear_proposal_queue",
            &["queued_proposal_refs", "queued_proposals"],
        ),
        ("delete_own_leaf_nodes", &["own_leaf_nodes"]),
        ("delete_group_config", &["mls_group_join_config"]),
        ("delete_tree", &["tree"]),
        ("delete_confirmation_tag", &["confirmation_tag"]),
        ("delete_group_state", &["group_state"]),
        ("delete_context", &["group_context"]),
        (
            "delete_interim_transcript_hash",
            &["interim_transcript_hash"],
        ),
        ("delete_message_secrets", &["message_secrets"]),
        (
            "delete_all_resumption_psk_secrets",
            &["resumption_psk_store"],
        ),
        ("delete_own_leaf_index", &["own_leaf_index"]),
        ("delete_group_epoch_secrets", &["group_epoch_secrets"]),
        ("delete_signature_key_pair", &["signature_key_pair"]),
        ("delete_encryption_key_pair", &["encryption_key_pair"]),
        (
            "delete_encryption_epoch_key_pairs",
            &["encryption_epoch_key_pairs"],
        ),
        ("delete_key_package", &["key_package"]),
        ("delete_psk", &["psk"]),
        // A delete for another key removes nothing.
        ("delete_tree (other key)", &[]),
    ];

    /// Runs the removal `name` of [`REMOVALS`] for `k`.
    fn remove(s: &SqliteMls, k: &T, name: &str) {
        match name {
            "remove_proposal" => s.remove_proposal::<T, T>(k, k),
            "clear_proposal_queue" => s.clear_proposal_queue::<T, T>(k),
            "delete_own_leaf_nodes" => s.delete_own_leaf_nodes::<T>(k),
            "delete_group_config" => s.delete_group_config::<T>(k),
            "delete_tree" => s.delete_tree::<T>(k),
            "delete_confirmation_tag" => s.delete_confirmation_tag::<T>(k),
            "delete_group_state" => s.delete_group_state::<T>(k),
            "delete_context" => s.delete_context::<T>(k),
            "delete_interim_transcript_hash" => s.delete_interim_transcript_hash::<T>(k),
            "delete_message_secrets" => s.delete_message_secrets::<T>(k),
            "delete_all_resumption_psk_secrets" => s.delete_all_resumption_psk_secrets::<T>(k),
            "delete_own_leaf_index" => s.delete_own_leaf_index::<T>(k),
            "delete_group_epoch_secrets" => s.delete_group_epoch_secrets::<T>(k),
            "delete_signature_key_pair" => s.delete_signature_key_pair::<T>(k),
            "delete_encryption_key_pair" => s.delete_encryption_key_pair::<T>(k),
            "delete_encryption_epoch_key_pairs" => {
                s.delete_encryption_epoch_key_pairs::<T, T>(k, k, 0)
            }
            "delete_key_package" => s.delete_key_package::<T>(k),
            "delete_psk" => s.delete_psk::<T>(k),
            "delete_tree (other key)" => s.delete_tree::<T>(&T(b"other".to_vec())),
            _ => unreachable!("{name}"),
        }
        .unwrap();
    }

    #[test]
    fn every_delete_and_remove_removes() {
        // Forward secrecy depends on these: OpenMLS deletes the previous
        // epoch's keys, used KeyPackages and a left group's secrets
        // through them, so each must really remove its row.
        let store = SqliteStore::open_in_memory().unwrap();
        let s = &store.mls;
        let (k, v) = (T(b"key".to_vec()), T(b"value".to_vec()));
        for (name, gone) in REMOVALS {
            write_everything(s, &k, &v);
            remove(s, &k, name);
            for (getter, got) in read_everything(s, &k) {
                assert_eq!(
                    got.is_empty(),
                    gone.contains(&getter),
                    "{name}: {getter} = {got:?}"
                );
            }
        }
    }

    #[test]
    fn a_sqlite_store_prints_as_its_name() {
        let store = SqliteStore::open_in_memory().unwrap();
        assert_eq!(format!("{store:?}"), "SqliteStore");
    }

    #[test]
    fn db_keys_are_32_bytes_and_never_printed() {
        let k = key("k");
        assert_eq!(
            DbKey::from_bytes(k.as_bytes()).unwrap().as_bytes(),
            k.as_bytes()
        );
        assert_eq!(
            DbKey::from_bytes(&k.as_bytes()[..31]).err(),
            Some(Error::Malformed("database key (must be 32 bytes)"))
        );
        assert!(DbKey::from_bytes(&[0u8; 33]).is_err());
        assert_eq!(format!("{k:?}"), "DbKey(..)");
        let sql = k.pragma("key");
        assert!(sql.starts_with("PRAGMA key = \"x'"));
        assert_eq!(sql.len(), "PRAGMA key = \"x''\";".len() + 64);
        assert!(sql.contains(&format!("{:02X}", k.as_bytes()[0])));
        assert_ne!(key("k2").as_bytes(), k.as_bytes());
    }

    fn rows(store: &SqliteStore, table: &str) -> i64 {
        store
            .unchecked_conn()
            .query_row(&format!("SELECT count(*) FROM {table}"), (), |r| r.get(0))
            .unwrap()
    }

    /// Every table OpenMLS keeps state in.
    const MLS_TABLES: [&str; 8] = [
        "openmls_encryption_keys",
        "openmls_epoch_keys_pairs",
        "openmls_group_data",
        "openmls_key_packages",
        "openmls_own_leaf_nodes",
        "openmls_proposals",
        "openmls_psks",
        "openmls_signature_keys",
    ];

    #[test]
    fn old_keys_and_a_left_groups_secrets_leave_the_store() {
        // Forward secrecy through OpenMLS on the SQLite store: the used
        // KeyPackage, each previous epoch's keys, an update's fresh leaf key
        // and, once the group is deleted, all of its state are gone.
        use crate::group::Event;
        let clock = Arc::new(FakeClock::default());
        let a = client(MemoryStore::new(), "fs-a", &clock);
        let b = client(SqliteStore::open_in_memory().unwrap(), "fs-b", &clock);
        let bs = b.store_for_testing();
        let mut ga = a.create_group("g", "p").unwrap();
        let inv = Invite::create(a.rng(), a.clock(), "r.example", Duration::from_secs(60)).unwrap();
        let req = b.create_join_request(inv.secret(), "b").unwrap();
        assert_eq!(rows(bs, "openmls_key_packages"), 1);
        let v = a.verify_join_request(&req, &inv, &req.mailbox_id).unwrap();
        let out = ga.add_member(&a, &v, &inv, true).unwrap();
        ga.confirm_pending_commit(&a, &out.msg_id).unwrap();
        let meta = InviteMeta::expected(inv.secret().id(), "g", "p");
        let mut gb = b
            .join_from_wrapped_welcome(inv.secret(), &meta, out.welcome.as_ref().unwrap())
            .unwrap();
        assert_eq!(rows(bs, "openmls_key_packages"), 0, "the used KeyPackage");
        assert_eq!(rows(bs, "openmls_epoch_keys_pairs"), 1);

        // A's updates move the epoch: B keeps only the current epoch's keys.
        for _ in 0..3 {
            let up = ga.update(&a).unwrap();
            ga.confirm_pending_commit(&a, &up.msg_id).unwrap();
            assert!(matches!(
                gb.process(&b, &up.commit).unwrap(),
                Event::Commit(_)
            ));
            assert_eq!(gb.epoch(), ga.epoch());
            assert_eq!(
                rows(bs, "openmls_epoch_keys_pairs"),
                1,
                "epoch {}",
                gb.epoch()
            );
        }

        // B's own update: afterwards only the new epoch's keys are stored.
        let up = gb.update(&b).unwrap();
        gb.confirm_pending_commit(&b, &up.msg_id).unwrap();
        assert_eq!(
            rows(bs, "openmls_encryption_keys"),
            0,
            "the update's leaf key"
        );
        assert_eq!(rows(bs, "openmls_epoch_keys_pairs"), 1);
        assert!(matches!(
            ga.process(&a, &up.commit).unwrap(),
            Event::Commit(_)
        ));

        // A stored proposal doesn't outlive its epoch: a commit that doesn't
        // carry it drops it.
        gb.propose_leave(&b).unwrap();
        assert!(rows(bs, "openmls_proposals") > 0);
        let up = ga.update(&a).unwrap();
        ga.confirm_pending_commit(&a, &up.msg_id).unwrap();
        assert!(matches!(
            gb.process(&b, &up.commit).unwrap(),
            Event::Commit(_)
        ));
        assert_eq!(rows(bs, "openmls_proposals"), 0);

        // B leaves; once removed it deletes the group, and every row of it
        // goes, the leave proposal B still holds included.
        let leave = gb.propose_leave(&b).unwrap();
        assert!(matches!(
            ga.process(&a, &leave).unwrap(),
            Event::LeaveProposed(_)
        ));
        let rm = ga.commit_pending_proposals(&a).unwrap();
        ga.confirm_pending_commit(&a, &rm.msg_id).unwrap();
        assert!(matches!(
            gb.process(&b, &rm.commit).unwrap(),
            Event::Removed(_)
        ));
        assert!(rows(bs, "openmls_group_data") > 0);
        let gid = gb.group_id().to_vec();
        gb.delete(&b).unwrap();
        for table in MLS_TABLES {
            assert_eq!(rows(bs, table), 0, "{table} after the group is deleted");
        }
        assert!(b.load_group(&gid).unwrap().is_none());
    }

    // SR-61: deleting a group deletes all of its key material.

    /// How a group ends for B before B deletes it.
    #[derive(Clone, Copy, Debug)]
    enum End {
        /// Still a member, as when it's the sole member or the last one.
        Active,
        /// Its leave is pending, as when nobody committed it in time.
        LeavePending,
        /// Another member removed it.
        RemovedByOther,
        /// It proposed a leave and another member committed it.
        LeaveCommitted,
    }

    /// B joins A's group `name` through an invite.
    fn join<S: Store, T: Store>(
        a: &Client<S>,
        ga: &mut crate::group::Group,
        b: &Client<T>,
        name: &str,
    ) -> crate::group::Group {
        let inv = Invite::create(a.rng(), a.clock(), "r.example", Duration::from_secs(60)).unwrap();
        let req = b.create_join_request(inv.secret(), "b").unwrap();
        let v = a.verify_join_request(&req, &inv, &req.mailbox_id).unwrap();
        let out = ga.add_member(a, &v, &inv, true).unwrap();
        ga.confirm_pending_commit(a, &out.msg_id).unwrap();
        let meta = InviteMeta::expected(inv.secret().id(), name, "p");
        b.join_from_wrapped_welcome(inv.secret(), &meta, out.welcome.as_ref().unwrap())
            .unwrap()
    }

    /// A commits an update and B processes it.
    fn epoch_moves<S: Store, T: Store>(
        a: &Client<S>,
        ga: &mut crate::group::Group,
        b: &Client<T>,
        gb: &mut crate::group::Group,
    ) {
        let up = ga.update(a).unwrap();
        ga.confirm_pending_commit(a, &up.msg_id).unwrap();
        assert!(matches!(
            gb.process(b, &up.commit).unwrap(),
            crate::group::Event::Commit(_)
        ));
    }

    /// B joins a group of A's, the epoch moves and the group ends for
    /// B as `end` says. Returns B's group.
    fn ended<S: Store, T: Store>(a: &Client<S>, b: &Client<T>, end: End) -> crate::group::Group {
        use crate::group::Event;
        let mut ga = a.create_group("g", "p").unwrap();
        let mut gb = join(a, &mut ga, b, "g");
        epoch_moves(a, &mut ga, b, &mut gb);
        let rm = match end {
            End::Active => return gb,
            End::LeavePending => {
                gb.propose_leave(b).unwrap();
                return gb;
            }
            End::RemovedByOther => ga.remove(a, b.instance().identity()).unwrap(),
            End::LeaveCommitted => {
                let leave = gb.propose_leave(b).unwrap();
                assert!(matches!(
                    ga.process(a, &leave).unwrap(),
                    Event::LeaveProposed(_)
                ));
                ga.commit_pending_proposals(a).unwrap()
            }
        };
        ga.confirm_pending_commit(a, &rm.msg_id).unwrap();
        assert!(matches!(
            gb.process(b, &rm.commit).unwrap(),
            Event::Removed(_)
        ));
        gb
    }

    /// Byte strings that give a group id away: raw, as OpenMLS keys it
    /// (JSON) and as the JSON numbers inside any serialised value.
    fn id_forms(group_id: &[u8]) -> Vec<Vec<u8>> {
        vec![
            group_id.to_vec(),
            mls_group_key(group_id).unwrap(),
            json_id(group_id),
        ]
    }

    /// Every `table.column` of the SQLite store with a value that contains
    /// the group id in one of its forms.
    fn sqlite_references(store: &SqliteStore, group_id: &[u8]) -> Vec<String> {
        let conn = store.unchecked_conn();
        let columns: Vec<(String, String)> = conn
            .prepare(
                "SELECT m.name, c.name FROM sqlite_master m, pragma_table_info(m.name) c \
                 WHERE m.type = 'table'",
            )
            .unwrap()
            .query_map((), |r| Ok((r.get(0)?, r.get(1)?)))
            .unwrap()
            .collect::<rusqlite::Result<_>>()
            .unwrap();
        assert!(columns.len() > 20, "the schema is there");
        let mut found = Vec::new();
        for (table, column) in columns {
            for form in id_forms(group_id) {
                let n: i64 = conn
                    .query_row(
                        &format!(
                            "SELECT count(*) FROM \"{table}\" \
                             WHERE instr(CAST(\"{column}\" AS BLOB), ?1) > 0"
                        ),
                        (&form,),
                        |r| r.get(0),
                    )
                    .unwrap();
                if n > 0 {
                    found.push(format!("{table}.{column}"));
                }
            }
        }
        found
    }

    /// Every memory store entry whose key or value contains the group id in
    /// one of its forms.
    fn memory_references(store: &MemoryStore, group_id: &[u8]) -> usize {
        let forms = id_forms(group_id);
        let has = |bytes: &[u8]| forms.iter().any(|f| contains(bytes, f));
        let mls = store.mls.values.read().unwrap();
        let records = store.records.lock().unwrap();
        mls.iter()
            .chain(records.iter())
            .filter(|(k, v)| has(k) || has(v))
            .count()
            + store
                .journal
                .lock()
                .unwrap()
                .values()
                .filter(|r| r.group_id == group_id)
                .count()
    }

    #[test]
    fn a_removed_member_keeps_no_key_pairs_of_the_group() {
        // The SR-61 reproduction: OpenMLS's delete left the key pairs of the
        // epoch before the removal.
        let clock = Arc::new(FakeClock::default());
        let a = client(MemoryStore::new(), "sr61-a", &clock);
        let b = client(SqliteStore::open_in_memory().unwrap(), "sr61-b", &clock);
        let gb = ended(&a, &b, End::RemovedByOther);
        assert_eq!(rows(b.store_for_testing(), "openmls_epoch_keys_pairs"), 1);
        gb.delete(&b).unwrap();
        assert_eq!(rows(b.store_for_testing(), "openmls_epoch_keys_pairs"), 0);
    }

    /// Deletes B's group after `end` on SQLite: no row of any table
    /// references the group, and OpenMLS's tables are empty.
    fn deleted_on_sqlite(end: End) {
        let clock = Arc::new(FakeClock::default());
        let a = client(MemoryStore::new(), &format!("ref-a-{end:?}"), &clock);
        let b = client(
            SqliteStore::open_in_memory().unwrap(),
            &format!("ref-b-{end:?}"),
            &clock,
        );
        let gb = ended(&a, &b, end);
        let gid = gb.group_id().to_vec();
        assert_ne!(
            sqlite_references(b.store_for_testing(), &gid),
            Vec::<String>::new()
        );
        gb.delete(&b).unwrap();
        assert_eq!(
            sqlite_references(b.store_for_testing(), &gid),
            Vec::<String>::new()
        );
        for table in MLS_TABLES {
            assert_eq!(rows(b.store_for_testing(), table), 0, "{table}");
        }
        assert!(b.load_group(&gid).unwrap().is_none());
    }

    /// The same on the memory store: no entry references the group.
    fn deleted_in_memory(end: End) {
        let clock = Arc::new(FakeClock::default());
        let a = client(MemoryStore::new(), &format!("mref-a-{end:?}"), &clock);
        let b = client(MemoryStore::new(), &format!("mref-b-{end:?}"), &clock);
        let gb = ended(&a, &b, end);
        let gid = gb.group_id().to_vec();
        assert!(memory_references(b.store_for_testing(), &gid) > 0);
        gb.delete(&b).unwrap();
        assert_eq!(memory_references(b.store_for_testing(), &gid), 0);
    }

    #[test]
    fn deleting_a_group_keeps_the_others() {
        // Deleting one group's rows takes nothing of another group or of an
        // unused KeyPackage, on either store.
        fn check<T: Store>(b: &Client<T>, a: &Client<MemoryStore>, count: impl Fn(&T) -> usize) {
            let mut live_a = a.create_group("live", "p").unwrap();
            let mut live_b = join(a, &mut live_a, b, "live");
            let gone = ended(a, b, End::RemovedByOther);
            let inv =
                Invite::create(a.rng(), a.clock(), "r.example", Duration::from_secs(60)).unwrap();
            b.create_join_request(inv.secret(), "b").unwrap();
            let before = count(b.store_for_testing());
            gone.delete(b).unwrap();
            let after = count(b.store_for_testing());
            assert!(after > 0 && after < before, "{before} -> {after}");
            epoch_moves(a, &mut live_a, b, &mut live_b);
            assert_eq!(live_b.epoch(), live_a.epoch());
        }
        let clock = Arc::new(FakeClock::default());
        let a = client(MemoryStore::new(), "keep-a", &clock);
        let b = client(MemoryStore::new(), "keep-b", &clock);
        check(&b, &a, MemoryStore::mls_value_count);
        let a = client(MemoryStore::new(), "keep-sql-a", &clock);
        let b = client(SqliteStore::open_in_memory().unwrap(), "keep-sql-b", &clock);
        check(&b, &a, |s| {
            usize::try_from(rows(s, "openmls_key_packages") + rows(s, "openmls_group_data"))
                .unwrap()
        });
        assert_eq!(rows(b.store_for_testing(), "openmls_key_packages"), 1);
    }

    #[test]
    fn deleting_an_active_group_leaves_no_row_that_references_it() {
        deleted_on_sqlite(End::Active);
        deleted_in_memory(End::Active);
    }

    #[test]
    fn deleting_a_group_with_a_pending_leave_leaves_no_row_that_references_it() {
        deleted_on_sqlite(End::LeavePending);
        deleted_in_memory(End::LeavePending);
    }

    #[test]
    fn deleting_a_group_one_was_removed_from_leaves_no_row_that_references_it() {
        deleted_on_sqlite(End::RemovedByOther);
        deleted_in_memory(End::RemovedByOther);
    }

    #[test]
    fn deleting_a_group_one_left_leaves_no_row_that_references_it() {
        deleted_on_sqlite(End::LeaveCommitted);
        deleted_in_memory(End::LeaveCommitted);
    }

    #[test]
    fn opening_a_store_sweeps_key_pairs_an_old_delete_left() {
        // A store written before the SR-61 fix: a removed member deleted the
        // group the old way. Opening it deletes the orphaned key pairs and
        // nothing of a group that is still there.
        let dir = tempfile::tempdir().unwrap();
        let k = key("sweep");
        let clock = Arc::new(FakeClock::default());
        let a = client(MemoryStore::new(), "sweep-a", &clock);
        let b = client(SqliteStore::open(&db(&dir), &k).unwrap(), "sweep-b", &clock);
        let mut live_a = a.create_group("live", "p").unwrap();
        let live_b = join(&a, &mut live_a, &b, "live");
        let live_id = live_b.group_id().to_vec();
        let gone = ended(&a, &b, End::RemovedByOther);
        let gone_id = gone.group_id().to_vec();
        gone.delete_before_sr61_for_testing(&b).unwrap();
        assert_eq!(rows(b.store_for_testing(), "openmls_epoch_keys_pairs"), 2);
        assert_ne!(
            sqlite_references(b.store_for_testing(), &gone_id),
            Vec::<String>::new()
        );
        drop((b, live_b));

        let b = client(SqliteStore::open(&db(&dir), &k).unwrap(), "sweep-b", &clock);
        assert_eq!(rows(b.store_for_testing(), "openmls_epoch_keys_pairs"), 1);
        assert_eq!(
            sqlite_references(b.store_for_testing(), &gone_id),
            Vec::<String>::new()
        );
        // The live group's keys are intact: B processes a commit whose path
        // is encrypted to them.
        let mut live_b = b.load_group(&live_id).unwrap().unwrap();
        epoch_moves(&a, &mut live_a, &b, &mut live_b);
        assert_eq!(live_b.epoch(), live_a.epoch());
    }

    /// Rounds of a rollback that leave SQLCipher's wrong page 1 (see
    /// [`drop_cached_pages`]) most likely: about one in 5,000 does. The
    /// bytes come from OpenSSL's generator, which no test seeds: with the
    /// fix every run passes, and without it few do. Each of the four parts of
    /// a test ([`in_parts`]) makes this many.
    const ROLLBACKS: u32 = 5_000;

    /// `$test` in four parts, so that none takes long.
    macro_rules! in_parts {
        ($test:ident) => {
            mod $test {
                #[test]
                fn a() {
                    super::$test();
                }

                #[test]
                fn b() {
                    super::$test();
                }

                #[test]
                fn c() {
                    super::$test();
                }

                #[test]
                fn d() {
                    super::$test();
                }
            }
        };
    }

    /// `store` with quick rollbacks, and the tables it lists.
    fn quick(store: SqliteStore) -> (SqliteStore, Vec<String>) {
        store
            .unchecked_conn()
            .execute_batch("PRAGMA synchronous = OFF")
            .unwrap();
        let tables = mls_group_tables(store.unchecked_conn()).unwrap();
        assert!(tables.len() > 3);
        (store, tables)
    }

    /// Regression: after a rollback the list of tables could fail as "database
    /// disk image is malformed", and a group's erase with it.
    fn a_rollback_leaves_the_schema_readable() {
        use sealed::Backend as _;
        let dir = tempfile::tempdir().unwrap();
        let store = SqliteStore::open(&db(&dir), &key("rolled-back")).unwrap();
        let (store, tables) = quick(store);
        for round in 0..ROLLBACKS {
            store.begin().unwrap();
            // New pages, so page 1 is written and rolled back.
            store.put_record(b"k", Some(&[0; 5000])).unwrap();
            store.rollback().unwrap();
            assert_eq!(
                mls_group_tables(store.unchecked_conn()).map_err(|e| e.to_string()),
                Ok(tables.clone()),
                "{round}"
            );
        }
    }
    in_parts!(a_rollback_leaves_the_schema_readable);

    /// The same for a rollback inside a transaction that then commits: page 1
    /// is in use until that ends.
    fn an_inner_rollback_leaves_the_schema_readable() {
        use sealed::Backend as _;
        let dir = tempfile::tempdir().unwrap();
        let store = SqliteStore::open(&db(&dir), &key("rolled-back")).unwrap();
        let (store, tables) = quick(store);
        for round in 0..ROLLBACKS {
            store.begin().unwrap();
            store.begin().unwrap();
            store.put_record(b"k", Some(&[0; 5000])).unwrap();
            store.rollback().unwrap();
            store.commit().unwrap();
            assert_eq!(
                mls_group_tables(store.unchecked_conn()).map_err(|e| e.to_string()),
                Ok(tables.clone()),
                "{round}"
            );
        }
    }
    in_parts!(an_inner_rollback_leaves_the_schema_readable);

    /// The same when `SQLite` rolls the whole transaction back by itself, as it
    /// may on a full disk: the savepoint is gone then. In the browser's
    /// mode, which holds the file alone: natively the lock goes with the
    /// transaction, and page 1 is read again.
    fn a_rollback_of_sqlites_own_leaves_the_schema_readable() {
        use sealed::Backend as _;
        let dir = tempfile::tempdir().unwrap();
        let path = db(&dir);
        let files = DiskFiles::default();
        let store = SqliteStore::open_in("unix", name(&path), &key("rolled-back"), &files);
        let (store, tables) = quick(store.unwrap());
        store.put_record(b"held", Some(b"v")).unwrap();
        for round in 0..ROLLBACKS {
            store.begin().unwrap();
            store.put_record(b"k", Some(&[0; 5000])).unwrap();
            let again = "INSERT OR ROLLBACK INTO agentconnect_records \
                         SELECT key, value FROM agentconnect_records WHERE key = x'68656c64'";
            store.unchecked_conn().execute(again, []).unwrap_err();
            store.rollback().unwrap();
            assert_eq!(
                mls_group_tables(store.unchecked_conn()).map_err(|e| e.to_string()),
                Ok(tables.clone()),
                "{round}"
            );
        }
    }
    in_parts!(a_rollback_of_sqlites_own_leaves_the_schema_readable);

    /// A refused step and then a group's erase and a record in
    /// one transaction: the erase must not read the schema, which is wrong
    /// until the transaction ends.
    fn an_erase_after_an_inner_rollback_leaves_the_schema_readable() {
        use sealed::Backend as _;
        let dir = tempfile::tempdir().unwrap();
        let store = SqliteStore::open(&db(&dir), &key("rolled-back")).unwrap();
        let (store, tables) = quick(store);
        for round in 0..ROLLBACKS {
            // Page 1 is only at risk once the schema was read from it.
            assert_eq!(mls_group_tables(store.unchecked_conn()).unwrap(), tables);
            let step = || -> Result<()> {
                store.begin()?;
                store.begin()?;
                store.put_record(b"k", Some(&[0; 5000]))?;
                store.rollback()?;
                store.delete_group_mls_rows(b"group")?;
                store.put_record(b"kept", Some(&round.to_be_bytes()))?;
                store.commit()
            };
            assert_eq!(step().map_err(|e| e.to_string()), Ok(()), "{round}");
        }
        let kept = store.get_record(b"kept").unwrap().unwrap();
        assert_eq!(kept, (ROLLBACKS - 1).to_be_bytes());
    }
    in_parts!(an_erase_after_an_inner_rollback_leaves_the_schema_readable);

    /// The same while a statement is still being read, which holds page 1
    /// after the rollback: the pages go at the next transaction's end.
    fn a_rollback_under_an_open_statement_leaves_the_schema_readable() {
        use sealed::Backend as _;
        let dir = tempfile::tempdir().unwrap();
        let store = SqliteStore::open(&db(&dir), &key("rolled-back")).unwrap();
        let (store, tables) = quick(store);
        store.put_record(b"a", Some(b"1")).unwrap();
        store.put_record(b"b", Some(b"2")).unwrap();
        for round in 0..ROLLBACKS {
            let sql = "SELECT value FROM agentconnect_records";
            let mut read = store.unchecked_conn().prepare_cached(sql).unwrap();
            let mut rows = read.query([]).unwrap();
            rows.next().unwrap().unwrap();
            store.begin().unwrap();
            store.put_record(b"k", Some(&[0; 5000])).unwrap();
            store.rollback().unwrap();
            assert!(store.rolled_back.get(), "the pages are still to go");
            drop(rows);
            store.begin().unwrap();
            store.commit().unwrap();
            assert!(!store.rolled_back.get(), "gone");
            assert_eq!(
                mls_group_tables(store.unchecked_conn()).map_err(|e| e.to_string()),
                Ok(tables.clone()),
                "{round}"
            );
        }
    }
    in_parts!(a_rollback_under_an_open_statement_leaves_the_schema_readable);

    /// Whether what `store` commits now is there for a fresh open.
    fn keeps_what_it_commits(store: SqliteStore, path: &Path) {
        use sealed::Backend as _;
        assert!(
            store.unchecked_conn().is_autocommit(),
            "no transaction is left open"
        );
        store.begin().unwrap();
        store.put_record(b"later", Some(b"v")).unwrap();
        store.commit().unwrap();
        drop(store);
        let again = SqliteStore::open(path, &key("rolled-back")).unwrap();
        assert_eq!(
            again.get_record(b"later").unwrap().as_deref(),
            Some(&b"v"[..])
        );
        assert_eq!(again.get_record(b"undone").unwrap(), None);
    }

    /// Regression: a transaction in which reading the schema failed (page 1
    /// read wrong, see [`drop_cached_pages`]) couldn't be rolled back to its
    /// savepoint. It stayed open, and every later step of the store failed or
    /// was lost at the next start.
    #[test]
    fn a_rollback_that_fails_ends_the_transaction() {
        use sealed::Backend as _;
        let dir = tempfile::tempdir().unwrap();
        let path = db(&dir);
        let (store, _) = quick(SqliteStore::open(&path, &key("rolled-back")).unwrap());
        // Until it happens: about once in 5,000 rounds.
        for round in 0.. {
            assert!(round < 200_000, "no page was read wrong");
            mls_group_tables(store.unchecked_conn()).unwrap();
            store.begin().unwrap();
            store.begin().unwrap();
            store.put_record(b"k", Some(&[0; 5000])).unwrap();
            store.rollback().unwrap();
            let read_wrong = mls_group_tables(store.unchecked_conn()).is_err();
            if read_wrong {
                let _ = store.put_record(b"undone", Some(b"v"));
            }
            store.rollback().unwrap();
            if read_wrong {
                break;
            }
        }
        keeps_what_it_commits(store, &path);
    }

    /// An inner step that can't be rolled back takes the whole transaction
    /// with it: what the outer one writes after it is not kept, and its commit
    /// is refused.
    #[test]
    fn an_inner_rollback_that_fails_undoes_the_whole_transaction() {
        use sealed::Backend as _;
        let dir = tempfile::tempdir().unwrap();
        let path = db(&dir);
        let store = SqliteStore::open(&path, &key("rolled-back")).unwrap();
        store.put_record(b"held", Some(b"v")).unwrap();
        for depth in [2, 3] {
            for _ in 0..depth {
                store.begin().unwrap();
            }
            store.put_record(b"undone", Some(b"v")).unwrap();
            // SQLite rolls everything back by itself.
            let again = "INSERT OR ROLLBACK INTO agentconnect_records \
                         SELECT key, value FROM agentconnect_records WHERE key = x'68656c64'";
            store.unchecked_conn().execute(again, []).unwrap_err();
            store.rollback().unwrap_err();
            store.put_record(b"undone", Some(b"v")).unwrap();
            for _ in 2..depth {
                store.commit().unwrap();
            }
            store.commit().unwrap_err();
            store.rollback().unwrap();
            assert_eq!(store.get_record(b"undone").unwrap(), None, "{depth}");
        }
        keeps_what_it_commits(store, &path);
    }

    /// What a transaction did that couldn't be undone is never read, and a
    /// write after it isn't lost with it. Until the undo works, both fail as
    /// the database does.
    #[test]
    fn what_couldnt_be_undone_is_neither_read_nor_written_to() {
        use sealed::Backend as _;

        /// Whether it saw the row that was undone.
        type Uses = fn(&SqliteStore) -> Result<bool>;

        let row = JournalRow {
            scope: b"s".to_vec(),
            key: "undone".into(),
            group_id: b"g".to_vec(),
            hash: "h".into(),
            at: 1,
            result: Some(b"r".to_vec()),
            context: None,
        };
        let uses: [(&str, Uses); 9] = [
            ("get_record", |s| Ok(s.get_record(b"undone")?.is_some())),
            ("record_keys", |s| {
                Ok(!s.record_keys(b"undone", b"undone")?.is_empty())
            }),
            ("journal_get", |s| {
                Ok(s.journal_get(b"s", "undone")?.is_some())
            }),
            ("journal_pending", |s| Ok(!s.journal_pending()?.is_empty())),
            ("put_record", |s| {
                s.put_record(b"alone", Some(b"1"))?;
                s.put_record(b"later", Some(b"v")).map(|()| false)
            }),
            ("journal_purge", |s| Ok(s.journal_purge(u64::MAX)? > 0)),
            ("journal_delete_group", |s| {
                s.journal_delete_group(b"g").map(|()| false)
            }),
            ("delete_group_mls_rows", |s| {
                s.delete_group_mls_rows(b"g").map(|()| false)
            }),
            ("begin", |s| {
                s.begin()?;
                let seen = s.get_record(b"undone")?.is_some();
                s.commit()?;
                Ok(seen)
            }),
        ];
        for (name, uses) in uses {
            let dir = tempfile::tempdir().unwrap();
            let path = db(&dir);
            let store = SqliteStore::open(&path, &key("rolled-back")).unwrap();
            store.begin().unwrap();
            store.put_record(b"undone", Some(b"v")).unwrap();
            store.journal_put(&row).unwrap();
            store
                .faults()
                .unwrap()
                .fail(UNDO, rusqlite::ffi::SQLITE_IOERR);
            store.rollback().unwrap_err();
            for _ in 0..3 {
                let refused = uses(&store).unwrap_err();
                assert!(matches!(refused, Error::Storage(_)), "{name}: {refused:?}");
            }
            assert!(
                !store.unchecked_conn().is_autocommit(),
                "{name}: still open"
            );
            store.faults().unwrap().heal();
            assert_eq!(uses(&store), Ok(false), "{name}");
            let alone = store.get_record(b"alone").unwrap();
            assert_eq!(alone.is_some(), name == "put_record");
            assert_eq!(store.journal_pending().unwrap().len(), 0, "{name}");
            keeps_what_it_commits(store, &path);
            let store = SqliteStore::open(&path, &key("rolled-back")).unwrap();
            assert_eq!(store.get_record(b"alone").unwrap(), alone, "{name}");
        }
    }

    /// A transaction someone left open is undone before the next begins.
    #[test]
    fn a_transaction_left_open_is_undone_first() {
        use sealed::Backend as _;
        let dir = tempfile::tempdir().unwrap();
        let path = db(&dir);
        let store = SqliteStore::open(&path, &key("rolled-back")).unwrap();
        let open = "BEGIN; INSERT INTO agentconnect_records (key, value) \
                    VALUES (CAST('undone' AS BLOB), x'76')";
        store.unchecked_conn().execute_batch(open).unwrap();
        store.begin().unwrap();
        store.put_record(b"kept", Some(b"v")).unwrap();
        store.commit().unwrap();
        assert!(store.get_record(b"kept").unwrap().is_some());
        keeps_what_it_commits(store, &path);
    }
}
