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
use std::fmt::Write as _;
use std::sync::Mutex;

use hkdf::Hkdf;
use openmls_libcrux_crypto::CryptoProvider;
use openmls_memory_storage::MemoryStorage;
use openmls_traits::OpenMlsProvider;
use openmls_traits::storage::{CURRENT_VERSION, StorageProvider, traits};
use sha2::Sha256;
use zeroize::Zeroizing;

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
    #[derive(Clone, Debug, PartialEq, Eq)]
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

    /// The OpenMLS storage behind a [`super::Store`], plus `core`'s own
    /// key-value records, the journal and transactions.
    pub trait Backend {
        /// The OpenMLS storage provider.
        type Inner: openmls::storage::StorageProvider;
        /// Borrows it.
        fn inner(&self) -> &Self::Inner;
        /// Reads one of `core`'s records.
        fn get_record(&self, key: &[u8]) -> crate::Result<Option<Vec<u8>>>;
        /// Writes (`Some`) or deletes (`None`) one of `core`'s records.
        fn put_record(&self, key: &[u8], value: Option<&[u8]>) -> crate::Result<()>;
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

/// A storage backend for MLS state. Implemented by [`MemoryStore`] (tests)
/// and [`SqliteStore`] (daemons).
pub trait Store: sealed::Backend + Send {}

/// In-memory storage, for tests. A transaction snapshots the whole store
/// and a rollback restores it.
#[derive(Debug, Default)]
pub struct MemoryStore {
    mls: MemoryStorage,
    records: Mutex<HashMap<Vec<u8>, Vec<u8>>>,
    journal: Mutex<BTreeMap<(Vec<u8>, String), JournalRow>>,
    snapshots: Mutex<Vec<Snapshot>>,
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


/// libcrux crypto + [`Rng`] + a [`Store`].
pub(crate) struct Provider<S: Store> {
    crypto: CryptoProvider,
    rand: Rng,
    store: S,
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
