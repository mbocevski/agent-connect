//! A data directory the Python runtime made, opened as it is (ADR-011,
//! phase 1b): the same two files, the same keys, no data migration.
//!
//! - `mls.sqlite3` (ADR-002) is the core's: [`SqliteStore`] opens it under
//!   the keystore's `db_key`, as the Python runtime's core client does. Its
//!   OpenMLS migrations are the core's code in both runtimes, and their
//!   runner refuses a file with a migration this build doesn't have.
//! - `daemon.sqlite3` (ADR-003) is the runtime's [`SqlCipherStorage`],
//!   under the key derived from `db_key` with [`DAEMON_DB_INFO`]. The
//!   Python store owns its migrations for now, so the runtime opens only
//!   [`DAEMON_SCHEMA_VERSION`] and refuses any other.

use std::path::Path;

use agentconnect_core::db::DAEMON_DB_INFO;
use agentconnect_core::{DbKey, SqliteStore};

use crate::platform::{KeyStore, SqlCipherStorage, StorageError};

/// The MLS store's file in a data directory.
pub const MLS_DB: &str = "mls.sqlite3";
/// The runtime database's file in a data directory.
pub const DAEMON_DB: &str = "daemon.sqlite3";
/// The keystore's name for the database key.
pub const DB_KEY: &str = "db_key";
/// The daemon database's schema version this runtime reads and writes:
/// `agentconnect.store.SCHEMA_VERSION` (`testdata/store-schema.json`).
pub const DAEMON_SCHEMA_VERSION: i64 = 1;

/// Both databases of a data directory, open.
pub struct DataDir {
    /// The MLS store, for the core's client.
    pub mls: SqliteStore,
    /// The runtime's records.
    pub daemon: SqlCipherStorage,
}

impl std::fmt::Debug for DataDir {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("DataDir")
    }
}

fn backend(e: impl std::fmt::Display) -> StorageError {
    StorageError::Backend(e.to_string())
}

impl DataDir {
    /// Opens the data directory `dir` with the keys in `keys`. The daemon
    /// database's version is checked first, so a refused directory is left
    /// as it was.
    ///
    /// # Errors
    ///
    /// - [`StorageError::UnknownSchema`] if `daemon.sqlite3` isn't at
    ///   [`DAEMON_SCHEMA_VERSION`] (0: a file the Python store hasn't opened
    ///   since it began recording the version).
    /// - [`StorageError::WrongKey`] if `db_key` doesn't open the files.
    /// - [`StorageError::Backend`] if a file or the key is missing, or the
    ///   MLS store's migrations refuse the file.
    pub fn open(dir: &Path, keys: &dyn KeyStore) -> Result<Self, StorageError> {
        let raw = keys.get(DB_KEY).map_err(backend)?.ok_or_else(|| {
            StorageError::Backend("the database key is missing from the keystore".into())
        })?;
        let root = DbKey::from_bytes(&raw).map_err(backend)?;
        let daemon = SqlCipherStorage::open(&dir.join(DAEMON_DB), &root.derive(DAEMON_DB_INFO))?;
        let found = daemon.schema_version()?;
        if found != DAEMON_SCHEMA_VERSION {
            return Err(StorageError::UnknownSchema {
                found,
                known: DAEMON_SCHEMA_VERSION,
            });
        }
        let mls_path = dir.join(MLS_DB);
        if !mls_path.is_file() {
            return Err(StorageError::Backend(format!(
                "no database at {}",
                mls_path.display()
            )));
        }
        let mls = SqliteStore::open(&mls_path, &root).map_err(|e| match e {
            agentconnect_core::Error::StorageKey => StorageError::WrongKey,
            other => backend(other),
        })?;
        Ok(Self { mls, daemon })
    }
}
