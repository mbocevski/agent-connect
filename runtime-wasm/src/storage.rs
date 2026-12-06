//! The browser's storage (ADR-011 phase 4a): both databases of a data
//! directory, `daemon.sqlite3` and `mls.sqlite3`, as SQLCipher files in a
//! SQLite VFS. In a browser that VFS is OPFS's SAH pool, which runs in a
//! dedicated worker only ([`install_opfs`]). Node's tests use SQLite's
//! memory VFS, whose file manager can only be reached unsafely, so there
//! they cover the daemon database and the refusals, and the browser tests
//! the rest.
//!
//! They are the native files, opened as natively: the same SQLCipher
//! format and keys (the daemon database's derived from the MLS store's), the
//! daemon schema made or migrated by `store::schema::prepare`, a file at a
//! newer version refused untouched, and OpenMLS's migrations guarded by a
//! copy. What differs is the VFS's: each database has one connection, held
//! alone, with a rollback journal instead of WAL.
//!
//! The databases open through the browser host
//! ([`crate::host::BrowserHost::data_dir`]), once the keystore's writes are
//! durable, and only after the browser's randomness source is checked
//! again: SQLCipher seeds its salts and IVs from it.

use std::fmt::Display;

use agentconnect_core::db::DAEMON_DB_INFO;
use agentconnect_core::{DbKey, SqliteStore, VfsFiles};
use agentconnect_runtime::identity::DB_KEY;
use agentconnect_runtime::platform::{KeyStore, SqlCipherStorage, StorageError};
use agentconnect_runtime::store::schema;
use sqlite_wasm_rs::vfs::VfsFilesManager;
use sqlite_wasm_rs::vfs::transfer::DbTransfer;

use crate::keystore::check_randomness;

/// The MLS store's file, as natively.
pub const MLS_DB: &str = "mls.sqlite3";
/// The runtime database's file, as natively.
pub const DAEMON_DB: &str = "daemon.sqlite3";
/// The SQLite VFS of OPFS's SAH pool.
pub const OPFS_VFS: &str = "opfs-sahpool";
/// SQLite's memory VFS: nothing is kept (Node's tests).
pub const MEMORY_VFS: &str = "memvfs";

fn backend(e: impl Display) -> StorageError {
    StorageError::Backend(e.to_string())
}

fn files_err(e: impl Display) -> agentconnect_core::Error {
    agentconnect_core::Error::Storage(e.to_string())
}

/// [`VfsFiles`] over a VFS's own file manager (the SAH pool's). A copy is the encrypted file's bytes, read out whole and written
/// back unchanged (an unchecked import: a checked one rewrites the header,
/// which SQLCipher encrypts).
pub struct PoolFiles<U>(pub U);

impl<U> VfsFiles for PoolFiles<U>
where
    U: VfsFilesManager + DbTransfer,
    <U as VfsFilesManager>::Error: Display,
    <U as DbTransfer>::Error: Display,
{
    fn has_content(&self, name: &str) -> agentconnect_core::Result<bool> {
        if !self.0.contains(name).map_err(files_err)? {
            return Ok(false);
        }
        // An export is refused while a journal with bytes in it lies beside
        // the database (a worker that died mid-transaction), and only a
        // database with content has one. A fault of another kind shows when
        // SQLite opens the file.
        Ok(self
            .0
            .begin_export(name)
            .map_or(true, |export| export.size() > 0))
    }

    fn copy(&self, from: &str, to: &str) -> agentconnect_core::Result<()> {
        let bytes = self.0.export_db(from).map_err(files_err)?;
        self.0.remove(to).map_err(files_err)?;
        self.0.import_db_unchecked(to, &bytes).map_err(files_err)
    }

    fn remove(&self, name: &str) -> agentconnect_core::Result<()> {
        self.0.remove(name).map(drop).map_err(files_err)
    }
}

/// Installs OPFS's SAH pool VFS ([`OPFS_VFS`]) and returns its files. Only a
/// dedicated worker has the synchronous access handles it needs; the pool
/// holds them alone, so one worker owns the databases.
///
/// # Errors
///
/// [`StorageError::Backend`] outside a dedicated worker, or if OPFS refuses.
pub async fn install_opfs()
-> Result<PoolFiles<sqlite_wasm_vfs::sahpool::OpfsSAHPoolUtil>, StorageError> {
    let config = sqlite_wasm_vfs::sahpool::OpfsSAHPoolCfgBuilder::new()
        .vfs_name(OPFS_VFS)
        .build();
    let util = sqlite_wasm_vfs::sahpool::install::<sqlite_wasm_rs::WasmOsCallback>(&config, false)
        .await
        .map_err(backend)?;
    Ok(PoolFiles(util))
}

/// Both databases, open.
pub struct BrowserDataDir {
    /// The MLS store, for the core's client.
    pub mls: SqliteStore,
    /// The runtime's records.
    pub daemon: SqlCipherStorage,
}

impl std::fmt::Debug for BrowserDataDir {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("BrowserDataDir")
    }
}

impl BrowserDataDir {
    /// Opens both databases in `vfs`, making whichever is missing, with the
    /// database key in `keys`; `files` are that VFS's. The daemon database's
    /// version is checked before anything is written to it. Use
    /// [`crate::host::BrowserHost::data_dir`], which waits for the keystore.
    ///
    /// # Errors
    ///
    /// - [`StorageError::Backend`] if the randomness source is broken, the
    ///   database key is missing, or SQLite or the VFS fails.
    /// - [`StorageError::WrongKey`] if the key doesn't open a file.
    /// - [`StorageError::UnknownSchema`] if `daemon.sqlite3` is newer than
    ///   this runtime knows; it is left as it was.
    pub(crate) fn open(
        vfs: &str,
        files: &dyn VfsFiles,
        keys: &dyn KeyStore,
    ) -> Result<Self, StorageError> {
        check_randomness().map_err(backend)?;
        let raw = keys.get(DB_KEY).map_err(backend)?.ok_or_else(|| {
            StorageError::Backend("the database key is missing from the keystore".into())
        })?;
        let root = DbKey::from_bytes(&raw).map_err(backend)?;
        let daemon = SqlCipherStorage::create_in(vfs, DAEMON_DB, &root.derive(DAEMON_DB_INFO))?;
        schema::prepare(&daemon)?;
        let mls = SqliteStore::open_in(vfs, MLS_DB, &root, files).map_err(|e| match e {
            agentconnect_core::Error::StorageKey => StorageError::WrongKey,
            other => backend(other),
        })?;
        Ok(Self { mls, daemon })
    }
}
