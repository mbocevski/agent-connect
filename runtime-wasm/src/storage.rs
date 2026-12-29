//! The browser's storage (ADR-011 phase 4a): both databases of a data
//! directory, `daemon.sqlite3` and `mls.sqlite3`, as SQLCipher files in a
//! SQLite VFS. In a browser that VFS is OPFS's SAH pool, which runs in a
//! dedicated worker only ([`OpfsStorage::install`]), which one worker or
//! tab owns at a time. Node's tests use SQLite's
//! memory VFS, whose file manager can only be reached unsafely, so there
//! they cover the daemon database and the refusals, and the browser tests
//! the rest.
//!
//! They are the native files, opened as natively: the same SQLCipher
//! format and keys (the daemon database's derived from the MLS store's), the
//! daemon schema made or migrated by `store::schema::prepare`, a file at a
//! newer version refused untouched, and OpenMLS's migrations guarded by a
//! copy. What differs is the VFS's: each database has one connection, held
//! alone, with a rollback journal instead of WAL, emptied at each commit.
//!
//! The databases open through the browser host
//! ([`crate::host::BrowserHost::data_dir`]), once the keystore's writes are
//! durable, and only after the browser's randomness source is checked
//! again: SQLCipher seeds its salts and IVs from it.

use std::fmt::Display;
use std::time::Duration;

use agentconnect_core::clock::Clock as _;
use agentconnect_runtime::platform::Timer as _;

use agentconnect_core::VfsFiles;
use agentconnect_runtime::platform::StorageError;
pub use agentconnect_runtime::vfs_data_dir::{
    DAEMON_DB, Found, MLS_DB, VfsDataDir as BrowserDataDir,
};
use agentconnect_runtime::vfs_data_dir::{begin_first_start, finish_first_start, survey};
use sqlite_wasm_rs::vfs::VfsFilesManager;
use sqlite_wasm_rs::vfs::transfer::DbTransfer;

use crate::browser::DateClock;
use crate::host::HostError;
use crate::keystore::{BrowserKeyStore, check_randomness};
use crate::transport::BrowserTimer;
/// The SQLite VFS of OPFS's SAH pool.
pub const OPFS_VFS: &str = "opfs-sahpool";
/// SQLite's memory VFS: nothing is kept (Node's tests).
pub const MEMORY_VFS: &str = "memvfs";

pub(crate) fn backend(e: impl Display) -> StorageError {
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

#[wasm_bindgen::prelude::wasm_bindgen(module = "/js/storage.js")]
extern "C" {
    #[wasm_bindgen(js_name = storageLock, catch)]
    async fn storage_lock(
        name: &str,
        wait_ms: f64,
    ) -> Result<wasm_bindgen::JsValue, wasm_bindgen::JsValue>;
    #[wasm_bindgen(js_name = storageHas, catch)]
    async fn storage_has(name: &str) -> Result<wasm_bindgen::JsValue, wasm_bindgen::JsValue>;
    #[wasm_bindgen(js_name = storageRemove, catch)]
    async fn storage_remove(
        name: &str,
        wait_ms: f64,
    ) -> Result<wasm_bindgen::JsValue, wasm_bindgen::JsValue>;
    #[wasm_bindgen(js_name = storagePersisted)]
    async fn storage_persisted() -> wasm_bindgen::JsValue;
}

/// Whether the browser has made this origin's storage persistent, so it
/// isn't evicted under pressure. A worker can only ask: requesting it
/// (`navigator.storage.persist()`) is the page's, since browsers offer it to
/// a window only; `sdk/web` requests it for an app.
pub async fn persisted() -> bool {
    storage_persisted().await.is_truthy()
}

/// What a member's Web Lock and its directory on OPFS are called, before its
/// name. The lock says which worker or tab owns its storage.
pub const OWNER: &str = "agentconnect-storage";

/// How long a new owner waits for the owner lock, and then for the SAH
/// pool's files, while a worker that held them is going away: Chromium lets
/// them go about 2 s after the page ends a busy worker (spike B).
pub(crate) const HANDLE_WAIT: Duration = Duration::from_secs(3);
pub(crate) const HANDLE_RETRY: Duration = Duration::from_millis(50);

/// The lock that says which worker or tab owns a member's storage, held until
/// it is dropped or its worker ends.
pub struct OwnerLock {
    owner: String,
    release: js_sys::Function,
}

impl OwnerLock {
    /// Takes the owner lock of member `name`. One that is let go soon is waited
    /// for.
    ///
    /// # Errors
    ///
    /// [`HostError::Held`] if another worker or tab has it;
    /// [`HostError::Storage`] if the browser refuses.
    pub async fn take(name: &str) -> Result<Self, HostError> {
        let owner = format!("{OWNER}-{name}");
        let release = storage_lock(&owner, HANDLE_WAIT.as_secs_f64() * 1000.0)
            .await
            .map_err(|e| backend(js_text(&e)))?;
        if release.is_null() {
            return Err(HostError::Held(
                "another worker or tab owns this member's storage".into(),
            ));
        }
        let release = release.into();
        Ok(Self { owner, release })
    }

    /// The member's directory on OPFS.
    fn directory(&self) -> String {
        format!(".{}", self.owner)
    }

    /// Whether the member has a directory on OPFS. None is made.
    ///
    /// # Errors
    ///
    /// [`HostError::Storage`] if OPFS refuses.
    pub async fn has_files(&self) -> Result<bool, HostError> {
        let has = storage_has(&self.directory()).await;
        Ok(has.map_err(|e| backend(js_text(&e)))?.is_truthy())
    }

    /// Removes the member's directory on OPFS, if there is one: done when it is
    /// gone. A worker that is going away and still holds a file is waited for.
    ///
    /// # Errors
    ///
    /// [`HostError::Storage`] if some of it is still there, or nobody knows.
    pub async fn remove_files(&self) -> Result<(), HostError> {
        storage_remove(&self.directory(), HANDLE_WAIT.as_secs_f64() * 1000.0)
            .await
            .map_err(|e| backend(js_text(&e)))?;
        Ok(())
    }
}

impl Drop for OwnerLock {
    fn drop(&mut self) {
        let _ = self.release.call0(&wasm_bindgen::JsValue::NULL);
    }
}

/// The storage on OPFS, owned by this worker: the SAH pool's files, and the
/// lock that keeps every other worker and tab out while they are open.
pub struct OpfsStorage {
    /// The pool's files.
    pub files: PoolFiles<sqlite_wasm_vfs::sahpool::OpfsSAHPoolUtil>,
    /// Let go after the files are ([`Drop`]), never before.
    _lock: OwnerLock,
}

impl OpfsStorage {
    /// Takes the owner lock of member `name` and installs OPFS's SAH pool VFS
    /// ([`OPFS_VFS`]) on its directory: another member of this origin has a
    /// lock and files of its own. Only a dedicated worker has the synchronous access
    /// handles the pool needs. A worker that held them and is still going
    /// away is waited for, briefly, rather than its files taken for lost.
    ///
    /// # Errors
    ///
    /// [`HostError::Held`] if another worker or tab owns the storage or still
    /// has its files; [`HostError::Storage`] outside a dedicated worker, or
    /// if OPFS refuses.
    pub async fn install(name: &str) -> Result<Self, HostError> {
        Self::install_under(OwnerLock::take(name).await?).await
    }

    /// As [`OpfsStorage::install`], for the member whose lock this is.
    ///
    /// # Errors
    ///
    /// As [`OpfsStorage::install`].
    pub async fn install_under(lock: OwnerLock) -> Result<Self, HostError> {
        let config = sqlite_wasm_vfs::sahpool::OpfsSAHPoolCfgBuilder::new()
            .vfs_name(OPFS_VFS)
            .directory(&lock.directory())
            .build();
        let deadline = DateClock.now() + HANDLE_WAIT;
        let util = loop {
            match sqlite_wasm_vfs::sahpool::install::<sqlite_wasm_rs::WasmOsCallback>(
                &config, false,
            )
            .await
            {
                Ok(util) => break util,
                Err(sqlite_wasm_vfs::sahpool::OpfsSAHError::Opfs {
                    operation: "acquire sync access handle",
                    ..
                }) => {
                    if DateClock.now() >= deadline {
                        return Err(HostError::Held(format!(
                            "the storage's files are still held after {} s, by a worker or \
                             tab that went away: try again",
                            HANDLE_WAIT.as_secs()
                        )));
                    }
                    BrowserTimer
                        .sleep_until(DateClock.now() + HANDLE_RETRY)
                        .await;
                }
                Err(e) => return Err(backend(e).into()),
            }
        };
        Ok(Self {
            files: PoolFiles(util),
            _lock: lock,
        })
    }

    /// Lets the pool's files go, then the owner lock.
    ///
    /// # Errors
    ///
    /// [`StorageError::Backend`] if the pool can't pause (a database is
    /// still open); the lock is let go all the same.
    pub fn release(self) -> Result<(), StorageError> {
        self.files.0.pause().map_err(backend)
    }
}

impl Drop for OpfsStorage {
    fn drop(&mut self) {
        let _ = self.files.0.pause();
    }
}

fn js_text(e: &wasm_bindgen::JsValue) -> String {
    e.as_string().unwrap_or_else(|| format!("{e:?}"))
}

/// A file's name in the browser's VFS: as it is.
fn as_is(file: &str) -> String {
    file.to_owned()
}

/// Opens a member's two databases in `vfs`, whose files are `files`, with
/// the database key in `keys`, after checking the randomness source again
/// (SQLCipher seeds its salts and IVs from it). What is found decides the
/// open (`vfs_data_dir`): a new member's database key is made and flushed
/// before its files are; lost state is refused before anything is made.
/// Use [`crate::host::BrowserHost::data_dir`], which waits for the
/// keystore first.
///
/// # Errors
///
/// - [`StorageError::Lost`] if part of the member's state is gone.
/// - [`StorageError::WrongKey`], [`StorageError::UnknownSchema`]: as natively.
/// - [`StorageError::Backend`] if the randomness source is broken, or the
///   keystore, SQLite or the VFS fails.
pub(crate) async fn open_member(
    vfs: &str,
    files: &dyn VfsFiles,
    keys: &BrowserKeyStore,
) -> Result<BrowserDataDir, StorageError> {
    check_randomness().map_err(backend)?;
    let found = survey(files, &as_is, keys)?;
    if found == Found::Nothing {
        // A first start: its key, marked as one, durable before any file.
        begin_first_start(keys)?;
        keys.flush().await.map_err(backend)?;
    }
    let dir = BrowserDataDir::open(vfs, files, &as_is, keys, found)?;
    if matches!(found, Found::Nothing | Found::Unfinished) {
        finish_first_start(keys)?;
        keys.flush().await.map_err(backend)?;
    }
    Ok(dir)
}
