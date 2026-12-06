//! A data directory in a SQLite VFS (ADR-011 phase 4a): both databases,
//! `daemon.sqlite3` and `mls.sqlite3`, as the browser keeps them on OPFS.
//!
//! A browser member can lose part of its state between two starts (site
//! data cleared, storage evicted, a profile half restored), and runs on only
//! with all of it (spike B, condition 4). So what is found decides the open
//! ([`survey`]), before anything is created or written:
//!
//! | database key | files | |
//! |---|---|---|
//! | none | none | a new member ([`Found::Nothing`]): [`begin_first_start`], open, [`finish_first_start`] |
//! | none | any | lost state: a key is never made over files it would orphan |
//! | from a first start | none | that first start, finished ([`Found::Nothing`]) |
//! | from a first start | both | that first start, finished, if its key opens both ([`Found::Unfinished`]); else lost state |
//! | from a first start | one | lost state: it stopped while making them |
//! | kept | both | an existing member ([`Found::Both`]) |
//! | kept | one | lost state: the other isn't made fresh beside it |
//! | kept | none | lost state |
//!
//! A first start keeps its key marked as from a first start ([`FIRST_START`])
//! until both files are made, so one that died before making any is told
//! apart from databases gone since. Storage evicted all at once, keys and
//! files together, looks like a new member: nothing inside the origin can
//! tell the two apart, and only the page or app can know there was one.
//!
//! Lost state is decided only from what is there before any connection is
//! opened (which files have content, and the keystore), never from what an
//! open changes: an open may finish rolling back a transaction a writer that
//! died left, whatever the key. An existing member's key is checked against
//! both files before either is made, prepared or migrated, so a wrong key
//! never changes a database's content.

use agentconnect_core::db::DAEMON_DB_INFO;
use agentconnect_core::{DbKey, SqliteStore, VfsFiles};
use rusqlite::OpenFlags;

use crate::identity::DB_KEY;
use crate::platform::{KeyStore, SqlCipherStorage, StorageError};
use crate::store::schema;

/// The MLS store's file.
pub const MLS_DB: &str = "mls.sqlite3";
/// The runtime database's file.
pub const DAEMON_DB: &str = "daemon.sqlite3";
/// The keystore entry that marks the database key as a first start's, from
/// [`begin_first_start`] until [`finish_first_start`].
pub const FIRST_START: &str = "db_key_first_start";

fn backend(e: impl std::fmt::Display) -> StorageError {
    StorageError::Backend(e.to_string())
}

fn key_err(e: agentconnect_core::Error) -> StorageError {
    match e {
        agentconnect_core::Error::StorageKey => StorageError::WrongKey,
        other => backend(other),
    }
}

/// What a [`survey`] found that an open may go on from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Found {
    /// No database key and no files: a new member.
    Nothing,
    /// The database key and both files: an existing member.
    Both,
    /// A first start's key and both files: a first start that made both
    /// files but stopped before it was marked finished. Its key is checked
    /// against both, read-only, before it is taken for that first start's.
    Unfinished,
}

/// What is in the VFS whose files are `files`, with the database key in
/// `keys`; `name` gives a file's name in that VFS ([`DAEMON_DB`] or
/// [`MLS_DB`] as it is, in the browser's).
///
/// # Errors
///
/// [`StorageError::Lost`] (see the module), or [`StorageError::Backend`] if
/// the keystore or the VFS fails.
pub fn survey(
    files: &dyn VfsFiles,
    name: &dyn Fn(&str) -> String,
    keys: &dyn KeyStore,
) -> Result<Found, StorageError> {
    let key = keys.get(DB_KEY).map_err(backend)?.is_some();
    let first_start = keys.get(FIRST_START).map_err(backend)?.is_some();
    let daemon = files.has_content(&name(DAEMON_DB)).map_err(backend)?;
    let mls = files.has_content(&name(MLS_DB)).map_err(backend)?;
    match (key, daemon, mls) {
        (false, false, false) => Ok(Found::Nothing),
        (false, _, _) => Err(StorageError::Lost(
            "the database key is gone, but encrypted files remain".into(),
        )),
        (true, false, false) if first_start => Ok(Found::Nothing),
        (true, true, true) if first_start => Ok(Found::Unfinished),
        (true, _, _) if first_start => Err(StorageError::Lost(
            "a first start stopped while it made the databases".into(),
        )),
        (true, true, true) => Ok(Found::Both),
        (true, false, false) => Err(StorageError::Lost("the databases are gone".into())),
        (true, false, true) => Err(StorageError::Lost(format!("{DAEMON_DB} is gone"))),
        (true, true, false) => Err(StorageError::Lost(format!("{MLS_DB} is gone"))),
    }
}

/// A first start's database key, made if there is none, and marked as a
/// first start's until [`finish_first_start`]. The caller keeps both
/// durable before it opens with [`Found::Nothing`].
///
/// # Errors
///
/// [`StorageError::Backend`] if the keystore or the randomness source fails.
pub fn begin_first_start(keys: &dyn KeyStore) -> Result<(), StorageError> {
    if keys.get(DB_KEY).map_err(backend)?.is_none() {
        // Only a first start makes one: `survey` found no files to orphan.
        crate::identity::load_db_key(keys, &[]).map_err(backend)?;
    }
    keys.put(FIRST_START, b"1").map_err(backend)
}

/// Marks the database key as an existing member's, once both files are
/// made. The caller keeps it durable.
///
/// # Errors
///
/// [`StorageError::Backend`] if the keystore fails.
pub fn finish_first_start(keys: &dyn KeyStore) -> Result<(), StorageError> {
    keys.delete(FIRST_START).map(drop).map_err(backend)
}

/// Both databases, open.
pub struct VfsDataDir {
    /// The MLS store, for the core's client.
    pub mls: SqliteStore,
    /// The runtime's records.
    pub daemon: SqlCipherStorage,
}

impl std::fmt::Debug for VfsDataDir {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("VfsDataDir")
    }
}

impl VfsDataDir {
    /// Opens both databases in `vfs`, as [`survey`] `found` them; `files`
    /// and `name` are that VFS's. For [`Found::Nothing`] the database key
    /// must have been made since, and kept: both files are made. For
    /// [`Found::Unfinished`], the key must open both, read-only, or it is lost
    /// state. For [`Found::Both`], the key is checked against both before
    /// either is made, prepared or migrated.
    ///
    /// # Errors
    ///
    /// - [`StorageError::Lost`] if what is there isn't what was found.
    /// - [`StorageError::WrongKey`] if the key doesn't open a file.
    /// - [`StorageError::UnknownSchema`] if `daemon.sqlite3` is newer than
    ///   this runtime knows; it is left as it was.
    /// - [`StorageError::Backend`] if the key is missing, or SQLite, the VFS
    ///   or the keystore fails.
    pub fn open(
        vfs: &str,
        files: &dyn VfsFiles,
        name: &dyn Fn(&str) -> String,
        keys: &dyn KeyStore,
        found: Found,
    ) -> Result<Self, StorageError> {
        let raw = keys.get(DB_KEY).map_err(backend)?.ok_or_else(|| {
            StorageError::Backend("the database key is missing from the keystore".into())
        })?;
        let root = DbKey::from_bytes(&raw).map_err(backend)?;
        let (daemon, mls) = (name(DAEMON_DB), name(MLS_DB));
        let daemon_key = root.derive(DAEMON_DB_INFO);
        match found {
            Found::Nothing => {
                for file in [&daemon, &mls] {
                    if files.has_content(file).map_err(backend)? {
                        return Err(StorageError::Lost(format!(
                            "{file} appeared since nothing was found"
                        )));
                    }
                }
            }
            Found::Unfinished => {
                for file in [&daemon, &mls] {
                    if !files.has_content(file).map_err(backend)? {
                        return Err(StorageError::Lost(
                            "a first start stopped while it made the databases".into(),
                        ));
                    }
                }
                // Read-only: files that the key doesn't open, or that need a
                // rollback first, aren't taken for this first start's.
                let opens = |file: &str, key: &DbKey| {
                    agentconnect_core::provider::open_keyed_in(
                        file,
                        vfs,
                        key,
                        OpenFlags::SQLITE_OPEN_READ_ONLY,
                    )
                    .is_ok()
                };
                if !(opens(&daemon, &daemon_key) && opens(&mls, &root)) {
                    return Err(StorageError::Lost(
                        "a first start stopped while it made the databases".into(),
                    ));
                }
            }
            Found::Both => {
                // What is there, before any connection: an open below may
                // change a file's bytes (a rollback), never which files exist.
                for (file, gone) in [(&daemon, DAEMON_DB), (&mls, MLS_DB)] {
                    if !files.has_content(file).map_err(backend)? {
                        return Err(StorageError::Lost(format!("{gone} is gone")));
                    }
                }
                // The key against both, before anything is written to either.
                // Read-write, never create: a journal left beside a file (a
                // worker that died mid-transaction) is SQLite's to roll back
                // or set aside, which a read-only connection can't.
                drop(SqlCipherStorage::open_in(vfs, &daemon, &daemon_key)?);
                drop(
                    agentconnect_core::provider::open_keyed_in(
                        &mls,
                        vfs,
                        &root,
                        OpenFlags::SQLITE_OPEN_READ_WRITE,
                    )
                    .map_err(key_err)?,
                );
            }
        }
        let daemon = SqlCipherStorage::create_in(vfs, &daemon, &daemon_key)?;
        schema::prepare(&daemon)?;
        let mls = SqliteStore::open_in(vfs, &mls, &root, files).map_err(key_err)?;
        Ok(Self { mls, daemon })
    }
}
