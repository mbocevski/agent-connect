//! A data directory, opened as the Python runtime opens it (ADR-011, phase
//! 1b): the same two files, the same keys, made if missing.
//!
//! - `mls.sqlite3` (ADR-002) is the core's: [`SqliteStore`] opens it under
//!   the keystore's `db_key`, as the Python runtime's core client does. Its
//!   OpenMLS migrations are the core's code in both runtimes, and their
//!   runner refuses a file with a migration this build doesn't have.
//! - `daemon.sqlite3` (ADR-003) is the runtime's [`SqlCipherStorage`],
//!   under the key derived from `db_key` with [`DAEMON_DB_INFO`]. It is
//!   made and migrated as the Python store makes and migrates it
//!   ([`schema`]), so either runtime can start on a new data directory
//!   or one the other left; a newer version is refused.
//!
//! [`DataDirLock`] is the data directory's lock (`daemon.lock`), as
//! `agentconnect.keystore.DataDirLock` takes it: one runtime per data
//! directory, whichever runtime it is. Take it before the keys or the
//! databases.

use std::path::Path;

use agentconnect_core::db::DAEMON_DB_INFO;
use agentconnect_core::{DbKey, SqliteStore};

use crate::platform::{KeyStore, SqlCipherStorage, StorageError, private_file};
use crate::store::schema;

pub use crate::identity::DB_KEY;
/// The two databases' files in a data directory, as the browser names them
/// in its VFS too.
pub use crate::vfs_data_dir::{DAEMON_DB, MLS_DB};
/// The daemon database's schema version this runtime reads and writes:
/// `agentconnect.store.SCHEMA_VERSION` (`testdata/store-schema.json`).
pub const DAEMON_SCHEMA_VERSION: i64 = schema::SCHEMA_VERSION;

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
    /// Opens the data directory `dir` with the keys in `keys`, as the Python
    /// runtime opens it: a missing database is created (mode 0600), and a
    /// `daemon.sqlite3` that isn't finished is brought to
    /// [`DAEMON_SCHEMA_VERSION`] ([`schema::prepare`]). The daemon database
    /// comes first, so a directory refused for its version is left as it was.
    ///
    /// # Errors
    ///
    /// - [`StorageError::UnknownSchema`] if `daemon.sqlite3` is at a newer
    ///   version than [`DAEMON_SCHEMA_VERSION`] (a downgrade since).
    /// - [`StorageError::RetiredSchema`] if 0.1.x wrote it
    ///   ([`schema::refuse_retired`]).
    /// - [`StorageError::WrongKey`] if `db_key` doesn't open the files.
    /// - [`StorageError::Backend`] if the key is missing, a file can't be
    ///   made, or the MLS store's migrations refuse the file.
    pub fn open(dir: &Path, keys: &dyn KeyStore) -> Result<Self, StorageError> {
        let raw = keys.get(DB_KEY).map_err(backend)?.ok_or_else(|| {
            StorageError::Backend("the database key is missing from the keystore".into())
        })?;
        let root = DbKey::from_bytes(&raw).map_err(backend)?;
        let daemon = SqlCipherStorage::create(&dir.join(DAEMON_DB), &root.derive(DAEMON_DB_INFO))?;
        schema::refuse_retired(&daemon)?;
        schema::prepare(&daemon)?;
        let mls_path = dir.join(MLS_DB);
        private_file(&mls_path).map_err(backend)?;
        let mls = SqliteStore::open(&mls_path, &root).map_err(|e| match e {
            agentconnect_core::Error::StorageKey => StorageError::WrongKey,
            other => backend(other),
        })?;
        Ok(Self { mls, daemon })
    }
}

/// Refuse a data directory of 0.1.x before anything is written to it, its
/// keystore record and keys included. This version records the keystore
/// (`keystore-kind`) before it makes a database, and 0.1.x never did: a
/// database with content and no record is one of 0.1.x, whatever its version
/// says (0.1.0a1 to a4 stamped none). One at a version of this release has
/// only lost its record. Call it holding the data directory's lock.
///
/// # Errors
///
/// [`StorageError::RetiredSchema`]; [`StorageError::RetiredKeys`] if the
/// database's key isn't among `keys`; or the keystore's or the database's
/// failure.
#[cfg(all(feature = "native", any(target_os = "linux", target_os = "macos")))]
pub(crate) fn refuse_unrecorded(
    keys: &crate::platform::DirectoryKeys,
    dir: &Path,
) -> Result<(), crate::node::NodeError> {
    let path = dir.join(DAEMON_DB);
    let has_content = std::fs::metadata(&path).is_ok_and(|m| m.len() > 0);
    if keys.is_recorded() || !has_content {
        return Ok(());
    }
    let Some(raw) = keys.get(DB_KEY)? else {
        return Err(StorageError::RetiredKeys {
            looked_in: keys.place(),
        }
        .into());
    };
    let root = DbKey::from_bytes(&raw).map_err(backend)?;
    let found = schema::version(&SqlCipherStorage::open(
        &path,
        &root.derive(DAEMON_DB_INFO),
    )?)?;
    if found < schema::FIRST_KEPT_VERSION {
        return Err(StorageError::RetiredSchema { found }.into());
    }
    Ok(())
}

/// The data directory's lock file.
pub const LOCK_FILE: &str = "daemon.lock";

/// The kind of runtime a lock's note names.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Holder {
    /// A separate daemon.
    Daemon,
    /// An agent's embedded runtime (the SDK).
    Embedded,
    /// An MCP server's runtime.
    Mcp,
}

impl Holder {
    /// The kind's name, as the lock's note has it.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Daemon => "daemon",
            Self::Embedded => "embedded",
            Self::Mcp => "mcp",
        }
    }

    fn described(self) -> &'static str {
        match self {
            Self::Daemon => "a daemon",
            Self::Embedded => "an embedded agent",
            Self::Mcp => "an MCP server",
        }
    }

    fn parse(word: &str) -> Option<Self> {
        [Self::Daemon, Self::Embedded, Self::Mcp]
            .into_iter()
            .find(|h| h.word() == word)
    }
}

/// Why the data directory's lock can't be taken or read.
#[derive(Debug, thiserror::Error)]
pub enum LockError {
    /// Another runtime holds it.
    #[error(
        "another agentconnect runtime ({holder}) is using {dir}: stop it, or use another data directory"
    )]
    Locked {
        /// The data directory.
        dir: String,
        /// Who holds it, as its note says (`unknown` without one).
        holder: String,
        /// The kind of runtime its note names.
        kind: Option<Holder>,
        /// The process its note names.
        pid: Option<u32>,
    },
    /// The data directory is another user's.
    #[error("{0}: the data directory belongs to another user")]
    OtherUser(String),
    /// This OS user can't open the lock (another user's data directory).
    #[error("{0} is not accessible to this user")]
    Access(String),
    /// The file system failed: the file it failed on, and why.
    #[error("{0}")]
    Io(String),
}

/// `e` on `path`: the system's own errors don't say which file; ours do.
fn io(path: &Path, e: &std::io::Error) -> LockError {
    LockError::Io(match e.raw_os_error() {
        Some(_) => format!("{}: {e}", path.display()),
        None => e.to_string(),
    })
}

/// Where the lock touches its file: a point a test can make fail
/// (`lock_faults`, in test builds).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LockFault {
    /// [`DataDirLock::acquire`]'s `flock`.
    Lock,
    /// [`DataDirLock::acquire`]'s write of the holder's note.
    Note,
    /// [`DataDirLock::probe`]'s `flock`.
    Probe,
}

/// Injected I/O failures of the lock, compiled into tests only (as
/// `platform::failpoints`): the next call at a [`LockFault`] point on this
/// thread fails with an I/O error instead of reaching the file.
#[cfg(any(test, feature = "testing"))]
pub mod lock_faults {
    use std::cell::RefCell;

    use super::LockFault;

    thread_local! {
        static ARMED: RefCell<Vec<LockFault>> = const { RefCell::new(Vec::new()) };
    }

    /// Fail the next call at `point` on this thread.
    pub fn arm(point: LockFault) {
        ARMED.with(|armed| armed.borrow_mut().push(point));
    }

    pub(super) fn take(point: LockFault) -> Option<std::io::Error> {
        ARMED.with(|armed| {
            let mut armed = armed.borrow_mut();
            let at = armed.iter().position(|p| *p == point)?;
            armed.remove(at);
            Some(std::io::Error::other(format!("injected {point:?} failure")))
        })
    }
}

/// The failure injected at `point`, if a test armed one.
fn injected(point: LockFault) -> Option<std::io::Error> {
    #[cfg(any(test, feature = "testing"))]
    return lock_faults::take(point);
    #[cfg(not(any(test, feature = "testing")))]
    {
        let _ = point;
        None
    }
}

/// `file.try_lock()`, unless a test injected a failure at `point`.
fn try_lock(file: &std::fs::File, point: LockFault) -> Result<(), std::fs::TryLockError> {
    if let Some(e) = injected(point) {
        return Err(std::fs::TryLockError::Error(e));
    }
    file.try_lock()
}

/// The holder's note written to `file`, unless a test injected a failure.
fn write_note(mut file: &std::fs::File, note: &[u8]) -> std::io::Result<()> {
    use std::io::Write as _;

    if let Some(e) = injected(LockFault::Note) {
        return Err(e);
    }
    file.write_all(note)
}

/// Opens the lock file without following a symlink (`O_NOFOLLOW`), so a
/// link planted as `daemon.lock` in a directory that was once loose can't
/// make the note overwrite its target. It must be a regular file. With
/// `owner` (this user's uid), it must also be that user's and its only
/// link, and it is tightened to 0600.
fn open_lock(path: &Path, create: bool, owner: Option<u32>) -> std::io::Result<std::fs::File> {
    use std::os::unix::fs::{MetadataExt as _, OpenOptionsExt as _, PermissionsExt as _};

    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(create)
        .truncate(false)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)?;
    let meta = file.metadata()?;
    if !meta.is_file() || owner.is_some_and(|uid| meta.uid() != uid) {
        return Err(std::io::Error::other(format!(
            "{} is not a regular file this user owns",
            path.display()
        )));
    }
    // Another name for the same file (a hard link) would take the note
    // too: the lock must be the file's only name.
    if owner.is_some() && meta.nlink() != 1 {
        return Err(std::io::Error::other(format!(
            "{} has more than one link",
            path.display()
        )));
    }
    if owner.is_some() && meta.permissions().mode() & 0o777 != 0o600 {
        file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
    }
    Ok(file)
}

/// The error for a data directory this user can't make private: another
/// user's, or the file system's own error.
fn dir_error(dir: &Path, e: &std::io::Error) -> LockError {
    if e.kind() == std::io::ErrorKind::PermissionDenied {
        LockError::OtherUser(dir.display().to_string())
    } else {
        io(dir, e)
    }
}

/// The holder's note: `(kind, pid)`, or `None` when it's missing or not
/// one a runtime writes.
fn note_of(file: &std::fs::File) -> Option<(Holder, String)> {
    use std::os::unix::fs::FileExt as _;
    let mut buf = [0u8; 64];
    let n = file.read_at(&mut buf, 0).ok()?;
    let text = String::from_utf8_lossy(&buf[..n]);
    let words: Vec<&str> = text.split_whitespace().collect();
    match words.as_slice() {
        [kind, pid] if !pid.is_empty() && pid.bytes().all(|b| b.is_ascii_digit()) => {
            Some((Holder::parse(kind)?, (*pid).to_owned()))
        }
        _ => None,
    }
}

/// An exclusive `flock` on `<data_dir>/daemon.lock`, held until dropped,
/// so two runtimes never share keys, databases or a mailbox. It is the same
/// lock the Python runtime takes, so the two exclude each other too.
///
/// The holder writes `<kind> <pid>` into the file, so another runtime can
/// say who has the directory. That note is informational only: the
/// `flock` is the lock.
#[derive(Debug)]
pub struct DataDirLock {
    file: Option<std::fs::File>,
}

impl DataDirLock {
    /// Take the lock on `dir`, creating it (0700) and the lock file (0600)
    /// if need be. The lock file must be a regular file this user owns, not
    /// a symlink; an existing one is tightened to 0600. `note` writes this runtime's kind and pid in the file;
    /// without it (a tool that is no runtime) the last note stays.
    ///
    /// # Errors
    ///
    /// [`LockError::Locked`] if another runtime holds it,
    /// [`LockError::OtherUser`] for another user's directory, or
    /// [`LockError::Io`].
    pub fn acquire(dir: &Path, kind: Holder, note: bool) -> Result<Self, LockError> {
        use std::os::unix::fs::{DirBuilderExt as _, MetadataExt as _, PermissionsExt as _};

        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(dir)
            .map_err(|e| io(dir, &e))?;
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))
            .map_err(|e| dir_error(dir, &e))?;
        // Only the directory's owner (or root) could chmod it: its uid is
        // this user's.
        let me = std::fs::metadata(dir).map_err(|e| io(dir, &e))?.uid();
        let path = dir.join(LOCK_FILE);
        let file = open_lock(&path, true, Some(me)).map_err(|e| io(&path, &e))?;
        match try_lock(&file, LockFault::Lock) {
            Ok(()) => {}
            Err(std::fs::TryLockError::WouldBlock) => {
                let held = note_of(&file);
                return Err(LockError::Locked {
                    dir: dir.display().to_string(),
                    holder: held.as_ref().map_or_else(
                        || "unknown".to_owned(),
                        |(k, pid)| format!("{}, pid {pid}", k.described()),
                    ),
                    kind: held.as_ref().map(|(k, _)| *k),
                    pid: held.and_then(|(_, pid)| pid.parse().ok()),
                });
            }
            Err(std::fs::TryLockError::Error(e)) => return Err(io(&path, &e)),
        }
        if note {
            file.set_len(0).map_err(|e| io(&path, &e))?;
            write_note(
                &file,
                format!("{} {}\n", kind.word(), std::process::id()).as_bytes(),
            )
            .map_err(|e| io(&path, &e))?;
        }
        Ok(Self { file: Some(file) })
    }

    /// Whether a runtime holds `dir` now, and the kind its note names (the
    /// holder's, or the last holder's when nobody holds it). Takes the lock
    /// for an instant when it is free.
    ///
    /// # Errors
    ///
    /// [`LockError::Access`] if this user can't open the lock file, or
    /// [`LockError::Io`].
    pub fn probe(dir: &Path) -> Result<(bool, Option<Holder>), LockError> {
        let path = dir.join(LOCK_FILE);
        let file = match open_lock(&path, false, None) {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok((false, None)),
            Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
                return Err(LockError::Access(dir.display().to_string()));
            }
            Err(e) => return Err(io(&path, &e)),
        };
        let kind = note_of(&file).map(|(k, _)| k);
        match try_lock(&file, LockFault::Probe) {
            Ok(()) => {
                file.unlock().map_err(|e| io(&path, &e))?;
                Ok((false, kind))
            }
            Err(std::fs::TryLockError::WouldBlock) => Ok((true, kind)),
            Err(std::fs::TryLockError::Error(e)) => Err(io(&path, &e)),
        }
    }

    /// Let go of the lock (dropping the guard does too).
    pub fn release(&mut self) {
        if let Some(file) = self.file.take() {
            #[cfg(all(test, target_os = "linux"))]
            release_watch::released();
            let _ = file.unlock();
        }
    }
}

impl Drop for DataDirLock {
    fn drop(&mut self) {
        self.release();
    }
}

/// How many database files are open each time this thread lets go of a data
/// directory's lock.
#[cfg(all(test, target_os = "linux"))]
pub(crate) mod release_watch {
    use std::cell::RefCell;
    use std::path::{Path, PathBuf};

    use super::{DAEMON_DB, MLS_DB};

    thread_local! {
        static WATCH: RefCell<Option<(PathBuf, Vec<usize>)>> = const { RefCell::new(None) };
    }

    /// Watch the releases while `dir` is opened.
    pub(crate) fn start(dir: &Path) {
        let dir = dir.canonicalize().unwrap();
        WATCH.set(Some((dir, Vec::new())));
    }

    /// The database files open at each release since [`start`].
    pub(crate) fn take() -> Vec<usize> {
        WATCH.take().map_or_else(Vec::new, |(_, seen)| seen)
    }

    /// This process's open handles on database files in `dir`, their
    /// journals included.
    pub(crate) fn open_databases(dir: &Path) -> usize {
        std::fs::read_dir("/proc/self/fd")
            .unwrap()
            .filter_map(|fd| std::fs::read_link(fd.ok()?.path()).ok())
            .filter(|path| {
                let name = path.strip_prefix(dir).ok().and_then(Path::to_str);
                name.is_some_and(|n| n.starts_with(MLS_DB) || n.starts_with(DAEMON_DB))
            })
            .count()
    }

    pub(super) fn released() {
        WATCH.with_borrow_mut(|watch| {
            if let Some((dir, seen)) = watch {
                seen.push(open_databases(dir));
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A directory this user may not chmod is another user's, and the
    /// error says so instead of blaming the lock file.
    #[test]
    fn a_directory_this_user_cant_chmod_belongs_to_another_user() {
        let dir = Path::new("/srv/agent");
        let denied = std::io::Error::from(std::io::ErrorKind::PermissionDenied);
        assert_eq!(
            dir_error(dir, &denied).to_string(),
            "/srv/agent: the data directory belongs to another user"
        );
        let other = std::io::Error::other("disk on fire");
        assert_eq!(dir_error(dir, &other).to_string(), "disk on fire");
    }
}
