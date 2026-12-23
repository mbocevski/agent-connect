//! The file keystore (`agentconnect.keystore.FileKeystore`): one file per
//! secret in a data directory's `keys/`, so a 0.1.x data directory opens
//! with its keys.
//!
//! The layout is the Python's, byte for byte: the directory is 0700, each
//! secret is a 0600 file holding its bytes as they are, named after the
//! secret with `/` written `__`, replaced atomically (a fresh file beside
//! it, synced, then renamed into place, and the directory synced).
//!
//! A crash before the rename leaves the fresh file, with its secret. The next
//! start removes it ([`FileKeyStore::remove_leftovers`]), and what an
//! `agentconnect identity import` that was cut off left. It is never the only
//! copy of a key in use: a write answers only once the key is in place for
//! good, and nothing uses a key before that.
//!
//! A name with `__` before its `/` is refused, unlike in the Python, so
//! `a/b` and `a__b` can never share the file `a__b`; no name the Python
//! runtime keeps has one (`runtime-file-keystore.json`'s `runtime_names`).
//!
//! It reads more carefully than the Python: a key file must be a regular
//! file (never a symlink, which isn't followed), owned by the directory's
//! owner, with no group or other bits; the directory must not be a
//! symlink. What it read comes back zeroized when dropped. A failure says
//! what kind it was, never a name's file, a path or a secret.

use std::fmt;
use std::fs::{self, DirBuilder, File, OpenOptions};
use std::io::{ErrorKind, Read as _, Write as _};
use std::os::unix::fs::{
    DirBuilderExt as _, MetadataExt as _, OpenOptionsExt as _, PermissionsExt as _,
};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use zeroize::Zeroizing;

use super::keystore::{KeyStore, KeyStoreError, check_name};

/// What a key file that isn't private is refused with: what to fix, never
/// which key it is. A 0.1.x daemon read such a file; this one doesn't.
pub(crate) const PRIVATE_FIX: &str = "a key file is readable by others or owned by another user: \
     make each file in keys/ mode 0600 (chmod 600) and owned by the daemon's user";

/// How many names a temporary file tries before giving up.
const TMP_TRIES: u32 = 16;

/// Each temporary file's own number, with the process id.
static TMP: AtomicU64 = AtomicU64::new(0);

fn backend(why: &str) -> KeyStoreError {
    KeyStoreError::Backend(why.to_owned())
}

/// An I/O failure by its kind only: its text may name a path.
#[allow(clippy::needless_pass_by_value)] // a `map_err` callback
fn io(e: std::io::Error) -> KeyStoreError {
    KeyStoreError::Backend(format!("key file: {:?}", e.kind()))
}

/// A temporary file that won't be renamed into place, removed: the
/// failure that stopped it, by its kind.
fn discard(tmp: &Path, e: std::io::Error) -> KeyStoreError {
    let _ = fs::remove_file(tmp);
    io(e)
}

/// Whether `file` is a temporary file's name, to the character, as
/// [`FileKeyStore::fresh`] makes it, `.<key file>.<pid>-<n>.tmp`, or as the
/// Python that imports an identity does (`keystore.write_private`, which
/// `tempfile.mkstemp` gives the name), `.<key file>.<8 of a-z0-9_>.tmp`.
fn is_temporary(file: &str) -> bool {
    let parts = file
        .strip_prefix('.')
        .and_then(|f| f.strip_suffix(".tmp"))
        .and_then(|f| f.rsplit_once('.'));
    let Some((key, run)) = parts else {
        return false;
    };
    let numbered = run.split_once('-').is_some_and(|(pid, n)| {
        pid.parse::<u32>().is_ok_and(|p| p.to_string() == pid)
            && n.parse::<u64>().is_ok_and(|p| p.to_string() == n)
    });
    let random = run.len() == 8
        && run
            .bytes()
            .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'_'));
    (numbered || random) && check_name(&key.replacen("__", "/", 1)).is_ok()
}

/// [`KeyStore`] over a directory of key files, as the Python keeps them.
pub struct FileKeyStore {
    dir: PathBuf,
    /// The directory's owner: every key file must be theirs.
    owner: u32,
}

impl fmt::Debug for FileKeyStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("FileKeyStore(...)")
    }
}

impl FileKeyStore {
    /// The keystore in `dir`, made (with its parents) if missing, and made
    /// 0700 (`private_dir`).
    ///
    /// # Errors
    ///
    /// [`KeyStoreError::Backend`] when `dir` is a symlink or not a
    /// directory, or it can't be made.
    pub fn open(dir: &Path) -> Result<Self, KeyStoreError> {
        match fs::symlink_metadata(dir) {
            Ok(meta) if meta.file_type().is_symlink() => {
                return Err(backend("the keystore directory is a symlink"));
            }
            Ok(meta) if !meta.is_dir() => {
                return Err(backend("the keystore directory is not a directory"));
            }
            Ok(_) => {}
            Err(e) if e.kind() == ErrorKind::NotFound => DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(dir)
                .map_err(io)?,
            Err(e) => return Err(io(e)),
        }
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700)).map_err(io)?;
        let owner = fs::symlink_metadata(dir).map_err(io)?.uid();
        Ok(Self {
            dir: dir.to_owned(),
            owner,
        })
    }

    /// Remove the temporary files a crash left ([`is_temporary`]): only
    /// regular files whose names are exactly such a file's. A symlink is
    /// left, and never followed. What can't be removed is logged by its kind
    /// and tried again at the next start.
    ///
    /// Call it holding the data directory's lock, before anything is
    /// written: a file being written looks the same.
    pub(crate) fn remove_leftovers(&self) {
        let failed = |e: &std::io::Error| {
            // Never the name: it says whose secret it is.
            tracing::warn!(error = ?e.kind(), "key_leftovers_not_removed");
        };
        let entries = match fs::read_dir(&self.dir) {
            Ok(entries) => entries,
            Err(e) => return failed(&e),
        };
        for entry in entries {
            let removed = entry.and_then(|entry| {
                let ours = entry.file_name().to_str().is_some_and(is_temporary);
                if ours && entry.file_type()?.is_file() {
                    fs::remove_file(entry.path())?;
                }
                Ok(())
            });
            if let Err(e) = removed {
                failed(&e);
            }
        }
    }

    /// The directory's entries, kept across a power cut: until then a key
    /// just put in place may still be only in its temporary file, and a
    /// deleted one may come back.
    fn sync_dir(&self) -> Result<(), KeyStoreError> {
        File::open(&self.dir)
            .and_then(|dir| dir.sync_all())
            .map_err(io)
    }

    /// The file `name` is kept in.
    fn path(&self, name: &str) -> Result<PathBuf, KeyStoreError> {
        check_name(name)?;
        Ok(self.dir.join(name.replace('/', "__")))
    }

    /// A fresh 0600 file beside `path` holding `secret`, synced: its path.
    fn fresh(&self, path: &Path, secret: &[u8]) -> Result<PathBuf, KeyStoreError> {
        let file = path
            .file_name()
            .map_or_else(String::new, |n| n.to_string_lossy().into_owned());
        for _ in 0..TMP_TRIES {
            let n = TMP.fetch_add(1, Ordering::Relaxed);
            let tmp = self
                .dir
                .join(format!(".{file}.{}-{n}.tmp", std::process::id()));
            let mut out = match OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
                .open(&tmp)
            {
                Ok(out) => out,
                Err(e) if e.kind() == ErrorKind::AlreadyExists => continue,
                Err(e) => return Err(io(e)),
            };
            let written = out
                .set_permissions(fs::Permissions::from_mode(0o600))
                .and_then(|()| out.write_all(secret))
                .and_then(|()| out.sync_all());
            drop(out);
            return written.map(|()| tmp.clone()).map_err(|e| discard(&tmp, e));
        }
        Err(backend("no temporary key file could be made"))
    }
}

impl KeyStore for FileKeyStore {
    fn get(&self, name: &str) -> Result<Option<Zeroizing<Vec<u8>>>, KeyStoreError> {
        let path = self.path(name)?;
        // `O_NONBLOCK`: a FIFO planted at the name opens at once, to be
        // refused as not a regular file, instead of waiting for a writer.
        // A regular file ignores it.
        let mut file = match OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
            .open(&path)
        {
            Ok(file) => file,
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
            // `O_NOFOLLOW` on a symlink.
            Err(e) if e.raw_os_error() == Some(libc::ELOOP) => {
                return Err(backend("a key file is a symlink"));
            }
            Err(e) => return Err(io(e)),
        };
        read_private(&mut file, self.owner).map(Some)
    }

    fn put(&self, name: &str, secret: &[u8]) -> Result<(), KeyStoreError> {
        let path = self.path(name)?;
        let tmp = self.fresh(&path, secret)?;
        fs::rename(&tmp, &path).map_err(|e| discard(&tmp, e))?;
        self.sync_dir()
    }

    /// Linked into place, which refuses a name that exists (a symlink
    /// among them): the entry appears whole, or not at all.
    fn put_new(&self, name: &str, secret: &[u8]) -> Result<bool, KeyStoreError> {
        let path = self.path(name)?;
        let tmp = self.fresh(&path, secret)?;
        let linked = fs::hard_link(&tmp, &path);
        let _ = fs::remove_file(&tmp);
        match linked {
            Ok(()) => self.sync_dir().map(|()| true),
            Err(e) if e.kind() == ErrorKind::AlreadyExists => Ok(false),
            Err(e) => Err(io(e)),
        }
    }

    fn delete(&self, name: &str) -> Result<bool, KeyStoreError> {
        let removed = match fs::remove_file(self.path(name)?) {
            Ok(()) => true,
            // Synced too: it may be gone by a deletion whose sync failed.
            Err(e) if e.kind() == ErrorKind::NotFound => false,
            Err(e) => return Err(io(e)),
        };
        self.sync_dir().map(|()| removed)
    }
}

/// A key file's bytes: it must be a regular file `owner`'s alone.
fn read_private(file: &mut File, owner: u32) -> Result<Zeroizing<Vec<u8>>, KeyStoreError> {
    let meta = file.metadata().map_err(io)?;
    if !meta.is_file() {
        return Err(backend("a key file is not a regular file"));
    }
    if meta.uid() != owner || meta.mode() & 0o077 != 0 {
        return Err(backend(PRIVATE_FIX));
    }
    // Exactly the length it had, into a buffer made at that size, so the
    // buffer is never moved (and an old copy left behind); a file that grew
    // or shrank meanwhile is refused.
    let len = usize::try_from(meta.len()).map_err(|_| backend("a key file is too large"))?;
    let mut secret = Zeroizing::new(vec![0; len]);
    file.read_exact(&mut secret).map_err(io)?;
    if file.read(&mut *Zeroizing::new([0u8; 1])).map_err(io)? != 0 {
        return Err(backend("a key file changed while it was read"));
    }
    Ok(secret)
}

#[cfg(test)]
mod tests;
