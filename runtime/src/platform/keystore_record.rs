//! The keystore a data directory chose at its first open, kept in the
//! directory (`keystore-kind`): one line, `file` or `keyring`. A later open
//! uses it, so a node never moves to the other store and starts a second
//! identity there. Read and written only under the data directory's lock.

use std::fs::{self, OpenOptions};
use std::io::{ErrorKind, Read as _, Write as _};
use std::os::unix::fs::{MetadataExt as _, OpenOptionsExt as _};
use std::path::Path;

use super::keystore::KeyStoreError;
use super::open_keystore::{FILE, KEYRING};

/// The record's file name in the data directory.
pub const RECORD: &str = "keystore-kind";

/// What a record that can't be used is refused with: what it must be,
/// never what it held.
const UNREADABLE: &str = "this data directory's keystore record can't be read: it must be a \
     private file saying file or keyring";

/// The longest record read: `keyring` and a newline, with room to spare.
const MAX: u64 = 16;

fn unreadable() -> KeyStoreError {
    KeyStoreError::Backend(UNREADABLE.into())
}

/// The kind the data directory `data_dir` recorded, or `None` before its
/// first open.
///
/// # Errors
///
/// A record that isn't a regular file of this directory's owner with no
/// group or other bits (a symlink isn't followed), or that doesn't say
/// exactly `file` or `keyring`.
pub fn read(data_dir: &Path) -> Result<Option<&'static str>, KeyStoreError> {
    let path = data_dir.join(RECORD);
    let mut file = match OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(&path)
    {
        Ok(file) => file,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err(unreadable()),
    };
    let meta = file.metadata().map_err(|_| unreadable())?;
    let owner = fs::symlink_metadata(data_dir)
        .map_err(|_| unreadable())?
        .uid();
    if !meta.file_type().is_file()
        || meta.mode() & 0o077 != 0
        || meta.uid() != owner
        || meta.len() > MAX
    {
        return Err(unreadable());
    }
    let mut text = String::new();
    std::io::Read::take(&mut file, MAX)
        .read_to_string(&mut text)
        .map_err(|_| unreadable())?;
    match text.as_str() {
        "file\n" => Ok(Some(FILE)),
        "keyring\n" => Ok(Some(KEYRING)),
        _ => Err(unreadable()),
    }
}

/// Record `kind` for the data directory `data_dir`, atomically and 0600: a
/// fresh file beside it, synced, then renamed into place.
///
/// # Errors
///
/// [`KeyStoreError::Backend`] saying it couldn't be written, never a path.
pub fn write(data_dir: &Path, kind: &'static str) -> Result<(), KeyStoreError> {
    let failed = |_| KeyStoreError::Backend("the keystore record couldn't be written".into());
    let tmp = data_dir.join(format!(".{RECORD}.{}.tmp", std::process::id()));
    // One a crash left under this pid (in a container the daemon is the
    // same small pid at every start) would block every write: under the
    // lock nothing else writes it, so it goes. A symlink is removed, not
    // followed.
    match fs::remove_file(&tmp) {
        Ok(()) => {}
        Err(e) if e.kind() == ErrorKind::NotFound => {}
        Err(e) => return Err(failed(e)),
    }
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&tmp)
        .map_err(failed)?;
    let written = file
        .write_all(format!("{kind}\n").as_bytes())
        .and_then(|()| file.sync_all());
    drop(file);
    if let Err(e) = written.and_then(|()| fs::rename(&tmp, data_dir.join(RECORD))) {
        let _ = fs::remove_file(&tmp);
        return Err(failed(e));
    }
    // The rename itself, kept across a crash.
    if let Ok(dir) = fs::File::open(data_dir) {
        let _ = dir.sync_all();
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt as _;

    use super::*;

    #[test]
    fn a_record_reads_back_what_was_written() {
        let dir = tempfile::tempdir().unwrap();
        assert_eq!(read(dir.path()), Ok(None));
        write(dir.path(), KEYRING).unwrap();
        assert_eq!(read(dir.path()), Ok(Some(KEYRING)));
        let mode = fs::metadata(dir.path().join(RECORD)).unwrap().mode();
        assert_eq!(mode & 0o777, 0o600);
        write(dir.path(), FILE).unwrap();
        assert_eq!(read(dir.path()), Ok(Some(FILE)));
    }

    /// A temporary file a crash left under this process's name (in a
    /// container the daemon is the same small pid at every start) doesn't
    /// stop the record being written: it is replaced. A symlink there is
    /// removed, never followed.
    #[test]
    fn a_leftover_temporary_file_is_replaced() {
        let dir = tempfile::tempdir().unwrap();
        let tmp = dir
            .path()
            .join(format!(".{RECORD}.{}.tmp", std::process::id()));
        fs::write(&tmp, "left by a crash").unwrap();
        write(dir.path(), FILE).unwrap();
        assert_eq!(read(dir.path()), Ok(Some(FILE)));
        assert!(!tmp.exists());
        let elsewhere = dir.path().join("elsewhere");
        fs::write(&elsewhere, "untouched").unwrap();
        std::os::unix::fs::symlink(&elsewhere, &tmp).unwrap();
        write(dir.path(), KEYRING).unwrap();
        assert_eq!(read(dir.path()), Ok(Some(KEYRING)));
        assert_eq!(fs::read_to_string(&elsewhere).unwrap(), "untouched");
    }

    /// A record that isn't a private regular file saying file or keyring
    /// is refused, never read as some kind.
    #[test]
    fn a_record_that_isnt_one_is_refused() {
        let refused = |write_it: &dyn Fn(&Path)| {
            let dir = tempfile::tempdir().unwrap();
            write_it(dir.path());
            read(dir.path())
        };
        for text in [
            "",
            "file",
            "keyring",
            "auto\n",
            "FILE\n",
            "file\nfile\n",
            " file\n",
        ] {
            let got = refused(&|d: &Path| {
                fs::write(d.join(RECORD), text).unwrap();
                fs::set_permissions(d.join(RECORD), fs::Permissions::from_mode(0o600)).unwrap();
            });
            assert_eq!(got, Err(unreadable()), "{text:?}");
        }
        let readable = refused(&|d: &Path| {
            fs::write(d.join(RECORD), "file\n").unwrap();
            fs::set_permissions(d.join(RECORD), fs::Permissions::from_mode(0o644)).unwrap();
        });
        assert_eq!(readable, Err(unreadable()));
        let linked = refused(&|d: &Path| {
            fs::write(d.join("elsewhere"), "file\n").unwrap();
            fs::set_permissions(d.join("elsewhere"), fs::Permissions::from_mode(0o600)).unwrap();
            std::os::unix::fs::symlink(d.join("elsewhere"), d.join(RECORD)).unwrap();
        });
        assert_eq!(linked, Err(unreadable()));
        let directory = refused(&|d: &Path| fs::create_dir(d.join(RECORD)).unwrap());
        assert_eq!(directory, Err(unreadable()));
        let bytes = refused(&|d: &Path| {
            fs::write(d.join(RECORD), b"file\xff\n").unwrap();
            fs::set_permissions(d.join(RECORD), fs::Permissions::from_mode(0o600)).unwrap();
        });
        assert_eq!(bytes, Err(unreadable()));
    }

    /// A record that can't be written says so without a path, and leaves
    /// what was there: whether its temporary name or the record's own is
    /// taken by a directory, which neither a removal nor a rename replaces.
    #[test]
    fn a_record_that_cant_be_written_leaves_what_was_there() {
        let tmp = format!(".{RECORD}.{}.tmp", std::process::id());
        for taken in [tmp.as_str(), RECORD] {
            let dir = tempfile::tempdir().unwrap();
            fs::create_dir(dir.path().join(taken)).unwrap();
            let KeyStoreError::Backend(said) = write(dir.path(), FILE).unwrap_err() else {
                panic!("{taken}: not the keystore's failure")
            };
            assert_eq!(said, "the keystore record couldn't be written", "{taken}");
            let left: Vec<_> = fs::read_dir(dir.path())
                .unwrap()
                .map(|e| e.unwrap().file_name())
                .collect();
            assert_eq!(left, [taken], "no temporary file is left");
        }
    }
}
