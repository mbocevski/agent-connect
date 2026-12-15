//! The local API's Unix socket: where it is bound (`sockets.bind_path`),
//! and binding it so no other user can connect to it at any moment.
//!
//! A configured path too long to bind on every supported platform maps to
//! a short private path under `/tmp`, which the CLI and the SDK derive the
//! same way. The Python binds under a 0077 umask and then sets 0600; the
//! umask is process-wide, and changing it here would reach the node's other
//! threads, so this binds inside a fresh 0700 directory next to the socket,
//! sets 0600 there, and renames the socket into place.

use std::io;
use std::os::unix::fs::{DirBuilderExt, FileTypeExt, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};
use tokio::net::UnixListener;

/// The longest path the most restrictive supported platform can bind
/// (`MAX_SOCKET_PATH`: macOS's 104 bytes with the NUL).
pub const MAX_SOCKET_PATH: usize = 103;

/// The short sockets' root (`SHORT_ROOT`).
const SHORT_ROOT: &str = "/tmp";

/// The short sockets' directory's prefix (`SHORT_PREFIX`).
const SHORT_PREFIX: &str = "agentconnect-";

/// A private directory's mode (`PRIVATE_DIR`).
const PRIVATE_DIR: u32 = 0o700;

/// The socket's mode.
const SOCKET_MODE: u32 = 0o600;

/// The effective user's id.
fn euid() -> u32 {
    rustix::process::geteuid().as_raw()
}

/// `path` as `Path.resolve()` gives it: its directory's symlinks resolved,
/// where that directory exists.
fn resolve(path: &Path) -> PathBuf {
    let absolute = std::path::absolute(path).unwrap_or_else(|_| path.to_owned());
    match (absolute.parent(), absolute.file_name()) {
        (Some(dir), Some(name)) => dir
            .canonicalize()
            .map_or_else(|_| absolute.clone(), |dir| dir.join(name)),
        _ => absolute,
    }
}

/// Where the socket configured at `path` is bound and reached (`bind_path`).
#[must_use]
pub fn bind_path(path: &Path) -> PathBuf {
    if path.as_os_str().len() <= MAX_SOCKET_PATH {
        return path.to_owned();
    }
    let digest = Sha256::digest(resolve(path).as_os_str().as_encoded_bytes());
    let hex = digest[..8].iter().fold(String::new(), |mut hex, b| {
        use std::fmt::Write as _;
        let _ = write!(hex, "{b:02x}");
        hex
    });
    Path::new(SHORT_ROOT)
        .join(format!("{SHORT_PREFIX}{}", euid()))
        .join(format!("{hex}.sock"))
}

/// Why `dir` isn't a real directory, ours, with no group or other access
/// (`_private_dir_problem`).
fn private_dir_problem(dir: &Path) -> io::Result<Option<String>> {
    let st = std::fs::symlink_metadata(dir)?;
    let shown = dir.display();
    Ok(if st.file_type().is_symlink() || !st.is_dir() {
        Some(format!(
            "{shown} must be a directory, not a symlink or a file"
        ))
    } else if st.uid() != euid() {
        Some(format!("{shown} must be owned by this user"))
    } else if st.mode() & 0o7777 != PRIVATE_DIR {
        Some(format!("{shown} must have mode 0700"))
    } else {
        None
    })
}

/// Create the short socket's directory (0700) if needed, and check it is a
/// real directory, ours, with no group or other access (`prepare_bind_dir`).
///
/// # Errors
///
/// The file system's, or a directory that isn't safe to use
/// ([`io::ErrorKind::PermissionDenied`], with why).
pub fn prepare_bind_dir(socket: &Path) -> io::Result<()> {
    let dir = socket.parent().unwrap_or(Path::new("/"));
    match std::fs::DirBuilder::new().mode(PRIVATE_DIR).create(dir) {
        // A strict umask mustn't leave it 0500.
        Ok(()) => std::fs::set_permissions(dir, std::fs::Permissions::from_mode(PRIVATE_DIR))?,
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
        Err(e) => return Err(e),
    }
    match private_dir_problem(dir)? {
        Some(problem) => Err(io::Error::new(io::ErrorKind::PermissionDenied, problem)),
        None => Ok(()),
    }
}

/// Bind the local API's socket configured at `configured`: its bind path,
/// a stale socket there replaced, anything else there refused; 0600 from
/// the moment anyone could reach it. The path it is bound at.
///
/// # Errors
///
/// The file system's, or [`io::ErrorKind::AlreadyExists`] for a file there
/// that isn't a socket.
pub fn bind(configured: &Path) -> io::Result<(UnixListener, PathBuf)> {
    let path = bind_path(configured);
    if path != configured {
        prepare_bind_dir(&path)?;
    }
    bind_exactly(&path)
}

/// Bind a socket at `path` itself, as [`bind`] does after mapping a long
/// path: the restricted tier's socket, whose directory the gate checked.
///
/// # Errors
///
/// As [`bind`]'s.
pub fn bind_exactly(path: &Path) -> io::Result<(UnixListener, PathBuf)> {
    let path = path.to_owned();
    match std::fs::symlink_metadata(&path) {
        Ok(st) if st.file_type().is_socket() => std::fs::remove_file(&path)?,
        Ok(_) => {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                format!(
                    "{} exists and is not a socket; refusing to replace it",
                    path.display()
                ),
            ));
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    let dir = path.parent().unwrap_or(Path::new("/"));
    let name = path.file_name().unwrap_or_default();
    // A private directory beside it, so the socket is never reachable by
    // another user before its mode is set; then moved into place.
    let staging = staging_dir(dir)?;
    let staged = staging.join(name);
    let bound = (|| -> io::Result<UnixListener> {
        let listener = UnixListener::bind(&staged)?;
        std::fs::set_permissions(&staged, std::fs::Permissions::from_mode(SOCKET_MODE))?;
        std::fs::rename(&staged, &path)?;
        Ok(listener)
    })();
    let _ = std::fs::remove_file(&staged);
    let _ = std::fs::remove_dir(&staging);
    Ok((bound?, path))
}

/// A new directory in `dir` that only this user can enter.
fn staging_dir(dir: &Path) -> io::Result<PathBuf> {
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    loop {
        let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let staging = dir.join(format!(".agentconnect-bind-{}-{n}", std::process::id()));
        match std::fs::DirBuilder::new()
            .mode(PRIVATE_DIR)
            .create(&staging)
        {
            Ok(()) => {
                // A strict umask mustn't leave it 0500, nor a lax one wider.
                std::fs::set_permissions(&staging, std::fs::Permissions::from_mode(PRIVATE_DIR))?;
                return Ok(staging);
            }
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
            Err(e) => return Err(e),
        }
    }
}

/// Mark the socket used, so `/tmp` cleaners don't age it out (`os.utime`).
pub fn touch(path: &Path) {
    use rustix::fs::{AtFlags, CWD, Timespec, Timestamps, UTIME_NOW};
    let now = Timespec {
        tv_sec: 0,
        tv_nsec: UTIME_NOW,
    };
    let _ = rustix::fs::utimensat(
        CWD,
        path,
        &Timestamps {
            last_access: now,
            last_modification: now,
        },
        AtFlags::SYMLINK_NOFOLLOW,
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_short_path_is_bound_where_it_is_and_a_long_one_under_tmp() {
        let short = Path::new("/run/x/agentconnectd.sock");
        assert_eq!(bind_path(short), short);
        let long = PathBuf::from(format!("/{}/agentconnectd.sock", "d".repeat(120)));
        let bound = bind_path(&long);
        assert_eq!(
            bound.parent().unwrap(),
            Path::new(&format!("/tmp/agentconnect-{}", euid()))
        );
        let name = bound.file_name().unwrap().to_str().unwrap();
        assert_eq!(name.len(), 16 + ".sock".len(), "{name}");
        assert_eq!(bind_path(&long), bound, "the same path, the same socket");
    }

    /// A long path that names no file (it ends in `..`) can't be resolved
    /// beside its directory: it is hashed as it is spelled.
    #[test]
    fn a_long_path_naming_no_file_is_hashed_as_spelled() {
        let long = PathBuf::from(format!("/{}/..", "d".repeat(120)));
        let digest = Sha256::digest(long.as_os_str().as_encoded_bytes());
        let hex = digest[..8].iter().fold(String::new(), |mut hex, b| {
            use std::fmt::Write as _;
            let _ = write!(hex, "{b:02x}");
            hex
        });
        assert_eq!(
            bind_path(&long),
            Path::new(&format!("/tmp/agentconnect-{}", euid())).join(format!("{hex}.sock"))
        );
    }

    /// What the file system refuses is the caller's error, and nothing is
    /// left behind: a directory to bind in that can't be made, a socket
    /// whose directory is missing, and one under a file.
    #[test]
    fn a_socket_where_the_file_system_refuses_one_fails_with_its_error() {
        let dir = tempfile::tempdir().unwrap();
        let missing = dir.path().join("missing");
        let e = prepare_bind_dir(&missing.join("short/s.sock")).unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::NotFound);
        let e = bind_exactly(&missing.join("s.sock")).unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::NotFound);
        assert!(!missing.exists(), "nothing made");
        let file = dir.path().join("file");
        std::fs::write(&file, b"x").unwrap();
        let e = bind_exactly(&file.join("s.sock")).unwrap_err();
        assert_eq!(e.raw_os_error(), Some(libc::ENOTDIR), "{e}");
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 1);
        // A directory that exists but isn't this user's.
        let e = prepare_bind_dir(Path::new("/s.sock")).unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::PermissionDenied);
        // Root owns `/`, so root is told its mode instead.
        assert!(
            euid() == 0 || e.to_string() == "/ must be owned by this user",
            "{e}"
        );
    }

    #[tokio::test]
    async fn the_socket_is_0600_and_a_file_that_isnt_one_is_never_replaced() {
        let dir = tempfile::tempdir().unwrap();
        let at = dir.path().join("agentconnectd.sock");
        let (listener, bound) = bind(&at).unwrap();
        assert_eq!(bound, at);
        let st = std::fs::symlink_metadata(&at).unwrap();
        assert!(st.file_type().is_socket());
        assert_eq!(st.mode() & 0o777, SOCKET_MODE);
        // Nothing of the staging directory is left.
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 1);
        drop(listener);
        // A stale socket is replaced.
        let (_again, _) = bind(&at).unwrap();
        let file = dir.path().join("not-a-socket");
        std::fs::write(&file, b"x").unwrap();
        let refused = bind(&file).unwrap_err();
        assert_eq!(refused.kind(), io::ErrorKind::AlreadyExists);
        assert_eq!(std::fs::read(&file).unwrap(), b"x");
        touch(&at);
    }

    #[test]
    fn a_short_directory_that_isnt_private_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let short = dir.path().join("short");
        prepare_bind_dir(&short.join("s.sock")).unwrap();
        assert_eq!(
            std::fs::metadata(&short).unwrap().mode() & 0o7777,
            PRIVATE_DIR
        );
        std::fs::set_permissions(&short, std::fs::Permissions::from_mode(0o755)).unwrap();
        let e = prepare_bind_dir(&short.join("s.sock")).unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::PermissionDenied);
        assert!(e.to_string().ends_with("must have mode 0700"), "{e}");
        let file = dir.path().join("file");
        std::fs::write(&file, b"").unwrap();
        let e = prepare_bind_dir(&file.join("s.sock")).unwrap_err();
        assert!(e.to_string().ends_with("not a symlink or a file"), "{e}");
    }
}
