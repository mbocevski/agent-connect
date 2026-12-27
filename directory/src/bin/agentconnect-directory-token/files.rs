//! Files only this user may change, and files that are safely on disk.

use std::fs::{self, File, OpenOptions};
use std::io::{ErrorKind, Read as _, Write as _};
use std::os::unix::fs::{MetadataExt as _, OpenOptionsExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};

use agentconnect_core::listing::is_text_char;

/// `text` with every character that could steer a terminal, or hide what is
/// written, replaced.
pub fn clean(text: &str) -> String {
    text.chars()
        .map(|c| if c == ' ' || is_text_char(c) { c } else { '?' })
        .collect()
}

pub fn shown(path: &Path) -> String {
    clean(&path.to_string_lossy())
}

/// Opens a file of this user's that nobody else may change, nor read if it is
/// `secret`. The checks are of the file that was opened, and a link is never
/// followed: what stands at the name may be swapped meanwhile.
pub fn open_own(path: &Path, secret: bool, write: bool) -> Result<File, String> {
    let name = shown(path);
    // `O_NONBLOCK`: a pipe at the name opens at once, to be refused below.
    let file = OpenOptions::new()
        .read(true)
        .write(write)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(path)
        .map_err(|e| match e.raw_os_error() {
            Some(libc::ELOOP) => format!("{name} is a link: name the file itself"),
            _ => format!("{name}: {e}"),
        })?;
    let found = file.metadata().map_err(|e| format!("{name}: {e}"))?;
    if !found.is_file() {
        return Err(format!("{name} isn't a regular file"));
    }
    owned(
        &name,
        found.uid(),
        rustix::process::geteuid().as_raw(),
        found.mode(),
        secret,
    )?;
    Ok(file)
}

/// Whether a file of `owner` with `mode` is safe for the user `me` to use.
fn owned(name: &str, owner: u32, me: u32, mode: u32, secret: bool) -> Result<(), String> {
    if owner != me {
        return Err(format!(
            "{name} belongs to the user {owner}, and this runs as {me}: run it as the file's owner"
        ));
    }
    let (others, what, fix) = if secret {
        (0o077, "read or change", "600")
    } else {
        (0o022, "change", "go-w")
    };
    if mode & others != 0 {
        return Err(format!(
            "other users may {what} {name} (mode {:03o}): run `chmod {fix}` on it",
            mode & 0o777
        ));
    }
    Ok(())
}

/// Makes `path` with `bytes` in it, on disk when this returns. A file that is
/// there already is never written over.
pub fn create(path: &Path, bytes: &[u8], mode: u32) -> Result<(), String> {
    let name = shown(path);
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(mode)
        .custom_flags(libc::O_CLOEXEC)
        .open(path)
        .map_err(|e| match e.kind() {
            ErrorKind::AlreadyExists => format!("{name} is there already, and isn't written over"),
            _ => format!("{name}: {e}"),
        })?;
    file.write_all(bytes)
        .and_then(|()| file.sync_all())
        .and_then(|()| File::open(folder(path))?.sync_all())
        .map_err(|e| {
            // Half a file is worse than none.
            let _ = fs::remove_file(path);
            format!("{name}: {e}")
        })
}

fn folder(path: &Path) -> PathBuf {
    match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p.to_owned(),
        _ => PathBuf::from("."),
    }
}

/// The start of a file that somebody else wrote, one byte past `max` at most.
pub fn read_some(path: &Path, max: usize) -> Result<Vec<u8>, String> {
    let mut bytes = Vec::new();
    let max = u64::try_from(max).unwrap_or(u64::MAX).saturating_add(1);
    File::open(path)
        .and_then(|f| f.take(max).read_to_end(&mut bytes))
        .map_err(|e| format!("{}: {e}", shown(path)))?;
    Ok(bytes)
}

/// Whether files can be made in `folder`, asked before anything is signed.
pub fn is_folder(folder: &Path) -> Result<(), String> {
    match fs::metadata(folder) {
        Ok(m) if m.is_dir() && m.permissions().mode() & 0o222 != 0 => Ok(()),
        Ok(_) => Err(format!("{} isn't a directory to write to", shown(folder))),
        Err(e) => Err(format!("{}: {e}", shown(folder))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_steers_a_terminal_is_replaced() {
        let odd = format!("a b{}c{}d{}", '\u{1b}', '\u{202e}', '\n');
        assert_eq!(clean(&odd), "a b?c?d?");
        assert_eq!(clean("café"), "café");
    }

    #[test]
    fn a_file_of_another_user_or_open_to_others_is_refused() {
        for (owner, mode, secret, fine) in [
            (7, 0o100_600, true, true),
            (7, 0o100_400, true, true),
            (8, 0o100_600, true, false),
            (0, 0o100_600, true, false),
            (7, 0o100_640, true, false),
            (7, 0o100_604, true, false),
            (7, 0o100_610, true, false),
            (7, 0o100_644, false, true),
            (7, 0o100_664, false, false),
            (7, 0o100_602, false, false),
            (8, 0o100_600, false, false),
        ] {
            let found = owned("f", owner, 7, mode, secret);
            assert_eq!(found.is_ok(), fine, "{owner} {mode:o} {secret}: {found:?}");
        }
    }

    #[test]
    fn a_link_a_directory_and_a_pipe_are_refused() {
        let dir = tempfile::tempdir().unwrap();
        let (file, link) = (dir.path().join("f"), dir.path().join("l"));
        create(&file, b"x", 0o600).unwrap();
        std::os::unix::fs::symlink(&file, &link).unwrap();
        assert!(open_own(&file, true, false).is_ok());
        assert!(open_own(&link, true, false).unwrap_err().contains("link"));
        let folder = open_own(dir.path(), false, false).unwrap_err();
        assert!(folder.contains("regular"), "{folder}");
        assert!(open_own(&dir.path().join("none"), true, false).is_err());
    }

    #[test]
    fn a_file_is_never_written_over() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("f");
        create(&file, b"first", 0o600).unwrap();
        assert!(
            create(&file, b"second", 0o600)
                .unwrap_err()
                .contains("already")
        );
        assert_eq!(fs::read(&file).unwrap(), b"first");
        assert_eq!(fs::metadata(&file).unwrap().mode() & 0o777, 0o600);
        assert!(create(&dir.path().join("none/f"), b"x", 0o600).is_err());
        assert_eq!(folder(Path::new("f")), Path::new("."));
    }

    #[test]
    fn a_place_for_the_files_must_be_a_directory() {
        let dir = tempfile::tempdir().unwrap();
        is_folder(dir.path()).unwrap();
        let file = dir.path().join("f");
        assert!(is_folder(&file).is_err());
        create(&file, b"x", 0o600).unwrap();
        assert!(is_folder(&file).is_err());
        assert!(read_some(&dir.path().join("none"), 1).is_err());
        assert_eq!(read_some(&file, 0).unwrap(), b"x");
    }
}
