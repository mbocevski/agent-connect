//! Removing the temporary files a crash left beside the secrets it was
//! writing. Each writer puts a fresh file beside its own, then renames it
//! into place; a crash in between leaves that file, with the secret in it.

use std::io;
use std::path::Path;

/// Remove from `dir` the regular files whose names `ours` knows. A symlink
/// or a directory at such a name is left, and a symlink never followed. What
/// can't be removed goes to `failed`, and the rest still goes.
///
/// Call it only where nothing else can be writing such a file: one being
/// written looks the same.
pub(crate) fn remove(dir: &Path, ours: impl Fn(&str) -> bool, failed: impl Fn(&io::Error)) {
    let entries = match std::fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(e) => return failed(&e),
    };
    for entry in entries {
        let removed = entry.and_then(|entry| {
            if entry.file_name().to_str().is_some_and(&ours) && entry.file_type()?.is_file() {
                std::fs::remove_file(entry.path())?;
            }
            Ok(())
        });
        if let Err(e) = removed {
            failed(&e);
        }
    }
}

/// `file` taken apart as `.<name>.<run>.tmp`: the name of the file it was to
/// become, and what tells one temporary file of it from another.
pub(crate) fn parts(file: &str) -> Option<(&str, &str)> {
    file.strip_prefix('.')?
        .strip_suffix(".tmp")?
        .rsplit_once('.')
}

/// Whether `text` is a process id as it is written: no sign, no leading zero.
pub(crate) fn is_pid(text: &str) -> bool {
    text.parse::<u32>().is_ok_and(|n| n.to_string() == text)
}

/// Whether `run` is the 8 characters of `a-z0-9_` that the Python's
/// `keystore.write_private` gets from `tempfile.mkstemp`.
pub(crate) fn is_random(run: &str) -> bool {
    run.len() == 8
        && run
            .bytes()
            .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'_'))
}

/// Whether `run` is `<pid>-<n>`, `n` a counter in that process.
pub(crate) fn is_numbered(run: &str) -> bool {
    run.split_once('-')
        .is_some_and(|(pid, n)| is_pid(pid) && n.parse::<u64>().is_ok_and(|p| p.to_string() == n))
}
