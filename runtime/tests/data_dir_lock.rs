//! The data directory's lock (`daemon.lock`), as the Python runtime's
//! `DataDirLock` takes it: one runtime per data directory (ADR-011, phase
//! 1c). `flock` locks per open file, so two locks in this process exclude
//! each other as two processes do.

use std::os::unix::fs::PermissionsExt;

use agentconnect_runtime::data_dir::{DataDirLock, Holder, LOCK_FILE, LockError};

fn mode(path: &std::path::Path) -> u32 {
    std::fs::metadata(path).unwrap().permissions().mode() & 0o777
}

#[test]
fn the_lock_is_one_runtimes_and_says_whose() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("data");
    let lock = DataDirLock::acquire(&dir, Holder::Embedded, true).unwrap();
    assert_eq!(mode(&dir), 0o700);
    assert_eq!(mode(&dir.join(LOCK_FILE)), 0o600);
    let note = std::fs::read_to_string(dir.join(LOCK_FILE)).unwrap();
    assert_eq!(note, format!("embedded {}\n", std::process::id()));

    let err = DataDirLock::acquire(&dir, Holder::Daemon, true).unwrap_err();
    let LockError::Locked { kind, .. } = &err else {
        panic!("{err:?}");
    };
    assert_eq!(*kind, Some(Holder::Embedded));
    let pid = std::process::id();
    assert_eq!(
        err.to_string(),
        format!(
            "another agentconnect runtime (an embedded agent, pid {pid}) is using {}: stop it, \
             or use another data directory",
            dir.display()
        )
    );
    assert_eq!(
        DataDirLock::probe(&dir).unwrap(),
        (true, Some(Holder::Embedded))
    );

    // Released, it is free again, and the last note stays until the next
    // holder writes its own.
    drop(lock);
    assert_eq!(
        DataDirLock::probe(&dir).unwrap(),
        (false, Some(Holder::Embedded))
    );
    let mut again = DataDirLock::acquire(&dir, Holder::Mcp, true).unwrap();
    assert_eq!(DataDirLock::probe(&dir).unwrap(), (true, Some(Holder::Mcp)));
    again.release();
    again.release(); // twice is fine
    assert_eq!(
        DataDirLock::probe(&dir).unwrap(),
        (false, Some(Holder::Mcp))
    );
}

#[test]
fn a_tool_that_is_no_runtime_leaves_the_note() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    drop(DataDirLock::acquire(dir, Holder::Daemon, true).unwrap());
    let tool = DataDirLock::acquire(dir, Holder::Embedded, false).unwrap();
    assert_eq!(
        DataDirLock::probe(dir).unwrap(),
        (true, Some(Holder::Daemon))
    );
    drop(tool);
}

#[test]
fn a_note_that_isnt_a_runtimes_names_nobody() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    assert_eq!(
        DataDirLock::probe(dir).unwrap(),
        (false, None),
        "no lock file"
    );
    for note in ["", "daemon", "daemon x1", "robot 12", "daemon 12 extra"] {
        std::fs::write(dir.join(LOCK_FILE), note).unwrap();
        let held = DataDirLock::acquire(dir, Holder::Daemon, false).unwrap();
        let err = DataDirLock::acquire(dir, Holder::Daemon, true).unwrap_err();
        assert!(
            matches!(&err, LockError::Locked { kind: None, holder, .. } if holder == "unknown"),
            "{note:?}: {err:?}"
        );
        assert_eq!(DataDirLock::probe(dir).unwrap(), (true, None), "{note:?}");
        drop(held);
    }
}

#[test]
fn a_lock_this_user_cant_open_is_an_access_error() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    drop(DataDirLock::acquire(dir, Holder::Daemon, true).unwrap());
    let lock = dir.join(LOCK_FILE);
    std::fs::set_permissions(&lock, std::fs::Permissions::from_mode(0o000)).unwrap();
    if std::fs::File::open(&lock).is_ok() {
        return; // root opens anything: nothing to check here
    }
    assert!(matches!(DataDirLock::probe(dir), Err(LockError::Access(_))));
    // The system's reason, with the file it is about.
    let err = DataDirLock::acquire(dir, Holder::Daemon, true).unwrap_err();
    let says = format!("{}: Permission denied", lock.display());
    assert!(
        matches!(&err, LockError::Io(m) if m.starts_with(&says)),
        "{err:?}"
    );
}

#[test]
fn each_kind_is_named_and_a_path_through_a_file_is_an_error() {
    let tmp = tempfile::tempdir().unwrap();
    for (kind, says) in [(Holder::Daemon, "a daemon"), (Holder::Mcp, "an MCP server")] {
        let dir = tmp.path().join(says.replace(' ', "-"));
        let held = DataDirLock::acquire(&dir, kind, true).unwrap();
        let err = DataDirLock::acquire(&dir, Holder::Embedded, true).unwrap_err();
        assert!(err.to_string().contains(&format!("({says}, pid ")), "{err}");
        assert!(
            matches!(&err, LockError::Locked { kind: Some(k), pid: Some(pid), .. }
                if *k == kind && *pid == std::process::id()),
            "{err:?}"
        );
        drop(held);
    }
    // A data directory under a regular file can be neither made nor probed.
    let file = tmp.path().join("file");
    std::fs::write(&file, b"x").unwrap();
    let under = file.join("data");
    assert!(matches!(
        DataDirLock::acquire(&under, Holder::Daemon, true),
        Err(LockError::Io(_))
    ));
    assert!(matches!(DataDirLock::probe(&under), Err(LockError::Io(_))));
}

/// A symlink planted as the lock file, in a data directory that was once
/// loose, is refused: the note never overwrites the link's target.
#[test]
fn a_symlink_planted_as_the_lock_is_refused_and_its_target_kept() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("data");
    std::fs::create_dir(&dir).unwrap();
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o777)).unwrap();
    let target = tmp.path().join("notes.txt");
    std::fs::write(&target, "the user's own file\n").unwrap();
    std::os::unix::fs::symlink(&target, dir.join(LOCK_FILE)).unwrap();

    let err = DataDirLock::acquire(&dir, Holder::Daemon, true).unwrap_err();
    assert!(matches!(err, LockError::Io(_)), "{err:?}");
    assert!(matches!(DataDirLock::probe(&dir), Err(LockError::Io(_))));
    assert_eq!(
        std::fs::read_to_string(&target).unwrap(),
        "the user's own file\n"
    );
}

/// A lock file left looser than 0600 is tightened when the lock is taken.
#[test]
fn a_loose_lock_file_is_tightened() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    drop(DataDirLock::acquire(dir, Holder::Daemon, true).unwrap());
    let lock = dir.join(LOCK_FILE);
    std::fs::set_permissions(&lock, std::fs::Permissions::from_mode(0o666)).unwrap();
    drop(DataDirLock::acquire(dir, Holder::Daemon, true).unwrap());
    assert_eq!(mode(&lock), 0o600);
}

/// A lock file that is no regular file (a FIFO here) is refused.
#[test]
fn a_lock_that_is_no_regular_file_is_refused() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    let made = std::process::Command::new("mkfifo")
        .arg(dir.join(LOCK_FILE))
        .status()
        .unwrap();
    assert!(made.success());
    let err = DataDirLock::acquire(dir, Holder::Daemon, true).unwrap_err();
    assert!(
        err.to_string()
            .contains("not a regular file this user owns"),
        "{err}"
    );
}

/// A hard link planted as the lock file is refused, and the file it names
/// keeps its content: the lock must be the file's only name.
#[test]
fn a_hard_link_planted_as_the_lock_is_refused() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("data");
    std::fs::create_dir(&dir).unwrap();
    let target = tmp.path().join("notes.txt");
    std::fs::write(&target, "the user's own file\n").unwrap();
    std::fs::hard_link(&target, dir.join(LOCK_FILE)).unwrap();
    let err = DataDirLock::acquire(&dir, Holder::Daemon, true).unwrap_err();
    assert!(err.to_string().contains("has more than one link"), "{err}");
    assert_eq!(
        std::fs::read_to_string(&target).unwrap(),
        "the user's own file\n"
    );
}

/// A data directory this user may not chmod (here `/proc/self`, which
/// exists, so creating it succeeds): refused as another user's.
#[cfg(target_os = "linux")]
#[test]
fn a_directory_that_cant_be_tightened_is_refused() {
    let Err(err) = DataDirLock::acquire(std::path::Path::new("/proc/self"), Holder::Daemon, false)
    else {
        panic!("taken")
    };
    assert!(
        matches!(&err, LockError::OtherUser(dir) if dir == "/proc/self"),
        "{err:?}"
    );
}

/// The lock's I/O failures, injected: taking the lock, writing the
/// holder's note and probing it each fail as an I/O error, never as a lock
/// held or free.
#[test]
fn the_locks_io_failures_are_errors() {
    use agentconnect_runtime::data_dir::LockFault;
    use agentconnect_runtime::data_dir::lock_faults::arm;

    let dir = tempfile::tempdir().unwrap();
    for (point, what) in [(LockFault::Lock, "Lock"), (LockFault::Note, "Note")] {
        arm(point);
        let Err(err) = DataDirLock::acquire(dir.path(), Holder::Daemon, true) else {
            panic!("taken")
        };
        assert!(
            matches!(&err, LockError::Io(m) if m.contains(&format!("injected {what}"))),
            "{err:?}"
        );
    }
    arm(LockFault::Probe);
    let err = DataDirLock::probe(dir.path()).unwrap_err();
    assert!(
        matches!(&err, LockError::Io(m) if m.contains("injected Probe")),
        "{err:?}"
    );
    // Nothing armed: it works again.
    assert!(DataDirLock::acquire(dir.path(), Holder::Daemon, true).is_ok());
}
