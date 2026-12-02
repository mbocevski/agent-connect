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
    assert!(matches!(
        DataDirLock::acquire(dir, Holder::Daemon, true),
        Err(LockError::Io(_))
    ));
}

#[test]
fn each_kind_is_named_and_a_path_through_a_file_is_an_error() {
    let tmp = tempfile::tempdir().unwrap();
    for (kind, says) in [(Holder::Daemon, "a daemon"), (Holder::Mcp, "an MCP server")] {
        let dir = tmp.path().join(says.replace(' ', "-"));
        let held = DataDirLock::acquire(&dir, kind, true).unwrap();
        let err = DataDirLock::acquire(&dir, Holder::Embedded, true).unwrap_err();
        assert!(err.to_string().contains(&format!("({says}, pid ")), "{err}");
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
