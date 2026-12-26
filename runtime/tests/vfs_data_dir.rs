//! A data directory in a SQLite VFS (ADR-011 phase 4a), as the browser keeps
//! one on OPFS, here through SQLite's own VFS (`unix`), whose names are
//! paths: what is found before an open decides it, lost state is reported
//! before anything is created, and a wrong key is refused before anything is
//! written.

use agentconnect_core::{DbKey, Rng, VfsFiles};
use agentconnect_runtime::identity::DB_KEY;
use agentconnect_runtime::platform::{KeyStore, MemoryKeyStore, StorageError};
use agentconnect_runtime::vfs_data_dir::{
    DAEMON_DB, FIRST_START, Found, MLS_DB, VfsDataDir, begin_first_start, finish_first_start,
    survey,
};

/// The files of `dir`, by their names in the `unix` VFS.
struct DiskFiles(std::path::PathBuf);

impl DiskFiles {
    fn name(&self, file: &str) -> String {
        self.0.join(file).to_str().unwrap().to_owned()
    }

    fn bytes(&self) -> Vec<Vec<u8>> {
        [DAEMON_DB, MLS_DB]
            .iter()
            .map(|f| std::fs::read(self.0.join(f)).unwrap_or_default())
            .collect()
    }
}

fn storage(e: impl std::fmt::Display) -> agentconnect_core::Error {
    agentconnect_core::Error::Storage(e.to_string())
}

impl VfsFiles for DiskFiles {
    fn has_content(&self, name: &str) -> agentconnect_core::Result<bool> {
        Ok(std::fs::metadata(name).is_ok_and(|m| m.len() > 0))
    }

    fn copy(&self, from: &str, to: &str) -> agentconnect_core::Result<()> {
        std::fs::copy(from, to).map(drop).map_err(storage)
    }

    fn remove(&self, name: &str) -> agentconnect_core::Result<()> {
        match std::fs::remove_file(name) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(storage(e)),
            _ => Ok(()),
        }
    }
}

/// The names the data directory gives its files, made paths in `dir`.
struct Dir {
    _tmp: tempfile::TempDir,
    files: DiskFiles,
}

impl Dir {
    /// In RAM where the system has it: what is checked is which files are
    /// there, not that they survive, and on a busy disk the commits of the
    /// several data directories a test makes can take past its time limit.
    fn new() -> Self {
        let tmp = tempfile::tempdir_in("/dev/shm")
            .or_else(|_| tempfile::tempdir())
            .unwrap();
        let files = DiskFiles(tmp.path().to_owned());
        Self { _tmp: tmp, files }
    }

    fn survey(&self, keys: &dyn KeyStore) -> Result<Found, StorageError> {
        survey(&self.files, &|f| self.files.name(f), keys)
    }

    fn open(&self, keys: &dyn KeyStore, found: Found) -> Result<VfsDataDir, StorageError> {
        VfsDataDir::open("unix", &self.files, &|f| self.files.name(f), keys, found)
    }
}

fn new_key(keys: &MemoryKeyStore) {
    let key = DbKey::generate(&Rng::os().unwrap()).unwrap();
    keys.put(DB_KEY, key.as_bytes()).unwrap();
}

/// A member's data directory, made by a whole first start: its key in
/// `keys`, both files there.
fn member(dir: &Dir, keys: &MemoryKeyStore) {
    assert!(matches!(dir.survey(keys), Ok(Found::Nothing)));
    begin_first_start(keys).unwrap();
    drop(dir.open(keys, Found::Nothing).unwrap());
    finish_first_start(keys).unwrap();
    assert!(keys.get(FIRST_START).unwrap().is_none());
}

fn lost(r: Result<impl std::fmt::Debug, StorageError>) -> String {
    match r {
        Err(StorageError::Lost(why)) => why,
        other => panic!("not lost state: {other:?}"),
    }
}

#[test]
fn a_new_member_makes_both_databases_and_opens_them_again() {
    let (dir, keys) = (Dir::new(), MemoryKeyStore::new());
    member(&dir, &keys);
    assert!(matches!(dir.survey(&keys), Ok(Found::Both)));
    let opened = dir.open(&keys, Found::Both).unwrap();
    // Its journal can report a saved commit as failed.
    assert!(opened.daemon.faults().lone());
    assert_eq!(
        opened.daemon.schema_version().unwrap(),
        agentconnect_runtime::store::schema::SCHEMA_VERSION
    );
}

#[test]
fn a_key_gone_while_its_files_remain_is_lost_state_and_no_key_is_made() {
    let (dir, keys) = (Dir::new(), MemoryKeyStore::new());
    member(&dir, &keys);
    let without = MemoryKeyStore::new();
    assert!(lost(dir.survey(&without)).contains("database key is gone"));
    assert!(without.get(DB_KEY).unwrap().is_none(), "a key was made");
}

#[test]
fn databases_gone_while_the_key_remains_are_lost_state() {
    let (dir, keys) = (Dir::new(), MemoryKeyStore::new());
    member(&dir, &keys);
    for f in [DAEMON_DB, MLS_DB] {
        std::fs::remove_file(dir.files.0.join(f)).unwrap();
    }
    assert!(lost(dir.survey(&keys)).contains("databases are gone"));
}

/// One database without the other is lost state too, and the missing one
/// isn't made fresh: here the daemon database, with the MLS store kept,
/// which a fresh daemon file used to be made beside before the MLS store
/// was opened.
#[test]
fn one_database_gone_is_lost_state_and_isnt_made_again() {
    for gone in [DAEMON_DB, MLS_DB] {
        let (dir, keys) = (Dir::new(), MemoryKeyStore::new());
        member(&dir, &keys);
        std::fs::remove_file(dir.files.0.join(gone)).unwrap();
        assert!(lost(dir.survey(&keys)).contains(&format!("{gone} is gone")));
        assert!(lost(dir.open(&keys, Found::Both)).contains(&format!("{gone} is gone")));
        assert!(!dir.files.0.join(gone).exists(), "{gone} was made again");
    }
}

/// A wrong key is refused before anything is written: the key is checked
/// against both files before either is created, prepared or migrated.
#[test]
fn a_wrong_key_is_refused_before_any_file_changes() {
    let (dir, keys) = (Dir::new(), MemoryKeyStore::new());
    member(&dir, &keys);
    let before = dir.files.bytes();
    let other = MemoryKeyStore::new();
    new_key(&other);
    assert!(matches!(dir.survey(&other), Ok(Found::Both)));
    assert_eq!(
        dir.open(&other, Found::Both).err(),
        Some(StorageError::WrongKey)
    );
    assert_eq!(dir.files.bytes(), before);
}

/// What was found is what is opened: files that appeared after a survey
/// found none aren't taken for a new member's.
#[test]
fn an_open_for_a_new_member_refuses_files_that_appeared_since() {
    let (dir, keys) = (Dir::new(), MemoryKeyStore::new());
    member(&dir, &keys);
    assert!(lost(dir.open(&keys, Found::Nothing)).contains("appeared"));
}

/// A first start that stops after each of its steps: before it made a file,
/// it is finished on the next start; after it made one or both, the member
/// can't tell them from a later member's, so that is lost state.
#[test]
fn a_first_start_stopped_part_way_is_finished_or_lost() {
    // Its key kept, no file made yet: the next start finishes it.
    let (dir, keys) = (Dir::new(), MemoryKeyStore::new());
    begin_first_start(&keys).unwrap();
    let key = keys.get(DB_KEY).unwrap();
    assert!(matches!(dir.survey(&keys), Ok(Found::Nothing)));
    begin_first_start(&keys).unwrap();
    assert_eq!(keys.get(DB_KEY).unwrap(), key, "a second key was made");
    drop(dir.open(&keys, Found::Nothing).unwrap());
    finish_first_start(&keys).unwrap();
    assert!(matches!(dir.survey(&keys), Ok(Found::Both)));

    // Both files made, but not yet marked an existing member's (the tab died
    // before the marker's removal was kept): the key opens both, so that
    // first start is finished, and the member is kept.
    let (dir, keys) = (Dir::new(), MemoryKeyStore::new());
    begin_first_start(&keys).unwrap();
    drop(dir.open(&keys, Found::Nothing).unwrap());
    let found = dir.survey(&keys).unwrap();
    assert_eq!(found, Found::Unfinished);
    drop(dir.open(&keys, found).unwrap());
    finish_first_start(&keys).unwrap();
    assert!(matches!(dir.survey(&keys), Ok(Found::Both)));

    // Both files there, and a first start's key that doesn't open them: they
    // aren't that first start's, so that is lost state.
    let (dir, keys) = (Dir::new(), MemoryKeyStore::new());
    member(&dir, &keys);
    let other = MemoryKeyStore::new();
    begin_first_start(&other).unwrap();
    assert_eq!(dir.survey(&other).unwrap(), Found::Unfinished);
    let before = dir.files.bytes();
    assert!(lost(dir.open(&other, Found::Unfinished)).contains("first start stopped"));
    assert_eq!(dir.files.bytes(), before);

    // One file made.
    let (dir, keys) = (Dir::new(), MemoryKeyStore::new());
    begin_first_start(&keys).unwrap();
    drop(dir.open(&keys, Found::Nothing).unwrap());
    std::fs::remove_file(dir.files.0.join(MLS_DB)).unwrap();
    assert!(lost(dir.survey(&keys)).contains("first start stopped"));
}

/// A journal with bytes in it beside a database, as a worker that died
/// mid-transaction leaves one, doesn't stop an existing member's open: the
/// key is checked on a connection that may deal with it.
#[test]
fn a_journal_left_beside_a_database_doesnt_stop_the_open() {
    let (dir, keys) = (Dir::new(), MemoryKeyStore::new());
    member(&dir, &keys);
    let mut junk = vec![0u8; 4096];
    Rng::os().unwrap().fill(&mut junk).unwrap();
    std::fs::write(dir.files.0.join(format!("{MLS_DB}-journal")), &junk).unwrap();
    assert!(matches!(dir.survey(&keys), Ok(Found::Both)));
    drop(dir.open(&keys, Found::Both).unwrap());
}

/// A first start's files with a hot journal beside them (the tab died
/// mid-transaction): the key can't be checked read-only, so that is lost
/// state, and the check writes nothing, with the first start's key or
/// another. Read-write, it would roll the journal back first.
#[test]
fn an_unfinished_first_start_with_a_hot_journal_is_lost_and_left_as_it_was() {
    use agentconnect_runtime::platform::{SqlValue, Storage as _};

    // Every file in `d`, by name, with its bytes.
    let all = |d: &Dir| -> Vec<(String, Vec<u8>)> {
        let mut v: Vec<_> = std::fs::read_dir(&d.files.0)
            .unwrap()
            .map(|e| e.unwrap())
            .map(|e| {
                (
                    e.file_name().to_string_lossy().into_owned(),
                    std::fs::read(e.path()).unwrap(),
                )
            })
            .collect();
        v.sort();
        v
    };
    for wrong_key in [false, true] {
        let (made, keys) = (Dir::new(), MemoryKeyStore::new());
        begin_first_start(&keys).unwrap();
        let open = made.open(&keys, Found::Nothing).unwrap();
        // The crash: what the files are mid-transaction, journal included,
        // copied as a dead tab would leave them.
        let crashed = Dir::new();
        let filler = "x".repeat(1024);
        let _ = open.daemon.transaction(|tx| {
            tx.execute("PRAGMA cache_size = 1", &[])?;
            for i in 0..3000 {
                tx.execute(
                    "INSERT INTO kv VALUES (?, ?)",
                    &[
                        SqlValue::Text(format!("crash-{i}")),
                        SqlValue::Text(filler.clone()),
                    ],
                )?;
            }
            for f in [
                DAEMON_DB.to_owned(),
                MLS_DB.to_owned(),
                format!("{DAEMON_DB}-journal"),
            ] {
                let from = made.files.0.join(&f);
                if from.exists() {
                    std::fs::copy(&from, crashed.files.0.join(&f)).unwrap();
                }
            }
            Err::<(), _>(StorageError::Backend("rolled back".into()))
        });
        drop(open);
        let keys = if wrong_key {
            let other = MemoryKeyStore::new();
            begin_first_start(&other).unwrap();
            other
        } else {
            keys
        };
        let before = all(&crashed);
        assert!(
            before
                .iter()
                .any(|(n, b)| n.ends_with("-journal") && !b.is_empty()),
            "no hot journal to test with"
        );
        assert_eq!(crashed.survey(&keys).unwrap(), Found::Unfinished);
        assert!(
            lost(crashed.open(&keys, Found::Unfinished)).contains("first start stopped"),
            "wrong_key={wrong_key}"
        );
        assert_eq!(
            all(&crashed),
            before,
            "a byte changed (wrong_key={wrong_key})"
        );
    }
}

/// The errors an open can meet after a survey: the database key gone since,
/// an unfinished first start's file gone since, and an MLS store the key
/// doesn't open, or that can't be opened at all.
#[test]
fn an_open_reports_what_changed_since_the_survey() {
    // The database key gone since the survey.
    let (dir, keys) = (Dir::new(), MemoryKeyStore::new());
    member(&dir, &keys);
    assert_eq!(
        format!("{:?}", dir.open(&keys, Found::Both).unwrap()),
        "VfsDataDir"
    );
    keys.delete(DB_KEY).unwrap();
    assert!(matches!(
        dir.open(&keys, Found::Both),
        Err(StorageError::Backend(m)) if m.contains("database key is missing")
    ));

    // An unfinished first start's file gone since the survey.
    let (dir, keys) = (Dir::new(), MemoryKeyStore::new());
    begin_first_start(&keys).unwrap();
    drop(dir.open(&keys, Found::Nothing).unwrap());
    assert_eq!(dir.survey(&keys).unwrap(), Found::Unfinished);
    std::fs::remove_file(dir.files.0.join(MLS_DB)).unwrap();
    assert!(lost(dir.open(&keys, Found::Unfinished)).contains("first start stopped"));

    // Another member's MLS store beside this one's daemon database: the
    // daemon database opens, the MLS store refuses the key.
    let (dir, keys) = (Dir::new(), MemoryKeyStore::new());
    member(&dir, &keys);
    let (elsewhere, its_keys) = (Dir::new(), MemoryKeyStore::new());
    member(&elsewhere, &its_keys);
    std::fs::copy(elsewhere.files.0.join(MLS_DB), dir.files.0.join(MLS_DB)).unwrap();
    assert_eq!(
        dir.open(&keys, Found::Both).err(),
        Some(StorageError::WrongKey)
    );

    // An MLS store that isn't a file SQLite can open.
    std::fs::remove_file(dir.files.0.join(MLS_DB)).unwrap();
    std::fs::create_dir(dir.files.0.join(MLS_DB)).unwrap();
    std::fs::write(dir.files.0.join(MLS_DB).join("x"), b"x").unwrap();
    assert!(matches!(
        dir.open(&keys, Found::Both),
        Err(StorageError::Backend(_))
    ));
}
