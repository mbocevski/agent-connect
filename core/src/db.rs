//! An encrypted SQL database for a daemon's own records (ADR-003).
//!
//! The daemon keeps groups, members, Agent Cards, join requests, events and
//! its durable inbox and outbox (which hold message plaintext while a
//! message is in flight) in a SQLite schema of its own. [`EncryptedDb`] is
//! that database: a SQLCipher file keyed exactly like [`SqliteStore`]
//! (ADR-002), so every page, the journal and the WAL are encrypted and
//! authenticated and there is no unencrypted on-disk mode.
//!
//! Its key is derived from the store's [`DbKey`] with
//! [`DbKey::derive`] under [`DAEMON_DB_INFO`], so the daemon keeps one key in
//! its keystore and no two files share a key.
//!
//! [`SqliteStore`]: crate::SqliteStore

#[cfg(feature = "sqlite")]
use std::path::Path;
#[cfg(feature = "sqlite")]
use std::sync::{Mutex, MutexGuard};

#[cfg(feature = "sqlite")]
use rusqlite::types::{FromSql, FromSqlError, FromSqlResult, ToSql, ToSqlOutput, ValueRef};
#[cfg(feature = "sqlite")]
use rusqlite::{Connection, OpenFlags, params_from_iter};

#[cfg(feature = "sqlite")]
use crate::error::{Error, Result, storage};
#[cfg(feature = "sqlite")]
use crate::provider::{DbKey, open_keyed};

/// Sets OpenSSL up for SQLCipher, once per process, without OpenSSL's
/// exit-time cleanup. Every SQLite connection opens after it: through
/// [`open_connection`] and [`open_memory`] here, and the relay calls it
/// before its sqlx pools (`scripts/tests/test_sqlite_openers.py` checks).
/// Without the `sqlite` feature it does nothing.
///
/// Why: SQLCipher runs on OpenSSL, which by default frees its state in an
/// `atexit` handler on the main thread (`OPENSSL_cleanup`). A worker thread
/// that used SQLCipher and exits at the same time frees its share of that
/// state in OpenSSL's thread-stop handler, and the two race: a double free
/// and a SIGABRT at exit (`OPENSSL_cleanup` -> `ossl_cleanup_thread` against
/// `init_thread_stop`, seen in the relay's tests and a runtime's exit with
/// SQLCipher 4.19). rust-openssl's `openssl_sys::init` initialises OpenSSL
/// with `OPENSSL_INIT_NO_ATEXIT` (OpenSSL 1.1.1b and later), so the handler
/// is never registered and the process frees nothing at exit. It must run
/// before anything else initialises OpenSSL, which SQLCipher does when it
/// opens a connection.
///
/// It also finishes SQLCipher's own initialisation before it returns, in
/// whichever thread gets there first, while every other thread waits. SQLite
/// marks itself initialised before SQLCipher's `SQLITE_EXTRA_INIT` has run, and
/// runs that outside its mutex, so a thread that opens a connection while
/// another is still in it finds SQLite ready, keys the file, and gets
/// SQLCipher's generic "PRAGMA key requires a key of one or more characters"
/// (result code 1) for a good 32-byte key. Seen about once in 1,500 starts of
/// a test binary under heavy load, in two of its parallel tests at once.
pub fn init_sqlite() {
    // In the browser SQLCipher doesn't use OpenSSL (`sqlite-wasm-rs`).
    #[cfg(all(
        feature = "sqlite",
        not(all(target_family = "wasm", target_os = "unknown"))
    ))]
    {
        openssl_sys::init();
        // Opening a connection runs SQLite's initialisation, SQLCipher's
        // included, to its end in this thread, while every other thread waits
        // for the answer.
        let _ = first_open(&FIRST_OPEN, Connection::open_in_memory);
    }
}

/// What the process's first connection found: it opened, or why it didn't.
/// Recorded, so that a failure there is every later open's failure and not
/// one that lets them go on against an SQLCipher whose set-up never finished.
#[cfg(all(
    feature = "sqlite",
    not(all(target_family = "wasm", target_os = "unknown"))
))]
type FirstOpen = std::sync::OnceLock<std::result::Result<(), String>>;

#[cfg(all(
    feature = "sqlite",
    not(all(target_family = "wasm", target_os = "unknown"))
))]
static FIRST_OPEN: FirstOpen = FirstOpen::new();

/// Runs `open` once in `cell`, whichever thread asks first, and answers with
/// what it found to every caller.
#[cfg(all(
    feature = "sqlite",
    not(all(target_family = "wasm", target_os = "unknown"))
))]
fn first_open(
    cell: &FirstOpen,
    open: impl FnOnce() -> rusqlite::Result<Connection>,
) -> rusqlite::Result<()> {
    match cell.get_or_init(|| open().map(drop).map_err(|e| e.to_string())) {
        Ok(()) => Ok(()),
        Err(why) => Err(rusqlite::Error::SqliteFailure(
            rusqlite::ffi::Error::new(rusqlite::ffi::SQLITE_ERROR),
            Some(format!("SQLite could not initialise: {why}")),
        )),
    }
}

/// [`init_sqlite`], and the answer of the process's first open: an error if
/// SQLite or SQLCipher could not initialise, which every later open then
/// gives too.
#[cfg(all(
    feature = "sqlite",
    not(all(target_family = "wasm", target_os = "unknown"))
))]
fn initialised() -> rusqlite::Result<()> {
    init_sqlite();
    first_open(&FIRST_OPEN, Connection::open_in_memory)
}

/// [`init_sqlite`], and an error if the process's first open found SQLite or
/// SQLCipher unable to initialise: for a caller that opens its connections
/// itself (the relay's sqlx pools) and must refuse to start on it, as
/// [`open_connection`] and the other helpers refuse to open. Without the
/// `sqlite` feature, or in the browser, there is nothing to fail.
///
/// # Errors
///
/// Why the first open failed.
#[allow(clippy::missing_const_for_fn)]
pub fn init_sqlite_checked() -> Result<(), String> {
    #[cfg(all(
        feature = "sqlite",
        not(all(target_family = "wasm", target_os = "unknown"))
    ))]
    {
        initialised().map_err(|e| e.to_string())
    }
    #[cfg(not(all(
        feature = "sqlite",
        not(all(target_family = "wasm", target_os = "unknown"))
    )))]
    {
        init_sqlite();
        Ok(())
    }
}

/// [`init_sqlite`] where there is no first open to record (the browser).
#[cfg(all(feature = "sqlite", target_family = "wasm", target_os = "unknown"))]
#[allow(clippy::unnecessary_wraps)]
fn initialised() -> rusqlite::Result<()> {
    init_sqlite();
    Ok(())
}

/// Opens a SQLite connection at `path`, after [`init_sqlite`].
///
/// # Errors
///
/// rusqlite's error opening the file.
#[cfg(feature = "sqlite")]
pub fn open_connection(path: &Path, flags: OpenFlags) -> rusqlite::Result<Connection> {
    init_sqlite();
    initialised()?;
    Connection::open_with_flags(path, flags)
}

/// Opens the SQLite connection `name` in the VFS `vfs`, after
/// [`init_sqlite`]: how the browser reaches its files (ADR-011 phase 4a).
///
/// # Errors
///
/// rusqlite's error opening it.
#[cfg(feature = "sqlite")]
pub fn open_connection_in(name: &str, flags: OpenFlags, vfs: &str) -> rusqlite::Result<Connection> {
    init_sqlite();
    initialised()?;
    Connection::open_with_flags_and_vfs(name, flags, vfs)
}

/// Opens a private in-memory SQLite database, after [`init_sqlite`].
///
/// # Errors
///
/// rusqlite's error opening it.
#[cfg(feature = "sqlite")]
pub fn open_memory() -> rusqlite::Result<Connection> {
    init_sqlite();
    initialised()?;
    Connection::open_in_memory()
}

/// HKDF `info` for the daemon database key, derived from the MLS store's
/// [`DbKey`].
pub const DAEMON_DB_INFO: &[u8] = b"agentconnect/v0/daemon-db-key";

/// A SQL value: `NULL`, a 64-bit integer, a float, UTF-8 text or a blob.
///
/// Its own type rather than rusqlite's, so that the runtime's storage seam
/// builds without SQLite (the browser build, ADR-011); it converts to and
/// from rusqlite only here.
#[derive(Clone, PartialEq)]
pub enum SqlValue {
    /// `NULL`.
    Null,
    /// A 64-bit signed integer.
    Integer(i64),
    /// A 64-bit float. SQLite stores NaN as `NULL`, and a column with
    /// `REAL` affinity gives -0.0 back as 0.0: SQLite's behaviour, not this
    /// conversion's.
    Real(f64),
    /// UTF-8 text.
    Text(String),
    /// A blob.
    Blob(Vec<u8>),
}

/// Text and blobs by their size only: message bodies and keys are among them.
impl std::fmt::Debug for SqlValue {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Null => f.write_str("Null"),
            Self::Integer(i) => write!(f, "Integer({i})"),
            Self::Real(r) => write!(f, "Real({r})"),
            Self::Text(t) => write!(f, "Text({} bytes)", t.len()),
            Self::Blob(b) => write!(f, "Blob({} bytes)", b.len()),
        }
    }
}

#[cfg(feature = "sqlite")]
impl ToSql for SqlValue {
    fn to_sql(&self) -> rusqlite::Result<ToSqlOutput<'_>> {
        Ok(ToSqlOutput::Borrowed(match self {
            Self::Null => ValueRef::Null,
            Self::Integer(i) => ValueRef::Integer(*i),
            Self::Real(r) => ValueRef::Real(*r),
            Self::Text(t) => ValueRef::Text(t.as_bytes()),
            Self::Blob(b) => ValueRef::Blob(b),
        }))
    }
}

#[cfg(feature = "sqlite")]
impl FromSql for SqlValue {
    fn column_result(value: ValueRef<'_>) -> FromSqlResult<Self> {
        Ok(match value {
            ValueRef::Null => Self::Null,
            ValueRef::Integer(i) => Self::Integer(i),
            ValueRef::Real(r) => Self::Real(r),
            ValueRef::Text(t) => Self::Text(
                std::str::from_utf8(t)
                    .map_err(|e| FromSqlError::Other(Box::new(e)))?
                    .to_owned(),
            ),
            ValueRef::Blob(b) => Self::Blob(b.to_vec()),
        })
    }
}

/// The result of [`EncryptedDb::execute`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Executed {
    /// Rows changed by the statement (SQLite `changes()`).
    pub changes: u64,
    /// The rowid of the last successful `INSERT` on this connection.
    pub last_insert_rowid: i64,
}

/// A SQLCipher database with a schema chosen by the caller.
///
/// One connection behind a mutex, so it can be shared across threads.
/// `PRAGMA secure_delete` is on, so deleted rows are overwritten in the
/// (encrypted) file rather than left in free pages.
#[cfg(feature = "sqlite")]
pub struct EncryptedDb {
    conn: Mutex<Option<Connection>>,
}

#[cfg(feature = "sqlite")]
impl std::fmt::Debug for EncryptedDb {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("EncryptedDb")
    }
}

#[cfg(feature = "sqlite")]
impl EncryptedDb {
    /// Opens or creates the encrypted database at `path` under `key`.
    ///
    /// # Errors
    ///
    /// - [`Error::StorageKey`] if `key` doesn't decrypt the file (a wrong
    ///   key, or a file that isn't an encrypted database, such as a
    ///   cleartext SQLite file).
    /// - [`Error::Storage`] on any other SQLite error.
    pub fn open(path: &Path, key: &DbKey) -> Result<Self> {
        let conn = open_keyed(path, key, OpenFlags::default())?;
        conn.execute_batch("PRAGMA secure_delete = ON;")
            .map_err(storage)?;
        Ok(Self {
            conn: Mutex::new(Some(conn)),
        })
    }

    fn lock(&self) -> Result<MutexGuard<'_, Option<Connection>>> {
        self.conn
            .lock()
            .map_err(|_| Error::Storage("database lock poisoned".into()))
    }

    fn with<T>(&self, f: impl FnOnce(&Connection) -> Result<T>) -> Result<T> {
        let guard = self.lock()?;
        let conn = guard
            .as_ref()
            .ok_or_else(|| Error::Storage("database is closed".into()))?;
        f(conn)
    }

    /// Runs one statement and returns every row it produces (none for most
    /// writes). `params` bind to `?` placeholders in order.
    ///
    /// # Errors
    ///
    /// [`Error::Storage`] on a SQL error, or if the database is closed.
    pub fn query(&self, sql: &str, params: &[SqlValue]) -> Result<Vec<Vec<SqlValue>>> {
        self.with(|conn| {
            let mut stmt = conn.prepare_cached(sql).map_err(storage)?;
            let width = stmt.column_count();
            let mut rows = stmt.query(params_from_iter(params)).map_err(storage)?;
            let mut out = Vec::new();
            while let Some(row) = rows.next().map_err(storage)? {
                let mut values = Vec::with_capacity(width);
                for i in 0..width {
                    values.push(row.get::<_, SqlValue>(i).map_err(storage)?);
                }
                out.push(values);
            }
            Ok(out)
        })
    }

    /// Runs one statement for its effect.
    ///
    /// # Errors
    ///
    /// [`Error::Storage`] on a SQL error, or if the database is closed.
    pub fn execute(&self, sql: &str, params: &[SqlValue]) -> Result<Executed> {
        self.with(|conn| {
            let mut stmt = conn.prepare_cached(sql).map_err(storage)?;
            let mut rows = stmt.query(params_from_iter(params)).map_err(storage)?;
            while rows.next().map_err(storage)?.is_some() {}
            drop(rows);
            Ok(Executed {
                changes: conn.changes(),
                last_insert_rowid: conn.last_insert_rowid(),
            })
        })
    }

    /// Runs several `;`-separated statements without parameters (schema
    /// setup, pragmas).
    ///
    /// # Errors
    ///
    /// [`Error::Storage`] on a SQL error, or if the database is closed.
    pub fn execute_batch(&self, sql: &str) -> Result<()> {
        self.with(|conn| conn.execute_batch(sql).map_err(storage))
    }

    /// Closes the connection. Later calls fail with [`Error::Storage`].
    ///
    /// # Errors
    ///
    /// [`Error::Storage`] if SQLite can't close the connection cleanly.
    pub fn close(&self) -> Result<()> {
        let conn = self.lock()?.take();
        match conn {
            Some(c) => c.close().map_err(|(_, e)| storage(e)),
            None => Ok(()),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use super::*;
    use crate::rng::Rng;

    const MARKER: &str = "PLAINTEXT-MARKER-daemon-record";

    fn key(label: &str) -> DbKey {
        DbKey::generate(&Rng::for_test(label)).unwrap()
    }

    /// Every message and key stored passes through a value: it prints as
    /// its type and size.
    #[test]
    fn a_value_prints_without_its_content() {
        let bytes = MARKER.as_bytes().to_vec();
        let text = format!("{:?}", SqlValue::Text(MARKER.into()));
        let blob = format!("{:?}", SqlValue::Blob(bytes.clone()));
        assert!(!text.contains(MARKER), "{text}");
        assert!(
            !blob.contains(&format!("{:?}", &bytes[..4])[1..11]),
            "{blob}"
        );
        assert_eq!(text, format!("Text({} bytes)", bytes.len()));
        assert_eq!(blob, format!("Blob({} bytes)", bytes.len()));
        assert_eq!(format!("{:?}", SqlValue::Null), "Null");
        assert_eq!(format!("{:?}", SqlValue::Integer(-7)), "Integer(-7)");
        assert_eq!(format!("{:?}", SqlValue::Real(0.5)), "Real(0.5)");
    }

    fn path(dir: &tempfile::TempDir) -> PathBuf {
        dir.path().join("daemon.db")
    }

    fn dir_bytes(dir: &Path) -> Vec<u8> {
        let mut out = Vec::new();
        for entry in std::fs::read_dir(dir).unwrap() {
            out.extend(std::fs::read(entry.unwrap().path()).unwrap());
        }
        out
    }

    fn contains(haystack: &[u8], needle: &[u8]) -> bool {
        haystack.windows(needle.len()).any(|w| w == needle)
    }

    fn fill(db: &EncryptedDb) {
        db.execute_batch(
            "PRAGMA journal_mode = WAL; CREATE TABLE t (id INTEGER PRIMARY KEY, body TEXT, raw BLOB)",
        )
        .unwrap();
        for _ in 0..50 {
            db.execute(
                "INSERT INTO t (body, raw) VALUES (?, ?)",
                &[
                    SqlValue::Text(MARKER.into()),
                    SqlValue::Blob(MARKER.as_bytes().to_vec()),
                ],
            )
            .unwrap();
        }
    }

    /// Every variant, with the extremes a conversion could lose (the
    /// integer bounds, the largest and smallest floats, empty and
    /// non-ASCII text with a NUL, empty blobs), comes back as it went in.
    /// The process's first open failing is every open's failure: a later one
    /// isn't let through against an SQLCipher whose set-up never finished, and
    /// the opener isn't run again.
    #[cfg(not(all(target_family = "wasm", target_os = "unknown")))]
    #[test]
    fn a_failed_first_open_is_the_failure_of_every_open_after_it() {
        let cell = FirstOpen::new();
        let calls = std::cell::Cell::new(0);
        let first = first_open(&cell, || {
            calls.set(calls.get() + 1);
            Err(rusqlite::Error::SqliteFailure(
                rusqlite::ffi::Error::new(rusqlite::ffi::SQLITE_NOMEM),
                None,
            ))
        })
        .unwrap_err();
        assert!(
            first.to_string().contains("could not initialise"),
            "{first}"
        );
        // Even an opener that would work isn't tried, and answers the same.
        let later = first_open(&cell, || {
            calls.set(calls.get() + 1);
            Connection::open_in_memory()
        })
        .unwrap_err();
        assert_eq!(first.to_string(), later.to_string());
        assert_eq!(calls.get(), 1);
        // And a first open that works is the answer for the later ones.
        let ok = FirstOpen::new();
        first_open(&ok, Connection::open_in_memory).unwrap();
        first_open(&ok, || panic!("opened again")).unwrap();
    }

    /// `init_sqlite_checked` answers with the process's first open: when that
    /// failed, it is an error that says why, not `Ok`. Run in a child process
    /// (the first open is the process's one), where the outcome is set to a
    /// failure before anything opens SQLite.
    #[cfg(not(all(target_family = "wasm", target_os = "unknown")))]
    #[test]
    fn init_sqlite_checked_gives_the_failure_of_the_first_open() {
        const CHILD: &str = "AC_TEST_FIRST_OPEN_FAILED";
        if std::env::var_os(CHILD).is_some() {
            FIRST_OPEN.set(Err("it broke".to_owned())).unwrap();
            let err = init_sqlite_checked().unwrap_err();
            println!("checked={err}");
            std::process::exit(0);
        }
        let out = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "db::tests::init_sqlite_checked_gives_the_failure_of_the_first_open",
                "--nocapture",
                "--test-threads=1",
            ])
            .env(CHILD, "1")
            .output()
            .unwrap();
        let said = String::from_utf8_lossy(&out.stdout);
        assert!(out.status.success(), "{:?}: {said}", out.status);
        assert!(
            said.contains("checked=") && said.contains("it broke"),
            "{said}"
        );
    }

    /// Nothing outside the process names code for it to load: a config file
    /// that names an OpenSSL module (`OPENSSL_CONF`, `OPENSSL_MODULES`)
    /// loads none of it when the core opens a database. Each open runs in a
    /// child process, as OpenSSL starts once in each. The module's
    /// constructor writes a file, so a load shows whatever OpenSSL makes of
    /// the module afterwards; a program that loads it by hand shows first
    /// that it does.
    #[cfg(not(all(target_family = "wasm", target_os = "unknown")))]
    #[test]
    fn a_module_the_openssl_config_names_isnt_loaded() {
        const CHILD: &str = "AC_TEST_OPENSSL_CONFIG_CHILD";
        const LOADED: &str = "AC_TEST_MODULE_LOADED";
        if let Some(dir) = std::env::var_os(CHILD) {
            let file = std::path::Path::new(&dir).join("db.sqlite3");
            let db = EncryptedDb::open(&file, &key("config")).unwrap();
            db.execute_batch("CREATE TABLE t (x); INSERT INTO t VALUES (1)")
                .unwrap();
            println!("opened");
            std::process::exit(0);
        }
        let dir = tempfile::tempdir().unwrap();
        let at = |name: &str| dir.path().join(name);
        let source = format!(
            "#include <stdio.h>\n#include <stdlib.h>\n\
             __attribute__((constructor)) static void loaded(void) {{\n\
             const char *p = getenv(\"{LOADED}\");\n\
             FILE *f = p ? fopen(p, \"w\") : NULL;\n\
             if (f) fclose(f);\n}}\n"
        );
        std::fs::write(at("module.c"), source).unwrap();
        let run = |command: &mut std::process::Command| {
            let out = command.output().unwrap();
            let said = String::from_utf8_lossy(&out.stdout).into_owned();
            let err = String::from_utf8_lossy(&out.stderr).into_owned();
            assert!(out.status.success(), "{command:?}: {said}{err}");
            said
        };
        run(std::process::Command::new("cc")
            .args(["-shared", "-fPIC", "-o"])
            .arg(at("named.so"))
            .arg(at("module.c")));
        let loader = "#include <dlfcn.h>\n\
             int main(int n, char **a) { return n > 1 && dlopen(a[1], RTLD_NOW) ? 0 : 1; }\n";
        std::fs::write(at("loader.c"), loader).unwrap();
        run(std::process::Command::new("cc")
            .arg("-o")
            .arg(at("loader"))
            .arg(at("loader.c"))
            .arg("-ldl"));
        run(std::process::Command::new(at("loader"))
            .arg(at("named.so"))
            .env(LOADED, at("loaded")));
        std::fs::remove_file(at("loaded")).expect("a load shows");
        std::fs::write(
            at("openssl.cnf"),
            format!(
                "openssl_conf = init\n[init]\nproviders = provs\n[provs]\n\
                 default = base\nnamed = module\n[base]\nactivate = 1\n\
                 [module]\nmodule = {}\nactivate = 1\n",
                at("named.so").display()
            ),
        )
        .unwrap();
        let said = run(std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "db::tests::a_module_the_openssl_config_names_isnt_loaded",
                "--nocapture",
                "--test-threads=1",
            ])
            .env(CHILD, dir.path())
            .env(LOADED, at("loaded"))
            .env("OPENSSL_CONF", at("openssl.cnf"))
            .env("OPENSSL_MODULES", dir.path()));
        assert!(said.contains("opened"), "{said}");
        assert!(!at("loaded").exists(), "the config's module was loaded");
    }

    /// What a config file says of OpenSSL's algorithms never weakens a
    /// database. A broken file, or one that prefers other algorithms, changes
    /// nothing: the database from before opens and a new one has the same
    /// cipher settings. One that leaves OpenSSL without the algorithms
    /// SQLCipher needs has both opens refused. Either way what was written
    /// opens afterwards without the config.
    #[cfg(not(all(target_family = "wasm", target_os = "unknown")))]
    #[test]
    fn an_openssl_config_never_weakens_a_database() {
        const CHILD: &str = "AC_TEST_OPENSSL_DEFAULTS_CHILD";
        let open = |file: &Path| EncryptedDb::open(file, &key("defaults"));
        let settings =
            |db: &EncryptedDb| format!("{:?}", db.query("PRAGMA cipher_settings", &[]).unwrap());
        let rows = |db: &EncryptedDb| db.query("SELECT body FROM t", &[]).unwrap().len();
        if let Some(dir) = std::env::var_os(CHILD) {
            let at = |name: &str| Path::new(&dir).join(name);
            match open(&at("before.db")) {
                Ok(db) => println!("before: {}", rows(&db)),
                Err(e) => println!("before: {e}"),
            }
            match open(&at("new.db")) {
                Ok(db) => {
                    fill(&db);
                    println!("new: {}", settings(&db));
                }
                Err(e) => println!("new: {e}"),
            }
            std::process::exit(0);
        }
        let section = |name: &str, line: &str| {
            format!("openssl_conf = init\n[init]\n{name} = named\n[named]\n{line}\n")
        };
        for (config, opens) in [
            ("openssl_conf = init\n[init\nproviders".to_owned(), true),
            (
                section("alg_section", "default_properties = ?provider=legacy"),
                true,
            ),
            (
                section("alg_section", "default_properties = provider=legacy"),
                false,
            ),
            (section("providers", "null = on\n[on]\nactivate = 1"), false),
        ] {
            let dir = tempfile::tempdir().unwrap();
            let at = |name: &str| dir.path().join(name);
            let db = open(&at("before.db")).unwrap();
            fill(&db);
            let usual = settings(&db);
            drop(db);
            std::fs::write(at("openssl.cnf"), &config).unwrap();
            let out = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "db::tests::an_openssl_config_never_weakens_a_database",
                    "--nocapture",
                    "--test-threads=1",
                ])
                .env(CHILD, dir.path())
                .env("AC_TEST_SEED", crate::rng::test_seed().to_string())
                .env("OPENSSL_CONF", at("openssl.cnf"))
                .output()
                .unwrap();
            let said = String::from_utf8_lossy(&out.stdout);
            assert!(out.status.success(), "{config}: {said}");
            assert_eq!(rows(&open(&at("before.db")).unwrap()), 50, "{config}");
            if opens {
                assert!(said.contains("before: 50"), "{config}: {said}");
                assert!(said.contains(&format!("new: {usual}")), "{config}: {said}");
                assert_eq!(rows(&open(&at("new.db")).unwrap()), 50, "{config}");
            } else {
                for file in ["before", "new"] {
                    let refused =
                        format!("{file}: storage error: SQLCipher could not set up its key");
                    assert!(said.contains(&refused), "{config}: {said}");
                }
            }
        }
    }

    #[test]
    fn every_value_comes_back_exactly() {
        let dir = tempfile::tempdir().unwrap();
        let db = EncryptedDb::open(&path(&dir), &key("x")).unwrap();
        db.execute_batch("CREATE TABLE v (n INTEGER PRIMARY KEY, x)")
            .unwrap();
        let values = [
            SqlValue::Null,
            SqlValue::Integer(i64::MIN),
            SqlValue::Integer(i64::MAX),
            SqlValue::Integer(0),
            SqlValue::Real(f64::MAX),
            SqlValue::Real(f64::MIN_POSITIVE),
            SqlValue::Real(-1.5),
            SqlValue::Text(String::new()),
            SqlValue::Text("é\u{0}😀".into()),
            SqlValue::Blob(Vec::new()),
            SqlValue::Blob(vec![0, 255, 0]),
        ];
        for v in &values {
            db.execute("INSERT INTO v (x) VALUES (?)", std::slice::from_ref(v))
                .unwrap();
        }
        let read = db.query("SELECT x FROM v ORDER BY n", &[]).unwrap();
        let read: Vec<SqlValue> = read.into_iter().flatten().collect();
        assert_eq!(read, values);
    }

    /// Text that isn't UTF-8 (a damaged or hostile file) is a storage
    /// error, not a panic as rusqlite's own `Value` gives.
    #[test]
    fn text_that_isnt_utf8_is_an_error() {
        let dir = tempfile::tempdir().unwrap();
        let db = EncryptedDb::open(&path(&dir), &key("u")).unwrap();
        assert!(matches!(
            db.query("SELECT CAST(x'ff' AS TEXT)", &[]),
            Err(Error::Storage(_))
        ));
    }

    #[test]
    fn rows_round_trip_with_every_value_type() {
        let dir = tempfile::tempdir().unwrap();
        let db = EncryptedDb::open(&path(&dir), &key("k")).unwrap();
        db.execute_batch("CREATE TABLE v (a, b, c, d, e)").unwrap();
        let row = vec![
            SqlValue::Null,
            SqlValue::Integer(-7),
            SqlValue::Real(1.5),
            SqlValue::Text("t".into()),
            SqlValue::Blob(vec![1, 2]),
        ];
        let done = db
            .execute("INSERT INTO v VALUES (?, ?, ?, ?, ?)", &row)
            .unwrap();
        assert_eq!(
            done,
            Executed {
                changes: 1,
                last_insert_rowid: 1
            }
        );
        assert_eq!(db.query("SELECT * FROM v", &[]).unwrap(), vec![row]);
        assert_eq!(
            db.execute("UPDATE v SET a = 1", &[]).unwrap().changes,
            1,
            "changes are counted"
        );
        // A statement that returns rows can still be executed for effect.
        assert!(db.execute("PRAGMA journal_mode", &[]).is_ok());
        assert_eq!(format!("{db:?}"), "EncryptedDb");
    }

    #[test]
    fn the_file_holds_no_plaintext_and_reopens_under_its_key() {
        let dir = tempfile::tempdir().unwrap();
        let k = key("daemon");
        let db = EncryptedDb::open(&path(&dir), &k).unwrap();
        fill(&db);
        let bytes = dir_bytes(dir.path());
        assert!(bytes.len() > 4096, "the database was written");
        assert!(!contains(&bytes, MARKER.as_bytes()));
        assert!(!contains(&bytes, b"CREATE TABLE"));
        db.close().unwrap();
        assert!(db.close().is_ok(), "closing twice is harmless");
        assert!(matches!(db.query("SELECT 1", &[]), Err(Error::Storage(_))));
        let again = EncryptedDb::open(&path(&dir), &k).unwrap();
        let n = again.query("SELECT count(*) FROM t", &[]).unwrap();
        assert_eq!(n, vec![vec![SqlValue::Integer(50)]]);
    }

    #[test]
    fn the_markers_do_show_up_in_a_cleartext_file() {
        // The control for the test above: the same rows written by plain
        // SQLite (no key) are visible on disk.
        let dir = tempfile::tempdir().unwrap();
        let conn = open_connection(&path(&dir), OpenFlags::default()).unwrap();
        let db = EncryptedDb {
            conn: Mutex::new(Some(conn)),
        };
        fill(&db);
        db.close().unwrap();
        assert!(contains(&dir_bytes(dir.path()), MARKER.as_bytes()));
        // And such a file is refused under a key.
        assert_eq!(
            EncryptedDb::open(&path(&dir), &key("k")).err(),
            Some(Error::StorageKey)
        );
    }

    #[test]
    fn a_wrong_key_fails_cleanly() {
        let dir = tempfile::tempdir().unwrap();
        fill(&EncryptedDb::open(&path(&dir), &key("right")).unwrap());
        assert_eq!(
            EncryptedDb::open(&path(&dir), &key("wrong")).err(),
            Some(Error::StorageKey)
        );
    }

    #[test]
    fn sql_errors_are_storage_errors() {
        let dir = tempfile::tempdir().unwrap();
        let db = EncryptedDb::open(&path(&dir), &key("k")).unwrap();
        for result in [
            db.execute("NOT SQL", &[]).map(drop),
            db.query("SELECT * FROM missing", &[]).map(drop),
            db.execute_batch("ALSO NOT SQL"),
        ] {
            assert!(matches!(result, Err(Error::Storage(_))));
        }
    }

    #[test]
    fn derived_keys_are_distinct_per_label_and_stable() {
        let k = key("root");
        let a = k.derive(DAEMON_DB_INFO);
        assert_eq!(a.as_bytes(), k.derive(DAEMON_DB_INFO).as_bytes());
        assert_ne!(a.as_bytes(), k.as_bytes());
        assert_ne!(a.as_bytes(), k.derive(b"agentconnect/v0/other").as_bytes());
        assert_ne!(
            a.as_bytes(),
            key("other-root").derive(DAEMON_DB_INFO).as_bytes()
        );
        // The derived key doesn't open a file keyed by the root key.
        let dir = tempfile::tempdir().unwrap();
        fill(&EncryptedDb::open(&path(&dir), &k).unwrap());
        assert_eq!(
            EncryptedDb::open(&path(&dir), &a).err(),
            Some(Error::StorageKey)
        );
    }
}
