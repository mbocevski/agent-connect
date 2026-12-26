//! Making and migrating `daemon.sqlite3` as the Python store does
//! (`Store.__init__`, `_migrate_delivery`, `_migrate_knock_requests`,
//! `_reset_verified_once`): the same statements in the same order, so a
//! file either runtime made or migrated is the same file
//! (`testdata/runtime-store-schema.json`).
//!
//! [`SCHEMA`] is the Python store's `SCHEMA` at version 4, word for word, and
//! what later versions added. A change to it raises the version (TESTING.md,
//! "Daemon database schema"). A file at a newer version than
//! [`SCHEMA_VERSION`] is refused before anything is written to it.
//!
//! It runs over any [`Storage`], native or the browser's: one statement at
//! a time, each in a transaction of its own (as the Python store's
//! `executescript` commits each). How the file is kept on disk (WAL, its
//! sync, its permissions) is the storage's own business, set when it opens.

use crate::platform::{SqlValue, Storage, StorageError, Tx};

/// The SQL a new file runs (`store.SCHEMA`).
pub const SCHEMA: &str = include_str!("schema.sql");

/// The version this code leaves a file at. Version 5 added `sas_held`, which
/// [`SCHEMA`] makes in an older file: there is nothing to migrate. Version 6
/// added its column `names`: a commitment held before is taken as one of a
/// peer that names none.
pub const SCHEMA_VERSION: i64 = 6;

/// The first version of 0.2.0. A lower one is a database of 0.1.x
/// ([`refuse_retired`]).
pub(crate) const FIRST_KEPT_VERSION: i64 = 4;

/// The one-time reset of verified flags (SPEC §11.8): its kv marker.
pub const SAS_RUN_MARKER: (&str, &str) = ("schema/sas_run", "1");
/// How many flags the reset cleared, for the human's notice.
pub const SAS_RESET_NOTICE: &str = "notice/sas_reset";
/// Set when the `adapters` column is added to an older file
/// (`Engine.start` pins the groups' adapters then).
pub const GROUP_ADAPTERS_KEY: &str = "schema/group_adapters";

/// The one-time drop of the vouches in `listings_seen`: its kv marker.
pub const OWNER_CHECKS_MARKER: (&str, &str) = ("schema/owner_checks", "per_claim");

/// The one-time mark of the owner states stored with knocks and listed peers:
/// its kv marker. One of its own, as a file may have [`OWNER_CHECKS_MARKER`]
/// already.
pub const OWNER_STATES_MARKER: (&str, &str) = ("schema/stored_owner_states", "per_claim");

/// The indexes made after the migrations: their columns may have just been
/// added.
const INDEXES: [&str; 14] = [
    "CREATE UNIQUE INDEX IF NOT EXISTS events_event_id ON events (event_id)",
    "CREATE UNIQUE INDEX IF NOT EXISTS events_agent_seq ON events (agent_seq)",
    "CREATE UNIQUE INDEX IF NOT EXISTS events_restricted_seq ON events (restricted_seq)",
    "CREATE INDEX IF NOT EXISTS events_unnotified ON events (notified, group_id, seq)",
    "CREATE INDEX IF NOT EXISTS inbox_pending ON inbox (state, group_id, seq)",
    "CREATE INDEX IF NOT EXISTS inbox_unacked ON inbox (unacked, group_id)",
    "CREATE INDEX IF NOT EXISTS adapter_events_group ON adapter_events (adapter, group_id, seq)",
    "CREATE INDEX IF NOT EXISTS adapter_events_addressed \
     ON adapter_events (adapter, addressed, group_id, seq)",
    "CREATE INDEX IF NOT EXISTS audit_class ON audit (class, seq)",
    "CREATE INDEX IF NOT EXISTS audit_group ON audit (group_id, class, seq)",
    "CREATE INDEX IF NOT EXISTS audit_sender ON audit (group_id, sender, class, seq)",
    "CREATE INDEX IF NOT EXISTS audit_security ON audit (group_id, sender, decision, seq) \
     WHERE class = 'security'",
    "CREATE INDEX IF NOT EXISTS transcript_group ON transcript (group_id, seq)",
    "CREATE INDEX IF NOT EXISTS transcript_sender ON transcript (group_id, sender, seq)",
];

/// [`SCHEMA`]'s statements, in order: each ends with `;` at the end of a
/// line, and none holds one inside (it has no triggers), so the pieces put
/// back together are [`SCHEMA`].
pub fn statements() -> impl Iterator<Item = &'static str> {
    SCHEMA
        .split_inclusive(";\n")
        .filter(|s| !s.trim().is_empty())
}

/// The file's version (`PRAGMA user_version`).
///
/// # Errors
///
/// The database's failure.
pub fn version<S: Storage>(db: &S) -> Result<i64, StorageError> {
    let rows = db.transaction(|tx| tx.query("PRAGMA user_version", &[]))?;
    match rows.first().and_then(|r| r.first()) {
        Some(SqlValue::Integer(n)) => Ok(*n),
        _ => Err(StorageError::Backend("no user_version".into())),
    }
}

/// Refuse a database that 0.1.x wrote, before anything is written to it: a
/// start would convert it, and 0.1.x could then no longer open it. A file with
/// no version (0) isn't refused: a first start that was cut short leaves one
/// ([`prepare`] stamps it last).
///
/// # Errors
///
/// [`StorageError::RetiredSchema`], or the database's failure.
pub fn refuse_retired<S: Storage>(db: &S) -> Result<(), StorageError> {
    let found = version(db)?;
    if (1..FIRST_KEPT_VERSION).contains(&found) {
        return Err(StorageError::RetiredSchema { found });
    }
    Ok(())
}

/// Make `db`'s schema, or migrate an older file to it, and stamp the
/// version.
///
/// # Errors
///
/// [`StorageError::UnknownSchema`] for a file at a newer version (left as it
/// was), or the database's failure.
pub fn prepare<S: Storage>(db: &S) -> Result<(), StorageError> {
    let found = version(db)?;
    if found > SCHEMA_VERSION {
        return Err(StorageError::UnknownSchema {
            found,
            known: SCHEMA_VERSION,
        });
    }
    // Before version 4 the A2A context didn't say which adapter kept it. Its
    // rows don't outlive a node's start: the table is made again.
    let context = columns(db, "a2a_context")?;
    if !context.is_empty() && !context.iter().any(|c| c == "adapter") {
        run(db, "DROP TABLE a2a_context")?;
    }
    for statement in statements() {
        run(db, statement)?;
    }
    add_columns(
        db,
        "events",
        &[
            ("event_id", "TEXT"),
            ("notified", "INTEGER NOT NULL DEFAULT 0"),
            ("agent_seq", "INTEGER"),
            ("restricted_seq", "INTEGER"),
        ],
    )?;
    migrate_delivery(db)?;
    add_columns(db, "members", &[("verified_epoch", "INTEGER")])?;
    migrate_knock_requests(db)?;
    add_columns(
        db,
        "invites",
        &[
            ("replica", "INTEGER NOT NULL DEFAULT 0"),
            ("instance", "TEXT"),
            ("pinned_only", "INTEGER NOT NULL DEFAULT 0"),
            ("no_fallback", "INTEGER NOT NULL DEFAULT 0"),
            ("or_introduced", "INTEGER NOT NULL DEFAULT 0"),
        ],
    )?;
    add_columns(db, "approvals", &[("instance_id", "TEXT")])?;
    add_columns(db, "feed", &[("at", "INTEGER NOT NULL DEFAULT 0")])?;
    add_columns(db, "sas_held", &[("names", "INTEGER NOT NULL DEFAULT 0")])?;
    // Handled-id keys were bare ids before they were namespaced: an old
    // row can't be migrated and, being peer-chosen, could equal a new key
    // and hide a delivery; so old rows are cleared, once.
    if kv_get(db, "schema/handled_keys")?.as_deref() != Some("namespaced") {
        db.transaction(|tx| {
            tx.execute("DELETE FROM handled WHERE key NOT LIKE '[%'", &[])?;
            kv_set(tx, "schema/handled_keys", "namespaced")
        })?;
    }
    reset_verified_once(db)?;
    drop_vouches_once(db)?;
    mark_owner_states_once(db)?;
    let event_columns = columns(db, "adapter_events")?;
    if !event_columns.iter().any(|c| c == "group_id") {
        run(db, "ALTER TABLE adapter_events ADD COLUMN group_id TEXT")?;
        run(
            db,
            "UPDATE adapter_events SET group_id = json_extract(payload, '$.group.id')",
        )?;
    }
    if !event_columns.iter().any(|c| c == "addressed") {
        run(
            db,
            "ALTER TABLE adapter_events ADD COLUMN addressed INTEGER NOT NULL DEFAULT 0",
        )?;
        run(
            db,
            "UPDATE adapter_events SET addressed = 1 \
             WHERE json_extract(payload, '$.addressed_to_me') = 1",
        )?;
    }
    for index in INDEXES {
        run(db, index)?;
    }
    run(db, &format!("PRAGMA user_version = {SCHEMA_VERSION}"))
}

/// One statement, committed on its own (the Python store's `execute`
/// outside a transaction).
fn run<S: Storage>(db: &S, sql: &str) -> Result<(), StorageError> {
    db.transaction(|tx| tx.execute(sql, &[]).map(drop))
}

/// The table's column names (`pragma_table_info`).
fn columns<S: Storage>(db: &S, table: &str) -> Result<Vec<String>, StorageError> {
    let rows = db.transaction(|tx| {
        tx.query(
            "SELECT name FROM pragma_table_info(?)",
            &[SqlValue::Text(table.into())],
        )
    })?;
    Ok(rows
        .into_iter()
        .filter_map(|r| match r.into_iter().next() {
            Some(SqlValue::Text(name)) => Some(name),
            _ => None,
        })
        .collect())
}

/// Add each of `added` (name, declaration) the table lacks, in order.
fn add_columns<S: Storage>(
    db: &S,
    table: &str,
    added: &[(&str, &str)],
) -> Result<(), StorageError> {
    let have = columns(db, table)?;
    for (column, decl) in added {
        if !have.iter().any(|c| c == column) {
            run(
                db,
                &format!("ALTER TABLE {table} ADD COLUMN {column} {decl}"),
            )?;
        }
    }
    Ok(())
}

fn kv_get<S: Storage>(db: &S, key: &str) -> Result<Option<String>, StorageError> {
    let rows = db.transaction(|tx| {
        tx.query(
            "SELECT value FROM kv WHERE key = ?",
            &[SqlValue::Text(key.into())],
        )
    })?;
    Ok(rows
        .into_iter()
        .next()
        .and_then(|r| match r.into_iter().next() {
            Some(SqlValue::Text(v)) => Some(v),
            Some(SqlValue::Integer(n)) => Some(n.to_string()),
            _ => None,
        }))
}

fn kv_set(tx: &mut dyn Tx, key: &str, value: &str) -> Result<(), StorageError> {
    tx.execute(
        "INSERT INTO kv (key, value) VALUES (?, ?) \
         ON CONFLICT(key) DO UPDATE SET value = excluded.value",
        &[SqlValue::Text(key.into()), SqlValue::Text(value.into())],
    )
    .map(drop)
}

/// Columns and totals group mode and per-adapter delivery added
/// (`_migrate_delivery`).
fn migrate_delivery<S: Storage>(db: &S) -> Result<(), StorageError> {
    let have = columns(db, "groups")?;
    for (column, decl) in [
        ("hidden", "INTEGER NOT NULL DEFAULT 0"),
        ("origin", "TEXT"),
        ("adapters", "TEXT"),
        ("tier", "INTEGER NOT NULL DEFAULT 0"),
    ] {
        if !have.iter().any(|c| c == column) {
            run(
                db,
                &format!("ALTER TABLE groups ADD COLUMN {column} {decl}"),
            )?;
            if column == "adapters" {
                db.transaction(|tx| kv_set(tx, GROUP_ADAPTERS_KEY, "pending"))?;
            }
        }
    }
    add_columns(db, "inbox", &[("unacked", "INTEGER NOT NULL DEFAULT 0")])?;
    add_columns(db, "asked_requests", &[("sender", "TEXT")])?;
    if kv_get(db, "schema/inbox_pending_bytes")?.as_deref() != Some("1") {
        db.transaction(|tx| {
            tx.execute("DELETE FROM inbox_pending_bytes", &[])?;
            tx.execute(
                "INSERT INTO inbox_pending_bytes (group_id, bytes) SELECT group_id, \
                 SUM(LENGTH(CAST(delivery AS BLOB))) FROM inbox WHERE state = 'pending' \
                 AND group_id IS NOT NULL AND delivery IS NOT NULL GROUP BY group_id",
                &[],
            )?;
            kv_set(tx, "schema/inbox_pending_bytes", "1")
        })?;
    }
    Ok(())
}

/// The rule that approved a knock, and its anchor (ADR-007), and what the
/// human's list of automatic approvals shows (`_migrate_knock_requests`).
fn migrate_knock_requests<S: Storage>(db: &S) -> Result<(), StorageError> {
    add_columns(
        db,
        "knock_requests",
        &[
            ("rule", "TEXT"),
            ("anchor", "TEXT"),
            ("rule_hash", "TEXT"),
            ("owner_domain", "TEXT"),
            ("owner_check", "TEXT"),
            ("intro_id", "TEXT"),
        ],
    )?;
    add_columns(
        db,
        "auto_connections",
        &[
            ("expires_at", "INTEGER"),
            ("display_name", "TEXT"),
            ("note", "TEXT"),
            ("directory", "TEXT"),
            ("name", "TEXT"),
            ("ending", "TEXT"),
            ("instances", "TEXT"),
            ("owner_domain", "TEXT"),
            ("mailbox_id", "TEXT"),
            ("introducer", "TEXT"),
            ("intro_id", "TEXT"),
            ("intro_group", "TEXT"),
        ],
    )
}

/// SPEC §11.8: reset every verified flag once, in one transaction with its
/// marker, before anything is delivered (`_reset_verified_once`).
fn reset_verified_once<S: Storage>(db: &S) -> Result<(), StorageError> {
    if kv_get(db, SAS_RUN_MARKER.0)?.as_deref() == Some(SAS_RUN_MARKER.1) {
        return Ok(());
    }
    db.transaction(|tx| {
        let reset = tx.execute(
            "UPDATE members SET verified = 0, verified_epoch = NULL WHERE verified = 1",
            &[],
        )?;
        if reset.changes > 0 {
            kv_set(tx, SAS_RESET_NOTICE, &reset.changes.to_string())?;
        }
        kv_set(tx, SAS_RUN_MARKER.0, SAS_RUN_MARKER.1)
    })
}

/// Before its marker, a listing's owner checks were kept when it named
/// another domain or passed to another key, and a row doesn't say whose they
/// are: drop what could show a listing as verified, once. A negative result
/// stays (SPEC §13.2.4: only a later vouch clears it).
fn drop_vouches_once<S: Storage>(db: &S) -> Result<(), StorageError> {
    if kv_get(db, OWNER_CHECKS_MARKER.0)?.as_deref() == Some(OWNER_CHECKS_MARKER.1) {
        return Ok(());
    }
    db.transaction(|tx| {
        tx.execute(
            "UPDATE listings_seen SET last_vouched_at = NULL, latest_at = NULL, latest = NULL",
            &[],
        )?;
        kv_set(tx, OWNER_CHECKS_MARKER.0, OWNER_CHECKS_MARKER.1)
    })
}

/// The same for the copies of an owner state that a knock and a peer met
/// through one keep: none that claims a vouch counts until the domain is
/// checked again, once. The others stay.
fn mark_owner_states_once<S: Storage>(db: &S) -> Result<(), StorageError> {
    if kv_get(db, OWNER_STATES_MARKER.0)?.as_deref() == Some(OWNER_STATES_MARKER.1) {
        return Ok(());
    }
    db.transaction(|tx| {
        for table in ["knocks", "listed_peers"] {
            tx.execute(
                &format!(
                    "UPDATE {table} SET owner_state = ? WHERE owner_state IN ('verified', 'stale')"
                ),
                &[SqlValue::Text(super::sent::UNCHECKED_SINCE_UPDATE.into())],
            )?;
        }
        kv_set(tx, OWNER_STATES_MARKER.0, OWNER_STATES_MARKER.1)
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::platform::{Executed, Rows};

    /// A storage whose every query answers the same rows.
    struct Canned(Rows);

    struct CannedTx(Rows);

    thread_local! {
        /// The statements this thread's canned transactions ran.
        static WRITES: std::cell::RefCell<Vec<String>> = const { std::cell::RefCell::new(Vec::new()) };
    }

    fn writes() -> Vec<String> {
        WRITES.with(|w| w.borrow_mut().drain(..).collect())
    }

    impl Tx for CannedTx {
        fn query(&self, _sql: &str, _params: &[SqlValue]) -> Result<Rows, StorageError> {
            Ok(self.0.clone())
        }

        fn execute(&mut self, sql: &str, _params: &[SqlValue]) -> Result<Executed, StorageError> {
            WRITES.with(|w| w.borrow_mut().push(sql.to_owned()));
            Ok(Executed {
                changes: 0,
                last_insert_rowid: 0,
            })
        }

        fn poison(&mut self) {}
    }

    impl Storage for Canned {
        fn transaction<R>(
            &self,
            f: impl FnOnce(&mut dyn Tx) -> Result<R, StorageError>,
        ) -> Result<R, StorageError> {
            f(&mut CannedTx(self.0.clone()))
        }
    }

    fn one(value: SqlValue) -> Canned {
        Canned(vec![vec![value]])
    }

    #[test]
    fn a_version_is_an_integer_or_an_error() {
        assert_eq!(version(&one(SqlValue::Integer(7))).unwrap(), 7);
        assert!(version(&Canned(vec![])).is_err());
        assert!(version(&one(SqlValue::Text("7".into()))).is_err());
    }

    /// A table gets only the columns it lacks, in the order asked.
    #[test]
    fn only_a_missing_column_is_added() {
        writes();
        let have = Canned(vec![vec![SqlValue::Text("id".into())]]);
        add_columns(&have, "t", &[("id", "TEXT"), ("at", "INTEGER")]).unwrap();
        assert_eq!(writes(), ["ALTER TABLE t ADD COLUMN at INTEGER"]);
    }

    /// The SAS reset runs once: a store already marked isn't reset again,
    /// and one that isn't is reset and marked in one transaction (with no
    /// notice when no member was verified).
    #[test]
    fn the_sas_reset_runs_once() {
        writes();
        reset_verified_once(&one(SqlValue::Text(SAS_RUN_MARKER.1.into()))).unwrap();
        assert_eq!(writes(), Vec::<String>::new(), "already marked");
        reset_verified_once(&Canned(vec![])).unwrap();
        let ran = writes();
        assert_eq!(ran.len(), 2, "{ran:?}");
        assert!(
            ran[0].starts_with("UPDATE members SET verified = 0"),
            "{ran:?}"
        );
        assert!(ran[1].starts_with("INSERT INTO kv"), "{ran:?}");
    }

    #[test]
    fn only_the_text_names_of_a_table_are_columns() {
        let rows = vec![
            vec![SqlValue::Text("id".into())],
            vec![SqlValue::Integer(3)],
            vec![],
            vec![SqlValue::Text("at".into())],
        ];
        assert_eq!(columns(&Canned(rows), "t").unwrap(), ["id", "at"]);
    }

    #[test]
    fn a_kv_value_is_read_as_the_python_stores_it() {
        assert_eq!(
            kv_get(&one(SqlValue::Text("x".into())), "k")
                .unwrap()
                .as_deref(),
            Some("x")
        );
        assert_eq!(
            kv_get(&one(SqlValue::Integer(5)), "k").unwrap().as_deref(),
            Some("5")
        );
        assert_eq!(kv_get(&one(SqlValue::Null), "k").unwrap(), None);
        assert_eq!(kv_get(&Canned(vec![]), "k").unwrap(), None);
    }
}
