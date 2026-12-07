//! The owner's doors (SPEC §6.6, `docs/discovery.md`): the `doors` table
//! as the Python store (`agentconnect.store`) reads and writes it.
//!
//! A door is the key pair a listing names for knocks, registered with the
//! relay. Its private key (`secret`) is kept, encrypted at rest with the
//! rest of the database, until the door closes; only [`secrets`] reads it,
//! and it never leaves this module in a type that prints it.

use std::fmt;

use zeroize::{Zeroize, Zeroizing};

use super::{bad, int, t, text};
use crate::platform::{SqlValue, StorageError, Tx};

/// A row of `doors`, without its private key
/// (`agentconnect.store.DOOR_COLUMNS`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DoorRow {
    /// The door's id (b64url).
    pub door_id: String,
    /// The directory of the listing that names it.
    pub directory: String,
    /// That listing's name.
    pub name: String,
    /// When it expires (unix seconds).
    pub expires_at: i64,
    /// When it was made (unix seconds).
    pub created_at: i64,
    /// `registering` until the relay has it, then `registered`, `current`,
    /// `retiring` or `closing`.
    pub state: String,
}

/// A door's private key, wiped when dropped and never printed.
pub struct DoorSecret {
    /// The door's id (b64url).
    pub door_id: String,
    /// The key's bytes (`Door.to_secret_bytes`).
    pub secret: Zeroizing<Vec<u8>>,
}

impl fmt::Debug for DoorSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DoorSecret")
            .field("door_id", &self.door_id)
            .finish_non_exhaustive()
    }
}

/// The columns [`DoorRow`] reads, in order.
pub const COLUMNS: [&str; 6] = [
    "door_id",
    "directory",
    "name",
    "expires_at",
    "created_at",
    "state",
];

fn row(r: &[SqlValue]) -> Result<DoorRow, StorageError> {
    Ok(DoorRow {
        door_id: text(&r[0], "doors.door_id")?,
        directory: text(&r[1], "doors.directory")?,
        name: text(&r[2], "doors.name")?,
        expires_at: int(&r[3], "doors.expires_at")?,
        created_at: int(&r[4], "doors.created_at")?,
        state: text(&r[5], "doors.state")?,
    })
}

/// A new door, `registering` until the relay has it, with its private key.
///
/// # Errors
///
/// [`StorageError::Backend`], also for a `door_id` that is taken.
pub fn add(
    tx: &mut dyn Tx,
    door_id: &str,
    directory: &str,
    name: &str,
    secret: &[u8],
    expires_at: i64,
    now: i64,
) -> Result<(), StorageError> {
    let mut params = [
        t(door_id),
        t(directory),
        t(name),
        SqlValue::Blob(secret.to_vec()),
        SqlValue::Integer(expires_at),
        SqlValue::Integer(now),
    ];
    let added = tx.execute(
        "INSERT INTO doors (door_id, directory, name, secret, expires_at, created_at, state) \
         VALUES (?, ?, ?, ?, ?, ?, 'registering')",
        &params,
    );
    // The copy of the key made for the statement is wiped, not just freed.
    for param in &mut params {
        if let SqlValue::Blob(copy) = param {
            copy.zeroize();
        }
    }
    added.map(drop)
}

/// The doors of the listing `name` at `directory`, or of every listing
/// where either is `None`, the oldest first, without their private keys.
///
/// # Errors
///
/// [`StorageError::Backend`], also for a row the Python store wouldn't
/// write.
pub fn of(
    tx: &dyn Tx,
    directory: Option<&str>,
    name: Option<&str>,
) -> Result<Vec<DoorRow>, StorageError> {
    let directory = directory.map_or(SqlValue::Null, t);
    let name = name.map_or(SqlValue::Null, t);
    let sql = format!(
        "SELECT {} FROM doors WHERE (? IS NULL OR directory = ?) AND (? IS NULL OR name = ?) \
         ORDER BY created_at, door_id",
        COLUMNS.join(", ")
    );
    tx.query(&sql, &[directory.clone(), directory, name.clone(), name])?
        .iter()
        .map(|r| row(r))
        .collect()
}

/// Every door's private key that is still kept, to load them once at start.
///
/// # Errors
///
/// [`StorageError::Backend`], also for a key that isn't bytes.
pub fn secrets(tx: &dyn Tx) -> Result<Vec<DoorSecret>, StorageError> {
    tx.query(
        "SELECT door_id, secret FROM doors WHERE secret IS NOT NULL",
        &[],
    )?
    .into_iter()
    .map(|mut r| {
        // The key moves out of the row into a type that wipes it; the
        // copies rusqlite and SQLite make while reading it are past what
        // this runtime can wipe.
        let secret = match std::mem::replace(&mut r[1], SqlValue::Null) {
            SqlValue::Blob(b) => Zeroizing::new(b),
            _ => return Err(bad("doors.secret")),
        };
        Ok(DoorSecret {
            door_id: text(&r[0], "doors.door_id")?,
            secret,
        })
    })
    .collect()
}

/// Delete the door's private key and move it to `state`.
///
/// # Errors
///
/// [`StorageError::Backend`].
pub fn drop_secret(tx: &mut dyn Tx, door_id: &str, state: &str) -> Result<(), StorageError> {
    tx.execute(
        "UPDATE doors SET secret = NULL, state = ? WHERE door_id = ?",
        &[t(state), t(door_id)],
    )
    .map(drop)
}

/// Set `fields` (column, value) of the door; no row is no change. Neither
/// `door_id` nor the private key can be set.
///
/// # Errors
///
/// [`StorageError::Backend`] for a column that isn't one of [`COLUMNS`] or
/// is `door_id`, for no fields at all, and from the database.
pub fn update(
    tx: &mut dyn Tx,
    door_id: &str,
    fields: &[(&str, SqlValue)],
) -> Result<(), StorageError> {
    let sets = super::assignments(fields, &COLUMNS, &["door_id"], "door")?;
    let mut params: Vec<SqlValue> = fields.iter().map(|(_, v)| v.clone()).collect();
    params.push(t(door_id));
    tx.execute(
        &format!("UPDATE doors SET {sets} WHERE door_id = ?"),
        &params,
    )
    .map(drop)
}

/// Forget the door.
///
/// # Errors
///
/// [`StorageError::Backend`].
pub fn delete(tx: &mut dyn Tx, door_id: &str) -> Result<(), StorageError> {
    tx.execute("DELETE FROM doors WHERE door_id = ?", &[t(door_id)])
        .map(drop)
}
