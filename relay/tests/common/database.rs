//! The relay's database file, opened beside the relay.

use std::path::Path;

use sqlx::ConnectOptions as _;
use sqlx::sqlite::{SqliteConnectOptions, SqliteConnection};

/// A connection of the test's own to the database `file`.
pub async fn open(file: &Path) -> SqliteConnection {
    agentconnect_core::db::init_sqlite();
    let options = SqliteConnectOptions::new().filename(file);
    options.connect().await.unwrap()
}
