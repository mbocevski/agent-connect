//! Spike B (ADR-011): an encrypted SQLite on OPFS, driven from a dedicated
//! worker. One connection per worker; the page drives the experiments
//! through `exec` and `query` so a crash test can stop between any two
//! statements, or anywhere inside one.

use std::cell::RefCell;

use rusqlite::Connection;
use rusqlite::types::ValueRef;
use sqlite_wasm_rs::WasmOsCallback;
use sqlite_wasm_vfs::sahpool::{OpfsSAHPoolCfgBuilder, OpfsSAHPoolUtil, install as install_pool};
use wasm_bindgen::prelude::*;

thread_local! {
    static DB: RefCell<Option<Connection>> = const { RefCell::new(None) };
    static POOL: RefCell<Option<OpfsSAHPoolUtil>> = const { RefCell::new(None) };
}

fn js<E: std::fmt::Display>(e: E) -> JsValue {
    JsValue::from_str(&e.to_string())
}

/// Which cipher this build has.
#[wasm_bindgen]
#[must_use]
pub fn cipher() -> String {
    if cfg!(feature = "sqlcipher") {
        "sqlcipher".into()
    } else if cfg!(feature = "mc") {
        "sqlite3mc (default cipher)".into()
    } else {
        "none".into()
    }
}

/// Installs the OPFS sync-access-handle pool VFS in `directory` as the
/// default VFS. Only works in a dedicated worker.
///
/// # Errors
///
/// The VFS's error, as a string.
#[wasm_bindgen]
pub async fn install(directory: String) -> Result<(), JsValue> {
    let cfg = OpfsSAHPoolCfgBuilder::new()
        .vfs_name("opfs-sahpool")
        .directory(&directory)
        .initial_capacity(6)
        .build();
    let util = install_pool::<WasmOsCallback>(&cfg, true).await.map_err(js)?;
    POOL.with(|p| *p.borrow_mut() = Some(util));
    // SQLite3MultipleCiphers encrypts in a VFS shim over the real VFS; one
    // registered after SQLite starts needs its own shim, made the default.
    #[cfg(feature = "mc")]
    {
        // SAFETY: a NUL-terminated name of a registered VFS.
        let rc = unsafe { sqlite_wasm_rs::sqlite3mc_vfs_create(c"opfs-sahpool".as_ptr(), 1) };
        if rc != 0 {
            return Err(js(format!("sqlite3mc_vfs_create: {rc}")));
        }
    }
    Ok(())
}

fn key_pragmas(key_hex: &str) -> String {
    if cfg!(feature = "sqlcipher") {
        // A raw 256-bit key: no passphrase derivation, as the daemon does.
        format!("PRAGMA key = \"x'{key_hex}'\";")
    } else {
        // SQLite3MultipleCiphers' default cipher (ChaCha20-Poly1305), keyed
        // with the same 32 bytes.
        format!("PRAGMA hexkey = '{key_hex}';")
    }
}

/// Opens (or creates) `name` with a 32-byte key in hex, checks the key by
/// reading the schema, and sets the durability pragmas. Returns the time it
/// took (ms).
///
/// # Errors
///
/// SQLite's error: a wrong key reads as "file is not a database".
#[wasm_bindgen]
pub fn open(name: &str, key_hex: &str, cache_pages: i32) -> Result<f64, JsValue> {
    let t0 = js_sys::Date::now();
    let conn = Connection::open(name).map_err(js)?;
    if cfg!(any(feature = "sqlcipher", feature = "mc")) {
        conn.execute_batch(&key_pragmas(key_hex)).map_err(js)?;
    }
    conn.query_row("SELECT count(*) FROM sqlite_master", [], |_| Ok(()))
        .map_err(js)?;
    conn.execute_batch(&format!(
        "PRAGMA journal_mode = DELETE; PRAGMA synchronous = FULL; PRAGMA cache_size = {cache_pages};"
    ))
    .map_err(js)?;
    DB.with(|d| *d.borrow_mut() = Some(conn));
    Ok(js_sys::Date::now() - t0)
}

/// Closes the connection, if one is open.
#[wasm_bindgen]
pub fn close() {
    DB.with(|d| d.borrow_mut().take());
}

/// Runs a batch of statements.
///
/// # Errors
///
/// SQLite's error, or no open connection.
#[wasm_bindgen]
pub fn exec(sql: &str) -> Result<(), JsValue> {
    DB.with(|d| {
        d.borrow()
            .as_ref()
            .ok_or_else(|| js("not open"))?
            .execute_batch(sql)
            .map_err(js)
    })
}

/// Runs one query; returns its rows as a JSON array of arrays (a blob as
/// its length).
///
/// # Errors
///
/// SQLite's error, or no open connection.
#[wasm_bindgen]
pub fn query(sql: &str) -> Result<String, JsValue> {
    DB.with(|d| {
        let db = d.borrow();
        let conn = db.as_ref().ok_or_else(|| js("not open"))?;
        let mut stmt = conn.prepare(sql).map_err(js)?;
        let n = stmt.column_count();
        let mut rows = stmt.query([]).map_err(js)?;
        let mut out = Vec::new();
        while let Some(row) = rows.next().map_err(js)? {
            let mut vals = Vec::with_capacity(n);
            for i in 0..n {
                vals.push(match row.get_ref(i).map_err(js)? {
                    ValueRef::Null => serde_json::Value::Null,
                    ValueRef::Integer(v) => v.into(),
                    ValueRef::Real(v) => v.into(),
                    ValueRef::Text(t) => String::from_utf8_lossy(t).into_owned().into(),
                    ValueRef::Blob(b) => b.len().into(),
                });
            }
            out.push(serde_json::Value::Array(vals));
        }
        Ok(serde_json::Value::Array(out).to_string())
    })
}

/// Releases the pool's OPFS handles (so the page can read the files).
///
/// # Errors
///
/// The VFS's error, as a string.
#[wasm_bindgen]
pub fn pause() -> Result<(), JsValue> {
    close();
    POOL.with(|p| match p.borrow().as_ref() {
        Some(u) => u.pause().map_err(js),
        None => Ok(()),
    })
}
