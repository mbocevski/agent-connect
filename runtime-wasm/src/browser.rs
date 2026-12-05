//! The browser build's exports.

use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use agentconnect_core::clock::Clock;
use agentconnect_core::encoding::b64;
use agentconnect_core::{Client, MemoryStore, Rng};
use agentconnect_runtime::identity::{load_identity, load_instance};
use agentconnect_runtime::platform::MemoryKeyStore;
use wasm_bindgen::prelude::*;

/// The browser's clock: `Date.now()`. `SystemTime::now()` panics on
/// `wasm32-unknown-unknown`, so the core's `SystemClock` can't be used.
/// The browser's clock: `Date.now()`.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct DateClock;

impl Clock for DateClock {
    fn now(&self) -> SystemTime {
        UNIX_EPOCH + Duration::from_secs_f64(js_sys::Date::now() / 1000.0)
    }
}

fn js(e: impl std::fmt::Display) -> JsError {
    JsError::new(&e.to_string())
}

/// Makes a new member in memory (its identity and instance through the
/// runtime's keystore seam) and creates a group it owns. Returns the
/// group as JSON: `group_id`, `epoch`, `owner` and `members`.
///
/// # Errors
///
/// The core's or the keystore's error, as a JavaScript `Error`.
#[wasm_bindgen(js_name = createGroup)]
pub fn create_group(name: &str, purpose: &str) -> Result<String, JsError> {
    let clock = Arc::new(DateClock);
    let keys = MemoryKeyStore::new();
    let identity = load_identity(&keys, None).map_err(js)?;
    let instance = load_instance(&keys, &identity, None, clock.as_ref()).map_err(js)?;
    let client =
        Client::new(MemoryStore::new(), Rng::os().map_err(js)?, instance, clock).map_err(js)?;
    let group = client.create_group(name, purpose).map_err(js)?;
    let members = group.members().map_err(js)?.len();
    Ok(serde_json::json!({
        "group_id": b64(group.group_id()),
        "epoch": group.epoch(),
        "owner": identity.id(),
        "members": members,
    })
    .to_string())
}
