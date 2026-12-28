//! The browser's clock.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use agentconnect_core::clock::Clock;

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
