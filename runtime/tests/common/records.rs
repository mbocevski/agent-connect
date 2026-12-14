//! What a test binary logged, through one collector for the process.
//!
//! A thread's own collector (`set_default`, `with_default`) misses records
//! logged on another thread, such as a worker's, and can miss one whose callsite
//! another test's thread registered first: assert logs through this instead.

use std::sync::{Mutex, OnceLock};

use agentconnect_runtime::log::{Collector, Record};
use tracing::Level;

/// Every record the test binary logged at `INFO` or above, from any thread.
pub fn records() -> &'static Mutex<Vec<Record>> {
    static RECORDS: OnceLock<Mutex<Vec<Record>>> = OnceLock::new();
    RECORDS.get_or_init(|| {
        let collector = Collector::new(Level::INFO, |r| records().lock().unwrap().push(r));
        tracing::subscriber::set_global_default(collector).unwrap();
        Mutex::new(Vec::new())
    })
}
