//! **Tests only** (the `test-hooks` build): reads of the node's own state
//! that no public surface gives, for the harness's scenarios on the `rust`
//! host. Each is a read: it changes nothing the node holds.

use agentconnect_runtime::receive::Lookups as _;
use pyo3::exceptions::PyRuntimeError;
use pyo3::prelude::*;

use super::Native;

/// The state of the inbox row recorded under `(sender, msg_id)`, or `None`
/// for none: the key a received message takes (SPEC §7.1). `sender` is the
/// key's sender as recorded, a mailbox id or `unchecked:<mailbox id>`.
///
/// # Errors
///
/// `RuntimeError` naming the failure's reason, never a value it read.
pub(super) fn inbox_state(node: &Native, sender: &str, msg_id: &str) -> PyResult<Option<String>> {
    node.inbox_state(sender, msg_id).map_err(|failure| {
        PyRuntimeError::new_err(format!("inbox read failed: {}", failure.reason))
    })
}
