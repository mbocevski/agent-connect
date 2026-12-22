//! **Tests only** (the `test-hooks` build): reads of the node's own state
//! that no public surface gives, for the harness's scenarios on the `rust`
//! host. Each is a read: it changes nothing the node holds.

use std::sync::PoisonError;

use agentconnect_core::encoding::b64_decode;
use agentconnect_runtime::receive::Lookups as _;
use pyo3::exceptions::{PyRuntimeError, PyValueError};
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

/// The group's state fingerprint, its epoch authenticator (RFC 9420
/// §8.7, [`Group::state_fingerprint_for_testing`]): equal on two members
/// that share a view, as the Python harness compares the Python client's.
/// `None` for a group the core doesn't hold. A read under the core's lock:
/// it loads the group and changes nothing.
///
/// [`Group::state_fingerprint_for_testing`]: agentconnect_core::group::Group::state_fingerprint_for_testing
///
/// # Errors
///
/// `ValueError` for a group id that isn't base64url, `RuntimeError` for a
/// stopped node or naming the core error's kind, never its text.
pub(super) fn state_fingerprint(node: &Native, group_id: &str) -> PyResult<Option<Vec<u8>>> {
    let gid = b64_decode(group_id, "group_id")
        .map_err(|_| PyValueError::new_err("group_id must be base64url"))?;
    let databases = node
        .databases()
        .ok_or_else(|| PyRuntimeError::new_err("the node is stopped"))?;
    let client = databases
        .client()
        .lock()
        .unwrap_or_else(PoisonError::into_inner);
    let group = client.load_group(&gid).map_err(|e| {
        PyRuntimeError::new_err(format!("group read failed: {}", e.kind().as_str()))
    })?;
    Ok(group.map(|g| g.state_fingerprint_for_testing()))
}
