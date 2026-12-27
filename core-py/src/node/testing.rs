//! **Tests only** (the `test-hooks` build): reads of the node's own state
//! that no public surface gives, for the harness's scenarios on the `rust`
//! host (each changes nothing the node holds), a message queued past the
//! sender's own checks, the clock a test gives the API server, and the
//! node's failpoints.

use std::sync::{Arc, PoisonError};
use std::time::Duration;

use agentconnect_core::clock::FakeClock;
use agentconnect_core::encoding::b64_decode;
use agentconnect_core::failpoint::Action as CoreAction;
use agentconnect_runtime::platform::{Action, ManualTimer};
use agentconnect_runtime::pyjson::{self, Json};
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

/// Queue an inner message past the sender's own checks: `fields` (a JSON
/// object) replace or add to those the instance writes
/// ([`Native::queue_inner_for_testing`]). Its message id.
///
/// # Errors
///
/// `ValueError` for fields that aren't a JSON object, `RuntimeError` naming
/// the failure's reason, never a value of the message.
pub(super) fn queue_inner(node: &Native, group_id: &str, fields: &str) -> PyResult<String> {
    let Ok(Json::Object(fields)) = pyjson::loads(fields.as_bytes(), 64) else {
        return Err(PyValueError::new_err("fields must be a JSON object"));
    };
    node.queue_inner_for_testing(group_id, fields)
        .map_err(|failure| {
            PyRuntimeError::new_err(format!("the message wasn't queued: {}", failure.reason))
        })
}

/// A clock for the API server that only the test moves, starting at
/// `now_secs` after the Unix epoch.
///
/// # Errors
///
/// `ValueError` for a time before the epoch, or unreadable.
pub(super) fn api_clock(now_secs: f64) -> PyResult<Arc<ManualTimer>> {
    let start = Duration::try_from_secs_f64(now_secs)
        .map_err(|_| PyValueError::new_err("now_secs is a time after the Unix epoch"))?;
    Ok(Arc::new(ManualTimer::new(Arc::new(FakeClock::new(start)))))
}

/// Arm the node's failpoint `name` for `times` passes ([`Action`]);
/// `core.<point>` is one of its core's, which fails or panics, once.
///
/// # Errors
///
/// `ValueError` for an action that isn't one, a point the core hasn't, or a
/// core point armed more than once.
pub(super) fn arm(node: &Native, name: &str, action: &str, times: u32) -> PyResult<()> {
    if let Some(point) = name.strip_prefix("core.") {
        if times != 1 {
            return Err(PyValueError::new_err("a core point is armed once"));
        }
        let action = match action {
            "raise" => CoreAction::Error,
            "crash" => CoreAction::Panic,
            _ => return Err(PyValueError::new_err("a core action is raise or crash")),
        };
        return node
            .arm_core_for_tests(point, action)
            .map_err(PyValueError::new_err);
    }
    let action = match action {
        "raise" => Action::Error,
        "crash" => Action::Crash,
        #[cfg(unix)]
        "kill" => Action::Kill,
        _ => return Err(PyValueError::new_err("an action is raise, crash or kill")),
    };
    node.failpoints_for_tests()
        .arm(name, action, times)
        .map_err(PyValueError::new_err)
}
