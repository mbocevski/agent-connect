//! The queue a Python adapter keeps its events in until a callback took
//! them (`bind_events`): its own rows of the node's encrypted database
//! ([`agentconnect_runtime::node::Node::adapter_event_add`] and the calls
//! next to it).
//!
//! The queue has its adapter's name from the registration on, and no call
//! takes one: the table also holds the MCP host's queued messages and the
//! other adapters' events, which an adapter must not read or remove.
//!
//! It is called on the host's event loop, so each call leaves the GIL while
//! it waits for the store, and waits at most the node's bound. Any failure
//! raises: an event that wasn't queued must not look queued. The queue goes
//! on answering while the node stops, until its databases close, so a
//! callback the stop waits for can finish its event.

use std::sync::{Arc, Weak};

use agentconnect_runtime::limits::MAX_DEPTH;
use agentconnect_runtime::platform::StorageError;
use agentconnect_runtime::pyjson::{Json, dumps, loads};
use pyo3::exceptions::{PyRuntimeError, PyValueError};
use pyo3::prelude::*;

use super::Native;

/// One adapter's event queue on its node. For events only: the step that
/// ends a connection doesn't withdraw what is queued here, so a message must
/// not be, which the node can't check. Bound to the node and the name at the
/// adapter's registration: it holds the node weakly, so an adapter that keeps it
/// doesn't keep the node open.
#[pyclass(frozen, module = "agentconnect_core")]
pub struct EventQueue {
    pub(super) node: Weak<Native>,
    pub(super) adapter: String,
}

impl EventQueue {
    fn call<R: Send>(
        &self,
        py: Python<'_>,
        f: impl FnOnce(&Arc<Native>, &str) -> Result<R, StorageError> + Send,
    ) -> PyResult<R> {
        let node = self
            .node
            .upgrade()
            .ok_or_else(|| PyRuntimeError::new_err("the node is stopped"))?;
        let adapter = self.adapter.as_str();
        py.detach(move || f(&node, adapter))
            .map_err(|e| PyRuntimeError::new_err(format!("the event queue failed: {e}")))
    }
}

#[pymethods]
impl EventQueue {
    /// Queue the event `event_id` with its payload, a JSON object as text
    /// (its `group.id` is the group it is queued under); `False` if it is
    /// queued already. Raises `ValueError` for a payload that isn't a JSON
    /// object, and `RuntimeError`, as every call here, when the node can't
    /// answer: stopped, its store busy past the wait, or failing.
    fn add(&self, py: Python<'_>, event_id: &str, payload: &str) -> PyResult<bool> {
        let payload = loads(payload.as_bytes(), MAX_DEPTH)
            .ok()
            .filter(|p| matches!(p, Json::Object(_)))
            .ok_or_else(|| PyValueError::new_err("an event's payload is a JSON object"))?;
        self.call(py, |node, me| {
            node.adapter_event_add(me, event_id, &payload)
        })
    }

    /// The events queued for `group_id` (`None`: about no group), oldest
    /// first, at most `limit`: each its number and its payload as JSON text.
    #[pyo3(signature = (group_id=None, limit=100))]
    fn events(
        &self,
        py: Python<'_>,
        group_id: Option<&str>,
        limit: u32,
    ) -> PyResult<Vec<(i64, String)>> {
        let rows = self.call(py, |node, me| {
            node.adapter_events(me, group_id, i64::from(limit))
        })?;
        Ok(rows.iter().map(|(seq, p)| (*seq, dumps(p))).collect())
    }

    /// The groups (`None`: no group) with queued events, by their oldest.
    fn groups(&self, py: Python<'_>) -> PyResult<Vec<Option<String>>> {
        self.call(py, |node, me| node.adapter_event_groups(me))
    }

    /// Take the event `seq` off the queue, once a callback took it. A number
    /// that isn't one of this adapter's changes nothing.
    fn done(&self, py: Python<'_>, seq: i64) -> PyResult<()> {
        self.call(py, |node, me| node.adapter_event_done(me, seq))
    }

    fn __repr__(&self) -> &'static str {
        "EventQueue"
    }
}
