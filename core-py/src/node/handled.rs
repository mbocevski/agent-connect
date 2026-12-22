//! The ids an in-process agent's handlers finished with, as the host's
//! Python code sees them (the Python runtime's `HandledIds`), kept by the
//! node ([`agentconnect_runtime::node::Node::handled_add`]).

use std::sync::{Arc, Weak};

use agentconnect_runtime::platform::StorageError;
use pyo3::exceptions::PyRuntimeError;
use pyo3::prelude::*;

use super::Native;

/// The handled ids of one node. It holds the node weakly, so keeping it
/// doesn't keep the node open, and it answers while the node stops: a
/// handler the stop waits for records what it finished with.
#[pyclass(frozen, module = "agentconnect_core")]
pub struct HandledIds {
    pub(super) node: Weak<Native>,
}

impl HandledIds {
    fn call<R: Send>(
        &self,
        py: Python<'_>,
        f: impl FnOnce(&Arc<Native>) -> Result<R, StorageError> + Send,
    ) -> PyResult<R> {
        let node = self
            .node
            .upgrade()
            .ok_or_else(|| PyRuntimeError::new_err("the node is stopped"))?;
        py.detach(move || f(&node))
            .map_err(|e| PyRuntimeError::new_err(format!("the handled ids failed: {e}")))
    }
}

#[pymethods]
impl HandledIds {
    /// Whether a handler finished with `key` (a `msg_id` or an `event_id`);
    /// `False` for anything but a string. Raises `RuntimeError`, as `add`
    /// does, when the node can't answer: stopped, its store busy past the
    /// wait, or failing.
    fn __contains__(&self, py: Python<'_>, key: &Bound<'_, PyAny>) -> PyResult<bool> {
        let Ok(key) = key.extract::<String>() else {
            return Ok(false);
        };
        self.call(py, |node| node.handled_has(&key))
    }

    /// Remember `key` as handled. Only the newest 50,000 stay.
    fn add(&self, py: Python<'_>, key: &str) -> PyResult<()> {
        self.call(py, |node| node.handled_add(key))
    }

    fn __repr__(&self) -> &'static str {
        "HandledIds"
    }
}
