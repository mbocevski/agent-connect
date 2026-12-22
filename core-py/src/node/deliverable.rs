//! The check a waiting Python adapter asks before it hands a delivery to its
//! agent (`bind_deliverable`, `Engine._deliverable`): whether the node still
//! has it pending and its sender's connection isn't ending, answered by the
//! node ([`agentconnect_runtime::node::Node::deliverable`]).
//!
//! The check is called on the host's event loop, from the adapter's own
//! task, so it reads the store without the GIL and waits for it at most the
//! node's bound. Any failure raises, never answers `False`: an adapter
//! takes `False` as dropped and acknowledges without handing the delivery
//! over, so a failure read as `False` would lose a message still due.

use std::sync::Weak;

use pyo3::exceptions::PyRuntimeError;
use pyo3::prelude::*;

use super::Native;

/// A waiting adapter's check on its node, bound to the node at the
/// adapter's registration: it holds the node weakly, so an adapter that
/// keeps it doesn't keep the node open.
#[pyclass(frozen, module = "agentconnect_core")]
pub struct DeliverableCheck {
    pub(super) node: Weak<Native>,
}

#[pymethods]
impl DeliverableCheck {
    /// Whether `sender`'s message `msg_id` in `group_id`, from its instance
    /// `instance`, may still reach the agent. Raises `RuntimeError` when the
    /// node can't answer: stopping or stopped, its store busy past the
    /// wait, or failing.
    fn __call__(
        &self,
        py: Python<'_>,
        group_id: &str,
        sender: &str,
        instance: &str,
        msg_id: &str,
    ) -> PyResult<bool> {
        let node = self
            .node
            .upgrade()
            .ok_or_else(|| PyRuntimeError::new_err("the node is stopped"))?;
        py.detach(|| node.deliverable(group_id, sender, instance, msg_id))
            .map_err(|e| PyRuntimeError::new_err(format!("the delivery check failed: {e}")))
    }

    fn __repr__(&self) -> &'static str {
        "DeliverableCheck"
    }
}
