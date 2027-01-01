//! What the node gives a Python A2A adapter besides its deliveries:
//!
//! - [`A2AStore`]: the adapter's kept context, task map and seen set, in the
//!   node's store ([`agentconnect_runtime::node`]'s `a2a`). The node itself
//!   withdraws context in the step that ends a connection, so this offers no
//!   withdraw of any kind. It is bound at the adapter's registration to its
//!   name: an adapter reads and forgets only the context it kept itself.
//! - [`CapabilitiesChanged`]: the news that an adapter's capabilities changed
//!   after the start (its local agent's card loaded, say).
//!
//! Both are called on the host's event loop, from the adapter's own tasks,
//! and reach the node without the GIL. They hold the node weakly, so an
//! adapter that keeps one doesn't keep the node open. A call the node can't
//! answer raises `RuntimeError`; nothing in it names a message or a task.

use std::sync::{Arc, Weak};

use agentconnect_runtime::platform::StorageError;
use agentconnect_runtime::store::membership::SenderNow;
use pyo3::exceptions::{PyRuntimeError, PyValueError};
use pyo3::prelude::*;

use super::Native;
use super::adapters::capabilities;

/// A task of the local agent's: its group, the member it runs for, that
/// member's instance and the message that started it.
type Task = (String, String, String, String);

/// Run `f` on the node, without the GIL.
fn on_node<R: Send>(
    py: Python<'_>,
    node: &Weak<Native>,
    f: impl FnOnce(&Arc<Native>) -> Result<R, StorageError> + Send,
) -> PyResult<R> {
    let node = node
        .upgrade()
        .ok_or_else(|| PyRuntimeError::new_err("the node is stopped"))?;
    py.detach(move || f(&node))
        .map_err(|e| PyRuntimeError::new_err(format!("the A2A adapter's store failed: {e}")))
}

/// The A2A adapter's tables on its node.
#[pyclass(frozen, module = "agentconnect_core")]
pub struct A2AStore {
    pub(super) node: Weak<Native>,
    pub(super) adapter: String,
}

#[pymethods]
impl A2AStore {
    /// The node's time, in whole seconds since the Unix epoch.
    fn now(&self, py: Python<'_>) -> PyResult<i64> {
        on_node(py, &self.node, |node| Ok(node.now_secs()))
    }

    /// Whether `group_id` is one of the agent's groups on this node.
    fn has_group(&self, py: Python<'_>, group_id: &str) -> PyResult<bool> {
        let node = self
            .node
            .upgrade()
            .ok_or_else(|| PyRuntimeError::new_err("the node is stopped"))?;
        let caller = agentconnect_runtime::node::api::Caller::Agent;
        match py.detach(|| node.stream_group(&caller, group_id)) {
            Ok(()) => Ok(true),
            Err(e) if e.status == 404 => Ok(false),
            Err(e) => Err(PyRuntimeError::new_err(e.message)),
        }
    }

    /// Keep `entry` (JSON text), made of `sender`'s message `msg_id`, as
    /// `group_id`'s context, which keeps its newest `cap`. `False`, keeping
    /// nothing, once that message may no longer reach the agent.
    #[allow(clippy::too_many_arguments)]
    fn a2a_context_keep(
        &self,
        py: Python<'_>,
        group_id: &str,
        sender: &str,
        instance: &str,
        msg_id: &str,
        entry: &str,
        cap: usize,
    ) -> PyResult<bool> {
        on_node(py, &self.node, |node| {
            node.a2a_context_keep(
                &self.adapter,
                group_id,
                sender,
                instance,
                msg_id,
                entry,
                cap,
            )
        })
    }

    /// `group_id`'s context, each entry's JSON text, oldest first.
    fn a2a_context(&self, py: Python<'_>, group_id: &str) -> PyResult<Vec<String>> {
        on_node(py, &self.node, |node| {
            node.a2a_context(&self.adapter, group_id)
        })
    }

    /// Forget `group_id`'s context: the group ended.
    fn a2a_context_forget(&self, py: Python<'_>, group_id: &str) -> PyResult<()> {
        on_node(py, &self.node, |node| {
            node.a2a_context_forget(&self.adapter, group_id)
        })
    }

    /// The local agent took the message hashed to `h`, with `group_id`'s
    /// context: `h` is seen, numbered `n`, and the context forgotten, both
    /// or neither.
    fn a2a_told(&self, py: Python<'_>, group_id: &str, h: &str, n: i64) -> PyResult<()> {
        on_node(py, &self.node, |node| {
            node.a2a_told(&self.adapter, group_id, h, n)
        })
    }

    /// The local agent's task `task_id`, if it is kept.
    fn a2a_task(&self, py: Python<'_>, task_id: &str) -> PyResult<Option<Task>> {
        on_node(py, &self.node, |node| node.a2a_task(task_id))
    }

    /// Keep the local agent's task `task_id`, stamped `now`; its requesting
    /// instance keeps its newest `keep`.
    #[pyo3(signature = (task_id, *, group_id, requester, instance, msg_id, now, keep))]
    #[allow(clippy::too_many_arguments)]
    fn a2a_task_put(
        &self,
        py: Python<'_>,
        task_id: &str,
        group_id: &str,
        requester: &str,
        instance: &str,
        msg_id: &str,
        now: i64,
        keep: i64,
    ) -> PyResult<()> {
        on_node(py, &self.node, |node| {
            node.a2a_task_put(task_id, group_id, requester, instance, msg_id, now, keep)
        })
    }

    /// Whether the key hashed to `h` was handled already.
    fn a2a_seen_has(&self, py: Python<'_>, h: &str) -> PyResult<bool> {
        on_node(py, &self.node, |node| node.a2a_seen_has(h))
    }

    /// The newest seen entry's number; 0 for none.
    fn a2a_seen_last(&self, py: Python<'_>) -> PyResult<i64> {
        on_node(py, &self.node, |node| node.a2a_seen_last())
    }

    /// Keep `h` as seen, numbered `n`.
    fn a2a_seen_add(&self, py: Python<'_>, h: &str, n: i64) -> PyResult<()> {
        on_node(py, &self.node, |node| node.a2a_seen_add(h, n))
    }

    /// Forget the seen entries numbered `upto` or lower.
    fn a2a_seen_prune(&self, py: Python<'_>, upto: i64) -> PyResult<()> {
        on_node(py, &self.node, |node| node.a2a_seen_prune(upto))
    }

    /// Whether the request `msg_id` this instance sent in `group_id` asked
    /// `identity`'s instance `instance`.
    fn request_asks(
        &self,
        py: Python<'_>,
        group_id: &str,
        msg_id: &str,
        identity: &str,
        instance: &str,
    ) -> PyResult<bool> {
        on_node(py, &self.node, |node| {
            node.a2a_request_asks(group_id, msg_id, identity, instance)
        })
    }

    /// What `identity` is to `group_id` now, seen from its message `msg_id`:
    /// `member`, `gone`, or `returned` if it, or this node, was gone since.
    fn sender_now(
        &self,
        py: Python<'_>,
        group_id: &str,
        identity: &str,
        msg_id: &str,
    ) -> PyResult<&'static str> {
        let now = on_node(py, &self.node, |node| {
            node.a2a_sender_now(group_id, identity, msg_id)
        })?;
        Ok(match now {
            SenderNow::Member => "member",
            SenderNow::Gone => "gone",
            SenderNow::Returned => "returned",
        })
    }

    /// If a new facade call in `group_id` must be refused before sending,
    /// its own hop being past the limit, what the caller is told.
    fn facade_pause(&self, py: Python<'_>, group_id: &str) -> PyResult<Option<String>> {
        on_node(py, &self.node, |node| node.a2a_facade_pause(group_id))
    }

    /// What a caller is told whose request the asked member answered with a
    /// `control.pause` for `reason`.
    fn pause_text(&self, py: Python<'_>, group_id: &str, reason: &str) -> PyResult<String> {
        on_node(py, &self.node, |node| node.a2a_pause_text(group_id, reason))
    }

    fn __repr__(&self) -> &'static str {
        "A2AStore"
    }
}

/// The news that one adapter's capabilities changed, bound at its
/// registration to its name.
#[pyclass(frozen, module = "agentconnect_core")]
pub struct CapabilitiesChanged {
    pub(super) node: Weak<Native>,
    pub(super) adapter: String,
}

#[pymethods]
impl CapabilitiesChanged {
    /// The adapter's capabilities are now `capabilities_json`, whole. The
    /// node reads them when it next tells a group. Raises `ValueError` for
    /// text that isn't the object `capabilities_json()` gives, and
    /// `RuntimeError` when the node is stopped or hasn't started.
    fn __call__(&self, py: Python<'_>, capabilities_json: &str) -> PyResult<()> {
        let node = self
            .node
            .upgrade()
            .ok_or_else(|| PyRuntimeError::new_err("the node is stopped"))?;
        let now = capabilities(capabilities_json)
            .ok_or_else(|| PyValueError::new_err("the capabilities aren't a JSON object"))?;
        py.detach(|| node.set_capabilities(&self.adapter, now))
            .map_err(|e| PyRuntimeError::new_err(e.to_string()))
    }

    fn __repr__(&self) -> &'static str {
        "CapabilitiesChanged"
    }
}
