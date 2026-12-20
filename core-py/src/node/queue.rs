//! The node's delivery queue as the MCP host sees it
//! ([`agentconnect_runtime::delivery_queue`]): a session takes, acks and
//! releases, and nothing more. The queue's withdrawal stays the node's: it
//! runs in the transaction of the step that ends a connection
//! (`Adapter::withdraw_in`), which no Python code is in, so the binding
//! offers no withdraw of any kind.

use std::sync::Arc;

use agentconnect_runtime::delivery_queue::{Ask, Batch, DeliveryQueue as RustQueue, MAX_BATCH};
use agentconnect_runtime::platform::TokioTimer;
use agentconnect_runtime::pyjson::dumps;
use pyo3::exceptions::PyRuntimeError;
use pyo3::prelude::*;

use super::rt;

/// One taken message, as the host gets it: its `delivery_id` and its
/// payload as JSON text.
type Item = (i64, String);

/// The node's delivery queue (the `mcp` adapter), as the MCP host's
/// sessions take from it. It answers only while its node runs.
#[pyclass(frozen, module = "agentconnect_core")]
pub struct DeliveryQueue {
    pub(super) queue: Arc<RustQueue<TokioTimer>>,
}

fn failed(e: &dyn std::fmt::Display) -> PyErr {
    PyRuntimeError::new_err(format!("the delivery queue failed: {e}"))
}

#[pymethods]
impl DeliveryQueue {
    /// Wait, at most `wait_secs` (capped at 300), until a message of
    /// `group` (any group: `None`) is queued, or with `addressed_only` one
    /// that addresses this agent; then lease up to `limit` (1 to 50) and
    /// answer `(lease, items, more)`, each item `(delivery_id,
    /// payload_json)`. Cancelling the awaitable leases nothing; the queue
    /// closing (its node stopping) answers `("", [], False)`.
    #[pyo3(signature = (group=None, *, addressed_only=false, wait_secs=0.0, limit=MAX_BATCH))]
    fn take<'py>(
        &self,
        py: Python<'py>,
        group: Option<String>,
        addressed_only: bool,
        wait_secs: f64,
        limit: usize,
    ) -> PyResult<Bound<'py, PyAny>> {
        let queue = Arc::clone(&self.queue);
        let ask = Ask {
            group,
            addressed_only,
            wait_secs,
            limit,
        };
        let _entered = rt().enter();
        pyo3_async_runtimes::tokio::future_into_py(py, async move {
            let Batch { lease, items, more } = queue
                .take(&ask, std::future::pending())
                .await
                .map_err(|e| failed(&e))?;
            let items: Vec<Item> = items
                .into_iter()
                .map(|t| (t.delivery_id, dumps(&t.payload)))
                .collect();
            Ok((lease, items, more))
        })
    }

    /// Take the messages `lease` holds (or held last) off the queue: the
    /// ids acknowledged. An id it doesn't hold is refused.
    fn ack(&self, py: Python<'_>, lease: &str, delivery_ids: Vec<i64>) -> PyResult<Vec<i64>> {
        py.detach(|| self.queue.ack(lease, &delivery_ids))
            .map_err(|e| failed(&e))
    }

    /// End `lease`'s hold on the ids early: they are queued again for any
    /// waiter. Ids it doesn't hold are left alone.
    fn release(&self, lease: &str, delivery_ids: Vec<i64>) {
        self.queue.release(lease, &delivery_ids);
    }

    /// The takes waiting now.
    #[getter]
    fn waiting(&self) -> usize {
        self.queue.waiting()
    }

    fn __repr__(&self) -> &'static str {
        "DeliveryQueue"
    }
}
