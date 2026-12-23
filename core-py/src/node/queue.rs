//! The node's delivery queue as the MCP host sees it
//! ([`agentconnect_runtime::delivery_queue`]): a session takes, acks and
//! releases, and nothing more. The queue's withdrawal stays the node's: it
//! runs in the transaction of the step that ends a connection
//! (`Adapter::withdraw_in`), which no Python code is in, so the binding
//! offers no withdraw of any kind.

use std::sync::{Arc, Mutex, Weak};

use agentconnect_runtime::delivery_queue::{Ask, Batch, DeliveryQueue as RustQueue, MAX_BATCH};
use agentconnect_runtime::pyjson::dumps;
use pyo3::exceptions::PyRuntimeError;
use pyo3::prelude::*;

use super::{rt, unlocked};
use crate::runtime::lock_attached;

/// One taken message, as the host gets it: its `delivery_id` and its
/// payload as JSON text.
type Item = (i64, String);

/// The node's delivery queue (the `mcp` adapter), as the MCP host's
/// sessions take from it. It answers only while its node runs.
#[pyclass(frozen, module = "agentconnect_core")]
pub struct DeliveryQueue {
    pub(super) queue: Arc<RustQueue<super::NodeTimer>>,
}

fn failed(e: &dyn std::fmt::Display) -> PyErr {
    PyRuntimeError::new_err(format!("the delivery queue failed: {e}"))
}

/// What a take leased, until its caller claims it. A take cancelled as its
/// batch arrives has no caller left to release it, so a batch that goes
/// away unclaimed ends its lease itself, and the messages are queued again.
#[pyclass(frozen, module = "agentconnect_core")]
pub struct TakenBatch {
    /// Weak: a batch kept past the node's stop keeps nothing of it open.
    queue: Weak<RustQueue<super::NodeTimer>>,
    batch: Mutex<Option<Batch>>,
}

fn ids(batch: &Batch) -> Vec<i64> {
    batch.items.iter().map(|t| t.delivery_id).collect()
}

#[pymethods]
impl TakenBatch {
    /// Answer `(lease, items, more)`, each item `(delivery_id,
    /// payload_json)`; the caller acks or releases them from here. An empty
    /// batch answers `("", [], False)`. A message withdrawn meanwhile is
    /// left out.
    ///
    /// Raises `RuntimeError` for a second claim, and when nothing is held
    /// any more: the lease ran out, or the node stopped.
    fn claim(&self, py: Python<'_>) -> PyResult<(String, Vec<Item>, bool)> {
        let Some(batch) = lock_attached(py, &self.batch).take() else {
            return Err(PyRuntimeError::new_err("a batch is claimed once"));
        };
        if batch.items.is_empty() {
            return Ok((batch.lease, Vec::new(), batch.more));
        }
        let held = py.detach(|| {
            self.queue
                .upgrade()
                .map_or_else(Vec::new, |q| q.held_now(&batch.lease, &ids(&batch)))
        });
        if held.is_empty() {
            return Err(PyRuntimeError::new_err("the batch is no longer held"));
        }
        let items = batch
            .items
            .into_iter()
            .filter(|t| held.contains(&t.delivery_id))
            .map(|t| (t.delivery_id, dumps(&t.payload)))
            .collect();
        Ok((batch.lease, items, batch.more))
    }

    fn __repr__(&self) -> &'static str {
        "TakenBatch"
    }
}

impl Drop for TakenBatch {
    /// Python may drop it on any thread, holding the GIL or while it exits:
    /// the release takes the queue's locks, so it runs on the runtime, and
    /// nothing here waits for it.
    fn drop(&mut self) {
        let Some(batch) = unlocked(&mut self.batch).take() else {
            return;
        };
        if batch.items.is_empty() {
            return;
        }
        let queue = Weak::clone(&self.queue);
        rt().spawn(async move {
            if let Some(queue) = queue.upgrade() {
                let held = queue.held_now(&batch.lease, &ids(&batch));
                queue.release(&batch.lease, &held);
            }
        });
    }
}

#[pymethods]
impl DeliveryQueue {
    /// Wait, at most `wait_secs` (capped at 300), until a message of
    /// `group` (any group: `None`) is queued, or with `addressed_only` one
    /// that addresses this agent; then lease up to `limit` (1 to 50) and
    /// answer them as a [`TakenBatch`], to be claimed. Cancelling the
    /// awaitable leaves nothing leased, also as the batch arrives; the
    /// queue closing (its node stopping) answers an empty batch, and so
    /// does every take after it, at once: a host that takes in a loop ends
    /// it when `Node.is_open` is false, which it is before the queue closes.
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
        crate::exit::future_into_py(py, async move {
            let batch = queue
                .take(&ask, std::future::pending())
                .await
                .map_err(|e| failed(&e))?;
            Ok(TakenBatch {
                queue: Arc::downgrade(&queue),
                batch: Mutex::new(Some(batch)),
            })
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
