//! The send a Python adapter gets at its start (`on_outbound`,
//! `Engine._outbound_for`): the agent's own send, through the node's queue
//! and policy ([`agentconnect_runtime::node::Node::adapter_send`]),
//! recorded as this adapter's so that a reply to it triggers this adapter.
//!
//! Whose send it is is settled at the adapter's registration, never by the
//! caller: the object keeps the adapter's name and whether it is the
//! restricted tier's, takes neither as an argument and shows neither to be
//! changed. A held send is taken back through its own receipt only, so an
//! adapter can't withdraw another's.
//!
//! Both run in the call, on the host's event loop, as the Python runtime's
//! do: whoever is cancelled meanwhile never doubts whether the message was
//! queued, and an adapter's sends keep their order. They read and write
//! the store without the GIL.

use std::sync::{Arc, Weak};

use agentconnect_runtime::errors::ApiError;
use agentconnect_runtime::limits::MAX_DEPTH;
use agentconnect_runtime::node::api::Receipt;
use agentconnect_runtime::pyjson;
use pyo3::prelude::*;

use super::{Native, rt};
use crate::AdapterSendError;

/// `e` as the adapter's error: its message, with its `code`, which callers
/// branch on, and its `status`, as the local API answers it.
fn refused(py: Python<'_>, e: &ApiError) -> PyErr {
    let raised = AdapterSendError::new_err(e.message.clone());
    let value = raised.value(py);
    let named = value
        .setattr("code", &e.code)
        .and_then(|()| value.setattr("status", e.status));
    match named {
        Ok(()) => raised,
        Err(failed) => failed,
    }
}

/// Run `f` on the node, without the GIL; refused as a stopping node
/// refuses once it is gone.
fn on_node<R: Send>(
    py: Python<'_>,
    node: &Weak<Native>,
    f: impl FnOnce(&Arc<Native>) -> Result<R, ApiError> + Send,
) -> PyResult<R> {
    py.detach(|| {
        let node = node
            .upgrade()
            .ok_or_else(|| ApiError::new(503, "busy", "the node is stopped"))?;
        let _entered = rt().enter();
        f(&node)
    })
    .map_err(|e| refused(py, &e))
}

/// An adapter's send on its node. It holds the node weakly, so an adapter
/// that keeps it doesn't keep the node open.
#[pyclass(frozen, module = "agentconnect_core")]
pub struct AdapterSend {
    pub(super) node: Weak<Native>,
    pub(super) adapter: String,
    pub(super) restricted: bool,
}

#[pymethods]
impl AdapterSend {
    /// Send `body` (JSON text) in `group_id`, as the agent. Raises
    /// `AdapterSendError` with the refusal's `code`.
    #[pyo3(signature = (
        group_id, body, to=None, kind="a2a.message", reply_to=None, *, addressee=None, instance=None
    ))]
    #[allow(clippy::too_many_arguments)]
    fn __call__(
        &self,
        py: Python<'_>,
        group_id: &str,
        body: &str,
        to: Option<Vec<String>>,
        kind: &str,
        reply_to: Option<Vec<String>>,
        addressee: Option<Vec<String>>,
        instance: Option<String>,
    ) -> PyResult<AdapterReceipt> {
        let receipt = on_node(py, &self.node, |node| {
            let body = pyjson::loads(body.as_bytes(), MAX_DEPTH)
                .map_err(|_| ApiError::new(400, "bad_request", "body must be JSON"))?;
            node.adapter_send(
                &self.adapter,
                self.restricted,
                group_id,
                body,
                to,
                kind,
                reply_to,
                addressee,
                instance,
            )
        })?;
        Ok(AdapterReceipt {
            node: self.node.clone(),
            receipt,
        })
    }

    fn __repr__(&self) -> &'static str {
        "AdapterSend"
    }
}

/// What an adapter's send answers: the message's id, and whether it is
/// held for the human.
#[pyclass(frozen, module = "agentconnect_core")]
pub struct AdapterReceipt {
    node: Weak<Native>,
    receipt: Receipt,
}

#[pymethods]
impl AdapterReceipt {
    #[getter]
    fn msg_id(&self) -> &str {
        &self.receipt.msg_id
    }

    /// The identities its `to` named; empty for everyone.
    #[getter]
    fn to(&self) -> Vec<String> {
        self.receipt.to.clone()
    }

    #[getter]
    fn held(&self) -> bool {
        self.receipt.held
    }

    #[getter]
    fn hold_id(&self) -> Option<&str> {
        self.receipt.hold_id.as_deref()
    }

    /// Take this message back, if it is still held: the hold ends as
    /// `cancelled`. Nothing for one that wasn't held, or that the human
    /// decided. Raises `AdapterSendError` when the node can't tell.
    fn withdraw(&self, py: Python<'_>) -> PyResult<()> {
        match &self.receipt.hold_id {
            None => Ok(()),
            Some(hold) => on_node(py, &self.node, |node| node.withdraw_send(hold)),
        }
    }

    fn __repr__(&self) -> &'static str {
        "AdapterReceipt"
    }
}
