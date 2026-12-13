//! The node's daemon database as a [`Storage`] a host can own: a host the
//! node keeps for longer than a call (the listing manager's) holds the
//! databases weakly, never the node, so they close when the node stops and
//! every call after that answers that it stopped.

use std::sync::{Arc, Weak};

use super::Databases;
use crate::platform::{Storage, StorageError, Tx};

/// The daemon database of the node's open databases, while they are open.
#[derive(Clone)]
pub(crate) struct NodeStorage(Weak<Databases>);

impl NodeStorage {
    pub(super) fn new(databases: &Arc<Databases>) -> Self {
        Self(Arc::downgrade(databases))
    }
}

impl Storage for NodeStorage {
    fn transaction<R>(
        &self,
        f: impl FnOnce(&mut dyn Tx) -> Result<R, StorageError>,
    ) -> Result<R, StorageError> {
        let databases = self
            .0
            .upgrade()
            .ok_or_else(|| StorageError::Backend("stopped".into()))?;
        databases.store().transaction(f)
    }
}
