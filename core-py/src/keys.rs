//! A data directory's keys for `identity export` and `identity import`: the
//! keystore every start of that directory uses
//! ([`agentconnect_runtime::platform::DirectoryKeys`]), so that an import
//! and the first start can't choose differently.

use std::path::PathBuf;

use agentconnect_runtime::identity::{IDENTITY, INSTANCE};
use agentconnect_runtime::platform::{DirectoryKeys, KeyStoreError};
use pyo3::exceptions::{PyRuntimeError, PyValueError};
use pyo3::prelude::*;
use pyo3::types::PyBytes;

use crate::guarded;

/// The keystore's own words: what is wrong and what to do, never a key, what
/// an entry holds or a path.
#[allow(clippy::needless_pass_by_value)] // the shape `map_err` takes
fn failed(e: KeyStoreError) -> PyErr {
    PyRuntimeError::new_err(e.to_string())
}

/// The keys of the data directory `data_dir`, with `keystore` configured.
/// Opening and reading them writes nothing. Hold the directory's lock.
#[pyclass(frozen, module = "agentconnect_core")]
pub struct IdentityKeys(DirectoryKeys);

#[pymethods]
impl IdentityKeys {
    #[new]
    #[allow(clippy::needless_pass_by_value)] // what PyO3 extracts
    fn new(py: Python<'_>, keystore: &str, data_dir: PathBuf) -> PyResult<Self> {
        guarded(|| {
            py.detach(|| DirectoryKeys::open(keystore, &data_dir))
                .map(Self)
                .map_err(failed)
        })
    }

    /// Where the keys are: `file` or `keyring`.
    #[getter]
    fn kind(&self) -> &'static str {
        self.0.kind()
    }

    /// The identity's secret, or `None`.
    fn identity<'py>(&self, py: Python<'py>) -> PyResult<Option<Bound<'py, PyBytes>>> {
        guarded(|| {
            let secret = py.detach(|| self.0.get(IDENTITY)).map_err(failed)?;
            Ok(secret.map(|s| PyBytes::new(py, &s)))
        })
    }

    /// Whether a secret is kept under `name`.
    fn holds(&self, py: Python<'_>, name: &str) -> PyResult<bool> {
        guarded(|| {
            let secret = py.detach(|| self.0.get(name)).map_err(failed)?;
            Ok(secret.is_some())
        })
    }

    /// Whether the directory's databases have content and their key isn't
    /// among these keys.
    fn db_key_is_missing(&self, py: Python<'_>) -> PyResult<bool> {
        guarded(|| py.detach(|| self.0.db_key_is_missing()).map_err(failed))
    }

    /// Keep the `identity` or the `instance`. The keystore is recorded in the
    /// data directory first, so the next start uses the same one.
    fn put(&self, py: Python<'_>, name: &str, secret: &[u8]) -> PyResult<()> {
        guarded(|| {
            if ![IDENTITY, INSTANCE].contains(&name) {
                return Err(PyValueError::new_err("only an identity or an instance"));
            }
            py.detach(|| self.0.recorded()?.put(name, secret))
                .map_err(failed)
        })
    }

    #[allow(clippy::unused_self)] // Python's `__repr__`
    fn __repr__(&self) -> &'static str {
        "IdentityKeys(...)"
    }
}
