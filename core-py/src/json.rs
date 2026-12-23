//! The runtime's reading of JSON a peer or the relay controls, and of one
//! A2A part, for the Python code that reads them itself: the A2A adapter and
//! the SDK. One set of rules, so Python never takes what the node refuses.

use std::borrow::Cow;

use agentconnect_runtime::limits::{LoadError, MAX_PAYLOAD_DEPTH, PartKind, part_kind_of};
use agentconnect_runtime::pyjson::{self, Json};
use pyo3::exceptions::{PyTypeError, PyValueError};
use pyo3::prelude::*;
use pyo3::types::{PyByteArray, PyBytes, PyDict, PyList, PyString};

use crate::guarded;

/// `ValueError` with the reason only: the parser's own message isn't used,
/// so nothing of the text can end up in an error or a log.
fn refused(e: &LoadError) -> PyErr {
    PyValueError::new_err(match e {
        LoadError::NotUtf8 => "not UTF-8",
        LoadError::TooDeep => "JSON nested too deep",
        LoadError::IntOutOfRange => "integer out of range",
        LoadError::NotJson(_) => "not JSON",
    })
}

fn to_python<'py>(py: Python<'py>, value: &Json) -> PyResult<Bound<'py, PyAny>> {
    Ok(match value {
        Json::Null => py.None().into_bound(py),
        Json::Bool(b) => b.into_pyobject(py)?.to_owned().into_any(),
        Json::Number(n) => match (n.as_u64(), n.as_i64()) {
            (Some(n), _) => n.into_pyobject(py)?.into_any(),
            (None, Some(n)) => n.into_pyobject(py)?.into_any(),
            (None, None) => n.as_f64().into_pyobject(py)?,
        },
        Json::String(s) => PyString::new(py, s).into_any(),
        Json::Array(items) => {
            let list = PyList::empty(py);
            for item in items {
                list.append(to_python(py, item)?)?;
            }
            list.into_any()
        }
        Json::Object(members) => {
            let dict = PyDict::new(py);
            for (key, value) in members {
                dict.set_item(key, to_python(py, value)?)?;
            }
            dict.into_any()
        }
    })
}

/// `json.loads` for text a peer or the relay controls (`str`, or `bytes` in
/// UTF-8): nested at most 128 levels, checked before it is parsed, and only
/// what every runtime holds exactly, so no NaN or Infinity, no float past the
/// largest double, no integer outside 64 bits, no `-0` and no lone surrogate
/// (SPEC §7.2). An object's keys keep their order, and a repeated key its
/// last value. `ValueError` otherwise, which never quotes the text.
#[pyfunction]
pub(crate) fn load_json<'py>(text: &Bound<'py, PyAny>) -> PyResult<Bound<'py, PyAny>> {
    guarded(|| {
        let bytes = if let Ok(s) = text.cast::<PyString>() {
            // A str with a lone surrogate has no UTF-8.
            Cow::Borrowed(
                s.to_str()
                    .map_err(|_| refused(&LoadError::NotUtf8))?
                    .as_bytes(),
            )
        } else if let Ok(b) = text.cast::<PyBytes>() {
            Cow::Borrowed(b.as_bytes())
        } else if let Ok(b) = text.cast::<PyByteArray>() {
            Cow::Owned(b.to_vec())
        } else {
            return Err(PyTypeError::new_err("JSON text is str, bytes or bytearray"));
        };
        let value = pyjson::loads(&bytes, MAX_PAYLOAD_DEPTH).map_err(|e| refused(&e))?;
        to_python(text.py(), &value)
    })
}

/// The kind of one A2A part, `text`, `data` or `file`, or `invalid` for
/// anything else (`testdata/a2a-parts.json`). Any object may be asked about.
#[pyfunction]
pub(crate) fn part_kind(part: &Bound<'_, PyAny>) -> PyResult<&'static str> {
    guarded(|| {
        let Ok(part) = part.cast::<PyDict>() else {
            return Ok(PartKind::Invalid.as_str());
        };
        let mut keys = Vec::with_capacity(part.len());
        // A list of its own: no dict is iterated while it could change.
        for key in part.keys() {
            // A key that is no string, or has no UTF-8, is no part's member.
            match key
                .cast::<PyString>()
                .map(|k| k.to_str().map(str::to_owned))
            {
                Ok(Ok(key)) => keys.push(key),
                _ => return Ok(PartKind::Invalid.as_str()),
            }
        }
        let text_is_string = part
            .get_item("text")?
            .is_some_and(|t| t.is_instance_of::<PyString>());
        let kind = part
            .get_item("kind")?
            .map(|k| k.extract::<String>().unwrap_or_default());
        let keys: Vec<&str> = keys.iter().map(String::as_str).collect();
        Ok(part_kind_of(&keys, text_is_string, kind.as_deref()).as_str())
    })
}
