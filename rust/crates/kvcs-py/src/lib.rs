// SPDX-License-Identifier: Apache-2.0
//! Optional CPython binding for the storage-independent replay kernel.

#![forbid(unsafe_code)]

use pyo3::exceptions::PyValueError;
use pyo3::prelude::*;
use pyo3::types::{PyBytes, PyBytesMethods};

pyo3::create_exception!(kvcs_native, ReplayError, PyValueError);

/// Replay UTF-8 bytes and return (canonical bytes, SHA-256 hex, hidden operation count).
#[pyfunction]
fn replay_json<'py>(
    py: Python<'py>,
    input: &Bound<'py, PyBytes>,
) -> PyResult<(Bound<'py, PyBytes>, String, usize)> {
    let input = input.as_bytes();
    let state = py
        .detach(|| kvcs_kernel::replay_json(input))
        .map_err(|error| ReplayError::new_err(error.code()))?;
    Ok((
        PyBytes::new(py, &state.canonical_state),
        state.state_hash,
        state.hidden_operations,
    ))
}

#[pymodule]
fn kvcs_native(module: &Bound<'_, PyModule>) -> PyResult<()> {
    module.add("ReplayError", module.py().get_type::<ReplayError>())?;
    module.add_function(wrap_pyfunction!(replay_json, module)?)
}
