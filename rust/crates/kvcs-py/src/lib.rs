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

/// Validate a proposed commit without writing state.
#[pyfunction]
fn validate_commit_json(py: Python<'_>, input: &Bound<'_, PyBytes>) -> PyResult<()> {
    let input = input.as_bytes();
    py.detach(|| kvcs_kernel::validate_commit_json(input))
        .map_err(|error| ReplayError::new_err(error.code()))
}

type ProjectOutput<'py> = (Bound<'py, PyBytes>, String, usize, Bound<'py, PyBytes>);

/// Return canonical bytes, SHA-256, hidden operation count, and provenance bytes.
#[pyfunction]
fn project_json<'py>(py: Python<'py>, input: &Bound<'py, PyBytes>) -> PyResult<ProjectOutput<'py>> {
    let input = input.as_bytes();
    let (projection, origins) = py
        .detach(|| {
            let result = kvcs_kernel::project_json(input)?;
            let origins = result.origins_json()?;
            Ok::<_, kvcs_kernel::ReplayError>((result.projection, origins))
        })
        .map_err(|error| ReplayError::new_err(error.code()))?;
    Ok((
        PyBytes::new(py, &projection.canonical_state),
        projection.state_hash,
        projection.hidden_operations,
        PyBytes::new(py, &origins),
    ))
}

#[pymodule]
fn kvcs_native(module: &Bound<'_, PyModule>) -> PyResult<()> {
    module.add("ReplayError", module.py().get_type::<ReplayError>())?;
    module.add_function(wrap_pyfunction!(replay_json, module)?)?;
    module.add_function(wrap_pyfunction!(validate_commit_json, module)?)?;
    module.add_function(wrap_pyfunction!(project_json, module)?)
}
