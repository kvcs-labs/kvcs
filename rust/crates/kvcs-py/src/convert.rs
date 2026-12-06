// SPDX-License-Identifier: Apache-2.0
//! Zero-JSON direct PyO3 <-> Rust type conversion helpers.

use std::collections::BTreeMap;

use kvcs_kernel::serde_json::{self, Map, Value};
use kvcs_kernel::types::{KernelJustificationRef, KernelOp};
use pyo3::exceptions::PyValueError;
use pyo3::prelude::*;
use pyo3::types::{PyBool, PyDict, PyFloat, PyList, PyMapping, PySequence, PyString};

/// Recursively convert a Python object directly into a `serde_json::Value` without JSON text encoding.
pub fn py_to_value(obj: &Bound<'_, PyAny>) -> PyResult<Value> {
    if obj.is_none() {
        return Ok(Value::Null);
    }
    // Check `bool` strictly before `int` because `isinstance(True, int)` is True in Python.
    if let Ok(b) = obj.cast::<PyBool>() {
        return Ok(Value::Bool(b.is_true()));
    }
    if let Ok(s) = obj.cast::<PyString>() {
        return Ok(Value::String(s.to_str()?.to_owned()));
    }
    if let Ok(i) = obj.extract::<i64>() {
        return Ok(Value::from(i));
    }
    if let Ok(u) = obj.extract::<u64>() {
        return Ok(Value::from(u));
    }
    if let Ok(f) = obj.cast::<PyFloat>() {
        let v = f.value();
        return serde_json::Number::from_f64(v)
            .map(Value::Number)
            .ok_or_else(|| {
                PyValueError::new_err("Non-finite floats are unsupported in KVCS JSON")
            });
    }
    if let Ok(dict) = obj.cast::<PyDict>() {
        let mut map = Map::new();
        for (k, v) in dict.iter() {
            let key = k.extract::<String>()?;
            map.insert(key, py_to_value(&v)?);
        }
        return Ok(Value::Object(map));
    }
    if let Ok(mapping) = obj.cast::<PyMapping>() {
        let mut map = Map::new();
        let items = mapping.items()?;
        for item in items.iter() {
            let pair = item.cast::<pyo3::types::PyTuple>()?;
            let key = pair.get_item(0)?.extract::<String>()?;
            let val = pair.get_item(1)?;
            map.insert(key, py_to_value(&val)?);
        }
        return Ok(Value::Object(map));
    }
    if let Ok(list) = obj.cast::<PyList>() {
        let mut out = Vec::with_capacity(list.len());
        for item in list.iter() {
            out.push(py_to_value(&item)?);
        }
        return Ok(Value::Array(out));
    }
    if let Ok(seq) = obj.cast::<PySequence>() {
        let len = seq.len()?;
        let mut out = Vec::with_capacity(len);
        for idx in 0..len {
            let item = seq.get_item(idx)?;
            out.push(py_to_value(&item)?);
        }
        return Ok(Value::Array(out));
    }
    Err(PyValueError::new_err(format!(
        "Unsupported Python type for KVCS conversion: {}",
        obj.get_type().name()?
    )))
}

/// Convert a Python Mapping/PyDict into a `serde_json::Map<String, Value>`.
pub fn py_to_map(obj: &Bound<'_, PyAny>) -> PyResult<Map<String, Value>> {
    match py_to_value(obj)? {
        Value::Object(map) => Ok(map),
        Value::Null => Ok(Map::new()),
        _ => Err(PyValueError::new_err("Expected mapping object")),
    }
}

/// Recursively convert a `serde_json::Value` directly into a native Python object via CPython C-API.
pub fn value_to_py<'py>(py: Python<'py>, val: &Value) -> PyResult<Bound<'py, PyAny>> {
    match val {
        Value::Null => Ok(py.None().into_bound(py)),
        Value::Bool(b) => Ok(PyBool::new(py, *b).to_owned().into_any()),
        Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                Ok(i.into_pyobject(py)?.into_any())
            } else if let Some(u) = n.as_u64() {
                Ok(u.into_pyobject(py)?.into_any())
            } else if let Some(f) = n.as_f64() {
                Ok(f.into_pyobject(py)?.into_any())
            } else {
                Err(PyValueError::new_err("Unsupported JSON number"))
            }
        }
        Value::String(s) => Ok(PyString::new(py, s).into_any()),
        Value::Array(arr) => {
            let list = PyList::empty(py);
            for item in arr {
                list.append(value_to_py(py, item)?)?;
            }
            Ok(list.into_any())
        }
        Value::Object(map) => {
            let dict = PyDict::new(py);
            for (k, v) in map {
                dict.set_item(k, value_to_py(py, v)?)?;
            }
            Ok(dict.into_any())
        }
    }
}

pub fn btree_map_to_py<'py>(
    py: Python<'py>,
    map: &BTreeMap<String, Value>,
) -> PyResult<Bound<'py, PyDict>> {
    let dict = PyDict::new(py);
    for (k, v) in map {
        dict.set_item(k, value_to_py(py, v)?)?;
    }
    Ok(dict)
}

pub fn btree_vec_map_to_py<'py>(
    py: Python<'py>,
    map: &BTreeMap<String, Vec<Value>>,
) -> PyResult<Bound<'py, PyDict>> {
    let dict = PyDict::new(py);
    for (k, vec) in map {
        let list = PyList::empty(py);
        for item in vec {
            list.append(value_to_py(py, item)?)?;
        }
        dict.set_item(k, list)?;
    }
    Ok(dict)
}

pub fn btree_str_map_to_py<'py>(
    py: Python<'py>,
    map: &BTreeMap<String, String>,
) -> PyResult<Bound<'py, PyDict>> {
    let dict = PyDict::new(py);
    for (k, v) in map {
        dict.set_item(k, v)?;
    }
    Ok(dict)
}

pub fn vec_value_to_py<'py>(py: Python<'py>, vec: &[Value]) -> PyResult<Bound<'py, PyList>> {
    let list = PyList::empty(py);
    for item in vec {
        list.append(value_to_py(py, item)?)?;
    }
    Ok(list)
}

/// Extract a `KernelOp` from either a Python mapping dict or a `GraphOp` instance.
pub fn py_to_kernel_op(obj: &Bound<'_, PyAny>, default_order: usize) -> PyResult<KernelOp> {
    if let Ok(mapping) = obj.cast::<PyMapping>() {
        let op_id: String = mapping
            .get_item("op_id")
            .and_then(|v| v.extract())
            .unwrap_or_default();
        let op_kind: String = mapping.get_item("op_kind")?.extract()?;
        let scope_id: String = mapping.get_item("scope_id")?.extract()?;
        let target_id: String = mapping.get_item("target_id")?.extract()?;
        let op_order: usize = mapping
            .get_item("op_order")
            .and_then(|v| v.extract())
            .unwrap_or(default_order);
        let payload = py_to_map(&mapping.get_item("payload")?)?;
        let evidence = match mapping.get_item("evidence") {
            Ok(ev) => py_to_map(&ev)?,
            Err(_) => Map::new(),
        };
        let mut premise_refs = Vec::new();
        if let Ok(prefs) = mapping.get_item("premise_refs") {
            for item in prefs.try_iter()? {
                let item = item?;
                premise_refs.push(extract_jref(&item)?);
            }
        }
        return Ok(KernelOp {
            op_id,
            op_kind,
            scope_id,
            target_id,
            op_order,
            payload,
            evidence,
            premise_refs,
        });
    }

    let op_id: String = obj
        .getattr("op_id")
        .and_then(|v| {
            if v.is_none() {
                Ok(String::new())
            } else {
                v.extract()
            }
        })
        .unwrap_or_default();
    let op_kind: String = obj.getattr("op_kind")?.str()?.extract()?;
    let scope_id: String = obj.getattr("scope_id")?.extract()?;
    let target_id: String = obj.getattr("target_id")?.extract()?;
    let payload = py_to_map(&obj.getattr("payload")?)?;
    let evidence = py_to_map(&obj.getattr("evidence")?)?;
    let mut premise_refs = Vec::new();
    if let Ok(prefs) = obj.getattr("premise_refs") {
        for item in prefs.try_iter()? {
            let item = item?;
            premise_refs.push(extract_jref(&item)?);
        }
    }
    Ok(KernelOp {
        op_id,
        op_kind,
        scope_id,
        target_id,
        op_order: default_order,
        payload,
        evidence,
        premise_refs,
    })
}

fn extract_jref(obj: &Bound<'_, PyAny>) -> PyResult<KernelJustificationRef> {
    if let Ok(mapping) = obj.cast::<PyMapping>() {
        return Ok(KernelJustificationRef {
            premise_kind: mapping.get_item("premise_kind")?.str()?.extract()?,
            premise_id: mapping.get_item("premise_id")?.extract()?,
            relation: mapping.get_item("relation")?.str()?.extract()?,
        });
    }
    Ok(KernelJustificationRef {
        premise_kind: obj.getattr("premise_kind")?.str()?.extract()?,
        premise_id: obj.getattr("premise_id")?.extract()?,
        relation: obj.getattr("relation")?.str()?.extract()?,
    })
}
