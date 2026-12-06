// SPDX-License-Identifier: Apache-2.0
//! CPython PyO3 native extension for the storage-independent KVCS Rust kernel.

#![forbid(unsafe_code)]

mod convert;

use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, RwLock};

use kvcs_kernel::doctor::RawJustificationTuple;
use kvcs_kernel::engine::LedgerEngine;
use kvcs_kernel::ingest::{chunk_text, span_for_substring};
use kvcs_kernel::projector::{
    FullProjectedState, ProjectionHooks, SplitStateMut, StateDiff, diff_states, evidence_char_end,
    evidence_is_visible,
};
use kvcs_kernel::qcce::{QueryIrSpec, compile_rule_ir};
use kvcs_kernel::serde_json::{self, Map, Value};
use kvcs_kernel::types::{
    KernelCommit, canonical_json_bytes, compute_manifest_hash, document_version_key,
    make_legacy_spine_mention_id, make_mention_id, sha256_hex,
};
use pyo3::exceptions::PyValueError;
use pyo3::prelude::*;
use pyo3::types::{PyBytes, PyBytesMethods, PyDict, PyList, PyString};

use crate::convert::{
    btree_map_to_py, btree_str_map_to_py, btree_vec_map_to_py, py_to_kernel_op, py_to_value,
    value_to_py, vec_value_to_py,
};

pyo3::create_exception!(kvcs_native, ReplayError, PyValueError);

// ---------------------------------------------------------------------------
// Legacy v1 byte/JSON replay compatibility endpoints
// ---------------------------------------------------------------------------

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

#[pyfunction]
fn validate_commit_json(py: Python<'_>, input: &Bound<'_, PyBytes>) -> PyResult<()> {
    let input = input.as_bytes();
    py.detach(|| kvcs_kernel::validate_commit_json(input))
        .map_err(|error| ReplayError::new_err(error.code()))
}

type ProjectOutput<'py> = (Bound<'py, PyBytes>, String, usize, Bound<'py, PyBytes>);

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

// ---------------------------------------------------------------------------
// Polars / Pydantic v2 style stateful #[pyclass] projected state & engine
// ---------------------------------------------------------------------------

/// Immutable Rust-backed projected state handle (`ProjectedState` delegates directly to this).
#[pyclass(frozen)]
#[derive(Clone)]
pub struct NativeProjectedState {
    rev_override: String,
    inner: Arc<FullProjectedState>,
}

#[pymethods]
impl NativeProjectedState {
    #[getter]
    fn rev(&self) -> &str {
        &self.rev_override
    }

    #[getter]
    fn max_reveal_ordinal(&self) -> Option<u64> {
        self.inner.max_reveal_ordinal
    }

    #[getter]
    fn as_of(&self) -> Option<&str> {
        self.inner.as_of.as_deref()
    }

    #[getter]
    fn applied_commit_ids(&self) -> Vec<String> {
        self.inner.applied_commit_ids.clone()
    }

    #[getter]
    fn scopes<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyDict>> {
        btree_map_to_py(py, &self.inner.scopes)
    }

    #[getter]
    fn scope_citations<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyList>> {
        vec_value_to_py(py, &self.inner.scope_citations)
    }

    #[getter]
    fn documents<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyDict>> {
        btree_map_to_py(py, &self.inner.documents)
    }

    #[getter]
    fn document_versions<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyDict>> {
        btree_vec_map_to_py(py, &self.inner.document_versions)
    }

    #[getter]
    fn document_version_index<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyDict>> {
        btree_map_to_py(py, &self.inner.document_version_index)
    }

    #[getter]
    fn document_retractions<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyDict>> {
        btree_map_to_py(py, &self.inner.document_retractions)
    }

    #[getter]
    fn document_supersessions<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyList>> {
        vec_value_to_py(py, &self.inner.document_supersessions)
    }

    #[getter]
    fn entities<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyDict>> {
        btree_map_to_py(py, &self.inner.entities)
    }

    #[getter]
    fn entity_names<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyDict>> {
        btree_map_to_py(py, &self.inner.entity_names)
    }

    #[getter]
    fn mentions<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyDict>> {
        btree_map_to_py(py, &self.inner.mentions)
    }

    #[getter]
    fn mention_bindings<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyDict>> {
        btree_map_to_py(py, &self.inner.mention_bindings)
    }

    #[getter]
    fn entity_states<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyDict>> {
        btree_vec_map_to_py(py, &self.inner.entity_states)
    }

    #[getter]
    fn assertions<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyDict>> {
        btree_map_to_py(py, &self.inner.assertions)
    }

    #[getter]
    fn assertion_transitions<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyList>> {
        vec_value_to_py(py, &self.inner.assertion_transitions)
    }

    #[getter]
    fn identity_links<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyDict>> {
        btree_map_to_py(py, &self.inner.identity_links)
    }

    #[getter]
    fn identity_clusters<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyDict>> {
        btree_str_map_to_py(py, &self.inner.identity_clusters)
    }

    #[getter]
    fn superseded_ops<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyDict>> {
        btree_str_map_to_py(py, &self.inner.superseded_ops)
    }

    fn state_hash(&self) -> &str {
        &self.inner.state_hash
    }

    fn canonical_json(&self) -> PyResult<String> {
        let val = serde_json::to_value(self.to_canonical_value())
            .map_err(|_| PyValueError::new_err("Failed to encode canonical projected state"))?;
        let bytes = canonical_json_bytes(&val).map_err(PyValueError::new_err)?;
        String::from_utf8(bytes).map_err(|_| PyValueError::new_err("Invalid UTF-8 state"))
    }

    fn to_canonical_dict<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyAny>> {
        value_to_py(py, &self.to_canonical_value())
    }
}

impl NativeProjectedState {
    fn to_canonical_value(&self) -> Value {
        serde_json::json!({
            "as_of": self.inner.as_of,
            "scopes": self.inner.scopes,
            "scope_citations": self.inner.scope_citations,
            "documents": self.inner.documents,
            "document_versions": self.inner.document_versions,
            "document_version_index": self.inner.document_version_index,
            "document_retractions": self.inner.document_retractions,
            "document_supersessions": self.inner.document_supersessions,
            "entities": self.inner.entities,
            "entity_names": self.inner.entity_names,
            "mentions": self.inner.mentions,
            "mention_bindings": self.inner.mention_bindings,
            "entity_states": self.inner.entity_states,
            "assertions": self.inner.assertions,
            "assertion_transitions": self.inner.assertion_transitions,
            "identity_links": self.inner.identity_links,
            "identity_clusters": self.inner.identity_clusters,
            "superseded_ops": self.inner.superseded_ops,
            "applied_commit_ids": self.inner.applied_commit_ids,
        })
    }
}

struct PyProjectionHooks<'py> {
    py: Python<'py>,
    horizon_cb: Option<Py<PyAny>>,
    split_cb: Option<Py<PyAny>>,
    authority_cb: Option<Py<PyAny>>,
}

impl ProjectionHooks for PyProjectionHooks<'_> {
    fn is_visible(
        &mut self,
        horizon_ordinal: u64,
        max_char_end: Option<u64>,
        reveal_ordinal: u64,
        evidence: &Map<String, Value>,
    ) -> Result<bool, &'static str> {
        let Some(ref cb) = self.horizon_cb else {
            return Ok(evidence_is_visible(
                horizon_ordinal,
                max_char_end,
                reveal_ordinal,
                evidence,
            ));
        };
        let c_end: Option<u64> =
            if evidence.contains_key("char_end") && !evidence["char_end"].is_null() {
                Some(evidence_char_end(evidence))
            } else {
                None
            };
        let res = cb
            .bind(self.py)
            .call1((horizon_ordinal, max_char_end, reveal_ordinal, c_end))
            .map_err(|_| "HORIZON_HOOK_FAILED")?;
        res.extract::<bool>().map_err(|_| "HORIZON_HOOK_FAILED")
    }

    fn has_custom_split(&self) -> bool {
        self.split_cb.is_some()
    }

    fn apply_custom_split(
        &mut self,
        state: &mut SplitStateMut<'_>,
        scope_id: &str,
        payload: &Map<String, Value>,
        reveal_ordinal: u64,
        commit_id: &str,
    ) -> Result<(), &'static str> {
        let Some(ref cb) = self.split_cb else {
            return Ok(());
        };
        let py = self.py;
        let bundle = PyDict::new(py);
        bundle
            .set_item(
                "entities",
                btree_map_to_py(py, state.entities).map_err(|_| "SPLIT_HOOK_FAILED")?,
            )
            .map_err(|_| "SPLIT_HOOK_FAILED")?;
        bundle
            .set_item(
                "entity_names",
                btree_map_to_py(py, state.entity_names).map_err(|_| "SPLIT_HOOK_FAILED")?,
            )
            .map_err(|_| "SPLIT_HOOK_FAILED")?;
        bundle
            .set_item(
                "mentions",
                btree_map_to_py(py, state.mentions).map_err(|_| "SPLIT_HOOK_FAILED")?,
            )
            .map_err(|_| "SPLIT_HOOK_FAILED")?;
        bundle
            .set_item(
                "mention_bindings",
                btree_map_to_py(py, state.mention_bindings).map_err(|_| "SPLIT_HOOK_FAILED")?,
            )
            .map_err(|_| "SPLIT_HOOK_FAILED")?;
        bundle
            .set_item(
                "entity_states",
                btree_vec_map_to_py(py, state.entity_states).map_err(|_| "SPLIT_HOOK_FAILED")?,
            )
            .map_err(|_| "SPLIT_HOOK_FAILED")?;
        bundle
            .set_item(
                "assertions",
                btree_map_to_py(py, state.assertions).map_err(|_| "SPLIT_HOOK_FAILED")?,
            )
            .map_err(|_| "SPLIT_HOOK_FAILED")?;
        let py_payload =
            value_to_py(py, &Value::Object(payload.clone())).map_err(|_| "SPLIT_HOOK_FAILED")?;

        cb.bind(py)
            .call1((&bundle, scope_id, py_payload, reveal_ordinal, commit_id))
            .map_err(|_| "SPLIT_HOOK_FAILED")?;

        *state.entities = sync_btree_map(&bundle, "entities")?;
        *state.entity_names = sync_btree_map(&bundle, "entity_names")?;
        *state.mentions = sync_btree_map(&bundle, "mentions")?;
        *state.mention_bindings = sync_btree_map(&bundle, "mention_bindings")?;
        *state.assertions = sync_btree_map(&bundle, "assertions")?;
        *state.entity_states = sync_btree_vec_map(&bundle, "entity_states")?;
        Ok(())
    }

    fn has_custom_authority(&self) -> bool {
        self.authority_cb.is_some()
    }

    fn select_authority_document(
        &mut self,
        candidates: &[Value],
    ) -> Result<Option<Value>, &'static str> {
        let Some(ref cb) = self.authority_cb else {
            return Ok(None);
        };
        let py = self.py;
        let py_cands = vec_value_to_py(py, candidates).map_err(|_| "AUTHORITY_HOOK_FAILED")?;
        let res = cb
            .bind(py)
            .call1((py_cands,))
            .map_err(|_| "AUTHORITY_HOOK_FAILED")?;
        if res.is_none() {
            return Ok(None);
        }
        let val = py_to_value(&res).map_err(|_| "AUTHORITY_HOOK_FAILED")?;
        Ok(Some(val))
    }
}

fn sync_btree_map(
    bundle: &Bound<'_, PyDict>,
    key: &str,
) -> Result<BTreeMap<String, Value>, &'static str> {
    let sub = bundle
        .get_item(key)
        .map_err(|_| "SPLIT_HOOK_FAILED")?
        .ok_or("SPLIT_HOOK_FAILED")?;
    let val = py_to_value(&sub).map_err(|_| "SPLIT_HOOK_FAILED")?;
    match val {
        Value::Object(map) => Ok(map.into_iter().collect()),
        _ => Err("SPLIT_HOOK_FAILED"),
    }
}

fn sync_btree_vec_map(
    bundle: &Bound<'_, PyDict>,
    key: &str,
) -> Result<BTreeMap<String, Vec<Value>>, &'static str> {
    let sub = bundle
        .get_item(key)
        .map_err(|_| "SPLIT_HOOK_FAILED")?
        .ok_or("SPLIT_HOOK_FAILED")?;
    let val = py_to_value(&sub).map_err(|_| "SPLIT_HOOK_FAILED")?;
    let Value::Object(map) = val else {
        return Err("SPLIT_HOOK_FAILED");
    };
    let mut out = BTreeMap::new();
    for (k, v) in map {
        let Value::Array(arr) = v else {
            return Err("SPLIT_HOOK_FAILED");
        };
        out.insert(k, arr);
    }
    Ok(out)
}

/// Stateful thread-safe Sans-I/O Rust LedgerEngine exposed directly to Python.
#[pyclass]
pub struct NativeLedgerEngine {
    inner: RwLock<LedgerEngine>,
}

#[pymethods]
impl NativeLedgerEngine {
    #[new]
    #[pyo3(signature = (repo_id, edition_key, main_scope_title=None, legacy_spine_ids=false))]
    fn new(
        repo_id: String,
        edition_key: String,
        main_scope_title: Option<String>,
        legacy_spine_ids: bool,
    ) -> Self {
        Self {
            inner: RwLock::new(LedgerEngine::new(
                repo_id,
                edition_key,
                main_scope_title,
                legacy_spine_ids,
            )),
        }
    }

    fn clear_cache(&self) -> PyResult<()> {
        self.inner
            .write()
            .map_err(|_| PyValueError::new_err("Engine lock poisoned"))?
            .clear_cache();
        Ok(())
    }

    fn set_main_scope_title(&self, title: String) -> PyResult<()> {
        self.inner
            .write()
            .map_err(|_| PyValueError::new_err("Engine lock poisoned"))?
            .set_main_scope_title(title);
        Ok(())
    }

    fn resolve_revision(&self, rev: &str) -> PyResult<String> {
        self.inner
            .read()
            .map_err(|_| PyValueError::new_err("Engine lock poisoned"))?
            .resolve_revision(rev)
            .map_err(ReplayError::new_err)
    }

    fn set_ref(&self, ref_name: String, commit_id: String) -> PyResult<()> {
        self.inner
            .write()
            .map_err(|_| PyValueError::new_err("Engine lock poisoned"))?
            .set_ref(ref_name, commit_id)
            .map_err(ReplayError::new_err)
    }

    #[allow(clippy::too_many_arguments)]
    #[pyo3(signature = (
        commit_id,
        parent_ids,
        reveal_ordinal,
        reveal_char_end=None,
        branch_name="main",
        primary_scope_id="scope:main",
        stage="stage1",
        manifest_hash=None,
        ops=Vec::new(),
        ref_name=None,
        explicit_justifications=None
    ))]
    fn insert_commit(
        &self,
        commit_id: String,
        parent_ids: Vec<String>,
        reveal_ordinal: u64,
        reveal_char_end: Option<u64>,
        branch_name: &str,
        primary_scope_id: &str,
        stage: &str,
        manifest_hash: Option<String>,
        ops: Vec<Bound<'_, PyAny>>,
        ref_name: Option<String>,
        explicit_justifications: Option<Vec<RawJustificationTuple>>,
    ) -> PyResult<()> {
        let mut parsed_ops = Vec::with_capacity(ops.len());
        for (idx, item) in ops.iter().enumerate() {
            parsed_ops.push(py_to_kernel_op(item, idx)?);
        }
        let commit = KernelCommit {
            commit_id,
            parent_ids,
            reveal_ordinal,
            reveal_char_end,
            branch_name: branch_name.to_owned(),
            primary_scope_id: primary_scope_id.to_owned(),
            stage: stage.to_owned(),
            manifest_hash,
            ops: parsed_ops,
        };
        let mut guard = self
            .inner
            .write()
            .map_err(|_| PyValueError::new_err("Engine lock poisoned"))?;
        guard
            .insert_commit(
                commit,
                ref_name,
                explicit_justifications.unwrap_or_default(),
            )
            .map_err(ReplayError::new_err)
    }

    #[allow(clippy::too_many_arguments)]
    #[pyo3(signature = (
        rev="refs/heads/main",
        max_reveal_ordinal=None,
        max_char_end=None,
        as_of=None,
        scope_filter=None,
        use_cache=true,
        horizon_hook=None,
        split_hook=None,
        authority_hook=None
    ))]
    fn project(
        &self,
        py: Python<'_>,
        rev: &str,
        max_reveal_ordinal: Option<u64>,
        max_char_end: Option<u64>,
        as_of: Option<&str>,
        scope_filter: Option<&str>,
        use_cache: bool,
        horizon_hook: Option<Py<PyAny>>,
        split_hook: Option<Py<PyAny>>,
        authority_hook: Option<Py<PyAny>>,
    ) -> PyResult<NativeProjectedState> {
        let has_hooks = horizon_hook.is_some() || split_hook.is_some() || authority_hook.is_some();
        if has_hooks {
            let guard = self
                .inner
                .read()
                .map_err(|_| PyValueError::new_err("Engine lock poisoned"))?;
            let mut hooks = PyProjectionHooks {
                py,
                horizon_cb: horizon_hook,
                split_cb: split_hook,
                authority_cb: authority_hook,
            };
            let proj = guard
                .project_with_hooks(
                    rev,
                    max_reveal_ordinal,
                    max_char_end,
                    as_of,
                    scope_filter,
                    &mut hooks,
                )
                .map_err(ReplayError::new_err)?;
            return Ok(NativeProjectedState {
                rev_override: rev.to_owned(),
                inner: Arc::new(proj),
            });
        }
        let proj = py
            .detach(|| {
                let mut guard = self.inner.write().map_err(|_| "ENGINE_LOCK_POISONED")?;
                guard.project(
                    rev,
                    max_reveal_ordinal,
                    max_char_end,
                    as_of,
                    scope_filter,
                    use_cache,
                )
            })
            .map_err(ReplayError::new_err)?;
        Ok(NativeProjectedState {
            rev_override: rev.to_owned(),
            inner: proj,
        })
    }

    #[allow(clippy::too_many_arguments)]
    #[pyo3(signature = (
        entity_ids=Vec::new(),
        assertion_ids=Vec::new(),
        doc_ids=Vec::new(),
        rev="refs/heads/main",
        max_reveal_ordinal=None,
        max_char_end=None,
        as_of=None,
        scope_filter=None
    ))]
    fn project_local(
        &self,
        py: Python<'_>,
        entity_ids: Vec<String>,
        assertion_ids: Vec<String>,
        doc_ids: Vec<String>,
        rev: &str,
        max_reveal_ordinal: Option<u64>,
        max_char_end: Option<u64>,
        as_of: Option<&str>,
        scope_filter: Option<&str>,
    ) -> PyResult<NativeProjectedState> {
        let proj = py
            .detach(|| {
                let mut guard = self.inner.write().map_err(|_| "ENGINE_LOCK_POISONED")?;
                guard.project_local(
                    &entity_ids,
                    &assertion_ids,
                    &doc_ids,
                    rev,
                    max_reveal_ordinal,
                    max_char_end,
                    as_of,
                    scope_filter,
                )
            })
            .map_err(ReplayError::new_err)?;
        Ok(NativeProjectedState {
            rev_override: rev.to_owned(),
            inner: Arc::new(proj),
        })
    }

    #[allow(clippy::too_many_arguments)]
    #[pyo3(signature = (
        premise_kind,
        premise_id,
        max_reveal_ordinal=None,
        rev=None,
        as_of=None,
        hard_relations=None,
        policy="tiered"
    ))]
    fn tms_impact<'py>(
        &self,
        py: Python<'py>,
        premise_kind: &str,
        premise_id: &str,
        max_reveal_ordinal: Option<u64>,
        rev: Option<&str>,
        as_of: Option<&str>,
        hard_relations: Option<Vec<String>>,
        policy: &str,
    ) -> PyResult<Bound<'py, PyAny>> {
        let hrels = hard_relations.unwrap_or_else(|| vec!["depends_on".to_owned()]);
        let res = py
            .detach(|| {
                let guard = self.inner.read().map_err(|_| "ENGINE_LOCK_POISONED")?;
                guard.tms_impact(
                    premise_kind,
                    premise_id,
                    max_reveal_ordinal,
                    rev,
                    as_of,
                    &hrels,
                    policy,
                )
            })
            .map_err(ReplayError::new_err)?;
        let val = serde_json::to_value(&res).map_err(|_| PyValueError::new_err("Encode error"))?;
        value_to_py(py, &val)
    }

    #[allow(clippy::too_many_arguments)]
    #[pyo3(signature = (
        question,
        rev="refs/heads/main",
        max_reveal_ordinal=None,
        max_char_end=None,
        as_of=None,
        hops=2,
        mode="as_of",
        diff_revs=None,
        scope_id=None,
        fallback_seeds=None
    ))]
    fn qcce_compile_ir<'py>(
        &self,
        py: Python<'py>,
        question: &str,
        rev: &str,
        max_reveal_ordinal: Option<u64>,
        max_char_end: Option<u64>,
        as_of: Option<&str>,
        hops: usize,
        mode: &str,
        diff_revs: Option<(String, String)>,
        scope_id: Option<String>,
        fallback_seeds: Option<Vec<String>>,
    ) -> PyResult<Bound<'py, PyAny>> {
        let seeds = fallback_seeds.unwrap_or_default();
        let ir = py
            .detach(|| {
                let mut guard = self.inner.write().map_err(|_| "ENGINE_LOCK_POISONED")?;
                guard.qcce_compile_ir(
                    question,
                    rev,
                    max_reveal_ordinal,
                    max_char_end,
                    as_of,
                    hops,
                    mode,
                    diff_revs,
                    scope_id,
                    &seeds,
                )
            })
            .map_err(ReplayError::new_err)?;
        let val = serde_json::to_value(&ir).map_err(|_| PyValueError::new_err("Encode error"))?;
        value_to_py(py, &val)
    }

    #[pyo3(signature = (
        ir,
        rev="refs/heads/main",
        max_items=40,
        include_review_flagged=true
    ))]
    fn qcce_build_closure<'py>(
        &self,
        py: Python<'py>,
        ir: &Bound<'py, PyAny>,
        rev: &str,
        max_items: usize,
        include_review_flagged: bool,
    ) -> PyResult<Bound<'py, PyAny>> {
        let ir_val = py_to_value(ir)?;
        let ir_spec: QueryIrSpec = serde_json::from_value(ir_val)
            .map_err(|e| PyValueError::new_err(format!("Invalid QueryIR: {e}")))?;
        let bundle = py
            .detach(|| {
                let mut guard = self.inner.write().map_err(|_| "ENGINE_LOCK_POISONED")?;
                guard.qcce_build_closure(&ir_spec, rev, max_items, include_review_flagged)
            })
            .map_err(ReplayError::new_err)?;
        let val =
            serde_json::to_value(&bundle).map_err(|_| PyValueError::new_err("Encode error"))?;
        value_to_py(py, &val)
    }

    #[allow(clippy::too_many_arguments)]
    #[pyo3(signature = (
        assertion_id=None,
        doc_id=None,
        version=None,
        rev="refs/heads/main",
        max_reveal_ordinal=None,
        max_char_end=None,
        as_of=None,
        scope_filter=None
    ))]
    fn explain_visibility<'py>(
        &self,
        py: Python<'py>,
        assertion_id: Option<&str>,
        doc_id: Option<&str>,
        version: Option<&str>,
        rev: &str,
        max_reveal_ordinal: Option<u64>,
        max_char_end: Option<u64>,
        as_of: Option<&str>,
        scope_filter: Option<&str>,
    ) -> PyResult<Bound<'py, PyAny>> {
        let exp = py
            .detach(|| {
                let mut guard = self.inner.write().map_err(|_| "ENGINE_LOCK_POISONED")?;
                guard.explain_visibility(
                    assertion_id,
                    doc_id,
                    version,
                    rev,
                    max_reveal_ordinal,
                    max_char_end,
                    as_of,
                    scope_filter,
                )
            })
            .map_err(ReplayError::new_err)?;
        let val = serde_json::to_value(&exp).map_err(|_| PyValueError::new_err("Encode error"))?;
        value_to_py(py, &val)
    }

    #[allow(clippy::too_many_arguments)]
    #[pyo3(signature = (
        check_horizons=true,
        check_char_cutoffs=true,
        max_horizons=0,
        max_char_cutoffs=64,
        since_commit_id=None,
        block_texts=None
    ))]
    fn run_doctor<'py>(
        &self,
        py: Python<'py>,
        check_horizons: bool,
        check_char_cutoffs: bool,
        max_horizons: usize,
        max_char_cutoffs: usize,
        since_commit_id: Option<&str>,
        block_texts: Option<HashMap<String, String>>,
    ) -> PyResult<Bound<'py, PyAny>> {
        let report = py.detach(|| {
            let guard = self
                .inner
                .read()
                .map_err(|_| PyValueError::new_err("Engine lock poisoned"))?;
            Ok::<_, PyErr>(guard.run_doctor(
                check_horizons,
                check_char_cutoffs,
                max_horizons,
                max_char_cutoffs,
                since_commit_id,
                block_texts.as_ref(),
            ))
        })?;
        let val =
            serde_json::to_value(&report).map_err(|_| PyValueError::new_err("Encode error"))?;
        value_to_py(py, &val)
    }
}

// ---------------------------------------------------------------------------
// Stateless Rust helpers exposed to Python modules (ids, ingest, diff)
// ---------------------------------------------------------------------------

#[pyfunction]
fn sha256_hex_native(data: &Bound<'_, PyAny>) -> PyResult<String> {
    if let Ok(s) = data.cast::<PyString>() {
        return Ok(sha256_hex(s.to_str()?.as_bytes()));
    }
    if let Ok(b) = data.cast::<PyBytes>() {
        return Ok(sha256_hex(b.as_bytes()));
    }
    Err(PyValueError::new_err("Expected str or bytes"))
}

#[pyfunction]
fn canonical_json_native(obj: &Bound<'_, PyAny>) -> PyResult<String> {
    let val = py_to_value(obj)?;
    let bytes = canonical_json_bytes(&val).map_err(PyValueError::new_err)?;
    String::from_utf8(bytes).map_err(|_| PyValueError::new_err("Invalid UTF-8"))
}

#[pyfunction]
fn make_mention_id_native(
    doc_id: &str,
    block_id: &str,
    char_start: u64,
    char_end: u64,
) -> PyResult<String> {
    make_mention_id(doc_id, block_id, char_start, char_end)
        .ok_or_else(|| PyValueError::new_err("Invalid mention span arguments"))
}

#[pyfunction]
fn make_legacy_spine_mention_id_native(
    edition_key: &str,
    spine_index: u64,
    char_start: u64,
    char_end: u64,
) -> PyResult<String> {
    make_legacy_spine_mention_id(edition_key, spine_index, char_start, char_end)
        .ok_or_else(|| PyValueError::new_err("Invalid legacy spine mention arguments"))
}

#[pyfunction]
fn document_version_key_native(doc_id: &str, version: &str) -> PyResult<String> {
    document_version_key(doc_id, version)
        .ok_or_else(|| PyValueError::new_err("doc_id and version must be non-empty"))
}

#[allow(clippy::too_many_arguments)]
#[pyfunction]
fn compute_manifest_hash_native(
    repo_id: &str,
    branch_name: &str,
    primary_scope_id: &str,
    reveal_ordinal: u64,
    reveal_char_end: Option<u64>,
    stage: &str,
    parent_ids: Vec<String>,
    ops: Vec<Bound<'_, PyAny>>,
) -> PyResult<String> {
    let mut parsed_ops = Vec::with_capacity(ops.len());
    for (idx, item) in ops.iter().enumerate() {
        parsed_ops.push(py_to_kernel_op(item, idx)?);
    }
    compute_manifest_hash(
        repo_id,
        branch_name,
        primary_scope_id,
        reveal_ordinal,
        reveal_char_end,
        stage,
        &parent_ids,
        &parsed_ops,
    )
    .map_err(PyValueError::new_err)
}

#[allow(clippy::too_many_arguments)]
#[pyfunction]
#[pyo3(signature = (
    doc_id,
    text,
    block_prefix="blk",
    chunk_size=800,
    overlap=80,
    include_quote=true,
    preserve_paragraphs=true
))]
fn chunk_text_native<'py>(
    py: Python<'py>,
    doc_id: &str,
    text: &str,
    block_prefix: &str,
    chunk_size: usize,
    overlap: usize,
    include_quote: bool,
    preserve_paragraphs: bool,
) -> PyResult<Bound<'py, PyList>> {
    let chunks = py
        .detach(|| {
            chunk_text(
                doc_id,
                text,
                block_prefix,
                chunk_size,
                overlap,
                include_quote,
                preserve_paragraphs,
            )
        })
        .map_err(PyValueError::new_err)?;
    let list = PyList::empty(py);
    for ch in chunks {
        let dict = PyDict::new(py);
        dict.set_item("doc_id", ch.doc_id)?;
        dict.set_item("block_id", ch.block_id)?;
        dict.set_item("char_start", ch.char_start)?;
        dict.set_item("char_end", ch.char_end)?;
        dict.set_item("text", ch.text)?;
        dict.set_item("quote_sha256", ch.quote_sha256)?;
        dict.set_item("chunk_index", ch.chunk_index)?;
        dict.set_item("preserve_paragraphs", ch.preserve_paragraphs)?;
        dict.set_item("paragraph_index", ch.paragraph_index)?;
        list.append(dict)?;
    }
    Ok(list)
}

#[pyfunction]
#[pyo3(signature = (doc_id, block_id, block_text, quote, occurrence=0))]
fn span_for_substring_native(
    py: Python<'_>,
    doc_id: &str,
    block_id: &str,
    block_text: &str,
    quote: &str,
    occurrence: usize,
) -> PyResult<(usize, usize, String)> {
    py.detach(|| span_for_substring(doc_id, block_id, block_text, quote, occurrence))
        .map_err(PyValueError::new_err)
}

#[pyfunction]
fn diff_states_native<'py>(
    py: Python<'py>,
    state_a: &NativeProjectedState,
    state_b: &NativeProjectedState,
) -> PyResult<Bound<'py, PyAny>> {
    let diff: StateDiff = diff_states(&state_a.inner, &state_b.inner);
    let val = serde_json::to_value(&diff).map_err(|_| PyValueError::new_err("Encode error"))?;
    value_to_py(py, &val)
}

#[allow(clippy::too_many_arguments)]
#[pyfunction]
#[pyo3(signature = (
    state,
    question,
    as_of=None,
    hops=2,
    mode="as_of",
    diff_revs=None,
    max_reveal_ordinal=None,
    max_char_end=None,
    scope_id=None,
    fallback_seeds=None
))]
fn qcce_compile_ir_from_state_native<'py>(
    py: Python<'py>,
    state: &NativeProjectedState,
    question: &str,
    as_of: Option<&str>,
    hops: usize,
    mode: &str,
    diff_revs: Option<(String, String)>,
    max_reveal_ordinal: Option<u64>,
    max_char_end: Option<u64>,
    scope_id: Option<String>,
    fallback_seeds: Option<Vec<String>>,
) -> PyResult<Bound<'py, PyAny>> {
    let seeds = fallback_seeds.unwrap_or_default();
    let ir = py
        .detach(|| {
            compile_rule_ir(
                question,
                &state.inner,
                as_of,
                hops,
                mode,
                diff_revs,
                max_reveal_ordinal,
                max_char_end,
                scope_id,
                &seeds,
            )
        })
        .map_err(ReplayError::new_err)?;
    let val = serde_json::to_value(&ir).map_err(|_| PyValueError::new_err("Encode error"))?;
    value_to_py(py, &val)
}

#[pymodule]
fn kvcs_native(module: &Bound<'_, PyModule>) -> PyResult<()> {
    module.add("ReplayError", module.py().get_type::<ReplayError>())?;
    module.add_class::<NativeProjectedState>()?;
    module.add_class::<NativeLedgerEngine>()?;
    module.add_function(wrap_pyfunction!(replay_json, module)?)?;
    module.add_function(wrap_pyfunction!(validate_commit_json, module)?)?;
    module.add_function(wrap_pyfunction!(project_json, module)?)?;
    module.add_function(wrap_pyfunction!(sha256_hex_native, module)?)?;
    module.add_function(wrap_pyfunction!(canonical_json_native, module)?)?;
    module.add_function(wrap_pyfunction!(make_mention_id_native, module)?)?;
    module.add_function(wrap_pyfunction!(
        make_legacy_spine_mention_id_native,
        module
    )?)?;
    module.add_function(wrap_pyfunction!(document_version_key_native, module)?)?;
    module.add_function(wrap_pyfunction!(compute_manifest_hash_native, module)?)?;
    module.add_function(wrap_pyfunction!(chunk_text_native, module)?)?;
    module.add_function(wrap_pyfunction!(span_for_substring_native, module)?)?;
    module.add_function(wrap_pyfunction!(diff_states_native, module)?)?;
    module.add_function(wrap_pyfunction!(qcce_compile_ir_from_state_native, module)?)?;
    Ok(())
}
