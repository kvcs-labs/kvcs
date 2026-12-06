// SPDX-License-Identifier: Apache-2.0
//! Pure in-memory Sans-I/O WebAssembly binding for the KVCS Rust kernel.

#![forbid(unsafe_code)]

use std::collections::HashMap;

use kvcs_kernel::Projection;
use kvcs_kernel::doctor::RawJustificationTuple;
use kvcs_kernel::engine::LedgerEngine;
use kvcs_kernel::ingest::{chunk_text, span_for_substring};
use kvcs_kernel::projector::{FullProjectedState, diff_states};
use kvcs_kernel::qcce::QueryIrSpec;
use kvcs_kernel::serde_json::{self, Map, Value, json};
use kvcs_kernel::types::{
    KernelCommit, KernelOp, canonical_json_bytes, compute_manifest_hash,
    make_legacy_spine_mention_id, make_mention_id, sha256_hex,
};
use wasm_bindgen::prelude::*;

fn err_js(code: &'static str) -> JsValue {
    JsValue::from_str(code)
}

fn parse_obj(raw: &str) -> Result<Map<String, Value>, JsValue> {
    let parsed: Value = serde_json::from_str(raw).map_err(|_| err_js("INVALID_INPUT"))?;
    match parsed {
        Value::Object(map) => Ok(map),
        _ => Err(err_js("INVALID_INPUT")),
    }
}

fn opt_str<'a>(map: &'a Map<String, Value>, key: &str) -> Option<&'a str> {
    map.get(key).and_then(Value::as_str)
}

fn opt_u64(map: &Map<String, Value>, key: &str) -> Result<Option<u64>, JsValue> {
    match map.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(v) => v.as_u64().map(Some).ok_or_else(|| err_js("INVALID_INPUT")),
    }
}

fn opt_usize(map: &Map<String, Value>, key: &str) -> Result<Option<usize>, JsValue> {
    match map.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(v) => v
            .as_u64()
            .and_then(|n| usize::try_from(n).ok())
            .map(Some)
            .ok_or_else(|| err_js("INVALID_INPUT")),
    }
}

fn opt_bool(map: &Map<String, Value>, key: &str, default: bool) -> Result<bool, JsValue> {
    match map.get(key) {
        None | Some(Value::Null) => Ok(default),
        Some(v) => v.as_bool().ok_or_else(|| err_js("INVALID_INPUT")),
    }
}

fn str_vec(map: &Map<String, Value>, key: &str) -> Result<Vec<String>, JsValue> {
    match map.get(key) {
        None | Some(Value::Null) => Ok(Vec::new()),
        Some(Value::Array(items)) => items
            .iter()
            .map(|v| {
                v.as_str()
                    .map(str::to_owned)
                    .ok_or_else(|| err_js("INVALID_INPUT"))
            })
            .collect(),
        _ => Err(err_js("INVALID_INPUT")),
    }
}

fn encode_json<T: kvcs_kernel::serde::Serialize>(val: &T) -> Result<String, JsValue> {
    serde_json::to_string(val).map_err(|_| err_js("ENCODING_FAILED"))
}

// ---------------------------------------------------------------------------
// Legacy v1 replay exports (preserved verbatim for backwards compatibility)
// ---------------------------------------------------------------------------

/// A successful projection. Release the handle with `free()` when done.
#[wasm_bindgen]
pub struct ReplayResult(Projection);

#[wasm_bindgen]
impl ReplayResult {
    /// The lowercase SHA-256 digest of the canonical state.
    #[wasm_bindgen(getter, js_name = stateHash)]
    pub fn state_hash(&self) -> String {
        self.0.state_hash.clone()
    }

    /// Number of operations and evaluated effects hidden by the horizon.
    #[wasm_bindgen(getter, js_name = hiddenOperations)]
    pub fn hidden_operations(&self) -> usize {
        self.0.hidden_operations
    }

    /// Transfer the canonical UTF-8 state to a JavaScript-owned byte array.
    /// Subsequent calls on this result return an empty byte array.
    #[wasm_bindgen(js_name = takeCanonicalState)]
    pub fn take_canonical_state(&mut self) -> Box<[u8]> {
        std::mem::take(&mut self.0.canonical_state).into_boxed_slice()
    }
}

/// Replay UTF-8 input bytes. A failure throws only the stable kernel error code.
#[wasm_bindgen(js_name = replayJson)]
pub fn replay_json(input: &[u8]) -> Result<ReplayResult, JsValue> {
    kvcs_kernel::replay_json(input)
        .map(ReplayResult)
        .map_err(|error| JsValue::from_str(error.code()))
}

/// Validate a candidate against the supplied versioned snapshot.
#[wasm_bindgen(js_name = validateCommitJson)]
pub fn validate_commit_json(input: &[u8]) -> Result<(), JsValue> {
    kvcs_kernel::validate_commit_json(input).map_err(|error| JsValue::from_str(error.code()))
}

/// A projection with separate provenance bytes.
#[wasm_bindgen]
pub struct ProjectResult {
    state: ReplayResult,
    origins: Vec<u8>,
}

#[wasm_bindgen]
impl ProjectResult {
    #[wasm_bindgen(getter, js_name = stateHash)]
    pub fn state_hash(&self) -> String {
        self.state.state_hash()
    }

    #[wasm_bindgen(getter, js_name = hiddenOperations)]
    pub fn hidden_operations(&self) -> usize {
        self.state.hidden_operations()
    }

    #[wasm_bindgen(js_name = takeCanonicalState)]
    pub fn take_canonical_state(&mut self) -> Box<[u8]> {
        self.state.take_canonical_state()
    }

    #[wasm_bindgen(js_name = takeOrigins)]
    pub fn take_origins(&mut self) -> Box<[u8]> {
        std::mem::take(&mut self.origins).into_boxed_slice()
    }
}

/// Project a versioned snapshot with visible record provenance.
#[wasm_bindgen(js_name = projectJson)]
pub fn project_json(input: &[u8]) -> Result<ProjectResult, JsValue> {
    let project = || {
        let result = kvcs_kernel::project_json(input)?;
        Ok::<_, kvcs_kernel::ReplayError>(ProjectResult {
            origins: result.origins_json()?,
            state: ReplayResult(result.projection),
        })
    };
    project().map_err(|error| JsValue::from_str(error.code()))
}

// ---------------------------------------------------------------------------
// Stateless Sans-I/O kernel utilities for full JS/TS usage (@kvcs/core >= 0.0.2)
// ---------------------------------------------------------------------------

/// Return lowercase SHA-256 hex digest of raw bytes.
#[wasm_bindgen(js_name = sha256Hex)]
pub fn wasm_sha256_hex(bytes: &[u8]) -> String {
    sha256_hex(bytes)
}

/// Canonicalize UTF-8 JSON bytes by sorting object keys recursively in UTF-8 scalar order.
#[wasm_bindgen(js_name = canonicalJsonBytes)]
pub fn wasm_canonical_json_bytes(input: &[u8]) -> Result<Box<[u8]>, JsValue> {
    let val: Value = serde_json::from_slice(input).map_err(|_| err_js("INVALID_INPUT"))?;
    let bytes = canonical_json_bytes(&val).map_err(err_js)?;
    Ok(bytes.into_boxed_slice())
}

/// Derive a deterministic `mnt_...` mention identifier.
#[wasm_bindgen(js_name = makeMentionId)]
pub fn wasm_make_mention_id(
    edition_key: &str,
    block_id: &str,
    char_start: u32,
    char_end: u32,
    legacy_spine: bool,
) -> Result<String, JsValue> {
    if legacy_spine {
        let spine_index: u64 = block_id.parse().map_err(|_| err_js("INVALID_INPUT"))?;
        make_legacy_spine_mention_id(edition_key, spine_index, char_start as u64, char_end as u64)
            .ok_or_else(|| err_js("INVALID_INPUT"))
    } else {
        make_mention_id(edition_key, block_id, char_start as u64, char_end as u64)
            .ok_or_else(|| err_js("INVALID_INPUT"))
    }
}

/// Deterministically split document text into SHA-256 anchored chunks in Unicode scalar space.
#[wasm_bindgen(js_name = chunkTextJson)]
pub fn wasm_chunk_text_json(request_json: &str) -> Result<String, JsValue> {
    let req = parse_obj(request_json)?;
    let doc_id = opt_str(&req, "doc_id").ok_or_else(|| err_js("INVALID_INPUT"))?;
    let text = opt_str(&req, "text").ok_or_else(|| err_js("INVALID_INPUT"))?;
    let prefix = opt_str(&req, "prefix").unwrap_or("blk");
    let max_chars = opt_usize(&req, "max_chars")?.unwrap_or(1000);
    let overlap_chars = opt_usize(&req, "overlap_chars")?.unwrap_or(200);
    let include_text = opt_bool(&req, "include_text", true)?;
    let strip_empty = opt_bool(&req, "strip_empty", true)?;
    let chunks = chunk_text(
        doc_id,
        text,
        prefix,
        max_chars,
        overlap_chars,
        include_text,
        strip_empty,
    )
    .map_err(err_js)?;
    encode_json(&chunks)
}

/// Locate exact Unicode scalar `[char_start, char_end)` + SHA-256 for a substring occurrence.
#[wasm_bindgen(js_name = spanForSubstringJson)]
pub fn wasm_span_for_substring_json(request_json: &str) -> Result<String, JsValue> {
    let req = parse_obj(request_json)?;
    let doc_id = opt_str(&req, "doc_id").ok_or_else(|| err_js("INVALID_INPUT"))?;
    let block_id = opt_str(&req, "block_id").ok_or_else(|| err_js("INVALID_INPUT"))?;
    let text = opt_str(&req, "text").ok_or_else(|| err_js("INVALID_INPUT"))?;
    let needle = opt_str(&req, "needle").ok_or_else(|| err_js("INVALID_INPUT"))?;
    let occurrence = opt_usize(&req, "occurrence")?.unwrap_or(0);
    let (char_start, char_end, quote_sha256) =
        span_for_substring(doc_id, block_id, text, needle, occurrence).map_err(err_js)?;
    encode_json(&json!({
        "doc_id": doc_id,
        "block_id": block_id,
        "char_start": char_start,
        "char_end": char_end,
        "quote_sha256": quote_sha256,
        "quote": needle,
    }))
}

/// Compute canonical commit manifest SHA-256 matching `storage.compute_manifest_hash`.
#[wasm_bindgen(js_name = computeManifestHashJson)]
pub fn wasm_compute_manifest_hash_json(request_json: &str) -> Result<String, JsValue> {
    let mut req = parse_obj(request_json)?;
    let repo_id = opt_str(&req, "repo_id")
        .ok_or_else(|| err_js("INVALID_INPUT"))?
        .to_owned();
    let branch_name = opt_str(&req, "branch_name").unwrap_or("main").to_owned();
    let primary_scope_id = opt_str(&req, "primary_scope_id")
        .unwrap_or("scope:main")
        .to_owned();
    let reveal_ordinal = opt_u64(&req, "reveal_ordinal")?.ok_or_else(|| err_js("INVALID_INPUT"))?;
    let reveal_char_end = opt_u64(&req, "reveal_char_end")?;
    let stage = opt_str(&req, "stage").unwrap_or("").to_owned();
    let parent_ids = str_vec(&req, "parent_ids")?;
    let ops_val = req.remove("ops").unwrap_or(Value::Array(Vec::new()));
    let ops: Vec<KernelOp> =
        serde_json::from_value(ops_val).map_err(|_| err_js("INVALID_INPUT"))?;
    compute_manifest_hash(
        &repo_id,
        &branch_name,
        &primary_scope_id,
        reveal_ordinal,
        reveal_char_end,
        &stage,
        &parent_ids,
        &ops,
    )
    .map_err(err_js)
}

/// Compute structural diff between two projected state JSON documents.
#[wasm_bindgen(js_name = diffStatesJson)]
pub fn wasm_diff_states_json(
    from_state_json: &str,
    to_state_json: &str,
) -> Result<String, JsValue> {
    let from_state: FullProjectedState =
        serde_json::from_str(from_state_json).map_err(|_| err_js("INVALID_INPUT"))?;
    let to_state: FullProjectedState =
        serde_json::from_str(to_state_json).map_err(|_| err_js("INVALID_INPUT"))?;
    let diff = diff_states(&from_state, &to_state);
    encode_json(&diff)
}

// ---------------------------------------------------------------------------
// Stateful Pure In-Memory Sans-I/O Engine for WASM / JS / TS
// ---------------------------------------------------------------------------

/// Stateful in-memory KVCS kernel engine for full 18-op DAG, TMS, QCCE, Doctor, and Explain.
#[wasm_bindgen]
pub struct WasmLedgerEngine(LedgerEngine);

#[wasm_bindgen]
impl WasmLedgerEngine {
    #[wasm_bindgen(constructor)]
    pub fn new(
        repo_id: &str,
        edition_key: &str,
        main_scope_title: Option<String>,
        legacy_spine_ids: bool,
    ) -> Self {
        Self(LedgerEngine::new(
            repo_id.to_owned(),
            edition_key.to_owned(),
            main_scope_title,
            legacy_spine_ids,
        ))
    }

    #[wasm_bindgen(js_name = clearCache)]
    pub fn clear_cache(&mut self) {
        self.0.clear_cache();
    }

    #[wasm_bindgen(js_name = setMainScopeTitle)]
    pub fn set_main_scope_title(&mut self, title: String) {
        self.0.set_main_scope_title(title);
    }

    #[wasm_bindgen(js_name = resolveRevision)]
    pub fn resolve_revision(&self, rev: &str) -> Result<String, JsValue> {
        self.0.resolve_revision(rev).map_err(err_js)
    }

    #[wasm_bindgen(js_name = setRef)]
    pub fn set_ref(&mut self, ref_name: String, commit_id: String) -> Result<(), JsValue> {
        self.0.set_ref(ref_name, commit_id).map_err(err_js)
    }

    #[wasm_bindgen(js_name = insertCommitJson)]
    pub fn insert_commit_json(&mut self, request_json: &str) -> Result<(), JsValue> {
        let mut req = parse_obj(request_json)?;
        let ref_name = req.remove("ref_name").and_then(|v| match v {
            Value::String(s) => Some(s),
            _ => None,
        });
        let explicit_justifications: Vec<RawJustificationTuple> =
            match req.remove("explicit_justifications") {
                None | Some(Value::Null) => Vec::new(),
                Some(v) => serde_json::from_value(v).map_err(|_| err_js("INVALID_INPUT"))?,
            };
        let commit: KernelCommit =
            serde_json::from_value(Value::Object(req)).map_err(|_| err_js("INVALID_INPUT"))?;
        self.0
            .insert_commit(commit, ref_name, explicit_justifications)
            .map_err(err_js)
    }

    #[wasm_bindgen(js_name = projectStateJson)]
    pub fn project_state_json(&mut self, request_json: &str) -> Result<String, JsValue> {
        let req = parse_obj(request_json)?;
        let rev = opt_str(&req, "rev").unwrap_or("refs/heads/main");
        let max_reveal_ordinal = opt_u64(&req, "max_reveal_ordinal")?;
        let max_char_end = opt_u64(&req, "max_char_end")?;
        let as_of = opt_str(&req, "as_of");
        let scope_filter = opt_str(&req, "scope_filter");
        let use_cache = opt_bool(&req, "use_cache", true)?;
        let state = self
            .0
            .project(
                rev,
                max_reveal_ordinal,
                max_char_end,
                as_of,
                scope_filter,
                use_cache,
            )
            .map_err(err_js)?;
        encode_json(state.as_ref())
    }

    #[wasm_bindgen(js_name = projectSummaryJson)]
    pub fn project_summary_json(&mut self, request_json: &str) -> Result<String, JsValue> {
        let req = parse_obj(request_json)?;
        let rev = opt_str(&req, "rev").unwrap_or("refs/heads/main");
        let max_reveal_ordinal = opt_u64(&req, "max_reveal_ordinal")?;
        let max_char_end = opt_u64(&req, "max_char_end")?;
        let as_of = opt_str(&req, "as_of");
        let scope_filter = opt_str(&req, "scope_filter");
        let use_cache = opt_bool(&req, "use_cache", true)?;
        let state = self
            .0
            .project(
                rev,
                max_reveal_ordinal,
                max_char_end,
                as_of,
                scope_filter,
                use_cache,
            )
            .map_err(err_js)?;
        encode_json(&json!({
            "rev": rev,
            "max_reveal_ordinal": state.max_reveal_ordinal,
            "as_of": state.as_of,
            "state_hash": state.state_hash,
            "applied_commit_ids": state.applied_commit_ids,
            "counts": {
                "scopes": state.scopes.len(),
                "documents": state.documents.len(),
                "entities": state.entities.len(),
                "entity_names": state.entity_names.len(),
                "mentions": state.mentions.len(),
                "entity_states": state.entity_states.len(),
                "assertions": state.assertions.len(),
                "identity_links": state.identity_links.len(),
            },
        }))
    }

    #[wasm_bindgen(js_name = projectLocalJson)]
    pub fn project_local_json(&mut self, request_json: &str) -> Result<String, JsValue> {
        let req = parse_obj(request_json)?;
        let entity_ids = str_vec(&req, "entity_ids")?;
        let assertion_ids = str_vec(&req, "assertion_ids")?;
        let doc_ids = str_vec(&req, "doc_ids")?;
        let rev = opt_str(&req, "rev").unwrap_or("refs/heads/main");
        let max_reveal_ordinal = opt_u64(&req, "max_reveal_ordinal")?;
        let max_char_end = opt_u64(&req, "max_char_end")?;
        let as_of = opt_str(&req, "as_of");
        let scope_filter = opt_str(&req, "scope_filter");
        let state = self
            .0
            .project_local(
                &entity_ids,
                &assertion_ids,
                &doc_ids,
                rev,
                max_reveal_ordinal,
                max_char_end,
                as_of,
                scope_filter,
            )
            .map_err(err_js)?;
        encode_json(&state)
    }

    #[wasm_bindgen(js_name = tmsImpactJson)]
    pub fn tms_impact_json(&self, request_json: &str) -> Result<String, JsValue> {
        let req = parse_obj(request_json)?;
        let premise_kind = opt_str(&req, "premise_kind").ok_or_else(|| err_js("INVALID_INPUT"))?;
        let premise_id = opt_str(&req, "premise_id").ok_or_else(|| err_js("INVALID_INPUT"))?;
        let max_reveal_ordinal = opt_u64(&req, "max_reveal_ordinal")?;
        let rev = opt_str(&req, "rev");
        let as_of = opt_str(&req, "as_of");
        let hard_relations = match req.get("hard_relations") {
            None | Some(Value::Null) => vec!["depends_on".to_owned()],
            Some(_) => str_vec(&req, "hard_relations")?,
        };
        let policy = opt_str(&req, "policy").unwrap_or("tiered");
        let res = self
            .0
            .tms_impact(
                premise_kind,
                premise_id,
                max_reveal_ordinal,
                rev,
                as_of,
                &hard_relations,
                policy,
            )
            .map_err(err_js)?;
        encode_json(&res)
    }

    #[wasm_bindgen(js_name = qcceCompileIrJson)]
    pub fn qcce_compile_ir_json(&mut self, request_json: &str) -> Result<String, JsValue> {
        let req = parse_obj(request_json)?;
        let question = opt_str(&req, "question").ok_or_else(|| err_js("INVALID_INPUT"))?;
        let rev = opt_str(&req, "rev").unwrap_or("refs/heads/main");
        let max_reveal_ordinal = opt_u64(&req, "max_reveal_ordinal")?;
        let max_char_end = opt_u64(&req, "max_char_end")?;
        let as_of = opt_str(&req, "as_of");
        let hops = opt_usize(&req, "hops")?.unwrap_or(2);
        let mode = opt_str(&req, "mode").unwrap_or("as_of");
        let diff_revs = match req.get("diff_revs") {
            None | Some(Value::Null) => None,
            Some(Value::Array(arr)) if arr.len() == 2 => {
                let a = arr[0]
                    .as_str()
                    .map(str::to_owned)
                    .ok_or_else(|| err_js("INVALID_INPUT"))?;
                let b = arr[1]
                    .as_str()
                    .map(str::to_owned)
                    .ok_or_else(|| err_js("INVALID_INPUT"))?;
                Some((a, b))
            }
            _ => return Err(err_js("INVALID_INPUT")),
        };
        let scope_id = opt_str(&req, "scope_id").map(str::to_owned);
        let fallback_seeds = str_vec(&req, "fallback_seeds")?;
        let ir = self
            .0
            .qcce_compile_ir(
                question,
                rev,
                max_reveal_ordinal,
                max_char_end,
                as_of,
                hops,
                mode,
                diff_revs,
                scope_id,
                &fallback_seeds,
            )
            .map_err(err_js)?;
        encode_json(&ir)
    }

    #[wasm_bindgen(js_name = qcceBuildClosureJson)]
    pub fn qcce_build_closure_json(&mut self, request_json: &str) -> Result<String, JsValue> {
        let mut req = parse_obj(request_json)?;
        let ir_val = req.remove("ir").ok_or_else(|| err_js("INVALID_INPUT"))?;
        let ir: QueryIrSpec =
            serde_json::from_value(ir_val).map_err(|_| err_js("INVALID_INPUT"))?;
        let rev = opt_str(&req, "rev").unwrap_or("refs/heads/main");
        let max_items = opt_usize(&req, "max_items")?.unwrap_or(40);
        let include_review_flagged = opt_bool(&req, "include_review_flagged", true)?;
        let bundle = self
            .0
            .qcce_build_closure(&ir, rev, max_items, include_review_flagged)
            .map_err(err_js)?;
        encode_json(&bundle)
    }

    #[wasm_bindgen(js_name = explainVisibilityJson)]
    pub fn explain_visibility_json(&mut self, request_json: &str) -> Result<String, JsValue> {
        let req = parse_obj(request_json)?;
        let assertion_id = opt_str(&req, "assertion_id");
        let doc_id = opt_str(&req, "doc_id");
        let version = opt_str(&req, "version");
        let rev = opt_str(&req, "rev").unwrap_or("refs/heads/main");
        let max_reveal_ordinal = opt_u64(&req, "max_reveal_ordinal")?;
        let max_char_end = opt_u64(&req, "max_char_end")?;
        let as_of = opt_str(&req, "as_of");
        let scope_filter = opt_str(&req, "scope_filter");
        let exp = self
            .0
            .explain_visibility(
                assertion_id,
                doc_id,
                version,
                rev,
                max_reveal_ordinal,
                max_char_end,
                as_of,
                scope_filter,
            )
            .map_err(err_js)?;
        encode_json(&exp)
    }

    #[wasm_bindgen(js_name = runDoctorJson)]
    pub fn run_doctor_json(&self, request_json: &str) -> Result<String, JsValue> {
        let mut req = parse_obj(request_json)?;
        let check_horizons = opt_bool(&req, "check_horizons", true)?;
        let check_char_cutoffs = opt_bool(&req, "check_char_cutoffs", true)?;
        let max_horizons = opt_usize(&req, "max_horizons")?.unwrap_or(0);
        let max_char_cutoffs = opt_usize(&req, "max_char_cutoffs")?.unwrap_or(64);
        let since_commit_id = opt_str(&req, "since_commit_id").map(str::to_owned);
        let block_texts: Option<HashMap<String, String>> = match req.remove("block_texts") {
            None | Some(Value::Null) => None,
            Some(v) => Some(serde_json::from_value(v).map_err(|_| err_js("INVALID_INPUT"))?),
        };
        let report = self.0.run_doctor(
            check_horizons,
            check_char_cutoffs,
            max_horizons,
            max_char_cutoffs,
            since_commit_id.as_deref(),
            block_texts.as_ref(),
        );
        encode_json(&report)
    }
}
