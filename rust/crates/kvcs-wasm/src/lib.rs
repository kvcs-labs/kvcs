// SPDX-License-Identifier: Apache-2.0
//! Byte-preserving JavaScript binding for the experimental replay kernel.

#![forbid(unsafe_code)]

use kvcs_kernel::Projection;
use wasm_bindgen::prelude::*;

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
