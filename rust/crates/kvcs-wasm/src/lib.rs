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
