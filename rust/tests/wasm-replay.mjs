// SPDX-License-Identifier: Apache-2.0

import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { initSync, replayJson } from "../target/kvcs-wasm-web/kvcs_wasm.js";

const [wasm, fixtures] = await Promise.all([
  readFile(new URL("../target/kvcs-wasm-web/kvcs_wasm_bg.wasm", import.meta.url)),
  readFile(new URL("../crates/kvcs-kernel/tests/fixtures/replay-v1.json", import.meta.url), "utf8"),
]);
initSync({ module: new WebAssembly.Module(wasm) });

const vectors = fixtures.trimEnd().split("\n").map((line) => JSON.parse(line));
const encoder = new TextEncoder();
assert.ok(vectors.some(({ canonical_state }) => canonical_state.includes("9007199254740993")));

function verifyVector(vector) {
  const result = replayJson(encoder.encode(vector.input_json));
  let state;
  try {
    assert.equal(result.stateHash, vector.state_hash, vector.case);
    assert.equal(result.hiddenOperations, vector.hidden_operations, vector.case);
    state = result.takeCanonicalState();
    assert.ok(state instanceof Uint8Array, vector.case);
    assert.equal(result.takeCanonicalState().byteLength, 0, vector.case);
  } finally {
    result.free();
  }
  assert.deepEqual(state, encoder.encode(vector.canonical_state), vector.case);
}

for (const vector of vectors) {
  verifyVector(vector);
}

const missingSource = vectors.find(({ case: label }) => label === "references-clipped-by-character");
assert.ok(missingSource);
const incomplete = JSON.parse(missingSource.input_json);
delete incomplete.referenced_ops;
assert.throws(
  () => replayJson(encoder.encode(JSON.stringify(incomplete))),
  (error) => error === "MISSING_SOURCE_OPERATION",
);
assert.throws(() => replayJson(Uint8Array.of(255)), (error) => error === "INVALID_INPUT");
verifyVector(vectors[0]);
console.log(`WASM replay: ${vectors.length} golden vectors and 2 rejection cases passed`);
