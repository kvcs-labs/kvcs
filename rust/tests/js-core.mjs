// SPDX-License-Identifier: Apache-2.0
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFile } from "node:fs/promises";
import { initCore, KvcsError } from "@kvcs/core";

const wasm = await readFile(new URL(import.meta.resolve("@kvcs/core/kvcs.wasm")));
const encoder = new TextEncoder();
const decoder = new TextDecoder();
const encode = (value) => encoder.encode(JSON.stringify(value));
const throwsCode = (call, code) => assert.throws(call, (error) => error instanceof KvcsError && error.code === code);
throwsCode(() => initCore(Uint8Array.of(255)), "WASM_INIT_FAILED");
const module = new WebAssembly.Module(wasm);
const core = initCore(module);
assert.equal(initCore(module), core);
throwsCode(() => initCore(wasm), "WASM_ALREADY_INITIALIZED");

const vectors = (await readFile(process.argv[2], "utf8")).trimEnd().split("\n").map(JSON.parse);
for (const vector of vectors) {
  // Retain original integer tokens while reorganizing the fixture envelope.
  const input = JSON.parse(vector.input_json, (_key, value, context) =>
    typeof value === "number" && !Number.isSafeInteger(value) ? JSON.rawJSON(context.source) : value
  );
  const { tip_commit_id: revision, max_char_end, max_reveal_ordinal, commits, main_scope_title, referenced_ops } = input;
  const snapshot = { commits, main_scope_title, referenced_ops };
  const horizon = { max_char_end, max_reveal_ordinal };
  const request = { version: 1, snapshot, revision, horizon };
  const result = core.project(encode(request));
  assert.equal(decoder.decode(result.canonicalBytes), vector.canonical_state, vector.case);
  assert.equal(result.stateHash, vector.state_hash, vector.case);
  assert.equal(createHash("sha256").update(result.canonicalBytes).digest("hex"), result.stateHash);
  assert.equal(result.hiddenOperations, vector.hidden_operations, vector.case);
  const origins = JSON.parse(decoder.decode(result.originsJson));
  if (vector.case === "references-clipped-by-character") {
    assert.deepEqual(origins, []);
    throwsCode(() => core.project(encode({ ...request, snapshot: { ...snapshot, referenced_ops: [] } })), "MISSING_SOURCE_OPERATION");
  } else if (vector.case === "references-exact-boundary") {
    assert.equal(origins[0].replacement_index, 0);
    assert.equal(origins[1].source_op_id, "side-op");
  }
}

const root = { commit_id: "root", parent_ids: [], reveal_ordinal: 0, ops: [] };
const snapshot = { main_scope_title: "Main", commits: [] };
const request = { version: 1, snapshot, commit: root };
assert.equal(core.validateCommit(encode(request)), undefined);
throwsCode(() => core.validateCommit(encode({ ...request, snapshot: { ...snapshot, commits: [root] } })), "INVALID_DAG");
throwsCode(() => core.validateCommit(encode({ ...request, commit: { ...root, parent_ids: ["missing"] } })), "MISSING_COMMIT");
throwsCode(() => core.project(Uint8Array.of(255)), "INVALID_INPUT");
assert.equal(core.validateCommit(encode(request)), undefined);
console.log(`@kvcs/core: ${vectors.length} golden vectors, provenance, validation and rejection checks passed`);
