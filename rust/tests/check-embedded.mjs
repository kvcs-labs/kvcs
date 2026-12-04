// SPDX-License-Identifier: Apache-2.0

import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";

const [first, ...others] = process.argv.slice(2);
const reference = readFileSync(first, "utf8");
for (const file of others) assert.equal(readFileSync(file, "utf8"), reference, file);

const lines = reference.trimEnd().split("\n");
assert.deepEqual(lines.slice(0, 7).map((line) => line.startsWith("error:") ? line : JSON.parse(line).head),
  ["root", "one", "one", "two", "error:COMMIT_CONFLICT", "one", "two"]);
assert.equal(lines[11], "error:UNKNOWN_REVISION");
assert.equal(lines.length, 12);

const results = lines.slice(7, 11).map(JSON.parse);
for (const result of results) {
  assert.equal(result.state_hash, createHash("sha256").update(result.canonical_state).digest("hex"));
}
const [clipped, visible, historical, ordinal] = results;
assert.equal(clipped.hidden_operations, 1);
assert.equal(ordinal.hidden_operations, 1);
assert.equal(visible.hidden_operations, 0);
assert.equal(historical.hidden_operations, 0);
assert.equal(ordinal.canonical_state, historical.canonical_state);
assert.deepEqual(JSON.parse(clipped.canonical_state).applied_commit_ids, ["root", "one", "two"]);
assert.deepEqual(JSON.parse(clipped.canonical_state).entity_names, {});
assert.ok(!clipped.canonical_state.includes("name:alice"));
assert.ok(visible.canonical_state.includes('"large_integer":9007199254740993'));
assert.equal(JSON.parse(visible.canonical_state).entity_names["name:alice"].display_text, "Alice");
console.log("Bun, Node.js, Java, and Go: identical repository responses, state hashes, and cutoff behavior");
