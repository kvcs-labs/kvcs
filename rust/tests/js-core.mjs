// SPDX-License-Identifier: Apache-2.0
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFile } from "node:fs/promises";
import { initCore, KvcsError, loadCore } from "@kvcs/core";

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

// Verify zero-config loadCore() + full 18-op engine, ingest, TMS, QCCE, Doctor, Explain & diff
const loaded = await loadCore();
assert.equal(loaded, core);

const sampleText = "Alpha \u00e9\u{1f30d}.\n\nSecond paragraph \u4e2d\u6587 here.";
const chunks = loaded.chunkText({
  docId: "doc:1",
  text: sampleText,
  maxChars: 16,
  overlapChars: 4,
});
assert.equal(chunks.length, 3);
assert.equal(chunks[0].block_id, "blk:0");
assert.equal(chunks[0].char_end, 9);
assert.equal(chunks[0].quote_sha256, loaded.sha256Hex(chunks[0].text));

const span = loaded.spanForSubstring({
  docId: "doc:1",
  blockId: "blk:1",
  text: sampleText,
  needle: "\u4e2d\u6587",
});
assert.equal(span.char_end - span.char_start, 2);
assert.equal(span.quote_sha256, loaded.sha256Hex("\u4e2d\u6587"));
const mid = loaded.makeMentionId({
  editionKey: "doc:1",
  blockId: "blk:1",
  charStart: span.char_start,
  charEnd: span.char_end,
});
assert.ok(mid.startsWith("mnt_"));

const canonBytes = loaded.canonicalJson({ b: 2, a: "\u4e2d" });
assert.equal(decoder.decode(canonBytes), '{"a":"\u4e2d","b":2}');

const engine = loaded.createEngine({
  repoId: "repo:js",
  editionKey: "doc:1",
  mainScopeTitle: "Main Scope",
});
try {
  const quote = "hello world";
  const sp = loaded.spanForSubstring({
    docId: "doc:1",
    blockId: "blk:1",
    text: quote,
    needle: quote,
  });
  const m0 = loaded.computeManifestHash({
    repoId: "repo:js",
    revealOrdinal: 0,
    revealCharEnd: 11,
    stage: "stage1",
    parentIds: [],
    ops: [],
  });
  engine.insertCommit({
    commitId: "c0",
    parentIds: [],
    revealOrdinal: 0,
    revealCharEnd: 11,
    stage: "stage1",
    manifestHash: m0,
    refName: "refs/heads/main",
    ops: [],
  });

  const ops1 = [
    {
      op_id: "op:doc",
      op_kind: "REGISTER_DOCUMENT",
      scope_id: "scope:main",
      target_id: "doc:1",
      op_order: 0,
      payload: {
        doc_id: "doc:1",
        version: "v1",
        effective_from: "2025-01-01",
        effective_to: "2026-01-01",
        authority: "published",
      },
      evidence: sp,
    },
    {
      op_id: "op:e1",
      op_kind: "ADD_ENTITY",
      scope_id: "scope:main",
      target_id: "ent:1",
      op_order: 1,
      payload: { entity_id: "ent:1", entity_type: "PERSON" },
      evidence: sp,
    },
    {
      op_id: "op:n1",
      op_kind: "ADD_NAME",
      scope_id: "scope:main",
      target_id: "name:1",
      op_order: 2,
      payload: { entity_id: "ent:1", display_text: "Alice", name_kind: "canonical" },
      evidence: sp,
    },
    {
      op_id: "op:a1",
      op_kind: "ADD_ASSERTION",
      scope_id: "scope:main",
      target_id: "ast:1",
      op_order: 3,
      payload: {
        assertion_id: "ast:1",
        subject_id: "ent:1",
        predicate: "VISITED",
        object_ref: "Paris",
        effective_from: "2025-01-01",
        effective_to: "2026-01-01",
      },
      evidence: sp,
    },
    {
      op_id: "op:a2",
      op_kind: "ADD_ASSERTION",
      scope_id: "scope:main",
      target_id: "ast:2",
      op_order: 4,
      payload: {
        assertion_id: "ast:2",
        subject_id: "ent:1",
        predicate: "STAYED_AT",
        object_ref: "Hotel",
        epistemic_status: "INFERRED",
      },
      evidence: sp,
      premise_refs: [{ premise_kind: "assertion", premise_id: "ast:1", relation: "depends_on" }],
    },
  ];
  const m1 = loaded.computeManifestHash({
    repoId: "repo:js",
    revealOrdinal: 1,
    revealCharEnd: 11,
    stage: "stage1",
    parentIds: ["c0"],
    ops: ops1,
  });
  engine.insertCommit({
    commitId: "c1",
    parentIds: ["c0"],
    revealOrdinal: 1,
    revealCharEnd: 11,
    stage: "stage1",
    manifestHash: m1,
    refName: "refs/heads/main",
    ops: ops1,
  });

  const st1 = engine.project({ rev: "refs/heads/main", asOf: "2025-06-01" });
  const summary = engine.projectSummary({ rev: "refs/heads/main", asOf: "2025-06-01" });
  assert.equal(summary.state_hash, st1.state_hash);
  assert.equal(summary.counts.assertions, 2);

  const stHorizonZero = engine.project({ rev: "refs/heads/main", maxRevealOrdinal: 0 });
  assert.equal(Object.keys(stHorizonZero.assertions).length, 0);
  const diff = loaded.diffStates(stHorizonZero, st1);
  assert.deepEqual(diff.added_entities, ["ent:1"]);

  const ir = engine.qcceCompileIr({ question: "Did Alice VISITED on 2025-06-01?" });
  assert.deepEqual(ir.seed_entities, ["ent:1"]);
  assert.deepEqual(ir.predicates, ["VISITED"]);
  assert.equal(ir.as_of, "2025-06-01");

  const bundle = engine.qcceBuildClosure({ ir });
  assert.equal(bundle.items.length, 1);
  assert.equal(bundle.items[0].assertion_id, "ast:1");

  const trOps = [
    {
      op_id: "op:tr1",
      op_kind: "TRANSITION_ASSERTION",
      scope_id: "scope:main",
      target_id: "ast:1",
      op_order: 0,
      payload: { assertion_id: "ast:1", to_status: "CONTRADICTED", reason: "Alibi failed" },
      evidence: sp,
    },
  ];
  const m2 = loaded.computeManifestHash({
    repoId: "repo:js",
    revealOrdinal: 2,
    revealCharEnd: 11,
    stage: "stage1",
    parentIds: ["c1"],
    ops: trOps,
  });
  engine.insertCommit({
    commitId: "c2",
    parentIds: ["c1"],
    revealOrdinal: 2,
    revealCharEnd: 11,
    stage: "stage1",
    manifestHash: m2,
    refName: "refs/heads/main",
    ops: trOps,
  });

  const impact = engine.tmsImpact({ premiseKind: "assertion", premiseId: "ast:1" });
  assert.deepEqual(impact.invalidated_assertion_ids, ["ast:2"]);

  const exp = engine.explainVisibility({ assertionId: "ast:2" });
  assert.equal(exp.visible, true);
  assert.equal(exp.active, false);
  assert.equal(exp.tms_tier, "INVALIDATED");

  const doctor = engine.runDoctor({ checkHorizons: true, checkCharCutoffs: true });
  assert.equal(doctor.ok, true, JSON.stringify(doctor.violations));
  assert.equal(doctor.checked_commits, 3);
} finally {
  engine.close();
}
throwsCode(() => engine.resolveRevision("HEAD"), "ENGINE_CLOSED");
console.log(`@kvcs/core: ${vectors.length} golden vectors, full 18-op engine, TMS, QCCE, Doctor, Explain passed`);
