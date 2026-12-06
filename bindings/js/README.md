# @kvcs/core

Zero-dependency, pure in-memory Sans-I/O KVCS knowledge engine for JavaScript and TypeScript (Node.js, Bun, Deno, Cloudflare Workers, and browsers), powered by the compiled Rust `kvcs-kernel`.

No Python runtime, no Rust toolchain, no SQLite, and no network/LLM/vector dependencies are required.

```sh
npm install @kvcs/core@0.0.2
# or: bun add @kvcs/core@0.0.2
```

## Quick Start (Pure TypeScript / JavaScript)

```ts
import { loadCore } from "@kvcs/core";

const core = await loadCore();
using engine = core.createEngine({ repoId: "work:1", editionKey: "doc:1" });

const quote = "Alice visited Paris.";
const span = core.spanForSubstring({
  docId: "doc:1",
  blockId: "blk:0",
  text: quote,
  needle: quote,
});

engine.insertCommit({
  commitId: "c0",
  parentIds: [],
  revealOrdinal: 0,
  refName: "refs/heads/main",
  ops: [],
});

const ops = [
  {
    op_id: "op:e1",
    op_kind: "ADD_ENTITY",
    scope_id: "scope:main",
    target_id: "ent:alice",
    payload: { entity_id: "ent:alice", entity_type: "PERSON" },
    evidence: span,
  },
  {
    op_id: "op:n1",
    op_kind: "ADD_NAME",
    scope_id: "scope:main",
    target_id: "name:alice",
    payload: { entity_id: "ent:alice", display_text: "Alice", name_kind: "canonical" },
    evidence: span,
  },
  {
    op_id: "op:a1",
    op_kind: "ADD_ASSERTION",
    scope_id: "scope:main",
    target_id: "ast:1",
    payload: {
      assertion_id: "ast:1",
      subject_id: "ent:alice",
      predicate: "VISITED",
      object_ref: "Paris",
      effective_from: "2025-01-01",
      effective_to: "2026-01-01",
    },
    evidence: span,
  },
];

engine.insertCommit({
  commitId: "c1",
  parentIds: ["c0"],
  revealOrdinal: 1,
  revealCharEnd: span.char_end,
  manifestHash: core.computeManifestHash({
    repoId: "work:1",
    revealOrdinal: 1,
    revealCharEnd: span.char_end,
    parentIds: ["c0"],
    ops,
  }),
  refName: "refs/heads/main",
  ops,
});

const ir = engine.qcceCompileIr({ question: "Did Alice VISITED on 2025-06-01?" });
const bundle = engine.qcceBuildClosure({ ir });
console.log(bundle.items, bundle.state_hash);
```

Edge runtimes (such as Cloudflare Workers) that pre-bundle WASM imports can initialize synchronously via `initCore(wasmModule)`:

```js
import wasmModule from "@kvcs/core/kvcs.wasm";
import { initCore } from "@kvcs/core";

const core = initCore(wasmModule);
```

Always call `engine.close()` (or use `using engine = core.createEngine(...)`) when finished with a stateful `KvcsEngine` instance. Errors throw `KvcsError` with a stable content-free `.code`.
