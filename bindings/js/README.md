# @kvcs/core

Experimental JavaScript and TypeScript binding for the Rust KVCS kernel.
No database, network, model, or RPC is used at runtime. The caller loads the
included WebAssembly binary and supplies an authorized, consistent snapshot.
This is not a replacement for the RPC client API of `@kvcs/sdk`.

```sh
bun add --exact @kvcs/core@0.0.1
```

```js
import { readFile } from "node:fs/promises";
import { initCore } from "@kvcs/core";

const wasm = await readFile(
  new URL(import.meta.resolve("@kvcs/core/kvcs.wasm")),
);
const core = initCore(wasm);
const root = { commit_id: "root", parent_ids: [], reveal_ordinal: 0, ops: [] };
const snapshot = { main_scope_title: "Main", commits: [] };
const encode = (value) => new TextEncoder().encode(JSON.stringify(value));
core.validateCommit(encode({ version: 1, snapshot, commit: root }));
const result = core.project(
  encode({
    version: 1,
    snapshot: { ...snapshot, commits: [root] },
    revision: "root",
    horizon: {},
  }),
);
console.log(result.stateHash);
```

`validateCommit` checks a proposed append but does not store it. `project`
returns canonical UTF-8 state, its SHA-256, a hidden operation count, and
separate provenance JSON bytes. Errors expose a stable `KvcsError.code`.
Both functions accept UTF-8 bytes so the kernel can handle 64-bit ledger
integers without passing them through a JavaScript `number`. Use raw bytes
or a lossless serializer for integers outside JavaScript's safe range.

The example uses Node-compatible file loading tested with Node.js and Bun.
Other hosts can load the binary themselves and pass bytes or a compiled
`WebAssembly.Module`. Initialize once per module instance. A second call with
the same compiled module returns the existing core; another module or another
set of bytes is rejected with `WASM_ALREADY_INITIALIZED`.

This version supports the experimental Rust subset, not the full legacy Python
repository. See [the wire contract](https://github.com/kvcs-labs/kvcs/blob/main/rust/README.md#core-binding-inputs)
for the commit and snapshot fields.
