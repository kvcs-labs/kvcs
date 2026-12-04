# Experimental Embedded Repository

The server runtime calls one Rust SQLite repository implementation in-process.
`kvcs-repo` owns persistence, transactions, and branch heads. It delegates
validation and projection to `kvcs-kernel`. The Node-API addon and C ABI do not
implement a second ledger. No Python process, KVCS RPC, or WASM is involved.

## Build on Linux

```sh
cargo build --manifest-path rust/Cargo.toml --locked --release \
  --target-dir rust/target -p kvcs-node -p kvcs-ffi
cp rust/target/release/libkvcs_node.so rust/target/release/kvcs.node
```

- Bun and Node.js use [`openRepository`](hosts/js/repository.mjs) and its
  [TypeScript declaration](hosts/js/repository.d.mts). Deploy the `.node` file
  with the server and pass its path from trusted configuration.
- Java uses the [FFM wrapper](hosts/java/KvcsRepository.java) on JDK 22 or newer.
  Pass `libkvcs_ffi.so` as the library path and enable native access for the
  wrapper's module. Keep its library arena open while calls are active.
- Go uses the [cgo wrapper](hosts/go/repository.go). Enable cgo, set `CGO_LDFLAGS`
  to include `-L` with the directory containing `libkvcs_ffi.so`, and ensure the
  same library is on the runtime loader path. Both wrappers use the
  [v1 C ABI](crates/kvcs-ffi/include/kvcs.h).

The JS wrapper is framework-independent. Use it inside Hono on Bun or Node.js,
inside a Next.js Node.js Route Handler, inside a NestJS provider, or inside a Nuxt
Nitro Node server handler. Keep it server-only and ship the binary separately
from browser assets; check the final deployment artifact if the server is bundled.
The embedded addon is not for Edge runtimes or browsers.

## Bun and Hono

Inside the Hono project, place the JS wrapper and declaration alongside the
backend entry point. Set `KVCS_ADDON_PATH` and `KVCS_DB_PATH` to trusted paths.
Initialize the database before serving requests (see the request contract below).
This route is for local development against a synthetic database and exposes only
the projection hash:

```ts
import { Hono } from "hono";
import { openRepository } from "./repository.mjs";

const addonPath = Bun.env.KVCS_ADDON_PATH;
const databasePath = Bun.env.KVCS_DB_PATH;
if (!addonPath || !databasePath) throw new Error("Configure the KVCS paths");

const repository = openRepository({ addonPath, databasePath });
const app = new Hono();
app.get("/internal/projection-hash", (c) => {
  try {
    const request = new TextEncoder().encode(
      JSON.stringify({ version: 1, action: { project: { branch: "main" } } }),
    );
    const result = JSON.parse(
      new TextDecoder().decode(repository.execute(request)),
    );
    return c.json({ stateHash: result.state_hash });
  } catch {
    return c.json({ error: "Projection unavailable" }, 503);
  }
});

export default { hostname: "127.0.0.1", fetch: app.fetch };
```

Production routes must enforce authorization before choosing the repository,
branch, revision, and horizon. Never expose the native entry point as a generic
HTTP forwarder. Calls are synchronous and scan the selected ancestry; move
potentially long calls off the server event loop and bound request sizes.

## Request Contract

Send original UTF-8 JSON bytes in `{"version":1,"action":{"name":{...}}}`,
where `action` names exactly one operation. The path is separate from the request.

| Action          | Fields                                                                                      |
| --------------- | ------------------------------------------------------------------------------------------- |
| `init`          | `root_commit_id`, `main_scope_title`; creates branch `main`                                 |
| `head`          | `branch`                                                                                    |
| `create_branch` | `branch`, `from_branch`, optional `rev`                                                     |
| `commit`        | `branch`, `expected_head`, `commit_id`, `reveal_ordinal`, `ops`, optional `reveal_char_end` |
| `project`       | `branch`, optional `rev`, `max_reveal_ordinal`, `max_char_end`                              |

`commit` validates and appends a nonempty batch in one transaction. A stale
`expected_head` returns `COMMIT_CONFLICT`, leaving the branch unchanged. The
caller supplies commit and operation IDs. `rev` must be in the selected branch's
ancestry. All actions except `project` return `{"head":"..."}`. Projection
returns `canonical_state` (a string containing the original canonical JSON),
`state_hash`, and `hidden_operations`. Do not parse and reserialize the inner
state to verify its hash, or round-trip large numbers through JS numbers.
See [the synthetic fixture](tests/embedded-requests.jsonl) for complete requests,
including grounded operation fields and character cutoffs.

## Limits and Verification

This slice supports grounded `ADD_ENTITY` and `ADD_NAME` in `scope:main`,
single-parent commits, branches, and ordinal/character projection. It does not
provide a standalone staging area, merges, cherry-pick/correction writes,
custom policies, QCCE, or the full Python repository API. The SQLite format is
new and deliberately rejects existing Python KVCS databases. It is not a
migration path. The embedded crates and wrappers are source-build only.

`just check` includes a Linux integration gate that compares the same requests
across Bun, Node.js, Java, and Go and reopens a Bun-written database from Java
and Go. Rust tests verify that concurrent commits based on the same head cannot
both succeed and that invalid evidence rolls back the write.
