# Experimental Sans-I/O Replay Kernel

`kvcs-kernel` is a Rust prototype with experimental WASM and PyO3 bindings.
It does not replace the Python projector. The Rust source, optional Python
wheel, and prebuilt WASM are distributed separately. A C API is not yet implemented.
The original parity baseline
is KVCS `v0.0.3` (`a788eed`); reference operations are compared against the
corrected Python projector in this repository. The prototype replays grounded
`ADD_ENTITY` and `ADD_NAME` operations in `scope:main` under the built-in
ordinal horizon policy, including direct `CHERRY_PICK_OP` and `CORRECT_COMMIT`
operations over that subset. Other operations and nested picks or corrections
are rejected even when they are outside the requested horizon.

## Replay Contract

- `replay_json(&[u8])` accepts UTF-8 JSON with `version: 1`,
  `horizon_policy: "ordinal"`, a resolved `tip_commit_id`, `main_scope_title`,
  optional `max_reveal_ordinal` and `max_char_end`, and `commits`. The host must
  supply a complete ancestor snapshot from a consistent storage read and apply
  any access controls before calling. Replay is not a substitute for access
  control or verification of the stored ledger.
- Each commit has `commit_id`, `parent_ids`, `reveal_ordinal`, optional
  `reveal_char_end`, and `ops`. Commits can arrive in any order; within a
  commit, `ops` must be in persisted order. Only ancestors of the tip are
  replayed, in `(longest parent depth, reveal ordinal, commit ID)` order.
  Commit-level `reveal_char_end` validates lineage; it does not clip a commit.
- Operations have `op_id`, `op_kind`, `scope_id`, `target_id`, `payload`, and
  `evidence`. Evidence in this subset requires span identifiers, nonnegative
  offsets, and a 64-character hexadecimal quote hash. An included quote must
  match the hash and span length in Unicode scalar values. An omitted quote
  cannot be rehashed by the kernel. The horizon clips each operation by its
  evidence end; the commit still appears in the applied prefix if its ordinal
  is visible.
- Optional `referenced_ops` entries, each with `reveal_ordinal` and `op`, supply
  committed pick sources outside the ancestor snapshot.
  Do not repeat operations already in the ancestor snapshot. The kernel checks
  both the pick and its source using the same horizon, defaulting the ordinal
  bound to the maximum ordinal in the tip's ancestry. Missing sources return
  `MISSING_SOURCE_OPERATION`; present but hidden sources are not applied.
- A visible correction supersedes its target even when a replacement is
  hidden. Each replacement uses its own evidence or inherits the enclosing
  evidence if omitted. Unlike v0.0.3, source and replacement evidence must
  independently pass the horizon before either contributes to state.
- Success returns the canonical state bytes, their lowercase SHA-256 digest,
  and a separate hidden operation count covering top-level operations and
  evaluated source/replacement effects. Errors return a category instead of
  partial state. Evidence metadata only supports integer numbers in the union
  of the signed and unsigned 64-bit ranges; floating-point values and larger
  integers are rejected rather than hashed with different Python semantics.
  Preserve bytes through bindings instead of round-tripping via JS numbers.

There is no runtime I/O, checkpoint loading, clock, random ID allocation, or
host callback. Staging, storage, and branch CAS stay outside replay. State parity
across the supported subset does not imply full kernel compatibility.

## WASM Binding

For `0.1.0`, use `kvcs-wasm-0.1.0-web.tar.gz` and `SHA256SUMS` from the
[Rust release](https://github.com/kvcs-labs/kvcs/releases/tag/rust-v0.1.0).
Run `sha256sum --ignore-missing --check SHA256SUMS` next to the archive before
extracting it. Keep the binary, ESM glue, and declarations from the same archive
together. The standalone `.wasm` is also available, but it still needs the matching glue.

The build generates ESM glue, TypeScript declarations, and
`kvcs_wasm_bg.wasm` in `rust/target/kvcs-wasm-web/`. Initialize the glue with
`initSync({ module })` using a compiled `WebAssembly.Module` before calling
`replayJson(input)`. Pass a `Uint8Array` containing the original JSON bytes.
The call throws the stable kernel error code as a string on failure. On
success, read `stateHash` and `hiddenOperations`, call `takeCanonicalState()`
once to retrieve the bytes, and call `result.free()` in a `finally` block.
The returned byte array remains usable after freeing the result.

The host test loads this ES module without a Python process. It does not verify
Workers deployment or resource limits. Use `@kvcs/sdk@0.1.0` and import
`createLocalReplay` from `@kvcs/sdk/local` to use this binding through the
TypeScript SDK. The npm package does not bundle the WASM files.

## Optional CPython Binding

The `kvcs-native` distribution targets regular CPython 3.11+ on Linux x86-64
with glibc 2.28 or newer. To install version `0.1.0` from PyPI, run:

```sh
python -m pip install kvcs-native==0.1.0
```

It can be used without installing the base `kvcs` package. Pass the original
authorized snapshot bytes directly to the extension:

```python
from kvcs_native import replay_json

canonical_state, state_hash, hidden_operations = replay_json(snapshot_bytes)
```

The extension raises `kvcs_native.ReplayError` with a stable kernel error code
when replay rejects a snapshot. To build the wheel from source, run this from
the repository root:

```sh
uv build --wheel --out-dir rust/target/native-dist rust/crates/kvcs-py
```

The base `kvcs` wheel remains pure Python and does not depend on the extension.
The following convenience wrapper is available from this repository's Python
source, but not in the PyPI `kvcs==0.0.3` artifact:

```python
from kvcs_core.native import replay_json


def project_snapshot(snapshot_bytes: bytes) -> bytes:
    """Return canonical projection bytes for an authorized snapshot."""
    return replay_json(snapshot_bytes).canonical_state
```

The result also exposes `state_hash` and `hidden_operations`. An absent wheel
raises `NativeReplayUnavailableError`; a kernel rejection raises
`NativeReplayError` with a stable `code`. The adapter never falls back to Python.
Existing repository, RPC, and CLI projection calls keep their Python implementation.

### Typed Python Core

Build or install matching `kvcs==0.0.4` and `kvcs-native==0.0.4` artifacts to use
`kvcs_core.core`. The previously released native `0.1.0` wheel exposes raw replay
only, so use an exact pin for this preview.

```python
from hashlib import sha256

from kvcs_core.core import (
    AddEntity, Commit, Horizon, Snapshot, SourceSpan, project, validate_commit,
)

quote = "Alice"
span = SourceSpan("doc@1", "block", 0, len(quote), sha256(quote.encode()).hexdigest(), quote)
root = Commit("root", (), 0)
tip = Commit("tip", ("root",), 1, (AddEntity("op:1", "alice", "PERSON", span),))
validate_commit(Snapshot((root,)), tip)
result = project(Snapshot((root, tip)), revision="tip", horizon=Horizon(max_char_end=5))
assert result.origins[0].evidence == span
```

`Projection` provides `canonical_bytes`, `state_hash`, `hidden_operations`, and
`origins`. `KvcsError.code` describes rejection, including `NATIVE_UNAVAILABLE`
and `NATIVE_INCOMPATIBLE` for missing or older replay-only extensions. The typed
interface does not read from or write to any repository.

## Core Binding Inputs

Both the CPython byte API and [`@kvcs/core`](../bindings/js/README.md) use the
same UTF-8 JSON inputs. The `version` field is `1` for both functions:

- Validation: `{version, snapshot, commit}`. Supply the candidate separately,
  not in `snapshot.commits`. Validation does not reserve an ID or a branch head.
- Projection: `{version, snapshot, revision, horizon}`. `revision` is the tip
  commit ID. `horizon` can be `{}` or set inclusive `max_reveal_ordinal` and
  `max_char_end` bounds. Only ancestors of `revision` are projected.

`snapshot` contains `main_scope_title`, `commits`, and optionally
`referenced_ops`. Use the commit, operation, evidence, and reference fields
listed in the [replay contract](#replay-contract). Canonical projection bytes
are separate from provenance JSON. Each provenance record identifies the
visible entity or name, the applying commit and operation, optional pick
source or replacement index, and the evidence span. Hidden effects do not
produce provenance records.

Build and test the npm tarball with `bash rust/pack-js-core.sh` and
`bash rust/check-js-core.sh`. Bun and `jq` are required by this packaging check.
The `js-v0.0.x` tags trigger the JavaScript release workflow, separate from the
Python and crates.io releases. An authorized npm maintainer must configure
publishing for `@kvcs/core` in the `npm` GitHub environment before publication.

## Verification

Run `just check` from the repository root. In addition to Cargo, rustfmt, and
Clippy, the gate requires Node.js 24, the `wasm32-unknown-unknown` target, and
`wasm-bindgen` from `wasm-bindgen-cli` at the same version as the binding crate.
With a rustup-managed toolchain:

```sh
rustup target add wasm32-unknown-unknown
cargo install --locked wasm-bindgen-cli --version '=0.2.130'
just check
```

Python verifies the checked-in golden vectors still match its projector with
caching and checkpoints disabled. Native Rust, the WASM artifact, and the installed
CPython wheel compare the canonical bytes and hashes over the same requests. The WASM test
also checks that integers above JavaScript's safe integer range survive the
round trip and that malformed UTF-8 and missing pick sources fail explicitly.
The fixtures use only synthetic evidence. Regenerate them only after reviewing
the expected changes:

```sh
uv run --frozen python tests/test_rust_replay_vectors.py
```

For an extra ABI check on already installed interpreters, run
`bash rust/check-native.sh 3.11 3.14`; it installs both wheels into fresh
environments and verifies the pure Python path before installing the extension.

## Crates.io Release

The Rust crates share a version in `rust/Cargo.toml`, independent of the `kvcs`
Python and `@kvcs/sdk` versions. Both binding crates depend on that exact
`kvcs-kernel` version. Update the workspace version and dependency pin together,
then refresh `rust/Cargo.lock` before running `just check`.

On a clean release checkout, verify all source packages without credentials or
an upload:

```sh
cargo package --manifest-path rust/Cargo.toml --workspace --locked --registry crates-io
```

The `.crate` archives are written to `rust/target/package/`. The kernel archive
includes the synthetic golden vectors so that `cargo test --locked` also works
from the extracted package. `--allow-dirty` is for local rehearsal only.

After release approval and successful CI on the release commit, push a
`rust-v<version>` tag. The Rust Release workflow verifies the tag and packages,
then uses `CARGO_REGISTRY_TOKEN` from the GitHub Actions `crates` environment.
It publishes `kvcs-kernel` first and waits for the index before publishing
`kvcs-py` and `kvcs-wasm`. If publication stops partway through, check the
registry before retrying and publish only the missing packages. Never use a
checked-in credential or print the token. These uploads distribute Rust source
only; wheels, npm packages, and generated WASM have separate release processes.

## Native Wheel Release

After the corresponding `rust-v<version>` tag is available, dispatch the
**Native Wheel** workflow from `main` with the same version, without the `rust-v`
prefix. The workflow builds a manylinux x86-64 wheel from that tag and checks it
against the shared replay fixtures on CPython 3.11 and 3.14 before publishing it
using the PyPI environment. It does not release the base `kvcs` package.
