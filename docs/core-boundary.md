# KVCS Core Boundary

KVCS validates a proposed append and projects a disclosure-bounded view of a
caller-supplied history. The Rust kernel is the implementation of these rules for
the new API. Neither API performs I/O, allocates IDs, reads a clock, or calls back
into the host. There is no database, model, provider, HTTP, or RPC interface in
the core.

## Repository Layout

| Location                         | Responsibility                                                                                               |
| -------------------------------- | ------------------------------------------------------------------------------------------------------------ |
| `rust/crates/kvcs-kernel/`       | Commit ancestry, operation and evidence validation, horizon rules, deterministic projection, and provenance. |
| `rust/crates/kvcs-py/`           | CPython byte binding; no ledger rules.                                                                       |
| `rust/crates/kvcs-wasm/`         | WebAssembly byte binding; no ledger rules.                                                                   |
| `src/kvcs_core/core.py`          | Typed Python inputs, results, and error translation for the Rust API.                                        |
| `bindings/js/`                   | JavaScript and TypeScript package wrapping the WASM binding.                                                 |
| `src/kvcs_core/` (existing APIs) | Existing Python repository, storage, CLI, and RPC compatibility. These do not switch to Rust implicitly.     |
| `rust/crates/kvcs-kernel/tests/` | Pure Rust checks and shared, synthetic compatibility vectors.                                                |
| `rust/tests/`                    | Tests of the actual bindings and installed packages.                                                         |

New applications own authorization, transport, evidence acquisition, and
persistence. To persist a validated candidate, the application must atomically
check the expected branch head, append without overwriting existing history, and
update that head. Validation does not reserve an ID or a branch head. Supply a
consistent, authorized snapshot with the required ancestors and references.
Evidence hashes without quote bytes are checked for form, not authenticity.

## Initial Slice

The typed Python API supports `ADD_ENTITY` and `ADD_NAME` in the main scope.
The Rust byte interface additionally accepts the existing limited direct picks
and corrections. This is not full parity with the legacy Python repository.
Tests cover append rejection, historical reads, ordinal and character cutoffs,
canonical SHA-256, and visible record provenance. Provenance is returned
separately and is not covered by the canonical state hash.

For nontrivial histories, with `C` supplied commits, `E` visited parent edges,
`O` indexed operations and references, and `R` corrections, time is bounded by
`O((1 + R) * (C + E) * log(C + 1) + O * log(O + 1))` plus processing input and
output bytes and sorting state keys. Working space is linear in the input and
output size. There are no persistent caches.

## Release Policy

New experimental releases use `0.0.x`. Historical `0.1.0` artifacts are kept
unchanged and are not the stable milestone. The stable `0.1.0` milestone requires
paper publication, validation in real usage, and an explicit release decision.
No new storage adapters, product CLI, or RPC SDK are part of this work.
