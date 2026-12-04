# Kernel documentation

| Document                                           | Purpose                                                       |
| -------------------------------------------------- | ------------------------------------------------------------- |
| [architecture.md](architecture.md)                 | Kernel boundaries and the write-path contract                 |
| [backends.md](backends.md)                         | Pluggable ledgers, blob stores, graph projections, and sinks  |
| [profiles.md](profiles.md)                         | Domain profile contracts, `ProfileRegistry`, and upgrades     |
| [invariants.md](invariants.md)                     | Structural invariants and their tests                         |
| [typed-ops.md](typed-ops.md)                       | Typed 18-OpKind builders, source spans, and read views        |
| [ingestion-and-qcce.md](ingestion-and-qcce.md)     | Deterministic chunking, ingestion, and QCCE closure pipeline  |
| [retrieval-hooks.md](retrieval-hooks.md)           | Pluggable retriever index hooks and fail-closed filtering     |
| [decisions.md](decisions.md)                       | Decision protocols, chat adapters, and TMS review judgment    |
| [diagnostics.md](diagnostics.md)                   | Visibility and suppression diagnostics (`explain_visibility`)  |
| [runtime-and-sdk.md](runtime-and-sdk.md)           | Python compat, CAS concurrency, migrations, and JSON-RPC SDK  |
| [api-reference.md](api-reference.md)               | Public Python API reference for `kvcs_core`                   |

Design corpus, ADRs, and prior art live in `kvcs-docs`.
