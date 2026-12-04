# kvcs

**Append-only commit-DAG memory kernel for traceable, horizon-safe LLM retrieval.**

Website: [kvcs.xuepoo.xyz](https://kvcs.xuepoo.xyz) · Benchmarks: [`kvcs-bench`](https://github.com/kvcs-labs/kvcs-bench) · Paper Profile: [`kvcs-paper`](https://github.com/kvcs-labs/kvcs-paper)

<p align="center">
  <img src="https://cdn.xuepoo.xyz/kvcs/kvcs-explainer.gif" alt="KVCS: Commit DAG, Horizon Isolation, Tiered JTMS, and QCCE walkthrough" width="100%">
</p>

KVCS compiles evolving knowledge into an immutable SQLite commit DAG of **18 typed graph operations** anchored to character-level source spans and SHA-256 digests. Every query projects a deterministic state as a pure function of revision tip, disclosure horizon, and valid time—enforcing `0.00%` pre-horizon context leakage without domain coupling.

<p align="center">
  <img src="https://cdn.xuepoo.xyz/kvcs/01-kvcs-architecture.svg" alt="KVCS 4-layer architecture and zero-LLM audit gate" width="100%">
</p>

## Core Guarantees

- **Append-only commit DAG:** Corrections append `CORRECT_COMMIT`, `SUPERSEDE_DOCUMENT`, or `TRANSITION_ASSERTION`; history is never mutated in place.
- **Orthogonal horizon & valid-time projection:** Guarantees byte-identical state for identical visible prefixes (`0.00%` future/stale leaks; `0.014 ms` zero-copy LRU lookup at 100k assertions).
- **Tiered truth maintenance & epistemic scopes:** Distinguishes `DEPENDS_ON` pruning from `SUPPORTS` `NEEDS_REVIEW` flagging, plus non-destructive `SPLIT_ENTITY`, ATMS-style isolation scopes, and `DecisionCallable` / `evaluate_tms_reviews` judgment adapters.
- **Zero-dep pluggable storage, graph projections, and audit sinks:** Ships with zero required runtime dependencies (`dependencies = []`) using stdlib SQLite, in-memory, filesystem blob, TerminusDB HTTP/WOQL, and ClickHouse HTTP `JSONEachRow` adapters—plus optional extras (`kvcs[postgres]`, `kvcs[mysql]`, `kvcs[mongo]`, `kvcs[neo4j]`, `kvcs[all]`).
- **Zero-LLM audit gate:** `run_doctor()` validates DAG acyclicity, manifest digests, cutoff consistency, and explicit rejection counts.

<p align="center">
  <img src="https://cdn.xuepoo.xyz/kvcs/03-horizon-jtms-mechanics.svg" alt="Dual-axis horizon projection and tiered JTMS mechanics" width="100%">
</p>

## Quick Start

For new integrations, see the [core boundary and repository layout](docs/core-boundary.md)
and the [typed Python interface](rust/README.md#typed-python-core). The repository
and CLI examples below use the existing Python implementation.

```sh
uv sync
just check

uv run python -m kvcs_core init --db /tmp/demo.sqlite --work-id demo --edition-key ed_1
uv run python -m kvcs_core status --db /tmp/demo.sqlite
```

`just check` requires the [Rust and WASM development tools](rust/README.md#verification).
Running the Python package does not require those tools.

For opt-in snapshot replay without the Python projector, see the
[experimental Rust, CPython, and WASM bindings](rust/README.md). They support
a limited operation subset and do not change the default repository or RPC path.

Install optional storage or graph extras only when targeting external engines (see [docs/backends.md](docs/backends.md)):

```sh
pip install "kvcs[postgres]"   # PostgreSQL 19+ ledger
pip install "kvcs[mysql]"      # MySQL 8.4 ledger
pip install "kvcs[mongo]"      # MongoDB ledger
pip install "kvcs[neo4j]"      # Neo4j graph projection store
pip install "kvcs[all]"        # All optional extras
```

Register custom ontologies cleanly from any external domain profile:

```python
from kvcs_core import KvcsRepository, Ontology, Profile, register_profile

papers = Profile(
    profile_id="papers",
    profile_version="1",
    ontology=Ontology(
        entity_types=frozenset({"PAPER", "THEOREM", "METHOD", "METRIC"}),
        scope_kinds=frozenset({"main", "section", "appendix"}),
        mention_kinds=frozenset({"term", "citation"}),
        predicates=frozenset({"PROVES", "ASSUMES", "IMPROVES"}),
    ),
)
register_profile(papers)
with KvcsRepository.init(
    "/tmp/papers.sqlite", work_id="papers", edition_key="arxiv:2601.00001", profile=papers
) as repo:
    ...
```

## License

Licensed under **Apache-2.0** (see [LICENSE](LICENSE) and [NOTICE](NOTICE)).
