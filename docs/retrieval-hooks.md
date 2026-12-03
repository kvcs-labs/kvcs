# Retriever Index Hooks and Horizon-Safe Filtering

Status: **Implemented** · `kvcs_core.retrieval` & `KvcsRepository`

`kvcs_core.retrieval` provides a domain-agnostic index hook protocol (`RetrieverIndexHook`), an in-memory zero-dependency lexical backend (`InMemoryLexicalRetriever`), and a fail-closed kernel wrapper (`HorizonFilteredRetriever`) that prevents external lexical or dense vector retrievers from leaking post-horizon, character-cutoff, unmerged-branch, out-of-scope, out-of-valid-time, or retracted records into QCCE.

## Architecture summary

1. **Deterministic record extraction (`extract_indexable_records`)**:
   - Extracts normalized `IndexableRecord` values from committed `ADD_NAME`, `ADD_MENTION`, `ADD_ASSERTION`, `SET_ENTITY_STATE`, `REGISTER_DOCUMENT`, and flattened `CORRECT_COMMIT` replacement operations.
   - Preserves commit provenance (`commit_id`, `branch_name`, `op_id`, `scope_id`), horizon bounds (`reveal_ordinal`, `reveal_char_end`), valid-time bounds (`effective_from`, `effective_to`), document keys (`doc_id`, `version_key`), and `quote_sha256` without logging source text (K-10).
2. **Repository commit and retraction sync (`KvcsRepository`)**:
   - `repo.register_index_hook(hook)` registers a `RetrieverIndexHook` invoked automatically after each SQLite commit transaction seals.
   - Whenever `RETRACT_DOCUMENT` is committed (directly or via `retract_document_with_purge()`), `hook.on_retract(...)` is invoked even when `content_removed=False`, and `retract_document_with_purge()` reports total `index_purges` alongside `purges`.
   - `repo.backfill_index_hook(hook, rev="refs/heads/main")` replays existing ancestor commits in deterministic topological order so newly attached indexes reflect prior commits and retractions.
3. **Zero-dependency lexical index (`InMemoryLexicalRetriever`)**:
   - Implements `RetrieverIndexHook` using sublinear TF-IDF cosine scoring over Unicode word tokens and CJK unigrams/bigrams.
   - `on_retract` removes all records matching `version_key` and, when no active versions remain for `doc_id`, purges unversioned span and assertion records tied to `doc_id`.
4. **Fail-closed kernel gate (`HorizonFilteredRetriever`)**:
   - Wraps any `RetrieverIndexHook` (including external vector or hybrid indexes) and validates every returned `SeedCandidate` against a horizon-gated `ProjectedStateView`.
   - Enforces `applied_commit_ids`, `superseded_ops`, `max_reveal_ordinal`, `max_char_end`, `document_retractions`, `scope_id`, `as_of`, and visible entity existence (`view.entities`).
   - `as_seed_fallback(repo_or_conn, ...)` adapts `search_entities(...)` to the `Callable[[str, ProjectedStateView], Sequence[str]]` callback accepted by `compile_rule_ir` and `QccePipeline.run`.

## Contracts

- **Fail-closed provenance**: Candidates missing `commit_id`, referencing commits outside `applied_commit_ids`, or referencing superseded/retracted documents are rejected even if the underlying index failed to honor `on_retract`.
- **Character and ordinal non-interference**: Candidates with `reveal_ordinal > max_reveal_ordinal` or `reveal_char_end > max_char_end` (or missing provenance when `max_char_end` is constrained) are dropped before reaching `QueryIR.seed_entities`.
- **No content in logs**: Neither `extract_indexable_records`, `InMemoryLexicalRetriever`, nor `HorizonFilteredRetriever` emits source text or query strings to logs.

## Offline example

```python
from pathlib import Path
from tempfile import TemporaryDirectory

from kvcs_core import (
    GENERIC_PROFILE,
    DocumentIngestor,
    HorizonFilteredRetriever,
    InMemoryLexicalRetriever,
    KvcsRepository,
    QccePipeline,
    ops,
    span_for_substring,
)

with TemporaryDirectory() as tmp:
    with KvcsRepository.init(
        Path(tmp) / "repo.sqlite",
        work_id="demo",
        edition_key="demo",
        profile=GENERIC_PROFILE,
    ) as repo:
        lexical = InMemoryLexicalRetriever()
        repo.register_index_hook(lexical)

        body = "The vessel relies on a cryogenic lattice to stabilize containment."
        DocumentIngestor(repo).ingest_document_chunks(
            "doc:reactor",
            "v1",
            body,
            reveal_ordinal=1,
            reveal_char_end=len(body),
            authority="published",
            extra_ops=(
                ops.add_entity("ent_774", "OBJECT"),
                ops.add_name("ent_774", "Project Helios", name_kind="canonical"),
                ops.add_assertion(
                    "ent_774",
                    "STABILIZED_BY",
                    "containment",
                    assertion_id="asrt_cryo",
                    evidence=span_for_substring("doc:reactor", "blk:0", body, body),
                ),
            ),
        )

        filtered = HorizonFilteredRetriever(lexical, repo)
        result = QccePipeline(repo).run(
            "What stabilizes containment via the cryogenic lattice?",
            max_reveal_ordinal=1,
            seed_fallback=filtered.as_seed_fallback(repo),
        )
        assert result.cited_assertion_ids == ("asrt_cryo",)
```
