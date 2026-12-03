# Document Ingestion and QCCE

Status: **Implemented** · `kvcs_core.ingest` & `kvcs_core.qcce`

`kvcs_core.ingest` provides deterministic character/UTF-8 document chunking and rejection-aware commit ingestion. `kvcs_core.qcce` provides the Query-Conditioned Closure Engine (QCCE): a zero-LLM deterministic rule IR compiler, a horizon-safe local closure builder with JTMS impact filtering, and an optional single-shot JSON synthesis pipeline.

## Architecture summary

1. **Chunking and span anchoring (`kvcs_core.ingest`)**:
   - `chunk_text` splits source text into immutable `TextChunk` slices using exact Python character offsets (`text[c.char_start:c.char_end]`) and UTF-8 `sha256_hex` digests.
   - Setting `include_quote=False` strips verbatim `TextChunk.text` (`None`) while keeping `quote_sha256` intact for copyright-safe ledgers.
   - `DocumentIngestor.ingest_document_chunks` builds `REGISTER_DOCUMENT` and K-2 `ADD_MENTION` operations, stages them against `KvcsRepository`, runs an optional `repair_fn` at most once on rejection, surfaces initial rejections in `IngestionReport.rejected_ops`, and fails loudly with `IngestionRejectedError` if rejections remain.
2. **Rule IR compilation (`compile_rule_ir`)**:
   - Projects only within the requested `(rev, max_reveal_ordinal, max_char_end, scope_id)` horizon before matching visible entity IDs, aliases, predicates, and explicit `YYYY-MM-DD` dates.
   - When no entity matches directly and `seed_fallback` is supplied, the fallback sees only the horizon-gated `ProjectedStateView` and returned IDs are filtered against visible entities.
3. **Closure construction (`build_closure_bundle`)**:
   - Uses `project_local_state` for seeded neighborhoods (`hops` expansion) or `project_state` when no seeds are matched.
   - Checks `compute_tms_impact_set` (`policy="tiered"`) against visible terminal assertions, retracted document versions, and superseded document versions: `INVALIDATED` and terminal assertions are excluded (`superseded_ids`), while `SUPPORTS`/`ASSUMES`-derived assertions remain flagged with `needs_review=True` (`review_flagged_ids`).
   - Orders items deterministically by `(reveal_ordinal, commit_id, assertion_id)` and strips verbatim quotes from `to_prompt_context(include_quotes=False)` by default.
4. **Grounded synthesis (`QccePipeline.run`)**:
   - When `chat_client=None`, produces a zero-LLM deterministic summary citing every item in `EvidenceBundle`.
   - When an `LlmChatCallable` is supplied, parses strict JSON `{"answer": str, "citations": [...]}` via `parse_strict_json_object`, verifies that every citation ID is a subset of `bundle.assertion_ids()`, and allows at most one repair turn before failing cleanly with `schema_valid=False` and empty citations.

## Contracts

- **Horizon safety**: Neither `compile_rule_ir` nor `build_closure_bundle` exposes post-`max_reveal_ordinal` or post-`max_char_end` entities, assertions, or retractions.
- **No silent drops**: `DocumentIngestor` never discards rejected operations; unresolved batches raise `IngestionRejectedError`, and repaired batches report initial `rejected_ops`.
- **No content in logs or prompts**: Verbatim quotes are omitted from `to_prompt_context(include_quotes=False)` by default.

## Offline example

```python
from pathlib import Path
from tempfile import TemporaryDirectory

from kvcs_core import (
    GENERIC_PROFILE,
    DocumentIngestor,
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
        ingestor = DocumentIngestor(repo)
        body = "Alice leads the Kernel team.\n\nBob reviews safety invariants."
        report = ingestor.ingest_document_chunks(
            "doc:handbook",
            "v1",
            body,
            reveal_ordinal=1,
            reveal_char_end=len(body),
            authority="published",
            extra_ops=(
                ops.add_entity("ent_alice", "PERSON"),
                ops.add_name("ent_alice", "Alice", name_kind="canonical"),
                ops.add_assertion(
                    "ent_alice",
                    "LEADS",
                    "Kernel team",
                    assertion_id="asrt_lead",
                    evidence=span_for_substring(
                        "doc:handbook",
                        "blk:0",
                        body,
                        "Alice leads the Kernel team.",
                    ),
                ),
            ),
        )
        assert report.rejected_ops == ()

        result = QccePipeline(repo).run(
            "Who does Alice lead?",
            max_reveal_ordinal=1,
        )
        assert result.schema_valid is True
        assert result.used_llm_calls == 0
        assert result.cited_assertion_ids == ("asrt_lead",)
```
