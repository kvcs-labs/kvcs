# SPDX-License-Identifier: Apache-2.0
"""Tests for UTF-8 chunk ingestion (ingest.py) and QCCE (qcce.py)."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

import pytest

from kvcs_core import (
    GENERIC_PROFILE,
    ChatResponse,
    DocumentIngestor,
    EvidenceBundle,
    GraphOp,
    IngestionRejectedError,
    JustificationRef,
    JustificationRelation,
    KvcsRepository,
    OpKind,
    PremiseKind,
    QccePipeline,
    QueryMode,
    build_closure_bundle,
    chunk_text,
    clear_projection_cache,
    compile_rule_ir,
    document_version_key,
    ops,
    project_state,
    run_doctor,
    sha256_hex,
    span_for_substring,
    to_source_span,
)


def _init_repo(tmp_path: Path, name: str = "ingest_qcce.sqlite") -> KvcsRepository:
    clear_projection_cache()
    return KvcsRepository.init(
        tmp_path / name,
        work_id="test-work",
        edition_key="test-ed",
        profile=GENERIC_PROFILE,
    )


def test_chunk_text_offsets_utf8_cjk_and_redaction() -> None:
    """``chunk_text`` produces exact slice indices, SHA-256 digests, and quote redaction."""
    doc_text = (
        "第一段: 张三在北京研发核心引擎🚀。\n\n第二段: 李四在上海测试✨。\n\n第三段: 王五验证边界。"
    )
    chunks = chunk_text("doc:utf8", doc_text, chunk_size=22, overlap=4, preserve_paragraphs=True)
    assert len(chunks) >= 3
    for idx, chunk in enumerate(chunks):
        assert chunk.doc_id == "doc:utf8"
        assert chunk.block_id == f"blk:{idx}"
        assert chunk.text is not None
        assert doc_text[chunk.char_start : chunk.char_end] == chunk.text
        assert chunk.quote_sha256 == sha256_hex(chunk.text)
        assert len(chunk.text) <= 22

    redacted = chunk_text(
        "doc:utf8",
        doc_text,
        chunk_size=22,
        overlap=4,
        include_quote=False,
        preserve_paragraphs=False,
    )
    assert len(redacted) >= 2
    for chunk in redacted:
        expected_slice = doc_text[chunk.char_start : chunk.char_end]
        assert chunk.text is None
        assert chunk.quote_sha256 == sha256_hex(expected_slice)
        span = to_source_span(chunk, include_quote=True)
        assert span.quote is None
        assert span.quote_sha256 == sha256_hex(expected_slice)

    assert chunk_text("doc:empty", "") == ()
    with pytest.raises(ValueError):
        chunk_text("", "hello")
    with pytest.raises(ValueError):
        chunk_text("doc:x", "hello", chunk_size=0)
    with pytest.raises(ValueError):
        chunk_text("doc:x", "hello", chunk_size=10, overlap=-1)
    with pytest.raises(ValueError):
        chunk_text("doc:x", "hello", chunk_size=10, overlap=10)


def test_span_for_substring_and_occurrences() -> None:
    """``span_for_substring`` anchors exact occurrences and supports quote stripping."""
    block = "alpha beta gamma beta delta"
    first = span_for_substring("doc:1", "blk:0", block, "beta")
    second = span_for_substring("doc:1", "blk:0", block, "beta", occurrence=1, include_quote=False)
    assert (first.char_start, first.char_end) == (6, 10)
    assert first.quote == "beta"
    assert first.quote_sha256 == sha256_hex("beta")
    assert (second.char_start, second.char_end) == (17, 21)
    assert second.quote is None
    assert second.quote_sha256 == sha256_hex("beta")

    with pytest.raises(ValueError):
        span_for_substring("doc:1", "blk:0", block, "beta", occurrence=2)


def test_document_ingestor_happy_repair_and_fail_loudly(tmp_path: Path) -> None:
    """``DocumentIngestor`` handles clean ingestion, single-shot repair, and rejection failure."""
    with _init_repo(tmp_path) as repo:
        ingestor = DocumentIngestor(repo)
        doc_text = "Paragraph one about Alice.\n\nParagraph two about Bob."
        report = ingestor.ingest_document_chunks(
            "doc:alpha",
            "v1",
            doc_text,
            reveal_ordinal=1,
            reveal_char_end=100,
            authority="published",
            effective_from="2021-01-01",
            chunk_size=30,
            overlap=5,
        )
        assert report.chunk_count == 2
        assert report.accepted_count == 3
        assert report.rejected_ops == ()
        assert report.doc_version_key == document_version_key("doc:alpha", "v1")
        assert len(report.mention_ids) == 2

        state = project_state(repo)
        assert state.documents["doc:alpha"]["version"] == "v1"
        assert set(report.mention_ids).issubset(set(state.mentions.keys()))
        assert run_doctor(repo).ok

        # Un-repaired invalid batch must fail loudly without committing.
        bad_op = GraphOp(
            op_kind=OpKind.ADD_ENTITY,
            scope_id="scope:main",
            target_id="ent_bad",
            payload={"entity_id": "ent_bad", "entity_type": "NOT_IN_ONTOLOGY"},
        )
        with pytest.raises(IngestionRejectedError) as exc_info:
            ingestor.ingest_document_chunks(
                "doc:beta",
                "v1",
                "Body for beta.",
                reveal_ordinal=2,
                extra_ops=(bad_op,),
            )
        assert len(exc_info.value.rejections) == 1
        assert "doc:beta" not in project_state(repo).documents

        # Repair callback returning still-invalid ops must still fail loudly.
        with pytest.raises(IngestionRejectedError) as exc_still_bad:
            ingestor.ingest_document_chunks(
                "doc:gamma",
                "v1",
                "Body for gamma.",
                reveal_ordinal=2,
                extra_ops=(bad_op,),
                repair_fn=lambda b, _r: b,
            )
        assert len(exc_still_bad.value.prior_rejections) == 1
        assert len(exc_still_bad.value.rejections) == 1

        # Single repair retry surfaces initial rejections while committing repaired batch.
        def _repair_once(
            batch: tuple[GraphOp | Mapping[str, Any], ...],
            rejections: tuple[dict[str, Any], ...],
        ) -> list[GraphOp | Mapping[str, Any]]:
            assert len(rejections) == 1
            fixed: list[GraphOp | Mapping[str, Any]] = []
            for item in batch:
                if isinstance(item, GraphOp) and item.target_id == "ent_bad":
                    fixed.append(ops.add_entity("ent_good", "PERSON"))
                else:
                    fixed.append(item)
            return fixed

        repaired_report = ingestor.ingest_document_chunks(
            "doc:beta",
            "v1",
            "Body for beta.",
            reveal_ordinal=2,
            extra_ops=(bad_op,),
            repair_fn=_repair_once,
            include_quote=False,
        )
        assert len(repaired_report.rejected_ops) == 1
        assert repaired_report.accepted_count == 3
        state2 = project_state(repo)
        assert "doc:beta" in state2.documents
        assert "ent_good" in state2.entities
        for mid in repaired_report.mention_ids:
            assert "quote" not in state2.mentions[mid]["source_span"]


def test_qcce_ir_horizon_local_closure_and_tms_tiers(tmp_path: Path) -> None:
    """QCCE enforces horizon isolation, valid-time modes, and JTMS INVALIDATED vs NEEDS_REVIEW."""
    with _init_repo(tmp_path, "qcce.sqlite") as repo:
        span_a = span_for_substring(
            "doc:1", "blk:0", "Alice works at Acme.", "Alice works at Acme."
        )
        span_b = span_for_substring("doc:1", "blk:1", "Acme is in Berlin.", "Acme is in Berlin.")
        span_c = span_for_substring("doc:1", "blk:2", "Bob supports Alice.", "Bob supports Alice.")
        span_future = span_for_substring(
            "doc:1", "blk:3", "Future secret about Carol.", "Future secret about Carol."
        )

        # Commit 1 (reveal_ordinal=1, char_end=50): entities, aliases, and assertions.
        c1_ops = [
            ops.register_document(
                "doc:1", "v1", authority="published", effective_from="2020-01-01"
            ),
            ops.add_entity("ent_alice", "PERSON"),
            ops.add_name("ent_alice", "Alice", name_kind="canonical"),
            ops.add_entity("ent_acme", "ORGANIZATION"),
            ops.add_name("ent_acme", "Acme Corp", name_kind="canonical"),
            ops.add_entity("ent_bob", "PERSON"),
            ops.add_name("ent_bob", "Bob", name_kind="canonical"),
            ops.add_assertion(
                "ent_alice",
                "WORKS_AT",
                "ent_acme",
                assertion_id="asrt_work",
                effective_from="2020-01-01",
                effective_to="2022-01-01",
                evidence=span_a,
            ),
            ops.add_assertion(
                "ent_acme",
                "LOCATED_IN",
                "Berlin",
                assertion_id="asrt_loc",
                evidence=span_b,
            ),
            ops.add_assertion(
                "ent_bob",
                "MENTORS",
                "ent_alice",
                assertion_id="asrt_premise",
                evidence=span_c,
            ),
            ops.add_assertion(
                "ent_alice",
                "DERIVES_HARD",
                "Grant",
                assertion_id="asrt_hard_dep",
                evidence=span_a,
                premise_refs=(
                    JustificationRef(
                        premise_kind=PremiseKind.ASSERTION,
                        premise_id="asrt_premise",
                        relation=JustificationRelation.DEPENDS_ON,
                    ),
                ),
            ),
            ops.add_assertion(
                "ent_alice",
                "SUGGESTS_SOFT",
                "Promotion",
                assertion_id="asrt_soft_sup",
                evidence=span_a,
                premise_refs=(
                    JustificationRef(
                        premise_kind=PremiseKind.ASSERTION,
                        premise_id="asrt_premise",
                        relation=JustificationRelation.SUPPORTS,
                    ),
                ),
            ),
        ]
        assert repo.stage_ops(c1_ops).ok
        c1 = repo.commit(message="c1", reveal_ordinal=1, reveal_char_end=50)

        # Commit 2 (reveal_ordinal=2, char_end=120): retract premise + add future entity Carol.
        c2_ops = [
            ops.transition_assertion(
                "asrt_premise",
                "RETRACTED",
                reason="retracted premise",
                evidence=ops.make_source_span(
                    "doc:1", "blk:2", 55, 80, quote="Retraction note at 55..80."
                ),
            ),
            ops.add_entity("ent_carol", "PERSON"),
            ops.add_name("ent_carol", "Carol", name_kind="canonical"),
            ops.add_assertion(
                "ent_carol",
                "KNOWS",
                "ent_alice",
                assertion_id="asrt_future",
                evidence=ops.make_source_span("doc:1", "blk:3", 90, 120, quote=span_future.quote),
            ),
        ]
        assert repo.stage_ops(c2_ops).ok
        c2 = repo.commit(message="c2", reveal_ordinal=2, reveal_char_end=120)

        # 1. Rule IR blocks post-horizon entities and extracts YYYY-MM-DD as_of.
        ir_h1 = compile_rule_ir(
            "Where did Alice and Carol work on 2021-06-01?",
            repo,
            max_reveal_ordinal=1,
        )
        assert ir_h1.seed_entities == ("ent_alice",)
        assert ir_h1.as_of == "2021-06-01"

        # Buggy seed_fallback returning post-horizon entity must be filtered out.
        ir_fallback = compile_rule_ir(
            "Unknown person query",
            repo,
            max_reveal_ordinal=1,
            seed_fallback=lambda _q, _v: ["ent_carol", "ent_bob"],
        )
        assert ir_fallback.seed_entities == ("ent_bob",)

        # 2. At reveal_ordinal=1, asrt_premise is active so derived assertions are kept.
        bundle_h1 = build_closure_bundle(repo, ir_h1)
        assert "asrt_work" in bundle_h1.assertion_ids()
        assert "asrt_loc" in bundle_h1.assertion_ids()
        assert "asrt_hard_dep" in bundle_h1.assertion_ids()
        assert "asrt_soft_sup" in bundle_h1.assertion_ids()
        assert "asrt_future" not in bundle_h1.assertion_ids()

        # 3. At reveal_ordinal=2 with max_char_end=60, retraction at char_end=80 is hidden!
        ir_char60 = compile_rule_ir(
            "What about Alice on 2021-06-01?",
            repo,
            max_reveal_ordinal=2,
            max_char_end=60,
        )
        bundle_char60 = build_closure_bundle(repo, ir_char60)
        assert "asrt_hard_dep" in bundle_char60.assertion_ids()
        assert "asrt_future" not in bundle_char60.assertion_ids()

        # 4. At full horizon (ordinal=2), asrt_premise is RETRACTED -> asrt_hard_dep excluded,
        #    asrt_soft_sup flagged with needs_review=True!
        ir_h2 = compile_rule_ir("What about Alice on 2021-06-01?", repo, max_reveal_ordinal=2)
        bundle_h2 = build_closure_bundle(repo, ir_h2)
        assert "asrt_premise" not in bundle_h2.assertion_ids()
        assert "asrt_hard_dep" not in bundle_h2.assertion_ids()
        assert "asrt_hard_dep" in bundle_h2.superseded_ids
        assert "asrt_soft_sup" in bundle_h2.assertion_ids()
        assert "asrt_soft_sup" in bundle_h2.review_flagged_ids
        soft_item = next(i for i in bundle_h2.items if i.assertion_id == "asrt_soft_sup")
        assert soft_item.needs_review is True

        # Excluding review-flagged items removes asrt_soft_sup.
        bundle_clean = build_closure_bundle(repo, ir_h2, include_review_flagged=False)
        assert "asrt_soft_sup" not in bundle_clean.assertion_ids()

        # Deterministic ordering & quote-free prompt context.
        assert list(bundle_h2.items) == sorted(
            bundle_h2.items, key=lambda it: (it.reveal_ordinal, it.commit_id, it.assertion_id)
        )
        prompt_ctx = bundle_h2.to_prompt_context(include_quotes=False)
        assert "Alice works at Acme." not in prompt_ctx

        # 5. Valid-time AS_OF vs INTERVAL_SOFT at 2023-01-01 (after effective_to=2022-01-01).
        ir_strict = compile_rule_ir("Alice on 2023-01-01", repo, mode=QueryMode.AS_OF)
        bundle_strict = build_closure_bundle(repo, ir_strict)
        assert "asrt_work" not in bundle_strict.assertion_ids()

        ir_soft = compile_rule_ir("Alice on 2023-01-01", repo, mode=QueryMode.INTERVAL_SOFT)
        bundle_soft = build_closure_bundle(repo, ir_soft)
        assert "asrt_work" in bundle_soft.assertion_ids()

        # 6. VERSION_DIFF mode computes GraphDiff across revisions.
        ir_diff = compile_rule_ir(
            "What changed for Alice?",
            repo,
            mode=QueryMode.VERSION_DIFF,
            diff_revs=(c1.commit_id, c2.commit_id),
        )
        bundle_diff = build_closure_bundle(repo, ir_diff)
        assert bundle_diff.diff is not None
        assert "ent_carol" in bundle_diff.diff.added_entities
        assert "asrt_premise" in bundle_diff.diff.transitioned_assertions


def test_qcce_document_retraction_tms_impact(tmp_path: Path) -> None:
    """Visible ``RETRACT_DOCUMENT`` excludes hard-dependent assertions and flags soft ones."""
    with _init_repo(tmp_path, "qcce_doc_tms.sqlite") as repo:
        ev = ops.make_source_span("doc:src", "blk:0", 0, 20, quote="Claim grounded in v1")
        assert repo.stage_ops(
            [
                ops.register_document("doc:src", "v1", authority="published"),
                ops.add_entity("ent_x", "CONCEPT"),
                ops.add_name("ent_x", "Alpha Concept", name_kind="canonical"),
                ops.add_assertion(
                    "ent_x",
                    "STATES",
                    "val1",
                    assertion_id="asrt_doc_hard",
                    evidence=ev,
                    premise_refs=(
                        JustificationRef(
                            premise_kind=PremiseKind.DOCUMENT_VERSION,
                            premise_id=document_version_key("doc:src", "v1"),
                            relation=JustificationRelation.DEPENDS_ON,
                        ),
                    ),
                ),
                ops.add_assertion(
                    "ent_x",
                    "SUGGESTS",
                    "val2",
                    assertion_id="asrt_doc_soft",
                    evidence=ev,
                    premise_refs=(
                        JustificationRef(
                            premise_kind=PremiseKind.DOCUMENT_VERSION,
                            premise_id=document_version_key("doc:src", "v1"),
                            relation=JustificationRelation.SUPPORTS,
                        ),
                    ),
                ),
            ]
        ).ok
        repo.commit(message="init", reveal_ordinal=1)

        assert repo.stage_ops([ops.retract_document("doc:src", "v1", reason="withdrawn")]).ok
        repo.commit(message="retract", reveal_ordinal=2)

        ir = compile_rule_ir("Tell me about Alpha Concept", repo)
        bundle = build_closure_bundle(repo, ir)
        assert "asrt_doc_hard" not in bundle.assertion_ids()
        assert "asrt_doc_hard" in bundle.superseded_ids
        assert "asrt_doc_soft" in bundle.assertion_ids()
        assert "asrt_doc_soft" in bundle.review_flagged_ids


class _FakeChatClient:
    """Deterministic offline fake implementing ``LlmChatCallable``."""

    def __init__(self, responses: Sequence[str]) -> None:
        self._responses = list(responses)
        self.recorded_messages: list[list[dict[str, str]]] = []

    def __call__(
        self,
        messages: Sequence[Mapping[str, str]],
        *,
        max_tokens: int,
        reasoning_effort: str | None = None,
    ) -> ChatResponse:
        del max_tokens, reasoning_effort
        self.recorded_messages.append([dict(m) for m in messages])
        idx = min(len(self.recorded_messages) - 1, len(self._responses) - 1)
        return ChatResponse(
            content=self._responses[idx],
            prompt_tokens=10,
            completion_tokens=5,
            model_id="fake-model",
            provider="fake",
        )


def test_qcce_pipeline_zero_llm_and_single_repair(tmp_path: Path) -> None:
    """``QccePipeline.run`` supports 0-LLM mode, strict JSON, 1 repair retry, and safe failure."""
    with _init_repo(tmp_path, "pipeline.sqlite") as repo:
        secret_quote = "Verbatim secret quote that must stay private."
        span = ops.make_source_span("doc:p", "blk:0", 0, len(secret_quote), quote=secret_quote)
        assert repo.stage_ops(
            [
                ops.add_entity("ent_ada", "PERSON"),
                ops.add_name("ent_ada", "Ada", name_kind="canonical"),
                ops.add_assertion(
                    "ent_ada",
                    "INVENTED",
                    "Analytical Engine Notes",
                    assertion_id="asrt_ada_1",
                    evidence=span,
                ),
            ]
        ).ok
        repo.commit(message="ada", reveal_ordinal=1)

        pipeline = QccePipeline(repo)

        # 1. Zero-LLM deterministic mode.
        zero_res = pipeline.run("What did Ada invent?")
        assert zero_res.used_llm_calls == 0
        assert zero_res.repaired is False
        assert zero_res.schema_valid is True
        assert isinstance(zero_res.bundle, EvidenceBundle)
        assert zero_res.cited_assertion_ids == ("asrt_ada_1",)
        assert "asrt_ada_1" in zero_res.answer

        # 2. Valid single-shot JSON synthesis; prompt omits verbatim quote by default.
        valid_client = _FakeChatClient(
            ['{"answer": "Ada wrote Analytical Engine Notes.", "citations": ["asrt_ada_1"]}']
        )
        ok_res = pipeline.run("What did Ada invent?", chat_client=valid_client)
        assert ok_res.used_llm_calls == 1
        assert ok_res.repaired is False
        assert ok_res.schema_valid is True
        assert ok_res.cited_assertion_ids == ("asrt_ada_1",)
        assert ok_res.prompt_tokens == 10
        assert ok_res.completion_tokens == 5
        assert secret_quote not in valid_client.recorded_messages[0][1]["content"]

        # 3. Malformed JSON on call 1 triggers exactly 1 repair retry and succeeds.
        malformed_client = _FakeChatClient(
            [
                "not valid json at all",
                '```json\n{"answer": "Grounded after repair.", "citations": ["asrt_ada_1"]}\n```',
            ]
        )
        rep_res = pipeline.run("What did Ada invent?", chat_client=malformed_client)
        assert rep_res.used_llm_calls == 2
        assert rep_res.repaired is True
        assert rep_res.schema_valid is True
        assert rep_res.cited_assertion_ids == ("asrt_ada_1",)

        # 4. Unknown citation ID triggers 1 repair, then fails schema_valid=False without leak.
        bad_cite_client = _FakeChatClient(
            [
                '{"answer": "Hallucinated.", "citations": ["asrt_nonexistent"]}',
                '{"answer": "Still hallucinated.", "citations": ["asrt_post_horizon"]}',
            ]
        )
        fail_res = pipeline.run("What did Ada invent?", chat_client=bad_cite_client)
        assert fail_res.used_llm_calls == 2
        assert fail_res.repaired is True
        assert fail_res.schema_valid is False
        assert fail_res.cited_assertion_ids == ()
        assert fail_res.answer == ""

        # 5. allow_repair=False skips repair turn and returns schema_valid=False on call 1.
        no_repair_client = _FakeChatClient(['{"answer": "Bad", "citations": ["bad_id"]}'])
        no_rep_res = pipeline.run(
            "What did Ada invent?",
            chat_client=no_repair_client,
            allow_repair=False,
        )
        assert no_rep_res.used_llm_calls == 1
        assert no_rep_res.repaired is False
        assert no_rep_res.schema_valid is False
        assert no_rep_res.cited_assertion_ids == ()


def test_qcce_cjk_seed_matching_no_seed_closure_and_causal_impact(tmp_path: Path) -> None:
    """QCCE matches CJK names, handles seedless closure, and expands causal TMS chains."""
    with _init_repo(tmp_path, "qcce_causal.sqlite") as repo:
        ev = ops.make_source_span("doc:cjk", "blk:0", 0, 12, quote="张三在实验室工作。")
        assert repo.stage_ops(
            [
                ops.add_entity("ent_zs", "PERSON"),
                ops.add_name("ent_zs", "张三", name_kind="canonical"),
                ops.add_entity("ent_other", "ORGANIZATION"),
                ops.add_assertion(
                    "ent_zs",
                    "WORKS_AT",
                    "LabA",
                    assertion_id="asrt_zs_1",
                    evidence=ev,
                ),
                ops.add_assertion(
                    "ent_other",
                    "DERIVED_FROM",
                    "Outcome",
                    assertion_id="asrt_causal_2",
                    evidence=ev,
                    premise_refs=(
                        JustificationRef(
                            premise_kind=PremiseKind.ASSERTION,
                            premise_id="asrt_zs_1",
                            relation=JustificationRelation.DEPENDS_ON,
                        ),
                    ),
                ),
            ]
        ).ok
        repo.commit(message="cjk", reveal_ordinal=1)

        ir_cjk = compile_rule_ir("张三在哪里工作?", repo)
        assert ir_cjk.seed_entities == ("ent_zs",)

        ir_causal = compile_rule_ir("张三在哪里工作?", repo, hops=1, mode=QueryMode.CAUSAL_IMPACT)
        bundle_causal = build_closure_bundle(repo, ir_causal)
        assert set(bundle_causal.assertion_ids()) == {"asrt_zs_1", "asrt_causal_2"}

        ir_unseeded = compile_rule_ir("General overview question", repo)
        assert ir_unseeded.seed_entities == ()
        bundle_all = build_closure_bundle(repo, ir_unseeded)
        assert set(bundle_all.assertion_ids()) == {"asrt_zs_1", "asrt_causal_2"}
