# SPDX-License-Identifier: Apache-2.0
"""Tests for Track 3 retriever index hooks and horizon-safe seed filtering."""

from __future__ import annotations

from collections.abc import Sequence
from pathlib import Path

import pytest

from kvcs_core import (
    GENERIC_PROFILE,
    CommitRecord,
    DocumentIngestor,
    HorizonFilteredRetriever,
    IndexableRecord,
    InMemoryLexicalRetriever,
    KvcsRepository,
    OpKind,
    QccePipeline,
    RetrieverIndexHook,
    SeedCandidate,
    chunk_text,
    clear_projection_cache,
    compile_rule_ir,
    document_version_key,
    extract_indexable_records,
    ops,
    project_view,
    span_for_substring,
    to_source_span,
)


def _init_repo(tmp_path: Path, name: str = "retrieval.sqlite") -> KvcsRepository:
    clear_projection_cache()
    return KvcsRepository.init(
        tmp_path / name,
        work_id="retrieval-test",
        edition_key="retrieval-ed",
        profile=GENERIC_PROFILE,
    )


class _LeakyMockRetriever:
    """Purposefully leaky external retriever returning out-of-horizon candidates."""

    def __init__(self, candidates: Sequence[SeedCandidate]) -> None:
        self._candidates = tuple(candidates)
        self.commit_calls: list[tuple[str, int]] = []
        self.retract_calls: list[str] = []

    def on_commit(
        self,
        *,
        commit: CommitRecord,
        records: Sequence[IndexableRecord],
    ) -> None:
        self.commit_calls.append((commit.commit_id, len(records)))

    def on_retract(
        self,
        *,
        repo_id: str,
        doc_id: str,
        version: str,
        version_key: str,
    ) -> int:
        _ = repo_id, doc_id, version
        self.retract_calls.append(version_key)
        # Purposefully leaks by returning 0 and ignoring retractions in search().
        return 0

    def search(
        self,
        query: str,
        *,
        top_k: int = 8,
        scope_id: str | None = None,
    ) -> Sequence[SeedCandidate]:
        _ = query, top_k, scope_id
        return self._candidates


def test_extract_indexable_records_and_hook_lifecycle(tmp_path: Path) -> None:
    """``register_index_hook`` indexes committed ops and purges on both retraction paths."""
    lexical = InMemoryLexicalRetriever()
    assert isinstance(lexical, RetrieverIndexHook)

    with _init_repo(tmp_path, "hooks.sqlite") as repo:
        repo.register_index_hook(lexical)

        doc1_text = "Aurora telescope uses a sapphire mirror array."
        span1 = span_for_substring("doc:1", "blk:0", doc1_text, doc1_text)
        assert repo.stage_ops(
            [
                ops.register_document(
                    "doc:1",
                    "v1",
                    authority="published",
                    metadata={"title": "Observatory Notes"},
                    evidence=span1,
                ),
                ops.add_entity("ent_aurora", "OBJECT"),
                ops.add_name("ent_aurora", "Aurora Scope", name_kind="canonical", evidence=span1),
                ops.add_mention(
                    span1,
                    "sapphire mirror array",
                    "term",
                    entity_id="ent_aurora",
                ),
                ops.set_entity_state(
                    "ent_aurora",
                    "calibration",
                    "aligned",
                    evidence=span1,
                ),
                ops.add_assertion(
                    "ent_aurora",
                    "EQUIPPED_WITH",
                    "sapphire mirror",
                    assertion_id="asrt_mirror",
                    evidence=span1,
                ),
            ]
        ).ok
        c1 = repo.commit(message="ingest doc1", reveal_ordinal=1, reveal_char_end=len(doc1_text))
        assert c1.op_count == 6
        # ADD_ENTITY produces no record; the 5 text-bearing ops produce 5 records.
        assert len(lexical) == 5

        hits = lexical.search("sapphire mirror calibration", top_k=5)
        assert hits
        assert any("ent_aurora" in h.entity_ids for h in hits)

        # Direct RETRACT_DOCUMENT commit triggers hook.on_retract() automatically.
        assert repo.stage_ops(
            [ops.retract_document("doc:1", "v1", reason="superseded by audit")]
        ).ok
        repo.commit(message="direct retract", reveal_ordinal=2)
        assert len(lexical) == 0
        assert lexical.search("sapphire mirror") == ()

        # Ingest doc:2@v1 and doc:2@v2, then retract v1 via retract_document_with_purge.
        doc2_v1 = "Boreal sensor monitors permafrost drift."
        doc2_v2 = "Boreal sensor monitors coastal salinity."
        span2_v1 = span_for_substring("doc:2", "blk:0", doc2_v1, doc2_v1)
        span2_v2 = span_for_substring("doc:2", "blk:0", doc2_v2, doc2_v2)
        assert repo.stage_ops(
            [
                ops.register_document("doc:2", "v1", authority="draft", evidence=span2_v1),
                ops.add_entity("ent_boreal", "OBJECT"),
                ops.add_assertion(
                    "ent_boreal",
                    "CITES",
                    "doc:2",
                    assertion_id="asrt_b1",
                    object_version="v1",
                    evidence=span2_v1,
                ),
            ]
        ).ok
        repo.commit(message="doc2 v1", reveal_ordinal=3)
        assert repo.stage_ops(
            [
                ops.register_document("doc:2", "v2", authority="published", evidence=span2_v2),
                ops.add_assertion(
                    "ent_boreal",
                    "MEASURES",
                    "coastal salinity",
                    assertion_id="asrt_b2",
                    evidence=span2_v2,
                ),
            ]
        ).ok
        repo.commit(message="doc2 v2", reveal_ordinal=4)
        assert len(lexical) == 4

        purge_res = repo.retract_document_with_purge(
            doc_id="doc:2",
            version="v1",
            reason="draft removed",
            reveal_ordinal=5,
            content_removed=False,
        )
        assert purge_res["version_key"] == document_version_key("doc:2", "v1")
        assert purge_res["purges"] == []
        assert purge_res["index_purges"] == 2
        assert len(lexical) == 2

        purge_res_v2 = repo.retract_document_with_purge(
            doc_id="doc:2",
            version="v2",
            reason="full takedown",
            reveal_ordinal=6,
            content_removed=True,
        )
        assert purge_res_v2["index_purges"] == 2
        assert len(lexical) == 0


def test_backfill_index_hook_and_correct_commit_extraction(tmp_path: Path) -> None:
    """``backfill_index_hook`` replays DAG commits and ``CORRECT_COMMIT`` replacements."""
    with _init_repo(tmp_path, "backfill.sqlite") as repo:
        body = "Zephyr turbine runs at 400 RPM."
        span = span_for_substring("doc:z", "blk:0", body, body)
        assert repo.stage_ops(
            [
                ops.register_document("doc:z", "v1", authority="published", evidence=span),
                ops.add_entity("ent_z", "OBJECT"),
                ops.add_assertion(
                    "ent_z",
                    "RUNS_AT",
                    "400 RPM",
                    assertion_id="asrt_z1",
                    evidence=span,
                ),
            ]
        ).ok
        c1 = repo.commit(message="c1", reveal_ordinal=1, reveal_char_end=len(body))

        op_rows = repo.conn.execute(
            "SELECT op_id, op_kind, target_id, payload_json, evidence_json "
            "FROM commit_ops WHERE commit_id = ?",
            (c1.commit_id,),
        ).fetchall()
        asrt_op_id = next(str(r["op_id"]) for r in op_rows if r["op_kind"] == OpKind.ADD_ASSERTION)

        new_span = ops.make_source_span(
            "doc:z", "blk:0", 0, len(body), quote="Zephyr turbine runs at 600 RPM."
        )
        assert repo.stage_ops(
            [
                ops.correct_commit(
                    c1.commit_id,
                    asrt_op_id,
                    [
                        ops.add_assertion(
                            "ent_z",
                            "RUNS_AT",
                            "600 RPM",
                            assertion_id="asrt_z2",
                            evidence=new_span,
                        )
                    ],
                    reason="updated speed reading",
                    evidence=new_span,
                )
            ]
        ).ok
        repo.commit(message="c2 correct", reveal_ordinal=2, reveal_char_end=len(body))

        replayed = InMemoryLexicalRetriever()
        count = repo.backfill_index_hook(replayed)
        assert count == 3
        filtered = HorizonFilteredRetriever(replayed, repo)
        candidates = filtered.search_candidates("400 RPM turbine", max_reveal_ordinal=2)
        # Superseded op_id is filtered out; only non-superseded matches survive.
        assert all(c.op_id != asrt_op_id for c in candidates)
        assert filtered.search_entities("600 RPM", max_reveal_ordinal=2) == ("ent_z",)


def test_horizon_filtered_retriever_blocks_leaky_mock_before_qcce(tmp_path: Path) -> None:
    """``HorizonFilteredRetriever`` blocks future, char-cutoff, unmerged, and retracted leaks."""
    with _init_repo(tmp_path, "leaky.sqlite") as repo:
        early_quote = "Cobalt alloy holds superconducting state."
        late_quote = "Secret override code triggers at char 95."
        span_early = ops.make_source_span("doc:m", "blk:0", 0, 40, quote=early_quote)
        span_late = ops.make_source_span("doc:m", "blk:1", 60, 95, quote=late_quote)

        # Commit 1 (reveal_ordinal=1, char_end=100): valid visible entity + late-char assertion.
        assert repo.stage_ops(
            [
                ops.open_scope("scope:sub", "hypothesis", title="Sub Scope"),
                ops.register_document(
                    "doc:m",
                    "v1",
                    authority="published",
                    effective_from="2020-01-01",
                    effective_to="2024-01-01",
                ),
                ops.add_entity("ent_cobalt", "OBJECT"),
                ops.add_name("ent_cobalt", "Alpha Material", name_kind="canonical"),
                ops.add_assertion(
                    "ent_cobalt",
                    "EXHIBITS",
                    "superconducting state",
                    assertion_id="asrt_early",
                    effective_from="2020-01-01",
                    effective_to="2024-01-01",
                    evidence=span_early,
                ),
                ops.add_assertion(
                    "ent_cobalt",
                    "HAS_OVERRIDE",
                    "secret override code",
                    assertion_id="asrt_late_char",
                    evidence=span_late,
                ),
                ops.add_entity("ent_sub", "OBJECT", scope_id="scope:sub"),
                ops.add_assertion(
                    "ent_sub",
                    "IN_SCOPE",
                    "subscope sample",
                    assertion_id="asrt_sub",
                    scope_id="scope:sub",
                    evidence=span_early,
                ),
            ]
        ).ok
        c1 = repo.commit(message="c1 main", reveal_ordinal=1, reveal_char_end=100)

        # Branch commit (unmerged) at reveal_ordinal=1.
        repo.create_branch("feature/secret", from_rev=c1.commit_id)
        assert repo.stage_ops(
            [
                ops.add_entity("ent_branch", "OBJECT"),
                ops.add_assertion(
                    "ent_branch",
                    "STATUS",
                    "unmerged branch leak",
                    assertion_id="asrt_branch",
                    evidence=span_early,
                ),
            ],
            branch_name="feature/secret",
        ).ok
        c_branch = repo.commit(
            message="branch leak",
            reveal_ordinal=1,
            reveal_char_end=100,
            branch_name="feature/secret",
        )

        # Retracted document at reveal_ordinal=1 on main.
        retracted_quote = "Retracted cobalt anomaly report."
        span_ret = ops.make_source_span("doc:ret", "blk:0", 0, 32, quote=retracted_quote)
        assert repo.stage_ops(
            [
                ops.register_document("doc:ret", "v1", authority="draft", evidence=span_ret),
                ops.add_entity("ent_ret", "OBJECT"),
                ops.add_assertion(
                    "ent_ret",
                    "NOTES",
                    "anomaly report",
                    assertion_id="asrt_ret",
                    object_version="v1",
                    evidence=span_ret,
                ),
            ]
        ).ok
        c_ret = repo.commit(message="retracted doc", reveal_ordinal=1, reveal_char_end=100)
        repo.retract_document_with_purge(
            doc_id="doc:ret",
            version="v1",
            reason="withdrawn",
            reveal_ordinal=1,
            reveal_char_end=100,
        )

        # Future ordinal commit at reveal_ordinal=2 on main.
        future_quote = "Future revelation about titanium."
        span_fut = ops.make_source_span("doc:m", "blk:2", 100, 140, quote=future_quote)
        assert repo.stage_ops(
            [
                ops.add_entity("ent_future", "OBJECT"),
                ops.add_assertion(
                    "ent_future",
                    "DISCOVERED",
                    "titanium core",
                    assertion_id="asrt_future",
                    evidence=span_fut,
                ),
            ]
        ).ok
        c_future = repo.commit(message="c2 future", reveal_ordinal=2, reveal_char_end=140)

        # Fetch actual op_ids for c1 assertions to test op-level provenance checks.
        c1_ops = repo.conn.execute(
            "SELECT op_id, target_id FROM commit_ops WHERE commit_id = ?",
            (c1.commit_id,),
        ).fetchall()
        op_by_target = {str(r["target_id"]): str(r["op_id"]) for r in c1_ops}

        leaky_candidates = [
            SeedCandidate(
                entity_ids=("ent_future",),
                doc_id="doc:m",
                version_key=None,
                score=0.99,
                commit_id=c_future.commit_id,
                reveal_ordinal=2,
                reveal_char_end=140,
                scope_id="scope:main",
            ),
            SeedCandidate(
                entity_ids=("ent_cobalt",),
                doc_id="doc:m",
                version_key=None,
                score=0.95,
                op_id=op_by_target["asrt_late_char"],
                commit_id=c1.commit_id,
                reveal_ordinal=1,
                reveal_char_end=95,
                scope_id="scope:main",
            ),
            SeedCandidate(
                entity_ids=("ent_branch",),
                doc_id="doc:m",
                version_key=None,
                score=0.94,
                commit_id=c_branch.commit_id,
                reveal_ordinal=1,
                reveal_char_end=40,
                scope_id="scope:main",
            ),
            SeedCandidate(
                entity_ids=("ent_ret",),
                doc_id="doc:ret",
                version_key=document_version_key("doc:ret", "v1"),
                score=0.93,
                commit_id=c_ret.commit_id,
                reveal_ordinal=1,
                reveal_char_end=32,
                scope_id="scope:main",
            ),
            SeedCandidate(
                entity_ids=("ent_sub",),
                doc_id="doc:m",
                version_key=None,
                score=0.92,
                op_id=op_by_target["asrt_sub"],
                commit_id=c1.commit_id,
                reveal_ordinal=1,
                reveal_char_end=40,
                scope_id="scope:sub",
            ),
            SeedCandidate(
                entity_ids=("ent_ghost",),
                doc_id="doc:m",
                version_key=None,
                score=0.91,
                commit_id=None,
                reveal_ordinal=1,
                reveal_char_end=20,
                scope_id="scope:main",
            ),
            SeedCandidate(
                entity_ids=("ent_cobalt", "ent_future"),
                doc_id="doc:m",
                version_key=document_version_key("doc:m", "v1"),
                score=0.80,
                op_id=op_by_target["asrt_early"],
                commit_id=c1.commit_id,
                reveal_ordinal=1,
                reveal_char_end=40,
                scope_id="scope:main",
            ),
        ]

        mock_hook = _LeakyMockRetriever(leaky_candidates)
        filtered = HorizonFilteredRetriever(mock_hook, repo)

        surviving = filtered.search_candidates(
            "superconducting state",
            max_reveal_ordinal=1,
            max_char_end=50,
            as_of="2022-06-01",
            scope_id="scope:main",
        )
        assert len(surviving) == 1
        assert surviving[0].entity_ids == ("ent_cobalt",)

        # Outside as_of window (2025-01-01 >= 2024-01-01), even the early candidate is filtered.
        assert (
            filtered.search_candidates(
                "superconducting state",
                max_reveal_ordinal=1,
                max_char_end=50,
                as_of="2025-01-01",
                scope_id="scope:main",
            )
            == ()
        )

        # Through QccePipeline.run(), leaky candidates never enter QueryIR or EvidenceBundle.
        pipeline = QccePipeline(repo)
        res = pipeline.run(
            "Which sample holds superconducting state on 2022-06-01?",
            max_reveal_ordinal=1,
            max_char_end=50,
            scope_id="scope:main",
            seed_fallback=filtered.as_seed_fallback(
                repo,
                max_char_end=50,
                scope_id="scope:main",
            ),
        )
        assert res.cited_assertion_ids == ("asrt_early",)
        assert "asrt_late_char" not in res.cited_assertion_ids
        assert "asrt_future" not in res.cited_assertion_ids
        assert "asrt_branch" not in res.cited_assertion_ids
        assert "asrt_ret" not in res.cited_assertion_ids
        assert "asrt_sub" not in res.cited_assertion_ids


def test_e2e_document_ingestor_lexical_retriever_and_qcce_seed_fallback(tmp_path: Path) -> None:
    """``DocumentIngestor`` -> ``InMemoryLexicalRetriever`` -> ``QccePipeline.run`` E2E."""
    lexical = InMemoryLexicalRetriever()
    with _init_repo(tmp_path, "e2e.sqlite") as repo:
        repo.register_index_hook(lexical)
        ingestor = DocumentIngestor(repo)

        doc_v1 = (
            "The vessel relies on a cryogenic lattice to stabilize magnetic containment.\n\n"
            "Secondary coils route coolant through titanium manifolds."
        )
        chunk0 = chunk_text("doc:reactor", doc_v1)[0]
        mention_id_0 = GENERIC_PROFILE.mention_id(
            to_source_span(chunk0), default_doc_id="doc:reactor"
        )
        report_v1 = ingestor.ingest_document_chunks(
            "doc:reactor",
            "v1",
            doc_v1,
            reveal_ordinal=1,
            reveal_char_end=len(doc_v1),
            authority="published",
            extra_ops=(
                ops.add_entity("ent_774", "OBJECT"),
                ops.add_name("ent_774", "Project Helios", name_kind="canonical"),
                ops.bind_mention(mention_id_0, "ent_774"),
                ops.add_assertion(
                    "ent_774",
                    "STABILIZED_BY",
                    "magnetic containment",
                    assertion_id="asrt_cryo",
                    mention_ids=(mention_id_0,),
                    evidence=span_for_substring(
                        "doc:reactor",
                        "blk:0",
                        doc_v1,
                        "The vessel relies on a cryogenic lattice to stabilize "
                        "magnetic containment.",
                    ),
                ),
            ),
        )
        assert report_v1.rejected_ops == ()

        # Ingest a post-horizon document sharing keywords at reveal_ordinal=2.
        doc_v2 = "An experimental cryogenic lattice failed during overload testing."
        ingestor.ingest_document_chunks(
            "doc:reactor_incident",
            "v1",
            doc_v2,
            reveal_ordinal=2,
            reveal_char_end=len(doc_v2),
            authority="published",
            extra_ops=(
                ops.add_entity("ent_999", "EVENT"),
                ops.add_name("ent_999", "Overload Event", name_kind="canonical"),
                ops.add_assertion(
                    "ent_999",
                    "AFFECTED",
                    "cryogenic lattice",
                    assertion_id="asrt_future_incident",
                    evidence=span_for_substring("doc:reactor_incident", "blk:0", doc_v2, doc_v2),
                ),
            ),
        )

        # Question shares keywords ("cryogenic lattice") without naming "ent_774" or "Helios".
        question = "What does the cryogenic lattice stabilize?"
        ir_no_fallback = compile_rule_ir(question, repo, max_reveal_ordinal=1)
        assert ir_no_fallback.seed_entities == ()

        filtered = HorizonFilteredRetriever(lexical, repo)
        result = QccePipeline(repo).run(
            question,
            max_reveal_ordinal=1,
            seed_fallback=filtered.as_seed_fallback(repo),
        )
        assert result.schema_valid is True
        assert result.used_llm_calls == 0
        assert result.cited_assertion_ids == ("asrt_cryo",)
        assert "asrt_future_incident" not in result.cited_assertion_ids

        # When horizon advances to reveal_ordinal=2, both visible entities are available.
        entities_h2 = filtered.search_entities(question, max_reveal_ordinal=2)
        assert set(entities_h2) == {"ent_774", "ent_999"}

        # Mention-only keyword match resolved via BIND_MENTION (no keyword in ADD_ASSERTION).
        doc_v3 = "Auxiliary valves regulate deuterium pressure in sector four."
        chunk_m = chunk_text("doc:coolant", doc_v3)[0]
        mid_cool = GENERIC_PROFILE.mention_id(to_source_span(chunk_m), default_doc_id="doc:coolant")
        ingestor.ingest_document_chunks(
            "doc:coolant",
            "v1",
            doc_v3,
            reveal_ordinal=3,
            reveal_char_end=len(doc_v3),
            authority="published",
            extra_ops=(
                ops.add_entity("ent_888", "OBJECT"),
                ops.add_name("ent_888", "Thermal Loop", name_kind="canonical"),
                ops.bind_mention(mid_cool, "ent_888"),
                ops.add_assertion(
                    "ent_888",
                    "CLASSIFIED_AS",
                    "pressure subsystem",
                    assertion_id="asrt_cooling",
                    mention_ids=(mid_cool,),
                    evidence=span_for_substring("doc:coolant", "blk:0", doc_v3, "Auxiliary valves"),
                ),
            ),
        )
        mention_res = QccePipeline(repo).run(
            "What regulates deuterium pressure?",
            max_reveal_ordinal=3,
            seed_fallback=filtered.as_seed_fallback(repo),
        )
        assert mention_res.cited_assertion_ids == ("asrt_cooling",)


def test_retrieval_validation_cjk_and_view_only_mode(tmp_path: Path) -> None:
    """``extract_indexable_records``, CJK search, and view-only filtering behave safely."""
    lexical = InMemoryLexicalRetriever()
    with _init_repo(tmp_path, "cjk.sqlite") as repo:
        repo.register_index_hook(lexical)
        text_zh = "张伟负责核心量子路由器的校准。"
        span_zh = span_for_substring("doc:zh", "blk:0", text_zh, text_zh)
        assert repo.stage_ops(
            [
                ops.register_document("doc:zh", "v1", authority="published", evidence=span_zh),
                ops.add_entity("ent_zw", "PERSON"),
                ops.add_assertion(
                    "ent_zw",
                    "MAINTAINS",
                    "量子路由器",
                    assertion_id="asrt_zw",
                    evidence=span_zh,
                ),
            ]
        ).ok
        c1 = repo.commit(message="zh", reveal_ordinal=1, reveal_char_end=len(text_zh))

        # Direct extract_indexable_records skips ops without searchable text.
        extracted = extract_indexable_records(
            c1,
            [ops.add_entity("ent_other", "OBJECT").to_dict()],
        )
        assert extracted == ()

        # View-only filtering (no repo passed to HorizonFilteredRetriever).
        view = project_view(repo, max_reveal_ordinal=1)
        view_only_filter = HorizonFilteredRetriever(lexical)
        assert view_only_filter.search_entities("量子路由器", view=view) == ("ent_zw",)

        with pytest.raises(ValueError):
            view_only_filter.search_candidates("量子路由器")
        with pytest.raises(ValueError):
            view_only_filter.search_candidates("量子路由器", view=view, top_k=-1)
        with pytest.raises(ValueError):
            view_only_filter.search_candidates("量子路由器", view=view, as_of="not-a-date")
        with pytest.raises(ValueError):
            lexical.search("量子路由器", top_k=-1)
        with pytest.raises(ValueError):
            repo.register_index_hook(None)
        with pytest.raises(ValueError):
            repo.backfill_index_hook(None)
