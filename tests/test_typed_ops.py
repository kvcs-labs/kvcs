# SPDX-License-Identifier: Apache-2.0
"""Tests for typed 18-OpKind builders, make_source_span, and immutable ProjectedStateView."""

from __future__ import annotations

from dataclasses import FrozenInstanceError
from pathlib import Path
from typing import Any

import pytest

import kvcs_core
from kvcs_core import (
    GENERIC_PROFILE,
    AssertionTransitionView,
    AssertionView,
    DocumentRetractionView,
    DocumentSupersessionView,
    DocumentVersionView,
    EntityNameView,
    EntityStateEntryView,
    EntityView,
    IdentityLinkView,
    JustificationRef,
    JustificationRelation,
    KvcsRepository,
    MentionBindingView,
    MentionView,
    OpKind,
    PremiseKind,
    ProjectedStateView,
    ScopeCitationView,
    ScopeStatus,
    ScopeView,
    make_mention_id,
    make_source_span,
    ops,
    project_state,
    project_view,
    run_doctor,
    sha256_hex,
)
from kvcs_core.models import EpistemicStatus


def _commit(
    repo: KvcsRepository,
    batch: list[Any],
    ordinal: int,
    *,
    char_end: int | None = None,
) -> str:
    staged = repo.stage_ops(batch)
    assert staged.ok, staged.rejections
    rec = repo.commit(
        message=f"commit-{ordinal}",
        reveal_ordinal=ordinal,
        reveal_char_end=char_end,
    )
    return rec.commit_id


def test_make_source_span_valid_and_invalid() -> None:
    """Validate span construction, auto-hashing, quote stripping, and error cases."""
    quote = "Quantum error correction threshold"
    span = make_source_span("doc:1", "sec:1", 10, 44, quote=quote, locator={"page": 2})
    assert span.quote_sha256 == sha256_hex(quote)
    assert span.quote == quote
    assert span.locator == {"page": 2}

    redacted = make_source_span(
        "doc:1",
        "sec:1",
        10,
        44,
        quote=quote,
        include_quote=False,
    )
    assert redacted.quote is None
    assert redacted.quote_sha256 == sha256_hex(quote)
    assert "quote" not in redacted.to_dict(include_quote=True)

    explicit = make_source_span(
        "doc:1",
        "sec:1",
        0,
        5,
        quote_sha256="A" * 64,
    )
    assert explicit.quote_sha256 == "a" * 64

    with pytest.raises(ValueError, match="doc_id"):
        make_source_span("", "sec:1", 0, 5, quote="abc")
    with pytest.raises(ValueError, match="block_id"):
        make_source_span("doc:1", "  ", 0, 5, quote="abc")
    with pytest.raises(ValueError, match="char_start"):
        make_source_span("doc:1", "sec:1", -1, 5, quote="abc")
    with pytest.raises(ValueError, match="char_end"):
        make_source_span("doc:1", "sec:1", 6, 5, quote="abc")
    with pytest.raises(ValueError, match="integer"):
        make_source_span("doc:1", "sec:1", True, 5, quote="abc")
    with pytest.raises(ValueError, match="quote or quote_sha256"):
        make_source_span("doc:1", "sec:1", 0, 5)
    with pytest.raises(ValueError, match="64-character"):
        make_source_span("doc:1", "sec:1", 0, 5, quote_sha256="deadbeef")


def test_all_18_op_kinds_roundtrip_with_doctor_and_views(tmp_path: Path) -> None:
    """Exercise all 18 typed op builders end-to-end with zero doctor violations."""
    db_path = tmp_path / "all18.sqlite"
    seen_op_kinds: set[OpKind] = set()

    span_a = make_source_span("doc:main", "blk:1", 0, 11, quote="Alice Smith")
    span_b = make_source_span("doc:main", "blk:2", 0, 11, quote="Alice Jones")
    span_ev = make_source_span("doc:main", "blk:3", 0, 22, quote="Alice authored Lemma 1")
    expected_mid_a = make_mention_id("doc:main", "blk:1", 0, 11)
    expected_mid_b = make_mention_id("doc:main", "blk:2", 0, 11)

    with KvcsRepository.init(
        db_path,
        work_id="work-all18",
        edition_key="doc:main",
        profile=GENERIC_PROFILE,
    ) as repo:
        batch_1 = [
            ops.register_document(
                "doc:main",
                "v1",
                authority="published",
                effective_from="2024-01-01",
                effective_to="2026-12-31",
                content_sha256=sha256_hex("main v1 body"),
                metadata={"title": "Main Paper"},
            ),
            ops.register_document(
                "doc:draft",
                "v0",
                authority="draft",
                effective_from="2023-01-01",
            ),
            ops.register_document(
                "doc:ref",
                "v1",
                authority="preprint",
                effective_from="2023-05-01",
            ),
            ops.register_document(
                "doc:ref",
                "v2",
                authority="accepted",
                effective_from="2024-06-01",
            ),
            ops.open_scope(
                "scope:hyp/alt",
                "hypothesis",
                parent_scope_id="scope:main",
                title="Alternative Hypothesis",
            ),
            ops.open_scope(
                "scope:ref/cite",
                "ref",
                parent_scope_id="scope:main",
                title="Reference Scope",
            ),
            ops.cite_scope(
                "scope:main",
                "scope:ref/cite",
                "supports",
                anchor_id="anc:1",
                target_entity_id="ent_alice",
            ),
            ops.add_entity("ent_alice", "PERSON", canonical_name_id="nm_alice"),
            ops.add_entity("ent_alias", "PERSON"),
            ops.add_entity("ent_desc", "CONCEPT"),
            ops.add_entity("doc:main", "DOCUMENT"),
            ops.add_entity("doc:ref", "DOCUMENT"),
            ops.add_name(
                "ent_alice",
                "Alice Smith",
                name_id="nm_alice",
                name_kind="canonical",
                evidence=span_a,
            ),
            ops.add_name(
                "ent_alice",
                "A. Smith",
                name_id="nm_alice_short",
                name_kind="alias",
            ),
            ops.add_mention(span_a, "Alice Smith", "name", entity_id=None),
            ops.add_mention(
                span_b,
                "Alice Jones",
                "name",
                entity_id="ent_alice",
                mention_id=expected_mid_b,
            ),
            ops.set_entity_state(
                "ent_alice",
                "affiliation",
                {"org": "Lab A", "active": True},
                evidence=span_ev,
            ),
            ops.add_assertion(
                "doc:main",
                "CITES",
                "doc:ref",
                assertion_id="ast_cite_ref",
                epistemic_status=EpistemicStatus.OBSERVED,
                subject_version="v1",
                object_version="v2",
                effective_from="2024-06-01",
                effective_to="2027-01-01",
                qualifier={"section": "intro"},
                mention_ids=[expected_mid_b],
                evidence_kind="citation",
                evidence=span_ev,
                op_id="op_ast_cite_ref",
            ),
            ops.add_assertion(
                "ent_alice",
                "AUTHORED",
                "doc:main",
                assertion_id="ast_authored",
                epistemic_status="CLAIMED",
                mention_ids=[expected_mid_a],
                evidence=span_ev,
                op_id="op_ast_authored",
            ),
            ops.add_assertion(
                "ent_alice",
                "TEMPORARY_CLAIM",
                "doc:ref",
                assertion_id="ast_temp",
                epistemic_status="INFERRED",
                evidence=span_ev,
                premise_refs=(
                    JustificationRef(
                        premise_kind=PremiseKind.ASSERTION,
                        premise_id="ast_authored",
                        relation=JustificationRelation.DEPENDS_ON,
                    ),
                ),
            ),
        ]
        for op in batch_1:
            seen_op_kinds.add(op.op_kind)
        c1_id = _commit(repo, batch_1, 1, char_end=30)

        batch_2 = [
            ops.retract_document(
                "doc:draft",
                "v0",
                reason="superseded by formal release",
                content_removed=True,
            ),
            ops.supersede_document(
                "doc:ref",
                "v1",
                "v2",
                reason="peer reviewed acceptance",
                effective_from="2024-06-01",
            ),
            ops.bind_mention(expected_mid_a, "ent_alice"),
            ops.demote_descriptor("ent_desc", reason="generic role phrase"),
            ops.transition_assertion(
                "ast_authored",
                EpistemicStatus.CORROBORATED,
                reason="confirmed by bibliography",
                evidence=span_ev,
            ),
            ops.transition_assertion(
                "ast_temp",
                EpistemicStatus.CONTRADICTED,
                reason="refuted by errata",
            ),
            ops.link_identity(
                "ent_alice",
                "ent_alias",
                "SAME_AS",
                link_id="lnk_same",
                epistemic_status=EpistemicStatus.OBSERVED,
            ),
            ops.split_entity(
                "ent_alice",
                "ent_alice_twin",
                [expected_mid_b],
                new_entity_type="PERSON",
                reassign_name_ids=["nm_alice_short"],
            ),
            ops.cherry_pick_op("op_ast_authored", "scope:hyp/alt"),
            ops.correct_commit(
                c1_id,
                "op_ast_cite_ref",
                [
                    ops.add_assertion(
                        "doc:main",
                        "CITES",
                        "doc:ref",
                        assertion_id="ast_cite_ref",
                        epistemic_status=EpistemicStatus.CORROBORATED,
                        subject_version="v1",
                        object_version="v2",
                        effective_from="2024-06-01",
                        effective_to="2027-01-01",
                        qualifier={"section": "methods"},
                        mention_ids=[expected_mid_b],
                        evidence_kind="citation",
                        evidence=span_ev,
                    )
                ],
                reason="section moved to methods",
                evidence=span_ev,
            ),
            ops.close_scope("scope:hyp/alt", ScopeStatus.MERGED),
        ]
        for op in batch_2:
            seen_op_kinds.add(op.op_kind)
        _commit(repo, batch_2, 2, char_end=60)

        assert seen_op_kinds == set(OpKind)

        report = run_doctor(repo)
        assert report.ok, report.violations
        assert report.violations == ()

        raw_state = project_state(repo, read_only=True)
        view = project_view(repo)
        assert isinstance(view, ProjectedStateView)
        assert view.state_hash() == raw_state.state_hash()

        # Verify query helpers and typed view models.
        main_doc = view.document("doc:main")
        assert isinstance(main_doc, DocumentVersionView)
        assert main_doc.version == "v1"
        assert main_doc.metadata["title"] == "Main Paper"

        ref_versions = view.document_versions("doc:ref")
        assert len(ref_versions) == 2
        assert view.document("doc:ref") is not None
        assert view.document("doc:ref").version == "v2"
        assert len(view.document_versions["doc:ref"]) == 2
        assert isinstance(
            view.document_retractions["docver:doc:draft@v0"],
            DocumentRetractionView,
        )
        assert len(view.document_supersessions) == 1
        assert isinstance(view.document_supersessions[0], DocumentSupersessionView)

        alice = view.entity("ent_alice")
        assert isinstance(alice, EntityView)
        assert alice.canonical_name_id == "nm_alice"
        assert view.entity("ent_desc") is not None
        assert view.entity("ent_desc").demoted_descriptor is True

        alice_names = view.entity_names_for("ent_alice")
        assert [n.name_id for n in alice_names] == ["nm_alice"]
        assert isinstance(alice_names[0], EntityNameView)

        mnt_a = view.mention(expected_mid_a)
        assert isinstance(mnt_a, MentionView)
        binding_a = view.binding_for(expected_mid_a)
        assert isinstance(binding_a, MentionBindingView)
        assert binding_a.entity_id == "ent_alice"
        assert binding_a.binding_status == "active"

        binding_b = view.binding_for(expected_mid_b)
        assert binding_b is not None
        assert binding_b.entity_id == "ent_alice_twin"
        assert binding_b.binding_status == "rebound"

        hyp_scope = view.scope("scope:hyp/alt")
        assert isinstance(hyp_scope, ScopeView)
        assert hyp_scope.status == "merged"
        assert len(view.scope_citations) == 1
        assert isinstance(view.scope_citations[0], ScopeCitationView)

        cite_ast = view.assertion("ast_cite_ref")
        assert isinstance(cite_ast, AssertionView)
        assert cite_ast.epistemic_status == "CORROBORATED"
        assert cite_ast.qualifier["section"] == "methods"
        assert cite_ast.object_version_key == "docver:doc:ref@v2"
        assert cite_ast.subject_version_key == "docver:doc:main@v1"

        active_all = view.active_assertions()
        active_ids = {a.assertion_id for a in active_all}
        assert "ast_cite_ref" in active_ids
        assert "ast_authored" in active_ids
        assert "ast_temp" not in active_ids
        assert len(view.active_assertions(subject_id="doc:main", predicate="CITES")) == 1
        assert len(view.active_assertions(scope_id="scope:hyp/alt")) == 1

        assert len(view.assertion_transitions) >= 2
        assert isinstance(view.assertion_transitions[0], AssertionTransitionView)
        assert isinstance(view.identity_links["lnk_same"], IdentityLinkView)
        assert view.cluster_of("ent_alice") == view.cluster_of("ent_alias")

        state_hist = view.entity_states["ent_alice:scope:main:affiliation"]
        assert isinstance(state_hist[0], EntityStateEntryView)
        assert state_hist[0].state_val["org"] == "Lab A"


def test_typed_ops_negative_validations() -> None:
    """Reject malformed parameters early with clear ValueError messages."""
    span = make_source_span("doc:1", "blk:1", 0, 5, quote="Alice")

    with pytest.raises(ValueError, match="differ"):
        ops.supersede_document("doc:1", "v1", "v1", reason="same")

    with pytest.raises(ValueError, match="ISO date"):
        ops.register_document("doc:1", "v1", effective_from="not-a-date")

    with pytest.raises(ValueError, match="effective_from"):
        ops.register_document("doc:1", "v1", effective_from="2025-05-01", effective_to="2025-01-01")

    with pytest.raises(ValueError, match="64-character"):
        ops.register_document("doc:1", "v1", content_sha256="short")

    with pytest.raises(ValueError, match="boolean"):
        ops.retract_document("doc:1", "v1", reason="err", content_removed="yes")  # type: ignore[arg-type]

    with pytest.raises(ValueError, match="resolution_status"):
        ops.close_scope("scope:x", "active")

    with pytest.raises(ValueError, match="deterministic span hash"):
        ops.add_mention(span, "Alice", "name", entity_id="ent_alice", mention_id="mnt_ent_alice_01")

    with pytest.raises(ValueError, match="binding_status"):
        ops.bind_mention("mnt_1", "ent_1", binding_status="bogus")

    with pytest.raises(ValueError, match="epistemic_status"):
        ops.add_assertion("ent_1", "REL", "ent_2", epistemic_status="INVALID")

    with pytest.raises(ValueError, match="effective_from"):
        ops.add_assertion(
            "ent_1",
            "REL",
            "ent_2",
            effective_from="2026-01-02",
            effective_to="2026-01-01",
        )

    with pytest.raises(ValueError, match="to_status"):
        ops.transition_assertion("ast_1", "BOGUS")

    with pytest.raises(ValueError, match="identity relation"):
        ops.link_identity("ent_1", "ent_2", "RELATED_TO")

    with pytest.raises(ValueError, match="differ"):
        ops.split_entity("ent_1", "ent_1", ["mnt_1"])

    with pytest.raises(ValueError, match="non-empty"):
        ops.split_entity("ent_1", "ent_2", [])

    with pytest.raises(ValueError, match="replacement_ops"):
        ops.correct_commit("c1", "op1", ["bad"], reason="fix")  # type: ignore[list-item]


def test_view_immutability_valid_time_and_exports(tmp_path: Path) -> None:
    """Verify deep view immutability, valid-time modes, char cutoffs, and package exports."""
    db_path = tmp_path / "views.sqlite"
    span = make_source_span("doc:1", "blk:1", 0, 10, quote="Some quote")

    with KvcsRepository.init(
        db_path, work_id="views-test", edition_key="doc:1", profile=GENERIC_PROFILE
    ) as repo:
        _commit(
            repo,
            [
                ops.register_document(
                    "doc:1",
                    "v1",
                    authority="published",
                    effective_from="2025-01-01",
                    effective_to="2025-06-01",
                    metadata={"tags": ["alpha", "beta"]},
                ),
                ops.add_entity("ent_1", "PERSON"),
                ops.set_entity_state("ent_1", "mood", {"score": 10}, evidence=span),
                ops.add_assertion(
                    "ent_1",
                    "PRESENT_AT",
                    "loc_1",
                    assertion_id="ast_1",
                    effective_from="2025-01-01",
                    effective_to="2025-06-01",
                    qualifier={"note": "spring"},
                    evidence=span,
                ),
            ],
            ordinal=1,
            char_end=10,
        )

        # Strict valid-time mode filters out assertions/docs outside [effective_from, effective_to).
        view_outside = project_view(repo, as_of="2025-07-01", valid_time_mode="strict")
        assert view_outside.document("doc:1") is None
        assert view_outside.assertion("ast_1") is None
        assert (
            view_outside.state_hash()
            == project_state(repo, as_of="2025-07-01", read_only=True).state_hash()
        )

        # Ignore valid-time mode skips as_of filtering.
        view_ignored = project_view(repo, as_of="2025-07-01", valid_time_mode="ignore")
        assert view_ignored.document("doc:1") is not None
        assert view_ignored.assertion("ast_1") is not None
        assert view_ignored.state_hash() == project_state(repo, read_only=True).state_hash()

        # Char-level cutoff parity.
        clipped = project_view(repo, max_reveal_ordinal=1, max_reveal_char_end=5)
        assert clipped.assertion("ast_1") is None
        assert (
            clipped.state_hash()
            == project_state(repo, max_reveal_ordinal=1, max_char_end=5).state_hash()
        )

        with pytest.raises(ValueError, match="valid_time_mode"):
            project_view(repo, valid_time_mode="lenient")

        # Deep immutability across frozen dataclasses, MappingProxyType, and nested payloads.
        view = project_view(repo, as_of="2025-03-01")
        with pytest.raises(FrozenInstanceError):
            view.rev = "other"  # type: ignore[misc]
        with pytest.raises(TypeError):
            view.entities["ent_2"] = view.entities["ent_1"]  # type: ignore[index]
        with pytest.raises(TypeError):
            view.document_versions["doc:1"] = ()  # type: ignore[index]
        doc = view.document("doc:1")
        assert doc is not None
        with pytest.raises(TypeError):
            doc.metadata["tags"] = []  # type: ignore[index]
        assert isinstance(doc.metadata["tags"], tuple)
        ast = view.assertion("ast_1")
        assert ast is not None
        with pytest.raises(TypeError):
            ast.qualifier["note"] = "mutated"  # type: ignore[index]
        with pytest.raises(TypeError):
            ast.evidence["quote"] = "mutated"  # type: ignore[index]
        state_entry = view.entity_states["ent_1:scope:main:mood"][0]
        with pytest.raises(TypeError):
            state_entry.state_val["score"] = 99

    # Top-level exports sanity check.
    assert kvcs_core.ops is ops
    assert kvcs_core.make_source_span is make_source_span
    assert kvcs_core.project_view is project_view
    assert kvcs_core.ProjectedStateView is ProjectedStateView
