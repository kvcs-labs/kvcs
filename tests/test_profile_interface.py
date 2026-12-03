# SPDX-License-Identifier: Apache-2.0
"""Profile-interface tests proving the kernel is not tied to the narrative ontology."""

from __future__ import annotations

from pathlib import Path

from kvcs_core import (
    GENERIC_PROFILE,
    GenericSpanPolicy,
    GraphOp,
    KvcsRepository,
    Ontology,
    OpKind,
    Profile,
    export_state,
    make_mention_id,
    project_state,
    register_profile,
    sha256_hex,
)
from kvcs_core.ids import make_legacy_spine_mention_id

PAPER_PROFILE = Profile(
    profile_id="test-paper",
    profile_version="1",
    ontology=Ontology(
        entity_types=frozenset({"PAPER", "THEOREM", "METHOD", "METRIC"}),
        scope_kinds=frozenset({"main", "section", "appendix"}),
        mention_kinds=frozenset({"term", "citation"}),
        predicates=frozenset({"PROVES", "ASSUMES", "IMPROVES"}),
        default_entity_type="PAPER",
        default_evidence_kind="paper",
    ),
)
register_profile(PAPER_PROFILE)


def test_paper_profile_accepts_non_narrative_spans_and_entities(tmp_path: Path) -> None:
    """A paper profile can commit theorem entities with page/block spans."""
    db_path = tmp_path / "paper.sqlite"
    doc_id = "arxiv:2601.00001"
    block_id = "p3:thm2"
    quote = "Theorem 2. Every finite game has a mixed-strategy equilibrium."
    mid = make_mention_id(doc_id, block_id, 0, len(quote))

    with KvcsRepository.init(
        db_path,
        work_id="w_paper",
        edition_key=doc_id,
        profile=PAPER_PROFILE,
    ) as repo:
        assert repo.meta()["profile_id"] == "test-paper"
        assert repo.meta()["profile_version"] == "1"

        invalid_entity = repo.stage_ops(
            [
                GraphOp(
                    op_kind=OpKind.ADD_ENTITY,
                    scope_id="scope:main",
                    target_id="ent_bad",
                    payload={"entity_id": "ent_bad", "entity_type": "PERSON"},
                )
            ]
        )
        assert not invalid_entity.ok
        assert invalid_entity.rejections[0]["reason_code"] == "INVALID_ENTITY_TYPE"

        invalid_scope = repo.stage_ops(
            [
                GraphOp(
                    op_kind=OpKind.OPEN_SCOPE,
                    scope_id="scope:inner/tale",
                    target_id="scope:inner/tale",
                    payload={"scope_kind": "inner", "title": "Not a paper scope"},
                )
            ]
        )
        assert not invalid_scope.ok
        assert invalid_scope.rejections[0]["reason_code"] == "INVALID_SCOPE_KIND"

        assert repo.stage_ops(
            [
                GraphOp(
                    op_kind=OpKind.ADD_ENTITY,
                    scope_id="scope:main",
                    target_id="ent_thm",
                    payload={
                        "entity_id": "ent_thm",
                        "entity_type": "THEOREM",
                        "canonical_name_id": "nm_thm",
                    },
                ),
                GraphOp(
                    op_kind=OpKind.ADD_NAME,
                    scope_id="scope:main",
                    target_id="nm_thm",
                    payload={
                        "name_id": "nm_thm",
                        "entity_id": "ent_thm",
                        "display_text": "Theorem 2",
                    },
                ),
                GraphOp(
                    op_kind=OpKind.ADD_MENTION,
                    scope_id="scope:main",
                    target_id=mid,
                    payload={
                        "mention_id": mid,
                        "source_span": {
                            "doc_id": doc_id,
                            "block_id": block_id,
                            "char_start": 0,
                            "char_end": len(quote),
                            "quote_sha256": sha256_hex(quote),
                        },
                        "surface": "Theorem 2",
                        "mention_kind": "term",
                        "entity_id": "ent_thm",
                    },
                ),
                GraphOp(
                    op_kind=OpKind.ADD_ASSERTION,
                    scope_id="scope:main",
                    target_id="ast_thm",
                    payload={
                        "assertion_id": "ast_thm",
                        "subject_id": "ent_thm",
                        "predicate": "PROVES",
                        "object_ref": "equilibrium",
                        "epistemic_status": "OBSERVED",
                    },
                ),
            ]
        ).ok
        repo.commit(message="paper theorem", reveal_ordinal=1)

        state = project_state(repo)
        assert state.entities["ent_thm"]["entity_type"] == "THEOREM"
        assert state.mentions[mid]["source_span"]["block_id"] == block_id
        assert state.mentions[mid]["source_span"]["doc_id"] == doc_id
        assert state.assertions["ast_thm"]["predicate"] == "PROVES"

        exported = export_state(repo, publication=False)
        assert exported["profile_id"] == "test-paper"
        assert exported["state"]["entities"]["ent_thm"]["entity_type"] == "THEOREM"

    with KvcsRepository.open(db_path) as reopened:
        assert reopened.profile.profile_id == "test-paper"


def test_generic_profile_rejects_unknown_entity_type(tmp_path: Path) -> None:
    """The default profile is closed and rejects an unregistered ontology value."""
    db_path = tmp_path / "generic.sqlite"
    with KvcsRepository.init(db_path, work_id="w_generic", edition_key="doc_1") as repo:
        result = repo.stage_ops(
            [
                GraphOp(
                    op_kind=OpKind.ADD_ENTITY,
                    scope_id="scope:main",
                    target_id="ent_x",
                    payload={"entity_id": "ent_x", "entity_type": "THEOREM"},
                )
            ]
        )
        assert not result.ok
        assert result.rejections[0]["reason_code"] == "INVALID_ENTITY_TYPE"
        assert repo.profile == GENERIC_PROFILE


def test_legacy_spine_policy_keeps_historical_mention_ids() -> None:
    """A narrative profile can opt into pre-profile mention IDs for old databases."""
    profile = Profile(
        profile_id="test-legacy",
        profile_version="1",
        ontology=PAPER_PROFILE.ontology,
        span_policy=GenericSpanPolicy(legacy_spine_ids=True),
    )
    span = profile.parse_span(
        {
            "spine_index": 3,
            "char_start": 10,
            "char_end": 15,
            "quote_sha256": sha256_hex("Alice"),
        },
        default_doc_id="ed_legacy",
    )
    assert span.block_id == "spine:3"
    assert span.locator["spine_index"] == 3
    assert profile.mention_id(span, default_doc_id="ed_legacy") == make_legacy_spine_mention_id(
        "ed_legacy", 3, 10, 15
    )
