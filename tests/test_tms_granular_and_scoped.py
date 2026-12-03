# SPDX-License-Identifier: Apache-2.0
"""Tests for granular and revision/valid-time scoped TMS impact tracking."""

from __future__ import annotations

from pathlib import Path

from kvcs_core import (
    GENERIC_PROFILE,
    GraphOp,
    JustificationRef,
    JustificationRelation,
    KvcsRepository,
    OpKind,
    PremiseKind,
    compute_tms_impact_set,
    sha256_hex,
)


def _ev(doc_id: str, idx: int) -> dict[str, object]:
    text = f"{doc_id}-{idx}"
    return {
        "doc_id": doc_id,
        "block_id": f"{doc_id}:b1",
        "char_start": idx * 10,
        "char_end": (idx + 1) * 10,
        "quote_sha256": sha256_hex(text),
    }


def test_tms_tiers_and_policies(tmp_path: Path) -> None:
    """``compute_tms_impact_set`` distinguishes INVALIDATED vs NEEDS_REVIEW across policies."""
    repo = KvcsRepository.init(
        tmp_path / "tms_tiers.sqlite",
        work_id="tms_tiers",
        edition_key="tms_tiers",
        profile=GENERIC_PROFILE,
    )
    try:
        ops = [
            GraphOp(
                op_kind=OpKind.ADD_ENTITY,
                scope_id="scope:main",
                target_id="ent_root",
                payload={"entity_id": "ent_root", "entity_type": "CONCEPT"},
                evidence=_ev("doc:t", 0),
            ),
            GraphOp(
                op_kind=OpKind.ADD_ASSERTION,
                scope_id="scope:main",
                target_id="asrt_root",
                payload={
                    "assertion_id": "asrt_root",
                    "subject_id": "ent_root",
                    "predicate": "STATES",
                    "object_ref": "base",
                    "epistemic_status": "OBSERVED",
                    "effective_from": "2020-01-01",
                    "effective_to": "2020-12-31",
                },
                evidence=_ev("doc:t", 1),
            ),
            GraphOp(
                op_kind=OpKind.ADD_ASSERTION,
                scope_id="scope:main",
                target_id="asrt_hard",
                payload={
                    "assertion_id": "asrt_hard",
                    "subject_id": "ent_root",
                    "predicate": "DERIVES",
                    "object_ref": "hard",
                    "epistemic_status": "HYPOTHESIZED",
                    "effective_from": "2020-01-01",
                },
                evidence=_ev("doc:t", 2),
                premise_refs=(
                    JustificationRef(
                        premise_kind=PremiseKind.ASSERTION,
                        premise_id="asrt_root",
                        relation=JustificationRelation.DEPENDS_ON,
                    ),
                ),
            ),
            GraphOp(
                op_kind=OpKind.ADD_ASSERTION,
                scope_id="scope:main",
                target_id="asrt_soft",
                payload={
                    "assertion_id": "asrt_soft",
                    "subject_id": "ent_root",
                    "predicate": "SUGGESTS",
                    "object_ref": "soft",
                    "epistemic_status": "HYPOTHESIZED",
                    "effective_from": "2020-01-01",
                },
                evidence=_ev("doc:t", 3),
                premise_refs=(
                    JustificationRef(
                        premise_kind=PremiseKind.ASSERTION,
                        premise_id="asrt_root",
                        relation=JustificationRelation.SUPPORTS,
                    ),
                ),
            ),
        ]
        assert repo.stage_ops(ops).ok
        repo.commit(message="base", reveal_ordinal=1)

        tiered = compute_tms_impact_set(
            repo, premise_kind=PremiseKind.ASSERTION, premise_id="asrt_root", policy="tiered"
        )
        assert tiered["affected_assertion_ids"] == ["asrt_hard", "asrt_soft"]
        assert tiered["invalidated_assertion_ids"] == ["asrt_hard"]
        assert tiered["needs_review_assertion_ids"] == ["asrt_soft"]
        assert len(tiered["review_items"]) == 2

        review_only = compute_tms_impact_set(
            repo,
            premise_kind=PremiseKind.ASSERTION,
            premise_id="asrt_root",
            policy="review_only",
        )
        assert review_only["invalidated_assertion_ids"] == []
        assert review_only["needs_review_assertion_ids"] == ["asrt_hard", "asrt_soft"]

        strict = compute_tms_impact_set(
            repo, premise_kind=PremiseKind.ASSERTION, premise_id="asrt_root", policy="strict"
        )
        assert strict["invalidated_assertion_ids"] == ["asrt_hard", "asrt_soft"]
        assert strict["needs_review_assertion_ids"] == []

        custom_hard = compute_tms_impact_set(
            repo,
            premise_kind=PremiseKind.ASSERTION,
            premise_id="asrt_root",
            hard_relations=("depends_on", "supports"),
            policy="tiered",
        )
        assert custom_hard["invalidated_assertion_ids"] == ["asrt_hard", "asrt_soft"]
    finally:
        repo.close()


def test_tms_branch_and_as_of_scoping(tmp_path: Path) -> None:
    """``rev`` and ``as_of`` restrict TMS traversal to the active branch DAG and valid date."""
    repo = KvcsRepository.init(
        tmp_path / "tms_scope.sqlite",
        work_id="tms_scope",
        edition_key="tms_scope",
        profile=GENERIC_PROFILE,
    )
    try:
        assert repo.stage_ops(
            [
                GraphOp(
                    op_kind=OpKind.ADD_ENTITY,
                    scope_id="scope:main",
                    target_id="ent_p",
                    payload={"entity_id": "ent_p", "entity_type": "PERSON"},
                    evidence=_ev("doc:s", 0),
                ),
                GraphOp(
                    op_kind=OpKind.ADD_ASSERTION,
                    scope_id="scope:main",
                    target_id="asrt_p",
                    payload={
                        "assertion_id": "asrt_p",
                        "subject_id": "ent_p",
                        "predicate": "HAS",
                        "object_ref": "v0",
                        "epistemic_status": "OBSERVED",
                    },
                    evidence=_ev("doc:s", 1),
                ),
            ]
        ).ok
        repo.commit(message="main base", reveal_ordinal=1)
        repo.create_branch("feature")

        assert repo.stage_ops(
            [
                GraphOp(
                    op_kind=OpKind.ADD_ASSERTION,
                    scope_id="scope:main",
                    target_id="asrt_old",
                    payload={
                        "assertion_id": "asrt_old",
                        "subject_id": "ent_p",
                        "predicate": "WORKED_AT",
                        "object_ref": "OldCo",
                        "epistemic_status": "OBSERVED",
                        "effective_from": "2010-01-01",
                        "effective_to": "2015-12-31",
                    },
                    evidence=_ev("doc:s", 2),
                    premise_refs=(
                        JustificationRef(
                            premise_kind=PremiseKind.ASSERTION,
                            premise_id="asrt_p",
                            relation=JustificationRelation.DEPENDS_ON,
                        ),
                    ),
                )
            ]
        ).ok
        repo.commit(message="main old", reveal_ordinal=2, branch_name="main")

        assert repo.stage_ops(
            [
                GraphOp(
                    op_kind=OpKind.ADD_ASSERTION,
                    scope_id="scope:main",
                    target_id="asrt_feat",
                    payload={
                        "assertion_id": "asrt_feat",
                        "subject_id": "ent_p",
                        "predicate": "WORKED_AT",
                        "object_ref": "FeatCo",
                        "epistemic_status": "OBSERVED",
                        "effective_from": "2022-01-01",
                    },
                    evidence=_ev("doc:s", 3),
                    premise_refs=(
                        JustificationRef(
                            premise_kind=PremiseKind.ASSERTION,
                            premise_id="asrt_p",
                            relation=JustificationRelation.DEPENDS_ON,
                        ),
                    ),
                )
            ],
            branch_name="feature",
        ).ok
        repo.commit(message="feat child", reveal_ordinal=2, branch_name="feature")

        on_main = compute_tms_impact_set(
            repo, premise_kind=PremiseKind.ASSERTION, premise_id="asrt_p", rev="main"
        )
        assert on_main["affected_assertion_ids"] == ["asrt_old"]

        on_feat = compute_tms_impact_set(
            repo, premise_kind=PremiseKind.ASSERTION, premise_id="asrt_p", rev="feature"
        )
        assert on_feat["affected_assertion_ids"] == ["asrt_feat"]

        feat_in_2020 = compute_tms_impact_set(
            repo,
            premise_kind=PremiseKind.ASSERTION,
            premise_id="asrt_p",
            rev="feature",
            as_of="2020-05-01",
        )
        assert feat_in_2020["affected_assertion_ids"] == []
    finally:
        repo.close()
