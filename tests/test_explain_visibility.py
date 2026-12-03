# SPDX-License-Identifier: Apache-2.0
"""Tests for explain_visibility diagnostics, CLI `kvcs explain`, and RPC endpoint."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from kvcs_core import (
    GENERIC_PROFILE,
    GraphOp,
    JustificationRef,
    JustificationRelation,
    KvcsRepository,
    KvcsRpcDispatcher,
    OpKind,
    PremiseKind,
    VisibilityExplanation,
    VisibilityReason,
    VisibilityReasonCode,
    document_version_key,
    explain_visibility,
    sha256_hex,
)
from kvcs_core.cli import main as kvcs_cli_main
from kvcs_core.server import JSONRPC_INVALID_PARAMS

_SECRET_QUOTE = "CONFIDENTIAL_SOURCE_PROSE_DO_NOT_LEAK"


def _ev(
    doc_id: str, char_start: int, char_end: int, quote: str = _SECRET_QUOTE
) -> dict[str, object]:
    return {
        "doc_id": doc_id,
        "block_id": f"{doc_id}:b1",
        "char_start": char_start,
        "char_end": char_end,
        "quote_sha256": sha256_hex(quote),
        "quote": quote,
    }


def _commit(
    repo: KvcsRepository,
    ops: list[GraphOp],
    ordinal: int,
    *,
    branch_name: str = "main",
    message: str | None = None,
) -> str:
    staged = repo.stage_ops(ops, branch_name=branch_name)
    assert staged.ok, staged.rejections
    rec = repo.commit(
        message=message or f"commit-{ordinal}",
        reveal_ordinal=ordinal,
        branch_name=branch_name,
    )
    return rec.commit_id


def test_explain_visibility_argument_validation(tmp_path: Path) -> None:
    """explain_visibility enforces XOR between assertion_id and doc_id."""
    with KvcsRepository.init(
        tmp_path / "val.sqlite",
        work_id="w_val",
        edition_key="ed_val",
        profile=GENERIC_PROFILE,
    ) as repo:
        with pytest.raises(ValueError, match="Exactly one"):
            explain_visibility(repo)
        with pytest.raises(ValueError, match="Exactly one"):
            explain_visibility(repo, assertion_id="asrt_1", doc_id="doc:a")
        with pytest.raises(ValueError, match="version is only valid"):
            explain_visibility(repo, assertion_id="asrt_1", version="v1")
        with pytest.raises(ValueError, match="ISO date"):
            explain_visibility(repo, assertion_id="asrt_1", as_of="not-a-date")
        with pytest.raises(ValueError, match="non-negative"):
            explain_visibility(repo, assertion_id="asrt_1", max_reveal_ordinal=-1)


def test_explain_assertion_visibility_and_suppression_reasons(tmp_path: Path) -> None:
    """explain_visibility covers active, lineage, horizon, char_end, scope, and op supersession."""
    with KvcsRepository.init(
        tmp_path / "asserts.sqlite",
        work_id="w_asserts",
        edition_key="ed_asserts",
        profile=GENERIC_PROFILE,
    ) as repo:
        _commit(
            repo,
            [
                GraphOp(
                    op_kind=OpKind.ADD_ENTITY,
                    scope_id="scope:main",
                    target_id="ent_a",
                    payload={"entity_id": "ent_a", "entity_type": "CONCEPT"},
                    evidence=_ev("doc:1", 0, 20),
                ),
                GraphOp(
                    op_kind=OpKind.OPEN_SCOPE,
                    scope_id="scope:hypothesis/alt",
                    target_id="scope:hypothesis/alt",
                    payload={"scope_kind": "hypothesis", "title": "Alt Hypothesis"},
                    evidence=_ev("doc:1", 20, 40),
                ),
                GraphOp(
                    op_kind=OpKind.ADD_ASSERTION,
                    scope_id="scope:main",
                    target_id="asrt_main",
                    op_id="op_asrt_main",
                    payload={
                        "assertion_id": "asrt_main",
                        "subject_id": "ent_a",
                        "predicate": "HAS_STATE",
                        "object_ref": "ready",
                        "epistemic_status": "OBSERVED",
                        "effective_from": "2024-01-01",
                        "effective_to": "2025-01-01",
                    },
                    evidence=_ev("doc:1", 40, 100),
                ),
                GraphOp(
                    op_kind=OpKind.ADD_ASSERTION,
                    scope_id="scope:hypothesis/alt",
                    target_id="asrt_scoped",
                    payload={
                        "assertion_id": "asrt_scoped",
                        "subject_id": "ent_a",
                        "predicate": "HAS_STATE",
                        "object_ref": "alt",
                        "epistemic_status": "CLAIMED",
                    },
                    evidence=_ev("doc:1", 100, 120),
                ),
                GraphOp(
                    op_kind=OpKind.ADD_ASSERTION,
                    scope_id="scope:main",
                    target_id="asrt_old_op",
                    op_id="op_old_to_supersede",
                    payload={
                        "assertion_id": "asrt_old_op",
                        "subject_id": "ent_a",
                        "predicate": "HAS_STATE",
                        "object_ref": "typo",
                        "epistemic_status": "CLAIMED",
                    },
                    evidence=_ev("doc:1", 120, 140),
                ),
            ],
            ordinal=1,
        )

        # Create an unmerged branch with its own assertion.
        repo.create_branch("feature")
        _commit(
            repo,
            [
                GraphOp(
                    op_kind=OpKind.ADD_ASSERTION,
                    scope_id="scope:main",
                    target_id="asrt_branch",
                    payload={
                        "assertion_id": "asrt_branch",
                        "subject_id": "ent_a",
                        "predicate": "HAS_STATE",
                        "object_ref": "experimental",
                        "epistemic_status": "CLAIMED",
                    },
                    evidence=_ev("doc:1", 140, 180),
                ),
            ],
            ordinal=2,
            branch_name="feature",
        )

        # Commit at ordinal 3 with char_end=300 and CORRECT_COMMIT superseding op_old_to_supersede.
        c3 = _commit(
            repo,
            [
                GraphOp(
                    op_kind=OpKind.ADD_ASSERTION,
                    scope_id="scope:main",
                    target_id="asrt_future",
                    payload={
                        "assertion_id": "asrt_future",
                        "subject_id": "ent_a",
                        "predicate": "HAS_STATE",
                        "object_ref": "future",
                        "epistemic_status": "OBSERVED",
                    },
                    evidence=_ev("doc:1", 250, 300),
                ),
                GraphOp(
                    op_kind=OpKind.CORRECT_COMMIT,
                    scope_id="scope:main",
                    target_id="op_old_to_supersede",
                    payload={
                        "target_commit_id": repo.list_commits()[1].commit_id,
                        "superseded_op_id": "op_old_to_supersede",
                        "reason": "replaced with corrected assertion",
                        "replacement_ops": [
                            {
                                "op_id": "op_asrt_fixed",
                                "op_kind": OpKind.ADD_ASSERTION,
                                "scope_id": "scope:main",
                                "target_id": "asrt_fixed",
                                "payload": {
                                    "assertion_id": "asrt_fixed",
                                    "subject_id": "ent_a",
                                    "predicate": "HAS_STATE",
                                    "object_ref": "fixed",
                                    "epistemic_status": "OBSERVED",
                                },
                            }
                        ],
                    },
                    evidence=_ev("doc:1", 150, 200),
                ),
            ],
            ordinal=3,
        )

        # 1. Active visible assertion (VISIBLE)
        exp_ok = explain_visibility(repo, assertion_id="asrt_main", as_of="2024-06-01")
        assert isinstance(exp_ok, VisibilityExplanation)
        assert exp_ok.target_kind == "assertion"
        assert exp_ok.target_id == "asrt_main"
        assert exp_ok.resolved_commit_id == c3
        assert exp_ok.visible is True
        assert exp_ok.active is True
        assert exp_ok.selected is True
        assert exp_ok.needs_review is False
        assert exp_ok.epistemic_status == "OBSERVED"
        assert exp_ok.effective_from == "2024-01-01"
        assert exp_ok.effective_to == "2025-01-01"
        assert [r.code for r in exp_ok.reasons] == [VisibilityReasonCode.VISIBLE]
        assert not exp_ok.reasons[0].blocking

        # 2. Unmerged branch assertion is NOT_FOUND_IN_LINEAGE on main, VISIBLE on feature
        exp_unmerged = explain_visibility(repo, assertion_id="asrt_branch", rev="refs/heads/main")
        assert exp_unmerged.visible is False
        assert exp_unmerged.active is False
        assert exp_unmerged.selected is False
        assert [r.code for r in exp_unmerged.reasons] == [VisibilityReasonCode.NOT_FOUND_IN_LINEAGE]
        assert exp_unmerged.reasons[0].blocking is True

        exp_on_feat = explain_visibility(repo, assertion_id="asrt_branch", rev="feature")
        assert exp_on_feat.visible is True
        assert exp_on_feat.active is True
        assert [r.code for r in exp_on_feat.reasons] == [VisibilityReasonCode.VISIBLE]

        # 3. Post-horizon ordinal (POST_HORIZON_ORDINAL)
        exp_ord = explain_visibility(repo, assertion_id="asrt_future", max_reveal_ordinal=2)
        assert exp_ord.visible is False
        assert exp_ord.active is False
        assert [r.code for r in exp_ord.reasons] == [VisibilityReasonCode.POST_HORIZON_ORDINAL]
        assert exp_ord.reasons[0].reveal_ordinal == 3

        # 4. Post-char_end cutoff (POST_HORIZON_CHAR_END)
        exp_char = explain_visibility(repo, assertion_id="asrt_future", max_char_end=220)
        assert exp_char.visible is False
        assert exp_char.active is False
        assert [r.code for r in exp_char.reasons] == [VisibilityReasonCode.POST_HORIZON_CHAR_END]
        assert exp_char.reasons[0].reveal_char_end == 300

        # 5. Scope filter (OUTSIDE_SCOPE)
        exp_scope = explain_visibility(repo, assertion_id="asrt_scoped", scope_filter="scope:main")
        assert exp_scope.visible is False
        assert exp_scope.active is False
        assert [r.code for r in exp_scope.reasons] == [VisibilityReasonCode.OUTSIDE_SCOPE]

        # 6. Valid-time mismatch (VALID_TIME_MISMATCH)
        exp_vt = explain_visibility(repo, assertion_id="asrt_main", as_of="2025-06-01")
        assert exp_vt.visible is False
        assert exp_vt.active is False
        assert exp_vt.effective_from == "2024-01-01"
        assert exp_vt.effective_to == "2025-01-01"
        assert [r.code for r in exp_vt.reasons] == [VisibilityReasonCode.VALID_TIME_MISMATCH]

        # 7. CORRECT_COMMIT supersession (SUPERSEDED_OP) and replacement visibility
        exp_sup = explain_visibility(repo, assertion_id="asrt_old_op")
        assert exp_sup.visible is False
        assert exp_sup.active is False
        assert [r.code for r in exp_sup.reasons] == [VisibilityReasonCode.SUPERSEDED_OP]
        assert exp_sup.reasons[0].op_id == "op_old_to_supersede"
        assert exp_sup.reasons[0].commit_id == c3

        exp_fixed = explain_visibility(repo, assertion_id="asrt_fixed")
        assert exp_fixed.visible is True
        assert exp_fixed.active is True
        assert [r.code for r in exp_fixed.reasons] == [VisibilityReasonCode.VISIBLE]

        # K-10: No verbatim source quote prose in any reason detail or serialized output
        for exp in (exp_ok, exp_unmerged, exp_ord, exp_char, exp_scope, exp_vt, exp_sup, exp_fixed):
            serialized = json.dumps(exp.to_dict())
            assert _SECRET_QUOTE not in serialized
            for reason in exp.reasons:
                assert isinstance(reason, VisibilityReason)
                assert _SECRET_QUOTE not in reason.detail


def test_explain_assertion_terminal_and_tms_tiers(tmp_path: Path) -> None:
    """explain_visibility distinguishes terminal status, TMS_INVALIDATED, and TMS_NEEDS_REVIEW."""
    with KvcsRepository.init(
        tmp_path / "tms.sqlite",
        work_id="w_tms",
        edition_key="ed_tms",
        profile=GENERIC_PROFILE,
    ) as repo:
        _commit(
            repo,
            [
                GraphOp(
                    op_kind=OpKind.ADD_ENTITY,
                    scope_id="scope:main",
                    target_id="ent_x",
                    payload={"entity_id": "ent_x", "entity_type": "CONCEPT"},
                    evidence=_ev("doc:t", 0, 10),
                ),
                GraphOp(
                    op_kind=OpKind.ADD_ASSERTION,
                    scope_id="scope:main",
                    target_id="asrt_root",
                    payload={
                        "assertion_id": "asrt_root",
                        "subject_id": "ent_x",
                        "predicate": "STATES",
                        "object_ref": "premise",
                        "epistemic_status": "OBSERVED",
                    },
                    evidence=_ev("doc:t", 10, 30),
                ),
                GraphOp(
                    op_kind=OpKind.ADD_ASSERTION,
                    scope_id="scope:main",
                    target_id="asrt_hard",
                    payload={
                        "assertion_id": "asrt_hard",
                        "subject_id": "ent_x",
                        "predicate": "DERIVES",
                        "object_ref": "hard_conclusion",
                        "epistemic_status": "INFERRED",
                    },
                    evidence=_ev("doc:t", 30, 50),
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
                        "subject_id": "ent_x",
                        "predicate": "SUGGESTS",
                        "object_ref": "soft_conclusion",
                        "epistemic_status": "INFERRED",
                    },
                    evidence=_ev("doc:t", 50, 70),
                    premise_refs=(
                        JustificationRef(
                            premise_kind=PremiseKind.ASSERTION,
                            premise_id="asrt_root",
                            relation=JustificationRelation.SUPPORTS,
                        ),
                    ),
                ),
            ],
            ordinal=1,
        )

        # Before retraction at ordinal 1, both derived assertions are active.
        assert explain_visibility(repo, assertion_id="asrt_hard").active is True
        assert explain_visibility(repo, assertion_id="asrt_soft").active is True

        c_ret = _commit(
            repo,
            [
                GraphOp(
                    op_kind=OpKind.TRANSITION_ASSERTION,
                    scope_id="scope:main",
                    target_id="asrt_root",
                    payload={
                        "assertion_id": "asrt_root",
                        "to_status": "RETRACTED",
                        "reason": "disproven",
                    },
                    evidence=_ev("doc:t", 70, 90),
                ),
            ],
            ordinal=2,
        )

        # Terminal root assertion: visible in ProjectedState, inactive due to terminal status.
        exp_root = explain_visibility(repo, assertion_id="asrt_root")
        assert exp_root.visible is True
        assert exp_root.active is False
        assert exp_root.selected is False
        assert exp_root.epistemic_status == "RETRACTED"
        assert [r.code for r in exp_root.reasons] == [
            VisibilityReasonCode.TERMINAL_EPISTEMIC_STATUS
        ]
        assert exp_root.reasons[0].commit_id == c_ret

        # Hard DEPENDS_ON dependent: visible, inactive, TMS_INVALIDATED.
        exp_hard = explain_visibility(repo, assertion_id="asrt_hard")
        assert exp_hard.visible is True
        assert exp_hard.active is False
        assert exp_hard.selected is False
        assert exp_hard.needs_review is False
        assert exp_hard.tms_tier == "INVALIDATED"
        assert len(exp_hard.tms_causes) == 1
        assert exp_hard.tms_causes[0]["premise_id"] == "asrt_root"
        assert exp_hard.tms_causes[0]["severity"] == "INVALIDATED"
        assert [r.code for r in exp_hard.reasons] == [VisibilityReasonCode.TMS_INVALIDATED]
        assert exp_hard.reasons[0].blocking is True

        # Soft SUPPORTS dependent: visible, ACTIVE, needs_review=True, TMS_NEEDS_REVIEW.
        exp_soft = explain_visibility(repo, assertion_id="asrt_soft")
        assert exp_soft.visible is True
        assert exp_soft.active is True
        assert exp_soft.selected is True
        assert exp_soft.needs_review is True
        assert exp_soft.tms_tier == "NEEDS_REVIEW"
        assert len(exp_soft.tms_causes) == 1
        assert exp_soft.tms_causes[0]["premise_id"] == "asrt_root"
        assert exp_soft.tms_causes[0]["severity"] == "NEEDS_REVIEW"
        assert [r.code for r in exp_soft.reasons] == [VisibilityReasonCode.TMS_NEEDS_REVIEW]
        assert exp_soft.reasons[0].blocking is False

        # Horizon safety: at max_reveal_ordinal=1, the ordinal-2 retraction is hidden.
        exp_h1 = explain_visibility(repo, assertion_id="asrt_hard", max_reveal_ordinal=1)
        assert exp_h1.visible is True
        assert exp_h1.active is True
        assert exp_h1.tms_tier is None
        assert [r.code for r in exp_h1.reasons] == [VisibilityReasonCode.VISIBLE]


def test_explain_document_lifecycle_authority_and_tms(tmp_path: Path) -> None:
    """explain_visibility covers RETRACT_DOCUMENT, SUPERSEDE_DOCUMENT, authority, and valid time."""
    with KvcsRepository.init(
        tmp_path / "docs.sqlite",
        work_id="w_docs",
        edition_key="ed_docs",
        profile=GENERIC_PROFILE,
    ) as repo:
        _commit(
            repo,
            [
                GraphOp(
                    op_kind=OpKind.REGISTER_DOCUMENT,
                    scope_id="scope:main",
                    target_id="doc:paper",
                    payload={
                        "doc_id": "doc:paper",
                        "version": "v1",
                        "authority": "preprint",
                        "effective_from": "2024-01-01",
                    },
                    evidence=_ev("doc:paper", 0, 10),
                ),
                GraphOp(
                    op_kind=OpKind.REGISTER_DOCUMENT,
                    scope_id="scope:main",
                    target_id="doc:paper",
                    payload={
                        "doc_id": "doc:paper",
                        "version": "v2",
                        "authority": "published",
                        "effective_from": "2024-06-01",
                    },
                    evidence=_ev("doc:paper", 10, 20),
                ),
                GraphOp(
                    op_kind=OpKind.REGISTER_DOCUMENT,
                    scope_id="scope:main",
                    target_id="doc:retracted",
                    payload={
                        "doc_id": "doc:retracted",
                        "version": "v1",
                        "authority": "published",
                    },
                    evidence=_ev("doc:retracted", 0, 10),
                ),
                GraphOp(
                    op_kind=OpKind.ADD_ENTITY,
                    scope_id="scope:main",
                    target_id="ent_doc",
                    payload={"entity_id": "ent_doc", "entity_type": "DOCUMENT"},
                    evidence=_ev("doc:retracted", 10, 20),
                ),
                GraphOp(
                    op_kind=OpKind.ADD_ASSERTION,
                    scope_id="scope:main",
                    target_id="asrt_from_doc",
                    payload={
                        "assertion_id": "asrt_from_doc",
                        "subject_id": "ent_doc",
                        "predicate": "CITES",
                        "object_ref": "doc:retracted",
                        "object_version": "v1",
                        "epistemic_status": "OBSERVED",
                    },
                    evidence=_ev("doc:retracted", 20, 40),
                    premise_refs=(
                        JustificationRef(
                            premise_kind=PremiseKind.DOCUMENT_VERSION,
                            premise_id=document_version_key("doc:retracted", "v1"),
                            relation=JustificationRelation.DEPENDS_ON,
                        ),
                    ),
                ),
            ],
            ordinal=1,
        )

        # Lower authority rank: v1 (preprint) loses to v2 (published) at ordinal 1.
        exp_v1 = explain_visibility(repo, doc_id="doc:paper", version="v1")
        assert exp_v1.target_kind == "document_version"
        assert exp_v1.target_id == "docver:doc:paper@v1"
        assert exp_v1.visible is True
        assert exp_v1.active is False
        assert exp_v1.selected is False
        assert exp_v1.selected_version_key == "docver:doc:paper@v2"
        assert [r.code for r in exp_v1.reasons] == [VisibilityReasonCode.LOWER_AUTHORITY_RANK]

        # Selected v2 is VISIBLE.
        exp_v2 = explain_visibility(repo, doc_id="doc:paper", version="v2")
        assert exp_v2.visible is True
        assert exp_v2.active is True
        assert exp_v2.selected is True
        assert [r.code for r in exp_v2.reasons] == [VisibilityReasonCode.VISIBLE]

        # Valid time mismatch on v2 at as_of="2024-03-01", so v1 is selected instead.
        exp_v2_early = explain_visibility(
            repo, doc_id="doc:paper", version="v2", as_of="2024-03-01"
        )
        assert exp_v2_early.visible is True
        assert exp_v2_early.active is False
        assert exp_v2_early.selected is False
        assert exp_v2_early.selected_version_key == "docver:doc:paper@v1"
        assert [r.code for r in exp_v2_early.reasons] == [VisibilityReasonCode.VALID_TIME_MISMATCH]

        # Supersede v2 -> v3 (even with lower authority) and retract doc:retracted.
        _commit(
            repo,
            [
                GraphOp(
                    op_kind=OpKind.REGISTER_DOCUMENT,
                    scope_id="scope:main",
                    target_id="doc:paper",
                    payload={
                        "doc_id": "doc:paper",
                        "version": "v3",
                        "authority": "preprint",
                        "effective_from": "2025-01-01",
                    },
                    evidence=_ev("doc:paper", 20, 30),
                ),
                GraphOp(
                    op_kind=OpKind.SUPERSEDE_DOCUMENT,
                    scope_id="scope:main",
                    target_id=document_version_key("doc:paper", "v2"),
                    payload={
                        "doc_id": "doc:paper",
                        "from_version": "v2",
                        "to_version": "v3",
                        "reason": "erratum edition",
                        "effective_from": "2025-01-01",
                    },
                    evidence=_ev("doc:paper", 30, 40),
                ),
                GraphOp(
                    op_kind=OpKind.RETRACT_DOCUMENT,
                    scope_id="scope:main",
                    target_id=document_version_key("doc:retracted", "v1"),
                    payload={
                        "doc_id": "doc:retracted",
                        "version": "v1",
                        "reason": "withdrawn",
                    },
                    evidence=_ev("doc:retracted", 40, 50),
                ),
            ],
            ordinal=2,
        )

        # v2 is DOCUMENT_SUPERSEDED when as_of >= 2025-01-01 (or as_of is None).
        exp_v2_sup = explain_visibility(repo, doc_id="doc:paper", version="v2")
        assert exp_v2_sup.visible is True
        assert exp_v2_sup.active is False
        assert exp_v2_sup.selected is False
        assert exp_v2_sup.selected_version_key == "docver:doc:paper@v3"
        assert [r.code for r in exp_v2_sup.reasons] == [VisibilityReasonCode.DOCUMENT_SUPERSEDED]

        # Whole-document query for doc:paper resolves to selected v3.
        exp_doc_ok = explain_visibility(repo, doc_id="doc:paper")
        assert exp_doc_ok.target_kind == "document"
        assert exp_doc_ok.visible is True
        assert exp_doc_ok.active is True
        assert exp_doc_ok.selected is True
        assert exp_doc_ok.selected_version_key == "docver:doc:paper@v3"
        assert [r.code for r in exp_doc_ok.reasons] == [VisibilityReasonCode.VISIBLE]

        # Retracted document (both specific version and whole doc).
        exp_ret_ver = explain_visibility(repo, doc_id="doc:retracted", version="v1")
        assert exp_ret_ver.visible is True
        assert exp_ret_ver.active is False
        assert exp_ret_ver.selected is False
        assert exp_ret_ver.selected_version_key is None
        assert [r.code for r in exp_ret_ver.reasons] == [VisibilityReasonCode.DOCUMENT_RETRACTED]

        exp_ret_doc = explain_visibility(repo, doc_id="doc:retracted")
        assert exp_ret_doc.target_kind == "document"
        assert exp_ret_doc.visible is True
        assert exp_ret_doc.active is False
        assert exp_ret_doc.selected is False
        assert [r.code for r in exp_ret_doc.reasons] == [VisibilityReasonCode.DOCUMENT_RETRACTED]

        # Assertion depending on retracted document version is TMS_INVALIDATED.
        exp_asrt_doc = explain_visibility(repo, assertion_id="asrt_from_doc")
        assert exp_asrt_doc.visible is True
        assert exp_asrt_doc.active is False
        assert exp_asrt_doc.tms_tier == "INVALIDATED"
        assert [r.code for r in exp_asrt_doc.reasons] == [VisibilityReasonCode.TMS_INVALIDATED]

        # Post-horizon and missing document diagnostics.
        exp_v3_early = explain_visibility(
            repo, doc_id="doc:paper", version="v3", max_reveal_ordinal=1
        )
        assert exp_v3_early.visible is False
        assert exp_v3_early.active is False
        assert [r.code for r in exp_v3_early.reasons] == [VisibilityReasonCode.POST_HORIZON_ORDINAL]

        exp_doc_missing = explain_visibility(repo, doc_id="doc:nonexistent")
        assert exp_doc_missing.visible is False
        assert exp_doc_missing.active is False
        assert [r.code for r in exp_doc_missing.reasons] == [
            VisibilityReasonCode.NOT_FOUND_IN_LINEAGE
        ]


def test_explain_cli_and_rpc_integration(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """`kvcs explain` CLI and `KvcsRpcDispatcher.explain_visibility` match explain_visibility."""
    db_path = tmp_path / "cli_rpc.sqlite"
    with KvcsRepository.init(
        db_path,
        work_id="w_cli_rpc",
        edition_key="ed_cli_rpc",
        profile=GENERIC_PROFILE,
    ) as repo:
        _commit(
            repo,
            [
                GraphOp(
                    op_kind=OpKind.REGISTER_DOCUMENT,
                    scope_id="scope:main",
                    target_id="doc:c",
                    payload={
                        "doc_id": "doc:c",
                        "version": "v1",
                        "authority": "published",
                        "effective_from": "2024-01-01",
                    },
                    evidence=_ev("doc:c", 0, 10),
                ),
                GraphOp(
                    op_kind=OpKind.ADD_ENTITY,
                    scope_id="scope:main",
                    target_id="ent_c",
                    payload={"entity_id": "ent_c", "entity_type": "CONCEPT"},
                    evidence=_ev("doc:c", 10, 20),
                ),
                GraphOp(
                    op_kind=OpKind.ADD_ASSERTION,
                    scope_id="scope:main",
                    target_id="asrt_c",
                    payload={
                        "assertion_id": "asrt_c",
                        "subject_id": "ent_c",
                        "predicate": "DEFINED_IN",
                        "object_ref": "doc:c",
                        "epistemic_status": "OBSERVED",
                    },
                    evidence=_ev("doc:c", 20, 80),
                ),
            ],
            ordinal=1,
        )

        # JSON-RPC dispatch checks.
        dispatcher = KvcsRpcDispatcher(repo)
        assert "explain_visibility" in dispatcher.methods

        rpc_asrt = dispatcher.dispatch(
            "explain_visibility",
            {"assertion_id": "asrt_c", "max_reveal_ordinal": 1, "max_char_end": 100},
        )
        assert (
            rpc_asrt
            == explain_visibility(
                repo, assertion_id="asrt_c", max_reveal_ordinal=1, max_char_end=100
            ).to_dict()
        )
        assert rpc_asrt["active"] is True
        assert _SECRET_QUOTE not in json.dumps(rpc_asrt)

        rpc_doc = dispatcher.dispatch(
            "explain_visibility",
            {"doc_id": "doc:c", "version": "v1", "as_of": "2024-06-01"},
        )
        assert rpc_doc["selected"] is True
        assert rpc_doc["selected_version_key"] == "docver:doc:c@v1"

        err_resp = dispatcher.handle_rpc_payload(
            {
                "jsonrpc": "2.0",
                "id": 99,
                "method": "explain_visibility",
                "params": {"assertion_id": "asrt_c", "doc_id": "doc:c"},
            }
        )
        assert isinstance(err_resp, dict)
        assert err_resp["error"]["code"] == JSONRPC_INVALID_PARAMS

    # CLI execution: assertion with max-char-end cutoff.
    rc_asrt = kvcs_cli_main(
        [
            "explain",
            "--db",
            str(db_path),
            "--assertion-id",
            "asrt_c",
            "--max-rev",
            "1",
            "--max-char-end",
            "50",
        ]
    )
    assert rc_asrt == 0
    cli_asrt = json.loads(capsys.readouterr().out)
    assert cli_asrt["visible"] is False
    assert cli_asrt["active"] is False
    assert [r["code"] for r in cli_asrt["reasons"]] == ["POST_HORIZON_CHAR_END"]
    assert _SECRET_QUOTE not in json.dumps(cli_asrt)

    # CLI execution: document with version.
    rc_doc = kvcs_cli_main(
        [
            "explain",
            "--db",
            str(db_path),
            "--doc-id",
            "doc:c",
            "--version",
            "v1",
            "--as-of",
            "2023-12-01",
            "--scope",
            "scope:main",
        ]
    )
    assert rc_doc == 0
    cli_doc = json.loads(capsys.readouterr().out)
    assert cli_doc["target_kind"] == "document_version"
    assert cli_doc["target_id"] == "docver:doc:c@v1"
    assert cli_doc["visible"] is True
    assert cli_doc["active"] is False
    assert cli_doc["selected"] is False
    assert [r["code"] for r in cli_doc["reasons"]] == ["VALID_TIME_MISMATCH"]
