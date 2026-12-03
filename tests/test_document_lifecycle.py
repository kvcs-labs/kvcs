# SPDX-License-Identifier: Apache-2.0
"""Tests for document retraction, explicit supersession, and claim-level valid time."""

from __future__ import annotations

from pathlib import Path

from kvcs_core import (
    GENERIC_PROFILE,
    GraphOp,
    KvcsRepository,
    OpKind,
    compute_tms_impact_set,
    document_version_key,
    export_state,
    project_state,
    run_doctor,
    sha256_hex,
)


def _register(
    doc_id: str,
    version: str,
    *,
    authority: str,
    effective_from: str | None = None,
) -> GraphOp:
    """Build a REGISTER_DOCUMENT operation."""
    return GraphOp(
        op_kind=OpKind.REGISTER_DOCUMENT,
        scope_id="scope:main",
        target_id=doc_id,
        payload={
            "doc_id": doc_id,
            "version": version,
            "authority": authority,
            "effective_from": effective_from,
        },
    )


def _entity(entity_id: str) -> GraphOp:
    """Build a DOCUMENT entity operation."""
    return GraphOp(
        op_kind=OpKind.ADD_ENTITY,
        scope_id="scope:main",
        target_id=entity_id,
        payload={"entity_id": entity_id, "entity_type": "DOCUMENT"},
    )


def _commit(repo: KvcsRepository, ops: list[GraphOp], ordinal: int) -> None:
    """Stage and commit operations."""
    result = repo.stage_ops(ops)
    assert result.ok, result.rejections
    repo.commit(message=f"commit {ordinal}", reveal_ordinal=ordinal)


def _assertion(
    *,
    assertion_id: str,
    subject_id: str,
    object_ref: str,
    object_version: str | None = None,
    effective_from: str | None = None,
    effective_to: str | None = None,
) -> GraphOp:
    """Build an assertion with optional version and valid-time metadata."""
    payload: dict[str, object] = {
        "assertion_id": assertion_id,
        "subject_id": subject_id,
        "predicate": "CITES" if object_version else "DEPENDS_ON",
        "object_ref": object_ref,
        "epistemic_status": "OBSERVED",
    }
    if object_version is not None:
        payload["object_version"] = object_version
    if effective_from is not None:
        payload["effective_from"] = effective_from
    if effective_to is not None:
        payload["effective_to"] = effective_to
    text = f"{assertion_id} evidence"
    return GraphOp(
        op_kind=OpKind.ADD_ASSERTION,
        scope_id="scope:main",
        target_id=assertion_id,
        payload=payload,
        evidence={
            "doc_id": subject_id,
            "block_id": f"{subject_id}:1",
            "char_start": 0,
            "char_end": len(text),
            "quote_sha256": sha256_hex(text),
        },
    )


def _repo(tmp_path: Path) -> KvcsRepository:
    """Create an isolated generic repository context."""
    return KvcsRepository.init(
        tmp_path / "lifecycle.sqlite",
        work_id="lifecycle",
        edition_key="lifecycle",
        profile=GENERIC_PROFILE,
    )


def test_retracted_version_is_tombstoned_and_not_selected(tmp_path: Path) -> None:
    """A retracted version stays in the ledger but is not the current document."""
    with _repo(tmp_path) as repo:
        _commit(
            repo,
            [
                _register("doc:a", "v1", authority="published"),
                _register("doc:a", "v2", authority="preprint"),
                _entity("doc:a"),
            ],
            1,
        )
        _commit(
            repo,
            [
                GraphOp(
                    op_kind=OpKind.RETRACT_DOCUMENT,
                    scope_id="scope:main",
                    target_id=document_version_key("doc:a", "v2"),
                    payload={
                        "doc_id": "doc:a",
                        "version": "v2",
                        "reason": "withdrawn",
                        "content_removed": True,
                    },
                )
            ],
            2,
        )

        state = project_state(repo)
        assert state.documents["doc:a"]["version"] == "v1"
        retracted = state.document_version_index[document_version_key("doc:a", "v2")]
        assert retracted["retracted"] is True
        assert retracted["tombstone"] is True
        assert retracted["content_removed"] is True
        assert document_version_key("doc:a", "v2") in state.document_retractions
        assert run_doctor(repo).ok


def test_checkpoint_withdrawal_matches_full_replay(tmp_path: Path) -> None:
    """A later withdrawal hides a checkpointed version only after disclosure."""
    with _repo(tmp_path) as repo:
        staged = repo.stage_ops([_register("doc:a", "v1", authority="published")])
        assert staged.ok, staged.rejections
        repo.commit(message="base", reveal_ordinal=10, chapter_boundary=True)
        key = document_version_key("doc:a", "v1")
        _commit(
            repo,
            [
                GraphOp(
                    op_kind=OpKind.RETRACT_DOCUMENT,
                    scope_id="scope:main",
                    target_id=key,
                    payload={"doc_id": "doc:a", "version": "v1", "reason": "withdrawn"},
                )
            ],
            40,
        )

        before = project_state(repo, max_reveal_ordinal=20, as_of="2020-02-01")
        assert before.documents["doc:a"]["version"] == "v1"
        assert key not in before.document_retractions
        for cached in (False, True):
            after = project_state(
                repo, max_reveal_ordinal=40, as_of="2020-02-01", use_checkpoints=cached
            )
            assert key in after.document_retractions
            assert after.document_version_index[key]["tombstone"] is True
            assert "doc:a" not in after.documents
            assert after.document_versions["doc:a"] == [after.document_version_index[key]]


def test_citation_to_retracted_version_is_flagged_and_in_tms_impact(tmp_path: Path) -> None:
    """A citation to a retracted version fails doctor and appears in the version impact set."""
    with _repo(tmp_path) as repo:
        _commit(
            repo,
            [
                _register("doc:a", "v1", authority="published"),
                _register("doc:a", "v2", authority="preprint"),
                _register("doc:b", "v1", authority="preprint"),
                _entity("doc:a"),
                _entity("doc:b"),
            ],
            1,
        )
        _commit(
            repo,
            [
                _assertion(
                    assertion_id="ast:cite",
                    subject_id="doc:b",
                    object_ref="doc:a",
                    object_version="v2",
                )
            ],
            2,
        )
        _commit(
            repo,
            [
                GraphOp(
                    op_kind=OpKind.RETRACT_DOCUMENT,
                    scope_id="scope:main",
                    target_id=document_version_key("doc:a", "v2"),
                    payload={"doc_id": "doc:a", "version": "v2", "reason": "withdrawn"},
                )
            ],
            3,
        )

        report = run_doctor(repo)
        assert not report.ok
        assert any(v["code"] == "RETRACTED_DOCUMENT_VERSION" for v in report.violations)

        impact = compute_tms_impact_set(
            repo,
            premise_kind="document_version",
            premise_id=document_version_key("doc:a", "v2"),
        )
        assert "ast:cite" in impact["affected_assertion_ids"]


def test_explicit_supersession_overrides_authority_rank(tmp_path: Path) -> None:
    """A supersession edge excludes the old version even when its authority rank is higher."""
    with _repo(tmp_path) as repo:
        _commit(
            repo,
            [
                _register("doc:a", "v1", authority="published"),
                _register("doc:a", "v2", authority="preprint"),
                _entity("doc:a"),
            ],
            1,
        )
        _commit(
            repo,
            [
                GraphOp(
                    op_kind=OpKind.SUPERSEDE_DOCUMENT,
                    scope_id="scope:main",
                    target_id=document_version_key("doc:a", "v1"),
                    payload={
                        "doc_id": "doc:a",
                        "from_version": "v1",
                        "to_version": "v2",
                        "reason": "replacement edition",
                        "effective_from": "2025-01-01",
                    },
                )
            ],
            2,
        )

        current = project_state(repo)
        assert current.documents["doc:a"]["version"] == "v2"
        before = project_state(repo, as_of="2024-06-01")
        assert before.documents["doc:a"]["version"] == "v1"
        after = project_state(repo, as_of="2026-01-01")
        assert after.documents["doc:a"]["version"] == "v2"
        assert len(current.document_supersessions) == 1


def test_claim_level_valid_time_filters_assertions(tmp_path: Path) -> None:
    """Assertion effective intervals are applied independently of the document as_of."""
    with _repo(tmp_path) as repo:
        _commit(
            repo,
            [_register("doc:a", "v1", authority="published"), _entity("doc:a")],
            1,
        )
        _commit(
            repo,
            [
                _assertion(
                    assertion_id="ast:old",
                    subject_id="doc:a",
                    object_ref="doc:a",
                    effective_from="2020-01-01",
                    effective_to="2024-01-01",
                ),
                _assertion(
                    assertion_id="ast:new",
                    subject_id="doc:a",
                    object_ref="doc:a",
                    effective_from="2024-01-01",
                ),
            ],
            2,
        )

        early = project_state(repo, as_of="2022-01-01")
        assert "ast:old" in early.assertions
        assert "ast:new" not in early.assertions

        late = project_state(repo, as_of="2025-01-01")
        assert "ast:old" not in late.assertions
        assert "ast:new" in late.assertions

        full = project_state(repo)
        assert {"ast:old", "ast:new"} <= set(full.assertions)

        exported = export_state(repo, publication=False, as_of="2022-01-01")
        assert "ast:old" in exported["state"]["assertions"]
        assert "ast:new" not in exported["state"]["assertions"]


def test_unknown_lifecycle_targets_fail_doctor(tmp_path: Path) -> None:
    """Retraction and supersession targets must resolve to registered versions."""
    with _repo(tmp_path) as repo:
        _commit(repo, [_register("doc:a", "v1", authority="published")], 1)
        _commit(
            repo,
            [
                GraphOp(
                    op_kind=OpKind.RETRACT_DOCUMENT,
                    scope_id="scope:main",
                    target_id=document_version_key("doc:a", "v9"),
                    payload={"doc_id": "doc:a", "version": "v9", "reason": "missing"},
                )
            ],
            2,
        )
        _commit(
            repo,
            [
                GraphOp(
                    op_kind=OpKind.SUPERSEDE_DOCUMENT,
                    scope_id="scope:main",
                    target_id=document_version_key("doc:a", "v1"),
                    payload={
                        "doc_id": "doc:a",
                        "from_version": "v1",
                        "to_version": "v8",
                        "reason": "missing",
                    },
                )
            ],
            3,
        )

        report = run_doctor(repo)
        assert not report.ok
        codes = {violation["code"] for violation in report.violations}
        assert "UNKNOWN_DOCUMENT_VERSION" in codes
