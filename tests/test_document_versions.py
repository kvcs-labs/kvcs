# SPDX-License-Identifier: Apache-2.0
"""Tests for versioned document targets, authority selection, and valid-time projection."""

from __future__ import annotations

from pathlib import Path

from kvcs_core import (
    GENERIC_PROFILE,
    GraphOp,
    KvcsRepository,
    OpKind,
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
    effective_to: str | None = None,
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
            "effective_to": effective_to,
        },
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
    predicate: str,
    object_ref: str,
    object_version: str | None,
    doc_id: str,
    block_id: str,
    text: str,
) -> GraphOp:
    """Build an ADD_ASSERTION operation with an optional versioned target."""
    payload: dict[str, object] = {
        "assertion_id": assertion_id,
        "subject_id": subject_id,
        "predicate": predicate,
        "object_ref": object_ref,
        "epistemic_status": "OBSERVED",
    }
    if object_version is not None:
        payload["object_version"] = object_version
    return GraphOp(
        op_kind=OpKind.ADD_ASSERTION,
        scope_id="scope:main",
        target_id=assertion_id,
        payload=payload,
        evidence={
            "doc_id": doc_id,
            "block_id": block_id,
            "char_start": 0,
            "char_end": len(text),
            "quote_sha256": sha256_hex(text),
        },
    )


def test_document_version_key_is_stable() -> None:
    """A version key derives only from document identity and version label."""
    assert document_version_key("arxiv:1234", "v2") == "docver:arxiv:1234@v2"


def test_authority_prefers_published_over_later_preprint(tmp_path: Path) -> None:
    """Authority rank beats registration order and effective date."""
    db_path = tmp_path / "authority.sqlite"
    with KvcsRepository.init(
        db_path, work_id="authority", edition_key="authority", profile=GENERIC_PROFILE
    ) as repo:
        _commit(
            repo,
            [_register("doc:a", "v1", authority="published", effective_from="2024-01-01")],
            1,
        )
        _commit(
            repo,
            [_register("doc:a", "v2", authority="preprint", effective_from="2025-01-01")],
            2,
        )

        full = project_state(repo)
        assert full.documents["doc:a"]["version"] == "v1"
        assert len(full.document_versions["doc:a"]) == 2
        assert full.document_version_index["docver:doc:a@v2"]["version"] == "v2"

        as_of_2025 = project_state(repo, as_of="2025-06-01")
        assert as_of_2025.documents["doc:a"]["version"] == "v1"


def test_as_of_selects_version_effective_at_date(tmp_path: Path) -> None:
    """Valid time filters versions before authority selection."""
    db_path = tmp_path / "as_of.sqlite"
    with KvcsRepository.init(
        db_path, work_id="as_of", edition_key="as_of", profile=GENERIC_PROFILE
    ) as repo:
        _commit(
            repo,
            [_register("doc:a", "v1", authority="preprint", effective_from="2024-01-01")],
            1,
        )
        _commit(
            repo,
            [_register("doc:a", "v2", authority="published", effective_from="2025-01-01")],
            2,
        )

        before = project_state(repo, as_of="2024-06-01")
        assert before.documents["doc:a"]["version"] == "v1"
        after = project_state(repo, as_of="2025-06-01")
        assert after.documents["doc:a"]["version"] == "v2"

        exported = export_state(repo, publication=False, as_of="2024-06-01")
        assert exported["as_of"] == "2024-06-01"
        assert exported["state"]["documents"]["doc:a"]["version"] == "v1"


def test_as_of_does_not_override_disclosure_horizon(tmp_path: Path) -> None:
    """A version registered after the horizon stays hidden even when valid earlier."""
    db_path = tmp_path / "horizon.sqlite"
    with KvcsRepository.init(
        db_path, work_id="horizon", edition_key="horizon", profile=GENERIC_PROFILE
    ) as repo:
        _commit(
            repo,
            [_register("doc:a", "v1", authority="preprint", effective_from="2024-01-01")],
            1,
        )
        _commit(
            repo,
            [_register("doc:a", "v2", authority="published", effective_from="2020-01-01")],
            2,
        )

        projected = project_state(repo, max_reveal_ordinal=1, as_of="2026-01-01")
        assert projected.documents["doc:a"]["version"] == "v1"


def test_versioned_citation_target_is_projected_and_audited(tmp_path: Path) -> None:
    """An assertion can target a document version and the doctor verifies it."""
    db_path = tmp_path / "citation.sqlite"
    cited_text = "Cited claim."
    with KvcsRepository.init(
        db_path, work_id="citation", edition_key="citation", profile=GENERIC_PROFILE
    ) as repo:
        _commit(
            repo,
            [
                _register("doc:a", "v1", authority="published"),
                _register("doc:b", "v1", authority="preprint"),
                GraphOp(
                    op_kind=OpKind.ADD_ENTITY,
                    scope_id="scope:main",
                    target_id="doc:a",
                    payload={"entity_id": "doc:a", "entity_type": "DOCUMENT"},
                ),
                GraphOp(
                    op_kind=OpKind.ADD_ENTITY,
                    scope_id="scope:main",
                    target_id="doc:b",
                    payload={"entity_id": "doc:b", "entity_type": "DOCUMENT"},
                ),
            ],
            1,
        )
        _commit(
            repo,
            [
                _assertion(
                    assertion_id="ast:cite",
                    subject_id="doc:b",
                    predicate="CITES",
                    object_ref="doc:a",
                    object_version="v1",
                    doc_id="doc:b",
                    block_id="b:1",
                    text=cited_text,
                )
            ],
            2,
        )

        state = project_state(repo)
        assertion = state.assertions["ast:cite"]
        assert assertion["object_version"] == "v1"
        assert assertion["object_version_key"] == "docver:doc:a@v1"
        assert state.document_version_index["docver:doc:a@v1"]["version"] == "v1"
        assert run_doctor(repo).ok

        _commit(
            repo,
            [
                _assertion(
                    assertion_id="ast:bad",
                    subject_id="doc:b",
                    predicate="CITES",
                    object_ref="doc:a",
                    object_version="v9",
                    doc_id="doc:b",
                    block_id="b:2",
                    text="Unknown version claim.",
                )
            ],
            3,
        )
        report = run_doctor(repo)
        assert not report.ok
        assert any(v["code"] == "UNKNOWN_DOCUMENT_VERSION" for v in report.violations)
