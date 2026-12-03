# SPDX-License-Identifier: Apache-2.0
"""Tests for version-aware citation closure traversal."""

from __future__ import annotations

from pathlib import Path

import pytest

from kvcs_core import (
    GENERIC_PROFILE,
    GraphOp,
    KvcsRepository,
    OpKind,
    citation_closure,
    run_doctor,
    sha256_hex,
)


def _register(doc_id: str, *, version: str = "v1") -> GraphOp:
    """Build a document registration operation."""
    return GraphOp(
        op_kind=OpKind.REGISTER_DOCUMENT,
        scope_id="scope:main",
        target_id=doc_id,
        payload={"doc_id": doc_id, "version": version, "authority": "published"},
    )


def _cite(
    *,
    assertion_id: str,
    subject_doc: str,
    object_doc: str,
    version: str = "v1",
    effective_from: str | None = None,
) -> GraphOp:
    """Build a version-targeted citation assertion."""
    payload: dict[str, object] = {
        "assertion_id": assertion_id,
        "subject_id": subject_doc,
        "subject_version": version,
        "predicate": "CITES",
        "object_ref": object_doc,
        "object_version": version,
        "epistemic_status": "OBSERVED",
    }
    if effective_from is not None:
        payload["effective_from"] = effective_from
    text = f"{subject_doc} cites {object_doc}"
    return GraphOp(
        op_kind=OpKind.ADD_ASSERTION,
        scope_id="scope:main",
        target_id=assertion_id,
        payload=payload,
        evidence={
            "doc_id": subject_doc,
            "block_id": "b:1",
            "char_start": 0,
            "char_end": len(text),
            "quote_sha256": sha256_hex(text),
        },
    )


def _commit(repo: KvcsRepository, ops: list[GraphOp], ordinal: int) -> None:
    """Stage and commit operations."""
    result = repo.stage_ops(ops)
    assert result.ok, result.rejections
    repo.commit(message=f"commit {ordinal}", reveal_ordinal=ordinal)


def _chain_repo(tmp_path: Path) -> tuple[KvcsRepository, str, str, str]:
    """Create A <- B <- C citation chain and return the open repository."""
    db_path = tmp_path / "citations.sqlite"
    repo = KvcsRepository.init(
        db_path,
        work_id="citations",
        edition_key="citations",
        profile=GENERIC_PROFILE,
    )
    _commit(repo, [_register("doc:a"), _register("doc:b"), _register("doc:c")], 1)
    _commit(
        repo,
        [
            _cite(assertion_id="ast:b-cites-a", subject_doc="doc:b", object_doc="doc:a"),
            _cite(assertion_id="ast:c-cites-b", subject_doc="doc:c", object_doc="doc:b"),
        ],
        2,
    )
    return repo, "doc:a", "doc:b", "doc:c"


def test_incoming_closure_walks_citing_papers(tmp_path: Path) -> None:
    """Incoming closure returns direct and transitive citing versions."""
    repo, doc_a, _doc_b, _doc_c = _chain_repo(tmp_path)
    with repo:
        assert run_doctor(repo).ok
        closure = citation_closure(repo, seed=doc_a, direction="incoming", max_depth=2)
        keys = [node["version_key"] for node in closure["nodes"]]
        assert keys == ["docver:doc:a@v1", "docver:doc:b@v1", "docver:doc:c@v1"]
        assert closure["truncated"] is False
        assert {edge["from"] for edge in closure["edges"]} == {"docver:doc:b@v1", "docver:doc:c@v1"}


def test_outgoing_closure_walks_cited_papers(tmp_path: Path) -> None:
    """Outgoing closure returns direct and transitive references."""
    repo, _doc_a, _doc_b, doc_c = _chain_repo(tmp_path)
    with repo:
        closure = citation_closure(repo, seed=doc_c, direction="outgoing", max_depth=2)
        keys = [node["version_key"] for node in closure["nodes"]]
        assert keys == ["docver:doc:c@v1", "docver:doc:b@v1", "docver:doc:a@v1"]
        assert closure["truncated"] is False


def test_depth_limit_marks_truncated(tmp_path: Path) -> None:
    """A depth limit keeps only visited nodes and reports truncation."""
    repo, doc_a, _, _ = _chain_repo(tmp_path)
    with repo:
        closure = citation_closure(repo, seed=doc_a, direction="incoming", max_depth=1)
        keys = [node["version_key"] for node in closure["nodes"]]
        assert keys == ["docver:doc:a@v1", "docver:doc:b@v1"]
        assert closure["truncated"] is True


def test_seed_version_and_as_of_filter_edges(tmp_path: Path) -> None:
    """An explicit seed version and valid-time filter control the visible edges."""
    db_path = tmp_path / "as_of.sqlite"
    with KvcsRepository.init(
        db_path,
        work_id="as_of_citations",
        edition_key="as_of_citations",
        profile=GENERIC_PROFILE,
    ) as repo:
        _commit(repo, [_register("doc:a"), _register("doc:b")], 1)
        _commit(
            repo,
            [
                _cite(
                    assertion_id="ast:b-cites-a",
                    subject_doc="doc:b",
                    object_doc="doc:a",
                    effective_from="2024-01-01",
                )
            ],
            2,
        )

        before = citation_closure(
            repo, seed="doc:b", seed_version="v1", direction="outgoing", as_of="2023-01-01"
        )
        assert [node["version_key"] for node in before["nodes"]] == ["docver:doc:b@v1"]
        after = citation_closure(
            repo, seed="doc:b", seed_version="v1", direction="outgoing", as_of="2025-01-01"
        )
        assert [node["version_key"] for node in after["nodes"]] == [
            "docver:doc:b@v1",
            "docver:doc:a@v1",
        ]


def test_retracted_seed_and_retracted_endpoint(tmp_path: Path) -> None:
    """Retracted versions are hidden unless explicitly included."""
    db_path = tmp_path / "retracted.sqlite"
    with KvcsRepository.init(
        db_path,
        work_id="retracted_citations",
        edition_key="retracted_citations",
        profile=GENERIC_PROFILE,
    ) as repo:
        _commit(repo, [_register("doc:a"), _register("doc:b")], 1)
        _commit(
            repo,
            [
                _cite(
                    assertion_id="ast:b-cites-a",
                    subject_doc="doc:b",
                    object_doc="doc:a",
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
                    target_id="doc:a",
                    payload={
                        "doc_id": "doc:a",
                        "version": "v1",
                        "reason": "test retraction",
                        "content_removed": False,
                    },
                )
            ],
            3,
        )

        hidden = citation_closure(
            repo, seed="doc:a", seed_version="v1", direction="incoming", max_depth=2
        )
        assert hidden["seed_retracted"] is True
        assert hidden["nodes"] == []

        outgoing = citation_closure(
            repo, seed="doc:b", seed_version="v1", direction="outgoing", max_depth=2
        )
        assert [node["version_key"] for node in outgoing["nodes"]] == ["docver:doc:b@v1"]

        included = citation_closure(
            repo,
            seed="doc:b",
            seed_version="v1",
            direction="outgoing",
            max_depth=2,
            include_retracted=True,
        )
        assert [node["version_key"] for node in included["nodes"]] == [
            "docver:doc:b@v1",
            "docver:doc:a@v1",
        ]
        assert included["nodes"][1]["retracted"] is True


def test_unknown_seed_and_invalid_direction_fail(tmp_path: Path) -> None:
    """Invalid traversal inputs fail loudly."""
    repo, _, _, _ = _chain_repo(tmp_path)
    with repo, pytest.raises(ValueError, match="seed document version"):
        citation_closure(repo, seed="doc:missing", direction="incoming")
    with pytest.raises(ValueError, match="direction"):
        citation_closure(repo, seed="doc:a", direction="sideways")
