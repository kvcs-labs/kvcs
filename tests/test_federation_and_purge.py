# SPDX-License-Identifier: Apache-2.0
"""Tests for cross-repository URI federation and retraction purge hooks."""

from __future__ import annotations

from collections.abc import Mapping
from pathlib import Path
from typing import Any

import pytest

from kvcs_core import (
    GENERIC_PROFILE,
    ContentPurgeHook,
    FederatedWorkspace,
    GraphOp,
    JustificationRef,
    JustificationRelation,
    KvcsRepository,
    OpKind,
    PremiseKind,
    format_kvcs_uri,
    parse_kvcs_uri,
    project_state,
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


def test_uri_roundtrip_and_validation() -> None:
    """``format_kvcs_uri`` and ``parse_kvcs_uri`` round-trip canonical and rev URIs."""
    u1 = format_kvcs_uri("repo_a", "assertion", "asrt_1")
    assert u1 == "kvcs://repo_a/assertion/asrt_1"
    p1 = parse_kvcs_uri(u1)
    assert (p1.repo_id, p1.rev, p1.target_kind, p1.target_id) == (
        "repo_a",
        "refs/heads/main",
        "assertion",
        "asrt_1",
    )

    u2 = format_kvcs_uri("repo_b", "doc", "doc:p1", rev="feature/v2")
    assert u2 == "kvcs://repo_b@feature%2Fv2/doc/doc:p1"
    p2 = parse_kvcs_uri(u2)
    assert p2.rev == "feature/v2"
    assert p2.format() == u2

    with pytest.raises(ValueError):
        parse_kvcs_uri("https://example.com/a/b")
    with pytest.raises(ValueError):
        parse_kvcs_uri("kvcs://repo_only/assertion")


def test_federated_projection_and_cross_repo_tms(tmp_path: Path) -> None:
    """``FederatedWorkspace`` projects URIs and traces cross-repo TMS propagation."""
    path_a = tmp_path / "a.sqlite"
    path_b = tmp_path / "b.sqlite"

    repo_a = KvcsRepository.init(path_a, work_id="a", edition_key="a", profile=GENERIC_PROFILE)
    assert repo_a.stage_ops(
        [
            GraphOp(
                op_kind=OpKind.REGISTER_DOCUMENT,
                scope_id="scope:main",
                target_id="doc:a1",
                payload={"doc_id": "doc:a1", "version": "v1", "authority": "primary"},
            ),
            GraphOp(
                op_kind=OpKind.ADD_ENTITY,
                scope_id="scope:main",
                target_id="ent_a",
                payload={"entity_id": "ent_a", "entity_type": "CONCEPT", "name": "Kernel"},
                evidence=_ev("doc:a1", 0),
            ),
            GraphOp(
                op_kind=OpKind.ADD_ASSERTION,
                scope_id="scope:main",
                target_id="asrt_a1",
                payload={
                    "assertion_id": "asrt_a1",
                    "subject_id": "ent_a",
                    "predicate": "HAS_VERSION",
                    "object_ref": "doc:a1",
                    "object_version": "v1",
                    "epistemic_status": "OBSERVED",
                },
                evidence=_ev("doc:a1", 1),
            ),
        ]
    ).ok
    repo_a.commit(message="a1", reveal_ordinal=1)
    repo_a.close()

    repo_b = KvcsRepository.init(path_b, work_id="b", edition_key="b", profile=GENERIC_PROFILE)
    assert repo_b.stage_ops(
        [
            GraphOp(
                op_kind=OpKind.ADD_ENTITY,
                scope_id="scope:main",
                target_id="ent_b",
                payload={"entity_id": "ent_b", "entity_type": "CONCEPT", "name": "Downstream"},
                evidence=_ev("doc:b1", 0),
            ),
            GraphOp(
                op_kind=OpKind.ADD_ASSERTION,
                scope_id="scope:main",
                target_id="asrt_b1",
                payload={
                    "assertion_id": "asrt_b1",
                    "subject_id": "ent_b",
                    "predicate": "DERIVES_FROM",
                    "object_ref": "kvcs://repo_a/assertion/asrt_a1",
                    "epistemic_status": "OBSERVED",
                },
                evidence=_ev("doc:b1", 1),
                premise_refs=(
                    JustificationRef(
                        premise_kind=PremiseKind.ASSERTION,
                        premise_id="kvcs://repo_a/assertion/asrt_a1",
                        relation=JustificationRelation.DEPENDS_ON,
                    ),
                ),
            ),
            GraphOp(
                op_kind=OpKind.ADD_ASSERTION,
                scope_id="scope:main",
                target_id="asrt_b2",
                payload={
                    "assertion_id": "asrt_b2",
                    "subject_id": "ent_b",
                    "predicate": "SUGGESTS",
                    "object_ref": "downstream_note",
                    "epistemic_status": "HYPOTHESIZED",
                },
                evidence=_ev("doc:b1", 2),
                premise_refs=(
                    JustificationRef(
                        premise_kind=PremiseKind.ASSERTION,
                        premise_id="asrt_b1",
                        relation=JustificationRelation.SUPPORTS,
                    ),
                ),
            ),
        ]
    ).ok
    repo_b.commit(message="b1", reveal_ordinal=1)
    repo_b.close()

    ws = FederatedWorkspace.from_config({"repo_a": path_a, "repo_b": path_b})
    try:
        resolved = ws.resolve_uri("kvcs://repo_a/entity/ent_a")
        assert resolved["found"] is True
        assert resolved["record"]["entity_id"] == "ent_a"
        assert resolved["record"]["entity_type"] == "CONCEPT"

        fed = ws.project_federated(
            ["kvcs://repo_a/assertion/asrt_a1", "kvcs://repo_b/assertion/asrt_b1"]
        )
        assert fed["resolved_targets"]["kvcs://repo_b/assertion/asrt_b1"]["found"] is True

        impact = ws.trace_federated_tms(["kvcs://repo_a/doc/doc:a1"])
        assert "kvcs://repo_a/assertion/asrt_a1" in impact["invalidated_uris"]
        assert "kvcs://repo_b/assertion/asrt_b1" in impact["invalidated_uris"]
        assert "kvcs://repo_b/assertion/asrt_b2" in impact["needs_review_uris"]
        assert impact["cross_repo_edges"]
    finally:
        ws.close()


class _RecordingPurgeHook:
    def __init__(self) -> None:
        self.calls: list[dict[str, Any]] = []

    def purge(
        self,
        *,
        repo_id: str,
        doc_id: str,
        version: str,
        version_key: str,
        metadata: Mapping[str, Any],
    ) -> dict[str, Any]:
        rec = {
            "repo_id": repo_id,
            "doc_id": doc_id,
            "version": version,
            "version_key": version_key,
            "metadata": dict(metadata),
        }
        self.calls.append(rec)
        return {"purged": True, "bucket": metadata.get("bucket", "")}


def test_retract_document_with_purge_hook(tmp_path: Path) -> None:
    """``retract_document_with_purge`` tombstones metadata and runs hooks only when removed."""
    repo = KvcsRepository.init(
        tmp_path / "purge.sqlite",
        work_id="purge",
        edition_key="purge",
        profile=GENERIC_PROFILE,
    )
    hook = _RecordingPurgeHook()
    assert isinstance(hook, ContentPurgeHook)
    repo.register_purge_hook(hook)
    try:
        assert repo.stage_ops(
            [
                GraphOp(
                    op_kind=OpKind.REGISTER_DOCUMENT,
                    scope_id="scope:main",
                    target_id="doc:p",
                    payload={"doc_id": "doc:p", "version": "v1", "authority": "primary"},
                ),
                GraphOp(
                    op_kind=OpKind.REGISTER_DOCUMENT,
                    scope_id="scope:main",
                    target_id="doc:p",
                    payload={"doc_id": "doc:p", "version": "v2", "authority": "primary"},
                ),
            ]
        ).ok
        repo.commit(message="docs", reveal_ordinal=1)

        no_purge = repo.retract_document_with_purge(
            doc_id="doc:p",
            version="v1",
            reason="soft withdrawal",
            reveal_ordinal=2,
            content_removed=False,
        )
        assert no_purge["purges"] == []
        assert len(hook.calls) == 0

        with_purge = repo.retract_document_with_purge(
            doc_id="doc:p",
            version="v2",
            reason="copyright takedown",
            reveal_ordinal=3,
            content_removed=True,
            purge_metadata={"bucket": "archive-bucket", "object_key": "doc-p-v2.pdf"},
        )
        assert len(hook.calls) == 1
        assert with_purge["purges"][0]["purged"] is True
        assert with_purge["purges"][0]["detail"]["bucket"] == "archive-bucket"
        state = project_state(repo)
        assert with_purge["version_key"] in state.document_retractions
        assert state.document_retractions[with_purge["version_key"]]["content_removed"] is True
    finally:
        repo.close()
