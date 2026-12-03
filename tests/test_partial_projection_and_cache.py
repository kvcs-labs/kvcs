# SPDX-License-Identifier: Apache-2.0
"""Tests for indexed partial subgraph projection and warm LRU projection caching."""

from __future__ import annotations

from pathlib import Path

import pytest

from kvcs_core import (
    GENERIC_PROFILE,
    CheckpointConfig,
    GraphOp,
    KvcsRepository,
    OpKind,
    clear_projection_cache,
    project_local_state,
    project_state,
    sha256_hex,
)


def _ev(doc_id: str, start: int, end: int) -> dict[str, object]:
    text = f"{doc_id}:{start}:{end}"
    return {
        "doc_id": doc_id,
        "block_id": f"{doc_id}:b1",
        "char_start": start,
        "char_end": end,
        "quote_sha256": sha256_hex(text),
    }


def test_project_local_state_matches_full_projection(tmp_path: Path) -> None:
    """``project_local_state`` matches ``project_state`` on entities, assertions, and docs."""
    clear_projection_cache()
    repo = KvcsRepository.init(
        tmp_path / "local.sqlite",
        work_id="local",
        edition_key="local",
        profile=GENERIC_PROFILE,
    )
    try:
        ops1 = [
            GraphOp(
                op_kind=OpKind.REGISTER_DOCUMENT,
                scope_id="scope:main",
                target_id="doc:a",
                payload={
                    "doc_id": "doc:a",
                    "version": "v1",
                    "authority": "primary",
                    "effective_from": "2020-01-01",
                    "effective_to": "2021-12-31",
                },
            ),
            GraphOp(
                op_kind=OpKind.ADD_ENTITY,
                scope_id="scope:main",
                target_id="ent_alice",
                payload={"entity_id": "ent_alice", "entity_type": "PERSON", "name": "Alice"},
                evidence=_ev("doc:a", 0, 10),
            ),
            GraphOp(
                op_kind=OpKind.ADD_ENTITY,
                scope_id="scope:main",
                target_id="ent_bob",
                payload={"entity_id": "ent_bob", "entity_type": "PERSON", "name": "Bob"},
                evidence=_ev("doc:a", 10, 20),
            ),
            GraphOp(
                op_kind=OpKind.ADD_ASSERTION,
                scope_id="scope:main",
                target_id="asrt_1",
                payload={
                    "assertion_id": "asrt_1",
                    "subject_id": "ent_alice",
                    "predicate": "KNOWS",
                    "object_ref": "ent_bob",
                    "epistemic_status": "OBSERVED",
                    "effective_from": "2020-01-01",
                },
                evidence=_ev("doc:a", 20, 30),
                op_id="op_asrt_1",
            ),
            GraphOp(
                op_kind=OpKind.ADD_ASSERTION,
                scope_id="scope:main",
                target_id="asrt_other",
                payload={
                    "assertion_id": "asrt_other",
                    "subject_id": "ent_bob",
                    "predicate": "LIVES_IN",
                    "object_ref": "Berlin",
                    "epistemic_status": "OBSERVED",
                },
                evidence=_ev("doc:a", 30, 40),
            ),
        ]
        assert repo.stage_ops(ops1).ok
        c1 = repo.commit(message="init", reveal_ordinal=1, reveal_char_end=40)

        corr = GraphOp(
            op_kind=OpKind.CORRECT_COMMIT,
            scope_id="scope:main",
            target_id="asrt_1",
            payload={
                "target_commit_id": c1.commit_id,
                "superseded_op_id": "op_asrt_1",
                "reason": "updated status",
                "replacement_ops": [
                    {
                        "op_kind": OpKind.ADD_ASSERTION,
                        "scope_id": "scope:main",
                        "target_id": "asrt_1",
                        "payload": {
                            "assertion_id": "asrt_1",
                            "subject_id": "ent_alice",
                            "predicate": "MENTORS",
                            "object_ref": "ent_bob",
                            "epistemic_status": "VERIFIED",
                            "effective_from": "2020-01-01",
                        },
                        "evidence": _ev("doc:a", 40, 80),
                    }
                ],
            },
            evidence=_ev("doc:a", 40, 80),
        )
        assert repo.stage_ops([corr]).ok
        repo.commit(message="correct", reveal_ordinal=2, reveal_char_end=80)

        full = project_state(repo, as_of="2020-06-01")
        local = project_local_state(
            repo,
            entity_ids=("ent_alice",),
            assertion_ids=("asrt_1",),
            doc_ids=("doc:a",),
            as_of="2020-06-01",
        )
        assert local.entities["ent_alice"] == full.entities["ent_alice"]
        assert local.assertions["asrt_1"] == full.assertions["asrt_1"]
        assert local.documents["doc:a"] == full.documents["doc:a"]
        assert "asrt_other" not in local.assertions

        clipped_full = project_state(repo, max_reveal_ordinal=1, max_char_end=25)
        clipped_local = project_local_state(
            repo,
            entity_ids=("ent_alice", "ent_bob"),
            assertion_ids=("asrt_1",),
            max_reveal_ordinal=1,
            max_char_end=25,
        )
        assert clipped_local.entities == clipped_full.entities
        assert clipped_local.assertions == clipped_full.assertions
    finally:
        repo.close()


def test_warm_cache_isolation_and_invalidation(tmp_path: Path) -> None:
    """Warm projection cache isolates mutations and invalidates on new commits."""
    clear_projection_cache()
    repo = KvcsRepository.init(
        tmp_path / "cache.sqlite",
        work_id="cache",
        edition_key="cache",
        profile=GENERIC_PROFILE,
    )
    try:
        assert repo.stage_ops(
            [
                GraphOp(
                    op_kind=OpKind.ADD_ENTITY,
                    scope_id="scope:main",
                    target_id="ent_1",
                    payload={"entity_id": "ent_1", "entity_type": "CONCEPT"},
                )
            ]
        ).ok
        repo.commit(
            message="c1",
            reveal_ordinal=1,
            checkpoint_config=CheckpointConfig(enabled=True, interval_commits=1),
        )

        s1 = project_state(repo, use_cache=True)
        s1.entities["ent_1"]["injected"] = True
        s2 = project_state(repo, use_cache=True)
        assert "injected" not in s2.entities["ent_1"]

        assert repo.stage_ops(
            [
                GraphOp(
                    op_kind=OpKind.ADD_ENTITY,
                    scope_id="scope:main",
                    target_id="ent_2",
                    payload={"entity_id": "ent_2", "entity_type": "CONCEPT"},
                )
            ]
        ).ok
        repo.commit(message="c2", reveal_ordinal=2)

        s3 = project_state(repo, use_cache=True)
        assert set(s3.entities) == {"ent_1", "ent_2"}
        clear_projection_cache()
        s4 = project_state(repo, use_cache=True)
        assert s4.state_hash() == s3.state_hash()
    finally:
        repo.close()


def test_read_only_projection_cache_zero_copy_and_hash_parity(tmp_path: Path) -> None:
    """``read_only=True`` returns a shared immutable snapshot with identical state hash."""
    clear_projection_cache()
    repo = KvcsRepository.init(
        tmp_path / "ro_cache.sqlite",
        work_id="ro",
        edition_key="ro",
        profile=GENERIC_PROFILE,
    )
    try:
        assert repo.stage_ops(
            [
                GraphOp(
                    op_kind=OpKind.ADD_ENTITY,
                    scope_id="scope:main",
                    target_id="ent_1",
                    payload={"entity_id": "ent_1", "entity_type": "CONCEPT"},
                )
            ]
        ).ok
        repo.commit(message="c1", reveal_ordinal=1)

        s_ro_1 = project_state(repo, use_cache=True, read_only=True)
        s_ro_2 = project_state(repo, use_cache=True, read_only=True)
        s_mut = project_state(repo, use_cache=True, read_only=False)

        assert s_ro_1 is s_ro_2
        assert s_ro_1 is not s_mut
        assert s_ro_1.state_hash() == s_mut.state_hash()

        with pytest.raises(TypeError):
            s_ro_1.entities["ent_1"]["injected"] = True  # type: ignore[index]

        s_mut.entities["ent_1"]["injected"] = True
        assert "injected" not in s_ro_1.entities["ent_1"]
    finally:
        repo.close()
