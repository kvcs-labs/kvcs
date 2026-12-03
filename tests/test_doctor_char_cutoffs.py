# SPDX-License-Identifier: Apache-2.0
"""Tests for character-offset prefix non-interference checks in ``run_doctor``."""

from __future__ import annotations

import json
from pathlib import Path

from kvcs_core import (
    GENERIC_PROFILE,
    CheckpointConfig,
    GraphOp,
    KvcsRepository,
    OpKind,
    canonical_json,
    project_state,
    run_doctor,
    sha256_hex,
)
from kvcs_core.compression import compress_checkpoint


def _ev(doc_id: str, start: int, end: int) -> dict[str, object]:
    quote = f"{doc_id}[{start}:{end}]"
    return {
        "doc_id": doc_id,
        "block_id": f"{doc_id}:b1",
        "char_start": start,
        "char_end": end,
        "quote_sha256": sha256_hex(quote),
    }


def test_doctor_verifies_char_cutoffs_and_toggle(tmp_path: Path) -> None:
    """``run_doctor`` audits char cutoffs by default and respects ``check_char_cutoffs``."""
    repo = KvcsRepository.init(
        tmp_path / "char_doc.sqlite",
        work_id="char_doc",
        edition_key="char_doc",
        profile=GENERIC_PROFILE,
    )
    try:
        assert repo.stage_ops(
            [
                GraphOp(
                    op_kind=OpKind.REGISTER_DOCUMENT,
                    scope_id="scope:main",
                    target_id="doc:x",
                    payload={"doc_id": "doc:x", "version": "v1", "authority": "primary"},
                ),
                GraphOp(
                    op_kind=OpKind.ADD_ENTITY,
                    scope_id="scope:main",
                    target_id="ent_x",
                    payload={"entity_id": "ent_x", "entity_type": "CONCEPT"},
                    evidence=_ev("doc:x", 0, 25),
                ),
            ]
        ).ok
        repo.commit(
            message="c1",
            reveal_ordinal=1,
            reveal_char_end=25,
            checkpoint_config=CheckpointConfig(enabled=True, interval_commits=1),
        )

        assert repo.stage_ops(
            [
                GraphOp(
                    op_kind=OpKind.ADD_ASSERTION,
                    scope_id="scope:main",
                    target_id="asrt_x",
                    payload={
                        "assertion_id": "asrt_x",
                        "subject_id": "ent_x",
                        "predicate": "HAS_TAG",
                        "object_ref": "early",
                        "epistemic_status": "OBSERVED",
                    },
                    evidence=_ev("doc:x", 25, 60),
                )
            ]
        ).ok
        c2 = repo.commit(
            message="c2",
            reveal_ordinal=2,
            reveal_char_end=60,
            checkpoint_config=CheckpointConfig(enabled=True, interval_commits=1),
        )

        rep = run_doctor(repo)
        assert rep.ok, rep.violations
        assert rep.checked_char_cutoffs >= 2
        assert rep.to_dict()["checked_char_cutoffs"] == rep.checked_char_cutoffs

        disabled = run_doctor(repo, check_char_cutoffs=False)
        assert disabled.ok
        assert disabled.checked_char_cutoffs == 0

        # Tamper a commit's evidence char_end directly in DB? That fails manifest hash.
        # Verify checkpoint tampering triggers error and char check stays resilient.
        full = project_state(repo, use_checkpoints=False).to_canonical_dict()
        full["entities"]["ent_future"] = {"entity_id": "ent_future"}
        tampered_blob = compress_checkpoint(canonical_json(full).encode("utf-8"))
        with repo.conn:
            repo.conn.execute(
                "UPDATE materialized_checkpoints "
                "SET state_blob_zstd = ?, state_hash = ? WHERE commit_id = ?",
                (tampered_blob, "0" * 64, c2.commit_id),
            )
        tampered_rep = run_doctor(repo)
        assert not tampered_rep.ok
        assert any(v["code"] == "CHECKPOINT_HASH_MISMATCH" for v in tampered_rep.violations)
        # Ensure _verify_char_prefix_non_interference ignores future checkpoint corruption cleanly.
        assert json.loads(json.dumps(tampered_rep.to_dict()))["checked_char_cutoffs"] >= 2
    finally:
        repo.close()


def test_doctor_reports_char_cutoff_non_interference_failure(tmp_path: Path, monkeypatch) -> None:
    """Projection divergence under char clipping raises CHAR_CUTOFF_NON_INTERFERENCE_FAILURE."""
    import kvcs_core.doctor as doctor_mod

    repo = KvcsRepository.init(
        tmp_path / "char_fail.sqlite",
        work_id="char_fail",
        edition_key="char_fail",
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
                    evidence=_ev("doc:y", 0, 15),
                )
            ]
        ).ok
        repo.commit(message="c1", reveal_ordinal=1, reveal_char_end=15)

        real_proj = doctor_mod.project_state_from_conn

        def broken_proj(conn, **kwargs):
            state = real_proj(conn, **kwargs)
            if kwargs.get("max_char_end") is not None:
                state.entities["leaked_future"] = {"entity_id": "leaked_future"}
            return state

        monkeypatch.setattr(doctor_mod, "project_state_from_conn", broken_proj)
        rep = run_doctor(repo)
        assert not rep.ok
        assert any(v["code"] == "CHAR_CUTOFF_NON_INTERFERENCE_FAILURE" for v in rep.violations)
    finally:
        repo.close()


def test_doctor_incremental_since_commit_and_sampling(tmp_path: Path) -> None:
    """``run_doctor`` incremental mode audits delta commits and respects sampling limits."""
    repo = KvcsRepository.init(
        tmp_path / "inc_doc.sqlite",
        work_id="inc_doc",
        edition_key="inc_doc",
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
                    evidence=_ev("doc:z", 0, 10),
                )
            ]
        ).ok
        repo.commit(
            message="c1",
            reveal_ordinal=1,
            reveal_char_end=10,
            checkpoint_config=CheckpointConfig(enabled=True, interval_commits=1),
        )

        assert repo.stage_ops(
            [
                GraphOp(
                    op_kind=OpKind.ADD_ENTITY,
                    scope_id="scope:main",
                    target_id="ent_2",
                    payload={"entity_id": "ent_2", "entity_type": "CONCEPT"},
                    evidence=_ev("doc:z", 10, 20),
                )
            ]
        ).ok
        c2 = repo.commit(
            message="c2",
            reveal_ordinal=2,
            reveal_char_end=20,
            checkpoint_config=CheckpointConfig(enabled=True, interval_commits=1),
        )

        assert repo.stage_ops(
            [
                GraphOp(
                    op_kind=OpKind.ADD_ASSERTION,
                    scope_id="scope:main",
                    target_id="asrt_3",
                    payload={
                        "assertion_id": "asrt_3",
                        "subject_id": "ent_1",
                        "predicate": "LINKS",
                        "object_ref": "ent_2",
                        "epistemic_status": "OBSERVED",
                    },
                    evidence=_ev("doc:z", 20, 35),
                )
            ]
        ).ok
        c3 = repo.commit(
            message="c3",
            reveal_ordinal=3,
            reveal_char_end=35,
            checkpoint_config=CheckpointConfig(enabled=True, interval_commits=1),
        )

        inc = run_doctor(repo, since_commit_id=c2.commit_id)
        assert inc.ok, inc.violations
        assert inc.checked_commits == 1
        assert inc.checked_checkpoints == 1
        assert inc.checked_horizons == 1
        assert inc.checked_char_cutoffs >= 1

        no_delta = run_doctor(repo, since_commit_id=c3.commit_id)
        assert no_delta.ok
        assert no_delta.checked_commits == 0
        assert no_delta.checked_horizons == 0

        sampled = run_doctor(repo, max_horizons=2, max_char_cutoffs=1)
        assert sampled.ok
        assert sampled.checked_horizons == 2
        assert sampled.checked_char_cutoffs == 1

        missing = run_doctor(repo, since_commit_id="nonexistent_commit")
        assert not missing.ok
        assert any(v["code"] == "UNKNOWN_SINCE_COMMIT" for v in missing.violations)

        with repo.conn:
            repo.conn.execute(
                "UPDATE materialized_checkpoints SET state_hash = ? WHERE commit_id = ?",
                ("f" * 64, c3.commit_id),
            )
        tampered = run_doctor(repo, since_commit_id=c2.commit_id)
        assert not tampered.ok
        assert any(v["code"] == "CHECKPOINT_HASH_MISMATCH" for v in tampered.violations)
    finally:
        repo.close()
