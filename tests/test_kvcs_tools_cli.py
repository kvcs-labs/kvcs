# SPDX-License-Identifier: Apache-2.0
"""Tests for KVCS compact resume, 3-tier budgeted Stage-2 pull tools, doctor, and CLI."""

from __future__ import annotations

import json
from pathlib import Path

from kvcs_core import (
    BudgetTier,
    GraphOp,
    KvcsRepository,
    KvcsToolSession,
    OpKind,
    build_resume_compact,
    run_doctor,
)
from kvcs_core.cli import main as worker_cli_main


def _seed_sample_repo(db_path: Path) -> None:
    with KvcsRepository.init(db_path, work_id="w_cli", edition_key="ed_cli") as repo:
        assert repo.stage_ops(
            [
                GraphOp(
                    op_kind=OpKind.ADD_ENTITY,
                    scope_id="scope:main",
                    target_id="ent_det",
                    payload={"entity_id": "ent_det", "entity_type": "PERSON"},
                ),
                GraphOp(
                    op_kind=OpKind.ADD_NAME,
                    scope_id="scope:main",
                    target_id="nm_det",
                    payload={"entity_id": "ent_det", "display_text": "Kiyoshi"},
                ),
                GraphOp(
                    op_kind=OpKind.ADD_ENTITY,
                    scope_id="scope:main",
                    target_id="ent_desc",
                    payload={"entity_id": "ent_desc", "entity_type": "PERSON"},
                ),
                GraphOp(
                    op_kind=OpKind.DEMOTE_DESCRIPTOR,
                    scope_id="scope:main",
                    target_id="ent_desc",
                    payload={"entity_id": "ent_desc", "reason": "relational descriptor"},
                ),
                GraphOp(
                    op_kind=OpKind.ADD_ASSERTION,
                    scope_id="scope:main",
                    target_id="ast_1",
                    payload={
                        "assertion_id": "ast_1",
                        "subject_id": "ent_det",
                        "predicate": "suspects",
                        "object_ref": "ent_desc",
                        "epistemic_status": "CLAIMED",
                    },
                    evidence={"spine_index": 0, "char_end": 40, "quote": "early suspect clue"},
                ),
                GraphOp(
                    op_kind=OpKind.OPEN_SCOPE,
                    scope_id="scope:doc/tale",
                    target_id="scope:doc/tale",
                    payload={"scope_kind": "doc", "title": "Long Fairy Tale"},
                ),
                GraphOp(
                    op_kind=OpKind.ADD_ENTITY,
                    scope_id="scope:doc/tale",
                    target_id="ent_giant",
                    payload={"entity_id": "ent_giant", "entity_type": "PERSON"},
                ),
            ]
        ).ok
        repo.commit(message="early chapter", reveal_ordinal=1)

        # Future chapter entity (ordinal 10) must never leak into horizon 1 tools.
        assert repo.stage_ops(
            [
                GraphOp(
                    op_kind=OpKind.ADD_ENTITY,
                    scope_id="scope:main",
                    target_id="ent_culprit",
                    payload={"entity_id": "ent_culprit", "entity_type": "PERSON"},
                ),
                GraphOp(
                    op_kind=OpKind.ADD_NAME,
                    scope_id="scope:main",
                    target_id="nm_culprit",
                    payload={"entity_id": "ent_culprit", "display_text": "Future Culprit"},
                ),
            ]
        ).ok
        repo.commit(message="climax reveal", reveal_ordinal=10)


def test_resume_compact_isolates_scopes_and_descriptors(tmp_path: Path) -> None:
    db_path = tmp_path / "resume.sqlite"
    _seed_sample_repo(db_path)
    with KvcsRepository.open(db_path) as repo:
        compact = build_resume_compact(repo, scope_id="scope:main", max_reveal_ordinal=1)
        core_ids = {e["entity_id"] for e in compact["core_entities"]}
        assert "ent_det" in core_ids
        assert "ent_desc" not in core_ids
        assert "ent_giant" not in core_ids
        assert "ent_culprit" not in core_ids
        assert len(compact["open_claims"]) == 1
        scope_ids = {s["scope_id"] for s in compact["scope_headers"]}
        assert scope_ids == {"scope:main", "scope:doc/tale"}

        # Even when an out-of-scope entity has degree >= 2, it must never leak into scope:main.
        assert repo.stage_ops(
            [
                GraphOp(
                    op_kind=OpKind.ADD_ASSERTION,
                    scope_id="scope:doc/tale",
                    target_id="ast_inner_1",
                    payload={
                        "assertion_id": "ast_inner_1",
                        "subject_id": "ent_giant",
                        "predicate": "guards",
                        "object_ref": "tower",
                        "epistemic_status": "CLAIMED",
                    },
                ),
                GraphOp(
                    op_kind=OpKind.ADD_ASSERTION,
                    scope_id="scope:doc/tale",
                    target_id="ast_inner_2",
                    payload={
                        "assertion_id": "ast_inner_2",
                        "subject_id": "ent_giant",
                        "predicate": "fears",
                        "object_ref": "bell",
                        "epistemic_status": "CLAIMED",
                    },
                ),
            ]
        ).ok
        repo.commit(message="high degree inner giant", reveal_ordinal=11)
        compact_strict = build_resume_compact(repo, scope_id="scope:main", max_reveal_ordinal=11)
        assert "ent_giant" not in {e["entity_id"] for e in compact_strict["core_entities"]}


def test_stage2_tool_budgets_and_horizon_guard(tmp_path: Path) -> None:
    db_path = tmp_path / "tools.sqlite"
    _seed_sample_repo(db_path)
    with KvcsRepository.open(db_path) as repo:
        sess = KvcsToolSession(repo, max_reveal_ordinal=1, tier=BudgetTier.NORMAL)
        assert sess.limits.max_calls == 4
        assert sess.limits.max_bytes == 6_000

        r1 = sess.kvcs_grep("Culprit")
        assert r1["ok"] is True
        assert r1["items"] == []  # Spoiler guard blocks ordinal 10 reveal.

        r2 = sess.kvcs_grep("Kiyoshi")
        assert len(r2["items"]) == 1
        r3 = sess.kvcs_log(entity_id="ent_det")
        assert len(r3["items"]) == 1
        r4 = sess.kvcs_blame("ast_1")
        assert len(r4["items"]) == 1

        # 5th call in NORMAL tier hits call cap cleanly with EMIT_UNRESOLVED guidance.
        r5 = sess.kvcs_diff("scope:main", "scope:doc/tale", mode="scope")
        assert r5["ok"] is False
        assert r5["budget_exhausted"] is True
        assert r5["recommended_action"] == "EMIT_UNRESOLVED"

        # EXTENDED tier allows 8 calls and preserves scope diff comparison.
        ext = KvcsToolSession(repo, max_reveal_ordinal=1, tier=BudgetTier.EXTENDED)
        assert ext.limits.max_calls == 8
        assert ext.limits.max_bytes == 12_000
        diff_res = ext.kvcs_diff("scope:main", "scope:doc/tale", mode="scope")
        assert diff_res["ok"] is True
        assert diff_res["items"][0]["added_entities"] == ["ent_giant"]


def test_doctor_catches_tampered_checkpoint_and_cli_roundtrip(
    tmp_path: Path, capsys: object
) -> None:
    db_path = tmp_path / "cli.sqlite"
    ops_path = tmp_path / "ops.json"
    out_pack = tmp_path / "pack.json"

    assert (
        worker_cli_main(
            [
                "kvcs",
                "init",
                "--db",
                str(db_path),
                "--work-id",
                "w_cli_1",
                "--edition-key",
                "ed_cli_1",
            ]
        )
        == 0
    )
    ops_path.write_text(
        json.dumps(
            [
                {
                    "op_kind": "ADD_ENTITY",
                    "scope_id": "scope:main",
                    "target_id": "ent_1",
                    "payload": {"entity_id": "ent_1", "entity_type": "PERSON"},
                }
            ]
        ),
        encoding="utf-8",
    )
    assert (
        worker_cli_main(
            [
                "kvcs",
                "commit-ops",
                "--db",
                str(db_path),
                "--ops",
                str(ops_path),
                "--ordinal",
                "1",
                "--message",
                "ch1",
                "--chapter-boundary",
            ]
        )
        == 0
    )
    assert worker_cli_main(["kvcs", "doctor", "--db", str(db_path)]) == 0
    assert (
        worker_cli_main(
            ["kvcs", "export", "--db", str(db_path), "--out", str(out_pack), "--publication"]
        )
        == 0
    )
    pack = json.loads(out_pack.read_text(encoding="utf-8"))
    assert pack["publication"] is True
    assert len(pack["state"]["entities"]) == 1

    # Tamper checkpoint hash -> doctor must fail loudly.
    with KvcsRepository.open(db_path) as repo:
        with repo.conn:
            repo.conn.execute("UPDATE materialized_checkpoints SET state_hash = 'corrupted'")
        rep = run_doctor(repo)
        assert not rep.ok
        assert any(v["code"] == "CHECKPOINT_HASH_MISMATCH" for v in rep.violations)


def test_resume_compact_enforces_hard_byte_cap(tmp_path: Path) -> None:
    db_path = tmp_path / "compact_cap.sqlite"
    with KvcsRepository.init(db_path, work_id="w_cap", edition_key="ed_cap") as repo:
        ops: list[GraphOp] = []
        for idx in range(80):
            eid = f"ent_{idx:03d}"
            nid = f"nm_{idx:03d}"
            ops.append(
                GraphOp(
                    op_kind=OpKind.ADD_ENTITY,
                    scope_id="scope:main",
                    target_id=eid,
                    payload={"entity_id": eid, "entity_type": "PERSON", "canonical_name_id": nid},
                )
            )
            ops.append(
                GraphOp(
                    op_kind=OpKind.ADD_NAME,
                    scope_id="scope:main",
                    target_id=nid,
                    payload={
                        "name_id": nid,
                        "entity_id": eid,
                        "display_text": f"Suspect_Number_{idx:03d}_Long_Identifier",
                        "name_kind": "canonical",
                    },
                )
            )
        for idx in range(120):
            aid = f"ast_{idx:03d}"
            subj = f"ent_{idx % 80:03d}"
            obj = f"ent_{(idx + 1) % 80:03d}"
            ops.append(
                GraphOp(
                    op_kind=OpKind.ADD_ASSERTION,
                    scope_id="scope:main",
                    target_id=aid,
                    payload={
                        "assertion_id": aid,
                        "subject_id": subj,
                        "predicate": f"suspected_alibi_contradiction_event_{idx:03d}",
                        "object_ref": obj,
                        "epistemic_status": "CLAIMED",
                    },
                )
            )
        assert repo.stage_ops(ops).ok
        repo.commit(message="seed heavy cast and open claims", reveal_ordinal=1)

        compact = build_resume_compact(repo, scope_id="scope:main", max_bytes=4096)
        encoded = json.dumps(compact, ensure_ascii=False).encode("utf-8")
        assert len(encoded) <= 4096
        assert compact["memory_stats"]["trimmed"] is True
        assert compact["memory_stats"]["total_core_entities"] == 80
        assert compact["memory_stats"]["total_open_claims"] == 120
