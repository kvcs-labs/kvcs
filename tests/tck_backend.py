# SPDX-License-Identifier: Apache-2.0
"""Technology Compatibility Kit (TCK) for KVCS LedgerBackend implementations."""

from __future__ import annotations

import json
import threading
import urllib.request
from collections.abc import Callable
from typing import Any

import pytest

from kvcs_core import (
    GENERIC_PROFILE,
    AuthorKind,
    CheckpointConfig,
    CommitConflictError,
    CommitStage,
    GraphOp,
    HorizonFilteredRetriever,
    InMemoryLexicalRetriever,
    JustificationRef,
    JustificationRelation,
    KvcsRepository,
    MentionKind,
    OpKind,
    PremiseKind,
    Profile,
    QccePipeline,
    build_resume_compact,
    compute_tms_impact_set,
    create_http_server,
    document_version_key,
    explain_visibility,
    export_state,
    make_mention_id,
    project_local_state,
    project_state,
    run_doctor,
    sha256_hex,
)
from kvcs_core.models import EpistemicStatus
from kvcs_core.tools import KvcsToolSession


def _span(doc_id: str, block_id: str, start: int, end: int, quote: str) -> dict[str, Any]:
    return {
        "doc_id": doc_id,
        "block_id": block_id,
        "char_start": start,
        "char_end": end,
        "quote_sha256": sha256_hex(quote),
        "quote": quote,
    }


def _rpc_post(url: str, method: str, params: dict[str, Any] | None = None) -> dict[str, Any]:
    payload = {"jsonrpc": "2.0", "id": 1, "method": method, "params": params or {}}
    req = urllib.request.Request(
        f"{url}/rpc",
        data=json.dumps(payload, ensure_ascii=False).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=10) as resp:
        assert resp.status == 200
        return json.loads(resp.read().decode("utf-8"))


def run_ledger_backend_tck(
    create_backend_repo: Callable[..., KvcsRepository],
) -> str:
    """Execute the full storage-backend compatibility suite and return final ``state_hash``.

    Args:
        create_backend_repo: Factory accepting ``(work_id=..., edition_key=..., profile=...)``
            and returning an initialized :class:`KvcsRepository`.

    Returns:
        Canonical SHA-256 ``state_hash`` of the projected state at the end of the TCK run,
        enabling cross-backend byte-identical determinism assertions.
    """
    profile: Profile = GENERIC_PROFILE
    doc_id = "doc:tck"
    block_1 = "doc:tck:b1"
    block_2 = "doc:tck:b2"
    b1_text = "Alice founded Acme Labs and Bob joined Acme Labs."
    b2_text = "Alice later transferred Acme Labs to Carol."

    repo = create_backend_repo(
        work_id="tck_work",
        edition_key=doc_id,
        profile=profile,
    )
    try:
        # 1. Initial repository state and metadata
        meta = repo.meta()
        assert meta["work_id"] == "tck_work"
        assert meta["edition_key"] == doc_id
        c0 = repo.head_commit("main")
        assert c0.reveal_ordinal == 0
        assert c0.primary_scope_id == "scope:main"
        assert len(repo.list_scopes()) == 1
        assert any(r["ref_name"] == "refs/heads/main" for r in repo.list_refs())

        # 2. Rejected staging leaves staging rejected and blocks commit
        bad_stage = repo.stage_ops(
            [
                GraphOp(
                    op_kind=OpKind.ADD_ENTITY,
                    scope_id="scope:main",
                    target_id="ent_bad",
                    payload={"entity_id": "ent_bad", "entity_type": "INVALID_TYPE"},
                )
            ],
            slot="bad_slot",
        )
        assert not bad_stage.ok
        with pytest.raises(ValueError, match="rejected"):
            repo.commit(message="rejected", reveal_ordinal=1, slot="bad_slot")
        repo.backend.delete_staging("bad_slot")
        assert repo.backend.read_staging("bad_slot") is None

        # 3. Commit 1: documents, entities, names, mentions, assertions with char offsets
        q_alice = "Alice founded Acme Labs"
        cs_a = b1_text.index(q_alice)
        ce_a = cs_a + len(q_alice)
        mid_alice = make_mention_id(doc_id, block_1, cs_a, ce_a)

        q_bob = "Bob joined Acme Labs"
        cs_b = b1_text.index(q_bob)
        ce_b = cs_b + len(q_bob)
        mid_bob = make_mention_id(doc_id, block_1, cs_b, ce_b)

        vkey_1 = document_version_key(doc_id, "v1")
        vkey_2 = document_version_key(doc_id, "v2")

        ops_c1 = [
            GraphOp(
                op_kind=OpKind.REGISTER_DOCUMENT,
                scope_id="scope:main",
                target_id=doc_id,
                payload={
                    "doc_id": doc_id,
                    "version": "v1",
                    "authority": "primary",
                    "effective_from": "2024-01-01",
                    "content_sha256": sha256_hex("v1 content"),
                },
                evidence=_span(doc_id, block_1, 0, ce_a, q_alice),
            ),
            GraphOp(
                op_kind=OpKind.ADD_ENTITY,
                scope_id="scope:main",
                target_id="ent_alice",
                payload={"entity_id": "ent_alice", "entity_type": "PERSON"},
                evidence=_span(doc_id, block_1, cs_a, ce_a, q_alice),
            ),
            GraphOp(
                op_kind=OpKind.ADD_NAME,
                scope_id="scope:main",
                target_id="nm_alice",
                payload={
                    "name_id": "nm_alice",
                    "entity_id": "ent_alice",
                    "display_text": "Alice",
                    "name_kind": "canonical",
                },
                evidence=_span(doc_id, block_1, cs_a, ce_a, q_alice),
            ),
            GraphOp(
                op_kind=OpKind.ADD_MENTION,
                scope_id="scope:main",
                target_id=mid_alice,
                payload={
                    "mention_id": mid_alice,
                    "source_span": _span(doc_id, block_1, cs_a, ce_a, q_alice),
                    "surface": "Alice",
                    "mention_kind": MentionKind.NAME,
                    "entity_id": "ent_alice",
                },
                evidence=_span(doc_id, block_1, cs_a, ce_a, q_alice),
            ),
            GraphOp(
                op_kind=OpKind.ADD_ENTITY,
                scope_id="scope:main",
                target_id="ent_acme",
                payload={"entity_id": "ent_acme", "entity_type": "ORGANIZATION"},
                evidence=_span(doc_id, block_1, cs_a, ce_a, q_alice),
            ),
            GraphOp(
                op_kind=OpKind.ADD_NAME,
                scope_id="scope:main",
                target_id="nm_acme",
                payload={
                    "name_id": "nm_acme",
                    "entity_id": "ent_acme",
                    "display_text": "Acme Labs",
                    "name_kind": "canonical",
                },
                evidence=_span(doc_id, block_1, cs_a, ce_a, q_alice),
            ),
            GraphOp(
                op_kind=OpKind.ADD_ASSERTION,
                scope_id="scope:main",
                target_id="asrt_founded",
                payload={
                    "assertion_id": "asrt_founded",
                    "subject_id": "ent_alice",
                    "predicate": "FOUNDED",
                    "object_ref": "ent_acme",
                    "epistemic_status": EpistemicStatus.OBSERVED,
                    "mention_ids": [mid_alice],
                },
                evidence=_span(doc_id, block_1, cs_a, ce_a, q_alice),
            ),
            GraphOp(
                op_kind=OpKind.SET_ENTITY_STATE,
                scope_id="scope:main",
                target_id="ent_alice",
                payload={"entity_id": "ent_alice", "state_key": "role", "state_val": "founder"},
                evidence=_span(doc_id, block_1, cs_a, ce_a, q_alice),
            ),
            GraphOp(
                op_kind=OpKind.ADD_ENTITY,
                scope_id="scope:main",
                target_id="ent_bob",
                payload={"entity_id": "ent_bob", "entity_type": "PERSON"},
                evidence=_span(doc_id, block_1, cs_b, ce_b, q_bob),
            ),
            GraphOp(
                op_kind=OpKind.ADD_MENTION,
                scope_id="scope:main",
                target_id=mid_bob,
                payload={
                    "mention_id": mid_bob,
                    "source_span": _span(doc_id, block_1, cs_b, ce_b, q_bob),
                    "surface": "Bob",
                    "mention_kind": MentionKind.NAME,
                    "entity_id": None,
                },
                evidence=_span(doc_id, block_1, cs_b, ce_b, q_bob),
            ),
            GraphOp(
                op_kind=OpKind.ADD_ASSERTION,
                scope_id="scope:main",
                target_id="asrt_joined",
                payload={
                    "assertion_id": "asrt_joined",
                    "subject_id": "ent_bob",
                    "predicate": "JOINED",
                    "object_ref": "ent_acme",
                    "epistemic_status": EpistemicStatus.INFERRED,
                },
                evidence=_span(doc_id, block_1, cs_b, ce_b, q_bob),
                premise_refs=(
                    JustificationRef(
                        premise_kind=PremiseKind.ASSERTION,
                        premise_id="asrt_founded",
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
                    "subject_id": "ent_bob",
                    "predicate": "MENTORED_BY",
                    "object_ref": "ent_alice",
                    "epistemic_status": EpistemicStatus.CLAIMED,
                },
                evidence=_span(doc_id, block_1, cs_b, ce_b, q_bob),
                premise_refs=(
                    JustificationRef(
                        premise_kind=PremiseKind.ASSERTION,
                        premise_id="asrt_founded",
                        relation=JustificationRelation.SUPPORTS,
                    ),
                ),
            ),
        ]
        assert repo.stage_ops(ops_c1).ok
        c1 = repo.commit(
            message="c1 initial facts",
            reveal_ordinal=1,
            reveal_char_end=ce_b,
            stage=CommitStage.STAGE1,
            author_kind=AuthorKind.LLM,
            chapter_boundary=True,
            checkpoint_config=CheckpointConfig(enabled=True, interval_commits=1),
            expected_parent_commit_id=c0.commit_id,
        )
        assert repo.backend.get_checkpoint(c1.commit_id) is not None

        # 4. CAS conflict rollback test (verify zero partial writes)
        stale_stage = repo.stage_ops(
            [
                GraphOp(
                    op_kind=OpKind.ADD_ENTITY,
                    scope_id="scope:main",
                    target_id="ent_ghost",
                    payload={"entity_id": "ent_ghost", "entity_type": "PERSON"},
                )
            ],
            slot="conflict_slot",
            base_commit_id=c0.commit_id,
        )
        assert stale_stage.ok
        with pytest.raises(CommitConflictError) as conflict_info:
            repo.commit(
                message="stale commit",
                reveal_ordinal=2,
                slot="conflict_slot",
                expected_parent_commit_id=c0.commit_id,
            )
        assert conflict_info.value.actual_head_commit_id == c1.commit_id
        assert repo.head_commit("main").commit_id == c1.commit_id
        assert "ent_ghost" not in project_state(repo).entities
        repo.backend.delete_staging("conflict_slot")

        # 5. Commit 2: scope open, bind mention, document v2 + supersession, cherry-pick
        q_carol = "Carol"
        cs_c = b2_text.index(q_carol)
        ce_c = cs_c + len(q_carol)
        founded_op_id = next(
            op["op_id"]
            for op in repo.backend.list_commit_ops(commit_id=c1.commit_id)
            if op["target_id"] == "asrt_founded"
        )

        ops_c2 = [
            GraphOp(
                op_kind=OpKind.OPEN_SCOPE,
                scope_id="scope:hypothesis/transfer",
                target_id="scope:hypothesis/transfer",
                payload={
                    "scope_kind": "hypothesis",
                    "parent_scope_id": "scope:main",
                    "title": "Transfer hypothesis",
                },
                evidence=_span(doc_id, block_2, cs_c, ce_c, q_carol),
            ),
            GraphOp(
                op_kind=OpKind.BIND_MENTION,
                scope_id="scope:main",
                target_id=mid_bob,
                payload={"mention_id": mid_bob, "entity_id": "ent_bob"},
                evidence=_span(doc_id, block_2, cs_c, ce_c, q_carol),
            ),
            GraphOp(
                op_kind=OpKind.REGISTER_DOCUMENT,
                scope_id="scope:main",
                target_id=doc_id,
                payload={
                    "doc_id": doc_id,
                    "version": "v2",
                    "authority": "secondary",
                    "effective_from": "2024-06-01",
                    "content_sha256": sha256_hex("v2 content"),
                },
                evidence=_span(doc_id, block_2, cs_c, ce_c, q_carol),
            ),
            GraphOp(
                op_kind=OpKind.SUPERSEDE_DOCUMENT,
                scope_id="scope:main",
                target_id=doc_id,
                payload={
                    "doc_id": doc_id,
                    "from_version": "v1",
                    "to_version": "v2",
                    "reason": "updated edition",
                    "effective_from": "2024-06-01",
                },
                evidence=_span(doc_id, block_2, cs_c, ce_c, q_carol),
            ),
            GraphOp(
                op_kind=OpKind.ADD_ENTITY,
                scope_id="scope:hypothesis/transfer",
                target_id="ent_carol",
                payload={"entity_id": "ent_carol", "entity_type": "PERSON"},
                evidence=_span(doc_id, block_2, cs_c, ce_c, q_carol),
            ),
            GraphOp(
                op_kind=OpKind.CHERRY_PICK_OP,
                scope_id="scope:hypothesis/transfer",
                target_id="asrt_founded",
                payload={
                    "source_op_id": founded_op_id,
                    "target_scope_id": "scope:hypothesis/transfer",
                },
                evidence=_span(doc_id, block_2, cs_c, ce_c, q_carol),
            ),
        ]
        assert repo.stage_ops(ops_c2).ok
        c2 = repo.commit(
            message="c2 theory and v2",
            reveal_ordinal=2,
            reveal_char_end=ce_c,
            checkpoint_config=CheckpointConfig(enabled=True, interval_commits=1),
            expected_parent_commit_id=c1.commit_id,
        )

        # 6. Branch, tag, conditional ops, stage2 audit
        branch_tip = repo.create_branch("alt", from_rev=c1.commit_id)
        assert branch_tip == c1.commit_id
        assert repo.create_tag("v1.0", rev=c2.commit_id) == c2.commit_id
        repo.register_conditional_ops(
            entry_id="cond_1",
            required_tokens=["tok_a"],
            ops=[
                GraphOp(
                    op_kind=OpKind.ADD_ENTITY,
                    scope_id="scope:main",
                    target_id="ent_extra",
                    payload={"entity_id": "ent_extra", "entity_type": "CONCEPT"},
                )
            ],
            message="conditional",
        )
        assert len(repo.list_unlocked_conditional_ops({"tok_a"})) == 1
        assert repo.list_unlocked_conditional_ops(set()) == []
        repo.backend.append_stage2_audit(
            {
                "run_id": "run_tck_1",
                "reveal_ordinal": 2,
                "tier": "normal",
                "reasons": ["test"],
                "tool_calls": 1,
                "bytes_used": 64,
                "proposed_count": 1,
                "committed_count": 1,
                "rejected_count": 0,
                "commit_id": c2.commit_id,
                "outcome": "committed",
                "rejections": [],
            },
            tool_traces=[
                {
                    "call_index": 0,
                    "tool": "kvcs_log",
                    "args": {"limit": 5},
                    "response_sha256": sha256_hex("ok"),
                    "bytes_used": 64,
                    "truncated": False,
                    "latency_ms": 1.2,
                }
            ],
        )

        # 7. Horizon ordinal + char-end cutoffs + local state parity
        st_char = project_state(repo, max_reveal_ordinal=1, max_char_end=ce_a)
        assert "ent_alice" in st_char.entities
        assert "ent_bob" not in st_char.entities

        st_full = project_state(repo)
        assert "ent_carol" in st_full.entities
        assert "asrt_founded@scope:hypothesis/transfer" in st_full.assertions
        assert st_full.documents[doc_id]["version_key"] == vkey_2

        st_local = project_local_state(
            repo,
            entity_ids=["ent_alice", "ent_acme"],
            assertion_ids=["asrt_founded"],
            doc_ids=[doc_id],
        )
        assert st_local.assertions["asrt_founded"] == st_full.assertions["asrt_founded"]
        assert st_local.documents[doc_id] == st_full.documents[doc_id]

        # 8. TMS impact (tiered: hard -> INVALIDATED, soft -> NEEDS_REVIEW)
        tms = compute_tms_impact_set(
            repo,
            premise_kind=PremiseKind.ASSERTION,
            premise_id="asrt_founded",
            policy="tiered",
        )
        assert "asrt_joined" in tms["invalidated_assertion_ids"]
        assert "asrt_soft" in tms["needs_review_assertion_ids"]

        # 9. Doctor verification (prefix + char cutoff + anchor resolution)
        doc_report = run_doctor(
            repo,
            check_horizons=True,
            check_char_cutoffs=True,
            block_texts={block_1: b1_text, block_2: b2_text},
        )
        assert doc_report.ok, f"Doctor violations: {doc_report.violations}"
        assert doc_report.checked_horizons >= 2
        assert doc_report.checked_char_cutoffs >= 2
        assert doc_report.checked_checkpoints >= 2

        # 10. Explain visibility
        vis_ok = explain_visibility(repo, assertion_id="asrt_founded")
        assert vis_ok.visible and vis_ok.active
        vis_char = explain_visibility(
            repo, assertion_id="asrt_joined", max_reveal_ordinal=1, max_char_end=ce_a
        )
        assert not vis_char.visible
        assert vis_char.reasons[0].code == "POST_HORIZON_CHAR_END"
        vis_doc_v1 = explain_visibility(repo, doc_id=doc_id, version="v1", as_of="2024-06-15")
        assert not vis_doc_v1.selected
        assert vis_doc_v1.reasons[0].code == "DOCUMENT_SUPERSEDED"
        assert vkey_1 != vkey_2

        # 11. QCCE pipeline + retrieval hook + tools + exporter
        qcce_res = QccePipeline(repo).run("Who founded Acme Labs?")
        assert "asrt_founded" in qcce_res.cited_assertion_ids

        idx_hook = InMemoryLexicalRetriever()
        assert repo.backfill_index_hook(idx_hook) > 0
        filtered = HorizonFilteredRetriever(idx_hook, repo).search_candidates(
            "Alice", max_reveal_ordinal=1, max_char_end=ce_a
        )
        assert filtered

        tools = KvcsToolSession(repo, max_reveal_ordinal=2)
        assert tools.kvcs_grep("Alice")["ok"]
        assert tools.kvcs_log(entity_id="ent_alice")["ok"]
        assert tools.kvcs_blame("asrt_founded")["ok"]
        assert tools.kvcs_diff(c1.commit_id, c2.commit_id, mode="rev")["ok"]
        assert build_resume_compact(repo)["active_scope"] == "scope:main"

        exported = export_state(repo, publication=True)
        assert exported["state_hash"] == st_full.state_hash()

        forked = repo.backend.fork_prefix_in_memory(
            max_reveal_ordinal=c2.reveal_ordinal,
            tip_commit_id=c2.commit_id,
        )
        try:
            assert project_state(forked).state_hash() == st_full.state_hash()
        finally:
            forked.close()

        # 12. HTTP JSON-RPC server over arbitrary backend
        with create_http_server(repo, host="127.0.0.1", port=0) as httpd:
            thread = threading.Thread(target=httpd.serve_forever, daemon=True)
            thread.start()
            try:
                with urllib.request.urlopen(f"{httpd.url}/healthz", timeout=10) as hz:
                    assert hz.status == 200
                rpc_doc = _rpc_post(httpd.url, "run_doctor", {})
                assert rpc_doc["result"]["ok"] is True
                rpc_qcce = _rpc_post(
                    httpd.url, "qcce_query", {"question": "Who founded Acme Labs?"}
                )
                assert "asrt_founded" in rpc_qcce["result"]["cited_assertion_ids"]
            finally:
                httpd.shutdown()
                thread.join(timeout=5)

        return st_full.state_hash()
    finally:
        repo.close()
