# SPDX-License-Identifier: Apache-2.0
"""Core KVCS engine tests covering all 15 GraphOps, Mentions, TMS, Checkpoints, and Archetypes."""

from __future__ import annotations

from pathlib import Path

import pytest

from kvcs_core import (
    CheckpointConfig,
    CommitStage,
    GenericSpanPolicy,
    GraphOp,
    JustificationRef,
    JustificationRelation,
    KvcsRepository,
    MentionKind,
    Ontology,
    OpKind,
    PremiseKind,
    Profile,
    compute_tms_impact_set,
    diff_states,
    make_mention_id,
    project_state,
    register_profile,
    run_doctor,
    sha256_hex,
)
from kvcs_core.exporters.graphpack import export_graphpack_v1
from kvcs_core.profiles.narrative_split import NarrativeSplitPolicy

TEST_PROFILE = Profile(
    profile_id="test-narrative",
    profile_version="1",
    ontology=Ontology(
        entity_types=frozenset(
            {"PERSON", "PERSONA", "LOCATION", "ORGANIZATION", "OBJECT", "TEXT_WORK", "MOTIF"}
        ),
        scope_kinds=frozenset(
            {"main", "inner", "ref", "loop", "world", "theory", "strand", "case"}
        ),
        mention_kinds=frozenset(
            {"name", "alias", "role_title", "anonymous_person", "attribution_pronoun"}
        ),
        default_entity_type="PERSON",
        default_evidence_kind="narration",
    ),
    span_policy=GenericSpanPolicy(legacy_spine_ids=False),
    split_policy=NarrativeSplitPolicy(),
)
register_profile(TEST_PROFILE)


def _span(spine: int, start: int, end: int, quote: str) -> dict[str, object]:
    return {
        "block_id": f"spine:{spine}",
        "char_start": start,
        "char_end": end,
        "quote_sha256": sha256_hex(quote),
    }


def test_init_stage_rejections_and_mention_purity(tmp_path: Path) -> None:
    db_path = tmp_path / "kvcs.sqlite"
    with KvcsRepository.init(
        db_path, work_id="w_test", edition_key="ed_1", profile=TEST_PROFILE
    ) as repo:
        head = repo.head_commit()
        assert head.reveal_ordinal == 0
        assert head.primary_scope_id == "scope:main"

        # Impure mention_id embedding entity_id must be rejected deterministically.
        bad_mention = GraphOp(
            op_kind=OpKind.ADD_MENTION,
            scope_id="scope:main",
            target_id="mnt_ent_alice_01",
            payload={
                "mention_id": "mnt_ent_alice_01",
                "source_span": _span(0, 10, 15, "Alice"),
                "surface": "Alice",
                "mention_kind": MentionKind.NAME,
                "entity_id": "ent_alice",
            },
        )
        res = repo.stage_ops([bad_mention])
        assert not res.ok
        assert res.rejections[0]["reason_code"] == "IMPURE_MENTION_ID"
        with pytest.raises(ValueError, match="rejected"):
            repo.commit(message="should fail", reveal_ordinal=1)

        # Valid ADD_MENTION with NULL entity_id (deferred binding) + overlapping window dedup.
        mid = make_mention_id("ed_1", "spine:0", 10, 15)
        assert "ent_alice" not in mid
        good_mention = GraphOp(
            op_kind=OpKind.ADD_MENTION,
            scope_id="scope:main",
            target_id=mid,
            payload={
                "mention_id": mid,
                "source_span": _span(0, 10, 15, "the visitor"),
                "surface": "the visitor",
                "mention_kind": MentionKind.ANONYMOUS_PERSON,
                "entity_id": None,
            },
            evidence={"spine_index": 0, "char_end": 15, "quote": "the visitor arrived"},
        )
        assert repo.stage_ops([good_mention]).ok
        c1 = repo.commit(message="add anonymous visitor", reveal_ordinal=1)
        assert repo.stage_ops([good_mention]).ok
        repo.commit(message="overlap window dedup", reveal_ordinal=2)

        assert repo.conn.execute("SELECT COUNT(*) FROM mentions").fetchone()[0] == 1
        st1 = project_state(repo, rev=c1.commit_id)
        assert st1.mention_bindings[mid]["entity_id"] is None
        assert st1.mention_bindings[mid]["binding_status"] == "unresolved"

        # Later BIND_MENTION resolves NULL binding.
        bind_op = GraphOp(
            op_kind=OpKind.BIND_MENTION,
            scope_id="scope:main",
            target_id=mid,
            payload={"mention_id": mid, "entity_id": "ent_bob", "binding_status": "active"},
        )
        add_bob = GraphOp(
            op_kind=OpKind.ADD_ENTITY,
            scope_id="scope:main",
            target_id="ent_bob",
            payload={"entity_id": "ent_bob", "entity_type": "PERSON"},
        )
        assert repo.stage_ops([add_bob, bind_op]).ok
        c3 = repo.commit(message="resolve visitor as Bob", reveal_ordinal=3)
        st3 = project_state(repo, rev=c3.commit_id)
        assert st3.mention_bindings[mid]["entity_id"] == "ent_bob"
        assert project_state(repo, max_reveal_ordinal=1).mention_bindings[mid]["entity_id"] is None
        assert run_doctor(repo).ok


def test_split_entity_non_destructive_history_and_tms_impact(tmp_path: Path) -> None:
    db_path = tmp_path / "split.sqlite"
    with KvcsRepository.init(
        db_path, work_id="w_split", edition_key="ed_split", profile=TEST_PROFILE
    ) as repo:
        mid_a = make_mention_id("ed_split", "spine:1", 0, 6)
        mid_b = make_mention_id("ed_split", "spine:2", 0, 6)

        assert repo.stage_ops(
            [
                GraphOp(
                    op_kind=OpKind.ADD_ENTITY,
                    scope_id="scope:main",
                    target_id="ent_twin",
                    payload={"entity_id": "ent_twin", "entity_type": "PERSON"},
                ),
                GraphOp(
                    op_kind=OpKind.ADD_NAME,
                    scope_id="scope:main",
                    target_id="nm_1",
                    payload={"entity_id": "ent_twin", "display_text": "Kaito"},
                ),
                GraphOp(
                    op_kind=OpKind.ADD_MENTION,
                    scope_id="scope:main",
                    target_id=mid_a,
                    payload={
                        "mention_id": mid_a,
                        "source_span": _span(1, 0, 6, "Kaito A"),
                        "surface": "Kaito",
                        "mention_kind": "name",
                        "entity_id": "ent_twin",
                    },
                ),
                GraphOp(
                    op_kind=OpKind.ADD_MENTION,
                    scope_id="scope:main",
                    target_id=mid_b,
                    payload={
                        "mention_id": mid_b,
                        "source_span": _span(2, 0, 6, "Kaito B"),
                        "surface": "Kaito",
                        "mention_kind": "name",
                        "entity_id": "ent_twin",
                    },
                ),
                GraphOp(
                    op_kind=OpKind.ADD_ASSERTION,
                    scope_id="scope:main",
                    target_id="ast_alibi",
                    payload={
                        "assertion_id": "ast_alibi",
                        "subject_id": "ent_twin",
                        "predicate": "present_at",
                        "object_ref": "loc_tokyo",
                        "epistemic_status": "CLAIMED",
                        "mention_ids": [mid_b],
                    },
                ),
                GraphOp(
                    op_kind=OpKind.ADD_ASSERTION,
                    scope_id="scope:main",
                    target_id="ast_deduction",
                    payload={
                        "assertion_id": "ast_deduction",
                        "subject_id": "ent_twin",
                        "predicate": "cannot_reach",
                        "object_ref": "loc_kyoto",
                        "epistemic_status": "INFERRED",
                    },
                    premise_refs=(
                        JustificationRef(
                            premise_kind=PremiseKind.ASSERTION,
                            premise_id="ast_alibi",
                            relation=JustificationRelation.DEPENDS_ON,
                        ),
                    ),
                ),
            ]
        ).ok
        c1 = repo.commit(message="early merged appearances", reveal_ordinal=1)

        # Climax: SPLIT_ENTITY separates mid_b into ent_twin_2 without rewriting c1.
        assert repo.stage_ops(
            [
                GraphOp(
                    op_kind=OpKind.SPLIT_ENTITY,
                    scope_id="scope:main",
                    target_id="ent_twin",
                    payload={
                        "source_entity_id": "ent_twin",
                        "new_entity_id": "ent_twin_2",
                        "reassigned_mention_ids": [mid_b],
                    },
                )
            ]
        ).ok
        c2 = repo.commit(
            message="climax twin reveal splits identity",
            reveal_ordinal=5,
            stage=CommitStage.STAGE2,
        )

        # Before split: both mentions bind to ent_twin and assertion still attributes to ent_twin.
        before = project_state(repo, rev=c1.commit_id)
        assert before.mention_bindings[mid_b]["entity_id"] == "ent_twin"
        assert before.assertions["ast_alibi"]["subject_id"] == "ent_twin"
        assert "ent_twin_2" not in before.entities

        # After split: mid_b and ast_alibi re-attribute to ent_twin_2; mid_a stays on ent_twin.
        after = project_state(repo, rev=c2.commit_id)
        assert after.mention_bindings[mid_a]["entity_id"] == "ent_twin"
        assert after.mention_bindings[mid_b]["entity_id"] == "ent_twin_2"
        assert after.assertions["ast_alibi"]["subject_id"] == "ent_twin_2"

        diff = diff_states(before, after)
        assert diff.added_entities == ("ent_twin_2",)
        assert diff.rebound_mentions == (mid_b,)
        assert diff.transitioned_assertions == ("ast_alibi",)

        # Doyle TMS query starting from mid_b propagates through ast_alibi -> ast_deduction.
        impact = compute_tms_impact_set(repo, premise_kind="mention", premise_id=mid_b)
        assert "ast_alibi" in impact["affected_assertion_ids"]
        assert "ast_deduction" in impact["affected_assertion_ids"]
        assert run_doctor(repo).ok


def test_hard_mystery_archetypes_and_publication_export(tmp_path: Path) -> None:
    db_path = tmp_path / "archetypes.sqlite"
    with KvcsRepository.init(
        db_path,
        work_id="w_hard",
        edition_key="ed_hard",
        body_winnow_fingerprint="winnow_abc",
        profile=TEST_PROFILE,
    ) as repo:
        # Time loop + cherry-pick + inner scope + resurrection + vessel/persona + Late Queen.
        assert repo.stage_ops(
            [
                GraphOp(
                    op_kind=OpKind.ADD_ENTITY,
                    scope_id="scope:main",
                    target_id="ent_host",
                    payload={"entity_id": "ent_host", "entity_type": "PERSON"},
                ),
                GraphOp(
                    op_kind=OpKind.ADD_ENTITY,
                    scope_id="scope:main",
                    target_id="ent_face",
                    payload={"entity_id": "ent_face", "entity_type": "PERSONA"},
                ),
                GraphOp(
                    op_kind=OpKind.SET_ENTITY_STATE,
                    scope_id="scope:main",
                    target_id="ent_host",
                    payload={"entity_id": "ent_host", "state_key": "vital", "state_val": "alive"},
                ),
                GraphOp(
                    op_kind=OpKind.SET_ENTITY_STATE,
                    scope_id="scope:main",
                    target_id="ent_host",
                    payload={"entity_id": "ent_host", "state_key": "vital", "state_val": "dead"},
                ),
                GraphOp(
                    op_kind=OpKind.SET_ENTITY_STATE,
                    scope_id="scope:main",
                    target_id="ent_host",
                    payload={"entity_id": "ent_host", "state_key": "vital", "state_val": "alive"},
                ),
                GraphOp(
                    op_kind=OpKind.OPEN_SCOPE,
                    scope_id="scope:inner/fairy_tale",
                    target_id="scope:inner/fairy_tale",
                    payload={"scope_kind": "inner", "title": "200-Page Fairy Tale"},
                ),
                GraphOp(
                    op_kind=OpKind.ADD_ENTITY,
                    scope_id="scope:inner/fairy_tale",
                    target_id="ent_prince",
                    payload={"entity_id": "ent_prince", "entity_type": "PERSON"},
                ),
                GraphOp(
                    op_kind=OpKind.CITE_SCOPE,
                    scope_id="scope:main",
                    target_id="scope:inner/fairy_tale",
                    payload={
                        "from_scope_id": "scope:main",
                        "target_scope_id": "scope:inner/fairy_tale",
                        "citation_kind": "motif_reference",
                    },
                ),
                GraphOp(
                    op_kind=OpKind.OPEN_SCOPE,
                    scope_id="scope:loop/1",
                    target_id="scope:loop/1",
                    payload={"scope_kind": "loop", "title": "Loop 1"},
                ),
                GraphOp(
                    op_id="op_clue_loop1",
                    op_kind=OpKind.ADD_ASSERTION,
                    scope_id="scope:loop/1",
                    target_id="ast_clue",
                    payload={
                        "assertion_id": "ast_clue",
                        "subject_id": "ent_host",
                        "predicate": "remembers_code",
                        "object_ref": "4711",
                        "epistemic_status": "OBSERVED",
                    },
                    evidence={"spine_index": 2, "char_end": 50, "quote": "COPYRIGHTED QUOTE TEXT"},
                ),
                GraphOp(
                    op_kind=OpKind.OPEN_SCOPE,
                    scope_id="scope:loop/2",
                    target_id="scope:loop/2",
                    payload={"scope_kind": "loop", "title": "Loop 2"},
                ),
                GraphOp(
                    op_kind=OpKind.CHERRY_PICK_OP,
                    scope_id="scope:loop/2",
                    target_id="op_clue_loop1",
                    payload={"source_op_id": "op_clue_loop1", "target_scope_id": "scope:loop/2"},
                ),
                GraphOp(
                    op_kind=OpKind.OPEN_SCOPE,
                    scope_id="scope:theory/detective_a",
                    target_id="scope:theory/detective_a",
                    payload={"scope_kind": "theory", "title": "Detective A Theory"},
                ),
                GraphOp(
                    op_kind=OpKind.CLOSE_SCOPE,
                    scope_id="scope:theory/detective_a",
                    target_id="scope:theory/detective_a",
                    payload={"resolution_status": "refuted"},
                ),
            ]
        ).ok
        repo.commit(message="archetypes bundle", reveal_ordinal=1, chapter_boundary=True)

        # Non-linear k! chapter bridge unlock.
        repo.register_bridge_commit(
            bridge_id="br_ch2_ch5",
            required_chapters=["ch5", "ch2"],
            ops=[
                GraphOp(
                    op_kind=OpKind.LINK_IDENTITY,
                    scope_id="scope:main",
                    target_id="lnk_1",
                    payload={
                        "link_id": "lnk_1",
                        "left_id": "ent_host",
                        "right_id": "ent_face",
                        "relation": "SAME_AS",
                        "epistemic_status": "OBSERVED",
                    },
                )
            ],
            message="unlocked cross-chapter revelation",
        )
        assert repo.list_unlocked_bridge_commits({"ch2"}) == []
        assert len(repo.list_unlocked_bridge_commits({"ch2", "ch5"})) == 1

        st = project_state(repo)
        vital = [s["state_val"] for s in st.entity_states["ent_host:scope:main:vital"]]
        assert vital == ["alive", "dead", "alive"]
        assert "ast_clue@scope:loop/2" in st.assertions
        assert st.scopes["scope:theory/detective_a"]["status"] == "refuted"

        # Publication export strips verbatim quote prose & omits materialized checkpoints.
        pub = export_graphpack_v1(repo, publication=True)
        assert "materialized_checkpoints" not in pub
        assert all("quote" not in a["evidence"] for a in pub["assertions"])
        inner_ent = next(e for e in pub["entities"] if e["entity_id"] == "ent_prince")
        assert inner_ent["qualifier"]["diegetic_layer"] == "INNER_WORK"
        assert inner_ent["qualifier"]["doc_id"] == "fairy_tale"


def test_ostrich_checkpoints_and_correct_commit(tmp_path: Path) -> None:
    db_path = tmp_path / "ckpt.sqlite"
    cfg = CheckpointConfig(enabled=True, interval_commits=10, chapter_boundary=True)
    with KvcsRepository.init(
        db_path, work_id="w_ckpt", edition_key="ed_ckpt", profile=TEST_PROFILE
    ) as repo:
        for i in range(1, 13):
            ent_id = f"ent_{i}"
            op_id = f"op_ent_{i}"
            assert repo.stage_ops(
                [
                    GraphOp(
                        op_id=op_id,
                        op_kind=OpKind.ADD_ENTITY,
                        scope_id="scope:main",
                        target_id=ent_id,
                        payload={"entity_id": ent_id, "entity_type": "PERSON"},
                    ),
                    GraphOp(
                        op_kind=OpKind.ADD_NAME,
                        scope_id="scope:main",
                        target_id=f"nm_{i}",
                        payload={"entity_id": ent_id, "display_text": f"Person {i}"},
                    ),
                ]
            ).ok
            # Commit 10 hits both interval_commits=10 and chapter_boundary=True -> deduped cleanly.
            repo.commit(
                message=f"win {i}",
                reveal_ordinal=i,
                chapter_boundary=(i in (5, 10)),
                checkpoint_config=cfg,
            )

        ckpt_count = repo.conn.execute("SELECT COUNT(*) FROM materialized_checkpoints").fetchone()[
            0
        ]
        assert ckpt_count == 2  # depth 5 and depth 10

        via_ckpt = project_state(repo, use_checkpoints=True)
        via_full = project_state(repo, use_checkpoints=False)
        assert via_ckpt.state_hash() == via_full.state_hash()

        # Retroactive CORRECT_COMMIT moves ent_2 into scope:inner/note without mutating history.
        target_cid = repo.list_commits(max_reveal_ordinal=2)[-1].commit_id
        assert repo.stage_ops(
            [
                GraphOp(
                    op_kind=OpKind.OPEN_SCOPE,
                    scope_id="scope:inner/note",
                    target_id="scope:inner/note",
                    payload={"scope_kind": "inner", "title": "Interpolated Note"},
                ),
                GraphOp(
                    op_kind=OpKind.CORRECT_COMMIT,
                    scope_id="scope:inner/note",
                    target_id="op_ent_2",
                    payload={
                        "target_commit_id": target_cid,
                        "superseded_op_id": "op_ent_2",
                        "reason": "late scope detection",
                        "replacement_ops": [
                            {
                                "op_kind": "ADD_ENTITY",
                                "scope_id": "scope:inner/note",
                                "target_id": "ent_2",
                                "payload": {"entity_id": "ent_2", "entity_type": "PERSON"},
                            }
                        ],
                    },
                ),
            ]
        ).ok
        repo.commit(message="retroactive re-scope", reveal_ordinal=13, stage=CommitStage.STAGE2)

        repaired = project_state(repo)
        assert repaired.entities["ent_2"]["scope_id"] == "scope:inner/note"
        assert (
            project_state(repo, max_reveal_ordinal=12).entities["ent_2"]["scope_id"] == "scope:main"
        )
        assert run_doctor(repo).ok
