# SPDX-License-Identifier: Apache-2.0
"""Tests for DecisionCallable, ChatDecisionAdapter, and TMS ReviewJudge primitives."""

from __future__ import annotations

import json
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

import pytest

from kvcs_core import (
    GENERIC_PROFILE,
    ChatResponse,
    GraphOp,
    JustificationRef,
    JustificationRelation,
    KvcsRepository,
    OpKind,
    PremiseKind,
    sha256_hex,
)
from kvcs_core.decisions import (
    ChatDecisionAdapter,
    DecisionCallable,
    DecisionQuestion,
    DecisionResult,
    ReviewEvaluation,
    ReviewVerdict,
    evaluate_impact_review,
    evaluate_tms_reviews,
    select_closed_edges,
)


def _ev(doc_id: str, idx: int, quote: str) -> dict[str, Any]:
    return {
        "doc_id": doc_id,
        "block_id": f"{doc_id}:b1",
        "char_start": idx * 20,
        "char_end": (idx + 1) * 20,
        "quote_sha256": sha256_hex(quote),
        "quote": quote,
    }


def test_custom_decision_callable_class_and_function_with_select_closed_edges() -> None:
    """Custom DecisionCallable class and callable function both work with select_closed_edges."""

    class CustomDecider:
        def decide(
            self,
            *,
            state: str | Mapping[str, Any],
            questions: Sequence[DecisionQuestion],
        ) -> DecisionResult:
            assert state == "ctx"
            answers = {
                q.question_id: {
                    "type": "noul",
                    "noul": 0.9 if q.question_id.endswith("e1") else 0.2,
                }
                for q in questions
            }
            return DecisionResult(model="custom-class", answers=answers, usage={"calls": 1})

    decider_obj = CustomDecider()
    assert isinstance(decider_obj, DecisionCallable)

    selected = select_closed_edges(
        decider_obj,
        state="ctx",
        candidates=[{"id": "e1"}, {"id": "e2"}],
        threshold=0.5,
    )
    assert [item["id"] for item in selected] == ["e1"]
    assert selected[0]["probability"] == pytest.approx(0.9)

    def fn_decider(
        *,
        state: str | Mapping[str, Any],
        questions: Sequence[DecisionQuestion],
    ) -> DecisionResult:
        answers = {
            q.question_id: {
                "type": "noul",
                "noul": 0.8 if q.question_id.endswith("e2") else 0.1,
            }
            for q in questions
        }
        return DecisionResult(model="custom-fn", answers=answers, usage={})

    selected_fn = select_closed_edges(
        fn_decider,  # type: ignore[arg-type]
        state="ctx",
        candidates=[{"id": "e1"}, {"id": "e2"}],
        threshold=0.5,
    )
    assert [item["id"] for item in selected_fn] == ["e2"]


def test_chat_decision_adapter_markdown_fences_and_determinism() -> None:
    """ChatDecisionAdapter prompts deterministically and unwraps markdown-fenced JSON."""
    recorded_messages: list[list[dict[str, str]]] = []

    def fake_chat(
        messages: Sequence[Mapping[str, str]],
        *,
        max_tokens: int,
        reasoning_effort: str | None = None,
    ) -> ChatResponse:
        assert max_tokens == 512
        assert reasoning_effort == "low"
        recorded_messages.append([dict(m) for m in messages])
        payload = {
            "answers": {
                "verdict": {
                    "type": "choice",
                    "choice": "needs_review",
                    "probabilities": {
                        "needs_review": 0.78,
                        "unaffected": 0.12,
                        "insufficient_evidence": 0.10,
                    },
                    "confidence": 0.78,
                },
                "cand_x": {"type": "noul", "noul": 0.85},
            }
        }
        return ChatResponse(
            content=f"```json\n{json.dumps(payload)}\n```",
            prompt_tokens=120,
            completion_tokens=45,
            latency_ms=12.5,
            model_id="local-vllm-qwen",
            provider="vllm",
        )

    adapter = ChatDecisionAdapter(
        fake_chat,
        model="fallback-model",
        max_tokens=512,
        reasoning_effort="low",
    )
    assert isinstance(adapter, DecisionCallable)

    questions = [
        DecisionQuestion(
            question_id="verdict",
            question_type="choice",
            instructions="Classify impact.",
            criteria={
                "needs_review": "Impacted",
                "unaffected": "Unaffected",
                "insufficient_evidence": "Unclear",
            },
        ),
        DecisionQuestion(
            question_id="cand_x",
            question_type="noul",
            instructions="Cite x?",
            criteria={"true": "yes", "false": "no"},
        ),
    ]
    res1 = adapter.decide(state={"b": 2, "a": 1}, questions=questions)
    res2 = adapter.decide(state={"a": 1, "b": 2}, questions=questions)

    assert recorded_messages[0] == recorded_messages[1]
    assert res1.model == "local-vllm-qwen"
    assert res1.latency_ms == pytest.approx(12.5)
    assert res1.usage == {"prompt_tokens": 120, "completion_tokens": 45, "provider": "vllm"}
    assert res1.answers["verdict"]["choice"] == "needs_review"
    assert res1.answers["cand_x"]["noul"] == pytest.approx(0.85)
    assert res2.answers == res1.answers

    empty_res = adapter.decide(state="s", questions=[])
    assert empty_res.answers == {}
    assert len(recorded_messages) == 2


@pytest.mark.parametrize(
    "bad_content",
    [
        '{"answers": {"q1": {"type": "noul", "noul": NaN}}}',
        '{"answers": {"q1": {"type": "noul", "noul": Infinity}}}',
        '{"answers": {"q1": {"type": "noul", "noul": 1.25}}}',
        '{"answers": {}}',
        '{"not_answers": {}}',
        '{"answers": {"q_choice": {"type": "choice", "choice": "a", '
        '"probabilities": {"a": 0.4, "b": 0.4}}}}',
    ],
)
def test_chat_decision_adapter_rejects_malformed_and_invalid_responses(bad_content: str) -> None:
    """ChatDecisionAdapter rejects non-finite values, missing questions, and bad mass."""

    def bad_chat(
        messages: Sequence[Mapping[str, str]],
        *,
        max_tokens: int,
        reasoning_effort: str | None = None,
    ) -> ChatResponse:
        del messages, max_tokens, reasoning_effort
        return ChatResponse(content=bad_content, model_id="fake")

    adapter = ChatDecisionAdapter(bad_chat)
    questions = (
        [
            DecisionQuestion(
                question_id="q_choice",
                question_type="choice",
                instructions="Pick",
                criteria={"a": "A", "b": "B"},
            )
        ]
        if "q_choice" in bad_content
        else [
            DecisionQuestion(
                question_id="q1",
                question_type="noul",
                instructions="Score",
                criteria={"true": "T", "false": "F"},
            )
        ]
    )
    with pytest.raises(ValueError):
        adapter.decide(state="state", questions=questions)


def test_evaluate_impact_review_and_citation_subset_purity() -> None:
    """evaluate_impact_review validates ReviewVerdict, empty candidates, and citation purity."""

    class JudgeDecider:
        def decide(
            self,
            *,
            state: str | Mapping[str, Any],
            questions: Sequence[DecisionQuestion],
        ) -> DecisionResult:
            del state
            answers: dict[str, dict[str, Any]] = {
                "verdict": {
                    "type": "choice",
                    "choice": "unaffected",
                    "probabilities": {
                        "needs_review": 0.1,
                        "unaffected": 0.85,
                        "insufficient_evidence": 0.05,
                    },
                }
            }
            for q in questions:
                if q.question_id == "cite_ev_keep":
                    answers[q.question_id] = {"type": "noul", "noul": 0.82}
                elif q.question_id == "cite_ev_drop":
                    answers[q.question_id] = {"type": "noul", "noul": 0.15}
            return DecisionResult(model="judge-v1", answers=answers, usage={"tokens": 10})

    ev = evaluate_impact_review(
        JudgeDecider(),
        target_id="asrt_target",
        state={"assertion": "a"},
        candidate_evidence_ids=["ev_drop", "ev_keep", "ev_keep"],
        citation_threshold=0.5,
    )
    assert isinstance(ev, ReviewEvaluation)
    assert ev.verdict is ReviewVerdict.UNAFFECTED
    assert ev.cited_evidence_ids == ("ev_keep",)
    assert ev.candidate_evidence_ids == ("ev_drop", "ev_keep")
    assert ev.confidence == pytest.approx(0.85)
    assert ev.to_dict()["verdict"] == "unaffected"
    assert ev.to_dict()["cited_evidence_ids"] == ["ev_keep"]

    ev_empty = evaluate_impact_review(
        JudgeDecider(),
        target_id="asrt_target",
        state="minimal",
        candidate_evidence_ids=[],
    )
    assert ev_empty.verdict is ReviewVerdict.UNAFFECTED
    assert ev_empty.cited_evidence_ids == ()
    assert ev_empty.candidate_evidence_ids == ()

    class RogueCitationDecider:
        def decide(
            self,
            *,
            state: str | Mapping[str, Any],
            questions: Sequence[DecisionQuestion],
        ) -> DecisionResult:
            del state, questions
            return DecisionResult(
                model="rogue",
                answers={
                    "verdict": {
                        "type": "choice",
                        "choice": "needs_review",
                        "probabilities": {
                            "needs_review": 0.9,
                            "unaffected": 0.05,
                            "insufficient_evidence": 0.05,
                        },
                    },
                    "cite_ev_keep": {"type": "noul", "noul": 0.9},
                    "cite_hallucinated": {"type": "noul", "noul": 0.95},
                },
                usage={},
            )

    with pytest.raises(ValueError, match="Unexpected citation"):
        evaluate_impact_review(
            RogueCitationDecider(),
            target_id="asrt_target",
            state="ctx",
            candidate_evidence_ids=["ev_keep"],
        )


def test_evaluate_tms_reviews_e2e_k10_and_horizon_safety(tmp_path: Path) -> None:
    """evaluate_tms_reviews filters to NEEDS_REVIEW, strips quotes by default, and obeys horizon."""
    repo = KvcsRepository.init(
        tmp_path / "tms_review.sqlite",
        work_id="tms_review",
        edition_key="tms_review",
        profile=GENERIC_PROFILE,
    )
    try:
        secret_root = "SECRET_ROOT_PROSE_NEVER_LEAK"
        secret_soft1 = "SECRET_SOFT1_PROSE_NEVER_LEAK"
        secret_soft2 = "SECRET_SOFT2_FUTURE_PROSE"
        assert repo.stage_ops(
            [
                GraphOp(
                    op_kind=OpKind.ADD_ENTITY,
                    scope_id="scope:main",
                    target_id="ent_alpha",
                    payload={"entity_id": "ent_alpha", "entity_type": "CONCEPT"},
                    evidence=_ev("doc:r", 0, "entity prose"),
                ),
                GraphOp(
                    op_kind=OpKind.ADD_ASSERTION,
                    scope_id="scope:main",
                    target_id="asrt_root",
                    payload={
                        "assertion_id": "asrt_root",
                        "subject_id": "ent_alpha",
                        "predicate": "STATES",
                        "object_ref": "premise_v1",
                        "epistemic_status": "OBSERVED",
                    },
                    evidence=_ev("doc:r", 1, secret_root),
                ),
                GraphOp(
                    op_kind=OpKind.ADD_ASSERTION,
                    scope_id="scope:main",
                    target_id="asrt_hard",
                    payload={
                        "assertion_id": "asrt_hard",
                        "subject_id": "ent_alpha",
                        "predicate": "DERIVES",
                        "object_ref": "hard_dep",
                        "epistemic_status": "HYPOTHESIZED",
                    },
                    evidence=_ev("doc:r", 2, "hard dep prose"),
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
                    target_id="asrt_soft_1",
                    payload={
                        "assertion_id": "asrt_soft_1",
                        "subject_id": "ent_alpha",
                        "predicate": "ASSUMES",
                        "object_ref": "soft_dep_1",
                        "epistemic_status": "INFERRED",
                    },
                    evidence=_ev("doc:r", 3, secret_soft1),
                    premise_refs=(
                        JustificationRef(
                            premise_kind=PremiseKind.ASSERTION,
                            premise_id="asrt_root",
                            relation=JustificationRelation.ASSUMES,
                        ),
                    ),
                ),
            ]
        ).ok
        repo.commit(message="ordinal 1", reveal_ordinal=1)

        assert repo.stage_ops(
            [
                GraphOp(
                    op_kind=OpKind.ADD_ASSERTION,
                    scope_id="scope:main",
                    target_id="asrt_soft_2",
                    payload={
                        "assertion_id": "asrt_soft_2",
                        "subject_id": "ent_alpha",
                        "predicate": "SUPPORTS",
                        "object_ref": "soft_dep_2",
                        "epistemic_status": "INFERRED",
                    },
                    evidence=_ev("doc:r", 4, secret_soft2),
                    premise_refs=(
                        JustificationRef(
                            premise_kind=PremiseKind.ASSERTION,
                            premise_id="asrt_root",
                            relation=JustificationRelation.SUPPORTS,
                        ),
                    ),
                ),
            ]
        ).ok
        repo.commit(message="ordinal 2", reveal_ordinal=2)

        seen_states: list[str] = []

        def fake_chat(
            messages: Sequence[Mapping[str, str]],
            *,
            max_tokens: int,
            reasoning_effort: str | None = None,
        ) -> ChatResponse:
            del max_tokens, reasoning_effort
            user_obj = json.loads(messages[1]["content"])
            seen_states.append(str(user_obj["state"]))
            q_ids = list(user_obj["questions"].keys())
            answers: dict[str, Any] = {
                "verdict": {
                    "type": "choice",
                    "choice": "needs_review",
                    "probabilities": {
                        "needs_review": 0.9,
                        "unaffected": 0.05,
                        "insufficient_evidence": 0.05,
                    },
                }
            }
            for qid in q_ids:
                if qid.startswith("cite_"):
                    eid = qid[len("cite_") :]
                    answers[qid] = {
                        "type": "noul",
                        "noul": 0.88 if eid == "asrt_root" else 0.3,
                    }
            return ChatResponse(
                content=json.dumps({"answers": answers}),
                model_id="chat-review-judge",
            )

        judge = ChatDecisionAdapter(fake_chat)

        # Horizon = 1: only asrt_soft_1 is visible; asrt_hard is INVALIDATED (skipped);
        # verbatim quotes are stripped by default (K-10).
        evals_h1 = evaluate_tms_reviews(
            repo,
            judge,
            premise_kind=PremiseKind.ASSERTION,
            premise_id="asrt_root",
            max_reveal_ordinal=1,
            threshold=0.5,
        )
        assert [e.target_id for e in evals_h1] == ["asrt_soft_1"]
        assert evals_h1[0].verdict is ReviewVerdict.NEEDS_REVIEW
        assert evals_h1[0].cited_evidence_ids == ("asrt_root",)
        assert "asrt_soft_1" in evals_h1[0].candidate_evidence_ids
        assert "asrt_root" in evals_h1[0].candidate_evidence_ids
        assert secret_root not in seen_states[0]
        assert secret_soft1 not in seen_states[0]
        assert secret_soft2 not in seen_states[0]
        assert "asrt_soft_2" not in seen_states[0]

        # Full horizon with max_items=1
        evals_capped = evaluate_tms_reviews(
            repo,
            judge,
            premise_kind=PremiseKind.ASSERTION,
            premise_id="asrt_root",
            max_items=1,
        )
        assert [e.target_id for e in evals_capped] == ["asrt_soft_1"]

        # Full horizon with explicit include_quotes=True
        seen_states.clear()
        evals_full = evaluate_tms_reviews(
            repo,
            judge,
            premise_kind=PremiseKind.ASSERTION,
            premise_id="asrt_root",
            include_quotes=True,
        )
        assert [e.target_id for e in evals_full] == ["asrt_soft_1", "asrt_soft_2"]
        assert any(secret_soft1 in s for s in seen_states)
        assert any(secret_soft2 in s for s in seen_states)
    finally:
        repo.close()
