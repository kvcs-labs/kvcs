# SPDX-License-Identifier: Apache-2.0
"""Decision model protocols, HTTP/chat adapters, and TMS review judgment primitives."""

from __future__ import annotations

import http.client
import json
import math
import time
import urllib.error
import urllib.request
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from enum import StrEnum
from typing import Any, Protocol, runtime_checkable

from kvcs_core.llm_env import resolve_api_key_value
from kvcs_core.llm_transport import LlmChatCallable, parse_strict_json_object
from kvcs_core.projector import compute_tms_impact_set, project_state

__all__ = [
    "ChatDecisionAdapter",
    "DecisionCallable",
    "DecisionClient",
    "DecisionQuestion",
    "DecisionResult",
    "ReviewEvaluation",
    "ReviewVerdict",
    "evaluate_impact_review",
    "evaluate_tms_reviews",
    "select_closed_edges",
]

_DEFAULT_NOUL_INSTRUCTIONS = (
    "Does candidate {candidate_id} represent a valid grounded edge supported by the state?"
)
_DEFAULT_NOUL_CRITERIA = {
    "true": "The candidate edge is directly supported by the supplied state.",
    "false": "The candidate edge is unsupported or contradicted by the supplied state.",
}
_DEFAULT_ADAPTER_SYSTEM_PROMPT = (
    "You are a deterministic structured decision evaluator. "
    "Return ONLY a strict JSON object of the form "
    '{"answers": {"<question_id>": ...}} with finite probabilities in [0.0, 1.0]. '
    'For "noul" questions, return {"type": "noul", "noul": <float>}. '
    'For "choice" questions, return {"type": "choice", "choice": "<label>", '
    '"probabilities": {"<label>": <float>, ...}} where probabilities sum to 1.0.'
)


@dataclass(frozen=True, slots=True)
class DecisionQuestion:
    """Structured decision question submitted to a decision model."""

    question_id: str
    question_type: str
    instructions: str
    criteria: Mapping[str, str]

    def to_payload(self) -> dict[str, Any]:
        """Serialize question to OpenRouter/Gemini Decisions schema."""
        if self.question_type not in ("noul", "choice"):
            raise ValueError(f"Unsupported decision question_type: {self.question_type!r}")
        return {
            "type": self.question_type,
            "instructions": self.instructions,
            "criteria": {str(k): str(v) for k, v in self.criteria.items()},
        }


@dataclass(frozen=True, slots=True)
class DecisionResult:
    """Normalized structured probability response from a decision model."""

    model: str
    answers: dict[str, dict[str, Any]]
    usage: dict[str, Any]
    latency_ms: float = 0.0


@runtime_checkable
class DecisionCallable(Protocol):
    """Protocol implemented by HTTP decision clients, chat adapters, and test fakes."""

    def decide(
        self,
        *,
        state: str | Mapping[str, Any],
        questions: Sequence[DecisionQuestion],
    ) -> DecisionResult:
        """Evaluate *questions* against *state* and return normalized probabilities."""


class ReviewVerdict(StrEnum):
    """Three-way classification verdict for TMS downstream impact review."""

    NEEDS_REVIEW = "needs_review"
    UNAFFECTED = "unaffected"
    INSUFFICIENT_EVIDENCE = "insufficient_evidence"


_DEFAULT_REVIEW_CRITERIA: dict[str, str] = {
    ReviewVerdict.NEEDS_REVIEW.value: (
        "The upstream premise change meaningfully impacts or invalidates the target assertion."
    ),
    ReviewVerdict.UNAFFECTED.value: (
        "The target assertion remains valid and independent of the upstream premise change."
    ),
    ReviewVerdict.INSUFFICIENT_EVIDENCE.value: (
        "Available evidence within the horizon is insufficient to determine impact."
    ),
}
_DEFAULT_CITATION_CRITERIA: dict[str, str] = {
    "true": "The candidate evidence is minimally necessary to justify the review verdict.",
    "false": "The candidate evidence is unnecessary or irrelevant to the review verdict.",
}


@dataclass(frozen=True, slots=True)
class ReviewEvaluation:
    """Structured result of a TMS impact review judgment with minimal evidence citations."""

    target_id: str
    verdict: ReviewVerdict
    probabilities: dict[str, float]
    cited_evidence_ids: tuple[str, ...]
    candidate_evidence_ids: tuple[str, ...]
    confidence: float
    model: str
    latency_ms: float = 0.0
    usage: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        """Serialize evaluation into a JSON-compatible dictionary."""
        return {
            "target_id": self.target_id,
            "verdict": str(self.verdict),
            "probabilities": dict(self.probabilities),
            "cited_evidence_ids": list(self.cited_evidence_ids),
            "candidate_evidence_ids": list(self.candidate_evidence_ids),
            "confidence": self.confidence,
            "model": self.model,
            "latency_ms": self.latency_ms,
            "usage": dict(self.usage),
        }


def _validate_probability(value: Any, *, field_name: str) -> float:
    if isinstance(value, bool) or not isinstance(value, int | float):
        raise ValueError(f"Invalid probability for {field_name}: {value!r}")
    prob = float(value)
    if not math.isfinite(prob) or prob < 0.0 or prob > 1.0:
        raise ValueError(f"Out-of-range probability for {field_name}: {prob!r}")
    return prob


def _reject_nonfinite(token: str) -> Any:
    raise ValueError(f"Non-finite JSON constant rejected: {token!r}")


def _infer_wire_format(endpoint: str, model: str, wire_format: str) -> str:
    fmt = wire_format.strip().lower()
    if fmt in ("openrouter", "gemini"):
        return fmt
    if fmt != "auto":
        raise ValueError(f"Unsupported wire_format: {wire_format!r}")
    ep_lower = endpoint.lower()
    if "generativelanguage.googleapis.com" in ep_lower or "gemini" in model.lower():
        return "gemini"
    return "openrouter"


def _normalize_answers(
    questions: Sequence[DecisionQuestion],
    raw_answers: Mapping[str, Any],
) -> dict[str, dict[str, Any]]:
    out: dict[str, dict[str, Any]] = {}
    for q in questions:
        if q.question_id not in raw_answers:
            raise ValueError(f"Missing decision answer for question {q.question_id!r}")
        ans = raw_answers[q.question_id]
        if not isinstance(ans, Mapping):
            raise ValueError(f"Decision answer for {q.question_id!r} must be a mapping")
        qtype = str(ans.get("type") or q.question_type)
        if qtype != q.question_type:
            raise ValueError(
                f"Mismatched answer type for {q.question_id!r}: {qtype!r} != {q.question_type!r}"
            )
        if qtype == "noul":
            prob = _validate_probability(ans.get("noul"), field_name=f"{q.question_id}.noul")
            norm: dict[str, Any] = {"type": "noul", "noul": prob}
            if "confidence" in ans and ans["confidence"] is not None:
                norm["confidence"] = _validate_probability(
                    ans["confidence"], field_name=f"{q.question_id}.confidence"
                )
            out[q.question_id] = norm
        else:
            probs_raw = ans.get("probabilities")
            if not isinstance(probs_raw, Mapping) or not probs_raw:
                raise ValueError(f"Missing choice probabilities for {q.question_id!r}")
            probs = {
                str(k): _validate_probability(v, field_name=f"{q.question_id}.probabilities[{k}]")
                for k, v in probs_raw.items()
            }
            mass = sum(probs.values())
            if abs(mass - 1.0) > 0.05:
                raise ValueError(
                    f"Choice probability mass deviates from 1.0 for {q.question_id!r}: {mass}"
                )
            choice = str(ans.get("choice") or max(probs, key=lambda k: probs[k]))
            if choice not in probs:
                raise ValueError(
                    f"Choice {choice!r} missing from probabilities for {q.question_id!r}"
                )
            norm = {"type": "choice", "choice": choice, "probabilities": probs}
            if "confidence" in ans and ans["confidence"] is not None:
                norm["confidence"] = _validate_probability(
                    ans["confidence"], field_name=f"{q.question_id}.confidence"
                )
            out[q.question_id] = norm
    return out


class DecisionClient:
    """HTTP client supporting OpenRouter Decisions and Google AI Studio Gemini Decision APIs."""

    def __init__(
        self,
        *,
        endpoint: str,
        model: str,
        api_key: str | None = None,
        api_key_env: str | None = None,
        wire_format: str = "auto",
        timeout_seconds: int = 60,
        max_retries: int = 3,
        bypass_proxy: bool = False,
    ) -> None:
        if not endpoint.strip():
            raise ValueError("Decision endpoint must be non-empty")
        if not model.strip():
            raise ValueError("Decision model must be non-empty")
        self.endpoint = endpoint.strip()
        self.model = model.strip()
        self.wire_format = _infer_wire_format(self.endpoint, self.model, wire_format)
        env_name = api_key_env or (
            "GEMINI_API_KEY" if self.wire_format == "gemini" else "OPENROUTER_API_KEY"
        )
        resolved = api_key if api_key is not None else resolve_api_key_value(env_name)
        if not resolved:
            raise RuntimeError(f"Missing decision API key in environment variable {env_name!r}")
        self.api_key = resolved
        self.timeout_seconds = max(1, int(timeout_seconds))
        self.max_retries = max(1, int(max_retries))
        self.bypass_proxy = bool(bypass_proxy)

    def _build_request(
        self,
        *,
        state: str | Mapping[str, Any],
        questions: Sequence[DecisionQuestion],
    ) -> urllib.request.Request:
        state_text = state if isinstance(state, str) else json.dumps(state, sort_keys=True)
        q_map = {q.question_id: q.to_payload() for q in questions}
        headers = {
            "Content-Type": "application/json",
            "User-Agent": "kvcs/0.1",
            "Connection": "close",
        }
        if self.wire_format == "gemini":
            headers["x-goog-api-key"] = self.api_key
            prompt_payload = {
                "model": self.model,
                "state": state_text,
                "questions": q_map,
                "response_schema": "decisions_v1",
            }
            body_dict: dict[str, Any] = {
                "contents": [
                    {
                        "role": "user",
                        "parts": [{"text": json.dumps(prompt_payload, sort_keys=True)}],
                    }
                ],
                "generationConfig": {
                    "temperature": 0.0,
                    "responseMimeType": "application/json",
                },
            }
        else:
            headers["Authorization"] = f"Bearer {self.api_key}"
            body_dict = {
                "model": self.model,
                "state": state_text,
                "questions": q_map,
            }
        data = json.dumps(body_dict).encode("utf-8")
        return urllib.request.Request(self.endpoint, data=data, headers=headers, method="POST")

    def _parse_response(
        self,
        raw_bytes: bytes,
        questions: Sequence[DecisionQuestion],
        latency_ms: float,
    ) -> DecisionResult:
        parsed = json.loads(raw_bytes.decode("utf-8"), parse_constant=_reject_nonfinite)
        if not isinstance(parsed, Mapping):
            raise ValueError("Decision response must be a JSON object")
        if parsed.get("error"):
            raise ValueError(f"Decision API returned error: {parsed['error']}")

        if "answers" in parsed and isinstance(parsed["answers"], Mapping):
            raw_answers = parsed["answers"]
            model_name = str(parsed.get("model") or self.model)
            usage = dict(parsed.get("usage") or {})
        elif self.wire_format == "gemini" and "candidates" in parsed:
            candidates = parsed.get("candidates") or []
            if not candidates:
                raise ValueError("Gemini decision response contained no candidates")
            parts = ((candidates[0].get("content") or {}).get("parts")) or []
            text_blob = "".join(str(p.get("text") or "") for p in parts if isinstance(p, Mapping))
            inner = parse_strict_json_object(text_blob)
            cand_answers = inner.get("answers")
            raw_answers = cand_answers if isinstance(cand_answers, Mapping) else inner
            if not isinstance(raw_answers, Mapping):
                raise ValueError("Gemini decision payload missing answers mapping")
            model_name = str(parsed.get("modelVersion") or self.model)
            usage = dict(parsed.get("usageMetadata") or {})
        else:
            raise ValueError("Decision response missing 'answers' mapping")

        normalized = _normalize_answers(questions, raw_answers)
        return DecisionResult(
            model=model_name,
            answers=normalized,
            usage=usage,
            latency_ms=latency_ms,
        )

    def decide(
        self,
        *,
        state: str | Mapping[str, Any],
        questions: Sequence[DecisionQuestion],
    ) -> DecisionResult:
        """Execute a structured probability decision request against the configured endpoint."""
        if not questions:
            return DecisionResult(model=self.model, answers={}, usage={}, latency_ms=0.0)
        opener = (
            urllib.request.build_opener(urllib.request.ProxyHandler({}))
            if self.bypass_proxy
            else urllib.request.build_opener()
        )
        last_exc: Exception | None = None
        for attempt in range(self.max_retries):
            req = self._build_request(state=state, questions=questions)
            started = time.monotonic()
            try:
                with opener.open(req, timeout=self.timeout_seconds) as resp:
                    raw_bytes = resp.read()
                latency_ms = round((time.monotonic() - started) * 1000.0, 2)
                return self._parse_response(raw_bytes, questions, latency_ms)
            except urllib.error.HTTPError as exc:
                last_exc = exc
                if exc.code not in (429, 500, 502, 503, 504) or attempt + 1 >= self.max_retries:
                    raise
                time.sleep(0.25 * (2**attempt))
            except (
                urllib.error.URLError,
                http.client.HTTPException,
                TimeoutError,
                ConnectionError,
            ) as exc:
                last_exc = exc
                if attempt + 1 >= self.max_retries:
                    raise
                time.sleep(0.25 * (2**attempt))
        assert last_exc is not None
        raise last_exc


class ChatDecisionAdapter:
    """Adapt any :class:`LlmChatCallable` to the :class:`DecisionCallable` protocol."""

    def __init__(
        self,
        chat: LlmChatCallable,
        *,
        model: str | None = None,
        max_tokens: int = 1024,
        reasoning_effort: str | None = None,
        system_prompt: str | None = None,
    ) -> None:
        """Initialize the chat-backed decision adapter.

        Args:
            chat: Callable implementing :class:`LlmChatCallable`.
            model: Optional fallback model identifier when omitted by ``chat``.
            max_tokens: Maximum completion tokens requested per decision call.
            reasoning_effort: Optional provider reasoning-effort hint.
            system_prompt: Optional override for the deterministic JSON system prompt.
        """
        if not callable(chat):
            raise TypeError("chat must be callable")
        if int(max_tokens) < 1:
            raise ValueError("max_tokens must be >= 1")
        self.chat = chat
        self.model = model.strip() if model else ""
        self.max_tokens = int(max_tokens)
        self.reasoning_effort = reasoning_effort
        self.system_prompt = system_prompt

    def decide(
        self,
        *,
        state: str | Mapping[str, Any],
        questions: Sequence[DecisionQuestion],
    ) -> DecisionResult:
        """Evaluate *questions* against *state* using the underlying chat callable."""
        if not questions:
            return DecisionResult(
                model=self.model or "chat-adapter",
                answers={},
                usage={},
                latency_ms=0.0,
            )

        state_text = state if isinstance(state, str) else json.dumps(state, sort_keys=True)
        q_map = {q.question_id: q.to_payload() for q in questions}
        user_payload = {
            "response_schema": "decisions_v1",
            "state": state_text,
            "questions": q_map,
        }
        messages = [
            {
                "role": "system",
                "content": self.system_prompt or _DEFAULT_ADAPTER_SYSTEM_PROMPT,
            },
            {
                "role": "user",
                "content": json.dumps(user_payload, sort_keys=True),
            },
        ]

        started = time.monotonic()
        resp = self.chat(
            messages,
            max_tokens=self.max_tokens,
            reasoning_effort=self.reasoning_effort,
        )
        elapsed_ms = round((time.monotonic() - started) * 1000.0, 2)

        parsed = parse_strict_json_object(resp.content)
        raw_answers = parsed.get("answers")
        if not isinstance(raw_answers, Mapping):
            raise ValueError("Chat decision response missing 'answers' mapping")
        normalized = _normalize_answers(questions, raw_answers)

        model_name = resp.model_id or self.model or "chat-adapter"
        usage: dict[str, Any] = {
            "prompt_tokens": int(resp.prompt_tokens),
            "completion_tokens": int(resp.completion_tokens),
        }
        if resp.provider:
            usage["provider"] = resp.provider
        latency_ms = float(resp.latency_ms) if resp.latency_ms > 0.0 else elapsed_ms
        return DecisionResult(
            model=model_name,
            answers=normalized,
            usage=usage,
            latency_ms=latency_ms,
        )


def _invoke_decider(
    decider: DecisionCallable,
    *,
    state: str | Mapping[str, Any],
    questions: Sequence[DecisionQuestion],
) -> DecisionResult:
    if hasattr(decider, "decide"):
        return decider.decide(state=state, questions=questions)
    if callable(decider):
        return decider(state=state, questions=questions)
    raise TypeError("decider must implement DecisionCallable.decide() or be callable")


def select_closed_edges(
    client: DecisionCallable,
    *,
    state: str | Mapping[str, Any],
    candidates: Sequence[Mapping[str, Any]],
    threshold: float = 0.5,
    instructions: str | None = None,
    criteria: Mapping[str, str] | None = None,
) -> list[dict[str, Any]]:
    """Score a closed candidate edge list via ``noul`` probabilities and filter by *threshold*."""
    if not candidates:
        return []
    cutoff = _validate_probability(threshold, field_name="threshold")
    tmpl = instructions or _DEFAULT_NOUL_INSTRUCTIONS
    crit = criteria or _DEFAULT_NOUL_CRITERIA

    questions: list[DecisionQuestion] = []
    indexed_candidates: list[tuple[str, dict[str, Any]]] = []
    for idx, cand in enumerate(candidates):
        cid = str(cand.get("id") or cand.get("candidate_id") or f"cand_{idx}")
        qid = f"cand_{cid}"
        questions.append(
            DecisionQuestion(
                question_id=qid,
                question_type="noul",
                instructions=tmpl.format(candidate_id=cid, **cand),
                criteria=crit,
            )
        )
        indexed_candidates.append((cid, dict(cand)))

    result = _invoke_decider(client, state=state, questions=questions)
    normalized = _normalize_answers(questions, result.answers)
    selected: list[dict[str, Any]] = []
    for cid, cand_dict in indexed_candidates:
        prob = float(normalized[f"cand_{cid}"]["noul"])
        if prob >= cutoff:
            selected.append({**cand_dict, "id": cid, "probability": prob})
    selected.sort(key=lambda item: (-float(item["probability"]), str(item["id"])))
    return selected


def evaluate_impact_review(
    decider: DecisionCallable,
    *,
    target_id: str,
    state: str | Mapping[str, Any],
    candidate_evidence_ids: Sequence[str],
    citation_threshold: float = 0.5,
    instructions: str | None = None,
    criteria: Mapping[str, str] | None = None,
    citation_instructions: str | None = None,
) -> ReviewEvaluation:
    """Classify impact on *target_id* and select a minimal grounded citation subset.

    Args:
        decider: Any :class:`DecisionCallable` implementation.
        target_id: Target assertion or graph object ID under review.
        state: Horizon-safe state card or string context supplied to *decider*.
        candidate_evidence_ids: Closed list of allowed evidence IDs for citation scoring.
        citation_threshold: Minimum ``noul`` probability required to cite an evidence ID.
        instructions: Optional override for the 3-way verdict question prompt.
        criteria: Optional override for verdict choice criteria (keys must belong to
            :class:`ReviewVerdict`).
        citation_instructions: Optional prompt template for per-evidence ``noul`` questions.

    Returns:
        Normalized :class:`ReviewEvaluation` with validated probabilities and citations.

    Raises:
        ValueError: If thresholds, criteria, verdict labels, probabilities, or cited IDs
            fail strict validation.
    """
    if not str(target_id).strip():
        raise ValueError("target_id must be non-empty")
    cutoff = _validate_probability(citation_threshold, field_name="citation_threshold")

    deduped_candidates: list[str] = []
    seen_candidates: set[str] = set()
    for raw_eid in candidate_evidence_ids:
        eid = str(raw_eid)
        if not eid.strip():
            raise ValueError("candidate_evidence_ids entries must be non-empty")
        if eid not in seen_candidates:
            seen_candidates.add(eid)
            deduped_candidates.append(eid)
    candidates = tuple(deduped_candidates)

    valid_verdicts = {v.value for v in ReviewVerdict}
    if criteria is not None:
        crit_map = {str(k): str(v) for k, v in criteria.items()}
        if not crit_map or not set(crit_map).issubset(valid_verdicts):
            raise ValueError(
                f"Review criteria keys must be a non-empty subset of {sorted(valid_verdicts)}"
            )
    else:
        crit_map = dict(_DEFAULT_REVIEW_CRITERIA)

    verdict_prompt = (
        instructions
        if instructions is not None
        else (
            f"Classify whether target assertion {target_id!r} requires review after an "
            "upstream premise change."
        )
    )
    questions: list[DecisionQuestion] = [
        DecisionQuestion(
            question_id="verdict",
            question_type="choice",
            instructions=verdict_prompt,
            criteria=crit_map,
        )
    ]
    for eid in candidates:
        if citation_instructions is not None:
            if "{evidence_id}" in citation_instructions or "{target_id}" in citation_instructions:
                cite_prompt = citation_instructions.format(evidence_id=eid, target_id=target_id)
            else:
                cite_prompt = citation_instructions
        else:
            cite_prompt = (
                f"Is evidence {eid!r} minimally necessary to justify the review verdict "
                f"for target {target_id!r}?"
            )
        questions.append(
            DecisionQuestion(
                question_id=f"cite_{eid}",
                question_type="noul",
                instructions=cite_prompt,
                criteria=_DEFAULT_CITATION_CRITERIA,
            )
        )

    result = _invoke_decider(decider, state=state, questions=questions)
    expected_qids = {q.question_id for q in questions}
    extra_cite_qids = [
        qid for qid in result.answers if str(qid).startswith("cite_") and qid not in expected_qids
    ]
    if extra_cite_qids:
        raise ValueError(
            f"Unexpected citation answer(s) outside candidate_evidence_ids: "
            f"{sorted(extra_cite_qids)}"
        )

    normalized = _normalize_answers(questions, result.answers)
    verdict_ans = normalized["verdict"]
    probs = {str(k): float(v) for k, v in verdict_ans["probabilities"].items()}
    if not set(probs).issubset(valid_verdicts):
        unknown = sorted(set(probs) - valid_verdicts)
        raise ValueError(f"Unexpected review verdict label(s) in probabilities: {unknown}")
    try:
        verdict = ReviewVerdict(str(verdict_ans["choice"]))
    except ValueError as exc:
        raise ValueError(f"Invalid review verdict choice: {verdict_ans['choice']!r}") from exc

    cited_scored: list[tuple[str, float]] = []
    for eid in candidates:
        prob = float(normalized[f"cite_{eid}"]["noul"])
        if prob >= cutoff:
            cited_scored.append((eid, prob))
    cited_scored.sort(key=lambda item: (-item[1], item[0]))
    cited_ids = tuple(eid for eid, _ in cited_scored)

    confidence = (
        float(verdict_ans["confidence"])
        if "confidence" in verdict_ans
        else float(probs[verdict.value])
    )
    return ReviewEvaluation(
        target_id=str(target_id),
        verdict=verdict,
        probabilities=probs,
        cited_evidence_ids=cited_ids,
        candidate_evidence_ids=candidates,
        confidence=confidence,
        model=result.model,
        latency_ms=result.latency_ms,
        usage=dict(result.usage),
    )


def _sanitize_state_value(node: Any, *, include_quotes: bool) -> Any:
    if isinstance(node, Mapping):
        return {
            str(k): _sanitize_state_value(v, include_quotes=include_quotes)
            for k, v in node.items()
            if include_quotes or str(k) != "quote"
        }
    if isinstance(node, (list, tuple)):
        return [_sanitize_state_value(v, include_quotes=include_quotes) for v in node]
    return node


def _resolve_visible_premise(projected: Any, premise_kind: str, premise_id: str) -> Any:
    kind = str(premise_kind)
    pid = str(premise_id)
    if kind == "assertion":
        return projected.assertions.get(pid)
    if kind == "mention":
        return projected.mentions.get(pid)
    if kind == "identity_link":
        return projected.identity_links.get(pid)
    if kind == "document_version":
        return projected.document_version_index.get(pid)
    if kind == "scope":
        return projected.scopes.get(pid)
    return None


def evaluate_tms_reviews(
    repo_or_conn: Any,
    decider: DecisionCallable,
    *,
    premise_kind: str,
    premise_id: str,
    rev: str = "refs/heads/main",
    max_reveal_ordinal: int | None = None,
    as_of: str | None = None,
    threshold: float = 0.5,
    max_items: int | None = None,
    include_quotes: bool = False,
) -> list[ReviewEvaluation]:
    """Evaluate downstream ``NEEDS_REVIEW`` TMS assertions with horizon-safe state cards.

    Args:
        repo_or_conn: Open ``KvcsRepository``, :class:`LedgerBackend`, or SQLite connection.
        decider: Any :class:`DecisionCallable` implementation.
        premise_kind: Upstream TMS premise kind (e.g. ``"assertion"`` or ``"mention"``).
        premise_id: Upstream TMS premise ID.
        rev: Git-style ref or commit ID confining both TMS traversal and projection.
        max_reveal_ordinal: Optional disclosure horizon ordinal ceiling.
        as_of: Optional ISO-8601 valid-time date filter (``YYYY-MM-DD``).
        threshold: Minimum ``noul`` probability passed as ``citation_threshold``.
        max_items: Optional cap on the number of ``NEEDS_REVIEW`` assertions evaluated.
        include_quotes: When ``False`` (default), strips all verbatim ``quote`` fields from
            state cards sent to *decider* (K-10 copyright/secret safety).

    Returns:
        Ordered list of :class:`ReviewEvaluation` objects for each evaluated assertion.
    """
    _validate_probability(threshold, field_name="threshold")
    if max_items is not None and int(max_items) < 0:
        raise ValueError("max_items must be non-negative")

    impact = compute_tms_impact_set(
        repo_or_conn,
        premise_kind=premise_kind,
        premise_id=premise_id,
        max_reveal_ordinal=max_reveal_ordinal,
        rev=rev,
        as_of=as_of,
        policy="tiered",
    )
    target_ids = [str(aid) for aid in impact.get("needs_review_assertion_ids", ())]
    if max_items is not None:
        target_ids = target_ids[: int(max_items)]
    if not target_ids:
        return []

    projected = project_state(
        repo_or_conn,
        rev=rev,
        max_reveal_ordinal=max_reveal_ordinal,
        as_of=as_of,
        read_only=True,
    )
    review_items_by_id = {
        str(item["assertion_id"]): item for item in impact.get("review_items", ())
    }
    all_edges = list(impact.get("edges", ()))
    premise_record = _resolve_visible_premise(projected, premise_kind, premise_id)

    evaluations: list[ReviewEvaluation] = []
    for aid in target_ids:
        assertion = projected.assertions.get(aid)
        transitions = [
            tr for tr in projected.assertion_transitions if str(tr.get("assertion_id", "")) == aid
        ]
        mentions = []
        if assertion is not None:
            for mid in assertion.get("mention_ids", ()):
                m_rec = projected.mentions.get(str(mid))
                if m_rec is not None:
                    mentions.append(m_rec)

        related_edges = [
            edge
            for edge in all_edges
            if str(edge.get("target_id", "")) == aid or str(edge.get("from_id", "")) == aid
        ]
        related_assertions: dict[str, Any] = {}
        for edge in related_edges:
            if str(edge.get("from_kind", "")) == "assertion":
                fid = str(edge["from_id"])
                if fid != aid and fid in projected.assertions:
                    related_assertions[fid] = projected.assertions[fid]

        candidate_ids: list[str] = []
        if assertion is not None:
            candidate_ids.append(aid)
        for m_rec in mentions:
            candidate_ids.append(str(m_rec["mention_id"]))
        for tr in transitions:
            tid = str(tr.get("transition_id") or "")
            if tid:
                candidate_ids.append(tid)
        if premise_record is not None:
            candidate_ids.append(str(premise_id))
        for rel_aid in sorted(related_assertions):
            candidate_ids.append(rel_aid)

        state_card: dict[str, Any] = {
            "target_assertion_id": aid,
            "rev": projected.rev,
            "max_reveal_ordinal": max_reveal_ordinal,
            "as_of": projected.as_of,
            "root_premise": {
                "premise_kind": str(premise_kind),
                "premise_id": str(premise_id),
            },
            "review_item": _sanitize_state_value(
                review_items_by_id.get(aid, {}),
                include_quotes=include_quotes,
            ),
            "assertion": (
                _sanitize_state_value(assertion, include_quotes=include_quotes)
                if assertion is not None
                else None
            ),
            "transitions": _sanitize_state_value(transitions, include_quotes=include_quotes),
            "mentions": _sanitize_state_value(mentions, include_quotes=include_quotes),
            "edges": _sanitize_state_value(related_edges, include_quotes=include_quotes),
        }
        if premise_record is not None:
            state_card["premise_record"] = _sanitize_state_value(
                premise_record, include_quotes=include_quotes
            )
        if related_assertions:
            state_card["related_assertions"] = _sanitize_state_value(
                related_assertions, include_quotes=include_quotes
            )

        evaluations.append(
            evaluate_impact_review(
                decider,
                target_id=aid,
                state=state_card,
                candidate_evidence_ids=candidate_ids,
                citation_threshold=threshold,
            )
        )
    return evaluations
