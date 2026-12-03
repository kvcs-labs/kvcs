# SPDX-License-Identifier: Apache-2.0
"""Zero-dependency HTTP client for OpenRouter and Gemini Decision APIs."""

from __future__ import annotations

import http.client
import json
import math
import time
import urllib.error
import urllib.request
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Any

from kvcs_core.llm_env import resolve_api_key_value
from kvcs_core.llm_transport import parse_strict_json_object

_DEFAULT_NOUL_INSTRUCTIONS = (
    "Does candidate {candidate_id} represent a valid grounded edge supported by the state?"
)
_DEFAULT_NOUL_CRITERIA = {
    "true": "The candidate edge is directly supported by the supplied state.",
    "false": "The candidate edge is unsupported or contradicted by the supplied state.",
}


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


def select_closed_edges(
    client: DecisionClient,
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

    result = client.decide(state=state, questions=questions)
    selected: list[dict[str, Any]] = []
    for cid, cand_dict in indexed_candidates:
        prob = float(result.answers[f"cand_{cid}"]["noul"])
        if prob >= cutoff:
            selected.append({**cand_dict, "id": cid, "probability": prob})
    selected.sort(key=lambda item: (-float(item["probability"]), str(item["id"])))
    return selected
