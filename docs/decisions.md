# Decision Protocols, Adapters, and TMS Review Judgment

Status: **Implemented** · Kernel v0.0.3

`kvcs_core.decisions` provides zero-dependency structured probability evaluation primitives, HTTP and chat-completion adapters, closed candidate edge selection, and tiered Truth Maintenance System (TMS) impact review judgment.

## Core Types and Protocol

- **`DecisionQuestion(question_id, question_type, instructions, criteria)`**: Immutable structured decision prompt supporting two question types:
  - `"noul"`: Binary probability judgment returning `{"type": "noul", "noul": <float in [0.0, 1.0]>}`.
  - `"choice"`: Multi-way categorical distribution returning `{"type": "choice", "choice": "<label>", "probabilities": {<label>: <float>, ...}}` where probability mass sums to `1.0` (tolerance `0.05`).
- **`DecisionResult(model, answers, usage, latency_ms=0.0)`**: Normalized probability response with validated finite floats in `[0.0, 1.0]`.
- **`DecisionCallable`**: `@runtime_checkable` protocol defining `decide(*, state, questions) -> DecisionResult`. Any HTTP client, chat adapter, or offline test fake implementing `.decide(...)` satisfies `DecisionCallable`.

## Decision Providers and Adapters

### `DecisionClient` (OpenRouter / Gemini HTTP)

`DecisionClient` is a stdlib-only HTTP client (`urllib.request`) supporting OpenRouter Decisions and Google AI Studio Gemini Decision endpoints with bounded retries on transient HTTP/transport errors:

- `wire_format="auto"` infers `"gemini"` when `"generativelanguage.googleapis.com"` appears in `endpoint` or `"gemini"` appears in `model`, and `"openrouter"` otherwise.
- API keys resolve explicitly via `api_key=...` or via `api_key_env` (defaulting to `GEMINI_API_KEY` or `OPENROUTER_API_KEY`), keeping credentials out of logs (K-10).

```python
from kvcs_core import DecisionClient, DecisionQuestion

client = DecisionClient(
    endpoint="https://openrouter.ai/api/v1/decisions",
    model="openai/gpt-4o-mini",
    api_key_env="OPENROUTER_API_KEY",
)
result = client.decide(
    state={"entity": "ent_alice", "scope": "scope:main"},
    questions=[
        DecisionQuestion(
            question_id="q1",
            question_type="noul",
            instructions="Is ent_alice active in scope:main?",
            criteria={"true": "Supported by state", "false": "Unsupported"},
        )
    ],
)
```

### `ChatDecisionAdapter` (`LlmChatCallable` -> `DecisionCallable`)

`ChatDecisionAdapter` wraps any `LlmChatCallable` (such as `OpenAiCompatChatClient`) and translates `DecisionQuestion` batches into deterministic JSON chat prompts, parsing strict JSON via `parse_strict_json_object` and normalizing probabilities identically to `DecisionClient`:

```python
from kvcs_core import ChatDecisionAdapter, OpenAiCompatChatClient

chat = OpenAiCompatChatClient(
    endpoint="http://127.0.0.1:8080/v1/chat/completions",
    model="local-model",
)
decider = ChatDecisionAdapter(chat, max_tokens=512)
```

## Candidate Edge Selection (`select_closed_edges`)

`select_closed_edges(client, *, state, candidates, threshold=0.5, instructions=None, criteria=None)` submits a `"noul"` question for each candidate edge in a closed candidate list, filters edges with `noul >= threshold`, and returns matches sorted deterministically by `(-probability, id)`.

## TMS Review Judgment (`evaluate_impact_review` & `evaluate_tms_reviews`)

When a `SUPPORTS` premise changes, KVCS's tiered TMS flags downstream dependent assertions with `needs_review = True` instead of silently pruning them. `kvcs_core.decisions` automates review classification while enforcing closed-world citation grounding and horizon isolation:

- **`ReviewVerdict(StrEnum)`**:
  - `ReviewVerdict.NEEDS_REVIEW` (`"needs_review"`): Upstream premise change meaningfully impacts or invalidates the target assertion.
  - `ReviewVerdict.UNAFFECTED` (`"unaffected"`): Target assertion remains valid and independent of the upstream change.
  - `ReviewVerdict.INSUFFICIENT_EVIDENCE` (`"insufficient_evidence"`): Visible evidence within the horizon is insufficient.
- **`ReviewEvaluation`**: Frozen result dataclass (`target_id`, `verdict`, `probabilities`, `cited_evidence_ids`, `candidate_evidence_ids`, `confidence`, `model`, `latency_ms`, `usage`, `.to_dict()`).
- **`evaluate_impact_review(decider, *, target_id, state, candidate_evidence_ids, citation_threshold=0.5, ...)`**:
  - Issues one `"choice"` question over `ReviewVerdict` labels and one `"noul"` question (`cite_<evidence_id>`) per deduplicated candidate in `candidate_evidence_ids`.
  - Rejects out-of-set verdict labels, unexpected `cite_*` answers outside `candidate_evidence_ids`, and out-of-range probabilities.
- **`evaluate_tms_reviews(repo_or_conn, decider, *, premise_kind, premise_id, rev="refs/heads/main", max_reveal_ordinal=None, as_of=None, threshold=0.5, max_items=None, include_quotes=False)`**:
  - Runs `compute_tms_impact_set(..., policy="tiered")` and `project_state(..., read_only=True)` under the caller's `rev`, `max_reveal_ordinal`, and `as_of` bounds.
  - Builds a horizon-safe `state_card` per flagged assertion (stripping verbatim `quote` fields by default when `include_quotes=False` for K-10 safety) and evaluates each via `evaluate_impact_review`.

```python
from kvcs_core import ReviewVerdict, evaluate_impact_review

evaluation = evaluate_impact_review(
    decider,
    target_id="asrt_downstream",
    state={"target": "asrt_downstream", "premise": "asrt_root"},
    candidate_evidence_ids=["asrt_downstream", "asrt_root"],
    citation_threshold=0.5,
)
assert evaluation.verdict in set(ReviewVerdict)
assert set(evaluation.cited_evidence_ids).issubset({"asrt_downstream", "asrt_root"})
```
