# SPDX-License-Identifier: Apache-2.0
"""Tests for OpenRouter model, fallback, and reasoning configuration."""

from __future__ import annotations

import pytest

from kvcs_core.llm_env import resolve_llm_endpoint
from kvcs_core.llm_transport import OpenAiCompatChatClient

BATCH_MODEL = "deepseek/deepseek-v4.1-flash-1017:batch"
BASE_MODEL = "deepseek/deepseek-v4.1-flash-1017"


def test_batch_model_gets_a_synchronous_fallback() -> None:
    """A batch model is paired with its non-batch base for chat completions."""
    endpoint = resolve_llm_endpoint(provider="openrouter", model_id=BATCH_MODEL, env={})
    assert endpoint.model_id == BATCH_MODEL
    assert endpoint.fallback_model_id == BASE_MODEL
    assert endpoint.reasoning_effort == "none"


def test_reasoning_effort_is_read_from_environment() -> None:
    """The reasoning effort defaults to none and accepts low."""
    endpoint = resolve_llm_endpoint(
        provider="openrouter",
        env={"KVCS_LLM_REASONING_EFFORT": "low"},
    )
    assert endpoint.reasoning_effort == "low"


def test_invalid_reasoning_effort_is_rejected() -> None:
    """An unsupported effort fails closed."""
    with pytest.raises(ValueError, match="Unsupported reasoning effort"):
        resolve_llm_endpoint(provider="openrouter", reasoning_effort="extreme", env={})


def test_openrouter_payload_encodes_none_and_low(monkeypatch: pytest.MonkeyPatch) -> None:
    """None disables reasoning and low requests a bounded effort."""
    for var in (
        "KVCS_LLM_WIRE_FORMAT",
        "KVCS_LLM_BASE_URL",
        "KVCS_LLM_API_KEY_ENV",
        "KVCS_LLM_MODEL_FALLBACK",
    ):
        monkeypatch.delenv(var, raising=False)
    monkeypatch.setenv("OPENROUTER_API_KEY", "test-key")
    monkeypatch.setenv("KVCS_LLM_PROVIDER", "openrouter")
    monkeypatch.setenv("KVCS_LLM_MODEL_ID", BASE_MODEL)
    monkeypatch.setenv("KVCS_LLM_REASONING_EFFORT", "none")
    client = OpenAiCompatChatClient()
    messages = [{"role": "user", "content": "hello"}]
    none_payload = client._build_payload(messages, max_tokens=8, reasoning_effort=None)
    low_payload = client._build_payload(messages, max_tokens=8, reasoning_effort="low")
    assert none_payload["model"] == BASE_MODEL
    assert none_payload["reasoning"] == {"enabled": False}
    assert low_payload["reasoning"] == {"enabled": True, "effort": "low"}
    assert low_payload["provider"] == {"data_collection": "deny"}
