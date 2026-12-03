# SPDX-License-Identifier: Apache-2.0
"""Dynamic environment-based LLM endpoint and credential indirection resolution.

Supports NixOS ``direnv`` / shell switching across OpenRouter, DashScope, Vertex, and
arbitrary OpenAI-compatible gateways without hardcoding URLs or credentials.
"""

from __future__ import annotations

import os
from collections.abc import Mapping
from dataclasses import dataclass

ENV_LLM_PROVIDER = "KVCS_LLM_PROVIDER"
ENV_LLM_BASE_URL = "KVCS_LLM_BASE_URL"
ENV_LLM_API_KEY = "KVCS_LLM_API_KEY"
ENV_LLM_API_KEY_ENV = "KVCS_LLM_API_KEY_ENV"
ENV_LLM_MODEL_ID = "KVCS_LLM_MODEL_ID"
ENV_LLM_MODEL_FALLBACK = "KVCS_LLM_MODEL_FALLBACK"
ENV_LLM_REASONING_EFFORT = "KVCS_LLM_REASONING_EFFORT"
ENV_LLM_WIRE_FORMAT = "KVCS_LLM_WIRE_FORMAT"

DEFAULT_REASONING_EFFORT = "none"
VALID_REASONING_EFFORTS: tuple[str, ...] = ("none", "low", "medium", "high")

SUPPORTED_PROVIDERS: tuple[str, ...] = (
    "openrouter",
    "openai_compat",
    "dashscope",
    "vertex",
)

DEFAULT_OPENROUTER_BASE_URL = "https://openrouter.ai/api/v1"
DEFAULT_OPENROUTER_MODEL_ID = "deepseek/deepseek-v4.1-flash-1017"
DEFAULT_DASHSCOPE_BASE_URL = "https://dashscope.aliyuncs.com/compatible-mode/v1"
DEFAULT_DASHSCOPE_MODEL_ID = "deepseek-v3"
DEFAULT_VERTEX_MODEL_ID = "google/gemini-4-hydrogen"

_PROVIDER_BASE_URL_ENV: dict[str, str] = {
    "openrouter": "KVCS_OPENROUTER_BASE_URL",
    "dashscope": "KVCS_DASHSCOPE_BASE_URL",
    "vertex": "KVCS_VERTEX_BASE_URL",
}

_PROVIDER_DEFAULT_BASE_URL: dict[str, str] = {
    "openrouter": DEFAULT_OPENROUTER_BASE_URL,
    "dashscope": DEFAULT_DASHSCOPE_BASE_URL,
}

_PROVIDER_DEFAULT_KEY_ENV: dict[str, str] = {
    "openrouter": "OPENROUTER_API_KEY",
    "dashscope": "DASHSCOPE_API_KEY",
    "vertex": "GOOGLE_CLOUD_ACCESS_TOKEN",
    "openai_compat": ENV_LLM_API_KEY,
}

_PROVIDER_DEFAULT_MODEL_ID: dict[str, str] = {
    "openrouter": DEFAULT_OPENROUTER_MODEL_ID,
    "dashscope": DEFAULT_DASHSCOPE_MODEL_ID,
    "vertex": DEFAULT_VERTEX_MODEL_ID,
}


def _merged_env(source_env: Mapping[str, str]) -> Mapping[str, str]:
    """Merge legacy ``MIXU_LLM_*`` variables into the ``KVCS_LLM_*`` namespace.

    This compatibility shim supports existing workspace environments using the legacy
    prefix while callers migrate to provider-neutral configuration. Explicit
    ``KVCS_LLM_*`` variables always win.
    """
    if any(key.startswith("KVCS_LLM_") for key in source_env):
        return source_env
    merged = dict(source_env)
    for key, value in source_env.items():
        if key.startswith("MIXU_LLM_"):
            merged["KVCS_" + key[len("MIXU_") :]] = value
    return merged


@dataclass(frozen=True, slots=True)
class ResolvedLlmEndpoint:
    """Resolved dynamic LLM provider configuration without holding secret values."""

    provider: str
    base_url: str
    model_id: str
    api_key_env: str
    wire_format: str
    fallback_model_id: str = ""
    reasoning_effort: str = DEFAULT_REASONING_EFFORT


def resolve_llm_endpoint(
    *,
    provider: str | None = None,
    base_url: str | None = None,
    model_id: str | None = None,
    api_key_env: str | None = None,
    wire_format: str | None = None,
    fallback_model_id: str | None = None,
    reasoning_effort: str | None = None,
    env: Mapping[str, str] | None = None,
) -> ResolvedLlmEndpoint:
    """Resolve provider, base URL, model ID, API key env var, and wire format dynamically."""
    source_env = os.environ if env is None else env

    explicit_provider = (provider or "").strip().lower()
    env_provider = source_env.get(ENV_LLM_PROVIDER, "").strip().lower()
    env_base_url = source_env.get(ENV_LLM_BASE_URL, "").strip()

    if explicit_provider:
        resolved_provider = explicit_provider
    elif env_provider:
        resolved_provider = env_provider
    elif env_base_url:
        resolved_provider = "openai_compat"
    else:
        resolved_provider = "openrouter"

    if resolved_provider not in SUPPORTED_PROVIDERS:
        raise ValueError(
            f"Unsupported LLM provider {resolved_provider!r}; "
            f"expected one of {SUPPORTED_PROVIDERS}."
        )

    explicit_url = (base_url or "").strip()
    provider_url_env_name = _PROVIDER_BASE_URL_ENV.get(resolved_provider, "")
    provider_env_url = (
        source_env.get(provider_url_env_name, "").strip() if provider_url_env_name else ""
    )

    resolved_url = (
        explicit_url
        or provider_env_url
        or env_base_url
        or _PROVIDER_DEFAULT_BASE_URL.get(resolved_provider, "")
    ).rstrip("/")
    if not resolved_url and resolved_provider == "openai_compat":
        raise ValueError(
            "KVCS_LLM_BASE_URL or explicit base_url is required for openai_compat provider."
        )

    explicit_model = (model_id or "").strip()
    env_model = source_env.get(ENV_LLM_MODEL_ID, "").strip()
    resolved_model = (
        explicit_model or env_model or _PROVIDER_DEFAULT_MODEL_ID.get(resolved_provider, "")
    )
    if not resolved_model and resolved_provider == "openai_compat":
        raise ValueError(
            "KVCS_LLM_MODEL_ID or explicit model_id is required for openai_compat provider."
        )

    explicit_fallback = (fallback_model_id or "").strip()
    env_fallback = source_env.get(ENV_LLM_MODEL_FALLBACK, "").strip()
    resolved_fallback = explicit_fallback or env_fallback
    if not resolved_fallback and resolved_model.endswith(":batch"):
        # OpenRouter batch models use a separate async adapter and cannot be called on
        # /chat/completions. A synchronous client falls back to the base model.
        resolved_fallback = resolved_model.removesuffix(":batch")

    explicit_effort = (reasoning_effort or "").strip().lower()
    env_effort = source_env.get(ENV_LLM_REASONING_EFFORT, "").strip().lower()
    resolved_effort = explicit_effort or env_effort or DEFAULT_REASONING_EFFORT
    if resolved_effort not in VALID_REASONING_EFFORTS:
        raise ValueError(
            f"Unsupported reasoning effort {resolved_effort!r}; "
            f"expected one of {VALID_REASONING_EFFORTS}."
        )

    explicit_key_env = (api_key_env or "").strip()
    env_key_env = source_env.get(ENV_LLM_API_KEY_ENV, "").strip()
    if explicit_key_env:
        resolved_key_env = explicit_key_env
    elif env_key_env:
        resolved_key_env = env_key_env
    elif source_env.get(ENV_LLM_API_KEY, "").strip():
        resolved_key_env = ENV_LLM_API_KEY
    else:
        resolved_key_env = _PROVIDER_DEFAULT_KEY_ENV[resolved_provider]

    explicit_wire = (wire_format or "").strip().lower()
    env_wire = source_env.get(ENV_LLM_WIRE_FORMAT, "").strip().lower()
    if explicit_wire:
        resolved_wire = explicit_wire
    elif env_wire:
        resolved_wire = env_wire
    elif resolved_provider == "openrouter":
        resolved_wire = "openrouter"
    else:
        resolved_wire = "openai_compat"

    return ResolvedLlmEndpoint(
        provider=resolved_provider,
        base_url=resolved_url,
        model_id=resolved_model,
        api_key_env=resolved_key_env,
        wire_format=resolved_wire,
        fallback_model_id=resolved_fallback,
        reasoning_effort=resolved_effort,
    )


def resolve_api_key_value(api_key_env: str, *, env: Mapping[str, str] | None = None) -> str:
    """Read an API key string from the resolved environment variable without logging it."""
    source_env = os.environ if env is None else env
    return source_env.get(api_key_env, "").strip()
