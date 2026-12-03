# SPDX-License-Identifier: Apache-2.0
"""Provider-agnostic LLM chat transport and strict finite JSON object parser for KVCS."""

from __future__ import annotations

import http.client
import inspect
import json
import math
import random
import ssl
import time
import urllib.error
import urllib.request
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Any, Protocol

from kvcs_core.llm_env import resolve_api_key_value, resolve_llm_endpoint


@dataclass(frozen=True, slots=True)
class ChatResponse:
    """Normalized response returned by an LLM chat transport."""

    content: str
    prompt_tokens: int = 0
    completion_tokens: int = 0
    latency_ms: float = 0.0
    model_id: str = ""
    provider: str = ""


class LlmChatCallable(Protocol):
    """Protocol implemented by both OpenAI-compatible HTTP clients and offline fakes."""

    def __call__(
        self,
        messages: Sequence[Mapping[str, str]],
        *,
        max_tokens: int,
        reasoning_effort: str | None = None,
    ) -> ChatResponse:
        """Execute one chat completion turn and return normalized response telemetry."""


def _reject_nonfinite(token: str) -> Any:
    raise ValueError(f"Non-finite JSON constant rejected: {token!r}")


def parse_strict_json_object(text: str) -> dict[str, Any]:
    """Parse *text* into a top-level dict, stripping Markdown fences and rejecting NaN/Inf."""
    raw = text.strip()
    if raw.startswith("```"):
        lines = raw.splitlines()
        if lines and lines[0].startswith("```"):
            lines = lines[1:]
        if lines and lines[-1].strip() == "```":
            lines = lines[:-1]
        raw = "\n".join(lines).strip()

    first_brace = raw.find("{")
    last_brace = raw.rfind("}")
    if first_brace < 0 or last_brace < first_brace:
        raise ValueError("Response does not contain a JSON object")
    candidate = raw[first_brace : last_brace + 1]
    parsed = json.loads(candidate, parse_constant=_reject_nonfinite)
    if not isinstance(parsed, dict):
        raise ValueError(f"Expected top-level JSON object, got {type(parsed).__name__}")
    _verify_finite_tree(parsed)
    return parsed


def _verify_finite_tree(node: Any) -> None:
    if isinstance(node, float) and not math.isfinite(node):
        raise ValueError("Non-finite float in JSON tree")
    if isinstance(node, dict):
        for v in node.values():
            _verify_finite_tree(v)
    elif isinstance(node, list):
        for v in node:
            _verify_finite_tree(v)


class OpenAiCompatChatClient:
    """Dynamic-endpoint HTTP chat client resolved via ``kvcs_core.llm_env``."""

    def __init__(
        self,
        *,
        provider: str | None = None,
        base_url: str | None = None,
        model_id: str | None = None,
        api_key_env: str | None = None,
        wire_format: str | None = None,
        fallback_model_id: str | None = None,
        reasoning_effort: str | None = None,
        timeout_seconds: int = 180,
        max_retries: int = 6,
        temperature: float = 0.0,
    ) -> None:
        self.endpoint = resolve_llm_endpoint(
            provider=provider,
            base_url=base_url,
            model_id=model_id,
            api_key_env=api_key_env,
            wire_format=wire_format,
            fallback_model_id=fallback_model_id,
            reasoning_effort=reasoning_effort,
        )
        self.api_key = resolve_api_key_value(self.endpoint.api_key_env)
        if not self.api_key:
            raise RuntimeError(
                f"Missing API key in environment variable {self.endpoint.api_key_env!r}"
            )
        self._active_model_id = self.endpoint.model_id
        self.reasoning_effort = self.endpoint.reasoning_effort
        self.timeout_seconds = timeout_seconds
        self.max_retries = max(1, max_retries)
        self.temperature = temperature

    def _build_payload(
        self,
        messages: Sequence[Mapping[str, str]],
        *,
        max_tokens: int,
        reasoning_effort: str | None,
    ) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "model": self._active_model_id,
            "messages": [dict(m) for m in messages],
            "max_tokens": int(max_tokens),
            "temperature": self.temperature,
            "response_format": {"type": "json_object"},
        }
        wf = self.endpoint.wire_format
        effort = (
            (reasoning_effort if reasoning_effort is not None else self.reasoning_effort)
            .strip()
            .lower()
        )
        enabled = bool(effort) and effort not in ("none", "off", "disabled")
        if wf == "openrouter":
            payload["reasoning"] = (
                {"enabled": True, "effort": effort} if enabled else {"enabled": False}
            )
            payload["provider"] = {"data_collection": "deny"}
        elif enabled:
            payload["reasoning_effort"] = effort
        return payload

    def __call__(
        self,
        messages: Sequence[Mapping[str, str]],
        *,
        max_tokens: int,
        reasoning_effort: str | None = None,
    ) -> ChatResponse:
        url = f"{self.endpoint.base_url}/chat/completions"
        headers = {
            "Authorization": f"Bearer {self.api_key}",
            "Content-Type": "application/json",
            "User-Agent": "kvcs/0.1",
            "Connection": "close",
        }
        effort = reasoning_effort if reasoning_effort is not None else self.reasoning_effort
        last_exc: Exception | None = None
        for attempt in range(self.max_retries):
            body = json.dumps(
                self._build_payload(messages, max_tokens=max_tokens, reasoning_effort=effort)
            ).encode("utf-8")
            req = urllib.request.Request(url, data=body, headers=headers, method="POST")
            urlopen_fn = urllib.request.urlopen
            sig_params = inspect.signature(urlopen_fn).parameters
            supports_ctx = "context" in sig_params or any(
                p.kind == inspect.Parameter.VAR_KEYWORD for p in sig_params.values()
            )
            started = time.monotonic()
            try:
                ctx_kwargs: dict[str, Any] = (
                    {"context": ssl.create_default_context()} if supports_ctx else {}
                )
                with urlopen_fn(req, timeout=self.timeout_seconds, **ctx_kwargs) as resp:
                    raw = json.loads(resp.read().decode("utf-8"))
                latency_ms = round((time.monotonic() - started) * 1000.0, 2)
                choices = raw.get("choices") or []
                content = str(choices[0]["message"]["content"]) if choices else ""
                usage = raw.get("usage") or {}
                return ChatResponse(
                    content=content,
                    prompt_tokens=int(usage.get("prompt_tokens") or 0),
                    completion_tokens=int(usage.get("completion_tokens") or 0),
                    latency_ms=latency_ms,
                    model_id=self._active_model_id,
                    provider=self.endpoint.provider,
                )
            except urllib.error.HTTPError as exc:
                last_exc = exc
                if (
                    self.endpoint.fallback_model_id
                    and self._active_model_id != self.endpoint.fallback_model_id
                    and exc.code in (400, 404, 422)
                ):
                    try:
                        error_body = exc.read().decode("utf-8", errors="replace")
                    except Exception:
                        error_body = ""
                    if "model" in error_body.lower() or "adapter" in error_body.lower():
                        self._active_model_id = self.endpoint.fallback_model_id
                        continue
                if exc.code not in (429, 500, 502, 503, 504) or attempt + 1 >= self.max_retries:
                    raise
                time.sleep(0.5 * (2**attempt))
            except (
                ssl.SSLError,
                urllib.error.URLError,
                http.client.HTTPException,
                TimeoutError,
                ConnectionError,
                json.JSONDecodeError,
            ) as exc:
                last_exc = exc
                if attempt + 1 >= self.max_retries:
                    raise
                time.sleep(min(30.0, 1.5 * (2**attempt)) + random.uniform(0.0, 0.5))
        assert last_exc is not None
        raise last_exc
