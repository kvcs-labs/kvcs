# SPDX-License-Identifier: Apache-2.0
"""Offline loopback HTTP tests for ``DecisionClient`` and ``select_closed_edges``."""

from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from typing import Any

import pytest

from kvcs_core import DecisionClient, DecisionQuestion, select_closed_edges


class _MockServer:
    def __init__(self, handler_fn) -> None:
        self.requests: list[dict[str, Any]] = []

        class _Handler(BaseHTTPRequestHandler):
            def do_POST(inner_self) -> None:
                length = int(inner_self.headers.get("Content-Length", "0"))
                raw = inner_self.rfile.read(length)
                body = json.loads(raw.decode("utf-8"))
                self.requests.append(
                    {
                        "path": inner_self.path,
                        "headers": {k.lower(): v for k, v in inner_self.headers.items()},
                        "body": body,
                    }
                )
                status, payload = handler_fn(inner_self.path, body)
                encoded = payload if isinstance(payload, bytes) else json.dumps(payload).encode()
                inner_self.send_response(status)
                inner_self.send_header("Content-Type", "application/json")
                inner_self.send_header("Content-Length", str(len(encoded)))
                inner_self.end_headers()
                inner_self.wfile.write(encoded)

            def log_message(inner_self, format: str, *args: object) -> None:
                return

        self._server = HTTPServer(("127.0.0.1", 0), _Handler)
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)

    @property
    def url(self) -> str:
        host, port = self._server.server_address
        return f"http://{host}:{port}/decisions"

    def __enter__(self) -> _MockServer:
        self._thread.start()
        return self

    def __exit__(self, *args: object) -> None:
        self._server.shutdown()
        self._server.server_close()
        self._thread.join(timeout=2)


def test_openrouter_decision_and_select_closed_edges() -> None:
    """``DecisionClient`` parses OpenRouter choice/noul probabilities and filters closed edges."""

    def handler(_path: str, body: dict[str, Any]) -> tuple[int, dict[str, Any]]:
        if "cand_e1" in body.get("questions", {}):
            return 200, {
                "model": body["model"],
                "answers": {
                    "cand_e1": {"type": "noul", "noul": 0.91},
                    "cand_e2": {"type": "noul", "noul": 0.25},
                },
                "usage": {"cost": 0},
            }
        return 200, {
            "model": body["model"],
            "answers": {
                "label": {
                    "type": "choice",
                    "choice": "needs_review",
                    "probabilities": {
                        "needs_review": 0.8,
                        "unaffected": 0.15,
                        "insufficient_evidence": 0.05,
                    },
                    "confidence": 0.85,
                }
            },
            "usage": {"cost": 0},
        }

    with _MockServer(handler) as srv:
        client = DecisionClient(
            endpoint=srv.url,
            model="perplexity/pplx-decider-v1.3:free",
            api_key="test-openrouter-key",
            wire_format="openrouter",
            bypass_proxy=True,
        )
        res = client.decide(
            state={"cards": [{"id": "c1"}]},
            questions=[
                DecisionQuestion(
                    question_id="label",
                    question_type="choice",
                    instructions="Classify impact.",
                    criteria={"needs_review": "Impacted", "unaffected": "Independent"},
                )
            ],
        )
        assert res.answers["label"]["choice"] == "needs_review"
        assert srv.requests[-1]["headers"].get("authorization") == "Bearer test-openrouter-key"

        selected = select_closed_edges(
            client,
            state="context",
            candidates=[
                {"id": "e1", "target": "ent_alice"},
                {"id": "e2", "target": "ent_bob"},
            ],
            threshold=0.5,
        )
        assert [c["id"] for c in selected] == ["e1"]
        assert selected[0]["probability"] == pytest.approx(0.91)
        assert select_closed_edges(client, state="ctx", candidates=[]) == []


def test_gemini_decision_wire_format_and_invalid_probability_rejected() -> None:
    """Gemini Decision response unwraps candidate JSON and rejects out-of-range probabilities."""

    def gemini_handler(_path: str, _body: dict[str, Any]) -> tuple[int, dict[str, Any]]:
        inner = {"answers": {"cand_g1": {"type": "noul", "noul": 0.77}}}
        return 200, {
            "modelVersion": "gemini-decision-1",
            "candidates": [{"content": {"parts": [{"text": json.dumps(inner)}]}}],
            "usageMetadata": {"totalTokenCount": 42},
        }

    with _MockServer(gemini_handler) as srv:
        client = DecisionClient(
            endpoint=srv.url,
            model="gemini-decision-1",
            api_key="test-gemini-key",
            bypass_proxy=True,
        )
        assert client.wire_format == "gemini"
        res = client.decide(
            state="state",
            questions=[
                DecisionQuestion(
                    question_id="cand_g1",
                    question_type="noul",
                    instructions="Keep?",
                    criteria={"true": "yes", "false": "no"},
                )
            ],
        )
        assert res.answers["cand_g1"]["noul"] == pytest.approx(0.77)
        assert srv.requests[-1]["headers"].get("x-goog-api-key") == "test-gemini-key"

    def bad_handler(_path: str, _body: dict[str, Any]) -> tuple[int, bytes]:
        return 200, b'{"answers": {"q1": {"type": "noul", "noul": 1.4}}}'

    with _MockServer(bad_handler) as bad_srv:
        client = DecisionClient(
            endpoint=bad_srv.url,
            model="perplexity/pplx-decider-v1.3:free",
            api_key="k",
            wire_format="openrouter",
            bypass_proxy=True,
        )
        with pytest.raises(ValueError):
            client.decide(
                state="s",
                questions=[DecisionQuestion("q1", "noul", "i", {"true": "t", "false": "f"})],
            )
