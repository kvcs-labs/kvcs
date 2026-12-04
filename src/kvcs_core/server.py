# SPDX-License-Identifier: Apache-2.0
"""Stdlib-only thread-safe JSON-RPC 2.0 HTTP server for KVCS repositories."""

from __future__ import annotations

import json
import logging
import threading
import time
from collections.abc import Mapping, Sequence
from dataclasses import fields, is_dataclass
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

from kvcs_core.doctor import run_doctor
from kvcs_core.explain import explain_visibility
from kvcs_core.ids import new_ulid
from kvcs_core.migrations import SchemaMigrationError
from kvcs_core.models import AuthorKind, CheckpointConfig, CommitStage
from kvcs_core.profile import ProfileMismatchError
from kvcs_core.projector import ProjectedState, project_local_state
from kvcs_core.qcce import QccePipeline, QueryMode
from kvcs_core.store import CommitConflictError, KvcsRepository
from kvcs_core.views import ProjectedStateView, project_view

_LOGGER = logging.getLogger("kvcs_core.server")

JSONRPC_PARSE_ERROR = -32700
JSONRPC_INVALID_REQUEST = -32600
JSONRPC_METHOD_NOT_FOUND = -32601
JSONRPC_INVALID_PARAMS = -32602
JSONRPC_INTERNAL_ERROR = -32603
JSONRPC_SERVER_ERROR = -32000
JSONRPC_COMMIT_CONFLICT = -32001

_DEFAULT_MAX_REQUEST_BYTES = 16 * 1024 * 1024


class _InvalidParamsError(ValueError):
    """Internal marker for JSON-RPC -32602 invalid parameter errors."""


def _to_jsonable(value: Any) -> Any:
    """Recursively convert KVCS views, dataclasses, and proxies to plain JSON types."""
    if value is None or isinstance(value, (bool, int, float, str)):
        return value
    if isinstance(value, ProjectedStateView):
        payload: dict[str, Any] = {}
        for f in fields(value):
            if not f.name.startswith("_"):
                payload[f.name] = _to_jsonable(getattr(value, f.name))
        payload["state_hash"] = value.state_hash()
        return payload
    if isinstance(value, ProjectedState):
        return {
            "rev": value.rev,
            "max_reveal_ordinal": value.max_reveal_ordinal,
            "state_hash": value.state_hash(),
            **_to_jsonable(value.to_canonical_dict()),
        }
    if hasattr(value, "to_dict") and callable(value.to_dict):
        return _to_jsonable(value.to_dict())
    if isinstance(value, Mapping):
        return {str(k): _to_jsonable(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_to_jsonable(item) for item in value]
    if is_dataclass(value) and not isinstance(value, type):
        return {
            f.name: _to_jsonable(getattr(value, f.name))
            for f in fields(value)
            if not f.name.startswith("_")
        }
    return str(value)


def _coerce_dict_params(params: Any) -> dict[str, Any]:
    if params is None:
        return {}
    if isinstance(params, Mapping):
        return dict(params)
    raise _InvalidParamsError("RPC params must be a JSON object when provided")


def _validate_keys(
    params: Mapping[str, Any],
    *,
    allowed: frozenset[str],
    required: frozenset[str] = frozenset(),
) -> None:
    unknown = sorted(set(params.keys()) - allowed)
    if unknown:
        raise _InvalidParamsError(f"Unsupported RPC parameters: {', '.join(unknown)}")
    missing = sorted(key for key in required if key not in params)
    if missing:
        raise _InvalidParamsError(f"Missing required RPC parameters: {', '.join(missing)}")


class KvcsRpcDispatcher:
    """Thread-safe JSON-RPC 2.0 dispatcher wrapping a :class:`KvcsRepository`.

    All repository reads and mutations are serialized through a re-entrant lock
    (``threading.RLock``) so HTTP worker threads can share a single repository
    instance safely. Logs emit only correlation IDs, method names, and status codes
    (never source text, queries, or credentials).
    """

    def __init__(
        self,
        repo: KvcsRepository,
        *,
        lock: threading.RLock | None = None,
    ) -> None:
        """Bind a dispatcher to an open :class:`KvcsRepository`.

        Args:
            repo: Open :class:`KvcsRepository` instance served by this dispatcher.
            lock: Optional external re-entrant lock used to synchronize repository access.
        """
        if repo is None:
            raise ValueError("repo must not be None")
        self._repo = repo
        self._lock = lock or threading.RLock()
        self._methods = {
            "meta": self._rpc_meta,
            "list_refs": self._rpc_list_refs,
            "create_branch": self._rpc_create_branch,
            "list_commits": self._rpc_list_commits,
            "stage_ops": self._rpc_stage_ops,
            "commit": self._rpc_commit,
            "project_view": self._rpc_project_view,
            "project_local_state": self._rpc_project_local_state,
            "run_doctor": self._rpc_run_doctor,
            "explain_visibility": self._rpc_explain_visibility,
            "qcce_query": self._rpc_qcce_query,
        }

    @property
    def lock(self) -> threading.RLock:
        """Return the re-entrant lock guarding repository operations."""
        return self._lock

    @property
    def methods(self) -> tuple[str, ...]:
        """Return the sorted tuple of registered JSON-RPC method names."""
        return tuple(sorted(self._methods.keys()))

    def health(self) -> dict[str, Any]:
        """Return repository liveness and schema metadata for ``GET /healthz``."""
        with self._lock:
            meta = self._repo.meta()
            return {
                "status": "ok",
                "backend_kind": self._repo.backend.backend_kind,
                "repo_id": meta.get("repo_id", ""),
                "schema_version": meta.get("schema_version", ""),
                "profile_id": meta.get("profile_id", ""),
                "profile_version": meta.get("profile_version", ""),
            }

    def dispatch(
        self,
        method: str,
        params: Mapping[str, Any] | None = None,
    ) -> Any:
        """Execute a named RPC method under the repository lock and return JSON-safe data.

        Args:
            method: Registered JSON-RPC method name.
            params: Optional keyword-style parameter mapping.

        Returns:
            JSON-serializable result value.

        Raises:
            KeyError: If *method* is not registered.
            CommitConflictError: If a CAS ``commit`` detects a moved branch head.
            ValueError: If parameters fail validation.
        """
        handler = self._methods.get(method)
        if handler is None:
            raise KeyError(method)
        kwargs = _coerce_dict_params(params)
        with self._lock:
            return _to_jsonable(handler(kwargs))

    def _rpc_meta(self, params: dict[str, Any]) -> dict[str, str]:
        _validate_keys(params, allowed=frozenset())
        return self._repo.meta()

    def _rpc_list_refs(self, params: dict[str, Any]) -> list[dict[str, str]]:
        _validate_keys(params, allowed=frozenset())
        return self._repo.list_refs()

    def _rpc_create_branch(self, params: dict[str, Any]) -> dict[str, str]:
        _validate_keys(
            params,
            allowed=frozenset({"branch_name", "from_rev"}),
            required=frozenset({"branch_name"}),
        )
        branch_name = params["branch_name"]
        if not isinstance(branch_name, str) or not branch_name.strip():
            raise _InvalidParamsError("'branch_name' must be a non-empty string")
        from_rev = params.get("from_rev", "HEAD")
        if not isinstance(from_rev, str) or not from_rev:
            raise _InvalidParamsError("'from_rev' must be a non-empty string")
        commit_id = self._repo.create_branch(branch_name, from_rev=from_rev)
        return {
            "branch_name": branch_name,
            "ref_name": f"refs/heads/{branch_name}",
            "commit_id": commit_id,
        }

    def _rpc_list_commits(self, params: dict[str, Any]) -> list[dict[str, Any]]:
        _validate_keys(
            params,
            allowed=frozenset({"rev", "max_reveal_ordinal", "scope_id"}),
        )
        commits = self._repo.list_commits(
            rev=str(params.get("rev", "refs/heads/main")),
            max_reveal_ordinal=params.get("max_reveal_ordinal"),
            scope_id=params.get("scope_id"),
        )
        return [c.to_dict() for c in commits]

    def _rpc_stage_ops(self, params: dict[str, Any]) -> dict[str, Any]:
        _validate_keys(
            params,
            allowed=frozenset({"ops", "slot", "branch_name", "base_commit_id"}),
            required=frozenset({"ops"}),
        )
        ops_raw = params["ops"]
        if not isinstance(ops_raw, Sequence) or isinstance(ops_raw, (str, bytes)):
            raise _InvalidParamsError("'ops' must be a JSON array of operation objects")
        res = self._repo.stage_ops(
            ops_raw,
            slot=str(params.get("slot", "default")),
            branch_name=str(params.get("branch_name", "main")),
            base_commit_id=params.get("base_commit_id"),
        )
        return res.to_dict()

    def _rpc_commit(self, params: dict[str, Any]) -> dict[str, Any]:
        _validate_keys(
            params,
            allowed=frozenset(
                {
                    "message",
                    "reveal_ordinal",
                    "reveal_char_end",
                    "stage",
                    "author_kind",
                    "author_id",
                    "primary_scope_id",
                    "branch_name",
                    "slot",
                    "extra_parents",
                    "chapter_boundary",
                    "checkpoint_config",
                    "expected_parent_commit_id",
                }
            ),
            required=frozenset({"message", "reveal_ordinal"}),
        )
        reveal_ordinal = params["reveal_ordinal"]
        if isinstance(reveal_ordinal, bool) or not isinstance(reveal_ordinal, int):
            raise _InvalidParamsError("'reveal_ordinal' must be an integer")

        reveal_char_end = params.get("reveal_char_end")
        if reveal_char_end is not None and (
            isinstance(reveal_char_end, bool)
            or not isinstance(reveal_char_end, int)
            or reveal_char_end < 0
        ):
            raise _InvalidParamsError("'reveal_char_end' must be null or a non-negative integer")

        ckpt_raw = params.get("checkpoint_config")
        ckpt_cfg: CheckpointConfig | None = None
        if ckpt_raw is not None:
            if not isinstance(ckpt_raw, Mapping):
                raise _InvalidParamsError("'checkpoint_config' must be a JSON object")
            ckpt_cfg = CheckpointConfig(**dict(ckpt_raw))

        extra_raw = params.get("extra_parents", ())
        if not isinstance(extra_raw, Sequence) or isinstance(extra_raw, (str, bytes)):
            raise _InvalidParamsError("'extra_parents' must be a JSON array of commit IDs")

        rec = self._repo.commit(
            message=str(params["message"]),
            reveal_ordinal=reveal_ordinal,
            reveal_char_end=reveal_char_end,
            stage=str(params.get("stage", CommitStage.STAGE1)),
            author_kind=str(params.get("author_kind", AuthorKind.LLM)),
            author_id=str(params.get("author_id", "worker")),
            primary_scope_id=str(params.get("primary_scope_id", "scope:main")),
            branch_name=str(params.get("branch_name", "main")),
            slot=str(params.get("slot", "default")),
            extra_parents=tuple(str(p) for p in extra_raw),
            chapter_boundary=bool(params.get("chapter_boundary", False)),
            checkpoint_config=ckpt_cfg,
            expected_parent_commit_id=params.get("expected_parent_commit_id"),
        )
        return rec.to_dict()

    def _rpc_project_view(self, params: dict[str, Any]) -> dict[str, Any]:
        _validate_keys(
            params,
            allowed=frozenset(
                {
                    "rev",
                    "max_reveal_ordinal",
                    "max_reveal_char_end",
                    "max_char_end",
                    "as_of",
                    "read_only",
                    "valid_time_mode",
                    "scope_filter",
                    "use_checkpoints",
                    "use_cache",
                }
            ),
        )
        char_end = params.get("max_reveal_char_end")
        if char_end is None:
            char_end = params.get("max_char_end")
        view = project_view(
            self._repo,
            rev=str(params.get("rev", "refs/heads/main")),
            max_reveal_ordinal=params.get("max_reveal_ordinal"),
            max_reveal_char_end=char_end,
            as_of=params.get("as_of"),
            read_only=bool(params.get("read_only", True)),
            valid_time_mode=str(params.get("valid_time_mode", "strict")),
            scope_filter=params.get("scope_filter"),
            use_checkpoints=bool(params.get("use_checkpoints", True)),
            use_cache=bool(params.get("use_cache", True)),
        )
        return _to_jsonable(view)

    def _rpc_project_local_state(self, params: dict[str, Any]) -> dict[str, Any]:
        _validate_keys(
            params,
            allowed=frozenset(
                {
                    "entity_ids",
                    "assertion_ids",
                    "doc_ids",
                    "rev",
                    "max_reveal_ordinal",
                    "max_char_end",
                    "as_of",
                    "scope_filter",
                }
            ),
        )
        state = project_local_state(
            self._repo,
            entity_ids=tuple(str(x) for x in params.get("entity_ids", ())),
            assertion_ids=tuple(str(x) for x in params.get("assertion_ids", ())),
            doc_ids=tuple(str(x) for x in params.get("doc_ids", ())),
            rev=str(params.get("rev", "refs/heads/main")),
            max_reveal_ordinal=params.get("max_reveal_ordinal"),
            max_char_end=params.get("max_char_end"),
            as_of=params.get("as_of"),
            scope_filter=params.get("scope_filter"),
        )
        return _to_jsonable(state)

    def _rpc_run_doctor(self, params: dict[str, Any]) -> dict[str, Any]:
        _validate_keys(
            params,
            allowed=frozenset(
                {
                    "check_horizons",
                    "check_char_cutoffs",
                    "max_horizons",
                    "max_char_cutoffs",
                    "since_commit_id",
                }
            ),
        )
        report = run_doctor(
            self._repo,
            check_horizons=bool(params.get("check_horizons", True)),
            check_char_cutoffs=bool(params.get("check_char_cutoffs", True)),
            max_horizons=int(params.get("max_horizons", 0)),
            max_char_cutoffs=int(params.get("max_char_cutoffs", 64)),
            since_commit_id=params.get("since_commit_id"),
        )
        return report.to_dict()

    def _rpc_explain_visibility(self, params: dict[str, Any]) -> dict[str, Any]:
        _validate_keys(
            params,
            allowed=frozenset(
                {
                    "assertion_id",
                    "doc_id",
                    "version",
                    "rev",
                    "max_reveal_ordinal",
                    "max_char_end",
                    "as_of",
                    "scope_filter",
                }
            ),
        )
        rev_raw = params.get("rev")
        explanation = explain_visibility(
            self._repo,
            assertion_id=params.get("assertion_id"),
            doc_id=params.get("doc_id"),
            version=params.get("version"),
            rev="refs/heads/main" if rev_raw is None else rev_raw,
            max_reveal_ordinal=params.get("max_reveal_ordinal"),
            max_char_end=params.get("max_char_end"),
            as_of=params.get("as_of"),
            scope_filter=params.get("scope_filter"),
        )
        return explanation.to_dict()

    def _rpc_qcce_query(self, params: dict[str, Any]) -> dict[str, Any]:
        _validate_keys(
            params,
            allowed=frozenset(
                {
                    "question",
                    "rev",
                    "max_reveal_ordinal",
                    "max_char_end",
                    "as_of",
                    "mode",
                    "hops",
                    "diff_revs",
                    "scope_id",
                    "max_items",
                    "include_review_flagged",
                    "include_quotes",
                }
            ),
            required=frozenset({"question"}),
        )
        diff_revs_raw = params.get("diff_revs")
        diff_revs: tuple[str, str] | None = None
        if diff_revs_raw is not None:
            if (
                not isinstance(diff_revs_raw, Sequence)
                or isinstance(diff_revs_raw, (str, bytes))
                or len(diff_revs_raw) != 2
            ):
                raise _InvalidParamsError("'diff_revs' must be a two-element array")
            diff_revs = (str(diff_revs_raw[0]), str(diff_revs_raw[1]))

        pipeline = QccePipeline(self._repo)
        res = pipeline.run(
            str(params["question"]),
            rev=str(params.get("rev", "refs/heads/main")),
            max_reveal_ordinal=params.get("max_reveal_ordinal"),
            max_char_end=params.get("max_char_end"),
            as_of=params.get("as_of"),
            mode=str(params.get("mode", QueryMode.AS_OF)),
            hops=int(params.get("hops", 2)),
            diff_revs=diff_revs,
            chat_client=None,
            scope_id=params.get("scope_id"),
            max_items=params.get("max_items"),
            include_review_flagged=params.get("include_review_flagged"),
            include_quotes=bool(params.get("include_quotes", False)),
        )
        return _to_jsonable(res)

    def _error_response(
        self,
        req_id: Any,
        code: int,
        message: str,
        *,
        data: Any = None,
    ) -> dict[str, Any]:
        err: dict[str, Any] = {"code": code, "message": message}
        if data is not None:
            err["data"] = data
        return {"jsonrpc": "2.0", "id": req_id, "error": err}

    def _dispatch_single(
        self,
        payload: Any,
        *,
        request_id: str,
    ) -> dict[str, Any] | None:
        if not isinstance(payload, Mapping):
            return self._error_response(None, JSONRPC_INVALID_REQUEST, "Invalid Request")
        has_id = "id" in payload
        req_id = payload.get("id")
        if req_id is not None and not isinstance(req_id, (str, int)):
            return self._error_response(None, JSONRPC_INVALID_REQUEST, "Invalid 'id' type")
        if payload.get("jsonrpc") != "2.0":
            return self._error_response(req_id, JSONRPC_INVALID_REQUEST, "Unsupported jsonrpc")
        method = payload.get("method")
        if not isinstance(method, str) or not method:
            return self._error_response(req_id, JSONRPC_INVALID_REQUEST, "Missing method")

        params = payload.get("params")
        t0 = time.monotonic()
        err_code: int | None = None
        try:
            if method not in self._methods:
                err_code = JSONRPC_METHOD_NOT_FOUND
                resp = self._error_response(
                    req_id, JSONRPC_METHOD_NOT_FOUND, f"Method not found: {method}"
                )
            else:
                result = self.dispatch(method, params)
                if not has_id:
                    return None
                return {"jsonrpc": "2.0", "id": req_id, "result": result}
        except CommitConflictError as exc:
            err_code = JSONRPC_COMMIT_CONFLICT
            resp = self._error_response(
                req_id,
                JSONRPC_COMMIT_CONFLICT,
                str(exc),
                data={
                    "branch_name": exc.branch_name,
                    "expected_parent_commit_id": exc.expected_parent_commit_id,
                    "actual_head_commit_id": exc.actual_head_commit_id,
                },
            )
        except (ProfileMismatchError, SchemaMigrationError) as exc:
            err_code = JSONRPC_SERVER_ERROR
            resp = self._error_response(req_id, JSONRPC_SERVER_ERROR, str(exc))
        except (_InvalidParamsError, TypeError, ValueError) as exc:
            err_code = JSONRPC_INVALID_PARAMS
            resp = self._error_response(req_id, JSONRPC_INVALID_PARAMS, str(exc))
        except Exception as exc:
            err_code = JSONRPC_INTERNAL_ERROR
            resp = self._error_response(
                req_id,
                JSONRPC_INTERNAL_ERROR,
                f"Internal server error ({type(exc).__name__})",
            )
        finally:
            elapsed_ms = (time.monotonic() - t0) * 1000.0
            _LOGGER.info(
                "rpc_call request_id=%s method=%s ok=%s error_code=%s duration_ms=%.2f",
                request_id,
                method,
                err_code is None,
                err_code,
                elapsed_ms,
            )
        return resp if has_id else None

    def handle_rpc_payload(
        self,
        payload: Any,
        *,
        request_id: str | None = None,
    ) -> dict[str, Any] | list[dict[str, Any]] | None:
        """Process a decoded JSON-RPC 2.0 request object or batch array.

        Args:
            payload: Parsed JSON value (object or non-empty list of request objects).
            request_id: Optional correlation ID for structural audit logging.

        Returns:
            JSON-RPC response dictionary, batch response list, or ``None`` for notifications.
        """
        corr_id = request_id or new_ulid()
        if isinstance(payload, list):
            if not payload:
                return self._error_response(None, JSONRPC_INVALID_REQUEST, "Empty batch")
            responses = [
                resp
                for item in payload
                if (resp := self._dispatch_single(item, request_id=corr_id)) is not None
            ]
            return responses or None
        return self._dispatch_single(payload, request_id=corr_id)

    def handle_json_bytes(
        self,
        raw_body: bytes,
        *,
        request_id: str | None = None,
    ) -> tuple[int, bytes | None]:
        """Parse and dispatch a raw UTF-8 JSON-RPC 2.0 HTTP body.

        Args:
            raw_body: Raw HTTP request body bytes.
            request_id: Optional correlation ID for structural audit logging.

        Returns:
            ``(http_status_code, encoded_json_bytes_or_none)``.
        """
        corr_id = request_id or new_ulid()
        try:
            decoded = json.loads(raw_body.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            _LOGGER.info(
                "rpc_parse_error request_id=%s bytes=%d error_code=%d",
                corr_id,
                len(raw_body),
                JSONRPC_PARSE_ERROR,
            )
            err = self._error_response(None, JSONRPC_PARSE_ERROR, "Parse error")
            return int(HTTPStatus.OK), json.dumps(err, ensure_ascii=False).encode("utf-8")

        response_obj = self.handle_rpc_payload(decoded, request_id=corr_id)
        if response_obj is None:
            return int(HTTPStatus.NO_CONTENT), None
        body = json.dumps(response_obj, ensure_ascii=False).encode("utf-8")
        return int(HTTPStatus.OK), body


class KvcsHttpServer(ThreadingHTTPServer):
    """Multi-threaded stdlib HTTP server hosting ``GET /healthz`` and ``POST /rpc``."""

    daemon_threads = True
    allow_reuse_address = True

    def __init__(
        self,
        server_address: tuple[str, int],
        request_handler_class: type[BaseHTTPRequestHandler],
        *,
        dispatcher: KvcsRpcDispatcher,
        max_request_bytes: int = _DEFAULT_MAX_REQUEST_BYTES,
    ) -> None:
        """Initialize the threaded HTTP server bound to a :class:`KvcsRpcDispatcher`."""
        self.dispatcher = dispatcher
        self.max_request_bytes = max_request_bytes
        self._serving = False
        super().__init__(server_address, request_handler_class)

    @property
    def url(self) -> str:
        """Return the base HTTP URL (``http://host:port``) of the bound socket."""
        host, port = self.server_address[:2]
        return f"http://{host}:{port}"

    def serve_forever(self, poll_interval: float = 0.5) -> None:
        """Run the request handling loop until :meth:`shutdown` is called."""
        self._serving = True
        try:
            super().serve_forever(poll_interval=poll_interval)
        finally:
            self._serving = False

    def __enter__(self) -> KvcsHttpServer:
        return self

    def __exit__(self, *args: object) -> None:
        if self._serving:
            self.shutdown()
        self.server_close()


class _KvcsHttpRequestHandler(BaseHTTPRequestHandler):
    """HTTP handler for ``GET /healthz`` and ``POST /rpc`` with K-10 safe logging."""

    protocol_version = "HTTP/1.1"

    def log_message(self, format: str, *args: object) -> None:
        """Suppress default stderr access logs that could include paths or headers."""

    def _send_json(self, status: int, body: bytes | None) -> None:
        self.send_response(status)
        if body is None:
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:
        """Serve ``GET /healthz`` liveness probes."""
        t0 = time.monotonic()
        request_id = new_ulid()
        path = self.path.split("?", 1)[0]
        if path != "/healthz":
            body = json.dumps({"error": "Not found"}).encode("utf-8")
            self._send_json(int(HTTPStatus.NOT_FOUND), body)
            _LOGGER.info(
                "http_request request_id=%s method=GET path=%s status=404 duration_ms=%.2f",
                request_id,
                path,
                (time.monotonic() - t0) * 1000.0,
            )
            return

        server: KvcsHttpServer = self.server  # type: ignore[assignment]
        payload = server.dispatcher.health()
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self._send_json(int(HTTPStatus.OK), body)
        _LOGGER.info(
            "http_request request_id=%s method=GET path=/healthz status=200 duration_ms=%.2f",
            request_id,
            (time.monotonic() - t0) * 1000.0,
        )

    def do_POST(self) -> None:
        """Serve ``POST /rpc`` JSON-RPC 2.0 requests."""
        t0 = time.monotonic()
        request_id = new_ulid()
        path = self.path.split("?", 1)[0]
        if path != "/rpc":
            body = json.dumps({"error": "Not found"}).encode("utf-8")
            self._send_json(int(HTTPStatus.NOT_FOUND), body)
            _LOGGER.info(
                "http_request request_id=%s method=POST path=%s status=404 duration_ms=%.2f",
                request_id,
                path,
                (time.monotonic() - t0) * 1000.0,
            )
            return

        server: KvcsHttpServer = self.server  # type: ignore[assignment]
        raw_len = self.headers.get("Content-Length")
        try:
            content_len = int(raw_len) if raw_len is not None else -1
        except ValueError:
            content_len = -1
        if content_len < 0:
            body = json.dumps({"error": "Invalid Content-Length"}).encode("utf-8")
            self._send_json(int(HTTPStatus.BAD_REQUEST), body)
            return
        if content_len > server.max_request_bytes:
            body = json.dumps({"error": "Payload too large"}).encode("utf-8")
            self._send_json(int(HTTPStatus.REQUEST_ENTITY_TOO_LARGE), body)
            return

        raw_body = self.rfile.read(content_len)
        status, resp_body = server.dispatcher.handle_json_bytes(raw_body, request_id=request_id)
        self._send_json(status, resp_body)
        _LOGGER.info(
            "http_request request_id=%s method=POST path=/rpc status=%d bytes=%d duration_ms=%.2f",
            request_id,
            status,
            len(raw_body),
            (time.monotonic() - t0) * 1000.0,
        )


def create_http_server(
    repo: KvcsRepository,
    host: str = "127.0.0.1",
    port: int = 0,
    *,
    max_request_bytes: int = _DEFAULT_MAX_REQUEST_BYTES,
) -> KvcsHttpServer:
    """Create a configured :class:`KvcsHttpServer` bound to *host*:*port*.

    Args:
        repo: Open :class:`KvcsRepository` instance served over JSON-RPC 2.0.
        host: Interface address to bind (defaults to loopback ``"127.0.0.1"``).
        port: TCP port to bind (defaults to ``0`` for ephemeral OS-assigned port).
        max_request_bytes: Maximum accepted HTTP request body size in bytes.

    Returns:
        Configured :class:`KvcsHttpServer` ready for ``serve_forever()``.
    """
    dispatcher = KvcsRpcDispatcher(repo)
    return KvcsHttpServer(
        (host, port),
        _KvcsHttpRequestHandler,
        dispatcher=dispatcher,
        max_request_bytes=max_request_bytes,
    )


__all__ = [
    "JSONRPC_COMMIT_CONFLICT",
    "JSONRPC_INTERNAL_ERROR",
    "JSONRPC_INVALID_PARAMS",
    "JSONRPC_INVALID_REQUEST",
    "JSONRPC_METHOD_NOT_FOUND",
    "JSONRPC_PARSE_ERROR",
    "JSONRPC_SERVER_ERROR",
    "KvcsHttpServer",
    "KvcsRpcDispatcher",
    "create_http_server",
]
