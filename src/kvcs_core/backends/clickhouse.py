# SPDX-License-Identifier: Apache-2.0
"""Zero-dependency ClickHouse HTTP audit sink implementing ``CommitHook`` with K-10 safety."""

from __future__ import annotations

import base64
import json
import logging
import re
import threading
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Mapping
from datetime import UTC, datetime
from typing import Any

from kvcs_core.storage import CommitEvent

_LOGGER = logging.getLogger("kvcs_core.backends.clickhouse")
_IDENTIFIER_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")

# Defensive K-10 allow/deny guard: never transmit prose or secret fields even if injected.
_FORBIDDEN_K10_KEYS: frozenset[str] = frozenset(
    {
        "quote",
        "quotes",
        "source_text",
        "text",
        "prompt",
        "prompt_body",
        "body",
        "content",
        "password",
        "token",
        "secret",
        "api_key",
        "credentials",
        "authorization",
    }
)


def _validate_identifier(name: str, field: str) -> str:
    value = str(name or "").strip()
    if not _IDENTIFIER_RE.match(value):
        raise ValueError(f"{field} must match [A-Za-z_][A-Za-z0-9_]*, got {name!r}")
    return value


def _sanitize_k10_row(row: Mapping[str, Any]) -> dict[str, Any]:
    """Strip any forbidden prose or credential keys recursively from an audit row."""
    cleaned: dict[str, Any] = {}
    for raw_key, value in row.items():
        key = str(raw_key)
        if key.lower() in _FORBIDDEN_K10_KEYS:
            continue
        if isinstance(value, Mapping):
            cleaned[key] = _sanitize_k10_row(value)
        elif isinstance(value, (list, tuple)):
            cleaned[key] = [
                _sanitize_k10_row(item) if isinstance(item, Mapping) else item for item in value
            ]
        else:
            cleaned[key] = value
    return cleaned


def _utc_now_iso() -> str:
    return datetime.now(UTC).isoformat()


class ClickHouseAuditSink:
    """Zero-dependency ClickHouse ``CommitHook`` streaming K-10 safe ``JSONEachRow`` audit rows."""

    def __init__(
        self,
        base_url: str,
        *,
        database: str = "default",
        table: str = "kvcs_commit_audit",
        user: str | None = None,
        password: str | None = None,
        batch_size: int = 1,
        timeout_seconds: float = 10.0,
        fail_open: bool = False,
    ) -> None:
        """Initialize a ClickHouse HTTP JSONEachRow audit sink.

        Args:
            base_url: ClickHouse HTTP endpoint base URL (e.g. ``http://127.0.0.1:8123``).
            database: Target ClickHouse database identifier.
            table: Target ClickHouse audit table identifier.
            user: Optional ClickHouse username (never logged).
            password: Optional ClickHouse password (never logged).
            batch_size: Number of buffered audit events before auto-flush (``1`` streams
                immediately on every hook call).
            timeout_seconds: HTTP request timeout in seconds.
            fail_open: When ``True``, log transport errors structurally without raising to
                the caller; when ``False``, raise ``RuntimeError`` on delivery failures.

        Raises:
            ValueError: If URL, identifiers, ``batch_size``, or ``timeout_seconds`` are invalid.
        """
        raw_url = str(base_url or "").strip().rstrip("/")
        parsed = urllib.parse.urlparse(raw_url)
        if parsed.scheme not in ("http", "https") or not parsed.netloc:
            raise ValueError("base_url must be a valid http:// or https:// URL")
        if parsed.username or parsed.password:
            raise ValueError("Credentials must be passed via user/password, not base_url")
        if batch_size < 1:
            raise ValueError("batch_size must be >= 1")
        if timeout_seconds <= 0:
            raise ValueError("timeout_seconds must be > 0")

        self.base_url = raw_url
        self.database = _validate_identifier(database, "database")
        self.table = _validate_identifier(table, "table")
        self._user = user
        self._password = password
        self.batch_size = int(batch_size)
        self.timeout_seconds = float(timeout_seconds)
        self.fail_open = bool(fail_open)
        self._lock = threading.RLock()
        self._buffer: list[dict[str, Any]] = []
        self._closed = False
        self._sent_count = 0

    @property
    def qualified_table(self) -> str:
        """Return validated ``<database>.<table>`` identifier."""
        return f"{self.database}.{self.table}"

    @property
    def buffered_count(self) -> int:
        """Return number of pending buffered audit rows awaiting flush."""
        with self._lock:
            return len(self._buffer)

    @property
    def sent_count(self) -> int:
        """Return total number of audit rows successfully flushed to ClickHouse."""
        with self._lock:
            return self._sent_count

    def ddl_statement(self) -> str:
        """Return a suggested ClickHouse ``CREATE TABLE IF NOT EXISTS`` DDL statement."""
        return (
            f"CREATE TABLE IF NOT EXISTS {self.qualified_table} (\n"
            "    event_type LowCardinality(String),\n"
            "    recorded_at String,\n"
            "    commit_id String,\n"
            "    repo_id String,\n"
            "    branch_name String,\n"
            "    primary_scope_id String,\n"
            "    reveal_ordinal Int64,\n"
            "    reveal_char_end Nullable(Int64),\n"
            "    op_count UInt32,\n"
            "    op_kinds Array(String),\n"
            "    retracted_version_keys Array(String),\n"
            "    purged_version_keys Array(String),\n"
            "    expected_parent_commit_id Nullable(String),\n"
            "    actual_head_commit_id Nullable(String)\n"
            ") ENGINE = MergeTree()\n"
            "ORDER BY (repo_id, branch_name, reveal_ordinal, recorded_at)"
        )

    def _insert_url(self) -> str:
        query_sql = f"INSERT INTO {self.qualified_table} FORMAT JSONEachRow"
        qs = urllib.parse.urlencode({"query": query_sql})
        return f"{self.base_url}/?{qs}"

    def _headers(self) -> dict[str, str]:
        headers = {
            "Content-Type": "application/x-ndjson; charset=utf-8",
            "Accept": "application/json",
        }
        if self._user is not None:
            headers["X-ClickHouse-User"] = self._user
            if self._password is not None:
                headers["X-ClickHouse-Key"] = self._password
            raw_creds = f"{self._user}:{self._password or ''}".encode()
            headers["Authorization"] = f"Basic {base64.b64encode(raw_creds).decode('ascii')}"
        return headers

    def _post_rows(self, rows: list[dict[str, Any]]) -> int:
        ndjson_lines = [
            json.dumps(_sanitize_k10_row(row), ensure_ascii=False, sort_keys=True) for row in rows
        ]
        payload = ("\n".join(ndjson_lines) + "\n").encode("utf-8")
        req = urllib.request.Request(
            self._insert_url(),
            data=payload,
            headers=self._headers(),
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=self.timeout_seconds) as resp:
                status = int(getattr(resp, "status", 200))
                resp.read()
        except urllib.error.HTTPError as exc:
            if self.fail_open:
                _LOGGER.warning(
                    "clickhouse_audit_http_error table=%s rows=%d status=%d",
                    self.qualified_table,
                    len(rows),
                    exc.code,
                )
                return 0
            raise RuntimeError(f"ClickHouse INSERT failed with HTTP status {exc.code}") from exc
        except urllib.error.URLError as exc:
            if self.fail_open:
                _LOGGER.warning(
                    "clickhouse_audit_transport_error table=%s rows=%d",
                    self.qualified_table,
                    len(rows),
                )
                return 0
            raise RuntimeError(f"ClickHouse HTTP transport error: {exc.reason}") from exc

        _LOGGER.info(
            "clickhouse_audit_flushed table=%s rows=%d status=%d",
            self.qualified_table,
            len(rows),
            status,
        )
        return len(rows)

    def _enqueue(self, row: dict[str, Any]) -> None:
        with self._lock:
            if self._closed:
                raise RuntimeError("ClickHouseAuditSink is closed")
            self._buffer.append(_sanitize_k10_row(row))
            if len(self._buffer) >= self.batch_size:
                self.flush()

    def on_commit(self, event: CommitEvent) -> None:
        """Record a K-10 safe sealed-commit audit event to ClickHouse.

        Args:
            event: Metadata-only :class:`CommitEvent` emitted on commit seal.
        """
        payload = _sanitize_k10_row(event.to_dict())
        row = {
            "event_type": "commit",
            "recorded_at": _utc_now_iso(),
            "commit_id": str(payload.get("commit_id") or ""),
            "repo_id": str(payload.get("repo_id") or ""),
            "branch_name": str(payload.get("branch_name") or ""),
            "primary_scope_id": str(payload.get("primary_scope_id") or ""),
            "reveal_ordinal": int(payload.get("reveal_ordinal", 0)),
            "reveal_char_end": payload.get("reveal_char_end"),
            "op_count": int(payload.get("op_count", 0)),
            "op_kinds": list(payload.get("op_kinds", ())),
            "retracted_version_keys": list(payload.get("retracted_version_keys", ())),
            "purged_version_keys": list(payload.get("purged_version_keys", ())),
            "expected_parent_commit_id": None,
            "actual_head_commit_id": None,
        }
        self._enqueue(row)

    def on_conflict(
        self,
        branch_name: str,
        expected_parent_commit_id: str | None,
        actual_head_commit_id: str | None,
    ) -> None:
        """Record a CAS commit-conflict audit event to ClickHouse.

        Args:
            branch_name: Target branch name where the CAS conflict occurred.
            expected_parent_commit_id: Caller's expected parent commit ID.
            actual_head_commit_id: Observed branch head commit ID at commit time.
        """
        row = {
            "event_type": "conflict",
            "recorded_at": _utc_now_iso(),
            "commit_id": "",
            "repo_id": "",
            "branch_name": str(branch_name),
            "primary_scope_id": "",
            "reveal_ordinal": 0,
            "reveal_char_end": None,
            "op_count": 0,
            "op_kinds": [],
            "retracted_version_keys": [],
            "purged_version_keys": [],
            "expected_parent_commit_id": expected_parent_commit_id,
            "actual_head_commit_id": actual_head_commit_id,
        }
        self._enqueue(row)

    def flush(self) -> int:
        """Flush any buffered audit rows to ClickHouse and return the count sent."""
        with self._lock:
            if not self._buffer:
                return 0
            batch = list(self._buffer)
            sent = self._post_rows(batch)
            if sent > 0 or self.fail_open:
                self._buffer.clear()
            self._sent_count += sent
            return sent

    def close(self) -> None:
        """Flush pending audit rows and mark the sink closed."""
        with self._lock:
            if self._closed:
                return
            try:
                self.flush()
            finally:
                self._closed = True

    def __enter__(self) -> ClickHouseAuditSink:
        return self

    def __exit__(self, *args: object) -> None:
        self.close()


__all__ = ["ClickHouseAuditSink"]
