# SPDX-License-Identifier: Apache-2.0
"""Shared DB-API 2.0 SQL backend base and dialect helpers for KVCS."""

from __future__ import annotations

import json
import threading
from collections.abc import Iterator, Mapping, Sequence
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any
from urllib.parse import parse_qs, urlencode, urlsplit, urlunsplit

from kvcs_core.ids import canonical_json, new_ulid
from kvcs_core.models import AuthorKind, CommitRecord, CommitStage, OpKind
from kvcs_core.storage import (
    CommitConflictError,
    InMemoryLedgerBackend,
    _build_justifications_for_op,
    _collect_ancestor_chain_from_maps,
    compute_manifest_hash,
)

MAX_NAMESPACE_LENGTH = 128

_COMMIT_COLUMNS = (
    "commit_id, repo_id, branch_name, primary_scope_id, reveal_ordinal, "
    "reveal_char_end, stage, author_kind, author_id, message, manifest_hash, created_at"
)
_OP_COLUMNS = (
    "op_id, commit_id, op_order, op_kind, scope_id, target_id, payload_json, evidence_json"
)
_SCOPE_COLUMNS = "scope_id, scope_kind, parent_scope_id, opened_commit_id, status, label"
_MENTION_COLUMNS = (
    "mention_id, scope_id, source_span_json, surface, mention_kind, introduced_commit_id"
)
_BINDING_COLUMNS = "binding_id, mention_id, entity_id, commit_id, binding_status"


def _utc_now_iso() -> str:
    return datetime.now(UTC).isoformat()


def validate_namespace(namespace: str) -> str:
    """Validate and return a repository partition namespace identifier.

    Args:
        namespace: Non-empty namespace string without surrounding whitespace or NUL bytes.

    Returns:
        Validated namespace string.

    Raises:
        ValueError: If *namespace* is empty, padded with whitespace, exceeds
            ``128`` characters, or contains NUL bytes.
    """
    if not isinstance(namespace, str) or not namespace or namespace != namespace.strip():
        raise ValueError(f"Invalid KVCS namespace: {namespace!r}")
    if "\x00" in namespace:
        raise ValueError("KVCS namespace must not contain NUL bytes")
    if len(namespace) > MAX_NAMESPACE_LENGTH:
        raise ValueError(
            f"KVCS namespace length must be <= {MAX_NAMESPACE_LENGTH}, got {len(namespace)}"
        )
    return namespace


def sanitize_uri_for_cache(uri: str) -> str:
    """Strip credentials and query strings from *uri* for safe cache keys and logs."""
    parts = urlsplit(uri)
    host = parts.hostname or ""
    if ":" in host and not host.startswith("["):
        host = f"[{host}]"
    netloc = f"{host}:{parts.port}" if parts.port is not None else host
    return urlunsplit((parts.scheme.lower(), netloc, parts.path, "", ""))


def extract_namespace_from_uri(
    uri: str,
    explicit_namespace: str | None,
) -> tuple[str, str]:
    """Extract optional ``namespace`` query parameter from *uri* without mutating other params.

    Args:
        uri: Raw connection URI.
        explicit_namespace: Optional caller-supplied namespace overriding any URI parameter.

    Returns:
        Tuple of ``(cleaned_uri, resolved_namespace)``.
    """
    if not uri or "://" not in uri:
        return uri, validate_namespace(
            "default" if explicit_namespace is None else explicit_namespace
        )
    parts = urlsplit(uri)
    qs = parse_qs(parts.query, keep_blank_values=True)
    uri_ns_values = qs.pop("namespace", None)
    if explicit_namespace is not None:
        resolved_ns = validate_namespace(explicit_namespace)
    elif uri_ns_values:
        resolved_ns = validate_namespace(uri_ns_values[-1])
    else:
        resolved_ns = "default"
    cleaned_query = urlencode([(k, v) for k, vals in qs.items() for v in vals])
    cleaned_uri = urlunsplit(
        (parts.scheme, parts.netloc, parts.path, cleaned_query, parts.fragment)
    )
    return cleaned_uri, resolved_ns


def _placeholders(count: int) -> str:
    return ", ".join("%s" for _ in range(count))


def _decode_json(raw: Any) -> Any:
    if isinstance(raw, (bytes, bytearray, memoryview)):
        raw = bytes(raw).decode("utf-8")
    return json.loads(str(raw))


def _row_field(row: Any, index: int, name: str) -> Any:
    if isinstance(row, Mapping):
        return row[name]
    return row[index]


def _row_to_commit_dict(row: Any) -> dict[str, Any]:
    rce = _row_field(row, 5, "reveal_char_end")
    return {
        "commit_id": str(_row_field(row, 0, "commit_id")),
        "repo_id": str(_row_field(row, 1, "repo_id")),
        "branch_name": str(_row_field(row, 2, "branch_name")),
        "primary_scope_id": str(_row_field(row, 3, "primary_scope_id")),
        "reveal_ordinal": int(_row_field(row, 4, "reveal_ordinal")),
        "reveal_char_end": int(rce) if rce is not None else None,
        "stage": str(_row_field(row, 6, "stage")),
        "author_kind": str(_row_field(row, 7, "author_kind")),
        "author_id": str(_row_field(row, 8, "author_id")),
        "message": str(_row_field(row, 9, "message")),
        "manifest_hash": str(_row_field(row, 10, "manifest_hash")),
        "created_at": str(_row_field(row, 11, "created_at")),
    }


def _row_to_op_dict(row: Any) -> dict[str, Any]:
    return {
        "op_id": str(_row_field(row, 0, "op_id")),
        "commit_id": str(_row_field(row, 1, "commit_id")),
        "op_order": int(_row_field(row, 2, "op_order")),
        "op_kind": str(_row_field(row, 3, "op_kind")),
        "scope_id": str(_row_field(row, 4, "scope_id")),
        "target_id": str(_row_field(row, 5, "target_id")),
        "payload": _decode_json(_row_field(row, 6, "payload_json")),
        "evidence": _decode_json(_row_field(row, 7, "evidence_json")),
    }


def _row_to_scope_dict(row: Any) -> dict[str, Any]:
    parent_scope = _row_field(row, 2, "parent_scope_id")
    return {
        "scope_id": str(_row_field(row, 0, "scope_id")),
        "scope_kind": str(_row_field(row, 1, "scope_kind")),
        "parent_scope_id": str(parent_scope) if parent_scope is not None else None,
        "opened_commit_id": str(_row_field(row, 3, "opened_commit_id")),
        "status": str(_row_field(row, 4, "status")),
        "label": str(_row_field(row, 5, "label")),
    }


def _row_to_binding_dict(row: Any) -> dict[str, Any]:
    entity_id = _row_field(row, 2, "entity_id")
    return {
        "binding_id": str(_row_field(row, 0, "binding_id")),
        "mention_id": str(_row_field(row, 1, "mention_id")),
        "entity_id": str(entity_id) if entity_id is not None else None,
        "commit_id": str(_row_field(row, 3, "commit_id")),
        "binding_status": str(_row_field(row, 4, "binding_status")),
    }


def _is_autocommit(conn: Any) -> bool:
    getter = getattr(conn, "get_autocommit", None)
    if callable(getter):
        return bool(getter())
    attr = getattr(conn, "autocommit", None)
    if isinstance(attr, bool):
        return attr
    isolation = getattr(conn, "isolation_level", "UNSET")
    return isolation is None


def _is_in_transaction(conn: Any) -> bool:
    info = getattr(conn, "info", None)
    if info is not None:
        tx_status = getattr(info, "transaction_status", None)
        if tx_status is not None:
            return int(tx_status) != 0
    in_tx = getattr(conn, "in_transaction", None)
    if isinstance(in_tx, bool):
        return in_tx
    server_status = getattr(conn, "server_status", None)
    if isinstance(server_status, int):
        return bool(server_status & 1)
    return False


@dataclass(frozen=True, slots=True)
class SqlDialect:
    """Dialect SQL templates parameterizing relational :class:`LedgerBackend` adapters."""

    backend_kind: str
    schema_statements: tuple[str, ...]
    upsert_meta_sql: str
    upsert_ref_sql: str
    insert_scope_ignore_sql: str
    insert_mention_ignore_sql: str
    insert_binding_ignore_sql: str
    upsert_binding_sql: str
    upsert_staging_sql: str
    upsert_bridge_sql: str
    upsert_stage2_audit_sql: str
    upsert_stage2_trace_sql: str
    upsert_checkpoint_sql: str


class _SqlLedgerBackendBase:
    """Shared DB-API 2.0 implementation of :class:`~kvcs_core.storage.LedgerBackend`."""

    def __init__(
        self,
        conn_or_pool: Any,
        *,
        dialect: SqlDialect,
        namespace: str = "default",
        owns_connection: bool = False,
        create_schema: bool = False,
        cache_token: str | None = None,
    ) -> None:
        """Wrap an open DB-API connection or pool with a SQL dialect and namespace.

        Args:
            conn_or_pool: Open DB-API 2.0 connection or connection pool exposing
                ``.connection()``.
            dialect: SQL dialect definition for the target database engine.
            namespace: Logical repository partition stored in the ``namespace`` column.
            owns_connection: Whether :meth:`close` closes *conn_or_pool*.
            create_schema: When ``True``, execute idempotent DDL statements immediately.
            cache_token: Optional sanitized identifier incorporated into ``cache_key_id``.
        """
        self._conn_or_pool = conn_or_pool
        self._dialect = dialect
        self.namespace = validate_namespace(namespace)
        self.owns_connection = owns_connection
        self._cache_token = cache_token
        self._lock = threading.RLock()
        if create_schema:
            self.ensure_schema()

    @property
    def backend_kind(self) -> str:
        """Return short backend identifier (e.g. ``'postgres'`` or ``'mysql'``)."""
        return self._dialect.backend_kind

    @property
    def cache_key_id(self) -> str:
        """Return a credential-free projection cache token isolated by namespace."""
        if self._cache_token:
            return f"{self._dialect.backend_kind}:{self._cache_token}:{self.namespace}"
        return f"{self._dialect.backend_kind}:conn:{id(self._conn_or_pool)}:{self.namespace}"

    @contextmanager
    def _borrow_conn(self) -> Iterator[Any]:
        pool_ctx = getattr(self._conn_or_pool, "connection", None)
        if callable(pool_ctx) and not hasattr(self._conn_or_pool, "cursor"):
            with pool_ctx() as conn:
                yield conn
            return
        with self._lock:
            yield self._conn_or_pool

    @contextmanager
    def _transaction(self, conn: Any) -> Iterator[Any]:
        tx_factory = getattr(conn, "transaction", None)
        if callable(tx_factory):
            with tx_factory():
                yield conn
            return

        if _is_in_transaction(conn):
            yield conn
            return

        begin_fn = getattr(conn, "begin", None)
        if callable(begin_fn):
            begin_fn()
        else:
            cur = conn.cursor()
            try:
                cur.execute("BEGIN")
            finally:
                cur.close()
        try:
            yield conn
        except Exception:
            rollback = getattr(conn, "rollback", None)
            if callable(rollback):
                rollback()
            raise
        else:
            commit = getattr(conn, "commit", None)
            if callable(commit):
                commit()

    def _finish_read(self, conn: Any, was_in_tx: bool) -> None:
        if was_in_tx or _is_autocommit(conn):
            return
        if _is_in_transaction(conn):
            commit = getattr(conn, "commit", None)
            if callable(commit):
                commit()

    def _query_all(self, sql: str, params: Sequence[Any] = ()) -> list[Any]:
        with self._borrow_conn() as conn:
            was_in_tx = _is_in_transaction(conn)
            cur = conn.cursor()
            try:
                cur.execute(sql, tuple(params))
                rows = list(cur.fetchall())
            finally:
                cur.close()
            self._finish_read(conn, was_in_tx)
            return rows

    def _query_one(self, sql: str, params: Sequence[Any] = ()) -> Any | None:
        with self._borrow_conn() as conn:
            was_in_tx = _is_in_transaction(conn)
            cur = conn.cursor()
            try:
                cur.execute(sql, tuple(params))
                row = cur.fetchone()
            finally:
                cur.close()
            self._finish_read(conn, was_in_tx)
            return row

    def ensure_schema(self) -> None:
        """Create KVCS tables and indexes idempotently when absent."""
        with self._borrow_conn() as conn, self._transaction(conn):
            cur = conn.cursor()
            try:
                for stmt in self._dialect.schema_statements:
                    cur.execute(stmt)
            finally:
                cur.close()

    def get_meta(self) -> dict[str, str]:
        """Return repository metadata mapping from ``repo_meta``."""
        rows = self._query_all(
            "SELECT meta_key, meta_value FROM repo_meta WHERE namespace = %s",
            (self.namespace,),
        )
        return {
            str(_row_field(r, 0, "meta_key")): str(_row_field(r, 1, "meta_value")) for r in rows
        }

    def set_meta(self, key: str, value: str) -> None:
        """Insert or update a ``repo_meta`` entry for this namespace."""
        with self._borrow_conn() as conn, self._transaction(conn):
            cur = conn.cursor()
            try:
                cur.execute(
                    self._dialect.upsert_meta_sql,
                    (self.namespace, str(key), str(value)),
                )
            finally:
                cur.close()

    def get_ref(self, ref_name: str) -> str | None:
        """Return the commit ID bound to *ref_name*, or ``None`` if absent."""
        row = self._query_one(
            "SELECT commit_id FROM refs WHERE namespace = %s AND ref_name = %s",
            (self.namespace, ref_name),
        )
        return str(_row_field(row, 0, "commit_id")) if row is not None else None

    def set_ref(self, ref_name: str, ref_kind: str, commit_id: str) -> None:
        """Create or update a branch, tag, or HEAD ref pointer."""
        with self._borrow_conn() as conn, self._transaction(conn):
            cur = conn.cursor()
            try:
                cur.execute(
                    self._dialect.upsert_ref_sql,
                    (self.namespace, str(ref_name), str(ref_kind), str(commit_id)),
                )
            finally:
                cur.close()

    def list_refs(self) -> list[dict[str, str]]:
        """List all repository refs sorted by ``ref_name``."""
        rows = self._query_all(
            "SELECT ref_name, ref_kind, commit_id FROM refs "
            "WHERE namespace = %s ORDER BY ref_name ASC",
            (self.namespace,),
        )
        return [
            {
                "ref_name": str(_row_field(r, 0, "ref_name")),
                "ref_kind": str(_row_field(r, 1, "ref_kind")),
                "commit_id": str(_row_field(r, 2, "commit_id")),
            }
            for r in rows
        ]

    def resolve_revision(self, rev: str) -> str:
        """Resolve a ref name, branch/tag short name, or commit ID to a concrete commit ID."""
        with self._borrow_conn() as conn:
            was_in_tx = _is_in_transaction(conn)
            cur = conn.cursor()
            try:
                for ref_name in (rev, f"refs/heads/{rev}", f"refs/tags/{rev}"):
                    cur.execute(
                        "SELECT commit_id FROM refs WHERE namespace = %s AND ref_name = %s",
                        (self.namespace, ref_name),
                    )
                    row = cur.fetchone()
                    if row is not None:
                        return str(_row_field(row, 0, "commit_id"))
                cur.execute(
                    "SELECT commit_id FROM commits WHERE namespace = %s AND commit_id = %s",
                    (self.namespace, rev),
                )
                row = cur.fetchone()
                if row is not None:
                    return str(_row_field(row, 0, "commit_id"))
            finally:
                cur.close()
                self._finish_read(conn, was_in_tx)
        raise ValueError(f"Unknown KVCS revision or ref: {rev}")

    def init_repository_state(
        self,
        *,
        meta: Mapping[str, str],
        root_commit: Mapping[str, Any],
        default_scope: Mapping[str, Any],
        initial_refs: Sequence[tuple[str, str, str]],
    ) -> None:
        """Persist initial metadata, root commit ``c0``, root scope, and initial refs."""
        with self._borrow_conn() as conn, self._transaction(conn):
            cur = conn.cursor()
            try:
                cur.execute(
                    "SELECT meta_key FROM repo_meta WHERE namespace = %s AND meta_key = %s",
                    (self.namespace, "repo_id"),
                )
                if cur.fetchone() is not None:
                    raise ValueError(
                        f"KVCS repository already initialized for namespace {self.namespace!r}"
                    )
                for k, v in meta.items():
                    cur.execute(
                        "INSERT INTO repo_meta(namespace, meta_key, meta_value) "
                        "VALUES (%s, %s, %s)",
                        (self.namespace, str(k), str(v)),
                    )
                cur.execute(
                    "INSERT INTO commits("
                    "namespace, commit_id, repo_id, branch_name, primary_scope_id, reveal_ordinal, "
                    "reveal_char_end, stage, author_kind, author_id, message, manifest_hash, "
                    "created_at"
                    ") VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)",
                    (
                        self.namespace,
                        str(root_commit["commit_id"]),
                        str(root_commit["repo_id"]),
                        str(root_commit["branch_name"]),
                        str(root_commit["primary_scope_id"]),
                        int(root_commit["reveal_ordinal"]),
                        root_commit.get("reveal_char_end"),
                        str(root_commit["stage"]),
                        str(root_commit["author_kind"]),
                        str(root_commit["author_id"]),
                        str(root_commit["message"]),
                        str(root_commit["manifest_hash"]),
                        str(root_commit["created_at"]),
                    ),
                )
                cur.execute(
                    "INSERT INTO scopes("
                    "namespace, scope_id, scope_kind, parent_scope_id, opened_commit_id, "
                    "status, label"
                    ") VALUES (%s, %s, %s, %s, %s, %s, %s)",
                    (
                        self.namespace,
                        str(default_scope["scope_id"]),
                        str(default_scope["scope_kind"]),
                        default_scope.get("parent_scope_id"),
                        str(default_scope["opened_commit_id"]),
                        str(default_scope["status"]),
                        str(default_scope["label"]),
                    ),
                )
                for ref_name, ref_kind, target_cid in initial_refs:
                    cur.execute(
                        "INSERT INTO refs(namespace, ref_name, ref_kind, commit_id) "
                        "VALUES (%s, %s, %s, %s)",
                        (self.namespace, str(ref_name), str(ref_kind), str(target_cid)),
                    )
            finally:
                cur.close()

    def _build_commit_record_from_cur(self, cur: Any, commit_id: str) -> CommitRecord:
        cur.execute(
            f"SELECT {_COMMIT_COLUMNS} FROM commits WHERE namespace = %s AND commit_id = %s",
            (self.namespace, commit_id),
        )
        row = cur.fetchone()
        if row is None:
            raise ValueError(f"Commit not found: {commit_id}")
        cdict = _row_to_commit_dict(row)
        cur.execute(
            "SELECT parent_id FROM commit_parents "
            "WHERE namespace = %s AND commit_id = %s ORDER BY parent_order ASC",
            (self.namespace, commit_id),
        )
        parents = tuple(str(_row_field(r, 0, "parent_id")) for r in cur.fetchall())
        cur.execute(
            "SELECT COUNT(*) AS cnt FROM commit_ops WHERE namespace = %s AND commit_id = %s",
            (self.namespace, commit_id),
        )
        cnt_row = cur.fetchone()
        op_count = int(_row_field(cnt_row, 0, "cnt")) if cnt_row is not None else 0
        return CommitRecord(
            commit_id=cdict["commit_id"],
            repo_id=cdict["repo_id"],
            branch_name=cdict["branch_name"],
            primary_scope_id=cdict["primary_scope_id"],
            reveal_ordinal=cdict["reveal_ordinal"],
            reveal_char_end=cdict["reveal_char_end"],
            stage=CommitStage(cdict["stage"]),
            author_kind=AuthorKind(cdict["author_kind"]),
            author_id=cdict["author_id"],
            message=cdict["message"],
            manifest_hash=cdict["manifest_hash"],
            created_at=cdict["created_at"],
            parent_ids=parents,
            op_count=op_count,
        )

    def get_commit(self, commit_id: str) -> CommitRecord:
        """Load a :class:`CommitRecord` by exact *commit_id* or raise ``ValueError``."""
        with self._borrow_conn() as conn:
            was_in_tx = _is_in_transaction(conn)
            cur = conn.cursor()
            try:
                return self._build_commit_record_from_cur(cur, commit_id)
            finally:
                cur.close()
                self._finish_read(conn, was_in_tx)

    def get_commit_dict(self, commit_id: str) -> dict[str, Any] | None:
        """Load raw commit fields as a dictionary, or ``None`` if absent."""
        row = self._query_one(
            f"SELECT {_COMMIT_COLUMNS} FROM commits WHERE namespace = %s AND commit_id = %s",
            (self.namespace, commit_id),
        )
        return _row_to_commit_dict(row) if row is not None else None

    def list_commits(
        self,
        *,
        rev: str = "refs/heads/main",
        max_reveal_ordinal: int | None = None,
        scope_id: str | None = None,
    ) -> list[CommitRecord]:
        """List commits along *rev* lineage filtered by ordinal ceiling and optional scope."""
        tip = self.resolve_revision(rev)
        chain = self.collect_ancestor_chain(tip)
        records: list[CommitRecord] = []
        with self._borrow_conn() as conn:
            was_in_tx = _is_in_transaction(conn)
            cur = conn.cursor()
            try:
                for crow in chain:
                    r_ord = int(crow["reveal_ordinal"])
                    if max_reveal_ordinal is not None and r_ord > max_reveal_ordinal:
                        continue
                    if scope_id is not None and str(crow["primary_scope_id"]) != scope_id:
                        continue
                    records.append(self._build_commit_record_from_cur(cur, str(crow["commit_id"])))
            finally:
                cur.close()
                self._finish_read(conn, was_in_tx)
        return records

    def collect_ancestor_chain(self, tip_commit_id: str) -> list[dict[str, Any]]:
        """Return ancestor commit dicts from root to *tip_commit_id* in topological order."""
        visited: set[str] = set()
        parents_map: dict[str, list[str]] = {}
        commits_map: dict[str, dict[str, Any]] = {}
        stack = [tip_commit_id]
        with self._borrow_conn() as conn:
            was_in_tx = _is_in_transaction(conn)
            cur = conn.cursor()
            try:
                while stack:
                    cid = stack.pop()
                    if cid in visited:
                        continue
                    visited.add(cid)
                    cur.execute(
                        f"SELECT {_COMMIT_COLUMNS} FROM commits "
                        "WHERE namespace = %s AND commit_id = %s",
                        (self.namespace, cid),
                    )
                    crow = cur.fetchone()
                    if crow is None:
                        raise ValueError(f"Missing commit in DAG: {cid}")
                    commits_map[cid] = _row_to_commit_dict(crow)
                    cur.execute(
                        "SELECT parent_id FROM commit_parents "
                        "WHERE namespace = %s AND commit_id = %s ORDER BY parent_order ASC",
                        (self.namespace, cid),
                    )
                    plist = [str(_row_field(r, 0, "parent_id")) for r in cur.fetchall()]
                    parents_map[cid] = plist
                    for pid in plist:
                        if pid not in visited:
                            stack.append(pid)
            finally:
                cur.close()
                self._finish_read(conn, was_in_tx)
        return _collect_ancestor_chain_from_maps(commits_map, parents_map, tip_commit_id)

    def list_commit_parents(self, commit_id: str | None = None) -> list[tuple[str, str, int]]:
        """Return ``(commit_id, parent_id, parent_order)`` edges ordered by ``parent_order``."""
        if commit_id is not None:
            rows = self._query_all(
                "SELECT commit_id, parent_id, parent_order FROM commit_parents "
                "WHERE namespace = %s AND commit_id = %s ORDER BY parent_order ASC",
                (self.namespace, commit_id),
            )
        else:
            rows = self._query_all(
                "SELECT commit_id, parent_id, parent_order FROM commit_parents "
                "WHERE namespace = %s ORDER BY parent_order ASC, commit_id ASC, parent_id ASC",
                (self.namespace,),
            )
        return [
            (
                str(_row_field(r, 0, "commit_id")),
                str(_row_field(r, 1, "parent_id")),
                int(_row_field(r, 2, "parent_order")),
            )
            for r in rows
        ]

    def list_distinct_reveal_ordinals(self) -> list[int]:
        """Return sorted distinct ``reveal_ordinal`` integers present across commits."""
        rows = self._query_all(
            "SELECT DISTINCT reveal_ordinal FROM commits "
            "WHERE namespace = %s ORDER BY reveal_ordinal ASC",
            (self.namespace,),
        )
        return [int(_row_field(r, 0, "reveal_ordinal")) for r in rows]

    def list_all_commits(self) -> list[dict[str, Any]]:
        """Return all commit dictionaries stored in this namespace."""
        rows = self._query_all(
            f"SELECT {_COMMIT_COLUMNS} FROM commits WHERE namespace = %s",
            (self.namespace,),
        )
        return [_row_to_commit_dict(r) for r in rows]

    def get_op(self, op_id: str) -> dict[str, Any] | None:
        """Return parsed operation dictionary by exact *op_id*, or ``None`` if missing."""
        row = self._query_one(
            f"SELECT {_OP_COLUMNS} FROM commit_ops WHERE namespace = %s AND op_id = %s",
            (self.namespace, op_id),
        )
        return _row_to_op_dict(row) if row is not None else None

    def list_commit_ops(
        self,
        *,
        commit_id: str | None = None,
        op_kind: str | Sequence[str] | None = None,
        target_ids: Sequence[str] | None = None,
    ) -> list[dict[str, Any]]:
        """Query parsed operation dictionaries with optional commit, kind, and target filters."""
        clauses = ["namespace = %s"]
        params: list[Any] = [self.namespace]
        if commit_id is not None:
            clauses.append("commit_id = %s")
            params.append(commit_id)
        if isinstance(op_kind, str):
            clauses.append("op_kind = %s")
            params.append(op_kind)
        elif op_kind is not None:
            kinds = [str(k) for k in op_kind]
            if not kinds:
                return []
            clauses.append(f"op_kind IN ({_placeholders(len(kinds))})")
            params.extend(kinds)

        order_by = (
            "ORDER BY op_order ASC"
            if commit_id is not None
            else "ORDER BY commit_id ASC, op_order ASC"
        )
        if target_ids is None:
            where_sql = " AND ".join(clauses)
            rows = self._query_all(
                f"SELECT {_OP_COLUMNS} FROM commit_ops WHERE {where_sql} {order_by}",
                params,
            )
            return [_row_to_op_dict(r) for r in rows]

        targets = [str(t) for t in target_ids]
        if not targets:
            return []
        collected: list[dict[str, Any]] = []
        for start in range(0, len(targets), 200):
            chunk = targets[start : start + 200]
            full_clauses = [*clauses, f"target_id IN ({_placeholders(len(chunk))})"]
            rows = self._query_all(
                f"SELECT {_OP_COLUMNS} FROM commit_ops "
                f"WHERE {' AND '.join(full_clauses)} {order_by}",
                [*params, *chunk],
            )
            collected.extend(_row_to_op_dict(r) for r in rows)
        if commit_id is None and len(targets) > 200:
            collected.sort(key=lambda item: (str(item["commit_id"]), int(item["op_order"])))
        return collected

    def get_commit_max_op_char_end(self, commit_id: str) -> int | None:
        """Return maximum ``evidence.char_end`` across ops in *commit_id*, or ``None``."""
        rows = self._query_all(
            "SELECT evidence_json FROM commit_ops WHERE namespace = %s AND commit_id = %s",
            (self.namespace, commit_id),
        )
        max_end: int | None = None
        for row in rows:
            try:
                ev = _decode_json(_row_field(row, 0, "evidence_json"))
            except (json.JSONDecodeError, TypeError, UnicodeDecodeError):
                continue
            if isinstance(ev, Mapping) and ev.get("char_end") is not None:
                val = int(ev["char_end"])
                if max_end is None or val > max_end:
                    max_end = val
        return max_end

    def read_staging(self, slot: str) -> dict[str, Any] | None:
        """Read staged batch state for *slot*, or ``None`` if empty."""
        row = self._query_one(
            "SELECT stage_slot, base_commit_id, proposed_ops_json, validation_status, "
            "rejection_json FROM staging_index WHERE namespace = %s AND stage_slot = %s",
            (self.namespace, slot),
        )
        if row is None:
            return None
        return {
            "stage_slot": str(_row_field(row, 0, "stage_slot")),
            "base_commit_id": str(_row_field(row, 1, "base_commit_id")),
            "proposed_ops": _decode_json(_row_field(row, 2, "proposed_ops_json")),
            "validation_status": str(_row_field(row, 3, "validation_status")),
            "rejections": _decode_json(_row_field(row, 4, "rejection_json")),
        }

    def write_staging(
        self,
        *,
        slot: str,
        base_commit_id: str,
        proposed_ops: Sequence[Mapping[str, Any]],
        validation_status: str,
        rejections: Sequence[Mapping[str, Any]],
    ) -> None:
        """Persist validated or rejected candidate operations into *slot*."""
        with self._borrow_conn() as conn, self._transaction(conn):
            cur = conn.cursor()
            try:
                cur.execute(
                    self._dialect.upsert_staging_sql,
                    (
                        self.namespace,
                        str(slot),
                        str(base_commit_id),
                        canonical_json(list(proposed_ops)),
                        str(validation_status),
                        canonical_json(list(rejections)),
                    ),
                )
            finally:
                cur.close()

    def delete_staging(self, slot: str) -> None:
        """Remove a staging slot if present."""
        with self._borrow_conn() as conn, self._transaction(conn):
            cur = conn.cursor()
            try:
                cur.execute(
                    "DELETE FROM staging_index WHERE namespace = %s AND stage_slot = %s",
                    (self.namespace, slot),
                )
            finally:
                cur.close()

    def list_scopes(self) -> list[dict[str, Any]]:
        """List all registered scopes sorted by ``(opened_commit_id, scope_id)``."""
        rows = self._query_all(
            f"SELECT {_SCOPE_COLUMNS} FROM scopes "
            "WHERE namespace = %s ORDER BY opened_commit_id ASC, scope_id ASC",
            (self.namespace,),
        )
        return [_row_to_scope_dict(r) for r in rows]

    def get_scope(self, scope_id: str) -> dict[str, Any] | None:
        """Return a single scope dictionary by *scope_id*, or ``None`` if absent."""
        row = self._query_one(
            f"SELECT {_SCOPE_COLUMNS} FROM scopes WHERE namespace = %s AND scope_id = %s",
            (self.namespace, scope_id),
        )
        return _row_to_scope_dict(row) if row is not None else None

    def list_mentions(self) -> list[dict[str, Any]]:
        """List all persisted immutable mentions."""
        rows = self._query_all(
            f"SELECT {_MENTION_COLUMNS} FROM mentions WHERE namespace = %s",
            (self.namespace,),
        )
        return [
            {
                "mention_id": str(_row_field(r, 0, "mention_id")),
                "scope_id": str(_row_field(r, 1, "scope_id")),
                "source_span": _decode_json(_row_field(r, 2, "source_span_json")),
                "surface": str(_row_field(r, 3, "surface")),
                "mention_kind": str(_row_field(r, 4, "mention_kind")),
                "introduced_commit_id": str(_row_field(r, 5, "introduced_commit_id")),
            }
            for r in rows
        ]

    def list_mention_bindings(
        self,
        *,
        mention_id: str | None = None,
        entity_ids: Sequence[str] | None = None,
    ) -> list[dict[str, Any]]:
        """List mention-to-entity bindings filtered by *mention_id* or *entity_ids*."""
        if mention_id is not None:
            rows = self._query_all(
                f"SELECT {_BINDING_COLUMNS} FROM mention_bindings "
                "WHERE namespace = %s AND mention_id = %s",
                (self.namespace, mention_id),
            )
            return [_row_to_binding_dict(r) for r in rows]
        if entity_ids is not None:
            eids = sorted({str(e) for e in entity_ids})
            if not eids:
                return []
            out: list[dict[str, Any]] = []
            for start in range(0, len(eids), 200):
                chunk = eids[start : start + 200]
                rows = self._query_all(
                    f"SELECT {_BINDING_COLUMNS} FROM mention_bindings "
                    f"WHERE namespace = %s AND entity_id IN ({_placeholders(len(chunk))})",
                    [self.namespace, *chunk],
                )
                out.extend(_row_to_binding_dict(r) for r in rows)
            return out
        rows = self._query_all(
            f"SELECT {_BINDING_COLUMNS} FROM mention_bindings WHERE namespace = %s",
            (self.namespace,),
        )
        return [_row_to_binding_dict(r) for r in rows]

    def list_justifications(
        self,
        *,
        premise_kind: str | None = None,
        premise_id: str | None = None,
    ) -> list[dict[str, Any]]:
        """List TMS justification edges with optional premise kind/ID filters."""
        clauses = ["namespace = %s"]
        params: list[Any] = [self.namespace]
        if premise_kind is not None:
            clauses.append("premise_kind = %s")
            params.append(premise_kind)
        if premise_id is not None:
            clauses.append("premise_id = %s")
            params.append(premise_id)
        rows = self._query_all(
            "SELECT justification_id, derived_op_id, premise_kind, premise_id, relation "
            f"FROM justifications WHERE {' AND '.join(clauses)}",
            params,
        )
        return [
            {
                "justification_id": str(_row_field(r, 0, "justification_id")),
                "derived_op_id": str(_row_field(r, 1, "derived_op_id")),
                "premise_kind": str(_row_field(r, 2, "premise_kind")),
                "premise_id": str(_row_field(r, 3, "premise_id")),
                "relation": str(_row_field(r, 4, "relation")),
            }
            for r in rows
        ]

    def has_incoming_justifications(self, assertion_id: str) -> bool:
        """Return ``True`` when any justified assertion op targets *assertion_id*."""
        rows = self._query_all(
            "SELECT o.target_id, o.payload_json "
            "FROM justifications j "
            "JOIN commit_ops o ON j.namespace = o.namespace AND j.derived_op_id = o.op_id "
            "WHERE j.namespace = %s AND o.op_kind IN (%s, %s)",
            (self.namespace, OpKind.ADD_ASSERTION, OpKind.TRANSITION_ASSERTION),
        )
        for row in rows:
            if str(_row_field(row, 0, "target_id")) == assertion_id:
                return True
            payload = _decode_json(_row_field(row, 1, "payload_json"))
            if str(payload.get("assertion_id") or "") == assertion_id:
                return True
        return False

    def register_bridge_commit(
        self,
        *,
        bridge_id: str,
        required_chapters: Sequence[str],
        ops: Sequence[Mapping[str, Any]],
        message: str,
    ) -> None:
        """Persist a conditional non-linear ``bridge_commits`` entry."""
        if not required_chapters:
            raise ValueError("bridge_commit requires at least one chapter_id")
        with self._borrow_conn() as conn, self._transaction(conn):
            cur = conn.cursor()
            try:
                cur.execute(
                    self._dialect.upsert_bridge_sql,
                    (
                        self.namespace,
                        str(bridge_id),
                        canonical_json(sorted({str(c) for c in required_chapters})),
                        canonical_json([dict(op) for op in ops]),
                        str(message),
                    ),
                )
            finally:
                cur.close()

    def list_bridge_commits(self) -> list[dict[str, Any]]:
        """Return all registered bridge commit entries sorted by ``bridge_id``."""
        rows = self._query_all(
            "SELECT bridge_id, required_chapters, ops_json, message FROM bridge_commits "
            "WHERE namespace = %s ORDER BY bridge_id ASC",
            (self.namespace,),
        )
        return [
            {
                "bridge_id": str(_row_field(r, 0, "bridge_id")),
                "required_chapters": list(_decode_json(_row_field(r, 1, "required_chapters"))),
                "ops": list(_decode_json(_row_field(r, 2, "ops_json"))),
                "message": str(_row_field(r, 3, "message")),
            }
            for r in rows
        ]

    def append_stage2_audit(
        self,
        entry: Mapping[str, Any],
        tool_traces: Sequence[Mapping[str, Any]] = (),
    ) -> None:
        """Append a Stage-2 audit summary record and optional tool call traces."""
        run_id = str(entry["run_id"])
        reasons_json = (
            str(entry["reasons_json"])
            if "reasons_json" in entry
            else canonical_json(list(entry.get("reasons", ())))
        )
        rejections_json = (
            str(entry["rejections_json"])
            if "rejections_json" in entry
            else canonical_json(list(entry.get("rejections", ())))
        )
        created_at = str(entry.get("created_at") or _utc_now_iso())
        with self._borrow_conn() as conn, self._transaction(conn):
            cur = conn.cursor()
            try:
                cur.execute(
                    self._dialect.upsert_stage2_audit_sql,
                    (
                        self.namespace,
                        run_id,
                        int(entry["reveal_ordinal"]),
                        str(entry["tier"]),
                        reasons_json,
                        int(entry["tool_calls"]),
                        int(entry["bytes_used"]),
                        int(entry["proposed_count"]),
                        int(entry["committed_count"]),
                        int(entry["rejected_count"]),
                        entry.get("commit_id"),
                        str(entry["outcome"]),
                        rejections_json,
                        created_at,
                    ),
                )
                for idx, tr in enumerate(tool_traces):
                    args_json = (
                        str(tr["args_json"])
                        if "args_json" in tr
                        else canonical_json(dict(tr.get("args", {})))
                    )
                    cur.execute(
                        self._dialect.upsert_stage2_trace_sql,
                        (
                            self.namespace,
                            run_id,
                            int(tr.get("call_index", idx)),
                            str(tr["tool"]),
                            args_json,
                            str(tr["response_sha256"]),
                            int(tr["bytes_used"]),
                            int(bool(tr.get("truncated", False))),
                            float(tr.get("latency_ms", 0.0)),
                        ),
                    )
            finally:
                cur.close()

    def get_checkpoint(self, commit_id: str) -> dict[str, Any] | None:
        """Load a materialized checkpoint for *commit_id*, or ``None`` if absent."""
        row = self._query_one(
            "SELECT commit_id, state_hash, schema_version, entity_count, assertion_count, "
            "state_blob_zstd FROM materialized_checkpoints "
            "WHERE namespace = %s AND commit_id = %s",
            (self.namespace, commit_id),
        )
        if row is None:
            return None
        return {
            "commit_id": str(_row_field(row, 0, "commit_id")),
            "state_hash": str(_row_field(row, 1, "state_hash")),
            "schema_version": str(_row_field(row, 2, "schema_version")),
            "entity_count": int(_row_field(row, 3, "entity_count")),
            "assertion_count": int(_row_field(row, 4, "assertion_count")),
            "state_blob": bytes(_row_field(row, 5, "state_blob_zstd")),
        }

    def save_checkpoint(
        self,
        *,
        commit_id: str,
        state_hash: str,
        schema_version: str,
        entity_count: int,
        assertion_count: int,
        state_blob: bytes,
    ) -> None:
        """Persist a compressed materialized checkpoint for *commit_id*."""
        with self._borrow_conn() as conn, self._transaction(conn):
            cur = conn.cursor()
            try:
                cur.execute(
                    self._dialect.upsert_checkpoint_sql,
                    (
                        self.namespace,
                        str(commit_id),
                        str(state_hash),
                        str(schema_version),
                        int(entity_count),
                        int(assertion_count),
                        bytes(state_blob),
                    ),
                )
            finally:
                cur.close()

    def checkpoint_stats(self) -> tuple[int, str]:
        """Return ``(checkpoint_count, max_commit_id)`` for projection cache invalidation."""
        row = self._query_one(
            "SELECT COUNT(*) AS cnt, COALESCE(MAX(commit_id), '') AS last_id "
            "FROM materialized_checkpoints WHERE namespace = %s",
            (self.namespace,),
        )
        if row is None:
            return (0, "")
        return (int(_row_field(row, 0, "cnt")), str(_row_field(row, 1, "last_id")))

    def fork_prefix_in_memory(
        self,
        *,
        max_reveal_ordinal: int,
        max_char_end: int | None = None,
        tip_commit_id: str | None = None,
        included_commit_ids: Sequence[str] | None = None,
    ) -> InMemoryLedgerBackend:
        """Materialize an isolated in-memory prefix backend truncated at a horizon boundary."""
        mem = InMemoryLedgerBackend()
        mem._meta = self.get_meta()
        allowed_set = set(included_commit_ids) if included_commit_ids is not None else None

        commit_rows = self._query_all(
            f"SELECT {_COMMIT_COLUMNS} FROM commits "
            "WHERE namespace = %s AND reveal_ordinal <= %s ORDER BY reveal_ordinal ASC",
            (self.namespace, max_reveal_ordinal),
        )
        keep_ids: set[str] = set()
        for crow in commit_rows:
            cdict = _row_to_commit_dict(crow)
            cid = cdict["commit_id"]
            if allowed_set is not None and cid not in allowed_set:
                continue
            keep_ids.add(cid)
            mem._commits[cid] = cdict
            mem._commit_parents[cid] = []
            mem._commit_ops_by_commit[cid] = []

        if keep_ids:
            for prow in self._query_all(
                "SELECT commit_id, parent_id, parent_order FROM commit_parents "
                "WHERE namespace = %s ORDER BY parent_order ASC",
                (self.namespace,),
            ):
                cid = str(_row_field(prow, 0, "commit_id"))
                pid = str(_row_field(prow, 1, "parent_id"))
                if cid in keep_ids and pid in keep_ids:
                    mem._commit_parents[cid].append(pid)

            for orow in self._query_all(
                f"SELECT {_OP_COLUMNS} FROM commit_ops WHERE namespace = %s ORDER BY op_order ASC",
                (self.namespace,),
            ):
                op_dict = _row_to_op_dict(orow)
                cid = op_dict["commit_id"]
                if cid not in keep_ids:
                    continue
                if max_char_end is not None:
                    ev = op_dict["evidence"]
                    c_end = int(ev["char_end"]) if ev.get("char_end") is not None else 0
                    if c_end > max_char_end:
                        continue
                mem._commit_ops_by_id[op_dict["op_id"]] = op_dict
                mem._commit_ops_by_commit[cid].append(op_dict)

            for srow in self._query_all(
                f"SELECT {_SCOPE_COLUMNS} FROM scopes WHERE namespace = %s",
                (self.namespace,),
            ):
                sdict = _row_to_scope_dict(srow)
                if sdict["opened_commit_id"] in keep_ids:
                    mem._scopes[sdict["scope_id"]] = sdict

            for mrow in self._query_all(
                f"SELECT {_MENTION_COLUMNS} FROM mentions WHERE namespace = %s",
                (self.namespace,),
            ):
                intro_cid = str(_row_field(mrow, 5, "introduced_commit_id"))
                if intro_cid not in keep_ids:
                    continue
                span = _decode_json(_row_field(mrow, 2, "source_span_json"))
                if max_char_end is not None:
                    c_end = int(span["char_end"]) if span.get("char_end") is not None else 0
                    if c_end > max_char_end:
                        continue
                mid = str(_row_field(mrow, 0, "mention_id"))
                mem._mentions[mid] = {
                    "mention_id": mid,
                    "scope_id": str(_row_field(mrow, 1, "scope_id")),
                    "source_span": span,
                    "surface": str(_row_field(mrow, 3, "surface")),
                    "mention_kind": str(_row_field(mrow, 4, "mention_kind")),
                    "introduced_commit_id": intro_cid,
                }

            for brow in self._query_all(
                f"SELECT {_BINDING_COLUMNS} FROM mention_bindings WHERE namespace = %s",
                (self.namespace,),
            ):
                bdict = _row_to_binding_dict(brow)
                if bdict["commit_id"] in keep_ids:
                    mem._mention_bindings[(bdict["mention_id"], bdict["commit_id"])] = bdict

            for jrow in self._query_all(
                "SELECT justification_id, derived_op_id, premise_kind, premise_id, relation "
                "FROM justifications WHERE namespace = %s",
                (self.namespace,),
            ):
                derived_id = str(_row_field(jrow, 1, "derived_op_id"))
                if derived_id in mem._commit_ops_by_id:
                    mem._justifications.append(
                        {
                            "justification_id": str(_row_field(jrow, 0, "justification_id")),
                            "derived_op_id": derived_id,
                            "premise_kind": str(_row_field(jrow, 2, "premise_kind")),
                            "premise_id": str(_row_field(jrow, 3, "premise_id")),
                            "relation": str(_row_field(jrow, 4, "relation")),
                        }
                    )

        resolved_tip = tip_commit_id
        if resolved_tip is None:
            main_ref = self.get_ref("refs/heads/main")
            if main_ref is not None and main_ref in keep_ids:
                resolved_tip = main_ref
            elif keep_ids:
                ordered = sorted(
                    mem._commits.values(),
                    key=lambda c: (int(c["reveal_ordinal"]), str(c["commit_id"])),
                )
                resolved_tip = str(ordered[-1]["commit_id"])

        if resolved_tip is not None and resolved_tip in mem._commits:
            mem._refs["refs/heads/main"] = {
                "ref_name": "refs/heads/main",
                "ref_kind": "branch",
                "commit_id": resolved_tip,
            }
            mem._refs["HEAD"] = {
                "ref_name": "HEAD",
                "ref_kind": "head",
                "commit_id": resolved_tip,
            }
        return mem

    def commit_atomic(
        self,
        *,
        commit_id: str,
        repo_id: str,
        branch_name: str,
        primary_scope_id: str,
        reveal_ordinal: int,
        reveal_char_end: int | None,
        stage: str,
        author_kind: str,
        author_id: str,
        message: str,
        created_at: str,
        slot: str,
        extra_parents: Sequence[str],
        expected_parent_commit_id: str | None,
        horizon_policy: Any,
    ) -> CommitRecord:
        """Atomically seal staged operations using row-level ``FOR UPDATE`` CAS locks."""
        with self._borrow_conn() as conn, self._transaction(conn):
            cur = conn.cursor()
            try:
                cur.execute(
                    "SELECT stage_slot, base_commit_id, proposed_ops_json, validation_status, "
                    "rejection_json FROM staging_index "
                    "WHERE namespace = %s AND stage_slot = %s FOR UPDATE",
                    (self.namespace, slot),
                )
                stage_row = cur.fetchone()
                if stage_row is None:
                    raise ValueError(f"Nothing staged in slot {slot!r}; call stage_ops() first")
                vstatus = str(_row_field(stage_row, 3, "validation_status"))
                if vstatus != "valid":
                    rej_raw = _row_field(stage_row, 4, "rejection_json")
                    raise ValueError(f"Cannot commit rejected staging slot {slot!r}: {rej_raw}")

                base_commit_id = str(_row_field(stage_row, 1, "base_commit_id"))
                if expected_parent_commit_id is not None:
                    cur.execute(
                        "SELECT commit_id FROM refs "
                        "WHERE namespace = %s AND ref_name = %s FOR UPDATE",
                        (self.namespace, f"refs/heads/{branch_name}"),
                    )
                    ref_row = cur.fetchone()
                    actual_head = (
                        str(_row_field(ref_row, 0, "commit_id")) if ref_row is not None else None
                    )
                    if actual_head != expected_parent_commit_id:
                        raise CommitConflictError(
                            branch_name,
                            expected_parent_commit_id,
                            actual_head,
                        )
                    if base_commit_id != expected_parent_commit_id:
                        raise CommitConflictError(
                            branch_name,
                            expected_parent_commit_id,
                            actual_head,
                            message=(
                                f"Commit conflict on branch {branch_name!r}: staged base "
                                f"{base_commit_id!r} does not match expected parent "
                                f"{expected_parent_commit_id!r}"
                            ),
                        )

                parent_ids = [base_commit_id, *[str(pid) for pid in extra_parents]]
                for pid in parent_ids:
                    cur.execute(
                        "SELECT reveal_ordinal, reveal_char_end FROM commits "
                        "WHERE namespace = %s AND commit_id = %s",
                        (self.namespace, pid),
                    )
                    p_row = cur.fetchone()
                    if p_row is None:
                        raise ValueError(f"Unknown parent commit: {pid}")
                    p_char_raw = _row_field(p_row, 1, "reveal_char_end")
                    parent_char_end = int(p_char_raw) if p_char_raw is not None else None
                    horizon_policy.validate_commit(
                        ordinal=reveal_ordinal,
                        char_end=reveal_char_end,
                        parent_ordinal=int(_row_field(p_row, 0, "reveal_ordinal")),
                        parent_char_end=parent_char_end,
                    )

                ops_raw: list[dict[str, Any]] = _decode_json(
                    _row_field(stage_row, 2, "proposed_ops_json")
                )
                manifest_hash = compute_manifest_hash(
                    repo_id=repo_id,
                    branch_name=branch_name,
                    primary_scope_id=primary_scope_id,
                    reveal_ordinal=reveal_ordinal,
                    reveal_char_end=reveal_char_end,
                    stage=stage,
                    parent_ids=parent_ids,
                    ops=ops_raw,
                )

                cur.execute(
                    "INSERT INTO commits("
                    "namespace, commit_id, repo_id, branch_name, primary_scope_id, reveal_ordinal, "
                    "reveal_char_end, stage, author_kind, author_id, message, manifest_hash, "
                    "created_at"
                    ") VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)",
                    (
                        self.namespace,
                        commit_id,
                        repo_id,
                        branch_name,
                        primary_scope_id,
                        reveal_ordinal,
                        reveal_char_end,
                        stage,
                        author_kind,
                        author_id,
                        message,
                        manifest_hash,
                        created_at,
                    ),
                )
                for idx, pid in enumerate(parent_ids):
                    cur.execute(
                        "INSERT INTO commit_parents(namespace, commit_id, parent_id, parent_order) "
                        "VALUES (%s, %s, %s, %s)",
                        (self.namespace, commit_id, pid, idx),
                    )

                for order_idx, op in enumerate(ops_raw):
                    op_id = str(op["op_id"])
                    op_kind = str(op["op_kind"])
                    op_scope = str(op["scope_id"])
                    target_id = str(op["target_id"])
                    payload = dict(op["payload"])
                    evidence = dict(op.get("evidence", {}))

                    cur.execute(
                        "INSERT INTO commit_ops("
                        "namespace, op_id, commit_id, op_order, op_kind, scope_id, target_id, "
                        "payload_json, evidence_json"
                        ") VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s)",
                        (
                            self.namespace,
                            op_id,
                            commit_id,
                            order_idx,
                            op_kind,
                            op_scope,
                            target_id,
                            canonical_json(payload),
                            canonical_json(evidence),
                        ),
                    )

                    if op_kind == OpKind.OPEN_SCOPE:
                        cur.execute(
                            self._dialect.insert_scope_ignore_sql,
                            (
                                self.namespace,
                                op_scope,
                                str(payload["scope_kind"]),
                                payload.get("parent_scope_id"),
                                commit_id,
                                str(payload.get("lifecycle", "active")),
                                str(payload.get("title", payload.get("label", op_scope))),
                            ),
                        )
                    elif op_kind == OpKind.CLOSE_SCOPE:
                        cur.execute(
                            "UPDATE scopes SET status = %s WHERE namespace = %s AND scope_id = %s",
                            (str(payload["resolution_status"]), self.namespace, op_scope),
                        )
                    elif op_kind == OpKind.ADD_MENTION:
                        mid = str(payload.get("mention_id") or target_id)
                        cur.execute(
                            self._dialect.insert_mention_ignore_sql,
                            (
                                self.namespace,
                                mid,
                                op_scope,
                                canonical_json(payload["source_span"]),
                                str(payload["surface"]),
                                str(payload["mention_kind"]),
                                commit_id,
                            ),
                        )
                        eid = payload.get("entity_id")
                        bstatus = "active" if eid else "unresolved"
                        cur.execute(
                            self._dialect.insert_binding_ignore_sql,
                            (self.namespace, new_ulid(), mid, eid, commit_id, bstatus),
                        )
                    elif op_kind == OpKind.BIND_MENTION:
                        mid = str(payload.get("mention_id") or target_id)
                        eid = payload.get("entity_id")
                        if payload.get("binding_status"):
                            bstatus = str(payload["binding_status"])
                        elif eid is None:
                            bstatus = "unresolved"
                        else:
                            cur.execute(
                                "SELECT 1 FROM mention_bindings "
                                "WHERE namespace = %s AND mention_id = %s "
                                "AND entity_id IS NOT NULL AND entity_id <> %s LIMIT 1",
                                (self.namespace, mid, str(eid)),
                            )
                            bstatus = "rebound" if cur.fetchone() is not None else "active"
                        cur.execute(
                            self._dialect.upsert_binding_sql,
                            (
                                self.namespace,
                                str(payload.get("binding_id") or new_ulid()),
                                mid,
                                eid,
                                commit_id,
                                bstatus,
                            ),
                        )
                    elif op_kind == OpKind.SPLIT_ENTITY:
                        new_eid = str(payload["new_entity_id"])
                        for mid in payload["reassigned_mention_ids"]:
                            cur.execute(
                                self._dialect.upsert_binding_sql,
                                (
                                    self.namespace,
                                    new_ulid(),
                                    str(mid),
                                    new_eid,
                                    commit_id,
                                    "rebound",
                                ),
                            )

                    for pkind, pid, rel in _build_justifications_for_op(
                        op_id, op_kind, payload, op.get("premise_refs", [])
                    ):
                        cur.execute(
                            "INSERT INTO justifications("
                            "namespace, justification_id, derived_op_id, premise_kind, "
                            "premise_id, relation"
                            ") VALUES (%s, %s, %s, %s, %s, %s)",
                            (self.namespace, new_ulid(), op_id, pkind, pid, rel),
                        )

                cur.execute(
                    self._dialect.upsert_ref_sql,
                    (self.namespace, f"refs/heads/{branch_name}", "branch", commit_id),
                )
                cur.execute(
                    self._dialect.upsert_ref_sql,
                    (self.namespace, "HEAD", "head", commit_id),
                )
                cur.execute(
                    "DELETE FROM staging_index WHERE namespace = %s AND stage_slot = %s",
                    (self.namespace, slot),
                )
            finally:
                cur.close()

        return self.get_commit(commit_id)

    def close(self) -> None:
        """Close the underlying DB-API connection or pool if owned by this backend."""
        if not self.owns_connection:
            return
        with self._lock:
            close_fn = getattr(self._conn_or_pool, "close", None)
            if callable(close_fn):
                close_fn()
