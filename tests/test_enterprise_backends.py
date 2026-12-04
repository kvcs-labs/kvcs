# SPDX-License-Identifier: Apache-2.0
"""Tests for optional PostgreSQL, MySQL 8.4, and MongoDB LedgerBackend adapters."""

from __future__ import annotations

import copy
import importlib
import os
import re
import threading
from collections.abc import Iterator
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from typing import Any

import pytest

from kvcs_core import (
    DEFAULT_BACKEND_REGISTRY,
    GENERIC_PROFILE,
    CommitConflictError,
    GraphOp,
    InMemoryLedgerBackend,
    KvcsRepository,
    LedgerBackend,
    MongoLedgerBackend,
    MySqlLedgerBackend,
    OpKind,
    PostgresLedgerBackend,
    clear_projection_cache,
    open_repository,
    project_state,
    sha256_hex,
)
from kvcs_core.backends._sql_common import extract_namespace_from_uri, sanitize_uri_for_cache
from kvcs_core.backends.mysql import MYSQL_SCHEMA_STATEMENTS, parse_mysql_dsn
from kvcs_core.backends.postgres import POSTGRES_SCHEMA_STATEMENTS
from kvcs_core.schema import open_kvcs_db
from tck_backend import run_ledger_backend_tck

_UPSERT_CONFLICT_KEYS: dict[str, tuple[str, ...]] = {
    "repo_meta": ("namespace", "meta_key"),
    "refs": ("namespace", "ref_name"),
    "scopes": ("namespace", "scope_id"),
    "mentions": ("namespace", "mention_id"),
    "mention_bindings": ("namespace", "mention_id", "commit_id"),
    "staging_index": ("namespace", "stage_slot"),
    "bridge_commits": ("namespace", "bridge_id"),
    "stage2_audit": ("namespace", "run_id"),
    "stage2_tool_trace": ("namespace", "run_id", "call_index"),
    "materialized_checkpoints": ("namespace", "commit_id"),
}


def _replace_percent_s(sql: str) -> str:
    """Replace DB-API ``%s`` placeholders with SQLite ``?`` outside single-quoted strings."""
    out: list[str] = []
    in_quote = False
    idx = 0
    while idx < len(sql):
        ch = sql[idx]
        if ch == "'":
            out.append(ch)
            if in_quote and idx + 1 < len(sql) and sql[idx + 1] == "'":
                out.append("'")
                idx += 2
                continue
            in_quote = not in_quote
            idx += 1
        elif not in_quote and ch == "%" and idx + 1 < len(sql) and sql[idx + 1] == "s":
            out.append("?")
            idx += 2
        else:
            out.append(ch)
            idx += 1
    return "".join(out)


def _translate_postgres_sql(sql: str) -> str:
    s = sql.strip()
    if s.upper().startswith("CREATE TABLE"):
        s = re.sub(r"\bBYTEA\b", "BLOB", s, flags=re.IGNORECASE)
        s = re.sub(r"\bDOUBLE PRECISION\b", "REAL", s, flags=re.IGNORECASE)
        s = re.sub(r"\bBIGINT\b", "INTEGER", s, flags=re.IGNORECASE)
    s = re.sub(r"\s+FOR\s+UPDATE\b", "", s, flags=re.IGNORECASE)
    s = re.sub(r"\bEXCLUDED\.", "excluded.", s)
    return _replace_percent_s(s)


def _translate_mysql_sql(sql: str) -> str:
    s = sql.strip()
    if s.upper().startswith("CREATE TABLE"):
        s = re.sub(
            r"\s*ENGINE\s*=\s*InnoDB[^;]*$",
            "",
            s,
            flags=re.IGNORECASE,
        )
        lines = []
        for line in s.splitlines():
            stripped = line.strip()
            if re.match(r"^INDEX\s+\w+\s*\(", stripped, flags=re.IGNORECASE):
                continue
            line = re.sub(r"\bUNIQUE\s+KEY\s+\w+\s*\(", "UNIQUE (", line, flags=re.IGNORECASE)
            lines.append(line)
        s = "\n".join(lines)
        s = re.sub(r",\s*\n\s*\)", "\n)", s)
        s = re.sub(r"\bVARCHAR\(\d+\)", "TEXT", s, flags=re.IGNORECASE)
        s = re.sub(r"\bLONGTEXT\b", "TEXT", s, flags=re.IGNORECASE)
        s = re.sub(r"\bLONGBLOB\b", "BLOB", s, flags=re.IGNORECASE)
        s = re.sub(r"\bBIGINT\b", "INTEGER", s, flags=re.IGNORECASE)
        s = re.sub(r"\bINT\b", "INTEGER", s, flags=re.IGNORECASE)
        s = re.sub(r"\bDOUBLE\b", "REAL", s, flags=re.IGNORECASE)

    s = re.sub(r"\s+FOR\s+UPDATE\b", "", s, flags=re.IGNORECASE)
    s = re.sub(r"^\s*INSERT\s+IGNORE\s+INTO\b", "INSERT OR IGNORE INTO", s, flags=re.IGNORECASE)

    dup_match = re.match(
        r"^\s*INSERT\s+INTO\s+(\w+)\s*\(([^)]+)\)\s*VALUES\s*\(([^)]+)\)\s+AS\s+new_row\s+"
        r"ON\s+DUPLICATE\s+KEY\s+UPDATE\s+(.+)$",
        s,
        flags=re.IGNORECASE | re.DOTALL,
    )
    if dup_match:
        table = dup_match.group(1)
        cols = dup_match.group(2)
        vals = dup_match.group(3)
        updates = re.sub(r"\bnew_row\.", "excluded.", dup_match.group(4))
        conflict_cols = ", ".join(_UPSERT_CONFLICT_KEYS[table])
        s = (
            f"INSERT INTO {table}({cols}) VALUES ({vals}) "
            f"ON CONFLICT ({conflict_cols}) DO UPDATE SET {updates}"
        )

    return _replace_percent_s(s)


class _TupleCursor:
    """DB-API 2.0 cursor translating Postgres/MySQL queries to an in-memory SQLite stub."""

    def __init__(self, conn: _TranslatingDbApiConnection) -> None:
        self._conn = conn
        self._cur = conn._sqlite.cursor()

    def execute(self, sql: str, params: tuple[Any, ...] = ()) -> None:
        self._conn.executed_sql.append(sql)
        translated = (
            _translate_postgres_sql(sql)
            if self._conn.dialect == "postgres"
            else _translate_mysql_sql(sql)
        )
        self._cur.execute(translated, params)

    def fetchone(self) -> tuple[Any, ...] | None:
        row = self._cur.fetchone()
        return tuple(row) if row is not None else None

    def fetchall(self) -> list[tuple[Any, ...]]:
        return [tuple(r) for r in self._cur.fetchall()]

    def close(self) -> None:
        self._cur.close()


class _TranslatingDbApiConnection:
    """Offline DB-API 2.0 protocol stub backed by an isolated in-memory SQLite engine."""

    def __init__(self, dialect: str) -> None:
        self.dialect = dialect
        self._sqlite = open_kvcs_db(":memory:")
        self._sqlite.row_factory = None
        self.executed_sql: list[str] = []
        self.closed = False

    @property
    def in_transaction(self) -> bool:
        return self._sqlite.in_transaction

    def begin(self) -> None:
        if not self._sqlite.in_transaction:
            self._sqlite.execute("BEGIN IMMEDIATE")

    def cursor(self) -> _TupleCursor:
        return _TupleCursor(self)

    def commit(self) -> None:
        self._sqlite.commit()

    def rollback(self) -> None:
        self._sqlite.rollback()

    def close(self) -> None:
        self.closed = True
        self._sqlite.close()


class _FakeConnectionPool:
    """Minimal ``psycopg_pool.ConnectionPool`` protocol double."""

    def __init__(self, conn: _TranslatingDbApiConnection) -> None:
        self._conn = conn
        self.closed = False

    @contextmanager
    def connection(self) -> Iterator[_TranslatingDbApiConnection]:
        yield self._conn

    def close(self) -> None:
        self.closed = True
        self._conn.close()


class _FakeUpdateResult:
    def __init__(self, upserted_id: str | None = None) -> None:
        self.upserted_id = upserted_id


def _matches_mongo_filter(doc: dict[str, Any], flt: dict[str, Any]) -> bool:
    for key, expected in flt.items():
        val = doc.get(key)
        if isinstance(expected, dict):
            for op, operand in expected.items():
                if op == "$in":
                    if val not in operand:
                        return False
                elif op == "$nin":
                    if val in operand:
                        return False
                elif op == "$lte":
                    if val is None or val > operand:
                        return False
                else:
                    raise ValueError(f"Unsupported filter operator in fake Mongo: {op}")
        elif val != expected:
            return False
    return True


def _apply_projection(doc: dict[str, Any], projection: dict[str, int] | None) -> dict[str, Any]:
    copied = copy.deepcopy(doc)
    if not projection:
        return copied
    if projection.get("_id") == 0 and len(projection) == 1:
        copied.pop("_id", None)
        return copied
    include_keys = {k for k, v in projection.items() if v == 1}
    if include_keys:
        out = {k: copied[k] for k in include_keys if k in copied}
        if projection.get("_id", 1) != 0 and "_id" in copied:
            out["_id"] = copied["_id"]
        return out
    for k, v in projection.items():
        if v == 0:
            copied.pop(k, None)
    return copied


class _FakeMongoCollection:
    """Thread-safe in-memory MongoDB collection supporting atomic CAS operations."""

    def __init__(self, lock: threading.RLock) -> None:
        self._lock = lock
        self._docs: list[dict[str, Any]] = []
        self._next_id = 1
        self.indexes: list[tuple[list[tuple[str, int]], bool, str | None]] = []

    def create_index(
        self,
        keys: list[tuple[str, int]],
        *,
        unique: bool = False,
        name: str | None = None,
    ) -> str:
        with self._lock:
            self.indexes.append((list(keys), unique, name))
            return name or "idx"

    def _enforce_unique(self, candidate: dict[str, Any], *, ignore_idx: int | None = None) -> None:
        for keys, unique, name in self.indexes:
            if not unique:
                continue
            cand_tuple = tuple(candidate.get(k) for k, _ in keys)
            for idx, existing in enumerate(self._docs):
                if idx == ignore_idx:
                    continue
                if tuple(existing.get(k) for k, _ in keys) == cand_tuple:
                    raise RuntimeError(f"DuplicateKeyError on index {name}: {cand_tuple!r}")

    def find(
        self,
        flt: dict[str, Any] | None = None,
        projection: dict[str, int] | None = None,
    ) -> list[dict[str, Any]]:
        query = flt or {}
        with self._lock:
            return [
                _apply_projection(doc, projection)
                for doc in self._docs
                if _matches_mongo_filter(doc, query)
            ]

    def find_one(
        self,
        flt: dict[str, Any] | None = None,
        projection: dict[str, int] | None = None,
        *,
        sort: list[tuple[str, int]] | None = None,
    ) -> dict[str, Any] | None:
        query = flt or {}
        with self._lock:
            matches = [doc for doc in self._docs if _matches_mongo_filter(doc, query)]
            if not matches:
                return None
            if sort:
                for field, direction in reversed(sort):
                    matches.sort(key=lambda d: d.get(field), reverse=(direction < 0))
            return _apply_projection(matches[0], projection)

    def count_documents(self, flt: dict[str, Any] | None = None) -> int:
        query = flt or {}
        with self._lock:
            return sum(1 for doc in self._docs if _matches_mongo_filter(doc, query))

    def insert_one(self, doc: dict[str, Any]) -> None:
        with self._lock:
            stored = copy.deepcopy(doc)
            stored.setdefault("_id", f"oid_{self._next_id}")
            self._next_id += 1
            self._enforce_unique(stored)
            self._docs.append(stored)

    def replace_one(
        self,
        flt: dict[str, Any],
        replacement: dict[str, Any],
        *,
        upsert: bool = False,
    ) -> _FakeUpdateResult:
        with self._lock:
            for idx, existing in enumerate(self._docs):
                if _matches_mongo_filter(existing, flt):
                    updated = copy.deepcopy(replacement)
                    updated["_id"] = existing["_id"]
                    self._enforce_unique(updated, ignore_idx=idx)
                    self._docs[idx] = updated
                    return _FakeUpdateResult(None)
            if upsert:
                stored = copy.deepcopy(replacement)
                oid = f"oid_{self._next_id}"
                self._next_id += 1
                stored.setdefault("_id", oid)
                self._enforce_unique(stored)
                self._docs.append(stored)
                return _FakeUpdateResult(oid)
            return _FakeUpdateResult(None)

    def update_one(
        self,
        flt: dict[str, Any],
        update: dict[str, Any],
        *,
        upsert: bool = False,
    ) -> _FakeUpdateResult:
        with self._lock:
            for idx, existing in enumerate(self._docs):
                if _matches_mongo_filter(existing, flt):
                    if "$set" in update:
                        updated = copy.deepcopy(existing)
                        updated.update(copy.deepcopy(update["$set"]))
                        self._enforce_unique(updated, ignore_idx=idx)
                        self._docs[idx] = updated
                    return _FakeUpdateResult(None)
            if upsert:
                base = copy.deepcopy(update.get("$setOnInsert", {}))
                if "$set" in update:
                    base.update(copy.deepcopy(update["$set"]))
                oid = f"oid_{self._next_id}"
                self._next_id += 1
                base.setdefault("_id", oid)
                self._enforce_unique(base)
                self._docs.append(base)
                return _FakeUpdateResult(oid)
            return _FakeUpdateResult(None)

    def find_one_and_update(
        self,
        flt: dict[str, Any],
        update: dict[str, Any],
    ) -> dict[str, Any] | None:
        with self._lock:
            for idx, existing in enumerate(self._docs):
                if _matches_mongo_filter(existing, flt):
                    updated = copy.deepcopy(existing)
                    if "$set" in update:
                        updated.update(copy.deepcopy(update["$set"]))
                    self._enforce_unique(updated, ignore_idx=idx)
                    self._docs[idx] = updated
                    return copy.deepcopy(existing)
            return None

    def delete_one(self, flt: dict[str, Any]) -> None:
        with self._lock:
            for idx, existing in enumerate(self._docs):
                if _matches_mongo_filter(existing, flt):
                    del self._docs[idx]
                    return

    def delete_many(self, flt: dict[str, Any]) -> None:
        with self._lock:
            self._docs = [d for d in self._docs if not _matches_mongo_filter(d, flt)]


class _FakeMongoDatabase:
    def __init__(self, name: str = "kvcs", client: _FakeMongoClient | None = None) -> None:
        self.name = name
        self.client = client
        self._lock = threading.RLock()
        self._collections: dict[str, _FakeMongoCollection] = {}

    def list_collection_names(self) -> list[str]:
        return sorted(self._collections.keys())

    def __getitem__(self, name: str) -> _FakeMongoCollection:
        with self._lock:
            if name not in self._collections:
                self._collections[name] = _FakeMongoCollection(self._lock)
            return self._collections[name]


class _FakeMongoClient:
    def __init__(self) -> None:
        self._dbs: dict[str, _FakeMongoDatabase] = {}
        self.closed = False

    def get_database(self, name: str) -> _FakeMongoDatabase:
        if name not in self._dbs:
            self._dbs[name] = _FakeMongoDatabase(name=name, client=self)
        return self._dbs[name]

    def close(self) -> None:
        self.closed = True


def _quote_evidence(doc_id: str, quote: str, start: int = 0) -> dict[str, Any]:
    return {
        "doc_id": doc_id,
        "block_id": f"{doc_id}:b1",
        "char_start": start,
        "char_end": start + len(quote),
        "quote_sha256": sha256_hex(quote),
        "quote": quote,
    }


def test_missing_optional_driver_errors(monkeypatch: pytest.MonkeyPatch) -> None:
    """Missing optional driver raises an actionable ImportError naming the pip extra."""
    real_import = importlib.import_module

    def _blocking_import(name: str, package: str | None = None) -> Any:
        if name in ("psycopg", "pymysql", "pymongo"):
            raise ImportError(f"Simulated missing module {name}")
        return real_import(name, package)

    monkeypatch.setattr(importlib, "import_module", _blocking_import)

    with pytest.raises(ImportError, match=r"kvcs\[postgres\]"):
        PostgresLedgerBackend.connect("postgresql://user:pass@localhost:5432/kvcs")
    with pytest.raises(ImportError, match=r"kvcs\[postgres\]"):
        open_repository("postgres://localhost/kvcs", create_if_missing=True)

    with pytest.raises(ImportError, match=r"kvcs\[mysql\]"):
        MySqlLedgerBackend.connect("mysql://user:pass@localhost:3306/kvcs")
    with pytest.raises(ImportError, match=r"kvcs\[mysql\]"):
        open_repository("mysql://localhost/kvcs", create_if_missing=True)

    with pytest.raises(ImportError, match=r"kvcs\[mongo\]"):
        MongoLedgerBackend.connect("mongodb://localhost:27017/kvcs")
    with pytest.raises(ImportError, match=r"kvcs\[mongo\]"):
        open_repository("mongodb+srv://cluster.example.com/kvcs", create_if_missing=True)


def test_backend_registry_routing_dsn_parsing_and_cache_sanitization(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """DEFAULT_BACKEND_REGISTRY routes enterprise schemes and strips secrets from cache keys."""
    for scheme in ("postgres", "postgresql", "mysql", "mongodb", "mongodb+srv"):
        assert DEFAULT_BACKEND_REGISTRY.has(scheme)

    assert sanitize_uri_for_cache(
        "postgresql://alice:s3cr3t@db.host:5432/kvcs?sslmode=require"
    ) == ("postgresql://db.host:5432/kvcs")
    cleaned_uri, ns = extract_namespace_from_uri(
        "postgresql://alice:s3cr3t@db.host:5432/kvcs?sslmode=require&namespace=tenant_x",
        None,
    )
    assert ns == "tenant_x"
    assert "namespace=" not in cleaned_uri
    assert "sslmode=require" in cleaned_uri

    mysql_params = parse_mysql_dsn(
        "mysql://kvcs_user:p%40ss@mysql.internal:3307/kvcs_db?connect_timeout=7",
        {"busy_timeout_ms": 5000, "check_same_thread": False},
    )
    assert mysql_params["host"] == "mysql.internal"
    assert mysql_params["port"] == 3307
    assert mysql_params["user"] == "kvcs_user"
    assert mysql_params["password"] == "p@ss"
    assert mysql_params["database"] == "kvcs_db"
    assert mysql_params["connect_timeout"] == 7
    assert mysql_params["charset"] == "utf8mb4"
    assert "busy_timeout_ms" not in mysql_params

    # Route postgres://, mysql://, mongodb+srv:// through open_repository with fake drivers
    pg_conn = _TranslatingDbApiConnection("postgres")
    my_conn = _TranslatingDbApiConnection("mysql")
    mongo_client = _FakeMongoClient()

    class _FakePsycopg:
        @staticmethod
        def connect(dsn: str, **kwargs: Any) -> _TranslatingDbApiConnection:
            assert "secret" in dsn or "localhost" in dsn
            assert "busy_timeout_ms" not in kwargs
            return pg_conn

    class _FakePymysql:
        @staticmethod
        def connect(**kwargs: Any) -> _TranslatingDbApiConnection:
            assert kwargs["host"] == "mysql.local"
            assert kwargs["database"] == "kvcs_live"
            return my_conn

    class _FakePymongo:
        @staticmethod
        def MongoClient(uri: str, **kwargs: Any) -> _FakeMongoClient:
            assert "mongodb" in uri
            assert "namespace=" not in uri
            return mongo_client

    monkeypatch.setattr(
        "kvcs_core.backends.require_optional_dependency",
        lambda pkg, extra: {
            "psycopg": _FakePsycopg,
            "pymysql": _FakePymysql,
            "pymongo": _FakePymongo,
        }[pkg],
    )

    with open_repository(
        "postgresql://u:topsecret@localhost:5432/kvcs?namespace=ns_pg",
        work_id="w_pg",
        edition_key="ed_pg",
    ) as pg_repo:
        assert pg_repo.backend.backend_kind == "postgres"
        assert "topsecret" not in pg_repo.backend.cache_key_id
        assert pg_repo.backend.cache_key_id.endswith(":ns_pg")

    with open_repository(
        "mysql://u:mysqlsecret@mysql.local:3306/kvcs_live?namespace=ns_my",
        work_id="w_my",
        edition_key="ed_my",
    ) as my_repo:
        assert my_repo.backend.backend_kind == "mysql"
        assert "mysqlsecret" not in my_repo.backend.cache_key_id
        assert my_repo.backend.cache_key_id.endswith(":ns_my")

    with open_repository(
        "mongodb+srv://u:mongosecret@cluster.local/kvcs_mongo?namespace=ns_mg",
        work_id="w_mg",
        edition_key="ed_mg",
    ) as mg_repo:
        assert mg_repo.backend.backend_kind == "mongo"
        assert "mongosecret" not in mg_repo.backend.cache_key_id
        assert (
            mg_repo.backend.cache_key_id
            == "mongo:mongodb+srv://cluster.local/kvcs_mongo:kvcs_mongo:ns_mg"
        )


def test_ddl_and_for_update_sql_invariants() -> None:
    """Verify Postgres 19 & MySQL 8.4 DDL constraints and FOR UPDATE CAS locking."""
    pg_ddl = "\n".join(POSTGRES_SCHEMA_STATEMENTS)
    assert "BYTEA" in pg_ddl
    assert "DOUBLE PRECISION" in pg_ddl
    assert "namespace" in pg_ddl

    my_ddl = "\n".join(MYSQL_SCHEMA_STATEMENTS)
    assert "LONGBLOB" in my_ddl
    assert "LONGTEXT" in my_ddl
    assert "ENGINE=InnoDB" in my_ddl
    assert "CREATE INDEX IF NOT EXISTS" not in my_ddl
    # No bare TEXT columns in MySQL schema (all short/key columns are VARCHAR, long are LONGTEXT)
    assert not re.search(r"(?<!LONG)\bTEXT\b", my_ddl)

    pg_conn = _TranslatingDbApiConnection("postgres")
    pg_backend = PostgresLedgerBackend(pg_conn, create_schema=True, owns_connection=True)
    with KvcsRepository.init_backend(pg_backend, work_id="w", edition_key="e") as repo:
        c0 = repo.head_commit("main")
        assert repo.stage_ops(
            [
                GraphOp(
                    op_kind=OpKind.ADD_ENTITY,
                    scope_id="scope:main",
                    target_id="ent_1",
                    payload={"entity_id": "ent_1", "entity_type": "PERSON"},
                )
            ]
        ).ok
        pg_conn.executed_sql.clear()
        repo.commit(message="c1", reveal_ordinal=1, expected_parent_commit_id=c0.commit_id)
        for_update_stmts = [s for s in pg_conn.executed_sql if "FOR UPDATE" in s]
        assert any("staging_index" in s for s in for_update_stmts)
        assert any("refs" in s for s in for_update_stmts)


def test_tck_parity_across_all_enterprise_backends() -> None:
    """Full TCK and deterministic fixed-ID replay match SQLite & InMemory byte-for-byte."""
    clear_projection_cache()

    def _create_pg(*, work_id: str, edition_key: str, profile: Any) -> KvcsRepository:
        conn = _TranslatingDbApiConnection("postgres")
        backend = PostgresLedgerBackend(conn, create_schema=True, owns_connection=True)
        assert isinstance(backend, LedgerBackend)
        return KvcsRepository.init_backend(
            backend, work_id=work_id, edition_key=edition_key, profile=profile
        )

    def _create_pg_pool(*, work_id: str, edition_key: str, profile: Any) -> KvcsRepository:
        pool = _FakeConnectionPool(_TranslatingDbApiConnection("postgres"))
        backend = PostgresLedgerBackend(pool, create_schema=True, owns_connection=True)
        return KvcsRepository.init_backend(
            backend, work_id=work_id, edition_key=edition_key, profile=profile
        )

    def _create_mysql(*, work_id: str, edition_key: str, profile: Any) -> KvcsRepository:
        conn = _TranslatingDbApiConnection("mysql")
        backend = MySqlLedgerBackend(conn, create_schema=True, owns_connection=True)
        assert isinstance(backend, LedgerBackend)
        return KvcsRepository.init_backend(
            backend, work_id=work_id, edition_key=edition_key, profile=profile
        )

    def _create_mongo(*, work_id: str, edition_key: str, profile: Any) -> KvcsRepository:
        db = _FakeMongoDatabase()
        backend = MongoLedgerBackend(db, owns_client=False)
        assert isinstance(backend, LedgerBackend)
        return KvcsRepository.init_backend(
            backend, work_id=work_id, edition_key=edition_key, profile=profile
        )

    for factory in (_create_pg, _create_pg_pool, _create_mysql, _create_mongo):
        clear_projection_cache()
        state_hash = run_ledger_backend_tck(factory)
        assert len(state_hash) == 64

    # Cross-backend fixed-ID parity across Memory, Postgres, MySQL, and Mongo
    mem = InMemoryLedgerBackend()
    pg = PostgresLedgerBackend(
        _TranslatingDbApiConnection("postgres"), create_schema=True, owns_connection=True
    )
    my = MySqlLedgerBackend(
        _TranslatingDbApiConnection("mysql"), create_schema=True, owns_connection=True
    )
    mg = MongoLedgerBackend(_FakeMongoDatabase(), owns_client=False)
    backends = (mem, pg, my, mg)
    try:
        shared_meta = {
            "repo_id": "repo_ent_parity",
            "work_id": "w_ent_parity",
            "edition_key": "doc:ent",
            "body_winnow_fingerprint": "",
            "schema_version": "0.4.0-lifecycle",
            "profile_id": GENERIC_PROFILE.profile_id,
            "profile_version": GENERIC_PROFILE.profile_version,
        }
        c0_id = "01ARZ3NDEKTSV4RRFFQ69G5FAV"
        c1_id = "01ARZ3NDEKTSV4RRFFQ69G5FAW"
        root_commit = {
            "commit_id": c0_id,
            "repo_id": "repo_ent_parity",
            "branch_name": "main",
            "primary_scope_id": "scope:main",
            "reveal_ordinal": 0,
            "reveal_char_end": 0,
            "stage": "l0_route",
            "author_kind": "deterministic",
            "author_id": "kvcs-init",
            "message": "init",
            "manifest_hash": sha256_hex("c0"),
            "created_at": "2026-01-01T00:00:00+00:00",
        }
        default_scope = {
            "scope_id": "scope:main",
            "scope_kind": "main",
            "parent_scope_id": None,
            "opened_commit_id": c0_id,
            "status": "active",
            "label": "Main Scope",
        }
        initial_refs = (("refs/heads/main", "branch", c0_id), ("HEAD", "head", c0_id))
        fixed_ops = [
            GraphOp(
                op_id="op_ent_1",
                op_kind=OpKind.ADD_ENTITY,
                scope_id="scope:main",
                target_id="ent_1",
                payload={"entity_id": "ent_1", "entity_type": "PERSON"},
                evidence=_quote_evidence("doc:ent", "Alice", 0),
            ),
            GraphOp(
                op_id="op_ent_2",
                op_kind=OpKind.ADD_ASSERTION,
                scope_id="scope:main",
                target_id="asrt_1",
                payload={
                    "assertion_id": "asrt_1",
                    "subject_id": "ent_1",
                    "predicate": "ROLE",
                    "object_ref": "founder",
                    "epistemic_status": "OBSERVED",
                },
                evidence=_quote_evidence("doc:ent", "Alice founded it", 10),
            ),
        ]
        hashes: list[str] = []
        cutoff_hashes: list[str] = []
        for be in backends:
            be.init_repository_state(
                meta=shared_meta,
                root_commit=root_commit,
                default_scope=default_scope,
                initial_refs=initial_refs,
            )
            repo = KvcsRepository.from_backend(be)
            assert repo.stage_ops(fixed_ops).ok
            be.commit_atomic(
                commit_id=c1_id,
                repo_id="repo_ent_parity",
                branch_name="main",
                primary_scope_id="scope:main",
                reveal_ordinal=1,
                reveal_char_end=26,
                stage="stage1",
                author_kind="llm",
                author_id="worker",
                message="c1",
                created_at="2026-01-01T00:01:00+00:00",
                slot="default",
                extra_parents=(),
                expected_parent_commit_id=c0_id,
                horizon_policy=GENERIC_PROFILE.horizon_policy,
            )
            hashes.append(project_state(repo).state_hash())
            cutoff_hashes.append(
                project_state(repo, max_reveal_ordinal=1, max_char_end=6).state_hash()
            )
        assert len(set(hashes)) == 1
        assert len(set(cutoff_hashes)) == 1
    finally:
        for be in backends:
            be.close()


def test_namespace_isolation_across_shared_databases() -> None:
    """Multiple KVCS repositories partitioned by namespace never leak state."""
    pg_conn = _TranslatingDbApiConnection("postgres")
    my_conn = _TranslatingDbApiConnection("mysql")
    mongo_db = _FakeMongoDatabase()

    pairs: list[tuple[LedgerBackend, LedgerBackend]] = [
        (
            PostgresLedgerBackend(pg_conn, namespace="alpha", create_schema=True),
            PostgresLedgerBackend(pg_conn, namespace="beta", create_schema=True),
        ),
        (
            MySqlLedgerBackend(my_conn, namespace="alpha", create_schema=True),
            MySqlLedgerBackend(my_conn, namespace="beta", create_schema=True),
        ),
        (
            MongoLedgerBackend(mongo_db, namespace="alpha"),
            MongoLedgerBackend(mongo_db, namespace="beta"),
        ),
    ]

    try:
        for be_a, be_b in pairs:
            assert be_a.cache_key_id != be_b.cache_key_id
            repo_a = KvcsRepository.init_backend(be_a, work_id="work_a", edition_key="ed_a")
            repo_b = KvcsRepository.init_backend(be_b, work_id="work_b", edition_key="ed_b")

            assert repo_a.stage_ops(
                [
                    GraphOp(
                        op_kind=OpKind.ADD_ENTITY,
                        scope_id="scope:main",
                        target_id="ent_only_a",
                        payload={"entity_id": "ent_only_a", "entity_type": "PERSON"},
                    )
                ]
            ).ok
            repo_a.commit(message="a1", reveal_ordinal=1)

            assert repo_b.stage_ops(
                [
                    GraphOp(
                        op_kind=OpKind.ADD_ENTITY,
                        scope_id="scope:main",
                        target_id="ent_only_b",
                        payload={"entity_id": "ent_only_b", "entity_type": "CONCEPT"},
                    )
                ]
            ).ok
            repo_b.commit(message="b1", reveal_ordinal=1)

            st_a = project_state(repo_a)
            st_b = project_state(repo_b)
            assert set(st_a.entities.keys()) == {"ent_only_a"}
            assert set(st_b.entities.keys()) == {"ent_only_b"}
            assert repo_a.meta()["work_id"] == "work_a"
            assert repo_b.meta()["work_id"] == "work_b"
            assert len(be_a.list_all_commits()) == 2
            assert len(be_b.list_all_commits()) == 2
    finally:
        pg_conn.close()
        my_conn.close()


def test_cas_rollback_and_mongo_concurrent_cas() -> None:
    """CAS conflicts roll back all mutations cleanly and race safely under concurrency."""
    # Verify Postgres & MySQL CAS conflict rollback including CLOSE_SCOPE and ADD_ENTITY
    for label, backend in (
        (
            "postgres",
            PostgresLedgerBackend(
                _TranslatingDbApiConnection("postgres"),
                namespace="cas_sql",
                create_schema=True,
                owns_connection=True,
            ),
        ),
        (
            "mysql",
            MySqlLedgerBackend(
                _TranslatingDbApiConnection("mysql"),
                namespace="cas_sql",
                create_schema=True,
                owns_connection=True,
            ),
        ),
    ):
        with KvcsRepository.init_backend(
            backend, work_id=f"w_{label}", edition_key=f"ed_{label}", profile=GENERIC_PROFILE
        ) as sql_repo:
            c0_sql = sql_repo.head_commit("main")
            assert sql_repo.stage_ops(
                [
                    GraphOp(
                        op_kind=OpKind.OPEN_SCOPE,
                        scope_id="scope:hypothesis/h1",
                        target_id="scope:hypothesis/h1",
                        payload={"scope_kind": "hypothesis", "parent_scope_id": "scope:main"},
                    )
                ]
            ).ok
            sql_repo.commit(
                message="open h1",
                reveal_ordinal=1,
                expected_parent_commit_id=c0_sql.commit_id,
            )
            assert sql_repo.stage_ops(
                [
                    GraphOp(
                        op_kind=OpKind.CLOSE_SCOPE,
                        scope_id="scope:hypothesis/h1",
                        target_id="scope:hypothesis/h1",
                        payload={"resolution_status": "refuted"},
                    ),
                    GraphOp(
                        op_kind=OpKind.ADD_ENTITY,
                        scope_id="scope:hypothesis/h1",
                        target_id="ent_ghost_sql",
                        payload={"entity_id": "ent_ghost_sql", "entity_type": "CONCEPT"},
                    ),
                ],
                slot="stale_sql",
                base_commit_id=c0_sql.commit_id,
            ).ok
            with pytest.raises(CommitConflictError):
                sql_repo.commit(
                    message="stale sql close",
                    reveal_ordinal=2,
                    slot="stale_sql",
                    expected_parent_commit_id=c0_sql.commit_id,
                )
            sc = backend.get_scope("scope:hypothesis/h1")
            assert sc is not None and sc["status"] == "active"
            assert len(backend.list_all_commits()) == 2
            assert "ent_ghost_sql" not in project_state(sql_repo).entities

    mongo_db = _FakeMongoDatabase()
    mg_backend = MongoLedgerBackend(mongo_db, namespace="cas_race")
    with KvcsRepository.init_backend(
        mg_backend, work_id="w_race", edition_key="ed_race", profile=GENERIC_PROFILE
    ) as repo:
        c0 = repo.head_commit("main")

        # Open a scope in c1 so we can also verify CLOSE_SCOPE is NOT applied if CAS fails
        assert repo.stage_ops(
            [
                GraphOp(
                    op_kind=OpKind.OPEN_SCOPE,
                    scope_id="scope:hypothesis/h1",
                    target_id="scope:hypothesis/h1",
                    payload={"scope_kind": "hypothesis", "parent_scope_id": "scope:main"},
                )
            ]
        ).ok
        c1 = repo.commit(
            message="open h1",
            reveal_ordinal=1,
            expected_parent_commit_id=c0.commit_id,
        )

        # Stale CLOSE_SCOPE attempt with expected_parent=c0 must roll back cleanly
        assert repo.stage_ops(
            [
                GraphOp(
                    op_kind=OpKind.CLOSE_SCOPE,
                    scope_id="scope:hypothesis/h1",
                    target_id="scope:hypothesis/h1",
                    payload={"resolution_status": "refuted"},
                ),
                GraphOp(
                    op_kind=OpKind.ADD_ENTITY,
                    scope_id="scope:hypothesis/h1",
                    target_id="ent_ghost",
                    payload={"entity_id": "ent_ghost", "entity_type": "CONCEPT"},
                ),
            ],
            slot="stale_close",
            base_commit_id=c0.commit_id,
        ).ok
        with pytest.raises(CommitConflictError):
            repo.commit(
                message="stale close",
                reveal_ordinal=2,
                slot="stale_close",
                expected_parent_commit_id=c0.commit_id,
            )
        scope_after = mg_backend.get_scope("scope:hypothesis/h1")
        assert scope_after is not None and scope_after["status"] == "active"
        assert len(mg_backend.list_all_commits()) == 2
        mg_backend.delete_staging("stale_close")

        # Concurrent 6-worker CAS race from c1
        def _worker(idx: int) -> bool:
            slot = f"worker_{idx}"
            repo.stage_ops(
                [
                    GraphOp(
                        op_kind=OpKind.ADD_ENTITY,
                        scope_id="scope:main",
                        target_id=f"ent_race_{idx}",
                        payload={"entity_id": f"ent_race_{idx}", "entity_type": "CONCEPT"},
                    )
                ],
                slot=slot,
                base_commit_id=c1.commit_id,
            )
            try:
                repo.commit(
                    message=f"race {idx}",
                    reveal_ordinal=2,
                    slot=slot,
                    expected_parent_commit_id=c1.commit_id,
                )
                return True
            except CommitConflictError:
                return False

        with ThreadPoolExecutor(max_workers=6) as pool:
            outcomes = list(pool.map(_worker, range(6)))

        assert outcomes.count(True) == 1
        assert outcomes.count(False) == 5
        assert len(project_state(repo).entities) == 1
        assert len(mg_backend.list_all_commits()) == 3


def run_live_enterprise_tck() -> dict[str, str]:
    """Run ``run_ledger_backend_tck`` against live servers configured via environment variables.

    Checks ``KVCS_TEST_PG_DSN``, ``KVCS_TEST_MYSQL_DSN``, and ``KVCS_TEST_MONGO_URI``.

    Returns:
        Mapping from backend kind to the final canonical ``state_hash`` for each configured server.
    """
    results: dict[str, str] = {}
    pg_dsn = os.environ.get("KVCS_TEST_PG_DSN")
    mysql_dsn = os.environ.get("KVCS_TEST_MYSQL_DSN")
    mongo_uri = os.environ.get("KVCS_TEST_MONGO_URI")

    if pg_dsn:
        clear_projection_cache()

        def _live_pg(*, work_id: str, edition_key: str, profile: Any) -> KvcsRepository:
            backend = PostgresLedgerBackend.connect(pg_dsn, namespace=f"tck_{work_id}")
            return KvcsRepository.init_backend(
                backend, work_id=work_id, edition_key=edition_key, profile=profile
            )

        results["postgres"] = run_ledger_backend_tck(_live_pg)

    if mysql_dsn:
        clear_projection_cache()

        def _live_mysql(*, work_id: str, edition_key: str, profile: Any) -> KvcsRepository:
            backend = MySqlLedgerBackend.connect(mysql_dsn, namespace=f"tck_{work_id}")
            return KvcsRepository.init_backend(
                backend, work_id=work_id, edition_key=edition_key, profile=profile
            )

        results["mysql"] = run_ledger_backend_tck(_live_mysql)

    if mongo_uri:
        clear_projection_cache()

        def _live_mongo(*, work_id: str, edition_key: str, profile: Any) -> KvcsRepository:
            backend = MongoLedgerBackend.connect(mongo_uri, namespace=f"tck_{work_id}")
            return KvcsRepository.init_backend(
                backend, work_id=work_id, edition_key=edition_key, profile=profile
            )

        results["mongo"] = run_ledger_backend_tck(_live_mongo)

    return results


def test_live_enterprise_tck_hook(monkeypatch: pytest.MonkeyPatch) -> None:
    """Exercise ``run_live_enterprise_tck`` against live env vars when set, or stubbed hook."""
    if any(
        os.environ.get(var)
        for var in ("KVCS_TEST_PG_DSN", "KVCS_TEST_MYSQL_DSN", "KVCS_TEST_MONGO_URI")
    ):
        live_results = run_live_enterprise_tck()
        assert live_results
        for state_hash in live_results.values():
            assert len(state_hash) == 64
        return

    # Verify the live hook dispatcher cleanly returns empty when unset, and invokes all 3
    # connect() paths when env vars are supplied under offline stubbed drivers.
    assert run_live_enterprise_tck() == {}

    class _HookPsycopg:
        @staticmethod
        def connect(dsn: str, **kwargs: Any) -> _TranslatingDbApiConnection:
            return _TranslatingDbApiConnection("postgres")

    class _HookPymysql:
        @staticmethod
        def connect(**kwargs: Any) -> _TranslatingDbApiConnection:
            return _TranslatingDbApiConnection("mysql")

    class _HookPymongo:
        @staticmethod
        def MongoClient(uri: str, **kwargs: Any) -> _FakeMongoClient:
            return _FakeMongoClient()

    monkeypatch.setenv("KVCS_TEST_PG_DSN", "postgresql://localhost/kvcs_live_test")
    monkeypatch.setenv("KVCS_TEST_MYSQL_DSN", "mysql://localhost/kvcs_live_test")
    monkeypatch.setenv("KVCS_TEST_MONGO_URI", "mongodb://localhost:27017/kvcs_live_test")
    monkeypatch.setattr(
        "kvcs_core.backends.require_optional_dependency",
        lambda pkg, extra: {
            "psycopg": _HookPsycopg,
            "pymysql": _HookPymysql,
            "pymongo": _HookPymongo,
        }[pkg],
    )
    hook_results = run_live_enterprise_tck()
    assert set(hook_results.keys()) == {"postgres", "mysql", "mongo"}
    for state_hash in hook_results.values():
        assert len(state_hash) == 64
