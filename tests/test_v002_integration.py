# SPDX-License-Identifier: Apache-2.0
"""Integration tests for v0.0.2+ kernel exports, hook forwarding, and /healthz."""

from __future__ import annotations

import json
import threading
import tomllib
import urllib.request
from pathlib import Path
from typing import Any

import kvcs_core
from kvcs_core import (
    DEFAULT_BACKEND_REGISTRY,
    KVCS_SCHEMA_VERSION,
    BackendRegistry,
    BlobStore,
    ChatDecisionAdapter,
    ClickHouseAuditSink,
    CommitConflictError,
    CommitEvent,
    CommitHook,
    DecisionCallable,
    DecisionClient,
    DecisionQuestion,
    DecisionResult,
    FileSystemBlobStore,
    GraphProjectionStore,
    InMemoryBlobStore,
    InMemoryGraphProjectionStore,
    InMemoryLedgerBackend,
    KvcsRepository,
    KvcsRpcDispatcher,
    LedgerBackend,
    MongoLedgerBackend,
    MySqlLedgerBackend,
    Neo4jProjectionStore,
    PostgresLedgerBackend,
    ProjectionSnapshot,
    ReviewEvaluation,
    ReviewVerdict,
    SqliteLedgerBackend,
    TerminusDbProjectionStore,
    create_http_server,
    decisions,
    evaluate_impact_review,
    evaluate_tms_reviews,
    graph_store,
    open_repository,
    ops,
    register_backend,
    require_optional_dependency,
    select_closed_edges,
)
from kvcs_core import backends as backends_mod


class _RecordingCommitHook:
    """In-memory CommitHook recording commit events and CAS conflicts."""

    def __init__(self) -> None:
        self.commits: list[CommitEvent] = []
        self.conflicts: list[tuple[str, str | None, str | None]] = []

    def on_commit(self, event: CommitEvent) -> None:
        self.commits.append(event)

    def on_conflict(
        self,
        branch_name: str,
        expected_parent_commit_id: str | None,
        actual_head_commit_id: str | None,
    ) -> None:
        self.conflicts.append((branch_name, expected_parent_commit_id, actual_head_commit_id))


def test_v002_top_level_and_backend_exports() -> None:
    """All Track 1-4 public symbols are exported cleanly from kvcs_core and backends."""
    expected_top_level = (
        "DEFAULT_BACKEND_REGISTRY",
        "BackendRegistry",
        "BlobStore",
        "ChatDecisionAdapter",
        "ClickHouseAuditSink",
        "CommitConflictError",
        "CommitEvent",
        "CommitHook",
        "DecisionCallable",
        "DecisionClient",
        "DecisionQuestion",
        "DecisionResult",
        "FileSystemBlobStore",
        "GraphProjectionStore",
        "InMemoryBlobStore",
        "InMemoryGraphProjectionStore",
        "InMemoryLedgerBackend",
        "LedgerBackend",
        "MongoLedgerBackend",
        "MySqlLedgerBackend",
        "Neo4jProjectionStore",
        "PostgresLedgerBackend",
        "ProjectionSnapshot",
        "ReviewEvaluation",
        "ReviewVerdict",
        "SqliteLedgerBackend",
        "TerminusDbProjectionStore",
        "decisions",
        "evaluate_impact_review",
        "evaluate_tms_reviews",
        "extract_projection_snapshot",
        "graph_store",
        "open_repository",
        "register_backend",
        "require_optional_dependency",
        "select_closed_edges",
    )
    for name in expected_top_level:
        assert hasattr(kvcs_core, name), f"Missing kvcs_core.{name}"
        assert name in kvcs_core.__all__, f"Missing {name!r} in kvcs_core.__all__"

    expected_backends = (
        "ClickHouseAuditSink",
        "MongoLedgerBackend",
        "MySqlLedgerBackend",
        "Neo4jProjectionStore",
        "PostgresLedgerBackend",
        "SqliteLedgerBackend",
        "TerminusDbProjectionStore",
        "require_optional_dependency",
    )
    for name in expected_backends:
        assert hasattr(backends_mod, name), f"Missing kvcs_core.backends.{name}"
        assert name in backends_mod.__all__, f"Missing {name!r} in kvcs_core.backends.__all__"

    assert graph_store.GraphProjectionStore is GraphProjectionStore
    assert graph_store.ProjectionSnapshot is ProjectionSnapshot
    assert graph_store.InMemoryGraphProjectionStore is InMemoryGraphProjectionStore
    assert decisions.DecisionCallable is DecisionCallable
    assert decisions.ChatDecisionAdapter is ChatDecisionAdapter
    assert decisions.ReviewVerdict is ReviewVerdict
    assert decisions.ReviewEvaluation is ReviewEvaluation
    assert callable(evaluate_impact_review)
    assert callable(evaluate_tms_reviews)
    assert callable(select_closed_edges)
    assert callable(register_backend)
    assert callable(require_optional_dependency)
    assert DEFAULT_BACKEND_REGISTRY.has("postgres")
    assert DEFAULT_BACKEND_REGISTRY.has("mysql")
    assert DEFAULT_BACKEND_REGISTRY.has("mongodb")
    assert issubclass(SqliteLedgerBackend, object)
    assert PostgresLedgerBackend is backends_mod.PostgresLedgerBackend
    assert MySqlLedgerBackend is backends_mod.MySqlLedgerBackend
    assert MongoLedgerBackend is backends_mod.MongoLedgerBackend
    assert Neo4jProjectionStore is backends_mod.Neo4jProjectionStore
    assert TerminusDbProjectionStore is backends_mod.TerminusDbProjectionStore
    assert ClickHouseAuditSink is backends_mod.ClickHouseAuditSink
    assert isinstance(_RecordingCommitHook(), CommitHook)
    assert isinstance(InMemoryBlobStore(), BlobStore)
    assert isinstance(InMemoryLedgerBackend(), LedgerBackend)
    assert isinstance(InMemoryGraphProjectionStore(), GraphProjectionStore)
    assert isinstance(BackendRegistry(), BackendRegistry)
    assert CommitConflictError is not None
    assert DecisionClient is not None
    assert DecisionQuestion is not None
    assert DecisionResult is not None


def test_pyproject_metadata_and_zero_runtime_deps() -> None:
    """pyproject.toml reports the release version, zero runtime deps, and neo4j optional extra."""
    pyproject_path = Path(__file__).resolve().parents[1] / "pyproject.toml"
    data = tomllib.loads(pyproject_path.read_text(encoding="utf-8"))
    project = data["project"]
    assert project["version"] == "0.0.5"
    assert project["dependencies"] == []
    extras = project["optional-dependencies"]
    assert extras["neo4j"] == ["neo4j>=5.27"]
    assert "neo4j>=5.27" in extras["all"]


def test_repository_init_and_open_forward_storage_and_hooks(tmp_path: Path) -> None:
    """KvcsRepository.init and open forward blob_store, commit_hooks, and projection_stores."""
    db_path = tmp_path / "forwarded.sqlite"
    blobs_init = FileSystemBlobStore(tmp_path / "blobs_init")
    hook_init = _RecordingCommitHook()
    proj_init = InMemoryGraphProjectionStore()

    with KvcsRepository.init(
        db_path,
        work_id="work_v002",
        edition_key="ed_1",
        blob_store=blobs_init,
        commit_hooks=[hook_init],
        projection_stores=[proj_init],
    ) as repo:
        assert repo.blob_store is blobs_init
        assert repo.projection_stores == (proj_init,)
        repo_id = repo.meta()["repo_id"]

        span1 = ops.make_source_span("doc:1", "blk:1", 0, 12, quote="Alice builds")
        staged = repo.stage_ops(
            [
                ops.register_document("doc:1", "v1"),
                ops.add_entity("ent_alice", "PERSON", evidence=span1),
                ops.add_name("ent_alice", "Alice", name_id="name_alice", evidence=span1),
                ops.add_assertion(
                    "ent_alice",
                    "BUILDS",
                    "kvcs",
                    assertion_id="asrt_1",
                    evidence=span1,
                ),
            ]
        )
        assert staged.status == "valid", staged.rejections
        c1 = repo.commit(message="init commit", reveal_ordinal=1)
        assert len(hook_init.commits) == 1
        assert hook_init.commits[0].commit_id == c1.commit_id

        neighbors = proj_init.query_neighbors(["ent_alice"], hops=1, repo_id=repo_id)
        assert [row["assertion_id"] for row in neighbors] == ["asrt_1"]

    blobs_open = InMemoryBlobStore()
    hook_open = _RecordingCommitHook()
    proj_open = InMemoryGraphProjectionStore()
    with KvcsRepository.open(
        db_path,
        blob_store=blobs_open,
        commit_hooks=[hook_open],
        projection_stores=[proj_open],
    ) as reopened:
        assert reopened.blob_store is blobs_open
        assert reopened.projection_stores == (proj_open,)
        repo_id = reopened.meta()["repo_id"]

        span2 = ops.make_source_span("doc:1", "blk:2", 0, 11, quote="Alice ships")
        staged2 = reopened.stage_ops(
            [
                ops.add_assertion(
                    "ent_alice",
                    "SHIPS",
                    "v0.0.2",
                    assertion_id="asrt_2",
                    evidence=span2,
                )
            ]
        )
        assert staged2.status == "valid", staged2.rejections
        c2 = reopened.commit(message="second commit", reveal_ordinal=2)
        assert len(hook_open.commits) == 1
        assert hook_open.commits[0].commit_id == c2.commit_id
        assert len(hook_init.commits) == 1

        neighbors2 = proj_open.query_neighbors(["ent_alice"], hops=1, repo_id=repo_id)
        assert [row["assertion_id"] for row in neighbors2] == ["asrt_1", "asrt_2"]


def _fetch_healthz(repo: KvcsRepository) -> dict[str, Any]:
    server = create_http_server(repo, host="127.0.0.1", port=0)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        with urllib.request.urlopen(f"{server.url}/healthz", timeout=5) as resp:
            assert resp.status == 200
            return json.loads(resp.read().decode("utf-8"))
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


def test_healthz_reports_backend_kind_for_sqlite_and_memory(tmp_path: Path) -> None:
    """KvcsRpcDispatcher.health() and GET /healthz report backend_kind accurately."""
    with KvcsRepository.init(
        tmp_path / "health.sqlite",
        work_id="health_sqlite",
        edition_key="ed1",
    ) as sqlite_repo:
        dispatcher_health = KvcsRpcDispatcher(sqlite_repo).health()
        http_health = _fetch_healthz(sqlite_repo)
        for payload in (dispatcher_health, http_health):
            assert payload["status"] == "ok"
            assert payload["backend_kind"] == "sqlite"
            assert payload["repo_id"] == sqlite_repo.meta()["repo_id"]
            assert payload["schema_version"] == KVCS_SCHEMA_VERSION
            assert payload["profile_id"] == "generic"
            assert payload["profile_version"]

    with open_repository(
        ":memory:",
        work_id="health_mem",
        edition_key="ed1",
    ) as mem_repo:
        dispatcher_health = KvcsRpcDispatcher(mem_repo).health()
        http_health = _fetch_healthz(mem_repo)
        for payload in (dispatcher_health, http_health):
            assert payload["status"] == "ok"
            assert payload["backend_kind"] == "memory"
            assert payload["repo_id"] == mem_repo.meta()["repo_id"]
            assert payload["schema_version"] == KVCS_SCHEMA_VERSION
            assert payload["profile_id"] == "generic"
            assert payload["profile_version"]
