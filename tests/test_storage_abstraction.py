# SPDX-License-Identifier: Apache-2.0
"""Tests for pluggable LedgerBackend, BlobStore, CommitHook, BackendRegistry, and TCK."""

from __future__ import annotations

import json
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

import pytest

from kvcs_core import (
    GENERIC_PROFILE,
    BackendRegistry,
    BlobStore,
    CommitConflictError,
    CommitEvent,
    CommitHook,
    FileSystemBlobStore,
    GraphOp,
    InMemoryBlobStore,
    InMemoryLedgerBackend,
    KvcsRepository,
    LedgerBackend,
    OpKind,
    Profile,
    SqliteLedgerBackend,
    clear_projection_cache,
    document_version_key,
    open_repository,
    project_state,
    register_backend,
    require_optional_dependency,
    sha256_hex,
)
from kvcs_core.exporters.graphpack import export_graphpack_v1
from kvcs_core.migrations import SchemaMigrationError, current_schema_version, migrate_repository
from tck_backend import run_ledger_backend_tck


def _quote_evidence(doc_id: str, quote: str, start: int = 0) -> dict[str, Any]:
    return {
        "doc_id": doc_id,
        "block_id": f"{doc_id}:b1",
        "char_start": start,
        "char_end": start + len(quote),
        "quote_sha256": sha256_hex(quote),
        "quote": quote,
    }


def test_tck_sqlite_and_in_memory_backends_produce_identical_state_hash(tmp_path: Path) -> None:
    """TCK passes on SqliteLedgerBackend and InMemoryLedgerBackend with identical state_hash."""
    clear_projection_cache()

    def _create_sqlite(*, work_id: str, edition_key: str, profile: Profile) -> KvcsRepository:
        db_path = tmp_path / "tck_repo.sqlite"
        return KvcsRepository.init(
            db_path,
            work_id=work_id,
            edition_key=edition_key,
            profile=profile,
        )

    def _create_memory(*, work_id: str, edition_key: str, profile: Profile) -> KvcsRepository:
        backend = InMemoryLedgerBackend()
        return KvcsRepository.init_backend(
            backend,
            work_id=work_id,
            edition_key=edition_key,
            profile=profile,
        )

    sqlite_hash = run_ledger_backend_tck(_create_sqlite)
    clear_projection_cache()
    memory_hash = run_ledger_backend_tck(_create_memory)
    assert len(sqlite_hash) == 64
    assert len(memory_hash) == 64

    # Deterministic fixed-ID replay across SqliteLedgerBackend and InMemoryLedgerBackend
    sq_backend = SqliteLedgerBackend.open_path(tmp_path / "parity.sqlite", create_schema=True)
    mem_backend = InMemoryLedgerBackend()
    try:
        shared_meta = {
            "repo_id": "repo_parity",
            "work_id": "w_parity",
            "edition_key": "doc:parity",
            "body_winnow_fingerprint": "",
            "schema_version": "0.4.0-lifecycle",
            "profile_id": GENERIC_PROFILE.profile_id,
            "profile_version": GENERIC_PROFILE.profile_version,
        }
        root_commit = {
            "commit_id": "01ARZ3NDEKTSV4RRFFQ69G5FAV",
            "repo_id": "repo_parity",
            "branch_name": "main",
            "primary_scope_id": "scope:main",
            "reveal_ordinal": 0,
            "reveal_char_end": 0,
            "stage": "l0_route",
            "author_kind": "deterministic",
            "author_id": "kvcs-init",
            "message": "init parity",
            "manifest_hash": sha256_hex("c0"),
            "created_at": "2026-01-01T00:00:00+00:00",
        }
        default_scope = {
            "scope_id": "scope:main",
            "scope_kind": "main",
            "parent_scope_id": None,
            "opened_commit_id": "01ARZ3NDEKTSV4RRFFQ69G5FAV",
            "status": "active",
            "label": "Main Scope",
        }
        initial_refs = (
            ("refs/heads/main", "branch", "01ARZ3NDEKTSV4RRFFQ69G5FAV"),
            ("HEAD", "head", "01ARZ3NDEKTSV4RRFFQ69G5FAV"),
        )
        sq_backend.init_repository_state(
            meta=shared_meta,
            root_commit=root_commit,
            default_scope=default_scope,
            initial_refs=initial_refs,
        )
        mem_backend.init_repository_state(
            meta=shared_meta,
            root_commit=root_commit,
            default_scope=default_scope,
            initial_refs=initial_refs,
        )

        sq_repo = KvcsRepository.from_backend(sq_backend)
        mem_repo = KvcsRepository.from_backend(mem_backend)
        fixed_ops = [
            GraphOp(
                op_id="op_parity_1",
                op_kind=OpKind.ADD_ENTITY,
                scope_id="scope:main",
                target_id="ent_p1",
                payload={"entity_id": "ent_p1", "entity_type": "PERSON"},
                evidence=_quote_evidence("doc:parity", "Alice", 0),
            ),
            GraphOp(
                op_id="op_parity_2",
                op_kind=OpKind.ADD_ASSERTION,
                scope_id="scope:main",
                target_id="asrt_p1",
                payload={
                    "assertion_id": "asrt_p1",
                    "subject_id": "ent_p1",
                    "predicate": "ROLE",
                    "object_ref": "engineer",
                    "epistemic_status": "OBSERVED",
                },
                evidence=_quote_evidence("doc:parity", "Alice is an engineer", 10),
            ),
        ]
        assert sq_repo.stage_ops(fixed_ops).ok
        assert mem_repo.stage_ops(fixed_ops).ok
        sq_backend.commit_atomic(
            commit_id="01ARZ3NDEKTSV4RRFFQ69G5FAW",
            repo_id="repo_parity",
            branch_name="main",
            primary_scope_id="scope:main",
            reveal_ordinal=1,
            reveal_char_end=30,
            stage="stage1",
            author_kind="llm",
            author_id="worker",
            message="c1",
            created_at="2026-01-01T00:01:00+00:00",
            slot="default",
            extra_parents=(),
            expected_parent_commit_id="01ARZ3NDEKTSV4RRFFQ69G5FAV",
            horizon_policy=GENERIC_PROFILE.horizon_policy,
        )
        mem_backend.commit_atomic(
            commit_id="01ARZ3NDEKTSV4RRFFQ69G5FAW",
            repo_id="repo_parity",
            branch_name="main",
            primary_scope_id="scope:main",
            reveal_ordinal=1,
            reveal_char_end=30,
            stage="stage1",
            author_kind="llm",
            author_id="worker",
            message="c1",
            created_at="2026-01-01T00:01:00+00:00",
            slot="default",
            extra_parents=(),
            expected_parent_commit_id="01ARZ3NDEKTSV4RRFFQ69G5FAV",
            horizon_policy=GENERIC_PROFILE.horizon_policy,
        )

        assert project_state(sq_repo).state_hash() == project_state(mem_repo).state_hash()
        assert (
            project_state(sq_repo, max_reveal_ordinal=1, max_char_end=8).state_hash()
            == project_state(mem_repo, max_reveal_ordinal=1, max_char_end=8).state_hash()
        )
    finally:
        sq_backend.close()
        mem_backend.close()


def test_non_sqlite_repo_conn_raises_informative_runtime_error() -> None:
    """Accessing ``.conn`` on a non-SQLite repository raises an informative RuntimeError."""
    backend = InMemoryLedgerBackend()
    assert isinstance(backend, LedgerBackend)
    with KvcsRepository.init_backend(
        backend, work_id="mem_w", edition_key="mem_ed", profile=GENERIC_PROFILE
    ) as repo:
        assert repo.backend is backend
        assert repo.backend.backend_kind == "memory"
        assert repo.blob_store is None
        with pytest.raises(RuntimeError, match="does not expose a sqlite3"):
            _ = repo.conn
        assert current_schema_version(repo) == repo.meta()["schema_version"]
        report = migrate_repository(repo)
        assert report.changed is False


def test_in_memory_and_filesystem_blob_stores(tmp_path: Path) -> None:
    """InMemoryBlobStore and FileSystemBlobStore enforce CRUD, atomic writes, and path safety."""
    mem_store = InMemoryBlobStore()
    fs_store = FileSystemBlobStore(tmp_path / "blobs")
    assert isinstance(mem_store, BlobStore)
    assert isinstance(fs_store, BlobStore)

    for store in (mem_store, fs_store):
        assert not store.has_blob("docs/v1/raw.bin")
        assert store.get_blob("docs/v1/raw.bin") is None
        assert store.delete_blob("docs/v1/raw.bin") is False

        store.put_blob("docs/v1/raw.bin", b"hello-kvcs")
        assert store.has_blob("docs/v1/raw.bin")
        assert store.get_blob("docs/v1/raw.bin") == b"hello-kvcs"

        # Atomic overwrite
        store.put_blob("docs/v1/raw.bin", b"updated-bytes")
        assert store.get_blob("docs/v1/raw.bin") == b"updated-bytes"

        assert store.delete_blob("docs/v1/raw.bin") is True
        assert not store.has_blob("docs/v1/raw.bin")

        for unsafe in ("", "   ", "/abs/path", "../escape", "a/../b", "a\\b", "bad\x00key", "."):
            with pytest.raises(ValueError):
                store.put_blob(unsafe, b"x")
            with pytest.raises(ValueError):
                store.get_blob(unsafe)

    # Verify symlink escape is also blocked on FileSystemBlobStore
    outside = tmp_path / "outside.txt"
    outside.write_text("secret", encoding="utf-8")
    escape_link = (tmp_path / "blobs") / "escape_link"
    escape_link.symlink_to(outside)
    with pytest.raises(ValueError, match="escapes root directory"):
        fs_store.get_blob("escape_link")


class _RecordingCommitHook:
    def __init__(self) -> None:
        self.events: list[CommitEvent] = []
        self.conflicts: list[tuple[str, str | None, str | None]] = []

    def on_commit(self, event: CommitEvent) -> None:
        self.events.append(event)

    def on_conflict(
        self,
        branch_name: str,
        expected_parent_commit_id: str | None,
        actual_head_commit_id: str | None,
    ) -> None:
        self.conflicts.append((branch_name, expected_parent_commit_id, actual_head_commit_id))


def test_commit_hook_k10_metadata_only_and_conflict_callback(tmp_path: Path) -> None:
    """CommitHook receives K-10 metadata without quote prose and fires on CAS conflicts."""
    hook = _RecordingCommitHook()
    assert isinstance(hook, CommitHook)
    blob_store = FileSystemBlobStore(tmp_path / "blobs")
    secret_prose = "TOP_SECRET_PROSE_NEVER_IN_EVENTS"
    commit_msg = "CONFIDENTIAL_COMMIT_MESSAGE"

    with open_repository(
        "memory://hook-test",
        work_id="hook_w",
        edition_key="doc:hook",
        blob_store=blob_store,
        commit_hooks=[hook],
    ) as repo:
        assert repo.blob_store is blob_store
        c0 = repo.head_commit("main")

        assert repo.stage_ops(
            [
                GraphOp(
                    op_kind=OpKind.REGISTER_DOCUMENT,
                    scope_id="scope:main",
                    target_id="doc:hook",
                    payload={"doc_id": "doc:hook", "version": "v1"},
                    evidence=_quote_evidence("doc:hook", secret_prose),
                ),
                GraphOp(
                    op_kind=OpKind.ADD_ENTITY,
                    scope_id="scope:main",
                    target_id="ent_1",
                    payload={"entity_id": "ent_1", "entity_type": "CONCEPT"},
                    evidence=_quote_evidence("doc:hook", secret_prose),
                ),
            ]
        ).ok
        c1 = repo.commit(
            message=commit_msg,
            reveal_ordinal=1,
            reveal_char_end=len(secret_prose),
            expected_parent_commit_id=c0.commit_id,
        )

        assert len(hook.events) == 1
        ev = hook.events[0]
        assert isinstance(ev, CommitEvent)
        assert ev.commit_id == c1.commit_id
        assert ev.repo_id == repo.meta()["repo_id"]
        assert ev.branch_name == "main"
        assert ev.primary_scope_id == "scope:main"
        assert ev.reveal_ordinal == 1
        assert ev.reveal_char_end == len(secret_prose)
        assert ev.op_count == 2
        assert ev.op_kinds == (OpKind.REGISTER_DOCUMENT, OpKind.ADD_ENTITY)
        assert ev.retracted_version_keys == ()
        assert ev.purged_version_keys == ()

        serialized_event = json.dumps(ev.to_dict())
        assert secret_prose not in serialized_event
        assert commit_msg not in serialized_event

        # Retraction commit populates retracted_version_keys and purged_version_keys
        ret_res = repo.retract_document_with_purge(
            doc_id="doc:hook",
            version="v1",
            reason="copyright withdrawal",
            reveal_ordinal=2,
            content_removed=True,
        )
        assert len(hook.events) == 2
        ev2 = hook.events[1]
        expected_vkey = document_version_key("doc:hook", "v1")
        assert ev2.commit_id == ret_res["commit_id"]
        assert ev2.retracted_version_keys == (expected_vkey,)
        assert ev2.purged_version_keys == (expected_vkey,)
        assert "copyright withdrawal" not in json.dumps(ev2.to_dict())

        # Conflict callback fires on CommitConflictError
        assert repo.stage_ops(
            [
                GraphOp(
                    op_kind=OpKind.ADD_ENTITY,
                    scope_id="scope:main",
                    target_id="ent_stale",
                    payload={"entity_id": "ent_stale", "entity_type": "CONCEPT"},
                )
            ],
            slot="stale",
            base_commit_id=c0.commit_id,
        ).ok
        with pytest.raises(CommitConflictError):
            repo.commit(
                message="should conflict",
                reveal_ordinal=3,
                slot="stale",
                expected_parent_commit_id=c0.commit_id,
            )
        assert hook.conflicts == [("main", c0.commit_id, ret_res["commit_id"])]


def test_backend_registry_and_open_repository_schemes(tmp_path: Path) -> None:
    """BackendRegistry and open_repository resolve memory, sqlite, Paths, and custom schemes."""
    # :memory: and memory://
    with open_repository(":memory:") as mem_repo:
        assert mem_repo.backend.backend_kind == "memory"
        assert mem_repo.meta()["work_id"] == "memory"

    with open_repository("memory://alpha", work_id="w_mem", edition_key="ed_mem") as mem_repo2:
        assert mem_repo2.backend.backend_kind == "memory"
        assert mem_repo2.meta()["work_id"] == "w_mem"

    # sqlite:///:memory:
    with open_repository("sqlite:///:memory:", work_id="w_sqmem", edition_key="ed_sqmem") as sq_mem:
        assert sq_mem.backend.backend_kind == "sqlite"
        assert isinstance(sq_mem.backend, SqliteLedgerBackend)

    # Filesystem Path and sqlite:/// URI
    db_file = tmp_path / "via_uri.sqlite"
    uri = f"sqlite:///{db_file}"
    with open_repository(uri, work_id="w_uri", edition_key="ed_uri") as created:
        assert created.stage_ops(
            [
                GraphOp(
                    op_kind=OpKind.ADD_ENTITY,
                    scope_id="scope:main",
                    target_id="ent_u1",
                    payload={"entity_id": "ent_u1", "entity_type": "CONCEPT"},
                )
            ]
        ).ok
        created.commit(message="c1", reveal_ordinal=1)

    with open_repository(db_file) as reopened_by_path:
        assert "ent_u1" in project_state(reopened_by_path).entities

    with open_repository(uri) as reopened_by_uri:
        assert "ent_u1" in project_state(reopened_by_uri).entities

    # Opening missing SQLite file without create_if_missing/work_id fails closed
    with pytest.raises(SchemaMigrationError):
        open_repository(tmp_path / "missing.sqlite")

    # Isolated custom BackendRegistry scheme
    local_registry = BackendRegistry()
    seen_uris: list[str] = []

    def _custom_factory(uri_arg: str, **kwargs: Any) -> InMemoryLedgerBackend:
        seen_uris.append(uri_arg)
        return InMemoryLedgerBackend()

    local_registry.register("custommem", _custom_factory)
    assert local_registry.has("custommem")
    assert "custommem" in local_registry.schemes()

    with open_repository(
        "custommem://cluster-1/db",
        work_id="w_custom",
        edition_key="ed_custom",
        backend_registry=local_registry,
    ) as custom_repo:
        assert seen_uris == ["custommem://cluster-1/db"]
        assert custom_repo.backend.backend_kind == "memory"
        gp = export_graphpack_v1(custom_repo, publication=True)
        assert gp["work_id"] == "w_custom"

    # Global register_backend helper
    register_backend("customglobal", _custom_factory, replace=True)
    try:
        with open_repository(
            "customglobal://node/1", work_id="w_g", edition_key="ed_g"
        ) as global_repo:
            assert global_repo.meta()["work_id"] == "w_g"
    finally:
        from kvcs_core import DEFAULT_BACKEND_REGISTRY

        with DEFAULT_BACKEND_REGISTRY._lock:
            DEFAULT_BACKEND_REGISTRY._factories.pop("customglobal", None)

    with pytest.raises(ValueError, match="Unsupported KVCS backend scheme"):
        open_repository("unknownscheme://host/db")


def test_require_optional_dependency_and_in_memory_concurrent_cas() -> None:
    """require_optional_dependency raises actionable ImportError; InMemory CAS is thread-safe."""
    with pytest.raises(ImportError, match="kvcs\\[postgres\\]"):
        require_optional_dependency("definitely_missing_kvcs_driver_xyz", "postgres")
    assert require_optional_dependency("json", "stdlib") is json

    backend = InMemoryLedgerBackend()
    with KvcsRepository.init_backend(
        backend, work_id="w_cas", edition_key="ed_cas", profile=GENERIC_PROFILE
    ) as repo:
        c0 = repo.head_commit("main")

        def _try_commit(worker_idx: int) -> bool:
            slot = f"slot_{worker_idx}"
            repo.stage_ops(
                [
                    GraphOp(
                        op_kind=OpKind.ADD_ENTITY,
                        scope_id="scope:main",
                        target_id=f"ent_{worker_idx}",
                        payload={"entity_id": f"ent_{worker_idx}", "entity_type": "CONCEPT"},
                    )
                ],
                slot=slot,
                base_commit_id=c0.commit_id,
            )
            try:
                repo.commit(
                    message=f"worker {worker_idx}",
                    reveal_ordinal=1,
                    slot=slot,
                    expected_parent_commit_id=c0.commit_id,
                )
                return True
            except CommitConflictError:
                return False

        with ThreadPoolExecutor(max_workers=6) as pool:
            outcomes = list(pool.map(_try_commit, range(6)))

        assert outcomes.count(True) == 1
        assert outcomes.count(False) == 5
        st = project_state(repo)
        assert len(st.entities) == 1


def test_from_backend_profile_upgrade_and_version_checks(tmp_path: Path) -> None:
    """from_backend enforces schema version and supports allow_version_upgrade."""
    backend = InMemoryLedgerBackend()
    p_v1 = Profile(profile_id="plug-prof", profile_version="1", ontology=GENERIC_PROFILE.ontology)
    p_v2 = Profile(profile_id="plug-prof", profile_version="2", ontology=GENERIC_PROFILE.ontology)

    repo = KvcsRepository.init_backend(
        backend,
        work_id="w_upg",
        edition_key="ed_upg",
        profile=p_v1,
    )
    assert repo.meta()["profile_version"] == "1"

    with KvcsRepository.from_backend(
        backend,
        profile=p_v2,
        allow_version_upgrade=True,
    ) as upgraded:
        assert upgraded.meta()["profile_version"] == "2"

    backend.set_meta("schema_version", "0.3.0")
    with pytest.raises(SchemaMigrationError):
        KvcsRepository.from_backend(backend, profile=p_v2)
