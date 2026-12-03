# SPDX-License-Identifier: Apache-2.0
"""Tests for compression compat, WAL busy_timeout, CAS commits, migrations, and RPC server."""

from __future__ import annotations

import json
import logging
import sqlite3
import threading
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

import pytest

from kvcs_core import (
    GENERIC_PROFILE,
    KVCS_SCHEMA_VERSION,
    AuthorKind,
    CheckpointConfig,
    CommitConflictError,
    CommitStage,
    GraphOp,
    KvcsRepository,
    OpKind,
    SchemaMigrationError,
    active_checkpoint_codec,
    canonical_json,
    compress_checkpoint,
    create_http_server,
    current_schema_version,
    decompress_checkpoint,
    migrate_repository,
    needs_migration,
    new_ulid,
    project_state,
    project_view,
    run_doctor,
    sha256_hex,
    zstd_available,
)
from kvcs_core import compression as compression_mod
from kvcs_core.schema import open_kvcs_db
from kvcs_core.server import (
    JSONRPC_COMMIT_CONFLICT,
    JSONRPC_INVALID_PARAMS,
    JSONRPC_METHOD_NOT_FOUND,
    JSONRPC_PARSE_ERROR,
)
from kvcs_core.store import compute_manifest_hash


def _evidence(doc_id: str, quote: str, start: int = 0) -> dict[str, Any]:
    return {
        "doc_id": doc_id,
        "block_id": f"{doc_id}:b1",
        "char_start": start,
        "char_end": start + len(quote),
        "quote_sha256": sha256_hex(quote),
        "quote": quote,
    }


def _add_entity_op(entity_id: str, *, doc_id: str = "doc:1", quote: str = "alpha") -> GraphOp:
    return GraphOp(
        op_kind=OpKind.ADD_ENTITY,
        scope_id="scope:main",
        target_id=entity_id,
        payload={"entity_id": entity_id, "entity_type": "CONCEPT"},
        evidence=_evidence(doc_id, quote),
    )


def _rpc_call(url: str, payload: dict[str, Any] | bytes) -> dict[str, Any]:
    raw = (
        payload
        if isinstance(payload, bytes)
        else json.dumps(payload, ensure_ascii=False).encode("utf-8")
    )
    req = urllib.request.Request(
        f"{url}/rpc",
        data=raw,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=10) as resp:
        assert resp.status == 200
        return json.loads(resp.read().decode("utf-8"))


def _create_legacy_v030_db(db_path: Path) -> tuple[str, str, str]:
    """Create a synthetic 0.3.0 SQLite repository missing v0.4 lifecycle tables/indexes."""
    conn = sqlite3.connect(str(db_path))
    conn.row_factory = sqlite3.Row
    conn.executescript(
        """
        CREATE TABLE repo_meta (
            key   TEXT PRIMARY KEY,
            value TEXT NOT NULL
        );
        CREATE TABLE commits (
            commit_id        TEXT PRIMARY KEY,
            repo_id          TEXT NOT NULL,
            branch_name      TEXT NOT NULL,
            primary_scope_id TEXT NOT NULL,
            reveal_ordinal   INTEGER NOT NULL CHECK (reveal_ordinal >= 0),
            reveal_char_end  INTEGER,
            stage            TEXT NOT NULL,
            author_kind      TEXT NOT NULL,
            author_id        TEXT NOT NULL,
            message          TEXT NOT NULL,
            manifest_hash    TEXT NOT NULL,
            created_at       TEXT NOT NULL
        );
        CREATE TABLE commit_parents (
            commit_id    TEXT NOT NULL REFERENCES commits(commit_id),
            parent_id    TEXT NOT NULL REFERENCES commits(commit_id),
            parent_order INTEGER NOT NULL,
            PRIMARY KEY (commit_id, parent_order)
        );
        CREATE TABLE commit_ops (
            op_id         TEXT PRIMARY KEY,
            commit_id     TEXT NOT NULL REFERENCES commits(commit_id),
            op_order      INTEGER NOT NULL,
            op_kind       TEXT NOT NULL,
            scope_id      TEXT NOT NULL,
            target_id     TEXT NOT NULL,
            payload_json  TEXT NOT NULL,
            evidence_json TEXT NOT NULL,
            UNIQUE (commit_id, op_order)
        );
        CREATE TABLE scopes (
            scope_id         TEXT PRIMARY KEY,
            scope_kind       TEXT NOT NULL,
            parent_scope_id  TEXT REFERENCES scopes(scope_id),
            opened_commit_id TEXT NOT NULL REFERENCES commits(commit_id),
            status           TEXT NOT NULL,
            label            TEXT NOT NULL
        );
        CREATE TABLE mentions (
            mention_id           TEXT PRIMARY KEY,
            scope_id             TEXT NOT NULL REFERENCES scopes(scope_id),
            source_span_json     TEXT NOT NULL,
            surface              TEXT NOT NULL,
            mention_kind         TEXT NOT NULL,
            introduced_commit_id TEXT NOT NULL REFERENCES commits(commit_id)
        );
        CREATE TABLE mention_bindings (
            binding_id     TEXT PRIMARY KEY,
            mention_id     TEXT NOT NULL REFERENCES mentions(mention_id),
            entity_id      TEXT,
            commit_id      TEXT NOT NULL REFERENCES commits(commit_id),
            binding_status TEXT NOT NULL,
            UNIQUE (mention_id, commit_id)
        );
        CREATE TABLE justifications (
            justification_id TEXT PRIMARY KEY,
            derived_op_id    TEXT NOT NULL REFERENCES commit_ops(op_id),
            premise_kind     TEXT NOT NULL,
            premise_id       TEXT NOT NULL,
            relation         TEXT NOT NULL
        );
        CREATE TABLE refs (
            ref_name  TEXT PRIMARY KEY,
            ref_kind  TEXT NOT NULL,
            commit_id TEXT NOT NULL REFERENCES commits(commit_id)
        );
        CREATE TABLE materialized_checkpoints (
            commit_id       TEXT PRIMARY KEY REFERENCES commits(commit_id),
            state_hash      TEXT NOT NULL,
            schema_version  TEXT NOT NULL,
            entity_count    INTEGER NOT NULL,
            assertion_count INTEGER NOT NULL,
            state_blob_zstd BLOB NOT NULL
        );
        CREATE TABLE staging_index (
            stage_slot        TEXT PRIMARY KEY,
            base_commit_id    TEXT NOT NULL,
            proposed_ops_json TEXT NOT NULL,
            validation_status TEXT NOT NULL,
            rejection_json    TEXT NOT NULL
        );
        """
    )

    work_id = "legacy-work"
    edition_key = "legacy-ed"
    repo_id = f"repo_{sha256_hex(work_id)[:16]}"
    c0_id = new_ulid()
    c1_id = new_ulid()
    c0_hash = compute_manifest_hash(
        repo_id=repo_id,
        branch_name="main",
        primary_scope_id="scope:main",
        reveal_ordinal=0,
        reveal_char_end=0,
        stage=str(CommitStage.L0_ROUTE),
        parent_ids=(),
        ops=(),
    )

    op0 = {
        "op_id": new_ulid(),
        "op_kind": str(OpKind.REGISTER_DOCUMENT),
        "scope_id": "scope:main",
        "target_id": "doc:legacy",
        "payload": {"doc_id": "doc:legacy", "version": "v1", "authority": "primary"},
        "evidence": {},
        "premise_refs": [],
    }
    op1 = {
        "op_id": new_ulid(),
        "op_kind": str(OpKind.ADD_ENTITY),
        "scope_id": "scope:main",
        "target_id": "ent_legacy",
        "payload": {"entity_id": "ent_legacy", "entity_type": "CONCEPT"},
        "evidence": _evidence("doc:legacy", "legacy entity"),
        "premise_refs": [],
    }
    c1_hash = compute_manifest_hash(
        repo_id=repo_id,
        branch_name="main",
        primary_scope_id="scope:main",
        reveal_ordinal=1,
        reveal_char_end=13,
        stage=str(CommitStage.STAGE1),
        parent_ids=[c0_id],
        ops=[op0, op1],
    )

    with conn:
        conn.executemany(
            "INSERT INTO repo_meta(key, value) VALUES (?, ?)",
            [
                ("repo_id", repo_id),
                ("work_id", work_id),
                ("edition_key", edition_key),
                ("body_winnow_fingerprint", ""),
                ("schema_version", "0.3.0"),
                ("profile_id", GENERIC_PROFILE.profile_id),
                ("profile_version", GENERIC_PROFILE.profile_version),
            ],
        )
        conn.execute(
            """
            INSERT INTO commits(
                commit_id, repo_id, branch_name, primary_scope_id, reveal_ordinal,
                reveal_char_end, stage, author_kind, author_id, message, manifest_hash, created_at
            ) VALUES (?, ?, 'main', 'scope:main', 0, 0, ?, ?, 'kvcs-init', ?, ?, ?)
            """,
            (
                c0_id,
                repo_id,
                str(CommitStage.L0_ROUTE),
                str(AuthorKind.DETERMINISTIC),
                f"init {work_id}",
                c0_hash,
                "2026-01-01T00:00:00+00:00",
            ),
        )
        conn.execute(
            """
            INSERT INTO scopes(
                scope_id, scope_kind, parent_scope_id, opened_commit_id, status, label
            ) VALUES ('scope:main', 'main', NULL, ?, 'active', 'Main Scope')
            """,
            (c0_id,),
        )
        conn.execute(
            """
            INSERT INTO commits(
                commit_id, repo_id, branch_name, primary_scope_id, reveal_ordinal,
                reveal_char_end, stage, author_kind, author_id, message, manifest_hash, created_at
            ) VALUES (?, ?, 'main', 'scope:main', 1, 13, ?, ?, 'worker', 'legacy c1', ?, ?)
            """,
            (
                c1_id,
                repo_id,
                str(CommitStage.STAGE1),
                str(AuthorKind.DETERMINISTIC),
                c1_hash,
                "2026-01-01T00:01:00+00:00",
            ),
        )
        conn.execute(
            "INSERT INTO commit_parents(commit_id, parent_id, parent_order) VALUES (?, ?, 0)",
            (c1_id, c0_id),
        )
        for order_idx, op in enumerate((op0, op1)):
            conn.execute(
                """
                INSERT INTO commit_ops(
                    op_id, commit_id, op_order, op_kind, scope_id, target_id,
                    payload_json, evidence_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    op["op_id"],
                    c1_id,
                    order_idx,
                    op["op_kind"],
                    op["scope_id"],
                    op["target_id"],
                    canonical_json(op["payload"]),
                    canonical_json(op["evidence"]),
                ),
            )
        conn.executemany(
            "INSERT INTO refs(ref_name, ref_kind, commit_id) VALUES (?, ?, ?)",
            [
                ("refs/heads/main", "branch", c1_id),
                ("HEAD", "head", c1_id),
            ],
        )
    conn.close()
    return c0_id, c1_id, c1_hash


def test_compression_roundtrip_and_fallback(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """Checkpoint compression supports zstd frames, KVCZ zlib fallback, and rejects bad magic."""
    sample = canonical_json({"entities": {"e1": {"label": "Test"}}, "count": 42}).encode("utf-8")

    if zstd_available():
        assert active_checkpoint_codec() == "zstd"
        zstd_blob = compress_checkpoint(sample, prefer="zstd")
        assert zstd_blob.startswith(b"\x28\xb5\x2f\xfd")
        assert decompress_checkpoint(zstd_blob) == sample

    kvcz_blob = compress_checkpoint(sample, prefer="zlib")
    assert kvcz_blob.startswith(b"KVCZ\x01")
    assert decompress_checkpoint(kvcz_blob) == sample

    with pytest.raises(ValueError, match="unrecognized magic"):
        decompress_checkpoint(b"BAD!\x00\x01")
    with pytest.raises(ValueError, match="Corrupt KVCZ"):
        decompress_checkpoint(b"KVCZ\x01not-valid-zlib")
    with pytest.raises(ValueError, match="Unsupported checkpoint compression codec"):
        compress_checkpoint(sample, prefer="lz4")

    # Simulate Python 3.11-3.13 without zstandard installed.
    monkeypatch.setattr(compression_mod, "_stdlib_zstd", None)
    monkeypatch.setattr(compression_mod, "_zstandard", None)
    assert not zstd_available()
    assert active_checkpoint_codec() == "zlib"
    fallback_blob = compress_checkpoint(sample, prefer="zstd")
    assert fallback_blob.startswith(b"KVCZ\x01")
    assert decompress_checkpoint(fallback_blob) == sample
    with pytest.raises(RuntimeError, match="zstd-compressed checkpoint"):
        decompress_checkpoint(b"\x28\xb5\x2f\xfd\x00")

    # End-to-end repository checkpoint write + read using KVCZ fallback.
    with KvcsRepository.init(tmp_path / "kvcz.sqlite", work_id="w1", edition_key="ed1") as repo:
        assert repo.stage_ops(
            [
                GraphOp(
                    OpKind.REGISTER_DOCUMENT,
                    "scope:main",
                    "doc:1",
                    {"doc_id": "doc:1", "version": "v1"},
                ),
                _add_entity_op("ent_1"),
            ]
        ).ok
        c1 = repo.commit(
            message="c1",
            reveal_ordinal=1,
            chapter_boundary=True,
            checkpoint_config=CheckpointConfig(enabled=True, interval_commits=1),
        )
        row = repo.conn.execute(
            "SELECT state_blob_zstd FROM materialized_checkpoints WHERE commit_id = ?",
            (c1.commit_id,),
        ).fetchone()
        assert row is not None
        assert bytes(row["state_blob_zstd"]).startswith(b"KVCZ\x01")
        proj = project_state(repo, use_checkpoints=True)
        assert "ent_1" in proj.entities


def test_open_kvcs_db_busy_timeout_and_cas_commit_conflict(tmp_path: Path) -> None:
    """open_kvcs_db sets busy_timeout and CAS commit guards against stale parents and races."""
    with pytest.raises(ValueError, match="busy_timeout_ms"):
        open_kvcs_db(":memory:", busy_timeout_ms=-1)
    with pytest.raises(ValueError, match="busy_timeout_ms"):
        open_kvcs_db(":memory:", busy_timeout_ms=True)

    db_path = tmp_path / "cas.sqlite"
    with KvcsRepository.init(
        db_path, work_id="cas", edition_key="ed", busy_timeout_ms=2500
    ) as repo:
        timeout = int(repo.conn.execute("PRAGMA busy_timeout;").fetchone()[0])
        assert timeout == 2500
        c0 = repo.head_commit("main").commit_id

        assert repo.stage_ops(
            [
                GraphOp(
                    OpKind.REGISTER_DOCUMENT,
                    "scope:main",
                    "doc:1",
                    {"doc_id": "doc:1", "version": "v1"},
                )
            ]
        ).ok
        c1 = repo.commit(
            message="c1",
            reveal_ordinal=1,
            expected_parent_commit_id=c0,
        )
        assert repo.head_commit("main").commit_id == c1.commit_id

        # Stale expected_parent_commit_id fails atomically without mutating commits or refs.
        assert repo.stage_ops([_add_entity_op("ent_stale")], slot="stale").ok
        with pytest.raises(CommitConflictError) as exc_info:
            repo.commit(
                message="stale",
                reveal_ordinal=2,
                slot="stale",
                expected_parent_commit_id=c0,
            )
        assert exc_info.value.branch_name == "main"
        assert exc_info.value.expected_parent_commit_id == c0
        assert exc_info.value.actual_head_commit_id == c1.commit_id
        assert repo.head_commit("main").commit_id == c1.commit_id
        assert len(repo.list_commits()) == 2

        # Staged base mismatch when expected_parent_commit_id matches actual head also fails.
        assert repo.stage_ops(
            [_add_entity_op("ent_bad_base")], slot="bad_base", base_commit_id=c0
        ).ok
        with pytest.raises(CommitConflictError) as exc_base:
            repo.commit(
                message="bad-base",
                reveal_ordinal=2,
                slot="bad_base",
                expected_parent_commit_id=c1.commit_id,
            )
        assert exc_base.value.expected_parent_commit_id == c1.commit_id
        assert exc_base.value.actual_head_commit_id == c1.commit_id
        assert len(repo.list_commits()) == 2

    # Two concurrent writers on separate connections race on expected_parent_commit_id=c1.
    repo_a = KvcsRepository.open(db_path, busy_timeout_ms=5000)
    repo_b = KvcsRepository.open(db_path, busy_timeout_ms=5000)
    try:
        assert repo_a.stage_ops([_add_entity_op("ent_a", quote="writer a")], slot="slot_a").ok
        assert repo_b.stage_ops([_add_entity_op("ent_b", quote="writer b")], slot="slot_b").ok
        barrier = threading.Barrier(2)

        def _race(r: KvcsRepository, slot: str, name: str) -> str:
            barrier.wait(timeout=5)
            try:
                rec = r.commit(
                    message=name,
                    reveal_ordinal=2,
                    slot=slot,
                    expected_parent_commit_id=c1.commit_id,
                )
                return f"ok:{rec.commit_id}"
            except CommitConflictError:
                return "conflict"

        with ThreadPoolExecutor(max_workers=2) as pool:
            res_a, res_b = list(
                pool.map(
                    lambda args: _race(*args),
                    [(repo_a, "slot_a", "commit_a"), (repo_b, "slot_b", "commit_b")],
                )
            )
        outcomes = sorted([res_a, res_b])
        assert outcomes[0] == "conflict"
        assert outcomes[1].startswith("ok:")
        assert run_doctor(repo_a).ok
    finally:
        repo_a.close()
        repo_b.close()


def test_schema_migration_from_v030_preserves_ledger_and_rejects_unknown(tmp_path: Path) -> None:
    """migrate_repository upgrades 0.3.0 to 0.4.0-lifecycle idempotently with intact commits."""
    db_path = tmp_path / "legacy.sqlite"
    c0_id, c1_id, c1_hash = _create_legacy_v030_db(db_path)

    conn = open_kvcs_db(db_path)
    try:
        assert current_schema_version(conn) == "0.3.0"
        assert needs_migration(conn) is True
    finally:
        conn.close()

    # Default open fails closed without auto_migrate=True.
    with pytest.raises(SchemaMigrationError, match="requires migration"):
        KvcsRepository.open(db_path)

    # Dry-run reports missing tables/indexes without mutating schema_version.
    dry_report = migrate_repository(db_path, dry_run=True)
    assert dry_report.changed is True
    assert dry_report.dry_run is True
    assert dry_report.from_version == "0.3.0"
    assert dry_report.to_version == KVCS_SCHEMA_VERSION
    assert "table:bridge_commits" in dry_report.created_objects
    assert "table:tombstones" in dry_report.created_objects
    assert "table:stage2_audit" in dry_report.created_objects
    assert "table:stage2_tool_trace" in dry_report.created_objects
    assert "index:idx_commit_ops_commit" in dry_report.created_objects

    check_conn = open_kvcs_db(db_path)
    try:
        assert current_schema_version(check_conn) == "0.3.0"
    finally:
        check_conn.close()

    # Real migration upgrades cleanly and preserves commits + manifest_hash.
    report = migrate_repository(db_path)
    assert report.changed is True
    assert report.dry_run is False
    assert report.applied_steps == ("0.3.0->0.4.0-lifecycle",)

    # Second run is a clean idempotent no-op.
    second = migrate_repository(db_path)
    assert second.changed is False
    assert second.applied_steps == ()
    assert second.created_objects == ()

    with KvcsRepository.open(db_path) as repo:
        assert repo.meta()["schema_version"] == KVCS_SCHEMA_VERSION
        assert needs_migration(repo.conn) is False
        commits = repo.list_commits()
        assert [c.commit_id for c in commits] == [c0_id, c1_id]
        assert commits[1].manifest_hash == c1_hash
        doc_report = run_doctor(repo)
        assert doc_report.ok, doc_report.violations
        view = project_view(repo)
        assert "ent_legacy" in view.entities

    # auto_migrate=True upgrades on open automatically.
    db_auto = tmp_path / "legacy_auto.sqlite"
    _create_legacy_v030_db(db_auto)
    with KvcsRepository.open(db_auto, auto_migrate=True) as auto_repo:
        assert auto_repo.meta()["schema_version"] == KVCS_SCHEMA_VERSION
        assert run_doctor(auto_repo).ok

    # Unknown newer schema version fails closed even when auto_migrate=True.
    with sqlite3.connect(str(db_auto)) as raw_conn:
        raw_conn.execute(
            "INSERT OR REPLACE INTO repo_meta(key, value) VALUES ('schema_version', '9.9.0')"
        )
    with pytest.raises(SchemaMigrationError, match="Unsupported or newer schema version"):
        KvcsRepository.open(db_auto, auto_migrate=False)
    with pytest.raises(SchemaMigrationError, match="Unsupported or newer schema version"):
        KvcsRepository.open(db_auto, auto_migrate=True)


def test_http_json_rpc_server_end_to_end_and_no_content_logs(
    tmp_path: Path,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """KvcsHttpServer serves /healthz and all JSON-RPC 2.0 endpoints thread-safely."""
    caplog.set_level(logging.INFO, logger="kvcs_core.server")
    secret_quote = "SECRET_QUOTE_MARKER_DO_NOT_LOG"
    secret_question = "CONFIDENTIAL_QUERY_MARKER"

    with KvcsRepository.init(tmp_path / "rpc.sqlite", work_id="rpc", edition_key="ed") as repo:
        c0 = repo.head_commit("main").commit_id
        server = create_http_server(repo, host="127.0.0.1", port=0)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            with urllib.request.urlopen(f"{server.url}/healthz", timeout=5) as hz:
                assert hz.status == 200
                health = json.loads(hz.read().decode("utf-8"))
                assert health["status"] == "ok"
                assert health["schema_version"] == KVCS_SCHEMA_VERSION

            meta_res = _rpc_call(server.url, {"jsonrpc": "2.0", "id": 1, "method": "meta"})
            assert meta_res["result"]["work_id"] == "rpc"

            refs_res = _rpc_call(server.url, {"jsonrpc": "2.0", "id": 2, "method": "list_refs"})
            assert any(r["ref_name"] == "refs/heads/main" for r in refs_res["result"])

            stage_res = _rpc_call(
                server.url,
                {
                    "jsonrpc": "2.0",
                    "id": 3,
                    "method": "stage_ops",
                    "params": {
                        "ops": [
                            {
                                "op_kind": "REGISTER_DOCUMENT",
                                "scope_id": "scope:main",
                                "target_id": "doc:rpc",
                                "payload": {"doc_id": "doc:rpc", "version": "v1"},
                            },
                            {
                                "op_kind": "ADD_ENTITY",
                                "scope_id": "scope:main",
                                "target_id": "ent_alice",
                                "payload": {"entity_id": "ent_alice", "entity_type": "PERSON"},
                                "evidence": _evidence("doc:rpc", secret_quote),
                            },
                            {
                                "op_kind": "ADD_NAME",
                                "scope_id": "scope:main",
                                "target_id": "name_alice",
                                "payload": {"entity_id": "ent_alice", "display_text": "Alice"},
                                "evidence": _evidence("doc:rpc", secret_quote),
                            },
                            {
                                "op_kind": "ADD_ASSERTION",
                                "scope_id": "scope:main",
                                "target_id": "asrt_alice",
                                "payload": {
                                    "assertion_id": "asrt_alice",
                                    "subject_id": "ent_alice",
                                    "predicate": "HAS_ROLE",
                                    "object_ref": "engineer",
                                    "epistemic_status": "OBSERVED",
                                },
                                "evidence": _evidence("doc:rpc", secret_quote),
                            },
                        ]
                    },
                },
            )
            assert stage_res["result"]["status"] == "valid"

            commit_res = _rpc_call(
                server.url,
                {
                    "jsonrpc": "2.0",
                    "id": 4,
                    "method": "commit",
                    "params": {
                        "message": "rpc c1",
                        "reveal_ordinal": 1,
                        "expected_parent_commit_id": c0,
                    },
                },
            )
            c1_id = commit_res["result"]["commit_id"]
            assert c1_id != c0

            # Stale CAS commit returns JSON-RPC -32001 with structured conflict data.
            assert (
                _rpc_call(
                    server.url,
                    {
                        "jsonrpc": "2.0",
                        "id": 5,
                        "method": "stage_ops",
                        "params": {
                            "slot": "s2",
                            "ops": [_add_entity_op("ent_bob", doc_id="doc:rpc").to_dict()],
                        },
                    },
                )["result"]["status"]
                == "valid"
            )
            conflict_res = _rpc_call(
                server.url,
                {
                    "jsonrpc": "2.0",
                    "id": 6,
                    "method": "commit",
                    "params": {
                        "message": "stale",
                        "reveal_ordinal": 2,
                        "slot": "s2",
                        "expected_parent_commit_id": c0,
                    },
                },
            )
            assert conflict_res["error"]["code"] == JSONRPC_COMMIT_CONFLICT
            assert conflict_res["error"]["data"] == {
                "branch_name": "main",
                "expected_parent_commit_id": c0,
                "actual_head_commit_id": c1_id,
            }

            commits_res = _rpc_call(
                server.url, {"jsonrpc": "2.0", "id": 7, "method": "list_commits"}
            )
            assert len(commits_res["result"]) == 2

            view_res = _rpc_call(server.url, {"jsonrpc": "2.0", "id": 8, "method": "project_view"})
            assert "ent_alice" in view_res["result"]["entities"]
            assert view_res["result"]["state_hash"] == project_view(repo).state_hash()

            local_res = _rpc_call(
                server.url,
                {
                    "jsonrpc": "2.0",
                    "id": 9,
                    "method": "project_local_state",
                    "params": {"entity_ids": ["ent_alice"]},
                },
            )
            assert "ent_alice" in local_res["result"]["entities"]

            qcce_res = _rpc_call(
                server.url,
                {
                    "jsonrpc": "2.0",
                    "id": 10,
                    "method": "qcce_query",
                    "params": {"question": f"What role does Alice have? {secret_question}"},
                },
            )
            assert qcce_res["result"]["used_llm_calls"] == 0
            assert qcce_res["result"]["schema_valid"] is True
            assert "asrt_alice" in qcce_res["result"]["cited_assertion_ids"]

            doc_res = _rpc_call(server.url, {"jsonrpc": "2.0", "id": 11, "method": "run_doctor"})
            assert doc_res["result"]["ok"] is True

            # Error handling checks.
            assert (
                _rpc_call(server.url, {"jsonrpc": "2.0", "id": 12, "method": "nope"})["error"][
                    "code"
                ]
                == JSONRPC_METHOD_NOT_FOUND
            )
            assert (
                _rpc_call(
                    server.url,
                    {"jsonrpc": "2.0", "id": 13, "method": "meta", "params": {"extra": 1}},
                )["error"]["code"]
                == JSONRPC_INVALID_PARAMS
            )
            assert _rpc_call(server.url, b"{not-json")["error"]["code"] == JSONRPC_PARSE_ERROR

            # Concurrent read bursts across worker threads succeed under RLock.
            with ThreadPoolExecutor(max_workers=4) as pool:
                burst = list(
                    pool.map(
                        lambda i: _rpc_call(
                            server.url,
                            {"jsonrpc": "2.0", "id": 100 + i, "method": "project_view"},
                        ),
                        range(8),
                    )
                )
            assert all(
                item["result"]["state_hash"] == view_res["result"]["state_hash"] for item in burst
            )
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=5)

    # K-10: No source quotes or query text may appear in server logs.
    assert secret_quote not in caplog.text
    assert secret_question not in caplog.text
