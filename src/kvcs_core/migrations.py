# SPDX-License-Identifier: Apache-2.0
"""Deterministic, idempotent schema migrations for KVCS SQLite repositories."""

from __future__ import annotations

import sqlite3
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from kvcs_core.schema import KVCS_SCHEMA_VERSION, open_kvcs_db
from kvcs_core.storage import LedgerBackend, _as_backend

_V030_TO_V040_OBJECTS: tuple[tuple[str, str, str], ...] = (
    (
        "table",
        "materialized_checkpoints",
        """
        CREATE TABLE IF NOT EXISTS materialized_checkpoints (
            commit_id       TEXT PRIMARY KEY REFERENCES commits(commit_id),
            state_hash      TEXT NOT NULL,
            schema_version  TEXT NOT NULL,
            entity_count    INTEGER NOT NULL,
            assertion_count INTEGER NOT NULL,
            state_blob_zstd BLOB NOT NULL
        );
        """,
    ),
    (
        "table",
        "staging_index",
        """
        CREATE TABLE IF NOT EXISTS staging_index (
            stage_slot        TEXT PRIMARY KEY,
            base_commit_id    TEXT NOT NULL,
            proposed_ops_json TEXT NOT NULL,
            validation_status TEXT NOT NULL,
            rejection_json    TEXT NOT NULL
        );
        """,
    ),
    (
        "table",
        "bridge_commits",
        """
        CREATE TABLE IF NOT EXISTS bridge_commits (
            bridge_id         TEXT PRIMARY KEY,
            required_chapters TEXT NOT NULL,
            ops_json          TEXT NOT NULL,
            message           TEXT NOT NULL
        );
        """,
    ),
    (
        "table",
        "tombstones",
        """
        CREATE TABLE IF NOT EXISTS tombstones (
            row_kind          TEXT NOT NULL,
            row_id            TEXT NOT NULL,
            deleted_commit_id TEXT NOT NULL REFERENCES commits(commit_id),
            reason            TEXT,
            PRIMARY KEY (row_kind, row_id)
        );
        """,
    ),
    (
        "table",
        "stage2_audit",
        """
        CREATE TABLE IF NOT EXISTS stage2_audit (
            run_id          TEXT PRIMARY KEY,
            reveal_ordinal  INTEGER NOT NULL,
            tier            TEXT NOT NULL,
            reasons_json    TEXT NOT NULL,
            tool_calls      INTEGER NOT NULL,
            bytes_used      INTEGER NOT NULL,
            proposed_count  INTEGER NOT NULL,
            committed_count INTEGER NOT NULL,
            rejected_count  INTEGER NOT NULL,
            commit_id       TEXT,
            outcome         TEXT NOT NULL,
            rejections_json TEXT NOT NULL,
            created_at      TEXT NOT NULL
        );
        """,
    ),
    (
        "table",
        "stage2_tool_trace",
        """
        CREATE TABLE IF NOT EXISTS stage2_tool_trace (
            run_id          TEXT NOT NULL REFERENCES stage2_audit(run_id),
            call_index      INTEGER NOT NULL,
            tool            TEXT NOT NULL,
            args_json       TEXT NOT NULL,
            response_sha256 TEXT NOT NULL,
            bytes_used      INTEGER NOT NULL,
            truncated       INTEGER NOT NULL,
            latency_ms      REAL NOT NULL,
            PRIMARY KEY (run_id, call_index)
        );
        """,
    ),
    (
        "index",
        "idx_commits_reveal",
        "CREATE INDEX IF NOT EXISTS idx_commits_reveal "
        "ON commits(reveal_ordinal, reveal_char_end);",
    ),
    (
        "index",
        "idx_commit_ops_commit",
        "CREATE INDEX IF NOT EXISTS idx_commit_ops_commit ON commit_ops(commit_id, op_order);",
    ),
    (
        "index",
        "idx_commit_ops_target",
        "CREATE INDEX IF NOT EXISTS idx_commit_ops_target ON commit_ops(target_id);",
    ),
    (
        "index",
        "idx_commit_ops_target_commit",
        "CREATE INDEX IF NOT EXISTS idx_commit_ops_target_commit "
        "ON commit_ops(target_id, commit_id);",
    ),
    (
        "index",
        "idx_commit_ops_kind_commit",
        "CREATE INDEX IF NOT EXISTS idx_commit_ops_kind_commit ON commit_ops(op_kind, commit_id);",
    ),
    (
        "index",
        "idx_commit_ops_scope",
        "CREATE INDEX IF NOT EXISTS idx_commit_ops_scope ON commit_ops(scope_id);",
    ),
    (
        "index",
        "idx_bindings_mention",
        "CREATE INDEX IF NOT EXISTS idx_bindings_mention "
        "ON mention_bindings(mention_id, commit_id);",
    ),
    (
        "index",
        "idx_bindings_entity",
        "CREATE INDEX IF NOT EXISTS idx_bindings_entity ON mention_bindings(entity_id);",
    ),
    (
        "index",
        "idx_just_premise",
        "CREATE INDEX IF NOT EXISTS idx_just_premise ON justifications(premise_kind, premise_id);",
    ),
    (
        "index",
        "idx_just_derived",
        "CREATE INDEX IF NOT EXISTS idx_just_derived ON justifications(derived_op_id);",
    ),
    (
        "index",
        "idx_stage2_audit_rev",
        "CREATE INDEX IF NOT EXISTS idx_stage2_audit_rev ON stage2_audit(reveal_ordinal);",
    ),
)


class SchemaMigrationError(RuntimeError):
    """Raised when a KVCS repository schema version is unsupported or migration fails."""


@dataclass(frozen=True, slots=True)
class MigrationStep:
    """Single deterministic schema transition between KVCS schema versions."""

    from_version: str
    to_version: str
    description: str
    statements: tuple[str, ...]
    expected_objects: tuple[tuple[str, str], ...] = ()


@dataclass(frozen=True, slots=True)
class MigrationReport:
    """Structured summary produced by :func:`migrate_repository`."""

    from_version: str
    to_version: str
    applied_steps: tuple[str, ...]
    changed: bool
    dry_run: bool
    created_objects: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        """Serialize migration report into a JSON-compatible dictionary."""
        return {
            "from_version": self.from_version,
            "to_version": self.to_version,
            "applied_steps": list(self.applied_steps),
            "changed": self.changed,
            "dry_run": self.dry_run,
            "created_objects": list(self.created_objects),
        }


MIGRATIONS: tuple[MigrationStep, ...] = (
    MigrationStep(
        from_version="0.3.0",
        to_version="0.4.0-lifecycle",
        description=(
            "Idempotently create v0.4 lifecycle tables (bridge_commits, tombstones, "
            "stage2_audit, stage2_tool_trace) and query indexes without mutating commits."
        ),
        statements=tuple(stmt.strip() for _, _, stmt in _V030_TO_V040_OBJECTS),
        expected_objects=tuple((kind, name) for kind, name, _ in _V030_TO_V040_OBJECTS),
    ),
)


def current_schema_version(conn_or_repo: Any) -> str:
    """Read the recorded ``schema_version`` from ``repo_meta``.

    Args:
        conn_or_repo: Open :class:`sqlite3.Connection`, :class:`LedgerBackend`,
            or ``KvcsRepository``.

    Returns:
        The ``schema_version`` string stored in ``repo_meta``.

    Raises:
        SchemaMigrationError: If ``repo_meta`` is absent or ``schema_version`` is missing.
    """
    backend: LedgerBackend = _as_backend(conn_or_repo)
    try:
        meta = backend.get_meta()
    except sqlite3.OperationalError as exc:
        raise SchemaMigrationError(f"Database is missing KVCS 'repo_meta' table: {exc}") from exc
    version = str(meta.get("schema_version", "")).strip()
    if not version:
        raise SchemaMigrationError("KVCS repository metadata is missing 'schema_version'")
    return version


def _plan_migration_steps(start_version: str, target_version: str) -> list[MigrationStep]:
    """Resolve an ordered, cycle-free chain of :class:`MigrationStep` entries."""
    by_source = {step.from_version: step for step in MIGRATIONS}
    plan: list[MigrationStep] = []
    seen: set[str] = set()
    cursor = start_version
    while cursor != target_version:
        if cursor in seen:
            raise SchemaMigrationError(
                f"Detected cycle while planning migration from {start_version!r}"
            )
        seen.add(cursor)
        step = by_source.get(cursor)
        if step is None:
            raise SchemaMigrationError(
                f"Unsupported or newer schema version {cursor!r}; "
                f"cannot migrate to {target_version!r}"
            )
        plan.append(step)
        cursor = step.to_version
    return plan


def needs_migration(conn_or_repo: Any) -> bool:
    """Return ``True`` when the database schema requires migration to the current version.

    Args:
        conn_or_repo: Open :class:`sqlite3.Connection` or ``KvcsRepository``.

    Returns:
        ``False`` when the schema already matches :data:`KVCS_SCHEMA_VERSION`,
        ``True`` when a registered migration path exists.

    Raises:
        SchemaMigrationError: If the schema version is missing, unknown, or newer than
            :data:`KVCS_SCHEMA_VERSION`.
    """
    version = current_schema_version(conn_or_repo)
    if version == KVCS_SCHEMA_VERSION:
        return False
    _plan_migration_steps(version, KVCS_SCHEMA_VERSION)
    return True


def _existing_schema_objects(conn: sqlite3.Connection) -> set[tuple[str, str]]:
    rows = conn.execute(
        "SELECT type, name FROM sqlite_master WHERE type IN ('table', 'index')"
    ).fetchall()
    return {(str(row[0]), str(row[1])) for row in rows}


def _apply_migration_plan(
    conn: sqlite3.Connection,
    plan: Sequence[MigrationStep],
    *,
    target_version: str,
) -> None:
    started_tx = False
    if not conn.in_transaction:
        conn.execute("BEGIN IMMEDIATE")
        started_tx = True
    try:
        for step in plan:
            for stmt in step.statements:
                conn.execute(stmt)
        conn.execute(
            "INSERT OR REPLACE INTO repo_meta(key, value) VALUES ('schema_version', ?)",
            (target_version,),
        )
        if started_tx:
            conn.commit()
    except Exception:
        if started_tx:
            conn.rollback()
        raise


def migrate_repository(
    repo_or_path: Any,
    *,
    dry_run: bool = False,
    busy_timeout_ms: int = 5000,
) -> MigrationReport:
    """Migrate a KVCS repository database to :data:`KVCS_SCHEMA_VERSION`.

    Existing ledger rows (``commits``, ``commit_ops``, and ``manifest_hash``) are
    never modified.

    Args:
        repo_or_path: Path to a SQLite file, an open :class:`sqlite3.Connection`,
            or an open ``KvcsRepository``.
        dry_run: When ``True``, plan and validate the migration without mutating
            the database.
        busy_timeout_ms: SQLite ``busy_timeout`` used when opening a filesystem path.

    Returns:
        A :class:`MigrationReport` describing whether changes were applied or planned.

    Raises:
        SchemaMigrationError: If the repository schema is missing, unknown, or newer
            than :data:`KVCS_SCHEMA_VERSION`.
    """
    owns_conn = isinstance(repo_or_path, (Path, str))
    raw_opened_conn: sqlite3.Connection | None = None
    if owns_conn:
        raw_opened_conn = open_kvcs_db(repo_or_path, busy_timeout_ms=busy_timeout_ms)
        backend = _as_backend(raw_opened_conn)
    else:
        backend = _as_backend(repo_or_path)

    try:
        start_version = current_schema_version(backend)
        if start_version == KVCS_SCHEMA_VERSION:
            return MigrationReport(
                from_version=start_version,
                to_version=KVCS_SCHEMA_VERSION,
                applied_steps=(),
                changed=False,
                dry_run=dry_run,
                created_objects=(),
            )

        conn = getattr(backend, "conn", None)
        if not isinstance(conn, sqlite3.Connection):
            raise SchemaMigrationError(
                f"Schema migration from {start_version!r} is not supported on backend "
                f"{backend.backend_kind!r}"
            )

        plan = _plan_migration_steps(start_version, KVCS_SCHEMA_VERSION)
        existing = _existing_schema_objects(conn)
        missing_objects: list[str] = []
        seen_names: set[str] = set()
        for step in plan:
            for kind, name in step.expected_objects:
                if (kind, name) not in existing and name not in seen_names:
                    seen_names.add(name)
                    missing_objects.append(f"{kind}:{name}")

        step_labels = tuple(f"{step.from_version}->{step.to_version}" for step in plan)
        if dry_run:
            return MigrationReport(
                from_version=start_version,
                to_version=KVCS_SCHEMA_VERSION,
                applied_steps=step_labels,
                changed=True,
                dry_run=True,
                created_objects=tuple(missing_objects),
            )

        _apply_migration_plan(conn, plan, target_version=KVCS_SCHEMA_VERSION)
        return MigrationReport(
            from_version=start_version,
            to_version=KVCS_SCHEMA_VERSION,
            applied_steps=step_labels,
            changed=True,
            dry_run=False,
            created_objects=tuple(missing_objects),
        )
    finally:
        if owns_conn and raw_opened_conn is not None:
            raw_opened_conn.close()


__all__ = [
    "MIGRATIONS",
    "MigrationReport",
    "MigrationStep",
    "SchemaMigrationError",
    "current_schema_version",
    "migrate_repository",
    "needs_migration",
]
