# SPDX-License-Identifier: Apache-2.0
"""PostgreSQL implementation of the :class:`~kvcs_core.storage.LedgerBackend` port."""

from __future__ import annotations

from typing import Any

from kvcs_core.backends._sql_common import (
    SqlDialect,
    _SqlLedgerBackendBase,
    extract_namespace_from_uri,
    sanitize_uri_for_cache,
    validate_namespace,
)

POSTGRES_SCHEMA_STATEMENTS: tuple[str, ...] = (
    """
    CREATE TABLE IF NOT EXISTS repo_meta (
        namespace  TEXT NOT NULL DEFAULT 'default',
        meta_key   TEXT NOT NULL,
        meta_value TEXT NOT NULL,
        PRIMARY KEY (namespace, meta_key)
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS commits (
        namespace        TEXT NOT NULL DEFAULT 'default',
        commit_id        TEXT NOT NULL,
        repo_id          TEXT NOT NULL,
        branch_name      TEXT NOT NULL,
        primary_scope_id TEXT NOT NULL,
        reveal_ordinal   INTEGER NOT NULL CHECK (reveal_ordinal >= 0),
        reveal_char_end  BIGINT,
        stage            TEXT NOT NULL,
        author_kind      TEXT NOT NULL,
        author_id        TEXT NOT NULL,
        message          TEXT NOT NULL,
        manifest_hash    TEXT NOT NULL,
        created_at       TEXT NOT NULL,
        PRIMARY KEY (namespace, commit_id)
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS commit_parents (
        namespace    TEXT NOT NULL DEFAULT 'default',
        commit_id    TEXT NOT NULL,
        parent_id    TEXT NOT NULL,
        parent_order INTEGER NOT NULL,
        PRIMARY KEY (namespace, commit_id, parent_order),
        FOREIGN KEY (namespace, commit_id) REFERENCES commits(namespace, commit_id),
        FOREIGN KEY (namespace, parent_id) REFERENCES commits(namespace, commit_id)
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS commit_ops (
        namespace     TEXT NOT NULL DEFAULT 'default',
        op_id         TEXT NOT NULL,
        commit_id     TEXT NOT NULL,
        op_order      INTEGER NOT NULL,
        op_kind       TEXT NOT NULL,
        scope_id      TEXT NOT NULL,
        target_id     TEXT NOT NULL,
        payload_json  TEXT NOT NULL,
        evidence_json TEXT NOT NULL,
        PRIMARY KEY (namespace, op_id),
        UNIQUE (namespace, commit_id, op_order),
        FOREIGN KEY (namespace, commit_id) REFERENCES commits(namespace, commit_id)
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS scopes (
        namespace        TEXT NOT NULL DEFAULT 'default',
        scope_id         TEXT NOT NULL,
        scope_kind       TEXT NOT NULL,
        parent_scope_id  TEXT,
        opened_commit_id TEXT NOT NULL,
        status           TEXT NOT NULL,
        label            TEXT NOT NULL,
        PRIMARY KEY (namespace, scope_id),
        FOREIGN KEY (namespace, parent_scope_id) REFERENCES scopes(namespace, scope_id),
        FOREIGN KEY (namespace, opened_commit_id) REFERENCES commits(namespace, commit_id)
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS mentions (
        namespace            TEXT NOT NULL DEFAULT 'default',
        mention_id           TEXT NOT NULL,
        scope_id             TEXT NOT NULL,
        source_span_json     TEXT NOT NULL,
        surface              TEXT NOT NULL,
        mention_kind         TEXT NOT NULL,
        introduced_commit_id TEXT NOT NULL,
        PRIMARY KEY (namespace, mention_id),
        FOREIGN KEY (namespace, scope_id) REFERENCES scopes(namespace, scope_id),
        FOREIGN KEY (namespace, introduced_commit_id) REFERENCES commits(namespace, commit_id)
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS mention_bindings (
        namespace      TEXT NOT NULL DEFAULT 'default',
        binding_id     TEXT NOT NULL,
        mention_id     TEXT NOT NULL,
        entity_id      TEXT,
        commit_id      TEXT NOT NULL,
        binding_status TEXT NOT NULL,
        PRIMARY KEY (namespace, binding_id),
        UNIQUE (namespace, mention_id, commit_id),
        FOREIGN KEY (namespace, mention_id) REFERENCES mentions(namespace, mention_id),
        FOREIGN KEY (namespace, commit_id) REFERENCES commits(namespace, commit_id)
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS justifications (
        namespace        TEXT NOT NULL DEFAULT 'default',
        justification_id TEXT NOT NULL,
        derived_op_id    TEXT NOT NULL,
        premise_kind     TEXT NOT NULL,
        premise_id       TEXT NOT NULL,
        relation         TEXT NOT NULL,
        PRIMARY KEY (namespace, justification_id),
        FOREIGN KEY (namespace, derived_op_id) REFERENCES commit_ops(namespace, op_id)
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS refs (
        namespace TEXT NOT NULL DEFAULT 'default',
        ref_name  TEXT NOT NULL,
        ref_kind  TEXT NOT NULL,
        commit_id TEXT NOT NULL,
        PRIMARY KEY (namespace, ref_name),
        FOREIGN KEY (namespace, commit_id) REFERENCES commits(namespace, commit_id)
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS materialized_checkpoints (
        namespace       TEXT NOT NULL DEFAULT 'default',
        commit_id       TEXT NOT NULL,
        state_hash      TEXT NOT NULL,
        schema_version  TEXT NOT NULL,
        entity_count    INTEGER NOT NULL,
        assertion_count INTEGER NOT NULL,
        state_blob_zstd BYTEA NOT NULL,
        PRIMARY KEY (namespace, commit_id),
        FOREIGN KEY (namespace, commit_id) REFERENCES commits(namespace, commit_id)
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS staging_index (
        namespace         TEXT NOT NULL DEFAULT 'default',
        stage_slot        TEXT NOT NULL,
        base_commit_id    TEXT NOT NULL,
        proposed_ops_json TEXT NOT NULL,
        validation_status TEXT NOT NULL,
        rejection_json    TEXT NOT NULL,
        PRIMARY KEY (namespace, stage_slot)
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS bridge_commits (
        namespace         TEXT NOT NULL DEFAULT 'default',
        bridge_id         TEXT NOT NULL,
        required_chapters TEXT NOT NULL,
        ops_json          TEXT NOT NULL,
        message           TEXT NOT NULL,
        PRIMARY KEY (namespace, bridge_id)
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS tombstones (
        namespace         TEXT NOT NULL DEFAULT 'default',
        row_kind          TEXT NOT NULL,
        row_id            TEXT NOT NULL,
        deleted_commit_id TEXT NOT NULL,
        reason            TEXT,
        PRIMARY KEY (namespace, row_kind, row_id),
        FOREIGN KEY (namespace, deleted_commit_id) REFERENCES commits(namespace, commit_id)
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS stage2_audit (
        namespace       TEXT NOT NULL DEFAULT 'default',
        run_id          TEXT NOT NULL,
        reveal_ordinal  INTEGER NOT NULL,
        tier            TEXT NOT NULL,
        reasons_json    TEXT NOT NULL,
        tool_calls      INTEGER NOT NULL,
        bytes_used      BIGINT NOT NULL,
        proposed_count  INTEGER NOT NULL,
        committed_count INTEGER NOT NULL,
        rejected_count  INTEGER NOT NULL,
        commit_id       TEXT,
        outcome         TEXT NOT NULL,
        rejections_json TEXT NOT NULL,
        created_at      TEXT NOT NULL,
        PRIMARY KEY (namespace, run_id)
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS stage2_tool_trace (
        namespace       TEXT NOT NULL DEFAULT 'default',
        run_id          TEXT NOT NULL,
        call_index      INTEGER NOT NULL,
        tool            TEXT NOT NULL,
        args_json       TEXT NOT NULL,
        response_sha256 TEXT NOT NULL,
        bytes_used      BIGINT NOT NULL,
        truncated       INTEGER NOT NULL,
        latency_ms      DOUBLE PRECISION NOT NULL,
        PRIMARY KEY (namespace, run_id, call_index),
        FOREIGN KEY (namespace, run_id) REFERENCES stage2_audit(namespace, run_id)
    )
    """,
    "CREATE INDEX IF NOT EXISTS idx_pg_commits_reveal "
    "ON commits(namespace, reveal_ordinal, reveal_char_end)",
    "CREATE INDEX IF NOT EXISTS idx_pg_commit_ops_commit "
    "ON commit_ops(namespace, commit_id, op_order)",
    "CREATE INDEX IF NOT EXISTS idx_pg_commit_ops_target ON commit_ops(namespace, target_id)",
    "CREATE INDEX IF NOT EXISTS idx_pg_commit_ops_target_commit "
    "ON commit_ops(namespace, target_id, commit_id)",
    "CREATE INDEX IF NOT EXISTS idx_pg_commit_ops_kind_commit "
    "ON commit_ops(namespace, op_kind, commit_id)",
    "CREATE INDEX IF NOT EXISTS idx_pg_commit_ops_scope ON commit_ops(namespace, scope_id)",
    "CREATE INDEX IF NOT EXISTS idx_pg_bindings_mention "
    "ON mention_bindings(namespace, mention_id, commit_id)",
    "CREATE INDEX IF NOT EXISTS idx_pg_bindings_entity ON mention_bindings(namespace, entity_id)",
    "CREATE INDEX IF NOT EXISTS idx_pg_just_premise "
    "ON justifications(namespace, premise_kind, premise_id)",
    "CREATE INDEX IF NOT EXISTS idx_pg_just_derived ON justifications(namespace, derived_op_id)",
    "CREATE INDEX IF NOT EXISTS idx_pg_stage2_audit_rev ON stage2_audit(namespace, reveal_ordinal)",
)

POSTGRES_DIALECT = SqlDialect(
    backend_kind="postgres",
    schema_statements=tuple(stmt.strip() for stmt in POSTGRES_SCHEMA_STATEMENTS),
    upsert_meta_sql=(
        "INSERT INTO repo_meta(namespace, meta_key, meta_value) VALUES (%s, %s, %s) "
        "ON CONFLICT (namespace, meta_key) DO UPDATE SET meta_value = EXCLUDED.meta_value"
    ),
    upsert_ref_sql=(
        "INSERT INTO refs(namespace, ref_name, ref_kind, commit_id) VALUES (%s, %s, %s, %s) "
        "ON CONFLICT (namespace, ref_name) DO UPDATE "
        "SET ref_kind = EXCLUDED.ref_kind, commit_id = EXCLUDED.commit_id"
    ),
    insert_scope_ignore_sql=(
        "INSERT INTO scopes("
        "namespace, scope_id, scope_kind, parent_scope_id, opened_commit_id, status, label"
        ") VALUES (%s, %s, %s, %s, %s, %s, %s) ON CONFLICT (namespace, scope_id) DO NOTHING"
    ),
    insert_mention_ignore_sql=(
        "INSERT INTO mentions("
        "namespace, mention_id, scope_id, source_span_json, surface, mention_kind, "
        "introduced_commit_id"
        ") VALUES (%s, %s, %s, %s, %s, %s, %s) ON CONFLICT (namespace, mention_id) DO NOTHING"
    ),
    insert_binding_ignore_sql=(
        "INSERT INTO mention_bindings("
        "namespace, binding_id, mention_id, entity_id, commit_id, binding_status"
        ") VALUES (%s, %s, %s, %s, %s, %s) "
        "ON CONFLICT (namespace, mention_id, commit_id) DO NOTHING"
    ),
    upsert_binding_sql=(
        "INSERT INTO mention_bindings("
        "namespace, binding_id, mention_id, entity_id, commit_id, binding_status"
        ") VALUES (%s, %s, %s, %s, %s, %s) "
        "ON CONFLICT (namespace, mention_id, commit_id) DO UPDATE "
        "SET binding_id = EXCLUDED.binding_id, entity_id = EXCLUDED.entity_id, "
        "binding_status = EXCLUDED.binding_status"
    ),
    upsert_staging_sql=(
        "INSERT INTO staging_index("
        "namespace, stage_slot, base_commit_id, proposed_ops_json, validation_status, "
        "rejection_json"
        ") VALUES (%s, %s, %s, %s, %s, %s) "
        "ON CONFLICT (namespace, stage_slot) DO UPDATE "
        "SET base_commit_id = EXCLUDED.base_commit_id, "
        "proposed_ops_json = EXCLUDED.proposed_ops_json, "
        "validation_status = EXCLUDED.validation_status, "
        "rejection_json = EXCLUDED.rejection_json"
    ),
    upsert_bridge_sql=(
        "INSERT INTO bridge_commits(namespace, bridge_id, required_chapters, ops_json, message) "
        "VALUES (%s, %s, %s, %s, %s) "
        "ON CONFLICT (namespace, bridge_id) DO UPDATE "
        "SET required_chapters = EXCLUDED.required_chapters, ops_json = EXCLUDED.ops_json, "
        "message = EXCLUDED.message"
    ),
    upsert_stage2_audit_sql=(
        "INSERT INTO stage2_audit("
        "namespace, run_id, reveal_ordinal, tier, reasons_json, tool_calls, bytes_used, "
        "proposed_count, committed_count, rejected_count, commit_id, outcome, "
        "rejections_json, created_at"
        ") VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s) "
        "ON CONFLICT (namespace, run_id) DO UPDATE "
        "SET reveal_ordinal = EXCLUDED.reveal_ordinal, tier = EXCLUDED.tier, "
        "reasons_json = EXCLUDED.reasons_json, tool_calls = EXCLUDED.tool_calls, "
        "bytes_used = EXCLUDED.bytes_used, proposed_count = EXCLUDED.proposed_count, "
        "committed_count = EXCLUDED.committed_count, rejected_count = EXCLUDED.rejected_count, "
        "commit_id = EXCLUDED.commit_id, outcome = EXCLUDED.outcome, "
        "rejections_json = EXCLUDED.rejections_json, created_at = EXCLUDED.created_at"
    ),
    upsert_stage2_trace_sql=(
        "INSERT INTO stage2_tool_trace("
        "namespace, run_id, call_index, tool, args_json, response_sha256, bytes_used, "
        "truncated, latency_ms"
        ") VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s) "
        "ON CONFLICT (namespace, run_id, call_index) DO UPDATE "
        "SET tool = EXCLUDED.tool, args_json = EXCLUDED.args_json, "
        "response_sha256 = EXCLUDED.response_sha256, bytes_used = EXCLUDED.bytes_used, "
        "truncated = EXCLUDED.truncated, latency_ms = EXCLUDED.latency_ms"
    ),
    upsert_checkpoint_sql=(
        "INSERT INTO materialized_checkpoints("
        "namespace, commit_id, state_hash, schema_version, entity_count, assertion_count, "
        "state_blob_zstd"
        ") VALUES (%s, %s, %s, %s, %s, %s, %s) "
        "ON CONFLICT (namespace, commit_id) DO UPDATE "
        "SET state_hash = EXCLUDED.state_hash, schema_version = EXCLUDED.schema_version, "
        "entity_count = EXCLUDED.entity_count, assertion_count = EXCLUDED.assertion_count, "
        "state_blob_zstd = EXCLUDED.state_blob_zstd"
    ),
)


class PostgresLedgerBackend(_SqlLedgerBackendBase):
    """PostgreSQL :class:`~kvcs_core.storage.LedgerBackend` with namespace isolation."""

    def __init__(
        self,
        conn_or_pool: Any,
        *,
        namespace: str = "default",
        owns_connection: bool = False,
        create_schema: bool = False,
        dsn: str | None = None,
    ) -> None:
        """Wrap an open PostgreSQL DB-API connection or ``psycopg_pool`` pool.

        Args:
            conn_or_pool: Open DB-API 2.0 connection or pool exposing ``.connection()``.
            namespace: Logical repository partition identifier within shared tables.
            owns_connection: Whether :meth:`close` closes *conn_or_pool*.
            create_schema: When ``True``, execute idempotent PostgreSQL DDL immediately.
            dsn: Optional DSN used to derive a credential-free ``cache_key_id``.
        """
        cache_token = sanitize_uri_for_cache(dsn) if dsn else None
        super().__init__(
            conn_or_pool,
            dialect=POSTGRES_DIALECT,
            namespace=namespace,
            owns_connection=owns_connection,
            create_schema=create_schema,
            cache_token=cache_token,
        )

    @classmethod
    def connect(
        cls,
        dsn: str = "",
        *,
        namespace: str = "default",
        conn: Any = None,
        owns_connection: bool = True,
        create_schema: bool = True,
        **connect_kwargs: Any,
    ) -> PostgresLedgerBackend:
        """Open or wrap a PostgreSQL connection using lazy ``psycopg`` import.

        Args:
            dsn: PostgreSQL connection URI or libpq conninfo string.
            namespace: Logical repository partition identifier.
            conn: Optional pre-opened DB-API connection or pool (skips ``psycopg.connect``).
            owns_connection: Whether :meth:`close` closes the underlying connection/pool.
            create_schema: When ``True``, create KVCS tables and indexes if missing.
            **connect_kwargs: Additional keyword arguments passed to ``psycopg.connect``.

        Returns:
            Configured :class:`PostgresLedgerBackend`.
        """
        explicit_ns = None if namespace == "default" else validate_namespace(namespace)
        cleaned_dsn, resolved_ns = extract_namespace_from_uri(dsn, explicit_ns)
        driver_kwargs = dict(connect_kwargs)
        driver_kwargs.pop("busy_timeout_ms", None)
        driver_kwargs.pop("check_same_thread", None)

        if conn is not None:
            return cls(
                conn,
                namespace=resolved_ns,
                owns_connection=owns_connection,
                create_schema=create_schema,
                dsn=cleaned_dsn or None,
            )

        from kvcs_core.backends import require_optional_dependency

        psycopg = require_optional_dependency("psycopg", "postgres")
        opened = psycopg.connect(cleaned_dsn, **driver_kwargs)
        try:
            return cls(
                opened,
                namespace=resolved_ns,
                owns_connection=owns_connection,
                create_schema=create_schema,
                dsn=cleaned_dsn or None,
            )
        except Exception:
            if owns_connection:
                opened.close()
            raise


__all__ = ["POSTGRES_DIALECT", "POSTGRES_SCHEMA_STATEMENTS", "PostgresLedgerBackend"]
