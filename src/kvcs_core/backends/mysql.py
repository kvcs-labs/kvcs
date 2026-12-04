# SPDX-License-Identifier: Apache-2.0
"""MySQL 8.4 implementation of the :class:`~kvcs_core.storage.LedgerBackend` port."""

from __future__ import annotations

from typing import Any
from urllib.parse import parse_qs, unquote, urlsplit

from kvcs_core.backends._sql_common import (
    SqlDialect,
    _SqlLedgerBackendBase,
    extract_namespace_from_uri,
    sanitize_uri_for_cache,
    validate_namespace,
)

MYSQL_SCHEMA_STATEMENTS: tuple[str, ...] = (
    """
    CREATE TABLE IF NOT EXISTS repo_meta (
        namespace  VARCHAR(128) NOT NULL DEFAULT 'default',
        meta_key   VARCHAR(255) NOT NULL,
        meta_value LONGTEXT NOT NULL,
        PRIMARY KEY (namespace, meta_key)
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci
    """,
    """
    CREATE TABLE IF NOT EXISTS commits (
        namespace        VARCHAR(128) NOT NULL DEFAULT 'default',
        commit_id        VARCHAR(255) NOT NULL,
        repo_id          VARCHAR(255) NOT NULL,
        branch_name      VARCHAR(255) NOT NULL,
        primary_scope_id VARCHAR(255) NOT NULL,
        reveal_ordinal   INT NOT NULL CHECK (reveal_ordinal >= 0),
        reveal_char_end  BIGINT,
        stage            VARCHAR(64) NOT NULL,
        author_kind      VARCHAR(64) NOT NULL,
        author_id        VARCHAR(255) NOT NULL,
        message          LONGTEXT NOT NULL,
        manifest_hash    VARCHAR(128) NOT NULL,
        created_at       VARCHAR(64) NOT NULL,
        PRIMARY KEY (namespace, commit_id),
        INDEX idx_mysql_commits_reveal (namespace, reveal_ordinal, reveal_char_end)
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci
    """,
    """
    CREATE TABLE IF NOT EXISTS commit_parents (
        namespace    VARCHAR(128) NOT NULL DEFAULT 'default',
        commit_id    VARCHAR(255) NOT NULL,
        parent_id    VARCHAR(255) NOT NULL,
        parent_order INT NOT NULL,
        PRIMARY KEY (namespace, commit_id, parent_order),
        INDEX idx_mysql_commit_parents_parent (namespace, parent_id),
        FOREIGN KEY (namespace, commit_id) REFERENCES commits(namespace, commit_id),
        FOREIGN KEY (namespace, parent_id) REFERENCES commits(namespace, commit_id)
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci
    """,
    """
    CREATE TABLE IF NOT EXISTS commit_ops (
        namespace     VARCHAR(128) NOT NULL DEFAULT 'default',
        op_id         VARCHAR(255) NOT NULL,
        commit_id     VARCHAR(255) NOT NULL,
        op_order      INT NOT NULL,
        op_kind       VARCHAR(128) NOT NULL,
        scope_id      VARCHAR(255) NOT NULL,
        target_id     VARCHAR(255) NOT NULL,
        payload_json  LONGTEXT NOT NULL,
        evidence_json LONGTEXT NOT NULL,
        PRIMARY KEY (namespace, op_id),
        UNIQUE KEY uq_mysql_commit_ops_order (namespace, commit_id, op_order),
        INDEX idx_mysql_commit_ops_commit (namespace, commit_id, op_order),
        INDEX idx_mysql_commit_ops_target (namespace, target_id),
        INDEX idx_mysql_commit_ops_target_commit (namespace, target_id, commit_id),
        INDEX idx_mysql_commit_ops_kind_commit (namespace, op_kind, commit_id),
        INDEX idx_mysql_commit_ops_scope (namespace, scope_id),
        FOREIGN KEY (namespace, commit_id) REFERENCES commits(namespace, commit_id)
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci
    """,
    """
    CREATE TABLE IF NOT EXISTS scopes (
        namespace        VARCHAR(128) NOT NULL DEFAULT 'default',
        scope_id         VARCHAR(255) NOT NULL,
        scope_kind       VARCHAR(128) NOT NULL,
        parent_scope_id  VARCHAR(255),
        opened_commit_id VARCHAR(255) NOT NULL,
        status           VARCHAR(64) NOT NULL,
        label            LONGTEXT NOT NULL,
        PRIMARY KEY (namespace, scope_id),
        INDEX idx_mysql_scopes_parent (namespace, parent_scope_id),
        INDEX idx_mysql_scopes_opened (namespace, opened_commit_id),
        FOREIGN KEY (namespace, parent_scope_id) REFERENCES scopes(namespace, scope_id),
        FOREIGN KEY (namespace, opened_commit_id) REFERENCES commits(namespace, commit_id)
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci
    """,
    """
    CREATE TABLE IF NOT EXISTS mentions (
        namespace            VARCHAR(128) NOT NULL DEFAULT 'default',
        mention_id           VARCHAR(255) NOT NULL,
        scope_id             VARCHAR(255) NOT NULL,
        source_span_json     LONGTEXT NOT NULL,
        surface              LONGTEXT NOT NULL,
        mention_kind         VARCHAR(128) NOT NULL,
        introduced_commit_id VARCHAR(255) NOT NULL,
        PRIMARY KEY (namespace, mention_id),
        INDEX idx_mysql_mentions_scope (namespace, scope_id),
        INDEX idx_mysql_mentions_commit (namespace, introduced_commit_id),
        FOREIGN KEY (namespace, scope_id) REFERENCES scopes(namespace, scope_id),
        FOREIGN KEY (namespace, introduced_commit_id) REFERENCES commits(namespace, commit_id)
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci
    """,
    """
    CREATE TABLE IF NOT EXISTS mention_bindings (
        namespace      VARCHAR(128) NOT NULL DEFAULT 'default',
        binding_id     VARCHAR(255) NOT NULL,
        mention_id     VARCHAR(255) NOT NULL,
        entity_id      VARCHAR(255),
        commit_id      VARCHAR(255) NOT NULL,
        binding_status VARCHAR(64) NOT NULL,
        PRIMARY KEY (namespace, binding_id),
        UNIQUE KEY uq_mysql_bindings_mention_commit (namespace, mention_id, commit_id),
        INDEX idx_mysql_bindings_mention (namespace, mention_id, commit_id),
        INDEX idx_mysql_bindings_entity (namespace, entity_id),
        INDEX idx_mysql_bindings_commit (namespace, commit_id),
        FOREIGN KEY (namespace, mention_id) REFERENCES mentions(namespace, mention_id),
        FOREIGN KEY (namespace, commit_id) REFERENCES commits(namespace, commit_id)
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci
    """,
    """
    CREATE TABLE IF NOT EXISTS justifications (
        namespace        VARCHAR(128) NOT NULL DEFAULT 'default',
        justification_id VARCHAR(255) NOT NULL,
        derived_op_id    VARCHAR(255) NOT NULL,
        premise_kind     VARCHAR(128) NOT NULL,
        premise_id       VARCHAR(255) NOT NULL,
        relation         VARCHAR(64) NOT NULL,
        PRIMARY KEY (namespace, justification_id),
        INDEX idx_mysql_just_premise (namespace, premise_kind, premise_id),
        INDEX idx_mysql_just_derived (namespace, derived_op_id),
        FOREIGN KEY (namespace, derived_op_id) REFERENCES commit_ops(namespace, op_id)
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci
    """,
    """
    CREATE TABLE IF NOT EXISTS refs (
        namespace VARCHAR(128) NOT NULL DEFAULT 'default',
        ref_name  VARCHAR(255) NOT NULL,
        ref_kind  VARCHAR(64) NOT NULL,
        commit_id VARCHAR(255) NOT NULL,
        PRIMARY KEY (namespace, ref_name),
        INDEX idx_mysql_refs_commit (namespace, commit_id),
        FOREIGN KEY (namespace, commit_id) REFERENCES commits(namespace, commit_id)
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci
    """,
    """
    CREATE TABLE IF NOT EXISTS materialized_checkpoints (
        namespace       VARCHAR(128) NOT NULL DEFAULT 'default',
        commit_id       VARCHAR(255) NOT NULL,
        state_hash      VARCHAR(128) NOT NULL,
        schema_version  VARCHAR(64) NOT NULL,
        entity_count    INT NOT NULL,
        assertion_count INT NOT NULL,
        state_blob_zstd LONGBLOB NOT NULL,
        PRIMARY KEY (namespace, commit_id),
        FOREIGN KEY (namespace, commit_id) REFERENCES commits(namespace, commit_id)
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci
    """,
    """
    CREATE TABLE IF NOT EXISTS staging_index (
        namespace         VARCHAR(128) NOT NULL DEFAULT 'default',
        stage_slot        VARCHAR(255) NOT NULL,
        base_commit_id    VARCHAR(255) NOT NULL,
        proposed_ops_json LONGTEXT NOT NULL,
        validation_status VARCHAR(64) NOT NULL,
        rejection_json    LONGTEXT NOT NULL,
        PRIMARY KEY (namespace, stage_slot)
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci
    """,
    """
    CREATE TABLE IF NOT EXISTS bridge_commits (
        namespace         VARCHAR(128) NOT NULL DEFAULT 'default',
        bridge_id         VARCHAR(255) NOT NULL,
        required_chapters LONGTEXT NOT NULL,
        ops_json          LONGTEXT NOT NULL,
        message           LONGTEXT NOT NULL,
        PRIMARY KEY (namespace, bridge_id)
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci
    """,
    """
    CREATE TABLE IF NOT EXISTS tombstones (
        namespace         VARCHAR(128) NOT NULL DEFAULT 'default',
        row_kind          VARCHAR(128) NOT NULL,
        row_id            VARCHAR(255) NOT NULL,
        deleted_commit_id VARCHAR(255) NOT NULL,
        reason            LONGTEXT,
        PRIMARY KEY (namespace, row_kind, row_id),
        INDEX idx_mysql_tombstones_commit (namespace, deleted_commit_id),
        FOREIGN KEY (namespace, deleted_commit_id) REFERENCES commits(namespace, commit_id)
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci
    """,
    """
    CREATE TABLE IF NOT EXISTS stage2_audit (
        namespace       VARCHAR(128) NOT NULL DEFAULT 'default',
        run_id          VARCHAR(255) NOT NULL,
        reveal_ordinal  INT NOT NULL,
        tier            VARCHAR(64) NOT NULL,
        reasons_json    LONGTEXT NOT NULL,
        tool_calls      INT NOT NULL,
        bytes_used      BIGINT NOT NULL,
        proposed_count  INT NOT NULL,
        committed_count INT NOT NULL,
        rejected_count  INT NOT NULL,
        commit_id       VARCHAR(255),
        outcome         VARCHAR(64) NOT NULL,
        rejections_json LONGTEXT NOT NULL,
        created_at      VARCHAR(64) NOT NULL,
        PRIMARY KEY (namespace, run_id),
        INDEX idx_mysql_stage2_audit_rev (namespace, reveal_ordinal)
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci
    """,
    """
    CREATE TABLE IF NOT EXISTS stage2_tool_trace (
        namespace       VARCHAR(128) NOT NULL DEFAULT 'default',
        run_id          VARCHAR(255) NOT NULL,
        call_index      INT NOT NULL,
        tool            VARCHAR(255) NOT NULL,
        args_json       LONGTEXT NOT NULL,
        response_sha256 VARCHAR(128) NOT NULL,
        bytes_used      BIGINT NOT NULL,
        truncated       INT NOT NULL,
        latency_ms      DOUBLE NOT NULL,
        PRIMARY KEY (namespace, run_id, call_index),
        FOREIGN KEY (namespace, run_id) REFERENCES stage2_audit(namespace, run_id)
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci
    """,
)

MYSQL_DIALECT = SqlDialect(
    backend_kind="mysql",
    schema_statements=tuple(stmt.strip() for stmt in MYSQL_SCHEMA_STATEMENTS),
    upsert_meta_sql=(
        "INSERT INTO repo_meta(namespace, meta_key, meta_value) VALUES (%s, %s, %s) AS new_row "
        "ON DUPLICATE KEY UPDATE meta_value = new_row.meta_value"
    ),
    upsert_ref_sql=(
        "INSERT INTO refs(namespace, ref_name, ref_kind, commit_id) "
        "VALUES (%s, %s, %s, %s) AS new_row "
        "ON DUPLICATE KEY UPDATE ref_kind = new_row.ref_kind, commit_id = new_row.commit_id"
    ),
    insert_scope_ignore_sql=(
        "INSERT IGNORE INTO scopes("
        "namespace, scope_id, scope_kind, parent_scope_id, opened_commit_id, status, label"
        ") VALUES (%s, %s, %s, %s, %s, %s, %s)"
    ),
    insert_mention_ignore_sql=(
        "INSERT IGNORE INTO mentions("
        "namespace, mention_id, scope_id, source_span_json, surface, mention_kind, "
        "introduced_commit_id"
        ") VALUES (%s, %s, %s, %s, %s, %s, %s)"
    ),
    insert_binding_ignore_sql=(
        "INSERT IGNORE INTO mention_bindings("
        "namespace, binding_id, mention_id, entity_id, commit_id, binding_status"
        ") VALUES (%s, %s, %s, %s, %s, %s)"
    ),
    upsert_binding_sql=(
        "INSERT INTO mention_bindings("
        "namespace, binding_id, mention_id, entity_id, commit_id, binding_status"
        ") VALUES (%s, %s, %s, %s, %s, %s) AS new_row "
        "ON DUPLICATE KEY UPDATE "
        "binding_id = new_row.binding_id, entity_id = new_row.entity_id, "
        "binding_status = new_row.binding_status"
    ),
    upsert_staging_sql=(
        "INSERT INTO staging_index("
        "namespace, stage_slot, base_commit_id, proposed_ops_json, validation_status, "
        "rejection_json"
        ") VALUES (%s, %s, %s, %s, %s, %s) AS new_row "
        "ON DUPLICATE KEY UPDATE "
        "base_commit_id = new_row.base_commit_id, "
        "proposed_ops_json = new_row.proposed_ops_json, "
        "validation_status = new_row.validation_status, "
        "rejection_json = new_row.rejection_json"
    ),
    upsert_bridge_sql=(
        "INSERT INTO bridge_commits(namespace, bridge_id, required_chapters, ops_json, message) "
        "VALUES (%s, %s, %s, %s, %s) AS new_row "
        "ON DUPLICATE KEY UPDATE "
        "required_chapters = new_row.required_chapters, ops_json = new_row.ops_json, "
        "message = new_row.message"
    ),
    upsert_stage2_audit_sql=(
        "INSERT INTO stage2_audit("
        "namespace, run_id, reveal_ordinal, tier, reasons_json, tool_calls, bytes_used, "
        "proposed_count, committed_count, rejected_count, commit_id, outcome, "
        "rejections_json, created_at"
        ") VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s) AS new_row "
        "ON DUPLICATE KEY UPDATE "
        "reveal_ordinal = new_row.reveal_ordinal, tier = new_row.tier, "
        "reasons_json = new_row.reasons_json, tool_calls = new_row.tool_calls, "
        "bytes_used = new_row.bytes_used, proposed_count = new_row.proposed_count, "
        "committed_count = new_row.committed_count, rejected_count = new_row.rejected_count, "
        "commit_id = new_row.commit_id, outcome = new_row.outcome, "
        "rejections_json = new_row.rejections_json, created_at = new_row.created_at"
    ),
    upsert_stage2_trace_sql=(
        "INSERT INTO stage2_tool_trace("
        "namespace, run_id, call_index, tool, args_json, response_sha256, bytes_used, "
        "truncated, latency_ms"
        ") VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s) AS new_row "
        "ON DUPLICATE KEY UPDATE "
        "tool = new_row.tool, args_json = new_row.args_json, "
        "response_sha256 = new_row.response_sha256, bytes_used = new_row.bytes_used, "
        "truncated = new_row.truncated, latency_ms = new_row.latency_ms"
    ),
    upsert_checkpoint_sql=(
        "INSERT INTO materialized_checkpoints("
        "namespace, commit_id, state_hash, schema_version, entity_count, assertion_count, "
        "state_blob_zstd"
        ") VALUES (%s, %s, %s, %s, %s, %s, %s) AS new_row "
        "ON DUPLICATE KEY UPDATE "
        "state_hash = new_row.state_hash, schema_version = new_row.schema_version, "
        "entity_count = new_row.entity_count, assertion_count = new_row.assertion_count, "
        "state_blob_zstd = new_row.state_blob_zstd"
    ),
)


def parse_mysql_dsn(dsn: str, connect_kwargs: dict[str, Any] | None = None) -> dict[str, Any]:
    """Parse a ``mysql://`` URI and merge explicit ``pymysql.connect`` keyword arguments.

    Args:
        dsn: MySQL connection URI (or empty string when connection parameters are passed via
            *connect_kwargs*).
        connect_kwargs: Optional overrides passed directly to ``pymysql.connect``.

    Returns:
        Dictionary of keyword arguments suitable for ``pymysql.connect(**kwargs)``.

    Raises:
        ValueError: If *dsn* uses an unexpected URI scheme.
    """
    params = dict(connect_kwargs or {})
    params.pop("busy_timeout_ms", None)
    params.pop("check_same_thread", None)

    if dsn:
        parts = urlsplit(dsn)
        if parts.scheme and parts.scheme.lower() != "mysql":
            raise ValueError(f"Expected mysql:// URI, got scheme {parts.scheme!r}")
        if parts.hostname and "host" not in params:
            params["host"] = parts.hostname
        if parts.port is not None and "port" not in params:
            params["port"] = parts.port
        if parts.username is not None and "user" not in params:
            params["user"] = unquote(parts.username)
        if parts.password is not None and "password" not in params:
            params["password"] = unquote(parts.password)
        db_name = unquote(parts.path.lstrip("/"))
        if db_name and "database" not in params and "db" not in params:
            params["database"] = db_name

        qs = parse_qs(parts.query, keep_blank_values=False)
        for int_key in ("connect_timeout", "read_timeout", "write_timeout"):
            if int_key in qs and int_key not in params:
                params[int_key] = int(qs[int_key][-1])
        for str_key in ("charset", "unix_socket"):
            if str_key in qs and str_key not in params:
                params[str_key] = qs[str_key][-1]

    params.setdefault("charset", "utf8mb4")
    return params


class MySqlLedgerBackend(_SqlLedgerBackendBase):
    """MySQL 8.4 InnoDB :class:`~kvcs_core.storage.LedgerBackend` with namespace isolation."""

    def __init__(
        self,
        conn_or_pool: Any,
        *,
        namespace: str = "default",
        owns_connection: bool = False,
        create_schema: bool = False,
        dsn: str | None = None,
    ) -> None:
        """Wrap an open MySQL DB-API connection or pool.

        Args:
            conn_or_pool: Open DB-API 2.0 connection (e.g. ``pymysql.Connection``).
            namespace: Logical repository partition identifier within shared tables.
            owns_connection: Whether :meth:`close` closes *conn_or_pool*.
            create_schema: When ``True``, execute idempotent MySQL InnoDB DDL immediately.
            dsn: Optional DSN used to derive a credential-free ``cache_key_id``.
        """
        cache_token = sanitize_uri_for_cache(dsn) if dsn else None
        super().__init__(
            conn_or_pool,
            dialect=MYSQL_DIALECT,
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
    ) -> MySqlLedgerBackend:
        """Open or wrap a MySQL connection using lazy ``pymysql`` import.

        Args:
            dsn: ``mysql://user:password@host:port/database`` URI or empty string when using kwargs.
            namespace: Logical repository partition identifier.
            conn: Optional pre-opened DB-API connection (skips ``pymysql.connect``).
            owns_connection: Whether :meth:`close` closes the underlying connection.
            create_schema: When ``True``, create KVCS tables and indexes if missing.
            **connect_kwargs: Additional keyword arguments passed to ``pymysql.connect``.

        Returns:
            Configured :class:`MySqlLedgerBackend`.
        """
        explicit_ns = None if namespace == "default" else validate_namespace(namespace)
        cleaned_dsn, resolved_ns = extract_namespace_from_uri(dsn, explicit_ns)

        if conn is not None:
            return cls(
                conn,
                namespace=resolved_ns,
                owns_connection=owns_connection,
                create_schema=create_schema,
                dsn=cleaned_dsn or None,
            )

        from kvcs_core.backends import require_optional_dependency

        pymysql = require_optional_dependency("pymysql", "mysql")
        mysql_kwargs = parse_mysql_dsn(cleaned_dsn, connect_kwargs)
        opened = pymysql.connect(**mysql_kwargs)
        cache_hint = cleaned_dsn or (
            f"mysql://{mysql_kwargs.get('host', 'localhost')}:"
            f"{mysql_kwargs.get('port', 3306)}/"
            f"{mysql_kwargs.get('database', mysql_kwargs.get('db', ''))}"
        )
        try:
            return cls(
                opened,
                namespace=resolved_ns,
                owns_connection=owns_connection,
                create_schema=create_schema,
                dsn=cache_hint,
            )
        except Exception:
            if owns_connection:
                opened.close()
            raise


__all__ = ["MYSQL_DIALECT", "MYSQL_SCHEMA_STATEMENTS", "MySqlLedgerBackend", "parse_mysql_dsn"]
