# SPDX-License-Identifier: Apache-2.0
"""SQLite DDL schema and connection initializer for KVCS repositories."""

from __future__ import annotations

import sqlite3
from pathlib import Path

KVCS_SCHEMA_VERSION = "0.4.0-lifecycle"

SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS repo_meta (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS commits (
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

CREATE TABLE IF NOT EXISTS commit_parents (
    commit_id    TEXT NOT NULL REFERENCES commits(commit_id),
    parent_id    TEXT NOT NULL REFERENCES commits(commit_id),
    parent_order INTEGER NOT NULL,
    PRIMARY KEY (commit_id, parent_order)
);

CREATE TABLE IF NOT EXISTS commit_ops (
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

CREATE TABLE IF NOT EXISTS scopes (
    scope_id         TEXT PRIMARY KEY,
    scope_kind       TEXT NOT NULL,
    parent_scope_id  TEXT REFERENCES scopes(scope_id),
    opened_commit_id TEXT NOT NULL REFERENCES commits(commit_id),
    status           TEXT NOT NULL,
    label            TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS mentions (
    mention_id           TEXT PRIMARY KEY,
    scope_id             TEXT NOT NULL REFERENCES scopes(scope_id),
    source_span_json     TEXT NOT NULL,
    surface              TEXT NOT NULL,
    mention_kind         TEXT NOT NULL,
    introduced_commit_id TEXT NOT NULL REFERENCES commits(commit_id)
);

CREATE TABLE IF NOT EXISTS mention_bindings (
    binding_id     TEXT PRIMARY KEY,
    mention_id     TEXT NOT NULL REFERENCES mentions(mention_id),
    entity_id      TEXT,
    commit_id      TEXT NOT NULL REFERENCES commits(commit_id),
    binding_status TEXT NOT NULL,
    UNIQUE (mention_id, commit_id)
);

CREATE TABLE IF NOT EXISTS justifications (
    justification_id TEXT PRIMARY KEY,
    derived_op_id    TEXT NOT NULL REFERENCES commit_ops(op_id),
    premise_kind     TEXT NOT NULL,
    premise_id       TEXT NOT NULL,
    relation         TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS refs (
    ref_name  TEXT PRIMARY KEY,
    ref_kind  TEXT NOT NULL,
    commit_id TEXT NOT NULL REFERENCES commits(commit_id)
);

CREATE TABLE IF NOT EXISTS materialized_checkpoints (
    commit_id       TEXT PRIMARY KEY REFERENCES commits(commit_id),
    state_hash      TEXT NOT NULL,
    schema_version  TEXT NOT NULL,
    entity_count    INTEGER NOT NULL,
    assertion_count INTEGER NOT NULL,
    state_blob_zstd BLOB NOT NULL
);

CREATE TABLE IF NOT EXISTS staging_index (
    stage_slot        TEXT PRIMARY KEY,
    base_commit_id    TEXT NOT NULL,
    proposed_ops_json TEXT NOT NULL,
    validation_status TEXT NOT NULL,
    rejection_json    TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS bridge_commits (
    bridge_id         TEXT PRIMARY KEY,
    required_chapters TEXT NOT NULL,
    ops_json          TEXT NOT NULL,
    message           TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS tombstones (
    row_kind          TEXT NOT NULL,
    row_id            TEXT NOT NULL,
    deleted_commit_id TEXT NOT NULL REFERENCES commits(commit_id),
    reason            TEXT,
    PRIMARY KEY (row_kind, row_id)
);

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

CREATE INDEX IF NOT EXISTS idx_commits_reveal ON commits(reveal_ordinal, reveal_char_end);
CREATE INDEX IF NOT EXISTS idx_commit_ops_commit ON commit_ops(commit_id, op_order);
CREATE INDEX IF NOT EXISTS idx_commit_ops_target ON commit_ops(target_id);
CREATE INDEX IF NOT EXISTS idx_commit_ops_target_commit ON commit_ops(target_id, commit_id);
CREATE INDEX IF NOT EXISTS idx_commit_ops_kind_commit ON commit_ops(op_kind, commit_id);
CREATE INDEX IF NOT EXISTS idx_commit_ops_scope ON commit_ops(scope_id);
CREATE INDEX IF NOT EXISTS idx_bindings_mention ON mention_bindings(mention_id, commit_id);
CREATE INDEX IF NOT EXISTS idx_bindings_entity ON mention_bindings(entity_id);
CREATE INDEX IF NOT EXISTS idx_just_premise ON justifications(premise_kind, premise_id);
CREATE INDEX IF NOT EXISTS idx_just_derived ON justifications(derived_op_id);
CREATE INDEX IF NOT EXISTS idx_stage2_audit_rev ON stage2_audit(reveal_ordinal);
"""


def open_kvcs_db(
    db_path: Path | str,
    *,
    busy_timeout_ms: int = 5000,
    check_same_thread: bool = False,
) -> sqlite3.Connection:
    """Open a KVCS SQLite database with foreign keys, WAL, and busy_timeout enabled.

    Args:
        db_path: Filesystem path to the SQLite database or ``":memory:"``.
        busy_timeout_ms: SQLite ``PRAGMA busy_timeout`` in milliseconds (must be ``>= 0``).
        check_same_thread: Passed directly to :func:`sqlite3.connect` (defaults to
            ``False`` so repository connections guarded by locks can serve worker threads).

    Returns:
        Configured :class:`sqlite3.Connection` with ``sqlite3.Row`` row factory.

    Raises:
        ValueError: If *busy_timeout_ms* is not a non-negative integer.
    """
    if (
        isinstance(busy_timeout_ms, bool)
        or not isinstance(busy_timeout_ms, int)
        or busy_timeout_ms < 0
    ):
        raise ValueError(f"busy_timeout_ms must be a non-negative integer, got {busy_timeout_ms!r}")
    resolved = str(db_path)
    if resolved != ":memory:":
        Path(resolved).parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(resolved, check_same_thread=check_same_thread)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON;")
    conn.execute(f"PRAGMA busy_timeout = {busy_timeout_ms};")
    if resolved != ":memory:":
        conn.execute("PRAGMA journal_mode = WAL;")
    return conn
