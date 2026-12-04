# SPDX-License-Identifier: Apache-2.0
"""SQLite implementation of the :class:`~kvcs_core.storage.LedgerBackend` port."""

from __future__ import annotations

import json
import sqlite3
from collections.abc import Mapping, Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from kvcs_core.ids import canonical_json, new_ulid
from kvcs_core.models import (
    AuthorKind,
    CommitRecord,
    CommitStage,
    OpKind,
)
from kvcs_core.schema import SCHEMA_SQL, open_kvcs_db
from kvcs_core.storage import (
    CommitConflictError,
    InMemoryLedgerBackend,
    _build_justifications_for_op,
    _collect_ancestor_chain_from_maps,
    compute_manifest_hash,
)


def _utc_now_iso() -> str:
    return datetime.now(UTC).isoformat()


def _placeholders(count: int) -> str:
    return ", ".join("?" for _ in range(count))


def _row_to_commit_dict(row: sqlite3.Row) -> dict[str, Any]:
    return {
        "commit_id": str(row["commit_id"]),
        "repo_id": str(row["repo_id"]),
        "branch_name": str(row["branch_name"]),
        "primary_scope_id": str(row["primary_scope_id"]),
        "reveal_ordinal": int(row["reveal_ordinal"]),
        "reveal_char_end": row["reveal_char_end"],
        "stage": str(row["stage"]),
        "author_kind": str(row["author_kind"]),
        "author_id": str(row["author_id"]),
        "message": str(row["message"]),
        "manifest_hash": str(row["manifest_hash"]),
        "created_at": str(row["created_at"]),
    }


def _row_to_op_dict(row: sqlite3.Row) -> dict[str, Any]:
    return {
        "op_id": str(row["op_id"]),
        "commit_id": str(row["commit_id"]),
        "op_order": int(row["op_order"]),
        "op_kind": str(row["op_kind"]),
        "scope_id": str(row["scope_id"]),
        "target_id": str(row["target_id"]),
        "payload": json.loads(str(row["payload_json"])),
        "evidence": json.loads(str(row["evidence_json"])),
    }


class SqliteLedgerBackend:
    """SQLite-backed :class:`~kvcs_core.storage.LedgerBackend` preserving ``.conn``."""

    def __init__(
        self,
        conn: sqlite3.Connection,
        db_path: Path | str = ":memory:",
        *,
        owns_connection: bool = True,
    ) -> None:
        """Wrap an open :class:`sqlite3.Connection` as a :class:`LedgerBackend`.

        Args:
            conn: Open SQLite connection configured with ``sqlite3.Row`` row factory.
            db_path: Filesystem path or ``":memory:"``.
            owns_connection: Whether :meth:`close` should close *conn*.
        """
        if conn.row_factory is None:
            conn.row_factory = sqlite3.Row
        self.conn = conn
        self.owns_connection = owns_connection
        self.db_path = Path(db_path) if str(db_path) != ":memory:" else Path(":memory:")

    @classmethod
    def open_path(
        cls,
        db_path: Path | str,
        *,
        busy_timeout_ms: int = 5000,
        check_same_thread: bool = False,
        create_schema: bool = False,
    ) -> SqliteLedgerBackend:
        """Open a SQLite database path and return a :class:`SqliteLedgerBackend`."""
        conn = open_kvcs_db(
            db_path,
            busy_timeout_ms=busy_timeout_ms,
            check_same_thread=check_same_thread,
        )
        if create_schema:
            conn.executescript(SCHEMA_SQL)
        return cls(conn, db_path=db_path, owns_connection=True)

    @property
    def backend_kind(self) -> str:
        """Return ``'sqlite'``."""
        return "sqlite"

    @property
    def cache_key_id(self) -> str:
        """Return a stable cache token combining SQLite file path or connection ID."""
        db_rows = self.conn.execute("PRAGMA database_list").fetchall()
        db_file = str(db_rows[0]["file"]) if db_rows else ""
        if db_file:
            return f"sqlite:{db_file}"
        return f"sqlite:conn:{id(self.conn)}"

    def get_meta(self) -> dict[str, str]:
        """Return repository metadata mapping from ``repo_meta``."""
        rows = self.conn.execute("SELECT key, value FROM repo_meta").fetchall()
        return {str(r["key"]): str(r["value"]) for r in rows}

    def set_meta(self, key: str, value: str) -> None:
        """Insert or update a ``repo_meta`` entry."""
        with self.conn:
            self.conn.execute(
                "INSERT OR REPLACE INTO repo_meta(key, value) VALUES (?, ?)",
                (str(key), str(value)),
            )

    def get_ref(self, ref_name: str) -> str | None:
        """Return the commit ID bound to *ref_name*, or ``None`` if missing."""
        row = self.conn.execute(
            "SELECT commit_id FROM refs WHERE ref_name = ?",
            (ref_name,),
        ).fetchone()
        return str(row["commit_id"]) if row is not None else None

    def set_ref(self, ref_name: str, ref_kind: str, commit_id: str) -> None:
        """Create or replace a ref entry in ``refs``."""
        with self.conn:
            self.conn.execute(
                "INSERT OR REPLACE INTO refs(ref_name, ref_kind, commit_id) VALUES (?, ?, ?)",
                (str(ref_name), str(ref_kind), str(commit_id)),
            )

    def list_refs(self) -> list[dict[str, str]]:
        """List all refs ordered by ``ref_name``."""
        rows = self.conn.execute(
            "SELECT ref_name, ref_kind, commit_id FROM refs ORDER BY ref_name"
        ).fetchall()
        return [
            {
                "ref_name": str(r["ref_name"]),
                "ref_kind": str(r["ref_kind"]),
                "commit_id": str(r["commit_id"]),
            }
            for r in rows
        ]

    def resolve_revision(self, rev: str) -> str:
        """Resolve a ref name, branch/tag short name, or commit ID to a commit_id."""
        for ref_name in (rev, f"refs/heads/{rev}", f"refs/tags/{rev}"):
            row = self.conn.execute(
                "SELECT commit_id FROM refs WHERE ref_name = ?",
                (ref_name,),
            ).fetchone()
            if row is not None:
                return str(row["commit_id"])
        row = self.conn.execute(
            "SELECT commit_id FROM commits WHERE commit_id = ?",
            (rev,),
        ).fetchone()
        if row is not None:
            return str(row["commit_id"])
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
        existing = self.conn.execute("SELECT key FROM repo_meta WHERE key = 'repo_id'").fetchone()
        if existing is not None:
            raise ValueError(f"KVCS repository already initialized at {self.db_path}")

        with self.conn:
            self.conn.executemany(
                "INSERT INTO repo_meta(key, value) VALUES (?, ?)",
                [(str(k), str(v)) for k, v in meta.items()],
            )
            self.conn.execute(
                """
                INSERT INTO commits(
                    commit_id, repo_id, branch_name, primary_scope_id, reveal_ordinal,
                    reveal_char_end, stage, author_kind, author_id, message, manifest_hash,
                    created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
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
            self.conn.execute(
                """
                INSERT INTO scopes(
                    scope_id, scope_kind, parent_scope_id, opened_commit_id, status, label
                ) VALUES (?, ?, ?, ?, ?, ?)
                """,
                (
                    str(default_scope["scope_id"]),
                    str(default_scope["scope_kind"]),
                    default_scope.get("parent_scope_id"),
                    str(default_scope["opened_commit_id"]),
                    str(default_scope["status"]),
                    str(default_scope["label"]),
                ),
            )
            self.conn.executemany(
                "INSERT INTO refs(ref_name, ref_kind, commit_id) VALUES (?, ?, ?)",
                [(str(rn), str(rk), str(cid)) for rn, rk, cid in initial_refs],
            )

    def get_commit(self, commit_id: str) -> CommitRecord:
        """Load a :class:`CommitRecord` by exact *commit_id*."""
        row = self.conn.execute(
            "SELECT * FROM commits WHERE commit_id = ?",
            (commit_id,),
        ).fetchone()
        if row is None:
            raise ValueError(f"Commit not found: {commit_id}")
        parents = tuple(
            str(r["parent_id"])
            for r in self.conn.execute(
                "SELECT parent_id FROM commit_parents WHERE commit_id = ? ORDER BY parent_order",
                (commit_id,),
            ).fetchall()
        )
        op_count = int(
            self.conn.execute(
                "SELECT COUNT(*) FROM commit_ops WHERE commit_id = ?",
                (commit_id,),
            ).fetchone()[0]
        )
        return CommitRecord(
            commit_id=str(row["commit_id"]),
            repo_id=str(row["repo_id"]),
            branch_name=str(row["branch_name"]),
            primary_scope_id=str(row["primary_scope_id"]),
            reveal_ordinal=int(row["reveal_ordinal"]),
            reveal_char_end=row["reveal_char_end"],
            stage=CommitStage(str(row["stage"])),
            author_kind=AuthorKind(str(row["author_kind"])),
            author_id=str(row["author_id"]),
            message=str(row["message"]),
            manifest_hash=str(row["manifest_hash"]),
            created_at=str(row["created_at"]),
            parent_ids=parents,
            op_count=op_count,
        )

    def get_commit_dict(self, commit_id: str) -> dict[str, Any] | None:
        """Load raw commit fields as a dictionary, or ``None`` if absent."""
        row = self.conn.execute(
            "SELECT * FROM commits WHERE commit_id = ?",
            (commit_id,),
        ).fetchone()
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
        for crow in chain:
            r_ord = int(crow["reveal_ordinal"])
            if max_reveal_ordinal is not None and r_ord > max_reveal_ordinal:
                continue
            if scope_id is not None and str(crow["primary_scope_id"]) != scope_id:
                continue
            records.append(self.get_commit(str(crow["commit_id"])))
        return records

    def collect_ancestor_chain(self, tip_commit_id: str) -> list[dict[str, Any]]:
        """Return ancestor commit dictionaries from root to *tip_commit_id*."""
        visited: set[str] = set()
        parents_map: dict[str, list[str]] = {}
        commits_map: dict[str, dict[str, Any]] = {}
        stack = [tip_commit_id]
        while stack:
            cid = stack.pop()
            if cid in visited:
                continue
            visited.add(cid)
            crow = self.conn.execute(
                "SELECT * FROM commits WHERE commit_id = ?",
                (cid,),
            ).fetchone()
            if crow is None:
                raise ValueError(f"Missing commit in DAG: {cid}")
            commits_map[cid] = _row_to_commit_dict(crow)
            prows = self.conn.execute(
                "SELECT parent_id FROM commit_parents WHERE commit_id = ? "
                "ORDER BY parent_order ASC",
                (cid,),
            ).fetchall()
            plist = [str(r["parent_id"]) for r in prows]
            parents_map[cid] = plist
            for pid in plist:
                if pid not in visited:
                    stack.append(pid)
        return _collect_ancestor_chain_from_maps(commits_map, parents_map, tip_commit_id)

    def list_commit_parents(self, commit_id: str | None = None) -> list[tuple[str, str, int]]:
        """Return ``(commit_id, parent_id, parent_order)`` edges ordered by ``parent_order``."""
        if commit_id is not None:
            rows = self.conn.execute(
                "SELECT commit_id, parent_id, parent_order FROM commit_parents "
                "WHERE commit_id = ? ORDER BY parent_order ASC",
                (commit_id,),
            ).fetchall()
        else:
            rows = self.conn.execute(
                "SELECT commit_id, parent_id, parent_order FROM commit_parents "
                "ORDER BY parent_order ASC"
            ).fetchall()
        return [(str(r["commit_id"]), str(r["parent_id"]), int(r["parent_order"])) for r in rows]

    def list_distinct_reveal_ordinals(self) -> list[int]:
        """Return sorted distinct ``reveal_ordinal`` integers across commits."""
        rows = self.conn.execute(
            "SELECT DISTINCT reveal_ordinal FROM commits ORDER BY reveal_ordinal ASC"
        ).fetchall()
        return [int(r["reveal_ordinal"]) for r in rows]

    def list_all_commits(self) -> list[dict[str, Any]]:
        """Return all commits stored in SQLite."""
        rows = self.conn.execute("SELECT * FROM commits").fetchall()
        return [_row_to_commit_dict(r) for r in rows]

    def get_op(self, op_id: str) -> dict[str, Any] | None:
        """Load a parsed operation dictionary by exact *op_id*."""
        row = self.conn.execute(
            "SELECT * FROM commit_ops WHERE op_id = ?",
            (op_id,),
        ).fetchone()
        return _row_to_op_dict(row) if row is not None else None

    def list_commit_ops(
        self,
        *,
        commit_id: str | None = None,
        op_kind: str | Sequence[str] | None = None,
        target_ids: Sequence[str] | None = None,
    ) -> list[dict[str, Any]]:
        """Query ``commit_ops`` with optional commit, kind, and target filters."""
        clauses: list[str] = []
        params: list[Any] = []
        if commit_id is not None:
            clauses.append("commit_id = ?")
            params.append(commit_id)
        if isinstance(op_kind, str):
            clauses.append("op_kind = ?")
            params.append(op_kind)
        elif op_kind is not None:
            kinds = [str(k) for k in op_kind]
            if not kinds:
                return []
            clauses.append(f"op_kind IN ({_placeholders(len(kinds))})")
            params.extend(kinds)

        where_prefix = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        if target_ids is None:
            rows = self.conn.execute(
                f"SELECT * FROM commit_ops {where_prefix} ORDER BY op_order ASC",
                tuple(params),
            ).fetchall()
            return [_row_to_op_dict(r) for r in rows]

        targets = [str(t) for t in target_ids]
        if not targets:
            return []
        collected: list[dict[str, Any]] = []
        for start in range(0, len(targets), 200):
            chunk = targets[start : start + 200]
            t_clause = f"target_id IN ({_placeholders(len(chunk))})"
            full_clauses = [*clauses, t_clause]
            rows = self.conn.execute(
                f"SELECT * FROM commit_ops WHERE {' AND '.join(full_clauses)} "
                "ORDER BY op_order ASC",
                tuple([*params, *chunk]),
            ).fetchall()
            collected.extend(_row_to_op_dict(r) for r in rows)
        return collected

    def get_commit_max_op_char_end(self, commit_id: str) -> int | None:
        """Return maximum ``evidence.char_end`` across ops in *commit_id*, or ``None``."""
        rows = self.conn.execute(
            "SELECT evidence_json FROM commit_ops WHERE commit_id = ?",
            (commit_id,),
        ).fetchall()
        max_end: int | None = None
        for row in rows:
            try:
                ev = json.loads(str(row["evidence_json"]))
            except json.JSONDecodeError:
                continue
            if isinstance(ev, Mapping) and ev.get("char_end") is not None:
                val = int(ev["char_end"])
                if max_end is None or val > max_end:
                    max_end = val
        return max_end

    def read_staging(self, slot: str) -> dict[str, Any] | None:
        """Read staged batch state for *slot*, or ``None`` if absent."""
        row = self.conn.execute(
            "SELECT * FROM staging_index WHERE stage_slot = ?",
            (slot,),
        ).fetchone()
        if row is None:
            return None
        return {
            "stage_slot": str(row["stage_slot"]),
            "base_commit_id": str(row["base_commit_id"]),
            "proposed_ops": json.loads(str(row["proposed_ops_json"])),
            "validation_status": str(row["validation_status"]),
            "rejections": json.loads(str(row["rejection_json"])),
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
        """Persist staged ops and validation outcome in ``staging_index``."""
        with self.conn:
            self.conn.execute(
                """
                INSERT OR REPLACE INTO staging_index(
                    stage_slot, base_commit_id, proposed_ops_json, validation_status, rejection_json
                ) VALUES (?, ?, ?, ?, ?)
                """,
                (
                    str(slot),
                    str(base_commit_id),
                    canonical_json(list(proposed_ops)),
                    str(validation_status),
                    canonical_json(list(rejections)),
                ),
            )

    def delete_staging(self, slot: str) -> None:
        """Delete staging slot *slot*."""
        with self.conn:
            self.conn.execute("DELETE FROM staging_index WHERE stage_slot = ?", (slot,))

    def list_scopes(self) -> list[dict[str, Any]]:
        """List registered scopes ordered by ``(opened_commit_id, scope_id)``."""
        rows = self.conn.execute(
            "SELECT * FROM scopes ORDER BY opened_commit_id ASC, scope_id ASC"
        ).fetchall()
        return [dict(r) for r in rows]

    def get_scope(self, scope_id: str) -> dict[str, Any] | None:
        """Load a single scope dictionary by *scope_id*."""
        row = self.conn.execute(
            "SELECT * FROM scopes WHERE scope_id = ?",
            (scope_id,),
        ).fetchone()
        return dict(row) if row is not None else None

    def list_mentions(self) -> list[dict[str, Any]]:
        """List all persisted mentions with parsed ``source_span``."""
        rows = self.conn.execute("SELECT * FROM mentions").fetchall()
        return [
            {
                "mention_id": str(r["mention_id"]),
                "scope_id": str(r["scope_id"]),
                "source_span": json.loads(str(r["source_span_json"])),
                "surface": str(r["surface"]),
                "mention_kind": str(r["mention_kind"]),
                "introduced_commit_id": str(r["introduced_commit_id"]),
            }
            for r in rows
        ]

    def list_mention_bindings(
        self,
        *,
        mention_id: str | None = None,
        entity_ids: Sequence[str] | None = None,
    ) -> list[dict[str, Any]]:
        """List mention bindings filtered by *mention_id* or *entity_ids*."""
        if mention_id is not None:
            rows = self.conn.execute(
                "SELECT * FROM mention_bindings WHERE mention_id = ?",
                (mention_id,),
            ).fetchall()
            return [dict(r) for r in rows]
        if entity_ids is not None:
            eids = sorted({str(e) for e in entity_ids})
            if not eids:
                return []
            out: list[dict[str, Any]] = []
            for start in range(0, len(eids), 200):
                chunk = eids[start : start + 200]
                rows = self.conn.execute(
                    "SELECT * FROM mention_bindings "
                    f"WHERE entity_id IN ({_placeholders(len(chunk))})",
                    tuple(chunk),
                ).fetchall()
                out.extend(dict(r) for r in rows)
            return out
        rows = self.conn.execute("SELECT * FROM mention_bindings").fetchall()
        return [dict(r) for r in rows]

    def list_justifications(
        self,
        *,
        premise_kind: str | None = None,
        premise_id: str | None = None,
    ) -> list[dict[str, Any]]:
        """List TMS justification edges with optional premise filters."""
        clauses: list[str] = []
        params: list[Any] = []
        if premise_kind is not None:
            clauses.append("premise_kind = ?")
            params.append(premise_kind)
        if premise_id is not None:
            clauses.append("premise_id = ?")
            params.append(premise_id)
        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        rows = self.conn.execute(
            f"SELECT justification_id, derived_op_id, premise_kind, premise_id, relation "
            f"FROM justifications {where_sql}",
            tuple(params),
        ).fetchall()
        return [
            {
                "justification_id": str(r["justification_id"]),
                "derived_op_id": str(r["derived_op_id"]),
                "premise_kind": str(r["premise_kind"]),
                "premise_id": str(r["premise_id"]),
                "relation": str(r["relation"]),
            }
            for r in rows
        ]

    def has_incoming_justifications(self, assertion_id: str) -> bool:
        """Return ``True`` when any justified assertion op targets *assertion_id*."""
        rows = self.conn.execute(
            """
            SELECT o.target_id, o.payload_json
            FROM justifications j
            JOIN commit_ops o ON j.derived_op_id = o.op_id
            WHERE o.op_kind IN (?, ?)
            """,
            (OpKind.ADD_ASSERTION, OpKind.TRANSITION_ASSERTION),
        ).fetchall()
        for row in rows:
            if str(row["target_id"]) == assertion_id:
                return True
            payload = json.loads(str(row["payload_json"]))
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
        with self.conn:
            self.conn.execute(
                """
                INSERT OR REPLACE INTO bridge_commits(
                    bridge_id, required_chapters, ops_json, message
                ) VALUES (?, ?, ?, ?)
                """,
                (
                    str(bridge_id),
                    canonical_json(sorted(set(str(c) for c in required_chapters))),
                    canonical_json([dict(op) for op in ops]),
                    str(message),
                ),
            )

    def list_bridge_commits(self) -> list[dict[str, Any]]:
        """List all registered bridge commits ordered by ``bridge_id``."""
        rows = self.conn.execute(
            "SELECT bridge_id, required_chapters, ops_json, message FROM bridge_commits "
            "ORDER BY bridge_id ASC"
        ).fetchall()
        return [
            {
                "bridge_id": str(r["bridge_id"]),
                "required_chapters": list(json.loads(str(r["required_chapters"]))),
                "ops": list(json.loads(str(r["ops_json"]))),
                "message": str(r["message"]),
            }
            for r in rows
        ]

    def append_stage2_audit(
        self,
        entry: Mapping[str, Any],
        tool_traces: Sequence[Mapping[str, Any]] = (),
    ) -> None:
        """Append a Stage-2 audit summary and optional tool call traces."""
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
        with self.conn:
            self.conn.execute(
                """
                INSERT OR REPLACE INTO stage2_audit(
                    run_id, reveal_ordinal, tier, reasons_json, tool_calls, bytes_used,
                    proposed_count, committed_count, rejected_count, commit_id, outcome,
                    rejections_json, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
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
                self.conn.execute(
                    """
                    INSERT OR REPLACE INTO stage2_tool_trace(
                        run_id, call_index, tool, args_json, response_sha256,
                        bytes_used, truncated, latency_ms
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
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

    def get_checkpoint(self, commit_id: str) -> dict[str, Any] | None:
        """Load a materialized checkpoint for *commit_id*, or ``None`` if absent."""
        row = self.conn.execute(
            "SELECT commit_id, state_hash, schema_version, entity_count, assertion_count, "
            "state_blob_zstd FROM materialized_checkpoints WHERE commit_id = ?",
            (commit_id,),
        ).fetchone()
        if row is None:
            return None
        return {
            "commit_id": str(row["commit_id"]),
            "state_hash": str(row["state_hash"]),
            "schema_version": str(row["schema_version"]),
            "entity_count": int(row["entity_count"]),
            "assertion_count": int(row["assertion_count"]),
            "state_blob": bytes(row["state_blob_zstd"]),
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
        """Persist or replace a compressed materialized checkpoint."""
        with self.conn:
            self.conn.execute(
                """
                INSERT OR REPLACE INTO materialized_checkpoints(
                    commit_id, state_hash, schema_version, entity_count, assertion_count,
                    state_blob_zstd
                ) VALUES (?, ?, ?, ?, ?, ?)
                """,
                (
                    str(commit_id),
                    str(state_hash),
                    str(schema_version),
                    int(entity_count),
                    int(assertion_count),
                    bytes(state_blob),
                ),
            )

    def checkpoint_stats(self) -> tuple[int, str]:
        """Return ``(checkpoint_count, max_commit_id)``."""
        row = self.conn.execute(
            "SELECT COUNT(*) AS cnt, COALESCE(MAX(commit_id), '') AS last_id "
            "FROM materialized_checkpoints"
        ).fetchone()
        return (int(row["cnt"]), str(row["last_id"])) if row is not None else (0, "")

    def fork_prefix_in_memory(
        self,
        *,
        max_reveal_ordinal: int,
        max_char_end: int | None = None,
        tip_commit_id: str | None = None,
        included_commit_ids: Sequence[str] | None = None,
    ) -> InMemoryLedgerBackend:
        """Materialize an isolated :class:`InMemoryLedgerBackend` truncated at a horizon."""
        mem = InMemoryLedgerBackend()
        mem._meta = self.get_meta()
        allowed_set = set(included_commit_ids) if included_commit_ids is not None else None

        commit_rows = self.conn.execute(
            "SELECT * FROM commits WHERE reveal_ordinal <= ? ORDER BY reveal_ordinal ASC",
            (max_reveal_ordinal,),
        ).fetchall()
        keep_ids: set[str] = set()
        for crow in commit_rows:
            cid = str(crow["commit_id"])
            if allowed_set is not None and cid not in allowed_set:
                continue
            keep_ids.add(cid)
            mem._commits[cid] = _row_to_commit_dict(crow)
            mem._commit_parents[cid] = []
            mem._commit_ops_by_commit[cid] = []

        if keep_ids:
            for prow in self.conn.execute(
                "SELECT commit_id, parent_id, parent_order FROM commit_parents "
                "ORDER BY parent_order ASC"
            ).fetchall():
                cid = str(prow["commit_id"])
                pid = str(prow["parent_id"])
                if cid in keep_ids and pid in keep_ids:
                    mem._commit_parents[cid].append(pid)

            for orow in self.conn.execute(
                "SELECT * FROM commit_ops ORDER BY op_order ASC"
            ).fetchall():
                cid = str(orow["commit_id"])
                if cid not in keep_ids:
                    continue
                op_dict = _row_to_op_dict(orow)
                if max_char_end is not None:
                    ev = op_dict["evidence"]
                    c_end = int(ev["char_end"]) if ev.get("char_end") is not None else 0
                    if c_end > max_char_end:
                        continue
                mem._commit_ops_by_id[op_dict["op_id"]] = op_dict
                mem._commit_ops_by_commit[cid].append(op_dict)

            for srow in self.conn.execute("SELECT * FROM scopes").fetchall():
                if str(srow["opened_commit_id"]) in keep_ids:
                    mem._scopes[str(srow["scope_id"])] = dict(srow)

            for mrow in self.conn.execute("SELECT * FROM mentions").fetchall():
                if str(mrow["introduced_commit_id"]) not in keep_ids:
                    continue
                span = json.loads(str(mrow["source_span_json"]))
                if max_char_end is not None:
                    c_end = int(span["char_end"]) if span.get("char_end") is not None else 0
                    if c_end > max_char_end:
                        continue
                mid = str(mrow["mention_id"])
                mem._mentions[mid] = {
                    "mention_id": mid,
                    "scope_id": str(mrow["scope_id"]),
                    "source_span": span,
                    "surface": str(mrow["surface"]),
                    "mention_kind": str(mrow["mention_kind"]),
                    "introduced_commit_id": str(mrow["introduced_commit_id"]),
                }

            for brow in self.conn.execute("SELECT * FROM mention_bindings").fetchall():
                cid = str(brow["commit_id"])
                if cid in keep_ids:
                    mem._mention_bindings[(str(brow["mention_id"]), cid)] = dict(brow)

            for jrow in self.conn.execute(
                "SELECT justification_id, derived_op_id, premise_kind, premise_id, relation "
                "FROM justifications"
            ).fetchall():
                if str(jrow["derived_op_id"]) in mem._commit_ops_by_id:
                    mem._justifications.append(
                        {
                            "justification_id": str(jrow["justification_id"]),
                            "derived_op_id": str(jrow["derived_op_id"]),
                            "premise_kind": str(jrow["premise_kind"]),
                            "premise_id": str(jrow["premise_id"]),
                            "relation": str(jrow["relation"]),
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
        """Atomically seal staged operations inside an immediate SQLite transaction."""
        started_tx = False
        if not self.conn.in_transaction:
            self.conn.execute("BEGIN IMMEDIATE")
            started_tx = True
        try:
            stage_row = self.conn.execute(
                "SELECT * FROM staging_index WHERE stage_slot = ?",
                (slot,),
            ).fetchone()
            if stage_row is None:
                raise ValueError(f"Nothing staged in slot {slot!r}; call stage_ops() first")
            if str(stage_row["validation_status"]) != "valid":
                raise ValueError(
                    f"Cannot commit rejected staging slot {slot!r}: {stage_row['rejection_json']}"
                )

            base_commit_id = str(stage_row["base_commit_id"])
            if expected_parent_commit_id is not None:
                ref_row = self.conn.execute(
                    "SELECT commit_id FROM refs WHERE ref_name = ?",
                    (f"refs/heads/{branch_name}",),
                ).fetchone()
                actual_head = str(ref_row["commit_id"]) if ref_row is not None else None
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
                p_row = self.conn.execute(
                    "SELECT reveal_ordinal, reveal_char_end FROM commits WHERE commit_id = ?",
                    (pid,),
                ).fetchone()
                if p_row is None:
                    raise ValueError(f"Unknown parent commit: {pid}")
                parent_char_end = (
                    int(p_row["reveal_char_end"]) if p_row["reveal_char_end"] is not None else None
                )
                horizon_policy.validate_commit(
                    ordinal=reveal_ordinal,
                    char_end=reveal_char_end,
                    parent_ordinal=int(p_row["reveal_ordinal"]),
                    parent_char_end=parent_char_end,
                )

            ops_raw: list[dict[str, Any]] = json.loads(str(stage_row["proposed_ops_json"]))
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

            self.conn.execute(
                """
                INSERT INTO commits(
                    commit_id, repo_id, branch_name, primary_scope_id, reveal_ordinal,
                    reveal_char_end, stage, author_kind, author_id, message, manifest_hash,
                    created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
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
                self.conn.execute(
                    "INSERT INTO commit_parents(commit_id, parent_id, parent_order) "
                    "VALUES (?, ?, ?)",
                    (commit_id, pid, idx),
                )

            for order_idx, op in enumerate(ops_raw):
                op_id = str(op["op_id"])
                op_kind = str(op["op_kind"])
                op_scope = str(op["scope_id"])
                target_id = str(op["target_id"])
                payload = dict(op["payload"])
                evidence = dict(op.get("evidence", {}))

                self.conn.execute(
                    """
                    INSERT INTO commit_ops(
                        op_id, commit_id, op_order, op_kind, scope_id, target_id,
                        payload_json, evidence_json
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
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
                    self.conn.execute(
                        """
                        INSERT OR IGNORE INTO scopes(
                            scope_id, scope_kind, parent_scope_id, opened_commit_id, status, label
                        ) VALUES (?, ?, ?, ?, ?, ?)
                        """,
                        (
                            op_scope,
                            str(payload["scope_kind"]),
                            payload.get("parent_scope_id"),
                            commit_id,
                            str(payload.get("lifecycle", "active")),
                            str(payload.get("title", payload.get("label", op_scope))),
                        ),
                    )
                elif op_kind == OpKind.CLOSE_SCOPE:
                    self.conn.execute(
                        "UPDATE scopes SET status = ? WHERE scope_id = ?",
                        (str(payload["resolution_status"]), op_scope),
                    )
                elif op_kind == OpKind.ADD_MENTION:
                    mid = str(payload.get("mention_id") or target_id)
                    self.conn.execute(
                        """
                        INSERT OR IGNORE INTO mentions(
                            mention_id, scope_id, source_span_json, surface, mention_kind,
                            introduced_commit_id
                        ) VALUES (?, ?, ?, ?, ?, ?)
                        """,
                        (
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
                    self.conn.execute(
                        """
                        INSERT OR IGNORE INTO mention_bindings(
                            binding_id, mention_id, entity_id, commit_id, binding_status
                        ) VALUES (?, ?, ?, ?, ?)
                        """,
                        (new_ulid(), mid, eid, commit_id, bstatus),
                    )
                elif op_kind == OpKind.BIND_MENTION:
                    mid = str(payload.get("mention_id") or target_id)
                    eid = payload.get("entity_id")
                    if payload.get("binding_status"):
                        bstatus = str(payload["binding_status"])
                    elif eid is None:
                        bstatus = "unresolved"
                    else:
                        prior_bound = self.conn.execute(
                            "SELECT 1 FROM mention_bindings "
                            "WHERE mention_id = ? AND entity_id IS NOT NULL AND entity_id != ? "
                            "LIMIT 1",
                            (mid, str(eid)),
                        ).fetchone()
                        bstatus = "rebound" if prior_bound is not None else "active"
                    self.conn.execute(
                        """
                        INSERT OR REPLACE INTO mention_bindings(
                            binding_id, mention_id, entity_id, commit_id, binding_status
                        ) VALUES (?, ?, ?, ?, ?)
                        """,
                        (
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
                        self.conn.execute(
                            """
                            INSERT OR REPLACE INTO mention_bindings(
                                binding_id, mention_id, entity_id, commit_id, binding_status
                            ) VALUES (?, ?, ?, ?, 'rebound')
                            """,
                            (new_ulid(), str(mid), new_eid, commit_id),
                        )

                for pkind, pid, rel in _build_justifications_for_op(
                    op_id, op_kind, payload, op.get("premise_refs", [])
                ):
                    self.conn.execute(
                        """
                        INSERT INTO justifications(
                            justification_id, derived_op_id, premise_kind, premise_id, relation
                        ) VALUES (?, ?, ?, ?, ?)
                        """,
                        (new_ulid(), op_id, pkind, pid, rel),
                    )

            self.conn.execute(
                "INSERT OR REPLACE INTO refs(ref_name, ref_kind, commit_id) "
                "VALUES (?, 'branch', ?)",
                (f"refs/heads/{branch_name}", commit_id),
            )
            self.conn.execute(
                "INSERT OR REPLACE INTO refs(ref_name, ref_kind, commit_id) "
                "VALUES ('HEAD', 'head', ?)",
                (commit_id,),
            )
            self.conn.execute("DELETE FROM staging_index WHERE stage_slot = ?", (slot,))
            if started_tx:
                self.conn.commit()
        except Exception:
            if started_tx:
                self.conn.rollback()
            raise

        return self.get_commit(commit_id)

    def close(self) -> None:
        """Close the SQLite connection when owned by this backend."""
        if self.owns_connection:
            self.conn.close()


__all__ = ["SqliteLedgerBackend"]
