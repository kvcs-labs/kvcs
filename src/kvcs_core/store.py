# SPDX-License-Identifier: Apache-2.0
"""SQLite-backed KVCS Repository ledger with staging validation and zstd checkpoints."""

from __future__ import annotations

import json
import sqlite3
from collections.abc import Callable, Mapping, Sequence
from datetime import UTC, date, datetime
from pathlib import Path
from typing import Any, Protocol, runtime_checkable

from kvcs_core.compression import compress_checkpoint
from kvcs_core.ids import canonical_json, document_version_key, new_ulid, sha256_hex
from kvcs_core.migrations import (
    SchemaMigrationError,
    migrate_repository,
    needs_migration,
)
from kvcs_core.models import (
    AuthorKind,
    CheckpointConfig,
    CommitRecord,
    CommitStage,
    GraphOp,
    JustificationRef,
    JustificationRelation,
    OpKind,
    PremiseKind,
    ScopeStatus,
    StagingResult,
)
from kvcs_core.profile import (
    DEFAULT_REGISTRY,
    GENERIC_PROFILE,
    Profile,
    ProfileRegistry,
    validate_profile_compatibility,
)
from kvcs_core.projector import (
    collect_ancestor_chain,
    project_state_from_conn,
    resolve_revision,
)
from kvcs_core.retrieval import extract_indexable_records
from kvcs_core.schema import KVCS_SCHEMA_VERSION, SCHEMA_SQL, open_kvcs_db

VALID_CLOSE_STATUSES: frozenset[str] = frozenset(
    {ScopeStatus.POPPED, ScopeStatus.REFUTED, ScopeStatus.OPEN, ScopeStatus.MERGED}
)


def _normalize_iso_date(value: Any, field: str) -> str | None:
    """Normalize an optional ISO date field or raise ``ValueError``."""
    if value is None:
        return None
    try:
        parsed = date.fromisoformat(str(value))
    except ValueError as exc:
        raise ValueError(f"{field} must be an ISO date (YYYY-MM-DD)") from exc
    return parsed.isoformat()


def _utc_now_iso() -> str:
    return datetime.now(UTC).isoformat()


def _coerce_op(raw: GraphOp | dict[str, Any]) -> GraphOp:
    if isinstance(raw, GraphOp):
        return raw
    refs = tuple(
        JustificationRef(
            premise_kind=PremiseKind(ref["premise_kind"]),
            premise_id=str(ref["premise_id"]),
            relation=JustificationRelation(ref.get("relation", JustificationRelation.DEPENDS_ON)),
        )
        for ref in raw.get("premise_refs", [])
    )
    return GraphOp(
        op_kind=OpKind(raw["op_kind"]),
        scope_id=str(raw["scope_id"]),
        target_id=str(raw["target_id"]),
        payload=dict(raw.get("payload", {})),
        evidence=dict(raw.get("evidence", {})),
        op_id=raw.get("op_id"),
        premise_refs=refs,
    )


def compute_manifest_hash(
    *,
    repo_id: str,
    branch_name: str,
    primary_scope_id: str,
    reveal_ordinal: int,
    reveal_char_end: int | None,
    stage: str,
    parent_ids: Sequence[str],
    ops: Sequence[dict[str, Any]],
) -> str:
    """Compute canonical manifest SHA-256 over commit lineage and ordered operations."""
    canonical_ops = [
        {
            "op_id": str(op["op_id"]),
            "op_kind": str(op["op_kind"]),
            "scope_id": str(op["scope_id"]),
            "target_id": str(op["target_id"]),
            "payload": op["payload"],
            "evidence": op.get("evidence", {}),
        }
        for op in ops
    ]
    manifest = {
        "repo_id": repo_id,
        "branch_name": branch_name,
        "primary_scope_id": primary_scope_id,
        "reveal_ordinal": reveal_ordinal,
        "reveal_char_end": reveal_char_end,
        "stage": stage,
        "parent_ids": list(parent_ids),
        "ops": canonical_ops,
    }
    return sha256_hex(canonical_json(manifest))


class CommitConflictError(RuntimeError):
    """Raised when a CAS commit detects that the target branch head moved concurrently."""

    def __init__(
        self,
        branch_name: str,
        expected_parent_commit_id: str | None,
        actual_head_commit_id: str | None,
        message: str | None = None,
    ) -> None:
        """Initialize a commit conflict exception with branch and revision details.

        Args:
            branch_name: Target branch name for the attempted commit.
            expected_parent_commit_id: Expected parent commit ID supplied by caller.
            actual_head_commit_id: Current head commit ID recorded on the branch.
            message: Optional human-readable error message override.
        """
        self.branch_name = branch_name
        self.expected_parent_commit_id = expected_parent_commit_id
        self.actual_head_commit_id = actual_head_commit_id
        detail = message or (
            f"Commit conflict on branch {branch_name!r}: expected parent "
            f"{expected_parent_commit_id!r}, actual head {actual_head_commit_id!r}"
        )
        super().__init__(detail)


@runtime_checkable
class ContentPurgeHook(Protocol):
    """Callback invoked when a document retraction removes external content."""

    def purge(
        self,
        *,
        repo_id: str,
        doc_id: str,
        version: str,
        version_key: str,
        metadata: Mapping[str, Any],
    ) -> bool | Mapping[str, Any]:
        """Physically remove external source artifacts and return purge status."""


class KvcsRepository:
    """Durable SQLite event-sourced repository for KVCS graph construction (ADR-044)."""

    def __init__(
        self,
        conn: sqlite3.Connection,
        db_path: Path | str,
        *,
        profile: Profile | None = None,
        registry: ProfileRegistry | None = None,
    ) -> None:
        """Initialize an open repository wrapper.

        Args:
            conn: Open SQLite connection.
            db_path: Path to the SQLite file or ``":memory:"``.
            profile: Active domain profile contract (defaults to :data:`GENERIC_PROFILE`).
            registry: Isolated :class:`ProfileRegistry` bound to this repository instance
                (defaults to :data:`DEFAULT_REGISTRY`).
        """
        self.conn = conn
        self.db_path = Path(db_path) if str(db_path) != ":memory:" else Path(":memory:")
        self.profile = profile or GENERIC_PROFILE
        self.registry = registry or DEFAULT_REGISTRY
        self._purge_hooks: list[ContentPurgeHook | Callable[..., Any]] = []
        self._index_hooks: list[Any] = []
        self._last_commit_index_purges: int = 0

    def close(self) -> None:
        """Close the underlying SQLite connection."""
        self.conn.close()

    def __enter__(self) -> KvcsRepository:
        return self

    def __exit__(self, *args: object) -> None:
        self.close()

    @classmethod
    def open(
        cls,
        db_path: Path | str,
        *,
        profile: Profile | None = None,
        registry: ProfileRegistry | None = None,
        allow_version_upgrade: bool = False,
        auto_migrate: bool = False,
        busy_timeout_ms: int = 5000,
    ) -> KvcsRepository:
        """Open an existing KVCS SQLite database with fail-closed profile and schema checks.

        Args:
            db_path: Path to the SQLite database file.
            profile: Optional explicit profile contract. Even when supplied, it is
                validated against the ``profile_id`` and ``profile_version`` recorded in
                ``repo_meta``.
            registry: Optional :class:`ProfileRegistry` used to resolve ``profile_id``
                when *profile* is omitted (defaults to :data:`DEFAULT_REGISTRY`).
            allow_version_upgrade: When ``True``, allow reopening a repository whose
                ``profile_id`` matches with a different ``profile_version``, updating
                ``repo_meta['profile_version']`` safely.
            auto_migrate: When ``True``, automatically run pending idempotent schema
                migrations up to :data:`KVCS_SCHEMA_VERSION`.
            busy_timeout_ms: SQLite ``PRAGMA busy_timeout`` in milliseconds.

        Returns:
            An open :class:`KvcsRepository`.

        Raises:
            SchemaMigrationError: If the repository schema version is unsupported or
                requires migration while ``auto_migrate=False``.
            ProfileMismatchError: If the stored ``profile_id`` or ``profile_version``
                is incompatible with the resolved or supplied profile.
            ValueError: If the stored ``profile_id`` is not registered in the registry.
        """
        active_registry = registry or DEFAULT_REGISTRY
        conn = open_kvcs_db(db_path, busy_timeout_ms=busy_timeout_ms)
        try:
            if auto_migrate:
                migrate_repository(conn, dry_run=False)
            elif needs_migration(conn):
                raise SchemaMigrationError(
                    "Repository schema requires migration; pass auto_migrate=True or "
                    "invoke migrate_repository() first."
                )

            meta_rows = conn.execute(
                "SELECT key, value FROM repo_meta WHERE key IN ('profile_id', 'profile_version')"
            ).fetchall()
            meta_map = {str(r["key"]): str(r["value"]) for r in meta_rows}
            if "profile_id" in meta_map:
                stored_id = meta_map["profile_id"]
                stored_ver = meta_map.get("profile_version", "")
            else:
                stored_id = GENERIC_PROFILE.profile_id
                stored_ver = meta_map.get("profile_version", GENERIC_PROFILE.profile_version)

            if profile is None:
                profile = active_registry.get(
                    stored_id,
                    expected_version=None if allow_version_upgrade else (stored_ver or None),
                )

            validate_profile_compatibility(
                stored_id,
                stored_ver,
                profile,
                allow_version_upgrade=allow_version_upgrade,
            )

            if allow_version_upgrade and stored_ver != profile.profile_version:
                with conn:
                    conn.execute(
                        "INSERT OR REPLACE INTO repo_meta(key, value) "
                        "VALUES ('profile_version', ?)",
                        (profile.profile_version,),
                    )
        except Exception:
            conn.close()
            raise
        return cls(conn, db_path, profile=profile, registry=active_registry)

    @classmethod
    def init(
        cls,
        db_path: Path | str,
        *,
        work_id: str,
        edition_key: str,
        body_winnow_fingerprint: str = "",
        profile: Profile | None = None,
        registry: ProfileRegistry | None = None,
        register_in_registry: bool = False,
        default_scope_label: str = "Main Scope",
        busy_timeout_ms: int = 5000,
    ) -> KvcsRepository:
        """Create and initialize a fresh KVCS SQLite repository with root commit ``c0``.

        Args:
            db_path: Destination SQLite database path or ``":memory:"``.
            work_id: Stable logical work identifier.
            edition_key: Primary source or edition identifier.
            body_winnow_fingerprint: Optional content fingerprint recorded in metadata.
            profile: Domain profile contract (defaults to :data:`GENERIC_PROFILE`).
            registry: Optional :class:`ProfileRegistry` bound to the repository instance.
            register_in_registry: When ``True``, register *profile* into *registry* (or
                :data:`DEFAULT_REGISTRY` if *registry* is omitted) without polluting other
                registries.
            default_scope_label: Display label for the root ``scope:main`` scope.
            busy_timeout_ms: SQLite ``PRAGMA busy_timeout`` in milliseconds.

        Returns:
            A newly initialized :class:`KvcsRepository`.
        """
        if not work_id or not edition_key:
            raise ValueError("work_id and edition_key must be non-empty")
        active_registry = registry or DEFAULT_REGISTRY
        profile = profile or GENERIC_PROFILE
        if register_in_registry:
            active_registry.register(profile)
        conn = open_kvcs_db(db_path, busy_timeout_ms=busy_timeout_ms)
        conn.executescript(SCHEMA_SQL)
        repo = cls(conn, db_path, profile=profile, registry=active_registry)
        existing = conn.execute("SELECT key FROM repo_meta WHERE key = 'repo_id'").fetchone()
        if existing is not None:
            conn.close()
            raise ValueError(f"KVCS repository already initialized at {db_path}")

        repo_id = f"repo_{sha256_hex(work_id)[:16]}"
        root_commit_id = new_ulid()
        now = _utc_now_iso()
        manifest_hash = compute_manifest_hash(
            repo_id=repo_id,
            branch_name="main",
            primary_scope_id="scope:main",
            reveal_ordinal=0,
            reveal_char_end=0,
            stage=str(CommitStage.L0_ROUTE),
            parent_ids=(),
            ops=(),
        )
        with conn:
            conn.executemany(
                "INSERT INTO repo_meta(key, value) VALUES (?, ?)",
                [
                    ("repo_id", repo_id),
                    ("work_id", work_id),
                    ("edition_key", edition_key),
                    ("body_winnow_fingerprint", body_winnow_fingerprint),
                    ("schema_version", KVCS_SCHEMA_VERSION),
                    ("profile_id", profile.profile_id),
                    ("profile_version", profile.profile_version),
                ],
            )
            conn.execute(
                """
                INSERT INTO commits(
                    commit_id, repo_id, branch_name, primary_scope_id, reveal_ordinal,
                    reveal_char_end, stage, author_kind, author_id, message, manifest_hash,
                    created_at
                ) VALUES (?, ?, 'main', 'scope:main', 0, 0, ?, ?, 'kvcs-init', ?, ?, ?)
                """,
                (
                    root_commit_id,
                    repo_id,
                    str(CommitStage.L0_ROUTE),
                    str(AuthorKind.DETERMINISTIC),
                    f"init {work_id}",
                    manifest_hash,
                    now,
                ),
            )
            conn.execute(
                """
                INSERT INTO scopes(
                    scope_id, scope_kind, parent_scope_id, opened_commit_id, status, label
                ) VALUES ('scope:main', 'main', NULL, ?, 'active', ?)
                """,
                (root_commit_id, default_scope_label),
            )
            conn.executemany(
                "INSERT INTO refs(ref_name, ref_kind, commit_id) VALUES (?, ?, ?)",
                [
                    ("refs/heads/main", "branch", root_commit_id),
                    ("HEAD", "head", root_commit_id),
                ],
            )
        return repo

    def meta(self) -> dict[str, str]:
        """Return repository metadata mapping from ``repo_meta``."""
        rows = self.conn.execute("SELECT key, value FROM repo_meta").fetchall()
        return {str(r["key"]): str(r["value"]) for r in rows}

    def head_commit(self, branch_name: str = "main") -> CommitRecord:
        """Return the CommitRecord pointed to by ``refs/heads/<branch_name>``."""
        cid = resolve_revision(self.conn, f"refs/heads/{branch_name}")
        return self.get_commit(cid)

    def get_commit(self, commit_id: str) -> CommitRecord:
        """Load a CommitRecord by exact commit_id."""
        row = self.conn.execute(
            "SELECT * FROM commits WHERE commit_id = ?", (commit_id,)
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
                "SELECT COUNT(*) FROM commit_ops WHERE commit_id = ?", (commit_id,)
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

    def create_branch(self, branch_name: str, *, from_rev: str = "HEAD") -> str:
        """Create a new evolution branch pointer at *from_rev*."""
        ref_name = f"refs/heads/{branch_name}"
        existing = self.conn.execute(
            "SELECT 1 FROM refs WHERE ref_name = ?", (ref_name,)
        ).fetchone()
        if existing is not None:
            raise ValueError(f"Branch already exists: {branch_name}")
        cid = resolve_revision(self.conn, from_rev)
        with self.conn:
            self.conn.execute(
                "INSERT INTO refs(ref_name, ref_kind, commit_id) VALUES (?, 'branch', ?)",
                (ref_name, cid),
            )
        return cid

    def create_tag(self, tag_name: str, *, rev: str = "HEAD") -> str:
        """Create or verify a narrative landmark tag pointing at *rev*."""
        ref_name = f"refs/tags/{tag_name}"
        cid = resolve_revision(self.conn, rev)
        with self.conn:
            self.conn.execute(
                "INSERT OR REPLACE INTO refs(ref_name, ref_kind, commit_id) VALUES (?, 'tag', ?)",
                (ref_name, cid),
            )
        return cid

    def register_bridge_commit(
        self,
        *,
        bridge_id: str,
        required_chapters: Sequence[str],
        ops: Sequence[GraphOp | dict[str, Any]],
        message: str,
    ) -> None:
        """Persist a conditional non-linear ``bridge_commits`` entry."""
        if not required_chapters:
            raise ValueError("bridge_commit requires at least one chapter_id")
        serialized_ops = [_coerce_op(op).to_dict() for op in ops]
        with self.conn:
            self.conn.execute(
                """
                INSERT OR REPLACE INTO bridge_commits(
                    bridge_id, required_chapters, ops_json, message
                ) VALUES (?, ?, ?, ?)
                """,
                (
                    bridge_id,
                    canonical_json(sorted(set(required_chapters))),
                    canonical_json(serialized_ops),
                    message,
                ),
            )

    def list_unlocked_bridge_commits(self, read_chapters: set[str]) -> list[dict[str, Any]]:
        """Return bridge commits whose ``required_chapters`` are all in *read_chapters*."""
        rows = self.conn.execute(
            "SELECT bridge_id, required_chapters, ops_json, message FROM bridge_commits "
            "ORDER BY bridge_id ASC"
        ).fetchall()
        unlocked: list[dict[str, Any]] = []
        for row in rows:
            req = set(json.loads(str(row["required_chapters"])))
            if req.issubset(read_chapters):
                unlocked.append(
                    {
                        "bridge_id": str(row["bridge_id"]),
                        "required_chapters": sorted(req),
                        "ops": json.loads(str(row["ops_json"])),
                        "message": str(row["message"]),
                    }
                )
        return unlocked

    def register_conditional_ops(
        self,
        *,
        entry_id: str,
        required_tokens: Sequence[str],
        ops: Sequence[GraphOp | dict[str, Any]],
        message: str,
    ) -> None:
        """Persist a conditional operation bundle unlocked when all *required_tokens* exist.

        Args:
            entry_id: Unique identifier for the conditional operation entry.
            required_tokens: Non-empty sequence of prerequisite completion tokens.
            ops: Graph operations released once all *required_tokens* are satisfied.
            message: Human-readable description of the conditional bundle.

        Raises:
            ValueError: If *required_tokens* is empty.
        """
        if not required_tokens:
            raise ValueError("conditional_ops requires at least one required token")
        self.register_bridge_commit(
            bridge_id=entry_id,
            required_chapters=required_tokens,
            ops=ops,
            message=message,
        )

    def list_unlocked_conditional_ops(
        self,
        tokens: set[str] | frozenset[str] | Sequence[str],
    ) -> list[dict[str, Any]]:
        """Return conditional operation bundles whose ``required_tokens`` are all in *tokens*.

        Args:
            tokens: Set or sequence of completed prerequisite tokens.

        Returns:
            Sorted list of unlocked entry dictionaries with keys ``entry_id``,
            ``required_tokens``, ``ops``, and ``message``.
        """
        token_set = set(tokens)
        entries = self.list_unlocked_bridge_commits(token_set)
        return [
            {
                "entry_id": entry["bridge_id"],
                "required_tokens": entry["required_chapters"],
                "ops": entry["ops"],
                "message": entry["message"],
            }
            for entry in entries
        ]

    def list_scopes(self) -> list[dict[str, Any]]:
        """List registered Narrative Scopes."""
        rows = self.conn.execute(
            "SELECT * FROM scopes ORDER BY opened_commit_id ASC, scope_id ASC"
        ).fetchall()
        return [dict(r) for r in rows]

    def list_refs(self) -> list[dict[str, str]]:
        """List all repository refs (branches, tags, HEAD)."""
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

    def list_commits(
        self,
        *,
        rev: str = "refs/heads/main",
        max_reveal_ordinal: int | None = None,
        scope_id: str | None = None,
    ) -> list[CommitRecord]:
        """List commits along *rev* lineage filtered by horizon ceiling and optional scope."""
        tip = resolve_revision(self.conn, rev)
        chain = collect_ancestor_chain(self.conn, tip)
        records: list[CommitRecord] = []
        for crow in chain:
            r_ord = int(crow["reveal_ordinal"])
            if max_reveal_ordinal is not None and r_ord > max_reveal_ordinal:
                continue
            if scope_id is not None and str(crow["primary_scope_id"]) != scope_id:
                continue
            records.append(self.get_commit(str(crow["commit_id"])))
        return records

    def stage_ops(
        self,
        ops: Sequence[GraphOp | dict[str, Any]],
        *,
        slot: str = "default",
        branch_name: str = "main",
        base_commit_id: str | None = None,
    ) -> StagingResult:
        """Validate candidate GraphOps against schema, Mention purity, and op invariants."""
        meta = self.meta()
        edition_key = meta["edition_key"]
        resolved_base = (
            base_commit_id
            if base_commit_id is not None
            else resolve_revision(self.conn, f"refs/heads/{branch_name}")
        )

        coerced: list[GraphOp] = []
        rejections: list[dict[str, Any]] = []
        seen_op_ids: set[str] = set()

        for idx, raw_op in enumerate(ops):
            try:
                op = _coerce_op(raw_op)
            except Exception as exc:
                rejections.append(
                    {"index": idx, "reason_code": "INVALID_OP_SCHEMA", "detail": str(exc)}
                )
                continue

            assigned_id = op.op_id or new_ulid()
            if assigned_id in seen_op_ids:
                rejections.append(
                    {
                        "index": idx,
                        "op_id": assigned_id,
                        "reason_code": "DUPLICATE_OP_ID",
                        "detail": "Duplicate op_id inside batch",
                    }
                )
                continue
            seen_op_ids.add(assigned_id)

            exists_row = self.conn.execute(
                "SELECT 1 FROM commit_ops WHERE op_id = ?", (assigned_id,)
            ).fetchone()
            if exists_row is not None:
                rejections.append(
                    {
                        "index": idx,
                        "op_id": assigned_id,
                        "reason_code": "DUPLICATE_OP_ID",
                        "detail": "op_id already committed",
                    }
                )
                continue

            err = self._validate_single_op(op, edition_key=edition_key)
            if err is not None:
                rejections.append({"index": idx, "op_id": assigned_id, **err})
                continue

            evidence = dict(op.evidence)
            if "quote" in evidence and "quote_sha256" not in evidence:
                evidence["quote_sha256"] = sha256_hex(str(evidence["quote"]))

            coerced.append(
                GraphOp(
                    op_kind=op.op_kind,
                    scope_id=op.scope_id,
                    target_id=op.target_id,
                    payload=op.payload,
                    evidence=evidence,
                    op_id=assigned_id,
                    premise_refs=op.premise_refs,
                )
            )

        status = "valid" if not rejections else "rejected"
        with self.conn:
            self.conn.execute(
                """
                INSERT OR REPLACE INTO staging_index(
                    stage_slot, base_commit_id, proposed_ops_json, validation_status, rejection_json
                ) VALUES (?, ?, ?, ?, ?)
                """,
                (
                    slot,
                    resolved_base,
                    canonical_json([op.to_dict() for op in coerced]),
                    status,
                    canonical_json(rejections),
                ),
            )
        return StagingResult(
            stage_slot=slot,
            base_commit_id=resolved_base,
            status=status,
            accepted_ops=tuple(coerced),
            rejections=tuple(rejections),
        )

    def _validate_single_op(self, op: GraphOp, *, edition_key: str) -> dict[str, Any] | None:
        p = op.payload
        k = op.op_kind
        if not op.scope_id:
            return {"reason_code": "MISSING_SCOPE_ID", "detail": "scope_id must be non-empty"}

        if k == OpKind.REGISTER_DOCUMENT:
            for req in ("doc_id", "version"):
                if not p.get(req):
                    return {
                        "reason_code": "MISSING_PAYLOAD_FIELD",
                        "detail": f"REGISTER_DOCUMENT requires {req}",
                    }
            content_sha = p.get("content_sha256")
            if content_sha is not None and len(str(content_sha)) != 64:
                return {
                    "reason_code": "INVALID_DOCUMENT_HASH",
                    "detail": "content_sha256 must be a 64-character hex digest",
                }
            try:
                p["effective_from"] = _normalize_iso_date(p.get("effective_from"), "effective_from")
                p["effective_to"] = _normalize_iso_date(p.get("effective_to"), "effective_to")
            except ValueError as exc:
                return {"reason_code": "INVALID_EFFECTIVE_DATE", "detail": str(exc)}
            if (
                p.get("effective_from") is not None
                and p.get("effective_to") is not None
                and str(p["effective_from"]) > str(p["effective_to"])
            ):
                return {
                    "reason_code": "INVALID_EFFECTIVE_INTERVAL",
                    "detail": "effective_from must not be later than effective_to",
                }
        elif k == OpKind.RETRACT_DOCUMENT:
            for req in ("doc_id", "version", "reason"):
                if not p.get(req):
                    return {
                        "reason_code": "MISSING_PAYLOAD_FIELD",
                        "detail": f"RETRACT_DOCUMENT requires {req}",
                    }
            if "content_removed" in p and not isinstance(p["content_removed"], bool):
                return {
                    "reason_code": "INVALID_PAYLOAD_FIELD",
                    "detail": "content_removed must be a boolean",
                }
        elif k == OpKind.SUPERSEDE_DOCUMENT:
            for req in ("doc_id", "from_version", "to_version", "reason"):
                if not p.get(req):
                    return {
                        "reason_code": "MISSING_PAYLOAD_FIELD",
                        "detail": f"SUPERSEDE_DOCUMENT requires {req}",
                    }
            if str(p["from_version"]) == str(p["to_version"]):
                return {
                    "reason_code": "INVALID_SUPERSESSION",
                    "detail": "from_version and to_version must differ",
                }
            try:
                p["effective_from"] = _normalize_iso_date(p.get("effective_from"), "effective_from")
            except ValueError as exc:
                return {"reason_code": "INVALID_EFFECTIVE_DATE", "detail": str(exc)}
        elif k == OpKind.OPEN_SCOPE:
            scope_kind = str(p.get("scope_kind") or "")
            if not scope_kind:
                return {
                    "reason_code": "MISSING_PAYLOAD_FIELD",
                    "detail": "OPEN_SCOPE requires scope_kind",
                }
            if not self.profile.ontology.allows_scope_kind(scope_kind):
                return {
                    "reason_code": "INVALID_SCOPE_KIND",
                    "detail": f"Unsupported scope_kind: {scope_kind}",
                }
        elif k == OpKind.CLOSE_SCOPE:
            if p.get("resolution_status") not in VALID_CLOSE_STATUSES:
                return {
                    "reason_code": "INVALID_SCOPE_STATUS",
                    "detail": (
                        f"CLOSE_SCOPE invalid resolution_status: {p.get('resolution_status')}"
                    ),
                }
        elif k == OpKind.CITE_SCOPE:
            for req in ("from_scope_id", "target_scope_id", "citation_kind"):
                if not p.get(req):
                    return {
                        "reason_code": "MISSING_PAYLOAD_FIELD",
                        "detail": f"CITE_SCOPE requires {req}",
                    }
        elif k == OpKind.ADD_ENTITY:
            entity_type = str(p.get("entity_type") or "")
            if not self.profile.ontology.allows_entity_type(entity_type):
                return {
                    "reason_code": "INVALID_ENTITY_TYPE",
                    "detail": f"Unsupported entity_type: {entity_type}",
                }
        elif k == OpKind.ADD_NAME:
            for req in ("entity_id", "display_text"):
                if not p.get(req):
                    return {
                        "reason_code": "MISSING_PAYLOAD_FIELD",
                        "detail": f"ADD_NAME requires {req}",
                    }
        elif k == OpKind.ADD_MENTION:
            span_raw = p.get("source_span")
            if not isinstance(span_raw, dict):
                return {
                    "reason_code": "MISSING_PAYLOAD_FIELD",
                    "detail": "ADD_MENTION requires source_span",
                }
            if not p.get("surface"):
                return {
                    "reason_code": "MISSING_PAYLOAD_FIELD",
                    "detail": "ADD_MENTION requires surface",
                }
            mention_kind = str(p.get("mention_kind") or "")
            if not self.profile.ontology.allows_mention_kind(mention_kind):
                return {
                    "reason_code": "INVALID_MENTION_KIND",
                    "detail": f"Invalid mention_kind: {mention_kind}",
                }
            try:
                span = self.profile.parse_span(span_raw, default_doc_id=edition_key)
                expected_id = self.profile.mention_id(span, default_doc_id=edition_key)
            except Exception as exc:
                return {"reason_code": "INVALID_MENTION_SPAN", "detail": str(exc)}
            p["source_span"] = span.to_dict(include_quote=True)
            mid = str(p.get("mention_id") or op.target_id)
            if mid != expected_id:
                return {
                    "reason_code": "IMPURE_MENTION_ID",
                    "detail": (
                        f"mention_id {mid!r} does not match deterministic span hash {expected_id!r}"
                    ),
                }
            eid = p.get("entity_id")
            if isinstance(eid, str) and len(eid) >= 3 and eid in mid:
                return {
                    "reason_code": "IMPURE_MENTION_ID",
                    "detail": "mention_id must never embed entity_id",
                }
        elif k == OpKind.BIND_MENTION:
            if not (p.get("mention_id") or op.target_id):
                return {
                    "reason_code": "MISSING_PAYLOAD_FIELD",
                    "detail": "BIND_MENTION requires mention_id",
                }
        elif k == OpKind.SET_ENTITY_STATE:
            for req in ("state_key", "state_val"):
                if req not in p:
                    return {
                        "reason_code": "MISSING_PAYLOAD_FIELD",
                        "detail": f"SET_ENTITY_STATE requires {req}",
                    }
        elif k == OpKind.ADD_ASSERTION:
            for req in ("subject_id", "predicate", "object_ref", "epistemic_status"):
                if req not in p:
                    return {
                        "reason_code": "MISSING_PAYLOAD_FIELD",
                        "detail": f"ADD_ASSERTION requires {req}",
                    }
            if not self.profile.ontology.allows_predicate(str(p.get("predicate") or "")):
                return {
                    "reason_code": "INVALID_PREDICATE",
                    "detail": f"Unsupported predicate: {p.get('predicate')}",
                }
            if "object_version" in p:
                object_version = str(p.get("object_version") or "").strip()
                if not object_version:
                    return {
                        "reason_code": "MISSING_PAYLOAD_FIELD",
                        "detail": "object_version must be non-empty when supplied",
                    }
                p["object_version"] = object_version
            if "subject_version" in p:
                subject_version = str(p.get("subject_version") or "").strip()
                if not subject_version:
                    return {
                        "reason_code": "MISSING_PAYLOAD_FIELD",
                        "detail": "subject_version must be non-empty when supplied",
                    }
                p["subject_version"] = subject_version
            try:
                p["effective_from"] = _normalize_iso_date(p.get("effective_from"), "effective_from")
                p["effective_to"] = _normalize_iso_date(p.get("effective_to"), "effective_to")
            except ValueError as exc:
                return {"reason_code": "INVALID_EFFECTIVE_DATE", "detail": str(exc)}
            if (
                p.get("effective_from") is not None
                and p.get("effective_to") is not None
                and str(p["effective_from"]) > str(p["effective_to"])
            ):
                return {
                    "reason_code": "INVALID_EFFECTIVE_INTERVAL",
                    "detail": "effective_from must not be later than effective_to",
                }
            p.setdefault("evidence_kind", self.profile.ontology.default_evidence_kind)
        elif k == OpKind.TRANSITION_ASSERTION:
            if not p.get("to_status"):
                return {
                    "reason_code": "MISSING_PAYLOAD_FIELD",
                    "detail": "TRANSITION_ASSERTION requires to_status",
                }
        elif k == OpKind.LINK_IDENTITY:
            for req in ("left_id", "right_id", "relation", "epistemic_status"):
                if req not in p:
                    return {
                        "reason_code": "MISSING_PAYLOAD_FIELD",
                        "detail": f"LINK_IDENTITY requires {req}",
                    }
            if p["relation"] not in ("SAME_AS", "DISTINCT"):
                return {
                    "reason_code": "INVALID_IDENTITY_RELATION",
                    "detail": f"Unsupported relation: {p['relation']}",
                }
        elif k == OpKind.SPLIT_ENTITY:
            src = p.get("source_entity_id")
            new = p.get("new_entity_id")
            mids = p.get("reassigned_mention_ids")
            if not src or not new or src == new:
                return {
                    "reason_code": "INVALID_SPLIT_ENTITY",
                    "detail": "SPLIT_ENTITY requires distinct source_entity_id and new_entity_id",
                }
            if not isinstance(mids, list) or not mids:
                return {
                    "reason_code": "INVALID_SPLIT_ENTITY",
                    "detail": "SPLIT_ENTITY requires non-empty reassigned_mention_ids",
                }
            new_type = p.get("new_entity_type")
            if new_type is not None and not self.profile.ontology.allows_entity_type(str(new_type)):
                return {
                    "reason_code": "INVALID_ENTITY_TYPE",
                    "detail": f"Unsupported new_entity_type: {new_type}",
                }
        elif k == OpKind.CHERRY_PICK_OP:
            for req in ("source_op_id", "target_scope_id"):
                if not p.get(req):
                    return {
                        "reason_code": "MISSING_PAYLOAD_FIELD",
                        "detail": f"CHERRY_PICK_OP requires {req}",
                    }
        elif k == OpKind.CORRECT_COMMIT:
            for req in ("target_commit_id", "superseded_op_id", "replacement_ops", "reason"):
                if req not in p:
                    return {
                        "reason_code": "MISSING_PAYLOAD_FIELD",
                        "detail": f"CORRECT_COMMIT requires {req}",
                    }
            if not isinstance(p["replacement_ops"], list):
                return {
                    "reason_code": "INVALID_REPLACEMENT_OPS",
                    "detail": "CORRECT_COMMIT replacement_ops must be a list",
                }
        return None

    def commit(
        self,
        *,
        message: str,
        reveal_ordinal: int,
        reveal_char_end: int | None = None,
        stage: CommitStage | str = CommitStage.STAGE1,
        author_kind: AuthorKind | str = AuthorKind.LLM,
        author_id: str = "worker",
        primary_scope_id: str = "scope:main",
        branch_name: str = "main",
        slot: str = "default",
        extra_parents: Sequence[str] = (),
        chapter_boundary: bool = False,
        checkpoint_config: CheckpointConfig | None = None,
        expected_parent_commit_id: str | None = None,
    ) -> CommitRecord:
        """Seal validated ``staging_index`` ops into an immutable KVCS commit.

        Args:
            message: Commit message recorded in ``commits.message``.
            reveal_ordinal: Monotonic disclosure ordinal for the commit.
            reveal_char_end: Optional monotonic character offset ceiling.
            stage: Pipeline stage that authored the commit.
            author_kind: Provenance category of commit authorship.
            author_id: Author identifier string.
            primary_scope_id: Primary narrative/knowledge scope identifier.
            branch_name: Target branch name under ``refs/heads/``.
            slot: Staging slot name inside ``staging_index``.
            extra_parents: Additional parent commit IDs for merge commits.
            chapter_boundary: Whether to emit a checkpoint on boundary commit.
            checkpoint_config: Optional checkpointing configuration override.
            expected_parent_commit_id: Optional compare-and-swap guard. When supplied,
                an atomic ``BEGIN IMMEDIATE`` check verifies that ``refs/heads/<branch_name>``
                and the staged ``base_commit_id`` match this commit ID before mutating
                ``commits`` or ``refs``.

        Returns:
            The sealed :class:`CommitRecord`.

        Raises:
            CommitConflictError: If ``expected_parent_commit_id`` is supplied and does
                not match the current branch head or staged base commit.
            ValueError: If the staging slot is empty/rejected or parent validation fails.
        """
        cfg = checkpoint_config or CheckpointConfig()
        commit_id = new_ulid()
        now = _utc_now_iso()
        stage_str = str(stage)
        author_str = str(author_kind)

        started_tx = False
        if not self.conn.in_transaction:
            self.conn.execute("BEGIN IMMEDIATE")
            started_tx = True
        try:
            stage_row = self.conn.execute(
                "SELECT * FROM staging_index WHERE stage_slot = ?", (slot,)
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

            parent_ids = [base_commit_id, *extra_parents]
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
                self.profile.horizon_policy.validate_commit(
                    ordinal=reveal_ordinal,
                    char_end=reveal_char_end,
                    parent_ordinal=int(p_row["reveal_ordinal"]),
                    parent_char_end=parent_char_end,
                )

            ops_raw: list[dict[str, Any]] = json.loads(str(stage_row["proposed_ops_json"]))
            meta = self.meta()
            repo_id = meta["repo_id"]
            manifest_hash = compute_manifest_hash(
                repo_id=repo_id,
                branch_name=branch_name,
                primary_scope_id=primary_scope_id,
                reveal_ordinal=reveal_ordinal,
                reveal_char_end=reveal_char_end,
                stage=stage_str,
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
                    stage_str,
                    author_str,
                    author_id,
                    message,
                    manifest_hash,
                    now,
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

                # Persist explicit TMS premise_refs plus mention_ids auto-links on assertions.
                dedup_justs: set[tuple[str, str, str]] = set()
                for ref in op.get("premise_refs", []):
                    key = (str(ref["premise_kind"]), str(ref["premise_id"]), str(ref["relation"]))
                    dedup_justs.add(key)
                if op_kind == OpKind.ADD_ASSERTION:
                    for mid in payload.get("mention_ids", []):
                        dedup_justs.add((str(PremiseKind.MENTION), str(mid), "supports"))
                    object_version = payload.get("object_version")
                    if object_version:
                        dedup_justs.add(
                            (
                                str(PremiseKind.DOCUMENT_VERSION),
                                document_version_key(
                                    str(payload["object_ref"]), str(object_version)
                                ),
                                "depends_on",
                            )
                        )
                    subject_version = payload.get("subject_version")
                    if subject_version:
                        dedup_justs.add(
                            (
                                str(PremiseKind.DOCUMENT_VERSION),
                                document_version_key(
                                    str(payload["subject_id"]), str(subject_version)
                                ),
                                "depends_on",
                            )
                        )
                for pkind, pid, rel in sorted(dedup_justs):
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

        # Compute depth and write derived OSTRICH/COBRA checkpoint outside staging tx.
        chain = collect_ancestor_chain(self.conn, commit_id)
        depth = max(len(chain) - 1, 0)
        on_interval = cfg.interval_commits > 0 and depth > 0 and depth % cfg.interval_commits == 0
        if cfg.enabled and (on_interval or chapter_boundary):
            state = project_state_from_conn(
                self.conn,
                profile=self.profile,
                registry=self.registry,
                rev=commit_id,
                use_checkpoints=True,
            )
            blob = compress_checkpoint(
                canonical_json(state.to_canonical_dict()).encode("utf-8"),
                prefer=cfg.compression,
            )
            with self.conn:
                self.conn.execute(
                    """
                    INSERT OR REPLACE INTO materialized_checkpoints(
                        commit_id, state_hash, schema_version, entity_count, assertion_count,
                        state_blob_zstd
                    ) VALUES (?, ?, ?, ?, ?, ?)
                    """,
                    (
                        commit_id,
                        state.state_hash(),
                        KVCS_SCHEMA_VERSION,
                        len(state.entities),
                        len(state.assertions),
                        blob,
                    ),
                )

        commit_rec = self.get_commit(commit_id)
        self._last_commit_index_purges = self._notify_index_hooks_on_commit(commit_rec, ops_raw)
        return commit_rec

    def _extract_retraction_targets(
        self, ops_raw: Sequence[Mapping[str, Any]]
    ) -> list[tuple[str, str, str]]:
        """Collect ``(doc_id, version, version_key)`` tuples from ``RETRACT_DOCUMENT`` ops."""
        targets: list[tuple[str, str, str]] = []
        for op in ops_raw:
            op_kind = str(op.get("op_kind") or "")
            payload = op.get("payload")
            if not isinstance(payload, Mapping):
                continue
            if op_kind == OpKind.RETRACT_DOCUMENT:
                doc_id = str(payload["doc_id"])
                version = str(payload["version"])
                targets.append((doc_id, version, document_version_key(doc_id, version)))
            elif op_kind == OpKind.CORRECT_COMMIT:
                reps = payload.get("replacement_ops")
                if isinstance(reps, Sequence) and not isinstance(reps, (str, bytes)):
                    targets.extend(
                        self._extract_retraction_targets(
                            [r for r in reps if isinstance(r, Mapping)]
                        )
                    )
        return targets

    def _notify_index_hooks_on_commit(
        self,
        commit_rec: CommitRecord,
        ops_raw: Sequence[Mapping[str, Any]],
    ) -> int:
        """Notify registered retriever index hooks after SQLite commit completion."""
        if not self._index_hooks:
            return 0
        records = extract_indexable_records(commit_rec, ops_raw)
        retractions = self._extract_retraction_targets(ops_raw)
        index_purges = 0
        for hook in self._index_hooks:
            hook.on_commit(commit=commit_rec, records=records)
            for r_doc_id, r_version, r_vkey in retractions:
                res = hook.on_retract(
                    repo_id=commit_rec.repo_id,
                    doc_id=r_doc_id,
                    version=r_version,
                    version_key=r_vkey,
                )
                if isinstance(res, bool):
                    index_purges += int(res)
                elif isinstance(res, int):
                    index_purges += res
        return index_purges

    def register_index_hook(self, hook: Any) -> None:
        """Register a ``RetrieverIndexHook`` notified on commit and document retraction.

        Args:
            hook: Object implementing ``on_commit``, ``on_retract``, and ``search``.

        Raises:
            ValueError: If *hook* is ``None``.
        """
        if hook is None:
            raise ValueError("hook must not be None")
        self._index_hooks.append(hook)

    def backfill_index_hook(self, hook: Any, *, rev: str = "refs/heads/main") -> int:
        """Replay existing commits along *rev* lineage into a ``RetrieverIndexHook``.

        Commits are replayed in deterministic topological order so subsequent retractions
        purge earlier indexed records cleanly.

        Args:
            hook: Target ``RetrieverIndexHook`` to populate.
            rev: Git-style ref or commit ID defining the lineage to replay.

        Returns:
            Total number of ``IndexableRecord`` items emitted across replayed commits.

        Raises:
            ValueError: If *hook* is ``None`` or *rev* is unknown.
        """
        if hook is None:
            raise ValueError("hook must not be None")
        tip = resolve_revision(self.conn, rev)
        chain = collect_ancestor_chain(self.conn, tip)
        repo_id = self.meta().get("repo_id", "")
        indexed_count = 0
        for crow in chain:
            cid = str(crow["commit_id"])
            commit_rec = self.get_commit(cid)
            op_rows = self.conn.execute(
                "SELECT op_id, op_kind, scope_id, target_id, payload_json, evidence_json "
                "FROM commit_ops WHERE commit_id = ? ORDER BY op_order ASC",
                (cid,),
            ).fetchall()
            ops_raw = [
                {
                    "op_id": str(r["op_id"]),
                    "op_kind": str(r["op_kind"]),
                    "scope_id": str(r["scope_id"]),
                    "target_id": str(r["target_id"]),
                    "payload": json.loads(str(r["payload_json"])),
                    "evidence": json.loads(str(r["evidence_json"])),
                }
                for r in op_rows
            ]
            records = extract_indexable_records(commit_rec, ops_raw)
            hook.on_commit(commit=commit_rec, records=records)
            indexed_count += len(records)
            for r_doc_id, r_version, r_vkey in self._extract_retraction_targets(ops_raw):
                hook.on_retract(
                    repo_id=repo_id,
                    doc_id=r_doc_id,
                    version=r_version,
                    version_key=r_vkey,
                )
        return indexed_count

    def register_purge_hook(self, hook: ContentPurgeHook | Callable[..., Any]) -> None:
        """Register an external storage purge callback executed upon document retraction."""
        self._purge_hooks.append(hook)

    def retract_document_with_purge(
        self,
        *,
        doc_id: str,
        version: str,
        reason: str,
        reveal_ordinal: int,
        evidence: Mapping[str, Any] | None = None,
        scope_id: str = "scope:main",
        branch_name: str = "main",
        stage: CommitStage = CommitStage.STAGE1,
        author_kind: AuthorKind = AuthorKind.DETERMINISTIC,
        author_id: str = "curator",
        content_removed: bool = True,
        purge_metadata: Mapping[str, Any] | None = None,
        reveal_char_end: int | None = None,
    ) -> dict[str, Any]:
        """Append a ``RETRACT_DOCUMENT`` tombstone commit and invoke registered purge hooks."""
        vkey = document_version_key(doc_id, version)
        slot = f"retract_{new_ulid()}"
        op = GraphOp(
            op_kind=OpKind.RETRACT_DOCUMENT,
            scope_id=scope_id,
            target_id=vkey,
            payload={
                "doc_id": doc_id,
                "version": version,
                "reason": reason,
                "content_removed": content_removed,
            },
            evidence=dict(evidence or {}),
        )
        staged = self.stage_ops([op], slot=slot, branch_name=branch_name)
        if staged.status != "valid":
            raise ValueError(f"Retraction rejected: {staged.rejections}")
        commit_rec = self.commit(
            message=f"Retract document {doc_id}@{version}",
            reveal_ordinal=reveal_ordinal,
            reveal_char_end=reveal_char_end,
            stage=stage,
            author_kind=author_kind,
            author_id=author_id,
            primary_scope_id=scope_id,
            branch_name=branch_name,
            slot=slot,
        )
        index_purges = self._last_commit_index_purges
        purges: list[dict[str, Any]] = []
        if content_removed:
            repo_id = self.meta().get("repo_id", "")
            meta = dict(purge_metadata or {})
            for idx, hook in enumerate(self._purge_hooks):
                if isinstance(hook, ContentPurgeHook) or hasattr(hook, "purge"):
                    raw_res = hook.purge(
                        repo_id=repo_id,
                        doc_id=doc_id,
                        version=version,
                        version_key=vkey,
                        metadata=meta,
                    )
                else:
                    raw_res = hook(
                        repo_id=repo_id,
                        doc_id=doc_id,
                        version=version,
                        version_key=vkey,
                        metadata=meta,
                    )
                if isinstance(raw_res, Mapping):
                    purged = bool(raw_res.get("purged", True))
                    detail = dict(raw_res)
                else:
                    purged = bool(raw_res)
                    detail = {"purged": purged}
                purges.append({"hook_index": idx, "purged": purged, "detail": detail})

        return {
            "commit_id": commit_rec.commit_id,
            "doc_id": doc_id,
            "version": version,
            "version_key": vkey,
            "content_removed": content_removed,
            "purges": purges,
            "index_purges": index_purges,
        }
