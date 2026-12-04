# SPDX-License-Identifier: Apache-2.0
"""SQLite-backed KVCS Repository ledger with staging validation and zstd checkpoints."""

from __future__ import annotations

import sqlite3
from collections.abc import Callable, Mapping, Sequence
from datetime import UTC, date, datetime
from pathlib import Path
from typing import Any, Protocol, runtime_checkable

from kvcs_core.backends.sqlite import SqliteLedgerBackend
from kvcs_core.compression import compress_checkpoint
from kvcs_core.graph_store import GraphProjectionStore
from kvcs_core.ids import canonical_json, document_version_key, new_ulid, sha256_hex
from kvcs_core.migrations import (
    SchemaMigrationError,
    current_schema_version,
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
    project_state_from_conn,
)
from kvcs_core.retrieval import extract_indexable_records
from kvcs_core.schema import KVCS_SCHEMA_VERSION, SCHEMA_SQL, open_kvcs_db
from kvcs_core.storage import (
    BlobStore,
    CommitConflictError,
    CommitEvent,
    CommitHook,
    LedgerBackend,
    compute_manifest_hash,
)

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
    """Durable event-sourced repository for KVCS graph construction over a LedgerBackend."""

    def __init__(
        self,
        conn_or_backend: sqlite3.Connection | LedgerBackend,
        db_path: Path | str = ":memory:",
        *,
        profile: Profile | None = None,
        registry: ProfileRegistry | None = None,
        blob_store: BlobStore | None = None,
        commit_hooks: Sequence[CommitHook] = (),
        projection_stores: Sequence[GraphProjectionStore] = (),
    ) -> None:
        """Initialize an open repository wrapper.

        Args:
            conn_or_backend: Open SQLite connection or :class:`LedgerBackend` instance.
            db_path: Path to the SQLite file or ``":memory:"``.
            profile: Active domain profile contract (defaults to :data:`GENERIC_PROFILE`).
            registry: Isolated :class:`ProfileRegistry` bound to this repository instance
                (defaults to :data:`DEFAULT_REGISTRY`).
            blob_store: Optional :class:`BlobStore` attached to the repository.
            commit_hooks: Optional sequence of :class:`CommitHook` listeners.
            projection_stores: Optional sequence of :class:`GraphProjectionStore` listeners.
            projection_stores: Optional sequence of :class:`GraphProjectionStore` listeners.
        """
        if isinstance(conn_or_backend, sqlite3.Connection):
            self._backend: LedgerBackend = SqliteLedgerBackend(
                conn_or_backend,
                db_path=db_path,
                owns_connection=True,
            )
            self.db_path = Path(db_path) if str(db_path) != ":memory:" else Path(":memory:")
        elif isinstance(conn_or_backend, LedgerBackend):
            self._backend = conn_or_backend
            backend_path = getattr(conn_or_backend, "db_path", db_path)
            self.db_path = (
                Path(backend_path) if str(backend_path) != ":memory:" else Path(":memory:")
            )
        else:
            raise TypeError(
                f"Expected sqlite3.Connection or LedgerBackend, got {type(conn_or_backend)!r}"
            )
        self.profile = profile or GENERIC_PROFILE
        self.registry = registry or DEFAULT_REGISTRY
        self._blob_store: BlobStore | None = blob_store
        self._commit_hooks: list[CommitHook] = []
        for hook in commit_hooks:
            self.register_commit_hook(hook)
        self._projection_stores: list[GraphProjectionStore] = []
        for proj_store in projection_stores:
            self.register_projection_store(proj_store)
        self._purge_hooks: list[ContentPurgeHook | Callable[..., Any]] = []
        self._index_hooks: list[Any] = []
        self._last_commit_index_purges: int = 0

    @property
    def backend(self) -> LedgerBackend:
        """Return the active :class:`LedgerBackend` storage port."""
        return self._backend

    @property
    def blob_store(self) -> BlobStore | None:
        """Return the optional :class:`BlobStore` attached to this repository."""
        return self._blob_store

    @property
    def conn(self) -> sqlite3.Connection:
        """Return the underlying SQLite connection for SQLite-backed repositories.

        Raises:
            RuntimeError: If the repository uses a non-SQLite :class:`LedgerBackend`.
        """
        raw_conn = getattr(self._backend, "conn", None)
        if isinstance(raw_conn, sqlite3.Connection):
            return raw_conn
        raise RuntimeError(
            f"Repository backend {self._backend.backend_kind!r} does not expose a "
            "sqlite3.Connection; use repo.backend instead."
        )

    def register_commit_hook(self, hook: CommitHook) -> None:
        """Register a :class:`CommitHook` notified on sealed commits and CAS conflicts.

        Args:
            hook: Object implementing ``on_commit(event)`` and ``on_conflict(...)``.

        Raises:
            ValueError: If *hook* is ``None``.
            TypeError: If *hook* does not satisfy the :class:`CommitHook` protocol.
        """
        if hook is None:
            raise ValueError("hook must not be None")
        if not isinstance(hook, CommitHook):
            raise TypeError(f"hook must implement CommitHook, got {type(hook)!r}")
        self._commit_hooks.append(hook)

    @property
    def projection_stores(self) -> tuple[GraphProjectionStore, ...]:
        """Return registered :class:`GraphProjectionStore` instances."""
        return tuple(self._projection_stores)

    def register_projection_store(self, store: GraphProjectionStore) -> None:
        """Register a :class:`GraphProjectionStore` kept synchronized on sealed commits.

        Args:
            store: Object satisfying the :class:`GraphProjectionStore` protocol.

        Raises:
            ValueError: If *store* is ``None``.
            TypeError: If *store* does not satisfy :class:`GraphProjectionStore`.
        """
        if store is None:
            raise ValueError("store must not be None")
        if not isinstance(store, GraphProjectionStore):
            raise TypeError(f"store must implement GraphProjectionStore, got {type(store)!r}")
        self._projection_stores.append(store)

    def sync_projection_stores(
        self,
        *,
        rev: str = "refs/heads/main",
        max_reveal_ordinal: int | None = None,
        as_of: str | None = None,
    ) -> list[dict[str, Any]]:
        """Project *rev* and sync all registered :class:`GraphProjectionStore` instances.

        Args:
            rev: Git-style ref or commit ID to project.
            max_reveal_ordinal: Optional disclosure horizon ceiling.
            as_of: Optional ISO-8601 valid-time filter date.

        Returns:
            List of summary dictionaries returned by each registered store.
        """
        if not self._projection_stores:
            return []
        state = project_state_from_conn(
            self._backend,
            profile=self.profile,
            registry=self.registry,
            rev=rev,
            max_reveal_ordinal=max_reveal_ordinal,
            as_of=as_of,
            use_checkpoints=True,
        )
        repo_id = self.meta().get("repo_id", "")
        state_hash = state.state_hash()
        return [
            store.sync_projection(state, repo_id=repo_id, rev=rev, state_hash=state_hash)
            for store in self._projection_stores
        ]

    def close(self) -> None:
        """Close the underlying storage backend."""
        self._backend.close()

    def __enter__(self) -> KvcsRepository:
        return self

    def __exit__(self, *args: object) -> None:
        self.close()

    @classmethod
    def from_backend(
        cls,
        backend: LedgerBackend,
        *,
        profile: Profile | None = None,
        registry: ProfileRegistry | None = None,
        allow_version_upgrade: bool = False,
        blob_store: BlobStore | None = None,
        commit_hooks: Sequence[CommitHook] = (),
        projection_stores: Sequence[GraphProjectionStore] = (),
    ) -> KvcsRepository:
        """Attach a :class:`KvcsRepository` to an initialized :class:`LedgerBackend`.

        Args:
            backend: Already-initialized :class:`LedgerBackend`.
            profile: Optional explicit profile contract validated against stored metadata.
            registry: Optional :class:`ProfileRegistry` used when *profile* is omitted.
            allow_version_upgrade: Allow reopening a matching ``profile_id`` with a newer
                ``profile_version`` and update stored metadata if supported.
            blob_store: Optional :class:`BlobStore` attached to the repository.
            commit_hooks: Optional sequence of :class:`CommitHook` listeners.
            projection_stores: Optional sequence of :class:`GraphProjectionStore` listeners.

        Returns:
            An open :class:`KvcsRepository`.

        Raises:
            SchemaMigrationError: If schema metadata is missing or incompatible.
            ProfileMismatchError: If stored profile metadata is incompatible.
            ValueError: If stored ``profile_id`` is not registered.
        """
        active_registry = registry or DEFAULT_REGISTRY
        schema_ver = current_schema_version(backend)
        if schema_ver != KVCS_SCHEMA_VERSION and needs_migration(backend):
            raise SchemaMigrationError(
                "Repository schema requires migration; pass auto_migrate=True or "
                "invoke migrate_repository() first."
            )

        meta_map = backend.get_meta()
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
            set_meta = getattr(backend, "set_meta", None)
            if callable(set_meta):
                set_meta("profile_version", profile.profile_version)

        return cls(
            backend,
            db_path=getattr(backend, "db_path", ":memory:"),
            profile=profile,
            registry=active_registry,
            blob_store=blob_store,
            commit_hooks=commit_hooks,
            projection_stores=projection_stores,
        )

    @classmethod
    def init_backend(
        cls,
        backend: LedgerBackend,
        *,
        work_id: str,
        edition_key: str,
        body_winnow_fingerprint: str = "",
        profile: Profile | None = None,
        registry: ProfileRegistry | None = None,
        register_in_registry: bool = False,
        default_scope_label: str = "Main Scope",
        blob_store: BlobStore | None = None,
        commit_hooks: Sequence[CommitHook] = (),
        projection_stores: Sequence[GraphProjectionStore] = (),
    ) -> KvcsRepository:
        """Initialize an empty :class:`LedgerBackend` with metadata and root commit ``c0``.

        Args:
            backend: Uninitialized :class:`LedgerBackend`.
            work_id: Stable logical work identifier.
            edition_key: Primary source or edition identifier.
            body_winnow_fingerprint: Optional content fingerprint recorded in metadata.
            profile: Domain profile contract (defaults to :data:`GENERIC_PROFILE`).
            registry: Optional :class:`ProfileRegistry` bound to the repository instance.
            register_in_registry: When ``True``, register *profile* into *registry*.
            default_scope_label: Display label for the root ``scope:main`` scope.
            blob_store: Optional :class:`BlobStore` attached to the repository.
            commit_hooks: Optional sequence of :class:`CommitHook` listeners.
            projection_stores: Optional sequence of :class:`GraphProjectionStore` listeners.

        Returns:
            A newly initialized :class:`KvcsRepository`.
        """
        if not work_id or not edition_key:
            raise ValueError("work_id and edition_key must be non-empty")
        active_registry = registry or DEFAULT_REGISTRY
        profile = profile or GENERIC_PROFILE
        if register_in_registry:
            active_registry.register(profile)

        existing_meta = backend.get_meta()
        if "repo_id" in existing_meta:
            raise ValueError("KVCS repository already initialized")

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
        backend.init_repository_state(
            meta={
                "repo_id": repo_id,
                "work_id": work_id,
                "edition_key": edition_key,
                "body_winnow_fingerprint": body_winnow_fingerprint,
                "schema_version": KVCS_SCHEMA_VERSION,
                "profile_id": profile.profile_id,
                "profile_version": profile.profile_version,
            },
            root_commit={
                "commit_id": root_commit_id,
                "repo_id": repo_id,
                "branch_name": "main",
                "primary_scope_id": "scope:main",
                "reveal_ordinal": 0,
                "reveal_char_end": 0,
                "stage": str(CommitStage.L0_ROUTE),
                "author_kind": str(AuthorKind.DETERMINISTIC),
                "author_id": "kvcs-init",
                "message": f"init {work_id}",
                "manifest_hash": manifest_hash,
                "created_at": now,
            },
            default_scope={
                "scope_id": "scope:main",
                "scope_kind": "main",
                "parent_scope_id": None,
                "opened_commit_id": root_commit_id,
                "status": "active",
                "label": default_scope_label,
            },
            initial_refs=(
                ("refs/heads/main", "branch", root_commit_id),
                ("HEAD", "head", root_commit_id),
            ),
        )
        return cls(
            backend,
            db_path=getattr(backend, "db_path", ":memory:"),
            profile=profile,
            registry=active_registry,
            blob_store=blob_store,
            commit_hooks=commit_hooks,
            projection_stores=projection_stores,
        )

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
        blob_store: BlobStore | None = None,
        commit_hooks: Sequence[CommitHook] = (),
        projection_stores: Sequence[GraphProjectionStore] = (),
    ) -> KvcsRepository:
        """Open an existing KVCS SQLite database with fail-closed profile and schema checks."""
        conn = open_kvcs_db(db_path, busy_timeout_ms=busy_timeout_ms)
        backend = SqliteLedgerBackend(conn, db_path=db_path, owns_connection=True)
        try:
            if auto_migrate:
                migrate_repository(conn, dry_run=False)
            elif needs_migration(conn):
                raise SchemaMigrationError(
                    "Repository schema requires migration; pass auto_migrate=True or "
                    "invoke migrate_repository() first."
                )
            return cls.from_backend(
                backend,
                profile=profile,
                registry=registry,
                allow_version_upgrade=allow_version_upgrade,
                blob_store=blob_store,
                commit_hooks=commit_hooks,
                projection_stores=projection_stores,
            )
        except Exception:
            backend.close()
            raise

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
        blob_store: BlobStore | None = None,
        commit_hooks: Sequence[CommitHook] = (),
        projection_stores: Sequence[GraphProjectionStore] = (),
    ) -> KvcsRepository:
        """Create and initialize a fresh KVCS SQLite repository with root commit ``c0``."""
        conn = open_kvcs_db(db_path, busy_timeout_ms=busy_timeout_ms)
        conn.executescript(SCHEMA_SQL)
        backend = SqliteLedgerBackend(conn, db_path=db_path, owns_connection=True)
        try:
            return cls.init_backend(
                backend,
                work_id=work_id,
                edition_key=edition_key,
                body_winnow_fingerprint=body_winnow_fingerprint,
                profile=profile,
                registry=registry,
                register_in_registry=register_in_registry,
                default_scope_label=default_scope_label,
                blob_store=blob_store,
                commit_hooks=commit_hooks,
                projection_stores=projection_stores,
            )
        except Exception:
            backend.close()
            raise

    def meta(self) -> dict[str, str]:
        """Return repository metadata mapping from ``repo_meta``."""
        return self._backend.get_meta()

    def head_commit(self, branch_name: str = "main") -> CommitRecord:
        """Return the CommitRecord pointed to by ``refs/heads/<branch_name>``."""
        cid = self._backend.resolve_revision(f"refs/heads/{branch_name}")
        return self.get_commit(cid)

    def get_commit(self, commit_id: str) -> CommitRecord:
        """Load a CommitRecord by exact commit_id."""
        return self._backend.get_commit(commit_id)

    def create_branch(self, branch_name: str, *, from_rev: str = "HEAD") -> str:
        """Create a new evolution branch pointer at *from_rev*."""
        ref_name = f"refs/heads/{branch_name}"
        if self._backend.get_ref(ref_name) is not None:
            raise ValueError(f"Branch already exists: {branch_name}")
        cid = self._backend.resolve_revision(from_rev)
        self._backend.set_ref(ref_name, "branch", cid)
        return cid

    def create_tag(self, tag_name: str, *, rev: str = "HEAD") -> str:
        """Create or verify a narrative landmark tag pointing at *rev*."""
        ref_name = f"refs/tags/{tag_name}"
        cid = self._backend.resolve_revision(rev)
        self._backend.set_ref(ref_name, "tag", cid)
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
        self._backend.register_bridge_commit(
            bridge_id=bridge_id,
            required_chapters=required_chapters,
            ops=serialized_ops,
            message=message,
        )

    def list_unlocked_bridge_commits(self, read_chapters: set[str]) -> list[dict[str, Any]]:
        """Return bridge commits whose ``required_chapters`` are all in *read_chapters*."""
        unlocked: list[dict[str, Any]] = []
        for entry in self._backend.list_bridge_commits():
            req = set(entry["required_chapters"])
            if req.issubset(read_chapters):
                unlocked.append(
                    {
                        "bridge_id": str(entry["bridge_id"]),
                        "required_chapters": sorted(req),
                        "ops": list(entry["ops"]),
                        "message": str(entry["message"]),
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
        return self._backend.list_scopes()

    def list_refs(self) -> list[dict[str, str]]:
        """List all repository refs (branches, tags, HEAD)."""
        return self._backend.list_refs()

    def list_commits(
        self,
        *,
        rev: str = "refs/heads/main",
        max_reveal_ordinal: int | None = None,
        scope_id: str | None = None,
    ) -> list[CommitRecord]:
        """List commits along *rev* lineage filtered by horizon ceiling and optional scope."""
        return self._backend.list_commits(
            rev=rev,
            max_reveal_ordinal=max_reveal_ordinal,
            scope_id=scope_id,
        )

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
            else self._backend.resolve_revision(f"refs/heads/{branch_name}")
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

            if self._backend.get_op(assigned_id) is not None:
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
        self._backend.write_staging(
            slot=slot,
            base_commit_id=resolved_base,
            proposed_ops=[op.to_dict() for op in coerced],
            validation_status=status,
            rejections=rejections,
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
                an atomic check verifies that ``refs/heads/<branch_name>`` and the staged
                ``base_commit_id`` match this commit ID before mutating commits or refs.

        Returns:
            The sealed :class:`CommitRecord`.

        Raises:
            CommitConflictError: If ``expected_parent_commit_id`` is supplied and does
                not match the current branch head or staged base commit.
            ValueError: If the staging slot is empty/rejected or parent validation fails.
        """
        if reveal_char_end is not None and (
            isinstance(reveal_char_end, bool)
            or not isinstance(reveal_char_end, int)
            or reveal_char_end < 0
        ):
            raise ValueError("reveal_char_end must be None or a non-negative integer")

        cfg = checkpoint_config or CheckpointConfig()
        commit_id = new_ulid()
        now = _utc_now_iso()
        stage_str = str(stage)
        author_str = str(author_kind)
        meta = self.meta()
        repo_id = meta["repo_id"]

        try:
            commit_rec = self._backend.commit_atomic(
                commit_id=commit_id,
                repo_id=repo_id,
                branch_name=branch_name,
                primary_scope_id=primary_scope_id,
                reveal_ordinal=reveal_ordinal,
                reveal_char_end=reveal_char_end,
                stage=stage_str,
                author_kind=author_str,
                author_id=author_id,
                message=message,
                created_at=now,
                slot=slot,
                extra_parents=extra_parents,
                expected_parent_commit_id=expected_parent_commit_id,
                horizon_policy=self.profile.horizon_policy,
            )
        except CommitConflictError as exc:
            for hook in self._commit_hooks:
                hook.on_conflict(
                    exc.branch_name,
                    exc.expected_parent_commit_id,
                    exc.actual_head_commit_id,
                )
            raise

        ops_raw = self._backend.list_commit_ops(commit_id=commit_id)

        # Compute depth and write derived OSTRICH/COBRA checkpoint outside staging tx.
        chain = self._backend.collect_ancestor_chain(commit_id)
        depth = max(len(chain) - 1, 0)
        on_interval = cfg.interval_commits > 0 and depth > 0 and depth % cfg.interval_commits == 0
        projected_state = None
        if cfg.enabled and (on_interval or chapter_boundary):
            projected_state = project_state_from_conn(
                self._backend,
                profile=self.profile,
                registry=self.registry,
                rev=commit_id,
                use_checkpoints=True,
            )
            blob = compress_checkpoint(
                canonical_json(projected_state.to_canonical_dict()).encode("utf-8"),
                prefer=cfg.compression,
            )
            self._backend.save_checkpoint(
                commit_id=commit_id,
                state_hash=projected_state.state_hash(),
                schema_version=KVCS_SCHEMA_VERSION,
                entity_count=len(projected_state.entities),
                assertion_count=len(projected_state.assertions),
                state_blob=blob,
            )

        self._last_commit_index_purges = self._notify_index_hooks_on_commit(commit_rec, ops_raw)
        if self._commit_hooks:
            retracted_vkeys, purged_vkeys = self._extract_retraction_flags(ops_raw)
            event = CommitEvent(
                commit_id=commit_rec.commit_id,
                repo_id=commit_rec.repo_id,
                branch_name=commit_rec.branch_name,
                primary_scope_id=commit_rec.primary_scope_id,
                reveal_ordinal=commit_rec.reveal_ordinal,
                reveal_char_end=commit_rec.reveal_char_end,
                op_count=len(ops_raw),
                op_kinds=tuple(str(op["op_kind"]) for op in ops_raw),
                retracted_version_keys=retracted_vkeys,
                purged_version_keys=purged_vkeys,
            )
            for hook in self._commit_hooks:
                hook.on_commit(event)
        if self._projection_stores:
            branch_rev = f"refs/heads/{branch_name}"
            sync_state = (
                projected_state
                if projected_state is not None
                else project_state_from_conn(
                    self._backend,
                    profile=self.profile,
                    registry=self.registry,
                    rev=branch_rev,
                    use_checkpoints=True,
                )
            )
            sync_hash = sync_state.state_hash()
            for proj_store in self._projection_stores:
                proj_store.sync_projection(
                    sync_state,
                    repo_id=repo_id,
                    rev=branch_rev,
                    state_hash=sync_hash,
                )
        return commit_rec

    def _extract_retraction_flags(
        self, ops_raw: Sequence[Mapping[str, Any]]
    ) -> tuple[tuple[str, ...], tuple[str, ...]]:
        """Collect retracted and ``content_removed=True`` document version keys."""
        retracted: list[str] = []
        purged: list[str] = []
        for op in ops_raw:
            op_kind = str(op.get("op_kind") or "")
            payload = op.get("payload")
            if not isinstance(payload, Mapping):
                continue
            if op_kind == OpKind.RETRACT_DOCUMENT:
                doc_id = str(payload["doc_id"])
                version = str(payload["version"])
                vkey = document_version_key(doc_id, version)
                retracted.append(vkey)
                if bool(payload.get("content_removed", False)):
                    purged.append(vkey)
            elif op_kind == OpKind.CORRECT_COMMIT:
                reps = payload.get("replacement_ops")
                if isinstance(reps, Sequence) and not isinstance(reps, (str, bytes)):
                    sub_ret, sub_purged = self._extract_retraction_flags(
                        [r for r in reps if isinstance(r, Mapping)]
                    )
                    retracted.extend(sub_ret)
                    purged.extend(sub_purged)
        return tuple(retracted), tuple(purged)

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
        """Notify registered retriever index hooks after commit completion."""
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
        tip = self._backend.resolve_revision(rev)
        chain = self._backend.collect_ancestor_chain(tip)
        repo_id = self.meta().get("repo_id", "")
        indexed_count = 0
        for crow in chain:
            cid = str(crow["commit_id"])
            commit_rec = self.get_commit(cid)
            ops_raw = self._backend.list_commit_ops(commit_id=cid)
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
