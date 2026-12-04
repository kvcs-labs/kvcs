# SPDX-License-Identifier: Apache-2.0
"""Pluggable storage ports, in-memory reference backend, blob stores, and backend registry."""

from __future__ import annotations

import copy
import os
import sqlite3
import tempfile
import threading
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import TYPE_CHECKING, Any, Protocol, runtime_checkable

from kvcs_core.ids import canonical_json, document_version_key, new_ulid, sha256_hex
from kvcs_core.models import (
    AuthorKind,
    CommitRecord,
    CommitStage,
    OpKind,
    PremiseKind,
)

if TYPE_CHECKING:
    from kvcs_core.profile import Profile, ProfileRegistry
    from kvcs_core.store import KvcsRepository


def _utc_now_iso() -> str:
    return datetime.now(UTC).isoformat()


def compute_manifest_hash(
    *,
    repo_id: str,
    branch_name: str,
    primary_scope_id: str,
    reveal_ordinal: int,
    reveal_char_end: int | None,
    stage: str,
    parent_ids: Sequence[str],
    ops: Sequence[Mapping[str, Any]],
) -> str:
    """Compute canonical manifest SHA-256 over commit lineage and ordered operations.

    Args:
        repo_id: Repository identifier.
        branch_name: Target branch name.
        primary_scope_id: Primary scope identifier.
        reveal_ordinal: Monotonic disclosure ordinal.
        reveal_char_end: Optional character-offset ceiling.
        stage: Pipeline commit stage string.
        parent_ids: Ordered sequence of parent commit IDs.
        ops: Ordered sequence of operation dictionaries.

    Returns:
        Hex-encoded SHA-256 digest of the canonical commit manifest.
    """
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


@dataclass(frozen=True, slots=True)
class CommitEvent:
    """K-10 metadata-only event emitted when a commit seals (never contains quote prose).

    Attributes:
        commit_id: Sealed commit identifier.
        repo_id: Repository identifier.
        branch_name: Target branch name.
        primary_scope_id: Primary scope identifier of the commit.
        reveal_ordinal: Monotonic disclosure ordinal.
        reveal_char_end: Optional character-offset ceiling.
        op_count: Total number of operations sealed in the commit.
        op_kinds: Ordered tuple of operation kind names in the commit.
        retracted_version_keys: Document version keys retracted by the commit.
        purged_version_keys: Document version keys flagged with ``content_removed=True``.
    """

    commit_id: str
    repo_id: str
    branch_name: str
    primary_scope_id: str
    reveal_ordinal: int
    reveal_char_end: int | None
    op_count: int
    op_kinds: tuple[str, ...]
    retracted_version_keys: tuple[str, ...] = ()
    purged_version_keys: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        """Serialize commit event metadata into a JSON-compatible dictionary."""
        return {
            "commit_id": self.commit_id,
            "repo_id": self.repo_id,
            "branch_name": self.branch_name,
            "primary_scope_id": self.primary_scope_id,
            "reveal_ordinal": self.reveal_ordinal,
            "reveal_char_end": self.reveal_char_end,
            "op_count": self.op_count,
            "op_kinds": list(self.op_kinds),
            "retracted_version_keys": list(self.retracted_version_keys),
            "purged_version_keys": list(self.purged_version_keys),
        }


@runtime_checkable
class CommitHook(Protocol):
    """Lifecycle hook notified on sealed commits and CAS commit conflicts."""

    def on_commit(self, event: CommitEvent) -> None:
        """Handle a sealed commit event containing only K-10 safe metadata."""

    def on_conflict(
        self,
        branch_name: str,
        expected_parent_commit_id: str | None,
        actual_head_commit_id: str | None,
    ) -> None:
        """Handle a compare-and-swap commit conflict before the error propagates."""


@runtime_checkable
class BlobStore(Protocol):
    """External binary blob storage port decoupled from the KVCS ledger."""

    def put_blob(self, key: str, data: bytes) -> None:
        """Persist raw bytes under *key*."""

    def get_blob(self, key: str) -> bytes | None:
        """Return stored bytes for *key*, or ``None`` if absent."""

    def delete_blob(self, key: str) -> bool:
        """Remove *key* if present and return ``True`` when deleted."""

    def has_blob(self, key: str) -> bool:
        """Return ``True`` when *key* exists in the blob store."""


def _validate_blob_key(key: str) -> tuple[str, ...]:
    """Validate *key* against empty segments and path-traversal components."""
    if not isinstance(key, str) or not key or key != key.strip():
        raise ValueError(f"Invalid blob key: {key!r}")
    if "\x00" in key or "\\" in key or key.startswith("/"):
        raise ValueError(f"Unsafe blob key: {key!r}")
    parts = key.split("/")
    for part in parts:
        if not part or part in (".", ".."):
            raise ValueError(f"Path traversal segment not allowed in blob key: {key!r}")
    return tuple(parts)


class InMemoryBlobStore:
    """Thread-safe in-memory :class:`BlobStore` reference implementation."""

    def __init__(self) -> None:
        """Initialize an empty in-memory blob dictionary guarded by an ``RLock``."""
        self._lock = threading.RLock()
        self._blobs: dict[str, bytes] = {}

    def put_blob(self, key: str, data: bytes) -> None:
        """Store *data* under *key* in memory."""
        _validate_blob_key(key)
        if not isinstance(data, (bytes, bytearray, memoryview)):
            raise TypeError(f"Blob data must be bytes-like, got {type(data)!r}")
        with self._lock:
            self._blobs[key] = bytes(data)

    def get_blob(self, key: str) -> bytes | None:
        """Return stored bytes for *key*, or ``None`` when missing."""
        _validate_blob_key(key)
        with self._lock:
            return self._blobs.get(key)

    def delete_blob(self, key: str) -> bool:
        """Delete *key* from memory and return ``True`` if it existed."""
        _validate_blob_key(key)
        with self._lock:
            return self._blobs.pop(key, None) is not None

    def has_blob(self, key: str) -> bool:
        """Return ``True`` if *key* is currently stored."""
        _validate_blob_key(key)
        with self._lock:
            return key in self._blobs


class FileSystemBlobStore:
    """Path-traversal-safe filesystem :class:`BlobStore` using atomic temp+replace writes."""

    def __init__(self, root_dir: Path | str) -> None:
        """Initialize a filesystem blob store rooted at *root_dir*.

        Args:
            root_dir: Base directory under which all blob keys are stored.
        """
        self.root_dir = Path(root_dir)
        self.root_dir.mkdir(parents=True, exist_ok=True)
        self._root_resolved = self.root_dir.resolve()
        self._lock = threading.RLock()

    def _resolve_key_path(self, key: str) -> Path:
        parts = _validate_blob_key(key)
        candidate = self._root_resolved.joinpath(*parts)
        resolved = candidate.resolve()
        if resolved == self._root_resolved or not resolved.is_relative_to(self._root_resolved):
            raise ValueError(f"Blob key escapes root directory: {key!r}")
        return resolved

    def put_blob(self, key: str, data: bytes) -> None:
        """Atomically write *data* to disk under *key* via temp file + ``os.replace``."""
        if not isinstance(data, (bytes, bytearray, memoryview)):
            raise TypeError(f"Blob data must be bytes-like, got {type(data)!r}")
        target = self._resolve_key_path(key)
        payload = bytes(data)
        with self._lock:
            target.parent.mkdir(parents=True, exist_ok=True)
            tmp_path: str | None = None
            try:
                with tempfile.NamedTemporaryFile(
                    mode="wb",
                    dir=target.parent,
                    prefix=".kvcs_blob_",
                    delete=False,
                ) as tmp_file:
                    tmp_path = tmp_file.name
                    tmp_file.write(payload)
                    tmp_file.flush()
                    os.fsync(tmp_file.fileno())
                os.replace(tmp_path, target)
            except Exception:
                if tmp_path is not None and os.path.exists(tmp_path):
                    os.unlink(tmp_path)
                raise

    def get_blob(self, key: str) -> bytes | None:
        """Read and return blob bytes for *key*, or ``None`` if absent."""
        target = self._resolve_key_path(key)
        with self._lock:
            if not target.is_file():
                return None
            return target.read_bytes()

    def delete_blob(self, key: str) -> bool:
        """Unlink the blob file at *key* if present and return ``True`` when removed."""
        target = self._resolve_key_path(key)
        with self._lock:
            if not target.is_file():
                return False
            target.unlink()
            return True

    def has_blob(self, key: str) -> bool:
        """Return ``True`` when a blob file exists for *key*."""
        target = self._resolve_key_path(key)
        with self._lock:
            return target.is_file()


@runtime_checkable
class LedgerBackend(Protocol):
    """Semantic storage port abstracting KVCS ledger persistence across backends."""

    @property
    def backend_kind(self) -> str:
        """Short identifier for this backend implementation (e.g. ``'sqlite'``, ``'memory'``)."""

    @property
    def cache_key_id(self) -> str:
        """Stable instance/database token used to isolate in-process projection caches."""

    def get_meta(self) -> dict[str, str]:
        """Return key-value metadata stored in ``repo_meta``."""

    def get_ref(self, ref_name: str) -> str | None:
        """Return the commit ID bound to *ref_name*, or ``None`` if absent."""

    def set_ref(self, ref_name: str, ref_kind: str, commit_id: str) -> None:
        """Create or update a branch, tag, or HEAD ref pointer."""

    def list_refs(self) -> list[dict[str, str]]:
        """List all repository refs sorted by ``ref_name``."""

    def resolve_revision(self, rev: str) -> str:
        """Resolve a ref name, branch/tag short name, or commit ID to a concrete commit ID."""

    def init_repository_state(
        self,
        *,
        meta: Mapping[str, str],
        root_commit: Mapping[str, Any],
        default_scope: Mapping[str, Any],
        initial_refs: Sequence[tuple[str, str, str]],
    ) -> None:
        """Persist initial repository metadata, root commit ``c0``, root scope, and refs."""

    def get_commit(self, commit_id: str) -> CommitRecord:
        """Load a :class:`CommitRecord` by exact *commit_id* or raise ``ValueError``."""

    def get_commit_dict(self, commit_id: str) -> dict[str, Any] | None:
        """Load raw commit fields as a dictionary, or ``None`` if not found."""

    def list_commits(
        self,
        *,
        rev: str = "refs/heads/main",
        max_reveal_ordinal: int | None = None,
        scope_id: str | None = None,
    ) -> list[CommitRecord]:
        """List commits along *rev* lineage filtered by ordinal ceiling and optional scope."""

    def collect_ancestor_chain(self, tip_commit_id: str) -> list[dict[str, Any]]:
        """Return ancestor commit dicts from root to *tip_commit_id* in topological order."""

    def list_commit_parents(self, commit_id: str | None = None) -> list[tuple[str, str, int]]:
        """Return ``(commit_id, parent_id, parent_order)`` edges ordered by ``parent_order``."""

    def list_distinct_reveal_ordinals(self) -> list[int]:
        """Return sorted distinct ``reveal_ordinal`` integers present across commits."""

    def list_all_commits(self) -> list[dict[str, Any]]:
        """Return all commit dictionaries stored in the repository."""

    def get_op(self, op_id: str) -> dict[str, Any] | None:
        """Return parsed operation dictionary by exact *op_id*, or ``None`` if missing."""

    def list_commit_ops(
        self,
        *,
        commit_id: str | None = None,
        op_kind: str | Sequence[str] | None = None,
        target_ids: Sequence[str] | None = None,
    ) -> list[dict[str, Any]]:
        """Query parsed operation dictionaries with optional commit, kind, and target filters."""

    def get_commit_max_op_char_end(self, commit_id: str) -> int | None:
        """Return maximum ``evidence.char_end`` across ops in *commit_id*, or ``None``."""

    def read_staging(self, slot: str) -> dict[str, Any] | None:
        """Read staged batch state for *slot*, or ``None`` if empty."""

    def write_staging(
        self,
        *,
        slot: str,
        base_commit_id: str,
        proposed_ops: Sequence[Mapping[str, Any]],
        validation_status: str,
        rejections: Sequence[Mapping[str, Any]],
    ) -> None:
        """Persist validated or rejected candidate operations into *slot*."""

    def delete_staging(self, slot: str) -> None:
        """Remove a staging slot if present."""

    def list_scopes(self) -> list[dict[str, Any]]:
        """List all registered scopes sorted by ``(opened_commit_id, scope_id)``."""

    def get_scope(self, scope_id: str) -> dict[str, Any] | None:
        """Return a single scope dictionary by *scope_id*, or ``None`` if absent."""

    def list_mentions(self) -> list[dict[str, Any]]:
        """List all persisted immutable mentions."""

    def list_mention_bindings(
        self,
        *,
        mention_id: str | None = None,
        entity_ids: Sequence[str] | None = None,
    ) -> list[dict[str, Any]]:
        """List mention-to-entity bindings filtered by *mention_id* or *entity_ids*."""

    def list_justifications(
        self,
        *,
        premise_kind: str | None = None,
        premise_id: str | None = None,
    ) -> list[dict[str, Any]]:
        """List TMS justification edges with optional premise kind/ID filters."""

    def has_incoming_justifications(self, assertion_id: str) -> bool:
        """Return ``True`` when any operation targeting *assertion_id* has justifications."""

    def register_bridge_commit(
        self,
        *,
        bridge_id: str,
        required_chapters: Sequence[str],
        ops: Sequence[Mapping[str, Any]],
        message: str,
    ) -> None:
        """Persist a conditional non-linear ``bridge_commits`` entry."""

    def list_bridge_commits(self) -> list[dict[str, Any]]:
        """Return all registered bridge commit entries sorted by ``bridge_id``."""

    def append_stage2_audit(
        self,
        entry: Mapping[str, Any],
        tool_traces: Sequence[Mapping[str, Any]] = (),
    ) -> None:
        """Append a Stage-2 audit summary record and optional tool call traces."""

    def get_checkpoint(self, commit_id: str) -> dict[str, Any] | None:
        """Load a materialized checkpoint for *commit_id*, or ``None`` if absent."""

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
        """Persist a compressed materialized checkpoint for *commit_id*."""

    def checkpoint_stats(self) -> tuple[int, str]:
        """Return ``(checkpoint_count, max_commit_id)`` for projection cache invalidation."""

    def fork_prefix_in_memory(
        self,
        *,
        max_reveal_ordinal: int,
        max_char_end: int | None = None,
        tip_commit_id: str | None = None,
        included_commit_ids: Sequence[str] | None = None,
    ) -> InMemoryLedgerBackend:
        """Materialize an isolated in-memory prefix backend truncated at a horizon boundary."""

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
        """Atomically seal staged operations into a commit with optional CAS validation."""

    def close(self) -> None:
        """Release underlying backend resources."""


def _collect_ancestor_chain_from_maps(
    commits_map: Mapping[str, Mapping[str, Any]],
    parents_map: Mapping[str, Sequence[str]],
    tip_commit_id: str,
) -> list[dict[str, Any]]:
    """Compute deterministic topological ancestor chain from root to *tip_commit_id*."""
    visited: set[str] = set()
    local_commits: dict[str, dict[str, Any]] = {}
    local_parents: dict[str, list[str]] = {}
    stack = [tip_commit_id]
    while stack:
        cid = stack.pop()
        if cid in visited:
            continue
        visited.add(cid)
        crow = commits_map.get(cid)
        if crow is None:
            raise ValueError(f"Missing commit in DAG: {cid}")
        local_commits[cid] = dict(crow)
        plist = list(parents_map.get(cid, ()))
        local_parents[cid] = plist
        for pid in plist:
            if pid not in visited:
                stack.append(pid)

    depth_cache: dict[str, int] = {}

    def _depth(cid: str) -> int:
        if cid in depth_cache:
            return depth_cache[cid]
        plist = local_parents.get(cid, [])
        depth = 0 if not plist else 1 + max(_depth(parent) for parent in plist)
        depth_cache[cid] = depth
        return depth

    return sorted(
        local_commits.values(),
        key=lambda r: (
            _depth(str(r["commit_id"])),
            int(r["reveal_ordinal"]),
            str(r["commit_id"]),
        ),
    )


def _clip_operation_for_prefix(op: dict[str, Any], max_char_end: int) -> dict[str, Any] | None:
    def visible(evidence: Mapping[str, Any]) -> bool:
        end = evidence.get("char_end")
        return end is None or int(end) <= max_char_end

    evidence = op["evidence"]
    if not visible(evidence):
        return None
    if op["op_kind"] != OpKind.CORRECT_COMMIT:
        return op

    replacements = []
    for index, replacement in enumerate(op["payload"].get("replacement_ops", [])):
        if visible(replacement.get("evidence", evidence)):
            # Removing an earlier replacement must not renumber generated IDs.
            replacements.append(
                {
                    **replacement,
                    "op_id": replacement.get("op_id") or f"{op['op_id']}::rep{index}",
                }
            )
    return {**op, "payload": {**op["payload"], "replacement_ops": replacements}}


def _build_justifications_for_op(
    op_id: str,
    op_kind: str,
    payload: Mapping[str, Any],
    premise_refs: Sequence[Mapping[str, Any]],
) -> list[tuple[str, str, str]]:
    """Derive sorted deduplicated ``(premise_kind, premise_id, relation)`` edges for an op."""
    dedup_justs: set[tuple[str, str, str]] = set()
    for ref in premise_refs:
        dedup_justs.add((str(ref["premise_kind"]), str(ref["premise_id"]), str(ref["relation"])))
    if op_kind == OpKind.ADD_ASSERTION:
        for mid in payload.get("mention_ids", []):
            dedup_justs.add((str(PremiseKind.MENTION), str(mid), "supports"))
        object_version = payload.get("object_version")
        if object_version:
            dedup_justs.add(
                (
                    str(PremiseKind.DOCUMENT_VERSION),
                    document_version_key(str(payload["object_ref"]), str(object_version)),
                    "depends_on",
                )
            )
        subject_version = payload.get("subject_version")
        if subject_version:
            dedup_justs.add(
                (
                    str(PremiseKind.DOCUMENT_VERSION),
                    document_version_key(str(payload["subject_id"]), str(subject_version)),
                    "depends_on",
                )
            )
    return sorted(dedup_justs)


class InMemoryLedgerBackend:
    """Thread-safe pure-Python in-memory implementation of :class:`LedgerBackend`."""

    def __init__(self) -> None:
        """Initialize an empty in-memory KVCS ledger protected by ``threading.RLock``."""
        self._lock = threading.RLock()
        self._instance_id = new_ulid()
        self._meta: dict[str, str] = {}
        self._refs: dict[str, dict[str, str]] = {}
        self._commits: dict[str, dict[str, Any]] = {}
        self._commit_parents: dict[str, list[str]] = {}
        self._commit_ops_by_id: dict[str, dict[str, Any]] = {}
        self._commit_ops_by_commit: dict[str, list[dict[str, Any]]] = {}
        self._scopes: dict[str, dict[str, Any]] = {}
        self._mentions: dict[str, dict[str, Any]] = {}
        self._mention_bindings: dict[tuple[str, str], dict[str, Any]] = {}
        self._justifications: list[dict[str, Any]] = []
        self._staging: dict[str, dict[str, Any]] = {}
        self._bridge_commits: dict[str, dict[str, Any]] = {}
        self._checkpoints: dict[str, dict[str, Any]] = {}
        self._stage2_audit: dict[str, dict[str, Any]] = {}
        self._stage2_tool_traces: dict[str, list[dict[str, Any]]] = {}
        self._closed = False

    @property
    def backend_kind(self) -> str:
        """Return ``'memory'``."""
        return "memory"

    @property
    def cache_key_id(self) -> str:
        """Return unique per-instance projection cache identifier."""
        return f"memory:{self._instance_id}"

    def get_meta(self) -> dict[str, str]:
        """Return a copy of repository metadata."""
        with self._lock:
            return dict(self._meta)

    def set_meta(self, key: str, value: str) -> None:
        """Set or overwrite a single metadata entry."""
        with self._lock:
            self._meta[str(key)] = str(value)

    def get_ref(self, ref_name: str) -> str | None:
        """Return the commit ID referenced by *ref_name*, or ``None``."""
        with self._lock:
            ref = self._refs.get(ref_name)
            return str(ref["commit_id"]) if ref is not None else None

    def set_ref(self, ref_name: str, ref_kind: str, commit_id: str) -> None:
        """Set or update a branch, tag, or HEAD ref pointer."""
        with self._lock:
            if commit_id not in self._commits:
                raise ValueError(f"Unknown commit_id for ref {ref_name!r}: {commit_id}")
            self._refs[ref_name] = {
                "ref_name": str(ref_name),
                "ref_kind": str(ref_kind),
                "commit_id": str(commit_id),
            }

    def list_refs(self) -> list[dict[str, str]]:
        """List all refs ordered by ``ref_name``."""
        with self._lock:
            return [dict(self._refs[name]) for name in sorted(self._refs)]

    def resolve_revision(self, rev: str) -> str:
        """Resolve ref, branch short name, tag short name, or commit ID."""
        with self._lock:
            for candidate in (rev, f"refs/heads/{rev}", f"refs/tags/{rev}"):
                ref = self._refs.get(candidate)
                if ref is not None:
                    return str(ref["commit_id"])
            if rev in self._commits:
                return rev
        raise ValueError(f"Unknown KVCS revision or ref: {rev}")

    def init_repository_state(
        self,
        *,
        meta: Mapping[str, str],
        root_commit: Mapping[str, Any],
        default_scope: Mapping[str, Any],
        initial_refs: Sequence[tuple[str, str, str]],
    ) -> None:
        """Initialize metadata, root commit ``c0``, default scope, and initial refs."""
        with self._lock:
            if "repo_id" in self._meta:
                raise ValueError("KVCS repository already initialized")
            self._meta = {str(k): str(v) for k, v in meta.items()}
            cid = str(root_commit["commit_id"])
            self._commits[cid] = dict(root_commit)
            self._commit_parents[cid] = []
            self._commit_ops_by_commit[cid] = []
            sid = str(default_scope["scope_id"])
            self._scopes[sid] = dict(default_scope)
            for ref_name, ref_kind, target_cid in initial_refs:
                self._refs[str(ref_name)] = {
                    "ref_name": str(ref_name),
                    "ref_kind": str(ref_kind),
                    "commit_id": str(target_cid),
                }

    def _build_commit_record(self, cid: str) -> CommitRecord:
        row = self._commits.get(cid)
        if row is None:
            raise ValueError(f"Commit not found: {cid}")
        parents = tuple(self._commit_parents.get(cid, ()))
        op_count = len(self._commit_ops_by_commit.get(cid, ()))
        return CommitRecord(
            commit_id=str(row["commit_id"]),
            repo_id=str(row["repo_id"]),
            branch_name=str(row["branch_name"]),
            primary_scope_id=str(row["primary_scope_id"]),
            reveal_ordinal=int(row["reveal_ordinal"]),
            reveal_char_end=row.get("reveal_char_end"),
            stage=CommitStage(str(row["stage"])),
            author_kind=AuthorKind(str(row["author_kind"])),
            author_id=str(row["author_id"]),
            message=str(row["message"]),
            manifest_hash=str(row["manifest_hash"]),
            created_at=str(row["created_at"]),
            parent_ids=parents,
            op_count=op_count,
        )

    def get_commit(self, commit_id: str) -> CommitRecord:
        """Return :class:`CommitRecord` for *commit_id* or raise ``ValueError``."""
        with self._lock:
            return self._build_commit_record(commit_id)

    def get_commit_dict(self, commit_id: str) -> dict[str, Any] | None:
        """Return raw commit dictionary for *commit_id*, or ``None`` if absent."""
        with self._lock:
            row = self._commits.get(commit_id)
            return dict(row) if row is not None else None

    def list_commits(
        self,
        *,
        rev: str = "refs/heads/main",
        max_reveal_ordinal: int | None = None,
        scope_id: str | None = None,
    ) -> list[CommitRecord]:
        """List commits along *rev* lineage matching optional horizon and scope filters."""
        with self._lock:
            tip = self.resolve_revision(rev)
            chain = _collect_ancestor_chain_from_maps(self._commits, self._commit_parents, tip)
            out: list[CommitRecord] = []
            for crow in chain:
                r_ord = int(crow["reveal_ordinal"])
                if max_reveal_ordinal is not None and r_ord > max_reveal_ordinal:
                    continue
                if scope_id is not None and str(crow["primary_scope_id"]) != scope_id:
                    continue
                out.append(self._build_commit_record(str(crow["commit_id"])))
            return out

    def collect_ancestor_chain(self, tip_commit_id: str) -> list[dict[str, Any]]:
        """Return ancestor commit dictionaries from root to *tip_commit_id*."""
        with self._lock:
            return _collect_ancestor_chain_from_maps(
                self._commits, self._commit_parents, tip_commit_id
            )

    def list_commit_parents(self, commit_id: str | None = None) -> list[tuple[str, str, int]]:
        """Return ``(commit_id, parent_id, parent_order)`` tuples."""
        with self._lock:
            if commit_id is not None:
                parents = self._commit_parents.get(commit_id, ())
                return [(commit_id, pid, idx) for idx, pid in enumerate(parents)]
            edges: list[tuple[str, str, int]] = []
            for cid, parents in self._commit_parents.items():
                for idx, pid in enumerate(parents):
                    edges.append((cid, pid, idx))
            edges.sort(key=lambda item: (item[2], item[0], item[1]))
            return edges

    def list_distinct_reveal_ordinals(self) -> list[int]:
        """Return sorted unique ``reveal_ordinal`` integers across commits."""
        with self._lock:
            return sorted({int(c["reveal_ordinal"]) for c in self._commits.values()})

    def list_all_commits(self) -> list[dict[str, Any]]:
        """Return all stored commit dictionaries."""
        with self._lock:
            return [dict(c) for c in self._commits.values()]

    def get_op(self, op_id: str) -> dict[str, Any] | None:
        """Return a deep-copied operation dictionary by *op_id*, or ``None``."""
        with self._lock:
            op = self._commit_ops_by_id.get(op_id)
            return copy.deepcopy(op) if op is not None else None

    def list_commit_ops(
        self,
        *,
        commit_id: str | None = None,
        op_kind: str | Sequence[str] | None = None,
        target_ids: Sequence[str] | None = None,
    ) -> list[dict[str, Any]]:
        """Query committed operations filtered by commit, kind(s), and/or target ID(s)."""
        kind_set: set[str] | None = None
        if isinstance(op_kind, str):
            kind_set = {op_kind}
        elif op_kind is not None:
            kind_set = {str(k) for k in op_kind}

        target_set: set[str] | None = None
        if target_ids is not None:
            target_set = {str(t) for t in target_ids}

        with self._lock:
            if commit_id is not None:
                pool = self._commit_ops_by_commit.get(commit_id, ())
            else:
                pool = list(self._commit_ops_by_id.values())

            results = [
                copy.deepcopy(op)
                for op in pool
                if (kind_set is None or str(op["op_kind"]) in kind_set)
                and (target_set is None or str(op["target_id"]) in target_set)
            ]
            if commit_id is not None:
                results.sort(key=lambda item: int(item["op_order"]))
            else:
                results.sort(key=lambda item: (str(item["commit_id"]), int(item["op_order"])))
            return results

    def get_commit_max_op_char_end(self, commit_id: str) -> int | None:
        """Return maximum ``evidence.char_end`` across ops in *commit_id*, or ``None``."""
        with self._lock:
            ops = self._commit_ops_by_commit.get(commit_id, ())
            max_end: int | None = None
            for op in ops:
                ev = op.get("evidence")
                if isinstance(ev, Mapping) and ev.get("char_end") is not None:
                    val = int(ev["char_end"])
                    if max_end is None or val > max_end:
                        max_end = val
            return max_end

    def read_staging(self, slot: str) -> dict[str, Any] | None:
        """Read staged batch dictionary for *slot*, or ``None``."""
        with self._lock:
            entry = self._staging.get(slot)
            return copy.deepcopy(entry) if entry is not None else None

    def write_staging(
        self,
        *,
        slot: str,
        base_commit_id: str,
        proposed_ops: Sequence[Mapping[str, Any]],
        validation_status: str,
        rejections: Sequence[Mapping[str, Any]],
    ) -> None:
        """Store staged candidate ops and validation status under *slot*."""
        with self._lock:
            self._staging[slot] = {
                "stage_slot": str(slot),
                "base_commit_id": str(base_commit_id),
                "proposed_ops": [copy.deepcopy(dict(op)) for op in proposed_ops],
                "validation_status": str(validation_status),
                "rejections": [copy.deepcopy(dict(rej)) for rej in rejections],
            }

    def delete_staging(self, slot: str) -> None:
        """Delete *slot* from staging if present."""
        with self._lock:
            self._staging.pop(slot, None)

    def list_scopes(self) -> list[dict[str, Any]]:
        """List registered scopes ordered by ``(opened_commit_id, scope_id)``."""
        with self._lock:
            scopes = [dict(s) for s in self._scopes.values()]
            scopes.sort(key=lambda s: (str(s["opened_commit_id"]), str(s["scope_id"])))
            return scopes

    def get_scope(self, scope_id: str) -> dict[str, Any] | None:
        """Return scope dictionary for *scope_id*, or ``None``."""
        with self._lock:
            row = self._scopes.get(scope_id)
            return dict(row) if row is not None else None

    def list_mentions(self) -> list[dict[str, Any]]:
        """List all persisted mentions."""
        with self._lock:
            return [copy.deepcopy(m) for m in self._mentions.values()]

    def list_mention_bindings(
        self,
        *,
        mention_id: str | None = None,
        entity_ids: Sequence[str] | None = None,
    ) -> list[dict[str, Any]]:
        """List mention bindings filtered by *mention_id* or *entity_ids*."""
        eid_set = {str(e) for e in entity_ids} if entity_ids is not None else None
        with self._lock:
            out: list[dict[str, Any]] = []
            for binding in self._mention_bindings.values():
                if mention_id is not None and str(binding["mention_id"]) != mention_id:
                    continue
                if eid_set is not None and (
                    binding["entity_id"] is None or str(binding["entity_id"]) not in eid_set
                ):
                    continue
                out.append(dict(binding))
            return out

    def list_justifications(
        self,
        *,
        premise_kind: str | None = None,
        premise_id: str | None = None,
    ) -> list[dict[str, Any]]:
        """List TMS justification edges filtered by optional premise kind and ID."""
        with self._lock:
            return [
                dict(j)
                for j in self._justifications
                if (premise_kind is None or str(j["premise_kind"]) == premise_kind)
                and (premise_id is None or str(j["premise_id"]) == premise_id)
            ]

    def has_incoming_justifications(self, assertion_id: str) -> bool:
        """Return ``True`` when any justified assertion op targets *assertion_id*."""
        with self._lock:
            for just in self._justifications:
                op = self._commit_ops_by_id.get(str(just["derived_op_id"]))
                if op is None:
                    continue
                if str(op["op_kind"]) not in (
                    OpKind.ADD_ASSERTION,
                    OpKind.TRANSITION_ASSERTION,
                ):
                    continue
                if str(op["target_id"]) == assertion_id:
                    return True
                payload = op.get("payload") or {}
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
        with self._lock:
            self._bridge_commits[str(bridge_id)] = {
                "bridge_id": str(bridge_id),
                "required_chapters": sorted(set(str(ch) for ch in required_chapters)),
                "ops": [copy.deepcopy(dict(op)) for op in ops],
                "message": str(message),
            }

    def list_bridge_commits(self) -> list[dict[str, Any]]:
        """List all registered bridge commits ordered by ``bridge_id``."""
        with self._lock:
            return [
                copy.deepcopy(self._bridge_commits[bid]) for bid in sorted(self._bridge_commits)
            ]

    def append_stage2_audit(
        self,
        entry: Mapping[str, Any],
        tool_traces: Sequence[Mapping[str, Any]] = (),
    ) -> None:
        """Persist a Stage-2 audit entry and its associated tool traces."""
        run_id = str(entry["run_id"])
        record = {
            "run_id": run_id,
            "reveal_ordinal": int(entry["reveal_ordinal"]),
            "tier": str(entry["tier"]),
            "reasons": list(entry.get("reasons", ())),
            "tool_calls": int(entry["tool_calls"]),
            "bytes_used": int(entry["bytes_used"]),
            "proposed_count": int(entry["proposed_count"]),
            "committed_count": int(entry["committed_count"]),
            "rejected_count": int(entry["rejected_count"]),
            "commit_id": entry.get("commit_id"),
            "outcome": str(entry["outcome"]),
            "rejections": list(entry.get("rejections", ())),
            "created_at": str(entry.get("created_at") or _utc_now_iso()),
        }
        traces = [
            {
                "run_id": run_id,
                "call_index": int(tr.get("call_index", idx)),
                "tool": str(tr["tool"]),
                "args": copy.deepcopy(dict(tr.get("args", {}))),
                "response_sha256": str(tr["response_sha256"]),
                "bytes_used": int(tr["bytes_used"]),
                "truncated": int(bool(tr.get("truncated", False))),
                "latency_ms": float(tr.get("latency_ms", 0.0)),
            }
            for idx, tr in enumerate(tool_traces)
        ]
        with self._lock:
            self._stage2_audit[run_id] = record
            self._stage2_tool_traces[run_id] = traces

    def get_checkpoint(self, commit_id: str) -> dict[str, Any] | None:
        """Return stored checkpoint dictionary for *commit_id*, or ``None``."""
        with self._lock:
            ckpt = self._checkpoints.get(commit_id)
            return dict(ckpt) if ckpt is not None else None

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
        """Save or replace a compressed materialized checkpoint for *commit_id*."""
        with self._lock:
            if commit_id not in self._commits:
                raise ValueError(f"Cannot save checkpoint for unknown commit: {commit_id}")
            self._checkpoints[commit_id] = {
                "commit_id": str(commit_id),
                "state_hash": str(state_hash),
                "schema_version": str(schema_version),
                "entity_count": int(entity_count),
                "assertion_count": int(assertion_count),
                "state_blob": bytes(state_blob),
            }

    def checkpoint_stats(self) -> tuple[int, str]:
        """Return ``(checkpoint_count, max_commit_id)``."""
        with self._lock:
            if not self._checkpoints:
                return (0, "")
            return (len(self._checkpoints), max(self._checkpoints.keys()))

    def fork_prefix_in_memory(
        self,
        *,
        max_reveal_ordinal: int,
        max_char_end: int | None = None,
        tip_commit_id: str | None = None,
        included_commit_ids: Sequence[str] | None = None,
    ) -> InMemoryLedgerBackend:
        """Create an isolated in-memory prefix ledger truncated at the given horizon."""
        allowed_set = set(included_commit_ids) if included_commit_ids is not None else None
        forked = InMemoryLedgerBackend()
        with self._lock:
            forked._meta = dict(self._meta)
            keep_ids: set[str] = set()
            for cid, crow in self._commits.items():
                if int(crow["reveal_ordinal"]) > max_reveal_ordinal:
                    continue
                if allowed_set is not None and cid not in allowed_set:
                    continue
                keep_ids.add(cid)
                forked._commits[cid] = dict(crow)

            for cid in keep_ids:
                parents = [pid for pid in self._commit_parents.get(cid, ()) if pid in keep_ids]
                forked._commit_parents[cid] = parents
                kept_ops: list[dict[str, Any]] = []
                for op in self._commit_ops_by_commit.get(cid, ()):
                    copied_op = copy.deepcopy(op)
                    if max_char_end is not None:
                        copied_op = _clip_operation_for_prefix(copied_op, max_char_end)
                        if copied_op is None:
                            continue
                    kept_ops.append(copied_op)
                    forked._commit_ops_by_id[str(copied_op["op_id"])] = copied_op
                forked._commit_ops_by_commit[cid] = kept_ops

            for sid, srow in self._scopes.items():
                if str(srow["opened_commit_id"]) in keep_ids:
                    forked._scopes[sid] = dict(srow)

            for mid, mrow in self._mentions.items():
                if str(mrow["introduced_commit_id"]) in keep_ids:
                    if max_char_end is not None:
                        span = mrow.get("source_span") or {}
                        c_end = int(span["char_end"]) if span.get("char_end") is not None else 0
                        if c_end > max_char_end:
                            continue
                    forked._mentions[mid] = copy.deepcopy(mrow)

            for key, brow in self._mention_bindings.items():
                if str(brow["commit_id"]) in keep_ids:
                    forked._mention_bindings[key] = dict(brow)

            for just in self._justifications:
                if str(just["derived_op_id"]) in forked._commit_ops_by_id:
                    forked._justifications.append(dict(just))

            resolved_tip = tip_commit_id
            if resolved_tip is None:
                main_ref = self._refs.get("refs/heads/main")
                if main_ref is not None and str(main_ref["commit_id"]) in keep_ids:
                    resolved_tip = str(main_ref["commit_id"])
                elif keep_ids:
                    ordered = sorted(
                        forked._commits.values(),
                        key=lambda c: (int(c["reveal_ordinal"]), str(c["commit_id"])),
                    )
                    resolved_tip = str(ordered[-1]["commit_id"])
            if resolved_tip is not None and resolved_tip in forked._commits:
                forked._refs["refs/heads/main"] = {
                    "ref_name": "refs/heads/main",
                    "ref_kind": "branch",
                    "commit_id": resolved_tip,
                }
                forked._refs["HEAD"] = {
                    "ref_name": "HEAD",
                    "ref_kind": "head",
                    "commit_id": resolved_tip,
                }
        return forked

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
        """Atomically seal staged ops into a commit with full rollback on any failure."""
        with self._lock:
            stage_row = self._staging.get(slot)
            if stage_row is None:
                raise ValueError(f"Nothing staged in slot {slot!r}; call stage_ops() first")
            if str(stage_row["validation_status"]) != "valid":
                raise ValueError(
                    f"Cannot commit rejected staging slot {slot!r}: "
                    f"{canonical_json(stage_row['rejections'])}"
                )

            base_commit_id = str(stage_row["base_commit_id"])
            if expected_parent_commit_id is not None:
                ref_row = self._refs.get(f"refs/heads/{branch_name}")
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
                p_row = self._commits.get(pid)
                if p_row is None:
                    raise ValueError(f"Unknown parent commit: {pid}")
                parent_char_end = (
                    int(p_row["reveal_char_end"])
                    if p_row.get("reveal_char_end") is not None
                    else None
                )
                horizon_policy.validate_commit(
                    ordinal=reveal_ordinal,
                    char_end=reveal_char_end,
                    parent_ordinal=int(p_row["reveal_ordinal"]),
                    parent_char_end=parent_char_end,
                )

            ops_raw: list[dict[str, Any]] = copy.deepcopy(stage_row["proposed_ops"])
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

            # Snapshot mutable containers so any mid-commit exception rolls back completely.
            snap_scopes = copy.deepcopy(self._scopes)
            snap_mentions = copy.deepcopy(self._mentions)
            snap_bindings = copy.deepcopy(self._mention_bindings)
            snap_justs_len = len(self._justifications)
            snap_ops_by_id = dict(self._commit_ops_by_id)

            try:
                commit_dict = {
                    "commit_id": commit_id,
                    "repo_id": repo_id,
                    "branch_name": branch_name,
                    "primary_scope_id": primary_scope_id,
                    "reveal_ordinal": reveal_ordinal,
                    "reveal_char_end": reveal_char_end,
                    "stage": stage,
                    "author_kind": author_kind,
                    "author_id": author_id,
                    "message": message,
                    "manifest_hash": manifest_hash,
                    "created_at": created_at,
                }
                committed_ops: list[dict[str, Any]] = []
                for order_idx, op in enumerate(ops_raw):
                    op_id = str(op["op_id"])
                    if op_id in self._commit_ops_by_id:
                        raise ValueError(f"Duplicate op_id: {op_id}")
                    op_kind = str(op["op_kind"])
                    op_scope = str(op["scope_id"])
                    target_id = str(op["target_id"])
                    payload = dict(op["payload"])
                    evidence = dict(op.get("evidence", {}))

                    op_entry = {
                        "op_id": op_id,
                        "commit_id": commit_id,
                        "op_order": order_idx,
                        "op_kind": op_kind,
                        "scope_id": op_scope,
                        "target_id": target_id,
                        "payload": payload,
                        "evidence": evidence,
                    }
                    self._commit_ops_by_id[op_id] = op_entry
                    committed_ops.append(op_entry)

                    if op_kind == OpKind.OPEN_SCOPE:
                        if op_scope not in self._scopes:
                            self._scopes[op_scope] = {
                                "scope_id": op_scope,
                                "scope_kind": str(payload["scope_kind"]),
                                "parent_scope_id": payload.get("parent_scope_id"),
                                "opened_commit_id": commit_id,
                                "status": str(payload.get("lifecycle", "active")),
                                "label": str(payload.get("title", payload.get("label", op_scope))),
                            }
                    elif op_kind == OpKind.CLOSE_SCOPE:
                        if op_scope in self._scopes:
                            self._scopes[op_scope]["status"] = str(payload["resolution_status"])
                    elif op_kind == OpKind.ADD_MENTION:
                        mid = str(payload.get("mention_id") or target_id)
                        if mid not in self._mentions:
                            self._mentions[mid] = {
                                "mention_id": mid,
                                "scope_id": op_scope,
                                "source_span": copy.deepcopy(payload["source_span"]),
                                "surface": str(payload["surface"]),
                                "mention_kind": str(payload["mention_kind"]),
                                "introduced_commit_id": commit_id,
                            }
                        eid = payload.get("entity_id")
                        bstatus = "active" if eid else "unresolved"
                        if (mid, commit_id) not in self._mention_bindings:
                            self._mention_bindings[(mid, commit_id)] = {
                                "binding_id": new_ulid(),
                                "mention_id": mid,
                                "entity_id": eid,
                                "commit_id": commit_id,
                                "binding_status": bstatus,
                            }
                    elif op_kind == OpKind.BIND_MENTION:
                        mid = str(payload.get("mention_id") or target_id)
                        eid = payload.get("entity_id")
                        if payload.get("binding_status"):
                            bstatus = str(payload["binding_status"])
                        elif eid is None:
                            bstatus = "unresolved"
                        else:
                            prior_bound = any(
                                b["mention_id"] == mid
                                and b["entity_id"] is not None
                                and str(b["entity_id"]) != str(eid)
                                for b in self._mention_bindings.values()
                            )
                            bstatus = "rebound" if prior_bound else "active"
                        self._mention_bindings[(mid, commit_id)] = {
                            "binding_id": str(payload.get("binding_id") or new_ulid()),
                            "mention_id": mid,
                            "entity_id": eid,
                            "commit_id": commit_id,
                            "binding_status": bstatus,
                        }
                    elif op_kind == OpKind.SPLIT_ENTITY:
                        new_eid = str(payload["new_entity_id"])
                        for mid in payload["reassigned_mention_ids"]:
                            m_str = str(mid)
                            self._mention_bindings[(m_str, commit_id)] = {
                                "binding_id": new_ulid(),
                                "mention_id": m_str,
                                "entity_id": new_eid,
                                "commit_id": commit_id,
                                "binding_status": "rebound",
                            }

                    for pkind, pid, rel in _build_justifications_for_op(
                        op_id, op_kind, payload, op.get("premise_refs", [])
                    ):
                        self._justifications.append(
                            {
                                "justification_id": new_ulid(),
                                "derived_op_id": op_id,
                                "premise_kind": pkind,
                                "premise_id": pid,
                                "relation": rel,
                            }
                        )

                self._commits[commit_id] = commit_dict
                self._commit_parents[commit_id] = parent_ids
                self._commit_ops_by_commit[commit_id] = committed_ops
                self._refs[f"refs/heads/{branch_name}"] = {
                    "ref_name": f"refs/heads/{branch_name}",
                    "ref_kind": "branch",
                    "commit_id": commit_id,
                }
                self._refs["HEAD"] = {
                    "ref_name": "HEAD",
                    "ref_kind": "head",
                    "commit_id": commit_id,
                }
                self._staging.pop(slot, None)
            except Exception:
                self._commits.pop(commit_id, None)
                self._commit_parents.pop(commit_id, None)
                self._commit_ops_by_commit.pop(commit_id, None)
                self._commit_ops_by_id = snap_ops_by_id
                self._scopes = snap_scopes
                self._mentions = snap_mentions
                self._mention_bindings = snap_bindings
                del self._justifications[snap_justs_len:]
                raise

            return self._build_commit_record(commit_id)

    def close(self) -> None:
        """Mark the in-memory ledger backend closed."""
        with self._lock:
            self._closed = True


def _as_backend(repo_or_conn: Any) -> LedgerBackend:
    """Adapt a ``KvcsRepository``, :class:`LedgerBackend`, or ``sqlite3.Connection``."""
    if isinstance(repo_or_conn, sqlite3.Connection):
        from kvcs_core.backends.sqlite import SqliteLedgerBackend

        return SqliteLedgerBackend(repo_or_conn, owns_connection=False)
    backend = getattr(repo_or_conn, "backend", None)
    if isinstance(backend, LedgerBackend):
        return backend
    if isinstance(repo_or_conn, LedgerBackend):
        return repo_or_conn
    raw_conn = getattr(repo_or_conn, "conn", None)
    if isinstance(raw_conn, sqlite3.Connection):
        from kvcs_core.backends.sqlite import SqliteLedgerBackend

        return SqliteLedgerBackend(raw_conn, owns_connection=False)
    raise TypeError(
        f"Expected KvcsRepository, LedgerBackend, or sqlite3.Connection, got {type(repo_or_conn)!r}"
    )


def _memory_backend_factory(uri: str, **kwargs: Any) -> InMemoryLedgerBackend:
    return InMemoryLedgerBackend()


def _sqlite_backend_factory(
    uri_or_path: str,
    *,
    busy_timeout_ms: int = 5000,
    check_same_thread: bool = False,
    **kwargs: Any,
) -> LedgerBackend:
    from kvcs_core.backends.sqlite import SqliteLedgerBackend
    from kvcs_core.schema import open_kvcs_db

    target = uri_or_path
    if target.startswith("sqlite:///"):
        target = target.removeprefix("sqlite:///")
    elif target.startswith("sqlite://"):
        target = target.removeprefix("sqlite://")
    conn = open_kvcs_db(
        target,
        busy_timeout_ms=busy_timeout_ms,
        check_same_thread=check_same_thread,
    )
    return SqliteLedgerBackend(conn, db_path=target, owns_connection=True)


def _postgres_backend_factory(uri: str, **kwargs: Any) -> LedgerBackend:
    from kvcs_core.backends.postgres import PostgresLedgerBackend

    return PostgresLedgerBackend.connect(uri, **kwargs)


def _mysql_backend_factory(uri: str, **kwargs: Any) -> LedgerBackend:
    from kvcs_core.backends.mysql import MySqlLedgerBackend

    return MySqlLedgerBackend.connect(uri, **kwargs)


def _mongo_backend_factory(uri: str, **kwargs: Any) -> LedgerBackend:
    from kvcs_core.backends.mongo import MongoLedgerBackend

    return MongoLedgerBackend.connect(uri, **kwargs)


class BackendRegistry:
    """Thread-safe registry mapping URI schemes to :class:`LedgerBackend` factories."""

    def __init__(self, *, register_defaults: bool = True) -> None:
        """Initialize a backend registry, optionally seeding built-in URI schemes."""
        self._lock = threading.RLock()
        self._factories: dict[str, Callable[..., LedgerBackend]] = {}
        if register_defaults:
            self._factories["memory"] = _memory_backend_factory
            self._factories["sqlite"] = _sqlite_backend_factory
            self._factories["postgres"] = _postgres_backend_factory
            self._factories["postgresql"] = _postgres_backend_factory
            self._factories["mysql"] = _mysql_backend_factory
            self._factories["mongodb"] = _mongo_backend_factory
            self._factories["mongodb+srv"] = _mongo_backend_factory

    def register(
        self,
        scheme: str,
        factory: Callable[..., LedgerBackend],
        *,
        replace: bool = False,
    ) -> None:
        """Register a backend factory for a URI *scheme*.

        Args:
            scheme: URI scheme name (case-insensitive, e.g. ``"memory"``, ``"postgres"``).
            factory: Callable taking ``(uri_or_path, **kwargs)`` and returning a
                :class:`LedgerBackend`.
            replace: When ``True``, allow overwriting an existing registration.

        Raises:
            ValueError: If *scheme* is invalid or already registered with ``replace=False``.
        """
        norm = scheme.strip().lower()
        if not norm or any(ch in norm for ch in ":/\\ "):
            raise ValueError(f"Invalid backend scheme: {scheme!r}")
        if not callable(factory):
            raise TypeError("Backend factory must be callable")
        with self._lock:
            if norm in self._factories and not replace:
                raise ValueError(f"Backend scheme {norm!r} is already registered")
            self._factories[norm] = factory

    def get(self, scheme: str) -> Callable[..., LedgerBackend]:
        """Return the registered factory for *scheme* or raise ``ValueError``."""
        norm = scheme.strip().lower()
        with self._lock:
            factory = self._factories.get(norm)
        if factory is None:
            raise ValueError(f"Unsupported KVCS backend scheme: {scheme!r}")
        return factory

    def has(self, scheme: str) -> bool:
        """Return ``True`` if *scheme* is registered."""
        with self._lock:
            return scheme.strip().lower() in self._factories

    def schemes(self) -> tuple[str, ...]:
        """Return registered backend scheme names in sorted order."""
        with self._lock:
            return tuple(sorted(self._factories))

    def open_backend(self, uri_or_path: Path | str, **kwargs: Any) -> LedgerBackend:
        """Instantiate a :class:`LedgerBackend` for *uri_or_path*."""
        if isinstance(uri_or_path, Path):
            scheme = "sqlite"
            target = str(uri_or_path)
        else:
            raw = str(uri_or_path)
            if raw == ":memory:":
                scheme = "memory"
                target = raw
            elif "://" in raw:
                scheme = raw.split("://", 1)[0].lower()
                target = raw
            else:
                scheme = "sqlite"
                target = raw
        factory = self.get(scheme)
        return factory(target, **kwargs)


DEFAULT_BACKEND_REGISTRY = BackendRegistry()


def register_backend(
    scheme: str,
    factory: Callable[..., LedgerBackend],
    *,
    replace: bool = False,
) -> None:
    """Register a backend factory on :data:`DEFAULT_BACKEND_REGISTRY`.

    Args:
        scheme: URI scheme name (e.g. ``"postgres"`` or ``"duckdb"``).
        factory: Callable returning a :class:`LedgerBackend`.
        replace: When ``True``, replace an existing registration.
    """
    DEFAULT_BACKEND_REGISTRY.register(scheme, factory, replace=replace)


def open_repository(
    uri_or_path: Path | str,
    *,
    work_id: str | None = None,
    edition_key: str | None = None,
    body_winnow_fingerprint: str = "",
    profile: Profile | None = None,
    registry: ProfileRegistry | None = None,
    backend_registry: BackendRegistry | None = None,
    allow_version_upgrade: bool = False,
    auto_migrate: bool = False,
    busy_timeout_ms: int = 5000,
    blob_store: BlobStore | None = None,
    commit_hooks: Sequence[CommitHook] = (),
    default_scope_label: str = "Main Scope",
    create_if_missing: bool = False,
    **backend_kwargs: Any,
) -> KvcsRepository:
    """Open or initialize a :class:`KvcsRepository` from a URI, ``:memory:``, or path.

    Supports ``":memory:"``, ``"memory://..."``, ``"sqlite:///..."``, filesystem paths,
    and custom schemes registered in *backend_registry* (or :data:`DEFAULT_BACKEND_REGISTRY`).

    Args:
        uri_or_path: Repository URI or filesystem path.
        work_id: Optional logical work ID used when initializing a new repository.
        edition_key: Optional edition identifier used when initializing a new repository.
        body_winnow_fingerprint: Optional fingerprint recorded on initialization.
        profile: Optional domain :class:`Profile` contract.
        registry: Optional :class:`ProfileRegistry`.
        backend_registry: Optional :class:`BackendRegistry` (defaults to
            :data:`DEFAULT_BACKEND_REGISTRY`).
        allow_version_upgrade: Passed to :meth:`KvcsRepository.from_backend`.
        auto_migrate: When ``True`` on SQLite, run pending schema migrations before opening.
        busy_timeout_ms: SQLite ``PRAGMA busy_timeout`` in milliseconds.
        blob_store: Optional :class:`BlobStore` attached to the repository.
        commit_hooks: Optional sequence of :class:`CommitHook` listeners.
        default_scope_label: Label for ``scope:main`` when initializing.
        create_if_missing: When ``True``, initialize an empty backend if uninitialized.
        **backend_kwargs: Extra keyword arguments forwarded to the backend factory.

    Returns:
        An open :class:`KvcsRepository`.
    """
    from kvcs_core.migrations import SchemaMigrationError, migrate_repository, needs_migration
    from kvcs_core.schema import SCHEMA_SQL
    from kvcs_core.store import KvcsRepository

    b_registry = backend_registry or DEFAULT_BACKEND_REGISTRY
    backend = b_registry.open_backend(
        uri_or_path,
        busy_timeout_ms=busy_timeout_ms,
        **backend_kwargs,
    )
    try:
        raw_conn = getattr(backend, "conn", None)
        is_sqlite_empty = False
        if isinstance(raw_conn, sqlite3.Connection):
            tbl = raw_conn.execute(
                "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'repo_meta'"
            ).fetchone()
            is_sqlite_empty = tbl is None

        if is_sqlite_empty:
            is_ephemeral = str(uri_or_path) in (":memory:", "sqlite:///:memory:")
            should_init = create_if_missing or is_ephemeral or bool(work_id and edition_key)
            if not should_init:
                raise SchemaMigrationError(
                    "Database is missing KVCS 'repo_meta' table; initialize first or pass "
                    "work_id/edition_key or create_if_missing=True."
                )
            raw_conn.executescript(SCHEMA_SQL)
            return KvcsRepository.init_backend(
                backend,
                work_id=work_id or "memory",
                edition_key=edition_key or "memory",
                body_winnow_fingerprint=body_winnow_fingerprint,
                profile=profile,
                registry=registry,
                default_scope_label=default_scope_label,
                blob_store=blob_store,
                commit_hooks=commit_hooks,
            )

        meta = backend.get_meta()
        if "repo_id" not in meta:
            is_ephemeral = backend.backend_kind == "memory" or str(uri_or_path) == ":memory:"
            should_init = create_if_missing or is_ephemeral or bool(work_id and edition_key)
            if not should_init:
                raise ValueError(
                    f"KVCS repository at {uri_or_path!r} is uninitialized; supply "
                    "work_id/edition_key or create_if_missing=True."
                )
            return KvcsRepository.init_backend(
                backend,
                work_id=work_id or "memory",
                edition_key=edition_key or "memory",
                body_winnow_fingerprint=body_winnow_fingerprint,
                profile=profile,
                registry=registry,
                default_scope_label=default_scope_label,
                blob_store=blob_store,
                commit_hooks=commit_hooks,
            )

        if isinstance(raw_conn, sqlite3.Connection):
            if auto_migrate:
                migrate_repository(raw_conn, dry_run=False)
            elif needs_migration(raw_conn):
                raise SchemaMigrationError(
                    "Repository schema requires migration; pass auto_migrate=True or "
                    "invoke migrate_repository() first."
                )

        return KvcsRepository.from_backend(
            backend,
            profile=profile,
            registry=registry,
            allow_version_upgrade=allow_version_upgrade,
            blob_store=blob_store,
            commit_hooks=commit_hooks,
        )
    except Exception:
        backend.close()
        raise


__all__ = [
    "DEFAULT_BACKEND_REGISTRY",
    "BackendRegistry",
    "BlobStore",
    "CommitConflictError",
    "CommitEvent",
    "CommitHook",
    "FileSystemBlobStore",
    "InMemoryBlobStore",
    "InMemoryLedgerBackend",
    "LedgerBackend",
    "compute_manifest_hash",
    "open_repository",
    "register_backend",
]
