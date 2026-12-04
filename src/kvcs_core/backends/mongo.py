# SPDX-License-Identifier: Apache-2.0
"""MongoDB implementation of the :class:`~kvcs_core.storage.LedgerBackend` port."""

from __future__ import annotations

import copy
import inspect
import json
import threading
from collections.abc import Mapping, Sequence
from datetime import UTC, datetime
from typing import Any
from urllib.parse import unquote, urlsplit

from kvcs_core.backends._sql_common import (
    extract_namespace_from_uri,
    sanitize_uri_for_cache,
    validate_namespace,
)
from kvcs_core.ids import canonical_json, new_ulid
from kvcs_core.models import AuthorKind, CommitRecord, CommitStage, OpKind
from kvcs_core.storage import (
    CommitConflictError,
    InMemoryLedgerBackend,
    _build_justifications_for_op,
    _collect_ancestor_chain_from_maps,
    compute_manifest_hash,
)


def _utc_now_iso() -> str:
    return datetime.now(UTC).isoformat()


def _to_mongo_binary(data: bytes) -> Any:
    raw = bytes(data)
    try:
        from bson.binary import Binary

        return Binary(raw)
    except ImportError:
        return raw


def _doc_to_commit_dict(doc: Mapping[str, Any]) -> dict[str, Any]:
    rce = doc.get("reveal_char_end")
    return {
        "commit_id": str(doc["commit_id"]),
        "repo_id": str(doc["repo_id"]),
        "branch_name": str(doc["branch_name"]),
        "primary_scope_id": str(doc["primary_scope_id"]),
        "reveal_ordinal": int(doc["reveal_ordinal"]),
        "reveal_char_end": int(rce) if rce is not None else None,
        "stage": str(doc["stage"]),
        "author_kind": str(doc["author_kind"]),
        "author_id": str(doc["author_id"]),
        "message": str(doc["message"]),
        "manifest_hash": str(doc["manifest_hash"]),
        "created_at": str(doc["created_at"]),
    }


def _doc_to_op_dict(doc: Mapping[str, Any]) -> dict[str, Any]:
    return {
        "op_id": str(doc["op_id"]),
        "commit_id": str(doc["commit_id"]),
        "op_order": int(doc["op_order"]),
        "op_kind": str(doc["op_kind"]),
        "scope_id": str(doc["scope_id"]),
        "target_id": str(doc["target_id"]),
        "payload": json.loads(str(doc["payload_json"])),
        "evidence": json.loads(str(doc["evidence_json"])),
    }


def _doc_to_scope_dict(doc: Mapping[str, Any]) -> dict[str, Any]:
    parent_scope = doc.get("parent_scope_id")
    return {
        "scope_id": str(doc["scope_id"]),
        "scope_kind": str(doc["scope_kind"]),
        "parent_scope_id": str(parent_scope) if parent_scope is not None else None,
        "opened_commit_id": str(doc["opened_commit_id"]),
        "status": str(doc["status"]),
        "label": str(doc["label"]),
    }


def _doc_to_binding_dict(doc: Mapping[str, Any]) -> dict[str, Any]:
    entity_id = doc.get("entity_id")
    return {
        "binding_id": str(doc["binding_id"]),
        "mention_id": str(doc["mention_id"]),
        "entity_id": str(entity_id) if entity_id is not None else None,
        "commit_id": str(doc["commit_id"]),
        "binding_status": str(doc["binding_status"]),
    }


class MongoLedgerBackend:
    """MongoDB :class:`~kvcs_core.storage.LedgerBackend` for standalone and replica sets."""

    def __init__(
        self,
        db_or_client: Any,
        *,
        database: str = "kvcs",
        namespace: str = "default",
        owns_client: bool = False,
        client: Any = None,
        create_indexes: bool = True,
        uri: str | None = None,
    ) -> None:
        """Wrap a ``pymongo.database.Database`` or ``MongoClient``.

        Args:
            db_or_client: ``pymongo.database.Database`` (or compatible collection mapping) or
                ``pymongo.MongoClient`` exposing ``get_database``.
            database: Database name used when *db_or_client* is a client.
            namespace: Logical repository partition identifier within shared collections.
            owns_client: Whether :meth:`close` closes the underlying client.
            client: Optional explicit client handle when *db_or_client* is a ``Database``.
            create_indexes: When ``True``, ensure unique and lookup indexes idempotently.
            uri: Optional MongoDB URI used to build a credential-free ``cache_key_id``.
        """
        self.namespace = validate_namespace(namespace)
        self.owns_client = owns_client
        self._lock = threading.RLock()
        self._uri_token = sanitize_uri_for_cache(uri) if uri else None

        if inspect.getattr_static(db_or_client, "get_database", None) is not None:
            self._client = db_or_client
            self._db = db_or_client.get_database(database)
            self.database_name = database
        elif (
            inspect.getattr_static(db_or_client, "list_collection_names", None) is not None
            or inspect.getattr_static(db_or_client, "__getitem__", None) is not None
        ):
            self._db = db_or_client
            self._client = client if client is not None else getattr(db_or_client, "client", None)
            self.database_name = str(getattr(db_or_client, "name", database))
        else:
            raise TypeError(
                "Expected pymongo Database or MongoClient-compatible object, "
                f"got {type(db_or_client)!r}"
            )

        self._meta = self._db["kvcs_meta"]
        self._refs = self._db["kvcs_refs"]
        self._commits = self._db["kvcs_commits"]
        self._commit_ops = self._db["kvcs_commit_ops"]
        self._scopes = self._db["kvcs_scopes"]
        self._mentions = self._db["kvcs_mentions"]
        self._mention_bindings = self._db["kvcs_mention_bindings"]
        self._justifications = self._db["kvcs_justifications"]
        self._checkpoints = self._db["kvcs_checkpoints"]
        self._staging = self._db["kvcs_staging"]
        self._bridge_commits = self._db["kvcs_bridge_commits"]
        self._stage2_audit = self._db["kvcs_stage2_audit"]
        self._stage2_tool_trace = self._db["kvcs_stage2_tool_trace"]

        if create_indexes:
            self.ensure_indexes()

    @classmethod
    def connect(
        cls,
        uri: str = "mongodb://localhost:27017",
        database: str | None = None,
        *,
        namespace: str = "default",
        client: Any = None,
        owns_client: bool = True,
        create_indexes: bool = True,
        **connect_kwargs: Any,
    ) -> MongoLedgerBackend:
        """Open or wrap a MongoDB connection using lazy ``pymongo`` import.

        Args:
            uri: MongoDB connection URI (``mongodb://`` or ``mongodb+srv://``).
            database: Target database name. When omitted, uses URI path database or ``"kvcs"``.
            namespace: Logical repository partition identifier.
            client: Optional pre-opened ``MongoClient`` or ``Database`` instance.
            owns_client: Whether :meth:`close` closes the underlying ``MongoClient``.
            create_indexes: When ``True``, ensure KVCS collection indexes on initialization.
            **connect_kwargs: Additional keyword arguments passed to ``pymongo.MongoClient``.

        Returns:
            Configured :class:`MongoLedgerBackend`.
        """
        explicit_ns = None if namespace == "default" else validate_namespace(namespace)
        cleaned_uri, resolved_ns = extract_namespace_from_uri(uri, explicit_ns)

        resolved_db = database
        if resolved_db is None:
            path_part = unquote(urlsplit(cleaned_uri).path.lstrip("/")) if cleaned_uri else ""
            resolved_db = path_part.split("/", 1)[0] if path_part else "kvcs"
        if not resolved_db:
            resolved_db = "kvcs"

        driver_kwargs = dict(connect_kwargs)
        driver_kwargs.pop("busy_timeout_ms", None)
        driver_kwargs.pop("check_same_thread", None)

        if client is not None:
            return cls(
                client,
                database=resolved_db,
                namespace=resolved_ns,
                owns_client=owns_client,
                create_indexes=create_indexes,
                uri=cleaned_uri or None,
            )

        from kvcs_core.backends import require_optional_dependency

        pymongo = require_optional_dependency("pymongo", "mongo")
        opened = pymongo.MongoClient(cleaned_uri, **driver_kwargs)
        try:
            return cls(
                opened,
                database=resolved_db,
                namespace=resolved_ns,
                owns_client=owns_client,
                create_indexes=create_indexes,
                uri=cleaned_uri or None,
            )
        except Exception:
            if owns_client:
                opened.close()
            raise

    @property
    def backend_kind(self) -> str:
        """Return ``'mongo'``."""
        return "mongo"

    @property
    def cache_key_id(self) -> str:
        """Return a credential-free projection cache token isolated by database and namespace."""
        if self._uri_token:
            return f"mongo:{self._uri_token}:{self.database_name}:{self.namespace}"
        return f"mongo:db:{self.database_name}:{id(self._db)}:{self.namespace}"

    def ensure_indexes(self) -> None:
        """Create KVCS MongoDB collection indexes idempotently."""
        index_specs: tuple[tuple[Any, list[tuple[str, int]], bool, str], ...] = (
            (self._meta, [("namespace", 1), ("key", 1)], True, "uq_kvcs_meta_ns_key"),
            (self._refs, [("namespace", 1), ("ref_name", 1)], True, "uq_kvcs_refs_ns_name"),
            (self._commits, [("namespace", 1), ("commit_id", 1)], True, "uq_kvcs_commits_ns_id"),
            (
                self._commits,
                [("namespace", 1), ("reveal_ordinal", 1), ("reveal_char_end", 1)],
                False,
                "idx_kvcs_commits_reveal",
            ),
            (self._commit_ops, [("namespace", 1), ("op_id", 1)], True, "uq_kvcs_ops_ns_id"),
            (
                self._commit_ops,
                [("namespace", 1), ("commit_id", 1), ("op_order", 1)],
                True,
                "uq_kvcs_ops_commit_order",
            ),
            (
                self._commit_ops,
                [("namespace", 1), ("target_id", 1), ("commit_id", 1)],
                False,
                "idx_kvcs_ops_target",
            ),
            (
                self._commit_ops,
                [("namespace", 1), ("op_kind", 1), ("commit_id", 1)],
                False,
                "idx_kvcs_ops_kind",
            ),
            (self._commit_ops, [("namespace", 1), ("scope_id", 1)], False, "idx_kvcs_ops_scope"),
            (self._scopes, [("namespace", 1), ("scope_id", 1)], True, "uq_kvcs_scopes_ns_id"),
            (self._mentions, [("namespace", 1), ("mention_id", 1)], True, "uq_kvcs_mentions_ns_id"),
            (
                self._mention_bindings,
                [("namespace", 1), ("mention_id", 1), ("commit_id", 1)],
                True,
                "uq_kvcs_bindings_ns_mc",
            ),
            (
                self._mention_bindings,
                [("namespace", 1), ("entity_id", 1)],
                False,
                "idx_kvcs_bindings_entity",
            ),
            (
                self._justifications,
                [("namespace", 1), ("justification_id", 1)],
                True,
                "uq_kvcs_just_ns_id",
            ),
            (
                self._justifications,
                [("namespace", 1), ("premise_kind", 1), ("premise_id", 1)],
                False,
                "idx_kvcs_just_premise",
            ),
            (
                self._justifications,
                [("namespace", 1), ("derived_op_id", 1)],
                False,
                "idx_kvcs_just_derived",
            ),
            (
                self._checkpoints,
                [("namespace", 1), ("commit_id", 1)],
                True,
                "uq_kvcs_ckpt_ns_id",
            ),
            (
                self._staging,
                [("namespace", 1), ("stage_slot", 1)],
                True,
                "uq_kvcs_staging_ns_slot",
            ),
            (
                self._bridge_commits,
                [("namespace", 1), ("bridge_id", 1)],
                True,
                "uq_kvcs_bridge_ns_id",
            ),
            (
                self._stage2_audit,
                [("namespace", 1), ("run_id", 1)],
                True,
                "uq_kvcs_s2audit_ns_id",
            ),
            (
                self._stage2_tool_trace,
                [("namespace", 1), ("run_id", 1), ("call_index", 1)],
                True,
                "uq_kvcs_s2trace_ns_rc",
            ),
        )
        for collection, keys, unique, name in index_specs:
            if inspect.getattr_static(collection, "create_index", None) is not None:
                collection.create_index(keys, unique=unique, name=name)

    def get_meta(self) -> dict[str, str]:
        """Return repository metadata mapping for this namespace."""
        docs = self._meta.find({"namespace": self.namespace}, {"_id": 0})
        return {str(d["key"]): str(d["value"]) for d in docs}

    def set_meta(self, key: str, value: str) -> None:
        """Insert or update a metadata key-value entry."""
        self._meta.replace_one(
            {"namespace": self.namespace, "key": str(key)},
            {"namespace": self.namespace, "key": str(key), "value": str(value)},
            upsert=True,
        )

    def get_ref(self, ref_name: str) -> str | None:
        """Return the commit ID bound to *ref_name*, or ``None`` if absent."""
        doc = self._refs.find_one({"namespace": self.namespace, "ref_name": ref_name}, {"_id": 0})
        return str(doc["commit_id"]) if doc is not None else None

    def set_ref(self, ref_name: str, ref_kind: str, commit_id: str) -> None:
        """Create or update a branch, tag, or HEAD ref pointer."""
        if self._commits.find_one({"namespace": self.namespace, "commit_id": commit_id}) is None:
            raise ValueError(f"Unknown commit_id for ref {ref_name!r}: {commit_id}")
        self._refs.replace_one(
            {"namespace": self.namespace, "ref_name": str(ref_name)},
            {
                "namespace": self.namespace,
                "ref_name": str(ref_name),
                "ref_kind": str(ref_kind),
                "commit_id": str(commit_id),
            },
            upsert=True,
        )

    def list_refs(self) -> list[dict[str, str]]:
        """List all repository refs sorted by ``ref_name``."""
        docs = list(self._refs.find({"namespace": self.namespace}, {"_id": 0}))
        docs.sort(key=lambda d: str(d["ref_name"]))
        return [
            {
                "ref_name": str(d["ref_name"]),
                "ref_kind": str(d["ref_kind"]),
                "commit_id": str(d["commit_id"]),
            }
            for d in docs
        ]

    def resolve_revision(self, rev: str) -> str:
        """Resolve a ref name, branch/tag short name, or commit ID to a concrete commit ID."""
        for ref_name in (rev, f"refs/heads/{rev}", f"refs/tags/{rev}"):
            doc = self._refs.find_one(
                {"namespace": self.namespace, "ref_name": ref_name},
                {"_id": 0},
            )
            if doc is not None:
                return str(doc["commit_id"])
        cdoc = self._commits.find_one({"namespace": self.namespace, "commit_id": rev}, {"_id": 0})
        if cdoc is not None:
            return str(cdoc["commit_id"])
        raise ValueError(f"Unknown KVCS revision or ref: {rev}")

    def init_repository_state(
        self,
        *,
        meta: Mapping[str, str],
        root_commit: Mapping[str, Any],
        default_scope: Mapping[str, Any],
        initial_refs: Sequence[tuple[str, str, str]],
    ) -> None:
        """Persist initial repository metadata, root commit ``c0``, root scope, and refs."""
        with self._lock:
            existing = self._meta.find_one({"namespace": self.namespace, "key": "repo_id"})
            if existing is not None:
                raise ValueError(
                    f"KVCS repository already initialized for namespace {self.namespace!r}"
                )
            for k, v in meta.items():
                self._meta.insert_one({"namespace": self.namespace, "key": str(k), "value": str(v)})
            self._commits.insert_one(
                {
                    "namespace": self.namespace,
                    "commit_id": str(root_commit["commit_id"]),
                    "repo_id": str(root_commit["repo_id"]),
                    "branch_name": str(root_commit["branch_name"]),
                    "primary_scope_id": str(root_commit["primary_scope_id"]),
                    "reveal_ordinal": int(root_commit["reveal_ordinal"]),
                    "reveal_char_end": root_commit.get("reveal_char_end"),
                    "stage": str(root_commit["stage"]),
                    "author_kind": str(root_commit["author_kind"]),
                    "author_id": str(root_commit["author_id"]),
                    "message": str(root_commit["message"]),
                    "manifest_hash": str(root_commit["manifest_hash"]),
                    "created_at": str(root_commit["created_at"]),
                    "parent_ids": [],
                }
            )
            self._scopes.insert_one(
                {
                    "namespace": self.namespace,
                    "scope_id": str(default_scope["scope_id"]),
                    "scope_kind": str(default_scope["scope_kind"]),
                    "parent_scope_id": default_scope.get("parent_scope_id"),
                    "opened_commit_id": str(default_scope["opened_commit_id"]),
                    "status": str(default_scope["status"]),
                    "label": str(default_scope["label"]),
                }
            )
            for ref_name, ref_kind, target_cid in initial_refs:
                self._refs.insert_one(
                    {
                        "namespace": self.namespace,
                        "ref_name": str(ref_name),
                        "ref_kind": str(ref_kind),
                        "commit_id": str(target_cid),
                    }
                )

    def _build_commit_record(self, doc: Mapping[str, Any]) -> CommitRecord:
        cid = str(doc["commit_id"])
        op_count = int(
            self._commit_ops.count_documents({"namespace": self.namespace, "commit_id": cid})
        )
        return CommitRecord(
            commit_id=cid,
            repo_id=str(doc["repo_id"]),
            branch_name=str(doc["branch_name"]),
            primary_scope_id=str(doc["primary_scope_id"]),
            reveal_ordinal=int(doc["reveal_ordinal"]),
            reveal_char_end=(
                int(doc["reveal_char_end"]) if doc.get("reveal_char_end") is not None else None
            ),
            stage=CommitStage(str(doc["stage"])),
            author_kind=AuthorKind(str(doc["author_kind"])),
            author_id=str(doc["author_id"]),
            message=str(doc["message"]),
            manifest_hash=str(doc["manifest_hash"]),
            created_at=str(doc["created_at"]),
            parent_ids=tuple(str(p) for p in doc.get("parent_ids", ())),
            op_count=op_count,
        )

    def get_commit(self, commit_id: str) -> CommitRecord:
        """Load a :class:`CommitRecord` by exact *commit_id* or raise ``ValueError``."""
        doc = self._commits.find_one(
            {"namespace": self.namespace, "commit_id": commit_id},
            {"_id": 0},
        )
        if doc is None:
            raise ValueError(f"Commit not found: {commit_id}")
        return self._build_commit_record(doc)

    def get_commit_dict(self, commit_id: str) -> dict[str, Any] | None:
        """Load raw commit fields as a dictionary, or ``None`` if absent."""
        doc = self._commits.find_one(
            {"namespace": self.namespace, "commit_id": commit_id},
            {"_id": 0},
        )
        return _doc_to_commit_dict(doc) if doc is not None else None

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
        """Return ancestor commit dicts from root to *tip_commit_id* in topological order."""
        visited: set[str] = set()
        parents_map: dict[str, list[str]] = {}
        commits_map: dict[str, dict[str, Any]] = {}
        stack = [tip_commit_id]
        while stack:
            cid = stack.pop()
            if cid in visited:
                continue
            visited.add(cid)
            doc = self._commits.find_one(
                {"namespace": self.namespace, "commit_id": cid},
                {"_id": 0},
            )
            if doc is None:
                raise ValueError(f"Missing commit in DAG: {cid}")
            commits_map[cid] = _doc_to_commit_dict(doc)
            plist = [str(pid) for pid in doc.get("parent_ids", ())]
            parents_map[cid] = plist
            for pid in plist:
                if pid not in visited:
                    stack.append(pid)
        return _collect_ancestor_chain_from_maps(commits_map, parents_map, tip_commit_id)

    def list_commit_parents(self, commit_id: str | None = None) -> list[tuple[str, str, int]]:
        """Return ``(commit_id, parent_id, parent_order)`` edges ordered by ``parent_order``."""
        query: dict[str, Any] = {"namespace": self.namespace}
        if commit_id is not None:
            query["commit_id"] = commit_id
        edges: list[tuple[str, str, int]] = []
        for doc in self._commits.find(query, {"_id": 0, "commit_id": 1, "parent_ids": 1}):
            cid = str(doc["commit_id"])
            for idx, pid in enumerate(doc.get("parent_ids", ())):
                edges.append((cid, str(pid), idx))
        if commit_id is None:
            edges.sort(key=lambda item: (item[2], item[0], item[1]))
        return edges

    def list_distinct_reveal_ordinals(self) -> list[int]:
        """Return sorted distinct ``reveal_ordinal`` integers present across commits."""
        ordinals = {
            int(doc["reveal_ordinal"])
            for doc in self._commits.find(
                {"namespace": self.namespace}, {"_id": 0, "reveal_ordinal": 1}
            )
        }
        return sorted(ordinals)

    def list_all_commits(self) -> list[dict[str, Any]]:
        """Return all commit dictionaries stored in this namespace."""
        return [
            _doc_to_commit_dict(doc)
            for doc in self._commits.find({"namespace": self.namespace}, {"_id": 0})
        ]

    def get_op(self, op_id: str) -> dict[str, Any] | None:
        """Return parsed operation dictionary by exact *op_id*, or ``None`` if missing."""
        doc = self._commit_ops.find_one(
            {"namespace": self.namespace, "op_id": op_id},
            {"_id": 0},
        )
        return _doc_to_op_dict(doc) if doc is not None else None

    def list_commit_ops(
        self,
        *,
        commit_id: str | None = None,
        op_kind: str | Sequence[str] | None = None,
        target_ids: Sequence[str] | None = None,
    ) -> list[dict[str, Any]]:
        """Query parsed operation dictionaries with optional commit, kind, and target filters."""
        query: dict[str, Any] = {"namespace": self.namespace}
        if commit_id is not None:
            query["commit_id"] = commit_id
        if isinstance(op_kind, str):
            query["op_kind"] = op_kind
        elif op_kind is not None:
            kinds = [str(k) for k in op_kind]
            if not kinds:
                return []
            query["op_kind"] = {"$in": kinds}

        if target_ids is not None:
            targets = [str(t) for t in target_ids]
            if not targets:
                return []
            query["target_id"] = {"$in": targets}

        ops = [_doc_to_op_dict(doc) for doc in self._commit_ops.find(query, {"_id": 0})]
        if commit_id is not None:
            ops.sort(key=lambda item: int(item["op_order"]))
        else:
            ops.sort(key=lambda item: (str(item["commit_id"]), int(item["op_order"])))
        return ops

    def get_commit_max_op_char_end(self, commit_id: str) -> int | None:
        """Return maximum ``evidence.char_end`` across ops in *commit_id*, or ``None``."""
        max_end: int | None = None
        for doc in self._commit_ops.find(
            {"namespace": self.namespace, "commit_id": commit_id},
            {"_id": 0, "evidence_json": 1},
        ):
            try:
                ev = json.loads(str(doc["evidence_json"]))
            except (json.JSONDecodeError, TypeError):
                continue
            if isinstance(ev, Mapping) and ev.get("char_end") is not None:
                val = int(ev["char_end"])
                if max_end is None or val > max_end:
                    max_end = val
        return max_end

    def read_staging(self, slot: str) -> dict[str, Any] | None:
        """Read staged batch state for *slot*, or ``None`` if empty."""
        doc = self._staging.find_one(
            {"namespace": self.namespace, "stage_slot": slot},
            {"_id": 0},
        )
        if doc is None:
            return None
        return {
            "stage_slot": str(doc["stage_slot"]),
            "base_commit_id": str(doc["base_commit_id"]),
            "proposed_ops": json.loads(str(doc["proposed_ops_json"])),
            "validation_status": str(doc["validation_status"]),
            "rejections": json.loads(str(doc["rejection_json"])),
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
        """Persist validated or rejected candidate operations into *slot*."""
        self._staging.replace_one(
            {"namespace": self.namespace, "stage_slot": str(slot)},
            {
                "namespace": self.namespace,
                "stage_slot": str(slot),
                "base_commit_id": str(base_commit_id),
                "proposed_ops_json": canonical_json(list(proposed_ops)),
                "validation_status": str(validation_status),
                "rejection_json": canonical_json(list(rejections)),
            },
            upsert=True,
        )

    def delete_staging(self, slot: str) -> None:
        """Remove a staging slot if present."""
        self._staging.delete_one({"namespace": self.namespace, "stage_slot": slot})

    def list_scopes(self) -> list[dict[str, Any]]:
        """List all registered scopes sorted by ``(opened_commit_id, scope_id)``."""
        scopes = [
            _doc_to_scope_dict(doc)
            for doc in self._scopes.find({"namespace": self.namespace}, {"_id": 0})
        ]
        scopes.sort(key=lambda s: (str(s["opened_commit_id"]), str(s["scope_id"])))
        return scopes

    def get_scope(self, scope_id: str) -> dict[str, Any] | None:
        """Return a single scope dictionary by *scope_id*, or ``None`` if absent."""
        doc = self._scopes.find_one(
            {"namespace": self.namespace, "scope_id": scope_id},
            {"_id": 0},
        )
        return _doc_to_scope_dict(doc) if doc is not None else None

    def list_mentions(self) -> list[dict[str, Any]]:
        """List all persisted immutable mentions."""
        return [
            {
                "mention_id": str(doc["mention_id"]),
                "scope_id": str(doc["scope_id"]),
                "source_span": json.loads(str(doc["source_span_json"])),
                "surface": str(doc["surface"]),
                "mention_kind": str(doc["mention_kind"]),
                "introduced_commit_id": str(doc["introduced_commit_id"]),
            }
            for doc in self._mentions.find({"namespace": self.namespace}, {"_id": 0})
        ]

    def list_mention_bindings(
        self,
        *,
        mention_id: str | None = None,
        entity_ids: Sequence[str] | None = None,
    ) -> list[dict[str, Any]]:
        """List mention-to-entity bindings filtered by *mention_id* or *entity_ids*."""
        query: dict[str, Any] = {"namespace": self.namespace}
        if mention_id is not None:
            query["mention_id"] = mention_id
        elif entity_ids is not None:
            eids = sorted({str(e) for e in entity_ids})
            if not eids:
                return []
            query["entity_id"] = {"$in": eids}
        return [_doc_to_binding_dict(doc) for doc in self._mention_bindings.find(query, {"_id": 0})]

    def list_justifications(
        self,
        *,
        premise_kind: str | None = None,
        premise_id: str | None = None,
    ) -> list[dict[str, Any]]:
        """List TMS justification edges with optional premise kind/ID filters."""
        query: dict[str, Any] = {"namespace": self.namespace}
        if premise_kind is not None:
            query["premise_kind"] = premise_kind
        if premise_id is not None:
            query["premise_id"] = premise_id
        return [
            {
                "justification_id": str(doc["justification_id"]),
                "derived_op_id": str(doc["derived_op_id"]),
                "premise_kind": str(doc["premise_kind"]),
                "premise_id": str(doc["premise_id"]),
                "relation": str(doc["relation"]),
            }
            for doc in self._justifications.find(query, {"_id": 0})
        ]

    def has_incoming_justifications(self, assertion_id: str) -> bool:
        """Return ``True`` when any justified assertion op targets *assertion_id*."""
        derived_ids = {
            str(doc["derived_op_id"])
            for doc in self._justifications.find(
                {"namespace": self.namespace}, {"_id": 0, "derived_op_id": 1}
            )
        }
        if not derived_ids:
            return False
        for op_doc in self._commit_ops.find(
            {
                "namespace": self.namespace,
                "op_id": {"$in": list(derived_ids)},
                "op_kind": {"$in": [OpKind.ADD_ASSERTION, OpKind.TRANSITION_ASSERTION]},
            },
            {"_id": 0, "target_id": 1, "payload_json": 1},
        ):
            if str(op_doc["target_id"]) == assertion_id:
                return True
            payload = json.loads(str(op_doc["payload_json"]))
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
        self._bridge_commits.replace_one(
            {"namespace": self.namespace, "bridge_id": str(bridge_id)},
            {
                "namespace": self.namespace,
                "bridge_id": str(bridge_id),
                "required_chapters": sorted({str(c) for c in required_chapters}),
                "ops_json": canonical_json([dict(op) for op in ops]),
                "message": str(message),
            },
            upsert=True,
        )

    def list_bridge_commits(self) -> list[dict[str, Any]]:
        """Return all registered bridge commit entries sorted by ``bridge_id``."""
        docs = list(self._bridge_commits.find({"namespace": self.namespace}, {"_id": 0}))
        docs.sort(key=lambda d: str(d["bridge_id"]))
        return [
            {
                "bridge_id": str(d["bridge_id"]),
                "required_chapters": list(d["required_chapters"]),
                "ops": list(json.loads(str(d["ops_json"]))),
                "message": str(d["message"]),
            }
            for d in docs
        ]

    def append_stage2_audit(
        self,
        entry: Mapping[str, Any],
        tool_traces: Sequence[Mapping[str, Any]] = (),
    ) -> None:
        """Append a Stage-2 audit summary record and optional tool call traces."""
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
        self._stage2_audit.replace_one(
            {"namespace": self.namespace, "run_id": run_id},
            {
                "namespace": self.namespace,
                "run_id": run_id,
                "reveal_ordinal": int(entry["reveal_ordinal"]),
                "tier": str(entry["tier"]),
                "reasons_json": reasons_json,
                "tool_calls": int(entry["tool_calls"]),
                "bytes_used": int(entry["bytes_used"]),
                "proposed_count": int(entry["proposed_count"]),
                "committed_count": int(entry["committed_count"]),
                "rejected_count": int(entry["rejected_count"]),
                "commit_id": entry.get("commit_id"),
                "outcome": str(entry["outcome"]),
                "rejections_json": rejections_json,
                "created_at": created_at,
            },
            upsert=True,
        )
        for idx, tr in enumerate(tool_traces):
            call_index = int(tr.get("call_index", idx))
            args_json = (
                str(tr["args_json"])
                if "args_json" in tr
                else canonical_json(dict(tr.get("args", {})))
            )
            self._stage2_tool_trace.replace_one(
                {"namespace": self.namespace, "run_id": run_id, "call_index": call_index},
                {
                    "namespace": self.namespace,
                    "run_id": run_id,
                    "call_index": call_index,
                    "tool": str(tr["tool"]),
                    "args_json": args_json,
                    "response_sha256": str(tr["response_sha256"]),
                    "bytes_used": int(tr["bytes_used"]),
                    "truncated": int(bool(tr.get("truncated", False))),
                    "latency_ms": float(tr.get("latency_ms", 0.0)),
                },
                upsert=True,
            )

    def get_checkpoint(self, commit_id: str) -> dict[str, Any] | None:
        """Load a materialized checkpoint for *commit_id*, or ``None`` if absent."""
        doc = self._checkpoints.find_one(
            {"namespace": self.namespace, "commit_id": commit_id},
            {"_id": 0},
        )
        if doc is None:
            return None
        return {
            "commit_id": str(doc["commit_id"]),
            "state_hash": str(doc["state_hash"]),
            "schema_version": str(doc["schema_version"]),
            "entity_count": int(doc["entity_count"]),
            "assertion_count": int(doc["assertion_count"]),
            "state_blob": bytes(doc["state_blob"]),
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
        """Persist a compressed materialized checkpoint for *commit_id*."""
        if self._commits.find_one({"namespace": self.namespace, "commit_id": commit_id}) is None:
            raise ValueError(f"Cannot save checkpoint for unknown commit: {commit_id}")
        self._checkpoints.replace_one(
            {"namespace": self.namespace, "commit_id": str(commit_id)},
            {
                "namespace": self.namespace,
                "commit_id": str(commit_id),
                "state_hash": str(state_hash),
                "schema_version": str(schema_version),
                "entity_count": int(entity_count),
                "assertion_count": int(assertion_count),
                "state_blob": _to_mongo_binary(state_blob),
            },
            upsert=True,
        )

    def checkpoint_stats(self) -> tuple[int, str]:
        """Return ``(checkpoint_count, max_commit_id)`` for projection cache invalidation."""
        count = int(self._checkpoints.count_documents({"namespace": self.namespace}))
        if count == 0:
            return (0, "")
        latest = self._checkpoints.find_one(
            {"namespace": self.namespace},
            {"_id": 0, "commit_id": 1},
            sort=[("commit_id", -1)],
        )
        return (count, str(latest["commit_id"]) if latest is not None else "")

    def fork_prefix_in_memory(
        self,
        *,
        max_reveal_ordinal: int,
        max_char_end: int | None = None,
        tip_commit_id: str | None = None,
        included_commit_ids: Sequence[str] | None = None,
    ) -> InMemoryLedgerBackend:
        """Materialize an isolated in-memory prefix backend truncated at a horizon boundary."""
        mem = InMemoryLedgerBackend()
        mem._meta = self.get_meta()
        allowed_set = set(included_commit_ids) if included_commit_ids is not None else None

        commit_docs = list(
            self._commits.find(
                {"namespace": self.namespace, "reveal_ordinal": {"$lte": max_reveal_ordinal}},
                {"_id": 0},
            )
        )
        commit_docs.sort(key=lambda d: int(d["reveal_ordinal"]))
        keep_ids: set[str] = set()
        for cdoc in commit_docs:
            cid = str(cdoc["commit_id"])
            if allowed_set is not None and cid not in allowed_set:
                continue
            keep_ids.add(cid)
            mem._commits[cid] = _doc_to_commit_dict(cdoc)
            mem._commit_parents[cid] = [
                str(pid) for pid in cdoc.get("parent_ids", ()) if str(pid) in keep_ids
            ]
            mem._commit_ops_by_commit[cid] = []

        if keep_ids:
            # Recompute parents in case ancestor appeared later in iteration order.
            for cdoc in commit_docs:
                cid = str(cdoc["commit_id"])
                if cid in keep_ids:
                    mem._commit_parents[cid] = [
                        str(pid) for pid in cdoc.get("parent_ids", ()) if str(pid) in keep_ids
                    ]

            op_docs = list(
                self._commit_ops.find(
                    {"namespace": self.namespace, "commit_id": {"$in": list(keep_ids)}},
                    {"_id": 0},
                )
            )
            op_docs.sort(key=lambda d: int(d["op_order"]))
            for odoc in op_docs:
                op_dict = _doc_to_op_dict(odoc)
                if max_char_end is not None:
                    ev = op_dict["evidence"]
                    c_end = int(ev["char_end"]) if ev.get("char_end") is not None else 0
                    if c_end > max_char_end:
                        continue
                mem._commit_ops_by_id[op_dict["op_id"]] = op_dict
                mem._commit_ops_by_commit[op_dict["commit_id"]].append(op_dict)

            for sdoc in self._scopes.find({"namespace": self.namespace}, {"_id": 0}):
                sdict = _doc_to_scope_dict(sdoc)
                if sdict["opened_commit_id"] in keep_ids:
                    mem._scopes[sdict["scope_id"]] = sdict

            for mdoc in self._mentions.find({"namespace": self.namespace}, {"_id": 0}):
                intro_cid = str(mdoc["introduced_commit_id"])
                if intro_cid not in keep_ids:
                    continue
                span = json.loads(str(mdoc["source_span_json"]))
                if max_char_end is not None:
                    c_end = int(span["char_end"]) if span.get("char_end") is not None else 0
                    if c_end > max_char_end:
                        continue
                mid = str(mdoc["mention_id"])
                mem._mentions[mid] = {
                    "mention_id": mid,
                    "scope_id": str(mdoc["scope_id"]),
                    "source_span": span,
                    "surface": str(mdoc["surface"]),
                    "mention_kind": str(mdoc["mention_kind"]),
                    "introduced_commit_id": intro_cid,
                }

            for bdoc in self._mention_bindings.find({"namespace": self.namespace}, {"_id": 0}):
                bdict = _doc_to_binding_dict(bdoc)
                if bdict["commit_id"] in keep_ids:
                    mem._mention_bindings[(bdict["mention_id"], bdict["commit_id"])] = bdict

            for jdoc in self._justifications.find({"namespace": self.namespace}, {"_id": 0}):
                derived_id = str(jdoc["derived_op_id"])
                if derived_id in mem._commit_ops_by_id:
                    mem._justifications.append(
                        {
                            "justification_id": str(jdoc["justification_id"]),
                            "derived_op_id": derived_id,
                            "premise_kind": str(jdoc["premise_kind"]),
                            "premise_id": str(jdoc["premise_id"]),
                            "relation": str(jdoc["relation"]),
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

    def _rollback_commit_artifacts(
        self,
        *,
        commit_id: str,
        inserted_op_ids: Sequence[str],
        inserted_scope_ids: Sequence[str],
        inserted_mention_ids: Sequence[str],
    ) -> None:
        ns = self.namespace
        if inserted_op_ids:
            self._justifications.delete_many(
                {"namespace": ns, "derived_op_id": {"$in": list(inserted_op_ids)}}
            )
        self._mention_bindings.delete_many({"namespace": ns, "commit_id": commit_id})
        if inserted_mention_ids:
            self._mentions.delete_many(
                {
                    "namespace": ns,
                    "mention_id": {"$in": list(inserted_mention_ids)},
                    "introduced_commit_id": commit_id,
                }
            )
        if inserted_scope_ids:
            self._scopes.delete_many(
                {
                    "namespace": ns,
                    "scope_id": {"$in": list(inserted_scope_ids)},
                    "opened_commit_id": commit_id,
                }
            )
        self._commit_ops.delete_many({"namespace": ns, "commit_id": commit_id})
        self._commits.delete_many({"namespace": ns, "commit_id": commit_id})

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
        """Atomically seal staged ops via conditional ``find_one_and_update`` ref CAS."""
        ns = self.namespace
        branch_ref_name = f"refs/heads/{branch_name}"
        with self._lock:
            stage_doc = self._staging.find_one({"namespace": ns, "stage_slot": slot}, {"_id": 0})
            if stage_doc is None:
                raise ValueError(f"Nothing staged in slot {slot!r}; call stage_ops() first")
            if str(stage_doc["validation_status"]) != "valid":
                raise ValueError(
                    f"Cannot commit rejected staging slot {slot!r}: {stage_doc['rejection_json']}"
                )

            base_commit_id = str(stage_doc["base_commit_id"])
            if expected_parent_commit_id is not None:
                ref_doc = self._refs.find_one(
                    {"namespace": ns, "ref_name": branch_ref_name},
                    {"_id": 0},
                )
                actual_head = str(ref_doc["commit_id"]) if ref_doc is not None else None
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
                p_doc = self._commits.find_one({"namespace": ns, "commit_id": pid}, {"_id": 0})
                if p_doc is None:
                    raise ValueError(f"Unknown parent commit: {pid}")
                p_char_raw = p_doc.get("reveal_char_end")
                parent_char_end = int(p_char_raw) if p_char_raw is not None else None
                horizon_policy.validate_commit(
                    ordinal=reveal_ordinal,
                    char_end=reveal_char_end,
                    parent_ordinal=int(p_doc["reveal_ordinal"]),
                    parent_char_end=parent_char_end,
                )

            ops_raw: list[dict[str, Any]] = json.loads(str(stage_doc["proposed_ops_json"]))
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

            inserted_op_ids: list[str] = []
            inserted_scope_ids: list[str] = []
            inserted_mention_ids: list[str] = []
            pending_close_scopes: list[tuple[str, str]] = []

            try:
                self._commits.insert_one(
                    {
                        "namespace": ns,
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
                        "parent_ids": parent_ids,
                    }
                )

                for order_idx, op in enumerate(ops_raw):
                    op_id = str(op["op_id"])
                    op_kind = str(op["op_kind"])
                    op_scope = str(op["scope_id"])
                    target_id = str(op["target_id"])
                    payload = copy.deepcopy(dict(op["payload"]))
                    evidence = copy.deepcopy(dict(op.get("evidence", {})))

                    self._commit_ops.insert_one(
                        {
                            "namespace": ns,
                            "op_id": op_id,
                            "commit_id": commit_id,
                            "op_order": order_idx,
                            "op_kind": op_kind,
                            "scope_id": op_scope,
                            "target_id": target_id,
                            "payload_json": canonical_json(payload),
                            "evidence_json": canonical_json(evidence),
                        }
                    )
                    inserted_op_ids.append(op_id)

                    if op_kind == OpKind.OPEN_SCOPE:
                        res = self._scopes.update_one(
                            {"namespace": ns, "scope_id": op_scope},
                            {
                                "$setOnInsert": {
                                    "namespace": ns,
                                    "scope_id": op_scope,
                                    "scope_kind": str(payload["scope_kind"]),
                                    "parent_scope_id": payload.get("parent_scope_id"),
                                    "opened_commit_id": commit_id,
                                    "status": str(payload.get("lifecycle", "active")),
                                    "label": str(
                                        payload.get("title", payload.get("label", op_scope))
                                    ),
                                }
                            },
                            upsert=True,
                        )
                        if getattr(res, "upserted_id", None) is not None:
                            inserted_scope_ids.append(op_scope)
                    elif op_kind == OpKind.CLOSE_SCOPE:
                        pending_close_scopes.append((op_scope, str(payload["resolution_status"])))
                    elif op_kind == OpKind.ADD_MENTION:
                        mid = str(payload.get("mention_id") or target_id)
                        res = self._mentions.update_one(
                            {"namespace": ns, "mention_id": mid},
                            {
                                "$setOnInsert": {
                                    "namespace": ns,
                                    "mention_id": mid,
                                    "scope_id": op_scope,
                                    "source_span_json": canonical_json(payload["source_span"]),
                                    "surface": str(payload["surface"]),
                                    "mention_kind": str(payload["mention_kind"]),
                                    "introduced_commit_id": commit_id,
                                }
                            },
                            upsert=True,
                        )
                        if getattr(res, "upserted_id", None) is not None:
                            inserted_mention_ids.append(mid)
                        eid = payload.get("entity_id")
                        bstatus = "active" if eid else "unresolved"
                        self._mention_bindings.update_one(
                            {"namespace": ns, "mention_id": mid, "commit_id": commit_id},
                            {
                                "$setOnInsert": {
                                    "namespace": ns,
                                    "binding_id": new_ulid(),
                                    "mention_id": mid,
                                    "entity_id": eid,
                                    "commit_id": commit_id,
                                    "binding_status": bstatus,
                                }
                            },
                            upsert=True,
                        )
                    elif op_kind == OpKind.BIND_MENTION:
                        mid = str(payload.get("mention_id") or target_id)
                        eid = payload.get("entity_id")
                        if payload.get("binding_status"):
                            bstatus = str(payload["binding_status"])
                        elif eid is None:
                            bstatus = "unresolved"
                        else:
                            prior_bound = self._mention_bindings.find_one(
                                {
                                    "namespace": ns,
                                    "mention_id": mid,
                                    "entity_id": {"$nin": [None, str(eid)]},
                                },
                                {"_id": 1},
                            )
                            bstatus = "rebound" if prior_bound is not None else "active"
                        self._mention_bindings.replace_one(
                            {"namespace": ns, "mention_id": mid, "commit_id": commit_id},
                            {
                                "namespace": ns,
                                "binding_id": str(payload.get("binding_id") or new_ulid()),
                                "mention_id": mid,
                                "entity_id": eid,
                                "commit_id": commit_id,
                                "binding_status": bstatus,
                            },
                            upsert=True,
                        )
                    elif op_kind == OpKind.SPLIT_ENTITY:
                        new_eid = str(payload["new_entity_id"])
                        for mid in payload["reassigned_mention_ids"]:
                            m_str = str(mid)
                            self._mention_bindings.replace_one(
                                {"namespace": ns, "mention_id": m_str, "commit_id": commit_id},
                                {
                                    "namespace": ns,
                                    "binding_id": new_ulid(),
                                    "mention_id": m_str,
                                    "entity_id": new_eid,
                                    "commit_id": commit_id,
                                    "binding_status": "rebound",
                                },
                                upsert=True,
                            )

                    for pkind, pid, rel in _build_justifications_for_op(
                        op_id, op_kind, payload, op.get("premise_refs", [])
                    ):
                        self._justifications.insert_one(
                            {
                                "namespace": ns,
                                "justification_id": new_ulid(),
                                "derived_op_id": op_id,
                                "premise_kind": pkind,
                                "premise_id": pid,
                                "relation": rel,
                            }
                        )

                # Atomic CAS pointer swap on the branch ref before finalizing mutable state.
                if expected_parent_commit_id is not None:
                    swapped = self._refs.find_one_and_update(
                        {
                            "namespace": ns,
                            "ref_name": branch_ref_name,
                            "commit_id": expected_parent_commit_id,
                        },
                        {"$set": {"ref_kind": "branch", "commit_id": commit_id}},
                    )
                    if swapped is None:
                        cur_ref = self._refs.find_one(
                            {"namespace": ns, "ref_name": branch_ref_name},
                            {"_id": 0},
                        )
                        actual_head = str(cur_ref["commit_id"]) if cur_ref is not None else None
                        raise CommitConflictError(
                            branch_name,
                            expected_parent_commit_id,
                            actual_head,
                        )
                else:
                    self._refs.replace_one(
                        {"namespace": ns, "ref_name": branch_ref_name},
                        {
                            "namespace": ns,
                            "ref_name": branch_ref_name,
                            "ref_kind": "branch",
                            "commit_id": commit_id,
                        },
                        upsert=True,
                    )

                for op_scope, resolution_status in pending_close_scopes:
                    self._scopes.update_one(
                        {"namespace": ns, "scope_id": op_scope},
                        {"$set": {"status": resolution_status}},
                    )
                self._refs.replace_one(
                    {"namespace": ns, "ref_name": "HEAD"},
                    {
                        "namespace": ns,
                        "ref_name": "HEAD",
                        "ref_kind": "head",
                        "commit_id": commit_id,
                    },
                    upsert=True,
                )
                self._staging.delete_one({"namespace": ns, "stage_slot": slot})
            except Exception:
                self._rollback_commit_artifacts(
                    commit_id=commit_id,
                    inserted_op_ids=inserted_op_ids,
                    inserted_scope_ids=inserted_scope_ids,
                    inserted_mention_ids=inserted_mention_ids,
                )
                raise

        return self.get_commit(commit_id)

    def close(self) -> None:
        """Close the underlying ``MongoClient`` if owned by this backend."""
        if not self.owns_client or self._client is None:
            return
        with self._lock:
            close_fn = getattr(self._client, "close", None)
            if callable(close_fn):
                close_fn()


__all__ = ["MongoLedgerBackend"]
