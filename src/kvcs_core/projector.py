# SPDX-License-Identifier: Apache-2.0
"""Deterministic KVCS Commit-DAG projector & TMS solver backed strictly by Rust kvcs_native."""

from __future__ import annotations

import threading
from collections import OrderedDict
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from datetime import date
from types import MappingProxyType
from typing import Any

import kvcs_native

from kvcs_core._native_bridge import (
    build_policy_hooks,
    clear_all_native_caches,
    sync_native_engine,
)
from kvcs_core.ids import canonical_json, sha256_hex
from kvcs_core.models import GraphDiff
from kvcs_core.profile import (
    DEFAULT_REGISTRY,
    GENERIC_PROFILE,
    Profile,
    ProfileRegistry,
    validate_profile_compatibility,
)
from kvcs_core.storage import LedgerBackend, _as_backend

_PROJECTION_CACHE_LOCK = threading.Lock()
_PROJECTION_CACHE: OrderedDict[tuple[Any, ...], tuple[ProjectedState, int]] = OrderedDict()
_PROJECTION_CACHE_MAX = 64
_PROJECTION_CACHE_MAX_ITEMS = 250_000

_LAZY_STATE_FIELDS: tuple[str, ...] = (
    "scopes",
    "scope_citations",
    "documents",
    "document_versions",
    "document_version_index",
    "document_retractions",
    "document_supersessions",
    "entities",
    "entity_names",
    "mentions",
    "mention_bindings",
    "entity_states",
    "assertions",
    "assertion_transitions",
    "identity_links",
    "identity_clusters",
    "superseded_ops",
)


def _freeze_value(value: Any) -> Any:
    """Recursively freeze dicts/lists into immutable ``MappingProxyType``/``tuple`` views."""
    if isinstance(value, MappingProxyType):
        return value
    if isinstance(value, Mapping):
        return MappingProxyType({k: _freeze_value(v) for k, v in value.items()})
    if isinstance(value, (list, tuple)):
        return tuple(_freeze_value(v) for v in value)
    return value


def _freeze_projected_state(state: ProjectedState) -> ProjectedState:
    """Create a read-only ``ProjectedState`` snapshot for zero-copy cache hits."""
    cached_hash = state.state_hash()
    frozen = ProjectedState(
        rev=state.rev,
        max_reveal_ordinal=state.max_reveal_ordinal,
        as_of=state.as_of,
        scopes=_freeze_value(state.scopes),
        scope_citations=_freeze_value(state.scope_citations),
        documents=_freeze_value(state.documents),
        document_versions=_freeze_value(state.document_versions),
        document_version_index=_freeze_value(state.document_version_index),
        document_retractions=_freeze_value(state.document_retractions),
        document_supersessions=_freeze_value(state.document_supersessions),
        entities=_freeze_value(state.entities),
        entity_names=_freeze_value(state.entity_names),
        mentions=_freeze_value(state.mentions),
        mention_bindings=_freeze_value(state.mention_bindings),
        entity_states=_freeze_value(state.entity_states),
        assertions=_freeze_value(state.assertions),
        assertion_transitions=_freeze_value(state.assertion_transitions),
        identity_links=_freeze_value(state.identity_links),
        identity_clusters=_freeze_value(state.identity_clusters),
        superseded_ops=_freeze_value(state.superseded_ops),
        applied_commit_ids=_freeze_value(state.applied_commit_ids),
        _native=state._native,
        _cached_hash=cached_hash,
        _frozen=True,
    )
    return frozen


def _state_item_count(state: ProjectedState) -> int:
    return len(state.assertions) + len(state.entities) + len(state.mentions)


def clear_projection_cache() -> None:
    """Clear the derived in-process warm projection LRU cache and native engine caches."""
    with _PROJECTION_CACHE_LOCK:
        _PROJECTION_CACHE.clear()
    clear_all_native_caches()


@dataclass
class ProjectedState:
    """Materialized KVCS graph projection backed by Rust ``kvcs_native.NativeProjectedState``."""

    rev: str
    max_reveal_ordinal: int | None
    as_of: str | None = None
    scopes: dict[str, dict[str, Any]] = field(default_factory=dict)
    scope_citations: list[dict[str, Any]] = field(default_factory=list)
    documents: dict[str, dict[str, Any]] = field(default_factory=dict)
    document_versions: dict[str, list[dict[str, Any]]] = field(default_factory=dict)
    document_version_index: dict[str, dict[str, Any]] = field(default_factory=dict)
    document_retractions: dict[str, dict[str, Any]] = field(default_factory=dict)
    document_supersessions: list[dict[str, Any]] = field(default_factory=list)
    entities: dict[str, dict[str, Any]] = field(default_factory=dict)
    entity_names: dict[str, dict[str, Any]] = field(default_factory=dict)
    mentions: dict[str, dict[str, Any]] = field(default_factory=dict)
    mention_bindings: dict[str, dict[str, Any]] = field(default_factory=dict)
    entity_states: dict[str, list[dict[str, Any]]] = field(default_factory=dict)
    assertions: dict[str, dict[str, Any]] = field(default_factory=dict)
    assertion_transitions: list[dict[str, Any]] = field(default_factory=list)
    identity_links: dict[str, dict[str, Any]] = field(default_factory=dict)
    identity_clusters: dict[str, str] = field(default_factory=dict)
    superseded_ops: dict[str, str] = field(default_factory=dict)
    applied_commit_ids: list[str] = field(default_factory=list)
    _native: kvcs_native.NativeProjectedState | None = field(
        default=None, repr=False, compare=False
    )
    _cached_hash: str | None = field(default=None, repr=False, compare=False)
    _frozen: bool = field(default=False, repr=False, compare=False)

    @classmethod
    def from_native(cls, native_state: kvcs_native.NativeProjectedState) -> ProjectedState:
        """Wrap a Rust ``NativeProjectedState`` with lazy per-field Python materialization."""
        inst = cls(
            rev=native_state.rev,
            max_reveal_ordinal=native_state.max_reveal_ordinal,
            as_of=native_state.as_of,
            applied_commit_ids=list(native_state.applied_commit_ids),
            _native=native_state,
            _cached_hash=native_state.state_hash(),
        )
        for name in _LAZY_STATE_FIELDS:
            object.__delattr__(inst, name)
        return inst

    def __getattr__(self, name: str) -> Any:
        if name in _LAZY_STATE_FIELDS:
            native = self.__dict__.get("_native")
            if native is None:
                raise AttributeError(name)
            val = getattr(native, name)
            object.__setattr__(self, name, val)
            return val
        raise AttributeError(f"{type(self).__name__!r} object has no attribute {name!r}")

    def _has_materialized_fields(self) -> bool:
        return any(name in self.__dict__ for name in _LAZY_STATE_FIELDS)

    def to_canonical_dict(self) -> dict[str, Any]:
        """Convert projected state into deterministic JSON-serializable structure."""
        if self._native is not None and (self._frozen or not self._has_materialized_fields()):
            return self._native.to_canonical_dict()
        return {
            "as_of": self.as_of,
            "scopes": self.scopes,
            "scope_citations": self.scope_citations,
            "documents": self.documents,
            "document_versions": self.document_versions,
            "document_version_index": self.document_version_index,
            "document_retractions": self.document_retractions,
            "document_supersessions": self.document_supersessions,
            "entities": self.entities,
            "entity_names": self.entity_names,
            "mentions": self.mentions,
            "mention_bindings": self.mention_bindings,
            "entity_states": self.entity_states,
            "assertions": self.assertions,
            "assertion_transitions": self.assertion_transitions,
            "identity_links": self.identity_links,
            "identity_clusters": self.identity_clusters,
            "superseded_ops": self.superseded_ops,
            "applied_commit_ids": self.applied_commit_ids,
        }

    @classmethod
    def from_checkpoint_dict(
        cls,
        data: dict[str, Any],
        *,
        rev: str,
        max_reveal_ordinal: int | None,
    ) -> ProjectedState:
        """Rehydrate state from a decompressed checkpoint dictionary."""
        versions = dict(data.get("document_versions", {}))
        index = {v["version_key"]: v for history in versions.values() for v in history}
        for key, saved in data.get("document_version_index", {}).items():
            index[key].update(saved)
        return cls(
            rev=rev,
            max_reveal_ordinal=max_reveal_ordinal,
            as_of=data.get("as_of"),
            scopes=dict(data["scopes"]),
            scope_citations=list(data["scope_citations"]),
            documents=dict(data.get("documents", {})),
            document_versions=versions,
            document_version_index=index,
            document_retractions=dict(data.get("document_retractions", {})),
            document_supersessions=list(data.get("document_supersessions", [])),
            entities=dict(data["entities"]),
            entity_names=dict(data["entity_names"]),
            mentions=dict(data["mentions"]),
            mention_bindings=dict(data["mention_bindings"]),
            entity_states=dict(data["entity_states"]),
            assertions=dict(data["assertions"]),
            assertion_transitions=list(data["assertion_transitions"]),
            identity_links=dict(data["identity_links"]),
            identity_clusters=dict(data["identity_clusters"]),
            superseded_ops=dict(data["superseded_ops"]),
            applied_commit_ids=list(data["applied_commit_ids"]),
        )

    def state_hash(self) -> str:
        """Return canonical SHA-256 hash over semantic projected state (O(1) when Rust-backed)."""
        if self._frozen and self._cached_hash is not None:
            return self._cached_hash
        if self._native is not None and not self._has_materialized_fields():
            return self._native.state_hash()
        return sha256_hex(canonical_json(self.to_canonical_dict()))


def resolve_revision(conn_or_backend: Any, rev: str) -> str:
    """Resolve a ref name, branch short name, tag short name, or commit ID to a commit_id."""
    return _as_backend(conn_or_backend).resolve_revision(rev)


def collect_ancestor_chain(conn_or_backend: Any, tip_commit_id: str) -> list[dict[str, Any]]:
    """Return ancestor commits from root to *tip_commit_id* in deterministic topological order."""
    return _as_backend(conn_or_backend).collect_ancestor_chain(tip_commit_id)


def _resolve_backend_profile(
    backend: LedgerBackend,
    *,
    profile: Profile | None = None,
    registry: ProfileRegistry | None = None,
) -> Profile:
    """Resolve the active profile for *backend*, validating stored metadata on lookup."""
    if profile is not None:
        return profile
    active_registry = registry or DEFAULT_REGISTRY
    meta_map = backend.get_meta()
    if "profile_id" in meta_map:
        stored_id = meta_map["profile_id"]
        stored_ver = meta_map.get("profile_version", "")
    else:
        stored_id = GENERIC_PROFILE.profile_id
        stored_ver = meta_map.get("profile_version", GENERIC_PROFILE.profile_version)
    resolved = active_registry.get(stored_id, expected_version=stored_ver or None)
    validate_profile_compatibility(stored_id, stored_ver, resolved)
    return resolved


def _repo_cache_key(
    backend: LedgerBackend,
    *,
    tip_commit_id: str,
    max_reveal_ordinal: int | None,
    max_char_end: int | None,
    as_of: str | None,
    scope_filter: str | None,
    use_checkpoints: bool,
    profile_id: str,
    profile_version: str,
    horizon_policy_name: str,
) -> tuple[Any, ...]:
    meta = backend.get_meta()
    repo_id = meta.get("repo_id", "")
    db_token = backend.cache_key_id
    tip_commit = backend.get_commit_dict(tip_commit_id)
    tip_manifest = str(tip_commit["manifest_hash"]) if tip_commit is not None else ""
    ckpt_sig = backend.checkpoint_stats()
    return (
        repo_id,
        db_token,
        tip_commit_id,
        tip_manifest,
        max_reveal_ordinal,
        max_char_end,
        as_of,
        scope_filter,
        use_checkpoints,
        profile_id,
        profile_version,
        horizon_policy_name,
        ckpt_sig,
    )


def project_state_from_conn(
    conn_or_backend: Any,
    *,
    profile: Profile | None = None,
    registry: ProfileRegistry | None = None,
    rev: str = "refs/heads/main",
    max_reveal_ordinal: int | None = None,
    max_char_end: int | None = None,
    as_of: str | None = None,
    scope_filter: str | None = None,
    use_checkpoints: bool = True,
    use_cache: bool = True,
    read_only: bool = False,
) -> ProjectedState:
    """Materialize non-destructive KVCS state via the Rust kernel with zero Python fallback."""
    backend = _as_backend(conn_or_backend)
    profile = _resolve_backend_profile(backend, profile=profile, registry=registry)
    if as_of is not None:
        try:
            as_of = date.fromisoformat(str(as_of)).isoformat()
        except ValueError as exc:
            raise ValueError("as_of must be an ISO date (YYYY-MM-DD)") from exc
    tip_commit_id = backend.resolve_revision(rev)
    horizon_hook, split_hook, authority_hook = build_policy_hooks(profile)
    has_hooks = horizon_hook is not None or split_hook is not None or authority_hook is not None

    cache_key: tuple[Any, ...] | None = None
    if use_cache and read_only and not has_hooks:
        cache_key = _repo_cache_key(
            backend,
            tip_commit_id=tip_commit_id,
            max_reveal_ordinal=max_reveal_ordinal,
            max_char_end=max_char_end,
            as_of=as_of,
            scope_filter=scope_filter,
            use_checkpoints=use_checkpoints,
            profile_id=profile.profile_id,
            profile_version=profile.profile_version,
            horizon_policy_name=profile.horizon_policy.name,
        )
        with _PROJECTION_CACHE_LOCK:
            cached_entry = _PROJECTION_CACHE.get(cache_key)
            if cached_entry is not None:
                _PROJECTION_CACHE.move_to_end(cache_key)
                return cached_entry[0]

    engine = sync_native_engine(backend)
    native_proj = engine.project(
        rev=tip_commit_id,
        max_reveal_ordinal=max_reveal_ordinal,
        max_char_end=max_char_end,
        as_of=as_of,
        scope_filter=scope_filter,
        use_cache=use_cache and not has_hooks,
        horizon_hook=horizon_hook,
        split_hook=split_hook,
        authority_hook=authority_hook,
    )
    state = ProjectedState.from_native(native_proj)

    if use_cache and read_only and cache_key is not None:
        frozen_state = _freeze_projected_state(state)
        frozen_items = _state_item_count(frozen_state)
        if frozen_items <= _PROJECTION_CACHE_MAX_ITEMS:
            with _PROJECTION_CACHE_LOCK:
                _PROJECTION_CACHE[cache_key] = (frozen_state, frozen_items)
                _PROJECTION_CACHE.move_to_end(cache_key)
                while len(_PROJECTION_CACHE) > _PROJECTION_CACHE_MAX or (
                    sum(entry[1] for entry in _PROJECTION_CACHE.values())
                    > _PROJECTION_CACHE_MAX_ITEMS
                    and len(_PROJECTION_CACHE) > 1
                ):
                    _PROJECTION_CACHE.popitem(last=False)
        return frozen_state
    return state


def project_state(
    repo_or_conn: Any,
    *,
    rev: str = "refs/heads/main",
    max_reveal_ordinal: int | None = None,
    max_char_end: int | None = None,
    as_of: str | None = None,
    scope_filter: str | None = None,
    use_checkpoints: bool = True,
    use_cache: bool = True,
    read_only: bool = False,
) -> ProjectedState:
    """Materialize projected KVCS graph state from a KvcsRepository, backend, or connection."""
    return project_state_from_conn(
        _as_backend(repo_or_conn),
        profile=getattr(repo_or_conn, "profile", None),
        registry=getattr(repo_or_conn, "registry", None),
        rev=rev,
        max_reveal_ordinal=max_reveal_ordinal,
        max_char_end=max_char_end,
        as_of=as_of,
        scope_filter=scope_filter,
        use_checkpoints=use_checkpoints,
        use_cache=use_cache,
        read_only=read_only,
    )


def project_local_state(
    repo_or_conn: Any,
    *,
    entity_ids: Sequence[str] = (),
    assertion_ids: Sequence[str] = (),
    doc_ids: Sequence[str] = (),
    rev: str = "refs/heads/main",
    max_reveal_ordinal: int | None = None,
    max_char_end: int | None = None,
    as_of: str | None = None,
    scope_filter: str | None = None,
    registry: ProfileRegistry | None = None,
) -> ProjectedState:
    """Project only requested entities, assertions, and documents via the Rust kernel."""
    backend = _as_backend(repo_or_conn)
    _resolve_backend_profile(
        backend,
        profile=getattr(repo_or_conn, "profile", None),
        registry=registry or getattr(repo_or_conn, "registry", None),
    )
    if as_of is not None:
        try:
            as_of = date.fromisoformat(str(as_of)).isoformat()
        except ValueError as exc:
            raise ValueError("as_of must be an ISO date (YYYY-MM-DD)") from exc

    tip_commit_id = backend.resolve_revision(rev)
    engine = sync_native_engine(backend)
    native_proj = engine.project_local(
        entity_ids=[str(e) for e in entity_ids if str(e)],
        assertion_ids=[str(a) for a in assertion_ids if str(a)],
        doc_ids=[str(d) for d in doc_ids if str(d)],
        rev=tip_commit_id,
        max_reveal_ordinal=max_reveal_ordinal,
        max_char_end=max_char_end,
        as_of=as_of,
        scope_filter=scope_filter,
    )
    return ProjectedState.from_native(native_proj)


def compute_tms_impact_set(
    repo_or_conn: Any,
    *,
    premise_kind: str,
    premise_id: str,
    max_reveal_ordinal: int | None = None,
    rev: str | None = None,
    as_of: str | None = None,
    hard_relations: Sequence[str] = ("depends_on",),
    policy: str = "tiered",
) -> dict[str, Any]:
    """Traverse Doyle TMS ``justifications`` downstream inside the Rust kernel."""
    if policy not in ("tiered", "review_only", "strict"):
        raise ValueError(f"Unsupported TMS policy: {policy}")
    backend = _as_backend(repo_or_conn)
    resolved_rev: str | None = None
    if rev is not None:
        resolved_rev = backend.resolve_revision(rev)
    if as_of is not None:
        try:
            as_of = date.fromisoformat(str(as_of)).isoformat()
        except ValueError as exc:
            raise ValueError("as_of must be an ISO date (YYYY-MM-DD)") from exc

    engine = sync_native_engine(backend)
    return engine.tms_impact(
        premise_kind=str(premise_kind),
        premise_id=str(premise_id),
        max_reveal_ordinal=max_reveal_ordinal,
        rev=resolved_rev,
        as_of=as_of,
        hard_relations=[str(r) for r in hard_relations],
        policy=policy,
    )


def diff_states(state_a: ProjectedState, state_b: ProjectedState) -> GraphDiff:
    """Compute a deterministic semantic GraphDiff between *state_a* and *state_b*."""
    added_entities = tuple(sorted(set(state_b.entities.keys()) - set(state_a.entities.keys())))
    added_scopes = tuple(sorted(set(state_b.scopes.keys()) - set(state_a.scopes.keys())))

    changed_scopes = tuple(
        sorted(
            sid
            for sid in set(state_a.scopes.keys()) & set(state_b.scopes.keys())
            if state_a.scopes[sid].get("status") != state_b.scopes[sid].get("status")
        )
    )
    added_assertions = tuple(
        sorted(set(state_b.assertions.keys()) - set(state_a.assertions.keys()))
    )
    transitioned_assertions = tuple(
        sorted(
            aid
            for aid in set(state_a.assertions.keys()) & set(state_b.assertions.keys())
            if (
                state_a.assertions[aid].get("epistemic_status")
                != state_b.assertions[aid].get("epistemic_status")
                or state_a.assertions[aid].get("subject_id")
                != state_b.assertions[aid].get("subject_id")
            )
        )
    )
    rebound_mentions = tuple(
        sorted(
            mid
            for mid, binding_b in state_b.mention_bindings.items()
            if state_a.mention_bindings.get(mid, {}).get("entity_id") != binding_b.get("entity_id")
        )
    )

    state_changes: list[dict[str, Any]] = []
    for key in sorted(set(state_b.entity_states.keys())):
        prev_len = len(state_a.entity_states.get(key, []))
        curr_list = state_b.entity_states[key]
        if len(curr_list) > prev_len:
            for item in curr_list[prev_len:]:
                state_changes.append(
                    {
                        "entity_id": item["entity_id"],
                        "scope_id": item["scope_id"],
                        "state_key": item["state_key"],
                        "state_val": item["state_val"],
                        "reveal_ordinal": item["reveal_ordinal"],
                    }
                )

    cluster_changes: list[dict[str, Any]] = []
    for eid in sorted(state_b.entities.keys()):
        old_c = state_a.identity_clusters.get(eid)
        new_c = state_b.identity_clusters.get(eid)
        if old_c != new_c:
            cluster_changes.append({"entity_id": eid, "from_cluster": old_c, "to_cluster": new_c})

    return GraphDiff(
        rev_a=state_a.rev,
        rev_b=state_b.rev,
        added_entities=added_entities,
        added_scopes=added_scopes,
        changed_scopes=changed_scopes,
        added_assertions=added_assertions,
        transitioned_assertions=transitioned_assertions,
        rebound_mentions=rebound_mentions,
        state_changes=tuple(state_changes),
        cluster_changes=tuple(cluster_changes),
    )
