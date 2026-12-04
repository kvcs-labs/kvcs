# SPDX-License-Identifier: Apache-2.0
"""Graph projection store protocol and thread-safe in-memory reference implementation."""

from __future__ import annotations

import copy
import threading
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Any, Protocol, runtime_checkable

from kvcs_core.models import TERMINAL_EPISTEMIC_STATUSES
from kvcs_core.projector import ProjectedState
from kvcs_core.views import ProjectedStateView

_TERMINAL_STATUS_STRINGS: frozenset[str] = frozenset(str(s) for s in TERMINAL_EPISTEMIC_STATUSES)


def _unfreeze(value: Any) -> Any:
    """Convert immutable mapping/tuple containers into plain JSON-safe dict/list trees."""
    if isinstance(value, Mapping):
        return {str(k): _unfreeze(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_unfreeze(v) for v in value]
    return value


def _record_to_dict(record: Any) -> dict[str, Any]:
    """Normalize a projected dict or frozen view dataclass into a plain dictionary."""
    if isinstance(record, Mapping):
        return _unfreeze(record)
    if hasattr(record, "__dataclass_fields__"):
        return {
            field_name: _unfreeze(getattr(record, field_name))
            for field_name in record.__dataclass_fields__
        }
    raise TypeError(f"Unsupported projection record type: {type(record)!r}")


@dataclass(frozen=True, slots=True)
class ProjectionSnapshot:
    """Normalized projection snapshot extracted from ``ProjectedState`` or ``ProjectedStateView``.

    Attributes:
        repo_id: Repository identifier owning the projected snapshot.
        rev: Revision string or ref associated with this projection.
        state_hash: Canonical SHA-256 hash of the projected state.
        scopes: Normalized scope dictionaries.
        entities: Normalized entity dictionaries.
        assertions: Normalized assertion dictionaries.
        identity_links: Normalized identity-link dictionaries.
    """

    repo_id: str
    rev: str
    state_hash: str
    scopes: tuple[dict[str, Any], ...]
    entities: tuple[dict[str, Any], ...]
    assertions: tuple[dict[str, Any], ...]
    identity_links: tuple[dict[str, Any], ...]


def extract_projection_snapshot(
    state_or_view: ProjectedState | ProjectedStateView,
    *,
    repo_id: str = "",
    rev: str = "refs/heads/main",
    state_hash: str | None = None,
) -> ProjectionSnapshot:
    """Extract normalized scopes, entities, assertions, and identity links from a projection.

    Args:
        state_or_view: Materialized :class:`ProjectedState` or :class:`ProjectedStateView`.
        repo_id: Repository identifier scoping the synced projection.
        rev: Revision ref or commit ID associated with the snapshot.
        state_hash: Optional precomputed canonical state hash override.

    Returns:
        A :class:`ProjectionSnapshot` with plain JSON-compatible dictionaries sorted
        deterministically by record identifier.

    Raises:
        TypeError: If *state_or_view* is neither ``ProjectedState`` nor ``ProjectedStateView``.
    """
    if not isinstance(state_or_view, (ProjectedState, ProjectedStateView)):
        raise TypeError(
            "state_or_view must be ProjectedState or ProjectedStateView, "
            f"got {type(state_or_view)!r}"
        )

    resolved_hash = state_hash if state_hash is not None else state_or_view.state_hash()
    resolved_rev = rev or state_or_view.rev
    resolved_repo = repo_id or "default"

    scopes = tuple(
        _record_to_dict(state_or_view.scopes[sid]) for sid in sorted(state_or_view.scopes)
    )
    entities = tuple(
        _record_to_dict(state_or_view.entities[eid]) for eid in sorted(state_or_view.entities)
    )
    assertions = tuple(
        _record_to_dict(state_or_view.assertions[aid]) for aid in sorted(state_or_view.assertions)
    )
    identity_links = tuple(
        _record_to_dict(state_or_view.identity_links[lid])
        for lid in sorted(state_or_view.identity_links)
    )
    return ProjectionSnapshot(
        repo_id=resolved_repo,
        rev=resolved_rev,
        state_hash=resolved_hash,
        scopes=scopes,
        entities=entities,
        assertions=assertions,
        identity_links=identity_links,
    )


def sort_assertion_dicts(items: Sequence[Mapping[str, Any]]) -> list[dict[str, Any]]:
    """Return deep-copied assertion dicts sorted deterministically by ordinal, commit, and ID."""
    copied = [copy.deepcopy(dict(item)) for item in items]
    copied.sort(
        key=lambda rec: (
            int(rec.get("reveal_ordinal", 0)),
            str(rec.get("commit_id") or ""),
            str(rec.get("assertion_id") or ""),
        )
    )
    return copied


@runtime_checkable
class GraphProjectionStore(Protocol):
    """Port for external or in-memory read-optimized KVCS graph projection stores."""

    def sync_projection(
        self,
        state_or_view: ProjectedState | ProjectedStateView,
        *,
        repo_id: str = "",
        rev: str = "refs/heads/main",
        state_hash: str | None = None,
    ) -> dict[str, Any]:
        """Synchronize projected scopes, entities, assertions, and identity links.

        Args:
            state_or_view: Materialized :class:`ProjectedState` or :class:`ProjectedStateView`.
            repo_id: Repository identifier scoping the projected graph.
            rev: Revision ref or commit ID corresponding to *state_or_view*.
            state_hash: Optional canonical projection hash override.

        Returns:
            Summary dictionary with synced counts for scopes, entities, assertions, and
            identity links.
        """

    def query_neighbors(
        self,
        entity_ids: Sequence[str],
        *,
        hops: int = 2,
        predicates: Sequence[str] | None = None,
        max_reveal_ordinal: int | None = None,
        scope_id: str | None = None,
        repo_id: str = "",
    ) -> list[dict[str, Any]]:
        """Traverse up to *hops* around *entity_ids* and return deterministically sorted assertions.

        Args:
            entity_ids: Seed entity identifiers to expand from.
            hops: Maximum traversal depth (must be ``>= 0``).
            predicates: Optional predicate allow-list applied to matched assertions.
            max_reveal_ordinal: Optional inclusive disclosure-horizon ordinal ceiling.
            scope_id: Optional scope filter restricting traversed assertions.
            repo_id: Repository identifier scoping the query.

        Returns:
            Deterministically sorted list of assertion dictionaries matching the filters.
        """

    def close(self) -> None:
        """Release resources held by this projection store."""


class InMemoryGraphProjectionStore:
    """Thread-safe in-memory reference implementation of :class:`GraphProjectionStore`."""

    def __init__(self) -> None:
        """Initialize an empty in-memory projection store protected by ``threading.RLock``."""
        self._lock = threading.RLock()
        self._closed = False
        self._snapshots: dict[str, ProjectionSnapshot] = {}

    def _ensure_open(self) -> None:
        if self._closed:
            raise RuntimeError("InMemoryGraphProjectionStore is closed")

    def sync_projection(
        self,
        state_or_view: ProjectedState | ProjectedStateView,
        *,
        repo_id: str = "",
        rev: str = "refs/heads/main",
        state_hash: str | None = None,
    ) -> dict[str, Any]:
        """Store a normalized projection snapshot keyed by *repo_id*.

        Args:
            state_or_view: Materialized :class:`ProjectedState` or :class:`ProjectedStateView`.
            repo_id: Repository identifier scoping the synced projection.
            rev: Revision ref or commit ID associated with the snapshot.
            state_hash: Optional canonical projection hash override.

        Returns:
            Summary dictionary containing ``repo_id``, ``rev``, ``state_hash``, and synced
            counts for ``scopes``, ``entities``, ``assertions``, and ``identity_links``.

        Raises:
            RuntimeError: If the store has been closed.
            TypeError: If *state_or_view* is not a supported projection type.
        """
        snapshot = extract_projection_snapshot(
            state_or_view,
            repo_id=repo_id,
            rev=rev,
            state_hash=state_hash,
        )
        with self._lock:
            self._ensure_open()
            self._snapshots[snapshot.repo_id] = snapshot
        return {
            "repo_id": snapshot.repo_id,
            "rev": snapshot.rev,
            "state_hash": snapshot.state_hash,
            "scopes": len(snapshot.scopes),
            "entities": len(snapshot.entities),
            "assertions": len(snapshot.assertions),
            "identity_links": len(snapshot.identity_links),
        }

    def _expand_same_as(
        self,
        seed_entities: set[str],
        links: Sequence[Mapping[str, Any]],
        *,
        max_reveal_ordinal: int | None,
        scope_id: str | None,
    ) -> set[str]:
        """Expand *seed_entities* across active ``SAME_AS`` identity links within horizon."""
        expanded = set(seed_entities)
        if not expanded or not links:
            return expanded
        active_edges: list[tuple[str, str]] = []
        for link in links:
            if str(link.get("relation") or "") != "SAME_AS":
                continue
            if link.get("frame_id"):
                continue
            if link.get("superseded_by"):
                continue
            if str(link.get("epistemic_status") or "") in _TERMINAL_STATUS_STRINGS:
                continue
            if (
                max_reveal_ordinal is not None
                and int(link.get("reveal_ordinal", 0)) > max_reveal_ordinal
            ):
                continue
            if scope_id is not None and str(link.get("scope_id") or "") != scope_id:
                continue
            left_id = str(link.get("left_id") or "")
            right_id = str(link.get("right_id") or "")
            if left_id and right_id:
                active_edges.append((left_id, right_id))

        changed = True
        while changed:
            changed = False
            for left_id, right_id in active_edges:
                if left_id in expanded and right_id not in expanded:
                    expanded.add(right_id)
                    changed = True
                elif right_id in expanded and left_id not in expanded:
                    expanded.add(left_id)
                    changed = True
        return expanded

    def query_neighbors(
        self,
        entity_ids: Sequence[str],
        *,
        hops: int = 2,
        predicates: Sequence[str] | None = None,
        max_reveal_ordinal: int | None = None,
        scope_id: str | None = None,
        repo_id: str = "",
    ) -> list[dict[str, Any]]:
        """Traverse *hops* across horizon-admissible assertions starting from *entity_ids*.

        Complexity:
            Time: O(hops * |visible_assertions| + |matched| log |matched|);
            Space: O(|visible_assertions| + |discovered_entities|).

        Args:
            entity_ids: Seed entity identifiers.
            hops: Non-negative maximum traversal depth.
            predicates: Optional predicate filter applied to matched assertions.
            max_reveal_ordinal: Optional inclusive disclosure ordinal ceiling.
            scope_id: Optional scope filter restricting traversed assertions.
            repo_id: Repository identifier scoping the query.

        Returns:
            Deterministically sorted list of assertion dictionaries.

        Raises:
            RuntimeError: If the store has been closed.
            ValueError: If *hops* is negative.
        """
        if hops < 0:
            raise ValueError(f"hops must be >= 0, got {hops}")

        repo_key = repo_id or "default"
        with self._lock:
            self._ensure_open()
            snapshot = self._snapshots.get(repo_key)

        if snapshot is None or not entity_ids:
            return []

        seeds = {str(eid) for eid in entity_ids if str(eid)}
        if not seeds:
            return []

        frontier = self._expand_same_as(
            seeds,
            snapshot.identity_links,
            max_reveal_ordinal=max_reveal_ordinal,
            scope_id=scope_id,
        )
        discovered_entities = set(frontier)
        visible_assertions = [
            rec
            for rec in snapshot.assertions
            if (
                max_reveal_ordinal is None
                or int(rec.get("reveal_ordinal", 0)) <= max_reveal_ordinal
            )
            and (scope_id is None or str(rec.get("scope_id") or "") == scope_id)
        ]

        matched: dict[str, dict[str, Any]] = {}
        if hops == 0:
            for rec in visible_assertions:
                if str(rec.get("subject_id") or "") in frontier:
                    matched[str(rec["assertion_id"])] = rec
        else:
            for _ in range(hops):
                if not frontier:
                    break
                next_frontier: set[str] = set()
                for rec in visible_assertions:
                    subj = str(rec.get("subject_id") or "")
                    obj = str(rec.get("object_ref") or "")
                    if subj in frontier or obj in frontier:
                        matched[str(rec["assertion_id"])] = rec
                        if subj and subj not in discovered_entities:
                            discovered_entities.add(subj)
                            next_frontier.add(subj)
                        if obj and obj not in discovered_entities:
                            discovered_entities.add(obj)
                            next_frontier.add(obj)
                if next_frontier:
                    expanded_next = self._expand_same_as(
                        next_frontier,
                        snapshot.identity_links,
                        max_reveal_ordinal=max_reveal_ordinal,
                        scope_id=scope_id,
                    )
                    new_peers = expanded_next - discovered_entities
                    discovered_entities.update(new_peers)
                    next_frontier.update(new_peers)
                frontier = next_frontier

        predicate_filter = {str(p) for p in predicates if str(p)} if predicates else set()
        if predicate_filter:
            filtered = [
                rec
                for rec in matched.values()
                if str(rec.get("predicate") or "") in predicate_filter
            ]
        else:
            filtered = list(matched.values())
        return sort_assertion_dicts(filtered)

    def close(self) -> None:
        """Close the store and clear cached projection snapshots."""
        with self._lock:
            self._closed = True
            self._snapshots.clear()

    def __enter__(self) -> InMemoryGraphProjectionStore:
        return self

    def __exit__(self, *args: object) -> None:
        self.close()


__all__ = [
    "GraphProjectionStore",
    "InMemoryGraphProjectionStore",
]
