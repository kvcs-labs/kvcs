# SPDX-License-Identifier: Apache-2.0
"""Version-aware citation traversal over a projected KVCS state.

Citation assertions are ordinary ``ADD_ASSERTION`` operations whose predicate is
``CITES``. When both endpoints carry ``subject_version`` / ``object_version``, the
projected assertion exposes stable ``*_version_key`` fields. This module walks those
edges without assuming any paper-specific ontology.
"""

from __future__ import annotations

from collections import deque
from typing import Any

from kvcs_core.ids import document_version_key
from kvcs_core.projector import ProjectedState, project_state


def _resolve_version_key(
    state: ProjectedState,
    ref: str | None,
    version: str | None = None,
) -> str | None:
    """Resolve a document reference and optional version label to a version key."""
    if not ref:
        return None
    if version:
        key = document_version_key(ref, version)
        return key if key in state.document_version_index else None
    if ref.startswith("docver:"):
        return ref if ref in state.document_version_index else None
    record = state.documents.get(ref)
    if record is None:
        return None
    version_key = record.get("version_key")
    return str(version_key) if version_key else None


def _node_payload(state: ProjectedState, version_key: str, depth: int) -> dict[str, Any]:
    """Build a compact node payload for a document version."""
    record = state.document_version_index[version_key]
    return {
        "version_key": version_key,
        "doc_id": record.get("doc_id"),
        "version": record.get("version"),
        "authority": record.get("authority"),
        "retracted": bool(record.get("retracted")),
        "depth": depth,
    }


def citation_closure(
    repo_or_conn: Any,
    *,
    seed: str,
    seed_version: str | None = None,
    direction: str = "incoming",
    predicate: str = "CITES",
    max_depth: int = 3,
    as_of: str | None = None,
    max_reveal_ordinal: int | None = None,
    include_retracted: bool = False,
    include_retracted_assertions: bool = False,
) -> dict[str, Any]:
    """Traverse versioned citation edges from a seed document version.

    Args:
        repo_or_conn: An open ``KvcsRepository`` or a raw SQLite connection.
        seed: Document ID, version key, or selected document ID.
        seed_version: Optional version label when ``seed`` is a document ID.
        direction: ``incoming`` follows papers that cite the seed; ``outgoing`` follows
            papers the seed cites.
        predicate: Citation predicate to traverse. Defaults to ``CITES``.
        max_depth: Maximum number of edges to traverse.
        as_of: Optional ISO date for valid-time assertion and document selection.
        max_reveal_ordinal: Optional disclosure horizon.
        include_retracted: When false, retracted versions are excluded from the closure.
        include_retracted_assertions: When false, assertions with a terminal
            ``RETRACTED``/``SUPERSEDED``/``CONTRADICTED`` status are not traversed.

    Returns:
        A JSON-serializable closure with ``nodes``, ``edges``, ``truncated``, and
        ``seed_retracted``.

    Raises:
        ValueError: If the direction, depth, seed, or predicate is invalid.
    """
    if direction not in ("incoming", "outgoing"):
        raise ValueError("direction must be 'incoming' or 'outgoing'")
    if max_depth < 0:
        raise ValueError("max_depth must be non-negative")
    if not predicate:
        raise ValueError("predicate must be non-empty")

    state = project_state(
        repo_or_conn,
        as_of=as_of,
        max_reveal_ordinal=max_reveal_ordinal,
    )
    seed_key = _resolve_version_key(state, seed, seed_version)
    if seed_key is None:
        raise ValueError(f"seed document version not found: {seed!r}")

    seed_record = state.document_version_index[seed_key]
    seed_retracted = bool(seed_record.get("retracted"))
    if seed_retracted and not include_retracted:
        return {
            "seed": seed_key,
            "direction": direction,
            "predicate": predicate,
            "max_depth": max_depth,
            "as_of": state.as_of,
            "max_reveal_ordinal": max_reveal_ordinal,
            "include_retracted_assertions": include_retracted_assertions,
            "seed_retracted": True,
            "nodes": [],
            "edges": [],
            "truncated": False,
        }

    all_edges: list[dict[str, Any]] = []
    for assertion in state.assertions.values():
        if assertion.get("predicate") != predicate:
            continue
        if not include_retracted_assertions and str(assertion.get("epistemic_status") or "") in {
            "RETRACTED",
            "SUPERSEDED",
            "CONTRADICTED",
        }:
            continue
        from_key = assertion.get("subject_version_key") or _resolve_version_key(
            state,
            assertion.get("subject_id"),
            assertion.get("subject_version"),
        )
        to_key = assertion.get("object_version_key") or _resolve_version_key(
            state,
            assertion.get("object_ref"),
        )
        if not from_key or not to_key:
            continue
        if from_key not in state.document_version_index:
            continue
        if to_key not in state.document_version_index:
            continue
        from_record = state.document_version_index[from_key]
        to_record = state.document_version_index[to_key]
        if not include_retracted and (
            bool(from_record.get("retracted")) or bool(to_record.get("retracted"))
        ):
            continue
        all_edges.append(
            {
                "from": from_key,
                "to": to_key,
                "assertion_id": assertion.get("assertion_id"),
                "reveal_ordinal": assertion.get("reveal_ordinal"),
                "commit_id": assertion.get("commit_id"),
            }
        )

    visited: dict[str, int] = {seed_key: 0}
    queue: deque[tuple[str, int]] = deque([(seed_key, 0)])
    truncated = False
    while queue:
        current, depth = queue.popleft()
        neighbors = {
            edge["from"] if direction == "incoming" else edge["to"]
            for edge in all_edges
            if (edge["to"] if direction == "incoming" else edge["from"]) == current
        }
        for neighbor in sorted(neighbors):
            if neighbor in visited:
                continue
            if depth >= max_depth:
                truncated = True
                continue
            visited[neighbor] = depth + 1
            queue.append((neighbor, depth + 1))

    nodes = [
        _node_payload(state, version_key, depth)
        for version_key, depth in sorted(visited.items(), key=lambda item: (item[1], item[0]))
    ]
    edges = [edge for edge in all_edges if edge["from"] in visited and edge["to"] in visited]
    return {
        "seed": seed_key,
        "direction": direction,
        "predicate": predicate,
        "max_depth": max_depth,
        "as_of": state.as_of,
        "max_reveal_ordinal": max_reveal_ordinal,
        "include_retracted_assertions": include_retracted_assertions,
        "seed_retracted": seed_retracted,
        "nodes": nodes,
        "edges": edges,
        "truncated": truncated,
    }
