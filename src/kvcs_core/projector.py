# SPDX-License-Identifier: Apache-2.0
"""Deterministic KVCS Commit-DAG projector, TMS impact solver, GraphDiff, and GraphPack exporter."""

from __future__ import annotations

import json
import sqlite3
import threading
from collections import OrderedDict
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from datetime import date
from types import MappingProxyType
from typing import Any

from kvcs_core.compression import decompress_checkpoint
from kvcs_core.ids import canonical_json, document_version_key, sha256_hex
from kvcs_core.models import GraphDiff, OpKind
from kvcs_core.profile import (
    DEFAULT_REGISTRY,
    GENERIC_PROFILE,
    Profile,
    ProfileRegistry,
    validate_profile_compatibility,
)
from kvcs_core.schema import KVCS_SCHEMA_VERSION

_PROJECTION_CACHE_LOCK = threading.Lock()
_PROJECTION_CACHE: OrderedDict[tuple[Any, ...], tuple[ProjectedState, int]] = OrderedDict()
_PROJECTION_CACHE_MAX = 64
_PROJECTION_CACHE_MAX_ITEMS = 250_000


def _fast_clone_value(value: Any) -> Any:
    """Deep-clone plain JSON/mapping trees without ``copy.deepcopy`` dispatch overhead."""
    if isinstance(value, Mapping):
        return {k: _fast_clone_value(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_fast_clone_value(v) for v in value]
    return value


def _freeze_value(value: Any) -> Any:
    """Recursively freeze dicts/lists into immutable ``MappingProxyType``/``tuple`` views."""
    if isinstance(value, MappingProxyType):
        return value
    if isinstance(value, Mapping):
        return MappingProxyType({k: _freeze_value(v) for k, v in value.items()})
    if isinstance(value, (list, tuple)):
        return tuple(_freeze_value(v) for v in value)
    return value


def _state_item_count(state: ProjectedState) -> int:
    return len(state.assertions) + len(state.entities) + len(state.mentions)


def _freeze_projected_state(state: ProjectedState) -> ProjectedState:
    """Create a read-only ``ProjectedState`` snapshot for zero-copy cache hits."""
    return ProjectedState(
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
    )


def _thaw_projected_state(
    state: ProjectedState,
    *,
    rev: str,
    max_reveal_ordinal: int | None,
) -> ProjectedState:
    """Materialize an isolated mutable ``ProjectedState`` from a frozen cached snapshot."""
    versions = _fast_clone_value(state.document_versions)
    index = {v["version_key"]: v for history in versions.values() for v in history}
    for key, saved in state.document_version_index.items():
        if key in index:
            index[key].update(_fast_clone_value(saved))
        else:
            index[key] = _fast_clone_value(saved)
    return ProjectedState(
        rev=rev,
        max_reveal_ordinal=max_reveal_ordinal,
        as_of=state.as_of,
        scopes=_fast_clone_value(state.scopes),
        scope_citations=_fast_clone_value(state.scope_citations),
        documents=_fast_clone_value(state.documents),
        document_versions=versions,
        document_version_index=index,
        document_retractions=_fast_clone_value(state.document_retractions),
        document_supersessions=_fast_clone_value(state.document_supersessions),
        entities=_fast_clone_value(state.entities),
        entity_names=_fast_clone_value(state.entity_names),
        mentions=_fast_clone_value(state.mentions),
        mention_bindings=_fast_clone_value(state.mention_bindings),
        entity_states=_fast_clone_value(state.entity_states),
        assertions=_fast_clone_value(state.assertions),
        assertion_transitions=_fast_clone_value(state.assertion_transitions),
        identity_links=_fast_clone_value(state.identity_links),
        identity_clusters=_fast_clone_value(state.identity_clusters),
        superseded_ops=_fast_clone_value(state.superseded_ops),
        applied_commit_ids=_fast_clone_value(state.applied_commit_ids),
    )


def clear_projection_cache() -> None:
    """Clear the derived in-process warm projection LRU cache."""
    with _PROJECTION_CACHE_LOCK:
        _PROJECTION_CACHE.clear()


class _UnionFind:
    """Deterministic union-find anchored at the earliest-revealed entity ID."""

    def __init__(self, first_seen_order: dict[str, int]) -> None:
        self._parent: dict[str, str] = {}
        self._order = first_seen_order

    def find(self, item: str) -> str:
        parent = self._parent.setdefault(item, item)
        if parent != item:
            self._parent[item] = self.find(parent)
        return self._parent[item]

    def union(self, left: str, right: str) -> None:
        ra = self.find(left)
        rb = self.find(right)
        if ra == rb:
            return
        oa = self._order.get(ra, 10**9)
        ob = self._order.get(rb, 10**9)
        if (oa, ra) <= (ob, rb):
            self._parent[rb] = ra
        else:
            self._parent[ra] = rb


@dataclass
class ProjectedState:
    """Materialized KVCS graph projection at a target revision and spoiler horizon."""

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

    def to_canonical_dict(self) -> dict[str, Any]:
        """Convert projected state into deterministic JSON-serializable structure."""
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
        # JSON breaks the shared records used by withdrawal (index) and selection (history).
        index = {v["version_key"]: v for history in versions.values() for v in history}
        for key, saved in data.get("document_version_index", {}).items():
            # Older checkpoints may carry a withdrawal only in the indexed copy.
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
        """Compute canonical SHA-256 hash over semantic projected state."""
        return sha256_hex(canonical_json(self.to_canonical_dict()))


def resolve_revision(conn: sqlite3.Connection, rev: str) -> str:
    """Resolve a ref name, branch short name, tag short name, or commit ID to a commit_id."""
    candidates = (
        rev,
        f"refs/heads/{rev}",
        f"refs/tags/{rev}",
    )
    for ref_name in candidates:
        row = conn.execute("SELECT commit_id FROM refs WHERE ref_name = ?", (ref_name,)).fetchone()
        if row is not None:
            return str(row["commit_id"])
    row = conn.execute("SELECT commit_id FROM commits WHERE commit_id = ?", (rev,)).fetchone()
    if row is not None:
        return str(row["commit_id"])
    raise ValueError(f"Unknown KVCS revision or ref: {rev}")


def collect_ancestor_chain(conn: sqlite3.Connection, tip_commit_id: str) -> list[sqlite3.Row]:
    """Return ancestor commits from root to *tip_commit_id* in deterministic topological order."""
    visited: set[str] = set()
    parents_map: dict[str, list[str]] = {}
    commits_map: dict[str, sqlite3.Row] = {}
    stack = [tip_commit_id]
    while stack:
        cid = stack.pop()
        if cid in visited:
            continue
        visited.add(cid)
        crow = conn.execute("SELECT * FROM commits WHERE commit_id = ?", (cid,)).fetchone()
        if crow is None:
            raise ValueError(f"Missing commit in DAG: {cid}")
        commits_map[cid] = crow
        prows = conn.execute(
            "SELECT parent_id FROM commit_parents WHERE commit_id = ? ORDER BY parent_order ASC",
            (cid,),
        ).fetchall()
        plist = [str(r["parent_id"]) for r in prows]
        parents_map[cid] = plist
        for pid in plist:
            if pid not in visited:
                stack.append(pid)

    depth_cache: dict[str, int] = {}

    def _depth(cid: str) -> int:
        if cid in depth_cache:
            return depth_cache[cid]
        plist = parents_map.get(cid, [])
        d = 0 if not plist else 1 + max(_depth(p) for p in plist)
        depth_cache[cid] = d
        return d

    ordered = sorted(
        commits_map.values(),
        key=lambda r: (
            _depth(str(r["commit_id"])),
            int(r["reveal_ordinal"]),
            str(r["commit_id"]),
        ),
    )
    return ordered


def _as_conn(repo_or_conn: Any) -> sqlite3.Connection:
    if isinstance(repo_or_conn, sqlite3.Connection):
        return repo_or_conn
    return repo_or_conn.conn


def _recompute_clusters(state: ProjectedState) -> None:
    order = {eid: idx for idx, eid in enumerate(state.entities.keys())}
    uf = _UnionFind(order)
    for eid in state.entities:
        uf.find(eid)
    for link in state.identity_links.values():
        if (
            link.get("relation") == "SAME_AS"
            and link.get("epistemic_status") == "OBSERVED"
            and not link.get("frame_id")
            and not link.get("superseded_by")
        ):
            left_id = str(link["left_id"])
            right_id = str(link["right_id"])
            if left_id in state.entities and right_id in state.entities:
                uf.union(left_id, right_id)
    state.identity_clusters = {eid: uf.find(eid) for eid in state.entities}


_IDENTITY_EPISTEMIC_RANK: dict[str, int] = {
    "UNRESOLVED": 0,
    "CLAIMED": 1,
    "INFERRED": 2,
    "OBSERVED": 3,
}


def _apply_op(
    state: ProjectedState,
    *,
    profile: Profile,
    conn: sqlite3.Connection | None = None,
    op_id: str,
    op_kind: str,
    scope_id: str,
    target_id: str,
    payload: dict[str, Any],
    evidence: dict[str, Any],
    commit_id: str,
    reveal_ordinal: int,
    op_index: dict[str, dict[str, Any]],
) -> None:
    op_index[op_id] = {
        "op_id": op_id,
        "op_kind": op_kind,
        "scope_id": scope_id,
        "target_id": target_id,
        "payload": payload,
        "evidence": evidence,
        "commit_id": commit_id,
        "reveal_ordinal": reveal_ordinal,
    }

    if op_kind == OpKind.REGISTER_DOCUMENT:
        doc_id = str(payload["doc_id"])
        version = str(payload["version"])
        version_key = document_version_key(doc_id, version)
        record = {
            "doc_id": doc_id,
            "version": version,
            "version_key": version_key,
            "effective_from": payload.get("effective_from"),
            "effective_to": payload.get("effective_to"),
            "authority": payload.get("authority"),
            "content_sha256": payload.get("content_sha256", ""),
            "metadata": dict(payload.get("metadata", {})),
            "introduced_commit_id": commit_id,
            "reveal_ordinal": reveal_ordinal,
        }
        state.documents[doc_id] = record
        state.document_versions.setdefault(doc_id, []).append(record)
        state.document_version_index[version_key] = record
    elif op_kind == OpKind.RETRACT_DOCUMENT:
        doc_id = str(payload["doc_id"])
        version = str(payload["version"])
        version_key = document_version_key(doc_id, version)
        record = state.document_version_index.get(version_key)
        if record is not None:
            record["retracted"] = True
            record["retraction_reason"] = str(payload.get("reason", ""))
            record["retracted_commit_id"] = commit_id
            record["retracted_reveal_ordinal"] = reveal_ordinal
            record["content_removed"] = bool(payload.get("content_removed", False))
            record["tombstone"] = True
        state.document_retractions[version_key] = {
            "version_key": version_key,
            "doc_id": doc_id,
            "version": version,
            "reason": str(payload.get("reason", "")),
            "content_removed": bool(payload.get("content_removed", False)),
            "commit_id": commit_id,
            "reveal_ordinal": reveal_ordinal,
        }
    elif op_kind == OpKind.SUPERSEDE_DOCUMENT:
        doc_id = str(payload["doc_id"])
        from_key = document_version_key(doc_id, str(payload["from_version"]))
        to_key = document_version_key(doc_id, str(payload["to_version"]))
        state.document_supersessions.append(
            {
                "doc_id": doc_id,
                "from_version_key": from_key,
                "to_version_key": to_key,
                "reason": str(payload.get("reason", "")),
                "effective_from": payload.get("effective_from"),
                "commit_id": commit_id,
                "reveal_ordinal": reveal_ordinal,
            }
        )
    elif op_kind == OpKind.OPEN_SCOPE:
        state.scopes[scope_id] = {
            "scope_id": scope_id,
            "scope_kind": payload["scope_kind"],
            "parent_scope_id": payload.get("parent_scope_id"),
            "title": payload.get("title", payload.get("label", scope_id)),
            "status": payload.get("lifecycle", "active"),
            "opened_commit_id": commit_id,
            "reveal_ordinal": reveal_ordinal,
        }
    elif op_kind == OpKind.CLOSE_SCOPE:
        existing = state.scopes.get(scope_id, {"scope_id": scope_id})
        existing["status"] = payload["resolution_status"]
        existing["closed_commit_id"] = commit_id
        state.scopes[scope_id] = existing
    elif op_kind == OpKind.CITE_SCOPE:
        citation: dict[str, Any] = {
            "op_id": op_id,
            "from_scope_id": payload["from_scope_id"],
            "target_scope_id": payload["target_scope_id"],
            "citation_kind": payload["citation_kind"],
            "anchor_id": payload.get("anchor_id"),
            "reveal_ordinal": reveal_ordinal,
        }
        if payload.get("target_entity_id") is not None:
            citation["target_entity_id"] = payload["target_entity_id"]
        state.scope_citations.append(citation)
    elif op_kind == OpKind.ADD_ENTITY:
        eid = payload.get("entity_id") or target_id
        if eid not in state.entities:
            state.entities[eid] = {
                "entity_id": eid,
                "entity_type": payload["entity_type"],
                "scope_id": scope_id,
                "canonical_name_id": payload.get("canonical_name_id"),
                "demoted_descriptor": False,
                "introduced_commit_id": commit_id,
                "first_reveal": reveal_ordinal,
            }
    elif op_kind == OpKind.ADD_NAME:
        nid = payload.get("name_id") or target_id
        if nid not in state.entity_names:
            state.entity_names[nid] = {
                "name_id": nid,
                "entity_id": payload["entity_id"],
                "display_text": payload["display_text"],
                "name_kind": payload.get("name_kind", "alias"),
                "scope_id": scope_id,
                "first_reveal": reveal_ordinal,
                "evidence": evidence,
            }
    elif op_kind == OpKind.ADD_MENTION:
        mid = payload.get("mention_id") or target_id
        if mid not in state.mentions:
            state.mentions[mid] = {
                "mention_id": mid,
                "scope_id": scope_id,
                "source_span": payload["source_span"],
                "surface": payload["surface"],
                "mention_kind": payload["mention_kind"],
                "introduced_commit_id": commit_id,
                "reveal_ordinal": reveal_ordinal,
            }
        if mid not in state.mention_bindings:
            eid = payload.get("entity_id")
            state.mention_bindings[mid] = {
                "mention_id": mid,
                "entity_id": eid,
                "binding_status": "active" if eid else "unresolved",
                "commit_id": commit_id,
                "reveal_ordinal": reveal_ordinal,
            }
    elif op_kind == OpKind.BIND_MENTION:
        mid = payload.get("mention_id") or target_id
        eid = payload.get("entity_id")
        status = payload.get("binding_status") or ("active" if eid else "unresolved")
        state.mention_bindings[mid] = {
            "mention_id": mid,
            "entity_id": eid,
            "binding_status": status,
            "commit_id": commit_id,
            "reveal_ordinal": reveal_ordinal,
        }
    elif op_kind == OpKind.DEMOTE_DESCRIPTOR:
        eid = payload.get("entity_id") or target_id
        if eid in state.entities:
            state.entities[eid]["demoted_descriptor"] = True
            state.entities[eid]["demote_reason"] = payload.get("reason", "descriptor")
    elif op_kind == OpKind.SET_ENTITY_STATE:
        eid = payload.get("entity_id") or target_id
        skey = str(payload["state_key"])
        composite = f"{eid}:{scope_id}:{skey}"
        hist = state.entity_states.setdefault(composite, [])
        hist.append(
            {
                "op_id": op_id,
                "entity_id": eid,
                "scope_id": scope_id,
                "state_key": skey,
                "state_val": payload["state_val"],
                "commit_id": commit_id,
                "reveal_ordinal": reveal_ordinal,
                "evidence": evidence,
            }
        )
    elif op_kind == OpKind.ADD_ASSERTION:
        aid = payload.get("assertion_id") or target_id
        assertion = {
            "assertion_id": aid,
            "scope_id": scope_id,
            "subject_id": payload["subject_id"],
            "predicate": payload["predicate"],
            "object_ref": payload["object_ref"],
            "epistemic_status": payload["epistemic_status"],
            "evidence_kind": str(payload.get("evidence_kind") or "source").lower(),
            "mention_ids": list(payload.get("mention_ids", [])),
            "qualifier": dict(payload.get("qualifier", {})),
            "effective_from": payload.get("effective_from"),
            "effective_to": payload.get("effective_to"),
            "reveal_ordinal": reveal_ordinal,
            "commit_id": commit_id,
            "evidence": evidence,
        }
        object_version = payload.get("object_version")
        if object_version:
            assertion["object_version"] = str(object_version)
            assertion["object_version_key"] = document_version_key(
                str(payload["object_ref"]), str(object_version)
            )
        subject_version = payload.get("subject_version")
        if subject_version:
            assertion["subject_version"] = str(subject_version)
            assertion["subject_version_key"] = document_version_key(
                str(payload["subject_id"]), str(subject_version)
            )
        state.assertions[aid] = assertion
    elif op_kind == OpKind.TRANSITION_ASSERTION:
        aid = payload.get("assertion_id") or target_id
        to_status = str(payload["to_status"])
        from_status = ""
        if aid in state.assertions:
            from_status = str(state.assertions[aid].get("epistemic_status", ""))
            state.assertions[aid]["epistemic_status"] = to_status
        state.assertion_transitions.append(
            {
                "transition_id": payload.get("transition_id") or op_id,
                "assertion_id": aid,
                "from_status": from_status,
                "to_status": to_status,
                "reason": payload.get("reason", ""),
                "commit_id": commit_id,
                "reveal_ordinal": reveal_ordinal,
                "evidence": evidence,
            }
        )
    elif op_kind == OpKind.LINK_IDENTITY:
        lid = payload.get("link_id") or target_id
        new_pair = {str(payload["left_id"]), str(payload["right_id"])}
        new_rel = str(payload["relation"])
        new_rank = _IDENTITY_EPISTEMIC_RANK.get(str(payload.get("epistemic_status", "")), 0)
        for existing_link in state.identity_links.values():
            if (
                {str(existing_link["left_id"]), str(existing_link["right_id"])} == new_pair
                and str(existing_link.get("relation")) != new_rel
                and not existing_link.get("superseded_by")
                and _IDENTITY_EPISTEMIC_RANK.get(str(existing_link.get("epistemic_status", "")), 0)
                < new_rank
            ):
                existing_link["superseded_by"] = lid
        state.identity_links[lid] = {
            "link_id": lid,
            "left_id": payload["left_id"],
            "right_id": payload["right_id"],
            "relation": payload["relation"],
            "epistemic_status": payload["epistemic_status"],
            "scope_id": scope_id,
            "frame_id": payload.get("frame_id"),
            "reveal_ordinal": reveal_ordinal,
            "commit_id": commit_id,
        }
    elif op_kind == OpKind.SPLIT_ENTITY:
        source_id = str(payload["source_entity_id"])
        new_id = str(payload["new_entity_id"])
        reassigned = {str(mid) for mid in payload["reassigned_mention_ids"]}
        profile.split_policy.apply(
            state=state,
            source_id=source_id,
            new_id=new_id,
            scope_id=scope_id,
            reassigned=reassigned,
            payload=payload,
            reveal_ordinal=reveal_ordinal,
            commit_id=commit_id,
        )
    elif op_kind == OpKind.CHERRY_PICK_OP:
        source_op_id = str(payload["source_op_id"])
        target_scope = str(payload["target_scope_id"])
        src_record = op_index.get(source_op_id)
        if src_record is None and conn is not None:
            row = conn.execute(
                """
                SELECT o.*, c.reveal_ordinal
                FROM commit_ops o
                JOIN commits c ON o.commit_id = c.commit_id
                WHERE o.op_id = ?
                """,
                (source_op_id,),
            ).fetchone()
            if row is not None and (
                state.max_reveal_ordinal is None
                or int(row["reveal_ordinal"]) <= state.max_reveal_ordinal
            ):
                src_record = {
                    "op_id": str(row["op_id"]),
                    "op_kind": str(row["op_kind"]),
                    "scope_id": str(row["scope_id"]),
                    "target_id": str(row["target_id"]),
                    "payload": json.loads(str(row["payload_json"])),
                    "evidence": json.loads(str(row["evidence_json"])),
                    "commit_id": str(row["commit_id"]),
                    "reveal_ordinal": int(row["reveal_ordinal"]),
                }
        if src_record is not None:
            copied_payload = dict(src_record["payload"])
            copied_payload["inherited_from_op_id"] = source_op_id
            copied_payload["inheritance_kind"] = payload.get("inheritance_kind", "carry_over")
            new_target_id = str(src_record["target_id"])
            if src_record["op_kind"] == OpKind.ADD_ASSERTION:
                base_aid = str(copied_payload.get("assertion_id") or src_record["target_id"])
                new_target_id = f"{base_aid}@{target_scope}"
                copied_payload["assertion_id"] = new_target_id
            _apply_op(
                state,
                profile=profile,
                conn=conn,
                op_id=f"{op_id}::pick",
                op_kind=src_record["op_kind"],
                scope_id=target_scope,
                target_id=new_target_id,
                payload=copied_payload,
                evidence=src_record["evidence"],
                commit_id=commit_id,
                reveal_ordinal=reveal_ordinal,
                op_index=op_index,
            )


def _version_visible_at(version: dict[str, Any], as_of: str | None) -> bool:
    """Return whether a document version is effective at *as_of*."""
    if as_of is None:
        return True
    effective_from = version.get("effective_from")
    effective_to = version.get("effective_to")
    if effective_from is not None and str(effective_from) > as_of:
        return False
    return not (effective_to is not None and str(effective_to) <= as_of)


def _supersession_applies(edge: dict[str, Any], as_of: str | None) -> bool:
    """Return whether an explicit supersession edge is active at *as_of*."""
    if as_of is None:
        return True
    effective_from = edge.get("effective_from")
    return effective_from is None or as_of >= str(effective_from)


def _assertion_visible_at(assertion: dict[str, Any], as_of: str | None) -> bool:
    """Return whether an assertion's optional valid-time interval contains *as_of*."""
    if as_of is None:
        return True
    effective_from = assertion.get("effective_from")
    effective_to = assertion.get("effective_to")
    if effective_from is not None and as_of < str(effective_from):
        return False
    return not (effective_to is not None and as_of >= str(effective_to))


def _select_documents(state: ProjectedState, policy: Any, as_of: str | None) -> None:
    """Resolve one authoritative document version per ``doc_id``.

    The projected ``documents`` mapping is a view, not append-only storage. All versions stay
    in ``document_versions`` and ``document_version_index`` so a version-targeted citation
    remains addressable after a newer version is selected.
    """
    superseded = {
        str(edge["from_version_key"])
        for edge in state.document_supersessions
        if _supersession_applies(edge, as_of)
    }
    selected: dict[str, dict[str, Any]] = {}
    for doc_id, versions in state.document_versions.items():
        visible = [
            version
            for version in versions
            if not version.get("retracted")
            and str(version.get("version_key")) not in superseded
            and _version_visible_at(version, as_of)
        ]
        chosen = policy.select(visible)
        if chosen is not None:
            selected[doc_id] = chosen
    state.documents = selected


def _resolve_conn_profile(
    conn: sqlite3.Connection,
    *,
    profile: Profile | None = None,
    registry: ProfileRegistry | None = None,
) -> Profile:
    """Resolve the active profile for *conn*, validating stored metadata on lookup."""
    if profile is not None:
        return profile
    active_registry = registry or DEFAULT_REGISTRY
    rows = conn.execute(
        "SELECT key, value FROM repo_meta WHERE key IN ('profile_id', 'profile_version')"
    ).fetchall()
    meta_map = {str(r["key"]): str(r["value"]) for r in rows}
    if "profile_id" in meta_map:
        stored_id = meta_map["profile_id"]
        stored_ver = meta_map.get("profile_version", "")
    else:
        stored_id = GENERIC_PROFILE.profile_id
        stored_ver = meta_map.get("profile_version", GENERIC_PROFILE.profile_version)
    resolved = active_registry.get(stored_id, expected_version=stored_ver or None)
    validate_profile_compatibility(stored_id, stored_ver, resolved)
    return resolved


def _main_scope_title(conn: sqlite3.Connection) -> str:
    """Return the recorded ``scope:main`` label or the neutral ``Main Scope`` default."""
    row = conn.execute("SELECT label FROM scopes WHERE scope_id = 'scope:main'").fetchone()
    if row is not None and str(row["label"]):
        return str(row["label"])
    return "Main Scope"


def _repo_cache_key(
    conn: sqlite3.Connection,
    *,
    tip_commit_id: str,
    max_reveal_ordinal: int | None,
    max_char_end: int | None,
    as_of: str | None,
    scope_filter: str | None,
    use_checkpoints: bool,
    profile_id: str,
    profile_version: str,
) -> tuple[Any, ...]:
    meta_row = conn.execute("SELECT value FROM repo_meta WHERE key = 'repo_id'").fetchone()
    repo_id = str(meta_row["value"]) if meta_row is not None else ""
    db_rows = conn.execute("PRAGMA database_list").fetchall()
    db_file = str(db_rows[0]["file"]) if db_rows else ""
    db_token: Any = db_file if db_file else id(conn)
    tip_row = conn.execute(
        "SELECT manifest_hash FROM commits WHERE commit_id = ?", (tip_commit_id,)
    ).fetchone()
    tip_manifest = str(tip_row["manifest_hash"]) if tip_row is not None else ""
    ckpt_row = conn.execute(
        "SELECT COUNT(*) AS cnt, COALESCE(MAX(commit_id), '') AS last_id "
        "FROM materialized_checkpoints"
    ).fetchone()
    ckpt_sig = (int(ckpt_row["cnt"]), str(ckpt_row["last_id"])) if ckpt_row else (0, "")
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
        ckpt_sig,
    )


def project_state_from_conn(
    conn: sqlite3.Connection,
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
    """Materialize non-destructive KVCS state at *rev* and optional spoiler horizon.

    Args:
        conn: Open SQLite connection.
        profile: Domain profile; when omitted, resolve ``profile_id`` from ``repo_meta``.
        registry: Optional isolated :class:`ProfileRegistry` used when *profile* is
            omitted (defaults to :data:`DEFAULT_REGISTRY`).
        rev: Git-style ref or commit ID to project.
        max_reveal_ordinal: Optional disclosure horizon ordinal.
        max_char_end: Optional character-level horizon.
        as_of: Optional ISO date for valid-time document selection. This is independent of
            the disclosure horizon: a version must be both registered within the horizon and
            effective at ``as_of`` to be selected.
        scope_filter: Optional single-scope projection filter.
        use_checkpoints: Whether to load derived checkpoints when safe.
        use_cache: Whether to read/populate the derived in-process warm LRU cache.
        read_only: When ``True``, return an immutable cached snapshot directly in O(1)
            without cloning mutable containers.

    Returns:
        The projected state.
    """
    profile = _resolve_conn_profile(conn, profile=profile, registry=registry)
    if as_of is not None:
        try:
            as_of = date.fromisoformat(str(as_of)).isoformat()
        except ValueError as exc:
            raise ValueError("as_of must be an ISO date (YYYY-MM-DD)") from exc
    tip_commit_id = resolve_revision(conn, rev)
    cache_key: tuple[Any, ...] | None = None
    if use_cache:
        cache_key = _repo_cache_key(
            conn,
            tip_commit_id=tip_commit_id,
            max_reveal_ordinal=max_reveal_ordinal,
            max_char_end=max_char_end,
            as_of=as_of,
            scope_filter=scope_filter,
            use_checkpoints=use_checkpoints,
            profile_id=profile.profile_id,
            profile_version=profile.profile_version,
        )
        with _PROJECTION_CACHE_LOCK:
            cached_entry = _PROJECTION_CACHE.get(cache_key)
            if cached_entry is not None:
                _PROJECTION_CACHE.move_to_end(cache_key)
                cached_frozen, _ = cached_entry
                if read_only:
                    return cached_frozen
                return _thaw_projected_state(
                    cached_frozen,
                    rev=tip_commit_id,
                    max_reveal_ordinal=max_reveal_ordinal,
                )
    chain = collect_ancestor_chain(conn, tip_commit_id)
    filtered_chain = [
        c
        for c in chain
        if max_reveal_ordinal is None or int(c["reveal_ordinal"]) <= max_reveal_ordinal
    ]

    # Collect superseded op IDs visible inside the current horizon first.
    superseded_ops: dict[str, str] = {}
    for crow in filtered_chain:
        cid = str(crow["commit_id"])
        rows = conn.execute(
            "SELECT op_id, op_kind, payload_json, evidence_json "
            "FROM commit_ops WHERE commit_id = ? ORDER BY op_order ASC",
            (cid,),
        ).fetchall()
        for row in rows:
            if str(row["op_kind"]) != OpKind.CORRECT_COMMIT:
                continue
            ev = json.loads(str(row["evidence_json"]))
            if max_char_end is not None and int(ev.get("char_end", 0)) > max_char_end:
                continue
            payload = json.loads(str(row["payload_json"]))
            sup_id = payload.get("superseded_op_id")
            if sup_id:
                superseded_ops[str(sup_id)] = cid

    start_idx = 0
    state = ProjectedState(
        rev=tip_commit_id,
        max_reveal_ordinal=max_reveal_ordinal,
        scopes={
            "scope:main": {
                "scope_id": "scope:main",
                "scope_kind": "main",
                "parent_scope_id": None,
                "title": _main_scope_title(conn),
                "status": "active",
                "opened_commit_id": str(chain[0]["commit_id"]) if chain else tip_commit_id,
                "reveal_ordinal": 0,
            }
        },
        superseded_ops=superseded_ops,
    )

    # Load nearest valid OSTRICH/COBRA checkpoint when safe (no char clip or scope filter).
    if (
        use_checkpoints
        and max_char_end is None
        and scope_filter is None
        and not superseded_ops
        and filtered_chain
    ):
        expected_commit_ids = [str(c["commit_id"]) for c in filtered_chain]
        for idx in range(len(filtered_chain) - 1, -1, -1):
            ck_cid = expected_commit_ids[idx]
            ck_row = conn.execute(
                "SELECT schema_version, state_blob_zstd FROM materialized_checkpoints "
                "WHERE commit_id = ?",
                (ck_cid,),
            ).fetchone()
            if ck_row is not None and str(ck_row["schema_version"]) == KVCS_SCHEMA_VERSION:
                raw_bytes = decompress_checkpoint(bytes(ck_row["state_blob_zstd"]))
                ckpt_dict = json.loads(raw_bytes.decode("utf-8"))
                # A merge may interleave an ancestor's past with a sibling's commits.
                if ckpt_dict.get("applied_commit_ids") != expected_commit_ids[: idx + 1]:
                    continue
                state = ProjectedState.from_checkpoint_dict(
                    ckpt_dict,
                    rev=tip_commit_id,
                    max_reveal_ordinal=max_reveal_ordinal,
                )
                start_idx = idx + 1
                break

    op_index: dict[str, dict[str, Any]] = {}
    for crow in filtered_chain[start_idx:]:
        cid = str(crow["commit_id"])
        r_ord = int(crow["reveal_ordinal"])
        op_rows = conn.execute(
            "SELECT * FROM commit_ops WHERE commit_id = ? ORDER BY op_order ASC",
            (cid,),
        ).fetchall()
        for row in op_rows:
            op_id = str(row["op_id"])
            if op_id in superseded_ops:
                continue
            op_kind = str(row["op_kind"])
            op_scope = str(row["scope_id"])
            target_id = str(row["target_id"])
            payload = json.loads(str(row["payload_json"]))
            evidence = json.loads(str(row["evidence_json"]))
            if max_char_end is not None and int(evidence.get("char_end", 0)) > max_char_end:
                continue
            if (
                scope_filter is not None
                and op_scope != scope_filter
                and op_kind not in (OpKind.OPEN_SCOPE, OpKind.CLOSE_SCOPE, OpKind.CITE_SCOPE)
            ):
                continue

            if op_kind == OpKind.CORRECT_COMMIT:
                for idx_rep, rep in enumerate(payload.get("replacement_ops", [])):
                    _apply_op(
                        state,
                        profile=profile,
                        conn=conn,
                        op_id=rep.get("op_id") or f"{op_id}::rep{idx_rep}",
                        op_kind=rep["op_kind"],
                        scope_id=rep.get("scope_id", op_scope),
                        target_id=rep.get("target_id", target_id),
                        payload=rep.get("payload", {}),
                        evidence=rep.get("evidence", evidence),
                        commit_id=cid,
                        reveal_ordinal=r_ord,
                        op_index=op_index,
                    )
                continue

            _apply_op(
                state,
                profile=profile,
                conn=conn,
                op_id=op_id,
                op_kind=op_kind,
                scope_id=op_scope,
                target_id=target_id,
                payload=payload,
                evidence=evidence,
                commit_id=cid,
                reveal_ordinal=r_ord,
                op_index=op_index,
            )
        state.applied_commit_ids.append(cid)

    state.superseded_ops = superseded_ops
    state.as_of = as_of
    _select_documents(state, profile.authority_policy, as_of)
    if as_of is not None:
        state.assertions = {
            assertion_id: assertion
            for assertion_id, assertion in state.assertions.items()
            if _assertion_visible_at(assertion, as_of)
        }
        visible_assertions = set(state.assertions)
        state.assertion_transitions = [
            transition
            for transition in state.assertion_transitions
            if str(transition.get("assertion_id", "")) in visible_assertions
        ]
    _recompute_clusters(state)
    if cache_key is not None:
        item_count = _state_item_count(state)
        if item_count <= _PROJECTION_CACHE_MAX_ITEMS:
            frozen = _freeze_projected_state(state)
            with _PROJECTION_CACHE_LOCK:
                _PROJECTION_CACHE[cache_key] = (frozen, item_count)
                _PROJECTION_CACHE.move_to_end(cache_key)
                while len(_PROJECTION_CACHE) > _PROJECTION_CACHE_MAX or (
                    len(_PROJECTION_CACHE) > 1
                    and sum(n for _, n in _PROJECTION_CACHE.values()) > _PROJECTION_CACHE_MAX_ITEMS
                ):
                    _PROJECTION_CACHE.popitem(last=False)
            if read_only:
                return frozen
        elif read_only:
            return _freeze_projected_state(state)
    elif read_only:
        return _freeze_projected_state(state)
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
    """Materialize projected KVCS graph state from a KvcsRepository or connection."""
    return project_state_from_conn(
        _as_conn(repo_or_conn),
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


def _placeholders(items: Sequence[str] | set[str]) -> str:
    return ", ".join("?" for _ in items)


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
    """Project only requested entities, assertions, and documents via indexed SQL lookups.

    Avoids full-repository replay (`O(k log N)` indexed scans instead of `O(|V| + |E|)`)
    while guaranteeing exact field parity with ``project_state`` for the requested targets.
    """
    conn = _as_conn(repo_or_conn)
    profile = _resolve_conn_profile(
        conn,
        profile=getattr(repo_or_conn, "profile", None),
        registry=registry or getattr(repo_or_conn, "registry", None),
    )
    if as_of is not None:
        try:
            as_of = date.fromisoformat(str(as_of)).isoformat()
        except ValueError as exc:
            raise ValueError("as_of must be an ISO date (YYYY-MM-DD)") from exc

    tip_commit_id = resolve_revision(conn, rev)
    chain = collect_ancestor_chain(conn, tip_commit_id)
    filtered_chain = [
        c
        for c in chain
        if max_reveal_ordinal is None or int(c["reveal_ordinal"]) <= max_reveal_ordinal
    ]
    commit_order = {str(c["commit_id"]): idx for idx, c in enumerate(filtered_chain)}
    commit_ordinal = {str(c["commit_id"]): int(c["reveal_ordinal"]) for c in filtered_chain}
    if not commit_order:
        return ProjectedState(rev=tip_commit_id, max_reveal_ordinal=max_reveal_ordinal, as_of=as_of)

    # Fetch CORRECT_COMMIT rows in the active horizon to resolve superseded_ops cleanly.
    superseded_ops: dict[str, str] = {}
    correct_rows = conn.execute(
        "SELECT * FROM commit_ops WHERE op_kind = ?", (OpKind.CORRECT_COMMIT,)
    ).fetchall()
    relevant_rows: dict[str, sqlite3.Row] = {}
    for row in correct_rows:
        cid = str(row["commit_id"])
        if cid not in commit_order:
            continue
        ev = json.loads(str(row["evidence_json"]))
        if max_char_end is not None and int(ev.get("char_end", 0)) > max_char_end:
            continue
        payload = json.loads(str(row["payload_json"]))
        sup_id = payload.get("superseded_op_id")
        if sup_id:
            superseded_ops[str(sup_id)] = cid
        relevant_rows[str(row["op_id"])] = row

    # Always replay compact scope lifecycle ops so scope metadata matches full projection.
    for row in conn.execute(
        f"SELECT * FROM commit_ops WHERE op_kind IN ({_placeholders(['1', '2', '3'])})",
        (OpKind.OPEN_SCOPE, OpKind.CLOSE_SCOPE, OpKind.CITE_SCOPE),
    ).fetchall():
        if str(row["commit_id"]) in commit_order:
            relevant_rows[str(row["op_id"])] = row

    entity_set = {str(e) for e in entity_ids if str(e)}
    assertion_set = {str(a) for a in assertion_ids if str(a)}
    doc_set = {str(d) for d in doc_ids if str(d)}
    mention_set: set[str] = set()

    if entity_set:
        # Discover linked identity peers and SPLIT_ENTITY companions + mentions bound to entities.
        for row in conn.execute(
            "SELECT * FROM commit_ops WHERE op_kind IN (?, ?)",
            (OpKind.LINK_IDENTITY, OpKind.SPLIT_ENTITY),
        ).fetchall():
            cid = str(row["commit_id"])
            if cid not in commit_order:
                continue
            relevant_rows[str(row["op_id"])] = row
            if str(row["op_kind"]) == OpKind.SPLIT_ENTITY:
                pl = json.loads(str(row["payload_json"]))
                src_e = str(pl.get("source_entity_id", ""))
                new_e = str(pl.get("new_entity_id", ""))
                if src_e in entity_set or new_e in entity_set:
                    entity_set.update({src_e, new_e})
                    mention_set.update(str(m) for m in pl.get("reassigned_mention_ids", []))
        ph_e = _placeholders(entity_set)
        for mb in conn.execute(
            f"SELECT mention_id FROM mention_bindings WHERE entity_id IN ({ph_e})",
            tuple(sorted(entity_set)),
        ).fetchall():
            mention_set.add(str(mb["mention_id"]))
        # Also catch ADD_NAME / BIND_MENTION referencing entity_set via payload if needed.
        for row in conn.execute(
            "SELECT * FROM commit_ops WHERE op_kind IN (?, ?)",
            (OpKind.ADD_NAME, OpKind.ADD_MENTION),
        ).fetchall():
            if str(row["commit_id"]) not in commit_order:
                continue
            pl = json.loads(str(row["payload_json"]))
            eid_val = str(pl.get("entity_id") or "")
            if eid_val in entity_set:
                relevant_rows[str(row["op_id"])] = row
                if str(row["op_kind"]) == OpKind.ADD_MENTION:
                    mention_set.add(str(pl.get("mention_id") or row["target_id"]))

    if doc_set:
        for row in conn.execute(
            f"SELECT * FROM commit_ops WHERE op_kind IN ({_placeholders(['1', '2', '3'])})",
            (OpKind.REGISTER_DOCUMENT, OpKind.RETRACT_DOCUMENT, OpKind.SUPERSEDE_DOCUMENT),
        ).fetchall():
            if str(row["commit_id"]) not in commit_order:
                continue
            pl = json.loads(str(row["payload_json"]))
            if str(pl.get("doc_id") or row["target_id"]) in doc_set:
                relevant_rows[str(row["op_id"])] = row

    all_targets = entity_set | assertion_set | doc_set | mention_set
    if all_targets:
        t_list = sorted(all_targets)
        for chunk_start in range(0, len(t_list), 200):
            chunk = t_list[chunk_start : chunk_start + 200]
            ph = _placeholders(chunk)
            for row in conn.execute(
                f"SELECT * FROM commit_ops WHERE target_id IN ({ph})", tuple(chunk)
            ).fetchall():
                if str(row["commit_id"]) in commit_order:
                    relevant_rows[str(row["op_id"])] = row

    # Handle CHERRY_PICK_OP assertions targeting aid@scope.
    cherry_prefixes = {a.split("@", 1)[0] for a in assertion_set if "@" in a}
    if cherry_prefixes:
        for row in conn.execute(
            "SELECT * FROM commit_ops WHERE op_kind = ?", (OpKind.CHERRY_PICK_OP,)
        ).fetchall():
            if str(row["commit_id"]) in commit_order:
                relevant_rows[str(row["op_id"])] = row

    ordered_ops = sorted(
        relevant_rows.values(),
        key=lambda r: (commit_order[str(r["commit_id"])], int(r["op_order"])),
    )

    state = ProjectedState(
        rev=tip_commit_id,
        max_reveal_ordinal=max_reveal_ordinal,
        scopes={
            "scope:main": {
                "scope_id": "scope:main",
                "scope_kind": "main",
                "parent_scope_id": None,
                "title": _main_scope_title(conn),
                "status": "active",
                "opened_commit_id": str(chain[0]["commit_id"]) if chain else tip_commit_id,
                "reveal_ordinal": 0,
            }
        },
        superseded_ops=superseded_ops,
        applied_commit_ids=[str(c["commit_id"]) for c in filtered_chain],
    )
    op_index: dict[str, dict[str, Any]] = {}
    for row in ordered_ops:
        op_id = str(row["op_id"])
        if op_id in superseded_ops:
            continue
        cid = str(row["commit_id"])
        r_ord = commit_ordinal[cid]
        op_kind = str(row["op_kind"])
        op_scope = str(row["scope_id"])
        target_id = str(row["target_id"])
        payload = json.loads(str(row["payload_json"]))
        evidence = json.loads(str(row["evidence_json"]))
        if max_char_end is not None and int(evidence.get("char_end", 0)) > max_char_end:
            continue
        if (
            scope_filter is not None
            and op_scope != scope_filter
            and op_kind not in (OpKind.OPEN_SCOPE, OpKind.CLOSE_SCOPE, OpKind.CITE_SCOPE)
        ):
            continue
        if op_kind == OpKind.CORRECT_COMMIT:
            for idx_rep, rep in enumerate(payload.get("replacement_ops", [])):
                _apply_op(
                    state,
                    profile=profile,
                    conn=conn,
                    op_id=rep.get("op_id") or f"{op_id}::rep{idx_rep}",
                    op_kind=rep["op_kind"],
                    scope_id=rep.get("scope_id", op_scope),
                    target_id=rep.get("target_id", target_id),
                    payload=rep.get("payload", {}),
                    evidence=rep.get("evidence", evidence),
                    commit_id=cid,
                    reveal_ordinal=r_ord,
                    op_index=op_index,
                )
            continue
        _apply_op(
            state,
            profile=profile,
            conn=conn,
            op_id=op_id,
            op_kind=op_kind,
            scope_id=op_scope,
            target_id=target_id,
            payload=payload,
            evidence=evidence,
            commit_id=cid,
            reveal_ordinal=r_ord,
            op_index=op_index,
        )

    state.as_of = as_of
    _select_documents(state, profile.authority_policy, as_of)
    if as_of is not None:
        state.assertions = {
            aid: a for aid, a in state.assertions.items() if _assertion_visible_at(a, as_of)
        }
        visible_assertions = set(state.assertions)
        state.assertion_transitions = [
            tr
            for tr in state.assertion_transitions
            if str(tr.get("assertion_id", "")) in visible_assertions
        ]
    _recompute_clusters(state)
    return state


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
    """Traverse Doyle TMS ``justifications`` downstream within optional revision/valid-time scope.

    Supports granular review tiers (``INVALIDATED`` vs ``NEEDS_REVIEW``): paths traversing only
    ``hard_relations`` under ``policy='tiered'`` (or all paths under ``policy='strict'``) yield
    ``INVALIDATED``; soft relations (``supports``, ``assumes``, or any under ``'review_only'``)
    yield ``NEEDS_REVIEW``. When *rev* is supplied, traversal stays within *rev*'s ancestor DAG.
    When *as_of* is supplied, only assertions valid at *as_of* remain in affected/review sets.
    """
    if policy not in ("tiered", "review_only", "strict"):
        raise ValueError(f"Unsupported TMS policy: {policy}")
    conn = _as_conn(repo_or_conn)

    allowed_commits: set[str] | None = None
    resolved_rev: str | None = None
    if rev is not None:
        resolved_rev = resolve_revision(conn, rev)
        allowed_commits = {str(c["commit_id"]) for c in collect_ancestor_chain(conn, resolved_rev)}

    visible_at_date: set[str] | None = None
    if as_of is not None:
        proj = project_state_from_conn(
            conn,
            profile=getattr(repo_or_conn, "profile", None),
            registry=getattr(repo_or_conn, "registry", None),
            rev=rev or "refs/heads/main",
            max_reveal_ordinal=max_reveal_ordinal,
            as_of=as_of,
            use_cache=True,
        )
        visible_at_date = set(proj.assertions.keys())

    hard_rel_set = {str(r).lower() for r in hard_relations}
    visited_modes: set[tuple[str, str, bool]] = {(str(premise_kind), str(premise_id), True)}
    # Queue tuples: (premise_kind, premise_id, is_hard_path, depth, relations_tuple)
    queue: list[tuple[str, str, bool, int, tuple[str, ...]]] = [
        (str(premise_kind), str(premise_id), True, 0, ())
    ]
    impacted_ops: dict[str, dict[str, Any]] = {}
    traversed_edges: list[dict[str, str]] = []
    seen_edges: set[tuple[str, str, str, str]] = set()
    assertion_tiers: dict[str, dict[str, Any]] = {}

    while queue:
        pkind, pid, path_is_hard, depth, rel_path = queue.pop(0)
        rows = conn.execute(
            """
            SELECT j.justification_id, j.derived_op_id, j.relation,
                   o.commit_id, o.op_kind, o.target_id, o.scope_id, c.reveal_ordinal
            FROM justifications j
            JOIN commit_ops o ON j.derived_op_id = o.op_id
            JOIN commits c ON o.commit_id = c.commit_id
            WHERE j.premise_kind = ? AND j.premise_id = ?
            ORDER BY c.reveal_ordinal ASC, o.op_order ASC
            """,
            (pkind, pid),
        ).fetchall()
        for row in rows:
            if allowed_commits is not None and str(row["commit_id"]) not in allowed_commits:
                continue
            if max_reveal_ordinal is not None and int(row["reveal_ordinal"]) > max_reveal_ordinal:
                continue
            derived_op_id = str(row["derived_op_id"])
            target_id = str(row["target_id"])
            op_kind = str(row["op_kind"])
            relation = str(row["relation"])

            if (
                visible_at_date is not None
                and op_kind in (OpKind.ADD_ASSERTION, OpKind.TRANSITION_ASSERTION)
                and target_id not in visible_at_date
            ):
                continue

            if policy == "strict":
                edge_hard = True
            elif policy == "review_only":
                edge_hard = False
            else:
                edge_hard = path_is_hard and (relation.lower() in hard_rel_set)

            edge_key = (pkind, pid, derived_op_id, relation)
            if edge_key not in seen_edges:
                seen_edges.add(edge_key)
                traversed_edges.append(
                    {
                        "from_kind": pkind,
                        "from_id": pid,
                        "to_op_id": derived_op_id,
                        "target_id": target_id,
                        "relation": relation,
                    }
                )
            impacted_ops[derived_op_id] = {
                "op_id": derived_op_id,
                "op_kind": op_kind,
                "target_id": target_id,
                "scope_id": str(row["scope_id"]),
                "reveal_ordinal": int(row["reveal_ordinal"]),
            }
            if op_kind in (OpKind.ADD_ASSERTION, OpKind.TRANSITION_ASSERTION):
                severity = "INVALIDATED" if edge_hard else "NEEDS_REVIEW"
                prev = assertion_tiers.get(target_id)
                new_rels = [*rel_path, relation]
                is_upgrade = (
                    prev is not None
                    and prev["severity"] != "INVALIDATED"
                    and severity == "INVALIDATED"
                )
                if prev is None or is_upgrade:
                    assertion_tiers[target_id] = {
                        "assertion_id": target_id,
                        "severity": severity,
                        "relations": new_rels,
                        "depth": depth + 1,
                    }

            next_nodes: list[tuple[str, str]] = [("commit_op", derived_op_id)]
            if op_kind == OpKind.ADD_ASSERTION:
                next_nodes.append(("assertion", target_id))
            elif op_kind == OpKind.LINK_IDENTITY:
                next_nodes.append(("identity_link", target_id))
            for nkind, nid in next_nodes:
                visit_key = (nkind, nid, edge_hard)
                if visit_key not in visited_modes:
                    visited_modes.add(visit_key)
                    queue.append((nkind, nid, edge_hard, depth + 1, (*rel_path, relation)))

    affected_assertions = sorted(assertion_tiers.keys())
    invalidated_assertions = sorted(
        aid for aid, info in assertion_tiers.items() if info["severity"] == "INVALIDATED"
    )
    needs_review_assertions = sorted(
        aid for aid, info in assertion_tiers.items() if info["severity"] == "NEEDS_REVIEW"
    )
    affected_entities = sorted(
        {
            info["target_id"]
            for info in impacted_ops.values()
            if info["op_kind"]
            in (
                OpKind.ADD_ENTITY,
                OpKind.SET_ENTITY_STATE,
                OpKind.SPLIT_ENTITY,
                OpKind.BIND_MENTION,
            )
        }
    )
    return {
        "root_premise": {"premise_kind": str(premise_kind), "premise_id": str(premise_id)},
        "max_reveal_ordinal": max_reveal_ordinal,
        "rev": resolved_rev,
        "as_of": as_of,
        "policy": policy,
        "impacted_op_ids": sorted(impacted_ops.keys()),
        "impacted_ops": list(impacted_ops.values()),
        "affected_assertion_ids": affected_assertions,
        "invalidated_assertion_ids": invalidated_assertions,
        "needs_review_assertion_ids": needs_review_assertions,
        "review_items": [assertion_tiers[aid] for aid in affected_assertions],
        "affected_entity_ids": affected_entities,
        "edges": traversed_edges,
    }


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
