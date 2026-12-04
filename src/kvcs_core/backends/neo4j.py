# SPDX-License-Identifier: Apache-2.0
"""Optional Neo4j projection backend implementing ``GraphProjectionStore``."""

from __future__ import annotations

import logging
import threading
from collections.abc import Mapping, Sequence
from typing import Any

from kvcs_core.graph_store import (
    ProjectionSnapshot,
    extract_projection_snapshot,
    sort_assertion_dicts,
)
from kvcs_core.projector import ProjectedState
from kvcs_core.views import ProjectedStateView

_LOGGER = logging.getLogger("kvcs_core.backends.neo4j")

_SYNC_SCOPES_CYPHER = """
UNWIND $scopes AS row
MERGE (s:KvcsScope {repo_id: $repo_id, scope_id: row.scope_id})
SET s.scope_kind = row.scope_kind,
    s.parent_scope_id = row.parent_scope_id,
    s.title = row.title,
    s.status = row.status,
    s.opened_commit_id = row.opened_commit_id,
    s.closed_commit_id = row.closed_commit_id,
    s.reveal_ordinal = row.reveal_ordinal,
    s.rev = $rev,
    s.state_hash = $state_hash
""".strip()

_SYNC_ENTITIES_CYPHER = """
UNWIND $entities AS row
MERGE (e:KvcsEntity {repo_id: $repo_id, entity_id: row.entity_id})
SET e.entity_type = row.entity_type,
    e.scope_id = row.scope_id,
    e.canonical_name_id = row.canonical_name_id,
    e.demoted_descriptor = row.demoted_descriptor,
    e.introduced_commit_id = row.introduced_commit_id,
    e.first_reveal = row.first_reveal,
    e.rev = $rev,
    e.state_hash = $state_hash
""".strip()

_SYNC_ASSERTIONS_CYPHER = """
UNWIND $assertions AS row
MERGE (subj:KvcsEntity {repo_id: $repo_id, entity_id: row.subject_id})
MERGE (obj:KvcsEntity {repo_id: $repo_id, entity_id: row.object_ref})
MERGE (a:KvcsAssertion {repo_id: $repo_id, assertion_id: row.assertion_id})
SET a.scope_id = row.scope_id,
    a.subject_id = row.subject_id,
    a.predicate = row.predicate,
    a.object_ref = row.object_ref,
    a.epistemic_status = row.epistemic_status,
    a.evidence_kind = row.evidence_kind,
    a.effective_from = row.effective_from,
    a.effective_to = row.effective_to,
    a.reveal_ordinal = row.reveal_ordinal,
    a.commit_id = row.commit_id,
    a.evidence_doc_id = row.evidence_doc_id,
    a.evidence_block_id = row.evidence_block_id,
    a.evidence_char_start = row.evidence_char_start,
    a.evidence_char_end = row.evidence_char_end,
    a.evidence_quote_sha256 = row.evidence_quote_sha256,
    a.rev = $rev,
    a.state_hash = $state_hash
MERGE (subj)-[r:ASSERTED {repo_id: $repo_id, assertion_id: row.assertion_id}]->(obj)
SET r.scope_id = row.scope_id,
    r.subject_id = row.subject_id,
    r.predicate = row.predicate,
    r.object_ref = row.object_ref,
    r.epistemic_status = row.epistemic_status,
    r.evidence_kind = row.evidence_kind,
    r.effective_from = row.effective_from,
    r.effective_to = row.effective_to,
    r.reveal_ordinal = row.reveal_ordinal,
    r.commit_id = row.commit_id,
    r.evidence_doc_id = row.evidence_doc_id,
    r.evidence_block_id = row.evidence_block_id,
    r.evidence_char_start = row.evidence_char_start,
    r.evidence_char_end = row.evidence_char_end,
    r.evidence_quote_sha256 = row.evidence_quote_sha256,
    r.rev = $rev,
    r.state_hash = $state_hash
""".strip()

_SYNC_IDENTITY_CYPHER = """
UNWIND $identity_links AS row
MERGE (left_ent:KvcsEntity {repo_id: $repo_id, entity_id: row.left_id})
MERGE (right_ent:KvcsEntity {repo_id: $repo_id, entity_id: row.right_id})
MERGE (ident:KvcsIdentity {repo_id: $repo_id, link_id: row.link_id})
SET ident.left_id = row.left_id,
    ident.right_id = row.right_id,
    ident.relation = row.relation,
    ident.epistemic_status = row.epistemic_status,
    ident.scope_id = row.scope_id,
    ident.frame_id = row.frame_id,
    ident.reveal_ordinal = row.reveal_ordinal,
    ident.commit_id = row.commit_id,
    ident.superseded_by = row.superseded_by,
    ident.rev = $rev,
    ident.state_hash = $state_hash
MERGE (left_ent)-[r:IDENTITY_LINK {repo_id: $repo_id, link_id: row.link_id}]->(right_ent)
SET r.relation = row.relation,
    r.epistemic_status = row.epistemic_status,
    r.scope_id = row.scope_id,
    r.frame_id = row.frame_id,
    r.reveal_ordinal = row.reveal_ordinal,
    r.commit_id = row.commit_id,
    r.superseded_by = row.superseded_by,
    r.rev = $rev,
    r.state_hash = $state_hash
""".strip()

_PRUNE_STALE_RELS_CYPHER = """
MATCH ()-[r:ASSERTED|IDENTITY_LINK {repo_id: $repo_id}]->()
WHERE r.state_hash IS NOT NULL AND r.state_hash <> $state_hash
DELETE r
""".strip()

_PRUNE_STALE_NODES_CYPHER = """
MATCH (n {repo_id: $repo_id})
WHERE (n:KvcsScope OR n:KvcsEntity OR n:KvcsAssertion OR n:KvcsIdentity)
  AND n.state_hash IS NOT NULL
  AND n.state_hash <> $state_hash
DETACH DELETE n
""".strip()

_QUERY_ZERO_HOP_CYPHER = """
MATCH (e:KvcsEntity {repo_id: $repo_id})
  -[r:ASSERTED {repo_id: $repo_id}]->(:KvcsEntity {repo_id: $repo_id})
WHERE e.entity_id IN $entity_ids
  AND ($max_reveal_ordinal IS NULL OR r.reveal_ordinal <= $max_reveal_ordinal)
  AND ($scope_id IS NULL OR r.scope_id = $scope_id)
  AND ($predicates IS NULL OR r.predicate IN $predicates)
RETURN DISTINCT
  r.assertion_id AS assertion_id,
  r.scope_id AS scope_id,
  r.subject_id AS subject_id,
  r.predicate AS predicate,
  r.object_ref AS object_ref,
  r.epistemic_status AS epistemic_status,
  r.evidence_kind AS evidence_kind,
  r.effective_from AS effective_from,
  r.effective_to AS effective_to,
  r.reveal_ordinal AS reveal_ordinal,
  r.commit_id AS commit_id,
  r.evidence_doc_id AS evidence_doc_id,
  r.evidence_block_id AS evidence_block_id,
  r.evidence_char_start AS evidence_char_start,
  r.evidence_char_end AS evidence_char_end,
  r.evidence_quote_sha256 AS evidence_quote_sha256
ORDER BY r.reveal_ordinal ASC, r.commit_id ASC, r.assertion_id ASC
""".strip()


def _build_multihop_cypher(hops: int) -> str:
    """Build parameterized Cypher multi-hop neighborhood query for *hops* >= 1."""
    hop_bound = int(hops)
    return (
        f"MATCH p = (e:KvcsEntity {{repo_id: $repo_id}})-[:ASSERTED*1..{hop_bound}]-"
        "(:KvcsEntity {repo_id: $repo_id})\n"
        "WHERE e.entity_id IN $entity_ids\n"
        "  AND ALL(rel IN relationships(p) WHERE\n"
        "    rel.repo_id = $repo_id\n"
        "    AND ($max_reveal_ordinal IS NULL OR rel.reveal_ordinal <= $max_reveal_ordinal)\n"
        "    AND ($scope_id IS NULL OR rel.scope_id = $scope_id)\n"
        "  )\n"
        "UNWIND relationships(p) AS r\n"
        "WITH DISTINCT r\n"
        "WHERE ($predicates IS NULL OR r.predicate IN $predicates)\n"
        "RETURN\n"
        "  r.assertion_id AS assertion_id,\n"
        "  r.scope_id AS scope_id,\n"
        "  r.subject_id AS subject_id,\n"
        "  r.predicate AS predicate,\n"
        "  r.object_ref AS object_ref,\n"
        "  r.epistemic_status AS epistemic_status,\n"
        "  r.evidence_kind AS evidence_kind,\n"
        "  r.effective_from AS effective_from,\n"
        "  r.effective_to AS effective_to,\n"
        "  r.reveal_ordinal AS reveal_ordinal,\n"
        "  r.commit_id AS commit_id,\n"
        "  r.evidence_doc_id AS evidence_doc_id,\n"
        "  r.evidence_block_id AS evidence_block_id,\n"
        "  r.evidence_char_start AS evidence_char_start,\n"
        "  r.evidence_char_end AS evidence_char_end,\n"
        "  r.evidence_quote_sha256 AS evidence_quote_sha256\n"
        "ORDER BY r.reveal_ordinal ASC, r.commit_id ASC, r.assertion_id ASC"
    )


def _assertion_row_for_neo4j(rec: Mapping[str, Any]) -> dict[str, Any]:
    """Flatten an assertion dict into Neo4j-safe primitive properties without quote prose."""
    ev = rec.get("evidence")
    ev_map = ev if isinstance(ev, Mapping) else {}
    return {
        "assertion_id": str(rec.get("assertion_id") or ""),
        "scope_id": str(rec.get("scope_id") or "scope:main"),
        "subject_id": str(rec.get("subject_id") or ""),
        "predicate": str(rec.get("predicate") or ""),
        "object_ref": str(rec.get("object_ref") or ""),
        "epistemic_status": str(rec.get("epistemic_status") or ""),
        "evidence_kind": str(rec.get("evidence_kind") or "source"),
        "effective_from": rec.get("effective_from"),
        "effective_to": rec.get("effective_to"),
        "reveal_ordinal": int(rec.get("reveal_ordinal", 0)),
        "commit_id": str(rec.get("commit_id") or ""),
        "evidence_doc_id": ev_map.get("doc_id"),
        "evidence_block_id": ev_map.get("block_id"),
        "evidence_char_start": ev_map.get("char_start"),
        "evidence_char_end": ev_map.get("char_end"),
        "evidence_quote_sha256": ev_map.get("quote_sha256"),
    }


def _scope_row_for_neo4j(rec: Mapping[str, Any]) -> dict[str, Any]:
    """Normalize a scope dict into Neo4j-safe primitive properties."""
    return {
        "scope_id": str(rec.get("scope_id") or ""),
        "scope_kind": str(rec.get("scope_kind") or ""),
        "parent_scope_id": rec.get("parent_scope_id"),
        "title": str(rec.get("title") or rec.get("scope_id") or ""),
        "status": str(rec.get("status") or ""),
        "opened_commit_id": rec.get("opened_commit_id"),
        "closed_commit_id": rec.get("closed_commit_id"),
        "reveal_ordinal": (
            int(rec["reveal_ordinal"]) if rec.get("reveal_ordinal") is not None else None
        ),
    }


def _entity_row_for_neo4j(rec: Mapping[str, Any]) -> dict[str, Any]:
    """Normalize an entity dict into Neo4j-safe primitive properties."""
    return {
        "entity_id": str(rec.get("entity_id") or ""),
        "entity_type": str(rec.get("entity_type") or ""),
        "scope_id": str(rec.get("scope_id") or "scope:main"),
        "canonical_name_id": rec.get("canonical_name_id"),
        "demoted_descriptor": bool(rec.get("demoted_descriptor", False)),
        "introduced_commit_id": str(rec.get("introduced_commit_id") or ""),
        "first_reveal": int(rec.get("first_reveal", 0)),
    }


def _identity_row_for_neo4j(rec: Mapping[str, Any]) -> dict[str, Any]:
    """Normalize an identity-link dict into Neo4j-safe primitive properties."""
    return {
        "link_id": str(rec.get("link_id") or ""),
        "left_id": str(rec.get("left_id") or ""),
        "right_id": str(rec.get("right_id") or ""),
        "relation": str(rec.get("relation") or ""),
        "epistemic_status": str(rec.get("epistemic_status") or ""),
        "scope_id": str(rec.get("scope_id") or "scope:main"),
        "frame_id": rec.get("frame_id"),
        "reveal_ordinal": int(rec.get("reveal_ordinal", 0)),
        "commit_id": str(rec.get("commit_id") or ""),
        "superseded_by": rec.get("superseded_by"),
    }


def _normalize_neo4j_record(record: Any) -> dict[str, Any]:
    """Convert a Neo4j Record or mapping row into a normalized assertion dictionary."""
    raw = dict(record.data()) if hasattr(record, "data") and callable(record.data) else dict(record)
    evidence: dict[str, Any] = {}
    if raw.get("evidence_doc_id") is not None:
        evidence["doc_id"] = raw.get("evidence_doc_id")
    if raw.get("evidence_block_id") is not None:
        evidence["block_id"] = raw.get("evidence_block_id")
    if raw.get("evidence_char_start") is not None:
        evidence["char_start"] = raw.get("evidence_char_start")
    if raw.get("evidence_char_end") is not None:
        evidence["char_end"] = raw.get("evidence_char_end")
    if raw.get("evidence_quote_sha256") is not None:
        evidence["quote_sha256"] = raw.get("evidence_quote_sha256")
    return {
        "assertion_id": str(raw.get("assertion_id") or ""),
        "scope_id": str(raw.get("scope_id") or "scope:main"),
        "subject_id": str(raw.get("subject_id") or ""),
        "predicate": str(raw.get("predicate") or ""),
        "object_ref": str(raw.get("object_ref") or ""),
        "epistemic_status": str(raw.get("epistemic_status") or ""),
        "evidence_kind": str(raw.get("evidence_kind") or "source"),
        "effective_from": raw.get("effective_from"),
        "effective_to": raw.get("effective_to"),
        "reveal_ordinal": int(raw.get("reveal_ordinal", 0)),
        "commit_id": str(raw.get("commit_id") or ""),
        "evidence": evidence,
    }


class Neo4jProjectionStore:
    """Neo4j implementation of :class:`GraphProjectionStore` using Cypher batch ``MERGE``."""

    def __init__(
        self,
        driver: Any,
        *,
        database: str = "neo4j",
        repo_id: str = "default",
        owns_driver: bool = False,
    ) -> None:
        """Bind a projection store to an open Neo4j driver or test double.

        Args:
            driver: Neo4j ``Driver`` instance or compatible fake exposing ``.session(...)``.
            database: Target Neo4j database name.
            repo_id: Default repository identifier used when ``repo_id=""`` is passed.
            owns_driver: Whether :meth:`close` should close *driver*.

        Raises:
            ValueError: If *driver* is ``None``.
        """
        if driver is None:
            raise ValueError("driver must not be None; use Neo4jProjectionStore.connect()")
        self._driver = driver
        self._database = str(database or "neo4j")
        self._repo_id = str(repo_id or "default")
        self._owns_driver = bool(owns_driver)
        self._lock = threading.RLock()
        self._closed = False

    @classmethod
    def connect(
        cls,
        uri: str = "",
        auth: tuple[str, str] | Any = None,
        database: str = "neo4j",
        repo_id: str = "default",
        driver: Any = None,
        owns_driver: bool = True,
    ) -> Neo4jProjectionStore:
        """Connect to Neo4j via lazy-imported ``neo4j.GraphDatabase`` or an injected *driver*.

        Args:
            uri: Bolt/Neo4j connection URI (required when *driver* is ``None``).
            auth: Optional ``(user, password)`` tuple or auth token passed to the driver.
            database: Target Neo4j database name.
            repo_id: Default repository identifier scoping nodes and relationships.
            driver: Optional pre-built ``neo4j.Driver`` or offline fake driver.
            owns_driver: Whether :meth:`close` closes the underlying driver.

        Returns:
            A configured :class:`Neo4jProjectionStore`.

        Raises:
            ValueError: If *driver* is ``None`` and *uri* is empty.
            ImportError: If *driver* is ``None`` and ``neo4j`` is not installed.
        """
        if driver is not None:
            return cls(
                driver,
                database=database,
                repo_id=repo_id,
                owns_driver=owns_driver,
            )
        if not uri or not str(uri).strip():
            raise ValueError("uri must be non-empty when driver is not supplied")
        from kvcs_core.backends import require_optional_dependency

        neo4j_mod = require_optional_dependency("neo4j", "neo4j")
        active_driver = neo4j_mod.GraphDatabase.driver(str(uri), auth=auth)
        return cls(
            active_driver,
            database=database,
            repo_id=repo_id,
            owns_driver=owns_driver,
        )

    def _ensure_open(self) -> None:
        if self._closed:
            raise RuntimeError("Neo4jProjectionStore is closed")

    def _run_cypher(self, query: str, params: dict[str, Any]) -> list[dict[str, Any]]:
        with self._lock:
            self._ensure_open()
            with self._driver.session(database=self._database) as session:
                result = session.run(query, params)
                return [_normalize_neo4j_record(row) for row in result]

    def _execute_write(self, query: str, params: dict[str, Any]) -> None:
        with self._lock:
            self._ensure_open()
            with self._driver.session(database=self._database) as session:
                result = session.run(query, params)
                consume = getattr(result, "consume", None)
                if callable(consume):
                    consume()
                else:
                    list(result)

    def sync_projection(
        self,
        state_or_view: ProjectedState | ProjectedStateView,
        *,
        repo_id: str = "",
        rev: str = "refs/heads/main",
        state_hash: str | None = None,
    ) -> dict[str, Any]:
        """Batch-sync scopes, entities, assertions, and identity links to Neo4j via ``UNWIND``.

        Args:
            state_or_view: Materialized :class:`ProjectedState` or :class:`ProjectedStateView`.
            repo_id: Repository identifier scoping Neo4j nodes and relationships.
            rev: Revision ref or commit ID associated with the snapshot.
            state_hash: Optional canonical projection hash override.

        Returns:
            Summary dictionary containing ``repo_id``, ``rev``, ``state_hash``, and synced
            counts for ``scopes``, ``entities``, ``assertions``, and ``identity_links``.
        """
        effective_repo = repo_id or self._repo_id
        snapshot: ProjectionSnapshot = extract_projection_snapshot(
            state_or_view,
            repo_id=effective_repo,
            rev=rev,
            state_hash=state_hash,
        )
        scope_rows = [_scope_row_for_neo4j(s) for s in snapshot.scopes]
        entity_rows = [_entity_row_for_neo4j(e) for e in snapshot.entities]
        assertion_rows = [_assertion_row_for_neo4j(a) for a in snapshot.assertions]
        identity_rows = [_identity_row_for_neo4j(link) for link in snapshot.identity_links]

        common_params = {
            "repo_id": snapshot.repo_id,
            "rev": snapshot.rev,
            "state_hash": snapshot.state_hash,
        }
        with self._lock:
            self._ensure_open()
            if scope_rows:
                self._execute_write(_SYNC_SCOPES_CYPHER, {**common_params, "scopes": scope_rows})
            if entity_rows:
                self._execute_write(
                    _SYNC_ENTITIES_CYPHER,
                    {**common_params, "entities": entity_rows},
                )
            if assertion_rows:
                self._execute_write(
                    _SYNC_ASSERTIONS_CYPHER,
                    {**common_params, "assertions": assertion_rows},
                )
            if identity_rows:
                self._execute_write(
                    _SYNC_IDENTITY_CYPHER,
                    {**common_params, "identity_links": identity_rows},
                )
            self._execute_write(_PRUNE_STALE_RELS_CYPHER, common_params)
            self._execute_write(_PRUNE_STALE_NODES_CYPHER, common_params)

        _LOGGER.info(
            "neo4j_sync_projection repo_id=%s rev=%s scopes=%d entities=%d assertions=%d links=%d",
            snapshot.repo_id,
            snapshot.rev,
            len(scope_rows),
            len(entity_rows),
            len(assertion_rows),
            len(identity_rows),
        )
        return {
            "repo_id": snapshot.repo_id,
            "rev": snapshot.rev,
            "state_hash": snapshot.state_hash,
            "scopes": len(scope_rows),
            "entities": len(entity_rows),
            "assertions": len(assertion_rows),
            "identity_links": len(identity_rows),
        }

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
        """Execute a horizon-gated Cypher multi-hop neighborhood traversal around *entity_ids*.

        Args:
            entity_ids: Seed entity identifiers.
            hops: Non-negative path bound ``*1..N`` (or direct outgoing match when ``0``).
            predicates: Optional predicate allow-list.
            max_reveal_ordinal: Optional inclusive disclosure ordinal ceiling.
            scope_id: Optional scope identifier constraint.
            repo_id: Repository identifier scoping the traversal.

        Returns:
            Deterministically sorted list of assertion dictionaries.

        Raises:
            RuntimeError: If the store is closed.
            ValueError: If *hops* is negative.
        """
        if hops < 0:
            raise ValueError(f"hops must be >= 0, got {hops}")

        seeds = [str(eid) for eid in entity_ids if str(eid)]
        if not seeds:
            with self._lock:
                self._ensure_open()
            return []

        effective_repo = repo_id or self._repo_id
        pred_param = [str(p) for p in predicates if str(p)] if predicates else None
        if pred_param is not None and not pred_param:
            pred_param = None

        query = _QUERY_ZERO_HOP_CYPHER if hops == 0 else _build_multihop_cypher(hops)
        params: dict[str, Any] = {
            "repo_id": effective_repo,
            "entity_ids": seeds,
            "max_reveal_ordinal": max_reveal_ordinal,
            "scope_id": scope_id,
            "predicates": pred_param,
        }
        rows = self._run_cypher(query, params)
        _LOGGER.info(
            "neo4j_query_neighbors repo_id=%s seeds=%d hops=%d matched=%d",
            effective_repo,
            len(seeds),
            hops,
            len(rows),
        )
        return sort_assertion_dicts(rows)

    def close(self) -> None:
        """Close the Neo4j driver if owned by this store."""
        with self._lock:
            self._closed = True
            if self._owns_driver and self._driver is not None:
                close_fn = getattr(self._driver, "close", None)
                if callable(close_fn):
                    close_fn()

    def __enter__(self) -> Neo4jProjectionStore:
        return self

    def __exit__(self, *args: object) -> None:
        self.close()


__all__ = ["Neo4jProjectionStore"]
