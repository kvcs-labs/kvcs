# SPDX-License-Identifier: Apache-2.0
"""Zero-dependency TerminusDB HTTP Document/WOQL client implementing ``GraphProjectionStore``."""

from __future__ import annotations

import base64
import json
import logging
import threading
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Mapping, Sequence
from typing import Any

from kvcs_core.graph_store import (
    ProjectionSnapshot,
    extract_projection_snapshot,
    sort_assertion_dicts,
)
from kvcs_core.projector import ProjectedState
from kvcs_core.views import ProjectedStateView

_LOGGER = logging.getLogger("kvcs_core.backends.terminusdb")


def _unwrap_woql_value(value: Any) -> Any:
    """Extract plain Python scalar from a TerminusDB WOQL binding value."""
    if isinstance(value, Mapping):
        if "@value" in value:
            return value["@value"]
        if "@id" in value:
            return value["@id"]
    return value


def _woql_string_literal(value: str) -> dict[str, Any]:
    return {"@type": "Value", "data": {"@type": "xsd:string", "@value": str(value)}}


def _woql_var(name: str) -> dict[str, Any]:
    return {"@type": "Value", "variable": name}


def _woql_node_var(name: str) -> dict[str, Any]:
    return {"@type": "NodeValue", "variable": name}


def _woql_triple(subj: str, pred: str, obj: dict[str, Any]) -> dict[str, Any]:
    return {
        "@type": "Triple",
        "subject": _woql_node_var(subj),
        "predicate": {"@type": "NodeValue", "node": pred},
        "object": obj,
    }


def _build_woql_neighbor_query(
    *,
    repo_id: str,
    frontier: Sequence[str],
    include_object_match: bool,
    max_reveal_ordinal: int | None,
    scope_id: str | None,
) -> dict[str, Any]:
    """Construct a TerminusDB WOQL JSON-LD AST query for horizon-gated neighbor assertions."""
    clauses: list[dict[str, Any]] = [
        _woql_triple("doc", "rdf:type", {"@type": "Value", "node": "@schema:KvcsAssertion"}),
        _woql_triple("doc", "repo_id", _woql_string_literal(repo_id)),
        _woql_triple("doc", "assertion_id", _woql_var("assertion_id")),
        _woql_triple(
            "doc",
            "scope_id",
            _woql_string_literal(scope_id) if scope_id is not None else _woql_var("scope_id"),
        ),
        _woql_triple("doc", "subject_id", _woql_var("subject_id")),
        _woql_triple("doc", "predicate", _woql_var("predicate")),
        _woql_triple("doc", "object_ref", _woql_var("object_ref")),
        _woql_triple("doc", "epistemic_status", _woql_var("epistemic_status")),
        _woql_triple("doc", "evidence_kind", _woql_var("evidence_kind")),
        _woql_triple("doc", "reveal_ordinal", _woql_var("reveal_ordinal")),
        _woql_triple("doc", "commit_id", _woql_var("commit_id")),
    ]

    for opt_field in (
        "effective_from",
        "effective_to",
        "evidence_doc_id",
        "evidence_block_id",
        "evidence_char_start",
        "evidence_char_end",
        "evidence_quote_sha256",
    ):
        clauses.append(
            {
                "@type": "Optional",
                "query": _woql_triple("doc", opt_field, _woql_var(opt_field)),
            }
        )

    frontier_branches: list[dict[str, Any]] = []
    for eid in sorted({str(x) for x in frontier if str(x)}):
        frontier_branches.append(
            {
                "@type": "Equals",
                "left": {"@type": "DataValue", "variable": "subject_id"},
                "right": {"@type": "DataValue", "data": {"@type": "xsd:string", "@value": eid}},
            }
        )
        if include_object_match:
            frontier_branches.append(
                {
                    "@type": "Equals",
                    "left": {"@type": "DataValue", "variable": "object_ref"},
                    "right": {
                        "@type": "DataValue",
                        "data": {"@type": "xsd:string", "@value": eid},
                    },
                }
            )
    if len(frontier_branches) == 1:
        clauses.append(frontier_branches[0])
    elif frontier_branches:
        clauses.append({"@type": "Or", "or": frontier_branches})

    if max_reveal_ordinal is not None:
        clauses.append(
            {
                "@type": "Not",
                "query": {
                    "@type": "Greater",
                    "left": {"@type": "DataValue", "variable": "reveal_ordinal"},
                    "right": {
                        "@type": "DataValue",
                        "data": {
                            "@type": "xsd:integer",
                            "@value": int(max_reveal_ordinal),
                        },
                    },
                },
            }
        )

    return {"@type": "And", "and": clauses}


def _scope_doc(repo_id: str, rev: str, state_hash: str, rec: Mapping[str, Any]) -> dict[str, Any]:
    sid = str(rec.get("scope_id") or "")
    return {
        "@id": f"KvcsScope/{repo_id}/{sid}",
        "@type": "KvcsScope",
        "repo_id": repo_id,
        "rev": rev,
        "state_hash": state_hash,
        "scope_id": sid,
        "scope_kind": str(rec.get("scope_kind") or ""),
        "parent_scope_id": rec.get("parent_scope_id"),
        "title": str(rec.get("title") or sid),
        "status": str(rec.get("status") or ""),
        "opened_commit_id": rec.get("opened_commit_id"),
        "closed_commit_id": rec.get("closed_commit_id"),
        "reveal_ordinal": (
            int(rec["reveal_ordinal"]) if rec.get("reveal_ordinal") is not None else None
        ),
    }


def _entity_doc(repo_id: str, rev: str, state_hash: str, rec: Mapping[str, Any]) -> dict[str, Any]:
    eid = str(rec.get("entity_id") or "")
    return {
        "@id": f"KvcsEntity/{repo_id}/{eid}",
        "@type": "KvcsEntity",
        "repo_id": repo_id,
        "rev": rev,
        "state_hash": state_hash,
        "entity_id": eid,
        "entity_type": str(rec.get("entity_type") or ""),
        "scope_id": str(rec.get("scope_id") or "scope:main"),
        "canonical_name_id": rec.get("canonical_name_id"),
        "demoted_descriptor": bool(rec.get("demoted_descriptor", False)),
        "introduced_commit_id": str(rec.get("introduced_commit_id") or ""),
        "first_reveal": int(rec.get("first_reveal", 0)),
    }


def _assertion_doc(
    repo_id: str,
    rev: str,
    state_hash: str,
    rec: Mapping[str, Any],
) -> dict[str, Any]:
    aid = str(rec.get("assertion_id") or "")
    ev = rec.get("evidence")
    ev_map = ev if isinstance(ev, Mapping) else {}
    return {
        "@id": f"KvcsAssertion/{repo_id}/{aid}",
        "@type": "KvcsAssertion",
        "repo_id": repo_id,
        "rev": rev,
        "state_hash": state_hash,
        "assertion_id": aid,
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


def _identity_doc(
    repo_id: str,
    rev: str,
    state_hash: str,
    rec: Mapping[str, Any],
) -> dict[str, Any]:
    lid = str(rec.get("link_id") or "")
    return {
        "@id": f"KvcsIdentityLink/{repo_id}/{lid}",
        "@type": "KvcsIdentityLink",
        "repo_id": repo_id,
        "rev": rev,
        "state_hash": state_hash,
        "link_id": lid,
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


def _normalize_woql_binding(
    binding: Mapping[str, Any],
    *,
    default_scope_id: str | None = None,
) -> dict[str, Any]:
    """Normalize one TerminusDB WOQL binding dictionary into an assertion dict."""
    raw = {str(k): _unwrap_woql_value(v) for k, v in binding.items()}
    evidence: dict[str, Any] = {}
    if raw.get("evidence_doc_id") is not None:
        evidence["doc_id"] = raw.get("evidence_doc_id")
    if raw.get("evidence_block_id") is not None:
        evidence["block_id"] = raw.get("evidence_block_id")
    if raw.get("evidence_char_start") is not None:
        evidence["char_start"] = int(raw["evidence_char_start"])
    if raw.get("evidence_char_end") is not None:
        evidence["char_end"] = int(raw["evidence_char_end"])
    if raw.get("evidence_quote_sha256") is not None:
        evidence["quote_sha256"] = raw.get("evidence_quote_sha256")
    if isinstance(raw.get("evidence"), Mapping):
        for key in ("doc_id", "block_id", "char_start", "char_end", "quote_sha256"):
            if key in raw["evidence"] and key not in evidence:
                evidence[key] = raw["evidence"][key]

    return {
        "assertion_id": str(raw.get("assertion_id") or ""),
        "scope_id": str(raw.get("scope_id") or default_scope_id or "scope:main"),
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


class TerminusDbProjectionStore:
    """Zero-dependency HTTP client for TerminusDB Document and WOQL APIs."""

    def __init__(
        self,
        base_url: str,
        *,
        org: str = "admin",
        db: str = "kvcs",
        branch: str = "main",
        user: str | None = None,
        password: str | None = None,
        token: str | None = None,
        repo_id: str = "default",
        author: str = "kvcs",
        timeout_seconds: float = 15.0,
    ) -> None:
        """Initialize a TerminusDB HTTP projection client.

        Args:
            base_url: TerminusDB HTTP endpoint base URL (e.g. ``http://127.0.0.1:6363``).
            org: TerminusDB organization/team identifier.
            db: Target TerminusDB data product / database name.
            branch: Target branch name.
            user: Optional username for HTTP Basic authentication.
            password: Optional password for HTTP Basic authentication (never logged).
            token: Optional bearer/API token for ``Authorization: Token`` (never logged).
            repo_id: Default repository identifier scoping projected documents.
            author: Commit author label sent on Document API writes.
            timeout_seconds: HTTP socket timeout in seconds.

        Raises:
            ValueError: If *base_url*, *org*, *db*, *branch*, or *timeout_seconds* is invalid.
        """
        raw_url = str(base_url or "").strip().rstrip("/")
        parsed = urllib.parse.urlparse(raw_url)
        if parsed.scheme not in ("http", "https") or not parsed.netloc:
            raise ValueError("base_url must be a valid http:// or https:// URL")
        if parsed.username or parsed.password:
            raise ValueError("Credentials must be passed via user/password/token, not base_url")
        if not org or not db or not branch:
            raise ValueError("org, db, and branch must be non-empty")
        if timeout_seconds <= 0:
            raise ValueError("timeout_seconds must be > 0")

        self.base_url = raw_url
        self.org = str(org)
        self.db = str(db)
        self.branch = str(branch)
        self._user = user
        self._password = password
        self._token = token
        self._repo_id = str(repo_id or "default")
        self._author = str(author or "kvcs")
        self._timeout_seconds = float(timeout_seconds)
        self._lock = threading.RLock()
        self._closed = False

    def _ensure_open(self) -> None:
        if self._closed:
            raise RuntimeError("TerminusDbProjectionStore is closed")

    def _document_url(self, *, message: str) -> str:
        org_q = urllib.parse.quote(self.org, safe="")
        db_q = urllib.parse.quote(self.db, safe="")
        branch_q = urllib.parse.quote(self.branch, safe="")
        qs = urllib.parse.urlencode({"author": self._author, "message": message})
        return f"{self.base_url}/api/document/{org_q}/{db_q}/local/branch/{branch_q}?{qs}"

    def _woql_url(self) -> str:
        org_q = urllib.parse.quote(self.org, safe="")
        db_q = urllib.parse.quote(self.db, safe="")
        branch_q = urllib.parse.quote(self.branch, safe="")
        return f"{self.base_url}/api/woql/{org_q}/{db_q}/local/branch/{branch_q}"

    def _auth_headers(self) -> dict[str, str]:
        headers = {
            "Content-Type": "application/json; charset=utf-8",
            "Accept": "application/json",
        }
        if self._token:
            headers["Authorization"] = f"Token {self._token}"
        elif self._user is not None:
            raw_creds = f"{self._user}:{self._password or ''}".encode()
            encoded = base64.b64encode(raw_creds).decode("ascii")
            headers["Authorization"] = f"Basic {encoded}"
        return headers

    def _http_json(self, method: str, url: str, payload: Any) -> tuple[int, Any]:
        body = json.dumps(payload, ensure_ascii=False, sort_keys=True).encode("utf-8")
        req = urllib.request.Request(
            url,
            data=body,
            headers=self._auth_headers(),
            method=method,
        )
        try:
            with urllib.request.urlopen(req, timeout=self._timeout_seconds) as resp:
                status = int(getattr(resp, "status", 200))
                raw_bytes = resp.read()
        except urllib.error.HTTPError as exc:
            raise RuntimeError(f"TerminusDB HTTP {method} failed with status {exc.code}") from exc
        except urllib.error.URLError as exc:
            raise RuntimeError(f"TerminusDB HTTP {method} transport error: {exc.reason}") from exc

        if not raw_bytes:
            return status, {}
        return status, json.loads(raw_bytes.decode("utf-8"))

    def sync_projection(
        self,
        state_or_view: ProjectedState | ProjectedStateView,
        *,
        repo_id: str = "",
        rev: str = "refs/heads/main",
        state_hash: str | None = None,
    ) -> dict[str, Any]:
        """Synchronize projection documents via TerminusDB Document API.

        Args:
            state_or_view: Materialized :class:`ProjectedState` or :class:`ProjectedStateView`.
            repo_id: Repository identifier scoping documents.
            rev: Revision ref or commit ID associated with the snapshot.
            state_hash: Optional canonical projection hash override.

        Returns:
            Summary dictionary with counts for scopes, entities, assertions, and identity_links.

        Raises:
            RuntimeError: If the store is closed or the HTTP request fails.
        """
        effective_repo = repo_id or self._repo_id
        snapshot: ProjectionSnapshot = extract_projection_snapshot(
            state_or_view,
            repo_id=effective_repo,
            rev=rev,
            state_hash=state_hash,
        )
        docs: list[dict[str, Any]] = [
            *(
                _scope_doc(snapshot.repo_id, snapshot.rev, snapshot.state_hash, s)
                for s in snapshot.scopes
            ),
            *(
                _entity_doc(snapshot.repo_id, snapshot.rev, snapshot.state_hash, e)
                for e in snapshot.entities
            ),
            *(
                _assertion_doc(snapshot.repo_id, snapshot.rev, snapshot.state_hash, a)
                for a in snapshot.assertions
            ),
            *(
                _identity_doc(snapshot.repo_id, snapshot.rev, snapshot.state_hash, link)
                for link in snapshot.identity_links
            ),
        ]
        url = self._document_url(message=f"kvcs sync {snapshot.repo_id} {snapshot.rev}")
        with self._lock:
            self._ensure_open()
            status, _ = self._http_json("PUT", url, docs)

        _LOGGER.info(
            "terminusdb_sync_projection repo_id=%s rev=%s status=%d docs=%d",
            snapshot.repo_id,
            snapshot.rev,
            status,
            len(docs),
        )
        return {
            "repo_id": snapshot.repo_id,
            "rev": snapshot.rev,
            "state_hash": snapshot.state_hash,
            "scopes": len(snapshot.scopes),
            "entities": len(snapshot.entities),
            "assertions": len(snapshot.assertions),
            "identity_links": len(snapshot.identity_links),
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
        """Query horizon-gated multi-hop assertion neighbors via TerminusDB WOQL API.

        Args:
            entity_ids: Seed entity identifiers.
            hops: Non-negative maximum traversal depth.
            predicates: Optional predicate allow-list.
            max_reveal_ordinal: Optional inclusive disclosure ordinal ceiling.
            scope_id: Optional scope filter restricting traversed assertions.
            repo_id: Repository identifier scoping the query.

        Returns:
            Deterministically sorted list of assertion dictionaries.

        Raises:
            RuntimeError: If the store is closed or the HTTP request fails.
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
        woql_url = self._woql_url()
        frontier: set[str] = set(seeds)
        discovered_entities: set[str] = set(seeds)
        matched: dict[str, dict[str, Any]] = {}
        rounds = 1 if hops == 0 else hops
        include_obj = hops > 0

        with self._lock:
            self._ensure_open()
            for _ in range(rounds):
                if not frontier:
                    break
                query_ast = _build_woql_neighbor_query(
                    repo_id=effective_repo,
                    frontier=sorted(frontier),
                    include_object_match=include_obj,
                    max_reveal_ordinal=max_reveal_ordinal,
                    scope_id=scope_id,
                )
                status, response = self._http_json("POST", woql_url, {"query": query_ast})
                bindings = response.get("bindings", []) if isinstance(response, Mapping) else []
                next_frontier: set[str] = set()
                for binding in bindings:
                    if not isinstance(binding, Mapping):
                        continue
                    item = _normalize_woql_binding(binding, default_scope_id=scope_id)
                    aid = item["assertion_id"]
                    if not aid:
                        continue
                    if (
                        max_reveal_ordinal is not None
                        and int(item.get("reveal_ordinal", 0)) > max_reveal_ordinal
                    ):
                        continue
                    if scope_id is not None and str(item.get("scope_id") or "") != scope_id:
                        continue
                    subj = item["subject_id"]
                    obj = item["object_ref"]
                    if include_obj:
                        if subj not in frontier and obj not in frontier:
                            continue
                    elif subj not in frontier:
                        continue
                    matched[aid] = item
                    if subj and subj not in discovered_entities:
                        discovered_entities.add(subj)
                        next_frontier.add(subj)
                    if obj and obj not in discovered_entities:
                        discovered_entities.add(obj)
                        next_frontier.add(obj)
                frontier = next_frontier
                _LOGGER.info(
                    "terminusdb_woql_hop repo_id=%s status=%d bindings=%d",
                    effective_repo,
                    status,
                    len(bindings),
                )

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
        """Mark the TerminusDB client closed."""
        with self._lock:
            self._closed = True

    def __enter__(self) -> TerminusDbProjectionStore:
        return self

    def __exit__(self, *args: object) -> None:
        self.close()


__all__ = ["TerminusDbProjectionStore"]
