# SPDX-License-Identifier: Apache-2.0
"""Federated multi-repository URI routing, partial projection, and cross-repo TMS tracing."""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import quote, unquote

from kvcs_core.projector import (
    ProjectedState,
    compute_tms_impact_set,
    project_local_state,
    project_state,
)
from kvcs_core.store import KvcsRepository


@dataclass(frozen=True, slots=True)
class KvcsUri:
    """Parsed immutable KVCS federated resource URI."""

    repo_id: str
    rev: str
    target_kind: str
    target_id: str

    def format(self) -> str:
        """Render canonical ``kvcs://`` URI string."""
        return format_kvcs_uri(
            self.repo_id,
            self.target_kind,
            self.target_id,
            rev=None if self.rev == "refs/heads/main" else self.rev,
        )


def format_kvcs_uri(
    repo_id: str,
    target_kind: str,
    target_id: str,
    *,
    rev: str | None = None,
) -> str:
    """Format an immutable cross-repository KVCS resource URI."""
    rid = repo_id.strip()
    kind = target_kind.strip()
    tid = target_id.strip()
    if not rid or not kind or not tid:
        raise ValueError("repo_id, target_kind, and target_id must be non-empty")
    authority = (
        f"{rid}@{quote(rev.strip(), safe='-._~:')}"
        if rev and rev.strip() != "refs/heads/main"
        else rid
    )
    return f"kvcs://{authority}/{kind}/{tid}"


def parse_kvcs_uri(uri: str | KvcsUri) -> KvcsUri:
    """Parse ``kvcs://<repo_id>[@<rev>]/<target_kind>/<target_id>``."""
    if isinstance(uri, KvcsUri):
        return uri
    raw = str(uri).strip()
    if not raw.startswith("kvcs://"):
        raise ValueError(f"Expected kvcs:// URI, got: {uri!r}")
    rest = raw[len("kvcs://") :]
    parts = rest.split("/", 2)
    if len(parts) != 3:
        raise ValueError(f"Malformed kvcs:// URI (expected repo/kind/id): {uri!r}")
    authority, target_kind, target_id = parts
    if "@" in authority:
        repo_id, raw_rev = authority.split("@", 1)
        rev = unquote(raw_rev).strip() or "refs/heads/main"
    else:
        repo_id, rev = authority, "refs/heads/main"
    repo_id = repo_id.strip()
    target_kind = target_kind.strip()
    target_id = target_id.strip()
    if not repo_id or not target_kind or not target_id:
        raise ValueError(f"Incomplete kvcs:// URI components: {uri!r}")
    return KvcsUri(repo_id=repo_id, rev=rev, target_kind=target_kind, target_id=target_id)


def _lookup_target(
    repo: KvcsRepository,
    parsed: KvcsUri,
    state: ProjectedState,
) -> dict[str, Any] | None:
    kind = parsed.target_kind
    tid = parsed.target_id
    if kind == "entity":
        rec = state.entities.get(tid)
        return dict(rec) if rec is not None else None
    if kind == "assertion":
        rec = state.assertions.get(tid)
        return dict(rec) if rec is not None else None
    if kind in ("doc", "document"):
        rec = state.documents.get(tid)
        if rec is not None:
            return dict(rec)
        vrec = state.document_version_index.get(tid)
        return dict(vrec) if vrec is not None else None
    if kind == "scope":
        rec = state.scopes.get(tid)
        return dict(rec) if rec is not None else None
    if kind == "commit":
        try:
            return repo.get_commit(tid).to_dict()
        except ValueError:
            return None
    return None


class FederatedWorkspace:
    """Thin cross-repository router for URI lookup, projection, and federated TMS."""

    def __init__(self, repos: Mapping[str, KvcsRepository] | None = None) -> None:
        self._repos: dict[str, KvcsRepository] = {}
        self._owned_repos: set[str] = set()
        if repos is not None:
            for repo_id, repo in repos.items():
                self.register_repo(repo_id, repo)

    @property
    def repos(self) -> dict[str, KvcsRepository]:
        """Return shallow mapping of registered repository IDs to instances."""
        return dict(self._repos)

    def register_repo(
        self,
        repo_id: str,
        repo: KvcsRepository,
        *,
        own: bool = False,
    ) -> None:
        """Register an open ``KvcsRepository`` under a logical federated *repo_id*."""
        rid = repo_id.strip()
        if not rid:
            raise ValueError("repo_id must be non-empty")
        self._repos[rid] = repo
        if own:
            self._owned_repos.add(rid)
        else:
            self._owned_repos.discard(rid)

    @classmethod
    def from_config(cls, config: Mapping[str, str | Path]) -> FederatedWorkspace:
        """Construct a federated workspace from a ``repo_id -> db_path`` mapping."""
        ws = cls()
        try:
            for repo_id, path in sorted(config.items()):
                ws.register_repo(repo_id, KvcsRepository.open(path), own=True)
        except Exception:
            ws.close()
            raise
        return ws

    def close(self) -> None:
        """Close repositories opened by ``from_config``."""
        for rid in sorted(self._owned_repos):
            repo = self._repos.get(rid)
            if repo is not None:
                repo.close()
        self._owned_repos.clear()

    def _require_repo(self, repo_id: str) -> KvcsRepository:
        repo = self._repos.get(repo_id)
        if repo is None:
            raise KeyError(f"Unknown federated repository: {repo_id!r}")
        return repo

    def resolve_uri(
        self,
        uri: str | KvcsUri,
        *,
        max_reveal_ordinal: int | None = None,
        max_char_end: int | None = None,
        as_of: str | None = None,
    ) -> dict[str, Any]:
        """Resolve a single ``kvcs://`` URI against its owning repository."""
        parsed = parse_kvcs_uri(uri)
        repo = self._require_repo(parsed.repo_id)
        if parsed.target_kind == "entity":
            state = project_local_state(
                repo,
                entity_ids=(parsed.target_id,),
                rev=parsed.rev,
                max_reveal_ordinal=max_reveal_ordinal,
                max_char_end=max_char_end,
                as_of=as_of,
            )
        elif parsed.target_kind == "assertion":
            state = project_local_state(
                repo,
                assertion_ids=(parsed.target_id,),
                rev=parsed.rev,
                max_reveal_ordinal=max_reveal_ordinal,
                max_char_end=max_char_end,
                as_of=as_of,
            )
        elif parsed.target_kind in ("doc", "document"):
            state = project_local_state(
                repo,
                doc_ids=(parsed.target_id,),
                rev=parsed.rev,
                max_reveal_ordinal=max_reveal_ordinal,
                max_char_end=max_char_end,
                as_of=as_of,
            )
        else:
            state = project_state(
                repo,
                rev=parsed.rev,
                max_reveal_ordinal=max_reveal_ordinal,
                max_char_end=max_char_end,
                as_of=as_of,
            )
        record = _lookup_target(repo, parsed, state)
        return {
            "uri": parsed.format(),
            "repo_id": parsed.repo_id,
            "rev": parsed.rev,
            "target_kind": parsed.target_kind,
            "target_id": parsed.target_id,
            "found": record is not None,
            "record": record,
        }

    def project_federated(
        self,
        target_uris: Sequence[str | KvcsUri] | None = None,
        *,
        rev_overrides: Mapping[str, str] | None = None,
        max_reveal_ordinal: int | None = None,
        max_char_end: int | None = None,
        as_of: str | None = None,
    ) -> dict[str, Any]:
        """Project state across registered repositories or targeted ``kvcs://`` URIs."""
        revs = dict(rev_overrides or {})
        entities_out: dict[str, dict[str, Any]] = {}
        assertions_out: dict[str, dict[str, Any]] = {}
        documents_out: dict[str, dict[str, Any]] = {}
        resolved_targets: dict[str, dict[str, Any]] = {}
        repo_summaries: dict[str, dict[str, Any]] = {}

        if target_uris is not None:
            parsed_list = [parse_kvcs_uri(u) for u in target_uris]
            grouped: dict[tuple[str, str], list[KvcsUri]] = defaultdict(list)
            for item in parsed_list:
                self._require_repo(item.repo_id)
                eff_rev = revs.get(item.repo_id, item.rev)
                grouped[(item.repo_id, eff_rev)].append(item)

            for (repo_id, rev), group in sorted(grouped.items()):
                repo = self._require_repo(repo_id)
                ent_ids = [g.target_id for g in group if g.target_kind == "entity"]
                asrt_ids = [g.target_id for g in group if g.target_kind == "assertion"]
                doc_ids = [g.target_id for g in group if g.target_kind in ("doc", "document")]
                need_full = any(
                    g.target_kind not in ("entity", "assertion", "doc", "document", "commit")
                    for g in group
                )
                if need_full:
                    state = project_state(
                        repo,
                        rev=rev,
                        max_reveal_ordinal=max_reveal_ordinal,
                        max_char_end=max_char_end,
                        as_of=as_of,
                    )
                else:
                    state = project_local_state(
                        repo,
                        entity_ids=ent_ids,
                        assertion_ids=asrt_ids,
                        doc_ids=doc_ids,
                        rev=rev,
                        max_reveal_ordinal=max_reveal_ordinal,
                        max_char_end=max_char_end,
                        as_of=as_of,
                    )
                self._merge_state_records(
                    repo_id=repo_id,
                    rev=rev,
                    state=state,
                    entities_out=entities_out,
                    assertions_out=assertions_out,
                    documents_out=documents_out,
                )
                repo_summaries[repo_id] = {
                    "rev": rev,
                    "state_hash": state.state_hash(),
                    "entity_count": len(state.entities),
                    "assertion_count": len(state.assertions),
                    "document_count": len(state.documents),
                }
                for item in group:
                    rec = _lookup_target(repo, item, state)
                    resolved_targets[item.format()] = {
                        "uri": item.format(),
                        "repo_id": repo_id,
                        "rev": rev,
                        "target_kind": item.target_kind,
                        "target_id": item.target_id,
                        "found": rec is not None,
                        "record": rec,
                    }
        else:
            for repo_id, repo in sorted(self._repos.items()):
                rev = revs.get(repo_id, "refs/heads/main")
                state = project_state(
                    repo,
                    rev=rev,
                    max_reveal_ordinal=max_reveal_ordinal,
                    max_char_end=max_char_end,
                    as_of=as_of,
                )
                self._merge_state_records(
                    repo_id=repo_id,
                    rev=rev,
                    state=state,
                    entities_out=entities_out,
                    assertions_out=assertions_out,
                    documents_out=documents_out,
                )
                repo_summaries[repo_id] = {
                    "rev": rev,
                    "state_hash": state.state_hash(),
                    "entity_count": len(state.entities),
                    "assertion_count": len(state.assertions),
                    "document_count": len(state.documents),
                }

        return {
            "repos": repo_summaries,
            "resolved_targets": resolved_targets,
            "entities": entities_out,
            "assertions": assertions_out,
            "documents": documents_out,
        }

    @staticmethod
    def _merge_state_records(
        *,
        repo_id: str,
        rev: str,
        state: ProjectedState,
        entities_out: dict[str, dict[str, Any]],
        assertions_out: dict[str, dict[str, Any]],
        documents_out: dict[str, dict[str, Any]],
    ) -> None:
        rev_arg = None if rev == "refs/heads/main" else rev
        for eid, ent in sorted(state.entities.items()):
            uri = format_kvcs_uri(repo_id, "entity", eid, rev=rev_arg)
            entities_out[uri] = {**ent, "repo_id": repo_id, "kvcs_uri": uri}
        for aid, ast in sorted(state.assertions.items()):
            uri = format_kvcs_uri(repo_id, "assertion", aid, rev=rev_arg)
            assertions_out[uri] = {**ast, "repo_id": repo_id, "kvcs_uri": uri}
        for did, doc in sorted(state.documents.items()):
            uri = format_kvcs_uri(repo_id, "doc", did, rev=rev_arg)
            documents_out[uri] = {**doc, "repo_id": repo_id, "kvcs_uri": uri}

    def trace_federated_tms(
        self,
        source_uris: Sequence[str | KvcsUri],
        *,
        rev_overrides: Mapping[str, str] | None = None,
        hard_relations: tuple[str, ...] = ("depends_on",),
        policy: str = "tiered",
        as_of: str | None = None,
    ) -> dict[str, Any]:
        """Trace intra-repository and cross-repository ``kvcs://`` TMS impact propagation."""
        revs = dict(rev_overrides or {})
        seed_premises: dict[str, set[tuple[str, str]]] = defaultdict(set)
        processed_premises: dict[str, set[tuple[str, str]]] = defaultdict(set)
        direct_assertions: dict[str, dict[str, str]] = defaultdict(dict)
        impacted_external_uris: set[str] = set()

        def _mark_uri(uri_repo: str, kind: str, tid: str, rev_val: str) -> None:
            rev_arg = None if rev_val == "refs/heads/main" else rev_val
            impacted_external_uris.add(format_kvcs_uri(uri_repo, kind, tid, rev=rev_arg))
            impacted_external_uris.add(format_kvcs_uri(uri_repo, kind, tid))

        for raw in source_uris:
            parsed = parse_kvcs_uri(raw)
            self._require_repo(parsed.repo_id)
            eff_rev = revs.get(parsed.repo_id, parsed.rev)
            _mark_uri(parsed.repo_id, parsed.target_kind, parsed.target_id, eff_rev)
            kind = parsed.target_kind.lower()
            if kind == "assertion":
                seed_premises[parsed.repo_id].add(("assertion", parsed.target_id))
            elif kind in ("doc", "document"):
                repo = self._require_repo(parsed.repo_id)
                seed_premises[parsed.repo_id].add(("document_version", parsed.target_id))
                state = project_local_state(repo, doc_ids=(parsed.target_id,), rev=eff_rev)
                for vkey, vinfo in state.document_version_index.items():
                    if str(vinfo.get("doc_id")) == parsed.target_id:
                        seed_premises[parsed.repo_id].add(("document_version", vkey))
                        _mark_uri(parsed.repo_id, "doc", vkey, eff_rev)
            elif kind == "entity":
                seed_premises[parsed.repo_id].add(("identity_link", parsed.target_id))
            else:
                seed_premises[parsed.repo_id].add((kind, parsed.target_id))

        repo_impacts: dict[str, dict[str, Any]] = {}
        repo_tier_maps: dict[str, dict[str, dict[str, Any]]] = defaultdict(dict)
        cross_repo_edges: list[dict[str, str]] = []
        seen_edges: set[tuple[str, str, str, str]] = set()
        repo_states: dict[str, ProjectedState] = {}
        pending_repos = sorted(seed_premises)

        while pending_repos:
            next_pending: set[str] = set()
            for repo_id in pending_repos:
                repo = self._require_repo(repo_id)
                rev = revs.get(repo_id, "refs/heads/main")
                repo_state = repo_states.get(repo_id)
                if repo_state is None:
                    repo_state = project_state(repo, rev=rev, as_of=as_of)
                    repo_states[repo_id] = repo_state

                new_seeds = sorted(seed_premises[repo_id] - processed_premises[repo_id])
                if repo_id not in repo_impacts:
                    repo_impacts[repo_id] = {
                        "rev": rev,
                        "as_of": as_of,
                        "policy": policy,
                        "affected_assertion_ids": [],
                        "invalidated_assertion_ids": [],
                        "needs_review_assertion_ids": [],
                        "review_items": [],
                    }

                tier_map = repo_tier_maps[repo_id]
                for aid, severity in direct_assertions[repo_id].items():
                    prev = tier_map.get(aid)
                    if prev is None or (
                        prev["severity"] != "INVALIDATED" and severity == "INVALIDATED"
                    ):
                        tier_map[aid] = {
                            "assertion_id": aid,
                            "severity": severity,
                            "relations": ["cross_repo_object_ref"],
                            "depth": 1,
                        }
                    _mark_uri(repo_id, "assertion", aid, rev)

                for pkind, pid in new_seeds:
                    processed_premises[repo_id].add((pkind, pid))
                    impact = compute_tms_impact_set(
                        repo,
                        premise_kind=pkind,
                        premise_id=pid,
                        rev=rev,
                        as_of=as_of,
                        hard_relations=hard_relations,
                        policy=policy,
                    )
                    for item in impact["review_items"]:
                        aid = str(item["assertion_id"])
                        prev = tier_map.get(aid)
                        if prev is None or (
                            prev["severity"] != "INVALIDATED" and item["severity"] == "INVALIDATED"
                        ):
                            tier_map[aid] = dict(item)
                        _mark_uri(repo_id, "assertion", aid, rev)

                affected = sorted(tier_map)
                repo_impacts[repo_id]["affected_assertion_ids"] = affected
                repo_impacts[repo_id]["invalidated_assertion_ids"] = sorted(
                    aid for aid, info in tier_map.items() if info["severity"] == "INVALIDATED"
                )
                repo_impacts[repo_id]["needs_review_assertion_ids"] = sorted(
                    aid for aid, info in tier_map.items() if info["severity"] == "NEEDS_REVIEW"
                )
                repo_impacts[repo_id]["review_items"] = [tier_map[aid] for aid in affected]

            # Propagate impacted URIs into downstream repositories via object_ref or justifications.
            for other_id, other_repo in sorted(self._repos.items()):
                other_rev = revs.get(other_id, "refs/heads/main")
                other_state = repo_states.get(other_id)
                if other_state is None:
                    other_state = project_state(other_repo, rev=other_rev, as_of=as_of)
                    repo_states[other_id] = other_state
                for aid, ast in sorted(other_state.assertions.items()):
                    obj_ref = str(ast.get("object_ref") or "")
                    if obj_ref in impacted_external_uris:
                        seed = ("assertion", aid)
                        if seed not in processed_premises[other_id]:
                            seed_premises[other_id].add(seed)
                            sev = "NEEDS_REVIEW" if policy == "review_only" else "INVALIDATED"
                            direct_assertions[other_id].setdefault(aid, sev)
                            edge = (obj_ref, other_id, aid, "object_ref")
                            if edge not in seen_edges:
                                seen_edges.add(edge)
                                cross_repo_edges.append(
                                    {
                                        "source_uri": obj_ref,
                                        "target_repo_id": other_id,
                                        "target_assertion_id": aid,
                                        "via": "object_ref",
                                    }
                                )
                            next_pending.add(other_id)

                op_to_target: dict[str, str] = {}
                for row in other_repo.conn.execute(
                    "SELECT op_id, target_id, op_kind FROM commit_ops"
                ).fetchall():
                    if str(row["op_kind"]) in ("add_assertion", "correct_commit"):
                        op_to_target[str(row["op_id"])] = str(row["target_id"])

                jrows = other_repo.conn.execute(
                    "SELECT derived_op_id, premise_kind, premise_id, relation FROM justifications"
                ).fetchall()
                for jrow in jrows:
                    pid = str(jrow["premise_id"])
                    if pid not in impacted_external_uris:
                        continue
                    seed = (str(jrow["premise_kind"]), pid)
                    if (
                        seed not in processed_premises[other_id]
                        and seed not in seed_premises[other_id]
                    ):
                        seed_premises[other_id].add(seed)
                        derived_target = op_to_target.get(str(jrow["derived_op_id"]))
                        target_aid = (
                            derived_target
                            if derived_target and derived_target in other_state.assertions
                            else ""
                        )
                        edge = (pid, other_id, target_aid, f"justification:{jrow['relation']}")
                        if edge not in seen_edges:
                            seen_edges.add(edge)
                            cross_repo_edges.append(
                                {
                                    "source_uri": pid,
                                    "target_repo_id": other_id,
                                    "target_assertion_id": target_aid,
                                    "via": f"justification:{jrow['relation']}",
                                }
                            )
                        next_pending.add(other_id)

            pending_repos = sorted(next_pending)

        invalidated_uris: list[str] = []
        needs_review_uris: list[str] = []
        affected_uris: list[str] = []
        for repo_id, impact in sorted(repo_impacts.items()):
            rev = revs.get(repo_id, "refs/heads/main")
            rev_arg = None if rev == "refs/heads/main" else rev
            for aid in impact["invalidated_assertion_ids"]:
                invalidated_uris.append(format_kvcs_uri(repo_id, "assertion", aid, rev=rev_arg))
            for aid in impact["needs_review_assertion_ids"]:
                needs_review_uris.append(format_kvcs_uri(repo_id, "assertion", aid, rev=rev_arg))
            for aid in impact["affected_assertion_ids"]:
                affected_uris.append(format_kvcs_uri(repo_id, "assertion", aid, rev=rev_arg))

        return {
            "source_uris": [parse_kvcs_uri(u).format() for u in source_uris],
            "policy": policy,
            "by_repo": repo_impacts,
            "cross_repo_edges": cross_repo_edges,
            "invalidated_uris": sorted(set(invalidated_uris)),
            "needs_review_uris": sorted(set(needs_review_uris)),
            "affected_uris": sorted(set(affected_uris)),
        }
