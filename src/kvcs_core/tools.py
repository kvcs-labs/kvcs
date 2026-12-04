# SPDX-License-Identifier: Apache-2.0
"""Horizon-guarded Stage-2 read-only pull tools and compact Stage-1 resume builder."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from typing import Any

from kvcs_core.ids import canonical_json
from kvcs_core.models import BUDGET_TIERS, BudgetLimits, BudgetTier, ToolResponseMeta
from kvcs_core.projector import (
    compute_tms_impact_set,
    diff_states,
    project_state_from_conn,
)
from kvcs_core.storage import _as_backend
from kvcs_core.store import KvcsRepository

_REV_ORD_RE = re.compile(r"^(?:rev[_:]?)?(\d+)$", re.IGNORECASE)


def _estimate_tokens(byte_len: int) -> int:
    # Conservative CJK/ASCII mixed estimate (~2.5 bytes per token, min 1 when non-empty).
    if byte_len <= 0:
        return 0
    return max(1, (byte_len + 2) // 3)


def build_resume_compact(
    repo: KvcsRepository,
    *,
    scope_id: str = "scope:main",
    max_reveal_ordinal: int | None = None,
    core_min_degree: int = 1,
    max_bytes: int = 13_500,
    max_core_entities: int = 60,
    max_open_claims: int = 40,
    max_names_per_entity: int = 6,
) -> dict[str, Any]:
    """Build compact Stage-1 prompt memory scoped strictly to *scope_id* under hard caps.

    Omits relational descriptors (``demoted_descriptor == True``), keeps unresolved/contested
    claims inside *scope_id*, and emits lightweight header summaries for other scopes so
    nested scopes never flood ``scope:main`` and prompts stay <= ``max_bytes``.
    """
    state = project_state_from_conn(
        _as_backend(repo),
        profile=getattr(repo, "profile", None),
        registry=getattr(repo, "registry", None),
        rev="refs/heads/main",
        max_reveal_ordinal=max_reveal_ordinal,
    )

    degree_in_scope: dict[str, int] = {}
    degree_global: dict[str, int] = {}
    for ast in state.assertions.values():
        subj = str(ast["subject_id"])
        obj = str(ast["object_ref"])
        degree_global[subj] = degree_global.get(subj, 0) + 1
        degree_global[obj] = degree_global.get(obj, 0) + 1
        if ast["scope_id"] == scope_id:
            degree_in_scope[subj] = degree_in_scope.get(subj, 0) + 1
            degree_in_scope[obj] = degree_in_scope.get(obj, 0) + 1

    names_by_entity: dict[str, list[str]] = {}
    for nm in state.entity_names.values():
        names_by_entity.setdefault(str(nm["entity_id"]), []).append(str(nm["display_text"]))

    scored_entities: list[tuple[tuple[int, int, int, str], dict[str, Any]]] = []
    for eid, ent in state.entities.items():
        if ent["demoted_descriptor"]:
            continue
        in_scope = ent["scope_id"] == scope_id
        deg_s = degree_in_scope.get(eid, 0)
        deg_g = degree_global.get(eid, 0)
        if not (in_scope and deg_s >= core_min_degree):
            continue
        canon_id = ent.get("canonical_name_id")
        canon_text = (
            str(state.entity_names[str(canon_id)]["display_text"])
            if canon_id and str(canon_id) in state.entity_names
            else None
        )
        raw_distinct = sorted(set(names_by_entity.get(eid, [])), key=lambda s: (len(s), s))
        ordered_names: list[str] = []
        if canon_text:
            ordered_names.append(canon_text)
        for nm_txt in raw_distinct:
            if nm_txt not in ordered_names:
                ordered_names.append(nm_txt)
        capped_names = ordered_names[:max_names_per_entity]
        scored_entities.append(
            (
                (0 if in_scope else 1, -deg_s, -deg_g, eid),
                {
                    "entity_id": eid,
                    "entity_type": ent["entity_type"],
                    "scope_id": ent["scope_id"],
                    "names": capped_names,
                    "degree_scope": deg_s,
                    "degree_global": deg_g,
                    "cluster_id": state.identity_clusters.get(eid, eid),
                },
            )
        )
    scored_entities.sort(key=lambda item: item[0])
    total_e = len(scored_entities)
    active_entities = [item[1] for item in scored_entities[:max_core_entities]]

    contested_statuses = {"CLAIMED", "UNRESOLVED", "CONTRADICTED"}
    scored_claims: list[tuple[tuple[int, int, str], dict[str, Any]]] = [
        (
            (
                0 if ast["epistemic_status"] in ("CONTRADICTED", "UNRESOLVED") else 1,
                -int(ast["reveal_ordinal"]),
                str(ast["assertion_id"]),
            ),
            {
                "assertion_id": ast["assertion_id"],
                "subject_id": ast["subject_id"],
                "predicate": ast["predicate"],
                "object_ref": ast["object_ref"],
                "epistemic_status": ast["epistemic_status"],
                "reveal_ordinal": ast["reveal_ordinal"],
            },
        )
        for ast in state.assertions.values()
        if ast["scope_id"] == scope_id and ast["epistemic_status"] in contested_statuses
    ]
    scored_claims.sort(key=lambda item: item[0])
    total_c = len(scored_claims)
    open_claims = [item[1] for item in scored_claims[:max_open_claims]]

    scope_headers = [
        {
            "scope_id": sc["scope_id"],
            "scope_kind": sc["scope_kind"],
            "status": sc["status"],
            "title": sc.get("title", sc["scope_id"]),
        }
        for sc in state.scopes.values()
    ]

    result: dict[str, Any] = {
        "active_scope": scope_id,
        "max_reveal_ordinal": max_reveal_ordinal,
        "core_entities": active_entities,
        "open_claims": open_claims,
        "scope_headers": scope_headers,
        "memory_stats": {
            "total_core_entities": total_e,
            "included_core_entities": len(active_entities),
            "total_open_claims": total_c,
            "included_open_claims": len(open_claims),
            "trimmed": total_e > len(active_entities) or total_c > len(open_claims),
        },
    }

    def _encoded_size(payload: dict[str, Any]) -> int:
        return len(json.dumps(payload, ensure_ascii=False).encode("utf-8"))

    while _encoded_size(result) > max_bytes:
        if result["open_claims"]:
            result["open_claims"].pop()
        elif result["core_entities"]:
            result["core_entities"].pop()
        else:
            break
        result["memory_stats"]["included_open_claims"] = len(result["open_claims"])
        result["memory_stats"]["included_core_entities"] = len(result["core_entities"])
        result["memory_stats"]["trimmed"] = True

    return result


@dataclass
class KvcsToolSession:
    """Orchestrator-guarded Stage-2 read-only query session with strict byte & call caps."""

    repo: KvcsRepository
    max_reveal_ordinal: int
    max_char_end: int | None = None
    tier: BudgetTier = BudgetTier.NORMAL
    calls_used: int = 0
    bytes_used: int = 0
    estimated_tokens_used: int = 0
    _limits: BudgetLimits = field(init=False)

    def __post_init__(self) -> None:
        self._limits = BUDGET_TIERS[self.tier]

    @property
    def limits(self) -> BudgetLimits:
        """Return immutable Orchestrator-assigned limits (cannot be escalated by Stage-2)."""
        return self._limits

    @property
    def remaining_calls(self) -> int:
        return max(0, self._limits.max_calls - self.calls_used)

    @property
    def remaining_bytes(self) -> int:
        return max(0, self._limits.max_bytes - self.bytes_used)

    def _finish_call(
        self,
        *,
        tool_name: str,
        candidate_items: list[dict[str, Any]],
        extra: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        if self.calls_used >= self._limits.max_calls or self.remaining_bytes <= 0:
            meta = ToolResponseMeta(
                truncated=True,
                has_more=bool(candidate_items),
                remaining_calls=0,
                remaining_bytes=self.remaining_bytes,
                estimated_tokens=0,
            )
            return {
                "ok": False,
                "tool": tool_name,
                "budget_exhausted": True,
                "recommended_action": "EMIT_UNRESOLVED",
                "items": [],
                "meta": meta.to_dict(),
                **(extra or {}),
            }

        self.calls_used += 1
        rem_calls = self.remaining_calls
        rem_bytes = self.remaining_bytes

        accepted: list[dict[str, Any]] = []
        truncated = False
        overhead = len(
            canonical_json({"tool": tool_name, "items": [], **(extra or {})}).encode("utf-8")
        )
        running_bytes = overhead
        for item in candidate_items:
            item_bytes = len(canonical_json(item).encode("utf-8")) + (1 if accepted else 0)
            if running_bytes + item_bytes > rem_bytes:
                truncated = True
                break
            accepted.append(item)
            running_bytes += item_bytes

        payload_bytes = min(rem_bytes, running_bytes)
        self.bytes_used += payload_bytes
        est_tokens = _estimate_tokens(payload_bytes)
        self.estimated_tokens_used += est_tokens

        meta = ToolResponseMeta(
            truncated=truncated,
            has_more=truncated and len(accepted) < len(candidate_items),
            remaining_calls=rem_calls,
            remaining_bytes=self.remaining_bytes,
            estimated_tokens=est_tokens,
        )
        return {
            "ok": True,
            "tool": tool_name,
            "budget_exhausted": False,
            "items": accepted,
            "meta": meta.to_dict(),
            **(extra or {}),
        }

    def kvcs_grep(
        self,
        query: str,
        *,
        scope_id: str | None = None,
        limit: int = 25,
    ) -> dict[str, Any]:
        """Horizon-locked keyword search across entities, names, mentions, and assertions."""
        q = query.strip().lower()
        backend = _as_backend(self.repo)
        state = project_state_from_conn(
            backend,
            profile=getattr(self.repo, "profile", None),
            registry=getattr(self.repo, "registry", None),
            rev="refs/heads/main",
            max_reveal_ordinal=self.max_reveal_ordinal,
            max_char_end=self.max_char_end,
            scope_filter=scope_id,
        )
        matches: list[dict[str, Any]] = []
        for nm in state.entity_names.values():
            if q in str(nm["display_text"]).lower():
                matches.append(
                    {
                        "hit_kind": "entity_name",
                        "entity_id": nm["entity_id"],
                        "text": nm["display_text"],
                        "scope_id": nm["scope_id"],
                        "reveal_ordinal": nm["first_reveal"],
                    }
                )
        for mnt in state.mentions.values():
            if q in str(mnt["surface"]).lower():
                binding = state.mention_bindings.get(mnt["mention_id"], {})
                matches.append(
                    {
                        "hit_kind": "mention",
                        "mention_id": mnt["mention_id"],
                        "entity_id": binding.get("entity_id"),
                        "text": mnt["surface"],
                        "scope_id": mnt["scope_id"],
                        "reveal_ordinal": mnt["reveal_ordinal"],
                    }
                )
        for ast in state.assertions.values():
            quote = str((ast.get("evidence") or {}).get("quote") or "")
            blob = f"{ast['subject_id']} {ast['predicate']} {ast['object_ref']} {quote}".lower()
            if q in blob:
                item: dict[str, Any] = {
                    "hit_kind": "assertion",
                    "assertion_id": ast["assertion_id"],
                    "subject_id": ast["subject_id"],
                    "predicate": ast["predicate"],
                    "object_ref": ast["object_ref"],
                    "epistemic_status": ast["epistemic_status"],
                    "scope_id": ast["scope_id"],
                    "reveal_ordinal": ast["reveal_ordinal"],
                }
                if quote:
                    item["quote_snippet"] = quote[:160]
                matches.append(item)
        return self._finish_call(
            tool_name="kvcs_grep",
            candidate_items=matches[:limit],
            extra={"query": query, "horizon": self.max_reveal_ordinal},
        )

    def kvcs_log(
        self,
        *,
        entity_id: str | None = None,
        scope_id: str | None = None,
        limit: int = 25,
    ) -> dict[str, Any]:
        """Return causal commit history locked within the active reveal horizon."""
        commits = self.repo.list_commits(
            rev="refs/heads/main",
            max_reveal_ordinal=self.max_reveal_ordinal,
            scope_id=scope_id,
        )
        items: list[dict[str, Any]] = []
        for c in reversed(commits):
            if (
                self.max_char_end is not None
                and c.reveal_ordinal == self.max_reveal_ordinal
                and c.reveal_char_end is not None
                and c.reveal_char_end > self.max_char_end
            ):
                continue
            if entity_id is not None:
                op_rows = _as_backend(self.repo).list_commit_ops(commit_id=c.commit_id)
                hit = any(
                    str(r["target_id"]) == entity_id or entity_id in canonical_json(r["payload"])
                    for r in op_rows
                )
                if not hit:
                    continue
            items.append(
                {
                    "commit_id": c.commit_id,
                    "reveal_ordinal": c.reveal_ordinal,
                    "primary_scope_id": c.primary_scope_id,
                    "stage": str(c.stage),
                    "message": c.message,
                    "op_count": c.op_count,
                }
            )
            if len(items) >= limit:
                break
        return self._finish_call(
            tool_name="kvcs_log",
            candidate_items=items,
            extra={
                "entity_id": entity_id,
                "scope_id": scope_id,
                "horizon": self.max_reveal_ordinal,
            },
        )

    def kvcs_blame(self, object_id: str, *, limit: int = 20) -> dict[str, Any]:
        """Trace introducing/modifying commits, spans, and TMS impacts for *object_id*."""
        backend = _as_backend(self.repo)
        matched_rows: list[tuple[int, int, dict[str, Any], dict[str, Any]]] = []
        commit_cache: dict[str, dict[str, Any] | None] = {}
        for row in backend.list_commit_ops():
            if str(row["target_id"]) != object_id and object_id not in canonical_json(
                row["payload"]
            ):
                continue
            cid = str(row["commit_id"])
            if cid not in commit_cache:
                commit_cache[cid] = backend.get_commit_dict(cid)
            c_dict = commit_cache[cid]
            if c_dict is None:
                continue
            r_ord = int(c_dict["reveal_ordinal"])
            if r_ord > self.max_reveal_ordinal:
                continue
            matched_rows.append((r_ord, int(row["op_order"]), row, c_dict))

        matched_rows.sort(key=lambda item: (item[0], item[1]))
        items: list[dict[str, Any]] = []
        for r_ord, _op_ord, row, c_dict in matched_rows:
            ev = row["evidence"]
            ev_char_end = int(ev["char_end"]) if ev.get("char_end") is not None else 0
            if (
                self.max_char_end is not None
                and r_ord == self.max_reveal_ordinal
                and ev_char_end > self.max_char_end
            ):
                continue
            compact_ev: dict[str, Any] = {}
            for k in ("doc_id", "block_id", "spine_index", "char_start", "char_end"):
                if k in ev:
                    compact_ev[k] = ev[k]
            if ev.get("quote"):
                compact_ev["quote"] = str(ev["quote"])[:80]
            items.append(
                {
                    "op_id": str(row["op_id"]),
                    "commit_id": str(c_dict["commit_id"]),
                    "reveal_ordinal": r_ord,
                    "op_kind": str(row["op_kind"]),
                    "scope_id": str(row["scope_id"]),
                    "target_id": str(row["target_id"]),
                    "evidence": compact_ev,
                }
            )
        if object_id.startswith("ent_"):
            state_h = project_state_from_conn(
                backend,
                profile=getattr(self.repo, "profile", None),
                registry=getattr(self.repo, "registry", None),
                rev="refs/heads/main",
                max_reveal_ordinal=self.max_reveal_ordinal,
                max_char_end=self.max_char_end,
            )
            rel_premises: list[tuple[str, str]] = [
                ("mention", mid)
                for mid, b in state_h.mention_bindings.items()
                if b.get("entity_id") == object_id
            ] + [
                ("assertion", aid)
                for aid, ast in state_h.assertions.items()
                if str(ast.get("subject_id")) == object_id
                or str(ast.get("object_ref")) == object_id
            ]
            impacted_op_ids: set[str] = set()
            affected_assertions: set[str] = set()
            affected_entities: set[str] = set()
            for p_kind, p_id in rel_premises:
                sub = compute_tms_impact_set(
                    backend,
                    premise_kind=p_kind,
                    premise_id=p_id,
                    max_reveal_ordinal=self.max_reveal_ordinal,
                )
                impacted_op_ids.update(str(oid) for oid in sub["impacted_op_ids"])
                affected_assertions.update(sub["affected_assertion_ids"])
                affected_entities.update(sub["affected_entity_ids"])
            tms_impact: dict[str, Any] = {
                "root_premise": {"premise_kind": "entity", "premise_id": object_id},
                "max_reveal_ordinal": self.max_reveal_ordinal,
                "impacted_op_count": len(impacted_op_ids),
                "affected_assertion_ids": sorted(affected_assertions)[:25],
                "affected_entity_ids": sorted(affected_entities)[:25],
            }
        else:
            tms_kind = "mention" if object_id.startswith("mnt_") else "assertion"
            raw_tms = compute_tms_impact_set(
                backend,
                premise_kind=tms_kind,
                premise_id=object_id,
                max_reveal_ordinal=self.max_reveal_ordinal,
            )
            tms_impact = {
                "root_premise": raw_tms["root_premise"],
                "max_reveal_ordinal": raw_tms["max_reveal_ordinal"],
                "impacted_op_count": len(raw_tms["impacted_op_ids"]),
                "affected_assertion_ids": list(raw_tms["affected_assertion_ids"])[:25],
                "affected_entity_ids": list(raw_tms["affected_entity_ids"])[:25],
            }
        return self._finish_call(
            tool_name="kvcs_blame",
            candidate_items=items[:limit],
            extra={"object_id": object_id, "tms_impact": tms_impact},
        )

    def kvcs_diff(
        self,
        a: str,
        b: str,
        *,
        mode: str = "scope",
    ) -> dict[str, Any]:
        """Compare two Narrative Scopes or two revisions inside the current spoiler horizon."""
        backend = _as_backend(self.repo)
        if mode == "scope":
            state_a = project_state_from_conn(
                backend,
                profile=getattr(self.repo, "profile", None),
                registry=getattr(self.repo, "registry", None),
                rev="refs/heads/main",
                max_reveal_ordinal=self.max_reveal_ordinal,
                max_char_end=self.max_char_end,
                scope_filter=a,
            )
            state_b = project_state_from_conn(
                backend,
                profile=getattr(self.repo, "profile", None),
                registry=getattr(self.repo, "registry", None),
                rev="refs/heads/main",
                max_reveal_ordinal=self.max_reveal_ordinal,
                max_char_end=self.max_char_end,
                scope_filter=b,
            )
        elif mode == "rev":

            def _project_rev_arg(spec: str) -> Any:
                match = _REV_ORD_RE.fullmatch(spec.strip())
                if match:
                    ord_val = int(match.group(1))
                    if self.max_reveal_ordinal is not None and ord_val > self.max_reveal_ordinal:
                        raise ValueError(
                            f"Requested reveal ordinal {ord_val} exceeds horizon "
                            f"{self.max_reveal_ordinal}"
                        )
                    return project_state_from_conn(
                        backend,
                        profile=getattr(self.repo, "profile", None),
                        registry=getattr(self.repo, "registry", None),
                        rev="refs/heads/main",
                        max_reveal_ordinal=ord_val,
                        max_char_end=self.max_char_end,
                    )
                return project_state_from_conn(
                    backend,
                    profile=getattr(self.repo, "profile", None),
                    registry=getattr(self.repo, "registry", None),
                    rev=spec,
                    max_reveal_ordinal=self.max_reveal_ordinal,
                    max_char_end=self.max_char_end,
                )

            state_a = _project_rev_arg(a)
            state_b = _project_rev_arg(b)
        else:
            raise ValueError(f"Unsupported diff mode: {mode}")

        diff = diff_states(state_a, state_b).to_dict()
        return self._finish_call(
            tool_name="kvcs_diff",
            candidate_items=[diff],
            extra={"mode": mode, "a": a, "b": b, "horizon": self.max_reveal_ordinal},
        )
