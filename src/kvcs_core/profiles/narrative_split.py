# SPDX-License-Identifier: Apache-2.0
"""Legacy narrative SPLIT_ENTITY propagation policy.

This module contains the narrative heuristics that used to live in the kernel projector:
vital-state migration, name matching, quote proximity, and reveal-ordinal grouping. It is a
compatibility profile, not part of the domain-agnostic default.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from kvcs_core.spans import span_parts


def apply_narrative_split(
    *,
    state: Any,
    source_id: str,
    new_id: str,
    scope_id: str,
    reassigned: set[str],
    payload: Mapping[str, Any],
    reveal_ordinal: int,
    commit_id: str,
) -> None:
    """Apply the legacy narrative split propagation to a projected state.

    Args:
        state: Mutable projected state.
        source_id: Entity being split.
        new_id: New entity created by the split.
        scope_id: Scope of the split operation.
        reassigned: Mention IDs explicitly reassigned to ``new_id``.
        payload: SPLIT_ENTITY payload.
        reveal_ordinal: Reveal ordinal of the split commit.
        commit_id: Commit ID of the split.
    """
    source_id = str(payload["source_entity_id"])
    new_id = str(payload["new_entity_id"])
    reassigned = set(str(mid) for mid in payload["reassigned_mention_ids"])
    if new_id not in state.entities:
        src_ent = state.entities.get(source_id, {})
        state.entities[new_id] = {
            "entity_id": new_id,
            "entity_type": payload.get("new_entity_type") or src_ent.get("entity_type", "ENTITY"),
            "scope_id": scope_id,
            "canonical_name_id": payload.get("new_canonical_name_id"),
            "demoted_descriptor": False,
            "introduced_commit_id": commit_id,
            "first_reveal": reveal_ordinal,
            "split_from_entity_id": source_id,
        }
    for mid in sorted(reassigned):
        state.mention_bindings[mid] = {
            "mention_id": mid,
            "entity_id": new_id,
            "binding_status": "rebound",
            "commit_id": commit_id,
            "reveal_ordinal": reveal_ordinal,
        }
    migrated_set: set[str] = {
        str(n).strip() for n in payload.get("migrated_names", []) if str(n).strip()
    }
    for mid in reassigned:
        m_rec = state.mentions.get(mid)
        if m_rec and m_rec.get("surface"):
            migrated_set.add(str(m_rec["surface"]).strip())
    migrated_sorted = sorted(migrated_set, key=len, reverse=True)
    src_canon_nid = state.entities.get(source_id, {}).get("canonical_name_id")
    source_remaining_names = {
        str(nm.get("display_text") or "").strip()
        for nid, nm in state.entity_names.items()
        if nm.get("entity_id") == source_id
        and str(nm.get("display_text") or "").strip()
        and (nid == src_canon_nid or str(nm.get("display_text") or "").strip() not in migrated_set)
    }
    reassigned_ordinals: set[int] = {
        int(state.mentions[mid].get("reveal_ordinal", -1))
        for mid in reassigned
        if mid in state.mentions
    }
    reassigned_spans: list[tuple[str, str, int, int]] = []
    for mid in reassigned:
        m_rec = state.mentions.get(mid)
        sp = m_rec.get("source_span") if isinstance(m_rec, dict) else None
        parts = span_parts(sp)
        if parts is not None:
            reassigned_spans.append(parts)

    def _ev_near_reassigned(ev_obj: Any, max_gap: int = 150) -> bool:
        parts = span_parts(ev_obj)
        if parts is None or not reassigned_spans:
            return False
        ev_doc, ev_block, ev_cs, ev_ce = parts
        return any(
            ev_doc == sp_doc
            and ev_block == sp_block
            and max(ev_cs, sp_cs) <= min(ev_ce, sp_ce) + max_gap
            for sp_doc, sp_block, sp_cs, sp_ce in reassigned_spans
        )

    disjoint_migrated = [m for m in migrated_sorted if m not in source_remaining_names]
    for assertion in state.assertions.values():
        mids = set(assertion.get("mention_ids", []))
        matched = bool(mids & reassigned)
        if not matched and (
            assertion.get("subject_id") == source_id or assertion.get("object_ref") == source_id
        ):
            quote = str((assertion.get("evidence") or {}).get("quote") or "")
            if disjoint_migrated and quote and any(m in quote for m in disjoint_migrated):
                stripped_quote = quote
                for m in disjoint_migrated:
                    stripped_quote = stripped_quote.replace(m, " ")
                has_source_rem = any(
                    r in stripped_quote for r in source_remaining_names if len(r) >= 2
                )
                if not has_source_rem:
                    matched = True
            if (
                not matched
                and int(assertion.get("reveal_ordinal", -2)) in reassigned_ordinals
                and _ev_near_reassigned(assertion.get("evidence"))
            ):
                matched = True
        if not matched:
            continue
        if assertion.get("subject_id") == source_id:
            assertion["subject_id"] = new_id
        if assertion.get("object_ref") == source_id:
            assertion["object_ref"] = new_id
    for comp_key in list(state.entity_states.keys()):
        if not comp_key.startswith(f"{source_id}:"):
            continue
        hist = state.entity_states[comp_key]
        rest = comp_key[len(source_id) + 1 :]
        if ":" not in rest:
            continue
        st_scope, st_key = rest.rsplit(":", 1)
        had_earlier_dead = [
            int(e.get("reveal_ordinal", -2))
            for e in hist
            if st_key == "vital" and e.get("state_val") == "dead"
        ]
        keep_entries: list[dict[str, Any]] = []
        move_entries: list[dict[str, Any]] = []
        for st_entry in hist:
            st_ord = int(st_entry.get("reveal_ordinal", -2))
            ev_obj = st_entry.get("evidence")
            ev_q = str(ev_obj.get("quote") or "") if isinstance(ev_obj, dict) else ""
            name_match = (
                bool(migrated_sorted)
                and any(m in ev_q for m in migrated_sorted)
                and not any(r in ev_q for r in source_remaining_names if len(r) >= 2)
            )
            vital_post_death_alive = (
                st_key == "vital"
                and st_entry.get("state_val") == "alive"
                and any(d_ord < st_ord for d_ord in had_earlier_dead)
            )
            if st_ord in reassigned_ordinals and (
                vital_post_death_alive or _ev_near_reassigned(ev_obj) or name_match
            ):
                move_entries.append({**st_entry, "entity_id": new_id})
            else:
                keep_entries.append(st_entry)
        if move_entries:
            if keep_entries:
                state.entity_states[comp_key] = keep_entries
            else:
                del state.entity_states[comp_key]
            state.entity_states.setdefault(f"{new_id}:{st_scope}:{st_key}", []).extend(move_entries)
    src_canon_disp = (
        str(state.entity_names.get(src_canon_nid, {}).get("display_text") or "").strip()
        if src_canon_nid
        else ""
    )
    src_canon_norm = src_canon_disp.lower()
    if migrated_set:
        to_remove: list[str] = []
        for nid, nm in state.entity_names.items():
            if nm.get("entity_id") != source_id or nid == src_canon_nid:
                continue
            disp = str(nm.get("display_text") or "").strip()
            if not disp:
                continue
            if disp in migrated_set:
                to_remove.append(nid)
                continue
            disp_norm = disp.lower()
            if (
                len(disp_norm) >= 2
                and any(disp_norm in m.lower() for m in migrated_set)
                and (not src_canon_norm or disp_norm not in src_canon_norm)
            ):
                to_remove.append(nid)
        for nid in to_remove:
            del state.entity_names[nid]


class NarrativeSplitPolicy:
    """Profile policy that preserves the legacy narrative split heuristics."""

    def apply(
        self,
        *,
        state: Any,
        source_id: str,
        new_id: str,
        scope_id: str,
        reassigned: set[str],
        payload: Mapping[str, Any],
        reveal_ordinal: int,
        commit_id: str,
    ) -> None:
        """Apply the narrative split propagation."""
        apply_narrative_split(
            state=state,
            source_id=source_id,
            new_id=new_id,
            scope_id=scope_id,
            reassigned=reassigned,
            payload=payload,
            reveal_ordinal=reveal_ordinal,
            commit_id=commit_id,
        )
