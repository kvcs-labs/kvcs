# SPDX-License-Identifier: Apache-2.0
"""Deterministic visibility and suppression diagnostics for KVCS assertions and documents."""

from __future__ import annotations

import json
import sqlite3
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import date
from enum import StrEnum
from typing import Any

from kvcs_core.ids import document_version_key
from kvcs_core.models import TERMINAL_EPISTEMIC_STATUSES, OpKind, PremiseKind
from kvcs_core.profile import (
    DEFAULT_REGISTRY,
    GENERIC_PROFILE,
    Profile,
    validate_profile_compatibility,
)
from kvcs_core.projector import (
    ProjectedState,
    collect_ancestor_chain,
    compute_tms_impact_set,
    project_state,
    resolve_revision,
)

_TERMINAL_STATUS_STRINGS: frozenset[str] = frozenset(str(s) for s in TERMINAL_EPISTEMIC_STATUSES)


class VisibilityReasonCode(StrEnum):
    """Enumerated machine-readable reasons explaining target visibility or suppression."""

    VISIBLE = "VISIBLE"
    NOT_FOUND_IN_LINEAGE = "NOT_FOUND_IN_LINEAGE"
    POST_HORIZON_ORDINAL = "POST_HORIZON_ORDINAL"
    POST_HORIZON_CHAR_END = "POST_HORIZON_CHAR_END"
    OUTSIDE_SCOPE = "OUTSIDE_SCOPE"
    VALID_TIME_MISMATCH = "VALID_TIME_MISMATCH"
    SUPERSEDED_OP = "SUPERSEDED_OP"
    TERMINAL_EPISTEMIC_STATUS = "TERMINAL_EPISTEMIC_STATUS"
    TMS_INVALIDATED = "TMS_INVALIDATED"
    TMS_NEEDS_REVIEW = "TMS_NEEDS_REVIEW"
    DOCUMENT_RETRACTED = "DOCUMENT_RETRACTED"
    DOCUMENT_SUPERSEDED = "DOCUMENT_SUPERSEDED"
    LOWER_AUTHORITY_RANK = "LOWER_AUTHORITY_RANK"


@dataclass(frozen=True, slots=True)
class VisibilityReason:
    """Single structural reason contributing to target visibility, activeness, or suppression.

    Attributes:
        code: Machine-readable :class:`VisibilityReasonCode` value.
        detail: Human-readable structural explanation (never contains source prose/quotes).
        blocking: ``True`` when this reason prevents active/selected status.
        commit_id: Optional commit ID associated with the reason.
        op_id: Optional operation ID associated with the reason.
        reveal_ordinal: Optional reveal ordinal of the associated commit.
        reveal_char_end: Optional character-offset end of the associated evidence span.
    """

    code: str
    detail: str
    blocking: bool
    commit_id: str | None = None
    op_id: str | None = None
    reveal_ordinal: int | None = None
    reveal_char_end: int | None = None

    def to_dict(self) -> dict[str, Any]:
        """Serialize reason into a JSON-compatible dictionary."""
        return {
            "code": str(self.code),
            "detail": self.detail,
            "blocking": self.blocking,
            "commit_id": self.commit_id,
            "op_id": self.op_id,
            "reveal_ordinal": self.reveal_ordinal,
            "reveal_char_end": self.reveal_char_end,
        }


@dataclass(frozen=True, slots=True)
class VisibilityExplanation:
    """Deterministic explanation of why an assertion or document is visible, active, or suppressed.

    Attributes:
        target_kind: Target kind (``"assertion"``, ``"document"``, or ``"document_version"``).
        target_id: Target identifier (assertion ID, document ID, or ``docver:...`` key).
        rev: Requested revision or ref string.
        resolved_commit_id: Concrete commit ID resolved from ``rev``.
        visible: ``True`` when the target is present in ``ProjectedState``.
        active: ``True`` when the target is eligible for active retrieval/selection.
        selected: ``True`` when the target (or a version of it) is selected in active state.
        reasons: Ordered tuple of :class:`VisibilityReason` entries.
        effective_from: Optional valid-time start date (``YYYY-MM-DD``).
        effective_to: Optional valid-time exclusive end date (``YYYY-MM-DD``).
        epistemic_status: Optional epistemic status for assertion targets.
        selected_version_key: Selected ``docver:...`` key for document targets, if any.
        tms_tier: Optional TMS impact severity (``"INVALIDATED"`` or ``"NEEDS_REVIEW"``).
        tms_causes: Deterministic tuple of TMS cause summaries.
        needs_review: ``True`` when active with a ``NEEDS_REVIEW`` TMS warning.
    """

    target_kind: str
    target_id: str
    rev: str
    resolved_commit_id: str
    visible: bool
    active: bool
    selected: bool
    reasons: tuple[VisibilityReason, ...]
    effective_from: str | None = None
    effective_to: str | None = None
    epistemic_status: str | None = None
    selected_version_key: str | None = None
    tms_tier: str | None = None
    tms_causes: tuple[dict[str, Any], ...] = ()
    needs_review: bool = False

    def to_dict(self) -> dict[str, Any]:
        """Serialize explanation into a JSON-compatible dictionary."""
        return {
            "target_kind": self.target_kind,
            "target_id": self.target_id,
            "rev": self.rev,
            "resolved_commit_id": self.resolved_commit_id,
            "visible": self.visible,
            "active": self.active,
            "selected": self.selected,
            "reasons": [reason.to_dict() for reason in self.reasons],
            "effective_from": self.effective_from,
            "effective_to": self.effective_to,
            "epistemic_status": self.epistemic_status,
            "selected_version_key": self.selected_version_key,
            "tms_tier": self.tms_tier,
            "tms_causes": [dict(cause) for cause in self.tms_causes],
            "needs_review": self.needs_review,
        }


@dataclass(frozen=True, slots=True)
class _CandidateOp:
    """Internal descriptor for a lineage operation introducing a target."""

    op_id: str
    commit_id: str
    reveal_ordinal: int
    scope_id: str
    char_end: int
    source_op_id: str | None = None
    source_in_lineage: bool = True
    source_reveal_ordinal: int | None = None


def _as_conn(repo_or_conn: Any) -> sqlite3.Connection:
    if isinstance(repo_or_conn, sqlite3.Connection):
        return repo_or_conn
    return repo_or_conn.conn


def _resolve_profile(repo_or_conn: Any, conn: sqlite3.Connection) -> Profile:
    explicit = getattr(repo_or_conn, "profile", None)
    if explicit is not None:
        return explicit
    registry = getattr(repo_or_conn, "registry", None) or DEFAULT_REGISTRY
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
    resolved = registry.get(stored_id, expected_version=stored_ver or None)
    validate_profile_compatibility(stored_id, stored_ver, resolved)
    return resolved


def _require_non_empty_str(value: Any, field_name: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{field_name} must be a non-empty string")
    return value


def _validate_non_negative_int(value: Any, field_name: str) -> int | None:
    if value is None:
        return None
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise ValueError(f"{field_name} must be a non-negative integer")
    return value


def _validate_optional_iso_date(value: Any, field_name: str) -> str | None:
    if value is None:
        return None
    if not isinstance(value, str):
        raise ValueError(f"{field_name} must be an ISO date (YYYY-MM-DD)")
    try:
        return date.fromisoformat(value).isoformat()
    except ValueError as exc:
        raise ValueError(f"{field_name} must be an ISO date (YYYY-MM-DD)") from exc


def _version_visible_at(version: Mapping[str, Any], as_of: str | None) -> bool:
    if as_of is None:
        return True
    effective_from = version.get("effective_from")
    effective_to = version.get("effective_to")
    if effective_from is not None and str(effective_from) > as_of:
        return False
    return not (effective_to is not None and str(effective_to) <= as_of)


def _supersession_applies(edge: Mapping[str, Any], as_of: str | None) -> bool:
    if as_of is None:
        return True
    effective_from = edge.get("effective_from")
    return effective_from is None or as_of >= str(effective_from)


def _lineage_superseded_ops(
    conn: sqlite3.Connection,
    chain: list[sqlite3.Row],
    *,
    max_reveal_ordinal: int | None,
    max_char_end: int | None,
) -> dict[str, tuple[str, int]]:
    """Return mapping of ``superseded_op_id -> (correct_commit_id, correct_reveal_ordinal)``."""
    superseded: dict[str, tuple[str, int]] = {}
    for crow in chain:
        cid = str(crow["commit_id"])
        r_ord = int(crow["reveal_ordinal"])
        if max_reveal_ordinal is not None and r_ord > max_reveal_ordinal:
            continue
        rows = conn.execute(
            "SELECT op_kind, payload_json, evidence_json FROM commit_ops "
            "WHERE commit_id = ? ORDER BY op_order ASC",
            (cid,),
        ).fetchall()
        for row in rows:
            if str(row["op_kind"]) != OpKind.CORRECT_COMMIT:
                continue
            ev = json.loads(str(row["evidence_json"]))
            if max_char_end is not None and int(ev.get("char_end", 0)) > max_char_end:
                continue
            pl = json.loads(str(row["payload_json"]))
            sup_id = pl.get("superseded_op_id")
            if sup_id:
                superseded[str(sup_id)] = (cid, r_ord)
    return superseded


def _diagnose_missing_candidates(
    candidates: list[_CandidateOp],
    *,
    target_label: str,
    resolved_commit_id: str,
    max_reveal_ordinal: int | None,
    max_char_end: int | None,
    scope_filter: str | None,
    superseded_ops: dict[str, tuple[str, int]],
) -> tuple[VisibilityReason, ...]:
    """Identify why none of *candidates* survived projection filters."""
    if not candidates:
        return (
            VisibilityReason(
                code=VisibilityReasonCode.NOT_FOUND_IN_LINEAGE,
                detail=(
                    f"{target_label} has no operations in the ancestor lineage "
                    f"of commit '{resolved_commit_id}'."
                ),
                blocking=True,
                commit_id=resolved_commit_id,
            ),
        )

    after_ord = [
        cand
        for cand in candidates
        if max_reveal_ordinal is None or cand.reveal_ordinal <= max_reveal_ordinal
    ]
    if not after_ord:
        earliest = candidates[0]
        return (
            VisibilityReason(
                code=VisibilityReasonCode.POST_HORIZON_ORDINAL,
                detail=(
                    f"{target_label} was introduced at reveal_ordinal {earliest.reveal_ordinal}, "
                    f"which exceeds max_reveal_ordinal {max_reveal_ordinal}."
                ),
                blocking=True,
                commit_id=earliest.commit_id,
                op_id=earliest.op_id,
                reveal_ordinal=earliest.reveal_ordinal,
            ),
        )

    after_char = [
        cand for cand in after_ord if max_char_end is None or cand.char_end <= max_char_end
    ]
    if not after_char:
        earliest = after_ord[0]
        return (
            VisibilityReason(
                code=VisibilityReasonCode.POST_HORIZON_CHAR_END,
                detail=(
                    f"{target_label} has evidence char_end {earliest.char_end}, "
                    f"which exceeds max_char_end {max_char_end}."
                ),
                blocking=True,
                commit_id=earliest.commit_id,
                op_id=earliest.op_id,
                reveal_ordinal=earliest.reveal_ordinal,
                reveal_char_end=earliest.char_end,
            ),
        )

    after_scope = [
        cand for cand in after_char if scope_filter is None or cand.scope_id == scope_filter
    ]
    if not after_scope:
        earliest = after_char[0]
        return (
            VisibilityReason(
                code=VisibilityReasonCode.OUTSIDE_SCOPE,
                detail=(
                    f"{target_label} belongs to scope '{earliest.scope_id}', "
                    f"outside requested scope '{scope_filter}'."
                ),
                blocking=True,
                commit_id=earliest.commit_id,
                op_id=earliest.op_id,
                reveal_ordinal=earliest.reveal_ordinal,
            ),
        )

    after_sup = [cand for cand in after_scope if cand.op_id not in superseded_ops]
    if not after_sup:
        earliest = after_scope[0]
        sup_cid, sup_ord = superseded_ops[earliest.op_id]
        return (
            VisibilityReason(
                code=VisibilityReasonCode.SUPERSEDED_OP,
                detail=(
                    f"{target_label} operation '{earliest.op_id}' was superseded by "
                    f"CORRECT_COMMIT in commit '{sup_cid}'."
                ),
                blocking=True,
                commit_id=sup_cid,
                op_id=earliest.op_id,
                reveal_ordinal=sup_ord,
            ),
        )

    # Handle cherry-picks whose source operation was absent or beyond max_reveal_ordinal.
    for cand in after_sup:
        if cand.source_op_id is not None and (
            not cand.source_in_lineage
            or (
                max_reveal_ordinal is not None
                and cand.source_reveal_ordinal is not None
                and cand.source_reveal_ordinal > max_reveal_ordinal
            )
        ):
            if (
                max_reveal_ordinal is not None
                and cand.source_reveal_ordinal is not None
                and cand.source_reveal_ordinal > max_reveal_ordinal
            ):
                return (
                    VisibilityReason(
                        code=VisibilityReasonCode.POST_HORIZON_ORDINAL,
                        detail=(
                            f"{target_label} cherry-pick source '{cand.source_op_id}' has "
                            f"reveal_ordinal {cand.source_reveal_ordinal}, exceeding "
                            f"max_reveal_ordinal {max_reveal_ordinal}."
                        ),
                        blocking=True,
                        commit_id=cand.commit_id,
                        op_id=cand.source_op_id,
                        reveal_ordinal=cand.source_reveal_ordinal,
                    ),
                )
            return (
                VisibilityReason(
                    code=VisibilityReasonCode.NOT_FOUND_IN_LINEAGE,
                    detail=(
                        f"{target_label} cherry-pick source '{cand.source_op_id}' was not "
                        f"found in commit '{resolved_commit_id}' lineage."
                    ),
                    blocking=True,
                    commit_id=cand.commit_id,
                    op_id=cand.source_op_id,
                ),
            )

    return (
        VisibilityReason(
            code=VisibilityReasonCode.NOT_FOUND_IN_LINEAGE,
            detail=f"{target_label} was not materialized in projected state.",
            blocking=True,
            commit_id=resolved_commit_id,
        ),
    )


def _collect_assertion_candidates(
    conn: sqlite3.Connection,
    chain: list[sqlite3.Row],
    assertion_id: str,
) -> list[_CandidateOp]:
    """Collect lineage operations that create *assertion_id* in topological order."""
    commit_order = {str(c["commit_id"]): idx for idx, c in enumerate(chain)}
    commit_ordinal = {str(c["commit_id"]): int(c["reveal_ordinal"]) for c in chain}
    cherry_base = assertion_id.split("@", 1)[0] if "@" in assertion_id else None
    cherry_scope = assertion_id.split("@", 1)[1] if "@" in assertion_id else None

    rows = conn.execute(
        "SELECT op_id, commit_id, op_order, op_kind, scope_id, target_id, "
        "payload_json, evidence_json FROM commit_ops WHERE op_kind IN (?, ?, ?)",
        (OpKind.ADD_ASSERTION, OpKind.CORRECT_COMMIT, OpKind.CHERRY_PICK_OP),
    ).fetchall()

    raw_matches: list[tuple[int, int, _CandidateOp]] = []
    for row in rows:
        cid = str(row["commit_id"])
        if cid not in commit_order:
            continue
        c_ord = commit_order[cid]
        o_ord = int(row["op_order"])
        r_ord = commit_ordinal[cid]
        op_id = str(row["op_id"])
        op_kind = str(row["op_kind"])
        op_scope = str(row["scope_id"])
        target_id = str(row["target_id"])
        pl = json.loads(str(row["payload_json"]))
        ev = json.loads(str(row["evidence_json"]))
        ev_char_end = int(ev.get("char_end", 0))

        if op_kind == OpKind.ADD_ASSERTION:
            aid = str(pl.get("assertion_id") or target_id)
            if aid == assertion_id:
                raw_matches.append(
                    (
                        c_ord,
                        o_ord,
                        _CandidateOp(
                            op_id=op_id,
                            commit_id=cid,
                            reveal_ordinal=r_ord,
                            scope_id=op_scope,
                            char_end=ev_char_end,
                        ),
                    )
                )
        elif op_kind == OpKind.CORRECT_COMMIT:
            for idx_rep, rep in enumerate(pl.get("replacement_ops", [])):
                if str(rep.get("op_kind")) != OpKind.ADD_ASSERTION:
                    continue
                rep_pl = rep.get("payload", {})
                rep_aid = str(rep_pl.get("assertion_id") or rep.get("target_id") or target_id)
                if rep_aid == assertion_id:
                    rep_op_id = str(rep.get("op_id") or f"{op_id}::rep{idx_rep}")
                    raw_matches.append(
                        (
                            c_ord,
                            o_ord,
                            _CandidateOp(
                                op_id=rep_op_id,
                                commit_id=cid,
                                reveal_ordinal=r_ord,
                                scope_id=op_scope,
                                char_end=ev_char_end,
                            ),
                        )
                    )
        elif op_kind == OpKind.CHERRY_PICK_OP and cherry_base is not None:
            if str(pl.get("target_scope_id") or "") != cherry_scope:
                continue
            src_op_id = str(pl.get("source_op_id") or "")
            src_row = conn.execute(
                """
                SELECT o.commit_id, o.op_kind, o.target_id, o.payload_json, c.reveal_ordinal
                FROM commit_ops o
                JOIN commits c ON o.commit_id = c.commit_id
                WHERE o.op_id = ?
                """,
                (src_op_id,),
            ).fetchone()
            if src_row is not None and str(src_row["op_kind"]) == OpKind.ADD_ASSERTION:
                src_pl = json.loads(str(src_row["payload_json"]))
                src_aid = str(src_pl.get("assertion_id") or src_row["target_id"])
                if src_aid == cherry_base:
                    raw_matches.append(
                        (
                            c_ord,
                            o_ord,
                            _CandidateOp(
                                op_id=f"{op_id}::pick",
                                commit_id=cid,
                                reveal_ordinal=r_ord,
                                scope_id=op_scope,
                                char_end=ev_char_end,
                                source_op_id=src_op_id,
                                source_in_lineage=str(src_row["commit_id"]) in commit_order,
                                source_reveal_ordinal=int(src_row["reveal_ordinal"]),
                            ),
                        )
                    )

    raw_matches.sort(key=lambda item: (item[0], item[1], item[2].op_id))
    return [item[2] for item in raw_matches]


def _collect_document_candidates(
    conn: sqlite3.Connection,
    chain: list[sqlite3.Row],
    doc_id: str,
    version: str | None,
) -> list[_CandidateOp]:
    """Collect lineage ``REGISTER_DOCUMENT`` operations for *doc_id* (and optional *version*)."""
    commit_order = {str(c["commit_id"]): idx for idx, c in enumerate(chain)}
    commit_ordinal = {str(c["commit_id"]): int(c["reveal_ordinal"]) for c in chain}

    rows = conn.execute(
        "SELECT op_id, commit_id, op_order, op_kind, scope_id, target_id, "
        "payload_json, evidence_json FROM commit_ops WHERE op_kind IN (?, ?)",
        (OpKind.REGISTER_DOCUMENT, OpKind.CORRECT_COMMIT),
    ).fetchall()

    raw_matches: list[tuple[int, int, _CandidateOp]] = []
    for row in rows:
        cid = str(row["commit_id"])
        if cid not in commit_order:
            continue
        c_ord = commit_order[cid]
        o_ord = int(row["op_order"])
        r_ord = commit_ordinal[cid]
        op_id = str(row["op_id"])
        op_kind = str(row["op_kind"])
        op_scope = str(row["scope_id"])
        pl = json.loads(str(row["payload_json"]))
        ev = json.loads(str(row["evidence_json"]))
        ev_char_end = int(ev.get("char_end", 0))

        if op_kind == OpKind.REGISTER_DOCUMENT:
            if str(pl.get("doc_id") or "") == doc_id and (
                version is None or str(pl.get("version") or "") == version
            ):
                raw_matches.append(
                    (
                        c_ord,
                        o_ord,
                        _CandidateOp(
                            op_id=op_id,
                            commit_id=cid,
                            reveal_ordinal=r_ord,
                            scope_id=op_scope,
                            char_end=ev_char_end,
                        ),
                    )
                )
        elif op_kind == OpKind.CORRECT_COMMIT:
            for idx_rep, rep in enumerate(pl.get("replacement_ops", [])):
                if str(rep.get("op_kind")) != OpKind.REGISTER_DOCUMENT:
                    continue
                rep_pl = rep.get("payload", {})
                if str(rep_pl.get("doc_id") or "") == doc_id and (
                    version is None or str(rep_pl.get("version") or "") == version
                ):
                    rep_op_id = str(rep.get("op_id") or f"{op_id}::rep{idx_rep}")
                    raw_matches.append(
                        (
                            c_ord,
                            o_ord,
                            _CandidateOp(
                                op_id=rep_op_id,
                                commit_id=cid,
                                reveal_ordinal=r_ord,
                                scope_id=op_scope,
                                char_end=ev_char_end,
                            ),
                        )
                    )

    raw_matches.sort(key=lambda item: (item[0], item[1], item[2].op_id))
    return [item[2] for item in raw_matches]


def _has_incoming_justifications(conn: sqlite3.Connection, assertion_id: str) -> bool:
    """Return True when any commit_op targeting *assertion_id* has justification premises."""
    rows = conn.execute(
        """
        SELECT o.target_id, o.payload_json
        FROM justifications j
        JOIN commit_ops o ON j.derived_op_id = o.op_id
        WHERE o.op_kind IN (?, ?)
        """,
        (OpKind.ADD_ASSERTION, OpKind.TRANSITION_ASSERTION),
    ).fetchall()
    for row in rows:
        if str(row["target_id"]) == assertion_id:
            return True
        pl = json.loads(str(row["payload_json"]))
        if str(pl.get("assertion_id") or "") == assertion_id:
            return True
    return False


def _collect_tms_causes(
    repo_or_conn: Any,
    conn: sqlite3.Connection,
    state: ProjectedState,
    chain: list[sqlite3.Row],
    *,
    assertion_id: str,
    rev: str,
    max_reveal_ordinal: int | None,
    max_char_end: int | None,
    as_of: str | None,
    scope_filter: str | None,
) -> tuple[str | None, tuple[dict[str, Any], ...], list[VisibilityReason]]:
    """Inspect active terminal, retracted, and superseded TMS premises affecting *assertion_id*."""
    if not _has_incoming_justifications(conn, assertion_id):
        return None, (), []

    terminal_aids = {
        aid
        for aid, rec in state.assertions.items()
        if str(rec.get("epistemic_status") or "") in _TERMINAL_STATUS_STRINGS
    }
    commit_ids_in_horizon = {
        str(c["commit_id"])
        for c in chain
        if max_reveal_ordinal is None or int(c["reveal_ordinal"]) <= max_reveal_ordinal
    }
    extra_terminal_aids: set[str] = set()
    for row in conn.execute(
        "SELECT op_id, commit_id, scope_id, target_id, payload_json, evidence_json "
        "FROM commit_ops WHERE op_kind = ?",
        (OpKind.TRANSITION_ASSERTION,),
    ).fetchall():
        if str(row["commit_id"]) not in commit_ids_in_horizon:
            continue
        if str(row["op_id"]) in state.superseded_ops:
            continue
        if scope_filter is not None and str(row["scope_id"]) != scope_filter:
            continue
        ev = json.loads(str(row["evidence_json"]))
        if max_char_end is not None and int(ev.get("char_end", 0)) > max_char_end:
            continue
        pl = json.loads(str(row["payload_json"]))
        if str(pl.get("to_status") or "") in _TERMINAL_STATUS_STRINGS:
            extra_terminal_aids.add(str(pl.get("assertion_id") or row["target_id"]))

    premises: list[tuple[str, str]] = [
        (str(PremiseKind.ASSERTION), aid) for aid in sorted(terminal_aids | extra_terminal_aids)
    ]
    retracted_vkeys = set(state.document_retractions.keys())
    superseded_vkeys = {
        str(edge["from_version_key"])
        for edge in state.document_supersessions
        if _supersession_applies(edge, as_of)
    }
    for vkey in sorted(retracted_vkeys | superseded_vkeys):
        premises.append((str(PremiseKind.DOCUMENT_VERSION), vkey))
    for ret in sorted(state.document_retractions.values(), key=lambda r: str(r["version_key"])):
        ret_doc = str(ret.get("doc_id") or "")
        if ret_doc and ret_doc not in state.documents:
            premises.append((str(PremiseKind.DOCUMENT_VERSION), ret_doc))
    for sup_op_id in sorted(state.superseded_ops.keys()):
        premises.append((str(PremiseKind.COMMIT_OP), sup_op_id))
    for scope_id in sorted(state.scopes.keys()):
        if str(state.scopes[scope_id].get("status") or "") == "refuted":
            premises.append((str(PremiseKind.SCOPE), scope_id))

    causes: list[dict[str, Any]] = []
    seen_causes: set[tuple[str, str, str]] = set()
    for pkind, pid in premises:
        impact = compute_tms_impact_set(
            repo_or_conn,
            premise_kind=pkind,
            premise_id=pid,
            max_reveal_ordinal=max_reveal_ordinal,
            rev=rev,
            as_of=as_of,
            policy="tiered",
        )
        for r_item in impact["review_items"]:
            if str(r_item.get("assertion_id") or "") != assertion_id:
                continue
            severity = str(r_item.get("severity") or "")
            key = (pkind, pid, severity)
            if key in seen_causes:
                continue
            seen_causes.add(key)
            causes.append(
                {
                    "premise_kind": pkind,
                    "premise_id": pid,
                    "severity": severity,
                    "relations": list(r_item.get("relations", [])),
                    "depth": int(r_item.get("depth", 1)),
                }
            )

    if not causes:
        return None, (), []

    has_invalidated = any(c["severity"] == "INVALIDATED" for c in causes)
    has_review = any(c["severity"] == "NEEDS_REVIEW" for c in causes)
    tms_tier = "INVALIDATED" if has_invalidated else ("NEEDS_REVIEW" if has_review else None)

    reasons: list[VisibilityReason] = []
    for cause in causes:
        rel_desc = " -> ".join(cause["relations"]) if cause["relations"] else "justification"
        if cause["severity"] == "INVALIDATED":
            reasons.append(
                VisibilityReason(
                    code=VisibilityReasonCode.TMS_INVALIDATED,
                    detail=(
                        f"Assertion '{assertion_id}' is invalidated by {cause['premise_kind']} "
                        f"'{cause['premise_id']}' via {rel_desc}."
                    ),
                    blocking=True,
                )
            )
        elif cause["severity"] == "NEEDS_REVIEW":
            reasons.append(
                VisibilityReason(
                    code=VisibilityReasonCode.TMS_NEEDS_REVIEW,
                    detail=(
                        f"Assertion '{assertion_id}' requires review due to "
                        f"{cause['premise_kind']} '{cause['premise_id']}' via {rel_desc}."
                    ),
                    blocking=False,
                )
            )

    return tms_tier, tuple(causes), reasons


def _explain_assertion(
    repo_or_conn: Any,
    conn: sqlite3.Connection,
    chain: list[sqlite3.Row],
    *,
    assertion_id: str,
    rev: str,
    resolved_commit_id: str,
    max_reveal_ordinal: int | None,
    max_char_end: int | None,
    as_of: str | None,
    scope_filter: str | None,
) -> VisibilityExplanation:
    state = project_state(
        repo_or_conn,
        rev=rev,
        max_reveal_ordinal=max_reveal_ordinal,
        max_char_end=max_char_end,
        as_of=as_of,
        scope_filter=scope_filter,
    )

    if assertion_id not in state.assertions:
        if as_of is not None:
            state_no_as_of = project_state(
                repo_or_conn,
                rev=rev,
                max_reveal_ordinal=max_reveal_ordinal,
                max_char_end=max_char_end,
                as_of=None,
                scope_filter=scope_filter,
            )
            if assertion_id in state_no_as_of.assertions:
                rec = state_no_as_of.assertions[assertion_id]
                eff_from = rec.get("effective_from")
                eff_to = rec.get("effective_to")
                return VisibilityExplanation(
                    target_kind="assertion",
                    target_id=assertion_id,
                    rev=rev,
                    resolved_commit_id=resolved_commit_id,
                    visible=False,
                    active=False,
                    selected=False,
                    reasons=(
                        VisibilityReason(
                            code=VisibilityReasonCode.VALID_TIME_MISMATCH,
                            detail=(
                                f"Assertion '{assertion_id}' valid-time interval "
                                f"[{eff_from or '-inf'}, {eff_to or '+inf'}) does not include "
                                f"as_of '{as_of}'."
                            ),
                            blocking=True,
                            commit_id=str(rec.get("commit_id") or "") or None,
                            reveal_ordinal=(
                                int(rec["reveal_ordinal"])
                                if rec.get("reveal_ordinal") is not None
                                else None
                            ),
                        ),
                    ),
                    effective_from=eff_from,
                    effective_to=eff_to,
                    epistemic_status=str(rec.get("epistemic_status") or "") or None,
                )

        superseded_ops = _lineage_superseded_ops(
            conn,
            chain,
            max_reveal_ordinal=max_reveal_ordinal,
            max_char_end=max_char_end,
        )
        candidates = _collect_assertion_candidates(conn, chain, assertion_id)
        reasons = _diagnose_missing_candidates(
            candidates,
            target_label=f"Assertion '{assertion_id}'",
            resolved_commit_id=resolved_commit_id,
            max_reveal_ordinal=max_reveal_ordinal,
            max_char_end=max_char_end,
            scope_filter=scope_filter,
            superseded_ops=superseded_ops,
        )
        return VisibilityExplanation(
            target_kind="assertion",
            target_id=assertion_id,
            rev=rev,
            resolved_commit_id=resolved_commit_id,
            visible=False,
            active=False,
            selected=False,
            reasons=reasons,
        )

    rec = state.assertions[assertion_id]
    epistemic_status = str(rec.get("epistemic_status") or "")
    eff_from = rec.get("effective_from")
    eff_to = rec.get("effective_to")
    intro_cid = str(rec.get("commit_id") or "") or None
    intro_ord = int(rec["reveal_ordinal"]) if rec.get("reveal_ordinal") is not None else None

    reasons: list[VisibilityReason] = []
    is_terminal = epistemic_status in _TERMINAL_STATUS_STRINGS
    if is_terminal:
        trans_cid = intro_cid
        trans_ord = intro_ord
        trans_op_id: str | None = None
        for tr in reversed(state.assertion_transitions):
            if str(tr.get("assertion_id") or "") == assertion_id:
                trans_cid = str(tr.get("commit_id") or "") or intro_cid
                if tr.get("reveal_ordinal") is not None:
                    trans_ord = int(tr["reveal_ordinal"])
                trans_op_id = str(tr.get("transition_id") or "") or None
                break
        reasons.append(
            VisibilityReason(
                code=VisibilityReasonCode.TERMINAL_EPISTEMIC_STATUS,
                detail=(
                    f"Assertion '{assertion_id}' has terminal epistemic status "
                    f"'{epistemic_status}'."
                ),
                blocking=True,
                commit_id=trans_cid,
                op_id=trans_op_id,
                reveal_ordinal=trans_ord,
            )
        )

    tms_tier, tms_causes, tms_reasons = _collect_tms_causes(
        repo_or_conn,
        conn,
        state,
        chain,
        assertion_id=assertion_id,
        rev=rev,
        max_reveal_ordinal=max_reveal_ordinal,
        max_char_end=max_char_end,
        as_of=as_of,
        scope_filter=scope_filter,
    )
    reasons.extend(tms_reasons)

    active = (not is_terminal) and (tms_tier != "INVALIDATED")
    selected = active
    needs_review = active and (tms_tier == "NEEDS_REVIEW")

    if active and not reasons:
        reasons.append(
            VisibilityReason(
                code=VisibilityReasonCode.VISIBLE,
                detail=(
                    f"Assertion '{assertion_id}' is visible and active with status "
                    f"'{epistemic_status}'."
                ),
                blocking=False,
                commit_id=intro_cid,
                reveal_ordinal=intro_ord,
            )
        )

    return VisibilityExplanation(
        target_kind="assertion",
        target_id=assertion_id,
        rev=rev,
        resolved_commit_id=resolved_commit_id,
        visible=True,
        active=active,
        selected=selected,
        reasons=tuple(reasons),
        effective_from=eff_from,
        effective_to=eff_to,
        epistemic_status=epistemic_status or None,
        tms_tier=tms_tier,
        tms_causes=tms_causes,
        needs_review=needs_review,
    )


def _version_suppression_reasons(
    state: ProjectedState,
    profile: Profile,
    ver_rec: Mapping[str, Any],
    *,
    as_of: str | None,
    selected_rec: Mapping[str, Any] | None,
) -> list[VisibilityReason]:
    """Build blocking reasons for a single registered document version."""
    vkey = str(ver_rec["version_key"])
    doc_id = str(ver_rec["doc_id"])
    reasons: list[VisibilityReason] = []

    retraction = state.document_retractions.get(vkey)
    if retraction is not None:
        reasons.append(
            VisibilityReason(
                code=VisibilityReasonCode.DOCUMENT_RETRACTED,
                detail=f"Document version '{vkey}' was retracted via RETRACT_DOCUMENT.",
                blocking=True,
                commit_id=str(retraction.get("commit_id") or "") or None,
                reveal_ordinal=(
                    int(retraction["reveal_ordinal"])
                    if retraction.get("reveal_ordinal") is not None
                    else None
                ),
            )
        )
    elif (
        bool(ver_rec.get("retracted"))
        or profile.authority_policy.rank(ver_rec.get("authority")) < 0
    ):
        reasons.append(
            VisibilityReason(
                code=VisibilityReasonCode.DOCUMENT_RETRACTED,
                detail=f"Document version '{vkey}' carries retracted authority status.",
                blocking=True,
                commit_id=str(ver_rec.get("introduced_commit_id") or "") or None,
                reveal_ordinal=(
                    int(ver_rec["reveal_ordinal"])
                    if ver_rec.get("reveal_ordinal") is not None
                    else None
                ),
            )
        )

    for edge in state.document_supersessions:
        if str(edge.get("from_version_key") or "") == vkey and _supersession_applies(edge, as_of):
            reasons.append(
                VisibilityReason(
                    code=VisibilityReasonCode.DOCUMENT_SUPERSEDED,
                    detail=(
                        f"Document version '{vkey}' was superseded by "
                        f"'{edge.get('to_version_key')}'."
                    ),
                    blocking=True,
                    commit_id=str(edge.get("commit_id") or "") or None,
                    reveal_ordinal=(
                        int(edge["reveal_ordinal"])
                        if edge.get("reveal_ordinal") is not None
                        else None
                    ),
                )
            )

    if not _version_visible_at(ver_rec, as_of):
        eff_from = ver_rec.get("effective_from")
        eff_to = ver_rec.get("effective_to")
        reasons.append(
            VisibilityReason(
                code=VisibilityReasonCode.VALID_TIME_MISMATCH,
                detail=(
                    f"Document version '{vkey}' valid-time interval "
                    f"[{eff_from or '-inf'}, {eff_to or '+inf'}) does not include "
                    f"as_of '{as_of}'."
                ),
                blocking=True,
                commit_id=str(ver_rec.get("introduced_commit_id") or "") or None,
                reveal_ordinal=(
                    int(ver_rec["reveal_ordinal"])
                    if ver_rec.get("reveal_ordinal") is not None
                    else None
                ),
            )
        )

    if not reasons and selected_rec is not None and str(selected_rec.get("version_key")) != vkey:
        sel_key = str(selected_rec["version_key"])
        reasons.append(
            VisibilityReason(
                code=VisibilityReasonCode.LOWER_AUTHORITY_RANK,
                detail=(
                    f"Document version '{vkey}' ranked below selected version '{sel_key}' "
                    f"for '{doc_id}' under authority policy '{profile.authority_policy.name}'."
                ),
                blocking=True,
                commit_id=str(selected_rec.get("introduced_commit_id") or "") or None,
                reveal_ordinal=(
                    int(selected_rec["reveal_ordinal"])
                    if selected_rec.get("reveal_ordinal") is not None
                    else None
                ),
            )
        )

    return reasons


def _explain_document(
    repo_or_conn: Any,
    conn: sqlite3.Connection,
    profile: Profile,
    chain: list[sqlite3.Row],
    *,
    doc_id: str,
    version: str | None,
    rev: str,
    resolved_commit_id: str,
    max_reveal_ordinal: int | None,
    max_char_end: int | None,
    as_of: str | None,
    scope_filter: str | None,
) -> VisibilityExplanation:
    state = project_state(
        repo_or_conn,
        rev=rev,
        max_reveal_ordinal=max_reveal_ordinal,
        max_char_end=max_char_end,
        as_of=as_of,
        scope_filter=scope_filter,
    )
    selected_rec = state.documents.get(doc_id)
    selected_vkey = str(selected_rec["version_key"]) if selected_rec is not None else None

    if version is not None:
        vkey = document_version_key(doc_id, version)
        if vkey not in state.document_version_index:
            superseded_ops = _lineage_superseded_ops(
                conn,
                chain,
                max_reveal_ordinal=max_reveal_ordinal,
                max_char_end=max_char_end,
            )
            candidates = _collect_document_candidates(conn, chain, doc_id, version)
            reasons = _diagnose_missing_candidates(
                candidates,
                target_label=f"Document version '{vkey}'",
                resolved_commit_id=resolved_commit_id,
                max_reveal_ordinal=max_reveal_ordinal,
                max_char_end=max_char_end,
                scope_filter=scope_filter,
                superseded_ops=superseded_ops,
            )
            return VisibilityExplanation(
                target_kind="document_version",
                target_id=vkey,
                rev=rev,
                resolved_commit_id=resolved_commit_id,
                visible=False,
                active=False,
                selected=False,
                reasons=reasons,
                selected_version_key=selected_vkey,
            )

        ver_rec = state.document_version_index[vkey]
        is_selected = selected_vkey == vkey
        if is_selected:
            reasons_list = [
                VisibilityReason(
                    code=VisibilityReasonCode.VISIBLE,
                    detail=(
                        f"Document version '{vkey}' is the selected active version for '{doc_id}'."
                    ),
                    blocking=False,
                    commit_id=str(ver_rec.get("introduced_commit_id") or "") or None,
                    reveal_ordinal=(
                        int(ver_rec["reveal_ordinal"])
                        if ver_rec.get("reveal_ordinal") is not None
                        else None
                    ),
                )
            ]
        else:
            reasons_list = _version_suppression_reasons(
                state,
                profile,
                ver_rec,
                as_of=as_of,
                selected_rec=selected_rec,
            )
        return VisibilityExplanation(
            target_kind="document_version",
            target_id=vkey,
            rev=rev,
            resolved_commit_id=resolved_commit_id,
            visible=True,
            active=is_selected,
            selected=is_selected,
            reasons=tuple(reasons_list),
            effective_from=ver_rec.get("effective_from"),
            effective_to=ver_rec.get("effective_to"),
            selected_version_key=selected_vkey,
        )

    # Whole-document explanation (version is None).
    versions = state.document_versions.get(doc_id)
    if not versions:
        superseded_ops = _lineage_superseded_ops(
            conn,
            chain,
            max_reveal_ordinal=max_reveal_ordinal,
            max_char_end=max_char_end,
        )
        candidates = _collect_document_candidates(conn, chain, doc_id, None)
        reasons = _diagnose_missing_candidates(
            candidates,
            target_label=f"Document '{doc_id}'",
            resolved_commit_id=resolved_commit_id,
            max_reveal_ordinal=max_reveal_ordinal,
            max_char_end=max_char_end,
            scope_filter=scope_filter,
            superseded_ops=superseded_ops,
        )
        return VisibilityExplanation(
            target_kind="document",
            target_id=doc_id,
            rev=rev,
            resolved_commit_id=resolved_commit_id,
            visible=False,
            active=False,
            selected=False,
            reasons=reasons,
        )

    if selected_rec is not None:
        return VisibilityExplanation(
            target_kind="document",
            target_id=doc_id,
            rev=rev,
            resolved_commit_id=resolved_commit_id,
            visible=True,
            active=True,
            selected=True,
            reasons=(
                VisibilityReason(
                    code=VisibilityReasonCode.VISIBLE,
                    detail=(
                        f"Document '{doc_id}' is active with selected version '{selected_vkey}'."
                    ),
                    blocking=False,
                    commit_id=str(selected_rec.get("introduced_commit_id") or "") or None,
                    reveal_ordinal=(
                        int(selected_rec["reveal_ordinal"])
                        if selected_rec.get("reveal_ordinal") is not None
                        else None
                    ),
                ),
            ),
            effective_from=selected_rec.get("effective_from"),
            effective_to=selected_rec.get("effective_to"),
            selected_version_key=selected_vkey,
        )

    doc_reasons: list[VisibilityReason] = []
    for ver_rec in versions:
        doc_reasons.extend(
            _version_suppression_reasons(
                state,
                profile,
                ver_rec,
                as_of=as_of,
                selected_rec=None,
            )
        )
    return VisibilityExplanation(
        target_kind="document",
        target_id=doc_id,
        rev=rev,
        resolved_commit_id=resolved_commit_id,
        visible=True,
        active=False,
        selected=False,
        reasons=tuple(doc_reasons),
        selected_version_key=None,
    )


def explain_visibility(
    repo_or_conn: Any,
    *,
    assertion_id: str | None = None,
    doc_id: str | None = None,
    version: str | None = None,
    rev: str = "refs/heads/main",
    max_reveal_ordinal: int | None = None,
    max_char_end: int | None = None,
    as_of: str | None = None,
    scope_filter: str | None = None,
) -> VisibilityExplanation:
    """Explain why an assertion or document is visible, active, selected, or suppressed.

    Inspects ancestor commit lineage, ordinal and character-end disclosure horizons,
    scope filtering, ``as_of`` valid-time boundaries, ``CORRECT_COMMIT`` op supersession,
    terminal epistemic statuses, Doyle TMS downstream impact, ``RETRACT_DOCUMENT``
    tombstones, ``SUPERSEDE_DOCUMENT`` edges, and ``AuthorityPolicy`` version selection.

    Args:
        repo_or_conn: Open ``KvcsRepository`` or SQLite connection.
        assertion_id: Target assertion ID (mutually exclusive with ``doc_id``).
        doc_id: Target document ID (mutually exclusive with ``assertion_id``).
        version: Optional document version label when ``doc_id`` is supplied.
        rev: Git-style ref or commit ID to inspect (defaults to ``"refs/heads/main"``).
        max_reveal_ordinal: Optional disclosure horizon ordinal ceiling.
        max_char_end: Optional character-offset disclosure horizon ceiling.
        as_of: Optional ISO-8601 valid-time query date (``YYYY-MM-DD``).
        scope_filter: Optional single-scope projection filter.

    Returns:
        An immutable :class:`VisibilityExplanation` describing visibility, activeness,
        selection, TMS causes, and structured :class:`VisibilityReason` entries.

    Raises:
        ValueError: If neither or both of ``assertion_id`` and ``doc_id`` are passed,
            if ``version`` is supplied with ``assertion_id``, or if revision/horizon/date
            inputs are invalid.
    """
    has_assertion = assertion_id is not None
    has_doc = doc_id is not None
    if has_assertion == has_doc:
        raise ValueError("Exactly one of assertion_id or doc_id must be provided")
    if has_assertion and version is not None:
        raise ValueError("version is only valid when doc_id is provided")
    if version is not None:
        _require_non_empty_str(version, "version")
    _require_non_empty_str(rev, "rev")
    _validate_non_negative_int(max_reveal_ordinal, "max_reveal_ordinal")
    _validate_non_negative_int(max_char_end, "max_char_end")
    norm_as_of = _validate_optional_iso_date(as_of, "as_of")
    if scope_filter is not None:
        _require_non_empty_str(scope_filter, "scope_filter")

    conn = _as_conn(repo_or_conn)
    profile = _resolve_profile(repo_or_conn, conn)
    resolved_commit_id = resolve_revision(conn, rev)
    chain = collect_ancestor_chain(conn, resolved_commit_id)

    if assertion_id is not None:
        norm_aid = _require_non_empty_str(assertion_id, "assertion_id")
        return _explain_assertion(
            repo_or_conn,
            conn,
            chain,
            assertion_id=norm_aid,
            rev=rev,
            resolved_commit_id=resolved_commit_id,
            max_reveal_ordinal=max_reveal_ordinal,
            max_char_end=max_char_end,
            as_of=norm_as_of,
            scope_filter=scope_filter,
        )

    norm_doc_id = _require_non_empty_str(doc_id, "doc_id")
    return _explain_document(
        repo_or_conn,
        conn,
        profile,
        chain,
        doc_id=norm_doc_id,
        version=version,
        rev=rev,
        resolved_commit_id=resolved_commit_id,
        max_reveal_ordinal=max_reveal_ordinal,
        max_char_end=max_char_end,
        as_of=norm_as_of,
        scope_filter=scope_filter,
    )


__all__ = [
    "VisibilityExplanation",
    "VisibilityReason",
    "VisibilityReasonCode",
    "explain_visibility",
]
