# SPDX-License-Identifier: Apache-2.0
"""Deterministic zero-LLM visibility diagnostics backed by Rust kvcs_native."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import date
from enum import StrEnum
from typing import Any

from kvcs_core._native_bridge import sync_native_engine
from kvcs_core.profile import (
    DEFAULT_REGISTRY,
    GENERIC_PROFILE,
    Profile,
    validate_profile_compatibility,
)
from kvcs_core.storage import LedgerBackend, _as_backend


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
    """Single K-10 safe structured reason attached to a :class:`VisibilityExplanation`."""

    code: VisibilityReasonCode
    detail: str
    blocking: bool = True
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
    """Deterministic explanation of why a target is visible, active, or suppressed."""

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


def _resolve_profile(repo_or_conn: Any, backend: LedgerBackend) -> Profile:
    explicit = getattr(repo_or_conn, "profile", None)
    if explicit is not None:
        return explicit
    registry = getattr(repo_or_conn, "registry", None) or DEFAULT_REGISTRY
    meta_map = backend.get_meta()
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
    """Explain why an assertion or document is visible, active, selected, or suppressed."""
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

    norm_aid = (
        _require_non_empty_str(assertion_id, "assertion_id") if assertion_id is not None else None
    )
    norm_doc = _require_non_empty_str(doc_id, "doc_id") if doc_id is not None else None

    backend = _as_backend(repo_or_conn)
    _resolve_profile(repo_or_conn, backend)
    backend.resolve_revision(rev)
    engine = sync_native_engine(backend)
    raw = engine.explain_visibility(
        assertion_id=norm_aid,
        doc_id=norm_doc,
        version=version,
        rev=rev,
        max_reveal_ordinal=max_reveal_ordinal,
        max_char_end=max_char_end,
        as_of=norm_as_of,
        scope_filter=scope_filter,
    )
    reasons = tuple(
        VisibilityReason(
            code=VisibilityReasonCode(str(r["code"])),
            detail=str(r["detail"]),
            blocking=bool(r["blocking"]),
            commit_id=r.get("commit_id"),
            op_id=r.get("op_id"),
            reveal_ordinal=r.get("reveal_ordinal"),
            reveal_char_end=r.get("reveal_char_end"),
        )
        for r in raw.get("reasons", [])
    )
    return VisibilityExplanation(
        target_kind=str(raw["target_kind"]),
        target_id=str(raw["target_id"]),
        rev=str(raw["rev"]),
        resolved_commit_id=str(raw["resolved_commit_id"]),
        visible=bool(raw["visible"]),
        active=bool(raw["active"]),
        selected=bool(raw["selected"]),
        reasons=reasons,
        effective_from=raw.get("effective_from"),
        effective_to=raw.get("effective_to"),
        epistemic_status=raw.get("epistemic_status"),
        selected_version_key=raw.get("selected_version_key"),
        tms_tier=raw.get("tms_tier"),
        tms_causes=tuple(dict(c) for c in raw.get("tms_causes", ())),
        needs_review=bool(raw.get("needs_review", False)),
    )


__all__ = [
    "VisibilityExplanation",
    "VisibilityReason",
    "VisibilityReasonCode",
    "explain_visibility",
]
