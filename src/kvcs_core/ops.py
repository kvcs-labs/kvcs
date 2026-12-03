# SPDX-License-Identifier: Apache-2.0
"""Typed operation builders and source-span helpers for the 18 KVCS OpKinds."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from datetime import date, datetime
from typing import Any

from kvcs_core.ids import document_version_key, new_ulid, sha256_hex
from kvcs_core.models import (
    BindingStatus,
    EpistemicStatus,
    GraphOp,
    JustificationRef,
    MentionKind,
    OpKind,
    ScopeKind,
    ScopeStatus,
    SourceSpan,
)
from kvcs_core.profile import GenericSpanPolicy, SpanPolicy

_HEX_CHARS = frozenset("0123456789abcdefABCDEF")
_VALID_CLOSE_STATUSES: frozenset[str] = frozenset(
    {
        str(ScopeStatus.POPPED),
        str(ScopeStatus.REFUTED),
        str(ScopeStatus.OPEN),
        str(ScopeStatus.MERGED),
    }
)
_VALID_IDENTITY_RELATIONS: frozenset[str] = frozenset({"SAME_AS", "DISTINCT"})


def _require_non_empty(value: Any, field_name: str) -> str:
    """Validate that *value* is a non-empty string."""
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{field_name} must be a non-empty string")
    return value


def _require_int(value: Any, field_name: str) -> int:
    """Validate that *value* is an integer (excluding booleans)."""
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(f"{field_name} must be an integer")
    return value


def _validate_hex64(value: Any, field_name: str) -> str:
    """Validate and normalize a 64-character hexadecimal SHA-256 digest."""
    if not isinstance(value, str) or len(value) != 64 or not all(c in _HEX_CHARS for c in value):
        raise ValueError(f"{field_name} must be a 64-character hexadecimal digest")
    return value.lower()


def _validate_iso_date(value: str | date | None, field_name: str) -> str | None:
    """Validate and normalize an optional ISO-8601 calendar date (YYYY-MM-DD)."""
    if value is None:
        return None
    if isinstance(value, datetime):
        raise ValueError(f"{field_name} must be an ISO date (YYYY-MM-DD), not datetime")
    if isinstance(value, date):
        return value.isoformat()
    if not isinstance(value, str):
        raise ValueError(f"{field_name} must be an ISO date (YYYY-MM-DD)")
    try:
        return date.fromisoformat(value).isoformat()
    except ValueError as exc:
        raise ValueError(f"{field_name} must be an ISO date (YYYY-MM-DD)") from exc


def _validate_epistemic_status(value: EpistemicStatus | str, field_name: str) -> str:
    """Validate an epistemic status against ``EpistemicStatus``."""
    try:
        return str(EpistemicStatus(str(value)))
    except ValueError as exc:
        raise ValueError(f"Invalid {field_name}: {value!r}") from exc


def _coerce_evidence(evidence: SourceSpan | Mapping[str, Any] | None) -> dict[str, Any]:
    """Convert an optional ``SourceSpan`` or mapping into a GraphOp evidence dictionary."""
    if evidence is None:
        return {}
    if isinstance(evidence, SourceSpan):
        return evidence.to_dict(include_quote=True)
    if isinstance(evidence, Mapping):
        return dict(evidence)
    raise ValueError("evidence must be a SourceSpan, mapping, or None")


def _coerce_premise_refs(
    premise_refs: Sequence[JustificationRef],
) -> tuple[JustificationRef, ...]:
    """Validate and freeze justification premise references."""
    refs: list[JustificationRef] = []
    for item in premise_refs:
        if not isinstance(item, JustificationRef):
            raise ValueError(f"premise_refs entries must be JustificationRef, got {type(item)!r}")
        refs.append(item)
    return tuple(refs)


def make_source_span(
    doc_id: str,
    block_id: str,
    char_start: int,
    char_end: int,
    *,
    quote: str | None = None,
    quote_sha256: str | None = None,
    include_quote: bool = True,
    locator: Mapping[str, Any] | None = None,
) -> SourceSpan:
    """Construct and validate a copyright-safe ``SourceSpan``.

    When ``quote_sha256`` is omitted, it is computed deterministically from ``quote``.
    Setting ``include_quote=False`` strips the verbatim prose from the returned
    ``SourceSpan`` while retaining ``quote_sha256``.

    Args:
        doc_id: Non-empty document identifier.
        block_id: Non-empty block or section identifier within the document.
        char_start: Inclusive start character offset (must be >= 0).
        char_end: Exclusive end character offset (must be >= ``char_start``).
        quote: Optional verbatim quote text used to derive ``quote_sha256`` or attach
            local debugging context.
        quote_sha256: Optional 64-character hex SHA-256 digest of the quoted text.
        include_quote: Whether to retain ``quote`` on the returned ``SourceSpan``.
        locator: Optional profile-defined locator metadata.

    Returns:
        A validated ``SourceSpan`` instance.

    Raises:
        ValueError: If identifiers, offsets, or digest inputs are invalid.
    """
    doc = _require_non_empty(doc_id, "doc_id")
    block = _require_non_empty(block_id, "block_id")
    start = _require_int(char_start, "char_start")
    end = _require_int(char_end, "char_end")
    if start < 0:
        raise ValueError("char_start must be non-negative")
    if end < start:
        raise ValueError("char_end must be >= char_start")
    if quote_sha256 is None:
        if quote is None:
            raise ValueError("make_source_span requires quote or quote_sha256")
        digest = sha256_hex(quote)
    else:
        digest = _validate_hex64(quote_sha256, "quote_sha256")
    if quote is not None and not isinstance(quote, str):
        raise ValueError("quote must be a string when supplied")
    stored_quote = quote if (include_quote and quote is not None) else None
    loc = dict(locator) if locator is not None else {}
    return SourceSpan(
        doc_id=doc,
        block_id=block,
        char_start=start,
        char_end=end,
        quote_sha256=digest,
        quote=stored_quote,
        locator=loc,
    )


def register_document(
    doc_id: str,
    version: str,
    *,
    scope_id: str = "scope:main",
    authority: str | None = None,
    effective_from: str | date | None = None,
    effective_to: str | date | None = None,
    content_sha256: str | None = None,
    metadata: Mapping[str, Any] | None = None,
    evidence: SourceSpan | Mapping[str, Any] | None = None,
    op_id: str | None = None,
    premise_refs: Sequence[JustificationRef] = (),
) -> GraphOp:
    """Build a ``REGISTER_DOCUMENT`` GraphOp for a document version.

    Args:
        doc_id: Logical document identifier.
        version: Profile-supplied version label.
        scope_id: Target scope identifier.
        authority: Optional authority precedence label (e.g. ``"published"``).
        effective_from: Optional valid-time start date (``YYYY-MM-DD``).
        effective_to: Optional valid-time exclusive end date (``YYYY-MM-DD``).
        content_sha256: Optional 64-character hex digest of document content.
        metadata: Optional structured metadata mapping.
        evidence: Optional source span or evidence mapping.
        op_id: Optional explicit operation identifier.
        premise_refs: Optional TMS premise references.

    Returns:
        A validated ``GraphOp`` with ``OpKind.REGISTER_DOCUMENT``.

    Raises:
        ValueError: If required fields, digests, or effective-date intervals are invalid.
    """
    doc = _require_non_empty(doc_id, "doc_id")
    ver = _require_non_empty(version, "version")
    scope = _require_non_empty(scope_id, "scope_id")
    norm_from = _validate_iso_date(effective_from, "effective_from")
    norm_to = _validate_iso_date(effective_to, "effective_to")
    if norm_from is not None and norm_to is not None and norm_from > norm_to:
        raise ValueError("effective_from must not be later than effective_to")

    payload: dict[str, Any] = {
        "doc_id": doc,
        "version": ver,
        "effective_from": norm_from,
        "effective_to": norm_to,
        "authority": authority,
    }
    if content_sha256 is not None:
        payload["content_sha256"] = _validate_hex64(content_sha256, "content_sha256")
    if metadata is not None:
        payload["metadata"] = dict(metadata)

    return GraphOp(
        op_kind=OpKind.REGISTER_DOCUMENT,
        scope_id=scope,
        target_id=doc,
        payload=payload,
        evidence=_coerce_evidence(evidence),
        op_id=op_id,
        premise_refs=_coerce_premise_refs(premise_refs),
    )


def retract_document(
    doc_id: str,
    version: str,
    *,
    reason: str,
    content_removed: bool = False,
    scope_id: str = "scope:main",
    evidence: SourceSpan | Mapping[str, Any] | None = None,
    op_id: str | None = None,
    premise_refs: Sequence[JustificationRef] = (),
) -> GraphOp:
    """Build a ``RETRACT_DOCUMENT`` GraphOp to tombstone a registered document version.

    Args:
        doc_id: Logical document identifier.
        version: Version label being retracted.
        reason: Non-empty explanation for the retraction.
        content_removed: Whether external source content was purged.
        scope_id: Target scope identifier.
        evidence: Optional source span or evidence mapping.
        op_id: Optional explicit operation identifier.
        premise_refs: Optional TMS premise references.

    Returns:
        A validated ``GraphOp`` with ``OpKind.RETRACT_DOCUMENT``.

    Raises:
        ValueError: If identifiers, reason, or flags are invalid.
    """
    doc = _require_non_empty(doc_id, "doc_id")
    ver = _require_non_empty(version, "version")
    why = _require_non_empty(reason, "reason")
    scope = _require_non_empty(scope_id, "scope_id")
    if not isinstance(content_removed, bool):
        raise ValueError("content_removed must be a boolean")

    return GraphOp(
        op_kind=OpKind.RETRACT_DOCUMENT,
        scope_id=scope,
        target_id=document_version_key(doc, ver),
        payload={
            "doc_id": doc,
            "version": ver,
            "reason": why,
            "content_removed": content_removed,
        },
        evidence=_coerce_evidence(evidence),
        op_id=op_id,
        premise_refs=_coerce_premise_refs(premise_refs),
    )


def supersede_document(
    doc_id: str,
    from_version: str,
    to_version: str,
    *,
    reason: str,
    effective_from: str | date | None = None,
    scope_id: str = "scope:main",
    evidence: SourceSpan | Mapping[str, Any] | None = None,
    op_id: str | None = None,
    premise_refs: Sequence[JustificationRef] = (),
) -> GraphOp:
    """Build a ``SUPERSEDE_DOCUMENT`` GraphOp linking an older version to its replacement.

    Args:
        doc_id: Logical document identifier.
        from_version: Superseded version label.
        to_version: Replacement version label (must differ from ``from_version``).
        reason: Non-empty explanation for supersession.
        effective_from: Optional ISO date when supersession takes effect.
        scope_id: Target scope identifier.
        evidence: Optional source span or evidence mapping.
        op_id: Optional explicit operation identifier.
        premise_refs: Optional TMS premise references.

    Returns:
        A validated ``GraphOp`` with ``OpKind.SUPERSEDE_DOCUMENT``.

    Raises:
        ValueError: If versions are empty or identical, or ``effective_from`` is invalid.
    """
    doc = _require_non_empty(doc_id, "doc_id")
    src_ver = _require_non_empty(from_version, "from_version")
    dst_ver = _require_non_empty(to_version, "to_version")
    why = _require_non_empty(reason, "reason")
    scope = _require_non_empty(scope_id, "scope_id")
    if src_ver == dst_ver:
        raise ValueError("from_version and to_version must differ")
    norm_from = _validate_iso_date(effective_from, "effective_from")

    payload: dict[str, Any] = {
        "doc_id": doc,
        "from_version": src_ver,
        "to_version": dst_ver,
        "reason": why,
    }
    if norm_from is not None:
        payload["effective_from"] = norm_from

    return GraphOp(
        op_kind=OpKind.SUPERSEDE_DOCUMENT,
        scope_id=scope,
        target_id=document_version_key(doc, dst_ver),
        payload=payload,
        evidence=_coerce_evidence(evidence),
        op_id=op_id,
        premise_refs=_coerce_premise_refs(premise_refs),
    )


def open_scope(
    scope_id: str,
    scope_kind: ScopeKind | str,
    *,
    parent_scope_id: str | None = None,
    title: str | None = None,
    lifecycle: ScopeStatus | str = ScopeStatus.ACTIVE,
    evidence: SourceSpan | Mapping[str, Any] | None = None,
    op_id: str | None = None,
    premise_refs: Sequence[JustificationRef] = (),
) -> GraphOp:
    """Build an ``OPEN_SCOPE`` GraphOp to introduce a new ATMS/narrative scope.

    Args:
        scope_id: Non-empty unique scope identifier.
        scope_kind: Profile-admitted scope kind string or ``ScopeKind``.
        parent_scope_id: Optional parent scope identifier.
        title: Optional human-readable scope title.
        lifecycle: Initial lifecycle status (defaults to ``ScopeStatus.ACTIVE``).
        evidence: Optional source span or evidence mapping.
        op_id: Optional explicit operation identifier.
        premise_refs: Optional TMS premise references.

    Returns:
        A validated ``GraphOp`` with ``OpKind.OPEN_SCOPE``.

    Raises:
        ValueError: If ``scope_id``, ``scope_kind``, or ``lifecycle`` is empty.
    """
    scope = _require_non_empty(scope_id, "scope_id")
    kind = _require_non_empty(str(scope_kind), "scope_kind")
    life = _require_non_empty(str(lifecycle), "lifecycle")

    payload: dict[str, Any] = {
        "scope_kind": kind,
        "lifecycle": life,
    }
    if parent_scope_id is not None:
        payload["parent_scope_id"] = _require_non_empty(parent_scope_id, "parent_scope_id")
    if title is not None:
        payload["title"] = title

    return GraphOp(
        op_kind=OpKind.OPEN_SCOPE,
        scope_id=scope,
        target_id=scope,
        payload=payload,
        evidence=_coerce_evidence(evidence),
        op_id=op_id,
        premise_refs=_coerce_premise_refs(premise_refs),
    )


def close_scope(
    scope_id: str,
    resolution_status: ScopeStatus | str,
    *,
    evidence: SourceSpan | Mapping[str, Any] | None = None,
    op_id: str | None = None,
    premise_refs: Sequence[JustificationRef] = (),
) -> GraphOp:
    """Build a ``CLOSE_SCOPE`` GraphOp to transition a scope's resolution status.

    Args:
        scope_id: Target scope identifier.
        resolution_status: One of ``popped``, ``refuted``, ``open``, or ``merged``.
        evidence: Optional source span or evidence mapping.
        op_id: Optional explicit operation identifier.
        premise_refs: Optional TMS premise references.

    Returns:
        A validated ``GraphOp`` with ``OpKind.CLOSE_SCOPE``.

    Raises:
        ValueError: If ``scope_id`` is empty or ``resolution_status`` is invalid.
    """
    scope = _require_non_empty(scope_id, "scope_id")
    status = str(resolution_status)
    if status not in _VALID_CLOSE_STATUSES:
        raise ValueError(
            f"Invalid resolution_status {status!r}; expected one of {sorted(_VALID_CLOSE_STATUSES)}"
        )

    return GraphOp(
        op_kind=OpKind.CLOSE_SCOPE,
        scope_id=scope,
        target_id=scope,
        payload={"resolution_status": status},
        evidence=_coerce_evidence(evidence),
        op_id=op_id,
        premise_refs=_coerce_premise_refs(premise_refs),
    )


def cite_scope(
    from_scope_id: str,
    target_scope_id: str,
    citation_kind: str,
    *,
    anchor_id: str | None = None,
    target_entity_id: str | None = None,
    scope_id: str | None = None,
    evidence: SourceSpan | Mapping[str, Any] | None = None,
    op_id: str | None = None,
    premise_refs: Sequence[JustificationRef] = (),
) -> GraphOp:
    """Build a ``CITE_SCOPE`` GraphOp connecting one scope to another.

    Args:
        from_scope_id: Citing source scope identifier.
        target_scope_id: Cited destination scope identifier.
        citation_kind: Non-empty citation classification label.
        anchor_id: Optional anchor identifier inside the target scope.
        target_entity_id: Optional entity identifier associated with the citation.
        scope_id: Optional GraphOp ``scope_id`` (defaults to ``from_scope_id``).
        evidence: Optional source span or evidence mapping.
        op_id: Optional explicit operation identifier.
        premise_refs: Optional TMS premise references.

    Returns:
        A validated ``GraphOp`` with ``OpKind.CITE_SCOPE``.

    Raises:
        ValueError: If required scope or citation identifiers are empty.
    """
    src_scope = _require_non_empty(from_scope_id, "from_scope_id")
    dst_scope = _require_non_empty(target_scope_id, "target_scope_id")
    kind = _require_non_empty(citation_kind, "citation_kind")
    op_scope = _require_non_empty(scope_id if scope_id is not None else src_scope, "scope_id")

    payload: dict[str, Any] = {
        "from_scope_id": src_scope,
        "target_scope_id": dst_scope,
        "citation_kind": kind,
    }
    if anchor_id is not None:
        payload["anchor_id"] = _require_non_empty(anchor_id, "anchor_id")
    if target_entity_id is not None:
        payload["target_entity_id"] = _require_non_empty(target_entity_id, "target_entity_id")

    return GraphOp(
        op_kind=OpKind.CITE_SCOPE,
        scope_id=op_scope,
        target_id=dst_scope,
        payload=payload,
        evidence=_coerce_evidence(evidence),
        op_id=op_id,
        premise_refs=_coerce_premise_refs(premise_refs),
    )


def add_entity(
    entity_id: str,
    entity_type: str,
    *,
    scope_id: str = "scope:main",
    canonical_name_id: str | None = None,
    evidence: SourceSpan | Mapping[str, Any] | None = None,
    op_id: str | None = None,
    premise_refs: Sequence[JustificationRef] = (),
) -> GraphOp:
    """Build an ``ADD_ENTITY`` GraphOp introducing a graph entity.

    Args:
        entity_id: Non-empty unique entity identifier.
        entity_type: Profile-admitted entity type label.
        scope_id: Owning scope identifier.
        canonical_name_id: Optional canonical ``EntityName`` identifier.
        evidence: Optional source span or evidence mapping.
        op_id: Optional explicit operation identifier.
        premise_refs: Optional TMS premise references.

    Returns:
        A validated ``GraphOp`` with ``OpKind.ADD_ENTITY``.

    Raises:
        ValueError: If ``entity_id``, ``entity_type``, or ``scope_id`` is empty.
    """
    eid = _require_non_empty(entity_id, "entity_id")
    etype = _require_non_empty(entity_type, "entity_type")
    scope = _require_non_empty(scope_id, "scope_id")

    payload: dict[str, Any] = {
        "entity_id": eid,
        "entity_type": etype,
    }
    if canonical_name_id is not None:
        payload["canonical_name_id"] = _require_non_empty(canonical_name_id, "canonical_name_id")

    return GraphOp(
        op_kind=OpKind.ADD_ENTITY,
        scope_id=scope,
        target_id=eid,
        payload=payload,
        evidence=_coerce_evidence(evidence),
        op_id=op_id,
        premise_refs=_coerce_premise_refs(premise_refs),
    )


def add_name(
    entity_id: str,
    display_text: str,
    *,
    name_id: str | None = None,
    name_kind: str = "alias",
    scope_id: str = "scope:main",
    evidence: SourceSpan | Mapping[str, Any] | None = None,
    op_id: str | None = None,
    premise_refs: Sequence[JustificationRef] = (),
) -> GraphOp:
    """Build an ``ADD_NAME`` GraphOp attaching a display name or alias to an entity.

    Args:
        entity_id: Target entity identifier.
        display_text: Non-empty display text for the name.
        name_id: Optional explicit name identifier (auto-generated ULID when omitted).
        name_kind: Name category label (defaults to ``"alias"``).
        scope_id: Target scope identifier.
        evidence: Optional source span or evidence mapping.
        op_id: Optional explicit operation identifier.
        premise_refs: Optional TMS premise references.

    Returns:
        A validated ``GraphOp`` with ``OpKind.ADD_NAME``.

    Raises:
        ValueError: If required strings are empty.
    """
    eid = _require_non_empty(entity_id, "entity_id")
    text = _require_non_empty(display_text, "display_text")
    nkind = _require_non_empty(name_kind, "name_kind")
    scope = _require_non_empty(scope_id, "scope_id")
    nid = f"nm_{new_ulid()}" if name_id is None else _require_non_empty(name_id, "name_id")

    return GraphOp(
        op_kind=OpKind.ADD_NAME,
        scope_id=scope,
        target_id=nid,
        payload={
            "name_id": nid,
            "entity_id": eid,
            "display_text": text,
            "name_kind": nkind,
        },
        evidence=_coerce_evidence(evidence),
        op_id=op_id,
        premise_refs=_coerce_premise_refs(premise_refs),
    )


def add_mention(
    source_span: SourceSpan | Mapping[str, Any],
    surface: str,
    mention_kind: MentionKind | str,
    *,
    entity_id: str | None = None,
    mention_id: str | None = None,
    scope_id: str = "scope:main",
    span_policy: SpanPolicy | None = None,
    default_doc_id: str = "",
    evidence: SourceSpan | Mapping[str, Any] | None = None,
    op_id: str | None = None,
    premise_refs: Sequence[JustificationRef] = (),
) -> GraphOp:
    """Build an ``ADD_MENTION`` GraphOp with K-2 pure mention-ID enforcement.

    When ``mention_id`` is omitted, it is deterministically derived from ``source_span``
    via ``span_policy`` (or ``GenericSpanPolicy`` / ``make_mention_id``). When supplied,
    it must match the deterministic hash and must never embed ``entity_id``.

    Args:
        source_span: ``SourceSpan`` or raw span mapping locating the mention.
        surface: Non-empty surface text of the mention.
        mention_kind: Profile-admitted mention category.
        entity_id: Optional initially bound entity ID (``None`` for deferred binding).
        mention_id: Optional explicit mention ID checked against the span policy.
        scope_id: Target scope identifier.
        span_policy: Optional profile ``SpanPolicy`` used to parse and hash the span.
        default_doc_id: Fallback ``doc_id`` when ``source_span`` is a mapping omitting it.
        evidence: Optional source span or evidence mapping.
        op_id: Optional explicit operation identifier.
        premise_refs: Optional TMS premise references.

    Returns:
        A validated ``GraphOp`` with ``OpKind.ADD_MENTION``.

    Raises:
        ValueError: If the span is malformed, ``mention_id`` violates K-2 purity, or
            required fields are empty.
    """
    surf = _require_non_empty(surface, "surface")
    mkind = _require_non_empty(str(mention_kind), "mention_kind")
    scope = _require_non_empty(scope_id, "scope_id")
    policy: SpanPolicy = span_policy or GenericSpanPolicy()

    if isinstance(source_span, SourceSpan):
        policy.validate(source_span)
        span = source_span
    elif isinstance(source_span, Mapping):
        span = policy.parse(source_span, default_doc_id=default_doc_id)
    else:
        raise ValueError("source_span must be a SourceSpan or mapping")

    expected_id = policy.mention_id(span, default_doc_id=default_doc_id or span.doc_id)
    if mention_id is not None:
        provided_id = _require_non_empty(mention_id, "mention_id")
        if provided_id != expected_id:
            raise ValueError(
                f"mention_id {provided_id!r} does not match deterministic span hash {expected_id!r}"
            )
    if isinstance(entity_id, str) and len(entity_id) >= 3 and entity_id in expected_id:
        raise ValueError("mention_id must never embed entity_id")

    return GraphOp(
        op_kind=OpKind.ADD_MENTION,
        scope_id=scope,
        target_id=expected_id,
        payload={
            "mention_id": expected_id,
            "source_span": span.to_dict(include_quote=True),
            "surface": surf,
            "mention_kind": mkind,
            "entity_id": entity_id,
        },
        evidence=_coerce_evidence(evidence),
        op_id=op_id,
        premise_refs=_coerce_premise_refs(premise_refs),
    )


def bind_mention(
    mention_id: str,
    entity_id: str | None,
    *,
    binding_status: BindingStatus | str | None = None,
    binding_id: str | None = None,
    scope_id: str = "scope:main",
    evidence: SourceSpan | Mapping[str, Any] | None = None,
    op_id: str | None = None,
    premise_refs: Sequence[JustificationRef] = (),
) -> GraphOp:
    """Build a ``BIND_MENTION`` GraphOp to bind, rebind, or unbind a mention.

    Args:
        mention_id: Target mention identifier.
        entity_id: Target entity identifier, or ``None`` for an unresolved binding.
        binding_status: Optional explicit ``BindingStatus`` (auto-inferred at commit
            time when omitted).
        binding_id: Optional explicit binding row identifier.
        scope_id: Target scope identifier.
        evidence: Optional source span or evidence mapping.
        op_id: Optional explicit operation identifier.
        premise_refs: Optional TMS premise references.

    Returns:
        A validated ``GraphOp`` with ``OpKind.BIND_MENTION``.

    Raises:
        ValueError: If ``mention_id`` or ``scope_id`` is empty, or ``binding_status``
            is invalid.
    """
    mid = _require_non_empty(mention_id, "mention_id")
    scope = _require_non_empty(scope_id, "scope_id")

    payload: dict[str, Any] = {
        "mention_id": mid,
        "entity_id": entity_id,
    }
    if binding_status is not None:
        try:
            payload["binding_status"] = str(BindingStatus(str(binding_status)))
        except ValueError as exc:
            raise ValueError(f"Invalid binding_status: {binding_status!r}") from exc
    if binding_id is not None:
        payload["binding_id"] = _require_non_empty(binding_id, "binding_id")

    return GraphOp(
        op_kind=OpKind.BIND_MENTION,
        scope_id=scope,
        target_id=mid,
        payload=payload,
        evidence=_coerce_evidence(evidence),
        op_id=op_id,
        premise_refs=_coerce_premise_refs(premise_refs),
    )


def demote_descriptor(
    entity_id: str,
    *,
    reason: str = "descriptor",
    scope_id: str = "scope:main",
    evidence: SourceSpan | Mapping[str, Any] | None = None,
    op_id: str | None = None,
    premise_refs: Sequence[JustificationRef] = (),
) -> GraphOp:
    """Build a ``DEMOTE_DESCRIPTOR`` GraphOp marking an entity as a non-referential descriptor.

    Args:
        entity_id: Target entity identifier.
        reason: Non-empty reason for demotion.
        scope_id: Target scope identifier.
        evidence: Optional source span or evidence mapping.
        op_id: Optional explicit operation identifier.
        premise_refs: Optional TMS premise references.

    Returns:
        A validated ``GraphOp`` with ``OpKind.DEMOTE_DESCRIPTOR``.

    Raises:
        ValueError: If ``entity_id``, ``reason``, or ``scope_id`` is empty.
    """
    eid = _require_non_empty(entity_id, "entity_id")
    why = _require_non_empty(reason, "reason")
    scope = _require_non_empty(scope_id, "scope_id")

    return GraphOp(
        op_kind=OpKind.DEMOTE_DESCRIPTOR,
        scope_id=scope,
        target_id=eid,
        payload={"entity_id": eid, "reason": why},
        evidence=_coerce_evidence(evidence),
        op_id=op_id,
        premise_refs=_coerce_premise_refs(premise_refs),
    )


def set_entity_state(
    entity_id: str,
    state_key: str,
    state_val: Any,
    *,
    scope_id: str = "scope:main",
    evidence: SourceSpan | Mapping[str, Any] | None = None,
    op_id: str | None = None,
    premise_refs: Sequence[JustificationRef] = (),
) -> GraphOp:
    """Build a ``SET_ENTITY_STATE`` GraphOp appending a scoped state transition.

    Args:
        entity_id: Target entity identifier.
        state_key: Non-empty state attribute key (e.g. ``"vital"``).
        state_val: JSON-serializable state value.
        scope_id: Target scope identifier.
        evidence: Optional source span or evidence mapping.
        op_id: Optional explicit operation identifier.
        premise_refs: Optional TMS premise references.

    Returns:
        A validated ``GraphOp`` with ``OpKind.SET_ENTITY_STATE``.

    Raises:
        ValueError: If ``entity_id``, ``state_key``, or ``scope_id`` is empty.
    """
    eid = _require_non_empty(entity_id, "entity_id")
    skey = _require_non_empty(state_key, "state_key")
    scope = _require_non_empty(scope_id, "scope_id")

    return GraphOp(
        op_kind=OpKind.SET_ENTITY_STATE,
        scope_id=scope,
        target_id=eid,
        payload={
            "entity_id": eid,
            "state_key": skey,
            "state_val": state_val,
        },
        evidence=_coerce_evidence(evidence),
        op_id=op_id,
        premise_refs=_coerce_premise_refs(premise_refs),
    )


def add_assertion(
    subject_id: str,
    predicate: str,
    object_ref: str,
    *,
    assertion_id: str | None = None,
    epistemic_status: EpistemicStatus | str = EpistemicStatus.OBSERVED,
    scope_id: str = "scope:main",
    evidence_kind: str | None = None,
    mention_ids: Sequence[str] = (),
    qualifier: Mapping[str, Any] | None = None,
    subject_version: str | None = None,
    object_version: str | None = None,
    effective_from: str | date | None = None,
    effective_to: str | date | None = None,
    evidence: SourceSpan | Mapping[str, Any] | None = None,
    op_id: str | None = None,
    premise_refs: Sequence[JustificationRef] = (),
) -> GraphOp:
    """Build an ``ADD_ASSERTION`` GraphOp recording a grounded assertion.

    Args:
        subject_id: Subject entity or document identifier.
        predicate: Relationship or property predicate.
        object_ref: Target entity, document, or literal reference.
        assertion_id: Optional explicit assertion ID (auto-generated when omitted).
        epistemic_status: Initial ``EpistemicStatus`` (defaults to ``OBSERVED``).
        scope_id: Target scope identifier.
        evidence_kind: Optional evidence kind (defaults to profile default at staging).
        mention_ids: Mention IDs supporting this assertion (auto-linked in TMS).
        qualifier: Optional structured qualifier dictionary.
        subject_version: Optional version label when ``subject_id`` is a document.
        object_version: Optional version label when ``object_ref`` is a document.
        effective_from: Optional claim-level valid-time start date (``YYYY-MM-DD``).
        effective_to: Optional claim-level valid-time exclusive end date (``YYYY-MM-DD``).
        evidence: Optional source span or evidence mapping.
        op_id: Optional explicit operation identifier.
        premise_refs: Optional TMS premise references.

    Returns:
        A validated ``GraphOp`` with ``OpKind.ADD_ASSERTION``.

    Raises:
        ValueError: If required fields, epistemic status, version strings, or valid-time
            intervals are invalid.
    """
    subj = _require_non_empty(subject_id, "subject_id")
    pred = _require_non_empty(predicate, "predicate")
    obj = _require_non_empty(object_ref, "object_ref")
    scope = _require_non_empty(scope_id, "scope_id")
    status = _validate_epistemic_status(epistemic_status, "epistemic_status")
    aid = (
        f"ast_{new_ulid()}"
        if assertion_id is None
        else _require_non_empty(assertion_id, "assertion_id")
    )

    norm_from = _validate_iso_date(effective_from, "effective_from")
    norm_to = _validate_iso_date(effective_to, "effective_to")
    if norm_from is not None and norm_to is not None and norm_from > norm_to:
        raise ValueError("effective_from must not be later than effective_to")

    payload: dict[str, Any] = {
        "assertion_id": aid,
        "subject_id": subj,
        "predicate": pred,
        "object_ref": obj,
        "epistemic_status": status,
    }
    if evidence_kind is not None:
        payload["evidence_kind"] = _require_non_empty(evidence_kind, "evidence_kind")
    if mention_ids:
        payload["mention_ids"] = [_require_non_empty(mid, "mention_ids") for mid in mention_ids]
    if qualifier is not None:
        payload["qualifier"] = dict(qualifier)
    if subject_version is not None:
        payload["subject_version"] = _require_non_empty(subject_version, "subject_version").strip()
    if object_version is not None:
        payload["object_version"] = _require_non_empty(object_version, "object_version").strip()
    if norm_from is not None:
        payload["effective_from"] = norm_from
    if norm_to is not None:
        payload["effective_to"] = norm_to

    return GraphOp(
        op_kind=OpKind.ADD_ASSERTION,
        scope_id=scope,
        target_id=aid,
        payload=payload,
        evidence=_coerce_evidence(evidence),
        op_id=op_id,
        premise_refs=_coerce_premise_refs(premise_refs),
    )


def transition_assertion(
    assertion_id: str,
    to_status: EpistemicStatus | str,
    *,
    reason: str = "",
    transition_id: str | None = None,
    scope_id: str = "scope:main",
    evidence: SourceSpan | Mapping[str, Any] | None = None,
    op_id: str | None = None,
    premise_refs: Sequence[JustificationRef] = (),
) -> GraphOp:
    """Build a ``TRANSITION_ASSERTION`` GraphOp updating an assertion's epistemic status.

    Args:
        assertion_id: Target assertion identifier.
        to_status: Destination ``EpistemicStatus``.
        reason: Optional explanation for the status transition.
        transition_id: Optional explicit transition record identifier.
        scope_id: Target scope identifier.
        evidence: Optional source span or evidence mapping.
        op_id: Optional explicit operation identifier.
        premise_refs: Optional TMS premise references.

    Returns:
        A validated ``GraphOp`` with ``OpKind.TRANSITION_ASSERTION``.

    Raises:
        ValueError: If ``assertion_id`` or ``scope_id`` is empty, or ``to_status`` is invalid.
    """
    aid = _require_non_empty(assertion_id, "assertion_id")
    scope = _require_non_empty(scope_id, "scope_id")
    status = _validate_epistemic_status(to_status, "to_status")

    payload: dict[str, Any] = {
        "assertion_id": aid,
        "to_status": status,
        "reason": reason,
    }
    if transition_id is not None:
        payload["transition_id"] = _require_non_empty(transition_id, "transition_id")

    return GraphOp(
        op_kind=OpKind.TRANSITION_ASSERTION,
        scope_id=scope,
        target_id=aid,
        payload=payload,
        evidence=_coerce_evidence(evidence),
        op_id=op_id,
        premise_refs=_coerce_premise_refs(premise_refs),
    )


def link_identity(
    left_id: str,
    right_id: str,
    relation: str,
    *,
    link_id: str | None = None,
    epistemic_status: EpistemicStatus | str = EpistemicStatus.OBSERVED,
    frame_id: str | None = None,
    scope_id: str = "scope:main",
    evidence: SourceSpan | Mapping[str, Any] | None = None,
    op_id: str | None = None,
    premise_refs: Sequence[JustificationRef] = (),
) -> GraphOp:
    """Build a ``LINK_IDENTITY`` GraphOp asserting ``SAME_AS`` or ``DISTINCT`` identity.

    Args:
        left_id: Left entity identifier.
        right_id: Right entity identifier.
        relation: Identity relation (``"SAME_AS"`` or ``"DISTINCT"``).
        link_id: Optional explicit link identifier (auto-generated when omitted).
        epistemic_status: Epistemic status of the link (defaults to ``OBSERVED``).
        frame_id: Optional framing scope/context identifier.
        scope_id: Target scope identifier.
        evidence: Optional source span or evidence mapping.
        op_id: Optional explicit operation identifier.
        premise_refs: Optional TMS premise references.

    Returns:
        A validated ``GraphOp`` with ``OpKind.LINK_IDENTITY``.

    Raises:
        ValueError: If endpoints are empty, ``relation`` is unsupported, or
            ``epistemic_status`` is invalid.
    """
    left = _require_non_empty(left_id, "left_id")
    right = _require_non_empty(right_id, "right_id")
    scope = _require_non_empty(scope_id, "scope_id")
    if relation not in _VALID_IDENTITY_RELATIONS:
        raise ValueError(
            f"Unsupported identity relation {relation!r}; expected 'SAME_AS' or 'DISTINCT'"
        )
    status = _validate_epistemic_status(epistemic_status, "epistemic_status")
    lid = f"lnk_{new_ulid()}" if link_id is None else _require_non_empty(link_id, "link_id")

    payload: dict[str, Any] = {
        "link_id": lid,
        "left_id": left,
        "right_id": right,
        "relation": relation,
        "epistemic_status": status,
    }
    if frame_id is not None:
        payload["frame_id"] = _require_non_empty(frame_id, "frame_id")

    return GraphOp(
        op_kind=OpKind.LINK_IDENTITY,
        scope_id=scope,
        target_id=lid,
        payload=payload,
        evidence=_coerce_evidence(evidence),
        op_id=op_id,
        premise_refs=_coerce_premise_refs(premise_refs),
    )


def split_entity(
    source_entity_id: str,
    new_entity_id: str,
    reassigned_mention_ids: Sequence[str],
    *,
    new_entity_type: str | None = None,
    new_canonical_name_id: str | None = None,
    reassign_assertion_ids: Sequence[str] = (),
    reassign_name_ids: Sequence[str] = (),
    scope_id: str = "scope:main",
    evidence: SourceSpan | Mapping[str, Any] | None = None,
    op_id: str | None = None,
    premise_refs: Sequence[JustificationRef] = (),
) -> GraphOp:
    """Build a ``SPLIT_ENTITY`` GraphOp separating mentions into a new entity (K-4).

    Args:
        source_entity_id: Existing entity identifier being split.
        new_entity_id: Newly introduced entity identifier (must differ from source).
        reassigned_mention_ids: Non-empty sequence of mention IDs moved to ``new_entity_id``.
        new_entity_type: Optional entity type for the new entity.
        new_canonical_name_id: Optional canonical name ID for the new entity.
        reassign_assertion_ids: Optional explicit assertion IDs to re-attribute (used by
            ``GenericSplitPolicy``).
        reassign_name_ids: Optional explicit name IDs to reassign.
        scope_id: Target scope identifier.
        evidence: Optional source span or evidence mapping.
        op_id: Optional explicit operation identifier.
        premise_refs: Optional TMS premise references.

    Returns:
        A validated ``GraphOp`` with ``OpKind.SPLIT_ENTITY``.

    Raises:
        ValueError: If source and target IDs match or ``reassigned_mention_ids`` is empty.
    """
    src = _require_non_empty(source_entity_id, "source_entity_id")
    new = _require_non_empty(new_entity_id, "new_entity_id")
    scope = _require_non_empty(scope_id, "scope_id")
    if src == new:
        raise ValueError("source_entity_id and new_entity_id must differ")
    if isinstance(reassigned_mention_ids, (str, bytes)) or not reassigned_mention_ids:
        raise ValueError("reassigned_mention_ids must be a non-empty sequence of mention IDs")
    mids = [_require_non_empty(mid, "reassigned_mention_ids") for mid in reassigned_mention_ids]

    payload: dict[str, Any] = {
        "source_entity_id": src,
        "new_entity_id": new,
        "reassigned_mention_ids": mids,
    }
    if new_entity_type is not None:
        payload["new_entity_type"] = _require_non_empty(new_entity_type, "new_entity_type")
    if new_canonical_name_id is not None:
        payload["new_canonical_name_id"] = _require_non_empty(
            new_canonical_name_id, "new_canonical_name_id"
        )
    if reassign_assertion_ids:
        payload["reassign_assertion_ids"] = [
            _require_non_empty(aid, "reassign_assertion_ids") for aid in reassign_assertion_ids
        ]
    if reassign_name_ids:
        payload["reassign_name_ids"] = [
            _require_non_empty(nid, "reassign_name_ids") for nid in reassign_name_ids
        ]

    return GraphOp(
        op_kind=OpKind.SPLIT_ENTITY,
        scope_id=scope,
        target_id=src,
        payload=payload,
        evidence=_coerce_evidence(evidence),
        op_id=op_id,
        premise_refs=_coerce_premise_refs(premise_refs),
    )


def cherry_pick_op(
    source_op_id: str,
    target_scope_id: str,
    *,
    inheritance_kind: str = "carry_over",
    scope_id: str | None = None,
    evidence: SourceSpan | Mapping[str, Any] | None = None,
    op_id: str | None = None,
    premise_refs: Sequence[JustificationRef] = (),
) -> GraphOp:
    """Build a ``CHERRY_PICK_OP`` GraphOp carrying an operation into another scope.

    Args:
        source_op_id: Committed ``op_id`` to copy into ``target_scope_id``.
        target_scope_id: Destination scope identifier.
        inheritance_kind: Inheritance annotation (defaults to ``"carry_over"``).
        scope_id: Optional GraphOp ``scope_id`` (defaults to ``target_scope_id``).
        evidence: Optional source span or evidence mapping.
        op_id: Optional explicit operation identifier.
        premise_refs: Optional TMS premise references.

    Returns:
        A validated ``GraphOp`` with ``OpKind.CHERRY_PICK_OP``.

    Raises:
        ValueError: If identifiers or ``inheritance_kind`` are empty.
    """
    src_op = _require_non_empty(source_op_id, "source_op_id")
    dst_scope = _require_non_empty(target_scope_id, "target_scope_id")
    inh = _require_non_empty(inheritance_kind, "inheritance_kind")
    op_scope = _require_non_empty(scope_id if scope_id is not None else dst_scope, "scope_id")

    return GraphOp(
        op_kind=OpKind.CHERRY_PICK_OP,
        scope_id=op_scope,
        target_id=src_op,
        payload={
            "source_op_id": src_op,
            "target_scope_id": dst_scope,
            "inheritance_kind": inh,
        },
        evidence=_coerce_evidence(evidence),
        op_id=op_id,
        premise_refs=_coerce_premise_refs(premise_refs),
    )


def correct_commit(
    target_commit_id: str,
    superseded_op_id: str,
    replacement_ops: Sequence[GraphOp | Mapping[str, Any]],
    *,
    reason: str,
    scope_id: str = "scope:main",
    evidence: SourceSpan | Mapping[str, Any] | None = None,
    op_id: str | None = None,
    premise_refs: Sequence[JustificationRef] = (),
) -> GraphOp:
    """Build a ``CORRECT_COMMIT`` GraphOp appending a non-destructive correction (K-1).

    Args:
        target_commit_id: Commit ID containing the operation being superseded.
        superseded_op_id: Operation ID superseded by this correction.
        replacement_ops: Sequence of replacement ``GraphOp`` or raw op dictionaries.
        reason: Non-empty explanation for the correction.
        scope_id: Target scope identifier.
        evidence: Optional source span or evidence mapping.
        op_id: Optional explicit operation identifier.
        premise_refs: Optional TMS premise references.

    Returns:
        A validated ``GraphOp`` with ``OpKind.CORRECT_COMMIT``.

    Raises:
        ValueError: If identifiers, ``reason``, or ``replacement_ops`` entries are invalid.
    """
    target_cid = _require_non_empty(target_commit_id, "target_commit_id")
    sup_op = _require_non_empty(superseded_op_id, "superseded_op_id")
    why = _require_non_empty(reason, "reason")
    scope = _require_non_empty(scope_id, "scope_id")
    if isinstance(replacement_ops, (str, bytes)):
        raise ValueError("replacement_ops must be a sequence of GraphOp or mapping objects")

    serialized: list[dict[str, Any]] = []
    for item in replacement_ops:
        if isinstance(item, GraphOp):
            serialized.append(item.to_dict())
        elif isinstance(item, Mapping):
            serialized.append(dict(item))
        else:
            raise ValueError(
                f"replacement_ops entries must be GraphOp or mapping, got {type(item)!r}"
            )

    return GraphOp(
        op_kind=OpKind.CORRECT_COMMIT,
        scope_id=scope,
        target_id=sup_op,
        payload={
            "target_commit_id": target_cid,
            "superseded_op_id": sup_op,
            "replacement_ops": serialized,
            "reason": why,
        },
        evidence=_coerce_evidence(evidence),
        op_id=op_id,
        premise_refs=_coerce_premise_refs(premise_refs),
    )


__all__ = [
    "add_assertion",
    "add_entity",
    "add_mention",
    "add_name",
    "bind_mention",
    "cherry_pick_op",
    "close_scope",
    "correct_commit",
    "demote_descriptor",
    "link_identity",
    "make_source_span",
    "open_scope",
    "register_document",
    "retract_document",
    "set_entity_state",
    "split_entity",
    "supersede_document",
    "transition_assertion",
]
