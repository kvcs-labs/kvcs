# SPDX-License-Identifier: Apache-2.0
"""Immutable typed projection views and query helpers over ProjectedState."""

from __future__ import annotations

from collections.abc import Iterator, Mapping
from dataclasses import dataclass, field
from types import MappingProxyType
from typing import Any

from kvcs_core.models import TERMINAL_EPISTEMIC_STATUSES
from kvcs_core.projector import ProjectedState, project_state

_EMPTY_MAP: Mapping[str, Any] = MappingProxyType({})
_TERMINAL_STATUS_STRINGS: frozenset[str] = frozenset(str(s) for s in TERMINAL_EPISTEMIC_STATUSES)
_VALID_TIME_MODES: frozenset[str] = frozenset({"strict", "ignore"})


class _DocumentVersionMap(Mapping[str, tuple["DocumentVersionView", ...]]):
    """Immutable mapping of ``doc_id`` to version history that is also callable by ``doc_id``."""

    __slots__ = ("_data",)

    def __init__(self, data: Mapping[str, tuple[DocumentVersionView, ...]]) -> None:
        self._data: Mapping[str, tuple[DocumentVersionView, ...]] = MappingProxyType(dict(data))

    def __getitem__(self, key: str) -> tuple[DocumentVersionView, ...]:
        return self._data[key]

    def __iter__(self) -> Iterator[str]:
        return iter(self._data)

    def __len__(self) -> int:
        return len(self._data)

    def __call__(self, doc_id: str) -> tuple[DocumentVersionView, ...]:
        """Return all registered versions for *doc_id* in registration order."""
        return self._data.get(doc_id, ())

    def __repr__(self) -> str:
        return repr(self._data)


def _freeze_value(value: Any) -> Any:
    """Recursively freeze mappings and sequences into immutable views."""
    if isinstance(value, MappingProxyType):
        return value
    if isinstance(value, Mapping):
        return MappingProxyType({k: _freeze_value(v) for k, v in value.items()})
    if isinstance(value, (list, tuple)):
        return tuple(_freeze_value(v) for v in value)
    return value


@dataclass(frozen=True, slots=True)
class DocumentVersionView:
    """Immutable view of a registered document version."""

    doc_id: str
    version: str
    version_key: str
    effective_from: str | None = None
    effective_to: str | None = None
    authority: str | None = None
    content_sha256: str = ""
    metadata: Mapping[str, Any] = field(default_factory=lambda: _EMPTY_MAP)
    introduced_commit_id: str = ""
    reveal_ordinal: int = 0
    retracted: bool = False
    retraction_reason: str | None = None
    retracted_commit_id: str | None = None
    retracted_reveal_ordinal: int | None = None
    content_removed: bool = False
    tombstone: bool = False

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> DocumentVersionView:
        """Build a ``DocumentVersionView`` from a projected document version mapping."""
        return cls(
            doc_id=str(data["doc_id"]),
            version=str(data["version"]),
            version_key=str(data["version_key"]),
            effective_from=data.get("effective_from"),
            effective_to=data.get("effective_to"),
            authority=data.get("authority"),
            content_sha256=str(data.get("content_sha256") or ""),
            metadata=_freeze_value(data.get("metadata") or {}),
            introduced_commit_id=str(data.get("introduced_commit_id") or ""),
            reveal_ordinal=int(data.get("reveal_ordinal", 0)),
            retracted=bool(data.get("retracted", False)),
            retraction_reason=data.get("retraction_reason"),
            retracted_commit_id=data.get("retracted_commit_id"),
            retracted_reveal_ordinal=(
                int(data["retracted_reveal_ordinal"])
                if data.get("retracted_reveal_ordinal") is not None
                else None
            ),
            content_removed=bool(data.get("content_removed", False)),
            tombstone=bool(data.get("tombstone", False)),
        )


@dataclass(frozen=True, slots=True)
class DocumentRetractionView:
    """Immutable view of a document version retraction tombstone."""

    version_key: str
    doc_id: str
    version: str
    reason: str
    content_removed: bool
    commit_id: str
    reveal_ordinal: int

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> DocumentRetractionView:
        """Build a ``DocumentRetractionView`` from a projected retraction mapping."""
        return cls(
            version_key=str(data["version_key"]),
            doc_id=str(data["doc_id"]),
            version=str(data["version"]),
            reason=str(data.get("reason") or ""),
            content_removed=bool(data.get("content_removed", False)),
            commit_id=str(data["commit_id"]),
            reveal_ordinal=int(data["reveal_ordinal"]),
        )


@dataclass(frozen=True, slots=True)
class DocumentSupersessionView:
    """Immutable view of an explicit document version supersession edge."""

    doc_id: str
    from_version_key: str
    to_version_key: str
    reason: str
    effective_from: str | None
    commit_id: str
    reveal_ordinal: int

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> DocumentSupersessionView:
        """Build a ``DocumentSupersessionView`` from a projected supersession mapping."""
        return cls(
            doc_id=str(data["doc_id"]),
            from_version_key=str(data["from_version_key"]),
            to_version_key=str(data["to_version_key"]),
            reason=str(data.get("reason") or ""),
            effective_from=data.get("effective_from"),
            commit_id=str(data["commit_id"]),
            reveal_ordinal=int(data["reveal_ordinal"]),
        )


@dataclass(frozen=True, slots=True)
class ScopeView:
    """Immutable view of an ATMS/narrative scope."""

    scope_id: str
    scope_kind: str
    parent_scope_id: str | None
    title: str
    status: str
    opened_commit_id: str | None = None
    closed_commit_id: str | None = None
    reveal_ordinal: int | None = None

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> ScopeView:
        """Build a ``ScopeView`` from a projected scope mapping."""
        return cls(
            scope_id=str(data["scope_id"]),
            scope_kind=str(data.get("scope_kind") or ""),
            parent_scope_id=data.get("parent_scope_id"),
            title=str(data.get("title") or data["scope_id"]),
            status=str(data.get("status") or ""),
            opened_commit_id=data.get("opened_commit_id"),
            closed_commit_id=data.get("closed_commit_id"),
            reveal_ordinal=(
                int(data["reveal_ordinal"]) if data.get("reveal_ordinal") is not None else None
            ),
        )


@dataclass(frozen=True, slots=True)
class ScopeCitationView:
    """Immutable view of a cross-scope citation edge."""

    op_id: str
    from_scope_id: str
    target_scope_id: str
    citation_kind: str
    anchor_id: str | None
    target_entity_id: str | None
    reveal_ordinal: int

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> ScopeCitationView:
        """Build a ``ScopeCitationView`` from a projected scope citation mapping."""
        return cls(
            op_id=str(data["op_id"]),
            from_scope_id=str(data["from_scope_id"]),
            target_scope_id=str(data["target_scope_id"]),
            citation_kind=str(data["citation_kind"]),
            anchor_id=data.get("anchor_id"),
            target_entity_id=data.get("target_entity_id"),
            reveal_ordinal=int(data["reveal_ordinal"]),
        )


@dataclass(frozen=True, slots=True)
class EntityView:
    """Immutable view of a projected graph entity."""

    entity_id: str
    entity_type: str
    scope_id: str
    canonical_name_id: str | None
    demoted_descriptor: bool
    introduced_commit_id: str
    first_reveal: int
    demote_reason: str | None = None
    split_from_entity_id: str | None = None

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> EntityView:
        """Build an ``EntityView`` from a projected entity mapping."""
        return cls(
            entity_id=str(data["entity_id"]),
            entity_type=str(data["entity_type"]),
            scope_id=str(data["scope_id"]),
            canonical_name_id=data.get("canonical_name_id"),
            demoted_descriptor=bool(data.get("demoted_descriptor", False)),
            introduced_commit_id=str(data["introduced_commit_id"]),
            first_reveal=int(data["first_reveal"]),
            demote_reason=data.get("demote_reason"),
            split_from_entity_id=data.get("split_from_entity_id"),
        )


@dataclass(frozen=True, slots=True)
class EntityNameView:
    """Immutable view of an entity display name or alias."""

    name_id: str
    entity_id: str
    display_text: str
    name_kind: str
    scope_id: str
    first_reveal: int
    evidence: Mapping[str, Any] = field(default_factory=lambda: _EMPTY_MAP)

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> EntityNameView:
        """Build an ``EntityNameView`` from a projected entity name mapping."""
        return cls(
            name_id=str(data["name_id"]),
            entity_id=str(data["entity_id"]),
            display_text=str(data["display_text"]),
            name_kind=str(data.get("name_kind") or "alias"),
            scope_id=str(data["scope_id"]),
            first_reveal=int(data["first_reveal"]),
            evidence=_freeze_value(data.get("evidence") or {}),
        )


@dataclass(frozen=True, slots=True)
class MentionView:
    """Immutable view of a K-2 pure span mention."""

    mention_id: str
    scope_id: str
    source_span: Mapping[str, Any]
    surface: str
    mention_kind: str
    introduced_commit_id: str
    reveal_ordinal: int

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> MentionView:
        """Build a ``MentionView`` from a projected mention mapping."""
        return cls(
            mention_id=str(data["mention_id"]),
            scope_id=str(data["scope_id"]),
            source_span=_freeze_value(data["source_span"]),
            surface=str(data["surface"]),
            mention_kind=str(data["mention_kind"]),
            introduced_commit_id=str(data["introduced_commit_id"]),
            reveal_ordinal=int(data["reveal_ordinal"]),
        )


@dataclass(frozen=True, slots=True)
class MentionBindingView:
    """Immutable view of the latest binding of a mention to an entity."""

    mention_id: str
    entity_id: str | None
    binding_status: str
    commit_id: str
    reveal_ordinal: int

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> MentionBindingView:
        """Build a ``MentionBindingView`` from a projected mention binding mapping."""
        return cls(
            mention_id=str(data["mention_id"]),
            entity_id=data.get("entity_id"),
            binding_status=str(data["binding_status"]),
            commit_id=str(data["commit_id"]),
            reveal_ordinal=int(data["reveal_ordinal"]),
        )


@dataclass(frozen=True, slots=True)
class EntityStateEntryView:
    """Immutable view of a single entry in an entity's scoped state history."""

    op_id: str
    entity_id: str
    scope_id: str
    state_key: str
    state_val: Any
    commit_id: str
    reveal_ordinal: int
    evidence: Mapping[str, Any] = field(default_factory=lambda: _EMPTY_MAP)

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> EntityStateEntryView:
        """Build an ``EntityStateEntryView`` from a projected state history entry."""
        return cls(
            op_id=str(data["op_id"]),
            entity_id=str(data["entity_id"]),
            scope_id=str(data["scope_id"]),
            state_key=str(data["state_key"]),
            state_val=_freeze_value(data.get("state_val")),
            commit_id=str(data["commit_id"]),
            reveal_ordinal=int(data["reveal_ordinal"]),
            evidence=_freeze_value(data.get("evidence") or {}),
        )


@dataclass(frozen=True, slots=True)
class AssertionView:
    """Immutable view of a projected assertion with optional version and valid-time metadata."""

    assertion_id: str
    scope_id: str
    subject_id: str
    predicate: str
    object_ref: str
    epistemic_status: str
    evidence_kind: str
    mention_ids: tuple[str, ...]
    qualifier: Mapping[str, Any]
    effective_from: str | None
    effective_to: str | None
    reveal_ordinal: int
    commit_id: str
    evidence: Mapping[str, Any]
    object_version: str | None = None
    object_version_key: str | None = None
    subject_version: str | None = None
    subject_version_key: str | None = None

    @property
    def is_active(self) -> bool:
        """Return ``True`` when the assertion is not in a terminal epistemic state."""
        return self.epistemic_status not in _TERMINAL_STATUS_STRINGS

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> AssertionView:
        """Build an ``AssertionView`` from a projected assertion mapping."""
        return cls(
            assertion_id=str(data["assertion_id"]),
            scope_id=str(data["scope_id"]),
            subject_id=str(data["subject_id"]),
            predicate=str(data["predicate"]),
            object_ref=str(data["object_ref"]),
            epistemic_status=str(data["epistemic_status"]),
            evidence_kind=str(data.get("evidence_kind") or "source"),
            mention_ids=tuple(str(mid) for mid in data.get("mention_ids", ())),
            qualifier=_freeze_value(data.get("qualifier") or {}),
            effective_from=data.get("effective_from"),
            effective_to=data.get("effective_to"),
            reveal_ordinal=int(data["reveal_ordinal"]),
            commit_id=str(data["commit_id"]),
            evidence=_freeze_value(data.get("evidence") or {}),
            object_version=data.get("object_version"),
            object_version_key=data.get("object_version_key"),
            subject_version=data.get("subject_version"),
            subject_version_key=data.get("subject_version_key"),
        )


@dataclass(frozen=True, slots=True)
class AssertionTransitionView:
    """Immutable view of an assertion epistemic-status transition."""

    transition_id: str
    assertion_id: str
    from_status: str
    to_status: str
    reason: str
    commit_id: str
    reveal_ordinal: int
    evidence: Mapping[str, Any] = field(default_factory=lambda: _EMPTY_MAP)

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> AssertionTransitionView:
        """Build an ``AssertionTransitionView`` from a projected transition mapping."""
        return cls(
            transition_id=str(data["transition_id"]),
            assertion_id=str(data["assertion_id"]),
            from_status=str(data.get("from_status") or ""),
            to_status=str(data["to_status"]),
            reason=str(data.get("reason") or ""),
            commit_id=str(data["commit_id"]),
            reveal_ordinal=int(data["reveal_ordinal"]),
            evidence=_freeze_value(data.get("evidence") or {}),
        )


@dataclass(frozen=True, slots=True)
class IdentityLinkView:
    """Immutable view of a ``SAME_AS`` or ``DISTINCT`` entity identity link."""

    link_id: str
    left_id: str
    right_id: str
    relation: str
    epistemic_status: str
    scope_id: str
    frame_id: str | None
    reveal_ordinal: int
    commit_id: str
    superseded_by: str | None = None

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> IdentityLinkView:
        """Build an ``IdentityLinkView`` from a projected identity link mapping."""
        return cls(
            link_id=str(data["link_id"]),
            left_id=str(data["left_id"]),
            right_id=str(data["right_id"]),
            relation=str(data["relation"]),
            epistemic_status=str(data["epistemic_status"]),
            scope_id=str(data["scope_id"]),
            frame_id=data.get("frame_id"),
            reveal_ordinal=int(data["reveal_ordinal"]),
            commit_id=str(data["commit_id"]),
            superseded_by=data.get("superseded_by"),
        )


@dataclass(frozen=True, slots=True)
class ProjectedStateView:
    """Immutable typed read-view over a materialized KVCS projection."""

    rev: str
    max_reveal_ordinal: int | None
    as_of: str | None
    scopes: Mapping[str, ScopeView]
    scope_citations: tuple[ScopeCitationView, ...]
    documents: Mapping[str, DocumentVersionView]
    document_versions: _DocumentVersionMap
    document_version_index: Mapping[str, DocumentVersionView]
    document_retractions: Mapping[str, DocumentRetractionView]
    document_supersessions: tuple[DocumentSupersessionView, ...]
    entities: Mapping[str, EntityView]
    entity_names: Mapping[str, EntityNameView]
    mentions: Mapping[str, MentionView]
    mention_bindings: Mapping[str, MentionBindingView]
    entity_states: Mapping[str, tuple[EntityStateEntryView, ...]]
    assertions: Mapping[str, AssertionView]
    assertion_transitions: tuple[AssertionTransitionView, ...]
    identity_links: Mapping[str, IdentityLinkView]
    identity_clusters: Mapping[str, str]
    superseded_ops: Mapping[str, str]
    applied_commit_ids: tuple[str, ...]
    _state_hash: str = field(default="", repr=False, compare=False)

    @classmethod
    def from_projected_state(cls, state: ProjectedState) -> ProjectedStateView:
        """Construct an immutable ``ProjectedStateView`` from a ``ProjectedState``."""
        version_index = {
            vkey: DocumentVersionView.from_dict(rec)
            for vkey, rec in state.document_version_index.items()
        }
        doc_versions = {
            doc_id: tuple(
                version_index.get(str(rec.get("version_key", "")))
                or DocumentVersionView.from_dict(rec)
                for rec in history
            )
            for doc_id, history in state.document_versions.items()
        }
        selected_docs = {
            doc_id: version_index.get(str(rec.get("version_key", "")))
            or DocumentVersionView.from_dict(rec)
            for doc_id, rec in state.documents.items()
        }
        return cls(
            rev=state.rev,
            max_reveal_ordinal=state.max_reveal_ordinal,
            as_of=state.as_of,
            scopes=MappingProxyType(
                {sid: ScopeView.from_dict(rec) for sid, rec in state.scopes.items()}
            ),
            scope_citations=tuple(
                ScopeCitationView.from_dict(rec) for rec in state.scope_citations
            ),
            documents=MappingProxyType(selected_docs),
            document_versions=_DocumentVersionMap(doc_versions),
            document_version_index=MappingProxyType(version_index),
            document_retractions=MappingProxyType(
                {
                    vkey: DocumentRetractionView.from_dict(rec)
                    for vkey, rec in state.document_retractions.items()
                }
            ),
            document_supersessions=tuple(
                DocumentSupersessionView.from_dict(rec) for rec in state.document_supersessions
            ),
            entities=MappingProxyType(
                {eid: EntityView.from_dict(rec) for eid, rec in state.entities.items()}
            ),
            entity_names=MappingProxyType(
                {nid: EntityNameView.from_dict(rec) for nid, rec in state.entity_names.items()}
            ),
            mentions=MappingProxyType(
                {mid: MentionView.from_dict(rec) for mid, rec in state.mentions.items()}
            ),
            mention_bindings=MappingProxyType(
                {
                    mid: MentionBindingView.from_dict(rec)
                    for mid, rec in state.mention_bindings.items()
                }
            ),
            entity_states=MappingProxyType(
                {
                    composite: tuple(EntityStateEntryView.from_dict(entry) for entry in hist)
                    for composite, hist in state.entity_states.items()
                }
            ),
            assertions=MappingProxyType(
                {aid: AssertionView.from_dict(rec) for aid, rec in state.assertions.items()}
            ),
            assertion_transitions=tuple(
                AssertionTransitionView.from_dict(rec) for rec in state.assertion_transitions
            ),
            identity_links=MappingProxyType(
                {lid: IdentityLinkView.from_dict(rec) for lid, rec in state.identity_links.items()}
            ),
            identity_clusters=MappingProxyType(dict(state.identity_clusters)),
            superseded_ops=MappingProxyType(dict(state.superseded_ops)),
            applied_commit_ids=tuple(str(cid) for cid in state.applied_commit_ids),
            _state_hash=state.state_hash(),
        )

    def document(self, doc_id: str) -> DocumentVersionView | None:
        """Return the selected authoritative version for *doc_id*, if any."""
        return self.documents.get(doc_id)

    def entity(self, entity_id: str) -> EntityView | None:
        """Return the projected entity for *entity_id*, if visible."""
        return self.entities.get(entity_id)

    def entity_names_for(self, entity_id: str) -> tuple[EntityNameView, ...]:
        """Return all projected names belonging to *entity_id*."""
        return tuple(name for name in self.entity_names.values() if name.entity_id == entity_id)

    def assertion(self, assertion_id: str) -> AssertionView | None:
        """Return the projected assertion for *assertion_id*, if visible."""
        return self.assertions.get(assertion_id)

    def active_assertions(
        self,
        subject_id: str | None = None,
        predicate: str | None = None,
        scope_id: str | None = None,
    ) -> tuple[AssertionView, ...]:
        """Return non-terminal assertions matching optional subject, predicate, and scope."""
        return tuple(
            item
            for item in self.assertions.values()
            if item.is_active
            and (subject_id is None or item.subject_id == subject_id)
            and (predicate is None or item.predicate == predicate)
            and (scope_id is None or item.scope_id == scope_id)
        )

    def mention(self, mention_id: str) -> MentionView | None:
        """Return the projected mention for *mention_id*, if visible."""
        return self.mentions.get(mention_id)

    def binding_for(self, mention_id: str) -> MentionBindingView | None:
        """Return the latest binding for *mention_id*, if present."""
        return self.mention_bindings.get(mention_id)

    def scope(self, scope_id: str) -> ScopeView | None:
        """Return the projected scope for *scope_id*, if visible."""
        return self.scopes.get(scope_id)

    def cluster_of(self, entity_id: str) -> str | None:
        """Return the canonical identity cluster root for *entity_id*, if present."""
        return self.identity_clusters.get(entity_id)

    def state_hash(self) -> str:
        """Return the canonical SHA-256 hash matching ``ProjectedState.state_hash()``."""
        return self._state_hash


def project_view(
    repo_or_conn: Any,
    *,
    rev: str = "refs/heads/main",
    max_reveal_ordinal: int | None = None,
    max_reveal_char_end: int | None = None,
    as_of: str | None = None,
    read_only: bool = True,
    valid_time_mode: str = "strict",
    scope_filter: str | None = None,
    use_checkpoints: bool = True,
    use_cache: bool = True,
) -> ProjectedStateView:
    """Materialize an immutable typed ``ProjectedStateView`` for a repository or connection.

    Args:
        repo_or_conn: Open ``KvcsRepository`` or SQLite connection.
        rev: Git-style ref or commit ID to project.
        max_reveal_ordinal: Optional disclosure horizon ordinal.
        max_reveal_char_end: Optional character-offset disclosure horizon.
        as_of: Optional ISO-8601 calendar date (``YYYY-MM-DD``) for valid-time selection.
        read_only: When ``True``, use zero-copy cached snapshots when available.
        valid_time_mode: Either ``"strict"`` (apply ``as_of`` interval checks) or
            ``"ignore"`` (omit valid-time filtering).
        scope_filter: Optional single-scope projection filter.
        use_checkpoints: Whether to accelerate replay with materialized checkpoints.
        use_cache: Whether to read/populate the in-process projection cache.

    Returns:
        An immutable ``ProjectedStateView`` matching ``project_state`` semantics.

    Raises:
        ValueError: If ``valid_time_mode`` is unsupported or ``rev`` / ``as_of`` is invalid.
    """
    if valid_time_mode not in _VALID_TIME_MODES:
        raise ValueError(
            f"Unsupported valid_time_mode {valid_time_mode!r}; expected 'strict' or 'ignore'"
        )
    effective_as_of = as_of if valid_time_mode == "strict" else None
    state = project_state(
        repo_or_conn,
        rev=rev,
        max_reveal_ordinal=max_reveal_ordinal,
        max_char_end=max_reveal_char_end,
        as_of=effective_as_of,
        scope_filter=scope_filter,
        use_checkpoints=use_checkpoints,
        use_cache=use_cache,
        read_only=read_only,
    )
    return ProjectedStateView.from_projected_state(state)


__all__ = [
    "AssertionTransitionView",
    "AssertionView",
    "DocumentRetractionView",
    "DocumentSupersessionView",
    "DocumentVersionView",
    "EntityNameView",
    "EntityStateEntryView",
    "EntityView",
    "IdentityLinkView",
    "MentionBindingView",
    "MentionView",
    "ProjectedStateView",
    "ScopeCitationView",
    "ScopeView",
    "project_view",
]
