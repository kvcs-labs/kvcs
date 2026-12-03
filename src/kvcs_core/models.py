# SPDX-License-Identifier: Apache-2.0
"""Core domain types, enums, and budget definitions for KVCS (ADR-044)."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import StrEnum
from typing import Any


class OpKind(StrEnum):
    """Closed algebra of 18 typed KVCS graph mutation operations (ADR-044)."""

    REGISTER_DOCUMENT = "REGISTER_DOCUMENT"
    RETRACT_DOCUMENT = "RETRACT_DOCUMENT"
    SUPERSEDE_DOCUMENT = "SUPERSEDE_DOCUMENT"
    OPEN_SCOPE = "OPEN_SCOPE"
    CLOSE_SCOPE = "CLOSE_SCOPE"
    CITE_SCOPE = "CITE_SCOPE"
    ADD_ENTITY = "ADD_ENTITY"
    ADD_NAME = "ADD_NAME"
    ADD_MENTION = "ADD_MENTION"
    BIND_MENTION = "BIND_MENTION"
    DEMOTE_DESCRIPTOR = "DEMOTE_DESCRIPTOR"
    SET_ENTITY_STATE = "SET_ENTITY_STATE"
    ADD_ASSERTION = "ADD_ASSERTION"
    TRANSITION_ASSERTION = "TRANSITION_ASSERTION"
    LINK_IDENTITY = "LINK_IDENTITY"
    SPLIT_ENTITY = "SPLIT_ENTITY"
    CHERRY_PICK_OP = "CHERRY_PICK_OP"
    CORRECT_COMMIT = "CORRECT_COMMIT"


class ScopeKind(StrEnum):
    """ATMS-style Narrative Scope categories."""

    MAIN = "main"
    INNER = "inner"
    REF = "ref"
    LOOP = "loop"
    WORLD = "world"
    THEORY = "theory"
    STRAND = "strand"
    CASE = "case"


class ScopeStatus(StrEnum):
    """Lifecycle states of a Narrative Scope."""

    ACTIVE = "active"
    POPPED = "popped"
    MERGED = "merged"
    REFUTED = "refuted"
    OPEN = "open"


class MentionKind(StrEnum):
    """Tracked referent categories for lightweight immutable Mention persistence."""

    NAME = "name"
    ALIAS = "alias"
    ROLE_TITLE = "role_title"
    ANONYMOUS_PERSON = "anonymous_person"
    ATTRIBUTION_PRONOUN = "attribution_pronoun"


class BindingStatus(StrEnum):
    """Evolution state of a versioned MentionBinding row."""

    ACTIVE = "active"
    REBOUND = "rebound"
    UNRESOLVED = "unresolved"


class EpistemicStatus(StrEnum):
    """Epistemic certainty states for KVCS assertions and identity links."""

    OBSERVED = "OBSERVED"
    CORROBORATED = "CORROBORATED"
    CLAIMED = "CLAIMED"
    INFERRED = "INFERRED"
    UNRESOLVED = "UNRESOLVED"
    CONTRADICTED = "CONTRADICTED"
    RETRACTED = "RETRACTED"
    SUPERSEDED = "SUPERSEDED"


NON_TERMINAL_EPISTEMIC_STATUSES: frozenset[EpistemicStatus] = frozenset(
    {
        EpistemicStatus.OBSERVED,
        EpistemicStatus.CORROBORATED,
        EpistemicStatus.CLAIMED,
        EpistemicStatus.INFERRED,
        EpistemicStatus.UNRESOLVED,
    }
)
TERMINAL_EPISTEMIC_STATUSES: frozenset[EpistemicStatus] = frozenset(
    {
        EpistemicStatus.CONTRADICTED,
        EpistemicStatus.RETRACTED,
        EpistemicStatus.SUPERSEDED,
    }
)
VALID_EPISTEMIC_STATUSES: frozenset[str] = frozenset(str(s) for s in EpistemicStatus)


class JustificationRelation(StrEnum):
    """Doyle TMS / ATMS justification dependency relation types."""

    SUPPORTS = "supports"
    DEPENDS_ON = "depends_on"
    ASSUMES = "assumes"


class PremiseKind(StrEnum):
    """Types of premises referenced by TMS justification rows."""

    MENTION = "mention"
    ASSERTION = "assertion"
    IDENTITY_LINK = "identity_link"
    SCOPE = "scope"
    COMMIT_OP = "commit_op"
    DOCUMENT_VERSION = "document_version"


class CommitStage(StrEnum):
    """Pipeline stage responsible for authoring a KVCS commit."""

    L0_ROUTE = "l0_route"
    SCOPE_GATE = "scope_gate"
    STAGE1 = "stage1"
    STAGE2 = "stage2"
    HUMAN_CURATE = "human_curate"
    MERGE = "merge"


class AuthorKind(StrEnum):
    """Provenance category of commit authorship."""

    DETERMINISTIC = "deterministic"
    LLM = "llm"
    HUMAN = "human"


class BudgetTier(StrEnum):
    """Orchestrator-assigned Stage-2 read-only tool budget tiers."""

    NORMAL = "normal"
    EXTENDED = "extended"
    EXCEPTIONAL = "exceptional"


@dataclass(frozen=True, slots=True)
class BudgetLimits:
    """Explicit call and byte caps enforced for a Stage-2 investigation tier."""

    tier: BudgetTier
    max_calls: int
    max_bytes: int


BUDGET_TIERS: dict[BudgetTier, BudgetLimits] = {
    BudgetTier.NORMAL: BudgetLimits(tier=BudgetTier.NORMAL, max_calls=4, max_bytes=6_000),
    BudgetTier.EXTENDED: BudgetLimits(tier=BudgetTier.EXTENDED, max_calls=8, max_bytes=12_000),
    BudgetTier.EXCEPTIONAL: BudgetLimits(
        tier=BudgetTier.EXCEPTIONAL, max_calls=16, max_bytes=24_000
    ),
}


@dataclass(frozen=True, slots=True)
class CheckpointConfig:
    """Derived build-side OSTRICH/COBRA checkpoint policy (never included in publication)."""

    enabled: bool = True
    interval_commits: int = 10
    chapter_boundary: bool = True
    compression: str = "zstd"
    include_in_publication: bool = False


@dataclass(frozen=True, slots=True)
class SourceSpan:
    """Copyright-safe PROV-O span anchor with optional local debugging quote.

    ``doc_id`` and ``block_id`` are profile-defined. A narrative profile may use an
    edition key and ``spine:<index>``; a paper profile may use an arXiv ID and
    ``p3:thm2``. The legacy ``spine_index`` is carried in ``locator`` for compatibility.
    """

    doc_id: str
    block_id: str
    char_start: int
    char_end: int
    quote_sha256: str
    quote: str | None = None
    locator: dict[str, Any] = field(default_factory=dict)

    def to_dict(self, *, include_quote: bool = True) -> dict[str, Any]:
        """Serialize span to dictionary, optionally stripping verbatim quote prose."""
        data: dict[str, Any] = {
            "doc_id": self.doc_id,
            "block_id": self.block_id,
            "char_start": self.char_start,
            "char_end": self.char_end,
            "quote_sha256": self.quote_sha256,
        }
        if self.locator:
            data["locator"] = dict(self.locator)
        if include_quote and self.quote is not None:
            data["quote"] = self.quote
        return data


@dataclass(frozen=True, slots=True)
class JustificationRef:
    """Single premise edge attached to a derived GraphOp for TMS impact tracking."""

    premise_kind: PremiseKind
    premise_id: str
    relation: JustificationRelation = JustificationRelation.DEPENDS_ON

    def to_dict(self) -> dict[str, Any]:
        """Serialize justification premise reference to canonical dictionary."""
        return {
            "premise_kind": str(self.premise_kind),
            "premise_id": self.premise_id,
            "relation": str(self.relation),
        }


@dataclass(frozen=True, slots=True)
class GraphOp:
    """Typed atomic operation staged and sealed inside a KVCS commit."""

    op_kind: OpKind
    scope_id: str
    target_id: str
    payload: dict[str, Any]
    evidence: dict[str, Any] = field(default_factory=dict)
    op_id: str | None = None
    premise_refs: tuple[JustificationRef, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        """Serialize operation into a JSON-compatible dictionary."""
        return {
            "op_id": self.op_id,
            "op_kind": str(self.op_kind),
            "scope_id": self.scope_id,
            "target_id": self.target_id,
            "payload": self.payload,
            "evidence": self.evidence,
            "premise_refs": [ref.to_dict() for ref in self.premise_refs],
        }


@dataclass(frozen=True, slots=True)
class CommitRecord:
    """Immutable commit metadata entry in the KVCS DAG."""

    commit_id: str
    repo_id: str
    branch_name: str
    primary_scope_id: str
    reveal_ordinal: int
    reveal_char_end: int | None
    stage: CommitStage
    author_kind: AuthorKind
    author_id: str
    message: str
    manifest_hash: str
    created_at: str
    parent_ids: tuple[str, ...] = ()
    op_count: int = 0

    def to_dict(self) -> dict[str, Any]:
        """Serialize commit metadata to JSON-friendly dictionary."""
        return {
            "commit_id": self.commit_id,
            "repo_id": self.repo_id,
            "branch_name": self.branch_name,
            "primary_scope_id": self.primary_scope_id,
            "reveal_ordinal": self.reveal_ordinal,
            "reveal_char_end": self.reveal_char_end,
            "stage": str(self.stage),
            "author_kind": str(self.author_kind),
            "author_id": self.author_id,
            "message": self.message,
            "manifest_hash": self.manifest_hash,
            "created_at": self.created_at,
            "parent_ids": list(self.parent_ids),
            "op_count": self.op_count,
        }


@dataclass(frozen=True, slots=True)
class ToolResponseMeta:
    """Structured pagination and budget-accounting header returned by Stage-2 tools."""

    truncated: bool
    has_more: bool
    remaining_calls: int
    remaining_bytes: int
    estimated_tokens: int

    def to_dict(self) -> dict[str, Any]:
        """Serialize tool budget telemetry header."""
        return {
            "truncated": self.truncated,
            "has_more": self.has_more,
            "remaining_calls": self.remaining_calls,
            "remaining_bytes": self.remaining_bytes,
            "estimated_tokens": self.estimated_tokens,
        }


@dataclass(frozen=True, slots=True)
class StagingResult:
    """Result of validating candidate GraphOps into ``staging_index``."""

    stage_slot: str
    base_commit_id: str
    status: str
    accepted_ops: tuple[GraphOp, ...]
    rejections: tuple[dict[str, Any], ...]

    @property
    def ok(self) -> bool:
        """Return True when staged batch passed all validation rules."""
        return self.status == "valid"

    def to_dict(self) -> dict[str, Any]:
        """Serialize staging admission summary."""
        return {
            "stage_slot": self.stage_slot,
            "base_commit_id": self.base_commit_id,
            "status": self.status,
            "accepted_count": len(self.accepted_ops),
            "rejections": list(self.rejections),
        }


@dataclass(frozen=True, slots=True)
class GraphDiff:
    """Semantic diff between two KVCS projected states."""

    rev_a: str
    rev_b: str
    added_entities: tuple[str, ...]
    added_scopes: tuple[str, ...]
    changed_scopes: tuple[str, ...]
    added_assertions: tuple[str, ...]
    transitioned_assertions: tuple[str, ...]
    rebound_mentions: tuple[str, ...]
    state_changes: tuple[dict[str, Any], ...]
    cluster_changes: tuple[dict[str, Any], ...]

    def to_dict(self) -> dict[str, Any]:
        """Serialize semantic GraphDiff to dictionary."""
        return {
            "rev_a": self.rev_a,
            "rev_b": self.rev_b,
            "added_entities": list(self.added_entities),
            "added_scopes": list(self.added_scopes),
            "changed_scopes": list(self.changed_scopes),
            "added_assertions": list(self.added_assertions),
            "transitioned_assertions": list(self.transitioned_assertions),
            "rebound_mentions": list(self.rebound_mentions),
            "state_changes": list(self.state_changes),
            "cluster_changes": list(self.cluster_changes),
        }


@dataclass(frozen=True, slots=True)
class DoctorReport:
    """Result of 0-LLM KVCS structural, TMS, checkpoint, and spoiler invariant audit."""

    ok: bool
    violations: tuple[dict[str, Any], ...]
    checked_commits: int
    checked_checkpoints: int
    checked_horizons: int = 0
    checked_char_cutoffs: int = 0

    def to_dict(self) -> dict[str, Any]:
        """Serialize doctor audit report."""
        return {
            "ok": self.ok,
            "violations": list(self.violations),
            "checked_commits": self.checked_commits,
            "checked_checkpoints": self.checked_checkpoints,
            "checked_horizons": self.checked_horizons,
            "checked_char_cutoffs": self.checked_char_cutoffs,
        }
