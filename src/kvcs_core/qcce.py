# SPDX-License-Identifier: Apache-2.0
"""Deterministic Query-Conditioned Closure Engine (QCCE) for KVCS."""

from __future__ import annotations

import json
import re
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import date
from enum import StrEnum
from types import MappingProxyType
from typing import Any

from kvcs_core.graph_store import GraphProjectionStore
from kvcs_core.llm_transport import ChatResponse, LlmChatCallable, parse_strict_json_object
from kvcs_core.models import TERMINAL_EPISTEMIC_STATUSES, GraphDiff, OpKind, PremiseKind
from kvcs_core.projector import (
    ProjectedState,
    collect_ancestor_chain,
    compute_tms_impact_set,
    diff_states,
    project_local_state,
    project_state,
    resolve_revision,
)
from kvcs_core.storage import LedgerBackend, _as_backend
from kvcs_core.views import ProjectedStateView, project_view

_ISO_DATE_RE = re.compile(r"\b(\d{4}-\d{2}-\d{2})\b")
_TERMINAL_STATUS_STRINGS: frozenset[str] = frozenset(str(s) for s in TERMINAL_EPISTEMIC_STATUSES)
_EMPTY_MAP: Mapping[str, Any] = MappingProxyType({})


class QueryMode(StrEnum):
    """Supported QCCE projection and reasoning modes."""

    AS_OF = "as_of"
    INTERVAL_SOFT = "interval_soft"
    VERSION_DIFF = "version_diff"
    CAUSAL_IMPACT = "causal_impact"


def _freeze_value(value: Any) -> Any:
    """Recursively freeze mappings and sequences into immutable containers."""
    if isinstance(value, MappingProxyType):
        return value
    if isinstance(value, Mapping):
        return MappingProxyType({k: _freeze_value(v) for k, v in value.items()})
    if isinstance(value, (list, tuple)):
        return tuple(_freeze_value(v) for v in value)
    return value


def _thaw_value(value: Any) -> Any:
    """Convert frozen ``MappingProxyType``/``tuple`` containers back to JSON-ready objects."""
    if isinstance(value, Mapping):
        return {str(k): _thaw_value(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_thaw_value(v) for v in value]
    return value


def _require_non_empty_str(value: Any, field_name: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{field_name} must be a non-empty string")
    return value


def _require_non_negative_int(value: Any, field_name: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise ValueError(f"{field_name} must be a non-negative integer")
    return value


def _validate_optional_iso_date(value: str | None, field_name: str) -> str | None:
    if value is None:
        return None
    if not isinstance(value, str):
        raise ValueError(f"{field_name} must be an ISO date (YYYY-MM-DD)")
    try:
        return date.fromisoformat(value).isoformat()
    except ValueError as exc:
        raise ValueError(f"{field_name} must be an ISO date (YYYY-MM-DD)") from exc


def _extract_iso_date(question: str) -> str | None:
    """Extract the first valid ``YYYY-MM-DD`` calendar date from *question*, if present."""
    for match in _ISO_DATE_RE.finditer(question):
        candidate = match.group(1)
        try:
            return date.fromisoformat(candidate).isoformat()
        except ValueError:
            continue
    return None


def _matches_label(label: str, question_lower: str) -> bool:
    """Match an entity ID, display name, or predicate token deterministically against text."""
    cleaned = label.strip()
    if not cleaned:
        return False
    norm = cleaned.casefold()
    has_ascii_alnum = any(ch.isascii() and ch.isalnum() for ch in norm)
    if has_ascii_alnum or len(norm) == 1:
        pattern = rf"(?<!\w){re.escape(norm)}(?!\w)"
        return re.search(pattern, question_lower) is not None
    return norm in question_lower


@dataclass(frozen=True, slots=True)
class QueryIR:
    """Normalized intermediate representation produced by ``compile_rule_ir``.

    Attributes:
        question: Original user question string.
        seed_entities: Horizon-visible entity IDs matched from the question or fallback.
        predicates: Optional predicate filter matched from the question.
        as_of: Optional ISO-8601 valid-time query date (``YYYY-MM-DD``).
        hops: Non-negative graph traversal depth around ``seed_entities``.
        mode: QCCE query mode controlling valid-time, diff, and causal expansion.
        diff_revs: Optional ``(rev_a, rev_b)`` pair for ``QueryMode.VERSION_DIFF``.
        max_reveal_ordinal: Optional disclosure horizon ordinal ceiling.
        max_char_end: Optional character-offset disclosure horizon ceiling.
        scope_id: Optional single-scope filter.
    """

    question: str
    seed_entities: tuple[str, ...] = ()
    predicates: tuple[str, ...] = ()
    as_of: str | None = None
    hops: int = 2
    mode: QueryMode = QueryMode.AS_OF
    diff_revs: tuple[str, str] | None = None
    max_reveal_ordinal: int | None = None
    max_char_end: int | None = None
    scope_id: str | None = None

    def __post_init__(self) -> None:
        _require_non_empty_str(self.question, "question")
        _require_non_negative_int(self.hops, "hops")
        object.__setattr__(self, "mode", QueryMode(str(self.mode)))
        object.__setattr__(self, "as_of", _validate_optional_iso_date(self.as_of, "as_of"))
        if self.max_reveal_ordinal is not None:
            _require_non_negative_int(self.max_reveal_ordinal, "max_reveal_ordinal")
        if self.max_char_end is not None:
            _require_non_negative_int(self.max_char_end, "max_char_end")
        if self.diff_revs is not None and (
            len(self.diff_revs) != 2
            or not isinstance(self.diff_revs[0], str)
            or not isinstance(self.diff_revs[1], str)
            or not self.diff_revs[0].strip()
            or not self.diff_revs[1].strip()
        ):
            raise ValueError("diff_revs must be a pair of non-empty revision strings")


@dataclass(frozen=True, slots=True)
class ClosureEvidenceItem:
    """Single grounded assertion item inside an ``EvidenceBundle``."""

    assertion_id: str
    scope_id: str
    subject_id: str
    predicate: str
    object_ref: str
    epistemic_status: str
    reveal_ordinal: int
    commit_id: str
    evidence: Mapping[str, Any] = field(default_factory=lambda: _EMPTY_MAP)
    effective_from: str | None = None
    effective_to: str | None = None
    needs_review: bool = False
    review_reasons: tuple[str, ...] = ()
    subject_label: str | None = None
    object_label: str | None = None
    hop_distance: int = 0


@dataclass(frozen=True, slots=True)
class EvidenceBundle:
    """Deterministically ordered, horizon-safe closure of grounded evidence items.

    Attributes:
        items: Evidence items ordered by ``(reveal_ordinal, commit_id, assertion_id)``.
        review_flagged_ids: Sorted IDs of items in ``items`` carrying ``needs_review=True``.
        superseded_ids: Sorted IDs of visible terminal or TMS-invalidated assertions.
        state_hash: Canonical SHA-256 hash of the underlying projected state.
        diff: Optional ``GraphDiff`` populated in ``QueryMode.VERSION_DIFF``.
    """

    items: tuple[ClosureEvidenceItem, ...]
    review_flagged_ids: tuple[str, ...]
    superseded_ids: tuple[str, ...]
    state_hash: str
    diff: GraphDiff | None = None

    def assertion_ids(self) -> tuple[str, ...]:
        """Return the ordered tuple of assertion IDs present in ``items``."""
        return tuple(item.assertion_id for item in self.items)

    def to_prompt_context(self, include_quotes: bool = False) -> str:
        """Render a deterministic JSON prompt context, stripping quotes by default.

        Args:
            include_quotes: When ``False`` (default), omits verbatim ``quote`` strings
                from span metadata to keep external LLM prompts copyright-safe.

        Returns:
            Deterministic JSON string summarizing evidence items and review flags.
        """
        rendered_items: list[dict[str, Any]] = []
        for item in self.items:
            ev = _thaw_value(item.evidence)
            if isinstance(ev, dict) and not include_quotes:
                ev.pop("quote", None)
            entry: dict[str, Any] = {
                "assertion_id": item.assertion_id,
                "scope_id": item.scope_id,
                "subject_id": item.subject_id,
                "predicate": item.predicate,
                "object_ref": item.object_ref,
                "epistemic_status": item.epistemic_status,
                "reveal_ordinal": item.reveal_ordinal,
                "commit_id": item.commit_id,
                "needs_review": item.needs_review,
                "evidence": ev,
            }
            if item.subject_label is not None:
                entry["subject_label"] = item.subject_label
            if item.object_label is not None:
                entry["object_label"] = item.object_label
            if item.effective_from is not None:
                entry["effective_from"] = item.effective_from
            if item.effective_to is not None:
                entry["effective_to"] = item.effective_to
            if item.review_reasons:
                entry["review_reasons"] = list(item.review_reasons)
            rendered_items.append(entry)

        payload: dict[str, Any] = {
            "state_hash": self.state_hash,
            "items": rendered_items,
            "review_flagged_ids": list(self.review_flagged_ids),
            "superseded_ids": list(self.superseded_ids),
        }
        if self.diff is not None:
            payload["diff"] = self.diff.to_dict()
        return json.dumps(payload, indent=2, sort_keys=True, ensure_ascii=False)


@dataclass(frozen=True, slots=True)
class QcceSynthesisResult:
    """Result returned by ``QccePipeline.run``."""

    answer: str
    cited_assertion_ids: tuple[str, ...]
    bundle: EvidenceBundle
    used_llm_calls: int
    repaired: bool
    schema_valid: bool
    prompt_tokens: int
    completion_tokens: int


def _resolve_view(
    repo_or_view: Any,
    *,
    rev: str,
    max_reveal_ordinal: int | None,
    max_char_end: int | None,
    as_of: str | None,
    mode: QueryMode,
    scope_id: str | None,
) -> ProjectedStateView:
    """Materialize or adapt a ``ProjectedStateView`` constrained to the active horizon."""
    if isinstance(repo_or_view, ProjectedStateView):
        return repo_or_view
    if isinstance(repo_or_view, ProjectedState):
        return ProjectedStateView.from_projected_state(repo_or_view)
    valid_time_mode = "ignore" if mode == QueryMode.INTERVAL_SOFT else "strict"
    return project_view(
        repo_or_view,
        rev=rev,
        max_reveal_ordinal=max_reveal_ordinal,
        max_reveal_char_end=max_char_end,
        as_of=as_of,
        valid_time_mode=valid_time_mode,
        scope_filter=scope_id,
    )


def compile_rule_ir(
    question: str,
    repo_or_view: Any,
    *,
    rev: str = "refs/heads/main",
    max_reveal_ordinal: int | None = None,
    max_char_end: int | None = None,
    as_of: str | None = None,
    hops: int = 2,
    mode: QueryMode | str = QueryMode.AS_OF,
    diff_revs: tuple[str, str] | None = None,
    scope_id: str | None = None,
    seed_fallback: Callable[[str, ProjectedStateView], Sequence[str]] | None = None,
) -> QueryIR:
    """Deterministically compile a natural-language question into a horizon-safe ``QueryIR``.

    Extracts entity seeds by matching visible entity IDs and display names/aliases against
    *question* without any LLM call. When *as_of* is omitted, extracts the first valid
    ``YYYY-MM-DD`` date from *question*. If no entity matches directly and *seed_fallback*
    is provided, invokes *seed_fallback* on the horizon-gated ``ProjectedStateView`` and
    filters any returned IDs against visible entities.

    Args:
        question: Natural-language question to compile.
        repo_or_view: Open ``KvcsRepository``, SQLite connection, ``ProjectedState``, or
            ``ProjectedStateView``.
        rev: Git-style ref or commit ID to inspect when projecting.
        max_reveal_ordinal: Optional disclosure horizon ordinal ceiling.
        max_char_end: Optional character-offset disclosure horizon ceiling.
        as_of: Optional explicit valid-time ISO date (``YYYY-MM-DD``).
        hops: Neighborhood traversal depth around matched seeds.
        mode: Query mode (``AS_OF``, ``INTERVAL_SOFT``, ``VERSION_DIFF``, ``CAUSAL_IMPACT``).
        diff_revs: Optional ``(rev_a, rev_b)`` pair for ``VERSION_DIFF``.
        scope_id: Optional scope filter.
        seed_fallback: Optional callback invoked only when no direct entity match occurs.

    Returns:
        A validated ``QueryIR`` containing only horizon-visible seeds and parameters.

    Raises:
        ValueError: If *question*, *hops*, *mode*, *as_of*, or *diff_revs* is invalid.
    """
    q_text = _require_non_empty_str(question, "question")
    resolved_mode = QueryMode(str(mode))
    resolved_as_of = (
        _validate_optional_iso_date(as_of, "as_of")
        if as_of is not None
        else _extract_iso_date(q_text)
    )

    view = _resolve_view(
        repo_or_view,
        rev=rev,
        max_reveal_ordinal=max_reveal_ordinal,
        max_char_end=max_char_end,
        as_of=resolved_as_of,
        mode=resolved_mode,
        scope_id=scope_id,
    )

    q_lower = q_text.casefold()
    matched_entities: set[str] = set()
    for eid in sorted(view.entities):
        if _matches_label(eid, q_lower):
            matched_entities.add(eid)

    for name in sorted(view.entity_names.values(), key=lambda n: (n.entity_id, n.name_id)):
        if name.entity_id in view.entities and _matches_label(name.display_text, q_lower):
            matched_entities.add(name.entity_id)

    if not matched_entities and seed_fallback is not None:
        for candidate_id in seed_fallback(q_text, view):
            cid = str(candidate_id)
            if cid in view.entities:
                matched_entities.add(cid)

    candidate_predicates = {a.predicate for a in view.assertions.values()}
    matched_predicates: set[str] = set()
    for pred in sorted(candidate_predicates):
        if _matches_label(pred, q_lower) or _matches_label(pred.replace("_", " "), q_lower):
            matched_predicates.add(pred)

    return QueryIR(
        question=q_text,
        seed_entities=tuple(sorted(matched_entities)),
        predicates=tuple(sorted(matched_predicates)),
        as_of=resolved_as_of,
        hops=hops,
        mode=resolved_mode,
        diff_revs=diff_revs,
        max_reveal_ordinal=max_reveal_ordinal,
        max_char_end=max_char_end,
        scope_id=scope_id,
    )


def _discover_local_targets(
    backend: LedgerBackend,
    *,
    rev: str,
    ir: QueryIR,
) -> tuple[set[str], set[str], set[str], dict[str, int]]:
    """Discover horizon-safe local entity, assertion, and document IDs around ``ir.seed_entities``.

    Complexity:
        Time: O(|visible_assertion_ops| * ir.hops + |visible_doc_ops|) scan over
            horizon-admissible commits; Space: O(|discovered_entities| + |discovered_assertions|).
    """
    tip_commit_id = resolve_revision(backend, rev)
    chain = collect_ancestor_chain(backend, tip_commit_id)
    filtered_chain = [
        c
        for c in chain
        if ir.max_reveal_ordinal is None or int(c["reveal_ordinal"]) <= ir.max_reveal_ordinal
    ]
    allowed_commits = {str(c["commit_id"]) for c in filtered_chain}
    if not allowed_commits:
        return set(ir.seed_entities), set(), set(), {}

    superseded_op_ids: set[str] = set()
    correct_rows = backend.list_commit_ops(op_kind=OpKind.CORRECT_COMMIT)
    visible_correct_rows: list[tuple[str, str, str, dict[str, Any], dict[str, Any]]] = []
    for row in correct_rows:
        if str(row["commit_id"]) not in allowed_commits:
            continue
        ev = row["evidence"]
        ev_char_end = int(ev["char_end"]) if ev.get("char_end") is not None else 0
        if ir.max_char_end is not None and ev_char_end > ir.max_char_end:
            continue
        pl = row["payload"]
        sup_id = pl.get("superseded_op_id")
        if sup_id:
            superseded_op_ids.add(str(sup_id))
        visible_correct_rows.append(
            (str(row["op_id"]), str(row["scope_id"]), str(row["target_id"]), pl, ev)
        )

    assertions_index: list[tuple[str, str, str, str, str | None]] = []
    seen_assertion_op: set[tuple[str, str]] = set()
    doc_ids: set[str] = set()
    link_payloads: list[dict[str, Any]] = []

    def _record_assertion_candidate(
        op_id: str,
        op_scope: str,
        target_id: str,
        payload: Mapping[str, Any],
        evidence: Mapping[str, Any],
    ) -> None:
        if ir.scope_id is not None and op_scope != ir.scope_id:
            return
        ev_c_end = int(evidence["char_end"]) if evidence.get("char_end") is not None else 0
        if ir.max_char_end is not None and ev_c_end > ir.max_char_end:
            return
        aid = str(payload.get("assertion_id") or target_id)
        subj = str(payload.get("subject_id") or "")
        obj = str(payload.get("object_ref") or "")
        ev_doc = str(evidence.get("doc_id") or "") or None
        key = (op_id, aid)
        if key not in seen_assertion_op:
            seen_assertion_op.add(key)
            assertions_index.append((aid, subj, obj, op_id, ev_doc))

    for row in backend.list_commit_ops(
        op_kind=(
            OpKind.ADD_ASSERTION,
            OpKind.LINK_IDENTITY,
            OpKind.RETRACT_DOCUMENT,
            OpKind.SUPERSEDE_DOCUMENT,
            OpKind.REGISTER_DOCUMENT,
        )
    ):
        cid = str(row["commit_id"])
        if cid not in allowed_commits:
            continue
        op_id = str(row["op_id"])
        if op_id in superseded_op_ids:
            continue
        ev = row["evidence"]
        ev_char_end = int(ev["char_end"]) if ev.get("char_end") is not None else 0
        if ir.max_char_end is not None and ev_char_end > ir.max_char_end:
            continue
        op_kind = str(row["op_kind"])
        op_scope = str(row["scope_id"])
        pl = row["payload"]
        if op_kind == OpKind.ADD_ASSERTION:
            _record_assertion_candidate(op_id, op_scope, str(row["target_id"]), pl, ev)
        elif op_kind == OpKind.LINK_IDENTITY:
            link_payloads.append(pl)
        elif op_kind in (OpKind.RETRACT_DOCUMENT, OpKind.SUPERSEDE_DOCUMENT):
            if ir.scope_id is None or op_scope == ir.scope_id:
                doc_val = str(pl.get("doc_id") or row["target_id"] or "")
                if doc_val:
                    doc_ids.add(doc_val)
        elif op_kind == OpKind.REGISTER_DOCUMENT:
            doc_val = str(pl.get("doc_id") or row["target_id"] or "")
            if doc_val and (doc_val in ir.seed_entities):
                doc_ids.add(doc_val)

    for base_op_id, base_scope, base_target, pl, base_ev in visible_correct_rows:
        for idx_rep, rep in enumerate(pl.get("replacement_ops", [])):
            if str(rep.get("op_kind")) == OpKind.ADD_ASSERTION:
                _record_assertion_candidate(
                    str(rep.get("op_id") or f"{base_op_id}::rep{idx_rep}"),
                    str(rep.get("scope_id") or base_scope),
                    str(rep.get("target_id") or base_target),
                    rep.get("payload", {}),
                    rep.get("evidence", base_ev),
                )

    seed_set = set(ir.seed_entities)
    # Include SAME_AS identity peers of seeds so aliases/clustered entities expand together.
    for pl in link_payloads:
        if pl.get("relation") == "SAME_AS" and not pl.get("frame_id"):
            left_id = str(pl.get("left_id") or "")
            right_id = str(pl.get("right_id") or "")
            if left_id in seed_set or right_id in seed_set:
                if left_id:
                    seed_set.add(left_id)
                if right_id:
                    seed_set.add(right_id)

    discovered_entities: set[str] = set(seed_set)
    discovered_assertions: set[str] = set()
    hop_distances: dict[str, int] = {}
    frontier: set[str] = set(seed_set)

    if ir.hops == 0:
        for aid, subj, obj, _op_id, ev_doc in assertions_index:
            if subj in seed_set:
                discovered_assertions.add(aid)
                hop_distances.setdefault(aid, 0)
                if obj:
                    discovered_entities.add(obj)
                if ev_doc:
                    doc_ids.add(ev_doc)
    else:
        for hop_idx in range(ir.hops):
            if not frontier:
                break
            next_frontier: set[str] = set()
            for aid, subj, obj, _op_id, ev_doc in assertions_index:
                if subj in frontier or obj in frontier:
                    discovered_assertions.add(aid)
                    hop_distances.setdefault(aid, hop_idx)
                    if subj and subj not in discovered_entities:
                        next_frontier.add(subj)
                        discovered_entities.add(subj)
                    if obj and obj not in discovered_entities:
                        next_frontier.add(obj)
                        discovered_entities.add(obj)
                    if ev_doc:
                        doc_ids.add(ev_doc)
            frontier = next_frontier

    if ir.mode == QueryMode.CAUSAL_IMPACT and discovered_assertions:
        # Follow downstream TMS justification edges within the allowed commit horizon.
        tms_queue = list(sorted(discovered_assertions))
        seen_tms = set(tms_queue)
        while tms_queue:
            curr_aid = tms_queue.pop(0)
            impact = compute_tms_impact_set(
                backend,
                premise_kind=PremiseKind.ASSERTION,
                premise_id=curr_aid,
                max_reveal_ordinal=ir.max_reveal_ordinal,
                rev=rev,
                as_of=None if ir.mode == QueryMode.INTERVAL_SOFT else ir.as_of,
                policy="tiered",
            )
            for derived_aid in impact["affected_assertion_ids"]:
                if derived_aid not in seen_tms:
                    seen_tms.add(derived_aid)
                    discovered_assertions.add(derived_aid)
                    tms_queue.append(derived_aid)
        for aid, subj, obj, _op_id, ev_doc in assertions_index:
            if aid in discovered_assertions:
                if subj:
                    discovered_entities.add(subj)
                if obj:
                    discovered_entities.add(obj)
                if ev_doc:
                    doc_ids.add(ev_doc)

    # Also ensure any subject/object that might be a document has its registration loaded.
    doc_ids.update(discovered_entities)
    return discovered_entities, discovered_assertions, doc_ids, hop_distances


def _entity_label_map(state: ProjectedState) -> dict[str, str]:
    """Build a deterministic display-label lookup from projected ``entity_names``."""
    preferred_rank = {"canonical": 0, "primary": 1, "name": 2, "alias": 3}
    best: dict[str, tuple[int, str, str]] = {}
    for nid, rec in state.entity_names.items():
        eid = str(rec.get("entity_id") or "")
        text = str(rec.get("display_text") or "").strip()
        if not eid or not text:
            continue
        kind = str(rec.get("name_kind") or "alias").lower()
        rank = preferred_rank.get(kind, 9)
        cand = (rank, nid, text)
        if eid not in best or cand < best[eid]:
            best[eid] = cand
    return {eid: val[2] for eid, val in best.items()}


def _supersession_applies(edge: Mapping[str, Any], as_of: str | None) -> bool:
    if as_of is None:
        return True
    eff = edge.get("effective_from")
    return eff is None or as_of >= str(eff)


def build_closure_bundle(
    repo_or_conn: Any,
    ir: QueryIR,
    *,
    rev: str = "refs/heads/main",
    max_items: int = 40,
    include_review_flagged: bool = True,
    graph_store: GraphProjectionStore | None = None,
) -> EvidenceBundle:
    """Build a deterministic, TMS-checked, horizon-safe ``EvidenceBundle`` for *ir*.

    Uses ``project_local_state`` when ``ir.seed_entities`` is non-empty and ``project_state``
    otherwise. When *graph_store* is supplied and ``ir.seed_entities`` is non-empty, queries
    ``graph_store.query_neighbors(...)`` to pre-narrow/validate candidate assertions while
    preserving identical ledger horizon (``max_reveal_ordinal`` and ``max_char_end``) and TMS
    safety guarantees. Checks ``compute_tms_impact_set`` against visible terminal assertions,
    retracted document versions, and superseded document versions so ``INVALIDATED`` and
    terminal assertions are excluded (recorded in ``superseded_ids``) while
    ``SUPPORTS``/``ASSUMES``-derived assertions carry ``needs_review=True``.

    Args:
        repo_or_conn: Open ``KvcsRepository`` or SQLite connection.
        ir: Compiled ``QueryIR`` specifying seeds, predicates, horizon, and mode.
        rev: Git-style ref or commit ID to project.
        max_items: Maximum number of items retained after deterministic sorting.
        include_review_flagged: When ``False``, excludes ``needs_review`` items from
            the returned ``items`` tuple.
        graph_store: Optional :class:`GraphProjectionStore` used to pre-narrow/validate
            multi-hop neighborhood candidates around ``ir.seed_entities``.

    Returns:
        An immutable, deterministically ordered ``EvidenceBundle``.

    Raises:
        TypeError: If *graph_store* is supplied and does not implement
            :class:`GraphProjectionStore`.
        ValueError: If ``max_items < 0`` or revision/horizon inputs are invalid.
    """
    _require_non_negative_int(max_items, "max_items")
    if graph_store is not None and not isinstance(graph_store, GraphProjectionStore):
        raise TypeError(
            f"graph_store must implement GraphProjectionStore, got {type(graph_store)!r}"
        )
    backend = _as_backend(repo_or_conn)
    proj_as_of = None if ir.mode == QueryMode.INTERVAL_SOFT else ir.as_of

    hop_distances: dict[str, int] = {}
    candidate_aids_filter: set[str] | None = None
    if ir.seed_entities:
        ent_ids, asrt_ids, doc_ids, hop_distances = _discover_local_targets(backend, rev=rev, ir=ir)
        if graph_store is not None:
            repo_id = str(backend.get_meta().get("repo_id") or "")
            neighbors = graph_store.query_neighbors(
                ir.seed_entities,
                hops=ir.hops,
                predicates=ir.predicates or None,
                max_reveal_ordinal=ir.max_reveal_ordinal,
                scope_id=ir.scope_id,
                repo_id=repo_id,
            )
            if neighbors and ir.mode != QueryMode.CAUSAL_IMPACT:
                candidate_aids_filter = {
                    str(item["assertion_id"]) for item in neighbors if item.get("assertion_id")
                }
        state = project_local_state(
            repo_or_conn,
            entity_ids=sorted(ent_ids),
            assertion_ids=sorted(asrt_ids),
            doc_ids=sorted(doc_ids),
            rev=rev,
            max_reveal_ordinal=ir.max_reveal_ordinal,
            max_char_end=ir.max_char_end,
            as_of=proj_as_of,
            scope_filter=ir.scope_id,
        )
    else:
        state = project_state(
            repo_or_conn,
            rev=rev,
            max_reveal_ordinal=ir.max_reveal_ordinal,
            max_char_end=ir.max_char_end,
            as_of=proj_as_of,
            scope_filter=ir.scope_id,
        )

    terminal_aids = {
        aid
        for aid, rec in state.assertions.items()
        if str(rec.get("epistemic_status") or "") in _TERMINAL_STATUS_STRINGS
    }
    extra_terminal_aids: set[str] = set()
    if ir.seed_entities:
        tip_commit_id = resolve_revision(backend, rev)
        chain = collect_ancestor_chain(backend, tip_commit_id)
        allowed_commits = {
            str(c["commit_id"])
            for c in chain
            if ir.max_reveal_ordinal is None or int(c["reveal_ordinal"]) <= ir.max_reveal_ordinal
        }
        for row in backend.list_commit_ops(op_kind=OpKind.TRANSITION_ASSERTION):
            if str(row["commit_id"]) not in allowed_commits:
                continue
            if str(row["op_id"]) in state.superseded_ops:
                continue
            if ir.scope_id is not None and str(row["scope_id"]) != ir.scope_id:
                continue
            ev = row["evidence"]
            ev_char_end = int(ev["char_end"]) if ev.get("char_end") is not None else 0
            if ir.max_char_end is not None and ev_char_end > ir.max_char_end:
                continue
            pl = row["payload"]
            if str(pl.get("to_status") or "") in _TERMINAL_STATUS_STRINGS:
                extra_terminal_aids.add(str(pl.get("assertion_id") or row["target_id"]))

    retracted_vkeys = set(state.document_retractions.keys())
    superseded_vkeys = {
        str(edge["from_version_key"])
        for edge in state.document_supersessions
        if _supersession_applies(edge, proj_as_of)
    }

    tms_premises: list[tuple[str, str]] = [
        (str(PremiseKind.ASSERTION), aid) for aid in sorted(terminal_aids | extra_terminal_aids)
    ]
    for vkey in sorted(retracted_vkeys | superseded_vkeys):
        tms_premises.append((str(PremiseKind.DOCUMENT_VERSION), vkey))
    for ret in sorted(state.document_retractions.values(), key=lambda r: str(r["version_key"])):
        doc_id = str(ret.get("doc_id") or "")
        if doc_id and doc_id not in state.documents:
            tms_premises.append((str(PremiseKind.DOCUMENT_VERSION), doc_id))

    invalidated_ids: set[str] = set(terminal_aids)
    review_reasons_map: dict[str, list[str]] = {}

    for pkind, pid in tms_premises:
        impact = compute_tms_impact_set(
            repo_or_conn,
            premise_kind=pkind,
            premise_id=pid,
            max_reveal_ordinal=ir.max_reveal_ordinal,
            rev=rev,
            as_of=proj_as_of,
            policy="tiered",
        )
        for aid in impact["invalidated_assertion_ids"]:
            if aid in state.assertions:
                invalidated_ids.add(aid)
        for r_item in impact["review_items"]:
            aid = str(r_item["assertion_id"])
            if aid in state.assertions and r_item.get("severity") == "NEEDS_REVIEW":
                reason = f"{pkind}:{pid}"
                reasons = review_reasons_map.setdefault(aid, [])
                if reason not in reasons:
                    reasons.append(reason)

    predicate_filter = set(ir.predicates)
    label_map = _entity_label_map(state)
    candidate_items: list[ClosureEvidenceItem] = []

    for aid, rec in state.assertions.items():
        if aid in invalidated_ids:
            continue
        if candidate_aids_filter is not None and aid not in candidate_aids_filter:
            continue
        pred = str(rec.get("predicate") or "")
        if predicate_filter and pred not in predicate_filter:
            continue
        reasons = tuple(sorted(review_reasons_map.get(aid, ())))
        needs_review = bool(reasons)
        if needs_review and not include_review_flagged:
            continue
        subj_id = str(rec.get("subject_id") or "")
        obj_ref = str(rec.get("object_ref") or "")
        candidate_items.append(
            ClosureEvidenceItem(
                assertion_id=aid,
                scope_id=str(rec.get("scope_id") or "scope:main"),
                subject_id=subj_id,
                predicate=pred,
                object_ref=obj_ref,
                epistemic_status=str(rec.get("epistemic_status") or ""),
                reveal_ordinal=int(rec.get("reveal_ordinal", 0)),
                commit_id=str(rec.get("commit_id") or ""),
                evidence=_freeze_value(rec.get("evidence") or {}),
                effective_from=rec.get("effective_from"),
                effective_to=rec.get("effective_to"),
                needs_review=needs_review,
                review_reasons=reasons,
                subject_label=label_map.get(subj_id),
                object_label=label_map.get(obj_ref),
                hop_distance=hop_distances.get(aid, 0),
            )
        )

    candidate_items.sort(key=lambda item: (item.reveal_ordinal, item.commit_id, item.assertion_id))
    kept_items = tuple(candidate_items[:max_items])
    review_flagged_ids = tuple(item.assertion_id for item in kept_items if item.needs_review)

    graph_diff: GraphDiff | None = None
    if ir.mode == QueryMode.VERSION_DIFF and ir.diff_revs is not None:
        rev_a, rev_b = ir.diff_revs
        state_a = project_state(
            repo_or_conn,
            rev=rev_a,
            max_reveal_ordinal=ir.max_reveal_ordinal,
            max_char_end=ir.max_char_end,
            as_of=proj_as_of,
            scope_filter=ir.scope_id,
        )
        state_b = project_state(
            repo_or_conn,
            rev=rev_b,
            max_reveal_ordinal=ir.max_reveal_ordinal,
            max_char_end=ir.max_char_end,
            as_of=proj_as_of,
            scope_filter=ir.scope_id,
        )
        graph_diff = diff_states(state_a, state_b)

    return EvidenceBundle(
        items=kept_items,
        review_flagged_ids=review_flagged_ids,
        superseded_ids=tuple(sorted(invalidated_ids)),
        state_hash=state.state_hash(),
        diff=graph_diff,
    )


def _deterministic_summary(bundle: EvidenceBundle) -> str:
    """Render a zero-LLM grounded summary directly from *bundle* items and optional diff."""
    if not bundle.items:
        if bundle.diff is not None:
            return (
                f"Version diff {bundle.diff.rev_a} -> {bundle.diff.rev_b}: "
                f"+{len(bundle.diff.added_entities)} entities, "
                f"+{len(bundle.diff.added_assertions)} assertions, "
                f"{len(bundle.diff.transitioned_assertions)} transitioned assertions."
            )
        return "No grounded assertions matched within the specified horizon."
    parts: list[str] = []
    for item in bundle.items:
        subj = (
            f"{item.subject_label} ({item.subject_id})" if item.subject_label else item.subject_id
        )
        obj = f"{item.object_label} ({item.object_ref})" if item.object_label else item.object_ref
        flag = " [needs_review]" if item.needs_review else ""
        parts.append(f"{subj} {item.predicate} {obj} [{item.assertion_id}]{flag}")
    return "; ".join(parts)


def _validate_synthesis_payload(
    raw_text: str,
    allowed_ids: set[str],
) -> tuple[str, tuple[str, ...]]:
    """Parse strict JSON synthesis payload and verify all citation IDs exist in *allowed_ids*."""
    parsed = parse_strict_json_object(raw_text)
    answer_val = parsed.get("answer")
    if not isinstance(answer_val, str) or not answer_val.strip():
        raise ValueError("Synthesis JSON requires a non-empty string 'answer'")
    citations_raw = parsed.get("citations")
    if not isinstance(citations_raw, list):
        raise ValueError("Synthesis JSON requires a list 'citations'")

    verified: list[str] = []
    seen: set[str] = set()
    for entry in citations_raw:
        if not isinstance(entry, str) or not entry.strip():
            raise ValueError("Each citation ID must be a non-empty string")
        if entry not in allowed_ids:
            raise ValueError(f"Unknown or out-of-bundle citation ID: {entry!r}")
        if entry not in seen:
            seen.add(entry)
            verified.append(entry)
    return answer_val.strip(), tuple(verified)


class QccePipeline:
    """End-to-end Query-Conditioned Closure Engine pipeline (compile -> close -> synthesize)."""

    def __init__(
        self,
        repo_or_conn: Any,
        *,
        scope_id: str | None = None,
        max_items: int = 40,
        include_review_flagged: bool = True,
        include_quotes: bool = False,
        graph_store: GraphProjectionStore | None = None,
    ) -> None:
        """Bind the pipeline to an open ``KvcsRepository`` or SQLite connection.

        Args:
            repo_or_conn: Open ``KvcsRepository`` or SQLite connection.
            scope_id: Default scope filter when not overridden per ``run()``.
            max_items: Default maximum evidence items per bundle.
            include_review_flagged: Default flag controlling retention of review-flagged items.
            include_quotes: Default flag controlling whether prompt contexts include quotes.
            graph_store: Optional default :class:`GraphProjectionStore` for multi-hop
                neighborhood pre-narrowing/validation.
        """
        if repo_or_conn is None:
            raise ValueError("repo_or_conn must not be None")
        if graph_store is not None and not isinstance(graph_store, GraphProjectionStore):
            raise TypeError(
                f"graph_store must implement GraphProjectionStore, got {type(graph_store)!r}"
            )
        _require_non_negative_int(max_items, "max_items")
        self.repo_or_conn = repo_or_conn
        self.scope_id = scope_id
        self.max_items = max_items
        self.include_review_flagged = include_review_flagged
        self.include_quotes = include_quotes
        self.graph_store = graph_store

    def run(
        self,
        question: str,
        *,
        rev: str = "refs/heads/main",
        max_reveal_ordinal: int | None = None,
        max_char_end: int | None = None,
        as_of: str | None = None,
        mode: QueryMode | str = QueryMode.AS_OF,
        hops: int = 2,
        diff_revs: tuple[str, str] | None = None,
        chat_client: LlmChatCallable | None = None,
        allow_repair: bool = True,
        max_tokens: int = 512,
        seed_fallback: Callable[[str, ProjectedStateView], Sequence[str]] | None = None,
        scope_id: str | None = None,
        max_items: int | None = None,
        include_review_flagged: bool | None = None,
        include_quotes: bool | None = None,
        graph_store: GraphProjectionStore | None = None,
    ) -> QcceSynthesisResult:
        """Execute rule IR compilation, local closure construction, and optional LLM synthesis.

        When ``chat_client`` is ``None``, returns a zero-LLM deterministic summary citing all
        items in the closure bundle. When ``chat_client`` is supplied, prompts with strict
        JSON instructions, validates ``{"answer": str, "citations": list[str]}`` via
        ``parse_strict_json_object`` and subset-checks citations against ``bundle``, retrying
        at most once when ``allow_repair=True``. Fails cleanly with ``schema_valid=False``
        and empty citations if validation still fails.

        Args:
            question: Natural-language query string.
            rev: Git-style ref or commit ID to query.
            max_reveal_ordinal: Optional disclosure horizon ordinal ceiling.
            max_char_end: Optional character-offset disclosure horizon ceiling.
            as_of: Optional ISO-8601 valid-time date (``YYYY-MM-DD``).
            mode: QCCE query mode.
            hops: Neighborhood traversal depth around matched seeds.
            diff_revs: Optional ``(rev_a, rev_b)`` pair for ``QueryMode.VERSION_DIFF``.
            chat_client: Optional ``LlmChatCallable`` for single-shot JSON synthesis.
            allow_repair: Whether to attempt at most one repair turn on invalid JSON/citations.
            max_tokens: Token ceiling passed to ``chat_client``.
            seed_fallback: Optional horizon-gated fallback seed resolver.
            scope_id: Optional scope filter overriding instance default.
            max_items: Optional bundle item cap overriding instance default.
            include_review_flagged: Optional flag overriding instance default.
            include_quotes: Optional quote-inclusion flag overriding instance default.

        Returns:
            ``QcceSynthesisResult`` with grounded answer, verified citations, ``EvidenceBundle``,
            and LLM/repair telemetry.
        """
        eff_scope = scope_id if scope_id is not None else self.scope_id
        eff_max_items = max_items if max_items is not None else self.max_items
        eff_include_review = (
            include_review_flagged
            if include_review_flagged is not None
            else self.include_review_flagged
        )
        eff_include_quotes = include_quotes if include_quotes is not None else self.include_quotes
        eff_graph_store = graph_store if graph_store is not None else self.graph_store

        ir = compile_rule_ir(
            question,
            self.repo_or_conn,
            rev=rev,
            max_reveal_ordinal=max_reveal_ordinal,
            max_char_end=max_char_end,
            as_of=as_of,
            hops=hops,
            mode=mode,
            diff_revs=diff_revs,
            scope_id=eff_scope,
            seed_fallback=seed_fallback,
        )
        bundle = build_closure_bundle(
            self.repo_or_conn,
            ir,
            rev=rev,
            max_items=eff_max_items,
            include_review_flagged=eff_include_review,
            graph_store=eff_graph_store,
        )

        if chat_client is None:
            return QcceSynthesisResult(
                answer=_deterministic_summary(bundle),
                cited_assertion_ids=bundle.assertion_ids(),
                bundle=bundle,
                used_llm_calls=0,
                repaired=False,
                schema_valid=True,
                prompt_tokens=0,
                completion_tokens=0,
            )

        allowed_ids = set(bundle.assertion_ids())
        context_json = bundle.to_prompt_context(include_quotes=eff_include_quotes)
        system_prompt = (
            "You are a grounded KVCS synthesis assistant. Answer strictly from the provided "
            "EvidenceBundle JSON. Return ONLY a strict JSON object of the form "
            '{"answer": "<concise grounded answer>", "citations": ["<assertion_id>", ...]}. '
            "Every ID in 'citations' MUST appear verbatim in the bundle's assertion_id fields."
        )
        user_prompt = f"Question: {question}\n\nEvidenceBundle:\n{context_json}"
        messages: list[dict[str, str]] = [
            {"role": "system", "content": system_prompt},
            {"role": "user", "content": user_prompt},
        ]

        resp: ChatResponse = chat_client(messages, max_tokens=max_tokens)
        used_calls = 1
        prompt_tokens = int(resp.prompt_tokens)
        completion_tokens = int(resp.completion_tokens)

        try:
            answer, cited = _validate_synthesis_payload(resp.content, allowed_ids)
            return QcceSynthesisResult(
                answer=answer,
                cited_assertion_ids=cited,
                bundle=bundle,
                used_llm_calls=used_calls,
                repaired=False,
                schema_valid=True,
                prompt_tokens=prompt_tokens,
                completion_tokens=completion_tokens,
            )
        except ValueError as first_err:
            if not allow_repair:
                return QcceSynthesisResult(
                    answer="",
                    cited_assertion_ids=(),
                    bundle=bundle,
                    used_llm_calls=used_calls,
                    repaired=False,
                    schema_valid=False,
                    prompt_tokens=prompt_tokens,
                    completion_tokens=completion_tokens,
                )
            repair_prompt = (
                f"Your previous output failed strict validation ({first_err}). "
                "Return ONLY a valid JSON object "
                '{"answer": "<non-empty string>", "citations": [<valid assertion_id>, ...]}. '
                f"Valid assertion_ids: {sorted(allowed_ids)}"
            )
            repair_messages = [
                *messages,
                {"role": "assistant", "content": resp.content},
                {"role": "user", "content": repair_prompt},
            ]
            repair_resp: ChatResponse = chat_client(repair_messages, max_tokens=max_tokens)
            used_calls += 1
            prompt_tokens += int(repair_resp.prompt_tokens)
            completion_tokens += int(repair_resp.completion_tokens)
            try:
                answer, cited = _validate_synthesis_payload(repair_resp.content, allowed_ids)
                return QcceSynthesisResult(
                    answer=answer,
                    cited_assertion_ids=cited,
                    bundle=bundle,
                    used_llm_calls=used_calls,
                    repaired=True,
                    schema_valid=True,
                    prompt_tokens=prompt_tokens,
                    completion_tokens=completion_tokens,
                )
            except ValueError:
                return QcceSynthesisResult(
                    answer="",
                    cited_assertion_ids=(),
                    bundle=bundle,
                    used_llm_calls=used_calls,
                    repaired=True,
                    schema_valid=False,
                    prompt_tokens=prompt_tokens,
                    completion_tokens=completion_tokens,
                )


__all__ = [
    "ClosureEvidenceItem",
    "EvidenceBundle",
    "QccePipeline",
    "QcceSynthesisResult",
    "QueryIR",
    "QueryMode",
    "build_closure_bundle",
    "compile_rule_ir",
]
