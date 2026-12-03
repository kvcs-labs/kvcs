# SPDX-License-Identifier: Apache-2.0
"""Horizon-safe retriever index hooks and fail-closed seed filtering for KVCS."""

from __future__ import annotations

import json
import math
import re
import sqlite3
from collections import Counter
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, replace
from datetime import date
from typing import Any, Protocol, runtime_checkable

from kvcs_core.ids import document_version_key
from kvcs_core.models import CommitRecord, OpKind
from kvcs_core.projector import ProjectedState
from kvcs_core.views import ProjectedStateView, project_view

_WORD_RE = re.compile(r"[^\W_]+", flags=re.UNICODE)
_CJK_RUN_RE = re.compile(r"[\u4e00-\u9fff\u3040-\u30ff\uac00-\ud7af]+")
_INDEXABLE_OP_KINDS: frozenset[str] = frozenset(
    {
        OpKind.ADD_NAME,
        OpKind.ADD_MENTION,
        OpKind.ADD_ASSERTION,
        OpKind.SET_ENTITY_STATE,
        OpKind.REGISTER_DOCUMENT,
    }
)


@dataclass(frozen=True, slots=True)
class IndexableRecord:
    """Normalized searchable record extracted from a committed KVCS operation.

    Attributes:
        op_id: Operation identifier (or synthetic replacement ID for ``CORRECT_COMMIT``).
        commit_id: Sealing commit identifier.
        branch_name: Branch name recorded on the sealing commit.
        op_kind: KVCS ``OpKind`` string value.
        scope_id: Scope identifier for the operation.
        entity_ids: Referenced entity identifiers extracted from the operation.
        doc_id: Optional document identifier from span evidence or document payload.
        version_key: Optional ``docver:<doc_id>@<version>`` key.
        reveal_ordinal: Disclosure horizon ordinal of the sealing commit.
        reveal_char_end: Character-offset disclosure boundary, if bounded.
        effective_from: Optional valid-time start date (``YYYY-MM-DD``).
        effective_to: Optional valid-time exclusive end date (``YYYY-MM-DD``).
        text: Searchable text extracted from the operation (never logged).
        quote_sha256: Optional SHA-256 hex digest of the anchored quote span.
    """

    op_id: str
    commit_id: str
    branch_name: str
    op_kind: str
    scope_id: str
    entity_ids: tuple[str, ...]
    doc_id: str | None
    version_key: str | None
    reveal_ordinal: int
    reveal_char_end: int | None
    effective_from: str | None
    effective_to: str | None
    text: str
    quote_sha256: str | None


@dataclass(frozen=True, slots=True)
class SeedCandidate:
    """Candidate match returned by an external or in-memory ``RetrieverIndexHook``.

    Attributes:
        entity_ids: Candidate entity identifiers associated with the match.
        doc_id: Optional source document identifier.
        version_key: Optional ``docver:<doc_id>@<version>`` key.
        score: Retriever relevance score (higher is more relevant).
        op_id: Optional originating operation identifier.
        commit_id: Optional originating commit identifier.
        reveal_ordinal: Optional disclosure ordinal associated with the candidate.
        reveal_char_end: Optional character-offset ceiling associated with the candidate.
        scope_id: Optional scope identifier associated with the candidate.
    """

    entity_ids: tuple[str, ...]
    doc_id: str | None
    version_key: str | None
    score: float
    op_id: str | None = None
    commit_id: str | None = None
    reveal_ordinal: int | None = None
    reveal_char_end: int | None = None
    scope_id: str | None = None


@runtime_checkable
class RetrieverIndexHook(Protocol):
    """Protocol for pluggable lexical or dense vector index backends."""

    def on_commit(
        self,
        *,
        commit: CommitRecord,
        records: Sequence[IndexableRecord],
    ) -> None:
        """Index extracted records produced by a newly sealed commit."""

    def on_retract(
        self,
        *,
        repo_id: str,
        doc_id: str,
        version: str,
        version_key: str,
    ) -> int | bool | None:
        """Purge index entries belonging to a retracted document version."""

    def search(
        self,
        query: str,
        *,
        top_k: int = 8,
        scope_id: str | None = None,
    ) -> Sequence[SeedCandidate]:
        """Search indexed records and return raw ``SeedCandidate`` matches."""


def _opt_str(value: Any) -> str | None:
    if value is None:
        return None
    text = str(value).strip()
    return text or None


def _opt_int(value: Any) -> int | None:
    if value is None or isinstance(value, bool):
        return None
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def _dedup_tuple(items: Sequence[str | None]) -> tuple[str, ...]:
    seen: set[str] = set()
    ordered: list[str] = []
    for item in items:
        if item is None:
            continue
        cleaned = str(item).strip()
        if cleaned and cleaned not in seen:
            seen.add(cleaned)
            ordered.append(cleaned)
    return tuple(ordered)


def _join_text_parts(parts: Sequence[Any]) -> str:
    seen: set[str] = set()
    cleaned: list[str] = []
    for part in parts:
        if part is None:
            continue
        text = str(part).strip()
        if text and text not in seen:
            seen.add(text)
            cleaned.append(text)
    return "\n".join(cleaned)


def _flatten_scalar_values(value: Any) -> list[str]:
    if value is None:
        return []
    if isinstance(value, (str, int, float, bool)):
        text = str(value).strip()
        return [text] if text else []
    if isinstance(value, Mapping):
        out: list[str] = []
        for key in sorted(value.keys(), key=str):
            out.extend(_flatten_scalar_values(value[key]))
        return out
    if isinstance(value, (list, tuple)):
        out = []
        for item in value:
            out.extend(_flatten_scalar_values(item))
        return out
    return []


def _extract_char_end(
    evidence: Mapping[str, Any],
    source_span: Mapping[str, Any] | None,
    commit_char_end: int | None,
) -> int | None:
    ev_end = _opt_int(evidence.get("char_end"))
    if ev_end is not None:
        return ev_end
    if source_span is not None:
        span_end = _opt_int(source_span.get("char_end"))
        if span_end is not None:
            return span_end
    return commit_char_end


def _extract_single_op_record(
    commit: CommitRecord,
    *,
    op_id: str,
    op_kind: str,
    scope_id: str,
    target_id: str,
    payload: Mapping[str, Any],
    evidence: Mapping[str, Any],
) -> IndexableRecord | None:
    if op_kind not in _INDEXABLE_OP_KINDS:
        return None

    entity_ids: tuple[str, ...] = ()
    doc_id = _opt_str(evidence.get("doc_id"))
    version_key: str | None = None
    quote_sha256 = _opt_str(evidence.get("quote_sha256"))
    effective_from = _opt_str(payload.get("effective_from"))
    effective_to = _opt_str(payload.get("effective_to"))
    reveal_char_end = _extract_char_end(evidence, None, commit.reveal_char_end)
    text = ""

    if op_kind == OpKind.ADD_NAME:
        entity_ids = _dedup_tuple((_opt_str(payload.get("entity_id")),))
        text = _join_text_parts(
            (
                payload.get("display_text"),
                evidence.get("quote"),
            )
        )
    elif op_kind == OpKind.ADD_MENTION:
        raw_span = payload.get("source_span")
        source_span = raw_span if isinstance(raw_span, Mapping) else {}
        entity_ids = _dedup_tuple((_opt_str(payload.get("entity_id")),))
        doc_id = _opt_str(source_span.get("doc_id")) or doc_id
        quote_sha256 = _opt_str(source_span.get("quote_sha256")) or quote_sha256
        reveal_char_end = _extract_char_end(evidence, source_span, commit.reveal_char_end)
        text = _join_text_parts(
            (
                payload.get("surface"),
                source_span.get("quote"),
                evidence.get("quote"),
            )
        )
    elif op_kind == OpKind.ADD_ASSERTION:
        subject_id = _opt_str(payload.get("subject_id"))
        object_ref = _opt_str(payload.get("object_ref"))
        entity_ids = _dedup_tuple((subject_id, object_ref))
        object_version = _opt_str(payload.get("object_version"))
        subject_version = _opt_str(payload.get("subject_version"))
        if object_ref and object_version:
            version_key = document_version_key(object_ref, object_version)
        elif subject_id and subject_version:
            version_key = document_version_key(subject_id, subject_version)
        predicate = _opt_str(payload.get("predicate")) or ""
        pred_human = predicate.replace("_", " ").strip()
        qual_parts = _flatten_scalar_values(payload.get("qualifier"))
        text = _join_text_parts(
            (
                predicate,
                pred_human if pred_human != predicate else None,
                object_ref,
                evidence.get("quote"),
                *qual_parts,
            )
        )
    elif op_kind == OpKind.SET_ENTITY_STATE:
        eid = _opt_str(payload.get("entity_id")) or _opt_str(target_id)
        entity_ids = _dedup_tuple((eid,))
        state_key = _opt_str(payload.get("state_key")) or ""
        state_human = state_key.replace("_", " ").strip()
        val_parts = _flatten_scalar_values(payload.get("state_val"))
        text = _join_text_parts(
            (
                state_key,
                state_human if state_human != state_key else None,
                *val_parts,
                evidence.get("quote"),
            )
        )
    elif op_kind == OpKind.REGISTER_DOCUMENT:
        doc_id = _opt_str(payload.get("doc_id")) or _opt_str(target_id) or doc_id
        version = _opt_str(payload.get("version"))
        if doc_id and version:
            version_key = document_version_key(doc_id, version)
        meta_parts = _flatten_scalar_values(payload.get("metadata"))
        text = _join_text_parts(
            (
                doc_id,
                version,
                payload.get("authority"),
                *meta_parts,
                evidence.get("quote"),
            )
        )

    if not text:
        return None

    return IndexableRecord(
        op_id=op_id,
        commit_id=commit.commit_id,
        branch_name=commit.branch_name,
        op_kind=op_kind,
        scope_id=scope_id,
        entity_ids=entity_ids,
        doc_id=doc_id,
        version_key=version_key,
        reveal_ordinal=commit.reveal_ordinal,
        reveal_char_end=reveal_char_end,
        effective_from=effective_from,
        effective_to=effective_to,
        text=text,
        quote_sha256=quote_sha256,
    )


def extract_indexable_records(
    commit: CommitRecord,
    ops_raw: Sequence[Mapping[str, Any]],
) -> tuple[IndexableRecord, ...]:
    """Extract normalized searchable records from committed KVCS operations.

    Extracts non-empty searchable text and entity/document provenance from
    ``ADD_NAME``, ``ADD_MENTION``, ``ADD_ASSERTION``, ``SET_ENTITY_STATE``,
    ``REGISTER_DOCUMENT``, and flattened ``CORRECT_COMMIT`` replacement ops.
    Never logs source text or quote content (K-10).

    Args:
        commit: Sealing ``CommitRecord`` owning *ops_raw*.
        ops_raw: Sequence of raw operation mappings persisted in the commit.

    Returns:
        Deterministic tuple of ``IndexableRecord`` instances in operation order.
    """
    extracted: list[IndexableRecord] = []
    for raw_op in ops_raw:
        op_id = str(raw_op.get("op_id") or "")
        op_kind = str(raw_op.get("op_kind") or "")
        scope_id = str(raw_op.get("scope_id") or commit.primary_scope_id)
        target_id = str(raw_op.get("target_id") or "")
        raw_payload = raw_op.get("payload")
        payload: Mapping[str, Any] = raw_payload if isinstance(raw_payload, Mapping) else {}
        raw_evidence = raw_op.get("evidence")
        evidence: Mapping[str, Any] = raw_evidence if isinstance(raw_evidence, Mapping) else {}

        if op_kind == OpKind.CORRECT_COMMIT:
            replacements = payload.get("replacement_ops")
            if isinstance(replacements, Sequence) and not isinstance(replacements, (str, bytes)):
                for idx_rep, rep in enumerate(replacements):
                    if not isinstance(rep, Mapping):
                        continue
                    rep_payload = rep.get("payload")
                    rep_ev = rep.get("evidence")
                    rec = _extract_single_op_record(
                        commit,
                        op_id=str(rep.get("op_id") or f"{op_id}::rep{idx_rep}"),
                        op_kind=str(rep.get("op_kind") or ""),
                        scope_id=str(rep.get("scope_id") or scope_id),
                        target_id=str(rep.get("target_id") or target_id),
                        payload=rep_payload if isinstance(rep_payload, Mapping) else {},
                        evidence=rep_ev if isinstance(rep_ev, Mapping) else evidence,
                    )
                    if rec is not None:
                        extracted.append(rec)
            continue

        rec = _extract_single_op_record(
            commit,
            op_id=op_id,
            op_kind=op_kind,
            scope_id=scope_id,
            target_id=target_id,
            payload=payload,
            evidence=evidence,
        )
        if rec is not None:
            extracted.append(rec)
    return tuple(extracted)


def _tokenize(text: str) -> list[str]:
    """Tokenize Unicode text into lowercase alphanumeric words and CJK unigrams/bigrams."""
    tokens: list[str] = []
    for word in _WORD_RE.findall(text.casefold()):
        tokens.append(word)
        for run in _CJK_RUN_RE.findall(word):
            if len(run) == 1:
                tokens.append(run)
                continue
            for idx, ch in enumerate(run):
                tokens.append(ch)
                if idx + 1 < len(run):
                    tokens.append(run[idx : idx + 2])
    return tokens


class InMemoryLexicalRetriever:
    """Zero-dependency TF-IDF lexical implementation of ``RetrieverIndexHook``.

    Maintains an in-memory inverted-frequency cache of ``IndexableRecord`` entries
    keyed by ``(commit_id, op_id)`` and purges retracted document versions cleanly on
    ``on_retract``.
    """

    def __init__(self) -> None:
        """Initialize an empty in-memory lexical index."""
        self._records: dict[tuple[str, str], IndexableRecord] = {}
        self._token_counts: dict[tuple[str, str], Counter[str]] = {}
        self._doc_freq: Counter[str] = Counter()
        self._active_versions_by_doc: dict[str, set[str]] = {}

    def __len__(self) -> int:
        """Return the number of currently indexed records."""
        return len(self._records)

    def _remove_key(self, key: tuple[str, str]) -> None:
        self._records.pop(key, None)
        counts = self._token_counts.pop(key, None)
        if counts is None:
            return
        for tok in counts:
            if self._doc_freq[tok] <= 1:
                self._doc_freq.pop(tok, None)
            else:
                self._doc_freq[tok] -= 1

    def on_commit(
        self,
        *,
        commit: CommitRecord,
        records: Sequence[IndexableRecord],
    ) -> None:
        """Index records emitted by a committed batch.

        Args:
            commit: Sealing ``CommitRecord``.
            records: Extracted ``IndexableRecord`` sequence for the commit.
        """
        for rec in records:
            if rec.op_kind == OpKind.REGISTER_DOCUMENT and rec.doc_id and rec.version_key:
                self._active_versions_by_doc.setdefault(rec.doc_id, set()).add(rec.version_key)
            key = (rec.commit_id or commit.commit_id, rec.op_id)
            if key in self._records:
                self._remove_key(key)
            counts = Counter(_tokenize(rec.text))
            if not counts:
                continue
            self._records[key] = rec
            self._token_counts[key] = counts
            for tok in counts:
                self._doc_freq[tok] += 1

    def on_retract(
        self,
        *,
        repo_id: str,
        doc_id: str,
        version: str,
        version_key: str,
    ) -> int:
        """Purge indexed entries for a retracted document version.

        Removes all entries matching *version_key*. When no active versions remain for
        *doc_id*, also removes unversioned span/assertion entries referencing *doc_id*.

        Args:
            repo_id: Repository identifier.
            doc_id: Logical document identifier.
            version: Retracted version label.
            version_key: Canonical ``docver:<doc_id>@<version>`` key.

        Returns:
            Number of indexed records removed.
        """
        _ = repo_id, version
        versions = self._active_versions_by_doc.get(doc_id)
        if versions is not None:
            versions.discard(version_key)
            if not versions:
                self._active_versions_by_doc.pop(doc_id, None)

        no_active_versions = not self._active_versions_by_doc.get(doc_id)
        to_remove = [
            key
            for key, rec in self._records.items()
            if rec.version_key == version_key
            or (no_active_versions and rec.version_key is None and rec.doc_id == doc_id)
        ]
        for key in to_remove:
            self._remove_key(key)
        return len(to_remove)

    def search(
        self,
        query: str,
        *,
        top_k: int = 8,
        scope_id: str | None = None,
    ) -> tuple[SeedCandidate, ...]:
        """Score indexed records with sublinear TF-IDF cosine similarity.

        Complexity:
            Time: O(|indexed_records| * avg_tokens_per_record);
            Space: O(|indexed_records|).

        Args:
            query: Natural-language query string.
            top_k: Maximum number of ``SeedCandidate`` results to return.
            scope_id: Optional scope filter applied inside the index.

        Returns:
            Tuple of ``SeedCandidate`` instances ordered by descending score.

        Raises:
            ValueError: If *top_k* is negative.
        """
        if isinstance(top_k, bool) or not isinstance(top_k, int) or top_k < 0:
            raise ValueError("top_k must be a non-negative integer")
        if top_k == 0 or not isinstance(query, str) or not query.strip() or not self._records:
            return ()

        q_counts = Counter(_tokenize(query))
        if not q_counts:
            return ()

        total_docs = len(self._records)
        scored: list[tuple[float, IndexableRecord]] = []
        for key, rec in self._records.items():
            if scope_id is not None and rec.scope_id != scope_id:
                continue
            d_counts = self._token_counts[key]
            overlap = [tok for tok in q_counts if tok in d_counts]
            if not overlap:
                continue

            dot = 0.0
            for tok in overlap:
                idf = math.log(1.0 + (total_docs + 1.0) / (self._doc_freq[tok] + 1.0))
                tf_d = 1.0 + math.log(d_counts[tok])
                tf_q = 1.0 + math.log(q_counts[tok])
                dot += tf_d * idf * tf_q * idf

            norm_d_sq = 0.0
            for tok, cnt in d_counts.items():
                idf = math.log(1.0 + (total_docs + 1.0) / (self._doc_freq[tok] + 1.0))
                w = (1.0 + math.log(cnt)) * idf
                norm_d_sq += w * w
            if norm_d_sq <= 0.0:
                continue

            score = dot / math.sqrt(norm_d_sq)
            scored.append((score, rec))

        scored.sort(
            key=lambda item: (
                -item[0],
                item[1].reveal_ordinal,
                item[1].commit_id,
                item[1].op_id,
            )
        )
        return tuple(
            SeedCandidate(
                entity_ids=rec.entity_ids,
                doc_id=rec.doc_id,
                version_key=rec.version_key,
                score=score,
                op_id=rec.op_id,
                commit_id=rec.commit_id,
                reveal_ordinal=rec.reveal_ordinal,
                reveal_char_end=rec.reveal_char_end,
                scope_id=rec.scope_id,
            )
            for score, rec in scored[:top_k]
        )


def _as_conn_optional(repo_or_conn: Any | None) -> sqlite3.Connection | None:
    if repo_or_conn is None:
        return None
    if isinstance(repo_or_conn, sqlite3.Connection):
        return repo_or_conn
    return getattr(repo_or_conn, "conn", None)


def _resolve_view_and_conn(
    repo_or_view: Any | None,
    *,
    default_repo_or_conn: Any | None,
    view_override: ProjectedStateView | None,
    rev: str,
    max_reveal_ordinal: int | None,
    max_char_end: int | None,
    as_of: str | None,
    scope_id: str | None,
    valid_time_mode: str,
) -> tuple[ProjectedStateView, sqlite3.Connection | None]:
    if view_override is not None:
        conn = _as_conn_optional(repo_or_view) or _as_conn_optional(default_repo_or_conn)
        return view_override, conn

    source = repo_or_view if repo_or_view is not None else default_repo_or_conn
    if source is None:
        raise ValueError(
            "HorizonFilteredRetriever requires a repository, connection, or ProjectedStateView"
        )
    if isinstance(source, ProjectedStateView):
        return source, _as_conn_optional(default_repo_or_conn)
    if isinstance(source, ProjectedState):
        return (
            ProjectedStateView.from_projected_state(source),
            _as_conn_optional(default_repo_or_conn),
        )

    view = project_view(
        source,
        rev=rev,
        max_reveal_ordinal=max_reveal_ordinal,
        max_reveal_char_end=max_char_end,
        as_of=as_of,
        valid_time_mode=valid_time_mode,
        scope_filter=scope_id,
    )
    return view, _as_conn_optional(source)


def _version_visible_at(dv: Any, as_of: str | None) -> bool:
    if as_of is None:
        return True
    eff_from = getattr(dv, "effective_from", None)
    eff_to = getattr(dv, "effective_to", None)
    if eff_from is not None and as_of < str(eff_from):
        return False
    return not (eff_to is not None and as_of >= str(eff_to))


def _normalize_optional_as_of(as_of: str | None) -> str | None:
    if as_of is None:
        return None
    if not isinstance(as_of, str):
        raise ValueError("as_of must be an ISO date (YYYY-MM-DD)")
    try:
        return date.fromisoformat(as_of).isoformat()
    except ValueError as exc:
        raise ValueError("as_of must be an ISO date (YYYY-MM-DD)") from exc


class HorizonFilteredRetriever:
    """Fail-closed wrapper enforcing KVCS horizon, branch, scope, and retraction safety.

    Wraps any ``RetrieverIndexHook`` (including external dense or vector indexes that
    lack native KVCS awareness) and filters returned ``SeedCandidate`` records against
    a horizon-gated ``ProjectedStateView``.
    """

    def __init__(
        self,
        hook: RetrieverIndexHook,
        repo_or_conn: Any | None = None,
    ) -> None:
        """Bind the filter wrapper to an underlying ``RetrieverIndexHook``.

        Args:
            hook: Underlying lexical, hybrid, or external vector ``RetrieverIndexHook``.
            repo_or_conn: Optional default ``KvcsRepository`` or SQLite connection.

        Raises:
            ValueError: If *hook* is ``None``.
        """
        if hook is None:
            raise ValueError("hook must not be None")
        self.hook = hook
        self.repo_or_conn = repo_or_conn

    def _lookup_op_row(
        self,
        conn: sqlite3.Connection | None,
        op_id: str | None,
    ) -> sqlite3.Row | None:
        if conn is None or not op_id:
            return None
        row = conn.execute(
            "SELECT op_id, commit_id, op_kind, scope_id, target_id, payload_json, evidence_json "
            "FROM commit_ops WHERE op_id = ?",
            (op_id,),
        ).fetchone()
        if row is not None:
            return row
        if "::rep" in op_id:
            parent_op_id = op_id.split("::rep", 1)[0]
            return conn.execute(
                "SELECT op_id, commit_id, op_kind, scope_id, target_id, "
                "payload_json, evidence_json FROM commit_ops WHERE op_id = ?",
                (parent_op_id,),
            ).fetchone()
        return None

    def _is_op_visible(
        self,
        cand: SeedCandidate,
        *,
        view: ProjectedStateView,
        conn: sqlite3.Connection | None,
        eff_max_char_end: int | None,
        eff_as_of: str | None,
    ) -> tuple[bool, tuple[str, ...]]:
        """Verify candidate operation provenance against *view* when ``conn`` is available."""
        op_row = self._lookup_op_row(conn, cand.op_id)
        if op_row is None:
            if eff_max_char_end is not None and cand.reveal_char_end is None:
                return False, ()
            return True, ()

        op_kind = str(op_row["op_kind"])
        payload = json.loads(str(op_row["payload_json"]))
        evidence = json.loads(str(op_row["evidence_json"]))

        # Resolve replacement payload when candidate came from a CORRECT_COMMIT op.
        if op_kind == OpKind.CORRECT_COMMIT and cand.op_id and "::rep" in cand.op_id:
            try:
                rep_idx = int(cand.op_id.rsplit("::rep", 1)[1])
            except ValueError:
                return False, ()
            reps = payload.get("replacement_ops", [])
            if not isinstance(reps, list) or rep_idx < 0 or rep_idx >= len(reps):
                return False, ()
            rep = reps[rep_idx]
            if not isinstance(rep, Mapping):
                return False, ()
            op_kind = str(rep.get("op_kind") or "")
            payload = dict(rep.get("payload") or {})
            evidence = dict(rep.get("evidence") or evidence)
        elif str(op_row["commit_id"]) != cand.commit_id:
            return False, ()

        if eff_max_char_end is not None:
            raw_span = payload.get("source_span")
            span_map = raw_span if isinstance(raw_span, Mapping) else None
            ev_char_end = _opt_int(evidence.get("char_end"))
            span_char_end = _opt_int(span_map.get("char_end")) if span_map is not None else None
            actual_char_end = ev_char_end if ev_char_end is not None else span_char_end
            if actual_char_end is not None and actual_char_end > eff_max_char_end:
                return False, ()

        if op_kind == OpKind.ADD_ASSERTION:
            aid = str(payload.get("assertion_id") or op_row["target_id"])
            if aid not in view.assertions:
                return False, ()
        elif op_kind == OpKind.ADD_NAME:
            nid = str(payload.get("name_id") or op_row["target_id"])
            if nid not in view.entity_names:
                return False, ()
        elif op_kind == OpKind.ADD_MENTION:
            mid = str(payload.get("mention_id") or op_row["target_id"])
            if mid not in view.mentions:
                return False, ()
            binding = view.mention_bindings.get(mid)
            if binding is not None and binding.entity_id and binding.entity_id in view.entities:
                return True, (binding.entity_id,)
        elif op_kind == OpKind.SET_ENTITY_STATE:
            matched_state = any(
                entry.op_id == cand.op_id
                for entries in view.entity_states.values()
                for entry in entries
            )
            if not matched_state:
                return False, ()
        elif op_kind == OpKind.REGISTER_DOCUMENT:
            doc_id = str(payload.get("doc_id") or op_row["target_id"])
            version = str(payload.get("version") or "")
            vkey = document_version_key(doc_id, version) if version else ""
            if vkey:
                if vkey in view.document_retractions:
                    return False, ()
                dv = view.document_version_index.get(vkey)
                if dv is None or dv.retracted or not _version_visible_at(dv, eff_as_of):
                    return False, ()

        return True, ()

    def _filter_candidate(
        self,
        cand: SeedCandidate,
        *,
        view: ProjectedStateView,
        conn: sqlite3.Connection | None,
        allowed_commits: set[str],
        retracted_doc_ids: set[str],
        eff_max_ordinal: int | None,
        eff_max_char_end: int | None,
        eff_as_of: str | None,
        scope_id: str | None,
    ) -> SeedCandidate | None:
        if not cand.commit_id or cand.commit_id not in allowed_commits:
            return None
        if cand.op_id is not None and cand.op_id in view.superseded_ops:
            return None
        if (
            eff_max_ordinal is not None
            and cand.reveal_ordinal is not None
            and cand.reveal_ordinal > eff_max_ordinal
        ):
            return None
        if (
            eff_max_char_end is not None
            and cand.reveal_char_end is not None
            and cand.reveal_char_end > eff_max_char_end
        ):
            return None
        if scope_id is not None and cand.scope_id != scope_id:
            return None
        if cand.scope_id is not None and cand.scope_id not in view.scopes:
            return None

        if cand.version_key is not None:
            if cand.version_key in view.document_retractions:
                return None
            dv = view.document_version_index.get(cand.version_key)
            if dv is None or dv.retracted or not _version_visible_at(dv, eff_as_of):
                return None
        if cand.doc_id is not None:
            if cand.doc_id in retracted_doc_ids and cand.doc_id not in view.documents:
                return None
            versions = view.document_versions(cand.doc_id)
            if versions and cand.doc_id not in view.documents:
                return None

        op_ok, bound_entities = self._is_op_visible(
            cand,
            view=view,
            conn=conn,
            eff_max_char_end=eff_max_char_end,
            eff_as_of=eff_as_of,
        )
        if not op_ok:
            return None

        if cand.entity_ids:
            visible_eids = tuple(eid for eid in cand.entity_ids if eid in view.entities)
            if not visible_eids:
                return None
            return replace(cand, entity_ids=visible_eids)

        if bound_entities:
            return replace(cand, entity_ids=bound_entities)
        return cand

    def search_candidates(
        self,
        query: str,
        repo_or_view: Any | None = None,
        *,
        rev: str = "refs/heads/main",
        max_reveal_ordinal: int | None = None,
        max_char_end: int | None = None,
        as_of: str | None = None,
        scope_id: str | None = None,
        top_k: int = 8,
        view: ProjectedStateView | None = None,
        valid_time_mode: str = "strict",
    ) -> tuple[SeedCandidate, ...]:
        """Search the wrapped index and fail-closed filter against projected kernel state.

        Complexity:
            Time: O(k_fetch * |commit_ops lookup| + projection cost);
            Space: O(k_fetch).

        Args:
            query: Natural-language query string.
            repo_or_view: ``KvcsRepository``, SQLite connection, ``ProjectedState``, or
                ``ProjectedStateView``. Defaults to ``self.repo_or_conn``.
            rev: Git-style ref or commit ID to project when projecting from a repo.
            max_reveal_ordinal: Optional disclosure horizon ordinal ceiling.
            max_char_end: Optional character-offset disclosure horizon ceiling.
            as_of: Optional ISO-8601 valid-time query date (``YYYY-MM-DD``).
            scope_id: Optional scope filter enforced on candidates and projection.
            top_k: Maximum surviving candidates to return.
            view: Optional pre-projected ``ProjectedStateView``.
            valid_time_mode: Valid-time mode passed to ``project_view`` (``"strict"`` or
                ``"ignore"``).

        Returns:
            Tuple of horizon-verified ``SeedCandidate`` matches ordered by score.

        Raises:
            ValueError: If *top_k* is negative, *as_of* is malformed, or no repo/view
                was supplied.
        """
        if isinstance(top_k, bool) or not isinstance(top_k, int) or top_k < 0:
            raise ValueError("top_k must be a non-negative integer")
        if top_k == 0 or not isinstance(query, str) or not query.strip():
            return ()

        norm_as_of = _normalize_optional_as_of(as_of)
        resolved_view, conn = _resolve_view_and_conn(
            repo_or_view,
            default_repo_or_conn=self.repo_or_conn,
            view_override=view,
            rev=rev,
            max_reveal_ordinal=max_reveal_ordinal,
            max_char_end=max_char_end,
            as_of=norm_as_of,
            scope_id=scope_id,
            valid_time_mode=valid_time_mode,
        )

        eff_max_ordinal = (
            min(x for x in (max_reveal_ordinal, resolved_view.max_reveal_ordinal) if x is not None)
            if (max_reveal_ordinal is not None or resolved_view.max_reveal_ordinal is not None)
            else None
        )
        eff_as_of = (
            None
            if valid_time_mode == "ignore"
            else (norm_as_of if norm_as_of is not None else resolved_view.as_of)
        )

        fetch_k = max(top_k * 4, 32)
        raw_candidates = self.hook.search(query, top_k=fetch_k, scope_id=scope_id)

        allowed_commits = set(resolved_view.applied_commit_ids)
        retracted_doc_ids = {r.doc_id for r in resolved_view.document_retractions.values()}

        filtered: list[SeedCandidate] = []
        for cand in raw_candidates:
            safe_cand = self._filter_candidate(
                cand,
                view=resolved_view,
                conn=conn,
                allowed_commits=allowed_commits,
                retracted_doc_ids=retracted_doc_ids,
                eff_max_ordinal=eff_max_ordinal,
                eff_max_char_end=max_char_end,
                eff_as_of=eff_as_of,
                scope_id=scope_id,
            )
            if safe_cand is not None:
                filtered.append(safe_cand)

        filtered.sort(
            key=lambda c: (
                -float(c.score),
                c.reveal_ordinal if c.reveal_ordinal is not None else 0,
                c.commit_id or "",
                c.op_id or "",
                c.doc_id or "",
                c.entity_ids,
            )
        )
        return tuple(filtered[:top_k])

    def search_entities(
        self,
        query: str,
        repo_or_view: Any | None = None,
        *,
        rev: str = "refs/heads/main",
        max_reveal_ordinal: int | None = None,
        max_char_end: int | None = None,
        as_of: str | None = None,
        scope_id: str | None = None,
        top_k: int = 8,
        view: ProjectedStateView | None = None,
        valid_time_mode: str = "strict",
    ) -> tuple[str, ...]:
        """Return deduplicated, horizon-visible entity IDs matching *query*.

        Args:
            query: Natural-language query string.
            repo_or_view: ``KvcsRepository``, SQLite connection, ``ProjectedState``, or
                ``ProjectedStateView``. Defaults to ``self.repo_or_conn``.
            rev: Git-style ref or commit ID to project when projecting from a repo.
            max_reveal_ordinal: Optional disclosure horizon ordinal ceiling.
            max_char_end: Optional character-offset disclosure horizon ceiling.
            as_of: Optional ISO-8601 valid-time query date (``YYYY-MM-DD``).
            scope_id: Optional scope filter enforced on candidates and projection.
            top_k: Maximum unique entity IDs to return.
            view: Optional pre-projected ``ProjectedStateView``.
            valid_time_mode: Valid-time mode passed to ``project_view``.

        Returns:
            Ordered tuple of unique visible entity IDs ranked by candidate score.
        """
        if isinstance(top_k, bool) or not isinstance(top_k, int) or top_k < 0:
            raise ValueError("top_k must be a non-negative integer")
        if top_k == 0:
            return ()

        candidates = self.search_candidates(
            query,
            repo_or_view,
            rev=rev,
            max_reveal_ordinal=max_reveal_ordinal,
            max_char_end=max_char_end,
            as_of=as_of,
            scope_id=scope_id,
            top_k=max(top_k * 2, top_k),
            view=view,
            valid_time_mode=valid_time_mode,
        )
        seen: set[str] = set()
        entities: list[str] = []
        for cand in candidates:
            for eid in cand.entity_ids:
                if eid not in seen:
                    seen.add(eid)
                    entities.append(eid)
                    if len(entities) >= top_k:
                        return tuple(entities)
        return tuple(entities)

    def as_seed_fallback(
        self,
        repo_or_conn: Any | None = None,
        *,
        top_k: int = 8,
        max_char_end: int | None = None,
        scope_id: str | None = None,
    ) -> Callable[[str, ProjectedStateView], Sequence[str]]:
        """Build a ``seed_fallback`` callback compatible with ``compile_rule_ir`` and QCCE.

        ``compile_rule_ir`` invokes ``seed_fallback(question, view)`` on an already
        horizon-gated ``ProjectedStateView`` whenever direct name/ID matching finds no
        entity seed.

        Args:
            repo_or_conn: Optional ``KvcsRepository`` or SQLite connection used to resolve
                operation provenance against *view*. Defaults to ``self.repo_or_conn``.
            top_k: Maximum seed entity IDs returned per fallback invocation.
            max_char_end: Optional character-offset ceiling enforced on raw candidates.
            scope_id: Optional scope filter enforced on raw candidates.

        Returns:
            Callable matching ``Callable[[str, ProjectedStateView], Sequence[str]]``.
        """
        if isinstance(top_k, bool) or not isinstance(top_k, int) or top_k < 0:
            raise ValueError("top_k must be a non-negative integer")
        bound_repo = repo_or_conn if repo_or_conn is not None else self.repo_or_conn

        def _seed_fallback(question: str, view: ProjectedStateView) -> tuple[str, ...]:
            return self.search_entities(
                question,
                bound_repo,
                max_reveal_ordinal=view.max_reveal_ordinal,
                max_char_end=max_char_end,
                as_of=view.as_of,
                scope_id=scope_id,
                top_k=top_k,
                view=view,
                valid_time_mode="ignore" if view.as_of is None else "strict",
            )

        return _seed_fallback


__all__ = [
    "HorizonFilteredRetriever",
    "InMemoryLexicalRetriever",
    "IndexableRecord",
    "RetrieverIndexHook",
    "SeedCandidate",
    "extract_indexable_records",
]
