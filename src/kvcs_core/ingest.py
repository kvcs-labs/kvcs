# SPDX-License-Identifier: Apache-2.0
"""Deterministic UTF-8/character document chunking and ingestion helpers for KVCS."""

from __future__ import annotations

import re
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import date
from types import MappingProxyType
from typing import Any

from kvcs_core import ops
from kvcs_core.ids import document_version_key, sha256_hex
from kvcs_core.models import (
    AuthorKind,
    CommitRecord,
    CommitStage,
    GraphOp,
    MentionKind,
    OpKind,
    SourceSpan,
)
from kvcs_core.store import KvcsRepository

_PARAGRAPH_BREAK_RE = re.compile(r"\n\s*\n")

RepairBatchFn = Callable[
    [tuple[GraphOp | Mapping[str, Any], ...], tuple[dict[str, Any], ...]],
    Sequence[GraphOp | Mapping[str, Any]],
]


class IngestionRejectedError(ValueError):
    """Raised when staged ingestion operations are rejected and remain unrepaired."""

    def __init__(
        self,
        message: str,
        *,
        rejections: tuple[dict[str, Any], ...],
        accepted_count: int = 0,
        prior_rejections: tuple[dict[str, Any], ...] = (),
    ) -> None:
        """Initialize an explicit ingestion rejection error.

        Args:
            message: Human-readable rejection summary without source content.
            rejections: Rejection records from the failed staging attempt.
            accepted_count: Number of valid operations in the failed batch.
            prior_rejections: Initial rejection records when a repair retry also failed.
        """
        super().__init__(message)
        self.rejections = rejections
        self.accepted_count = accepted_count
        self.prior_rejections = prior_rejections


@dataclass(frozen=True, slots=True)
class TextChunk:
    """Deterministic character-indexed slice of a source document.

    Attributes:
        doc_id: Logical document identifier.
        block_id: Deterministic block identifier within the document.
        char_start: Inclusive character offset in the source document string.
        char_end: Exclusive character offset in the source document string.
        text: Slice prose when ``include_quote=True``, or ``None`` when stripped.
        quote_sha256: Lowercase hex SHA-256 digest of the UTF-8 slice bytes.
        locator: Immutable locator metadata for the chunk.
    """

    doc_id: str
    block_id: str
    char_start: int
    char_end: int
    text: str | None
    quote_sha256: str
    locator: Mapping[str, Any] = field(default_factory=lambda: MappingProxyType({}))


@dataclass(frozen=True, slots=True)
class IngestionReport:
    """Summary of an explicit document ingestion and commit cycle.

    Attributes:
        commit_record: Sealed ``CommitRecord`` created by the repository.
        accepted_count: Total operations committed in the sealed batch.
        rejected_ops: Rejection records surfaced before repair (empty on clean pass).
        doc_version_key: Stable ``docver:<doc_id>@<version>`` key for the document.
        mention_ids: Deterministic K-2 mention IDs created for the document chunks.
        chunk_count: Number of text chunks generated from the document.
    """

    commit_record: CommitRecord
    accepted_count: int
    rejected_ops: tuple[dict[str, Any], ...]
    doc_version_key: str
    mention_ids: tuple[str, ...]
    chunk_count: int


def _require_non_empty_str(value: Any, field_name: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{field_name} must be a non-empty string")
    return value


def _require_int(value: Any, field_name: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(f"{field_name} must be an integer")
    return value


def _paragraph_spans(text: str) -> list[tuple[int, int]]:
    """Return non-empty ``(start, end)`` character spans separated by blank lines."""
    spans: list[tuple[int, int]] = []
    cursor = 0
    for match in _PARAGRAPH_BREAK_RE.finditer(text):
        if match.start() > cursor:
            spans.append((cursor, match.start()))
        cursor = match.end()
    if cursor < len(text):
        spans.append((cursor, len(text)))
    return spans


def _window_range(start: int, end: int, chunk_size: int, overlap: int) -> list[tuple[int, int]]:
    """Slide a deterministic ``(chunk_size, overlap)`` character window over ``[start, end)``."""
    windows: list[tuple[int, int]] = []
    pos = start
    while pos < end:
        win_end = min(end, pos + chunk_size)
        windows.append((pos, win_end))
        if win_end == end:
            break
        pos = win_end - overlap
    return windows


def chunk_text(
    doc_id: str,
    text: str,
    *,
    block_prefix: str = "blk",
    chunk_size: int = 800,
    overlap: int = 80,
    include_quote: bool = True,
    preserve_paragraphs: bool = True,
) -> tuple[TextChunk, ...]:
    """Deterministically slice *text* into character-indexed ``TextChunk`` records.

    All offsets are Python character indices such that ``text[c.char_start:c.char_end]``
    equals the exact substring (whether ASCII, CJK, or multi-byte Unicode) and
    ``c.quote_sha256`` equals ``sha256_hex`` of its UTF-8 encoding.

    Args:
        doc_id: Non-empty logical document identifier.
        text: Source document text to chunk.
        block_prefix: Prefix for deterministic ``block_id`` labels (e.g. ``"blk:0"``).
        chunk_size: Maximum characters per chunk (must be >= 1).
        overlap: Sliding-window character overlap (must satisfy ``0 <= overlap < chunk_size``).
        include_quote: Whether to retain ``TextChunk.text``; when ``False``, ``text`` is
            ``None`` while ``quote_sha256`` is preserved.
        preserve_paragraphs: When ``True``, avoid splitting across blank-line paragraph
            boundaries unless a single paragraph exceeds ``chunk_size``.

    Returns:
        Tuple of ordered ``TextChunk`` records covering *text*.

    Raises:
        ValueError: If ``doc_id``, ``block_prefix``, ``text``, ``chunk_size``, or
            ``overlap`` is invalid.
    """
    doc = _require_non_empty_str(doc_id, "doc_id")
    prefix = _require_non_empty_str(block_prefix, "block_prefix")
    if not isinstance(text, str):
        raise ValueError("text must be a string")
    size = _require_int(chunk_size, "chunk_size")
    ov = _require_int(overlap, "overlap")
    if size < 1:
        raise ValueError("chunk_size must be >= 1")
    if ov < 0 or ov >= size:
        raise ValueError("overlap must satisfy 0 <= overlap < chunk_size")
    if not text:
        return ()

    raw_ranges: list[tuple[int, int, int | None]] = []
    if not preserve_paragraphs:
        for start, end in _window_range(0, len(text), size, ov):
            raw_ranges.append((start, end, None))
    else:
        para_spans = _paragraph_spans(text)
        if not para_spans:
            return ()
        group_start: int | None = None
        group_end: int | None = None
        group_para_start = 0

        for p_idx, (p_start, p_end) in enumerate(para_spans):
            if p_end - p_start > size:
                if group_start is not None and group_end is not None:
                    raw_ranges.append((group_start, group_end, group_para_start))
                    group_start = None
                    group_end = None
                for w_start, w_end in _window_range(p_start, p_end, size, ov):
                    raw_ranges.append((w_start, w_end, p_idx))
                continue

            if group_start is None:
                group_start = p_start
                group_end = p_end
                group_para_start = p_idx
            elif p_end - group_start <= size:
                group_end = p_end
            else:
                assert group_end is not None
                raw_ranges.append((group_start, group_end, group_para_start))
                group_start = p_start
                group_end = p_end
                group_para_start = p_idx

        if group_start is not None and group_end is not None:
            raw_ranges.append((group_start, group_end, group_para_start))

    chunks: list[TextChunk] = []
    for idx, (start, end, p_idx) in enumerate(raw_ranges):
        slice_text = text[start:end]
        locator_data: dict[str, Any] = {
            "chunk_index": idx,
            "preserve_paragraphs": bool(preserve_paragraphs),
        }
        if p_idx is not None:
            locator_data["paragraph_index"] = p_idx
        chunks.append(
            TextChunk(
                doc_id=doc,
                block_id=f"{prefix}:{idx}",
                char_start=start,
                char_end=end,
                text=slice_text if include_quote else None,
                quote_sha256=sha256_hex(slice_text),
                locator=MappingProxyType(locator_data),
            )
        )
    return tuple(chunks)


def span_for_substring(
    doc_id: str,
    block_id: str,
    block_text: str,
    quote: str,
    *,
    occurrence: int = 0,
    include_quote: bool = True,
    locator: Mapping[str, Any] | None = None,
) -> SourceSpan:
    """Locate an exact substring occurrence in *block_text* and build a ``SourceSpan``.

    Args:
        doc_id: Non-empty document identifier.
        block_id: Non-empty block identifier containing *block_text*.
        block_text: Full block text searched for *quote*.
        quote: Non-empty exact substring to anchor.
        occurrence: Zero-based non-overlapping match index to select.
        include_quote: Whether to retain verbatim ``quote`` on the returned ``SourceSpan``.
        locator: Optional profile-defined locator metadata.

    Returns:
        A validated ``SourceSpan`` covering the matched substring.

    Raises:
        ValueError: If inputs are invalid or the requested *occurrence* is not found.
    """
    if not isinstance(block_text, str):
        raise ValueError("block_text must be a string")
    if not isinstance(quote, str) or not quote:
        raise ValueError("quote must be a non-empty string")
    occ = _require_int(occurrence, "occurrence")
    if occ < 0:
        raise ValueError("occurrence must be >= 0")

    search_from = 0
    matched_pos = -1
    for _ in range(occ + 1):
        matched_pos = block_text.find(quote, search_from)
        if matched_pos < 0:
            raise ValueError(f"quote occurrence {occ} not found in block_text")
        search_from = matched_pos + len(quote)

    return ops.make_source_span(
        doc_id,
        block_id,
        matched_pos,
        matched_pos + len(quote),
        quote=quote,
        include_quote=include_quote,
        locator=locator,
    )


def to_source_span(chunk: TextChunk, *, include_quote: bool = True) -> SourceSpan:
    """Convert a ``TextChunk`` into a validated ``SourceSpan``.

    Args:
        chunk: Source ``TextChunk`` produced by ``chunk_text`` or equivalent.
        include_quote: Whether to keep ``chunk.text`` when present on *chunk*.

    Returns:
        A validated ``SourceSpan`` sharing the chunk's offsets and SHA-256 digest.
    """
    return ops.make_source_span(
        chunk.doc_id,
        chunk.block_id,
        chunk.char_start,
        chunk.char_end,
        quote=chunk.text,
        quote_sha256=chunk.quote_sha256,
        include_quote=include_quote and (chunk.text is not None),
        locator=chunk.locator,
    )


def _format_rejection_summary(rejections: Sequence[Mapping[str, Any]]) -> str:
    """Format a content-free rejection summary suitable for error messages and logs."""
    codes = sorted({str(item.get("reason_code") or "UNKNOWN") for item in rejections})
    return f"count={len(rejections)}, reason_codes={codes}"


class DocumentIngestor:
    """Helper bound to a ``KvcsRepository`` for chunked document registration and commits."""

    def __init__(self, repo: KvcsRepository) -> None:
        """Bind the ingestor to an open ``KvcsRepository``.

        Args:
            repo: Open ``KvcsRepository`` receiving staged and committed operations.
        """
        if repo is None:
            raise ValueError("repo must not be None")
        self.repo = repo

    def _default_mention_kind(self) -> str:
        """Select a profile-admitted mention kind for chunk mentions."""
        admitted = self.repo.profile.ontology.mention_kinds
        if "term" in admitted:
            return "term"
        if str(MentionKind.NAME) in admitted:
            return str(MentionKind.NAME)
        if admitted:
            return sorted(admitted)[0]
        return "term"

    def ingest_document_chunks(
        self,
        doc_id: str,
        version: str,
        text: str,
        *,
        reveal_ordinal: int,
        reveal_char_end: int | None = None,
        authority: str | None = None,
        effective_from: str | date | None = None,
        effective_to: str | date | None = None,
        extra_ops: Sequence[GraphOp | Mapping[str, Any]] = (),
        repair_fn: RepairBatchFn | None = None,
        branch_name: str = "main",
        scope_id: str = "scope:main",
        block_prefix: str = "blk",
        chunk_size: int = 800,
        overlap: int = 80,
        include_quote: bool = True,
        preserve_paragraphs: bool = True,
        mention_kind: MentionKind | str | None = None,
        metadata: Mapping[str, Any] | None = None,
        message: str | None = None,
        stage: CommitStage | str = CommitStage.STAGE1,
        author_kind: AuthorKind | str = AuthorKind.DETERMINISTIC,
        author_id: str = "ingestor",
        slot: str = "default",
    ) -> IngestionReport:
        """Chunk *text*, stage ``REGISTER_DOCUMENT`` + ``ADD_MENTION`` ops, and commit.

        When staging reports rejections and *repair_fn* is supplied, invokes *repair_fn*
        once with ``(batch, rejections)`` and re-stages the repaired batch. Initial
        rejections are preserved in ``IngestionReport.rejected_ops`` rather than dropped
        silently; unresolved rejections fail loudly with ``IngestionRejectedError``.

        Args:
            doc_id: Logical document identifier.
            version: Document version label.
            text: Document source text to chunk and digest.
            reveal_ordinal: Non-negative commit disclosure ordinal.
            reveal_char_end: Optional character-level disclosure ceiling.
            authority: Optional authority label (e.g. ``"published"``).
            effective_from: Optional valid-time start date (``YYYY-MM-DD``).
            effective_to: Optional valid-time exclusive end date (``YYYY-MM-DD``).
            extra_ops: Optional additional ``GraphOp`` objects or dicts to stage in the
                same atomic commit.
            repair_fn: Optional callback ``(batch, rejections) -> repaired_batch`` invoked
                at most once when staging rejects any operation.
            branch_name: Target branch name.
            scope_id: Target scope identifier.
            block_prefix: Prefix for deterministic chunk ``block_id`` values.
            chunk_size: Maximum characters per chunk.
            overlap: Sliding-window overlap for oversized paragraphs or ungrouped mode.
            include_quote: Whether to retain verbatim chunk text on spans and mentions.
            preserve_paragraphs: Whether to keep blank-line paragraphs intact when possible.
            mention_kind: Optional mention kind overriding the profile default.
            metadata: Optional document metadata mapping.
            message: Optional commit message (defaults to ``"ingest:<doc_id>@<version>"``).
            stage: Commit pipeline stage label.
            author_kind: Commit authorship category.
            author_id: Commit author identifier.
            slot: Staging slot name.

        Returns:
            ``IngestionReport`` containing the sealed ``CommitRecord``, counts,
            surfaced rejections, ``doc_version_key``, and created ``mention_ids``.

        Raises:
            IngestionRejectedError: If staging rejects operations and either
                ``repair_fn`` is ``None`` or the single repair attempt is still rejected.
            ValueError: If chunking, document fields, or commit horizon checks fail.
        """
        chunks = chunk_text(
            doc_id,
            text,
            block_prefix=block_prefix,
            chunk_size=chunk_size,
            overlap=overlap,
            include_quote=include_quote,
            preserve_paragraphs=preserve_paragraphs,
        )
        doc_op = ops.register_document(
            doc_id,
            version,
            scope_id=scope_id,
            authority=authority,
            effective_from=effective_from,
            effective_to=effective_to,
            content_sha256=sha256_hex(text),
            metadata=metadata,
        )
        resolved_mention_kind = (
            str(mention_kind) if mention_kind is not None else self._default_mention_kind()
        )
        mention_ops: list[GraphOp] = []
        for chunk in chunks:
            span = to_source_span(chunk, include_quote=include_quote)
            if include_quote and chunk.text is not None and chunk.text.strip():
                surface = chunk.text
            else:
                surface = f"span:{chunk.block_id}:{chunk.char_start}:{chunk.char_end}"
            mention_ops.append(
                ops.add_mention(
                    span,
                    surface,
                    resolved_mention_kind,
                    scope_id=scope_id,
                    span_policy=self.repo.profile.span_policy,
                    default_doc_id=doc_id,
                )
            )

        batch: tuple[GraphOp | Mapping[str, Any], ...] = (doc_op, *mention_ops, *extra_ops)
        staging = self.repo.stage_ops(batch, slot=slot, branch_name=branch_name)
        initial_rejections = staging.rejections
        final_staging = staging

        if not staging.ok:
            if repair_fn is None:
                raise IngestionRejectedError(
                    f"Ingestion batch rejected ({_format_rejection_summary(staging.rejections)})",
                    rejections=staging.rejections,
                    accepted_count=len(staging.accepted_ops),
                )
            repaired_batch = tuple(repair_fn(batch, staging.rejections))
            final_staging = self.repo.stage_ops(repaired_batch, slot=slot, branch_name=branch_name)
            if not final_staging.ok:
                raise IngestionRejectedError(
                    "Repaired ingestion batch still rejected "
                    f"({_format_rejection_summary(final_staging.rejections)})",
                    rejections=final_staging.rejections,
                    accepted_count=len(final_staging.accepted_ops),
                    prior_rejections=initial_rejections,
                )

        commit_message = message if message is not None else f"ingest:{doc_id}@{version}"
        commit_record = self.repo.commit(
            message=commit_message,
            reveal_ordinal=reveal_ordinal,
            reveal_char_end=reveal_char_end,
            stage=stage,
            author_kind=author_kind,
            author_id=author_id,
            primary_scope_id=scope_id,
            branch_name=branch_name,
            slot=slot,
        )
        mention_ids = tuple(
            str(op.payload.get("mention_id") or op.target_id)
            for op in final_staging.accepted_ops
            if op.op_kind == OpKind.ADD_MENTION
        )
        return IngestionReport(
            commit_record=commit_record,
            accepted_count=len(final_staging.accepted_ops),
            rejected_ops=initial_rejections,
            doc_version_key=document_version_key(doc_id, version),
            mention_ids=mention_ids,
            chunk_count=len(chunks),
        )


__all__ = [
    "DocumentIngestor",
    "IngestionRejectedError",
    "IngestionReport",
    "RepairBatchFn",
    "TextChunk",
    "chunk_text",
    "span_for_substring",
    "to_source_span",
]
