# SPDX-License-Identifier: Apache-2.0
"""Typed calls to the storage-independent Rust kernel."""

import json
from dataclasses import asdict, dataclass, field
from importlib import import_module
from typing import Literal

__all__ = [
    "AddEntity",
    "AddName",
    "Commit",
    "Horizon",
    "KvcsError",
    "Origin",
    "Projection",
    "Snapshot",
    "SourceSpan",
    "project",
    "validate_commit",
]


class KvcsError(ValueError):
    """A stable, content-free error code from the kernel or binding."""

    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


@dataclass(frozen=True, slots=True)
class SourceSpan:
    """Half-open Unicode scalar offsets into an immutable source and block."""

    doc_id: str
    block_id: str
    char_start: int
    char_end: int
    quote_sha256: str
    quote: str | None = field(default=None, repr=False)


@dataclass(frozen=True, slots=True)
class AddEntity:
    """A grounded entity introduction in the main scope."""

    op_id: str
    entity_id: str
    entity_type: str
    evidence: SourceSpan
    canonical_name_id: str | None = None


@dataclass(frozen=True, slots=True)
class AddName:
    """A grounded name introduction in the main scope."""

    op_id: str
    name_id: str
    entity_id: str
    display_text: str = field(repr=False)
    evidence: SourceSpan
    name_kind: str = "alias"


@dataclass(frozen=True, slots=True)
class Commit:
    """An append-only record whose operations are supplied in ledger order."""

    commit_id: str
    parent_ids: tuple[str, ...]
    reveal_ordinal: int
    ops: tuple[AddEntity | AddName, ...] = ()
    reveal_char_end: int | None = None


@dataclass(frozen=True, slots=True)
class Snapshot:
    """Caller-supplied history containing the required ancestry."""

    commits: tuple[Commit, ...] = ()
    main_scope_title: str = field(default="Main Scope", repr=False)


@dataclass(frozen=True, slots=True)
class Horizon:
    """Inclusive ordinal and character bounds; None uses the kernel defaults."""

    max_reveal_ordinal: int | None = None
    max_char_end: int | None = None


@dataclass(frozen=True, slots=True)
class Origin:
    """The operation and evidence behind a visible entity or name."""

    record_kind: Literal["entity", "name"]
    record_id: str
    applied_commit_id: str
    applied_op_id: str
    source_op_id: str | None
    replacement_index: int | None
    evidence: SourceSpan


@dataclass(frozen=True, slots=True)
class Projection:
    """Canonical state, its digest, and visible record origins outside the digest."""

    canonical_bytes: bytes = field(repr=False)
    state_hash: str
    hidden_operations: int
    origins: tuple[Origin, ...] = field(repr=False)


def _operation(op: AddEntity | AddName) -> dict[str, object]:
    if isinstance(op, AddEntity):
        kind, target = "ADD_ENTITY", op.entity_id
        payload = {"entity_type": op.entity_type}
        if op.canonical_name_id is not None:
            payload["canonical_name_id"] = op.canonical_name_id
    elif isinstance(op, AddName):
        kind, target = "ADD_NAME", op.name_id
        payload = {
            "entity_id": op.entity_id,
            "display_text": op.display_text,
            "name_kind": op.name_kind,
        }
    else:
        raise KvcsError("UNSUPPORTED_OPERATION")
    evidence = asdict(op.evidence)
    if op.evidence.quote is None:
        del evidence["quote"]
    return {
        "op_id": op.op_id,
        "op_kind": kind,
        "scope_id": "scope:main",
        "target_id": target,
        "payload": payload,
        "evidence": evidence,
    }


def _commit(commit: Commit) -> dict[str, object]:
    return {
        "commit_id": commit.commit_id,
        "parent_ids": commit.parent_ids,
        "reveal_ordinal": commit.reveal_ordinal,
        "reveal_char_end": commit.reveal_char_end,
        "ops": [_operation(op) for op in commit.ops],
    }


def _call(method: str, snapshot: Snapshot, **fields: object):
    try:
        native = import_module("kvcs_native")
    except ModuleNotFoundError as exc:
        if exc.name != "kvcs_native":
            raise
        raise KvcsError("NATIVE_UNAVAILABLE") from None
    call = getattr(native, method, None)
    if call is None:
        raise KvcsError("NATIVE_INCOMPATIBLE")
    request = {
        "version": 1,
        "snapshot": {
            "main_scope_title": snapshot.main_scope_title,
            "commits": [_commit(commit) for commit in snapshot.commits],
        },
        **fields,
    }
    try:
        data = json.dumps(request, allow_nan=False).encode("utf-8")
    except (TypeError, ValueError):
        raise KvcsError("INVALID_INPUT") from None
    try:
        return call(data)
    except native.ReplayError as exc:
        raise KvcsError(str(exc)) from None


def validate_commit(snapshot: Snapshot, commit: Commit) -> None:
    """Check a proposed append without persisting it or moving a branch head.

    Args:
        snapshot: Existing committed history.
        commit: Candidate not already present in the snapshot.

    Raises:
        KvcsError: If the kernel rejects the input or the extension is unavailable.
    """
    _call("validate_commit_json", snapshot, commit=_commit(commit))


def project(snapshot: Snapshot, *, revision: str, horizon: Horizon = Horizon()) -> Projection:
    """Project the selected ancestry using the Rust kernel.

    Args:
        snapshot: Authorized, consistent committed history.
        revision: Commit ID at the tip of the requested ancestry.
        horizon: Disclosure bounds for this projection.

    Returns:
        Canonical state bytes, SHA-256, hidden count, and visible record origins.

    Raises:
        KvcsError: If the kernel rejects the input or the extension is unavailable.
    """
    canonical, digest, hidden, raw_origins = _call(
        "project_json", snapshot, revision=revision, horizon=asdict(horizon)
    )
    origins = tuple(
        Origin(**{**item, "evidence": SourceSpan(**item["evidence"])})
        for item in json.loads(raw_origins)
    )
    return Projection(canonical, digest, hidden, origins)
