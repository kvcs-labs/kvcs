# SPDX-License-Identifier: Apache-2.0
"""Deterministic IDs, ULID generation, and canonical hashing helpers for KVCS."""

from __future__ import annotations

import hashlib
import json
import secrets
import threading
import time
from collections.abc import Mapping
from typing import Any

_CROCKFORD = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
_ULID_LOCK = threading.Lock()
_LAST_MS = -1
_LAST_RAND = 0


def _encode_base32(value: int, length: int) -> str:
    chars = ["0"] * length
    for idx in range(length - 1, -1, -1):
        chars[idx] = _CROCKFORD[value & 0x1F]
        value >>= 5
    return "".join(chars)


def new_ulid(timestamp_ms: int | None = None) -> str:
    """Return a 26-character monotonic Crockford Base32 ULID."""
    global _LAST_MS, _LAST_RAND
    with _ULID_LOCK:
        now_ms = int(time.time() * 1000) if timestamp_ms is None else int(timestamp_ms)
        if now_ms < 0:
            raise ValueError("timestamp_ms must be non-negative")
        if now_ms <= _LAST_MS:
            now_ms = _LAST_MS
            _LAST_RAND += 1
            if _LAST_RAND >= (1 << 80):
                now_ms += 1
                _LAST_RAND = secrets.randbits(80)
        else:
            _LAST_RAND = secrets.randbits(80)
        _LAST_MS = now_ms
        ts_part = _encode_base32(now_ms, 10)
        rand_part = _encode_base32(_LAST_RAND, 16)
        return f"{ts_part}{rand_part}"


def _json_default(value: Any) -> Any:
    if isinstance(value, Mapping):
        return dict(value)
    raise TypeError(f"Object of type {type(value).__name__} is not JSON serializable")


def canonical_json(obj: Any) -> str:
    """Serialize *obj* to canonical deterministic JSON with sorted keys and tight separators."""
    return json.dumps(
        obj,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        default=_json_default,
    )


def sha256_hex(data: str | bytes) -> str:
    """Return lowercase hexadecimal SHA-256 digest for *data*."""
    raw = data.encode("utf-8") if isinstance(data, str) else data
    return hashlib.sha256(raw).hexdigest()


def make_mention_id(doc_id: str, block_id: str, char_start: int, char_end: int) -> str:
    """Derive an immutable Mention ID purely from document, block, and span.

    By contract (ADR-044), Mention IDs never embed any ``entity_id`` so overlapping
    sliding windows deduplicate deterministically and ``SPLIT_ENTITY`` never rewrites history.
    """
    if not doc_id:
        raise ValueError("doc_id must be non-empty")
    if not block_id:
        raise ValueError("block_id must be non-empty")
    if char_start < 0 or char_end < char_start:
        raise ValueError(
            f"Invalid mention span: doc={doc_id!r}, block={block_id!r}, "
            f"start={char_start}, end={char_end}"
        )
    digest = sha256_hex(f"mention:v2:{doc_id}:{block_id}:{char_start}:{char_end}")
    return f"mnt_{digest[:24]}"


def document_version_key(doc_id: str, version: str) -> str:
    """Return the stable key for one document version.

    The key is the address used by version-targeted citations. It is derived only from the
    document identity and the profile-supplied version label; it never embeds projected
    entity state.
    """
    if not doc_id:
        raise ValueError("doc_id must be non-empty")
    if not version:
        raise ValueError("version must be non-empty")
    return f"docver:{doc_id}@{version}"


def make_legacy_spine_mention_id(
    edition_key: str, spine_index: int, char_start: int, char_end: int
) -> str:
    """Derive the pre-profile narrative Mention ID for existing repositories.

    New repositories should use the generic ``make_mention_id``. This function exists only
    so a narrative profile can reopen databases built before the profile split.
    """
    if not edition_key:
        raise ValueError("edition_key must be non-empty")
    if spine_index < 0 or char_start < 0 or char_end < char_start:
        raise ValueError(
            f"Invalid mention span: spine={spine_index}, start={char_start}, end={char_end}"
        )
    digest = sha256_hex(f"mention:v1:{edition_key}:{spine_index}:{char_start}:{char_end}")
    return f"mnt_{digest[:24]}"
