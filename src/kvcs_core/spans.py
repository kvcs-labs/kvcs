# SPDX-License-Identifier: Apache-2.0
"""Evidence-span normalization helpers shared by the kernel and profiles."""

from __future__ import annotations

from typing import Any


def span_parts(raw: Any) -> tuple[str, str, int, int] | None:
    """Normalize a raw evidence span for comparison.

    Args:
        raw: Candidate span mapping, possibly using the legacy ``spine_index`` form.

    Returns:
        A ``(doc_id, block_id, char_start, char_end)`` tuple, or ``None`` when *raw*
        is not a usable span.
    """
    if not isinstance(raw, dict):
        return None
    if "char_start" not in raw or "char_end" not in raw:
        return None
    doc_id = str(raw.get("doc_id") or "")
    block_id = str(raw.get("block_id") or "")
    if not block_id and "spine_index" in raw:
        block_id = f"spine:{int(raw['spine_index'])}"
    if not block_id:
        return None
    return doc_id, block_id, int(raw["char_start"]), int(raw["char_end"])
