# SPDX-License-Identifier: Apache-2.0
"""Generic canonical-state exporter for KVCS.

The generic exporter is profile-agnostic: it emits the projected state as canonical JSON
and, for publication, removes every verbatim ``quote`` field while preserving hashes and
offsets.
"""

from __future__ import annotations

from typing import Any

from kvcs_core.projector import project_state_from_conn
from kvcs_core.schema import KVCS_SCHEMA_VERSION


def _as_conn(repo: Any) -> Any:
    return repo.conn if hasattr(repo, "conn") else repo


def _strip_quotes(node: Any) -> Any:
    if isinstance(node, dict):
        return {key: _strip_quotes(value) for key, value in node.items() if key != "quote"}
    if isinstance(node, list):
        return [_strip_quotes(value) for value in node]
    return node


def export_state(
    repo: Any,
    *,
    publication: bool = True,
    rev: str = "refs/heads/main",
    max_reveal_ordinal: int | None = None,
    as_of: str | None = None,
) -> dict[str, Any]:
    """Export the canonical projected state for a repository.

    Args:
        repo: An open ``KvcsRepository`` or a raw SQLite connection.
        publication: When ``True``, run the zero-LLM doctor fail-closed and strip every
            verbatim ``quote`` field from the exported state.
        rev: Git-style ref or commit ID to project.
        max_reveal_ordinal: Optional disclosure horizon.
        as_of: Optional ISO date for valid-time document selection.

    Returns:
        A JSON-serializable mapping with schema, profile, revision, state hash, and the
        canonical projected state.

    Raises:
        ValueError: If ``publication`` is requested and the doctor reports a violation.
    """
    conn = _as_conn(repo)
    if publication:
        from kvcs_core.doctor import run_doctor

        report = run_doctor(repo)
        if not report.ok:
            raise ValueError(f"Publication export blocked by kvcs doctor: {report.violations}")

    state = project_state_from_conn(
        conn,
        profile=getattr(repo, "profile", None),
        registry=getattr(repo, "registry", None),
        rev=rev,
        max_reveal_ordinal=max_reveal_ordinal,
        as_of=as_of,
    )
    payload: Any = state.to_canonical_dict()
    if publication:
        payload = _strip_quotes(payload)
    meta_rows = conn.execute("SELECT key, value FROM repo_meta").fetchall()
    meta = {str(row["key"]): str(row["value"]) for row in meta_rows}
    return {
        "kvcs_schema_version": KVCS_SCHEMA_VERSION,
        "publication": publication,
        "profile_id": meta.get("profile_id", ""),
        "profile_version": meta.get("profile_version", ""),
        "work_id": meta.get("work_id", ""),
        "edition_key": meta.get("edition_key", ""),
        "rev": state.rev,
        "as_of": state.as_of,
        "state_hash": state.state_hash(),
        "state": payload,
    }
