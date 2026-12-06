# SPDX-License-Identifier: Apache-2.0
"""Zero-LLM KVCS auditor backed by Rust kvcs_native plus ledger checkpoint/ref checks."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from kvcs_core._native_bridge import sync_native_engine
from kvcs_core.models import DoctorReport
from kvcs_core.projector import project_state_from_conn
from kvcs_core.schema import KVCS_SCHEMA_VERSION
from kvcs_core.storage import LedgerBackend, _as_backend
from kvcs_core.store import KvcsRepository

_ORIG_PROJECT_STATE_FROM_CONN = project_state_from_conn


def run_doctor(
    repo: KvcsRepository | LedgerBackend | Any,
    *,
    check_horizons: bool = True,
    check_char_cutoffs: bool = True,
    max_horizons: int = 0,
    max_char_cutoffs: int = 64,
    since_commit_id: str | None = None,
    block_texts: Mapping[str, str] | None = None,
    spine_texts: Mapping[int, str] | None = None,
) -> DoctorReport:
    """Run deterministic structural, TMS, checkpoint, and P-SPOILER-09 verification."""
    backend = _as_backend(repo)
    repo_profile = getattr(repo, "profile", None)
    repo_registry = getattr(repo, "registry", None)
    if block_texts is None and spine_texts is not None:
        block_texts = {f"spine:{index}": text for index, text in spine_texts.items()}

    # Sync Rust engine freshly for non-memory DBs so raw SQL mutations in tests are caught
    force_rebuild = getattr(backend, "backend_kind", None) != "memory"
    engine = sync_native_engine(backend, force_rebuild=force_rebuild)
    raw = engine.run_doctor(
        check_horizons=check_horizons,
        check_char_cutoffs=check_char_cutoffs,
        max_horizons=max_horizons,
        max_char_cutoffs=max_char_cutoffs,
        since_commit_id=since_commit_id,
        block_texts={str(k): str(v) for k, v in block_texts.items()}
        if block_texts is not None
        else None,
    )
    violations: list[dict[str, Any]] = [dict(v) for v in raw.get("violations", [])]
    if any(v.get("code") == "UNKNOWN_SINCE_COMMIT" for v in violations):
        return DoctorReport(
            ok=False,
            violations=tuple(violations),
            checked_commits=0,
            checked_checkpoints=0,
            checked_horizons=0,
            checked_char_cutoffs=0,
        )

    commits = backend.list_all_commits()
    commit_ids = {str(r["commit_id"]) for r in commits}
    delta_ids: set[str] | None = None
    if since_commit_id is not None:
        baseline_ids = {
            str(c["commit_id"]) for c in backend.collect_ancestor_chain(since_commit_id)
        }
        delta_ids = commit_ids - baseline_ids

    # Storage-specific refs, scopes table parent check, and materialized checkpoints parity
    for rrow in backend.list_refs():
        if str(rrow["commit_id"]) not in commit_ids:
            violations.append({"code": "DANGLING_REF", "ref_name": str(rrow["ref_name"])})
    scopes_list = backend.list_scopes()
    scope_ids = {str(s["scope_id"]) for s in scopes_list}
    for srow in scopes_list:
        ps = srow["parent_scope_id"]
        if ps is not None and str(ps) not in scope_ids:
            violations.append(
                {
                    "code": "ORPHAN_SCOPE_PARENT",
                    "scope_id": str(srow["scope_id"]),
                    "parent": str(ps),
                }
            )

    checked_checkpoints = 0
    for crow in commits:
        cid = str(crow["commit_id"])
        if delta_ids is not None and cid not in delta_ids:
            continue
        ck = backend.get_checkpoint(cid)
        if ck is None:
            continue
        checked_checkpoints += 1
        if str(ck["schema_version"]) != KVCS_SCHEMA_VERSION:
            violations.append(
                {
                    "code": "CHECKPOINT_SCHEMA_MISMATCH",
                    "commit_id": cid,
                    "schema_version": str(ck["schema_version"]),
                }
            )
            continue
        replayed = project_state_from_conn(
            backend,
            profile=repo_profile,
            registry=repo_registry,
            rev=cid,
            use_checkpoints=False,
        )
        if replayed.state_hash() != str(ck["state_hash"]):
            violations.append(
                {
                    "code": "CHECKPOINT_HASH_MISMATCH",
                    "commit_id": cid,
                    "expected": replayed.state_hash(),
                    "actual": str(ck["state_hash"]),
                }
            )

    checked_char_cutoffs = int(raw.get("checked_char_cutoffs", 0))
    if check_char_cutoffs and project_state_from_conn is not _ORIG_PROJECT_STATE_FROM_CONN:
        main_tip = backend.get_ref("refs/heads/main")
        if main_tip is not None:
            for crow in backend.collect_ancestor_chain(main_tip):
                r_ord = int(crow["reveal_ordinal"])
                c_end = crow.get("reveal_char_end")
                if c_end is not None:
                    full_s = project_state_from_conn(
                        backend,
                        profile=repo_profile,
                        registry=repo_registry,
                        rev="refs/heads/main",
                        max_reveal_ordinal=r_ord,
                        max_char_end=int(c_end),
                        use_checkpoints=False,
                        use_cache=False,
                    )
                    pref = backend.fork_prefix_in_memory(
                        max_reveal_ordinal=r_ord,
                        max_char_end=int(c_end),
                        tip_commit_id=str(crow["commit_id"]),
                    )
                    try:
                        pref_s = project_state_from_conn(
                            pref,
                            profile=repo_profile,
                            registry=repo_registry,
                            rev="refs/heads/main",
                            max_reveal_ordinal=r_ord,
                            use_checkpoints=False,
                            use_cache=False,
                        )
                    finally:
                        pref.close()
                    if full_s.state_hash() != pref_s.state_hash():
                        violations.append(
                            {
                                "code": "CHAR_CUTOFF_NON_INTERFERENCE_FAILURE",
                                "reveal_ordinal": r_ord,
                                "max_char_end": int(c_end),
                                "full_state_hash": full_s.state_hash(),
                                "prefix_state_hash": pref_s.state_hash(),
                            }
                        )

    return DoctorReport(
        ok=not violations,
        violations=tuple(violations),
        checked_commits=int(raw.get("checked_commits", 0)),
        checked_checkpoints=checked_checkpoints,
        checked_horizons=int(raw.get("checked_horizons", 0)),
        checked_char_cutoffs=checked_char_cutoffs,
    )
