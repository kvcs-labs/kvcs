# SPDX-License-Identifier: Apache-2.0
"""Zero-LLM KVCS auditor for DAG integrity, TMS cycles, checkpoints, and P-SPOILER-09."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from kvcs_core.ids import sha256_hex
from kvcs_core.models import DoctorReport, OpKind
from kvcs_core.projector import project_state_from_conn
from kvcs_core.schema import KVCS_SCHEMA_VERSION
from kvcs_core.spans import span_parts
from kvcs_core.storage import LedgerBackend, _as_backend
from kvcs_core.store import KvcsRepository, compute_manifest_hash


def _has_cycle(graph: dict[str, list[str]]) -> bool:
    state: dict[str, int] = {}  # 0=unvisited, 1=visiting, 2=done

    def _dfs(node: str) -> bool:
        mark = state.get(node, 0)
        if mark == 1:
            return True
        if mark == 2:
            return False
        state[node] = 1
        for nxt in graph.get(node, ()):
            if _dfs(nxt):
                return True
        state[node] = 2
        return False

    return any(_dfs(n) for n in list(graph.keys()))


def _sample_sorted(values: list[Any], limit: int) -> list[Any]:
    if limit <= 0 or len(values) <= limit:
        return values
    if limit == 1:
        return [values[-1]]
    step = (len(values) - 1) / float(limit - 1)
    indices = sorted({min(len(values) - 1, round(i * step)) for i in range(limit)})
    return [values[i] for i in indices]


def _verify_prefix_non_interference(
    backend: LedgerBackend,
    violations: list[dict[str, Any]],
    *,
    ordinals_filter: set[int] | None = None,
    max_horizons: int = 0,
    profile: Any = None,
    registry: Any = None,
) -> int:
    all_ordinals = backend.list_distinct_reveal_ordinals()
    if not all_ordinals:
        return 0
    candidate_ordinals = (
        all_ordinals
        if ordinals_filter is None
        else [h for h in all_ordinals if h in ordinals_filter]
    )
    sampled_ordinals = _sample_sorted(candidate_ordinals, max_horizons)
    if not sampled_ordinals:
        return 0

    checked = 0
    for h in sampled_ordinals:
        full_state = project_state_from_conn(
            backend,
            profile=profile,
            registry=registry,
            rev="refs/heads/main",
            max_reveal_ordinal=h,
            use_checkpoints=False,
        )
        tip_id = (
            full_state.applied_commit_ids[-1]
            if full_state.applied_commit_ids
            else str(full_state.rev)
        )
        prefix_backend = backend.fork_prefix_in_memory(
            max_reveal_ordinal=h,
            tip_commit_id=tip_id,
        )
        try:
            prefix_state = project_state_from_conn(
                prefix_backend,
                profile=profile,
                registry=registry,
                rev="refs/heads/main",
                max_reveal_ordinal=None,
                use_checkpoints=False,
            )
        finally:
            prefix_backend.close()
        checked += 1
        if full_state.state_hash() != prefix_state.state_hash():
            violations.append(
                {
                    "code": "P_SPOILER_09_NON_INTERFERENCE_FAILURE",
                    "reveal_ordinal": h,
                    "full_hash": full_state.state_hash(),
                    "prefix_hash": prefix_state.state_hash(),
                }
            )
    return checked


def _verify_anchor_resolution(
    backend: LedgerBackend,
    block_texts: Mapping[str, str],
    violations: list[dict[str, Any]],
    *,
    commit_filter: set[str] | None = None,
) -> None:
    """Verify that every stored span still resolves to its recorded quote hash.

    Args:
        backend: Open :class:`LedgerBackend`.
        block_texts: Mapping from ``block_id`` to the authoritative block text.
        violations: Mutable violation accumulator.
        commit_filter: Optional commit allowlist for incremental verification.
    """
    for orow in backend.list_commit_ops():
        if commit_filter is not None and str(orow["commit_id"]) not in commit_filter:
            continue
        ev = orow["evidence"]
        if not isinstance(ev, Mapping) or "quote_sha256" not in ev:
            continue
        parts = span_parts(ev)
        if parts is None:
            continue
        doc_id, block_id, cs, ce = parts
        expected_sha = str(ev["quote_sha256"])
        block_text = block_texts.get(block_id)
        if (
            block_text is None
            or cs < 0
            or ce <= cs
            or ce > len(block_text)
            or sha256_hex(block_text[cs:ce]) != expected_sha
        ):
            violations.append(
                {
                    "code": "ANCHOR_RESOLUTION_MISMATCH",
                    "table": "commit_ops",
                    "op_id": str(orow["op_id"]),
                    "op_kind": str(orow["op_kind"]),
                    "doc_id": doc_id,
                    "block_id": block_id,
                    "char_start": cs,
                    "char_end": ce,
                }
            )
    for mrow in backend.list_mentions():
        if commit_filter is not None and str(mrow["introduced_commit_id"]) not in commit_filter:
            continue
        span = mrow["source_span"]
        if not isinstance(span, Mapping) or "quote_sha256" not in span:
            continue
        parts = span_parts(span)
        if parts is None:
            continue
        doc_id, block_id, cs, ce = parts
        expected_sha = str(span["quote_sha256"])
        block_text = block_texts.get(block_id)
        if (
            block_text is None
            or cs < 0
            or ce <= cs
            or ce > len(block_text)
            or sha256_hex(block_text[cs:ce]) != expected_sha
        ):
            violations.append(
                {
                    "code": "ANCHOR_RESOLUTION_MISMATCH",
                    "table": "mentions",
                    "mention_id": str(mrow["mention_id"]),
                    "doc_id": doc_id,
                    "block_id": block_id,
                    "char_start": cs,
                    "char_end": ce,
                }
            )


def _verify_document_references(
    backend: LedgerBackend,
    violations: list[dict[str, Any]],
    *,
    commit_filter: set[str] | None = None,
) -> None:
    """Ensure every span with a ``doc_id`` references a registered document.

    Args:
        backend: Open :class:`LedgerBackend`.
        violations: Mutable violation accumulator.
        commit_filter: Optional commit allowlist for incremental verification.
    """
    doc_ids: set[str] = set()
    for row in backend.list_commit_ops(op_kind=OpKind.REGISTER_DOCUMENT):
        doc_id = row["payload"].get("doc_id")
        if doc_id:
            doc_ids.add(str(doc_id))
    if not doc_ids:
        return

    for op_row in backend.list_commit_ops():
        if commit_filter is not None and str(op_row["commit_id"]) not in commit_filter:
            continue
        parts = span_parts(op_row["evidence"])
        if parts is None or not parts[0]:
            continue
        if parts[0] not in doc_ids:
            violations.append(
                {
                    "code": "UNKNOWN_DOCUMENT",
                    "table": "commit_ops",
                    "op_id": str(op_row["op_id"]),
                    "doc_id": parts[0],
                }
            )

    for mrow in backend.list_mentions():
        if commit_filter is not None and str(mrow["introduced_commit_id"]) not in commit_filter:
            continue
        parts = span_parts(mrow["source_span"])
        if parts is None or not parts[0]:
            continue
        if parts[0] not in doc_ids:
            violations.append(
                {
                    "code": "UNKNOWN_DOCUMENT",
                    "table": "mentions",
                    "mention_id": str(mrow["mention_id"]),
                    "doc_id": parts[0],
                }
            )


def _verify_char_prefix_non_interference(
    backend: LedgerBackend,
    violations: list[dict[str, Any]],
    *,
    max_cutoffs: int = 64,
    min_ordinal: int | None = None,
    profile: Any = None,
    registry: Any = None,
) -> int:
    """Verify P-SPOILER-09 non-interference at character-offset granularity.

    For each sampled ``(reveal_ordinal, char_cutoff)`` along ``refs/heads/main``,
    projecting the full backend under ``max_reveal_ordinal`` + ``max_char_end`` must
    match projecting an in-memory prefix backend stripped of future commits and of
    operations whose ``evidence.char_end`` exceeds ``char_cutoff``.
    """
    main_commit_id = backend.get_ref("refs/heads/main")
    if main_commit_id is None:
        return 0
    chain = backend.collect_ancestor_chain(main_commit_id)
    if not chain:
        return 0

    cutoff_set: set[tuple[int, int]] = set()
    for crow in chain:
        cid = str(crow["commit_id"])
        r_ord = int(crow["reveal_ordinal"])
        if crow["reveal_char_end"] is not None and (min_ordinal is None or r_ord >= min_ordinal):
            cutoff_set.add((r_ord, int(crow["reveal_char_end"])))
        for orow in backend.list_commit_ops(commit_id=cid):
            ev = orow["evidence"]
            if isinstance(ev, Mapping) and ev.get("char_end") is not None:
                char_end = int(ev["char_end"])
                if min_ordinal is None or r_ord >= min_ordinal:
                    cutoff_set.add((r_ord, char_end))

    if not cutoff_set:
        return 0
    sorted_cutoffs = _sample_sorted(sorted(cutoff_set), max_cutoffs)

    checked = 0
    for ordinal, char_cutoff in sorted_cutoffs:
        included = [c for c in chain if int(c["reveal_ordinal"]) <= ordinal]
        if not included:
            continue
        included_ids = [str(c["commit_id"]) for c in included]
        full_state = project_state_from_conn(
            backend,
            profile=profile,
            registry=registry,
            rev="refs/heads/main",
            max_reveal_ordinal=ordinal,
            max_char_end=char_cutoff,
            use_checkpoints=True,
            use_cache=False,
        )
        prefix_backend = backend.fork_prefix_in_memory(
            max_reveal_ordinal=ordinal,
            max_char_end=char_cutoff,
            tip_commit_id=included_ids[-1],
            included_commit_ids=included_ids,
        )
        try:
            prefix_state = project_state_from_conn(
                prefix_backend,
                profile=profile,
                registry=registry,
                rev="refs/heads/main",
                use_checkpoints=False,
                use_cache=False,
            )
        finally:
            prefix_backend.close()

        checked += 1
        if full_state.state_hash() != prefix_state.state_hash():
            violations.append(
                {
                    "code": "CHAR_CUTOFF_NON_INTERFERENCE_FAILURE",
                    "reveal_ordinal": ordinal,
                    "max_char_end": char_cutoff,
                    "full_state_hash": full_state.state_hash(),
                    "prefix_state_hash": prefix_state.state_hash(),
                }
            )
    return checked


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
    """Run deterministic structural, TMS, checkpoint, and P-SPOILER-09 verification.

    Args:
        repo: Open KVCS repository, :class:`LedgerBackend`, or SQLite connection.
        check_horizons: When ``True``, verify prefix truncation non-interference.
        check_char_cutoffs: When ``True``, verify character-offset non-interference.
        max_horizons: Optional upper bound on sampled reveal ordinals (``0`` checks all).
        max_char_cutoffs: Upper bound on sampled character cutoffs (``0`` checks all).
        since_commit_id: Optional ancestor commit ID; when set, incremental mode audits
            commits descending after *since_commit_id* plus full DAG/state invariants.
        block_texts: Optional mapping from ``block_id`` to authoritative block text; when
            supplied, every span must still resolve to its recorded quote hash.
        spine_texts: Deprecated narrative shorthand; keys are converted to
            ``spine:<index>`` block IDs.

    Returns:
        A doctor report with all violations and audit counters.
    """
    backend = _as_backend(repo)
    repo_profile = getattr(repo, "profile", None)
    repo_registry = getattr(repo, "registry", None)
    meta = backend.get_meta()
    edition_key = meta.get("edition_key", "")
    if block_texts is None and spine_texts is not None:
        block_texts = {f"spine:{index}": text for index, text in spine_texts.items()}
    violations: list[dict[str, Any]] = []

    commits = backend.list_all_commits()
    commit_ids = {str(r["commit_id"]) for r in commits}

    delta_ids: set[str] | None = None
    if since_commit_id is not None:
        if since_commit_id not in commit_ids:
            violations.append({"code": "UNKNOWN_SINCE_COMMIT", "commit_id": since_commit_id})
            return DoctorReport(
                ok=False,
                violations=tuple(violations),
                checked_commits=0,
                checked_checkpoints=0,
                checked_horizons=0,
                checked_char_cutoffs=0,
            )
        baseline_ids = {
            str(c["commit_id"]) for c in backend.collect_ancestor_chain(since_commit_id)
        }
        delta_ids = commit_ids - baseline_ids

    # 1. Commit DAG acyclicity + parent existence + manifest hash verification.
    dag_adj: dict[str, list[str]] = {cid: [] for cid in commit_ids}
    parents_by_cid: dict[str, list[str]] = {}
    for cid_p, pid_p, _order_p in backend.list_commit_parents():
        parents_by_cid.setdefault(cid_p, []).append(pid_p)

    ops_by_cid: dict[str, list[dict[str, Any]]] = {}
    if delta_ids is None or delta_ids:
        for orow in backend.list_commit_ops():
            ocid = str(orow["commit_id"])
            if delta_ids is None or ocid in delta_ids:
                ops_by_cid.setdefault(ocid, []).append(orow)
        for op_list in ops_by_cid.values():
            op_list.sort(key=lambda item: int(item["op_order"]))

    for crow in commits:
        cid = str(crow["commit_id"])
        parent_ids = parents_by_cid.get(cid, [])
        for pid in parent_ids:
            if pid not in commit_ids:
                violations.append({"code": "DANGLING_PARENT", "commit_id": cid, "parent_id": pid})
            else:
                dag_adj[cid].append(pid)

        if delta_ids is not None and cid not in delta_ids:
            continue
        ops_reconstructed = [
            {
                "op_id": str(orow["op_id"]),
                "op_kind": str(orow["op_kind"]),
                "scope_id": str(orow["scope_id"]),
                "target_id": str(orow["target_id"]),
                "payload": orow["payload"],
                "evidence": orow["evidence"],
            }
            for orow in ops_by_cid.get(cid, [])
        ]
        expected_hash = compute_manifest_hash(
            repo_id=str(crow["repo_id"]),
            branch_name=str(crow["branch_name"]),
            primary_scope_id=str(crow["primary_scope_id"]),
            reveal_ordinal=int(crow["reveal_ordinal"]),
            reveal_char_end=crow["reveal_char_end"],
            stage=str(crow["stage"]),
            parent_ids=parent_ids,
            ops=ops_reconstructed,
        )
        if expected_hash != str(crow["manifest_hash"]):
            violations.append(
                {
                    "code": "MANIFEST_HASH_MISMATCH",
                    "commit_id": cid,
                    "expected": expected_hash,
                    "actual": str(crow["manifest_hash"]),
                }
            )

    if _has_cycle(dag_adj):
        violations.append({"code": "COMMIT_DAG_CYCLE"})

    # 2. Mention purity check.
    for mrow in backend.list_mentions():
        if delta_ids is not None and str(mrow["introduced_commit_id"]) not in delta_ids:
            continue
        mid = str(mrow["mention_id"])
        span_raw = mrow["source_span"]
        try:
            if repo_profile is None:
                from kvcs_core.profile import GENERIC_PROFILE

                active_profile = GENERIC_PROFILE
            else:
                active_profile = repo_profile
            span = active_profile.parse_span(span_raw, default_doc_id=edition_key)
            expected_mid = active_profile.mention_id(span, default_doc_id=edition_key)
        except Exception as exc:
            violations.append(
                {
                    "code": "INVALID_MENTION_SPAN",
                    "mention_id": mid,
                    "detail": str(exc),
                }
            )
            continue
        if mid != expected_mid:
            violations.append(
                {
                    "code": "IMPURE_MENTION_ID",
                    "mention_id": mid,
                    "expected": expected_mid,
                }
            )
        seen_eids: set[str] = set()
        for brow in backend.list_mention_bindings(mention_id=mid):
            raw_eid = brow.get("entity_id")
            if raw_eid is None:
                continue
            eid = str(raw_eid)
            if eid in seen_eids:
                continue
            seen_eids.add(eid)
            if len(eid) >= 3 and eid in mid:
                violations.append(
                    {
                        "code": "MENTION_ID_LEAKS_ENTITY_ID",
                        "mention_id": mid,
                        "entity_id": eid,
                    }
                )

    _verify_document_references(backend, violations, commit_filter=delta_ids)

    # 3. Refs & scopes integrity.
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

    # 3b. Scope lifecycle consistency along main branch lineage.
    main_commit_id = backend.get_ref("refs/heads/main")
    if main_commit_id is not None and main_commit_id in commit_ids and not _has_cycle(dag_adj):
        open_scopes: set[str] = {"scope:main"}
        for crow in backend.collect_ancestor_chain(main_commit_id):
            cid = str(crow["commit_id"])
            closed_here: list[str] = []
            for op_r in backend.list_commit_ops(commit_id=cid):
                okind = str(op_r["op_kind"])
                sid = str(op_r["scope_id"])
                if okind == "OPEN_SCOPE":
                    open_scopes.add(sid)
                elif okind == "CLOSE_SCOPE" and sid != "scope:main":
                    closed_here.append(sid)
            pscope = str(crow["primary_scope_id"])
            if pscope not in open_scopes:
                violations.append(
                    {
                        "code": "COMMIT_IN_CLOSED_OR_UNOPENED_SCOPE",
                        "commit_id": cid,
                        "scope_id": pscope,
                        "reveal_ordinal": int(crow["reveal_ordinal"]),
                    }
                )
            for sid in closed_here:
                open_scopes.discard(sid)

    # 3c. Referential integrity across projected entities, assertions, transitions, and TMS.
    if main_commit_id is not None and main_commit_id in commit_ids and not _has_cycle(dag_adj):
        full_state = project_state_from_conn(
            backend,
            profile=repo_profile,
            registry=repo_registry,
            rev="refs/heads/main",
            use_checkpoints=False,
            use_cache=True,
            read_only=True,
        )
        for aid, ast in full_state.assertions.items():
            subj = str(ast["subject_id"])
            obj = str(ast["object_ref"])
            subject_version_key = ast.get("subject_version_key")
            if subj not in full_state.entities and not subject_version_key:
                violations.append(
                    {
                        "code": "DANGLING_ASSERTION_SUBJECT",
                        "assertion_id": aid,
                        "subject_id": subj,
                    }
                )
            if (
                subject_version_key
                and str(subject_version_key) not in full_state.document_version_index
            ):
                violations.append(
                    {
                        "code": "UNKNOWN_DOCUMENT_VERSION",
                        "assertion_id": aid,
                        "role": "subject",
                        "subject_id": subj,
                        "subject_version": ast.get("subject_version"),
                        "version_key": str(subject_version_key),
                    }
                )
            if obj.startswith("ent_") and obj not in full_state.entities:
                violations.append(
                    {
                        "code": "DANGLING_ASSERTION_OBJECT",
                        "assertion_id": aid,
                        "object_ref": obj,
                    }
                )
            version_key = ast.get("object_version_key")
            if version_key and str(version_key) not in full_state.document_version_index:
                violations.append(
                    {
                        "code": "UNKNOWN_DOCUMENT_VERSION",
                        "assertion_id": aid,
                        "object_ref": obj,
                        "object_version": ast.get("object_version"),
                        "version_key": str(version_key),
                    }
                )
            elif version_key and full_state.document_version_index[str(version_key)].get(
                "retracted"
            ):
                violations.append(
                    {
                        "code": "RETRACTED_DOCUMENT_VERSION",
                        "assertion_id": aid,
                        "object_ref": obj,
                        "version_key": str(version_key),
                    }
                )
        for version_key, retraction in full_state.document_retractions.items():
            if str(version_key) not in full_state.document_version_index:
                violations.append(
                    {
                        "code": "UNKNOWN_DOCUMENT_VERSION",
                        "operation": "RETRACT_DOCUMENT",
                        "version_key": str(version_key),
                        "reason": retraction.get("reason", ""),
                    }
                )
        for edge in full_state.document_supersessions:
            for endpoint in ("from_version_key", "to_version_key"):
                endpoint_key = str(edge.get(endpoint, ""))
                if endpoint_key and endpoint_key not in full_state.document_version_index:
                    violations.append(
                        {
                            "code": "UNKNOWN_DOCUMENT_VERSION",
                            "operation": "SUPERSEDE_DOCUMENT",
                            "version_key": endpoint_key,
                        }
                    )
        for states in full_state.entity_states.values():
            for st_item in states:
                eid = str(st_item.get("entity_id", ""))
                if eid and eid not in full_state.entities:
                    violations.append({"code": "DANGLING_STATE_ENTITY", "entity_id": eid})
        for tr in full_state.assertion_transitions:
            tr_aid = str(tr.get("assertion_id", ""))
            if tr_aid not in full_state.assertions:
                violations.append({"code": "DANGLING_TRANSITION_TARGET", "assertion_id": tr_aid})
        for lid, lnk in full_state.identity_links.items():
            if str(lnk.get("left_id")) not in full_state.entities:
                violations.append(
                    {
                        "code": "DANGLING_IDENTITY_ENDPOINT",
                        "link_id": lid,
                        "entity_id": lnk.get("left_id"),
                    }
                )
            if str(lnk.get("right_id")) not in full_state.entities:
                violations.append(
                    {
                        "code": "DANGLING_IDENTITY_ENDPOINT",
                        "link_id": lid,
                        "entity_id": lnk.get("right_id"),
                    }
                )
        for jrow in backend.list_justifications():
            pk = str(jrow["premise_kind"])
            pid = str(jrow["premise_id"])
            if (
                (pk == "assertion" and pid not in full_state.assertions)
                or (pk == "mention" and pid not in full_state.mentions)
                or (pk == "document_version" and pid not in full_state.document_version_index)
            ):
                violations.append(
                    {
                        "code": "DANGLING_JUSTIFICATION_PREMISE",
                        "justification_id": str(jrow["justification_id"]),
                        "premise_kind": pk,
                        "premise_id": pid,
                    }
                )

    # 4. TMS justification cycle check across commit_op dependencies.
    tms_adj: dict[str, list[str]] = {}
    for jrow in backend.list_justifications(premise_kind="commit_op"):
        tms_adj.setdefault(str(jrow["premise_id"]), []).append(str(jrow["derived_op_id"]))
    if _has_cycle(tms_adj):
        violations.append({"code": "TMS_JUSTIFICATION_CYCLE"})

    # 5. Materialized checkpoint state-hash parity check.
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

    # 6. Optional block anchor resolution check.
    if block_texts is not None:
        _verify_anchor_resolution(backend, block_texts, violations, commit_filter=delta_ids)

    # 7. P-SPOILER-09 prefix truncation non-interference (ordinal & char cutoffs).
    delta_ordinals: set[int] | None = None
    min_delta_ord: int | None = None
    if delta_ids is not None:
        delta_ordinals = {
            int(c["reveal_ordinal"]) for c in commits if str(c["commit_id"]) in delta_ids
        }
        min_delta_ord = min(delta_ordinals) if delta_ordinals else None

    if delta_ids is not None and not delta_ids:
        checked_horizons = 0
        checked_char_cutoffs = 0
    else:
        checked_horizons = (
            _verify_prefix_non_interference(
                backend,
                violations,
                ordinals_filter=delta_ordinals,
                max_horizons=max_horizons,
                profile=repo_profile,
                registry=repo_registry,
            )
            if check_horizons
            else 0
        )
        checked_char_cutoffs = (
            _verify_char_prefix_non_interference(
                backend,
                violations,
                max_cutoffs=max_char_cutoffs,
                min_ordinal=min_delta_ord,
                profile=repo_profile,
                registry=repo_registry,
            )
            if check_char_cutoffs and not _has_cycle(dag_adj)
            else 0
        )

    return DoctorReport(
        ok=not violations,
        violations=tuple(violations),
        checked_commits=len(delta_ids) if delta_ids is not None else len(commits),
        checked_checkpoints=checked_checkpoints,
        checked_horizons=checked_horizons,
        checked_char_cutoffs=checked_char_cutoffs,
    )
