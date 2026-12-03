# SPDX-License-Identifier: Apache-2.0
"""Zero-LLM KVCS auditor for DAG integrity, TMS cycles, checkpoints, and P-SPOILER-09."""

from __future__ import annotations

import json
import sqlite3
from collections.abc import Mapping
from typing import Any

from kvcs_core.ids import sha256_hex
from kvcs_core.models import DoctorReport, OpKind
from kvcs_core.projector import collect_ancestor_chain, project_state_from_conn
from kvcs_core.schema import KVCS_SCHEMA_VERSION, SCHEMA_SQL
from kvcs_core.spans import span_parts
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
    conn: sqlite3.Connection,
    violations: list[dict[str, Any]],
    *,
    ordinals_filter: set[int] | None = None,
    max_horizons: int = 0,
    profile: Any = None,
    registry: Any = None,
) -> int:
    all_ordinals = [
        int(r["reveal_ordinal"])
        for r in conn.execute(
            "SELECT DISTINCT reveal_ordinal FROM commits ORDER BY reveal_ordinal ASC"
        ).fetchall()
    ]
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
    sampled_set = set(sampled_ordinals)
    max_target_ord = max(sampled_ordinals)

    meta_rows = [(r["key"], r["value"]) for r in conn.execute("SELECT key, value FROM repo_meta")]
    commits_by_ord: dict[int, list[tuple[Any, ...]]] = {}
    for crow in conn.execute(
        "SELECT commit_id, repo_id, branch_name, primary_scope_id, reveal_ordinal, "
        "reveal_char_end, stage, author_kind, author_id, message, manifest_hash, created_at "
        "FROM commits WHERE reveal_ordinal <= ? ORDER BY reveal_ordinal ASC",
        (max_target_ord,),
    ).fetchall():
        commits_by_ord.setdefault(int(crow["reveal_ordinal"]), []).append(tuple(crow))

    parent_edges = [
        (str(r["commit_id"]), str(r["parent_id"]), int(r["parent_order"]))
        for r in conn.execute("SELECT commit_id, parent_id, parent_order FROM commit_parents")
    ]
    edges_by_cid: dict[str, list[tuple[str, str, int]]] = {}
    edges_by_pid: dict[str, list[tuple[str, str, int]]] = {}
    for edge in parent_edges:
        edges_by_cid.setdefault(edge[0], []).append(edge)
        edges_by_pid.setdefault(edge[1], []).append(edge)

    ops_by_cid: dict[str, list[tuple[Any, ...]]] = {}
    for r in conn.execute(
        "SELECT op_id, commit_id, op_order, op_kind, scope_id, target_id, payload_json, "
        "evidence_json FROM commit_ops"
    ).fetchall():
        ops_by_cid.setdefault(str(r["commit_id"]), []).append(tuple(r))

    scopes_by_cid: dict[str, list[tuple[Any, ...]]] = {}
    for r in conn.execute(
        "SELECT scope_id, scope_kind, parent_scope_id, opened_commit_id, status, label FROM scopes"
    ).fetchall():
        scopes_by_cid.setdefault(str(r["opened_commit_id"]), []).append(tuple(r))

    mentions_by_cid: dict[str, list[tuple[Any, ...]]] = {}
    for r in conn.execute(
        "SELECT mention_id, scope_id, source_span_json, surface, mention_kind, "
        "introduced_commit_id FROM mentions"
    ).fetchall():
        mentions_by_cid.setdefault(str(r["introduced_commit_id"]), []).append(tuple(r))

    bindings_by_cid: dict[str, list[tuple[Any, ...]]] = {}
    for r in conn.execute(
        "SELECT binding_id, mention_id, entity_id, commit_id, binding_status FROM mention_bindings"
    ).fetchall():
        bindings_by_cid.setdefault(str(r["commit_id"]), []).append(tuple(r))

    checked = 0
    keep_ids: set[str] = set()
    inserted_edges: set[tuple[str, str]] = set()
    prefix_conn = sqlite3.connect(":memory:")
    prefix_conn.row_factory = sqlite3.Row
    try:
        prefix_conn.executescript(SCHEMA_SQL)
        with prefix_conn:
            prefix_conn.executemany("INSERT INTO repo_meta(key, value) VALUES (?, ?)", meta_rows)

        for h in all_ordinals:
            if h > max_target_ord:
                break
            ord_commits = commits_by_ord.get(h, [])
            if ord_commits:
                batch_ids = [str(row[0]) for row in ord_commits]
                keep_ids.update(batch_ids)
                batch_parents: list[tuple[str, str, int]] = []
                batch_ops: list[tuple[Any, ...]] = []
                batch_scopes: list[tuple[Any, ...]] = []
                batch_mentions: list[tuple[Any, ...]] = []
                batch_bindings: list[tuple[Any, ...]] = []
                for cid in batch_ids:
                    for edge in edges_by_cid.get(cid, ()):
                        if edge[1] in keep_ids and (edge[0], edge[1]) not in inserted_edges:
                            inserted_edges.add((edge[0], edge[1]))
                            batch_parents.append(edge)
                    for edge in edges_by_pid.get(cid, ()):
                        if edge[0] in keep_ids and (edge[0], edge[1]) not in inserted_edges:
                            inserted_edges.add((edge[0], edge[1]))
                            batch_parents.append(edge)
                    batch_ops.extend(ops_by_cid.get(cid, ()))
                    batch_scopes.extend(scopes_by_cid.get(cid, ()))
                    batch_mentions.extend(mentions_by_cid.get(cid, ()))
                    batch_bindings.extend(bindings_by_cid.get(cid, ()))
                with prefix_conn:
                    prefix_conn.executemany(
                        """
                        INSERT INTO commits(
                            commit_id, repo_id, branch_name, primary_scope_id, reveal_ordinal,
                            reveal_char_end, stage, author_kind, author_id, message, manifest_hash,
                            created_at
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        ord_commits,
                    )
                    if batch_parents:
                        prefix_conn.executemany(
                            "INSERT INTO commit_parents(commit_id, parent_id, parent_order) "
                            "VALUES (?, ?, ?)",
                            batch_parents,
                        )
                    if batch_ops:
                        prefix_conn.executemany(
                            """
                            INSERT INTO commit_ops(
                                op_id, commit_id, op_order, op_kind, scope_id, target_id,
                                payload_json, evidence_json
                            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                            """,
                            batch_ops,
                        )
                    if batch_scopes:
                        prefix_conn.executemany(
                            """
                            INSERT INTO scopes(
                                scope_id, scope_kind, parent_scope_id, opened_commit_id,
                                status, label
                            ) VALUES (?, ?, ?, ?, ?, ?)
                            """,
                            batch_scopes,
                        )
                    if batch_mentions:
                        prefix_conn.executemany(
                            """
                            INSERT INTO mentions(
                                mention_id, scope_id, source_span_json, surface, mention_kind,
                                introduced_commit_id
                            ) VALUES (?, ?, ?, ?, ?, ?)
                            """,
                            batch_mentions,
                        )
                    if batch_bindings:
                        prefix_conn.executemany(
                            """
                            INSERT INTO mention_bindings(
                                binding_id, mention_id, entity_id, commit_id, binding_status
                            ) VALUES (?, ?, ?, ?, ?)
                            """,
                            batch_bindings,
                        )

            if h not in sampled_set or not keep_ids:
                continue

            full_state = project_state_from_conn(
                conn,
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
            with prefix_conn:
                prefix_conn.execute(
                    "INSERT OR REPLACE INTO refs(ref_name, ref_kind, commit_id) "
                    "VALUES ('refs/heads/main', 'branch', ?)",
                    (tip_id,),
                )
            prefix_state = project_state_from_conn(
                prefix_conn,
                profile=profile,
                registry=registry,
                rev="refs/heads/main",
                max_reveal_ordinal=None,
                use_checkpoints=False,
            )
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
    finally:
        prefix_conn.close()
    return checked


def _verify_anchor_resolution(
    conn: sqlite3.Connection,
    block_texts: Mapping[str, str],
    violations: list[dict[str, Any]],
    *,
    commit_filter: set[str] | None = None,
) -> None:
    """Verify that every stored span still resolves to its recorded quote hash.

    Args:
        conn: Open SQLite connection.
        block_texts: Mapping from ``block_id`` to the authoritative block text.
        violations: Mutable violation accumulator.
        commit_filter: Optional commit allowlist for incremental verification.
    """
    for orow in conn.execute(
        "SELECT op_id, commit_id, op_kind, evidence_json FROM commit_ops"
    ).fetchall():
        if commit_filter is not None and str(orow["commit_id"]) not in commit_filter:
            continue
        ev = json.loads(str(orow["evidence_json"]))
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
    for mrow in conn.execute(
        "SELECT mention_id, introduced_commit_id, source_span_json FROM mentions"
    ).fetchall():
        if commit_filter is not None and str(mrow["introduced_commit_id"]) not in commit_filter:
            continue
        span = json.loads(str(mrow["source_span_json"]))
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
    conn: sqlite3.Connection,
    violations: list[dict[str, Any]],
    *,
    commit_filter: set[str] | None = None,
) -> None:
    """Ensure every span with a ``doc_id`` references a registered document.

    Args:
        conn: Open SQLite connection.
        violations: Mutable violation accumulator.
        commit_filter: Optional commit allowlist for incremental verification.
    """
    rows = conn.execute(
        "SELECT payload_json FROM commit_ops WHERE op_kind = ?",
        (OpKind.REGISTER_DOCUMENT,),
    ).fetchall()
    doc_ids: set[str] = set()
    for row in rows:
        try:
            doc_ids.add(str(json.loads(str(row["payload_json"]))["doc_id"]))
        except (KeyError, json.JSONDecodeError):
            continue
    if not doc_ids:
        return
    checks = (
        ("commit_ops", "op_id", "commit_id", "evidence_json"),
        ("mentions", "mention_id", "introduced_commit_id", "source_span_json"),
    )
    for table, id_column, commit_column, span_column in checks:
        query = f"SELECT {id_column}, {commit_column}, {span_column} FROM {table}"
        for row in conn.execute(query).fetchall():
            if commit_filter is not None and str(row[commit_column]) not in commit_filter:
                continue
            try:
                span = json.loads(str(row[span_column]))
            except json.JSONDecodeError:
                continue
            parts = span_parts(span)
            if parts is None or not parts[0]:
                continue
            if parts[0] not in doc_ids:
                violations.append(
                    {
                        "code": "UNKNOWN_DOCUMENT",
                        "table": table,
                        id_column: str(row[id_column]),
                        "doc_id": parts[0],
                    }
                )


def _verify_char_prefix_non_interference(
    conn: sqlite3.Connection,
    violations: list[dict[str, Any]],
    *,
    max_cutoffs: int = 64,
    min_ordinal: int | None = None,
    profile: Any = None,
    registry: Any = None,
) -> int:
    """Verify P-SPOILER-09 non-interference at character-offset granularity.

    For each sampled ``(reveal_ordinal, char_cutoff)`` along ``refs/heads/main``,
    projecting the full DB under ``max_reveal_ordinal`` + ``max_char_end`` must
    match projecting an in-memory prefix DB stripped of future commits and of
    operations whose ``evidence.char_end`` exceeds ``char_cutoff``.
    """
    main_ref = conn.execute(
        "SELECT commit_id FROM refs WHERE ref_name = 'refs/heads/main'"
    ).fetchone()
    if main_ref is None:
        return 0
    chain = collect_ancestor_chain(conn, str(main_ref["commit_id"]))
    if not chain:
        return 0

    meta_rows = [
        (str(r["key"]), str(r["value"])) for r in conn.execute("SELECT key, value FROM repo_meta")
    ]
    cutoff_set: set[tuple[int, int]] = set()
    ops_parsed_by_cid: dict[str, list[tuple[int, tuple[Any, ...]]]] = {}
    all_ops_raw: dict[str, list[sqlite3.Row]] = {}
    for row in conn.execute(
        "SELECT op_id, commit_id, op_order, op_kind, scope_id, target_id, "
        "payload_json, evidence_json FROM commit_ops ORDER BY op_order ASC"
    ).fetchall():
        all_ops_raw.setdefault(str(row["commit_id"]), []).append(row)

    for crow in chain:
        cid = str(crow["commit_id"])
        r_ord = int(crow["reveal_ordinal"])
        if crow["reveal_char_end"] is not None and (min_ordinal is None or r_ord >= min_ordinal):
            cutoff_set.add((r_ord, int(crow["reveal_char_end"])))
        parsed_list: list[tuple[int, tuple[Any, ...]]] = []
        for orow in all_ops_raw.get(cid, ()):
            char_end = 0
            try:
                ev = json.loads(str(orow["evidence_json"]))
            except json.JSONDecodeError:
                ev = None
            if isinstance(ev, Mapping) and "char_end" in ev and ev["char_end"] is not None:
                char_end = int(ev["char_end"])
                if min_ordinal is None or r_ord >= min_ordinal:
                    cutoff_set.add((r_ord, char_end))
            parsed_list.append((char_end, tuple(orow)))
        ops_parsed_by_cid[cid] = parsed_list

    if not cutoff_set:
        return 0
    sorted_cutoffs = _sample_sorted(sorted(cutoff_set), max_cutoffs)

    parent_rows_all = [
        (str(r["commit_id"]), str(r["parent_id"]), int(r["parent_order"]))
        for r in conn.execute("SELECT commit_id, parent_id, parent_order FROM commit_parents")
    ]
    main_scope_row = conn.execute(
        "SELECT scope_id, scope_kind, parent_scope_id, opened_commit_id, status, label "
        "FROM scopes WHERE scope_id = 'scope:main'"
    ).fetchone()
    checked = 0
    for ordinal, char_cutoff in sorted_cutoffs:
        included = [c for c in chain if int(c["reveal_ordinal"]) <= ordinal]
        if not included:
            continue
        included_ids = {str(c["commit_id"]) for c in included}
        full_state = project_state_from_conn(
            conn,
            profile=profile,
            registry=registry,
            rev="refs/heads/main",
            max_reveal_ordinal=ordinal,
            max_char_end=char_cutoff,
            use_checkpoints=True,
            use_cache=False,
        )
        commit_tuples = [
            (
                c["commit_id"],
                c["repo_id"],
                c["branch_name"],
                c["primary_scope_id"],
                c["reveal_ordinal"],
                c["reveal_char_end"],
                c["stage"],
                c["author_kind"],
                c["author_id"],
                c["message"],
                c["manifest_hash"],
                c["created_at"],
            )
            for c in included
        ]
        parent_tuples = [
            edge for edge in parent_rows_all if edge[0] in included_ids and edge[1] in included_ids
        ]
        op_tuples = [
            row_tuple
            for c in included
            for c_end, row_tuple in ops_parsed_by_cid.get(str(c["commit_id"]), ())
            if c_end <= char_cutoff
        ]
        mem_conn = sqlite3.connect(":memory:")
        mem_conn.row_factory = sqlite3.Row
        try:
            mem_conn.executescript(SCHEMA_SQL)
            with mem_conn:
                mem_conn.executemany(
                    "INSERT OR REPLACE INTO repo_meta(key, value) VALUES (?, ?)", meta_rows
                )
                mem_conn.executemany(
                    """
                    INSERT INTO commits(
                        commit_id, repo_id, branch_name, primary_scope_id, reveal_ordinal,
                        reveal_char_end, stage, author_kind, author_id, message, manifest_hash,
                        created_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    commit_tuples,
                )
                if parent_tuples:
                    mem_conn.executemany(
                        "INSERT INTO commit_parents(commit_id, parent_id, parent_order) "
                        "VALUES (?, ?, ?)",
                        parent_tuples,
                    )
                if op_tuples:
                    mem_conn.executemany(
                        """
                        INSERT INTO commit_ops(
                            op_id, commit_id, op_order, op_kind, scope_id, target_id,
                            payload_json, evidence_json
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        op_tuples,
                    )
                if (
                    main_scope_row is not None
                    and str(main_scope_row["opened_commit_id"]) in included_ids
                ):
                    mem_conn.execute(
                        """
                        INSERT INTO scopes(
                            scope_id, scope_kind, parent_scope_id, opened_commit_id, status, label
                        ) VALUES (?, ?, ?, ?, ?, ?)
                        """,
                        tuple(main_scope_row),
                    )
                mem_conn.execute(
                    "INSERT INTO refs(ref_name, ref_kind, commit_id) VALUES (?, ?, ?)",
                    ("refs/heads/main", "branch", str(included[-1]["commit_id"])),
                )
            prefix_state = project_state_from_conn(
                mem_conn,
                profile=profile,
                registry=registry,
                rev="refs/heads/main",
                use_checkpoints=False,
                use_cache=False,
            )
        finally:
            mem_conn.close()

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
    repo: KvcsRepository,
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
        repo: Open KVCS repository.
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
    conn = repo.conn
    repo_profile = getattr(repo, "profile", None)
    repo_registry = getattr(repo, "registry", None)
    meta = repo.meta()
    edition_key = meta.get("edition_key", "")
    if block_texts is None and spine_texts is not None:
        block_texts = {f"spine:{index}": text for index, text in spine_texts.items()}
    violations: list[dict[str, Any]] = []

    commits = conn.execute("SELECT * FROM commits").fetchall()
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
        baseline_ids = {str(c["commit_id"]) for c in collect_ancestor_chain(conn, since_commit_id)}
        delta_ids = commit_ids - baseline_ids

    # 1. Commit DAG acyclicity + parent existence + manifest hash verification.
    dag_adj: dict[str, list[str]] = {cid: [] for cid in commit_ids}
    parents_by_cid: dict[str, list[str]] = {}
    for prow in conn.execute(
        "SELECT commit_id, parent_id FROM commit_parents ORDER BY parent_order ASC"
    ).fetchall():
        parents_by_cid.setdefault(str(prow["commit_id"]), []).append(str(prow["parent_id"]))

    ops_by_cid: dict[str, list[sqlite3.Row]] = {}
    if delta_ids is None or delta_ids:
        for orow in conn.execute("SELECT * FROM commit_ops ORDER BY op_order ASC").fetchall():
            ocid = str(orow["commit_id"])
            if delta_ids is None or ocid in delta_ids:
                ops_by_cid.setdefault(ocid, []).append(orow)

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
                "payload": json.loads(str(orow["payload_json"])),
                "evidence": json.loads(str(orow["evidence_json"])),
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
    for mrow in conn.execute("SELECT * FROM mentions").fetchall():
        if delta_ids is not None and str(mrow["introduced_commit_id"]) not in delta_ids:
            continue
        mid = str(mrow["mention_id"])
        span_raw = json.loads(str(mrow["source_span_json"]))
        try:
            span = repo.profile.parse_span(span_raw, default_doc_id=edition_key)
            expected_mid = repo.profile.mention_id(span, default_doc_id=edition_key)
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
        bound = conn.execute(
            "SELECT DISTINCT entity_id FROM mention_bindings "
            "WHERE mention_id = ? AND entity_id IS NOT NULL",
            (mid,),
        ).fetchall()
        for brow in bound:
            eid = str(brow["entity_id"])
            if len(eid) >= 3 and eid in mid:
                violations.append(
                    {
                        "code": "MENTION_ID_LEAKS_ENTITY_ID",
                        "mention_id": mid,
                        "entity_id": eid,
                    }
                )

    _verify_document_references(conn, violations, commit_filter=delta_ids)

    # 3. Refs & scopes integrity.
    for rrow in conn.execute("SELECT * FROM refs").fetchall():
        if str(rrow["commit_id"]) not in commit_ids:
            violations.append({"code": "DANGLING_REF", "ref_name": str(rrow["ref_name"])})
    scope_ids = {str(s["scope_id"]) for s in conn.execute("SELECT scope_id FROM scopes").fetchall()}
    for srow in conn.execute("SELECT * FROM scopes").fetchall():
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
    main_ref = conn.execute(
        "SELECT commit_id FROM refs WHERE ref_name = 'refs/heads/main'"
    ).fetchone()
    if (
        main_ref is not None
        and str(main_ref["commit_id"]) in commit_ids
        and not _has_cycle(dag_adj)
    ):
        open_scopes: set[str] = {"scope:main"}
        for crow in collect_ancestor_chain(conn, str(main_ref["commit_id"])):
            cid = str(crow["commit_id"])
            ops_in_c = conn.execute(
                "SELECT op_kind, scope_id FROM commit_ops WHERE commit_id = ? "
                "ORDER BY op_order ASC",
                (cid,),
            ).fetchall()
            closed_here: list[str] = []
            for op_r in ops_in_c:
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
    if (
        main_ref is not None
        and str(main_ref["commit_id"]) in commit_ids
        and not _has_cycle(dag_adj)
    ):
        full_state = project_state_from_conn(
            conn,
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
        for jrow in conn.execute(
            "SELECT justification_id, premise_kind, premise_id FROM justifications"
        ).fetchall():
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
    for jrow in conn.execute(
        "SELECT derived_op_id, premise_id FROM justifications WHERE premise_kind = 'commit_op'"
    ).fetchall():
        tms_adj.setdefault(str(jrow["premise_id"]), []).append(str(jrow["derived_op_id"]))
    if _has_cycle(tms_adj):
        violations.append({"code": "TMS_JUSTIFICATION_CYCLE"})

    # 5. Materialized checkpoint state-hash parity check.
    ckpt_rows = conn.execute("SELECT * FROM materialized_checkpoints").fetchall()
    checked_checkpoints = 0
    for ck in ckpt_rows:
        cid = str(ck["commit_id"])
        if delta_ids is not None and cid not in delta_ids:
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
            conn,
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
        _verify_anchor_resolution(conn, block_texts, violations, commit_filter=delta_ids)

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
                conn,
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
                conn,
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
