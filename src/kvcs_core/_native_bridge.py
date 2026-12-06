# SPDX-License-Identifier: Apache-2.0
"""Mandatory bridge syncing Python LedgerBackend instances to Rust NativeLedgerEngine."""

from __future__ import annotations

import threading
from collections.abc import Mapping
from typing import Any

import kvcs_native

_BRIDGE_LOCK = threading.RLock()
_CACHE_EPOCH = 0


def clear_all_native_caches() -> None:
    """Bump global cache epoch so live Rust NativeLedgerEngine caches clear cleanly."""
    global _CACHE_EPOCH
    with _BRIDGE_LOCK:
        _CACHE_EPOCH += 1


def _scope_main_title(backend: Any) -> str:
    for s in backend.list_scopes():
        if str(s.get("scope_id")) == "scope:main":
            label = str(s.get("label") or "").strip()
            if label:
                return label
    return "Main Scope"


def _toposort_commits(
    commits: list[dict[str, Any]],
    parents_by_cid: dict[str, list[str]],
) -> list[dict[str, Any]]:
    by_id = {str(c["commit_id"]): c for c in commits}
    pending: dict[str, int] = {}
    children: dict[str, list[str]] = {}
    ready: list[str] = []
    for cid in by_id:
        ps = [p for p in parents_by_cid.get(cid, ()) if p in by_id]
        pending[cid] = len(ps)
        for p in ps:
            children.setdefault(p, []).append(cid)
        if not ps:
            ready.append(cid)
    ordered: list[dict[str, Any]] = []
    while ready:
        cid = ready.pop()
        ordered.append(by_id[cid])
        for kid in children.get(cid, ()):
            pending[kid] -= 1
            if pending[kid] == 0:
                ready.append(kid)
    if len(ordered) < len(by_id):
        seen = {str(c["commit_id"]) for c in ordered}
        for c in commits:
            if str(c["commit_id"]) not in seen:
                ordered.append(c)
    return ordered


def sync_native_engine(
    backend: Any,
    *,
    force_rebuild: bool = False,
) -> kvcs_native.NativeLedgerEngine:
    """Return a synchronized Rust NativeLedgerEngine for *backend* (incremental on reuse)."""
    with _BRIDGE_LOCK:
        state_holder = getattr(backend, "__dict__", None)
        engine: kvcs_native.NativeLedgerEngine | None = (
            state_holder.get("_native_engine")
            if state_holder is not None and not force_rebuild
            else None
        )
        synced_cids: set[str] = (
            state_holder.get("_native_synced_cids", set())
            if state_holder is not None and not force_rebuild
            else set()
        )
        synced_refs: dict[str, str] = (
            state_holder.get("_native_synced_refs", {})
            if state_holder is not None and not force_rebuild
            else {}
        )

        # Ultra-fast O(1) check when using InMemoryLedgerBackend directly after previous sync
        if (
            engine is not None
            and not force_rebuild
            and getattr(backend, "backend_kind", None) == "memory"
            and hasattr(backend, "_commits")
            and len(backend._commits) == len(synced_cids)
        ):
            refs_raw = getattr(backend, "_refs", {})
            if len(refs_raw) == len(synced_refs) and all(
                synced_refs.get(k) == str(v["commit_id"]) for k, v in refs_raw.items()
            ):
                if state_holder.get("_native_cache_epoch") != _CACHE_EPOCH:
                    engine.clear_cache()
                    state_holder["_native_cache_epoch"] = _CACHE_EPOCH
                return engine

        commits = backend.list_all_commits()
        if engine is None:
            meta = backend.get_meta() if hasattr(backend, "get_meta") else {}
            repo_id = str(meta.get("repo_id") or "")
            edition_key = str(meta.get("edition_key") or "")
            main_title = _scope_main_title(backend)
            engine = kvcs_native.NativeLedgerEngine(
                repo_id=repo_id,
                edition_key=edition_key,
                main_scope_title=main_title,
                legacy_spine_ids=False,
            )
            synced_cids = set()
            synced_refs = {}
            if state_holder is not None:
                state_holder["_native_engine"] = engine
                state_holder["_native_synced_cids"] = synced_cids
                state_holder["_native_synced_refs"] = synced_refs
                state_holder["_native_cache_epoch"] = _CACHE_EPOCH
        elif state_holder is not None and state_holder.get("_native_cache_epoch") != _CACHE_EPOCH:
            engine.clear_cache()
            state_holder["_native_cache_epoch"] = _CACHE_EPOCH

        if len(commits) != len(synced_cids):
            unseen = [c for c in commits if str(c["commit_id"]) not in synced_cids]
            if unseen:
                parents_by_cid: dict[str, list[str]] = {}
                for cid_p, pid_p, _ord_p in backend.list_commit_parents():
                    parents_by_cid.setdefault(str(cid_p), []).append(str(pid_p))

                ops_by_cid: dict[str, list[dict[str, Any]]] = {}
                if len(unseen) == len(commits):
                    for orow in backend.list_commit_ops():
                        ops_by_cid.setdefault(str(orow["commit_id"]), []).append(orow)
                else:
                    for c in unseen:
                        cid_str = str(c["commit_id"])
                        ops_by_cid[cid_str] = list(backend.list_commit_ops(commit_id=cid_str))
                for ops_list in ops_by_cid.values():
                    ops_list.sort(key=lambda item: int(item["op_order"]))

                justs_by_op: dict[str, list[tuple[str, str, str, str, str]]] = {}
                for jrow in backend.list_justifications():
                    dop = str(jrow["derived_op_id"])
                    justs_by_op.setdefault(dop, []).append(
                        (
                            str(jrow["justification_id"]),
                            dop,
                            str(jrow["premise_kind"]),
                            str(jrow["premise_id"]),
                            str(jrow["relation"]),
                        )
                    )

                for crow in _toposort_commits(unseen, parents_by_cid):
                    cid = str(crow["commit_id"])
                    c_ops = ops_by_cid.get(cid, [])
                    c_justs: list[tuple[str, str, str, str, str]] = []
                    for o in c_ops:
                        oid = str(o["op_id"])
                        if oid in justs_by_op:
                            c_justs.extend(justs_by_op[oid])
                    raw_char_end = crow.get("reveal_char_end")
                    engine.insert_commit(
                        commit_id=cid,
                        parent_ids=parents_by_cid.get(cid, []),
                        reveal_ordinal=int(crow["reveal_ordinal"]),
                        reveal_char_end=int(raw_char_end) if raw_char_end is not None else None,
                        branch_name=str(crow.get("branch_name") or "main"),
                        primary_scope_id=str(crow.get("primary_scope_id") or "scope:main"),
                        stage=str(crow.get("stage") or "stage1"),
                        manifest_hash=str(crow["manifest_hash"])
                        if crow.get("manifest_hash") is not None
                        else None,
                        ops=c_ops,
                        explicit_justifications=c_justs or None,
                    )
                    synced_cids.add(cid)

        # Keep refs & main scope title synced
        for rrow in backend.list_refs():
            rname = str(rrow["ref_name"])
            rcid = str(rrow["commit_id"])
            if synced_refs.get(rname) != rcid:
                engine.set_ref(rname, rcid)
                synced_refs[rname] = rcid

        return engine


def build_policy_hooks(profile: Any) -> tuple[Any | None, Any | None, Any | None]:
    """Return optional Python PyO3 hooks when *profile* overrides built-in standard policies."""
    from kvcs_core.profile import GenericSplitPolicy, OrdinalHorizonPolicy, SimpleAuthorityPolicy

    horizon_hook = None
    if type(profile.horizon_policy) is not OrdinalHorizonPolicy:
        hp = profile.horizon_policy

        def _check_horizon(
            horizon_ordinal: int,
            max_char_end: int | None,
            reveal_ordinal: int,
            char_end: int | None,
        ) -> bool:
            from kvcs_core.profile import Horizon

            h_obj = Horizon(ordinal=horizon_ordinal, char_end=max_char_end)
            return bool(
                hp.is_visible(reveal_ordinal=reveal_ordinal, char_end=char_end, horizon=h_obj)
            )

        horizon_hook = _check_horizon

    split_hook = None
    if type(profile.split_policy) is not GenericSplitPolicy:
        sp = profile.split_policy

        def _apply_split(
            bundle: dict[str, Any],
            scope_id: str,
            payload: Mapping[str, Any],
            reveal_ordinal: int,
            commit_id: str,
        ) -> None:
            class _SplitProxy:
                def __init__(self, b: dict[str, Any]) -> None:
                    self.entities = b["entities"]
                    self.entity_names = b["entity_names"]
                    self.mentions = b["mentions"]
                    self.mention_bindings = b["mention_bindings"]
                    self.entity_states = b["entity_states"]
                    self.assertions = b["assertions"]

            proxy = _SplitProxy(bundle)
            sp.apply(
                state=proxy,
                source_id=str(payload.get("source_entity_id", "")),
                new_id=str(payload.get("new_entity_id", "")),
                scope_id=scope_id,
                reassigned={str(mid) for mid in payload.get("reassigned_mention_ids", ())},
                payload=payload,
                reveal_ordinal=reveal_ordinal,
                commit_id=commit_id,
            )

        split_hook = _apply_split

    authority_hook = None
    if type(profile.authority_policy) is not SimpleAuthorityPolicy:
        ap = profile.authority_policy

        def _select_authority(candidates: list[dict[str, Any]]) -> dict[str, Any] | None:
            return ap.select(candidates)

        authority_hook = _select_authority

    return horizon_hook, split_hook, authority_hook
