# SPDX-License-Identifier: Apache-2.0
"""Tests for isolated ProfileRegistry instances and domain-agnostic repository aliases."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest

from kvcs_core import (
    DEFAULT_REGISTRY,
    GENERIC_PROFILE,
    GraphOp,
    KvcsRepository,
    Ontology,
    OpKind,
    Profile,
    ProfileMismatchError,
    ProfileRegistry,
    export_state,
    make_mention_id,
    project_local_state,
    project_state,
    run_doctor,
    sha256_hex,
    validate_profile_compatibility,
)
from kvcs_core.projector import project_state_from_conn


def _make_profile(profile_id: str, version: str, entity_types: set[str]) -> Profile:
    return Profile(
        profile_id=profile_id,
        profile_version=version,
        ontology=Ontology(
            entity_types=frozenset(entity_types),
            scope_kinds=frozenset({"main", "section"}),
            mention_kinds=frozenset({"term", "citation"}),
            default_entity_type=sorted(entity_types)[0],
            default_evidence_kind="source",
        ),
    )


def test_isolated_registries_concurrent_registration_no_collision_or_global_pollution() -> None:
    """Two registries can register the same profile_id concurrently without colliding."""
    shared_id = "isolated-concurrent-domain"
    assert not DEFAULT_REGISTRY.has(shared_id)

    reg_a = ProfileRegistry()
    reg_b = ProfileRegistry(include_generic=False)
    assert reg_a.has(GENERIC_PROFILE.profile_id)
    assert not reg_b.has(GENERIC_PROFILE.profile_id)

    profile_a = _make_profile(shared_id, "1.0", {"THEOREM", "PROOF"})
    profile_b = _make_profile(shared_id, "2.0", {"STATUTE", "RULING"})

    def worker(idx: int) -> tuple[str, tuple[str, ...]]:
        if idx % 2 == 0:
            reg_a.register(profile_a)
            p = reg_a.get(shared_id, expected_version="1.0")
            return p.profile_version, reg_a.profile_ids()
        reg_b.register(profile_b)
        p = reg_b.get(shared_id, expected_version="2.0")
        return p.profile_version, reg_b.profile_ids()

    with ThreadPoolExecutor(max_workers=8) as pool:
        results = list(pool.map(worker, range(32)))

    assert all(
        (ver == "1.0" and shared_id in ids and "generic" in ids)
        if idx % 2 == 0
        else (ver == "2.0" and ids == (shared_id,))
        for idx, (ver, ids) in enumerate(results)
    )
    assert not DEFAULT_REGISTRY.has(shared_id)

    with pytest.raises(ValueError, match="already registered"):
        reg_a.register(profile_b)
    reg_a.register(profile_b, replace=True)
    assert reg_a.get(shared_id).profile_version == "2.0"

    cloned = reg_b.clone()
    cloned.register(_make_profile("cloned-only", "1", {"CONCEPT"}))
    assert cloned.has("cloned-only")
    assert not reg_b.has("cloned-only")

    with pytest.raises(ProfileMismatchError):
        reg_b.get(shared_id, expected_version="9.9")


def test_repository_registry_isolation_and_profile_compatibility(tmp_path: Path) -> None:
    """Repositories bound to an isolated registry enforce profile ID/version fail-closed."""
    profile_id = "isolated-papers"
    assert not DEFAULT_REGISTRY.has(profile_id)

    reg = ProfileRegistry()
    prof_v1 = _make_profile(profile_id, "1", {"PAPER", "THEOREM"})
    prof_v2 = _make_profile(profile_id, "2", {"PAPER", "THEOREM", "DATASET"})
    other_prof = _make_profile("other-domain", "1", {"ASSET"})

    db_path = tmp_path / "isolated_repo.sqlite"
    quote = "Theorem 1 holds under convex assumptions."
    doc_id = "doc:1"
    block_id = "p1:b1"
    mid = make_mention_id(doc_id, block_id, 0, len(quote))

    with KvcsRepository.init(
        db_path,
        work_id="w_iso",
        edition_key=doc_id,
        profile=prof_v1,
        registry=reg,
        register_in_registry=True,
    ) as repo:
        assert repo.registry is reg
        assert reg.has(profile_id)
        assert not DEFAULT_REGISTRY.has(profile_id)
        assert repo.list_scopes()[0]["label"] == "Main Scope"

        assert repo.stage_ops(
            [
                GraphOp(
                    op_kind=OpKind.REGISTER_DOCUMENT,
                    scope_id="scope:main",
                    target_id=doc_id,
                    payload={"doc_id": doc_id, "version": "v1", "authority": "published"},
                ),
                GraphOp(
                    op_kind=OpKind.ADD_ENTITY,
                    scope_id="scope:main",
                    target_id="ent_thm",
                    payload={"entity_id": "ent_thm", "entity_type": "THEOREM"},
                ),
                GraphOp(
                    op_kind=OpKind.ADD_MENTION,
                    scope_id="scope:main",
                    target_id=mid,
                    payload={
                        "mention_id": mid,
                        "source_span": {
                            "doc_id": doc_id,
                            "block_id": block_id,
                            "char_start": 0,
                            "char_end": len(quote),
                            "quote_sha256": sha256_hex(quote),
                        },
                        "surface": "Theorem 1",
                        "mention_kind": "term",
                        "entity_id": "ent_thm",
                    },
                ),
            ]
        ).ok
        repo.commit(message="initial theorem", reveal_ordinal=1, chapter_boundary=True)

        state = project_state(repo)
        assert state.scopes["scope:main"]["title"] == "Main Scope"
        local = project_local_state(repo, entity_ids=["ent_thm"])
        assert local.scopes["scope:main"]["title"] == "Main Scope"
        assert run_doctor(repo).ok
        assert export_state(repo, publication=True)["profile_id"] == profile_id

        conn_state = project_state_from_conn(repo.conn, registry=reg)
        assert conn_state.state_hash() == state.state_hash()

    # Opening without the isolated registry fails because DEFAULT_REGISTRY is untouched.
    with pytest.raises(ValueError, match="Unknown KVCS profile"):
        KvcsRepository.open(db_path)

    # Opening with wrong explicit profile_id fails closed even with allow_version_upgrade=True.
    with pytest.raises(ProfileMismatchError):
        KvcsRepository.open(db_path, profile=GENERIC_PROFILE)
    with pytest.raises(ProfileMismatchError):
        KvcsRepository.open(db_path, profile=other_prof, allow_version_upgrade=True)

    # Opening with wrong explicit profile_version fails closed unless allow_version_upgrade=True.
    with pytest.raises(ProfileMismatchError):
        KvcsRepository.open(db_path, profile=prof_v2)

    # Registry updated to v2 also fails closed when allow_version_upgrade=False.
    reg_v2 = ProfileRegistry()
    reg_v2.register(prof_v2)
    with pytest.raises(ProfileMismatchError):
        KvcsRepository.open(db_path, registry=reg_v2)

    # Upgrading via allow_version_upgrade=True succeeds and persists the upgraded version.
    with KvcsRepository.open(db_path, registry=reg_v2, allow_version_upgrade=True) as upgraded:
        assert upgraded.profile == prof_v2
        assert upgraded.meta()["profile_version"] == "2"

    # Reopening without allow_version_upgrade now succeeds with v2.
    with KvcsRepository.open(db_path, registry=reg_v2) as reopened_v2:
        assert reopened_v2.profile.profile_version == "2"
        assert reopened_v2.stage_ops(
            [
                GraphOp(
                    op_kind=OpKind.ADD_ENTITY,
                    scope_id="scope:main",
                    target_id="ent_ds",
                    payload={"entity_id": "ent_ds", "entity_type": "DATASET"},
                )
            ]
        ).ok

    validate_profile_compatibility("p", "1", _make_profile("p", "1", {"A"}))
    with pytest.raises(ProfileMismatchError):
        validate_profile_compatibility("p", "1", _make_profile("p", "2", {"A"}))


def test_custom_default_scope_label_and_conditional_ops_aliases(tmp_path: Path) -> None:
    """Custom root scope label and conditional_ops aliases preserve kernel invariants."""
    db_path = tmp_path / "cond_ops.sqlite"
    with KvcsRepository.init(
        db_path,
        work_id="w_cond",
        edition_key="ed_cond",
        default_scope_label="Corpus Root",
    ) as repo:
        assert repo.list_scopes()[0]["label"] == "Corpus Root"
        state = project_state(repo)
        assert state.scopes["scope:main"]["title"] == "Corpus Root"

        with pytest.raises(ValueError, match="at least one required token"):
            repo.register_conditional_ops(
                entry_id="cond_empty",
                required_tokens=[],
                ops=[],
                message="invalid",
            )

        op = GraphOp(
            op_kind=OpKind.ADD_ENTITY,
            scope_id="scope:main",
            target_id="ent_cond",
            payload={"entity_id": "ent_cond", "entity_type": "CONCEPT"},
        )
        repo.register_conditional_ops(
            entry_id="cond_1",
            required_tokens=["sec_2", "sec_1"],
            ops=[op],
            message="unlock concept after prerequisites",
        )

        assert repo.list_unlocked_conditional_ops({"sec_1"}) == []
        unlocked = repo.list_unlocked_conditional_ops({"sec_1", "sec_2"})
        assert len(unlocked) == 1
        assert unlocked[0]["entry_id"] == "cond_1"
        assert unlocked[0]["required_tokens"] == ["sec_1", "sec_2"]
        assert unlocked[0]["message"] == "unlock concept after prerequisites"
        assert unlocked[0]["ops"][0]["target_id"] == "ent_cond"

        legacy_unlocked = repo.list_unlocked_bridge_commits({"sec_1", "sec_2"})
        assert len(legacy_unlocked) == 1
        assert legacy_unlocked[0]["bridge_id"] == "cond_1"

        assert run_doctor(repo).ok
