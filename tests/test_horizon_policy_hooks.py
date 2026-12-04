# SPDX-License-Identifier: Apache-2.0
"""Custom HorizonPolicy implementations must affect projection visibility."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from kvcs_core import (
    GENERIC_PROFILE,
    KvcsRepository,
    Profile,
    project_state,
)
from kvcs_core.ops import add_entity, make_source_span
from kvcs_core.profile import Horizon


class _DenyAllPolicy:
    name = "deny-all"

    def validate_commit(self, **kwargs: Any) -> None:
        return None

    def is_visible(self, **kwargs: Any) -> bool:
        return False


class _CharLimitPolicy:
    name = "char-limit"

    def validate_commit(self, **kwargs: Any) -> None:
        return None

    def is_visible(
        self,
        *,
        reveal_ordinal: int,
        char_end: int | None,
        horizon: Horizon,
    ) -> bool:
        return reveal_ordinal <= horizon.ordinal and char_end is not None and char_end <= 5


def _profile(policy: Any) -> Profile:
    return Profile(
        profile_id=f"test-{policy.name}",
        profile_version="1",
        ontology=GENERIC_PROFILE.ontology,
        horizon_policy=policy,
    )


def test_deny_all_policy_hides_projected_entities(tmp_path: Path) -> None:
    """A policy that denies every operation yields an empty projection."""
    profile = _profile(_DenyAllPolicy())
    with KvcsRepository.init(
        tmp_path / "deny.sqlite",
        work_id="deny",
        edition_key="e",
        profile=profile,
    ) as repo:
        assert repo.stage_ops([add_entity("ent:z", "PERSON")]).status == "valid"
        repo.commit(message="hidden", reveal_ordinal=1)
        state = project_state(repo, max_reveal_ordinal=1)
        assert "ent:z" not in state.entities


def test_policy_receives_operation_char_end(tmp_path: Path) -> None:
    """The policy is evaluated per operation with its evidence character boundary."""
    profile = _profile(_CharLimitPolicy())
    with KvcsRepository.init(
        tmp_path / "limit.sqlite",
        work_id="limit",
        edition_key="e",
        profile=profile,
    ) as repo:
        early = make_source_span("doc:a", "block:1", 0, 3, quote="ear")
        late = make_source_span("doc:a", "block:1", 10, 20, quote="late span")
        assert (
            repo.stage_ops(
                [
                    add_entity("ent:early", "PERSON", evidence=early),
                    add_entity("ent:late", "PERSON", evidence=late),
                ]
            ).status
            == "valid"
        )
        repo.commit(message="mixed", reveal_ordinal=1, reveal_char_end=20)

        state = project_state(repo, max_reveal_ordinal=1)
        assert "ent:early" in state.entities
        assert "ent:late" not in state.entities
