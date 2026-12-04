# SPDX-License-Identifier: Apache-2.0
"""Verify disclosure boundaries for inherited and replacement evidence."""

from pathlib import Path

import pytest

from kvcs_core import (
    CheckpointConfig,
    InMemoryLedgerBackend,
    KvcsRepository,
    project_state,
    run_doctor,
)
from kvcs_core.ops import (
    add_assertion,
    add_entity,
    cherry_pick_op,
    correct_commit,
    make_source_span,
)
from kvcs_core.projector import project_local_state


@pytest.mark.parametrize("local", [False, True])
@pytest.mark.parametrize("source_ordinal", [1, 3])
def test_cherry_pick_checks_source_horizon(local: bool, source_ordinal: int) -> None:
    """A source on another branch must pass both effective horizon bounds."""
    with KvcsRepository.init_backend(
        InMemoryLedgerBackend(), work_id="pick", edition_key="e"
    ) as repo:
        repo.create_branch("side", from_rev="main")
        early = make_source_span("doc", "block", 0, 2, quote="ok")
        late = make_source_span("doc", "block", 2, 6, quote="late")
        assert repo.stage_ops(
            [
                add_assertion(
                    "subject", "marks", "value", assertion_id="a", op_id="source", evidence=late
                )
            ],
            branch_name="side",
        ).ok
        repo.commit(message="source", reveal_ordinal=source_ordinal, branch_name="side")
        assert repo.stage_ops([cherry_pick_op("source", "scope:main", evidence=early)]).ok
        repo.commit(message="pick", reveal_ordinal=2)

        def visible(max_char_end: int, max_reveal_ordinal: int | None = None) -> bool:
            bounds = {"max_char_end": max_char_end, "max_reveal_ordinal": max_reveal_ordinal}
            state = (
                project_local_state(repo, assertion_ids=("a@scope:main",), **bounds)
                if local
                else project_state(repo, use_checkpoints=False, **bounds)
            )
            return "a@scope:main" in state.assertions

        assert not visible(5, 3)
        assert visible(6, 3)
        assert visible(6) is (source_ordinal == 1)


@pytest.mark.parametrize("local", [False, True])
def test_correction_checks_replacement_horizon(local: bool) -> None:
    """A visible correction supersedes the old op without disclosing its hidden replacement."""
    with KvcsRepository.init_backend(
        InMemoryLedgerBackend(), work_id="fix", edition_key="e"
    ) as repo:
        early = make_source_span("doc", "block", 0, 2, quote="ok")
        late = make_source_span("doc", "block", 2, 6, quote="late")
        assert repo.stage_ops(
            [
                add_assertion(
                    "subject", "marks", "old", assertion_id="a", op_id="old", evidence=early
                )
            ]
        ).ok
        base = repo.commit(message="old", reveal_ordinal=1)
        replacement = add_assertion("subject", "marks", "new", assertion_id="a", evidence=late)
        assert repo.stage_ops(
            [correct_commit(base.commit_id, "old", [replacement], reason="fix", evidence=early)]
        ).ok
        correction = repo.commit(message="fix", reveal_ordinal=2)

        def project(char_end: int):
            if local:
                return project_local_state(repo, assertion_ids=("a",), max_char_end=char_end)
            return project_state(repo, max_char_end=char_end, use_checkpoints=False)

        clipped = project(5)
        assert clipped.superseded_ops["old"] == correction.commit_id
        assert "a" not in clipped.assertions
        assert project(6).assertions["a"]["object_ref"] == "new"


def test_pick_checkpoint_is_not_reused_at_a_different_horizon() -> None:
    """A checkpoint made before the source is visible must not hide it later."""
    backend = InMemoryLedgerBackend()
    with KvcsRepository.init_backend(backend, work_id="checkpoint-pick", edition_key="e") as repo:
        repo.create_branch("side", from_rev="main")
        assert repo.stage_ops(
            [add_entity("picked", "PERSON", op_id="source")], branch_name="side"
        ).ok
        repo.commit(message="source", reveal_ordinal=3, branch_name="side")
        assert repo.stage_ops([cherry_pick_op("source", "scope:main")]).ok
        pick = repo.commit(
            message="pick",
            reveal_ordinal=2,
            chapter_boundary=True,
            checkpoint_config=CheckpointConfig(enabled=True),
        )
        assert backend.get_checkpoint(pick.commit_id) is not None
        assert "picked" not in project_state(repo).entities
        assert "picked" in project_state(repo, max_reveal_ordinal=3).entities


@pytest.mark.parametrize("sqlite", [False, True])
def test_doctor_prefix_matches_reference_projection(tmp_path: Path, sqlite: bool) -> None:
    """Prefix audit retains visible side sources and clips nested replacement evidence."""
    repo = (
        KvcsRepository.init(tmp_path / "audit.sqlite", work_id="audit-pick", edition_key="e")
        if sqlite
        else KvcsRepository.init_backend(
            InMemoryLedgerBackend(), work_id="audit-pick", edition_key="e"
        )
    )
    with repo:
        early = make_source_span("doc", "block", 0, 2, quote="ok")
        late = make_source_span("doc", "block", 2, 6, quote="late")
        assert repo.stage_ops([add_entity("old", "PERSON", op_id="old", evidence=early)]).ok
        base = repo.commit(message="base", reveal_ordinal=1, reveal_char_end=2)
        repo.create_branch("side", from_rev="main")
        assert repo.stage_ops(
            [add_entity("picked", "PERSON", op_id="source", evidence=early)], branch_name="side"
        ).ok
        repo.commit(message="source", reveal_ordinal=2, reveal_char_end=2, branch_name="side")
        assert repo.stage_ops(
            [
                cherry_pick_op("source", "scope:main", evidence=early),
                correct_commit(
                    base.commit_id,
                    "old",
                    [
                        add_entity("late", "PERSON", evidence=late),
                        add_entity("early", "PERSON", evidence=early),
                    ],
                    reason="fix",
                    evidence=early,
                ),
            ]
        ).ok
        repo.commit(message="change", reveal_ordinal=2, reveal_char_end=6)
        report = run_doctor(repo)
        assert report.checked_char_cutoffs > 0
        assert report.ok, report.violations
