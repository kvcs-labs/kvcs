# SPDX-License-Identifier: Apache-2.0
"""Regression tests for ordered checkpoint reuse across merge revisions."""

from pathlib import Path

import pytest

from kvcs_core import GraphOp, KvcsRepository, OpKind, project_state, sha256_hex


def _append(
    repo: KvcsRepository,
    name: str,
    branch: str,
    ordinal: int,
    *,
    checkpoint: bool = False,
    parents: tuple[str, ...] = (),
) -> str:
    op = GraphOp(
        OpKind.ADD_ASSERTION,
        "scope:main",
        name,
        {
            "subject_id": "source",
            "predicate": "marks",
            "object_ref": name,
            "epistemic_status": "OBSERVED",
        },
        {
            "doc_id": "source",
            "block_id": name,
            "char_start": 0,
            "char_end": len(name),
            "quote_sha256": sha256_hex(name),
        },
    )
    staged = repo.stage_ops([op], branch_name=branch)
    assert staged.ok, staged.rejections
    return repo.commit(
        message=name,
        branch_name=branch,
        reveal_ordinal=ordinal,
        chapter_boundary=checkpoint,
        extra_parents=parents,
    ).commit_id


@pytest.mark.parametrize("ordinal", [3, 4])
def test_merge_checkpoint_requires_exact_ordered_prefix(tmp_path: Path, ordinal: int) -> None:
    """Keep the interleaved sibling both before and after the merge operation is visible."""
    with KvcsRepository.init(
        tmp_path / "ledger.sqlite", work_id="trace-boundary", edition_key="synthetic"
    ) as repo:
        base = _append(repo, "base", "main", 1, checkpoint=True)
        repo.create_branch("side", from_rev=base)
        sibling = _append(repo, "side-note", "side", 2)
        old_tip = _append(repo, "main-note", "main", 3, checkpoint=True)
        merge = _append(repo, "merge-note", "main", 4, parents=(sibling,))

        old = project_state(repo, rev=old_tip, max_reveal_ordinal=ordinal)
        assert set(old.assertions) == {"base", "main-note"}
        query = {"rev": merge, "max_reveal_ordinal": ordinal}
        cached = project_state(repo, **query)
        plain = project_state(repo, **query, use_checkpoints=False)
        expected = {"base", "main-note", "side-note"}
        if ordinal == 4:
            expected.add("merge-note")
        assert set(cached.assertions) == expected
        assert cached.applied_commit_ids[1:4] == [base, sibling, old_tip]
        assert cached.to_canonical_dict() == plain.to_canonical_dict()
