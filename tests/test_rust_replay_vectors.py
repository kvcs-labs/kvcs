# SPDX-License-Identifier: Apache-2.0
"""Generate and verify the Python reference vectors for the Rust replay slice."""

from pathlib import Path
from typing import Any
from unittest.mock import patch

from kvcs_core import InMemoryLedgerBackend, KvcsRepository, canonical_json
from kvcs_core.ops import add_entity, add_name, cherry_pick_op, correct_commit, make_source_span
from kvcs_core.projector import project_state_from_conn

_VECTORS = Path(__file__).parents[1] / "rust/crates/kvcs-kernel/tests/fixtures/replay-v1.json"
_WIRE_OP_KEYS = ("op_id", "op_kind", "scope_id", "target_id", "payload", "evidence")


def _snapshot(backend: InMemoryLedgerBackend, tip: str) -> list[dict[str, Any]]:
    return [
        {
            "commit_id": cid,
            "parent_ids": [parent for _, parent, _ in backend.list_commit_parents(cid)],
            "reveal_ordinal": record["reveal_ordinal"],
            "reveal_char_end": record["reveal_char_end"],
            "ops": [
                {key: row[key] for key in _WIRE_OP_KEYS}
                for row in backend.list_commit_ops(commit_id=cid)
            ],
        }
        for record in reversed(backend.collect_ancestor_chain(tip))
        for cid in (record["commit_id"],)
    ]


def _golden_vectors() -> bytes:
    backend = InMemoryLedgerBackend()
    commit_ids = ("root", "baseline", "z-main", "a-side", "merge")
    early = make_source_span("doc:synthetic", "block:one", 0, 2, quote="\u00e9\U0001f30d")
    late = make_source_span("doc:synthetic", "block:one", 2, 6, quote="late")
    locator = {"\U00010000": 9007199254740993, "\ue000": -17}
    located = make_source_span("doc:synthetic", "block:one", 0, 2, quote="ok", locator=locator)
    result: list[dict[str, Any]] = []

    with (
        patch("kvcs_core.store.new_ulid", side_effect=commit_ids),
        KvcsRepository.init_backend(
            backend,
            work_id="rust-replay-vector",
            edition_key="synthetic",
            default_scope_label="Synthetic scope",
        ) as repo,
    ):
        assert repo.stage_ops(
            [
                add_entity("entity:1", "PERSON", op_id="op:entity", evidence=early),
                add_name(
                    "entity:1",
                    "Early \u00e9",
                    name_id="name:early",
                    op_id="op:early",
                    evidence=early,
                ),
                add_name("entity:1", "Late", name_id="name:late", op_id="op:late", evidence=late),
            ]
        ).ok
        base = repo.commit(message="baseline", reveal_ordinal=1, reveal_char_end=6)
        repo.create_branch("side", from_rev=base.commit_id)

        for branch, label, span in (("main", "main", early), ("side", "side", located)):
            assert repo.stage_ops(
                [
                    add_name(
                        "entity:1", label, name_id="name:tie", op_id=f"op:{label}", evidence=span
                    ),
                ],
                branch_name=branch,
            ).ok
            repo.commit(branch_name=branch, message=label, reveal_ordinal=2, reveal_char_end=2)

        assert repo.stage_ops(
            [add_entity("entity:2", "PERSON", op_id="op:merge", evidence=early)]
        ).ok
        repo.commit(message="merge", reveal_ordinal=3, reveal_char_end=2, extra_parents=("a-side",))

        commits = _snapshot(backend, "merge")

        for label, ordinal, char_end, hidden in (
            ("full-merge", None, None, 0),
            ("exact-char-and-ordinal-boundary", 2, 2, 2),
            ("all-ops-hidden-within-visible-commits", 2, 0, 6),
            ("root-only", 0, None, 6),
        ):
            state = project_state_from_conn(
                backend,
                rev="merge",
                max_reveal_ordinal=ordinal,
                max_char_end=char_end,
                use_checkpoints=False,
                use_cache=False,
            )
            result.append(
                {
                    "case": label,
                    "input": {
                        "version": 1,
                        "horizon_policy": "ordinal",
                        "tip_commit_id": "merge",
                        "main_scope_title": "Synthetic scope",
                        "max_reveal_ordinal": ordinal,
                        "max_char_end": char_end,
                        "commits": commits,
                    },
                    "canonical_state": canonical_json(state.to_canonical_dict()),
                    "state_hash": state.state_hash(),
                    "hidden_operations": hidden,
                }
            )
    result.extend(_reference_vectors())
    # Carry the raw request as text so JavaScript can read the vector wrapper
    # without rounding numbers in the request itself.
    for item in result:
        item["input_json"] = canonical_json(item.pop("input"))
    return ("\n".join(canonical_json(item) for item in result) + "\n").encode()


def _reference_vectors() -> list[dict[str, Any]]:
    backend = InMemoryLedgerBackend()
    early = make_source_span("doc", "block", 0, 2, quote="ok")
    later = make_source_span("doc", "block", 2, 6, quote="late")
    result = []
    with (
        patch("kvcs_core.store.new_ulid", side_effect=("root", "base", "side", "tip")),
        KvcsRepository.init_backend(backend, work_id="rust-reference", edition_key="e") as repo,
    ):
        assert repo.stage_ops([add_entity("entity:1", "PERSON", op_id="old", evidence=early)]).ok
        repo.commit(message="base", reveal_ordinal=1)
        repo.create_branch("side", from_rev="main")
        assert repo.stage_ops(
            [add_name("entity:1", "Side", name_id="name:side", op_id="side-op", evidence=later)],
            branch_name="side",
        ).ok
        repo.commit(message="side", branch_name="side", reveal_ordinal=3)
        assert repo.stage_ops(
            [
                correct_commit(
                    "base",
                    "old",
                    [add_entity("entity:1", "PERSON", evidence=later)],
                    reason="correct source",
                    op_id="fix",
                    evidence=early,
                ),
                cherry_pick_op("side-op", "scope:main", op_id="pick", evidence=early),
            ]
        ).ok
        repo.commit(message="tip", reveal_ordinal=2)
        source = backend.get_op("side-op")
        assert source is not None

        for label, ordinal, char_end, hidden in (
            ("references-clipped-by-character", 3, 5, 2),
            ("references-exact-boundary", 3, 6, 0),
            ("reference-clipped-by-default-ordinal", None, 6, 1),
            ("before-correction", 1, 6, 2),
        ):
            state = project_state_from_conn(
                backend,
                rev="tip",
                max_reveal_ordinal=ordinal,
                max_char_end=char_end,
                use_checkpoints=False,
                use_cache=False,
            )
            result.append(
                {
                    "case": label,
                    "input": {
                        "version": 1,
                        "horizon_policy": "ordinal",
                        "tip_commit_id": "tip",
                        "main_scope_title": "Main Scope",
                        "max_reveal_ordinal": ordinal,
                        "max_char_end": char_end,
                        "commits": _snapshot(backend, "tip"),
                        "referenced_ops": [
                            {
                                "reveal_ordinal": 3,
                                "op": {key: source[key] for key in _WIRE_OP_KEYS},
                            },
                        ],
                    },
                    "canonical_state": canonical_json(state.to_canonical_dict()),
                    "state_hash": state.state_hash(),
                    "hidden_operations": hidden,
                }
            )
    return result


def test_checked_in_rust_replay_vectors_match_python() -> None:
    """Detect any changes to the reference projection before updating goldens."""
    assert _VECTORS.read_bytes() == _golden_vectors()


if __name__ == "__main__":
    _VECTORS.parent.mkdir(parents=True, exist_ok=True)
    _VECTORS.write_bytes(_golden_vectors())
