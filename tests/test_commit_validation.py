# SPDX-License-Identifier: Apache-2.0
"""Commit boundary validation for character disclosure offsets."""

from __future__ import annotations

from pathlib import Path

import pytest

from kvcs_core import KvcsRepository, KvcsRpcDispatcher
from kvcs_core.ops import add_entity


def _stage_entity(repo: KvcsRepository, entity_id: str, op_id: str) -> None:
    staged = repo.stage_ops([add_entity(entity_id, "PERSON", op_id=op_id)])
    assert staged.status == "valid", staged.rejections


@pytest.mark.parametrize("bad_value", ["oops", -5, 1.5, True])
def test_repository_rejects_invalid_reveal_char_end(tmp_path: Path, bad_value: object) -> None:
    """A malformed character offset cannot reach the append-only commit ledger."""
    with KvcsRepository.init(tmp_path / "b.sqlite", work_id="b", edition_key="e") as repo:
        _stage_entity(repo, "ent:first", "op:first")
        head = repo.head_commit().commit_id
        with pytest.raises(ValueError, match="reveal_char_end"):
            repo.commit(message="bad offset", reveal_ordinal=1, reveal_char_end=bad_value)
        assert repo.head_commit().commit_id == head

        # The rejected call must leave the staged slot usable and the branch writable.
        committed = repo.commit(message="valid offset", reveal_ordinal=1, reveal_char_end=0)
        assert committed.reveal_char_end == 0

        _stage_entity(repo, "ent:second", "op:second")
        successor = repo.commit(message="successor", reveal_ordinal=2, reveal_char_end=5)
        assert successor.parent_ids == (committed.commit_id,)
        assert successor.reveal_char_end == 5


def test_rpc_rejects_invalid_reveal_char_end_and_branch_stays_usable(
    tmp_path: Path,
) -> None:
    """The JSON-RPC boundary rejects the same value before mutating refs."""
    with KvcsRepository.init(tmp_path / "rpc.sqlite", work_id="rpc", edition_key="e") as repo:
        dispatcher = KvcsRpcDispatcher(repo)
        staged = dispatcher.handle_rpc_payload(
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "stage_ops",
                "params": {"ops": [add_entity("ent:first", "PERSON", op_id="op:first").to_dict()]},
            }
        )
        assert "result" in staged, staged

        rejected = dispatcher.handle_rpc_payload(
            {
                "jsonrpc": "2.0",
                "id": 2,
                "method": "commit",
                "params": {
                    "message": "bad offset",
                    "reveal_ordinal": 1,
                    "reveal_char_end": "oops",
                },
            }
        )
        assert rejected["error"]["code"] == -32602
        assert "reveal_char_end" in rejected["error"]["message"]

        accepted = dispatcher.handle_rpc_payload(
            {
                "jsonrpc": "2.0",
                "id": 3,
                "method": "commit",
                "params": {
                    "message": "valid offset",
                    "reveal_ordinal": 1,
                    "reveal_char_end": 0,
                },
            }
        )
        assert accepted["result"]["reveal_char_end"] == 0

        staged = dispatcher.handle_rpc_payload(
            {
                "jsonrpc": "2.0",
                "id": 4,
                "method": "stage_ops",
                "params": {
                    "ops": [add_entity("ent:second", "PERSON", op_id="op:second").to_dict()]
                },
            }
        )
        assert "result" in staged, staged
        successor = dispatcher.handle_rpc_payload(
            {
                "jsonrpc": "2.0",
                "id": 5,
                "method": "commit",
                "params": {
                    "message": "successor",
                    "reveal_ordinal": 2,
                    "reveal_char_end": 5,
                },
            }
        )
        assert successor["result"]["parent_ids"] == [accepted["result"]["commit_id"]]
