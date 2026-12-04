# SPDX-License-Identifier: Apache-2.0
"""JSON-RPC branch creation enables branch-scoped staging and commits."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from kvcs_core import KvcsRepository, KvcsRpcDispatcher
from kvcs_core.ops import add_entity


def _rpc(
    dispatcher: KvcsRpcDispatcher,
    method: str,
    params: dict[str, Any] | None = None,
    request_id: int = 1,
) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "jsonrpc": "2.0",
        "id": request_id,
        "method": method,
    }
    if params is not None:
        payload["params"] = params
    return dispatcher.handle_rpc_payload(payload)


def test_create_branch_enables_branch_scoped_commit(tmp_path: Path) -> None:
    """A branch created over RPC can be staged and committed without touching main."""
    with KvcsRepository.init(tmp_path / "branch.sqlite", work_id="branch", edition_key="e") as repo:
        dispatcher = KvcsRpcDispatcher(repo)
        main_head = repo.head_commit("main").commit_id

        created = _rpc(dispatcher, "create_branch", {"branch_name": "feature"})
        assert created["result"] == {
            "branch_name": "feature",
            "ref_name": "refs/heads/feature",
            "commit_id": main_head,
        }

        staged = _rpc(
            dispatcher,
            "stage_ops",
            {
                "branch_name": "feature",
                "slot": "feature",
                "ops": [add_entity("ent:feature", "PERSON", op_id="op:feature").to_dict()],
            },
            2,
        )
        assert staged["result"]["status"] == "valid", staged

        committed = _rpc(
            dispatcher,
            "commit",
            {
                "branch_name": "feature",
                "slot": "feature",
                "message": "feature commit",
                "reveal_ordinal": 1,
            },
            3,
        )
        assert committed["result"]["parent_ids"] == [main_head]

        featured = _rpc(
            dispatcher,
            "project_view",
            {"rev": "refs/heads/feature", "max_reveal_ordinal": 1},
            4,
        )
        main = _rpc(
            dispatcher,
            "project_view",
            {"rev": "refs/heads/main", "max_reveal_ordinal": 1},
            5,
        )
        assert "ent:feature" in featured["result"]["entities"]
        assert "ent:feature" not in main["result"]["entities"]
        assert repo.head_commit("main").commit_id == main_head


def test_create_branch_accepts_explicit_from_rev(tmp_path: Path) -> None:
    """A branch can start at a supplied revision rather than the current HEAD."""
    with KvcsRepository.init(tmp_path / "from.sqlite", work_id="from", edition_key="e") as repo:
        dispatcher = KvcsRpcDispatcher(repo)
        assert repo.stage_ops([add_entity("ent:one", "PERSON", op_id="op:1")]).status == "valid"
        first = repo.commit(message="first", reveal_ordinal=1)
        assert repo.stage_ops([add_entity("ent:two", "PERSON", op_id="op:2")]).status == "valid"
        repo.commit(message="second", reveal_ordinal=2)

        created = _rpc(
            dispatcher,
            "create_branch",
            {"branch_name": "from-first", "from_rev": first.commit_id},
        )
        assert created["result"]["commit_id"] == first.commit_id


def test_create_branch_rejects_invalid_or_duplicate_names(tmp_path: Path) -> None:
    """Schema validation and duplicate refs surface as -32602, never as a server crash."""
    with KvcsRepository.init(
        tmp_path / "invalid.sqlite", work_id="invalid", edition_key="e"
    ) as repo:
        dispatcher = KvcsRpcDispatcher(repo)
        missing = _rpc(dispatcher, "create_branch", {})
        assert missing["error"]["code"] == -32602
        blank = _rpc(dispatcher, "create_branch", {"branch_name": "   "})
        assert blank["error"]["code"] == -32602
        assert _rpc(dispatcher, "create_branch", {"branch_name": "main"})["error"]["code"] == -32602
        unknown = _rpc(
            dispatcher,
            "create_branch",
            {"branch_name": "side", "from_rev": "refs/heads/missing"},
        )
        assert unknown["error"]["code"] == -32602
