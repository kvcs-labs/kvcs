# SPDX-License-Identifier: Apache-2.0
"""JSON-RPC error mapping for handler and domain failures."""

from __future__ import annotations

from pathlib import Path

import pytest

from kvcs_core import KvcsRepository, KvcsRpcDispatcher, ProfileMismatchError
from kvcs_core.ops import add_entity


def _stage_request(op_id: str) -> dict[str, object]:
    return {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "stage_ops",
        "params": {"ops": [add_entity("ent:z", "PERSON", op_id=op_id).to_dict()]},
    }


def test_handler_key_error_is_internal_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A KeyError inside a registered handler is not a missing method."""
    with KvcsRepository.init(tmp_path / "key.sqlite", work_id="key", edition_key="e") as repo:
        real_meta = repo.meta
        monkeypatch.setattr(
            repo,
            "meta",
            lambda: {k: v for k, v in real_meta().items() if k != "edition_key"},
        )
        response = KvcsRpcDispatcher(repo).handle_rpc_payload(_stage_request("op:key"))
        assert response["error"]["code"] == -32603
        assert "KeyError" in response["error"]["message"]


def test_unknown_method_is_method_not_found(tmp_path: Path) -> None:
    """Only an actually unregistered method uses -32601."""
    with KvcsRepository.init(
        tmp_path / "unknown.sqlite", work_id="unknown", edition_key="e"
    ) as repo:
        response = KvcsRpcDispatcher(repo).handle_rpc_payload(
            {"jsonrpc": "2.0", "id": 1, "method": "definitely_not_registered"}
        )
        assert response["error"]["code"] == -32601
        assert "definitely_not_registered" in response["error"]["message"]


def test_profile_mismatch_maps_to_server_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """ProfileMismatchError is a ValueError; it must still use the -32000 branch."""
    with KvcsRepository.init(
        tmp_path / "profile.sqlite", work_id="profile", edition_key="e"
    ) as repo:
        dispatcher = KvcsRpcDispatcher(repo)

        def _raise_mismatch(params: object) -> None:
            raise ProfileMismatchError("stored profile does not match")

        monkeypatch.setitem(dispatcher._methods, "meta", _raise_mismatch)
        response = dispatcher.handle_rpc_payload({"jsonrpc": "2.0", "id": 1, "method": "meta"})
        assert response["error"]["code"] == -32000
        assert "profile" in response["error"]["message"]
