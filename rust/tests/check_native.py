# SPDX-License-Identifier: Apache-2.0
"""Smoke-test installed Python wheels without importing from the checkout."""

import json
import sys
from importlib import metadata, util
from pathlib import Path

from kvcs_core import InMemoryLedgerBackend, KvcsRepository, project_state
from kvcs_core.native import NativeReplayError, NativeReplayUnavailableError, replay_json


def check_without_extension() -> None:
    """Verify that the base wheel runs without native code or an implicit fallback."""
    assert util.find_spec("kvcs_native") is None
    assert all("; extra ==" in requirement for requirement in metadata.requires("kvcs") or [])
    with KvcsRepository.init_backend(
        InMemoryLedgerBackend(), work_id="native-wheel-test", edition_key="synthetic"
    ) as repository:
        assert project_state(repository).applied_commit_ids
    try:
        replay_json(b"{}")
    except NativeReplayUnavailableError:
        return
    raise AssertionError("Explicit native replay did not report the missing extension")


def check_with_extension(fixtures: Path) -> None:
    """Compare installed native replay against every shared golden vector."""
    files = metadata.files("kvcs-native") or []
    for name in ("LICENSE", "NOTICE"):
        assert any(path.parent.name == "licenses" and path.name == name for path in files)
    vectors = [json.loads(line) for line in fixtures.read_text(encoding="utf-8").splitlines()]
    assert vectors
    for vector in vectors:
        result = replay_json(vector["input_json"].encode("utf-8"))
        assert result.canonical_state == vector["canonical_state"].encode("utf-8"), vector["case"]
        assert result.state_hash == vector["state_hash"], vector["case"]
        assert result.hidden_operations == vector["hidden_operations"], vector["case"]
        assert "canonical_state" not in repr(result)

    vector = next(v for v in vectors if v["case"] == "references-clipped-by-character")
    missing = json.loads(vector["input_json"])
    del missing["referenced_ops"]
    for request, code in (
        (json.dumps(missing).encode("utf-8"), "MISSING_SOURCE_OPERATION"),
        (b"\xff", "INVALID_INPUT"),
    ):
        try:
            replay_json(request)
        except NativeReplayError as exc:
            assert exc.code == str(exc) == code
        else:
            raise AssertionError(f"Expected {code}")
    assert replay_json(vector["input_json"].encode("utf-8")).state_hash == vector["state_hash"]
    print(
        f"CPython {sys.version.split()[0]}: {len(vectors)} native vectors and 2 rejections passed"
    )


if __name__ == "__main__":
    if sys.argv[1:] == ["--without-extension"]:
        check_without_extension()
    else:
        check_with_extension(Path(sys.argv[1]))
