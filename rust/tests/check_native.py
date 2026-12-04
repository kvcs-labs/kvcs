# SPDX-License-Identifier: Apache-2.0
"""Smoke-test installed Python wheels without importing from the checkout."""

import json
import sys
from dataclasses import replace
from hashlib import sha256
from importlib import metadata, util
from pathlib import Path

from kvcs_core import InMemoryLedgerBackend, KvcsRepository, project_state
from kvcs_core.core import (
    AddEntity,
    AddName,
    Commit,
    Horizon,
    KvcsError,
    Snapshot,
    SourceSpan,
    validate_commit,
)
from kvcs_core.core import project as project_snapshot
from kvcs_core.native import NativeReplayError, NativeReplayUnavailableError, replay_json


def check_without_extension() -> None:
    """Verify that the base wheel runs without native code or an implicit fallback."""
    assert util.find_spec("kvcs_native") is None
    assert all("; extra ==" in requirement for requirement in metadata.requires("kvcs") or [])
    expect_core_error(lambda: project_snapshot(Snapshot(), revision="root"), "NATIVE_UNAVAILABLE")
    with KvcsRepository.init_backend(
        InMemoryLedgerBackend(), work_id="native-wheel-test", edition_key="synthetic"
    ) as repository:
        assert project_state(repository).applied_commit_ids
    try:
        replay_json(b"{}")
    except NativeReplayUnavailableError:
        return
    raise AssertionError("Explicit native replay did not report the missing extension")


def expect_core_error(call, code: str) -> None:
    """Require a content-free Python error code."""
    try:
        call()
    except KvcsError as exc:
        assert exc.code == str(exc) == code
    else:
        raise AssertionError(f"Expected {code}")


def check_typed_api() -> None:
    """Validate an append and project it without a repository or service."""
    quote = "\U0001f30d"
    span = SourceSpan("doc@1", "block", 0, 1, sha256(quote.encode()).hexdigest(), quote)
    late = replace(span, char_start=1, char_end=2)
    root = Commit("root", (), 0)
    candidate = Commit(
        "tip",
        ("root",),
        9007199254740993,
        (AddEntity("entity-op", "e", "PERSON", span), AddName("name-op", "n", "e", "Name", late)),
    )
    before = Snapshot((root,))
    validate_commit(before, candidate)
    assert before.commits == (root,)
    after = Snapshot((candidate, root))
    expect_core_error(lambda: validate_commit(after, candidate), "DUPLICATE_COMMIT")
    expect_core_error(
        lambda: validate_commit(before, replace(candidate, parent_ids=("missing",))),
        "MISSING_COMMIT",
    )
    invalid = AddEntity("bad", "e", "PERSON", replace(span, quote_sha256="0" * 64))
    expect_core_error(
        lambda: validate_commit(before, replace(candidate, ops=(invalid,))), "INVALID_EVIDENCE"
    )
    historical = project_snapshot(after, revision="root")
    assert not historical.origins
    clipped = project_snapshot(after, revision="tip", horizon=Horizon(max_char_end=1))
    assert clipped.hidden_operations == 1
    assert [origin.applied_op_id for origin in clipped.origins] == ["entity-op"]
    assert clipped.origins[0].evidence == span
    assert clipped.state_hash == sha256(clipped.canonical_bytes).hexdigest()
    full = project_snapshot(after, revision="tip", horizon=Horizon(max_char_end=2))
    assert [origin.applied_op_id for origin in full.origins] == ["entity-op", "name-op"]
    assert full == project_snapshot(Snapshot((root, candidate)), revision="tip")
    assert json.loads(full.canonical_bytes)["entities"]["e"]["first_reveal"] == 9007199254740993
    print("Typed Python API: append validation, historical replay, evidence and horizon passed")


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
    check_typed_api()
    print(
        f"CPython {sys.version.split()[0]}: {len(vectors)} native vectors and 2 rejections passed"
    )


if __name__ == "__main__":
    if sys.argv[1:] == ["--without-extension"]:
        check_without_extension()
    else:
        check_with_extension(Path(sys.argv[1]))
