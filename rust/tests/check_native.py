# SPDX-License-Identifier: Apache-2.0
"""Smoke-test installed compiled kvcs wheel (mandatory Rust PyO3 extension) without checkout."""

import json
import sys
from dataclasses import replace
from hashlib import sha256
from importlib import metadata, util
from pathlib import Path

from kvcs_core import (
    InMemoryLedgerBackend,
    KvcsRepository,
    compute_tms_impact_set,
    project_state,
    run_doctor,
)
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
from kvcs_core.native import NativeReplayError, replay_json
from kvcs_core.ops import add_assertion, add_entity, make_source_span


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


def check_full_repository_via_rust() -> None:
    """Verify full repository operations route unconditionally through the Rust extension."""
    assert util.find_spec("kvcs_native") is not None
    span = make_source_span("doc:1", "blk:1", 0, 5, quote="hello")
    with KvcsRepository.init_backend(
        InMemoryLedgerBackend(), work_id="native-full-test", edition_key="synthetic"
    ) as repo:
        assert repo.stage_ops(
            [
                add_entity("ent:1", "PERSON", evidence=span),
                add_assertion("ent:1", "LIVES_IN", "Paris", assertion_id="ast:1", evidence=span),
            ]
        ).ok
        repo.commit(message="init", reveal_ordinal=1, reveal_char_end=5)
        state = project_state(repo)
        assert "ent:1" in state.entities
        assert "ast:1" in state.assertions
        assert compute_tms_impact_set(repo, premise_kind="assertion", premise_id="ast:1")
        assert run_doctor(repo, check_horizons=True).ok


def check_with_extension(fixtures: Path) -> None:
    """Compare installed Rust-backed kvcs wheel against every shared golden vector."""
    assert util.find_spec("kvcs_native") is not None
    files = metadata.files("kvcs") or []
    for name in ("LICENSE", "NOTICE"):
        assert any(path.name == name for path in files)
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
    check_full_repository_via_rust()
    print(
        f"CPython {sys.version.split()[0]}: {len(vectors)} vectors, 2 rejections, full repo passed"
    )


def main() -> None:
    """Run compiled wheel native checks."""
    if len(sys.argv) != 2:
        raise SystemExit("Usage: check_native.py <replay-v1.json>")
    check_with_extension(Path(sys.argv[1]))


if __name__ == "__main__":
    main()
