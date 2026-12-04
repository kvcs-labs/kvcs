# SPDX-License-Identifier: Apache-2.0
"""Tests for GraphProjectionStore (InMemory, Neo4j, TerminusDB), ClickHouse, and QCCE."""

from __future__ import annotations

import json
import logging
import os
import threading
import urllib.parse
from collections.abc import Mapping, Sequence
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import pytest

from kvcs_core import (
    GENERIC_PROFILE,
    CommitConflictError,
    CommitEvent,
    CommitHook,
    GraphOp,
    JustificationRef,
    JustificationRelation,
    KvcsRepository,
    OpKind,
    PremiseKind,
    QccePipeline,
    QueryMode,
    clear_projection_cache,
    document_version_key,
    project_state,
    project_view,
    sha256_hex,
)
from kvcs_core.backends.clickhouse import ClickHouseAuditSink
from kvcs_core.backends.neo4j import Neo4jProjectionStore
from kvcs_core.backends.terminusdb import TerminusDbProjectionStore
from kvcs_core.graph_store import GraphProjectionStore, InMemoryGraphProjectionStore
from kvcs_core.models import EpistemicStatus, ScopeKind


def _quote_evidence(
    doc_id: str,
    quote: str,
    start: int = 0,
    end: int | None = None,
) -> dict[str, Any]:
    char_end = end if end is not None else start + len(quote)
    return {
        "doc_id": doc_id,
        "block_id": f"{doc_id}:b1",
        "char_start": start,
        "char_end": char_end,
        "quote_sha256": sha256_hex(quote),
        "quote": quote,
    }


def _commit_ops(
    repo: KvcsRepository,
    ops: Sequence[GraphOp],
    *,
    message: str,
    reveal_ordinal: int,
    reveal_char_end: int | None = None,
) -> Any:
    staged = repo.stage_ops(ops)
    assert staged.status == "valid", staged.rejections
    return repo.commit(
        message=message,
        reveal_ordinal=reveal_ordinal,
        reveal_char_end=reveal_char_end,
    )


def _seed_multihop_repo(tmp_path: Path) -> KvcsRepository:
    """Create a multi-hop test repository spanning multiple ordinals and scopes."""
    clear_projection_cache()
    repo = KvcsRepository.init(
        tmp_path / "graph_store.sqlite",
        work_id="work-graph-store",
        edition_key="doc:graph:v1",
        profile=GENERIC_PROFILE,
    )
    doc_ev = _quote_evidence("doc:graph", "Alice works at Acme in Berlin.", 0, 30)
    _commit_ops(
        repo,
        [
            GraphOp(
                op_kind=OpKind.REGISTER_DOCUMENT,
                scope_id="scope:main",
                target_id=document_version_key("doc:graph", "v1"),
                payload={
                    "doc_id": "doc:graph",
                    "version": "v1",
                    "content_sha256": sha256_hex("doc:graph:v1"),
                },
                evidence=doc_ev,
            ),
            GraphOp(
                op_kind=OpKind.OPEN_SCOPE,
                scope_id="scope:side",
                target_id="scope:side",
                payload={
                    "scope_kind": ScopeKind.REF,
                    "parent_scope_id": "scope:main",
                    "title": "Side Scope",
                },
                evidence=doc_ev,
            ),
            GraphOp(
                op_kind=OpKind.ADD_ENTITY,
                scope_id="scope:main",
                target_id="ent_alice",
                payload={"entity_id": "ent_alice", "entity_type": "PERSON"},
                evidence=_quote_evidence("doc:graph", "Alice", 0, 5),
            ),
            GraphOp(
                op_kind=OpKind.ADD_NAME,
                scope_id="scope:main",
                target_id="name_alice",
                payload={
                    "name_id": "name_alice",
                    "entity_id": "ent_alice",
                    "display_text": "Alice",
                    "name_kind": "canonical",
                },
                evidence=_quote_evidence("doc:graph", "Alice", 0, 5),
            ),
            GraphOp(
                op_kind=OpKind.ADD_ENTITY,
                scope_id="scope:main",
                target_id="ent_alice_alias",
                payload={"entity_id": "ent_alice_alias", "entity_type": "PERSON"},
                evidence=_quote_evidence("doc:graph", "A. Smith", 0, 8),
            ),
            GraphOp(
                op_kind=OpKind.ADD_ENTITY,
                scope_id="scope:main",
                target_id="ent_acme",
                payload={"entity_id": "ent_acme", "entity_type": "ORGANIZATION"},
                evidence=_quote_evidence("doc:graph", "Acme", 15, 19),
            ),
            GraphOp(
                op_kind=OpKind.ADD_ENTITY,
                scope_id="scope:main",
                target_id="ent_berlin",
                payload={"entity_id": "ent_berlin", "entity_type": "LOCATION"},
                evidence=_quote_evidence("doc:graph", "Berlin", 23, 29),
            ),
            GraphOp(
                op_kind=OpKind.ADD_ENTITY,
                scope_id="scope:main",
                target_id="ent_germany",
                payload={"entity_id": "ent_germany", "entity_type": "LOCATION"},
                evidence=_quote_evidence("doc:graph", "Germany", 23, 30),
            ),
            GraphOp(
                op_kind=OpKind.ADD_ENTITY,
                scope_id="scope:side",
                target_id="ent_bob",
                payload={"entity_id": "ent_bob", "entity_type": "PERSON"},
                evidence=_quote_evidence("doc:graph", "Bob", 0, 3),
            ),
            GraphOp(
                op_kind=OpKind.ADD_NAME,
                scope_id="scope:side",
                target_id="name_bob",
                payload={
                    "name_id": "name_bob",
                    "entity_id": "ent_bob",
                    "display_text": "Bob",
                    "name_kind": "canonical",
                },
                evidence=_quote_evidence("doc:graph", "Bob", 0, 3),
            ),
            GraphOp(
                op_kind=OpKind.LINK_IDENTITY,
                scope_id="scope:main",
                target_id="link_alice_alias",
                payload={
                    "link_id": "link_alice_alias",
                    "left_id": "ent_alice",
                    "right_id": "ent_alice_alias",
                    "relation": "SAME_AS",
                    "epistemic_status": EpistemicStatus.OBSERVED,
                },
                evidence=_quote_evidence("doc:graph", "Alice is A. Smith", 0, 17),
            ),
            GraphOp(
                op_kind=OpKind.ADD_ASSERTION,
                scope_id="scope:main",
                target_id="asrt_works_at",
                payload={
                    "assertion_id": "asrt_works_at",
                    "subject_id": "ent_alice",
                    "predicate": "works_at",
                    "object_ref": "ent_acme",
                    "epistemic_status": EpistemicStatus.OBSERVED,
                },
                evidence=_quote_evidence("doc:graph", "Alice works at Acme", 0, 19),
            ),
            GraphOp(
                op_kind=OpKind.ADD_ASSERTION,
                scope_id="scope:side",
                target_id="asrt_mentors",
                payload={
                    "assertion_id": "asrt_mentors",
                    "subject_id": "ent_alice",
                    "predicate": "mentors",
                    "object_ref": "ent_bob",
                    "epistemic_status": EpistemicStatus.OBSERVED,
                },
                evidence=_quote_evidence("doc:graph", "Alice mentors Bob", 0, 17),
            ),
        ],
        message="ordinal 1 base graph",
        reveal_ordinal=1,
        reveal_char_end=35,
    )

    _commit_ops(
        repo,
        [
            GraphOp(
                op_kind=OpKind.ADD_ASSERTION,
                scope_id="scope:main",
                target_id="asrt_located_in",
                payload={
                    "assertion_id": "asrt_located_in",
                    "subject_id": "ent_acme",
                    "predicate": "located_in",
                    "object_ref": "ent_berlin",
                    "epistemic_status": EpistemicStatus.OBSERVED,
                },
                evidence=_quote_evidence("doc:graph", "Acme is located in Berlin", 36, 61),
                premise_refs=(
                    JustificationRef(
                        premise_kind=PremiseKind.ASSERTION,
                        premise_id="asrt_works_at",
                        relation=JustificationRelation.SUPPORTS,
                    ),
                ),
            ),
        ],
        message="ordinal 2 hop",
        reveal_ordinal=2,
        reveal_char_end=70,
    )

    _commit_ops(
        repo,
        [
            GraphOp(
                op_kind=OpKind.ADD_ASSERTION,
                scope_id="scope:main",
                target_id="asrt_capital_of",
                payload={
                    "assertion_id": "asrt_capital_of",
                    "subject_id": "ent_berlin",
                    "predicate": "capital_of",
                    "object_ref": "ent_germany",
                    "epistemic_status": EpistemicStatus.OBSERVED,
                },
                evidence=_quote_evidence("doc:graph", "Berlin is capital of Germany", 71, 99),
            ),
        ],
        message="ordinal 3 hop",
        reveal_ordinal=3,
        reveal_char_end=110,
    )
    return repo


def test_in_memory_graph_projection_store_sync_and_multihop(tmp_path: Path) -> None:
    """``InMemoryGraphProjectionStore`` syncs states/views and enforces hop/predicate/horizon."""
    with _seed_multihop_repo(tmp_path) as repo:
        state = project_state(repo)
        view = project_view(repo)

    store = InMemoryGraphProjectionStore()
    assert isinstance(store, GraphProjectionStore)

    summary_state = store.sync_projection(state, repo_id="repo_a", rev="refs/heads/main")
    summary_view = store.sync_projection(view, repo_id="repo_b", rev="refs/heads/main")
    assert summary_state["state_hash"] == summary_view["state_hash"]
    assert summary_state["assertions"] == 4
    assert summary_state["entities"] == 6
    assert summary_state["scopes"] == 2
    assert summary_state["identity_links"] == 1

    # 0-hop: direct outgoing assertions from Alice (including SAME_AS alias).
    hop0 = store.query_neighbors(["ent_alice_alias"], hops=0, repo_id="repo_a")
    assert [row["assertion_id"] for row in hop0] == ["asrt_mentors", "asrt_works_at"]

    # 1-hop vs 2-hop vs 3-hop traversal.
    hop1 = store.query_neighbors(["ent_alice"], hops=1, repo_id="repo_a")
    assert [row["assertion_id"] for row in hop1] == ["asrt_mentors", "asrt_works_at"]

    hop2 = store.query_neighbors(["ent_alice"], hops=2, repo_id="repo_a")
    assert [row["assertion_id"] for row in hop2] == [
        "asrt_mentors",
        "asrt_works_at",
        "asrt_located_in",
    ]

    hop3 = store.query_neighbors(["ent_alice"], hops=3, repo_id="repo_b")
    assert [row["assertion_id"] for row in hop3] == [
        "asrt_mentors",
        "asrt_works_at",
        "asrt_located_in",
        "asrt_capital_of",
    ]

    # Predicate filter applied after multi-hop expansion.
    pred_only = store.query_neighbors(
        ["ent_alice"],
        hops=2,
        predicates=["located_in"],
        repo_id="repo_a",
    )
    assert [row["assertion_id"] for row in pred_only] == ["asrt_located_in"]

    # Horizon filter blocks reveal_ordinal > 1 even at hops=3.
    ord1 = store.query_neighbors(
        ["ent_alice"],
        hops=3,
        max_reveal_ordinal=1,
        repo_id="repo_a",
    )
    assert [row["assertion_id"] for row in ord1] == ["asrt_mentors", "asrt_works_at"]

    # Scope filter restricts traversed assertions to scope:side.
    side_only = store.query_neighbors(
        ["ent_alice"],
        hops=2,
        scope_id="scope:side",
        repo_id="repo_a",
    )
    assert [row["assertion_id"] for row in side_only] == ["asrt_mentors"]

    with pytest.raises(ValueError):
        store.query_neighbors(["ent_alice"], hops=-1, repo_id="repo_a")

    store.close()
    with pytest.raises(RuntimeError):
        store.query_neighbors(["ent_alice"], repo_id="repo_a")


class _FakeNeo4jResult:
    """Iterable result wrapper mimicking ``neo4j.Result``."""

    def __init__(self, rows: Sequence[dict[str, Any]]) -> None:
        self._rows = list(rows)

    def __iter__(self) -> Any:
        return iter(self._rows)

    def consume(self) -> None:
        return None


class _FakeNeo4jSession:
    """Offline fake Neo4j session recording executed Cypher statements and simulating queries."""

    def __init__(self, state: dict[str, Any]) -> None:
        self._state = state

    def __enter__(self) -> _FakeNeo4jSession:
        return self

    def __exit__(self, *args: object) -> None:
        return None

    def run(self, query: str, params: dict[str, Any]) -> _FakeNeo4jResult:
        self._state["calls"].append((query, dict(params)))
        repo_id = str(params.get("repo_id") or "")
        if "UNWIND $scopes" in query:
            self._state["scopes"][repo_id] = list(params["scopes"])
            return _FakeNeo4jResult([])
        if "UNWIND $entities" in query:
            self._state["entities"][repo_id] = list(params["entities"])
            return _FakeNeo4jResult([])
        if "UNWIND $assertions" in query:
            self._state["assertions"][repo_id] = list(params["assertions"])
            return _FakeNeo4jResult([])
        if "UNWIND $identity_links" in query:
            self._state["identity_links"][repo_id] = list(params["identity_links"])
            return _FakeNeo4jResult([])
        if "DELETE" in query:
            return _FakeNeo4jResult([])

        # Simulate multi-hop MATCH on stored assertion rows.
        all_rows = list(self._state["assertions"].get(repo_id, ()))
        max_ord = params.get("max_reveal_ordinal")
        scope_id = params.get("scope_id")
        predicates = set(params["predicates"]) if params.get("predicates") else None
        visible = [
            row
            for row in all_rows
            if (max_ord is None or int(row["reveal_ordinal"]) <= int(max_ord))
            and (scope_id is None or row["scope_id"] == scope_id)
        ]
        frontier = set(params.get("entity_ids") or ())
        matched: dict[str, dict[str, Any]] = {}
        if "*1.." not in query:
            for row in visible:
                if row["subject_id"] in frontier:
                    matched[row["assertion_id"]] = row
        else:
            hop_part = query.split("*1..", 1)[1]
            max_hops = int(hop_part.split("]", 1)[0])
            discovered = set(frontier)
            for _ in range(max_hops):
                next_frontier: set[str] = set()
                for row in visible:
                    if row["subject_id"] in frontier or row["object_ref"] in frontier:
                        matched[row["assertion_id"]] = row
                        for endpoint in (row["subject_id"], row["object_ref"]):
                            if endpoint not in discovered:
                                discovered.add(endpoint)
                                next_frontier.add(endpoint)
                frontier = next_frontier

        out = [
            row for row in matched.values() if predicates is None or row["predicate"] in predicates
        ]
        out.sort(key=lambda r: (int(r["reveal_ordinal"]), r["commit_id"], r["assertion_id"]))
        return _FakeNeo4jResult(out)


class _FakeNeo4jDriver:
    """Offline fake Neo4j driver storing recorded Cypher calls."""

    def __init__(self) -> None:
        self.state: dict[str, Any] = {
            "calls": [],
            "scopes": {},
            "entities": {},
            "assertions": {},
            "identity_links": {},
            "closed": False,
        }

    def session(self, database: str = "neo4j") -> _FakeNeo4jSession:
        self.state["last_database"] = database
        return _FakeNeo4jSession(self.state)

    def close(self) -> None:
        self.state["closed"] = True


def live_neo4j_smoke_check(repo_state: Any) -> dict[str, Any]:
    """Optional live Neo4j verification helper invoked only when ``KVCS_TEST_NEO4J_URI`` is set."""
    uri = os.environ["KVCS_TEST_NEO4J_URI"]
    user = os.environ.get("KVCS_TEST_NEO4J_USER", "neo4j")
    password = os.environ.get("KVCS_TEST_NEO4J_PASSWORD", "neo4j")
    with Neo4jProjectionStore.connect(
        uri, auth=(user, password), repo_id="kvcs_live_test"
    ) as store:
        summary = store.sync_projection(repo_state, repo_id="kvcs_live_test")
        neighbors = store.query_neighbors(["ent_alice"], hops=2, repo_id="kvcs_live_test")
        return {"summary": summary, "neighbor_count": len(neighbors)}


def test_neo4j_projection_store_offline_fake_driver_and_optional_live(
    tmp_path: Path,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """``Neo4jProjectionStore`` emits UNWIND MERGE & multi-hop Cypher with K-10 safe logging."""
    with _seed_multihop_repo(tmp_path) as repo:
        state = project_state(repo)

    fake_driver = _FakeNeo4jDriver()
    store = Neo4jProjectionStore.connect(
        "",
        database="kvcs_db",
        repo_id="repo_neo",
        driver=fake_driver,
        owns_driver=True,
    )
    assert isinstance(store, GraphProjectionStore)

    with caplog.at_level(logging.INFO):
        summary = store.sync_projection(state, rev="refs/heads/main")
    assert summary["scopes"] == 2
    assert summary["entities"] == 6
    assert summary["assertions"] == 4
    assert summary["identity_links"] == 1
    assert fake_driver.state["last_database"] == "kvcs_db"

    cypher_texts = [q for q, _ in fake_driver.state["calls"]]
    assert any("UNWIND $scopes" in q and ":KvcsScope" in q for q in cypher_texts)
    assert any("UNWIND $entities" in q and ":KvcsEntity" in q for q in cypher_texts)
    assert any(
        "UNWIND $assertions" in q and ":KvcsAssertion" in q and ":ASSERTED" in q
        for q in cypher_texts
    )
    assert any(
        "UNWIND $identity_links" in q and ":KvcsIdentity" in q and ":IDENTITY_LINK" in q
        for q in cypher_texts
    )

    # Ensure quote prose is stripped from Neo4j assertion properties and logs.
    stored_assertions = fake_driver.state["assertions"]["repo_neo"]
    serialized_assertions = json.dumps(stored_assertions)
    assert "Alice works at Acme" not in serialized_assertions
    assert "Acme is located in Berlin" not in serialized_assertions
    assert "Alice works at Acme" not in caplog.text

    # Query 2-hop neighbors with horizon and predicate constraints.
    hop2 = store.query_neighbors(
        ["ent_alice"],
        hops=2,
        predicates=["located_in"],
        max_reveal_ordinal=2,
        scope_id="scope:main",
    )
    assert [row["assertion_id"] for row in hop2] == ["asrt_located_in"]
    assert hop2[0]["evidence"]["doc_id"] == "doc:graph"
    assert "quote" not in hop2[0]["evidence"]

    last_query, last_params = fake_driver.state["calls"][-1]
    assert "[:ASSERTED*1..2]" in last_query
    assert last_params["repo_id"] == "repo_neo"
    assert last_params["max_reveal_ordinal"] == 2
    assert last_params["scope_id"] == "scope:main"
    assert last_params["predicates"] == ["located_in"]

    # Zero-hop query and horizon truncation.
    hop0 = store.query_neighbors(["ent_alice"], hops=0, max_reveal_ordinal=1)
    assert [row["assertion_id"] for row in hop0] == ["asrt_mentors", "asrt_works_at"]

    store.close()
    assert fake_driver.state["closed"] is True
    with pytest.raises(RuntimeError):
        store.query_neighbors(["ent_alice"])

    # Verify missing driver without neo4j installed fails loudly via require_optional_dependency.
    with pytest.raises(ValueError):
        Neo4jProjectionStore.connect("", driver=None)
    try:
        __import__("neo4j")
        neo4j_installed = True
    except ImportError:
        neo4j_installed = False
    if not neo4j_installed:
        with pytest.raises(ImportError, match="neo4j"):
            Neo4jProjectionStore.connect("bolt://127.0.0.1:7687", auth=("neo4j", "pw"))

    if os.environ.get("KVCS_TEST_NEO4J_URI"):
        live_res = live_neo4j_smoke_check(state)
        assert live_res["summary"]["assertions"] == 4


class _LoopbackMockState:
    """Shared state for loopback TerminusDB and ClickHouse HTTP mock servers."""

    def __init__(self) -> None:
        self.lock = threading.RLock()
        self.requests: list[dict[str, Any]] = []
        self.terminus_docs: list[dict[str, Any]] = []
        self.clickhouse_rows: list[dict[str, Any]] = []


def _start_loopback_server() -> tuple[ThreadingHTTPServer, _LoopbackMockState, str]:
    state = _LoopbackMockState()

    class _Handler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:
            return None

        def do_PUT(self) -> None:
            length = int(self.headers.get("Content-Length", "0"))
            raw_body = self.rfile.read(length).decode("utf-8")
            parsed = urllib.parse.urlparse(self.path)
            payload = json.loads(raw_body) if raw_body else []
            with state.lock:
                state.requests.append(
                    {
                        "method": "PUT",
                        "path": parsed.path,
                        "query": parsed.query,
                        "auth": self.headers.get("Authorization"),
                        "body": payload,
                    }
                )
                if parsed.path.startswith("/api/document/"):
                    state.terminus_docs = list(payload)
            body_bytes = json.dumps({"status": "api:success", "count": len(payload)}).encode(
                "utf-8"
            )
            self.send_response(int(HTTPStatus.OK))
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body_bytes)))
            self.end_headers()
            self.wfile.write(body_bytes)

        def do_POST(self) -> None:
            length = int(self.headers.get("Content-Length", "0"))
            raw_body = self.rfile.read(length).decode("utf-8")
            parsed = urllib.parse.urlparse(self.path)
            with state.lock:
                if parsed.path.startswith("/api/woql/"):
                    payload = json.loads(raw_body) if raw_body else {}
                    state.requests.append(
                        {
                            "method": "POST",
                            "path": parsed.path,
                            "query": parsed.query,
                            "auth": self.headers.get("Authorization"),
                            "body": payload,
                        }
                    )
                    bindings = _evaluate_mock_woql(state.terminus_docs, payload.get("query", {}))
                    resp_bytes = json.dumps({"bindings": bindings}).encode("utf-8")
                else:
                    lines = [line for line in raw_body.splitlines() if line.strip()]
                    rows = [json.loads(line) for line in lines]
                    state.clickhouse_rows.extend(rows)
                    state.requests.append(
                        {
                            "method": "POST",
                            "path": parsed.path,
                            "query": parsed.query,
                            "auth": self.headers.get("Authorization"),
                            "x_user": self.headers.get("X-ClickHouse-User"),
                            "x_key": self.headers.get("X-ClickHouse-Key"),
                            "body": rows,
                        }
                    )
                    resp_bytes = b""

            self.send_response(int(HTTPStatus.OK))
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(resp_bytes)))
            self.end_headers()
            if resp_bytes:
                self.wfile.write(resp_bytes)

    server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    server.daemon_threads = True
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    host, port = server.server_address[:2]
    return server, state, f"http://{host}:{port}"


def _evaluate_mock_woql(
    docs: Sequence[Mapping[str, Any]],
    query: Mapping[str, Any],
) -> list[dict[str, Any]]:
    """Evaluate a KVCS WOQL JSON-LD query against stored mock TerminusDB documents."""
    clauses = query.get("and", [])
    repo_id = None
    scope_id = None
    max_ordinal = None
    subj_targets: set[str] = set()
    obj_targets: set[str] = set()

    for clause in clauses:
        ctype = clause.get("@type")
        if ctype == "Triple":
            pred = clause.get("predicate", {}).get("node")
            obj = clause.get("object", {})
            if pred == "repo_id" and "data" in obj:
                repo_id = obj["data"]["@value"]
            elif pred == "scope_id" and "data" in obj:
                scope_id = obj["data"]["@value"]
        elif ctype == "Equals":
            var_name = clause.get("left", {}).get("variable")
            val = clause.get("right", {}).get("data", {}).get("@value")
            if var_name == "subject_id" and val:
                subj_targets.add(str(val))
            elif var_name == "object_ref" and val:
                obj_targets.add(str(val))
        elif ctype == "Or":
            for branch in clause.get("or", []):
                var_name = branch.get("left", {}).get("variable")
                val = branch.get("right", {}).get("data", {}).get("@value")
                if var_name == "subject_id" and val:
                    subj_targets.add(str(val))
                elif var_name == "object_ref" and val:
                    obj_targets.add(str(val))
        elif ctype == "Not":
            inner = clause.get("query", {})
            if inner.get("@type") == "Greater":
                max_ordinal = int(inner["right"]["data"]["@value"])

    bindings: list[dict[str, Any]] = []
    for doc in docs:
        if doc.get("@type") != "KvcsAssertion":
            continue
        if repo_id is not None and doc.get("repo_id") != repo_id:
            continue
        if scope_id is not None and doc.get("scope_id") != scope_id:
            continue
        if max_ordinal is not None and int(doc.get("reveal_ordinal", 0)) > max_ordinal:
            continue
        if doc.get("subject_id") not in subj_targets and doc.get("object_ref") not in obj_targets:
            continue
        bindings.append(
            {
                "assertion_id": {"@type": "xsd:string", "@value": doc["assertion_id"]},
                "scope_id": doc["scope_id"],
                "subject_id": doc["subject_id"],
                "predicate": doc["predicate"],
                "object_ref": doc["object_ref"],
                "epistemic_status": doc["epistemic_status"],
                "evidence_kind": doc["evidence_kind"],
                "effective_from": doc.get("effective_from"),
                "effective_to": doc.get("effective_to"),
                "reveal_ordinal": {"@type": "xsd:integer", "@value": doc["reveal_ordinal"]},
                "commit_id": doc["commit_id"],
                "evidence_doc_id": doc.get("evidence_doc_id"),
                "evidence_block_id": doc.get("evidence_block_id"),
                "evidence_char_start": doc.get("evidence_char_start"),
                "evidence_char_end": doc.get("evidence_char_end"),
                "evidence_quote_sha256": doc.get("evidence_quote_sha256"),
            }
        )
    return bindings


def test_terminusdb_projection_store_loopback_http(
    tmp_path: Path,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """``TerminusDbProjectionStore`` communicates via HTTP Document/WOQL without K-10 leaks."""
    with _seed_multihop_repo(tmp_path) as repo:
        state = project_state(repo)

    server, mock_state, base_url = _start_loopback_server()
    try:
        store = TerminusDbProjectionStore(
            base_url,
            org="my_org",
            db="kvcs_graph",
            branch="main",
            user="admin",
            password="terminus_secret_password",
            repo_id="repo_tdb",
        )
        assert isinstance(store, GraphProjectionStore)

        with caplog.at_level(logging.INFO):
            summary = store.sync_projection(state)
            hop2 = store.query_neighbors(
                ["ent_alice"],
                hops=2,
                max_reveal_ordinal=2,
                scope_id="scope:main",
            )
            hop2_pred = store.query_neighbors(
                ["ent_alice"],
                hops=2,
                predicates=["located_in"],
                max_reveal_ordinal=2,
            )

        assert summary["assertions"] == 4
        assert [row["assertion_id"] for row in hop2] == ["asrt_works_at", "asrt_located_in"]
        assert [row["assertion_id"] for row in hop2_pred] == ["asrt_located_in"]

        put_reqs = [r for r in mock_state.requests if r["method"] == "PUT"]
        post_reqs = [r for r in mock_state.requests if r["method"] == "POST"]
        assert len(put_reqs) == 1
        assert put_reqs[0]["path"] == "/api/document/my_org/kvcs_graph/local/branch/main"
        assert put_reqs[0]["auth"].startswith("Basic ")
        assert all(r["path"] == "/api/woql/my_org/kvcs_graph/local/branch/main" for r in post_reqs)

        # K-10 verification: zero source quotes or credentials in payloads or logs.
        serialized_docs = json.dumps(mock_state.terminus_docs)
        assert "Alice works at Acme" not in serialized_docs
        assert "Acme is located in Berlin" not in serialized_docs
        assert "terminus_secret_password" not in caplog.text
        assert "Alice works at Acme" not in caplog.text

        store.close()
        with pytest.raises(RuntimeError):
            store.query_neighbors(["ent_alice"])
    finally:
        server.shutdown()
        server.server_close()


def test_clickhouse_audit_sink_loopback_http_and_k10_safety(
    tmp_path: Path,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """``ClickHouseAuditSink`` streams K-10 safe JSONEachRow commit and conflict telemetry."""
    server, mock_state, base_url = _start_loopback_server()
    secret_quote = "TOP_SECRET_QUOTE_PROSE_DO_NOT_LEAK"
    secret_pw = "super_secret_clickhouse_password"
    try:
        sink = ClickHouseAuditSink(
            base_url,
            database="analytics",
            table="kvcs_events",
            user="ingest_user",
            password=secret_pw,
            batch_size=1,
        )
        assert isinstance(sink, CommitHook)
        assert "CREATE TABLE IF NOT EXISTS analytics.kvcs_events" in sink.ddl_statement()

        clear_projection_cache()
        with KvcsRepository.init(
            tmp_path / "clickhouse_audit.sqlite",
            work_id="work-ch",
            edition_key="doc:ch:v1",
        ) as repo:
            repo.register_commit_hook(sink)
            c1 = _commit_ops(
                repo,
                [
                    GraphOp(
                        op_kind=OpKind.ADD_ENTITY,
                        scope_id="scope:main",
                        target_id="ent_secret_subj",
                        payload={"entity_id": "ent_secret_subj", "entity_type": "PERSON"},
                        evidence=_quote_evidence("doc:ch", secret_quote, 0),
                    ),
                ],
                message="commit with sensitive quote",
                reveal_ordinal=1,
            )

            # Force a CAS conflict so on_conflict telemetry streams to ClickHouse.
            repo.stage_ops(
                [
                    GraphOp(
                        op_kind=OpKind.ADD_ENTITY,
                        scope_id="scope:main",
                        target_id="ent_conflict",
                        payload={"entity_id": "ent_conflict", "entity_type": "PERSON"},
                        evidence=_quote_evidence("doc:ch", secret_quote, 0),
                    ),
                ],
                slot="conflict_slot",
            )
            with caplog.at_level(logging.INFO), pytest.raises(CommitConflictError):
                repo.commit(
                    message="stale cas commit",
                    reveal_ordinal=2,
                    slot="conflict_slot",
                    expected_parent_commit_id="01ARZ3NDEKTSV4RRFFQ69G5FAV",
                )

        assert sink.sent_count == 2
        assert len(mock_state.clickhouse_rows) == 2
        commit_row, conflict_row = mock_state.clickhouse_rows
        assert commit_row["event_type"] == "commit"
        assert commit_row["commit_id"] == c1.commit_id
        assert commit_row["op_count"] == 1
        assert commit_row["op_kinds"] == [str(OpKind.ADD_ENTITY)]
        assert conflict_row["event_type"] == "conflict"
        assert conflict_row["branch_name"] == "main"
        assert conflict_row["expected_parent_commit_id"] == "01ARZ3NDEKTSV4RRFFQ69G5FAV"
        assert conflict_row["actual_head_commit_id"] == c1.commit_id

        # Verify ClickHouse query parameter and auth headers.
        ch_reqs = [r for r in mock_state.requests if r["method"] == "POST"]
        assert len(ch_reqs) == 2
        assert ch_reqs[0]["query"] == "query=INSERT+INTO+analytics.kvcs_events+FORMAT+JSONEachRow"
        assert ch_reqs[0]["x_user"] == "ingest_user"
        assert ch_reqs[0]["x_key"] == secret_pw

        # Verify zero quote prose or credentials in ClickHouse payloads or logs.
        all_payload = json.dumps(mock_state.clickhouse_rows)
        assert secret_quote not in all_payload
        assert secret_pw not in all_payload
        assert secret_quote not in caplog.text
        assert secret_pw not in caplog.text

        # Test buffered mode + flush on close.
        buffered = ClickHouseAuditSink(
            base_url, database="analytics", table="kvcs_buf", batch_size=3
        )
        buffered.on_commit(
            CommitEvent(
                commit_id="c_buf_1",
                repo_id="r_buf",
                branch_name="main",
                primary_scope_id="scope:main",
                reveal_ordinal=1,
                reveal_char_end=10,
                op_count=2,
                op_kinds=("add_entity", "add_assertion"),
            )
        )
        assert buffered.buffered_count == 1
        assert buffered.sent_count == 0
        buffered.close()
        assert buffered.sent_count == 1
        assert buffered.buffered_count == 0
        sink.close()
    finally:
        server.shutdown()
        server.server_close()


class _SpyGraphStore:
    """Wrapper recording ``query_neighbors`` calls over ``InMemoryGraphProjectionStore``."""

    def __init__(self, inner: InMemoryGraphProjectionStore) -> None:
        self._inner = inner
        self.query_calls: list[dict[str, Any]] = []

    def sync_projection(
        self,
        state_or_view: Any,
        *,
        repo_id: str = "",
        rev: str = "refs/heads/main",
        state_hash: str | None = None,
    ) -> dict[str, Any]:
        return self._inner.sync_projection(
            state_or_view,
            repo_id=repo_id,
            rev=rev,
            state_hash=state_hash,
        )

    def query_neighbors(
        self,
        entity_ids: Sequence[str],
        *,
        hops: int = 2,
        predicates: Sequence[str] | None = None,
        max_reveal_ordinal: int | None = None,
        scope_id: str | None = None,
        repo_id: str = "",
    ) -> list[dict[str, Any]]:
        self.query_calls.append(
            {
                "entity_ids": list(entity_ids),
                "hops": hops,
                "predicates": list(predicates) if predicates is not None else None,
                "max_reveal_ordinal": max_reveal_ordinal,
                "scope_id": scope_id,
                "repo_id": repo_id,
            }
        )
        return self._inner.query_neighbors(
            entity_ids,
            hops=hops,
            predicates=predicates,
            max_reveal_ordinal=max_reveal_ordinal,
            scope_id=scope_id,
            repo_id=repo_id,
        )

    def close(self) -> None:
        self._inner.close()


def test_repo_projection_store_auto_sync_and_qcce_horizon_parity(tmp_path: Path) -> None:
    """``KvcsRepository.register_projection_store`` syncs on commit with QCCE horizon parity."""
    with _seed_multihop_repo(tmp_path) as repo:
        mem_store = InMemoryGraphProjectionStore()
        spy_store = _SpyGraphStore(mem_store)
        repo.register_projection_store(spy_store)
        assert repo.projection_stores == (spy_store,)

        # Explicit sync catches up existing history; subsequent commit auto-syncs.
        initial_sync = repo.sync_projection_stores()
        assert len(initial_sync) == 1
        assert initial_sync[0]["assertions"] == 4

        _commit_ops(
            repo,
            [
                GraphOp(
                    op_kind=OpKind.ADD_ASSERTION,
                    scope_id="scope:main",
                    target_id="asrt_after_sync",
                    payload={
                        "assertion_id": "asrt_after_sync",
                        "subject_id": "ent_alice",
                        "predicate": "visited",
                        "object_ref": "ent_berlin",
                        "epistemic_status": EpistemicStatus.OBSERVED,
                    },
                    evidence=_quote_evidence("doc:graph", "Alice visited Berlin", 111, 131),
                ),
            ],
            message="ordinal 4 auto sync",
            reveal_ordinal=4,
            reveal_char_end=140,
        )

        # Verify commit() automatically synced the new assertion into the registered store.
        auto_neighbors = mem_store.query_neighbors(
            ["ent_alice"],
            hops=1,
            repo_id=repo.meta()["repo_id"],
        )
        assert "asrt_after_sync" in {row["assertion_id"] for row in auto_neighbors}

        baseline_pipe = QccePipeline(repo)
        graph_pipe = QccePipeline(repo, graph_store=spy_store)

        queries = [
            ("Where does Alice work?", {"hops": 2, "max_reveal_ordinal": 1}),
            ("Where does Alice work?", {"hops": 2, "max_reveal_ordinal": 2}),
            ("Where does Alice work?", {"hops": 3, "max_char_end": 65}),
            ("Who mentors Bob?", {"hops": 2, "scope_id": "scope:side"}),
            ("Where does Alice work?", {"hops": 2, "mode": QueryMode.CAUSAL_IMPACT}),
        ]
        for question, kwargs in queries:
            base_res = baseline_pipe.run(question, **kwargs)
            graph_res = graph_pipe.run(question, **kwargs)
            assert graph_res.bundle.items == base_res.bundle.items
            assert graph_res.bundle.superseded_ids == base_res.bundle.superseded_ids
            assert graph_res.bundle.review_flagged_ids == base_res.bundle.review_flagged_ids
            assert graph_res.bundle.state_hash == base_res.bundle.state_hash
            assert graph_res.cited_assertion_ids == base_res.cited_assertion_ids

        assert len(spy_store.query_calls) == len(queries)
        assert spy_store.query_calls[0]["max_reveal_ordinal"] == 1
        assert spy_store.query_calls[3]["scope_id"] == "scope:side"
