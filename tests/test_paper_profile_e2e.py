# SPDX-License-Identifier: Apache-2.0
"""End-to-end paper profile test: document registration, theorems, citations, split."""

from __future__ import annotations

import json
from pathlib import Path

from kvcs_core import (
    GenericSplitPolicy,
    GraphOp,
    KvcsRepository,
    Ontology,
    OpKind,
    Profile,
    export_state,
    make_mention_id,
    project_state,
    register_profile,
    run_doctor,
    sha256_hex,
)

FIXTURE = Path(__file__).parent / "fixtures" / "paper" / "paper.json"
PAPER_PROFILE = Profile(
    profile_id="test-paper-e2e",
    profile_version="1",
    ontology=Ontology(
        entity_types=frozenset(
            {"PAPER", "THEOREM", "LEMMA", "PROOF", "DEFINITION", "METHOD", "CITATION"}
        ),
        scope_kinds=frozenset({"main", "section", "appendix", "ref"}),
        mention_kinds=frozenset({"term", "citation", "symbol"}),
        predicates=frozenset({"PROVES", "ASSUMES", "DEPENDS_ON", "CITES"}),
        default_entity_type="PAPER",
        default_evidence_kind="paper",
    ),
    split_policy=GenericSplitPolicy(),
)
register_profile(PAPER_PROFILE)


def _load_paper() -> dict:
    return json.loads(FIXTURE.read_text(encoding="utf-8"))


def _block(paper: dict, block_id: str) -> dict:
    return next(block for block in paper["blocks"] if block["block_id"] == block_id)


def _span(paper: dict, block_id: str) -> dict[str, object]:
    block = _block(paper, block_id)
    return {
        "doc_id": paper["doc_id"],
        "block_id": block_id,
        "char_start": 0,
        "char_end": len(block["text"]),
        "quote_sha256": sha256_hex(block["text"]),
    }


def test_paper_profile_end_to_end(tmp_path: Path) -> None:
    """A paper can register a document, cite a reference, and split a lemma explicitly."""
    paper = _load_paper()
    doc_id = paper["doc_id"]
    lemma_block = _block(paper, "p4:lem1")
    lemma_mention = make_mention_id(doc_id, "p4:lem1", 0, len(lemma_block["text"]))
    db_path = tmp_path / "paper.sqlite"

    with KvcsRepository.init(
        db_path,
        work_id="paper-e2e",
        edition_key=doc_id,
        profile=PAPER_PROFILE,
    ) as repo:
        assert repo.stage_ops(
            [
                GraphOp(
                    op_kind=OpKind.REGISTER_DOCUMENT,
                    scope_id="scope:main",
                    target_id=doc_id,
                    payload={
                        "doc_id": doc_id,
                        "version": paper["version"],
                        "effective_from": paper["effective_from"],
                        "authority": paper["authority"],
                        "content_sha256": sha256_hex(json.dumps(paper["blocks"], sort_keys=True)),
                        "metadata": {
                            "title": paper["title"],
                            "authors": paper["authors"],
                            "reference_arxiv_id": paper["reference"]["arxiv_id"],
                            "reference_bibtex_key": paper["reference"]["bibtex_key"],
                        },
                    },
                ),
                GraphOp(
                    op_kind=OpKind.OPEN_SCOPE,
                    scope_id="scope:ref/2210.02534",
                    target_id="scope:ref/2210.02534",
                    payload={
                        "scope_kind": "ref",
                        "title": paper["reference"]["title"],
                    },
                ),
                GraphOp(
                    op_kind=OpKind.ADD_ENTITY,
                    scope_id="scope:main",
                    target_id="ent_thm1",
                    payload={
                        "entity_id": "ent_thm1",
                        "entity_type": "THEOREM",
                        "canonical_name_id": "nm_thm1",
                    },
                ),
                GraphOp(
                    op_kind=OpKind.ADD_NAME,
                    scope_id="scope:main",
                    target_id="nm_thm1",
                    payload={
                        "name_id": "nm_thm1",
                        "entity_id": "ent_thm1",
                        "display_text": "Theorem 1",
                    },
                ),
                GraphOp(
                    op_kind=OpKind.ADD_ENTITY,
                    scope_id="scope:main",
                    target_id="ent_lem1",
                    payload={"entity_id": "ent_lem1", "entity_type": "LEMMA"},
                ),
                GraphOp(
                    op_kind=OpKind.ADD_ENTITY,
                    scope_id="scope:main",
                    target_id="ent_proof1",
                    payload={"entity_id": "ent_proof1", "entity_type": "PROOF"},
                ),
                GraphOp(
                    op_kind=OpKind.ADD_MENTION,
                    scope_id="scope:main",
                    target_id=lemma_mention,
                    payload={
                        "mention_id": lemma_mention,
                        "source_span": _span(paper, "p4:lem1"),
                        "surface": "Lemma 1",
                        "mention_kind": "term",
                        "entity_id": None,
                    },
                ),
                GraphOp(
                    op_kind=OpKind.ADD_ASSERTION,
                    scope_id="scope:main",
                    target_id="ast_thm1",
                    payload={
                        "assertion_id": "ast_thm1",
                        "subject_id": "ent_thm1",
                        "predicate": "PROVES",
                        "object_ref": "equilibrium",
                        "epistemic_status": "OBSERVED",
                    },
                    evidence=_span(paper, "p3:thm1"),
                ),
                GraphOp(
                    op_kind=OpKind.ADD_ASSERTION,
                    scope_id="scope:main",
                    target_id="ast_lem1",
                    payload={
                        "assertion_id": "ast_lem1",
                        "subject_id": "ent_lem1",
                        "predicate": "ASSUMES",
                        "object_ref": "finite_game",
                        "epistemic_status": "OBSERVED",
                        "mention_ids": [lemma_mention],
                    },
                    evidence=_span(paper, "p4:lem1"),
                ),
                GraphOp(
                    op_kind=OpKind.ADD_ASSERTION,
                    scope_id="scope:main",
                    target_id="ast_proof1",
                    payload={
                        "assertion_id": "ast_proof1",
                        "subject_id": "ent_proof1",
                        "predicate": "DEPENDS_ON",
                        "object_ref": "ent_lem1",
                        "epistemic_status": "OBSERVED",
                    },
                    evidence=_span(paper, "p5:proof1"),
                ),
                GraphOp(
                    op_kind=OpKind.CITE_SCOPE,
                    scope_id="scope:main",
                    target_id="cit_ref1",
                    payload={
                        "from_scope_id": "scope:main",
                        "target_scope_id": "scope:ref/2210.02534",
                        "citation_kind": "related_work",
                        "anchor_id": "p6:refs",
                    },
                    evidence=_span(paper, "p6:refs"),
                ),
                GraphOp(
                    op_kind=OpKind.SPLIT_ENTITY,
                    scope_id="scope:main",
                    target_id="ent_lem1b",
                    payload={
                        "source_entity_id": "ent_lem1",
                        "new_entity_id": "ent_lem1b",
                        "new_entity_type": "LEMMA",
                        "reassigned_mention_ids": [lemma_mention],
                        "reassign_assertion_ids": ["ast_lem1"],
                    },
                ),
            ]
        ).ok
        repo.commit(message="paper v1", reveal_ordinal=1)

        state = project_state(repo)
        assert state.documents[doc_id]["version"] == "v1"
        assert state.documents[doc_id]["metadata"]["reference_arxiv_id"] == "2210.02534"
        assert len(state.document_versions[doc_id]) == 1
        assert state.entities["ent_thm1"]["entity_type"] == "THEOREM"
        assert state.entities["ent_lem1b"]["entity_type"] == "LEMMA"
        assert state.mention_bindings[lemma_mention]["entity_id"] == "ent_lem1b"
        assert state.assertions["ast_lem1"]["subject_id"] == "ent_lem1b"
        assert state.entities["ent_lem1"]["entity_type"] == "LEMMA"
        assert not any("vital" in key for key in state.entity_states)
        assert state.scope_citations[0]["citation_kind"] == "related_work"

        report = run_doctor(repo)
        assert report.ok, report.violations

        exported = export_state(repo, publication=False)
        assert exported["profile_id"] == "test-paper-e2e"
        assert exported["state"]["documents"][doc_id]["authority"] == "preprint"

    with KvcsRepository.open(db_path) as reopened:
        assert reopened.profile.profile_id == "test-paper-e2e"


def test_doctor_rejects_unknown_document_reference(tmp_path: Path) -> None:
    """A span must not cite a document that was never registered."""
    db_path = tmp_path / "unknown-doc.sqlite"
    quote = "A theorem in an unregistered document."
    span = {
        "doc_id": "arxiv:9999.00001",
        "block_id": "p1:thm1",
        "char_start": 0,
        "char_end": len(quote),
        "quote_sha256": sha256_hex(quote),
    }
    mention_id = make_mention_id(span["doc_id"], span["block_id"], 0, len(quote))
    with KvcsRepository.init(
        db_path, work_id="unknown-doc", edition_key="arxiv:9999.00001", profile=PAPER_PROFILE
    ) as repo:
        missing_version = repo.stage_ops(
            [
                GraphOp(
                    op_kind=OpKind.REGISTER_DOCUMENT,
                    scope_id="scope:main",
                    target_id="arxiv:9999.00001",
                    payload={"doc_id": "arxiv:9999.00001"},
                )
            ]
        )
        assert not missing_version.ok
        assert missing_version.rejections[0]["reason_code"] == "MISSING_PAYLOAD_FIELD"

        assert repo.stage_ops(
            [
                GraphOp(
                    op_kind=OpKind.REGISTER_DOCUMENT,
                    scope_id="scope:main",
                    target_id="arxiv:9999.00001v1",
                    payload={
                        "doc_id": "arxiv:9999.00001v1",
                        "version": "v1",
                    },
                ),
                GraphOp(
                    op_kind=OpKind.ADD_ENTITY,
                    scope_id="scope:main",
                    target_id="ent_thm",
                    payload={"entity_id": "ent_thm", "entity_type": "THEOREM"},
                ),
                GraphOp(
                    op_kind=OpKind.ADD_MENTION,
                    scope_id="scope:main",
                    target_id=mention_id,
                    payload={
                        "mention_id": mention_id,
                        "source_span": span,
                        "surface": "Theorem",
                        "mention_kind": "term",
                        "entity_id": None,
                    },
                ),
            ]
        ).ok
        repo.commit(message="unknown document", reveal_ordinal=1)
        report = run_doctor(repo)
        assert not report.ok
        assert any(v["code"] == "UNKNOWN_DOCUMENT" for v in report.violations)
