# SPDX-License-Identifier: Apache-2.0
"""Narrative GraphPack v1 compatibility exporter.

This module is a domain adapter, not part of the kernel contract. It maps KVCS scope IDs
into ADR-043 qualifier keys and emits the GraphPack v1 shape for downstream graph-pack consumers.
"""

from __future__ import annotations

from typing import Any

from kvcs_core.projector import project_state_from_conn
from kvcs_core.schema import KVCS_SCHEMA_VERSION


def _as_conn(repo: Any) -> Any:
    return repo.conn if hasattr(repo, "conn") else repo


def scope_to_adr043_qualifier(
    scope_id: str, existing: dict[str, Any] | None = None
) -> dict[str, Any]:
    """Map a KVCS scope ID into downward-compatible ADR-043 qualifier keys.

    Args:
        scope_id: KVCS scope identifier such as ``scope:inner/tale``.
        existing: Optional qualifier mapping to extend without overwriting.

    Returns:
        A new qualifier mapping with ``diegetic_layer`` and scope-specific keys.
    """
    out = dict(existing or {})
    if scope_id == "scope:main":
        out.setdefault("diegetic_layer", "OUTER_REALITY")
    elif scope_id.startswith("scope:inner/"):
        out.setdefault("diegetic_layer", "INNER_WORK")
        out.setdefault("doc_id", scope_id.removeprefix("scope:inner/"))
    elif scope_id.startswith("scope:ref/"):
        out.setdefault("diegetic_layer", "REFERENCE_TEXT")
        out.setdefault("doc_id", scope_id.removeprefix("scope:ref/"))
    elif scope_id.startswith("scope:loop/"):
        out.setdefault("diegetic_layer", "OUTER_REALITY")
        out.setdefault("loop_epoch", scope_id.removeprefix("scope:loop/"))
    elif scope_id.startswith("scope:theory/"):
        out.setdefault("diegetic_layer", "OUTER_REALITY")
        out.setdefault("hypothesis_frame", scope_id.removeprefix("scope:theory/"))
    elif scope_id.startswith("scope:strand/"):
        out.setdefault("diegetic_layer", "OUTER_REALITY")
        out.setdefault("storyline", scope_id.removeprefix("scope:strand/"))
    elif scope_id.startswith("scope:world/") or scope_id.startswith("scope:case/"):
        out.setdefault("diegetic_layer", "OUTER_REALITY")
        out.setdefault("storyline", scope_id)
    else:
        out.setdefault("diegetic_layer", "OUTER_REALITY")
        out.setdefault("storyline", scope_id)
    return out


def _redact_evidence(evidence: dict[str, Any], *, include_quote: bool) -> dict[str, Any]:
    if include_quote:
        return dict(evidence)
    return {key: value for key, value in evidence.items() if key != "quote"}


def export_graphpack_v1(
    repo: Any,
    *,
    publication: bool = True,
    rev: str = "refs/heads/main",
    max_reveal_ordinal: int | None = None,
    as_of: str | None = None,
) -> dict[str, Any]:
    """Export a downward-compatible GraphPack v1 document from KVCS.

    Args:
        repo: An open ``KvcsRepository`` or a raw SQLite connection.
        publication: When ``True``, run the doctor fail-closed, strip verbatim quotes,
            and omit build-only checkpoints.
        rev: Git-style ref or commit ID to project.
        max_reveal_ordinal: Optional disclosure horizon.
        as_of: Optional ISO date for valid-time document selection.

    Returns:
        A GraphPack v1 mapping with ADR-043 qualifiers.

    Raises:
        ValueError: If ``publication`` is requested and the doctor reports a violation.
    """
    conn = _as_conn(repo)
    if publication:
        from kvcs_core.doctor import run_doctor

        report = run_doctor(repo)
        if not report.ok:
            raise ValueError(f"Publication export blocked by kvcs doctor: {report.violations}")

    state = project_state_from_conn(
        conn,
        profile=getattr(repo, "profile", None),
        registry=getattr(repo, "registry", None),
        rev=rev,
        max_reveal_ordinal=max_reveal_ordinal,
        as_of=as_of,
    )
    meta_rows = conn.execute("SELECT key, value FROM repo_meta").fetchall()
    meta = {str(row["key"]): str(row["value"]) for row in meta_rows}
    include_quote = not publication

    entities_out = [
        {
            "entity_id": ent["entity_id"],
            "entity_type": ent["entity_type"],
            "first_reveal": ent["first_reveal"],
            "scope_id": ent["scope_id"],
            "demoted_descriptor": ent["demoted_descriptor"],
            "canonical_name_id": ent.get("canonical_name_id"),
            "qualifier": scope_to_adr043_qualifier(ent["scope_id"]),
        }
        for ent in state.entities.values()
    ]
    names_out = [
        {
            "name_id": nm["name_id"],
            "entity_id": nm["entity_id"],
            "display_text": nm["display_text"],
            "name_kind": nm["name_kind"],
            "first_reveal": nm["first_reveal"],
        }
        for nm in state.entity_names.values()
    ]
    assertions_out = [
        {
            "assertion_id": ast["assertion_id"],
            "subject_id": ast["subject_id"],
            "predicate": ast["predicate"],
            "object_ref": ast["object_ref"],
            "epistemic_status": ast["epistemic_status"],
            "evidence_kind": ast.get("evidence_kind", "narration"),
            "reveal_ordinal": ast["reveal_ordinal"],
            "scope_id": ast["scope_id"],
            "qualifier": scope_to_adr043_qualifier(ast["scope_id"], ast.get("qualifier")),
            "evidence": _redact_evidence(ast.get("evidence", {}), include_quote=include_quote),
        }
        for ast in state.assertions.values()
    ]
    identity_links_out = [
        {
            "link_id": link["link_id"],
            "left_id": link["left_id"],
            "right_id": link["right_id"],
            "relation": link["relation"],
            "epistemic_status": link["epistemic_status"],
            "reveal_ordinal": link["reveal_ordinal"],
            "frame_id": link.get("frame_id"),
        }
        for link in state.identity_links.values()
    ]
    transitions_out = [
        {
            "transition_id": transition["transition_id"],
            "assertion_id": transition["assertion_id"],
            "from_status": transition.get("from_status", ""),
            "to_status": transition["to_status"],
            "reason": transition["reason"],
            "reveal_ordinal": transition["reveal_ordinal"],
            "evidence": _redact_evidence(
                transition.get("evidence", {}), include_quote=include_quote
            ),
        }
        for transition in state.assertion_transitions
    ]
    entity_states_out: dict[str, list[dict[str, Any]]] = {
        composite_key: [
            {
                **entry,
                "evidence": _redact_evidence(
                    entry.get("evidence") or {}, include_quote=include_quote
                ),
            }
            for entry in entries
        ]
        for composite_key, entries in state.entity_states.items()
    }
    scope_citations_out = [
        (
            {
                **citation,
                "evidence": _redact_evidence(
                    citation.get("evidence") or {}, include_quote=include_quote
                ),
            }
            if "evidence" in citation
            else dict(citation)
        )
        for citation in state.scope_citations
    ]

    return {
        "graph_schema_version": "1.0.0",
        "kvcs_schema_version": KVCS_SCHEMA_VERSION,
        "publication": publication,
        "work_id": meta.get("work_id", ""),
        "edition_key": meta.get("edition_key", ""),
        "body_winnow_fingerprint": meta.get("body_winnow_fingerprint", ""),
        "rev": state.rev,
        "state_hash": state.state_hash(),
        "scopes": list(state.scopes.values()),
        "entities": entities_out,
        "entity_names": names_out,
        "assertions": assertions_out,
        "assertion_transitions": transitions_out,
        "identity_links": identity_links_out,
        "entity_states": entity_states_out,
        "scope_citations": scope_citations_out,
    }
