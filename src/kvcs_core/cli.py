# SPDX-License-Identifier: Apache-2.0
"""JSON-first developer CLI for a KVCS construction repository."""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from kvcs_core.citations import citation_closure
from kvcs_core.doctor import run_doctor
from kvcs_core.explain import explain_visibility
from kvcs_core.exporters.state import export_state
from kvcs_core.ids import document_version_key
from kvcs_core.models import BudgetTier, CommitStage, GraphOp, OpKind
from kvcs_core.profile import get_profile
from kvcs_core.projector import diff_states, project_state
from kvcs_core.store import KvcsRepository
from kvcs_core.tools import KvcsToolSession, build_resume_compact


def register_kvcs_subparser(subparsers: Any) -> argparse.ArgumentParser:
    """Attach the ``kvcs`` subcommand group to an argparse parent parser."""
    kvcs_parser = subparsers.add_parser(
        "kvcs",
        help="Operate a KVCS SQLite construction repository (ADR-044).",
    )
    kvcs_sub = kvcs_parser.add_subparsers(dest="kvcs_command", required=True)

    p_init = kvcs_sub.add_parser("init", help="Initialize a fresh kvcs.sqlite repository.")
    p_init.add_argument("--db", required=True, type=Path)
    p_init.add_argument("--work-id", required=True, type=str)
    p_init.add_argument("--edition-key", required=True, type=str)
    p_init.add_argument("--fingerprint", default="", type=str)
    p_init.add_argument(
        "--profile",
        default="generic",
        type=str,
        help="Registered profile ID (default: generic).",
    )

    p_status = kvcs_sub.add_parser("status", help="Show repository metadata, HEAD, and scopes.")
    p_status.add_argument("--db", required=True, type=Path)

    p_commit = kvcs_sub.add_parser("commit-ops", help="Stage and commit a JSON list of GraphOps.")
    p_commit.add_argument("--db", required=True, type=Path)
    p_commit.add_argument("--ops", required=True, type=Path, help="JSON file of GraphOp objects.")
    p_commit.add_argument("--ordinal", required=True, type=int)
    p_commit.add_argument("--message", "-m", required=True, type=str)
    p_commit.add_argument("--scope", default="scope:main", type=str)
    p_commit.add_argument("--stage", default="stage1", choices=[str(s) for s in CommitStage])
    p_commit.add_argument("--chapter-boundary", action="store_true", default=False)

    p_retract = kvcs_sub.add_parser(
        "retract-document", help="Tombstone one document version without deleting the ledger."
    )
    p_retract.add_argument("--db", required=True, type=Path)
    p_retract.add_argument("--doc-id", required=True, type=str)
    p_retract.add_argument("--version", required=True, type=str)
    p_retract.add_argument("--reason", required=True, type=str)
    p_retract.add_argument("--content-removed", action="store_true", default=False)
    p_retract.add_argument("--ordinal", required=True, type=int)
    p_retract.add_argument("--message", "-m", required=True, type=str)

    p_supersede = kvcs_sub.add_parser(
        "supersede-document", help="Record an explicit supersession edge between two versions."
    )
    p_supersede.add_argument("--db", required=True, type=Path)
    p_supersede.add_argument("--doc-id", required=True, type=str)
    p_supersede.add_argument("--from-version", required=True, type=str)
    p_supersede.add_argument("--to-version", required=True, type=str)
    p_supersede.add_argument("--reason", required=True, type=str)
    p_supersede.add_argument("--effective-from", default=None, type=str)
    p_supersede.add_argument("--ordinal", required=True, type=int)
    p_supersede.add_argument("--message", "-m", required=True, type=str)

    p_resume = kvcs_sub.add_parser("resume", help="Emit compact Stage-1 context slice.")
    p_resume.add_argument("--db", required=True, type=Path)
    p_resume.add_argument("--scope", default="scope:main", type=str)
    p_resume.add_argument("--max-rev", default=None, type=int)

    p_log = kvcs_sub.add_parser("log", help="List commits filtered by horizon/scope.")
    p_log.add_argument("--db", required=True, type=Path)
    p_log.add_argument("--max-rev", default=None, type=int)
    p_log.add_argument("--scope", default=None, type=str)

    p_diff = kvcs_sub.add_parser("diff", help="Compute semantic GraphDiff across revs or scopes.")
    p_diff.add_argument("--db", required=True, type=Path)
    p_diff.add_argument("a", type=str)
    p_diff.add_argument("b", type=str)
    p_diff.add_argument("--mode", choices=["rev", "scope"], default="rev")
    p_diff.add_argument("--max-rev", default=None, type=int)

    p_checkout = kvcs_sub.add_parser("checkout", help="Project non-destructive state at horizon.")
    p_checkout.add_argument("--db", required=True, type=Path)
    p_checkout.add_argument("--rev", default="refs/heads/main", type=str)
    p_checkout.add_argument("--max-rev", default=None, type=int)
    p_checkout.add_argument("--as-of", default=None, type=str)

    p_grep = kvcs_sub.add_parser("grep", help="Horizon-locked lexical search.")
    p_grep.add_argument("--db", required=True, type=Path)
    p_grep.add_argument("query", type=str)
    p_grep.add_argument("--max-rev", required=True, type=int)
    p_grep.add_argument("--scope", default=None, type=str)
    p_grep.add_argument("--tier", default="normal", choices=[str(t) for t in BudgetTier])

    p_blame = kvcs_sub.add_parser("blame", help="Trace provenance and TMS impact of an object.")
    p_blame.add_argument("--db", required=True, type=Path)
    p_blame.add_argument("object_id", type=str)
    p_blame.add_argument("--max-rev", required=True, type=int)

    p_cit = kvcs_sub.add_parser("citations", help="Traverse versioned citation edges.")
    p_cit.add_argument("--db", required=True, type=Path)
    p_cit.add_argument("--seed", required=True, type=str)
    p_cit.add_argument("--seed-version", default=None, type=str)
    p_cit.add_argument("--direction", choices=["incoming", "outgoing"], default="incoming")
    p_cit.add_argument("--predicate", default="CITES", type=str)
    p_cit.add_argument("--depth", default=3, type=int)
    p_cit.add_argument("--as-of", default=None, type=str)
    p_cit.add_argument("--max-rev", default=None, type=int)
    p_cit.add_argument("--include-retracted", action="store_true", default=False)
    p_cit.add_argument("--include-retracted-assertions", action="store_true", default=False)

    p_doc = kvcs_sub.add_parser("doctor", help="Run 0-LLM structural, TMS, and spoiler audit.")
    p_doc.add_argument("--db", required=True, type=Path)

    p_explain = kvcs_sub.add_parser(
        "explain",
        help="Explain why an assertion or document is visible, active, or suppressed.",
    )
    p_explain.add_argument("--db", required=True, type=Path)
    explain_target = p_explain.add_mutually_exclusive_group(required=True)
    explain_target.add_argument("--assertion-id", default=None, type=str)
    explain_target.add_argument("--doc-id", default=None, type=str)
    p_explain.add_argument("--version", default=None, type=str)
    p_explain.add_argument("--rev", default="refs/heads/main", type=str)
    p_explain.add_argument("--max-rev", default=None, type=int)
    p_explain.add_argument("--max-char-end", default=None, type=int)
    p_explain.add_argument("--as-of", default=None, type=str)
    p_explain.add_argument("--scope", default=None, type=str)

    p_exp = kvcs_sub.add_parser("export", help="Export projected state from KVCS.")
    p_exp.add_argument("--db", required=True, type=Path)
    p_exp.add_argument("--out", required=True, type=Path)
    p_exp.add_argument("--format", choices=["state", "graphpack"], default="state")
    p_exp.add_argument("--publication", action="store_true", default=False)
    p_exp.add_argument("--max-rev", default=None, type=int)
    p_exp.add_argument("--as-of", default=None, type=str)

    return kvcs_parser


def handle_kvcs_args(args: argparse.Namespace) -> int:
    """Execute parsed ``kvcs`` CLI arguments and emit deterministic JSON to stdout."""
    cmd = args.kvcs_command
    if cmd == "init":
        with KvcsRepository.init(
            args.db,
            work_id=args.work_id,
            edition_key=args.edition_key,
            body_winnow_fingerprint=args.fingerprint,
            profile=get_profile(args.profile),
        ) as repo:
            out = {
                "ok": True,
                "meta": repo.meta(),
                "head": repo.head_commit().to_dict(),
            }
        sys.stdout.write(json.dumps(out, indent=2, sort_keys=True) + "\n")
        return 0

    with KvcsRepository.open(args.db) as repo:
        if cmd == "status":
            out = {
                "ok": True,
                "meta": repo.meta(),
                "head": repo.head_commit().to_dict(),
                "scopes": repo.list_scopes(),
                "refs": repo.list_refs(),
            }
        elif cmd == "commit-ops":
            ops_data = json.loads(args.ops.read_text(encoding="utf-8"))
            staged = repo.stage_ops(ops_data)
            if not staged.ok:
                sys.stdout.write(
                    json.dumps({"ok": False, "staging": staged.to_dict()}, indent=2) + "\n"
                )
                return 2
            rec = repo.commit(
                message=args.message,
                reveal_ordinal=args.ordinal,
                stage=CommitStage(args.stage),
                primary_scope_id=args.scope,
                chapter_boundary=args.chapter_boundary,
            )
            out = {"ok": True, "commit": rec.to_dict()}
        elif cmd == "retract-document":
            version_key = document_version_key(args.doc_id, args.version)
            staged = repo.stage_ops(
                [
                    GraphOp(
                        op_kind=OpKind.RETRACT_DOCUMENT,
                        scope_id="scope:main",
                        target_id=version_key,
                        payload={
                            "doc_id": args.doc_id,
                            "version": args.version,
                            "reason": args.reason,
                            "content_removed": args.content_removed,
                        },
                    )
                ]
            )
            if not staged.ok:
                sys.stdout.write(
                    json.dumps({"ok": False, "staging": staged.to_dict()}, indent=2) + "\n"
                )
                return 2
            rec = repo.commit(message=args.message, reveal_ordinal=args.ordinal)
            out = {"ok": True, "commit": rec.to_dict()}
        elif cmd == "supersede-document":
            staged = repo.stage_ops(
                [
                    GraphOp(
                        op_kind=OpKind.SUPERSEDE_DOCUMENT,
                        scope_id="scope:main",
                        target_id=document_version_key(args.doc_id, args.from_version),
                        payload={
                            "doc_id": args.doc_id,
                            "from_version": args.from_version,
                            "to_version": args.to_version,
                            "reason": args.reason,
                            "effective_from": args.effective_from,
                        },
                    )
                ]
            )
            if not staged.ok:
                sys.stdout.write(
                    json.dumps({"ok": False, "staging": staged.to_dict()}, indent=2) + "\n"
                )
                return 2
            rec = repo.commit(message=args.message, reveal_ordinal=args.ordinal)
            out = {"ok": True, "commit": rec.to_dict()}
        elif cmd == "resume":
            out = build_resume_compact(repo, scope_id=args.scope, max_reveal_ordinal=args.max_rev)
        elif cmd == "log":
            out = {
                "ok": True,
                "commits": [
                    c.to_dict()
                    for c in repo.list_commits(max_reveal_ordinal=args.max_rev, scope_id=args.scope)
                ],
            }
        elif cmd == "diff":
            if args.mode == "scope":
                sa = project_state(repo, scope_filter=args.a, max_reveal_ordinal=args.max_rev)
                sb = project_state(repo, scope_filter=args.b, max_reveal_ordinal=args.max_rev)
            else:
                sa = project_state(repo, rev=args.a, max_reveal_ordinal=args.max_rev)
                sb = project_state(repo, rev=args.b, max_reveal_ordinal=args.max_rev)
            out = {"ok": True, "diff": diff_states(sa, sb).to_dict()}
        elif cmd == "checkout":
            st = project_state(
                repo,
                rev=args.rev,
                max_reveal_ordinal=args.max_rev,
                as_of=args.as_of,
            )
            out = {
                "ok": True,
                "state_hash": st.state_hash(),
                "state": st.to_canonical_dict(),
            }
        elif cmd == "grep":
            sess = KvcsToolSession(
                repo, max_reveal_ordinal=args.max_rev, tier=BudgetTier(args.tier)
            )
            out = sess.kvcs_grep(args.query, scope_id=args.scope)
        elif cmd == "blame":
            sess = KvcsToolSession(repo, max_reveal_ordinal=args.max_rev)
            out = sess.kvcs_blame(args.object_id)
        elif cmd == "citations":
            out = citation_closure(
                repo,
                seed=args.seed,
                seed_version=args.seed_version,
                direction=args.direction,
                predicate=args.predicate,
                max_depth=args.depth,
                as_of=args.as_of,
                max_reveal_ordinal=args.max_rev,
                include_retracted=args.include_retracted,
                include_retracted_assertions=args.include_retracted_assertions,
            )
        elif cmd == "doctor":
            rep = run_doctor(repo)
            sys.stdout.write(json.dumps(rep.to_dict(), indent=2, sort_keys=True) + "\n")
            return 0 if rep.ok else 2
        elif cmd == "explain":
            out = explain_visibility(
                repo,
                assertion_id=args.assertion_id,
                doc_id=args.doc_id,
                version=args.version,
                rev=args.rev,
                max_reveal_ordinal=args.max_rev,
                max_char_end=args.max_char_end,
                as_of=args.as_of,
                scope_filter=args.scope,
            ).to_dict()
        elif cmd == "export":
            if args.format == "graphpack":
                from kvcs_core.exporters.graphpack import export_graphpack_v1

                pack = export_graphpack_v1(
                    repo,
                    publication=args.publication,
                    max_reveal_ordinal=args.max_rev,
                    as_of=args.as_of,
                )
            else:
                pack = export_state(
                    repo,
                    publication=args.publication,
                    max_reveal_ordinal=args.max_rev,
                    as_of=args.as_of,
                )
            args.out.parent.mkdir(parents=True, exist_ok=True)
            args.out.write_text(json.dumps(pack, indent=2, ensure_ascii=False), encoding="utf-8")
            out = {"ok": True, "out": str(args.out), "state_hash": pack["state_hash"]}
        else:
            return 1

    sys.stdout.write(json.dumps(out, indent=2, sort_keys=True, ensure_ascii=False) + "\n")
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    """Standalone entry point for ``python -m kvcs_core``."""
    parser = argparse.ArgumentParser(prog="kvcs")
    subparsers = parser.add_subparsers(dest="command", required=True)
    register_kvcs_subparser(subparsers)
    args = list(argv) if argv is not None else sys.argv[1:]
    if args and args[0] == "kvcs":
        args = args[1:]
    parsed = parser.parse_args(["kvcs", *args])
    return handle_kvcs_args(parsed)
