// SPDX-License-Identifier: Apache-2.0
//! Unit/integration tests for full 18-op Sans-I/O Rust kernel, TMS, Ingest, QCCE, Doctor, and Explain.

use kvcs_kernel::engine::LedgerEngine;
use kvcs_kernel::ingest::{chunk_text, span_for_substring};
use kvcs_kernel::types::{
    KernelCommit, KernelJustificationRef, KernelOp, compute_manifest_hash, make_mention_id,
    sha256_hex,
};
use serde_json::{Map, Value, json};

fn make_span(doc_id: &str, block_id: &str, quote: &str) -> Map<String, Value> {
    let end = quote.chars().count() as u64;
    let mut m = Map::new();
    m.insert("doc_id".to_owned(), Value::String(doc_id.to_owned()));
    m.insert("block_id".to_owned(), Value::String(block_id.to_owned()));
    m.insert("char_start".to_owned(), Value::from(0));
    m.insert("char_end".to_owned(), Value::from(end));
    m.insert(
        "quote_sha256".to_owned(),
        Value::String(sha256_hex(quote.as_bytes())),
    );
    m.insert("quote".to_owned(), Value::String(quote.to_owned()));
    m
}

fn obj_map(v: Value) -> Map<String, Value> {
    v.as_object().cloned().unwrap()
}

fn commit_with_hash(
    repo_id: &str,
    cid: &str,
    parents: Vec<String>,
    ord: u64,
    ops: Vec<KernelOp>,
) -> KernelCommit {
    let mhash = compute_manifest_hash(
        repo_id,
        "main",
        "scope:main",
        ord,
        Some(100),
        "stage1",
        &parents,
        &ops,
    )
    .unwrap();
    KernelCommit {
        commit_id: cid.to_owned(),
        parent_ids: parents,
        reveal_ordinal: ord,
        reveal_char_end: Some(100),
        branch_name: "main".to_owned(),
        primary_scope_id: "scope:main".to_owned(),
        stage: "stage1".to_owned(),
        manifest_hash: Some(mhash),
        ops,
    }
}

#[test]
fn ingest_chunk_text_and_span_for_substring_handle_unicode_scalars() {
    let text = "Alpha \u{00e9}\u{1f30d}.\n\nSecond paragraph \u{4e2d}\u{6587} here.";
    let chunks = chunk_text("doc:1", text, "blk", 16, 4, true, true).unwrap();
    assert_eq!(chunks.len(), 3);
    assert_eq!(chunks[0].block_id, "blk:0");
    assert_eq!(chunks[0].char_start, 0);
    assert_eq!(chunks[0].char_end, 9);
    let q0 = chunks[0].text.as_deref().unwrap();
    assert_eq!(chunks[0].quote_sha256, sha256_hex(q0.as_bytes()));

    let (cs, ce, digest) =
        span_for_substring("doc:1", "blk:1", text, "\u{4e2d}\u{6587}", 0).unwrap();
    assert_eq!(ce - cs, 2);
    assert_eq!(digest, sha256_hex("\u{4e2d}\u{6587}".as_bytes()));
}

#[test]
fn full_18_ops_tms_qcce_doctor_explain_roundtrip() {
    let mut engine = LedgerEngine::new(
        "repo:1".to_owned(),
        "doc:1".to_owned(),
        Some("Main Scope".to_owned()),
        false,
    );
    let sp = make_span("doc:1", "blk:1", "hello world");
    let mid = make_mention_id("doc:1", "blk:1", 0, 11).unwrap();

    let c0 = commit_with_hash("repo:1", "c0", vec![], 0, vec![]);
    engine
        .insert_commit(c0, Some("refs/heads/main".to_owned()), vec![])
        .unwrap();

    let ops1 = vec![
        KernelOp {
            op_id: "op:doc".to_owned(),
            op_kind: "REGISTER_DOCUMENT".to_owned(),
            scope_id: "scope:main".to_owned(),
            target_id: "doc:1".to_owned(),
            op_order: 0,
            payload: obj_map(json!({
                "doc_id": "doc:1",
                "version": "v1",
                "effective_from": "2025-01-01",
                "effective_to": "2026-01-01",
                "authority": "published",
            })),
            evidence: sp.clone(),
            premise_refs: vec![],
        },
        KernelOp {
            op_id: "op:scope".to_owned(),
            op_kind: "OPEN_SCOPE".to_owned(),
            scope_id: "scope:theory".to_owned(),
            target_id: "scope:theory".to_owned(),
            op_order: 1,
            payload: obj_map(json!({
                "scope_kind": "hypothesis",
                "parent_scope_id": "scope:main",
                "title": "Theory",
                "lifecycle": "active",
            })),
            evidence: sp.clone(),
            premise_refs: vec![],
        },
        KernelOp {
            op_id: "op:e1".to_owned(),
            op_kind: "ADD_ENTITY".to_owned(),
            scope_id: "scope:main".to_owned(),
            target_id: "ent:1".to_owned(),
            op_order: 2,
            payload: obj_map(json!({"entity_id": "ent:1", "entity_type": "PERSON"})),
            evidence: sp.clone(),
            premise_refs: vec![],
        },
        KernelOp {
            op_id: "op:e2".to_owned(),
            op_kind: "ADD_ENTITY".to_owned(),
            scope_id: "scope:main".to_owned(),
            target_id: "ent:2".to_owned(),
            op_order: 3,
            payload: obj_map(json!({"entity_id": "ent:2", "entity_type": "LOCATION"})),
            evidence: sp.clone(),
            premise_refs: vec![],
        },
        KernelOp {
            op_id: "op:n1".to_owned(),
            op_kind: "ADD_NAME".to_owned(),
            scope_id: "scope:main".to_owned(),
            target_id: "name:1".to_owned(),
            op_order: 4,
            payload: obj_map(json!({
                "name_id": "name:1",
                "entity_id": "ent:1",
                "display_text": "Alice",
                "name_kind": "canonical",
            })),
            evidence: sp.clone(),
            premise_refs: vec![],
        },
        KernelOp {
            op_id: "op:m1".to_owned(),
            op_kind: "ADD_MENTION".to_owned(),
            scope_id: "scope:main".to_owned(),
            target_id: mid.clone(),
            op_order: 5,
            payload: obj_map(json!({
                "mention_id": mid,
                "source_span": Value::Object(sp.clone()),
                "surface": "Alice",
                "mention_kind": "name",
                "entity_id": "ent:1",
            })),
            evidence: sp.clone(),
            premise_refs: vec![],
        },
        KernelOp {
            op_id: "op:a1".to_owned(),
            op_kind: "ADD_ASSERTION".to_owned(),
            scope_id: "scope:main".to_owned(),
            target_id: "ast:1".to_owned(),
            op_order: 6,
            payload: obj_map(json!({
                "assertion_id": "ast:1",
                "subject_id": "ent:1",
                "predicate": "VISITED",
                "object_ref": "ent:2",
                "epistemic_status": "OBSERVED",
                "effective_from": "2025-01-01",
                "effective_to": "2026-01-01",
            })),
            evidence: sp.clone(),
            premise_refs: vec![],
        },
        KernelOp {
            op_id: "op:a2".to_owned(),
            op_kind: "ADD_ASSERTION".to_owned(),
            scope_id: "scope:main".to_owned(),
            target_id: "ast:2".to_owned(),
            op_order: 7,
            payload: obj_map(json!({
                "assertion_id": "ast:2",
                "subject_id": "ent:1",
                "predicate": "STAYED_AT",
                "object_ref": "ent:2",
                "epistemic_status": "INFERRED",
            })),
            evidence: sp.clone(),
            premise_refs: vec![KernelJustificationRef {
                premise_kind: "assertion".to_owned(),
                premise_id: "ast:1".to_owned(),
                relation: "depends_on".to_owned(),
            }],
        },
    ];
    let c1 = commit_with_hash("repo:1", "c1", vec!["c0".to_owned()], 1, ops1);
    engine
        .insert_commit(c1, Some("refs/heads/main".to_owned()), vec![])
        .unwrap();

    // Compile IR + closure before retraction
    let ir = engine
        .qcce_compile_ir(
            "Did Alice VISITED on 2025-06-01?",
            "refs/heads/main",
            None,
            None,
            None,
            2,
            "as_of",
            None,
            None,
            &[],
        )
        .unwrap();
    assert_eq!(ir.seed_entities, vec!["ent:1".to_owned()]);
    assert_eq!(ir.predicates, vec!["VISITED".to_owned()]);
    assert_eq!(ir.as_of.as_deref(), Some("2025-06-01"));

    let bundle = engine
        .qcce_build_closure(&ir, "refs/heads/main", 20, true)
        .unwrap();
    assert_eq!(bundle.items.len(), 1);
    assert_eq!(bundle.items[0].assertion_id, "ast:1");

    // Now contradict ast:1 -> ast:2 invalidated via TMS, doctor + explain verify cleanly
    let ops2 = vec![KernelOp {
        op_id: "op:tr1".to_owned(),
        op_kind: "TRANSITION_ASSERTION".to_owned(),
        scope_id: "scope:main".to_owned(),
        target_id: "ast:1".to_owned(),
        op_order: 0,
        payload: obj_map(json!({
            "assertion_id": "ast:1",
            "to_status": "CONTRADICTED",
            "reason": "Alibi failed",
        })),
        evidence: sp,
        premise_refs: vec![],
    }];
    let c2 = commit_with_hash("repo:1", "c2", vec!["c1".to_owned()], 2, ops2);
    engine
        .insert_commit(c2, Some("refs/heads/main".to_owned()), vec![])
        .unwrap();

    let impact = engine
        .tms_impact(
            "assertion",
            "ast:1",
            None,
            Some("refs/heads/main"),
            None,
            &["depends_on".to_owned()],
            "tiered",
        )
        .unwrap();
    assert_eq!(impact.invalidated_assertion_ids, vec!["ast:2".to_owned()]);

    let exp = engine
        .explain_visibility(
            Some("ast:2"),
            None,
            None,
            "refs/heads/main",
            None,
            None,
            None,
            None,
        )
        .unwrap();
    assert!(exp.visible);
    assert!(!exp.active);
    assert_eq!(exp.tms_tier.as_deref(), Some("INVALIDATED"));

    let doc = engine.run_doctor(true, true, 0, 64, None, None);
    assert!(doc.ok, "doctor violations: {:?}", doc.violations);
    assert_eq!(doc.checked_commits, 3);

    // Verify streaming SHA-256 hash matches canonical_json_hash exact bytes,
    // and warm Arc cache returns distinct rev labels without cloning state.
    let p_main = engine
        .project("refs/heads/main", None, None, None, None, true)
        .unwrap();
    let p_alias = engine
        .project("main", None, None, None, None, true)
        .unwrap();
    assert!(std::sync::Arc::ptr_eq(&p_main, &p_alias));
    let mut canonical_val = json!({
        "applied_commit_ids": p_main.applied_commit_ids,
        "as_of": p_main.as_of,
        "assertion_transitions": p_main.assertion_transitions,
        "assertions": p_main.assertions,
        "document_retractions": p_main.document_retractions,
        "document_supersessions": p_main.document_supersessions,
        "document_version_index": p_main.document_version_index,
        "document_versions": p_main.document_versions,
        "documents": p_main.documents,
        "entities": p_main.entities,
        "entity_names": p_main.entity_names,
        "entity_states": p_main.entity_states,
        "identity_clusters": p_main.identity_clusters,
        "identity_links": p_main.identity_links,
        "mention_bindings": p_main.mention_bindings,
        "mentions": p_main.mentions,
        "scope_citations": p_main.scope_citations,
        "scopes": p_main.scopes,
        "superseded_ops": p_main.superseded_ops,
    });
    let (_, expected_hash) = kvcs_kernel::types::canonical_json_hash(&mut canonical_val).unwrap();
    assert_eq!(p_main.state_hash, expected_hash);
}
