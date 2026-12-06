// SPDX-License-Identifier: Apache-2.0
//! Zero-LLM deterministic visibility diagnostics (`explain_visibility`) in Rust.

use std::collections::{BTreeSet, HashMap};

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::projector::{
    FullProjectedState, ancestor_order, evidence_char_end, evidence_is_visible, project_commits,
};
use crate::tms::{IndexedJustificationEdge, compute_tms_impact};
use crate::types::{
    KernelCommit, KernelOp, authority_rank, document_version_key, is_terminal_epistemic_status,
};

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct VisibilityReasonSpec {
    pub code: String,
    pub detail: String,
    pub blocking: bool,
    pub commit_id: Option<String>,
    pub op_id: Option<String>,
    pub reveal_ordinal: Option<u64>,
    pub reveal_char_end: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct VisibilityExplanationSpec {
    pub target_kind: String,
    pub target_id: String,
    pub rev: String,
    pub resolved_commit_id: String,
    pub visible: bool,
    pub active: bool,
    pub selected: bool,
    pub reasons: Vec<VisibilityReasonSpec>,
    pub effective_from: Option<String>,
    pub effective_to: Option<String>,
    pub epistemic_status: Option<String>,
    pub selected_version_key: Option<String>,
    pub tms_tier: Option<String>,
    pub tms_causes: Vec<Value>,
    pub needs_review: bool,
}

#[derive(Clone)]
struct CandidateOp {
    op_id: String,
    commit_id: String,
    reveal_ordinal: u64,
    char_end: u64,
    scope_id: String,
    source_op_id: Option<String>,
    source_reveal_ordinal: Option<u64>,
    source_in_lineage: bool,
}

fn collect_superseded_ops(
    chain: &[&KernelCommit],
    max_reveal_ordinal: Option<u64>,
    max_char_end: Option<u64>,
) -> HashMap<String, (String, u64)> {
    let horizon_ord = max_reveal_ordinal
        .unwrap_or_else(|| chain.iter().map(|c| c.reveal_ordinal).max().unwrap_or(0));
    let mut superseded = HashMap::new();
    for c in chain {
        if max_reveal_ordinal.is_some_and(|m| c.reveal_ordinal > m) {
            continue;
        }
        for op in &c.ops {
            if op.op_kind == "CORRECT_COMMIT"
                && evidence_is_visible(horizon_ord, max_char_end, c.reveal_ordinal, &op.evidence)
                && let Some(sup_id) = op.payload.get("superseded_op_id").and_then(Value::as_str)
                && !sup_id.is_empty()
            {
                superseded.insert(sup_id.to_owned(), (c.commit_id.clone(), c.reveal_ordinal));
            }
        }
    }
    superseded
}

fn diagnose_missing_candidates(
    candidates: &[CandidateOp],
    target_label: &str,
    resolved_commit_id: &str,
    max_reveal_ordinal: Option<u64>,
    max_char_end: Option<u64>,
    scope_filter: Option<&str>,
    superseded_ops: &HashMap<String, (String, u64)>,
) -> Vec<VisibilityReasonSpec> {
    if candidates.is_empty() {
        return vec![VisibilityReasonSpec {
            code: "NOT_FOUND_IN_LINEAGE".to_owned(),
            detail: format!(
                "{target_label} has no operations in the ancestor lineage of commit '{resolved_commit_id}'."
            ),
            blocking: true,
            commit_id: Some(resolved_commit_id.to_owned()),
            op_id: None,
            reveal_ordinal: None,
            reveal_char_end: None,
        }];
    }

    let after_ord: Vec<&CandidateOp> = candidates
        .iter()
        .filter(|c| max_reveal_ordinal.is_none_or(|m| c.reveal_ordinal <= m))
        .collect();
    if after_ord.is_empty() {
        let earliest = &candidates[0];
        return vec![VisibilityReasonSpec {
            code: "POST_HORIZON_ORDINAL".to_owned(),
            detail: format!(
                "{target_label} was introduced at reveal_ordinal {}, which exceeds max_reveal_ordinal {}.",
                earliest.reveal_ordinal,
                max_reveal_ordinal.unwrap_or(0)
            ),
            blocking: true,
            commit_id: Some(earliest.commit_id.clone()),
            op_id: Some(earliest.op_id.clone()),
            reveal_ordinal: Some(earliest.reveal_ordinal),
            reveal_char_end: None,
        }];
    }

    let after_char: Vec<&CandidateOp> = after_ord
        .into_iter()
        .filter(|c| max_char_end.is_none_or(|m| c.char_end <= m))
        .collect();
    if after_char.is_empty() {
        // Re-scan first after_ord since moved; cheaper than cloning full vec earlier
        let earliest = candidates
            .iter()
            .find(|c| max_reveal_ordinal.is_none_or(|m| c.reveal_ordinal <= m))
            .unwrap();
        return vec![VisibilityReasonSpec {
            code: "POST_HORIZON_CHAR_END".to_owned(),
            detail: format!(
                "{target_label} has evidence char_end {}, which exceeds max_char_end {}.",
                earliest.char_end,
                max_char_end.unwrap_or(0)
            ),
            blocking: true,
            commit_id: Some(earliest.commit_id.clone()),
            op_id: Some(earliest.op_id.clone()),
            reveal_ordinal: Some(earliest.reveal_ordinal),
            reveal_char_end: Some(earliest.char_end),
        }];
    }

    let after_scope: Vec<&CandidateOp> = after_char
        .into_iter()
        .filter(|c| scope_filter.is_none_or(|sf| c.scope_id == sf))
        .collect();
    if after_scope.is_empty() {
        let earliest = candidates
            .iter()
            .find(|c| {
                max_reveal_ordinal.is_none_or(|m| c.reveal_ordinal <= m)
                    && max_char_end.is_none_or(|m| c.char_end <= m)
            })
            .unwrap();
        return vec![VisibilityReasonSpec {
            code: "OUTSIDE_SCOPE".to_owned(),
            detail: format!(
                "{target_label} belongs to scope '{}', outside requested scope '{}'.",
                earliest.scope_id,
                scope_filter.unwrap_or("")
            ),
            blocking: true,
            commit_id: Some(earliest.commit_id.clone()),
            op_id: Some(earliest.op_id.clone()),
            reveal_ordinal: Some(earliest.reveal_ordinal),
            reveal_char_end: None,
        }];
    }

    let after_sup: Vec<&CandidateOp> = after_scope
        .into_iter()
        .filter(|c| !superseded_ops.contains_key(&c.op_id))
        .collect();
    if after_sup.is_empty() {
        let earliest = candidates
            .iter()
            .find(|c| {
                max_reveal_ordinal.is_none_or(|m| c.reveal_ordinal <= m)
                    && max_char_end.is_none_or(|m| c.char_end <= m)
                    && scope_filter.is_none_or(|sf| c.scope_id == sf)
            })
            .unwrap();
        let (sup_cid, sup_ord) = &superseded_ops[&earliest.op_id];
        return vec![VisibilityReasonSpec {
            code: "SUPERSEDED_OP".to_owned(),
            detail: format!(
                "{target_label} operation '{}' was superseded by CORRECT_COMMIT in commit '{}'.",
                earliest.op_id, sup_cid
            ),
            blocking: true,
            commit_id: Some(sup_cid.clone()),
            op_id: Some(earliest.op_id.clone()),
            reveal_ordinal: Some(*sup_ord),
            reveal_char_end: None,
        }];
    }

    for cand in after_sup {
        if let Some(ref src_op_id) = cand.source_op_id {
            if let (Some(max_ord), Some(src_ord)) = (max_reveal_ordinal, cand.source_reveal_ordinal)
                && src_ord > max_ord
            {
                return vec![VisibilityReasonSpec {
                    code: "POST_HORIZON_ORDINAL".to_owned(),
                    detail: format!(
                        "{target_label} cherry-pick source '{src_op_id}' has reveal_ordinal {src_ord}, exceeding max_reveal_ordinal {max_ord}."
                    ),
                    blocking: true,
                    commit_id: Some(cand.commit_id.clone()),
                    op_id: Some(src_op_id.clone()),
                    reveal_ordinal: Some(src_ord),
                    reveal_char_end: None,
                }];
            }
            if !cand.source_in_lineage {
                return vec![VisibilityReasonSpec {
                    code: "NOT_FOUND_IN_LINEAGE".to_owned(),
                    detail: format!(
                        "{target_label} cherry-pick source '{src_op_id}' was not found in commit '{resolved_commit_id}' lineage."
                    ),
                    blocking: true,
                    commit_id: Some(cand.commit_id.clone()),
                    op_id: Some(src_op_id.clone()),
                    reveal_ordinal: None,
                    reveal_char_end: None,
                }];
            }
        }
    }

    vec![VisibilityReasonSpec {
        code: "NOT_FOUND_IN_LINEAGE".to_owned(),
        detail: format!("{target_label} was not materialized in projected state."),
        blocking: true,
        commit_id: Some(resolved_commit_id.to_owned()),
        op_id: None,
        reveal_ordinal: None,
        reveal_char_end: None,
    }]
}

/// Explain visibility, selection, valid-time, and TMS status for an assertion or document/version.
#[allow(clippy::too_many_arguments)]
pub fn explain_visibility(
    commits_by_id: &HashMap<&str, &KernelCommit>,
    cross_branch_lookup: Option<&HashMap<String, (u64, KernelOp)>>,
    justifications_by_premise: &HashMap<(String, String), Vec<IndexedJustificationEdge>>,
    assertion_id: Option<&str>,
    doc_id: Option<&str>,
    version: Option<&str>,
    rev_label: &str,
    resolved_tip_commit_id: &str,
    max_reveal_ordinal: Option<u64>,
    max_char_end: Option<u64>,
    as_of: Option<&str>,
    scope_filter: Option<&str>,
    main_scope_title: &str,
    default_branch_tip: Option<&str>,
) -> Result<VisibilityExplanationSpec, &'static str> {
    explain_visibility_with_state(
        commits_by_id,
        cross_branch_lookup,
        justifications_by_premise,
        assertion_id,
        doc_id,
        version,
        rev_label,
        resolved_tip_commit_id,
        max_reveal_ordinal,
        max_char_end,
        as_of,
        scope_filter,
        main_scope_title,
        default_branch_tip,
        None,
    )
}

/// Explain visibility using an optional caller-cached `FullProjectedState` to avoid re-projecting.
#[allow(clippy::too_many_arguments)]
pub fn explain_visibility_with_state(
    commits_by_id: &HashMap<&str, &KernelCommit>,
    cross_branch_lookup: Option<&HashMap<String, (u64, KernelOp)>>,
    justifications_by_premise: &HashMap<(String, String), Vec<IndexedJustificationEdge>>,
    assertion_id: Option<&str>,
    doc_id: Option<&str>,
    version: Option<&str>,
    rev_label: &str,
    resolved_tip_commit_id: &str,
    max_reveal_ordinal: Option<u64>,
    max_char_end: Option<u64>,
    as_of: Option<&str>,
    scope_filter: Option<&str>,
    main_scope_title: &str,
    default_branch_tip: Option<&str>,
    precomputed_state: Option<&FullProjectedState>,
) -> Result<VisibilityExplanationSpec, &'static str> {
    let owned_state;
    let state: &FullProjectedState = match precomputed_state {
        Some(s) => s,
        None => {
            owned_state = project_commits(
                commits_by_id,
                cross_branch_lookup,
                resolved_tip_commit_id,
                rev_label,
                main_scope_title,
                max_reveal_ordinal,
                max_char_end,
                as_of,
                scope_filter,
            )?;
            &owned_state
        }
    };

    if let Some(aid) = assertion_id {
        if let Some(asrt) = state.assertions.get(aid) {
            let eff_from = asrt
                .get("effective_from")
                .and_then(Value::as_str)
                .map(str::to_owned);
            let eff_to = asrt
                .get("effective_to")
                .and_then(Value::as_str)
                .map(str::to_owned);
            let ep_status = asrt
                .get("epistemic_status")
                .and_then(Value::as_str)
                .map(str::to_owned);
            let is_terminal = ep_status
                .as_deref()
                .is_some_and(is_terminal_epistemic_status);

            let mut reasons = Vec::new();
            if is_terminal {
                let mut trans_cid = asrt
                    .get("commit_id")
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned);
                let mut trans_ord = asrt.get("reveal_ordinal").and_then(Value::as_u64);
                let mut trans_op_id: Option<String> = None;
                for tr in state.assertion_transitions.iter().rev() {
                    if tr.get("assertion_id").and_then(Value::as_str) == Some(aid) {
                        if let Some(cid_s) = tr
                            .get("commit_id")
                            .and_then(Value::as_str)
                            .filter(|s| !s.is_empty())
                        {
                            trans_cid = Some(cid_s.to_owned());
                        }
                        if let Some(r_o) = tr.get("reveal_ordinal").and_then(Value::as_u64) {
                            trans_ord = Some(r_o);
                        }
                        trans_op_id = tr
                            .get("transition_id")
                            .and_then(Value::as_str)
                            .filter(|s| !s.is_empty())
                            .map(str::to_owned);
                        break;
                    }
                }
                reasons.push(VisibilityReasonSpec {
                    code: "TERMINAL_EPISTEMIC_STATUS".to_owned(),
                    detail: format!(
                        "Assertion '{aid}' has terminal epistemic status '{}'.",
                        ep_status.as_deref().unwrap_or("")
                    ),
                    blocking: true,
                    commit_id: trans_cid,
                    op_id: trans_op_id,
                    reveal_ordinal: trans_ord,
                    reveal_char_end: None,
                });
            }

            // Collect TMS causes across assertions, docs, superseded ops, refuted scopes
            let mut premises: Vec<(String, String)> = Vec::new();
            for (other_aid, other_asrt) in &state.assertions {
                if let Some(st) = other_asrt.get("epistemic_status").and_then(Value::as_str)
                    && is_terminal_epistemic_status(st)
                {
                    premises.push(("assertion".to_owned(), other_aid.clone()));
                }
            }
            for vk in state.document_retractions.keys() {
                premises.push(("document_version".to_owned(), vk.clone()));
            }
            for edge in &state.document_supersessions {
                if let Some(fk) = edge.get("from_version_key").and_then(Value::as_str)
                    && !fk.is_empty()
                {
                    premises.push(("document_version".to_owned(), fk.to_owned()));
                }
            }
            for ret in state.document_retractions.values() {
                if let Some(did) = ret.get("doc_id").and_then(Value::as_str)
                    && !did.is_empty()
                    && !state.documents.contains_key(did)
                {
                    premises.push(("document_version".to_owned(), did.to_owned()));
                }
            }
            for sup_op in state.superseded_ops.keys() {
                premises.push(("commit_op".to_owned(), sup_op.clone()));
            }
            for (sid, srec) in &state.scopes {
                if srec.get("status").and_then(Value::as_str) == Some("refuted") {
                    premises.push(("scope".to_owned(), sid.clone()));
                }
            }

            let mut tms_causes: Vec<Value> = Vec::new();
            let mut seen_causes: BTreeSet<(String, String, String)> = BTreeSet::new();
            for (pkind, pid) in premises {
                let impact = compute_tms_impact(
                    commits_by_id,
                    cross_branch_lookup,
                    justifications_by_premise,
                    &pkind,
                    &pid,
                    max_reveal_ordinal,
                    Some(resolved_tip_commit_id),
                    as_of,
                    &["depends_on".to_owned()],
                    "tiered",
                    main_scope_title,
                    default_branch_tip,
                )?;
                for item in impact.review_items {
                    if item.assertion_id != aid {
                        continue;
                    }
                    if seen_causes.insert((pkind.clone(), pid.clone(), item.severity.clone())) {
                        tms_causes.push(serde_json::json!({
                            "premise_kind": pkind,
                            "premise_id": pid,
                            "severity": item.severity,
                            "relations": item.relations,
                            "depth": item.depth,
                        }));
                    }
                }
            }

            let has_inv = tms_causes
                .iter()
                .any(|c| c.get("severity").and_then(Value::as_str) == Some("INVALIDATED"));
            let has_rev = tms_causes
                .iter()
                .any(|c| c.get("severity").and_then(Value::as_str) == Some("NEEDS_REVIEW"));
            let tms_tier = if has_inv {
                Some("INVALIDATED".to_owned())
            } else if has_rev {
                Some("NEEDS_REVIEW".to_owned())
            } else {
                None
            };

            for cause in &tms_causes {
                let sev = cause.get("severity").and_then(Value::as_str).unwrap_or("");
                let pk = cause
                    .get("premise_kind")
                    .and_then(Value::as_str)
                    .unwrap_or("");
                let pid = cause
                    .get("premise_id")
                    .and_then(Value::as_str)
                    .unwrap_or("");
                let rels: Vec<&str> = cause
                    .get("relations")
                    .and_then(Value::as_array)
                    .map(|arr| arr.iter().filter_map(Value::as_str).collect())
                    .unwrap_or_default();
                let rel_desc = if rels.is_empty() {
                    "justification".to_owned()
                } else {
                    rels.join(" -> ")
                };
                if sev == "INVALIDATED" {
                    reasons.push(VisibilityReasonSpec {
                        code: "TMS_INVALIDATED".to_owned(),
                        detail: format!(
                            "Assertion '{aid}' is invalidated by {pk} '{pid}' via {rel_desc}."
                        ),
                        blocking: true,
                        commit_id: None,
                        op_id: None,
                        reveal_ordinal: None,
                        reveal_char_end: None,
                    });
                } else if sev == "NEEDS_REVIEW" {
                    reasons.push(VisibilityReasonSpec {
                        code: "TMS_NEEDS_REVIEW".to_owned(),
                        detail: format!(
                            "Assertion '{aid}' requires review due to {pk} '{pid}' via {rel_desc}."
                        ),
                        blocking: false,
                        commit_id: None,
                        op_id: None,
                        reveal_ordinal: None,
                        reveal_char_end: None,
                    });
                }
            }

            let active = !is_terminal && tms_tier.as_deref() != Some("INVALIDATED");
            if reasons.is_empty() {
                reasons.push(VisibilityReasonSpec {
                    code: "VISIBLE".to_owned(),
                    detail: format!("Assertion '{aid}' is visible and active."),
                    blocking: false,
                    commit_id: None,
                    op_id: None,
                    reveal_ordinal: None,
                    reveal_char_end: None,
                });
            }
            return Ok(VisibilityExplanationSpec {
                target_kind: "assertion".to_owned(),
                target_id: aid.to_owned(),
                rev: rev_label.to_owned(),
                resolved_commit_id: resolved_tip_commit_id.to_owned(),
                visible: true,
                active,
                selected: active,
                reasons,
                effective_from: eff_from,
                effective_to: eff_to,
                epistemic_status: ep_status,
                selected_version_key: None,
                tms_tier,
                tms_causes,
                needs_review: active && has_rev,
            });
        }

        // Not visible in state; check valid_time first.
        if let Some(date_str) = as_of {
            let no_as_of = project_commits(
                commits_by_id,
                cross_branch_lookup,
                resolved_tip_commit_id,
                rev_label,
                main_scope_title,
                max_reveal_ordinal,
                max_char_end,
                None,
                scope_filter,
            )?;
            if let Some(asrt) = no_as_of.assertions.get(aid) {
                let eff_from = asrt
                    .get("effective_from")
                    .and_then(Value::as_str)
                    .map(str::to_owned);
                let eff_to = asrt
                    .get("effective_to")
                    .and_then(Value::as_str)
                    .map(str::to_owned);
                let ep_status = asrt
                    .get("epistemic_status")
                    .and_then(Value::as_str)
                    .map(str::to_owned);
                return Ok(VisibilityExplanationSpec {
                    target_kind: "assertion".to_owned(),
                    target_id: aid.to_owned(),
                    rev: rev_label.to_owned(),
                    resolved_commit_id: resolved_tip_commit_id.to_owned(),
                    visible: false,
                    active: false,
                    selected: false,
                    reasons: vec![VisibilityReasonSpec {
                        code: "VALID_TIME_MISMATCH".to_owned(),
                        detail: format!(
                            "Assertion '{aid}' has valid-time window [{:?}, {:?}), outside query as_of '{date_str}'.",
                            eff_from, eff_to
                        ),
                        blocking: true,
                        commit_id: None,
                        op_id: None,
                        reveal_ordinal: None,
                        reveal_char_end: None,
                    }],
                    effective_from: eff_from,
                    effective_to: eff_to,
                    epistemic_status: ep_status,
                    selected_version_key: None,
                    tms_tier: None,
                    tms_causes: Vec::new(),
                    needs_review: false,
                });
            }
        }

        // Collect candidates for assertion_id along lineage.
        let chain = ancestor_order(commits_by_id, resolved_tip_commit_id)?;
        let mut candidates = Vec::new();
        let cherry_parts = aid.split_once('@');
        let all_ops_in_lineage: HashMap<&str, (&KernelCommit, &KernelOp)> = chain
            .iter()
            .flat_map(|c| c.ops.iter().map(move |op| (op.op_id.as_str(), (*c, op))))
            .collect();

        for c in &chain {
            for op in &c.ops {
                match op.op_kind.as_str() {
                    "ADD_ASSERTION" => {
                        let cand_aid = op
                            .payload
                            .get("assertion_id")
                            .and_then(Value::as_str)
                            .unwrap_or(&op.target_id);
                        if cand_aid == aid {
                            candidates.push(CandidateOp {
                                op_id: op.op_id.clone(),
                                commit_id: c.commit_id.clone(),
                                reveal_ordinal: c.reveal_ordinal,
                                char_end: evidence_char_end(&op.evidence),
                                scope_id: op.scope_id.clone(),
                                source_op_id: None,
                                source_reveal_ordinal: None,
                                source_in_lineage: true,
                            });
                        }
                    }
                    "CORRECT_COMMIT" => {
                        if let Some(reps) =
                            op.payload.get("replacement_ops").and_then(Value::as_array)
                        {
                            for (idx, rep) in reps.iter().enumerate() {
                                if let Some(rep_obj) = rep.as_object()
                                    && rep_obj.get("op_kind").and_then(Value::as_str)
                                        == Some("ADD_ASSERTION")
                                {
                                    let rep_pl = rep_obj.get("payload").and_then(Value::as_object);
                                    let rep_aid = rep_pl
                                        .and_then(|p| p.get("assertion_id"))
                                        .and_then(Value::as_str)
                                        .or_else(|| {
                                            rep_obj.get("target_id").and_then(Value::as_str)
                                        })
                                        .unwrap_or(&op.target_id);
                                    if rep_aid == aid {
                                        let ev = rep_obj
                                            .get("evidence")
                                            .and_then(Value::as_object)
                                            .unwrap_or(&op.evidence);
                                        let scope = rep_obj
                                            .get("scope_id")
                                            .and_then(Value::as_str)
                                            .unwrap_or(&op.scope_id);
                                        let rep_id = rep_obj
                                            .get("op_id")
                                            .and_then(Value::as_str)
                                            .map(str::to_owned)
                                            .unwrap_or_else(|| format!("{}::rep{idx}", op.op_id));
                                        candidates.push(CandidateOp {
                                            op_id: rep_id,
                                            commit_id: c.commit_id.clone(),
                                            reveal_ordinal: c.reveal_ordinal,
                                            char_end: evidence_char_end(ev),
                                            scope_id: scope.to_owned(),
                                            source_op_id: None,
                                            source_reveal_ordinal: None,
                                            source_in_lineage: true,
                                        });
                                    }
                                }
                            }
                        }
                    }
                    "CHERRY_PICK_OP" if cherry_parts.is_some() => {
                        let (base_aid, target_sc) = cherry_parts.unwrap();
                        let tscope = op
                            .payload
                            .get("target_scope_id")
                            .and_then(Value::as_str)
                            .unwrap_or(&op.scope_id);
                        let src_id = op
                            .payload
                            .get("source_op_id")
                            .and_then(Value::as_str)
                            .unwrap_or("");
                        if tscope == target_sc && !src_id.is_empty() {
                            if let Some((src_c, src_op)) = all_ops_in_lineage.get(src_id) {
                                let src_aid = src_op
                                    .payload
                                    .get("assertion_id")
                                    .and_then(Value::as_str)
                                    .unwrap_or(&src_op.target_id);
                                if src_op.op_kind == "ADD_ASSERTION" && src_aid == base_aid {
                                    candidates.push(CandidateOp {
                                        op_id: op.op_id.clone(),
                                        commit_id: c.commit_id.clone(),
                                        reveal_ordinal: c.reveal_ordinal,
                                        char_end: evidence_char_end(&src_op.evidence),
                                        scope_id: tscope.to_owned(),
                                        source_op_id: Some(src_id.to_owned()),
                                        source_reveal_ordinal: Some(src_c.reveal_ordinal),
                                        source_in_lineage: true,
                                    });
                                }
                            } else if let Some((src_ord, src_op)) =
                                cross_branch_lookup.and_then(|m| m.get(src_id))
                            {
                                let src_aid = src_op
                                    .payload
                                    .get("assertion_id")
                                    .and_then(Value::as_str)
                                    .unwrap_or(&src_op.target_id);
                                if src_op.op_kind == "ADD_ASSERTION" && src_aid == base_aid {
                                    candidates.push(CandidateOp {
                                        op_id: op.op_id.clone(),
                                        commit_id: c.commit_id.clone(),
                                        reveal_ordinal: c.reveal_ordinal,
                                        char_end: evidence_char_end(&src_op.evidence),
                                        scope_id: tscope.to_owned(),
                                        source_op_id: Some(src_id.to_owned()),
                                        source_reveal_ordinal: Some(*src_ord),
                                        source_in_lineage: false,
                                    });
                                }
                            }
                        }
                    }
                    _ => {}
                }
            }
        }
        let sup = collect_superseded_ops(&chain, max_reveal_ordinal, max_char_end);
        let reasons = diagnose_missing_candidates(
            &candidates,
            &format!("Assertion '{aid}'"),
            resolved_tip_commit_id,
            max_reveal_ordinal,
            max_char_end,
            scope_filter,
            &sup,
        );
        return Ok(VisibilityExplanationSpec {
            target_kind: "assertion".to_owned(),
            target_id: aid.to_owned(),
            rev: rev_label.to_owned(),
            resolved_commit_id: resolved_tip_commit_id.to_owned(),
            visible: false,
            active: false,
            selected: false,
            reasons,
            effective_from: None,
            effective_to: None,
            epistemic_status: None,
            selected_version_key: None,
            tms_tier: None,
            tms_causes: Vec::new(),
            needs_review: false,
        });
    }

    // Document or document version explanation.
    let did = doc_id.ok_or("INVALID_ARGUMENT")?;
    let target_vkey = version.and_then(|v| document_version_key(did, v));
    let target_kind = if version.is_some() {
        "document_version"
    } else {
        "document"
    };
    let target_id_str = target_vkey.as_deref().unwrap_or(did);

    let selected_rec = state.documents.get(did);
    let selected_vk = selected_rec
        .and_then(|r| r.get("version_key"))
        .and_then(Value::as_str)
        .map(str::to_owned);

    if let Some(ref vkey) = target_vkey {
        if let Some(ver_rec) = state.document_version_index.get(vkey) {
            let eff_from = ver_rec
                .get("effective_from")
                .and_then(Value::as_str)
                .map(str::to_owned);
            let eff_to = ver_rec
                .get("effective_to")
                .and_then(Value::as_str)
                .map(str::to_owned);
            let is_selected = selected_vk.as_deref() == Some(vkey.as_str());
            let mut reasons = Vec::new();
            if is_selected {
                reasons.push(VisibilityReasonSpec {
                    code: "VISIBLE".to_owned(),
                    detail: format!("Document version '{vkey}' is visible and selected."),
                    blocking: false,
                    commit_id: None,
                    op_id: None,
                    reveal_ordinal: None,
                    reveal_char_end: None,
                });
            } else {
                if ver_rec
                    .get("retracted")
                    .and_then(Value::as_bool)
                    .unwrap_or(false)
                {
                    reasons.push(VisibilityReasonSpec {
                        code: "DOCUMENT_RETRACTED".to_owned(),
                        detail: format!("Document version '{vkey}' has been retracted."),
                        blocking: true,
                        commit_id: None,
                        op_id: None,
                        reveal_ordinal: None,
                        reveal_char_end: None,
                    });
                }
                for edge in &state.document_supersessions {
                    if edge.get("from_version_key").and_then(Value::as_str) == Some(vkey.as_str()) {
                        let applies = match as_of {
                            None => true,
                            Some(cutoff) => edge
                                .get("effective_from")
                                .and_then(Value::as_str)
                                .is_none_or(|e| cutoff >= e),
                        };
                        if applies {
                            let to_vk = edge
                                .get("to_version_key")
                                .and_then(Value::as_str)
                                .unwrap_or("");
                            reasons.push(VisibilityReasonSpec {
                                code: "DOCUMENT_SUPERSEDED".to_owned(),
                                detail: format!(
                                    "Document version '{vkey}' was superseded by '{to_vk}'."
                                ),
                                blocking: true,
                                commit_id: None,
                                op_id: None,
                                reveal_ordinal: None,
                                reveal_char_end: None,
                            });
                        }
                    }
                }
                if let Some(date_str) = as_of {
                    let f_ok = eff_from.as_deref().is_none_or(|f| f <= date_str);
                    let t_ok = eff_to.as_deref().is_none_or(|t| date_str < t);
                    if !f_ok || !t_ok {
                        reasons.push(VisibilityReasonSpec {
                            code: "VALID_TIME_MISMATCH".to_owned(),
                            detail: format!(
                                "Document version '{vkey}' valid-time window does not match as_of '{date_str}'."
                            ),
                            blocking: true,
                            commit_id: None,
                            op_id: None,
                            reveal_ordinal: None,
                            reveal_char_end: None,
                        });
                    }
                }
                if reasons.is_empty()
                    && let Some(sel) = selected_rec
                {
                    let my_rank = authority_rank(ver_rec.get("authority").and_then(Value::as_str));
                    let sel_rank = authority_rank(sel.get("authority").and_then(Value::as_str));
                    reasons.push(VisibilityReasonSpec {
                        code: "LOWER_AUTHORITY_RANK".to_owned(),
                        detail: format!(
                            "Document version '{vkey}' (rank {my_rank}) loses selection to '{}' (rank {sel_rank}).",
                            selected_vk.as_deref().unwrap_or("")
                        ),
                        blocking: true,
                        commit_id: None,
                        op_id: None,
                        reveal_ordinal: None,
                        reveal_char_end: None,
                    });
                }
            }
            return Ok(VisibilityExplanationSpec {
                target_kind: target_kind.to_owned(),
                target_id: target_id_str.to_owned(),
                rev: rev_label.to_owned(),
                resolved_commit_id: resolved_tip_commit_id.to_owned(),
                visible: true,
                active: is_selected,
                selected: is_selected,
                reasons,
                effective_from: eff_from,
                effective_to: eff_to,
                epistemic_status: None,
                selected_version_key: selected_vk,
                tms_tier: None,
                tms_causes: Vec::new(),
                needs_review: false,
            });
        }
    } else if let Some(sel) = selected_rec {
        return Ok(VisibilityExplanationSpec {
            target_kind: target_kind.to_owned(),
            target_id: target_id_str.to_owned(),
            rev: rev_label.to_owned(),
            resolved_commit_id: resolved_tip_commit_id.to_owned(),
            visible: true,
            active: true,
            selected: true,
            reasons: vec![VisibilityReasonSpec {
                code: "VISIBLE".to_owned(),
                detail: format!(
                    "Document '{did}' is visible and selected via '{}'.",
                    selected_vk.as_deref().unwrap_or("")
                ),
                blocking: false,
                commit_id: None,
                op_id: None,
                reveal_ordinal: None,
                reveal_char_end: None,
            }],
            effective_from: sel
                .get("effective_from")
                .and_then(Value::as_str)
                .map(str::to_owned),
            effective_to: sel
                .get("effective_to")
                .and_then(Value::as_str)
                .map(str::to_owned),
            epistemic_status: None,
            selected_version_key: selected_vk,
            tms_tier: None,
            tms_causes: Vec::new(),
            needs_review: false,
        });
    } else if let Some(versions) = state.document_versions.get(did)
        && !versions.is_empty()
    {
        let mut reasons = Vec::new();
        for ver_rec in versions {
            let vk = ver_rec
                .get("version_key")
                .and_then(Value::as_str)
                .unwrap_or("");
            if ver_rec
                .get("retracted")
                .and_then(Value::as_bool)
                .unwrap_or(false)
            {
                reasons.push(VisibilityReasonSpec {
                    code: "DOCUMENT_RETRACTED".to_owned(),
                    detail: format!("Document version '{vk}' has been retracted."),
                    blocking: true,
                    commit_id: None,
                    op_id: None,
                    reveal_ordinal: None,
                    reveal_char_end: None,
                });
            }
            if let Some(date_str) = as_of {
                let ef = ver_rec.get("effective_from").and_then(Value::as_str);
                let et = ver_rec.get("effective_to").and_then(Value::as_str);
                if ef.is_some_and(|f| f > date_str) || et.is_some_and(|t| t <= date_str) {
                    reasons.push(VisibilityReasonSpec {
                        code: "VALID_TIME_MISMATCH".to_owned(),
                        detail: format!(
                            "Document version '{vk}' does not cover query date '{date_str}'."
                        ),
                        blocking: true,
                        commit_id: None,
                        op_id: None,
                        reveal_ordinal: None,
                        reveal_char_end: None,
                    });
                }
            }
        }
        if reasons.is_empty() {
            reasons.push(VisibilityReasonSpec {
                code: "DOCUMENT_SUPERSEDED".to_owned(),
                detail: format!(
                    "All visible versions of document '{did}' were superseded or excluded."
                ),
                blocking: true,
                commit_id: None,
                op_id: None,
                reveal_ordinal: None,
                reveal_char_end: None,
            });
        }
        return Ok(VisibilityExplanationSpec {
            target_kind: target_kind.to_owned(),
            target_id: target_id_str.to_owned(),
            rev: rev_label.to_owned(),
            resolved_commit_id: resolved_tip_commit_id.to_owned(),
            visible: true,
            active: false,
            selected: false,
            reasons,
            effective_from: None,
            effective_to: None,
            epistemic_status: None,
            selected_version_key: None,
            tms_tier: None,
            tms_causes: Vec::new(),
            needs_review: false,
        });
    }

    // Missing document / version: diagnose candidate REGISTER_DOCUMENT ops
    let chain = ancestor_order(commits_by_id, resolved_tip_commit_id)?;
    let mut candidates = Vec::new();
    for c in &chain {
        for op in &c.ops {
            if op.op_kind == "REGISTER_DOCUMENT" {
                let c_doc = op
                    .payload
                    .get("doc_id")
                    .and_then(Value::as_str)
                    .unwrap_or(&op.target_id);
                let c_ver = op
                    .payload
                    .get("version")
                    .and_then(Value::as_str)
                    .unwrap_or("");
                if c_doc == did && version.is_none_or(|v| v == c_ver) {
                    candidates.push(CandidateOp {
                        op_id: op.op_id.clone(),
                        commit_id: c.commit_id.clone(),
                        reveal_ordinal: c.reveal_ordinal,
                        char_end: evidence_char_end(&op.evidence),
                        scope_id: op.scope_id.clone(),
                        source_op_id: None,
                        source_reveal_ordinal: None,
                        source_in_lineage: true,
                    });
                }
            }
        }
    }
    let sup = collect_superseded_ops(&chain, max_reveal_ordinal, max_char_end);
    let label = if version.is_some() {
        format!("Document version '{target_id_str}'")
    } else {
        format!("Document '{did}'")
    };
    let reasons = diagnose_missing_candidates(
        &candidates,
        &label,
        resolved_tip_commit_id,
        max_reveal_ordinal,
        max_char_end,
        scope_filter,
        &sup,
    );
    Ok(VisibilityExplanationSpec {
        target_kind: target_kind.to_owned(),
        target_id: target_id_str.to_owned(),
        rev: rev_label.to_owned(),
        resolved_commit_id: resolved_tip_commit_id.to_owned(),
        visible: false,
        active: false,
        selected: false,
        reasons,
        effective_from: None,
        effective_to: None,
        epistemic_status: None,
        selected_version_key: None,
        tms_tier: None,
        tms_causes: Vec::new(),
        needs_review: false,
    })
}
