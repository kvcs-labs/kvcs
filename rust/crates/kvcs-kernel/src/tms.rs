// SPDX-License-Identifier: Apache-2.0
//! Indexed Sans-I/O Doyle TMS impact traversal (`tiered`, `review_only`, `strict`).

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};

use serde::{Deserialize, Serialize};

use crate::projector::{ancestor_order, project_commits};
use crate::types::{KernelCommit, KernelOp};

/// Pre-indexed justification edge stored in `LedgerEngine` adjacency tables.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IndexedJustificationEdge {
    pub derived_op_id: String,
    pub relation: String,
    pub commit_id: String,
    pub reveal_ordinal: u64,
    pub op_order: usize,
    pub op_kind: String,
    pub target_id: String,
    pub scope_id: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TmsPremise {
    pub premise_kind: String,
    pub premise_id: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TmsImpactedOp {
    pub op_id: String,
    pub op_kind: String,
    pub target_id: String,
    pub scope_id: String,
    pub reveal_ordinal: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TmsReviewItem {
    pub assertion_id: String,
    pub severity: String,
    pub relations: Vec<String>,
    pub depth: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TmsEdgeRecord {
    pub from_kind: String,
    pub from_id: String,
    pub to_op_id: String,
    pub target_id: String,
    pub relation: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TmsImpactResult {
    pub root_premise: TmsPremise,
    pub max_reveal_ordinal: Option<u64>,
    pub rev: Option<String>,
    pub as_of: Option<String>,
    pub policy: String,
    pub impacted_op_ids: Vec<String>,
    pub impacted_ops: Vec<TmsImpactedOp>,
    pub affected_assertion_ids: Vec<String>,
    pub invalidated_assertion_ids: Vec<String>,
    pub needs_review_assertion_ids: Vec<String>,
    pub review_items: Vec<TmsReviewItem>,
    pub affected_entity_ids: Vec<String>,
    pub edges: Vec<TmsEdgeRecord>,
}

/// Traverse indexed TMS justifications in deterministic `(reveal_ordinal, op_order)` BFS order.
#[allow(clippy::too_many_arguments)]
pub fn compute_tms_impact(
    commits_by_id: &HashMap<&str, &KernelCommit>,
    cross_branch_lookup: Option<&HashMap<String, (u64, KernelOp)>>,
    justifications_by_premise: &HashMap<(String, String), Vec<IndexedJustificationEdge>>,
    premise_kind: &str,
    premise_id: &str,
    max_reveal_ordinal: Option<u64>,
    resolved_tip_commit_id: Option<&str>,
    as_of: Option<&str>,
    hard_relations: &[String],
    policy: &str,
    main_scope_title: &str,
    default_branch_tip: Option<&str>,
) -> Result<TmsImpactResult, &'static str> {
    if !matches!(policy, "tiered" | "review_only" | "strict") {
        return Err("UNSUPPORTED_TMS_POLICY");
    }

    let allowed_commits: Option<HashSet<String>> = match resolved_tip_commit_id {
        Some(tip) => {
            let chain = ancestor_order(commits_by_id, tip)?;
            Some(chain.into_iter().map(|c| c.commit_id.clone()).collect())
        }
        None => None,
    };

    let visible_at_date: Option<HashSet<String>> = match as_of {
        Some(date_str) => {
            let proj_tip = resolved_tip_commit_id
                .or(default_branch_tip)
                .ok_or("MISSING_COMMIT")?;
            let proj = project_commits(
                commits_by_id,
                cross_branch_lookup,
                proj_tip,
                proj_tip,
                main_scope_title,
                max_reveal_ordinal,
                None,
                Some(date_str),
                None,
            )?;
            Some(proj.assertions.into_keys().collect())
        }
        None => None,
    };

    let hard_rel_set: HashSet<String> = hard_relations
        .iter()
        .map(|s| s.to_ascii_lowercase())
        .collect();

    let mut visited_modes: HashSet<(String, String, bool)> = HashSet::new();
    visited_modes.insert((premise_kind.to_owned(), premise_id.to_owned(), true));

    let mut queue: VecDeque<(String, String, bool, usize, Vec<String>)> = VecDeque::new();
    queue.push_back((
        premise_kind.to_owned(),
        premise_id.to_owned(),
        true,
        0,
        Vec::new(),
    ));

    let mut impacted_ops: BTreeMap<String, TmsImpactedOp> = BTreeMap::new();
    let mut traversed_edges: Vec<TmsEdgeRecord> = Vec::new();
    let mut seen_edges: HashSet<(String, String, String, String)> = HashSet::new();
    let mut assertion_tiers: BTreeMap<String, TmsReviewItem> = BTreeMap::new();

    while let Some((pkind, pid, path_is_hard, depth, rel_path)) = queue.pop_front() {
        let Some(edges) = justifications_by_premise.get(&(pkind.clone(), pid.clone())) else {
            continue;
        };

        for j in edges {
            if let Some(ref allowed) = allowed_commits
                && !allowed.contains(&j.commit_id)
            {
                continue;
            }
            if let Some(max_ord) = max_reveal_ordinal
                && j.reveal_ordinal > max_ord
            {
                continue;
            }
            if let Some(ref vis) = visible_at_date
                && matches!(j.op_kind.as_str(), "ADD_ASSERTION" | "TRANSITION_ASSERTION")
                && !vis.contains(&j.target_id)
            {
                continue;
            }

            let edge_hard = match policy {
                "strict" => true,
                "review_only" => false,
                _ => path_is_hard && hard_rel_set.contains(&j.relation.to_ascii_lowercase()),
            };

            let edge_key = (
                pkind.clone(),
                pid.clone(),
                j.derived_op_id.clone(),
                j.relation.clone(),
            );
            if seen_edges.insert(edge_key) {
                traversed_edges.push(TmsEdgeRecord {
                    from_kind: pkind.clone(),
                    from_id: pid.clone(),
                    to_op_id: j.derived_op_id.clone(),
                    target_id: j.target_id.clone(),
                    relation: j.relation.clone(),
                });
            }

            impacted_ops.insert(
                j.derived_op_id.clone(),
                TmsImpactedOp {
                    op_id: j.derived_op_id.clone(),
                    op_kind: j.op_kind.clone(),
                    target_id: j.target_id.clone(),
                    scope_id: j.scope_id.clone(),
                    reveal_ordinal: j.reveal_ordinal,
                },
            );

            if matches!(j.op_kind.as_str(), "ADD_ASSERTION" | "TRANSITION_ASSERTION") {
                let severity = if edge_hard {
                    "INVALIDATED"
                } else {
                    "NEEDS_REVIEW"
                };
                let mut new_rels = rel_path.clone();
                new_rels.push(j.relation.clone());

                let should_write = match assertion_tiers.get(&j.target_id) {
                    None => true,
                    Some(prev) => prev.severity != "INVALIDATED" && severity == "INVALIDATED",
                };
                if should_write {
                    assertion_tiers.insert(
                        j.target_id.clone(),
                        TmsReviewItem {
                            assertion_id: j.target_id.clone(),
                            severity: severity.to_owned(),
                            relations: new_rels,
                            depth: depth + 1,
                        },
                    );
                }
            }

            let mut next_rels = rel_path.clone();
            next_rels.push(j.relation.clone());

            let next_op = ("commit_op".to_owned(), j.derived_op_id.clone(), edge_hard);
            if visited_modes.insert(next_op.clone()) {
                queue.push_back((
                    next_op.0,
                    next_op.1,
                    edge_hard,
                    depth + 1,
                    next_rels.clone(),
                ));
            }
            if j.op_kind == "ADD_ASSERTION" {
                let next_a = ("assertion".to_owned(), j.target_id.clone(), edge_hard);
                if visited_modes.insert(next_a.clone()) {
                    queue.push_back((next_a.0, next_a.1, edge_hard, depth + 1, next_rels.clone()));
                }
            } else if j.op_kind == "LINK_IDENTITY" {
                let next_l = ("identity_link".to_owned(), j.target_id.clone(), edge_hard);
                if visited_modes.insert(next_l.clone()) {
                    queue.push_back((next_l.0, next_l.1, edge_hard, depth + 1, next_rels));
                }
            }
        }
    }

    let impacted_op_ids: Vec<String> = impacted_ops.keys().cloned().collect();
    let impacted_ops_vec: Vec<TmsImpactedOp> = impacted_ops.values().cloned().collect();

    let affected_assertion_ids: Vec<String> = assertion_tiers.keys().cloned().collect();
    let invalidated_assertion_ids: Vec<String> = assertion_tiers
        .iter()
        .filter(|(_, item)| item.severity == "INVALIDATED")
        .map(|(k, _)| k.clone())
        .collect();
    let needs_review_assertion_ids: Vec<String> = assertion_tiers
        .iter()
        .filter(|(_, item)| item.severity == "NEEDS_REVIEW")
        .map(|(k, _)| k.clone())
        .collect();
    let review_items: Vec<TmsReviewItem> = assertion_tiers.into_values().collect();

    let affected_entity_set: BTreeSet<String> = impacted_ops_vec
        .iter()
        .filter(|op| {
            matches!(
                op.op_kind.as_str(),
                "ADD_ENTITY" | "SET_ENTITY_STATE" | "SPLIT_ENTITY" | "BIND_MENTION"
            )
        })
        .map(|op| op.target_id.clone())
        .collect();

    Ok(TmsImpactResult {
        root_premise: TmsPremise {
            premise_kind: premise_kind.to_owned(),
            premise_id: premise_id.to_owned(),
        },
        max_reveal_ordinal,
        rev: resolved_tip_commit_id.map(str::to_owned),
        as_of: as_of.map(str::to_owned),
        policy: policy.to_owned(),
        impacted_op_ids,
        impacted_ops: impacted_ops_vec,
        affected_assertion_ids,
        invalidated_assertion_ids,
        needs_review_assertion_ids,
        review_items,
        affected_entity_ids: affected_entity_set.into_iter().collect(),
        edges: traversed_edges,
    })
}
