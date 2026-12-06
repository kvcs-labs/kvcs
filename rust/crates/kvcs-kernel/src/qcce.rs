// SPDX-License-Identifier: Apache-2.0
//! Deterministic Query-Conditioned Closure Engine (QCCE) IR compiler & closure builder in Rust.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::projector::{
    FullProjectedState, StateDiff, ancestor_order, diff_states, evidence_is_visible,
    filter_local_state, project_commits,
};
use crate::tms::{IndexedJustificationEdge, compute_tms_impact};
use crate::types::{
    KernelCommit, KernelOp, is_terminal_epistemic_status, name_kind_rank, validate_iso_date,
};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QueryIrSpec {
    pub question: String,
    pub seed_entities: Vec<String>,
    pub predicates: Vec<String>,
    pub as_of: Option<String>,
    pub hops: usize,
    pub mode: String,
    pub diff_revs: Option<(String, String)>,
    pub max_reveal_ordinal: Option<u64>,
    pub max_char_end: Option<u64>,
    pub scope_id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ClosureEvidenceItemSpec {
    pub assertion_id: String,
    pub scope_id: String,
    pub subject_id: String,
    pub predicate: String,
    pub object_ref: String,
    pub epistemic_status: String,
    pub reveal_ordinal: u64,
    pub commit_id: String,
    pub evidence: Map<String, Value>,
    pub effective_from: Option<String>,
    pub effective_to: Option<String>,
    pub needs_review: bool,
    pub review_reasons: Vec<String>,
    pub subject_label: Option<String>,
    pub object_label: Option<String>,
    pub hop_distance: usize,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EvidenceBundleSpec {
    pub items: Vec<ClosureEvidenceItemSpec>,
    pub review_flagged_ids: Vec<String>,
    pub superseded_ids: Vec<String>,
    pub state_hash: String,
    pub diff: Option<StateDiff>,
}

fn is_word_char(ch: char) -> bool {
    ch.is_alphanumeric() || ch == '_'
}

fn matches_label(label: &str, question_lower: &str) -> bool {
    let cleaned = label.trim();
    if cleaned.is_empty() {
        return false;
    }
    let norm = cleaned.to_lowercase();
    let has_ascii_alnum = norm.chars().any(|c| c.is_ascii_alphanumeric());
    if has_ascii_alnum || norm.chars().count() == 1 {
        let mut start = 0usize;
        while let Some(rel) = question_lower[start..].find(&norm) {
            let abs = start + rel;
            let before = question_lower[..abs].chars().next_back();
            let after_idx = abs + norm.len();
            let after = question_lower[after_idx..].chars().next();
            if before.is_none_or(|c| !is_word_char(c)) && after.is_none_or(|c| !is_word_char(c)) {
                return true;
            }
            if let Some(ch) = question_lower[abs..].chars().next() {
                start = abs + ch.len_utf8();
            } else {
                break;
            }
        }
        false
    } else {
        question_lower.contains(&norm)
    }
}

/// Extract first valid `YYYY-MM-DD` date token bounded by non-word boundaries (like `\b(\d{4}-\d{2}-\d{2})\b`).
pub fn extract_iso_date(question: &str) -> Option<String> {
    let bytes = question.as_bytes();
    if bytes.len() < 10 {
        return None;
    }
    for (i, _) in question.char_indices() {
        if i + 10 > bytes.len() {
            break;
        }
        if !question.is_char_boundary(i + 10) {
            continue;
        }
        let before_ok = i == 0 || !is_word_char(question[..i].chars().next_back().unwrap_or(' '));
        let after_ok = i + 10 == bytes.len()
            || !is_word_char(question[i + 10..].chars().next().unwrap_or(' '));
        if before_ok
            && after_ok
            && let Some(sub) = question.get(i..i + 10)
            && sub.as_bytes()[0..4].iter().all(u8::is_ascii_digit)
            && sub.as_bytes()[4] == b'-'
            && sub.as_bytes()[5..7].iter().all(u8::is_ascii_digit)
            && sub.as_bytes()[7] == b'-'
            && sub.as_bytes()[8..10].iter().all(u8::is_ascii_digit)
            && let Some(valid) = validate_iso_date(sub)
        {
            return Some(valid);
        }
    }
    None
}

type LocalDiscoveryResult = (
    Vec<String>,
    Vec<String>,
    Vec<String>,
    HashMap<String, usize>,
);
type VisibleCorrectRow = (
    String,
    String,
    String,
    Map<String, Value>,
    Map<String, Value>,
);

/// Deterministically compile a natural-language question against a projected state into `QueryIrSpec`.
#[allow(clippy::too_many_arguments)]
pub fn compile_rule_ir(
    question: &str,
    state: &FullProjectedState,
    explicit_as_of: Option<&str>,
    hops: usize,
    mode: &str,
    diff_revs: Option<(String, String)>,
    max_reveal_ordinal: Option<u64>,
    max_char_end: Option<u64>,
    scope_id: Option<String>,
    fallback_seeds: &[String],
) -> Result<QueryIrSpec, &'static str> {
    if question.trim().is_empty() {
        return Err("INVALID_ARGUMENT");
    }
    if !matches!(
        mode,
        "as_of" | "interval_soft" | "version_diff" | "causal_impact"
    ) {
        return Err("INVALID_ARGUMENT");
    }
    let resolved_as_of = match explicit_as_of {
        Some(raw) => Some(validate_iso_date(raw).ok_or("INVALID_AS_OF")?),
        None => extract_iso_date(question),
    };

    let q_lower = question.to_lowercase();
    let mut matched_entities: BTreeSet<String> = BTreeSet::new();

    for eid in state.entities.keys() {
        if matches_label(eid, &q_lower) {
            matched_entities.insert(eid.clone());
        }
    }

    let mut names_sorted: Vec<(&str, &str, &str)> = state
        .entity_names
        .iter()
        .filter_map(|(nid, rec)| {
            let eid = rec.get("entity_id").and_then(Value::as_str)?;
            let text = rec.get("display_text").and_then(Value::as_str)?;
            if state.entities.contains_key(eid) {
                Some((eid, nid.as_str(), text))
            } else {
                None
            }
        })
        .collect();
    names_sorted.sort_unstable_by(|a, b| (a.0, a.1).cmp(&(b.0, b.1)));
    for (eid, _, text) in names_sorted {
        if matches_label(text, &q_lower) {
            matched_entities.insert(eid.to_owned());
        }
    }

    if matched_entities.is_empty() {
        for cand in fallback_seeds {
            if state.entities.contains_key(cand) {
                matched_entities.insert(cand.clone());
            }
        }
    }

    let mut predicates_seen: BTreeSet<String> = BTreeSet::new();
    for asrt in state.assertions.values() {
        if let Some(pred) = asrt.get("predicate").and_then(Value::as_str)
            && !pred.trim().is_empty()
        {
            predicates_seen.insert(pred.to_owned());
        }
    }
    let mut matched_predicates: Vec<String> = Vec::new();
    for pred in predicates_seen {
        let space_form = pred.replace('_', " ");
        if matches_label(&pred, &q_lower) || matches_label(&space_form, &q_lower) {
            matched_predicates.push(pred);
        }
    }

    Ok(QueryIrSpec {
        question: question.to_owned(),
        seed_entities: matched_entities.into_iter().collect(),
        predicates: matched_predicates,
        as_of: resolved_as_of,
        hops,
        mode: mode.to_owned(),
        diff_revs,
        max_reveal_ordinal,
        max_char_end,
        scope_id,
    })
}

fn discover_local_targets(
    commits_by_id: &HashMap<&str, &KernelCommit>,
    cross_branch_lookup: Option<&HashMap<String, (u64, KernelOp)>>,
    justifications_by_premise: &HashMap<(String, String), Vec<IndexedJustificationEdge>>,
    tip_commit_id: &str,
    ir: &QueryIrSpec,
    main_scope_title: &str,
    default_branch_tip: Option<&str>,
) -> Result<LocalDiscoveryResult, &'static str> {
    let chain = ancestor_order(commits_by_id, tip_commit_id)?;
    let horizon_ordinal = ir
        .max_reveal_ordinal
        .unwrap_or_else(|| chain.iter().map(|c| c.reveal_ordinal).max().unwrap_or(0));

    let mut superseded_ops: HashSet<String> = HashSet::new();
    let mut visible_correct_rows: Vec<VisibleCorrectRow> = Vec::new();

    for c in &chain {
        if ir.max_reveal_ordinal.is_some_and(|m| c.reveal_ordinal > m) {
            continue;
        }
        for op in &c.ops {
            if op.op_kind == "CORRECT_COMMIT"
                && (ir.scope_id.as_ref().is_none_or(|sf| &op.scope_id == sf))
                && evidence_is_visible(
                    horizon_ordinal,
                    ir.max_char_end,
                    c.reveal_ordinal,
                    &op.evidence,
                )
                && let Some(sup_id) = op.payload.get("superseded_op_id").and_then(Value::as_str)
            {
                superseded_ops.insert(sup_id.to_owned());
                visible_correct_rows.push((
                    op.op_id.clone(),
                    op.scope_id.clone(),
                    op.target_id.clone(),
                    op.payload.clone(),
                    op.evidence.clone(),
                ));
            }
        }
    }

    let mut assertions_index: Vec<(String, String, String, String)> = Vec::new();
    let mut seen_aids: HashSet<String> = HashSet::new();
    let mut link_payloads: Vec<&Map<String, Value>> = Vec::new();
    let mut doc_ids: BTreeSet<String> = BTreeSet::new();

    let mut record_assertion = |op_id: &str,
                                scope: &str,
                                target: &str,
                                pl: &Map<String, Value>,
                                ev: &Map<String, Value>| {
        if let Some(ref sf) = ir.scope_id
            && scope != sf
        {
            return;
        }
        let aid = pl
            .get("assertion_id")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .unwrap_or(target);
        let subj = pl.get("subject_id").and_then(Value::as_str).unwrap_or("");
        let obj = pl.get("object_ref").and_then(Value::as_str).unwrap_or("");
        let ev_doc = ev.get("doc_id").and_then(Value::as_str).unwrap_or("");
        if !aid.is_empty() && seen_aids.insert(aid.to_owned()) {
            let _ = op_id;
            assertions_index.push((
                aid.to_owned(),
                subj.to_owned(),
                obj.to_owned(),
                ev_doc.to_owned(),
            ));
        }
    };

    for c in &chain {
        if ir.max_reveal_ordinal.is_some_and(|m| c.reveal_ordinal > m) {
            continue;
        }
        for op in &c.ops {
            if superseded_ops.contains(&op.op_id) {
                continue;
            }
            if !evidence_is_visible(
                horizon_ordinal,
                ir.max_char_end,
                c.reveal_ordinal,
                &op.evidence,
            ) {
                continue;
            }
            match op.op_kind.as_str() {
                "ADD_ASSERTION" => {
                    record_assertion(
                        &op.op_id,
                        &op.scope_id,
                        &op.target_id,
                        &op.payload,
                        &op.evidence,
                    );
                }
                "LINK_IDENTITY" => {
                    link_payloads.push(&op.payload);
                }
                "RETRACT_DOCUMENT" | "SUPERSEDE_DOCUMENT" => {
                    if ir.scope_id.as_ref().is_none_or(|sf| &op.scope_id == sf) {
                        let doc_val = op
                            .payload
                            .get("doc_id")
                            .and_then(Value::as_str)
                            .unwrap_or(&op.target_id);
                        if !doc_val.is_empty() {
                            doc_ids.insert(doc_val.to_owned());
                        }
                    }
                }
                "REGISTER_DOCUMENT" => {
                    let doc_val = op
                        .payload
                        .get("doc_id")
                        .and_then(Value::as_str)
                        .unwrap_or(&op.target_id);
                    if !doc_val.is_empty() && ir.seed_entities.iter().any(|s| s == doc_val) {
                        doc_ids.insert(doc_val.to_owned());
                    }
                }
                _ => {}
            }
        }
    }

    for (base_op_id, base_scope, base_target, pl, base_ev) in &visible_correct_rows {
        if let Some(reps) = pl.get("replacement_ops").and_then(Value::as_array) {
            for (idx, rep) in reps.iter().enumerate() {
                if let Some(rep_obj) = rep.as_object()
                    && rep_obj.get("op_kind").and_then(Value::as_str) == Some("ADD_ASSERTION")
                {
                    let rep_id = rep_obj
                        .get("op_id")
                        .and_then(Value::as_str)
                        .map(str::to_owned)
                        .unwrap_or_else(|| format!("{base_op_id}::rep{idx}"));
                    let rep_scope = rep_obj
                        .get("scope_id")
                        .and_then(Value::as_str)
                        .unwrap_or(base_scope);
                    let rep_target = rep_obj
                        .get("target_id")
                        .and_then(Value::as_str)
                        .unwrap_or(base_target);
                    let empty = Map::new();
                    let rep_pl = rep_obj
                        .get("payload")
                        .and_then(Value::as_object)
                        .unwrap_or(&empty);
                    let rep_ev = rep_obj
                        .get("evidence")
                        .and_then(Value::as_object)
                        .unwrap_or(base_ev);
                    record_assertion(&rep_id, rep_scope, rep_target, rep_pl, rep_ev);
                }
            }
        }
    }

    let mut seed_set: HashSet<String> = ir.seed_entities.iter().cloned().collect();
    for pl in link_payloads {
        let is_same_as = pl.get("relation").and_then(Value::as_str) == Some("SAME_AS");
        let unframed = pl
            .get("frame_id")
            .is_none_or(|v| v.is_null() || v.as_str() == Some(""));
        if is_same_as && unframed {
            let left = pl.get("left_id").and_then(Value::as_str).unwrap_or("");
            let right = pl.get("right_id").and_then(Value::as_str).unwrap_or("");
            if seed_set.contains(left) || seed_set.contains(right) {
                if !left.is_empty() {
                    seed_set.insert(left.to_owned());
                }
                if !right.is_empty() {
                    seed_set.insert(right.to_owned());
                }
            }
        }
    }

    let mut discovered_entities: BTreeSet<String> = seed_set.iter().cloned().collect();
    let mut discovered_assertions: BTreeSet<String> = BTreeSet::new();
    let mut hop_distances: HashMap<String, usize> = HashMap::new();
    let mut frontier: HashSet<String> = seed_set;

    if ir.hops == 0 {
        for (aid, subj, obj, ev_doc) in &assertions_index {
            if frontier.contains(subj) {
                discovered_assertions.insert(aid.clone());
                hop_distances.entry(aid.clone()).or_insert(0);
                if !obj.is_empty() {
                    discovered_entities.insert(obj.clone());
                }
                if !ev_doc.is_empty() {
                    doc_ids.insert(ev_doc.clone());
                }
            }
        }
    } else {
        for hop_idx in 0..ir.hops {
            if frontier.is_empty() {
                break;
            }
            let mut next_frontier = HashSet::new();
            for (aid, subj, obj, ev_doc) in &assertions_index {
                if frontier.contains(subj) || frontier.contains(obj) {
                    discovered_assertions.insert(aid.clone());
                    hop_distances.entry(aid.clone()).or_insert(hop_idx);
                    if !subj.is_empty() && discovered_entities.insert(subj.clone()) {
                        next_frontier.insert(subj.clone());
                    }
                    if !obj.is_empty() && discovered_entities.insert(obj.clone()) {
                        next_frontier.insert(obj.clone());
                    }
                    if !ev_doc.is_empty() {
                        doc_ids.insert(ev_doc.clone());
                    }
                }
            }
            frontier = next_frontier;
        }
    }

    if ir.mode == "causal_impact" && !discovered_assertions.is_empty() {
        let as_of_eff = if ir.mode == "interval_soft" {
            None
        } else {
            ir.as_of.as_deref()
        };
        let mut tms_queue: VecDeque<String> = discovered_assertions.iter().cloned().collect();
        let mut seen_tms: HashSet<String> = discovered_assertions.iter().cloned().collect();
        while let Some(curr_aid) = tms_queue.pop_front() {
            let impact = compute_tms_impact(
                commits_by_id,
                cross_branch_lookup,
                justifications_by_premise,
                "assertion",
                &curr_aid,
                ir.max_reveal_ordinal,
                Some(tip_commit_id),
                as_of_eff,
                &["depends_on".to_owned()],
                "tiered",
                main_scope_title,
                default_branch_tip,
            )?;
            for derived in impact.affected_assertion_ids {
                if seen_tms.insert(derived.clone()) {
                    discovered_assertions.insert(derived.clone());
                    tms_queue.push_back(derived);
                }
            }
        }
        for (aid, subj, obj, ev_doc) in &assertions_index {
            if discovered_assertions.contains(aid) {
                if !subj.is_empty() {
                    discovered_entities.insert(subj.clone());
                }
                if !obj.is_empty() {
                    discovered_entities.insert(obj.clone());
                }
                if !ev_doc.is_empty() {
                    doc_ids.insert(ev_doc.clone());
                }
            }
        }
    }

    for eid in &discovered_entities {
        doc_ids.insert(eid.clone());
    }

    Ok((
        discovered_entities.into_iter().collect(),
        discovered_assertions.into_iter().collect(),
        doc_ids.into_iter().collect(),
        hop_distances,
    ))
}

fn entity_label_map(state: &FullProjectedState) -> HashMap<String, String> {
    let mut best: HashMap<String, (u8, String, String)> = HashMap::new();
    for (nid, rec) in &state.entity_names {
        let Some(eid) = rec.get("entity_id").and_then(Value::as_str) else {
            continue;
        };
        let Some(text) = rec.get("display_text").and_then(Value::as_str) else {
            continue;
        };
        let trimmed = text.trim();
        if eid.is_empty() || trimmed.is_empty() {
            continue;
        }
        let kind = rec
            .get("name_kind")
            .and_then(Value::as_str)
            .unwrap_or("alias")
            .to_ascii_lowercase();
        let cand = (name_kind_rank(&kind), nid.clone(), trimmed.to_owned());
        let replace = match best.get(eid) {
            None => true,
            Some(prev) => &cand < prev,
        };
        if replace {
            best.insert(eid.to_owned(), cand);
        }
    }
    best.into_iter().map(|(k, v)| (k, v.2)).collect()
}

/// Build an ordered `EvidenceBundleSpec` for a compiled `QueryIrSpec` without invoking any LLM.
#[allow(clippy::too_many_arguments)]
pub fn build_closure_bundle(
    commits_by_id: &HashMap<&str, &KernelCommit>,
    cross_branch_lookup: Option<&HashMap<String, (u64, KernelOp)>>,
    justifications_by_premise: &HashMap<(String, String), Vec<IndexedJustificationEdge>>,
    tip_commit_id: &str,
    rev_label: &str,
    ir: &QueryIrSpec,
    max_items: usize,
    include_review_flagged: bool,
    diff_tips: Option<(&str, &str, &str, &str)>,
    main_scope_title: &str,
    default_branch_tip: Option<&str>,
) -> Result<EvidenceBundleSpec, &'static str> {
    build_closure_bundle_with_state(
        commits_by_id,
        cross_branch_lookup,
        justifications_by_premise,
        tip_commit_id,
        rev_label,
        ir,
        max_items,
        include_review_flagged,
        diff_tips,
        main_scope_title,
        default_branch_tip,
        None,
    )
}

/// Build an ordered `EvidenceBundleSpec`, optionally reusing a caller-cached `FullProjectedState`.
#[allow(clippy::too_many_arguments)]
pub fn build_closure_bundle_with_state(
    commits_by_id: &HashMap<&str, &KernelCommit>,
    cross_branch_lookup: Option<&HashMap<String, (u64, KernelOp)>>,
    justifications_by_premise: &HashMap<(String, String), Vec<IndexedJustificationEdge>>,
    tip_commit_id: &str,
    rev_label: &str,
    ir: &QueryIrSpec,
    max_items: usize,
    include_review_flagged: bool,
    diff_tips: Option<(&str, &str, &str, &str)>,
    main_scope_title: &str,
    default_branch_tip: Option<&str>,
    precomputed_state: Option<&FullProjectedState>,
) -> Result<EvidenceBundleSpec, &'static str> {
    use std::borrow::Cow;
    let proj_as_of = if ir.mode == "interval_soft" {
        None
    } else {
        ir.as_of.as_deref()
    };

    let (state, hop_distances): (Cow<'_, FullProjectedState>, HashMap<String, usize>) = if !ir
        .seed_entities
        .is_empty()
    {
        let (target_entities, target_assertions, target_docs, hops_map) = discover_local_targets(
            commits_by_id,
            cross_branch_lookup,
            justifications_by_premise,
            tip_commit_id,
            ir,
            main_scope_title,
            default_branch_tip,
        )?;
        let full = match precomputed_state {
            Some(cached) => cached.clone(),
            None => project_commits(
                commits_by_id,
                cross_branch_lookup,
                tip_commit_id,
                rev_label,
                main_scope_title,
                ir.max_reveal_ordinal,
                ir.max_char_end,
                proj_as_of,
                ir.scope_id.as_deref(),
            )?,
        };
        let local = filter_local_state(full, &target_entities, &target_assertions, &target_docs)?;
        (Cow::Owned(local), hops_map)
    } else {
        let full = match precomputed_state {
            Some(cached) => Cow::Borrowed(cached),
            None => Cow::Owned(project_commits(
                commits_by_id,
                cross_branch_lookup,
                tip_commit_id,
                rev_label,
                main_scope_title,
                ir.max_reveal_ordinal,
                ir.max_char_end,
                proj_as_of,
                ir.scope_id.as_deref(),
            )?),
        };
        (full, HashMap::new())
    };

    let mut invalidation_premises: BTreeSet<(String, String)> = BTreeSet::new();
    for (aid, asrt) in &state.assertions {
        if let Some(status) = asrt.get("epistemic_status").and_then(Value::as_str)
            && is_terminal_epistemic_status(status)
        {
            invalidation_premises.insert(("assertion".to_owned(), aid.clone()));
        }
    }
    let chain = ancestor_order(commits_by_id, tip_commit_id)?;
    let horizon_ord = ir
        .max_reveal_ordinal
        .unwrap_or_else(|| chain.iter().map(|c| c.reveal_ordinal).max().unwrap_or(0));
    for c in &chain {
        if ir.max_reveal_ordinal.is_some_and(|m| c.reveal_ordinal > m) {
            continue;
        }
        for op in &c.ops {
            if op.op_kind == "TRANSITION_ASSERTION"
                && evidence_is_visible(horizon_ord, ir.max_char_end, c.reveal_ordinal, &op.evidence)
                && let Some(to_st) = op.payload.get("to_status").and_then(Value::as_str)
                && is_terminal_epistemic_status(to_st)
                && !op.target_id.is_empty()
            {
                invalidation_premises.insert(("assertion".to_owned(), op.target_id.clone()));
            }
        }
    }

    for vkey in state.document_retractions.keys() {
        invalidation_premises.insert(("document_version".to_owned(), vkey.clone()));
    }
    for edge in &state.document_supersessions {
        let eff_applies = match proj_as_of {
            None => true,
            Some(cutoff) => edge
                .get("effective_from")
                .and_then(Value::as_str)
                .is_none_or(|e| cutoff >= e),
        };
        if eff_applies
            && let Some(from_vk) = edge.get("from_version_key").and_then(Value::as_str)
            && !from_vk.is_empty()
        {
            invalidation_premises.insert(("document_version".to_owned(), from_vk.to_owned()));
        }
    }
    for rrec in state.document_retractions.values() {
        if let Some(did) = rrec.get("doc_id").and_then(Value::as_str)
            && !did.is_empty()
            && !state.documents.contains_key(did)
        {
            invalidation_premises.insert(("document_version".to_owned(), did.to_owned()));
        }
    }

    let mut tms_invalidated: BTreeSet<String> = BTreeSet::new();
    let mut tms_review_reasons: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for (pkind, pid) in &invalidation_premises {
        let impact = compute_tms_impact(
            commits_by_id,
            cross_branch_lookup,
            justifications_by_premise,
            pkind,
            pid,
            ir.max_reveal_ordinal,
            Some(tip_commit_id),
            proj_as_of,
            &["depends_on".to_owned()],
            "tiered",
            main_scope_title,
            default_branch_tip,
        )?;
        for inv_aid in impact.invalidated_assertion_ids {
            tms_invalidated.insert(inv_aid);
        }
        for rev_aid in impact.needs_review_assertion_ids {
            tms_review_reasons
                .entry(rev_aid)
                .or_default()
                .insert(format!("{pkind}:{pid}"));
        }
    }

    let labels = entity_label_map(&state);
    let predicate_filter: Option<HashSet<&str>> = if ir.predicates.is_empty() {
        None
    } else {
        Some(ir.predicates.iter().map(String::as_str).collect())
    };

    let mut items: Vec<ClosureEvidenceItemSpec> = Vec::new();
    let mut superseded_ids: BTreeSet<String> = BTreeSet::new();
    let mut review_flagged_ids: BTreeSet<String> = BTreeSet::new();

    for (aid, asrt) in &state.assertions {
        let status = asrt
            .get("epistemic_status")
            .and_then(Value::as_str)
            .unwrap_or("");
        if is_terminal_epistemic_status(status) || tms_invalidated.contains(aid) {
            superseded_ids.insert(aid.clone());
            continue;
        }
        let pred = asrt.get("predicate").and_then(Value::as_str).unwrap_or("");
        if let Some(ref pf) = predicate_filter
            && !pf.contains(pred)
        {
            continue;
        }
        let reasons: Vec<String> = tms_review_reasons
            .get(aid)
            .map(|s| s.iter().cloned().collect())
            .unwrap_or_default();
        let needs_review = !reasons.is_empty();
        if needs_review && !include_review_flagged {
            continue;
        }
        if needs_review {
            review_flagged_ids.insert(aid.clone());
        }
        let subj = asrt
            .get("subject_id")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned();
        let obj = asrt
            .get("object_ref")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned();
        items.push(ClosureEvidenceItemSpec {
            assertion_id: aid.clone(),
            scope_id: asrt
                .get("scope_id")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_owned(),
            subject_id: subj.clone(),
            predicate: pred.to_owned(),
            object_ref: obj.clone(),
            epistemic_status: status.to_owned(),
            reveal_ordinal: asrt
                .get("reveal_ordinal")
                .and_then(Value::as_u64)
                .unwrap_or(0),
            commit_id: asrt
                .get("commit_id")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_owned(),
            evidence: asrt
                .get("evidence")
                .and_then(Value::as_object)
                .cloned()
                .unwrap_or_default(),
            effective_from: asrt
                .get("effective_from")
                .and_then(Value::as_str)
                .map(str::to_owned),
            effective_to: asrt
                .get("effective_to")
                .and_then(Value::as_str)
                .map(str::to_owned),
            needs_review,
            review_reasons: reasons,
            subject_label: labels.get(&subj).cloned(),
            object_label: labels.get(&obj).cloned(),
            hop_distance: hop_distances.get(aid).copied().unwrap_or(0),
        });
    }

    items.sort_by(|a, b| {
        (&a.reveal_ordinal, &a.commit_id, &a.assertion_id).cmp(&(
            &b.reveal_ordinal,
            &b.commit_id,
            &b.assertion_id,
        ))
    });
    if items.len() > max_items {
        items.truncate(max_items);
    }

    let diff = if ir.mode == "version_diff"
        && let Some((tip_a, label_a, tip_b, label_b)) = diff_tips
    {
        let st_a = project_commits(
            commits_by_id,
            cross_branch_lookup,
            tip_a,
            label_a,
            main_scope_title,
            ir.max_reveal_ordinal,
            ir.max_char_end,
            proj_as_of,
            ir.scope_id.as_deref(),
        )?;
        let st_b = project_commits(
            commits_by_id,
            cross_branch_lookup,
            tip_b,
            label_b,
            main_scope_title,
            ir.max_reveal_ordinal,
            ir.max_char_end,
            proj_as_of,
            ir.scope_id.as_deref(),
        )?;
        Some(diff_states(&st_a, &st_b))
    } else {
        None
    };

    Ok(EvidenceBundleSpec {
        items,
        review_flagged_ids: review_flagged_ids.into_iter().collect(),
        superseded_ids: superseded_ids.into_iter().collect(),
        state_hash: state.state_hash.clone(),
        diff,
    })
}
