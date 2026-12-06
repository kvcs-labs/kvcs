// SPDX-License-Identifier: Apache-2.0
//! Zero-LLM Sans-I/O audit checks (DAG acyclicity, manifest hashes, purity, TMS cycles, P-SPOILER-09).

use std::collections::{BTreeSet, HashMap, HashSet};

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

use crate::projector::{ancestor_order, evidence_char_end, project_commits};
use crate::tms::IndexedJustificationEdge;
use crate::types::{
    KernelCommit, KernelOp, MAIN_SCOPE_ID, compute_manifest_hash, make_legacy_spine_mention_id,
    make_mention_id, sha256_hex,
};

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct KernelDoctorReport {
    pub ok: bool,
    pub violations: Vec<Value>,
    pub checked_commits: usize,
    pub checked_horizons: usize,
    pub checked_char_cutoffs: usize,
}

fn has_cycle(adj: &HashMap<String, Vec<String>>) -> bool {
    // 0 = unvisited, 1 = visiting, 2 = done
    let mut state: HashMap<&str, u8> = HashMap::new();
    for start in adj.keys() {
        if state.get(start.as_str()).copied().unwrap_or(0) != 0 {
            continue;
        }
        let mut stack: Vec<(&str, usize)> = vec![(start.as_str(), 0)];
        state.insert(start.as_str(), 1);
        while let Some((node, idx)) = stack.last_mut() {
            let neighbors = adj.get(*node).map(Vec::as_slice).unwrap_or(&[]);
            if *idx < neighbors.len() {
                let nxt = neighbors[*idx].as_str();
                *idx += 1;
                match state.get(nxt).copied().unwrap_or(0) {
                    1 => return true,
                    0 => {
                        state.insert(nxt, 1);
                        stack.push((nxt, 0));
                    }
                    _ => {}
                }
            } else {
                state.insert(*node, 2);
                stack.pop();
            }
        }
    }
    false
}

fn sample_sorted<T: Clone>(values: &[T], limit: usize) -> Vec<T> {
    if limit == 0 || values.len() <= limit {
        return values.to_vec();
    }
    if limit == 1 {
        return vec![values[values.len() - 1].clone()];
    }
    let step = (values.len() - 1) as f64 / (limit - 1) as f64;
    let mut indices = BTreeSet::new();
    for i in 0..limit {
        let idx = ((i as f64) * step).round() as usize;
        indices.insert(idx.min(values.len() - 1));
    }
    indices.into_iter().map(|i| values[i].clone()).collect()
}

fn span_parts(ev: &Map<String, Value>) -> Option<(String, String, i64, i64)> {
    let doc_id = ev
        .get("doc_id")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_owned();
    let block_id = ev
        .get("block_id")
        .and_then(Value::as_str)
        .map(str::to_owned)
        .or_else(|| {
            ev.get("locator")
                .and_then(|l| l.get("spine_index"))
                .and_then(Value::as_i64)
                .map(|s| format!("spine:{s}"))
        })?;
    let cs = ev.get("char_start").and_then(Value::as_i64)?;
    let ce = ev.get("char_end").and_then(Value::as_i64)?;
    Some((doc_id, block_id, cs, ce))
}

fn check_mention_purity(
    span: &Map<String, Value>,
    default_doc_id: &str,
    legacy_spine_ids: bool,
) -> Result<String, String> {
    let doc_id = span
        .get("doc_id")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .unwrap_or(default_doc_id);
    if doc_id.is_empty() {
        return Err("missing doc_id".to_owned());
    }
    let cs = span
        .get("char_start")
        .and_then(Value::as_i64)
        .ok_or_else(|| "missing char_start".to_owned())?;
    let ce = span
        .get("char_end")
        .and_then(Value::as_i64)
        .ok_or_else(|| "missing char_end".to_owned())?;
    if cs < 0 || ce <= cs {
        return Err("invalid char range".to_owned());
    }
    let digest = span
        .get("quote_sha256")
        .and_then(Value::as_str)
        .unwrap_or("");
    if digest.len() != 64 || !digest.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("invalid quote_sha256".to_owned());
    }

    if legacy_spine_ids
        && let Some(spine_idx) = span
            .get("locator")
            .and_then(|l| l.get("spine_index"))
            .and_then(Value::as_u64)
    {
        return make_legacy_spine_mention_id(doc_id, spine_idx, cs as u64, ce as u64)
            .ok_or_else(|| "invalid spine mention".to_owned());
    }
    let block_id = span
        .get("block_id")
        .and_then(Value::as_str)
        .map(str::to_owned)
        .or_else(|| {
            span.get("locator")
                .and_then(|l| l.get("spine_index"))
                .and_then(Value::as_i64)
                .map(|s| format!("spine:{s}"))
        })
        .ok_or_else(|| "missing block_id".to_owned())?;
    if block_id.is_empty() {
        return Err("empty block_id".to_owned());
    }
    make_mention_id(doc_id, &block_id, cs as u64, ce as u64)
        .ok_or_else(|| "invalid mention id".to_owned())
}

fn clip_op_for_prefix(op: &KernelOp, max_char_end: u64) -> Option<KernelOp> {
    if evidence_char_end(&op.evidence) > max_char_end {
        return None;
    }
    if op.op_kind == "CORRECT_COMMIT" {
        let mut cloned = op.clone();
        if let Some(reps) = cloned
            .payload
            .get("replacement_ops")
            .and_then(Value::as_array)
            .cloned()
        {
            let kept: Vec<Value> = reps
                .into_iter()
                .filter(|rep| {
                    let ev = rep
                        .get("evidence")
                        .and_then(Value::as_object)
                        .unwrap_or(&op.evidence);
                    evidence_char_end(ev) <= max_char_end
                })
                .collect();
            cloned
                .payload
                .insert("replacement_ops".to_owned(), Value::Array(kept));
        }
        return Some(cloned);
    }
    Some(op.clone())
}

/// Execute all pure Sans-I/O structural, referential, manifest, and non-interference audit checks.
#[allow(clippy::too_many_arguments)]
pub fn run_doctor_checks(
    repo_id: &str,
    edition_key: &str,
    main_scope_title: &str,
    legacy_spine_ids: bool,
    commits: &[KernelCommit],
    cross_branch_lookup: Option<&HashMap<String, (u64, KernelOp)>>,
    justifications: &[(String, String, String, String, String)], // (justification_id, derived_op_id, premise_kind, premise_id, relation)
    main_tip_commit_id: Option<&str>,
    since_commit_id: Option<&str>,
    block_texts: Option<&HashMap<String, String>>,
    check_horizons: bool,
    check_char_cutoffs: bool,
    max_horizons: usize,
    max_char_cutoffs: usize,
) -> KernelDoctorReport {
    let mut violations: Vec<Value> = Vec::new();
    let commits_by_id: HashMap<&str, &KernelCommit> =
        commits.iter().map(|c| (c.commit_id.as_str(), c)).collect();

    let delta_ids: Option<HashSet<String>> = if let Some(since_cid) = since_commit_id {
        if !commits_by_id.contains_key(since_cid) {
            return KernelDoctorReport {
                ok: false,
                violations: vec![json!({
                    "code": "UNKNOWN_SINCE_COMMIT",
                    "commit_id": since_cid,
                })],
                checked_commits: 0,
                checked_horizons: 0,
                checked_char_cutoffs: 0,
            };
        }
        let baseline_ids: HashSet<String> = ancestor_order(&commits_by_id, since_cid)
            .map(|chain| chain.into_iter().map(|c| c.commit_id.clone()).collect())
            .unwrap_or_default();
        let diff: HashSet<String> = commits_by_id
            .keys()
            .filter(|cid| !baseline_ids.contains(**cid))
            .map(|s| (*s).to_owned())
            .collect();
        Some(diff)
    } else {
        None
    };

    // 1. DAG parents, cycle detection, and manifest hash parity.
    let mut dag_adj: HashMap<String, Vec<String>> = commits_by_id
        .keys()
        .map(|cid| ((*cid).to_owned(), Vec::new()))
        .collect();

    for commit in commits {
        let cid = &commit.commit_id;
        for pid in &commit.parent_ids {
            if !commits_by_id.contains_key(pid.as_str()) {
                violations.push(json!({
                    "code": "DANGLING_PARENT",
                    "commit_id": cid,
                    "parent_id": pid,
                }));
            } else if let Some(adj) = dag_adj.get_mut(cid) {
                adj.push(pid.clone());
            }
        }
        if delta_ids.as_ref().is_some_and(|d| !d.contains(cid)) {
            continue;
        }
        if let Some(ref actual_hash) = commit.manifest_hash
            && let Ok(expected_hash) = compute_manifest_hash(
                repo_id,
                &commit.branch_name,
                &commit.primary_scope_id,
                commit.reveal_ordinal,
                commit.reveal_char_end,
                &commit.stage,
                &commit.parent_ids,
                &commit.ops,
            )
            && &expected_hash != actual_hash
        {
            violations.push(json!({
                "code": "MANIFEST_HASH_MISMATCH",
                "commit_id": cid,
                "expected": expected_hash,
                "actual": actual_hash,
            }));
        }
    }

    let dag_has_cycle = has_cycle(&dag_adj);
    if dag_has_cycle {
        violations.push(json!({ "code": "COMMIT_DAG_CYCLE" }));
    }

    // 2. Mention purity check + Document references check.
    let mut doc_ids: HashSet<String> = HashSet::new();
    let mut mentions_by_id: HashMap<String, (String, Map<String, Value>)> = HashMap::new();
    let mut bindings_by_mid: HashMap<String, BTreeSet<String>> = HashMap::new();

    for c in commits {
        for op in &c.ops {
            match op.op_kind.as_str() {
                "REGISTER_DOCUMENT" => {
                    if let Some(did) = op.payload.get("doc_id").and_then(Value::as_str)
                        && !did.is_empty()
                    {
                        doc_ids.insert(did.to_owned());
                    }
                }
                "ADD_MENTION" => {
                    let mid = op
                        .payload
                        .get("mention_id")
                        .and_then(Value::as_str)
                        .unwrap_or(&op.target_id);
                    if !mentions_by_id.contains_key(mid) {
                        let span = op
                            .payload
                            .get("source_span")
                            .and_then(Value::as_object)
                            .cloned()
                            .unwrap_or_default();
                        mentions_by_id.insert(mid.to_owned(), (c.commit_id.clone(), span));
                    }
                    if let Some(eid) = op.payload.get("entity_id").and_then(Value::as_str) {
                        bindings_by_mid
                            .entry(mid.to_owned())
                            .or_default()
                            .insert(eid.to_owned());
                    }
                }
                "BIND_MENTION" => {
                    let mid = op
                        .payload
                        .get("mention_id")
                        .and_then(Value::as_str)
                        .unwrap_or(&op.target_id);
                    if let Some(eid) = op.payload.get("entity_id").and_then(Value::as_str) {
                        bindings_by_mid
                            .entry(mid.to_owned())
                            .or_default()
                            .insert(eid.to_owned());
                    }
                }
                "SPLIT_ENTITY" => {
                    if let Some(new_eid) = op.payload.get("new_entity_id").and_then(Value::as_str)
                        && let Some(mids) = op
                            .payload
                            .get("reassigned_mention_ids")
                            .and_then(Value::as_array)
                    {
                        for mid in mids.iter().filter_map(Value::as_str) {
                            bindings_by_mid
                                .entry(mid.to_owned())
                                .or_default()
                                .insert(new_eid.to_owned());
                        }
                    }
                }
                _ => {}
            }
        }
    }

    for (mid, (intro_cid, span)) in &mentions_by_id {
        if delta_ids.as_ref().is_some_and(|d| !d.contains(intro_cid)) {
            continue;
        }
        match check_mention_purity(span, edition_key, legacy_spine_ids) {
            Err(detail) => {
                violations.push(json!({
                    "code": "INVALID_MENTION_SPAN",
                    "mention_id": mid,
                    "detail": detail,
                }));
                continue;
            }
            Ok(expected_mid) => {
                if mid != &expected_mid {
                    violations.push(json!({
                        "code": "IMPURE_MENTION_ID",
                        "mention_id": mid,
                        "expected": expected_mid,
                    }));
                }
            }
        }
        if let Some(eids) = bindings_by_mid.get(mid) {
            for eid in eids {
                if eid.chars().count() >= 3 && mid.contains(eid.as_str()) {
                    violations.push(json!({
                        "code": "MENTION_ID_LEAKS_ENTITY_ID",
                        "mention_id": mid,
                        "entity_id": eid,
                    }));
                }
            }
        }
    }

    if !doc_ids.is_empty() {
        for c in commits {
            if delta_ids
                .as_ref()
                .is_some_and(|d| !d.contains(&c.commit_id))
            {
                continue;
            }
            for op in &c.ops {
                if let Some((did, _, _, _)) = span_parts(&op.evidence)
                    && !did.is_empty()
                    && !doc_ids.contains(&did)
                {
                    violations.push(json!({
                        "code": "UNKNOWN_DOCUMENT",
                        "table": "commit_ops",
                        "op_id": op.op_id,
                        "doc_id": did,
                    }));
                }
            }
        }
        for (mid, (intro_cid, span)) in &mentions_by_id {
            if delta_ids.as_ref().is_some_and(|d| !d.contains(intro_cid)) {
                continue;
            }
            if let Some((did, _, _, _)) = span_parts(span)
                && !did.is_empty()
                && !doc_ids.contains(&did)
            {
                violations.push(json!({
                    "code": "UNKNOWN_DOCUMENT",
                    "table": "mentions",
                    "mention_id": mid,
                    "doc_id": did,
                }));
            }
        }
    }

    // 3b & 3c. Main branch scope lifecycle + projected referential integrity.
    if let Some(main_tip) = main_tip_commit_id
        && commits_by_id.contains_key(main_tip)
        && !dag_has_cycle
        && let Ok(main_chain) = ancestor_order(&commits_by_id, main_tip)
    {
        let mut open_scopes: HashSet<String> = HashSet::new();
        open_scopes.insert(MAIN_SCOPE_ID.to_owned());
        for crow in &main_chain {
            let mut closed_here = Vec::new();
            for op in &crow.ops {
                if op.op_kind == "OPEN_SCOPE" {
                    open_scopes.insert(op.scope_id.clone());
                } else if op.op_kind == "CLOSE_SCOPE" && op.scope_id != MAIN_SCOPE_ID {
                    closed_here.push(op.scope_id.clone());
                }
            }
            if !open_scopes.contains(&crow.primary_scope_id) {
                violations.push(json!({
                    "code": "COMMIT_IN_CLOSED_OR_UNOPENED_SCOPE",
                    "commit_id": crow.commit_id,
                    "scope_id": crow.primary_scope_id,
                    "reveal_ordinal": crow.reveal_ordinal,
                }));
            }
            for sid in closed_here {
                open_scopes.remove(&sid);
            }
        }

        if let Ok(full_state) = project_commits(
            &commits_by_id,
            cross_branch_lookup,
            main_tip,
            main_tip,
            main_scope_title,
            None,
            None,
            None,
            None,
        ) {
            for (aid, ast) in &full_state.assertions {
                let subj = ast.get("subject_id").and_then(Value::as_str).unwrap_or("");
                let obj = ast.get("object_ref").and_then(Value::as_str).unwrap_or("");
                let subj_vk = ast.get("subject_version_key").and_then(Value::as_str);
                if !full_state.entities.contains_key(subj) && subj_vk.is_none_or(str::is_empty) {
                    violations.push(json!({
                        "code": "DANGLING_ASSERTION_SUBJECT",
                        "assertion_id": aid,
                        "subject_id": subj,
                    }));
                }
                if let Some(svk) = subj_vk
                    && !svk.is_empty()
                    && !full_state.document_version_index.contains_key(svk)
                {
                    violations.push(json!({
                        "code": "UNKNOWN_DOCUMENT_VERSION",
                        "assertion_id": aid,
                        "role": "subject",
                        "subject_id": subj,
                        "subject_version": ast.get("subject_version"),
                        "version_key": svk,
                    }));
                }
                if obj.starts_with("ent_") && !full_state.entities.contains_key(obj) {
                    violations.push(json!({
                        "code": "DANGLING_ASSERTION_OBJECT",
                        "assertion_id": aid,
                        "object_ref": obj,
                    }));
                }
                if let Some(ovk) = ast.get("object_version_key").and_then(Value::as_str)
                    && !ovk.is_empty()
                {
                    if let Some(drec) = full_state.document_version_index.get(ovk) {
                        if drec
                            .get("retracted")
                            .and_then(Value::as_bool)
                            .unwrap_or(false)
                        {
                            violations.push(json!({
                                "code": "RETRACTED_DOCUMENT_VERSION",
                                "assertion_id": aid,
                                "object_ref": obj,
                                "version_key": ovk,
                            }));
                        }
                    } else {
                        violations.push(json!({
                            "code": "UNKNOWN_DOCUMENT_VERSION",
                            "assertion_id": aid,
                            "object_ref": obj,
                            "object_version": ast.get("object_version"),
                            "version_key": ovk,
                        }));
                    }
                }
            }

            for (vk, ret) in &full_state.document_retractions {
                if !full_state.document_version_index.contains_key(vk) {
                    violations.push(json!({
                        "code": "UNKNOWN_DOCUMENT_VERSION",
                        "operation": "RETRACT_DOCUMENT",
                        "version_key": vk,
                        "reason": ret.get("reason").and_then(Value::as_str).unwrap_or(""),
                    }));
                }
            }
            for edge in &full_state.document_supersessions {
                for endpoint in ["from_version_key", "to_version_key"] {
                    let ek = edge.get(endpoint).and_then(Value::as_str).unwrap_or("");
                    if !ek.is_empty() && !full_state.document_version_index.contains_key(ek) {
                        violations.push(json!({
                            "code": "UNKNOWN_DOCUMENT_VERSION",
                            "operation": "SUPERSEDE_DOCUMENT",
                            "version_key": ek,
                        }));
                    }
                }
            }
            for states in full_state.entity_states.values() {
                for item in states {
                    let eid = item.get("entity_id").and_then(Value::as_str).unwrap_or("");
                    if !eid.is_empty() && !full_state.entities.contains_key(eid) {
                        violations.push(json!({
                            "code": "DANGLING_STATE_ENTITY",
                            "entity_id": eid,
                        }));
                    }
                }
            }
            for tr in &full_state.assertion_transitions {
                let taid = tr.get("assertion_id").and_then(Value::as_str).unwrap_or("");
                if !full_state.assertions.contains_key(taid) {
                    violations.push(json!({
                        "code": "DANGLING_TRANSITION_TARGET",
                        "assertion_id": taid,
                    }));
                }
            }
            for (lid, lnk) in &full_state.identity_links {
                let left = lnk.get("left_id").and_then(Value::as_str).unwrap_or("");
                let right = lnk.get("right_id").and_then(Value::as_str).unwrap_or("");
                if !full_state.entities.contains_key(left) {
                    violations.push(json!({
                        "code": "DANGLING_IDENTITY_ENDPOINT",
                        "link_id": lid,
                        "entity_id": left,
                    }));
                }
                if !full_state.entities.contains_key(right) {
                    violations.push(json!({
                        "code": "DANGLING_IDENTITY_ENDPOINT",
                        "link_id": lid,
                        "entity_id": right,
                    }));
                }
            }
            for (jid, _, pk, pid, _) in justifications {
                let bad = (pk == "assertion" && !full_state.assertions.contains_key(pid))
                    || (pk == "mention" && !full_state.mentions.contains_key(pid))
                    || (pk == "document_version"
                        && !full_state.document_version_index.contains_key(pid));
                if bad {
                    violations.push(json!({
                        "code": "DANGLING_JUSTIFICATION_PREMISE",
                        "justification_id": jid,
                        "premise_kind": pk,
                        "premise_id": pid,
                    }));
                }
            }
        }
    }

    // 4. TMS justification cycle check on commit_op dependencies.
    let mut tms_adj: HashMap<String, Vec<String>> = HashMap::new();
    for (_, derived_op_id, pk, pid, _) in justifications {
        if pk == "commit_op" {
            tms_adj
                .entry(pid.clone())
                .or_default()
                .push(derived_op_id.clone());
        }
    }
    if has_cycle(&tms_adj) {
        violations.push(json!({ "code": "TMS_JUSTIFICATION_CYCLE" }));
    }

    // 6. Optional block anchor resolution.
    if let Some(texts) = block_texts {
        let char_slices_ok = |block_text: &str, cs: usize, ce: usize, expected: &str| -> bool {
            let mut it = block_text.char_indices().map(|(b, _)| b);
            let Some(b_start) = it.nth(cs) else {
                return false;
            };
            let b_end = if ce == cs {
                b_start
            } else {
                match block_text[b_start..].char_indices().nth(ce - cs) {
                    Some((rel, _)) => b_start + rel,
                    None if block_text[b_start..].chars().count() == ce - cs => block_text.len(),
                    None => return false,
                }
            };
            sha256_hex(&block_text.as_bytes()[b_start..b_end]) == expected
        };

        for c in commits {
            if delta_ids
                .as_ref()
                .is_some_and(|d| !d.contains(&c.commit_id))
            {
                continue;
            }
            for op in &c.ops {
                if let Some(expected) = op.evidence.get("quote_sha256").and_then(Value::as_str)
                    && let Some((did, bid, cs, ce)) = span_parts(&op.evidence)
                {
                    let ok = cs >= 0
                        && ce > cs
                        && texts.get(&bid).is_some_and(|txt| {
                            char_slices_ok(txt, cs as usize, ce as usize, expected)
                        });
                    if !ok {
                        violations.push(json!({
                            "code": "ANCHOR_RESOLUTION_MISMATCH",
                            "table": "commit_ops",
                            "op_id": op.op_id,
                            "op_kind": op.op_kind,
                            "doc_id": did,
                            "block_id": bid,
                            "char_start": cs,
                            "char_end": ce,
                        }));
                    }
                }
            }
        }
        for (mid, (intro_cid, span)) in &mentions_by_id {
            if delta_ids.as_ref().is_some_and(|d| !d.contains(intro_cid)) {
                continue;
            }
            if let Some(expected) = span.get("quote_sha256").and_then(Value::as_str)
                && let Some((did, bid, cs, ce)) = span_parts(span)
            {
                let ok = cs >= 0
                    && ce > cs
                    && texts
                        .get(&bid)
                        .is_some_and(|txt| char_slices_ok(txt, cs as usize, ce as usize, expected));
                if !ok {
                    violations.push(json!({
                        "code": "ANCHOR_RESOLUTION_MISMATCH",
                        "table": "mentions",
                        "mention_id": mid,
                        "doc_id": did,
                        "block_id": bid,
                        "char_start": cs,
                        "char_end": ce,
                    }));
                }
            }
        }
    }

    // 7. P-SPOILER-09 prefix truncation non-interference checks cleanly in Rust memory!
    let mut checked_horizons = 0usize;
    let mut checked_char_cutoffs = 0usize;

    let delta_ordinals: Option<HashSet<u64>> = delta_ids.as_ref().map(|d| {
        commits
            .iter()
            .filter(|c| d.contains(&c.commit_id))
            .map(|c| c.reveal_ordinal)
            .collect()
    });
    let min_delta_ord = delta_ordinals
        .as_ref()
        .and_then(|s| s.iter().copied().min());

    let skip_spoiler = delta_ids.as_ref().is_some_and(HashSet::is_empty);
    if !skip_spoiler
        && !dag_has_cycle
        && let Some(main_tip) = main_tip_commit_id
    {
        if check_horizons {
            let mut all_ords: BTreeSet<u64> = commits.iter().map(|c| c.reveal_ordinal).collect();
            if let Some(ref filt) = delta_ordinals {
                all_ords.retain(|o| filt.contains(o));
            }
            let ord_vec: Vec<u64> = all_ords.into_iter().collect();
            for h in sample_sorted(&ord_vec, max_horizons) {
                if let Ok(full_state) = project_commits(
                    &commits_by_id,
                    cross_branch_lookup,
                    main_tip,
                    main_tip,
                    main_scope_title,
                    Some(h),
                    None,
                    None,
                    None,
                ) {
                    let tip_id = full_state
                        .applied_commit_ids
                        .last()
                        .map(String::as_str)
                        .unwrap_or(main_tip);
                    let prefix_commits: Vec<&KernelCommit> =
                        commits.iter().filter(|c| c.reveal_ordinal <= h).collect();
                    let prefix_map: HashMap<&str, &KernelCommit> = prefix_commits
                        .iter()
                        .map(|&c| (c.commit_id.as_str(), c))
                        .collect();
                    let prefix_res = project_commits(
                        &prefix_map,
                        cross_branch_lookup,
                        tip_id,
                        tip_id,
                        main_scope_title,
                        Some(h),
                        None,
                        None,
                        None,
                    );
                    checked_horizons += 1;
                    if let Ok(prefix_state) = prefix_res
                        && full_state.state_hash != prefix_state.state_hash
                    {
                        violations.push(json!({
                            "code": "P_SPOILER_09_NON_INTERFERENCE_FAILURE",
                            "reveal_ordinal": h,
                            "full_hash": full_state.state_hash,
                            "prefix_hash": prefix_state.state_hash,
                        }));
                    }
                }
            }
        }

        if check_char_cutoffs && let Ok(main_chain) = ancestor_order(&commits_by_id, main_tip) {
            let mut cutoff_set: BTreeSet<(u64, u64)> = BTreeSet::new();
            for c in &main_chain {
                let r_ord = c.reveal_ordinal;
                if min_delta_ord.is_none_or(|m| r_ord >= m) {
                    if let Some(ce) = c.reveal_char_end {
                        cutoff_set.insert((r_ord, ce));
                    }
                    for op in &c.ops {
                        if let Some(raw_ce) = op.evidence.get("char_end").and_then(Value::as_u64) {
                            cutoff_set.insert((r_ord, raw_ce));
                        }
                    }
                }
            }
            let cutoff_vec: Vec<(u64, u64)> = cutoff_set.into_iter().collect();
            for (ord, char_cutoff) in sample_sorted(&cutoff_vec, max_char_cutoffs) {
                let included: Vec<&KernelCommit> = main_chain
                    .iter()
                    .copied()
                    .filter(|c| c.reveal_ordinal <= ord)
                    .collect();
                if included.is_empty() {
                    continue;
                }
                let tip_id = &included[included.len() - 1].commit_id;
                if let Ok(full_state) = project_commits(
                    &commits_by_id,
                    cross_branch_lookup,
                    main_tip,
                    main_tip,
                    main_scope_title,
                    Some(ord),
                    Some(char_cutoff),
                    None,
                    None,
                ) {
                    let prefix_clones: Vec<KernelCommit> = included
                        .iter()
                        .map(|c| {
                            let mut clone = (*c).clone();
                            clone.ops = c
                                .ops
                                .iter()
                                .filter_map(|op| clip_op_for_prefix(op, char_cutoff))
                                .collect();
                            clone
                        })
                        .collect();
                    let prefix_map: HashMap<&str, &KernelCommit> = prefix_clones
                        .iter()
                        .map(|c| (c.commit_id.as_str(), c))
                        .collect();
                    let prefix_res = project_commits(
                        &prefix_map,
                        cross_branch_lookup,
                        tip_id,
                        tip_id,
                        main_scope_title,
                        Some(ord),
                        None,
                        None,
                        None,
                    );
                    checked_char_cutoffs += 1;
                    if let Ok(prefix_state) = prefix_res
                        && full_state.state_hash != prefix_state.state_hash
                    {
                        violations.push(json!({
                            "code": "CHAR_CUTOFF_NON_INTERFERENCE_FAILURE",
                            "reveal_ordinal": ord,
                            "max_char_end": char_cutoff,
                            "full_state_hash": full_state.state_hash,
                            "prefix_state_hash": prefix_state.state_hash,
                        }));
                    }
                }
            }
        }
    }

    KernelDoctorReport {
        ok: violations.is_empty(),
        violations,
        checked_commits: delta_ids.map_or(commits.len(), |d| d.len()),
        checked_horizons,
        checked_char_cutoffs,
    }
}

/// Convert raw tuples to TMS justification vector for engine calls.
pub type RawJustificationTuple = (String, String, String, String, String);
pub type TmsAdjMap = HashMap<(String, String), Vec<IndexedJustificationEdge>>;
