// SPDX-License-Identifier: Apache-2.0
//! Full 18-op deterministic Sans-I/O Commit-DAG projector, Valid-Time filter, and GraphDiff.

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::str::FromStr;

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

use crate::types::{
    KernelCommit, KernelOp, MAIN_SCOPE_ID, OpKind, authority_rank,
    canonical_json_hash_serializable, document_version_key, identity_epistemic_rank,
    validate_iso_date,
};

#[derive(Serialize)]
struct CanonicalStateRef<'a> {
    applied_commit_ids: &'a [String],
    as_of: &'a Option<String>,
    assertion_transitions: &'a [Value],
    assertions: &'a BTreeMap<String, Value>,
    document_retractions: &'a BTreeMap<String, Value>,
    document_supersessions: &'a [Value],
    document_version_index: &'a BTreeMap<String, Value>,
    document_versions: &'a BTreeMap<String, Vec<Value>>,
    documents: &'a BTreeMap<String, Value>,
    entities: &'a BTreeMap<String, Value>,
    entity_names: &'a BTreeMap<String, Value>,
    entity_states: &'a BTreeMap<String, Vec<Value>>,
    identity_clusters: &'a BTreeMap<String, String>,
    identity_links: &'a BTreeMap<String, Value>,
    mention_bindings: &'a BTreeMap<String, Value>,
    mentions: &'a BTreeMap<String, Value>,
    scope_citations: &'a [Value],
    scopes: &'a BTreeMap<String, Value>,
    superseded_ops: &'a BTreeMap<String, String>,
}

/// Result of projecting a commit DAG at a `(rev, horizon, as_of, scope_filter)` slice.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FullProjectedState {
    pub rev: String,
    pub max_reveal_ordinal: Option<u64>,
    pub as_of: Option<String>,
    pub scopes: BTreeMap<String, Value>,
    pub scope_citations: Vec<Value>,
    pub documents: BTreeMap<String, Value>,
    pub document_versions: BTreeMap<String, Vec<Value>>,
    pub document_version_index: BTreeMap<String, Value>,
    pub document_retractions: BTreeMap<String, Value>,
    pub document_supersessions: Vec<Value>,
    pub entities: BTreeMap<String, Value>,
    pub entity_names: BTreeMap<String, Value>,
    pub mentions: BTreeMap<String, Value>,
    pub mention_bindings: BTreeMap<String, Value>,
    pub entity_states: BTreeMap<String, Vec<Value>>,
    pub assertions: BTreeMap<String, Value>,
    pub assertion_transitions: Vec<Value>,
    pub identity_links: BTreeMap<String, Value>,
    pub identity_clusters: BTreeMap<String, String>,
    pub superseded_ops: BTreeMap<String, String>,
    pub applied_commit_ids: Vec<String>,
    pub state_hash: String,
}

/// Diff between two projected states matching Python `diff_states`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct StateDiff {
    pub from_rev: String,
    pub to_rev: String,
    pub from_state_hash: String,
    pub to_state_hash: String,
    pub added_entities: Vec<String>,
    pub removed_entities: Vec<String>,
    pub added_assertions: Vec<String>,
    pub removed_assertions: Vec<String>,
    pub transitioned_assertions: Vec<Value>,
    pub added_identity_links: Vec<String>,
    pub scope_changes: Vec<Value>,
}

/// Internal version ordering state keeping shared-reference mutation semantics across documents.
struct StateBuilder {
    scopes: BTreeMap<String, Value>,
    scope_citations: Vec<Value>,
    /// Preserves insertion order per `doc_id` using `version_key` strings pointing into `doc_ver_index`.
    doc_version_order: BTreeMap<String, Vec<String>>,
    /// Tracks latest registered `version_key` per `doc_id` (updated before `RETRACT` mutations and doc selection).
    latest_doc_vkey: BTreeMap<String, String>,
    doc_ver_index: BTreeMap<String, Value>,
    doc_retractions: BTreeMap<String, Value>,
    doc_supersessions: Vec<Value>,
    entities: BTreeMap<String, Value>,
    entity_insertion_order: HashMap<String, usize>,
    entity_names: BTreeMap<String, Value>,
    mentions: BTreeMap<String, Value>,
    mention_bindings: BTreeMap<String, Value>,
    entity_states: BTreeMap<String, Vec<Value>>,
    assertions: BTreeMap<String, Value>,
    assertion_transitions: Vec<Value>,
    identity_links: BTreeMap<String, Value>,
    superseded_ops: BTreeMap<String, String>,
    applied_commit_ids: Vec<String>,
}

impl StateBuilder {
    fn new(main_title: &str, opened_commit_id: &str) -> Self {
        let mut scopes = BTreeMap::new();
        scopes.insert(
            MAIN_SCOPE_ID.to_owned(),
            json!({
                "scope_id": MAIN_SCOPE_ID,
                "scope_kind": "main",
                "parent_scope_id": null,
                "title": main_title,
                "status": "active",
                "opened_commit_id": opened_commit_id,
                "reveal_ordinal": 0,
            }),
        );
        Self {
            scopes,
            scope_citations: Vec::new(),
            doc_version_order: BTreeMap::new(),
            latest_doc_vkey: BTreeMap::new(),
            doc_ver_index: BTreeMap::new(),
            doc_retractions: BTreeMap::new(),
            doc_supersessions: Vec::new(),
            entities: BTreeMap::new(),
            entity_insertion_order: HashMap::new(),
            entity_names: BTreeMap::new(),
            mentions: BTreeMap::new(),
            mention_bindings: BTreeMap::new(),
            entity_states: BTreeMap::new(),
            assertions: BTreeMap::new(),
            assertion_transitions: Vec::new(),
            identity_links: BTreeMap::new(),
            superseded_ops: BTreeMap::new(),
            applied_commit_ids: Vec::new(),
        }
    }

    fn insert_entity(&mut self, eid: String, record: Value) {
        if !self.entities.contains_key(&eid) {
            let order = self.entity_insertion_order.len();
            self.entity_insertion_order.insert(eid.clone(), order);
            self.entities.insert(eid, record);
        }
    }
}

/// Read `char_end` from an evidence map; defaults to `0` if omitted/null (matches Python `_evidence_is_visible`).
pub fn evidence_char_end(evidence: &Map<String, Value>) -> u64 {
    evidence
        .get("char_end")
        .and_then(|v| {
            v.as_u64()
                .or_else(|| v.as_i64().and_then(|n| u64::try_from(n).ok()))
        })
        .unwrap_or(0)
}

/// Ordinal + character ceiling visibility rule matching `OrdinalHorizonPolicy.is_visible`.
pub fn evidence_is_visible(
    horizon_ordinal: u64,
    max_char_end: Option<u64>,
    reveal_ordinal: u64,
    evidence: &Map<String, Value>,
) -> bool {
    if reveal_ordinal > horizon_ordinal {
        return false;
    }
    if let Some(limit) = max_char_end {
        return evidence_char_end(evidence) <= limit;
    }
    true
}

/// Topological + `(depth, reveal_ordinal, commit_id)` ordering of all ancestors of `tip`.
pub fn ancestor_order<'a>(
    commits_by_id: &HashMap<&'a str, &'a KernelCommit>,
    tip: &'a str,
) -> Result<Vec<&'a KernelCommit>, &'static str> {
    if !commits_by_id.contains_key(tip) {
        return Err("MISSING_COMMIT");
    }
    let mut pending: HashMap<&'a str, (usize, usize)> = HashMap::new();
    let mut children: HashMap<&'a str, Vec<&'a str>> = HashMap::new();
    let mut stack = vec![tip];
    let mut ready = Vec::new();

    while let Some(cid) = stack.pop() {
        if pending.contains_key(cid) {
            continue;
        }
        let commit = *commits_by_id.get(cid).ok_or("MISSING_COMMIT")?;
        pending.insert(cid, (commit.parent_ids.len(), 0));
        if commit.parent_ids.is_empty() {
            ready.push(cid);
        }
        let mut seen = HashSet::new();
        for parent in &commit.parent_ids {
            let p = parent.as_str();
            if !seen.insert(p) {
                return Err("INVALID_DAG");
            }
            if !commits_by_id.contains_key(p) {
                return Err("MISSING_COMMIT");
            }
            children.entry(p).or_default().push(cid);
            stack.push(p);
        }
    }

    let mut ordered: Vec<(usize, u64, &'a str, &'a KernelCommit)> =
        Vec::with_capacity(pending.len());
    while let Some(cid) = ready.pop() {
        let (_, depth) = pending[cid];
        let commit = commits_by_id[cid];
        ordered.push((depth, commit.reveal_ordinal, cid, commit));
        if let Some(kids) = children.get(cid) {
            for &kid in kids {
                let (left, kid_depth) = pending.get_mut(kid).ok_or("INVALID_DAG")?;
                *kid_depth = (*kid_depth).max(depth + 1);
                *left -= 1;
                if *left == 0 {
                    ready.push(kid);
                }
            }
        }
    }
    if ordered.len() != pending.len() {
        return Err("INVALID_DAG");
    }
    ordered.sort_unstable_by(|a, b| (a.0, a.1, a.2).cmp(&(b.0, b.1, b.2)));
    Ok(ordered.into_iter().map(|(_, _, _, c)| c).collect())
}

fn str_or<'a>(map: &'a Map<String, Value>, key: &str, default: &'a str) -> &'a str {
    map.get(key).and_then(Value::as_str).unwrap_or(default)
}

fn opt_str<'a>(map: &'a Map<String, Value>, key: &str) -> Option<&'a str> {
    map.get(key).and_then(Value::as_str)
}

fn value_or_null(map: &Map<String, Value>, key: &str) -> Value {
    map.get(key).cloned().unwrap_or(Value::Null)
}

/// Mutable view passed to custom `SplitPolicy` hooks during `SPLIT_ENTITY` replay.
pub struct SplitStateMut<'a> {
    pub entities: &'a mut BTreeMap<String, Value>,
    pub entity_names: &'a mut BTreeMap<String, Value>,
    pub mentions: &'a mut BTreeMap<String, Value>,
    pub mention_bindings: &'a mut BTreeMap<String, Value>,
    pub entity_states: &'a mut BTreeMap<String, Vec<Value>>,
    pub assertions: &'a mut BTreeMap<String, Value>,
    pub entity_insertion_order: &'a mut HashMap<String, usize>,
}

/// Optional host profile callbacks when caller uses custom non-generic policies.
pub trait ProjectionHooks {
    fn is_visible(
        &mut self,
        horizon_ordinal: u64,
        max_char_end: Option<u64>,
        reveal_ordinal: u64,
        evidence: &Map<String, Value>,
    ) -> Result<bool, &'static str> {
        Ok(evidence_is_visible(
            horizon_ordinal,
            max_char_end,
            reveal_ordinal,
            evidence,
        ))
    }

    fn has_custom_split(&self) -> bool {
        false
    }

    fn apply_custom_split(
        &mut self,
        _state: &mut SplitStateMut<'_>,
        _scope_id: &str,
        _payload: &Map<String, Value>,
        _reveal_ordinal: u64,
        _commit_id: &str,
    ) -> Result<(), &'static str> {
        Ok(())
    }

    fn has_custom_authority(&self) -> bool {
        false
    }

    fn select_authority_document(
        &mut self,
        _candidates: &[Value],
    ) -> Result<Option<Value>, &'static str> {
        Ok(None)
    }
}

/// Zero-overhead default hooks for standard `OrdinalHorizonPolicy`, `GenericSplitPolicy`, `SimpleAuthorityPolicy`.
pub struct DefaultProjectionHooks;
impl ProjectionHooks for DefaultProjectionHooks {}

#[allow(clippy::too_many_arguments)]
fn apply_op(
    op_id: &str,
    op_kind: OpKind,
    scope_id: &str,
    target_id: &str,
    payload: &Map<String, Value>,
    evidence: &Map<String, Value>,
    commit_id: &str,
    reveal_ordinal: u64,
    horizon_ordinal: u64,
    max_char_end: Option<u64>,
    state: &mut StateBuilder,
    op_index: &HashMap<String, (u64, Cow<'_, KernelOp>)>,
    cross_branch_lookup: Option<&HashMap<String, (u64, KernelOp)>>,
    hooks: &mut dyn ProjectionHooks,
) -> Result<(), &'static str> {
    match op_kind {
        OpKind::RegisterDocument => {
            let doc_id = opt_str(payload, "doc_id").unwrap_or(target_id);
            let version = opt_str(payload, "version").unwrap_or("");
            let Some(vkey) = document_version_key(doc_id, version) else {
                return Ok(());
            };
            let record = json!({
                "doc_id": doc_id,
                "version": version,
                "version_key": vkey,
                "effective_from": value_or_null(payload, "effective_from"),
                "effective_to": value_or_null(payload, "effective_to"),
                "authority": value_or_null(payload, "authority"),
                "content_sha256": str_or(payload, "content_sha256", ""),
                "metadata": payload.get("metadata").cloned().unwrap_or_else(|| json!({})),
                "introduced_commit_id": commit_id,
                "reveal_ordinal": reveal_ordinal,
            });
            state.doc_ver_index.insert(vkey.clone(), record);
            state
                .doc_version_order
                .entry(doc_id.to_owned())
                .or_default()
                .push(vkey.clone());
            state.latest_doc_vkey.insert(doc_id.to_owned(), vkey);
        }
        OpKind::RetractDocument => {
            let doc_id = str_or(payload, "doc_id", "");
            let version = str_or(payload, "version", "");
            let Some(vkey) = document_version_key(doc_id, version) else {
                return Ok(());
            };
            let reason = str_or(payload, "reason", "");
            let content_removed = payload
                .get("content_removed")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            if let Some(Value::Object(existing)) = state.doc_ver_index.get_mut(&vkey) {
                existing.insert("retracted".to_owned(), Value::Bool(true));
                existing.insert(
                    "retraction_reason".to_owned(),
                    Value::String(reason.to_owned()),
                );
                existing.insert(
                    "retracted_commit_id".to_owned(),
                    Value::String(commit_id.to_owned()),
                );
                existing.insert(
                    "retracted_reveal_ordinal".to_owned(),
                    Value::from(reveal_ordinal),
                );
                existing.insert("content_removed".to_owned(), Value::Bool(content_removed));
                existing.insert("tombstone".to_owned(), Value::Bool(true));
            }
            state.doc_retractions.insert(
                vkey.clone(),
                json!({
                    "version_key": vkey,
                    "doc_id": doc_id,
                    "version": version,
                    "reason": reason,
                    "content_removed": content_removed,
                    "commit_id": commit_id,
                    "reveal_ordinal": reveal_ordinal,
                }),
            );
        }
        OpKind::SupersedeDocument => {
            let doc_id = str_or(payload, "doc_id", "");
            let from_ver = str_or(payload, "from_version", "");
            let to_ver = str_or(payload, "to_version", "");
            if let (Some(from_key), Some(to_key)) = (
                document_version_key(doc_id, from_ver),
                document_version_key(doc_id, to_ver),
            ) {
                state.doc_supersessions.push(json!({
                    "doc_id": doc_id,
                    "from_version_key": from_key,
                    "to_version_key": to_key,
                    "reason": str_or(payload, "reason", ""),
                    "effective_from": value_or_null(payload, "effective_from"),
                    "commit_id": commit_id,
                    "reveal_ordinal": reveal_ordinal,
                }));
            }
        }
        OpKind::OpenScope => {
            let title = opt_str(payload, "title")
                .or_else(|| opt_str(payload, "label"))
                .unwrap_or(scope_id);
            state.scopes.insert(
                scope_id.to_owned(),
                json!({
                    "scope_id": scope_id,
                    "scope_kind": str_or(payload, "scope_kind", "main"),
                    "parent_scope_id": value_or_null(payload, "parent_scope_id"),
                    "title": title,
                    "status": str_or(payload, "lifecycle", "active"),
                    "opened_commit_id": commit_id,
                    "reveal_ordinal": reveal_ordinal,
                }),
            );
        }
        OpKind::CloseScope => {
            let resolution = str_or(payload, "resolution_status", "popped");
            let mut existing = state
                .scopes
                .get(scope_id)
                .and_then(Value::as_object)
                .cloned()
                .unwrap_or_else(|| {
                    let mut m = Map::new();
                    m.insert("scope_id".to_owned(), Value::String(scope_id.to_owned()));
                    m
                });
            existing.insert("status".to_owned(), Value::String(resolution.to_owned()));
            existing.insert(
                "closed_commit_id".to_owned(),
                Value::String(commit_id.to_owned()),
            );
            state
                .scopes
                .insert(scope_id.to_owned(), Value::Object(existing));
        }
        OpKind::CiteScope => {
            let mut citation = Map::new();
            citation.insert("op_id".to_owned(), Value::String(op_id.to_owned()));
            citation.insert(
                "from_scope_id".to_owned(),
                Value::String(str_or(payload, "from_scope_id", "").to_owned()),
            );
            citation.insert(
                "target_scope_id".to_owned(),
                Value::String(str_or(payload, "target_scope_id", "").to_owned()),
            );
            citation.insert(
                "citation_kind".to_owned(),
                Value::String(str_or(payload, "citation_kind", "").to_owned()),
            );
            citation.insert("anchor_id".to_owned(), value_or_null(payload, "anchor_id"));
            citation.insert("reveal_ordinal".to_owned(), Value::from(reveal_ordinal));
            if let Some(teid) = payload.get("target_entity_id")
                && !teid.is_null()
            {
                citation.insert("target_entity_id".to_owned(), teid.clone());
            }
            state.scope_citations.push(Value::Object(citation));
        }
        OpKind::AddEntity => {
            let eid = opt_str(payload, "entity_id")
                .filter(|s| !s.is_empty())
                .unwrap_or(target_id);
            state.insert_entity(
                eid.to_owned(),
                json!({
                    "entity_id": eid,
                    "entity_type": str_or(payload, "entity_type", "ENTITY"),
                    "scope_id": scope_id,
                    "canonical_name_id": value_or_null(payload, "canonical_name_id"),
                    "demoted_descriptor": false,
                    "introduced_commit_id": commit_id,
                    "first_reveal": reveal_ordinal,
                }),
            );
        }
        OpKind::AddName => {
            let nid = opt_str(payload, "name_id")
                .filter(|s| !s.is_empty())
                .unwrap_or(target_id);
            if !state.entity_names.contains_key(nid) {
                state.entity_names.insert(
                    nid.to_owned(),
                    json!({
                        "name_id": nid,
                        "entity_id": str_or(payload, "entity_id", ""),
                        "display_text": str_or(payload, "display_text", ""),
                        "name_kind": str_or(payload, "name_kind", "alias"),
                        "scope_id": scope_id,
                        "first_reveal": reveal_ordinal,
                        "evidence": Value::Object(evidence.clone()),
                    }),
                );
            }
        }
        OpKind::AddMention => {
            let mid = opt_str(payload, "mention_id")
                .filter(|s| !s.is_empty())
                .unwrap_or(target_id);
            if !state.mentions.contains_key(mid) {
                state.mentions.insert(
                    mid.to_owned(),
                    json!({
                        "mention_id": mid,
                        "scope_id": scope_id,
                        "source_span": payload.get("source_span").cloned().unwrap_or_else(|| json!({})),
                        "surface": str_or(payload, "surface", ""),
                        "mention_kind": str_or(payload, "mention_kind", "name"),
                        "introduced_commit_id": commit_id,
                        "reveal_ordinal": reveal_ordinal,
                    }),
                );
            }
            if !state.mention_bindings.contains_key(mid) {
                let eid = payload.get("entity_id").cloned().unwrap_or(Value::Null);
                let bound_status = if eid.is_null() {
                    "unresolved"
                } else {
                    "active"
                };
                state.mention_bindings.insert(
                    mid.to_owned(),
                    json!({
                        "mention_id": mid,
                        "entity_id": eid,
                        "binding_status": bound_status,
                        "commit_id": commit_id,
                        "reveal_ordinal": reveal_ordinal,
                    }),
                );
            }
        }
        OpKind::BindMention => {
            let mid = opt_str(payload, "mention_id")
                .filter(|s| !s.is_empty())
                .unwrap_or(target_id);
            let eid = payload.get("entity_id").cloned().unwrap_or(Value::Null);
            let status = opt_str(payload, "binding_status").unwrap_or_else(|| {
                if eid.is_null() {
                    "unresolved"
                } else {
                    "active"
                }
            });
            state.mention_bindings.insert(
                mid.to_owned(),
                json!({
                    "mention_id": mid,
                    "entity_id": eid,
                    "binding_status": status,
                    "commit_id": commit_id,
                    "reveal_ordinal": reveal_ordinal,
                }),
            );
        }
        OpKind::DemoteDescriptor => {
            let eid = opt_str(payload, "entity_id")
                .filter(|s| !s.is_empty())
                .unwrap_or(target_id);
            if let Some(Value::Object(existing)) = state.entities.get_mut(eid) {
                existing.insert("demoted_descriptor".to_owned(), Value::Bool(true));
                existing.insert(
                    "demote_reason".to_owned(),
                    Value::String(str_or(payload, "reason", "descriptor").to_owned()),
                );
            }
        }
        OpKind::SetEntityState => {
            let eid = opt_str(payload, "entity_id")
                .filter(|s| !s.is_empty())
                .unwrap_or(target_id);
            let skey = str_or(payload, "state_key", "");
            let composite = format!("{eid}:{scope_id}:{skey}");
            state
                .entity_states
                .entry(composite)
                .or_default()
                .push(json!({
                    "op_id": op_id,
                    "entity_id": eid,
                    "scope_id": scope_id,
                    "state_key": skey,
                    "state_val": payload.get("state_val").cloned().unwrap_or(Value::Null),
                    "commit_id": commit_id,
                    "reveal_ordinal": reveal_ordinal,
                    "evidence": Value::Object(evidence.clone()),
                }));
        }
        OpKind::AddAssertion => {
            let aid = opt_str(payload, "assertion_id")
                .filter(|s| !s.is_empty())
                .unwrap_or(target_id);
            let subject_id = str_or(payload, "subject_id", "");
            let object_ref = str_or(payload, "object_ref", "");
            let evidence_kind = str_or(payload, "evidence_kind", "source").to_ascii_lowercase();
            let mut rec = Map::new();
            rec.insert("assertion_id".to_owned(), Value::String(aid.to_owned()));
            rec.insert("scope_id".to_owned(), Value::String(scope_id.to_owned()));
            rec.insert(
                "subject_id".to_owned(),
                Value::String(subject_id.to_owned()),
            );
            rec.insert(
                "predicate".to_owned(),
                Value::String(str_or(payload, "predicate", "").to_owned()),
            );
            rec.insert(
                "object_ref".to_owned(),
                Value::String(object_ref.to_owned()),
            );
            rec.insert(
                "epistemic_status".to_owned(),
                Value::String(str_or(payload, "epistemic_status", "OBSERVED").to_owned()),
            );
            rec.insert("evidence_kind".to_owned(), Value::String(evidence_kind));
            rec.insert(
                "mention_ids".to_owned(),
                payload
                    .get("mention_ids")
                    .cloned()
                    .unwrap_or_else(|| json!([])),
            );
            rec.insert(
                "qualifier".to_owned(),
                payload
                    .get("qualifier")
                    .cloned()
                    .unwrap_or_else(|| json!({})),
            );
            rec.insert(
                "effective_from".to_owned(),
                value_or_null(payload, "effective_from"),
            );
            rec.insert(
                "effective_to".to_owned(),
                value_or_null(payload, "effective_to"),
            );
            rec.insert("reveal_ordinal".to_owned(), Value::from(reveal_ordinal));
            rec.insert("commit_id".to_owned(), Value::String(commit_id.to_owned()));
            rec.insert("evidence".to_owned(), Value::Object(evidence.clone()));
            if let Some(obj_ver) = opt_str(payload, "object_version")
                && !obj_ver.is_empty()
            {
                rec.insert(
                    "object_version".to_owned(),
                    Value::String(obj_ver.to_owned()),
                );
                if let Some(vk) = document_version_key(object_ref, obj_ver) {
                    rec.insert("object_version_key".to_owned(), Value::String(vk));
                }
            }
            if let Some(subj_ver) = opt_str(payload, "subject_version")
                && !subj_ver.is_empty()
            {
                rec.insert(
                    "subject_version".to_owned(),
                    Value::String(subj_ver.to_owned()),
                );
                if let Some(vk) = document_version_key(subject_id, subj_ver) {
                    rec.insert("subject_version_key".to_owned(), Value::String(vk));
                }
            }
            state.assertions.insert(aid.to_owned(), Value::Object(rec));
        }
        OpKind::TransitionAssertion => {
            let aid = opt_str(payload, "assertion_id")
                .filter(|s| !s.is_empty())
                .unwrap_or(target_id);
            let to_status = str_or(payload, "to_status", "");
            let from_status = if let Some(Value::Object(existing)) = state.assertions.get_mut(aid) {
                let prev = existing
                    .get("epistemic_status")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_owned();
                existing.insert(
                    "epistemic_status".to_owned(),
                    Value::String(to_status.to_owned()),
                );
                prev
            } else {
                String::new()
            };
            let tid = opt_str(payload, "transition_id").unwrap_or(op_id);
            state.assertion_transitions.push(json!({
                "transition_id": tid,
                "assertion_id": aid,
                "from_status": from_status,
                "to_status": to_status,
                "reason": str_or(payload, "reason", ""),
                "commit_id": commit_id,
                "reveal_ordinal": reveal_ordinal,
                "evidence": Value::Object(evidence.clone()),
            }));
        }
        OpKind::LinkIdentity => {
            let lid = opt_str(payload, "link_id")
                .filter(|s| !s.is_empty())
                .unwrap_or(target_id);
            let left_id = str_or(payload, "left_id", "");
            let right_id = str_or(payload, "right_id", "");
            let rel = str_or(payload, "relation", "");
            let status = str_or(payload, "epistemic_status", "OBSERVED");
            let pair = if left_id <= right_id {
                (left_id, right_id)
            } else {
                (right_id, left_id)
            };
            let new_rank = identity_epistemic_rank(status);
            for existing in state.identity_links.values_mut() {
                if let Value::Object(map) = existing {
                    let e_left = map.get("left_id").and_then(Value::as_str).unwrap_or("");
                    let e_right = map.get("right_id").and_then(Value::as_str).unwrap_or("");
                    let e_pair = if e_left <= e_right {
                        (e_left, e_right)
                    } else {
                        (e_right, e_left)
                    };
                    let e_rel = map.get("relation").and_then(Value::as_str).unwrap_or("");
                    let already_sup = map
                        .get("superseded_by")
                        .is_some_and(|v| !v.is_null() && v.as_str() != Some(""));
                    let e_status = map
                        .get("epistemic_status")
                        .and_then(Value::as_str)
                        .unwrap_or("");
                    if e_pair == pair
                        && e_rel != rel
                        && !already_sup
                        && identity_epistemic_rank(e_status) < new_rank
                    {
                        map.insert("superseded_by".to_owned(), Value::String(lid.to_owned()));
                    }
                }
            }
            state.identity_links.insert(
                lid.to_owned(),
                json!({
                    "link_id": lid,
                    "scope_id": scope_id,
                    "left_id": left_id,
                    "right_id": right_id,
                    "relation": rel,
                    "epistemic_status": status,
                    "frame_id": value_or_null(payload, "frame_id"),
                    "commit_id": commit_id,
                    "reveal_ordinal": reveal_ordinal,
                }),
            );
        }
        OpKind::SplitEntity => {
            let source_id = str_or(payload, "source_entity_id", "");
            let new_id = str_or(payload, "new_entity_id", "");
            if source_id.is_empty() || new_id.is_empty() {
                return Ok(());
            }
            if hooks.has_custom_split() {
                let before_keys: Vec<String> = state.entities.keys().cloned().collect();
                let mut view = SplitStateMut {
                    entities: &mut state.entities,
                    entity_names: &mut state.entity_names,
                    mentions: &mut state.mentions,
                    mention_bindings: &mut state.mention_bindings,
                    entity_states: &mut state.entity_states,
                    assertions: &mut state.assertions,
                    entity_insertion_order: &mut state.entity_insertion_order,
                };
                hooks.apply_custom_split(
                    &mut view,
                    scope_id,
                    payload,
                    reveal_ordinal,
                    commit_id,
                )?;
                for k in state.entities.keys() {
                    if !state.entity_insertion_order.contains_key(k) && !before_keys.contains(k) {
                        let next_ord = state.entity_insertion_order.len();
                        state.entity_insertion_order.insert(k.clone(), next_ord);
                    }
                }
                return Ok(());
            }
            let source_type = state
                .entities
                .get(source_id)
                .and_then(|v| v.get("entity_type"))
                .and_then(Value::as_str)
                .unwrap_or("ENTITY")
                .to_owned();
            let new_type = opt_str(payload, "new_entity_type")
                .unwrap_or(&source_type)
                .to_owned();
            if !state.entities.contains_key(new_id) {
                state.insert_entity(
                    new_id.to_owned(),
                    json!({
                        "entity_id": new_id,
                        "entity_type": new_type,
                        "scope_id": scope_id,
                        "canonical_name_id": value_or_null(payload, "new_canonical_name_id"),
                        "demoted_descriptor": false,
                        "introduced_commit_id": commit_id,
                        "first_reveal": reveal_ordinal,
                        "split_from_entity_id": source_id,
                    }),
                );
            }
            if let Some(mids) = payload
                .get("reassigned_mention_ids")
                .and_then(Value::as_array)
            {
                let mut sorted_mids: Vec<&str> = mids.iter().filter_map(Value::as_str).collect();
                sorted_mids.sort_unstable();
                for mid in sorted_mids {
                    state.mention_bindings.insert(
                        mid.to_owned(),
                        json!({
                            "mention_id": mid,
                            "entity_id": new_id,
                            "binding_status": "rebound",
                            "commit_id": commit_id,
                            "reveal_ordinal": reveal_ordinal,
                        }),
                    );
                }
            }
            if let Some(aids) = payload
                .get("reassign_assertion_ids")
                .and_then(Value::as_array)
            {
                for aid in aids.iter().filter_map(Value::as_str) {
                    if let Some(Value::Object(asrt)) = state.assertions.get_mut(aid) {
                        if asrt.get("subject_id").and_then(Value::as_str) == Some(source_id) {
                            asrt.insert("subject_id".to_owned(), Value::String(new_id.to_owned()));
                        }
                        if asrt.get("object_ref").and_then(Value::as_str) == Some(source_id) {
                            asrt.insert("object_ref".to_owned(), Value::String(new_id.to_owned()));
                        }
                    }
                }
            }
            if let Some(nids) = payload.get("reassign_name_ids").and_then(Value::as_array) {
                for nid in nids.iter().filter_map(Value::as_str) {
                    if let Some(Value::Object(name)) = state.entity_names.get_mut(nid) {
                        name.insert("entity_id".to_owned(), Value::String(new_id.to_owned()));
                    }
                }
            }
        }
        OpKind::CherryPickOp => {
            let source_op_id = str_or(payload, "source_op_id", "");
            let target_scope = opt_str(payload, "target_scope_id").unwrap_or(scope_id);
            let inheritance_kind = str_or(payload, "inheritance_kind", "carry_over");
            let found: Option<(u64, &KernelOp)> = op_index
                .get(source_op_id)
                .map(|(ord, c)| (*ord, c.as_ref()))
                .or_else(|| {
                    cross_branch_lookup
                        .and_then(|m| m.get(source_op_id))
                        .map(|(ord, k)| (*ord, k))
                });
            let Some((src_ord, src_op)) = found else {
                return Ok(());
            };
            if !hooks.is_visible(horizon_ordinal, max_char_end, src_ord, &src_op.evidence)? {
                return Ok(());
            }
            let Ok(src_kind) = OpKind::from_str(&src_op.op_kind) else {
                return Ok(());
            };
            let mut copied_payload = src_op.payload.clone();
            copied_payload.insert(
                "inherited_from_op_id".to_owned(),
                Value::String(source_op_id.to_owned()),
            );
            copied_payload.insert(
                "inheritance_kind".to_owned(),
                Value::String(inheritance_kind.to_owned()),
            );
            let mut new_target = src_op.target_id.clone();
            if src_kind == OpKind::AddAssertion {
                let base_aid = copied_payload
                    .get("assertion_id")
                    .and_then(Value::as_str)
                    .unwrap_or(&src_op.target_id);
                let scoped_aid = format!("{base_aid}@{target_scope}");
                new_target = scoped_aid.clone();
                copied_payload.insert("assertion_id".to_owned(), Value::String(scoped_aid));
            }
            let pick_op_id = format!("{op_id}::pick");
            apply_op(
                &pick_op_id,
                src_kind,
                target_scope,
                &new_target,
                &copied_payload,
                &src_op.evidence,
                commit_id,
                reveal_ordinal,
                horizon_ordinal,
                max_char_end,
                state,
                op_index,
                cross_branch_lookup,
                hooks,
            )?;
        }
        OpKind::CorrectCommit => {
            // Handled explicitly in main replay loop over replacement_ops.
        }
    }
    Ok(())
}

fn version_visible_at(record: &Value, as_of: Option<&str>) -> bool {
    let Some(cutoff) = as_of else {
        return true;
    };
    if let Some(eff_from) = record.get("effective_from").and_then(Value::as_str)
        && eff_from > cutoff
    {
        return false;
    }
    if let Some(eff_to) = record.get("effective_to").and_then(Value::as_str)
        && eff_to <= cutoff
    {
        return false;
    }
    true
}

fn supersession_applies(edge: &Value, as_of: Option<&str>) -> bool {
    let Some(cutoff) = as_of else {
        return true;
    };
    match edge.get("effective_from").and_then(Value::as_str) {
        None => true,
        Some(eff_from) => cutoff >= eff_from,
    }
}

type SelectedDocuments = (BTreeMap<String, Value>, BTreeMap<String, Vec<Value>>);

fn select_documents(
    state: &StateBuilder,
    as_of: Option<&str>,
    hooks: &mut dyn ProjectionHooks,
) -> Result<SelectedDocuments, &'static str> {
    let superseded: BTreeSet<&str> = state
        .doc_supersessions
        .iter()
        .filter(|edge| supersession_applies(edge, as_of))
        .filter_map(|edge| edge.get("from_version_key").and_then(Value::as_str))
        .collect();

    let mut document_versions: BTreeMap<String, Vec<Value>> = BTreeMap::new();
    let mut documents: BTreeMap<String, Value> = BTreeMap::new();

    for (doc_id, vkeys) in &state.doc_version_order {
        let mut history = Vec::with_capacity(vkeys.len());
        let mut candidates: Vec<&Value> = Vec::new();
        for vk in vkeys {
            if let Some(rec) = state.doc_ver_index.get(vk) {
                history.push(rec.clone());
                let retracted = rec
                    .get("retracted")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                if !retracted && !superseded.contains(vk.as_str()) && version_visible_at(rec, as_of)
                {
                    candidates.push(rec);
                }
            }
        }
        document_versions.insert(doc_id.clone(), history);

        if hooks.has_custom_authority() {
            let owned: Vec<Value> = candidates.into_iter().cloned().collect();
            if let Some(chosen) = hooks.select_authority_document(&owned)? {
                documents.insert(doc_id.clone(), chosen);
            }
            continue;
        }

        let mut best: Option<&Value> = None;
        let mut best_key: Option<(i32, &str, &str)> = None;
        for rec in candidates {
            let auth = rec.get("authority").and_then(Value::as_str);
            let rank = authority_rank(auth);
            if rank < 0 {
                continue;
            }
            let eff_from = rec
                .get("effective_from")
                .and_then(Value::as_str)
                .unwrap_or("");
            let ver = rec.get("version").and_then(Value::as_str).unwrap_or("");
            let key = (rank, eff_from, ver);
            // Strict `>` mirrors Python `max(..., key=...)` keeping first element on tie.
            if best_key.is_none_or(|bk| key > bk) {
                best_key = Some(key);
                best = Some(rec);
            }
        }
        if let Some(chosen) = best {
            documents.insert(doc_id.clone(), chosen.clone());
        }
    }

    Ok((documents, document_versions))
}

fn recompute_clusters(
    entities: &BTreeMap<String, Value>,
    order: &HashMap<String, usize>,
    identity_links: &BTreeMap<String, Value>,
) -> BTreeMap<String, String> {
    let mut parent: HashMap<&str, &str> =
        entities.keys().map(|k| (k.as_str(), k.as_str())).collect();

    fn find<'a>(parent: &mut HashMap<&'a str, &'a str>, mut x: &'a str) -> &'a str {
        while parent[x] != x {
            let p = parent[x];
            let gp = parent[p];
            parent.insert(x, gp);
            x = gp;
        }
        x
    }

    for link in identity_links.values() {
        let rel = link.get("relation").and_then(Value::as_str);
        let status = link.get("epistemic_status").and_then(Value::as_str);
        let framed = link
            .get("frame_id")
            .is_some_and(|v| !v.is_null() && v.as_str() != Some(""));
        let sup = link
            .get("superseded_by")
            .is_some_and(|v| !v.is_null() && v.as_str() != Some(""));
        if rel != Some("SAME_AS") || status != Some("OBSERVED") || framed || sup {
            continue;
        }
        let Some(left) = link.get("left_id").and_then(Value::as_str) else {
            continue;
        };
        let Some(right) = link.get("right_id").and_then(Value::as_str) else {
            continue;
        };
        if !parent.contains_key(left) || !parent.contains_key(right) {
            continue;
        }
        let ra = find(&mut parent, left);
        let rb = find(&mut parent, right);
        if ra == rb {
            continue;
        }
        let oa = order.get(ra).copied().unwrap_or(usize::MAX);
        let ob = order.get(rb).copied().unwrap_or(usize::MAX);
        if (oa, ra) <= (ob, rb) {
            parent.insert(rb, ra);
        } else {
            parent.insert(ra, rb);
        }
    }

    entities
        .keys()
        .map(|eid| {
            let root = find(&mut parent, eid.as_str());
            (eid.clone(), root.to_owned())
        })
        .collect()
}

/// Project an in-memory commit collection starting from `tip_commit_id` using full 18-op semantics.
#[allow(clippy::too_many_arguments)]
pub fn project_commits(
    commits_by_id: &HashMap<&str, &KernelCommit>,
    cross_branch_lookup: Option<&HashMap<String, (u64, KernelOp)>>,
    tip_commit_id: &str,
    rev_label: &str,
    main_scope_title: &str,
    max_reveal_ordinal: Option<u64>,
    max_char_end: Option<u64>,
    as_of: Option<&str>,
    scope_filter: Option<&str>,
) -> Result<FullProjectedState, &'static str> {
    let mut default_hooks = DefaultProjectionHooks;
    project_commits_with_hooks(
        commits_by_id,
        cross_branch_lookup,
        tip_commit_id,
        rev_label,
        main_scope_title,
        max_reveal_ordinal,
        max_char_end,
        as_of,
        scope_filter,
        &mut default_hooks,
    )
}

/// Project an in-memory commit collection with optional host policy callbacks.
#[allow(clippy::too_many_arguments)]
pub fn project_commits_with_hooks(
    commits_by_id: &HashMap<&str, &KernelCommit>,
    cross_branch_lookup: Option<&HashMap<String, (u64, KernelOp)>>,
    tip_commit_id: &str,
    rev_label: &str,
    main_scope_title: &str,
    max_reveal_ordinal: Option<u64>,
    max_char_end: Option<u64>,
    as_of: Option<&str>,
    scope_filter: Option<&str>,
    hooks: &mut dyn ProjectionHooks,
) -> Result<FullProjectedState, &'static str> {
    let norm_as_of = match as_of {
        Some(raw) => Some(validate_iso_date(raw).ok_or("INVALID_AS_OF")?),
        None => None,
    };

    let chain = ancestor_order(commits_by_id, tip_commit_id)?;
    let horizon_ordinal = max_reveal_ordinal
        .unwrap_or_else(|| chain.iter().map(|c| c.reveal_ordinal).max().unwrap_or(0));
    let filtered_chain: Vec<&KernelCommit> = chain
        .iter()
        .copied()
        .filter(|c| max_reveal_ordinal.is_none_or(|m| c.reveal_ordinal <= m))
        .collect();

    let first_commit_id = chain
        .first()
        .map(|c| c.commit_id.as_str())
        .unwrap_or(tip_commit_id);
    let mut builder = StateBuilder::new(main_scope_title, first_commit_id);

    // Pre-pass: gather visible CORRECT_COMMIT supersessions across the filtered chain.
    for commit in &filtered_chain {
        for op in &commit.ops {
            if op.op_kind == "CORRECT_COMMIT"
                && hooks.is_visible(
                    horizon_ordinal,
                    max_char_end,
                    commit.reveal_ordinal,
                    &op.evidence,
                )?
                && let Some(sup_id) = op.payload.get("superseded_op_id").and_then(Value::as_str)
            {
                builder
                    .superseded_ops
                    .insert(sup_id.to_owned(), commit.commit_id.clone());
            }
        }
    }

    let mut op_index: HashMap<String, (u64, Cow<'_, KernelOp>)> = HashMap::new();
    for commit in &filtered_chain {
        let r_ord = commit.reveal_ordinal;
        let cid = &commit.commit_id;
        builder.applied_commit_ids.push(cid.clone());

        for op in &commit.ops {
            if builder.superseded_ops.contains_key(&op.op_id) {
                continue;
            }
            if !hooks.is_visible(horizon_ordinal, max_char_end, r_ord, &op.evidence)? {
                continue;
            }
            let Ok(kind) = OpKind::from_str(&op.op_kind) else {
                return Err("UNSUPPORTED_OPERATION");
            };
            if let Some(sf) = scope_filter
                && op.scope_id != sf
                && !kind.is_scope_meta_op()
            {
                continue;
            }
            if kind == OpKind::CorrectCommit {
                if let Some(reps) = op.payload.get("replacement_ops").and_then(Value::as_array) {
                    for (idx, rep) in reps.iter().enumerate() {
                        let Some(rep_obj) = rep.as_object() else {
                            continue;
                        };
                        let rep_kind_str = str_or(rep_obj, "op_kind", "");
                        let Ok(rep_kind) = OpKind::from_str(rep_kind_str) else {
                            return Err("UNSUPPORTED_OPERATION");
                        };
                        let rep_ev = rep_obj
                            .get("evidence")
                            .and_then(Value::as_object)
                            .unwrap_or(&op.evidence);
                        if !hooks.is_visible(horizon_ordinal, max_char_end, r_ord, rep_ev)? {
                            continue;
                        }
                        let rep_op_id = opt_str(rep_obj, "op_id")
                            .map(str::to_owned)
                            .unwrap_or_else(|| format!("{}::rep{idx}", op.op_id));
                        let rep_scope = opt_str(rep_obj, "scope_id").unwrap_or(&op.scope_id);
                        let rep_target = opt_str(rep_obj, "target_id").unwrap_or(&op.target_id);
                        let empty_payload = Map::new();
                        let rep_payload = rep_obj
                            .get("payload")
                            .and_then(Value::as_object)
                            .unwrap_or(&empty_payload);

                        let synthetic = KernelOp {
                            op_id: rep_op_id.clone(),
                            op_kind: rep_kind_str.to_owned(),
                            scope_id: rep_scope.to_owned(),
                            target_id: rep_target.to_owned(),
                            op_order: op.op_order,
                            payload: rep_payload.clone(),
                            evidence: rep_ev.clone(),
                            premise_refs: Vec::new(),
                        };
                        op_index.insert(rep_op_id.clone(), (r_ord, Cow::Owned(synthetic)));
                        apply_op(
                            &rep_op_id,
                            rep_kind,
                            rep_scope,
                            rep_target,
                            rep_payload,
                            rep_ev,
                            cid,
                            r_ord,
                            horizon_ordinal,
                            max_char_end,
                            &mut builder,
                            &op_index,
                            cross_branch_lookup,
                            hooks,
                        )?;
                    }
                }
                continue;
            }

            op_index.insert(op.op_id.clone(), (r_ord, Cow::Borrowed(op)));
            apply_op(
                &op.op_id,
                kind,
                &op.scope_id,
                &op.target_id,
                &op.payload,
                &op.evidence,
                cid,
                r_ord,
                horizon_ordinal,
                max_char_end,
                &mut builder,
                &op_index,
                cross_branch_lookup,
                hooks,
            )?;
        }
    }

    let as_of_ref = norm_as_of.as_deref();
    let (documents, document_versions) = select_documents(&builder, as_of_ref, hooks)?;
    let mut assertions = builder.assertions;
    let mut assertion_transitions = builder.assertion_transitions;
    if as_of_ref.is_some() {
        assertions.retain(|_, v| version_visible_at(v, as_of_ref));
        assertion_transitions.retain(|tr| {
            tr.get("assertion_id")
                .and_then(Value::as_str)
                .is_some_and(|aid| assertions.contains_key(aid))
        });
    }
    let identity_clusters = recompute_clusters(
        &builder.entities,
        &builder.entity_insertion_order,
        &builder.identity_links,
    );

    let state_hash = canonical_json_hash_serializable(&CanonicalStateRef {
        applied_commit_ids: &builder.applied_commit_ids,
        as_of: &norm_as_of,
        assertion_transitions: &assertion_transitions,
        assertions: &assertions,
        document_retractions: &builder.doc_retractions,
        document_supersessions: &builder.doc_supersessions,
        document_version_index: &builder.doc_ver_index,
        document_versions: &document_versions,
        documents: &documents,
        entities: &builder.entities,
        entity_names: &builder.entity_names,
        entity_states: &builder.entity_states,
        identity_clusters: &identity_clusters,
        identity_links: &builder.identity_links,
        mention_bindings: &builder.mention_bindings,
        mentions: &builder.mentions,
        scope_citations: &builder.scope_citations,
        scopes: &builder.scopes,
        superseded_ops: &builder.superseded_ops,
    })?;

    Ok(FullProjectedState {
        rev: rev_label.to_owned(),
        max_reveal_ordinal,
        as_of: norm_as_of,
        scopes: builder.scopes,
        scope_citations: builder.scope_citations,
        documents,
        document_versions,
        document_version_index: builder.doc_ver_index,
        document_retractions: builder.doc_retractions,
        document_supersessions: builder.doc_supersessions,
        entities: builder.entities,
        entity_names: builder.entity_names,
        mentions: builder.mentions,
        mention_bindings: builder.mention_bindings,
        entity_states: builder.entity_states,
        assertions,
        assertion_transitions,
        identity_links: builder.identity_links,
        identity_clusters,
        superseded_ops: builder.superseded_ops,
        applied_commit_ids: builder.applied_commit_ids,
        state_hash,
    })
}

/// Filter a projected state down to requested entity/assertion/doc neighborhoods.
pub fn filter_local_state(
    mut state: FullProjectedState,
    entity_ids: &[String],
    assertion_ids: &[String],
    doc_ids: &[String],
) -> Result<FullProjectedState, &'static str> {
    let seed_entities: HashSet<&str> = entity_ids.iter().map(String::as_str).collect();
    let seed_assertions: HashSet<&str> = assertion_ids.iter().map(String::as_str).collect();
    let seed_docs: HashSet<&str> = doc_ids.iter().map(String::as_str).collect();

    if !seed_assertions.is_empty() || !seed_entities.is_empty() || !seed_docs.is_empty() {
        let kept_assertions: BTreeMap<String, Value> = state
            .assertions
            .iter()
            .filter(|(aid, asrt)| {
                let subj = asrt.get("subject_id").and_then(Value::as_str).unwrap_or("");
                let obj = asrt.get("object_ref").and_then(Value::as_str).unwrap_or("");
                seed_assertions.contains(aid.as_str())
                    || seed_entities.contains(subj)
                    || seed_entities.contains(obj)
                    || seed_docs.contains(subj)
                    || seed_docs.contains(obj)
            })
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();

        let mut kept_eids: HashSet<String> =
            seed_entities.iter().map(|s| (*s).to_owned()).collect();
        for asrt in kept_assertions.values() {
            if let Some(s) = asrt.get("subject_id").and_then(Value::as_str)
                && state.entities.contains_key(s)
            {
                kept_eids.insert(s.to_owned());
            }
            if let Some(o) = asrt.get("object_ref").and_then(Value::as_str)
                && state.entities.contains_key(o)
            {
                kept_eids.insert(o.to_owned());
            }
        }
        state.assertions = kept_assertions;
        state.assertion_transitions.retain(|tr| {
            tr.get("assertion_id")
                .and_then(Value::as_str)
                .is_some_and(|aid| state.assertions.contains_key(aid))
        });
        state.entities.retain(|eid, _| kept_eids.contains(eid));
        state.entity_names.retain(|_, n| {
            n.get("entity_id")
                .and_then(Value::as_str)
                .is_some_and(|eid| kept_eids.contains(eid))
        });
        state.identity_links.retain(|_, link| {
            let l = link.get("left_id").and_then(Value::as_str).unwrap_or("");
            let r = link.get("right_id").and_then(Value::as_str).unwrap_or("");
            kept_eids.contains(l) && kept_eids.contains(r)
        });
        state
            .identity_clusters
            .retain(|eid, _| kept_eids.contains(eid));
        state
            .documents
            .retain(|did, _| seed_docs.contains(did.as_str()));
        state
            .document_versions
            .retain(|did, _| seed_docs.contains(did.as_str()));
        state.document_version_index.retain(|_, v| {
            v.get("doc_id")
                .and_then(Value::as_str)
                .is_some_and(|did| seed_docs.contains(did))
        });
        state.document_retractions.retain(|_, v| {
            v.get("doc_id")
                .and_then(Value::as_str)
                .is_some_and(|did| seed_docs.contains(did))
        });
        state.document_supersessions.retain(|v| {
            v.get("doc_id")
                .and_then(Value::as_str)
                .is_some_and(|did| seed_docs.contains(did))
        });
        state.entity_states.retain(|_, list| {
            list.first()
                .and_then(|item| item.get("entity_id"))
                .and_then(Value::as_str)
                .is_some_and(|eid| kept_eids.contains(eid))
        });
        state.mention_bindings.retain(|_, b| {
            b.get("entity_id")
                .and_then(Value::as_str)
                .is_some_and(|eid| kept_eids.contains(eid))
        });
        state
            .mentions
            .retain(|mid, _| state.mention_bindings.contains_key(mid));

        state.state_hash = canonical_json_hash_serializable(&CanonicalStateRef {
            applied_commit_ids: &state.applied_commit_ids,
            as_of: &state.as_of,
            assertion_transitions: &state.assertion_transitions,
            assertions: &state.assertions,
            document_retractions: &state.document_retractions,
            document_supersessions: &state.document_supersessions,
            document_version_index: &state.document_version_index,
            document_versions: &state.document_versions,
            documents: &state.documents,
            entities: &state.entities,
            entity_names: &state.entity_names,
            entity_states: &state.entity_states,
            identity_clusters: &state.identity_clusters,
            identity_links: &state.identity_links,
            mention_bindings: &state.mention_bindings,
            mentions: &state.mentions,
            scope_citations: &state.scope_citations,
            scopes: &state.scopes,
            superseded_ops: &state.superseded_ops,
        })?;
    }

    Ok(state)
}

/// Compute structural diff between two projected states matching Python `diff_states`.
pub fn diff_states(from_state: &FullProjectedState, to_state: &FullProjectedState) -> StateDiff {
    let added_entities: Vec<String> = to_state
        .entities
        .keys()
        .filter(|eid| !from_state.entities.contains_key(*eid))
        .cloned()
        .collect();
    let removed_entities: Vec<String> = from_state
        .entities
        .keys()
        .filter(|eid| !to_state.entities.contains_key(*eid))
        .cloned()
        .collect();
    let added_assertions: Vec<String> = to_state
        .assertions
        .keys()
        .filter(|aid| !from_state.assertions.contains_key(*aid))
        .cloned()
        .collect();
    let removed_assertions: Vec<String> = from_state
        .assertions
        .keys()
        .filter(|aid| !to_state.assertions.contains_key(*aid))
        .cloned()
        .collect();

    let mut transitioned_assertions = Vec::new();
    for (aid, to_asrt) in &to_state.assertions {
        if let Some(from_asrt) = from_state.assertions.get(aid) {
            let fs = from_asrt.get("epistemic_status").and_then(Value::as_str);
            let ts = to_asrt.get("epistemic_status").and_then(Value::as_str);
            if fs != ts {
                transitioned_assertions.push(json!({
                    "assertion_id": aid,
                    "from_status": fs,
                    "to_status": ts,
                }));
            }
        }
    }

    let added_identity_links: Vec<String> = to_state
        .identity_links
        .keys()
        .filter(|lid| !from_state.identity_links.contains_key(*lid))
        .cloned()
        .collect();

    let mut scope_ids: BTreeSet<&str> = BTreeSet::new();
    for k in from_state.scopes.keys() {
        scope_ids.insert(k.as_str());
    }
    for k in to_state.scopes.keys() {
        scope_ids.insert(k.as_str());
    }
    let mut scope_changes = Vec::new();
    for sid in scope_ids {
        let from_status = from_state
            .scopes
            .get(sid)
            .and_then(|s| s.get("status"))
            .and_then(Value::as_str);
        let to_status = to_state
            .scopes
            .get(sid)
            .and_then(|s| s.get("status"))
            .and_then(Value::as_str);
        if from_status != to_status {
            scope_changes.push(json!({
                "scope_id": sid,
                "from_status": from_status,
                "to_status": to_status,
            }));
        }
    }

    StateDiff {
        from_rev: from_state.rev.clone(),
        to_rev: to_state.rev.clone(),
        from_state_hash: from_state.state_hash.clone(),
        to_state_hash: to_state.state_hash.clone(),
        added_entities,
        removed_entities,
        added_assertions,
        removed_assertions,
        transitioned_assertions,
        added_identity_links,
        scope_changes,
    }
}
