// SPDX-License-Identifier: Apache-2.0
//! Stateful Pure In-Memory Sans-I/O `LedgerEngine` (zero disk, SQLite, or network I/O).

use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;

use crate::doctor::{KernelDoctorReport, RawJustificationTuple, TmsAdjMap, run_doctor_checks};
use crate::explain::{VisibilityExplanationSpec, explain_visibility_with_state};
use crate::projector::{
    FullProjectedState, ProjectionHooks, filter_local_state, project_commits,
    project_commits_with_hooks,
};
use crate::qcce::{
    EvidenceBundleSpec, QueryIrSpec, build_closure_bundle_with_state, compile_rule_ir,
};
use crate::tms::{IndexedJustificationEdge, TmsImpactResult, compute_tms_impact};
use crate::types::{KernelCommit, KernelOp, MAIN_SCOPE_ID};

type ProjectionCacheKey = (
    String,
    Option<u64>,
    Option<u64>,
    Option<String>,
    Option<String>,
);

/// In-memory indexed KVCS kernel holding commits, refs, justifications, and projection caches.
#[derive(Debug, Clone)]
pub struct LedgerEngine {
    pub repo_id: String,
    pub edition_key: String,
    pub main_scope_title: String,
    pub legacy_spine_ids: bool,
    commits_order: Vec<String>,
    commits_by_id: HashMap<String, KernelCommit>,
    refs: BTreeMap<String, String>,
    head_ref: String,
    cross_branch_ops: HashMap<String, (u64, KernelOp)>,
    justifications_by_premise: TmsAdjMap,
    raw_justifications: Vec<RawJustificationTuple>,
    projection_cache: HashMap<ProjectionCacheKey, Arc<FullProjectedState>>,
}

impl LedgerEngine {
    /// Construct a new empty in-memory `LedgerEngine`.
    pub fn new(
        repo_id: String,
        edition_key: String,
        main_scope_title: Option<String>,
        legacy_spine_ids: bool,
    ) -> Self {
        Self {
            repo_id,
            edition_key,
            main_scope_title: main_scope_title
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| "Main Scope".to_owned()),
            legacy_spine_ids,
            commits_order: Vec::new(),
            commits_by_id: HashMap::new(),
            refs: BTreeMap::new(),
            head_ref: "refs/heads/main".to_owned(),
            cross_branch_ops: HashMap::new(),
            justifications_by_premise: HashMap::new(),
            raw_justifications: Vec::new(),
            projection_cache: HashMap::new(),
        }
    }

    /// Clear derived warm projection caches (commits and history are untouched).
    pub fn clear_cache(&mut self) {
        self.projection_cache.clear();
    }

    /// Update the main scope title when replaying custom repositories.
    pub fn set_main_scope_title(&mut self, title: String) {
        if !title.is_empty() && self.main_scope_title != title {
            self.main_scope_title = title;
            self.projection_cache.clear();
        }
    }

    /// Resolve `"HEAD"`, `"refs/heads/..."`, branch name, or direct commit ID.
    pub fn resolve_revision(&self, rev: &str) -> Result<String, &'static str> {
        let candidate = if rev == "HEAD" {
            self.head_ref.as_str()
        } else {
            rev
        };
        if let Some(cid) = self.refs.get(candidate) {
            return Ok(cid.clone());
        }
        let branch_ref = format!("refs/heads/{candidate}");
        if let Some(cid) = self.refs.get(&branch_ref) {
            return Ok(cid.clone());
        }
        if self.commits_by_id.contains_key(candidate) {
            return Ok(candidate.to_owned());
        }
        Err("UNKNOWN_REVISION")
    }

    /// Point a ref (e.g. `"refs/heads/main"`) at a committed ID.
    pub fn set_ref(&mut self, ref_name: String, commit_id: String) -> Result<(), &'static str> {
        if !self.commits_by_id.contains_key(&commit_id) {
            return Err("MISSING_COMMIT");
        }
        self.refs.insert(ref_name, commit_id);
        Ok(())
    }

    /// Append a sealed `KernelCommit` into the in-memory engine and update adjacency indexes.
    pub fn insert_commit(
        &mut self,
        commit: KernelCommit,
        ref_name: Option<String>,
        explicit_justifications: Vec<RawJustificationTuple>,
    ) -> Result<(), &'static str> {
        if commit.commit_id.is_empty() {
            return Err("INVALID_INPUT");
        }
        if self.commits_by_id.contains_key(&commit.commit_id) {
            return Err("DUPLICATE_COMMIT");
        }
        for pid in &commit.parent_ids {
            if !self.commits_by_id.contains_key(pid) {
                return Err("MISSING_COMMIT");
            }
        }

        let r_ord = commit.reveal_ordinal;
        let cid = commit.commit_id.clone();

        for (idx, op) in commit.ops.iter().enumerate() {
            let op_order = if op.op_order == 0 { idx } else { op.op_order };
            self.cross_branch_ops
                .insert(op.op_id.clone(), (r_ord, op.clone()));
            if explicit_justifications.is_empty() {
                for (j_idx, jref) in op.premise_refs.iter().enumerate() {
                    let jid = format!("{}::j{j_idx}", op.op_id);
                    let edge = IndexedJustificationEdge {
                        derived_op_id: op.op_id.clone(),
                        relation: jref.relation.clone(),
                        commit_id: cid.clone(),
                        reveal_ordinal: r_ord,
                        op_order,
                        op_kind: op.op_kind.clone(),
                        target_id: op.target_id.clone(),
                        scope_id: op.scope_id.clone(),
                    };
                    let bucket = self
                        .justifications_by_premise
                        .entry((jref.premise_kind.clone(), jref.premise_id.clone()))
                        .or_default();
                    bucket.push(edge);
                    bucket.sort_by(|a, b| {
                        (a.reveal_ordinal, a.op_order).cmp(&(b.reveal_ordinal, b.op_order))
                    });
                    self.raw_justifications.push((
                        jid,
                        op.op_id.clone(),
                        jref.premise_kind.clone(),
                        jref.premise_id.clone(),
                        jref.relation.clone(),
                    ));
                }
            }
        }

        if !explicit_justifications.is_empty() {
            let op_lookup: HashMap<&str, (usize, &KernelOp)> = commit
                .ops
                .iter()
                .enumerate()
                .map(|(idx, op)| {
                    let ord = if op.op_order == 0 { idx } else { op.op_order };
                    (op.op_id.as_str(), (ord, op))
                })
                .collect();
            for (jid, derived_op_id, pkind, pid, rel) in explicit_justifications {
                self.raw_justifications.push((
                    jid,
                    derived_op_id.clone(),
                    pkind.clone(),
                    pid.clone(),
                    rel.clone(),
                ));
                if let Some(&(op_order, op)) = op_lookup.get(derived_op_id.as_str()) {
                    let edge = IndexedJustificationEdge {
                        derived_op_id,
                        relation: rel,
                        commit_id: cid.clone(),
                        reveal_ordinal: r_ord,
                        op_order,
                        op_kind: op.op_kind.clone(),
                        target_id: op.target_id.clone(),
                        scope_id: op.scope_id.clone(),
                    };
                    let bucket = self
                        .justifications_by_premise
                        .entry((pkind, pid))
                        .or_default();
                    bucket.push(edge);
                    bucket.sort_by(|a, b| {
                        (a.reveal_ordinal, a.op_order).cmp(&(b.reveal_ordinal, b.op_order))
                    });
                }
            }
        }

        for op in &commit.ops {
            if op.op_kind == "OPEN_SCOPE"
                && op.scope_id == MAIN_SCOPE_ID
                && let Some(title) = op.payload.get("title").and_then(|v| v.as_str())
                && !title.is_empty()
            {
                self.main_scope_title = title.to_owned();
            }
        }

        self.commits_order.push(cid.clone());
        self.commits_by_id.insert(cid.clone(), commit);
        if let Some(rn) = ref_name {
            self.refs.insert(rn, cid);
        }
        Ok(())
    }

    fn commits_ref_map(&self) -> HashMap<&str, &KernelCommit> {
        self.commits_by_id
            .iter()
            .map(|(k, v)| (k.as_str(), v))
            .collect()
    }

    /// Project state at `(rev, max_reveal_ordinal, max_char_end, as_of, scope_filter)`.
    pub fn project(
        &mut self,
        rev: &str,
        max_reveal_ordinal: Option<u64>,
        max_char_end: Option<u64>,
        as_of: Option<&str>,
        scope_filter: Option<&str>,
        use_cache: bool,
    ) -> Result<Arc<FullProjectedState>, &'static str> {
        let tip = self.resolve_revision(rev)?;
        let cache_key = (
            tip.clone(),
            max_reveal_ordinal,
            max_char_end,
            as_of.map(str::to_owned),
            scope_filter.map(str::to_owned),
        );
        if use_cache && let Some(cached) = self.projection_cache.get(&cache_key) {
            return Ok(Arc::clone(cached));
        }
        let cmap = self.commits_ref_map();
        let proj = Arc::new(project_commits(
            &cmap,
            Some(&self.cross_branch_ops),
            &tip,
            rev,
            &self.main_scope_title,
            max_reveal_ordinal,
            max_char_end,
            as_of,
            scope_filter,
        )?);
        if use_cache {
            if self.projection_cache.len() >= 128 {
                self.projection_cache.clear();
            }
            self.projection_cache.insert(cache_key, Arc::clone(&proj));
        }
        Ok(proj)
    }

    /// Project state using optional custom host policy hooks (no internal cache when hooked).
    #[allow(clippy::too_many_arguments)]
    pub fn project_with_hooks(
        &self,
        rev: &str,
        max_reveal_ordinal: Option<u64>,
        max_char_end: Option<u64>,
        as_of: Option<&str>,
        scope_filter: Option<&str>,
        hooks: &mut dyn ProjectionHooks,
    ) -> Result<FullProjectedState, &'static str> {
        let tip = self.resolve_revision(rev)?;
        let cmap = self.commits_ref_map();
        project_commits_with_hooks(
            &cmap,
            Some(&self.cross_branch_ops),
            &tip,
            rev,
            &self.main_scope_title,
            max_reveal_ordinal,
            max_char_end,
            as_of,
            scope_filter,
            hooks,
        )
    }

    /// Project a filtered local subgraph around specified entities/assertions/docs.
    #[allow(clippy::too_many_arguments)]
    pub fn project_local(
        &mut self,
        entity_ids: &[String],
        assertion_ids: &[String],
        doc_ids: &[String],
        rev: &str,
        max_reveal_ordinal: Option<u64>,
        max_char_end: Option<u64>,
        as_of: Option<&str>,
        scope_filter: Option<&str>,
    ) -> Result<FullProjectedState, &'static str> {
        let full = self.project(
            rev,
            max_reveal_ordinal,
            max_char_end,
            as_of,
            scope_filter,
            true,
        )?;
        filter_local_state((*full).clone(), entity_ids, assertion_ids, doc_ids)
    }

    /// Compute tiered TMS impact set from indexed justifications.
    #[allow(clippy::too_many_arguments)]
    pub fn tms_impact(
        &self,
        premise_kind: &str,
        premise_id: &str,
        max_reveal_ordinal: Option<u64>,
        rev: Option<&str>,
        as_of: Option<&str>,
        hard_relations: &[String],
        policy: &str,
    ) -> Result<TmsImpactResult, &'static str> {
        let resolved_tip = match rev {
            Some(r) => Some(self.resolve_revision(r)?),
            None => None,
        };
        let default_tip = self.resolve_revision("refs/heads/main").ok();
        let cmap = self.commits_ref_map();
        compute_tms_impact(
            &cmap,
            Some(&self.cross_branch_ops),
            &self.justifications_by_premise,
            premise_kind,
            premise_id,
            max_reveal_ordinal,
            resolved_tip.as_deref(),
            as_of,
            hard_relations,
            policy,
            &self.main_scope_title,
            default_tip.as_deref(),
        )
    }

    /// Compile deterministic QCCE rule IR against current projected state.
    #[allow(clippy::too_many_arguments)]
    pub fn qcce_compile_ir(
        &mut self,
        question: &str,
        rev: &str,
        max_reveal_ordinal: Option<u64>,
        max_char_end: Option<u64>,
        as_of: Option<&str>,
        hops: usize,
        mode: &str,
        diff_revs: Option<(String, String)>,
        scope_id: Option<String>,
        fallback_seeds: &[String],
    ) -> Result<QueryIrSpec, &'static str> {
        let proj_as_of = if mode == "interval_soft" { None } else { as_of };
        let state = self.project(
            rev,
            max_reveal_ordinal,
            max_char_end,
            proj_as_of,
            scope_id.as_deref(),
            true,
        )?;
        compile_rule_ir(
            question,
            &state,
            as_of,
            hops,
            mode,
            diff_revs,
            max_reveal_ordinal,
            max_char_end,
            scope_id,
            fallback_seeds,
        )
    }

    /// Build deterministic QCCE closure bundle reusing cached projection state.
    pub fn qcce_build_closure(
        &mut self,
        ir: &QueryIrSpec,
        rev: &str,
        max_items: usize,
        include_review_flagged: bool,
    ) -> Result<EvidenceBundleSpec, &'static str> {
        let proj_as_of = if ir.mode == "interval_soft" {
            None
        } else {
            ir.as_of.as_deref()
        };
        let cached_state = self.project(
            rev,
            ir.max_reveal_ordinal,
            ir.max_char_end,
            proj_as_of,
            ir.scope_id.as_deref(),
            true,
        )?;
        let tip = self.resolve_revision(rev)?;
        let default_tip = self.resolve_revision("refs/heads/main").ok();
        let resolved_diff = if ir.mode == "version_diff"
            && let Some((ref ra, ref rb)) = ir.diff_revs
        {
            let ta = self.resolve_revision(ra)?;
            let tb = self.resolve_revision(rb)?;
            Some((ta, ra.clone(), tb, rb.clone()))
        } else {
            None
        };
        let cmap = self.commits_ref_map();
        let diff_ref = resolved_diff
            .as_ref()
            .map(|(ta, la, tb, lb)| (ta.as_str(), la.as_str(), tb.as_str(), lb.as_str()));

        build_closure_bundle_with_state(
            &cmap,
            Some(&self.cross_branch_ops),
            &self.justifications_by_premise,
            &tip,
            rev,
            ir,
            max_items,
            include_review_flagged,
            diff_ref,
            &self.main_scope_title,
            default_tip.as_deref(),
            Some(cached_state.as_ref()),
        )
    }

    /// Explain assertion/document/version visibility deterministically using cached state.
    #[allow(clippy::too_many_arguments)]
    pub fn explain_visibility(
        &mut self,
        assertion_id: Option<&str>,
        doc_id: Option<&str>,
        version: Option<&str>,
        rev: &str,
        max_reveal_ordinal: Option<u64>,
        max_char_end: Option<u64>,
        as_of: Option<&str>,
        scope_filter: Option<&str>,
    ) -> Result<VisibilityExplanationSpec, &'static str> {
        let cached_state = self.project(
            rev,
            max_reveal_ordinal,
            max_char_end,
            as_of,
            scope_filter,
            true,
        )?;
        let tip = self.resolve_revision(rev)?;
        let default_tip = self.resolve_revision("refs/heads/main").ok();
        let cmap = self.commits_ref_map();
        explain_visibility_with_state(
            &cmap,
            Some(&self.cross_branch_ops),
            &self.justifications_by_premise,
            assertion_id,
            doc_id,
            version,
            rev,
            &tip,
            max_reveal_ordinal,
            max_char_end,
            as_of,
            scope_filter,
            &self.main_scope_title,
            default_tip.as_deref(),
            Some(cached_state.as_ref()),
        )
    }

    /// Execute pure structural & P-SPOILER-09 non-interference doctor audit in Rust.
    pub fn run_doctor(
        &self,
        check_horizons: bool,
        check_char_cutoffs: bool,
        max_horizons: usize,
        max_char_cutoffs: usize,
        since_commit_id: Option<&str>,
        block_texts: Option<&HashMap<String, String>>,
    ) -> KernelDoctorReport {
        let commits: Vec<KernelCommit> = self
            .commits_order
            .iter()
            .filter_map(|cid| self.commits_by_id.get(cid).cloned())
            .collect();
        let main_tip = self.refs.get("refs/heads/main").map(String::as_str);
        run_doctor_checks(
            &self.repo_id,
            &self.edition_key,
            &self.main_scope_title,
            self.legacy_spine_ids,
            &commits,
            Some(&self.cross_branch_ops),
            &self.raw_justifications,
            main_tip,
            since_commit_id,
            block_texts,
            check_horizons,
            check_char_cutoffs,
            max_horizons,
            max_char_cutoffs,
        )
    }
}
