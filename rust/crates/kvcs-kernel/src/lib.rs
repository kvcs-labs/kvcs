// SPDX-License-Identifier: Apache-2.0
//! Experimental, storage-independent replay for a subset of the KVCS v0.0.3 ledger.

#![forbid(unsafe_code)]

pub mod doctor;
pub mod engine;
pub mod explain;
pub mod ingest;
pub mod projector;
pub mod qcce;
pub mod tms;
pub mod types;
pub use serde;
pub use serde_json;

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};

const MAIN_SCOPE: &str = "scope:main";

/// An atomic result. Counters are intentionally excluded from the state hash.
#[derive(PartialEq, Eq)]
pub struct Projection {
    pub canonical_state: Vec<u8>,
    pub state_hash: String,
    pub hidden_operations: usize,
}

/// An ordinal and optional character bound for one projection.
#[derive(Clone, Copy, Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Horizon {
    pub max_reveal_ordinal: Option<u64>,
    pub max_char_end: Option<u64>,
}

/// Origin of an entity or name that actually entered the projection.
#[derive(PartialEq, Eq, Serialize)]
pub struct Origin {
    pub record_kind: &'static str,
    pub record_id: String,
    pub applied_commit_id: String,
    pub applied_op_id: String,
    pub source_op_id: Option<String>,
    pub replacement_index: Option<usize>,
    pub evidence: Map<String, Value>,
}

/// A projection and its provenance, which is not part of the state hash.
pub struct Projected {
    pub projection: Projection,
    pub origins: Vec<Origin>,
}

impl Projected {
    /// Encode provenance separately from the canonical state.
    pub fn origins_json(&self) -> Result<Vec<u8>, ReplayError> {
        serde_json::to_vec(&self.origins).map_err(|_| ReplayError::EncodingFailed)
    }
}

impl std::fmt::Debug for Projection {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Projection")
            .field("canonical_state_len", &self.canonical_state.len())
            .field("state_hash", &self.state_hash)
            .field("hidden_operations", &self.hidden_operations)
            .finish()
    }
}

/// Stable error categories. They never contain source text or payload values.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReplayError {
    InvalidInput,
    UnsupportedVersion,
    UnsupportedPolicy,
    MissingCommit,
    DuplicateCommit,
    InvalidDag,
    DuplicateOperation,
    MissingSourceOperation,
    UnsupportedOperation,
    InvalidOperation,
    InvalidEvidence,
    UnsupportedNumber,
    EncodingFailed,
}

impl ReplayError {
    pub const fn code(self) -> &'static str {
        match self {
            Self::InvalidInput => "INVALID_INPUT",
            Self::UnsupportedVersion => "UNSUPPORTED_VERSION",
            Self::UnsupportedPolicy => "UNSUPPORTED_POLICY",
            Self::MissingCommit => "MISSING_COMMIT",
            Self::DuplicateCommit => "DUPLICATE_COMMIT",
            Self::InvalidDag => "INVALID_DAG",
            Self::DuplicateOperation => "DUPLICATE_OPERATION",
            Self::MissingSourceOperation => "MISSING_SOURCE_OPERATION",
            Self::UnsupportedOperation => "UNSUPPORTED_OPERATION",
            Self::InvalidOperation => "INVALID_OPERATION",
            Self::InvalidEvidence => "INVALID_EVIDENCE",
            Self::UnsupportedNumber => "UNSUPPORTED_NUMBER",
            Self::EncodingFailed => "ENCODING_FAILED",
        }
    }
}

impl std::fmt::Display for ReplayError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.code())
    }
}

impl std::error::Error for ReplayError {}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    version: u32,
    horizon_policy: String,
    tip_commit_id: String,
    main_scope_title: String,
    max_reveal_ordinal: Option<u64>,
    max_char_end: Option<u64>,
    commits: Vec<Commit>,
    #[serde(default)]
    referenced_ops: Vec<ReferencedOperation>,
}

/// An in-memory ledger snapshot supplied by the caller.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Snapshot {
    pub main_scope_title: String,
    pub commits: Vec<Commit>,
    #[serde(default)]
    pub referenced_ops: Vec<ReferencedOperation>,
}

/// A committed leaf operation not present in the selected ancestry.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReferencedOperation {
    pub reveal_ordinal: u64,
    pub op: Operation,
}

/// An immutable ledger record when supplied to a kernel operation.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Commit {
    pub commit_id: String,
    pub parent_ids: Vec<String>,
    pub reveal_ordinal: u64,
    pub reveal_char_end: Option<u64>,
    pub ops: Vec<Operation>,
}

/// A tagged operation and its evidence in the v1 ledger representation.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Operation {
    pub op_id: String,
    pub op_kind: String,
    pub scope_id: String,
    pub target_id: String,
    pub payload: Map<String, Value>,
    pub evidence: Map<String, Value>,
}

struct Leaf<'a> {
    kind: &'a str,
    id: &'a str,
    payload: &'a Map<String, Value>,
    evidence: &'a Map<String, Value>,
    char_end: u64,
}

impl<'a> Leaf<'a> {
    fn new(
        kind: &'a str,
        scope: &str,
        target: &'a str,
        payload: &'a Map<String, Value>,
        evidence: &'a Map<String, Value>,
    ) -> Result<Self, ReplayError> {
        let id_key = match kind {
            "ADD_ENTITY" => {
                required_str(payload, "entity_type")?;
                optional_str(payload, "canonical_name_id")?;
                "entity_id"
            }
            "ADD_NAME" => {
                required_str(payload, "entity_id")?;
                required_str(payload, "display_text")?;
                optional_str(payload, "name_kind")?;
                "name_id"
            }
            _ => return Err(ReplayError::UnsupportedOperation),
        };
        if scope != MAIN_SCOPE {
            return Err(ReplayError::UnsupportedOperation);
        }
        let id = optional_str(payload, id_key)?
            .filter(|id| !id.is_empty())
            .unwrap_or(target);
        if id.is_empty() {
            return Err(ReplayError::InvalidOperation);
        }
        Ok(Self {
            kind,
            id,
            payload,
            evidence,
            char_end: evidence_end(evidence)?,
        })
    }

    fn from_op(op: &'a Operation) -> Result<Self, ReplayError> {
        Self::new(
            &op.op_kind,
            &op.scope_id,
            &op.target_id,
            &op.payload,
            &op.evidence,
        )
    }

    fn apply(
        &self,
        commit: &Commit,
        entities: &mut Map<String, Value>,
        names: &mut Map<String, Value>,
    ) -> bool {
        let records = if self.kind == "ADD_ENTITY" {
            entities
        } else {
            names
        };
        if records.contains_key(self.id) {
            return false;
        }
        let record = if self.kind == "ADD_ENTITY" {
            json!({
                    "entity_id": self.id,
                    "entity_type": self.payload["entity_type"],
                    "scope_id": MAIN_SCOPE,
                    "canonical_name_id": self.payload.get("canonical_name_id"),
                    "demoted_descriptor": false,
                    "introduced_commit_id": commit.commit_id,
                    "first_reveal": commit.reveal_ordinal,
            })
        } else {
            json!({
                "name_id": self.id,
                "entity_id": self.payload["entity_id"],
                "display_text": self.payload["display_text"],
                "name_kind": self.payload.get("name_kind").and_then(Value::as_str).unwrap_or("alias"),
                "scope_id": MAIN_SCOPE,
                "first_reveal": commit.reveal_ordinal,
                "evidence": self.evidence,
            })
        };
        records.insert(self.id.to_owned(), record);
        true
    }
}

enum Effect<'a> {
    Leaf(Leaf<'a>),
    Pick(&'a str),
    Correct(&'a str, &'a str, Vec<Leaf<'a>>),
}

fn prepare(op: &Operation) -> Result<(u64, Effect<'_>), ReplayError> {
    if op.scope_id != MAIN_SCOPE {
        return Err(ReplayError::UnsupportedOperation);
    }
    let effect = match op.op_kind.as_str() {
        "CHERRY_PICK_OP" => {
            if required_str(&op.payload, "target_scope_id")? != MAIN_SCOPE {
                return Err(ReplayError::UnsupportedOperation);
            }
            Effect::Pick(required_str(&op.payload, "source_op_id")?)
        }
        "CORRECT_COMMIT" => {
            let target_commit = required_str(&op.payload, "target_commit_id")?;
            required_str(&op.payload, "reason")?;
            let target = required_str(&op.payload, "superseded_op_id")?;
            let replacements = op
                .payload
                .get("replacement_ops")
                .and_then(Value::as_array)
                .ok_or(ReplayError::InvalidOperation)?;
            let mut leaves = Vec::with_capacity(replacements.len());
            for replacement in replacements {
                let item = replacement
                    .as_object()
                    .ok_or(ReplayError::InvalidOperation)?;
                let object = |key, default| match item.get(key) {
                    None => Ok(default),
                    Some(value) => value.as_object().ok_or(ReplayError::InvalidOperation),
                };
                leaves.push(Leaf::new(
                    required_str(item, "op_kind")?,
                    optional_str(item, "scope_id")?.unwrap_or(&op.scope_id),
                    optional_str(item, "target_id")?.unwrap_or(&op.target_id),
                    item.get("payload")
                        .and_then(Value::as_object)
                        .ok_or(ReplayError::InvalidOperation)?,
                    object("evidence", &op.evidence)?,
                )?);
            }
            Effect::Correct(target_commit, target, leaves)
        }
        "ADD_ENTITY" | "ADD_NAME" => {
            let leaf = Leaf::from_op(op)?;
            return Ok((leaf.char_end, Effect::Leaf(leaf)));
        }
        _ => return Err(ReplayError::UnsupportedOperation),
    };
    Ok((evidence_end(&op.evidence)?, effect))
}

/// Replay a versioned UTF-8 JSON snapshot, without external lookups or side effects.
///
/// Supports grounded main-scope entity/name operations and their direct picks and
/// replacements. Any error aborts the projection without returning a hash.
pub fn replay_json(input: &[u8]) -> Result<Projection, ReplayError> {
    let request: Request = serde_json::from_slice(input).map_err(|_| ReplayError::InvalidInput)?;
    if request.version != 1 {
        return Err(ReplayError::UnsupportedVersion);
    }
    if request.horizon_policy != "ordinal" {
        return Err(ReplayError::UnsupportedPolicy);
    }

    let horizon = Horizon {
        max_reveal_ordinal: request.max_reveal_ordinal,
        max_char_end: request.max_char_end,
    };
    let chain = ancestor_order(request.commits.iter(), &request.tip_commit_id)?;
    Ok(project_chain(
        &chain,
        &request.referenced_ops,
        &request.main_scope_title,
        horizon,
        false,
    )?
    .projection)
}

/// Validate a proposed append against its ancestry without projecting or writing.
/// The caller must separately enforce append-only persistence and branch-head CAS.
pub fn validate_commit(snapshot: &Snapshot, candidate: &Commit) -> Result<(), ReplayError> {
    if candidate.parent_ids.is_empty() && !snapshot.commits.is_empty() {
        return Err(ReplayError::InvalidDag);
    }
    let chain = ancestor_order(
        snapshot.commits.iter().chain([candidate]),
        &candidate.commit_id,
    )?;
    // An append must not reuse an operation ID on another supplied branch.
    let candidate_ops: BTreeSet<_> = candidate.ops.iter().map(|op| &op.op_id).collect();
    if snapshot
        .commits
        .iter()
        .flat_map(|commit| &commit.ops)
        .any(|op| candidate_ops.contains(&op.op_id))
    {
        return Err(ReplayError::DuplicateOperation);
    }
    Prepared::new(&chain, &snapshot.referenced_ops).map(|_| ())
}

/// Validate a proposed commit from the v1 binding input without writing state.
pub fn validate_commit_json(input: &[u8]) -> Result<(), ReplayError> {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Input {
        version: u32,
        snapshot: Snapshot,
        commit: Commit,
    }
    let input: Input = serde_json::from_slice(input).map_err(|_| ReplayError::InvalidInput)?;
    if input.version != 1 {
        return Err(ReplayError::UnsupportedVersion);
    }
    validate_commit(&input.snapshot, &input.commit)
}

/// Compute the same canonical state as replay v1, with separate record provenance.
pub fn project(
    snapshot: &Snapshot,
    revision: &str,
    horizon: Horizon,
) -> Result<Projected, ReplayError> {
    let chain = ancestor_order(snapshot.commits.iter(), revision)?;
    project_chain(
        &chain,
        &snapshot.referenced_ops,
        &snapshot.main_scope_title,
        horizon,
        true,
    )
}

/// Project a v1 binding input and return canonical state with separate provenance.
pub fn project_json(input: &[u8]) -> Result<Projected, ReplayError> {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Input {
        version: u32,
        snapshot: Snapshot,
        revision: String,
        horizon: Horizon,
    }
    let input: Input = serde_json::from_slice(input).map_err(|_| ReplayError::InvalidInput)?;
    if input.version != 1 {
        return Err(ReplayError::UnsupportedVersion);
    }
    project(&input.snapshot, &input.revision, input.horizon)
}

type IndexedOperation<'a> = (&'a Commit, u64, Effect<'a>);

struct Prepared<'a> {
    ops: BTreeMap<&'a str, IndexedOperation<'a>>,
    references: BTreeMap<&'a str, (u64, Leaf<'a>)>,
}

impl<'a> Prepared<'a> {
    fn new(chain: &[&'a Commit], refs: &'a [ReferencedOperation]) -> Result<Self, ReplayError> {
        let mut ops = BTreeMap::new();
        let mut references = BTreeMap::new();
        for &commit in chain {
            for op in &commit.ops {
                if op.op_id.is_empty() || op.target_id.is_empty() {
                    return Err(ReplayError::InvalidOperation);
                }
                let (end, effect) = prepare(op)?;
                if ops
                    .insert(op.op_id.as_str(), (commit, end, effect))
                    .is_some()
                {
                    return Err(ReplayError::DuplicateOperation);
                }
            }
        }
        for reference in refs {
            let op = &reference.op;
            if op.op_id.is_empty() || op.target_id.is_empty() {
                return Err(ReplayError::InvalidOperation);
            }
            if ops.contains_key(op.op_id.as_str())
                || references
                    .insert(
                        op.op_id.as_str(),
                        (reference.reveal_ordinal, Leaf::from_op(op)?),
                    )
                    .is_some()
            {
                return Err(ReplayError::DuplicateOperation);
            }
        }
        let prepared = Self { ops, references };
        let commits: BTreeMap<_, _> = chain
            .iter()
            .map(|&commit| (commit.commit_id.as_str(), commit))
            .collect();
        for (commit, _, effect) in prepared.ops.values() {
            match effect {
                Effect::Pick(source) => {
                    prepared.source_leaf(source)?;
                }
                Effect::Correct(target_commit, target, _) => {
                    let (owner, _, target_effect) = prepared
                        .ops
                        .get(target)
                        .ok_or(ReplayError::MissingSourceOperation)?;
                    if owner.commit_id != *target_commit
                        || !matches!(target_effect, Effect::Leaf(_))
                        || !has_ancestor(commit, target_commit, &commits)
                    {
                        return Err(ReplayError::InvalidOperation);
                    }
                }
                Effect::Leaf(_) => {}
            }
        }
        Ok(prepared)
    }

    fn source_leaf(&self, source: &str) -> Result<(u64, &Leaf<'a>), ReplayError> {
        match self.ops.get(source) {
            Some((commit, _, Effect::Leaf(leaf))) => Ok((commit.reveal_ordinal, leaf)),
            Some(_) => Err(ReplayError::UnsupportedOperation),
            None => self
                .references
                .get(source)
                .map(|(ordinal, leaf)| (*ordinal, leaf))
                .ok_or(ReplayError::MissingSourceOperation),
        }
    }
}

fn has_ancestor(commit: &Commit, target: &str, commits: &BTreeMap<&str, &Commit>) -> bool {
    let mut pending: Vec<_> = commit.parent_ids.iter().map(String::as_str).collect();
    let mut seen = BTreeSet::new();
    while let Some(id) = pending.pop() {
        if id == target {
            return true;
        }
        if seen.insert(id) {
            pending.extend(commits[id].parent_ids.iter().map(String::as_str));
        }
    }
    false
}

fn project_chain(
    chain: &[&Commit],
    references: &[ReferencedOperation],
    title: &str,
    horizon: Horizon,
    trace: bool,
) -> Result<Projected, ReplayError> {
    let prepared = Prepared::new(chain, references)?;
    let mut entities = Map::new();
    let mut entity_names = Map::new();
    let mut applied_commit_ids = Vec::new();
    let mut superseded_ops = BTreeMap::new();
    let mut origins = Vec::new();
    let mut hidden_operations = 0;
    let ordinal_limit = horizon.max_reveal_ordinal.unwrap_or_else(|| {
        chain
            .iter()
            .map(|commit| commit.reveal_ordinal)
            .max()
            .unwrap_or(0)
    });
    let visible = |ordinal, end| {
        ordinal <= ordinal_limit && horizon.max_char_end.is_none_or(|limit| end <= limit)
    };

    for commit in chain {
        for op in &commit.ops {
            let (_, end, effect) = &prepared.ops[op.op_id.as_str()];
            if let Effect::Correct(_, target, _) = effect
                && visible(commit.reveal_ordinal, *end)
            {
                let (owner, target_end, _) = prepared.ops[target];
                if visible(owner.reveal_ordinal, target_end) {
                    superseded_ops.insert(*target, commit.commit_id.as_str());
                }
            }
        }
    }
    for commit in chain {
        for op in &commit.ops {
            let (_, end, effect) = &prepared.ops[op.op_id.as_str()];
            let ordinal = commit.reveal_ordinal;
            if !visible(ordinal, *end) {
                hidden_operations += 1;
                continue;
            }
            if superseded_ops.contains_key(op.op_id.as_str()) {
                continue;
            }
            let mut apply = |leaf: &Leaf<'_>, origin, source: Option<&str>, replacement_index| {
                if visible(origin, leaf.char_end) {
                    if leaf.apply(commit, &mut entities, &mut entity_names) && trace {
                        origins.push(Origin {
                            record_kind: if leaf.kind == "ADD_ENTITY" {
                                "entity"
                            } else {
                                "name"
                            },
                            record_id: leaf.id.to_owned(),
                            applied_commit_id: commit.commit_id.clone(),
                            applied_op_id: op.op_id.clone(),
                            source_op_id: source.map(str::to_owned),
                            replacement_index,
                            evidence: leaf.evidence.clone(),
                        });
                    }
                } else {
                    hidden_operations += 1;
                }
            };
            match effect {
                Effect::Leaf(leaf) => apply(leaf, ordinal, None, None),
                Effect::Pick(source) => {
                    let (origin, leaf) = prepared.source_leaf(source)?;
                    apply(leaf, origin, Some(source), None);
                }
                Effect::Correct(_, _, leaves) => {
                    for (index, leaf) in leaves.iter().enumerate() {
                        apply(leaf, ordinal, None, Some(index));
                    }
                }
            }
        }
        if commit.reveal_ordinal <= ordinal_limit {
            applied_commit_ids.push(&commit.commit_id);
        }
    }
    let identity_clusters: Map<_, _> = entities.keys().map(|id| (id.clone(), json!(id))).collect();

    let mut state = json!({
        "as_of": null,
        "scopes": { MAIN_SCOPE: {
            "scope_id": MAIN_SCOPE,
            "scope_kind": "main",
            "parent_scope_id": null,
            "title": title,
            "status": "active",
            "opened_commit_id": chain[0].commit_id,
            "reveal_ordinal": 0,
        } },
        "scope_citations": [],
        "documents": {},
        "document_versions": {},
        "document_version_index": {},
        "document_retractions": {},
        "document_supersessions": [],
        "entities": entities,
        "entity_names": entity_names,
        "mentions": {},
        "mention_bindings": {},
        "entity_states": {},
        "assertions": {},
        "assertion_transitions": [],
        "identity_links": {},
        "identity_clusters": identity_clusters,
        "superseded_ops": superseded_ops,
        "applied_commit_ids": applied_commit_ids,
    });
    state.sort_all_objects();
    let canonical_state = serde_json::to_vec(&state).map_err(|_| ReplayError::EncodingFailed)?;
    Ok(Projected {
        projection: Projection {
            state_hash: format!("{:x}", Sha256::digest(&canonical_state)),
            canonical_state,
            hidden_operations,
        },
        origins,
    })
}

fn optional_str<'a>(
    map: &'a Map<String, Value>,
    key: &str,
) -> Result<Option<&'a str>, ReplayError> {
    match map.get(key) {
        None => Ok(None),
        Some(Value::String(value)) => Ok(Some(value)),
        _ => Err(ReplayError::InvalidOperation),
    }
}

fn required_str<'a>(map: &'a Map<String, Value>, key: &str) -> Result<&'a str, ReplayError> {
    optional_str(map, key)?
        .filter(|value| !value.is_empty())
        .ok_or(ReplayError::InvalidOperation)
}

fn evidence_end(evidence: &Map<String, Value>) -> Result<u64, ReplayError> {
    for key in ["doc_id", "block_id"] {
        required_str(evidence, key).map_err(|_| ReplayError::InvalidEvidence)?;
    }
    let offset = |key| {
        evidence
            .get(key)
            .and_then(Value::as_u64)
            .ok_or(ReplayError::InvalidEvidence)
    };
    let (start, end) = (offset("char_start")?, offset("char_end")?);
    let digest =
        required_str(evidence, "quote_sha256").map_err(|_| ReplayError::InvalidEvidence)?;
    if start > end || digest.len() != 64 || !digest.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(ReplayError::InvalidEvidence);
    }
    if let Some(quote) = evidence.get("quote") {
        let quote = quote.as_str().ok_or(ReplayError::InvalidEvidence)?;
        if quote.chars().count() as u64 != end - start
            || !digest.eq_ignore_ascii_case(&format!("{:x}", Sha256::digest(quote.as_bytes())))
        {
            return Err(ReplayError::InvalidEvidence);
        }
    }
    evidence.values().try_for_each(check_numbers)?;
    Ok(end)
}

fn check_numbers(value: &Value) -> Result<(), ReplayError> {
    match value {
        Value::Number(number) if !number.is_i64() && !number.is_u64() => {
            Err(ReplayError::UnsupportedNumber)
        }
        Value::Array(items) => items.iter().try_for_each(check_numbers),
        Value::Object(object) => object.values().try_for_each(check_numbers),
        _ => Ok(()),
    }
}

fn ancestor_order<'a>(
    input: impl IntoIterator<Item = &'a Commit>,
    tip: &str,
) -> Result<Vec<&'a Commit>, ReplayError> {
    let mut commits = BTreeMap::new();
    for commit in input {
        if commit.commit_id.is_empty() {
            return Err(ReplayError::InvalidInput);
        }
        if commits.insert(commit.commit_id.as_str(), commit).is_some() {
            return Err(ReplayError::DuplicateCommit);
        }
    }
    let mut pending = BTreeMap::new();
    let mut children = BTreeMap::<_, Vec<_>>::new();
    let mut stack = vec![
        commits
            .get(tip)
            .ok_or(ReplayError::MissingCommit)?
            .commit_id
            .as_str(),
    ];
    let mut ready = Vec::new();
    while let Some(id) = stack.pop() {
        if pending.contains_key(id) {
            continue;
        }
        let commit = commits.get(id).ok_or(ReplayError::MissingCommit)?;
        pending.insert(id, (commit.parent_ids.len(), 0usize));
        if commit.parent_ids.is_empty() {
            ready.push(id);
        }
        let mut seen = BTreeSet::new();
        for parent in &commit.parent_ids {
            if !seen.insert(parent) {
                return Err(ReplayError::InvalidDag);
            }
            let parent_commit = commits
                .get(parent.as_str())
                .ok_or(ReplayError::MissingCommit)?;
            if parent_commit.reveal_ordinal > commit.reveal_ordinal
                || (parent_commit.reveal_ordinal == commit.reveal_ordinal
                    && parent_commit
                        .reveal_char_end
                        .zip(commit.reveal_char_end)
                        .is_some_and(|(before, after)| before > after))
            {
                return Err(ReplayError::InvalidDag);
            }
            children.entry(parent.as_str()).or_default().push(id);
            stack.push(parent);
        }
    }
    if ready.len() != 1 {
        return Err(ReplayError::InvalidDag);
    }

    // Wait for every parent to compute longest depth without recursive stack growth.
    let mut order = Vec::with_capacity(pending.len());
    while let Some(id) = ready.pop() {
        let (_, depth) = pending[id];
        let commit = commits[id];
        order.push((depth, commit.reveal_ordinal, id, commit));
        if let Some(ids) = children.get(id) {
            for child in ids {
                let (parents_left, child_depth) =
                    pending.get_mut(child).ok_or(ReplayError::InvalidDag)?;
                *child_depth = (*child_depth).max(depth + 1);
                *parents_left -= 1;
                if *parents_left == 0 {
                    ready.push(child);
                }
            }
        }
    }
    if order.len() != pending.len() {
        return Err(ReplayError::InvalidDag);
    }
    order.sort_unstable_by_key(|&(depth, ordinal, id, _)| (depth, ordinal, id));
    Ok(order.into_iter().map(|(_, _, _, commit)| commit).collect())
}
