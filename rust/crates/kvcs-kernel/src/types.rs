// SPDX-License-Identifier: Apache-2.0
//! Core domain types, canonical JSON/hashing, date validation, and identifiers for KVCS.

use std::collections::BTreeMap;
use std::str::FromStr;

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};

/// Canonical root scope identifier.
pub const MAIN_SCOPE_ID: &str = "scope:main";

/// Closed algebra of 18 typed KVCS graph operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub enum OpKind {
    RegisterDocument,
    RetractDocument,
    SupersedeDocument,
    OpenScope,
    CloseScope,
    CiteScope,
    AddEntity,
    AddName,
    AddMention,
    BindMention,
    DemoteDescriptor,
    SetEntityState,
    AddAssertion,
    TransitionAssertion,
    LinkIdentity,
    SplitEntity,
    CherryPickOp,
    CorrectCommit,
}

impl OpKind {
    /// Return the wire protocol string identifier for this operation kind.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::RegisterDocument => "REGISTER_DOCUMENT",
            Self::RetractDocument => "RETRACT_DOCUMENT",
            Self::SupersedeDocument => "SUPERSEDE_DOCUMENT",
            Self::OpenScope => "OPEN_SCOPE",
            Self::CloseScope => "CLOSE_SCOPE",
            Self::CiteScope => "CITE_SCOPE",
            Self::AddEntity => "ADD_ENTITY",
            Self::AddName => "ADD_NAME",
            Self::AddMention => "ADD_MENTION",
            Self::BindMention => "BIND_MENTION",
            Self::DemoteDescriptor => "DEMOTE_DESCRIPTOR",
            Self::SetEntityState => "SET_ENTITY_STATE",
            Self::AddAssertion => "ADD_ASSERTION",
            Self::TransitionAssertion => "TRANSITION_ASSERTION",
            Self::LinkIdentity => "LINK_IDENTITY",
            Self::SplitEntity => "SPLIT_ENTITY",
            Self::CherryPickOp => "CHERRY_PICK_OP",
            Self::CorrectCommit => "CORRECT_COMMIT",
        }
    }

    /// Return true for scope lifecycle/citation operations that remain visible under scope filters.
    pub const fn is_scope_meta_op(self) -> bool {
        matches!(self, Self::OpenScope | Self::CloseScope | Self::CiteScope)
    }
}

impl FromStr for OpKind {
    type Err = &'static str;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value {
            "REGISTER_DOCUMENT" => Ok(Self::RegisterDocument),
            "RETRACT_DOCUMENT" => Ok(Self::RetractDocument),
            "SUPERSEDE_DOCUMENT" => Ok(Self::SupersedeDocument),
            "OPEN_SCOPE" => Ok(Self::OpenScope),
            "CLOSE_SCOPE" => Ok(Self::CloseScope),
            "CITE_SCOPE" => Ok(Self::CiteScope),
            "ADD_ENTITY" => Ok(Self::AddEntity),
            "ADD_NAME" => Ok(Self::AddName),
            "ADD_MENTION" => Ok(Self::AddMention),
            "BIND_MENTION" => Ok(Self::BindMention),
            "DEMOTE_DESCRIPTOR" => Ok(Self::DemoteDescriptor),
            "SET_ENTITY_STATE" => Ok(Self::SetEntityState),
            "ADD_ASSERTION" => Ok(Self::AddAssertion),
            "TRANSITION_ASSERTION" => Ok(Self::TransitionAssertion),
            "LINK_IDENTITY" => Ok(Self::LinkIdentity),
            "SPLIT_ENTITY" => Ok(Self::SplitEntity),
            "CHERRY_PICK_OP" => Ok(Self::CherryPickOp),
            "CORRECT_COMMIT" => Ok(Self::CorrectCommit),
            _ => Err("INVALID_OP_KIND"),
        }
    }
}

/// Epistemic certainty state of an assertion or identity link.
pub fn is_terminal_epistemic_status(status: &str) -> bool {
    matches!(status, "CONTRADICTED" | "RETRACTED" | "SUPERSEDED")
}

/// Rank used when comparing conflicting identity links (`SAME_AS` vs `DISTINCT`).
pub fn identity_epistemic_rank(status: &str) -> u8 {
    match status {
        "UNRESOLVED" => 0,
        "CLAIMED" => 1,
        "INFERRED" => 2,
        "OBSERVED" => 3,
        _ => 0,
    }
}

/// Authority rank for document version precedence in `SimpleAuthorityPolicy`.
pub fn authority_rank(authority: Option<&str>) -> i32 {
    let norm = authority.unwrap_or("").trim().to_ascii_lowercase();
    match norm.as_str() {
        "published" => 3,
        "accepted" => 2,
        "preprint" => 1,
        "draft" => 0,
        "retracted" => -1,
        _ => 0,
    }
}

/// Label rank for QCCE entity display-name selection.
pub fn name_kind_rank(kind: &str) -> u8 {
    match kind {
        "canonical" => 0,
        "primary" => 1,
        "name" => 2,
        "alias" => 3,
        _ => 9,
    }
}

/// Compute lowercase hex SHA-256 of arbitrary bytes.
pub fn sha256_hex(data: &[u8]) -> String {
    format!("{:x}", Sha256::digest(data))
}

/// Return `"docver:<doc_id>@<version>"` if both components are non-empty.
pub fn document_version_key(doc_id: &str, version: &str) -> Option<String> {
    if doc_id.is_empty() || version.is_empty() {
        None
    } else {
        Some(format!("docver:{doc_id}@{version}"))
    }
}

/// Derive a K-2 pure Mention ID (`"mnt_<24-hex>"`) from immutable document coordinates.
pub fn make_mention_id(
    doc_id: &str,
    block_id: &str,
    char_start: u64,
    char_end: u64,
) -> Option<String> {
    if doc_id.is_empty() || block_id.is_empty() || char_start > char_end {
        return None;
    }
    let raw = format!("mention:v2:{doc_id}:{block_id}:{char_start}:{char_end}");
    let digest = sha256_hex(raw.as_bytes());
    Some(format!("mnt_{}", &digest[..24]))
}

/// Derive legacy v1 spine Mention ID (`"mnt_<24-hex>"`) for pre-profile compatibility.
pub fn make_legacy_spine_mention_id(
    edition_key: &str,
    spine_index: u64,
    char_start: u64,
    char_end: u64,
) -> Option<String> {
    if edition_key.is_empty() || char_start > char_end {
        return None;
    }
    let raw = format!("mention:v1:{edition_key}:{spine_index}:{char_start}:{char_end}");
    let digest = sha256_hex(raw.as_bytes());
    Some(format!("mnt_{}", &digest[..24]))
}

/// Serialize a `serde_json::Value` to canonical deterministic UTF-8 JSON bytes.
///
/// Sorts all JSON object keys recursively by Unicode scalar order without escaping UTF-8.
pub fn canonical_json_bytes(value: &Value) -> Result<Vec<u8>, &'static str> {
    let mut cloned = value.clone();
    cloned.sort_all_objects();
    serde_json::to_vec(&cloned).map_err(|_| "ENCODING_FAILED")
}

/// Serialize an already-ordered `BTreeMap`/`Value` or mutable `Value` in place and hash it.
pub fn canonical_json_hash(value: &mut Value) -> Result<(Vec<u8>, String), &'static str> {
    value.sort_all_objects();
    let bytes = serde_json::to_vec(value).map_err(|_| "ENCODING_FAILED")?;
    let digest = sha256_hex(&bytes);
    Ok((bytes, digest))
}

struct Sha256Writer(Sha256);

impl std::io::Write for Sha256Writer {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.update(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Stream a canonical `Serialize` value (with pre-sorted fields & maps) straight into SHA-256.
pub fn canonical_json_hash_serializable<T: Serialize>(value: &T) -> Result<String, &'static str> {
    let mut writer = Sha256Writer(Sha256::new());
    serde_json::to_writer(&mut writer, value).map_err(|_| "ENCODING_FAILED")?;
    let mut out = String::with_capacity(64);
    for byte in writer.0.finalize() {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{byte:02x}");
    }
    Ok(out)
}

/// Validate and normalize an ISO-8601 calendar date (`YYYY-MM-DD`).
pub fn validate_iso_date(input: &str) -> Option<String> {
    let bytes = input.as_bytes();
    if bytes.len() != 10 || bytes[4] != b'-' || bytes[7] != b'-' {
        return None;
    }
    let year: u32 = input[0..4].parse().ok()?;
    let month: u32 = input[5..7].parse().ok()?;
    let day: u32 = input[8..10].parse().ok()?;
    if year == 0 || !(1..=12).contains(&month) || day == 0 {
        return None;
    }
    let is_leap = (year.is_multiple_of(4) && !year.is_multiple_of(100)) || year.is_multiple_of(400);
    let max_day = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if is_leap {
                29
            } else {
                28
            }
        }
        _ => return None,
    };
    if day > max_day {
        return None;
    }
    Some(input.to_owned())
}

/// Single TMS premise justification attached to an operation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KernelJustificationRef {
    pub premise_kind: String,
    pub premise_id: String,
    pub relation: String,
}

/// Full committed operation record inside the in-memory Sans-I/O kernel.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct KernelOp {
    pub op_id: String,
    pub op_kind: String,
    pub scope_id: String,
    pub target_id: String,
    #[serde(default)]
    pub op_order: usize,
    pub payload: Map<String, Value>,
    #[serde(default)]
    pub evidence: Map<String, Value>,
    #[serde(default)]
    pub premise_refs: Vec<KernelJustificationRef>,
}

/// Full commit record supplied to the Sans-I/O kernel.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct KernelCommit {
    pub commit_id: String,
    #[serde(default)]
    pub parent_ids: Vec<String>,
    pub reveal_ordinal: u64,
    #[serde(default)]
    pub reveal_char_end: Option<u64>,
    #[serde(default = "default_branch")]
    pub branch_name: String,
    #[serde(default = "default_main_scope")]
    pub primary_scope_id: String,
    #[serde(default)]
    pub stage: String,
    #[serde(default)]
    pub manifest_hash: Option<String>,
    #[serde(default)]
    pub ops: Vec<KernelOp>,
}

fn default_branch() -> String {
    "main".to_owned()
}

fn default_main_scope() -> String {
    MAIN_SCOPE_ID.to_owned()
}

/// Compute canonical commit manifest SHA-256 matching `storage.compute_manifest_hash`.
/// Shared read context referencing indexed commits and cross-branch ops.
#[allow(clippy::too_many_arguments)]
pub fn compute_manifest_hash(
    repo_id: &str,
    branch_name: &str,
    primary_scope_id: &str,
    reveal_ordinal: u64,
    reveal_char_end: Option<u64>,
    stage: &str,
    parent_ids: &[String],
    ops: &[KernelOp],
) -> Result<String, &'static str> {
    let canonical_ops: Vec<Value> = ops
        .iter()
        .map(|op| {
            let mut m = Map::new();
            m.insert("op_id".to_owned(), Value::String(op.op_id.clone()));
            m.insert("op_kind".to_owned(), Value::String(op.op_kind.clone()));
            m.insert("scope_id".to_owned(), Value::String(op.scope_id.clone()));
            m.insert("target_id".to_owned(), Value::String(op.target_id.clone()));
            m.insert("payload".to_owned(), Value::Object(op.payload.clone()));
            m.insert("evidence".to_owned(), Value::Object(op.evidence.clone()));
            Value::Object(m)
        })
        .collect();
    let mut manifest = Map::new();
    manifest.insert("repo_id".to_owned(), Value::String(repo_id.to_owned()));
    manifest.insert(
        "branch_name".to_owned(),
        Value::String(branch_name.to_owned()),
    );
    manifest.insert(
        "primary_scope_id".to_owned(),
        Value::String(primary_scope_id.to_owned()),
    );
    manifest.insert("reveal_ordinal".to_owned(), Value::from(reveal_ordinal));
    manifest.insert(
        "reveal_char_end".to_owned(),
        match reveal_char_end {
            Some(v) => Value::from(v),
            None => Value::Null,
        },
    );
    manifest.insert("stage".to_owned(), Value::String(stage.to_owned()));
    manifest.insert(
        "parent_ids".to_owned(),
        Value::Array(parent_ids.iter().cloned().map(Value::String).collect()),
    );
    manifest.insert("ops".to_owned(), Value::Array(canonical_ops));
    let mut val = Value::Object(manifest);
    let (_, digest) = canonical_json_hash(&mut val)?;
    Ok(digest)
}

/// Ordered projection options shared across Python/Rust interfaces.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct FullHorizon {
    pub max_reveal_ordinal: Option<u64>,
    pub max_char_end: Option<u64>,
    pub as_of: Option<String>,
    pub scope_filter: Option<String>,
}

/// Insertion-order tracker mapping IDs to first-seen monotonic indices (for UnionFind cluster tie-breaks).
pub type InsertionOrder = BTreeMap<String, usize>;
