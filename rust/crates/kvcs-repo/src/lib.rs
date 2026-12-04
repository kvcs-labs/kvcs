// SPDX-License-Identifier: Apache-2.0
//! Experimental embedded SQLite ledger for the shared replay kernel.

#![forbid(unsafe_code)]

use std::collections::BTreeSet;
use std::path::Path;
use std::time::Duration;

use kvcs_kernel::ReplayError;
use rusqlite::{Connection, OpenFlags, OptionalExtension, TransactionBehavior, params};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json, value::RawValue};

const APP_ID: i32 = 0x4b564353;
const SCHEMA_VERSION: i32 = 1;
const MAIN: &str = "main";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RepoError {
    InvalidInput,
    UnsupportedVersion,
    NotRepository,
    AlreadyInitialized,
    StorageBusy,
    StorageError,
    InvalidLedger,
    UnknownBranch,
    BranchExists,
    UnknownRevision,
    CommitExists,
    CommitConflict,
    Replay(ReplayError),
    EncodingFailed,
}

impl RepoError {
    pub const fn code(self) -> &'static str {
        match self {
            Self::InvalidInput => "INVALID_INPUT",
            Self::UnsupportedVersion => "UNSUPPORTED_VERSION",
            Self::NotRepository => "NOT_EMBEDDED_REPOSITORY",
            Self::AlreadyInitialized => "ALREADY_INITIALIZED",
            Self::StorageBusy => "STORAGE_BUSY",
            Self::StorageError => "STORAGE_ERROR",
            Self::InvalidLedger => "INVALID_LEDGER",
            Self::UnknownBranch => "UNKNOWN_BRANCH",
            Self::BranchExists => "BRANCH_EXISTS",
            Self::UnknownRevision => "UNKNOWN_REVISION",
            Self::CommitExists => "COMMIT_EXISTS",
            Self::CommitConflict => "COMMIT_CONFLICT",
            Self::Replay(err) => err.code(),
            Self::EncodingFailed => "ENCODING_FAILED",
        }
    }
}

impl std::fmt::Display for RepoError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.code())
    }
}

impl std::error::Error for RepoError {}

impl From<rusqlite::Error> for RepoError {
    fn from(error: rusqlite::Error) -> Self {
        match error.sqlite_error_code() {
            Some(rusqlite::ErrorCode::DatabaseBusy | rusqlite::ErrorCode::DatabaseLocked) => {
                Self::StorageBusy
            }
            _ => Self::StorageError,
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    version: u32,
    action: Action,
}

#[derive(Deserialize)]
// An external tag lets the JSON deserializer hand original operation bytes to RawValue.
#[serde(rename_all = "snake_case", deny_unknown_fields)]
enum Action {
    Init {
        root_commit_id: String,
        main_scope_title: String,
    },
    Head {
        branch: String,
    },
    CreateBranch {
        branch: String,
        from_branch: String,
        rev: Option<String>,
    },
    Commit {
        branch: String,
        expected_head: String,
        commit_id: String,
        reveal_ordinal: u64,
        reveal_char_end: Option<u64>,
        ops: Vec<Box<RawValue>>,
    },
    Project {
        branch: String,
        rev: Option<String>,
        max_reveal_ordinal: Option<u64>,
        max_char_end: Option<u64>,
    },
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Commit {
    commit_id: String,
    parent_ids: Vec<String>,
    reveal_ordinal: u64,
    reveal_char_end: Option<u64>,
    ops: Vec<Box<RawValue>>,
}

#[derive(Deserialize)]
struct OpKind {
    op_kind: String,
}

fn json_bytes<T: Serialize>(value: &T) -> Result<Vec<u8>, RepoError> {
    serde_json::to_vec(value).map_err(|_| RepoError::EncodingFailed)
}

fn open(path: &Path, write: bool, create: bool) -> Result<Connection, RepoError> {
    if path.as_os_str().is_empty()
        || path == Path::new(":memory:")
        || path.as_os_str().as_encoded_bytes().contains(&0)
    {
        return Err(RepoError::InvalidInput);
    }
    let mut flags = if write {
        OpenFlags::SQLITE_OPEN_READ_WRITE
    } else {
        OpenFlags::SQLITE_OPEN_READ_ONLY
    };
    if create {
        flags |= OpenFlags::SQLITE_OPEN_CREATE;
    }
    let conn = Connection::open_with_flags(path, flags)?;
    conn.busy_timeout(Duration::from_secs(5))?;
    conn.pragma_update(None, "foreign_keys", true)?;
    if !create && !valid_marker(&conn)? {
        return Err(RepoError::NotRepository);
    }
    Ok(conn)
}

fn valid_marker(conn: &Connection) -> Result<bool, RepoError> {
    let id: i32 = conn.pragma_query_value(None, "application_id", |row| row.get(0))?;
    let version: i32 = conn.pragma_query_value(None, "user_version", |row| row.get(0))?;
    Ok(id == APP_ID && version == SCHEMA_VERSION)
}

fn validate_id(id: &str) -> Result<(), RepoError> {
    if id.trim().is_empty() || id.contains('\0') {
        return Err(RepoError::InvalidInput);
    }
    Ok(())
}

fn read_head(conn: &Connection, branch: &str) -> Result<String, RepoError> {
    validate_id(branch)?;
    conn.query_row("SELECT head FROM refs WHERE name = ?1", [branch], |row| {
        row.get(0)
    })
    .optional()?
    .ok_or(RepoError::UnknownBranch)
}

fn insert_commit(conn: &Connection, commit: &Commit) -> Result<(), RepoError> {
    let exists: bool = conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM commits WHERE id = ?1)",
        [&commit.commit_id],
        |row| row.get(0),
    )?;
    if exists {
        return Err(RepoError::CommitExists);
    }
    conn.execute(
        "INSERT INTO commits (id, record) VALUES (?1, ?2)",
        params![commit.commit_id, json_bytes(commit)?],
    )?;
    Ok(())
}

fn chain(conn: &Connection, tip: &str) -> Result<Vec<Commit>, RepoError> {
    let mut commits = Vec::new();
    let mut visited = BTreeSet::new();
    let mut cursor = tip.to_owned();
    let mut statement = conn.prepare("SELECT record FROM commits WHERE id = ?1")?;
    loop {
        if !visited.insert(cursor.clone()) {
            return Err(RepoError::InvalidLedger);
        }
        let record: Vec<u8> = statement
            .query_row([&cursor], |row| row.get(0))
            .optional()?
            .ok_or(RepoError::InvalidLedger)?;
        let commit: Commit =
            serde_json::from_slice(&record).map_err(|_| RepoError::InvalidLedger)?;
        if commit.commit_id != cursor || commit.parent_ids.len() > 1 {
            return Err(RepoError::InvalidLedger);
        }
        let parent = commit.parent_ids.first().cloned();
        commits.push(commit);
        match parent {
            Some(id) => cursor = id,
            None => return Ok(commits),
        }
    }
}

fn select_revision(commits: &mut Vec<Commit>, rev: Option<&str>) -> Result<(), RepoError> {
    if let Some(rev) = rev {
        validate_id(rev)?;
        let index = commits
            .iter()
            .position(|c| c.commit_id == rev)
            .ok_or(RepoError::UnknownRevision)?;
        commits.drain(..index);
    }
    Ok(())
}

fn replay(
    conn: &Connection,
    commits: &[Commit],
    max_reveal_ordinal: Option<u64>,
    max_char_end: Option<u64>,
) -> Result<kvcs_kernel::Projection, RepoError> {
    #[derive(Serialize)]
    struct Snapshot<'a> {
        version: u32,
        horizon_policy: &'static str,
        tip_commit_id: &'a str,
        main_scope_title: String,
        max_reveal_ordinal: Option<u64>,
        max_char_end: Option<u64>,
        commits: &'a [Commit],
    }
    let main_scope_title =
        conn.query_row("SELECT title FROM metadata WHERE id = 1", [], |r| r.get(0))?;
    let snapshot = Snapshot {
        version: 1,
        horizon_policy: "ordinal",
        tip_commit_id: &commits.first().ok_or(RepoError::InvalidLedger)?.commit_id,
        main_scope_title,
        max_reveal_ordinal,
        max_char_end,
        commits,
    };
    kvcs_kernel::replay_json(&json_bytes(&snapshot)?).map_err(RepoError::Replay)
}

fn initialize(path: &Path, root: String, title: &str) -> Result<Value, RepoError> {
    validate_id(&root)?;
    if title.trim().is_empty() {
        return Err(RepoError::InvalidInput);
    }
    let mut conn = open(path, true, true)?;
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    if valid_marker(&tx)? {
        return Err(RepoError::AlreadyInitialized);
    }
    let id: i32 = tx.pragma_query_value(None, "application_id", |row| row.get(0))?;
    let version: i32 = tx.pragma_query_value(None, "user_version", |row| row.get(0))?;
    let has_objects: bool =
        tx.query_row("SELECT EXISTS(SELECT 1 FROM sqlite_schema)", [], |r| {
            r.get(0)
        })?;
    if id != 0 || version != 0 || has_objects {
        return Err(RepoError::NotRepository);
    }
    tx.execute_batch(
        "CREATE TABLE metadata (id INTEGER PRIMARY KEY CHECK(id = 1), title TEXT NOT NULL) STRICT;
         CREATE TABLE commits (id TEXT PRIMARY KEY NOT NULL, record BLOB NOT NULL) STRICT;
         CREATE TABLE refs (name TEXT PRIMARY KEY NOT NULL, head TEXT NOT NULL REFERENCES commits(id)) STRICT;",
    )?;
    tx.pragma_update(None, "application_id", APP_ID)?;
    tx.pragma_update(None, "user_version", SCHEMA_VERSION)?;
    tx.execute("INSERT INTO metadata VALUES (1, ?1)", [title])?;
    let commit = Commit {
        commit_id: root,
        parent_ids: vec![],
        reveal_ordinal: 0,
        reveal_char_end: None,
        ops: vec![],
    };
    insert_commit(&tx, &commit)?;
    tx.execute(
        "INSERT INTO refs VALUES (?1, ?2)",
        params![MAIN, commit.commit_id],
    )?;
    tx.commit()?;
    Ok(json!({"head": commit.commit_id}))
}

fn execute(path: &Path, action: Action) -> Result<Value, RepoError> {
    match action {
        Action::Init {
            root_commit_id,
            main_scope_title,
        } => initialize(path, root_commit_id, &main_scope_title),
        Action::Head { branch } => {
            Ok(json!({"head": read_head(&open(path, false, false)?, &branch)?}))
        }
        Action::CreateBranch {
            branch,
            from_branch,
            rev,
        } => {
            validate_id(&branch)?;
            let mut conn = open(path, true, false)?;
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
            let mut head = read_head(&tx, &from_branch)?;
            if rev.is_some() {
                let mut commits = chain(&tx, &head)?;
                select_revision(&mut commits, rev.as_deref())?;
                head = commits[0].commit_id.clone();
            }
            let inserted = tx.execute(
                "INSERT INTO refs VALUES (?1, ?2) ON CONFLICT(name) DO NOTHING",
                params![branch, head],
            )?;
            if inserted != 1 {
                return Err(RepoError::BranchExists);
            }
            tx.commit()?;
            Ok(json!({"head": head}))
        }
        Action::Commit {
            branch,
            expected_head,
            commit_id,
            reveal_ordinal,
            reveal_char_end,
            ops,
        } => {
            validate_id(&commit_id)?;
            validate_id(&expected_head)?;
            if ops.is_empty() {
                return Err(RepoError::InvalidInput);
            }
            for op in &ops {
                let tagged: OpKind =
                    serde_json::from_str(op.get()).map_err(|_| RepoError::InvalidInput)?;
                if !matches!(tagged.op_kind.as_str(), "ADD_ENTITY" | "ADD_NAME") {
                    return Err(RepoError::Replay(ReplayError::UnsupportedOperation));
                }
            }
            let mut conn = open(path, true, false)?;
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
            let head = read_head(&tx, &branch)?;
            if head != expected_head {
                return Err(RepoError::CommitConflict);
            }
            let mut commits = chain(&tx, &head)?;
            let commit = Commit {
                commit_id,
                parent_ids: vec![head],
                reveal_ordinal,
                reveal_char_end,
                ops,
            };
            insert_commit(&tx, &commit)?;
            commits.insert(0, commit);
            replay(&tx, &commits, None, None)?;
            let id = &commits[0].commit_id;
            if tx.execute(
                "UPDATE refs SET head = ?1 WHERE name = ?2 AND head = ?3",
                params![id, branch, expected_head],
            )? != 1
            {
                return Err(RepoError::CommitConflict);
            }
            tx.commit()?;
            Ok(json!({"head": id}))
        }
        Action::Project {
            branch,
            rev,
            max_reveal_ordinal,
            max_char_end,
        } => {
            let mut conn = open(path, false, false)?;
            let tx = conn.transaction()?;
            let head = read_head(&tx, &branch)?;
            let mut commits = chain(&tx, &head)?;
            select_revision(&mut commits, rev.as_deref())?;
            let state = replay(&tx, &commits, max_reveal_ordinal, max_char_end)?;
            let canonical_state =
                String::from_utf8(state.canonical_state).map_err(|_| RepoError::InvalidLedger)?;
            Ok(
                json!({"canonical_state": canonical_state, "state_hash": state.state_hash, "hidden_operations": state.hidden_operations}),
            )
        }
    }
}

/// Execute a v1 request on an on-disk repository. Opens and closes SQLite per call.
pub fn execute_json(path: &Path, input: &[u8]) -> Result<Vec<u8>, RepoError> {
    let request: Request = serde_json::from_slice(input).map_err(|_| RepoError::InvalidInput)?;
    if request.version != 1 {
        return Err(RepoError::UnsupportedVersion);
    }
    json_bytes(&execute(path, request.action)?)
}
