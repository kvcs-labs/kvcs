// SPDX-License-Identifier: Apache-2.0

use std::path::PathBuf;
use std::sync::Barrier;
use std::sync::atomic::{AtomicU64, Ordering};
use std::{fs, thread};

use kvcs_kernel::ReplayError;
use kvcs_repo::{RepoError, execute_json};
use rusqlite::Connection;
use serde_json::{Value, json};

struct Scratch(PathBuf);

impl Scratch {
    fn new() -> Self {
        static SEQUENCE: AtomicU64 = AtomicU64::new(0);
        loop {
            let seq = SEQUENCE.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!("kvcs-repo-{}-{seq}", std::process::id()));
            match fs::create_dir(&path) {
                Ok(()) => return Self(path),
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(error) => panic!("cannot create test directory: {error}"),
            }
        }
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

const REQUESTS: &str = include_str!("../../../tests/embedded-requests.jsonl");

fn request(index: usize) -> Value {
    serde_json::from_str(REQUESTS.lines().nth(index).unwrap()).unwrap()
}

#[test]
fn concurrent_writers_with_the_same_head_cannot_both_commit() {
    let scratch = Scratch::new();
    let path = scratch.0.join("race.sqlite");
    execute_json(&path, REQUESTS.lines().next().unwrap().as_bytes()).unwrap();
    let start = Barrier::new(2);
    let results = thread::scope(|scope| {
        let run = |id: &'static str| {
            let mut input = request(1);
            input["action"]["commit"]["commit_id"] = json!(id);
            start.wait();
            execute_json(&path, &serde_json::to_vec(&input).unwrap())
        };
        let one = scope.spawn(move || run("writer-one"));
        let two = scope.spawn(move || run("writer-two"));
        [one.join().unwrap(), two.join().unwrap()]
    });
    assert_eq!(results.iter().filter(|result| result.is_ok()).count(), 1);
    assert!(results.contains(&Err(RepoError::CommitConflict)));
    let winner: Value =
        serde_json::from_slice(results.iter().find_map(|r| r.as_ref().ok()).unwrap()).unwrap();
    let head = execute_json(
        &path,
        br#"{"version":1,"action":{"head":{"branch":"main"}}}"#,
    )
    .unwrap();
    assert_eq!(serde_json::from_slice::<Value>(&head).unwrap(), winner);
    let conn = Connection::open(&path).unwrap();
    assert_eq!(
        conn.query_row("SELECT count(*) FROM commits", [], |row| row
            .get::<_, i64>(0))
            .unwrap(),
        2
    );
}

#[test]
fn rejected_evidence_leaves_no_commit_or_head_change() {
    let scratch = Scratch::new();
    let path = scratch.0.join("rollback.sqlite");
    execute_json(&path, REQUESTS.lines().next().unwrap().as_bytes()).unwrap();
    let mut input = request(1);
    input["action"]["commit"]["ops"][0]["evidence"]["quote_sha256"] = json!("0".repeat(64));
    assert_eq!(
        execute_json(&path, &serde_json::to_vec(&input).unwrap()),
        Err(RepoError::Replay(ReplayError::InvalidEvidence))
    );
    let good = execute_json(&path, REQUESTS.lines().nth(1).unwrap().as_bytes()).unwrap();
    assert_eq!(good, br#"{"head":"one"}"#);
}

#[test]
fn does_not_initialize_or_project_an_unrelated_database() {
    let scratch = Scratch::new();
    let path = scratch.0.join("foreign.sqlite");
    Connection::open(&path)
        .unwrap()
        .execute("CREATE TABLE foreign_data (id INTEGER)", [])
        .unwrap();
    assert_eq!(
        execute_json(&path, REQUESTS.lines().next().unwrap().as_bytes()),
        Err(RepoError::NotRepository)
    );
    assert_eq!(
        execute_json(&path, &serde_json::to_vec(&request(5)).unwrap()),
        Err(RepoError::NotRepository)
    );
    let conn = Connection::open(&path).unwrap();
    assert_eq!(
        conn.query_row("SELECT name FROM sqlite_schema", [], |row| row
            .get::<_, String>(0))
            .unwrap(),
        "foreign_data"
    );
}
