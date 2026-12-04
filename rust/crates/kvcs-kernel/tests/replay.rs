// SPDX-License-Identifier: Apache-2.0

use kvcs_kernel::{ReplayError, project_json, replay_json, validate_commit_json};
use serde_json::{Value, json};

const VECTORS: &str = include_str!("fixtures/replay-v1.json");

fn baseline_input() -> Value {
    let vector: Value = serde_json::from_str(VECTORS.lines().next().unwrap()).unwrap();
    serde_json::from_str(vector["input_json"].as_str().unwrap()).unwrap()
}

fn expect_error(request: &Value, error: ReplayError) {
    assert_eq!(
        replay_json(&serde_json::to_vec(request).unwrap()),
        Err(error)
    );
}

#[test]
fn matches_python_canonical_bytes_and_sha256() {
    for line in VECTORS.lines() {
        let vector: Value = serde_json::from_str(line).unwrap();
        let raw = vector["input_json"].as_str().unwrap();
        let result = replay_json(raw.as_bytes()).unwrap();
        assert_eq!(
            result.canonical_state,
            vector["canonical_state"].as_str().unwrap().as_bytes(),
            "{}",
            vector["case"]
        );
        assert_eq!(result.state_hash, vector["state_hash"].as_str().unwrap());
        assert_eq!(
            result.hidden_operations as u64,
            vector["hidden_operations"].as_u64().unwrap()
        );
        let mut input: Value = serde_json::from_str(raw).unwrap();
        input["commits"].as_array_mut().unwrap().reverse();
        assert_eq!(
            replay_json(&serde_json::to_vec(&input).unwrap()),
            Ok(result)
        );
    }
}

#[test]
fn rejects_incomplete_and_invalid_ancestry() {
    let mut input = baseline_input();
    input["commits"][0]["parent_ids"][0] = json!("missing");
    expect_error(&input, ReplayError::MissingCommit);
    let mut input = baseline_input();
    input["commits"][0]["parent_ids"][0] = json!("merge");
    expect_error(&input, ReplayError::InvalidDag);
    let mut input = baseline_input();
    input["commits"][0]["reveal_ordinal"] = json!(1);
    expect_error(&input, ReplayError::InvalidDag);
    let mut input = baseline_input();
    input["commits"][1]["commit_id"] = json!("merge");
    expect_error(&input, ReplayError::DuplicateCommit);
}

#[test]
fn rejects_unsupported_or_malformed_requests_without_state() {
    let mut input = baseline_input();
    input["version"] = json!(2);
    expect_error(&input, ReplayError::UnsupportedVersion);
    let mut input = baseline_input();
    input["horizon_policy"] = json!("custom");
    expect_error(&input, ReplayError::UnsupportedPolicy);
    for kind in ["ADD_ASSERTION", "OPEN_SCOPE"] {
        let mut input = baseline_input();
        input["max_reveal_ordinal"] = json!(0);
        input["commits"][0]["ops"][0]["op_kind"] = json!(kind);
        expect_error(&input, ReplayError::UnsupportedOperation);
    }
    let mut input = baseline_input();
    input["commits"][0]["ops"][0]["op_id"] = json!("op:entity");
    expect_error(&input, ReplayError::DuplicateOperation);
    let mut input = baseline_input();
    input["commits"][0]["ops"][0]["evidence"]["quote"] = json!("tampered quote");
    expect_error(&input, ReplayError::InvalidEvidence);
    let mut input = baseline_input();
    input["commits"][0]["ops"][0]["evidence"]["char_end"] = json!(1);
    expect_error(&input, ReplayError::InvalidEvidence);
    let mut input = baseline_input();
    input["max_reveal_ordinal"] = json!(0);
    input["commits"][0]["ops"][0]["payload"]["entity_type"] = Value::Null;
    expect_error(&input, ReplayError::InvalidOperation);
    let mut input = baseline_input();
    input["commits"][0]["ops"][0]["evidence"]["locator"] = json!({"page": 1.0});
    expect_error(&input, ReplayError::UnsupportedNumber);
    assert_eq!(replay_json(b"\xff"), Err(ReplayError::InvalidInput));
}

#[test]
fn rejects_missing_or_duplicate_reference_instead_of_treating_it_as_hidden() {
    let vector = VECTORS
        .lines()
        .map(|line| serde_json::from_str::<Value>(line).unwrap())
        .find(|vector| vector["case"] == "references-clipped-by-character")
        .unwrap();
    let mut input: Value = serde_json::from_str(vector["input_json"].as_str().unwrap()).unwrap();
    let source = input["referenced_ops"][0].clone();
    input["referenced_ops"] = json!([]);
    expect_error(&input, ReplayError::MissingSourceOperation);
    input["referenced_ops"] = json!([source, source]);
    expect_error(&input, ReplayError::DuplicateOperation);
}

#[test]
fn typed_projection_keeps_hidden_evidence_out_of_provenance() {
    let vector = VECTORS
        .lines()
        .map(|line| serde_json::from_str::<Value>(line).unwrap())
        .find(|vector| vector["case"] == "references-exact-boundary")
        .unwrap();
    let raw: Value = serde_json::from_str(vector["input_json"].as_str().unwrap()).unwrap();
    let mut input = json!({
        "version": 1, "revision": raw["tip_commit_id"],
        "horizon": {"max_reveal_ordinal": 3, "max_char_end": 6},
        "snapshot": {
            "main_scope_title": raw["main_scope_title"],
            "commits": raw["commits"], "referenced_ops": raw["referenced_ops"]
        }
    });
    let project = |input: &Value| project_json(&serde_json::to_vec(input).unwrap());
    let result = project(&input).unwrap();
    assert_eq!(
        result.projection.state_hash,
        vector["state_hash"].as_str().unwrap()
    );
    assert_eq!(result.origins.len(), 2);
    assert_eq!(result.origins[0].replacement_index, Some(0));
    assert_eq!(result.origins[1].source_op_id.as_deref(), Some("side-op"));
    input["horizon"]["max_char_end"] = json!(5);
    let result = project(&input).unwrap();
    assert_eq!(result.projection.hidden_operations, 2);
    assert!(result.origins.is_empty());
    input["snapshot"]["referenced_ops"] = json!([]);
    assert_eq!(
        project(&input).err(),
        Some(ReplayError::MissingSourceOperation)
    );
}

#[test]
fn validate_append_checks_other_supplied_branch_ids() {
    let raw = baseline_input();
    let mut candidate = raw["commits"][0].clone();
    candidate["commit_id"] = json!("candidate");
    candidate["parent_ids"] = json!(["root"]);
    let mut input = json!({
        "version": 1, "commit": candidate,
        "snapshot": {"main_scope_title": "Main", "commits": raw["commits"]}
    });
    let validate = |input: &Value| validate_commit_json(&serde_json::to_vec(input).unwrap());
    assert_eq!(validate(&input), Err(ReplayError::DuplicateOperation));
    for op in input["commit"]["ops"].as_array_mut().unwrap() {
        op["op_id"] = json!(format!("new:{}", op["op_id"].as_str().unwrap()));
    }
    assert_eq!(validate(&input), Ok(()));
    input["commit"]["commit_id"] = raw["commits"][0]["commit_id"].clone();
    assert_eq!(validate(&input), Err(ReplayError::DuplicateCommit));
}
