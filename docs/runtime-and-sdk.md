# Runtime Compatibility, Concurrency, Migrations, and SDK Wire Contract

Status: **Implemented** · Kernel v0.1.0

This guide covers the kernel runtime contracts that support multi-version Python environments, safe concurrent commits, deterministic schema upgrades, and out-of-process TypeScript/JVM SDK integrations.

## Python Compatibility and Checkpoint Compression (`kvcs_core.compression`)

The kernel supports **Python 3.11+** with zero required third-party runtime dependencies (`dependencies = []`).

The [experimental replay bindings](../rust/README.md) are optional and do not
change the repository, CLI, or RPC projector. Use `kvcs-native` for native
replay or `@kvcs/sdk/local` with the matching WASM release for JavaScript hosts.

Materialized state checkpoints stored in `materialized_checkpoints.state_blob_zstd` are encoded and decoded through `kvcs_core.compression`:

- `zstd_available() -> bool`: Returns `True` when either Python 3.14+ stdlib `compression.zstd` or the optional `zstandard` package is importable.
- `active_checkpoint_codec() -> str`: Returns `"zstd"` when a zstd backend is available, otherwise `"zlib"`.
- `compress_checkpoint(data: bytes, *, prefer: str = "zstd") -> bytes`:
  - Uses stdlib `compression.zstd` when available (Python 3.14+).
  - Falls back to the optional `zstandard` package if installed.
  - Falls back to a tagged `b"KVCZ\x01" + zlib.compress(data)` envelope when zstd is unavailable (Python 3.11–3.13 without `zstandard`), or when `prefer="zlib"` is passed explicitly.
- `decompress_checkpoint(blob: bytes) -> bytes`:
  - Transparently decodes both standard zstd frames (magic `\x28\xb5\x2f\xfd`) and `KVCZ\x01` zlib frames.
  - Raises `ValueError` for unrecognized magic bytes or corrupt zlib payloads, and `RuntimeError` when decoding a zstd frame without a zstd backend.

## Concurrency, WAL `busy_timeout`, and CAS Commits

### SQLite Connection Defaults (`open_kvcs_db`)

`open_kvcs_db(db_path, *, busy_timeout_ms=5000, check_same_thread=False)` configures every connection with:

- `PRAGMA foreign_keys = ON;`
- `PRAGMA busy_timeout = <busy_timeout_ms>;` (validated `>= 0`)
- `PRAGMA journal_mode = WAL;` (for filesystem-backed databases)
- `check_same_thread=False` by default so lock-guarded connections can safely serve multi-threaded HTTP/RPC workers.

### Optimistic Compare-And-Swap (`expected_parent_commit_id`)

`KvcsRepository.commit(..., expected_parent_commit_id=None)` accepts an optional `expected_parent_commit_id` guard:

1. Acquires an atomic SQLite `BEGIN IMMEDIATE` write transaction.
2. Reads the current `refs/heads/<branch_name>` commit ID and the staged `staging_index.base_commit_id`.
3. If either differs from `expected_parent_commit_id`, rolls back immediately without mutating `commits` or `refs` and raises `CommitConflictError(branch_name, expected_parent_commit_id, actual_head_commit_id)`.
4. When `expected_parent_commit_id` is `None` (default), existing unconditional commit behavior is preserved.

## Idempotent Schema Migrations (`kvcs_core.migrations`)

Schema migrations upgrade older repositories to `KVCS_SCHEMA_VERSION` (`"0.4.0-lifecycle"`) without rewriting or mutating `commits`, `commit_ops`, or `manifest_hash`:

- `current_schema_version(conn_or_repo) -> str`: Reads `repo_meta['schema_version']`, raising `SchemaMigrationError` if missing.
- `needs_migration(conn_or_repo) -> bool`: Returns `False` when current, `True` when a migration path exists (e.g., `"0.3.0"` -> `"0.4.0-lifecycle"`), and raises `SchemaMigrationError` on unknown or newer schema versions.
- `migrate_repository(repo_or_path, *, dry_run=False) -> MigrationReport`: Idempotently creates missing v0.4 lifecycle tables (`bridge_commits`, `tombstones`, `stage2_audit`, `stage2_tool_trace`, `materialized_checkpoints`, `staging_index`) and query indexes (`idx_commit_ops_*`, `idx_commits_reveal`, `idx_bindings_*`, `idx_just_*`, `idx_stage2_audit_rev`), then updates `repo_meta['schema_version']`.
- `KvcsRepository.open(db_path, ..., auto_migrate=False)`: Fails closed with `SchemaMigrationError` on older or unknown newer schemas unless `auto_migrate=True` upgrades a supported older schema automatically.

## JSON-RPC 2.0 / HTTP Server Wire Contract (`kvcs_core.server`)

`create_http_server(repo, host="127.0.0.1", port=0)` builds a stdlib-only `KvcsHttpServer` (`ThreadingHTTPServer`) backed by `KvcsRpcDispatcher`. All repository operations are serialized through a `threading.RLock()` and enforce K-10 (no source text, queries, or credentials in logs).

### HTTP Endpoints

- `GET /healthz`: Returns `200 OK` with `{"status": "ok", "backend_kind": ..., "repo_id": ..., "schema_version": ..., "profile_id": ..., "profile_version": ...}`, where `backend_kind` reports the active `LedgerBackend.backend_kind` (for example `"sqlite"`, `"memory"`, `"postgres"`, `"mysql"`, or `"mongo"`).
- `POST /rpc`: Accepts JSON-RPC 2.0 request objects (or batch arrays) with `"jsonrpc": "2.0"`, `"id"`, `"method"`, and optional object `"params"`.

### Registered JSON-RPC Methods

| Method                | Required Params                 | Optional Params                                                                                                                                                                          | Result                                                |
| --------------------- | ------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ----------------------------------------------------- |
| `meta`                | —                               | —                                                                                                                                                                                        | `repo_meta` dictionary                                |
| `list_refs`           | —                               | —                                                                                                                                                                                        | Array of `{ref_name, ref_kind, commit_id}`            |
| `create_branch`       | `branch_name`                   | `from_rev` (default `HEAD`)                                                                                                                                                              | `{branch_name, ref_name, commit_id}`                  |
| `list_commits`        | —                               | `rev`, `max_reveal_ordinal`, `scope_id`                                                                                                                                                  | Array of serialized `CommitRecord` objects            |
| `stage_ops`           | `ops`                           | `slot`, `branch_name`, `base_commit_id`                                                                                                                                                  | Serialized `StagingResult`                            |
| `commit`              | `message`, `reveal_ordinal`     | `reveal_char_end`, `stage`, `author_kind`, `author_id`, `primary_scope_id`, `branch_name`, `slot`, `extra_parents`, `chapter_boundary`, `checkpoint_config`, `expected_parent_commit_id` | Serialized `CommitRecord`                             |
| `project_view`        | —                               | `rev`, `max_reveal_ordinal`, `max_reveal_char_end`, `as_of`, `read_only`, `valid_time_mode`, `scope_filter`, `use_checkpoints`, `use_cache`                                              | Serialized `ProjectedStateView` with `state_hash`     |
| `project_local_state` | —                               | `entity_ids`, `assertion_ids`, `doc_ids`, `rev`, `max_reveal_ordinal`, `max_char_end`, `as_of`, `scope_filter`                                                                           | Serialized `ProjectedState` with `state_hash`         |
| `run_doctor`          | —                               | `check_horizons`, `check_char_cutoffs`, `max_horizons`, `max_char_cutoffs`, `since_commit_id`                                                                                            | Serialized `DoctorReport`                             |
| `explain_visibility`  | — (`assertion_id` XOR `doc_id`) | `assertion_id`, `doc_id`, `version`, `rev`, `max_reveal_ordinal`, `max_char_end`, `as_of`, `scope_filter`                                                                                | Serialized `VisibilityExplanation`                    |
| `qcce_query`          | `question`                      | `rev`, `max_reveal_ordinal`, `max_char_end`, `as_of`, `mode`, `hops`, `diff_revs`, `scope_id`, `max_items`, `include_review_flagged`, `include_quotes`                                   | Zero-LLM `QcceSynthesisResult` (`used_llm_calls = 0`) |

### Error Codes

| Code     | Meaning             | Notes                                                                                                                    |
| -------- | ------------------- | ------------------------------------------------------------------------------------------------------------------------ |
| `-32700` | Parse error         | Malformed UTF-8 or JSON body                                                                                             |
| `-32600` | Invalid Request     | Invalid JSON-RPC 2.0 envelope                                                                                            |
| `-32601` | Method not found    | Unknown RPC method                                                                                                       |
| `-32602` | Invalid params      | Unknown, missing, or ill-typed parameters                                                                                |
| `-32001` | Commit conflict     | CAS `CommitConflictError`; `error.data` includes `branch_name`, `expected_parent_commit_id`, and `actual_head_commit_id` |
| `-32000` | Server domain error | `ProfileMismatchError` or `SchemaMigrationError`                                                                         |
| `-32603` | Internal error      | Unexpected kernel failure (sanitized message)                                                                            |

### TypeScript / JVM SDK Integration Example

```json
{
  "jsonrpc": "2.0",
  "id": "req-01",
  "method": "commit",
  "params": {
    "message": "stage-1 ingestion",
    "reveal_ordinal": 1,
    "branch_name": "main",
    "slot": "default",
    "expected_parent_commit_id": "01J..."
  }
}
```

On concurrent head movement, clients receive HTTP `200` with JSON-RPC error `-32001`:

```json
{
  "jsonrpc": "2.0",
  "id": "req-01",
  "error": {
    "code": -32001,
    "message": "Commit conflict on branch 'main': ...",
    "data": {
      "branch_name": "main",
      "expected_parent_commit_id": "01J...",
      "actual_head_commit_id": "01K..."
    }
  }
}
```

Clients can re-stage against `actual_head_commit_id` and retry cleanly without corrupting SQLite WAL state.
