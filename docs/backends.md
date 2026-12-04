# Pluggable Storage, Graph Projections, and Audit Sinks

Status: **Implemented** · Kernel v0.0.3

`kvcs_core` keeps `dependencies = []` (zero required runtime dependencies) while decoupling durable ledger persistence, external binary blobs, commit lifecycle hooks, and read-optimized graph projections behind clean Python protocols.

## Architecture Overview

| Layer | Protocol | Built-in Stdlib Implementations | Optional / External Adapters |
| --- | --- | --- | --- |
| Ledger | `LedgerBackend` | `SqliteLedgerBackend`, `InMemoryLedgerBackend` | `PostgresLedgerBackend`, `MySqlLedgerBackend`, `MongoLedgerBackend` |
| Blobs | `BlobStore` | `FileSystemBlobStore`, `InMemoryBlobStore` | Custom `BlobStore` (S3, GCS, etc.) |
| Audit / Hooks | `CommitHook` | `ClickHouseAuditSink` (stdlib HTTP `JSONEachRow`) | Custom `CommitHook` listeners |
| Graph Projection | `GraphProjectionStore` | `InMemoryGraphProjectionStore`, `TerminusDbProjectionStore` (stdlib HTTP/WOQL) | `Neo4jProjectionStore` |

## Ledger Backends (`LedgerBackend`)

Every repository delegates commit DAG storage, staging slots, scopes, mentions, justifications, checkpoints, and Stage-2 audit rows to a `LedgerBackend`.

### Built-in Stdlib Backends

- **`SqliteLedgerBackend`** (`kvcs_core.backends.sqlite`): Default filesystem or `:memory:` SQLite backend with WAL mode, `PRAGMA foreign_keys = ON`, `busy_timeout`, and `BEGIN IMMEDIATE` CAS transactions. Exposes `.conn` for backwards-compatible SQLite helpers.
- **`InMemoryLedgerBackend`** (`kvcs_core.storage`): Pure-Python thread-safe in-memory ledger protected by `threading.RLock`, supporting atomic CAS commits, checkpoints, and `backend_kind == "memory"`.

### Optional Enterprise Ledger Backends

Install optional driver extras only when connecting to an external database:

```sh
pip install "kvcs[postgres]"   # psycopg[binary]>=3.2
pip install "kvcs[mysql]"      # pymysql>=1.1
pip install "kvcs[mongo]"      # pymongo>=4.10
pip install "kvcs[neo4j]"      # neo4j>=5.27
pip install "kvcs[all]"        # all optional extras
```

If an optional extra is missing when `.connect(...)` is called without an injected connection/driver, `require_optional_dependency(package, extra)` raises an actionable `ImportError` without affecting zero-dep installs.

- **`PostgresLedgerBackend`** (`kvcs_core.backends.postgres`): PostgreSQL 19 (and 14+) adapter with logical `namespace` isolation across shared tables, `SELECT ... FOR UPDATE` CAS branch locking, and `PostgresLedgerBackend.connect(dsn, *, namespace="default", conn=None, create_schema=True)`.
- **`MySqlLedgerBackend`** (`kvcs_core.backends.mysql`): MySQL 8.4 InnoDB adapter (`utf8mb4_unicode_ci`) with logical `namespace` isolation, `SELECT ... FOR UPDATE` CAS branch locking, and `MySqlLedgerBackend.connect(dsn, *, namespace="default", conn=None, create_schema=True)`.
- **`MongoLedgerBackend`** (`kvcs_core.backends.mongo`): MongoDB standalone and replica-set adapter using `kvcs_*` collections scoped by `namespace`, unique indexes, optimistic CAS `find_one_and_update`, and `MongoLedgerBackend.connect(uri="mongodb://localhost:27017", database=None, *, namespace="default", client=None)`.

### URI Routing (`BackendRegistry` & `open_repository`)

`open_repository(uri_or_path, ...)` resolves URIs and filesystem paths through `DEFAULT_BACKEND_REGISTRY` (or a custom `BackendRegistry` instance):

- `":memory:"` or `"memory://..."` -> `InMemoryLedgerBackend`
- `"/path/to/repo.sqlite"` or `"sqlite:///path/to/repo.sqlite"` -> `SqliteLedgerBackend`
- `"postgres://..."` / `"postgresql://..."` -> `PostgresLedgerBackend.connect(...)`
- `"mysql://..."` -> `MySqlLedgerBackend.connect(...)`
- `"mongodb://..."` / `"mongodb+srv://..."` -> `MongoLedgerBackend.connect(...)`

Custom schemes can be registered via `register_backend(scheme, factory, *, replace=False)` or `BackendRegistry().register(...)`.

```python
from kvcs_core import InMemoryBlobStore, KvcsRepository, open_repository

with open_repository(
    "memory://ephemeral",
    work_id="demo",
    edition_key="v1",
    blob_store=InMemoryBlobStore(),
) as repo:
    assert repo.backend.backend_kind == "memory"

with KvcsRepository.init(
    "/tmp/demo.sqlite",
    work_id="demo",
    edition_key="v1",
    blob_store=InMemoryBlobStore(),
) as repo:
    assert repo.backend.backend_kind == "sqlite"
```

## External Blob Storage (`BlobStore`)

`BlobStore` decouples large source payloads or binary artifacts from the commit ledger (`put_blob`, `get_blob`, `delete_blob`, `has_blob`):

- **`InMemoryBlobStore`**: Thread-safe in-memory map keyed by validated relative keys.
- **`FileSystemBlobStore(root_dir)`**: Path-traversal-safe filesystem store using atomic temporary file writes + `os.fsync` + `os.replace`.

Pass `blob_store=` to `KvcsRepository.init(...)`, `KvcsRepository.open(...)`, `KvcsRepository.init_backend(...)`, `KvcsRepository.from_backend(...)`, or `open_repository(...)`.

## Commit Lifecycle Hooks & ClickHouse Audit Sink (`CommitHook`)

`CommitHook` receives two callbacks without leaking source prose or credentials (K-10):

- `on_commit(event: CommitEvent)`: Triggered after a commit seals (`commit_id`, `repo_id`, `branch_name`, `primary_scope_id`, `reveal_ordinal`, `reveal_char_end`, `op_count`, `op_kinds`, `retracted_version_keys`, `purged_version_keys`).
- `on_conflict(branch_name, expected_parent_commit_id, actual_head_commit_id)`: Triggered when a CAS commit detects a moved branch head before `CommitConflictError` propagates.

### `ClickHouseAuditSink`

`ClickHouseAuditSink` is a zero-dependency stdlib HTTP `JSONEachRow` implementation of `CommitHook`:

- Strips any forbidden K-10 keys (`quote`, `source_text`, `prompt`, `password`, `token`, `secret`, `api_key`, etc.) recursively before serialization.
- Supports buffered batching (`batch_size`), explicit `flush()`, suggested schema generation via `ddl_statement()`, and `fail_open=True` for non-blocking telemetry pipelines.

```python
from kvcs_core import ClickHouseAuditSink, KvcsRepository

sink = ClickHouseAuditSink(
    "http://127.0.0.1:8123",
    database="default",
    table="kvcs_commit_audit",
    batch_size=1,
    fail_open=True,
)
with KvcsRepository.init(
    "/tmp/audited.sqlite",
    work_id="audited",
    edition_key="v1",
    commit_hooks=[sink],
) as repo:
    ...
```

## Graph Projection Stores (`GraphProjectionStore`)

`GraphProjectionStore` mirrors projected state (`scopes`, `entities`, `assertions`, `identity_links`) into read-optimized graph engines and serves horizon-gated `query_neighbors(...)` traversals.

- **`extract_projection_snapshot(state_or_view, *, repo_id="", rev="refs/heads/main", state_hash=None) -> ProjectionSnapshot`**: Normalizes `ProjectedState` or `ProjectedStateView` into deterministically sorted dictionaries.
- **`InMemoryGraphProjectionStore`**: Thread-safe reference store supporting horizon-gated `SAME_AS` expansion and multi-hop neighbor queries.
- **`Neo4jProjectionStore`**: Optional Cypher batch `MERGE` and `*1..N` neighbor traversal store using `neo4j>=5.27` (`Neo4jProjectionStore.connect(uri, auth=..., database="neo4j", repo_id="default")` or injected `driver=`).
- **`TerminusDbProjectionStore`**: Zero-dependency stdlib HTTP client writing versioned JSON-LD documents via `/api/document/...` and executing WOQL neighbor queries via `/api/woql/...`.

Attach projection stores at repository creation/open time via `projection_stores=[...]` or register dynamically via `repo.register_projection_store(store)`. Sealed commits automatically synchronize registered stores (excluding `quote` text unless present in non-K-10 fields, and pruning stale assertions), and `repo.sync_projection_stores(...)` performs an explicit resynchronization.
