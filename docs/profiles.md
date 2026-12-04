# Domain Profiles and Multi-Tenant Isolation

Status: **Implemented** · `kvcs_core.profile` & `KvcsRepository`

The KVCS kernel owns the commit DAG, staging validation, truth maintenance, deterministic projection, and audit invariants. A **domain profile** (`Profile`) supplies domain semantics: admitted vocabulary (`Ontology`), evidence span parsing (`SpanPolicy`), horizon ordering (`HorizonPolicy`), entity split propagation (`SplitPolicy`), and document version precedence (`AuthorityPolicy`).

## `Profile` contract

A `Profile` is an immutable dataclass binding an identifier, a version string, an `Ontology`, and four policy strategies:

```python
from kvcs_core import (
    GenericSpanPolicy,
    GenericSplitPolicy,
    Ontology,
    OrdinalHorizonPolicy,
    Profile,
    SimpleAuthorityPolicy,
)

PAPERS_PROFILE = Profile(
    profile_id="papers",
    profile_version="1.0",
    ontology=Ontology(
        entity_types=frozenset({"PAPER", "THEOREM", "METHOD", "DATASET"}),
        scope_kinds=frozenset({"main", "section", "appendix"}),
        mention_kinds=frozenset({"term", "citation"}),
        predicates=frozenset({"PROVES", "ASSUMES", "CITES"}),
        default_entity_type="PAPER",
        default_scope_kind="main",
        default_evidence_kind="paper",
    ),
    span_policy=GenericSpanPolicy(),
    horizon_policy=OrdinalHorizonPolicy(),
    split_policy=GenericSplitPolicy(),
    authority_policy=SimpleAuthorityPolicy(),
)
```

Both `profile_id` and `profile_version` must be non-empty strings. Every repository records both values in `repo_meta` at `KvcsRepository.init(...)`.

## Ontology and policies

### `Ontology`

`Ontology` defines the vocabulary admitted by `KvcsRepository.stage_ops`:

| Field | Type | Purpose |
| --- | --- | --- |
| `entity_types` | `frozenset[str]` | Allowed `entity_type` values for `ADD_ENTITY` and `SPLIT_ENTITY` (`INVALID_ENTITY_TYPE` on rejection). |
| `scope_kinds` | `frozenset[str]` | Allowed `scope_kind` values for `OPEN_SCOPE` (`INVALID_SCOPE_KIND` on rejection). |
| `mention_kinds` | `frozenset[str]` | Allowed `mention_kind` values for `ADD_MENTION` (`INVALID_MENTION_KIND` on rejection). |
| `predicates` | `frozenset[str] \| None` | Optional closed predicate set (`None` permits any predicate). |
| `default_entity_type` | `str \| None` | Optional default entity type for consumer helpers. |
| `default_scope_kind` | `str` | Default root scope kind (defaults to `"main"`). |
| `default_evidence_kind` | `str` | Default `evidence_kind` populated on `ADD_ASSERTION` when omitted. |

### `SpanPolicy` (`GenericSpanPolicy`)

`SpanPolicy` parses raw span dictionaries into `SourceSpan`, validates span invariants, and derives mention IDs without embedding entity IDs (K-2).

- `GenericSpanPolicy(legacy_spine_ids=False)` normalizes `(doc_id, block_id, char_start, char_end, quote_sha256)`.
- Legacy input carrying `spine_index` instead of `block_id` is normalized to `block_id="spine:<index>"` while preserving `locator["spine_index"]`.
- Setting `legacy_spine_ids=True` retains historical spine-based mention ID hashes for pre-profile databases.

### `HorizonPolicy` (`OrdinalHorizonPolicy`)

`HorizonPolicy` enforces monotonic disclosure ordering at commit time (`validate_commit`) and per-operation visibility (`is_visible`) against a `Horizon(ordinal, char_end=None)` boundary. Projection filters commits by ordinal, then calls `is_visible` for each operation with the operation's evidence `char_end` (`0` when the operation has no character evidence):

- `OrdinalHorizonPolicy` requires `ordinal >= parent_ordinal` across all parent commits, and `char_end >= parent_char_end` when `ordinal == parent_ordinal` and both character offsets are present.
- `OrdinalHorizonPolicy.is_visible` hides operations above the ordinal horizon and, when the horizon has a character ceiling, operations whose evidence `char_end` exceeds it.

### `AuthorityPolicy` (`SimpleAuthorityPolicy`)

`AuthorityPolicy` determines which non-retracted document version is selected when multiple versions exist within `(horizon, as_of)`:

- `SimpleAuthorityPolicy` ranks `published (3) > accepted (2) > preprint (1) > draft (0)` (unknown labels rank `0`, `retracted (-1)` is excluded) and breaks ties deterministically by `(rank, effective_from, version)`.

### `SplitPolicy` (`GenericSplitPolicy`)

`SplitPolicy` defines how `SPLIT_ENTITY` updates projected state when an entity splits at a commit without rewriting ancestor history (K-4):

- `GenericSplitPolicy` creates the new entity, rebinds `reassigned_mention_ids`, and moves only assertions and names explicitly named in `reassign_assertion_ids` and `reassign_name_ids`. Domain-specific propagation rules belong in external profile implementations.

## `ProfileRegistry` and multi-tenant isolation

By default, module-level helpers (`register_profile`, `get_profile`, `registered_profile_ids`) use the process-wide `DEFAULT_REGISTRY`. In multi-tenant services, test suites, or applications loading different profile versions side by side, create isolated `ProfileRegistry` instances instead of mutating `DEFAULT_REGISTRY`:

```python
from kvcs_core import KvcsRepository, ProfileRegistry

tenant_registry = ProfileRegistry()  # seeded with GENERIC_PROFILE unless include_generic=False
with KvcsRepository.init(
    db_path,
    work_id="paper-001",
    edition_key="arxiv:2601.00001",
    profile=PAPERS_PROFILE,
    registry=tenant_registry,
    register_in_registry=True,
    default_scope_label="Main Scope",
) as repo:
    ...

# Reopen later using the isolated registry; DEFAULT_REGISTRY remains untouched.
with KvcsRepository.open(db_path, registry=tenant_registry) as reopened:
    ...
```

Key properties of `ProfileRegistry`:

- **Thread-safe**: All reads and writes are guarded by a re-entrant lock (`threading.RLock`).
- **Opt-out generic seeding**: `ProfileRegistry(include_generic=False)` starts empty.
- **Explicit overwrite guard**: `.register(profile)` is idempotent for identical profiles and raises `ValueError` on conflicting definitions unless `replace=True` is passed.
- **Version-checked lookup**: `.get(profile_id, expected_version=...)` raises `ValueError` if unknown or `ProfileMismatchError` if `expected_version` differs.
- **Snapshotting**: `.clone()` returns an independent copy without sharing mutable state.

When using lower-level projection directly from a SQLite connection, pass the isolated registry via `project_state_from_conn(conn, registry=tenant_registry)`.

## Fail-closed compatibility and version upgrades

`KvcsRepository.open(...)` always runs `validate_profile_compatibility(stored_id, stored_ver, profile, allow_version_upgrade=allow_version_upgrade)` against `repo_meta`, even when an explicit `profile=` object is supplied:

1. **Wrong `profile_id`**: Always raises `ProfileMismatchError` (even when `allow_version_upgrade=True`).
2. **Wrong `profile_version` with `allow_version_upgrade=False` (default)**: Raises `ProfileMismatchError`.
3. **Explicit upgrade with `allow_version_upgrade=True`**: Validates that `profile_id` matches, updates `repo_meta['profile_version']` to the new profile's version, and opens the repository cleanly.

```python
with KvcsRepository.open(
    db_path,
    profile=PAPERS_PROFILE_V2,
    allow_version_upgrade=True,
) as upgraded_repo:
    assert upgraded_repo.meta()["profile_version"] == "2.0"
```
