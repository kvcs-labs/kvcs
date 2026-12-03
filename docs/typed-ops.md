# Typed Operations and Read Views

Status: **Implemented** · `kvcs_core.ops` & `kvcs_core.views`

`kvcs_core.ops` provides validated builder functions for all 18 `OpKind` operations and `make_source_span` for copyright-safe `SourceSpan` construction. `kvcs_core.views` wraps `ProjectedState` in immutable, deeply frozen `@dataclass(frozen=True, slots=True)` view models via `ProjectedStateView` and `project_view`.

## Source spans (`make_source_span`)

Every assertion, name, state change, or mention can be anchored to a `SourceSpan`:

```python
from kvcs_core import make_source_span

# Auto-computes sha256_hex(quote) and retains quote for local inspection
span = make_source_span("doc:paper", "sec:2", 12, 48, quote="Theorem 1 holds for all k >= 1.")

# Publication-safe span: computes quote_sha256 from quote, then strips verbatim quote
redacted = make_source_span(
    "doc:paper",
    "sec:2",
    12,
    48,
    quote="Theorem 1 holds for all k >= 1.",
    include_quote=False,
)
```

Validation contract:

- `doc_id` and `block_id` must be non-empty strings.
- `char_start` and `char_end` must be integers (booleans rejected) with `0 <= char_start <= char_end`.
- At least one of `quote` or `quote_sha256` must be provided; `quote_sha256` must be a 64-character hexadecimal digest.

## All 18 typed op builders

Every builder returns a `GraphOp`, validates inputs early with `ValueError`, and accepts optional `evidence: SourceSpan | Mapping[str, Any] | None = None`, `op_id: str | None = None`, and `premise_refs: Sequence[JustificationRef] = ()`.

### 1. Document lifecycle

| Builder | `OpKind` | Required arguments | Notes |
| --- | --- | --- | --- |
| `register_document` | `REGISTER_DOCUMENT` | `doc_id`, `version` | Validates optional `content_sha256`, ISO `effective_from`/`effective_to`, `authority`, `metadata` |
| `retract_document` | `RETRACT_DOCUMENT` | `doc_id`, `version`, `reason` | Appends tombstone; supports `content_removed: bool = False` |
| `supersede_document` | `SUPERSEDE_DOCUMENT` | `doc_id`, `from_version`, `to_version`, `reason` | Rejects `from_version == to_version`; supports ISO `effective_from` |

### 2. Scope management

| Builder | `OpKind` | Required arguments | Notes |
| --- | --- | --- | --- |
| `open_scope` | `OPEN_SCOPE` | `scope_id`, `scope_kind` | Supports `parent_scope_id`, `title`, `lifecycle` |
| `close_scope` | `CLOSE_SCOPE` | `scope_id`, `resolution_status` | Enforces `popped`, `refuted`, `open`, or `merged` |
| `cite_scope` | `CITE_SCOPE` | `from_scope_id`, `target_scope_id`, `citation_kind` | Supports `anchor_id`, `target_entity_id` |

### 3. Entities, names, and mentions

| Builder | `OpKind` | Required arguments | Notes |
| --- | --- | --- | --- |
| `add_entity` | `ADD_ENTITY` | `entity_id`, `entity_type` | Supports `canonical_name_id` |
| `add_name` | `ADD_NAME` | `entity_id`, `display_text` | Auto-generates `name_id` when omitted; supports `name_kind` |
| `add_mention` | `ADD_MENTION` | `source_span`, `surface`, `mention_kind` | Enforces K-2: derives deterministic `mention_id` via `span_policy` / `make_mention_id` |
| `bind_mention` | `BIND_MENTION` | `mention_id`, `entity_id` | `entity_id=None` creates an unresolved binding (K-3) |
| `demote_descriptor` | `DEMOTE_DESCRIPTOR` | `entity_id` | Marks non-referential descriptor entities with `reason` |

### 4. Entity state and assertions

| Builder | `OpKind` | Required arguments | Notes |
| --- | --- | --- | --- |
| `set_entity_state` | `SET_ENTITY_STATE` | `entity_id`, `state_key`, `state_val` | Appends scoped state history entry |
| `add_assertion` | `ADD_ASSERTION` | `subject_id`, `predicate`, `object_ref` | Supports `epistemic_status`, `subject_version`, `object_version`, `effective_from`, `effective_to`, `qualifier`, `mention_ids`, `evidence_kind` |
| `transition_assertion` | `TRANSITION_ASSERTION` | `assertion_id`, `to_status` | Validates `to_status` against `EpistemicStatus`; supports `reason`, `transition_id` |

### 5. Identity links and splitting

| Builder | `OpKind` | Required arguments | Notes |
| --- | --- | --- | --- |
| `link_identity` | `LINK_IDENTITY` | `left_id`, `right_id`, `relation` | Enforces `relation in ("SAME_AS", "DISTINCT")` and `EpistemicStatus` |
| `split_entity` | `SPLIT_ENTITY` | `source_entity_id`, `new_entity_id`, `reassigned_mention_ids` | Enforces distinct IDs and non-empty mentions (K-4) |

### 6. Cross-scope carry-over and corrections

| Builder | `OpKind` | Required arguments | Notes |
| --- | --- | --- | --- |
| `cherry_pick_op` | `CHERRY_PICK_OP` | `source_op_id`, `target_scope_id` | Replays a prior committed op inside `target_scope_id` |
| `correct_commit` | `CORRECT_COMMIT` | `target_commit_id`, `superseded_op_id`, `replacement_ops`, `reason` | Appends non-destructive correction (K-1) |

## Immutable read views (`ProjectedStateView` and `project_view`)

`project_view` projects a repository into a deeply immutable `ProjectedStateView`:

- All view dataclasses (`DocumentVersionView`, `DocumentRetractionView`, `DocumentSupersessionView`, `ScopeView`, `ScopeCitationView`, `EntityView`, `EntityNameView`, `MentionView`, `MentionBindingView`, `EntityStateEntryView`, `AssertionView`, `AssertionTransitionView`, `IdentityLinkView`, `ProjectedStateView`) are `@dataclass(frozen=True, slots=True)`.
- All top-level maps and nested `metadata`, `qualifier`, `evidence`, `source_span`, and `state_val` containers are wrapped in `MappingProxyType` or `tuple` so `read_only=True` cached snapshots cannot be mutated.
- `view.state_hash()` matches `project_state(...).state_hash()` identically.
- `valid_time_mode` supports `"strict"` (apply `as_of` valid-time interval filtering) and `"ignore"` (bypass `as_of` filtering).

Query helpers on `ProjectedStateView`:

- `document(doc_id) -> DocumentVersionView | None`
- `document_versions(doc_id) -> tuple[DocumentVersionView, ...]` (also indexable as a mapping via `view.document_versions[doc_id]`)
- `entity(entity_id) -> EntityView | None`
- `entity_names_for(entity_id) -> tuple[EntityNameView, ...]`
- `assertion(assertion_id) -> AssertionView | None`
- `active_assertions(subject_id=None, predicate=None, scope_id=None) -> tuple[AssertionView, ...]`
- `mention(mention_id) -> MentionView | None`
- `binding_for(mention_id) -> MentionBindingView | None`
- `scope(scope_id) -> ScopeView | None`
- `cluster_of(entity_id) -> str | None`
- `state_hash() -> str`

## Runnable example

```python
from pathlib import Path
from tempfile import TemporaryDirectory

from kvcs_core import (
    GENERIC_PROFILE,
    KvcsRepository,
    make_source_span,
    ops,
    project_view,
    run_doctor,
)

with TemporaryDirectory() as tmp:
    db_path = Path(tmp) / "example.sqlite"
    span = make_source_span("doc:1", "sec:1", 0, 18, quote="Alice proved Lemma 1")

    with KvcsRepository.init(
        db_path, work_id="demo", edition_key="doc:1", profile=GENERIC_PROFILE
    ) as repo:
        staged = repo.stage_ops(
            [
                ops.register_document("doc:1", "v1", authority="published"),
                ops.add_entity("ent_alice", "PERSON", canonical_name_id="nm_alice"),
                ops.add_name("ent_alice", "Alice", name_id="nm_alice", name_kind="canonical"),
                ops.add_mention(span, "Alice", "name", entity_id="ent_alice"),
                ops.add_assertion(
                    "ent_alice",
                    "PROVED",
                    "lem_1",
                    assertion_id="ast_1",
                    evidence=span,
                ),
            ]
        )
        assert staged.ok
        repo.commit(message="initial extraction", reveal_ordinal=1, reveal_char_end=18)

        assert run_doctor(repo).ok
        view = project_view(repo)
        assert view.entity("ent_alice") is not None
        assert len(view.active_assertions(subject_id="ent_alice")) == 1
```
