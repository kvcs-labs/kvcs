# Visibility and Suppression Diagnostics (`kvcs_core.explain`)

Status: **Implemented** · `kvcs_core.explain`, `kvcs explain` CLI, and JSON-RPC `explain_visibility`

`kvcs_core.explain` answers why a specific assertion or document (or document version) is visible, active, selected, flagged for review, or suppressed under a given revision, disclosure horizon, valid-time date, and scope filter. All `VisibilityReason.detail` strings are structural and K-10 safe (they never embed source prose or quotes).

## Visibility vs. Activeness vs. Selection

`VisibilityExplanation` distinguishes three orthogonal projection states:

- **`visible`**: `True` when the target is present in the materialized `ProjectedState` (`state.assertions` for assertions, `state.document_version_index` for `document_version`, or `state.document_versions` for `document`).
- **`active`**: `True` when the target is eligible for active retrieval (for assertions: `visible`, non-terminal `epistemic_status`, and not `TMS_INVALIDATED`; for documents: `visible` and selected by `AuthorityPolicy`).
- **`selected`**: `True` when the target (or a version of it) is selected into the active projected view (`state.documents[doc_id]` for documents, matching `active` for assertions).

## `VisibilityReasonCode` Reference

| Code | Blocking | Target | Meaning |
| --- | --- | --- | --- |
| `VISIBLE` | No | Both | Target is visible, active, and selected with no warnings. |
| `NOT_FOUND_IN_LINEAGE` | Yes | Both | Target has no operations in the ancestor lineage of `resolved_commit_id` (e.g., nonexistent or on an unmerged branch). |
| `POST_HORIZON_ORDINAL` | Yes | Both | All lineage creation operations exceed `max_reveal_ordinal`. |
| `POST_HORIZON_CHAR_END` | Yes | Both | All ordinal-eligible creation operations exceed `max_char_end`. |
| `OUTSIDE_SCOPE` | Yes | Both | All horizon-eligible creation operations belong to scopes other than `scope_filter`. |
| `VALID_TIME_MISMATCH` | Yes | Both | Target's `[effective_from, effective_to)` interval excludes `as_of`. |
| `SUPERSEDED_OP` | Yes | Both | Creation operation was superseded via `CORRECT_COMMIT` without recreating the target. |
| `TERMINAL_EPISTEMIC_STATUS` | Yes | Assertion | Assertion has a terminal status (`CONTRADICTED`, `RETRACTED`, or `SUPERSEDED`). |
| `TMS_INVALIDATED` | Yes | Assertion | A hard (`depends_on`) Doyle TMS path from a terminal, retracted, or superseded premise invalidates the assertion. |
| `TMS_NEEDS_REVIEW` | No | Assertion | A soft (`supports` / `assumes`) TMS path flags the active assertion with `needs_review=True`. |
| `DOCUMENT_RETRACTED` | Yes | Document | Document version carries a `RETRACT_DOCUMENT` tombstone or negative authority rank (`"retracted"`). |
| `DOCUMENT_SUPERSEDED` | Yes | Document | Document version is excluded by an active `SUPERSEDE_DOCUMENT` edge at `as_of`. |
| `LOWER_AUTHORITY_RANK` | Yes | Document | Version is admissible at `as_of`, but another version of `doc_id` ranked higher under `AuthorityPolicy`. |

## Python API

```python
from kvcs_core import explain_visibility

exp = explain_visibility(
    repo,
    assertion_id="asrt_1",
    rev="refs/heads/main",
    max_reveal_ordinal=3,
    max_char_end=250,
    as_of="2025-01-15",
    scope_filter="scope:main",
)
print(exp.to_dict())
```

Pass either `assertion_id` or `doc_id` (with optional `version`), never neither or both (`ValueError`).

## CLI Usage (`kvcs explain`)

```bash
# Explain an assertion under horizon and valid-time constraints
uv run python -m kvcs_core explain \
  --db repo.sqlite \
  --assertion-id asrt_1 \
  --rev refs/heads/main \
  --max-rev 3 \
  --max-char-end 250 \
  --as-of 2025-01-15 \
  --scope scope:main

# Explain a specific document version
uv run python -m kvcs_core explain \
  --db repo.sqlite \
  --doc-id doc:paper \
  --version v1
```

The command emits `explanation.to_dict()` as sorted JSON (`indent=2, sort_keys=True`).

## JSON-RPC Usage (`explain_visibility`)

`KvcsRpcDispatcher` exposes `explain_visibility` with parameters `assertion_id`, `doc_id`, `version`, `rev`, `max_reveal_ordinal`, `max_char_end`, `as_of`, and `scope_filter`:

```json
{
  "jsonrpc": "2.0",
  "id": "diag-1",
  "method": "explain_visibility",
  "params": {
    "doc_id": "doc:paper",
    "version": "v1",
    "as_of": "2025-01-15"
  }
}
```
