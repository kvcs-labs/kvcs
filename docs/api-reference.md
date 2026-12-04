# Public Python API Reference (`kvcs_core`)

Status: **Implemented** · Kernel v0.0.2

Most kernel entry points are re-exported from `kvcs_core`. Module-qualified imports (such as `kvcs_core.ops`, `kvcs_core.views`, and `kvcs_core.exporters.graphpack`) remain available for explicit namespacing.

## `kvcs_core.store` — Repository ledger (`KvcsRepository`)

`KvcsRepository` owns ledger persistence (SQLite by default or any `LedgerBackend`), staging validation, commit sealing, branches, tags, bridge commits, and document retraction purge hooks.

- `KvcsRepository.init(db_path, *, work_id, edition_key, body_winnow_fingerprint="", profile=None, registry=None, register_in_registry=False, default_scope_label="Main Scope", busy_timeout_ms=5000, blob_store=None, commit_hooks=(), projection_stores=()) -> KvcsRepository`
- `KvcsRepository.open(db_path, *, profile=None, registry=None, allow_version_upgrade=False, auto_migrate=False, busy_timeout_ms=5000, blob_store=None, commit_hooks=(), projection_stores=()) -> KvcsRepository`
- `KvcsRepository.init_backend(backend, *, work_id, edition_key, body_winnow_fingerprint="", profile=None, registry=None, register_in_registry=False, default_scope_label="Main Scope", blob_store=None, commit_hooks=(), projection_stores=()) -> KvcsRepository`
- `KvcsRepository.from_backend(backend, *, profile=None, registry=None, allow_version_upgrade=False, blob_store=None, commit_hooks=(), projection_stores=()) -> KvcsRepository`
- `repo.backend -> LedgerBackend`, `repo.blob_store -> BlobStore | None`, `repo.projection_stores -> tuple[GraphProjectionStore, ...]`
- `repo.register_commit_hook(hook: CommitHook) -> None`
- `repo.register_projection_store(store: GraphProjectionStore) -> None`
- `repo.sync_projection_stores(*, rev="refs/heads/main", max_reveal_ordinal=None, as_of=None) -> list[dict[str, Any]]`
- `repo.close() -> None` (context manager supported via `with KvcsRepository.open(...) as repo:`)
- `repo.meta() -> dict[str, str]`
- `repo.head_commit(branch_name="main") -> CommitRecord`
- `repo.get_commit(commit_id) -> CommitRecord`
- `repo.list_commits(*, rev="refs/heads/main", max_reveal_ordinal=None, scope_id=None) -> list[CommitRecord]`
- `repo.list_refs() -> list[dict[str, str]]`
- `repo.list_scopes() -> list[dict[str, Any]]`
- `repo.create_branch(branch_name, *, from_rev="HEAD") -> str`
- `repo.create_tag(tag_name, *, rev="HEAD") -> str`
- `repo.stage_ops(ops, *, slot="default", branch_name="main", base_commit_id=None) -> StagingResult`
- `repo.commit(*, message, reveal_ordinal, reveal_char_end=None, stage=CommitStage.STAGE1, author_kind=AuthorKind.LLM, author_id="worker", primary_scope_id="scope:main", branch_name="main", slot="default", extra_parents=(), chapter_boundary=False, checkpoint_config=None, expected_parent_commit_id=None) -> CommitRecord`
- `repo.register_conditional_ops(*, entry_id, required_tokens, ops, message) -> None`
- `repo.list_unlocked_conditional_ops(tokens) -> list[dict[str, Any]]`
- `repo.register_bridge_commit(*, bridge_id, required_chapters, ops, message) -> None` (legacy alias)
- `repo.list_unlocked_bridge_commits(read_chapters) -> list[dict[str, Any]]` (legacy alias)
- `repo.register_purge_hook(hook: ContentPurgeHook | Callable[..., Any]) -> None`
- `repo.register_index_hook(hook: RetrieverIndexHook | Any) -> None`
- `repo.backfill_index_hook(hook: RetrieverIndexHook | Any, *, rev="refs/heads/main") -> int`
- `repo.retract_document_with_purge(*, doc_id, version, reason, reveal_ordinal, evidence=None, scope_id="scope:main", branch_name="main", stage=CommitStage.STAGE1, author_kind=AuthorKind.DETERMINISTIC, author_id="curator", content_removed=True, purge_metadata=None, reveal_char_end=None) -> dict[str, Any]` (also returns `"index_purges": int`)

Supporting protocol, exception, and helper:

- `CommitConflictError(RuntimeError)`: raised on CAS mismatch with `branch_name`, `expected_parent_commit_id`, and `actual_head_commit_id`.
- `ContentPurgeHook`: protocol with `purge(*, repo_id, doc_id, version, version_key, metadata) -> bool | Mapping[str, Any]`.
- `compute_manifest_hash(...) -> str`: canonical SHA-256 over commit lineage and ops.

## `kvcs_core.ops` — Typed operation builders

See [typed-ops.md](typed-ops.md) for the full field contract of `make_source_span` and all 18 builders:

- Span helper: `make_source_span(doc_id, block_id, char_start, char_end, *, quote=None, quote_sha256=None, include_quote=True, locator=None) -> SourceSpan`
- Document lifecycle: `register_document`, `retract_document`, `supersede_document`
- Scope management: `open_scope`, `close_scope`, `cite_scope`
- Entities, names, mentions: `add_entity`, `add_name`, `add_mention`, `bind_mention`, `demote_descriptor`
- State and assertions: `set_entity_state`, `add_assertion`, `transition_assertion`
- Identity and splitting: `link_identity`, `split_entity`
- Cross-scope and corrections: `cherry_pick_op`, `correct_commit`

## `kvcs_core.views` — Immutable typed read views

- `project_view(repo_or_conn, *, rev="refs/heads/main", max_reveal_ordinal=None, max_reveal_char_end=None, as_of=None, read_only=True, valid_time_mode="strict", scope_filter=None, use_checkpoints=True, use_cache=True) -> ProjectedStateView`
- `ProjectedStateView`: frozen view dataclass constructed via `ProjectedStateView.from_projected_state(state)` with query helpers `document`, `document_versions`, `entity`, `entity_names_for`, `assertion`, `active_assertions`, `mention`, `binding_for`, `scope`, `cluster_of`, and `state_hash()`.
- Typed item dataclasses: `DocumentVersionView`, `DocumentRetractionView`, `DocumentSupersessionView`, `ScopeView`, `ScopeCitationView`, `EntityView`, `EntityNameView`, `MentionView`, `MentionBindingView`, `EntityStateEntryView`, `AssertionView`, `AssertionTransitionView`, `IdentityLinkView`.

## `kvcs_core.projector` — Deterministic DAG replay, TMS impact, and diff

- `ProjectedState`: raw materialized projection container (`to_canonical_dict()`, `from_checkpoint_dict(...)`, `state_hash()`).
- `project_state(repo_or_conn, *, rev="refs/heads/main", max_reveal_ordinal=None, max_char_end=None, as_of=None, scope_filter=None, use_checkpoints=True, use_cache=True, read_only=False) -> ProjectedState`
- `project_state_from_conn(conn, *, profile=None, registry=None, ...) -> ProjectedState`
- `project_local_state(repo_or_conn, *, entity_ids=(), assertion_ids=(), doc_ids=(), rev="refs/heads/main", max_reveal_ordinal=None, max_char_end=None, as_of=None, scope_filter=None, registry=None) -> ProjectedState`
- `clear_projection_cache() -> None`
- `compute_tms_impact_set(repo_or_conn, *, premise_kind, premise_id, rev="refs/heads/main", max_reveal_ordinal=None, as_of=None, hard_relations=("depends_on",), policy="tiered") -> dict[str, Any]`
- `diff_states(state_a, state_b) -> GraphDiff`
- `resolve_revision(conn, rev) -> str`, `collect_ancestor_chain(conn, tip_commit_id) -> list[sqlite3.Row]`

## `kvcs_core.profile` — Domain profile contracts

See [profiles.md](profiles.md) for the full policy guide, multi-tenant registry isolation, and version upgrade behavior.

- `Profile`: frozen bundle combining `profile_id`, `profile_version`, `ontology: Ontology`, `span_policy: SpanPolicy`, `horizon_policy: HorizonPolicy`, `split_policy: SplitPolicy`, and `authority_policy: AuthorityPolicy`.
- `Ontology`: closed/open vocabulary for `entity_types`, `scope_kinds`, `mention_kinds`, and optional `predicates`.
- `Horizon(ordinal, char_end=None)`: disclosure boundary value object.
- Default implementations: `GENERIC_PROFILE`, `GenericSpanPolicy`, `OrdinalHorizonPolicy`, `GenericSplitPolicy`, `SimpleAuthorityPolicy`.
- Protocols: `SpanPolicy`, `HorizonPolicy`, `SplitPolicy`, `AuthorityPolicy`.
- Compatibility & isolation: `ProfileMismatchError`, `ProfileRegistry(include_generic=True)` (`.register`, `.get`, `.has`, `.profile_ids`, `.clone`), `DEFAULT_REGISTRY`, `validate_profile_compatibility(stored_profile_id, stored_profile_version, profile, *, allow_version_upgrade=False)`.
- Global helpers (`DEFAULT_REGISTRY` wrappers): `register_profile(profile, *, replace=False)`, `get_profile(profile_id, *, expected_version=None)`, `registered_profile_ids()`.

## `kvcs_core.doctor` — Zero-LLM invariant audit

- `run_doctor(repo, *, check_horizons=True, check_char_cutoffs=True, max_horizons=0, max_char_cutoffs=64, since_commit_id=None, block_texts=None, spine_texts=None) -> DoctorReport`

Audits DAG acyclicity, manifest hashes, K-2 mention purity, document references, scope lifecycle, projected referential integrity, TMS cycles, checkpoint parity, optional block anchor resolution, and P-SPOILER-09 ordinal/char-cutoff non-interference.

## `kvcs_core.explain` — Visibility and suppression diagnostics

See [diagnostics.md](diagnostics.md) for the full `VisibilityReasonCode` reference, CLI flags, and JSON-RPC examples.

- `VisibilityReasonCode(StrEnum)`: `VISIBLE`, `NOT_FOUND_IN_LINEAGE`, `POST_HORIZON_ORDINAL`, `POST_HORIZON_CHAR_END`, `OUTSIDE_SCOPE`, `VALID_TIME_MISMATCH`, `SUPERSEDED_OP`, `TERMINAL_EPISTEMIC_STATUS`, `TMS_INVALIDATED`, `TMS_NEEDS_REVIEW`, `DOCUMENT_RETRACTED`, `DOCUMENT_SUPERSEDED`, `LOWER_AUTHORITY_RANK`.
- `VisibilityReason(code, detail, blocking, commit_id=None, op_id=None, reveal_ordinal=None, reveal_char_end=None)`: frozen K-10 safe reason record with `.to_dict()`.
- `VisibilityExplanation(target_kind, target_id, rev, resolved_commit_id, visible, active, selected, reasons, effective_from=None, effective_to=None, epistemic_status=None, selected_version_key=None, tms_tier=None, tms_causes=(), needs_review=False)`: frozen explanation dataclass with `.to_dict()`.
- `explain_visibility(repo_or_conn, *, assertion_id=None, doc_id=None, version=None, rev="refs/heads/main", max_reveal_ordinal=None, max_char_end=None, as_of=None, scope_filter=None) -> VisibilityExplanation`.

## `kvcs_core.tools` — Budgeted Stage-2 query session

- `build_resume_compact(repo, *, max_reveal_ordinal, max_char_end=None, max_tokens=1000) -> dict[str, Any]`
- `KvcsToolSession(repo, max_reveal_ordinal, max_char_end=None, tier=BudgetTier.NORMAL)`:
  - `kvcs_grep(query, *, scope_id=None, limit=25) -> dict[str, Any]`
  - `kvcs_log(*, entity_id=None, scope_id=None, limit=25) -> dict[str, Any]`
  - `kvcs_blame(object_id, *, limit=20) -> dict[str, Any]`
  - `kvcs_diff(a, b, *, mode="scope") -> dict[str, Any]`

## `kvcs_core.citations` — Version-aware citation closure

- `citation_closure(repo_or_conn, *, seed, seed_version=None, direction="incoming", predicate="CITES", max_depth=3, as_of=None, max_reveal_ordinal=None, include_retracted=False, include_retracted_assertions=False) -> dict[str, Any]`

Traverses `CITES` (or custom predicate) assertions across `document_version_index` while respecting disclosure horizons, `as_of` valid time, and non-terminal epistemic statuses (K-15).

## `kvcs_core.storage` & `kvcs_core.backends` — Pluggable storage and audit sinks

See [backends.md](backends.md) for URI schemes, optional extras, and adapter configuration.

- Protocols & events: `LedgerBackend`, `BlobStore`, `CommitHook`, `CommitEvent`.
- Built-in stdlib implementations: `SqliteLedgerBackend`, `InMemoryLedgerBackend`, `FileSystemBlobStore`, `InMemoryBlobStore`, `ClickHouseAuditSink`.
- Optional database adapters: `PostgresLedgerBackend` (`kvcs[postgres]`), `MySqlLedgerBackend` (`kvcs[mysql]`), `MongoLedgerBackend` (`kvcs[mongo]`), plus `require_optional_dependency(package, extra)`.
- Registry & URI opener: `BackendRegistry`, `DEFAULT_BACKEND_REGISTRY`, `register_backend(scheme, factory, *, replace=False)`, `open_repository(uri_or_path, ...) -> KvcsRepository`.

## `kvcs_core.graph_store` — Read-optimized graph projection stores

See [backends.md](backends.md) for Cypher, WOQL, and in-memory neighbor traversal semantics.

- `GraphProjectionStore`: `@runtime_checkable` protocol defining `sync_projection(...)`, `query_neighbors(...)`, and `close()`.
- `ProjectionSnapshot`: normalized frozen snapshot (`repo_id`, `rev`, `state_hash`, `scopes`, `entities`, `assertions`, `identity_links`).
- `extract_projection_snapshot(state_or_view, *, repo_id="", rev="refs/heads/main", state_hash=None) -> ProjectionSnapshot`.
- Implementations: `InMemoryGraphProjectionStore` (stdlib), `TerminusDbProjectionStore` (stdlib HTTP/WOQL), `Neo4jProjectionStore` (optional `kvcs[neo4j]`).

## `kvcs_core.decisions` — Structured probability decisions and TMS review

See [decisions.md](decisions.md) for protocol details, adapter usage, and K-10 state-card sanitization.

- `DecisionCallable`: `@runtime_checkable` protocol defining `decide(*, state, questions) -> DecisionResult`.
- `DecisionQuestion(question_id, question_type, instructions, criteria)` (`"noul"` or `"choice"`, `.to_payload()`).
- `DecisionResult(model, answers, usage, latency_ms=0.0)`.
- `DecisionClient(*, endpoint, model, api_key=None, api_key_env=None, wire_format="auto", timeout_seconds=60, max_retries=3, bypass_proxy=False)`: `.decide(*, state, questions) -> DecisionResult`.
- `ChatDecisionAdapter(chat, *, model=None, max_tokens=1024, reasoning_effort=None, system_prompt=None)`: adapts any `LlmChatCallable` (e.g. `OpenAiCompatChatClient`) to `DecisionCallable`.
- `select_closed_edges(client, *, state, candidates, threshold=0.5, instructions=None, criteria=None) -> list[dict[str, Any]]`.
- `ReviewVerdict(StrEnum)`: `NEEDS_REVIEW`, `UNAFFECTED`, `INSUFFICIENT_EVIDENCE`.
- `ReviewEvaluation`: frozen evaluation dataclass (`target_id`, `verdict`, `probabilities`, `cited_evidence_ids`, `candidate_evidence_ids`, `confidence`, `model`, `latency_ms`, `usage`, `.to_dict()`).
- `evaluate_impact_review(decider, *, target_id, state, candidate_evidence_ids, citation_threshold=0.5, ...) -> ReviewEvaluation`.
- `evaluate_tms_reviews(repo_or_conn, decider, *, premise_kind, premise_id, rev="refs/heads/main", max_reveal_ordinal=None, as_of=None, threshold=0.5, max_items=None, include_quotes=False) -> list[ReviewEvaluation]`.

## `kvcs_core.federation` — Cross-repository URI routing

- `KvcsUri(repo_id, rev, target_kind, target_id)` (`.format() -> str`).
- `format_kvcs_uri(repo_id, target_kind, target_id, *, rev=None) -> str`
- `parse_kvcs_uri(uri) -> KvcsUri`
- `FederatedWorkspace(repos=None)`:
  - `FederatedWorkspace.from_config(config) -> FederatedWorkspace`
  - `register_repo(repo_id, repo, *, own=False) -> None`
  - `close() -> None`
  - `resolve_uri(uri, *, max_reveal_ordinal=None, max_char_end=None, as_of=None) -> dict[str, Any]`
  - `project_federated(target_uris=None, *, rev_overrides=None, max_reveal_ordinal=None, max_char_end=None, as_of=None) -> dict[str, Any]`
  - `trace_federated_tms(source_uris, *, rev_overrides=None, hard_relations=("depends_on",), policy="tiered", as_of=None) -> dict[str, Any]`

## `kvcs_core.ingest` — Chunking and repository ingestion

See [ingestion-and-qcce.md](ingestion-and-qcce.md) for usage contracts and examples.

- `TextChunk(doc_id, block_id, char_start, char_end, text, quote_sha256, locator)`: frozen character-indexed slice.
- `chunk_text(doc_id, text, *, block_prefix="blk", chunk_size=800, overlap=80, include_quote=True, preserve_paragraphs=True) -> tuple[TextChunk, ...]`.
- `span_for_substring(doc_id, block_id, block_text, quote, *, occurrence=0, include_quote=True, locator=None) -> SourceSpan`.
- `to_source_span(chunk, *, include_quote=True) -> SourceSpan`.
- `IngestionReport(commit_record, accepted_count, rejected_ops, doc_version_key, mention_ids, chunk_count)`.
- `IngestionRejectedError(ValueError)`: raised when staged operations remain rejected.
- `DocumentIngestor(repo)`: `.ingest_document_chunks(doc_id, version, text, *, reveal_ordinal, ...)` builds `REGISTER_DOCUMENT` + `ADD_MENTION` ops, supports single-shot `repair_fn`, and commits atomically.

## `kvcs_core.qcce` — Query-Conditioned Closure Engine

- `QueryMode(StrEnum)`: `AS_OF`, `INTERVAL_SOFT`, `VERSION_DIFF`, `CAUSAL_IMPACT`.
- `QueryIR(question, seed_entities=(), predicates=(), as_of=None, hops=2, mode=QueryMode.AS_OF, diff_revs=None, max_reveal_ordinal=None, max_char_end=None, scope_id=None)`.
- `ClosureEvidenceItem` & `EvidenceBundle(items, review_flagged_ids, superseded_ids, state_hash, diff=None)` with `.assertion_ids()` and `.to_prompt_context(include_quotes=False)`.
- `compile_rule_ir(question, repo_or_view, *, rev="refs/heads/main", max_reveal_ordinal=None, max_char_end=None, as_of=None, hops=2, mode=QueryMode.AS_OF, diff_revs=None, scope_id=None, seed_fallback=None) -> QueryIR`.
- `build_closure_bundle(repo_or_conn, ir, *, rev="refs/heads/main", max_items=40, include_review_flagged=True) -> EvidenceBundle`.
- `QcceSynthesisResult(answer, cited_assertion_ids, bundle, used_llm_calls, repaired, schema_valid, prompt_tokens, completion_tokens)`.
- `QccePipeline(repo_or_conn, ...)`: `.run(question, ..., chat_client=None, allow_repair=True, max_tokens=512, seed_fallback=None) -> QcceSynthesisResult`.

## `kvcs_core.retrieval` — Retriever index hooks and horizon-safe filtering

See [retrieval-hooks.md](retrieval-hooks.md) for the fail-closed filtering contract and end-to-end QCCE fallback example.

- `IndexableRecord(op_id, commit_id, branch_name, op_kind, scope_id, entity_ids, doc_id, version_key, reveal_ordinal, reveal_char_end, effective_from, effective_to, text, quote_sha256)`: frozen searchable record extracted from committed operations.
- `SeedCandidate(entity_ids, doc_id, version_key, score, op_id=None, commit_id=None, reveal_ordinal=None, reveal_char_end=None, scope_id=None)`: candidate match returned by a `RetrieverIndexHook`.
- `RetrieverIndexHook`: `@runtime_checkable` protocol defining `on_commit(*, commit, records)`, `on_retract(*, repo_id, doc_id, version, version_key)`, and `search(query, *, top_k=8, scope_id=None)`.
- `extract_indexable_records(commit, ops_raw) -> tuple[IndexableRecord, ...]`: extracts searchable records from `ADD_NAME`, `ADD_MENTION`, `ADD_ASSERTION`, `SET_ENTITY_STATE`, `REGISTER_DOCUMENT`, and flattened `CORRECT_COMMIT` ops.
- `InMemoryLexicalRetriever`: zero-dependency TF-IDF lexical implementation of `RetrieverIndexHook` with retraction cleanup.
- `HorizonFilteredRetriever(hook, repo_or_conn=None)`:
  - `search_candidates(query, repo_or_view=None, *, rev="refs/heads/main", max_reveal_ordinal=None, max_char_end=None, as_of=None, scope_id=None, top_k=8, view=None, valid_time_mode="strict") -> tuple[SeedCandidate, ...]`
  - `search_entities(...) -> tuple[str, ...]`
  - `as_seed_fallback(repo_or_conn=None, *, top_k=8, max_char_end=None, scope_id=None) -> Callable[[str, ProjectedStateView], Sequence[str]]`

## `kvcs_core.exporters` — State and compatibility exports

- `kvcs_core.exporters.state.export_state(repo, *, publication=True, rev="refs/heads/main", max_reveal_ordinal=None, as_of=None) -> dict[str, Any]` (also re-exported at top level as `kvcs_core.export_state`). When `publication=True`, runs `run_doctor` fail-closed and strips verbatim `quote` fields (K-9).
- `kvcs_core.exporters.graphpack.export_graphpack_v1(repo, *, publication=True, rev="refs/heads/main", max_reveal_ordinal=None, as_of=None) -> dict[str, Any]`: downward-compatible GraphPack v1 adapter.
- `kvcs_core.exporters.graphpack.scope_to_adr043_qualifier(scope_id, existing=None) -> dict[str, Any]`.

## `kvcs_core.compression` — Checkpoint codec compatibility

See [runtime-and-sdk.md](runtime-and-sdk.md) for Python 3.11+ codec fallback semantics.

- `zstd_available() -> bool`: checks whether `compression.zstd` (Python 3.14+) or optional `zstandard` is importable.
- `active_checkpoint_codec() -> str`: returns `"zstd"` or `"zlib"`.
- `compress_checkpoint(data: bytes, *, prefer: str = "zstd") -> bytes`: encodes standard zstd frames or `b"KVCZ\x01" + zlib.compress(data)` fallback envelopes.
- `decompress_checkpoint(blob: bytes) -> bytes`: decodes both zstd and `KVCZ\x01` frames.

## `kvcs_core.migrations` — Idempotent schema migrations

- `SchemaMigrationError(RuntimeError)`: raised on missing, unknown, or newer schema versions.
- `MigrationStep` & `MigrationReport`: frozen dataclasses describing registered transitions (`MIGRATIONS`) and dry-run/applied outcomes.
- `current_schema_version(conn_or_repo) -> str`: reads `repo_meta['schema_version']`.
- `needs_migration(conn_or_repo) -> bool`: checks whether migration to `KVCS_SCHEMA_VERSION` is needed.
- `migrate_repository(repo_or_path, *, dry_run: bool = False, busy_timeout_ms: int = 5000) -> MigrationReport`: idempotently upgrades older repositories (e.g., `"0.3.0"` -> `"0.4.0-lifecycle"`) without modifying `commits`, `commit_ops`, or `manifest_hash`.

## `kvcs_core.server` — Thread-safe JSON-RPC 2.0 / HTTP server

See [runtime-and-sdk.md](runtime-and-sdk.md) for the wire contract and error codes.

- `KvcsRpcDispatcher(repo, *, lock=None)`: `RLock`-guarded JSON-RPC 2.0 dispatcher exposing `meta`, `list_refs`, `create_branch`, `list_commits`, `stage_ops`, `commit`, `project_view`, `project_local_state`, `run_doctor`, `explain_visibility`, and zero-LLM `qcce_query`.
- `KvcsHttpServer(ThreadingHTTPServer)` & `create_http_server(repo, host="127.0.0.1", port=0, *, max_request_bytes=16777216) -> KvcsHttpServer`: serves `GET /healthz` and `POST /rpc` with K-10 safe logging.
