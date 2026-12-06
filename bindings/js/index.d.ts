// SPDX-License-Identifier: Apache-2.0

export class KvcsError extends Error {
  readonly code: string;
  constructor(code: string);
}

/** Closed algebra of 18 typed KVCS graph operations. */
export type OpKind =
  | "REGISTER_DOCUMENT"
  | "RETRACT_DOCUMENT"
  | "SUPERSEDE_DOCUMENT"
  | "OPEN_SCOPE"
  | "CLOSE_SCOPE"
  | "CITE_SCOPE"
  | "ADD_ENTITY"
  | "ADD_NAME"
  | "ADD_MENTION"
  | "BIND_MENTION"
  | "DEMOTE_DESCRIPTOR"
  | "SET_ENTITY_STATE"
  | "ADD_ASSERTION"
  | "TRANSITION_ASSERTION"
  | "LINK_IDENTITY"
  | "SPLIT_ENTITY"
  | "CHERRY_PICK_OP"
  | "CORRECT_COMMIT";

export type TmsPolicy = "tiered" | "review_only" | "strict";
export type QcceMode = "as_of" | "interval_soft" | "version_diff";

export interface SourceSpan {
  readonly doc_id?: string;
  readonly block_id?: string;
  readonly char_start?: number;
  readonly char_end?: number;
  readonly quote_sha256?: string;
  readonly quote?: string;
  readonly [key: string]: unknown;
}

export interface JustificationRef {
  readonly premise_kind: string;
  readonly premise_id: string;
  readonly relation: string;
}

export interface GraphOp {
  readonly op_id: string;
  readonly op_kind: OpKind | (string & {});
  readonly scope_id: string;
  readonly target_id: string;
  readonly op_order?: number;
  readonly payload: Record<string, unknown>;
  readonly evidence?: SourceSpan;
  readonly premise_refs?: readonly JustificationRef[];
}

export type ExplicitJustificationTuple = readonly [
  justificationId: string,
  derivedOpId: string,
  premiseKind: string,
  premiseId: string,
  relation: string,
];

export interface InsertCommitInput {
  readonly commit_id?: string;
  readonly commitId?: string;
  readonly parent_ids?: readonly string[];
  readonly parentIds?: readonly string[];
  readonly reveal_ordinal?: number;
  readonly revealOrdinal?: number;
  readonly reveal_char_end?: number | null;
  readonly revealCharEnd?: number | null;
  readonly branch_name?: string;
  readonly branchName?: string;
  readonly primary_scope_id?: string;
  readonly primaryScopeId?: string;
  readonly stage?: string;
  readonly manifest_hash?: string | null;
  readonly manifestHash?: string | null;
  readonly ops?: readonly GraphOp[];
  readonly ref_name?: string | null;
  readonly refName?: string | null;
  readonly explicit_justifications?: readonly ExplicitJustificationTuple[] | null;
  readonly explicitJustifications?: readonly ExplicitJustificationTuple[] | null;
}

export interface Projection {
  readonly canonicalBytes: Uint8Array;
  readonly stateHash: string;
  readonly hiddenOperations: number;
  readonly originsJson: Uint8Array;
}

export interface TextChunk {
  readonly doc_id: string;
  readonly block_id: string;
  readonly char_start: number;
  readonly char_end: number;
  readonly text: string | null;
  readonly quote_sha256: string;
  readonly chunk_index: number;
  readonly preserve_paragraphs: boolean;
  readonly paragraph_index: number | null;
}

export interface TextSpan {
  readonly doc_id: string;
  readonly block_id: string;
  readonly char_start: number;
  readonly char_end: number;
  readonly quote_sha256: string;
  readonly quote: string;
}

export interface ChunkTextOptions {
  readonly docId?: string;
  readonly doc_id?: string;
  readonly text: string;
  readonly prefix?: string;
  readonly maxChars?: number;
  readonly max_chars?: number;
  readonly overlapChars?: number;
  readonly overlap_chars?: number;
  readonly includeText?: boolean;
  readonly include_text?: boolean;
  readonly stripEmpty?: boolean;
  readonly strip_empty?: boolean;
}

export interface SpanForSubstringOptions {
  readonly docId?: string;
  readonly doc_id?: string;
  readonly blockId?: string;
  readonly block_id?: string;
  readonly text: string;
  readonly needle: string;
  readonly occurrence?: number;
}

export interface MakeMentionIdOptions {
  readonly editionKey?: string;
  readonly edition_key?: string;
  readonly blockId?: string | number;
  readonly block_id?: string | number;
  readonly charStart?: number;
  readonly char_start?: number;
  readonly charEnd?: number;
  readonly char_end?: number;
  readonly legacySpine?: boolean;
  readonly legacy_spine?: boolean;
}

export interface ManifestHashInput {
  readonly repoId?: string;
  readonly repo_id?: string;
  readonly branchName?: string;
  readonly branch_name?: string;
  readonly primaryScopeId?: string;
  readonly primary_scope_id?: string;
  readonly revealOrdinal?: number;
  readonly reveal_ordinal?: number;
  readonly revealCharEnd?: number | null;
  readonly reveal_char_end?: number | null;
  readonly stage?: string;
  readonly parentIds?: readonly string[];
  readonly parent_ids?: readonly string[];
  readonly ops?: readonly GraphOp[];
}

export interface ProjectedState {
  readonly rev: string;
  readonly max_reveal_ordinal: number | null;
  readonly as_of: string | null;
  readonly scopes: Record<string, Record<string, unknown>>;
  readonly scope_citations: readonly Record<string, unknown>[];
  readonly documents: Record<string, Record<string, unknown>>;
  readonly document_versions: Record<string, readonly Record<string, unknown>[]>;
  readonly document_version_index: Record<string, Record<string, unknown>>;
  readonly document_retractions: Record<string, Record<string, unknown>>;
  readonly document_supersessions: readonly Record<string, unknown>[];
  readonly entities: Record<string, Record<string, unknown>>;
  readonly entity_names: Record<string, Record<string, unknown>>;
  readonly mentions: Record<string, Record<string, unknown>>;
  readonly mention_bindings: Record<string, Record<string, unknown>>;
  readonly entity_states: Record<string, readonly Record<string, unknown>[]>;
  readonly assertions: Record<string, Record<string, unknown>>;
  readonly assertion_transitions: readonly Record<string, unknown>[];
  readonly identity_links: Record<string, Record<string, unknown>>;
  readonly identity_clusters: Record<string, string>;
  readonly superseded_ops: Record<string, string>;
  readonly applied_commit_ids: readonly string[];
  readonly state_hash: string;
}

export interface ProjectedSummary {
  readonly rev: string;
  readonly max_reveal_ordinal: number | null;
  readonly as_of: string | null;
  readonly state_hash: string;
  readonly applied_commit_ids: readonly string[];
  readonly counts: {
    readonly scopes: number;
    readonly documents: number;
    readonly entities: number;
    readonly entity_names: number;
    readonly mentions: number;
    readonly entity_states: number;
    readonly assertions: number;
    readonly identity_links: number;
  };
}

export interface StateDiff {
  readonly from_rev: string;
  readonly to_rev: string;
  readonly added_entities: readonly string[];
  readonly removed_entities: readonly string[];
  readonly added_assertions: readonly string[];
  readonly removed_assertions: readonly string[];
  readonly transitioned_assertions: readonly Record<string, unknown>[];
  readonly document_changes: readonly Record<string, unknown>[];
}

export interface TmsImpactOptions {
  readonly premiseKind?: string;
  readonly premise_kind?: string;
  readonly premiseId?: string;
  readonly premise_id?: string;
  readonly maxRevealOrdinal?: number | null;
  readonly max_reveal_ordinal?: number | null;
  readonly rev?: string | null;
  readonly asOf?: string | null;
  readonly as_of?: string | null;
  readonly hardRelations?: readonly string[] | null;
  readonly hard_relations?: readonly string[] | null;
  readonly policy?: TmsPolicy;
}

export interface TmsImpactResult {
  readonly root_premise: { readonly premise_kind: string; readonly premise_id: string };
  readonly max_reveal_ordinal: number | null;
  readonly rev: string | null;
  readonly as_of: string | null;
  readonly policy: TmsPolicy;
  readonly impacted_op_ids: readonly string[];
  readonly impacted_ops: readonly Record<string, unknown>[];
  readonly affected_assertion_ids: readonly string[];
  readonly invalidated_assertion_ids: readonly string[];
  readonly needs_review_assertion_ids: readonly string[];
  readonly review_items: readonly Record<string, unknown>[];
  readonly affected_entity_ids: readonly string[];
  readonly edges: readonly Record<string, unknown>[];
}

export interface QueryIr {
  readonly question: string;
  readonly seed_entities: readonly string[];
  readonly predicates: readonly string[];
  readonly as_of: string | null;
  readonly hops: number;
  readonly mode: QcceMode;
  readonly diff_revs: readonly [string, string] | null;
  readonly max_reveal_ordinal: number | null;
  readonly max_char_end: number | null;
  readonly scope_id: string | null;
}

export interface QcceCompileIrOptions {
  readonly question: string;
  readonly rev?: string;
  readonly maxRevealOrdinal?: number | null;
  readonly max_reveal_ordinal?: number | null;
  readonly maxCharEnd?: number | null;
  readonly max_char_end?: number | null;
  readonly asOf?: string | null;
  readonly as_of?: string | null;
  readonly hops?: number;
  readonly mode?: QcceMode;
  readonly diffRevs?: readonly [string, string] | null;
  readonly diff_revs?: readonly [string, string] | null;
  readonly scopeId?: string | null;
  readonly scope_id?: string | null;
  readonly fallbackSeeds?: readonly string[];
  readonly fallback_seeds?: readonly string[];
}

export interface QcceBuildClosureOptions {
  readonly ir: QueryIr;
  readonly rev?: string;
  readonly maxItems?: number;
  readonly max_items?: number;
  readonly includeReviewFlagged?: boolean;
  readonly include_review_flagged?: boolean;
}

export interface ClosureEvidenceItem {
  readonly assertion_id: string;
  readonly scope_id: string;
  readonly subject_id: string;
  readonly predicate: string;
  readonly object_ref: string;
  readonly epistemic_status: string;
  readonly reveal_ordinal: number;
  readonly commit_id: string;
  readonly evidence: SourceSpan;
  readonly effective_from: string | null;
  readonly effective_to: string | null;
  readonly needs_review: boolean;
  readonly review_reasons: readonly string[];
  readonly subject_label: string | null;
  readonly object_label: string | null;
  readonly hop_distance: number;
}

export interface EvidenceBundle {
  readonly items: readonly ClosureEvidenceItem[];
  readonly review_flagged_ids: readonly string[];
  readonly superseded_ids: readonly string[];
  readonly state_hash: string;
  readonly diff: StateDiff | null;
}

export interface ExplainVisibilityOptions {
  readonly assertionId?: string | null;
  readonly assertion_id?: string | null;
  readonly docId?: string | null;
  readonly doc_id?: string | null;
  readonly version?: string | null;
  readonly rev?: string;
  readonly maxRevealOrdinal?: number | null;
  readonly max_reveal_ordinal?: number | null;
  readonly maxCharEnd?: number | null;
  readonly max_char_end?: number | null;
  readonly asOf?: string | null;
  readonly as_of?: string | null;
  readonly scopeFilter?: string | null;
  readonly scope_filter?: string | null;
}

export interface VisibilityExplanation {
  readonly target_kind: string;
  readonly target_id: string;
  readonly rev: string;
  readonly resolved_commit_id: string;
  readonly visible: boolean;
  readonly active: boolean;
  readonly selected: boolean;
  readonly reasons: readonly Record<string, unknown>[];
  readonly effective_from: string | null;
  readonly effective_to: string | null;
  readonly epistemic_status: string | null;
  readonly selected_version_key: string | null;
  readonly tms_tier: string | null;
  readonly tms_causes: readonly Record<string, unknown>[];
  readonly needs_review: boolean;
}

export interface DoctorOptions {
  readonly checkHorizons?: boolean;
  readonly check_horizons?: boolean;
  readonly checkCharCutoffs?: boolean;
  readonly check_char_cutoffs?: boolean;
  readonly maxHorizons?: number;
  readonly max_horizons?: number;
  readonly maxCharCutoffs?: number;
  readonly max_char_cutoffs?: number;
  readonly sinceCommitId?: string | null;
  readonly since_commit_id?: string | null;
  readonly blockTexts?: Record<string, string> | null;
  readonly block_texts?: Record<string, string> | null;
}

export interface DoctorReport {
  readonly ok: boolean;
  readonly violations: readonly Record<string, unknown>[];
  readonly checked_commits: number;
  readonly checked_horizons: number;
  readonly checked_char_cutoffs: number;
}

export interface ProjectOptions {
  readonly rev?: string;
  readonly maxRevealOrdinal?: number | null;
  readonly max_reveal_ordinal?: number | null;
  readonly maxCharEnd?: number | null;
  readonly max_char_end?: number | null;
  readonly asOf?: string | null;
  readonly as_of?: string | null;
  readonly scopeFilter?: string | null;
  readonly scope_filter?: string | null;
  readonly useCache?: boolean;
  readonly use_cache?: boolean;
}

export interface ProjectLocalOptions extends ProjectOptions {
  readonly entityIds?: readonly string[];
  readonly entity_ids?: readonly string[];
  readonly assertionIds?: readonly string[];
  readonly assertion_ids?: readonly string[];
  readonly docIds?: readonly string[];
  readonly doc_ids?: readonly string[];
}

export interface EngineOptions {
  readonly repoId?: string;
  readonly repo_id?: string;
  readonly editionKey?: string;
  readonly edition_key?: string;
  readonly mainScopeTitle?: string | null;
  readonly main_scope_title?: string | null;
  readonly legacySpineIds?: boolean;
  readonly legacy_spine_ids?: boolean;
}

export interface KvcsEngine {
  insertCommit(input: InsertCommitInput): void;
  setRef(refName: string, commitId: string): void;
  resolveRevision(rev?: string): string;
  setMainScopeTitle(title: string): void;
  clearCache(): void;
  project(options?: ProjectOptions): ProjectedState;
  projectSummary(options?: ProjectOptions): ProjectedSummary;
  projectLocal(options: ProjectLocalOptions): ProjectedState;
  tmsImpact(options: TmsImpactOptions): TmsImpactResult;
  qcceCompileIr(options: QcceCompileIrOptions): QueryIr;
  qcceBuildClosure(options: QcceBuildClosureOptions): EvidenceBundle;
  explainVisibility(options: ExplainVisibilityOptions): VisibilityExplanation;
  runDoctor(options?: DoctorOptions): DoctorReport;
  close(): void;
  free(): void;
}

export interface Core {
  /** Legacy v1 API: validate UTF-8 JSON `{version: 1, snapshot, commit}` without writing state. */
  validateCommit(input: Uint8Array): void;
  /** Legacy v1 API: project UTF-8 JSON `{version: 1, snapshot, revision, horizon}`. */
  project(input: Uint8Array): Projection;

  /** Compute lowercase SHA-256 hex digest of UTF-8 string or raw bytes. */
  sha256Hex(input: string | Uint8Array): string;
  /** Serialize and recursively canonicalize JSON keys in UTF-8 scalar order. */
  canonicalJson(value: unknown): Uint8Array;
  /** Derive a deterministic `mnt_...` mention identifier. */
  makeMentionId(options: MakeMentionIdOptions): string;
  /** Deterministically split text into SHA-256 anchored chunks in Unicode scalar space. */
  chunkText(options: ChunkTextOptions): TextChunk[];
  /** Locate exact Unicode scalar span + SHA-256 for a substring occurrence. */
  spanForSubstring(options: SpanForSubstringOptions): TextSpan;
  /** Compute canonical commit manifest SHA-256 matching the Rust/Python kernel. */
  computeManifestHash(options: ManifestHashInput): string;
  /** Compute structural diff between two projected states. */
  diffStates(fromState: ProjectedState, toState: ProjectedState): StateDiff;

  /** Create a stateful pure in-memory KVCS engine (18-op DAG, TMS, QCCE, Doctor, Explain). */
  createEngine(options: EngineOptions): KvcsEngine;
}

/**
 * Zero-config async initializer for Node.js, Bun, Deno, and browser hosts.
 * Automatically resolves and loads the bundled WASM binary without boilerplate.
 */
export function loadCore(module?: BufferSource | WebAssembly.Module): Promise<Core>;

/**
 * Initialize the bundled WASM once synchronously using caller-supplied bytes or a compiled module.
 */
export function initCore(module: BufferSource | WebAssembly.Module): Core;
