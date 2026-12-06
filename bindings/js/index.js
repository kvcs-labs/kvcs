// SPDX-License-Identifier: Apache-2.0
import {
  WasmLedgerEngine,
  canonicalJsonBytes,
  chunkTextJson,
  computeManifestHashJson,
  diffStatesJson,
  initSync,
  makeMentionId as wasmMakeMentionId,
  projectJson,
  sha256Hex as wasmSha256Hex,
  spanForSubstringJson,
  validateCommitJson,
} from "./kvcs_wasm.js";

const TEXT_ENCODER = new TextEncoder();

export class KvcsError extends Error {
  constructor(code) {
    super(code);
    this.name = "KvcsError";
    this.code = code;
  }
}

function call(run, fallback) {
  try {
    return run();
  } catch (error) {
    if (error instanceof KvcsError) {
      throw error;
    }
    throw new KvcsError(
      typeof error === "string" && /^[A-Z0-9_]+$/.test(error) ? error : fallback,
    );
  }
}

function pick(obj, camel, snake, fallback = undefined) {
  if (obj && obj[camel] !== undefined) return obj[camel];
  if (obj && obj[snake] !== undefined) return obj[snake];
  return fallback;
}

let initializedModule;
let initializedCore;
let loadingPromise;

/**
 * Synchronously initialize the bundled KVCS WASM runtime with caller-provided bytes
 * or a compiled `WebAssembly.Module` (e.g. Cloudflare Workers static WASM imports).
 */
export function initCore(input) {
  const module = call(
    () =>
      input instanceof WebAssembly.Module
        ? input
        : new WebAssembly.Module(input),
    "WASM_INIT_FAILED",
  );
  if (initializedModule !== undefined) {
    if (initializedModule !== module) {
      throw new KvcsError("WASM_ALREADY_INITIALIZED");
    }
    return initializedCore;
  }
  call(() => initSync({ module }), "WASM_INIT_FAILED");
  initializedModule = module;
  initializedCore = core;
  return initializedCore;
}

/**
 * Zero-config async initializer for Node.js, Bun, Deno, and browsers/bundlers.
 * Automatically resolves and loads the bundled `kvcs_wasm_bg.wasm` asset.
 */
export async function loadCore(input) {
  if (input !== undefined) {
    return initCore(input);
  }
  if (initializedCore !== undefined) {
    return initializedCore;
  }
  if (loadingPromise === undefined) {
    loadingPromise = (async () => {
      const wasmUrl = new URL("./kvcs_wasm_bg.wasm", import.meta.url);
      let bytes;
      try {
        if (wasmUrl.protocol === "file:") {
          const { readFile } = await import("node:fs/promises");
          bytes = await readFile(wasmUrl);
        } else {
          const response = await fetch(wasmUrl);
          if (!response.ok) {
            throw new KvcsError("WASM_INIT_FAILED");
          }
          bytes = await response.arrayBuffer();
        }
      } catch (error) {
        if (error instanceof KvcsError) {
          throw error;
        }
        throw new KvcsError("WASM_INIT_FAILED");
      }
      return initCore(bytes);
    })().catch((err) => {
      loadingPromise = undefined;
      throw err;
    });
  }
  return loadingPromise;
}

function createEngineHandle(inner) {
  let active = true;
  const requireOpen = () => {
    if (!active) {
      throw new KvcsError("ENGINE_CLOSED");
    }
    return inner;
  };

  const handle = {
    insertCommit(input) {
      return call(() => {
        const eng = requireOpen();
        const normalized = {
          commit_id: pick(input, "commitId", "commit_id"),
          parent_ids: pick(input, "parentIds", "parent_ids", []),
          reveal_ordinal: pick(input, "revealOrdinal", "reveal_ordinal"),
          reveal_char_end: pick(input, "revealCharEnd", "reveal_char_end", null),
          branch_name: pick(input, "branchName", "branch_name", "main"),
          primary_scope_id: pick(input, "primaryScopeId", "primary_scope_id", "scope:main"),
          stage: pick(input, "stage", "stage", ""),
          manifest_hash: pick(input, "manifestHash", "manifest_hash", null),
          ops: input?.ops ?? [],
          ref_name: pick(input, "refName", "ref_name", null),
          explicit_justifications: pick(input, "explicitJustifications", "explicit_justifications", null),
        };
        eng.insertCommitJson(JSON.stringify(normalized));
      }, "WASM_CALL_FAILED");
    },

    setRef(refName, commitId) {
      return call(() => requireOpen().setRef(refName, commitId), "WASM_CALL_FAILED");
    },

    resolveRevision(rev = "refs/heads/main") {
      return call(() => requireOpen().resolveRevision(rev), "WASM_CALL_FAILED");
    },

    setMainScopeTitle(title) {
      return call(() => requireOpen().setMainScopeTitle(title), "WASM_CALL_FAILED");
    },

    clearCache() {
      return call(() => requireOpen().clearCache(), "WASM_CALL_FAILED");
    },

    project(options = {}) {
      return call(() => {
        const req = {
          rev: options?.rev ?? "refs/heads/main",
          max_reveal_ordinal: pick(options, "maxRevealOrdinal", "max_reveal_ordinal", null),
          max_char_end: pick(options, "maxCharEnd", "max_char_end", null),
          as_of: pick(options, "asOf", "as_of", null),
          scope_filter: pick(options, "scopeFilter", "scope_filter", null),
          use_cache: pick(options, "useCache", "use_cache", true),
        };
        return JSON.parse(requireOpen().projectStateJson(JSON.stringify(req)));
      }, "WASM_CALL_FAILED");
    },

    projectSummary(options = {}) {
      return call(() => {
        const req = {
          rev: options?.rev ?? "refs/heads/main",
          max_reveal_ordinal: pick(options, "maxRevealOrdinal", "max_reveal_ordinal", null),
          max_char_end: pick(options, "maxCharEnd", "max_char_end", null),
          as_of: pick(options, "asOf", "as_of", null),
          scope_filter: pick(options, "scopeFilter", "scope_filter", null),
          use_cache: pick(options, "useCache", "use_cache", true),
        };
        return JSON.parse(requireOpen().projectSummaryJson(JSON.stringify(req)));
      }, "WASM_CALL_FAILED");
    },

    projectLocal(options = {}) {
      return call(() => {
        const req = {
          entity_ids: pick(options, "entityIds", "entity_ids", []),
          assertion_ids: pick(options, "assertionIds", "assertion_ids", []),
          doc_ids: pick(options, "docIds", "doc_ids", []),
          rev: options?.rev ?? "refs/heads/main",
          max_reveal_ordinal: pick(options, "maxRevealOrdinal", "max_reveal_ordinal", null),
          max_char_end: pick(options, "maxCharEnd", "max_char_end", null),
          as_of: pick(options, "asOf", "as_of", null),
          scope_filter: pick(options, "scopeFilter", "scope_filter", null),
        };
        return JSON.parse(requireOpen().projectLocalJson(JSON.stringify(req)));
      }, "WASM_CALL_FAILED");
    },

    tmsImpact(options) {
      return call(() => {
        const req = {
          premise_kind: pick(options, "premiseKind", "premise_kind"),
          premise_id: pick(options, "premiseId", "premise_id"),
          max_reveal_ordinal: pick(options, "maxRevealOrdinal", "max_reveal_ordinal", null),
          rev: options?.rev ?? null,
          as_of: pick(options, "asOf", "as_of", null),
          hard_relations: pick(options, "hardRelations", "hard_relations", null),
          policy: options?.policy ?? "tiered",
        };
        return JSON.parse(requireOpen().tmsImpactJson(JSON.stringify(req)));
      }, "WASM_CALL_FAILED");
    },

    qcceCompileIr(options) {
      return call(() => {
        const req = {
          question: options?.question,
          rev: options?.rev ?? "refs/heads/main",
          max_reveal_ordinal: pick(options, "maxRevealOrdinal", "max_reveal_ordinal", null),
          max_char_end: pick(options, "maxCharEnd", "max_char_end", null),
          as_of: pick(options, "asOf", "as_of", null),
          hops: options?.hops ?? 2,
          mode: options?.mode ?? "as_of",
          diff_revs: pick(options, "diffRevs", "diff_revs", null),
          scope_id: pick(options, "scopeId", "scope_id", null),
          fallback_seeds: pick(options, "fallbackSeeds", "fallback_seeds", []),
        };
        return JSON.parse(requireOpen().qcceCompileIrJson(JSON.stringify(req)));
      }, "WASM_CALL_FAILED");
    },

    qcceBuildClosure(options) {
      return call(() => {
        const req = {
          ir: options?.ir,
          rev: options?.rev ?? "refs/heads/main",
          max_items: pick(options, "maxItems", "max_items", 40),
          include_review_flagged: pick(
            options,
            "includeReviewFlagged",
            "include_review_flagged",
            true,
          ),
        };
        return JSON.parse(requireOpen().qcceBuildClosureJson(JSON.stringify(req)));
      }, "WASM_CALL_FAILED");
    },

    explainVisibility(options = {}) {
      return call(() => {
        const req = {
          assertion_id: pick(options, "assertionId", "assertion_id", null),
          doc_id: pick(options, "docId", "doc_id", null),
          version: options?.version ?? null,
          rev: options?.rev ?? "refs/heads/main",
          max_reveal_ordinal: pick(options, "maxRevealOrdinal", "max_reveal_ordinal", null),
          max_char_end: pick(options, "maxCharEnd", "max_char_end", null),
          as_of: pick(options, "asOf", "as_of", null),
          scope_filter: pick(options, "scopeFilter", "scope_filter", null),
        };
        return JSON.parse(requireOpen().explainVisibilityJson(JSON.stringify(req)));
      }, "WASM_CALL_FAILED");
    },

    runDoctor(options = {}) {
      return call(() => {
        const req = {
          check_horizons: pick(options, "checkHorizons", "check_horizons", true),
          check_char_cutoffs: pick(options, "checkCharCutoffs", "check_char_cutoffs", true),
          max_horizons: pick(options, "maxHorizons", "max_horizons", 0),
          max_char_cutoffs: pick(options, "maxCharCutoffs", "max_char_cutoffs", 64),
          since_commit_id: pick(options, "sinceCommitId", "since_commit_id", null),
          block_texts: pick(options, "blockTexts", "block_texts", null),
        };
        return JSON.parse(requireOpen().runDoctorJson(JSON.stringify(req)));
      }, "WASM_CALL_FAILED");
    },

    close() {
      if (active) {
        active = false;
        inner.free();
      }
    },

    free() {
      handle.close();
    },
  };

  if (typeof Symbol.dispose === "symbol") {
    handle[Symbol.dispose] = () => handle.close();
  }

  return handle;
}

const core = Object.freeze({
  // Legacy v1 byte-preserving replay endpoints
  validateCommit(input) {
    call(() => validateCommitJson(input), "WASM_CALL_FAILED");
  },

  project(input) {
    return call(() => {
      const result = projectJson(input);
      try {
        return {
          canonicalBytes: result.takeCanonicalState(),
          stateHash: result.stateHash,
          hiddenOperations: result.hiddenOperations,
          originsJson: result.takeOrigins(),
        };
      } finally {
        result.free();
      }
    }, "WASM_CALL_FAILED");
  },

  // Stateless kernel primitives (@kvcs/core >= 0.0.2)
  sha256Hex(input) {
    return call(() => {
      const bytes = typeof input === "string" ? TEXT_ENCODER.encode(input) : input;
      return wasmSha256Hex(bytes);
    }, "WASM_CALL_FAILED");
  },

  canonicalJson(value) {
    return call(() => {
      const raw =
        value instanceof Uint8Array
          ? value
          : TEXT_ENCODER.encode(JSON.stringify(value));
      return canonicalJsonBytes(raw);
    }, "WASM_CALL_FAILED");
  },

  makeMentionId(options) {
    return call(() => {
      const editionKey = pick(options, "editionKey", "edition_key", "");
      const blockId = String(pick(options, "blockId", "block_id", ""));
      const charStart = pick(options, "charStart", "char_start", 0);
      const charEnd = pick(options, "charEnd", "char_end", 0);
      const legacySpine = Boolean(pick(options, "legacySpine", "legacy_spine", false));
      return wasmMakeMentionId(editionKey, blockId, charStart, charEnd, legacySpine);
    }, "WASM_CALL_FAILED");
  },

  chunkText(options) {
    return call(() => {
      const req = {
        doc_id: pick(options, "docId", "doc_id"),
        text: options?.text,
        prefix: options?.prefix ?? "blk",
        max_chars: pick(options, "maxChars", "max_chars", 1000),
        overlap_chars: pick(options, "overlapChars", "overlap_chars", 200),
        include_text: pick(options, "includeText", "include_text", true),
        strip_empty: pick(options, "stripEmpty", "strip_empty", true),
      };
      return JSON.parse(chunkTextJson(JSON.stringify(req)));
    }, "WASM_CALL_FAILED");
  },

  spanForSubstring(options) {
    return call(() => {
      const req = {
        doc_id: pick(options, "docId", "doc_id"),
        block_id: pick(options, "blockId", "block_id"),
        text: options?.text,
        needle: options?.needle,
        occurrence: options?.occurrence ?? 0,
      };
      return JSON.parse(spanForSubstringJson(JSON.stringify(req)));
    }, "WASM_CALL_FAILED");
  },

  computeManifestHash(options) {
    return call(() => {
      const req = {
        repo_id: pick(options, "repoId", "repo_id"),
        branch_name: pick(options, "branchName", "branch_name", "main"),
        primary_scope_id: pick(options, "primaryScopeId", "primary_scope_id", "scope:main"),
        reveal_ordinal: pick(options, "revealOrdinal", "reveal_ordinal"),
        reveal_char_end: pick(options, "revealCharEnd", "reveal_char_end", null),
        stage: options?.stage ?? "",
        parent_ids: pick(options, "parentIds", "parent_ids", []),
        ops: options?.ops ?? [],
      };
      return computeManifestHashJson(JSON.stringify(req));
    }, "WASM_CALL_FAILED");
  },

  diffStates(fromState, toState) {
    return call(
      () => JSON.parse(diffStatesJson(JSON.stringify(fromState), JSON.stringify(toState))),
      "WASM_CALL_FAILED",
    );
  },

  // Stateful pure in-memory 18-op DAG, TMS, QCCE, Doctor & Explain engine
  createEngine(options) {
    return call(() => {
      const repoId = pick(options, "repoId", "repo_id");
      const editionKey = pick(options, "editionKey", "edition_key");
      if (typeof repoId !== "string" || typeof editionKey !== "string") {
        throw new KvcsError("INVALID_INPUT");
      }
      const mainScopeTitle = pick(options, "mainScopeTitle", "main_scope_title", null);
      const legacySpineIds = Boolean(pick(options, "legacySpineIds", "legacy_spine_ids", false));
      const inner = new WasmLedgerEngine(
        repoId,
        editionKey,
        mainScopeTitle ?? undefined,
        legacySpineIds,
      );
      return createEngineHandle(inner);
    }, "WASM_CALL_FAILED");
  },
});
