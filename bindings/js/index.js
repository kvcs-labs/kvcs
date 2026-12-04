// SPDX-License-Identifier: Apache-2.0
import { initSync, projectJson, validateCommitJson } from "./kvcs_wasm.js";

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
    throw new KvcsError(
      typeof error === "string" && /^[A-Z_]+$/.test(error) ? error : fallback,
    );
  }
}

let initializedModule;

export function initCore(input) {
  const module = call(
    () =>
      input instanceof WebAssembly.Module
        ? input
        : new WebAssembly.Module(input),
    "WASM_INIT_FAILED",
  );
  if (initializedModule !== undefined && initializedModule !== module) {
    throw new KvcsError("WASM_ALREADY_INITIALIZED");
  }
  call(() => initSync({ module }), "WASM_INIT_FAILED");
  initializedModule = module;
  return core;
}

const core = Object.freeze({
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
});
