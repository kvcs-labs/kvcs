// SPDX-License-Identifier: Apache-2.0
export class KvcsError extends Error {
  readonly code: string;
  constructor(code: string);
}

export interface Projection {
  readonly canonicalBytes: Uint8Array;
  readonly stateHash: string;
  readonly hiddenOperations: number;
  readonly originsJson: Uint8Array;
}

export interface Core {
  /** Validate UTF-8 JSON `{version: 1, snapshot, commit}` without writing state. */
  validateCommit(input: Uint8Array): void;
  /** Project UTF-8 JSON `{version: 1, snapshot, revision, horizon}`. */
  project(input: Uint8Array): Projection;
}

/** Initialize the bundled WASM once using caller-supplied bytes or a compiled module. */
export function initCore(module: BufferSource | WebAssembly.Module): Core;
