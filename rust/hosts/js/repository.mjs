// SPDX-License-Identifier: Apache-2.0

import { Buffer } from "node:buffer";
import { createRequire } from "node:module";
import { resolve } from "node:path";

const require = createRequire(import.meta.url);

/** Load the host's native addon and bind it to a trusted database path. */
export function openRepository({ addonPath, databasePath }) {
  const native = require(resolve(addonPath));
  const path = resolve(databasePath);
  return {
    /** @param {Uint8Array} request */
    execute(request) {
      return native.executeJson(path, Buffer.from(request));
    },
  };
}
