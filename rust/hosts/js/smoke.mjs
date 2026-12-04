// SPDX-License-Identifier: Apache-2.0

import { readFileSync } from "node:fs";
import { openRepository } from "./repository.mjs";

const [addonPath, databasePath, fixture] = process.argv.slice(2);
const repo = openRepository({ addonPath, databasePath });
for (const line of readFileSync(fixture, "utf8").trimEnd().split("\n")) {
  let output;
  try {
    output = new TextDecoder().decode(repo.execute(new TextEncoder().encode(line)));
  } catch (error) {
    output = `error:${error.message}`;
  }
  console.log(output);
}
