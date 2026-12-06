#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
set -euo pipefail

cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.."
root=$PWD
version=$(jq -er '.version' bindings/js/package.json)
archive=$(realpath -- "${1:-rust/target/js-core/kvcs-core-$version.tgz}")
scratch=$(mktemp -d "${TMPDIR:-/tmp}/kvcs-js-core.XXXXXXXX")
trap 'rm -rf -- "$scratch"' EXIT
cp rust/tests/js-core.mjs "$scratch/"
cd -- "$scratch"
bun add --ignore-scripts --registry http://127.0.0.1:1 "$archive"
fixtures="$root/rust/crates/kvcs-kernel/tests/fixtures/replay-v1.json"
node js-core.mjs "$fixtures"
bun js-core.mjs "$fixtures"
node --input-type=module -e 'import assert from "node:assert/strict"; import { loadCore } from "@kvcs/core"; const core = await loadCore(); using e = core.createEngine({ repoId: "r", editionKey: "e" }); assert.equal(core.sha256Hex("abc").length, 64); e.insertCommit({ commitId: "c0", revealOrdinal: 0, refName: "refs/heads/main", ops: [] }); assert.equal(e.resolveRevision("HEAD"), "c0");'
bun --eval 'import assert from "node:assert/strict"; import { loadCore } from "@kvcs/core"; const core = await loadCore(); using e = core.createEngine({ repoId: "r", editionKey: "e" }); assert.equal(core.sha256Hex("abc").length, 64); e.insertCommit({ commitId: "c0", revealOrdinal: 0, refName: "refs/heads/main", ops: [] }); assert.equal(e.resolveRevision("HEAD"), "c0");'
