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
