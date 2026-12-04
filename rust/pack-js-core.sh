#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
set -euo pipefail

cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.."
output=$(realpath -m -- "${1:-rust/target/js-core}")
mkdir -p -- "$output" rust/target
staging=$(mktemp -d "$PWD/rust/target/pack-js-core.XXXXXXXX")
trap 'rm -rf -- "$staging"' EXIT
bash rust/check-wasm.sh
cp bindings/js/{package.json,index.js,index.d.ts,README.md} LICENSE NOTICE "$staging/"
cp rust/target/kvcs-wasm-web/{kvcs_wasm.js,kvcs_wasm_bg.wasm} "$staging/"
(cd -- "$staging" && bun pm pack --ignore-scripts --destination "$output")
