#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
set -euo pipefail

cd -- "$(dirname -- "${BASH_SOURCE[0]}")"
cargo build --locked --release --target wasm32-unknown-unknown --target-dir target -p kvcs-wasm
wasm-bindgen --target web --out-dir target/kvcs-wasm-web \
  target/wasm32-unknown-unknown/release/kvcs_wasm.wasm
node tests/wasm-replay.mjs
