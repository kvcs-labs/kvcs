#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
set -euo pipefail

cd -- "$(dirname -- "${BASH_SOURCE[0]}")"
if [[ $(uname -s) != Linux ]]; then
  printf '%s\n' 'The embedded host integration gate currently targets Linux.' >&2
  exit 1
fi
for tool in cargo node bun go "${JAVA_HOME:+$JAVA_HOME/bin/}java" "${JAVA_HOME:+$JAVA_HOME/bin/}javac"; do
  command -v "$tool" >/dev/null || { printf 'Required tool not found: %s\n' "$tool" >&2; exit 1; }
done

cargo build --locked --target-dir target -p kvcs-ffi -p kvcs-node
scratch=$(mktemp -d "$PWD/target/embedded.XXXXXXXX")
trap 'rm -rf -- "$scratch"' EXIT
lib="$PWD/target/debug"
cp "$lib/libkvcs_node.so" "$scratch/kvcs.node"
fixture="$PWD/tests/embedded-requests.jsonl"
bun hosts/js/smoke.mjs "$scratch/kvcs.node" "$scratch/bun.sqlite" "$fixture" > "$scratch/bun.out"
node hosts/js/smoke.mjs "$scratch/kvcs.node" "$scratch/node.sqlite" "$fixture" > "$scratch/node.out"
"${JAVA_HOME:+$JAVA_HOME/bin/}javac" --release 22 -d "$scratch" hosts/java/*.java
"${JAVA_HOME:+$JAVA_HOME/bin/}java" --enable-native-access=ALL-UNNAMED -cp "$scratch" \
  Smoke "$lib/libkvcs_ffi.so" "$scratch/java.sqlite" "$fixture" > "$scratch/java.out"
export CGO_ENABLED=1
export CGO_LDFLAGS="-L$lib ${CGO_LDFLAGS:-}"
export LD_LIBRARY_PATH="$lib${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
go -C hosts/go build -o "$scratch/go-smoke" ./cmd/smoke
"$scratch/go-smoke" "$scratch/go.sqlite" "$fixture" > "$scratch/go.out"
node tests/check-embedded.mjs "$scratch/bun.out" "$scratch/node.out" "$scratch/java.out" "$scratch/go.out"

# Reopen the Bun-written database in other processes without writing again.
sed -n '6,12p' "$fixture" > "$scratch/readback.jsonl"
tail -n 7 "$scratch/bun.out" > "$scratch/readback.out"
"$scratch/go-smoke" "$scratch/bun.sqlite" "$scratch/readback.jsonl" | diff - "$scratch/readback.out"
"${JAVA_HOME:+$JAVA_HOME/bin/}java" --enable-native-access=ALL-UNNAMED -cp "$scratch" \
  Smoke "$lib/libkvcs_ffi.so" "$scratch/bun.sqlite" "$scratch/readback.jsonl" | diff - "$scratch/readback.out"
printf '%s\n' 'Java and Go verified the same database written by Bun.'
