#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
set -euo pipefail

cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.."
if (($# == 0)); then
  set -- "$(uv run --frozen python -c 'import sys; print(sys.executable)')"
fi

mkdir -p rust/target
scratch=$(mktemp -d "$PWD/rust/target/check-native.XXXXXXXX")
trap 'rm -rf -- "$scratch"' EXIT
uv build --wheel --out-dir "$scratch/wheels"
kvcs_wheel=("$scratch"/wheels/kvcs-*-cp311-abi3-*.whl)

for interpreter in "$@"; do
  env_dir=$(mktemp -d "$scratch/env.XXXXXXXX")
  uv venv --python "$interpreter" --no-python-downloads "$env_dir"
  python="$env_dir/bin/python"
  uv pip install --python "$python" --no-index --no-deps "${kvcs_wheel[@]}"
  "$python" -I rust/tests/check_native.py rust/crates/kvcs-kernel/tests/fixtures/replay-v1.json
done
