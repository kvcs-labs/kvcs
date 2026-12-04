# KVCS kernel quality gates. Run via `just check`, never bare tool invocations.
set shell := ["bash", "-euo", "pipefail", "-c"]

check: lint-md lint-py test-py check-rust check-wasm check-native check-embedded lint-ci

lint-md:
    markdownlint-cli2 --config .markdownlint-cli2.jsonc

lint-py:
    uv run --frozen ruff check src tests rust/tests/check_native.py
    uv run --frozen ruff format --check src tests rust/tests/check_native.py

test-py:
    uv run --frozen pytest -q

check-rust:
    cargo fmt --manifest-path rust/Cargo.toml --all --check
    cargo clippy --manifest-path rust/Cargo.toml --workspace --all-targets --locked -- -D warnings
    cargo test --manifest-path rust/Cargo.toml --workspace --locked

check-wasm:
    bash rust/check-wasm.sh

check-native:
    bash rust/check-native.sh

check-embedded:
    bash rust/check-embedded.sh

lint-ci:
    actionlint -color=false

lock:
    uv lock

format-py:
    uv run --frozen ruff format src tests
