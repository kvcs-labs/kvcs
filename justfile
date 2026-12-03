# KVCS kernel quality gates. Run via `just check`, never bare tool invocations.
set shell := ["bash", "-euo", "pipefail", "-c"]

check: lint-md lint-py test-py lint-ci

lint-md:
    markdownlint-cli2 --config .markdownlint-cli2.jsonc

lint-py:
    uv run --frozen ruff check src tests
    uv run --frozen ruff format --check src tests

test-py:
    uv run --frozen pytest -q

lint-ci:
    actionlint -color=false

lock:
    uv lock

format-py:
    uv run --frozen ruff format src tests
