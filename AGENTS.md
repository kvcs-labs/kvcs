# kvcs repository agent guide

## Scope

- This repository is the domain-agnostic KVCS kernel.
- It must not import from downstream product repositories, EPUB parsers, narrative prompts, or any product code.
- Domain profiles live outside this repository and consume the kernel at a pinned commit.
- Workspace rules in `../AGENTS.md` apply.

## Non-negotiable rules

1. Every derived record carries an immutable source span and quote hash.
2. Committed operations are never rewritten; corrections are appended commits.
3. Projection is deterministic for a given commit and horizon.
4. No projection may expose evidence beyond its reveal boundary.
5. Rejections are counted and reported; they are not silently dropped.
6. No source text, user notes, prompt bodies, or credentials in logs.
7. English only for code, comments, docstrings, commit messages, and documentation.
8. No hardcoded paths, hosts, ports, credentials, or model IDs that configuration
   should supply.

## Engineering rules

- Python 3.14, `uv`, `ruff`, `pytest`, `just`, `markdownlint-cli2`.
- `just check` is the only gate; `uv run --frozen` is mandatory.
- A gate that cannot run must fail loudly.
- New runtime dependencies require `THIRD-PARTY.md` in the same change.
- Python docstrings use **Google style**: a one-line summary, then `Args:`,
  `Returns:`, `Raises:`, and `Yields:` sections when applicable. Module, class, and
  public function docstrings are mandatory. Comments explain _why_, not _what_.
- Full `pydocstyle` enforcement is a follow-up; new and modified public APIs must comply
  immediately.

## CarryCtx

- `cd` here before `carryctx` or Git.
- Task prefix `KVS`; branch names follow CarryCtx's configured template.
- No commit, push, or release without authorization.

## Review checklist

1. Does the change preserve the one-way dependency direction?
2. Is every new field or operation domain-agnostic?
3. Is a correction appended rather than overwritten?
4. Is the horizon invariant preserved at commit and character granularity?
5. Could a log line contain source text or a credential?
