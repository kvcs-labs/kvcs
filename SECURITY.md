# Security policy

## Reporting

Report a vulnerability privately to the repository owner. Do not open a public issue
containing exploit details, secrets, or source text.

## Scope

The kernel processes untrusted source material. Treat every document as data, never as
instructions. Prompt-injection text inside a document is an input hazard, not a command.

## Non-negotiables

- No credential, token, key, or presigned URL in a commit, fixture, test, or log line.
- No source text, user notes, or prompt bodies in logs.
- Rotate a secret first, then remove it; removal alone does not undo exposure.
