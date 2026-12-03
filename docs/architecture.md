# Kernel architecture

Status: **Implemented** · Kernel v0.1.0

## Boundary

```text
domain profile (outside this repository)
  source parsing, segmentation, ontology, prompts, stage orchestration
        |
        v
kvcs core
  staging -> commit DAG -> projection -> tools -> audit
        |
        v
consumer (retrieval, answering, UI)
```

The kernel owns state, provenance, correction, and horizon projection. It does not own
parsing, prompt design, model routing, retrieval ranking, or product UX.

A `Profile` (`kvcs_core.profile`) supplies the ontology, span syntax, mention identity,
split behavior, authority precedence, and horizon ordering. `GENERIC_PROFILE` is the
default; a consumer registers domain profiles in an isolated `ProfileRegistry` (or the
process-wide `DEFAULT_REGISTRY` via `register_profile`). The repository records
`profile_id` and `profile_version` in `repo_meta` and validates compatibility fail-closed
on reopen (raising `ProfileMismatchError` on mismatch unless `allow_version_upgrade=True`
for matching `profile_id` upgrades). See [profiles.md](profiles.md).

## Write path

1. A profile segments source material into bounded windows with stable spans.
2. The profile proposes typed operations for a window.
3. `stage_ops` validates schema, mention purity, scope rules, entity economy, and horizon.
4. `commit` seals accepted operations into an immutable commit with parents and a manifest hash.
5. Derived checkpoints are written only as acceleration caches.

## Read path

1. Resolve a revision or branch tip.
2. Walk the ancestor DAG in deterministic topological order.
3. Load the nearest valid checkpoint, then replay the remaining operations.
4. Filter by horizon and scope.
5. Return a canonical projected state, a semantic diff, or a bounded tool response.

## What the kernel does not do

- It does not decide what a reader may see; it enforces a horizon supplied by a policy.
- It does not claim model output is true; it records who claimed what and on which evidence.
- It does not replace retrieval; it supplies a consistent, sourced state to retrieve from.
- It does not delete history to satisfy an edit; it appends a correction.
