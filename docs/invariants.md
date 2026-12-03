# Kernel invariants

Status: **Proposed** · Phase B extraction

| ID   | Invariant                                                                            | Test surface                                    |
| ---- | ------------------------------------------------------------------------------------ | ----------------------------------------------- |
| K-1  | Committed operations are immutable; corrections append new operations                | store/commit tests                              |
| K-2  | A mention ID never embeds an entity ID                                               | `test_init_stage_rejections_and_mention_purity` |
| K-3  | Bindings are versioned and may be explicitly unresolved                              | projection tests                                |
| K-4  | `SPLIT_ENTITY` does not rewrite ancestors; projection before the split stays unified | split tests                                     |
| K-5  | Every derived assertion carries evidence and a quote hash                            | staging tests                                   |
| K-6  | Projection at horizon `h` equals projection of a repository truncated at `h`         | `doctor` prefix check                           |
| K-7  | Checkpoints are derived; disabling them must not change projected state              | checkpoint tests                                |
| K-8  | TMS impact is computed from recorded premises only                                   | impact-set tests                                |
| K-9  | Publication export strips verbatim quotes and build-only checkpoints                 | export tests                                    |
| K-10 | No source text or credential appears in logs                                         | review + tests                                  |
| K-11 | Document-version selection is deterministic for a given authority policy             | `test_document_versions`                        |
| K-12 | `as_of` never bypasses the disclosure horizon; the filters compose                   | `test_as_of_does_not_override_disclosure_horizon` |
| K-13 | A retracted version remains in the ledger and is never selected as current           | `test_retracted_version_is_tombstoned_and_not_selected` |
| K-14 | Claim-level valid time filters assertions without rewriting commit history            | `test_claim_level_valid_time_filters_assertions` |
| K-15 | Citation closure traverses only visible, non-terminal edges by default               | `test_citation_closure`                           |

Character-offset-level horizon equivalence is part of the production validation plan; the
current doctor checks commit-ordinal granularity.
