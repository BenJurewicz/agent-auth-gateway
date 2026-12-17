## PR 3 — Private-only GitHub automatic approvals

Base: `feature/conditional-auto-approval`.
Head: `feature/github-private-auto-approval`. Depends on PR 2 (and transitively 1).

- Creating repositories: policy fact mirrors exact canonical private payload.
- Creating PRs: authenticated metadata lookup verifies target identity and privacy;
  caller assertions cannot supply facts. Errors/missing permissions keep manual.
- Recheck matched privacy facts before execution; changed/unverifiable facts block.
- Include both requested private-only rules in example config and setup docs.

Validation: 59 tests passed, Ruff clean. No live repositories/PRs created by tests.
GitHub cannot atomically combine privacy verification and PR creation; the external
visibility-change race is documented rather than claiming atomic verification.
Actual gateway config is untouched; enable the sample rules when deploying.
