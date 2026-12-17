## PR 2 — General conditional auto-approval

Base: `upkeep/maintenance`. Head: `feature/conditional-auto-approval`.
Depends on PR 1. Keep base as PR 1 branch until it merges, then retarget as needed.

- Operator-owned `approval.auto_approve` YAML rules, exact action/service scoping,
  typed AND conditions on canonical parameters and verified facts; no eval.
- Optional backwards-compatible plugin preparation, facts, revalidation and
  always-manual hooks. No rule can override mandatory manual approval.
- Every automatic path sends a bot notice with action context, rule and reason.
- Pending-before-notice ordering; failed delivery prevents execution. Persisted
  rule/timestamp audit; selected facts hidden from public request payloads.
- Invalid rules fail configuration loading; missing facts keep manual approval.

Validation: 51 tests passed, Ruff clean. Notification calls mocked, no production
bot poller. Existing configuration needs rules added explicitly. Read-only bypasses
now also require a working Telegram notification destination.
