## PR 1 — Maintenance and confirmed fixes

Base: `main`. Head: `upkeep/maintenance`. No feature PR dependency.

- Pin updated runtime dependencies and make setup install the tested set.
- Real FastAPI/Pydantic/Telegram tests, lint and Python 3.11/3.14 CI.
- Fix sudo option parser bypasses and timeout byte handling.
- Enforce disabled services and callback approver allowlists; reject example token.
- Correct running-cancellation and concurrent-denial queue semantics.
- Refresh bare Git cache refs, reject stale fetches, handle no-change transfers,
  select requested clone branch, check setup operations and restore tracking.
- Restrict private queue/cache/bundle permissions; validate GitHub API payloads.

Validation: 39 tests passed on Python 3.14, Ruff clean, pip check clean, runtime
pip-audit clean. Python 3.11 runtime wheels resolve; CI runtime execution pending.

Behavior decisions intentionally left unchanged: incremental fetch merging into
current branch; full-bundle branch/tag scope; sudo denylist versus allowlist;
queue retention. See docs/maintenance-review.md. No live deployment.
