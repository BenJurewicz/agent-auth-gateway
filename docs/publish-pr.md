# Publish a branch and open its PR with one approval

This feature depends on the conditional approval and GitHub plugin work (PR 3),
not on Proxmox. Deploy only after reviewing and merging the dependent PRs.
No configuration change enables automatic approval of this action: `github/publish-pr`
is always manual, including under global auto mode or a matching policy rule.
Both Git and GitHub must be enabled and configured; their credentials stay on the gateway.

```bash
python auth-proxy-client.py github-publish-pr \
  --owner Example --repo project --workdir /path/to/checkout \
  --head feature/change --base main --title "Add change" \
  --body-file /path/to/pr-body.md --async
```

The client sends a full single-branch bundle, its exact commit SHA, and PR fields.
The gateway checks the bundle's advertised tip before queuing approval. The prompt
shows repository, branch, full SHA, base, title, description, and caller details.
Requests exceeding the Telegram prompt budget are rejected before queuing; shorten
body/details and retry. Nothing is silently truncated. PR bodies and bundles are
redacted in queue/list views. Same-repository branches only; no fork-head syntax.

Once approved, the gateway validates both services again, fetches the snapshot into
an isolated staging repository, verifies the commit, and pushes that exact SHA
without force. It then finds or creates the PR, verifying its head commit and
head/base repository identity before reporting success. Existing matching PRs are
reused without editing their title/body. No merge, deployment, or rollback occurs.

## Recovery

- Failed/unconfirmed push: PR creation is not attempted. The result explicitly
  marks push state unconfirmed, since a lost SSH response need not mean no push.
- Successful push, failed/unconfirmed PR: report partial success; leave branch in place.
- Retry the same branch snapshot and fields. Each retry needs a new manual approval.
  Exact remote tips skip the push; an existing matching open PR is reused.
- Lost POST responses are reconciled via authenticated PR lookup. If GitHub cannot
  confirm the outcome, report unconfirmed rather than assume failure or success.
- A divergent/newer remote branch is never forcibly reset. A matching existing PR
  with a different head SHA blocks success; investigate the concurrent change.
- Gateway restarts retain the queue's existing interruption semantics. Inspect the
  old request, then resubmit the same snapshot if necessary; no automatic replay.

SSH push and GitHub PR creation are not one atomic transaction. Another authorized
actor may move a mutable branch between checks or afterward. Final API verification
detects observed mismatch; it does not lock the branch against future changes.
This is one approval covering two operations, not a standing policy that separately
approves PR creation. Existing PR-only privacy rules do not authorize any push.

## Verification

Offline tests use real local repositories and bundles for tip checks, idempotent
push, and refusal to rewind a newer remote. Mocked API/queue tests cover pending
manual approval under broad rules/global-auto, internal-field forgery, service
revocation, lost POST response, exact body preservation, post-create SHA mismatch,
partial success, duplicate reuse, long prompts, and redaction. No live smoke test
or production deployment is part of this PR.
