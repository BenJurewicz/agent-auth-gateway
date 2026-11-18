# Private GitHub auto-approvals

Depends on the general conditional auto-approval feature. Add these rules to the
gateway configuration's `approval.auto_approve` list and reload/restart the
gateway using your normal configuration deployment procedure:

```yaml
approval:
  auto_approve:
    - id: github-private-repositories
      service: github
      action: create-repo
      reason: Creating a private repository
      when:
        facts:
          private: true
    - id: github-private-pull-requests
      service: github
      action: create-pr
      reason: Creating a pull request in a verified private repository
      when:
        facts:
          repository_private: true
```

These rules do not approve public repository creation or pull requests targeting
public repositories. Unmatched requests retain normal Telegram approval. Each
auto-approval uses the general policy engine's Telegram notification and audit
record, including the matched rule and reason. Existing read-only `list-repos` still skips manual approval, now with an auto-approval notice.

## Trusted facts

- `create-repo`: `facts.private` is the same canonical boolean used in the actual
  GitHub repository-creation payload. Omitting `private` retains the existing
  private-by-default behavior. Booleans and the existing explicit string forms
  (`true/false`, `yes/no`, `y/n`, `1/0`) are accepted; malformed values fail request
  validation rather than silently changing visibility.
- `create-pr`: `facts.repository_private` comes from an authenticated
  `GET /repos/{owner}/{repo}` using the gateway's GitHub token. The returned
  repository identity must match the requested owner/repository (case-insensitive)
  and `private` must be an actual JSON boolean. Caller-supplied privacy fields do
  not supply facts. Lookup errors, missing permissions, invalid responses and
  mismatched identities supply no facts, leaving manual approval in place.

Matched facts are checked again immediately before auto-approved execution. If
privacy changed or cannot be verified, the action fails without creating the PR;
submit a fresh request to obtain a new decision. No client-side assertion can
replace the authenticated lookup. GitHub does not offer a conditional transaction
that atomically checks visibility and creates a PR: the pre-execution verification
minimizes, but cannot eliminate, a concurrent external visibility-change race.

The GitHub token must be able to read the target repository metadata and create
pull requests, and must retain permission to create user repositories for
`create-repo`. Token setup remains on the gateway; no credentials are returned to
the client. No live policy is enabled merely by installing this code: explicitly
add the rules above to opt in.

## Verification

```sh
python3 -m unittest test_github_policy -v
```

Tests use mocked HTTP calls and cover canonical payload parity, public targets,
missing permissions/lookup failures, strict identity/boolean verification,
execution-time revalidation, malformed input/path injection, and response cleanup.
