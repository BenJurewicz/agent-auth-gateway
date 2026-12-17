# Conditional automatic approval

Rules are owned by the gateway operator in `config.yaml`, never by a request.
Keep `approval.mode: telegram`. Do not use global `auto` for selective approval.
An empty rule list preserves existing approval behavior. The first matching rule
wins; no match requires manual approval (except existing service-declared read-only
operations). Every automatic path, including read-only/global auto, sends a bot
notification with request ID, action-specific context, rule and reason **before**
execution is released. If notification delivery fails, the request is cancelled.
This notice records approval, not successful execution; inspect request status
for the result. Notices go privately to configured Telegram approvers.

```yaml
approval:
  mode: telegram
  auto_approve:
    - id: approved-source-fetches
      service: git
      action: fetch-bundle
      reason: Fetching a repository explicitly allowed by the operator
      when:
        params:
          repo:
            in: [git@github.com:example/project.git]
```

Each rule needs an `id`, explicit `service` and `action`, and `when`. Unknown
fields, duplicate IDs, invalid operators/types fail configuration loading. All
conditions are ANDed. A missing field never matches. `when: {}` intentionally
matches every valid request for that exact service/action. No wildcard service
or action matching. Order rules from most specific to least specific.

`when.params` matches prepared/canonical request fields. `when.facts` matches
only facts verified by the service on the gateway (e.g. GitHub repository
privacy), not a caller's claim. Flat field names only, no expressions or eval.
Literal scalar values compare with strict types: `true` is not `1` or `"true"`.
Operators: `{eq: value}`, `{in: [a, b]}`, `{glob: 'feature/*'}` (strings only),
`{lte: 4}` and `{gte: 1}` (finite numbers, excluding booleans). Quote identifiers
that YAML might otherwise interpret as booleans/dates. Avoid conditions based on
request `details`: it is merely caller-provided explanatory text.

Only compare fields whose semantics are understood. A branch match does not
restrict the contents of a full Git bundle; see maintenance-review.md. Sudo
prefix matching is not safe command authorization; prefer exact canonical commands.
Rules may not override an action marked `must_require_approval` by its plugin.
Proxmox creation/start/guest command execution always require manual approval,
including when global mode is auto.

## Plugin API

Existing plugins continue working without implementing new methods. New hooks on
`BaseService`:

- `prepare_request(action, data, config) -> dict`: canonicalize inputs and freeze
  operator-derived target/command before showing approval. Client top-level `_`
  fields are rejected. Runs in a worker thread; no side effects permitted.
- `policy_context(action, data, config) -> dict`: verified facts; failure or absent
  facts means conditions cannot match. Invoked only for rules needing facts.
- `must_require_approval(action) -> bool`: veto all automatic approval paths.
- `revalidate_auto_approval(action, data, config, decision) -> None`: immediately
  before execution, recheck selected facts; raise on change/unavailability. The
  `decision` contains `rule`, `reason`, and selected verified `facts`. The gateway
  attaches it as `_auto_approval`, inaccessible to callers. External systems may
  still change after this check; avoid claiming atomicity across external APIs.

`requires_approval(action)` retains its existing read-only bypass semantics, now
with mandatory notices. This is a trust declaration by plugin code, not a caller
flag. Plugins must retain their own validation and authorization safeguards.
No API permits changing rules. Protect config and gateway SSH/API credentials.

Audit: queued request data persists the decision; `approved_by` stores
`policy:<rule-id>` with timestamp. Public request responses expose the rule/reason,
not condition values. Rules are evaluated when submitted; changed configuration
does not retroactively grant approval to pending requests. Already approved
requests remain durable across restart; external facts are checked at execution.
