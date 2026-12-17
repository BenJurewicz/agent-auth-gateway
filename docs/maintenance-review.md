# Maintenance review (2026-11-18)

## Dependency upkeep

Runtime requirements are resolved and pinned from `requirements.in`. Setup installs
this tested set instead of an unrelated unbounded set. Refresh in an isolated venv:

```sh
python -m pip install --upgrade pip
python -m pip install --upgrade -r requirements.in
# Resolve all runtime dependencies into requirements.txt, then:
python -m pip install -r requirements-dev.txt
python -m pip check
python -m unittest discover -v
ruff check .
pip-audit -r requirements.txt
```

Python 3.11+ is the supported baseline (Debian 12). CI covers 3.11 and 3.14.
No production service, credentials, or queue has been modified by this review.
The old workspace checkout's uncommitted Calendar deprecation edits remain untouched.

## Confirmed issues fixed

- Use real installed FastAPI/Pydantic/Telegram dependencies in tests; fake framework
  modules previously concealed API compatibility failures.
- Disabled services are rejected on submission and execution.
- Concurrent late denials cannot overwrite an already-approved/running request.
- Telegram callbacks fail closed with an empty allowlist and ignore unknown actions.
- Requests using the example placeholder API token are rejected.
- Running subprocesses cannot actually be cancelled: return conflict instead of
  falsely recording cancellation while the command continues.
- Queue files and private Git bundles/cache have restrictive permissions.
- Telegram polling resources close on shutdown.
- Bare cache refs refresh explicitly and fetch failures do not return stale source.
- No-change fetch/push and selection of a non-default clone branch are handled.
- Sudo option parsing cannot skip the actual executable, enter shell/editor mode,
  accept environment assignments, or run nested sudo. Timeout bytes are decoded.
- GitHub validates field types/path components and closes HTTP responses.

## Decisions needed: behavior left unchanged

1. Incremental `fetch-bundle` merges the requested remote branch into the current
   checkout. Should it instead require the same checked-out branch and fast-forward
   only? Changing this would alter existing pull semantics.
2. Full Git bundles include all branches/tags, not only the requested branch.
   Do not use a branch condition as a confidentiality boundary; decide whether
   future fetches should transfer only the named branch's reachable history.
3. Sudo's executable denylist is not a sandbox. Approved programs can indirectly
   execute other commands (package scripts, systemd, etc.). Should this service
   become an explicit command/argument allowlist? No blanket restriction added.
4. Queue history currently has no retention limit. Define retention/backup policy
   before adding automated deletion; no historical approvals deleted.

## Validation limits

Unit/integration tests use local Git repositories and mocked SSH/GitHub/Telegram.
They do not prove production credentials, Telegram delivery, or Proxmox host setup.
Review and deploy separately; never run a second poller with the production bot
while the existing gateway is running.
