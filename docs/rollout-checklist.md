# Four-PR rollout and operator checklist

## Review order

1. `upkeep/maintenance` → `main`.
2. `feature/conditional-auto-approval` → `upkeep/maintenance`.
3. `feature/github-private-auto-approval` → `feature/conditional-auto-approval`.
4. `feature/proxmox-lxc-integration` → `feature/github-private-auto-approval`.

The stack keeps each review focused. Retarget subsequent PRs after their base
merges, preserving the ancestry or rebasing if using squash merge. Proposed PR
bodies are in `docs/pr-submissions/`. Commits are small and purpose-scoped.
Implementation is not live deployment. Existing production credentials/queue and
containers were not modified. Native gateway transport requires separate Telegram
approval for every branch push and every PR creation; this implementation does not
bypass the currently deployed gateway's policies.

## What Benjamin must supply/approve

- Approve the queued gateway pushes and subsequent PR-creation requests; review
  the four diffs. Deploy only after review/merge. Use Python 3.11+ and the pinned
  requirements; preserve the gateway's config, request DB, keys and known_hosts.
- Add the two `approval.auto_approve` GitHub rules from config.yaml.example to live
  config. Existing bot token/allowed approver IDs must work: all automatic paths
  now require successful Telegram notice delivery.
- Ensure gateway GitHub token can create user repositories and read target private
  metadata/create PRs. No token needs to be sent to the client agent.
- For Proxmox, supply node/SSH hostname, dedicated gateway-held SSH key, independently
  verified Proxmox fingerprint, template/disk storage names and bridge. The node
  must be the same machine reached by SSH. Enable service only once configured.
- Install a dedicated guest public key file on Proxmox; its private key remains on
  the gateway. Pick already-downloaded SSH-enabled templates, ensure DHCP works,
  and configure/back up a private ownership registry path.
- Approve one disposable creation and start for a live smoke test. Verify the guest
  DHCP address and SSH fingerprint, configure its containers.<vmid> SSH mapping,
  then approve a harmless guest `id`/deployment command. No privileged guests,
  download fallback, automatic trust of fingerprints, or implicit start.

## Decisions left to Benjamin

- Should incremental fetch be same-branch/fast-forward-only instead of merging
  into whichever branch is checked out?
- Should full fetch bundles include only the requested branch rather than all refs?
- Should sudo move from an executable denylist to explicit command/argument rules?
- What approval-history retention/backup policy should apply?

Initial Proxmox networking is DHCP; other networking or automated guest discovery
can be scoped separately. An ambiguous create failure retains a reservation until
you reconcile the actual guest/marker; do not blindly retry. GitHub privacy checks
are repeated just before PR creation, but an external visibility change cannot be
made atomic with the GitHub API write.
