## PR 4 — Approval-only Proxmox LXC and guest SSH

Base: `feature/github-private-auto-approval`.
Head: `feature/proxmox-lxc-integration`. Stacked after PR 3 for review (uses PR 2 API).

- Downloaded-template inventory and node capacity discovery, owned guest status.
- Unprivileged-only creation with typed CPU/RAM/disk options; no template download.
- Every create/start/guest exec always requires human approval, including auto mode.
- Frozen exact SSH command + container/image/resource details in approval prompt.
- Revalidate target/plan and downloaded template before executing.
- Private ownership reservation with random container marker prevents managing
  unrelated/reused/privileged guests; decode real pct config descriptions.
- Approved guest SSH command execution, dedicated typed CLI/library helpers.
- Explicit SSH key/fingerprint/network/template setup and recovery documentation.

Validation: complete stack 89 tests passed, Ruff/pip check/audit clean, Python3.14.
Offline/local tests only; host and guest SSH/live disposable LXC smoke test pending
operator setup and approval. No infrastructure changed. DHCP-only initially;
guest IP and verified host fingerprint must be configured before SSH execution.
