# Proxmox LXC service

This service creates **unprivileged containers only**, using **already downloaded
`vztmpl` volumes** on the configured Proxmox node. It never downloads templates.
`create`, `start`, and container SSH `exec` **always require a human Telegram
approval**, even if global auto mode or an auto-approval rule matches. The
approval includes the exact gateway SSH command, template volume, VMID, hostname,
and requested resource configuration. Creation does not implicitly start or
deploy anything; each subsequent start/deployment command needs its own approval.

## Operator setup (required before live use)

1. On the gateway, generate dedicated SSH keys for the Proxmox host and for its
   guest containers. Do not give either private key to the agent client.
2. Authorize the Proxmox key for an account able to run `pct` and `pvesh` on the
   chosen node (usually root). This is a powerful account: use a dedicated key,
   network restrictions, and operator-controlled gateway configuration.
3. Verify the Proxmox host's SSH fingerprint **out of band**, and install the
   verified entry in the gateway's `known_hosts_path`. Strict checking is always
   enabled; the service cannot opt into `accept-new` or disable checking.
4. Copy **only the guest public key** to the configured absolute
   `ssh_public_key_path` **on the Proxmox host**. `pct create --ssh-public-keys`
   reads that file remotely. Keep the guest private key on the gateway.
5. Download chosen LXC templates yourself using the Proxmox UI/administrator
   tools. Check template and disk storage names, bridge, DHCP availability, and
   resource capacity. The configured `node` **must identify the same node as**
   the SSH `host`: inventory uses the node API path while `pct` executes locally
   on that host. No template download action exists in this service.
6. Configure a writable private gateway ownership registry path and back it up.
   Do not share it between independent gateway processes on different machines.
7. After an approved creation, approve `start`. Discover its DHCP address with
   your network/Proxmox administration tools. Verify the guest SSH fingerprint
   independently (for example, through the Proxmox console), then configure the
   VMID's guest SSH target and pinned known-hosts file on the gateway. The template
   must include/start SSH and permit public-key login for the configured user.
   The service does not fetch/trust host keys automatically or promise that every
   downloaded template has SSH preconfigured.
8. Submit an `exec` command to deploy. The gateway connects directly to the pinned
   guest SSH target; the client receives results, never credentials. For project
   transfer, an explicitly approved guest-side clone/pull or artifact download
   command is supported. Automated bundle upload, secret injection, guest IP
   discovery, and template modification are outside this initial integration.

Example server configuration (placeholders, no credentials):

```yaml
services:
  proxmox:
    enabled: true
    node: pve
    host: proxmox.example.lan
    user: root
    port: 22
    ssh_key_path: /etc/auth-gateway/ssh/proxmox_ed25519
    known_hosts_path: /etc/auth-gateway/ssh/proxmox_known_hosts
    ssh_public_key_path: /root/auth-gateway-guest.pub # on Proxmox, not gateway
    template_storages: [local]
    storage: local-lvm
    bridge: vmbr0
    registry_path: /var/lib/auth-gateway/proxmox-ownership.json
    containers:
      "120":
        host: guest120.example.lan
        user: root
        port: 22
        ssh_key_path: /etc/auth-gateway/ssh/guest_ed25519
        known_hosts_path: /etc/auth-gateway/ssh/guest_known_hosts
```

Storage and bridge values are operator-controlled, not client-overridable.
Networking is initially a single `eth0` on the configured bridge, DHCP, with the
Proxmox firewall flag on. Containers have onboot disabled and swap defaults to
zero. Static IPs, VLANs, privileged containers, template downloads, arbitrary pct
flags, and container deletion are deliberately not exposed.

## Request data

Use the normal authenticated `/gate/proxmox/<action>` endpoint.
The JSON transport body contains `params`, `details`, and `async_request`;
examples below show the `params` object.

- `templates`: `{}` — lists downloaded templates in allowed template storages.
- `resources`: `{}` — returns Proxmox node status/capacity.
- `create`: `{"vmid":120,"hostname":"web","template":"local:vztmpl/debian-12-standard_12.7-1_amd64.tar.zst","cores":2,"memory":2048,"swap":0,"disk":16}`.
  Memory/swap are MiB; disk is GiB. Defaults: 1 core, 512 MiB, 0 swap, 8 GiB.
- `info`: `{"vmid":120}` — status for a gateway-created container.
- `start`: `{"vmid":120}` — starts a gateway-created container, after approval.
- `exec`: `{"vmid":120,"argv":["git","clone","https://example.org/team/project.git","/srv/project"]}`.
  Commands are argument arrays, not an implicitly evaluated shell string.
  Explicit shell commands (e.g. `sh -c`) are possible only as the exact approved
  command. Every deployment/exec requires approval, including commands that would
  normally be read-only. Do not put passwords or tokens in arguments or details.

An optional `details` string is shown to the approver. All other unknown input
fields are rejected; CPU/memory/disk and VMID must be genuine JSON integers.

CLI examples (credentials come from the normal auth proxy environment):

```bash
python auth-proxy-client.py proxmox-templates
python auth-proxy-client.py proxmox-resources
python auth-proxy-client.py proxmox-create --vmid 120 --hostname web --template local:vztmpl/debian-12.tar.zst --cpus 2 --ram 2048 --disk 16 --details "Create project guest" --async
python auth-proxy-client.py proxmox-start --vmid 120 --details "Start project guest" --async
python auth-proxy-client.py proxmox-exec --vmid 120 --details "Check SSH" -- id
```

`--cores` aliases `--cpus`; `--memory` aliases `--ram`. Put CLI options before
`--` for guest execution; everything after it is a literal remote argument.
Control/format characters and backticks in guest arguments are rejected so the
approval cannot conceal the actual command. Oversize approval messages are
rejected before queueing instead of being truncated.

## Approval, inventory, and ownership guarantees

The gateway performs template inventory checks before displaying approval and
again immediately before executing the frozen plan. The inventory comes from
`pvesh get /nodes/<node>/storage/<storage>/content --content vztmpl
--output-format json`; no client-provided inventory or template path is trusted.
The exact plan binds both the remote command arguments and pinned SSH target
configuration. Changes to the approved request or target require resubmission.

The ownership registry reserves a VMID **before** creation starts, with a random
marker placed in `pct create --description`. Only a successful creation is marked
`created`. Before start or guest execution, `pct config` must still show both
`unprivileged: 1` and that exact description marker. Existing containers cannot
be adopted by a client; VMID reuse or privileged conversion fails closed.

A timeout, lost SSH response, failed create, or gateway crash may leave a
`reserved` entry. This is intentional: creation might have succeeded remotely.
The operator must inspect the actual container and registry, verify the marker
and unprivileged setting, then explicitly reconcile the record or remove the
reservation if no container exists. Never automatically clear reservations or
retry creation against an ambiguous outcome. Back up the registry: losing it
loses management authorization for previously created guests.

The gateway checks inventory then invokes `pct create`; a host administrator
can change files between those operations. This service trusts the configured
Proxmox host and its administrators. If a template disappears, creation fails;
it is never replaced by a download or client-supplied image.

## Server integration contract

Register `services.proxmox` in the service registry. The server must reject
client-supplied keys beginning with `_`, call
`prepare_request(action, data, config)` before policy/approval, and store the
returned data as the immutable approval payload. It must honor
`must_require_approval(action)` **before** considering global auto mode or rules.
The action must not change between preparation, approval and execution.
Preparation can perform read-only inventory/ownership checks; no mutation occurs
before approval. `approval_text` deliberately rejects mutations without a plan.

All tests are offline/mocked. A live smoke test requires the operator setup above
and explicit approval of a disposable unprivileged guest; no containers are
created by running the test suite.
