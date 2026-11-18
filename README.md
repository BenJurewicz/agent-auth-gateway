# Auth Proxy

A secure credential gate that sits between an AI agent and any service that needs
authentication. Holds all credentials (SSH keys, API tokens, service account keys)
on a dedicated machine. Privileged operations require manual approval unless an
operator-configured conditional policy explicitly permits automatic approval.
Every automatic decision is announced through the Telegram bot.

## Architecture

![Auth Proxy architecture](docs/auth-proxy-architecture.svg)

The source for this generated figure lives at [`docs/auth-proxy-architecture.dot`](docs/auth-proxy-architecture.dot).
Regenerate it with:

```bash
fig graph docs/auth-proxy-architecture.dot --format svg -o docs/auth-proxy-architecture.svg
```

**Key security properties:**

- Credentials **never leave** the gate machine.
- The agent cannot change gateway-owned approval policies or access service keys.
- Each operation shows enough context to make an informed decision.
- Requests are durable: short-lived clients can reconnect and inspect status/results later.
- Adding a new service is a single file: subclass `BaseService`, add `@service("name")`.

## Supported Services

| Service | Action   | Description                                      |
|---------|----------|--------------------------------------------------|
| `git`   | `fetch-bundle` | Download a git bundle for local clone/fetch |
| `git`   | `push-bundle`  | Upload a local git bundle and push it       |
| `git`   | `clear-cache`  | Remove all cached bare repos from the gateway |
| `github` | `list-repos` | List repositories visible to the GitHub token |
| `github` | `create-repo` | Create a GitHub repository                  |
| `github` | `create-pr`   | Create a GitHub pull request                |
| `sudo` | `run` | Run an approved sudo command over SSH on the configured target |
| `proxmox` | `templates`, `resources`, `info` | Read downloaded templates, node capacity and owned container status |
| `proxmox` | `create`, `start`, `exec` | Always-manual unprivileged creation/start/guest SSH deployment |

Only SSH git URLs are allowed (`git@github.com:user/repo.git` or `ssh://`).
The `sudo` service only accepts commands that start with `sudo`; SSH target, user,
port, and key are configured on the gateway and cannot be overridden by requests.
It parses the request with `shlex`, re-quotes argv before crossing the SSH remote
shell boundary, requires an explicit dedicated SSH key, and denies common shell-
spawning programs by default. Treat it as an approval path for narrow operational
tasks, not as a general remote shell.

## Adding a New Service

Services are plugins in `services/*.py`. To add one:

```python
from services import BaseService, service

@service("my-service")
class MyService(BaseService):

    @classmethod
    def validate(cls, action: str, data: dict) -> None:
        """Raise ValueError on bad parameters."""
        pass

    @classmethod
    def execute(cls, action: str, data: dict, config: dict) -> dict:
        """Execute the action. Return {success, output, exit_code}."""
        pass

    @classmethod
    def approval_text(cls, action: str, data: dict, request_id: str) -> str:
        """Markdown-formatted Telegram approval message."""
        return "..."
```

Import the module in `services/__init__.py`; the `@service` decorator registers it
when imported. See [policy plugin hooks](docs/approval-policy.md#plugin-api) for
trusted conditions, prepared command plans, and mandatory-manual actions.

## Deployment

The proxy runs on a dedicated machine (Proxmox LXC, dedicated VM, Raspberry Pi, etc.)
with Debian 12 or Ubuntu 24.04+ (Python 3.11+).

### Prerequisites

- Debian 12 or Ubuntu 24.04+ (Python 3.11+) machine (1 CPU core, 512 MB RAM is plenty)
- Internet access (for pip packages and Telegram API)
- A Telegram bot token from [@BotFather](https://t.me/BotFather)
- Your Telegram user ID from [@userinfobot](https://t.me/userinfobot)
- (For git service) An SSH deploy key with access to your repositories

### Quick Setup

```bash
# 1. Install system dependencies
apt update && apt install -y python3 python3-pip python3-venv git openssh-client curl

# 2. Clone the repo and set up venv
cd /opt
git clone https://github.com/BenJurewicz/agent-auth-gateway.git
cd agent-auth-gateway
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt

# 3. Configure
cp config.yaml.example config.yaml
nano config.yaml
```

Required config fields:

```yaml
api:
  auth_token: "generate-a-random-string"    # Shared secret with the AI agent

telegram:
  bot_token: "1234567890:ABC-DEF..."        # From @BotFather
  allowed_user_ids:                          # From @userinfobot
    - 123456789

services:
  git:
    ssh_key_path: "~/.ssh/id_ed25519"       # Deploy key to access repos
```

```bash
# 4. Add an SSH deploy key
ssh-keygen -t ed25519 -f ~/.ssh/id_ed25519 -N ""
cat ~/.ssh/id_ed25519.pub
# Add the public key to your GitHub account or repo deploy keys

# Accept GitHub's host key
ssh -o StrictHostKeyChecking=accept-new -T git@github.com

# 5. Start the server (foreground test)
source venv/bin/activate
AUTH_PROXY_TOKEN="your-secret" python auth-proxy-server.py
```

### Testing

The server starts on port 8443 by default. Test it from another terminal:

```bash
# Console approval mode (for testing, no Telegram needed)
nano config.yaml  # set approval.mode: console

# Restart the server, then:
python auth-proxy-client.py --proxy-url http://localhost:8443 \
  --auth-token "your-secret" health

# Test a git clone via bundle transport
mkdir -p /tmp/test-proxy
python auth-proxy-client.py --proxy-url http://localhost:8443 \
  --auth-token "your-secret" fetch-bundle \
  --repo git@github.com:github/gitignore.git \
  --target-dir /tmp/test-proxy/gitignore \
  --branch main \
  --details "Testing the proxy"
```

After approving in the server console, verify the clone:

```bash
ls /tmp/test-proxy/gitignore/
```

### Systemd Service (Production)

```bash
# Edit config back to telegram mode
nano config.yaml  # set approval.mode: telegram

# Stop the foreground server (Ctrl+C) and create the service
cat > /etc/systemd/system/agent-auth-gateway.service << 'SERVICE'
[Unit]
Description=Agent Auth Gateway — credential gate with Telegram approval
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=/opt/agent-auth-gateway/venv/bin/python /opt/agent-auth-gateway/auth-proxy-server.py
WorkingDirectory=/opt/agent-auth-gateway
Restart=on-failure
RestartSec=5
User=root
Group=root
NoNewPrivileges=yes
ProtectSystem=full
ProtectHome=read-only

[Install]
WantedBy=multi-user.target
SERVICE

systemctl daemon-reload
systemctl enable --now agent-auth-gateway
systemctl status agent-auth-gateway

# View logs
journalctl -u agent-auth-gateway -f
```

> **Note:** `PrivateTmp=yes` is intentionally omitted from the service unit.
> It isolates `/tmp` and causes git clone targets to land in a private namespace
> invisible to the client. The agent needs to see the cloned output.

## Configuration

### config.yaml

```yaml
server:
  host: "0.0.0.0"
  port: 8443

api:
  auth_token: "your-random-secret"       # Shared with the AI agent

telegram:
  bot_token: "123456:ABC-DEF..."         # From @BotFather
  allowed_user_ids:
    - 123456789                           # the user's Telegram user ID

approval:
  mode: "telegram"                       # "telegram" | "console" | "auto"
  timeout: 300                           # Blocking-client wait timeout
  request_ttl: 14400                     # Durable approval window, default 4h
  running_timeout: 3600                  # Fail zombie running requests after 1h
  db_path: ""                            # Optional SQLite path

services:
  git:
    enabled: true
    ssh_key_path: "~/.ssh/id_ed25519"    # the user's GitHub SSH key
    timeout: 120

  sudo:
    enabled: true
    host: "agent-vm.example.internal"     # target machine for sudo commands
    user: "openclaw"
    port: 22
    ssh_key_path: "~/.ssh/id_ed25519_agent_vm"  # required dedicated key
    strict_host_key_checking: "yes"       # pre-pin target host key in known_hosts
    denied_commands: ["sh", "bash", "zsh", "vi", "vim", "nano", "find", "xargs", "env"]
    timeout: 300
```

### Environment Variables (override config)

| Variable | Overrides | Description |
|----------|-----------|-------------|
| `AUTH_PROXY_TOKEN` | `api.auth_token` | API auth token |
| `AUTH_PROXY_TELEGRAM` | `telegram.bot_token` | Telegram bot token |
| `AUTH_PROXY_DEBUG` | — | Set to enable `/docs` Swagger UI |

### Approval Modes

| Mode       | Description                                                 |
|------------|-------------------------------------------------------------|
| `telegram` | Sends approval via Telegram with inline buttons (default)   |
| `console`  | Prompts for approval on stdin (useful for testing)          |
| `auto`     | Auto-approves eligible actions with Telegram notices; mandatory-manual actions still prompt |

### Getting Your Telegram User ID

1. Message [@userinfobot](https://t.me/userinfobot) on Telegram
2. It will reply with your numeric user ID
3. Add that ID to `allowed_user_ids` in the config

## Usage

### From the AI Agent (Python library)

```python
from auth_proxy_client import AuthProxyClient

proxy = AuthProxyClient(
    proxy_url="http://auth-proxy.lxc:8443",   # Proxmox LXC IP
    auth_token="your-secret-token",
)

# ── Git bundle transport ──
result = proxy.git_fetch_bundle(
    repo="git@github.com:user/private-repo.git",
    target_dir="/home/agent/projects/private-repo",
    branch="main",
    details="Clone private repo locally",
)
print(result["output"])

result = proxy.git_push_bundle(
    repo="git@github.com:user/my-project.git",
    workdir="/home/agent/projects/my-project",
    branch="main",
    details="Auto-generated feature X",
    async_request=True,  # returns immediately with request_id
)
status = proxy.request_status(result["request_id"])

# ── Any service (generic) ──
result = proxy.gate("git", "push-bundle", {
    "repo": "git@github.com:user/my-project.git",
    "branch": "main",
    "bundle_b64": "...",
}, details="Description")

# ── Sudo over SSH ──
sudo_result = proxy.sudo_run(
    command="sudo apt install -y htop",
    details="Install htop on the agent VM",
    async_request=True,
)
status = proxy.request_status(sudo_result["request_id"])

# ── GitHub API ──
repos = proxy.github_list_repos(filter="my-project")
pr = proxy.github_create_pr(
    owner="user",
    repo="my-project",
    title="Add feature",
    head="feature-branch",
    base="main",
)

# ── Health ──
print(proxy.health())
```

### From the Command Line

```bash
# Set credentials once
export AUTH_PROXY_URL="http://auth-proxy.lxc:8443"
export AUTH_PROXY_TOKEN="your-secret-token"

# Git bundle transport
python auth-proxy-client.py fetch-bundle \
    --repo git@github.com:user/private-repo.git \
    --target-dir /home/agent/projects/private-repo \
    --branch main \
    --details "Clone private repo locally"

python auth-proxy-client.py push-bundle \
    --repo git@github.com:user/my-project.git \
    --workdir /home/agent/projects/my-project \
    --branch main \
    --details "Auto-generated feature X" \
    --async

python auth-proxy-client.py git-clear-cache \
    --details "Remove cached gateway repos"

# Sudo over SSH
python auth-proxy-client.py sudo-run \
    --command "sudo apt install -y htop" \
    --details "Install htop on the agent VM" \
    --async

# GitHub API
python auth-proxy-client.py github-list-repos --filter my-project
python auth-proxy-client.py github-create-pr \
    --owner user --repo my-project \
    --title "Add feature" --head feature-branch --base main \
    --async

# Queue management
python auth-proxy-client.py request-status req_abc123
python auth-proxy-client.py requests-list --status pending
python auth-proxy-client.py request-cancel req_abc123
python auth-proxy-client.py requests-expire-stale

# Health check
python auth-proxy-client.py health
```

### Response Format

```json
{
  "success": true,
  "output": "Everything up-to-date\n",
  "exit_code": 0,
  "approved": true,
  "request_id": "abc123def456...",
  "service": "git",
  "action": "push",
  "status": "succeeded"
}
```

| Field        | Type   | Description                             |
|--------------|--------|-----------------------------------------|
| `success`    | bool   | Whether the operation succeeded         |
| `output`     | string | Combined stdout + stderr                |
| `exit_code`  | int    | Exit code (-1 if denied/timed out)      |
| `approved`   | bool   | Whether the user approved the request   |
| `request_id` | string | Unique request identifier               |
| `service`    | string | Service name (e.g. "git")               |
| `action`     | string | Action name (e.g. "push")               |
| `status`     | string | Queue status (`pending`, `running`, etc.) |

## Approval Flow

When the AI agent sends an operation:

1. **The user receives** a Telegram message with full context:
   - Service and action
   - Operation parameters (repo, branch, refspec, etc.)
   - For git: current branch, recent commits, unpushed changes
   - Custom details from the agent

2. **The user taps** ✅ Approve or ❌ Deny

3. **If approved:** the proxy marks the durable SQLite request as `approved`.

4. A background worker executes approved requests and stores the result. The original HTTP request does not need to still be alive.

5. The agent can keep working and later call `request-status`, `requests-list`, or `request-cancel`.

6. Pending requests expire after `approval.request_ttl` (default 4 hours). Blocking clients only wait for `approval.timeout`.

## Security

### What the proxy protects against

- **Credential exfiltration:** Keys never leave the Proxmox machine.
- **Unauthorized operations:** The gateway authenticates requests and owns policy.
  Mutations require manual approval or an explicit matching operator rule. Proxmox
  mutations always require manual approval.
- **Shell injection:** Git parameters are validated and sudo commands are parsed/re-quoted before SSH execution.
- **MITM:** API token sent as Bearer. Run both on the same VLAN/VPN for extra security.
- **Direct access:** Service keys remain on the gateway. A compromised client can
  still request actions allowed by policy; narrowly scope automatic rules.

### What the proxy does NOT protect against

- Compromised proxy machine (root on the proxy has all keys).
- Social engineering of the user (tricked into approving malicious ops).
- Compromised Telegram account (attacker approves from the user's Telegram).

### Recommendations

- Run on its own LXC container with minimal permissions.
- Firewall the proxy port to only the AI agent's IP.
- Place on a private VLAN/VPN.
- Monitor logs: `journalctl -u auth-proxy -f`
- Regularly rotate keys and tokens.

## API Reference

### POST /gate/{service}/{action}

Submit an operation for approval and execution.

**Headers:**
```
Authorization: Bearer <auth_token>
Content-Type: application/json
```

**Request body:**
```json
{
  "params": {
    "repo": "git@github.com:user/my-project.git",
    "branch": "main"
  },
  "details": "Auto-generated code for issue #42",
  "async_request": true
}
```

**Response:** See [Response Format](#response-format) above.

### Queue endpoints

- `GET /requests?status=pending&limit=50`
- `GET /requests/{request_id}`
- `POST /requests/{request_id}/cancel`
- `POST /requests/expire-stale`
- `GET /requests/{request_id}/artifact` for async binary results

### GET /health

```json
{
  "status": "ok",
  "version": "1.6.0",
  "pending_requests": 0,
  "request_ttl": 14400,
  "approval_timeout": 300,
  "running_timeout": 3600,
  "services": ["git", "github", "sudo"]
}
```

## Project Structure

```
auth-proxy/
├── README.md                      # This file
├── requirements.txt               # Python dependencies
├── config.yaml.example            # Configuration template
├── setup-lxc.sh                   # LXC container setup script
├── auth-proxy-server.py           # Server (FastAPI + Telegram bot)
├── auth-proxy-client.py           # Client library and CLI
└── services/
    ├── __init__.py                # Service registry + BaseService
    ├── git.py                     # Git bundle transport service
    ├── github.py                  # GitHub REST API service
    ├── sudo.py                    # Approved sudo-over-SSH service
    └── calendar.py                # (future) Google Calendar service
```

## Extending

Adding a new service is a single file:

1. Create `services/your-service.py`
2. Import `BaseService` and `service` from `services`
3. Subclass `BaseService` and implement the three required methods
4. Decorate with `@service("your-service-name")`
5. Import the module in `services/__init__.py`, then restart the proxy

Example skeleton:

```python
# services/myservice.py
from services import BaseService, service

@service("myservice")
class MyService(BaseService):

    @classmethod
    def validate(cls, action: str, data: dict) -> None:
        if action not in {"do_thing", "undo_thing"}:
            raise ValueError(f"Unknown action: {action}")
        if "key" not in data:
            raise ValueError("'key' is required")

    @classmethod
    def execute(cls, action: str, data: dict, config: dict) -> dict:
        # Use config.get("services", {}).get("myservice", {}) for service settings
        return {"success": True, "output": "Done!", "exit_code": 0}

    @classmethod
    def approval_text(cls, action: str, data: dict, request_id: str) -> str:
        return f"🔐 *MyService — {action}*\n`{request_id[:16]}…`"
```

The decorator registers the class when its module is imported; add that import
to `services/__init__.py`. New policy hooks are optional; see docs/approval-policy.md.

## Development

```bash
# Install
pip install -r requirements.txt

# Start a separate development config; use approval.mode: console for manual
# tests without a Telegram bot. Automatic actions always require bot notices.
AUTH_PROXY_TOKEN=test-token python auth-proxy-server.py

# Test with client
python auth-proxy-client.py health
python auth-proxy-client.py fetch-bundle \
    --repo git@github.com:test/repo.git \
    --target-dir /tmp/test-repo \
    --branch main

# Run with console approval mode
AUTH_PROXY_TOKEN=test-token python auth-proxy-server.py
# (set approval.mode: console in config.yaml)
```

## License

MIT

## New policy and Proxmox setup

- [Conditional auto-approval and plugin API](docs/approval-policy.md)
- [Private GitHub repository/PR rules](docs/github-policy.md)
- [Proxmox LXC creation, start, SSH deployment, and required operator setup](docs/proxmox.md)
- [Maintenance review and unresolved behavior decisions](docs/maintenance-review.md)

Use `config.yaml.example` as a reference, not a replacement for live credentials.
Existing installations must explicitly add `approval.auto_approve` rules to opt in;
Proxmox is disabled in the example until its dedicated SSH/host/guest setup is done.
There is no live migration, automatic template download, or implicit container start.
Running commands cannot be cancelled through the request API; pending/approved
requests can. Tests never contact production services or create infrastructure.
