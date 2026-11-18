"""Approval-only Proxmox LXC operations over pinned-key SSH.

Only prepare_request may build an execution plan. The HTTP boundary must reject
client keys beginning with '_' before invoking it, as for all service hooks.
"""
import fcntl
import json
import os
from pathlib import Path
import re
import shlex
import subprocess
import tempfile
import uuid
import unicodedata
from contextlib import contextmanager
from urllib.parse import unquote

from . import BaseService, service

NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}\Z")
VOLUME = re.compile(r"[A-Za-z0-9_-]+:vztmpl/[A-Za-z0-9][A-Za-z0-9_.+-]*\.(?:tar\.(?:gz|xz|zst))\Z")


def _int(value, name, minimum, maximum):
    if type(value) is not int or not minimum <= value <= maximum:
        raise ValueError(f"{name} must be an integer between {minimum} and {maximum}")
    return value


def _name(value, name):
    if not isinstance(value, str) or not NAME.fullmatch(value):
        raise ValueError(f"Invalid {name}")
    return value


def _config(config):
    return config.get("services", {}).get("proxmox", {})


def _path(value, name):
    if not isinstance(value, str) or not value.startswith("/") or "\x00" in value or "\n" in value or "`" in value:
        raise ValueError(f"{name} must be an absolute path")
    return value


def _ssh_args(target, command):
    host = _name(target.get("host"), "SSH host")
    user = _name(target.get("user", "root"), "SSH user")
    port = _int(target.get("port", 22), "SSH port", 1, 65535)
    return ["ssh", "-T", "-i", _path(target.get("ssh_key_path"), "ssh_key_path"),
            "-p", str(port), "-o", "BatchMode=yes", "-o", "PasswordAuthentication=no",
            "-o", "IdentitiesOnly=yes", "-o", "StrictHostKeyChecking=yes",
            "-o", "UserKnownHostsFile=" + _path(target.get("known_hosts_path"), "known_hosts_path"),
            "-o", "ConnectTimeout=10", "--", f"{user}@{host}", shlex.join(command)]


def _run(target, command, timeout=60):
    result = subprocess.run(_ssh_args(target, command), capture_output=True, text=True, timeout=timeout)
    if result.returncode:
        raise RuntimeError(f"Remote command failed ({result.returncode}): {result.stderr.strip()}")
    return result.stdout


def _templates(svc):
    rows = []
    node = _name(svc.get("node"), "node")
    for storage in svc.get("template_storages", ["local"]):
        _name(storage, "template storage")
        result = json.loads(_run(svc, ["pvesh", "get", f"/nodes/{node}/storage/{storage}/content", "--content", "vztmpl", "--output-format", "json"]))
        if not isinstance(result, list):
            raise ValueError("Unexpected Proxmox template response")
        rows.extend(row for row in result if isinstance(row, dict) and VOLUME.fullmatch(str(row.get("volid", ""))))
    return rows


@contextmanager
def _registry(svc):
    path = Path(_path(svc.get("registry_path"), "registry_path"))
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    with open(str(path) + ".lock", "a", encoding="utf-8") as lock:
        os.chmod(str(path) + ".lock", 0o600)
        fcntl.flock(lock, fcntl.LOCK_EX)
        state = json.loads(path.read_text()) if path.exists() else {}
        yield state
        fd, temp = tempfile.mkstemp(dir=path.parent, prefix=".proxmox-")
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as out:
                json.dump(state, out, sort_keys=True)
                out.flush()
                os.fsync(out.fileno())
            os.replace(temp, path)
        finally:
            if os.path.exists(temp):
                os.unlink(temp)


def _owned(svc, vmid):
    with _registry(svc) as state:
        record = state.get(str(vmid))
        if not record or record.get("state") != "created":
            raise ValueError("Container was not successfully created by this gateway")
        record = dict(record)
    raw = _run(svc, ["pct", "config", str(vmid)])
    values = dict(line.split(": ", 1) for line in raw.splitlines() if ": " in line)
    if values.get("unprivileged") != "1" or unquote(values.get("description", "")) != record["marker"]:
        raise ValueError("Container ownership marker or unprivileged status changed")
    return record


def _plan(action, data, svc, marker=None):
    if action == "create":
        marker = marker or "auth-gateway:" + uuid.uuid4().hex
        args = ["pct", "create", str(data["vmid"]), data["template"], "--unprivileged", "1",
                "--hostname", data["hostname"], "--cores", str(data.get("cores", 1)),
                "--memory", str(data.get("memory", 512)), "--swap", str(data.get("swap", 0)),
                "--rootfs", f"{_name(svc.get('storage', 'local-lvm'), 'storage')}:{data.get('disk', 8)}",
                "--net0", f"name=eth0,bridge={_name(svc.get('bridge', 'vmbr0'), 'bridge')},ip=dhcp,firewall=1",
                "--ssh-public-keys", _path(svc.get("ssh_public_key_path"), "ssh_public_key_path"),
                "--description", marker, "--onboot", "0", "--start", "0"]
        target = svc
    elif action == "start":
        args, target = ["pct", "start", str(data["vmid"])], svc
    elif action == "exec":
        targets = svc.get("containers", {})
        target = targets.get(str(data["vmid"]))
        if not isinstance(target, dict):
            raise ValueError("Configure and pin this container's SSH target before executing commands")
        args = list(data["argv"])
    else:
        return None
    return {"action": action, "argv": args, "ssh_argv": _ssh_args(target, args), "marker": marker}


@service("proxmox")
class ProxmoxService(BaseService):
    valid_actions = {"templates", "resources", "info", "create", "start", "exec"}

    @classmethod
    def validate(cls, action, data):
        if action not in cls.valid_actions:
            raise ValueError("Unsupported Proxmox action")
        allowed = {"details"}
        if action in {"create", "start", "exec", "info"}:
            allowed.add("vmid")
            _int(data.get("vmid"), "vmid", 100, 999999999)
        if action == "create":
            allowed.update({"hostname", "template", "cores", "memory", "swap", "disk"})
            _name(data.get("hostname"), "hostname")
            if not isinstance(data.get("template"), str) or not VOLUME.fullmatch(data["template"]):
                raise ValueError("A downloaded Proxmox vztmpl volume ID is required")
            for key, default, low, high in [("cores", 1, 1, 128), ("memory", 512, 64, 1048576),
                                           ("swap", 0, 0, 1048576), ("disk", 8, 1, 1048576)]:
                _int(data.get(key, default), key, low, high)
        if action == "exec":
            allowed.add("argv")
            argv = data.get("argv")
            if (not isinstance(argv, list) or not argv or len(argv) > 128 or
                    any(not isinstance(a, str) or "`" in a or
                        any(unicodedata.category(c) in {"Cc", "Cf"} for c in a) for a in argv) or
                    not argv[0] or argv[0].startswith("-") or len(shlex.join(argv)) > 3000):
                raise ValueError("argv must contain a command and at most 128 safe string arguments (max 3000 chars)")
        unknown = set(data) - allowed - {"_proxmox_plan"}
        if unknown:
            raise ValueError("Unknown Proxmox request fields: " + ", ".join(sorted(unknown)))
        if "details" in data and (not isinstance(data["details"], str) or len(data["details"]) > 1000):
            raise ValueError("details must be a string of at most 1000 characters")

    @classmethod
    def requires_approval(cls, action):
        return action in {"create", "start", "exec"}

    @classmethod
    def must_require_approval(cls, action):
        return cls.requires_approval(action)

    @classmethod
    def prepare_request(cls, action, data, config):
        if any(k.startswith("_") for k in data):
            raise ValueError("Client-supplied internal fields are forbidden")
        cls.validate(action, data)
        svc = _config(config)
        if action == "create":
            if data["template"] not in {r["volid"] for r in _templates(svc)}:
                raise ValueError("Template is not already downloaded in an allowed template storage")
        elif action in {"info", "start", "exec"}:
            _owned(svc, data["vmid"])
        result = json.loads(json.dumps(data))
        result["_proxmox_plan"] = _plan(action, result, svc)
        if cls.requires_approval(action):
            cls.approval_text(action, result, "x" * 64)
        return result

    @classmethod
    def execute(cls, action, data, config):
        try:
            cls.validate(action, data)
            svc = _config(config)
            if action == "templates":
                rows = _templates(svc)
                return {"success": True, "templates": rows, "output": json.dumps(rows)}
            if action == "resources":
                node = _name(svc.get("node"), "node")
                output = _run(svc, ["pvesh", "get", f"/nodes/{node}/status", "--output-format", "json"])
                return {"success": True, "output": output, "resources": json.loads(output)}
            if action == "info":
                record = _owned(svc, data["vmid"])
                return {"success": True, "output": _run(svc, ["pct", "status", str(data["vmid"])]), "ownership": record}
            plan = data.get("_proxmox_plan")
            if not isinstance(plan, dict) or plan != _plan(action, data, svc, plan.get("marker")):
                raise ValueError("Missing or changed approved execution plan; resubmit for approval")
            if action == "create":
                if data["template"] not in {r["volid"] for r in _templates(svc)}:
                    raise ValueError("Approved template is no longer downloaded")
                # Reserve before execution. Never reuse an ambiguous/failed reservation.
                with _registry(svc) as state:
                    key = str(data["vmid"])
                    if key in state:
                        raise ValueError("Container ID already reserved; operator reconciliation required")
                    state[key] = {"state": "reserved", "marker": plan["marker"]}
                output = _run(svc, plan["argv"], timeout=600)
                with _registry(svc) as state:
                    state[str(data["vmid"])]["state"] = "created"
            else:
                _owned(svc, data["vmid"])
                target = svc if action == "start" else svc["containers"][str(data["vmid"])]
                output = _run(target, plan["argv"], timeout=600)
            return {"success": True, "output": output, "command": shlex.join(plan["ssh_argv"])}
        except (ValueError, RuntimeError, OSError, subprocess.SubprocessError) as exc:
            return {"success": False, "output": str(exc)}

    @classmethod
    def approval_text(cls, action, data, request_id):
        plan = data.get("_proxmox_plan")
        if not cls.requires_approval(action):
            # This metadata is server-added for automatic-notification rendering.
            cls.validate(action, {k: v for k, v in data.items() if k != "_auto_approval"})
            context = ""
            if action == "info":
                context = f"\nContainer VMID: {data['vmid']} (gateway-owned only)"
            return (f"Proxmox — {action} (read-only)\nRequest: {request_id}{context}\n"
                    "Inventory/status only; no containers or templates are changed.")
        if not isinstance(plan, dict):
            raise ValueError("Proxmox approval requires a prepared execution plan")
        # All untrusted display strings are JSON quoted; prevent Telegram fence escapes.
        details = json.dumps({k: v for k, v in data.items() if not k.startswith("_")}, ensure_ascii=True).replace("`", "\\u0060")
        command = shlex.join(plan["ssh_argv"]).replace("`", "\\u0060")
        text = (f"🔐 Proxmox — {action} (manual approval required)\nRequest: {request_id}\n"
                f"Container details: {details}\nExact gateway command:\n```\n{command}\n```\n"
                "Unprivileged only; no template downloads. Creation does not start the container.")
        if len(text) > 3900:
            raise ValueError("Approval message exceeds Telegram limit; shorten command/details")
        return text
