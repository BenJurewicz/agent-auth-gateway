#!/usr/bin/env python3
"""
Auth Proxy Client — Generic client for the Auth Proxy gate.

Holds no credentials. Sends operations to the proxy, which holds all
service keys and requires Telegram approval before execution.

Usage as CLI:
    # Bundle transport: clone/fetch repos to the client machine
    python auth-proxy-client.py fetch-bundle \\
        --repo git@github.com:user/repo.git \\
        --target-dir /home/agent/projects/repo \\
        --branch main \\
        --details "Clone my repo"

    python auth-proxy-client.py push-bundle \\
        --repo git@github.com:user/repo.git \\
        --workdir /home/agent/projects/repo \\
        --branch main \\
        --details "Pushing my changes"

    python auth-proxy-client.py git-clear-cache \\
        --details "Remove cached gateway repos"

    python auth-proxy-client.py sudo-run --command "sudo apt install -y htop" \\
        --details "Install htop on the agent VM"

    python auth-proxy-client.py health

    # GitHub — list repos (no approval needed)
    python auth-proxy-client.py github-list-repos --filter agent-auth
    python auth-proxy-client.py github-list-repos

    # GitHub — create repo (requires Telegram approval)
    python auth-proxy-client.py github-create-repo --name my-project \
        --description "My new project" --auto-init --details "For the new feature"

    # GitHub — create PR (requires Telegram approval)
    python auth-proxy-client.py github-create-pr \
        --owner BenJurewicz --repo my-repo \
        --title "Add feature" --head feature-branch --base main \
        --body "Implements the requested feature" --details "Feature PR"

Usage as library:
    from auth_proxy_client import AuthProxyClient

    proxy = AuthProxyClient(proxy_url="http://auth-proxy.lxc:8443", auth_token="secret")

    # Bundle transport (clone/fetch to this machine)
    proxy.git_fetch_bundle(repo="git@github.com:user/repo.git", target_dir="/path",
                           branch="main")

    # Bundle transport (push from this machine through gateway)
    proxy.git_push_bundle(repo="git@github.com:user/repo.git", workdir="/path",
                          branch="main", details="My update")

    proxy.git_clear_cache(details="Remove cached gateway repos")

    # Sudo over SSH (requires approval)
    proxy.sudo_run(command="sudo apt install -y htop", details="Install htop")

    # GitHub API (no git involved)
    result = proxy.github_list_repos(filter="agent-auth")
    result = proxy.github_create_repo(name="new-project", private=True, details="For X")
    result = proxy.github_create_pr(owner="BenJurewicz", repo="my-repo",
                                    title="Fix bug", head="fix", base="main")

    print(proxy.health())
"""

import argparse
import base64
import json
import os
import subprocess
import sys
import tempfile
from typing import Optional, Tuple
from urllib import request as url_request
from urllib.error import URLError


class AuthProxyError(Exception):
    """Raised when the proxy returns an error."""


class AuthProxyClient:
    """Generic client for the Auth Proxy Server.

    Args:
        proxy_url: Base URL (e.g. http://auth-proxy.lxc:8443).
        auth_token: Shared API auth token.
        timeout: HTTP request timeout in seconds.
                    Used as a hard timeout for the entire request across approval + execution.
    """

    def __init__(
        self,
        proxy_url: str = "http://localhost:8443",
        auth_token: str = "",
        timeout: int = 600,
    ) -> None:
        self.proxy_url = proxy_url.rstrip("/")
        self.auth_token = auth_token or os.environ.get("AUTH_PROXY_TOKEN", "")
        self.timeout = timeout

    def _json_request(self, method: str, path: str, body: Optional[dict] = None, timeout: Optional[int] = None) -> dict:
        """Low-level JSON request helper."""
        url = f"{self.proxy_url}{path}"
        data = json.dumps(body).encode("utf-8") if body is not None else None
        req = url_request.Request(
            url, data=data,
            headers={
                "Content-Type": "application/json",
                "Authorization": f"Bearer {self.auth_token}",
            },
            method=method,
        )
        try:
            resp = url_request.urlopen(req, timeout=timeout or self.timeout)
            raw = resp.read().decode("utf-8")
            return json.loads(raw) if raw else {}
        except url_request.HTTPError as e:
            detail = ""
            try:
                detail = e.read().decode("utf-8")
            except Exception:
                pass
            raise AuthProxyError(f"Proxy returned HTTP {e.code}: {e.reason}\n{detail}") from e
        except URLError as e:
            raise AuthProxyError(f"Cannot reach proxy at {url}: {e.reason}") from e

    def _gate(self, service: str, action: str, params: dict, details: str = "", async_request: bool = False) -> dict:
        """Low-level: send a gated operation to the proxy (JSON endpoint)."""
        return self._json_request(
            "POST",
            f"/gate/{service}/{action}",
            {"params": params, "details": details, "async_request": async_request},
        )

    def _gate_pull(self, service: str, action: str, params: dict, details: str = "") -> bytes:
        """Low-level: send a gated operation to the binary-download endpoint.

        Returns the raw bytes of the response body.
        """
        url = f"{self.proxy_url}/gate/pull/{service}/{action}"
        body = json.dumps({"params": params, "details": details, "async_request": False}).encode("utf-8")

        req = url_request.Request(
            url, data=body,
            headers={
                "Content-Type": "application/json",
                "Authorization": f"Bearer {self.auth_token}",
            },
            method="POST",
        )

        try:
            resp = url_request.urlopen(req, timeout=self.timeout)
            return resp.read()
        except url_request.HTTPError as e:
            # Try to parse JSON error body
            detail = ""
            try:
                detail = e.read().decode("utf-8")
            except Exception:
                pass
            raise AuthProxyError(f"Proxy returned HTTP {e.code}: {e.reason}\n{detail}") from e
        except URLError as e:
            raise AuthProxyError(f"Cannot reach proxy at {url}: {e.reason}") from e

    # ── Git service: Bundle transport (clone/fetch to this machine) ──────

    def git_fetch_bundle(
        self,
        repo: str,
        target_dir: str,
        branch: str = "main",
        known_ref: str = "",
        details: str = "",
    ) -> dict:
        """Clone or fetch a repo through the gateway via bundle transport.

        If *target_dir* does not exist, a full clone is performed.
        If *target_dir* exists and is a git repo, the bundle is applied
        as an incremental fetch.

        Args:
            repo: SSH git URL (e.g. git@github.com:user/repo.git).
            target_dir: Local directory to clone/fetch into.
            branch: Branch to track (default: main).
            known_ref: Commit SHA that the client already has (empty = full clone).
                       Automatically detected if target_dir exists.
            details: Human-readable context for the approval prompt.

        Returns:
            Dict with keys: success, output, exit_code, target_dir
        """
        # Auto-detect known_ref from existing repo
        if not known_ref and os.path.isdir(os.path.join(target_dir, ".git")):
            try:
                result = subprocess.run(
                    ["git", "rev-parse", f"refs/remotes/origin/{branch}"],
                    cwd=target_dir, capture_output=True, text=True, timeout=10,
                )
                if result.returncode == 0:
                    known_ref = result.stdout.strip()
            except Exception:
                pass

        if not known_ref and os.path.isdir(os.path.join(target_dir, ".git")):
            try:
                result = subprocess.run(
                    ["git", "rev-parse", "HEAD"],
                    cwd=target_dir, capture_output=True, text=True, timeout=10,
                )
                if result.returncode == 0:
                    known_ref = result.stdout.strip()
            except Exception:
                pass

        params = {
            "repo": repo,
            "branch": branch,
        }
        if known_ref:
            params["known_ref"] = known_ref

        is_initial = not os.path.isdir(os.path.join(target_dir, ".git"))

        # Download the bundle
        try:
            bundle_bytes = self._gate_pull("git", "fetch-bundle", params, details)
        except AuthProxyError as e:
            return {"success": False, "output": str(e), "exit_code": -1, "target_dir": target_dir}

        if len(bundle_bytes) == 0:
            return {"success": False, "output": "Empty bundle received from gateway", "exit_code": -1, "target_dir": target_dir}

        # Save bundle to temp file
        fd, bundle_path = tempfile.mkstemp(suffix=".bundle", prefix="claw-bundle-")
        os.close(fd)
        try:
            with open(bundle_path, "wb") as f:
                f.write(bundle_bytes)

            if is_initial:
                # First time: git clone from bundle
                parent_dir = os.path.dirname(target_dir)
                if parent_dir:
                    os.makedirs(parent_dir, exist_ok=True)

                clone_result = subprocess.run(
                    ["git", "clone", "--branch", branch, bundle_path, target_dir],
                    capture_output=True, text=True, timeout=self.timeout,
                )
                if clone_result.returncode != 0:
                    return {
                        "success": False,
                        "output": f"git clone from bundle failed:\n{clone_result.stderr}",
                        "exit_code": clone_result.returncode,
                        "target_dir": target_dir,
                    }

                # Save the bundle's tip SHA before removing the bundle remote
                bundle_tip = subprocess.run(
                    ["git", "rev-parse", f"refs/remotes/origin/{branch}"],
                    cwd=target_dir, capture_output=True, text=True, timeout=10, check=True,
                )
                tip_sha = bundle_tip.stdout.strip()

                # Remove the bundle-based origin entirely, add the real GitHub URL
                subprocess.run(
                    ["git", "remote", "remove", "origin"],
                    cwd=target_dir, capture_output=True, text=True, timeout=10, check=True,
                )
                subprocess.run(
                    ["git", "remote", "add", "origin", repo],
                    cwd=target_dir, capture_output=True, text=True, timeout=10, check=True,
                )

                # Restore the tracking ref under the new origin
                if tip_sha:
                    subprocess.run(
                        ["git", "update-ref", f"refs/remotes/origin/{branch}", tip_sha],
                        cwd=target_dir, capture_output=True, text=True, timeout=10, check=True,
                    )
                # Removing the temporary origin also removes branch upstream
                # configuration. Restore it only after the real remote and ref.
                subprocess.run(
                    ["git", "branch", f"--set-upstream-to=origin/{branch}", branch],
                    cwd=target_dir, capture_output=True, text=True, timeout=10, check=True,
                )

                return {
                    "success": True,
                    "output": f"Cloned into {target_dir} ({len(bundle_bytes)} bytes via bundle)",
                    "exit_code": 0,
                    "target_dir": target_dir,
                }
            else:
                # Incremental: git fetch from bundle
                fetch_result = subprocess.run(
                    ["git", "fetch", bundle_path, f"refs/heads/{branch}:refs/remotes/origin/{branch}"],
                    cwd=target_dir, capture_output=True, text=True, timeout=self.timeout,
                )
                if fetch_result.returncode != 0:
                    return {
                        "success": False,
                        "output": f"git fetch from bundle failed:\n{fetch_result.stderr}",
                        "exit_code": fetch_result.returncode,
                        "target_dir": target_dir,
                    }

                # Merge the fetched branch
                merge_result = subprocess.run(
                    ["git", "merge", f"origin/{branch}"],
                    cwd=target_dir, capture_output=True, text=True, timeout=self.timeout,
                )
                output = (fetch_result.stdout or "") + "\n" + (merge_result.stdout or "")
                if merge_result.stderr:
                    output += "\n" + merge_result.stderr

                if merge_result.returncode != 0:
                    return {
                        "success": False,
                        "output": f"git merge failed:\n{output.strip()}",
                        "exit_code": merge_result.returncode,
                        "target_dir": target_dir,
                    }

                return {
                    "success": True,
                    "output": output.strip(),
                    "exit_code": 0,
                    "target_dir": target_dir,
                }

        except subprocess.CalledProcessError as e:
            detail = (e.stderr or e.stdout or str(e)).strip()
            return {"success": False, "output": f"Local git setup failed: {detail}",
                    "exit_code": e.returncode, "target_dir": target_dir}
        except subprocess.TimeoutExpired:
            return {"success": False, "output": "Local git operation timed out", "exit_code": -1, "target_dir": target_dir}
        except Exception as e:
            return {"success": False, "output": str(e), "exit_code": -1, "target_dir": target_dir}
        finally:
            try:
                os.unlink(bundle_path)
            except OSError:
                pass

    # ── Git service: Bundle transport (push from this machine) ───────────

    def _git_push_base_ref(self, workdir: str, branch: str) -> Tuple[Optional[str], Optional[str]]:
        """Return (base_ref, error) for an incremental push bundle."""
        branch_ref = f"refs/heads/{branch}"
        check_branch = subprocess.run(
            ["git", "rev-parse", "--verify", "-q", branch_ref],
            cwd=workdir, capture_output=True, timeout=10,
        )
        if check_branch.returncode != 0:
            return None, f"Branch '{branch}' not found locally"

        exact_remote_refs = [
            f"refs/remotes/origin/{branch}",
            f"refs/remotes/bundle-origin/{branch}",
        ]
        fallback_refs = [
            "refs/remotes/origin/main",
            "refs/remotes/bundle-origin/main",
            "refs/remotes/origin/HEAD",
        ]

        for ref in exact_remote_refs + fallback_refs:
            check = subprocess.run(
                ["git", "rev-parse", "--verify", "-q", ref],
                cwd=workdir, capture_output=True, timeout=10,
            )
            if check.returncode == 0:
                if ref in exact_remote_refs:
                    return ref, None
                merge_base = subprocess.run(
                    ["git", "merge-base", branch_ref, ref],
                    cwd=workdir, capture_output=True, text=True, timeout=10,
                )
                if merge_base.returncode == 0:
                    return merge_base.stdout.strip(), None

        return None, None

    def git_push_bundle(
        self,
        repo: str,
        workdir: str,
        branch: str = "main",
        details: str = "",
        async_request: bool = False,
    ) -> dict:
        """Push local commits through the gateway via bundle transport.

        Creates a git bundle of new commits (HEAD --not origin/<branch>)
        and sends it to the gateway, which applies it and pushes to origin.

        Args:
            repo: SSH git URL (e.g. git@github.com:user/repo.git).
            workdir: Local repo directory containing the new commits.
            branch: Branch to push (default: main).
            details: Human-readable context for the approval prompt.

        Returns:
            Dict with keys: success, output, exit_code
        """
        if not os.path.isdir(workdir):
            return {"success": False, "output": f"Workdir does not exist: {workdir}", "exit_code": -1}
        if not os.path.isdir(os.path.join(workdir, ".git")):
            return {"success": False, "output": f"Not a git repo: {workdir}", "exit_code": -1}

        try:
            base_ref, base_error = self._git_push_base_ref(workdir, branch)
        except Exception as e:
            return {"success": False, "output": f"Failed to check base ref: {e}", "exit_code": -1}

        if base_error:
            return {"success": False, "output": base_error, "exit_code": -1}

        if base_ref:
            unchanged = subprocess.run(
                ["git", "rev-list", "--count", f"{base_ref}..refs/heads/{branch}"],
                cwd=workdir, capture_output=True, text=True, timeout=10,
            )
            if unchanged.returncode == 0 and unchanged.stdout.strip() == "0":
                return {"success": True, "output": "Nothing to push (no new commits)", "exit_code": 0}

        # Create bundle
        fd, bundle_path = tempfile.mkstemp(suffix=".bundle", prefix="claw-push-")
        os.close(fd)
        try:
            # Create an incremental bundle when we can identify a remote base.
            # Brand-new branches may have no same-name remote tracking ref.
            bundle_cmd = [
                "git", "bundle", "create", bundle_path,
                f"refs/heads/{branch}",
            ]
            if base_ref:
                bundle_cmd.append(f"^{base_ref}")
            create_result = subprocess.run(
                bundle_cmd, cwd=workdir,
                capture_output=True, text=True, timeout=120,
            )
            if create_result.returncode != 0:
                return {
                    "success": False,
                    "output": f"Failed to create push bundle:\n{create_result.stderr}",
                    "exit_code": create_result.returncode,
                }

            # Check if there's anything to push
            if os.path.getsize(bundle_path) == 0:
                return {"success": False, "output": "Nothing to push (no new commits)", "exit_code": 0}

            # Read and base64 encode
            with open(bundle_path, "rb") as f:
                b64 = base64.b64encode(f.read()).decode()

        except subprocess.TimeoutExpired:
            return {"success": False, "output": "git bundle create timed out", "exit_code": -1}
        except Exception as e:
            return {"success": False, "output": str(e), "exit_code": -1}
        finally:
            try:
                os.unlink(bundle_path)
            except OSError:
                pass

        # Send to gateway
        return self._gate("git", "push-bundle", {
            "repo": repo,
            "branch": branch,
            "bundle_b64": b64,
        }, details, async_request=async_request)

    def git_clear_cache(self, details: str = "", async_request: bool = False) -> dict:
        """Clear all cached bare repos stored on the gateway."""
        return self._gate("git", "clear-cache", {}, details, async_request=async_request)

    # ── Sudo service ───────────────────────────────────────────────────

    def sudo_run(
        self,
        command: str,
        details: str = "",
        async_request: bool = False,
    ) -> dict:
        """Run an approved sudo command on the configured SSH target.

        Args:
            command: Exact command string to run remotely. Must start with sudo.
            details: Human-readable context for approval prompt.
            async_request: Queue request and return immediately.

        Returns:
            Dict with keys: success, output, stdout, stderr, exit_code, command, target.
        """
        if not details:
            details = f"Run sudo command: {command}"
        return self._gate("sudo", "run", {"command": command}, details, async_request=async_request)

    # ── GitHub service ─────────────────────────────────────────────────

    def github_list_repos(
        self,
        filter: str = "",
        per_page: int = 100,
        page: int = 1,
        details: str = "",
    ) -> dict:
        """List GitHub repositories visible to the token.

        Args:
            filter: Optional name filter (case-insensitive substring match).
            per_page: Results per page (max 100).
            page: Page number.
            details: Human-readable context.

        Returns:
            Dict with keys: success, output, repos (list of structured repo data), count.
        """
        return self._gate("github", "list-repos", {
            "filter": filter,
            "per_page": str(per_page),
            "page": str(page),
        }, details)

    def github_create_repo(
        self,
        name: str,
        private: bool = True,
        description: str = "",
        auto_init: bool = False,
        details: str = "",
        async_request: bool = False,
    ) -> dict:
        """Create a new GitHub repository.

        Args:
            name: Repository name.
            private: Whether the repo should be private (requires 'repo' scope token).
            description: Optional description.
            auto_init: Whether to initialize with a README.
            details: Human-readable context for approval prompt.

        Returns:
            Dict with keys: success, output, html_url, ssh_url, name.
        """
        if not details:
            details = f"Create {'private' if private else 'public'} repo: {name}"
        return self._gate("github", "create-repo", {
            "name": name,
            "private": str(private).lower(),
            "description": description,
            "auto_init": str(auto_init).lower(),
        }, details, async_request=async_request)

    def github_create_pr(
        self,
        owner: str,
        repo: str,
        title: str,
        head: str,
        base: str = "main",
        body: str = "",
        details: str = "",
        async_request: bool = False,
    ) -> dict:
        """Create a pull request on GitHub.

        Args:
            owner: Repository owner (user or org).
            repo: Repository name.
            title: PR title.
            head: Source branch (the branch with changes).
            base: Target branch (usually 'main').
            body: PR description body.
            details: Human-readable context for approval prompt.

        Returns:
            Dict with keys: success, output, pr_number, html_url, title.
        """
        if not details:
            details = f"Create PR: {owner}/{repo}  {head} → {base}: {title}"
        return self._gate("github", "create-pr", {
            "owner": owner,
            "repo": repo,
            "title": title,
            "head": head,
            "base": base,
            "body": body,
        }, details, async_request=async_request)

    # ── Proxmox (gateway-held SSH credentials) ─────────────────────────

    def proxmox_templates(self) -> dict:
        return self._gate("proxmox", "templates", {})

    def proxmox_resources(self) -> dict:
        return self._gate("proxmox", "resources", {})

    def proxmox_info(self, vmid: int) -> dict:
        return self._gate("proxmox", "info", {"vmid": vmid})

    def proxmox_create(self, vmid: int, template: str, hostname: str,
                       cores: int = 1, memory: int = 512, disk: int = 8,
                       swap: int = 0, details: str = "", async_request: bool = False) -> dict:
        """Request a stopped unprivileged LXC; always requires manual approval."""
        return self._gate("proxmox", "create", {
            "vmid": vmid, "template": template, "hostname": hostname,
            "cores": cores, "memory": memory, "disk": disk, "swap": swap,
        }, details, async_request=async_request)

    def proxmox_start(self, vmid: int, details: str = "", async_request: bool = False) -> dict:
        return self._gate("proxmox", "start", {"vmid": vmid}, details, async_request=async_request)

    def proxmox_exec(self, vmid: int, argv: list[str], details: str = "", async_request: bool = False) -> dict:
        """Request an approved command over a pinned guest SSH connection."""
        return self._gate("proxmox", "exec", {"vmid": vmid, "argv": argv}, details, async_request=async_request)

    # ── Request queue ──────────────────────────────────────────────────

    def request_status(self, request_id: str) -> dict:
        return self._json_request("GET", f"/requests/{request_id}", timeout=30)

    def request_list(self, status: str = "", limit: int = 50) -> dict:
        query = f"?limit={int(limit)}" + (f"&status={status}" if status else "")
        return self._json_request("GET", f"/requests{query}", timeout=30)

    def request_cancel(self, request_id: str) -> dict:
        return self._json_request("POST", f"/requests/{request_id}/cancel", {}, timeout=30)

    def requests_expire_stale(self) -> dict:
        return self._json_request("POST", "/requests/expire-stale", {}, timeout=30)

    # ── Generic gate ────────────────────────────────────────────────────

    def gate(self, service: str, action: str, params: dict, details: str = "", async_request: bool = False) -> dict:
        """Send an arbitrary gated operation. Use when no convenience method exists."""
        return self._gate(service, action, params, details, async_request=async_request)

    # ── Health ──────────────────────────────────────────────────────────

    def health(self) -> dict:
        try:
            resp = url_request.urlopen(f"{self.proxy_url}/health", timeout=10)
            return json.loads(resp.read().decode("utf-8"))
        except Exception as e:
            return {"status": "error", "error": str(e)}


# ── CLI ──────────────────────────────────────────────────────────────────────

def cli() -> None:
    parser = argparse.ArgumentParser(
        description="Auth Proxy Client — send gated operations through the approval proxy",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=__doc__,
    )
    parser.add_argument(
        "--proxy-url",
        default=os.environ.get("AUTH_PROXY_URL", "http://localhost:8443"),
        help="Proxy URL (env: AUTH_PROXY_URL, default: http://localhost:8443)",
    )
    parser.add_argument(
        "--auth-token",
        default=os.environ.get("AUTH_PROXY_TOKEN", ""),
        help="API auth token (env: AUTH_PROXY_TOKEN)",
    )
    parser.add_argument("--timeout", type=int, default=600, help="Request timeout (default: 600s)")

    sub = parser.add_subparsers(dest="command", required=True)

    # ── gate (generic / JSON endpoint) ──────────────────────────────────
    p_gate = sub.add_parser("gate", help="Submit a gated operation (JSON response)")
    p_gate.add_argument("service", help="Service name (e.g. git)")
    p_gate.add_argument("action", help="Action name (e.g. push, clone)")
    p_gate.add_argument("--param", "-p", action="append", default=[],
                        help="Key=value parameter (can be repeated)")
    p_gate.add_argument("--details", "-d", default="", help="Human-readable context")
    p_gate.add_argument("--async", dest="async_request", action="store_true", help="Queue request and return immediately")

    # ── pull (binary download endpoint) ─────────────────────────────────
    p_pull = sub.add_parser("pull", help="Download a bundle via the binary endpoint")
    p_pull.add_argument("service", help="Service name (e.g. git)")
    p_pull.add_argument("action", help="Action name (e.g. fetch-bundle)")
    p_pull.add_argument("--param", "-p", action="append", default=[],
                        help="Key=value parameter (can be repeated)")
    p_pull.add_argument("--details", "-d", default="", help="Human-readable context")
    p_pull.add_argument("--output", "-o", default="",
                        help="Path to save the downloaded bundle (default: stdout)")

    # ── fetch-bundle (convenience) ──────────────────────────────────────
    p_fetch = sub.add_parser("fetch-bundle",
                             help="Clone/fetch a repo to a local directory via bundle")
    p_fetch.add_argument("--repo", required=True, help="SSH git URL")
    p_fetch.add_argument("--target-dir", required=True, help="Local target directory")
    p_fetch.add_argument("--branch", default="main", help="Branch (default: main)")
    p_fetch.add_argument("--details", "-d", default="", help="Human-readable context")
    p_fetch.add_argument("--timeout", type=int, default=0,
                         help="Override request timeout in seconds")

    # ── push-bundle (convenience) ───────────────────────────────────────
    p_push = sub.add_parser("push-bundle",
                            help="Push local commits through the gateway via bundle")
    p_push.add_argument("--repo", required=True, help="SSH git URL")
    p_push.add_argument("--workdir", required=True, help="Local repo directory")
    p_push.add_argument("--branch", default="main", help="Branch (default: main)")
    p_push.add_argument("--details", "-d", default="", help="Human-readable context")
    p_push.add_argument("--timeout", type=int, default=0,
                        help="Override request timeout in seconds")
    p_push.add_argument("--async", dest="async_request", action="store_true", help="Queue request and return immediately")

    # ── git clear-cache ────────────────────────────────────────────────
    p_git_clear = sub.add_parser("git-clear-cache",
        help="Clear cached bare repositories from the gateway")
    p_git_clear.add_argument("--details", "-d", default="",
        help="Human-readable context for approval prompt")
    p_git_clear.add_argument("--timeout", type=int, default=0,
        help="Override request timeout in seconds")
    p_git_clear.add_argument("--async", dest="async_request", action="store_true", help="Queue request and return immediately")

    # ── sudo run ───────────────────────────────────────────────────────
    p_sudo = sub.add_parser("sudo-run",
        help="Run an approved sudo command over SSH on the configured target")
    p_sudo.add_argument("--command", dest="sudo_command", required=True,
        help="Exact command to run remotely; must start with sudo")
    p_sudo.add_argument("--details", "-d", default="",
        help="Human-readable context for approval prompt")
    p_sudo.add_argument("--timeout", type=int, default=0,
        help="Override request timeout in seconds")
    p_sudo.add_argument("--async", dest="async_request", action="store_true", help="Queue request and return immediately")

    # ── github list-repos ──────────────────────────────────────────────
    p_gh_list = sub.add_parser("github-list-repos",
        help="List GitHub repositories (no approval needed)")
    p_gh_list.add_argument("--filter", default="",
        help="Filter repos by name (case-insensitive substring)")
    p_gh_list.add_argument("--per-page", type=int, default=100, help="Results per page")
    p_gh_list.add_argument("--page", type=int, default=1, help="Page number")

    # ── github create-repo ─────────────────────────────────────────────
    p_gh_create = sub.add_parser("github-create-repo",
        help="Create a GitHub repository (requires approval)")
    p_gh_create.add_argument("--name", required=True, help="Repository name")
    p_gh_create.add_argument("--public", action="store_true",
        help="Make the repository public (default: private)")
    p_gh_create.add_argument("--description", default="",
        help="Repository description")
    p_gh_create.add_argument("--auto-init", action="store_true",
        help="Initialize with README")
    p_gh_create.add_argument("--details", "-d", default="",
        help="Human-readable context for approval prompt")
    p_gh_create.add_argument("--async", dest="async_request", action="store_true", help="Queue request and return immediately")

    # ── github create-pr ───────────────────────────────────────────────
    p_gh_pr = sub.add_parser("github-create-pr",
        help="Create a pull request (requires approval)")
    p_gh_pr.add_argument("--owner", required=True, help="Repository owner (user or org)")
    p_gh_pr.add_argument("--repo", required=True, help="Repository name")
    p_gh_pr.add_argument("--title", required=True, help="PR title")
    p_gh_pr.add_argument("--head", required=True, help="Source branch (head)")
    p_gh_pr.add_argument("--base", default="main", help="Target branch (base, default: main)")
    p_gh_pr.add_argument("--body", default="", help="PR description body")
    p_gh_pr.add_argument("--details", "-d", default="",
        help="Human-readable context for approval prompt")
    p_gh_pr.add_argument("--async", dest="async_request", action="store_true", help="Queue request and return immediately")

    # ── Proxmox (typed parameters, no client-side SSH credentials) ──────
    for operation in ("templates", "resources", "info", "create", "start", "exec"):
        p_proxmox = sub.add_parser("proxmox-" + operation,
            help="Proxmox " + operation + " (mutations always require approval)")
        if operation in {"info", "create", "start", "exec"}:
            p_proxmox.add_argument("--vmid", type=int, required=True, help="Container ID")
        if operation == "create":
            p_proxmox.add_argument("--template", required=True, help="Downloaded vztmpl volume ID")
            p_proxmox.add_argument("--hostname", required=True)
            p_proxmox.add_argument("--cores", "--cpus", type=int, default=1)
            p_proxmox.add_argument("--memory", "--ram", type=int, default=512, help="RAM in MiB")
            p_proxmox.add_argument("--swap", type=int, default=0, help="Swap in MiB")
            p_proxmox.add_argument("--disk", type=int, default=8, help="Root disk size in GiB")
        if operation in {"create", "start", "exec"}:
            p_proxmox.add_argument("--details", "-d", default="", help="Human context for approval")
            p_proxmox.add_argument("--async", dest="async_request", action="store_true")
        if operation == "exec":
            p_proxmox.add_argument("argv", nargs=argparse.REMAINDER,
                help="Exact guest command arguments after -- (no implicit shell)")

    # ── request queue ───────────────────────────────────────────────────
    p_req_status = sub.add_parser("request-status", help="Show queued request status")
    p_req_status.add_argument("request_id")

    p_req_list = sub.add_parser("requests-list", help="List queued requests")
    p_req_list.add_argument("--status", default="", help="Filter by status")
    p_req_list.add_argument("--limit", type=int, default=50, help="Max rows")

    p_req_cancel = sub.add_parser("request-cancel", help="Cancel a pending or approved request (running commands cannot be cancelled)")
    p_req_cancel.add_argument("request_id")

    sub.add_parser("requests-expire-stale", help="Expire stale pending/approved requests now")

    # ── health ──────────────────────────────────────────────────────────
    sub.add_parser("health", help="Check proxy health")

    args = parser.parse_args()

    timeout = args.timeout if hasattr(args, "timeout") and args.timeout else None
    client = AuthProxyClient(
        proxy_url=args.proxy_url,
        auth_token=args.auth_token,
        timeout=timeout or 600,
    )

    # ── gate ────────────────────────────────────────────────────────────
    if args.command == "gate":
        params = {}
        for p in args.param:
            if "=" not in p:
                print(f"ERROR: --param must be key=value, got: {p}", file=sys.stderr)
                sys.exit(1)
            key, val = p.split("=", 1)
            params[key] = val

        try:
            result = client.gate(args.service, args.action, params, args.details, async_request=args.async_request)
        except AuthProxyError as e:
            print(f"ERROR: {e}", file=sys.stderr)
            sys.exit(1)

        print(json.dumps(result, indent=2, ensure_ascii=False))
        sys.exit(0 if result.get("success") else 1)

    # ── pull (low-level binary download) ────────────────────────────────
    elif args.command == "pull":
        params = {}
        for p in args.param:
            if "=" not in p:
                print(f"ERROR: --param must be key=value, got: {p}", file=sys.stderr)
                sys.exit(1)
            key, val = p.split("=", 1)
            params[key] = val

        try:
            data = client._gate_pull(args.service, args.action, params, args.details)
        except AuthProxyError as e:
            print(f"ERROR: {e}", file=sys.stderr)
            sys.exit(1)

        if args.output:
            with open(args.output, "wb") as f:
                f.write(data)
            print(f"Downloaded {len(data)} bytes to {args.output}")
        else:
            sys.stdout.buffer.write(data)

        sys.exit(0)

    # ── fetch-bundle ────────────────────────────────────────────────────
    elif args.command == "fetch-bundle":
        client.timeout = timeout or 600
        result = client.git_fetch_bundle(
            repo=args.repo,
            target_dir=args.target_dir,
            branch=args.branch,
            details=args.details,
        )
        print(json.dumps(result, indent=2, ensure_ascii=False))
        sys.exit(0 if result.get("success") else 1)

    # ── push-bundle ─────────────────────────────────────────────────────
    elif args.command == "push-bundle":
        client.timeout = timeout or 600
        result = client.git_push_bundle(
            repo=args.repo,
            workdir=args.workdir,
            branch=args.branch,
            details=args.details,
            async_request=args.async_request,
        )
        print(json.dumps(result, indent=2, ensure_ascii=False))
        sys.exit(0 if result.get("success") else 1)

    # ── git-clear-cache ────────────────────────────────────────────────
    elif args.command == "git-clear-cache":
        client.timeout = timeout or 600
        result = client.git_clear_cache(
            details=args.details or "Clear cached bare repos from the auth gateway",
            async_request=args.async_request,
        )
        print(json.dumps(result, indent=2, ensure_ascii=False))
        sys.exit(0 if result.get("success") else 1)

    # ── sudo-run ───────────────────────────────────────────────────────
    elif args.command == "sudo-run":
        client.timeout = timeout or 600
        result = client.sudo_run(
            command=args.sudo_command,
            details=args.details,
            async_request=args.async_request,
        )
        print(json.dumps(result, indent=2, ensure_ascii=False))
        sys.exit(0 if result.get("success") else 1)

    # ── github-list-repos ──────────────────────────────────────────────
    elif args.command == "github-list-repos":
        result = client.github_list_repos(
            filter=args.filter,
            per_page=args.per_page,
            page=args.page,
        )
        if "repos" in result and result["repos"]:
            print(f"Found {result['count']} repo(s):\n")
            for r in result["repos"]:
                vis = "🔒" if r["private"] else "🌐"
                desc = f" — {r['description']}" if r.get("description") else ""
                print(f"  {vis} {r['name']}{desc}")
            print()
            print(json.dumps(result, indent=2, ensure_ascii=False))
        else:
            print(json.dumps(result, indent=2, ensure_ascii=False))
        sys.exit(0 if result.get("success") else 1)

    # ── github-create-repo ─────────────────────────────────────────────
    elif args.command == "github-create-repo":
        result = client.github_create_repo(
            name=args.name,
            private=not args.public,
            description=args.description,
            auto_init=args.auto_init,
            details=args.details or f"Create repo: {args.name}",
            async_request=args.async_request,
        )
        print(json.dumps(result, indent=2, ensure_ascii=False))
        sys.exit(0 if result.get("success") else 1)

    # ── github-create-pr ───────────────────────────────────────────────
    elif args.command == "github-create-pr":
        result = client.github_create_pr(
            owner=args.owner,
            repo=args.repo,
            title=args.title,
            head=args.head,
            base=args.base,
            body=args.body,
            details=args.details or f"PR: {args.title}",
            async_request=args.async_request,
        )
        print(json.dumps(result, indent=2, ensure_ascii=False))
        sys.exit(0 if result.get("success") else 1)

    elif args.command.startswith("proxmox-"):
        operation = args.command.removeprefix("proxmox-")
        try:
            if operation == "templates":
                result = client.proxmox_templates()
            elif operation == "resources":
                result = client.proxmox_resources()
            elif operation == "info":
                result = client.proxmox_info(args.vmid)
            elif operation == "create":
                result = client.proxmox_create(args.vmid, args.template, args.hostname,
                    cores=args.cores, memory=args.memory, disk=args.disk, swap=args.swap,
                    details=args.details, async_request=args.async_request)
            elif operation == "start":
                result = client.proxmox_start(args.vmid, details=args.details, async_request=args.async_request)
            else:
                argv = args.argv[1:] if args.argv[:1] == ["--"] else args.argv
                if not argv:
                    parser.error("proxmox-exec requires a command after --")
                result = client.proxmox_exec(args.vmid, argv, details=args.details, async_request=args.async_request)
        except AuthProxyError as exc:
            print(f"ERROR: {exc}", file=sys.stderr)
            sys.exit(1)
        print(json.dumps(result, indent=2, ensure_ascii=False))
        sys.exit(0 if result.get("success") else 1)

    # ── request queue ───────────────────────────────────────────────────
    elif args.command == "request-status":
        result = client.request_status(args.request_id)
        print(json.dumps(result, indent=2, ensure_ascii=False))
        sys.exit(0 if result.get("success") else 1)

    elif args.command == "requests-list":
        result = client.request_list(status=args.status, limit=args.limit)
        print(json.dumps(result, indent=2, ensure_ascii=False))
        sys.exit(0 if result.get("success") else 1)

    elif args.command == "request-cancel":
        result = client.request_cancel(args.request_id)
        print(json.dumps(result, indent=2, ensure_ascii=False))
        sys.exit(0 if result.get("success") else 1)

    elif args.command == "requests-expire-stale":
        result = client.requests_expire_stale()
        print(json.dumps(result, indent=2, ensure_ascii=False))
        sys.exit(0 if result.get("success") else 1)

    # ── health ──────────────────────────────────────────────────────────
    elif args.command == "health":
        result = client.health()
        print(json.dumps(result, indent=2))
        sys.exit(0 if result.get("status") == "ok" else 1)


if __name__ == "__main__":
    cli()
