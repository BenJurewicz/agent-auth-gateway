"""One manually approved, immutable branch snapshot followed by a same-repo PR."""
import base64
import os
import re
import subprocess
import tempfile
from urllib.parse import urlencode

from .git import _ensure_cache, _sanitize_branch, _ssh_env, _timeout
from .github import GitHubService, _api_headers, _gh_api, _md_code, _md_escape, _token


def validate(data):
    GitHubService.validate("create-pr", data)
    for key in ("owner", "repo", "title", "head", "base"):
        if data[key] != data[key].strip():
            raise ValueError(f"'{key}' must not contain surrounding whitespace")
    for key in ("head", "base"):
        _sanitize_branch(data[key])
    if data["head"] == data["base"]:
        raise ValueError("Head and base must differ")
    if not isinstance(data.get("commit"), str) or not re.fullmatch(r"[0-9a-f]{40}|[0-9a-f]{64}", data["commit"]):
        raise ValueError("'commit' must be a full lowercase commit SHA")
    if not isinstance(data.get("bundle_b64"), str) or not data["bundle_b64"]:
        raise ValueError("'bundle_b64' is required")


def _enabled(config):
    for name in ("git", "github"):
        if config.get("services", {}).get(name, {}).get("enabled") is False:
            raise ValueError(f"{name} service disabled")
    if not _token(config):
        raise ValueError("GitHub token not configured")


def _bundle(data, directory):
    path = os.path.join(directory, "snapshot.bundle")
    try:
        raw = base64.b64decode(data["bundle_b64"], validate=True)
    except (ValueError, TypeError) as exc:
        raise ValueError("Invalid bundle encoding") from exc
    with open(path, "wb") as stream:
        stream.write(raw)
    result = subprocess.run(["git", "bundle", "list-heads", path], capture_output=True, text=True, timeout=30)
    expected = f"{data['commit']} refs/heads/{data['head']}"
    if result.returncode or expected not in result.stdout.splitlines():
        raise ValueError("Bundle branch tip does not match the approved commit")
    return path


def prepare(data, config):
    validate(data)
    _enabled(config)
    with tempfile.TemporaryDirectory(prefix="gate-publish-check-") as directory:
        _bundle(data, directory)
    # Preserve the complete description in the prompt rather than truncating it.
    if len(approval_text(data, "x" * 32).encode("utf-16-le")) // 2 > 3800:
        raise ValueError("Publish approval exceeds Telegram limit; shorten title/body/details")
    # No caller-specified remote URL: SSH and API destinations are the same repo.
    return dict(data)


def _run(args, directory, env, timeout):
    result = subprocess.run(["git", *args], cwd=directory, env=env,
                            capture_output=True, text=True, timeout=timeout)
    if result.returncode:
        raise RuntimeError((result.stderr or result.stdout).strip())
    return result.stdout.strip()


def _push(data, config):
    remote = f"git@github.com:{data['owner']}/{data['repo']}.git"
    env, timeout = _ssh_env(config), _timeout(config)
    cache = _ensure_cache(remote, config)
    # Private staging refs avoid altering or accidentally pushing another cached tip.
    with tempfile.TemporaryDirectory(prefix="gate-publish-") as directory:
        bundle = _bundle(data, directory)
        stage = os.path.join(directory, "stage.git")
        _run(["clone", "--bare", "--shared", cache, stage], directory, env, timeout)
        _run(["fetch", bundle, f"+refs/heads/{data['head']}:refs/heads/gate-snapshot"], stage, env, timeout)
        actual = _run(["rev-parse", "refs/heads/gate-snapshot^{commit}"], stage, env, timeout)
        if actual != data["commit"]:
            raise ValueError("Fetched commit differs from approved snapshot")
        ref = f"refs/heads/{data['head']}"
        current = _run(["ls-remote", "--heads", remote, ref], stage, env, timeout)
        if current.split()[:1] != [actual]:
            # Never force: divergence or a newer remote branch must fail safely.
            _run(["push", remote, f"{actual}:{ref}"], stage, env, timeout)
        current = _run(["ls-remote", "--heads", remote, ref], stage, env, timeout)
        if current.split()[:1] != [actual]:
            raise RuntimeError("Remote branch does not match the approved commit")


def _find_pr(data, headers, timeout):
    query = urlencode({"state": "open", "head": f"{data['owner']}:{data['head']}", "base": data["base"], "per_page": 100})
    result = _gh_api("GET", f"/repos/{data['owner']}/{data['repo']}/pulls?{query}", headers, timeout=timeout)
    if not isinstance(result, list):
        raise RuntimeError("Could not reconcile existing pull requests")
    for pr in result:
        head, base = pr.get("head", {}), pr.get("base", {})
        identity = f"{data['owner']}/{data['repo']}".casefold()
        if (head.get("ref") == data["head"] and base.get("ref") == data["base"]
                and head.get("repo", {}).get("full_name", "").casefold() == identity
                and base.get("repo", {}).get("full_name", "").casefold() == identity):
            if head.get("sha") != data["commit"]:
                raise RuntimeError("Existing PR head differs from approved commit; retry after reconciliation")
            if not pr.get("html_url"):
                raise RuntimeError("Existing PR has no URL")
            return pr
    return None


def execute(data, config):
    pushed = False
    try:
        validate(data)
        _enabled(config)  # Revocation while approval was pending must still apply.
        _push(data, config)
        pushed = True
        headers = _api_headers(config)
        timeout = config.get("services", {}).get("github", {}).get("timeout", 30)
        pr = _find_pr(data, headers, timeout)
        if pr:
            return {"success": True, "exit_code": 0, "push_status": "succeeded", "pr_status": "existing",
                    "html_url": pr["html_url"], "output": f"Branch published; existing PR: {pr['html_url']}"}
        post_error = "PR creation could not be verified"
        try:
            _gh_api("POST", f"/repos/{data['owner']}/{data['repo']}/pulls", headers,
                    {"title": data["title"], "head": data["head"], "base": data["base"],
                     "body": data.get("body", "")}, timeout)
        except RuntimeError as exc:
            # POST may have succeeded despite a lost response / concurrent create.
            post_error = str(exc)
        # Reconcile even a successful POST: another actor can move the branch
        # between SSH push and GitHub API creation (no cross-service transaction).
        pr = _find_pr(data, headers, timeout)
        if not pr:
            raise RuntimeError(post_error)
        return {"success": True, "exit_code": 0, "html_url": pr["html_url"],
                "output": f"Branch published; PR: {pr['html_url']}",
                "push_status": "succeeded", "pr_status": "opened-or-reconciled"}
    except Exception as exc:
        return {"success": False, "exit_code": -1, "push_status": "succeeded" if pushed else "unconfirmed",
                "pr_status": "unconfirmed" if pushed else "not-attempted",
                "partial_success": pushed,
                "output": ("Branch pushed; PR incomplete/unconfirmed. " if pushed else "Push incomplete/unconfirmed; PR not attempted. ")
                          + str(exc) + " Retry the same snapshot with a new approval to reconcile; no rollback is attempted."}


def approval_text(data, request_id):
    return "\n".join([
        "🔐 *Auth Proxy — Publish branch and open PR*", _md_code(request_id),
        f"*Repository:* {_md_code(data['owner'] + '/' + data['repo'])}",
        f"*Push branch:* {_md_code(data['head'])}", f"*Exact commit:* {_md_code(data['commit'])}",
        f"*PR base:* {_md_code(data['base'])}", f"*Title:* {_md_escape(data['title'])}",
        f"*Description:*\n{_md_escape(data.get('body', ''))}",
        "Approval covers this push followed by PR creation/reuse. No force push, merge, or deployment.",
        "On partial success the branch remains published; retry requires approval.",
        f"*Details:* {_md_escape(data.get('details', ''))}",
    ])
