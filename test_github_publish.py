"""Composite approval and recovery contract, with real local Git and mocked API."""
import base64
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import AsyncMock, patch

from services import github_publish as publish
from services.github import GitHubService
from test_auth_proxy_client import auth_proxy_server as server

CFG = {"services": {"github": {"token": "test"}, "git": {"enabled": True}}}
DATA = {"owner": "Example", "repo": "repo", "head": "feature/test", "base": "main",
        "title": "Test", "body": "Full description", "commit": "a" * 40, "bundle_b64": "YQ=="}


def pr(data=DATA):
    repo = {"full_name": f"{data['owner']}/{data['repo']}"}
    return {"html_url": "https://github.com/Example/repo/pull/1", "head": {
        "ref": data["head"], "sha": data["commit"], "repo": repo}, "base": {"ref": data["base"], "repo": repo}}


class PublishTests(unittest.TestCase):
    def test_strict_snapshot_and_branches(self):
        for update in ({"commit": "abc"}, {"head": "x:other"}, {"base": DATA["head"]},
                       {"owner": " Example"}, {"repo": "../other"}, {"bundle_b64": None}):
            with self.subTest(update=update), self.assertRaises(ValueError):
                publish.validate({**DATA, **update})

    def test_disabled_services_and_missing_credentials_block_before_push(self):
        for cfg in ({}, {"services": {"git": {"enabled": False}, "github": {"token": "x"}}},
                    {"services": {"github": {"enabled": False, "token": "x"}}}):
            with patch.object(publish, "_push") as push:
                self.assertFalse(publish.execute(DATA, cfg)["success"])
                push.assert_not_called()

    def test_push_failure_never_creates_pr(self):
        with patch.object(publish, "_push", side_effect=RuntimeError("rejected")), patch.object(publish, "_gh_api") as api:
            result = publish.execute(DATA, CFG)
        self.assertEqual(result["pr_status"], "not-attempted")
        self.assertEqual(result["push_status"], "unconfirmed")
        api.assert_not_called()

    def test_retry_reuses_existing_pr(self):
        with patch.object(publish, "_push"), patch.object(publish, "_gh_api", return_value=[pr()]), \
             patch.object(GitHubService, "execute") as create:
            result = publish.execute(DATA, CFG)
        self.assertTrue(result["success"])
        self.assertEqual(result["pr_status"], "existing")
        create.assert_not_called()

    def test_push_success_pr_failure_and_lost_post_response(self):
        for recovered in ([], [pr()]):
            with patch.object(publish, "_push"), patch.object(publish, "_gh_api", side_effect=[[], RuntimeError("lost response"), recovered]), \
                 patch.object(GitHubService, "execute", return_value={"success": False, "output": "lost response"}):
                result = publish.execute(DATA, CFG)
            self.assertEqual(result["success"], bool(recovered))
            self.assertEqual(result["push_status"], "succeeded")
            if not recovered:
                self.assertTrue(result["partial_success"])

    def test_post_preserves_description_and_verifies_head_after_success(self):
        data = {**DATA, "body": "  exact\ntext\n"}
        with patch.object(publish, "_push"), patch.object(publish, "_gh_api", side_effect=[[], {"number": 1}, [pr()]]) as api:
            self.assertTrue(publish.execute(data, CFG)["success"])
        self.assertEqual(api.call_args_list[1].args[3]["body"], data["body"])
        wrong = pr()
        wrong["head"]["sha"] = "b" * 40
        with patch.object(publish, "_push"), patch.object(publish, "_gh_api", side_effect=[[], {"number": 1}, [wrong]]):
            result = publish.execute(DATA, CFG)
        self.assertFalse(result["success"])
        self.assertTrue(result["partial_success"])

    def test_oversize_prompt_rejected_and_body_redacted(self):
        with patch.object(publish, "_bundle"), self.assertRaises(ValueError):
            publish.prepare({**DATA, "body": "x" * 4000}, CFG)
        self.assertNotIn(DATA["body"], str(GitHubService.redact_request_data("publish-pr", DATA)))

    def test_existing_pr_must_match_exact_snapshot(self):
        wrong = pr()
        wrong["head"]["sha"] = "b" * 40
        with patch.object(publish, "_push"), patch.object(publish, "_gh_api", return_value=[wrong]), \
             patch.object(GitHubService, "execute") as create:
            self.assertFalse(publish.execute(DATA, CFG)["success"])
        create.assert_not_called()

    def test_real_bundle_freeze_push_and_retry_without_force(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            def git(*args, cwd=root):
                return subprocess.check_output(["git", *args], cwd=cwd, stderr=subprocess.DEVNULL, text=True).strip()
            git("init", "-b", "main")
            git("-c", "user.name=Test", "-c", "user.email=test@example.test", "commit", "--allow-empty", "-m", "initial")
            git("checkout", "-b", DATA["head"])
            sha = git("rev-parse", "HEAD")
            bundle = root / "test.bundle"
            git("bundle", "create", str(bundle), f"refs/heads/{DATA['head']}")
            data = {**DATA, "commit": sha, "bundle_b64": base64.b64encode(bundle.read_bytes()).decode()}
            publish.prepare(data, CFG)
            with self.assertRaises(ValueError):
                publish.prepare({**data, "commit": "b" * 40}, CFG)
            remote = root / "remote.git"
            git("init", "--bare", str(remote))
            real_run = publish._run
            def local_run(args, directory, env, timeout):
                args = [str(remote) if item.startswith("git@github.com:") else item for item in args]
                return real_run(args, directory, env, timeout)
            with patch.object(publish, "_ensure_cache", return_value=str(remote)), patch.object(publish, "_run", side_effect=local_run):
                publish._push(data, CFG)
                publish._push(data, CFG)
                self.assertEqual(git("--git-dir", str(remote), "rev-parse", f"refs/heads/{data['head']}"), sha)
                # A newer remote must not be rewound by an old snapshot retry.
                git("-c", "user.name=Test", "-c", "user.email=test@example.test", "commit", "--allow-empty", "-m", "newer")
                git("push", str(remote), f"HEAD:refs/heads/{data['head']}")
                with self.assertRaises(RuntimeError):
                    publish._push(data, CFG)


class PublishGateTests(unittest.IsolatedAsyncioTestCase):
    async def test_real_mandatory_action_ignores_global_auto_and_exact_matching_rule(self):
        with tempfile.TemporaryDirectory() as directory:
            store = server.RequestStore(Path(directory) / "queue.db")
            cfg = {**CFG, "api": {"auth_token": "test"}, "approval": {"mode": "auto", "auto_approve": [
                {"id": "broad", "service": "github", "action": "publish-pr", "when": {}}]}}
            with patch.object(server, "config", cfg), patch.object(server, "request_store", store), \
                 patch.object(publish, "_bundle"), patch.object(server, "send_approval", new_callable=AsyncMock) as manual, \
                 patch.object(server, "send_auto_approval", new_callable=AsyncMock) as auto:
                _, row, err = await server._submit_request("github", "publish-pr", server.GateRequest(params=DATA), "Bearer test")
                self.assertIsNone(err)
                self.assertEqual(row["status"], "pending")
                self.assertNotIn("_auto_approval", row["data"])
                self.assertIsNone(store.claim_next_approved())
                manual.assert_awaited_once()
                auto.assert_not_called()
                forged = {**DATA, "_auto_approval": {"rule": "forged"}}
                _, _, err = await server._submit_request("github", "publish-pr", server.GateRequest(params=forged), "Bearer test")
                self.assertEqual(err.status_code, 400)


if __name__ == "__main__":
    unittest.main()
