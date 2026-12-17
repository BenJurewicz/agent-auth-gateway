"""Client snapshot and CLI coverage for one-approval branch publishing."""
import base64
import importlib.util
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

SPEC = importlib.util.spec_from_file_location("publish_client", Path(__file__).with_name("auth-proxy-client.py"))
client_module = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(client_module)


def git(directory, *args):
    return subprocess.run(["git", *args], cwd=directory, check=True,
                          capture_output=True, text=True).stdout.strip()


class PublishClientTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.repo = Path(self.tmp.name)
        git(self.repo, "init", "-b", "main")
        git(self.repo, "config", "user.name", "Test")
        git(self.repo, "config", "user.email", "test@example.com")
        (self.repo / "file").write_text("initial")
        git(self.repo, "add", "file")
        git(self.repo, "commit", "-m", "initial")
        git(self.repo, "branch", "feature/publish")
        self.client = client_module.AuthProxyClient()
        self.gate = mock.patch.object(self.client, "_gate", return_value={"success": True}).start()
        self.addCleanup(mock.patch.stopall)

    def publish(self, **kwargs):
        return self.client.github_publish_pr("owner", "repo", "Title", "feature/publish",
                                             str(self.repo), **kwargs)

    def test_exact_snapshot_and_one_composite_request(self):
        result = self.publish(base="develop", body="Body\nwith `literal` $()", details="Context", async_request=True)
        self.assertTrue(result["success"])
        self.gate.assert_called_once()
        args, kwargs = self.gate.call_args
        self.assertEqual(args[:2], ("github", "publish-pr"))
        params = args[2]
        expected = git(self.repo, "rev-parse", "feature/publish")
        self.assertEqual(params["commit"], expected)
        self.assertEqual(params["body"], "Body\nwith `literal` $()")
        self.assertEqual(params["base"], "develop")
        self.assertEqual(args[3], "Context")
        self.assertTrue(kwargs["async_request"])
        bundle = self.repo / "snapshot.bundle"
        bundle.write_bytes(base64.b64decode(params["bundle_b64"]))
        self.assertEqual(git(self.repo, "bundle", "list-heads", str(bundle)),
                         f"{expected} refs/heads/feature/publish")
        self.assertNotIn("refs/heads/main", git(self.repo, "bundle", "list-heads", str(bundle)))

    def test_already_pushed_branch_still_requests_pr(self):
        sha = git(self.repo, "rev-parse", "feature/publish")
        git(self.repo, "update-ref", "refs/remotes/origin/feature/publish", sha)
        self.assertTrue(self.publish()["success"])
        self.gate.assert_called_once()

    def test_linked_worktree(self):
        linked = self.repo / "linked"
        git(self.repo, "worktree", "add", str(linked), "feature/publish")
        result = self.client.github_publish_pr("owner", "repo", "Title", "feature/publish", str(linked))
        self.assertTrue(result["success"])
        self.gate.assert_called_once()

    def test_invalid_or_missing_branch_does_not_send_request(self):
        for branch in ["missing", "bad branch", "../main", ""]:
            with self.subTest(branch=branch):
                result = self.client.github_publish_pr("owner", "repo", "Title", branch, str(self.repo))
                self.assertFalse(result["success"])
        self.gate.assert_not_called()

    def test_branch_move_during_bundle_creation_fails_closed(self):
        real_run = client_module.subprocess.run
        def move_branch(command, **kwargs):
            if command[:3] == ["git", "bundle", "create"]:
                git(self.repo, "commit", "--allow-empty", "-m", "concurrent")
                git(self.repo, "update-ref", "refs/heads/feature/publish", "HEAD")
            return real_run(command, **kwargs)
        # Helpers use the same subprocess module, so only intercept bundle create.
        with mock.patch.object(client_module.subprocess, "run", side_effect=move_branch):
            result = self.publish()
        self.assertFalse(result["success"])
        self.assertIn("Branch changed", result["output"])
        self.gate.assert_not_called()

    def test_cli_body_file_preserves_literal_multiline_content(self):
        body = self.repo / "body.md"
        content = "First line\n\n`$(not executed)` and Unicode: →\n"
        body.write_text(content, encoding="utf-8")
        argv = ["client", "github-publish-pr", "--owner", "owner", "--repo", "repo",
                "--title", "Title", "--head", "feature/publish", "--workdir", str(self.repo),
                "--body-file", str(body), "--async"]
        with mock.patch.object(sys, "argv", argv), mock.patch.object(
            client_module.AuthProxyClient, "github_publish_pr", return_value={"success": True}
        ) as publish, mock.patch("builtins.print"), self.assertRaises(SystemExit) as exited:
            client_module.cli()
        self.assertEqual(exited.exception.code, 0)
        self.assertEqual(publish.call_args.kwargs["body"], content)
        self.assertTrue(publish.call_args.kwargs["async_request"])

    def test_cli_unreadable_body_file_does_not_submit(self):
        argv = ["client", "github-publish-pr", "--owner", "owner", "--repo", "repo",
                "--title", "Title", "--head", "feature/publish", "--workdir", str(self.repo),
                "--body-file", str(self.repo / "missing.md")]
        with mock.patch.object(sys, "argv", argv), mock.patch.object(
            client_module.AuthProxyClient, "github_publish_pr"
        ) as publish, mock.patch("sys.stderr"), self.assertRaises(SystemExit) as exited:
            client_module.cli()
        self.assertEqual(exited.exception.code, 2)
        publish.assert_not_called()


if __name__ == "__main__":
    unittest.main()
