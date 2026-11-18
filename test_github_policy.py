"""GitHub policy facts and request validation (no live network calls)."""
import unittest
from unittest.mock import MagicMock, patch
from urllib.error import HTTPError
from io import BytesIO

from services.github import GitHubService, _gh_api

CONFIG = {"services": {"github": {"token": "test-token"}}}
PR = {"owner": "Example", "repo": "private-repo", "title": "Fix", "head": "fix", "base": "main"}


class GitHubPolicyTests(unittest.TestCase):
    def test_create_repo_fact_matches_execution_payload(self):
        for value in (True, False, "true", "false", "yes", "no", "1", "0"):
            with self.subTest(value=value), patch("services.github._gh_api", return_value={"id": 1}) as api:
                data = {"name": "test", "private": value}
                facts = GitHubService.policy_context("create-repo", data, CONFIG)
                GitHubService.execute("create-repo", data, CONFIG)
                self.assertIs(facts["private"], api.call_args.args[3]["private"])
        self.assertEqual(GitHubService.policy_context("create-repo", {"name": "test"}, CONFIG), {"private": True})

    def test_invalid_booleans_rejected(self):
        for value in (None, [], {}, 1, "maybe"):
            with self.subTest(value=value), self.assertRaises(ValueError):
                GitHubService.validate("create-repo", {"name": "test", "private": value})

    def test_repository_metadata_is_authenticated_and_identity_checked(self):
        with patch("services.github._gh_api", return_value={"full_name": "example/PRIVATE-repo", "private": True}) as api:
            facts = GitHubService.policy_context("create-pr", {**PR, "repository_private": False}, CONFIG)
            self.assertEqual(facts, {"repository_private": True})
            self.assertEqual(api.call_args.args[:2], ("GET", "/repos/Example/private-repo"))
            self.assertEqual(api.call_args.args[2]["Authorization"], "Bearer test-token")

    def test_uncertain_metadata_cannot_auto_approve(self):
        for result in (None, [], {}, {"full_name": "other/repo", "private": True},
                       {"full_name": "Example/private-repo", "private": "true"},
                       {"full_name": "Example/private-repo", "private": 1}):
            with self.subTest(result=result), patch("services.github._gh_api", return_value=result):
                self.assertEqual(GitHubService.policy_context("create-pr", PR, CONFIG), {})
        with patch("services.github._gh_api", side_effect=RuntimeError("unreachable")):
            self.assertEqual(GitHubService.policy_context("create-pr", PR, CONFIG), {})
        with patch("services.github._gh_api") as api:
            self.assertEqual(GitHubService.policy_context("create-pr", PR, {}), {})
            api.assert_not_called()

    def test_public_repository_is_not_private(self):
        with patch("services.github._gh_api", return_value={"full_name": "Example/private-repo", "private": False}):
            self.assertEqual(GitHubService.policy_context("create-pr", PR, CONFIG), {"repository_private": False})

    def test_revalidation_refuses_changed_or_unavailable_privacy(self):
        decision = {"facts": {"repository_private": True}}
        for facts in ({}, {"repository_private": False}, {"repository_private": 1}):
            with self.subTest(facts=facts), patch.object(GitHubService, "policy_context", return_value=facts):
                with self.assertRaises(ValueError):
                    GitHubService.revalidate_auto_approval("create-pr", PR, CONFIG, decision)
        with patch.object(GitHubService, "policy_context", return_value={"repository_private": True}):
            GitHubService.revalidate_auto_approval("create-pr", PR, CONFIG, decision)

    def test_path_injection_and_malformed_strings_rejected(self):
        for field in ("owner", "repo"):
            for value in ("../repos", "repo?x=1", "repo#x", "repo/x", ".", "..", None, 3, []):
                with self.subTest(field=field, value=value), self.assertRaises(ValueError):
                    GitHubService.validate("create-pr", {**PR, field: value})
        for field in ("title", "head", "base", "body"):
            with self.subTest(field=field), self.assertRaises(ValueError):
                GitHubService.validate("create-pr", {**PR, field: []})
        for field in ("filter", "per_page", "page"):
            with self.subTest(field=field), self.assertRaises(ValueError):
                GitHubService.validate("list-repos", {field: []})

    def test_success_and_error_responses_are_closed(self):
        response = MagicMock()
        response.__enter__.return_value.read.return_value = b'{"private": true}'
        with patch("services.github.url_request.urlopen", return_value=response):
            self.assertEqual(_gh_api("GET", "/user", {}), {"private": True})
        response.__exit__.assert_called_once()
        body = BytesIO(b'{"message":"denied"}')
        error = HTTPError("https://api.github.com/user", 403, "Forbidden", {}, body)
        with patch("services.github.url_request.urlopen", side_effect=error), self.assertRaises(RuntimeError):
            _gh_api("GET", "/user", {})
        self.assertTrue(body.closed)


if __name__ == "__main__":
    unittest.main()
