import asyncio
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import AsyncMock, patch

from fastapi.testclient import TestClient

from test_auth_proxy_client import auth_proxy_server as server, run_git
from services import git


class MaintenanceTests(unittest.TestCase):
    def test_api_enforces_auth_disabled_services_and_malformed_payload(self):
        with tempfile.TemporaryDirectory() as tmp:
            cfg = {"api": {"auth_token": "test-secret"}, "services": {"git": {"enabled": False}}}
            store = server.RequestStore(Path(tmp) / "queue.db")
            with patch.object(server, "config", cfg), patch.object(server, "request_store", store):
                client = TestClient(server.app)
                self.assertEqual(client.post('/gate/git/clear-cache', json={}).status_code, 401)
                response = client.post('/gate/git/clear-cache', json={}, headers={'Authorization': 'Bearer test-secret'})
                self.assertEqual(response.status_code, 403)
                self.assertEqual(store.count_pending(), 0)
                cfg['services'] = {}
                response = client.post('/gate/github/create-pr', json={'params': {'owner': 7}}, headers={'Authorization': 'Bearer test-secret'})
                self.assertEqual(response.status_code, 400)

    def test_callback_empty_allowlist_denies(self):
        query = AsyncMock()
        query.data = 'ap:test'
        update = AsyncMock()
        update.callback_query = query
        update.effective_user.id = 7
        with patch.object(server, 'config', {'telegram': {'allowed_user_ids': []}}), patch.object(server.request_store, 'approve') as approve:
            asyncio.run(server.handle_tg_callback(update, None))
            approve.assert_not_called()

    def test_late_denial_cannot_override_approved_or_running_request(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = server.RequestStore(Path(tmp) / 'queue.db')
            row = store.create('git', 'clear-cache', {})
            self.assertTrue(store.approve(row['id'], 'first-approver'))
            self.assertFalse(store.deny(row['id'], 'late-denier'))
            self.assertEqual(store.get(row['id'])['status'], 'approved')
            store.claim_next_approved()
            self.assertFalse(store.deny(row['id'], 'late-denier'))
            self.assertEqual(store.get(row['id'])['status'], 'running')

    def test_bare_cache_refreshes_and_unchanged_fetch_still_produces_valid_bundle(self):
        with tempfile.TemporaryDirectory() as tmp:
            source = Path(tmp) / 'source'
            source.mkdir()
            run_git(['init', '-b', 'main'], source)
            run_git(['config', 'user.name', 'Test'], source)
            run_git(['config', 'user.email', 'test@example.invalid'], source)
            (source / 'file').write_text('first')
            run_git(['add', '.'], source)
            run_git(['commit', '-m', 'first'], source)
            with patch.object(git, 'CACHE_BASE', str(Path(tmp) / 'cache')):
                cache = git._ensure_cache(str(source), {})
                (source / 'file').write_text('second')
                run_git(['commit', '-am', 'second'], source)
                git._ensure_cache(str(source), {})
                tip = run_git(['rev-parse', 'main'], source)
                self.assertEqual(run_git(['rev-parse', 'main'], cache), tip)
                with patch.object(git, '_ensure_cache', return_value=cache):
                    result = git.GitService._fetch_bundle({'repo': str(source), 'branch': 'main', 'known_ref': tip}, {}, {}, 10)
                self.assertTrue(result['success'], result)
                artifact = Path(result['_binary_file'])
                try:
                    self.assertEqual(artifact.stat().st_mode & 0o777, 0o600)
                    subprocess.run(['git', 'bundle', 'verify', str(artifact)], cwd=source, check=True, capture_output=True)
                finally:
                    artifact.unlink()
