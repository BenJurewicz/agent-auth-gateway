import tempfile
import unittest
from pathlib import Path
from unittest.mock import AsyncMock, patch

from fastapi.testclient import TestClient
from test_auth_proxy_client import auth_proxy_server as server


class NotificationTests(unittest.IsolatedAsyncioTestCase):
    async def test_auto_notice_includes_context_rule_and_reason(self):
        row = {'id': 'request123', 'service': 'github', 'action': 'create-repo',
               'created_at': server._now(), 'data': {'name': 'project', 'private': True, 'details': 'Requested project'}}
        cfg = {'telegram': {'bot_token': 'test-token', 'allowed_user_ids': [7]}}
        with patch.object(server, 'config', cfg), patch.object(server, 'Bot') as bot_type:
            bot = AsyncMock()
            bot_type.return_value.__aenter__.return_value = bot
            await server.send_auto_approval(row, {'rule': 'private-only', 'reason': 'Repository is private'})
        message = bot.send_message.call_args.kwargs
        self.assertEqual(message['chat_id'], 7)
        for text in ('AUTO-APPROVAL', 'github/create-repo', 'private-only', 'Repository is private', 'project', 'request123'):
            self.assertIn(text, message['text'])
        self.assertNotIn('parse_mode', message)

    async def test_auto_notice_no_delivery_is_an_error(self):
        row = {'id': 'request123', 'service': 'github', 'action': 'create-repo',
               'created_at': server._now(), 'data': {'name': 'project'}}
        cfg = {'telegram': {'bot_token': 'test-token', 'allowed_user_ids': [7]}}
        with patch.object(server, 'config', cfg), patch.object(server, 'Bot') as bot_type:
            bot = AsyncMock()
            bot.send_message.side_effect = RuntimeError('unreachable')
            bot_type.return_value.__aenter__.return_value = bot
            with self.assertRaises(RuntimeError):
                await server.send_auto_approval(row, {'rule': 'private-only', 'reason': 'Private'})


class LifecycleTests(unittest.TestCase):
    def test_real_application_startup_and_shutdown_without_credentials(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = server.RequestStore(Path(tmp) / 'queue.db')
            cfg = {'api': {'auth_token': 'test'}, 'telegram': {}, 'approval': {}, 'services': {}}
            with patch.object(server, 'config', cfg), patch.object(server, 'request_store', store):
                with TestClient(server.app) as client:
                    response = client.get('/health')
                    self.assertEqual(response.status_code, 200)
                    self.assertEqual(response.json()['status'], 'ok')
