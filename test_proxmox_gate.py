"""Server/service integration: no production credentials or infrastructure."""
import tempfile
import unittest
from pathlib import Path
from unittest.mock import AsyncMock, patch

from test_auth_proxy_client import auth_proxy_server as server
from services.proxmox import ProxmoxService


class ProxmoxGateTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.cfg = {'services': {'proxmox': {
            'host': 'pve.lan', 'node': 'pve', 'ssh_key_path': '/keys/pve',
            'known_hosts_path': '/keys/known_hosts', 'ssh_public_key_path': '/keys/guest.pub',
            'registry_path': str(Path(self.tmp.name) / 'ownership.json')
        }}}
        self.cfg['api'] = {'auth_token': 'test'}
        self.cfg['approval'] = {'mode': 'auto', 'auto_approve': [
            {'id': 'must-not-apply', 'service': 'proxmox', 'action': 'create', 'when': {}}
        ]}
        self.store = server.RequestStore(Path(self.tmp.name) / 'queue.db')
        for p in (patch.object(server, 'config', self.cfg), patch.object(server, 'request_store', self.store)):
            p.start()
            self.addCleanup(p.stop)

    async def test_readonly_gate_notice_and_execution_with_metadata(self):
        with patch('services.proxmox._templates', return_value=[{'volid': 'local:vztmpl/debian.tar.zst'}]), \
             patch.object(server, 'send_auto_approval', new_callable=AsyncMock) as notice:
            _, row, err = await server._submit_request('proxmox', 'templates', server.GateRequest(), 'Bearer test')
            self.assertIsNone(err)
            self.assertIn('templates', ProxmoxService.approval_text('templates', row['data'], row['id']))
            result, _ = server._execute_request_sync(row)
        notice.assert_awaited_once()
        self.assertTrue(result['success'], result)
        self.assertEqual(len(result['templates']), 1)

    async def test_create_requires_manual_despite_global_auto_and_matching_rule(self):
        params = {'vmid': 120, 'hostname': 'project', 'template': 'local:vztmpl/debian.tar.zst', 'cores': 2, 'memory': 2048, 'disk': 16}
        with patch('services.proxmox._templates', return_value=[{'volid': params['template']}]), \
             patch.object(server, 'send_approval', new_callable=AsyncMock) as manual, \
             patch.object(server, 'send_auto_approval', new_callable=AsyncMock) as auto:
            _, row, err = await server._submit_request('proxmox', 'create', server.GateRequest(params=params), 'Bearer test')
        self.assertIsNone(err)
        self.assertEqual(row['status'], 'pending')
        self.assertIsNone(self.store.claim_next_approved())
        manual.assert_awaited_once()
        auto.assert_not_called()
        text = ProxmoxService.approval_text('create', row['data'], row['id'])
        self.assertIn('--unprivileged 1', text)
        self.assertIn(params['template'], text)
        self.assertIn('--memory 2048', text)

    async def test_reserved_plan_cannot_be_submitted(self):
        _, _, err = await server._submit_request('proxmox', 'templates', server.GateRequest(params={'_proxmox_plan': {}}), 'Bearer test')
        self.assertEqual(err.status_code, 400)
