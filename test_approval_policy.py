import asyncio
import tempfile
import unittest
from pathlib import Path
from unittest.mock import AsyncMock, patch

from approval_policy import matching_rule, validate_rules
from test_auth_proxy_client import auth_proxy_server as server
from services.github import GitHubService
from services.git import GitService


class RuleTests(unittest.TestCase):
    def rule(self, when):
        return {'id': 'example', 'service': 'github', 'action': 'create-repo', 'when': when}

    def test_strict_types_missing_fields_and_all_conditions(self):
        rules = validate_rules([self.rule({'params': {'private': True, 'name': {'glob': 'project-*'}}})])
        self.assertIsNotNone(matching_rule(rules, 'github', 'create-repo', {'private': True, 'name': 'project-x'}, {}))
        for private in (1, 'true', False, None):
            self.assertIsNone(matching_rule(rules, 'github', 'create-repo', {'private': private, 'name': 'project-x'}, {}))
        self.assertIsNone(matching_rule(rules, 'github', 'create-repo', {'private': True}, {}))
        self.assertIsNone(matching_rule(rules, 'git', 'create-repo', {'private': True, 'name': 'project-x'}, {}))

    def test_facts_are_separate_and_numbers_exclude_booleans(self):
        rules = validate_rules([self.rule({'facts': {'repository_private': True}, 'params': {'cores': {'lte': 4}}})])
        self.assertIsNone(matching_rule(rules, 'github', 'create-repo', {'repository_private': True, 'cores': 2}, {}))
        self.assertIsNone(matching_rule(rules, 'github', 'create-repo', {'cores': True}, {'repository_private': True}))
        self.assertIsNotNone(matching_rule(rules, 'github', 'create-repo', {'cores': 2}, {'repository_private': True}))

    def test_huge_integers_are_safe(self):
        rules = validate_rules([self.rule({'params': {'cores': {'gte': 1}}})])
        self.assertIsNotNone(matching_rule(rules, 'github', 'create-repo', {'cores': 10**400}, {}))

    def test_internal_facts_are_not_public(self):
        data = GitHubService.redact_request_data('create-repo', {'_auto_approval': {'rule': 'a', 'reason': 'b', 'facts': {'password': 'secret'}}})
        self.assertNotIn('secret', str(data))

    def test_invalid_rules_fail_closed(self):
        for rules in ({}, [self.rule({'params': {'x': {'eval': 'True'}}})],
                      [self.rule({'params': {'x': {'lte': True}}})],
                      [self.rule({'params': {'_auto_approval': True}})],
                      [dict(self.rule({}), action='*')],
                      [self.rule({}), self.rule({})]):
            with self.subTest(rules=rules), self.assertRaises(ValueError):
                validate_rules(rules)


class GatePolicyTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.store = server.RequestStore(Path(self.tmp.name) / 'queue.db')
        self.cfg = {'api': {'auth_token': 'test'}, 'approval': {'mode': 'telegram', 'auto_approve': [
            {'id': 'private', 'service': 'github', 'action': 'create-repo', 'when': {'params': {'private': True}}}
        ]}, 'services': {}}
        self.patches = [patch.object(server, 'config', self.cfg), patch.object(server, 'request_store', self.store)]
        for p in self.patches:
            p.start()
            self.addCleanup(p.stop)

    async def submit(self, params):
        return await server._submit_request('github', 'create-repo', server.GateRequest(params=params), 'Bearer test')

    async def test_notification_precedes_approval_and_audits_rule(self):
        async def notified(row, decision):
            self.assertEqual(self.store.get(row['id'])['status'], 'pending')
            self.assertIsNone(self.store.claim_next_approved())
        with patch.object(server, 'send_auto_approval', side_effect=notified) as notice:
            _, row, err = await self.submit({'name': 'example', 'private': True})
        self.assertIsNone(err)
        self.assertEqual(row['status'], 'approved')
        self.assertEqual(row['approved_by'], 'policy:private')
        self.assertEqual(row['data']['_auto_approval']['rule'], 'private')
        notice.assert_called_once()

    async def test_no_match_requires_manual_and_notification_failure_blocks(self):
        with patch.object(server, 'send_approval', new_callable=AsyncMock) as manual:
            _, row, err = await self.submit({'name': 'example', 'private': False})
        self.assertIsNone(err)
        self.assertEqual(row['status'], 'pending')
        manual.assert_awaited_once()
        with patch.object(server, 'send_auto_approval', side_effect=RuntimeError('offline')):
            _, _, err = await self.submit({'name': 'example', 'private': True})
        self.assertEqual(err.status_code, 502)
        self.assertIsNone(self.store.claim_next_approved())

    async def test_mandatory_action_overrides_rule_global_and_readonly(self):
        self.cfg['approval']['mode'] = 'auto'
        with patch.object(GitHubService, 'must_require_approval', return_value=True), \
             patch.object(GitHubService, 'requires_approval', return_value=False), \
             patch.object(server, 'send_auto_approval', new_callable=AsyncMock) as notice, \
             patch.object(server, 'send_approval', new_callable=AsyncMock) as manual:
            _, row, err = await self.submit({'name': 'example', 'private': True})
        self.assertIsNone(err)
        self.assertEqual(row['status'], 'pending')
        notice.assert_not_called()
        manual.assert_awaited_once()

    async def test_client_cannot_inject_internal_decision(self):
        _, _, err = await self.submit({'name': 'example', '_auto_approval': {'rule': 'forged'}})
        self.assertEqual(err.status_code, 400)
        self.assertEqual(self.store.count_pending(), 0)

    async def test_legacy_readonly_and_global_auto_also_notify(self):
        with patch.object(server, 'send_auto_approval', new_callable=AsyncMock) as notice:
            _, row, err = await server._submit_request('github', 'list-repos', server.GateRequest(), 'Bearer test')
        self.assertIsNone(err)
        self.assertEqual(row['approved_by'], 'policy:service-read-only')
        notice.assert_awaited_once()
        self.cfg['approval']['mode'] = 'auto'
        with patch.object(server, 'send_auto_approval', new_callable=AsyncMock) as notice:
            _, row, err = await self.submit({'name': 'example', 'private': False})
        self.assertEqual(row['approved_by'], 'policy:global-auto')
        notice.assert_awaited_once()

    async def test_execution_revalidates_auto_facts(self):
        row = self.store.create('git', 'clear-cache', {'_auto_approval': {'rule': 'test', 'facts': {'x': True}}})
        with patch.object(GitService, 'revalidate_auto_approval', side_effect=ValueError('fact changed')), \
             patch.object(GitService, 'execute') as execute:
            result, artifact = server._execute_request_sync(row)
        self.assertFalse(result['success'])
        execute.assert_not_called()

    async def test_bad_fact_provider_falls_back_to_manual(self):
        self.cfg['approval']['auto_approve'][0]['when'] = {'facts': {'private': True}}
        with patch.object(GitHubService, 'policy_context', return_value=None), \
             patch.object(server, 'send_approval', new_callable=AsyncMock) as manual:
            _, row, err = await self.submit({'name': 'example', 'private': True})
        self.assertIsNone(err)
        self.assertEqual(row['status'], 'pending')
        manual.assert_awaited_once()
