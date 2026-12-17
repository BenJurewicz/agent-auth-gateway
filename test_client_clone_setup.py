"""Real-repository tests for replacing the bundle remote after clone."""
import importlib.util
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

SPEC = importlib.util.spec_from_file_location(
    'clone_setup_client', Path(__file__).with_name('auth-proxy-client.py'))
client_module = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(client_module)


class CloneSetupTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.source = self.root / 'source'
        self.source.mkdir()
        self.git('init', '-b', 'main', cwd=self.source)
        self.git('config', 'user.name', 'Test', cwd=self.source)
        self.git('config', 'user.email', 'test@example.invalid', cwd=self.source)
        (self.source / 'file.txt').write_text('hello\n')
        self.git('add', '.', cwd=self.source)
        self.git('commit', '-m', 'Initial', cwd=self.source)
        self.bundle = self.root / 'repo.bundle'
        self.git('bundle', 'create', str(self.bundle), '--all', cwd=self.source)
        bundle_bytes = self.bundle.read_bytes()

        class LocalBundleClient(client_module.AuthProxyClient):
            def _gate_pull(self, *args, **kwargs):
                return bundle_bytes

        self.client = LocalBundleClient()
        self.target = self.root / 'target'
        self.remote = 'git@example.invalid:user/repo.git'

    @staticmethod
    def git(*args, cwd):
        return subprocess.run(['git', *args], cwd=cwd, check=True,
                              capture_output=True, text=True).stdout.strip()

    def clone(self):
        return self.client.git_fetch_bundle(self.remote, str(self.target), 'main')

    def test_clone_restores_real_remote_tracking_and_upstream(self):
        result = self.clone()
        self.assertTrue(result['success'], result)
        self.assertEqual(self.git('remote', 'get-url', 'origin', cwd=self.target), self.remote)
        self.assertEqual(self.git('rev-parse', '--abbrev-ref', '@{upstream}', cwd=self.target),
                         'origin/main')
        self.assertEqual(self.git('rev-parse', 'origin/main', cwd=self.target),
                         self.git('rev-parse', 'HEAD', cwd=self.source))

    def test_setup_failures_are_not_reported_as_success(self):
        original_run = subprocess.run
        operations = (
            ['remote', 'remove', 'origin'],
            ['remote', 'add', 'origin', self.remote],
            ['update-ref'], ['branch', '--set-upstream-to=origin/main', 'main'],
        )
        for number, operation in enumerate(operations):
            with self.subTest(operation=operation):
                self.target = self.root / f'failed-{number}'

                def fail_operation(argv, *args, **kwargs):
                    if argv[0] == 'git' and argv[1:1 + len(operation)] == operation:
                        # Simulate Git returning a real command failure while
                        # every other operation acts on the real local repo.
                        if kwargs.get('check'):
                            raise subprocess.CalledProcessError(128, argv, stderr='setup denied')
                        return subprocess.CompletedProcess(argv, 128, '', 'setup denied')
                    return original_run(argv, *args, **kwargs)

                with patch.object(client_module.subprocess, 'run', side_effect=fail_operation):
                    result = self.clone()
                self.assertFalse(result['success'], result)
                self.assertEqual(result['exit_code'], 128)
                self.assertIn('setup denied', result['output'])


if __name__ == '__main__':
    unittest.main()
