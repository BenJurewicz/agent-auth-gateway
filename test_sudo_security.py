"""Regression coverage for sudo command identification and timeout reporting."""
import subprocess
import unittest
from unittest.mock import patch

from services.sudo import SudoService, _remote_command


class SudoSecurityTests(unittest.TestCase):
    def test_supported_options_preserve_argv_and_quoting(self):
        self.assertEqual(
            _remote_command('sudo -n -u root -- printf "%s" "a; b"'),
            "sudo -n -u root -- printf %s 'a; b'",
        )
        self.assertEqual(_remote_command('sudo --user=root --group root id'),
                         'sudo --user=root --group root id')
        for flag in ('-A', '-b', '--askpass', '--background'):
            with self.subTest(flag=flag):
                self.assertEqual(_remote_command(f'sudo {flag} id'), f'sudo {flag} id')

    def test_options_cannot_hide_a_denied_command(self):
        for command in (
            'sudo -b bash echo', 'sudo -A bash echo',
            'sudo --user root bash', 'sudo --user=root bash',
            'sudo -n -u root -- /bin/bash', 'sudo -u root bash',
            'sudo -nuroot bash', 'sudo --unknown-option echo bash',
            'sudo KEY=value bash', 'sudo -- KEY=value bash',
            'sudo sudo bash', 'sudo /usr/bin/sudo bash',
        ):
            with self.subTest(command=command), self.assertRaises(ValueError):
                SudoService.validate('run', {'command': command})

    def test_shell_login_and_editor_modes_rejected(self):
        for mode in ('-s', '-i', '-e', '--shell', '--login', '--edit'):
            with self.subTest(mode=mode), self.assertRaises(ValueError):
                _remote_command(f'sudo {mode} echo hello')

    def test_missing_option_value_or_executable_rejected(self):
        for command in ('sudo -u', 'sudo --user=', 'sudo -n', 'sudo --',
                        'sudo -u root', 'sudo -u "" echo'):
            with self.subTest(command=command), self.assertRaises(ValueError):
                _remote_command(command)

    def test_allowlist_checks_actual_executable(self):
        config = {'services': {'sudo': {'allowed_commands': ['id']}}}
        self.assertEqual(_remote_command('sudo --user root id', config),
                         'sudo --user root id')
        with self.assertRaises(ValueError):
            _remote_command('sudo --user root echo id', config)

    def test_timeout_bytes_decoded_to_json_safe_output(self):
        config = {'services': {'sudo': {
            'host': 'agent.test', 'user': 'agent',
            'ssh_key_path': '/test/key', 'timeout': 5,
        }}}
        timeout = subprocess.TimeoutExpired(['ssh'], 5,
                                            output=b'partial\xff', stderr=b'error')
        with patch('services.sudo.subprocess.run', side_effect=timeout):
            result = SudoService.execute('run', {'command': 'sudo id'}, config)
        self.assertFalse(result['success'])
        self.assertEqual(result['stdout'], 'partial\ufffd')
        self.assertEqual(result['stderr'], 'error')
        self.assertIn('Command timed out after 5s', result['output'])


if __name__ == '__main__':
    unittest.main()
