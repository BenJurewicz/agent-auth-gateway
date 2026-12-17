"""Proxmox client transport/CLI checks without network or SSH."""
import importlib.util
import io
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

spec = importlib.util.spec_from_file_location("proxmox_client_test_module", Path(__file__).with_name("auth-proxy-client.py"))
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)


class ProxmoxClientTests(unittest.TestCase):
    def cli(self, args):
        with patch.object(sys, "argv", ["client"] + args), patch.object(module.AuthProxyClient, "_gate", return_value={"success": True}) as gate:
            with patch("sys.stdout", new_callable=io.StringIO), self.assertRaises(SystemExit) as result:
                module.cli()
            self.assertEqual(result.exception.code, 0)
            return gate.call_args

    def test_create_cli_sends_typed_resource_parameters(self):
        call = self.cli(["proxmox-create", "--vmid", "120", "--template", "local:vztmpl/debian.tar.zst",
                         "--hostname", "web", "--cpus", "2", "--ram", "2048", "--disk", "16", "--async"])
        self.assertEqual(call.args[:2], ("proxmox", "create"))
        self.assertEqual(call.args[2], {"vmid": 120, "template": "local:vztmpl/debian.tar.zst",
                                      "hostname": "web", "cores": 2, "memory": 2048, "disk": 16, "swap": 0})
        self.assertTrue(call.kwargs["async_request"])

    def test_exec_preserves_argument_boundaries_and_does_not_run_shell(self):
        call = self.cli(["proxmox-exec", "--vmid", "120", "--details", "deploy", "--", "printf", "%s", "$(reboot); untouched"])
        self.assertEqual(call.args[:3], ("proxmox", "exec", {"vmid": 120, "argv": ["printf", "%s", "$(reboot); untouched"]}))
        self.assertEqual(call.args[3], "deploy")

    def test_readonly_commands_and_start(self):
        for operation in ["templates", "resources", "info", "start"]:
            arguments = ["proxmox-" + operation]
            if operation in {"info", "start"}:
                arguments += ["--vmid", "120"]
            call = self.cli(arguments)
            self.assertEqual(call.args[:2], ("proxmox", operation))
            self.assertEqual(call.args[2], {"vmid": 120} if operation in {"info", "start"} else {})

    def test_invalid_resource_type_rejected_before_network(self):
        with patch.object(sys, "argv", ["client", "proxmox-create", "--vmid", "bad"]), patch.object(module.AuthProxyClient, "_gate") as gate:
            with patch("sys.stderr", new_callable=io.StringIO), self.assertRaises(SystemExit) as result:
                module.cli()
            self.assertEqual(result.exception.code, 2)
            gate.assert_not_called()

    def test_empty_exec_rejected_before_network(self):
        with patch.object(sys, "argv", ["client", "proxmox-exec", "--vmid", "120", "--"]), patch.object(module.AuthProxyClient, "_gate") as gate:
            with patch("sys.stderr", new_callable=io.StringIO), self.assertRaises(SystemExit) as result:
                module.cli()
            self.assertEqual(result.exception.code, 2)
            gate.assert_not_called()

    def test_library_defaults_private_credentials_stay_on_gateway(self):
        client = module.AuthProxyClient()
        with patch.object(client, "_gate", return_value={"success": True}) as gate:
            client.proxmox_create(120, "local:vztmpl/debian.tar.zst", "web")
        self.assertEqual(gate.call_args.args[2]["memory"], 512)
        self.assertFalse(any("key" in field or "password" in field for field in gate.call_args.args[2]))


if __name__ == "__main__":
    unittest.main()
