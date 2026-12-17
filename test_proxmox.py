"""Offline checks of the Proxmox approval and ownership boundary."""
import copy
import json
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from services.proxmox import ProxmoxService as Service, _registry, _ssh_args


class ProxmoxTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.svc = {"host": "pve.lan", "node": "pve", "ssh_key_path": "/keys/pve",
                    "known_hosts_path": "/keys/known_hosts", "ssh_public_key_path": "/keys/guest.pub",
                    "registry_path": str(Path(self.tmp.name) / "ownership.json"),
                    "containers": {"120": {"host": "ct120.lan", "user": "root", "ssh_key_path": "/keys/guest",
                                            "known_hosts_path": "/keys/guest_hosts"}}}
        self.config = {"services": {"proxmox": self.svc}}
        self.data = {"vmid": 120, "hostname": "web", "template": "local:vztmpl/debian-12.tar.zst"}
        self.templates = patch("services.proxmox._templates", return_value=[{"volid": self.data["template"]}])
        self.templates.start()
        self.addCleanup(self.templates.stop)

    def prepared(self):
        return Service.prepare_request("create", self.data, self.config)

    def owned(self):
        with _registry(self.svc) as state:
            state["120"] = {"state": "created", "marker": "auth-gateway:123"}

    def test_manual_gate_for_all_mutations(self):
        for action in ["create", "start", "exec"]:
            self.assertTrue(Service.must_require_approval(action))
        self.assertFalse(Service.requires_approval("templates"))

    def test_readonly_actions_have_meaningful_notification_context(self):
        for action in ["templates", "resources", "info"]:
            data = {"vmid": 120} if action == "info" else {}
            text = Service.approval_text(action, data | {"_proxmox_plan": None, "_auto_approval": {"reason": "read-only"}}, "request-123")
            self.assertIn(action, text)
            self.assertIn("read-only", text)
            self.assertNotIn("manual approval required", text)
            self.assertIn("no containers or templates are changed", text)
            if action == "info":
                self.assertIn("120", text)

    def test_mutation_notification_still_requires_frozen_plan(self):
        for action in ["create", "start", "exec"]:
            with self.assertRaisesRegex(ValueError, "prepared execution plan"):
                Service.approval_text(action, {"vmid": 120}, "request-123")

    def test_client_cannot_inject_plan_or_privileged_arguments(self):
        for extra in [{"_proxmox_plan": {}}, {"unprivileged": False}, {"host": "evil"}, {"start": True}]:
            with self.assertRaises(ValueError):
                Service.prepare_request("create", self.data | extra, self.config)

    def test_strict_types_and_no_template_paths(self):
        for extra in [{"vmid": True}, {"cores": "2"}, {"disk": -1}, {"hostname": "x;reboot"},
                      {"template": "/tmp/template.tar.gz"}, {"template": "local:vztmpl/../../evil.tar.gz"}]:
            with self.assertRaises(ValueError):
                Service.prepare_request("create", self.data | extra, self.config)

    def test_downloaded_template_required_before_approval_and_at_execution(self):
        with patch("services.proxmox._templates", return_value=[]):
            with self.assertRaisesRegex(ValueError, "not already downloaded"):
                self.prepared()
        data = self.prepared()
        with patch("services.proxmox._templates", return_value=[]), patch("services.proxmox._run") as run:
            self.assertFalse(Service.execute("create", data, self.config)["success"])
            run.assert_not_called()

    def test_exact_frozen_command_and_unprivileged_defaults(self):
        data = self.prepared()
        plan = data["_proxmox_plan"]
        self.assertIn("--unprivileged 1", plan["ssh_argv"][-1])
        self.assertIn("--start 0", plan["ssh_argv"][-1])
        self.assertIn(self.data["template"], Service.approval_text("create", data, "request-123"))
        self.assertIn(plan["ssh_argv"][-1], Service.approval_text("create", data, "request-123"))

    def test_changed_plan_request_or_operator_target_requires_new_approval(self):
        original = self.prepared()
        for change in ["request", "plan", "target"]:
            data, config = copy.deepcopy(original), copy.deepcopy(self.config)
            if change == "request":
                data["cores"] = 4
            elif change == "plan":
                data["_proxmox_plan"]["argv"].append("--privileged")
            else:
                config["services"]["proxmox"]["host"] = "other.lan"
            with patch("services.proxmox._run") as run:
                self.assertFalse(Service.execute("create", data, config)["success"])
                run.assert_not_called()

    def test_creation_records_ownership_and_blocks_replay(self):
        data = self.prepared()
        with patch("services.proxmox._run", return_value="created") as run:
            self.assertTrue(Service.execute("create", data, self.config)["success"])
            self.assertFalse(Service.execute("create", data, self.config)["success"])
            self.assertEqual(run.call_count, 1)
        state = json.loads(Path(self.svc["registry_path"]).read_text())
        self.assertEqual(state["120"]["state"], "created")

    def test_timeout_retains_reservation_and_never_grants_ownership(self):
        data = self.prepared()
        with patch("services.proxmox._run", side_effect=subprocess.TimeoutExpired("ssh", 600)):
            self.assertFalse(Service.execute("create", data, self.config)["success"])
        state = json.loads(Path(self.svc["registry_path"]).read_text())
        self.assertEqual(state["120"]["state"], "reserved")
        with patch("services.proxmox._run") as run:
            with self.assertRaises(ValueError):
                Service.prepare_request("start", {"vmid": 120}, self.config)
            run.assert_not_called()

    def test_existing_container_cannot_be_started_or_accessed(self):
        with patch("services.proxmox._run") as run:
            for action, data in [("start", {"vmid": 120}), ("exec", {"vmid": 120, "argv": ["id"]})]:
                with self.assertRaisesRegex(ValueError, "not successfully created"):
                    Service.prepare_request(action, data, self.config)
            run.assert_not_called()

    def test_percent_encoded_proxmox_description_matches_owned_marker(self):
        self.owned()
        raw = "unprivileged: 1\ndescription: auth-gateway%3A123\n"
        with patch("services.proxmox._run", return_value=raw):
            prepared = Service.prepare_request("start", {"vmid": 120}, self.config)
        self.assertEqual(prepared["_proxmox_plan"]["argv"], ["pct", "start", "120"])
        # Decode once only: a different marker cannot masquerade as the expected
        # marker through a second layer of percent encoding.
        with patch("services.proxmox._run", return_value=raw.replace("%3A", "%253A")):
            with self.assertRaisesRegex(ValueError, "ownership marker"):
                Service.prepare_request("start", {"vmid": 120}, self.config)

    def test_reused_vmid_or_privileged_container_is_rejected(self):
        self.owned()
        for raw in ["unprivileged: 0\ndescription: auth-gateway:123\n",
                    "unprivileged: 1\ndescription: another-container\n"]:
            with patch("services.proxmox._run", return_value=raw):
                with self.assertRaises(ValueError):
                    Service.prepare_request("start", {"vmid": 120}, self.config)

    def test_guest_command_uses_only_pinned_configured_target_and_quoted_argv(self):
        self.owned()
        raw = "unprivileged: 1\ndescription: auth-gateway:123\n"
        data = {"vmid": 120, "argv": ["printf", "%s", "$(reboot); false"]}
        with patch("services.proxmox._run", return_value=raw):
            prepared = Service.prepare_request("exec", data, self.config)
        command = prepared["_proxmox_plan"]["ssh_argv"]
        self.assertEqual(command[-2], "root@ct120.lan")
        self.assertIn("StrictHostKeyChecking=yes", command)
        self.assertEqual(command[-1], "printf %s '$(reboot); false'")
        with patch("services.proxmox._run", side_effect=[raw, "done"]) as run:
            self.assertTrue(Service.execute("exec", prepared, self.config)["success"])
            self.assertEqual(run.call_args.args[0]["host"], "ct120.lan")

    def test_guest_target_change_and_removed_ownership_block_execution(self):
        self.owned()
        raw = "unprivileged: 1\ndescription: auth-gateway:123\n"
        with patch("services.proxmox._run", return_value=raw):
            data = Service.prepare_request("exec", {"vmid": 120, "argv": ["id"]}, self.config)
        with _registry(self.svc) as state:
            state.clear()
        with patch("services.proxmox._run") as run:
            self.assertFalse(Service.execute("exec", data, self.config)["success"])
            run.assert_not_called()

    def test_misleading_control_characters_are_rejected(self):
        for argument in ["hidden\rcommand", "\x1b[2J", "evil\u202ecmd", "`id`"]:
            with self.assertRaises(ValueError):
                Service.validate("exec", {"vmid": 120, "argv": ["echo", argument]})

    def test_oversize_approval_is_rejected_before_queueing(self):
        self.owned()
        raw = "unprivileged: 1\ndescription: auth-gateway:123\n"
        with patch("services.proxmox._run", return_value=raw):
            with self.assertRaisesRegex(ValueError, "Telegram limit"):
                Service.prepare_request("exec", {"vmid": 120, "argv": ["echo", "x" * 2500],
                                                  "details": "x" * 1000}, self.config)

    def test_ssh_configuration_does_not_allow_option_injection(self):
        for field, bad in [("host", "-oProxyCommand=reboot"), ("user", "root;reboot"), ("port", True),
                           ("known_hosts_path", "relative/path")]:
            with self.assertRaises(ValueError):
                _ssh_args(self.svc | {field: bad}, ["true"])


if __name__ == "__main__":
    unittest.main()
