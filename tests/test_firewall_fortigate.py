"""FortiGate: VDOMs, IPv6 policies, inspection and administrator checks. Synthetic files only."""

from __future__ import annotations

import json
import shutil
import unittest

from tests.support import REPO_ROOT, run_cli_in_process
from tests.test_firewall_edit import EditCase

from secureflow_gate.firewall import load_firewall
from secureflow_gate.firewall.analyzer import analyze_firewall
from secureflow_gate.firewall.edit import EditError, prepare_edit
from secureflow_gate.firewall.model import FirewallError
from secureflow_gate.firewall.simulate import evaluate

FIXTURES = REPO_ROOT / "tests" / "fixtures" / "firewall"
SINGLE, MULTI = FIXTURES / "fortigate.conf", FIXTURES / "fortigate-vdoms.conf"
V6 = {
    "action": "pass", "interface": "port2", "to_interface": "port3", "source": "port2", "destination": "2001:db8:21::10",
    "protocol": "tcp", "port": "8443", "ip_version": "ipv6", "log": True,
}


def findings(model, code=None):
    return [f for _, outcome in analyze_firewall(model) for f in outcome.findings if code in (None, f.rule_id)]


class FortiCase(EditCase):
    vdom = ""

    def request(self, *operations, **extra):
        model = load_firewall(str(self.path), vdom=self.vdom)
        return {
            "schema_version": "secureflow.firewall.edit/v1", "config_sha256": model.config.sha256, "reason": "test",
            "operations": list(operations), **({"vdom": self.vdom} if self.vdom else {}), **extra,
        }

    def text_model(self, *replacements, vdom=""):
        text = self.path.read_text(encoding="utf-8")
        for old, new in replacements:
            self.assertIn(old, text)
            text = text.replace(old, new, 1)
        copy = self.dir / "changed.conf"
        copy.write_bytes(text.encode("utf-8"))
        return load_firewall(str(copy), vdom=vdom)


class VdomTests(FortiCase):
    vdom = "office"

    def setUp(self) -> None:
        super().setUp()
        self.use(MULTI)

    def test_a_vdom_must_be_chosen(self) -> None:
        with self.assertRaisesRegex(FirewallError, r"root, office, plant.*--vdom"):
            load_firewall(str(self.path))
        with self.assertRaisesRegex(FirewallError, "No VDOM"):
            load_firewall(str(self.path), vdom="Office2")
        self.use(SINGLE)
        with self.assertRaisesRegex(FirewallError, "no VDOMs"):
            load_firewall(str(self.path), vdom="root")

    def test_each_vdom_has_its_own_interfaces_and_policies(self) -> None:
        office, plant, root = (load_firewall(str(self.path), vdom=name) for name in ("office", "plant", "root"))
        self.assertEqual(["port1", "port2", "port3"], [i.name for i in office.interfaces])
        self.assertEqual(["port4", "port5"], [i.name for i in plant.interfaces])
        self.assertEqual((2, 1, 0), (len(office.rules), len(plant.rules), len(root.rules)))
        self.assertEqual([], findings(office, "FW-ADMIN-003"))
        self.assertTrue(findings(plant, "FW-ADMIN-003"))
        self.assertTrue(findings(plant, "FW-RULE-001"))
        self.assertEqual("fgt-multi", root.config.hostname)
        self.assertEqual(["10.99.0.50"], office.syslog)

    def test_edits_stay_in_the_vdom(self) -> None:
        rule = {"action": "block", "interface": "port3", "to_interface": "port2", "source": "any", "destination": "any", "protocol": "any", "log": True}
        result = self.edit({"op": "add_rule", "rule": rule, "position": "first"}, {"op": "add_alias", "name": "ADMINS", "type": "host", "values": ["10.20.0.5"]})
        self.assertTrue(result.ok, result.problems)
        self.assertEqual([], self.changed_lines(result)[0])
        self.assertEqual(["3", "1", "2"], [r.id for r in result.after.rules])
        self.assertIn('config vdom\nedit "office"\nconfig firewall policy', result.commands)
        self.assertEqual("office", result.to_dict()["vdom"])
        self.path.write_bytes(result.data)
        self.assertEqual(1, len(load_firewall(str(self.path), vdom="plant").rules))

    def test_a_missing_section_is_created_in_the_right_vdom(self) -> None:
        self.vdom = "plant"
        result = self.edit({"op": "add_alias", "name": "ADMINS", "type": "host", "values": ["10.30.0.5"]})
        self.assertIn("ADMINS", result.after.aliases)
        self.path.write_bytes(result.data)
        self.assertNotIn("ADMINS", load_firewall(str(self.path), vdom="office").aliases)

    def test_global_settings_use_the_global_scope(self) -> None:
        result = self.edit({"op": "set", "setting": "interface.management", "interface": "port2", "value": ["ping", "https", "ssh"]})
        self.assertIn("config global\nconfig system interface", result.commands)
        with self.assertRaisesRegex(EditError, "not an interface|No entry"):
            self.edit({"op": "set", "setting": "interface.management", "interface": "port4", "value": ["ping"]})

    def test_commands_and_workspace(self) -> None:
        run = lambda *args: run_cli_in_process(*args, cwd=self.dir)  # noqa: E731
        (self.dir / "config.xml").unlink()
        name = self.path.name
        self.assertEqual(3, run("audit-firewall", "--config", name).returncode)
        done = run("show-firewall", "--config", name, "--vdom", "office")
        self.assertEqual("office", json.loads(done.stdout)["vdom"])
        done = run("test-firewall", "--config", name, "--vdom", "plant", "--from", "internet", "--to", "10.30.0.9", "--port", "22")
        self.assertIn("pass", done.stdout)
        self.assertEqual(1, run("audit-firewall", "--config", name, "--vdom", "plant", "--report", "r.json").returncode)
        self.assertEqual("plant", json.loads((self.dir / "r.json").read_text(encoding="utf-8"))["device"]["vdom"])
        run("plan-firewall", "--config", name, "--vdom", "plant", "--edits", "e.json")
        self.assertEqual("plant", json.loads((self.dir / "e.json").read_text(encoding="utf-8"))["vdom"])
        self.assertEqual(0, run("edit-firewall", "--config", name, "--edits", "e.json").returncode)
        self.assertEqual(0, run("init").returncode)
        targets = json.loads((self.dir / "secureflow.json").read_text(encoding="utf-8"))["targets"]
        self.assertEqual(["root", "office", "plant"], [t["vdom"] for t in targets])
        done = run("assess", "--json")
        self.assertEqual(1, done.returncode, done.stderr)
        self.assertIn("FW-RULE-001", done.stdout)


class Ipv6Tests(FortiCase):
    vdom = "office"

    def setUp(self) -> None:
        super().setUp()
        self.use(MULTI)

    def ask(self, model, source, target, port):
        return evaluate(model, source, target, "tcp", port).verdict

    def test_objects_with_the_same_name_are_kept_apart(self) -> None:
        model = load_firewall(str(self.path), vdom="office")
        self.assertEqual("pass", self.ask(model, "2001:db8:20::5", "2001:db8:21::9", 443))
        self.assertEqual("block", self.ask(model, "2001:db8:20::5", "2001:db8:99::9", 443))
        self.assertEqual("pass", self.ask(model, "10.20.0.5", "10.21.0.9", 443))

    def test_ipv6_policy(self) -> None:
        result = self.edit({"op": "add_rule", "rule": V6})
        self.assertTrue(result.ok, result.problems)
        self.assertEqual([], self.changed_lines(result)[0])
        for part in ("config firewall address6", "set ip6 2001:db8:21::10/128", "set ip6 2001:db8:20::/64", 'set srcaddr6 "net6-port2"'):
            self.assertIn(part, result.commands)
        self.assertNotIn("set srcaddr ", result.commands)
        self.assertEqual("pass", self.ask(result.after, "2001:db8:20::5", "2001:db8:21::10", 8443))
        self.assertEqual("block", self.ask(result.after, "2001:db8:20::5", "2001:db8:21::11", 8443))
        self.assertEqual("block", self.ask(result.after, "10.20.0.5", "10.21.0.10", 8443))
        rule = result.after.rules[-1]
        self.assertEqual("ipv6", rule.to_dict()["ip_version"])

    def test_both_versions(self) -> None:
        rule = {**V6, "ip_version": "both", "destination": "port3"}
        result = self.edit({"op": "add_rule", "rule": rule})
        self.assertEqual("pass", self.ask(result.after, "2001:db8:20::5", "2001:db8:21::10", 8443))
        self.assertEqual("pass", self.ask(result.after, "10.20.0.5", "10.21.0.10", 8443))
        with self.assertRaisesRegex(EditError, "ip_version"):
            self.edit({"op": "add_rule", "rule": {**rule, "destination": "10.21.0.10"}})

    def test_updates_keep_the_version(self) -> None:
        added = self.edit({"op": "add_rule", "rule": V6})
        self.path.write_bytes(added.data)
        result = self.edit({"op": "update_rule", "id": "3", "set": {"source": "2001:db8:20::5"}})
        self.assertEqual("block", self.ask(result.after, "2001:db8:20::6", "2001:db8:21::10", 8443))
        for change in ({"source": "10.20.0.5"}, {"ip_version": "ipv4"}, {"source": "!2001:db8:20::5"}):
            with self.assertRaises(EditError):
                self.edit({"op": "update_rule", "id": "3", "set": change})

    def test_aliases_belong_to_one_version(self) -> None:
        add = {"op": "add_alias", "name": "V6ADMINS", "type": "host", "values": ["2001:db8:20::5", "2001:db8:20::6"]}
        result = self.edit(add, {"op": "add_rule", "rule": {**V6, "source": "V6ADMINS"}})
        self.assertIn("config firewall addrgrp6", result.commands)
        self.assertEqual("pass", self.ask(result.after, "2001:db8:20::6", "2001:db8:21::10", 8443))
        with self.assertRaisesRegex(EditError, "IPv6"):
            self.edit(add, {"op": "add_rule", "rule": {**V6, "ip_version": "ipv4", "destination": "any", "source": "V6ADMINS"}})
        with self.assertRaisesRegex(EditError, "one IP version"):
            self.edit({**add, "values": ["2001:db8:20::5", "10.20.0.5"]})

    def test_ping(self) -> None:
        rule = {**V6, "protocol": "icmp"}
        rule.pop("port")
        self.assertIn("set protocol ICMP6", self.edit({"op": "add_rule", "rule": rule}).commands)

    def test_old_policy6_section_is_read_and_not_edited(self) -> None:
        self.use(SINGLE)
        self.vdom = ""
        old = (
            'config firewall policy6\n    edit 1\n        set srcintf "wan1"\n        set dstintf "any"\n        set srcaddr "all"\n'
            '        set dstaddr "all"\n        set action accept\n        set schedule "always"\n        set service "ALL"\n    next\nend\n'
        )
        self.path.write_text(self.path.read_text(encoding="utf-8") + old, encoding="utf-8")
        model = load_firewall(str(self.path))
        self.assertEqual("pass", evaluate(model, "2001:db8:f::1", "2001:db8:21::10", "tcp", 22, "wan1").action)
        self.assertTrue(findings(model, "FW-RULE-001"))
        with self.assertRaisesRegex(EditError, "policy6"):
            self.edit({"op": "disable_rule", "id": "ipv6-1"})
        rule = {"action": "block", "interface": "dmz", "to_interface": "wan1", "source": "any", "destination": "any", "protocol": "any"}
        self.assertEqual("4", self.edit({"op": "add_rule", "rule": rule}).operations[0]["id"])


class PolicyOptionTests(FortiCase):
    def setUp(self) -> None:
        super().setUp()
        self.use(SINGLE)

    def test_nat(self) -> None:
        rule = {"action": "pass", "interface": "dmz", "to_interface": "wan1", "source": "dmz", "destination": "any", "protocol": "tcp", "port": "443"}
        self.assertTrue(any("without NAT" in w for w in self.edit({"op": "add_rule", "rule": rule}).warnings))
        result = self.edit({"op": "add_rule", "rule": {**rule, "nat": True}})
        self.assertIn("set nat enable", result.commands)
        self.assertFalse(any("without NAT" in w for w in result.warnings))
        self.assertIn("unset nat", self.edit({"op": "update_rule", "id": "2", "set": {"nat": False}}).commands)
        self.assertIs(True, load_firewall(str(self.path)).rules[-1].to_dict()["nat"])

    def test_intrusion_prevention(self) -> None:
        self.assertEqual(1, len(findings(load_firewall(str(self.path)), "FW-RULE-008")))
        result = self.edit({"op": "update_rule", "id": "1", "set": {"ips_sensor": "protect_http_server"}})
        self.assertIn("FW-RULE-008", [f["rule_id"] for f in result.resolved])
        self.assertIn("set utm-status enable", result.commands)
        with self.assertRaisesRegex(EditError, "ips_sensor"):
            self.edit({"op": "update_rule", "id": "1", "set": {"ips_sensor": "missing"}})

    def test_fields_of_fortigate_are_rejected_elsewhere(self) -> None:
        self.path = self.dir / "config.xml"
        for field, value in (("nat", True), ("ips_sensor", "default")):
            with self.assertRaisesRegex(EditError, "FortiGate"):
                self.edit({"op": "update_rule", "id": "1700000003", "set": {field: value}})

    def test_policy_based_mode_is_unknown(self) -> None:
        model = self.text_model(("config system admin", "config system settings\n    set ngfw-mode policy-based\nend\nconfig system admin"))
        self.assertEqual("unknown", evaluate(model, "internal", "internet", "tcp", 443).verdict)


class AdministratorTests(FortiCase):
    def setUp(self) -> None:
        super().setUp()
        self.use(SINGLE)

    def test_account_protection(self) -> None:
        self.assertEqual(1, len(findings(load_firewall(str(self.path)), "FW-ADMIN-006")))
        secret = "        set password ENC"
        for line in ("set two-factor fortitoken", "set trusthost1 10.1.0.0 255.255.255.0", "set peer-auth enable"):
            self.assertEqual([], findings(self.text_model((secret, "        %s\n%s" % (line, secret))), "FW-ADMIN-006"), line)
        remote = findings(self.text_model((secret, "        set remote-auth enable\n" + secret)), "FW-ADMIN-006")
        self.assertEqual(["UNVERIFIED"], [f.result.value for f in remote])
        self.assertNotIn("SYNTHETICSECRET1", str([f.to_dict() for f in remote]))

    def test_weak_cryptography(self) -> None:
        self.assertEqual([], findings(load_firewall(str(self.path)), "FW-ADMIN-007"))
        for line in ("set strong-crypto disable", "set admin-https-ssl-versions tlsv1-1 tlsv1-2"):
            model = self.text_model(("    set admin-sport 8443", "    %s\n    set admin-sport 8443" % line))
            self.assertEqual(1, len(findings(model, "FW-ADMIN-007")), line)


class GuardTests(FortiCase):
    def test_the_hook_reads_the_vdom_from_the_request(self) -> None:
        from secureflow_gate.firewall.guard import review_tool_call

        shutil.copy(str(MULTI), str(self.dir / "fw.conf"))
        self.path, self.vdom = self.dir / "fw.conf", "plant"
        request = self.request({"op": "disable_rule", "id": "1"})
        (self.dir / "e.json").write_text(json.dumps(request), encoding="utf-8")
        digest = prepare_edit(str(self.path), request).sha256
        verdict = review_tool_call({"tool_name": "Bash", "cwd": str(self.dir), "tool_input": {
            "command": "secureflow edit-firewall --config fw.conf --edits e.json --output n.conf --confirm " + digest}})
        self.assertEqual("ask", verdict.decision, verdict.reason)
        self.assertIn("VDOM plant", verdict.reason)


if __name__ == "__main__":
    unittest.main()
