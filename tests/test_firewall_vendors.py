"""Vendor-neutral firewall model: adapters, evaluation order and packet questions.

All configurations are synthetic. No firewall is contacted.
"""

from __future__ import annotations

import json
import shutil
import tempfile
import unittest
from pathlib import Path

from tests.support import REPO_ROOT, run_cli

from secureflow_gate.firewall import load_firewall
from secureflow_gate.firewall.analyzer import analyze_firewall
from secureflow_gate.firewall.model import ConfigParseError, FirewallError
from secureflow_gate.firewall.simulate import evaluate

FIXTURES = REPO_ROOT / "tests" / "fixtures" / "firewall"
OPNSENSE = FIXTURES / "opnsense-mvc.xml"
FORTIGATE = FIXTURES / "fortigate.conf"
PFSENSE = FIXTURES / "pfsense-secure.xml"

INTERFACES = (
    "<interfaces>"
    "<wan><enable/><if>em0</if><ipaddr>dhcp</ipaddr></wan>"
    "<lan><enable/><if>em1</if><ipaddr>10.0.0.1</ipaddr><subnet>24</subnet></lan>"
    "<opt1><enable/><if>em2</if><descr>DMZ</descr><ipaddr>10.0.10.1</ipaddr><subnet>24</subnet></opt1>"
    "%s</interfaces>"
)


def rule(action="pass", interface="lan", source="<any/>", destination="<any/>", protocol="", extra=""):
    return (
        "<rule><type>%s</type><interface>%s</interface><ipprotocol>inet</ipprotocol>%s"
        "<source>%s</source><destination>%s</destination>%s</rule>"
        % (action, interface, "<protocol>%s</protocol>" % protocol if protocol else "", source, destination, extra)
    )


def tcp(action="pass", interface="lan", destination="<any/>", port="", source="<any/>", extra=""):
    dest = destination + ("<port>%s</port>" % port if port else "")
    return rule(action, interface, source, dest, "tcp", extra)


class ModelCase(unittest.TestCase):
    def load(self, text: str, name: str = "config.xml", vendor: str = "auto"):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / name
            path.write_bytes(text.encode("utf-8"))
            return load_firewall(str(path), vendor)

    def pfsense(self, rules: str = "", rest: str = "", interfaces: str = "", system: str = ""):
        return self.load(
            "<pfsense><version>23.3</version><system><hostname>fw</hostname>%s</system>%s<filter>%s</filter>%s</pfsense>"
            % (system, INTERFACES % interfaces, rules, rest)
        )

    def findings(self, model):
        return [f for _, outcome in analyze_firewall(model) for f in outcome.findings]

    def rule_ids(self, model):
        return {f.rule_id for f in self.findings(model)}


class DetectionTests(ModelCase):
    def test_vendor_is_detected_from_content(self) -> None:
        for path, vendor in ((OPNSENSE, "opnsense"), (FORTIGATE, "fortigate"), (PFSENSE, "pfsense")):
            self.assertEqual(vendor, load_firewall(str(path)).vendor)

    def test_wrong_vendor_is_rejected(self) -> None:
        with self.assertRaises(ConfigParseError):
            load_firewall(str(OPNSENSE), "pfsense")

    def test_unknown_format_is_rejected(self) -> None:
        with self.assertRaisesRegex(FirewallError, "Could not recognize"):
            self.load("hostname router1\n", "router.txt")

    def test_doctype_is_rejected_for_opnsense(self) -> None:
        with self.assertRaisesRegex(ConfigParseError, "DOCTYPE"):
            self.load('<!DOCTYPE a [<!ENTITY b "c">]><opnsense/>', vendor="opnsense")

    def test_truncated_fortigate_config_is_rejected(self) -> None:
        with self.assertRaisesRegex(ConfigParseError, "never closed"):
            self.load("#config-version=FGT\nconfig firewall policy\n    edit 1\n", "x.conf")


class OpnsenseTests(ModelCase):
    def setUp(self) -> None:
        self.model = load_firewall(str(OPNSENSE))

    def test_rules_are_read_in_sequence_order(self) -> None:
        self.assertEqual(
            ["Published web", "Isolate DMZ", "DMZ to Internet", "LAN to any"],
            [r.description for r in self.model.rules],
        )
        self.assertEqual("0c0c0c0c-0000-4000-8000-000000000001", self.model.rules[0].id)

    def test_dnat_is_applied_before_the_filter(self) -> None:
        decision = evaluate(self.model, "internet", "firewall", "tcp", 443)
        self.assertEqual(("pass", True), (decision.action, decision.certain))
        self.assertEqual("Published web", decision.rule.description)
        self.assertEqual("Publish web server", decision.forward.description)

    def test_dmz_isolation_and_management(self) -> None:
        self.assertEqual("block", evaluate(self.model, "opt1", "lan", "tcp", 445).action)
        self.assertEqual("pass", evaluate(self.model, "opt1", "internet", "tcp", 443).action)
        self.assertEqual("block", evaluate(self.model, "internet", "firewall", "tcp", 22).action)
        self.assertEqual("pass", evaluate(self.model, "lan", "firewall", "tcp", 443).action)

    def test_private_sources_are_blocked_on_wan(self) -> None:
        decision = evaluate(self.model, "192.168.99.5", "10.0.10.20", "tcp", 8443, interface="wan")
        self.assertEqual("block", decision.action)
        self.assertTrue(decision.rule.auto)

    def test_settings_are_read(self) -> None:
        self.assertEqual("https", self.model.webgui.protocol)
        self.assertTrue(self.model.ssh.enabled)
        self.assertEqual(["10.0.0.50"], self.model.syslog)
        self.assertEqual(2, len(self.model.ntp))

    def test_audit_has_no_failures(self) -> None:
        failed = [f for f in self.findings(self.model) if f.result.value == "FAIL"]
        self.assertEqual([], [(f.rule_id, f.message) for f in failed])

    def test_legacy_filter_rules_are_read(self) -> None:
        model = self.load(
            "<opnsense><system/>%s<filter>%s</filter></opnsense>"
            % (INTERFACES % "", tcp(interface="wan", port="3389", extra="<disabled>0</disabled>"))
        )
        self.assertIn("FW-RULE-003", self.rule_ids(model))

    def test_disabled_values(self) -> None:
        base = "<opnsense><system/>%s<filter>%s</filter></opnsense>"
        for value, enabled in (("1", False), ("0", True)):
            model = self.load(base % (INTERFACES % "", rule(extra="<disabled>%s</disabled>" % value)))
            self.assertEqual(enabled, model.rules[0].enabled, value)

    def test_remote_list_makes_the_answer_uncertain(self) -> None:
        text = OPNSENSE.read_text(encoding="utf-8").replace(
            "<source_net>any</source_net>", "<source_net>BLOCKLIST</source_net>", 1
        )
        decision = evaluate(self.load(text), "internet", "firewall", "tcp", 443)
        self.assertFalse(decision.certain)
        self.assertIn("BLOCKLIST", " ".join(decision.reasons))

    def test_rule_on_several_interfaces_is_floating(self) -> None:
        text = OPNSENSE.read_text(encoding="utf-8").replace(
            "<interface>lan</interface>\n            <direction>", "<interface>lan,opt1</interface>\n            <direction>", 1
        )
        model = self.load(text)
        self.assertTrue(model.rules[0].floating)
        self.assertEqual("LAN to any", model.rules[0].description)


class PfOrderTests(ModelCase):
    def test_first_match_wins_on_an_interface(self) -> None:
        model = self.pfsense(rule("block", destination="<network>opt1</network>") + rule())
        self.assertEqual("block", evaluate(model, "lan", "opt1", "tcp", 80).action)

    def test_last_match_wins_for_floating_rules_without_quick(self) -> None:
        floating = "<floating>yes</floating><direction>in</direction>"
        model = self.pfsense(rule("block", extra=floating) + rule("pass", extra=floating))
        self.assertEqual("pass", evaluate(model, "lan", "opt1", "tcp", 80).action)
        model = self.pfsense(rule("block", extra=floating + "<quick>yes</quick>") + rule("pass", extra=floating))
        self.assertEqual("block", evaluate(model, "lan", "opt1", "tcp", 80).action)

    def test_floating_rules_come_before_interface_rules(self) -> None:
        model = self.pfsense(
            rule() + rule("block", extra="<floating>yes</floating><quick>yes</quick><direction>in</direction>")
        )
        self.assertEqual("block", evaluate(model, "lan", "opt1", "tcp", 80).action)

    def test_default_is_deny(self) -> None:
        decision = evaluate(self.pfsense(), "opt1", "lan", "tcp", 80)
        self.assertEqual(("block", None, True), (decision.action, decision.rule, decision.certain))

    def test_lan_keeps_management_access_unless_disabled(self) -> None:
        gui = "<webgui><protocol>https</protocol>%s</webgui>"
        block = rule("block")
        self.assertEqual("pass", evaluate(self.pfsense(block, system=gui % ""), "lan", "firewall", "tcp", 443).action)
        model = self.pfsense(block, system=gui % "<noantilockout/>")
        self.assertEqual("block", evaluate(model, "lan", "firewall", "tcp", 443).action)

    def test_negated_destination(self) -> None:
        model = self.pfsense(rule(destination="<network>lan</network><not/>", interface="opt1"))
        self.assertEqual("block", evaluate(model, "opt1", "lan", "tcp", 80).action)
        self.assertEqual("pass", evaluate(model, "opt1", "internet", "tcp", 80).action)

    def test_schedule_makes_the_answer_uncertain(self) -> None:
        model = self.pfsense(rule(extra="<sched>office</sched>"))
        self.assertFalse(evaluate(model, "lan", "internet", "tcp", 443).certain)

    def test_interface_group_rules_apply_to_members(self) -> None:
        group = "<ifgroups><ifgroupentry><ifname>INSIDE</ifname><members>lan opt1</members></ifgroupentry></ifgroups>"
        model = self.pfsense(rule(interface="INSIDE"), rest=group)
        self.assertEqual("pass", evaluate(model, "opt1", "internet", "tcp", 443).action)

    def test_host_alias_and_cycle(self) -> None:
        aliases = (
            "<aliases><alias><name>SRV</name><type>host</type><address>10.0.10.5 10.0.10.6</address></alias>"
            "<alias><name>LOOP</name><type>host</type><address>LOOP</address></alias></aliases>"
        )
        model = self.pfsense(rule(destination="<address>SRV</address>"), rest=aliases)
        self.assertEqual("pass", evaluate(model, "lan", "10.0.10.5", "tcp", 80).action)
        self.assertEqual("block", evaluate(model, "lan", "10.0.10.9", "tcp", 80).action)
        model = self.pfsense(rule(destination="<address>LOOP</address>"), rest=aliases)
        self.assertFalse(evaluate(model, "lan", "10.0.10.9", "tcp", 80).certain)

    def test_ipv6_packets_do_not_match_ipv4_rules(self) -> None:
        self.assertEqual("block", evaluate(self.pfsense(rule()), "2001:db8::9", "2001:db8::1", "tcp", 80, "lan").action)

    def test_unknown_endpoint_is_rejected(self) -> None:
        with self.assertRaisesRegex(FirewallError, "not an address"):
            evaluate(self.pfsense(), "nowhere", "lan", "tcp", 80)


class AnalyzerAccuracyTests(ModelCase):
    WAN2 = "<opt2><enable/><if>em3</if><descr>FIBER2</descr><ipaddr>198.51.100.9</ipaddr><subnet>24</subnet><gateway>GW2</gateway></opt2>"

    def test_second_wan_is_an_internet_exposure(self) -> None:
        model = self.pfsense(tcp(interface="opt2", port="3389"), interfaces=self.WAN2)
        found = [f for f in self.findings(model) if f.rule_id == "FW-RULE-003"]
        self.assertEqual("critical", found[0].severity)

    def test_dmz_block_after_a_broad_allow_does_not_pass(self) -> None:
        allow, block = rule(interface="opt1"), rule("block", "opt1", destination="<network>lan</network>")
        self.assertIn("FW-SEG-002", self.rule_ids(self.pfsense(allow + block)))
        self.assertNotIn("FW-SEG-002", self.rule_ids(self.pfsense(block + allow)))

    def test_other_segments_that_reach_the_lan_are_not_a_silent_pass(self) -> None:
        iot = ("<opt2><enable/><if>em3</if><descr>IOT</descr><ipaddr>10.0.30.1</ipaddr><subnet>24</subnet></opt2>")
        allow = rule(interface="opt2", source="<network>opt2</network>")
        block = rule("block", "opt2", "<network>opt2</network>", "<network>lan</network>")

        def segmentation(rules):
            return next(o for c, o in analyze_firewall(self.pfsense(rules, interfaces=iot)) if c == "segmentation")

        reachable = segmentation(allow + block)
        self.assertEqual("UNVERIFIED", reachable.status.value)
        self.assertEqual(["FW-SEG-004"], [f.rule_id for f in reachable.findings])
        self.assertIn("opt2", reachable.findings[0].message)
        isolated = segmentation(block + allow)
        self.assertEqual([], isolated.findings)
        self.assertIn("segment-isolation", [c.id for c in isolated.checks])

    def test_block_shadowed_by_allow_fails(self) -> None:
        model = self.pfsense(rule() + tcp("block", port="25"))
        found = [f for f in self.findings(model) if f.rule_id == "FW-RULE-007"]
        self.assertEqual(["FAIL"], [f.result.value for f in found])

    def test_partial_overlap_is_not_shadowed(self) -> None:
        self.assertNotIn("FW-RULE-007", self.rule_ids(self.pfsense(tcp(port="443") + rule("block"))))
        scheduled = rule(extra="<sched>office</sched>") + tcp("block", port="25")
        self.assertNotIn("FW-RULE-007", self.rule_ids(self.pfsense(scheduled)))

    def test_alias_that_means_everything_is_any(self) -> None:
        alias = "<aliases><alias><name>WORLD</name><type>network</type><address>0.0.0.0/0</address></alias></aliases>"
        model = self.pfsense(tcp(interface="wan", port="22", source="<address>WORLD</address>"), rest=alias)
        self.assertEqual("critical", [f for f in self.findings(model) if f.rule_id == "FW-RULE-003"][0].severity)


class FortigateTests(ModelCase):
    def setUp(self) -> None:
        self.model = load_firewall(str(FORTIGATE))
        self.text = FORTIGATE.read_text(encoding="utf-8")

    def test_policies_keep_file_order(self) -> None:
        self.assertEqual(["1", "3", "2"], [r.id for r in self.model.rules])
        self.assertEqual("block", self.model.rules[1].action)

    def test_published_vip(self) -> None:
        decision = evaluate(self.model, "internet", "firewall", "tcp", 443)
        self.assertEqual(("pass", "1", "vip-web"), (decision.action, decision.rule.id, decision.forward.id))

    def test_management_follows_allowaccess(self) -> None:
        self.assertEqual("pass", evaluate(self.model, "internet", "firewall", "tcp", 22).action)
        self.assertEqual("block", evaluate(self.model, "dmz", "firewall", "tcp", 22).action)
        found = self.rule_ids(self.model)
        self.assertTrue({"FW-ADMIN-003", "FW-ADMIN-004"} <= found, found)

    def test_trusted_hosts_restrict_management(self) -> None:
        text = self.text.replace("set password ENC", "set trusthost1 10.1.0.0 255.255.255.0\n        set password ENC")
        model = self.load(text, "f.conf")
        self.assertEqual("block", evaluate(model, "internet", "firewall", "tcp", 22).action)
        self.assertEqual("pass", evaluate(model, "internal", "firewall", "tcp", 22).action)

    def test_segments(self) -> None:
        self.assertEqual("block", evaluate(self.model, "dmz", "internal", "tcp", 445).action)
        self.assertEqual("pass", evaluate(self.model, "internal", "internet", "tcp", 443).action)

    def test_disabled_policy_is_ignored(self) -> None:
        model = self.load(self.text.replace('set name "lan-out"', 'set name "lan-out"\n        set status disable'), "f.conf")
        self.assertEqual("block", evaluate(model, "internal", "internet", "tcp", 443).action)

    def test_geography_object_is_uncertain(self) -> None:
        model = self.load(self.text.replace('set srcaddr "lan-net"', 'set srcaddr "partners"'), "f.conf")
        self.assertFalse(evaluate(model, "internal", "internet", "tcp", 443).certain)

    def test_ping_is_not_an_any_protocol_rule(self) -> None:
        text = self.text.replace('set dstaddr "vip-web"', 'set dstaddr "all"').replace('set service "WEB-ALT"', 'set service "PING"')
        self.assertNotIn("FW-RULE-001", self.rule_ids(self.load(text, "f.conf")))

    def test_open_wan_policy_fails(self) -> None:
        text = self.text.replace('set dstaddr "vip-web"', 'set dstaddr "all"').replace('set service "WEB-ALT"', 'set service "ALL"')
        self.assertIn("FW-RULE-001", self.rule_ids(self.load(text, "f.conf")))

    def test_evidence_is_redacted_and_located(self) -> None:
        finding = [f for f in self.findings(self.model) if f.rule_id == "FW-ADMIN-003"][0]
        self.assertIn('edit "wan1"', self.text.splitlines()[finding.evidence.line - 1])
        text = "\n".join(str(f.to_dict()) for f in self.findings(self.model))
        self.assertNotIn("SYNTHETICSECRET1", text)

    def test_several_vdoms_are_rejected_instead_of_mixed(self) -> None:
        vdom = "config vdom\nedit %s\nconfig firewall policy\nedit 1\nset action accept\nnext\nend\nend\n"
        with self.assertRaisesRegex(FirewallError, "VDOM"):
            self.load("#config-version=FGT\n" + vdom % "a" + vdom % "b", "f.conf")

    def test_multiline_quoted_values_do_not_break_parsing(self) -> None:
        key = 'config vpn certificate local\n    edit "c"\n        set private-key "-----BEGIN KEY-----\nend\nnext\n-----END KEY-----"\n    next\nend\n'
        self.assertEqual(3, len(self.load(self.text + key, "f.conf").rules))


class IntegrationTests(unittest.TestCase):
    def test_audit_detects_the_vendor(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            for path, vendor, code in ((OPNSENSE, "opnsense", 0), (FORTIGATE, "fortigate", 1)):
                report = Path(tmp) / (vendor + ".json")
                result = run_cli("audit-firewall", "--config", str(path), "--report", str(report))
                self.assertEqual(code, result.returncode, result.stderr)
                data = json.loads(report.read_text(encoding="utf-8"))
                self.assertEqual(vendor, data["device"]["vendor"])
                self.assertEqual(0, run_cli("verify-report", "--report", str(report)).returncode)

    def test_workspace_detects_and_assesses_every_vendor(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            for path in (OPNSENSE, FORTIGATE, PFSENSE):
                shutil.copy(str(path), tmp)
            self.assertEqual(0, run_cli("init", cwd=Path(tmp)).returncode)
            data = json.loads((Path(tmp) / "secureflow.json").read_text(encoding="utf-8"))
            self.assertEqual(["fortigate", "opnsense", "pfsense"], sorted(t["kind"] for t in data["targets"]))
            result = run_cli("assess", "--json", cwd=Path(tmp))
            self.assertEqual(1, result.returncode, result.stderr)
            self.assertIn("FW-ADMIN-004", result.stdout)
            self.assertNotIn("SYNTHETIC-HASH", result.stdout)


if __name__ == "__main__":
    unittest.main()
