"""Regression tests for firewall false PASSes, secret leakage, and planner correctness."""

from __future__ import annotations

import json
import tempfile
import unittest
import xml.etree.ElementTree as ET
from pathlib import Path

from tests.support import REPO_ROOT, run_cli

from secureflow_gate.firewall.changes import Change, ChangeError, apply_changes, plan_changes
from secureflow_gate.firewall.model import ConfigParseError
from secureflow_gate.firewall.pfsense import analyze_pfsense, parse_pfsense
from secureflow_gate.firewall.reports import build_report

VULNERABLE = REPO_ROOT / "tests" / "fixtures" / "firewall" / "pfsense-vulnerable.xml"
SECURE = REPO_ROOT / "tests" / "fixtures" / "firewall" / "pfsense-secure.xml"


def rule(source="<any/>", destination="<any/>", interface="wan", protocol="tcp", action="pass", extra=""):
    return (
        "<rule><type>%s</type><interface>%s</interface><protocol>%s</protocol>"
        "<source>%s</source><destination>%s</destination>%s</rule>"
        % (action, interface, protocol, source, destination, extra)
    )


class FirewallCase(unittest.TestCase):
    def setUp(self) -> None:
        self._dir = tempfile.TemporaryDirectory(prefix="secureflow-fw-")
        self.addCleanup(self._dir.cleanup)
        self.dir = Path(self._dir.name)

    def write(self, body: str) -> Path:
        path = self.dir / "config.xml"
        path.write_text("<pfsense><version>23.3</version>%s</pfsense>" % body, encoding="utf-8")
        return path

    def audit(self, body: str) -> dict:
        config = parse_pfsense(str(self.write(body)))
        return build_report(config, analyze_pfsense(config))

    def rules(self, body: str) -> dict:
        return {f["rule_id"]: f for f in self.audit(body)["findings"]}

    def filter_rules(self, *rules: str, aliases: str = "") -> dict:
        return self.rules("<filter>%s</filter><aliases>%s</aliases>" % ("".join(rules), aliases))


class ExposureTests(FirewallCase):
    def test_port_range_covering_rdp_is_reported(self) -> None:
        for spec in ("3380-3400", "3380:3400"):
            found = self.filter_rules(rule(destination="<network>lan</network><port>%s</port>" % spec))
            self.assertEqual("critical", found["FW-RULE-003"]["severity"], spec)

    def test_port_range_without_sensitive_ports_is_clean(self) -> None:
        found = self.filter_rules(rule(destination="<network>lan</network><port>8000-8100</port>"))
        self.assertNotIn("FW-RULE-003", found)

    def test_nested_port_alias_is_resolved(self) -> None:
        aliases = (
            "<alias><name>Mgmt</name><type>port</type><address>8443 Remote</address></alias>"
            "<alias><name>Remote</name><type>port</type><address>3389</address></alias>"
        )
        found = self.filter_rules(rule(destination="<any/><port>Mgmt</port>"), aliases=aliases)
        self.assertIn("FW-RULE-003", found)

    def test_cyclic_or_unknown_port_alias_is_unverified_not_pass(self) -> None:
        cyclic = "<alias><name>A</name><type>port</type><address>A</address></alias>"
        for name, aliases in (("A", cyclic), ("Missing", "")):
            found = self.filter_rules(rule(destination="<any/><port>%s</port>" % name), aliases=aliases)
            self.assertEqual("UNVERIFIED", found["FW-RULE-005"]["result"], name)

    def test_any_to_any_tcp_on_wan_is_overly_permissive(self) -> None:
        for protocol in ("tcp", "udp", "tcp/udp", "any"):
            found = self.filter_rules(rule(protocol=protocol))
            self.assertIn("FW-RULE-001", found, protocol)

    def test_wan_rule_without_port_restriction_is_reported(self) -> None:
        found = self.filter_rules(rule(destination="<address>10.0.0.5</address>"))
        self.assertEqual("FAIL", found["FW-RULE-006"]["result"])

    def test_wan_icmp_rule_is_not_reported_as_portless(self) -> None:
        found = self.filter_rules(rule(protocol="icmp"))
        self.assertNotIn("FW-RULE-006", found)
        self.assertNotIn("FW-RULE-001", found)

    def test_floating_rule_covering_wan_is_a_wan_exposure(self) -> None:
        found = self.filter_rules(
            rule(interface="lan,wan", destination="<any/><port>3389</port>", extra="<floating>yes</floating>")
        )
        self.assertEqual("critical", found["FW-RULE-003"]["severity"])

    def test_negated_source_counts_as_any_source(self) -> None:
        found = self.filter_rules(
            rule(source="<not/><address>10.0.0.0/8</address>", destination="<any/><port>22</port>")
        )
        self.assertEqual("critical", found["FW-RULE-003"]["severity"])

    def test_disabled_flag_is_presence_based(self) -> None:
        found = self.filter_rules(rule(destination="<any/><port>22</port>", extra="<disabled>x</disabled>"))
        self.assertNotIn("FW-RULE-003", found)


class AdministrationTests(FirewallCase):
    GUI = "<system><webgui><protocol>https</protocol></webgui></system>"

    def test_webgui_reachable_from_wan_fails(self) -> None:
        found = self.rules(self.GUI + "<filter>%s</filter>" % rule(destination="<network>wanip</network><port>443</port>"))
        self.assertEqual("critical", found["FW-ADMIN-004"]["severity"])

    def test_published_internal_https_server_is_not_a_webgui_exposure(self) -> None:
        found = self.rules(self.GUI + "<filter>%s</filter>" % rule(destination="<address>10.0.0.5</address><port>443</port>"))
        self.assertNotIn("FW-ADMIN-004", found)


class HashTests(FirewallCase):
    def test_config_hash_matches_file_bytes_with_crlf(self) -> None:
        import hashlib

        path = self.dir / "crlf.xml"
        path.write_bytes(b"<pfsense>\r\n<filter/>\r\n</pfsense>")
        self.assertEqual(hashlib.sha256(path.read_bytes()).hexdigest(), parse_pfsense(str(path)).sha256)


class NatTests(FirewallCase):
    def nat(self, port: str, extra: str = "") -> dict:
        return self.rules(
            "<nat><rule><interface>wan</interface><source><any/></source><destination><port>%s</port>"
            "</destination><target>10.0.0.5</target>%s</rule></nat>" % (port, extra)
        )

    def test_disabled_forward_is_ignored(self) -> None:
        self.assertNotIn("FW-NAT-001", self.nat("3389", "<disabled/>"))

    def test_forward_range_covering_sensitive_port_fails(self) -> None:
        self.assertIn("FW-NAT-001", self.nat("3380-3400"))

    def test_forward_to_internal_sensitive_port_fails(self) -> None:
        self.assertIn("FW-NAT-001", self.nat("50001", "<local-port>3389</local-port>"))


class SecretRedactionTests(FirewallCase):
    def test_secret_cut_by_snippet_truncation_is_masked(self) -> None:
        report = self.audit(
            "<ipsec><phase1><mode>aggressive</mode><descr>%s</descr><pre-shared-key>TOPSECRET%s"
            "</pre-shared-key></phase1></ipsec>" % ("x" * 150, "k" * 300)
        )
        self.assertIn("FW-VPN-001", json.dumps(report))
        self.assertNotIn("TOPSECRET", json.dumps(report))

    def test_vpn_and_service_secrets_are_masked(self) -> None:
        tags = ("shared_key", "tls", "prv", "crypto_password", "ldap_bindpw", "radius_secret",
                "sha512-hash", "md5-hash", "rocommunity", "auth_pass")
        body = "".join("<%s>TOPSECRET</%s>" % (tag, tag) for tag in tags)
        report = self.audit(
            "<openvpn><openvpn-server><mode>p2p_shared_key</mode>%s</openvpn-server></openvpn>" % body
        )
        self.assertNotIn("TOPSECRET", json.dumps(report))


class ParserSafetyTests(FirewallCase):
    def test_doctype_is_rejected(self) -> None:
        path = self.dir / "x.xml"
        path.write_text('<!DOCTYPE p [<!ENTITY a "b">]><pfsense>&a;</pfsense>', encoding="utf-8")
        with self.assertRaisesRegex(ConfigParseError, "DOCTYPE"):
            parse_pfsense(str(path))


class PlannerTests(FirewallCase):
    def plan(self, path: Path):
        config = parse_pfsense(str(path))
        return plan_changes(config, analyze_pfsense(config))

    def test_plan_disables_exactly_the_offending_rule(self) -> None:
        path = self.write(
            "<filter>%s%s</filter>"
            % (
                rule(destination="<address>10.0.0.9</address><port>443</port>", extra="<descr>keep</descr>"),
                rule(destination="<address>10.0.0.9</address><port>3389</port>", extra="<descr>bad</descr>"),
            )
        )
        out = self.dir / "out.xml"
        applied, _ = apply_changes(str(path), self.plan(path), str(out), confirm=True)
        states = {r.findtext("descr"): r.find("disabled") is not None
                  for r in ET.parse(str(out)).getroot().findall("./filter/rule")}
        self.assertEqual({"keep": False, "bad": True}, states)
        self.assertIn("applied", {c["status"] for c in applied})

    def test_applied_plan_clears_critical_rule_findings(self) -> None:
        out = self.dir / "fixed.xml"
        apply_changes(str(VULNERABLE), self.plan(VULNERABLE), str(out), confirm=True)
        config = parse_pfsense(str(out))
        remaining = {f.rule_id for _, o in analyze_pfsense(config) for f in o.findings if f.severity == "critical"}
        self.assertEqual(set(), remaining)

    def test_placeholder_values_are_never_written(self) -> None:
        out = self.dir / "fixed.xml"
        applied, _ = apply_changes(str(VULNERABLE), self.plan(VULNERABLE), str(out), confirm=True)
        self.assertNotIn("SET_YOUR", out.read_text(encoding="utf-8"))
        self.assertIn("manual", {c["status"] for c in applied})

    def test_apply_refuses_to_overwrite_its_input(self) -> None:
        path = self.write("<filter/>")
        with self.assertRaisesRegex(ChangeError, "overwrite"):
            apply_changes(str(path), [], str(path), confirm=True)

    def test_plan_values_cannot_declare_entities(self) -> None:
        path = self.write("<filter/>")
        value = '<!DOCTYPE x [<!ENTITY a "boom">]><x>&a;</x>'
        out = self.dir / "o.xml"
        applied, _ = apply_changes(str(path), [Change("append", ".", "add", value)], str(out), confirm=True)
        self.assertEqual("skipped", applied[0]["status"])
        self.assertNotIn("boom", out.read_text(encoding="utf-8"))

    def test_cli_rejects_a_plan_made_for_another_config(self) -> None:
        plan = self.dir / "plan.json"
        run_cli("plan-firewall", "--config", str(VULNERABLE), "--changes", str(plan))
        result = run_cli("apply-firewall", "--config", str(SECURE), "--plan", str(plan),
                         "--output", str(self.dir / "o.xml"), "--confirm")
        self.assertEqual(3, result.returncode)
        self.assertIn("different configuration", result.stderr)

    def test_cli_reports_malformed_plan_without_traceback(self) -> None:
        plan = self.dir / "plan.json"
        plan.write_text(json.dumps({"schema_version": "secureflow.firewall.changes/v1", "changes": [{"bad": 1}]}))
        result = run_cli("apply-firewall", "--config", str(SECURE), "--plan", str(plan),
                         "--output", str(self.dir / "o.xml"), "--confirm")
        self.assertEqual(3, result.returncode)
        self.assertNotIn("Traceback", result.stderr)


class FirewallReportVerificationTests(FirewallCase):
    def report(self) -> Path:
        path = self.write("<filter>%s</filter>" % rule())
        report = self.dir / "report.json"
        run_cli("audit-firewall", "--config", str(path), "--report", str(report))
        return report

    def test_firewall_report_verifies(self) -> None:
        result = run_cli("verify-report", "--report", str(self.report()))
        self.assertEqual(0, result.returncode, result.stderr)

    def test_changed_config_fails_verification(self) -> None:
        report = self.report()
        self.write("<filter/>")
        result = run_cli("verify-report", "--report", str(report))
        self.assertEqual(4, result.returncode)
        self.assertIn("changed", result.stderr)

    def test_edited_report_fails_verification(self) -> None:
        report = self.report()
        report.write_text(report.read_text(encoding="utf-8").replace("critical", "low"), encoding="utf-8")
        self.assertEqual(4, run_cli("verify-report", "--report", str(report)).returncode)

    def test_report_hash_ignores_timestamps(self) -> None:
        config = parse_pfsense(str(VULNERABLE))
        first = build_report(config, analyze_pfsense(config))
        second = json.loads(json.dumps(first))
        second["started_at"] = "2001-01-01T00:00:00+00:00"
        from secureflow_gate.report import compute_report_sha256

        self.assertEqual(first["integrity"]["report_sha256"], compute_report_sha256(second))


if __name__ == "__main__":
    unittest.main()
