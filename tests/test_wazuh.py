"""Tests for the Wazuh configuration audit and event export."""

from __future__ import annotations

import json
import re
import tempfile
import unittest
import xml.etree.ElementTree as ET
from pathlib import Path

from tests.support import REPO_ROOT  # noqa: F401 - configures sys.path

from secureflow_gate.wazuh.config import WazuhConfigError, audit_wazuh
from secureflow_gate.wazuh.export import build_events, render_rules

GOOD_MANAGER = """<ossec_config>
  <global><jsonout_output>yes</jsonout_output><logall_json>yes</logall_json></global>
  <remote><connection>secure</connection><protocol>tcp</protocol></remote>
  <auth><disabled>no</disabled><use_password>yes</use_password></auth>
  <syscheck><disabled>no</disabled></syscheck>
  <rootcheck><disabled>no</disabled></rootcheck>
  <sca><enabled>yes</enabled></sca>
  <vulnerability-detection><enabled>yes</enabled></vulnerability-detection>
  <indexer><enabled>yes</enabled><hosts><host>https://10.0.0.5:9200</host></hosts></indexer>
  <cluster><key>%s</key><disabled>no</disabled></cluster>
</ossec_config>
""" % ("ab12" * 8)


class Case(unittest.TestCase):
    def setUp(self) -> None:
        self._dir = tempfile.TemporaryDirectory(prefix="secureflow-wazuh-")
        self.addCleanup(self._dir.cleanup)
        self.path = Path(self._dir.name) / "ossec.conf"

    def audit(self, text: str):
        self.path.write_text(text, encoding="utf-8")
        return audit_wazuh(str(self.path))

    def ids(self, text: str) -> set:
        return {f.rule_id for _, _, o in self.audit(text).outcomes for f in o.findings}


class ConfigAuditTests(Case):
    def test_good_manager_passes(self) -> None:
        result = self.audit(GOOD_MANAGER)
        self.assertEqual({"PASS"}, {o.status.value for _, _, o in result.outcomes})
        self.assertEqual("manager", result.details["role"])

    def test_each_weakness_is_reported(self) -> None:
        cases = {
            "WZH-ENR-001": ("<use_password>yes</use_password>", ""),
            "WZH-MON-001": ("<syscheck><disabled>no", "<syscheck><disabled>yes"),
            "WZH-MON-002": ("<sca><enabled>yes", "<sca><enabled>no"),
            "WZH-MON-003": ("detection><enabled>yes", "detection><enabled>no"),
            "WZH-MON-004": ("<rootcheck><disabled>no", "<rootcheck><disabled>yes"),
            "WZH-EVT-001": ("<jsonout_output>yes", "<jsonout_output>no"),
            "WZH-EVT-002": ("<logall_json>yes", "<logall_json>no"),
            "WZH-IDX-001": ("https://10", "http://10"),
            "WZH-CLU-001": ("ab12" * 8, "short"),
            "WZH-CFG-001": ("<sca><enabled>yes</enabled></sca>", ""),
        }
        for rule, (old, new) in cases.items():
            self.assertIn(old, GOOD_MANAGER)
            self.assertEqual({rule}, self.ids(GOOD_MANAGER.replace(old, new)), rule)

    def test_syslog_listener_scope(self) -> None:
        block = "<remote><connection>syslog</connection><protocol>udp</protocol>%s</remote>"
        open_ = GOOD_MANAGER.replace("</ossec_config>", block % "" + "</ossec_config>")
        anywhere = GOOD_MANAGER.replace("</ossec_config>", block % "<allowed-ips>0.0.0.0/0</allowed-ips>" + "</ossec_config>")
        scoped = GOOD_MANAGER.replace("</ossec_config>", block % "<allowed-ips>10.1.0.0/16</allowed-ips>" + "</ossec_config>")
        self.assertIn("WZH-REM-001", self.ids(open_))
        self.assertIn("WZH-REM-001", self.ids(anywhere))
        self.assertEqual({"WZH-REM-002"}, self.ids(scoped))

    def test_disabled_services_are_not_judged(self) -> None:
        text = GOOD_MANAGER.replace("<auth><disabled>no</disabled><use_password>yes</use_password>", "<auth><disabled>yes</disabled>")
        text = text.replace("ab12" * 8, "").replace("</key><disabled>no", "</key><disabled>yes")
        self.assertEqual(set(), self.ids(text))

    def test_agent_role(self) -> None:
        agent = ("<ossec_config><client><server><address>10.0.0.2</address></server>"
                 "<crypto_method>blowfish</crypto_method></client><syscheck/><sca/><rootcheck/></ossec_config>")
        result = self.audit(agent)
        found = {f.rule_id for _, _, o in result.outcomes for f in o.findings}
        self.assertEqual({"WZH-REM-003", "WZH-ENR-002"}, found)
        self.assertEqual("agent", result.details["role"])

    def test_multiple_root_blocks_and_line_numbers(self) -> None:
        text = GOOD_MANAGER + "\n<ossec_config>\n  <syscheck>\n    <disabled>yes</disabled>\n  </syscheck>\n</ossec_config>\n"
        result = self.audit(text)
        finding = next(f for _, _, o in result.outcomes for f in o.findings)
        self.assertEqual("WZH-MON-001", finding.rule_id)
        self.assertEqual("<syscheck>", text.splitlines()[finding.evidence.line - 1].strip())

    def test_cluster_key_is_never_reported(self) -> None:
        result = self.audit(GOOD_MANAGER.replace("ab12" * 8, "leakme"))
        dump = json.dumps([c.to_dict() for _, _, o in result.outcomes for c in o.checks])
        self.assertNotIn("leakme", dump)

    def test_invalid_inputs_are_rejected(self) -> None:
        for text in ("<ossec_config>", "", "<other/>", "<!DOCTYPE a><ossec_config/>"):
            with self.assertRaises(WazuhConfigError):
                self.audit(text)
        with self.assertRaises(WazuhConfigError):
            audit_wazuh(str(self.path.parent / "missing.conf"))


class ExportTests(unittest.TestCase):
    RECORD = {
        "id": "SFA-1", "created_at": "2026-01-01T00:00:00+00:00", "workspace": {"name": "demo"},
        "summary": {"overall_status": "FAIL", "finding_count": 1},
        "targets": [{"id": "fw", "kind": "pfsense", "status": "FAIL", "findings": [
            {"rule_id": "FW-RULE-001", "control": "c", "title": "Open", "severity": "critical", "result": "FAIL",
             "fingerprint": "f1", "evidence": {"path": "fw.xml", "line": 3, "snippet": "secret text"}}]}],
    }

    def test_events_are_flat_json_lines_without_snippets(self) -> None:
        events = build_events(self.RECORD)
        self.assertEqual(["finding", "assessment"], [e["secureflow"]["event"] for e in events])
        self.assertEqual("critical", events[0]["secureflow"]["severity"])
        self.assertNotIn("secret text", json.dumps(events))

    def test_rules_select_the_events_they_describe(self) -> None:
        root = ET.fromstring(render_rules(100600))
        rules = {int(r.get("id")): r for r in root.findall("rule")}
        self.assertTrue(all(100600 <= i < 100700 for i in rules))
        event = build_events(self.RECORD)[0]["secureflow"]

        def matches(rule) -> bool:
            parent = rule.findtext("if_sid")
            if parent and not matches(rules[int(parent)]):
                return False
            return all(re.search(f.text, str(event.get(f.get("name").split(".", 1)[1], ""))) for f in rule.findall("field"))

        level = max(int(r.get("level")) for r in rules.values() if matches(r))
        self.assertEqual(12, level)

    def test_rule_base_is_validated(self) -> None:
        for bad in (0, 999, 999950):
            with self.assertRaises(ValueError):
                render_rules(bad)


if __name__ == "__main__":
    unittest.main()
