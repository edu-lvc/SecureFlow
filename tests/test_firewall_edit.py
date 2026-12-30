"""Safe firewall edits: format preservation, guardrails and vendor output.

All configurations are synthetic. Nothing is sent to a firewall.
"""

from __future__ import annotations

import difflib
import json
import random
import re
import subprocess
import sys
import tempfile
import unittest
import xml.etree.ElementTree as ET
from pathlib import Path

from tests.support import REPO_ROOT, SCRIPTS_DIR, run_cli_in_process

from secureflow_gate.firewall import load_firewall
from secureflow_gate.firewall.edit import EDIT_SCHEMA, EditError, prepare_edit, write_edit
from secureflow_gate.firewall.simulate import evaluate

FIXTURES = REPO_ROOT / "tests" / "fixtures" / "firewall"
OPNSENSE = FIXTURES / "opnsense-mvc.xml"
MULTI = REPO_ROOT / "tests" / "fixtures" / "firewall" / "fortigate-vdoms.conf"
FORTIGATE = FIXTURES / "fortigate.conf"

PFSENSE_XML = """<?xml version="1.0"?>
<!-- keep this comment -->
<pfsense>
\t<version>23.3</version>
\t<system>
\t\t<hostname>edge</hostname>
\t\t<webgui>
\t\t\t<protocol>https</protocol>
\t\t</webgui>
\t\t<user>
\t\t\t<name>admin</name>
\t\t\t<bcrypt-hash>$2y$10$SYNTHETICSECRET</bcrypt-hash>
\t\t</user>
\t</system>
\t<interfaces>
\t\t<wan>
\t\t\t<enable></enable>
\t\t\t<if>em0</if>
\t\t\t<ipaddr>203.0.113.10</ipaddr>
\t\t\t<subnet>24</subnet>
\t\t</wan>
\t\t<lan>
\t\t\t<enable></enable>
\t\t\t<if>em1</if>
\t\t\t<ipaddr>10.0.0.1</ipaddr>
\t\t\t<subnet>24</subnet>
\t\t</lan>
\t\t<opt1>
\t\t\t<enable></enable>
\t\t\t<if>em2</if>
\t\t\t<descr><![CDATA[DMZ]]></descr>
\t\t\t<ipaddr>10.0.10.1</ipaddr>
\t\t\t<subnet>24</subnet>
\t\t</opt1>
\t</interfaces>
\t<aliases>
\t\t<alias>
\t\t\t<name>WEB</name>
\t\t\t<type>host</type>
\t\t\t<address>10.0.10.20</address>
\t\t\t<descr><![CDATA[Web & API]]></descr>
\t\t\t<detail><![CDATA[first]]></detail>
\t\t</alias>
\t</aliases>
\t<nat>
\t\t<outbound>
\t\t\t<mode>automatic</mode>
\t\t</outbound>
\t</nat>
\t<filter>
\t\t<rule>
\t\t\t<id></id>
\t\t\t<tracker>1700000001</tracker>
\t\t\t<type>pass</type>
\t\t\t<interface>wan</interface>
\t\t\t<ipprotocol>inet</ipprotocol>
\t\t\t<protocol>tcp</protocol>
\t\t\t<source>
\t\t\t\t<any></any>
\t\t\t</source>
\t\t\t<destination>
\t\t\t\t<address>WEB</address>
\t\t\t\t<port>443</port>
\t\t\t</destination>
\t\t\t<descr><![CDATA[Web & API]]></descr>
\t\t</rule>
\t\t<rule>
\t\t\t<tracker>1700000002</tracker>
\t\t\t<type>pass</type>
\t\t\t<interface>opt1</interface>
\t\t\t<ipprotocol>inet</ipprotocol>
\t\t\t<source>
\t\t\t\t<network>opt1</network>
\t\t\t</source>
\t\t\t<destination>
\t\t\t\t<any></any>
\t\t\t</destination>
\t\t\t<descr><![CDATA[DMZ out]]></descr>
\t\t</rule>
\t\t<rule>
\t\t\t<tracker>1700000003</tracker>
\t\t\t<type>pass</type>
\t\t\t<interface>lan</interface>
\t\t\t<ipprotocol>inet</ipprotocol>
\t\t\t<source>
\t\t\t\t<network>lan</network>
\t\t\t</source>
\t\t\t<destination>
\t\t\t\t<any></any>
\t\t\t</destination>
\t\t\t<descr><![CDATA[LAN out]]></descr>
\t\t</rule>
\t\t<separator>
\t\t\t<wan></wan>
\t\t</separator>
\t</filter>
</pfsense>
"""

ISOLATE = {
    "op": "add_rule",
    "rule": {
        "action": "block", "interface": "opt1", "source": "opt1", "destination": "lan", "protocol": "any",
        "description": "Isolate DMZ <strict>", "log": True,
    },
    "position": {"before": "1700000002"},
}


class EditCase(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory(prefix="secureflow-edit-")
        self.addCleanup(tmp.cleanup)
        self.dir = Path(tmp.name)
        self.path = self.dir / "config.xml"
        self.path.write_bytes(PFSENSE_XML.encode("utf-8"))

    def use(self, source: Path) -> None:
        self.path = self.dir / source.name
        self.path.write_bytes(source.read_bytes())

    def request(self, *operations, **extra):
        return {
            "schema_version": EDIT_SCHEMA, "config_sha256": load_firewall(str(self.path), vdom=extra.get("vdom", "")).config.sha256,
            "reason": "test", "operations": list(operations), **extra,
        }

    def edit(self, *operations, allow=(), **extra):
        return prepare_edit(str(self.path), self.request(*operations, **extra), allow=allow)

    def changed_lines(self, result):
        before = self.path.read_bytes().decode("utf-8").splitlines(keepends=True)
        delta = list(difflib.ndiff(before, result.text.splitlines(keepends=True)))
        return [d[2:] for d in delta if d.startswith("- ")], [d[2:] for d in delta if d.startswith("+ ")]

    def refused(self, *operations, code=None, message="", **extra):
        result = self.edit(*operations, **extra)
        self.assertFalse(result.ok)
        if code:
            self.assertIn(code, [p["code"] for p in result.problems], result.problems)
        self.assertIn(message, " ".join(p["message"] for p in result.problems))
        return result


class FormatTests(EditCase):
    def test_insertion_leaves_every_other_byte_alone(self) -> None:
        result = self.edit(ISOLATE)
        self.assertTrue(result.ok, result.problems)
        removed, added = self.changed_lines(result)
        self.assertEqual([], removed)
        self.assertIn("\t\t<rule>\n", added)
        self.assertIn("Isolate DMZ &lt;strict&gt;", result.text)
        self.assertIn("<!-- keep this comment -->", result.text)
        self.assertIn("<![CDATA[Web & API]]>", result.text)

    def test_crlf_and_bom_are_kept(self) -> None:
        self.path.write_bytes(b"\xef\xbb\xbf" + PFSENSE_XML.replace("\n", "\r\n").encode("utf-8"))
        data = self.edit(ISOLATE).data
        self.assertTrue(data.startswith(b"\xef\xbb\xbf<?xml"))
        self.assertEqual(data.count(b"\n"), data.count(b"\r\n"))

    def test_compact_file_stays_compact(self) -> None:
        import re

        self.path.write_text(re.sub(r">\s+<", "><", PFSENSE_XML), encoding="utf-8")
        result = self.edit(ISOLATE)
        self.assertTrue(result.ok, result.problems)
        self.assertEqual(0, result.text.strip().count("\n"))

    def test_disable_changes_one_line(self) -> None:
        removed, added = self.changed_lines(self.edit({"op": "disable_rule", "id": "1700000001"}))
        self.assertEqual(([], ["\t\t\t<disabled></disabled>\n"]), (removed, added))

    def test_enable_restores_the_original_bytes(self) -> None:
        self.path.write_bytes(self.edit({"op": "disable_rule", "id": "1700000001"}).data)
        self.assertEqual(PFSENSE_XML, self.edit({"op": "enable_rule", "id": "1700000001"}).text)

    def test_tag_like_text_in_comments_and_cdata_is_not_edited(self) -> None:
        trap = "<!-- <filter><rule><tracker>1700000001</tracker></rule></filter> -->"
        self.path.write_text(PFSENSE_XML.replace("<!-- keep this comment -->", trap).replace(
            "[LAN out]", "[<rule>fake</rule>]"), encoding="utf-8")
        result = self.edit({"op": "delete_rule", "id": "1700000002"})
        self.assertIn(trap, result.text)
        self.assertIn("[<rule>fake</rule>]", result.text)
        self.assertEqual(2, len(result.after.rules))

    def test_invalid_utf8_is_refused(self) -> None:
        self.path.write_bytes(PFSENSE_XML.encode("utf-8").replace(b"edge", b"ed\xffge"))
        with self.assertRaisesRegex(EditError, "UTF-8"):
            self.edit(ISOLATE)

    def test_result_is_reproducible(self) -> None:
        for source in (None, OPNSENSE):
            if source:
                self.use(source)
            rule = {**ISOLATE["rule"], "destination": "10.0.0.7"}
            op = {"op": "add_rule", "rule": rule, "position": "first"}
            self.assertEqual(self.edit(op).sha256, self.edit(op).sha256)


class RuleTests(EditCase):
    def test_new_rule_takes_effect_where_it_was_placed(self) -> None:
        self.assertEqual("pass", evaluate(load_firewall(str(self.path)), "opt1", "lan", "tcp", 445).action)
        result = self.edit(ISOLATE)
        self.assertEqual("block", evaluate(result.after, "opt1", "lan", "tcp", 445).action)
        self.assertEqual("1700000004", result.operations[0]["id"])
        self.assertIn("FW-SEG-002", [f["rule_id"] for f in result.resolved])

    def test_rule_without_effect_is_refused(self) -> None:
        self.refused({**ISOLATE, "position": "last"}, code="no-effect", message="1700000002")
        self.assertTrue(self.edit({**ISOLATE, "position": "last"}, allow=("no-effect", "new-findings")).ok)

    def test_move_rule(self) -> None:
        self.path.write_bytes(self.edit({**ISOLATE, "position": "last"}, allow=("no-effect", "new-findings")).data)
        result = self.edit({"op": "move_rule", "id": "1700000004", "position": {"before": "1700000002"}})
        self.assertTrue(result.ok, result.problems)
        self.assertEqual("block", evaluate(result.after, "opt1", "lan", "tcp", 445).action)

    def test_update_changes_only_named_fields(self) -> None:
        result = self.edit({"op": "update_rule", "id": "1700000001", "set": {"source": "198.51.100.0/24", "port": "8443"}})
        rule = result.after.rules[0]
        self.assertEqual(("198.51.100.0/24", "8443", "WEB"), (rule.source, rule.port, rule.destination))
        self.assertIn("<id></id>", result.text)
        self.assertIn("<![CDATA[Web & API]]>", result.text)

    def test_protocol_without_ports_on_a_rule_that_had_none(self) -> None:
        result = self.edit({"op": "update_rule", "id": "1700000002", "set": {"protocol": "icmp"}})
        self.assertEqual("icmp", next(r for r in result.after.rules if r.id == "1700000002").protocol)

    def test_negated_address(self) -> None:
        op = {"op": "update_rule", "id": "1700000002", "set": {"destination": "!lan"}}
        result = self.edit(op)
        self.assertEqual("block", evaluate(result.after, "opt1", "lan", "tcp", 445).action)
        self.assertEqual("pass", evaluate(result.after, "opt1", "internet", "tcp", 445).action)

    def test_rules_without_native_id_can_be_addressed_twice(self) -> None:
        self.path.write_text(PFSENSE_XML.replace("<tracker>1700000001</tracker>", ""), encoding="utf-8")
        rule_id = load_firewall(str(self.path)).rules[0].id
        self.assertTrue(rule_id.startswith("rule-"))
        result = self.edit(
            {"op": "update_rule", "id": rule_id, "set": {"log": True}}, {"op": "disable_rule", "id": rule_id}
        )
        self.assertFalse(result.after.rules[0].enabled)
        self.assertTrue(result.after.rules[0].log)

    def test_floating_rule_on_several_interfaces(self) -> None:
        rule = {"action": "block", "interface": "lan,opt1", "source": "any", "destination": "any", "protocol": "udp", "port": "1900"}
        result = self.edit({"op": "add_rule", "rule": rule})
        self.assertTrue(result.ok, result.problems)
        self.assertTrue(result.after.rules[0].floating and result.after.rules[0].quick)
        self.assertEqual("block", evaluate(result.after, "lan", "internet", "udp", 1900).action)

    def test_invalid_values_are_rejected(self) -> None:
        base = {"action": "pass", "interface": "lan", "source": "lan", "destination": "any", "protocol": "tcp", "port": "443"}
        for change, message in (
            ({"interface": "lan9"}, "lan9"), ({"source": "10.0.0.999"}, "10.0.0.999"), ({"destination": "NOPE"}, "NOPE"),
            ({"port": "70000"}, "70000"), ({"port": "WEB"}, "WEB"), ({"action": "permit"}, "permit"),
            ({"protocol": "icmp"}, "port"), ({"protocol": "smtp"}, "smtp"), ({"description": "a\x00b"}, "control"),
            ({"destination": "2001:db8::1"}, "IPv6"), ({"extra": 1}, "extra"), ({"log": "yes"}, "log"),
        ):
            with self.subTest(change=change), self.assertRaisesRegex(EditError, message):
                self.edit({"op": "add_rule", "rule": {**base, **change}})

    def test_unknown_rule_operation_or_position(self) -> None:
        for op, message in (
            ({"op": "delete_rule", "id": "42"}, "42"), ({"op": "wipe"}, "wipe"),
            ({**ISOLATE, "position": {"before": "99"}}, "99"), ({**ISOLATE, "position": "top"}, "position"),
            ({"op": "set_xpath", "xpath": "./system/user"}, "set_xpath"), ("x", "object"),
        ):
            with self.subTest(op=op), self.assertRaisesRegex(EditError, message):
                self.edit(op)


class GuardrailTests(EditCase):
    OPEN = {
        "op": "add_rule",
        "rule": {"action": "pass", "interface": "wan", "source": "any", "destination": "10.0.10.20", "protocol": "tcp", "port": "3389"},
    }

    def test_new_exposure_is_refused_unless_allowed(self) -> None:
        self.refused(self.OPEN, code="new-findings", message="FW-RULE-003")
        self.assertTrue(self.edit(self.OPEN, allow=("new-findings",)).ok)

    def test_existing_finding_is_not_reported_as_new(self) -> None:
        self.path.write_bytes(self.edit(self.OPEN, allow=("new-findings",)).data)
        self.assertTrue(self.edit(ISOLATE).ok)

    def test_a_worse_existing_finding_is_refused(self) -> None:
        closed = {**self.OPEN, "rule": {**self.OPEN["rule"], "source": "198.51.100.7"}}
        self.path.write_bytes(self.edit(closed, allow=("new-findings",)).data)
        self.refused({"op": "update_rule", "id": "1700000004", "set": {"source": "any"}}, code="new-findings")

    def test_losing_network_isolation_is_refused(self) -> None:
        self.path.write_bytes(self.edit(ISOLATE).data)
        self.refused({"op": "disable_rule", "id": "1700000004"}, code="new-findings", message="FW-SEG-002")

    def test_losing_management_access_is_refused(self) -> None:
        self.path.write_text(PFSENSE_XML.replace("</webgui>", "\t<noantilockout></noantilockout>\n\t\t</webgui>"), encoding="utf-8")
        gone = {"op": "delete_rule", "id": "1700000003"}
        dmz = {"op": "update_rule", "id": "1700000002", "set": {"destination": "10.0.0.0/24"}}
        self.refused(gone, dmz, code="lockout")
        self.assertTrue(self.edit(gone, dmz, allow=("lockout",)).ok)

    def test_expectations_are_checked_on_the_result(self) -> None:
        good = {"from": "opt1", "to": "lan", "protocol": "tcp", "port": 445, "expect": "block"}
        self.assertTrue(self.edit(ISOLATE, expect=[good]).ok)
        self.refused(ISOLATE, expect=[{**good, "expect": "pass"}], code="expectation", message="opt1")
        with self.assertRaisesRegex(EditError, "expect"):
            self.edit(ISOLATE, expect=[{**good, "expect": "maybe"}])

    def test_expectations_cannot_be_waived(self) -> None:
        with self.assertRaisesRegex(EditError, "expectation"):
            self.edit(ISOLATE, allow=("expectation",))

    def test_request_is_bound_to_the_reviewed_file(self) -> None:
        request = self.request(ISOLATE)
        self.path.write_text(PFSENSE_XML.replace("edge", "other"), encoding="utf-8")
        with self.assertRaisesRegex(EditError, "different configuration"):
            prepare_edit(str(self.path), request)

    def test_malformed_requests(self) -> None:
        good = self.request(ISOLATE)
        for bad in ([], {**good, "schema_version": "x"}, {**good, "operations": []}, {**good, "extra": 1}, {**good, "config_sha256": ""}):
            with self.subTest(bad=str(bad)[:40]), self.assertRaises(EditError):
                prepare_edit(str(self.path), bad)

    def test_diff_never_contains_secrets(self) -> None:
        self.path.write_text(PFSENSE_XML.replace("</user>\n\t</system>", "</user><x>1</x></system>"), encoding="utf-8")
        result = self.edit({"op": "set", "setting": "ntp.servers", "value": ["0.pool.ntp.org"]})
        self.assertIn("pool.ntp.org", result.diff)
        self.assertNotIn("SYNTHETICSECRET", json.dumps(result.to_dict()))

    def test_impact_lists_changed_flows(self) -> None:
        impact = self.edit(ISOLATE).impact
        self.assertIn(("opt1", "lan", "pass", "block"), [(i["from"], i["to"], i["before"], i["after"]) for i in impact])


class ContentIdTests(EditCase):
    """Without a tracker the id comes from the content, so it changes during a request."""

    def setUp(self) -> None:
        super().setUp()
        text = re.sub(r"\s*<tracker>\d+</tracker>", "", PFSENSE_XML)
        self.path.write_bytes(text.encode("utf-8"))

    def test_a_change_that_is_undone_does_not_hang(self) -> None:
        rule = [r for r in load_firewall(str(self.path)).rules if r.enabled][-1]
        code = (
            "import sys; sys.path[:0] = [%r]\n"
            "from secureflow_gate.firewall.edit import prepare_edit\n"
            "import json; r = prepare_edit(sys.argv[1], json.loads(sys.argv[2]), allow=('no-effect', 'new-findings', 'lockout'))\n"
            "print([x.log for x in r.after.rules][-1])" % str(SCRIPTS_DIR)
        )
        request = self.request(
            {"op": "disable_rule", "id": rule.id}, {"op": "enable_rule", "id": rule.id},
            {"op": "update_rule", "id": rule.id, "set": {"log": not rule.log}},
        )
        done = subprocess.run(
            [sys.executable, "-c", code, str(self.path), json.dumps(request)], capture_output=True, text=True, timeout=30,
        )
        self.assertEqual((done.returncode, done.stdout.strip()), (0, str(not rule.log)), done.stderr)

    def test_identical_rules_stay_distinguishable(self) -> None:
        text = self.path.read_text(encoding="utf-8")
        start = text.rindex("<rule>", 0, text.index("</filter>"))
        end = text.index("</rule>", start) + len("</rule>")
        self.path.write_bytes((text[:end] + 2 * text[start:end] + text[end:]).encode("utf-8"))
        first, second, third = [r.id for r in load_firewall(str(self.path)).rules][-3:]
        result = self.edit(
            {"op": "update_rule", "id": first, "set": {"description": "one"}},
            {"op": "update_rule", "id": second, "set": {"description": "two"}},
            {"op": "update_rule", "id": first, "set": {"description": "ONE"}}, allow=("no-effect", "new-findings", "lockout"),
        )
        self.assertEqual([r.description for r in result.after.rules][-3:], ["ONE", "two", "LAN out"])
        with self.assertRaisesRegex(EditError, "deleted by an earlier"):
            self.edit({"op": "delete_rule", "id": first}, {"op": "disable_rule", "id": first})
        result = self.edit({"op": "delete_rule", "id": first}, {"op": "delete_rule", "id": third})
        self.assertEqual(len(result.before.rules) - len(result.after.rules), 2)


    def test_deleting_a_forward_takes_or_reports_its_rule(self) -> None:
        forward = {"interface": "wan", "protocol": "tcp", "source": "198.51.100.7", "external_port": "8443", "target": "10.0.0.9"}
        other = {"op": "set", "setting": "ntp.servers", "value": ["10.0.0.3"]}
        for source in (None, OPNSENSE):  # pfSense stores the link, OPNsense does not
            if source is not None:
                self.use(source)
            for enabled in (True, False):
                add = {"op": "add_forward", "forward": {**forward, "enabled": enabled}}
                added = self.edit(add, allow=("new-findings",))
                new = added.operations[0]["id"]
                rules = {r.id for r in added.after.rules} - {r.id for r in added.before.rules}
                self.assertEqual(len(rules), 1)
                result = self.edit(add, {"op": "delete_forward", "id": new}, other, allow=("new-findings",))
                left = {r.id for r in result.after.rules} - {r.id for r in result.before.rules}
                self.assertEqual(left, rules if source else set())
                reported = any("Rule %s still accepts" % item in warning for item in rules for warning in result.warnings)
                self.assertEqual(reported, bool(source) and enabled, result.warnings)

    def test_policy_and_vip_may_share_a_name(self) -> None:
        self.use(FORTIGATE)
        model = load_firewall(str(self.path))
        policy, vip = model.rules[-1].id, model.forwards[0].id
        text = self.path.read_text(encoding="utf-8").replace('"%s"' % vip, '"%s"' % policy)
        self.path.write_bytes(text.encode("utf-8"))
        result = self.edit(
            {"op": "delete_rule", "id": policy}, {"op": "update_forward", "id": policy, "set": {"description": "kept"}},
            allow=("no-effect", "new-findings", "lockout"),
        )
        self.assertEqual(len(result.after.forwards), len(model.forwards))


class PropertyTests(EditCase):
    """Seeded random edits: whatever is asked, only the addressed object may change."""

    def test_random_edits_change_only_their_object(self) -> None:
        for source, vdom in ((None, ""), (OPNSENSE, ""), (FORTIGATE, ""), (MULTI, "office")):
            if source is not None:
                self.use(source)
            chance = random.Random(7)
            applied = 0
            for _ in range(40):
                model = load_firewall(str(self.path), vdom=vdom)
                names = [item.name for item in model.interfaces]
                rule = {
                    "action": chance.choice(["pass", "block"]), "interface": chance.choice(names), "protocol": "tcp",
                    "source": chance.choice(["any", "10.0.0.7", *names]), "destination": chance.choice(["any", *names]),
                    "port": str(chance.randrange(1, 65536)), "description": "a & b %d" % chance.randrange(9),
                }
                if model.vendor == "fortigate":
                    rule.update({"to_interface": chance.choice(names), "nat": chance.random() < 0.5})
                if vdom and chance.random() < 0.5:
                    rule.update({"ip_version": "ipv6", "source": chance.choice(["any", "2001:db8:20::7", "port2"]), "destination": "any"})
                target = chance.choice(model.rules).id
                other = chance.choice(model.rules).id
                op = chance.choice([
                    {"op": "add_rule", "rule": rule, "position": chance.choice(["first", "last"])},
                    {"op": "update_rule", "id": target, "set": {"source": rule["source"], "log": chance.random() < 0.5}},
                    {"op": "disable_rule", "id": target}, {"op": "enable_rule", "id": target},
                    {"op": "move_rule", "id": target, "position": {"before": other}},
                ])
                try:
                    result = self.edit(op, allow=("new-findings", "lockout", "no-effect"), **({"vdom": vdom} if vdom else {}))
                except EditError:
                    continue  # nothing to change, or another evaluation group
                applied += 1
                changed = {result.operations[0]["id"], target}
                before = {r.id: r.to_dict() for r in model.rules if r.id not in changed}
                after = {r.id: r.to_dict() for r in result.after.rules if r.id not in changed}
                self.assertEqual(before, after, op)
                self.assertEqual([r for r in before], [r for r in after], op)
                self.path.write_bytes(result.data)
            self.assertGreater(applied, 15)


class WriteTests(EditCase):
    def test_write_needs_the_hash_of_the_reviewed_result(self) -> None:
        result = self.edit(ISOLATE)
        out = self.dir / "new.xml"
        for confirm in ("", "yes", "0" * 64):
            with self.assertRaisesRegex(EditError, "confirm"):
                write_edit(result, str(out), confirm)
        self.assertFalse(out.exists())
        write_edit(result, str(out), result.sha256)
        self.assertEqual(result.data, out.read_bytes())
        ET.parse(str(out))
        self.assertEqual(PFSENSE_XML.encode("utf-8"), self.path.read_bytes())

    def test_input_and_existing_files_are_never_overwritten(self) -> None:
        result = self.edit(ISOLATE)
        with self.assertRaisesRegex(EditError, "overwrite"):
            write_edit(result, str(self.path), result.sha256)
        existing = self.dir / "keep.xml"
        existing.write_text("mine", encoding="utf-8")
        with self.assertRaisesRegex(EditError, "exists"):
            write_edit(result, str(existing), result.sha256)
        self.assertEqual("mine", existing.read_text(encoding="utf-8"))

    def test_refused_result_cannot_be_written(self) -> None:
        result = self.edit(GuardrailTests.OPEN)
        with self.assertRaisesRegex(EditError, "refused"):
            write_edit(result, str(self.dir / "x.xml"), result.sha256)


class ObjectTests(EditCase):
    def test_alias_lifecycle(self) -> None:
        add = {"op": "add_alias", "name": "ADMINS", "type": "host", "values": ["10.0.0.5", "10.0.0.6"], "description": "Admins"}
        use = {"op": "update_rule", "id": "1700000001", "set": {"source": "ADMINS"}}
        result = self.edit(add, use)
        self.assertEqual("block", evaluate(result.after, "internet", "10.0.10.20", "tcp", 443).action)
        with self.assertRaisesRegex(EditError, "rule 1700000001"):
            self.edit(add, use, {"op": "delete_alias", "name": "ADMINS"})
        self.path.write_bytes(self.edit(add).data)
        self.assertEqual(PFSENSE_XML, self.edit({"op": "delete_alias", "name": "ADMINS"}).text)

    def test_edit_without_changes_is_an_error(self) -> None:
        with self.assertRaisesRegex(EditError, "do not change"):
            self.edit({"op": "enable_rule", "id": "1700000001"})

    def test_alias_update_keeps_details_aligned(self) -> None:
        result = self.edit({"op": "update_alias", "name": "WEB", "values": ["10.0.10.20", "10.0.10.21"]})
        node = result.after.aliases["WEB"].node
        self.assertEqual("10.0.10.20 10.0.10.21", node.findtext("address"))
        self.assertEqual("first||", node.findtext("detail"))

    def test_sections_missing_from_the_file_are_created(self) -> None:
        for root in ("pfsense", "opnsense"):
            self.path.write_text(
                "<%s><interfaces><wan><enable/><ipaddr>203.0.113.1</ipaddr><subnet>24</subnet></wan></interfaces></%s>" % (root, root),
                encoding="utf-8",
            )
            for op in (
                {"op": "add_alias", "name": "NETS", "type": "network", "values": ["10.0.0.0/8"]},
                {"op": "set", "setting": "webgui.port", "value": 8443}, {"op": "set", "setting": "ssh.port", "value": 2222},
                {"op": "set", "setting": "ntp.servers", "value": ["ntp.example.test"]},
                {"op": "set", "setting": "syslog.servers", "value": ["10.0.0.9"]},
                {"op": "add_forward", "forward": {"interface": "wan", "protocol": "tcp", "source": "any", "external_port": "443", "target": "10.0.0.8"}},
                {"op": "add_rule", "rule": {"action": "block", "interface": "wan", "source": "any", "destination": "any", "protocol": "any"}},
            ):
                with self.subTest(root=root, op=op["op"], setting=op.get("setting")):
                    self.assertTrue(self.edit(op).ok)

    def test_disabling_ssh_that_is_not_configured_changes_nothing(self) -> None:
        with self.assertRaisesRegex(EditError, "do not change"):
            self.edit({"op": "set", "setting": "ssh.enabled", "value": False})

    def test_alias_validation(self) -> None:
        base = {"op": "add_alias", "name": "A1", "type": "host", "values": ["10.0.0.5"]}
        for change in (
            {"name": "lan"}, {"name": "bad name"}, {"name": "WEB"}, {"type": "urltable"}, {"values": []},
            {"values": ["10.0.0.5 10.0.0.6"]}, {"values": ["A1"]}, {"type": "port", "values": ["99999"]},
        ):
            with self.subTest(change=change), self.assertRaises(EditError):
                self.edit({**base, **change})

    def test_port_forward_with_linked_rule(self) -> None:
        op = {
            "op": "add_forward", "forward": {
                "interface": "wan", "protocol": "tcp", "source": "198.51.100.0/24", "external_port": "8443",
                "target": "10.0.10.30", "local_port": "443", "description": "Partner API"},
        }
        result = self.edit(op)
        self.assertTrue(result.ok, result.problems)
        self.assertEqual("pass", evaluate(result.after, "198.51.100.9", "firewall", "tcp", 8443, "wan").action)
        self.assertEqual("block", evaluate(result.after, "internet", "firewall", "tcp", 8443).action)
        forward = result.after.forwards[0]
        linked = [r for r in result.after.rules if r.link and r.link == forward.link]
        self.assertEqual(1, len(linked))
        self.path.write_bytes(result.data)
        with self.assertRaisesRegex(EditError, "port forward"):
            self.edit({"op": "delete_rule", "id": linked[0].id})
        gone = self.edit({"op": "delete_forward", "id": forward.id})
        self.assertEqual(PFSENSE_XML, gone.text)
        moved = self.edit({"op": "update_forward", "id": forward.id, "set": {"target": "10.0.10.31"}})
        self.assertEqual("10.0.10.31", [r for r in moved.after.rules if r.link][0].destination)
        off = self.edit({"op": "disable_forward", "id": forward.id})
        self.assertFalse([r for r in off.after.rules if r.link][0].enabled)

    def test_settings(self) -> None:
        result = self.edit(
            {"op": "set", "setting": "ntp.servers", "value": ["0.pool.ntp.org", "1.pool.ntp.org"]},
            {"op": "set", "setting": "syslog.servers", "value": ["10.0.0.50"]},
            {"op": "set", "setting": "ssh.enabled", "value": True},
        )
        self.assertEqual(2, len(result.after.ntp))
        self.assertEqual(["10.0.0.50"], result.after.syslog)
        self.assertTrue(result.after.ssh.enabled)
        self.refused({"op": "set", "setting": "webgui.protocol", "value": "http"}, code="new-findings", message="FW-ADMIN-001")
        with self.assertRaisesRegex(EditError, "system.user"):
            self.edit({"op": "set", "setting": "system.user", "value": "x"})


class OpnsenseEditTests(EditCase):
    def setUp(self) -> None:
        super().setUp()
        self.use(OPNSENSE)

    def test_new_rule_uses_the_current_model_and_sequence(self) -> None:
        rule = {"action": "block", "interface": "opt1", "source": "opt1", "destination": "203.0.113.99", "protocol": "tcp", "port": "25"}
        result = self.edit({"op": "add_rule", "rule": rule, "position": {"after": "0c0c0c0c-0000-4000-8000-000000000002"}})
        self.assertTrue(result.ok, result.problems)
        self.assertEqual([], self.changed_lines(result)[0])
        new = next(r for r in result.after.rules if r.port == "25")
        self.assertTrue(200 < int(new.node.findtext("sequence")) < 300)
        self.assertRegex(new.id, r"^[0-9a-f]{8}-[0-9a-f]{4}-[45][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$")
        self.assertEqual("block", evaluate(result.after, "opt1", "203.0.113.99", "tcp", 25).action)

    def test_adjacent_sequences_are_renumbered(self) -> None:
        text = OPNSENSE.read_text(encoding="utf-8").replace("<sequence>300<", "<sequence>201<")
        self.path.write_text(text, encoding="utf-8")
        rule = {"action": "block", "interface": "opt1", "source": "opt1", "destination": "any", "protocol": "tcp", "port": "25"}
        result = self.edit({"op": "add_rule", "rule": rule, "position": {"before": "0c0c0c0c-0000-4000-8000-000000000003"}})
        order = [(r.description, r.port) for r in result.after.rules if r.interface == "opt1"]
        self.assertEqual([("Isolate DMZ", ""), ("", "25"), ("DMZ to Internet", "")], order)

    def test_icmp_for_ipv6_has_its_own_name(self) -> None:
        rule = {"action": "pass", "interface": "opt1", "source": "any", "destination": "any", "protocol": "icmp", "ip_version": "ipv6"}
        self.assertIn("<protocol>IPV6-ICMP</protocol>", self.edit({"op": "add_rule", "rule": rule}, allow=("new-findings",)).text)

    def test_move_and_disable(self) -> None:
        dmz_out, isolate = "0c0c0c0c-0000-4000-8000-000000000003", "0c0c0c0c-0000-4000-8000-000000000002"
        self.refused({"op": "move_rule", "id": isolate, "position": {"after": dmz_out}}, code="no-effect")
        result = self.edit({"op": "disable_rule", "id": dmz_out})
        self.assertEqual((["            <enabled>1</enabled>\n"], ["            <enabled>0</enabled>\n"]),
                         tuple(x if isinstance(x, list) else [x] for x in self.changed_lines(result)))

    def test_moving_to_another_evaluation_group_is_rejected(self) -> None:
        rule = {"action": "block", "interface": "lan,opt1", "source": "any", "destination": "any", "protocol": "udp", "port": "1900"}
        with self.assertRaisesRegex(EditError, "evaluated"):
            self.edit({"op": "add_rule", "rule": rule, "position": {"after": "0c0c0c0c-0000-4000-8000-000000000003"}})

    def test_alias_and_forward(self) -> None:
        result = self.edit(
            {"op": "add_alias", "name": "PARTNERS", "type": "network", "values": ["198.51.100.0/24"]},
            {"op": "add_forward", "forward": {
                "interface": "wan", "protocol": "tcp", "source": "PARTNERS", "external_port": "9443", "target": "10.0.10.21",
                "local_port": "8443", "description": "Partner API"}},
        )
        self.assertTrue(result.ok, result.problems)
        self.assertEqual("pass", evaluate(result.after, "198.51.100.9", "firewall", "tcp", 9443, "wan").action)
        self.assertEqual("mvc", result.after.aliases["PARTNERS"].store)

    def test_syslog_destination(self) -> None:
        result = self.edit({"op": "set", "setting": "syslog.servers", "value": ["10.0.0.50", "10.0.0.51"]})
        self.assertEqual(["10.0.0.50", "10.0.0.51"], result.after.syslog)
        self.assertIn("<transport>tls4</transport>", result.text)

    def test_legacy_rules_stay_legacy(self) -> None:
        self.path = self.dir / "legacy.xml"
        self.path.write_text(PFSENSE_XML.replace("pfsense>", "opnsense>"), encoding="utf-8")
        ids = [r.id for r in load_firewall(str(self.path)).rules]
        result = self.edit({**ISOLATE, "position": {"before": ids[1]}})
        self.assertTrue(result.ok, result.problems)
        self.assertNotIn("<OPNsense>", result.text)
        self.assertEqual("block", evaluate(result.after, "opt1", "lan", "tcp", 445).action)


class FortigateEditTests(EditCase):
    def setUp(self) -> None:
        super().setUp()
        self.use(FORTIGATE)

    def test_policy_reuses_and_creates_objects(self) -> None:
        rule = {
            "action": "pass", "interface": "internal", "to_interface": "dmz", "source": "internal",
            "destination": "10.1.10.20", "protocol": "tcp", "port": "8443", "description": "Admin to web", "log": True,
        }
        result = self.edit({"op": "add_rule", "rule": rule, "position": {"before": "2"}})
        self.assertTrue(result.ok, result.problems)
        self.assertEqual([], self.changed_lines(result)[0])
        self.assertEqual(["1", "3", "4", "2"], [r.id for r in result.after.rules])
        new = result.after.rules[2]
        self.assertEqual(("lan-net", "web-01"), (new.source, new.destination))
        self.assertEqual("pass", evaluate(result.after, "internal", "10.1.10.20", "tcp", 8443).action)
        self.assertEqual("block", evaluate(result.after, "internal", "10.1.10.20", "tcp", 22).action)
        self.assertIn("move 4 before 2", result.commands)
        self.assertIn("config firewall service custom", result.commands)

    def test_closing_management_on_wan(self) -> None:
        result = self.edit({"op": "set", "setting": "interface.management", "interface": "wan1", "value": ["ping"]})
        self.assertTrue(result.ok, result.problems)
        self.assertEqual({"FW-ADMIN-003", "FW-ADMIN-004"}, {f["rule_id"] for f in result.resolved} & {"FW-ADMIN-003", "FW-ADMIN-004"})
        self.assertEqual((["        set allowaccess ping https ssh\n"], ["        set allowaccess ping\n"]), self.changed_lines(result))
        self.assertIn('edit "wan1"\n        set allowaccess ping\n', result.commands)

    def test_lockout(self) -> None:
        ops = [{"op": "set", "setting": "interface.management", "interface": n, "value": ["ping"]} for n in ("wan1", "internal")]
        self.refused(*ops, code="lockout")

    def test_disable_move_delete(self) -> None:
        off = self.edit({"op": "disable_rule", "id": "2"})
        self.assertEqual(([], ["        set status disable\n"]), self.changed_lines(off))
        moved = self.edit({"op": "move_rule", "id": "2", "position": "first"})
        self.assertEqual(["2", "1", "3"], [r.id for r in moved.after.rules])
        self.assertEqual(sorted(moved.text), sorted(self.path.read_text(encoding="utf-8")))
        gone = self.edit({"op": "delete_rule", "id": "3"})
        self.assertIn("delete 3", gone.commands)

    def test_publish_service(self) -> None:
        op = {"op": "add_forward", "forward": {
            "interface": "wan1", "to_interface": "dmz", "protocol": "tcp", "source": "198.51.100.0/24", "external_port": "9443",
            "target": "10.1.10.20", "local_port": "8443", "description": "Partner API"}}
        result = self.edit(op)
        self.assertTrue(result.ok, result.problems)
        self.assertEqual("pass", evaluate(result.after, "198.51.100.9", "firewall", "tcp", 9443, "wan1").action)
        self.assertEqual("block", evaluate(result.after, "internet", "firewall", "tcp", 9443, "wan1").action)
        self.path.write_bytes(result.data)
        with self.assertRaisesRegex(EditError, "rule 4"):
            self.edit({"op": "delete_forward", "id": result.after.forwards[-1].id})

    def test_quotes_cannot_escape_a_value(self) -> None:
        text = "ends with a backslash \\"
        result = self.edit({"op": "update_rule", "id": "2", "set": {"description": text}})
        self.assertEqual(3, len(result.after.rules))
        self.assertEqual(text, result.after.rules[2].description)
        with self.assertRaisesRegex(EditError, "does not accept"):
            self.edit({"op": "update_rule", "id": "2", "set": {"description": 'x" next edit 99'}})
        with self.assertRaisesRegex(EditError, "control"):
            self.edit({"op": "update_rule", "id": "2", "set": {"description": "a\nend"}})

    def test_missing_target_interface(self) -> None:
        rule = {"action": "pass", "interface": "internal", "source": "any", "destination": "any", "protocol": "any"}
        with self.assertRaisesRegex(EditError, "to_interface"):
            self.edit({"op": "add_rule", "rule": rule})

    def test_address_group(self) -> None:
        add = {"op": "add_alias", "name": "admins", "type": "host", "values": ["10.1.0.5", "10.1.0.6"]}
        result = self.edit(add, {"op": "update_rule", "id": "2", "set": {"source": "admins"}})
        self.assertEqual("block", evaluate(result.after, "internal", "internet", "tcp", 443).action)
        self.assertEqual("pass", evaluate(result.after, "10.1.0.6", "internet", "tcp", 443).action)


class LegacyPlanTests(EditCase):
    def test_apply_keeps_the_original_formatting(self) -> None:
        from secureflow_gate.firewall.changes import Change, apply_changes

        out = self.dir / "out.xml"
        changes = [
            Change("disable", "./filter/rule[1]", "x"), Change("set_text", "./system/webgui/protocol", "x", "http"),
            Change("append", "./system", "x", "<timeservers>a.example</timeservers>"), Change("remove", "./filter/separator", "x"),
        ]
        applied, _ = apply_changes(str(self.path), changes, str(out), confirm=True)
        self.assertEqual(["applied"] * 4, [item["status"] for item in applied])
        expected = PFSENSE_XML.replace("API]]></descr>\n\t\t</rule>", "API]]></descr>\n\t\t\t<disabled></disabled>\n\t\t</rule>")
        expected = expected.replace("<protocol>https<", "<protocol>http<")
        expected = expected.replace("</user>\n", "</user>\n\t\t<timeservers>a.example</timeservers>\n")
        expected = expected.replace("\t\t<separator>\n\t\t\t<wan></wan>\n\t\t</separator>\n", "")
        self.assertEqual(expected.encode("utf-8"), out.read_bytes())


class CliTests(EditCase):
    def cli(self, *args):
        return run_cli_in_process(*args, cwd=self.dir)

    def write_request(self, *operations) -> None:
        (self.dir / "edit.json").write_text(json.dumps(self.request(*operations)), encoding="utf-8")

    def test_show_gives_the_agent_what_an_edit_needs(self) -> None:
        shown = self.cli("show-firewall", "--config", "config.xml")
        self.assertEqual(0, shown.returncode, shown.stderr)
        data = json.loads(shown.stdout)
        self.assertEqual(load_firewall(str(self.path)).config.sha256, data["config_sha256"])
        self.assertEqual("1700000001", data["rules"][0]["id"])
        self.assertNotIn("SYNTHETICSECRET", shown.stdout)

    def test_packet_question(self) -> None:
        args = ("test-firewall", "--config", "config.xml", "--from", "opt1", "--to", "lan", "--protocol", "tcp", "--port", "445")
        self.assertIn("pass", self.cli(*args).stdout)
        self.assertEqual(1, self.cli(*args, "--expect", "block").returncode)
        self.assertEqual(0, self.cli(*args, "--expect", "pass").returncode)

    def test_preview_then_confirm(self) -> None:
        self.write_request(ISOLATE)
        args = ("edit-firewall", "--config", "config.xml", "--edits", "edit.json", "--output", "new.xml")
        preview = self.cli(*args)
        self.assertEqual(0, preview.returncode, preview.stderr)
        self.assertFalse((self.dir / "new.xml").exists())
        digest = self.edit(ISOLATE).sha256
        self.assertIn(digest, preview.stdout)
        written = self.cli(*args, "--confirm", digest, "--report", "record.json")
        self.assertEqual(0, written.returncode, written.stderr)
        record = json.loads((self.dir / "record.json").read_text(encoding="utf-8"))
        self.assertEqual((True, digest), (record["written"], record["result_sha256"]))
        self.assertEqual("block", evaluate(load_firewall(str(self.dir / "new.xml")), "opt1", "lan", "tcp", 445).action)

    def test_refusal_exits_one(self) -> None:
        self.write_request(GuardrailTests.OPEN)
        result = self.cli("edit-firewall", "--config", "config.xml", "--edits", "edit.json")
        self.assertEqual(1, result.returncode)
        self.assertIn("FW-RULE-003", result.stdout)

    def test_plan_produces_a_valid_edit_for_every_vendor(self) -> None:
        for source, fixed in ((FIXTURES / "pfsense-vulnerable.xml", "FW-RULE-001"), (FORTIGATE, "FW-ADMIN-003")):
            self.use(source)
            plan = self.cli("plan-firewall", "--config", self.path.name, "--edits", "edit.json")
            self.assertEqual(1, plan.returncode, plan.stderr)
            request = json.loads((self.dir / "edit.json").read_text(encoding="utf-8"))
            result = prepare_edit(str(self.path), request)
            self.assertTrue(result.ok, result.problems)
            self.assertIn(fixed, [f["rule_id"] for f in result.resolved])


if __name__ == "__main__":
    unittest.main()
