"""Export assessment results as Wazuh events, with rules that alert on them.

Events are JSON lines for a ``localfile`` entry with ``log_format`` json. The rules use the
JSON decoder of Wazuh and dynamic fields. Snippets stay in SecureFlow; an event carries the
location of the evidence, not its content.
"""

from __future__ import annotations

from typing import Any, Dict, List

_LEVELS = (("low", "^low$|^info$", 4), ("medium", "^medium$", 7), ("high", "^high$", 10), ("critical", "^critical$", 12))


def build_events(record: Dict[str, Any]) -> List[Dict[str, Any]]:
    common = {
        "assessment_id": record["id"],
        "workspace": record["workspace"]["name"],
        "assessed_at": record["created_at"],
    }
    events = []
    for target in record["targets"]:
        for finding in target.get("findings", []):
            evidence = finding.get("evidence", {})
            events.append({"secureflow": {
                "event": "finding", **common, "target": target["id"], "kind": target["kind"],
                "rule_id": finding["rule_id"], "control": finding["control"], "title": finding["title"],
                "severity": finding["severity"], "result": finding["result"], "fingerprint": finding["fingerprint"],
                "path": evidence.get("path", ""), "line": evidence.get("line", 0),
            }})
    events.append({"secureflow": {
        "event": "assessment", **common, "status": record["summary"]["overall_status"],
        "finding_count": record["summary"]["finding_count"],
    }})
    return events


def render_rules(base_id: int = 100600) -> str:
    """Render a rule file. Custom Wazuh rules conventionally use ids from 100000 to 120000."""
    if not 100000 <= base_id <= 119990:
        raise ValueError("Wazuh rule base must be between 100000 and 119990")
    lines = [
        "<!-- SecureFlow assessment events. Load with a localfile entry that uses log_format json. -->",
        '<group name="secureflow,security_assessment,">',
        '  <rule id="%d" level="0">' % base_id,
        "    <decoded_as>json</decoded_as>",
        '    <field name="secureflow.event">^finding$|^assessment$</field>',
        "    <description>SecureFlow event.</description>",
        "  </rule>",
    ]

    def rule(offset: int, level: int, fields: Dict[str, str], description: str) -> None:
        lines.append('  <rule id="%d" level="%d">' % (base_id + offset, level))
        lines.append("    <if_sid>%d</if_sid>" % base_id)
        for name, pattern in fields.items():
            lines.append('    <field name="secureflow.%s">%s</field>' % (name, pattern))
        lines.append("    <description>%s</description>" % description)
        lines.append("  </rule>")

    for offset, (label, pattern, level) in enumerate(_LEVELS, 1):
        rule(offset, level, {"event": "^finding$", "result": "^FAIL$", "severity": pattern},
             "SecureFlow %s finding on $(secureflow.target): $(secureflow.title) [$(secureflow.rule_id)]" % label)
    rule(5, 3, {"event": "^finding$", "result": "^UNVERIFIED$"},
         "SecureFlow item to review on $(secureflow.target): $(secureflow.title) [$(secureflow.rule_id)]")
    rule(6, 8, {"event": "^assessment$", "status": "^FAIL$"},
         "SecureFlow assessment of $(secureflow.workspace) failed with $(secureflow.finding_count) findings")
    rule(7, 3, {"event": "^assessment$", "status": "^PASS$|^UNVERIFIED$|^NOT_APPLICABLE$"},
         "SecureFlow assessment of $(secureflow.workspace) finished: $(secureflow.status)")
    lines.append("</group>")
    return "\n".join(lines) + "\n"
