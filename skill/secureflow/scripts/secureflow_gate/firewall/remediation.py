"""Turns audit findings into an edit request that works for every supported vendor."""

from __future__ import annotations

from typing import Any, Dict, List, Tuple

from ..model import Status
from .analyzer import analyze_firewall
from .edit import EDIT_SCHEMA
from .ir import Firewall

_NTP_SERVERS = ["0.pool.ntp.org", "1.pool.ntp.org"]
_DISABLE = ("FW-ADMIN-003", "FW-ADMIN-004", "FW-RULE-001", "FW-RULE-002", "FW-RULE-003", "FW-RULE-006", "FW-NAT-001")
_MANUAL = {
    "FW-ADMIN-006": "Enable a second factor or trusted hosts for the administrator on the unit.",
    "FW-ADMIN-007": "Enable strong-crypto and TLS 1.2 or later on the unit after checking old clients.",
    "FW-RULE-008": "Choose an intrusion prevention sensor and set it with update_rule (field ips_sensor).",
    "FW-LOG-001": "Set the address of your log collector (setting syslog.servers).",
    "FW-LOG-002": "Set the address of your log collector (setting syslog.servers).",
    "FW-RULE-007": "Decide whether the hidden rule should win, then move it with move_rule or delete it.",
    "FW-SEG-002": "Add a block rule from the DMZ to the internal network before the broad allow rule.",
    "FW-SEG-003": "Add a block rule from the guest network to the internal network before the broad allow rule.",
    "FW-SEG-004": "Decide whether the segment needs the LAN. If not, add a block rule before the broad allow rule.",
    "FW-VPN-001": "Change the IPsec phase 1 mode together with the remote peer.",
}


def build_edit_request(model: Firewall) -> Tuple[Dict[str, Any], List[str]]:
    """Return a conservative request and the findings that need a human decision.

    Rules are disabled, not deleted: the change is easy to revert and the definition stays
    available for review.
    """
    rules = {model.config.locator(rule.node): rule.id for rule in model.rules}
    forwards = {model.config.locator(item.node): item.id for item in model.forwards}
    interfaces = {model.config.locator(item.node): item for item in model.interfaces}
    operations: List[Dict[str, Any]] = []
    manual: List[str] = []
    management: Dict[str, List[str]] = {}

    def add(operation: Dict[str, Any]) -> None:
        if operation not in operations:
            operations.append(operation)

    for _, outcome in analyze_firewall(model):
        for finding in outcome.findings:
            code = finding.rule_id
            if code in _MANUAL:
                manual.append("%s: %s" % (code, _MANUAL[code]))
            elif code == "FW-ADMIN-001":
                add({"op": "set", "setting": "webgui.protocol", "value": "https"})
            elif code in ("FW-LOG-003", "FW-LOG-004"):
                add({"op": "set", "setting": "ntp.servers", "value": _NTP_SERVERS})
            elif code == "FW-ADMIN-005" or code in _DISABLE and finding.result == Status.FAIL:
                for locator in finding.locators:
                    if locator in rules:
                        add({"op": "disable_rule", "id": rules[locator]})
                    elif locator in forwards:
                        add({"op": "disable_forward", "id": forwards[locator]})
                    elif locator in interfaces:
                        item = interfaces[locator]
                        left = management.setdefault(item.name, list(item.management or ()))
                        unwanted = ("telnet",) if code == "FW-ADMIN-005" else ("https", "http", "ssh", "telnet")
                        management[item.name] = [service for service in left if service not in unwanted]
    for name, services in management.items():
        add({"op": "set", "setting": "interface.management", "interface": name, "value": services})
    request = {
        "schema_version": EDIT_SCHEMA,
        "config_sha256": model.config.sha256,
        **({"vdom": model.config.vdom} if getattr(model.config, "vdom", "") else {}),
        "reason": "Remediation of SecureFlow audit findings",
        "operations": operations,
    }
    return request, list(dict.fromkeys(manual))
