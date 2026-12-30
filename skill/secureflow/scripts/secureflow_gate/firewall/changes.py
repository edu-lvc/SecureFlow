"""Plan and apply firewall configuration changes.

All mutations are explicit, logged and require a backup.  APPLY mode is the only
mode that writes a new configuration file; AUDIT and PLAN are read-only.
"""

from __future__ import annotations

import re
import shutil
import xml.etree.ElementTree as ET
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from .model import FirewallConfig, FirewallError
from .pfsense import analyze_pfsense, parse_pfsense
from .reports import build_report


class ChangeError(FirewallError):
    pass


@dataclass
class Change:
    action: str  # one of _ACTIONS
    xpath: str
    description: str
    value: str = ""
    attribute: str = ""
    rationale: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "action": self.action,
            "xpath": self.xpath,
            "description": self.description,
            "value": self.value,
            "attribute": self.attribute,
            "rationale": self.rationale,
        }


_ACTIONS = ("set_text", "append", "disable", "remove", "manual")
_CHANGE_FIELDS = ("action", "xpath", "description", "value", "attribute", "rationale")
_NTP_SERVERS = "0.pool.ntp.org 1.pool.ntp.org"

# Rules that expose a service are disabled in place instead of removed: the change is
# reversible from the pfSense UI and keeps the original definition for review.
_DISABLE_RULES = {
    "FW-ADMIN-003": "Disable the WAN rule that reaches SSH on the firewall.",
    "FW-ADMIN-004": "Disable the WAN rule that reaches the WebGUI.",
    "FW-RULE-001": "Disable the overly permissive WAN allow rule.",
    "FW-RULE-002": "Disable the any-to-internal allow rule.",
    "FW-RULE-003": "Disable the rule exposing a sensitive administrative port.",
    "FW-RULE-006": "Disable the WAN allow rule that has no port restriction.",
    "FW-NAT-001": "Disable the port forward to a sensitive administrative port.",
}


def change_from_dict(entry: Any) -> Change:
    """Build a Change from untrusted JSON."""
    if not isinstance(entry, dict):
        raise ChangeError("Each planned change must be an object.")
    unknown = sorted(set(entry) - set(_CHANGE_FIELDS))
    if unknown:
        raise ChangeError("Planned change has unknown fields: %s" % ", ".join(unknown))
    values = {key: entry.get(key, "") for key in _CHANGE_FIELDS}
    if not all(isinstance(value, str) for value in values.values()):
        raise ChangeError("Planned change fields must be strings.")
    if values["action"] not in _ACTIONS or not values["xpath"]:
        raise ChangeError("Planned change needs an xpath and one of these actions: %s" % ", ".join(_ACTIONS))
    return Change(**values)


def _finding_to_changes(config: FirewallConfig, finding: Any) -> List[Change]:
    rule_id = finding.rule_id
    rationale = finding.remediation
    # Context-aware findings must not auto-generate disruptive changes:
    # low/medium sensitive-port findings describe legitimate internal access.
    if rule_id == "FW-RULE-003" and finding.severity not in ("critical", "high"):
        return []
    if rule_id in _DISABLE_RULES:
        return [
            Change(action="disable", xpath=locator, description=_DISABLE_RULES[rule_id], rationale=rationale)
            for locator in finding.locators
        ]
    if rule_id == "FW-ADMIN-001":
        return [
            Change(
                action="set_text",
                xpath="./system/webgui/protocol",
                value="https",
                description="Change WebGUI protocol to HTTPS.",
                rationale=rationale,
            )
        ]
    if rule_id == "FW-VPN-001":
        return [
            Change(
                action="set_text",
                xpath=locator + "/mode",
                value="main",
                description="Change IPsec phase 1 mode from aggressive to main. The remote peer must match.",
                rationale=rationale,
            )
            for locator in finding.locators
        ]
    if rule_id == "FW-LOG-001":
        return [
            Change(
                action="manual",
                xpath="./syslog/remoteserver",
                description="Set the address of your log collector in Status > System Logs > Settings.",
                rationale=rationale,
            )
        ]
    if rule_id in ("FW-LOG-003", "FW-LOG-004"):
        for xpath in ("./ntp/timeservers", "./system/timeservers"):
            if config.find(xpath) is not None:
                return [
                    Change(
                        action="set_text",
                        xpath=xpath,
                        value=_NTP_SERVERS,
                        description="Configure NTP time servers.",
                        rationale=rationale,
                    )
                ]
        parent = "./system" if config.find("system") is not None else "."
        return [
            Change(
                action="append",
                xpath=parent,
                value="<timeservers>%s</timeservers>" % _NTP_SERVERS
                if parent != "."
                else "<ntp><timeservers>%s</timeservers></ntp>" % _NTP_SERVERS,
                description="Configure NTP time servers.",
                rationale=rationale,
            )
        ]
    return []


def plan_changes(config: FirewallConfig, outcomes: List[Tuple[str, Any]]) -> List[Change]:
    """Generate a conservative change set from analyzer findings."""
    changes: List[Change] = []
    seen: set = set()
    for _control_id, outcome in outcomes:
        for finding in outcome.findings:
            for change in _finding_to_changes(config, finding):
                key = (change.action, change.xpath, change.value)
                if key in seen:
                    continue
                seen.add(key)
                changes.append(change)
    return changes


def _find_element(root: ET.Element, xpath: str) -> Optional[ET.Element]:
    if xpath == ".":
        return root
    if not xpath.startswith("./"):
        xpath = "./" + xpath.lstrip("/")
    try:
        return root.find(xpath)
    except (SyntaxError, KeyError):
        return None


def _find_parent(root: ET.Element, element: ET.Element) -> Optional[ET.Element]:
    for parent in root.iter():
        for child in parent:
            if child is element:
                return parent
    return None


def apply_changes(
    input_path: str,
    changes: List[Change],
    output_path: str,
    backup_path: Optional[str] = None,
    confirm: bool = False,
) -> Tuple[List[Dict[str, Any]], str]:
    """Apply changes to a pfSense XML file.

    Returns the list of applied changes and the path to the written file.
    If confirm is False, no file is written and ChangeError is raised.
    """
    if not confirm:
        raise ChangeError(
            "Changes were not applied. Use --confirm to apply after reviewing the plan."
        )

    config_path = Path(input_path)
    out_path = Path(output_path)
    if not config_path.is_file():
        raise ChangeError("Input configuration not found: %s" % input_path)

    if out_path.resolve() == config_path.resolve():
        raise ChangeError("Refusing to overwrite the input configuration: %s" % input_path)
    # Parse with the auditor's own checks before anything is written.
    root = parse_pfsense(input_path).root

    if backup_path:
        backup_target = Path(backup_path)
    else:
        backup_target = out_path.with_suffix(out_path.suffix + ".bak")
    if backup_target.resolve() == config_path.resolve():
        raise ChangeError("Backup path must differ from the input configuration.")
    backup_target.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(str(config_path), str(backup_target))

    applied: List[Dict[str, Any]] = []

    # Resolve every target first so that appends and removals cannot shift positions.
    resolved = [(change, _find_element(root, change.xpath)) for change in changes]
    for change, element in resolved:
        if change.action == "manual":
            applied.append(
                {**change.to_dict(), "status": "manual", "reason": "Needs a site-specific value; not applied."}
            )
            continue
        if element is None and change.action != "append":
            applied.append(
                {
                    **change.to_dict(),
                    "status": "skipped",
                    "reason": "Target element not found.",
                }
            )
            continue

        if change.action == "set_text":
            element.text = change.value
        elif change.action == "disable":
            if element.find("disabled") is None:
                ET.SubElement(element, "disabled")
        elif change.action == "append":
            parent = element
            if parent is None:
                applied.append({**change.to_dict(), "status": "skipped", "reason": "Parent not found."})
                continue
            if re.search(r"<!DOCTYPE|<!ENTITY", change.value, re.IGNORECASE):
                applied.append({**change.to_dict(), "status": "skipped", "reason": "Entity declarations are not accepted."})
                continue
            try:
                new_elem = ET.fromstring(change.value)
            except ET.ParseError as exc:
                applied.append({**change.to_dict(), "status": "skipped", "reason": "Invalid XML value: %s" % exc})
                continue
            parent.append(new_elem)
        elif change.action == "remove":
            parent = _find_parent(root, element)
            if parent is None:
                applied.append({**change.to_dict(), "status": "skipped", "reason": "Cannot determine parent."})
                continue
            parent.remove(element)
        else:
            applied.append({**change.to_dict(), "status": "skipped", "reason": "Unknown action."})
            continue

        applied.append({**change.to_dict(), "status": "applied"})

    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(_pretty_xml(root), encoding="utf-8")
    return applied, str(out_path.resolve())


def _pretty_xml(root: ET.Element) -> str:
    # Minimal pretty printing without external dependencies.
    ET.indent(root, space="  ")
    declaration = '<?xml version="1.0" encoding="utf-8"?>'
    return declaration + "\n" + ET.tostring(root, encoding="unicode") + "\n"


def audit_and_plan(config_path: str) -> Tuple[FirewallConfig, List[Tuple[str, Any]], List[Change]]:
    config = parse_pfsense(config_path)
    outcomes = analyze_pfsense(config)
    changes = plan_changes(config, outcomes)
    return config, outcomes, changes


def apply_plan_and_verify(
    input_path: str,
    changes: List[Change],
    output_path: str,
    backup_path: Optional[str] = None,
    confirm: bool = False,
) -> Tuple[List[Dict[str, Any]], str, Dict[str, Any]]:
    """Apply a plan and re-audit the resulting configuration.

    Returns (applied_changes, output_path, verification_report).
    """
    applied, written_path = apply_changes(input_path, changes, output_path, backup_path, confirm)
    new_config = parse_pfsense(written_path)
    new_outcomes = analyze_pfsense(new_config)
    new_report = build_report(new_config, new_outcomes, operation="verify")
    return applied, written_path, new_report
