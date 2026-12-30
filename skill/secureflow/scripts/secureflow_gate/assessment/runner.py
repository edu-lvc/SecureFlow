"""Runs every auditor of a workspace and normalizes the results into one record."""

from __future__ import annotations

import datetime as _dt
import hashlib
import secrets
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

from .. import __version__
from ..agents.audit import audit_agent, discover
from ..agents.probes import audit_probes, load_manifest
from ..agents.trace import audit_trace
from ..engine import run_scan
from ..firewall import VENDORS as FIREWALL_KINDS
from ..firewall import load_firewall
from ..firewall.analyzer import analyze_firewall
from ..firewall.reports import LIMITATIONS as FIREWALL_LIMITATIONS
from ..model import Check, ControlOutcome, Status, worst_status
from ..outcome import AuditResult
from ..policy import Policy, apply_policy, load_policy
from ..report import canonical_json
from ..scanner import scan_tree
from ..wazuh.config import audit_wazuh
from .workspace import Target, Workspace

ASSESSMENT_SCHEMA = "secureflow.assessment/v1"
METHOD = (
    "Read-only analysis of declared inputs. Each check records PASS, FAIL, UNVERIFIED or NOT_APPLICABLE with the "
    "evidence it used. A check passes only when it ran and found no violation; missing input is UNVERIFIED. "
    "The status of a control, target and assessment is the worst status below it."
)

_FIREWALL_TITLES = {
    "admin-exposure": "Administration exposure",
    "rule-permissiveness": "Firewall rules",
    "nat-security": "Port forwards",
    "segmentation": "Network segmentation",
    "logging-ntp": "Logging and time",
    "vpn-security": "VPN configuration",
    "interface-security": "Interfaces",
    "ipv6-security": "IPv6",
}


# --- sources -------------------------------------------------------------------------------


def _file_entry(workspace: Workspace, path: Path) -> Dict[str, Any]:
    digest = hashlib.sha256()
    size = 0
    with path.open("rb") as handle:
        for block in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(block)
            size += len(block)
    return {"path": workspace.relative(path), "sha256": digest.hexdigest(), "size": size}


def collect_sources(workspace: Workspace, target: Target) -> List[Dict[str, Any]]:
    """Hash every input the auditor of this target reads. Used now and at verification."""
    if target.kind == "application":
        files, _, _ = scan_tree(str(target.path))
        return [
            {"path": workspace.relative(target.path / item.relpath), "sha256": item.sha256, "size": item.size}
            for item in files
        ]
    if target.kind == "agent":
        _, entries, _ = discover(target.path)
        return [{**item, "path": workspace.relative(target.path / item["path"])} for item in entries]
    paths = [target.path]
    if target.policy:
        paths.append(target.policy)
    if target.trace:
        paths.append(target.trace)
        paths += [target.path.parent / probe["file"] for probe in load_manifest(str(target.path))["probes"]]
    return [_file_entry(workspace, path) for path in paths if path.is_file()]


def policy_source(workspace: Workspace) -> Optional[Dict[str, Any]]:
    """The accepted-risk policy decides results too, so it is tracked like an input."""
    return _file_entry(workspace, workspace.policy) if workspace.policy and workspace.policy.is_file() else None


def _expiry(created: _dt.datetime, days: int, targets: Sequence[Dict[str, Any]]) -> _dt.datetime:
    """Evidence lifetime, cut short when a risk accepted by policy expires earlier."""
    limits = [created + _dt.timedelta(days=days)]
    for target in targets:
        for finding in target["suppressed_findings"]:
            last_day = _dt.date.fromisoformat(finding["suppression"]["expires"])
            if last_day < limits[0].date():
                limits.append(_dt.datetime.combine(last_day, _dt.time(), _dt.timezone.utc) + _dt.timedelta(days=1))
    return min(limits)


# --- auditors ------------------------------------------------------------------------------


def _audit_firewall(target: Target) -> AuditResult:
    model = load_firewall(str(target.path), target.kind, target.vdom)
    outcomes: List[Tuple[str, str, ControlOutcome]] = []
    for control_id, outcome in analyze_firewall(model):
        for item in [e for check in outcome.checks for e in check.evidence] + [f.evidence for f in outcome.findings]:
            item.path = target.path.name
        by_rule: Dict[str, List[Any]] = {}
        for finding in outcome.findings:
            by_rule.setdefault(finding.rule_id, []).append(finding)
        for rule_id, hits in sorted(by_rule.items()):
            outcome.checks.append(
                Check(
                    id=rule_id, title=hits[0].title, status=worst_status([hit.result for hit in hits]),
                    detail="%d finding(s)." % len(hits), evidence=[hit.evidence for hit in hits[:5]], rule_ids=[rule_id],
                )
            )
        outcomes.append((control_id, _FIREWALL_TITLES.get(control_id, control_id), outcome))
    details = {"version": model.version or "unknown", "hostname": model.config.hostname}
    return AuditResult(outcomes, list(FIREWALL_LIMITATIONS), details)


def _from_audit(result: AuditResult, policy: Optional[Policy]) -> Dict[str, Any]:
    outcomes, suppressed, warnings = apply_policy([outcome for _, _, outcome in result.outcomes], policy)
    controls = [
        {
            "id": control_id, "title": title, "status": outcome.status.value, "reason": outcome.reason,
            "checks": [check.to_dict() for check in outcome.checks],
        }
        for (control_id, title, _), outcome in zip(result.outcomes, outcomes)
    ]
    return {
        "controls": controls,
        "findings": [finding.to_dict() for outcome in outcomes for finding in outcome.findings],
        "suppressed_findings": [finding.to_dict() for finding in suppressed],
        "limitations": result.limitations,
        "details": result.details,
        "warnings": warnings + (policy.warnings if policy else []),
    }


def _from_scan(target: Target, policy: Optional[Path]) -> Dict[str, Any]:
    report = run_scan(str(target.path), target.profile, policy_path=str(policy) if policy else None)
    scan = report["scan"]
    return {
        "controls": report["controls"],
        "findings": report["findings"],
        "suppressed_findings": report["suppressed_findings"],
        "limitations": report["limitations"],
        "details": {"profile": scan["profile"], "files_scanned": scan["files_scanned"], "files_skipped": scan["files_skipped"]},
        "warnings": scan["warnings"],
    }


def _assess_target(workspace: Workspace, target: Target, policy: Optional[Policy]) -> Dict[str, Any]:
    result: Dict[str, Any] = {
        "id": target.id, "kind": target.kind, "path": workspace.relative(target.path),
        "base": workspace.relative(target.base), "description": target.description, "error": None,
        "controls": [], "findings": [], "suppressed_findings": [], "limitations": [], "details": {}, "warnings": [],
        "sources": [],
    }
    try:
        result["sources"] = collect_sources(workspace, target)
        if target.kind == "application":
            result.update(_from_scan(target, workspace.policy))
        else:
            if target.kind in FIREWALL_KINDS:
                audit = _audit_firewall(target)
            elif target.kind == "wazuh":
                audit = audit_wazuh(str(target.path))
            elif target.kind == "agent":
                audit = audit_agent(str(target.path))
            elif target.kind == "agent-trace":
                audit = audit_trace(str(target.path), str(target.policy))
            else:
                audit = audit_probes(str(target.path), str(target.trace))
            result.update(_from_audit(audit, policy))
    except (ValueError, OSError, RuntimeError) as exc:
        # One unreadable input must not hide the results of the others. The target stays
        # UNVERIFIED and the message is part of the record.
        result["error"] = str(exc).replace(str(workspace.root), ".")
        result["status"] = Status.UNVERIFIED.value
        return result
    result["findings"].sort(key=lambda f: (f["evidence"]["path"], f["evidence"]["line"], f["rule_id"]))
    statuses = [Status.parse(control["status"]) for control in result["controls"]]
    result["status"] = worst_status(statuses).value
    return result


# --- record --------------------------------------------------------------------------------


def _count(items: Sequence[str]) -> Dict[str, int]:
    counts: Dict[str, int] = {}
    for item in items:
        counts[item] = counts.get(item, 0) + 1
    return counts


def run_assessment(
    workspace: Workspace, profile: Optional[str] = None, now: Optional[_dt.datetime] = None
) -> Dict[str, Any]:
    created = (now or _dt.datetime.now(_dt.timezone.utc)).astimezone(_dt.timezone.utc).replace(microsecond=0)
    selected = workspace.select(profile)
    policy = load_policy(str(workspace.policy), today=created.date()) if workspace.policy else None
    targets = [_assess_target(workspace, target, policy) for target in selected]
    findings = [finding for target in targets for finding in target["findings"]]
    controls = [control for target in targets for control in target["controls"]]
    record = {
        "schema_version": ASSESSMENT_SCHEMA,
        "id": "SFA-%s-%s" % (created.strftime("%Y%m%dT%H%M%SZ"), secrets.token_hex(4)),
        "created_at": created.isoformat(),
        "expires_at": _expiry(created, workspace.evidence_ttl_days, targets).isoformat(),
        "tool": {"name": "secureflow", "version": __version__},
        "workspace": {"name": workspace.name, "owner": workspace.owner, "scope": workspace.scope},
        "profile": profile,
        "policy": policy_source(workspace),
        "method": METHOD,
        "summary": {
            "overall_status": worst_status([Status.parse(target["status"]) for target in targets]).value,
            "status_counts": {status.value: sum(1 for c in controls if c["status"] == status.value) for status in Status},
            "severity_counts": _count([f["severity"] for f in findings if f["result"] == Status.FAIL.value]),
            "finding_count": sum(1 for f in findings if f["result"] == Status.FAIL.value),
            "review_count": sum(1 for f in findings if f["result"] == Status.UNVERIFIED.value),
            "suppressed_count": sum(len(target["suppressed_findings"]) for target in targets),
            "error_count": sum(1 for target in targets if target["error"]),
        },
        "targets": targets,
    }
    # Identical inputs and tool version give the same value, whatever the time of the run.
    stable = {"tool": record["tool"], "workspace": record["workspace"], "profile": profile, "targets": targets}
    record["result_sha256"] = hashlib.sha256(canonical_json(stable).encode("utf-8")).hexdigest()
    return record
