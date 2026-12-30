"""Shared building blocks for auditors that report through the check catalog."""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

from .catalog import get_check
from .model import Check, ControlOutcome, Evidence, Finding, Status, snippet_hash, worst_status

MAX_FINDINGS_PER_CHECK = 100
_SNIPPET_LENGTH = 300


@dataclass
class AuditResult:
    """Outcome of one auditor over one target."""

    outcomes: List[Tuple[str, str, ControlOutcome]]
    limitations: List[str]
    details: Dict[str, Any] = field(default_factory=dict)


def source_entry(path: str, data: bytes) -> Dict[str, Any]:
    return {"path": path, "sha256": hashlib.sha256(data).hexdigest(), "size": len(data)}


def make_evidence(path: str, line: int, snippet: str, language: str = "text") -> Evidence:
    """Build evidence from an already redacted snippet."""
    text = " ".join(snippet.split())
    if len(text) > _SNIPPET_LENGTH:
        text = text[: _SNIPPET_LENGTH - 3] + "..."
    return Evidence(
        path=path, line=max(1, line), column=1, snippet=text, snippet_sha256=snippet_hash(text), language=language
    )


class ControlBuilder:
    """Collects check results for one control.

    A check passes only when :meth:`evaluated` says it ran and no finding was recorded
    for it. Nothing passes by omission.
    """

    def __init__(self, control_id: str, title: str, absent: str = "The input has nothing this control applies to.") -> None:
        self.id = control_id
        self._absent = absent
        self.title = title
        self._evaluated: Dict[str, Tuple[str, List[Evidence]]] = {}
        self._findings: Dict[str, List[Finding]] = {}
        self._overflow: Dict[str, int] = {}
        self._notes: List[Check] = []

    def evaluated(self, check_id: str, detail: str, evidence: Sequence[Evidence] = ()) -> None:
        self._evaluated[check_id] = (detail, list(evidence))

    def note(self, check_id: str, title: str, status: Status, detail: str) -> None:
        """Record a check that has no catalog entry, such as missing input."""
        self._notes.append(Check(id=check_id, title=title, status=status, detail=detail))

    def finding(
        self,
        check_id: str,
        evidence: Evidence,
        message: Optional[str] = None,
        result: Status = Status.FAIL,
        severity: Optional[str] = None,
    ) -> None:
        definition = get_check(check_id)
        bucket = self._findings.setdefault(check_id, [])
        if len(bucket) >= MAX_FINDINGS_PER_CHECK:
            self._overflow[check_id] = self._overflow.get(check_id, 0) + 1
            # The list is capped, but a failure must never be hidden behind items to review.
            position = next((i for i, item in enumerate(bucket) if item.result != Status.FAIL), None)
            if result != Status.FAIL or position is None:
                return
            del bucket[position]
        bucket.append(
            Finding(
                rule_id=check_id,
                control=self.id,
                title=definition["title"],
                severity=severity or definition["severity"],
                confidence="high" if result == Status.FAIL else "medium",
                result=result,
                message=message or definition["description"],
                remediation=definition["remediation"],
                cwe=list(definition["cwe"]),
                asvs=[],
                owasp=list(definition["owasp"]),
                evidence=evidence,
            )
        )

    def build(self) -> Tuple[str, str, ControlOutcome]:
        checks: List[Check] = list(self._notes)
        findings: List[Finding] = []
        for check_id in sorted(set(self._evaluated) | set(self._findings)):
            title = get_check(check_id)["title"]
            hits = self._findings.get(check_id, [])
            if hits:
                extra = self._overflow.get(check_id, 0)
                detail = "%d finding(s)." % (len(hits) + extra)
                if extra:
                    detail += " The first %d are listed." % len(hits)
                checks.append(
                    Check(
                        id=check_id,
                        title=title,
                        status=worst_status([item.result for item in hits]),
                        detail=detail,
                        evidence=[item.evidence for item in hits[:5]],
                        rule_ids=[check_id],
                    )
                )
                findings.extend(hits)
            else:
                detail, evidence = self._evaluated[check_id]
                checks.append(
                    Check(
                        id=check_id, title=title, status=Status.PASS, detail=detail,
                        evidence=evidence[:5], rule_ids=[check_id],
                    )
                )
        if not checks:
            checks.append(Check(id="surface", title="Applicable input", status=Status.NOT_APPLICABLE, detail=self._absent))
        status = worst_status([check.status for check in checks])
        return self.id, self.title, ControlOutcome(status, _reason(status, checks), checks, findings)


def _reason(status: Status, checks: Sequence[Check]) -> str:
    if status == Status.NOT_APPLICABLE:
        return checks[0].detail if checks else "Nothing to evaluate for this control was found."
    if status == Status.PASS:
        return "%d check(s) passed." % sum(1 for check in checks if check.status == Status.PASS)
    names = [check.title for check in checks if check.status == status]
    label = "Failed" if status == Status.FAIL else "Needs review"
    return "%s: %s." % (label, "; ".join(names))


def read_input(path: str, error: type, label: str, limit: int = 32 * 1024 * 1024) -> bytes:
    target = Path(path)
    if not target.is_file():
        raise error("%s not found: %s" % (label, path))
    if target.stat().st_size > limit:
        raise error("%s is larger than %d MiB: %s" % (label, limit // (1024 * 1024), path))
    return target.read_bytes()
