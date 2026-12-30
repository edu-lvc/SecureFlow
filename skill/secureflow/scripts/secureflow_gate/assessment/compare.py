"""Compares two assessment records."""

from __future__ import annotations

from typing import Any, Dict, List, Tuple

_SUMMARY_KEYS = ("rule_id", "control", "title", "severity", "result", "message")


def _identity(target: str, finding: Dict[str, Any]) -> Tuple[str, str, str, str]:
    # The line is left out on purpose: code that only moved is not a new finding.
    evidence = finding["evidence"]
    return target, finding["rule_id"], evidence["path"], evidence["snippet_sha256"]


def _group(targets: Dict[str, Dict[str, Any]], names) -> Dict[Tuple[str, str, str, str], List[Dict[str, Any]]]:
    groups: Dict[Tuple[str, str, str, str], List[Dict[str, Any]]] = {}
    for name in names:
        for finding in targets[name]["findings"]:
            groups.setdefault(_identity(name, finding), []).append(finding)
    return groups


def _summary(target: str, finding: Dict[str, Any]) -> Dict[str, Any]:
    evidence = finding["evidence"]
    return {"target": target, **{key: finding[key] for key in _SUMMARY_KEYS}, "path": evidence["path"], "line": evidence["line"]}


def compare_records(base: Dict[str, Any], head: Dict[str, Any]) -> Dict[str, Any]:
    old = {target["id"]: target for target in base["targets"]}
    new = {target["id"]: target for target in head["targets"]}
    # A target that was not evaluated in the newer record proves nothing about old findings.
    comparable = [name for name in new if not new[name]["error"]]
    not_evaluated = sorted(name for name in old if name not in comparable)
    before = _group(old, [name for name in old if name in comparable])
    after = _group(new, comparable)
    introduced, resolved = [], []
    persisting = 0
    for key in sorted(set(before) | set(after)):
        was, now = before.get(key, []), after.get(key, [])
        shared = min(len(was), len(now))
        persisting += shared
        introduced += [_summary(key[0], finding) for finding in now[shared:]]
        resolved += [_summary(key[0], finding) for finding in was[shared:]]
    changes = []
    for name in comparable:
        previous = {c["id"]: c["status"] for c in old[name]["controls"]} if name in old else {}
        for control in new[name]["controls"]:
            if control["id"] in previous and previous[control["id"]] != control["status"]:
                changes.append({"target": name, "control": control["id"], "title": control["title"],
                                "from": previous[control["id"]], "to": control["status"]})
    return {
        "base": {"id": base["id"], "created_at": base["created_at"], "overall_status": base["summary"]["overall_status"]},
        "head": {"id": head["id"], "created_at": head["created_at"], "overall_status": head["summary"]["overall_status"]},
        "introduced": introduced,
        "resolved": resolved,
        "persisting": persisting,
        "control_changes": changes,
        "not_evaluated": not_evaluated,
    }
