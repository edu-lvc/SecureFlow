"""Human-readable and tool-readable exports of an assessment record."""

from __future__ import annotations

import html as _html
import json
import re
from pathlib import PurePosixPath
from typing import Any, Dict, List, Optional
from urllib.parse import quote

from ..wazuh.export import build_events
from .workspace import KINDS

SEVERITIES = ("critical", "high", "medium", "low", "info")
_SCORES = {"critical": "9.5", "high": "8.0", "medium": "5.5", "low": "3.0", "info": "0.5"}
_LEVELS = {"critical": "error", "high": "error", "medium": "warning", "low": "note", "info": "note"}


def _ordered(findings: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    return sorted(findings, key=lambda f: (f["result"] != "FAIL", SEVERITIES.index(f["severity"])))


def _references(finding: Dict[str, Any]) -> str:
    return ", ".join(finding.get("cwe", []) + finding.get("asvs", []) + finding.get("owasp", []))


# --- Markdown ------------------------------------------------------------------------------


def _md(value: Any) -> str:
    text = " ".join(str(value).split())
    return re.sub(r"([\\`*_|\[\]])", r"\\\1", _html.escape(text, quote=False))


def _fence(text: str) -> List[str]:
    longest = max([len(run) for run in re.findall(r"`+", text)] + [2])
    fence = "`" * (longest + 1)
    return [fence + "text", text, fence]


def render_markdown(record: Dict[str, Any]) -> str:
    summary, workspace = record["summary"], record["workspace"]
    out = [
        "# Security assessment: %s" % _md(workspace["name"]), "",
        "**Final status: %s**" % summary["overall_status"], "",
        "| Field | Value |", "| --- | --- |",
        "| Assessment | %s |" % record["id"],
        "| Date | %s |" % record["created_at"],
        "| Evidence valid until | %s |" % record["expires_at"],
        "| Owner | %s |" % _md(workspace["owner"] or "Not stated"),
        "| Scope | %s |" % _md(workspace["scope"] or "The targets listed below"),
        "| Failed findings | %d |" % summary["finding_count"],
        "| Items to review | %d |" % summary["review_count"],
        "| Accepted by policy | %d |" % summary["suppressed_count"],
        "| Tool | %s %s |" % (record["tool"]["name"], record["tool"]["version"]), "",
        "## Method", "", record["method"], "",
        "## Results by control", "", "| Target | Control | Status | Reason |", "| --- | --- | --- | --- |",
    ]
    for target in record["targets"]:
        if target["error"]:
            out.append("| %s | Not evaluated | %s | %s |" % (_md(target["id"]), target["status"], _md(target["error"])))
        for control in target["controls"]:
            out.append("| %s | %s | %s | %s |" % (_md(target["id"]), _md(control["title"]), control["status"], _md(control["reason"])))
    out += ["", "## Findings", ""]
    if not any(target["findings"] for target in record["targets"]):
        out += ["No findings.", ""]
    for target in record["targets"]:
        for finding in _ordered(target["findings"]):
            evidence = finding["evidence"]
            out += [
                "### %s: %s" % (finding["rule_id"], _md(finding["title"])), "",
                "- Result: %s, severity %s" % (finding["result"], finding["severity"]),
                "- Target: %s, control %s" % (_md(target["id"]), _md(finding["control"])),
                "- Location: %s line %s" % (_md(evidence["path"]), evidence["line"]),
                "- Finding: %s" % _md(finding["message"]),
                "- Remediation: %s" % _md(finding["remediation"]),
            ]
            if _references(finding):
                out.append("- References: %s" % _md(_references(finding)))
            out += ["", *_fence(evidence["snippet"]), ""]
    accepted = [(t["id"], f) for t in record["targets"] for f in t["suppressed_findings"]]
    if accepted:
        out += ["## Accepted by policy", "", "| Finding | Target | Reason | Until |", "| --- | --- | --- | --- |"]
        for name, finding in accepted:
            rule = finding.get("suppression", {})
            out.append("| %s | %s | %s | %s |" % (finding["rule_id"], _md(name), _md(rule.get("reason", "")), _md(rule.get("expires", ""))))
        out.append("")
    out += ["## Limitations", ""] + ["- %s" % _md(text) for text in _limitations(record)]
    out += ["", "## Integrity", "", "- Result SHA-256: `%s`" % record["result_sha256"],
            "- Hashed inputs: %d" % sum(len(target["sources"]) for target in record["targets"]),
            "- Check this record with `secureflow verify --id %s`." % record["id"], ""]
    return "\n".join(out)


def _limitations(record: Dict[str, Any]) -> List[str]:
    seen: List[str] = []
    for target in record["targets"]:
        seen += [text for text in target["limitations"] if text not in seen]
    return seen


# --- HTML ----------------------------------------------------------------------------------

_CSS = """
:root{--ink:#17212b;--muted:#566470;--line:#d5dce1;--fail:#a8201a;--unv:#8a5a00;--pass:#1d6b43;--na:#5b6770}
*{box-sizing:border-box}body{font:15px/1.55 system-ui,-apple-system,"Segoe UI",sans-serif;color:var(--ink);max-width:62rem;margin:2.5rem auto;padding:0 1.25rem}
h1{font-size:1.7rem;margin:0 0 .3rem}h2{font-size:1.2rem;margin:2.4rem 0 .7rem;border-bottom:1px solid var(--line);padding-bottom:.35rem}h3{font-size:1rem;margin:0}
table{border-collapse:collapse;width:100%}th,td{text-align:left;padding:.45rem .7rem .45rem 0;border-bottom:1px solid var(--line);vertical-align:top}th{font-weight:600}
dl{display:grid;grid-template-columns:max-content 1fr;gap:.25rem 1.2rem;margin:.6rem 0}dt{color:var(--muted)}dd{margin:0;overflow-wrap:anywhere}
.s{font-weight:650;white-space:nowrap}.FAIL{color:var(--fail)}.UNVERIFIED{color:var(--unv)}.PASS{color:var(--pass)}.NOT_APPLICABLE{color:var(--na)}
article{border:1px solid var(--line);border-radius:6px;padding:1rem 1.1rem;margin:0 0 .9rem;break-inside:avoid}
pre{background:#f3f5f7;padding:.7rem .8rem;border-radius:4px;white-space:pre-wrap;overflow-wrap:anywhere;font-size:.85rem;margin:.6rem 0 0}
.lead{font-size:1.05rem;margin:.2rem 0 1rem}@media print{body{margin:0;max-width:none}}
"""


def _h(value: Any) -> str:
    return _html.escape(str(value), quote=True)


def _status(value: str) -> str:
    return '<span class="s %s">%s</span>' % (_h(value), _h(value.replace("_", " ")))


def _rows(pairs) -> str:
    return "<dl>%s</dl>" % "".join("<dt>%s</dt><dd>%s</dd>" % (_h(key), value) for key, value in pairs if value)


def render_html(record: Dict[str, Any]) -> str:
    """Self-contained page without scripts or external resources."""
    summary, workspace = record["summary"], record["workspace"]
    parts = [
        '<!doctype html><html lang="en"><head><meta charset="utf-8">',
        '<meta name="viewport" content="width=device-width,initial-scale=1">',
        "<title>Security assessment: %s</title><style>%s</style></head><body>" % (_h(workspace["name"]), _CSS),
        "<h1>Security assessment: %s</h1>" % _h(workspace["name"]),
        '<p class="lead">Final status: %s. %d failed finding(s), %d item(s) to review.</p>'
        % (_status(summary["overall_status"]), summary["finding_count"], summary["review_count"]),
        _rows([
            ("Assessment", _h(record["id"])), ("Date", _h(record["created_at"])), ("Evidence valid until", _h(record["expires_at"])),
            ("Owner", _h(workspace["owner"])), ("Scope", _h(workspace["scope"] or "The targets listed below")),
            ("Accepted by policy", _h(summary["suppressed_count"])),
            ("Tool", _h("%s %s" % (record["tool"]["name"], record["tool"]["version"]))),
        ]),
        "<h2>Method</h2><p>%s</p>" % _h(record["method"]),
        "<h2>Results by control</h2><table><thead><tr><th>Target</th><th>Control</th><th>Status</th><th>Reason</th></tr></thead><tbody>",
    ]
    for target in record["targets"]:
        label = "%s<br><small>%s</small>" % (_h(target["id"]), _h(KINDS.get(target["kind"], target["kind"])))
        if target["error"]:
            parts.append("<tr><td>%s</td><td>Not evaluated</td><td>%s</td><td>%s</td></tr>" % (label, _status(target["status"]), _h(target["error"])))
        for control in target["controls"]:
            parts.append("<tr><td>%s</td><td>%s</td><td>%s</td><td>%s</td></tr>" % (label, _h(control["title"]), _status(control["status"]), _h(control["reason"])))
    parts.append("</tbody></table><h2>Findings</h2>")
    if not any(target["findings"] for target in record["targets"]):
        parts.append("<p>No findings.</p>")
    for target in record["targets"]:
        for finding in _ordered(target["findings"]):
            evidence = finding["evidence"]
            parts.append("<article><h3>%s: %s</h3>" % (_h(finding["rule_id"]), _h(finding["title"])))
            parts.append(_rows([
                ("Result", "%s, severity %s" % (_status(finding["result"]), _h(finding["severity"]))),
                ("Location", _h("%s: %s line %s" % (target["id"], evidence["path"], evidence["line"]))),
                ("Finding", _h(finding["message"])), ("Remediation", _h(finding["remediation"])),
                ("References", _h(_references(finding))),
            ]))
            parts.append("<pre>%s</pre></article>" % _h(evidence["snippet"]))
    accepted = [(t["id"], f) for t in record["targets"] for f in t["suppressed_findings"]]
    if accepted:
        parts.append("<h2>Accepted by policy</h2><table><thead><tr><th>Finding</th><th>Target</th><th>Reason</th><th>Until</th></tr></thead><tbody>")
        for name, finding in accepted:
            rule = finding.get("suppression", {})
            parts.append("<tr><td>%s</td><td>%s</td><td>%s</td><td>%s</td></tr>" % tuple(
                _h(v) for v in (finding["rule_id"], name, rule.get("reason", ""), rule.get("expires", ""))))
        parts.append("</tbody></table>")
    parts.append("<h2>Limitations</h2><ul>%s</ul>" % "".join("<li>%s</li>" % _h(text) for text in _limitations(record)))
    parts.append("<h2>Integrity</h2>")
    parts.append(_rows([
        ("Result SHA-256", "<code>%s</code>" % _h(record["result_sha256"])),
        ("Hashed inputs", _h(sum(len(target["sources"]) for target in record["targets"]))),
        ("Verify", "<code>secureflow verify --id %s</code>" % _h(record["id"])),
    ]))
    parts.append("</body></html>\n")
    return "".join(parts)


# --- SARIF ---------------------------------------------------------------------------------


def _uri(base: str, path: str) -> str:
    joined = PurePosixPath(base) / path
    text = joined.as_posix()
    if re.match(r"^[A-Za-z]:/", text):
        return "file:///" + quote(text, safe="/:")
    return "file://" + quote(text) if text.startswith("/") else quote(text)


def _sarif_result(target: Dict[str, Any], finding: Dict[str, Any], suppression: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    evidence = finding["evidence"]
    result: Dict[str, Any] = {
        "ruleId": finding["rule_id"],
        "level": _LEVELS[finding["severity"]] if finding["result"] == "FAIL" else "note",
        "message": {"text": finding["message"] if finding["result"] == "FAIL" else "Needs review: " + finding["message"]},
        "locations": [{"physicalLocation": {
            "artifactLocation": {"uri": _uri(target["base"], evidence["path"])},
            "region": {"startLine": evidence["line"], "startColumn": max(1, evidence["column"])},
        }}],
        "partialFingerprints": {"primaryLocationLineHash": "%s:1" % evidence["snippet_sha256"][:16]},
        "properties": {"target": target["id"], "control": finding["control"], "status": finding["result"]},
    }
    if suppression is not None:
        result["suppressions"] = [{"kind": "external", "justification": suppression.get("reason", "")}]
    return result


def render_sarif(record: Dict[str, Any]) -> Dict[str, Any]:
    rules: Dict[str, Dict[str, Any]] = {}
    results = []
    for target in record["targets"]:
        for finding in target["findings"] + target["suppressed_findings"]:
            rules.setdefault(finding["rule_id"], {
                "id": finding["rule_id"],
                "shortDescription": {"text": finding["title"]},
                "fullDescription": {"text": finding["message"]},
                "help": {"text": finding["remediation"]},
                "defaultConfiguration": {"level": _LEVELS[finding["severity"]]},
                "properties": {"tags": ["security"] + finding["cwe"], "security-severity": _SCORES[finding["severity"]]},
            })
            results.append(_sarif_result(target, finding, finding.get("suppression")))
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {
                "name": "SecureFlow", "version": record["tool"]["version"],
                "informationUri": "https://github.com/edu-lvc/SecureFlow",
                "rules": [rules[key] for key in sorted(rules)],
            }},
            "automationDetails": {"id": "secureflow/%s" % record["id"]},
            "results": results,
        }],
    }


FORMATS = {
    "html": ("text/html; charset=utf-8", "html"),
    "markdown": ("text/markdown; charset=utf-8", "md"),
    "sarif": ("application/json", "sarif"),
    "json": ("application/json", "json"),
    "wazuh": ("application/x-ndjson", "ndjson"),
}


def export_record(record: Dict[str, Any], fmt: str) -> str:
    if fmt == "html":
        return render_html(record)
    if fmt == "markdown":
        return render_markdown(record)
    if fmt == "sarif":
        return json.dumps(render_sarif(record), indent=2, ensure_ascii=False) + "\n"
    if fmt == "wazuh":
        return "".join(json.dumps(event, ensure_ascii=False) + "\n" for event in build_events(record))
    if fmt == "json":
        return json.dumps(record, indent=2, ensure_ascii=False) + "\n"
    raise ValueError("Unknown export format: %s" % fmt)
